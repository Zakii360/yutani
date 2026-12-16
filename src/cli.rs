//! Command line interface for Yutani.

use std::{
    collections::HashMap,
    io::{self, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use indicatif::{ProgressBar, ProgressStyle};
use tokio::time::timeout;
use uuid::Uuid;

use crate::{
    app::{App, OutgoingRequestInfo},
    discovery::{Discovery, DiscoveryEvent},
    identity::Identity,
    protocol::{DeviceInfo, YutaniEvent, DEFAULT_TRANSFER_PORT, DEFAULT_WEB_PORT},
    web,
};

#[derive(Debug, Parser)]
#[command(name = "yutani", version, about = "Direct file transfers over your local network")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the local dashboard.
    Serve {
        #[arg(long, default_value_t = DEFAULT_WEB_PORT)]
        port: u16,
        #[arg(long)]
        receive: bool,
    },
    /// Find Yutani devices currently receiving files.
    Discover,
    /// Send one file to a device on the local network.
    Send {
        file_path: PathBuf,
        #[arg(long)]
        to: String,
    },
    /// Receive files in the terminal without opening the dashboard.
    Receive {
        #[arg(long, default_value = "./downloads")]
        dir: PathBuf,
        #[arg(long, default_value_t = DEFAULT_TRANSFER_PORT)]
        port: u16,
    },
}

pub async fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Serve { port, receive } => serve(port, receive).await,
        Command::Discover => discover().await,
        Command::Send { file_path, to } => send(file_path, &to).await,
        Command::Receive { dir, port } => receive(dir, port).await,
    }
}

async fn serve(port: u16, receive: bool) -> Result<()> {
    let (app, _) = create_app("./downloads")?;
    app.start_discovery().await?;
    if receive {
        app.enable_receive(DEFAULT_TRANSFER_PORT).await?;
    }

    let result = web::serve(app.clone(), port).await;
    app.shutdown().await;
    result.context("dashboard server failed")
}

async fn discover() -> Result<()> {
    let (identity, _) = load_identity()?;
    let mut discovery = Discovery::new(identity.device_id())?;
    discovery.start_browsing()?;

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut devices = HashMap::<Uuid, DeviceInfo>::new();

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }

        match timeout(remaining, discovery.next_event()).await {
            Ok(Ok(DiscoveryEvent::DeviceFound(device))) => {
                devices.insert(device.id, device);
            }
            Ok(Ok(DiscoveryEvent::DeviceLost(id))) => {
                devices.remove(&id);
            }
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => break,
        }
    }

    discovery.stop_browsing()?;

    let mut devices = devices.into_values().collect::<Vec<_>>();
    devices.sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase()));

    if devices.is_empty() {
        println!("No Yutani receivers found.");
        return Ok(());
    }

    for device in devices {
        println!("{}  {}:{}", device.name, device.addresses.join(", "), device.port);
        println!("  ID: {}", device.id);
        println!("  Fingerprint: {}", device.fingerprint);
    }

    Ok(())
}

async fn send(file_path: PathBuf, target: &str) -> Result<()> {
    if !tokio::fs::metadata(&file_path).await?.is_file() {
        bail!("the selected path is not a regular file");
    }

    let (app, _) = create_app("./downloads")?;
    app.start_discovery().await?;
    println!("Looking for {target} ...");

    let mut events = app.subscribe();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let devices = app.devices().await;
    let device = find_device(&devices, target)?;

    println!("Connecting to {} ...", device.name);
    let request = app.begin_send(device.id, &file_path).await?;
    approve_outgoing(&app, &mut events, request).await
}

async fn approve_outgoing(
    app: &std::sync::Arc<App>,
    events: &mut tokio::sync::broadcast::Receiver<YutaniEvent>,
    request: OutgoingRequestInfo,
) -> Result<()> {
    println!("Device: {}", request.peer.name);
    println!("File: {} ({} bytes)", request.file_name, request.file_size);
    println!("Compare this code on both devices: {}", request.sas);
    if !read_yes_no("Do the codes match? Send this file? [y/N] ")? {
        app.confirm_outgoing(request.request_id, false).await?;
        println!("Cancelled.");
        return Ok(());
    }

    app.confirm_outgoing(request.request_id, true).await?;
    let progress = ProgressBar::new(request.file_size);
    progress.set_style(
        ProgressStyle::with_template("{bytes}/{total_bytes}  {wide_bar}  {percent}%")
            .unwrap_or_else(|_| ProgressStyle::default_bar()),
    );

    loop {
        match events.recv().await {
            Ok(YutaniEvent::TransferProgress(update)) => {
                progress.set_length(update.total);
                progress.set_position(update.transferred);
            }
            Ok(YutaniEvent::TransferFinished {
                file_name,
                destination,
                ..
            }) => {
                progress.finish_and_clear();
                println!("Sent {file_name} to {destination}.");
                break;
            }
            Ok(YutaniEvent::TransferFailed { reason, .. }) => {
                progress.abandon_with_message("Transfer failed");
                bail!(reason);
            }
            Ok(_) => {}
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(error) => return Err(error.into()),
        }
    }

    app.shutdown().await;
    Ok(())
}

async fn receive(directory: PathBuf, port: u16) -> Result<()> {
    let (app, _) = create_app(&directory)?;
    app.start_discovery().await?;
    app.enable_receive(port).await?;
    println!("Receiving is enabled. Press Ctrl+C to stop.");
    println!("Downloads: {}", directory.display());

    let mut events = app.subscribe();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            event = events.recv() => {
                match event {
                    Ok(YutaniEvent::IncomingPairingRequest { request_id, peer, sas }) => {
                        println!();
                        println!("Connection request from {}", peer.name);
                        println!("Compare this code on both devices: {sas}");
                        let approved = read_yes_no("Do the codes match? Allow this device? [y/N] ")?;
                        app.confirm_incoming_peer(request_id, approved).await?;
                    }
                    Ok(YutaniEvent::PeerKeyChanged { peer, expected_fingerprint, actual_fingerprint }) => {
                        eprintln!("SECURITY: blocked {} because its saved identity key changed.", peer.name);
                        eprintln!("Expected: {expected_fingerprint}");
                        eprintln!("Received: {actual_fingerprint}");
                    }
                    Ok(YutaniEvent::IncomingTransfer { peer, sas: _, offer }) => {
                        println!();
                        println!("Incoming file from {}", peer.name);
                        println!("File: {} ({} bytes)", offer.file_name, offer.file_size);
                        if read_yes_no("Accept this file? [y/N] ")? {
                            app.accept_transfer(offer.transfer_id).await?;
                        } else {
                            app.reject_transfer(offer.transfer_id).await?;
                        }
                    }
                    Ok(YutaniEvent::TransferProgress(progress)) => {
                        println!("{}: {}/{} bytes", progress.file_name, progress.transferred, progress.total);
                    }
                    Ok(YutaniEvent::TransferFinished { file_name, destination, .. }) => {
                        println!("Received {file_name}: {destination}");
                    }
                    Ok(YutaniEvent::TransferFailed { reason, .. }) => {
                        eprintln!("Transfer failed: {reason}");
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }

    app.shutdown().await;
    Ok(())
}

fn find_device(devices: &[DeviceInfo], target: &str) -> Result<DeviceInfo> {
    let mut matches = devices
        .iter()
        .filter(|device| {
            device.name.eq_ignore_ascii_case(target)
                || device.id.to_string().eq_ignore_ascii_case(target)
                || device.addresses.iter().any(|address| address == target)
        })
        .cloned()
        .collect::<Vec<_>>();

    match matches.len() {
        0 => Err(anyhow!("no discovered receiver matches {target}")),
        1 => Ok(matches.remove(0)),
        _ => Err(anyhow!("more than one receiver matches {target}; use its device ID")),
    }
}

fn read_yes_no(prompt: &str) -> Result<bool> {
    print!("{prompt}");
    io::stdout().flush()?;

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

fn create_app(download_dir: impl Into<PathBuf>) -> Result<(std::sync::Arc<App>, PathBuf)> {
    let (identity, data_dir) = load_identity()?;
    let app = App::new(identity, data_dir.clone(), download_dir)?;
    Ok((app, data_dir))
}

fn load_identity() -> Result<(Identity, PathBuf)> {
    let data_dir = data_directory()?;
    let device_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Yutani device".to_owned());

    let identity = Identity::load_or_create(&data_dir, &device_name)
        .context("could not load the local Yutani identity")?;
    Ok((identity, data_dir))
}

fn data_directory() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("YUTANI_HOME") {
        return Ok(PathBuf::from(path));
    }

    #[cfg(windows)]
    {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("APPDATA is not set"))?;
        Ok(base.join("Yutani"))
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("HOME is not set"))?;
        Ok(home
            .join("Library")
            .join("Application Support")
            .join("Yutani"))
    }

    #[cfg(target_os = "linux")]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from).map(|home| home.join(".config")))
            .ok_or_else(|| anyhow!("XDG_CONFIG_HOME or HOME is not set"))?;
        Ok(base.join("yutani"))
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("HOME is not set"))?;
        Ok(home.join(".config").join("yutani"))
    }
}
