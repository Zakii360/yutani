//! Loopback device tests for the authenticated peer transport.
//!
//! Each mock device has its own identity directory and TCP listener. The
//! platform labels are test fixtures; CI runs the same test on Linux, macOS,
//! and Windows to catch platform-specific filesystem and networking issues.

use std::{error::Error, fs, path::Path};

use tokio::net::TcpListener;
use uuid::Uuid;
use yutani::{
    identity::Identity,
    peer_store::PeerStore,
    transport::{ExpectedPeer, PeerConnection, TransportError},
};

async fn connect_pair(
    local: &Identity,
    remote: &Identity,
) -> Result<(PeerConnection, PeerConnection), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let expected = ExpectedPeer {
        id: remote.device_id(),
        certificate_fingerprint: remote.fingerprint().to_owned(),
    };

    let server = async {
        let (socket, _) = listener.accept().await?;
        PeerConnection::accept(socket, remote, None).await
    };
    let client = PeerConnection::connect(address, local, Some(&expected));
    let (client, server) = tokio::join!(client, server);

    Ok((client?, server?))
}

fn device(root: &Path, folder: &str, name: &str) -> Result<Identity, Box<dyn Error>> {
    Ok(Identity::load_or_create(root.join(folder), name)?)
}

#[tokio::test]
async fn three_mock_devices_forward_a_file_over_two_direct_links() -> Result<(), Box<dyn Error>> {
    let root = std::env::temp_dir().join(format!("yutani-device-matrix-{}", Uuid::new_v4()));
    fs::create_dir_all(&root)?;

    let windows = device(&root, "windows", "Windows 11 laptop")?;
    let macos = device(&root, "macos", "macOS office laptop")?;
    let linux = device(&root, "linux", "Linux workstation")?;

    assert_ne!(windows.device_id(), macos.device_id());
    assert_ne!(macos.device_id(), linux.device_id());
    assert_ne!(windows.fingerprint(), macos.fingerprint());

    let source = root.join("source.bin");
    let first_destination = root.join("mac-downloads");
    let final_destination = root.join("linux-downloads");
    let content = (0..(1024 * 1024 + 317))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(&source, &content)?;

    // Mock Windows -> macOS.
    let (mut windows_peer, mut macos_peer) = connect_pair(&windows, &macos).await?;
    assert_eq!(windows_peer.remote_identity().id, macos.device_id());
    assert_eq!(macos_peer.remote_identity().id, windows.device_id());
    assert_eq!(windows_peer.pairing_code(), macos_peer.pairing_code());
    assert_eq!(windows_peer.pairing_code().split_whitespace().count(), 3);

    windows_peer.confirm_pairing();
    macos_peer.confirm_pairing();

    let mut windows_trust = PeerStore::load(root.join("windows"))?;
    let mut macos_trust = PeerStore::load(root.join("macos"))?;
    windows_trust.pin(windows_peer.remote_identity())?;
    macos_trust.pin(macos_peer.remote_identity())?;
    assert!(
        PeerStore::load(root.join("windows"))?.verify(macos_peer.remote_identity())?
    );
    assert!(
        PeerStore::load(root.join("macos"))?.verify(windows_peer.remote_identity())?
    );

    let send = windows_peer.send_file(&source, |_| {});
    let receive = async {
        let offer = macos_peer.receive_offer().await?;
        macos_peer.accept_transfer(offer.transfer_id).await?;
        macos_peer.receive_file(&offer, &first_destination, |_| {}).await
    };
    let (sent, received) = tokio::join!(send, receive);
    let completion = sent?;
    let stored_on_macos = received?;

    assert_eq!(completion.bytes_received, content.len() as u64);
    assert_eq!(fs::read(&stored_on_macos)?, content);

    // Mock macOS -> Linux, forwarding the exact file received on the first hop.
    let (mut macos_peer, mut linux_peer) = connect_pair(&macos, &linux).await?;
    assert_eq!(macos_peer.pairing_code(), linux_peer.pairing_code());
    macos_peer.confirm_pairing();
    linux_peer.confirm_pairing();

    let mut macos_trust = PeerStore::load(root.join("macos"))?;
    let mut linux_trust = PeerStore::load(root.join("linux"))?;
    macos_trust.pin(linux_peer.remote_identity())?;
    linux_trust.pin(macos_peer.remote_identity())?;

    let send = macos_peer.send_file(&stored_on_macos, |_| {});
    let receive = async {
        let offer = linux_peer.receive_offer().await?;
        linux_peer.accept_transfer(offer.transfer_id).await?;
        linux_peer.receive_file(&offer, &final_destination, |_| {}).await
    };
    let (sent, received) = tokio::join!(send, receive);
    let completion = sent?;
    let stored_on_linux = received?;

    assert_eq!(completion.bytes_received, content.len() as u64);
    assert_eq!(completion.blake3_hash, *blake3::hash(&content).as_bytes());
    assert_eq!(fs::read(&stored_on_linux)?, content);

    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn a_spoofed_discovery_certificate_is_rejected() -> Result<(), Box<dyn Error>> {
    let root = std::env::temp_dir().join(format!("yutani-mitm-test-{}", Uuid::new_v4()));
    fs::create_dir_all(&root)?;

    let local = device(&root, "local", "Local device")?;
    let expected_peer = device(&root, "expected", "Office laptop")?;
    let impostor = device(&root, "impostor", "Office laptop")?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = async {
        let (socket, _) = listener.accept().await?;
        PeerConnection::accept(socket, &impostor, None).await
    };

    // The discovered UUID and certificate fingerprint identify the real peer.
    // A device copying its display name but presenting another certificate must
    // be rejected before the TLS session is allowed to continue.
    let expected = ExpectedPeer {
        id: expected_peer.device_id(),
        certificate_fingerprint: expected_peer.fingerprint().to_owned(),
    };
    let client = PeerConnection::connect(address, &local, Some(&expected));
    let (client_result, server_result) = tokio::join!(client, server);

    assert!(matches!(
        client_result,
        Err(TransportError::FingerprintMismatch)
    ));
    let _ = server_result;

    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn a_tls_terminating_mitm_gets_different_pairing_phrases() -> Result<(), Box<dyn Error>> {
    let root = std::env::temp_dir().join(format!("yutani-split-session-{}", Uuid::new_v4()));
    fs::create_dir_all(&root)?;

    let sender = device(&root, "sender", "Office laptop")?;
    let impostor = device(&root, "impostor", "Office laptop")?;
    let recipient = device(&root, "recipient", "Office laptop")?;

    // The impostor terminates TLS from the sender, then opens a second TLS
    // session to the recipient using the same device identity.
    let (sender_view, impostor_sender_side) = connect_pair(&sender, &impostor).await?;
    let (impostor_recipient_side, recipient_view) = connect_pair(&impostor, &recipient).await?;

    assert_eq!(
        sender_view.remote_identity().id,
        recipient_view.remote_identity().id
    );
    assert_eq!(
        sender_view.remote_identity().name,
        recipient_view.remote_identity().name
    );
    assert_ne!(
        sender_view.pairing_code(),
        recipient_view.pairing_code(),
        "independent TLS sessions must not produce the same pairing phrase"
    );

    drop((sender_view, impostor_sender_side, impostor_recipient_side, recipient_view));
    fs::remove_dir_all(root)?;
    Ok(())
}
