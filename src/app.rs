//! Shared application state used by the command line and local dashboard.

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use thiserror::Error;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{broadcast, oneshot, watch, Mutex, RwLock},
    task::JoinHandle,
    time::timeout,
};
use uuid::Uuid;

use crate::{
    discovery::{Discovery, DiscoveryError, DiscoveryEvent},
    identity::Identity,
    peer_store::{PeerStore, PeerStoreError, TrustedPeer},
    protocol::{
        DeviceId, DeviceInfo, PeerIdentity, TransferOffer, TransferRejectReason, TransferStatus,
        YutaniEvent,
    },
    transport::{ExpectedPeer, PeerConnection, TransportError},
};

const OFFER_TIMEOUT: Duration = Duration::from_secs(120);
const EVENT_CAPACITY: usize = 256;
const HANDSHAKE_ATTEMPT_WINDOW: Duration = Duration::from_secs(10 * 60);
const MAX_HANDSHAKES_PER_ADDRESS: usize = 5;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("discovery failed: {0}")]
    Discovery(#[from] DiscoveryError),
    #[error("peer trust failed: {0}")]
    Trust(#[from] PeerStoreError),
    #[error("peer transport failed: {0}")]
    Transport(#[from] TransportError),
    #[error("file system operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("no discovered device matches that target")]
    DeviceNotFound,
    #[error("more than one device matches that target")]
    AmbiguousDevice,
    #[error("receive mode is already enabled")]
    AlreadyReceiving,
    #[error("receive mode is not enabled")]
    NotReceiving,
    #[error("no pending transfer has that ID")]
    PendingTransferNotFound,
    #[error("no pending outgoing request has that ID")]
    OutgoingRequestNotFound,
    #[error("device has no usable network address")]
    NoPeerAddress,
    #[error("the requested file is not a regular file")]
    InvalidFile,
    #[error("the incoming connection could not be accepted")]
    ListenerFailed,
}

struct ReceiveTask {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

struct BrowseTask {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

struct PendingPeer {
    connection: PeerConnection,
    peer: PeerIdentity,
    sas: String,
}

struct PendingIncoming {
    connection: PeerConnection,
    offer: TransferOffer,
    peer: PeerIdentity,
    sas: String,
}

struct PendingOutgoing {
    connection: PeerConnection,
    path: PathBuf,
    file_name: String,
    file_size: u64,
    peer: PeerIdentity,
    cleanup_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct OutgoingRequestInfo {
    pub request_id: Uuid,
    pub peer: PeerIdentity,
    pub sas: String,
    pub file_name: String,
    pub file_size: u64,
}

/// Application state shared by the CLI and the local Web UI.
pub struct App {
    identity: Arc<Identity>,
    data_dir: PathBuf,
    peer_store: Mutex<PeerStore>,
    handshake_attempts: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    downloads_dir: PathBuf,
    discovery: Mutex<Discovery>,
    peers: RwLock<HashMap<DeviceId, DeviceInfo>>,
    events: broadcast::Sender<YutaniEvent>,
    receive_enabled: AtomicBool,
    receive_task: Mutex<Option<ReceiveTask>>,
    browse_task: Mutex<Option<BrowseTask>>,
    pending_peers: Mutex<HashMap<Uuid, PendingPeer>>,
    pending_incoming: Mutex<HashMap<Uuid, PendingIncoming>>,
    pending_outgoing: Mutex<HashMap<Uuid, PendingOutgoing>>,
}

impl App {
    pub fn new(
        identity: Identity,
        data_dir: impl Into<PathBuf>,
        downloads_dir: impl Into<PathBuf>,
    ) -> Result<Arc<Self>, AppError> {
        let identity = Arc::new(identity);
        let data_dir = data_dir.into();
        let peer_store = PeerStore::load(&data_dir)?;
        let discovery = Discovery::new(identity.device_id())?;
        let (events, _) = broadcast::channel(EVENT_CAPACITY);

        Ok(Arc::new(Self {
            identity,
            data_dir,
            peer_store: Mutex::new(peer_store),
            handshake_attempts: Mutex::new(HashMap::new()),
            downloads_dir: downloads_dir.into(),
            discovery: Mutex::new(discovery),
            peers: RwLock::new(HashMap::new()),
            events,
            receive_enabled: AtomicBool::new(false),
            receive_task: Mutex::new(None),
            browse_task: Mutex::new(None),
            pending_peers: Mutex::new(HashMap::new()),
            pending_incoming: Mutex::new(HashMap::new()),
            pending_outgoing: Mutex::new(HashMap::new()),
        }))
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn subscribe(&self) -> broadcast::Receiver<YutaniEvent> {
        self.events.subscribe()
    }

    pub fn is_receiving(&self) -> bool {
        self.receive_enabled.load(Ordering::Acquire)
    }

    pub async fn trusted_peers(&self) -> Vec<TrustedPeer> {
        self.peer_store
            .lock()
            .await
            .peers()
            .cloned()
            .collect()
    }

    pub async fn devices(&self) -> Vec<DeviceInfo> {
        let mut devices = self.peers.read().await.values().cloned().collect::<Vec<_>>();
        devices.sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase()));
        devices
    }

    pub async fn pending_events(&self) -> Vec<YutaniEvent> {
        let mut events = Vec::new();

        for (request_id, pending) in self.pending_peers.lock().await.iter() {
            events.push(YutaniEvent::IncomingPairingRequest {
                request_id: *request_id,
                peer: pending.peer.clone(),
                sas: pending.sas.clone(),
            });
        }

        for pending in self.pending_incoming.lock().await.values() {
            events.push(YutaniEvent::IncomingTransfer {
                peer: pending.peer.clone(),
                sas: pending.sas.clone(),
                offer: pending.offer.clone(),
            });
        }

        events
    }

    pub async fn start_discovery(self: &Arc<Self>) -> Result<(), AppError> {
        let mut slot = self.browse_task.lock().await;
        if slot.is_some() {
            return Ok(());
        }

        let mut discovery = Discovery::new(self.identity.device_id())?;
        discovery.start_browsing()?;

        let (stop, mut stop_rx) = watch::channel(false);
        let app = Arc::clone(self);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    event = discovery.next_event() => {
                        match event {
                            Ok(DiscoveryEvent::DeviceFound(device)) => {
                                app.peers.write().await.insert(device.id, device.clone());
                                let _ = app.events.send(YutaniEvent::DeviceDiscovered(device));
                            }
                            Ok(DiscoveryEvent::DeviceLost(id)) => {
                                app.peers.write().await.remove(&id);
                                let _ = app.events.send(YutaniEvent::DeviceLost(id));
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            let _ = discovery.stop_browsing();
        });

        *slot = Some(BrowseTask { stop, task });
        Ok(())
    }

    pub async fn stop_discovery(&self) {
        let task = self.browse_task.lock().await.take();
        if let Some(task) = task {
            let _ = task.stop.send(true);
            let _ = task.task.await;
        }
    }

    pub async fn enable_receive(
        self: &Arc<Self>,
        port: u16,
    ) -> Result<(), AppError> {
        let mut slot = self.receive_task.lock().await;
        if slot.is_some() {
            return Err(AppError::AlreadyReceiving);
        }

        let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port))).await?;
        let actual_port = listener.local_addr()?.port();

        let (stop, mut stop_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let app = Arc::clone(self);

        let task = tokio::spawn(async move {
            let _ = ready_tx.send(());
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((socket, address)) => {
                                let app = Arc::clone(&app);
                                tokio::spawn(async move {
                                    if app.allow_handshake(address.ip()).await {
                                        app.handle_incoming(socket).await;
                                    } else {
                                        tracing::warn!(
                                            remote = %address.ip(),
                                            "rate limited incoming peer handshake"
                                        );
                                    }
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        ready_rx.await.map_err(|_| AppError::ListenerFailed)?;

        self.receive_enabled.store(true, Ordering::Release);
        let advertise_result = self
            .discovery
            .lock()
            .await
            .advertise(&self.identity, actual_port, true);

        if let Err(error) = advertise_result {
            self.receive_enabled.store(false, Ordering::Release);
            let _ = stop.send(true);
            let _ = task.await;
            return Err(AppError::Discovery(error));
        }
        *slot = Some(ReceiveTask { stop, task });
        let _ = self.events.send(YutaniEvent::ReceiveModeChanged { enabled: true });
        Ok(())
    }

    pub async fn disable_receive(&self) -> Result<(), AppError> {
        let mut slot = self.receive_task.lock().await;
        let Some(task) = slot.take() else {
            return Ok(());
        };

        self.receive_enabled.store(false, Ordering::Release);
        let unregister = self.discovery.lock().await.stop_advertising().await;
        let _ = task.stop.send(true);
        let join_result = task.task.await;

        let pending_peers = {
            let mut pending = self.pending_peers.lock().await;
            pending.drain().collect::<Vec<_>>()
        };
        drop(pending_peers);

        let pending = {
            let mut pending = self.pending_incoming.lock().await;
            pending.drain().collect::<Vec<_>>()
        };
        for (_, mut transfer) in pending {
            let _ = transfer
                .connection
                .reject_transfer(
                    transfer.offer.transfer_id,
                    TransferRejectReason::Busy,
                )
                .await;
        }

        let _ = self.events.send(YutaniEvent::ReceiveModeChanged { enabled: false });
        unregister?;
        join_result.map_err(|_| AppError::ListenerFailed)?;
        Ok(())
    }

    pub async fn begin_send(
        self: &Arc<Self>,
        device_id: DeviceId,
        path: impl AsRef<Path>,
    ) -> Result<OutgoingRequestInfo, AppError> {
        let path = path.as_ref().to_path_buf();
        let metadata = tokio::fs::metadata(&path).await?;
        if !metadata.is_file() {
            return Err(AppError::InvalidFile);
        }

        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| !name.is_empty())
            .ok_or(AppError::InvalidFile)?;

        let device = self
            .peers
            .read()
            .await
            .get(&device_id)
            .cloned()
            .ok_or(AppError::DeviceNotFound)?;

        let advertised_identity = PeerIdentity {
            id: device.id,
            name: device.name.clone(),
            certificate_fingerprint: device.fingerprint.clone(),
        };
        self.peer_store.lock().await.verify(&advertised_identity)?;

        let address = device
            .addresses
            .iter()
            .filter_map(|address| address.parse::<IpAddr>().ok())
            .next()
            .map(|ip| SocketAddr::new(ip, device.port))
            .ok_or(AppError::NoPeerAddress)?;

        let expected = ExpectedPeer::from(&device);
        let connection =
            PeerConnection::connect(address, &self.identity, Some(&expected)).await?;

        let request_id = Uuid::new_v4();
        let peer = connection.remote_identity().clone();
        self.peer_store.lock().await.verify(&peer)?;
        let sas = connection.pairing_code().to_owned();
        let request = OutgoingRequestInfo {
            request_id,
            peer: peer.clone(),
            sas: sas.clone(),
            file_name: file_name.clone(),
            file_size: metadata.len(),
        };

        self.pending_outgoing.lock().await.insert(
            request_id,
            PendingOutgoing {
                connection,
                path,
                file_name,
                file_size: metadata.len(),
                peer: peer.clone(),
                cleanup_dir: None,
            },
        );

        Ok(request)
    }

    pub async fn attach_outgoing_cleanup(
        self: &Arc<Self>,
        request_id: Uuid,
        directory: PathBuf,
    ) -> Result<(), AppError> {
        let mut pending = self.pending_outgoing.lock().await;
        let request = pending
            .get_mut(&request_id)
            .ok_or(AppError::OutgoingRequestNotFound)?;
        request.cleanup_dir = Some(directory);
        drop(pending);

        let app = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(OFFER_TIMEOUT).await;
            if let Some(app) = app.upgrade() {
                let expired = app.pending_outgoing.lock().await.remove(&request_id);
                if let Some(request) = expired {
                    if let Some(directory) = request.cleanup_dir {
                        let _ = tokio::fs::remove_dir_all(directory).await;
                    }
                }
            }
        });

        Ok(())
    }

    pub async fn confirm_outgoing(
        self: &Arc<Self>,
        request_id: Uuid,
        approved: bool,
    ) -> Result<(), AppError> {
        let Some(mut pending) = self.pending_outgoing.lock().await.remove(&request_id) else {
            return Err(AppError::OutgoingRequestNotFound);
        };

        if !approved {
            if let Some(directory) = pending.cleanup_dir {
                let _ = tokio::fs::remove_dir_all(directory).await;
            }
            let _ = self.events.send(YutaniEvent::TransferStatusChanged {
                transfer_id: request_id,
                status: TransferStatus::Rejected,
            });
            return Ok(());
        }

        if let Err(error) = self
            .peer_store
            .lock()
            .await
            .pin(pending.connection.remote_identity())
        {
            if let Some(directory) = pending.cleanup_dir {
                let _ = tokio::fs::remove_dir_all(directory).await;
            }
            return Err(AppError::Trust(error));
        }

        pending.connection.confirm_pairing();
        let app = Arc::clone(self);

        tokio::spawn(async move {
            match pending
                .connection
                .send_file(&pending.path, |progress| {
                    let _ = app.events.send(YutaniEvent::TransferProgress(progress));
                })
                .await
            {
                Ok(complete) => {
                    let _ = app.events.send(YutaniEvent::TransferFinished {
                        transfer_id: complete.transfer_id,
                        file_name: pending.file_name,
                        destination: pending.peer.name,
                    });
                }
                Err(error) => {
                    let _ = app.events.send(YutaniEvent::TransferFailed {
                        transfer_id: request_id,
                        reason: error.to_string(),
                    });
                }
            }
            if let Some(directory) = pending.cleanup_dir {
                let _ = tokio::fs::remove_dir_all(directory).await;
            }
        });

        Ok(())
    }

    pub async fn confirm_incoming_peer(
        self: &Arc<Self>,
        request_id: Uuid,
        approved: bool,
    ) -> Result<(), AppError> {
        let Some(mut pending) = self.pending_peers.lock().await.remove(&request_id) else {
            return Err(AppError::PendingTransferNotFound);
        };

        if !approved {
            return Ok(());
        }

        self.peer_store.lock().await.pin(&pending.peer)?;
        pending.connection.confirm_pairing();
        let app = Arc::clone(self);
        tokio::spawn(async move {
            app.wait_for_offer(pending).await;
        });
        Ok(())
    }

    pub async fn accept_transfer(
        self: &Arc<Self>,
        transfer_id: Uuid,
    ) -> Result<(), AppError> {
        let Some(mut pending) = self.pending_incoming.lock().await.remove(&transfer_id) else {
            return Err(AppError::PendingTransferNotFound);
        };

        pending.connection.confirm_pairing();
        pending.connection.accept_transfer(transfer_id).await?;

        let app = Arc::clone(self);
        tokio::spawn(async move {
            let _ = app.events.send(YutaniEvent::TransferStatusChanged {
                transfer_id,
                status: TransferStatus::Transferring,
            });

            match pending
                .connection
                .receive_file(&pending.offer, &app.downloads_dir, |progress| {
                    let _ = app.events.send(YutaniEvent::TransferProgress(progress));
                })
                .await
            {
                Ok(path) => {
                    let _ = app.events.send(YutaniEvent::TransferFinished {
                        transfer_id,
                        file_name: pending.offer.file_name,
                        destination: path.to_string_lossy().into_owned(),
                    });
                }
                Err(error) => {
                    let _ = app.events.send(YutaniEvent::TransferFailed {
                        transfer_id,
                        reason: error.to_string(),
                    });
                }
            }
        });

        Ok(())
    }

    pub async fn reject_transfer(&self, transfer_id: Uuid) -> Result<(), AppError> {
        let Some(mut pending) = self.pending_incoming.lock().await.remove(&transfer_id) else {
            return Err(AppError::PendingTransferNotFound);
        };

        pending
            .connection
            .reject_transfer(transfer_id, TransferRejectReason::Declined)
            .await?;
        let _ = self.events.send(YutaniEvent::TransferStatusChanged {
            transfer_id,
            status: TransferStatus::Rejected,
        });
        Ok(())
    }

    pub async fn cancel_transfer(&self, transfer_id: Uuid) -> Result<(), AppError> {
        if self.pending_incoming.lock().await.contains_key(&transfer_id) {
            return self.reject_transfer(transfer_id).await;
        }

        Err(AppError::PendingTransferNotFound)
    }

    pub async fn shutdown(&self) {
        let _ = self.disable_receive().await;
        self.stop_discovery().await;
    }

    async fn allow_handshake(&self, address: IpAddr) -> bool {
        let mut attempts = self.handshake_attempts.lock().await;
        let now = Instant::now();

        let allowed = {
            let history = attempts.entry(address).or_default();
            while history
                .front()
                .is_some_and(|attempt| now.duration_since(*attempt) >= HANDSHAKE_ATTEMPT_WINDOW)
            {
                let _ = history.pop_front();
            }

            if history.len() >= MAX_HANDSHAKES_PER_ADDRESS {
                false
            } else {
                history.push_back(now);
                true
            }
        };

        if attempts.len() > 512 {
            attempts.retain(|_, history| {
                history
                    .back()
                    .is_some_and(|attempt| now.duration_since(*attempt) < HANDSHAKE_ATTEMPT_WINDOW)
            });
        }

        allowed
    }

    async fn handle_incoming(self: Arc<Self>, socket: TcpStream) {
        if !self.receive_enabled.load(Ordering::Acquire) {
            return;
        }

        let connection = match PeerConnection::accept(socket, &self.identity, None).await {
            Ok(connection) => connection,
            Err(_) => return,
        };

        if !self.receive_enabled.load(Ordering::Acquire) {
            return;
        }

        let peer = connection.remote_identity().clone();
        if let Err(error) = self.peer_store.lock().await.verify(&peer) {
            if let PeerStoreError::KeyChanged {
                expected,
                presented,
                ..
            } = error
            {
                let _ = self.events.send(YutaniEvent::PeerKeyChanged {
                    peer,
                    expected_fingerprint: expected,
                    actual_fingerprint: presented,
                });
            }
            return;
        }

        let request_id = Uuid::new_v4();
        let sas = connection.pairing_code().to_owned();

        self.pending_peers.lock().await.insert(
            request_id,
            PendingPeer {
                connection,
                peer: peer.clone(),
                sas: sas.clone(),
            },
        );

        let _ = self.events.send(YutaniEvent::IncomingPairingRequest {
            request_id,
            peer,
            sas,
        });

        let app = Arc::downgrade(&self);
        tokio::spawn(async move {
            tokio::time::sleep(OFFER_TIMEOUT).await;
            if let Some(app) = app.upgrade() {
                app.pending_peers.lock().await.remove(&request_id);
            }
        });
    }

    async fn wait_for_offer(self: Arc<Self>, mut pending: PendingPeer) {
        let offer = match timeout(OFFER_TIMEOUT, pending.connection.receive_offer()).await {
            Ok(Ok(offer)) => offer,
            _ => return,
        };

        if !self.receive_enabled.load(Ordering::Acquire) {
            let _ = pending
                .connection
                .reject_transfer(offer.transfer_id, TransferRejectReason::Busy)
                .await;
            return;
        }

        let peer = pending.peer;
        let sas = pending.sas;
        self.pending_incoming.lock().await.insert(
            offer.transfer_id,
            PendingIncoming {
                connection: pending.connection,
                offer: offer.clone(),
                peer: peer.clone(),
                sas: sas.clone(),
            },
        );

        let transfer_id = offer.transfer_id;
        let _ = self.events.send(YutaniEvent::IncomingTransfer {
            peer,
            sas,
            offer,
        });

        let app = Arc::downgrade(&self);
        tokio::spawn(async move {
            tokio::time::sleep(OFFER_TIMEOUT).await;
            if let Some(app) = app.upgrade() {
                app.pending_incoming.lock().await.remove(&transfer_id);
            }
        });
    }
}
