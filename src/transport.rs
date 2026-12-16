//! Direct peer connections and file transfer over mutually authenticated TLS 1.3.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use rustls::{
    client::ClientConfig,
    pki_types::ServerName,
    server::WebPkiClientVerifier,
    version::TLS13,
    crypto::CryptoProvider,
    RootCertStore,
    ServerConfig,
};
use thiserror::Error;
use tokio::{
    fs::{self, File, OpenOptions},
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use crate::{
    identity::{Identity, IdentityError},
    protocol::{
        ControlMessage, DeviceId, DeviceInfo, FileChunk, Handshake, PeerIdentity, ProtocolError,
        ProtocolErrorCode, TransferAccept, TransferCancel, TransferComplete, TransferOffer,
        TransferProgress, TransferReject, TransferRejectReason, PROTOCOL_VERSION,
        CONTROL_FRAME_KIND, FILE_CHUNK_FRAME_KIND, FILE_CHUNK_HEADER_SIZE,
        MAX_CONTROL_MESSAGE_SIZE, MAX_FILE_CHUNK_SIZE, MAX_WIRE_FRAME_SIZE,
    },
};

const PREFACE_MAGIC: &[u8; 8] = b"YUTANI\0\x02";
const MAX_CERTIFICATE_SIZE: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const TRANSFER_APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
const TRANSFER_COMPLETION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const TRANSFER_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(120);
const EXPORTER_LABEL: &[u8] = b"EXPORTER-yutani-pairing-v2";
const EXPORTER_CONTEXT: &[u8] = b"Yutani protocol version 2";
const MAX_FILENAME_COLLISIONS: u32 = 10_000;

type BoxedIo = Box<dyn AsyncIo>;
type PeerFrames = Framed<BoxedIo, LengthDelimitedCodec>;

trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T> AsyncIo for T where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("network I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("identity could not be loaded: {0}")]
    Identity(#[from] IdentityError),
    #[error("control message could not be serialized: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TLS verifier configuration failed: {0}")]
    Verifier(String),
    #[error("connection or handshake timed out")]
    Timeout,
    #[error("peer sent an invalid connection preface")]
    InvalidPreface,
    #[error("peer certificate is empty or too large")]
    InvalidCertificateSize,
    #[error("peer certificate does not match the expected fingerprint")]
    FingerprintMismatch,
    #[error("TLS authenticated a different certificate than the one exchanged before TLS")]
    CertificateChanged,
    #[error("peer sent an invalid wire frame")]
    InvalidFrame,
    #[error("peer sent an unexpected message")]
    UnexpectedMessage,
    #[error("peer disconnected")]
    Disconnected,
    #[error("peer reported a protocol error ({code:?}): {message}")]
    PeerProtocolError {
        code: ProtocolErrorCode,
        message: String,
    },
    #[error("peer uses unsupported protocol version {0}")]
    UnsupportedProtocolVersion(u16),
    #[error("peer identity is invalid")]
    InvalidPeerIdentity,
    #[error("peer rejected the transfer: {0:?}")]
    TransferRejected(TransferRejectReason),
    #[error("peer cancelled the transfer")]
    TransferCancelled,
    #[error("compare the pairing code before sending or accepting files")]
    PairingNotConfirmed,
    #[error("file changed while it was being sent")]
    FileChanged,
    #[error("file size or BLAKE3 digest did not match the offer")]
    IntegrityMismatch,
    #[error("transfer offer is invalid")]
    InvalidOffer,
    #[error("too many files with the same name already exist in the destination")]
    TooManyNameCollisions,
}

#[derive(Debug)]
pub enum PeerFrame {
    Control(ControlMessage),
    FileChunk(FileChunk),
}

/// Expected remote identity from discovery or a previously confirmed pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedPeer {
    pub id: DeviceId,
    pub certificate_fingerprint: String,
}

impl From<&DeviceInfo> for ExpectedPeer {
    fn from(device: &DeviceInfo) -> Self {
        Self {
            id: device.id,
            certificate_fingerprint: device.fingerprint.clone(),
        }
    }
}

impl From<&PeerIdentity> for ExpectedPeer {
    fn from(peer: &PeerIdentity) -> Self {
        Self {
            id: peer.id,
            certificate_fingerprint: peer.certificate_fingerprint.clone(),
        }
    }
}

enum EstablishedTls {
    Client(tokio_rustls::client::TlsStream<TcpStream>),
    Server(tokio_rustls::server::TlsStream<TcpStream>),
}

impl EstablishedTls {
    fn peer_certificate(&self) -> Result<Vec<u8>, TransportError> {
        let certificates = match self {
            Self::Client(stream) => stream.get_ref().1.peer_certificates(),
            Self::Server(stream) => stream.get_ref().1.peer_certificates(),
        };
        let certificate = certificates
            .and_then(|certificates| certificates.first())
            .ok_or(TransportError::InvalidPeerIdentity)?;

        Ok(certificate.as_ref().to_vec())
    }

    fn pairing_code(&self) -> Result<String, TransportError> {
        let material = match self {
            Self::Client(stream) => stream
                .get_ref()
                .1
                .export_keying_material([0u8; 16], EXPORTER_LABEL, Some(EXPORTER_CONTEXT))?,
            Self::Server(stream) => stream
                .get_ref()
                .1
                .export_keying_material([0u8; 16], EXPORTER_LABEL, Some(EXPORTER_CONTEXT))?,
        };

        let phrase = bip39::Mnemonic::from_entropy_in(bip39::Language::English, &material)
            .map_err(|error| TransportError::Verifier(error.to_string()))?;
        Ok(phrase.words().take(3).collect::<Vec<_>>().join(" "))
    }

    fn into_io(self) -> BoxedIo {
        match self {
            Self::Client(stream) => Box::new(stream),
            Self::Server(stream) => Box::new(stream),
        }
    }
}

/// An authenticated direct connection to another Yutani device.
///
/// The SAS is derived from the TLS 1.3 exporter. Both peers receive the same
/// three-word phrase. On first contact, the users must compare it out of band
/// before approving a transfer.
pub struct PeerConnection {
    frames: PeerFrames,
    remote_identity: PeerIdentity,
    pairing_code: String,
    pairing_confirmed: bool,
}

impl PeerConnection {
    /// Connect to a peer. Pass the device ID and certificate fingerprint from discovery when available.
    ///
    /// A missing expected fingerprint is allowed for first contact, but the
    /// pairing code must then be compared on both devices before accepting files.
    pub async fn connect(
        address: SocketAddr,
        identity: &Identity,
        expected_peer: Option<&ExpectedPeer>,
    ) -> Result<Self, TransportError> {
        let expected_peer = expected_peer.cloned();
        let mut socket = timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
            .await
            .map_err(|_| TransportError::Timeout)??;
        socket.set_nodelay(true)?;

        let (peer_certificate, tls) = timeout(HANDSHAKE_TIMEOUT, async {
            write_preface(&mut socket, identity.certificate_der()).await?;
            let peer_certificate = read_preface(&mut socket).await?;
            verify_expected_fingerprint(&peer_certificate, expected_peer.as_ref())?;

            let config = client_config(identity, &peer_certificate)?;

            let server_name = ServerName::try_from("localhost".to_owned())
                .map_err(|error| TransportError::Verifier(error.to_string()))?;
            let tls = TlsConnector::from(Arc::new(config))
                .connect(server_name, socket)
                .await?;

            Ok::<_, TransportError>((peer_certificate, EstablishedTls::Client(tls)))
        })
        .await
        .map_err(|_| TransportError::Timeout)??;

        Self::finish_handshake(identity, peer_certificate, tls, expected_peer).await
    }

    /// Complete a peer connection for an already accepted TCP socket.
    ///
    /// Call this only after receive mode has been enabled and the peer listener
    /// is accepting connections. Pass an expected identity when the sender is known.
    pub async fn accept(
        mut socket: TcpStream,
        identity: &Identity,
        expected_peer: Option<&ExpectedPeer>,
    ) -> Result<Self, TransportError> {
        let expected_peer = expected_peer.cloned();
        socket.set_nodelay(true)?;

        let (peer_certificate, tls) = timeout(HANDSHAKE_TIMEOUT, async {
            let peer_certificate = read_preface(&mut socket).await?;
            verify_expected_fingerprint(&peer_certificate, expected_peer.as_ref())?;
            write_preface(&mut socket, identity.certificate_der()).await?;

            let config = server_config(identity, &peer_certificate)?;

            let tls = TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await?;

            Ok::<_, TransportError>((peer_certificate, EstablishedTls::Server(tls)))
        })
        .await
        .map_err(|_| TransportError::Timeout)??;

        Self::finish_handshake(identity, peer_certificate, tls, expected_peer).await
    }

    pub fn remote_identity(&self) -> &PeerIdentity {
        &self.remote_identity
    }

    /// Return the three-word phrase that must match on both devices.
    pub fn pairing_code(&self) -> &str {
        &self.pairing_code
    }

    /// Confirm that the three-word phrase matches the phrase shown by the other device.
    ///
    /// Call this only after checking the value with the peer through a separate
    /// trusted channel or by directly comparing both screens.
    pub fn confirm_pairing(&mut self) {
        self.pairing_confirmed = true;
    }

    pub fn pairing_confirmed(&self) -> bool {
        self.pairing_confirmed
    }

    pub(crate) async fn send_control(
        &mut self,
        message: &ControlMessage,
    ) -> Result<(), TransportError> {
        let encoded = serde_json::to_vec(message)?;
        if encoded.len() + 1 > MAX_CONTROL_MESSAGE_SIZE {
            return Err(TransportError::InvalidFrame);
        }

        let mut frame = BytesMut::with_capacity(encoded.len() + 1);
        frame.put_u8(CONTROL_FRAME_KIND);
        frame.extend_from_slice(&encoded);
        self.frames.send(frame.freeze()).await?;
        Ok(())
    }

    pub async fn receive_frame(&mut self) -> Result<PeerFrame, TransportError> {
        let frame = self
            .frames
            .next()
            .await
            .ok_or(TransportError::Disconnected)??;
        decode_frame(frame)
    }

    pub async fn receive_offer(&mut self) -> Result<TransferOffer, TransportError> {
        match self.receive_frame().await? {
            PeerFrame::Control(ControlMessage::TransferOffer(offer)) => {
                validate_offer(&offer)?;
                Ok(offer)
            }
            _ => Err(TransportError::UnexpectedMessage),
        }
    }

    pub async fn accept_transfer(
        &mut self,
        transfer_id: Uuid,
    ) -> Result<(), TransportError> {
        if !self.pairing_confirmed {
            return Err(TransportError::PairingNotConfirmed);
        }

        self.send_control(&ControlMessage::TransferAccept(TransferAccept {
            transfer_id,
        }))
        .await
    }

    pub async fn reject_transfer(
        &mut self,
        transfer_id: Uuid,
        reason: TransferRejectReason,
    ) -> Result<(), TransportError> {
        self.send_control(&ControlMessage::TransferReject(TransferReject {
            transfer_id,
            reason,
        }))
        .await
    }

    /// Hash a source file, request approval, and stream it in bounded chunks.
    ///
    /// The source is read once before the offer to calculate its expected hash,
    /// then read again while sending. The second pass is hashed too, so a file
    /// modified between those passes is cancelled instead of reported complete.
    pub async fn send_file<F>(
        &mut self,
        path: impl AsRef<Path>,
        mut progress: F,
    ) -> Result<TransferComplete, TransportError>
    where
        F: FnMut(TransferProgress),
    {
        if !self.pairing_confirmed {
            return Err(TransportError::PairingNotConfirmed);
        }

        let path = path.as_ref();
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| !name.is_empty())
            .ok_or(TransportError::InvalidOffer)?;

        let (file_size, expected_hash) = hash_file(path).await?;
        let transfer_id = Uuid::new_v4();
        let offer = TransferOffer {
            transfer_id,
            file_name: file_name.clone(),
            file_size,
            blake3_hash: expected_hash,
            chunk_size: MAX_FILE_CHUNK_SIZE as u32,
        };

        self.send_control(&ControlMessage::TransferOffer(offer.clone()))
            .await?;

        match timeout(TRANSFER_APPROVAL_TIMEOUT, self.receive_frame())
            .await
            .map_err(|_| TransportError::Timeout)??
        {
            PeerFrame::Control(ControlMessage::TransferAccept(accept))
                if accept.transfer_id == transfer_id => {}
            PeerFrame::Control(ControlMessage::TransferReject(reject))
                if reject.transfer_id == transfer_id =>
            {
                return Err(TransportError::TransferRejected(reject.reason));
            }
            PeerFrame::Control(ControlMessage::ProtocolError(error)) => {
                return Err(TransportError::PeerProtocolError {
                    code: error.code,
                    message: error.message,
                });
            }
            _ => return Err(TransportError::UnexpectedMessage),
        }

        let mut file = File::open(path).await?;
        let mut remaining = file_size;
        let mut transferred = 0u64;
        let mut sequence = 0u64;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; MAX_FILE_CHUNK_SIZE];

        while remaining > 0 {
            let chunk_len = remaining.min(MAX_FILE_CHUNK_SIZE as u64) as usize;
            if file.read_exact(&mut buffer[..chunk_len]).await.is_err() {
                let _ = self
                    .send_control(&ControlMessage::TransferCancel(TransferCancel {
                        transfer_id,
                    }))
                    .await;
                return Err(TransportError::FileChanged);
            }

            hasher.update(&buffer[..chunk_len]);
            self.send_file_chunk(
                transfer_id,
                sequence,
                Bytes::copy_from_slice(&buffer[..chunk_len]),
            )
            .await?;

            transferred += chunk_len as u64;
            remaining -= chunk_len as u64;
            sequence = sequence
                .checked_add(1)
                .ok_or(TransportError::InvalidFrame)?;

            progress(TransferProgress {
                transfer_id,
                file_name: file_name.clone(),
                transferred,
                total: file_size,
            });
        }

        let actual_hash = *hasher.finalize().as_bytes();

        match timeout(TRANSFER_COMPLETION_TIMEOUT, self.receive_frame())
            .await
            .map_err(|_| TransportError::Timeout)??
        {
            PeerFrame::Control(ControlMessage::TransferComplete(complete))
                if complete.transfer_id == transfer_id
                    && complete.bytes_received == file_size
                    && complete.blake3_hash == expected_hash
                    && actual_hash == expected_hash =>
            {
                Ok(complete)
            }
            PeerFrame::Control(ControlMessage::TransferComplete(_)) => {
                Err(TransportError::FileChanged)
            }
            PeerFrame::Control(ControlMessage::ProtocolError(error)) => {
                if error.code == ProtocolErrorCode::IntegrityMismatch {
                    if actual_hash != expected_hash {
                        Err(TransportError::FileChanged)
                    } else {
                        Err(TransportError::IntegrityMismatch)
                    }
                } else {
                    Err(TransportError::PeerProtocolError {
                        code: error.code,
                        message: error.message,
                    })
                }
            }
            _ => Err(TransportError::UnexpectedMessage),
        }
    }

    /// Receive an already approved offer into a directory chosen by the user.
    ///
    /// The sender-provided name is sanitized, a temporary file is written,
    /// and BLAKE3 is checked before the completed file is made visible.
    /// Existing files are never overwritten.
    pub async fn receive_file<F>(
        &mut self,
        offer: &TransferOffer,
        destination_dir: impl AsRef<Path>,
        mut progress: F,
    ) -> Result<PathBuf, TransportError>
    where
        F: FnMut(TransferProgress),
    {
        if !self.pairing_confirmed {
            return Err(TransportError::PairingNotConfirmed);
        }

        validate_offer(offer)?;
        let directory = destination_dir.as_ref();
        if let Err(error) = fs::create_dir_all(directory).await {
            self.report_protocol_error(
                ProtocolErrorCode::InternalError,
                "destination folder is unavailable",
            )
            .await;
            return Err(TransportError::Io(error));
        }

        let file_name = sanitize_file_name(&offer.file_name);
        let temporary_path = directory.join(format!(".yutani-{}.part", Uuid::new_v4()));
        let mut temporary_file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)
            .await
        {
            Ok(file) => file,
            Err(error) => {
                self.report_protocol_error(
                    ProtocolErrorCode::InternalError,
                    "could not create a temporary file",
                )
                .await;
                return Err(TransportError::Io(error));
            }
        };

        let receive_result = receive_chunks(
            &mut self.frames,
            offer,
            &mut temporary_file,
            &mut progress,
        )
        .await;

        let received_hash = match receive_result {
            Ok(hash) => hash,
            Err(error) => {
                drop(temporary_file);
                let _ = fs::remove_file(&temporary_path).await;
                if !matches!(
                    &error,
                    TransportError::TransferCancelled | TransportError::Disconnected
                ) {
                    let (code, message) = match &error {
                        TransportError::InvalidFrame => (
                            ProtocolErrorCode::InvalidFrame,
                            "received an invalid data frame",
                        ),
                        TransportError::UnexpectedMessage => (
                            ProtocolErrorCode::InvalidMessage,
                            "received an unexpected message during file transfer",
                        ),
                        _ => (
                            ProtocolErrorCode::InternalError,
                            "file transfer could not be written",
                        ),
                    };
                    self.report_protocol_error(code, message).await;
                }
                return Err(error);
            }
        };

        if received_hash != offer.blake3_hash {
            drop(temporary_file);
            let _ = fs::remove_file(&temporary_path).await;
            self.report_protocol_error(
                ProtocolErrorCode::IntegrityMismatch,
                "received file did not match its BLAKE3 digest",
            )
            .await;
            return Err(TransportError::IntegrityMismatch);
        }

        if let Err(error) = temporary_file.flush().await {
            drop(temporary_file);
            let _ = fs::remove_file(&temporary_path).await;
            self.report_protocol_error(
                ProtocolErrorCode::InternalError,
                "could not flush the received file",
            )
            .await;
            return Err(TransportError::Io(error));
        }
        if let Err(error) = temporary_file.sync_all().await {
            drop(temporary_file);
            let _ = fs::remove_file(&temporary_path).await;
            self.report_protocol_error(
                ProtocolErrorCode::InternalError,
                "could not sync the received file",
            )
            .await;
            return Err(TransportError::Io(error));
        }
        drop(temporary_file);

        let final_path = match publish_without_overwrite(
            &temporary_path,
            directory,
            &file_name,
        )
        .await
        {
            Ok(path) => path,
            Err(error) => {
                let _ = fs::remove_file(&temporary_path).await;
                self.report_protocol_error(
                    ProtocolErrorCode::InternalError,
                    "could not publish the received file",
                )
                .await;
                return Err(error);
            }
        };

        self.send_control(&ControlMessage::TransferComplete(TransferComplete {
            transfer_id: offer.transfer_id,
            bytes_received: offer.file_size,
            blake3_hash: received_hash,
        }))
        .await?;

        Ok(final_path)
    }

    async fn report_protocol_error(
        &mut self,
        code: ProtocolErrorCode,
        message: &str,
    ) {
        let _ = self
            .send_control(&ControlMessage::ProtocolError(ProtocolError {
                code,
                message: message.to_owned(),
            }))
            .await;
    }

    async fn finish_handshake(
        identity: &Identity,
        preflight_certificate: Vec<u8>,
        tls: EstablishedTls,
        expected_peer: Option<ExpectedPeer>,
    ) -> Result<Self, TransportError> {
        let tls_certificate = tls.peer_certificate()?;
        if tls_certificate != preflight_certificate {
            return Err(TransportError::CertificateChanged);
        }

        let remote_fingerprint = certificate_fingerprint(&tls_certificate);
        let pairing_code = tls.pairing_code()?;
        let io = tls.into_io();
        let frames = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_WIRE_FRAME_SIZE)
            .new_framed(io);

        let mut connection = Self {
            frames,
            remote_identity: PeerIdentity {
                id: Uuid::nil(),
                name: String::new(),
                certificate_fingerprint: remote_fingerprint.clone(),
            },
            pairing_code,
            pairing_confirmed: false,
        };

        let remote = timeout(HANDSHAKE_TIMEOUT, async {
            connection
                .send_control(&ControlMessage::Handshake(Handshake {
                    protocol_version: PROTOCOL_VERSION,
                    device_id: identity.device_id(),
                    device_name: identity.device_name().to_owned(),
                    certificate_fingerprint: identity.fingerprint().to_owned(),
                }))
                .await?;

            match connection.receive_frame().await? {
                PeerFrame::Control(ControlMessage::Handshake(handshake)) => Ok(handshake),
                _ => Err(TransportError::UnexpectedMessage),
            }
        })
        .await
        .map_err(|_| TransportError::Timeout)??;

        if remote.protocol_version != PROTOCOL_VERSION {
            return Err(TransportError::UnsupportedProtocolVersion(
                remote.protocol_version,
            ));
        }
        if remote.device_id.is_nil()
            || remote.device_id == identity.device_id()
            || !valid_device_name(&remote.device_name)
            || remote.certificate_fingerprint != remote_fingerprint
        {
            return Err(TransportError::InvalidPeerIdentity);
        }
        if expected_peer.as_ref().is_some_and(|expected| {
            expected.id != remote.device_id
                || expected.certificate_fingerprint != remote_fingerprint
        }) {
            return Err(TransportError::FingerprintMismatch);
        }

        connection.remote_identity = PeerIdentity {
            id: remote.device_id,
            name: remote.device_name,
            certificate_fingerprint: remote_fingerprint,
        };

        Ok(connection)
    }

    async fn send_file_chunk(
        &mut self,
        transfer_id: Uuid,
        sequence: u64,
        data: Bytes,
    ) -> Result<(), TransportError> {
        if data.is_empty() || data.len() > MAX_FILE_CHUNK_SIZE {
            return Err(TransportError::InvalidFrame);
        }

        let mut frame = BytesMut::with_capacity(FILE_CHUNK_HEADER_SIZE + data.len());
        frame.put_u8(FILE_CHUNK_FRAME_KIND);
        frame.extend_from_slice(transfer_id.as_bytes());
        frame.put_u64(sequence);
        frame.put_u32(data.len() as u32);
        frame.extend_from_slice(&data);

        self.frames.send(frame.freeze()).await?;
        Ok(())
    }
}

fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn client_config(
    identity: &Identity,
    peer_certificate: &[u8],
) -> Result<ClientConfig, TransportError> {
    let provider = crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(
        peer_certificate.to_vec(),
    ))?;

    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![identity.certificate()],
            identity.private_key_der(),
        )?)
}

fn server_config(
    identity: &Identity,
    peer_certificate: &[u8],
) -> Result<ServerConfig, TransportError> {
    let provider = crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(
        peer_certificate.to_vec(),
    ))?;

    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|error| TransportError::Verifier(error.to_string()))?;

    Ok(ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![identity.certificate()],
            identity.private_key_der(),
        )?)
}

fn verify_expected_fingerprint(
    peer_certificate: &[u8],
    expected_peer: Option<&ExpectedPeer>,
) -> Result<(), TransportError> {
    if let Some(expected) = expected_peer {
        if certificate_fingerprint(peer_certificate) != expected.certificate_fingerprint {
            return Err(TransportError::FingerprintMismatch);
        }
    }

    Ok(())
}

fn certificate_fingerprint(certificate_der: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(certificate_der).to_hex())
}

fn valid_device_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 128
        && !name.chars().any(char::is_control)
}

async fn write_preface(
    socket: &mut TcpStream,
    certificate: &[u8],
) -> Result<(), TransportError> {
    if certificate.is_empty() || certificate.len() > MAX_CERTIFICATE_SIZE {
        return Err(TransportError::InvalidCertificateSize);
    }

    socket.write_all(PREFACE_MAGIC).await?;
    socket
        .write_all(&(certificate.len() as u32).to_be_bytes())
        .await?;
    socket.write_all(certificate).await?;
    Ok(())
}

async fn read_preface(socket: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    let mut magic = [0u8; PREFACE_MAGIC.len()];
    socket.read_exact(&mut magic).await?;
    if &magic != PREFACE_MAGIC {
        return Err(TransportError::InvalidPreface);
    }

    let mut length_bytes = [0u8; 4];
    socket.read_exact(&mut length_bytes).await?;
    let length = u32::from_be_bytes(length_bytes) as usize;

    if length == 0 || length > MAX_CERTIFICATE_SIZE {
        return Err(TransportError::InvalidCertificateSize);
    }

    let mut certificate = vec![0u8; length];
    socket.read_exact(&mut certificate).await?;
    Ok(certificate)
}

fn decode_frame(frame: BytesMut) -> Result<PeerFrame, TransportError> {
    if frame.is_empty() {
        return Err(TransportError::InvalidFrame);
    }

    match frame[0] {
        CONTROL_FRAME_KIND => {
            if frame.len() > MAX_CONTROL_MESSAGE_SIZE {
                return Err(TransportError::InvalidFrame);
            }

            let message: ControlMessage = serde_json::from_slice(&frame[1..])?;
            Ok(PeerFrame::Control(message))
        }
        FILE_CHUNK_FRAME_KIND => {
            if frame.len() < FILE_CHUNK_HEADER_SIZE {
                return Err(TransportError::InvalidFrame);
            }

            let transfer_id = Uuid::from_slice(&frame[1..17])
                .map_err(|_| TransportError::InvalidFrame)?;
            let sequence = u64::from_be_bytes(
                frame[17..25]
                    .try_into()
                    .map_err(|_| TransportError::InvalidFrame)?,
            );
            let payload_length = u32::from_be_bytes(
                frame[25..29]
                    .try_into()
                    .map_err(|_| TransportError::InvalidFrame)?,
            ) as usize;

            if payload_length == 0
                || payload_length > MAX_FILE_CHUNK_SIZE
                || frame.len() != FILE_CHUNK_HEADER_SIZE + payload_length
            {
                return Err(TransportError::InvalidFrame);
            }

            let data = Bytes::copy_from_slice(&frame[FILE_CHUNK_HEADER_SIZE..]);

            Ok(PeerFrame::FileChunk(FileChunk {
                transfer_id,
                sequence,
                data,
            }))
        }
        _ => Err(TransportError::InvalidFrame),
    }
}

fn validate_offer(offer: &TransferOffer) -> Result<(), TransportError> {
    if offer.transfer_id.is_nil()
        || offer.file_name.trim().is_empty()
        || offer.chunk_size == 0
        || offer.chunk_size as usize > MAX_FILE_CHUNK_SIZE
    {
        return Err(TransportError::InvalidOffer);
    }

    Ok(())
}

async fn hash_file(path: &Path) -> Result<(u64, [u8; 32]), TransportError> {
    let mut file = File::open(path).await?;
    let metadata = file.metadata().await?;
    if !metadata.is_file() {
        return Err(TransportError::InvalidOffer);
    }

    let initial_size = metadata.len();
    let mut buffer = vec![0u8; MAX_FILE_CHUNK_SIZE];
    let mut total = 0u64;
    let mut hasher = blake3::Hasher::new();

    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }

        total = total
            .checked_add(read as u64)
            .ok_or(TransportError::InvalidOffer)?;
        hasher.update(&buffer[..read]);
    }

    if total != initial_size {
        return Err(TransportError::FileChanged);
    }

    Ok((total, *hasher.finalize().as_bytes()))
}

async fn receive_chunks<F>(
    frames: &mut PeerFrames,
    offer: &TransferOffer,
    file: &mut File,
    progress: &mut F,
) -> Result<[u8; 32], TransportError>
where
    F: FnMut(TransferProgress),
{
    let mut received = 0u64;
    let mut expected_sequence = 0u64;
    let mut hasher = blake3::Hasher::new();

    while received < offer.file_size {
        let frame = timeout(TRANSFER_INACTIVITY_TIMEOUT, frames.next())
            .await
            .map_err(|_| TransportError::Timeout)?
            .ok_or(TransportError::Disconnected)??;

        match decode_frame(frame)? {
            PeerFrame::FileChunk(chunk) => {
                if chunk.transfer_id != offer.transfer_id
                    || chunk.sequence != expected_sequence
                    || chunk.data.len() > offer.chunk_size as usize
                {
                    return Err(TransportError::InvalidFrame);
                }

                let chunk_length = chunk.data.len() as u64;
                let next_received = received
                    .checked_add(chunk_length)
                    .ok_or(TransportError::InvalidFrame)?;

                if next_received > offer.file_size {
                    return Err(TransportError::InvalidFrame);
                }

                file.write_all(&chunk.data).await?;
                hasher.update(&chunk.data);
                received = next_received;
                expected_sequence = expected_sequence
                    .checked_add(1)
                    .ok_or(TransportError::InvalidFrame)?;

                progress(TransferProgress {
                    transfer_id: offer.transfer_id,
                    file_name: offer.file_name.clone(),
                    transferred: received,
                    total: offer.file_size,
                });
            }
            PeerFrame::Control(ControlMessage::TransferCancel(cancel))
                if cancel.transfer_id == offer.transfer_id =>
            {
                return Err(TransportError::TransferCancelled);
            }
            _ => return Err(TransportError::UnexpectedMessage),
        }
    }

    Ok(*hasher.finalize().as_bytes())
}

fn sanitize_file_name(input: &str) -> String {
    let base = input
        .rsplit(|character| character == '/' || character == '\\')
        .next()
        .unwrap_or_default();

    let mut safe = base
        .chars()
        .map(|character| {
            if character.is_control()
                || matches!(character, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            {
                '_'
            } else {
                character
            }
        })
        .collect::<String>();

    safe = safe.trim().trim_matches('.').to_owned();
    if safe.is_empty() || safe == "." || safe == ".." {
        safe = "received-file".to_owned();
    }

    let stem = safe.split('.').next().unwrap_or_default().to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5"
            | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5"
            | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    );

    if reserved {
        safe.insert(0, '_');
    }

    while safe.encode_utf16().count() > 240 {
        safe.pop();
    }
    if safe.is_empty() {
        safe = "received-file".to_owned();
    }

    safe
}

fn collision_name(original: &str, number: u32) -> String {
    if number == 0 {
        return original.to_owned();
    }

    let path = Path::new(original);
    let stem = path
        .file_stem()
        .and_then(|part| part.to_str())
        .unwrap_or("received-file");
    let extension = path.extension().and_then(|part| part.to_str());

    match extension {
        Some(extension) => format!("{stem} ({number}).{extension}"),
        None => format!("{stem} ({number})"),
    }
}

async fn publish_without_overwrite(
    temporary_path: &Path,
    directory: &Path,
    file_name: &str,
) -> Result<PathBuf, TransportError> {
    for number in 0..MAX_FILENAME_COLLISIONS {
        let candidate = directory.join(collision_name(file_name, number));

        match fs::hard_link(temporary_path, &candidate).await {
            Ok(()) => {
                let _ = fs::remove_file(temporary_path).await;
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(TransportError::Io(error)),
        }
    }

    Err(TransportError::TooManyNameCollisions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn file_chunk_frame_round_trips() -> Result<(), Box<dyn Error>> {
        let transfer_id = Uuid::new_v4();
        let data = Bytes::from_static(b"yutani file data");
        let mut frame = BytesMut::with_capacity(FILE_CHUNK_HEADER_SIZE + data.len());

        frame.put_u8(FILE_CHUNK_FRAME_KIND);
        frame.extend_from_slice(transfer_id.as_bytes());
        frame.put_u64(12);
        frame.put_u32(data.len() as u32);
        frame.extend_from_slice(&data);

        match decode_frame(frame)? {
            PeerFrame::FileChunk(chunk) => {
                assert_eq!(chunk.transfer_id, transfer_id);
                assert_eq!(chunk.sequence, 12);
                assert_eq!(chunk.data, data);
            }
            PeerFrame::Control(_) => return Err("expected a file chunk".into()),
        }

        Ok(())
    }

    #[test]
    fn malformed_file_chunk_is_rejected() {
        let mut frame = BytesMut::from(&[FILE_CHUNK_FRAME_KIND, 0, 1, 2][..]);
        assert!(matches!(
            decode_frame(frame.split()),
            Err(TransportError::InvalidFrame)
        ));
    }

    #[test]
    fn received_names_are_safe_on_common_platforms() {
        assert_eq!(sanitize_file_name("../../report.txt"), "report.txt");
        assert_eq!(sanitize_file_name(r"..\..\report.txt"), "report.txt");
        assert_eq!(sanitize_file_name("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_file_name("bad:name?.txt"), "bad_name_.txt");
        assert_eq!(sanitize_file_name("..."), "received-file");
    }

    #[test]
    fn collision_names_keep_the_extension() {
        assert_eq!(collision_name("report.txt", 0), "report.txt");
        assert_eq!(collision_name("report.txt", 1), "report (1).txt");
        assert_eq!(collision_name("archive", 2), "archive (2)");
    }

    #[tokio::test]
    async fn peers_exchange_tls_and_transfer_a_file() -> Result<(), Box<dyn Error>> {
        let client_dir = std::env::temp_dir().join(format!("yutani-client-{}", Uuid::new_v4()));
        let server_dir = std::env::temp_dir().join(format!("yutani-server-{}", Uuid::new_v4()));
        let source_dir = client_dir.join("source");
        let destination_dir = server_dir.join("received");
        fs::create_dir_all(&source_dir).await?;
        fs::create_dir_all(&destination_dir).await?;

        let client_identity = Identity::load_or_create(client_dir.join("identity"), "Client")?;
        let server_identity = Identity::load_or_create(server_dir.join("identity"), "Server")?;
        let expected_server = ExpectedPeer {
            id: server_identity.device_id(),
            certificate_fingerprint: server_identity.fingerprint().to_owned(),
        };

        let source = source_dir.join("sample.bin");
        let content = vec![0x5au8; MAX_FILE_CHUNK_SIZE + 317];
        fs::write(&source, &content).await?;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;

        let server = async {
            let (socket, _) = listener.accept().await?;
            PeerConnection::accept(socket, &server_identity, None).await
        };
        let client = PeerConnection::connect(
            address,
            &client_identity,
            Some(&expected_server),
        );

        let (client, server) = tokio::join!(client, server);
        let mut client = client?;
        let mut server = server?;

        assert_eq!(client.pairing_code(), server.pairing_code());
        assert_eq!(client.pairing_code().split_whitespace().count(), 3);
        assert!(client
            .pairing_code()
            .split_whitespace()
            .all(|word| word.bytes().all(|byte| byte.is_ascii_lowercase())));
        assert_eq!(client.remote_identity().id, server_identity.device_id());
        assert_eq!(server.remote_identity().id, client_identity.device_id());

        assert!(matches!(
            client.send_file(&source, |_| {}).await,
            Err(TransportError::PairingNotConfirmed)
        ));

        client.confirm_pairing();
        server.confirm_pairing();

        let send = client.send_file(&source, |_| {});
        let receive = async {
            let offer = server.receive_offer().await?;
            server.accept_transfer(offer.transfer_id).await?;
            server.receive_file(&offer, &destination_dir, |_| {}).await
        };

        let (sent, received) = tokio::join!(send, receive);
        let completion = sent?;
        let received_path = received?;

        assert_eq!(completion.bytes_received, content.len() as u64);
        assert_eq!(fs::read(&received_path).await?, content);

        fs::remove_dir_all(client_dir).await?;
        fs::remove_dir_all(server_dir).await?;
        Ok(())
    }
}
