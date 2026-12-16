//! Yutani's versioned peer wire protocol and local UI event contract.
//!
//! A TLS peer connection carries length-delimited frames. The four-byte
//! big-endian length prefix is supplied by tokio_util's LengthDelimitedCodec.
//! The frame body begins with one byte identifying the frame kind:
//!
//! - 0x01: UTF-8 JSON encoding of ControlMessage
//! - 0x02: binary FileChunk frame
//!
//! FileChunk bodies are encoded as:
//!
//! | Field | Width | Encoding |
//! |---|---:|---|
//! | frame kind | 1 byte | 0x02 |
//! | transfer ID | 16 bytes | UUID bytes |
//! | sequence | 8 bytes | unsigned big-endian |
//! | payload length | 4 bytes | unsigned big-endian |
//! | payload | variable | raw file bytes |
//!
//! Sequence numbers start at zero. The receiver rejects non-contiguous
//! sequences, mismatched transfer IDs, oversized chunks, and bytes beyond
//! the size declared in TransferOffer.

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type DeviceId = Uuid;
pub type TransferId = Uuid;

pub const PROTOCOL_VERSION: u16 = 1;
pub const DEFAULT_WEB_PORT: u16 = 7700;
pub const DEFAULT_TRANSFER_PORT: u16 = 7701;

pub const CONTROL_FRAME_KIND: u8 = 0x01;
pub const FILE_CHUNK_FRAME_KIND: u8 = 0x02;

pub const MAX_CONTROL_MESSAGE_SIZE: usize = 64 * 1024;
pub const MAX_FILE_CHUNK_SIZE: usize = 1024 * 1024;

pub const FILE_CHUNK_HEADER_SIZE: usize = 1 + 16 + 8 + 4;
pub const MAX_FILE_CHUNK_FRAME_SIZE: usize =
    FILE_CHUNK_HEADER_SIZE + MAX_FILE_CHUNK_SIZE;
pub const MAX_WIRE_FRAME_SIZE: usize =
    if MAX_FILE_CHUNK_FRAME_SIZE > MAX_CONTROL_MESSAGE_SIZE + 1 {
        MAX_FILE_CHUNK_FRAME_SIZE
    } else {
        MAX_CONTROL_MESSAGE_SIZE + 1
    };

/// A device discovered through the Yutani DNS-SD service.
///
/// The fingerprint is an informational certificate digest from discovery.
/// It is not trusted as authentication until the TLS peer identity is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: DeviceId,
    pub name: String,
    pub addresses: Vec<String>,
    pub port: u16,
    pub fingerprint: String,
}

/// Identity asserted inside the authenticated TLS session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerIdentity {
    pub id: DeviceId,
    pub name: String,
    pub certificate_fingerprint: String,
}

/// Exchanged in both directions immediately after the TLS handshake.
///
/// The device ID and name must be bound to the certificate identity. Values
/// received from mDNS alone must never be treated as authenticated identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handshake {
    pub protocol_version: u16,
    pub device_id: DeviceId,
    pub device_name: String,
    pub certificate_fingerprint: String,
}

/// Metadata for one file. The filename is a display name, never a destination
/// path. Receivers must sanitize it and choose the destination directory locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOffer {
    pub transfer_id: TransferId,
    pub file_name: String,
    pub file_size: u64,
    pub blake3_hash: [u8; 32],
    pub chunk_size: u32,
}

/// Sent by the receiver only after the user explicitly approves the offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAccept {
    pub transfer_id: TransferId,
}

/// Sent when the user declines an offer or the offer cannot be accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferReject {
    pub transfer_id: TransferId,
    pub reason: TransferRejectReason,
}

/// Allows either peer to stop a transfer that has already been accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCancel {
    pub transfer_id: TransferId,
}

/// Receiver-to-sender acknowledgement. Sent only after the receiver has
/// received exactly file_size bytes and verified the BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferComplete {
    pub transfer_id: TransferId,
    pub bytes_received: u64,
    pub blake3_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferRejectReason {
    Declined,
    Busy,
    InsufficientSpace,
    Unsupported,
    InvalidOffer,
    StorageUnavailable,
}

/// Protocol-level failure that is not a user rejection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolError {
    pub code: ProtocolErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolErrorCode {
    UnsupportedVersion,
    InvalidMessage,
    InvalidFrame,
    InvalidSequence,
    TransferNotFound,
    TransferSizeExceeded,
    IntegrityMismatch,
    InternalError,
}

/// JSON control plane. Each value is sent in a frame whose first body byte is
/// CONTROL_FRAME_KIND, followed by the serialized JSON bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum ControlMessage {
    Handshake(Handshake),
    TransferOffer(TransferOffer),
    TransferAccept(TransferAccept),
    TransferReject(TransferReject),
    TransferCancel(TransferCancel),
    TransferComplete(TransferComplete),
    ProtocolError(ProtocolError),
}

/// One raw binary file-data frame. The TLS connection's length-delimited
/// codec supplies the outer four-byte frame length and this type supplies
/// the inner binary header and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChunk {
    pub transfer_id: TransferId,
    pub sequence: u64,
    pub data: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: TransferId,
    pub file_name: String,
    pub transferred: u64,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    WaitingForApproval,
    Accepted,
    Transferring,
    Verifying,
    Completed,
    Rejected,
    Failed,
    Cancelled,
}

/// Events published by the shared engine to CLI consumers and WebSocket
/// subscribers. Events are notifications; the core state remains authoritative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum YutaniEvent {
    DeviceDiscovered(DeviceInfo),
    DeviceLost(DeviceId),
    ReceiveModeChanged {
        enabled: bool,
    },
    IncomingPairingRequest {
        request_id: Uuid,
        peer: PeerIdentity,
        sas: String,
    },
    IncomingPairingRequest {
        request_id: Uuid,
        peer: PeerIdentity,
        sas: String,
    },
    IncomingTransfer {
        peer: PeerIdentity,
        sas: String,
        offer: TransferOffer,
    },
    TransferStatusChanged {
        transfer_id: TransferId,
        status: TransferStatus,
    },
    OutgoingPairingRequest {
        request_id: Uuid,
        peer: PeerIdentity,
        sas: String,
        file_name: String,
        file_size: u64,
    },
    TransferProgress(TransferProgress),
    TransferFinished {
        transfer_id: TransferId,
        file_name: String,
        destination: String,
    },
    TransferFailed {
        transfer_id: TransferId,
        reason: String,
    },
}

/// Commands accepted from the local Web UI. CLI commands call the same core
/// operations directly rather than routing through the WebSocket layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum UiCommand {
    SetReceiveMode {
        enabled: bool,
    },
    AcceptTransfer {
        transfer_id: TransferId,
    },
    RejectTransfer {
        transfer_id: TransferId,
    },
    CancelTransfer {
        transfer_id: TransferId,
    },
    ConfirmOutgoing {
        request_id: Uuid,
        approved: bool,
    },
    ConfirmIncomingPeer {
        request_id: Uuid,
        approved: bool,
    },
}
