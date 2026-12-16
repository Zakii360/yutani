//! Persistent trust-on-first-use pins for remote Yutani devices.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::protocol::{DeviceId, PeerIdentity};

const STORE_FILE: &str = "known_peers.json";
const STORE_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum PeerStoreError {
    #[error("peer trust storage failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("peer trust file is invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("peer trust file version {0} is not supported")]
    UnsupportedVersion(u32),
    #[error("peer trust file contains invalid data")]
    InvalidStore,
    #[error("device {device_id} changed its TLS identity; expected {expected}, received {presented}")]
    KeyChanged {
        device_id: DeviceId,
        expected: String,
        presented: String,
    },
    #[error("peer identity is invalid")]
    InvalidPeer,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedPeer {
    pub device_id: DeviceId,
    pub device_name: String,
    pub certificate_fingerprint: String,
    pub first_seen: u64,
    pub last_seen: u64,
}

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    peers: BTreeMap<DeviceId, TrustedPeer>,
}

/// A local TOFU store. Entries are created only after the user confirms the
/// pairing code shown by both devices.
pub struct PeerStore {
    path: PathBuf,
    peers: BTreeMap<DeviceId, TrustedPeer>,
}

impl PeerStore {
    pub fn load(directory: impl AsRef<Path>) -> Result<Self, PeerStoreError> {
        let directory = directory.as_ref();
        fs::create_dir_all(directory)?;

        #[cfg(unix)]
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;

        let path = directory.join(STORE_FILE);
        let peers = match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(PeerStoreError::InvalidStore);
                }

                #[cfg(unix)]
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

                let contents = fs::read_to_string(&path)?;
                let stored: StoreFile = serde_json::from_str(&contents)?;
                if stored.version != STORE_VERSION {
                    return Err(PeerStoreError::UnsupportedVersion(stored.version));
                }

                for (device_id, peer) in &stored.peers {
                    if *device_id != peer.device_id || !valid_peer(peer) {
                        return Err(PeerStoreError::InvalidStore);
                    }
                }

                stored.peers
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(PeerStoreError::Io(error)),
        };

        Ok(Self { path, peers })
    }

    /// Returns true when this device ID has already been pinned to this key.
    /// A changed key is always an error and is never silently accepted.
    pub fn verify(&self, peer: &PeerIdentity) -> Result<bool, PeerStoreError> {
        if !valid_identity(peer) {
            return Err(PeerStoreError::InvalidPeer);
        }

        let Some(pinned) = self.peers.get(&peer.id) else {
            return Ok(false);
        };

        if pinned.certificate_fingerprint != peer.certificate_fingerprint {
            return Err(PeerStoreError::KeyChanged {
                device_id: peer.id,
                expected: pinned.certificate_fingerprint.clone(),
                presented: peer.certificate_fingerprint.clone(),
            });
        }

        Ok(true)
    }

    /// Save a new key after successful user verification, or update last_seen
    /// when the already-pinned key is presented again.
    pub fn pin(&mut self, peer: &PeerIdentity) -> Result<(), PeerStoreError> {
        self.verify(peer)?;

        let now = unix_time();
        let entry = match self.peers.get(&peer.id) {
            Some(existing) => TrustedPeer {
                device_id: peer.id,
                device_name: peer.name.clone(),
                certificate_fingerprint: peer.certificate_fingerprint.clone(),
                first_seen: existing.first_seen,
                last_seen: now,
            },
            None => TrustedPeer {
                device_id: peer.id,
                device_name: peer.name.clone(),
                certificate_fingerprint: peer.certificate_fingerprint.clone(),
                first_seen: now,
                last_seen: now,
            },
        };

        self.peers.insert(peer.id, entry);
        self.save()
    }

    pub fn get(&self, device_id: DeviceId) -> Option<&TrustedPeer> {
        self.peers.get(&device_id)
    }

    pub fn peers(&self) -> impl Iterator<Item = &TrustedPeer> {
        self.peers.values()
    }

    fn save(&self) -> Result<(), PeerStoreError> {
        let stored = StoreFile {
            version: STORE_VERSION,
            peers: self.peers.clone(),
        };
        let encoded = serde_json::to_vec_pretty(&stored)?;
        let temporary_path = self.path.with_file_name(format!(
            ".{STORE_FILE}.{}.tmp",
            Uuid::new_v4()
        ));

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        options.mode(0o600);

        let mut file = options.open(&temporary_path)?;
        let write_result = (|| -> Result<(), std::io::Error> {
            file.write_all(&encoded)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary_path, &self.path)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }

        write_result.map_err(PeerStoreError::Io)
    }
}

fn valid_identity(peer: &PeerIdentity) -> bool {
    !peer.id.is_nil()
        && !peer.name.trim().is_empty()
        && peer.name.len() <= 128
        && !peer.name.chars().any(char::is_control)
        && valid_fingerprint(&peer.certificate_fingerprint)
}

fn valid_peer(peer: &TrustedPeer) -> bool {
    !peer.device_id.is_nil()
        && !peer.device_name.trim().is_empty()
        && peer.device_name.len() <= 128
        && !peer.device_name.chars().any(char::is_control)
        && valid_fingerprint(&peer.certificate_fingerprint)
}

fn valid_fingerprint(fingerprint: &str) -> bool {
    fingerprint
        .strip_prefix("blake3:")
        .is_some_and(|value| {
            value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    fn test_peer(id: DeviceId, suffix: &str) -> PeerIdentity {
        PeerIdentity {
            id,
            name: "Test device".to_owned(),
            certificate_fingerprint: format!("blake3:{}", suffix.repeat(64)),
        }
    }

    #[test]
    fn pin_survives_reload_and_detects_changed_key() -> Result<(), Box<dyn Error>> {
        let directory = std::env::temp_dir().join(format!("yutani-peers-{}", Uuid::new_v4()));
        let id = Uuid::new_v4();
        let peer = test_peer(id, "a");
        let changed = test_peer(id, "b");

        let mut store = PeerStore::load(&directory)?;
        assert!(!store.verify(&peer)?);
        store.pin(&peer)?;

        let loaded = PeerStore::load(&directory)?;
        assert!(loaded.verify(&peer)?);
        assert!(matches!(
            loaded.verify(&changed),
            Err(PeerStoreError::KeyChanged { .. })
        ));

        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn unpinned_devices_are_not_trusted() -> Result<(), Box<dyn Error>> {
        let directory = std::env::temp_dir().join(format!("yutani-peers-{}", Uuid::new_v4()));
        let store = PeerStore::load(&directory)?;
        assert!(!store.verify(&test_peer(Uuid::new_v4(), "c"))?);
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn trust_file_uses_private_permissions() -> Result<(), Box<dyn Error>> {
        let directory = std::env::temp_dir().join(format!("yutani-peers-{}", Uuid::new_v4()));
        let mut store = PeerStore::load(&directory)?;
        store.pin(&test_peer(Uuid::new_v4(), "d"))?;

        let directory_mode = fs::metadata(&directory)?.permissions().mode() & 0o777;
        let file_mode = fs::metadata(directory.join(STORE_FILE))?.permissions().mode() & 0o777;
        assert_eq!(directory_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
