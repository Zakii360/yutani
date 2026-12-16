//! Persistent device identity used by peer TLS connections.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ED25519,
};
use rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::protocol::DeviceId;

const IDENTITY_FILE: &str = "identity.json";
const IDENTITY_VERSION: u32 = 1;
const MAX_DEVICE_NAME_BYTES: usize = 128;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("identity storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("identity file is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("identity key could not be read or generated: {0}")]
    Key(#[from] rcgen::Error),
    #[error("identity certificate and private key are not a valid pair: {0}")]
    Tls(#[from] rustls::Error),
    #[error("device name must be 1 to 128 bytes and contain no control characters")]
    InvalidDeviceName,
    #[error("identity file version {0} is not supported")]
    UnsupportedVersion(u32),
    #[error("identity file is incomplete or contains invalid data")]
    InvalidIdentityFile,
}

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    version: u32,
    device_id: DeviceId,
    device_name: String,
    certificate_der: Vec<u8>,
    private_key_pem: String,
}

/// A device's long-lived identity.
///
/// The private key stays in memory as an rcgen keypair. It is not exposed by
/// Debug output or serialized anywhere except the private identity file.
pub struct Identity {
    device_id: DeviceId,
    device_name: String,
    certificate_der: Vec<u8>,
    key_pair: KeyPair,
    fingerprint: String,
}

impl Identity {
    /// Load the identity from a dedicated Yutani data directory, or create it.
    ///
    /// The directory is made private on Unix (0700), and the identity file is
    /// created with mode 0600. On Windows, the file inherits the directory's
    /// access-control list. Keep this directory private to the current user.
    ///
    /// The device name is used only when creating a new identity. Existing
    /// identities retain their stored name and ID.
    pub fn load_or_create(
        directory: impl AsRef<Path>,
        device_name: &str,
    ) -> Result<Self, IdentityError> {
        let directory = directory.as_ref();
        fs::create_dir_all(directory)?;

        #[cfg(unix)]
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;

        let path = directory.join(IDENTITY_FILE);

        match fs::read_to_string(&path) {
            Ok(contents) => {
                #[cfg(unix)]
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

                Self::from_json(&contents)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let identity = Self::generate(device_name)?;
                let stored = identity.to_stored();
                let encoded = serde_json::to_vec_pretty(&stored)?;

                match write_new_file(&path, &encoded) {
                    Ok(true) => Ok(identity),
                    Ok(false) => Self::load_existing(&path),
                    Err(error) => Err(IdentityError::Io(error)),
                }
            }
            Err(error) => Err(IdentityError::Io(error)),
        }
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// Returns a BLAKE3 digest of the DER certificate, prefixed with "blake3:".
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    pub fn certificate(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.certificate_der.clone())
    }

    /// Build a Rustls certified key using the chosen crypto provider.
    ///
    /// Rustls checks that the private key matches the public key in the
    /// certificate before returning the CertifiedKey.
    pub fn certified_key(
        &self,
        provider: &CryptoProvider,
    ) -> Result<CertifiedKey, IdentityError> {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pair.serialize_der()));
        Ok(CertifiedKey::from_der(
            vec![self.certificate()],
            key,
            provider,
        )?)
    }

    fn load_existing(path: &Path) -> Result<Self, IdentityError> {
        let contents = fs::read_to_string(path)?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Self::from_json(&contents)
    }

    fn from_json(contents: &str) -> Result<Self, IdentityError> {
        let stored: StoredIdentity = serde_json::from_str(contents)?;

        if stored.version != IDENTITY_VERSION {
            return Err(IdentityError::UnsupportedVersion(stored.version));
        }
        if !valid_device_name(&stored.device_name) || stored.certificate_der.is_empty() {
            return Err(IdentityError::InvalidIdentityFile);
        }

        let key_pair = KeyPair::from_pem(&stored.private_key_pem)?;
        if key_pair.algorithm() != &PKCS_ED25519 {
            return Err(IdentityError::InvalidIdentityFile);
        }

        let identity = Self {
            device_id: stored.device_id,
            device_name: stored.device_name,
            fingerprint: certificate_fingerprint(&stored.certificate_der),
            certificate_der: stored.certificate_der,
            key_pair,
        };

        // Refuse damaged files and certificates that do not belong to this key.
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        identity.certified_key(&provider)?;

        Ok(identity)
    }

    fn generate(device_name: &str) -> Result<Self, IdentityError> {
        if !valid_device_name(device_name) {
            return Err(IdentityError::InvalidDeviceName);
        }

        let key_pair = KeyPair::generate_for(&PKCS_ED25519)?;
        let mut params = CertificateParams::new(vec!["localhost".to_owned()])?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];

        let certificate = params.self_signed(&key_pair)?;
        let certificate_der = certificate.der().as_ref().to_vec();

        let identity = Self {
            device_id: Uuid::new_v4(),
            device_name: device_name.trim().to_owned(),
            fingerprint: certificate_fingerprint(&certificate_der),
            certificate_der,
            key_pair,
        };

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        identity.certified_key(&provider)?;

        Ok(identity)
    }

    fn to_stored(&self) -> StoredIdentity {
        StoredIdentity {
            version: IDENTITY_VERSION,
            device_id: self.device_id,
            device_name: self.device_name.clone(),
            certificate_der: self.certificate_der.clone(),
            private_key_pem: self.key_pair.serialize_pem(),
        }
    }

    fn from_parts_for_test(
        device_id: DeviceId,
        device_name: String,
        certificate_der: Vec<u8>,
        key_pair: KeyPair,
    ) -> Self {
        Self {
            device_id,
            device_name,
            fingerprint: certificate_fingerprint(&certificate_der),
            certificate_der,
            key_pair,
        }
    }
}

fn write_new_file(path: &Path, contents: &[u8]) -> std::io::Result<bool> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    options.mode(0o600);

    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };

    if let Err(error) = file.write_all(contents).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }

    Ok(true)
}

fn valid_device_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_DEVICE_NAME_BYTES
        && !trimmed.chars().any(char::is_control)
}

fn certificate_fingerprint(certificate_der: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(certificate_der).to_hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_survives_reload() -> Result<(), Box<dyn std::error::Error>> {
        let directory = std::env::temp_dir().join(format!("yutani-{}", Uuid::new_v4()));

        let first = Identity::load_or_create(&directory, "Test computer")?;
        let id = first.device_id();
        let fingerprint = first.fingerprint().to_owned();
        drop(first);

        let second = Identity::load_or_create(&directory, "A different name")?;
        assert_eq!(second.device_id(), id);
        assert_eq!(second.device_name(), "Test computer");
        assert_eq!(second.fingerprint(), fingerprint);

        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn invalid_device_names_are_rejected() {
        assert!(!valid_device_name(""));
        assert!(!valid_device_name("   "));
        assert!(!valid_device_name("bad\nname"));
        assert!(!valid_device_name(&"x".repeat(MAX_DEVICE_NAME_BYTES + 1)));
        assert!(valid_device_name("Workstation"));
    }

    #[test]
    fn fingerprint_has_an_algorithm_label_and_full_digest() {
        let fingerprint = certificate_fingerprint(b"test certificate");
        let digest = fingerprint.strip_prefix("blake3:");

        assert!(digest.is_some_and(|value| value.len() == 64));
    }

    #[cfg(unix)]
    #[test]
    fn identity_storage_is_private_on_unix() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!("yutani-{}", Uuid::new_v4()));
        let _identity = Identity::load_or_create(&directory, "Test computer")?;
        let directory_mode = fs::metadata(&directory)?.permissions().mode() & 0o777;
        let file_mode = fs::metadata(directory.join(IDENTITY_FILE))?
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(directory_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
