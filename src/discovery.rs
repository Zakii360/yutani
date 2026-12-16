//! Local-network discovery and receive-mode advertising.

use std::{collections::HashMap, time::Duration};

use mdns_sd::{
    Receiver, ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo, UnregisterStatus,
};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    identity::Identity,
    protocol::{DeviceId, DeviceInfo, PROTOCOL_VERSION},
};

pub const SERVICE_TYPE: &str = "_yutani._tcp.local.";

const TXT_VERSION: &str = "v";
const TXT_DEVICE_ID: &str = "id";
const TXT_DEVICE_NAME: &str = "name";
const TXT_FINGERPRINT: &str = "fp";

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("mDNS error: {0}")]
    Mdns(#[from] mdns_sd::Error),
    #[error("discovery has not been started")]
    NotBrowsing,
    #[error("the mDNS event channel closed")]
    ChannelClosed,
    #[error("receive mode must be enabled before advertising this device")]
    ReceiveModeDisabled,
    #[error("this device is already advertising")]
    AlreadyAdvertising,
    #[error("the peer transfer port cannot be zero")]
    InvalidPort,
    #[error("the identity supplied to discovery does not match this device")]
    IdentityMismatch,
    #[error("timed out waiting for mDNS to unregister the service")]
    UnregisterTimeout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    DeviceFound(DeviceInfo),
    DeviceLost(DeviceId),
}

/// Owns one mDNS daemon for this process.
///
/// Browsing is passive. Creating a Discovery instance and calling
/// start_browsing() never publishes a service. Advertising is a separate
/// operation and requires the caller to explicitly pass receive_enabled=true.
pub struct Discovery {
    daemon: ServiceDaemon,
    local_device_id: DeviceId,
    browser: Option<Receiver<ServiceEvent>>,
    known_services: HashMap<String, DeviceId>,
    advertised_service: Option<String>,
}

impl Discovery {
    pub fn new(local_device_id: DeviceId) -> Result<Self, DiscoveryError> {
        Ok(Self {
            daemon: ServiceDaemon::new()?,
            local_device_id,
            browser: None,
            known_services: HashMap::new(),
            advertised_service: None,
        })
    }

    /// Start looking for other Yutani receivers on the local network.
    ///
    /// This does not advertise this device.
    pub fn start_browsing(&mut self) -> Result<(), DiscoveryError> {
        if self.browser.is_none() {
            self.browser = Some(self.daemon.browse(SERVICE_TYPE)?);
        }
        Ok(())
    }

    /// Wait for the next usable device discovery or removal event.
    pub async fn next_event(&mut self) -> Result<DiscoveryEvent, DiscoveryError> {
        loop {
            let event = {
                let receiver = self.browser.as_ref().ok_or(DiscoveryError::NotBrowsing)?;
                receiver
                    .recv_async()
                    .await
                    .map_err(|_| DiscoveryError::ChannelClosed)?
            };

            match event {
                ServiceEvent::ServiceResolved(service) => {
                    if let Some(device) = parse_service(&service, self.local_device_id) {
                        self.known_services
                            .insert(service.fullname.to_ascii_lowercase(), device.id);
                        return Ok(DiscoveryEvent::DeviceFound(device));
                    }
                }
                ServiceEvent::ServiceRemoved(_, fullname) => {
                    if let Some(id) = self.known_services.remove(&fullname.to_ascii_lowercase()) {
                        return Ok(DiscoveryEvent::DeviceLost(id));
                    }
                }
                _ => {}
            }
        }
    }

    /// Advertise the peer listener after it has been bound and receive mode
    /// has been explicitly enabled by the application state owner.
    pub fn advertise(
        &mut self,
        identity: &Identity,
        transfer_port: u16,
        receive_enabled: bool,
    ) -> Result<(), DiscoveryError> {
        if !receive_enabled {
            return Err(DiscoveryError::ReceiveModeDisabled);
        }
        if self.advertised_service.is_some() {
            return Err(DiscoveryError::AlreadyAdvertising);
        }
        if transfer_port == 0 {
            return Err(DiscoveryError::InvalidPort);
        }
        if identity.device_id() != self.local_device_id {
            return Err(DiscoveryError::IdentityMismatch);
        }

        let id = identity.device_id();
        let instance_name = format!("yutani-{}", id.simple());
        let host_name = format!("yutani-{}.local.", id.simple());
        let properties = [
            (TXT_VERSION, PROTOCOL_VERSION.to_string()),
            (TXT_DEVICE_ID, id.to_string()),
            (TXT_DEVICE_NAME, identity.device_name().to_owned()),
            (TXT_FINGERPRINT, identity.fingerprint().to_owned()),
        ];

        let service = ServiceInfo::new(
            SERVICE_TYPE,
            &instance_name,
            &host_name,
            "",
            transfer_port,
            properties.as_slice(),
        )?
        .enable_addr_auto();

        let fullname = service.get_fullname().to_owned();
        self.daemon.register(service)?;
        self.advertised_service = Some(fullname);

        Ok(())
    }

    /// Stop advertising and wait for the daemon to acknowledge removal.
    pub async fn stop_advertising(&mut self) -> Result<(), DiscoveryError> {
        let Some(fullname) = self.advertised_service.as_deref() else {
            return Ok(());
        };

        let receiver = self.daemon.unregister(fullname)?;
        let status = tokio::time::timeout(Duration::from_secs(2), receiver.recv_async())
            .await
            .map_err(|_| DiscoveryError::UnregisterTimeout)?
            .map_err(|_| DiscoveryError::ChannelClosed)?;

        match status {
            UnregisterStatus::OK | UnregisterStatus::NotFound => {
                self.advertised_service = None;
                Ok(())
            }
        }
    }

    pub fn stop_browsing(&mut self) -> Result<(), DiscoveryError> {
        if self.browser.is_some() {
            self.daemon.stop_browse(SERVICE_TYPE)?;
            self.browser = None;
            self.known_services.clear();
        }
        Ok(())
    }

    pub fn is_advertising(&self) -> bool {
        self.advertised_service.is_some()
    }
}

fn parse_service(service: &ResolvedService, local_device_id: DeviceId) -> Option<DeviceInfo> {
    if !service.is_valid() || service.ty_domain != SERVICE_TYPE || service.port == 0 {
        return None;
    }

    let version = service.get_property_val_str(TXT_VERSION)?.parse::<u16>().ok()?;
    if version != PROTOCOL_VERSION {
        return None;
    }

    let id = Uuid::parse_str(service.get_property_val_str(TXT_DEVICE_ID)?).ok()?;
    if id == local_device_id {
        return None;
    }

    let name = service.get_property_val_str(TXT_DEVICE_NAME)?;
    if !valid_discovered_name(name) {
        return None;
    }

    let fingerprint = service.get_property_val_str(TXT_FINGERPRINT)?;
    if !valid_fingerprint(fingerprint) {
        return None;
    }

    let mut addresses = service
        .addresses
        .iter()
        .filter(|address| {
            let ip = address.to_ip_addr();
            !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
        })
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    addresses.sort();
    addresses.dedup();

    if addresses.is_empty() {
        return None;
    }

    Some(DeviceInfo {
        id,
        name: name.to_owned(),
        addresses,
        port: service.port,
        fingerprint: fingerprint.to_owned(),
    })
}

fn valid_discovered_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 128
        && !name.chars().any(char::is_control)
}

fn valid_fingerprint(fingerprint: &str) -> bool {
    fingerprint.strip_prefix("blake3:").is_some_and(|digest| {
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_must_be_a_full_blake3_digest() {
        assert!(valid_fingerprint(&format!("blake3:{}", "a".repeat(64))));
        assert!(!valid_fingerprint("blake3:short"));
        assert!(!valid_fingerprint(&format!("sha256:{}", "a".repeat(64))));
        assert!(!valid_fingerprint(&format!("blake3:{}", "z".repeat(64))));
    }

    #[test]
    fn discovered_names_are_bounded_and_readable() {
        assert!(valid_discovered_name("Office desktop"));
        assert!(!valid_discovered_name(""));
        assert!(!valid_discovered_name("bad\nname"));
        assert!(!valid_discovered_name(&"x".repeat(129)));
    }

    #[test]
    fn resolved_service_metadata_becomes_a_peer() -> Result<(), Box<dyn std::error::Error>> {
        let local_id = Uuid::new_v4();
        let peer_id = Uuid::new_v4();
        let properties = [
            (TXT_VERSION, PROTOCOL_VERSION.to_string()),
            (TXT_DEVICE_ID, peer_id.to_string()),
            (TXT_DEVICE_NAME, "Office desktop".to_owned()),
            (TXT_FINGERPRINT, format!("blake3:{}", "a".repeat(64))),
        ];
        let service = ServiceInfo::new(
            SERVICE_TYPE,
            "yutani-test",
            "yutani-test.local.",
            "192.168.1.25",
            7701,
            properties.as_slice(),
        )?
        .as_resolved_service();

        let device = parse_service(&service, local_id).ok_or("service should be valid")?;
        assert_eq!(device.id, peer_id);
        assert_eq!(device.name, "Office desktop");
        assert_eq!(device.port, 7701);
        assert_eq!(device.addresses, vec!["192.168.1.25".to_owned()]);

        assert!(parse_service(&service, peer_id).is_none());
        Ok(())
    }
}
