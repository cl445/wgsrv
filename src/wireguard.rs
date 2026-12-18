use crate::Result;
use crate::config::Peer;
use wireguard_control::{Key, PeerConfigBuilder};

pub trait WireGuard: Sync {
    fn set_peer(&self, interface: &str, peer: &Peer, replacing: Option<&Key>) -> Result<()>;
    fn remove_peer(&self, interface: &str, public_key: &Key) -> Result<()>;
}

pub fn peer_config(peer: &Peer) -> PeerConfigBuilder {
    let config = PeerConfigBuilder::new(&peer.public_key)
        .replace_allowed_ips()
        .add_allowed_ip(peer.ipv4.into(), 32)
        .add_allowed_ip(peer.ipv6.into(), 128);
    match &peer.preshared_key {
        Some(key) => config.set_preshared_key(key.clone()),
        None => config,
    }
}

#[cfg(target_os = "linux")]
pub use kernel::{Kernel, configure_device};

#[cfg(target_os = "linux")]
mod kernel {
    use super::*;
    use crate::config::Network;
    use wireguard_control::{Backend, DeviceUpdate, InterfaceName};

    pub struct Kernel;

    fn interface_name(interface: &str) -> Result<InterfaceName> {
        interface
            .parse()
            .map_err(|e| format!("Invalid interface name {}: {:?}", interface, e).into())
    }

    impl WireGuard for Kernel {
        fn set_peer(&self, interface: &str, peer: &Peer, replacing: Option<&Key>) -> Result<()> {
            let update = DeviceUpdate::new().add_peer(peer_config(peer));
            let update = match replacing {
                Some(old) if *old != peer.public_key => update.remove_peer_by_key(old),
                _ => update,
            };
            update.apply(&interface_name(interface)?, Backend::Kernel)?;
            Ok(())
        }

        fn remove_peer(&self, interface: &str, public_key: &Key) -> Result<()> {
            DeviceUpdate::new()
                .remove_peer_by_key(public_key)
                .apply(&interface_name(interface)?, Backend::Kernel)?;
            Ok(())
        }
    }

    pub fn configure_device(interface: &str, network: &Network) -> Result<()> {
        let update = DeviceUpdate::new()
            .set_private_key(network.private_key.clone())
            .set_public_key(network.public_key())
            .set_listen_port(network.port)
            .replace_peers();
        network
            .peers
            .values()
            .fold(update, |update, peer| update.add_peer(peer_config(peer)))
            .apply(&interface_name(interface)?, Backend::Kernel)?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct Fake {
        pub peers: Mutex<BTreeMap<String, Peer>>,
        pub failing_adds: Mutex<usize>,
    }

    impl Fake {
        pub fn preshared_key_of(&self, public_key: &Key) -> Option<Key> {
            self.peers.lock().unwrap()[&public_key.to_base64()]
                .preshared_key
                .clone()
        }

        pub fn contains(&self, public_key: &Key) -> bool {
            self.peers
                .lock()
                .unwrap()
                .contains_key(&public_key.to_base64())
        }

        pub fn len(&self) -> usize {
            self.peers.lock().unwrap().len()
        }

        pub fn failing() -> Self {
            let fake = Self::default();
            *fake.failing_adds.lock().unwrap() = 1;
            fake
        }
    }

    impl WireGuard for Fake {
        fn set_peer(&self, _interface: &str, peer: &Peer, replacing: Option<&Key>) -> Result<()> {
            let mut failing_adds = self.failing_adds.lock().unwrap();
            if *failing_adds > 0 {
                *failing_adds -= 1;
                return Err("kernel refused peer".into());
            }
            let mut peers = self.peers.lock().unwrap();
            peers.insert(peer.public_key.to_base64(), peer.clone());
            if let Some(old) = replacing.filter(|old| **old != peer.public_key) {
                peers.remove(&old.to_base64());
            }
            Ok(())
        }

        fn remove_peer(&self, _interface: &str, public_key: &Key) -> Result<()> {
            self.peers.lock().unwrap().remove(&public_key.to_base64());
            Ok(())
        }
    }
}
