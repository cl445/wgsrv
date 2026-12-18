use crate::Result;
use crate::config::Peer;
use wireguard_control::{Key, PeerConfigBuilder};

pub trait WireGuard: Sync {
    fn add_peer(&self, interface: &str, peer: &Peer) -> Result<()>;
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
        fn add_peer(&self, interface: &str, peer: &Peer) -> Result<()> {
            DeviceUpdate::new()
                .add_peer(peer_config(peer))
                .apply(&interface_name(interface)?, Backend::Kernel)?;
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
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    pub struct Fake {
        pub peers: Mutex<BTreeMap<String, Peer>>,
        pub fail_add: AtomicBool,
    }

    impl Fake {
        pub fn preshared_key_of(&self, public_key: &Key) -> Option<Key> {
            self.peers.lock().unwrap()[&public_key.to_base64()]
                .preshared_key
                .clone()
        }

        pub fn len(&self) -> usize {
            self.peers.lock().unwrap().len()
        }

        pub fn failing() -> Self {
            let fake = Self::default();
            fake.fail_add.store(true, Ordering::SeqCst);
            fake
        }
    }

    impl WireGuard for Fake {
        fn add_peer(&self, _interface: &str, peer: &Peer) -> Result<()> {
            if self.fail_add.load(Ordering::SeqCst) {
                return Err("kernel refused peer".into());
            }
            self.peers
                .lock()
                .unwrap()
                .insert(peer.public_key.to_base64(), peer.clone());
            Ok(())
        }

        fn remove_peer(&self, _interface: &str, public_key: &Key) -> Result<()> {
            self.peers.lock().unwrap().remove(&public_key.to_base64());
            Ok(())
        }
    }
}
