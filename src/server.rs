use crate::Result;
use crate::client::DEFAULT_REGISTRATION_PORT;
use crate::config::{ConfigStore, Network, validate_interface_name};
use crate::netlink::{Interface, with_netlink_handle};
use crate::prompt::Prompt;
use crate::registration::{Registrar, TcpOptions, serve_manual, serve_tcp};
use crate::wireguard::{Kernel, WireGuard, configure_device};
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener};
use std::time::{SystemTime, UNIX_EPOCH};
use termion::color;
use wireguard_control::{Backend, Device};

pub fn network_add(
    store: &ConfigStore,
    name: &str,
    ipv4: Ipv4Network,
    ipv6: Ipv6Network,
    port: u16,
    mtu: u16,
) -> Result<()> {
    validate_interface_name(name)?;
    if store.load()?.networks.contains_key(name) {
        return Err(format!("Network {} already exists", name).into());
    }
    let network = Network::new(ipv4, ipv6, port, mtu)?;
    bring_up(name, &network)?;
    store.update(|config| {
        if config.networks.contains_key(name) {
            return Err(format!("Network {} already exists", name).into());
        }
        config.networks.insert(name.to_string(), network);
        Ok(())
    })
}

pub fn network_delete(store: &ConfigStore, name: &str, prompt: &mut dyn Prompt) -> Result<()> {
    store.load()?.network(name)?;
    if !prompt.confirm(&format!("Delete network {} and all its peers?", name)) {
        return Err("Deletion declined".into());
    }
    with_netlink_handle(|handle| async move {
        if let Some(interface) = Interface::find(name, &handle).await? {
            interface.delete().await?;
        }
        Ok(())
    })?;
    store.update(|config| {
        config.networks.remove(name);
        Ok(())
    })
}

pub fn network_up(store: &ConfigStore, name: Option<&str>) -> Result<()> {
    let config = store.load()?;
    match name {
        Some(name) => bring_up(name, config.network(name)?),
        None => config
            .networks
            .iter()
            .try_for_each(|(name, network)| bring_up(name, network)),
    }
}

fn bring_up(name: &str, network: &Network) -> Result<()> {
    println!("Bringing up network {}", name);
    let (server4, server6) = network.server_addresses()?;
    let mtu = u32::from(network.mtu);
    with_netlink_handle(|handle| async move {
        let interface = Interface::find_or_create(name, &handle).await?;
        configure_device(name, network)?;
        interface.up(Some(mtu)).await?;
        interface.clear().await?;
        interface.add_address(&IpNetwork::V4(server4)).await?;
        interface.add_address(&IpNetwork::V6(server6)).await
    })
}

pub fn network_down(store: &ConfigStore, name: Option<&str>) -> Result<()> {
    let config = store.load()?;
    let names = match name {
        Some(name) => {
            config.network(name)?;
            vec![name]
        }
        None => config.networks.keys().map(String::as_str).collect(),
    };
    with_netlink_handle(|handle| async move {
        for name in names {
            println!("Shutting down network {}", name);
            if let Some(interface) = Interface::find(name, &handle).await? {
                interface.down().await?;
            }
        }
        Ok(())
    })
}

pub fn network_list(store: &ConfigStore) -> Result<()> {
    for (name, network) in &store.load()?.networks {
        println!(
            "{}: {}, {}, port {} ({} peers)",
            name,
            network.ipv4,
            network.ipv6,
            network.port,
            network.peers.len()
        );
    }
    Ok(())
}

pub fn network_show(store: &ConfigStore, name: &str) -> Result<()> {
    let config = store.load()?;
    let network = config.network(name)?;
    let (server4, server6) = network.server_addresses()?;
    println!("Network {}", name);
    println!("  Addresses:   {}, {}", server4, server6);
    println!("  Port:        {}", network.port);
    println!("  MTU:         {}", network.mtu);
    println!("  Public key:  {}", network.public_key().to_base64());
    println!("  Private key: {}", network.private_key.to_base64());
    println!("  Peers:");
    for (peer_name, peer) in &network.peers {
        println!("    {}: {}, {}", peer_name, peer.ipv4, peer.ipv6);
    }
    Ok(())
}

pub fn peer_list(store: &ConfigStore, network_name: &str) -> Result<()> {
    let config = store.load()?;
    let network = config.network(network_name)?;
    let interface = network_name
        .parse()
        .map_err(|e| format!("Invalid interface name {}: {:?}", network_name, e))?;
    let device = Device::get(&interface, Backend::Kernel)?;
    let stats = device
        .peers
        .iter()
        .map(|peer| (peer.config.public_key.to_base64(), &peer.stats))
        .collect::<HashMap<_, _>>();
    let now = SystemTime::now();
    println!(
        "  {: >13} {: <16} {: <16} {: <24} {: <10} {: <10}",
        "Handshake", "Name", "IPv4", "IPv6", "Sent", "Received"
    );
    for (name, peer) in &network.peers {
        let (state, handshake, sent, received): (Box<dyn color::Color>, _, _, _) =
            match stats.get(&peer.public_key.to_base64()) {
                None => (
                    Box::new(color::Cyan),
                    "x".to_string(),
                    String::new(),
                    String::new(),
                ),
                Some(stats) => {
                    let (state, handshake): (Box<dyn color::Color>, _) =
                        match handshake_age(now, stats.last_handshake_time) {
                            None => (Box::new(color::Red), "-".to_string()),
                            Some(age) if age > 300 => (Box::new(color::Yellow), format_secs(age)),
                            Some(age) => (Box::new(color::Green), format_secs(age)),
                        };
                    (
                        state,
                        handshake,
                        format_bytes(stats.tx_bytes),
                        format_bytes(stats.rx_bytes),
                    )
                }
            };
        println!(
            "  {}{: >13} {: <16} {: <16} {: <24} {: <10} {: <10}{}",
            color::Fg(state.as_ref()),
            handshake,
            name,
            peer.ipv4,
            peer.ipv6,
            sent,
            received,
            color::Fg(color::Reset)
        );
    }
    Ok(())
}

pub fn peer_show(store: &ConfigStore, network_name: &str, peer_name: &str) -> Result<()> {
    let config = store.load()?;
    let peer = config.network(network_name)?.peer(peer_name)?;
    println!("Peer {} in {}", peer_name, network_name);
    println!("  Public key:    {}", peer.public_key.to_base64());
    println!("  IPv4:          {}", peer.ipv4);
    println!("  IPv6:          {}", peer.ipv6);
    if let Some(preshared_key) = &peer.preshared_key {
        println!("  Preshared key: {}", preshared_key.to_base64());
    }
    Ok(())
}

pub fn peer_delete(
    store: &ConfigStore,
    network_name: &str,
    peer_name: &str,
    prompt: &mut dyn Prompt,
) -> Result<()> {
    let config = store.load()?;
    let peer = config.network(network_name)?.peer(peer_name)?;
    if !prompt.confirm(&format!(
        "Delete peer {} with public key {}?",
        peer_name,
        peer.public_key.to_base64()
    )) {
        return Err("Deletion declined".into());
    }
    Kernel.remove_peer(network_name, &peer.public_key)?;
    store.update(|config| {
        config.network_mut(network_name)?.peers.remove(peer_name);
        Ok(())
    })
}

pub struct RegisterOptions {
    pub listen: Option<SocketAddr>,
    pub preshared_key: bool,
    pub replace: Option<String>,
}

pub fn peer_register(
    store: &ConfigStore,
    network_name: &str,
    options: &RegisterOptions,
    prompt: &mut dyn Prompt,
) -> Result<()> {
    store.load()?.network(network_name)?;
    let registrar = Registrar {
        store,
        wireguard: &Kernel,
        network: network_name,
        preshared_key: options.preshared_key,
        replace: options.replace.as_deref(),
    };
    prompt.say(&client_command_hint(
        network_name,
        options.listen,
        options.replace.as_deref(),
    ));
    match options.listen {
        None => serve_manual(&registrar, prompt),
        Some(address) => serve_tcp(
            &registrar,
            &TcpListener::bind(address)?,
            prompt,
            &TcpOptions::default(),
        ),
    }
}

fn client_command_hint(
    network_name: &str,
    listen: Option<SocketAddr>,
    peer_name: Option<&str>,
) -> String {
    let name = peer_name.unwrap_or("<name>");
    let command = match listen {
        None => format!("wgsrv client register --manual <server> {}", name),
        Some(address) if address.port() == DEFAULT_REGISTRATION_PORT => {
            format!("wgsrv client register <server> {}", name)
        }
        Some(address) => format!("wgsrv client register <server>:{} {}", address.port(), name),
    };
    format!(
        "On the client, run: {}\nOn Linux clients, add --output /etc/wireguard/{}.conf --enable --restart to install the tunnel.",
        command, network_name
    )
}

fn handshake_age(now: SystemTime, last_handshake: Option<SystemTime>) -> Option<u64> {
    let last_handshake = last_handshake.filter(|time| *time != UNIX_EPOCH)?;
    Some(
        now.duration_since(last_handshake)
            .unwrap_or_default()
            .as_secs(),
    )
}

fn format_secs(secs: u64) -> String {
    let (days, hours, minutes, seconds) = (
        secs / 86400,
        (secs % 86400) / 3600,
        (secs % 3600) / 60,
        secs % 60,
    );
    if days > 0 {
        format!("{}d {:02}:{:02}:{:02}", days, hours, minutes, seconds)
    } else {
        format!("{:02}:{:02}:{:02}", hours, minutes, seconds)
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.1} {}", value, UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn handshake_age_handles_epoch_and_future() {
        let now = SystemTime::now();

        assert_eq!(handshake_age(now, Some(UNIX_EPOCH)), None);
        assert_eq!(handshake_age(now, None), None);
        assert_eq!(
            handshake_age(now, Some(now + Duration::from_secs(5))),
            Some(0)
        );
        assert_eq!(
            handshake_age(now, Some(now - Duration::from_secs(90))),
            Some(90)
        );
    }

    #[test]
    fn suggests_matching_client_command() {
        let default = client_command_hint("wg0", Some("0.0.0.0:52001".parse().unwrap()), None);
        let custom = client_command_hint("wg0", Some("0.0.0.0:4000".parse().unwrap()), None);
        let replace = client_command_hint("wg0", None, Some("laptop"));

        assert!(default.contains("run: wgsrv client register <server> <name>\n"));
        assert!(default.contains("--output /etc/wireguard/wg0.conf"));
        assert!(custom.contains("<server>:4000 <name>"));
        assert!(replace.contains("register --manual <server> laptop"));
    }

    #[test]
    fn formats_durations_and_sizes() {
        assert_eq!(format_secs(3_725), "01:02:05");
        assert_eq!(format_secs(90_000), "1d 01:00:00");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024 * 1024 * 1024), "5120.0 GiB");
    }
}
