use crate::helpers::{get_nth_ip, user_confirm, user_confirm_explicit};
use crate::kem::{self, ClientKemKey};
use crate::settings::{NetworkConf, PeerConf, Settings};
use clap::Subcommand;
use ipnetwork::IpNetwork;
use itertools::Itertools;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use termion::color;
use wireguard_control::{Backend, Device, DeviceUpdate, Key, PeerConfigBuilder};

const PROTOCOL: &str = "WGSRV-PQ/1";
const UNSUPPORTED_CLIENT: &str = "Unsupported client, get the matching one from \
     https://raw.githubusercontent.com/cl445/wgsrv/main/scripts/register-client.sh";
const MANUAL_REQUEST_BEGIN: &str = "-----BEGIN WGSRV-PQ/1 CLIENT REQUEST-----";
const MANUAL_REQUEST_END: &str = "-----END WGSRV-PQ/1 CLIENT REQUEST-----";
const MANUAL_CONFIG_BEGIN: &str = "-----BEGIN WGSRV-PQ/1 CLIENT CONFIG-----";
const MANUAL_CONFIG_END: &str = "-----END WGSRV-PQ/1 CLIENT CONFIG-----";
const MAX_REQUEST_HEADERS: usize = 16;
const MAX_REQUEST_BYTES: u64 = 8 * 1024;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const CONFIRMATION_DEADLINE: Duration = Duration::from_secs(240);
const PRESHARED_KEY_PLACEHOLDER: &str = "PRESHARED_KEY";

#[derive(Subcommand)]
pub enum Command {
    Delete {
        #[arg()]
        network: String,

        #[arg()]
        peer: String,
    },
    List {
        #[arg()]
        network: String,
    },
    Register {
        #[arg()]
        network: String,

        #[arg(long, default_value = "0.0.0.0:52001")]
        listen: SocketAddr,

        #[arg(long)]
        no_preshared_key: bool,

        #[arg(long)]
        manual: bool,
    },
    Show {
        #[arg()]
        network: String,

        #[arg()]
        peer: String,
    },
}

impl Command {
    pub fn run(self, settings: Settings) -> Result<(), Box<dyn Error>> {
        match self {
            Command::Delete { network, peer } => delete(settings, network, peer),
            Command::List { network } => list(&settings, network),
            Command::Register {
                network,
                listen,
                no_preshared_key,
                manual,
            } => register(settings, network, listen, !no_preshared_key, manual),
            Command::Show { network, peer } => show(&settings, network, peer),
        }
    }
}

struct PendingPeer {
    name: String,
    public_key: Key,
    id: u32,
    ip4: IpNetwork,
    ip6: IpNetwork,
}

struct ManualClientRequest {
    peer_name: String,
    public_key: Key,
}

struct TcpClientRequest {
    peer_name: String,
    public_key: Key,
    kem_key: ClientKemKey,
}

fn delete(
    mut settings: Settings,
    network_name: String,
    peer_name: String,
) -> Result<(), Box<dyn Error>> {
    let network = settings
        .networks
        .get_mut(&network_name)
        .ok_or("Unknown network")?;
    let peer = network.peers.remove(&peer_name).ok_or("Unknown peer")?;
    if user_confirm(&format!(
        "Delete peer {} with public key {}?",
        peer_name,
        peer.public_key.to_base64()
    )) {
        let wg_interface = network_name.parse()?;
        DeviceUpdate::new()
            .remove_peer_by_key(&peer.public_key)
            .apply(&wg_interface, Backend::Kernel)?;
        settings.persist()?;
    }
    Ok(())
}

fn format_secs(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    if days > 0 {
        format!("{}d {:02}:{:02}:{:02}", days, hours, minutes, seconds)
    } else {
        format!("{:02}:{:02}:{:02}", hours, minutes, seconds)
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn read_required_line<R: BufRead>(reader: &mut R, field: &str) -> Result<String, Box<dyn Error>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(format!("Missing {}", field).into());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn read_manual_request_block<R: BufRead>(reader: &mut R) -> Result<String, Box<dyn Error>> {
    let mut block = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        block.push_str(&line);
        let line = line.trim();
        if line == MANUAL_REQUEST_END {
            return Ok(block);
        }
        if line.starts_with("-----END ") {
            return Err(UNSUPPORTED_CLIENT.into());
        }
    }
    Err("Missing end marker in client request".into())
}

fn parse_manual_request_block(block: &str) -> Result<ManualClientRequest, Box<dyn Error>> {
    let mut lines = block.lines().map(str::trim);
    if lines.next() != Some(MANUAL_REQUEST_BEGIN) {
        return Err("Missing begin marker in client request".into());
    }

    let mut peer_name = None;
    let mut public_key = None;
    let mut found_end = false;
    for line in lines {
        if line == MANUAL_REQUEST_END {
            found_end = true;
            break;
        }
        if let Some(value) = line.strip_prefix("Name:") {
            peer_name = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("PublicKey:") {
            public_key = Some(Key::from_base64(value.trim())?);
        }
    }
    if !found_end {
        return Err("Missing end marker in client request".into());
    }

    Ok(ManualClientRequest {
        peer_name: peer_name.ok_or("Missing peer name in client request")?,
        public_key: public_key.ok_or("Missing public key in client request")?,
    })
}

fn read_tcp_request<R: BufRead>(reader: &mut R) -> Result<TcpClientRequest, Box<dyn Error>> {
    if read_required_line(reader, "protocol version")? != PROTOCOL {
        return Err(UNSUPPORTED_CLIENT.into());
    }

    let mut peer_name = None;
    let mut public_key = None;
    let mut kem_key = None;
    for _ in 0..MAX_REQUEST_HEADERS {
        let line = read_required_line(reader, "end of request")?;
        if line.is_empty() {
            return Ok(TcpClientRequest {
                peer_name: peer_name.ok_or("Missing peer name in client request")?,
                public_key: public_key.ok_or("Missing public key in client request")?,
                kem_key: kem_key.ok_or("Missing KEM key in client request")?,
            });
        }
        let (name, value) = line
            .split_once(':')
            .ok_or("Malformed header in client request")?;
        let value = value.trim();
        match name {
            "Name" => peer_name = Some(value.to_string()),
            "PublicKey" => public_key = Some(Key::from_base64(value)?),
            "KemKey" => kem_key = Some(ClientKemKey::from_base64(value)?),
            _ => {}
        }
    }
    Err("Too many headers in client request".into())
}

fn max_peer_id(network: &NetworkConf) -> u32 {
    let last_ip4 = network.net4.size().saturating_sub(2);
    let last_ip6 = u32::try_from(network.net6.size().saturating_sub(1)).unwrap_or(u32::MAX);
    last_ip4.min(last_ip6)
}

fn first_available_peer_id(
    used_ids: impl IntoIterator<Item = u32>,
    max_id: u32,
) -> Result<u32, Box<dyn Error>> {
    let used_ids = used_ids.into_iter().collect::<HashSet<_>>();
    (2..=max_id)
        .find(|id| !used_ids.contains(id))
        .ok_or("No more valid slots in network".into())
}

fn prepare_peer(
    network: &NetworkConf,
    peer_name: String,
    public_key: Key,
) -> Result<PendingPeer, Box<dyn Error>> {
    if peer_name.len() < 3 {
        return Err("Invalid peer name".into());
    }
    if network.peers.contains_key(&peer_name) {
        return Err("Peer already registered".into());
    }
    if let Some((existing_name, _)) = network
        .peers
        .iter()
        .find(|(_, peer)| peer.public_key.as_bytes() == public_key.as_bytes())
    {
        return Err(format!("Public key already registered as peer {}", existing_name).into());
    }

    let id = first_available_peer_id(network.peers.values().map(|p| p.id), max_peer_id(network))?;
    Ok(PendingPeer {
        name: peer_name,
        public_key,
        id,
        ip4: get_nth_ip(&IpNetwork::V4(network.net4), id)?,
        ip6: get_nth_ip(&IpNetwork::V6(network.net6), id)?,
    })
}

fn confirm_peer_registration(peer: &PendingPeer) -> Result<(), Box<dyn Error>> {
    if user_confirm_explicit(&format!(
        "Register peer {} with public key {} with ips {} and {}?",
        peer.name,
        peer.public_key.to_base64(),
        peer.ip4.ip(),
        peer.ip6.ip(),
    )) {
        Ok(())
    } else {
        Err("User cancelled".into())
    }
}

fn apply_peer(
    network_name: &str,
    network: &mut NetworkConf,
    peer: PendingPeer,
    preshared_key: Option<Key>,
) -> Result<(), Box<dyn Error>> {
    let wg_interface = network_name.parse()?;
    let mut peer_config = PeerConfigBuilder::new(&peer.public_key)
        .replace_allowed_ips()
        .add_allowed_ip(peer.ip4.ip(), 32)
        .add_allowed_ip(peer.ip6.ip(), 128);
    if let Some(key) = &preshared_key {
        peer_config = peer_config.set_preshared_key(key.clone());
    }
    DeviceUpdate::new()
        .add_peer(peer_config)
        .apply(&wg_interface, Backend::Kernel)?;

    network.peers.insert(
        peer.name,
        PeerConf {
            public_key: peer.public_key,
            preshared_key,
            id: peer.id,
        },
    );
    Ok(())
}

fn render_client_config(
    ip4: &IpNetwork,
    ip6: &IpNetwork,
    server_public_key: &Key,
    network4: &IpNetwork,
    network6: &IpNetwork,
    port: u16,
    preshared_key: Option<&str>,
) -> String {
    let preshared_key = preshared_key
        .map(|key| format!("PresharedKey = {}\n", key))
        .unwrap_or_default();

    format!(
        "[Interface]
Address = {},{}
MTU = 1280 # otherwise ssh over wireguard hangs
PrivateKey = PRIVATE_KEY

[Peer]
PublicKey = {}
{preshared_key}AllowedIPs = {},{}
Endpoint = HOST_IP:{}
",
        ip4,
        ip6,
        server_public_key.to_base64(),
        network4,
        network6,
        port,
    )
}

fn render_manual_config_block(config: &str) -> String {
    format!("{MANUAL_CONFIG_BEGIN}\n{config}{MANUAL_CONFIG_END}\n")
}

fn handshake_age(now: SystemTime, last_handshake: Option<SystemTime>) -> Option<u64> {
    let last_handshake = last_handshake.filter(|time| *time != UNIX_EPOCH)?;
    Some(
        now.duration_since(last_handshake)
            .unwrap_or_default()
            .as_secs(),
    )
}

fn list(settings: &Settings, network_name: String) -> Result<(), Box<dyn Error>> {
    let network = settings
        .networks
        .get(&network_name)
        .ok_or("Unknown network")?;
    let wg_interface = network_name.parse()?;
    let device = Device::get(&wg_interface, Backend::Kernel)?;
    let now = SystemTime::now();
    let peer_infos = device
        .peers
        .iter()
        .map(|p| (p.config.public_key.to_base64(), p))
        .collect::<HashMap<_, _>>();
    println!(
        "  {: >13} {: <16} {: <16} {: <16} {: <10} {: <10}",
        "Handshake", "Name", "IPv4", "IPv6", "Sent", "Received"
    );
    for (name, peer) in network.peers.iter().sorted_by_key(|(_, p)| p.id) {
        let peer_info = peer_infos.get(&peer.public_key.to_base64());
        let (state_color, handshake, tx_bytes, rx_bytes): (
            Box<dyn color::Color>,
            String,
            String,
            String,
        ) = if let Some(peer_info) = peer_info {
            let tx_bytes = format_bytes(peer_info.stats.tx_bytes);
            let rx_bytes = format_bytes(peer_info.stats.rx_bytes);
            if let Some(handshake) = handshake_age(now, peer_info.stats.last_handshake_time) {
                let state_color: Box<dyn color::Color> = if handshake > 300 {
                    Box::new(color::Yellow)
                } else {
                    Box::new(color::Green)
                };
                (state_color, format_secs(handshake), tx_bytes, rx_bytes)
            } else {
                (Box::new(color::Red), "-".to_string(), tx_bytes, rx_bytes)
            }
        } else {
            (
                Box::new(color::Cyan),
                "x".to_string(),
                "".to_string(),
                "".to_string(),
            )
        };
        println!(
            "  {}{: >13} {: <16} {: <16} {: <16} {: <10} {: <10}{}",
            color::Fg(state_color.as_ref()),
            handshake,
            name,
            get_nth_ip(&IpNetwork::V4(network.net4), peer.id)?.ip(),
            get_nth_ip(&IpNetwork::V6(network.net6), peer.id)?.ip(),
            tx_bytes,
            rx_bytes,
            color::Fg(color::Reset)
        );
    }
    Ok(())
}

fn register(
    settings: Settings,
    network_name: String,
    listen: SocketAddr,
    use_preshared_key: bool,
    manual: bool,
) -> Result<(), Box<dyn Error>> {
    if manual {
        register_manual(settings, network_name, use_preshared_key)
    } else {
        register_tcp(settings, network_name, listen, use_preshared_key)
    }
}

fn register_tcp(
    mut settings: Settings,
    network_name: String,
    listen: SocketAddr,
    use_preshared_key: bool,
) -> Result<(), Box<dyn Error>> {
    settings
        .networks
        .get(&network_name)
        .ok_or("Unknown network")?;
    let listener = TcpListener::bind(listen)?;
    println!("Waiting for peer to connect...");
    loop {
        let (socket, addr) = listener.accept()?;
        let connected_at = Instant::now();
        println!("Peer connected from {}", addr);
        match read_tcp_request_from(&socket) {
            Ok(request) => {
                return register_tcp_peer(
                    &mut settings,
                    &network_name,
                    socket,
                    request,
                    connected_at,
                    use_preshared_key,
                );
            }
            Err(e) => println!("Ignoring connection from {}: {}", addr, e),
        }
    }
}

fn read_tcp_request_from(socket: &TcpStream) -> Result<TcpClientRequest, Box<dyn Error>> {
    socket.set_read_timeout(Some(SOCKET_TIMEOUT))?;
    socket.set_write_timeout(Some(SOCKET_TIMEOUT))?;
    let mut reader = BufReader::new(socket.try_clone()?.take(MAX_REQUEST_BYTES));
    read_tcp_request(&mut reader).map_err(|e| match e.downcast_ref::<io::Error>() {
        Some(io_error)
            if matches!(
                io_error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            "Timed out waiting for the request".into()
        }
        _ => e,
    })
}

fn register_tcp_peer(
    settings: &mut Settings,
    network_name: &str,
    socket: TcpStream,
    request: TcpClientRequest,
    connected_at: Instant,
    use_preshared_key: bool,
) -> Result<(), Box<dyn Error>> {
    let network = settings
        .networks
        .get_mut(network_name)
        .ok_or("Unknown network")?;
    let peer = prepare_peer(network, request.peer_name, request.public_key)?;

    confirm_peer_registration(&peer)?;
    if connected_at.elapsed() > CONFIRMATION_DEADLINE {
        return Err("Confirmation took too long and the client has given up, please retry".into());
    }

    let server_public_key = network.private_key.get_public();
    let exchange = kem::server_exchange(
        &peer.public_key,
        &request.kem_key,
        &server_public_key,
        use_preshared_key,
    );
    let response_header = if exchange.ciphertext.is_empty() {
        format!("{PROTOCOL}\n\n")
    } else {
        format!(
            "{PROTOCOL}\nKemCiphertext: {}\n\n",
            kem::encode_ciphertext(&exchange.ciphertext)
        )
    };
    let preshared_key = exchange.preshared_key;
    let config = render_client_config(
        &peer.ip4,
        &peer.ip6,
        &server_public_key,
        &IpNetwork::V4(network.net4),
        &IpNetwork::V6(network.net6),
        network.port,
        preshared_key.as_ref().map(|_| PRESHARED_KEY_PLACEHOLDER),
    );
    let peer_name = peer.name.clone();

    apply_peer(network_name, network, peer, preshared_key)?;
    settings.persist()?;

    let sent = (|| -> io::Result<()> {
        let mut writer = BufWriter::new(&socket);
        writer.write_all(response_header.as_bytes())?;
        writer.write_all(config.as_bytes())?;
        writer.flush()
    })();
    if let Err(e) = sent {
        let network = settings
            .networks
            .get_mut(network_name)
            .ok_or("Unknown network")?;
        remove_peer(network_name, network, &peer_name)?;
        settings.persist()?;
        return Err(format!("Could not send config to client, peer removed again: {}", e).into());
    }

    println!("Verification code: {}", exchange.verification_code);
    println!(
        "The client must show the same code. If it does not, delete peer {} again.",
        peer_name
    );
    Ok(())
}

fn remove_peer(
    network_name: &str,
    network: &mut NetworkConf,
    peer_name: &str,
) -> Result<(), Box<dyn Error>> {
    if let Some(peer) = network.peers.remove(peer_name) {
        DeviceUpdate::new()
            .remove_peer_by_key(&peer.public_key)
            .apply(&network_name.parse()?, Backend::Kernel)?;
    }
    Ok(())
}

fn register_manual(
    mut settings: Settings,
    network_name: String,
    use_preshared_key: bool,
) -> Result<(), Box<dyn Error>> {
    settings
        .networks
        .get(&network_name)
        .ok_or("Unknown network")?;

    println!("Paste client request block, ending with {MANUAL_REQUEST_END}:");
    let stdin = io::stdin();
    let block = read_manual_request_block(&mut stdin.lock())?;
    let request = parse_manual_request_block(&block)?;

    let network = settings
        .networks
        .get_mut(&network_name)
        .ok_or("Unknown network")?;
    let peer = prepare_peer(network, request.peer_name, request.public_key)?;
    let preshared_key = use_preshared_key.then(Key::generate_preshared);

    confirm_peer_registration(&peer)?;

    let preshared_key_for_client = preshared_key.as_ref().map(Key::to_base64);
    let public_key = network.private_key.get_public();
    let config = render_client_config(
        &peer.ip4,
        &peer.ip6,
        &public_key,
        &IpNetwork::V4(network.net4),
        &IpNetwork::V6(network.net6),
        network.port,
        preshared_key_for_client.as_deref(),
    );

    apply_peer(&network_name, network, peer, preshared_key)?;
    settings.persist()?;

    println!("Copy this config block back to the client:");
    print!("{}", render_manual_config_block(&config));
    io::stdout().flush()?;
    Ok(())
}

fn show(
    settings: &Settings,
    network_name: String,
    peer_name: String,
) -> Result<(), Box<dyn Error>> {
    let network = settings
        .networks
        .get(&network_name)
        .ok_or("Unknown network")?;
    let peer = network.peers.get(&peer_name).ok_or("Unknown peer")?;
    let ip4 = get_nth_ip(&IpNetwork::V4(network.net4), peer.id)?;
    let ip6 = get_nth_ip(&IpNetwork::V6(network.net6), peer.id)?;
    println!(
        "Peer {} in {}:
  Public key: {}
  IPv4: {}
  IPv6: {}",
        peer_name,
        network.domain,
        peer.public_key.to_base64(),
        ip4.ip(),
        ip6.ip()
    );
    if let Some(preshared_key) = &peer.preshared_key {
        println!("  Preshared key: {}", preshared_key.to_base64());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_lf_terminated_line() {
        let mut reader = Cursor::new("peer\n");

        assert_eq!(
            read_required_line(&mut reader, "peer name").unwrap(),
            "peer"
        );
    }

    #[test]
    fn reads_crlf_terminated_line() {
        let mut reader = Cursor::new("peer\r\n");

        assert_eq!(
            read_required_line(&mut reader, "peer name").unwrap(),
            "peer"
        );
    }

    #[test]
    fn keeps_eof_terminated_line_intact() {
        let mut reader = Cursor::new("peer");

        assert_eq!(
            read_required_line(&mut reader, "peer name").unwrap(),
            "peer"
        );
    }

    #[test]
    fn rejects_missing_required_line() {
        let mut reader = Cursor::new("");

        assert!(read_required_line(&mut reader, "peer name").is_err());
    }

    fn test_network() -> NetworkConf {
        NetworkConf {
            domain: "wg0".to_string(),
            net4: "10.0.0.0/24".parse().unwrap(),
            net6: "fd00::/64".parse().unwrap(),
            port: 51820,
            private_key: Key::zero(),
            peers: HashMap::new(),
        }
    }

    #[test]
    fn rejects_public_key_registered_under_another_name() {
        let mut network = test_network();
        let public_key = Key::generate_private().get_public();
        network.peers.insert(
            "laptop".to_string(),
            PeerConf {
                public_key: public_key.clone(),
                preshared_key: None,
                id: 2,
            },
        );

        assert!(prepare_peer(&network, "desktop".to_string(), public_key).is_err());
    }

    #[test]
    fn never_assigns_ipv4_broadcast_address() {
        let network = test_network();

        assert_eq!(max_peer_id(&network), 254);
        assert!(first_available_peer_id(2..=254, max_peer_id(&network)).is_err());
    }

    #[test]
    fn limits_peer_id_by_smaller_ipv6_network() {
        let mut network = test_network();
        network.net6 = "fd00::/124".parse().unwrap();

        assert_eq!(max_peer_id(&network), 15);
    }

    #[test]
    fn treats_epoch_handshake_as_none() {
        assert_eq!(handshake_age(SystemTime::now(), Some(UNIX_EPOCH)), None);
        assert_eq!(handshake_age(SystemTime::now(), None), None);
    }

    #[test]
    fn treats_future_handshake_as_just_now() {
        let now = SystemTime::now();

        assert_eq!(
            handshake_age(now, Some(now + Duration::from_secs(5))),
            Some(0)
        );
    }

    #[test]
    fn computes_handshake_age() {
        let now = SystemTime::now();

        assert_eq!(
            handshake_age(now, Some(now - Duration::from_secs(90))),
            Some(90)
        );
    }

    #[test]
    fn finds_first_available_peer_id_from_two() {
        assert_eq!(first_available_peer_id([2, 4, 5], 254).unwrap(), 3);
    }

    #[test]
    fn uses_two_when_no_peer_ids_are_used() {
        assert_eq!(first_available_peer_id([], 254).unwrap(), 2);
    }

    #[test]
    fn renders_client_config_with_preshared_key_placeholder() {
        let config = render_client_config(
            &"10.0.0.2/24".parse().unwrap(),
            &"fd00::2/64".parse().unwrap(),
            &Key::zero(),
            &"10.0.0.0/24".parse().unwrap(),
            &"fd00::/64".parse().unwrap(),
            51820,
            Some("PRESHARED_KEY"),
        );

        assert!(config.contains("PresharedKey = PRESHARED_KEY\n"));
    }

    #[test]
    fn rejects_legacy_tcp_request() {
        let mut reader = Cursor::new(format!("laptop\n{}\n", Key::zero().to_base64()));

        assert!(read_tcp_request(&mut reader).is_err());
    }

    #[test]
    fn reads_v2_tcp_request_with_kem_key() {
        use base64::Engine;
        use ml_kem::kem::Kem;
        use ml_kem::pkcs8::EncodePublicKey;
        let (_, encapsulation_key) = ml_kem::MlKem768::generate_keypair();
        let der = encapsulation_key.to_public_key_der().unwrap();
        let kem_key = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
        let mut reader = Cursor::new(format!(
            "{PROTOCOL}\nName: laptop\nPublicKey: {}\nKemKey: {kem_key}\n\n",
            Key::zero().to_base64()
        ));

        let request = read_tcp_request(&mut reader).unwrap();

        assert_eq!(request.peer_name, "laptop");
    }

    #[test]
    fn rejects_v2_tcp_request_without_kem_key() {
        let mut reader = Cursor::new(format!(
            "{PROTOCOL}\nName: laptop\nPublicKey: {}\n\n",
            Key::zero().to_base64()
        ));

        assert!(read_tcp_request(&mut reader).is_err());
    }

    #[test]
    fn rejects_unterminated_v2_tcp_request() {
        let mut reader = Cursor::new(format!("{PROTOCOL}\nName: laptop\n"));

        assert!(read_tcp_request(&mut reader).is_err());
    }

    #[test]
    fn accepts_manual_request_block_with_surrounding_whitespace() {
        let block = format!(
            "  {MANUAL_REQUEST_BEGIN}  \r\n  Name: laptop\n\tPublicKey: {} \n  {MANUAL_REQUEST_END}  \r\n",
            Key::zero().to_base64()
        );

        let block = read_manual_request_block(&mut Cursor::new(block)).unwrap();
        let request = parse_manual_request_block(&block).unwrap();

        assert_eq!(request.peer_name, "laptop");
    }

    #[test]
    fn rejects_manual_request_block_with_foreign_marker() {
        let mut reader = Cursor::new(
            "-----BEGIN WGSRV CLIENT REQUEST-----\nName: laptop\n-----END WGSRV CLIENT REQUEST-----\n",
        );

        assert!(read_manual_request_block(&mut reader).is_err());
    }

    #[test]
    fn parses_manual_client_request_block() {
        let block = format!(
            "{MANUAL_REQUEST_BEGIN}\nName: laptop\nPublicKey: {}\n{MANUAL_REQUEST_END}\n",
            Key::zero().to_base64()
        );

        let request = parse_manual_request_block(&block).unwrap();

        assert_eq!(request.peer_name, "laptop");
        assert_eq!(request.public_key.to_base64(), Key::zero().to_base64());
    }

    #[test]
    fn rejects_manual_client_request_without_public_key() {
        let block = format!("{MANUAL_REQUEST_BEGIN}\nName: laptop\n{MANUAL_REQUEST_END}\n");

        assert!(parse_manual_request_block(&block).is_err());
    }

    #[test]
    fn renders_manual_config_block_without_changing_config_body() {
        let config = "[Interface]\nPrivateKey = PRIVATE_KEY\n";

        assert_eq!(
            render_manual_config_block(config),
            format!("{MANUAL_CONFIG_BEGIN}\n{config}{MANUAL_CONFIG_END}\n")
        );
    }
}
