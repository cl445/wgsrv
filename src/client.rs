use crate::Result;
use crate::handshake::{ClientKem, derive_preshared_key, transcript, verification_code};
use crate::prompt::Prompt;
use crate::protocol::{
    Accepted, MAX_MESSAGE_BYTES, Message, REQUEST_BEGIN, REQUEST_END, RESPONSE_BEGIN, RESPONSE_END,
    Request, Response,
};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use wireguard_control::Key;

pub const DEFAULT_REGISTRATION_PORT: u16 = 52001;
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE_SECONDS: u16 = 25;

pub struct PendingRequest {
    kem: ClientKem,
    message: Message,
}

pub struct Registration {
    pub accepted: Accepted,
    pub preshared_key: Option<Key>,
    pub verification_code: String,
}

pub fn request(name: &str, public_key: &Key) -> PendingRequest {
    let kem = ClientKem::generate();
    let message = Request {
        name: name.to_string(),
        public_key: public_key.clone(),
        kem_key: kem.encapsulation_key().to_vec(),
    }
    .to_message();
    PendingRequest { kem, message }
}

impl PendingRequest {
    pub fn message(&self) -> &Message {
        &self.message
    }

    pub fn finish(self, response: &Message) -> Result<Registration> {
        let accepted = match Response::from_message(response)? {
            Response::Rejected(reason) => {
                return Err(format!("Server rejected the registration: {}", reason).into());
            }
            Response::Accepted(accepted) => accepted,
        };
        let transcript = transcript(&self.message, response);
        let preshared_key = accepted
            .kem_ciphertext
            .as_deref()
            .map(|ciphertext| self.kem.decapsulate(ciphertext))
            .transpose()?
            .map(|secret| derive_preshared_key(&secret, &transcript));
        Ok(Registration {
            accepted,
            preshared_key,
            verification_code: verification_code(&transcript),
        })
    }
}

pub fn exchange_tcp(address: SocketAddr, request: &Message, timeout: Duration) -> Result<Message> {
    exchange_with(
        &TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)?,
        request,
        timeout,
    )
}

fn exchange_with(mut stream: &TcpStream, request: &Message, timeout: Duration) -> Result<Message> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    stream.write_all(request.encode().as_bytes())?;
    Ok(Message::read(&mut BufReader::new(
        stream.take(MAX_MESSAGE_BYTES),
    ))?)
}

pub fn parse_server(server: &str) -> Result<(String, u16)> {
    let (host, port) = if let Some(rest) = server.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or("Missing ']' in server address")?;
        match rest {
            "" => (host, None),
            _ => (
                host,
                Some(rest.strip_prefix(':').ok_or("Invalid server address")?),
            ),
        }
    } else {
        match server.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            _ => (server, None),
        }
    };
    if host.is_empty() {
        return Err("Missing server host".into());
    }
    let port = match port {
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("Invalid port {:?}", port))?,
        None => DEFAULT_REGISTRATION_PORT,
    };
    Ok((host.to_string(), port))
}

pub fn endpoint_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{}]", host)
    } else {
        host.to_string()
    }
}

pub fn render_config(
    registration: &Registration,
    private_key: &Key,
    endpoint_host: &str,
    keepalive: bool,
) -> String {
    let accepted = &registration.accepted;
    let mut config = format!(
        "[Interface]\nAddress = {}, {}\nMTU = {}\nPrivateKey = {}\n\n[Peer]\nPublicKey = {}\n",
        accepted.address4,
        accepted.address6,
        accepted.mtu,
        private_key.to_base64(),
        accepted.server_public_key.to_base64()
    );
    if let Some(preshared_key) = &registration.preshared_key {
        config.push_str(&format!("PresharedKey = {}\n", preshared_key.to_base64()));
    }
    config.push_str(&format!(
        "AllowedIPs = {}, {}\nEndpoint = {}:{}\n",
        accepted.allowed4, accepted.allowed6, endpoint_host, accepted.port
    ));
    if keepalive {
        config.push_str(&format!("PersistentKeepalive = {}\n", KEEPALIVE_SECONDS));
    }
    config
}

pub struct Options {
    pub server: String,
    pub name: String,
    pub manual: bool,
    pub keepalive: bool,
    pub output: Option<PathBuf>,
    pub enable: bool,
    pub restart: bool,
}

pub fn register(options: &Options, prompt: &mut dyn Prompt) -> Result<()> {
    let (host, port) = parse_server(&options.server)?;
    check_output(options, prompt)?;
    let private_key = Key::generate_private();
    let pending = request(&options.name, &private_key.get_public());

    let (response, endpoint) = if options.manual {
        prompt.say("Copy this request block to the server:");
        prompt.say(&pending.message().to_block(REQUEST_BEGIN, REQUEST_END));
        prompt.say(&format!(
            "Paste the response block from the server, ending with {}:",
            RESPONSE_END
        ));
        let block = prompt.read_block()?;
        let response = Message::from_block(&block, RESPONSE_BEGIN, RESPONSE_END)?;
        (response, endpoint_host(&host))
    } else {
        let stream = connect(&host, port)?;
        let endpoint = endpoint_host(&stream.peer_addr()?.ip().to_string());
        prompt.say(&format!(
            "Registering {} with {}:{}, please confirm on the server...",
            options.name, host, port
        ));
        (
            exchange_with(&stream, pending.message(), RESPONSE_TIMEOUT)?,
            endpoint,
        )
    };

    let registration = pending.finish(&response)?;
    prompt.say(&format!(
        "Verification code: {}",
        registration.verification_code
    ));
    if !prompt.confirm("Does the server show the same verification code?") {
        return Err("Verification code mismatch: discard this registration and remove the peer on the server".into());
    }

    let config = render_config(&registration, &private_key, &endpoint, options.keepalive);
    match &options.output {
        None => prompt.say(&config),
        Some(path) => {
            install(path, &config, prompt)?;
            if options.enable {
                systemctl("enable", path)?;
            }
            if options.restart {
                systemctl("restart", path)?;
            }
        }
    }
    Ok(())
}

fn check_output(options: &Options, prompt: &mut dyn Prompt) -> Result<()> {
    let Some(path) = &options.output else {
        return Ok(());
    };
    if options.enable || options.restart {
        if !cfg!(target_os = "linux") {
            return Err("--enable and --restart need systemd and wg-quick on Linux".into());
        }
        if wg_quick_service(path).is_none() {
            return Err(
                "--enable and --restart need an output file like /etc/wireguard/wg0.conf".into(),
            );
        }
    }
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !directory.is_dir() {
        return Err(format!("Directory {} does not exist", directory.display()).into());
    }
    if path.exists() && !prompt.confirm(&format!("Overwrite {}?", path.display())) {
        return Err(format!("Not overwriting {}", path.display()).into());
    }
    Ok(())
}

fn install(path: &Path, config: &str, prompt: &mut dyn Prompt) -> Result<()> {
    if let Err(e) = write_private(path, config) {
        prompt.say(&format!(
            "Could not write {}: {}\nSave this configuration yourself, it contains the only copy of the private key:",
            path.display(),
            e
        ));
        prompt.say(config);
        return Err(e);
    }
    prompt.say(&format!("Wrote {}", path.display()));
    Ok(())
}

fn connect(host: &str, port: u16) -> Result<TcpStream> {
    let mut addresses = (host, port).to_socket_addrs()?.collect::<Vec<_>>();
    addresses.sort_by_key(|address| !matches!(address.ip(), IpAddr::V4(_)));
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(e),
        }
    }
    Err(match last_error {
        Some(e) => format!("Could not connect to {}:{}: {}", host, port, e).into(),
        None => format!("Could not resolve {}", host).into(),
    })
}

fn write_private(path: &Path, content: &str) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub fn wg_quick_service(path: &Path) -> Option<String> {
    if path.parent() != Some(Path::new("/etc/wireguard"))
        || path.extension().and_then(|e| e.to_str()) != Some("conf")
    {
        return None;
    }
    let name = path.file_stem()?.to_str()?;
    crate::config::validate_interface_name(name).ok()?;
    Some(format!("wg-quick@{}.service", name))
}

fn systemctl(action: &str, path: &Path) -> Result<()> {
    let service = wg_quick_service(path).ok_or_else(|| {
        format!(
            "--{} needs an output file like /etc/wireguard/wg0.conf",
            action
        )
    })?;
    let status = Command::new("systemctl")
        .args([action, &service])
        .status()?;
    if !status.success() {
        return Err(format!("systemctl {} {} failed", action, service).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_server_addresses() {
        let cases = [
            ("vpn.example.org", ("vpn.example.org", 52001)),
            ("vpn.example.org:4000", ("vpn.example.org", 4000)),
            ("10.0.0.1", ("10.0.0.1", 52001)),
            ("[2001:db8::1]", ("2001:db8::1", 52001)),
            ("[2001:db8::1]:4000", ("2001:db8::1", 4000)),
            ("2001:db8::1", ("2001:db8::1", 52001)),
        ];
        for (input, (host, port)) in cases {
            assert_eq!(
                parse_server(input).unwrap(),
                (host.to_string(), port),
                "{input}"
            );
        }
        for input in ["", ":4000", "host:0", "host:x", "[::1", "[::1]4000"] {
            assert!(parse_server(input).is_err(), "{input}");
        }
    }

    #[test]
    fn brackets_ipv6_endpoints() {
        assert_eq!(endpoint_host("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(endpoint_host("10.0.0.1"), "10.0.0.1");
    }

    #[test]
    fn renders_wg_quick_config() {
        let registration = Registration {
            accepted: Accepted {
                address4: "10.0.0.2/24".parse().unwrap(),
                address6: "fd00::2/64".parse().unwrap(),
                allowed4: "10.0.0.0/24".parse().unwrap(),
                allowed6: "fd00::/64".parse().unwrap(),
                server_public_key: Key::zero(),
                port: 51820,
                mtu: 1280,
                kem_ciphertext: None,
            },
            preshared_key: Some(Key::zero()),
            verification_code: String::new(),
        };

        let config = render_config(&registration, &Key::zero(), "[2001:db8::1]", true);

        assert!(config.contains("Address = 10.0.0.2/24, fd00::2/64\n"));
        assert!(config.contains("PresharedKey = "));
        assert!(config.contains("Endpoint = [2001:db8::1]:51820\n"));
        assert!(config.ends_with("PersistentKeepalive = 25\n"));
    }

    fn options(output: &str, enable: bool) -> Options {
        Options {
            server: "vpn.example.org".to_string(),
            name: "laptop".to_string(),
            manual: false,
            keepalive: false,
            output: Some(PathBuf::from(output)),
            enable,
            restart: false,
        }
    }

    #[test]
    fn checks_output_before_contacting_server() {
        use crate::prompt::tests::Scripted;
        let mut prompt = Scripted::default();

        assert!(check_output(&options("./wg0.conf", true), &mut prompt).is_err());
        assert!(check_output(&options("/nonexistent-dir/wg0.conf", false), &mut prompt).is_err());
        assert!(check_output(&options("./wg0.conf", false), &mut prompt).is_ok());
    }

    #[test]
    fn existing_output_needs_confirmation_up_front() {
        use crate::prompt::tests::Scripted;
        let dir = crate::config::tests::temp_dir("client-overwrite");
        let path = dir.join("wg0.conf");
        fs::write(&path, "old").unwrap();
        let options = options(path.to_str().unwrap(), false);

        assert!(check_output(&options, &mut Scripted::answering(&[false])).is_err());
        assert!(check_output(&options, &mut Scripted::answering(&[true])).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_write_prints_config_with_private_key() {
        use crate::prompt::tests::Scripted;
        let mut prompt = Scripted::default();

        let result = install(
            Path::new("/nonexistent-dir/wg0.conf"),
            "PrivateKey = secret\n",
            &mut prompt,
        );

        assert!(result.is_err());
        assert!(
            prompt
                .output
                .iter()
                .any(|line| line.contains("PrivateKey = secret"))
        );
    }

    #[test]
    fn finds_wg_quick_service() {
        assert_eq!(
            wg_quick_service(Path::new("/etc/wireguard/wg0.conf")).as_deref(),
            Some("wg-quick@wg0.service")
        );
        assert_eq!(wg_quick_service(Path::new("/tmp/wg0.conf")), None);
        assert_eq!(wg_quick_service(Path::new("/etc/wireguard/wg0.txt")), None);
    }
}
