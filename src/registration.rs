use crate::Result;
use crate::config::{ConfigStore, Peer};
use crate::handshake::{derive_preshared_key, encapsulate, transcript, verification_code};
use crate::prompt::Prompt;
use crate::protocol::{
    Accepted, MAX_MESSAGE_BYTES, Message, REQUEST_BEGIN, REQUEST_END, RESPONSE_BEGIN, RESPONSE_END,
    Request, Response,
};
use crate::wireguard::WireGuard;
use ipnetwork::{Ipv4Network, Ipv6Network};
use std::io::{BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};
use wireguard_control::Key;

pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
pub const CONFIRMATION_DEADLINE: Duration = Duration::from_secs(240);

pub struct Registrar<'a> {
    pub store: &'a ConfigStore,
    pub wireguard: &'a dyn WireGuard,
    pub network: &'a str,
    pub preshared_key: bool,
}

pub struct Pending {
    name: String,
    public_key: Key,
    kem_key: Vec<u8>,
    ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
}

impl Pending {
    pub fn question(&self) -> String {
        format!(
            "Register peer {} with public key {} and addresses {} and {}?",
            self.name,
            self.public_key.to_base64(),
            self.ipv4,
            self.ipv6
        )
    }
}

pub struct Registered {
    pub name: String,
    pub public_key: Key,
    pub response: Message,
    pub verification_code: String,
}

impl Registrar<'_> {
    pub fn prepare(&self, request: Request) -> Result<Pending> {
        let config = self.store.load()?;
        let network = config.network(self.network)?;
        network.check_new_peer(&request.name, &request.public_key)?;
        let (ipv4, ipv6) = network.allocate_addresses()?;
        Ok(Pending {
            name: request.name,
            public_key: request.public_key,
            kem_key: request.kem_key,
            ipv4,
            ipv6,
        })
    }

    pub fn commit(&self, pending: Pending, request: &Message) -> Result<Registered> {
        let encapsulated = if self.preshared_key {
            Some(encapsulate(&pending.kem_key)?)
        } else {
            None
        };

        let (response, transcript, peer) = self.store.update(|config| {
            let network = config.network_mut(self.network)?;
            network.check_new_peer(&pending.name, &pending.public_key)?;
            network
                .check_addresses_free(pending.ipv4, pending.ipv6)
                .map_err(|_| "Configuration changed during the registration, please retry")?;
            let response = Response::Accepted(Accepted {
                address4: Ipv4Network::new(pending.ipv4, network.ipv4.prefix())?,
                address6: Ipv6Network::new(pending.ipv6, network.ipv6.prefix())?,
                allowed4: network.ipv4,
                allowed6: network.ipv6,
                server_public_key: network.public_key(),
                port: network.port,
                mtu: network.mtu,
                kem_ciphertext: encapsulated
                    .as_ref()
                    .map(|(ciphertext, _)| ciphertext.clone()),
            })
            .to_message();
            let transcript = transcript(request, &response);
            let peer = Peer {
                public_key: pending.public_key.clone(),
                preshared_key: encapsulated
                    .as_ref()
                    .map(|(_, secret)| derive_preshared_key(secret, &transcript)),
                ipv4: pending.ipv4,
                ipv6: pending.ipv6,
            };
            network.peers.insert(pending.name.clone(), peer.clone());
            Ok((response, transcript, peer))
        })?;

        if let Err(e) = self.wireguard.add_peer(self.network, &peer) {
            self.forget(&pending.name)?;
            return Err(e);
        }
        Ok(Registered {
            name: pending.name,
            public_key: pending.public_key,
            response,
            verification_code: verification_code(&transcript),
        })
    }

    pub fn rollback(&self, registered: &Registered) -> Result<()> {
        self.wireguard
            .remove_peer(self.network, &registered.public_key)?;
        self.forget(&registered.name)
    }

    fn forget(&self, name: &str) -> Result<()> {
        self.store.update(|config| {
            config.network_mut(self.network)?.peers.remove(name);
            Ok(())
        })
    }

    fn announce(&self, prompt: &mut dyn Prompt, registered: &Registered) {
        prompt.say(&format!(
            "Verification code: {}\nThe client must show the same code. If it does not, remove the peer with `wgsrv peer delete {} {}`.",
            registered.verification_code, self.network, registered.name
        ));
    }
}

pub struct TcpOptions {
    pub socket_timeout: Duration,
    pub confirmation_deadline: Duration,
}

impl Default for TcpOptions {
    fn default() -> Self {
        Self {
            socket_timeout: SOCKET_TIMEOUT,
            confirmation_deadline: CONFIRMATION_DEADLINE,
        }
    }
}

pub fn serve_tcp(
    registrar: &Registrar,
    listener: &TcpListener,
    prompt: &mut dyn Prompt,
    options: &TcpOptions,
) -> Result<()> {
    prompt.say("Waiting for the client to connect...");
    loop {
        let (stream, address) = listener.accept()?;
        let connected_at = Instant::now();
        match read_request(&stream, options) {
            Ok((message, request)) => {
                prompt.say(&format!("Client connected from {}", address));
                return register_connection(
                    registrar,
                    &stream,
                    message,
                    request,
                    connected_at,
                    prompt,
                    options,
                );
            }
            Err(e) => {
                prompt.say(&format!("Ignoring connection from {}: {}", address, e));
                send_rejection(&stream, &e.to_string());
            }
        }
    }
}

fn read_request(stream: &TcpStream, options: &TcpOptions) -> Result<(Message, Request)> {
    stream.set_read_timeout(Some(options.socket_timeout))?;
    stream.set_write_timeout(Some(options.socket_timeout))?;
    let message = Message::read(&mut BufReader::new(stream.take(MAX_MESSAGE_BYTES)))?;
    let request = Request::from_message(&message)?;
    Ok((message, request))
}

fn register_connection(
    registrar: &Registrar,
    stream: &TcpStream,
    message: Message,
    request: Request,
    connected_at: Instant,
    prompt: &mut dyn Prompt,
    options: &TcpOptions,
) -> Result<()> {
    let pending = registrar
        .prepare(request)
        .inspect_err(|e| send_rejection(stream, &e.to_string()))?;
    if !prompt.confirm(&pending.question()) {
        send_rejection(stream, "Registration declined on the server");
        return Err("Registration declined".into());
    }
    if connected_at.elapsed() > options.confirmation_deadline {
        return Err("Confirmation took too long and the client has given up, please retry".into());
    }
    let registered = registrar
        .commit(pending, &message)
        .inspect_err(|e| send_rejection(stream, &e.to_string()))?;
    if let Err(e) = send(stream, &registered.response) {
        registrar.rollback(&registered)?;
        return Err(format!(
            "Could not send the response, registration rolled back: {}",
            e
        )
        .into());
    }
    registrar.announce(prompt, &registered);
    Ok(())
}

fn send(mut stream: &TcpStream, message: &Message) -> std::io::Result<()> {
    stream.write_all(message.encode().as_bytes())?;
    stream.flush()
}

fn send_rejection(stream: &TcpStream, reason: &str) {
    let _ = send(stream, &Response::Rejected(reason.to_string()).to_message());
}

pub fn serve_manual(registrar: &Registrar, prompt: &mut dyn Prompt) -> Result<()> {
    prompt.say(&format!(
        "Paste the request block from the client, ending with {}:",
        REQUEST_END
    ));
    let block = prompt.read_block()?;
    let message = Message::from_block(&block, REQUEST_BEGIN, REQUEST_END)?;
    let pending = registrar.prepare(Request::from_message(&message)?)?;
    if !prompt.confirm(&pending.question()) {
        return Err("Registration declined".into());
    }
    let registered = registrar.commit(pending, &message)?;
    prompt.say("Copy this response block to the client:");
    prompt.say(&registered.response.to_block(RESPONSE_BEGIN, RESPONSE_END));
    registrar.announce(prompt, &registered);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{self, Registration};
    use crate::config::tests::{temp_dir, test_network};
    use crate::config::{Config, Network};
    use crate::prompt::tests::Scripted;
    use crate::protocol::Request;
    use crate::wireguard::tests::Fake;
    use std::net::SocketAddr;
    use std::thread;

    struct Fixture {
        dir: std::path::PathBuf,
        store: ConfigStore,
        wireguard: Fake,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            Self::with_wireguard(name, Fake::default())
        }

        fn with_wireguard(name: &str, wireguard: Fake) -> Self {
            let dir = temp_dir(name);
            let store = ConfigStore::new(dir.join("wgsrv.toml"));
            let mut config = Config::default();
            config.networks.insert("wg0".to_string(), test_network());
            store.create(&config).unwrap();
            Self {
                dir,
                store,
                wireguard,
            }
        }

        fn registrar(&self, preshared_key: bool) -> Registrar<'_> {
            Registrar {
                store: &self.store,
                wireguard: &self.wireguard,
                network: "wg0",
                preshared_key,
            }
        }

        fn network(&self) -> Network {
            self.store.load().unwrap().network("wg0").unwrap().clone()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn client_request(name: &str) -> (client::PendingRequest, Key) {
        let public_key = Key::generate_private().get_public();
        (client::request(name, &public_key), public_key)
    }

    fn register_via_tcp(
        fixture: &Fixture,
        preshared_key: bool,
        answers: &[bool],
        options: TcpOptions,
        name: &str,
    ) -> (Result<()>, Result<Registration>, Key) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address: SocketAddr = listener.local_addr().unwrap();
        let (pending, public_key) = client_request(name);
        let request = pending.message().clone();
        let client = thread::spawn(move || {
            client::exchange_tcp(address, &request, Duration::from_secs(5))
                .and_then(|response| pending.finish(&response))
        });
        let mut prompt = Scripted::answering(answers);
        let server = serve_tcp(
            &fixture.registrar(preshared_key),
            &listener,
            &mut prompt,
            &options,
        );
        (server, client.join().unwrap(), public_key)
    }

    #[test]
    fn registers_peer_with_matching_preshared_key() {
        let fixture = Fixture::new("tcp-psk");

        let (server, client, public_key) =
            register_via_tcp(&fixture, true, &[true], TcpOptions::default(), "laptop");

        server.unwrap();
        let registration = client.unwrap();
        let stored = &fixture.network().peers["laptop"];
        assert_eq!(
            registration.preshared_key.as_ref().map(Key::to_base64),
            stored.preshared_key.as_ref().map(Key::to_base64)
        );
        assert_eq!(
            fixture
                .wireguard
                .preshared_key_of(&public_key)
                .map(|k| k.to_base64()),
            registration.preshared_key.map(|k| k.to_base64())
        );
        assert_eq!(registration.accepted.address4.to_string(), "10.0.0.2/24");
    }

    #[test]
    fn registers_peer_without_preshared_key() {
        let fixture = Fixture::new("tcp-no-psk");

        let (server, client, _) =
            register_via_tcp(&fixture, false, &[true], TcpOptions::default(), "laptop");

        server.unwrap();
        assert!(client.unwrap().preshared_key.is_none());
        assert!(fixture.network().peers["laptop"].preshared_key.is_none());
    }

    #[test]
    fn declined_registration_changes_nothing_and_informs_client() {
        let fixture = Fixture::new("tcp-declined");

        let (server, client, _) =
            register_via_tcp(&fixture, true, &[false], TcpOptions::default(), "laptop");

        assert!(server.is_err());
        assert!(client.err().unwrap().to_string().contains("declined"));
        assert!(fixture.network().peers.is_empty());
        assert_eq!(fixture.wireguard.len(), 0);
    }

    #[test]
    fn duplicate_name_is_rejected_before_confirmation() {
        let fixture = Fixture::new("tcp-duplicate");
        register_via_tcp(&fixture, true, &[true], TcpOptions::default(), "laptop")
            .0
            .unwrap();

        let (server, client, _) =
            register_via_tcp(&fixture, true, &[true], TcpOptions::default(), "laptop");

        assert!(server.is_err());
        assert!(
            client
                .err()
                .unwrap()
                .to_string()
                .contains("already registered")
        );
    }

    #[test]
    fn expired_confirmation_registers_nothing() {
        let fixture = Fixture::new("tcp-deadline");
        let options = TcpOptions {
            confirmation_deadline: Duration::ZERO,
            ..TcpOptions::default()
        };

        let (server, client, _) = register_via_tcp(&fixture, true, &[true], options, "laptop");

        assert!(server.err().unwrap().to_string().contains("too long"));
        assert!(client.is_err());
        assert!(fixture.network().peers.is_empty());
    }

    #[test]
    fn kernel_failure_rolls_back_configuration() {
        let fixture = Fixture::with_wireguard("tcp-kernel", Fake::failing());

        let (server, client, _) =
            register_via_tcp(&fixture, true, &[true], TcpOptions::default(), "laptop");

        assert!(server.is_err());
        assert!(client.is_err());
        assert!(fixture.network().peers.is_empty());
    }

    #[test]
    fn ignores_foreign_and_silent_connections() {
        let fixture = Fixture::new("tcp-noise");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (pending, _) = client_request("laptop");
        let request = pending.message().clone();
        let clients = thread::spawn(move || {
            let mut legacy = TcpStream::connect(address).unwrap();
            legacy.write_all(b"laptop\nAAAA\n").unwrap();
            let silent = TcpStream::connect(address).unwrap();
            let result = client::exchange_tcp(address, &request, Duration::from_secs(5))
                .and_then(|response| pending.finish(&response));
            drop(silent);
            result
        });
        let options = TcpOptions {
            socket_timeout: Duration::from_millis(200),
            ..TcpOptions::default()
        };
        let mut prompt = Scripted::answering(&[true]);

        serve_tcp(&fixture.registrar(true), &listener, &mut prompt, &options).unwrap();

        clients.join().unwrap().unwrap();
        let ignored = prompt
            .output
            .iter()
            .filter(|line| line.starts_with("Ignoring"))
            .count();
        assert_eq!(ignored, 2);
    }

    #[test]
    fn registers_peer_manually_with_same_protocol() {
        let fixture = Fixture::new("manual");
        let (pending, _) = client_request("laptop");
        let mut prompt = Scripted::answering(&[true]);
        prompt
            .blocks
            .push_back(pending.message().to_block(REQUEST_BEGIN, REQUEST_END));

        serve_manual(&fixture.registrar(true), &mut prompt).unwrap();

        let block = prompt
            .output
            .iter()
            .find(|line| line.starts_with(RESPONSE_BEGIN))
            .unwrap();
        let response = Message::from_block(block, RESPONSE_BEGIN, RESPONSE_END).unwrap();
        let registration = pending.finish(&response).unwrap();
        assert_eq!(
            registration.preshared_key.map(|k| k.to_base64()),
            fixture.network().peers["laptop"]
                .preshared_key
                .as_ref()
                .map(Key::to_base64)
        );
        assert!(!block.contains("PresharedKey"));
    }

    #[test]
    fn rejects_request_with_invalid_name() {
        let fixture = Fixture::new("invalid-name");
        let request = Request {
            name: "a b".to_string(),
            public_key: Key::zero(),
            kem_key: Vec::new(),
        };

        assert!(fixture.registrar(true).prepare(request).is_err());
    }
}
