use crate::Result;
use crate::config::{Config, ConfigStore, Network, Peer};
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
    pub replace: Option<&'a str>,
}

pub struct Pending {
    name: String,
    public_key: Key,
    kem_key: Vec<u8>,
    ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
    replaces: Option<Peer>,
}

impl Pending {
    pub fn question(&self) -> String {
        match &self.replaces {
            Some(old) => format!(
                "Replace the keys of peer {} ({} -> {}), keeping addresses {} and {}?",
                self.name,
                old.public_key.to_base64(),
                self.public_key.to_base64(),
                self.ipv4,
                self.ipv6
            ),
            None => format!(
                "Register peer {} with public key {} and addresses {} and {}?",
                self.name,
                self.public_key.to_base64(),
                self.ipv4,
                self.ipv6
            ),
        }
    }
}

pub struct Registered {
    pub name: String,
    pub peer: Peer,
    pub replaced: Option<Peer>,
    pub response: Message,
    pub verification_code: String,
}

impl Registrar<'_> {
    fn network<'c>(&self, config: &'c mut Config) -> Result<&'c mut Network> {
        config
            .networks
            .get_mut(self.network)
            .ok_or_else(|| "Network no longer exists".into())
    }

    pub fn prepare(&self, request: Request) -> Result<Pending> {
        let replacing = match self.replace {
            Some(name) if name != request.name => {
                return Err(
                    format!("This registration only replaces the keys of peer {}", name).into(),
                );
            }
            Some(_) => true,
            None => false,
        };
        let mut config = self.store.load()?;
        let network = self.network(&mut config)?;
        network.check_registration(&request.name, &request.public_key, replacing)?;
        let replaces = replacing.then(|| network.peers[&request.name].clone());
        let (ipv4, ipv6) = match &replaces {
            Some(old) => (old.ipv4, old.ipv6),
            None => network.allocate_addresses()?,
        };
        Ok(Pending {
            name: request.name,
            public_key: request.public_key,
            kem_key: request.kem_key,
            ipv4,
            ipv6,
            replaces,
        })
    }

    pub fn commit(&self, pending: Pending, request: &Message) -> Result<Registered> {
        let encapsulated = if self.preshared_key {
            Some(encapsulate(&pending.kem_key)?)
        } else {
            None
        };

        let (response, transcript, peer) = self.store.update(|config| {
            let network = self.network(config)?;
            let unchanged = match &pending.replaces {
                Some(old) => network.peers.get(&pending.name) == Some(old),
                None => network
                    .check_addresses_free(pending.ipv4, pending.ipv6)
                    .is_ok(),
            };
            if !unchanged {
                return Err("Configuration changed during the registration, please retry".into());
            }
            network.check_registration(
                &pending.name,
                &pending.public_key,
                pending.replaces.is_some(),
            )?;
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

        let registered = Registered {
            name: pending.name,
            peer,
            replaced: pending.replaces,
            response,
            verification_code: verification_code(&transcript),
        };
        let replacing = registered.replaced.as_ref().map(|old| &old.public_key);
        if let Err(e) = self
            .wireguard
            .set_peer(self.network, &registered.peer, replacing)
        {
            return Err(match self.restore_config(&registered) {
                Ok(()) => e,
                Err(restore) => format!(
                    "{}; restoring the configuration failed as well: {}",
                    e, restore
                )
                .into(),
            });
        }
        Ok(registered)
    }

    pub fn rollback(&self, registered: &Registered) -> Result<()> {
        match &registered.replaced {
            Some(old) => {
                self.wireguard
                    .set_peer(self.network, old, Some(&registered.peer.public_key))?
            }
            None => self
                .wireguard
                .remove_peer(self.network, &registered.peer.public_key)?,
        }
        self.restore_config(registered)
    }

    fn restore_config(&self, registered: &Registered) -> Result<()> {
        self.store.update(|config| {
            let peers = &mut self.network(config)?.peers;
            match &registered.replaced {
                Some(old) => peers.insert(registered.name.clone(), old.clone()),
                None => peers.remove(&registered.name),
            };
            Ok(())
        })
    }

    fn announce(&self, prompt: &mut dyn Prompt, registered: &Registered) {
        let advice = match &registered.replaced {
            Some(_) => format!(
                "the old keys of {} are already gone, so run `wgsrv peer register {} --replace {}` again",
                registered.name, self.network, registered.name
            ),
            None => format!(
                "remove the peer with `wgsrv peer delete {} {}`",
                self.network, registered.name
            ),
        };
        prompt.say(&format!(
            "Verification code: {}\nThe client must show the same code. If it does not, {}.",
            registered.verification_code, advice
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
                replace: None,
            }
        }

        fn replacing_registrar(&self) -> Registrar<'_> {
            Registrar {
                replace: Some("laptop"),
                ..self.registrar(true)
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

    fn register_directly(registrar: &Registrar, name: &str) -> (Registration, Key) {
        let (pending, public_key) = client_request(name);
        let prepared = registrar
            .prepare(Request::from_message(pending.message()).unwrap())
            .unwrap();
        let registered = registrar.commit(prepared, pending.message()).unwrap();
        (pending.finish(&registered.response).unwrap(), public_key)
    }

    fn legacy_peer_without_preshared_key(fixture: &Fixture) -> Key {
        let public_key = Key::generate_private().get_public();
        fixture
            .store
            .update(|config| {
                let network = config.network_mut("wg0")?;
                let (ipv4, ipv6) = network.allocate_addresses()?;
                network.peers.insert(
                    "laptop".to_string(),
                    Peer {
                        public_key: public_key.clone(),
                        preshared_key: None,
                        ipv4,
                        ipv6,
                    },
                );
                Ok(())
            })
            .unwrap();
        fixture
            .wireguard
            .set_peer("wg0", &fixture.network().peers["laptop"], None)
            .unwrap();
        public_key
    }

    #[test]
    fn replace_gives_existing_peer_new_keys_and_preshared_key() {
        let fixture = Fixture::new("replace");
        let old_key = legacy_peer_without_preshared_key(&fixture);
        let old_addresses = {
            let peer = &fixture.network().peers["laptop"];
            (peer.ipv4, peer.ipv6)
        };

        let (registration, new_key) = register_directly(&fixture.replacing_registrar(), "laptop");

        let peer = &fixture.network().peers["laptop"];
        assert!(peer.public_key == new_key);
        assert_eq!((peer.ipv4, peer.ipv6), old_addresses);
        assert!(registration.preshared_key.is_some());
        assert!(!fixture.wireguard.contains(&old_key));
        assert!(fixture.wireguard.contains(&new_key));
        assert_eq!(fixture.network().peers.len(), 1);
    }

    #[test]
    fn replace_restores_old_peer_when_kernel_fails() {
        let fixture = Fixture::new("replace-kernel");
        let old_key = legacy_peer_without_preshared_key(&fixture);
        *fixture.wireguard.failing_adds.lock().unwrap() = 1;
        let registrar = fixture.replacing_registrar();
        let (pending, _) = client_request("laptop");
        let prepared = registrar
            .prepare(Request::from_message(pending.message()).unwrap())
            .unwrap();

        assert!(registrar.commit(prepared, pending.message()).is_err());

        assert!(fixture.network().peers["laptop"].public_key == old_key);
        assert!(fixture.wireguard.contains(&old_key));
        assert_eq!(fixture.wireguard.len(), 1);
    }

    #[test]
    fn existing_name_without_replace_is_rejected_with_hint() {
        let fixture = Fixture::new("no-replace");
        legacy_peer_without_preshared_key(&fixture);
        let (pending, _) = client_request("laptop");

        let error = fixture
            .registrar(true)
            .prepare(Request::from_message(pending.message()).unwrap())
            .err()
            .unwrap();

        assert!(error.to_string().contains("--replace"));
    }

    #[test]
    fn replace_rejects_public_key_of_another_peer() {
        let fixture = Fixture::new("replace-foreign-key");
        legacy_peer_without_preshared_key(&fixture);
        let (_, other_key) = register_directly(&fixture.registrar(true), "desktop");
        let request = Request {
            name: "laptop".to_string(),
            public_key: other_key,
            kem_key: Vec::new(),
        };

        assert!(fixture.replacing_registrar().prepare(request).is_err());
    }

    #[test]
    fn replace_only_accepts_the_named_peer() {
        let fixture = Fixture::new("replace-scope");
        legacy_peer_without_preshared_key(&fixture);
        let (pending, _) = client_request("desktop");

        let error = fixture
            .replacing_registrar()
            .prepare(Request::from_message(pending.message()).unwrap())
            .err()
            .unwrap();

        assert!(
            error
                .to_string()
                .contains("only replaces the keys of peer laptop")
        );
    }

    #[test]
    fn rollback_of_replacement_restores_old_peer() {
        let fixture = Fixture::new("replace-rollback");
        let old_key = legacy_peer_without_preshared_key(&fixture);
        let registrar = fixture.replacing_registrar();
        let (pending, new_key) = client_request("laptop");
        let prepared = registrar
            .prepare(Request::from_message(pending.message()).unwrap())
            .unwrap();
        let registered = registrar.commit(prepared, pending.message()).unwrap();

        registrar.rollback(&registered).unwrap();

        assert!(fixture.network().peers["laptop"].public_key == old_key);
        assert!(fixture.wireguard.contains(&old_key));
        assert!(!fixture.wireguard.contains(&new_key));
    }

    #[test]
    fn replacement_advice_does_not_suggest_delete() {
        let fixture = Fixture::new("replace-advice");
        legacy_peer_without_preshared_key(&fixture);
        let registrar = fixture.replacing_registrar();
        let (pending, _) = client_request("laptop");
        let prepared = registrar
            .prepare(Request::from_message(pending.message()).unwrap())
            .unwrap();
        let registered = registrar.commit(prepared, pending.message()).unwrap();
        let mut prompt = Scripted::default();

        registrar.announce(&mut prompt, &registered);

        assert!(prompt.output[0].contains("--replace laptop"));
        assert!(!prompt.output[0].contains("peer delete"));
    }

    #[test]
    fn rejection_does_not_reveal_network_names() {
        let fixture = Fixture::new("no-leak");
        let registrar = Registrar {
            network: "missing",
            ..fixture.registrar(true)
        };
        let (pending, _) = client_request("laptop");

        let error = registrar
            .prepare(Request::from_message(pending.message()).unwrap())
            .err()
            .unwrap();

        assert!(!error.to_string().contains("wg0"));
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
