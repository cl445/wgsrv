use crate::Result;
use crate::addresses::{FIRST_PEER_INDEX, SERVER_INDEX, last_peer_index, nth_ipv4, nth_ipv6};
use ipnetwork::{Ipv4Network, Ipv6Network};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use wireguard_control::Key;

pub const DEFAULT_MTU: u16 = 1280;
const MAX_NAME_LENGTH: usize = 64;
const MAX_INTERFACE_NAME_LENGTH: usize = 15;

#[derive(Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub networks: BTreeMap<String, Network>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub ipv4: Ipv4Network,
    pub ipv6: Ipv6Network,
    pub port: u16,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(with = "base64_key")]
    pub private_key: Key,
    #[serde(default)]
    pub peers: BTreeMap<String, Peer>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    #[serde(with = "base64_key")]
    pub public_key: Key,
    #[serde(
        default,
        with = "optional_base64_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub preshared_key: Option<Key>,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

impl Config {
    pub fn network(&self, name: &str) -> Result<&Network> {
        self.networks
            .get(name)
            .ok_or_else(|| unknown("network", name, self.networks.keys()))
    }

    pub fn network_mut(&mut self, name: &str) -> Result<&mut Network> {
        if !self.networks.contains_key(name) {
            return Err(unknown("network", name, self.networks.keys()));
        }
        Ok(self.networks.get_mut(name).expect("checked above"))
    }
}

fn unknown<'a>(
    what: &str,
    name: &str,
    available: impl Iterator<Item = &'a String>,
) -> crate::Error {
    let available = available.map(String::as_str).collect::<Vec<_>>();
    if available.is_empty() {
        format!("Unknown {} {}, there are none yet", what, name).into()
    } else {
        format!(
            "Unknown {} {}, available: {}",
            what,
            name,
            available.join(", ")
        )
        .into()
    }
}

impl Network {
    pub fn new(ipv4: Ipv4Network, ipv6: Ipv6Network, port: u16, mtu: u16) -> Result<Self> {
        let network = Self {
            ipv4,
            ipv6,
            port,
            mtu,
            private_key: Key::generate_private(),
            peers: BTreeMap::new(),
        };
        network.server_addresses()?;
        if last_peer_index(ipv4, ipv6) < FIRST_PEER_INDEX {
            return Err("Network is too small for any peer".into());
        }
        Ok(network)
    }

    pub fn peer(&self, name: &str) -> Result<&Peer> {
        self.peers
            .get(name)
            .ok_or_else(|| unknown("peer", name, self.peers.keys()))
    }

    pub fn public_key(&self) -> Key {
        self.private_key.get_public()
    }

    pub fn server_addresses(&self) -> Result<(Ipv4Network, Ipv6Network)> {
        let ipv4 = nth_ipv4(self.ipv4, SERVER_INDEX).ok_or("IPv4 network has no server address")?;
        let ipv6 = nth_ipv6(self.ipv6, SERVER_INDEX).ok_or("IPv6 network has no server address")?;
        Ok((
            Ipv4Network::new(ipv4, self.ipv4.prefix())?,
            Ipv6Network::new(ipv6, self.ipv6.prefix())?,
        ))
    }

    pub fn peer_addresses(&self, peer: &Peer) -> Result<(Ipv4Network, Ipv6Network)> {
        Ok((
            Ipv4Network::new(peer.ipv4, self.ipv4.prefix())?,
            Ipv6Network::new(peer.ipv6, self.ipv6.prefix())?,
        ))
    }

    pub fn check_registration(&self, name: &str, public_key: &Key, replacing: bool) -> Result<()> {
        validate_name(name, MAX_NAME_LENGTH, "peer name")?;
        match (replacing, self.peers.contains_key(name)) {
            (true, false) => return Err(format!("Peer {} is not registered", name).into()),
            (false, true) => {
                return Err(format!(
                    "Peer {} is already registered, the server can replace its keys with --replace {}",
                    name, name
                )
                .into());
            }
            _ => {}
        }
        if self.peers.iter().any(|(existing, peer)| {
            peer.public_key == *public_key && (!replacing || existing != name)
        }) {
            return Err("Public key is already registered to another peer".into());
        }
        Ok(())
    }

    pub fn check_addresses_free(&self, ipv4: Ipv4Addr, ipv6: Ipv6Addr) -> Result<()> {
        if self
            .peers
            .values()
            .any(|peer| peer.ipv4 == ipv4 || peer.ipv6 == ipv6)
        {
            return Err("Addresses are already in use".into());
        }
        Ok(())
    }

    pub fn allocate_addresses(&self) -> Result<(Ipv4Addr, Ipv6Addr)> {
        (FIRST_PEER_INDEX..=last_peer_index(self.ipv4, self.ipv6))
            .filter_map(|index| Some((nth_ipv4(self.ipv4, index)?, nth_ipv6(self.ipv6, index)?)))
            .find(|(ipv4, ipv6)| self.check_addresses_free(*ipv4, *ipv6).is_ok())
            .ok_or_else(|| "No free addresses left in network".into())
    }
}

pub fn validate_interface_name(name: &str) -> Result<()> {
    validate_name(name, MAX_INTERFACE_NAME_LENGTH, "network name")
}

fn validate_name(name: &str, max_length: usize, what: &str) -> Result<()> {
    let valid = (1..=max_length).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !name.starts_with(['-', '.']);
    if valid {
        Ok(())
    } else {
        Err(format!(
            "Invalid {} {:?}: use up to {} letters, digits, '-', '_' or '.'",
            what, name, max_length
        )
        .into())
    }
}

pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Config> {
        match fs::read_to_string(&self.path) {
            Ok(content) => Ok(toml::from_str(&content)
                .map_err(|e| format!("Invalid configuration {}: {}", self.path.display(), e))?),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let legacy = self.path.with_extension("json");
                if legacy.exists() {
                    return Err(format!(
                        "Found legacy settings {}, convert them with `wgsrv migrate`",
                        legacy.display()
                    )
                    .into());
                }
                Ok(Config::default())
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn update<T>(&self, change: impl FnOnce(&mut Config) -> Result<T>) -> Result<T> {
        let _lock = self.lock()?;
        let mut config = self.load()?;
        let value = change(&mut config)?;
        self.save(&config)?;
        Ok(value)
    }

    pub fn create(&self, config: &Config) -> Result<()> {
        let _lock = self.lock()?;
        if self.path.exists() {
            return Err(format!("{} already exists", self.path.display()).into());
        }
        self.save(config)
    }

    fn lock(&self) -> Result<File> {
        let mut lock_path = self.path.clone().into_os_string();
        lock_path.push(".lock");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        file.lock()?;
        Ok(file)
    }

    fn save(&self, config: &Config) -> Result<()> {
        let content = toml::to_string_pretty(config)?;
        let directory = self
            .path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let filename = self.path.file_name().ok_or("Invalid configuration path")?;
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let temp = directory.join(format!(
            ".{}.tmp.{}.{}",
            filename.to_string_lossy(),
            std::process::id(),
            nanos
        ));

        let result = (|| -> Result<()> {
            let mut file = open_private(&temp)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            File::open(directory)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
}

fn open_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

#[derive(Deserialize)]
struct LegacySettings {
    networks: HashMap<String, LegacyNetwork>,
}

#[derive(Deserialize)]
struct LegacyNetwork {
    net4: Ipv4Network,
    net6: Ipv6Network,
    port: u16,
    #[serde(with = "base64_key")]
    private_key: Key,
    peers: HashMap<String, LegacyPeer>,
}

#[derive(Deserialize)]
struct LegacyPeer {
    #[serde(with = "base64_key")]
    public_key: Key,
    #[serde(default, with = "optional_base64_key")]
    preshared_key: Option<Key>,
    id: u32,
}

pub fn import_legacy(json: &str) -> Result<Config> {
    let legacy: LegacySettings = serde_json::from_str(json)?;
    let mut config = Config::default();
    for (name, legacy_network) in legacy.networks {
        let mut peers = BTreeMap::new();
        for (peer_name, peer) in legacy_network.peers {
            let ipv4 = nth_ipv4(legacy_network.net4, peer.id)
                .ok_or_else(|| format!("Peer {} has no IPv4 address", peer_name))?;
            let ipv6 = nth_ipv6(legacy_network.net6, peer.id)
                .ok_or_else(|| format!("Peer {} has no IPv6 address", peer_name))?;
            peers.insert(
                peer_name,
                Peer {
                    public_key: peer.public_key,
                    preshared_key: peer.preshared_key,
                    ipv4,
                    ipv6,
                },
            );
        }
        config.networks.insert(
            name,
            Network {
                ipv4: legacy_network.net4,
                ipv6: legacy_network.net6,
                port: legacy_network.port,
                mtu: DEFAULT_MTU,
                private_key: legacy_network.private_key,
                peers,
            },
        );
    }
    Ok(config)
}

mod base64_key {
    use super::*;

    pub fn serialize<S: Serializer>(key: &Key, serializer: S) -> Result<S::Ok, S::Error> {
        key.to_base64().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Key, D::Error> {
        let value = String::deserialize(deserializer)?;
        Key::from_base64(&value).map_err(serde::de::Error::custom)
    }
}

mod optional_base64_key {
    use super::*;

    pub fn serialize<S: Serializer>(key: &Option<Key>, serializer: S) -> Result<S::Ok, S::Error> {
        key.as_ref().map(Key::to_base64).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Key>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|value| Key::from_base64(&value).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn test_network() -> Network {
        Network::new(
            "10.0.0.0/24".parse().unwrap(),
            "fd00::/64".parse().unwrap(),
            51820,
            DEFAULT_MTU,
        )
        .unwrap()
    }

    pub fn test_peer(network: &Network) -> Peer {
        let (ipv4, ipv6) = network.allocate_addresses().unwrap();
        Peer {
            public_key: Key::generate_private().get_public(),
            preshared_key: Some(Key::generate_preshared()),
            ipv4,
            ipv6,
        }
    }

    pub fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("wgsrv-{}-{}-{}", name, std::process::id(), nanos));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn round_trips_through_toml() {
        let mut config = Config::default();
        let mut network = test_network();
        let peer = test_peer(&network);
        network.peers.insert("laptop".to_string(), peer);
        config.networks.insert("wg0".to_string(), network);

        let text = toml::to_string_pretty(&config).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();

        assert!(parsed == config);
    }

    #[test]
    fn allocates_lowest_free_addresses() {
        let mut network = test_network();
        let first = test_peer(&network);
        network.peers.insert("first".to_string(), first);

        assert_eq!(
            network.allocate_addresses().unwrap(),
            ("10.0.0.3".parse().unwrap(), "fd00::3".parse().unwrap())
        );
    }

    #[test]
    fn rejects_duplicate_name_and_public_key() {
        let mut network = test_network();
        let peer = test_peer(&network);
        let public_key = peer.public_key.clone();
        network.peers.insert("laptop".to_string(), peer);

        assert!(
            network
                .check_registration("laptop", &Key::zero(), false)
                .is_err()
        );
        assert!(
            network
                .check_registration("desktop", &public_key, false)
                .is_err()
        );
        assert!(
            network
                .check_registration("desktop", &Key::zero(), false)
                .is_ok()
        );
        assert!(
            network
                .check_registration("laptop", &public_key, true)
                .is_ok()
        );
        assert!(
            network
                .check_registration("laptop", &Key::zero(), true)
                .is_ok()
        );
        assert!(
            network
                .check_registration("desktop", &Key::zero(), true)
                .is_err()
        );
    }

    #[test]
    fn rejects_invalid_names() {
        let network = test_network();

        for name in ["", "a b", "evil\nname", "-flag", &"x".repeat(65)] {
            assert!(
                network
                    .check_registration(name, &Key::zero(), false)
                    .is_err(),
                "{name:?}"
            );
        }
        assert!(validate_interface_name("wg-office0").is_ok());
        assert!(validate_interface_name("wireguard-office").is_err());
    }

    #[test]
    fn unknown_names_list_available_ones() {
        let mut config = Config::default();

        assert!(
            config
                .network("wg0")
                .err()
                .unwrap()
                .to_string()
                .contains("none yet")
        );

        let mut network = test_network();
        network
            .peers
            .insert("laptop".to_string(), test_peer(&network));
        config.networks.insert("wg0".to_string(), network);

        assert!(
            config
                .network("wg1")
                .err()
                .unwrap()
                .to_string()
                .ends_with("available: wg0")
        );
        assert!(
            config
                .network("wg0")
                .unwrap()
                .peer("phone")
                .err()
                .unwrap()
                .to_string()
                .ends_with("available: laptop")
        );
    }

    #[test]
    fn imports_legacy_settings() {
        let key = Key::generate_private();
        let json = format!(
            r#"{{"networks": {{"wg0": {{"domain": "wg0", "net4": "10.0.0.0/24", "net6": "fd00::/64",
                "port": 51820, "private_key": "{0}", "peers": {{
                "old": {{"public_key": "{1}", "id": 2}},
                "new": {{"public_key": "{2}", "preshared_key": "{0}", "id": 5}}}}}}}}}}"#,
            key.to_base64(),
            Key::zero().to_base64(),
            key.get_public().to_base64()
        );

        let config = import_legacy(&json).unwrap();

        let network = config.network("wg0").unwrap();
        assert_eq!(
            network.peers["old"].ipv4,
            "10.0.0.2".parse::<Ipv4Addr>().unwrap()
        );
        assert!(network.peers["old"].preshared_key.is_none());
        assert_eq!(
            network.peers["new"].ipv6,
            "fd00::5".parse::<Ipv6Addr>().unwrap()
        );
        assert!(network.peers["new"].preshared_key.is_some());
    }

    #[test]
    fn saves_with_owner_only_permissions() {
        let dir = temp_dir("permissions");
        let store = ConfigStore::new(dir.join("wgsrv.toml"));

        store
            .update(|config| {
                config.networks.insert("wg0".to_string(), test_network());
                Ok(())
            })
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(store.load().unwrap().networks.contains_key("wg0"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_update_leaves_file_unchanged() {
        let dir = temp_dir("failed-update");
        let store = ConfigStore::new(dir.join("wgsrv.toml"));
        store.create(&Config::default()).unwrap();
        let before = fs::read_to_string(store.path()).unwrap();

        let result = store.update(|config| {
            config.networks.insert("wg0".to_string(), test_network());
            Err::<(), _>("fail".into())
        });

        assert!(result.is_err());
        assert_eq!(fs::read_to_string(store.path()).unwrap(), before);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_file_with_legacy_settings_asks_for_migration() {
        let dir = temp_dir("legacy");
        fs::write(dir.join("wgsrv.json"), "{}").unwrap();

        let error = ConfigStore::new(dir.join("wgsrv.toml"))
            .load()
            .err()
            .unwrap();

        assert!(error.to_string().contains("wgsrv migrate"));
        fs::remove_dir_all(dir).unwrap();
    }
}
