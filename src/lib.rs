pub mod addresses;
pub mod client;
pub mod config;
pub mod handshake;
pub mod prompt;
pub mod protocol;
pub mod registration;
pub mod wireguard;

#[cfg(target_os = "linux")]
pub mod netlink;
#[cfg(target_os = "linux")]
pub mod server;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T, E = Error> = std::result::Result<T, E>;
