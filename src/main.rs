use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use wgsrv::Result;
use wgsrv::client;
use wgsrv::config::{self, ConfigStore};
use wgsrv::prompt::Terminal;

#[derive(Parser)]
#[command(
    author,
    version,
    about = "WireGuard server with quantum-safe client registration"
)]
struct Cli {
    #[arg(
        long,
        global = true,
        default_value = "/etc/wireguard/wgsrv.toml",
        help = "Server configuration file"
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[cfg(target_os = "linux")]
    #[command(
        subcommand,
        visible_alias = "net",
        about = "Manage networks on this server"
    )]
    Network(server::NetworkCommand),
    #[cfg(target_os = "linux")]
    #[command(subcommand, about = "Manage peers of a network on this server")]
    Peer(server::PeerCommand),
    #[command(subcommand, about = "Register this machine with a wgsrv server")]
    Client(ClientCommand),
    #[command(about = "Convert settings of wgsrv 0.3 and older")]
    Migrate {
        #[arg(
            long,
            default_value = "/etc/wireguard/wgsrv.json",
            help = "Legacy JSON settings file"
        )]
        from: PathBuf,
    },
    #[command(about = "Print shell completions")]
    Completions {
        #[arg(help = "Shell to generate completions for")]
        shell: Shell,
    },
}

#[derive(Subcommand)]
enum ClientCommand {
    #[command(about = "Register with a server and write the WireGuard config")]
    Register {
        #[arg(help = "Server host, optionally with registration port: host:port or [ipv6]:port")]
        server: String,

        #[arg(help = "Name of this peer on the server")]
        name: String,

        #[arg(long, help = "Exchange copy-and-paste blocks instead of connecting")]
        manual: bool,

        #[arg(
            long,
            help = "Send keepalives every 25 seconds, for clients behind NAT"
        )]
        keepalive: bool,

        #[arg(long, help = "Write the config to this file instead of printing it")]
        output: Option<PathBuf>,

        #[arg(
            long,
            requires = "output",
            help = "Enable wg-quick@<name>.service for the written config"
        )]
        enable: bool,

        #[arg(
            long,
            requires = "output",
            help = "Restart wg-quick@<name>.service for the written config"
        )]
        restart: bool,
    },
}

#[cfg(target_os = "linux")]
mod server {
    use super::*;
    use ipnetwork::{Ipv4Network, Ipv6Network};
    use std::net::SocketAddr;
    use wgsrv::client::DEFAULT_REGISTRATION_PORT;
    use wgsrv::config::DEFAULT_MTU;
    use wgsrv::server::{self, RegisterOptions};

    #[derive(Subcommand)]
    pub enum NetworkCommand {
        #[command(about = "Create a network and bring it up")]
        Add {
            #[arg(help = "Network name, also used as interface name")]
            name: String,

            #[arg(long, help = "IPv4 range, e.g. 10.23.0.0/24")]
            ipv4: Ipv4Network,

            #[arg(long, help = "IPv6 range, e.g. fd23::/64")]
            ipv6: Ipv6Network,

            #[arg(long, default_value_t = DEFAULT_MTU, help = "MTU of the interface")]
            mtu: u16,

            #[arg(help = "UDP port WireGuard listens on")]
            port: u16,
        },
        #[command(visible_alias = "rm", about = "Delete a network and its interface")]
        Delete {
            #[arg(help = "Network name")]
            name: String,
        },
        #[command(about = "Bring networks down")]
        Down {
            #[arg(help = "Network name, all networks if omitted")]
            name: Option<String>,
        },
        #[command(visible_alias = "ls", about = "List networks")]
        List,
        #[command(about = "Show a network including its private key")]
        Show {
            #[arg(help = "Network name")]
            name: String,
        },
        #[command(about = "Bring networks up")]
        Up {
            #[arg(help = "Network name, all networks if omitted")]
            name: Option<String>,
        },
    }

    #[derive(Subcommand)]
    pub enum PeerCommand {
        #[command(visible_alias = "rm", about = "Delete a peer")]
        Delete {
            #[arg(help = "Network name")]
            network: String,

            #[arg(help = "Peer name")]
            peer: String,
        },
        #[command(visible_alias = "ls", about = "List peers with handshake and traffic")]
        List {
            #[arg(help = "Network name")]
            network: String,
        },
        #[command(about = "Wait for a client and register it")]
        Register {
            #[arg(help = "Network name")]
            network: String,

            #[arg(
                long,
                default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_REGISTRATION_PORT)),
                help = "Address to accept the client connection on"
            )]
            listen: SocketAddr,

            #[arg(
                long,
                conflicts_with = "listen",
                help = "Exchange copy-and-paste blocks instead of listening"
            )]
            manual: bool,

            #[arg(long, help = "Register the peer without a preshared key")]
            no_preshared_key: bool,

            #[arg(
                long,
                value_name = "PEER",
                help = "Let this existing peer register new keys, keeping its addresses"
            )]
            replace: Option<String>,
        },
        #[command(about = "Show a peer including its preshared key")]
        Show {
            #[arg(help = "Network name")]
            network: String,

            #[arg(help = "Peer name")]
            peer: String,
        },
    }

    pub fn run_network(store: &ConfigStore, command: NetworkCommand) -> Result<()> {
        match command {
            NetworkCommand::Add {
                name,
                ipv4,
                ipv6,
                mtu,
                port,
            } => server::network_add(store, &name, ipv4, ipv6, port, mtu),
            NetworkCommand::Delete { name } => server::network_delete(store, &name, &mut Terminal),
            NetworkCommand::Down { name } => server::network_down(store, name.as_deref()),
            NetworkCommand::List => server::network_list(store),
            NetworkCommand::Show { name } => server::network_show(store, &name),
            NetworkCommand::Up { name } => server::network_up(store, name.as_deref()),
        }
    }

    pub fn run_peer(store: &ConfigStore, command: PeerCommand) -> Result<()> {
        match command {
            PeerCommand::Delete { network, peer } => {
                server::peer_delete(store, &network, &peer, &mut Terminal)
            }
            PeerCommand::List { network } => server::peer_list(store, &network),
            PeerCommand::Register {
                network,
                listen,
                manual,
                no_preshared_key,
                replace,
            } => server::peer_register(
                store,
                &network,
                &RegisterOptions {
                    listen: (!manual).then_some(listen),
                    preshared_key: !no_preshared_key,
                    replace,
                },
                &mut Terminal,
            ),
            PeerCommand::Show { network, peer } => server::peer_show(store, &network, &peer),
        }
    }
}

fn migrate(store: &ConfigStore, from: &PathBuf) -> Result<()> {
    let json = std::fs::read_to_string(from)
        .map_err(|e| format!("Could not read {}: {}", from.display(), e))?;
    let converted = config::import_legacy(&json)?;
    store.create(&converted)?;
    println!(
        "Wrote {} with {} networks. Check it, then remove {}.",
        store.path().display(),
        converted.networks.len(),
        from.display()
    );
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let store = ConfigStore::new(cli.config);
    match cli.command {
        #[cfg(target_os = "linux")]
        Command::Network(command) => server::run_network(&store, command),
        #[cfg(target_os = "linux")]
        Command::Peer(command) => server::run_peer(&store, command),
        Command::Client(ClientCommand::Register {
            server,
            name,
            manual,
            keepalive,
            output,
            enable,
            restart,
        }) => client::register(
            &client::Options {
                server,
                name,
                manual,
                keepalive,
                output,
                enable,
                restart,
            },
            &mut Terminal,
        ),
        Command::Migrate { from } => migrate(&store, &from),
        Command::Completions { shell } => {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "wgsrv", &mut script);
            match std::io::stdout().write_all(&script) {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
                _ => Ok(()),
            }
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }
}
