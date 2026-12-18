use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use wgsrv::Result;
use wgsrv::client;
use wgsrv::config::{self, ConfigStore};
use wgsrv::prompt::Terminal;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/wireguard/wgsrv.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[cfg(target_os = "linux")]
    #[command(subcommand, about = "Manage networks on this server")]
    Network(server::NetworkCommand),
    #[cfg(target_os = "linux")]
    #[command(subcommand, about = "Manage peers of a network on this server")]
    Peer(server::PeerCommand),
    #[command(subcommand, about = "Register this machine with a wgsrv server")]
    Client(ClientCommand),
    #[command(about = "Convert settings of wgsrv 0.3 and older")]
    Migrate {
        #[arg(long, default_value = "/etc/wireguard/wgsrv.json")]
        from: PathBuf,
    },
}

#[derive(Subcommand)]
enum ClientCommand {
    Register {
        server: String,

        name: String,

        #[arg(long)]
        manual: bool,

        #[arg(long)]
        keepalive: bool,

        #[arg(long)]
        output: Option<PathBuf>,

        #[arg(long, requires = "output")]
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
    use wgsrv::server;

    #[derive(Subcommand)]
    pub enum NetworkCommand {
        Add {
            name: String,

            #[arg(long)]
            ipv4: Ipv4Network,

            #[arg(long)]
            ipv6: Ipv6Network,

            #[arg(long, default_value_t = DEFAULT_MTU)]
            mtu: u16,

            port: u16,
        },
        Delete {
            name: String,
        },
        Down {
            name: Option<String>,
        },
        List,
        Show {
            name: String,
        },
        Up {
            name: Option<String>,
        },
    }

    #[derive(Subcommand)]
    pub enum PeerCommand {
        Delete {
            network: String,

            peer: String,
        },
        List {
            network: String,
        },
        Register {
            network: String,

            #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_REGISTRATION_PORT)))]
            listen: SocketAddr,

            #[arg(long, conflicts_with = "listen")]
            manual: bool,

            #[arg(long)]
            no_preshared_key: bool,
        },
        Show {
            network: String,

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
            } => server::peer_register(
                store,
                &network,
                (!manual).then_some(listen),
                !no_preshared_key,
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
            restart,
        }) => client::register(
            &client::Options {
                server,
                name,
                manual,
                keepalive,
                output,
                restart,
            },
            &mut Terminal,
        ),
        Command::Migrate { from } => migrate(&store, &from),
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
