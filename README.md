# wgsrv

`wgsrv` runs a WireGuard server and registers clients with one command on each
side. You copy no keys by hand. Every peer gets a preshared key that both sides
negotiate with ML-KEM-768, so recorded traffic stays protected against a future
quantum computer.

There is no daemon and no database: one binary, one TOML file, and the kernel's
WireGuard. This is a maintained fork of
[swillner/wgsrv](https://github.com/swillner/wgsrv).

## Quick Start

On the server, create a network and wait for a client:

```sh
sudo wgsrv network add wg0 --ipv4 10.23.0.0/24 --ipv6 fd23::/64 51820
sudo wgsrv peer register wg0
```

On the client, register and install the tunnel:

```sh
sudo wgsrv client register vpn.example.org laptop \
    --output /etc/wireguard/wg0.conf --enable --restart
```

Confirm the request on the server, check that both sides show the same
verification code, and the client is connected.

## Install

Download the archive for your platform from the
[releases](https://github.com/cl445/wgsrv/releases), check it and unpack it.
The archives are compressed with zstd, so install `zstd` first if it is
missing (`apt install zstd`, `brew install zstd`):

```sh
sha256sum -c wgsrv-v0.4.0-x86_64-unknown-linux-musl.tar.zst.sha256
zstd -dc wgsrv-v0.4.0-x86_64-unknown-linux-musl.tar.zst | tar xf -
sudo install -m 755 wgsrv-v0.4.0-x86_64-unknown-linux-musl/wgsrv /usr/local/bin/wgsrv
```

| Platform | Archive | Can run |
|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-musl` | server and client |
| Linux ARM64 | `aarch64-unknown-linux-musl` | server and client |
| macOS Apple Silicon | `aarch64-apple-darwin` | client |
| macOS Intel | `x86_64-apple-darwin` | client |

The Linux binaries are statically linked and run on any distribution. On macOS,
use `shasum -a 256 -c` instead of `sha256sum -c`.

The macOS binaries are not signed or notarized. If macOS refuses to start
`wgsrv` because it cannot verify the developer, remove the quarantine flag once:

```sh
sudo xattr -d com.apple.quarantine /usr/local/bin/wgsrv
```

Browsers set this flag on downloads, `curl` does not.

Use the same version on the server and on all clients. A client and a server
from different protocol versions refuse to talk to each other and say so.

To build from source, install Rust 1.89 or newer and run:

```sh
cargo build --release
sudo install -m 755 target/release/wgsrv /usr/local/bin/wgsrv
```

### Requirements

- **Server:** Linux with the WireGuard kernel module, run as root.
- **Linux client:** `wireguard-tools` for `wg-quick`.
- **macOS client:** the WireGuard app (import the written config) or
  `wireguard-tools` from Homebrew.

## Server

### Create A Network

```sh
sudo wgsrv network add wg0 --ipv4 10.23.0.0/24 --ipv6 fd23::/64 51820
```

This creates the interface `wg0`, generates the server key and brings the
network up. The server takes the first address of each range, here `10.23.0.1`
and `fd23::1`. Clients get the following addresses. `--mtu` changes the default
MTU of 1280.

### Firewall

Open these ports on the server:

- the WireGuard port of each network, here UDP `51820`
- TCP `52001` while `wgsrv peer register` waits for a client

### Forwarding

Clients route the whole network range through the tunnel. They reach the server
right away. To let clients reach each other, enable forwarding on the server:

```sh
sudo sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
```

`wgsrv` does not set up NAT or route internet traffic.

### Start At Boot

The networks live only in the kernel until the next reboot. The included
`wgsrv.service` brings them up at boot and down at shutdown:

```sh
sudo install -m 644 wgsrv.service /etc/systemd/system/wgsrv.service
sudo systemctl daemon-reload
sudo systemctl enable --now wgsrv.service
```

## Clients

### Register A Client

Start the registration on the server. It prints the matching client command
and waits for a valid request:

```sh
sudo wgsrv peer register wg0
```

Then register on the client:

```sh
sudo wgsrv client register vpn.example.org laptop \
    --output /etc/wireguard/wg0.conf --enable --restart
```

1. The client generates its keys and sends its name and public key.
2. The server shows the request and the addresses it will assign. Confirm with
   `y`.
3. Both sides print a verification code such as `4F2A-91C3-0B7E`. Confirm on
   the client that the codes match.
4. The client writes the `wg-quick` config with mode `600`.

| Client option | Effect |
|---|---|
| `--output FILE` | write the config to `FILE` instead of printing it |
| `--enable` | enable `wg-quick@<name>.service` so the tunnel starts at boot |
| `--restart` | restart `wg-quick@<name>.service` now |
| `--keepalive` | send keepalives every 25 seconds, for clients behind NAT |
| `--manual` | exchange copy-and-paste blocks instead of connecting |

`--enable` and `--restart` need Linux and an output file in `/etc/wireguard`.
The server address may include a port, such as `vpn.example.org:4000` or
`[2001:db8::1]:4000`.

| Server option | Effect |
|---|---|
| `--listen ADDR` | accept the client on `ADDR` instead of `0.0.0.0:52001` |
| `--manual` | exchange copy-and-paste blocks instead of listening |
| `--replace PEER` | let the existing peer `PEER` register new keys |
| `--no-preshared-key` | register the peer without a preshared key |

### Without A Direct Connection

If the client cannot reach TCP port 52001, use `--manual` on both sides:

```sh
sudo wgsrv peer register wg0 --manual
wgsrv client register vpn.example.org laptop --manual --output wg0.conf
```

The client prints a request block. Paste it on the server, which answers with a
response block to paste back on the client. The blocks carry the same messages
as the TCP connection, so manual mode is just as safe and never shows the
preshared key.

### Replace Keys

To move a peer to a new device, or to give a peer from wgsrv 0.3 a preshared
key, let it register again under its name:

```sh
sudo wgsrv peer register wg0 --replace laptop
```

The server accepts only this peer and keeps its addresses. If the server cannot
apply the new keys, the old ones stay in place. Once the server has sent its
response, the old keys no longer work, so run the client over a connection that
does not use the tunnel of the peer you are replacing.

## Day-To-Day Commands

| Command | Purpose |
|---|---|
| `wgsrv network list` | list networks (alias `ls`) |
| `wgsrv network show wg0` | show a network, including its private key |
| `wgsrv network up [wg0]` | bring one or all networks up |
| `wgsrv network down [wg0]` | bring one or all networks down |
| `wgsrv network delete wg0` | delete a network and its interface (alias `rm`) |
| `wgsrv peer list wg0` | list peers with last handshake and traffic (alias `ls`) |
| `wgsrv peer show wg0 laptop` | show a peer, including its preshared key |
| `wgsrv peer delete wg0 laptop` | remove a peer (alias `rm`) |
| `wgsrv completions bash` | print shell completions for bash, zsh, fish, elvish or powershell |

Server commands need root. `wgsrv --help` and `wgsrv <command> --help` describe
every option.

## How It Works

The registration connection is plain TCP. The preshared key never crosses it:

1. The client sends its name, its WireGuard public key and a fresh ML-KEM-768
   public key.
2. The server encapsulates a shared secret against the ML-KEM key and sends
   back the ciphertext together with the addresses, its public key and the port.
3. Both sides derive the preshared key with SHA-256 from the shared secret and
   a hash over both messages.
4. The verification code is the first 48 bits of that hash.

What this protects:

- **Recorded traffic:** WireGuard mixes the preshared key into every handshake.
  Someone who records the registration and the tunnel today cannot decrypt it
  later, even with a quantum computer that breaks Curve25519.
- **Tampering during registration:** an attacker in the middle produces
  different messages on each side, so the verification codes differ. That is
  why the client asks you to compare them.

Limits:

- The verification code only helps if you compare it. Without the comparison, an
  active attacker can register in place of the client.
- `wgsrv peer register` accepts any client that can reach its port while it
  waits. You see and confirm every request, but keep the waiting time short or
  restrict access with `--listen` or the firewall.
- The ML-KEM implementation comes from the
  [`ml-kem`](https://crates.io/crates/ml-kem) crate, which has not been
  independently audited.

## Configuration File

The server keeps everything in `/etc/wireguard/wgsrv.toml`. Use `--config` to
choose another file.

```toml
[networks.wg0]
ipv4 = "10.23.0.0/24"
ipv6 = "fd23::/64"
port = 51820
mtu = 1280
private_key = "<base64>"

[networks.wg0.peers.laptop]
public_key = "<base64>"
preshared_key = "<base64>"
ipv4 = "10.23.0.2"
ipv6 = "fd23::2"
```

`wgsrv` locks the file while changing it and writes it with mode `600`. It
contains every private and preshared key of the server, so back it up like any
other secret.

## Upgrading From 0.3

Version 0.4 replaces `scripts/register-client.sh` with `wgsrv client` and the
JSON settings with TOML. After installing 0.4 on the server, convert the
settings before the next `network up` or reboot:

```sh
sudo wgsrv migrate
sudo wgsrv network list
```

`migrate` reads `/etc/wireguard/wgsrv.json` and writes
`/etc/wireguard/wgsrv.toml`. Peers keep their addresses and keys, and their
clients keep working. Delete the JSON file once the list looks right. New
registrations need `wgsrv` 0.4 on the client. Use `--replace` to give old peers
a preshared key.

## Development

```sh
cargo test
cargo build && sudo BIN=target/debug/wgsrv tests/e2e.sh
```

`cargo test` runs on Linux and macOS and covers the registration end to end in
one process. `tests/e2e.sh` needs Linux, root, `wireguard-tools`,
`iputils-ping` and `netcat-openbsd`. It registers clients against a real
WireGuard interface, brings up their tunnels from a separate network namespace
and checks that a wrong preshared key blocks the tunnel.

## License

MIT, see `LICENSE`. The release binaries are statically linked and include
[`wireguard-control`](https://crates.io/crates/wireguard-control), which is
licensed under LGPL-2.1-or-later. Its source and the source of `wgsrv` are
public, so you can rebuild the binaries with modified versions.
