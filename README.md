# wgsrv

This is a maintained fork of [swillner/wgsrv](https://github.com/swillner/wgsrv).

`wgsrv` runs a WireGuard server from a single configuration file and
registers clients with one command on the server and one on the client. The
client gets a working config, and you don't copy public keys back and forth.

It is intentionally simple. There is no daemon and no database. The server state
lives in `/etc/wireguard/wgsrv.toml` unless you pass another path with
`--config`.

## What It Does

- creates and removes WireGuard networks and brings them up and down
- allocates peer addresses from the configured IPv4 and IPv6 networks
- registers clients over a short-lived TCP connection or by copy and paste
- gives every new peer a preshared key that both sides derive with ML-KEM-768,
  so recorded traffic stays protected against future quantum computers

The same binary is server and client. The server commands (`network`, `peer`)
need Linux and root. The client command (`client`) also runs on macOS.

## Build

```sh
cargo build --release
sudo install -m 755 target/release/wgsrv /usr/bin/wgsrv
```

Install the same version on the server and on every client.

## Server Setup

Create a network:

```sh
sudo wgsrv network add wg0 --ipv4 10.23.0.0/24 --ipv6 fd23::/64 51820
```

This creates the WireGuard interface, generates the server key, and writes the
network to the configuration file. The server uses the first address of each
range, here `10.23.0.1` and `fd23::1`. Use `--mtu` to change the default MTU of
1280.

Bring networks up or down, all of them or a single one:

```sh
sudo wgsrv network up
sudo wgsrv network down wg0
```

List or inspect networks:

```sh
sudo wgsrv network list
sudo wgsrv network show wg0
```

`network show` prints the private key, so treat its output accordingly.

## Register A Client

On the server, start a registration for the network:

```sh
sudo wgsrv peer register wg0
```

It listens on `0.0.0.0:52001` until a valid request arrives. Use `--listen` to
choose another address.

On the client, run:

```sh
sudo wgsrv client register vpn.example.org laptop --output /etc/wireguard/wg0.conf --restart
```

The client generates its keys and sends its name and public key. The server
shows the request and asks you to confirm it. The client then receives its
addresses and the server's public key and writes a `wg-quick` config with mode
`600`. `--restart` restarts the matching `wg-quick@wg0.service`. Without
`--output`, the client prints the config instead. Add `--keepalive` for clients
behind NAT.

Both sides print a short verification code such as `4F2A-91C3-0B7E`. The client
only writes its config after you confirm that the server shows the same code.
A mismatch means someone tampered with the connection: remove the peer with
`wgsrv peer delete`.

The registration connection is not encrypted, so the preshared key never
crosses it. The client sends an ML-KEM-768 public key, the server answers with a
ciphertext, and both sides derive the preshared key from the shared secret
inside it. To register a peer without a preshared key, pass
`--no-preshared-key` on the server.

The server argument of the client may include a port, for example
`vpn.example.org:52001` or `[2001:db8::1]:52001`.

### Without A Direct Connection

If the client cannot reach the registration port, use manual mode on both
sides:

```sh
sudo wgsrv peer register wg0 --manual
wgsrv client register vpn.example.org laptop --manual
```

The client prints a request block. Paste it on the server, which answers with a
response block to paste back on the client. The blocks carry the same messages
as the TCP connection, so manual mode is just as safe and never shows the
preshared key.

### Managing Peers

```sh
sudo wgsrv peer list wg0
sudo wgsrv peer show wg0 laptop
sudo wgsrv peer delete wg0 laptop
```

## systemd

The repository includes `wgsrv.service`, a oneshot unit that brings all
configured networks up on start and down on stop.

```sh
sudo install -m 644 wgsrv.service /etc/systemd/system/wgsrv.service
sudo systemctl daemon-reload
sudo systemctl enable --now wgsrv.service
```

## Configuration File

The configuration is a TOML file, by default `/etc/wireguard/wgsrv.toml`. It
contains the networks, the server private keys and the keys and addresses of
all peers. `wgsrv` writes it with mode `600`. Back it up like any other
WireGuard server configuration.

## Upgrading From 0.3

Version 0.4 replaces `register-client.sh` with `wgsrv client` and the JSON
settings with TOML. Convert existing settings once:

```sh
sudo wgsrv migrate
```

This reads `/etc/wireguard/wgsrv.json` and writes `/etc/wireguard/wgsrv.toml`.
Existing peers keep their addresses and keys. Delete the JSON file once you
have checked the result. Clients that registered earlier keep working, but new
registrations need `wgsrv` 0.4 on the client.

## Development

`cargo test` runs on Linux and macOS. `tests/e2e.sh` registers clients against
a real WireGuard interface and checks the tunnel. It needs Linux, root,
`wireguard-tools`, `iputils-ping` and `netcat-openbsd`:

```sh
cargo build
sudo BIN=target/debug/wgsrv tests/e2e.sh
```

## License

MIT. See `LICENSE`.
