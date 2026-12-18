#!/usr/bin/env bash
set -euo pipefail

BIN=${BIN:-target/debug/wgsrv}
BIN=$(realpath "$BIN")
WORK=$(mktemp -d)
CONFIG="$WORK/wgsrv.toml"
SERVER_IP=192.168.77.1
CLIENT_IP=192.168.77.2
TUNNEL_CONFIG=/etc/wireguard/wgsrve2e0.conf
FAILURES=0

cleanup() {
    ip netns exec wgsrv-client wg-quick down "$TUNNEL_CONFIG" >/dev/null 2>&1 || true
    rm -f "$TUNNEL_CONFIG"
    ip netns del wgsrv-client 2>/dev/null || true
    ip link del veth-wgsrv 2>/dev/null || true
    ip link del wg-e2e 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

pass() { printf 'ok   %s\n' "$1"; }
fail() {
    printf 'FAIL %s\n' "$1"
    FAILURES=$((FAILURES + 1))
}
check() {
    local name=$1
    shift
    if "$@"; then pass "$name"; else fail "$name"; fi
}

server() { "$BIN" --config "$CONFIG" "$@"; }
tunnel() {
    if ! ip netns exec wgsrv-client wg-quick "$1" "$TUNNEL_CONFIG" >"$WORK/wg-quick.log" 2>&1; then
        fail "wg-quick $1"
        cat "$WORK/wg-quick.log"
    fi
}
client() { ip netns exec wgsrv-client "$BIN" "$@"; }

ip netns add wgsrv-client
ip link add veth-wgsrv type veth peer name veth-client
ip link set veth-client netns wgsrv-client
ip addr add "$SERVER_IP/24" dev veth-wgsrv
ip link set veth-wgsrv up
ip netns exec wgsrv-client ip addr add "$CLIENT_IP/24" dev veth-client
ip netns exec wgsrv-client ip link set veth-client up
ip netns exec wgsrv-client ip link set lo up
ip netns exec wgsrv-client sysctl -qw net.ipv6.conf.all.disable_ipv6=0

server network add wg-e2e --ipv4 10.77.0.0/24 --ipv6 fd77::/64 51820
check "config file is private" test "$(stat -c %a "$CONFIG")" = 600

register() {
    local name=$1 answer=$2
    shift 2
    printf 'y\n' | server peer register wg-e2e --listen "$SERVER_IP:52001" "$@" >"$WORK/server.out" 2>&1 &
    local server_pid=$!
    sleep 1
    printf '%s\n' "$answer" | client client register "$SERVER_IP" "$name" --output "$WORK/$name.conf" \
        >"$WORK/client.out" 2>&1 || true
    wait "$server_pid" || true
}

register laptop y
check "client config is private" test "$(stat -c %a "$WORK/laptop.conf")" = 600
check "verification codes match" test \
    "$(grep -o 'Verification code: [0-9A-F-]*' "$WORK/server.out")" = \
    "$(grep -o 'Verification code: [0-9A-F-]*' "$WORK/client.out")"
client_psk=$(sed -n 's/^PresharedKey = //p' "$WORK/laptop.conf")
client_pub=$(sed -n 's/^PrivateKey = //p' "$WORK/laptop.conf" | wg pubkey)
kernel_psk=$(wg show wg-e2e preshared-keys | awk -v key="$client_pub" '$1 == key { print $2 }')
check "preshared key matches kernel" test -n "$client_psk" -a "$client_psk" = "$kernel_psk"

mkdir -p /etc/wireguard
install -m 600 "$WORK/laptop.conf" "$TUNNEL_CONFIG"
tunnel up
check "tunnel works over IPv4" bash -c "ip netns exec wgsrv-client ping -c 1 -W 3 10.77.0.1 >/dev/null"
check "tunnel works over IPv6" bash -c "ip netns exec wgsrv-client ping -c 1 -W 3 fd77::1 >/dev/null"
check "handshake used the preshared key" bash -c "wg show wg-e2e latest-handshakes | awk -v key='$client_pub' '\$1 == key && \$2 > 0' | grep -q ."
tunnel down

sed "s|^PresharedKey = .*|PresharedKey = $(wg genpsk)|" "$WORK/laptop.conf" >"$TUNNEL_CONFIG"
tunnel up
check "wrong preshared key blocks the tunnel" bash -c \
    "ip netns exec wgsrv-client wg show wgsrve2e0 >/dev/null && ! ip netns exec wgsrv-client ping -c 1 -W 3 10.77.0.1 >/dev/null"
tunnel down

register desktop y --no-preshared-key
check "--no-preshared-key omits key" bash -c "! grep -q PresharedKey '$WORK/desktop.conf'"

register laptop y
check "duplicate name is rejected" grep -q "already registered" "$WORK/client.out"

old_key=$(server peer show wg-e2e desktop | sed -n 's/^ *Public key: *//p')
old_ipv4=$(server peer show wg-e2e desktop | sed -n 's/^ *IPv4: *//p')
old_ipv6=$(server peer show wg-e2e desktop | sed -n 's/^ *IPv6: *//p')
register laptop y --replace desktop
check "--replace rejects other names" grep -q "only replaces the keys of peer desktop" "$WORK/client.out"
rm "$WORK/desktop.conf"
register desktop y --replace desktop
new_key=$(server peer show wg-e2e desktop | sed -n 's/^ *Public key: *//p')
check "--replace adds a preshared key" grep -q '^PresharedKey = ' "$WORK/desktop.conf"
check "--replace keeps the addresses" test \
    "$old_ipv4 $old_ipv6" = \
    "$(server peer show wg-e2e desktop | sed -n 's/^ *IPv4: *//p') $(server peer show wg-e2e desktop | sed -n 's/^ *IPv6: *//p')"
check "--replace swaps the public key" test -n "$new_key" -a "$new_key" != "$old_key"
check "--replace removes the old key from the kernel" bash -c "! wg show wg-e2e peers | grep -qxF '$old_key'"
check "--replace installs the new key in the kernel" bash -c "wg show wg-e2e peers | grep -qxF '$new_key'"

printf 'y\n' | server peer register wg-e2e --listen "$SERVER_IP:52001" >"$WORK/server.out" 2>&1 &
server_pid=$!
sleep 1
printf 'laptop\nAAAA\n' | ip netns exec wgsrv-client timeout 3 nc "$SERVER_IP" 52001 >/dev/null || true
ip netns exec wgsrv-client bash -c "sleep 12 | timeout 13 nc $SERVER_IP 52001 >/dev/null" || true
printf 'y\n' | client client register "$SERVER_IP" phone --output "$WORK/phone.conf" >"$WORK/client.out" 2>&1 || true
wait "$server_pid" || true
check "foreign and silent connections are ignored" test "$(grep -c '^Ignoring' "$WORK/server.out")" = 2
check "client registers after noise" test -s "$WORK/phone.conf"

register tablet n
check "declined verification writes nothing" test ! -e "$WORK/tablet.conf"

mkfifo "$WORK/client.in" "$WORK/server.in"
exec 7<>"$WORK/client.in" 8<>"$WORK/server.in"
ip netns exec wgsrv-client "$BIN" client register --manual "$SERVER_IP" manual \
    --output "$WORK/manual.conf" <"$WORK/client.in" >"$WORK/client.out" 2>&1 &
client_pid=$!
server peer register wg-e2e --manual <"$WORK/server.in" >"$WORK/server.out" 2>&1 &
server_pid=$!
for _ in $(seq 50); do grep -q 'END WGSRV-PQ/2 REQUEST' "$WORK/client.out" && break; sleep 0.1; done
sed -n '/BEGIN WGSRV-PQ\/2 REQUEST/,/END WGSRV-PQ\/2 REQUEST/p' "$WORK/client.out" >&8
printf 'y\n' >&8
for _ in $(seq 50); do grep -q 'END WGSRV-PQ/2 RESPONSE' "$WORK/server.out" && break; sleep 0.1; done
sed -n '/BEGIN WGSRV-PQ\/2 RESPONSE/,/END WGSRV-PQ\/2 RESPONSE/p' "$WORK/server.out" >&7
printf 'y\n' >&7
wait "$server_pid" "$client_pid" || true
check "manual mode writes config" grep -q '^PresharedKey = ' "$WORK/manual.conf"
check "manual blocks never show the preshared key" bash -c "! grep -q PresharedKey '$WORK/server.out'"

server network down wg-e2e
server network up wg-e2e
check "peers survive down and up" test "$(wg show wg-e2e peers | wc -l)" = 5

server peer list wg-e2e >"$WORK/list.out"
check "peer list shows peers" grep -q laptop "$WORK/list.out"

printf 'y\n' | server peer delete wg-e2e desktop
check "peer delete removes kernel peer" test "$(wg show wg-e2e peers | wc -l)" = 4

legacy="$WORK/legacy.json"
cat >"$legacy" <<EOF
{"networks": {"wg1": {"domain": "wg1", "net4": "10.88.0.0/24", "net6": "fd88::/64", "port": 51821,
  "private_key": "$(wg genkey)", "peers": {"old": {"public_key": "$(wg genkey | wg pubkey)", "id": 7}}}}}
EOF
"$BIN" --config "$WORK/migrated.toml" migrate --from "$legacy" >/dev/null
check "migrate converts legacy settings" grep -q 'ipv4 = "10.88.0.7"' "$WORK/migrated.toml"
cp "$legacy" "$WORK/wgsrv2.json"
check "legacy file next to missing config asks for migration" bash -c \
    "'$BIN' --config '$WORK/wgsrv2.toml' network list 2>&1 | grep -q 'wgsrv migrate'"

printf 'y\n' | server network delete wg-e2e
check "network delete removes interface" bash -c "! ip link show wg-e2e >/dev/null 2>&1"

if ((FAILURES > 0)); then
    printf '%d checks failed\n' "$FAILURES"
    exit 1
fi
printf 'all checks passed\n'
