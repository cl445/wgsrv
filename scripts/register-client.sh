#!/usr/bin/env bash
set -euo pipefail

COLOR_ORANGE='\033[0;33m'
COLOR_LIGHT_GRAY='\033[0;37m'
COLOR_CLEAR='\033[0m'
PROTOCOL='WGSRV-PQ/1'
PROJECT_URL='https://github.com/cl445/wgsrv'
MANUAL_REQUEST_BEGIN='-----BEGIN WGSRV-PQ/1 CLIENT REQUEST-----'
MANUAL_REQUEST_END='-----END WGSRV-PQ/1 CLIENT REQUEST-----'
MANUAL_CONFIG_BEGIN='-----BEGIN WGSRV-PQ/1 CLIENT CONFIG-----'
MANUAL_CONFIG_END='-----END WGSRV-PQ/1 CLIENT CONFIG-----'
KEM_TRANSCRIPT_LABEL='wgsrv-kem-v1'
KEM_PSK_LABEL='wgsrv-psk-v1'
KEM_DIR=''

usage() {
    printf 'Usage: %s [--manual] HOST[:PORT] PEER_NAME\n' "${0##*/}" >&2
}

info() {
    printf '%b%s%b\n' "$COLOR_ORANGE" "$*" "$COLOR_CLEAR" >&2
}

die() {
    info "$*"
    exit 1
}

need_command() {
    command -v "$1" >/dev/null 2>&1 || die "Missing required command: $1"
}

tty_available() {
    { : </dev/tty; } 2>/dev/null
}

prompt() {
    local question=$1
    local default_value=$2
    local response

    if ! tty_available; then
        printf '%s\n' "$default_value"
        return
    fi

    printf '%b%s%b %b%s%b ' \
        "$COLOR_ORANGE" "$question" "$COLOR_CLEAR" \
        "$COLOR_LIGHT_GRAY" "$default_value" "$COLOR_CLEAR" >/dev/tty
    read -r response </dev/tty
    printf '%s\n' "$response"
}

ask_user() {
    local question=$1
    local default=$2
    local default_indicator response

    if [[ "$default" = "y" ]]; then
        default_indicator='[Y/n]'
    else
        default_indicator='[y/N]'
    fi

    response=$(prompt "$question" "$default_indicator")

    case $response in
        [yY] | [yY][eE][sS])
            return 0
            ;;
        '')
            [[ "$default" = "y" ]]
            ;;
        *)
            return 1
            ;;
    esac
}

parse_host() {
    local server=$1

    HOST=$server
    PORT=52001

    if [[ $server =~ ^\[(.+)\]:([0-9]+)$ ]]; then
        HOST=${BASH_REMATCH[1]}
        PORT=${BASH_REMATCH[2]}
    elif [[ $server =~ ^\[(.+)\]$ ]]; then
        HOST=${BASH_REMATCH[1]}
    elif [[ $server == *:* && $server != *:*:* ]]; then
        HOST=${server%:*}
        PORT=${server##*:}
    fi

    [[ -n "$HOST" ]] || die "Invalid host"
    [[ $PORT =~ ^[0-9]+$ ]] || die "Invalid port: $PORT"
    ((PORT > 0 && PORT <= 65535)) || die "Invalid port: $PORT"
}

bracket_ipv6() {
    if [[ $1 == *:* ]]; then
        printf '[%s]\n' "$1"
    else
        printf '%s\n' "$1"
    fi
}

resolve_endpoint_host() {
    local host=$1
    local resolved

    if command -v getent >/dev/null 2>&1; then
        read -r resolved _ < <(getent ahostsv4 "$host" 2>/dev/null || true) || true
        if [[ -n "${resolved:-}" ]]; then
            printf '%s\n' "$resolved"
            return
        fi
    fi

    printf '%s\n' "$host"
}

kem_supported() {
    command -v openssl >/dev/null 2>&1 &&
        openssl list -kem-algorithms 2>/dev/null | grep -q 'ML-KEM-768'
}

cleanup_kem_dir() {
    [[ -z "$KEM_DIR" ]] || rm -rf "$KEM_DIR"
}

base64_decode_to() {
    printf '%s' "$1" | openssl base64 -d -A >"$2"
}

hex_of() {
    od -An -v -tx1 "$1" | tr -d ' \n'
}

register_peer() {
    local err_file nc_status raw line header_done=false kem_ciphertext=''
    local server_public_key transcript code psk
    need_command nc
    need_command timeout

    KEM_DIR=$(mktemp -d)
    trap cleanup_kem_dir EXIT
    (
        umask 077
        openssl genpkey -algorithm ML-KEM-768 -out "$KEM_DIR/kem.pem" 2>/dev/null
    ) || die "Could not generate ML-KEM-768 key"
    openssl pkey -in "$KEM_DIR/kem.pem" -pubout -outform DER -out "$KEM_DIR/kem.pub.der" ||
        die "Could not export ML-KEM-768 public key"

    err_file="$KEM_DIR/nc.err"
    if raw=$(printf '%s\nName: %s\nPublicKey: %s\nKemKey: %s\n\n' \
        "$PROTOCOL" "$PEER_NAME" "$PUBLIC_KEY" \
        "$(openssl base64 -A -in "$KEM_DIR/kem.pub.der")" |
        timeout 300 nc "$HOST" "$PORT" 2>"$err_file"); then
        :
    else
        nc_status=$?
        cat "$err_file" >&2
        die "Could not register peer with $HOST:$PORT (exit $nc_status)"
    fi
    [[ -n "$raw" ]] || die "Server returned an empty response. Server and client must both come from $PROJECT_URL"
    [[ ${raw%%$'\n'*} == "$PROTOCOL" ]] || die "Server does not speak $PROTOCOL. Server and client must both come from $PROJECT_URL"
    raw=${raw#*$'\n'}

    RESPONSE=''
    while IFS= read -r line; do
        if [[ $header_done == true ]]; then
            RESPONSE+="$line"$'\n'
        elif [[ -z "$line" ]]; then
            header_done=true
        elif [[ $line == KemCiphertext:* ]]; then
            kem_ciphertext=${line#KemCiphertext:}
            kem_ciphertext=${kem_ciphertext# }
        fi
    done <<<"$raw"
    RESPONSE=${RESPONSE%$'\n'}
    [[ $header_done == true && -n "$RESPONSE" ]] || die "Malformed server response"

    server_public_key=$(sed -n 's/^PublicKey = //p' <<<"$RESPONSE")
    [[ -n "$server_public_key" ]] || die "Server response contains no public key"

    : >"$KEM_DIR/ct.bin"
    if [[ -n "$kem_ciphertext" ]]; then
        base64_decode_to "$kem_ciphertext" "$KEM_DIR/ct.bin"
        openssl pkeyutl -decap -inkey "$KEM_DIR/kem.pem" -in "$KEM_DIR/ct.bin" \
            -secret "$KEM_DIR/ss.bin" 2>/dev/null || die "Could not decapsulate server ciphertext"
    fi

    {
        printf '%s' "$KEM_TRANSCRIPT_LABEL"
        printf '%s' "$PUBLIC_KEY" | openssl base64 -d -A
        cat "$KEM_DIR/kem.pub.der"
        printf '%s' "$server_public_key" | openssl base64 -d -A
        cat "$KEM_DIR/ct.bin"
    } >"$KEM_DIR/transcript.bin"
    openssl dgst -sha256 -binary -out "$KEM_DIR/transcript.sha256" "$KEM_DIR/transcript.bin"
    transcript=$(hex_of "$KEM_DIR/transcript.sha256")
    code=$(printf '%s' "${transcript:0:12}" | tr 'a-f' 'A-F')
    code="${code:0:4}-${code:4:4}-${code:8:4}"

    if [[ -n "$kem_ciphertext" ]]; then
        psk=$({
            printf '%s' "$KEM_PSK_LABEL"
            cat "$KEM_DIR/ss.bin" "$KEM_DIR/transcript.sha256"
        } | openssl dgst -sha256 -binary | openssl base64 -A)
        RESPONSE=${RESPONSE//PresharedKey = PRESHARED_KEY/PresharedKey = $psk}
    fi
    cleanup_kem_dir

    info "Verification code: $code"
    ask_user "Does the server show the same verification code?" "n" ||
        die "Verification code mismatch: do not use this configuration and delete the peer on the server"
}

read_until_marker() {
    local end_marker=$1
    local block='' line
    local input=/dev/stdin

    if tty_available; then
        input=/dev/tty
    fi

    while IFS= read -r line; do
        line=${line#"${line%%[![:space:]]*}"}
        line=${line%"${line##*[![:space:]]}"}
        block+="$line"$'\n'
        if [[ $line == "$end_marker" ]]; then
            printf '%s' "$block"
            return
        fi
    done <"$input"

    die "Missing end marker: $end_marker"
}

manual_register_peer() {
    info "Copy this request block to the server:"
    printf '%s\n' "$MANUAL_REQUEST_BEGIN"
    printf 'Name: %s\n' "$PEER_NAME"
    printf 'PublicKey: %s\n' "$PUBLIC_KEY"
    printf '%s\n' "$MANUAL_REQUEST_END"

    info "Paste server config block, ending with $MANUAL_CONFIG_END:"
    RESPONSE=$(read_until_marker "$MANUAL_CONFIG_END")

    [[ $RESPONSE == *"$MANUAL_CONFIG_BEGIN"* ]] || die "Missing $MANUAL_CONFIG_BEGIN marker. Server and client must both come from $PROJECT_URL"
    [[ $RESPONSE == *"$MANUAL_CONFIG_END"* ]] || die "Missing config end marker"
    RESPONSE=${RESPONSE#*"$MANUAL_CONFIG_BEGIN"}
    RESPONSE=${RESPONSE#$'\n'}
    RESPONSE=${RESPONSE%"$MANUAL_CONFIG_END"}
    RESPONSE=${RESPONSE%$'\n'}
    [[ -n "$RESPONSE" ]] || die "Server returned an empty configuration"
}

install_config() {
    local filename=$1
    local tmp status
    need_command sudo
    need_command install

    tmp=$(mktemp)

    printf '%s\n' "$RESPONSE" >"$tmp"
    if sudo install -m 600 "$tmp" "$filename"; then
        rm -f "$tmp"
    else
        status=$?
        rm -f "$tmp"
        return "$status"
    fi
}

service_for_config() {
    local filename=$1

    if [[ $filename == /etc/wireguard/*.conf ]]; then
        local name=${filename##*/}
        name=${name%.conf}
        if [[ $name =~ ^[A-Za-z0-9_.=-]+$ ]]; then
            printf 'wg-quick@%s.service\n' "$name"
        fi
    fi
}

MANUAL=false
if [[ ${1:-} == "--manual" ]]; then
    MANUAL=true
    shift
fi

[[ $# -eq 2 ]] || {
    usage
    exit 2
}

need_command wg
need_command mktemp

parse_host "$1"
PEER_NAME=$2
[[ $PEER_NAME != *$'\n'* && $PEER_NAME != *$'\r'* ]] || die "Peer name must be a single line"

if [[ -z "${PRIVATE_KEY:-}" ]]; then
    PRIVATE_KEY=$(wg genkey)
fi
if [[ -z "${PUBLIC_KEY:-}" ]]; then
    PUBLIC_KEY=$(wg pubkey <<<"$PRIVATE_KEY")
fi

ENDPOINT_HOST=$(bracket_ipv6 "$(resolve_endpoint_host "$HOST")")

if [[ $MANUAL == true ]]; then
    info "Adding peer $PEER_NAME to $HOST:$PORT manually with public key $PUBLIC_KEY"
    manual_register_peer
else
    kem_supported || die "OpenSSL 3.5 or newer with ML-KEM-768 is required (or use --manual)"
    info "Adding peer $PEER_NAME to $HOST:$PORT with public key $PUBLIC_KEY - please confirm on server..."
    register_peer
fi

RESPONSE=${RESPONSE//PRIVATE_KEY/$PRIVATE_KEY}
RESPONSE=${RESPONSE//HOST_IP/$ENDPOINT_HOST}
[[ $RESPONSE != *'PresharedKey = PRESHARED_KEY'* ]] || die "Could not derive the preshared key"

info "Received configuration:"
printf '%s\n' "$RESPONSE"

if ask_user "Set as wireguard configuration" "y"; then
    if ask_user "Add persistent keepalive?" "n"; then
        RESPONSE="$RESPONSE
PersistentKeepalive = 25"
    fi

    default_filename='/etc/wireguard/wg0.conf'
    filename=$(prompt "Filename for the configuration" "$default_filename")
    [[ -n "$filename" ]] || filename=$default_filename

    install_config "$filename"
    info "Installed $filename"

    service=$(service_for_config "$filename")
    if [[ -n "${service:-}" ]] && ask_user "Restart $service" "n"; then
        need_command systemctl
        sudo systemctl restart "$service"
    fi
fi
