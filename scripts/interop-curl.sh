#!/usr/bin/env bash
#
# Real-client interop check:
#
#     curl --socks5-hostname -> uk-client -> uk-server -> HTTP target
#
# over both the TLS/TCP and QUIC carriers, using the actual built binaries and a
# real curl + HTTP server. Verifies that UK's SOCKS5 front end and relay work
# end to end with a real client, not just the in-crate test harness.
#
# Requirements: cargo, curl, python3, openssl. Run from anywhere:
#
#     ./scripts/interop-curl.sh
#
set -euo pipefail
umask 077

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

workdir="$(mktemp -d)"
declare -a bg_pids=()
cleanup() {
    for pid in "${bg_pids[@]:-}"; do
        if [[ -n "${pid}" ]]; then
            kill "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rm -rf "${workdir}"
}
trap cleanup EXIT

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

wait_for_tcp() {
    local host="$1" port="$2" log_file="${3:-}" tries=100
    for _ in $(seq "${tries}"); do
        if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2)
try:
    s.connect(('${host}', ${port})); s.close()
except OSError:
    sys.exit(1)" 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    echo "timed out waiting for ${host}:${port}" >&2
    if [[ -n "${log_file}" && -f "${log_file}" ]]; then
        echo "=== ${log_file} (tail) ===" >&2
        tail -n 40 "${log_file}" >&2 || true
    fi
    return 1
}

echo "==> Building uk-server and uk-client"
cargo build -q --locked -p uk-server -p uk-client

server_bin="target/debug/uk-server"
client_bin="target/debug/uk-client"

# --- Test content + HTTP target -------------------------------------------------
target_port="$(free_port)"
mkdir -p "${workdir}/www"
head -c 131072 /dev/urandom | base64 > "${workdir}/www/payload.txt"
expected_sha="$(shasum -a 256 "${workdir}/www/payload.txt" | awk '{print $1}')"

echo "==> Starting HTTP target on 127.0.0.1:${target_port}"
( cd "${workdir}/www" && exec python3 -m http.server "${target_port}" --bind 127.0.0.1 ) \
    >/dev/null 2>&1 &
bg_pids+=("$!")
wait_for_tcp 127.0.0.1 "${target_port}"

# --- TLS/QUIC identity + policy + credentials ----------------------------------
ca_cert="${workdir}/ca-cert.pem"
ca_key="${workdir}/ca-key.pem"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "${ca_key}" -out "${ca_cert}" \
    -days 1 -subj "/CN=UK-Test-CA" \
    -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1

cert="${workdir}/server-cert.pem"
key="${workdir}/server-key.pem"
csr="${workdir}/server.csr"
openssl req -new -newkey rsa:2048 -nodes -keyout "${key}" -out "${csr}" \
    -subj "/CN=localhost" >/dev/null 2>&1

openssl x509 -req -in "${csr}" -CA "${ca_cert}" -CAkey "${ca_key}" -CAcreateserial \
    -out "${cert}" -days 1 \
    -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n") >/dev/null 2>&1
chmod 600 "${key}" "${ca_key}"
chmod 644 "${ca_cert}"

secret="$(head -c 32 /dev/urandom | base64)"

cat > "${workdir}/policy.toml" <<EOF
[[rules]]
action = "allow"
cidr = "127.0.0.1/32"
port_start = ${target_port}
port_end = ${target_port}
private = true
EOF
chmod 600 "${workdir}/policy.toml"

server_tcp="$(free_port)"
server_quic="$(free_port)"

cat > "${workdir}/server.toml" <<EOF
listen = "127.0.0.1:${server_tcp}"
quic_listen = "127.0.0.1:${server_quic}"
cert_path = "${cert}"
key_path = "${key}"
policy_path = "${workdir}/policy.toml"

[[credentials]]
key_id = "interop"
secret = "${secret}"
status = "active"
policy_group = "default"
EOF
chmod 600 "${workdir}/server.toml"

echo "==> Starting uk-server (TLS 127.0.0.1:${server_tcp}, QUIC 127.0.0.1:${server_quic})"
"${server_bin}" --config "${workdir}/server.toml" serve > "${workdir}/server.log" 2>&1 &
bg_pids+=("$!")
wait_for_tcp 127.0.0.1 "${server_tcp}" "${workdir}/server.log"

# --- Per-carrier client + curl -------------------------------------------------
run_carrier() {
    local name="$1" server_addr="$2"
    local socks_port
    socks_port="$(free_port)"
    local client_conf="${workdir}/client-${name}.toml"
    cat > "${client_conf}" <<EOF
server_addr = "${server_addr}"
server_name = "localhost"
ca_cert_path = "${ca_cert}"
key_id = "interop"
secret = "${secret}"
EOF
    chmod 600 "${client_conf}"

    "${client_bin}" --config "${client_conf}" socks5 --listen "127.0.0.1:${socks_port}" \
        > "${workdir}/client-${name}.log" 2>&1 &
    local client_pid="$!"
    bg_pids+=("${client_pid}")
    wait_for_tcp 127.0.0.1 "${socks_port}" "${workdir}/client-${name}.log"

    local got_sha
    if ! got_sha="$(curl -fsS --max-time 15 \
        --socks5-hostname "127.0.0.1:${socks_port}" \
        "http://127.0.0.1:${target_port}/payload.txt" \
        | shasum -a 256 | awk '{print $1}')"; then
        echo "=== SERVER LOG ==="
        cat "${workdir}/server.log" || true
        echo "=== CLIENT LOG ==="
        cat "${workdir}/client-${name}.log" || true
        exit 1
    fi

    kill "${client_pid}" 2>/dev/null || true

    if [[ "${got_sha}" == "${expected_sha}" ]]; then
        echo "PASS: ${name} carrier relayed 128 KiB HTTP body intact"
    else
        echo "FAIL: ${name} carrier body mismatch (${got_sha} != ${expected_sha})" >&2
        return 1
    fi
}

echo "==> curl over TLS/TCP carrier"
run_carrier tls "127.0.0.1:${server_tcp}"

echo "==> curl over QUIC carrier"
run_carrier quic "quic://127.0.0.1:${server_quic}"

# --- Stealth TLS 1.3 (REALITY + pinned_self_signed) + SOCKS5 auth + fallback ---
echo "==> Starting local HTTPS fallback decoy for stealth interop"
fallback_port="$(free_port)"
python3 - "${fallback_port}" "${cert}" "${key}" "${workdir}/www" <<'PY' >/dev/null 2>&1 &
import http.server, ssl, sys
port, certfile, keyfile, directory = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=directory, **kwargs)
    def log_message(self, *args):
        pass
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PY
bg_pids+=("$!")
wait_for_tcp 127.0.0.1 "${fallback_port}"

keygen_out="$("${server_bin}" keygen \
    --out-key "${workdir}/stealth.key" \
    --self-signed-cert "${workdir}/self-signed.crt" \
    --self-signed-key "${workdir}/self-signed.key" \
    --cn decoy.example)"
stealth_pub="$(printf '%s\n' "${keygen_out}" | awk -F'"' '/^server_public_key = / {print $2}')"
stealth_sid="$(printf '%s\n' "${keygen_out}" | awk -F'"' '/^short_id = / {print $2}')"
stealth_pin="$(printf '%s\n' "${keygen_out}" | awk -F'"' '/^pinned_cert_sha256 = / {print $2}')"

# 1. Stealth REALITY mode + RFC 1929 SOCKS5 auth + direct HTTPS fallback probe
reality_port="$(free_port)"
cat > "${workdir}/server-reality.toml" <<EOF
listen = "127.0.0.1:${reality_port}"
policy_path = "${workdir}/policy.toml"
privacy_log = true

[stealth]
mode = "reality"
private_key_path = "${workdir}/stealth.key"
fallback_dest = "127.0.0.1:${fallback_port}"
fallback_sni = "localhost"

[[credentials]]
key_id = "interop"
secret = "${secret}"
status = "active"
policy_group = "default"
short_id = "${stealth_sid}"
EOF
chmod 600 "${workdir}/server-reality.toml"

"${server_bin}" --config "${workdir}/server-reality.toml" serve > "${workdir}/server-reality.log" 2>&1 &
bg_pids+=("$!")
wait_for_tcp 127.0.0.1 "${reality_port}" "${workdir}/server-reality.log"

# Verify direct browser/curl HTTPS probe against stealth port transparently hits fallback decoy.
probe_sha="$(curl -fsS --max-time 10 --cacert "${ca_cert}" \
    --resolve "localhost:${reality_port}:127.0.0.1" \
    "https://localhost:${reality_port}/payload.txt" \
    | shasum -a 256 | awk '{print $1}')"
if [[ "${probe_sha}" != "${expected_sha}" ]]; then
    echo "FAIL: direct HTTPS probe against stealth REALITY port did not match fallback decoy" >&2
    exit 1
fi
echo "PASS: direct HTTPS probe against stealth REALITY server received exact fallback decoy response"

reality_socks="$(free_port)"
cat > "${workdir}/client-reality.toml" <<EOF
server_addr = "127.0.0.1:${reality_port}"
server_name = "localhost"
key_id = "interop"
secret = "${secret}"

[socks_auth]
username = "ukuser"
password = "ukpass-interop-test"

[stealth]
mode = "reality"
fingerprint = "chrome"
server_public_key = "${stealth_pub}"
short_id = "${stealth_sid}"
spider_path = "/"
EOF
chmod 600 "${workdir}/client-reality.toml"

"${client_bin}" --config "${workdir}/client-reality.toml" socks5 --listen "127.0.0.1:${reality_socks}" \
    > "${workdir}/client-reality.log" 2>&1 &
reality_client_pid="$!"
bg_pids+=("${reality_client_pid}")
wait_for_tcp 127.0.0.1 "${reality_socks}" "${workdir}/client-reality.log"

echo "==> curl over stealth REALITY carrier with SOCKS5 RFC 1929 auth"
got_sha="$(curl -fsS --max-time 15 \
    --socks5-hostname "127.0.0.1:${reality_socks}" \
    --proxy-user "ukuser:ukpass-interop-test" \
    "http://127.0.0.1:${target_port}/payload.txt" \
    | shasum -a 256 | awk '{print $1}')"
kill "${reality_client_pid}" 2>/dev/null || true
if [[ "${got_sha}" != "${expected_sha}" ]]; then
    echo "FAIL: stealth REALITY carrier body mismatch (${got_sha} != ${expected_sha})" >&2
    exit 1
fi
echo "PASS: stealth REALITY carrier (+ SOCKS5 auth) relayed 128 KiB HTTP body intact"

# 2. Stealth pinned_self_signed mode (using keygen-generated cert + OpenSSL SHA-256 pin)
pinned_port="$(free_port)"
cat > "${workdir}/server-pinned.toml" <<EOF
listen = "127.0.0.1:${pinned_port}"
cert_path = "${workdir}/self-signed.crt"
key_path = "${workdir}/self-signed.key"
policy_path = "${workdir}/policy.toml"
privacy_log = true

[stealth]
mode = "pinned_self_signed"
private_key_path = "${workdir}/stealth.key"
fallback_dest = "127.0.0.1:${fallback_port}"
fallback_sni = "localhost"

[[credentials]]
key_id = "interop"
secret = "${secret}"
status = "active"
policy_group = "default"
short_id = "${stealth_sid}"
EOF
chmod 600 "${workdir}/server-pinned.toml"

"${server_bin}" --config "${workdir}/server-pinned.toml" serve > "${workdir}/server-pinned.log" 2>&1 &
bg_pids+=("$!")
wait_for_tcp 127.0.0.1 "${pinned_port}" "${workdir}/server-pinned.log"

pinned_socks="$(free_port)"
cat > "${workdir}/client-pinned.toml" <<EOF
server_addr = "127.0.0.1:${pinned_port}"
server_name = "decoy.example"
key_id = "interop"
secret = "${secret}"

[stealth]
mode = "pinned_self_signed"
fingerprint = "firefox"
server_public_key = "${stealth_pub}"
short_id = "${stealth_sid}"
pinned_cert_sha256 = ["${stealth_pin}"]
EOF
chmod 600 "${workdir}/client-pinned.toml"

"${client_bin}" --config "${workdir}/client-pinned.toml" socks5 --listen "127.0.0.1:${pinned_socks}" \
    > "${workdir}/client-pinned.log" 2>&1 &
pinned_client_pid="$!"
bg_pids+=("${pinned_client_pid}")
wait_for_tcp 127.0.0.1 "${pinned_socks}" "${workdir}/client-pinned.log"

echo "==> curl over stealth pinned_self_signed carrier (Firefox fingerprint)"
got_sha="$(curl -fsS --max-time 15 \
    --socks5-hostname "127.0.0.1:${pinned_socks}" \
    "http://127.0.0.1:${target_port}/payload.txt" \
    | shasum -a 256 | awk '{print $1}')"
kill "${pinned_client_pid}" 2>/dev/null || true
if [[ "${got_sha}" != "${expected_sha}" ]]; then
    echo "FAIL: stealth pinned_self_signed carrier body mismatch (${got_sha} != ${expected_sha})" >&2
    exit 1
fi
echo "PASS: stealth pinned_self_signed carrier relayed 128 KiB HTTP body intact"

echo "==> Interop OK: TLS, QUIC, stealth REALITY, stealth pinned_self_signed, and fallback decoy verified"
