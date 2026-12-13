#!/usr/bin/env bash
# Validates the Helm chart's rendered configuration against the real
# binaries' `config-check`, so a chart change that renders invalid or
# unsafe config fails CI instead of crashing pods at startup.
#
# Usage: scripts/helm-config-check.sh [binary-dir]
#   binary-dir defaults to target/debug and must contain uk-server/uk-client.
set -euo pipefail

cd "$(dirname "$0")/.."

BIN_DIR="${1:-target/debug}"
CHART=deploy/helm/uncrowned-king
SECRET=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for bin in uk-server uk-client; do
    if [ ! -x "$BIN_DIR/$bin" ]; then
        echo "missing $BIN_DIR/$bin (build with: cargo build --locked --bin $bin)" >&2
        exit 1
    fi
done

# Materialize the TLS files the rendered configs reference.
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORK/tls.key" -out "$WORK/tls.crt" -days 2 \
    -subj "/CN=server.example.com" >/dev/null 2>&1
cp "$WORK/tls.crt" "$WORK/ca.crt"
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORK/fallback-ca.key" -out "$WORK/fallback-ca.crt" -days 2 \
    -subj "/CN=decoy.example" >/dev/null 2>&1
FALLBACK_PIN="$(openssl x509 -noout -fingerprint -sha256 -in "$WORK/fallback-ca.crt" | awk -F= '{print $2}')"

# Pass the baseline overrides via --values (not --set) because Helm merges
# --set AFTER --set-json regardless of CLI argument order; using --values
# guarantees subsequent --set-json list/map overrides (such as replacing
# server.credentials=[...]) are never silently clobbered by baseline --set keys.
cat > "$WORK/render-values.yaml" <<EOF
server:
  existingTlsSecret: ci-tls
  credentials:
    - key_id: ci-key
      secret: "$SECRET"
  config:
    limits:
      max_pre_auth_connections: 512
      max_pre_auth_per_source: 64
      auth_rate_limit_global_failures: 50
      auth_rate_limit_allowlist:
        - 198.51.100.0/24
        - 203.0.113.7
client:
  enabled: true
  existingCaSecret: ci-ca
  config:
    key_id: ci-key
    secret: "$SECRET"
networkPolicy:
  enabled: true
EOF

RENDER_SETS=(
    --values "$WORK/render-values.yaml"
)

helm template ci "$CHART" "${RENDER_SETS[@]}" > "$WORK/rendered.yaml"

# Extract one indented ConfigMap data block (e.g. `server.toml: |`).
extract_configmap_key() {
    local rendered="$1" key="$2" out="$3"
    awk -v key="  ${key}: |" '
        $0 == key { capture = 1; next }
        capture && !/^    / && $0 != "" { capture = 0 }
        capture { sub(/^    /, ""); print }
    ' "$rendered" > "$out"
    [ -s "$out" ] || { echo "could not extract $key from rendered chart" >&2; exit 1; }
}

# Extract one optional indented ConfigMap data block (returns 0 even if absent).
extract_optional_configmap_key() {
    local rendered="$1" key="$2" out="$3"
    awk -v key="  ${key}: |" '
        $0 == key { capture = 1; next }
        capture && !/^    / && $0 != "" { capture = 0 }
        capture { sub(/^    /, ""); print }
    ' "$rendered" > "$out"
}

# Extract one indented Secret stringData block (e.g. `credentials.toml: |` or
# `stealth-credentials.toml: |`) from a named Secret suffix.
extract_secret_key() {
    local rendered="$1" suffix="$2" key="$3" out="$4"
    awk -v suffix="$suffix" -v key="  ${key}: |" '
        /^---$/ { in_target = 0; capture = 0; next }
        /^  name: / {
            n = $0
            sub(/^  name: /, "", n)
            gsub(/^"|"$/, "", n)
            in_target = (length(n) >= length(suffix) && substr(n, length(n) - length(suffix) + 1) == suffix)
        }
        in_target && $0 == key { capture = 1; next }
        capture && !/^    / && $0 != "" { capture = 0 }
        capture { sub(/^    /, ""); print }
    ' "$rendered" > "$out"
    [ -s "$out" ] || { echo "could not extract ${key} for *${suffix} from $rendered" >&2; exit 1; }
}

# Extract rendered `credentials.toml: |` from the server or client Secret
# (matched by metadata.name suffix, e.g. `-server-credentials` or `-client-credentials`).
extract_secret_credentials() {
    extract_secret_key "$1" "$2" "credentials.toml" "$3"
}

extract_configmap_key "$WORK/rendered.yaml" server.toml "$WORK/server.toml"
extract_configmap_key "$WORK/rendered.yaml" client.toml "$WORK/client.toml"
extract_secret_credentials "$WORK/rendered.yaml" "-server-credentials" "$WORK/server-credentials.toml"
extract_secret_credentials "$WORK/rendered.yaml" "-client-credentials" "$WORK/client-credentials.toml"

# Point the staged paths at this checkout's files, satisfy the pod-IP
# placeholder, and concatenate the rendered Secret credentials.toml exactly
# like the stage-config initContainer does.
sed -i.bak \
    -e "s|__POD_IP__|127.0.0.1|g" \
    -e "s|/etc/uncrowned-king/tls/tls.crt|$WORK/tls.crt|g" \
    -e "s|/etc/uncrowned-king/tls/tls.key|$WORK/tls.key|g" \
    -e "s|/etc/uncrowned-king/policy/policy.toml|$WORK/policy.toml|g" \
    "$WORK/server.toml"
printf '\n' >> "$WORK/server.toml"
cat "$WORK/server-credentials.toml" >> "$WORK/server.toml"

sed -i.bak \
    -e "s|__POD_IP__|127.0.0.1|g" \
    -e "s|/etc/uncrowned-king/ca/ca.crt|$WORK/ca.crt|g" \
    "$WORK/client.toml"
printf '\n' >> "$WORK/client.toml"
cat "$WORK/client-credentials.toml" >> "$WORK/client.toml"

grep -q '^keep_health_session = true$' "$WORK/client.toml" \
    || { echo "default client.toml missing keep_health_session = true" >&2; exit 1; }

# The binaries refuse group/other-readable config and key material.
chmod 600 "$WORK"/*.toml "$WORK"/tls.key "$WORK"/tls.crt "$WORK"/ca.crt "$WORK"/fallback-ca.key "$WORK"/fallback-ca.crt
# policy.toml comes from the rendered ConfigMap too; stage it beside the rest.
extract_configmap_key "$WORK/rendered.yaml" policy.toml "$WORK/policy.toml"
chmod 600 "$WORK/policy.toml"

"$BIN_DIR/uk-server" --config "$WORK/server.toml" config-check
"$BIN_DIR/uk-client" --config "$WORK/client.toml" config-check

# Non-stealth rendered configs must fail closed when --require-stealth is enabled.
if "$BIN_DIR/uk-server" --config "$WORK/server.toml" --require-stealth config-check >"$WORK/server-req-stealth.err" 2>&1; then
    echo "uk-server --require-stealth unexpectedly accepted non-stealth config" >&2
    exit 1
fi
grep -q -- '--require-stealth is set, but \[stealth\] is not configured' "$WORK/server-req-stealth.err" \
    || { echo "uk-server --require-stealth rejection message missing expected text" >&2; exit 1; }

if "$BIN_DIR/uk-client" --config "$WORK/client.toml" --require-stealth config-check >"$WORK/client-req-stealth.err" 2>&1; then
    echo "uk-client --require-stealth unexpectedly accepted non-stealth config" >&2
    exit 1
fi
grep -q -- '--require-stealth is set, but \[stealth\] is not configured' "$WORK/client-req-stealth.err" \
    || { echo "uk-client --require-stealth rejection message missing expected text" >&2; exit 1; }

# A typo in a values key must fail the render, not silently deploy defaults.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.config.quic_lisen=0.0.0.0:9999 >/dev/null 2>"$WORK/typo.err"; then
    echo "helm template accepted the typo server.config.quic_lisen" >&2
    exit 1
fi
grep -q 'Unknown server.config field' "$WORK/typo.err" \
    || { echo "typo rejection message missing field name" >&2; exit 1; }

# Same guarantee for the client's config whitelist.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.bogus_option=1 >/dev/null 2>"$WORK/client.err"; then
    echo "helm template accepted the typo client.config.bogus_option" >&2
    exit 1
fi
grep -q 'Unknown client config field' "$WORK/client.err" \
    || { echo "client typo rejection message missing field name" >&2; exit 1; }

# Helper to stage rendered server.toml / client.toml (matching stage-config
# initContainer semantics: scoped observability_listen __POD_IP__ replacement on
# the public ConfigMap only, followed by verbatim Secret concatenation).
stage_and_check_server() {
    local rendered="$1" _key_id="$2" out_toml="$3" _short_id="${4:-}"
    local creds_toml="${out_toml}.creds"
    extract_configmap_key "$rendered" server.toml "$out_toml"
    extract_secret_credentials "$rendered" "-server-credentials" "$creds_toml"
    sed -i.bak \
        -e 's|^observability_listen = "__POD_IP__:|observability_listen = "127.0.0.1:|' \
        -e "s|/etc/uncrowned-king/tls/tls.crt|$WORK/tls.crt|g" \
        -e "s|/etc/uncrowned-king/tls/tls.key|$WORK/tls.key|g" \
        -e "s|/etc/uncrowned-king/stealth/stealth.key|$WORK/stealth.key|g" \
        -e "s|/etc/uncrowned-king/fallback-ca/ca.crt|$WORK/fallback-ca.crt|g" \
        -e "s|/etc/uncrowned-king/policy/policy.toml|$WORK/policy.toml|g" \
        "$out_toml"
    printf '\n' >> "$out_toml"
    cat "$creds_toml" >> "$out_toml"
    chmod 600 "$out_toml"
    "$BIN_DIR/uk-server" --config "$out_toml" config-check
}

stage_and_check_client() {
    local rendered="$1" _key_id="$2" out_toml="$3" _socks_user="${4:-}" _socks_pass="${5:-}"
    local creds_toml="${out_toml}.creds"
    local stealth_pub_toml="${out_toml}.stealth-pub"
    local stealth_cred_toml="${out_toml}.stealth-cred"
    extract_configmap_key "$rendered" client.toml "$out_toml"
    extract_secret_credentials "$rendered" "-client-credentials" "$creds_toml"
    sed -i.bak \
        -e 's|^observability_listen = "__POD_IP__:|observability_listen = "127.0.0.1:|' \
        -e "s|/etc/uncrowned-king/ca/ca.crt|$WORK/ca.crt|g" \
        "$out_toml"
    printf '\n' >> "$out_toml"
    cat "$creds_toml" >> "$out_toml"
    extract_optional_configmap_key "$rendered" stealth-public.toml "$stealth_pub_toml"
    if [ -s "$stealth_pub_toml" ]; then
        extract_secret_key "$rendered" "-client-credentials" "stealth-credentials.toml" "$stealth_cred_toml"
        printf '\n' >> "$out_toml"
        cat "$stealth_pub_toml" >> "$out_toml"
        printf '\n' >> "$out_toml"
        cat "$stealth_cred_toml" >> "$out_toml"
    fi
    chmod 600 "$out_toml"
    "$BIN_DIR/uk-client" --config "$out_toml" config-check
}

# Materialize a real stealth keypair + self-signed cert via uk-server keygen.
KEYGEN_OUT="$("$BIN_DIR/uk-server" keygen \
    --out-key "$WORK/stealth.key" \
    --self-signed-cert "$WORK/self.crt" \
    --self-signed-key "$WORK/self.key" \
    --cn decoy.example)"
STEALTH_PUB="$(printf '%s\n' "$KEYGEN_OUT" | awk -F'"' '/^server_public_key = / {print $2}')"
STEALTH_SID="$(printf '%s\n' "$KEYGEN_OUT" | awk -F'"' '/^short_id = / {print $2}')"
STEALTH_PIN="$(printf '%s\n' "$KEYGEN_OUT" | awk -F'"' '/^pinned_cert_sha256 = / {print $2}')"

# Validate stealth REALITY mode (no existingTlsSecret on server, no existingCaSecret on client,
# plus privacy_log, server_names, fallback limits, keep_health_session,
# max_session_lifetime_seconds, and socks_auth).
helm template ci "$CHART" \
    --set server.config.quic_listen="" \
    --set server.config.privacy_log=true \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.stealth.mode=reality \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set server.config.stealth.fallback_sni=decoy.example \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set server.config.stealth.fallback_connect_timeout_seconds=5 \
    --set server.config.stealth.fallback_idle_timeout_seconds=45 \
    --set server.config.stealth.replay_capacity=4096 \
    --set server.config.stealth.limit_fallback_upload.after_bytes=524288 \
    --set server.config.stealth.limit_fallback_upload.bytes_per_sec=131072 \
    --set server.config.stealth.limit_fallback_download.after_bytes=1048576 \
    --set server.config.stealth.limit_fallback_download.bytes_per_sec=262144 \
    --set server.config.stealth.limit_fallback_download.burst_bytes=65536 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set client.enabled=true \
    --set client.readinessProbe.enabled=false \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set client.config.keep_health_session=false \
    --set client.config.max_session_lifetime_seconds=3600 \
    --set client.config.socks_auth.username=localuser \
    --set client.config.socks_auth.password=localpass1234 \
    --set client.config.stealth.mode=reality \
    --set client.config.stealth.fingerprint=chrome \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set client.config.stealth.spider_path=/ > "$WORK/reality.yaml"
stage_and_check_server "$WORK/reality.yaml" "ci-key" "$WORK/server-reality.toml" "$STEALTH_SID"
stage_and_check_client "$WORK/reality.yaml" "ci-key" "$WORK/client-reality.toml" "localuser" "localpass1234"

# Validate stealth pinned_self_signed mode with leaf DER SHA-256 pin.
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=pinned_self_signed \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set client.enabled=true \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set client.config.stealth.mode=pinned_self_signed \
    --set client.config.stealth.fingerprint=firefox \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set "client.config.stealth.pinned_cert_sha256[0]=$STEALTH_PIN" > "$WORK/pinned.yaml"
stage_and_check_server "$WORK/pinned.yaml" "ci-key" "$WORK/server-pinned.toml" "$STEALTH_SID"
stage_and_check_client "$WORK/pinned.yaml" "ci-key" "$WORK/client-pinned.toml"

# Validate stealth own_cert mode (server existingTlsSecret + client mandatory pinned_cert_sha256 + spider_path)
# and verify both binaries pass --require-stealth config-check.
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=own_cert \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set client.enabled=true \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set client.config.stealth.mode=own_cert \
    --set client.config.stealth.fingerprint=chrome \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set "client.config.stealth.pinned_cert_sha256[0]=$STEALTH_PIN" \
    --set client.config.stealth.spider_path=/health > "$WORK/own-cert.yaml"
stage_and_check_server "$WORK/own-cert.yaml" "ci-key" "$WORK/server-own-cert.toml" "$STEALTH_SID"
stage_and_check_client "$WORK/own-cert.yaml" "ci-key" "$WORK/client-own-cert.toml"
grep -q 'spider_path = "/health"' "$WORK/client-own-cert.toml" \
    || { echo "spider_path was not rendered in own_cert client.toml" >&2; exit 1; }
"$BIN_DIR/uk-server" --config "$WORK/server-own-cert.toml" --require-stealth config-check
"$BIN_DIR/uk-client" --config "$WORK/client-own-cert.toml" --require-stealth config-check

# Negative check: stealth + quic_listen must fail closed at render time.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/stealth-quic.err"; then
    echo "helm template accepted server.config.stealth combined with quic_listen" >&2
    exit 1
fi
grep -q 'quic_listen must be empty when server.config.stealth is enabled' "$WORK/stealth-quic.err" \
    || { echo "stealth+quic rejection message missing expected text" >&2; exit 1; }

# Negative check: server stealth without existingStealthKeySecret must fail closed.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/stealth-key.err"; then
    echo "helm template accepted server.config.stealth without existingStealthKeySecret" >&2
    exit 1
fi
grep -q 'existingStealthKeySecret must be set' "$WORK/stealth-key.err" \
    || { echo "missing stealth key rejection message missing expected text" >&2; exit 1; }

# Negative check: client pinned_self_signed without pinned_cert_sha256 must fail closed.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=pinned_self_signed \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" >/dev/null 2>"$WORK/client-pin.err"; then
    echo "helm template accepted pinned_self_signed without pinned_cert_sha256" >&2
    exit 1
fi
grep -q 'pinned_cert_sha256 must be non-empty' "$WORK/client-pin.err" \
    || { echo "missing pin rejection message missing expected text" >&2; exit 1; }

# Negative check: client own_cert without pinned_cert_sha256 must fail closed.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=own_cert \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" >/dev/null 2>"$WORK/client-own-cert-pin.err"; then
    echo "helm template accepted own_cert without pinned_cert_sha256" >&2
    exit 1
fi
grep -q 'pinned_cert_sha256 must be non-empty in own_cert mode' "$WORK/client-own-cert-pin.err" \
    || { echo "own_cert missing pin rejection message missing expected text" >&2; exit 1; }

# Negative check: client own_cert with empty pinned_cert_sha256 list ([] or {}) must fail closed.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=own_cert \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" \
        --set-json 'client.config.stealth.pinned_cert_sha256=[]' >/dev/null 2>"$WORK/client-own-cert-empty-pin.err"; then
    echo "helm template accepted own_cert with empty pinned_cert_sha256 ([]))" >&2
    exit 1
fi
grep -q 'pinned_cert_sha256 must be non-empty in own_cert mode' "$WORK/client-own-cert-empty-pin.err" \
    || { echo "own_cert empty pin ([]) rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=own_cert \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" \
        --set 'client.config.stealth.pinned_cert_sha256={}' >/dev/null 2>"$WORK/client-own-cert-blank-pin.err"; then
    echo "helm template accepted own_cert with empty pinned_cert_sha256 ({})" >&2
    exit 1
fi
grep -q 'pinned_cert_sha256 must be non-empty in own_cert mode' "$WORK/client-own-cert-blank-pin.err" \
    || { echo "own_cert empty pin ({}) rejection message missing expected text" >&2; exit 1; }

# Negative check: client reality WITH pinned_cert_sha256 must fail closed.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=reality \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" \
        --set "client.config.stealth.pinned_cert_sha256[0]=$STEALTH_PIN" >/dev/null 2>"$WORK/reality-pin.err"; then
    echo "helm template accepted pinned_cert_sha256 in reality mode" >&2
    exit 1
fi
grep -q 'pinned_cert_sha256 cannot be configured in reality mode' "$WORK/reality-pin.err" \
    || { echo "reality pin rejection message missing expected text" >&2; exit 1; }

# Negative check: unknown subkey in limit_fallback_download must fail closed.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=reality \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set server.config.stealth.limit_fallback_download.bogus=1 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/stealth-lim.err"; then
    echo "helm template accepted unknown limit_fallback_download subkey" >&2
    exit 1
fi
grep -q 'Unknown server stealth field' "$WORK/stealth-lim.err" \
    || { echo "unknown limit_fallback_download rejection message missing expected text" >&2; exit 1; }

# Explicit 0 values for auth_skew_seconds, fallback_idle_timeout_seconds, and replay_capacity
# must be rendered, not silently omitted.
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.auth_skew_seconds=0 \
    --set server.config.stealth.mode=own_cert \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set server.config.stealth.fallback_idle_timeout_seconds=0 \
    --set server.config.stealth.replay_capacity=0 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" > "$WORK/zero-vals.yaml"
extract_configmap_key "$WORK/zero-vals.yaml" server.toml "$WORK/server-zero.toml"
grep -q '^auth_skew_seconds = 0$' "$WORK/server-zero.toml" \
    || { echo "explicit auth_skew_seconds=0 was omitted from rendered server.toml" >&2; exit 1; }
grep -q '^fallback_idle_timeout_seconds = 0$' "$WORK/server-zero.toml" \
    || { echo "explicit fallback_idle_timeout_seconds=0 was omitted from rendered server.toml" >&2; exit 1; }
grep -q '^replay_capacity = 0$' "$WORK/server-zero.toml" \
    || { echo "explicit replay_capacity=0 was omitted from rendered server.toml" >&2; exit 1; }
if stage_and_check_server "$WORK/zero-vals.yaml" "ci-key" "$WORK/server-zero-check.toml" "$STEALTH_SID" >/dev/null 2>&1; then
    echo "uk-server config-check unexpectedly accepted explicit 0 values" >&2
    exit 1
fi

# 1. Valid xver values (0, 1, 2) + max_fallback_connections=512 render (including explicit 0)
# and pass uk-server config-check.
for xver in 0 1 2; do
    helm template ci "$CHART" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=reality \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set "server.config.stealth.xver=$xver" \
        --set server.config.stealth.max_fallback_connections=512 \
        --set server.config.stealth.limit_fallback_upload.after_bytes=524288 \
        --set server.config.stealth.limit_fallback_upload.bytes_per_sec=131072 \
        --set 'server.credentials[0].key_id=ci-key' \
        --set "server.credentials[0].secret=$SECRET" \
        --set "server.credentials[0].short_id=$STEALTH_SID" > "$WORK/stealth-xver-${xver}.yaml"
    extract_configmap_key "$WORK/stealth-xver-${xver}.yaml" server.toml "$WORK/server-xver-${xver}.toml"
    grep -q "^xver = ${xver}$" "$WORK/server-xver-${xver}.toml" \
        || { echo "explicit xver=$xver was not rendered in server.toml" >&2; exit 1; }
    grep -q '^max_fallback_connections = 512$' "$WORK/server-xver-${xver}.toml" \
        || { echo "max_fallback_connections=512 was not rendered in server.toml" >&2; exit 1; }
    stage_and_check_server "$WORK/stealth-xver-${xver}.yaml" "ci-key" "$WORK/server-xver-${xver}-check.toml" "$STEALTH_SID"
done

# 2. Isolated xver=3 fails closed at Helm render time AND uk-server config-check rejects xver = 3.
if helm template ci "$CHART" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=reality \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set server.config.stealth.xver=3 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/xver3-helm.err"; then
    echo "helm template unexpectedly accepted server.config.stealth.xver=3" >&2
    exit 1
fi
grep -Fq 'server.config.stealth.xver must be 0, 1, or 2' "$WORK/xver3-helm.err" \
    || { echo "helm stealth.xver=3 rejection message missing expected text:" >&2; cat "$WORK/xver3-helm.err" >&2; exit 1; }
sed 's/^xver = 2$/xver = 3/' "$WORK/server-xver-2-check.toml" > "$WORK/server-xver-3-check.toml"
chmod 600 "$WORK/server-xver-3-check.toml"
if "$BIN_DIR/uk-server" --config "$WORK/server-xver-3-check.toml" config-check >"$WORK/xver3.err" 2>&1; then
    echo "uk-server config-check unexpectedly accepted stealth.xver=3" >&2
    exit 1
fi
grep -q 'invalid stealth.xver 3' "$WORK/xver3.err" \
    || { echo "stealth.xver=3 rejection message missing expected text" >&2; exit 1; }

# 3. Isolated max_fallback_connections=0 renders explicit 0 and fails closed at uk-server config-check.
helm template ci "$CHART" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=reality \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set server.config.stealth.max_fallback_connections=0 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" > "$WORK/stealth-maxfb-0.yaml"
extract_configmap_key "$WORK/stealth-maxfb-0.yaml" server.toml "$WORK/server-maxfb-0.toml"
grep -q '^max_fallback_connections = 0$' "$WORK/server-maxfb-0.toml" \
    || { echo "explicit max_fallback_connections=0 was omitted from rendered server.toml" >&2; exit 1; }
if stage_and_check_server "$WORK/stealth-maxfb-0.yaml" "ci-key" "$WORK/server-maxfb-0-check.toml" "$STEALTH_SID" >"$WORK/maxfb0.err" 2>&1; then
    echo "uk-server config-check unexpectedly accepted stealth.max_fallback_connections=0" >&2
    exit 1
fi
grep -q 'stealth.max_fallback_connections must be greater than zero' "$WORK/maxfb0.err" \
    || { echo "max_fallback_connections=0 rejection message missing expected text" >&2; exit 1; }

# 4. UDS fallback_dest (unix:///var/run/uk-fallback.sock) passes uk-server config-check.
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=own_cert \
    --set server.config.stealth.fallback_dest='unix:///var/run/uk-fallback.sock' \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set server.config.stealth.xver=2 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" > "$WORK/stealth-uds.yaml"
extract_configmap_key "$WORK/stealth-uds.yaml" server.toml "$WORK/server-uds.toml"
grep -q '^fallback_dest = "unix:///var/run/uk-fallback\.sock"$' "$WORK/server-uds.toml" \
    || { echo "UDS fallback_dest was not rendered in server.toml" >&2; exit 1; }
stage_and_check_server "$WORK/stealth-uds.yaml" "ci-key" "$WORK/server-uds-check.toml" "$STEALTH_SID"

# 5. Unknown top-level [stealth] key must fail closed at helm template time.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=reality \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set server.config.stealth.bogus_stealth_key=1 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/stealth-bogus.err"; then
    echo "helm template accepted unknown top-level server.config.stealth.bogus_stealth_key" >&2
    exit 1
fi
grep -q 'Unknown server stealth field "bogus_stealth_key" in server.config.stealth' "$WORK/stealth-bogus.err" \
    || { echo "unknown top-level stealth key rejection message missing expected text" >&2; exit 1; }

# 6. M3 R6: requireStealth=false default must omit --require-stealth from Deployment/DaemonSet command.
extract_kind_section() {
    local rendered="$1" target_kind="$2" out="$3"
    awk -v target="$target_kind" '
        /^---$/ { in_doc = 0 }
        $0 == ("kind: " target) { in_doc = 1 }
        in_doc { print }
    ' "$rendered" > "$out"
    [ -s "$out" ] || { echo "could not extract kind: $target_kind from $rendered" >&2; exit 1; }
}

extract_kind_section "$WORK/rendered.yaml" Deployment "$WORK/default-deploy.yaml"
extract_kind_section "$WORK/rendered.yaml" DaemonSet "$WORK/default-ds.yaml"
if grep -q -- '--require-stealth' "$WORK/default-deploy.yaml"; then
    echo "default server Deployment unexpectedly contains --require-stealth" >&2
    exit 1
fi
if grep -q -- '--require-stealth' "$WORK/default-ds.yaml"; then
    echo "default client DaemonSet unexpectedly contains --require-stealth" >&2
    exit 1
fi

# 7. M3 R6: requireStealth=true without config.stealth must fail at render time.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.requireStealth=true >/dev/null 2>"$WORK/server-req-render.err"; then
    echo "helm template accepted server.requireStealth=true without server.config.stealth" >&2
    exit 1
fi
grep -q 'server.requireStealth is true, but server.config.stealth is not configured' "$WORK/server-req-render.err" \
    || { echo "server.requireStealth missing-stealth message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.requireStealth=true >/dev/null 2>"$WORK/client-req-render.err"; then
    echo "helm template accepted client.requireStealth=true without client.config.stealth" >&2
    exit 1
fi
grep -q 'client.requireStealth is true, but client.config.stealth is not configured' "$WORK/client-req-render.err" \
    || { echo "client.requireStealth missing-stealth message missing expected text" >&2; exit 1; }

# 8. M3 R2/R3/R6: Full own_cert positive check (requireStealth + existingFallbackCaSecret +
# fallback_pinned_cert_sha256 + fallback_verification_ttl_seconds + mandatory DNS server_names).
helm template ci "$CHART" \
    --set server.requireStealth=true \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.existingFallbackCaSecret=ci-fallback-ca \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=own_cert \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set "server.config.stealth.fallback_pinned_cert_sha256[0]=$FALLBACK_PIN" \
    --set server.config.stealth.fallback_verification_ttl_seconds=300 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set client.enabled=true \
    --set client.requireStealth=true \
    --set client.existingCaSecret=ci-ca \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set client.config.stealth.mode=own_cert \
    --set client.config.stealth.fingerprint=chrome \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set "client.config.stealth.pinned_cert_sha256[0]=$STEALTH_PIN" \
    --set client.config.stealth.spider_path=/ > "$WORK/own-cert-full.yaml"

extract_kind_section "$WORK/own-cert-full.yaml" Deployment "$WORK/full-deploy.yaml"
extract_kind_section "$WORK/own-cert-full.yaml" DaemonSet "$WORK/full-ds.yaml"
grep -q -- '--require-stealth' "$WORK/full-deploy.yaml" \
    || { echo "server Deployment missing --require-stealth when server.requireStealth=true" >&2; exit 1; }
grep -q 'fallback-ca-source' "$WORK/full-deploy.yaml" \
    || { echo "server Deployment missing fallback-ca-source volume" >&2; exit 1; }
grep -q '/etc/uncrowned-king/fallback-ca' "$WORK/full-deploy.yaml" \
    || { echo "server Deployment missing /etc/uncrowned-king/fallback-ca staging" >&2; exit 1; }
grep -q -- '--require-stealth' "$WORK/full-ds.yaml" \
    || { echo "client DaemonSet missing --require-stealth when client.requireStealth=true" >&2; exit 1; }

extract_configmap_key "$WORK/own-cert-full.yaml" server.toml "$WORK/server-own-cert-full.toml"
grep -q '^server_names = \["decoy\.example"\]$' "$WORK/server-own-cert-full.toml" \
    || { echo "server_names was not rendered properly in own_cert server.toml" >&2; exit 1; }
grep -q '^fallback_ca_cert_path = "/etc/uncrowned-king/fallback-ca/ca\.crt"$' "$WORK/server-own-cert-full.toml" \
    || { echo "fallback_ca_cert_path was not rendered in own_cert server.toml" >&2; exit 1; }
grep -q "^fallback_pinned_cert_sha256 = \[\"$FALLBACK_PIN\"\]$" "$WORK/server-own-cert-full.toml" \
    || { echo "fallback_pinned_cert_sha256 was not rendered in own_cert server.toml" >&2; exit 1; }
grep -q '^fallback_verification_ttl_seconds = 300$' "$WORK/server-own-cert-full.toml" \
    || { echo "fallback_verification_ttl_seconds was not rendered in own_cert server.toml" >&2; exit 1; }

stage_and_check_server "$WORK/own-cert-full.yaml" "ci-key" "$WORK/server-own-cert-full-check.toml" "$STEALTH_SID"
stage_and_check_client "$WORK/own-cert-full.yaml" "ci-key" "$WORK/client-own-cert-full-check.toml"
"$BIN_DIR/uk-server" --config "$WORK/server-own-cert-full-check.toml" --require-stealth config-check
"$BIN_DIR/uk-client" --config "$WORK/client-own-cert-full-check.toml" --require-stealth config-check

# Runtime stripping of [stealth] must fail closed when --require-stealth is set.
awk '
    /^\[stealth\]$/ { skip = 1; next }
    /^\[\[credentials\]\]$/ { skip = 0 }
    skip { next }
    /^short_id = / { next }
    { print }
' "$WORK/server-own-cert-full-check.toml" > "$WORK/server-stripped.toml"
chmod 600 "$WORK/server-stripped.toml"
if "$BIN_DIR/uk-server" --config "$WORK/server-stripped.toml" --require-stealth config-check >"$WORK/server-stripped.err" 2>&1; then
    echo "uk-server --require-stealth unexpectedly accepted config after stripping [stealth]" >&2
    exit 1
fi
grep -q -- '--require-stealth is set, but \[stealth\] is not configured' "$WORK/server-stripped.err" \
    || { echo "stripped server --require-stealth rejection message missing expected text" >&2; exit 1; }

awk '
    /^\[stealth\]$/ { skip = 1; next }
    /^\[/ && !/^\[stealth\]$/ { skip = 0 }
    skip { next }
    /^stealth = / { next }
    { print }
' "$WORK/client-own-cert-full-check.toml" > "$WORK/client-stripped.toml"
chmod 600 "$WORK/client-stripped.toml"
if "$BIN_DIR/uk-client" --config "$WORK/client-stripped.toml" --require-stealth config-check >"$WORK/client-stripped.err" 2>&1; then
    echo "uk-client --require-stealth unexpectedly accepted config after stripping stealth" >&2
    exit 1
fi
grep -q -- '--require-stealth is set, but \[stealth\] is not configured' "$WORK/client-stripped.err" \
    || { echo "stripped client --require-stealth rejection message missing expected text" >&2; exit 1; }

# 9. M3 R3: own_cert server_names validation (missing, [], {}, IPv4, IPv6, malformed).
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-missing-sni.err"; then
    echo "helm template accepted own_cert without server_names" >&2
    exit 1
fi
grep -q 'server_names must be non-empty in own_cert mode' "$WORK/own-cert-missing-sni.err" \
    || { echo "own_cert missing server_names message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set-json 'server.config.stealth.server_names=[]' \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-empty-sni-json.err"; then
    echo "helm template accepted own_cert with empty server_names ([])" >&2
    exit 1
fi
grep -q 'server_names must be non-empty in own_cert mode' "$WORK/own-cert-empty-sni-json.err" \
    || { echo "own_cert [] server_names message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={}' \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-empty-sni-brace.err"; then
    echo "helm template accepted own_cert with empty server_names ({})" >&2
    exit 1
fi
grep -q 'expected valid DNS hostname' "$WORK/own-cert-empty-sni-brace.err" \
    || { echo "own_cert {} server_names message missing expected text" >&2; exit 1; }

for bad_sni in "127.0.0.1" "::1" "[::1]" "-bad.example" "12345"; do
    if helm template ci "$CHART" "${RENDER_SETS[@]}" \
            --set server.existingStealthKeySecret=ci-stealth-key \
            --set server.config.quic_listen="" \
            --set server.config.stealth.mode=own_cert \
            --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
            --set-json "server.config.stealth.server_names=[\"$bad_sni\"]" \
            --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-bad-sni.err"; then
        echo "helm template accepted invalid own_cert server_names entry: $bad_sni" >&2
        exit 1
    fi
    grep -q 'expected valid DNS hostname' "$WORK/own-cert-bad-sni.err" \
        || { echo "invalid server_names ($bad_sni) message missing expected text" >&2; exit 1; }
done

# 10. M3 R2: own_cert-only fields rejected in reality, pinned_self_signed, and non-stealth;
# raw fallback_ca_cert_path rejected; invalid pin list / TTL rejected.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.existingFallbackCaSecret=ci-fallback-ca \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=reality \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/reality-fb-ca.err"; then
    echo "helm template accepted server.existingFallbackCaSecret in reality mode" >&2
    exit 1
fi
grep -q 'server.existingFallbackCaSecret is only supported when server.config.stealth.mode is "own_cert"' "$WORK/reality-fb-ca.err" \
    || { echo "reality existingFallbackCaSecret rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingFallbackCaSecret=ci-fallback-ca >/dev/null 2>"$WORK/nonstealth-fb-ca.err"; then
    echo "helm template accepted server.existingFallbackCaSecret without stealth" >&2
    exit 1
fi
grep -q 'server.existingFallbackCaSecret is only supported when server.config.stealth.mode is "own_cert"' "$WORK/nonstealth-fb-ca.err" \
    || { echo "non-stealth existingFallbackCaSecret rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=reality \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set "server.config.stealth.fallback_pinned_cert_sha256[0]=$FALLBACK_PIN" \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/reality-fb-pin.err"; then
    echo "helm template accepted fallback_pinned_cert_sha256 in reality mode" >&2
    exit 1
fi
grep -q 'fallback_pinned_cert_sha256 is only supported when server.config.stealth.mode is "own_cert"' "$WORK/reality-fb-pin.err" \
    || { echo "reality fallback_pinned_cert_sha256 rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=pinned_self_signed \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set server.config.stealth.fallback_verification_ttl_seconds=300 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/pinned-fb-ttl.err"; then
    echo "helm template accepted fallback_verification_ttl_seconds in pinned_self_signed mode" >&2
    exit 1
fi
grep -q 'fallback_verification_ttl_seconds is only supported when server.config.stealth.mode is "own_cert"' "$WORK/pinned-fb-ttl.err" \
    || { echo "pinned_self_signed fallback_verification_ttl_seconds rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={decoy.example}' \
        --set server.config.stealth.fallback_ca_cert_path=/tmp/ca.crt \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/raw-fb-ca-path.err"; then
    echo "helm template accepted direct server.config.stealth.fallback_ca_cert_path" >&2
    exit 1
fi
grep -q 'Unknown server stealth field "fallback_ca_cert_path"' "$WORK/raw-fb-ca-path.err" \
    || { echo "raw fallback_ca_cert_path rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={decoy.example}' \
        --set-json 'server.config.stealth.fallback_pinned_cert_sha256=[]' \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-empty-fb-pin.err"; then
    echo "helm template accepted empty fallback_pinned_cert_sha256 ([])" >&2
    exit 1
fi
grep -q 'fallback_pinned_cert_sha256 must be a non-empty list' "$WORK/own-cert-empty-fb-pin.err" \
    || { echo "empty fallback_pinned_cert_sha256 rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={decoy.example}' \
        --set server.config.stealth.fallback_verification_ttl_seconds=4 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-bad-ttl.err"; then
    echo "helm template accepted fallback_verification_ttl_seconds=4 (< 5)" >&2
    exit 1
fi
grep -q 'fallback_verification_ttl_seconds must be between 5 and 3600' "$WORK/own-cert-bad-ttl.err" \
    || { echo "bad fallback_verification_ttl_seconds rejection message missing expected text" >&2; exit 1; }

# 11. M3 Iteration 2 regressions: reject fractional/huge float64 TTLs, non-string numeric elements,
# and whitespace-only existingFallbackCaSecret; accept whole-number JSON float64 TTL (300).
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={decoy.example}' \
        --set-json server.config.stealth.fallback_verification_ttl_seconds=10.5 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-float-ttl.err"; then
    echo "helm template accepted fractional fallback_verification_ttl_seconds=10.5" >&2
    exit 1
fi
grep -q 'fallback_verification_ttl_seconds must be an integer between 5 and 3600' "$WORK/own-cert-float-ttl.err" \
    || { echo "fractional fallback_verification_ttl_seconds rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={decoy.example}' \
        --set-json server.config.stealth.fallback_verification_ttl_seconds=3600.9 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-high-float-ttl.err"; then
    echo "helm template accepted out-of-range float fallback_verification_ttl_seconds=3600.9" >&2
    exit 1
fi
grep -q 'fallback_verification_ttl_seconds must be between 5 and 3600' "$WORK/own-cert-high-float-ttl.err" \
    || { echo "out-of-range float fallback_verification_ttl_seconds rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={decoy.example}' \
        --set-json server.config.stealth.fallback_verification_ttl_seconds=1e30 \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-huge-float-ttl.err"; then
    echo "helm template accepted huge float fallback_verification_ttl_seconds=1e30" >&2
    exit 1
fi
grep -q 'fallback_verification_ttl_seconds must be between 5 and 3600' "$WORK/own-cert-huge-float-ttl.err" \
    || { echo "huge float fallback_verification_ttl_seconds rejection message missing expected text" >&2; exit 1; }

helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=own_cert \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set-json server.config.stealth.fallback_verification_ttl_seconds=300 \
    --set "server.credentials[0].short_id=$STEALTH_SID" > "$WORK/own-cert-json-ttl.yaml"
extract_configmap_key "$WORK/own-cert-json-ttl.yaml" server.toml "$WORK/server-json-ttl.toml"
grep -q '^fallback_verification_ttl_seconds = 300$' "$WORK/server-json-ttl.toml" \
    || { echo "JSON whole-number fallback_verification_ttl_seconds=300 was not rendered" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={decoy.example}' \
        --set-json 'server.config.stealth.fallback_pinned_cert_sha256=[12345]' \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-num-pin.err"; then
    echo "helm template accepted numeric fallback_pinned_cert_sha256=[12345]" >&2
    exit 1
fi
grep -q 'fallback_pinned_cert_sha256 entries must be strings' "$WORK/own-cert-num-pin.err" \
    || { echo "numeric fallback_pinned_cert_sha256 rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set-json 'server.config.stealth.server_names=[1e-5]' \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-float-sni.err"; then
    echo "helm template accepted numeric server_names=[1e-5]" >&2
    exit 1
fi
grep -q 'server_names entries must be DNS hostname strings' "$WORK/own-cert-float-sni.err" \
    || { echo "numeric server_names rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set 'server.existingFallbackCaSecret=   ' \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set 'server.config.stealth.server_names={decoy.example}' \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/own-cert-ws-fb-ca.err"; then
    echo "helm template accepted whitespace-only server.existingFallbackCaSecret" >&2
    exit 1
fi
grep -q 'server.existingFallbackCaSecret must not be whitespace-only' "$WORK/own-cert-ws-fb-ca.err" \
    || { echo "whitespace server.existingFallbackCaSecret rejection message missing expected text" >&2; exit 1; }

# 12. INFRA-01: allowedNamespaces + allowedPods must AND together inside each ingress peer.
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set client.socks5.exposure=cluster \
    --set 'client.socks5.allowedNamespaces={app-ns-a,app-ns-b}' \
    --set 'client.socks5.allowedPods.app=frontend' > "$WORK/np-ns-pod.yaml"
python3 - "$WORK/np-ns-pod.yaml" <<'PY'
import sys

docs = open(sys.argv[1], encoding="utf-8").read().split("\n---\n")
client_nps = [d for d in docs if "kind: NetworkPolicy" in d and 'name: "ci-uncrowned-king-client"' in d]
assert len(client_nps) == 1, f"expected 1 client NetworkPolicy, got {len(client_nps)}"
np = client_nps[0]
for ns in ("app-ns-a", "app-ns-b"):
    expected_block = (
        "        - namespaceSelector:\n"
        "            matchLabels:\n"
        f'              kubernetes.io/metadata.name: "{ns}"\n'
        "          podSelector:\n"
        "            matchLabels:\n"
        "              app: frontend"
    )
    assert expected_block in np, f"missing combined namespaceSelector+podSelector peer for {ns}:\n{np}"
PY

# 13. INFRA-02: keep_health_session=false must fail closed when readinessProbe or client.service is enabled.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.keep_health_session=false >/dev/null 2>"$WORK/keep-health-probe.err"; then
    echo "helm template accepted keep_health_session=false with readinessProbe enabled" >&2
    exit 1
fi
grep -q 'client.config.keep_health_session must be true when client.readinessProbe.enabled is true' "$WORK/keep-health-probe.err" \
    || { echo "keep_health_session+readinessProbe rejection message missing expected text" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.socks5.exposure=cluster \
        --set client.service.enabled=true \
        --set client.readinessProbe.enabled=false \
        --set client.config.keep_health_session=false >/dev/null 2>"$WORK/keep-health-svc.err"; then
    echo "helm template accepted keep_health_session=false with client.service.enabled=true" >&2
    exit 1
fi
grep -q 'client.config.keep_health_session must be true when client.service.enabled is true' "$WORK/keep-health-svc.err" \
    || { echo "keep_health_session+service rejection message missing expected text" >&2; exit 1; }

extract_kind_section "$WORK/reality.yaml" DaemonSet "$WORK/reality-ds.yaml"
if grep -q 'readinessProbe:' "$WORK/reality-ds.yaml"; then
    echo "client DaemonSet unexpectedly rendered readinessProbe when client.readinessProbe.enabled=false" >&2
    exit 1
fi

# 14. INFRA-03 + INFRA-11 (client-service): ServiceMonitor indentation + server.enabled guard + metrics isolation.
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set serviceMonitor.enabled=true \
    --set serviceMonitor.client.enabled=true \
    --set client.socks5.exposure=cluster \
    --set client.service.enabled=true \
    --set client.service.type=LoadBalancer > "$WORK/sm-both.yaml"
python3 - "$WORK/sm-both.yaml" <<'PY'
import sys

docs = open(sys.argv[1], encoding="utf-8").read().split("\n---\n")
sms = [d for d in docs if "kind: ServiceMonitor" in d]
assert len(sms) == 2, f"expected 2 ServiceMonitors, got {len(sms)}"
client_sm = [d for d in sms if 'name: "ci-uncrowned-king-client"' in d][0]
expected_selector = (
    "  selector:\n"
    "    matchLabels:\n"
    '      app.kubernetes.io/name: "uncrowned-king"\n'
    '      app.kubernetes.io/instance: "ci"\n'
    "      app.kubernetes.io/component: client"
)
assert expected_selector in client_sm, f"client ServiceMonitor matchLabels mis-indented:\n{client_sm}"

client_svcs = [d for d in docs if "kind: Service\n" in d and 'name: "ci-uncrowned-king-client"\n' in d]
assert len(client_svcs) == 1, f"expected 1 client socks5 Service, got {len(client_svcs)}"
assert "name: metrics" not in client_svcs[0], f"client SOCKS5 Service must not expose metrics port:\n{client_svcs[0]}"
assert "name: socks5" in client_svcs[0], f"client SOCKS5 Service missing socks5 port:\n{client_svcs[0]}"

client_metrics_svcs = [d for d in docs if "kind: Service\n" in d and 'name: "ci-uncrowned-king-client-metrics"\n' in d]
assert len(client_metrics_svcs) == 1, f"expected 1 client-metrics Service, got {len(client_metrics_svcs)}"
assert "type: ClusterIP" in client_metrics_svcs[0], f"client-metrics Service must be ClusterIP:\n{client_metrics_svcs[0]}"
assert "name: metrics" in client_metrics_svcs[0], f"client-metrics Service missing metrics port:\n{client_metrics_svcs[0]}"
PY

helm template ci "$CHART" \
    --set server.enabled=false \
    --set client.enabled=true \
    --set client.existingCaSecret=ci-ca \
    --set client.config.server_addr=203.0.113.10:443 \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set serviceMonitor.enabled=true \
    --set serviceMonitor.client.enabled=true > "$WORK/sm-client-only.yaml"
if grep -qE 'name: "?ci-uncrowned-king-server"?$' "$WORK/sm-client-only.yaml"; then
    echo "server ServiceMonitor rendered despite server.enabled=false" >&2
    exit 1
fi

# 15. INFRA-05: Large Unix timestamps in server.credentials render as integers (not scientific notation)
# and pass real uk-server config-check; fractional timestamps fail closed.
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set-json 'server.credentials[0].not_before=1700000000' \
    --set-json 'server.credentials[0].not_after=1800000000' > "$WORK/cred-timestamps.yaml"
extract_secret_credentials "$WORK/cred-timestamps.yaml" "-server-credentials" "$WORK/cred-ts.toml"
grep -q '^not_before = 1700000000$' "$WORK/cred-ts.toml" \
    || { echo "not_before=1700000000 was not rendered as integer:" >&2; cat "$WORK/cred-ts.toml" >&2; exit 1; }
grep -q '^not_after = 1800000000$' "$WORK/cred-ts.toml" \
    || { echo "not_after=1800000000 was not rendered as integer:" >&2; cat "$WORK/cred-ts.toml" >&2; exit 1; }
stage_and_check_server "$WORK/cred-timestamps.yaml" "ci-key" "$WORK/server-ts-check.toml"

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.credentials[0].not_before=1700000000.5' >/dev/null 2>"$WORK/cred-ts-frac.err"; then
    echo "helm template accepted fractional server.credentials.not_before=1700000000.5" >&2
    exit 1
fi
grep -q 'server.credentials not_before must be a non-negative integer' "$WORK/cred-ts-frac.err" \
    || { echo "fractional not_before rejection message missing expected text" >&2; exit 1; }

# 16. INFRA-09 + OPS-04: policy ports must fail closed at render time for 0, >65535, and port_start > port_end,
# and TOML strings must be safely escaped.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.policy.rules[0].action=allow' \
        --set 'server.policy.rules[0].domain_suffix=.example.com' \
        --set 'server.policy.rules[0].port_start=0' \
        --set 'server.policy.rules[0].port_end=0' >/dev/null 2>"$WORK/policy-port-zero.err"; then
    echo "helm template unexpectedly accepted policy port_start=0/port_end=0" >&2
    exit 1
fi
grep -q 'server\.policy\.rules\[\]\.port_start must be an integer port between 1 and 65535' "$WORK/policy-port-zero.err" \
    || { echo "policy port_start=0 rejection message missing expected text:" >&2; cat "$WORK/policy-port-zero.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.policy.rules[0].action=allow' \
        --set 'server.policy.rules[0].domain_suffix=.example.com' \
        --set 'server.policy.rules[0].port_start=70000' >/dev/null 2>"$WORK/policy-port-70k.err"; then
    echo "helm template unexpectedly accepted policy port_start=70000" >&2
    exit 1
fi
grep -q 'server\.policy\.rules\[\]\.port_start must be an integer port between 1 and 65535' "$WORK/policy-port-70k.err" \
    || { echo "policy port_start=70000 rejection message missing expected text:" >&2; cat "$WORK/policy-port-70k.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.policy.rules[0].action=allow' \
        --set 'server.policy.rules[0].domain_suffix=.example.com' \
        --set 'server.policy.rules[0].port_start=443' \
        --set 'server.policy.rules[0].port_end=80' >/dev/null 2>"$WORK/policy-port-inv.err"; then
    echo "helm template unexpectedly accepted inverted policy port range 443..80" >&2
    exit 1
fi
grep -q 'server\.policy\.rules\[0\]: port_start (443) must be <= port_end (80)' "$WORK/policy-port-inv.err" \
    || { echo "inverted policy port range rejection message missing expected text:" >&2; cat "$WORK/policy-port-inv.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.credentials[0].policy_group="grp\"injected\nstatus = \"revoked\""' >/dev/null 2>"$WORK/toml-escape-nl.err"; then
    echo "helm template accepted multiline newline injection in server.credentials[0].policy_group" >&2
    exit 1
fi
grep -q 'server\.credentials\[0\]\.policy_group must be a non-empty single-line string' "$WORK/toml-escape-nl.err" \
    || { echo "multiline policy_group rejection message missing expected text:" >&2; cat "$WORK/toml-escape-nl.err" >&2; exit 1; }

helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set-json 'server.credentials[0].policy_group="grp\"injected\\x"' > "$WORK/toml-escape.yaml"
extract_secret_credentials "$WORK/toml-escape.yaml" "-server-credentials" "$WORK/toml-escape-creds.toml"
grep -Fq 'policy_group = "grp\"injected\\x"' "$WORK/toml-escape-creds.toml" \
    || { echo "policy_group was not safely TOML-escaped:" >&2; cat "$WORK/toml-escape-creds.toml" >&2; exit 1; }
# Verify uk-server parses the escaped single-line quote/backslash TOML cleanly
# (no syntax error / no injected key).
stage_and_check_server "$WORK/toml-escape.yaml" "ci-key" "$WORK/server-escape-check.toml"

helm template ci "$CHART" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=reality \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set client.enabled=true \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set client.config.stealth.mode=reality \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set-json 'client.config.stealth.spider_path="/search?q=\"ok\"\\1"' > "$WORK/toml-escape-client.yaml"
stage_and_check_client "$WORK/toml-escape-client.yaml" "ci-key" "$WORK/client-escape-check.toml"

# INFRA-09 rework regressions: reject string injection in boolean fields (private, privacy_log)
# and reject non-integer strings / fractional floats in integer fields (no silent int64 -> 0).
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.policy.rules[0].private="false\n    [[rules]]\n    action = \"allow\"\n    private = true"' >/dev/null 2>"$WORK/policy-priv-inj.err"; then
    echo "helm template accepted string injection in server.policy.rules[0].private" >&2
    exit 1
fi
grep -q 'server\.policy\.rules\[\]\.private must be a boolean' "$WORK/policy-priv-inj.err" \
    || { echo "policy.rules[].private bool rejection message missing expected text:" >&2; cat "$WORK/policy-priv-inj.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.config.privacy_log="true\n    auth_skew_seconds = 1"' >/dev/null 2>"$WORK/privacy-log-inj.err"; then
    echo "helm template accepted string injection in server.config.privacy_log" >&2
    exit 1
fi
grep -q 'server\.config\.privacy_log must be a boolean' "$WORK/privacy-log-inj.err" \
    || { echo "server.config.privacy_log bool rejection message missing expected text:" >&2; cat "$WORK/privacy-log-inj.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.config.limits.auth_rate_limit_failures="bad"' >/dev/null 2>"$WORK/limit-bad-str.err"; then
    echo "helm template accepted string in server.config.limits.auth_rate_limit_failures" >&2
    exit 1
fi
grep -q 'server\.config\.limits\.auth_rate_limit_failures must be a non-negative integer' "$WORK/limit-bad-str.err" \
    || { echo "limit string rejection message missing expected text:" >&2; cat "$WORK/limit-bad-str.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.config.limits.max_sessions="10\n    injected = 1"' >/dev/null 2>"$WORK/limit-inj-str.err"; then
    echo "helm template accepted injected string in server.config.limits.max_sessions" >&2
    exit 1
fi
grep -q 'server\.config\.limits\.max_sessions must be a non-negative integer' "$WORK/limit-inj-str.err" \
    || { echo "limit injected string rejection message missing expected text:" >&2; cat "$WORK/limit-inj-str.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.policy.rules[0].action=allow' \
        --set 'server.policy.rules[0].domain_suffix=.example.com' \
        --set-json 'server.policy.rules[0].port_start="abc"' >/dev/null 2>"$WORK/port-start-str.err"; then
    echo "helm template accepted string in server.policy.rules[0].port_start" >&2
    exit 1
fi
grep -q 'server\.policy\.rules\[\]\.port_start must be a non-negative integer' "$WORK/port-start-str.err" \
    || { echo "port_start string rejection message missing expected text:" >&2; cat "$WORK/port-start-str.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.policy.rules[0].action=allow' \
        --set 'server.policy.rules[0].domain_suffix=.example.com' \
        --set-json 'server.policy.rules[0].port_start=443.5' >/dev/null 2>"$WORK/port-start-frac.err"; then
    echo "helm template accepted fractional float in server.policy.rules[0].port_start" >&2
    exit 1
fi
grep -q 'server\.policy\.rules\[\]\.port_start must be a non-negative integer' "$WORK/port-start-frac.err" \
    || { echo "port_start fractional rejection message missing expected text:" >&2; cat "$WORK/port-start-frac.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.config.auth_skew_seconds="bad"' >/dev/null 2>"$WORK/skew-str.err"; then
    echo "helm template accepted string in server.config.auth_skew_seconds" >&2
    exit 1
fi
grep -q 'server\.config\.auth_skew_seconds must be a non-negative integer' "$WORK/skew-str.err" \
    || { echo "auth_skew_seconds string rejection message missing expected text:" >&2; cat "$WORK/skew-str.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=reality \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set-json 'server.config.stealth.replay_capacity=4096.5' \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/replay-frac.err"; then
    echo "helm template accepted fractional float in server.config.stealth.replay_capacity" >&2
    exit 1
fi
grep -q 'server\.config\.stealth\.replay_capacity must be a non-negative integer' "$WORK/replay-frac.err" \
    || { echo "stealth.replay_capacity fractional rejection message missing expected text:" >&2; cat "$WORK/replay-frac.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'client.config.max_socks_connections="bad"' >/dev/null 2>"$WORK/client-int-str.err"; then
    echo "helm template accepted string in client.config.max_socks_connections" >&2
    exit 1
fi
grep -q 'client\.config\.max_socks_connections must be a non-negative integer' "$WORK/client-int-str.err" \
    || { echo "client integer string rejection message missing expected text:" >&2; cat "$WORK/client-int-str.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'client.config.max_socks_connections=500.5' >/dev/null 2>"$WORK/client-int-frac.err"; then
    echo "helm template accepted fractional float in client.config.max_socks_connections" >&2
    exit 1
fi
grep -q 'client\.config\.max_socks_connections must be a non-negative integer' "$WORK/client-int-frac.err" \
    || { echo "client integer fractional rejection message missing expected text:" >&2; cat "$WORK/client-int-frac.err" >&2; exit 1; }

# 17. INFRA-10: Standalone client NetworkPolicy fails closed without clientCarrierEgress,
# and renders explicit ipBlock egress (with zero from: [] / to: []) when configured.
if helm template ci "$CHART" \
        --set server.enabled=false \
        --set client.enabled=true \
        --set client.existingCaSecret=ci-ca \
        --set client.config.server_addr=203.0.113.10:443 \
        --set client.config.key_id=ci-key \
        --set "client.config.secret=$SECRET" \
        --set networkPolicy.enabled=true >/dev/null 2>"$WORK/standalone-np-missing.err"; then
    echo "helm template accepted standalone client NetworkPolicy without clientCarrierEgress" >&2
    exit 1
fi
grep -q 'networkPolicy.clientCarrierEgress must be configured' "$WORK/standalone-np-missing.err" \
    || { echo "standalone client NetworkPolicy missing-egress message missing expected text" >&2; exit 1; }

helm template ci "$CHART" \
    --set server.enabled=false \
    --set client.enabled=true \
    --set client.existingCaSecret=ci-ca \
    --set client.config.server_addr=203.0.113.10:443 \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set networkPolicy.enabled=true \
    --set 'networkPolicy.clientCarrierEgress[0].cidr=203.0.113.10/32' \
    --set 'networkPolicy.clientCarrierEgress[0].port=443' \
    --set 'networkPolicy.clientCarrierEgress[0].protocol=TCP' > "$WORK/standalone-np-ok.yaml"
grep -q 'cidr: "203\.0\.113\.10/32"' "$WORK/standalone-np-ok.yaml" \
    || { echo "standalone client NetworkPolicy missing clientCarrierEgress CIDR" >&2; exit 1; }
if grep -Eq '^\s*(from|to):\s*\[\]\s*$' "$WORK/standalone-np-ok.yaml"; then
    echo "standalone client NetworkPolicy unexpectedly contains empty from: [] or to: []" >&2
    exit 1
fi

if helm template ci "$CHART" \
        --set server.enabled=false \
        --set client.enabled=true \
        --set client.existingCaSecret=ci-ca \
        --set client.config.server_addr=203.0.113.10:443 \
        --set client.config.key_id=ci-key \
        --set "client.config.secret=$SECRET" \
        --set networkPolicy.enabled=true \
        --set 'networkPolicy.clientCarrierEgress[0].cidr=203.0.113.10/32' \
        --set-json 'networkPolicy.clientCarrierEgress[0].port=443.5' >/dev/null 2>"$WORK/standalone-np-frac-port.err"; then
    echo "helm template accepted fractional networkPolicy.clientCarrierEgress[0].port=443.5" >&2
    exit 1
fi
grep -q 'networkPolicy\.clientCarrierEgress\[\]\.port must be a non-negative integer' "$WORK/standalone-np-frac-port.err" \
    || { echo "fractional clientCarrierEgress port rejection message missing expected text:" >&2; cat "$WORK/standalone-np-frac-port.err" >&2; exit 1; }

if helm template ci "$CHART" \
        --set server.enabled=false \
        --set client.enabled=true \
        --set client.existingCaSecret=ci-ca \
        --set client.config.server_addr=203.0.113.10:443 \
        --set client.config.key_id=ci-key \
        --set "client.config.secret=$SECRET" \
        --set networkPolicy.enabled=true \
        --set 'networkPolicy.clientCarrierEgress[0].cidr=203.0.113.10/32' \
        --set-json 'networkPolicy.clientCarrierEgress[0].port="443"' >/dev/null 2>"$WORK/standalone-np-str-port.err"; then
    echo "helm template accepted string networkPolicy.clientCarrierEgress[0].port=\"443\"" >&2
    exit 1
fi
grep -q 'networkPolicy\.clientCarrierEgress\[\]\.port must be a non-negative integer' "$WORK/standalone-np-str-port.err" \
    || { echo "string clientCarrierEgress port rejection message missing expected text:" >&2; cat "$WORK/standalone-np-str-port.err" >&2; exit 1; }

# 18. INFRA-11: NetworkPolicy 0.0.0.0/8 exclusion, stealth UDP omission, port sync, and PDB guards.
grep -q -- '- 0\.0\.0\.0/8' "$WORK/rendered.yaml" \
    || { echo "server NetworkPolicy IPv4 except missing 0.0.0.0/8" >&2; exit 1; }

helm template ci "$CHART" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=reality \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set networkPolicy.enabled=true \
    --set server.service.ports.tls.targetPort=9443 \
    --set server.config.listen=0.0.0.0:9443 \
    --set server.metricsService.targetPort=9190 \
    --set server.config.observability_listen=__POD_IP__:9190 \
    --set server.autoscaling.enabled=true \
    --set server.autoscaling.minReplicas=1 > "$WORK/infra11.yaml"
extract_kind_section "$WORK/infra11.yaml" Service "$WORK/infra11-svc.yaml"
extract_kind_section "$WORK/infra11.yaml" Deployment "$WORK/infra11-deploy.yaml"
if grep -q 'protocol: UDP' "$WORK/infra11-svc.yaml"; then
    echo "stealth server Service unexpectedly exposes UDP/QUIC port" >&2
    exit 1
fi
if grep -q 'protocol: UDP' "$WORK/infra11-deploy.yaml"; then
    echo "stealth server Deployment unexpectedly declares UDP/QUIC port" >&2
    exit 1
fi
grep -q 'containerPort: 9443' "$WORK/infra11-deploy.yaml" \
    || { echo "server Deployment did not sync server.service.ports.tls.targetPort=9443" >&2; exit 1; }
grep -q 'containerPort: 9190' "$WORK/infra11-deploy.yaml" \
    || { echo "server Deployment did not sync server.metricsService.targetPort=9190" >&2; exit 1; }
if grep -q 'kind: PodDisruptionBudget' "$WORK/infra11.yaml"; then
    echo "server PodDisruptionBudget rendered despite server.autoscaling.minReplicas=1" >&2
    exit 1
fi

helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set server.podDisruptionBudget.minAvailable=0 > "$WORK/pdb-zero.yaml"
extract_kind_section "$WORK/pdb-zero.yaml" PodDisruptionBudget "$WORK/pdb-zero-doc.yaml"
grep -q '^  minAvailable: 0$' "$WORK/pdb-zero-doc.yaml" \
    || { echo "explicit server.podDisruptionBudget.minAvailable=0 was overridden" >&2; exit 1; }

# 19. R6-04: Client short_id MUST be isolated in Secret (never ConfigMap), existingSecret rejects
# inline short_id in values, and invalid short_id errors MUST NOT echo the sensitive value.
for stealth_yaml in "$WORK/reality.yaml" "$WORK/pinned.yaml" "$WORK/own-cert-full.yaml"; do
    python3 - "$stealth_yaml" "$STEALTH_SID" <<'PY'
import sys

docs = open(sys.argv[1], encoding="utf-8").read().split("\n---\n")
sid = sys.argv[2]
client_cms = [d for d in docs if "kind: ConfigMap\n" in d and 'name: "ci-uncrowned-king-client-config"\n' in d]
assert len(client_cms) == 1, f"expected 1 client ConfigMap in {sys.argv[1]}, got {len(client_cms)}"
cm = client_cms[0]
assert "short_id" not in cm and sid not in cm, f"short_id leaked into client ConfigMap ({sys.argv[1]}):\n{cm}"
assert "stealth-public.toml: |" in cm, f"expected stealth-public.toml in client ConfigMap ({sys.argv[1]})"

client_secs = [d for d in docs if "kind: Secret\n" in d and 'name: "ci-uncrowned-king-client-credentials"\n' in d]
assert len(client_secs) == 1, f"expected 1 client Secret in {sys.argv[1]}, got {len(client_secs)}"
sec = client_secs[0]
assert "stealth-credentials.toml: |" in sec and f'short_id = "{sid}"' in sec, (
    f"client Secret missing stealth-credentials.toml with short_id ({sys.argv[1]})"
)
PY
done

if helm template ci "$CHART" \
        --set server.enabled=false \
        --set client.enabled=true \
        --set client.existingSecret=ext-client-creds \
        --set client.config.server_addr=203.0.113.10:443 \
        --set client.config.stealth.mode=reality \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" >/dev/null 2>"$WORK/r604-ext-sid.err"; then
    echo "helm template accepted client.config.stealth.short_id alongside client.existingSecret" >&2
    exit 1
fi
grep -q 'do not set client.config.stealth.short_id in Helm values when client.existingSecret is set' "$WORK/r604-ext-sid.err" \
    || { echo "existingSecret+short_id rejection message missing expected text:" >&2; cat "$WORK/r604-ext-sid.err" >&2; exit 1; }

helm template ci "$CHART" \
    --set server.enabled=false \
    --set client.enabled=true \
    --set client.existingSecret=ext-client-creds \
    --set client.config.server_addr=203.0.113.10:443 \
    --set client.config.stealth.mode=reality \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" > "$WORK/r604-ext-ok.yaml"
if grep -q 'short_id =' "$WORK/r604-ext-ok.yaml"; then
    echo "short_id unexpectedly rendered when using client.existingSecret" >&2
    exit 1
fi

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.credentials[0].short_id=DEAD_SECRET_TAG_99' >/dev/null 2>"$WORK/r604-srv-echo.err"; then
    echo "helm template accepted invalid server.credentials short_id" >&2
    exit 1
fi
grep -q 'server.credentials entry "ci-key" has invalid short_id' "$WORK/r604-srv-echo.err" \
    || { echo "invalid server short_id rejection missing expected text:" >&2; cat "$WORK/r604-srv-echo.err" >&2; exit 1; }
if grep -q 'DEAD_SECRET_TAG_99' "$WORK/r604-srv-echo.err"; then
    echo "server-secret.yaml echoed sensitive invalid short_id value in error output!" >&2
    exit 1
fi

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=reality \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set 'client.config.stealth.short_id=DEAD_CLIENT_TAG_99' >/dev/null 2>"$WORK/r604-cli-echo.err"; then
    echo "helm template accepted invalid client.config.stealth.short_id" >&2
    exit 1
fi
grep -q 'client.config.stealth.short_id must be exactly 16 hex characters' "$WORK/r604-cli-echo.err" \
    || { echo "invalid client short_id rejection missing expected text:" >&2; cat "$WORK/r604-cli-echo.err" >&2; exit 1; }
if grep -q 'DEAD_CLIENT_TAG_99' "$WORK/r604-cli-echo.err"; then
    echo "client-secret.yaml echoed sensitive invalid short_id value in error output!" >&2
    exit 1
fi

# 20. R6-12: umask 077 + scoped observability_listen __POD_IP__ substitution preserves credentials
# containing literal "__POD_IP__" across both server and client final staged container configs.
for manifest in \
    deploy/helm/uncrowned-king/templates/server-deployment.yaml \
    deploy/helm/uncrowned-king/templates/client-daemonset.yaml \
    deploy/kubernetes/uncrowned-king-server.yaml \
    deploy/kubernetes/uncrowned-king-client.yaml; do
    grep -q 'umask 077' "$manifest" \
        || { echo "$manifest stage-config initContainer missing umask 077" >&2; exit 1; }
    if grep -q 's/__POD_IP__/' "$manifest"; then
        echo "$manifest still performs global s/__POD_IP__/ substitution!" >&2
        exit 1
    fi
done

POD_IP_LITERAL_KEY="key___POD_IP__"
POD_IP_LITERAL_SECRET="secret___POD_IP___0123456789abcdef0123456789"
POD_IP_LITERAL_USER="user___POD_IP__"
POD_IP_LITERAL_PASS="pass___POD_IP___9876543210"
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set "server.credentials[0].key_id=$POD_IP_LITERAL_KEY" \
    --set "server.credentials[0].secret=$POD_IP_LITERAL_SECRET" \
    --set client.enabled=true \
    --set client.existingCaSecret=ci-ca \
    --set "client.config.key_id=$POD_IP_LITERAL_KEY" \
    --set "client.config.secret=$POD_IP_LITERAL_SECRET" \
    --set "client.config.socks_auth.username=$POD_IP_LITERAL_USER" \
    --set "client.config.socks_auth.password=$POD_IP_LITERAL_PASS" > "$WORK/r612-podip.yaml"

extract_configmap_key "$WORK/r612-podip.yaml" server.toml "$WORK/r612-srv-cm.toml"
extract_secret_credentials "$WORK/r612-podip.yaml" "-server-credentials" "$WORK/r612-srv-cred.toml"
extract_configmap_key "$WORK/r612-podip.yaml" client.toml "$WORK/r612-cli-cm.toml"
extract_secret_credentials "$WORK/r612-podip.yaml" "-client-credentials" "$WORK/r612-cli-cred.toml"

for pod_ip_case in "127.0.0.1|127.0.0.1" "fd00::1|[fd00::1]"; do
    POD_IP="${pod_ip_case%%|*}"
    EXPECTED_HOST="${pod_ip_case#*|}"
    CASE_TAG="$(printf '%s' "$POD_IP" | tr '.:' '__')"
    SRV_FINAL="$WORK/r612-srv-final-${CASE_TAG}.toml"
    CLI_FINAL="$WORK/r612-cli-final-${CASE_TAG}.toml"

    (
        umask 077
        case "${POD_IP}" in *:*) POD_HOST="[${POD_IP}]" ;; *) POD_HOST="${POD_IP}" ;; esac
        sed "s|^observability_listen = \"__POD_IP__:|observability_listen = \"${POD_HOST}:|" "$WORK/r612-srv-cm.toml" > "$SRV_FINAL"
        printf '\n' >> "$SRV_FINAL"
        cat "$WORK/r612-srv-cred.toml" >> "$SRV_FINAL"

        sed "s|^observability_listen = \"__POD_IP__:|observability_listen = \"${POD_HOST}:|" "$WORK/r612-cli-cm.toml" > "$CLI_FINAL"
        printf '\n' >> "$CLI_FINAL"
        cat "$WORK/r612-cli-cred.toml" >> "$CLI_FINAL"
    )

    grep -Fq "observability_listen = \"${EXPECTED_HOST}:9090\"" "$SRV_FINAL" \
        || { echo "R6-12 server observability_listen not replaced with ${EXPECTED_HOST} (POD_IP=${POD_IP})" >&2; exit 1; }
    grep -Fq "key_id = \"$POD_IP_LITERAL_KEY\"" "$SRV_FINAL" \
        || { echo "R6-12 server key_id containing __POD_IP__ was mutated (POD_IP=${POD_IP})!" >&2; exit 1; }
    grep -Fq "secret = \"$POD_IP_LITERAL_SECRET\"" "$SRV_FINAL" \
        || { echo "R6-12 server secret containing __POD_IP__ was mutated (POD_IP=${POD_IP})!" >&2; exit 1; }

    grep -Fq "observability_listen = \"${EXPECTED_HOST}:9091\"" "$CLI_FINAL" \
        || { echo "R6-12 client observability_listen not replaced with ${EXPECTED_HOST} (POD_IP=${POD_IP})" >&2; exit 1; }
    grep -Fq "key_id = \"$POD_IP_LITERAL_KEY\"" "$CLI_FINAL" \
        || { echo "R6-12 client key_id containing __POD_IP__ was mutated (POD_IP=${POD_IP})!" >&2; exit 1; }
    grep -Fq "secret = \"$POD_IP_LITERAL_SECRET\"" "$CLI_FINAL" \
        || { echo "R6-12 client secret containing __POD_IP__ was mutated (POD_IP=${POD_IP})!" >&2; exit 1; }
    grep -Fq "username = \"$POD_IP_LITERAL_USER\"" "$CLI_FINAL" \
        || { echo "R6-12 client socks_auth.username containing __POD_IP__ was mutated (POD_IP=${POD_IP})!" >&2; exit 1; }
    grep -Fq "password = \"$POD_IP_LITERAL_PASS\"" "$CLI_FINAL" \
        || { echo "R6-12 client socks_auth.password containing __POD_IP__ was mutated (POD_IP=${POD_IP})!" >&2; exit 1; }

    # Verify umask 077 created files with 0600 (no group/other bits) BEFORE explicit chmod,
    # then rewrite container paths to $WORK files and run binary config-check.
    python3 - "$SRV_FINAL" "$CLI_FINAL" <<'PY'
import os, stat, sys
for p in sys.argv[1:]:
    mode = stat.S_IMODE(os.stat(p).st_mode)
    assert (mode & 0o077) == 0, f"expected 0600 under umask 077 for {p}, got {oct(mode)}"
PY
    sed -i.bak \
        -e "s|/etc/uncrowned-king/tls/tls.crt|$WORK/tls.crt|g" \
        -e "s|/etc/uncrowned-king/tls/tls.key|$WORK/tls.key|g" \
        -e "s|/etc/uncrowned-king/policy/policy.toml|$WORK/policy.toml|g" \
        "$SRV_FINAL"
    sed -i.bak \
        -e "s|/etc/uncrowned-king/ca/ca.crt|$WORK/ca.crt|g" \
        "$CLI_FINAL"
    chmod 600 "$SRV_FINAL" "$CLI_FINAL"
    "$BIN_DIR/uk-server" --config "$SRV_FINAL" config-check
    "$BIN_DIR/uk-client" --config "$CLI_FINAL" config-check
done

# 21. R6-16: Client credential identifier is strictly `client.config.key_id` (no id/keyId aliases).
for alias_key in id keyId; do
    if helm template ci "$CHART" "${RENDER_SETS[@]}" \
            --set "client.config.${alias_key}=alt-client-id" >/dev/null 2>"$WORK/r616-${alias_key}.err"; then
        echo "helm template accepted unsupported client.config.${alias_key} alias" >&2
        exit 1
    fi
    grep -q "Unknown client config field \"${alias_key}\" in client.config" "$WORK/r616-${alias_key}.err" \
        || { echo "client.config.${alias_key} rejection message missing expected text:" >&2; cat "$WORK/r616-${alias_key}.err" >&2; exit 1; }
done

# 22. R6-03 / R6-09 defense-in-depth parity: IPv6 64:ff9b:1::/48 in NetworkPolicy except,
# and server.config.stealth.server_names capped at 64 entries.
grep -q -- '- "64:ff9b:1::/48"' "$WORK/rendered.yaml" \
    || { echo "server NetworkPolicy IPv6 except missing 64:ff9b:1::/48" >&2; exit 1; }
SNI_65_JSON="$(python3 -c 'import json; print(json.dumps([f"h{i}.example.com" for i in range(65)]))')"
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.quic_listen="" \
        --set server.config.stealth.mode=own_cert \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set-json "server.config.stealth.server_names=$SNI_65_JSON" \
        --set "server.credentials[0].short_id=$STEALTH_SID" >/dev/null 2>"$WORK/r609-sni65.err"; then
    echo "helm template accepted 65 entries in server.config.stealth.server_names (> 64)" >&2
    exit 1
fi
grep -q 'server.config.stealth.server_names has 65 entries, which exceeds the maximum of 64' "$WORK/r609-sni65.err" \
    || { echo "server_names > 64 rejection message missing expected text:" >&2; cat "$WORK/r609-sni65.err" >&2; exit 1; }

# 23. RDO-01 / MISSED-03: Unknown keys in server.policy.rules[], server.credentials[], and client.config.socks_auth fail closed.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.policy.rules[0].action=allow' \
        --set 'server.policy.rules[0].domian=example.com' >/dev/null 2>"$WORK/rdo01-policy-typo.err"; then
    echo "helm template accepted unknown field server.policy.rules[0].domian" >&2
    exit 1
fi
grep -q 'Unknown server.policy.rules\[0\] field "domian"' "$WORK/rdo01-policy-typo.err" \
    || { echo "policy typo rejection message missing expected text:" >&2; cat "$WORK/rdo01-policy-typo.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.credentials[0].state=revoked' >/dev/null 2>"$WORK/rdo01-cred-typo.err"; then
    echo "helm template accepted unknown field server.credentials[0].state" >&2
    exit 1
fi
grep -q 'Unknown server.credentials\[0\] field "state"' "$WORK/rdo01-cred-typo.err" \
    || { echo "credential typo rejection message missing expected text:" >&2; cat "$WORK/rdo01-cred-typo.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.socks_auth.username=localuser \
        --set client.config.socks_auth.password=localpass1234 \
        --set client.config.socks_auth.bogus=1 >/dev/null 2>"$WORK/missed03-socks-typo.err"; then
    echo "helm template accepted unknown field client.config.socks_auth.bogus" >&2
    exit 1
fi
grep -q 'Unknown client.config.socks_auth field "bogus"' "$WORK/missed03-socks-typo.err" \
    || { echo "socks_auth typo rejection message missing expected text:" >&2; cat "$WORK/missed03-socks-typo.err" >&2; exit 1; }

# 24. RDO-04: YAML string injection, log_format enum, PDB minAvailable, and whitespace-only secret guards.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set 'server.config.log_format=JSON' >/dev/null 2>"$WORK/rdo04-logfmt.err"; then
    echo "helm template accepted invalid server.config.log_format=JSON" >&2
    exit 1
fi
grep -q 'server.config.log_format must be one of "text" or "json"' "$WORK/rdo04-logfmt.err" \
    || { echo "log_format rejection message missing expected text:" >&2; cat "$WORK/rdo04-logfmt.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.image.tag="2.0.0\n        injected: true"' >/dev/null 2>"$WORK/rdo04-imgtag.err"; then
    echo "helm template accepted multiline server.image.tag" >&2
    exit 1
fi
grep -q 'server.image.tag must be a non-empty single-line string' "$WORK/rdo04-imgtag.err" \
    || { echo "multiline image.tag rejection message missing expected text:" >&2; cat "$WORK/rdo04-imgtag.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.podDisruptionBudget.minAvailable="1\n  maxUnavailable: 0"' >/dev/null 2>"$WORK/rdo04-pdb-inj.err"; then
    echo "helm template accepted multiline server.podDisruptionBudget.minAvailable" >&2
    exit 1
fi
grep -q 'server.podDisruptionBudget.minAvailable must be a non-negative integer or a percentage' "$WORK/rdo04-pdb-inj.err" \
    || { echo "PDB minAvailable injection rejection message missing expected text:" >&2; cat "$WORK/rdo04-pdb-inj.err" >&2; exit 1; }

helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set 'server.podDisruptionBudget.minAvailable=50%' > "$WORK/rdo04-pdb-pct.yaml"
extract_kind_section "$WORK/rdo04-pdb-pct.yaml" PodDisruptionBudget "$WORK/rdo04-pdb-pct-doc.yaml"
grep -q '^  minAvailable: "50%"$' "$WORK/rdo04-pdb-pct-doc.yaml" \
    || { echo "PDB percentage minAvailable=50% was not rendered cleanly:" >&2; cat "$WORK/rdo04-pdb-pct-doc.yaml" >&2; exit 1; }

for ws_field in server.existingSecret server.existingTlsSecret client.existingSecret client.existingCaSecret; do
    if helm template ci "$CHART" "${RENDER_SETS[@]}" \
            --set "${ws_field}=   " >/dev/null 2>"$WORK/rdo04-ws-${ws_field}.err"; then
        echo "helm template accepted whitespace-only ${ws_field}" >&2
        exit 1
    fi
    grep -q "${ws_field} must not be whitespace-only" "$WORK/rdo04-ws-${ws_field}.err" \
        || { echo "whitespace ${ws_field} rejection message missing expected text:" >&2; cat "$WORK/rdo04-ws-${ws_field}.err" >&2; exit 1; }
done

# 25. RDO-05 / MISSED-01 / MISSED-03: client stealth pinned_cert_sha256 type/mode checks, quic:// rejection,
# client.existingSecret + socks_auth rejection, and standalone client empty server_addr guard.
if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=own_cert \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" \
        --set-json "client.config.stealth.pinned_cert_sha256={\"a\":\"$STEALTH_PIN\"}" >/dev/null 2>"$WORK/rdo05-pin-map.err"; then
    echo "helm template accepted map for client.config.stealth.pinned_cert_sha256" >&2
    exit 1
fi
grep -q 'client.config.stealth.pinned_cert_sha256 must be a list' "$WORK/rdo05-pin-map.err" \
    || { echo "map pinned_cert_sha256 rejection message missing expected text:" >&2; cat "$WORK/rdo05-pin-map.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=own_cert \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" \
        --set-json 'client.config.stealth.pinned_cert_sha256=[12345]' >/dev/null 2>"$WORK/rdo05-pin-int.err"; then
    echo "helm template accepted integer element in client.config.stealth.pinned_cert_sha256" >&2
    exit 1
fi
grep -q 'client.config.stealth.pinned_cert_sha256 entries must be strings' "$WORK/rdo05-pin-int.err" \
    || { echo "int pinned_cert_sha256 rejection message missing expected text:" >&2; cat "$WORK/rdo05-pin-int.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.stealth.mode=reality \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" \
        --set-json 'client.config.stealth.pinned_cert_sha256=[]' >/dev/null 2>"$WORK/rdo05-reality-empty-pin.err"; then
    echo "helm template accepted pinned_cert_sha256=[] in reality mode" >&2
    exit 1
fi
grep -q 'pinned_cert_sha256 cannot be configured in reality mode' "$WORK/rdo05-reality-empty-pin.err" \
    || { echo "reality empty pin rejection message missing expected text:" >&2; cat "$WORK/rdo05-reality-empty-pin.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set client.config.server_addr=quic://203.0.113.10:443 \
        --set client.config.stealth.mode=reality \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" >/dev/null 2>"$WORK/rdo05-quic-addr.err"; then
    echo "helm template accepted quic:// server_addr with client.config.stealth" >&2
    exit 1
fi
grep -q 'client.config.server_addr cannot use quic:// when client.config.stealth is enabled' "$WORK/rdo05-quic-addr.err" \
    || { echo "quic:// server_addr + stealth rejection message missing expected text:" >&2; cat "$WORK/rdo05-quic-addr.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'client.config.server_addrs=["tls://203.0.113.10:443","quic://203.0.113.11:443"]' \
        --set client.config.stealth.mode=reality \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" >/dev/null 2>"$WORK/rdo05-quic-addrs.err"; then
    echo "helm template accepted quic:// server_addrs entry with client.config.stealth" >&2
    exit 1
fi
grep -q 'client.config.server_addrs cannot use quic:// when client.config.stealth is enabled' "$WORK/rdo05-quic-addrs.err" \
    || { echo "quic:// server_addrs + stealth rejection message missing expected text:" >&2; cat "$WORK/rdo05-quic-addrs.err" >&2; exit 1; }

if helm template ci "$CHART" \
        --set server.enabled=false \
        --set client.enabled=true \
        --set client.existingCaSecret=ci-ca \
        --set client.existingSecret=ext-client-creds \
        --set client.config.server_addr=203.0.113.10:443 \
        --set client.config.socks_auth.username=localuser \
        --set client.config.socks_auth.password=localpass1234 >/dev/null 2>"$WORK/rdo05-ext-socks.err"; then
    echo "helm template accepted client.config.socks_auth alongside client.existingSecret" >&2
    exit 1
fi
grep -q 'do not set client.config.socks_auth in Helm values when client.existingSecret is set' "$WORK/rdo05-ext-socks.err" \
    || { echo "existingSecret+socks_auth rejection message missing expected text:" >&2; cat "$WORK/rdo05-ext-socks.err" >&2; exit 1; }

if helm template ci "$CHART" \
        --set server.enabled=false \
        --set client.enabled=true \
        --set client.existingCaSecret=ci-ca \
        --set client.config.key_id=ci-key \
        --set "client.config.secret=$SECRET" >/dev/null 2>"$WORK/missed01-empty-addr.err"; then
    echo "helm template accepted server.enabled=false with empty client.config.server_addr" >&2
    exit 1
fi
grep -q 'client.config.server_addr must be set to a non-empty server endpoint' "$WORK/missed01-empty-addr.err" \
    || { echo "standalone empty server_addr rejection message missing expected text:" >&2; cat "$WORK/missed01-empty-addr.err" >&2; exit 1; }

# 26. RDO-06: 50-char release name keeps every K8s metadata.name <= 63 chars with zero collisions.
LONG_REL="a1234567890123456789012345678901234567890123456789"
helm template "$LONG_REL" "$CHART" "${RENDER_SETS[@]}" \
    --set serviceMonitor.enabled=true \
    --set serviceMonitor.client.enabled=true \
    --set client.socks5.exposure=cluster \
    --set client.service.enabled=true > "$WORK/rdo06-long-rel.yaml"
python3 - "$WORK/rdo06-long-rel.yaml" <<'PY'
import re, sys

text = open(sys.argv[1], encoding="utf-8").read()
chunks = [c for c in re.split(r"(?m)^---\s*$", text) if c.strip()]
seen = set()
count = 0
for chunk in chunks:
    m_kind = re.search(r"(?m)^kind:\s*(\S+)\s*$", chunk)
    if not m_kind:
        continue
    m_meta = re.search(r"(?ms)^metadata:\s*\n(.*?)(?=^\S|\Z)", chunk)
    assert m_meta, f"missing metadata block in chunk:\n{chunk}"
    m_name = re.search(r"(?m)^  name:\s*[\"']?([^\"'\s]+)[\"']?\s*$", m_meta.group(1))
    assert m_name, f"missing metadata.name in chunk:\n{chunk}"
    kind, name = m_kind.group(1), m_name.group(1)
    assert len(name) <= 63, f"{kind} name exceeds 63 chars ({len(name)}): {name}"
    key = (kind, name)
    assert key not in seen, f"duplicate Kubernetes resource identity: {key}"
    seen.add(key)
    count += 1
assert count >= 10, f"unexpectedly few docs: {count}"
PY

# 27. RDO-10: reality omits unused tls-source mount, ServiceMonitor auto-creates metrics Service,
# empty observability_listen omits probes, and NetworkPolicy excepts CGNAT / IPv4-mapped / site-local.
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=reality \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" > "$WORK/rdo10-reality-tls.yaml"
extract_kind_section "$WORK/rdo10-reality-tls.yaml" Deployment "$WORK/rdo10-reality-deploy.yaml"
if grep -qE 'tls-source|/staging/tls' "$WORK/rdo10-reality-deploy.yaml"; then
    echo "reality server Deployment unexpectedly mounted/staged unused existingTlsSecret" >&2
    exit 1
fi

helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set server.metricsService.enabled=false \
    --set serviceMonitor.enabled=true > "$WORK/rdo10-sm-metrics.yaml"
python3 - "$WORK/rdo10-sm-metrics.yaml" <<'PY'
import re, sys

text = open(sys.argv[1], encoding="utf-8").read()
docs = [c for c in re.split(r"(?m)^---\s*$", text) if c.strip()]
svcs = [
    d for d in docs
    if re.search(r"(?m)^kind:\s*Service\s*$", d)
    and re.search(r'(?m)^  name:\s*"ci-uncrowned-king-server-metrics"\s*$', d)
]
assert len(svcs) == 1, f"expected auto-rendered server-metrics Service when serviceMonitor.enabled=true, got {len(svcs)}"
PY

helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set server.metricsService.enabled=false \
    --set serviceMonitor.enabled=false \
    --set server.config.observability_listen="" \
    --set client.config.observability_listen="" \
    --set client.readinessProbe.enabled=false > "$WORK/rdo10-no-obs.yaml"
python3 - "$WORK/rdo10-no-obs.yaml" <<'PY'
import re, sys

text = open(sys.argv[1], encoding="utf-8").read()
parts = re.split(r"(?m)^---\s*$", text)
# First element before leading '---' may be empty; every subsequent document must be non-empty with a kind.
docs = parts[1:] if not parts[0].strip() else parts
for idx, d in enumerate(docs):
    non_comment = [ln for ln in d.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    assert non_comment, f"found empty/dangling YAML document at index {idx}"
    assert re.search(r"(?m)^kind:\s*\S+", d), f"YAML document at index {idx} missing kind:\n{d}"
for kind in ("Deployment", "DaemonSet"):
    workloads = [d for d in docs if re.search(rf"(?m)^kind:\s*{kind}\s*$", d)]
    assert len(workloads) == 1, f"expected 1 {kind}, got {len(workloads)}"
    w = workloads[0]
    assert "livenessProbe:" not in w, f"{kind} rendered livenessProbe despite empty observability_listen"
    assert "readinessProbe:" not in w, f"{kind} rendered readinessProbe despite empty observability_listen"
    assert "- name: metrics\n" not in w, f"{kind} rendered metrics port despite empty observability_listen"
PY

for cidr_pat in '100\.64\.0\.0/10' '::ffff:0:0:0/96' 'fec0::/10'; do
    grep -q "$cidr_pat" "$WORK/rendered.yaml" \
        || { echo "Helm server NetworkPolicy missing except CIDR $cidr_pat" >&2; exit 1; }
    grep -q "$cidr_pat" deploy/kubernetes/uncrowned-king-server.yaml \
        || { echo "Standalone K8s server NetworkPolicy missing except CIDR $cidr_pat" >&2; exit 1; }
done

# 28. MISSED-03: server.extraVolumes / extraVolumeMounts for UDS fallback_dest + reserved path/name guards.
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=own_cert \
    --set server.config.stealth.fallback_dest='unix:///run/fallback/nginx.sock' \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set-json 'server.extraVolumes=[{"name":"fallback-sock","emptyDir":{}}]' \
    --set-json 'server.extraVolumeMounts=[{"name":"fallback-sock","mountPath":"/run/fallback","readOnly":true}]' > "$WORK/uds-extra-vol.yaml"
extract_kind_section "$WORK/uds-extra-vol.yaml" Deployment "$WORK/uds-extra-vol-deploy.yaml"
grep -q 'name: fallback-sock' "$WORK/uds-extra-vol-deploy.yaml" \
    || { echo "server.extraVolumes was not rendered in Deployment" >&2; exit 1; }
grep -q 'mountPath: /run/fallback' "$WORK/uds-extra-vol-deploy.yaml" \
    || { echo "server.extraVolumeMounts was not rendered in Deployment" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.extraVolumes=[{"name":"config-source","emptyDir":{}}]' >/dev/null 2>"$WORK/extra-vol-reserved.err"; then
    echo "helm template accepted reserved server.extraVolumes name=config-source" >&2
    exit 1
fi
grep -q 'collides with a reserved volume name' "$WORK/extra-vol-reserved.err" \
    || { echo "reserved extraVolumes rejection message missing expected text:" >&2; cat "$WORK/extra-vol-reserved.err" >&2; exit 1; }

if helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json 'server.extraVolumeMounts=[{"name":"x","mountPath":"/etc/uncrowned-king/tls"}]' >/dev/null 2>"$WORK/extra-mnt-reserved.err"; then
    echo "helm template accepted shadowed server.extraVolumeMounts mountPath=/etc/uncrowned-king/tls" >&2
    exit 1
fi
grep -q 'cannot shadow reserved /etc/uncrowned-king or /staging paths' "$WORK/extra-mnt-reserved.err" \
    || { echo "shadowed extraVolumeMounts rejection message missing expected text:" >&2; cat "$WORK/extra-mnt-reserved.err" >&2; exit 1; }

# 29. RDO-08: Standalone deploy/kubernetes/uncrowned-king-{server,client}.yaml configs pass real config-check.
python3 - "$WORK" "$SECRET" <<'PY'
import os, re, sys

work, secret = sys.argv[1], sys.argv[2]

def extract_block(manifest_path: str, kind: str, name: str, key: str) -> str:
    text = open(manifest_path, encoding="utf-8").read()
    for doc in re.split(r"(?m)^---\s*$", text):
        if not re.search(rf"(?m)^kind:\s*{re.escape(kind)}\s*$", doc):
            continue
        if not re.search(rf"(?m)^  name:\s*[\"']?{re.escape(name)}[\"']?\s*$", doc):
            continue
        lines = doc.splitlines()
        for i, line in enumerate(lines):
            m = re.match(rf"^(\s*){re.escape(key)}:\s*\|\s*$", line)
            if not m:
                continue
            key_indent = len(m.group(1))
            block = []
            content_indent = None
            for sub in lines[i + 1 :]:
                if sub.strip() == "":
                    block.append("")
                    continue
                indent = len(sub) - len(sub.lstrip(" "))
                if indent <= key_indent:
                    break
                if content_indent is None:
                    content_indent = indent
                block.append(sub[content_indent:])
            return "\n".join(block).rstrip("\n") + "\n"
    raise AssertionError(f"could not extract {kind}/{name}:{key} from {manifest_path}")

srv_manifest = "deploy/kubernetes/uncrowned-king-server.yaml"
policy_toml = extract_block(srv_manifest, "ConfigMap", "uncrowned-king-policy", "policy.toml")
policy_path = os.path.join(work, "standalone-policy.toml")
with open(policy_path, "w", encoding="utf-8") as f:
    f.write(policy_toml)
os.chmod(policy_path, 0o600)

srv_toml = (
    extract_block(srv_manifest, "Secret", "uncrowned-king-server", "server.toml")
    .replace('observability_listen = "__POD_IP__:', 'observability_listen = "127.0.0.1:')
    .replace("/etc/uncrowned-king/server-cert.pem", os.path.join(work, "tls.crt"))
    .replace("/etc/uncrowned-king/server-key.pem", os.path.join(work, "tls.key"))
    .replace("/etc/uncrowned-king/policy.toml", policy_path)
    .replace("REPLACE_ME_WITH_A_LONG_RANDOM_SECRET", secret)
)
srv_path = os.path.join(work, "standalone-server.toml")
with open(srv_path, "w", encoding="utf-8") as f:
    f.write(srv_toml)
os.chmod(srv_path, 0o600)

cli_manifest = "deploy/kubernetes/uncrowned-king-client.yaml"
cli_toml = (
    extract_block(cli_manifest, "ConfigMap", "uncrowned-king-client-config", "client.toml")
    .replace('observability_listen = "__POD_IP__:', 'observability_listen = "127.0.0.1:')
    .replace("/etc/uncrowned-king/ca.crt", os.path.join(work, "ca.crt"))
    + "\n"
    + extract_block(cli_manifest, "Secret", "uncrowned-king-client", "credentials.toml")
    .replace("REPLACE_ME_WITH_A_LONG_RANDOM_SECRET_AT_LEAST_32_CHARS", secret)
)
cli_path = os.path.join(work, "standalone-client.toml")
with open(cli_path, "w", encoding="utf-8") as f:
    f.write(cli_toml)
os.chmod(cli_path, 0o600)
PY
"$BIN_DIR/uk-server" --config "$WORK/standalone-server.toml" config-check
"$BIN_DIR/uk-client" --config "$WORK/standalone-client.toml" config-check

# 30. Wave 1 rework regressions (r7-review-ops #116):
# (a) Bare integer/port/replica/HPA YAML injection & enum tightening (RDO-04)
assert_helm_fail() {
    local desc="$1" expected="$2"
    shift 2
    if helm template ci "$CHART" "${RENDER_SETS[@]}" "$@" >/dev/null 2>"$WORK/rework-neg.err"; then
        echo "helm template unexpectedly accepted: $desc" >&2
        exit 1
    fi
    grep -Fq "$expected" "$WORK/rework-neg.err" \
        || { echo "rejection for [$desc] missing expected text [$expected]:" >&2; cat "$WORK/rework-neg.err" >&2; exit 1; }
}

assert_helm_fail "server.replicaCount YAML injection" "server.replicaCount must be a non-negative integer" \
    --set server.autoscaling.enabled=false --set-json 'server.replicaCount="2\n  paused: true"'
assert_helm_fail "client.replicaCount YAML injection" "client.replicaCount must be a non-negative integer" \
    --set client.kind=Deployment --set-json 'client.replicaCount="2\n  paused: true"'
assert_helm_fail "server target port without matching listener" "server.config.listen must use server.service.ports.tls.targetPort" --set server.service.ports.tls.targetPort=9444
assert_helm_fail "server listen unbracketed IPv6 ending in target port" "server.config.listen must use server.service.ports.tls.targetPort" --set 'server.config.listen=::8443'
assert_helm_fail "server listen bare port without host" "server.config.listen must use server.service.ports.tls.targetPort" --set 'server.config.listen=:8443'
assert_helm_fail "server quic_listen without matching quic targetPort" "server.config.quic_listen must use server.service.ports.quic.targetPort" --set server.service.ports.quic.targetPort=9444
assert_helm_fail "server observability_listen without matching metrics targetPort" "server.config.observability_listen must use server.metricsService.targetPort" --set server.metricsService.targetPort=9444
assert_helm_fail "server carrier and observability port collision" "server carrier and observability target ports must differ" \
    --set server.metricsService.targetPort=8443 \
    --set 'server.config.observability_listen=__POD_IP__:8443'
assert_helm_fail "client metrics port without matching listener" "client.config.observability_listen must use client.metrics.port" --set client.metrics.port=9444
assert_helm_fail "client metrics null when observability enabled" "client.metrics must be a mapping" --set-json 'client.metrics=null'
assert_helm_fail "client SOCKS and metrics collision" "client SOCKS and observability ports must differ" --set client.socks5.port=9091
# Positive check: bracketed IPv6 listener matches targetPort cleanly.
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set 'server.config.listen=[::]:8443' \
    --set 'server.config.quic_listen=[::]:8443' >/dev/null
assert_helm_fail "server TLS port YAML injection" "server.service.ports.tls.port must be a non-negative integer" \
    --set networkPolicy.enabled=false --set-json 'server.service.ports.tls.port="443\n      nodePort: 30443"'
assert_helm_fail "server TLS port out of range" "server.service.ports.tls.port must be an integer port between 1 and 65535" \
    --set server.service.ports.tls.port=70000
assert_helm_fail "server metricsService.port YAML injection" "server.metricsService.port must be a non-negative integer" \
    --set-json 'server.metricsService.port="9090\n      nodePort: 30090"'
assert_helm_fail "client hostPort YAML injection" "client.socks5.hostPort must be a non-negative integer" \
    --set client.socks5.exposure=cluster --set-json 'client.socks5.hostPort="1080\n      foo: 1"'
assert_helm_fail "HPA minReplicas YAML injection" "server.autoscaling.minReplicas must be a non-negative integer" \
    --set-json 'server.autoscaling.minReplicas="2\n  injected: 1"'
assert_helm_fail "HPA targetCPUUtilizationPercentage > 100" "server.autoscaling.targetCPUUtilizationPercentage must be an integer between 1 and 100" \
    --set server.autoscaling.targetCPUUtilizationPercentage=101
assert_helm_fail "server TLS protocol injection" "server.service.ports.tls.protocol must be one of TCP" \
    --set-json 'server.service.ports.tls.protocol="TCP\n      injected: true"'
assert_helm_fail "server service type Bogus" "server.service.type must be one of ClusterIP, NodePort, LoadBalancer" \
    --set server.service.type=Bogus
assert_helm_fail "server image pullPolicy Bogus" "server.image.pullPolicy must be one of Always, IfNotPresent, Never" \
    --set server.image.pullPolicy=Bogus
assert_helm_fail "client image pullPolicy Bogus" "client.image.pullPolicy must be one of Always, IfNotPresent, Never" \
    --set client.image.pullPolicy=Bogus
assert_helm_fail "global.nameOverride newline injection" "global.nameOverride must be a non-empty single-line string" \
    --set-json 'global.nameOverride="bad\n  injected: true"'
assert_helm_fail "global.fullnameOverride non-string" "global.fullnameOverride must be a string" \
    --set-json 'global.fullnameOverride=123'

# (b) server.credentials[] falsy-value fail-open & socks_auth non-map falsy bypass (RDO-01 / MISSED-03)
assert_helm_fail "credential status=false" 'server.credentials[0].status must be one of active, disabled, retired' \
    --set-json "server.credentials=[{\"id\":\"c1\",\"secret\":\"$SECRET\",\"status\":false}]"
assert_helm_fail "credential status empty string" 'server.credentials[0].status must be one of active, disabled, retired' \
    --set-json "server.credentials=[{\"id\":\"c1\",\"secret\":\"$SECRET\",\"status\":\"\"}]"
assert_helm_fail "credential status typo diabled" 'server.credentials[0].status must be one of active, disabled, retired' \
    --set-json "server.credentials=[{\"id\":\"c1\",\"secret\":\"$SECRET\",\"status\":\"diabled\"}]"
assert_helm_fail "credential policy_group=false" 'server.credentials[0].policy_group must be a string' \
    --set-json "server.credentials=[{\"id\":\"c1\",\"secret\":\"$SECRET\",\"policy_group\":false}]"
assert_helm_fail "credential policy_group empty string" 'server.credentials[0].policy_group must be a non-empty single-line string' \
    --set-json "server.credentials=[{\"id\":\"c1\",\"secret\":\"$SECRET\",\"policy_group\":\"\"}]"
assert_helm_fail "credential short_id=false" 'has invalid short_id' \
    --set-json "server.credentials=[{\"id\":\"c1\",\"secret\":\"$SECRET\",\"short_id\":false}]"
assert_helm_fail "credential short_id numeric" 'has invalid short_id' \
    --set-json "server.credentials=[{\"id\":\"c1\",\"secret\":\"$SECRET\",\"short_id\":1234567890123456}]"
for bad_sa in '[]' 'false' '""' '123'; do
    assert_helm_fail "client.config.socks_auth=$bad_sa" "client.config.socks_auth must be a mapping" \
        --set-json "client.config.socks_auth=$bad_sa"
done
assert_helm_fail "client.config.socks_auth=[] with existingSecret" "client.config.socks_auth must be a mapping" \
    --set client.existingSecret=ext-creds --set-json 'client.config.socks_auth=[]'
assert_helm_fail "client.config.socks_auth.username numeric" "client.config.socks_auth.username is required and must be a string" \
    --set-json 'client.config.socks_auth={"username":123,"password":"localpass1234"}'
# Positive check: valid status=disabled and empty socks_auth={} still render cleanly
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set 'server.credentials[0].status=disabled' \
    --set-json 'client.config.socks_auth={}' >/dev/null

# (c) server.extraVolumeMounts path normalization & reserved volume name guard (MISSED-03)
for bad_mp in '//etc/uncrowned-king' '/etc/./uncrowned-king' '/tmp/../etc/uncrowned-king' '//staging' '/tmp/../staging' '/etc'; do
    if helm template ci "$CHART" "${RENDER_SETS[@]}" \
            --set-json "server.extraVolumeMounts=[{\"name\":\"x\",\"mountPath\":\"$bad_mp\"}]" >/dev/null 2>"$WORK/rework-mp.err"; then
        echo "helm template accepted reserved/traversal extraVolumeMounts mountPath=$bad_mp" >&2
        exit 1
    fi
done
assert_helm_fail "extraVolumeMounts relative mountPath" "must be an absolute path" \
    --set-json 'server.extraVolumeMounts=[{"name":"x","mountPath":"etc/uncrowned-king"}]'
assert_helm_fail "extraVolumeMounts reserved credentials-source" "cannot mount a reserved volume" \
    --set-json 'server.extraVolumeMounts=[{"name":"credentials-source","mountPath":"/run/leak"}]'

# (d) client-configmap whitespace server_addr, case-insensitive QUIC://, non-string server_name (RDO-05)
assert_helm_fail "whitespace client.config.server_addr when server.enabled=true" "client.config.server_addr must be a non-empty single-line string" \
    --set 'client.config.server_addr=   '
assert_helm_fail "uppercase QUIC:// server_addr with stealth" "client.config.server_addr cannot use quic://" \
    --set client.config.server_addr=QUIC://203.0.113.10:443 \
    --set client.config.stealth.mode=reality \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID"
assert_helm_fail "uppercase QUIC:// server_addrs with stealth" "client.config.server_addrs cannot use quic://" \
    --set-json 'client.config.server_addrs=["tls://203.0.113.10:443","QUIC://203.0.113.11:443"]' \
    --set client.config.stealth.mode=reality \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID"
assert_helm_fail "numeric client.config.server_name" "client.config.server_name must be a string" \
    --set-json 'client.config.server_name=123'

# 30. Cycle 1 OPS-01 / OPS-03 / OPS-04 regressions
# (a) OPS-01: RFC 1123 DNS-label validation, continuous trailing hyphen stripping, and YAML string quoting
assert_helm_fail "fullnameOverride YAML comment injection" "global.fullnameOverride must be a valid RFC 1035 DNS label" \
    --set-json 'global.fullnameOverride="foo # comment"'
assert_helm_fail "fullnameOverride uppercase" "global.fullnameOverride must be a valid RFC 1035 DNS label" \
    --set 'global.fullnameOverride=UPPER_CASE'
assert_helm_fail "fullnameOverride bare hyphen" "global.fullnameOverride must be a valid RFC 1035 DNS label" \
    --set 'global.fullnameOverride=-'
assert_helm_fail "nameOverride underscore" "global.nameOverride must be a valid RFC 1123 DNS label" \
    --set 'global.nameOverride=bad_name'
assert_helm_fail "nameOverride leading hyphen" "global.nameOverride must be a valid RFC 1123 DNS label" \
    --set 'global.nameOverride=-bad'

helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set-string 'global.nameOverride=true' > "$WORK/ops01-name-true.yaml"
ruby -ryaml -e '
  docs = YAML.load_stream(File.read(ARGV[0])).compact
  raise "expected rendered docs" if docs.empty?
  docs.each do |d|
    name_lbl = d.dig("metadata", "labels", "app.kubernetes.io/name")
    raise "expected String label true, got #{name_lbl.class}: #{name_lbl.inspect}" unless name_lbl.is_a?(String) && name_lbl == "true"
  end
' "$WORK/ops01-name-true.yaml"

LONG_NAME="$(python3 -c 'print("a"*61 + "--x")')"
LONG_FULL="$(python3 -c 'print("b"*42 + "--y")')"
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set "global.nameOverride=$LONG_NAME" > "$WORK/ops01-long-name.yaml"
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set "global.fullnameOverride=$LONG_FULL" > "$WORK/ops01-long-full.yaml"
ruby -ryaml -e '
  dns_re = /\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z/
  ARGV.each do |path|
    docs = YAML.load_stream(File.read(path)).compact
    raise "no docs in #{path}" if docs.empty?
    docs.each do |d|
      mname = d.dig("metadata", "name")
      raise "invalid RFC 1123 metadata.name #{mname.inspect} in #{path}" unless mname.is_a?(String) && mname.match?(dns_re)
      lbl = d.dig("metadata", "labels", "app.kubernetes.io/name")
      raise "invalid RFC 1123 app.kubernetes.io/name #{lbl.inspect} in #{path}" unless lbl.is_a?(String) && lbl.match?(dns_re)
    end
  end
' "$WORK/ops01-long-name.yaml" "$WORK/ops01-long-full.yaml"

# (b) OPS-03: Whitespace/non-string endpoint rejection and dead metrics Service / NP suppression
assert_helm_fail "whitespace server observability_listen" "server.config.observability_listen must be a non-empty single-line string" \
    --set-json 'server.config.observability_listen="   "'
assert_helm_fail "whitespace client observability_listen" "client.config.observability_listen must be a non-empty single-line string" \
    --set-json 'client.config.observability_listen="   "'
assert_helm_fail "whitespace server listen" "server.config.listen must be a non-empty single-line string" \
    --set-json 'server.config.listen="   "'
assert_helm_fail "whitespace server quic_listen" "server.config.quic_listen must be a non-empty single-line string" \
    --set-json 'server.config.quic_listen="   "'
assert_helm_fail "whitespace stealth fallback_dest" "server.config.stealth.fallback_dest must be a non-empty single-line string" \
    --set server.config.quic_listen="" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.stealth.mode=reality \
    --set-json 'server.config.stealth.fallback_dest="   "' \
    --set "server.credentials[0].short_id=$STEALTH_SID"
assert_helm_fail "numeric stealth fallback_dest" "server.config.stealth.fallback_dest must be a string" \
    --set server.config.quic_listen="" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.stealth.mode=reality \
    --set-json 'server.config.stealth.fallback_dest=12345' \
    --set "server.credentials[0].short_id=$STEALTH_SID"
assert_helm_fail "server serviceMonitor with empty observability_listen" "serviceMonitor.enabled requires a non-empty server.config.observability_listen" \
    --set server.config.observability_listen="" \
    --set serviceMonitor.enabled=true
assert_helm_fail "client serviceMonitor with empty observability_listen" "serviceMonitor.client.enabled requires a non-empty client.config.observability_listen" \
    --set client.config.observability_listen="" \
    --set serviceMonitor.client.enabled=true

helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set server.config.observability_listen="" \
    --set client.config.observability_listen="" \
    --set client.metricsService.enabled=true > "$WORK/ops03-obs-off.yaml"
ruby -ryaml -e '
  docs = YAML.load_stream(File.read(ARGV[0])).compact
  metrics_svcs = docs.select { |d| d["kind"] == "Service" && d.dig("metadata", "name").end_with?("-metrics") }
  raise "unexpected metrics Service rendered when observability_listen is empty: #{metrics_svcs}" unless metrics_svcs.empty?
  srv_np = docs.find { |d| d["kind"] == "NetworkPolicy" && d.dig("metadata", "name").end_with?("-server") }
  cli_np = docs.find { |d| d["kind"] == "NetworkPolicy" && d.dig("metadata", "name").end_with?("-client") }
  srv_ports = srv_np.dig("spec", "ingress").flat_map { |r| (r["ports"] || []).map { |p| p["port"] } }
  raise "server NetworkPolicy still opened metrics port 9090: #{srv_ports}" if srv_ports.include?(9090)
  raise "client NetworkPolicy must deny all ingress when exposure=local and observability disabled, got: #{cli_np.dig("spec", "ingress").inspect}" unless cli_np.dig("spec", "ingress") == []
' "$WORK/ops03-obs-off.yaml"

# (c) OPS-04: Boolean string-truthiness guards, allowedPods / clientCarrierEgress / HPA / credential uniqueness
for toggle in \
    server.enabled \
    client.enabled \
    networkPolicy.enabled \
    serviceMonitor.enabled \
    serviceMonitor.client.enabled \
    server.requireStealth \
    client.requireStealth \
    server.autoscaling.enabled \
    server.metricsService.enabled \
    client.metricsService.enabled \
    server.podDisruptionBudget.enabled \
    client.podDisruptionBudget.enabled \
    client.service.enabled \
    client.readinessProbe.enabled; do
    assert_helm_fail "string false on $toggle" "$toggle must be a boolean" \
        --set-string "${toggle}=false"
done

assert_helm_fail "non-map client.socks5.allowedPods" "client.socks5.allowedPods must be a map" \
    --set client.socks5.exposure=cluster \
    --set-json 'client.socks5.allowedPods="bad"'
assert_helm_fail "non-string value in client.socks5.allowedPods" "client.socks5.allowedPods.app must be a string" \
    --set client.socks5.exposure=cluster \
    --set-json 'client.socks5.allowedPods={"app":123}'
assert_helm_fail "newline in client.socks5.allowedNamespaces" "client.socks5.allowedNamespaces[0] must be a non-empty single-line string" \
    --set client.socks5.exposure=cluster \
    --set-json 'client.socks5.allowedNamespaces=["ns-a\nns-b"]'

assert_helm_fail "unknown key in clientCarrierEgress" "unknown networkPolicy.clientCarrierEgress[0] field" \
    --set server.enabled=false \
    --set client.config.server_addr=tls://203.0.113.10:8443 \
    --set-json 'networkPolicy.clientCarrierEgress=[{"cidr":"203.0.113.10/32","ports":8443,"proto":"UDP"}]'
assert_helm_fail "newline in clientCarrierEgress cidr" "networkPolicy.clientCarrierEgress[0].cidr must be a non-empty single-line string" \
    --set server.enabled=false \
    --set client.config.server_addr=tls://203.0.113.10:8443 \
    --set-json 'networkPolicy.clientCarrierEgress=[{"cidr":"203.0.113.10/32\n- bad"}]'
assert_helm_fail "newline in clientCarrierEgress except" "networkPolicy.clientCarrierEgress[0].except[0] must be a non-empty single-line string" \
    --set server.enabled=false \
    --set client.config.server_addr=tls://203.0.113.10:8443 \
    --set-json 'networkPolicy.clientCarrierEgress=[{"cidr":"203.0.113.0/24","except":["203.0.113.1/32\nbad"]}]'

assert_helm_fail "HPA minReplicas > maxReplicas" "server.autoscaling.minReplicas (5) must be <= server.autoscaling.maxReplicas (2)" \
    --set server.autoscaling.enabled=true \
    --set server.autoscaling.minReplicas=5 \
    --set server.autoscaling.maxReplicas=2
assert_helm_fail "HPA minReplicas = 0" "server.autoscaling.minReplicas must be >= 1" \
    --set server.autoscaling.enabled=true \
    --set server.autoscaling.minReplicas=0
assert_helm_fail "HPA maxReplicas = 0" "server.autoscaling.maxReplicas must be >= 1" \
    --set server.autoscaling.enabled=true \
    --set server.autoscaling.maxReplicas=0
assert_helm_fail "HPA no metrics configured" "server.autoscaling requires at least one of targetCPUUtilizationPercentage or targetMemoryUtilizationPercentage" \
    --set server.autoscaling.enabled=true \
    --set-json 'server.autoscaling.targetCPUUtilizationPercentage=null' \
    --set-json 'server.autoscaling.targetMemoryUtilizationPercentage=null'

SECRET_TWO=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
assert_helm_fail "duplicate server.credentials key_id" "duplicate credential key_id" \
    --set-json "server.credentials=[{\"key_id\":\"dup\",\"secret\":\"$SECRET\"},{\"key_id\":\"dup\",\"secret\":\"$SECRET_TWO\"}]"
assert_helm_fail "duplicate server.credentials short_id case-insensitive" "duplicate credential short_id" \
    --set-json "server.credentials=[{\"key_id\":\"k1\",\"secret\":\"$SECRET\",\"short_id\":\"aabbccddeeff0011\"},{\"key_id\":\"k2\",\"secret\":\"$SECRET_TWO\",\"short_id\":\"AABBCCDDEEFF0011\"}]"
if grep -qi 'aabbccddeeff0011' "$WORK/rework-neg.err"; then
    echo "duplicate short_id error leaked raw short_id value:" >&2
    cat "$WORK/rework-neg.err" >&2
    exit 1
fi

# Positive check: distinct key_id + distinct short_id render and pass uk-server config-check
helm template ci "$CHART" \
    --set server.config.quic_listen="" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.stealth.mode=reality \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set-json "server.credentials=[{\"key_id\":\"k1\",\"secret\":\"$SECRET\",\"short_id\":\"aabbccddeeff0011\"},{\"key_id\":\"k2\",\"secret\":\"$SECRET_TWO\",\"short_id\":\"1122334455667788\"}]" > "$WORK/ops04-distinct-creds.yaml"
stage_and_check_server "$WORK/ops04-distinct-creds.yaml" "k1" "$WORK/ops04-distinct-server.toml"

# 31. Cycle 2 C2-OP-01..05 regressions
# (a) C2-OP-01: empty server.policy.rules=[], rules=null, and server.policy=null render valid
# `rules = []` policy.toml and pass real uk-server config-check.
for pol_case in \
    "empty-rules:server.policy.rules=[]" \
    "null-rules:server.policy.rules=null" \
    "null-policy:server.policy=null"; do
    case_name="${pol_case%%:*}"
    case_expr="${pol_case#*:}"
    helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json "$case_expr" > "$WORK/c2-op01-${case_name}.yaml"
    extract_configmap_key "$WORK/c2-op01-${case_name}.yaml" policy.toml "$WORK/c2-op01-${case_name}-policy.toml"
    chmod 600 "$WORK/c2-op01-${case_name}-policy.toml"
    grep -qx 'rules = \[\]' "$WORK/c2-op01-${case_name}-policy.toml" \
        || { echo "C2-OP-01 [$case_name] did not render rules = []:" >&2; cat "$WORK/c2-op01-${case_name}-policy.toml" >&2; exit 1; }
    extract_configmap_key "$WORK/c2-op01-${case_name}.yaml" server.toml "$WORK/c2-op01-${case_name}-server.toml"
    extract_secret_credentials "$WORK/c2-op01-${case_name}.yaml" "-server-credentials" "$WORK/c2-op01-${case_name}.creds"
    sed -i.bak \
        -e 's|^observability_listen = "__POD_IP__:|observability_listen = "127.0.0.1:|' \
        -e "s|/etc/uncrowned-king/tls/tls.crt|$WORK/tls.crt|g" \
        -e "s|/etc/uncrowned-king/tls/tls.key|$WORK/tls.key|g" \
        -e "s|/etc/uncrowned-king/policy/policy.toml|$WORK/c2-op01-${case_name}-policy.toml|g" \
        "$WORK/c2-op01-${case_name}-server.toml"
    printf '\n' >> "$WORK/c2-op01-${case_name}-server.toml"
    cat "$WORK/c2-op01-${case_name}.creds" >> "$WORK/c2-op01-${case_name}-server.toml"
    chmod 600 "$WORK/c2-op01-${case_name}-server.toml"
    "$BIN_DIR/uk-server" --config "$WORK/c2-op01-${case_name}-server.toml" config-check
done

# (b) C2-OP-03: RFC 1035 Service metadata.name safety for dotted/long/digit-leading release names
# and digit-leading / dotted global.fullnameOverride.
assert_helm_fail "digit-leading global.fullnameOverride" "global.fullnameOverride must be a valid RFC 1035 DNS label" \
    --set 'global.fullnameOverride=123proxy'
assert_helm_fail "dotted global.fullnameOverride" "global.fullnameOverride must be a valid RFC 1035 DNS label" \
    --set 'global.fullnameOverride=foo.bar'
# Compatibility check: global.fullnameOverride=true as string still succeeds
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set-string 'global.fullnameOverride=true' >/dev/null

DOT_TRUNC_REL="$(python3 -c 'print("a"*43 + ".bc")')"
for rel_case in "uk.prod" "$DOT_TRUNC_REL" "123rel" "123.456"; do
    out_yaml="$WORK/c2-op03-$(echo "$rel_case" | tr '.' '_').yaml"
    helm template "$rel_case" "$CHART" "${RENDER_SETS[@]}" \
        --set client.socks5.exposure=cluster \
        --set client.service.enabled=true > "$out_yaml"
    ruby -ryaml -e '
      rfc1035 = /\A[a-z]([a-z0-9-]{0,61}[a-z0-9])?\z/
      docs = YAML.load_stream(File.read(ARGV[0])).compact
      raise "no docs rendered for #{ARGV[0]}" if docs.empty?
      svcs = docs.select { |d| d["kind"] == "Service" }
      raise "expected Services in #{ARGV[0]}" if svcs.empty?
      docs.each do |d|
        mname = d.dig("metadata", "name")
        raise "#{d["kind"]} metadata.name #{mname.inspect} violates RFC 1035 in #{ARGV[0]}" unless mname.is_a?(String) && mname.match?(rfc1035)
      end
      cm = docs.find { |d| d["kind"] == "ConfigMap" && d.dig("metadata", "name").end_with?("-client-config") }
      saddr = cm.dig("data", "client.toml").lines.find { |l| l.start_with?("server_addr = ") }
      host_label = saddr.split("\"").fetch(1).split(".").first
      raise "client server_addr service label #{host_label.inspect} violates RFC 1035" unless host_label.match?(rfc1035)
    ' "$out_yaml"
done

# (c) C2-OP-04: paired policy port_start/port_end, locked TLS/QUIC Service protocols,
# and validated NetworkPolicy namespaces / trimmed dnsIpBlocks.
assert_helm_fail "policy port_start without port_end" "port_start and port_end must either both be set or both be omitted" \
    --set-json 'server.policy.rules=[{"action":"allow","domain":"example.com","port_start":443}]'
assert_helm_fail "policy port_end without port_start" "port_start and port_end must either both be set or both be omitted" \
    --set-json 'server.policy.rules=[{"action":"allow","domain":"example.com","port_end":443}]'

assert_helm_fail "server TLS protocol UDP mismatch" "server.service.ports.tls.protocol must be one of TCP" \
    --set server.service.ports.tls.protocol=UDP
assert_helm_fail "server QUIC protocol TCP mismatch" "server.service.ports.quic.protocol must be one of UDP" \
    --set server.service.ports.quic.protocol=TCP

assert_helm_fail "networkPolicy.prometheusNamespace boolean" "networkPolicy.prometheusNamespace must be a string" \
    --set networkPolicy.enabled=true --set-json 'networkPolicy.prometheusNamespace=true'
assert_helm_fail "networkPolicy.prometheusNamespace uppercase" "networkPolicy.prometheusNamespace must be a valid RFC 1123 DNS label" \
    --set networkPolicy.enabled=true --set 'networkPolicy.prometheusNamespace=Monitoring_NS'
assert_helm_fail "networkPolicy.dnsNamespace boolean" "networkPolicy.dnsNamespace must be a string" \
    --set networkPolicy.enabled=true --set-json 'networkPolicy.dnsNamespace=false'
assert_helm_fail "networkPolicy.dnsNamespace uppercase/trailing space" "networkPolicy.dnsNamespace must be a non-empty single-line string" \
    --set networkPolicy.enabled=true --set-json 'networkPolicy.dnsNamespace="INVALID_UPPER  "'
assert_helm_fail "networkPolicy.dnsIpBlocks leading/trailing space" "networkPolicy.dnsIpBlocks[0] must be a non-empty single-line string" \
    --set networkPolicy.enabled=true --set-json 'networkPolicy.dnsIpBlocks=[" 169.254.20.25/32 "]'
# Positive check: valid prometheusNamespace, dnsNamespace, and dnsIpBlocks render cleanly
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set networkPolicy.enabled=true \
    --set networkPolicy.prometheusNamespace=monitoring \
    --set networkPolicy.dnsNamespace=kube-system \
    --set-json 'networkPolicy.dnsIpBlocks=["169.254.20.25/32"]' >/dev/null

# (d) C2-OP-05: falsy non-map limit_fallback_{upload,download} and falsy/invalid client stealth fingerprint fail closed.
for bad_lim in 'false' '[]' '0' '""'; do
    assert_helm_fail "server limit_fallback_upload=$bad_lim" "server.config.stealth.limit_fallback_upload must be a mapping" \
        --set server.config.quic_listen="" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.stealth.mode=reality \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set "server.credentials[0].short_id=$STEALTH_SID" \
        --set-json "server.config.stealth.limit_fallback_upload=$bad_lim"
    assert_helm_fail "server limit_fallback_download=$bad_lim" "server.config.stealth.limit_fallback_download must be a mapping" \
        --set server.config.quic_listen="" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set server.config.stealth.mode=reality \
        --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
        --set "server.credentials[0].short_id=$STEALTH_SID" \
        --set-json "server.config.stealth.limit_fallback_download=$bad_lim"
done
for bad_fp in 'false' '0' '""' '[]' '"safari"'; do
    assert_helm_fail "client stealth fingerprint=$bad_fp" "client.config.stealth.fingerprint must be one of chrome, firefox" \
        --set client.config.stealth.mode=reality \
        --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
        --set "client.config.stealth.short_id=$STEALTH_SID" \
        --set-json "client.config.stealth.fingerprint=$bad_fp"
done
# Positive check: empty limit_fallback_upload={} and null fingerprint still render cleanly
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set server.config.quic_listen="" \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.stealth.mode=reality \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set-json 'server.config.stealth.limit_fallback_upload={}' \
    --set client.config.stealth.mode=reality \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set-json 'client.config.stealth.fingerprint=null' >/dev/null

# 32. Cycle 3 C3-OP-01..04 regressions
# (a) C3-OP-01: empty/whitespace/multiline/non-string policy predicates must fail closed
# instead of silently dropping the predicate and widening an allow rule to wildcard allow-all.
for pred_field in key_id policy_group cidr domain domain_suffix; do
    assert_helm_fail "empty server.policy.rules[0].$pred_field" \
        "server.policy.rules[0].$pred_field must be a non-empty single-line string" \
        --set-json "server.policy.rules=[{\"action\":\"allow\",\"$pred_field\":\"\"}]"
    assert_helm_fail "whitespace server.policy.rules[0].$pred_field" \
        "server.policy.rules[0].$pred_field must be a non-empty single-line string" \
        --set-json "server.policy.rules=[{\"action\":\"allow\",\"$pred_field\":\"   \"}]"
    assert_helm_fail "multiline server.policy.rules[0].$pred_field" \
        "server.policy.rules[0].$pred_field must be a non-empty single-line string" \
        --set-json "server.policy.rules=[{\"action\":\"allow\",\"$pred_field\":\"a\\nb\"}]"
    assert_helm_fail "boolean server.policy.rules[0].$pred_field" \
        "server.policy.rules[0].$pred_field must be a string" \
        --set-json "server.policy.rules=[{\"action\":\"allow\",\"$pred_field\":false}]"
done

# Positive check: valid policy rules covering all 5 string predicates render and pass uk-server config-check.
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set-json 'server.policy.rules=[{"action":"allow","key_id":"ci-key","domain":"api.example.com","port_start":443,"port_end":443},{"action":"allow","policy_group":"default","domain_suffix":".example.org"},{"action":"allow","cidr":"198.51.100.0/24"}]' \
    > "$WORK/c3-op01-valid.yaml"
extract_configmap_key "$WORK/c3-op01-valid.yaml" policy.toml "$WORK/c3-op01-valid-policy.toml"
chmod 600 "$WORK/c3-op01-valid-policy.toml"
for want_line in \
    'key_id = "ci-key"' \
    'domain = "api.example.com"' \
    'policy_group = "default"' \
    'domain_suffix = ".example.org"' \
    'cidr = "198.51.100.0/24"'; do
    grep -Fq "$want_line" "$WORK/c3-op01-valid-policy.toml" \
        || { echo "C3-OP-01 positive policy missing [$want_line]:" >&2; cat "$WORK/c3-op01-valid-policy.toml" >&2; exit 1; }
done
extract_configmap_key "$WORK/c3-op01-valid.yaml" server.toml "$WORK/c3-op01-valid-server.toml"
extract_secret_credentials "$WORK/c3-op01-valid.yaml" "-server-credentials" "$WORK/c3-op01-valid.creds"
sed -i.bak \
    -e 's|^observability_listen = "__POD_IP__:|observability_listen = "127.0.0.1:|' \
    -e "s|/etc/uncrowned-king/tls/tls.crt|$WORK/tls.crt|g" \
    -e "s|/etc/uncrowned-king/tls/tls.key|$WORK/tls.key|g" \
    -e "s|/etc/uncrowned-king/policy/policy.toml|$WORK/c3-op01-valid-policy.toml|g" \
    "$WORK/c3-op01-valid-server.toml"
printf '\n' >> "$WORK/c3-op01-valid-server.toml"
cat "$WORK/c3-op01-valid.creds" >> "$WORK/c3-op01-valid-server.toml"
chmod 600 "$WORK/c3-op01-valid-server.toml"
"$BIN_DIR/uk-server" --config "$WORK/c3-op01-valid-server.toml" config-check

# (b) C3-OP-02: falsy & truthy non-maps must fail closed on stealth, limits, global,
# readinessProbe, metricsService, etc. (never silently bypass or crash hasKey/range).
for bad_map in 'false' '0' '""' '[]' '"bad"'; do
    assert_helm_fail "server.config.stealth=$bad_map" "server.config.stealth must be a mapping" \
        --set-json "server.config.stealth=$bad_map"
    assert_helm_fail "server-secret.yaml server.config.stealth=$bad_map" "server.config.stealth must be a mapping" \
        -s templates/server-secret.yaml --set-json "server.config.stealth=$bad_map"
    assert_helm_fail "client.config.stealth=$bad_map" "client.config.stealth must be a mapping" \
        --set-json "client.config.stealth=$bad_map"
    assert_helm_fail "client-secret.yaml client.config.stealth=$bad_map" "client.config.stealth must be a mapping" \
        -s templates/client-secret.yaml --set-json "client.config.stealth=$bad_map"

    # Use ci-values.yaml (without RENDER_SETS's --set server.config.limits.*) so -f and --set-json
    # actually replace values.yaml's server.config.limits map.
    printf '{"server":{"config":{"limits":%s}}}\n' "$bad_map" > "$WORK/c3-limits-bad.json"
    if helm template ci "$CHART" --values "$CHART/ci-values.yaml" -f "$WORK/c3-limits-bad.json" >/dev/null 2>"$WORK/c3-limits-bad.err"; then
        echo "helm template unexpectedly accepted -f server.config.limits=$bad_map" >&2
        exit 1
    fi
    grep -Fq "server.config.limits must be a mapping" "$WORK/c3-limits-bad.err" \
        || { echo "rejection for [-f server.config.limits=$bad_map] missing expected text:" >&2; cat "$WORK/c3-limits-bad.err" >&2; exit 1; }
    if helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json "server.config.limits=$bad_map" >/dev/null 2>"$WORK/c3-limits-setjson.err"; then
        echo "helm template unexpectedly accepted --set-json server.config.limits=$bad_map" >&2
        exit 1
    fi
    grep -Fq "server.config.limits must be a mapping" "$WORK/c3-limits-setjson.err" \
        || { echo "rejection for [--set-json server.config.limits=$bad_map] missing expected text:" >&2; cat "$WORK/c3-limits-setjson.err" >&2; exit 1; }
done

for map_path in global client.readinessProbe client.metricsService server.service server.policy serviceMonitor.client; do
    for bad_val in 'false' '"bad"'; do
        assert_helm_fail "$map_path=$bad_val" "$map_path must be a mapping" \
            --set-json "${map_path}=${bad_val}"
    done
done

# Positive check: null and empty {} maps for limits and stealth still render cleanly and pass config-check.
for valid_empty in '{}' 'null'; do
    printf '{"server":{"config":{"limits":%s,"stealth":%s}},"client":{"config":{"stealth":%s}}}\n' \
        "$valid_empty" "$valid_empty" "$valid_empty" > "$WORK/c3-empty-maps.json"
    helm template ci "$CHART" --values "$CHART/ci-values.yaml" -f "$WORK/c3-empty-maps.json" \
        > "$WORK/c3-empty-maps.yaml"
    extract_configmap_key "$WORK/c3-empty-maps.yaml" server.toml "$WORK/c3-empty-server.toml"
    extract_configmap_key "$WORK/c3-empty-maps.yaml" policy.toml "$WORK/c3-empty-policy.toml"
    extract_secret_credentials "$WORK/c3-empty-maps.yaml" "-server-credentials" "$WORK/c3-empty-server.creds"
    sed -i.bak \
        -e 's|^observability_listen = "__POD_IP__:|observability_listen = "127.0.0.1:|' \
        -e "s|/etc/uncrowned-king/tls/tls.crt|$WORK/tls.crt|g" \
        -e "s|/etc/uncrowned-king/tls/tls.key|$WORK/tls.key|g" \
        -e "s|/etc/uncrowned-king/policy/policy.toml|$WORK/c3-empty-policy.toml|g" \
        "$WORK/c3-empty-server.toml"
    printf '\n' >> "$WORK/c3-empty-server.toml"
    cat "$WORK/c3-empty-server.creds" >> "$WORK/c3-empty-server.toml"
    chmod 600 "$WORK/c3-empty-server.toml" "$WORK/c3-empty-policy.toml"
    "$BIN_DIR/uk-server" --config "$WORK/c3-empty-server.toml" config-check

    extract_configmap_key "$WORK/c3-empty-maps.yaml" client.toml "$WORK/c3-empty-client.toml"
    extract_secret_credentials "$WORK/c3-empty-maps.yaml" "-client-credentials" "$WORK/c3-empty-client.creds"
    sed -i.bak \
        -e 's|^observability_listen = "__POD_IP__:|observability_listen = "127.0.0.1:|' \
        -e "s|/etc/uncrowned-king/ca/ca.crt|$WORK/ca.crt|g" \
        "$WORK/c3-empty-client.toml"
    printf '\n' >> "$WORK/c3-empty-client.toml"
    cat "$WORK/c3-empty-client.creds" >> "$WORK/c3-empty-client.toml"
    chmod 600 "$WORK/c3-empty-client.toml"
    "$BIN_DIR/uk-client" --config "$WORK/c3-empty-client.toml" config-check
done

# (c) C3-OP-03: falsy non-strings / empty strings must not silently fall back via `| default`.
for bad_falsy in 'false' '0' '""' '[]'; do
    assert_helm_fail "server.service.type=$bad_falsy" \
        "server.service.type must be one of ClusterIP, NodePort, LoadBalancer" \
        --set-json "server.service.type=$bad_falsy"
    assert_helm_fail "client.service.type=$bad_falsy" \
        "client.service.type must be one of ClusterIP, NodePort, LoadBalancer" \
        --set client.socks5.exposure=cluster \
        --set client.service.enabled=true \
        --set-json "client.service.type=$bad_falsy"
    assert_helm_fail "client.socks5.exposure=$bad_falsy" \
        "client.socks5.exposure must be 'local' or 'cluster'" \
        --set-json "client.socks5.exposure=$bad_falsy"
    assert_helm_fail "network-policy.yaml client.socks5.exposure=$bad_falsy" \
        "client.socks5.exposure must be 'local' or 'cluster'" \
        -s templates/network-policy.yaml --set-json "client.socks5.exposure=$bad_falsy"
    assert_helm_fail "serviceMonitor.interval=$bad_falsy" \
        "serviceMonitor.interval must be a" \
        --set serviceMonitor.enabled=true --set-json "serviceMonitor.interval=$bad_falsy"
    assert_helm_fail "server-deployment.yaml server.config.log_format=$bad_falsy" \
        'server.config.log_format must be one of "text" or "json"' \
        -s templates/server-deployment.yaml --set-json "server.config.log_format=$bad_falsy"
    assert_helm_fail "pdb.yaml client.kind=$bad_falsy" \
        "client.kind must be DaemonSet or Deployment" \
        -s templates/pdb.yaml --set-json "client.kind=$bad_falsy"
done
for bad_tag in 'false' '0' '[]' '{}' '"   "'; do
    assert_helm_fail "server.image.tag=$bad_tag" "server.image.tag must be a" \
        --set-json "server.image.tag=$bad_tag"
    assert_helm_fail "client.image.tag=$bad_tag" "client.image.tag must be a" \
        --set-json "client.image.tag=$bad_tag"
done
# Positive check: empty "" and null image.tag still cleanly fall back to Chart.appVersion.
CHART_APP_VER="$(ruby -ryaml -e 'puts YAML.load_file(ARGV[0]).fetch("appVersion")' "$CHART/Chart.yaml")"
for tag_val in '""' 'null'; do
    helm template ci "$CHART" "${RENDER_SETS[@]}" \
        --set-json "server.image.tag=$tag_val" \
        --set-json "client.image.tag=$tag_val" > "$WORK/c3-op03-tag-fallback.yaml"
    ruby -ryaml -e '
      want = ARGV[1]
      docs = YAML.load_stream(File.read(ARGV[0])).compact
      workloads = docs.select { |d| %w[Deployment DaemonSet].include?(d["kind"]) }
      raise "expected server Deployment and client DaemonSet" unless workloads.size == 2
      workloads.each do |w|
        img = w.dig("spec", "template", "spec", "containers", 0, "image")
        raise "#{w["kind"]} image #{img.inspect} did not fall back to :#{want}" unless img.end_with?(":#{want}")
      end
    ' "$WORK/c3-op03-tag-fallback.yaml" "$CHART_APP_VER"
done

# (d) C3-OP-04: client.socks5.allowedNamespaces must enforce RFC 1123 DNS label + <= 63 chars,
# while preserving K8s label charset flexibility on client.socks5.allowedPods.
for bad_ns in '"foo bar"' '"UPPER_NS"' '"-bad"' '"bad-"' '"ns.dot"'; do
    assert_helm_fail "invalid client.socks5.allowedNamespaces=$bad_ns" \
        "client.socks5.allowedNamespaces[0] must be a valid RFC 1123 DNS label" \
        --set client.socks5.exposure=cluster \
        --set-json "client.socks5.allowedNamespaces=[$bad_ns]"
done
LONG_NS_64="$(python3 -c 'print("a"*64)')"
assert_helm_fail "64-char client.socks5.allowedNamespaces" \
    "client.socks5.allowedNamespaces[0] must be at most 63 characters" \
    --set client.socks5.exposure=cluster \
    --set-json "client.socks5.allowedNamespaces=[\"$LONG_NS_64\"]"

# Positive check: valid DNS-label allowedNamespaces + K8s-valid uppercase/slash/dot/underscore allowedPods render cleanly.
helm template ci "$CHART" "${RENDER_SETS[@]}" \
    --set client.socks5.exposure=cluster \
    --set-json 'client.socks5.allowedNamespaces=["app-ns","ns-2"]' \
    --set-json 'client.socks5.allowedPods={"app.kubernetes.io/part-of":"My_App.1","Tier":"Web_Frontend"}' \
    > "$WORK/c3-op04-valid.yaml"
ruby -ryaml -e '
  docs = YAML.load_stream(File.read(ARGV[0])).compact
  cli_np = docs.find { |d| d["kind"] == "NetworkPolicy" && d.dig("metadata", "name").end_with?("-client") }
  raise "missing client NetworkPolicy" unless cli_np
  from = cli_np.dig("spec", "ingress", 0, "from")
  nss = from.map { |f| f.dig("namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") }
  raise "unexpected namespaces: #{nss.inspect}" unless nss == ["app-ns", "ns-2"]
  pods = from.map { |f| f.dig("podSelector", "matchLabels") }.uniq
  want = { "app.kubernetes.io/part-of" => "My_App.1", "Tier" => "Web_Frontend" }
  raise "unexpected allowedPods matchLabels: #{pods.inspect}" unless pods == [want]
' "$WORK/c3-op04-valid.yaml"

# (e) C3 REWORK-1: non-slice falsy/empty networkPolicy.clientCarrierEgress must fail closed
# instead of crashing `range` or silently passing `{}`.
for bad_egress in 'false' '0' '""' '{}' '"bad"'; do
    assert_helm_fail "networkPolicy.clientCarrierEgress=$bad_egress" \
        "Configuration error: networkPolicy.clientCarrierEgress must be a list" \
        --set-json "networkPolicy.clientCarrierEgress=$bad_egress"
    printf '{"networkPolicy":{"enabled":true,"clientCarrierEgress":%s}}\n' "$bad_egress" > "$WORK/c3-egress-bad.json"
    if helm template ci "$CHART" --values "$CHART/ci-values.yaml" -f "$WORK/c3-egress-bad.json" >/dev/null 2>"$WORK/c3-egress-bad.err"; then
        echo "helm template unexpectedly accepted -f clientCarrierEgress=$bad_egress" >&2
        exit 1
    fi
    grep -Fq "Configuration error: networkPolicy.clientCarrierEgress must be a list" "$WORK/c3-egress-bad.err" \
        || { echo "rejection for [-f clientCarrierEgress=$bad_egress] missing expected text:" >&2; cat "$WORK/c3-egress-bad.err" >&2; exit 1; }
done
# Positive check: [] and null remain valid when server.enabled=true.
for valid_egress in '[]' 'null'; do
    helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
        --set-json "networkPolicy.clientCarrierEgress=$valid_egress" >/dev/null
done

# (f) C3 REWORK-2: non-string stealth.mode must fail closed cleanly (zero Go `eq` crash or `%!q(` formatting).
for bad_mode in '123' 'true' 'false' '[1]' '{"a":1}'; do
    assert_helm_fail "server.config.stealth.mode=$bad_mode" \
        "must be one of own_cert, pinned_self_signed, reality" \
        --set server.config.quic_listen="" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set "server.credentials[0].short_id=$STEALTH_SID" \
        --set-json "server.config.stealth={\"mode\":$bad_mode,\"fallback_dest\":\"127.0.0.1:8443\"}"
    if grep -qE 'error calling eq|%!q\(' "$WORK/rework-neg.err"; then
        echo "server stealth.mode=$bad_mode produced Go runtime crash or bad format:" >&2
        cat "$WORK/rework-neg.err" >&2
        exit 1
    fi
    assert_helm_fail "server-deployment.yaml stealth.mode=$bad_mode" \
        "must be one of own_cert, pinned_self_signed, reality" \
        -s templates/server-deployment.yaml \
        --set server.config.quic_listen="" \
        --set server.existingStealthKeySecret=ci-stealth-key \
        --set "server.credentials[0].short_id=$STEALTH_SID" \
        --set-json "server.config.stealth={\"mode\":$bad_mode,\"fallback_dest\":\"127.0.0.1:8443\"}"
    assert_helm_fail "client.config.stealth.mode=$bad_mode" \
        "must be one of own_cert, pinned_self_signed, reality" \
        --set-json "client.config.stealth={\"mode\":$bad_mode,\"server_public_key\":\"$STEALTH_PUB\",\"short_id\":\"$STEALTH_SID\"}"
    if grep -qE 'error calling eq|%!q\(' "$WORK/rework-neg.err"; then
        echo "client stealth.mode=$bad_mode produced Go runtime crash or bad format:" >&2
        cat "$WORK/rework-neg.err" >&2
        exit 1
    fi
done

# (g) C3 REWORK-3: zero `nil pointer` crashes on null structural maps (valid optional/disabled -> rc=0;
# required sub-maps under enabled components -> clean fail-closed `<path> must be a mapping (got invalid)`).
helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json 'global=null' > "$WORK/c3-null-global.yaml"
helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json 'client.service=null' >/dev/null
helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json 'networkPolicy=null' >/dev/null
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set server.enabled=false \
    --set-json 'server.config=null' \
    --set client.config.server_addr=tls://203.0.113.10:443 \
    --set-json 'networkPolicy.clientCarrierEgress=[{"cidr":"203.0.113.10/32","port":443,"protocol":"TCP"}]' >/dev/null
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set client.enabled=false \
    --set-json 'client.config=null' >/dev/null
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set client.enabled=false \
    --set networkPolicy.enabled=false \
    --set-json 'client.config=null' >/dev/null
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set-json 'server=null' \
    --set client.config.server_addr=tls://203.0.113.10:443 \
    --set-json 'networkPolicy.clientCarrierEgress=[{"cidr":"203.0.113.10/32","port":443,"protocol":"TCP"}]' >/dev/null
helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json 'client=null' >/dev/null
helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json 'server=null' --set-json 'client=null' >/dev/null
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set-json 'server.metricsService=null' \
    --set serviceMonitor.enabled=true > "$WORK/c3-null-srv-metrics.yaml"
ruby -ryaml -e '
  docs = YAML.load_stream(File.read(ARGV[0])).compact
  msvc = docs.find { |d| d["kind"] == "Service" && d.dig("metadata", "name").end_with?("-server-metrics") }
  raise "expected server metrics Service when serviceMonitor.enabled=true and metricsService=null" unless msvc
  p0 = msvc.dig("spec", "ports", 0)
  raise "unexpected metrics port: #{p0.inspect}" unless p0["port"] == 9090 && p0["targetPort"] == 9090
' "$WORK/c3-null-srv-metrics.yaml"
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set server.config.quic_listen="" \
    --set-json 'server.service.ports.quic=null' \
    --set client.config.observability_listen="" \
    --set-json 'client.metrics=null' \
    --set-json 'server.autoscaling=null' \
    --set-json 'server.podDisruptionBudget=null' \
    --set-json 'client.podDisruptionBudget=null' \
    --set-json 'client.readinessProbe=null' >/dev/null

for req_null in \
    server.config \
    server.image \
    server.service \
    server.service.ports \
    server.service.ports.tls \
    server.service.ports.quic \
    client.config \
    client.image \
    client.socks5 \
    client.metrics; do
    if helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json "${req_null}=null" >/dev/null 2>"$WORK/c3-req-null.err"; then
        echo "helm template unexpectedly accepted required null map: $req_null" >&2
        exit 1
    fi
    grep -Fq "$req_null must be a mapping (got invalid)" "$WORK/c3-req-null.err" \
        || { echo "rejection for [$req_null=null] missing expected text:" >&2; cat "$WORK/c3-req-null.err" >&2; exit 1; }
    if grep -Fq "nil pointer" "$WORK/c3-req-null.err"; then
        echo "rejection for [$req_null=null] crashed with nil pointer:" >&2
        cat "$WORK/c3-req-null.err" >&2
        exit 1
    fi
done

# (h) C3 REWORK-4: credential key_id must not silently fall back to `id` on empty/falsy values
# or coerce non-strings via toString; static server PDB default replicaCount aligns with Deployment (=2).
if helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json 'server.credentials[0].key_id=""' >/dev/null 2>"$WORK/c3-kid.err"; then
    echo "helm template silently fell back on empty server.credentials[0].key_id" >&2
    exit 1
fi
grep -Fq "key_id (or id) is required and must not be empty" "$WORK/c3-kid.err" \
    || { echo "empty server key_id missing expected error:" >&2; cat "$WORK/c3-kid.err" >&2; exit 1; }
for bad_kid in 'false' '0' 'true' '12345'; do
    if helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json "server.credentials[0].key_id=$bad_kid" >/dev/null 2>"$WORK/c3-kid.err"; then
        echo "helm template unexpectedly accepted server.credentials[0].key_id=$bad_kid" >&2
        exit 1
    fi
    grep -Fq "key_id in server.credentials must be a string" "$WORK/c3-kid.err" \
        || { echo "server key_id=$bad_kid missing expected error:" >&2; cat "$WORK/c3-kid.err" >&2; exit 1; }
    if helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json "client.config.key_id=$bad_kid" >/dev/null 2>"$WORK/c3-ckid.err"; then
        echo "helm template unexpectedly accepted client.config.key_id=$bad_kid" >&2
        exit 1
    fi
    grep -Fq "key_id in client.config must be a string" "$WORK/c3-ckid.err" \
        || { echo "client key_id=$bad_kid missing expected error:" >&2; cat "$WORK/c3-ckid.err" >&2; exit 1; }
done
if helm template ci "$CHART" --values "$CHART/ci-values.yaml" --set-json 'client.config.key_id=""' >/dev/null 2>"$WORK/c3-ckid.err"; then
    echo "helm template unexpectedly accepted empty client.config.key_id" >&2
    exit 1
fi
grep -Fq "client.config.key_id is required and cannot be empty" "$WORK/c3-ckid.err" \
    || { echo "empty client key_id missing expected error:" >&2; cat "$WORK/c3-ckid.err" >&2; exit 1; }

# Positive check: static server Deployment with replicaCount=null defaults to 2 replicas AND renders PDB.
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set server.autoscaling.enabled=false \
    --set-json 'server.replicaCount=null' > "$WORK/c3-pdb-default-replicas.yaml"
ruby -ryaml -e '
  docs = YAML.load_stream(File.read(ARGV[0])).compact
  dep = docs.find { |d| d["kind"] == "Deployment" && d.dig("metadata", "name").end_with?("-server") }
  pdb = docs.find { |d| d["kind"] == "PodDisruptionBudget" && d.dig("metadata", "name").end_with?("-server") }
  raise "expected server Deployment replicas == 2, got #{dep&.dig("spec", "replicas").inspect}" unless dep && dep.dig("spec", "replicas") == 2
  raise "expected server PDB when static replicaCount defaults to 2" unless pdb
' "$WORK/c3-pdb-default-replicas.yaml"

# --- C5-01 regression gate: static container volumeMount nesting invariant ---
# Mounting a child volume under a readOnly: true parent mount (e.g. /etc/uncrowned-king/ca
# under /etc/uncrowned-king readOnly: true without a pre-existing directory) fails in runc
# with EROFS ("mkdir ... read-only file system" -> CreateContainerError). Verify every
# rendered Helm scenario and both standalone Kubernetes manifests enforce:
#   1. Zero nested mounts under any readOnly: true parent mountPath in any container/initContainer.
#   2. Client ca Secret is staged by stage-config from /staging/ca/ca.crt into /etc/uncrowned-king/ca/ca.crt
#      with defaultMode 0400, never mounted directly inside the main client container.
#   3. Every rendered stage-config shell script passes `/bin/sh -n`.
helm template ci "$CHART" --values "$CHART/ci-values.yaml" > "$WORK/c5-01-ci.yaml"
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.existingFallbackCaSecret=ci-fallback-ca \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=own_cert \
    --set server.config.stealth.fallback_dest=127.0.0.1:8443 \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set client.enabled=true \
    --set client.existingCaSecret=ci-ca \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set client.config.stealth.mode=own_cert \
    --set client.config.stealth.fingerprint=chrome \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set "client.config.stealth.pinned_cert_sha256[0]=$STEALTH_PIN" > "$WORK/c5-01-own-cert-ca.yaml"
helm template ci "$CHART" \
    --set server.existingTlsSecret=ci-tls \
    --set server.existingStealthKeySecret=ci-stealth-key \
    --set server.config.quic_listen="" \
    --set server.config.stealth.mode=own_cert \
    --set server.config.stealth.fallback_dest=unix:///run/fallback/nginx.sock \
    --set 'server.config.stealth.server_names={decoy.example}' \
    --set-json 'server.extraVolumes=[{"name":"fallback-uds","emptyDir":{}}]' \
    --set-json 'server.extraVolumeMounts=[{"name":"fallback-uds","mountPath":"/run/fallback","readOnly":true}]' \
    --set 'server.credentials[0].key_id=ci-key' \
    --set "server.credentials[0].secret=$SECRET" \
    --set "server.credentials[0].short_id=$STEALTH_SID" \
    --set client.enabled=true \
    --set client.existingCaSecret=ci-ca \
    --set client.config.key_id=ci-key \
    --set "client.config.secret=$SECRET" \
    --set client.config.stealth.mode=own_cert \
    --set client.config.stealth.fingerprint=chrome \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set "client.config.stealth.pinned_cert_sha256[0]=$STEALTH_PIN" > "$WORK/c5-01-uds.yaml"

ruby -ryaml -rpathname -ropen3 -e '
  workload_kinds = %w[Deployment DaemonSet StatefulSet Job Pod]
  manifests = ARGV
  manifests.each do |path|
    docs = YAML.load_stream(File.read(path)).compact
    workloads = docs.select { |d| workload_kinds.include?(d["kind"]) }
    raise "#{path}: expected at least one workload manifest" if workloads.empty?
    workloads.each do |doc|
      pod_spec = doc["kind"] == "Pod" ? doc["spec"] : doc.dig("spec", "template", "spec")
      next unless pod_spec
      wname = "#{path}:#{doc["kind"]}/#{doc.dig("metadata", "name")}"
      %w[initContainers containers].each do |group|
        (pod_spec[group] || []).each do |ctr|
          mounts = ctr["volumeMounts"] || []
          norm = mounts.map do |m|
            p = Pathname.new(m.fetch("mountPath").to_s).cleanpath.to_s
            [m.fetch("name").to_s, p, m["readOnly"] == true]
          end
          seen = {}
          norm.each do |name, mp, _ro|
            raise "#{wname} #{group}/#{ctr["name"]}: duplicate mountPath #{mp}" if seen[mp]
            seen[mp] = name
          end
          norm.each do |pname, pmp, pro|
            next unless pro
            norm.each do |cname, cmp, _cro|
              next if cmp == pmp
              nested = (pmp == "/") || cmp.start_with?(pmp + "/")
              if nested
                raise "#{wname} #{group}/#{ctr["name"]}: nested mount #{cname}@#{cmp} under readOnly parent #{pname}@#{pmp} (causes runc EROFS)"
              end
            end
          end
          if group == "initContainers" && ctr["name"] == "stage-config"
            script = (ctr["args"] || []).first.to_s
            raise "#{wname}: empty stage-config script" if script.strip.empty?
            _out, err, st = Open3.capture3("/bin/sh", "-n", stdin_data: script)
            raise "#{wname}: stage-config shell syntax error: #{err}" unless st.success?
          end
        end
      end
      rt_vol = (pod_spec["volumes"] || []).find { |v| v["name"] == "runtime-config" }
      raise "#{wname}: runtime-config emptyDir.sizeLimit must be 8Mi, got #{rt_vol.inspect}" unless rt_vol && rt_vol.dig("emptyDir", "sizeLimit") == "8Mi"
    end
  end

  # Verify Helm client CA staging invariants (with CA vs reality without CA).
  with_ca = [ARGV[0], ARGV[1], ARGV[5], ARGV[6]]
  with_ca.each do |path|
    docs = YAML.load_stream(File.read(path)).compact
    cli = docs.find { |d| %w[DaemonSet Deployment].include?(d["kind"]) && d.dig("metadata", "name").to_s.end_with?("-client") }
    raise "#{path}: missing client workload" unless cli
    ps = cli.dig("spec", "template", "spec")
    init = (ps["initContainers"] || []).find { |c| c["name"] == "stage-config" }
    main = (ps["containers"] || []).find { |c| c["name"] == "client" }
    raise "#{path}: missing stage-config or client container" unless init && main
    main_mounts = main["volumeMounts"] || []
    raise "#{path}: client main container must not mount ca directly: #{main_mounts.inspect}" if main_mounts.any? { |m| m["name"] == "ca" || m["mountPath"].to_s.start_with?("/etc/uncrowned-king/") }
    init_mounts = init["volumeMounts"] || []
    ca_init = init_mounts.find { |m| m["name"] == "ca" }
    raise "#{path}: stage-config must mount ca at /staging/ca readOnly: #{init_mounts.inspect}" unless ca_init && ca_init["mountPath"] == "/staging/ca" && ca_init["readOnly"] == true
    script = (init["args"] || []).first.to_s
    %w[/staging/ca/ca.crt /etc/uncrowned-king/ca/ca.crt].each do |needle|
      raise "#{path}: stage-config script missing #{needle}" unless script.include?(needle)
    end
    raise "#{path}: stage-config script missing fail-fast check for /staging/ca/ca.crt" unless script.include?("[ ! -f /staging/ca/ca.crt ]")
    raise "#{path}: stage-config script missing chmod 0600 /etc/uncrowned-king/ca/ca.crt" unless script.include?("chmod 0600 /etc/uncrowned-king/ca/ca.crt")
    ca_vol = (ps["volumes"] || []).find { |v| v["name"] == "ca" }
    raise "#{path}: ca volume must set defaultMode 0400 (256), got #{ca_vol.inspect}" unless ca_vol && ca_vol.dig("secret", "defaultMode") == 0o400
    rt_vol = (ps["volumes"] || []).find { |v| v["name"] == "runtime-config" }
    raise "#{path}: runtime-config emptyDir.sizeLimit must be 8Mi, got #{rt_vol.inspect}" unless rt_vol && rt_vol.dig("emptyDir", "sizeLimit") == "8Mi"
  end

  # Verify reality mode without existingCaSecret omits ca volume/mount/staging completely.
  reality_docs = YAML.load_stream(File.read(ARGV[2])).compact
  rcli = reality_docs.find { |d| %w[DaemonSet Deployment].include?(d["kind"]) && d.dig("metadata", "name").to_s.end_with?("-client") }
  raise "#{ARGV[2]}: missing client workload" unless rcli
  rps = rcli.dig("spec", "template", "spec")
  raise "#{ARGV[2]}: reality client without existingCaSecret must not declare ca volume" if (rps["volumes"] || []).any? { |v| v["name"] == "ca" }
  rinit = (rps["initContainers"] || []).find { |c| c["name"] == "stage-config" }
  raise "#{ARGV[2]}: reality stage-config without existingCaSecret must not reference /staging/ca/ca.crt" if (rinit["args"] || []).first.to_s.include?("/staging/ca/ca.crt")
' \
    "$WORK/rendered.yaml" \
    "$WORK/c5-01-ci.yaml" \
    "$WORK/reality.yaml" \
    "$WORK/pinned.yaml" \
    "$WORK/own-cert.yaml" \
    "$WORK/c5-01-own-cert-ca.yaml" \
    "$WORK/c5-01-uds.yaml" \
    "deploy/kubernetes/uncrowned-king-server.yaml" \
    "deploy/kubernetes/uncrowned-king-client.yaml"

# --- C15-05 regression gate: server.existingStealthKeySecret requires server.config.stealth ---
# Setting server.existingStealthKeySecret when server.config.stealth is disabled/empty must fail
# closed at render time so unused X25519 stealth private key Secrets are never mounted or staged
# into non-stealth server pods (and deleting the unused Secret cannot stall pod startup).
assert_helm_fail "non-stealth server.existingStealthKeySecret" \
    "server.existingStealthKeySecret is only supported when server.config.stealth is enabled" \
    --set server.existingStealthKeySecret=orphan-stealth-key
assert_helm_fail "non-stealth server-configmap.yaml server.existingStealthKeySecret" \
    "server.existingStealthKeySecret is only supported when server.config.stealth is enabled" \
    -s templates/server-configmap.yaml --set server.existingStealthKeySecret=orphan-stealth-key
assert_helm_fail "non-stealth server-deployment.yaml server.existingStealthKeySecret" \
    "server.existingStealthKeySecret is only supported when server.config.stealth is enabled" \
    -s templates/server-deployment.yaml --set server.existingStealthKeySecret=orphan-stealth-key
for empty_stealth in '{}' 'null'; do
    assert_helm_fail "server.config.stealth=$empty_stealth with server.existingStealthKeySecret" \
        "server.existingStealthKeySecret is only supported when server.config.stealth is enabled" \
        --set-json "server.config.stealth=$empty_stealth" \
        --set server.existingStealthKeySecret=orphan-stealth-key
done
assert_helm_fail "whitespace server.existingStealthKeySecret" \
    "server.existingStealthKeySecret must not be whitespace-only" \
    -s templates/server-configmap.yaml --set "server.existingStealthKeySecret=   "

# --- Phase B Helm hardening regression gates (IN-02..IN-06, MISSED-IN-02..03) ---
# IN-02: untyped toYaml passthroughs & non-string annotation/label/nodeSelector/resources/imagePullSecrets values must fail closed.
assert_helm_fail "IN-02 server.resources scalar" "server.resources must be a mapping" \
    --set-json 'server.resources="bad"'
assert_helm_fail "IN-02 server.resources limits.cpu bool" "must be a resource quantity string or number" \
    --set-json 'server.resources={"limits":{"cpu":true}}'
assert_helm_fail "IN-02 server.resources limits.cpu map" "must be a resource quantity string or number" \
    --set-json 'server.resources={"limits":{"cpu":{"bad":1}}}'
assert_helm_fail "IN-02 server.resources unknown field" 'Unknown server.resources field "bogus"' \
    --set-json 'server.resources={"bogus":"bad"}'
assert_helm_fail "IN-02 client.resources scalar" "client.resources must be a mapping" \
    --set-json 'client.resources="bad"'
assert_helm_fail "IN-02 client.resources limits.cpu bool" "must be a resource quantity string or number" \
    --set-json 'client.resources={"limits":{"cpu":true}}'
assert_helm_fail "IN-02 server.nodeSelector int value" "server.nodeSelector.disk must be a string" \
    --set-json 'server.nodeSelector={"disk":1}'
assert_helm_fail "IN-02 server.affinity scalar" "server.affinity must be a mapping" \
    --set-json 'server.affinity="bad"'
assert_helm_fail "IN-02 server.tolerations scalar" "server.tolerations must be a list of mappings" \
    --set-json 'server.tolerations="bad"'
assert_helm_fail "IN-02 global.imagePullSecrets scalar" "global.imagePullSecrets must be a list of mappings" \
    --set-json 'global.imagePullSecrets="bad"'
assert_helm_fail "IN-02 global.imagePullSecrets non-string name" "global.imagePullSecrets[0].name must be a string" \
    --set-json 'global.imagePullSecrets=[{"name":123}]'
assert_helm_fail "IN-02 global.imagePullSecrets unknown field" 'Unknown global.imagePullSecrets[0] field "extra"' \
    --set-json 'global.imagePullSecrets=[{"name":"reg","extra":"x"}]'
assert_helm_fail "IN-02 server.service.annotations int" "server.service.annotations.a must be a string" \
    --set-json 'server.service.annotations={"a":123}'
assert_helm_fail "IN-02 server.metricsService.annotations int" "server.metricsService.annotations.a must be a string" \
    --set server.metricsService.enabled=true --set-json 'server.metricsService.annotations={"a":123}'
assert_helm_fail "IN-02 client.service.annotations int" "client.service.annotations.a must be a string" \
    --set client.socks5.exposure=cluster --set client.service.enabled=true --set-json 'client.service.annotations={"a":123}'
assert_helm_fail "IN-02 serviceMonitor.labels int" "serviceMonitor.labels.release must be a string" \
    --set serviceMonitor.enabled=true --set-json 'serviceMonitor.labels={"release":123}'

# IN-03 & MISSED-IN-02: observability_listen wildcard/loopback/inet_aton/[__POD_IP__] & strict RFC 4291 listen brackets.
for bad_obs in \
    '0.0.0.0:9090' \
    '0.0.0.1:9090' \
    '[::]:9090' \
    '[::ffff:0.0.0.0]:9090' \
    '[::ffff:0:0]:9090' \
    '[::ffff:0000:0000]:9090' \
    '[0:0:0:0:0:ffff::]:9090' \
    '[0:0:0:0:0:ffff:0::]:9090' \
    '[0:0:0:0:0:ffff:0000::]:9090'; do
    assert_helm_fail "IN-03 server obs wildcard $bad_obs" "must not bind to a wildcard" \
        --set "server.config.observability_listen=$bad_obs"
done
for bad_inet in '000.000.000.000:9090' '0x0:9090' '0.0:9090' '0x7f.0.0.1:9090' '2130706433:9090' '127.1:9090'; do
    assert_helm_fail "IN-03 server obs inet_aton $bad_inet" "inet_aton" \
        --set "server.config.observability_listen=$bad_inet"
done
for bad_loop in '127.0.0.1:9090' 'localhost.:9090' '[::1]:9090' '[0:0:0:0:0:ffff:7f00::]:9090'; do
    assert_helm_fail "IN-03 server obs loopback $bad_loop" "must not bind to loopback" \
        --set "server.config.observability_listen=$bad_loop"
done
assert_helm_fail "IN-03 server obs unbracketed IPv6" "IPv6 addresses must be bracketed" \
    -s templates/server-configmap.yaml --set 'server.config.observability_listen=0000::0:9090'
assert_helm_fail "IN-03 server obs [__POD_IP__]" "must use unbracketed __POD_IP__" \
    --set 'server.config.observability_listen=[__POD_IP__]:9090'
assert_helm_fail "IN-03 client obs wildcard" "must not bind to a wildcard" \
    --set 'client.config.observability_listen=0.0.0.0:9091'
assert_helm_fail "IN-03 client obs loopback" "must not bind to loopback" \
    --set 'client.config.observability_listen=127.0.0.1:9091'
for bad_listen in \
    '"[]:8443"' \
    '"[::1 bad]:8443"' \
    '"[::1]extra:8443"' \
    '"[:::]:8443"' \
    '"[:]:8443"' \
    '"[..:..]:8443"' \
    '"[1.2.3.4:5]:8443"' \
    '"[1:2:3:4:5:6:7:8:9]:8443"'; do
    assert_helm_fail "MISSED-IN-02 malformed listen $bad_listen" "server.config.listen must use server.service.ports.tls.targetPort" \
        --set-json "server.config.listen=$bad_listen"
done

# IN-05: PDB minAvailable must be strictly less than effective minimum replicas (including K8s ceil% scaling).
assert_helm_fail "IN-05 server PDB minAvailable == replicaCount" "must be less than effective minimum replicas" \
    --set server.autoscaling.enabled=false --set server.replicaCount=2 --set server.podDisruptionBudget.minAvailable=2
assert_helm_fail "IN-05 server PDB minAvailable 100%" "must be less than effective minimum replicas" \
    --set server.autoscaling.enabled=false --set server.replicaCount=2 --set server.podDisruptionBudget.minAvailable=100%
assert_helm_fail "IN-05 server PDB minAvailable 99% on 2 replicas" "must be less than effective minimum replicas" \
    --set server.autoscaling.enabled=false --set server.replicaCount=2 --set server.podDisruptionBudget.minAvailable=99%
assert_helm_fail "IN-05 server PDB minAvailable 51% on 2 replicas" "must be less than effective minimum replicas" \
    --set server.autoscaling.enabled=false --set server.replicaCount=2 --set server.podDisruptionBudget.minAvailable=51%
assert_helm_fail "IN-05 client Deployment PDB minAvailable == replicaCount" "must be less than client.replicaCount" \
    --set client.kind=Deployment --set client.replicaCount=2 --set client.podDisruptionBudget.minAvailable=2
assert_helm_fail "IN-05 client Deployment PDB minAvailable 51% on 2 replicas" "must be less than client.replicaCount" \
    --set client.kind=Deployment --set client.replicaCount=2 --set client.podDisruptionBudget.minAvailable=51%
assert_helm_fail "IN-05 client DaemonSet PDB minAvailable 100%" "must be less than 100%" \
    --set client.podDisruptionBudget.minAvailable=100%

# IN-06: socks_auth placeholder/length, empty spider_path, strict RFC 4291 CIDR, shutdown_timeout_seconds=0.
assert_helm_fail "IN-06 socks_auth placeholder password" "placeholder password found" \
    --set client.config.socks_auth.username=u1 --set client.config.socks_auth.password=REPLACE_ME_PASSWORD
LONG_STR="$(python3 -c 'print("a" * 256)')"
assert_helm_fail "IN-06 socks_auth username > 255B" "between 1 and 255 bytes" \
    --set "client.config.socks_auth.username=$LONG_STR" --set client.config.socks_auth.password=validpass123
assert_helm_fail "IN-06 socks_auth password > 255B" "between 1 and 255 bytes" \
    --set client.config.socks_auth.username=u1 --set "client.config.socks_auth.password=$LONG_STR"
assert_helm_fail "IN-06 empty client spider_path" "client.config.stealth.spider_path must start with '/'" \
    --set client.existingCaSecret="" \
    --set client.config.stealth.mode=reality \
    --set "client.config.stealth.server_public_key=$STEALTH_PUB" \
    --set "client.config.stealth.short_id=$STEALTH_SID" \
    --set client.config.stealth.spider_path=""
assert_helm_fail "IN-06 invalid clientCarrierEgress CIDR" "valid IPv4 or IPv6 CIDR" \
    --set-json 'networkPolicy.clientCarrierEgress=[{"cidr":"203.0.113.10/32 invalid"}]'
for bad_cidr in \
    '169.254.20.25' \
    ':/0' \
    '12345::/64' \
    '1:2:3/64' \
    '1:2:3:4:5:6:7:8:9/64' \
    '1:2::3:4:5:6:7:8/64' \
    '::999.999.999.999/64' \
    '::.../64'; do
    assert_helm_fail "IN-06 invalid dnsIpBlocks CIDR $bad_cidr" "valid IPv4 or IPv6 CIDR" \
        --set-json "networkPolicy.dnsIpBlocks=[\"$bad_cidr\"]"
done
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set-json 'networkPolicy.dnsIpBlocks=["10.0.0.0/24","2001:db8::/64","::ffff:192.0.2.0/120"]' >/dev/null
assert_helm_fail "IN-06 server shutdown_timeout_seconds=0" "server.config.limits.shutdown_timeout_seconds must be >= 1" \
    --set server.config.limits.shutdown_timeout_seconds=0
assert_helm_fail "IN-06 client shutdown_timeout_seconds=0" "client.config.shutdown_timeout_seconds must be >= 1" \
    --set client.config.shutdown_timeout_seconds=0

# MISSED-IN-03: conflicting credential identifier aliases fail closed; single legacy alias still renders.
assert_helm_fail "MISSED-IN-03 conflicting key_id + id" "specifies multiple conflicting identifier aliases" \
    --set server.credentials[0].id=other
assert_helm_fail "MISSED-IN-03 conflicting key_id + keyId" "specifies multiple conflicting identifier aliases" \
    --set server.credentials[0].keyId=other
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set-json "server.credentials=[{\"id\":\"legacy-id\",\"secret\":\"$SECRET\"}]" >/dev/null

# C2-IN-02: Helm and standalone K8s server egress NetworkPolicies must both
# exclude Oracle Cloud IMDS (192.0.0.192/32 & 192.0.0.0/24) and IPv6
# unspecified (::/128), maintaining L3/L4 parity with uk-policy.
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set networkPolicy.enabled=true \
    -s templates/network-policy.yaml > "$WORK/c2-in-02-np.yaml"
python3 - "$WORK/c2-in-02-np.yaml" "deploy/kubernetes/uncrowned-king-server.yaml" <<'PY'
import re, sys
from pathlib import Path

required_v4 = ("192.0.0.0/24", "192.0.0.192/32", "169.254.169.254/32", "100.100.100.200/32", "168.63.129.16/32", "0.0.0.0/8")
required_v6 = ("::/128", "::1/128", "fc00::/7", "fe80::/10", "fd00:ec2::254/128", "::ffff:0:0/96", "64:ff9b:1::/48")

for path_str in sys.argv[1:]:
    text = Path(path_str).read_text(encoding="utf-8")
    docs = [d for d in re.split(r"(?m)^---\s*$", text) if d.strip()]
    server_nps = [
        d for d in docs
        if re.search(r"(?m)^kind:\s*NetworkPolicy\b", d)
        and re.search(r"(?m)^  name:\s*\"?.*-server\"?\s*$", d)
    ]
    assert len(server_nps) == 1, f"{path_str}: expected 1 server NetworkPolicy, got {len(server_nps)}"
    np_doc = server_nps[0]
    for cidr in required_v4:
        assert re.search(rf"(?m)^\s*-\s*[\"']?{re.escape(cidr)}[\"']?\s*$", np_doc), (
            f"{path_str}: server NetworkPolicy missing IPv4 except {cidr}"
        )
    for cidr in required_v6:
        assert re.search(rf"(?m)^\s*-\s*[\"']?{re.escape(cidr)}[\"']?\s*$", np_doc), (
            f"{path_str}: server NetworkPolicy missing IPv6 except {cidr}"
        )
PY

# C2-IN-03: serviceMonitor.labels must reject chart-managed standard label keys
# so strict YAML / GitOps pipelines never receive duplicate mapping keys.
for reserved_lbl in \
    "helm.sh/chart" \
    "app.kubernetes.io/name" \
    "app.kubernetes.io/instance" \
    "app.kubernetes.io/version" \
    "app.kubernetes.io/managed-by" \
    "app.kubernetes.io/component"; do
    assert_helm_fail "C2-IN-03 reserved serviceMonitor.labels key $reserved_lbl" \
        "serviceMonitor.labels must not override chart-managed label" \
        --set serviceMonitor.enabled=true \
        --set serviceMonitor.client.enabled=true \
        --set-json "serviceMonitor.labels={\"$reserved_lbl\":\"override\"}"
done
helm template ci "$CHART" --values "$CHART/ci-values.yaml" \
    --set serviceMonitor.enabled=true \
    --set serviceMonitor.client.enabled=true \
    --set-json 'serviceMonitor.labels={"release":"kube-prometheus-stack","team":"edge"}' \
    -s templates/service-monitor.yaml > "$WORK/c2-in-03-sm-ok.yaml"
python3 - "$WORK/c2-in-03-sm-ok.yaml" <<'PY'
import re, sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
docs = [d for d in re.split(r"(?m)^---\s*$", text) if d.strip()]
assert len(docs) == 2, f"expected 2 ServiceMonitor docs, got {len(docs)}"
for doc in docs:
    m = re.search(r"(?ms)^  labels:\n((?:    [^\n]+\n)+)", doc)
    assert m, f"missing metadata.labels block in ServiceMonitor:\n{doc}"
    keys = [line.strip().split(":", 1)[0] for line in m.group(1).splitlines() if ":" in line]
    assert len(keys) == len(set(keys)), f"duplicate YAML label keys found: {keys}"
    assert "release" in keys and "team" in keys, f"custom serviceMonitor.labels missing: {keys}"
PY

# C4-IN-01: credential secret and socks_auth placeholder checks must fail closed
# on both replace_me and replace-me prefixes (including the exact REPLACE_ME_*
# placeholders shipped in deploy/kubernetes/uncrowned-king-{server,client}.yaml).
assert_helm_fail "C4-IN-01 server credential REPLACE_ME_* placeholder" \
    "placeholder or empty credential secret found in server.credentials" \
    --set 'server.credentials[0].secret=REPLACE_ME_WITH_A_LONG_RANDOM_SECRET'
assert_helm_fail "C4-IN-01 server credential replace-me-* placeholder" \
    "placeholder or empty credential secret found in server.credentials" \
    --set 'server.credentials[0].secret=replace-me-with-a-long-random-secret-value'
assert_helm_fail "C4-IN-01 client credential REPLACE_ME_* placeholder" \
    "placeholder or empty credential secret found in client.config.secret" \
    --set client.config.secret=REPLACE_ME_WITH_A_LONG_RANDOM_SECRET_AT_LEAST_32_CHARS
assert_helm_fail "C4-IN-01 client credential replace-me-* placeholder" \
    "placeholder or empty credential secret found in client.config.secret" \
    --set client.config.secret=replace-me-with-a-long-random-secret-value
assert_helm_fail "C4-IN-01 socks_auth replace-me-* placeholder" \
    "placeholder password found in client.config.socks_auth.password" \
    --set client.config.socks_auth.username=u1 \
    --set client.config.socks_auth.password=replace-me-password
assert_helm_fail "C4-IN-01 socks_auth REPLACE-ME-* uppercase placeholder" \
    "placeholder password found in client.config.socks_auth.password" \
    --set client.config.socks_auth.username=u1 \
    --set client.config.socks_auth.password=REPLACE-ME-PASSWORD

echo "helm rendered config passed uk-server/uk-client config-check"
