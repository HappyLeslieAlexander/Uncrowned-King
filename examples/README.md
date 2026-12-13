# Local Configuration Examples

These files are for local development only. Generate a self-signed certificate
before running `config-check` or starting the example server:

```sh
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout examples/server-key.pem \
  -out examples/server-cert.pem \
  -days 30 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"
chmod 600 examples/server-key.pem examples/server.toml examples/client.toml examples/policy.toml
chmod 644 examples/server-cert.pem
```

Then validate the example files:

```sh
uk-server --config examples/server.toml config-check
uk-client --config examples/client.toml config-check
```

`server-hardened.toml` is a stealth, probing- and replay-resistant variant of
`server.toml`: stealth TLS 1.3 (`[stealth] mode = "reality"` with transparent
`fallback_dest`), `privacy_log = true`, tighter admission budgets, and no QUIC
side channel. Generate the X25519 key pair (and optional self-signed certificate
for `pinned_self_signed` mode) with:

```sh
uk-server keygen --out-key examples/stealth-server.key
chmod 600 examples/server-hardened.toml examples/policy.toml
```

Then copy the printed `short_id` into `[[credentials]]` and the matching
`[stealth]` section into `examples/client.toml`. See
[`docs/stealth-spec.md`](../docs/stealth-spec.md) for all three certificate
modes (`own_cert`, `pinned_self_signed`, and `reality`).

Relative file paths inside these TOML files are resolved from the `examples/`
directory because that is where the config files live.

> **Note (privileged port `443`):** `examples/server.toml`, `examples/server-hardened.toml`, and `examples/client.toml` default to `127.0.0.1:443`. For non-root local testing, change `listen` in `examples/server.toml` and `server_addr` in `examples/client.toml` to an unprivileged port (such as `127.0.0.1:8443`), or grant `CAP_NET_BIND_SERVICE` as documented in [`deploy/systemd/uncrowned-king-server.service`](../deploy/systemd/uncrowned-king-server.service).

Start the local demo services in separate terminals:

```sh
uk-server --config examples/server.toml serve
uk-client --config examples/client.toml socks5 --listen 127.0.0.1:1080
```

By default, `examples/server.toml` and `examples/client.toml` use the TLS/TCP
carrier on `127.0.0.1:443` (`quic_listen` is commented out in `server.toml`).
To enable QUIC alongside TLS/TCP in non-stealth mode, uncomment `quic_listen`
in `examples/server.toml` and configure `quic://127.0.0.1:443` in
`examples/client.toml` (`server_addr` or `server_addrs`). Do not combine
`quic_listen` or `quic://` endpoints with `[stealth]`.

The example server exposes local-only operational endpoints at
`http://127.0.0.1:9090/healthz`, `/readyz`, and `/metrics`. These endpoints are
unauthenticated; keep the listener on loopback or a protected management
network when adapting the example.

The client rejects non-loopback SOCKS5 listen addresses unless
`--allow-non-loopback` is set. Because the example client config leaves
`[socks_auth]` unset (unauthenticated local SOCKS5), configure `[socks_auth]`
(RFC 1929 username/password) and separate firewall or network access controls
before exposing the listener beyond loopback.

Both long-running commands stop gracefully on Ctrl+C or SIGTERM. On Unix, edit
the server TLS paths or files, credentials, policy, or `auth_skew_seconds`, then
send `SIGHUP` to reload them atomically. Listener, limit, and timeout changes
require a restart.

The client also accepts `SIGHUP`. Its server endpoints, CA, key id, secret, and
new-session limits reload atomically without terminating existing SOCKS flows.
New flows switch immediately to the new carrier generation; old carriers close
after their final flow drains. Changes to `socks_handshake_timeout_seconds`,
`shutdown_timeout_seconds`, `max_socks_connections`, `observability_listen`, and
`keep_health_session` require a client restart.

Replace the example shared secret before using these configs anywhere outside a
local throwaway environment.

Client `server_addrs` entries are tried after `server_addr`; each configured
server endpoint gets its own `handshake_timeout_seconds` budget.
`server_connect_retry_delay_millis = 250` briefly suppresses repeated server
connect attempts after a failure burst.

The example limits enable UDP relay with `max_udp_flows = 64` and close
per-target UDP flows after `udp_flow_idle_timeout_seconds = 120` seconds with no
datagrams relayed in either direction.
Both listener examples wait up to `shutdown_timeout_seconds = 30` seconds for
active connection and relay session tasks to finish after Ctrl+C/SIGTERM before
aborting them.

The example policy denies private resolved addresses before allowing
`example.com` traffic. Keep deny rules before broad allow rules when adapting it.
Known cloud metadata service IPs are hard-denied by the policy engine before
those ordered rules are evaluated.
