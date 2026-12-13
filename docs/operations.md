# Operations Runbook

Operating the Uncrowned King server and client in production. See also
[`deploy/`](../deploy/) for systemd and Kubernetes manifests,
[`docs/key-management.md`](key-management.md) for secrets, and
[`docs/performance.md`](performance.md) for tuning data.

## Deployment preflight

- Validate config before every start/rollout: `uk-server --config … config-check`
  (and the client equivalent). It checks the config, credentials, policy, and
  TLS files without listening.
- Secrets and keys must be `0600` and owned by the service user; the process
  refuses to start otherwise (Unix). Any group or other permission bit is
  rejected — `0640` and `0644` do **not** work.
- Keep `/metrics` (and the whole observability listener) off the public network
  — it is unauthenticated. Bind it to loopback (bare metal) or leave it out of
  the Service (Kubernetes); the kubelet still reaches it in-pod for probes.

## Capacity planning

The server enforces bounded resources; size them to the host and expected load:

| Limit | Governs | Scale with |
| --- | --- | --- |
| `max_sessions` | authenticated carrier sessions | expected concurrent clients |
| `max_handshakes` | in-flight unauthenticated handshakes | connection arrival burst |
| `max_streams` / `max_udp_flows` | flows per session | per-client concurrency |
| `max_outbound_dials_per_session` | concurrent target dials | target fan-out |
| `max_buffered_bytes_per_session` / `_per_flow` | queued client→target bytes for one session/flow | bandwidth-delay product |
| `max_total_buffered_bytes` / `max_total_streams` | global server-wide buffered bytes and concurrent flows | host memory and file-descriptor budget |
| `LimitNOFILE` (systemd) | file descriptors | ~2 per flow + sockets |

Rules of thumb: each active flow uses ~2 sockets and up to
`max_buffered_bytes_per_flow` of memory; a soak of 16 sustained flows held RSS
around 70 MiB (see `docs/performance.md`). Size `max_total_buffered_bytes` below
the process memory limit and set `LimitNOFILE` above the global flow budget
(roughly `2 × max_total_streams`).

## Authentication rate limiting

Failures are aggregated per IPv4 source address, per IPv6 `/64` prefix, and
therefore per NAT egress: with the default `5 failures / 60s -> 300s ban`,
five failed handshakes from *any* client behind one shared NAT (or inside one
IPv6 `/64`) ban *all* of them for five minutes. If your clients egress
through a known NAT or a prober triggers handshakes from a fixed address,
exempt those sources in `[limits]`:

```toml
auth_rate_limit_allowlist = ["198.51.100.0/24", "203.0.113.7"]
```

Allowlisted sources skip failure counting and banning entirely; everyone else
keeps full brute-force protection. Changing the list requires a restart.

Two further layers defend against distributed brute force, which per-source
aggregation cannot see:

- **Global failure governor** (`auth_rate_limit_global_failures`, default
  `10 × auth_rate_limit_failures`, `0` disables): when the cross-source
  failure count within the window crosses the threshold, the limiter enters
  *enhanced mode* for at least one window — every new failure counts double
  toward per-source bans. One misbehaving client cannot trip it; a
  botnet spreading attempts over many addresses must.
- **Escalating bans**: each repeat ban of the same source doubles the ban
  duration (`ban_secs × 2^n`), capped at 30 days. The count survives
  ban-expiry resets and decays only after the source stays quiet past its
  window, so a one-off offender is unaffected while a sustained attacker
  earns progressively longer outages.

## Tuning

- **Throughput of a single bulk flow** is bounded by `max_buffered_bytes_per_flow`
  (the per-flow queue is derived from it). Raise it for high bandwidth-delay
  links; a single flow is shed only after buffering its full byte budget. Bulk
  and latency-sensitive traffic on one TLS/TCP carrier still share that budget —
  prefer QUIC, which paces per-stream.
- **Idle/timeout knobs** (`idle_timeout_seconds`, `handshake_timeout_seconds`,
  `target_connect_timeout_seconds`, `tcp_half_close_timeout_seconds`,
  `carrier_write_timeout_seconds`, `tcp_keepalive_seconds`,
  `udp_flow_idle_timeout_seconds`,
  `shutdown_timeout_seconds`) trade resource reclamation against tolerance for
  slow peers. `0` disables each. `carrier_write_timeout_seconds` is the one that
  bounds a peer which stops reading: without it such a client pins its session
  slot indefinitely, so raise it for genuinely slow links rather than disabling
  it. A breach is logged as `server.carrier.write_timeout` and closes the
  session (`server.session.carrier_failed`). `tcp_keepalive_seconds` covers the
  other half — a peer that vanished without closing, which no write deadline can
  see because there is nothing to write.
- **QUIC flow control receive windows** (`limits.quic_stream_receive_window` and
  `limits.quic_connection_receive_window`, default 1 MiB each, valid range 64 KiB
  to 16 MiB, with connection window ≥ stream window) govern Quinn transport
  buffering for QUIC carriers. Raise them on high-BDP (bandwidth-delay product)
  links to prevent transport-level flow control stalls. Like other limits, changes
  require a restart.
- Reloadable via SIGHUP: credentials (including per-credential `short_id`s),
  policy, TLS/QUIC identity, `auth_skew_seconds`, and safe `[stealth]` fields
  (`server_names`, `fallback_ca_cert_path`, `fallback_pinned_cert_sha256`,
  `limit_fallback_upload`, `limit_fallback_download`).
  **Not** reloadable (need a restart): `listen`, `quic_listen`,
  `observability_listen`, `privacy_log`, all `[limits]` values, and structural
  `[stealth]` fields (enabling/disabling `[stealth]`, `mode`,
  `private_key_path`, `fallback_dest`, `fallback_sni`,
  `fallback_connect_timeout_seconds`, `fallback_idle_timeout_seconds`,
  `fallback_verification_ttl_seconds`, `replay_capacity`, `xver`,
  `max_fallback_connections`).

## Alerts → likely cause → action

Alerts are defined in [`deploy/monitoring/prometheus-alerts.yaml`](../deploy/monitoring/prometheus-alerts.yaml).

| Alert | Likely cause | Action |
| --- | --- | --- |
| `UncrownedKingServerNotReady` / `…Down` | shutting down, crashed, `own_cert` fallback unverified/conflicted, or unreachable | check logs / `/readyz` / restart; verify scrape target and `fallback_dest` health |
| `…HandshakeFailureSpike` | wrong CA/cert, clock skew, bad/rotated secret, or a scanner | inspect `handshake_failures_total` by reason (tls/auth/replay/protocol/timeout); rotate/repair the offending material |
| `…AuthRateLimitBan` | credential brute force or shared NAT / IPv6 `/64` over-aggregation | inspect `handshake_failures_total{reason="auth"}` and consider `auth_rate_limit_allowlist` for trusted NAT egress |
| `…AuthReplaySpike` | a captured `AUTH_RESPONSE` or stealth `ClientHello` is being retransmitted | every rejection fails closed; investigate sources and rotate the affected credential / `short_id` |
| `…HandshakeLimitSaturation` | `max_handshakes` too low or a connection flood | raise `max_handshakes` (restart) or scale out; check for abuse |
| `…SessionLimitSaturation` | `max_sessions` too low | raise `max_sessions` (restart) or scale out |
| `…FlowOpenFailureSpike` | policy denials, resource limits, or unreachable targets | check policy, limits, and target health |
| `…ConfigReloadFailed` | invalid candidate config/cert/key | the running config is unchanged; fix the candidate and reload again (`server.config.reload_failure` in logs) |
| `…StealthFallbackSpike` | active scanning, probing, or misconfigured client `short_id`/`server_public_key`/`server_names` | inspect `stealth_fallback_total`, client clock skew (`auth_skew_seconds`), and `stealth_replay_rejects_total`; adjust `limit_fallback_*` / `max_fallback_connections` if needed |
| `…StealthProbeFailures` | `stealth.fallback_dest` unreachable or failing TLS 1.3 decoy probes | verify `fallback_dest` connectivity, DNS, and TLS 1.3/SNI configuration; `FallbackProfile` mirroring pauses until probes recover |
| `…StealthActiveFallbacksHigh` | concurrent fallback relays approaching `max_fallback_connections` (default 1024) | check for scanning/DDoS or raise `stealth.max_fallback_connections` (restart) and review `fallback_idle_timeout_seconds` |
| `…StealthOwnCertSpkiConflict` (**critical**) | `own_cert` UK leaf public key collided with `fallback_dest` | server latches `/readyz = 503` and blocks fallback (`0` bytes forwarded); follow incident recovery in [`docs/key-management.md`](key-management.md) §1.6 (rotate `fallback_dest` keypair first, flush collided client pin, then install fresh UK keypair + `SIGHUP`) |
| `…StealthOwnCertFallbackBlocked` | `own_cert` closing unsafe probes with 0 bytes forwarded (`BlockedUnsafeFallback`) | check `fallback_dest` reachability, `fallback_verification_ttl_seconds`, SPKI conflict state, and `stealth.server_names` allowlist |
| `…ClientNotReady` / `…ClientSessionConnectFailures` / `…ClientConfigReloadFailed` | client has no live carrier session, server unreachable, or bad reload candidate | check client logs (`client.session.connect_endpoint_failed`), CA/pins, and server health |
| `…ClientStealthFallbackDetected` | client verified real decoy cert instead of UK stealth server | verify clock skew (`auth_skew_seconds`), `short_id`, `server_public_key`, and server `stealth.server_names` allowlist |

## Certificate and credential rotation

Zero-downtime rotation and revocation are in
[`docs/key-management.md`](key-management.md). In short: add a new credential →
roll clients → retire the old; and for the identity, install the new cert/key
and `systemctl reload` (or SIGHUP) — new connections use the rotated identity,
existing ones keep theirs. Confirm success via the `server.config.reload_success`
log event and the reload-success metric before retiring old material.

## Upgrades and rollback

1. Read the [`CHANGELOG.md`](../CHANGELOG.md) for the target version.
2. Roll out one instance (canary), watch readiness, handshake-failure rate,
   rejection rates, and relay throughput.
3. Promote gradually; the server drains gracefully on SIGTERM within
   `shutdown_timeout_seconds` before aborting remaining tasks.
4. **Rollback**: redeploy the previous image/binary and previous config. Config
   is backward-loadable across patch versions; if a config field changed, roll
   the config back with the binary. Existing connections drop on restart and
   clients reconnect (with carrier fallback).

## Graceful shutdown

Both binaries stop on Ctrl+C/SIGTERM: readiness drops first (so load balancers
stop sending traffic), then in-flight sessions drain up to
`shutdown_timeout_seconds`, then remaining tasks are aborted. Set
`shutdown_timeout_seconds = 0` to wait indefinitely.

## Stealth TLS 1.3 carrier (opt-in)

`[stealth]` (server and client, default off; supersedes archived legacy
`uk-mask` under [`archive/legacy-mask/`](../archive/legacy-mask/README.md))
presents a browser-fingerprinted TLS 1.3 carrier over TCP (`own_cert`,
`pinned_self_signed`, or `reality`) with hidden X25519 `ClientHello`
authentication and transparent `fallback_dest` relaying. Full wire contract and
key-isolation invariants: [`stealth-spec.md`](stealth-spec.md) and
[`key-management.md`](key-management.md) §1.6. Operations checklist:

- **TCP-only (no `quic_listen` / `quic://`).** Disable `quic_listen` on the
  server and omit `quic://` client endpoints whenever `[stealth]` is enabled;
  pass `--require-stealth` (Helm: `server.requireStealth` /
  `client.requireStealth`) to refuse accidental non-stealth startup or reload.
- **Per-credential `short_id` & replay scope.** Every server credential must
  carry a unique 16-hex `short_id`. `StealthReplayCache` is in-memory per
  process/Pod (bounded by `stealth.replay_capacity`, default `65536`); for
  multi-replica deployments use `replicaCount: 1`, distinct per-replica
  `stealth.key` keys, or L4 source-IP sticky routing.
- **`own_cert` key isolation.** Use a UK-dedicated certificate/keypair distinct
  from `fallback_dest`, configure mandatory non-empty DNS-only
  `stealth.server_names`, and pin only UK leaf certificates on clients
  (`pinned_cert_sha256`).
- **Observability.** Track `uncrowned_king_server_stealth_fallback_total`,
  `uncrowned_king_server_stealth_active_fallbacks`,
  `uncrowned_king_server_stealth_fallback_bytes_total`,
  `uncrowned_king_server_stealth_replay_rejects_total`,
  `uncrowned_king_server_stealth_probe_failures_total`,
  `uncrowned_king_server_stealth_own_cert_spki_conflicts_total`,
  `uncrowned_king_server_stealth_own_cert_blocked_connections_total`, and
  `uncrowned_king_client_endpoint_failures_total{phase="fallback_detected"}`.
  Unauthenticated stealth probes fall back transparently without IP banning;
  replays increment both `stealth_replay_rejects_total` and
  `handshake_failures_total{reason="replay"}`.
