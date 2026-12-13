# Uncrowned King Threat Model

This document states what Uncrowned King (UK) defends against, how, and what it
does not. It is grounded in the whitepaper §16 security requirements and the
current implementation. It is a living document; revise it when the protocol or
implementation changes.

## 1. System overview

```
SOCKS5 app ──(loopback)──▶ uk-client ══(TLS/TCP or QUIC, uk/1)══▶ uk-server ──▶ target
```

- **uk-client** exposes a local SOCKS5 CONNECT / UDP ASSOCIATE endpoint (with optional RFC 1929 username/password auth or a `0600` Unix domain socket) and relays flows to the server over an authenticated, encrypted carrier.
- **uk-server** authenticates carriers, enforces policy, and relays to targets.
- The carrier is either standard TLS 1.3 over TCP/QUIC (`uk/1` ALPN) or the opt-in **stealth TLS 1.3** TCP carrier (`[stealth]`, browser-fingerprinted `ClientHello` with ALPN `["h2", "http/1.1"]`, hidden X25519 auth, transparent `fallback_dest`, and UK v3 mutual auth; see [`stealth-spec.md`](stealth-spec.md)).

## 2. Assets

| Asset | Where | Protection goal |
| --- | --- | --- |
| Shared secret (per key id) | client config, server config | confidentiality, integrity |
| Server TLS/QUIC private key | server host | confidentiality |
| Stealth long-term X25519 key (`stealth.private_key_path`) | server host | confidentiality (prevents `ClientHello` `short_id`/timestamp metadata correlation & unauthorized stealth admission) |
| Leaf cert pins (`stealth.pinned_cert_sha256`) | client config | integrity (binds `own_cert` / `pinned_self_signed` UK identity vs fallback sites) |
| `own_cert` fallback verification trust config (`stealth.fallback_ca_cert_path`, `stealth.fallback_pinned_cert_sha256`, `stealth.server_names`) | server config | integrity (prevents routing unauthenticated probes or credential-bearing `AUTH_RESPONSE` frames to conflicted/unverified fallback backends) |
| Relayed payload data | in transit | confidentiality, integrity |
| Policy definition | server host | integrity |
| Server availability | server process | availability under bounded resources |

## 3. Trust boundaries

- **Trusted**: the server host and its private key; the shared secret held by
  legitimate clients; the policy file; loaded configuration.
- **Semi-trusted**: the local SOCKS5 application (same host as the client; the
  loopback endpoint has no user authentication by default — see §6).
- **Untrusted**: the network between client and server; the relay target and
  everything it returns; any peer that has not completed authentication.

## 4. Adversaries and mitigations

### 4.1 Network attacker (passive or active MITM)

*Goal: read/modify relayed data, impersonate server, hijack a session.*

- **TLS 1.3 / QUIC only**, no plaintext UK, no earlier TLS versions
  (`tls::server_config` / client config pin `TLS13`). Confidentiality and
  integrity of all UK frames rest on the transport.
- **ALPN and stealth mode verification**:
  - On standard TLS/TCP and QUIC carriers, ALPN `uk/1` is verified on both
    carriers before any UK frame is processed (`verify_alpn`); a mismatch fails
    the connection.
  - When `[stealth]` is enabled, the plaintext `ClientHello` advertises browser
    ALPN `["h2", "http/1.1"]`, encrypted `EncryptedExtensions` negotiates `"h2"`,
    and `uk-client` enforces mode-specific leaf identity checks, `ALPN == "h2"`,
    `CertificateVerify`, `Server Finished`, and mutual UK v3 `AUTH_ACK` before
    opening flows. In `own_cert` mode, `CertVerifyMode::OwnCert` requires
    non-empty `pinned_cert_sha256` and verifies the WebPKI chain + SNI before
    checking pins in constant time: an invalid CA/SNI aborts immediately with a
    fatal TLS alert (0 HTTP bytes, 0 UK bytes), whereas a valid-CA/SNI pin miss
    triggers a benign HTTP spider and encrypted `close_notify` before failing
    closed with `FallbackDetected` (0 UK bytes).
  - **Server-side `own_cert` fail-closed gate**: `uk-server` authenticates every
    resolved `fallback_dest` endpoint × mandatory DNS-only `server_names` via
    strict RFC 8446 (`CertificateVerify` + constant-time `Server Finished`) +
    WebPKI (`fallback_ca_cert_path` override or `webpki-roots`) + optional
    `fallback_pinned_cert_sha256`, and verifies algorithm-level canonical
    public-key distinctness (`CertPublicKeyFingerprint`) from UK's own keypair.
    Whenever status is `Unknown`, intra-generation `Conflicted` (latched until
    `SIGHUP` installs a verified distinct keypair), or TTL-expired
    (`fallback_verification_ttl_seconds`), or when an inbound probe lacks a
    complete TLS 1.2/1.3 `ClientHello` matching `verified_snis`, `uk-server`
    returns `StealthAdmission::BlockedUnsafeFallback` (**0 bytes forwarded**,
    incrementing `uncrowned_king_server_stealth_own_cert_blocked_connections_total`) and
    locks authorized fallback dialing strictly to `verified_endpoints`.
- **No 0-RTT application data**: TLS `max_early_data_size = 0`; the QUIC control
  stream is opened only after the 1-RTT handshake. UK data is never processed
  through early data.
- **Authentication is bound to the transport** via the TLS/QUIC keying-material
  exporter (`EXPORTER_LABEL`). A relayed or MITM'd handshake cannot be replayed
  onto a different transport session, preventing channel-splicing.
- Server identity is validated by the client against its configured CA;
  certificate rotation is atomic (see [`key-management.md`](key-management.md)).

### 4.2 Unauthenticated peer / credential guesser

*Goal: open a session without the shared secret.*

- **HMAC challenge-response** (`uk-auth`): the server issues a random challenge;
  the client proves knowledge of the shared secret over the exporter-bound
  transcript. Verification uses **constant-time comparison**.
- **Timestamp skew bound** (`auth_skew_seconds`, default 30) rejects stale
  authentication attempts.
- **Bounded pre-auth input**: `max_pre_auth_bytes` (≥ minimum `AUTH_RESPONSE`)
  and `max_handshakes` cap resource use before a peer is authenticated.

### 4.3 Replay attacker

*Goal: replay a captured authentication to open a new session.*

- **Replay cache** of recent nonce material within a bounded window
  (`replay_cache_window_seconds`, `replay_cache_max_entries`), combined with the
  timestamp-skew bound, rejects replayed `AUTH_RESPONSE` messages.
- **Stealth `ClientHello` replay cache (`StealthReplayCache`)**: When `[stealth]`
  is active, `uk-server` also tracks the 16-byte AES-128-GCM tag
  (`legacy_session_id[16..32]`) in an in-memory per-process `StealthReplayCache`
  (capacity `stealth.replay_capacity`, window `max(replay_cache_window_seconds,
  2 * auth_skew_seconds + 1)` widened monotonically on `SIGHUP`). Replays fail closed
  into `fallback_dest` and increment `uncrowned_king_server_stealth_replay_rejects_total`
  and `uncrowned_king_server_handshake_failures_total{reason="replay"}`. Note that `StealthReplayCache`
  is process-local (see §6 for multi-replica deployments).

### 4.4 Malicious target or SSRF via relayed request

*Goal: make the server reach internal/metadata endpoints.*

- **Deny-all by default**: with no `policy_path`, every target is denied.
- **Private/reserved ranges denied**: `private = true` matches private,
  loopback, link-local, documentation, multicast, unspecified, shared,
  benchmarking, and reserved ranges — **including resolved domain addresses**.
- **Cloud metadata endpoints are hard-denied** before ordered rules run
  (`169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`).
- **Policy is checked after DNS resolution and before dialing**, so a domain
  that resolves into a denied range is rejected (no TOCTOU on the resolved
  address).

### 4.5 Resource-exhaustion / denial of service

*Goal: exhaust server memory, sockets, or tasks.*

- Bounded, configurable limits both **before and after** authentication:
  `max_sessions`, `max_handshakes`, `max_streams`, `max_udp_flows`,
  `max_outbound_dials_per_session`, `max_buffered_bytes_per_session`,
  `max_buffered_bytes_per_flow`, `max_frame_size`, plus idle/handshake/connect/
  half-close/UDP-idle timeouts and a bounded shutdown drain.
- **Strict frame and target parsing** with explicit length checks; the parsers
  are fuzzed (whitepaper §20) and must never panic on arbitrary bytes.
- Listener accept errors use **capped exponential backoff** rather than a hot
  loop.

### 4.6 Local unprivileged user on client or server host

*Goal: read the shared secret or private key from disk.*

- **File-permission checks**: secret- and key-bearing files must not be
  group/other readable, writable, or executable on Unix
  (`validate_sensitive_file_permissions`).
- **Secrets are zeroized** on drop and kept out of relay session state; they are
  never written to logs.

### 4.7 Log-injection / information disclosure via logs

- Structured JSON logging with **escaped fields**; targets are rendered
  log-safe (`log_safe`). Secrets and key material are never logged. The
  observability endpoint exposes only aggregate counters, no payloads.

## 5. Security invariants (must always hold)

1. No UK frame is processed before the transport handshake completes and ALPN
   is verified.
2. No DNS lookup, outbound dial, or policy decision happens before
   `AUTHENTICATED`.
3. Authentication is bound to the specific transport session (exporter).
4. The first policy rule to match wins; metadata/private denials precede any
   allow.
5. Every configured limit is enforced; parsing untrusted bytes never panics.
6. `unsafe_code` is forbidden workspace-wide.

## 6. Residual risks and non-goals

- **Traffic analysis / fingerprinting & active probing**: by default (when `[stealth]` is not enabled) UK sends the `uk/1` ALPN on standard TLS/QUIC connections. Enabling the opt-in **stealth TLS 1.3** carrier (`[stealth]`, TCP 443 only; see [`stealth-spec.md`](stealth-spec.md)) mitigates passive protocol identification (plaintext `uk/1` ALPN filtering, JA3/JA4 static client-fingerprint anomalies), active-probing oracle responses, and unpadded TLS-in-TLS opening bursts via browser-fingerprinted `ClientHello`s (Chrome 155 / Firefox 148 profiles with GREASE and `X25519MLKEM768`), hidden X25519 full-`ClientHello`-AAD authentication, transparent `fallback_dest` relaying (zero IP banning on probes), RFC 8446 §5.4 Server Flight padding aligned to `FallbackProfile`, UK v3 client-speaks-first + `AUTH_ACK`, and per-flow opening `PADDING`/chunk shaping. Legacy `uk-mask` is archived under `archive/legacy-mask/`. Explicitly tracked residual risks in `[stealth]` mode:
  - **Steady-state bulk traffic analysis**: statistical correlation of transfer volume, directionality, and inter-packet timing across long-lived encrypted flows once `FlowShapingState` disengages (after 6 frames or 16 KiB per TCP flow).
  - **No TLS 1.3 PSK / session resumption**: `uk-stealth` performs full 1-RTT handshakes without client `pre_shared_key` / `psk_key_exchange_modes` resumption.
  - **Per-instance `StealthReplayCache` scope**: `StealthReplayCache` (and `ReplayCache`) is in-memory per `uk-server` process; in multi-replica deployments sharing `stealth.private_key_path` without source-IP sticky L4 load balancing, a captured `ClientHello` within `±auth_skew_seconds` could be accepted once per distinct replica (mitigate via single replica, per-replica X25519 keys, or sticky L4 affinity; UK v3 `AUTH_RESPONSE` remains bound to each TLS session's exporter).
  - **Long-term X25519 stealth private key compromise**: disclosing `stealth.private_key_path` lets an adversary decrypt `short_id` and timestamp metadata from recorded `ClientHello.legacy_session_id`s (and forge stealth `ClientHello` admission if paired with an active MITM or compromised credential), **but** TLS 1.3 session payloads retain forward secrecy via per-connection ephemeral `X25519` / `X25519MLKEM768` key shares.
  - **`own_cert` client pin trust boundary & `--require-stealth` downgrade guard**: Server-side `BlockedUnsafeFallback`, algorithm-level canonical public-key distinctness (`CertPublicKeyFingerprint`), and WebPKI/pin authentication eliminate forwarding to conflicted or unverified `fallback_dest` backends, but `uk-server` cannot prevent an operator from mistakenly adding `fallback_dest`'s leaf certificate to client `pinned_cert_sha256`. Pass `--require-stealth` to `uk-server` (`serve`, `config-check`, and `SIGHUP`) and `uk-client` (`config-check`, `handshake`, `socks5`, and `SIGHUP`) — or set `server.requireStealth` / `client.requireStealth` in Helm — to block accidental removal of `[stealth]`.
  - **L4 Load Balancer VIP heterogeneous-backend boundary (`own_cert`)**: `own_cert` authorization binds to `(verified_snis, verified_endpoints)` across all DNS-resolved `fallback_dest` addresses (up to 16). However, if `fallback_dest` points to an L4 load-balancer VIP (e.g., NLB, IPVS, or a Kubernetes `ClusterIP` Service) fronting multiple heterogeneous backend replicas behind a single IP, TLS probing over that single VIP IP cannot exhaustively verify every replica behind the VIP. A misconfigured or key-colliding replica behind a heterogeneous L4 VIP lies outside the protocol's per-endpoint verification guarantee; operators should target loopback (`127.0.0.1:<port>`), a Unix domain socket, or per-instance addresses (or independently enforce cryptographic homogeneity across all VIP backends).
  - **`own_cert` fail-closed availability trade-off & backend certificate compatibility**: Because `own_cert` probes `fallback_dest` with `HelloChrome_155` (which omits `0x0807` Ed25519, `0x0603` P-521, and `0x0809..=0x080b` `rsa_pss_pss_*`), strict RFC 8446 `fallback_dest` servers presenting Ed25519, P-521, or `id-RSASSA-PSS` certificates will reject the probe with Alert 40, holding `uk-server` fail-closed (`Unknown`, `/readyz = 503`, `BlockedUnsafeFallback`, 0 bytes forwarded). Present RSA (`rsaEncryption`) or ECDSA P-256/P-384 certificates on `own_cert` fallback backends.
- **Shared-secret compromise**: a leaked secret allows full client
  impersonation until the credential is rotated/revoked (see
  [`key-management.md`](key-management.md)). There is no per-message forward
  secrecy for the *auth secret*; the transport provides forward secrecy for
  *data*.
- **Local SOCKS endpoint exposure**: configure `[socks_auth]` (RFC 1929 username/password) or `--unix-socket` (`0600` UDS) on multi-user hosts. The client rejects non-loopback SOCKS listen addresses unless `--allow-non-loopback` is set; operators using that override must supply their own network access control.
- **Log privacy**: `privacy_log = true` (default) replaces peer IPs with per-process salted HMAC tags and omits target destinations from server logs. Note that configuring `stealth.xver > 0` with a non-UDS, non-loopback `fallback_dest` forwards client source IPs to the remote fallback host via outbound PROXY protocol (`server.stealth.proxy_protocol_non_local_fallback` warning), which `privacy_log` cannot redact at the remote destination.
- **Observability endpoint is unauthenticated.** Bind it to loopback or a
  protected management network.
- **Transport-layer DoS / amplification** (e.g., QUIC handshake floods) relies
  on the correctness of the underlying `rustls`/`quinn` stacks; UK adds
  application-layer limits on top.
- **Compromised server host** is out of scope: it holds the private key and
  sees plaintext relayed data by design.

## 7. Verification

- Protocol test plan (valid/invalid auth, replay, expired timestamp, oversized/
  truncated frames, policy denial, resource limits, carrier fallback, log
  escaping): whitepaper §20, exercised by the workspace test suite.
- Fuzzing of all strict parsers: `crates/uk-proto/fuzz` (nightly + cargo-fuzz),
  run in CI by `.github/workflows/fuzz.yml`.
- Supply chain: RustSec advisory audit and `cargo-deny` (licenses/sources/bans)
  in `.github/workflows/security.yml`.
