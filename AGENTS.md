# Uncrowned King — Development Guidelines & Production Guardrails

This document establishes the non-negotiable architectural invariants, security policies, and deployment rules for the `Uncrowned King` (UK) codebase (`v2.x`). All agents and contributors must strictly adhere to these principles.

---

## 0. Workspace Layout, Toolchain & CI Gates

- **Workspace Crates** (`edition = "2024"`, MSRV `1.85.0`):
  - `crates/uk-proto`: wire framing, canonical varints, settings negotiation (v1 & v3), flow-start traffic shaping (`FlowShapingState`), observability bind validators.
  - `crates/uk-auth`: constant-time HMAC-SHA256 authentication (v1 & v3 mutual `AuthAck`), TLS exporter binding, replay cache.
  - `crates/uk-policy`: secure-by-default egress access control (`PolicySet`, `PolicyRule`, `Cidr`).
  - `crates/uk-stealth`: pure-Rust (`unsafe_code = "forbid"`) browser-fingerprinted TLS 1.3 stealth carrier (`own_cert`, `pinned_self_signed`, `reality`), hidden X25519 `ClientHello` authentication with full-`ClientHello` AAD, RFC 8446 §5.4 flight padding, and transparent `fallback_dest` relay. Legacy `uk-mask` is archived under `archive/legacy-mask/` and excluded from the Cargo workspace.
  - `crates/uk-server`: TLS/TCP, stealth TLS 1.3, & QUIC carrier server, rate limiter, relay engine, `keygen` CLI, `privacy_log`, SIGHUP reload, Prometheus observability.
  - `crates/uk-client`: SOCKS5 ingress (optional RFC 1929 auth & `0600` UDS), carrier pool/failover, stealth TLS 1.3 & standard TLS/QUIC connectors, randomized keepalive/session rotation, SIGHUP reload.
- **Workspace Lints**: `unsafe_code = "forbid"`, `missing_docs = "warn"`, and `clippy::pedantic` (all CI checks run with `-D warnings`).
- **Required Verification Gates** (mirror `.github/workflows/ci.yml` and `.github/workflows/security.yml`):
  - `cargo fmt --all --check`
  - `cargo check --workspace --locked`
  - `cargo +1.85.0 check --workspace --locked` (MSRV check when touching dependencies or Rust syntax)
  - `cargo test --workspace --locked`
  - `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
  - For both `dir=.` and `dir=crates/uk-proto/fuzz`, run `cargo deny --locked --config deny.toml --manifest-path "$dir/Cargo.toml" check` and `cargo audit --file "$dir/Cargo.lock"` from the repository root.
  - `helm lint deploy/helm/uncrowned-king --values deploy/helm/uncrowned-king/ci-values.yaml --strict` and `./scripts/helm-config-check.sh target/debug` (whenever config fields or Helm templates change)
  - `./scripts/interop-curl.sh` (end-to-end TLS & QUIC interop check)
  - `python3 scripts/e2e_hardening/run_e2e.py --tier all --bin-dir target/debug` (opaque-box stealth/REALITY wire hardening suite; `--filter` accepts a single substring)
  - **Sequential Execution for Build/E2E Gates**: Always run `cargo build`, `./scripts/helm-config-check.sh`, `./scripts/interop-curl.sh`, and `run_e2e.py` sequentially against `target/debug` (parallel `cargo` builds replace binaries mid-`execve`, triggering macOS `syspolicyd` Gatekeeper `SIGKILL`/`rc=-9`; never mask `rc=-9` with retries).

---

## 1. Code Integrity & Safety Invariants

- **Strict Zero Unsafe (`unsafe_code = "forbid"`)**:
  - The workspace strictly prohibits `unsafe` code across all crates.
  - Never introduce `unsafe` blocks, `std::mem::transmute`, unchecked pointer dereferences, or foreign functions without explicit workspace-wide policy exemption.

- **Constant-Time Cryptography & Anti-Side-Channel**:
  - All HMAC verification, `short_id` matching, and leaf certificate SHA-256 pin matching in `uk-auth` and `uk-stealth` must execute in constant time (`subtle::ConstantTimeEq`).
  - When an unknown `key_id` is supplied in `uk-auth`, execute a dummy HMAC calculation to maintain constant execution duration and avoid timing leaks.
  - Long-lived secret and derived key material (`StealthPrivateKey`, TLS secrets, credentials) must be wrapped in `zeroize::Zeroizing` so secrets are wiped on drop.

- **Canonical Varint & Bounded Memory Allocation**:
  - Frame headers and payload length prefixes in `uk-proto` must strictly adhere to RFC 9000 §16 canonical Varint encoding (reject non-minimal encodings).
  - Stream and frame readers must read payloads in bounded chunks (e.g. 256 KB `READ_RESERVE_CHUNK`) to prevent memory exhaustion DoS from maliciously inflated headers.
  - **Early Header Bounds Validation**: Frame and stream readers must validate fixed-header fields (`FrameType::try_from`, wire length minimums) *before* decoding variable-length integers (varints) or allocating buffers.
  - **Pre-Allocation Bounds Checking**: Any dynamic wire field with a length prefix (e.g. `key_id`, target domains) must strictly validate length limits *before* calling buffer `reserve()` or allocating memory.

---

## 2. Security & Policy Enforcement Guardrails

- **Secure-by-Default Access Control (`uk-policy`)**:
  - Any `Allow` rule in `PolicyRule` must default to rejecting private/loopback IPs (`private = Some(false)`) unless explicitly configured with `private = true`. The restricted-address classifier must cover the full IPv4 `0.0.0.0/8` "this network" block (Linux routes it to loopback), not only exact `0.0.0.0`.
  - Cloud provider metadata service addresses (AWS/GCP `169.254.169.254`, Alibaba Cloud `100.100.100.200`, Azure WireServer `168.63.129.16`, AWS IPv6 `fd00:ec2::254`) must be permanently rejected before evaluating any user-defined rules.
  - Domain validation must strictly reject IP literal strings (`"127.0.0.1"`, `"::1"`) passed as `Target::Domain` to prevent policy bypass.
  - **Dual-Stack Observability Canonicalization**: Observability endpoint validators must canonicalize IPv4-mapped IPv6 addresses (e.g. `::ffff:0.0.0.0`) and reject all wildcard bindings (`0.0.0.0`, `[::]`).

- **Brute-Force Defense in Depth (`uk-server` rate limiter)**:
  - Per-source failure aggregation (IPv4 address, IPv6 `/64`) must never evict **active bans** when the tracking table saturates.
  - **Escalating Bans**: each repeat ban of the same source must at least double the ban duration (`ban_secs × 2^n` per prior ban), capped at 30 days. Concurrent failures during an active ban must not re-escalate `ban_count`, which survives ban-expiry resets and decays lazily after quiet periods even on small tables (`<= 1024`).
  - **Global Failure Governor** (`auth_rate_limit_global_failures`, default `10 × auth_rate_limit_failures`, `0` disables): a cross-source sliding-window failure count that engages *enhanced mode* — failures count double toward per-source bans and pre-auth admission paths apply their maximal rejection posture. Memory must stay bounded (≤ `GLOBAL_BUCKET_COUNT + 1` time buckets) regardless of window size.
  - Auth replay rejections (`ReplayCache`) and stealth replay rejections (`StealthReplayCache`) are accounted in the distinct `handshake_failures_total{reason="replay"}` bucket, never merged into `reason="auth"` (non-stealth replays also count into the auth failure limiter; stealth replays fail closed into `fallback_dest` without IP bans).

- **Atomic Reload & Config Synchronization**:
  - SIGHUP configuration reloads must atomically swap TLS/QUIC acceptors and authentication state for *new* connections without interrupting or modifying already accepted connection contexts.
  - Any newly added server or client configuration field must stay synchronized across `config.rs`, `ensure_reload_compatible` / `reload_static_limits` (for restart-only settings), Helm configmap allowlists (`deploy/helm/uncrowned-king/templates/{server,client}-configmap.yaml`), and `scripts/helm-config-check.sh`.

---

## 3. Concurrency, Transport & Lifecycle Management

- **Graceful Shutdown & Connection Draining (`uk-server`)**:
  - Server shutdown upon `SIGTERM` or `Ctrl+C` must execute a graceful drain phase: stop accepting new connections, signal downstream clients, and allow active flows a configurable timeout period (default 30s) to terminate cleanly before hard cancellation.
  - Never drop reader/writer tasks instantaneously without draining active flows.
  - **Relay Flow Table Hygiene**: TCP and UDP relay workers must immediately call `remove_flow_slot()` upon target dial or relay failure, never leaving dangling active flow tracking entries.

- **Transport Resilience & Reconnection Discipline (`uk-client`)**:
  - Reconnection logic must implement exponential backoff with randomized jitter. Avoid fixed-interval reconnection loops (e.g. static 250ms) to prevent thundering herd storms against recovering servers.
  - Cache carrier availability: if QUIC/UDP is unreachable or filtered, remember degraded state to avoid repetitive 10-second handshake timeouts.
  - **Socket Leak Prevention**: Multi-address dial loops must immediately close failed or unused candidate sockets before trying next addresses.
  - **Draining Session Exclusion**: Connection pool dispatchers (`first_live_session`) must strictly exclude sessions in `Draining` state, routing new application streams only to active carriers.

- **Carrier Disconnect Target Flow Flushing (`uk-server`)**:
  - When an authenticated carrier disconnects or encounters an unrecoverable transport error, the server must mark target flows half-closed before initiating drain (`target.mark_target_to_client_closed()` and `target.close_client_to_target()`), ensuring all in-flight client payload bytes queued in relay buffers flush cleanly to targets rather than triggering instantaneous drop aborts.

- **QUIC Transport & Stateless Retry Discipline**:
  - QUIC client transport configs must explicitly configure active keep-alive (e.g. 15s) and bounded idle timeout (e.g. 60s) to keep stateful firewall NAT mappings alive on idle connections.
  - Server QUIC listeners must enforce stateless source address validation (`incoming.retry()`) against unvalidated remote addresses before allocating handshake resources or permits.
  - QUIC connection receive window must always be validated to be greater than or equal to stream receive window (`quic_connection_receive_window >= quic_stream_receive_window`).

- **Stealth TLS 1.3 & UK v3 Discipline (`uk-stealth`, `uk-server`, `uk-client`)**:
  - Stealth mode (`[stealth]`, default off) uses a pure-Rust TLS 1.3 1-RTT engine strictly over TCP (combining `[stealth]` with `quic_listen` or `quic://` endpoints is forbidden so unmasked `uk/1` QUIC Initials cannot leak the server IP).
  - **Browser `ClientHello` & HRR Parity**: Plaintext `ClientHello` advertises ALPN `["h2", "http/1.1"]` (never `uk/1`), GREASE, and `X25519MLKEM768` + `X25519` key shares; bare-IP/UDS probes omit SNI (RFC 6066 §3). Chrome matches `HelloChrome_155` (omits `0x0807`, slot-7 GREASE + ML-DSA `0x0904/0905/0906` `sig_algs`, `trust_anchors 0xca34`, GREASE ECH `0xfe0d` with `aead_id = 0x0001` and genuine X25519 `enc`); Firefox matches `HelloFirefox_148` (`SCT 0x0012`, `compress_certificate 0x001b` `[zlib, brotli, zstd]` with bounded decompression, GREASE ECH, `record_size_limit`, `delegated_credentials`, 3rd share `secp256r1`, reused hybrid X25519 key, no `0x0023`/`0x002d`). HRR `ClientHello2` must preserve `CH1.random`/ciphers/extensions and emit at most one CCS. Server negotiates `h2` inside `EncryptedExtensions`.
  - **Hidden Auth & Replay Safety**: `legacy_session_id` seals `(version, flags, timestamp, short_id, reserved)` via AES-128-GCM with full raw `ClientHello` (zeroed `session_id`) as AAD. `short_id` lookups run in constant time (`subtle::ConstantTimeEq`) and bind to `key_id` in UK v3 auth. `StealthReplayCache` initializes from `replay_cache_window_seconds()` at startup and must be monotonically widened via `set_retention` **before** swapping security state on `SIGHUP` so increasing `auth_skew_seconds` never opens a replay window.
  - **Tri-State Pre-Read & Decoupled Fallback Relay**: `try_parse_wire_client_hello` must distinguish `NeedMore | Parsed | FallbackNow` so complete non-stealth/TLS 1.2/`sid_len != 32`/malformed probes fall back immediately, and timeouts/EOF forward all buffered `raw_wire` bytes instead of dropping TCP with zero bytes. Release `pre_auth_guard` before entering fallback relay (bounded by independent `max_fallback_connections`, default 1024, with `SIGTERM` drain, shared bidirectional idle `ActivityClock`, immediate sibling error cancellation, clamped `TokenBucket`, multi-address DNS failover, optional outbound PROXY `xver 0..=2` and UDS `fallback_dest`, and zero IP-based bans / `SO_LINGER=0`). Replays fail closed into `fallback_dest` and increment `stealth_replay_rejects_total` + `handshake_failures_total{reason="replay"}`.
  - **Strict RFC 8446 Record, Alert & Flight Mirroring Invariants**: Enforce `legacy_record_version == 0x0303` (`ProtocolVersion`), reject post-handshake plaintext CCS (`UnexpectedMessage`/`DecodeError`), cap useless records (`MAX_USELESS_RECORDS = 32`), emit encrypted `close_notify` in `StealthStream::poll_shutdown`, and send fatal TLS alerts on post-auth/handshake errors (never on pre-auth fallback). **Immediately after writing `ServerFinished` and before `enable_encrypted_alerts()`, install `server_application_traffic_secret_0` (`write_app`) into `HandshakeIo`** so post-`ServerFinished` alerts never encrypt under handshake keys. All three modes (`own_cert`, `pinned_self_signed`, `reality`) verify `CertificateVerify` before `Finished`; `pinned_self_signed` and `reality` coalesce `ServerHello || CCS || EncryptedFlight` (and `CCS || Client Finished`) and mirror per-`server_names` `FallbackProfile` (`CipherSuite`, `key_share`, `sh_ext_order`, `sent_ccs`, multi-record flight, initial-flight incl. MSS-split & post-`ClientFinished` NSTs, bounded startup probe before `ready = true` with `5s..=6h` backoff, and `connect + CH -> SH` MAD-jittered RTT compensation under an independent RTT deadline).
  - **REALITY Fallback & Spider**: `CertVerifyMode::Reality` must **append** `ca_cert_path` to `webpki_roots::TLS_SERVER_ROOTS` (never replace public roots). On real-CA fallback detection, send profile-matched Chrome/Firefox HTTP/2 `SETTINGS` + `WINDOW_UPDATE` + `SETTINGS ACK`/`PING ACK` + RFC 7541 Huffman HPACK `HEADERS` (`GET <spider_path>`) + `GOAWAY` (or matching `HTTP/1.1` GET), close with encrypted `close_notify` and **zero UK bytes**, and fail closed (`FallbackDetected`).
  - **UK v3 Framing & Anti-Fingerprinting Budget**: UK v3 (`PROTOCOL_REVISION_V3_0`, `EXPORTER-UK-v3`) is client-speaks-first (`[AUTH_RESPONSE, SETTINGS, PADDING]` -> `[AUTH_ACK, SETTINGS, PADDING]`). `StealthStream` must implement `poll_write_vectored` (with safe split read/write `pending_write_waker` coordination) so `uk_proto::write_frame` emits a single TLS record, default `RELAY_BUFFER_SIZE` must remain `<= 16_364` (`MAX_PLAINTEXT_LEN - FrameHeader::MAX_ENCODED_LEN`) to avoid `31–32B` tail records, `FlowShapingState` clamps `Padding` to single-record headroom, and `TCP_OPEN` + empty `TCP_DATA` open-ack coalesce `Padding` when `supports_padding` is negotiated.
  - **`own_cert` Fail-Closed Isolation & Linearizable Lease Concurrency (`security.rs`, `stealth.rs`, `probe.rs`, `fallback.rs`)**:
    - Client `own_cert` mandates non-empty `pinned_cert_sha256` (WebPKI-valid non-pinned fallback runs benign spider + `close_notify` with zero UK bytes; invalid CA/hostname sends a fatal alert). Server `own_cert` mandates non-empty DNS-only `server_names`, decouples identity verification (`CertPublicKeyFingerprint`, Stage-1 `min(verified_at)` TTL) from shaping (`FallbackProfile`), and direct-closes with **0 bytes to `fallback_dest`** (`BlockedUnsafeFallback`) when `Unknown`/`Conflicted`/expired or SNI/endpoint unauthorized. `known_uk_pubkeys` (cap 64) fails closed before publishing a 65th distinct key (never evict history via `remove(0)`).
    - Under `replace_lock`, call `prev.retire()` **before** `current.send_replace(new_gen)`. Run the first non-empty non-blocking `poll_write` (PROXY header + initial `raw_wire`) **inside** `with_valid_lease_with_clock`'s synchronous `RwLock::read` guard (never across `.await`), sampling `clock()` inside that final read lock (incl. retry paths); on `Poll::Pending`, drop the lock and `select!` on writability/revocation/immutable `evidence_deadline`/shutdown, entering `relay_stream_to_fallback_after_prefix` only after `n >= 1` bytes succeed. Gate expiry `/readyz` clears on exact `(generation, epoch, !retired, Unknown)` (`clear_ready_if_generation_epoch_unknown`).
    - Stage-2 shaping shares one `stage2_deadline` and explicitly guards `Instant::now() >= deadline` post-permit, pre-`timeout_at`, and pre-`ClientFinished` (Tokio `Timeout::poll` polls the inner future once before checking an elapsed deadline). Candidate conflict never calls `abort_all()` while `remaining_live_checks > 0`; `LiveVerificationCancelGuard` stays armed on outer cancel/timeout and `JoinError` panic, downgrading to `Unknown`, advancing `last_applied_probe_seq` past a fresh `barrier_seq` to fence stale background probes, and waking zero-backoff independent re-verification.
  - **Anti-Downgrade, SIGHUP Scope & Privacy**: Keep `--require-stealth`, Helm `server.requireStealth`/`client.requireStealth`, `existingFallbackCaSecret`, and `scripts/helm-config-check.sh` synced. Safe `[stealth]` fields (`server_names`, `limit_fallback_upload`, `limit_fallback_download`) hot-reload atomically on `SIGHUP` alongside credentials (`short_id`s), TLS certificates, and policies; structural `[stealth]` fields require a restart. Server `privacy_log` defaults to `true`. Legacy `uk-mask` lives archived under `archive/legacy-mask/`.

---

## 4. Operational Readiness & Deployment Standards

- **Strict File Permissions (`mode & 0o077 == 0`)**:
  - Server strictly enforces that configuration files and private keys have no group or other permissions (e.g. `0600` or `0400`). Certificates are public handshake material and are intentionally exempt from this check.
  - **Kubernetes / Helm Manifests**: ConfigMaps are mounted with `0644` by default; deployment templates must use an `initContainer` to copy and `chmod 0600` configuration files into a shared emptyDir volume before the main container starts.
  - **Zero Plaintext & Fail-Closed Secrets**: Authentication keys and private keys must never be placed in plain `ConfigMap` templates. Always use Kubernetes `Secret` resources, and fail closed in Helm templates if secret values are missing, empty, or placeholders. Credential generation templates must strictly enforce non-empty `key_id` (or `id`) alongside secrets to prevent silent generation of invalid empty identifiers that crash services at startup. CI assertion tests validating template rejection must verify both server and client fail-closed paths and maintain synchronized error pattern substrings.
  - **Downward API IP Binding**: In containerized deployments, unauthenticated metrics and health endpoints must bind to `status.podIP` via Downward API, never wildcards.
  - **Dual-Stack NetworkPolicy Hardening & Syntax Invariants**:
    - When NetworkPolicies are enabled, egress rules must support dual-stack clusters by including both IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) blocks. Both address families must strictly exclude private/loopback/link-local ranges (RFC 1918, `fc00::/7`, `fe80::/10`, `::1/128`, `::ffff:0:0/96`) and cloud metadata endpoints (AWS/GCP `169.254.169.254`, Azure `168.63.129.16`, Alibaba `100.100.100.200`, AWS IPv6 `fd00:ec2::254/128`).
    - **Prohibit Empty Peer Lists (`from: []` / `to: []`)**: An empty or omitted peer list in a rule matches all peers. To permit all peers on specific ports, omit the peer key and declare `ports:` under the rule. For deny-all use no ingress or egress rules for the isolated direction; other policies may still grant access.
    - **Dual-Component NetworkPolicy Parity**: When `networkPolicy.enabled` is true, policy resources must be generated for both Server and Client (when `client.enabled: true`), permitting cluster-internal SOCKS5 ingress, DNS egress, and carrier transport between Client and Server.
  - **GPG-Signed Releases & Version Consistency**: Release commits and git tags must be cryptographically signed (`git commit -S`, `git tag -s`). Version bumps must atomically synchronize root `Cargo.toml`, `Cargo.lock`, `Chart.yaml`, `values.yaml` (both server and client image tags), `deploy/kubernetes/uncrowned-king-server.yaml`, `deploy/kubernetes/uncrowned-king-client.yaml`, and `CHANGELOG.md` (both the release header and the bottom compare links).
  - **Standalone Manifest Parity**: Standalone Kubernetes manifests in `deploy/kubernetes/` must maintain 100% security and deployment parity with the Helm chart, including `PodDisruptionBudget`, dual-stack `NetworkPolicy` (with cloud metadata and RFC 1918 exclusions), non-root security contexts, `automountServiceAccountToken: false`, and guarded optional `ca.crt` staging in `uncrowned-king-client.yaml` so `reality` mode works without a CA Secret entry.

- **Immutable Supply Chain Pinning**:
  - All third-party GitHub Actions in CI/CD release and security workflows (including `taiki-e/install-action` for `cargo audit --file ./Cargo.lock` and `EmbarkStudios/cargo-deny-action`) must be pinned to immutable 40-character commit SHAs with trailing version comments (e.g. `uses: action@<sha> # vX.Y.Z`).
  - Dockerfile base images and deployment manifest `initContainer` images (e.g., config-staging busybox images) must be pinned to immutable `@sha256:` content digests rather than floating tags.

- **Prometheus & Observability Standards**:
  - All metrics exported via the `/metrics` endpoint must strictly follow Prometheus text format conventions (including `# HELP` and `# TYPE` declarations).
  - Internal management and metrics endpoints (`:9090`) must bind to internal cluster networks only and never be exposed on public LoadBalancer services.

---

## 5. Testing & Verification Discipline

- **Deterministic Asynchronous Task Completion**:
  - Asynchronous tests must never rely on fixed short wall-clock sleeps (e.g. `sleep(20ms)`) to await background task completion or `JoinSet` abortion.
  - Always await `join_next()` or drain tasks with an explicit poll-with-timeout loop (`while !tasks.is_empty() { tasks.join_next().await }`) to prevent flaky test failures on loaded CI runners.
- **Non-Vacuous Boundary & E2E Test Hygiene**:
  - Never gate security assertions behind wall-clock conditionals (e.g., `if elapsed < 3.5:`) that silently pass on slow runners; separate timer-driven phases from unconditional zero-leak phases.
  - Synchronize concurrency boundary tests with explicit `watch::channel` barriers (never bare `Notify::notify_waiters()` without state) or coordinator hooks, route all mock socket reads through one wire-byte counter, and wrap spawned E2E processes in RAII `ChildGuard` with deadline-bounded readiness polls.
