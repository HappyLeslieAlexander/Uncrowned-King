# Key and Certificate Management

Operational procedures for the secrets and keys Uncrowned King relies on:
**shared authentication secrets** (per `key_id`), the **server TLS/QUIC
certificate and private key**, and (when `[stealth]` is enabled) the **stealth
X25519 key pair** and per-credential **`short_id`** identifiers. Follow these
for production deployments.

See also: [`threat-model.md`](threat-model.md), whitepaper §16.

## 1. Shared authentication secrets

Clients authenticate to the server with an HMAC challenge-response keyed by a
per-`key_id` shared secret. The server holds the list of credentials; each
client holds one.

### 1.1 Generation

- Use a **cryptographically random** secret of at least 32 bytes of entropy.
  For example: `openssl rand -base64 48` or `head -c 32 /dev/urandom | base64`.
- Assign a stable, non-secret `key_id` per client/tenant (used for log
  correlation and policy grouping — do not reuse across tenants).
- Never commit real secrets. The values in `examples/` are throwaway
  placeholders and must be replaced before any non-local use.

### 1.2 Server credential format

```toml
[[credentials]]
key_id = "tenant-a"
secret = "<long-random-secret>"
status = "active"          # active | disabled | retired
policy_group = "default"   # optional; must be non-empty printable text
# not_before = <unix-seconds>   # optional validity window
# not_after  = <unix-seconds>
```

- `status`: `active` credentials authenticate; `disabled` and `retired` do not.
- `not_before` / `not_after`: optional validity window; outside it the
  credential is inactive even if `active`.
- `key_id` values must be unique.

### 1.3 Storage and permissions

- Files containing secrets (server config, client config) must be readable
  only by the owning user. The process **rejects startup** if a secret- or
  key-bearing file is group/other readable, writable, or executable on Unix.
  Set `chmod 600`. The server rejects a secret made of a single repeated byte,
  and logs a warning when a secret's byte diversity is too low to be plausibly
  random — neither can fire on material generated as prescribed here.
- Prefer delivering secrets via a secrets manager / sealed file with `0600`,
  not baked into images or version control.
- Secrets are zeroized in memory on drop and are never written to logs.

### 1.4 Rotation (zero-downtime)

1. Generate a new secret under a **new `key_id`** (do not overwrite the old
   secret in place).
2. Add the new `[[credentials]]` entry (`status = "active"`) to the server
   config alongside the existing one and `SIGHUP` the server (§3). Both
   credentials now authenticate.
3. Roll clients to the new `key_id`/secret (client config + `SIGHUP` the
   client, or restart).
4. Once all clients use the new credential, set the old entry to
   `status = "retired"` (or remove it) and `SIGHUP` the server.

Rotating by adding-then-retiring avoids a window where any legitimate client is
locked out.

### 1.5 Revocation and incident response

- **Immediate revocation**: set the compromised credential's `status =
  "disabled"` (or delete the entry) and `SIGHUP` the server. New handshakes
  with that key id are rejected at once.
- Existing authenticated sessions are not force-dropped by a credential change;
  to terminate them, restart the server (bounded graceful drain applies).
- Rotate the affected secret (§1.4) and audit logs for the key id
  (`key_id_hex` appears in `auth.success` events).

### 1.6 Stealth TLS 1.3 keys (`[stealth]`)

When the opt-in **stealth TLS 1.3** TCP carrier (`[stealth]`, [`stealth-spec.md`](stealth-spec.md)) is enabled, three additional key/credential surfaces apply (legacy `[masking]` has been superseded and archived under `archive/legacy-mask/`):

- **Long-term X25519 stealth keypair (`stealth.private_key_path` / `stealth.server_public_key`)**:
  - For a whole identity, use `uk-server keygen --bundle-dir /etc/uncrowned-king/identity-v2 --cn uk.example.com` with a fresh directory name under an existing trusted parent. It publishes `stealth.key`, `tls.key`, `tls.crt`, and sensitive `client-material.toml` together by one directory rename. Switch the configuration to the versioned paths in one config replacement, then reload. Keep the previous version until rollout is complete. Legacy multi-path exports require all targets to be new and are not a transaction; discard incomplete exports. Single-file `--out-key` still supports atomic replacement.
  - `stealth.private_key_path` is static per server process: rotating it requires updating clients' `stealth.server_public_key` and restarting (or rolling) `uk-server`.
  - Pass `--require-stealth` to `uk-server` and `uk-client` in production so an accidental config edit or `SIGHUP` removing `[stealth]` never falls back to plaintext `uk/1` ALPN.
- **Per-credential `short_id` & UK v3 binding**:
  - Every `[[credentials]]` entry MUST specify an 8-byte (16-hex) `short_id` when `[stealth]` is active. The server matches `short_id` in constant time inside `ClientHello.legacy_session_id` and enforces constant-time equality between that `short_id`'s credential `key_id` and the UK v3 `AUTH_RESPONSE.key_id`.
  - Setting `status = "disabled"` / `"retired"` or removing the credential + `SIGHUP` immediately revokes both `short_id` stealth admission and `key_id` flow opens.
- **`own_cert` independent keypair & multi-pin zero-downtime rotation**:
  - **Dedicated server keypair & canonical public-key equivalence**: In `own_cert` mode, `cert_path`/`key_path` MUST use a UK-dedicated keypair whose **algorithm-level canonical public key** (`CertPublicKeyFingerprint`, computed by `extract_cert_pubkey_fingerprint` / `extract_cert_canonical_pubkey_sha256` and compared via `is_equivalent_ct`) differs from every resolved `fallback_dest` endpoint across all mandatory non-empty DNS-only `stealth.server_names` targets (RSA `(n, e)` across `rsaEncryption` and `id-RSASSA-PSS`, ECDSA `P-256`/`P-384`/`P-521` compressed/uncompressed normalization, and Ed25519/Ed448 parameterless keys). Never reuse `fallback_dest`'s private key or re-sign a new cert from the same public key.
  - **Authenticated fallback trust & TTL**: `uk-server` authenticates `fallback_dest` via full TLS 1.3 (`CertificateVerify` + constant-time `Server Finished` + WebPKI/`server_names` hostname check). Optionally configure `stealth.fallback_ca_cert_path` (Helm `server.existingFallbackCaSecret` -> `/etc/uncrowned-king/fallback-ca/ca.crt`, overriding `webpki-roots`), `stealth.fallback_pinned_cert_sha256` (offline validation rejects pins matching UK's own leaf cert DER), and `stealth.fallback_verification_ttl_seconds` (default `900`, range `5..=3600`, background re-probe every `(ttl / 3).max(1s)`). Strict RFC 8446 `own_cert` `fallback_dest` servers must present RSA (`rsaEncryption`) or ECDSA P-256/P-384 certificates (matching `HelloChrome_155`).
  - **Fail-closed zero forwarding, linearizable first-write fallback gate, intra-generation `Conflicted` latch, and fail-closed quarantined prior UK keys**: Startup `Conflicted` exits immediately; startup/runtime `Unknown`, runtime `Conflicted`, expired TTL, and probes without a complete TLS `ClientHello` matching `server_names` hold `/readyz = 503` and close immediately with **0 bytes forwarded** (`BlockedUnsafeFallback`, `uncrowned_king_server_stealth_own_cert_blocked_connections_total`). In-flight authorized fallback connections carry an `OwnCertFallbackLease` bound to `(generation, non-resurrectable lease_version, verified_endpoints, expected_uk_pubkey, sni, immutable evidence_deadline)` that races TCP/UDS dialing against revocation/retirement/expiry and executes the first non-blocking upstream `poll_write` (including any PROXY v1/v2 header and `raw_wire`) **inside** the synchronous status read guard — sampling `Instant::now()` inside the final read lock right before `poll_write`, releasing immediately on `Poll::Pending`, and re-verifying before every retry. Generation replacement retires the superseded generation **before** publishing the new generation (so once any reader observes the new generation, no un-started old lease can succeed its first write), and TTL-expiry `/readyz = 503` clears require an exact `(generation, expired_epoch, Unknown)` match under `replace_lock` so delayed expiry notifications can never clobber a same-generation independent re-verification or a newer healthy generation. Once an active generation enters `Conflicted` (`uncrowned_king_server_stealth_own_cert_spki_conflicts_total`), it stays **latched for that generation** even if `fallback_dest` later rotates away. `uk-server` also maintains a **fail-closed** in-process quarantine set of every UK public key active since process start (`known_uk_pubkeys`, capacity 64 distinct keys, never evicting older keys): reloading to a new UK keypair `C` is **still refused** (and background re-probing latches `Conflicted`) whenever `fallback_dest` proves possession of any quarantined prior UK key `A`, and once all 64 slots are occupied, introducing a 65th distinct UK key is refused **before** publishing a new generation (leaving the active generation, quarantine history, and `/readyz` unchanged; reloads keeping or rolling back to an already-recorded key consume zero slots).
  - **Client trust boundary (critical)**: `stealth.pinned_cert_sha256` is **mandatory and non-empty** in both `own_cert` and `pinned_self_signed` modes. Pin **only** UK's dedicated leaf certificate(s). **NEVER** add `fallback_dest`'s leaf certificate to `pinned_cert_sha256` — server-side checks cannot protect against an operator misconfiguring the client pin list to trust the fallback site.
  - **Routine zero-downtime multi-pin rotation** (`own_cert` / `pinned_self_signed`, when **no** key collision has occurred and `fallback_dest` holds an independent keypair `B`):
    1. Generate a brand-new UK leaf keypair and certificate `C` (canonical public key distinct from `fallback_dest`'s `B`).
    2. Add `C`'s leaf SHA-256 fingerprint alongside the existing pin `A` (`[A, C]`) in `client.config.stealth.pinned_cert_sha256` and `SIGHUP` (or roll) clients.
    3. Install UK certificate/key `C` on the server and `SIGHUP` `uk-server` (two-phase reload runs fast Stage 1 streaming `JoinSet::join_next()` verification across all resolved endpoints × `(candidate ∪ active) server_names` without waiting for NST/RTT shaping, preserves unfinished live conflict checks even if a candidate target conflicts first — and conservatively isolates the live generation to `Unknown` pending fresh independent background verification if outer timeout/cancellation or a live worker panic leaves live checks unfinished after a candidate conflict — constrains batch TTL by the earliest per-target `verified_at`, skips expired Stage 2 shaping tasks with zero I/O after permit acquisition, and commits conditionally via `commit_own_cert_reload` retiring the old generation before publishing the new generation; verify `server.config.reload_success` and `/readyz = 200`).
    4. Once all clients are on the new rotation window, remove the old pin `A` from `pinned_cert_sha256` and `SIGHUP`/roll clients.
  - **Incident recovery after an `own_cert` `Conflicted` event & restart / multi-replica preconditions** (different from routine rotation!):
    1. **Do NOT leave the collided key `A` on `fallback_dest`** while attempting to rotate UK to `C` — if clients still carry overlapping leaf DER pins `[A1, C]` and `fallback_dest` still serves exact leaf DER `A1` with its private key, any fallback would match client pin `A1` (a re-signed leaf `A2` reusing `A1`'s keypair still triggers server-side canonical-pubkey quarantine even though `A2`'s leaf DER differs from `A1`). `uk-server` enforces this in-process by refusing `SIGHUP` recovery to `C` while `fallback_dest` proves possession of any quarantined prior UK key `A`.
    2. **First**, replace `fallback_dest`'s certificate and private key across every backend instance with a freshly generated, independent keypair `B` (never reused from UK).
    3. **Flush the collided pin `A` from all clients**: replace `[A1, ...]` with only the new UK leaf pin `[C]` in `client.config.stealth.pinned_cert_sha256` across all clients (do **not** retain the collided pin `A1` in client trust stores).
    4. **Then** install UK's fresh independent keypair `C` and `SIGHUP` all `uk-server` replicas. **Restart & rolling multi-replica preconditions**: in-process `known_uk_pubkeys` quarantine is strictly per-process and does **not** persist across restarts or synchronize across replicas (so a newly started replica has no memory of keys retired before its start, and when an existing process hits its 64-distinct-key quarantine capacity it requires a restart to introduce a 65th distinct key). Always complete steps 2 and 3 across **all** fallback backends and **all** active clients before restarting or rolling out fresh `uk-server` replicas. Verify `server.config.reload_success` and `/readyz = 200` on every replica.
- **Long-term X25519 stealth private key compromise (incident response)**:
  - **Blast radius**: Disclosing `stealth.private_key_path` enables an observer holding recorded `ClientHello`s to decrypt the sealed `legacy_session_id` payload (`short_id` and client timestamp) for metadata correlation, and to pass `ClientHello` stealth admission if paired with an active MITM or compromised credential. **Forward secrecy for session payloads is preserved**: TLS 1.3 data traffic uses fresh per-connection ephemeral `X25519` / `X25519MLKEM768` key shares, so recorded or future session payloads cannot be decrypted from `stealth.private_key_path` alone.
  - **Remediation**:
    1. Generate a fresh X25519 keypair (`uk-server keygen`) and distribute the new `server_public_key` to clients.
    2. Restart / rolling-restart `uk-server` with the new `stealth.key` (`stealth.private_key_path` is restart-required).
    3. Rotate affected `short_id`s and shared `secret`s via `SIGHUP` (§1.4) if credential metadata correlation is unacceptable.

## 2. Server TLS/QUIC certificate and key

When `[stealth]` is disabled, both carriers (TLS/TCP and QUIC) share one certificate and private key and the `uk/1` ALPN. When `[stealth]` is enabled, QUIC is forbidden (`quic_listen` must be unset/empty) and certificate handling follows `stealth.mode`: `own_cert` requires a CA-issued UK-dedicated keypair whose canonical public key is distinct from `fallback_dest` (authenticated against `webpki-roots` or `fallback_ca_cert_path` plus optional `fallback_pinned_cert_sha256`), `pinned_self_signed` uses a static self-signed certificate pinned on clients, and `reality` omits `cert_path`/`key_path` entirely (generating ephemeral per-connection Ed25519 certificates bound via `HMAC-SHA512`). TLS 1.3 is required in all modes.

### 2.1 Generation

- In production use a certificate from your CA / ACME provider for the server
  name clients will verify. The `examples/` self-signed recipe is for local
  development only.
- The private key file must be `0600` and owned by the service user; the
  process enforces this on startup and reload.

### 2.2 Client trust

- Clients validate the server certificate against `ca_cert_path`. Distribute
  the CA (or the pinned self-signed cert) to clients out of band.

### 2.3 Rotation (SIGHUP, zero-downtime)

1. Install the new certificate and key at the configured paths (write the new
   key, then the new cert; or rotate both atomically).
2. `SIGHUP` the server (§3). The reload **builds the new crypto material first
   and only swaps it in if it is valid**, so a bad cert/key pair fails the
   reload and leaves the running identity untouched.
3. **New** connections use the rotated identity; **existing** connections keep
   the identity they were accepted with, so in-flight sessions are not dropped.

A certificate present without its matching key (or vice versa) is rejected;
the previous identity keeps serving.

## 3. Applying changes: SIGHUP reload vs restart

On Unix, `SIGHUP` triggers an **atomic** reload of security-relevant
configuration on both the server and the client.

- **Server SIGHUP reloads**: `cert_path`/`key_path` (in `own_cert`, gated by
  two-phase async canonical-pubkey and TLS 1.3 WebPKI/pin verification across
  all resolved `fallback_dest` endpoints × `(candidate ∪ active) server_names`),
  credentials (including `short_id`s), policy, `auth_skew_seconds` (widening
  `StealthReplayCache` retention monotonically before swap), and `[stealth]`
  fields `server_names`, `fallback_ca_cert_path`, `fallback_pinned_cert_sha256`,
  `limit_fallback_upload`, and `limit_fallback_download`.
  The reload is all-or-nothing; on any validation error (including removing
  `[stealth]` when started with `--require-stealth`) the previous
  configuration keeps running and the failure is recorded
  (`server.config.reload_failure`, reload-failure metric). In `own_cert` mode,
  probes consume `JoinSet::join_next()` incrementally so if any `(endpoint, sni)`
  collides with the **currently active** UK canonical public key, the server
  immediately latches intra-generation `Conflicted` on the live generation
  (even before slow targets or `RELOAD_TIMEOUT` complete), revokes readiness
  (`/readyz = 503` for the active generation only), increments
  `uncrowned_king_server_stealth_own_cert_spki_conflicts_total`, and blocks all forwarding
  (`BlockedUnsafeFallback`) while refusing same-key `SIGHUP` recovery; if an
  outer `RELOAD_TIMEOUT`, cancellation, or abnormal live-worker exit (panic)
  leaves live checks unfinished after a candidate conflict was observed,
  `uk-server` conservatively isolates the live generation to `Unknown`
  (`/readyz = 503`), fences stale in-flight background probes, and requires a
  fresh independent background verification cycle before readiness can resume.
  `commit_own_cert_reload` also checks generation/epoch preconditions and
  fail-closed quarantine capacity and retires the previous generation before
  publishing the new generation so stale, raced, or over-capacity reloads never
  overwrite active state.
- **Client SIGHUP reloads**: server endpoints, `ca_cert_path`, `key_id`,
  `secret`, all `[stealth]` fields (`mode`, `fingerprint`, `server_public_key`,
  `short_id`, `pinned_cert_sha256`, `spider_path`), and relay/handshake timeouts
  and buffer limits. Existing flows continue; new flows use the new
  configuration. If the client was started with `--require-stealth`, a `SIGHUP`
  candidate config that removes `[stealth]` is rejected (`client.config.reload_require_stealth_rejected`).
- **Requires a restart** (not reloadable):
  - Server: listener addresses (`listen`, `quic_listen`, `observability_listen`),
    `privacy_log`, `[limits]` resource/timeout values, and structural `[stealth]`
    fields (adding/removing `[stealth]`, `mode`, `private_key_path`,
    `fallback_dest`, `fallback_sni`, `fallback_connect_timeout_seconds`,
    `fallback_idle_timeout_seconds`, `fallback_verification_ttl_seconds`,
    `replay_capacity`, `xver`, `max_fallback_connections`).
  - Client: `socks_handshake_timeout_seconds`, `shutdown_timeout_seconds`,
    `max_socks_connections`, `observability_listen`, `keep_health_session`.

Verify a reload succeeded via the `server.config.reload_success` log event and
the security-generation / reload-success metrics before retiring old material.

**Kubernetes caveat**: the shipped manifest
([`deploy/kubernetes/uncrowned-king-server.yaml`](../deploy/kubernetes/uncrowned-king-server.yaml))
and the Helm chart stage the Secret and policy ConfigMap into an `emptyDir` via
an initContainer, because a directly mounted Secret can never satisfy the
`0600` permission check. Copies are made at pod start, so an edited
Secret/ConfigMap does **not** reach a running pod and SIGHUP cannot pick it up.
Roll the Deployment instead:
`kubectl rollout restart deployment/uncrowned-king-server`.

The Helm chart adds checksums for chart-managed config/credentials and a
best-effort `lookup` checksum for `existingTlsSecret`, `existingStealthKeySecret`,
`existingFallbackCaSecret` (staged `0600` to `/etc/uncrowned-king/fallback-ca/ca.crt`),
and `existingSecret` (and the client's `existingCaSecret`), so a `helm upgrade`
that observes changed Secret content rolls the pod. Enable `server.requireStealth: true`
and `client.requireStealth: true` to inject `--require-stealth` and fail Helm
renders if `config.stealth` is omitted. A Secret edited directly with `kubectl`
does not change the Helm release; still run `kubectl rollout restart` after
rotating it.

## 4. Checklist

- [ ] Secrets ≥ 32 bytes entropy, unique `key_id` per client.
- [ ] Config and key files are `0600`, owned by the service user.
- [ ] No real secrets in version control or images.
- [ ] Rotation uses add-new → roll clients → retire-old.
- [ ] Revocation sets `status = "disabled"` (or removes) + `SIGHUP`.
- [ ] Production certificate from a real CA; CA distributed to clients.
- [ ] Reload success confirmed via logs/metrics before retiring old material.
- [ ] If `[stealth]` is enabled: `stealth.private_key_path` is `0600`, every credential has a unique 16-hex `short_id`, `--require-stealth` (or Helm `server.requireStealth` / `client.requireStealth`) is enabled in production, `own_cert` configures mandatory non-empty DNS-only `stealth.server_names`, uses a UK-dedicated keypair distinct from `fallback_dest` (with `fallback_ca_cert_path` / `server.existingFallbackCaSecret` if `fallback_dest` uses a private CA, RSA or ECDSA P-256/P-384 certs on `fallback_dest`, and UK-only `pinned_cert_sha256` pins), and multi-replica deployments account for per-Pod `StealthReplayCache` scope (`replicaCount = 1`, per-replica `stealth.key`, or L4 source-IP affinity).
