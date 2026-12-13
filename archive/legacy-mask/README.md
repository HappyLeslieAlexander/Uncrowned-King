# Legacy Transport Masking Archive (`uk-mask`, v2.x)

This directory preserves the v2.x below-TLS / below-QUIC stream masking implementation (`uk-mask`, server masking admission `uk-server-masking.rs`, `masking_e2e.rs`, and its specifications) for historical and research reference.

## Why Archived

Starting with Uncrowned King v3.0, below-TLS full-stream ChaCha20 masking is superseded by **`crates/uk-stealth`** (browser-fingerprinted TLS 1.3 `ClientHello` with X25519 hidden authentication, RFC 8446 §5.4 handshake flight length alignment, and transparent TCP fallback to a real HTTPS site):

1. **Fully-encrypted traffic exemption classifiers (GFW Nov 2021+ / USENIX Security '23)** block high-entropy TCP connections that do not start with an exempt protocol header (TLS/HTTP/SSH) within the very first packet. A raw ChaCha20 prelude + masked TLS stream violates all six exemption rules (`Ex1–Ex6`) immediately.
2. **Active probing & TCP RST fingerprinting**: Silent drain + `SO_LINGER=0` (`RST`) distinguishes a masked port from genuine HTTPS servers on port 443. `uk-stealth` instead relays unauthenticated, replayed, expired, or non-TLS probes byte-for-byte to a genuine `fallback_dest` HTTPS server.
3. **Browser JA3/JA4 & ALPN compliance**: `uk-stealth` presents standard Chrome/Firefox `ClientHello` fingerprints with plaintext ALPN `["h2", "http/1.1"]`, eliminating the `uk/1` plaintext ALPN signature.

This crate is intentionally excluded from the root Cargo workspace (`exclude = ["archive/legacy-mask/uk-mask"]`) and is not compiled or linked into v3.0 binaries.
