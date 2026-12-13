#![no_main]

//! Fuzzes untrusted stealth TLS 1.3 parsers:
//! - Tri-state wire `ClientHello` pre-read (`try_parse_wire_client_hello`),
//!   `extract_tls_client_hello_sni`, and `parse_client_hello_handshake`
//! - X.509 / DER certificate extractors & validators
//!   (`extract_ed25519_cert_pubkey_and_signature`, `extract_cert_pubkey_fingerprint`,
//!   `extract_cert_spki_sha256`, `extract_cert_canonical_pubkey_sha256`,
//!   `validate_leaf_cert_tls13_pubkey_algorithm`, `verify_server_certificate`,
//!   `verify_certificate_verify`)
//! - Hidden auth payload / `ShortId` / `CertSha256` / UDS fallback path parsers
//! - TLS 1.3 record framing (`HandshakeIo::read_record`)
//! - Stateful TLS 1.3 server mock (`MockTls13ServerStream`) that intercepts
//!   `connect_stealth_tls`'s live `ClientHello`, performs real X25519 ECDH,
//!   derives `HandshakeSecrets`, and encrypts fuzzer-mutated handshake flights
//!   with `RecordCipher::encrypt_record` so downstream encrypted parsers
//!   (`parse_server_hello`/HRR, `parse_encrypted_extensions_strict`,
//!   `parse_certificate_body`, RFC 8879 `decompress_certificate_body` across
//!   zlib/brotli/zstd + 1 MiB Brotli memory bound, and `parse_certificate_verify`)
//!   are genuinely reached on every run.

use std::io;
use std::pin::Pin;
use std::sync::LazyLock;
use std::task::{Context, Poll};

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use rustls_pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uk_stealth::{
    auth::find_short_id_ct,
    client_hello::{
        extract_tls_client_hello_sni, parse_client_hello_handshake, try_parse_wire_client_hello,
        ClientHelloReadStatus, ParsedClientHello, GROUP_X25519,
    },
    connect_stealth_tls,
    fallback::parse_unix_fallback_path,
    key_schedule::{CipherSuite, HandshakeSecrets, Transcript},
    reality_cert::{
        extract_cert_canonical_pubkey_sha256, extract_cert_pubkey_fingerprint,
        extract_cert_spki_sha256, extract_ed25519_cert_pubkey_and_signature,
        generate_self_signed_ed25519_cert, GeneratedSelfSignedCert,
    },
    record::{HandshakeIo, RecordCipher, CT_HANDSHAKE, MAX_PLAINTEXT_LEN},
    verifier::{
        validate_leaf_cert_tls13_pubkey_algorithm, verify_certificate_verify,
        verify_server_certificate,
    },
    AuthPayload, CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
    StealthPrivateKey, StealthPublicKey,
};

const HS_SERVER_HELLO: u8 = 2;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_COMPRESSED_CERTIFICATE: u8 = 25;

const CERT_COMP_ZLIB: u16 = 0x0001;
const CERT_COMP_BROTLI: u16 = 0x0002;
const CERT_COMP_ZSTD: u16 = 0x0003;
const MAX_CERT_UNCOMPRESSED_LEN: usize = 256 * 1024;
const MAX_FUZZ_HANDSHAKE_BODY: usize = 32 * 1024;

const FAKE_CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
const HRR_MAGIC_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Fixed X25519 server keypair used by `MockTls13ServerStream` for real ECDH.
static MOCK_SERVER_X25519: LazyLock<(StealthPrivateKey, [u8; 32])> = LazyLock::new(|| {
    let sk = StealthPrivateKey::from_bytes([0x42; 32]).expect("fixed X25519 private key is valid");
    let pk = *sk.public_key().expect("public key derives").as_bytes();
    (sk, pk)
});

/// Fixed valid self-signed Ed25519 leaf certificate whose SHA-256 is pinned in
/// Mode 5 so `connect_stealth_tls` passes certificate verification and reaches
/// `parse_certificate_verify` / `verify_certificate_verify`.
static MOCK_PINNED_CERT: LazyLock<GeneratedSelfSignedCert> = LazyLock::new(|| {
    generate_self_signed_ed25519_cert("example.com").expect("fixed self-signed Ed25519 cert builds")
});

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("fuzz tokio runtime builds")
});

/// Simple raw-bytes stream for exercising `HandshakeIo::read_record`.
struct RawChunkStream<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> RawChunkStream<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl AsyncRead for RawChunkStream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let chunk = 1 + (self.data[self.pos] as usize % 64);
        let end = (self.pos + chunk)
            .min(self.data.len())
            .min(self.pos + buf.remaining());
        let n = end - self.pos;
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RawChunkStream<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn build_handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn wrap_plaintext_tls_records(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in payload.chunks(MAX_PLAINTEXT_LEN) {
        let len = chunk.len() as u16;
        out.push(content_type);
        out.extend_from_slice(&[0x03, 0x03]);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn encrypt_handshake_flight(cipher: &mut RecordCipher, hs_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in hs_bytes.chunks(MAX_PLAINTEXT_LEN) {
        if let Ok(rec) = cipher.encrypt_record(CT_HANDSHAKE, chunk, 0) {
            out.extend_from_slice(&rec);
        }
    }
    out
}

fn build_valid_server_hello(
    session_id: &[u8; 32],
    suite: CipherSuite,
    server_x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // server random (distinct from HRR magic)
    body.extend_from_slice(&[0x55; 32]);
    // legacy_session_id_echo (32 bytes matching ClientHello)
    body.push(32);
    body.extend_from_slice(session_id);
    // cipher_suite + legacy_compression_method
    body.extend_from_slice(&(suite as u16).to_be_bytes());
    body.push(0x00);

    // Extensions: supported_versions (0x002b) + key_share (0x0033, X25519)
    let mut exts = Vec::with_capacity(46);
    exts.extend_from_slice(&0x002b_u16.to_be_bytes());
    exts.extend_from_slice(&2_u16.to_be_bytes());
    exts.extend_from_slice(&[0x03, 0x04]);

    exts.extend_from_slice(&0x0033_u16.to_be_bytes());
    exts.extend_from_slice(&36_u16.to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
    exts.extend_from_slice(&32_u16.to_be_bytes());
    exts.extend_from_slice(server_x25519_pub);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    build_handshake_msg(HS_SERVER_HELLO, &body)
}

fn build_valid_ee_h2() -> Vec<u8> {
    // EncryptedExtensions body: total_ext_len(9) || ALPN(0x0010, len=5, list=3, "h2")
    let body = [
        0x00, 0x09, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
    ];
    build_handshake_msg(HS_ENCRYPTED_EXTENSIONS, &body)
}

fn build_valid_pinned_cert_msg() -> Vec<u8> {
    let cert_der = MOCK_PINNED_CERT.cert_der.as_ref();
    let entry_len = 3 + cert_der.len() + 2;
    let mut body = Vec::with_capacity(4 + entry_len);
    // certificate_request_context = empty
    body.push(0x00);
    // certificate_list length (u24)
    body.push(((entry_len >> 16) & 0xff) as u8);
    body.push(((entry_len >> 8) & 0xff) as u8);
    body.push((entry_len & 0xff) as u8);
    // cert_data length (u24) + cert_data + empty extensions (u16 = 0)
    let clen = cert_der.len();
    body.push(((clen >> 16) & 0xff) as u8);
    body.push(((clen >> 8) & 0xff) as u8);
    body.push((clen & 0xff) as u8);
    body.extend_from_slice(cert_der);
    body.extend_from_slice(&[0x00, 0x00]);
    build_handshake_msg(HS_CERTIFICATE, &body)
}

fn build_structured_compressed_cert_msg(profile: FingerprintProfile, payload: &[u8]) -> Vec<u8> {
    if payload.len() < 4 {
        return build_handshake_msg(HS_COMPRESSED_CERTIFICATE, payload);
    }
    let alg = match profile {
        FingerprintProfile::Chrome => {
            if (payload[0] & 3) == 0 {
                u16::from_be_bytes([0x00, payload[0]])
            } else {
                CERT_COMP_BROTLI
            }
        }
        FingerprintProfile::Firefox => match payload[0] % 4 {
            0 => CERT_COMP_ZLIB,
            1 => CERT_COMP_BROTLI,
            2 => CERT_COMP_ZSTD,
            _ => u16::from_be_bytes([payload[0], payload[1]]),
        },
    };
    let raw_uncomp = ((usize::from(payload[1])) << 16)
        | ((usize::from(payload[2])) << 8)
        | usize::from(payload[3]);
    let uncompressed_len = if (payload[0] & 0x10) == 0 {
        (raw_uncomp % MAX_CERT_UNCOMPRESSED_LEN) + 1
    } else {
        raw_uncomp
    };
    let compressed = &payload[4..payload.len().min(4 + MAX_FUZZ_HANDSHAKE_BODY)];
    let compressed_len = compressed.len();

    let mut body = Vec::with_capacity(8 + compressed_len);
    body.extend_from_slice(&alg.to_be_bytes());
    body.push(((uncompressed_len >> 16) & 0xff) as u8);
    body.push(((uncompressed_len >> 8) & 0xff) as u8);
    body.push((uncompressed_len & 0xff) as u8);
    body.push(((compressed_len >> 16) & 0xff) as u8);
    body.push(((compressed_len >> 8) & 0xff) as u8);
    body.push((compressed_len & 0xff) as u8);
    body.extend_from_slice(compressed);
    build_handshake_msg(HS_COMPRESSED_CERTIFICATE, &body)
}

const EXT_COOKIE: u16 = 0x002c;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

fn build_valid_cookie_hrr(
    session_id: &[u8; 32],
    suite: CipherSuite,
    cookie: &[u8],
    ech_confirmation: Option<[u8; 8]>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(96 + cookie.len());
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // RFC 8446 §4.1.3 HelloRetryRequest magic random
    body.extend_from_slice(&HRR_MAGIC_RANDOM);
    // legacy_session_id_echo (32 bytes matching ClientHello1)
    body.push(32);
    body.extend_from_slice(session_id);
    // cipher_suite + legacy_compression_method
    body.extend_from_slice(&(suite as u16).to_be_bytes());
    body.push(0x00);

    // Extensions: supported_versions (0x002b) + cookie (0x002c) [+ optional 8B ECH HRR (0xfe0d)]
    let mut exts = Vec::with_capacity(24 + cookie.len());
    exts.extend_from_slice(&0x002b_u16.to_be_bytes());
    exts.extend_from_slice(&2_u16.to_be_bytes());
    exts.extend_from_slice(&[0x03, 0x04]);

    let cookie_ext_len = (2 + cookie.len()) as u16;
    exts.extend_from_slice(&EXT_COOKIE.to_be_bytes());
    exts.extend_from_slice(&cookie_ext_len.to_be_bytes());
    exts.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
    exts.extend_from_slice(cookie);

    if let Some(ech_bytes) = ech_confirmation {
        exts.extend_from_slice(&EXT_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
        exts.extend_from_slice(&8_u16.to_be_bytes());
        exts.extend_from_slice(&ech_bytes);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    build_handshake_msg(HS_SERVER_HELLO, &body)
}

fn build_encrypted_flight_body(
    flight_mode: u8,
    profile: FingerprintProfile,
    payload: &[u8],
) -> Vec<u8> {
    let bounded = &payload[..payload.len().min(MAX_FUZZ_HANDSHAKE_BODY)];
    let mut encrypted_hs_stream = Vec::new();
    match flight_mode {
        // Mode 1: Fuzzed EncryptedExtensions (hits `parse_encrypted_extensions_strict`).
        1 => {
            encrypted_hs_stream
                .extend_from_slice(&build_handshake_msg(HS_ENCRYPTED_EXTENSIONS, bounded));
        }
        // Mode 2: Valid EE(h2) + fuzzed Certificate (hits `parse_certificate_body`).
        2 => {
            encrypted_hs_stream.extend_from_slice(&build_valid_ee_h2());
            encrypted_hs_stream.extend_from_slice(&build_handshake_msg(HS_CERTIFICATE, bounded));
        }
        // Mode 3: Valid EE(h2) + structured CompressedCertificate
        // (hits Chrome Brotli + Firefox zlib/brotli/zstd decompressors & 1 MiB cap).
        3 => {
            encrypted_hs_stream.extend_from_slice(&build_valid_ee_h2());
            encrypted_hs_stream
                .extend_from_slice(&build_structured_compressed_cert_msg(profile, payload));
        }
        // Mode 4: Valid EE(h2) + raw-body CompressedCertificate.
        4 => {
            encrypted_hs_stream.extend_from_slice(&build_valid_ee_h2());
            encrypted_hs_stream
                .extend_from_slice(&build_handshake_msg(HS_COMPRESSED_CERTIFICATE, bounded));
        }
        // Mode 5: Valid EE(h2) + valid pinned Ed25519 Certificate + fuzzed
        // CertificateVerify (passes cert check and hits `parse_certificate_verify`
        // + `verify_certificate_verify_with_alert`).
        _ => {
            encrypted_hs_stream.extend_from_slice(&build_valid_ee_h2());
            encrypted_hs_stream.extend_from_slice(&build_valid_pinned_cert_msg());
            encrypted_hs_stream
                .extend_from_slice(&build_handshake_msg(HS_CERTIFICATE_VERIFY, bounded));
        }
    }
    encrypted_hs_stream
}

enum MockServerPhase {
    AwaitCh1,
    /// Waiting for `CCS || ClientHello2` after Mode 0 emitted a fuzzed HRR.
    AwaitCh2Raw,
    /// Waiting for `CCS || ClientHello2` after Mode 6 emitted a valid cookie HRR.
    AwaitCh2Hrr {
        suite: CipherSuite,
        transcript: Transcript,
        flight_mode: u8,
    },
    Done,
}

/// Stateful mock TLS 1.3 server stream that intercepts the client's real
/// `ClientHello` (and post-HRR `ClientHello2`), performs X25519 ECDH + TLS 1.3
/// key schedule derivation (including RFC 8446 §4.4.1 `message_hash`), and
/// emits authentic encrypted handshake records carrying fuzzer-controlled
/// downstream handshake messages.
struct MockTls13ServerStream<'a> {
    ctrl: u8,
    profile: FingerprintProfile,
    payload: &'a [u8],
    client_buf: Vec<u8>,
    phase: MockServerPhase,
    server_out: Vec<u8>,
    read_pos: usize,
}

impl<'a> MockTls13ServerStream<'a> {
    fn new(ctrl: u8, profile: FingerprintProfile, payload: &'a [u8]) -> Self {
        Self {
            ctrl,
            profile,
            payload,
            client_buf: Vec::new(),
            phase: MockServerPhase::AwaitCh1,
            server_out: Vec::new(),
            read_pos: 0,
        }
    }

    fn on_client_bytes(&mut self) {
        match std::mem::replace(&mut self.phase, MockServerPhase::Done) {
            MockServerPhase::AwaitCh1 => self.handle_ch1(),
            MockServerPhase::AwaitCh2Raw => self.handle_ch2_raw(),
            MockServerPhase::AwaitCh2Hrr {
                suite,
                transcript,
                flight_mode,
            } => self.handle_ch2_hrr(suite, transcript, flight_mode),
            MockServerPhase::Done => {}
        }
    }

    fn handle_ch1(&mut self) {
        let ch = match try_parse_wire_client_hello(&self.client_buf) {
            ClientHelloReadStatus::Parsed(ch, _) => ch,
            ClientHelloReadStatus::NeedMore => {
                self.phase = MockServerPhase::AwaitCh1;
                return;
            }
            ClientHelloReadStatus::FallbackNow => return,
        };
        self.client_buf.clear();

        let mode = self.ctrl % 7;
        // Mode 0: Plaintext ServerHello / HelloRetryRequest fuzzing with
        // captured `session_id` echoed so `parse_server_hello` and HRR logic
        // are exercised instead of bailing on `session_id_echo` mismatch.
        if mode == 0 {
            let is_hrr = (self.ctrl & 0x80) != 0;
            if self.payload.len() >= 38 {
                let mut sh_body = Vec::with_capacity(self.payload.len() + 35);
                sh_body.extend_from_slice(&[0x03, 0x03]);
                if is_hrr {
                    sh_body.extend_from_slice(&HRR_MAGIC_RANDOM);
                } else {
                    sh_body.extend_from_slice(&self.payload[..32]);
                }
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                let tail = &self.payload[32..self.payload.len().min(32 + MAX_FUZZ_HANDSHAKE_BODY)];
                sh_body.extend_from_slice(tail);
                let sh_msg = build_handshake_msg(HS_SERVER_HELLO, &sh_body);
                self.server_out
                    .extend_from_slice(&wrap_plaintext_tls_records(CT_HANDSHAKE, &sh_msg));
                if is_hrr {
                    // Keep listening so a fuzzed HRR accepted by the client
                    // proceeds to `ClientHello2 -> ServerHello2`.
                    self.phase = MockServerPhase::AwaitCh2Raw;
                }
            } else {
                self.server_out.extend_from_slice(self.payload);
            }
            return;
        }

        let suite = match (self.ctrl >> 5) % 3 {
            0 => CipherSuite::TlsAes128GcmSha256,
            1 => CipherSuite::TlsAes256GcmSha384,
            _ => CipherSuite::TlsChaCha20Poly1305Sha256,
        };

        // Mode 6: Valid cookie-based HelloRetryRequest (+ optional RFC 9849 8B
        // ECH HRR confirmation), then wait for `CCS || ClientHello2` to drive
        // full post-HRR `ServerHello2` + encrypted downstream handshake parsing.
        if mode == 6 {
            let cookie_len = self.payload.first().map_or(8, |b| 1 + (*b as usize % 24));
            let mut cookie = vec![0x5a_u8; cookie_len];
            let copy_n = self.payload.len().min(cookie_len);
            cookie[..copy_n].copy_from_slice(&self.payload[..copy_n]);
            let ech_confirmation = if (self.ctrl & 0x80) != 0 {
                let mut ech = [0x42_u8; 8];
                let n = self.payload.len().min(8);
                ech[..n].copy_from_slice(&self.payload[..n]);
                Some(ech)
            } else {
                None
            };
            let hrr_msg = build_valid_cookie_hrr(&ch.session_id, suite, &cookie, ech_confirmation);
            let mut transcript = Transcript::new(suite);
            transcript.update(&ch.handshake_msg);
            transcript.replace_with_message_hash();
            transcript.update(&hrr_msg);

            self.server_out
                .extend_from_slice(&wrap_plaintext_tls_records(CT_HANDSHAKE, &hrr_msg));
            self.server_out.extend_from_slice(&FAKE_CCS_RECORD);
            self.phase = MockServerPhase::AwaitCh2Hrr {
                suite,
                transcript,
                flight_mode: 1 + ((self.ctrl >> 4) % 5),
            };
            return;
        }

        // Modes 1..=5: Direct 1-RTT real X25519 ECDH + valid ServerHello + encrypted flight.
        let mut transcript = Transcript::new(suite);
        transcript.update(&ch.handshake_msg);
        self.emit_server_hello_and_encrypted_flight(&ch, suite, transcript, mode, true);
    }

    fn strip_optional_ccs_and_parse_ch2(&mut self) -> ClientHelloReadStatus {
        // RFC 8446 §D.4: `connect_stealth_tls` prepends a 6-byte fake CCS record
        // before `ClientHello2` on HRR. Wait until at least 6 bytes arrive if the
        // prefix matches CCS so we never misparse a split CCS record.
        if self.client_buf.len() < FAKE_CCS_RECORD.len()
            && FAKE_CCS_RECORD.starts_with(&self.client_buf)
        {
            return ClientHelloReadStatus::NeedMore;
        }
        let wire = self
            .client_buf
            .strip_prefix(&FAKE_CCS_RECORD)
            .unwrap_or(&self.client_buf);
        try_parse_wire_client_hello(wire)
    }

    fn handle_ch2_raw(&mut self) {
        let ch2 = match self.strip_optional_ccs_and_parse_ch2() {
            ClientHelloReadStatus::Parsed(ch2, _) => ch2,
            ClientHelloReadStatus::NeedMore => {
                self.phase = MockServerPhase::AwaitCh2Raw;
                return;
            }
            ClientHelloReadStatus::FallbackNow => return,
        };
        self.client_buf.clear();

        // Feed a fuzzed non-HRR second ServerHello echoing `ch2.session_id`.
        let mut sh2_body = Vec::with_capacity(self.payload.len().min(MAX_FUZZ_HANDSHAKE_BODY) + 40);
        sh2_body.extend_from_slice(&[0x03, 0x03]);
        sh2_body.extend_from_slice(&[0x55; 32]);
        sh2_body.push(32);
        sh2_body.extend_from_slice(&ch2.session_id);
        let tail = if self.payload.len() > 32 {
            &self.payload[32..self.payload.len().min(32 + MAX_FUZZ_HANDSHAKE_BODY)]
        } else {
            self.payload
        };
        sh2_body.extend_from_slice(tail);
        let sh2_msg = build_handshake_msg(HS_SERVER_HELLO, &sh2_body);
        self.server_out
            .extend_from_slice(&wrap_plaintext_tls_records(CT_HANDSHAKE, &sh2_msg));
    }

    fn handle_ch2_hrr(&mut self, suite: CipherSuite, mut transcript: Transcript, flight_mode: u8) {
        let ch2 = match self.strip_optional_ccs_and_parse_ch2() {
            ClientHelloReadStatus::Parsed(ch2, _) => ch2,
            ClientHelloReadStatus::NeedMore => {
                self.phase = MockServerPhase::AwaitCh2Hrr {
                    suite,
                    transcript,
                    flight_mode,
                };
                return;
            }
            ClientHelloReadStatus::FallbackNow => return,
        };
        self.client_buf.clear();

        transcript.update(&ch2.handshake_msg);
        // Server already emitted CCS after HRR; RFC 8446 §D.4 sends at most one CCS.
        self.emit_server_hello_and_encrypted_flight(&ch2, suite, transcript, flight_mode, false);
    }

    fn emit_server_hello_and_encrypted_flight(
        &mut self,
        ch: &ParsedClientHello,
        suite: CipherSuite,
        mut transcript: Transcript,
        flight_mode: u8,
        emit_ccs: bool,
    ) {
        let Some((_, client_x25519_slice)) = ch
            .key_shares
            .iter()
            .find(|(group, _)| *group == GROUP_X25519)
        else {
            return;
        };
        let Ok(client_x25519_pub): Result<[u8; 32], _> = client_x25519_slice.as_slice().try_into()
        else {
            return;
        };

        let (server_sk, server_pk) = &*MOCK_SERVER_X25519;
        let Ok(shared_secret) = server_sk.agree(&client_x25519_pub) else {
            return;
        };

        let sh_msg = build_valid_server_hello(&ch.session_id, suite, server_pk);
        transcript.update(&sh_msg);
        let ch_sh_hash = transcript.current_hash();

        let Ok(hs_secrets) = HandshakeSecrets::derive(suite, &*shared_secret, &ch_sh_hash) else {
            return;
        };
        let Ok(mut server_hs_cipher) =
            RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone())
        else {
            return;
        };

        // Emit valid ServerHello (+ fake CCS record on 1-RTT path).
        self.server_out
            .extend_from_slice(&wrap_plaintext_tls_records(CT_HANDSHAKE, &sh_msg));
        if emit_ccs {
            self.server_out.extend_from_slice(&FAKE_CCS_RECORD);
        }

        let encrypted_hs_stream =
            build_encrypted_flight_body(flight_mode, self.profile, self.payload);
        let encrypted_records =
            encrypt_handshake_flight(&mut server_hs_cipher, &encrypted_hs_stream);
        self.server_out.extend_from_slice(&encrypted_records);
    }
}

impl AsyncRead for MockTls13ServerStream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos >= self.server_out.len() {
            return Poll::Ready(Ok(()));
        }
        let chunk = 1 + (self.server_out[self.read_pos] as usize % 96);
        let end = (self.read_pos + chunk)
            .min(self.server_out.len())
            .min(self.read_pos + buf.remaining());
        let n = end - self.read_pos;
        buf.put_slice(&self.server_out[self.read_pos..self.read_pos + n]);
        self.read_pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MockTls13ServerStream<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !matches!(self.phase, MockServerPhase::Done) {
            self.client_buf.extend_from_slice(buf);
            self.on_client_bytes();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Pre-auth ClientHello wire and handshake parsers.
    let _ = try_parse_wire_client_hello(data);
    let _ = extract_tls_client_hello_sni(data);
    let _ = parse_client_hello_handshake(data);

    // 2. X.509 / DER certificate extractors and TLS 1.3 leaf key validation.
    let _ = extract_ed25519_cert_pubkey_and_signature(data);
    let _ = extract_cert_pubkey_fingerprint(data);
    let _ = extract_cert_spki_sha256(data);
    let _ = extract_cert_canonical_pubkey_sha256(data);
    let _ = validate_leaf_cert_tls13_pubkey_algorithm(data);

    // 3. Certificate chain & CertificateVerify verifiers on arbitrary DER bytes.
    let leaf = CertificateDer::from(data);
    let chain = [leaf];
    let pin = CertSha256(MOCK_PINNED_CERT.cert_sha256);
    let auth_key = [0x11; 32];
    let now_unix = 1_750_000_000_u64;
    let _ = verify_server_certificate(
        &CertVerifyMode::PinnedSelfSigned {
            pinned_cert_sha256: vec![pin],
        },
        &chain,
        "example.com",
        Some(&auth_key),
        now_unix,
    );
    let _ = verify_server_certificate(
        &CertVerifyMode::Reality {
            spider_path: "/".to_owned(),
            custom_roots: None,
        },
        &chain,
        "example.com",
        Some(&auth_key),
        now_unix,
    );
    if data.len() >= 4 {
        let scheme = u16::from_be_bytes([data[0], data[1]]);
        let rest = &data[4..];
        let cert_len = usize::from(u16::from_le_bytes([data[2], data[3]])) % (rest.len() + 1);
        let (cert_bytes, after_cert) = rest.split_at(cert_len);
        let (sig, transcript) = if after_cert.len() >= 2 {
            let sig_rest = &after_cert[2..];
            let sig_len = usize::from(u16::from_le_bytes([after_cert[0], after_cert[1]]))
                % (sig_rest.len() + 1);
            sig_rest.split_at(sig_len)
        } else {
            (after_cert, &[][..])
        };
        let split_leaf = CertificateDer::from(cert_bytes);
        let _ = verify_certificate_verify(&split_leaf, scheme, sig, transcript);
        // Also fuzz `verify_certificate_verify` directly against a valid leaf
        // certificate so cryptographic signature parsing runs immediately
        // without waiting for `cert_bytes` to synthesize valid X.509 DER.
        let _ = verify_certificate_verify(&MOCK_PINNED_CERT.cert_der, scheme, sig, transcript);
    }

    // 4. Hidden auth payload & ShortId / fingerprint / fallback path parsers.
    if let Ok(payload) = AuthPayload::decode(data) {
        let allowed = [ShortId([0x01; 8]), ShortId([0xaa; 8])];
        let _ = find_short_id_ct(&allowed, &payload.short_id);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = CertSha256::parse(text);
        let _ = ShortId::from_hex(text);
        let _ = StealthPublicKey::from_hex(text);
        let _ = parse_unix_fallback_path(text);
    }

    // 5. Downstream TLS 1.3 record framing & authenticated encrypted handshake
    //    flight parsing via stateful `MockTls13ServerStream`.
    RUNTIME.block_on(async {
        let mut hs_io = HandshakeIo::new(RawChunkStream::new(data), BytesMut::new());
        for _ in 0..8 {
            if hs_io.read_record().await.is_err() {
                break;
            }
        }

        if let Some((&ctrl, payload)) = data.split_first() {
            let profile = if (ctrl & 0x08) == 0 {
                FingerprintProfile::Chrome
            } else {
                FingerprintProfile::Firefox
            };
            let mode = ctrl % 7;
            let hrr_flight_mode = 1 + ((ctrl >> 4) % 5);
            let verify_mode = if mode == 5 || (mode == 6 && hrr_flight_mode == 5) {
                // Pin `MOCK_PINNED_CERT` so certificate verification succeeds
                // and execution reaches `CertificateVerify` parsing (both 1-RTT
                // Mode 5 and post-HRR Mode 6 submode 5).
                CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                }
            } else {
                match (ctrl >> 4) % 3 {
                    0 => CertVerifyMode::PinnedSelfSigned {
                        pinned_cert_sha256: vec![pin],
                    },
                    1 => CertVerifyMode::OwnCert {
                        pinned_cert_sha256: vec![pin],
                        spider_path: "/".to_owned(),
                        custom_roots: None,
                    },
                    _ => CertVerifyMode::Reality {
                        spider_path: "/".to_owned(),
                        custom_roots: None,
                    },
                }
            };
            let cfg = StealthClientConfig {
                profile,
                sni: "example.com".to_owned(),
                server_public_key: StealthPublicKey([0x77; 32]),
                short_id: ShortId([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]),
                verify_mode,
                unix_now: Some(now_unix),
            };
            let mock_stream = MockTls13ServerStream::new(ctrl, profile, payload);
            let _ = connect_stealth_tls(mock_stream, &cfg).await;
        }
    });
});
