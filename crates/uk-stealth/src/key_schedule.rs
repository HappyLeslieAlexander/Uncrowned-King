//! RFC 8446 §7.1 TLS 1.3 key schedule, transcript hash, and exporter derivation.

use aws_lc_rs::{
    aead,
    digest::{self, Context as DigestContext},
    hkdf::{self, HKDF_SHA256, HKDF_SHA384, KeyType, Prk},
    hmac::{self, HMAC_SHA256, HMAC_SHA384},
};
use zeroize::Zeroizing;

use crate::error::StealthError;

/// Supported TLS 1.3 AEAD cipher suites (RFC 8446 §B.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`).
    TlsAes128GcmSha256 = 0x1301,
    /// `TLS_AES_256_GCM_SHA384` (`0x1302`).
    TlsAes256GcmSha384 = 0x1302,
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    TlsChaCha20Poly1305Sha256 = 0x1303,
}

/// Per-key proactive rekey thresholds derived from RFC 8446 §5.5 and
/// NIST SP 800-38D.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyUsageLimits {
    /// Maximum encrypted records permitted under one traffic key before
    /// emitting a proactive TLS 1.3 `KeyUpdate(update_not_requested = 0)`.
    pub(crate) max_records: u64,
    /// Maximum cumulative encrypted inner plaintext bytes permitted under one
    /// traffic key before emitting a proactive `KeyUpdate(0)`.
    pub(crate) max_bytes: u64,
}

impl CipherSuite {
    /// Conservative RFC 8446 §5.5 / NIST SP 800-38D per-key encryption limits
    /// before triggering a proactive TLS 1.3 `KeyUpdate`.
    pub(crate) const fn proactive_key_update_limits(self) -> KeyUsageLimits {
        match self {
            Self::TlsAes128GcmSha256 | Self::TlsAes256GcmSha384 => KeyUsageLimits {
                max_records: 1_u64 << 23,
                max_bytes: 1_u64 << 36,
            },
            Self::TlsChaCha20Poly1305Sha256 => KeyUsageLimits {
                max_records: 1_u64 << 32,
                max_bytes: 1_u64 << 42,
            },
        }
    }

    /// Parses a wire u16 into a supported TLS 1.3 cipher suite.
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x1301 => Some(Self::TlsAes128GcmSha256),
            0x1302 => Some(Self::TlsAes256GcmSha384),
            0x1303 => Some(Self::TlsChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    /// Hash output length in bytes (32 for SHA-256, 48 for SHA-384).
    pub const fn hash_len(self) -> usize {
        match self {
            Self::TlsAes128GcmSha256 | Self::TlsChaCha20Poly1305Sha256 => 32,
            Self::TlsAes256GcmSha384 => 48,
        }
    }

    /// AEAD symmetric key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::TlsAes128GcmSha256 => 16,
            Self::TlsAes256GcmSha384 | Self::TlsChaCha20Poly1305Sha256 => 32,
        }
    }

    /// Underlying `aws-lc-rs` AEAD algorithm.
    pub fn aead_algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::TlsAes128GcmSha256 => &aead::AES_128_GCM,
            Self::TlsAes256GcmSha384 => &aead::AES_256_GCM,
            Self::TlsChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    /// Underlying `aws-lc-rs` digest algorithm.
    pub fn digest_algorithm(self) -> &'static digest::Algorithm {
        match self {
            Self::TlsAes128GcmSha256 | Self::TlsChaCha20Poly1305Sha256 => &digest::SHA256,
            Self::TlsAes256GcmSha384 => &digest::SHA384,
        }
    }

    /// Underlying `aws-lc-rs` HKDF algorithm.
    pub fn hkdf_algorithm(self) -> hkdf::Algorithm {
        match self {
            Self::TlsAes128GcmSha256 | Self::TlsChaCha20Poly1305Sha256 => HKDF_SHA256,
            Self::TlsAes256GcmSha384 => HKDF_SHA384,
        }
    }

    /// Underlying `aws-lc-rs` HMAC algorithm.
    pub fn hmac_algorithm(self) -> hmac::Algorithm {
        match self {
            Self::TlsAes128GcmSha256 | Self::TlsChaCha20Poly1305Sha256 => HMAC_SHA256,
            Self::TlsAes256GcmSha384 => HMAC_SHA384,
        }
    }

    /// Returns `Hash("")` for this suite's transcript hash.
    pub fn empty_hash(self) -> Vec<u8> {
        digest::digest(self.digest_algorithm(), b"")
            .as_ref()
            .to_vec()
    }
}

/// Running TLS 1.3 handshake transcript hash.
#[derive(Clone)]
pub struct Transcript {
    suite: CipherSuite,
    ctx: DigestContext,
}

impl Transcript {
    /// Starts an empty transcript for `suite`.
    pub fn new(suite: CipherSuite) -> Self {
        Self {
            suite,
            ctx: DigestContext::new(suite.digest_algorithm()),
        }
    }

    /// Appends raw handshake message bytes (4-byte header + body).
    pub fn update(&mut self, handshake_msg: &[u8]) {
        self.ctx.update(handshake_msg);
    }

    /// Returns the current digest without consuming the running transcript.
    pub fn current_hash(&self) -> Vec<u8> {
        self.ctx.clone().finish().as_ref().to_vec()
    }

    /// Replaces the transcript with RFC 8446 §4.4.1 synthetic `message_hash`
    /// upon receiving a `HelloRetryRequest`.
    pub fn replace_with_message_hash(&mut self) {
        let ch1_hash = self.current_hash();
        let mut new_ctx = DigestContext::new(self.suite.digest_algorithm());
        let header = [0xfe_u8, 0x00, 0x00, ch1_hash.len() as u8];
        new_ctx.update(&header);
        new_ctx.update(&ch1_hash);
        self.ctx = new_ctx;
    }
}

struct DynLen(usize);

impl KeyType for DynLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// RFC 5869 `HKDF-Extract(salt, ikm) = HMAC(salt, ikm)`.
fn hkdf_extract(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let key = hmac::Key::new(suite.hmac_algorithm(), salt);
    let tag = hmac::sign(&key, ikm);
    Zeroizing::new(tag.as_ref().to_vec())
}

/// Computes `HKDF-Expand-Label(secret, label, context, out_len)` per RFC 8446 §7.1.
pub fn hkdf_expand_label(
    suite: CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, StealthError> {
    let full_label_len = 6 + label.len();
    if full_label_len > 255 || context.len() > 255 || out_len > usize::from(u16::MAX) {
        return Err(StealthError::Crypto("hkdf label parameters out of bounds"));
    }
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let prk = Prk::new_less_safe(suite.hkdf_algorithm(), secret);
    let info: [&[u8]; 1] = [&hkdf_label];
    let okm = prk
        .expand(&info, DynLen(out_len))
        .map_err(|_| StealthError::Crypto("hkdf_expand_label expand"))?;
    let mut out = Zeroizing::new(vec![0_u8; out_len]);
    okm.fill(&mut out)
        .map_err(|_| StealthError::Crypto("hkdf_expand_label fill"))?;
    Ok(out)
}

/// Computes `Derive-Secret(secret, label, transcript_hash)` per RFC 8446 §7.1.
pub fn derive_secret(
    suite: CipherSuite,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StealthError> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

/// Derived AEAD key and 12-byte static IV for one traffic direction.
pub struct TrafficKeys {
    /// Symmetric AEAD key bytes (16 or 32 bytes).
    pub key: Zeroizing<Vec<u8>>,
    /// 12-byte base IV XORed with the per-record sequence number.
    pub iv: Zeroizing<[u8; 12]>,
}

/// Derives `(key, iv)` from a TLS 1.3 traffic secret (RFC 8446 §7.3).
pub fn derive_traffic_keys(
    suite: CipherSuite,
    traffic_secret: &[u8],
) -> Result<TrafficKeys, StealthError> {
    let key = hkdf_expand_label(suite, traffic_secret, b"key", b"", suite.key_len())?;
    let iv_vec = hkdf_expand_label(suite, traffic_secret, b"iv", b"", 12)?;
    let iv_arr: [u8; 12] = iv_vec
        .as_slice()
        .try_into()
        .map_err(|_| StealthError::Crypto("traffic iv length"))?;
    Ok(TrafficKeys {
        key,
        iv: Zeroizing::new(iv_arr),
    })
}

/// Derives the next application traffic secret for `KeyUpdate` (RFC 8446 §7.2).
pub fn next_application_secret(
    suite: CipherSuite,
    current_secret: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StealthError> {
    hkdf_expand_label(suite, current_secret, b"traffic upd", b"", suite.hash_len())
}

/// Computes `Finished.verify_data` per RFC 8446 §4.4.4.
pub fn compute_finished_verify_data(
    suite: CipherSuite,
    base_key: &[u8],
    transcript_hash: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StealthError> {
    let finished_key = hkdf_expand_label(suite, base_key, b"finished", b"", suite.hash_len())?;
    let key = hmac::Key::new(suite.hmac_algorithm(), &finished_key);
    let tag = hmac::sign(&key, transcript_hash);
    Ok(Zeroizing::new(tag.as_ref().to_vec()))
}

/// Constructs the RFC 8446 §4.4.3 server `CertificateVerify` signed content:
/// `64 × 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || transcript_hash`.
pub fn server_certificate_verify_message(transcript_hash: &[u8]) -> Vec<u8> {
    const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\x00";
    let mut msg = Vec::with_capacity(64 + CONTEXT.len() + transcript_hash.len());
    msg.resize(64, 0x20);
    msg.extend_from_slice(CONTEXT);
    msg.extend_from_slice(transcript_hash);
    msg
}

/// Handshake-stage secrets derived from the ECDHE/hybrid shared secret.
pub struct HandshakeSecrets {
    /// Suite negotiated in `ServerHello`.
    pub suite: CipherSuite,
    /// `handshake_secret` needed to advance to `master_secret`.
    handshake_secret: Zeroizing<Vec<u8>>,
    /// `client_handshake_traffic_secret`.
    pub client_hs_secret: Zeroizing<Vec<u8>>,
    /// `server_handshake_traffic_secret`.
    pub server_hs_secret: Zeroizing<Vec<u8>>,
}

/// Application-stage secrets derived after `Server Finished`.
pub struct ApplicationSecrets {
    /// Suite negotiated in `ServerHello`.
    pub suite: CipherSuite,
    /// `client_application_traffic_secret_0`.
    pub client_app_secret: Zeroizing<Vec<u8>>,
    /// `server_application_traffic_secret_0`.
    pub server_app_secret: Zeroizing<Vec<u8>>,
    /// `exporter_master_secret`.
    pub exporter_master_secret: Zeroizing<Vec<u8>>,
}

impl HandshakeSecrets {
    /// Advances the TLS 1.3 key schedule from `Early Secret` to
    /// `Handshake Secret` (RFC 8446 §7.1, non-PSK 1-RTT path).
    pub fn derive(
        suite: CipherSuite,
        shared_secret: &[u8],
        ch_sh_transcript_hash: &[u8],
    ) -> Result<Self, StealthError> {
        let zeros = vec![0_u8; suite.hash_len()];
        let early_secret = hkdf_extract(suite, &zeros, &zeros);
        let empty_hash = suite.empty_hash();
        let derived_early = derive_secret(suite, &early_secret, b"derived", &empty_hash)?;
        let handshake_secret = hkdf_extract(suite, &derived_early, shared_secret);
        let client_hs_secret = derive_secret(
            suite,
            &handshake_secret,
            b"c hs traffic",
            ch_sh_transcript_hash,
        )?;
        let server_hs_secret = derive_secret(
            suite,
            &handshake_secret,
            b"s hs traffic",
            ch_sh_transcript_hash,
        )?;
        Ok(Self {
            suite,
            handshake_secret,
            client_hs_secret,
            server_hs_secret,
        })
    }

    /// Advances from `Handshake Secret` to `Master Secret` and derives
    /// application traffic secrets plus `exporter_master_secret`.
    pub fn derive_application(
        &self,
        ch_sf_transcript_hash: &[u8],
    ) -> Result<ApplicationSecrets, StealthError> {
        let suite = self.suite;
        let zeros = vec![0_u8; suite.hash_len()];
        let empty_hash = suite.empty_hash();
        let derived_hs = derive_secret(suite, &self.handshake_secret, b"derived", &empty_hash)?;
        let master_secret = hkdf_extract(suite, &derived_hs, &zeros);
        let client_app_secret = derive_secret(
            suite,
            &master_secret,
            b"c ap traffic",
            ch_sf_transcript_hash,
        )?;
        let server_app_secret = derive_secret(
            suite,
            &master_secret,
            b"s ap traffic",
            ch_sf_transcript_hash,
        )?;
        let exporter_master_secret =
            derive_secret(suite, &master_secret, b"exp master", ch_sf_transcript_hash)?;
        Ok(ApplicationSecrets {
            suite,
            client_app_secret,
            server_app_secret,
            exporter_master_secret,
        })
    }
}

impl ApplicationSecrets {
    /// Computes RFC 8446 §7.5 `TLS-Exporter(label, context, out_len)` — byte-for-byte
    /// compatible with `rustls::ConnectionCommon::export_keying_material`.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, StealthError> {
        let empty_hash = self.suite.empty_hash();
        let derived = derive_secret(self.suite, &self.exporter_master_secret, label, &empty_hash)?;
        let context_hash = match context {
            Some(ctx) => digest::digest(self.suite.digest_algorithm(), ctx)
                .as_ref()
                .to_vec(),
            None => empty_hash,
        };
        hkdf_expand_label(self.suite, &derived, b"exporter", &context_hash, out_len)
    }
}
