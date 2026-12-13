//! Chrome/Firefox-fingerprinted TLS 1.3 `ClientHello` serializer and bounded
//! zero-copy server-side `ClientHello` parser.
//!
//! - Plaintext ALPN is always `["h2", "http/1.1"]` (matching real browsers).
//! - Chrome (`HelloChrome_155`) profile emits GREASE values, randomized extension
//!   order, ML-DSA `signature_algorithms`, `trust_anchors` (`0xca34`),
//!   `compress_certificate(brotli)`, `application_settings`, and
//!   `X25519MLKEM768` + `X25519` key shares.
//! - The 32-byte `legacy_session_id` is sealed with `AES-128-GCM` using the
//!   entire raw `ClientHello` handshake message (with `session_id` zeroed) as
//!   AAD, preventing any MITM injection or reordering of `supported_groups` or
//!   `key_share`.

use std::collections::HashSet;

use aws_lc_rs::{agreement, kem};
use bytes::BytesMut;
use rand::{CryptoRng, Rng, RngCore, seq::SliceRandom};
use rustls_pki_types::DnsName;
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

use crate::{
    auth::{
        AuthPayload, SESSION_ID_LEN, ShortId, StealthPublicKey, X25519_KEY_LEN, derive_auth_key,
        seal_session_id, x25519_agree,
    },
    error::StealthError,
    record::CT_HANDSHAKE,
};

/// Maximum cumulative wire bytes accepted while pre-reading a `ClientHello`
/// before falling back (`16 KiB` comfortably covers PQ hybrid Chrome hellos).
pub const MAX_CLIENT_HELLO_WIRE_BYTES: usize = 16 * 1024;

/// Named group ID for `X25519` (`0x001d`).
pub const GROUP_X25519: u16 = 0x001d;
/// Named group ID for `secp256r1` (`0x0017`).
pub const GROUP_SECP256R1: u16 = 0x0017;
/// Named group ID for `secp384r1` (`0x0018`).
pub const GROUP_SECP384R1: u16 = 0x0018;
/// Named group ID for `secp521r1` (`0x0019`).
pub const GROUP_SECP521R1: u16 = 0x0019;
/// Named group ID for `ffdhe2048` (`0x0100`).
pub const GROUP_FFDHE2048: u16 = 0x0100;
/// Named group ID for `ffdhe3072` (`0x0101`).
pub const GROUP_FFDHE3072: u16 = 0x0101;
/// Named group ID for `X25519MLKEM768` (`0x11ec`).
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;

/// ML-KEM-768 encapsulation key length in bytes.
pub const MLKEM768_ENCAP_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length in bytes.
pub const MLKEM768_CT_LEN: usize = 1088;

/// Extension IDs.
pub(crate) const EXT_SERVER_NAME: u16 = 0x0000;
pub(crate) const EXT_STATUS_REQUEST: u16 = 0x0005;
pub(crate) const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub(crate) const EXT_EC_POINT_FORMATS: u16 = 0x000b;
pub(crate) const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub(crate) const EXT_ALPN: u16 = 0x0010;
pub(crate) const EXT_SCT: u16 = 0x0012;
pub(crate) const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
pub(crate) const EXT_PADDING: u16 = 0x0015;
pub(crate) const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
pub(crate) const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
pub(crate) const EXT_DELEGATED_CREDENTIALS: u16 = 0x0022;
pub(crate) const EXT_SESSION_TICKET: u16 = 0x0023;
pub(crate) const EXT_PRE_SHARED_KEY: u16 = 0x0029;
pub(crate) const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub(crate) const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
pub(crate) const EXT_SIGNATURE_ALGORITHMS_CERT: u16 = 0x0032;
pub(crate) const EXT_KEY_SHARE: u16 = 0x0033;
pub(crate) const EXT_APPLICATION_SETTINGS: u16 = 0x44cd;
pub(crate) const EXT_TRUST_ANCHORS: u16 = 0xca34;
pub(crate) const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
pub(crate) const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// RFC 8879 certificate compression algorithm IDs.
pub(crate) const CERT_COMP_ZLIB: u16 = 0x0001;
pub(crate) const CERT_COMP_BROTLI: u16 = 0x0002;
pub(crate) const CERT_COMP_ZSTD: u16 = 0x0003;

/// Authoritative Chrome major version synchronized across `ClientHello`
/// (`HelloChrome_155`) and HTTP spider headers.
pub const CHROME_PROFILE_MAJOR_VERSION: u16 = 155;

/// Authoritative Firefox major version synchronized across `ClientHello`
/// (`HelloFirefox_148`) and HTTP spider headers.
pub const FIREFOX_PROFILE_MAJOR_VERSION: u16 = 148;

/// Supported browser TLS `ClientHello` fingerprint templates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FingerprintProfile {
    /// Current Chrome (`HelloChrome_155`) profile (GREASE, permuted extensions,
    /// ML-DSA `signature_algorithms`, `trust_anchors`, `X25519MLKEM768` +
    /// `X25519`, Brotli cert compression, ALPS, ALPN `["h2", "http/1.1"]`).
    #[default]
    Chrome,
    /// Current Firefox (`HelloFirefox_148`) profile (no GREASE, fixed
    /// 15-extension order, `X25519MLKEM768` + shared `X25519` + `secp256r1`
    /// key shares, `delegated_credentials`, `SCT`, `record_size_limit`,
    /// `compress_certificate` `[zlib, brotli, zstd]`, GREASE ECH, ALPN
    /// `["h2", "http/1.1"]`).
    Firefox,
}

impl FingerprintProfile {
    /// Parses `"chrome"` or `"firefox"`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "chrome" => Some(Self::Chrome),
            "firefox" => Some(Self::Firefox),
            _ => None,
        }
    }

    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
        }
    }
}

/// Optional stealth authentication parameters sealed into `legacy_session_id`.
#[derive(Clone)]
pub struct StealthAuthInput {
    /// Server long-term X25519 public key.
    pub server_public_key: StealthPublicKey,
    /// Client per-user `short_id`.
    pub short_id: ShortId,
    /// Current Unix timestamp in seconds.
    pub unix_now: u64,
}

impl std::fmt::Debug for StealthAuthInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StealthAuthInput")
            .field("server_public_key", &self.server_public_key)
            .field("short_id", &self.short_id)
            .field("unix_now", &self.unix_now)
            .finish()
    }
}

/// Ephemeral key material retained by the client across a TLS 1.3 handshake.
pub struct ClientEphemeralKeys {
    /// Standalone `X25519` private key (also used for stealth ECDH auth, and
    /// reused as the classical component of `X25519MLKEM768` in Firefox).
    pub x25519_priv: agreement::PrivateKey,
    /// Separate `X25519` private key for `X25519MLKEM768` in Chrome (`None`
    /// when `x25519_priv` is shared in Firefox).
    pub pq_x25519_priv: Option<agreement::PrivateKey>,
    /// `ML-KEM-768` decapsulation key for the PQ component of `X25519MLKEM768`.
    pub mlkem_dk: kem::DecapsulationKey,
    /// `secp256r1` private key when advertised in `key_share` (Firefox).
    pub p256_priv: Option<agreement::PrivateKey>,
    /// Derived stealth `auth_key` (if stealth auth was embedded).
    pub auth_key: Option<Zeroizing<[u8; 32]>>,
}

/// Serialized `ClientHello` ready for wire transmission and transcript hashing.
pub struct BuiltClientHello {
    /// Complete TLS record bytes (`0x16 0x03 0x01 <len> || handshake_msg`).
    pub wire_record: Vec<u8>,
    /// Raw handshake message bytes (`0x01 <len24> || body`) for Transcript Hash.
    pub handshake_msg: Vec<u8>,
    /// 32-byte `legacy_session_id` sent on wire.
    pub session_id: [u8; SESSION_ID_LEN],
    /// Ephemeral client keys to complete key exchange once `ServerHello` arrives.
    pub keys: ClientEphemeralKeys,
}

/// Builds a GREASE `encrypted_client_hello` (`0xfe0d`) outer extension body.
///
/// - Chrome (BoringSSL): `kdf_id = 0x0001`, `aead_id = 0x0001` only, payload
///   length in `{144, 176, 208, 240}`, genuine X25519 `enc`.
/// - Firefox (`HelloFirefox_148`): `kdf_id = 0x0001`, `aead_id` in
///   `{0x0001, 0x0003}`, payload length `239`, genuine X25519 `enc`.
fn build_grease_ech<R: RngCore>(
    rng: &mut R,
    profile: FingerprintProfile,
) -> Result<Vec<u8>, StealthError> {
    const CHROME_PAYLOAD_BUCKETS: [usize; 4] = [144, 176, 208, 240];
    let (payload_len, aead_id): (usize, u16) = match profile {
        FingerprintProfile::Chrome => (
            CHROME_PAYLOAD_BUCKETS[rng.gen_range(0..CHROME_PAYLOAD_BUCKETS.len())],
            0x0001,
        ),
        FingerprintProfile::Firefox => (
            239,
            if rng.gen_range(0_u8..2_u8) == 0 {
                0x0001
            } else {
                0x0003
            },
        ),
    };

    // Genuine X25519 ephemeral encapsulated public key (always valid curve point, bit 255 = 0).
    let ech_priv = agreement::PrivateKey::generate(&agreement::X25519)
        .map_err(|_| StealthError::Crypto("generate grease ech x25519"))?;
    let ech_pub = ech_priv
        .compute_public_key()
        .map_err(|_| StealthError::Crypto("compute grease ech x25519 pubkey"))?;
    let enc = ech_pub.as_ref();

    let mut payload = vec![0_u8; payload_len];
    rng.fill_bytes(&mut payload);

    let mut out = Vec::with_capacity(1 + 4 + 1 + 2 + enc.len() + 2 + payload.len());
    out.push(0x00); // outer client_hello_type
    out.extend_from_slice(&0x0001_u16.to_be_bytes()); // HPKE KDF: HKDF-SHA256
    out.extend_from_slice(&aead_id.to_be_bytes()); // HPKE AEAD
    out.push(rng.gen_range(0_u8..=255_u8)); // random config_id
    out.extend_from_slice(&(enc.len() as u16).to_be_bytes());
    out.extend_from_slice(enc);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Generates a random RFC 8701 GREASE codepoint (`0x?a?a` with matching high nibbles).
fn random_grease<R: RngCore>(rng: &mut R) -> u16 {
    let nibble = u16::from(rng.gen_range(0_u8..16_u8));
    let byte = (nibble << 4) | 0x0a;
    (byte << 8) | byte
}

/// Generates a fresh GREASE value distinct from `avoid`.
fn random_grease_distinct<R: RngCore>(rng: &mut R, avoid: u16) -> u16 {
    loop {
        let candidate = random_grease(rng);
        if candidate != avoid {
            return candidate;
        }
    }
}

/// Builds a browser-fingerprinted TLS 1.3 `ClientHello`, optionally sealing
/// stealth hidden authentication inside `legacy_session_id` with full-`ClientHello`
/// AAD.
///
/// Pass `include_pq = false` only when rebuilding after a `HelloRetryRequest`
/// specifically requesting standalone `X25519`.
#[allow(clippy::too_many_lines)]
pub fn build_client_hello<R: RngCore + CryptoRng>(
    rng: &mut R,
    profile: FingerprintProfile,
    sni: &str,
    auth: Option<StealthAuthInput>,
    include_pq: bool,
) -> Result<BuiltClientHello, StealthError> {
    let mut random = [0_u8; 32];
    rng.fill_bytes(&mut random);

    // Ephemeral X25519 key pair (for standalone X25519 share AND stealth ECDH).
    let x25519_priv = agreement::PrivateKey::generate(&agreement::X25519)
        .map_err(|_| StealthError::Crypto("generate x25519"))?;
    let x25519_pub = x25519_priv
        .compute_public_key()
        .map_err(|_| StealthError::Crypto("x25519 pubkey"))?;

    // Ephemeral ML-KEM-768 key pair and hybrid share.
    // Chrome generates an independent X25519 key for X25519MLKEM768; Firefox
    // reuses the standalone X25519 key (`ReuseHybridAndClassicalKeyShares`)
    // and additionally advertises a secp256r1 key share.
    let mlkem_dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768)
        .map_err(|_| StealthError::Crypto("generate ml-kem-768"))?;
    let encap_key = mlkem_dk
        .encapsulation_key()
        .map_err(|_| StealthError::Crypto("ml-kem-768 encap key"))?;
    let encap_key_bytes = encap_key
        .key_bytes()
        .map_err(|_| StealthError::Crypto("ml-kem-768 encap key bytes"))?;

    let (pq_x25519_priv, pq_x25519_pub_bytes, p256_priv, p256_pub_bytes) = match profile {
        FingerprintProfile::Chrome => {
            let pq_priv = agreement::PrivateKey::generate(&agreement::X25519)
                .map_err(|_| StealthError::Crypto("generate pq x25519"))?;
            let pq_pub = pq_priv
                .compute_public_key()
                .map_err(|_| StealthError::Crypto("pq x25519 pubkey"))?;
            let bytes = pq_pub.as_ref().to_vec();
            (Some(pq_priv), bytes, None, None)
        }
        FingerprintProfile::Firefox => {
            let p256_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256)
                .map_err(|_| StealthError::Crypto("generate p256"))?;
            let p256_pub = p256_priv
                .compute_public_key()
                .map_err(|_| StealthError::Crypto("p256 pubkey"))?;
            (
                None,
                x25519_pub.as_ref().to_vec(),
                Some(p256_priv),
                Some(p256_pub.as_ref().to_vec()),
            )
        }
    };

    let mut hybrid_share = Vec::with_capacity(MLKEM768_ENCAP_LEN + X25519_KEY_LEN);
    hybrid_share.extend_from_slice(encap_key_bytes.as_ref());
    hybrid_share.extend_from_slice(&pq_x25519_pub_bytes);

    let grease_cipher = random_grease(rng);
    let grease_group = random_grease(rng);
    let grease_sig_alg = random_grease(rng);
    let grease_version = random_grease(rng);
    let grease_ext_first = random_grease(rng);
    let grease_ext_last = random_grease_distinct(rng, grease_ext_first);

    let cipher_suites: Vec<u16> = match profile {
        FingerprintProfile::Chrome => vec![
            grease_cipher,
            0x1301, // TLS_AES_128_GCM_SHA256
            0x1302, // TLS_AES_256_GCM_SHA384
            0x1303, // TLS_CHACHA20_POLY1305_SHA256
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca9,
            0xcca8,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
        ],
        FingerprintProfile::Firefox => vec![
            0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ],
    };

    // Build extensions according to profile.
    let mut extensions = build_extensions(
        rng,
        profile,
        sni,
        include_pq,
        &hybrid_share,
        x25519_pub.as_ref(),
        p256_pub_bytes.as_deref(),
        grease_group,
        grease_sig_alg,
        grease_version,
        grease_ext_first,
        grease_ext_last,
    )?;

    let mut ext_bytes = Vec::with_capacity(1600);
    for (ext_type, ext_body) in extensions.drain(..) {
        ext_bytes.extend_from_slice(&ext_type.to_be_bytes());
        ext_bytes.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(&ext_body);
    }

    // Build ClientHello body with placeholder 32-byte zero session_id.
    let mut body =
        Vec::with_capacity(2 + 32 + 1 + 32 + 2 + cipher_suites.len() * 2 + 2 + 2 + ext_bytes.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random);
    body.push(SESSION_ID_LEN as u8);
    let session_id_offset_in_body = body.len();
    body.extend_from_slice(&[0_u8; SESSION_ID_LEN]);
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for suite in &cipher_suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = [null]
    body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext_bytes);

    // Handshake message header: type=0x01 + 24-bit length.
    let body_len = body.len();
    let mut handshake_msg = Vec::with_capacity(4 + body_len);
    handshake_msg.push(0x01);
    handshake_msg.push(((body_len >> 16) & 0xff) as u8);
    handshake_msg.push(((body_len >> 8) & 0xff) as u8);
    handshake_msg.push((body_len & 0xff) as u8);
    handshake_msg.extend_from_slice(&body);
    let session_id_offset_in_hs = 4 + session_id_offset_in_body;

    // Seal legacy_session_id using the full raw handshake message (with zeroed
    // session_id) as AAD, or fill with CSPRNG bytes for unauthenticated probes.
    let (session_id, auth_key) = if let Some(auth_in) = auth {
        let ecdhe = x25519_agree(&x25519_priv, auth_in.server_public_key.as_bytes())?;
        let salt_20: [u8; 20] = random[..20]
            .try_into()
            .map_err(|_| StealthError::Crypto("random salt slice"))?;
        let nonce_12: [u8; 12] = random[20..32]
            .try_into()
            .map_err(|_| StealthError::Crypto("random nonce slice"))?;
        let auth_key = derive_auth_key(&ecdhe, &salt_20)?;
        let payload = AuthPayload::new(auth_in.short_id, auth_in.unix_now);
        let sealed = seal_session_id(&auth_key, &nonce_12, &payload, &handshake_msg)?;
        (sealed, Some(auth_key))
    } else {
        let mut sid = [0_u8; SESSION_ID_LEN];
        rng.fill_bytes(&mut sid);
        (sid, None)
    };

    handshake_msg[session_id_offset_in_hs..session_id_offset_in_hs + SESSION_ID_LEN]
        .copy_from_slice(&session_id);

    // Wrap in TLS plaintext record (legacy version 0x0301 for initial ClientHello
    // matching Chrome/RFC 8446 §5.1).
    let mut wire_record = Vec::with_capacity(5 + handshake_msg.len());
    wire_record.push(CT_HANDSHAKE);
    wire_record.extend_from_slice(&[0x03, 0x01]);
    wire_record.extend_from_slice(&(handshake_msg.len() as u16).to_be_bytes());
    wire_record.extend_from_slice(&handshake_msg);

    Ok(BuiltClientHello {
        wire_record,
        handshake_msg,
        session_id,
        keys: ClientEphemeralKeys {
            x25519_priv,
            pq_x25519_priv,
            mlkem_dk,
            p256_priv,
            auth_key,
        },
    })
}

/// Returns `true` if `host` represents an IPv4 or IPv6 literal (including
/// optional `[...]` brackets and `%zone` suffix).
pub(crate) fn is_ip_literal(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let bare = unbracketed.split('%').next().unwrap_or(unbracketed);
    bare.parse::<std::net::IpAddr>().is_ok()
}

/// Normalizes `sni` for wire `EXT_SERVER_NAME (0x0000)` per RFC 6066 §3:
/// trims surrounding whitespace and omits empty values and IPv4/IPv6 literals.
pub(crate) fn normalize_sni_for_wire(sni: &str) -> Option<&str> {
    let trimmed = sni.trim();
    if trimmed.is_empty() || is_ip_literal(trimmed) {
        None
    } else {
        Some(trimmed)
    }
}

fn encode_sni_ext(sni: &str) -> Vec<u8> {
    let name_bytes = sni.as_bytes();
    let entry_len = 1 + 2 + name_bytes.len();
    let mut buf = Vec::with_capacity(2 + entry_len);
    buf.extend_from_slice(&(entry_len as u16).to_be_bytes());
    buf.push(0x00); // host_name
    buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(name_bytes);
    buf
}

fn encode_alpn_ext() -> Vec<u8> {
    let alpn = [b"h2".as_slice(), b"http/1.1".as_slice()];
    let list_len: usize = alpn.iter().map(|p| 1 + p.len()).sum();
    let mut buf = Vec::with_capacity(2 + list_len);
    buf.extend_from_slice(&(list_len as u16).to_be_bytes());
    for proto in alpn {
        buf.push(proto.len() as u8);
        buf.extend_from_slice(proto);
    }
    buf
}

fn encode_supported_groups_ext(
    profile: FingerprintProfile,
    include_pq: bool,
    grease_group: u16,
) -> Vec<u8> {
    let mut groups = Vec::new();
    if profile == FingerprintProfile::Chrome {
        groups.push(grease_group);
    }
    if include_pq {
        groups.push(GROUP_X25519_MLKEM768);
    }
    groups.push(GROUP_X25519);
    groups.push(GROUP_SECP256R1);
    groups.push(GROUP_SECP384R1);
    if profile == FingerprintProfile::Firefox {
        groups.push(GROUP_SECP521R1);
        groups.push(GROUP_FFDHE2048);
        groups.push(GROUP_FFDHE3072);
    }
    let mut buf = Vec::with_capacity(2 + groups.len() * 2);
    buf.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        buf.extend_from_slice(&g.to_be_bytes());
    }
    buf
}

fn encode_sig_algs_ext(profile: FingerprintProfile, grease_sig_alg: u16) -> Vec<u8> {
    const FIREFOX_SIG_ALGS: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0603, // ecdsa_secp521r1_sha512
        0x0804, // rsa_pss_rsae_sha256
        0x0805, // rsa_pss_rsae_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0401, // rsa_pkcs1_sha256
        0x0501, // rsa_pkcs1_sha384
        0x0601, // rsa_pkcs1_sha512
        0x0203, // ecdsa_sha1
        0x0201, // rsa_pkcs1_sha1
    ];
    let chrome_sig_algs: [u16; 12] = [
        grease_sig_alg,
        0x0904, // MLDSA44
        0x0905, // MLDSA65
        0x0906, // MLDSA87
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
    ];
    let sig_algs: &[u16] = match profile {
        FingerprintProfile::Chrome => &chrome_sig_algs,
        FingerprintProfile::Firefox => FIREFOX_SIG_ALGS,
    };
    let mut buf = Vec::with_capacity(2 + sig_algs.len() * 2);
    buf.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for &alg in sig_algs {
        buf.extend_from_slice(&alg.to_be_bytes());
    }
    buf
}

fn encode_compress_certificate_ext(algs: &[u16]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + algs.len() * 2);
    buf.push((algs.len() * 2) as u8);
    for &alg in algs {
        buf.extend_from_slice(&alg.to_be_bytes());
    }
    buf
}

/// Encodes the Chrome 155 Root Store `trust_anchors` (`0xca34`) extension
/// matching `utls` `HelloChrome_155` (`chrome155TrustAnchorIDs()`).
fn encode_trust_anchors_ext() -> Vec<u8> {
    const CHROME_155_TRUST_ANCHORS: &[&[u8]] = &[
        &[0x82, 0xdf, 0x13, 0x02, 0x01],
        &[0x82, 0xdf, 0x13, 0x02, 0x06],
        &[0x82, 0xdf, 0x13, 0x02, 0x0d],
        &[0x82, 0xdf, 0x13, 0x02, 0x0e],
        &[0x82, 0xdf, 0x13, 0x02, 0x0f],
        &[0x82, 0xdf, 0x13, 0x02, 0x12],
        &[0x82, 0xdf, 0x13, 0x02, 0x13],
        &[0x82, 0xdf, 0x13, 0x02, 0x14],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
        &[0xd6, 0x79, 0x09, 0x01],
        &[0xd6, 0x79, 0x09, 0x04],
        &[0xd6, 0x79, 0x09, 0x05],
        &[0xd6, 0x79, 0x09, 0x06],
        &[0xd6, 0x79, 0x09, 0x07],
        &[0xd6, 0x79, 0x09, 0x08],
        &[0xd6, 0x79, 0x09, 0x0a],
        &[0xd6, 0x79, 0x09, 0x0b],
        &[0xd6, 0x79, 0x09, 0x0c],
        &[0xd6, 0x79, 0x09, 0x0d],
        &[0xd6, 0x79, 0x09, 0x0f],
    ];
    let list_len: usize = CHROME_155_TRUST_ANCHORS.iter().map(|id| 1 + id.len()).sum();
    let mut buf = Vec::with_capacity(2 + list_len);
    buf.extend_from_slice(&(list_len as u16).to_be_bytes());
    for id in CHROME_155_TRUST_ANCHORS {
        buf.push(id.len() as u8);
        buf.extend_from_slice(id);
    }
    buf
}

fn encode_key_share_ext(
    profile: FingerprintProfile,
    include_pq: bool,
    hybrid_share: &[u8],
    x25519_pub: &[u8],
    p256_pub: Option<&[u8]>,
    grease_group: u16,
) -> Vec<u8> {
    let mut shares = Vec::with_capacity(hybrid_share.len() + x25519_pub.len() + 96);
    if profile == FingerprintProfile::Chrome {
        shares.extend_from_slice(&grease_group.to_be_bytes());
        shares.extend_from_slice(&1_u16.to_be_bytes());
        shares.push(0x00);
    }
    if include_pq {
        shares.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        shares.extend_from_slice(&(hybrid_share.len() as u16).to_be_bytes());
        shares.extend_from_slice(hybrid_share);
    }
    shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
    shares.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
    shares.extend_from_slice(x25519_pub);
    if profile == FingerprintProfile::Firefox {
        if let Some(p256) = p256_pub {
            shares.extend_from_slice(&GROUP_SECP256R1.to_be_bytes());
            shares.extend_from_slice(&(p256.len() as u16).to_be_bytes());
            shares.extend_from_slice(p256);
        }
    }
    let mut buf = Vec::with_capacity(2 + shares.len());
    buf.extend_from_slice(&(shares.len() as u16).to_be_bytes());
    buf.extend_from_slice(&shares);
    buf
}

fn encode_supported_versions_ext(profile: FingerprintProfile, grease_version: u16) -> Vec<u8> {
    let mut versions = Vec::new();
    if profile == FingerprintProfile::Chrome {
        versions.push(grease_version);
    }
    versions.push(0x0304);
    versions.push(0x0303);
    let mut buf = Vec::with_capacity(1 + versions.len() * 2);
    buf.push((versions.len() * 2) as u8);
    for v in versions {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_extensions<R: RngCore>(
    rng: &mut R,
    profile: FingerprintProfile,
    sni: &str,
    include_pq: bool,
    hybrid_share: &[u8],
    x25519_pub: &[u8],
    p256_pub: Option<&[u8]>,
    grease_group: u16,
    grease_sig_alg: u16,
    grease_version: u16,
    grease_ext_first: u16,
    grease_ext_last: u16,
) -> Result<Vec<(u16, Vec<u8>)>, StealthError> {
    let wire_sni = normalize_sni_for_wire(sni);
    match profile {
        FingerprintProfile::Chrome => {
            let mut middle: Vec<(u16, Vec<u8>)> = Vec::with_capacity(17);
            if let Some(host_name) = wire_sni {
                middle.push((EXT_SERVER_NAME, encode_sni_ext(host_name)));
            }
            middle.push((EXT_EXTENDED_MASTER_SECRET, Vec::new()));
            middle.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
            middle.push((
                EXT_SUPPORTED_GROUPS,
                encode_supported_groups_ext(profile, include_pq, grease_group),
            ));
            middle.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
            middle.push((EXT_SESSION_TICKET, Vec::new()));
            middle.push((EXT_ALPN, encode_alpn_ext()));
            middle.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));
            middle.push((
                EXT_SIGNATURE_ALGORITHMS,
                encode_sig_algs_ext(profile, grease_sig_alg),
            ));
            middle.push((EXT_SCT, Vec::new()));
            // compress_certificate: brotli (0x0002)
            middle.push((
                EXT_COMPRESS_CERTIFICATE,
                encode_compress_certificate_ext(&[CERT_COMP_BROTLI]),
            ));
            // application_settings (ALPS new codepoint 0x44cd) for h2
            middle.push((EXT_APPLICATION_SETTINGS, vec![0x00, 0x03, 0x02, b'h', b'2']));
            // trust_anchors (0xca34) Chrome 155 root store IDs
            middle.push((EXT_TRUST_ANCHORS, encode_trust_anchors_ext()));
            // GREASE Encrypted Client Hello (0xfe0d), matching Chrome 120+/BoringSSL.
            middle.push((EXT_ENCRYPTED_CLIENT_HELLO, build_grease_ech(rng, profile)?));
            middle.push((
                EXT_KEY_SHARE,
                encode_key_share_ext(
                    profile,
                    include_pq,
                    hybrid_share,
                    x25519_pub,
                    None,
                    grease_group,
                ),
            ));
            middle.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));
            middle.push((
                EXT_SUPPORTED_VERSIONS,
                encode_supported_versions_ext(profile, grease_version),
            ));

            // Chrome 106+ randomly permutes extension order while framing with
            // leading and trailing GREASE extensions.
            middle.shuffle(rng);
            let mut framed = Vec::with_capacity(middle.len() + 2);
            framed.push((grease_ext_first, Vec::new()));
            framed.extend(middle);
            framed.push((grease_ext_last, vec![0x00]));
            Ok(framed)
        }
        FingerprintProfile::Firefox => {
            // Exact HelloFirefox_148 15-extension order (no GREASE framing, no
            // session_ticket 0x0023, no psk_key_exchange_modes 0x002d).
            let mut exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(15);
            if let Some(host_name) = wire_sni {
                exts.push((EXT_SERVER_NAME, encode_sni_ext(host_name)));
            }
            exts.push((EXT_EXTENDED_MASTER_SECRET, Vec::new()));
            exts.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
            exts.push((
                EXT_SUPPORTED_GROUPS,
                encode_supported_groups_ext(profile, include_pq, grease_group),
            ));
            exts.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
            exts.push((EXT_ALPN, encode_alpn_ext()));
            exts.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));
            exts.push((
                EXT_DELEGATED_CREDENTIALS,
                vec![0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03],
            ));
            exts.push((EXT_SCT, Vec::new()));
            exts.push((
                EXT_KEY_SHARE,
                encode_key_share_ext(
                    profile,
                    include_pq,
                    hybrid_share,
                    x25519_pub,
                    p256_pub,
                    grease_group,
                ),
            ));
            exts.push((
                EXT_SUPPORTED_VERSIONS,
                encode_supported_versions_ext(profile, grease_version),
            ));
            exts.push((
                EXT_SIGNATURE_ALGORITHMS,
                encode_sig_algs_ext(profile, grease_sig_alg),
            ));
            exts.push((EXT_RECORD_SIZE_LIMIT, vec![0x40, 0x01]));
            // compress_certificate: zlib (0x0001), brotli (0x0002), zstd (0x0003)
            exts.push((
                EXT_COMPRESS_CERTIFICATE,
                encode_compress_certificate_ext(&[
                    CERT_COMP_ZLIB,
                    CERT_COMP_BROTLI,
                    CERT_COMP_ZSTD,
                ]),
            ));
            exts.push((EXT_ENCRYPTED_CLIENT_HELLO, build_grease_ech(rng, profile)?));
            Ok(exts)
        }
    }
}

/// Result of reading initial bytes from an accepted TCP stream prior to
/// deciding between stealth admission and transparent fallback.
pub struct ReadClientHelloOutcome {
    /// Every exact raw wire byte read from the socket (preserved intact for
    /// transparent forwarding to `fallback_dest` on rejection).
    pub raw_wire: BytesMut,
    /// Parsed `ClientHello` if the wire bytes formed a complete valid TLS 1.3
    /// `ClientHello`, or `None` if non-TLS / truncated / oversized.
    pub parsed: Option<ParsedClientHello>,
    /// Any trailing wire bytes read past the end of the `ClientHello` record(s).
    pub trailing_wire: BytesMut,
}

/// Parsed fields from a client's TLS 1.3 `ClientHello`.
#[derive(Debug, Clone)]
pub struct ParsedClientHello {
    /// Raw 4-byte-header + body handshake message for TLS 1.3 Transcript Hash.
    pub handshake_msg: Vec<u8>,
    /// Identical copy of `handshake_msg` with the 32-byte `legacy_session_id`
    /// zeroed out (AAD for stealth `session_id` AEAD verification).
    pub aad_zeroed_sid: Vec<u8>,
    /// 32-byte `ClientHello.random`.
    pub random: [u8; 32],
    /// 32-byte `ClientHello.legacy_session_id`.
    pub session_id: [u8; SESSION_ID_LEN],
    /// Offered TLS cipher suite IDs.
    pub cipher_suites: Vec<u16>,
    /// Offered SNI hostname, if present.
    pub sni: Option<String>,
    /// Offered ALPN protocol byte strings.
    pub alpn: Vec<Vec<u8>>,
    /// Offered `supported_groups`.
    pub supported_groups: Vec<u16>,
    /// Offered `key_share` entries `(group_id, public_key_bytes)`.
    pub key_shares: Vec<(u16, Vec<u8>)>,
    /// Offered `signature_algorithms`.
    pub signature_algorithms: Vec<u16>,
    /// Whether `supported_versions` advertises TLS 1.3 (`0x0304`).
    pub supports_tls13: bool,
    /// Client ephemeral X25519 public key used for stealth ECDH verification
    /// (prefers standalone `X25519` share, falling back to `X25519MLKEM768` tail).
    pub auth_x25519_pub: Option<[u8; X25519_KEY_LEN]>,
}

/// Tri-state result of inspecting buffered initial client bytes for a TLS 1.3
/// `ClientHello`.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ClientHelloReadStatus {
    /// Buffered bytes are a valid TLS 1.3 `ClientHello` prefix, but more wire
    /// bytes are required before parsing can complete.
    NeedMore,
    /// A complete TLS 1.3 `ClientHello` was parsed; carries the parsed fields
    /// and the number of wire bytes consumed across its TLS record(s).
    Parsed(ParsedClientHello, usize),
    /// Buffered bytes cannot form a valid stealth TLS 1.3 `ClientHello` (non-TLS
    /// header, invalid record length, handshake type != 0x01, TLS 1.2-only,
    /// `sid_len != 32`, malformed extensions, or multi-message overflow);
    /// forward buffered wire bytes to `fallback_dest` immediately.
    FallbackNow,
}

/// Reads initial wire bytes into caller-owned `raw_wire` until either a
/// complete TLS 1.3 `ClientHello` is parsed, fallback is triggered, EOF occurs,
/// or `MAX_CLIENT_HELLO_WIRE_BYTES` is reached. Never emits any bytes to `stream`.
///
/// Because `raw_wire` is owned by the caller, all buffered bytes remain intact
/// for forwarding to `fallback_dest` even if the caller times out or cancels
/// this future.
pub async fn read_client_hello_into_buffer<S: AsyncRead + Unpin>(
    stream: &mut S,
    raw_wire: &mut BytesMut,
) -> Result<Option<(ParsedClientHello, BytesMut)>, StealthError> {
    let mut scratch = [0_u8; 4096];
    loop {
        match try_parse_wire_client_hello(raw_wire) {
            ClientHelloReadStatus::Parsed(parsed, consumed) => {
                let trailing_wire = BytesMut::from(&raw_wire[consumed..]);
                return Ok(Some((parsed, trailing_wire)));
            }
            ClientHelloReadStatus::FallbackNow => return Ok(None),
            ClientHelloReadStatus::NeedMore => {}
        }
        if raw_wire.len() >= MAX_CLIENT_HELLO_WIRE_BYTES {
            return Ok(None);
        }
        let max_read = (MAX_CLIENT_HELLO_WIRE_BYTES - raw_wire.len()).min(scratch.len());
        let n = stream.read(&mut scratch[..max_read]).await?;
        if n == 0 {
            return Ok(None);
        }
        raw_wire.extend_from_slice(&scratch[..n]);
    }
}

/// Reads from `stream` until either a complete TLS `ClientHello` record is
/// buffered, non-TLS bytes are detected, EOF occurs, or `MAX_CLIENT_HELLO_WIRE_BYTES`
/// is reached. Never emits any bytes to `stream`.
pub async fn read_client_hello_from_stream<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<ReadClientHelloOutcome, StealthError> {
    let mut raw_wire = BytesMut::with_capacity(2048);
    match read_client_hello_into_buffer(stream, &mut raw_wire).await? {
        Some((parsed, trailing_wire)) => Ok(ReadClientHelloOutcome {
            raw_wire,
            parsed: Some(parsed),
            trailing_wire,
        }),
        None => Ok(ReadClientHelloOutcome {
            raw_wire,
            parsed: None,
            trailing_wire: BytesMut::new(),
        }),
    }
}

fn looks_like_tls_handshake_header(hdr: &[u8]) -> bool {
    if hdr.len() < 5 {
        return true;
    }
    if hdr[0] != CT_HANDSHAKE || hdr[1] != 0x03 || hdr[2] > 0x04 {
        return false;
    }
    let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    rec_len > 0 && rec_len <= MAX_CLIENT_HELLO_WIRE_BYTES
}

fn has_valid_partial_tls_header(partial: &[u8]) -> bool {
    if partial.is_empty() {
        return true;
    }
    if partial[0] != CT_HANDSHAKE {
        return false;
    }
    if partial.len() >= 2 && partial[1] != 0x03 {
        return false;
    }
    if partial.len() >= 3 && partial[2] > 0x04 {
        return false;
    }
    true
}

/// Inspects buffered wire bytes for one or more TLS handshake records carrying
/// a complete TLS 1.3 `ClientHello`, distinguishing `NeedMore` from
/// `FallbackNow` and `Parsed`.
#[allow(clippy::too_many_lines)]
pub fn try_parse_wire_client_hello(raw: &[u8]) -> ClientHelloReadStatus {
    if raw.is_empty() {
        return ClientHelloReadStatus::NeedMore;
    }
    if !has_valid_partial_tls_header(raw) {
        return ClientHelloReadStatus::FallbackNow;
    }
    if raw.len() < 5 {
        return ClientHelloReadStatus::NeedMore;
    }
    if !looks_like_tls_handshake_header(&raw[..5]) {
        return ClientHelloReadStatus::FallbackNow;
    }

    let mut wire_offset = 0_usize;
    let mut handshake_buf = Vec::new();
    let mut expected_hs_total: Option<usize> = None;

    while wire_offset < raw.len() {
        if wire_offset + 5 > raw.len() {
            if !has_valid_partial_tls_header(&raw[wire_offset..])
                || raw.len() >= MAX_CLIENT_HELLO_WIRE_BYTES
            {
                return ClientHelloReadStatus::FallbackNow;
            }
            return ClientHelloReadStatus::NeedMore;
        }
        let hdr = &raw[wire_offset..wire_offset + 5];
        if !looks_like_tls_handshake_header(hdr) {
            return ClientHelloReadStatus::FallbackNow;
        }
        let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if wire_offset + 5 + rec_len > MAX_CLIENT_HELLO_WIRE_BYTES {
            return ClientHelloReadStatus::FallbackNow;
        }
        if wire_offset + 5 + rec_len > raw.len() {
            // Fast-fail on handshake type != 0x01 or invalid 24-bit ClientHello length
            // even before the full TLS record has arrived.
            let avail = &raw[wire_offset + 5..];
            if expected_hs_total.is_none() {
                let first_byte = handshake_buf
                    .first()
                    .copied()
                    .or_else(|| avail.first().copied());
                if let Some(ht) = first_byte {
                    if ht != 0x01 {
                        return ClientHelloReadStatus::FallbackNow;
                    }
                }
                if handshake_buf.len() + avail.len() >= 4 {
                    let mut hs_hdr = [0_u8; 4];
                    for (i, slot) in hs_hdr.iter_mut().enumerate() {
                        *slot = if i < handshake_buf.len() {
                            handshake_buf[i]
                        } else {
                            avail[i - handshake_buf.len()]
                        };
                    }
                    let body_len = ((usize::from(hs_hdr[1])) << 16)
                        | ((usize::from(hs_hdr[2])) << 8)
                        | usize::from(hs_hdr[3]);
                    if body_len < 39 || 4 + body_len > MAX_CLIENT_HELLO_WIRE_BYTES {
                        return ClientHelloReadStatus::FallbackNow;
                    }
                }
            }
            if raw.len() >= MAX_CLIENT_HELLO_WIRE_BYTES {
                return ClientHelloReadStatus::FallbackNow;
            }
            return ClientHelloReadStatus::NeedMore;
        }
        handshake_buf.extend_from_slice(&raw[wire_offset + 5..wire_offset + 5 + rec_len]);
        wire_offset += 5 + rec_len;

        if expected_hs_total.is_none() && !handshake_buf.is_empty() {
            if handshake_buf[0] != 0x01 {
                return ClientHelloReadStatus::FallbackNow;
            }
            if handshake_buf.len() >= 4 {
                let body_len = ((usize::from(handshake_buf[1])) << 16)
                    | ((usize::from(handshake_buf[2])) << 8)
                    | usize::from(handshake_buf[3]);
                if body_len < 39 || 4 + body_len > MAX_CLIENT_HELLO_WIRE_BYTES {
                    return ClientHelloReadStatus::FallbackNow;
                }
                expected_hs_total = Some(4 + body_len);
            }
        }

        if let Some(total) = expected_hs_total {
            if handshake_buf.len() == total {
                return match parse_client_hello_handshake(&handshake_buf) {
                    Some(parsed) if parsed.supports_tls13 => {
                        ClientHelloReadStatus::Parsed(parsed, wire_offset)
                    }
                    _ => ClientHelloReadStatus::FallbackNow,
                };
            }
            if handshake_buf.len() > total {
                // Multiple handshake messages coalesced in one initial record is
                // unusual for TLS 1.3 ClientHello; treat as non-stealth fallback.
                return ClientHelloReadStatus::FallbackNow;
            }
        }
    }
    if raw.len() >= MAX_CLIENT_HELLO_WIRE_BYTES {
        ClientHelloReadStatus::FallbackNow
    } else {
        ClientHelloReadStatus::NeedMore
    }
}

/// Parses a complete raw `ClientHello` handshake message (`0x01 || len24 || body`).
#[allow(clippy::too_many_lines)]
pub fn parse_client_hello_handshake(handshake_msg: &[u8]) -> Option<ParsedClientHello> {
    if handshake_msg.len() < 4 || handshake_msg[0] != 0x01 {
        return None;
    }
    let body_len = ((usize::from(handshake_msg[1])) << 16)
        | ((usize::from(handshake_msg[2])) << 8)
        | usize::from(handshake_msg[3]);
    if handshake_msg.len() != 4 + body_len {
        return None;
    }

    let body = &handshake_msg[4..];

    // legacy_version (2) + random (32) + session_id_len (1)
    if body.len() < 35 {
        return None;
    }
    // RFC 8446 §4.1.2: TLS 1.3 ClientHello.legacy_version MUST be 0x0303.
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    if legacy_version != 0x0303 {
        return None;
    }
    let random: [u8; 32] = body[2..34].try_into().ok()?;
    let mut pos = 34_usize;

    let sid_len = usize::from(body[pos]);
    pos += 1;
    if sid_len != SESSION_ID_LEN || body.len() < pos + sid_len {
        return None;
    }
    let sid_offset_in_hs = 4 + pos;
    let session_id: [u8; SESSION_ID_LEN] = body[pos..pos + sid_len].try_into().ok()?;
    pos += sid_len;

    // cipher_suites
    if body.len() < pos + 2 {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if cs_len == 0 || cs_len % 2 != 0 || body.len() < pos + cs_len {
        return None;
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in body[pos..pos + cs_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pos += cs_len;

    // RFC 8446 §4.1.2: legacy_compression_methods MUST be a single null byte [0x00].
    if body.len() < pos + 1 {
        return None;
    }
    let comp_len = usize::from(body[pos]);
    pos += 1;
    if comp_len != 1 || body.len() < pos + comp_len || body[pos] != 0x00 {
        return None;
    }
    pos += comp_len;

    // extensions
    if body.len() < pos + 2 {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if body.len() != pos + ext_total {
        return None;
    }

    let mut sni = None;
    let mut alpn = Vec::new();
    let mut supported_groups = Vec::new();
    let mut key_shares = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut supports_tls13 = false;
    let mut seen_extensions = HashSet::new();

    let mut ext_pos = pos;
    let ext_end = pos + ext_total;
    while ext_pos < ext_end {
        if ext_pos + 4 > ext_end {
            return None;
        }
        let ext_type = u16::from_be_bytes([body[ext_pos], body[ext_pos + 1]]);
        // RFC 8446 §4.2: there MUST NOT be more than one extension of the same type.
        if !seen_extensions.insert(ext_type) {
            return None;
        }
        let ext_len = usize::from(u16::from_be_bytes([body[ext_pos + 2], body[ext_pos + 3]]));
        ext_pos += 4;
        if ext_pos + ext_len > ext_end {
            return None;
        }
        let ext_data = &body[ext_pos..ext_pos + ext_len];
        ext_pos += ext_len;

        match ext_type {
            EXT_SERVER_NAME => {
                sni = parse_sni_extension(ext_data).ok()?;
            }
            EXT_ALPN => {
                alpn = parse_alpn_extension(ext_data)?;
            }
            EXT_SUPPORTED_GROUPS => {
                supported_groups = parse_u16_list_extension(ext_data)?;
            }
            EXT_SIGNATURE_ALGORITHMS => {
                signature_algorithms = parse_u16_list_extension(ext_data)?;
            }
            EXT_SUPPORTED_VERSIONS => {
                supports_tls13 = parse_supported_versions_tls13(ext_data)?;
            }
            EXT_KEY_SHARE => {
                key_shares = parse_key_share_extension(ext_data)?;
            }
            _ => {}
        }
    }

    let auth_x25519_pub = extract_auth_x25519_pub(&key_shares);

    let mut aad_zeroed_sid = handshake_msg.to_vec();
    aad_zeroed_sid[sid_offset_in_hs..sid_offset_in_hs + SESSION_ID_LEN].fill(0);

    Some(ParsedClientHello {
        handshake_msg: handshake_msg.to_vec(),
        aad_zeroed_sid,
        random,
        session_id,
        cipher_suites,
        sni,
        alpn,
        supported_groups,
        key_shares,
        signature_algorithms,
        supports_tls13,
        auth_x25519_pub,
    })
}

/// Extracts and validates the normalized lowercase DNS SNI from a complete TLS
/// 1.2 or TLS 1.3 `ClientHello` record sequence (single or multi-record
/// handshake reassembly, arbitrary `legacy_session_id` length `0..=32`).
///
/// Returns `None` for non-TLS bytes, truncated/incomplete records, malformed
/// extensions, duplicate SNI entries, missing SNI, IP-literal SNIs, or invalid
/// DNS hostnames.
pub fn extract_tls_client_hello_sni(raw_wire: &[u8]) -> Option<String> {
    if raw_wire.len() < 5 || !looks_like_tls_handshake_header(&raw_wire[..5]) {
        return None;
    }

    let mut wire_offset = 0_usize;
    let mut handshake_buf = Vec::new();
    let mut expected_hs_total: Option<usize> = None;

    while wire_offset < raw_wire.len() {
        if wire_offset + 5 > raw_wire.len() {
            return None;
        }
        let hdr = &raw_wire[wire_offset..wire_offset + 5];
        if !looks_like_tls_handshake_header(hdr) {
            return None;
        }
        let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if wire_offset + 5 + rec_len > MAX_CLIENT_HELLO_WIRE_BYTES
            || wire_offset + 5 + rec_len > raw_wire.len()
        {
            return None;
        }

        handshake_buf.extend_from_slice(&raw_wire[wire_offset + 5..wire_offset + 5 + rec_len]);
        wire_offset += 5 + rec_len;

        if expected_hs_total.is_none() && !handshake_buf.is_empty() {
            if handshake_buf[0] != 0x01 {
                return None;
            }
            if handshake_buf.len() >= 4 {
                let body_len = ((usize::from(handshake_buf[1])) << 16)
                    | ((usize::from(handshake_buf[2])) << 8)
                    | usize::from(handshake_buf[3]);
                if body_len < 39 || 4 + body_len > MAX_CLIENT_HELLO_WIRE_BYTES {
                    return None;
                }
                expected_hs_total = Some(4 + body_len);
            }
        }

        if let Some(total) = expected_hs_total {
            if handshake_buf.len() == total {
                return parse_client_hello_sni_from_hs(&handshake_buf);
            }
            if handshake_buf.len() > total {
                return None;
            }
        }
    }

    None
}

fn parse_client_hello_sni_from_hs(handshake_msg: &[u8]) -> Option<String> {
    if handshake_msg.len() < 4 || handshake_msg[0] != 0x01 {
        return None;
    }
    let body_len = ((usize::from(handshake_msg[1])) << 16)
        | ((usize::from(handshake_msg[2])) << 8)
        | usize::from(handshake_msg[3]);
    if handshake_msg.len() != 4 + body_len {
        return None;
    }

    let body = &handshake_msg[4..];
    if body.len() < 35 {
        return None;
    }
    // legacy_version: TLS 1.0..1.2 (0x0301..=0x0303)
    if body[0] != 0x03 || !(0x01..=0x03).contains(&body[1]) {
        return None;
    }
    let sid_len = usize::from(body[34]);
    let mut pos = 35_usize;
    if sid_len > SESSION_ID_LEN || body.len() < pos + sid_len {
        return None;
    }
    pos += sid_len;

    // cipher_suites
    if body.len() < pos + 2 {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if cs_len == 0 || cs_len % 2 != 0 || body.len() < pos + cs_len {
        return None;
    }
    pos += cs_len;

    // compression_methods
    if body.len() < pos + 1 {
        return None;
    }
    let comp_len = usize::from(body[pos]);
    pos += 1;
    if comp_len == 0 || body.len() < pos + comp_len {
        return None;
    }
    pos += comp_len;

    // Extensionless TLS 1.2 ClientHello has no SNI.
    if pos == body.len() {
        return None;
    }
    if body.len() < pos + 2 {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if body.len() != pos + ext_total {
        return None;
    }

    let mut ext_pos = pos;
    let ext_end = pos + ext_total;
    let mut saw_sni_ext = false;
    let mut sni: Option<String> = None;

    while ext_pos < ext_end {
        if ext_pos + 4 > ext_end {
            return None;
        }
        let ext_type = u16::from_be_bytes([body[ext_pos], body[ext_pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[ext_pos + 2], body[ext_pos + 3]]));
        ext_pos += 4;
        if ext_pos + ext_len > ext_end {
            return None;
        }
        let ext_data = &body[ext_pos..ext_pos + ext_len];
        ext_pos += ext_len;

        if ext_type == EXT_SERVER_NAME {
            if saw_sni_ext {
                return None;
            }
            saw_sni_ext = true;
            sni = parse_strict_dns_sni_extension(ext_data).ok()?;
        }
    }

    sni
}

fn parse_strict_dns_sni_extension(data: &[u8]) -> Result<Option<String>, ()> {
    if data.len() < 2 {
        return Err(());
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if list_len == 0 || data.len() != 2 + list_len {
        return Err(());
    }
    let mut pos = 2_usize;
    let mut host: Option<String> = None;
    while pos < data.len() {
        if pos + 3 > data.len() {
            return Err(());
        }
        let name_type = data[pos];
        let name_len = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
        pos += 3;
        if pos + name_len > data.len() {
            return Err(());
        }
        if name_type == 0x00 {
            if host.is_some() || name_len == 0 {
                return Err(());
            }
            let raw_name = std::str::from_utf8(&data[pos..pos + name_len]).map_err(|_| ())?;
            host = Some(normalize_valid_dns_sni(raw_name).ok_or(())?);
        }
        pos += name_len;
    }
    Ok(host)
}

fn normalize_valid_dns_sni(raw: &str) -> Option<String> {
    if raw != raw.trim() || raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if raw.starts_with('.') || raw.ends_with('.') || is_ip_literal(raw) {
        return None;
    }
    for label in raw.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    if DnsName::try_from(raw).is_err() {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

fn extract_auth_x25519_pub(key_shares: &[(u16, Vec<u8>)]) -> Option<[u8; X25519_KEY_LEN]> {
    for (group, bytes) in key_shares {
        if *group == GROUP_X25519 && bytes.len() == X25519_KEY_LEN {
            return bytes.as_slice().try_into().ok();
        }
    }
    for (group, bytes) in key_shares {
        if *group == GROUP_X25519_MLKEM768 && bytes.len() == MLKEM768_ENCAP_LEN + X25519_KEY_LEN {
            return bytes[MLKEM768_ENCAP_LEN..].try_into().ok();
        }
    }
    None
}

fn parse_sni_extension(data: &[u8]) -> Result<Option<String>, ()> {
    if data.len() < 2 {
        return Err(());
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    // RFC 6066 §3: ServerNameList<1..2^16-1> must be non-empty.
    if list_len == 0 || data.len() != 2 + list_len {
        return Err(());
    }
    let mut pos = 2;
    let mut seen_name_types = [false; 256];
    let mut host = None;
    while pos < data.len() {
        if pos + 3 > data.len() {
            return Err(());
        }
        let name_type = data[pos];
        // RFC 6066 §3: ServerNameList MUST NOT contain duplicate name_types.
        if seen_name_types[usize::from(name_type)] {
            return Err(());
        }
        seen_name_types[usize::from(name_type)] = true;
        let name_len = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
        pos += 3;
        if pos + name_len > data.len() {
            return Err(());
        }
        if name_type == 0x00 {
            // RFC 6066 §3: HostName<1..2^16-1> must be non-empty.
            if name_len == 0 {
                return Err(());
            }
            let name = std::str::from_utf8(&data[pos..pos + name_len])
                .map_err(|_| ())?
                .to_owned();
            host = Some(name);
        }
        pos += name_len;
    }
    Ok(host)
}

fn parse_alpn_extension(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    if data.len() < 2 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if data.len() != 2 + list_len {
        return None;
    }
    let mut pos = 2;
    let mut out = Vec::new();
    while pos < data.len() {
        let len = usize::from(data[pos]);
        pos += 1;
        if len == 0 || pos + len > data.len() {
            return None;
        }
        out.push(data[pos..pos + len].to_vec());
        pos += len;
    }
    Some(out)
}

fn parse_u16_list_extension(data: &[u8]) -> Option<Vec<u16>> {
    if data.len() < 2 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if list_len % 2 != 0 || data.len() != 2 + list_len {
        return None;
    }
    let mut out = Vec::with_capacity(list_len / 2);
    for chunk in data[2..].chunks_exact(2) {
        out.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    Some(out)
}

fn parse_supported_versions_tls13(data: &[u8]) -> Option<bool> {
    if data.is_empty() {
        return None;
    }
    let list_len = usize::from(data[0]);
    if list_len % 2 != 0 || data.len() != 1 + list_len {
        return None;
    }
    for chunk in data[1..].chunks_exact(2) {
        if u16::from_be_bytes([chunk[0], chunk[1]]) == 0x0304 {
            return Some(true);
        }
    }
    Some(false)
}

fn parse_key_share_extension(data: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
    if data.len() < 2 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if data.len() != 2 + list_len {
        return None;
    }
    let mut pos = 2;
    let mut out = Vec::new();
    while pos < data.len() {
        if pos + 4 > data.len() {
            return None;
        }
        let group = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let key_len = usize::from(u16::from_be_bytes([data[pos + 2], data[pos + 3]]));
        pos += 4;
        if pos + key_len > data.len() {
            return None;
        }
        out.push((group, data[pos..pos + key_len].to_vec()));
        pos += key_len;
    }
    Some(out)
}
