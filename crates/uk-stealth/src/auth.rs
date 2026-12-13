//! `ClientHello` X25519 hidden authentication primitives.
//!
//! Clients derive an ephemeral per-connection `auth_key` from their TLS 1.3
//! `ClientHello.key_share` ephemeral X25519 private key `sk_c` and the server's
//! long-term X25519 public key `pk_s`:
//!
//! ```text
//! ecdhe    = X25519(sk_c, pk_s)
//! auth_key = HKDF-SHA256(ikm = ecdhe, salt = client_hello.random[..20], info = "uk/stealth/v1/auth")
//! nonce    = client_hello.random[20..32]
//! aad      = raw_client_hello_with_zeroed_session_id
//! session_id = AES-128-GCM.Seal(auth_key[..16], nonce, version || flags || ts_u32 || short_id || reserved, aad)
//! ```
//!
//! Binding the full raw `ClientHello` (with `session_id` zeroed) as AAD
//! guarantees that a MITM cannot inject or reorder `supported_groups` or
//! `key_share` entries without invalidating authentication.

use std::fmt;

use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement,
    hkdf::{HKDF_SHA256, KeyType, Salt},
};
use rand::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::StealthError;

/// Current stealth authentication payload version byte.
pub const STEALTH_AUTH_VERSION: u8 = 1;

/// Length of an X25519 raw key in bytes.
pub const X25519_KEY_LEN: usize = 32;

/// Length of a per-user `short_id` in bytes.
pub const SHORT_ID_LEN: usize = 8;

/// Length of the plaintext stealth auth payload (16 bytes -> 32 bytes with 16-byte GCM tag).
pub const AUTH_PLAINTEXT_LEN: usize = 16;

/// Length of the TLS 1.3 `legacy_session_id` carrying ciphertext + GCM tag.
pub const SESSION_ID_LEN: usize = 32;

const AUTH_HKDF_INFO: &[u8] = b"uk/stealth/v1/auth";

/// HKDF output length marker for 32-byte derived keys.
struct Len32;

impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// Server long-term X25519 private key (32 raw bytes, scrubbed on drop).
#[derive(Clone)]
pub struct StealthPrivateKey {
    raw: Zeroizing<[u8; X25519_KEY_LEN]>,
}

impl fmt::Debug for StealthPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StealthPrivateKey(<redacted>)")
    }
}

impl StealthPrivateKey {
    /// Generates a fresh random X25519 private key.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, StealthError> {
        let mut raw = Zeroizing::new([0_u8; X25519_KEY_LEN]);
        rng.fill_bytes(&mut *raw);
        Self::from_bytes(*raw)
    }

    /// Constructs a private key from 32 raw X25519 bytes and validates that
    /// `aws-lc-rs` accepts it.
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Result<Self, StealthError> {
        let raw = Zeroizing::new(bytes);
        let key = Self { raw };
        let _ = key.to_agreement_key()?;
        Ok(key)
    }

    /// Parses a 64-character hex string (ignoring surrounding whitespace).
    pub fn from_hex(text: &str) -> Result<Self, StealthError> {
        let bytes = parse_fixed_hex::<X25519_KEY_LEN>(text.trim())
            .ok_or(StealthError::InvalidKey("expected 64 hex characters"))?;
        Self::from_bytes(bytes)
    }

    /// Encodes the raw private key as lowercase hex inside a zeroizing buffer.
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_hex(&*self.raw))
    }

    /// Derives the corresponding 32-byte X25519 public key.
    pub fn public_key(&self) -> Result<StealthPublicKey, StealthError> {
        let priv_key = self.to_agreement_key()?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| StealthError::Crypto("x25519 compute_public_key"))?;
        let raw: [u8; X25519_KEY_LEN] = pub_key
            .as_ref()
            .try_into()
            .map_err(|_| StealthError::Crypto("unexpected x25519 public key length"))?;
        Ok(StealthPublicKey(raw))
    }

    /// Derives the corresponding 32-byte X25519 public key encoded as 64
    /// lowercase hex characters.
    pub fn public_key_hex(&self) -> Result<String, StealthError> {
        Ok(self.public_key()?.to_hex())
    }

    /// Computes `X25519(self, peer_public)`.
    pub fn agree(
        &self,
        peer_public: &[u8; X25519_KEY_LEN],
    ) -> Result<Zeroizing<[u8; 32]>, StealthError> {
        let priv_key = self.to_agreement_key()?;
        x25519_agree(&priv_key, peer_public)
    }

    fn to_agreement_key(&self) -> Result<agreement::PrivateKey, StealthError> {
        agreement::PrivateKey::from_private_key(&agreement::X25519, &*self.raw)
            .map_err(|_| StealthError::InvalidKey("invalid X25519 private key bytes"))
    }
}

/// Server long-term X25519 public key configured on clients.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StealthPublicKey(pub [u8; X25519_KEY_LEN]);

impl fmt::Debug for StealthPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StealthPublicKey({})", self.to_hex())
    }
}

impl StealthPublicKey {
    /// Parses a 64-character hex string.
    pub fn from_hex(text: &str) -> Result<Self, StealthError> {
        let bytes = parse_fixed_hex::<X25519_KEY_LEN>(text.trim())
            .ok_or(StealthError::InvalidKey("expected 64 hex characters"))?;
        Ok(Self(bytes))
    }

    /// Encodes the public key as lowercase hex.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Returns the raw 32-byte public key.
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

/// 8-byte per-user stealth admission identifier (scrubbed on drop).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ShortId(pub [u8; SHORT_ID_LEN]);

impl Drop for ShortId {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ShortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShortId(<redacted>)")
    }
}

impl ShortId {
    /// Generates a fresh random 8-byte `short_id`.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0_u8; SHORT_ID_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Parses a 16-character hex string.
    pub fn from_hex(text: &str) -> Result<Self, StealthError> {
        let bytes = parse_fixed_hex::<SHORT_ID_LEN>(text.trim()).ok_or_else(|| {
            StealthError::InvalidShortId("expected 16 hex characters (8 bytes)".to_owned())
        })?;
        Ok(Self(bytes))
    }

    /// Encodes the `short_id` as 16 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Returns the raw 8-byte identifier.
    pub const fn as_bytes(&self) -> &[u8; SHORT_ID_LEN] {
        &self.0
    }
}

/// Plaintext metadata sealed inside `ClientHello.legacy_session_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPayload {
    /// Protocol version (`STEALTH_AUTH_VERSION`).
    pub version: u8,
    /// Reserved flags (must be 0 in v1).
    pub flags: u8,
    /// Client Unix timestamp in seconds (truncated to `u32` — valid until 2106).
    pub timestamp: u32,
    /// Per-user admission `short_id`.
    pub short_id: ShortId,
}

impl AuthPayload {
    /// Creates a new v1 payload for `short_id` at `unix_now`.
    pub fn new(short_id: ShortId, unix_now: u64) -> Self {
        Self {
            version: STEALTH_AUTH_VERSION,
            flags: 0,
            timestamp: u32::try_from(unix_now).unwrap_or(u32::MAX),
            short_id,
        }
    }

    /// Encodes the payload into exactly 16 bytes.
    pub fn encode(&self) -> [u8; AUTH_PLAINTEXT_LEN] {
        let mut out = [0_u8; AUTH_PLAINTEXT_LEN];
        out[0] = self.version;
        out[1] = self.flags;
        out[2..6].copy_from_slice(&self.timestamp.to_be_bytes());
        out[6..14].copy_from_slice(&self.short_id.0);
        // out[14..16] = reserved zeros
        out
    }

    /// Decodes a 16-byte plaintext payload and validates version/flags/reserved bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, StealthError> {
        if bytes.len() != AUTH_PLAINTEXT_LEN {
            return Err(StealthError::AuthFailed);
        }
        let version = bytes[0];
        let flags = bytes[1];
        if version != STEALTH_AUTH_VERSION || flags != 0 || bytes[14] != 0 || bytes[15] != 0 {
            return Err(StealthError::AuthFailed);
        }
        let timestamp = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let mut short_id = [0_u8; SHORT_ID_LEN];
        short_id.copy_from_slice(&bytes[6..14]);
        Ok(Self {
            version,
            flags,
            timestamp,
            short_id: ShortId(short_id),
        })
    }
}

/// Computes an X25519 shared secret using `aws-lc-rs`.
pub fn x25519_agree(
    private_key: &agreement::PrivateKey,
    peer_public: &[u8; X25519_KEY_LEN],
) -> Result<Zeroizing<[u8; 32]>, StealthError> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer_public);
    agreement::agree(
        private_key,
        peer,
        StealthError::Crypto("x25519 agree"),
        |shared| {
            let arr: [u8; 32] = shared
                .try_into()
                .map_err(|_| StealthError::Crypto("x25519 shared secret length"))?;
            Ok(Zeroizing::new(arr))
        },
    )
}

/// Derives the 32-byte per-connection `auth_key` via HKDF-SHA256.
pub fn derive_auth_key(
    ecdhe_shared: &[u8; 32],
    random_salt_20: &[u8; 20],
) -> Result<Zeroizing<[u8; 32]>, StealthError> {
    let salt = Salt::new(HKDF_SHA256, random_salt_20);
    let prk = salt.extract(ecdhe_shared);
    let okm = prk
        .expand(&[AUTH_HKDF_INFO], Len32)
        .map_err(|_| StealthError::Crypto("hkdf expand auth_key"))?;
    let mut key = Zeroizing::new([0_u8; 32]);
    okm.fill(&mut *key)
        .map_err(|_| StealthError::Crypto("hkdf fill auth_key"))?;
    Ok(key)
}

/// Encrypts `payload` into a 32-byte `legacy_session_id` using AES-128-GCM
/// with `client_hello_aad` (the raw `ClientHello` with its 32-byte `session_id`
/// zeroed).
pub fn seal_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8; 12],
    payload: &AuthPayload,
    client_hello_aad: &[u8],
) -> Result<[u8; SESSION_ID_LEN], StealthError> {
    let unbound = UnboundKey::new(&AES_128_GCM, &auth_key[..16])
        .map_err(|_| StealthError::Crypto("aes-128-gcm key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_12);
    let mut encoded = Zeroizing::new(payload.encode());
    let mut buf = Zeroizing::new(Vec::with_capacity(SESSION_ID_LEN));
    buf.extend_from_slice(&*encoded);
    encoded.zeroize();
    key.seal_in_place_append_tag(nonce, Aad::from(client_hello_aad), &mut *buf)
        .map_err(|_| StealthError::Crypto("aes-128-gcm seal"))?;
    let out: [u8; SESSION_ID_LEN] = buf
        .as_slice()
        .try_into()
        .map_err(|_| StealthError::Crypto("unexpected sealed session_id length"))?;
    Ok(out)
}

/// Verifies and decrypts a 32-byte `legacy_session_id` using AES-128-GCM.
pub fn open_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8; 12],
    session_id: &[u8; SESSION_ID_LEN],
    client_hello_aad: &[u8],
) -> Result<AuthPayload, StealthError> {
    let unbound = UnboundKey::new(&AES_128_GCM, &auth_key[..16])
        .map_err(|_| StealthError::Crypto("aes-128-gcm key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_12);
    let mut buf = Zeroizing::new(*session_id);
    let plaintext = key
        .open_in_place(nonce, Aad::from(client_hello_aad), &mut *buf)
        .map_err(|_| StealthError::AuthFailed)?;
    AuthPayload::decode(plaintext)
}

/// Validates that `client_ts` is within `±skew_seconds` (inclusive) of
/// `now_unix`.
///
/// Because `now_unix` is truncated to whole Unix seconds, a single `client_ts`
/// can remain valid across up to `2 * skew_seconds + 1` continuous seconds.
/// Pair this check with a [`crate::replay::StealthReplayCache`] whose monotonic
/// retention is at least [`crate::replay::min_replay_retention`]`(skew_seconds)`.
pub fn check_timestamp_skew(
    client_ts: u32,
    now_unix: u64,
    skew_seconds: u64,
) -> Result<(), StealthError> {
    let diff = u64::from(client_ts).abs_diff(now_unix);
    if diff <= skew_seconds {
        Ok(())
    } else {
        Err(StealthError::ClockSkew)
    }
}

/// Scans `allowed` in constant time without early exit, returning the index of
/// the matching `short_id` if present.
pub fn find_short_id_ct(allowed: &[ShortId], candidate: &ShortId) -> Option<usize> {
    let mut found = false;
    let mut found_idx = 0_usize;
    for (idx, item) in allowed.iter().enumerate() {
        let eq = bool::from(item.0.ct_eq(&candidate.0));
        if eq {
            found = true;
            found_idx = idx;
        }
    }
    found.then_some(found_idx)
}

/// Parses a fixed-length hex string (case-insensitive, no whitespace/colons).
pub(crate) fn parse_fixed_hex<const N: usize>(input: &str) -> Option<[u8; N]> {
    if input.len() != N * 2 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = [0_u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes raw bytes as lowercase hex.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_payload_decode_and_skew_and_ct_helpers() {
        let sid = ShortId([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        let payload = AuthPayload::new(sid.clone(), 1_750_000_123);
        let encoded = payload.encode();
        assert_eq!(AuthPayload::decode(&encoded).unwrap(), payload);

        // Wrong lengths
        assert!(matches!(
            AuthPayload::decode(&encoded[..15]),
            Err(StealthError::AuthFailed)
        ));
        let mut too_long = encoded.to_vec();
        too_long.push(0);
        assert!(matches!(
            AuthPayload::decode(&too_long),
            Err(StealthError::AuthFailed)
        ));

        // Bad version, flags, and reserved bytes
        for (idx, val) in [(0, 2_u8), (1, 1), (14, 1), (15, 0xff)] {
            let mut bad = encoded;
            bad[idx] = val;
            assert!(
                matches!(AuthPayload::decode(&bad), Err(StealthError::AuthFailed)),
                "byte {idx}={val} must fail decode"
            );
        }

        // Exact skew boundary (diff == skew allowed, skew + 1 rejected)
        check_timestamp_skew(1_000, 1_030, 30).unwrap();
        check_timestamp_skew(1_060, 1_030, 30).unwrap();
        assert!(matches!(
            check_timestamp_skew(999, 1_030, 30),
            Err(StealthError::ClockSkew)
        ));
        assert!(matches!(
            check_timestamp_skew(1_061, 1_030, 30),
            Err(StealthError::ClockSkew)
        ));

        // Constant-time short_id lookup
        let s1 = ShortId([1_u8; 8]);
        let s2 = ShortId([2_u8; 8]);
        let s3 = ShortId([3_u8; 8]);
        let allowed = [s1.clone(), s2.clone(), s3];
        assert_eq!(find_short_id_ct(&[], &s1), None);
        assert_eq!(find_short_id_ct(&allowed, &s2), Some(1));
        assert_eq!(find_short_id_ct(&allowed, &sid), None);

        // X25519 low-order all-zero public key must be rejected
        let priv_k = agreement::PrivateKey::generate(&agreement::X25519).expect("x25519 keygen");
        assert!(matches!(
            x25519_agree(&priv_k, &[0_u8; X25519_KEY_LEN]),
            Err(StealthError::Crypto(_))
        ));
    }
}
