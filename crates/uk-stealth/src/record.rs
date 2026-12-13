//! RFC 8446 TLS 1.3 record framing, AEAD cipher state, inner zero padding
//! (RFC 8446 §5.4), and post-handshake async stream (`StealthStream`).

use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroizing;

use crate::{
    error::StealthError,
    key_schedule::{CipherSuite, KeyUsageLimits, derive_traffic_keys, next_application_secret},
};

/// TLS outer record content type: `change_cipher_spec` (20).
pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
/// TLS outer record content type: `alert` (21).
pub const CT_ALERT: u8 = 21;
/// TLS outer record content type: `handshake` (22).
pub const CT_HANDSHAKE: u8 = 22;
/// TLS outer record content type: `application_data` (23).
pub const CT_APPLICATION_DATA: u8 = 23;

/// TLS 1.2 legacy record version used on wire for TLS 1.3 records.
pub const LEGACY_RECORD_VERSION: [u8; 2] = [0x03, 0x03];

/// Maximum RFC 8446 plaintext fragment length (16 KiB).
pub const MAX_PLAINTEXT_LEN: usize = 16_384;

/// Maximum RFC 8446 ciphertext record payload length (`16384 + 256`).
pub const MAX_CIPHERTEXT_LEN: usize = 16_384 + 256;

/// AEAD tag overhead (16 bytes for AES-GCM and ChaCha20-Poly1305).
pub const AEAD_TAG_LEN: usize = 16;

/// Maximum TLS 1.3 ciphertext payload length producible by 16-byte-tag AEADs
/// (`MAX_PLAINTEXT_LEN + 1B inner_type + AEAD_TAG_LEN = 16401`).
pub(crate) const MAX_AEAD_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + 1 + AEAD_TAG_LEN;

/// Maximum buffered outbound wire bytes allowed when queueing peer-triggered
/// post-handshake `KeyUpdate` responses (`64 KiB`).
const MAX_PENDING_CONTROL_WRITE_BYTES: usize = 64 * 1024;

/// Maximum number of undrained peer-triggered reciprocal `KeyUpdate` responses
/// permitted while `wire_write_buf` remains backed up.
const MAX_PENDING_KEY_UPDATES: usize = 4;

/// Encrypted wire length of a single 5-byte `KeyUpdate` handshake record
/// (`5B header + 5B payload + 1B inner_type + 16B AEAD tag = 27B`).
const KEY_UPDATE_WIRE_RECORD_LEN: usize = 5 + 5 + 1 + AEAD_TAG_LEN;

/// Encrypted wire length of a single 2-byte TLS alert record
/// (`5B header + 2B payload + 1B inner_type + 16B AEAD tag = 24B`).
const ALERT_WIRE_RECORD_LEN: usize = 5 + 2 + 1 + AEAD_TAG_LEN;

/// Zero-`unsafe` [`AsyncWrite`] (and transparent [`AsyncRead`]) wrapper that
/// checks `tokio::time::Instant::now() >= deadline` before every `poll_write`,
/// `poll_write_vectored`, `poll_flush`, and `poll_shutdown` delegates to the
/// inner transport.
///
/// Tokio's `timeout_at` polls its inner future once before checking an elapsed
/// timer; wrapping Stage-2 probing streams in `DeadlineWriter` guarantees that
/// a previously `Pending` write/flush resumed at or after `deadline` writes
/// zero bytes to the wire and returns [`io::ErrorKind::TimedOut`].
pub(crate) struct DeadlineWriter<W> {
    inner: W,
    deadline: Option<tokio::time::Instant>,
}

impl<W> DeadlineWriter<W> {
    pub(crate) const fn new(inner: W, deadline: tokio::time::Instant) -> Self {
        Self {
            inner,
            deadline: Some(deadline),
        }
    }

    pub(crate) const fn with_optional_deadline(
        inner: W,
        deadline: Option<tokio::time::Instant>,
    ) -> Self {
        Self { inner, deadline }
    }

    fn check_deadline(&self) -> io::Result<()> {
        if self
            .deadline
            .is_some_and(|limit| tokio::time::Instant::now() >= limit)
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "deadline expired before transport write/flush",
            ));
        }
        Ok(())
    }
}

impl<W: AsyncRead + Unpin> AsyncRead for DeadlineWriter<W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for DeadlineWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(err) = self.check_deadline() {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let Err(err) = self.check_deadline() {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_deadline() {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_deadline() {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Maximum number of consecutive non-progressing ("useless") TLS records
/// permitted during handshake or post-handshake before aborting with
/// `unexpected_message(10)`.
pub const MAX_USELESS_RECORDS: usize = 32;

/// TLS alert severity levels (RFC 8446 §6).
const ALERT_LEVEL_WARNING: u8 = 1;
const ALERT_LEVEL_FATAL: u8 = 2;

/// RFC 8446 §6 TLS alert descriptions emitted on protocol, cryptographic, and
/// certificate errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum TlsAlert {
    CloseNotify = 0,
    UnexpectedMessage = 10,
    BadRecordMac = 20,
    RecordOverflow = 22,
    HandshakeFailure = 40,
    BadCertificate = 42,
    CertificateUnknown = 46,
    IllegalParameter = 47,
    UnknownCa = 48,
    DecodeError = 50,
    DecryptError = 51,
    ProtocolVersion = 70,
    InternalError = 80,
    UserCanceled = 90,
    MissingExtension = 109,
    UnsupportedExtension = 110,
    NoApplicationProtocol = 120,
}

/// Handshake message type: `NewSessionTicket` (4).
pub(crate) const HS_NEW_SESSION_TICKET: u8 = 4;
/// Handshake message type: `KeyUpdate` (24).
const HS_KEY_UPDATE: u8 = 24;

/// Middlebox-compatibility fake `ChangeCipherSpec` record (RFC 8446 §5).
pub(crate) const FAKE_CCS_RECORD: [u8; 6] = [CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];

/// Maximum number of encrypted record lengths tracked during handshake probing.
const MAX_TRACKED_RECORD_LENS: usize = 64;

/// Bounded wait for best-effort fatal alert writes during handshake errors.
const HANDSHAKE_ALERT_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);

/// One-directional TLS 1.3 AEAD record cipher.
pub struct RecordCipher {
    suite: CipherSuite,
    secret: Zeroizing<Vec<u8>>,
    key: LessSafeKey,
    iv: Zeroizing<[u8; 12]>,
    seq: u64,
    records_encrypted: u64,
    bytes_encrypted: u64,
    rekey_limits: KeyUsageLimits,
}

impl RecordCipher {
    /// Initializes a cipher direction from a TLS 1.3 traffic secret.
    pub fn from_secret(
        suite: CipherSuite,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<Self, StealthError> {
        let tk = derive_traffic_keys(suite, &secret)?;
        let unbound = UnboundKey::new(suite.aead_algorithm(), &tk.key)
            .map_err(|_| StealthError::Crypto("record aead unbound key"))?;
        Ok(Self {
            suite,
            secret,
            key: LessSafeKey::new(unbound),
            iv: tk.iv,
            seq: 0,
            records_encrypted: 0,
            bytes_encrypted: 0,
            rekey_limits: suite.proactive_key_update_limits(),
        })
    }

    /// Advances keys via RFC 8446 §7.2 `KeyUpdate` and resets sequence and
    /// per-key encryption usage counters.
    pub fn update_keys(&mut self) -> Result<(), StealthError> {
        let next = next_application_secret(self.suite, &self.secret)?;
        let tk = derive_traffic_keys(self.suite, &next)?;
        let unbound = UnboundKey::new(self.suite.aead_algorithm(), &tk.key)
            .map_err(|_| StealthError::Crypto("record key update unbound key"))?;
        self.secret = next;
        self.key = LessSafeKey::new(unbound);
        self.iv = tk.iv;
        self.seq = 0;
        self.records_encrypted = 0;
        self.bytes_encrypted = 0;
        Ok(())
    }

    /// Number of TLS 1.3 records encrypted under the current traffic key.
    pub const fn records_encrypted(&self) -> u64 {
        self.records_encrypted
    }

    /// Cumulative inner plaintext bytes (payload + inner type + padding)
    /// encrypted under the current traffic key.
    pub const fn bytes_encrypted(&self) -> u64 {
        self.bytes_encrypted
    }

    /// Returns whether encrypting another record of `next_inner_len` inner
    /// plaintext bytes should trigger a proactive RFC 8446 §5.5 `KeyUpdate(0)`
    /// before sealing.
    pub(crate) fn needs_proactive_key_update(&self, next_inner_len: usize) -> bool {
        if self.records_encrypted == 0 {
            return false;
        }
        self.records_encrypted >= self.rekey_limits.max_records
            || self.bytes_encrypted >= self.rekey_limits.max_bytes
            || self.bytes_encrypted.saturating_add(next_inner_len as u64)
                > self.rekey_limits.max_bytes
    }

    #[cfg(test)]
    pub(crate) const fn rekey_limits(&self) -> KeyUsageLimits {
        self.rekey_limits
    }

    #[cfg(test)]
    pub(crate) fn set_rekey_limits_for_test(&mut self, max_records: u64, max_bytes: u64) {
        self.rekey_limits = KeyUsageLimits {
            max_records: max_records.max(1),
            max_bytes: max_bytes.max(1),
        };
    }

    fn next_nonce(&mut self) -> Result<Nonce, StealthError> {
        let seq = self.seq;
        self.seq = self.seq.checked_add(1).ok_or(StealthError::Protocol(
            "TLS record sequence overflow".to_owned(),
        ))?;
        let mut nonce = *self.iv;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    /// Encrypts one TLS 1.3 record with optional RFC 8446 §5.4 trailing zero
    /// padding, returning the full wire record (5-byte header + ciphertext + tag).
    ///
    /// Caller must ensure `payload.len() + 1 + pad_len <= MAX_PLAINTEXT_LEN + 1`.
    pub fn encrypt_record(
        &mut self,
        inner_type: u8,
        payload: &[u8],
        pad_len: usize,
    ) -> Result<Vec<u8>, StealthError> {
        let inner_len = payload
            .len()
            .checked_add(1)
            .and_then(|v| v.checked_add(pad_len))
            .ok_or_else(|| StealthError::Protocol("record length overflow".to_owned()))?;
        if inner_len > MAX_PLAINTEXT_LEN + 1 {
            return Err(StealthError::Protocol(
                "encrypted record exceeds RFC 8446 plaintext bound".to_owned(),
            ));
        }
        let ciphertext_len = inner_len + AEAD_TAG_LEN;
        let header = [
            CT_APPLICATION_DATA,
            LEGACY_RECORD_VERSION[0],
            LEGACY_RECORD_VERSION[1],
            (ciphertext_len >> 8) as u8,
            (ciphertext_len & 0xff) as u8,
        ];

        let mut buf = Vec::with_capacity(5 + ciphertext_len);
        buf.extend_from_slice(&header);
        buf.extend_from_slice(payload);
        buf.push(inner_type);
        buf.resize(5 + inner_len, 0_u8);

        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&header), &mut buf[5..])
            .map_err(|_| StealthError::Crypto("record aead seal"))?;
        buf.extend_from_slice(tag.as_ref());
        self.records_encrypted = self.records_encrypted.saturating_add(1);
        self.bytes_encrypted = self.bytes_encrypted.saturating_add(inner_len as u64);
        Ok(buf)
    }

    /// Encrypts up to `MAX_PLAINTEXT_LEN` bytes across `bufs` (skipping empty
    /// slices) into a single TLS 1.3 record, returning `(wire_record, consumed_bytes)`.
    pub fn encrypt_slices(
        &mut self,
        inner_type: u8,
        bufs: &[io::IoSlice<'_>],
    ) -> Result<(Vec<u8>, usize), StealthError> {
        self.encrypt_slices_with_limit(inner_type, bufs, MAX_PLAINTEXT_LEN)
    }

    /// Encrypts up to `max_payload_len.clamp(1, MAX_PLAINTEXT_LEN)` bytes across
    /// `bufs` (skipping empty slices) into a single TLS 1.3 record, returning
    /// `(wire_record, consumed_bytes)`.
    ///
    /// Used by `StealthStream` to honor RFC 8449 §4 peer `record_size_limit`
    /// caps (`max_payload_len = limit - 1`) while preserving the full
    /// `MAX_PLAINTEXT_LEN` fast path when no smaller limit was negotiated.
    pub fn encrypt_slices_with_limit(
        &mut self,
        inner_type: u8,
        bufs: &[io::IoSlice<'_>],
        max_payload_len: usize,
    ) -> Result<(Vec<u8>, usize), StealthError> {
        let total = planned_slice_payload_len_with_limit(bufs, max_payload_len);
        if total == 0 {
            return Ok((Vec::new(), 0));
        }

        let inner_len = total + 1;
        let ciphertext_len = inner_len + AEAD_TAG_LEN;
        let header = [
            CT_APPLICATION_DATA,
            LEGACY_RECORD_VERSION[0],
            LEGACY_RECORD_VERSION[1],
            (ciphertext_len >> 8) as u8,
            (ciphertext_len & 0xff) as u8,
        ];

        let mut buf = Vec::with_capacity(5 + ciphertext_len);
        buf.extend_from_slice(&header);
        let mut remaining = total;
        for slice in bufs {
            if slice.is_empty() || remaining == 0 {
                continue;
            }
            let take = slice.len().min(remaining);
            buf.extend_from_slice(&slice[..take]);
            remaining -= take;
        }
        buf.push(inner_type);

        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&header), &mut buf[5..])
            .map_err(|_| StealthError::Crypto("record aead seal"))?;
        buf.extend_from_slice(tag.as_ref());
        self.records_encrypted = self.records_encrypted.saturating_add(1);
        self.bytes_encrypted = self.bytes_encrypted.saturating_add(inner_len as u64);
        Ok((buf, total))
    }

    /// Decrypts one TLS 1.3 ciphertext record (given its 5-byte outer header and
    /// ciphertext payload), strips RFC 8446 §5.4 trailing zeros, and returns
    /// `(inner_content_type, plaintext)`.
    pub fn decrypt_record(
        &mut self,
        header: [u8; 5],
        ciphertext: &mut [u8],
    ) -> Result<(u8, Vec<u8>), StealthError> {
        self.decrypt_record_with_alert(header, ciphertext)
            .map_err(|(_, err)| err)
    }

    pub(crate) fn decrypt_record_with_alert(
        &mut self,
        header: [u8; 5],
        ciphertext: &mut [u8],
    ) -> Result<(u8, Vec<u8>), (TlsAlert, StealthError)> {
        if [header[1], header[2]] != LEGACY_RECORD_VERSION {
            return Err((
                TlsAlert::ProtocolVersion,
                StealthError::Protocol(format!(
                    "invalid TLS legacy_record_version: 0x{:02x}{:02x}",
                    header[1], header[2]
                )),
            ));
        }
        if ciphertext.len() > MAX_CIPHERTEXT_LEN {
            return Err((
                TlsAlert::RecordOverflow,
                StealthError::Protocol("oversized TLS 1.3 ciphertext record".to_owned()),
            ));
        }
        if ciphertext.len() < AEAD_TAG_LEN + 1 {
            return Err((
                TlsAlert::BadRecordMac,
                StealthError::Protocol("truncated TLS 1.3 ciphertext record".to_owned()),
            ));
        }
        let nonce = self
            .next_nonce()
            .map_err(|err| (TlsAlert::InternalError, err))?;
        let plaintext = self
            .key
            .open_in_place(nonce, Aad::from(&header), ciphertext)
            .map_err(|_| {
                (
                    TlsAlert::BadRecordMac,
                    StealthError::Protocol("TLS 1.3 record decryption failed".to_owned()),
                )
            })?;
        if plaintext.len() > MAX_PLAINTEXT_LEN + 1 {
            return Err((
                TlsAlert::RecordOverflow,
                StealthError::Protocol(
                    "TLS 1.3 decrypted inner plaintext exceeds limit".to_owned(),
                ),
            ));
        }
        let mut end = plaintext.len();
        while end > 0 && plaintext[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err((
                TlsAlert::UnexpectedMessage,
                StealthError::Protocol("TLS 1.3 record missing inner content type".to_owned()),
            ));
        }
        let inner_type = plaintext[end - 1];
        Ok((inner_type, plaintext[..end - 1].to_vec()))
    }
}

/// Low-level handshake record I/O helper operating over an async stream with
/// optional pre-buffered bytes.
#[allow(clippy::struct_excessive_bools)]
pub struct HandshakeIo<S> {
    stream: S,
    read_buf: BytesMut,
    read_cipher: Option<RecordCipher>,
    write_cipher: Option<RecordCipher>,
    /// Cumulative ciphertext bytes read from encrypted handshake records
    /// (used by `probe.rs` to measure a real target site's Server Flight).
    encrypted_bytes_read: usize,
    /// Ordered ciphertext payload lengths (excluding 5B TLS record header) of
    /// encrypted records observed during handshake / post-handshake probing.
    encrypted_record_lens: Vec<usize>,
    useless_records: usize,
    alerts_encrypted: bool,
    fatal_alert_sent: bool,
    handshake_complete: bool,
    observed_peer_ccs: bool,
}

impl<S> HandshakeIo<S> {
    /// Creates a new handshake I/O wrapper with optional already-read bytes.
    pub fn new(stream: S, prefix: BytesMut) -> Self {
        Self {
            stream,
            read_buf: prefix,
            read_cipher: None,
            write_cipher: None,
            encrypted_bytes_read: 0,
            encrypted_record_lens: Vec::new(),
            useless_records: 0,
            alerts_encrypted: false,
            fatal_alert_sent: false,
            handshake_complete: false,
            observed_peer_ccs: false,
        }
    }

    /// Installs the inbound decryption cipher.
    pub fn set_read_cipher(&mut self, cipher: RecordCipher) {
        self.read_cipher = Some(cipher);
    }

    /// Installs the outbound encryption cipher.
    ///
    /// Does not automatically switch alert emission to encrypted mode so the
    /// server can build and sign its encrypted flight while still emitting
    /// plaintext alerts if flight construction fails before `ServerHello` is
    /// written to the wire. Call `enable_encrypted_alerts` once the peer can
    /// decrypt handshake alerts.
    pub fn set_write_cipher(&mut self, cipher: RecordCipher) {
        self.write_cipher = Some(cipher);
    }

    /// Consumes and returns the current outbound encryption cipher, if installed.
    pub(crate) fn take_write_cipher(&mut self) -> Option<RecordCipher> {
        self.write_cipher.take()
    }

    /// Marks outbound TLS alerts as encrypted under `write_cipher`.
    pub(crate) fn enable_encrypted_alerts(&mut self) {
        self.alerts_encrypted = true;
    }

    /// Marks the TLS 1.3 handshake as complete so any subsequent plaintext
    /// `ChangeCipherSpec` record is rejected with a fatal `unexpected_message`.
    pub(crate) fn mark_handshake_complete(&mut self) {
        self.handshake_complete = true;
    }

    /// Returns whether a valid middlebox `ChangeCipherSpec` record was observed
    /// from the peer before handshake completion.
    pub(crate) const fn observed_peer_ccs(&self) -> bool {
        self.observed_peer_ccs
    }

    /// Returns whether unread wire bytes remain buffered in `read_buf`.
    pub(crate) fn has_buffered_read_bytes(&self) -> bool {
        !self.read_buf.is_empty()
    }

    /// Total ciphertext bytes observed in encrypted records so far (including 5B headers).
    pub const fn encrypted_bytes_read(&self) -> usize {
        self.encrypted_bytes_read
    }

    /// Consumes and returns the sequence of encrypted record payload lengths
    /// (excluding 5-byte headers) observed so far.
    pub fn take_encrypted_record_lens(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.encrypted_record_lens)
    }

    /// Encodes `payload` into one or more plaintext TLS records (`type || 0x0303 || len || payload`).
    pub fn encode_plaintext_records(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 16);
        let mut offset = 0;
        while offset < payload.len() || (payload.is_empty() && offset == 0) {
            let chunk_len = (payload.len() - offset).min(MAX_PLAINTEXT_LEN);
            out.push(content_type);
            out.extend_from_slice(&LEGACY_RECORD_VERSION);
            out.extend_from_slice(&(chunk_len as u16).to_be_bytes());
            out.extend_from_slice(&payload[offset..offset + chunk_len]);
            offset += chunk_len;
            if payload.is_empty() {
                break;
            }
        }
        out
    }

    /// Encrypts one TLS 1.3 record using the current write cipher and returns
    /// the raw wire bytes without writing to the underlying stream.
    pub fn encrypt_record_to_vec(
        &mut self,
        inner_type: u8,
        payload: &[u8],
        pad_bytes: usize,
    ) -> Result<Vec<u8>, StealthError> {
        let cipher = self
            .write_cipher
            .as_mut()
            .ok_or_else(|| StealthError::Protocol("missing write cipher".to_owned()))?;
        cipher.encrypt_record(inner_type, payload, pad_bytes)
    }

    /// Encrypts a handshake flight into one or more TLS 1.3 records, replicating
    /// `target_record_lens` (outer ciphertext payload lengths excluding 5B header)
    /// when `payload` fits across them, or falling back to RFC 8446 §5.4 padding
    /// targeting `fallback_target_wire_bytes`.
    #[allow(clippy::too_many_lines)]
    pub fn encrypt_flight_records(
        &mut self,
        inner_type: u8,
        payload: &[u8],
        target_record_lens: &[usize],
        fallback_target_wire_bytes: usize,
        max_padding: usize,
    ) -> Result<Vec<u8>, StealthError> {
        let cipher = self
            .write_cipher
            .as_mut()
            .ok_or_else(|| StealthError::Protocol("missing write cipher".to_owned()))?;

        // Replicate the exact multi-record ciphertext length sequence observed
        // on `fallback_dest` (every record carries at least 1 byte of handshake
        // payload per RFC 8446 §5.1, and AEAD ciphertext length must fit within
        // `MAX_AEAD_CIPHERTEXT_LEN = 16401`).
        let can_mirror_distribution = !target_record_lens.is_empty()
            && target_record_lens.len() <= payload.len()
            && target_record_lens
                .iter()
                .all(|&l| (18..=MAX_AEAD_CIPHERTEXT_LEN).contains(&l))
            && {
                let total_room: usize = target_record_lens
                    .iter()
                    .map(|&l| l.saturating_sub(17))
                    .sum();
                let total_pad = total_room.saturating_sub(payload.len());
                total_room >= payload.len() && total_pad <= max_padding
            };

        let mut out = Vec::with_capacity(fallback_target_wire_bytes.max(payload.len() + 64));
        if can_mirror_distribution {
            let mut offset = 0_usize;
            let count = target_record_lens.len();
            for (idx, &ct_len) in target_record_lens.iter().enumerate() {
                let room = ct_len - 17;
                let rem_data = payload.len() - offset;
                let rem_records_after = count - 1 - idx;
                let take = room.min(rem_data - rem_records_after);
                let pad = room - take;
                let rec =
                    cipher.encrypt_record(inner_type, &payload[offset..offset + take], pad)?;
                out.extend_from_slice(&rec);
                offset += take;
            }
            debug_assert_eq!(offset, payload.len());
            return Ok(out);
        }

        // Overflow mirroring: the probed lens are valid and multi-record,
        // but our flight payload is slightly larger than their total room
        // (legitimate whenever our certificate chain differs in size from
        // the decoy's, e.g. a different OpenSSL build). Preserve the
        // probed record count/shape instead of collapsing to a single
        // record: keep every record but the last at its probed size and
        // let the last record absorb the overflow with zero padding,
        // mirroring how real TLS stacks emit the final flight record.
        let can_mirror_overflow = inner_type == CT_HANDSHAKE
            && target_record_lens.len() >= 2
            && payload.len() >= target_record_lens.len()
            && target_record_lens
                .iter()
                .all(|&l| (18..=MAX_AEAD_CIPHERTEXT_LEN).contains(&l))
            && {
                let first_room: usize = target_record_lens[..target_record_lens.len() - 1]
                    .iter()
                    .map(|&l| l.saturating_sub(17))
                    .sum();
                let last_take = payload.len().saturating_sub(first_room);
                (1..=MAX_PLAINTEXT_LEN).contains(&last_take)
            };
        if can_mirror_overflow {
            let mut offset = 0_usize;
            let count = target_record_lens.len();
            for (idx, &ct_len) in target_record_lens.iter().enumerate() {
                let is_last = idx + 1 == count;
                let take = if is_last {
                    payload.len() - offset
                } else {
                    let room = ct_len - 17;
                    let rem_data = payload.len() - offset;
                    let rem_records_after = count - 1 - idx;
                    room.min(rem_data - rem_records_after)
                };
                let rec = cipher.encrypt_record(inner_type, &payload[offset..offset + take], 0)?;
                out.extend_from_slice(&rec);
                offset += take;
            }
            debug_assert_eq!(offset, payload.len());
            return Ok(out);
        }

        if inner_type == CT_HANDSHAKE && payload.is_empty() {
            return Err(StealthError::Protocol(
                "cannot emit empty TLS 1.3 handshake record".to_owned(),
            ));
        }

        // Fallback: chunked RFC 8446 §5.4 padding targeting total wire length.
        let unpadded_wire_bytes = payload.len().saturating_add(22);
        let mut total_pad_bytes = fallback_target_wire_bytes
            .saturating_sub(unpadded_wire_bytes)
            .min(max_padding);
        let mut offset = 0_usize;
        while offset < payload.len() || (inner_type != CT_HANDSHAKE && total_pad_bytes > 0) {
            let rem_data = payload.len() - offset;
            let total_rem = rem_data.saturating_add(total_pad_bytes);
            let records_needed = total_rem.div_ceil(MAX_PLAINTEXT_LEN).max(1);
            // RFC 8446 §5.1 forbids zero-length Handshake fragments even when
            // padded: reserve at least 1 data byte for each remaining record.
            let data_len = if inner_type == CT_HANDSHAKE && records_needed > 1 {
                rem_data
                    .saturating_sub(records_needed - 1)
                    .clamp(1, MAX_PLAINTEXT_LEN)
            } else {
                rem_data.min(MAX_PLAINTEXT_LEN)
            };
            let remaining_room = MAX_PLAINTEXT_LEN - data_len;
            let pad_here = total_pad_bytes.min(remaining_room);
            total_pad_bytes -= pad_here;
            let rec =
                cipher.encrypt_record(inner_type, &payload[offset..offset + data_len], pad_here)?;
            out.extend_from_slice(&rec);
            offset += data_len;
            if offset >= payload.len() && (inner_type == CT_HANDSHAKE || total_pad_bytes == 0) {
                break;
            }
        }
        Ok(out)
    }

    /// Transforms the underlying transport stream while preserving all buffered
    /// wire bytes, cipher state, and handshake flags.
    pub(crate) fn map_stream<T>(self, f: impl FnOnce(S) -> T) -> HandshakeIo<T> {
        HandshakeIo {
            stream: f(self.stream),
            read_buf: self.read_buf,
            read_cipher: self.read_cipher,
            write_cipher: self.write_cipher,
            encrypted_bytes_read: self.encrypted_bytes_read,
            encrypted_record_lens: self.encrypted_record_lens,
            useless_records: self.useless_records,
            alerts_encrypted: self.alerts_encrypted,
            fatal_alert_sent: self.fatal_alert_sent,
            handshake_complete: self.handshake_complete,
            observed_peer_ccs: self.observed_peer_ccs,
        }
    }

    /// Transitions into an established post-handshake `StealthStream` with the
    /// default client role (`is_server = false`).
    pub fn into_stream(
        self,
        read_cipher: RecordCipher,
        write_cipher: RecordCipher,
        alpn: Vec<u8>,
        exporter_master_secret: Zeroizing<Vec<u8>>,
        suite: CipherSuite,
    ) -> StealthStream<S> {
        self.into_stream_with_role(
            read_cipher,
            write_cipher,
            alpn,
            exporter_master_secret,
            suite,
            false,
            false,
        )
    }

    /// Transitions into an established post-handshake `StealthStream` with an
    /// explicit TLS endpoint role (`is_server`) and whether 2nd-RTT
    /// post-`ClientFinished` timing compensation was already applied during the
    /// handshake.
    #[allow(clippy::too_many_arguments)]
    pub fn into_stream_with_role(
        self,
        read_cipher: RecordCipher,
        write_cipher: RecordCipher,
        alpn: Vec<u8>,
        exporter_master_secret: Zeroizing<Vec<u8>>,
        suite: CipherSuite,
        is_server: bool,
        second_rtt_compensated: bool,
    ) -> StealthStream<S> {
        let role = if is_server {
            EndpointRole::Server {
                second_rtt_compensated,
            }
        } else {
            EndpointRole::Client
        };
        StealthStream {
            stream: self.stream,
            read_cipher,
            write_cipher,
            wire_read_buf: self.read_buf,
            app_read_buf: VecDeque::new(),
            post_hs_buf: BytesMut::new(),
            wire_write_buf: BytesMut::new(),
            pending_write_waker: None,
            pending_read_write_waker: None,
            pending_key_update_replies: 0,
            max_control_write_bytes: MAX_PENDING_CONTROL_WRITE_BYTES,
            max_write_plaintext_len: MAX_PLAINTEXT_LEN,
            useless_records: 0,
            role,
            close_notify_sent: false,
            fatal_alert_sent: self.fatal_alert_sent,
            eof: false,
            alpn,
            exporter_master_secret,
            suite,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> HandshakeIo<S> {
    /// Emits a fatal TLS Alert (encrypted once `alerts_encrypted` is active,
    /// plaintext otherwise) in a bounded, idempotent, non-blocking-safe manner
    /// without masking the caller's underlying `StealthError`.
    pub(crate) async fn send_fatal_alert_best_effort(&mut self, alert: TlsAlert) {
        if self.fatal_alert_sent {
            return;
        }
        self.fatal_alert_sent = true;
        let payload = [ALERT_LEVEL_FATAL, alert as u8];
        let wire = if self.alerts_encrypted {
            let Some(cipher) = self.write_cipher.as_mut() else {
                return;
            };
            match cipher.encrypt_record(CT_ALERT, &payload, 0) {
                Ok(rec) => rec,
                Err(_) => return,
            }
        } else {
            Self::encode_plaintext_records(CT_ALERT, &payload)
        };
        let _ = tokio::time::timeout(HANDSHAKE_ALERT_WRITE_TIMEOUT, async {
            self.stream.write_all(&wire).await?;
            self.stream.flush().await
        })
        .await;
    }

    pub(crate) const fn reset_useless_records(&mut self) {
        self.useless_records = 0;
    }

    pub(crate) async fn bump_useless_record(&mut self) -> Result<(), StealthError> {
        self.useless_records = self.useless_records.saturating_add(1);
        if self.useless_records > MAX_USELESS_RECORDS {
            self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                .await;
            return Err(StealthError::Protocol(
                "exceeded maximum consecutive useless TLS records".to_owned(),
            ));
        }
        Ok(())
    }

    /// Writes raw bytes directly to the underlying transport and flushes.
    pub async fn write_raw_all(&mut self, data: &[u8]) -> Result<(), StealthError> {
        self.stream.write_all(data).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Writes a plaintext TLS record (`type || 0x0303 || len || payload`).
    pub async fn write_plaintext_record(
        &mut self,
        content_type: u8,
        payload: &[u8],
    ) -> Result<(), StealthError> {
        let mut offset = 0;
        while offset < payload.len() || (payload.is_empty() && offset == 0) {
            let chunk_len = (payload.len() - offset).min(MAX_PLAINTEXT_LEN);
            let mut out = Vec::with_capacity(5 + chunk_len);
            out.push(content_type);
            out.extend_from_slice(&LEGACY_RECORD_VERSION);
            out.extend_from_slice(&(chunk_len as u16).to_be_bytes());
            out.extend_from_slice(&payload[offset..offset + chunk_len]);
            self.stream.write_all(&out).await?;
            offset += chunk_len;
            if payload.is_empty() {
                break;
            }
        }
        self.stream.flush().await?;
        Ok(())
    }

    /// Writes a single dummy middlebox compatibility `ChangeCipherSpec` record.
    pub async fn write_fake_ccs(&mut self) -> Result<(), StealthError> {
        self.stream
            .write_all(&[CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
            .await?;
        Ok(())
    }

    /// Encrypts and writes `payload` with total RFC 8446 §5.4 zero padding of
    /// `total_pad_bytes` distributed across record(s) so the ciphertext flight
    /// aligns with a target length.
    pub async fn write_encrypted_padded(
        &mut self,
        inner_type: u8,
        payload: &[u8],
        mut total_pad_bytes: usize,
    ) -> Result<(), StealthError> {
        if inner_type == CT_HANDSHAKE && payload.is_empty() {
            return Err(StealthError::Protocol(
                "cannot emit empty TLS 1.3 handshake record".to_owned(),
            ));
        }
        let mut offset = 0;
        while offset < payload.len() || (inner_type != CT_HANDSHAKE && total_pad_bytes > 0) {
            let rem_data = payload.len() - offset;
            let total_rem = rem_data.saturating_add(total_pad_bytes);
            let records_needed = total_rem.div_ceil(MAX_PLAINTEXT_LEN).max(1);
            // RFC 8446 §5.1 forbids zero-length Handshake fragments even when
            // padded: reserve at least 1 data byte for each remaining record.
            let data_len = if inner_type == CT_HANDSHAKE && records_needed > 1 {
                rem_data
                    .saturating_sub(records_needed - 1)
                    .clamp(1, MAX_PLAINTEXT_LEN)
            } else {
                rem_data.min(MAX_PLAINTEXT_LEN)
            };
            let remaining_room = MAX_PLAINTEXT_LEN - data_len;
            let pad_here = total_pad_bytes.min(remaining_room);
            total_pad_bytes -= pad_here;

            let cipher = self
                .write_cipher
                .as_mut()
                .ok_or_else(|| StealthError::Protocol("missing write cipher".to_owned()))?;
            let record =
                cipher.encrypt_record(inner_type, &payload[offset..offset + data_len], pad_here)?;
            self.stream.write_all(&record).await?;
            offset += data_len;
            if offset >= payload.len() && (inner_type == CT_HANDSHAKE || total_pad_bytes == 0) {
                break;
            }
        }
        self.stream.flush().await?;
        Ok(())
    }

    /// Reads one TLS record, automatically decrypting when a read cipher is
    /// installed and skipping up to `MAX_USELESS_RECORDS` RFC 8446 §5 middlebox
    /// `ChangeCipherSpec` or `user_canceled(90)` records.
    #[allow(clippy::too_many_lines)]
    pub async fn read_record(&mut self) -> Result<(u8, Vec<u8>), StealthError> {
        loop {
            self.ensure_read_bytes(5).await?;
            let header_arr: [u8; 5] = [
                self.read_buf[0],
                self.read_buf[1],
                self.read_buf[2],
                self.read_buf[3],
                self.read_buf[4],
            ];
            let outer_type = header_arr[0];
            if [header_arr[1], header_arr[2]] != LEGACY_RECORD_VERSION {
                self.send_fatal_alert_best_effort(TlsAlert::ProtocolVersion)
                    .await;
                return Err(StealthError::Protocol(format!(
                    "invalid TLS legacy_record_version: 0x{:02x}{:02x}",
                    header_arr[1], header_arr[2]
                )));
            }
            let record_len = usize::from(u16::from_be_bytes([header_arr[3], header_arr[4]]));
            // RFC 8446 §5.1 caps TLSPlaintext at 2^14 bytes (`MAX_PLAINTEXT_LEN`);
            // only TLSCiphertext (`CT_APPLICATION_DATA` with an active read cipher)
            // may extend up to 2^14 + 256 bytes (`MAX_CIPHERTEXT_LEN`, §5.2).
            let max_record_len = if self.read_cipher.is_some() && outer_type == CT_APPLICATION_DATA
            {
                MAX_CIPHERTEXT_LEN
            } else {
                MAX_PLAINTEXT_LEN
            };
            if record_len > max_record_len {
                self.send_fatal_alert_best_effort(TlsAlert::RecordOverflow)
                    .await;
                return Err(StealthError::Protocol(format!(
                    "oversized TLS record ({record_len} bytes)"
                )));
            }
            self.ensure_read_bytes(5 + record_len).await?;
            let raw = self.read_buf.split_to(5 + record_len);
            let mut body = raw[5..].to_vec();

            if outer_type == CT_CHANGE_CIPHER_SPEC {
                if body.as_slice() != [0x01] {
                    self.send_fatal_alert_best_effort(TlsAlert::DecodeError)
                        .await;
                    return Err(StealthError::Protocol(
                        "invalid ChangeCipherSpec payload".to_owned(),
                    ));
                }
                if self.handshake_complete {
                    self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                        .await;
                    return Err(StealthError::Protocol(
                        "unexpected post-handshake ChangeCipherSpec".to_owned(),
                    ));
                }
                self.observed_peer_ccs = true;
                self.bump_useless_record().await?;
                continue;
            }

            if outer_type == CT_ALERT {
                if body.len() != 2 {
                    self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                        .await;
                    return Err(StealthError::Protocol(
                        "malformed plaintext TLS alert record".to_owned(),
                    ));
                }
                if body[0] == ALERT_LEVEL_WARNING && body[1] == TlsAlert::UserCanceled as u8 {
                    if self.read_cipher.is_some() {
                        self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                            .await;
                        return Err(StealthError::Protocol(
                            "unencrypted user_canceled alert after handshake encryption enabled"
                                .to_owned(),
                        ));
                    }
                    self.bump_useless_record().await?;
                    continue;
                }
                let desc = body[1];
                return Err(StealthError::Protocol(format!(
                    "peer sent plaintext TLS alert ({desc})"
                )));
            }

            if let Some(cipher) = self.read_cipher.as_mut() {
                if outer_type != CT_APPLICATION_DATA {
                    self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                        .await;
                    return Err(StealthError::Protocol(format!(
                        "expected encrypted application_data record, got {outer_type}"
                    )));
                }
                self.encrypted_bytes_read =
                    self.encrypted_bytes_read.saturating_add(5 + record_len);
                if self.encrypted_record_lens.len() < MAX_TRACKED_RECORD_LENS {
                    self.encrypted_record_lens.push(record_len);
                }
                let (inner_type, plaintext) =
                    match cipher.decrypt_record_with_alert(header_arr, &mut body) {
                        Ok(res) => res,
                        Err((alert, err)) => {
                            self.send_fatal_alert_best_effort(alert).await;
                            return Err(err);
                        }
                    };
                match inner_type {
                    CT_ALERT => {
                        if plaintext.len() != 2 {
                            self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                                .await;
                            return Err(StealthError::Protocol(
                                "malformed encrypted TLS alert record".to_owned(),
                            ));
                        }
                        if plaintext[0] == ALERT_LEVEL_WARNING
                            && plaintext[1] == TlsAlert::UserCanceled as u8
                        {
                            self.bump_useless_record().await?;
                            continue;
                        }
                        let desc = plaintext[1];
                        return Err(StealthError::Protocol(format!(
                            "peer sent encrypted TLS alert ({desc})"
                        )));
                    }
                    CT_HANDSHAKE => {
                        if plaintext.is_empty() {
                            self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                                .await;
                            return Err(StealthError::Protocol(
                                "empty TLS 1.3 handshake record".to_owned(),
                            ));
                        }
                        // Do not reset `useless_records` on arbitrary partial
                        // handshake fragments; `HandshakeMessageReader` resets
                        // it once a complete handshake message is assembled.
                        return Ok((CT_HANDSHAKE, plaintext));
                    }
                    CT_APPLICATION_DATA => {
                        if plaintext.is_empty() {
                            self.bump_useless_record().await?;
                        } else {
                            self.useless_records = 0;
                        }
                        return Ok((CT_APPLICATION_DATA, plaintext));
                    }
                    other => {
                        self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                            .await;
                        return Err(StealthError::Protocol(format!(
                            "unexpected inner TLS record type {other}"
                        )));
                    }
                }
            }

            if outer_type != CT_HANDSHAKE {
                self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                    .await;
                return Err(StealthError::Protocol(format!(
                    "expected plaintext handshake record, got {outer_type}"
                )));
            }
            if body.is_empty() {
                self.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                    .await;
                return Err(StealthError::Protocol(
                    "empty plaintext TLS handshake record".to_owned(),
                ));
            }
            // Do not reset `useless_records` on arbitrary partial handshake
            // fragments; `HandshakeMessageReader` resets it once a complete
            // handshake message is assembled.
            return Ok((CT_HANDSHAKE, body));
        }
    }

    async fn ensure_read_bytes(&mut self, len: usize) -> Result<(), StealthError> {
        while self.read_buf.len() < len {
            let mut tmp = [0_u8; 4096];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(StealthError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during TLS 1.3 handshake",
                )));
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }
}

fn planned_slice_payload_len_with_limit(bufs: &[io::IoSlice<'_>], max_payload_len: usize) -> usize {
    let limit = max_payload_len.clamp(1, MAX_PLAINTEXT_LEN);
    let mut total = 0_usize;
    for slice in bufs {
        if slice.is_empty() {
            continue;
        }
        let take = slice.len().min(limit - total);
        total += take;
        if total == limit {
            break;
        }
    }
    total
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointRole {
    Client,
    Server { second_rtt_compensated: bool },
}

struct DualWaker {
    primary: Waker,
    secondary: Waker,
}

impl Wake for DualWaker {
    fn wake(self: Arc<Self>) {
        self.primary.wake_by_ref();
        self.secondary.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.primary.wake_by_ref();
        self.secondary.wake_by_ref();
    }
}

/// Established TLS 1.3 stealth stream implementing [`AsyncRead`] + [`AsyncWrite`].
pub struct StealthStream<S> {
    stream: S,
    read_cipher: RecordCipher,
    write_cipher: RecordCipher,
    wire_read_buf: BytesMut,
    app_read_buf: VecDeque<u8>,
    post_hs_buf: BytesMut,
    wire_write_buf: BytesMut,
    pending_write_waker: Option<Waker>,
    pending_read_write_waker: Option<Waker>,
    pending_key_update_replies: usize,
    max_control_write_bytes: usize,
    max_write_plaintext_len: usize,
    useless_records: usize,
    role: EndpointRole,
    close_notify_sent: bool,
    fatal_alert_sent: bool,
    eof: bool,
    alpn: Vec<u8>,
    exporter_master_secret: Zeroizing<Vec<u8>>,
    suite: CipherSuite,
}

impl<S> StealthStream<S> {
    /// Returns the negotiated ALPN protocol bytes (e.g. `b"h2"`).
    pub fn alpn_protocol(&self) -> &[u8] {
        &self.alpn
    }

    /// Returns `true` if the server handshake already applied a bounded
    /// 2nd-RTT post-`ClientFinished` timing delay before emitting mirrored
    /// post-handshake `NewSessionTicket` records.
    ///
    /// Callers that apply a 2nd-RTT delay before their first application reply
    /// should only do so when this returns `false` so compensation is never
    /// doubled.
    pub const fn second_rtt_compensated(&self) -> bool {
        matches!(
            self.role,
            EndpointRole::Server {
                second_rtt_compensated: true
            }
        )
    }

    /// Exports 32 bytes of RFC 8446 §7.5 keying material for UK channel binding,
    /// wrapped in [`Zeroizing`] so derived secret material is scrubbed on drop.
    pub fn export_keying_material(
        &self,
        label: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, StealthError> {
        let app = crate::key_schedule::ApplicationSecrets {
            suite: self.suite,
            client_app_secret: Zeroizing::new(Vec::new()),
            server_app_secret: Zeroizing::new(Vec::new()),
            exporter_master_secret: self.exporter_master_secret.clone(),
        };
        let bytes = app.export_keying_material(label, None, 32)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| StealthError::Crypto("exporter output length"))?;
        Ok(Zeroizing::new(arr))
    }

    /// Shared reference to the inner transport stream.
    pub const fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Configures the maximum application plaintext payload length per outbound
    /// TLS 1.3 record (clamped to `63..=MAX_PLAINTEXT_LEN` per RFC 8449 §4,
    /// where `record_size_limit >= 64` includes the 1-byte inner content type).
    pub(crate) fn set_max_write_plaintext_len(&mut self, max_payload_len: usize) {
        self.max_write_plaintext_len = max_payload_len.clamp(63, MAX_PLAINTEXT_LEN);
    }

    #[cfg(test)]
    pub(crate) const fn max_write_plaintext_len(&self) -> usize {
        self.max_write_plaintext_len
    }

    #[cfg(test)]
    pub(crate) fn wire_write_buf_len(&self) -> usize {
        self.wire_write_buf.len()
    }

    #[cfg(test)]
    pub(crate) fn set_write_rekey_limits_for_test(&mut self, max_records: u64, max_bytes: u64) {
        self.write_cipher
            .set_rekey_limits_for_test(max_records, max_bytes);
    }

    #[cfg(test)]
    pub(crate) fn set_max_control_write_bytes_for_test(&mut self, max_bytes: usize) {
        self.max_control_write_bytes = max_bytes;
    }

    #[cfg(test)]
    pub(crate) const fn write_cipher_usage_for_test(&self) -> (u64, u64) {
        (
            self.write_cipher.records_encrypted(),
            self.write_cipher.bytes_encrypted(),
        )
    }

    #[cfg(test)]
    pub(crate) const fn has_pending_read_write_waker_for_test(&self) -> bool {
        self.pending_read_write_waker.is_some()
    }

    #[cfg(test)]
    pub(crate) const fn has_pending_write_waker_for_test(&self) -> bool {
        self.pending_write_waker.is_some()
    }

    /// Enforces RFC 8446 §5.5 per-suite write-key usage limits across all
    /// outbound application and post-handshake control records.
    ///
    /// When encrypting `next_inner_len` inner plaintext bytes would exceed the
    /// active key's record or byte budget, emits a proactive TLS 1.3
    /// `KeyUpdate(update_not_requested = 0)` under the current key and rotates
    /// `write_cipher` before the caller seals the next record. Fails closed
    /// without encrypting if the control write buffer cap would be exceeded.
    fn ensure_write_key_budget(&mut self, next_inner_len: usize) -> io::Result<()> {
        if !self.write_cipher.needs_proactive_key_update(next_inner_len) {
            return Ok(());
        }
        if self
            .wire_write_buf
            .len()
            .saturating_add(KEY_UPDATE_WIRE_RECORD_LEN)
            > self.max_control_write_bytes
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control write buffer full; refusing to encrypt past TLS 1.3 key usage limit",
            ));
        }
        let ku_msg = [HS_KEY_UPDATE, 0, 0, 1, 0];
        let record = self
            .write_cipher
            .encrypt_record(CT_HANDSHAKE, &ku_msg, 0)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        debug_assert_eq!(record.len(), KEY_UPDATE_WIRE_RECORD_LEN);
        self.wire_write_buf.put_slice(&record);
        self.write_cipher
            .update_keys()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(())
    }

    fn set_pending_write_waker(&mut self, cx: &Context<'_>) {
        match &mut self.pending_write_waker {
            Some(waker) => waker.clone_from(cx.waker()),
            None => self.pending_write_waker = Some(cx.waker().clone()),
        }
    }

    fn set_pending_read_write_waker(&mut self, cx: &Context<'_>) {
        match &mut self.pending_read_write_waker {
            Some(waker) => waker.clone_from(cx.waker()),
            None => self.pending_read_write_waker = Some(cx.waker().clone()),
        }
    }

    /// Drains `wire_write_buf` from a read-side poll context without either
    /// stranding a concurrently parked writer task on a single-waker transport
    /// OR stalling behind a stale `pending_write_waker` left behind when a
    /// pending write/flush/shutdown future was cancelled and dropped.
    fn drain_wire_write_from_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        if self.wire_write_buf.is_empty() {
            self.pending_read_write_waker = None;
            return Poll::Ready(Ok(()));
        }
        let Some(writer_waker) = self.pending_write_waker.clone() else {
            let res = self.drain_wire_write(cx);
            match &res {
                Poll::Ready(_) => self.pending_read_write_waker = None,
                Poll::Pending => self.set_pending_read_write_waker(cx),
            }
            return res;
        };
        if cx.waker().will_wake(&writer_waker) {
            let res = self.drain_wire_write(cx);
            match &res {
                Poll::Ready(_) => {
                    self.pending_write_waker = None;
                    self.pending_read_write_waker = None;
                }
                Poll::Pending => self.set_pending_read_write_waker(cx),
            }
            return res;
        }
        let dual = Waker::from(Arc::new(DualWaker {
            primary: cx.waker().clone(),
            secondary: writer_waker,
        }));
        let mut dual_cx = Context::from_waker(&dual);
        let res = self.drain_wire_write(&mut dual_cx);
        match &res {
            Poll::Ready(_) => {
                self.pending_read_write_waker = None;
                if let Some(waker) = self.pending_write_waker.take() {
                    waker.wake();
                }
            }
            Poll::Pending => self.set_pending_read_write_waker(cx),
        }
        res
    }

    /// Drains `wire_write_buf` from a write-side poll context without stranding
    /// a concurrently parked reader task that previously registered write
    /// readiness (for example to flush a queued reciprocal `KeyUpdate(0)`
    /// response) on a single-waker transport if this write/flush/shutdown
    /// future is later cancelled and dropped.
    fn drain_wire_write_from_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        if self.wire_write_buf.is_empty() {
            if let Some(waker) = self.pending_read_write_waker.take() {
                if !cx.waker().will_wake(&waker) {
                    waker.wake();
                }
            }
            return Poll::Ready(Ok(()));
        }
        let Some(reader_waker) = self.pending_read_write_waker.clone() else {
            return self.drain_wire_write(cx);
        };
        if cx.waker().will_wake(&reader_waker) {
            let res = self.drain_wire_write(cx);
            if res.is_ready() {
                self.pending_read_write_waker = None;
            }
            return res;
        }
        let dual = Waker::from(Arc::new(DualWaker {
            primary: cx.waker().clone(),
            secondary: reader_waker,
        }));
        let mut dual_cx = Context::from_waker(&dual);
        let res = self.drain_wire_write(&mut dual_cx);
        if res.is_ready() {
            if let Some(waker) = self.pending_read_write_waker.take() {
                waker.wake();
            }
        }
        res
    }

    /// Clears any stale read-side write-readiness waker and wakes a parked
    /// split writer task so it observes `fatal_alert_sent == true` promptly
    /// instead of hanging under write backpressure.
    fn clear_read_waker_and_wake_writer(&mut self) {
        self.pending_read_write_waker = None;
        if let Some(waker) = self.pending_write_waker.take() {
            waker.wake();
        }
    }

    fn send_fatal_alert_nonblocking(&mut self, cx: &mut Context<'_>, alert: TlsAlert)
    where
        S: AsyncWrite + Unpin,
    {
        let already_fatal = std::mem::replace(&mut self.fatal_alert_sent, true);
        if !already_fatal && !self.close_notify_sent {
            let extra_ku = if self.write_cipher.needs_proactive_key_update(3) {
                KEY_UPDATE_WIRE_RECORD_LEN
            } else {
                0
            };
            let within_control_cap = self
                .wire_write_buf
                .len()
                .saturating_add(extra_ku)
                .saturating_add(ALERT_WIRE_RECORD_LEN)
                <= self.max_control_write_bytes;
            if within_control_cap && self.ensure_write_key_budget(3).is_ok() {
                let payload = [ALERT_LEVEL_FATAL, alert as u8];
                if let Ok(record) = self.write_cipher.encrypt_record(CT_ALERT, &payload, 0) {
                    debug_assert_eq!(record.len(), ALERT_WIRE_RECORD_LEN);
                    self.wire_write_buf.put_slice(&record);
                    let _ = self.drain_wire_write_from_read(cx);
                }
            }
        }
        self.clear_read_waker_and_wake_writer();
    }

    fn bump_useless_record(&mut self, cx: &mut Context<'_>) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        self.useless_records = self.useless_records.saturating_add(1);
        if self.useless_records > MAX_USELESS_RECORDS {
            self.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "exceeded maximum consecutive useless TLS records",
            ));
        }
        Ok(())
    }

    fn handle_key_update(
        &mut self,
        cx: &mut Context<'_>,
        msg_len: usize,
        body: &[u8],
    ) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        if msg_len != 1 {
            self.send_fatal_alert_nonblocking(cx, TlsAlert::DecodeError);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed TLS 1.3 KeyUpdate",
            ));
        }
        if body[4] > 1 {
            self.send_fatal_alert_nonblocking(cx, TlsAlert::IllegalParameter);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TLS 1.3 KeyUpdate request value",
            ));
        }
        // RFC 8446 §5.1: KeyUpdate immediately precedes a key change and MUST
        // align with a record boundary (no trailing bytes may follow it in the
        // same TLS record).
        if !self.post_hs_buf.is_empty() {
            self.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing handshake bytes after KeyUpdate in same TLS record",
            ));
        }
        self.bump_useless_record(cx)?;
        if body[4] == 1 && !self.close_notify_sent && !self.fatal_alert_sent {
            // First try a non-blocking flush (preserving any parked writer
            // task's waker via DualWaker while remaining immune to stale
            // wakers left by cancelled write futures) so legitimate KeyUpdates
            // drain cleanly without tripping backpressure caps.
            if !self.wire_write_buf.is_empty() {
                if let Poll::Ready(Err(err)) = self.drain_wire_write_from_read(cx) {
                    return Err(err);
                }
            }
            // Fail closed before mutating keys if peer keeps requesting
            // reciprocal KeyUpdates under write backpressure (prevents
            // unbounded `wire_write_buf` OOM DoS even when interleaved with
            // 1-byte application_data records).
            if self.pending_key_update_replies >= MAX_PENDING_KEY_UPDATES
                || self
                    .wire_write_buf
                    .len()
                    .saturating_add(KEY_UPDATE_WIRE_RECORD_LEN)
                    > self.max_control_write_bytes
            {
                self.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pending KeyUpdate reply buffer limit exceeded under write backpressure",
                ));
            }
        }
        self.read_cipher.update_keys().map_err(|e| {
            self.send_fatal_alert_nonblocking(cx, TlsAlert::InternalError);
            io::Error::new(io::ErrorKind::InvalidData, e)
        })?;
        if body[4] == 1 && !self.close_notify_sent && !self.fatal_alert_sent {
            // Peer requested reciprocal KeyUpdate (update_not_requested = 0).
            let ku_msg = [HS_KEY_UPDATE, 0, 0, 1, 0];
            let record = self
                .write_cipher
                .encrypt_record(CT_HANDSHAKE, &ku_msg, 0)
                .map_err(|e| {
                    self.send_fatal_alert_nonblocking(cx, TlsAlert::InternalError);
                    io::Error::new(io::ErrorKind::InvalidData, e)
                })?;
            debug_assert_eq!(record.len(), KEY_UPDATE_WIRE_RECORD_LEN);
            self.wire_write_buf.put_slice(&record);
            self.pending_key_update_replies = self.pending_key_update_replies.saturating_add(1);
            self.write_cipher.update_keys().map_err(|e| {
                self.send_fatal_alert_nonblocking(cx, TlsAlert::InternalError);
                io::Error::new(io::ErrorKind::InvalidData, e)
            })?;
        }
        Ok(())
    }

    fn process_post_handshake(&mut self, cx: &mut Context<'_>, data: &[u8]) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        self.post_hs_buf.extend_from_slice(data);
        let mut completed_in_record = 0_usize;
        while self.post_hs_buf.len() >= 4 {
            let msg_type = self.post_hs_buf[0];
            let msg_len = ((usize::from(self.post_hs_buf[1])) << 16)
                | ((usize::from(self.post_hs_buf[2])) << 8)
                | usize::from(self.post_hs_buf[3]);
            if msg_len > 65_536 {
                self.send_fatal_alert_nonblocking(cx, TlsAlert::DecodeError);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized post-handshake TLS message",
                ));
            }
            if self.post_hs_buf.len() < 4 + msg_len {
                break;
            }
            completed_in_record += 1;
            let body = self.post_hs_buf.split_to(4 + msg_len);
            match msg_type {
                HS_NEW_SESSION_TICKET => {
                    if matches!(self.role, EndpointRole::Server { .. }) {
                        self.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "client must not send post-handshake NewSessionTicket",
                        ));
                    }
                    // Tickets are ignored (0-RTT / resumption is disabled),
                    // but counted against MAX_USELESS_RECORDS to prevent DoS.
                    self.bump_useless_record(cx)?;
                }
                HS_KEY_UPDATE => {
                    self.handle_key_update(cx, msg_len, &body)?;
                }
                _ => {
                    self.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected post-handshake TLS message {msg_type}"),
                    ));
                }
            }
        }
        // Every fragmented post-handshake handshake record that does not
        // complete a message must still count toward MAX_USELESS_RECORDS so an
        // attacker cannot trickle 1-byte fragments past the limit.
        if completed_in_record == 0 {
            self.bump_useless_record(cx)?;
        }
        Ok(())
    }

    fn drain_wire_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.wire_write_buf.is_empty() {
            match Pin::new(&mut self.stream).poll_write(cx, &self.wire_write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = self.wire_write_buf.split_to(n);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_key_update_replies = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for StealthStream<S> {
    #[allow(clippy::too_many_lines)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if !this.app_read_buf.is_empty() {
                let to_copy = buf.remaining().min(this.app_read_buf.len());
                for _ in 0..to_copy {
                    if let Some(byte) = this.app_read_buf.pop_front() {
                        buf.put_slice(&[byte]);
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.fatal_alert_sent {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS stream aborted with fatal alert",
                )));
            }

            // Flush any queued KeyUpdate reply before waiting on more input,
            // fanning out write readiness via DualWaker if a writer task is
            // parked (and still draining immediately if that writer future was
            // cancelled and left a stale waker).
            if !this.wire_write_buf.is_empty() {
                if let Poll::Ready(Err(err)) = this.drain_wire_write_from_read(cx) {
                    return Poll::Ready(Err(err));
                }
            }

            // Try to decode a complete record from wire_read_buf.
            if this.wire_read_buf.len() >= 5 {
                let outer_type = this.wire_read_buf[0];
                if [this.wire_read_buf[1], this.wire_read_buf[2]] != LEGACY_RECORD_VERSION {
                    this.send_fatal_alert_nonblocking(cx, TlsAlert::ProtocolVersion);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "invalid TLS legacy_record_version: 0x{:02x}{:02x}",
                            this.wire_read_buf[1], this.wire_read_buf[2]
                        ),
                    )));
                }
                let record_len = usize::from(u16::from_be_bytes([
                    this.wire_read_buf[3],
                    this.wire_read_buf[4],
                ]));
                // RFC 8446 §5.1 caps non-ciphertext records at 2^14 bytes (`MAX_PLAINTEXT_LEN`);
                // only TLSCiphertext (`CT_APPLICATION_DATA`) may reach 2^14 + 256 bytes (§5.2).
                let max_record_len = if outer_type == CT_APPLICATION_DATA {
                    MAX_CIPHERTEXT_LEN
                } else {
                    MAX_PLAINTEXT_LEN
                };
                if record_len > max_record_len {
                    this.send_fatal_alert_nonblocking(cx, TlsAlert::RecordOverflow);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversized TLS 1.3 record",
                    )));
                }
                if this.wire_read_buf.len() >= 5 + record_len {
                    let mut raw = this.wire_read_buf.split_to(5 + record_len);
                    let header = [raw[0], raw[1], raw[2], raw[3], raw[4]];
                    if outer_type == CT_CHANGE_CIPHER_SPEC {
                        if raw[5..] != [0x01] {
                            this.send_fatal_alert_nonblocking(cx, TlsAlert::DecodeError);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid ChangeCipherSpec",
                            )));
                        }
                        this.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected post-handshake ChangeCipherSpec",
                        )));
                    }
                    if outer_type != CT_APPLICATION_DATA {
                        this.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected outer TLS record type {outer_type}"),
                        )));
                    }
                    let (inner_type, plaintext) = match this
                        .read_cipher
                        .decrypt_record_with_alert(header, &mut raw[5..])
                    {
                        Ok(res) => res,
                        Err((alert, err)) => {
                            this.send_fatal_alert_nonblocking(cx, alert);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err,
                            )));
                        }
                    };
                    if inner_type != CT_HANDSHAKE && !this.post_hs_buf.is_empty() {
                        this.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "interleaved non-handshake record during fragmented handshake message",
                        )));
                    }
                    match inner_type {
                        CT_APPLICATION_DATA => {
                            if plaintext.is_empty() {
                                this.bump_useless_record(cx)?;
                            } else {
                                this.useless_records = 0;
                                this.app_read_buf.extend(plaintext);
                            }
                            continue;
                        }
                        CT_HANDSHAKE => {
                            if plaintext.is_empty() {
                                this.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "empty post-handshake TLS record",
                                )));
                            }
                            this.process_post_handshake(cx, &plaintext)?;
                            continue;
                        }
                        CT_ALERT => {
                            if plaintext.len() != 2 {
                                this.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "malformed TLS alert record",
                                )));
                            }
                            // close_notify (level=1, desc=0) is a clean EOF.
                            if plaintext[0] == ALERT_LEVEL_WARNING
                                && plaintext[1] == TlsAlert::CloseNotify as u8
                            {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            if plaintext[0] == ALERT_LEVEL_WARNING
                                && plaintext[1] == TlsAlert::UserCanceled as u8
                            {
                                this.bump_useless_record(cx)?;
                                continue;
                            }
                            let desc = plaintext[1];
                            this.fatal_alert_sent = true;
                            this.clear_read_waker_and_wake_writer();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("received TLS alert ({desc})"),
                            )));
                        }
                        other => {
                            this.send_fatal_alert_nonblocking(cx, TlsAlert::UnexpectedMessage);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected inner TLS record type {other}"),
                            )));
                        }
                    }
                }
            }

            let mut tmp = [0_u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.stream).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated TLS 1.3 stream (EOF before close_notify)",
                        )));
                    }
                    this.wire_read_buf.extend_from_slice(rbuf.filled());
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for StealthStream<S> {
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.close_notify_sent || this.fatal_alert_sent {
            // If the reader side queued a fatal alert while this writer was
            // parked, attempt one non-blocking best-effort drain so the alert
            // reaches the peer without risking a deadlock before returning.
            if this.fatal_alert_sent && !this.wire_write_buf.is_empty() {
                this.pending_write_waker = None;
                let _ = this.drain_wire_write_from_write(cx);
            }
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream is closed",
            )));
        }

        let planned_payload_len =
            planned_slice_payload_len_with_limit(bufs, this.max_write_plaintext_len);
        if planned_payload_len == 0 {
            return Poll::Ready(Ok(0));
        }

        // First flush any previously encrypted bytes in wire_write_buf.
        if !this.wire_write_buf.is_empty() {
            match this.drain_wire_write_from_write(cx) {
                Poll::Ready(Ok(())) => {
                    this.pending_write_waker = None;
                }
                Poll::Ready(Err(err)) => {
                    this.pending_write_waker = None;
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {
                    this.set_pending_write_waker(cx);
                    return Poll::Pending;
                }
            }
        }

        if let Err(err) = this.ensure_write_key_budget(planned_payload_len + 1) {
            this.pending_write_waker = None;
            return Poll::Ready(Err(err));
        }

        let (record, consumed) = this
            .write_cipher
            .encrypt_slices_with_limit(CT_APPLICATION_DATA, bufs, this.max_write_plaintext_len)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if consumed == 0 {
            this.pending_write_waker = None;
            return Poll::Ready(Ok(0));
        }
        this.wire_write_buf.put_slice(&record);

        this.pending_write_waker = None;
        match this.drain_wire_write_from_write(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(consumed)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.drain_wire_write_from_write(cx) {
            Poll::Ready(Ok(())) => match Pin::new(&mut this.stream).poll_flush(cx) {
                Poll::Ready(res) => {
                    this.pending_write_waker = None;
                    Poll::Ready(res)
                }
                Poll::Pending => {
                    this.set_pending_write_waker(cx);
                    Poll::Pending
                }
            },
            Poll::Ready(Err(err)) => {
                this.pending_write_waker = None;
                Poll::Ready(Err(err))
            }
            Poll::Pending => {
                this.set_pending_write_waker(cx);
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.close_notify_sent && !this.fatal_alert_sent {
            if !this.wire_write_buf.is_empty() {
                match this.drain_wire_write_from_write(cx) {
                    Poll::Ready(Ok(())) => {
                        this.pending_write_waker = None;
                    }
                    Poll::Ready(Err(err)) => {
                        this.pending_write_waker = None;
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending => {
                        this.set_pending_write_waker(cx);
                        return Poll::Pending;
                    }
                }
            }
            if let Err(err) = this.ensure_write_key_budget(3) {
                this.pending_write_waker = None;
                return Poll::Ready(Err(err));
            }
            let alert = [ALERT_LEVEL_WARNING, TlsAlert::CloseNotify as u8];
            let record = match this.write_cipher.encrypt_record(CT_ALERT, &alert, 0) {
                Ok(rec) => rec,
                Err(e) => {
                    this.pending_write_waker = None;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                }
            };
            this.wire_write_buf.put_slice(&record);
            this.close_notify_sent = true;
        }
        match this.drain_wire_write_from_write(cx) {
            Poll::Ready(Ok(())) => match Pin::new(&mut this.stream).poll_shutdown(cx) {
                Poll::Ready(res) => {
                    this.pending_write_waker = None;
                    Poll::Ready(res)
                }
                Poll::Pending => {
                    this.set_pending_write_waker(cx);
                    Poll::Pending
                }
            },
            Poll::Ready(Err(err)) => {
                this.pending_write_waker = None;
                Poll::Ready(Err(err))
            }
            Poll::Pending => {
                this.set_pending_write_waker(cx);
                Poll::Pending
            }
        }
    }
}
