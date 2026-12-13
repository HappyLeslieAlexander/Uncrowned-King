//! Error types for `uk-stealth`.

use std::io;

use thiserror::Error;

/// Errors produced by the stealth TLS 1.3 handshake, authentication, and
/// certificate verification layer.
#[derive(Debug, Error)]
pub enum StealthError {
    /// Invalid key encoding or key length.
    #[error("invalid stealth key: {0}")]
    InvalidKey(&'static str),
    /// Invalid stealth configuration.
    #[error("invalid stealth configuration: {0}")]
    Config(String),
    /// Invalid SHA-256 certificate fingerprint string.
    #[error("invalid certificate SHA-256 fingerprint: {0}")]
    InvalidFingerprint(String),
    /// Invalid 8-byte `short_id` hex string.
    #[error("invalid short_id: {0}")]
    InvalidShortId(String),
    /// `ClientHello` hidden authentication failed.
    #[error("stealth ClientHello authentication failed")]
    AuthFailed,
    /// `ClientHello` authentication token was replayed within the retention window.
    #[error("stealth ClientHello replay detected")]
    ReplayDetected,
    /// `ClientHello` replay cache is saturated with unexpired entries (fail-closed).
    #[error("stealth replay cache capacity reached")]
    ReplayCacheFull,
    /// `ClientHello` timestamp fell outside the allowed clock skew window.
    #[error("stealth ClientHello timestamp outside skew window")]
    ClockSkew,
    /// Malformed or unsupported TLS 1.3 wire message.
    #[error("TLS 1.3 protocol error: {0}")]
    Protocol(String),
    /// Server certificate failed trust, pinning, REALITY HMAC, or `CertificateVerify` check.
    #[error("untrusted server certificate: {0}")]
    UntrustedCertificate(String),
    /// Server returned the real fallback destination's CA-trusted certificate
    /// (typically due to clock skew, revoked short_id, or active redirection).
    #[error("server fell back to real destination certificate")]
    FallbackDetected,
    /// Underlying cryptographic primitive error.
    #[error("cryptographic operation failed: {0}")]
    Crypto(&'static str),
    /// Underlying transport I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}
