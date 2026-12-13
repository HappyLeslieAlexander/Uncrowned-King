//! Zero-modification transparent fallback relay (TCP and Unix domain sockets)
//! for unauthenticated probes, replayed/expired `ClientHello` packets, and
//! non-TLS traffic, with optional outbound PROXY protocol v1/v2 headers,
//! shared bidirectional idle timeouts, sibling error cancellation, and
//! post-allowance token-bucket rate limiting (matching Xray-core
//! `limitFallbackUpload` / `limitFallbackDownload`).

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    time::{self, Instant},
};

use crate::error::StealthError;

/// Default bidirectional idle timeout for transparent fallback connections (60s).
pub const DEFAULT_FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Copy buffer size per fallback direction (16 KiB).
const FALLBACK_COPY_BUF_LEN: usize = 16 * 1024;

const NANOS_PER_SEC: i128 = 1_000_000_000;
const MAX_RATE_WAIT_NANOS: i128 = 10 * NANOS_PER_SEC;

/// HAProxy PROXY protocol v2 binary signature (12 bytes).
const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

/// Rate-limiting policy for one direction of a transparent fallback relay.
///
/// The first `after_bytes` are relayed at full line speed so normal probing and
/// initial page loads see zero artificial latency. Once `after_bytes` have been
/// transferred and `bytes_per_sec > 0`, a signed token bucket caps throughput
/// to protect the server from being abused as a free open reverse proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackDirectionLimit {
    /// Unthrottled allowance in bytes before rate limiting engages.
    pub after_bytes: u64,
    /// Sustained throughput ceiling in bytes/sec after `after_bytes` (`0` = unlimited).
    pub bytes_per_sec: u64,
    /// Maximum burst size in bytes (`0` defaults to `max(bytes_per_sec, 16384)`).
    /// Values below `bytes_per_sec` are clamped up to `bytes_per_sec` when
    /// `bytes_per_sec > 0`.
    pub burst_bytes: u64,
}

impl FallbackDirectionLimit {
    /// Effective token-bucket burst capacity in bytes, always clamped to at
    /// least `bytes_per_sec` when rate limiting is enabled (`bytes_per_sec > 0`).
    pub const fn effective_burst(self) -> u64 {
        let base = if self.burst_bytes > 0 {
            self.burst_bytes
        } else if self.bytes_per_sec > 16_384 {
            self.bytes_per_sec
        } else {
            16_384
        };
        if self.bytes_per_sec > 0 && base < self.bytes_per_sec {
            self.bytes_per_sec
        } else {
            base
        }
    }
}

/// Resource limits applied to transparent `fallback_dest` relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackRelayLimits {
    /// Shared bidirectional idle timeout (`None` or `Some(Duration::ZERO)` disables).
    /// Defaults to 60 seconds.
    pub idle_timeout: Option<Duration>,
    /// Optional upload (client -> `fallback_dest`) bandwidth limit.
    pub upload: Option<FallbackDirectionLimit>,
    /// Optional download (`fallback_dest` -> client) bandwidth limit.
    pub download: Option<FallbackDirectionLimit>,
}

impl Default for FallbackRelayLimits {
    fn default() -> Self {
        Self {
            idle_timeout: Some(DEFAULT_FALLBACK_IDLE_TIMEOUT),
            upload: None,
            download: None,
        }
    }
}

/// Outbound PROXY protocol header version prepended when forwarding to
/// `fallback_dest` (matching Xray-core `xver = 0 | 1 | 2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProxyProtocolVersion {
    /// Do not emit a PROXY protocol header (`xver = 0`).
    #[default]
    Disabled,
    /// Emit an ASCII PROXY protocol v1 line (`xver = 1`).
    V1,
    /// Emit a binary PROXY protocol v2 header (`xver = 2`).
    V2,
}

impl ProxyProtocolVersion {
    /// Parses a numeric Xray-compatible `xver` (`0`, `1`, or `2`).
    pub const fn from_xver(xver: u8) -> Option<Self> {
        match xver {
            0 => Some(Self::Disabled),
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }
}

/// Options controlling transparent `fallback_dest` relay behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FallbackRelayOptions {
    /// Idle timeout and per-direction bandwidth limits.
    pub limits: FallbackRelayLimits,
    /// Outbound PROXY protocol header version.
    pub proxy_protocol: ProxyProtocolVersion,
    /// Client peer socket address (used for PROXY protocol headers).
    pub client_peer_addr: Option<SocketAddr>,
    /// Server local socket address (used for PROXY protocol headers).
    pub server_local_addr: Option<SocketAddr>,
}

/// Byte counters returned after a transparent fallback relay finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FallbackRelayStats {
    /// Total client-to-upstream payload bytes relayed (including `raw_prefix`).
    pub c2u_bytes: u64,
    /// Total upstream-to-client payload bytes relayed.
    pub u2c_bytes: u64,
}

/// Extracts the filesystem socket path if `dest` targets a Unix domain socket
/// (`unix:///path/to.sock`, `unix:/path/to.sock`, or `/path/to.sock`).
pub fn parse_unix_fallback_path(dest: &str) -> Option<&str> {
    if let Some(rest) = dest.strip_prefix("unix://") {
        (!rest.is_empty()).then_some(rest)
    } else if let Some(rest) = dest.strip_prefix("unix:") {
        (!rest.is_empty()).then_some(rest)
    } else if dest.starts_with('/') {
        Some(dest)
    } else {
        None
    }
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Encodes an outbound HAProxy PROXY protocol v1 or v2 header for
/// `(client_addr, server_addr)`.
///
/// Returns an empty vector when `version == ProxyProtocolVersion::Disabled`.
/// Falls back to `PROXY UNKNOWN` / `AF_UNSPEC` when either address is missing
/// or address families do not match.
pub fn encode_proxy_protocol_header(
    version: ProxyProtocolVersion,
    client_addr: Option<SocketAddr>,
    server_addr: Option<SocketAddr>,
) -> Vec<u8> {
    if version == ProxyProtocolVersion::Disabled {
        return Vec::new();
    }

    let pair = match (client_addr, server_addr) {
        (Some(c), Some(s)) => {
            let cip = canonicalize_ip(c.ip());
            let sip = canonicalize_ip(s.ip());
            match (cip, sip) {
                (IpAddr::V4(c4), IpAddr::V4(s4)) => {
                    Some((IpAddr::V4(c4), c.port(), IpAddr::V4(s4), s.port()))
                }
                (IpAddr::V6(c6), IpAddr::V6(s6)) => {
                    Some((IpAddr::V6(c6), c.port(), IpAddr::V6(s6), s.port()))
                }
                _ => None,
            }
        }
        _ => None,
    };

    match version {
        ProxyProtocolVersion::Disabled => Vec::new(),
        ProxyProtocolVersion::V1 => match pair {
            Some((IpAddr::V4(c4), cp, IpAddr::V4(s4), sp)) => {
                format!("PROXY TCP4 {c4} {s4} {cp} {sp}\r\n").into_bytes()
            }
            Some((IpAddr::V6(c6), cp, IpAddr::V6(s6), sp)) => {
                format!("PROXY TCP6 {c6} {s6} {cp} {sp}\r\n").into_bytes()
            }
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        ProxyProtocolVersion::V2 => {
            let mut out = Vec::with_capacity(52);
            out.extend_from_slice(&PROXY_V2_SIGNATURE);
            out.push(0x21); // version 2, command PROXY
            match pair {
                Some((IpAddr::V4(c4), cp, IpAddr::V4(s4), sp)) => {
                    out.push(0x11); // AF_INET + STREAM
                    out.extend_from_slice(&12_u16.to_be_bytes());
                    out.extend_from_slice(&c4.octets());
                    out.extend_from_slice(&s4.octets());
                    out.extend_from_slice(&cp.to_be_bytes());
                    out.extend_from_slice(&sp.to_be_bytes());
                }
                Some((IpAddr::V6(c6), cp, IpAddr::V6(s6), sp)) => {
                    out.push(0x21); // AF_INET6 + STREAM
                    out.extend_from_slice(&36_u16.to_be_bytes());
                    out.extend_from_slice(&c6.octets());
                    out.extend_from_slice(&s6.octets());
                    out.extend_from_slice(&cp.to_be_bytes());
                    out.extend_from_slice(&sp.to_be_bytes());
                }
                _ => {
                    out.push(0x00); // AF_UNSPEC
                    out.extend_from_slice(&0_u16.to_be_bytes());
                }
            }
            out
        }
    }
}

/// Connects to `fallback_dest`, replays the exact buffered `raw_prefix` bytes
/// untouched, and transparently relays bidirectional TCP traffic with default
/// idle protection until EOF.
pub async fn relay_to_fallback<S>(
    client_stream: S,
    raw_prefix: &[u8],
    fallback_dest: &str,
    connect_timeout: Duration,
) -> Result<(), StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    relay_to_fallback_with_limits(
        client_stream,
        raw_prefix,
        fallback_dest,
        connect_timeout,
        FallbackRelayLimits::default(),
    )
    .await
}

/// Connects to `fallback_dest`, replays `raw_prefix` verbatim, and relays
/// bidirectional traffic subject to `limits`.
///
/// Never sets `SO_LINGER=0` and never injects TLS alerts or UK protocol bytes,
/// preserving exact TCP/TLS fingerprint parity with `fallback_dest`.
pub async fn relay_to_fallback_with_limits<S>(
    client_stream: S,
    raw_prefix: &[u8],
    fallback_dest: &str,
    connect_timeout: Duration,
    limits: FallbackRelayLimits,
) -> Result<(), StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let options = FallbackRelayOptions {
        limits,
        ..FallbackRelayOptions::default()
    };
    let _ = relay_to_fallback_with_options(
        client_stream,
        raw_prefix,
        fallback_dest,
        connect_timeout,
        options,
    )
    .await?;
    Ok(())
}

/// Connects to `fallback_dest` (TCP or Unix domain socket), optionally writes a
/// PROXY protocol v1/v2 header, replays `raw_prefix` verbatim, and relays
/// bidirectional traffic subject to `options`, returning byte counters.
///
/// Never sets `SO_LINGER=0` and never injects TLS alerts or UK protocol bytes.
pub async fn relay_to_fallback_with_options<S>(
    client_stream: S,
    raw_prefix: &[u8],
    fallback_dest: &str,
    connect_timeout: Duration,
    options: FallbackRelayOptions,
) -> Result<FallbackRelayStats, StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    relay_to_fallback_with_resolved_addr(
        client_stream,
        raw_prefix,
        fallback_dest,
        None,
        connect_timeout,
        options,
    )
    .await
}

/// Connects to `fallback_dest` (using pre-resolved `resolved_addr` for TCP
/// when provided, or resolving `fallback_dest` otherwise), optionally writes a
/// PROXY protocol v1/v2 header, replays `raw_prefix` verbatim, and relays
/// bidirectional traffic subject to `options`, returning byte counters.
///
/// Never sets `SO_LINGER=0` and never injects TLS alerts or UK protocol bytes.
pub async fn relay_to_fallback_with_resolved_addr<S>(
    client_stream: S,
    raw_prefix: &[u8],
    fallback_dest: &str,
    resolved_addr: Option<SocketAddr>,
    connect_timeout: Duration,
    options: FallbackRelayOptions,
) -> Result<FallbackRelayStats, StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(uds_path) = parse_unix_fallback_path(fallback_dest) {
        #[cfg(unix)]
        {
            let upstream =
                time::timeout(connect_timeout, tokio::net::UnixStream::connect(uds_path))
                    .await
                    .map_err(|_| {
                        StealthError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("fallback_dest '{fallback_dest}' connect timed out"),
                        ))
                    })??;
            return relay_stream_to_fallback(client_stream, upstream, raw_prefix, options).await;
        }
        #[cfg(not(unix))]
        {
            let _ = (uds_path, resolved_addr);
            return Err(StealthError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unix domain socket fallback_dest is only supported on Unix platforms",
            )));
        }
    }

    let connect_fut = async {
        match resolved_addr {
            Some(addr) => TcpStream::connect(addr).await,
            None => TcpStream::connect(fallback_dest).await,
        }
    };
    let upstream = time::timeout(connect_timeout, connect_fut)
        .await
        .map_err(|_| {
            StealthError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("fallback_dest '{fallback_dest}' connect timed out"),
            ))
        })??;

    let _ = upstream.set_nodelay(true);
    relay_stream_to_fallback(client_stream, upstream, raw_prefix, options).await
}

/// Transparently relays bidirectional traffic between an already-connected
/// `client_stream` and `upstream_stream`, prepending any configured PROXY
/// protocol header and `raw_prefix` before splitting into concurrent directions.
///
/// The shared idle timeout (`options.limits.idle_timeout`) starts immediately
/// upon entry so stalled prefix writes or flushes abort deterministically and
/// release outer fallback concurrency permits.
pub async fn relay_stream_to_fallback<C, U>(
    client_stream: C,
    upstream_stream: U,
    raw_prefix: &[u8],
    options: FallbackRelayOptions,
) -> Result<FallbackRelayStats, StealthError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let proxy_header = encode_proxy_protocol_header(
        options.proxy_protocol,
        options.client_peer_addr,
        options.server_local_addr,
    );
    let needs_flush = !proxy_header.is_empty() || !raw_prefix.is_empty();
    relay_stream_to_fallback_inner(
        client_stream,
        upstream_stream,
        &[&proxy_header, raw_prefix],
        needs_flush,
        raw_prefix.len() as u64,
        options,
    )
    .await
}

/// Continues transparent bidirectional fallback relay after a caller has
/// already atomically written the opening byte(s) of `(proxy_header || raw_prefix)`
/// to `upstream_stream` (for example under an `own_cert` revocable lease gate).
///
/// Writes any unwritten `remaining_prefix`, flushes when `needs_flush` is set,
/// then runs the full bidirectional rate-limited relay with shared idle timeout
/// (enforced continuously across prefix write, flush, and bidirectional copy)
/// and sibling error cancellation. `initial_c2u_payload_bytes` accounts for the
/// client payload (`raw_prefix.len()`) toward upload rate-limit allowance and
/// stats without counting PROXY protocol metadata.
pub async fn relay_stream_to_fallback_after_prefix<C, U>(
    client_stream: C,
    upstream_stream: U,
    remaining_prefix: &[u8],
    needs_flush: bool,
    initial_c2u_payload_bytes: u64,
    options: FallbackRelayOptions,
) -> Result<FallbackRelayStats, StealthError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    relay_stream_to_fallback_inner(
        client_stream,
        upstream_stream,
        &[remaining_prefix],
        needs_flush || !remaining_prefix.is_empty(),
        initial_c2u_payload_bytes,
        options,
    )
    .await
}

async fn relay_stream_to_fallback_inner<C, U>(
    client_stream: C,
    mut upstream_stream: U,
    prefix_slices: &[&[u8]],
    needs_flush: bool,
    initial_c2u_payload_bytes: u64,
    options: FallbackRelayOptions,
) -> Result<FallbackRelayStats, StealthError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let clock = ActivityClock::new();
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut watchdog_cancel = cancel_rx.clone();

    let relay_fut = async {
        // Ensure `idle_watchdog` always exits promptly when prefix I/O fails,
        // times out, or the bidirectional relay finishes.
        let _relay_done = RelayDoneGuard {
            cancel_tx: &cancel_tx,
        };

        let mut prefix_cancel = cancel_rx.clone();
        for slice in prefix_slices {
            if !slice.is_empty() {
                write_all_with_idle_progress(
                    &mut upstream_stream,
                    slice,
                    &clock,
                    &mut prefix_cancel,
                )
                .await?;
            }
        }
        if needs_flush {
            flush_with_idle(&mut upstream_stream, &clock, &mut prefix_cancel).await?;
        }

        let (mut c_read, mut c_write) = tokio::io::split(client_stream);
        let (mut u_read, mut u_write) = tokio::io::split(upstream_stream);

        let active_dirs = AtomicUsize::new(2);
        let mut c2u_cancel = cancel_rx.clone();
        let mut u2c_cancel = cancel_rx;

        let c2u = async {
            let _drop_guard = DirectionDoneGuard {
                active_dirs: &active_dirs,
                cancel_tx: &cancel_tx,
            };
            copy_with_limits(
                &mut c_read,
                &mut u_write,
                options.limits.upload,
                initial_c2u_payload_bytes,
                &clock,
                &cancel_tx,
                &mut c2u_cancel,
            )
            .await
        };

        let u2c = async {
            let _drop_guard = DirectionDoneGuard {
                active_dirs: &active_dirs,
                cancel_tx: &cancel_tx,
            };
            copy_with_limits(
                &mut u_read,
                &mut c_write,
                options.limits.download,
                0,
                &clock,
                &cancel_tx,
                &mut u2c_cancel,
            )
            .await
        };

        let (c2u_bytes, u2c_bytes) = tokio::join!(c2u, u2c);
        Ok(FallbackRelayStats {
            c2u_bytes,
            u2c_bytes,
        })
    };

    let watchdog = idle_watchdog(
        options.limits.idle_timeout,
        &clock,
        &cancel_tx,
        &mut watchdog_cancel,
    );

    let (res, ()) = tokio::join!(relay_fut, watchdog);
    res
}

async fn write_all_with_idle_progress<W>(
    writer: &mut W,
    mut buf: &[u8],
    clock: &ActivityClock,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), StealthError>
where
    W: AsyncWrite + Unpin,
{
    while !buf.is_empty() {
        if *cancel_rx.borrow() {
            return Err(StealthError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "fallback prefix write timed out while idle",
            )));
        }
        let write_res = tokio::select! {
            biased;
            res = cancel_rx.changed() => {
                if res.is_err() || *cancel_rx.borrow() {
                    return Err(StealthError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "fallback prefix write timed out while idle",
                    )));
                }
                continue;
            }
            w = writer.write(buf) => w,
        };
        match write_res {
            Ok(0) => {
                return Err(StealthError::Io(io::Error::from(io::ErrorKind::WriteZero)));
            }
            Ok(n) => {
                clock.record_activity();
                buf = &buf[n..];
            }
            Err(err) => return Err(StealthError::Io(err)),
        }
    }
    Ok(())
}

async fn flush_with_idle<W>(
    writer: &mut W,
    clock: &ActivityClock,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), StealthError>
where
    W: AsyncWrite + Unpin,
{
    if *cancel_rx.borrow() {
        return Err(StealthError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "fallback prefix flush timed out while idle",
        )));
    }
    let mut flush_fut = std::pin::pin!(writer.flush());
    loop {
        tokio::select! {
            biased;
            res = cancel_rx.changed() => {
                if res.is_err() || *cancel_rx.borrow() {
                    return Err(StealthError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "fallback prefix flush timed out while idle",
                    )));
                }
            }
            res = &mut flush_fut => {
                res?;
                clock.record_activity();
                return Ok(());
            }
        }
    }
}

struct RelayDoneGuard<'a> {
    cancel_tx: &'a watch::Sender<bool>,
}

impl Drop for RelayDoneGuard<'_> {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }
}

struct DirectionDoneGuard<'a> {
    active_dirs: &'a AtomicUsize,
    cancel_tx: &'a watch::Sender<bool>,
}

impl Drop for DirectionDoneGuard<'_> {
    fn drop(&mut self) {
        if self.active_dirs.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = self.cancel_tx.send(true);
        }
    }
}

struct ActivityClock {
    started_at: Instant,
    last_activity_us: AtomicU64,
    active_pacing: AtomicUsize,
}

impl ActivityClock {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            last_activity_us: AtomicU64::new(0),
            active_pacing: AtomicUsize::new(0),
        }
    }

    fn record_activity(&self) {
        let us = u64::try_from(
            Instant::now()
                .saturating_duration_since(self.started_at)
                .as_micros(),
        )
        .unwrap_or(u64::MAX);
        self.last_activity_us.store(us, Ordering::Relaxed);
    }

    fn idle_elapsed(&self) -> Duration {
        let now_us = u64::try_from(
            Instant::now()
                .saturating_duration_since(self.started_at)
                .as_micros(),
        )
        .unwrap_or(u64::MAX);
        let last_us = self.last_activity_us.load(Ordering::Relaxed);
        Duration::from_micros(now_us.saturating_sub(last_us))
    }

    fn is_pacing(&self) -> bool {
        self.active_pacing.load(Ordering::Acquire) > 0
    }
}

struct PacingGuard<'a> {
    clock: &'a ActivityClock,
}

impl<'a> PacingGuard<'a> {
    fn enter(clock: &'a ActivityClock) -> Self {
        clock.active_pacing.fetch_add(1, Ordering::AcqRel);
        Self { clock }
    }
}

impl Drop for PacingGuard<'_> {
    fn drop(&mut self) {
        self.clock.active_pacing.fetch_sub(1, Ordering::AcqRel);
        self.clock.record_activity();
    }
}

async fn idle_watchdog(
    idle_timeout: Option<Duration>,
    clock: &ActivityClock,
    cancel_tx: &watch::Sender<bool>,
    cancel_rx: &mut watch::Receiver<bool>,
) {
    let Some(dur) = idle_timeout.filter(|d| !d.is_zero()) else {
        while !*cancel_rx.borrow() {
            if cancel_rx.changed().await.is_err() {
                break;
            }
        }
        return;
    };

    loop {
        if *cancel_rx.borrow() {
            return;
        }
        let elapsed = clock.idle_elapsed();
        let pacing = clock.is_pacing();
        if !pacing && elapsed >= dur {
            let _ = cancel_tx.send(true);
            return;
        }
        let wait = if pacing {
            dur.max(Duration::from_millis(1))
        } else {
            dur.saturating_sub(elapsed).max(Duration::from_millis(1))
        };
        tokio::select! {
            () = time::sleep(wait) => {}
            res = cancel_rx.changed() => {
                if res.is_err() || *cancel_rx.borrow() {
                    return;
                }
            }
        }
    }
}

struct TokenBucket {
    rate_bytes_per_sec: u64,
    burst_scaled: i128,
    tokens_scaled: i128,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(limit: FallbackDirectionLimit) -> Self {
        let burst_scaled = i128::from(limit.effective_burst()).saturating_mul(NANOS_PER_SEC);
        Self {
            rate_bytes_per_sec: limit.bytes_per_sec,
            burst_scaled,
            tokens_scaled: burst_scaled,
            last_refill: Instant::now(),
        }
    }

    async fn consume(&mut self, amount: usize, cancel_rx: &mut watch::Receiver<bool>) -> bool {
        if self.rate_bytes_per_sec == 0 || amount == 0 {
            return true;
        }
        let rate = i128::from(self.rate_bytes_per_sec);
        let needed = i128::try_from(amount)
            .unwrap_or(i128::MAX)
            .saturating_mul(NANOS_PER_SEC);

        let now = Instant::now();
        let elapsed_nanos =
            i128::try_from(now.saturating_duration_since(self.last_refill).as_nanos())
                .unwrap_or(i128::MAX);
        self.last_refill = now;
        let refilled = elapsed_nanos.saturating_mul(rate);
        self.tokens_scaled = self
            .tokens_scaled
            .saturating_add(refilled)
            .min(self.burst_scaled);
        self.tokens_scaled = self.tokens_scaled.saturating_sub(needed);

        while self.tokens_scaled < 0 {
            if *cancel_rx.borrow() {
                return false;
            }
            let deficit = -self.tokens_scaled;
            let wait_nanos = (deficit + rate - 1) / rate;
            let sleep_nanos = wait_nanos.min(MAX_RATE_WAIT_NANOS);
            let sleep_u64 = u64::try_from(sleep_nanos).unwrap_or(u64::MAX);
            if sleep_u64 > 0 {
                tokio::select! {
                    () = time::sleep(Duration::from_nanos(sleep_u64)) => {}
                    res = cancel_rx.changed() => {
                        if res.is_err() || *cancel_rx.borrow() {
                            return false;
                        }
                    }
                }
            }
            let after = Instant::now();
            let slept_nanos =
                i128::try_from(after.saturating_duration_since(self.last_refill).as_nanos())
                    .unwrap_or(i128::MAX);
            self.last_refill = after;
            self.tokens_scaled = self
                .tokens_scaled
                .saturating_add(slept_nanos.saturating_mul(rate))
                .min(self.burst_scaled);
        }
        true
    }
}

async fn shutdown_with_cancel<W>(writer: &mut W, cancel_rx: &mut watch::Receiver<bool>)
where
    W: AsyncWrite + Unpin,
{
    if *cancel_rx.borrow() {
        return;
    }
    let mut shut = std::pin::pin!(writer.shutdown());
    loop {
        tokio::select! {
            biased;
            res = cancel_rx.changed() => {
                if res.is_err() || *cancel_rx.borrow() {
                    break;
                }
            }
            _ = &mut shut => break,
        }
    }
}

async fn copy_with_limits<R, W>(
    reader: &mut R,
    writer: &mut W,
    limit: Option<FallbackDirectionLimit>,
    initial_bytes: u64,
    clock: &ActivityClock,
    cancel_tx: &watch::Sender<bool>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0_u8; FALLBACK_COPY_BUF_LEN];
    let mut transferred = initial_bytes;
    let mut bucket = limit.filter(|l| l.bytes_per_sec > 0).map(TokenBucket::new);

    loop {
        if *cancel_rx.borrow() {
            break;
        }

        // Clamp read slice so crossing `after_bytes` delivers the remaining
        // unthrottled allowance immediately and very low rates cannot buffer an
        // entire 16 KiB chunk in one read.
        let max_read = match (limit, bucket.as_ref()) {
            (Some(lim), Some(_)) if transferred >= lim.after_bytes => {
                usize::try_from(lim.bytes_per_sec)
                    .unwrap_or(FALLBACK_COPY_BUF_LEN)
                    .clamp(1, FALLBACK_COPY_BUF_LEN)
            }
            (Some(lim), Some(_)) => usize::try_from(lim.after_bytes - transferred)
                .unwrap_or(FALLBACK_COPY_BUF_LEN)
                .clamp(1, FALLBACK_COPY_BUF_LEN),
            _ => FALLBACK_COPY_BUF_LEN,
        };

        let read_res = tokio::select! {
            biased;
            res = cancel_rx.changed() => {
                if res.is_err() || *cancel_rx.borrow() {
                    break;
                }
                continue;
            }
            r = reader.read(&mut buf[..max_read]) => r,
        };

        let n = match read_res {
            Ok(0) => {
                // Clean half-close: shut down only this write half so the
                // sibling direction can finish draining its response, bounded
                // by `cancel_rx` so a stalled shutdown cannot escape idle timeout.
                shutdown_with_cancel(writer, cancel_rx).await;
                break;
            }
            Ok(n) => n,
            Err(_) => {
                // RST / transport error: cancel sibling direction immediately.
                let _ = cancel_tx.send(true);
                break;
            }
        };

        clock.record_activity();

        if let (Some(lim), Some(tb)) = (limit, bucket.as_mut()) {
            let next_total = transferred.saturating_add(n as u64);
            if next_total > lim.after_bytes {
                let throttled_bytes = if transferred >= lim.after_bytes {
                    n
                } else {
                    (next_total - lim.after_bytes) as usize
                };
                let _pacing = PacingGuard::enter(clock);
                if !tb.consume(throttled_bytes, cancel_rx).await {
                    break;
                }
            }
        }

        let mut written = 0_usize;
        let mut aborted = false;
        while written < n {
            if *cancel_rx.borrow() {
                aborted = true;
                break;
            }
            let write_res = tokio::select! {
                biased;
                res = cancel_rx.changed() => {
                    if res.is_err() || *cancel_rx.borrow() {
                        aborted = true;
                        break;
                    }
                    continue;
                }
                w = writer.write(&buf[written..n]) => w,
            };
            match write_res {
                Ok(0) | Err(_) => {
                    let _ = cancel_tx.send(true);
                    aborted = true;
                    break;
                }
                Ok(w) => {
                    written += w;
                    transferred = transferred.saturating_add(w as u64);
                    clock.record_activity();
                }
            }
        }
        if aborted {
            break;
        }
    }

    transferred
}
