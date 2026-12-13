//! Minimal SOCKS5 CONNECT and UDP ASSOCIATE parser.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use bytes::Bytes;
use subtle::{Choice, ConstantTimeEq};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time,
};
use tracing::warn;
use uk_proto::Target;
use zeroize::Zeroizing;

use crate::{
    config::SocksAuthConfig,
    relay::context::{ShutdownSignal, SocksAuthRateLimiter, wait_for_shutdown_signal},
};

const VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xff;
const USER_PASS_VERSION: u8 = 0x01;
const MAX_RFC1929_FIELD_LEN: usize = u8::MAX as usize;
const AUTH_STATUS_SUCCESS: u8 = 0x00;
const AUTH_STATUS_FAILURE: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestHead {
    command: u8,
    addr_type: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    NotAllowed = 0x02,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request {
    Connect(Target),
    UdpAssociate(SocksEndpoint),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SocksEndpoint {
    Ipv4(Ipv4Addr, u16),
    Domain(String, u16),
    Ipv6(Ipv6Addr, u16),
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UdpDatagram {
    pub target: Target,
    pub payload: Bytes,
}

impl Reply {
    const fn code(self) -> u8 {
        self as u8
    }
}

impl From<SocketAddr> for SocksEndpoint {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(addr) => Self::Ipv4(*addr.ip(), addr.port()),
            SocketAddr::V6(addr) => Self::Ipv6(*addr.ip(), addr.port()),
        }
    }
}

#[cfg(test)]
async fn negotiate_connect<S>(stream: &mut S) -> io::Result<Target>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match negotiate_request(stream).await? {
        Request::Connect(target) => Ok(target),
        Request::UdpAssociate(_) => {
            send_reply(stream, Reply::CommandNotSupported).await?;
            Err(protocol_error("socks UDP ASSOCIATE is not enabled"))
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn negotiate_request<S>(stream: &mut S) -> io::Result<Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    negotiate_request_with_auth(stream, None).await
}

pub(crate) struct SocksAuthGuard<'a> {
    pub(crate) limiter: &'a SocksAuthRateLimiter,
    pub(crate) peer_ip: IpAddr,
    pub(crate) shutdown_rx: watch::Receiver<ShutdownSignal>,
}

pub(crate) async fn negotiate_request_with_auth<S>(
    stream: &mut S,
    auth: Option<&SocksAuthConfig>,
) -> io::Result<Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    negotiate_request_with_auth_guarded(stream, auth, None).await
}

pub(crate) async fn negotiate_request_with_auth_guarded<S>(
    stream: &mut S,
    auth: Option<&SocksAuthConfig>,
    auth_guard: Option<SocksAuthGuard<'_>>,
) -> io::Result<Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let required_method = if auth.is_some() {
        METHOD_USER_PASS
    } else {
        METHOD_NO_AUTH
    };
    read_greeting(stream, required_method).await?;
    send_method_selection(stream, required_method).await?;
    if let Some(expected) = auth {
        negotiate_user_pass_auth(stream, expected, auth_guard).await?;
    }
    read_request(stream).await
}

pub(crate) async fn send_reply<S>(stream: &mut S, reply: Reply) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    send_reply_with_endpoint(
        stream,
        reply,
        &SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
    )
    .await
}

pub(crate) async fn send_reply_with_endpoint<S>(
    stream: &mut S,
    reply: Reply,
    endpoint: &SocksEndpoint,
) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut payload = Vec::with_capacity(22);
    payload.extend_from_slice(&[VERSION, reply.code(), 0x00]);
    encode_endpoint(endpoint, &mut payload)?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn encode_udp_datagram(target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
    validate_target(target)?;
    let endpoint = endpoint_from_target(target);
    let mut out = Vec::with_capacity(3 + encoded_endpoint_len(&endpoint) + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_endpoint(&endpoint, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_udp_datagram(packet: &[u8]) -> io::Result<UdpDatagram> {
    if packet.len() < 4 {
        return Err(protocol_error("truncated socks udp header"));
    }
    if packet[0] != 0 || packet[1] != 0 {
        return Err(protocol_error("invalid socks udp reserved bytes"));
    }
    if packet[2] != 0 {
        return Err(protocol_error("socks udp fragmentation is not supported"));
    }

    let (endpoint, payload_offset) = decode_endpoint(&packet[4..], packet[3])?;
    let target = target_from_endpoint(endpoint)?;
    Ok(UdpDatagram {
        target,
        payload: Bytes::copy_from_slice(&packet[4 + payload_offset..]),
    })
}

async fn read_greeting<S>(stream: &mut S, required_method: u8) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let version = stream.read_u8().await?;
    if version != VERSION {
        return Err(protocol_error("unsupported socks version"));
    }
    let method_count = match stream.read_u8().await {
        Ok(method_count) => method_count,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            let _ = send_method_selection(stream, METHOD_NO_ACCEPTABLE).await;
            return Err(protocol_error("truncated socks greeting"));
        }
        Err(err) => return Err(err),
    };
    if method_count == 0 {
        send_method_selection(stream, METHOD_NO_ACCEPTABLE).await?;
        return Err(protocol_error("socks greeting has no methods"));
    }

    let mut methods = vec![0_u8; usize::from(method_count)];
    read_greeting_exact(stream, &mut methods).await?;
    if methods.contains(&required_method) {
        Ok(())
    } else {
        send_method_selection(stream, METHOD_NO_ACCEPTABLE).await?;
        Err(protocol_error("socks client offered no supported method"))
    }
}

async fn send_auth_reply<S>(stream: &mut S, status: u8) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(&[USER_PASS_VERSION, status]).await?;
    stream.flush().await
}

async fn read_user_pass_credentials<S>(
    stream: &mut S,
) -> io::Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let version = match stream.read_u8().await {
        Ok(version) => version,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
            return Err(protocol_error("truncated socks auth version"));
        }
        Err(err) => return Err(err),
    };
    if version != USER_PASS_VERSION {
        let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
        return Err(protocol_error("unsupported socks auth version"));
    }

    let ulen = match stream.read_u8().await {
        Ok(ulen) => ulen,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
            return Err(protocol_error("truncated socks auth username length"));
        }
        Err(err) => return Err(err),
    };
    if ulen == 0 {
        let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
        return Err(protocol_error("empty socks auth username"));
    }
    let mut username = Zeroizing::new(vec![0_u8; usize::from(ulen)]);
    if let Err(err) = stream.read_exact(&mut username).await {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
            return Err(protocol_error("truncated socks auth username"));
        }
        return Err(err);
    }

    let plen = match stream.read_u8().await {
        Ok(plen) => plen,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
            return Err(protocol_error("truncated socks auth password length"));
        }
        Err(err) => return Err(err),
    };
    if plen == 0 {
        let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
        return Err(protocol_error("empty socks auth password"));
    }
    let mut password = Zeroizing::new(vec![0_u8; usize::from(plen)]);
    if let Err(err) = stream.read_exact(&mut password).await {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
            return Err(protocol_error("truncated socks auth password"));
        }
        return Err(err);
    }
    Ok((username, password))
}

/// Compares a variable-length RFC 1929 credential field against `expected`
/// without short-circuiting on length mismatch.
///
/// `subtle::ConstantTimeEq` for `&[u8]` returns `Choice(0)` immediately when
/// slice lengths differ, which leaks whether `provided.len() == expected.len()`.
/// Padding both operands into fixed-size `Zeroizing<[u8; 255]>` buffers ensures
/// the `subtle` slice comparison always runs over all 255 bytes regardless of
/// either input's length, then combines the byte equality with constant-time
/// length equality and RFC 1929 upper-bound checks.
fn ct_eq_rfc1929_field(provided: &[u8], expected: &[u8]) -> Choice {
    let mut provided_buf = Zeroizing::new([0_u8; MAX_RFC1929_FIELD_LEN]);
    let mut expected_buf = Zeroizing::new([0_u8; MAX_RFC1929_FIELD_LEN]);

    let provided_copy_len = provided.len().min(MAX_RFC1929_FIELD_LEN);
    let expected_copy_len = expected.len().min(MAX_RFC1929_FIELD_LEN);
    provided_buf[..provided_copy_len].copy_from_slice(&provided[..provided_copy_len]);
    expected_buf[..expected_copy_len].copy_from_slice(&expected[..expected_copy_len]);

    let bytes_eq = provided_buf.as_slice().ct_eq(expected_buf.as_slice());
    let provided_fits = Choice::from(u8::from(provided.len() <= MAX_RFC1929_FIELD_LEN));
    let expected_fits = Choice::from(u8::from(expected.len() <= MAX_RFC1929_FIELD_LEN));
    let len_eq = u8::try_from(provided_copy_len)
        .unwrap_or(u8::MAX)
        .ct_eq(&u8::try_from(expected_copy_len).unwrap_or(u8::MAX));
    bytes_eq & len_eq & provided_fits & expected_fits
}

async fn negotiate_user_pass_auth<S>(
    stream: &mut S,
    expected: &SocksAuthConfig,
    auth_guard: Option<SocksAuthGuard<'_>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (username, password) = read_user_pass_credentials(stream).await?;

    // Re-check active ban right before verifying credentials so concurrent
    // connections opened before the ban cannot keep brute-forcing.
    if let Some(guard) = auth_guard.as_ref() {
        if let Some(remaining) = guard.limiter.check(guard.peer_ip) {
            warn!(
                event = "socks5.auth.rate_limited",
                peer = %guard.peer_ip,
                retry_after_ms = remaining.as_millis()
            );
            let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socks5 authentication temporarily rate-limited for peer",
            ));
        }
    }

    let user_ok = ct_eq_rfc1929_field(username.as_slice(), expected.username.as_bytes());
    let pass_ok = ct_eq_rfc1929_field(password.as_slice(), expected.password.as_bytes());
    if !bool::from(user_ok & pass_ok) {
        let mut shutdown_cancelled = false;
        if let Some(mut guard) = auth_guard {
            let delay = guard.limiter.record_failure(guard.peer_ip);
            if !delay.is_zero() {
                tokio::select! {
                    () = time::sleep(delay) => {}
                    _ = wait_for_shutdown_signal(&mut guard.shutdown_rx) => {
                        shutdown_cancelled = true;
                    }
                }
            }
        }
        if !shutdown_cancelled {
            let _ = send_auth_reply(stream, AUTH_STATUS_FAILURE).await;
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid socks username or password",
        ));
    }
    if let Some(guard) = auth_guard {
        guard.limiter.record_success(guard.peer_ip);
    }
    send_auth_reply(stream, AUTH_STATUS_SUCCESS).await
}

async fn send_method_selection<S>(stream: &mut S, method: u8) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(&[VERSION, method]).await?;
    stream.flush().await
}

async fn read_greeting_exact<S>(stream: &mut S, buf: &mut [u8]) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match stream.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            let _ = send_method_selection(stream, METHOD_NO_ACCEPTABLE).await;
            Err(protocol_error("truncated socks greeting"))
        }
        Err(err) => Err(err),
    }
}

async fn read_request<S>(stream: &mut S) -> io::Result<Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = read_request_head(stream).await?;

    match head.command {
        CMD_CONNECT => {
            let endpoint = read_endpoint(stream, head.addr_type).await?;
            // A malformed target (zero port, empty or over-long domain) is a bad
            // request, not an unreachable host: `HostUnreachable` (0x04) makes
            // clients retry the same broken address.
            let target = match target_from_endpoint(endpoint) {
                Ok(target) => target,
                Err(err) => {
                    send_reply(stream, Reply::GeneralFailure).await?;
                    return Err(err);
                }
            };
            Ok(Request::Connect(target))
        }
        CMD_UDP_ASSOCIATE => {
            let endpoint = read_endpoint(stream, head.addr_type).await?;
            if let Err(err) = validate_udp_associate_endpoint(&endpoint) {
                send_reply(stream, Reply::GeneralFailure).await?;
                return Err(err);
            }
            Ok(Request::UdpAssociate(endpoint))
        }
        _ => {
            send_reply(stream, Reply::CommandNotSupported).await?;
            Err(protocol_error("unsupported socks command"))
        }
    }
}

async fn read_request_head<S>(stream: &mut S) -> io::Result<RequestHead>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = [0_u8; 4];
    read_request_exact(stream, &mut head).await?;

    let [version, command, reserved, addr_type] = head;
    if version != VERSION {
        send_reply(stream, Reply::GeneralFailure).await?;
        return Err(protocol_error("unsupported socks request version"));
    }
    if reserved != 0 {
        send_reply(stream, Reply::GeneralFailure).await?;
        return Err(protocol_error("invalid socks reserved byte"));
    }
    Ok(RequestHead { command, addr_type })
}

async fn read_port<S>(stream: &mut S) -> io::Result<u16>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut port = [0_u8; 2];
    read_request_exact(stream, &mut port).await?;
    Ok(u16::from_be_bytes(port))
}

async fn read_endpoint<S>(stream: &mut S, addr_type: u8) -> io::Result<SocksEndpoint>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match addr_type {
        ATYP_IPV4 => {
            let mut octets = [0_u8; 4];
            read_request_exact(stream, &mut octets).await?;
            let port = read_port(stream).await?;
            Ok(SocksEndpoint::Ipv4(Ipv4Addr::from(octets), port))
        }
        ATYP_DOMAIN => {
            let mut len = [0_u8; 1];
            read_request_exact(stream, &mut len).await?;
            let mut domain = vec![0_u8; usize::from(len[0])];
            read_request_exact(stream, &mut domain).await?;
            let port = read_port(stream).await?;
            // The DOMAINNAME address type itself is supported, so this is a
            // malformed request rather than `AddressTypeNotSupported` — and
            // certainly not a reachability problem.
            let Ok(domain) = String::from_utf8(domain) else {
                send_reply(stream, Reply::GeneralFailure).await?;
                return Err(protocol_error("socks domain is not utf-8"));
            };
            Ok(SocksEndpoint::Domain(domain, port))
        }
        ATYP_IPV6 => {
            let mut octets = [0_u8; 16];
            read_request_exact(stream, &mut octets).await?;
            let port = read_port(stream).await?;
            Ok(SocksEndpoint::Ipv6(Ipv6Addr::from(octets), port))
        }
        _ => {
            send_reply(stream, Reply::AddressTypeNotSupported).await?;
            Err(protocol_error("unsupported socks address type"))
        }
    }
}

fn decode_endpoint(src: &[u8], addr_type: u8) -> io::Result<(SocksEndpoint, usize)> {
    match addr_type {
        ATYP_IPV4 => {
            if src.len() < 6 {
                return Err(protocol_error("truncated socks ipv4 endpoint"));
            }
            let octets = [src[0], src[1], src[2], src[3]];
            let port = u16::from_be_bytes([src[4], src[5]]);
            Ok((SocksEndpoint::Ipv4(Ipv4Addr::from(octets), port), 6))
        }
        ATYP_DOMAIN => {
            if src.is_empty() {
                return Err(protocol_error("truncated socks domain endpoint"));
            }
            let domain_len = usize::from(src[0]);
            let endpoint_len = 1 + domain_len + 2;
            if src.len() < endpoint_len {
                return Err(protocol_error("truncated socks domain endpoint"));
            }
            let domain_start = 1;
            let domain_end = domain_start + domain_len;
            let domain = std::str::from_utf8(&src[domain_start..domain_end])
                .map_err(|_| protocol_error("socks domain is not utf-8"))?
                .to_owned();
            let port_offset = domain_end;
            let port = u16::from_be_bytes([src[port_offset], src[port_offset + 1]]);
            Ok((SocksEndpoint::Domain(domain, port), endpoint_len))
        }
        ATYP_IPV6 => {
            if src.len() < 18 {
                return Err(protocol_error("truncated socks ipv6 endpoint"));
            }
            let octets: [u8; 16] = src[..16]
                .try_into()
                .map_err(|_| protocol_error("truncated socks ipv6 endpoint"))?;
            let port = u16::from_be_bytes([src[16], src[17]]);
            Ok((SocksEndpoint::Ipv6(Ipv6Addr::from(octets), port), 18))
        }
        _ => Err(protocol_error("unsupported socks address type")),
    }
}

async fn read_request_exact<S>(stream: &mut S, buf: &mut [u8]) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match stream.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            let _ = send_reply(stream, Reply::GeneralFailure).await;
            Err(protocol_error("truncated socks request"))
        }
        Err(err) => Err(err),
    }
}

fn validate_target(target: &Target) -> io::Result<()> {
    let mut discard = Vec::new();
    target
        .encode(&mut discard)
        .map_err(|err| protocol_error(err.to_string()))
}

fn target_from_endpoint(endpoint: SocksEndpoint) -> io::Result<Target> {
    let target = match endpoint {
        SocksEndpoint::Ipv4(addr, port) => Target::Ipv4(addr, port),
        SocksEndpoint::Domain(domain, port) => Target::Domain(domain, port),
        SocksEndpoint::Ipv6(addr, port) => Target::Ipv6(addr, port),
    };
    validate_target(&target)?;
    Ok(target)
}

fn endpoint_from_target(target: &Target) -> SocksEndpoint {
    match target {
        Target::Ipv4(addr, port) => SocksEndpoint::Ipv4(*addr, *port),
        Target::Domain(domain, port) => SocksEndpoint::Domain(domain.clone(), *port),
        Target::Ipv6(addr, port) => SocksEndpoint::Ipv6(*addr, *port),
    }
}

fn validate_udp_associate_endpoint(endpoint: &SocksEndpoint) -> io::Result<()> {
    if let SocksEndpoint::Domain(domain, _) = endpoint {
        validate_domain(domain)?;
    }
    Ok(())
}

fn validate_domain(domain: &str) -> io::Result<()> {
    if domain.is_empty() || domain.len() > 255 {
        return Err(protocol_error("invalid socks domain length"));
    }
    if domain.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(protocol_error(
            "socks domain contains ascii control character",
        ));
    }
    Ok(())
}

fn encode_endpoint(endpoint: &SocksEndpoint, out: &mut Vec<u8>) -> io::Result<()> {
    match endpoint {
        SocksEndpoint::Ipv4(addr, port) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&addr.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        SocksEndpoint::Domain(domain, port) => {
            validate_domain(domain)?;
            let len = u8::try_from(domain.len())
                .map_err(|_| protocol_error("invalid socks domain length"))?;
            out.push(ATYP_DOMAIN);
            out.push(len);
            out.extend_from_slice(domain.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
        SocksEndpoint::Ipv6(addr, port) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&addr.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

fn encoded_endpoint_len(endpoint: &SocksEndpoint) -> usize {
    match endpoint {
        SocksEndpoint::Ipv4(_, _) => 1 + 4 + 2,
        SocksEndpoint::Domain(domain, _) => 1 + 1 + domain.len() + 2,
        SocksEndpoint::Ipv6(_, _) => 1 + 16 + 2,
    }
}

fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn assert_request_failure_after_shutdown(request: &[u8], expected_reply: Reply) {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], expected_reply.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn negotiates_ipv4_connect() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let target = server_task.await.unwrap().unwrap();
        assert_eq!(target, Target::Ipv4(Ipv4Addr::LOCALHOST, 8080));
    }

    #[tokio::test]
    async fn negotiates_ipv6_connect() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });
        let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x04];
        request.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        request.extend_from_slice(&443_u16.to_be_bytes());

        client.write_all(&request).await.unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let target = server_task.await.unwrap().unwrap();
        assert_eq!(target, Target::Ipv6(Ipv6Addr::LOCALHOST, 443));
    }

    #[tokio::test]
    async fn negotiates_domain_connect() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });
        let domain = b"example.com";
        let mut request = vec![
            0x05,
            0x01,
            0x00,
            0x05,
            0x01,
            0x00,
            0x03,
            u8::try_from(domain.len()).unwrap(),
        ];
        request.extend_from_slice(domain);
        request.extend_from_slice(&443_u16.to_be_bytes());

        client.write_all(&request).await.unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let target = server_task.await.unwrap().unwrap();
        assert_eq!(target, Target::Domain("example.com".to_owned(), 443));
    }

    #[tokio::test]
    async fn negotiates_udp_associate_unspecified_ipv4() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_request(&mut server).await });

        client
            .write_all(&[
                0x05,
                0x01,
                0x00,
                0x05,
                CMD_UDP_ASSOCIATE,
                0x00,
                ATYP_IPV4,
                0,
                0,
                0,
                0,
                0x00,
                0x00,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let request = server_task.await.unwrap().unwrap();
        assert_eq!(
            request,
            Request::UdpAssociate(SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0))
        );
    }

    #[tokio::test]
    async fn negotiates_udp_associate_domain_with_zero_port() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_request(&mut server).await });
        let domain = b"client.local";
        let mut request = vec![
            0x05,
            0x01,
            0x00,
            0x05,
            CMD_UDP_ASSOCIATE,
            0x00,
            ATYP_DOMAIN,
            u8::try_from(domain.len()).unwrap(),
        ];
        request.extend_from_slice(domain);
        request.extend_from_slice(&0_u16.to_be_bytes());

        client.write_all(&request).await.unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let request = server_task.await.unwrap().unwrap();
        assert_eq!(
            request,
            Request::UdpAssociate(SocksEndpoint::Domain("client.local".to_owned(), 0))
        );
    }

    #[tokio::test]
    async fn connect_only_negotiation_rejects_udp_associate() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[
                0x05,
                0x01,
                0x00,
                0x05,
                CMD_UDP_ASSOCIATE,
                0x00,
                ATYP_IPV4,
                0,
                0,
                0,
                0,
                0x00,
                0x00,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::CommandNotSupported.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn encodes_bound_ipv4_reply() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let endpoint = SocksEndpoint::from(SocketAddr::from(([127, 0, 0, 1], 5353)));

        let server_task = tokio::spawn(async move {
            send_reply_with_endpoint(&mut server, Reply::Succeeded, &endpoint).await
        });

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply,
            [0x05, 0x00, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0x14, 0xe9]
        );
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn roundtrips_udp_datagram_ipv4() {
        let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 53);
        let packet = encode_udp_datagram(&target, b"dns").unwrap();

        assert_eq!(
            packet,
            [
                0x00, 0x00, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0x00, 0x35, b'd', b'n', b's'
            ]
        );
        assert_eq!(
            decode_udp_datagram(&packet).unwrap(),
            UdpDatagram {
                target,
                payload: Bytes::from_static(b"dns")
            }
        );
    }

    #[test]
    fn roundtrips_udp_datagram_domain() {
        let target = Target::Domain("example.com".to_owned(), 443);
        let packet = encode_udp_datagram(&target, b"payload").unwrap();

        assert_eq!(
            decode_udp_datagram(&packet).unwrap(),
            UdpDatagram {
                target,
                payload: Bytes::from_static(b"payload")
            }
        );
    }

    #[test]
    fn encodes_udp_datagram_ipv6_vector() {
        let target = Target::Ipv6(Ipv6Addr::LOCALHOST, 5353);
        let packet = encode_udp_datagram(&target, &[]).unwrap();

        assert_eq!(
            packet,
            [
                0x00, 0x00, 0x00, ATYP_IPV6, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x14, 0xe9,
            ]
        );
    }

    #[test]
    fn rejects_udp_datagram_with_reserved_bytes() {
        let packet = [0x00, 0x01, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0x00, 0x35];

        assert!(decode_udp_datagram(&packet).is_err());
    }

    #[test]
    fn rejects_fragmented_udp_datagram() {
        let packet = [0x00, 0x00, 0x01, ATYP_IPV4, 127, 0, 0, 1, 0x00, 0x35];

        assert!(decode_udp_datagram(&packet).is_err());
    }

    #[test]
    fn rejects_udp_datagram_with_zero_target_port() {
        let packet = [0x00, 0x00, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0x00, 0x00];

        assert!(decode_udp_datagram(&packet).is_err());
    }

    #[test]
    fn rejects_udp_datagram_with_unsupported_address_type() {
        let packet = [0x00, 0x00, 0x00, 0x09];

        assert!(decode_udp_datagram(&packet).is_err());
    }

    #[test]
    fn rejects_truncated_udp_datagrams() {
        assert!(decode_udp_datagram(&[0x00, 0x00, 0x00]).is_err());
        assert!(decode_udp_datagram(&[0x00, 0x00, 0x00, ATYP_IPV4, 127]).is_err());
        assert!(decode_udp_datagram(&[0x00, 0x00, 0x00, ATYP_DOMAIN, 3, b'f']).is_err());
    }

    #[test]
    fn rejects_encoding_udp_datagram_with_invalid_target() {
        let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 0);

        assert!(encode_udp_datagram(&target, b"payload").is_err());
    }

    #[tokio::test]
    async fn rejects_greeting_without_methods() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client.write_all(&[0x05, 0x00]).await.unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0xff]);
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_greeting_without_no_auth_method() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client.write_all(&[0x05, 0x02, 0x01, 0x02]).await.unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0xff]);
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_truncated_greeting_with_no_acceptable_method() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client.write_all(&[0x05, 0x02, 0x00]).await.unwrap();
        client.shutdown().await.unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0xff]);
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_truncated_greeting_head_with_no_acceptable_method() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client.write_all(&[0x05]).await.unwrap();
        client.shutdown().await.unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0xff]);
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_missing_request_head_with_failure_reply() {
        assert_request_failure_after_shutdown(&[0x05, 0x01, 0x00], Reply::GeneralFailure).await;
    }

    #[tokio::test]
    async fn rejects_unsupported_command() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::CommandNotSupported.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_unsupported_address_type() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x09])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::AddressTypeNotSupported.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_bad_request_version_with_failure_reply() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x04, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::GeneralFailure.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_truncated_ipv4_request_with_failure_reply() {
        assert_request_failure_after_shutdown(
            &[0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127],
            Reply::GeneralFailure,
        )
        .await;
    }

    #[tokio::test]
    async fn rejects_truncated_domain_request_with_failure_reply() {
        assert_request_failure_after_shutdown(
            &[0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x0b, b'e'],
            Reply::GeneralFailure,
        )
        .await;
    }

    #[tokio::test]
    async fn rejects_truncated_domain_port_with_failure_reply() {
        assert_request_failure_after_shutdown(
            &[
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x03, b'c', b'o', b'm', 0x01,
            ],
            Reply::GeneralFailure,
        )
        .await;
    }

    #[tokio::test]
    async fn rejects_bad_reserved_byte_with_failure_reply() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x05, 0x01, 0xff, 0x01, 127, 0, 0, 1, 0x00, 0x50,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::GeneralFailure.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_zero_port_with_failure_reply() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::GeneralFailure.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_invalid_domain_with_failure_reply() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x01, 0xff, 0x00, 0x50,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::GeneralFailure.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_empty_domain_with_failure_reply() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

        client
            .write_all(&[0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::GeneralFailure.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn malformed_targets_are_never_answered_host_unreachable() {
        // 0x04 tells the client the address is fine but the host is down, which
        // makes it retry; every one of these is a malformed request instead.
        let requests: [&[u8]; 3] = [
            // zero port
            &[
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00,
            ],
            // non-utf-8 domain
            &[
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x01, 0xff, 0x00, 0x50,
            ],
            // empty domain
            &[0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50],
        ];

        for request in requests {
            let (mut client, mut server) = tokio::io::duplex(128);
            let server_task = tokio::spawn(async move { negotiate_connect(&mut server).await });

            client.write_all(request).await.unwrap();

            let mut method_response = [0_u8; 2];
            client.read_exact(&mut method_response).await.unwrap();

            let mut reply = [0_u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_ne!(reply[1], Reply::HostUnreachable.code());
            assert!(server_task.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn rejects_malformed_udp_associate_endpoint_with_failure_reply() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move { negotiate_request(&mut server).await });

        client
            .write_all(&[
                0x05,
                0x01,
                0x00,
                0x05,
                CMD_UDP_ASSOCIATE,
                0x00,
                ATYP_DOMAIN,
                0x00,
                0x00,
                0x50,
            ])
            .await
            .unwrap();

        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, 0x00]);

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], Reply::GeneralFailure.code());
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rfc1929_auth_accepts_valid_credentials_and_rejects_no_auth() {
        let auth = SocksAuthConfig {
            username: "alice".to_owned(),
            password: "correct-horse-battery".to_owned(),
        };

        // Offering only NO_AUTH must be rejected with 0xFF when socks_auth is configured.
        let (mut client, mut server) = tokio::io::duplex(128);
        let auth_clone = auth.clone();
        let server_task = tokio::spawn(async move {
            negotiate_request_with_auth(&mut server, Some(&auth_clone)).await
        });
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, METHOD_NO_ACCEPTABLE]);
        assert!(server_task.await.unwrap().is_err());

        // Offering wrong password must fail subnegotiation with status 0x01.
        let (mut client, mut server) = tokio::io::duplex(128);
        let auth_clone = auth.clone();
        let server_task = tokio::spawn(async move {
            negotiate_request_with_auth(&mut server, Some(&auth_clone)).await
        });
        client
            .write_all(&[0x05, 0x02, 0x00, METHOD_USER_PASS])
            .await
            .unwrap();
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, METHOD_USER_PASS]);
        client
            .write_all(&[
                0x01, 5, b'a', b'l', b'i', b'c', b'e', 5, b'w', b'r', b'o', b'n', b'g',
            ])
            .await
            .unwrap();
        let mut auth_response = [0_u8; 2];
        client.read_exact(&mut auth_response).await.unwrap();
        assert_eq!(auth_response, [USER_PASS_VERSION, AUTH_STATUS_FAILURE]);
        assert!(server_task.await.unwrap().is_err());

        // Valid credentials proceed to CONNECT request.
        let (mut client, mut server) = tokio::io::duplex(256);
        let server_task =
            tokio::spawn(
                async move { negotiate_request_with_auth(&mut server, Some(&auth)).await },
            );
        client
            .write_all(&[0x05, 0x01, METHOD_USER_PASS])
            .await
            .unwrap();
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, METHOD_USER_PASS]);
        let mut creds = vec![USER_PASS_VERSION, 5];
        creds.extend_from_slice(b"alice");
        creds.push(21);
        creds.extend_from_slice(b"correct-horse-battery");
        client.write_all(&creds).await.unwrap();
        client.read_exact(&mut auth_response).await.unwrap();
        assert_eq!(auth_response, [USER_PASS_VERSION, AUTH_STATUS_SUCCESS]);
        client
            .write_all(&[
                0x05,
                CMD_CONNECT,
                0x00,
                ATYP_IPV4,
                93,
                184,
                216,
                34,
                0x01,
                0xbb,
            ])
            .await
            .unwrap();
        let request = server_task.await.unwrap().unwrap();
        assert_eq!(
            request,
            Request::Connect(Target::Ipv4(Ipv4Addr::new(93, 184, 216, 34), 443))
        );
    }

    #[test]
    fn cc_01_ct_eq_rfc1929_field_handles_lengths_trailing_nuls_and_bounds() {
        assert!(bool::from(ct_eq_rfc1929_field(b"alice", b"alice")));
        assert!(!bool::from(ct_eq_rfc1929_field(b"alice", b"alicx")));
        assert!(!bool::from(ct_eq_rfc1929_field(b"alice", b"alice1")));
        assert!(!bool::from(ct_eq_rfc1929_field(b"alice1", b"alice")));
        // Trailing NUL bytes must never be confused with zero-padding.
        assert!(!bool::from(ct_eq_rfc1929_field(b"alice", b"alice\0")));
        assert!(!bool::from(ct_eq_rfc1929_field(b"alice\0", b"alice")));
        assert!(bool::from(ct_eq_rfc1929_field(b"a\0b", b"a\0b")));
        assert!(!bool::from(ct_eq_rfc1929_field(b"a\0b", b"a\0b\0")));

        // Full RFC 1929 maximum (255 bytes) matches exactly, including last byte.
        let max_a = [b'x'; MAX_RFC1929_FIELD_LEN];
        let mut max_b = [b'x'; MAX_RFC1929_FIELD_LEN];
        assert!(bool::from(ct_eq_rfc1929_field(&max_a, &max_b)));
        max_b[MAX_RFC1929_FIELD_LEN - 1] = b'y';
        assert!(!bool::from(ct_eq_rfc1929_field(&max_a, &max_b)));

        // Over-long (>255) slices must always fail closed even if the first 255 bytes match.
        let overlong = [b'z'; MAX_RFC1929_FIELD_LEN + 1];
        assert!(!bool::from(ct_eq_rfc1929_field(&overlong, &overlong)));
        assert!(!bool::from(ct_eq_rfc1929_field(
            &overlong[..MAX_RFC1929_FIELD_LEN],
            &overlong
        )));
    }

    #[tokio::test]
    async fn cc_01_rfc1929_auth_rejects_trailing_nul_and_accepts_max_255_byte_credentials() {
        let max_user = "u".repeat(MAX_RFC1929_FIELD_LEN);
        let max_pass = "p".repeat(MAX_RFC1929_FIELD_LEN);
        let auth = SocksAuthConfig {
            username: max_user.clone(),
            password: max_pass.clone(),
        };

        // Valid 255-byte username and password succeed.
        let (mut client, mut server) = tokio::io::duplex(1024);
        let auth_clone = auth.clone();
        let server_task = tokio::spawn(async move {
            negotiate_request_with_auth(&mut server, Some(&auth_clone)).await
        });
        client
            .write_all(&[0x05, 0x01, METHOD_USER_PASS])
            .await
            .unwrap();
        let mut method_response = [0_u8; 2];
        client.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [0x05, METHOD_USER_PASS]);

        let mut creds = Vec::with_capacity(3 + 2 * MAX_RFC1929_FIELD_LEN);
        creds.push(USER_PASS_VERSION);
        creds.push(u8::MAX);
        creds.extend_from_slice(max_user.as_bytes());
        creds.push(u8::MAX);
        creds.extend_from_slice(max_pass.as_bytes());
        client.write_all(&creds).await.unwrap();
        let mut auth_response = [0_u8; 2];
        client.read_exact(&mut auth_response).await.unwrap();
        assert_eq!(auth_response, [USER_PASS_VERSION, AUTH_STATUS_SUCCESS]);
        client
            .write_all(&[
                0x05,
                CMD_CONNECT,
                0x00,
                ATYP_IPV4,
                93,
                184,
                216,
                34,
                0x01,
                0xbb,
            ])
            .await
            .unwrap();
        let req = server_task.await.unwrap().unwrap();
        assert_eq!(
            req,
            Request::Connect(Target::Ipv4(Ipv4Addr::new(93, 184, 216, 34), 443))
        );

        // Trailing NUL on password must be rejected (zero-padding must not collide).
        let short_auth = SocksAuthConfig {
            username: "alice".to_owned(),
            password: "secret".to_owned(),
        };
        let (mut client, mut server) = tokio::io::duplex(128);
        let server_task = tokio::spawn(async move {
            negotiate_request_with_auth(&mut server, Some(&short_auth)).await
        });
        client
            .write_all(&[0x05, 0x01, METHOD_USER_PASS])
            .await
            .unwrap();
        client.read_exact(&mut method_response).await.unwrap();
        client
            .write_all(&[
                USER_PASS_VERSION,
                5,
                b'a',
                b'l',
                b'i',
                b'c',
                b'e',
                7,
                b's',
                b'e',
                b'c',
                b'r',
                b'e',
                b't',
                0x00,
            ])
            .await
            .unwrap();
        client.read_exact(&mut auth_response).await.unwrap();
        assert_eq!(auth_response, [USER_PASS_VERSION, AUTH_STATUS_FAILURE]);
        assert!(server_task.await.unwrap().is_err());
    }
}
