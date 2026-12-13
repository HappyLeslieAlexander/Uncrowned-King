use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

use tokio::{
    net::{TcpStream, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time,
};
use tracing::debug;
use uk_auth::AuthenticatedIdentity;
use uk_policy::{PolicyContext, PolicyDecision, PolicySet, PreResolveDecision};
use uk_proto::Target;

use super::context::{
    BoxedConnectFuture, DnsLookupLimiter, OpenDialLimiter, OpenDialPermit, OpenFailure,
    TARGET_CONNECT_PARALLELISM, TARGET_RESOLUTION_ADDR_LIMIT, TARGET_TCP_KEEPALIVE_SECONDS,
    TargetConnector,
};
use super::tasks::ConnectTasks;

pub(crate) async fn connect_allowed_target(
    target: &Target,
    identity: &AuthenticatedIdentity,
    policy_set: &PolicySet,
    open_dial_limiter: &OpenDialLimiter,
    dns_limiter: &DnsLookupLimiter,
    target_connect_timeout: Option<Duration>,
    privacy_log: bool,
) -> Result<TcpStream, OpenFailure> {
    let deadline = target_connect_deadline(target_connect_timeout);
    connect_allowed_target_inner(
        target,
        identity,
        policy_set,
        open_dial_limiter,
        dns_limiter,
        deadline,
        privacy_log,
    )
    .await
}

/// Evaluates the policy with pre-resolution knowledge only.
///
/// A denial here is final: the caller must reject the target *before* any DNS
/// lookup, so an authenticated client cannot use the relay as a DNS oracle
/// (resolution failure vs policy denial) against otherwise deny-all rules.
pub(crate) fn pre_resolve_policy_check(
    target: &Target,
    identity: &AuthenticatedIdentity,
    policy_set: &PolicySet,
) -> Result<(), OpenFailure> {
    let context = PolicyContext {
        key_id: &identity.key_id,
        policy_group: identity.policy_group.as_deref(),
        target,
        resolved_ips: &[],
    };
    match policy_set.evaluate_pre_resolve(&context) {
        PreResolveDecision::DeniedWithoutResolution => return Err(OpenFailure::PolicyDenied),
        PreResolveDecision::NeedsResolution => {}
    }
    if let Target::Domain(domain, _) = target {
        if is_single_label_hostname(domain)
            && !policy_set.allows_single_label_domain_pre_resolve(&context)
        {
            return Err(OpenFailure::PolicyDenied);
        }
    }
    Ok(())
}

fn is_single_label_hostname(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    !trimmed.is_empty() && !trimmed.contains('.')
}

pub(crate) async fn connect_allowed_target_inner(
    target: &Target,
    identity: &AuthenticatedIdentity,
    policy_set: &PolicySet,
    open_dial_limiter: &OpenDialLimiter,
    dns_limiter: &DnsLookupLimiter,
    target_connect_deadline: Option<time::Instant>,
    privacy_log: bool,
) -> Result<TcpStream, OpenFailure> {
    pre_resolve_policy_check(target, identity, policy_set)?;
    let addrs: Vec<SocketAddr> = resolve_target(
        target,
        open_dial_limiter,
        dns_limiter,
        target_connect_deadline,
    )
    .await?;
    let resolved_ips = resolved_ips(target, &addrs);
    let context = PolicyContext {
        key_id: &identity.key_id,
        policy_group: identity.policy_group.as_deref(),
        target,
        resolved_ips: &resolved_ips,
    };
    if policy_set.evaluate(&context) != PolicyDecision::Allow {
        return Err(OpenFailure::PolicyDenied);
    }
    connect_socket_addrs(
        &addrs,
        open_dial_limiter,
        target_connect_deadline,
        privacy_log,
    )
    .await
}

pub(crate) async fn connect_allowed_udp_target(
    target: &Target,
    identity: &AuthenticatedIdentity,
    policy_set: &PolicySet,
    open_dial_limiter: &OpenDialLimiter,
    dns_limiter: &DnsLookupLimiter,
    target_connect_timeout: Option<Duration>,
    privacy_log: bool,
) -> Result<UdpSocket, OpenFailure> {
    let deadline = target_connect_deadline(target_connect_timeout);
    connect_allowed_udp_target_inner(
        target,
        identity,
        policy_set,
        open_dial_limiter,
        dns_limiter,
        deadline,
        privacy_log,
    )
    .await
}

pub(crate) async fn connect_allowed_udp_target_inner(
    target: &Target,
    identity: &AuthenticatedIdentity,
    policy_set: &PolicySet,
    open_dial_limiter: &OpenDialLimiter,
    dns_limiter: &DnsLookupLimiter,
    target_connect_deadline: Option<time::Instant>,
    privacy_log: bool,
) -> Result<UdpSocket, OpenFailure> {
    pre_resolve_policy_check(target, identity, policy_set)?;
    let addrs: Vec<SocketAddr> = resolve_target(
        target,
        open_dial_limiter,
        dns_limiter,
        target_connect_deadline,
    )
    .await?;
    let resolved_ips = resolved_ips(target, &addrs);
    let context = PolicyContext {
        key_id: &identity.key_id,
        policy_group: identity.policy_group.as_deref(),
        target,
        resolved_ips: &resolved_ips,
    };
    if policy_set.evaluate(&context) != PolicyDecision::Allow {
        return Err(OpenFailure::PolicyDenied);
    }
    connect_udp_socket_addrs(
        &addrs,
        open_dial_limiter,
        target_connect_deadline,
        privacy_log,
    )
    .await
}

pub(crate) async fn resolve_target(
    target: &Target,
    open_dial_limiter: &OpenDialLimiter,
    dns_limiter: &DnsLookupLimiter,
    deadline: Option<time::Instant>,
) -> Result<Vec<SocketAddr>, OpenFailure> {
    resolve_target_with(
        target,
        open_dial_limiter,
        dns_limiter,
        deadline,
        |domain, port| {
            (domain.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect)
        },
    )
    .await
}

/// Resolves `target` using `blocking_lookup` under both `open_dial_limiter`
/// and `dns_limiter` (per-session + global semaphores).
///
/// All acquired `OwnedSemaphorePermit`s are moved *into* the `spawn_blocking`
/// closure so they stay held until `blocking_lookup` actually returns, even if
/// the outer async future is cancelled (`TCP_CLOSE`/`UDP_CLOSE`) or hits
/// `deadline`.
pub(crate) async fn resolve_target_with<F>(
    target: &Target,
    open_dial_limiter: &OpenDialLimiter,
    dns_limiter: &DnsLookupLimiter,
    deadline: Option<time::Instant>,
    blocking_lookup: F,
) -> Result<Vec<SocketAddr>, OpenFailure>
where
    F: FnOnce(String, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    match target {
        Target::Domain(domain, port) => {
            if deadline.is_some_and(|deadline| deadline <= time::Instant::now()) {
                return Err(OpenFailure::TargetTimeout);
            }
            // Acquire the per-session DNS permit first (never touches other
            // sessions or pure-IP dials), then acquire `global_dns` and
            // `open_dial_limiter` without ever holding either across an
            // `.await` on the other so neither cross-tenant DNS starvation nor
            // same-session pure-IP dial starvation can occur.
            let session_dns_permit =
                acquire_semaphore_permit(&dns_limiter.session, deadline).await?;
            let (global_dns_permit, dial_permit) = acquire_global_dns_and_dial_permits(
                &dns_limiter.global,
                &open_dial_limiter.semaphore,
                deadline,
            )
            .await?;
            let domain = domain.clone();
            let port = *port;
            let lookup_fut = async move {
                let addrs = tokio::task::spawn_blocking(move || {
                    let _dial_permit = dial_permit;
                    let _session_dns_permit = session_dns_permit;
                    let _global_dns_permit = global_dns_permit;
                    blocking_lookup(domain, port)
                })
                .await
                .map_err(|err| OpenFailure::TargetUnavailable(io::Error::other(err)))?
                .map_err(OpenFailure::TargetUnavailable)?;
                collect_resolved_addrs(addrs)
            };
            with_target_connect_deadline(deadline, lookup_fut).await
        }
        Target::Ipv4(ip, port) => Ok(vec![SocketAddr::new(IpAddr::V4(*ip), *port)]),
        Target::Ipv6(ip, port) => Ok(vec![SocketAddr::new(IpAddr::V6(*ip), *port)]),
    }
}

async fn acquire_global_dns_and_dial_permits(
    global_dns: &Arc<Semaphore>,
    open_dial: &Arc<Semaphore>,
    deadline: Option<time::Instant>,
) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), OpenFailure> {
    let mut wait_dial_first = if let Ok(dial_permit) = Arc::clone(open_dial).try_acquire_owned() {
        if let Ok(global_permit) = Arc::clone(global_dns).try_acquire_owned() {
            return Ok((global_permit, dial_permit));
        }
        drop(dial_permit);
        false
    } else {
        true
    };

    let Some(deadline) = deadline else {
        return Err(OpenFailure::ResourceLimit);
    };

    let mut retry: u32 = 0;
    loop {
        if time::Instant::now() >= deadline {
            return Err(OpenFailure::ResourceLimit);
        }
        if wait_dial_first {
            let Ok(Ok(dial_permit)) =
                time::timeout_at(deadline, Arc::clone(open_dial).acquire_owned()).await
            else {
                return Err(OpenFailure::ResourceLimit);
            };
            if let Ok(global_permit) = Arc::clone(global_dns).try_acquire_owned() {
                return Ok((global_permit, dial_permit));
            }
            drop(dial_permit);
            wait_dial_first = false;
        } else {
            let Ok(Ok(global_permit)) =
                time::timeout_at(deadline, Arc::clone(global_dns).acquire_owned()).await
            else {
                return Err(OpenFailure::ResourceLimit);
            };
            if let Ok(dial_permit) = Arc::clone(open_dial).try_acquire_owned() {
                return Ok((global_permit, dial_permit));
            }
            drop(global_permit);
            wait_dial_first = true;
        }

        retry = retry.saturating_add(1);
        let now = time::Instant::now();
        if now >= deadline {
            return Err(OpenFailure::ResourceLimit);
        }
        if retry == 1 {
            tokio::task::yield_now().await;
        } else {
            let shift = retry.saturating_sub(2).min(3);
            let backoff = Duration::from_millis(1_u64 << shift);
            let remaining = deadline.saturating_duration_since(now);
            time::sleep(backoff.min(remaining)).await;
        }
    }
}

async fn acquire_semaphore_permit(
    semaphore: &Arc<Semaphore>,
    deadline: Option<time::Instant>,
) -> Result<OwnedSemaphorePermit, OpenFailure> {
    if deadline.is_some_and(|deadline| deadline <= time::Instant::now()) {
        return Err(OpenFailure::TargetTimeout);
    }
    if let Ok(permit) = Arc::clone(semaphore).try_acquire_owned() {
        return Ok(permit);
    }
    let Some(deadline) = deadline else {
        return Err(OpenFailure::ResourceLimit);
    };
    match time::timeout_at(deadline, Arc::clone(semaphore).acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) | Err(_) => Err(OpenFailure::ResourceLimit),
    }
}

pub(crate) fn collect_resolved_addrs(
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, OpenFailure> {
    let addrs = addrs
        .into_iter()
        .take(TARGET_RESOLUTION_ADDR_LIMIT + 1)
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        Err(OpenFailure::TargetUnavailable(io::Error::new(
            io::ErrorKind::NotFound,
            "target resolved to no addresses",
        )))
    } else if addrs.len() > TARGET_RESOLUTION_ADDR_LIMIT {
        Err(OpenFailure::TargetUnavailable(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("target resolved to more than {TARGET_RESOLUTION_ADDR_LIMIT} addresses"),
        )))
    } else {
        Ok(addrs)
    }
}

pub(crate) fn resolved_ips(target: &Target, addrs: &[SocketAddr]) -> Vec<IpAddr> {
    match target {
        Target::Domain(_, _) => addrs.iter().map(SocketAddr::ip).collect(),
        Target::Ipv4(_, _) | Target::Ipv6(_, _) => Vec::new(),
    }
}

pub(crate) async fn connect_socket_addrs(
    addrs: &[SocketAddr],
    open_dial_limiter: &OpenDialLimiter,
    target_connect_deadline: Option<time::Instant>,
    privacy_log: bool,
) -> Result<TcpStream, OpenFailure> {
    let connector = target_connector();
    connect_first_successful(
        addrs,
        &connector,
        open_dial_limiter,
        target_connect_deadline,
        privacy_log,
    )
    .await
}

pub(crate) async fn connect_udp_socket_addrs(
    addrs: &[SocketAddr],
    open_dial_limiter: &OpenDialLimiter,
    target_connect_deadline: Option<time::Instant>,
    privacy_log: bool,
) -> Result<UdpSocket, OpenFailure> {
    let connector = udp_target_connector();
    connect_first_successful(
        addrs,
        &connector,
        open_dial_limiter,
        target_connect_deadline,
        privacy_log,
    )
    .await
}

pub(crate) fn target_connector() -> TargetConnector<TcpStream> {
    Arc::new(|addr| -> BoxedConnectFuture<TcpStream> { Box::pin(connect_socket_addr(addr)) })
}

pub(crate) fn udp_target_connector() -> TargetConnector<UdpSocket> {
    Arc::new(|addr| -> BoxedConnectFuture<UdpSocket> { Box::pin(connect_udp_socket_addr(addr)) })
}

pub(crate) async fn connect_socket_addr(addr: SocketAddr) -> (SocketAddr, io::Result<TcpStream>) {
    let result = match TcpStream::connect(addr).await {
        Ok(stream) => {
            let _ = stream.set_nodelay(true);
            // Fixed keepalive for *outbound* target sockets. This is
            // intentionally not `tcp_keepalive_seconds`: that knob governs
            // accepted carrier connections (documented in `ServerConfig`),
            // while these are short-lived per-flow relay legs where a fixed
            // 60s idle/interval probe is the sane default.
            let keepalive = socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(TARGET_TCP_KEEPALIVE_SECONDS))
                .with_interval(Duration::from_secs(TARGET_TCP_KEEPALIVE_SECONDS));
            let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
            Ok(stream)
        }
        Err(err) => Err(err),
    };
    (addr, result)
}

pub(crate) async fn connect_udp_socket_addr(
    addr: SocketAddr,
) -> (SocketAddr, io::Result<UdpSocket>) {
    let bind_addr = match addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let result = async {
        let socket = UdpSocket::bind(bind_addr).await?;
        socket.connect(addr).await?;
        Ok(socket)
    }
    .await;
    (addr, result)
}

impl<T> ConnectTasks<T>
where
    T: Send + 'static,
{
    pub(crate) fn new() -> Self {
        Self {
            tasks: JoinSet::new(),
            permits: HashMap::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.tasks.len()
    }

    pub(crate) fn spawn(
        &mut self,
        addr: SocketAddr,
        connector: &TargetConnector<T>,
        permit: OpenDialPermit,
    ) {
        let connector = Arc::clone(connector);
        let handle = self.tasks.spawn(async move { connector(addr).await });
        self.permits.insert(handle.id(), permit);
    }

    pub(crate) async fn join_next(
        &mut self,
    ) -> Option<Result<(SocketAddr, io::Result<T>), tokio::task::JoinError>> {
        let result = self.tasks.join_next_with_id().await?;
        Some(match result {
            Ok((id, output)) => {
                self.permits.remove(&id);
                Ok(output)
            }
            Err(err) => {
                let id = err.id();
                self.permits.remove(&id);
                Err(err)
            }
        })
    }

    pub(crate) async fn abort_all(&mut self) {
        self.tasks.abort_all();
        while self.join_next().await.is_some() {}
        self.permits.clear();
    }
}

pub(crate) async fn connect_first_successful<T>(
    addrs: &[SocketAddr],
    connector: &TargetConnector<T>,
    open_dial_limiter: &OpenDialLimiter,
    target_connect_deadline: Option<time::Instant>,
    privacy_log: bool,
) -> Result<T, OpenFailure>
where
    T: Send + 'static,
{
    let mut tasks = ConnectTasks::new();
    let mut next_index = 0;

    let mut last_error = None;
    loop {
        if target_connect_deadline.is_some_and(|deadline| deadline <= time::Instant::now()) {
            abort_connect_tasks(&mut tasks).await;
            return Err(OpenFailure::TargetTimeout);
        }
        spawn_target_connects(
            addrs,
            &mut next_index,
            &mut tasks,
            connector,
            open_dial_limiter,
        );
        if tasks.is_empty() {
            if next_index < addrs.len() {
                return Err(OpenFailure::ResourceLimit);
            }
            break;
        }

        let result = join_next_connect_task(&mut tasks, target_connect_deadline).await?;
        let Some(result) = result else {
            break;
        };
        match result {
            Ok((addr, Ok(stream))) => {
                if privacy_log {
                    debug!(event = "target.connect.candidate_success");
                } else {
                    debug!(event = "target.connect.candidate_success", %addr);
                }
                abort_connect_tasks(&mut tasks).await;
                return Ok(stream);
            }
            Ok((addr, Err(err))) => {
                if privacy_log {
                    debug!(event = "target.connect.candidate_failed", error = %err);
                } else {
                    debug!(event = "target.connect.candidate_failed", %addr, error = %err);
                }
                last_error = Some(err);
            }
            Err(err) => {
                last_error = Some(io::Error::other(err));
            }
        }
    }

    Err(OpenFailure::TargetUnavailable(last_error.unwrap_or_else(
        || io::Error::new(io::ErrorKind::NotFound, "target has no socket addresses"),
    )))
}

pub(crate) async fn join_next_connect_task<T>(
    tasks: &mut ConnectTasks<T>,
    target_connect_deadline: Option<time::Instant>,
) -> Result<Option<Result<(SocketAddr, io::Result<T>), tokio::task::JoinError>>, OpenFailure>
where
    T: Send + 'static,
{
    if let Some(deadline) = target_connect_deadline {
        tokio::select! {
            result = tasks.join_next() => Ok(result),
            () = time::sleep_until(deadline) => {
                abort_connect_tasks(tasks).await;
                Err(OpenFailure::TargetTimeout)
            }
        }
    } else {
        Ok(tasks.join_next().await)
    }
}

pub(crate) async fn abort_connect_tasks<T>(tasks: &mut ConnectTasks<T>)
where
    T: Send + 'static,
{
    tasks.abort_all().await;
}

pub(crate) fn spawn_target_connects<T>(
    addrs: &[SocketAddr],
    next_index: &mut usize,
    tasks: &mut ConnectTasks<T>,
    connector: &TargetConnector<T>,
    open_dial_limiter: &OpenDialLimiter,
) where
    T: Send + 'static,
{
    while *next_index < addrs.len() && tasks.len() < TARGET_CONNECT_PARALLELISM {
        let Some(permit) = open_dial_limiter.try_acquire() else {
            break;
        };
        let addr = addrs[*next_index];
        *next_index += 1;
        tasks.spawn(addr, connector, permit);
    }
}

pub(crate) fn target_connect_deadline(duration: Option<Duration>) -> Option<time::Instant> {
    duration.and_then(|duration| time::Instant::now().checked_add(duration))
}

pub(crate) async fn with_target_connect_deadline<T, F>(
    deadline: Option<time::Instant>,
    future: F,
) -> Result<T, OpenFailure>
where
    F: Future<Output = Result<T, OpenFailure>>,
{
    if let Some(deadline) = deadline {
        // Guard against Tokio `Timeout::poll` polling the inner future once
        // before observing an already-elapsed deadline (which would otherwise
        // spawn an uninterruptible blocking DNS lookup for an expired open).
        if deadline <= time::Instant::now() {
            return Err(OpenFailure::TargetTimeout);
        }
        tokio::time::timeout_at(deadline, future)
            .await
            .map_err(|_| OpenFailure::TargetTimeout)?
    } else {
        future.await
    }
}
