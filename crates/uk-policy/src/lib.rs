//! Minimal policy engine for Uncrowned King.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
    str::FromStr,
};

use serde::Deserialize;
use thiserror::Error;
use uk_auth::validate_key_id;
use uk_proto::Target;

/// Policy result alias.
pub type PolicyResult<T> = Result<T, PolicyError>;

/// Policy parsing errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Invalid CIDR string.
    #[error("invalid cidr {0}")]
    InvalidCidr(String),
    /// Invalid port range.
    #[error("invalid port range")]
    InvalidPortRange,
    /// Invalid action string.
    #[error("invalid policy action {0}")]
    InvalidAction(String),
    /// Invalid domain predicate.
    #[error(
        "invalid policy domain {0} (expected a bare hostname or suffix; glob wildcards, URL schemes, ports and IP literals are not supported and would never match)"
    )]
    InvalidDomain(String),
    /// Invalid key id predicate.
    #[error("invalid policy key id {0}")]
    InvalidKeyId(String),
    /// Invalid policy group predicate.
    #[error("invalid policy group {0}")]
    InvalidPolicyGroup(String),
    /// TOML parse failure.
    #[error("invalid policy toml: {0}")]
    InvalidToml(String),
}

/// Final decision returned by the policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Access is allowed.
    Allow,
    /// Access is denied.
    Deny,
}

/// Outcome of a pre-resolution policy check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreResolveDecision {
    /// The final decision is `Deny` regardless of DNS resolution; the caller
    /// must reject the target without resolving it.
    DeniedWithoutResolution,
    /// The decision (or the dial itself) needs the resolved addresses first.
    NeedsResolution,
}

/// Context known when evaluating a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyContext<'a> {
    /// Authenticated key id.
    pub key_id: &'a [u8],
    /// Optional policy group.
    pub policy_group: Option<&'a str>,
    /// Requested target before DNS resolution.
    pub target: &'a Target,
    /// IPs resolved from a domain, if resolution has happened.
    pub resolved_ips: &'a [IpAddr],
}

/// A complete ordered policy set. First matching rule wins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySet {
    rules: Vec<PolicyRule>,
}

impl PolicySet {
    /// Creates a policy set from rules.
    pub fn new(rules: Vec<PolicyRule>) -> Self {
        Self { rules }
    }

    /// Parses a TOML policy set.
    pub fn from_toml(input: &str) -> PolicyResult<Self> {
        let raw: RawPolicySet = toml::from_str(input).map_err(|err| {
            PolicyError::InvalidToml(uk_proto::format_redacted_toml_error(
                "",
                input,
                err.span(),
                err.message(),
            ))
        })?;
        raw.try_into()
    }

    /// Evaluates the target. Unmatched requests are denied.
    pub fn evaluate(&self, context: &PolicyContext<'_>) -> PolicyDecision {
        if target_or_resolution_contains_metadata_service_ip(context.target, context.resolved_ips) {
            return PolicyDecision::Deny;
        }

        for rule in &self.rules {
            if rule.matches(context) {
                if rule.action == PolicyDecision::Allow
                    && rule.private != Some(true)
                    && target_or_resolution_is_private(context.target, context.resolved_ips)
                {
                    return PolicyDecision::Deny;
                }
                return rule.action;
            }
        }

        PolicyDecision::Deny
    }

    /// Decides the request using only pre-resolution knowledge.
    ///
    /// [`PreResolveDecision::DeniedWithoutResolution`] means the final
    /// decision is `Deny` whatever DNS returns, so the caller must reject
    /// the target *without resolving it*. This keeps "denied by policy" and
    /// "would not have resolved" indistinguishable to the requester, which
    /// closes the DNS enumeration oracle against an otherwise deny-all
    /// policy, and stops authenticated clients from making the relay
    /// resolve arbitrary internal names.
    ///
    /// Literal IP targets are fully decidable here; the normal
    /// [`PolicySet::evaluate`] still runs after resolution for everything
    /// else, so hard metadata denial on the resolved addresses is unchanged.
    pub fn evaluate_pre_resolve(&self, context: &PolicyContext<'_>) -> PreResolveDecision {
        match context.target {
            Target::Ipv4(_, _) | Target::Ipv6(_, _) => match self.evaluate(context) {
                PolicyDecision::Allow => PreResolveDecision::NeedsResolution,
                PolicyDecision::Deny => PreResolveDecision::DeniedWithoutResolution,
            },
            Target::Domain(_, _) => {
                // First-match-wins over the rules whose fixed predicates match:
                // - An unconditional `Deny` rule (no `cidr` or `private`
                //   predicate) settles the outcome as `Deny` regardless of DNS,
                //   even when preceded by resolution-dependent `Deny` rules
                //   (those can only deny or fall through, never allow).
                // - A `Deny` rule without `cidr` and with `private = Some(true)`
                //   matches any resolution containing a private IP, shadowing
                //   every later `Allow` with `private = Some(true)`.
                // - A `Deny` rule without `cidr` and with `private = Some(false)`
                //   matches every all-public resolution, shadowing every later
                //   `Allow` with `private != Some(true)`.
                // - Once both polarities are denied, every non-empty resolution
                //   is denied regardless of DNS, so settle immediately.
                // - Reaching an unshadowed `Allow` rule means the target might
                //   be allowed once resolved, so resolution is required.
                let mut private_denied = false;
                let mut public_denied = false;
                for rule in &self.rules {
                    if !rule.matches_fixed_predicates(context) {
                        continue;
                    }
                    match rule.action {
                        PolicyDecision::Deny => {
                            if !rule.resolution_dependent(context.target) {
                                return PreResolveDecision::DeniedWithoutResolution;
                            }
                            if rule.cidr.is_none() {
                                match rule.private {
                                    Some(true) => private_denied = true,
                                    Some(false) => public_denied = true,
                                    None => {}
                                }
                                if private_denied && public_denied {
                                    return PreResolveDecision::DeniedWithoutResolution;
                                }
                            }
                        }
                        PolicyDecision::Allow => {
                            let shadowed = if rule.private == Some(true) {
                                private_denied
                            } else {
                                public_denied
                            };
                            if !shadowed {
                                return PreResolveDecision::NeedsResolution;
                            }
                        }
                    }
                }
                PreResolveDecision::DeniedWithoutResolution
            }
        }
    }

    /// Checks if the policy set contains any `Allow` rule that explicitly
    /// permits private or loopback destinations (`private = true`) without
    /// being preceded by a blanket `action = "deny", private = true` rule.
    ///
    /// The evaluator already denies private targets for `Allow` rules unless
    /// they opt in with `private = true` (see [`PolicySet::evaluate`]), so
    /// only explicit opt-ins are reported here. Such rules are a deliberate
    /// SSRF surface and deserve a startup warning.
    pub fn has_unrestricted_private_allow(&self) -> bool {
        let mut has_blanket_private_deny = false;
        for rule in &self.rules {
            if rule.is_blanket_private_deny() {
                has_blanket_private_deny = true;
            } else if rule.action == PolicyDecision::Allow
                && !has_blanket_private_deny
                && rule.private == Some(true)
            {
                return true;
            }
        }
        false
    }

    /// Evaluates whether a single-label (non-FQDN) [`Target::Domain`] may
    /// proceed to DNS resolution without leaking internal resolver existence
    /// under broad public-only `Allow` rules (`RPP-02`).
    ///
    /// Rules are scanned in order with the same fixed-predicate semantics as
    /// [`PolicySet::evaluate_pre_resolve`]:
    /// - Non-matching rules (identity, host, port) are skipped.
    /// - An unconditional `Deny` rule (`!rule.resolution_dependent`) settles
    ///   immediately as `false`.
    /// - A blanket-for-context `Deny` with `private = Some(true)` and no `cidr`
    ///   shadows any later `Allow` with `private = Some(true)` (and analogously
    ///   for `private = Some(false)` with no `cidr`).
    /// - An `Allow` with `private = Some(true)` permits resolution unless
    ///   shadowed by an earlier private `Deny` (covering CIDR-scoped private
    ///   rules such as K8s/VPC ranges).
    /// - An `Allow` with `private != Some(true)` permits resolution only when
    ///   it explicitly names the host via `domain` or `domain_suffix` (unless
    ///   shadowed by an earlier public `Deny`); broad public `Allow` rules do
    ///   not trigger early approval and scanning continues for later explicit
    ///   or private rules.
    ///
    /// Returns `false` for non-domain targets or when no matching rule permits
    /// pre-resolution.
    pub fn allows_single_label_domain_pre_resolve(&self, context: &PolicyContext<'_>) -> bool {
        if !matches!(context.target, Target::Domain(_, _)) {
            return false;
        }
        let mut private_denied = false;
        let mut public_denied = false;
        for rule in &self.rules {
            if !rule.matches_fixed_predicates(context) {
                continue;
            }
            match rule.action {
                PolicyDecision::Deny => {
                    if !rule.resolution_dependent(context.target) {
                        return false;
                    }
                    if rule.cidr.is_none() {
                        match rule.private {
                            Some(true) => private_denied = true,
                            Some(false) => public_denied = true,
                            None => {}
                        }
                    }
                }
                PolicyDecision::Allow => {
                    if rule.private == Some(true) {
                        if !private_denied {
                            return true;
                        }
                    } else if !public_denied
                        && (rule.domain.is_some() || rule.domain_suffix.is_some())
                    {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// One ordered policy rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    /// Action returned when all configured predicates match.
    pub action: PolicyDecision,
    /// Optional exact key id match.
    pub key_id: Option<Vec<u8>>,
    /// Optional exact policy group match.
    pub policy_group: Option<String>,
    /// Optional exact domain match.
    pub domain: Option<String>,
    /// Optional domain suffix match.
    pub domain_suffix: Option<String>,
    /// Optional CIDR match against literal or resolved IPs.
    pub cidr: Option<Cidr>,
    /// Optional port range match.
    pub ports: Option<RangeInclusive<u16>>,
    /// Whether private IP targets match.
    pub private: Option<bool>,
}

impl PolicyRule {
    /// Creates a rule with an action and no predicates.
    pub fn new(action: PolicyDecision) -> Self {
        let private = match action {
            PolicyDecision::Allow => Some(false),
            PolicyDecision::Deny => None,
        };
        Self {
            action,
            key_id: None,
            policy_group: None,
            domain: None,
            domain_suffix: None,
            cidr: None,
            ports: None,
            private,
        }
    }

    /// Returns whether this rule acts as an unconditional private IP denial.
    pub fn is_blanket_private_deny(&self) -> bool {
        self.action == PolicyDecision::Deny
            && self.private == Some(true)
            && self.key_id.is_none()
            && self.policy_group.is_none()
            && self.domain.is_none()
            && self.domain_suffix.is_none()
            && self.ports.is_none()
            && self.cidr.is_none()
    }

    fn matches(&self, context: &PolicyContext<'_>) -> bool {
        if !self.matches_fixed_predicates(context) {
            return false;
        }
        if self.cidr.as_ref().is_some_and(|cidr| {
            !cidr_matches(self.action, cidr, context.target, context.resolved_ips)
        }) {
            return false;
        }
        if self
            .private
            .is_some_and(|want_private| !private_matches(self.action, context, want_private))
        {
            return false;
        }
        true
    }

    /// Predicates that are decidable before DNS resolution: identity and
    /// host/port predicates only. Resolution can only refine the `cidr` and
    /// `private` predicates, so a rule failing here can never match later.
    fn matches_fixed_predicates(&self, context: &PolicyContext<'_>) -> bool {
        if self
            .key_id
            .as_ref()
            .is_some_and(|key_id| key_id.as_slice() != context.key_id)
        {
            return false;
        }
        if self.policy_group.as_deref().is_some_and(|group| {
            context
                .policy_group
                .is_none_or(|context_group| context_group != group)
        }) {
            return false;
        }
        if self.domain.as_deref().is_some_and(|want| {
            target_domain(context.target).is_none_or(|domain| !domain_matches_exact(domain, want))
        }) {
            return false;
        }
        if self.domain_suffix.as_deref().is_some_and(|suffix| {
            target_domain(context.target)
                .is_none_or(|domain| !domain_matches_suffix(domain, suffix))
        }) {
            return false;
        }
        if self
            .ports
            .as_ref()
            .is_some_and(|ports| !ports.contains(&context.target.port()))
        {
            return false;
        }
        true
    }

    /// Whether this rule's remaining predicates need the target's resolved
    /// addresses before the final decision is knowable.
    fn resolution_dependent(&self, target: &Target) -> bool {
        match target {
            Target::Ipv4(_, _) | Target::Ipv6(_, _) => false,
            Target::Domain(_, _) => {
                if self.cidr.is_some() {
                    return true;
                }
                match (self.action, self.private) {
                    // Nothing about this rule depends on the resolved
                    // addresses: a deny with no private predicate matches on
                    // its fixed predicates alone. An allow with an explicit
                    // private opt-in skips the private-destination rejection,
                    // but its own private predicate still needs the resolved
                    // addresses to decide whether the rule matches at all, so
                    // it stays resolution-dependent.
                    (PolicyDecision::Deny, None) => false,
                    // Every other combination compares against the resolved
                    // addresses (or, for Allow rules, the private rejection
                    // verdict on them).
                    _ => true,
                }
            }
        }
    }
}

/// IP network matcher.
///
/// Prefer [`Cidr::new_v4`], [`Cidr::new_v6`] or the [`FromStr`] impl over the
/// tuple variants: they reject an out-of-range prefix up front. A prefix built
/// past the address width is still handled safely, but it
/// matches a single host rather than the network the caller meant.
///
/// Families are disjoint: an IPv6 CIDR never matches a plain IPv4 address
/// (IPv4-mapped IPv6 addresses are canonicalized to their IPv4 form first,
/// and only a `V4` CIDR then matches them). A rule that must deny both
/// families needs two rules — `cidr = "0.0.0.0/0"` does not cover IPv6, and
/// `cidr = "::/0"` does not cover IPv4. When neither rule matches, the
/// default-deny verdict still applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cidr {
    /// IPv4 CIDR. The prefix must be `0..=32`.
    V4(Ipv4Addr, u8),
    /// IPv6 CIDR. The prefix must be `0..=128`.
    V6(Ipv6Addr, u8),
}

impl Cidr {
    /// Creates an IPv4 CIDR, rejecting a prefix longer than 32 bits.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidCidr`] when `prefix > 32`.
    pub fn new_v4(network: Ipv4Addr, prefix: u8) -> PolicyResult<Self> {
        if prefix <= 32 {
            Ok(Self::V4(network, prefix))
        } else {
            Err(PolicyError::InvalidCidr(format!("{network}/{prefix}")))
        }
    }

    /// Creates an IPv6 CIDR, rejecting a prefix longer than 128 bits or an
    /// IPv4-mapped IPv6 CIDR (`::ffff:0:0/96` with `prefix >= 96`).
    ///
    /// [`Cidr::contains`] canonicalizes IPv4-mapped IPv6 targets to IPv4 before
    /// matching, so an IPv6 CIDR inside `::ffff:0:0/96` with `prefix >= 96` can
    /// never match any address. Rejecting it up front prevents silent no-op deny
    /// rules; configure an IPv4 CIDR instead.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidCidr`] when `prefix > 128` or when
    /// `network` is an IPv4-mapped IPv6 address with `prefix >= 96`.
    pub fn new_v6(network: Ipv6Addr, prefix: u8) -> PolicyResult<Self> {
        if prefix > 128 {
            return Err(PolicyError::InvalidCidr(format!("{network}/{prefix}")));
        }
        if prefix >= 96 && ipv4_mapped(network).is_some() {
            return Err(PolicyError::InvalidCidr(format!(
                "{network}/{prefix} (IPv4-mapped IPv6 CIDRs never match; use an IPv4 CIDR instead)"
            )));
        }
        Ok(Self::V6(network, prefix))
    }

    /// Returns true when `ip` is inside this CIDR.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = ipv4_mapped(v6) {
                    IpAddr::V4(v4)
                } else {
                    IpAddr::V6(v6)
                }
            }
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        match (self, ip) {
            (Self::V4(network, prefix), IpAddr::V4(ip)) => {
                let mask = ipv4_mask(*prefix);
                u32::from(*network) & mask == u32::from(ip) & mask
            }
            (Self::V6(network, prefix), IpAddr::V6(ip)) => {
                let mask = ipv6_mask(*prefix);
                u128::from(*network) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = PolicyError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = input
            .split_once('/')
            .ok_or_else(|| PolicyError::InvalidCidr(input.to_owned()))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| PolicyError::InvalidCidr(input.to_owned()))?;
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| PolicyError::InvalidCidr(input.to_owned()))?;
        match ip {
            IpAddr::V4(ip) => {
                Self::new_v4(ip, prefix).map_err(|_| PolicyError::InvalidCidr(input.to_owned()))
            }
            IpAddr::V6(ip) => {
                if prefix > 128 {
                    return Err(PolicyError::InvalidCidr(input.to_owned()));
                }
                Self::new_v6(ip, prefix)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicySet {
    rules: Vec<RawPolicyRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyRule {
    action: String,
    key_id: Option<String>,
    policy_group: Option<String>,
    domain: Option<String>,
    domain_suffix: Option<String>,
    cidr: Option<String>,
    port_start: Option<u16>,
    port_end: Option<u16>,
    private: Option<bool>,
}

impl TryFrom<RawPolicySet> for PolicySet {
    type Error = PolicyError;

    fn try_from(raw: RawPolicySet) -> Result<Self, Self::Error> {
        raw.rules
            .into_iter()
            .map(PolicyRule::try_from)
            .collect::<PolicyResult<Vec<_>>>()
            .map(Self::new)
    }
}

impl TryFrom<RawPolicyRule> for PolicyRule {
    type Error = PolicyError;

    fn try_from(raw: RawPolicyRule) -> Result<Self, Self::Error> {
        let action = if raw.action.eq_ignore_ascii_case("allow") {
            PolicyDecision::Allow
        } else if raw.action.eq_ignore_ascii_case("deny") {
            PolicyDecision::Deny
        } else {
            return Err(PolicyError::InvalidAction(raw.action));
        };
        let ports = match (raw.port_start, raw.port_end) {
            (Some(start), Some(end)) if start <= end && start != 0 => Some(start..=end),
            (None, None) => None,
            _ => return Err(PolicyError::InvalidPortRange),
        };
        let private = match (action, raw.private) {
            (PolicyDecision::Allow, None) => Some(false),
            (_, other) => other,
        };
        Ok(Self {
            action,
            key_id: raw.key_id.map(validate_key_id_match).transpose()?,
            policy_group: raw
                .policy_group
                .map(validate_policy_group_match)
                .transpose()?,
            domain: raw.domain.map(validate_domain_match).transpose()?,
            domain_suffix: raw
                .domain_suffix
                .map(validate_domain_suffix_match)
                .transpose()?,
            cidr: raw.cidr.as_deref().map(Cidr::from_str).transpose()?,
            ports,
            private,
        })
    }
}

fn target_domain(target: &Target) -> Option<&str> {
    match target {
        Target::Domain(domain, _) => Some(domain),
        Target::Ipv4(_, _) | Target::Ipv6(_, _) => None,
    }
}

fn validate_key_id_match(key_id: String) -> PolicyResult<Vec<u8>> {
    validate_key_id(key_id.as_bytes()).map_err(|_| PolicyError::InvalidKeyId(key_id.clone()))?;
    Ok(key_id.into_bytes())
}

fn validate_policy_group_match(group: String) -> PolicyResult<String> {
    if group.is_empty() || group.bytes().any(|byte| byte.is_ascii_control()) {
        Err(PolicyError::InvalidPolicyGroup(group))
    } else {
        Ok(group)
    }
}

fn validate_domain_match(domain: String) -> PolicyResult<String> {
    let normalized = normalize_domain(&domain);
    // An exact-match predicate must stay exact: a leading dot is suffix
    // syntax and would silently widen the rule to every subdomain.
    if normalized.starts_with('.') || uk_proto::validate_domain_name(&normalized).is_err() {
        Err(PolicyError::InvalidDomain(domain))
    } else {
        Ok(domain)
    }
}

fn validate_domain_suffix_match(suffix: String) -> PolicyResult<String> {
    let normalized = normalize_domain(&suffix);
    if uk_proto::validate_domain_pattern(&normalized).is_err() {
        Err(PolicyError::InvalidDomain(suffix))
    } else {
        Ok(suffix)
    }
}

fn domain_matches_exact(domain: &str, want: &str) -> bool {
    let domain = normalize_domain(domain);
    let want = normalize_domain(want);
    !want.is_empty() && domain == want
}

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let domain = normalize_domain(domain);
    let suffix = normalize_domain(suffix);
    if suffix.is_empty() {
        return false;
    }
    if let Some(stripped) = suffix.strip_prefix('.') {
        return !stripped.is_empty() && domain.len() > stripped.len() && domain.ends_with(&suffix);
    }
    domain == suffix
        || domain
            .strip_suffix(&suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

fn target_ips(target: &Target, resolved_ips: &[IpAddr]) -> Vec<IpAddr> {
    match target {
        Target::Domain(_, _) => resolved_ips.to_vec(),
        Target::Ipv4(ip, _) => vec![IpAddr::V4(*ip)],
        Target::Ipv6(ip, _) => vec![IpAddr::V6(*ip)],
    }
}

fn cidr_matches(
    action: PolicyDecision,
    cidr: &Cidr,
    target: &Target,
    resolved_ips: &[IpAddr],
) -> bool {
    let ips = target_ips(target, resolved_ips);
    if ips.is_empty() {
        return false;
    }

    match action {
        PolicyDecision::Allow => ips.into_iter().all(|ip| cidr.contains(ip)),
        PolicyDecision::Deny => ips.into_iter().any(|ip| cidr.contains(ip)),
    }
}

fn target_or_resolution_contains_metadata_service_ip(
    target: &Target,
    resolved_ips: &[IpAddr],
) -> bool {
    target_ips(target, resolved_ips)
        .into_iter()
        .any(is_metadata_service_ip)
}

fn target_or_resolution_is_private(target: &Target, resolved_ips: &[IpAddr]) -> bool {
    match target {
        Target::Ipv4(ip, _) => is_restricted_ipv4(*ip),
        Target::Ipv6(ip, _) => is_private(IpAddr::V6(*ip)),
        Target::Domain(_, _) => {
            if resolved_ips.is_empty() {
                true
            } else {
                resolved_ips.iter().copied().any(is_private)
            }
        }
    }
}

fn is_metadata_service_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip == Ipv4Addr::new(169, 254, 169, 254)
                || ip == Ipv4Addr::new(169, 254, 170, 2)
                || ip == Ipv4Addr::new(169, 254, 170, 23)
                || ip == Ipv4Addr::new(169, 254, 0, 23)
                || ip == Ipv4Addr::new(100, 100, 100, 200)
                || ip == Ipv4Addr::new(168, 63, 129, 16)
                || ip == Ipv4Addr::new(192, 0, 0, 192)
        }
        IpAddr::V6(ip) => {
            // RFC 8215 (`64:ff9b:1::/48`) permits any RFC 6052 prefix length
            // (/48, /56, /64, /96), so the embedded IPv4 address cannot be
            // reliably decoded from the address alone. Unconditionally deny
            // the entire `/48` in the hard metadata layer so explicit
            // `private = true` rules can never reach metadata via any local
            // NAT64 layout.
            //
            // RFC 5214 §6.1 ISATAP interface identifiers can appear under any
            // upper `/64` prefix (including RFC 3056 6to4 `2002::/16`), so
            // check `isatap_embedded_ipv4` independently of `embedded_ipv4`.
            //
            // RFC 4380 Teredo (`2001:0000::/32`) embeds both the Teredo server
            // IPv4 (`segments[2..4]`) and the bitwise-inverted client IPv4
            // (`!segments[6..8]`); check both against the hard metadata layer.
            is_ipv6_local_nat64(ip)
                || embedded_ipv4(ip).is_some_and(|ip| is_metadata_service_ip(IpAddr::V4(ip)))
                || isatap_embedded_ipv4(ip).is_some_and(|ip| is_metadata_service_ip(IpAddr::V4(ip)))
                || teredo_embedded_ipv4s(ip).is_some_and(|(server_v4, client_v4)| {
                    is_metadata_service_ip(IpAddr::V4(server_v4))
                        || is_metadata_service_ip(IpAddr::V4(client_v4))
                })
                || ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023)
                || ip == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
                || ip == Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe)
                || ip == Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe)
        }
    }
}

fn private_matches(
    action: PolicyDecision,
    context: &PolicyContext<'_>,
    want_private: bool,
) -> bool {
    let ips = target_ips(context.target, context.resolved_ips);
    if ips.is_empty() {
        return false;
    }
    match (want_private, action) {
        (false, _) => ips.into_iter().all(|ip| !is_private(ip)),
        (true, PolicyDecision::Deny) => ips.into_iter().any(is_private),
        (true, PolicyDecision::Allow) => ips.into_iter().all(is_private),
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_restricted_ipv4(ip),
        IpAddr::V6(ip) => {
            embedded_ipv4(ip).is_some_and(|ip| is_private(IpAddr::V4(ip)))
                || isatap_embedded_ipv4(ip).is_some_and(|ip| is_private(IpAddr::V4(ip)))
                || ip.is_unique_local()
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || is_ipv6_unicast_link_local(ip)
                || is_ipv6_site_local(ip)
                || is_ipv6_documentation(ip)
                || is_ipv6_orchid(ip)
                || is_ipv6_teredo(ip)
                || is_ipv6_local_nat64(ip)
                || is_ipv6_ipv4_translated(ip)
                || is_ipv6_discard_only(ip)
                || is_ipv6_benchmarking(ip)
        }
    }
}

fn is_restricted_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_ipv4_documentation(ip)
        || is_ipv4_shared_address(ip)
        || is_ipv4_benchmarking(ip)
        || is_ipv4_protocol_assignment(ip)
        || is_ipv4_6to4_relay_anycast(ip)
        || is_ipv4_reserved(ip)
        || is_ipv4_this_network(ip)
}

/// 0.0.0.0/8, the RFC 791 "this network" block. Linux installs the whole
/// block as a host-local route to loopback (`local 0.0.0.0/8 dev lo scope
/// host`), so a dial to e.g. `0.1.2.3` is delivered to services bound on
/// `127.0.0.1` or `0.0.0.0`. Only exact `0.0.0.0` is caught by
/// [`Ipv4Addr::is_unspecified`]; the rest of the block must be classified
/// restricted or a default allow rule reaches loopback through it.
fn is_ipv4_this_network(ip: Ipv4Addr) -> bool {
    ip.octets()[0] == 0
}

fn is_ipv4_documentation(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
    )
}

fn is_ipv4_shared_address(ip: Ipv4Addr) -> bool {
    let [first, second, _, _] = ip.octets();
    first == 100 && (64..=127).contains(&second)
}

fn is_ipv4_benchmarking(ip: Ipv4Addr) -> bool {
    let [first, second, _, _] = ip.octets();
    first == 198 && matches!(second, 18 | 19)
}

/// 192.0.0.0/24, the IETF protocol assignments block. It holds the NAT64
/// well-known addresses (192.0.0.170/171) and DS-Lite (192.0.0.0/29).
fn is_ipv4_protocol_assignment(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [192, 0, 0, _])
}

/// 192.88.99.0/24, the deprecated 6to4 relay anycast block.
fn is_ipv4_6to4_relay_anycast(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [192, 88, 99, _])
}

fn is_ipv4_reserved(ip: Ipv4Addr) -> bool {
    ip.octets()[0] >= 240
}

fn is_ipv6_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// fec0::/10, the deprecated site-local unicast range.
fn is_ipv6_site_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfec0
}

/// 2001:db8::/32 (RFC 3849) and 3fff::/20 (RFC 9637) documentation ranges.
fn is_ipv6_documentation(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
}

/// 2001:10::/28 (ORCHIDv1, RFC 4843) and 2001:20::/28 (ORCHIDv2, RFC 7343).
fn is_ipv6_orchid(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0x2001 && matches!(segments[1] & 0xfff0, 0x0010 | 0x0020)
}

/// 64:ff9b:1::/48, the RFC 8215 local-use IPv4/IPv6 translation prefix.
///
/// Unlike RFC 6052 `64:ff9b::/96`, this prefix is explicitly non-globally
/// routable and reserved for private/internal NAT64 gateways.
fn is_ipv6_local_nat64(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[..3] == [0x0064, 0xff9b, 0x0001]
}

/// ::ffff:0:0:0/96, the RFC 2765 SIIT IPv4-translated prefix.
fn is_ipv6_ipv4_translated(ip: Ipv6Addr) -> bool {
    ip.segments()[..6] == [0, 0, 0, 0, 0xffff, 0]
}

/// 100::/64, the RFC 6666 discard-only address block.
fn is_ipv6_discard_only(ip: Ipv6Addr) -> bool {
    ip.segments()[..4] == [0x0100, 0, 0, 0]
}

/// 2001:2::/48, the RFC 5180 IPv6 benchmarking range.
fn is_ipv6_benchmarking(ip: Ipv6Addr) -> bool {
    ip.segments()[..3] == [0x2001, 0x0002, 0x0000]
}

/// 2001:0000::/32, the RFC 4380 Teredo tunneling prefix.
fn is_ipv6_teredo(ip: Ipv6Addr) -> bool {
    teredo_embedded_ipv4s(ip).is_some()
}

/// Extracts `(server_ipv4, client_ipv4)` from an RFC 4380 Teredo address
/// (`2001:0000::/32`), reversing the bitwise-inverted client IPv4 in bytes
/// `12..16` (`segments[6..8]`).
fn teredo_embedded_ipv4s(ip: Ipv6Addr) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let segments = ip.segments();
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        let server_v4 = ipv4_from_segments(segments[2], segments[3]);
        let client_v4 = ipv4_from_segments(!segments[6], !segments[7]);
        Some((server_v4, client_v4))
    } else {
        None
    }
}

/// Returns the IPv4 address embedded in `ip` by any known transition format.
///
/// Deliberately broader than [`ipv4_mapped`], and used only by the deny-side
/// classifiers [`is_private`] and [`is_metadata_service_ip`]: those must be
/// maximally inclusive, since recognizing one extra embedding can only ever add
/// a denial. [`Cidr::contains`] keeps using the strict [`ipv4_mapped`] form
/// because a CIDR predicate also drives allow-rules, where "this IPv6 address is
/// equivalent to that IPv4 address" must stay precise; treating a NAT64 or 6to4
/// address as an address inside `10.0.0.0/8` there would wrongly *allow*
/// traffic, not deny it.
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    if let Some(mapped) = ipv4_mapped(ip) {
        return Some(mapped);
    }
    // RFC 6052 well-known fixed /96 NAT64 prefix (`64:ff9b::/96`).
    // RFC 8215 (`64:ff9b:1::/48`) allows variable prefix lengths (/48, /56,
    // /64, /96) and is unconditionally denied as a whole in both
    // `is_metadata_service_ip` and `is_private` rather than decoded here.
    if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(ipv4_from_segments(segments[6], segments[7]));
    }
    // RFC 2765 SIIT IPv4-translated fixed /96 prefix (`::ffff:0:0:0/96`).
    if segments[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Some(ipv4_from_segments(segments[6], segments[7]));
    }
    // RFC 4291 IPv4-compatible addresses (deprecated). The unspecified address
    // and the loopback address share this prefix but are not IPv4 embeddings,
    // so they keep their own classification instead of decoding to 0.0.0.0/1.
    if segments[..6] == [0, 0, 0, 0, 0, 0] && !(segments[6] == 0 && segments[7] <= 1) {
        return Some(ipv4_from_segments(segments[6], segments[7]));
    }
    // RFC 3056 6to4, which carries the IPv4 address in the second and third
    // segments rather than the last two.
    if segments[0] == 0x2002 {
        return Some(ipv4_from_segments(segments[1], segments[2]));
    }
    None
}

/// Extracts the IPv4 address embedded in an RFC 5214 §6.1 ISATAP interface
/// identifier (`::0000:5efe:a.b.c.d` for private/local IPv4 or
/// `::0200:5efe:a.b.c.d` with the universal/local bit set for global IPv4),
/// regardless of the upper `/64` routing prefix (including 6to4 `2002::/16`).
fn isatap_embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    if (segments[4] & 0xfdff) == 0 && segments[5] == 0x5efe {
        Some(ipv4_from_segments(segments[6], segments[7]))
    } else {
        None
    }
}

fn ipv4_mapped(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    if segments[..5] == [0, 0, 0, 0, 0] && segments[5] == 0xffff {
        Some(ipv4_from_segments(segments[6], segments[7]))
    } else {
        None
    }
}

fn ipv4_from_segments(high: u16, low: u16) -> Ipv4Addr {
    let high = high.to_be_bytes();
    let low = low.to_be_bytes();
    Ipv4Addr::new(high[0], high[1], low[0], low[1])
}

/// Builds the network mask for an IPv4 prefix length.
///
/// `Cidr::new_v4` and `Cidr::from_str` both bound the prefix, but [`Cidr::V4`]
/// is a public tuple variant, so a library consumer can still hand us
/// `Cidr::V4(addr, 33)`. A bare `u32::MAX << (32 - prefix)` is the wrong answer
/// twice over there: it overflows in debug, and in release the shift amount is
/// masked to `<< 1`, silently producing a *wider* mask than requested — which,
/// in an allow rule, over-permits. Clamping to a full-width mask instead makes
/// an out-of-range prefix maximally specific, so misuse can only ever match
/// fewer addresses than intended, never more.
fn ipv4_mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        1..=32 => u32::MAX << (32 - prefix),
        _ => u32::MAX,
    }
}

/// Builds the network mask for an IPv6 prefix length.
///
/// Clamps an out-of-range prefix to a full-width mask for the same reason as
/// [`ipv4_mask`].
fn ipv6_mask(prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        1..=128 => u128::MAX << (128 - prefix),
        _ => u128::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context<'a>(
        target: &'a Target,
        policy_group: Option<&'a str>,
        resolved_ips: &'a [IpAddr],
    ) -> PolicyContext<'a> {
        PolicyContext {
            key_id: b"client-a",
            policy_group,
            target,
            resolved_ips,
        }
    }

    #[test]
    fn allows_domain_suffix() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.policy_group = Some("default".to_owned());
        rule.domain_suffix = Some(".example.com".to_owned());
        rule.ports = Some(443..=443);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("api.example.com".to_owned(), 443);
        let resolved = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn pre_resolve_denies_domains_without_any_reachable_allow() {
        // Deny-all: nothing can ever be allowed, so no resolution is needed.
        let policy = PolicySet::new(vec![]);
        let target = Target::Domain("secret.internal.corp".to_owned(), 443);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&target, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );

        // An allow rule scoped to a different suffix is equally unreachable.
        let mut allow = PolicyRule::new(PolicyDecision::Allow);
        allow.domain_suffix = Some(".example.com".to_owned());
        let policy = PolicySet::new(vec![allow]);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&target, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );

        // A port mismatch keeps the only allow rule unreachable too.
        let mut allow = PolicyRule::new(PolicyDecision::Allow);
        allow.domain_suffix = Some(".internal.corp".to_owned());
        allow.ports = Some(8443..=8443);
        let policy = PolicySet::new(vec![allow]);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&target, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );
    }

    #[test]
    fn pre_resolve_needs_resolution_when_allow_is_reachable() {
        let mut allow = PolicyRule::new(PolicyDecision::Allow);
        allow.domain_suffix = Some(".example.com".to_owned());
        let policy = PolicySet::new(vec![allow]);
        let target = Target::Domain("api.example.com".to_owned(), 443);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&target, None, &[])),
            PreResolveDecision::NeedsResolution
        );
    }

    #[test]
    fn pre_resolve_settles_definite_deny_before_dns() {
        // A matching deny rule with no resolution-dependent predicates wins
        // first-match-wins without any DNS lookup.
        let mut deny = PolicyRule::new(PolicyDecision::Deny);
        deny.domain = Some("forbidden.example.com".to_owned());
        let mut allow = PolicyRule::new(PolicyDecision::Allow);
        allow.domain_suffix = Some(".example.com".to_owned());
        let policy = PolicySet::new(vec![deny, allow]);
        let target = Target::Domain("forbidden.example.com".to_owned(), 443);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&target, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );

        // Sibling domains still need resolution before the allow applies.
        let sibling = Target::Domain("ok.example.com".to_owned(), 443);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&sibling, None, &[])),
            PreResolveDecision::NeedsResolution
        );
    }

    #[test]
    fn pre_resolve_needs_resolution_for_cidr_or_private_predicates() {
        let mut deny_private = PolicyRule::new(PolicyDecision::Deny);
        deny_private.private = Some(true);
        let mut allow = PolicyRule::new(PolicyDecision::Allow);
        allow.domain_suffix = Some(".example.com".to_owned());
        let policy = PolicySet::new(vec![deny_private, allow]);
        let target = Target::Domain("api.example.com".to_owned(), 443);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&target, None, &[])),
            PreResolveDecision::NeedsResolution
        );

        let mut allow_cidr = PolicyRule::new(PolicyDecision::Allow);
        allow_cidr.private = Some(true);
        allow_cidr.cidr = Some(Cidr::new_v4(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap());
        let policy = PolicySet::new(vec![allow_cidr]);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&target, None, &[])),
            PreResolveDecision::NeedsResolution
        );
    }

    #[test]
    fn pre_resolve_is_exact_for_ip_targets() {
        let mut allow = PolicyRule::new(PolicyDecision::Allow);
        allow.private = Some(true);
        let policy = PolicySet::new(vec![allow]);

        let allowed = Target::Ipv4(Ipv4Addr::new(10, 1, 2, 3), 443);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&allowed, None, &[])),
            PreResolveDecision::NeedsResolution
        );

        // Allow without private opt-in still rejects a private IP, decidable
        // without any resolution.
        let allow = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![allow]);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&allowed, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );

        let metadata = Target::Ipv4(Ipv4Addr::new(169, 254, 170, 2), 80);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&metadata, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );
    }

    #[test]
    fn keeps_domain_suffix_on_label_boundary() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.domain_suffix = Some("example.com".to_owned());
        rule.ports = Some(443..=443);
        let policy = PolicySet::new(vec![rule]);
        let exact = Target::Domain("example.com".to_owned(), 443);
        let subdomain = Target::Domain("api.example.com".to_owned(), 443);
        let false_suffix = Target::Domain("badexample.com".to_owned(), 443);
        let resolved = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];

        assert_eq!(
            policy.evaluate(&context(&exact, Some("default"), &resolved)),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.evaluate(&context(&subdomain, Some("default"), &resolved)),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.evaluate(&context(&false_suffix, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn leading_dot_domain_suffix_matches_subdomains_only() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.domain_suffix = Some(".example.com".to_owned());
        let policy = PolicySet::new(vec![rule]);
        let exact = Target::Domain("example.com".to_owned(), 443);
        let subdomain = Target::Domain("api.example.com".to_owned(), 443);
        let resolved = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];

        assert_eq!(
            policy.evaluate(&context(&exact, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
        assert_eq!(
            policy.evaluate(&context(&subdomain, Some("default"), &resolved)),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn allows_exact_domain_only() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.domain = Some("example.com".to_owned());
        rule.ports = Some(443..=443);
        let policy = PolicySet::new(vec![rule]);
        let exact = Target::Domain("example.com".to_owned(), 443);
        let subdomain = Target::Domain("api.example.com".to_owned(), 443);
        let resolved = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];

        assert_eq!(
            policy.evaluate(&context(&exact, Some("default"), &resolved)),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.evaluate(&context(&subdomain, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn matches_domains_case_insensitively() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.domain = Some("Example.COM".to_owned());
        rule.ports = Some(443..=443);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("example.com".to_owned(), 443);
        let resolved = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn denies_private_ip_by_rule() {
        let mut rule = PolicyRule::new(PolicyDecision::Deny);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv4(Ipv4Addr::new(10, 0, 0, 1), 22);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_ipv6_link_local_by_private_rule() {
        let mut rule = PolicyRule::new(PolicyDecision::Deny);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv6("fe80::1".parse().unwrap(), 443);

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_ipv4_mapped_loopback_by_private_rule() {
        let mut rule = PolicyRule::new(PolicyDecision::Deny);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv6("::ffff:127.0.0.1".parse().unwrap(), 443);

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn detects_unrestricted_private_allow_rules() {
        // `private` omitted on a programmatic rule: the evaluator treats this
        // as "deny private", so it is not an unrestricted allow.
        let mut allow_rule = PolicyRule::new(PolicyDecision::Allow);
        allow_rule.private = None;
        allow_rule.domain_suffix = Some(".example.com".to_owned());
        let default_policy = PolicySet::new(vec![allow_rule.clone()]);
        assert!(!default_policy.has_unrestricted_private_allow());

        // Explicit `private = true` without a preceding blanket deny: this
        // genuinely permits private/loopback targets and must be reported.
        let mut allow_private = PolicyRule::new(PolicyDecision::Allow);
        allow_private.private = Some(true);
        let insecure_policy = PolicySet::new(vec![allow_private.clone()]);
        assert!(insecure_policy.has_unrestricted_private_allow());

        // A preceding blanket `deny private = true` shadows the allow for
        // private targets, so nothing is reported.
        let mut deny_private = PolicyRule::new(PolicyDecision::Deny);
        deny_private.private = Some(true);
        let secure_policy = PolicySet::new(vec![deny_private, allow_private.clone()]);
        assert!(!secure_policy.has_unrestricted_private_allow());

        let mut allow_public_only = allow_rule;
        allow_public_only.private = Some(false);
        let public_policy = PolicySet::new(vec![allow_public_only]);
        assert!(!public_policy.has_unrestricted_private_allow());
    }

    #[test]
    fn denies_restricted_ipv4_ranges_by_private_rule() {
        let mut rule = PolicyRule::new(PolicyDecision::Deny);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let restricted = [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
        ];

        for ip in restricted {
            let target = Target::Ipv4(ip, 443);
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[])),
                PolicyDecision::Deny
            );
        }
    }

    #[test]
    fn private_false_rejects_restricted_ipv6_resolution() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.private = Some(false);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("restricted.example".to_owned(), 443);
        let restricted = [
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6("ff02::1".parse().unwrap()),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
        ];

        for ip in restricted {
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[ip])),
                PolicyDecision::Deny
            );
        }
    }

    #[test]
    fn private_true_matches_any_private_resolution() {
        let mut rule = PolicyRule::new(PolicyDecision::Deny);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("mixed.example".to_owned(), 443);
        let resolved = [
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ];

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn private_false_requires_all_public_resolution() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.private = Some(false);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("mixed.example".to_owned(), 443);
        let resolved = [
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ];

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn private_false_rejects_ipv4_mapped_private_resolution() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.private = Some(false);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("mapped.example".to_owned(), 443);
        let resolved = [IpAddr::V6("::ffff:10.0.0.1".parse().unwrap())];

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn cidr_allow_requires_all_domain_resolutions_to_match() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.cidr = Some("203.0.113.0/24".parse().unwrap());
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("mixed.example".to_owned(), 443);
        let resolved = [
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        ];

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn cidr_deny_matches_any_domain_resolution() {
        let mut deny_rule = PolicyRule::new(PolicyDecision::Deny);
        deny_rule.cidr = Some("10.0.0.0/8".parse().unwrap());
        let allow_rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![deny_rule, allow_rule]);
        let target = Target::Domain("mixed.example".to_owned(), 443);
        let resolved = [
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ];

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn cidr_deny_matches_ipv4_mapped_resolution() {
        let mut deny_rule = PolicyRule::new(PolicyDecision::Deny);
        deny_rule.cidr = Some("10.0.0.0/8".parse().unwrap());
        let allow_rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![deny_rule, allow_rule]);
        let target = Target::Domain("mapped.example".to_owned(), 443);
        let resolved = [IpAddr::V6("::ffff:10.0.0.1".parse().unwrap())];

        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_metadata_ip_even_when_allow_rule_matches() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv4(Ipv4Addr::new(169, 254, 169, 254), 80);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_ecs_task_metadata_ip_even_when_allow_rule_matches() {
        // AWS ECS task metadata endpoint (169.254.170.2) v2/v3 API. The rule
        // opts into private targets, so only the hard metadata denial can
        // reject this.
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv4(Ipv4Addr::new(169, 254, 170, 2), 80);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_domain_resolving_to_ecs_task_metadata_ip() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("ecs-metadata.example".to_owned(), 80);
        let resolved = [IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2))];
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_ipv4_mapped_metadata_ip_even_when_allow_rule_matches() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv6("::ffff:169.254.169.254".parse().unwrap(), 80);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_domain_resolving_to_metadata_ip() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("metadata.example".to_owned(), 80);
        let resolved = [IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))];
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_domain_resolving_to_ipv4_mapped_metadata_ip() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("metadata.example".to_owned(), 80);
        let resolved = [IpAddr::V6("::ffff:169.254.169.254".parse().unwrap())];
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_aws_ipv6_metadata_ip_even_when_allow_rule_matches() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv6("fd00:ec2::254".parse().unwrap(), 80);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_alibaba_metadata_ip_even_when_allow_rule_matches() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv4(Ipv4Addr::new(100, 100, 100, 200), 80);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_domain_resolving_to_aws_ipv6_metadata_ip() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("metadata.example".to_owned(), 80);
        let resolved = [IpAddr::V6("fd00:ec2::254".parse().unwrap())];
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_domain_resolving_to_alibaba_metadata_ip() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("metadata.example".to_owned(), 80);
        let resolved = [IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))];
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_embedded_ipv4_metadata_targets() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let embedded = [
            "::ffff:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "::169.254.169.254",
            "2002:a9fe:a9fe::",
            "64:ff9b::100.100.100.200",
            "2002:6464:64c8::",
        ];

        for ip in embedded {
            let target = Target::Ipv6(ip.parse().unwrap(), 80);
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[])),
                PolicyDecision::Deny,
                "{ip} reached the metadata service"
            );
        }
    }

    #[test]
    fn denies_embedded_private_ipv4_by_private_rule() {
        let mut deny_rule = PolicyRule::new(PolicyDecision::Deny);
        deny_rule.private = Some(true);
        let allow_rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![deny_rule, allow_rule]);
        let embedded = [
            "::ffff:10.0.0.1",
            "64:ff9b::10.0.0.1",
            "::10.0.0.1",
            "2002:0a00:0001::",
            "64:ff9b::127.0.0.1",
            "::192.168.1.1",
        ];

        for ip in embedded {
            let target = Target::Ipv6(ip.parse().unwrap(), 443);
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[])),
                PolicyDecision::Deny,
                "{ip} escaped the private deny rule"
            );
        }
    }

    #[test]
    fn keeps_public_embedded_ipv4_public() {
        let mut deny_rule = PolicyRule::new(PolicyDecision::Deny);
        deny_rule.private = Some(true);
        let allow_rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![deny_rule, allow_rule]);
        let public = [
            "64:ff9b::93.184.216.34",
            "::93.184.216.34",
            "2002:5db8:d822::",
            "2606:4700::1111",
        ];

        for ip in public {
            let target = Target::Ipv6(ip.parse().unwrap(), 443);
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[])),
                PolicyDecision::Allow,
                "{ip} was wrongly classified as private"
            );
        }
    }

    #[test]
    fn denies_reserved_ipv6_ranges_by_private_rule() {
        let mut rule = PolicyRule::new(PolicyDecision::Deny);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let reserved = [
            "fec0::1",
            "2001:10::1",
            "2001:1f:ffff::1",
            "3fff::1",
            "3fff:fff:ffff::1",
        ];

        for ip in reserved {
            let target = Target::Ipv6(ip.parse().unwrap(), 443);
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[])),
                PolicyDecision::Deny,
                "{ip} escaped the private deny rule"
            );
        }
    }

    #[test]
    fn denies_reserved_ipv4_ranges_by_private_rule() {
        let mut rule = PolicyRule::new(PolicyDecision::Deny);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let reserved = [
            Ipv4Addr::new(192, 0, 0, 170),
            Ipv4Addr::new(192, 0, 0, 1),
            Ipv4Addr::new(192, 88, 99, 1),
        ];

        for ip in reserved {
            let target = Target::Ipv4(ip, 443);
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[])),
                PolicyDecision::Deny,
                "{ip} escaped the private deny rule"
            );
        }
    }

    #[test]
    fn keeps_unspecified_and_loopback_classification() {
        assert_eq!(embedded_ipv4(Ipv6Addr::UNSPECIFIED), None);
        assert_eq!(embedded_ipv4(Ipv6Addr::LOCALHOST), None);
        assert!(is_private(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(is_private(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_metadata_service_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(!is_metadata_service_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn keeps_cidr_matching_limited_to_ipv4_mapped() {
        let cidr: Cidr = "10.0.0.0/8".parse().unwrap();

        assert!(cidr.contains(IpAddr::V6("::ffff:10.0.0.1".parse().unwrap())));
        // NAT64 and 6to4 addresses are not members of an IPv4 network, so an
        // allow-rule CIDR must not treat them as equivalent.
        assert!(!cidr.contains(IpAddr::V6("64:ff9b::10.0.0.1".parse().unwrap())));
        assert!(!cidr.contains(IpAddr::V6("2002:0a00:0001::".parse().unwrap())));
        assert!(!cidr.contains(IpAddr::V6("::10.0.0.1".parse().unwrap())));

        // An IPv6 CIDR must never match an IPv4-mapped IPv6 address (SEC-04-01).
        let all_v6: Cidr = "::/0".parse().unwrap();
        assert!(!all_v6.contains(IpAddr::V6("::ffff:93.184.216.34".parse().unwrap())));
        assert!(!all_v6.contains(IpAddr::V6("::ffff:10.0.0.1".parse().unwrap())));
    }

    #[test]
    fn orchid_v2_classified_as_restricted() {
        // ORCHIDv1 (2001:10::/28) and ORCHIDv2 (2001:20::/28) must both be classified as restricted.
        let orchid_v1: IpAddr = "2001:10::1".parse().unwrap();
        let orchid_v2: IpAddr = "2001:20::1".parse().unwrap();
        assert!(is_private(orchid_v1));
        assert!(is_private(orchid_v2));
    }

    #[test]
    fn clamps_out_of_range_cidr_prefix_to_a_single_host() {
        // `Cidr::V4`/`Cidr::V6` are public tuple variants, so an out-of-range
        // prefix can reach the mask helpers even though `from_str` rejects it.
        // It must not panic, and above all must not widen the match.
        assert_eq!(ipv4_mask(33), u32::MAX);
        assert_eq!(ipv6_mask(129), u128::MAX);

        let v4 = Cidr::V4(Ipv4Addr::new(10, 0, 0, 1), 33);
        assert!(v4.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!v4.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));

        let v6 = Cidr::V6(Ipv6Addr::LOCALHOST, 129);
        assert!(v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!v6.contains(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }

    #[test]
    fn rejects_out_of_range_cidr_prefix_at_construction() {
        assert_eq!(
            Cidr::new_v4(Ipv4Addr::new(10, 0, 0, 0), 33),
            Err(PolicyError::InvalidCidr("10.0.0.0/33".to_owned()))
        );
        assert_eq!(
            Cidr::new_v6(Ipv6Addr::LOCALHOST, 129),
            Err(PolicyError::InvalidCidr("::1/129".to_owned()))
        );
        assert_eq!(
            "10.0.0.0/33".parse::<Cidr>(),
            Err(PolicyError::InvalidCidr("10.0.0.0/33".to_owned()))
        );
        assert_eq!(
            "::1/129".parse::<Cidr>(),
            Err(PolicyError::InvalidCidr("::1/129".to_owned()))
        );
        assert_eq!(
            Cidr::new_v4(Ipv4Addr::new(10, 0, 0, 0), 32),
            Ok(Cidr::V4(Ipv4Addr::new(10, 0, 0, 0), 32))
        );
        assert_eq!(
            Cidr::new_v6(Ipv6Addr::LOCALHOST, 128),
            Ok(Cidr::V6(Ipv6Addr::LOCALHOST, 128))
        );
    }

    #[test]
    fn denies_domain_resolving_to_embedded_metadata_ip() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("metadata.example".to_owned(), 80);
        let embedded = [
            "64:ff9b::169.254.169.254",
            "::169.254.169.254",
            "2002:a9fe:a9fe::",
        ];

        for ip in embedded {
            let resolved = [IpAddr::V6(ip.parse().unwrap())];
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &resolved)),
                PolicyDecision::Deny,
                "{ip} reached the metadata service"
            );
        }
    }

    #[test]
    fn denies_unmatched_target() {
        let policy = PolicySet::default();
        let target = Target::Domain("example.com".to_owned(), 443);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn parses_toml_policy() {
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            private = true
            policy_group = "ops"
            domain = "bastion.example.com"
            cidr = "10.20.0.0/16"
            port_start = 22
            port_end = 22
            "#,
        )
        .unwrap();
        let target = Target::Domain("bastion.example.com".to_owned(), 22);
        let resolved = [IpAddr::V4(Ipv4Addr::new(10, 20, 1, 2))];
        assert_eq!(
            policy.rules[0].domain.as_deref(),
            Some("bastion.example.com")
        );
        assert_eq!(
            policy.evaluate(&context(&target, Some("ops"), &resolved)),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn parses_example_policy() {
        let policy = PolicySet::from_toml(include_str!("../../../examples/policy.toml")).unwrap();

        assert_eq!(policy.rules.len(), 3);
    }

    #[test]
    fn rejects_unknown_policy_fields() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domainn = "example.com"
            "#,
        )
        .unwrap_err();

        assert!(matches!(err, PolicyError::InvalidToml(_)));
    }

    #[test]
    fn rejects_unknown_policy_actions() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "alow"
            domain = "example.com"
            "#,
        )
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidAction("alow".to_owned()));
    }

    #[test]
    fn rejects_empty_policy_key_id() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            key_id = ""
            "#,
        )
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidKeyId(String::new()));
    }

    #[test]
    fn rejects_long_policy_key_id() {
        let err = PolicySet::from_toml(&format!(
            r#"
            [[rules]]
            action = "allow"
            key_id = "{}"
            "#,
            "k".repeat(65)
        ))
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidKeyId("k".repeat(65)));
    }

    #[test]
    fn rejects_empty_policy_group() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            policy_group = ""
            "#,
        )
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidPolicyGroup(String::new()));
    }

    #[test]
    fn rejects_control_character_policy_group() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            policy_group = "ops\nprod"
            "#,
        )
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidPolicyGroup("ops\nprod".to_owned()));
    }

    #[test]
    fn rejects_empty_policy_domain() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain = ""
            "#,
        )
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidDomain(String::new()));
    }

    #[test]
    fn rejects_empty_policy_domain_suffix() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain_suffix = ""
            "#,
        )
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidDomain(String::new()));
    }

    #[test]
    fn rejects_root_only_policy_domain_suffix() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain_suffix = "."
            "#,
        )
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidDomain(".".to_owned()));
    }

    #[test]
    fn rejects_control_character_policy_domains() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain = "bad\nname.example"
            "#,
        )
        .unwrap_err();

        assert_eq!(
            err,
            PolicyError::InvalidDomain("bad\nname.example".to_owned())
        );
    }

    #[test]
    fn rejects_unmatchable_policy_domain_patterns() {
        let unmatchable = [
            "*.internal.corp",
            "*",
            "10.0.0.1",
            "10.0.0.1.",
            "::1",
            "2001:db8::1",
            "[::1]",
            "http://x.com",
            "x.com/path",
            "x.com:443",
            "user@x.com",
            "internal corp",
        ];

        for pattern in unmatchable {
            let err = PolicySet::from_toml(&format!(
                r#"
                [[rules]]
                action = "deny"
                domain = "{pattern}"
                "#
            ))
            .unwrap_err();

            assert_eq!(
                err,
                PolicyError::InvalidDomain(pattern.to_owned()),
                "domain = {pattern} was accepted"
            );

            let err = PolicySet::from_toml(&format!(
                r#"
                [[rules]]
                action = "deny"
                domain_suffix = "{pattern}"
                "#
            ))
            .unwrap_err();

            assert_eq!(
                err,
                PolicyError::InvalidDomain(pattern.to_owned()),
                "domain_suffix = {pattern} was accepted"
            );
        }
    }

    #[test]
    fn rejects_resolver_numeric_forms_as_policy_domain_patterns() {
        // All of these resolve to IPv4 addresses under POSIX inet_aton
        // semantics without a DNS query, so they can never legitimately
        // match a Target::Domain.
        for pattern in ["2130706433", "127.1", "0177.0.0.1", "0x7f.0.0.1"] {
            let err = PolicySet::from_toml(&format!(
                r#"
                [[rules]]
                action = "deny"
                domain = "{pattern}"
                "#
            ))
            .unwrap_err();

            assert_eq!(
                err,
                PolicyError::InvalidDomain(pattern.to_owned()),
                "numeric pattern {pattern} was accepted"
            );
        }
    }

    #[test]
    fn rejects_ip_literal_policy_domain_suffix() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "deny"
            domain_suffix = ".10.0.0.1"
            "#,
        )
        .unwrap_err();

        assert_eq!(err, PolicyError::InvalidDomain(".10.0.0.1".to_owned()));
    }

    #[test]
    fn keeps_accepting_plain_policy_domain_patterns() {
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain = "api.example.com"

            [[rules]]
            action = "allow"
            domain_suffix = ".example.com"

            [[rules]]
            action = "allow"
            domain_suffix = "internal-1.corp."
            "#,
        )
        .unwrap();

        assert_eq!(policy.rules.len(), 3);
    }

    #[test]
    fn rejects_domain_patterns_outside_target_charset() {
        // These pass a loose "no glob/URL chars" check but a Target::Domain
        // hostname only ever holds [A-Za-z0-9.-] with RFC 1123 label rules,
        // so a rule using one of them can never match anything.
        let dead_patterns = [
            "foo_bar.example.com",
            "foo+bar.example.com",
            "foo~bar.example.com",
            "-leading.example.com",
            "trailing-.example.com",
            "double..dot.example.com",
            "a b.example.com",
        ];
        for pattern in dead_patterns {
            let err = PolicySet::from_toml(&format!(
                r#"
                [[rules]]
                action = "deny"
                domain = "{pattern}"
                "#
            ))
            .unwrap_err();
            assert_eq!(
                err,
                PolicyError::InvalidDomain(pattern.to_owned()),
                "domain = {pattern} was accepted"
            );

            let err = PolicySet::from_toml(&format!(
                r#"
                [[rules]]
                action = "deny"
                domain_suffix = "{pattern}"
                "#
            ))
            .unwrap_err();
            assert_eq!(
                err,
                PolicyError::InvalidDomain(pattern.to_owned()),
                "domain_suffix = {pattern} was accepted"
            );
        }
    }

    #[test]
    fn rejects_oversized_domain_pattern_labels() {
        let long_label = "a".repeat(64);
        for field in ["domain", "domain_suffix"] {
            let err = PolicySet::from_toml(&format!(
                r#"
                [[rules]]
                action = "allow"
                {field} = "{long_label}.example.com"
                "#
            ))
            .unwrap_err();
            assert_eq!(
                err,
                PolicyError::InvalidDomain(format!("{long_label}.example.com"))
            );
        }
    }

    #[test]
    fn rejects_suffix_syntax_in_exact_domain_match() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain = ".example.com"
            "#,
        )
        .unwrap_err();
        assert_eq!(err, PolicyError::InvalidDomain(".example.com".to_owned()));
    }

    #[test]
    fn accepts_case_and_fqdn_normalized_domain_patterns() {
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "deny"
            domain = "Example.COM."

            [[rules]]
            action = "allow"
            domain_suffix = ".Internal.Corp"
            "#,
        )
        .unwrap();

        let exact = &policy.rules[0];
        let target = Target::Domain("example.com".to_owned(), 443);
        let context = PolicyContext {
            key_id: b"key",
            policy_group: None,
            target: &target,
            resolved_ips: &[],
        };
        assert!(exact.matches(&context));
    }

    #[test]
    fn allow_rule_defaults_to_private_false_in_toml() {
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain_suffix = ".example.com"
            "#,
        )
        .unwrap();
        assert_eq!(policy.rules[0].private, Some(false));
    }

    #[test]
    fn default_allow_rule_rejects_private_and_loopback_ips() {
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            port_start = 1
            port_end = 65535
            "#,
        )
        .unwrap();
        let private_targets = [
            Target::Ipv4(Ipv4Addr::LOCALHOST, 80),
            Target::Ipv4(Ipv4Addr::new(10, 0, 0, 1), 80),
            Target::Ipv4(Ipv4Addr::new(172, 16, 0, 1), 80),
            Target::Ipv4(Ipv4Addr::new(192, 168, 1, 1), 80),
            // The rest of 0.0.0.0/8 reaches loopback services on Linux via
            // the kernel's local route, so it must be restricted too.
            Target::Ipv4(Ipv4Addr::new(0, 1, 2, 3), 80),
            Target::Ipv4(Ipv4Addr::new(0, 255, 255, 254), 80),
            Target::Ipv6(Ipv6Addr::LOCALHOST, 80),
        ];
        for target in private_targets {
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[])),
                PolicyDecision::Deny
            );
        }
    }

    #[test]
    fn default_allow_rule_rejects_domain_resolving_to_private_ip() {
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain_suffix = ".rebind.example"
            "#,
        )
        .unwrap();
        let target = Target::Domain("rebind.example".to_owned(), 80);
        let resolved = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn default_allow_rule_rejects_unresolved_domain_fallback() {
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            domain_suffix = ".example.com"
            "#,
        )
        .unwrap();
        let target = Target::Domain("api.example.com".to_owned(), 443);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn explicit_private_true_permits_private_ip_but_denies_metadata() {
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            private = true
            port_start = 1
            port_end = 65535
            "#,
        )
        .unwrap();
        let private_target = Target::Ipv4(Ipv4Addr::new(10, 0, 0, 1), 80);
        assert_eq!(
            policy.evaluate(&context(&private_target, Some("default"), &[])),
            PolicyDecision::Allow
        );
        let metadata_target = Target::Ipv4(Ipv4Addr::new(169, 254, 169, 254), 80);
        assert_eq!(
            policy.evaluate(&context(&metadata_target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_azure_wireserver_ip_even_when_allow_rule_matches() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.ports = Some(1..=65535);
        rule.private = Some(true); // Even with explicit private opt-in!
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Ipv4(Ipv4Addr::new(168, 63, 129, 16), 80);
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &[])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_domain_resolving_to_azure_wireserver_ip() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.ports = Some(1..=65535);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);
        let target = Target::Domain("metadata.azure.internal".to_owned(), 80);
        let resolved = [IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16))];
        assert_eq!(
            policy.evaluate(&context(&target, Some("default"), &resolved)),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn denies_embedded_ipv4_azure_wireserver_targets() {
        let rule = PolicyRule::new(PolicyDecision::Allow);
        let policy = PolicySet::new(vec![rule]);
        let embedded = [
            "::ffff:168.63.129.16",
            "64:ff9b::168.63.129.16",
            "64:ff9b:1::168.63.129.16",
            "::ffff:0:168.63.129.16",
            "::168.63.129.16",
            "2002:a83f:8110::",
        ];
        for ip in embedded {
            let target = Target::Ipv6(ip.parse().unwrap(), 80);
            assert_eq!(
                policy.evaluate(&context(&target, Some("default"), &[])),
                PolicyDecision::Deny,
                "failed to deny {ip}"
            );
        }
    }

    #[test]
    fn pre_resolve_denies_unconditional_deny_after_resolution_dependent_deny() {
        // Common corporate policy order: blanket private deny, then explicit
        // domain blacklist, then broad allow. Domains matched by the blacklist
        // must be denied without triggering DNS resolution.
        let policy = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "deny"
            private = true

            [[rules]]
            action = "deny"
            domain_suffix = ".internal.corp"

            [[rules]]
            action = "allow"
            "#,
        )
        .unwrap();

        let blocked = Target::Domain("db.internal.corp".to_owned(), 443);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&blocked, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );

        let allowed = Target::Domain("public.example.com".to_owned(), 443);
        assert_eq!(
            policy.evaluate_pre_resolve(&context(&allowed, None, &[])),
            PreResolveDecision::NeedsResolution
        );

        // Same invariant when a CIDR deny precedes an unconditional domain deny.
        let cidr_first = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "deny"
            cidr = "10.0.0.0/8"

            [[rules]]
            action = "deny"
            domain = "secret.example.com"

            [[rules]]
            action = "allow"
            "#,
        )
        .unwrap();
        let secret = Target::Domain("secret.example.com".to_owned(), 443);
        assert_eq!(
            cidr_first.evaluate_pre_resolve(&context(&secret, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );
        assert_eq!(
            cidr_first.evaluate_pre_resolve(&context(&allowed, None, &[])),
            PreResolveDecision::NeedsResolution
        );
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6_cidrs_and_keeps_valid_ipv6_cidrs() {
        for mapped in [
            "::ffff:0:0/96",
            "::ffff:10.0.0.0/104",
            "::ffff:93.184.216.34/128",
        ] {
            let err = mapped.parse::<Cidr>().unwrap_err();
            assert!(
                matches!(err, PolicyError::InvalidCidr(ref msg) if msg.contains("IPv4 CIDR")),
                "mapped CIDR {mapped} must be rejected with guidance, got {err:?}"
            );

            let toml_err = PolicySet::from_toml(&format!(
                r#"
                [[rules]]
                action = "deny"
                cidr = "{mapped}"
                "#
            ))
            .unwrap_err();
            assert!(matches!(toml_err, PolicyError::InvalidCidr(_)));
        }

        // Direct constructor rejects prefix >= 96 inside ::ffff:0:0/96 as well.
        assert!(Cidr::new_v6("::ffff:0.0.0.0".parse().unwrap(), 96).is_err());
        assert!(Cidr::new_v6("::ffff:10.0.0.1".parse().unwrap(), 128).is_err());

        // Normal IPv6 CIDRs (including ::/0 and prefixes < 96) stay valid.
        for valid in [
            "::/0",
            "2001:db8::/32",
            "fd00::/8",
            "::1/128",
            "::ffff:0:0/80",
        ] {
            assert!(
                valid.parse::<Cidr>().is_ok(),
                "valid IPv6 CIDR {valid} rejected"
            );
        }
    }

    #[test]
    fn denies_rfc8215_siit_discard_and_benchmarking_ipv6_ranges() {
        let mut allow_public = PolicyRule::new(PolicyDecision::Allow);
        allow_public.private = Some(false);
        let public_policy = PolicySet::new(vec![allow_public]);

        for restricted in [
            "64:ff9b:1::1",
            "64:ff9b:1::93.184.216.34",
            "64:ff9b:1:abcd::10.0.0.1",
            "::ffff:0:10.0.0.1",
            "::ffff:0:93.184.216.34",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "2001:2::1",
            "2001:2:0:ffff::1",
        ] {
            let target = Target::Ipv6(restricted.parse().unwrap(), 443);
            assert_eq!(
                public_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny,
                "restricted IPv6 {restricted} must be denied under private = false"
            );
        }

        // Adjacent global unicast addresses outside those prefixes remain allowed.
        for public in ["64:ff9b:2::1", "100:0:0:1::1", "2001:2:1::1"] {
            let target = Target::Ipv6(public.parse().unwrap(), 443);
            assert_eq!(
                public_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Allow,
                "global IPv6 {public} outside restricted blocks must stay allowed"
            );
        }

        // Embedded metadata IPs inside RFC 8215 / SIIT prefixes are denied even with private = true.
        let mut allow_private = PolicyRule::new(PolicyDecision::Allow);
        allow_private.private = Some(true);
        let private_policy = PolicySet::new(vec![allow_private]);
        for embedded_meta in [
            "64:ff9b:1::169.254.169.254",
            "64:ff9b:1:42::169.254.170.23",
            "::ffff:0:169.254.169.254",
            "::ffff:0:169.254.170.23",
        ] {
            let target = Target::Ipv6(embedded_meta.parse().unwrap(), 80);
            assert_eq!(
                private_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny,
                "embedded metadata IPv6 {embedded_meta} must be denied even under private = true"
            );
        }
    }

    #[test]
    fn denies_eks_pod_identity_metadata_ips_even_when_private_allowed() {
        let mut rule = PolicyRule::new(PolicyDecision::Allow);
        rule.private = Some(true);
        let policy = PolicySet::new(vec![rule]);

        let targets = [
            Target::Ipv4(Ipv4Addr::new(169, 254, 170, 23), 80),
            Target::Ipv6("fd00:ec2::23".parse().unwrap(), 80),
            Target::Ipv6("::ffff:169.254.170.23".parse().unwrap(), 80),
            Target::Ipv6("64:ff9b::169.254.170.23".parse().unwrap(), 80),
        ];
        for target in targets {
            assert_eq!(
                policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny,
                "EKS pod identity metadata target {target:?} must be unconditionally denied"
            );
        }

        let domain = Target::Domain("eks-pod-identity.example".to_owned(), 80);
        for ip in [
            IpAddr::V4(Ipv4Addr::new(169, 254, 170, 23)),
            IpAddr::V6("fd00:ec2::23".parse().unwrap()),
        ] {
            assert_eq!(
                policy.evaluate(&context(&domain, None, &[ip])),
                PolicyDecision::Deny,
                "domain resolving to EKS pod identity metadata {ip} must be denied"
            );
        }
    }

    #[test]
    fn rfc8215_local_nat64_hard_denied_across_rfc6052_layouts_literal_and_resolved() {
        let mut allow_private = PolicyRule::new(PolicyDecision::Allow);
        allow_private.private = Some(true);
        let private_policy = PolicySet::new(vec![allow_private]);
        let mut allow_public = PolicyRule::new(PolicyDecision::Allow);
        allow_public.private = Some(false);
        let public_policy = PolicySet::new(vec![allow_public]);

        // Table-driven classification across RFC 8215 (`64:ff9b:1::/48`) using
        // harmless RFC 5737 / RFC 6052 test IPv4s (`192.0.2.33`, `198.51.100.1`,
        // `203.0.113.5`) in /48, /56, /64, and /96 embedding layouts, plus
        // /48 boundaries and neighbors outside the prefix.
        let cases: &[(&str, &str, bool)] = &[
            ("rfc8215 /48 start", "64:ff9b:1::", true),
            (
                "rfc8215 /48 end",
                "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
                true,
            ),
            ("rfc6052 /48 (192.0.2.33)", "64:ff9b:1:c000:2:2100::", true),
            ("rfc6052 /56 (192.0.2.33)", "64:ff9b:1:abc0:0:221::", true),
            ("rfc6052 /64 (192.0.2.33)", "64:ff9b:1:1:c0:2:2100:0", true),
            ("rfc6052 /96 (192.0.2.33)", "64:ff9b:1::192.0.2.33", true),
            (
                "rfc6052 /96 subnet (198.51.100.1)",
                "64:ff9b:1:1234::198.51.100.1",
                true,
            ),
            ("rfc6052 /64 (203.0.113.5)", "64:ff9b:1:0:cb:71:500:0", true),
            // Neighbors outside 64:ff9b:1::/48 must NOT be hard-denied as metadata.
            (
                "rfc6052 well-known /96 public",
                "64:ff9b::93.184.216.34",
                false,
            ),
            (
                "neighbor below /48",
                "64:ff9b:0:ffff:ffff:ffff:ffff:ffff",
                false,
            ),
            ("neighbor above /48", "64:ff9b:2::1", false),
        ];

        let domain = Target::Domain("nat64-test.example".to_owned(), 80);
        let priv_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let pub_v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        for &(label, addr_str, hard_denied) in cases {
            let v6: Ipv6Addr = addr_str.parse().unwrap();
            let ip = IpAddr::V6(v6);
            let literal = Target::Ipv6(v6, 80);
            assert_eq!(is_metadata_service_ip(ip), hard_denied, "{label}");
            if hard_denied {
                assert_eq!(
                    private_policy.evaluate(&context(&literal, None, &[])),
                    PolicyDecision::Deny,
                    "literal {label}"
                );
                assert_eq!(
                    private_policy.evaluate_pre_resolve(&context(&literal, None, &[])),
                    PreResolveDecision::DeniedWithoutResolution,
                    "pre-resolve {label}"
                );
                for resolved in [vec![ip], vec![priv_v4, ip]] {
                    assert_eq!(
                        private_policy.evaluate(&context(&domain, None, &resolved)),
                        PolicyDecision::Deny,
                        "resolved private {label}"
                    );
                }
                assert_eq!(
                    public_policy.evaluate(&context(&domain, None, &[pub_v4, ip])),
                    PolicyDecision::Deny,
                    "resolved public+rfc8215 {label}"
                );
            } else {
                assert_eq!(
                    public_policy.evaluate(&context(&literal, None, &[])),
                    PolicyDecision::Allow,
                    "literal neighbor {label}"
                );
                assert_eq!(
                    public_policy.evaluate(&context(&domain, None, &[ip])),
                    PolicyDecision::Allow,
                    "resolved neighbor {label}"
                );
            }
        }
    }

    #[test]
    fn private_true_allow_requires_all_resolved_ips_private_while_deny_matches_any() {
        let mut allow_private_rule = PolicyRule::new(PolicyDecision::Allow);
        allow_private_rule.private = Some(true);
        let allow_private = PolicySet::new(vec![allow_private_rule]);

        let mut deny_private_rule = PolicyRule::new(PolicyDecision::Deny);
        deny_private_rule.private = Some(true);
        let mut fallback_allow = PolicyRule::new(PolicyDecision::Allow);
        fallback_allow.private = Some(false);
        let deny_private_then_allow = PolicySet::new(vec![deny_private_rule, fallback_allow]);

        let target = Target::Domain("dual.internal.example".to_owned(), 443);
        let priv_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let priv_v6 = IpAddr::V6("fd00::1".parse().unwrap());
        let pub_v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let pub_v6 = IpAddr::V6("2606:4700:4700::1111".parse().unwrap());

        // Mixed [private, public] or [public, private] must be denied by `allow private = true`.
        assert_eq!(
            allow_private.evaluate(&context(&target, None, &[priv_v4, pub_v4])),
            PolicyDecision::Deny
        );
        assert_eq!(
            allow_private.evaluate(&context(&target, None, &[pub_v4, priv_v4])),
            PolicyDecision::Deny
        );
        assert_eq!(
            allow_private.evaluate(&context(&target, None, &[priv_v6, pub_v6])),
            PolicyDecision::Deny
        );

        // Purely private multi-IP resolution is allowed by `allow private = true`.
        assert_eq!(
            allow_private.evaluate(&context(&target, None, &[priv_v4, priv_v6])),
            PolicyDecision::Allow
        );

        // Purely public resolution is denied by `allow private = true`.
        assert_eq!(
            allow_private.evaluate(&context(&target, None, &[pub_v4, pub_v6])),
            PolicyDecision::Deny
        );

        // `deny private = true` still matches ANY private candidate in mixed resolution.
        assert_eq!(
            deny_private_then_allow.evaluate(&context(&target, None, &[pub_v4, priv_v4])),
            PolicyDecision::Deny
        );
        assert_eq!(
            deny_private_then_allow.evaluate(&context(&target, None, &[pub_v4, pub_v6])),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn policy_from_toml_redacts_unknown_field_and_raw_source_lines() {
        let err = PolicySet::from_toml(
            r#"
            [[rules]]
            action = "allow"
            SUPER_SECRET_PASTED_KEY = "SUPER_SECRET_VALUE"
            "#,
        )
        .unwrap_err();
        let rendered = err.to_string();
        assert!(matches!(err, PolicyError::InvalidToml(_)));
        assert!(!rendered.contains("SUPER_SECRET_PASTED_KEY"));
        assert!(!rendered.contains("SUPER_SECRET_VALUE"));
    }

    #[test]
    fn denies_teredo_transition_and_embedded_metadata_addresses() {
        let public_policy = PolicySet::new(vec![PolicyRule::new(PolicyDecision::Allow)]);
        let mut allow_private = PolicyRule::new(PolicyDecision::Allow);
        allow_private.private = Some(true);
        let private_policy = PolicySet::new(vec![allow_private]);
        let domain = Target::Domain("teredo.example".to_owned(), 80);

        // Teredo embedding bitwise-inverted 169.254.169.254 (`!0xa9fe == 0x5601`) as client IPv4
        // and public server 65.54.227.120 (`0x4136:0xe378`).
        let teredo_client_imds: Ipv6Addr = "2001:0:4136:e378:8000:63bf:5601:5601".parse().unwrap();
        // Teredo embedding 169.254.169.254 in the server IPv4 slot (`segments[2..4]`)
        // with public client 93.184.216.34 (`!0x5db8 == 0xa247`, `!0xd822 == 0x27dd`).
        let teredo_server_imds: Ipv6Addr = "2001:0:a9fe:a9fe:8000:63bf:a247:27dd".parse().unwrap();
        // Teredo embedding Alibaba metadata 100.100.100.200 (`!0x6464 == 0x9b9b`, `!0x64c8 == 0x9b37`).
        let teredo_aliyun_imds: Ipv6Addr = "2001:0:4136:e378:8000:63bf:9b9b:9b37".parse().unwrap();

        for meta_v6 in [teredo_client_imds, teredo_server_imds, teredo_aliyun_imds] {
            assert!(is_metadata_service_ip(IpAddr::V6(meta_v6)));
            assert!(is_private(IpAddr::V6(meta_v6)));
            let target = Target::Ipv6(meta_v6, 80);
            assert_eq!(
                public_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny
            );
            assert_eq!(
                private_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny,
                "Teredo metadata address {meta_v6} must be hard-denied even under private = true"
            );
            assert_eq!(
                private_policy.evaluate(&context(&domain, None, &[IpAddr::V6(meta_v6)])),
                PolicyDecision::Deny
            );
        }

        // Teredo embedding private client 10.0.0.1 (`!0x0a00 == 0xf5ff`, `!0x0001 == 0xfffe`)
        // and Teredo embedding purely public server+client must both be treated as restricted
        // under default `private = false`.
        let teredo_private_client: Ipv6Addr =
            "2001:0:4136:e378:8000:63bf:f5ff:fffe".parse().unwrap();
        let teredo_public_pair: Ipv6Addr = "2001:0:4136:e378:8000:63bf:a247:27dd".parse().unwrap();
        for addr in [teredo_private_client, teredo_public_pair] {
            assert!(!is_metadata_service_ip(IpAddr::V6(addr)));
            assert!(is_private(IpAddr::V6(addr)));
            let target = Target::Ipv6(addr, 443);
            assert_eq!(
                public_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny,
                "Teredo address {addr} must be denied by default private = false"
            );
            assert_eq!(
                public_policy.evaluate(&context(&domain, None, &[IpAddr::V6(addr)])),
                PolicyDecision::Deny
            );
        }

        // Adjacent prefix `2001:1::1` is outside `2001:0000::/32` and remains allowed.
        let non_teredo: Ipv6Addr = "2001:1::1".parse().unwrap();
        assert!(!is_private(IpAddr::V6(non_teredo)));
        assert_eq!(
            public_policy.evaluate(&context(&Target::Ipv6(non_teredo, 443), None, &[])),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn denies_isatap_private_and_metadata_addresses() {
        let public_policy = PolicySet::new(vec![PolicyRule::new(PolicyDecision::Allow)]);
        let mut allow_private = PolicyRule::new(PolicyDecision::Allow);
        allow_private.private = Some(true);
        let private_policy = PolicySet::new(vec![allow_private]);
        let domain = Target::Domain("isatap.example".to_owned(), 80);

        // ISATAP with global /64 prefix embedding cloud metadata (both u/g=0 and u/g=1).
        for meta_str in [
            "2001:db9::5efe:169.254.169.254",
            "2001:db9::200:5efe:169.254.169.254",
            "2001:db9::5efe:100.100.100.200",
            "2001:db9::200:5efe:168.63.129.16",
        ] {
            let v6: Ipv6Addr = meta_str.parse().unwrap();
            assert!(is_metadata_service_ip(IpAddr::V6(v6)), "{meta_str}");
            assert_eq!(
                public_policy.evaluate(&context(&Target::Ipv6(v6, 80), None, &[])),
                PolicyDecision::Deny,
                "ISATAP metadata {meta_str} must be denied under default private = false"
            );
            assert_eq!(
                private_policy.evaluate(&context(&Target::Ipv6(v6, 80), None, &[])),
                PolicyDecision::Deny,
                "ISATAP metadata {meta_str} must be hard-denied even under private = true"
            );
            assert_eq!(
                private_policy.evaluate(&context(&domain, None, &[IpAddr::V6(v6)])),
                PolicyDecision::Deny
            );
        }

        // ISATAP with global /64 prefix embedding private/loopback IPv4.
        for priv_str in [
            "2001:db9::5efe:10.0.0.1",
            "2001:db9::200:5efe:127.0.0.1",
            "2001:db9::5efe:192.168.1.10",
            "::5efe:10.0.0.1",
        ] {
            let v6: Ipv6Addr = priv_str.parse().unwrap();
            assert!(!is_metadata_service_ip(IpAddr::V6(v6)), "{priv_str}");
            assert!(is_private(IpAddr::V6(v6)), "{priv_str}");
            assert_eq!(
                public_policy.evaluate(&context(&Target::Ipv6(v6, 443), None, &[])),
                PolicyDecision::Deny,
                "ISATAP private {priv_str} must be denied by default private = false"
            );
            assert_eq!(
                public_policy.evaluate(&context(&domain, None, &[IpAddr::V6(v6)])),
                PolicyDecision::Deny
            );
        }

        // ISATAP with global /64 prefix embedding a public IPv4 remains allowed.
        let isatap_public: Ipv6Addr = "2001:db9::200:5efe:93.184.216.34".parse().unwrap();
        assert!(!is_metadata_service_ip(IpAddr::V6(isatap_public)));
        assert!(!is_private(IpAddr::V6(isatap_public)));
        assert_eq!(
            public_policy.evaluate(&context(&Target::Ipv6(isatap_public, 443), None, &[])),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn denies_openstack_ipv6_metadata_even_when_private_allowed() {
        let mut allow_private = PolicyRule::new(PolicyDecision::Allow);
        allow_private.private = Some(true);
        let private_policy = PolicySet::new(vec![allow_private]);

        let openstack_v6: Ipv6Addr = "fe80::a9fe:a9fe".parse().unwrap();
        assert!(is_metadata_service_ip(IpAddr::V6(openstack_v6)));
        assert_eq!(
            private_policy.evaluate(&context(&Target::Ipv6(openstack_v6, 80), None, &[])),
            PolicyDecision::Deny
        );
        let domain = Target::Domain("openstack-imds.example".to_owned(), 80);
        assert_eq!(
            private_policy.evaluate(&context(&domain, None, &[IpAddr::V6(openstack_v6)])),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn allows_single_label_domain_pre_resolve_handles_cidr_explicit_and_shadowing() {
        let redis = Target::Domain("redis".to_owned(), 6379);
        let intranet = Target::Domain("intranet".to_owned(), 443);
        let other = Target::Domain("other".to_owned(), 443);

        // 1. Pure broad public allow (`private = false`) denies single-label names pre-resolve.
        let broad_public = PolicySet::from_toml(
            r#"
[[rules]]
action = "allow"
"#,
        )
        .unwrap();
        assert!(!broad_public.allows_single_label_domain_pre_resolve(&context(&redis, None, &[])));
        assert!(
            !broad_public.allows_single_label_domain_pre_resolve(&context(&intranet, None, &[]))
        );

        // 2. CIDR-scoped `private = true` (e.g. K8s ClusterIP 10.96.0.0/16) permits
        // single-label resolution both standalone and when paired with a broad public rule.
        let cidr_private_only = PolicySet::from_toml(
            r#"
[[rules]]
action = "allow"
cidr = "10.96.0.0/16"
private = true
"#,
        )
        .unwrap();
        assert!(
            cidr_private_only.allows_single_label_domain_pre_resolve(&context(&redis, None, &[]))
        );

        let broad_then_cidr_private = PolicySet::from_toml(
            r#"
[[rules]]
action = "allow"

[[rules]]
action = "allow"
cidr = "10.96.0.0/16"
private = true
"#,
        )
        .unwrap();
        assert!(
            broad_then_cidr_private.allows_single_label_domain_pre_resolve(&context(
                &redis,
                None,
                &[]
            ))
        );

        // 3. Explicit single-label `domain` / `domain_suffix` paired with a broad public
        // fallback allows the named host while still denying unnamed single-label hosts.
        let explicit_plus_broad = PolicySet::from_toml(
            r#"
[[rules]]
action = "allow"
domain = "intranet"

[[rules]]
action = "allow"
"#,
        )
        .unwrap();
        assert!(
            explicit_plus_broad.allows_single_label_domain_pre_resolve(&context(
                &intranet,
                None,
                &[]
            ))
        );
        assert!(
            !explicit_plus_broad.allows_single_label_domain_pre_resolve(&context(
                &other,
                None,
                &[]
            ))
        );

        let broad_then_explicit_suffix = PolicySet::from_toml(
            r#"
[[rules]]
action = "allow"

[[rules]]
action = "allow"
domain_suffix = "intranet"
"#,
        )
        .unwrap();
        assert!(
            broad_then_explicit_suffix.allows_single_label_domain_pre_resolve(&context(
                &intranet,
                None,
                &[]
            ))
        );
        assert!(
            !broad_then_explicit_suffix.allows_single_label_domain_pre_resolve(&context(
                &other,
                None,
                &[]
            ))
        );
    }

    #[test]
    fn allows_single_label_domain_pre_resolve_respects_deny_shadowing_and_non_domains() {
        let redis = Target::Domain("redis".to_owned(), 6379);
        let intranet = Target::Domain("intranet".to_owned(), 443);

        // 4. Preceding `deny private = true` (without CIDR) shadows subsequent private allows.
        let shadowed_private = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
private = true

[[rules]]
action = "allow"
cidr = "10.96.0.0/16"
private = true
"#,
        )
        .unwrap();
        assert!(
            !shadowed_private.allows_single_label_domain_pre_resolve(&context(&redis, None, &[]))
        );

        // A `deny private = true` scoped to a different key_id does NOT shadow `client-a`.
        let other_key_deny = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
key_id = "other-client"
private = true

[[rules]]
action = "allow"
cidr = "10.96.0.0/16"
private = true
"#,
        )
        .unwrap();
        assert!(other_key_deny.allows_single_label_domain_pre_resolve(&context(&redis, None, &[])));

        // 5. Preceding unconditional `deny domain` immediately blocks later private allows.
        let denied_domain = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
domain = "redis"

[[rules]]
action = "allow"
cidr = "10.96.0.0/16"
private = true
"#,
        )
        .unwrap();
        assert!(!denied_domain.allows_single_label_domain_pre_resolve(&context(&redis, None, &[])));
        assert!(
            denied_domain.allows_single_label_domain_pre_resolve(&context(&intranet, None, &[]))
        );

        // 6. Preceding `deny private = false` (without CIDR) shadows subsequent public-only
        // explicit domain rules, while leaving `private = true` rules unaffected.
        let shadowed_public = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
private = false

[[rules]]
action = "allow"
domain = "intranet"
"#,
        )
        .unwrap();
        assert!(
            !shadowed_public.allows_single_label_domain_pre_resolve(&context(&intranet, None, &[]))
        );

        // 7. Non-domain targets always return false.
        let ipv4 = Target::Ipv4(Ipv4Addr::new(10, 96, 0, 1), 6379);
        assert!(!other_key_deny.allows_single_label_domain_pre_resolve(&context(&ipv4, None, &[])));
    }

    #[test]
    fn denies_6to4_prefixed_isatap_private_and_metadata_addresses() {
        let public_policy = PolicySet::new(vec![PolicyRule::new(PolicyDecision::Allow)]);
        let mut allow_private = PolicyRule::new(PolicyDecision::Allow);
        allow_private.private = Some(true);
        let private_policy = PolicySet::new(vec![allow_private]);
        let domain = Target::Domain("sixtofour-isatap.example".to_owned(), 80);

        // 6to4 prefix with public outer IPv4 (93.184.216.34 = 0x5db8:0xd822)
        // combined with ISATAP IIDs embedding cloud metadata IPv4 addresses.
        for meta_str in [
            "2002:5db8:d822::5efe:169.254.169.254",
            "2002:5db8:d822::200:5efe:169.254.169.254",
            "2002:5db8:d822::5efe:169.254.0.23",
            "2002:5db8:d822::200:5efe:192.0.0.192",
            "2002:5db8:d822::5efe:100.100.100.200",
            "2002:5db8:d822::200:5efe:168.63.129.16",
            // Outer 6to4 metadata with public ISATAP inner must also stay hard-denied.
            "2002:a9fe:a9fe::200:5efe:93.184.216.34",
        ] {
            let v6: Ipv6Addr = meta_str.parse().unwrap();
            assert!(is_metadata_service_ip(IpAddr::V6(v6)), "{meta_str}");
            let target = Target::Ipv6(v6, 80);
            assert_eq!(
                public_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny,
                "6to4+ISATAP metadata {meta_str} must be denied under private = false"
            );
            assert_eq!(
                private_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny,
                "6to4+ISATAP metadata {meta_str} must be hard-denied under private = true"
            );
            assert_eq!(
                private_policy.evaluate(&context(&domain, None, &[IpAddr::V6(v6)])),
                PolicyDecision::Deny,
                "resolved 6to4+ISATAP metadata {meta_str} must be hard-denied"
            );
        }

        // 6to4 prefix with public outer IPv4 combined with ISATAP private/loopback IPv4,
        // plus 6to4 private outer combined with public ISATAP inner.
        for priv_str in [
            "2002:5db8:d822::5efe:10.0.0.1",
            "2002:5db8:d822::200:5efe:10.0.0.1",
            "2002:5db8:d822::5efe:127.0.0.1",
            "2002:0a00:0001::200:5efe:93.184.216.34",
        ] {
            let v6: Ipv6Addr = priv_str.parse().unwrap();
            assert!(!is_metadata_service_ip(IpAddr::V6(v6)), "{priv_str}");
            assert!(is_private(IpAddr::V6(v6)), "{priv_str}");
            let target = Target::Ipv6(v6, 443);
            assert_eq!(
                public_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Deny,
                "6to4+ISATAP private {priv_str} must be denied under private = false"
            );
            assert_eq!(
                public_policy.evaluate(&context(&domain, None, &[IpAddr::V6(v6)])),
                PolicyDecision::Deny,
                "resolved 6to4+ISATAP private {priv_str} must be denied under private = false"
            );
            // Private-allowed policy still permits non-metadata private targets.
            assert_eq!(
                private_policy.evaluate(&context(&target, None, &[])),
                PolicyDecision::Allow,
                "non-metadata 6to4+ISATAP private {priv_str} stays allowed under private = true"
            );
        }

        // Public 6to4 outer + public ISATAP inner remains allowed.
        let both_public: Ipv6Addr = "2002:5db8:d822::200:5efe:93.184.216.34".parse().unwrap();
        assert!(!is_metadata_service_ip(IpAddr::V6(both_public)));
        assert!(!is_private(IpAddr::V6(both_public)));
        assert_eq!(
            public_policy.evaluate(&context(&Target::Ipv6(both_public, 443), None, &[])),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn denies_gcp_oci_and_tencent_cloud_metadata_ips_even_when_private_allowed() {
        let mut allow_private = PolicyRule::new(PolicyDecision::Allow);
        allow_private.private = Some(true);
        let private_policy = PolicySet::new(vec![allow_private]);
        let domain = Target::Domain("cloud-imds.example".to_owned(), 80);

        let metadata_ips: [IpAddr; 10] = [
            // GCP Compute Engine IPv6 IMDS
            IpAddr::V6("fd20:ce::254".parse().unwrap()),
            // Oracle Cloud Infrastructure (OCI) IPv6 IMDS
            IpAddr::V6("fd00:c1::a9fe:a9fe".parse().unwrap()),
            // Oracle Compute Classic IPv4 IMDS + transition embeddings
            IpAddr::V4(Ipv4Addr::new(192, 0, 0, 192)),
            IpAddr::V6("::ffff:192.0.0.192".parse().unwrap()),
            IpAddr::V6("64:ff9b::192.0.0.192".parse().unwrap()),
            IpAddr::V6("2002:c000:00c0::1".parse().unwrap()),
            // Tencent Cloud CVM IPv4 IMDS + transition embeddings
            IpAddr::V4(Ipv4Addr::new(169, 254, 0, 23)),
            IpAddr::V6("::ffff:169.254.0.23".parse().unwrap()),
            IpAddr::V6("64:ff9b::169.254.0.23".parse().unwrap()),
            IpAddr::V6("2001:0:4136:e378:8000:63bf:5601:ffe8".parse().unwrap()),
        ];

        for ip in metadata_ips {
            assert!(
                is_metadata_service_ip(ip),
                "{ip} must be classified as IMDS"
            );
            let literal = match ip {
                IpAddr::V4(v4) => Target::Ipv4(v4, 80),
                IpAddr::V6(v6) => Target::Ipv6(v6, 80),
            };
            assert_eq!(
                private_policy.evaluate(&context(&literal, None, &[])),
                PolicyDecision::Deny,
                "literal IMDS {ip} must be hard-denied even under private = true"
            );
            assert_eq!(
                private_policy.evaluate_pre_resolve(&context(&literal, None, &[])),
                PreResolveDecision::DeniedWithoutResolution,
                "pre-resolve literal IMDS {ip} must be denied"
            );
            assert_eq!(
                private_policy.evaluate(&context(&domain, None, &[ip])),
                PolicyDecision::Deny,
                "domain resolving to IMDS {ip} must be hard-denied even under private = true"
            );
        }
    }

    #[test]
    fn pre_resolve_denies_domains_shadowed_by_private_or_public_deny_polarity() {
        let fqdn = Target::Domain("secret.internal.corp".to_owned(), 443);
        let pub_v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let priv_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let resolutions: [&[IpAddr]; 4] = [&[], &[pub_v4], &[priv_v4], &[pub_v4, priv_v4]];

        // 1. Blanket `deny private = true` shadows `allow private = true`.
        let shadowed_private = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
private = true

[[rules]]
action = "allow"
private = true
"#,
        )
        .unwrap();
        assert_eq!(
            shadowed_private.evaluate_pre_resolve(&context(&fqdn, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );
        for resolved in resolutions {
            assert_eq!(
                shadowed_private.evaluate(&context(&fqdn, None, resolved)),
                PolicyDecision::Deny
            );
        }

        // 2. Blanket `deny private = false` shadows public-only `allow` (default `private = false`).
        let shadowed_public = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
private = false

[[rules]]
action = "allow"
"#,
        )
        .unwrap();
        assert_eq!(
            shadowed_public.evaluate_pre_resolve(&context(&fqdn, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );
        for resolved in resolutions {
            assert_eq!(
                shadowed_public.evaluate(&context(&fqdn, None, resolved)),
                PolicyDecision::Deny
            );
        }

        // 3. Exhaustive `deny private = true` + `deny private = false` shadows any subsequent `allow`.
        let exhaustive_deny = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
private = true

[[rules]]
action = "deny"
private = false

[[rules]]
action = "allow"
private = true

[[rules]]
action = "allow"
"#,
        )
        .unwrap();
        assert_eq!(
            exhaustive_deny.evaluate_pre_resolve(&context(&fqdn, None, &[])),
            PreResolveDecision::DeniedWithoutResolution
        );
        for resolved in resolutions {
            assert_eq!(
                exhaustive_deny.evaluate(&context(&fqdn, None, resolved)),
                PolicyDecision::Deny
            );
        }
    }

    #[test]
    fn pre_resolve_preserves_needs_resolution_when_polarity_is_not_shadowed() {
        let fqdn = Target::Domain("secret.internal.corp".to_owned(), 443);
        let pub_v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let priv_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        // 1. `deny private = true` followed by `allow private = true` followed by public `allow`
        //    (public resolutions can still reach rule 3).
        let shadowed_then_public = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
private = true

[[rules]]
action = "allow"
private = true

[[rules]]
action = "allow"
"#,
        )
        .unwrap();
        assert_eq!(
            shadowed_then_public.evaluate_pre_resolve(&context(&fqdn, None, &[])),
            PreResolveDecision::NeedsResolution
        );
        assert_eq!(
            shadowed_then_public.evaluate(&context(&fqdn, None, &[pub_v4])),
            PolicyDecision::Allow
        );

        // 2. `deny private = false` does NOT shadow `allow private = true`.
        let deny_public_allow_private = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
private = false

[[rules]]
action = "allow"
private = true
"#,
        )
        .unwrap();
        assert_eq!(
            deny_public_allow_private.evaluate_pre_resolve(&context(&fqdn, None, &[])),
            PreResolveDecision::NeedsResolution
        );
        assert_eq!(
            deny_public_allow_private.evaluate(&context(&fqdn, None, &[priv_v4])),
            PolicyDecision::Allow
        );

        // 3. CIDR-scoped `deny private = true` does NOT shadow broader `allow private = true`.
        let cidr_deny_private = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
cidr = "10.0.0.0/8"
private = true

[[rules]]
action = "allow"
private = true
"#,
        )
        .unwrap();
        assert_eq!(
            cidr_deny_private.evaluate_pre_resolve(&context(&fqdn, None, &[])),
            PreResolveDecision::NeedsResolution
        );

        // 4. `deny private = true` scoped to a different `key_id` does NOT shadow `client-a`.
        let other_key_deny_private = PolicySet::from_toml(
            r#"
[[rules]]
action = "deny"
key_id = "other-client"
private = true

[[rules]]
action = "allow"
private = true
"#,
        )
        .unwrap();
        assert_eq!(
            other_key_deny_private.evaluate_pre_resolve(&context(&fqdn, None, &[])),
            PreResolveDecision::NeedsResolution
        );
    }
}
