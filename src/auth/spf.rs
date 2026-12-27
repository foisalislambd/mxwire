use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;

use serde::{Deserialize, Serialize};

use crate::auth::DnsResolver;

/// RFC 7208 maximum DNS-querying mechanisms per SPF evaluation.
pub const MAX_SPF_DNS_LOOKUPS: usize = 10;

/// RFC 7208 SPF evaluation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpfResult {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    TempError,
    PermError,
}

impl SpfResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::SoftFail => "softfail",
            Self::Neutral => "neutral",
            Self::None => "none",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Qualifier {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

impl Qualifier {
    fn to_result(self) -> SpfResult {
        match self {
            Self::Pass => SpfResult::Pass,
            Self::Fail => SpfResult::Fail,
            Self::SoftFail => SpfResult::SoftFail,
            Self::Neutral => SpfResult::Neutral,
        }
    }
}

/// Evaluate SPF (RFC 7208) for a connecting `client_ip` and sender `domain`.
pub async fn evaluate_spf<R: DnsResolver + ?Sized>(
    resolver: &R,
    client_ip: IpAddr,
    domain: &str,
) -> SpfResult {
    let mut lookups = 0usize;
    evaluate_spf_inner(resolver, client_ip, domain, &mut lookups).await
}

fn evaluate_spf_inner<'a, R: DnsResolver + ?Sized>(
    resolver: &'a R,
    client_ip: IpAddr,
    domain: &'a str,
    lookups: &'a mut usize,
) -> Pin<Box<dyn Future<Output = SpfResult> + Send + 'a>> {
    Box::pin(async move {
        let Ok(records) = resolver.lookup_txt(domain).await else {
            return SpfResult::TempError;
        };

        let spf_records: Vec<&String> = records
            .iter()
            .filter(|r| {
                let t = r.trim();
                t.eq_ignore_ascii_case("v=spf1")
                    || (t.len() > 7 && t[..7].eq_ignore_ascii_case("v=spf1 "))
            })
            .collect();

        if spf_records.is_empty() {
            return SpfResult::None;
        }
        if spf_records.len() > 1 {
            return SpfResult::PermError;
        }

        let record = spf_records[0];
        let mut redirect: Option<String> = None;

        for token in record.split_whitespace().skip(1) {
            if let Some(target) = token.strip_prefix("redirect=") {
                redirect = Some(target.to_string());
                continue;
            }
            if token.starts_with("exp=") {
                continue;
            }

            let (qualifier, mech) = parse_qualifier(token);
            if mech.eq_ignore_ascii_case("all") {
                return qualifier.to_result();
            }

            if let Some(spec) = strip_prefix_ci(mech, "ip4:") {
                if let IpAddr::V4(v4) = client_ip {
                    match matches_ipv4_cidr(v4, spec) {
                        Ok(true) => return qualifier.to_result(),
                        Ok(false) => continue,
                        Err(()) => return SpfResult::PermError,
                    }
                }
                continue;
            }

            if let Some(spec) = strip_prefix_ci(mech, "ip6:") {
                if let IpAddr::V6(v6) = client_ip {
                    match matches_ipv6_cidr(v6, spec) {
                        Ok(true) => return qualifier.to_result(),
                        Ok(false) => continue,
                        Err(()) => return SpfResult::PermError,
                    }
                }
                continue;
            }

            if let Some(include_domain) = strip_prefix_ci(mech, "include:") {
                *lookups += 1;
                if *lookups > MAX_SPF_DNS_LOOKUPS {
                    return SpfResult::PermError;
                }
                match evaluate_spf_inner(resolver, client_ip, include_domain, lookups).await {
                    SpfResult::Pass => return qualifier.to_result(),
                    SpfResult::TempError => return SpfResult::TempError,
                    SpfResult::PermError | SpfResult::None => return SpfResult::PermError,
                    SpfResult::Fail | SpfResult::SoftFail | SpfResult::Neutral => continue,
                }
            }

            if mech.eq_ignore_ascii_case("a") || strip_prefix_ci(mech, "a:").is_some() {
                *lookups += 1;
                if *lookups > MAX_SPF_DNS_LOOKUPS {
                    return SpfResult::PermError;
                }
                let target = strip_prefix_ci(mech, "a:").unwrap_or(domain);
                let target_host = target.split('/').next().unwrap_or(domain);
                if ip_matches_host(resolver, client_ip, target_host).await {
                    return qualifier.to_result();
                }
                continue;
            }

            if mech.eq_ignore_ascii_case("mx") || strip_prefix_ci(mech, "mx:").is_some() {
                *lookups += 1;
                if *lookups > MAX_SPF_DNS_LOOKUPS {
                    return SpfResult::PermError;
                }
                let target = strip_prefix_ci(mech, "mx:").unwrap_or(domain);
                let target_host = target.split('/').next().unwrap_or(domain);
                if let Ok(exchanges) = resolver.lookup_mx(target_host).await {
                    for ex in exchanges {
                        if ip_matches_host(resolver, client_ip, &ex).await {
                            return qualifier.to_result();
                        }
                    }
                }
            }
        }

        if let Some(target) = redirect {
            *lookups += 1;
            if *lookups > MAX_SPF_DNS_LOOKUPS {
                return SpfResult::PermError;
            }
            return evaluate_spf_inner(resolver, client_ip, &target, lookups).await;
        }

        SpfResult::Neutral
    })
}

async fn ip_matches_host<R: DnsResolver + ?Sized>(
    resolver: &R,
    client_ip: IpAddr,
    host: &str,
) -> bool {
    match client_ip {
        IpAddr::V4(v4) => resolver
            .lookup_a(host)
            .await
            .is_ok_and(|addrs| addrs.contains(&v4)),
        IpAddr::V6(v6) => resolver
            .lookup_aaaa(host)
            .await
            .is_ok_and(|addrs| addrs.contains(&v6)),
    }
}

fn parse_qualifier(token: &str) -> (Qualifier, &str) {
    if let Some(rest) = token.strip_prefix('+') {
        (Qualifier::Pass, rest)
    } else if let Some(rest) = token.strip_prefix('-') {
        (Qualifier::Fail, rest)
    } else if let Some(rest) = token.strip_prefix('~') {
        (Qualifier::SoftFail, rest)
    } else if let Some(rest) = token.strip_prefix('?') {
        (Qualifier::Neutral, rest)
    } else {
        (Qualifier::Pass, token)
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn matches_ipv4_cidr(ip: Ipv4Addr, spec: &str) -> Result<bool, ()> {
    let (addr_str, prefix_len) = match spec.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().map_err(|_| ())?),
        None => (spec, 32),
    };
    if prefix_len > 32 {
        return Err(());
    }
    let net: Ipv4Addr = addr_str.parse().map_err(|_| ())?;
    if prefix_len == 0 {
        return Ok(true);
    }
    let mask = !0u32 << (32 - prefix_len);
    Ok((u32::from(ip) & mask) == (u32::from(net) & mask))
}

fn matches_ipv6_cidr(ip: Ipv6Addr, spec: &str) -> Result<bool, ()> {
    let (addr_str, prefix_len) = match spec.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().map_err(|_| ())?),
        None => (spec, 128),
    };
    if prefix_len > 128 {
        return Err(());
    }
    let net: Ipv6Addr = addr_str.parse().map_err(|_| ())?;
    if prefix_len == 0 {
        return Ok(true);
    }
    let mask = !0u128 << (128 - prefix_len);
    Ok((u128::from(ip) & mask) == (u128::from(net) & mask))
}
