use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::{Resolver, TokioResolver};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::client::{AuthCredentials, ClientError};

/// A candidate mail exchanger target for outbound delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MxTarget {
    pub exchange: String,
    pub preference: u16,
    pub port: u16,
}

impl MxTarget {
    pub fn new(exchange: impl Into<String>, preference: u16, port: u16) -> Self {
        Self {
            exchange: exchange.into(),
            preference,
            port,
        }
    }
}

/// Pluggable async MX routing resolver.
#[async_trait]
pub trait MxResolver: Send + Sync {
    /// Resolve MX targets for `domain`, ordered by ascending preference.
    async fn resolve_mx(&self, domain: &str) -> Result<Vec<MxTarget>, ClientError>;
}

/// Production DNS MX resolver backed by Hickory DNS with priority sorting
/// and RFC 5321 §5.1 implicit A/AAAA fallback when no MX records exist.
#[derive(Clone)]
pub struct HickoryMxResolver {
    resolver: Arc<TokioResolver>,
    default_port: u16,
}

impl std::fmt::Debug for HickoryMxResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HickoryMxResolver")
            .field("default_port", &self.default_port)
            .finish_non_exhaustive()
    }
}

impl HickoryMxResolver {
    /// Create a resolver using system DNS configuration, falling back to Hickory defaults.
    pub fn from_system(default_port: u16) -> Self {
        let resolver = TokioResolver::builder_tokio()
            .and_then(hickory_resolver::ResolverBuilder::build)
            .unwrap_or_else(|_| {
                Resolver::builder_with_config(
                    ResolverConfig::default(),
                    TokioRuntimeProvider::default(),
                )
                .with_options(ResolverOpts::default())
                .build()
                .expect("default resolver config is valid")
            });
        Self {
            resolver: Arc::new(resolver),
            default_port,
        }
    }
}

#[async_trait]
impl MxResolver for HickoryMxResolver {
    async fn resolve_mx(&self, domain: &str) -> Result<Vec<MxTarget>, ClientError> {
        let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if dom.is_empty() {
            return Err(ClientError::NoMxTargets(dom));
        }

        if let Ok(lookup) = self.resolver.mx_lookup(format!("{dom}.")).await {
            let mut targets: Vec<MxTarget> = lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::MX(mx) => Some(mx),
                    _ => None,
                })
                .filter_map(|mx| {
                    let host = mx.exchange.to_utf8().trim_end_matches('.').to_string();
                    // RFC 7505 null MX ("0 .") means domain does not accept email.
                    if host.is_empty() {
                        None
                    } else {
                        Some(MxTarget::new(host, mx.preference, self.default_port))
                    }
                })
                .collect();

            if !targets.is_empty() {
                targets.sort_by_key(|t| t.preference);
                return Ok(targets);
            }
        }

        // RFC 5321 §5.1 fallback: check A / AAAA records for the domain itself.
        debug!(%dom, "no MX records found; attempting A/AAAA fallback");
        let has_ip = self
            .resolver
            .lookup_ip(format!("{dom}."))
            .await
            .is_ok_and(|ips| ips.iter().next().is_some());

        if has_ip {
            Ok(vec![MxTarget::new(dom, 0, self.default_port)])
        } else {
            Err(ClientError::NoMxTargets(dom))
        }
    }
}

/// Static MX resolver for smarthost relays, split-horizon routing, and integration tests.
#[derive(Debug, Clone, Default)]
pub struct StaticMxResolver {
    routes: HashMap<String, Vec<MxTarget>>,
    default_relay: Option<MxTarget>,
}

impl StaticMxResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default_relay(mut self, target: MxTarget) -> Self {
        self.default_relay = Some(target);
        self
    }

    pub fn add_route(&mut self, domain: &str, mut targets: Vec<MxTarget>) {
        targets.sort_by_key(|t| t.preference);
        self.routes.insert(domain.to_ascii_lowercase(), targets);
    }
}

#[async_trait]
impl MxResolver for StaticMxResolver {
    async fn resolve_mx(&self, domain: &str) -> Result<Vec<MxTarget>, ClientError> {
        let key = domain.to_ascii_lowercase();
        if let Some(targets) = self.routes.get(&key) {
            return Ok(targets.clone());
        }
        if let Some(relay) = &self.default_relay {
            return Ok(vec![relay.clone()]);
        }
        Err(ClientError::NoMxTargets(key))
    }
}

/// Mailcow-style sender-dependent relayhost configuration.
#[derive(Debug, Clone)]
pub struct RelayHost {
    pub target: MxTarget,
    pub auth: Option<AuthCredentials>,
    pub implicit_tls: bool,
    /// Explicit TLS level for this relay hop; `None` = global level
    /// (or recipient-domain policy map when one matches).
    pub tls_level: Option<crate::tls::TlsSecurityLevel>,
}

/// Lookup table mapping exact sender addresses (`alice@example.com`) or sender domains
/// (`@example.com`) to an authenticated relayhost.
#[derive(Debug, Clone, Default)]
pub struct SenderRelayMap {
    exact_senders: HashMap<String, RelayHost>,
    sender_domains: HashMap<String, RelayHost>,
}

impl SenderRelayMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a relayhost rule for either an exact sender (`user@domain`) or domain (`@domain`).
    pub fn add_rule(&mut self, key: &str, relay: RelayHost) {
        let norm = key.trim().to_ascii_lowercase();
        if let Some(dom) = norm.strip_prefix('@') {
            self.sender_domains.insert(dom.to_string(), relay);
        } else {
            self.exact_senders.insert(norm, relay);
        }
    }

    /// Find the matching relayhost for a given envelope sender.
    pub fn lookup(&self, sender: &str) -> Option<&RelayHost> {
        let norm = sender.trim().to_ascii_lowercase();
        if let Some(r) = self.exact_senders.get(&norm) {
            return Some(r);
        }
        if let Some((_, dom)) = norm.split_once('@') {
            return self.sender_domains.get(dom);
        }
        None
    }
}
