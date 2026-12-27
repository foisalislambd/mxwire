use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::auth::AuthError;

/// Async DNS resolver trait for SPF, DKIM, and DMARC lookups.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, AuthError>;
    async fn lookup_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, AuthError>;
    async fn lookup_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, AuthError>;
    async fn lookup_mx(&self, name: &str) -> Result<Vec<String>, AuthError>;
}

/// Deterministic in-memory DNS resolver for unit tests and offline policy verification.
#[derive(Debug, Clone, Default)]
pub struct MemoryDnsResolver {
    txt: Arc<RwLock<HashMap<String, Vec<String>>>>,
    a: Arc<RwLock<HashMap<String, Vec<Ipv4Addr>>>>,
    aaaa: Arc<RwLock<HashMap<String, Vec<Ipv6Addr>>>>,
    mx: Arc<RwLock<HashMap<String, Vec<String>>>>,
}

impl MemoryDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn add_txt(&self, name: &str, value: impl Into<String>) {
        self.txt
            .write()
            .await
            .entry(normalize(name))
            .or_default()
            .push(value.into());
    }

    pub async fn add_a(&self, name: &str, addr: Ipv4Addr) {
        self.a
            .write()
            .await
            .entry(normalize(name))
            .or_default()
            .push(addr);
    }

    pub async fn add_aaaa(&self, name: &str, addr: Ipv6Addr) {
        self.aaaa
            .write()
            .await
            .entry(normalize(name))
            .or_default()
            .push(addr);
    }

    pub async fn add_mx(&self, name: &str, exchange: impl Into<String>) {
        self.mx
            .write()
            .await
            .entry(normalize(name))
            .or_default()
            .push(exchange.into());
    }
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[async_trait]
impl DnsResolver for MemoryDnsResolver {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, AuthError> {
        Ok(self
            .txt
            .read()
            .await
            .get(&normalize(name))
            .cloned()
            .unwrap_or_default())
    }

    async fn lookup_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, AuthError> {
        Ok(self
            .a
            .read()
            .await
            .get(&normalize(name))
            .cloned()
            .unwrap_or_default())
    }

    async fn lookup_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, AuthError> {
        Ok(self
            .aaaa
            .read()
            .await
            .get(&normalize(name))
            .cloned()
            .unwrap_or_default())
    }

    async fn lookup_mx(&self, name: &str) -> Result<Vec<String>, AuthError> {
        Ok(self
            .mx
            .read()
            .await
            .get(&normalize(name))
            .cloned()
            .unwrap_or_default())
    }
}

/// Production DNS resolver backed by Hickory (system resolver config),
/// used by the daemon for inbound ARC/DKIM/SPF verification.
#[derive(Clone)]
pub struct HickoryDnsResolver {
    resolver: Arc<hickory_resolver::TokioResolver>,
}

impl std::fmt::Debug for HickoryDnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HickoryDnsResolver").finish_non_exhaustive()
    }
}

impl HickoryDnsResolver {
    /// Create a resolver using system DNS configuration, falling back to
    /// Hickory defaults when `/etc/resolv.conf` is unreadable.
    pub fn from_system() -> Self {
        use hickory_resolver::config::{ResolverConfig, ResolverOpts};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        use hickory_resolver::Resolver;
        let resolver = hickory_resolver::TokioResolver::builder_tokio()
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
        }
    }
}

#[async_trait]
impl DnsResolver for HickoryDnsResolver {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, AuthError> {
        use hickory_resolver::proto::rr::RData;
        let query = format!("{}.", normalize(name));
        match self.resolver.txt_lookup(query).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                            .collect::<String>(),
                    ),
                    _ => None,
                })
                .collect()),
            // NXDOMAIN / no data is a definitive empty answer, not a
            // transient failure: callers treat it as "no record".
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(AuthError::DnsLookup {
                name: name.to_string(),
                reason: e.to_string(),
            }),
        }
    }

    async fn lookup_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, AuthError> {
        let query = format!("{}.", normalize(name));
        match self.resolver.ipv4_lookup(query).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    hickory_resolver::proto::rr::RData::A(a) => Some(a.0),
                    _ => None,
                })
                .collect()),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(AuthError::DnsLookup {
                name: name.to_string(),
                reason: e.to_string(),
            }),
        }
    }

    async fn lookup_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, AuthError> {
        let query = format!("{}.", normalize(name));
        match self.resolver.ipv6_lookup(query).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    hickory_resolver::proto::rr::RData::AAAA(a) => Some(a.0),
                    _ => None,
                })
                .collect()),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(AuthError::DnsLookup {
                name: name.to_string(),
                reason: e.to_string(),
            }),
        }
    }

    async fn lookup_mx(&self, name: &str) -> Result<Vec<String>, AuthError> {
        let query = format!("{}.", normalize(name));
        match self.resolver.mx_lookup(query).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    hickory_resolver::proto::rr::RData::MX(mx) => {
                        Some(mx.exchange.to_utf8().trim_end_matches('.').to_string())
                    }
                    _ => None,
                })
                .collect()),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(AuthError::DnsLookup {
                name: name.to_string(),
                reason: e.to_string(),
            }),
        }
    }
}
