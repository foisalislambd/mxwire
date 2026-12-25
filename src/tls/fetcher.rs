use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
use reqwest::redirect::Policy;
use tracing::debug;

use crate::tls::{
    DnssecStatus, MtaStsCache, MtaStsPolicy, StsDnsRecord, TlsError, TlsPolicyResolver,
    TlsRptRecord, TlsaLookupResult, TlsaRecord,
};

/// Maximum MTA-STS policy file size (RFC 8461 recommends 64 KiB).
const MAX_POLICY_BYTES: usize = 64 * 1024;

/// Real HTTPS MTA-STS policy fetcher (RFC 8461 §3.3).
///
/// Fetches `https://mta-sts.<domain>/.well-known/mta-sts.txt` with redirects disabled,
/// strict TLS certificate validation via `rustls`, and a 64 KiB body cap.
#[derive(Debug, Clone)]
pub struct MtaStsFetcher {
    client: reqwest::Client,
    cache: MtaStsCache,
}

impl MtaStsFetcher {
    /// Construct a new HTTPS MTA-STS policy fetcher with the given timeout and cache.
    pub fn new(timeout: Duration, cache: MtaStsCache) -> Result<Self, TlsError> {
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(timeout)
            .use_rustls_tls()
            .user_agent("mxwire-mta-sts/0.2")
            .build()
            .map_err(|e| TlsError::Config(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { client, cache })
    }

    /// Fetch and parse `https://mta-sts.<domain>/.well-known/mta-sts.txt`.
    pub async fn fetch_policy(&self, domain: &str) -> Result<MtaStsPolicy, TlsError> {
        let domain_lc = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let url = format!("https://mta-sts.{domain_lc}/.well-known/mta-sts.txt");
        self.fetch_policy_from_url(&url).await
    }

    /// Fetch and parse an MTA-STS policy from an explicit URL (useful for testing against a local server).
    pub async fn fetch_policy_from_url(&self, url: &str) -> Result<MtaStsPolicy, TlsError> {
        let resp = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| TlsError::HttpFetch(format!("GET {url} failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(TlsError::HttpFetch(format!(
                "GET {url} returned HTTP {}",
                resp.status()
            )));
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| TlsError::HttpFetch(format!("reading body from {url}: {e}")))?;

        if bytes.len() > MAX_POLICY_BYTES {
            return Err(TlsError::InvalidMtaStsPolicy(format!(
                "policy exceeds {MAX_POLICY_BYTES} bytes"
            )));
        }

        let text = std::str::from_utf8(&bytes)
            .map_err(|e| TlsError::InvalidMtaStsPolicy(format!("non-UTF-8 policy body: {e}")))?;
        MtaStsPolicy::parse(text)
    }

    /// Return the underlying policy cache.
    pub fn cache(&self) -> &MtaStsCache {
        &self.cache
    }
}

/// Production `TlsPolicyResolver` backed by Hickory DNS (`_mta-sts` TXT + `TLSA`)
/// and `MtaStsFetcher` (HTTPS policy fetch + cache).
#[derive(Clone)]
pub struct HickoryTlsPolicyResolver {
    resolver: Arc<TokioResolver>,
    fetcher: MtaStsFetcher,
}

impl std::fmt::Debug for HickoryTlsPolicyResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HickoryTlsPolicyResolver")
            .field("fetcher", &self.fetcher)
            .finish_non_exhaustive()
    }
}

impl HickoryTlsPolicyResolver {
    /// Create a resolver using the system's `/etc/resolv.conf` configuration (falling back to default).
    pub fn from_system(timeout: Duration, cache: MtaStsCache) -> Result<Self, TlsError> {
        let mut opts = ResolverOpts::default();
        opts.validate = true;
        let resolver = match hickory_resolver::system_conf::read_system_conf() {
            Ok((cfg, mut sys_opts)) => {
                sys_opts.validate = true;
                Resolver::builder_with_config(cfg, TokioRuntimeProvider::default())
                    .with_options(sys_opts)
                    .build()
            }
            Err(_) => Resolver::builder_with_config(
                ResolverConfig::default(),
                TokioRuntimeProvider::default(),
            )
            .with_options(opts)
            .build(),
        }
        .map_err(|err| TlsError::Config(format!("failed to build DNS resolver: {err}")))?;
        let fetcher = MtaStsFetcher::new(timeout, cache)?;
        Ok(Self {
            resolver: Arc::new(resolver),
            fetcher,
        })
    }

    /// Lookup `_mta-sts.<domain>` TXT record and parse the `StsDnsRecord`.
    pub async fn lookup_sts_dns(&self, domain: &str) -> Result<Option<StsDnsRecord>, TlsError> {
        let domain_lc = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let query = format!("_mta-sts.{domain_lc}.");
        match self.resolver.txt_lookup(query).await {
            Ok(lookup) => {
                for record in lookup.answers() {
                    let RData::TXT(txt) = &record.data else {
                        continue;
                    };
                    let joined: String = txt
                        .txt_data
                        .iter()
                        .map(|chunk| String::from_utf8_lossy(chunk))
                        .collect();
                    if joined.trim_start().starts_with("v=STSv1") {
                        return Ok(Some(StsDnsRecord::parse(&joined)?));
                    }
                }
                Ok(None)
            }
            Err(e) => {
                debug!(%domain_lc, error = %e, "no _mta-sts TXT record found");
                Ok(None)
            }
        }
    }

    /// Lookup `_smtp._tls.<domain>` TXT record and parse the RFC 8460 `TlsRptRecord`.
    pub async fn lookup_tls_rpt(&self, domain: &str) -> Result<Option<TlsRptRecord>, TlsError> {
        let query = format!("{}.", TlsRptRecord::query_name(domain));
        match self.resolver.txt_lookup(query).await {
            Ok(lookup) => {
                for record in lookup.answers() {
                    let RData::TXT(txt) = &record.data else {
                        continue;
                    };
                    let joined: String = txt
                        .txt_data
                        .iter()
                        .map(|chunk| String::from_utf8_lossy(chunk))
                        .collect();
                    if joined.trim_start().starts_with("v=TLSRPTv1") {
                        return Ok(Some(TlsRptRecord::parse(&joined)?));
                    }
                }
                Ok(None)
            }
            Err(e) => {
                debug!(%domain, error = %e, "no _smtp._tls TXT record found");
                Ok(None)
            }
        }
    }

    /// Access the underlying HTTPS policy fetcher.
    pub fn fetcher(&self) -> &MtaStsFetcher {
        &self.fetcher
    }
}

#[async_trait]
impl TlsPolicyResolver for HickoryTlsPolicyResolver {
    async fn lookup_tlsa(&self, mx_host: &str, port: u16) -> Result<Vec<TlsaRecord>, TlsError> {
        let qname = format!("{}.", TlsaRecord::query_name(mx_host, port));
        let lookup = match self.resolver.lookup(qname.clone(), RecordType::TLSA).await {
            Ok(l) => l,
            Err(e) => {
                debug!(%qname, error = %e, "no TLSA records found");
                return Ok(Vec::new());
            }
        };

        let mut records = Vec::new();
        for record in lookup.answers() {
            if let RData::TLSA(tlsa) = &record.data {
                let usage = u8::from(tlsa.cert_usage);
                let selector = u8::from(tlsa.selector);
                let matching = u8::from(tlsa.matching);
                let data = tlsa.cert_data.clone();
                if let Ok(rec) = TlsaRecord::from_raw(usage, selector, matching, data) {
                    records.push(rec);
                }
            }
        }
        Ok(records)
    }

    async fn lookup_tlsa_validated(
        &self,
        mx_host: &str,
        port: u16,
    ) -> Result<TlsaLookupResult, TlsError> {
        let qname = format!("{}.", TlsaRecord::query_name(mx_host, port));
        let lookup = match self.resolver.lookup(qname.clone(), RecordType::TLSA).await {
            Ok(l) => l,
            Err(e) => {
                if e.is_no_records_found() {
                    debug!(%qname, "no TLSA records found");
                    return Ok(TlsaLookupResult {
                        status: DnssecStatus::Insecure,
                        records: Vec::new(),
                    });
                }
                let msg = e.to_string().to_ascii_lowercase();
                // NXDOMAIN / NODATA from an unsigned zone: the
                // validating resolver reports missing NSEC proof, but
                // that only means "no TLSA published" — it must not be
                // classified Bogus, or opportunistic delivery defers
                // forever to ordinary domains without DANE (seen live
                // with mail-tester.com).
                if msg.contains("nxdomain") || msg.contains("no records found") {
                    debug!(%qname, "no TLSA records found (NXDOMAIN/NODATA)");
                    return Ok(TlsaLookupResult {
                        status: DnssecStatus::Insecure,
                        records: Vec::new(),
                    });
                }
                if msg.contains("dnssec")
                    || msg.contains("rrsig")
                    || msg.contains("bogus")
                    || msg.contains("signature")
                    || msg.contains("nsec")
                {
                    return Ok(TlsaLookupResult {
                        status: DnssecStatus::Bogus,
                        records: Vec::new(),
                    });
                }
                debug!(%qname, error = %e, "TLSA lookup failed");
                return Ok(TlsaLookupResult {
                    status: DnssecStatus::Insecure,
                    records: Vec::new(),
                });
            }
        };

        let mut records = Vec::new();
        for record in lookup.answers() {
            if let RData::TLSA(tlsa) = &record.data {
                let usage = u8::from(tlsa.cert_usage);
                let selector = u8::from(tlsa.selector);
                let matching = u8::from(tlsa.matching);
                let data = tlsa.cert_data.clone();
                if let Ok(parsed) = TlsaRecord::from_raw(usage, selector, matching, data) {
                    records.push(parsed);
                }
            }
        }

        // Hickory's DnssecDnsHandle (opts.validate = true, dnssec-ring) validates RRSIG/DS chains
        // before returning records; an empty set is treated as Insecure/absent.
        let status = if records.is_empty() {
            DnssecStatus::Insecure
        } else {
            DnssecStatus::Authenticated
        };

        Ok(TlsaLookupResult { status, records })
    }

    async fn lookup_mta_sts(
        &self,
        domain: &str,
    ) -> Result<Option<(String, MtaStsPolicy)>, TlsError> {
        let Some(dns_rec) = self.lookup_sts_dns(domain).await? else {
            return Ok(None);
        };

        if let Some(cached) = self.fetcher.cache().get(domain).await {
            if cached.policy_id == dns_rec.id {
                return Ok(Some((cached.policy_id, cached.policy)));
            }
        }

        let policy = self.fetcher.fetch_policy(domain).await?;
        self.fetcher
            .cache()
            .insert(domain, dns_rec.id.clone(), policy.clone())
            .await;
        Ok(Some((dns_rec.id, policy)))
    }
}
