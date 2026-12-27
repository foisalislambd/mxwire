use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::tls::{
    DnssecStatus, MtaStsCache, MtaStsPolicy, StsMode, TlsError, TlsaLookupResult, TlsaRecord,
};

/// Outbound SMTP TLS security level (modeled after Postfix + postfix-tlspol).
///
/// Two roles share this enum, and the distinction matters:
///
/// * As the **configured default** (`[outbound] tls_level`), `May`, `Dane`
///   and `MtaSts` are all opportunistic baselines: [`PolicyEngine`] consults
///   DANE TLSA and MTA-STS per recipient domain and only upgrades to a
///   mandatory level when the domain actually publishes an authenticated
///   TLSA set or an MTA-STS `enforce` policy. A domain with neither gets
///   Postfix `smtp_tls_security_level = may` behaviour — try STARTTLS, and
///   on handshake/certificate failure retry once in plaintext instead of
///   deferring forever (e.g. a remote MX with an expired certificate).
/// * As an **effective per-domain level** returned by [`PolicyEngine`] (or
///   set explicitly by an operator), `Encrypt`, `DaneOnly`, `MtaSts` and
///   `Verify` are mandatory: TLS failure defers the message (bounded by the
///   queue retry policy) and never falls back to plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsSecurityLevel {
    /// Plaintext only (never use STARTTLS).
    None,
    /// Opportunistic STARTTLS; fall back to plaintext if unavailable or broken.
    May,
    /// Mandatory TLS encryption; certificate verification optional.
    Encrypt,
    /// DANE-authenticated TLS if TLSA records exist, else opportunistic.
    Dane,
    /// Mandatory DANE-authenticated TLS.
    DaneOnly,
    /// MTA-STS enforced TLS with PKIX verification and MX pattern matching.
    /// As a configured default this means "enforce MTA-STS where published,
    /// opportunistic elsewhere", not "verify every MX".
    MtaSts,
    /// Mandatory PKIX-verified TLS.
    Verify,
}

impl TlsSecurityLevel {
    /// Whether this (effective) level mandates TLS: a STARTTLS or
    /// certificate failure must defer, never fall back to plaintext.
    pub fn requires_tls(self) -> bool {
        matches!(
            self,
            Self::Encrypt | Self::DaneOnly | Self::MtaSts | Self::Verify
        )
    }

    /// Whether a STARTTLS handshake/certificate failure may be retried once
    /// in plaintext (Postfix `may` semantics). Only the opportunistic
    /// levels allow this; `None` never attempts TLS in the first place.
    pub fn allows_plaintext_fallback(self) -> bool {
        matches!(self, Self::May | Self::Dane)
    }

    /// Whether a configured default at this level should consult the
    /// per-domain DANE/MTA-STS policy engine before delivery. Explicit
    /// operator levels (`None`/`Encrypt`/`Verify`/`DaneOnly`) win as-is and
    /// are never weakened (or upgraded) by a published policy.
    pub fn consults_policy(self) -> bool {
        matches!(self, Self::May | Self::Dane | Self::MtaSts)
    }
}

/// Source that determined the effective TLS policy for a destination domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsPolicySource {
    Default,
    Dane(Vec<TlsaRecord>),
    MtaSts(MtaStsPolicy),
}

/// Resolved TLS policy to enforce when delivering to a destination domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveTlsPolicy {
    pub domain: String,
    pub level: TlsSecurityLevel,
    pub require_tls: bool,
    pub verify_cert: bool,
    pub source: TlsPolicySource,
}

/// Pluggable async lookup backend for DANE TLSA and MTA-STS policy resolution.
#[async_trait]
pub trait TlsPolicyResolver: Send + Sync {
    /// Resolve DANE TLSA records for `mx_host:port`.
    async fn lookup_tlsa(&self, mx_host: &str, port: u16) -> Result<Vec<TlsaRecord>, TlsError>;

    /// Resolve DNSSEC-validated DANE TLSA records along with their DNSSEC status (RFC 7672 §2.1.1).
    async fn lookup_tlsa_validated(
        &self,
        mx_host: &str,
        port: u16,
    ) -> Result<TlsaLookupResult, TlsError> {
        let records = self.lookup_tlsa(mx_host, port).await?;
        let status = if records.is_empty() {
            DnssecStatus::Insecure
        } else {
            DnssecStatus::Authenticated
        };
        Ok(TlsaLookupResult { status, records })
    }

    /// Resolve an MTA-STS policy for `domain`, if published.
    async fn lookup_mta_sts(
        &self,
        domain: &str,
    ) -> Result<Option<(String, MtaStsPolicy)>, TlsError>;
}

/// Combined TLS policy engine replacing `postfix-tlspol`.
///
/// Resolution order follows RFC 8461 §2:
/// 1. DNSSEC-validated DANE TLSA records take precedence over MTA-STS.
/// 2. If no DANE records exist, consult the MTA-STS cache / resolver.
/// 3. Otherwise fall back to the configured default security level.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    default_level: TlsSecurityLevel,
    sts_cache: MtaStsCache,
}

impl PolicyEngine {
    pub fn new(default_level: TlsSecurityLevel) -> Self {
        Self {
            default_level,
            sts_cache: MtaStsCache::new(),
        }
    }

    pub fn cache(&self) -> &MtaStsCache {
        &self.sts_cache
    }

    /// Resolve the effective outbound TLS policy for `domain` and target `mx_host`.
    pub async fn resolve<R: TlsPolicyResolver + ?Sized>(
        &self,
        resolver: &R,
        domain: &str,
        mx_host: &str,
        port: u16,
    ) -> Result<EffectiveTlsPolicy, TlsError> {
        let domain_lc = domain.to_ascii_lowercase();

        // 1. DANE takes precedence over MTA-STS (RFC 8461 §2 / RFC 7672 §2.1.1).
        let tlsa_res = resolver.lookup_tlsa_validated(mx_host, port).await?;
        match tlsa_res.status {
            DnssecStatus::Bogus
                if tlsa_res.records.is_empty() && self.default_level.consults_policy() =>
            {
                // Bogus with no TLSA records under an opportunistic
                // default: nothing was published to enforce, so fall
                // through to MTA-STS / opportunistic May instead of
                // deferring mail to domains without DANE. Bogus with
                // actual records (below) still fails closed.
                tracing::warn!(
                    domain = %domain_lc,
                    mx_host,
                    "TLSA DNSSEC Bogus with no records; treating as no DANE under opportunistic policy"
                );
            }
            DnssecStatus::Bogus => {
                return Err(TlsError::PolicyViolation {
                    domain: domain_lc,
                    reason: format!(
                        "DNSSEC validation failed (Bogus) for TLSA records of {mx_host}:{port}"
                    ),
                });
            }
            DnssecStatus::Authenticated if !tlsa_res.records.is_empty() => {
                return Ok(EffectiveTlsPolicy {
                    domain: domain_lc,
                    level: TlsSecurityLevel::DaneOnly,
                    require_tls: true,
                    verify_cert: true,
                    source: TlsPolicySource::Dane(tlsa_res.records),
                });
            }
            DnssecStatus::Insecure | DnssecStatus::Authenticated => {
                if self.default_level == TlsSecurityLevel::DaneOnly {
                    return Err(TlsError::PolicyViolation {
                        domain: domain_lc,
                        reason: format!(
                            "DANE-only policy requires DNSSEC-authenticated TLSA records for {mx_host}:{port}"
                        ),
                    });
                }
            }
        }

        // 2. Check cached or fresh MTA-STS policy.
        let sts_policy = if let Some(cached) = self.sts_cache.get(&domain_lc).await {
            Some(cached.policy)
        } else if let Some((id, policy)) = resolver.lookup_mta_sts(&domain_lc).await? {
            self.sts_cache.insert(&domain_lc, id, policy.clone()).await;
            Some(policy)
        } else {
            None
        };

        if let Some(policy) = sts_policy {
            match policy.mode {
                StsMode::Enforce => {
                    if !policy.matches_mx(mx_host) {
                        return Err(TlsError::PolicyViolation {
                            domain: domain_lc,
                            reason: format!("MX host '{mx_host}' is not allowed by MTA-STS policy"),
                        });
                    }
                    return Ok(EffectiveTlsPolicy {
                        domain: domain_lc,
                        level: TlsSecurityLevel::MtaSts,
                        require_tls: true,
                        verify_cert: true,
                        source: TlsPolicySource::MtaSts(policy),
                    });
                }
                StsMode::Testing => {
                    // Testing mode never enforces, but it must not weaken an
                    // explicit stricter operator default either.
                    if !self.default_level.requires_tls() {
                        return Ok(EffectiveTlsPolicy {
                            domain: domain_lc,
                            level: TlsSecurityLevel::May,
                            require_tls: false,
                            verify_cert: false,
                            source: TlsPolicySource::MtaSts(policy),
                        });
                    }
                }
                StsMode::None => {}
            }
        }

        // 3. No authenticated DANE and no MTA-STS enforce policy: fall back
        // to the configured default. `MtaSts`/`Dane` as defaults mean
        // "enforce where published" (handled above), so with nothing
        // published the effective level is opportunistic `May` — an expired
        // or broken remote certificate must not defer mail to a domain that
        // never asked for enforcement.
        let (level, require_tls, verify_cert) = match self.default_level {
            TlsSecurityLevel::None => (TlsSecurityLevel::None, false, false),
            TlsSecurityLevel::May | TlsSecurityLevel::Dane | TlsSecurityLevel::MtaSts => {
                (TlsSecurityLevel::May, false, false)
            }
            TlsSecurityLevel::Encrypt => (TlsSecurityLevel::Encrypt, true, false),
            TlsSecurityLevel::DaneOnly => (TlsSecurityLevel::DaneOnly, true, true),
            TlsSecurityLevel::Verify => (TlsSecurityLevel::Verify, true, true),
        };

        Ok(EffectiveTlsPolicy {
            domain: domain_lc,
            level,
            require_tls,
            verify_cert,
            source: TlsPolicySource::Default,
        })
    }
}

/// Operator TLS policy map (Postfix `smtp_tls_policy_maps`): per
/// recipient-domain TLS security level from mailox-generated config,
/// enforced on outbound delivery. Precedence: exact domain >
/// `.parent.domain` (subdomains) > `*` default. A map entry wins over
/// the global `[outbound] tls_level`; `may`/`dane`/`mta_sts` entries
/// still consult DANE/MTA-STS publication, explicit levels
/// (`none`/`encrypt`/`verify`/`dane_only`) are enforced as-is.
#[derive(Debug, Clone, Default)]
pub struct TlsPolicyMap {
    rules: std::sync::Arc<
        tokio::sync::RwLock<std::collections::HashMap<String, TlsSecurityLevel>>,
    >,
}

impl TlsPolicyMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn add_rule(&self, pattern: &str, level: TlsSecurityLevel) {
        self.rules
            .write()
            .await
            .insert(pattern.trim().to_ascii_lowercase(), level);
    }

    /// Atomically replace all rules (config reload without restart).
    pub async fn replace_all(&self, rules: Vec<(String, TlsSecurityLevel)>) {
        *self.rules.write().await = rules
            .into_iter()
            .map(|(p, l)| (p.trim().to_ascii_lowercase(), l))
            .collect();
    }

    pub async fn is_empty(&self) -> bool {
        self.rules.read().await.is_empty()
    }

    /// Effective operator-mandated level for a recipient domain, if any.
    pub async fn lookup(&self, domain: &str) -> Option<TlsSecurityLevel> {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let rules = self.rules.read().await;
        if let Some(level) = rules.get(&domain) {
            return Some(*level);
        }
        let mut rest = domain.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if let Some(level) = rules.get(&format!(".{parent}")) {
                return Some(*level);
            }
            rest = parent;
        }
        rules.get("*").copied()
    }
}
