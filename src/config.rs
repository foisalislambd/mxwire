use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use mxwire::queue::RetryPolicy;
use mxwire::server::{
    parse_transport_target, BareNewlinePolicy, ConnectionLimits, ListenerConfig, ListenerMode,
    RateLimitConfig, ServerConfig, TransportTarget,
};
use mxwire::tls::TlsSecurityLevel;
use serde::Deserialize;

/// Root TOML configuration for the standalone `mxwire` MTA daemon.
#[derive(Debug, Clone, Deserialize)]
pub struct MxwireConfig {
    pub server: ServerSection,
    pub tls: Option<TlsSection>,
    pub listeners: Vec<ListenerSection>,
    pub queue: QueueSection,
    pub outbound: OutboundSection,
    #[serde(default)]
    pub lmtp: Option<LmtpSection>,
    #[serde(default)]
    pub auth: Option<AuthSection>,
    #[serde(default)]
    pub routing: Option<RoutingSection>,
    #[serde(default)]
    pub mxshield: Option<MxShieldSection>,
    #[serde(default)]
    pub dkim: Option<DkimSection>,
    #[serde(default)]
    pub arc: Option<ArcSection>,
    #[serde(default)]
    pub srs: Option<SrsSection>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitSection>,
    #[serde(default)]
    pub observability: Option<ObservabilitySection>,
    #[serde(default)]
    pub logging: LoggingSection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerSection {
    pub hostname: String,
    pub max_message_size: u64,
    pub max_recipients: usize,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub session_timeout_secs: u64,
    pub command_timeout_secs: u64,
    #[serde(default = "default_max_line_len")]
    pub max_line_len: usize,
    #[serde(default)]
    pub bare_newline_policy: BareNewlinePolicy,
    /// Authenticated users may only send as themselves or a configured
    /// sender alias (Postfix `reject_sender_login_mismatch`). Default on.
    #[serde(default = "default_true")]
    pub enforce_sender_login_match: bool,
    /// Reject unauthenticated MAIL FROM claiming a local/virtual domain.
    /// Default on; disable only for trusted internal relays.
    #[serde(default = "default_true")]
    pub reject_unauthenticated_local_sender: bool,
    /// Peers (IP or CIDR) allowed to send a PROXY-protocol header on
    /// listeners with `proxy_protocol = true`, e.g. `["172.16.0.0/12"]`
    /// for the Docker gateway. Empty = any peer (proxy-only listeners).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Peers (IP or CIDR) allowed to relay without AUTH (Postfix
    /// `mynetworks`), e.g. `["172.16.0.0/12"]` for the Docker
    /// internal network so dovecrate can submit Sieve vacation
    /// replies and redirects. Only networks unreachable from the
    /// internet belong here. Empty = no unauthenticated relay.
    #[serde(default)]
    pub trusted_relay_networks: Vec<String>,
}

fn default_max_line_len() -> usize {
    16 * 1024
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsSection {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenerSection {
    pub bind: SocketAddr,
    pub mode: ListenerMode,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub require_tls_for_auth: Option<bool>,
    /// Expect a HAProxy PROXY header (v1/v2) and use its source as client IP.
    #[serde(default)]
    pub proxy_protocol: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QueueSection {
    pub data_dir: PathBuf,
    pub poll_interval_secs: u64,
    pub max_concurrency: usize,
    pub initial_retry_secs: u64,
    pub max_retry_secs: u64,
    pub backoff_multiplier: f64,
    pub max_age_secs: u64,
    pub max_attempts: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OutboundSection {
    pub ehlo_domain: String,
    pub connect_timeout_secs: u64,
    pub command_timeout_secs: u64,
    pub tls_level: TlsSecurityLevel,
    pub relay_host: Option<String>,
    /// AUTH for the global `relay_host` smarthost.
    #[serde(default)]
    pub relay_username: Option<String>,
    #[serde(default)]
    pub relay_password: Option<String>,
    /// Implicit TLS (SMTPS) to the global `relay_host`.
    #[serde(default)]
    pub relay_implicit_tls: bool,
    /// Explicit TLS level for the global relay hop.
    #[serde(default)]
    pub relay_tls_level: Option<TlsSecurityLevel>,
    #[serde(default)]
    pub sender_relays: Vec<SenderRelaySection>,
    /// Per-recipient-domain TLS policies (`smtp_tls_policy_maps`):
    /// `[[outbound.tls_policies]] domain = "example.com", level = "verify"`.
    /// Pattern may be a domain, `.parent.domain`, or `*`.
    #[serde(default)]
    pub tls_policies: Vec<TlsPolicySection>,
    /// Map form of `tls_policies`: `[outbound.tls_policy_map] "example.com" = "verify"`.
    #[serde(default)]
    pub tls_policy_map: HashMap<String, TlsSecurityLevel>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsPolicySection {
    /// Recipient domain, `.parent.domain` subdomain pattern, or `*`.
    #[serde(alias = "pattern")]
    pub domain: String,
    pub level: TlsSecurityLevel,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SenderRelaySection {
    /// Exact sender (`alice@example.com`) or domain (`@example.com`).
    pub sender: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub implicit_tls: bool,
    /// Explicit TLS level for this relay hop.
    #[serde(default)]
    pub tls_level: Option<TlsSecurityLevel>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LmtpSection {
    /// Target LMTP socket address (e.g. `127.0.0.1:24` for `dovecrate`).
    pub target_addr: String,
    /// Local domains delivered via LMTP instead of outbound MX.
    #[serde(default)]
    pub local_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthSection {
    /// Optional PostgreSQL connection URL for Mailcow-parity `mailboxes` + `app_passwords`.
    pub database_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RoutingSection {
    #[serde(default)]
    pub virtual_domains: Vec<String>,
    #[serde(default)]
    pub mailboxes: Vec<String>,
    #[serde(default)]
    pub aliases: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub catch_alls: HashMap<String, Vec<String>>,
    /// Extra MAIL FROM addresses per login: `"alice@example.com" = ["team@example.com"]`.
    /// Targets of `[routing.aliases]` may also send as their alias automatically.
    #[serde(default)]
    pub sender_aliases: HashMap<String, Vec<String>>,
    #[serde(default = "default_true")]
    pub allow_authenticated_relay: bool,
    /// Transport map (`transport_maps`), structured form. Pattern is an
    /// exact address, domain, `.parent.domain`, or `*`; see
    /// `TransportSection`.
    #[serde(default)]
    pub transports: Vec<TransportSection>,
    /// Transport map, Postfix string form:
    /// `[routing.transport_map] "example.com" = "smtp:[relay.example.net]:587"`.
    #[serde(default)]
    pub transport_map: HashMap<String, String>,
    /// `always_bcc`: invisible envelope copy of every message.
    #[serde(default)]
    pub always_bcc: Vec<String>,
    /// `sender_bcc_maps`: exact sender or `@domain` -> BCC recipients.
    #[serde(default)]
    pub sender_bcc: HashMap<String, Vec<String>>,
    /// `recipient_bcc_maps`: exact recipient or `@domain` -> BCC recipients.
    #[serde(default)]
    pub recipient_bcc: HashMap<String, Vec<String>>,
}

/// One `[[routing.transports]]` entry. Either `transport` (Postfix
/// string: `smtp:host:port`, `lmtp:host:port`, `discard`,
/// `error:550 msg`, `hold:reason`) or structured `host`/`port` with
/// optional AUTH/TLS terms for an SMTP relay hop.
#[derive(Debug, Clone, Deserialize)]
pub struct TransportSection {
    pub pattern: String,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub implicit_tls: bool,
    #[serde(default)]
    pub tls_level: Option<TlsSecurityLevel>,
}

/// ARC (RFC 8617) sealing/verification. When the section is absent,
/// inbound ARC is still verified and forwarded mail is sealed with the
/// `[dkim]` identity when one is configured. Set `enabled = false` to
/// disable sealing; give a dedicated identity to seal with a different
/// selector than DKIM.
#[derive(Debug, Clone, Deserialize)]
pub struct ArcSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Verify inbound ARC chains and record Authentication-Results.
    #[serde(default = "default_true")]
    pub verify_inbound: bool,
    /// Seal forwarded mail (alias/Sieve redirect to external domains).
    #[serde(default = "default_true")]
    pub seal_forwarding: bool,
    /// Signing domain; defaults to the DKIM domain.
    #[serde(default)]
    pub domain: Option<String>,
    /// Selector; defaults to the DKIM selector.
    #[serde(default)]
    pub selector: Option<String>,
    /// `ed25519` or `rsa`; defaults to the DKIM algorithm.
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub key: Option<String>,
    /// Authentication service identifier; defaults to server hostname.
    #[serde(default)]
    pub authserv_id: Option<String>,
}

/// SRS (Sender Rewriting Scheme) for SPF-safe forwarding. Required for
/// alias/Sieve forwarding of external senders; bounces to the rewritten
/// address are reversed back to the original sender at RCPT time.
#[derive(Debug, Clone, Deserialize)]
pub struct SrsSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Domain rewritten senders are placed under; defaults to the
    /// server hostname. Its MX must point at this server.
    #[serde(default)]
    pub domain: Option<String>,
    /// HMAC secret (config file must be `0600`), or `secret_path`.
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub secret_path: Option<PathBuf>,
    /// Previous secrets still accepted for bounce reversal (rotation).
    #[serde(default)]
    pub previous_secrets: Vec<String>,
    #[serde(default = "default_srs_max_age")]
    pub max_age_days: u16,
}

fn default_srs_max_age() -> u16 {
    21
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct MxShieldSection {
    pub base_url: String,
    #[serde(default = "default_mxshield_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub fail_open: bool,
    #[serde(default)]
    pub api_token: Option<String>,
}

fn default_mxshield_timeout() -> u64 {
    10
}

#[derive(Debug, Clone, Deserialize)]
pub struct DkimSection {
    pub domain: String,
    pub selector: String,
    /// `ed25519` or `rsa`.
    pub algorithm: String,
    /// Path to key file. Ed25519: base64 seed or PKCS#8 PEM.
    /// RSA: PKCS#8 or PKCS#1 PEM.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    /// Inline key material (same formats as `key_path`); takes precedence.
    #[serde(default)]
    pub key: Option<String>,
    /// Optional second signing key for dual signing (conventionally RSA
    /// selector `mailox-rsa` alongside Ed25519 selector `mailox`).
    /// All-or-nothing: `second_selector`, `second_algorithm` and one of
    /// `second_key_path`/`second_key` must be set together.
    #[serde(default)]
    pub second_selector: Option<String>,
    /// `ed25519` or `rsa` for the second key.
    #[serde(default)]
    pub second_algorithm: Option<String>,
    /// Path to the second key file (same formats as `key_path`).
    #[serde(default)]
    pub second_key_path: Option<PathBuf>,
    /// Inline second key material; takes precedence over `second_key_path`.
    #[serde(default)]
    pub second_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitSection {
    pub window_secs: u64,
    pub max_messages_per_ip: usize,
    pub max_messages_per_user: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ObservabilitySection {
    /// HTTP bind address for `/healthz` and `/metrics` (e.g. `0.0.0.0:8081`).
    pub bind: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoggingSection {
    pub level: String,
}

impl Default for LoggingSection {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}

impl MxwireConfig {
    /// Load and validate configuration from a TOML file on disk.
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: Self = toml::from_str(&content)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate configuration invariants at startup before binding sockets.
    pub fn validate(&self) -> Result<()> {
        if self.server.hostname.trim().is_empty() {
            bail!("server.hostname must not be empty");
        }
        if self.server.max_message_size == 0 {
            bail!("server.max_message_size must be > 0");
        }
        if self.server.max_recipients == 0 {
            bail!("server.max_recipients must be > 0");
        }
        if self.server.max_connections == 0 || self.server.max_connections_per_ip == 0 {
            bail!("server connection limits must be > 0");
        }
        if self.server.max_line_len < 1000 {
            bail!("server.max_line_len must be >= 1000 (RFC 5321 minimum)");
        }
        if self.listeners.is_empty() {
            bail!("at least one [[listeners]] entry is required");
        }
        let needs_tls = self
            .listeners
            .iter()
            .any(|l| matches!(l.mode, ListenerMode::StartTls | ListenerMode::ImplicitTls));
        if needs_tls && self.tls.is_none() {
            bail!("TLS listener configured but [tls] section is missing");
        }
        if self.queue.max_concurrency == 0 {
            bail!("queue.max_concurrency must be > 0");
        }
        if self.outbound.ehlo_domain.trim().is_empty() {
            bail!("outbound.ehlo_domain must not be empty");
        }
        for proxy in &self.server.trusted_proxies {
            mxwire::server::TrustedProxy::parse(proxy).map_err(|e| anyhow::anyhow!(e))?;
        }
        for network in &self.server.trusted_relay_networks {
            mxwire::server::TrustedNetwork::parse(network).map_err(|e| anyhow::anyhow!(e))?;
        }
        if let Some(dkim) = &self.dkim {
            if dkim.key_path.is_none() && dkim.key.is_none() {
                bail!("[dkim] requires key_path or key");
            }
            match dkim.algorithm.to_ascii_lowercase().as_str() {
                "ed25519" | "rsa" => {}
                other => bail!("unsupported DKIM algorithm '{other}' (expected ed25519 or rsa)"),
            }
            let second_parts = [
                dkim.second_selector.is_some(),
                dkim.second_algorithm.is_some(),
                dkim.second_key_path.is_some() || dkim.second_key.is_some(),
            ];
            if second_parts.iter().any(|p| *p) && !second_parts.iter().all(|p| *p) {
                bail!(
                    "[dkim] dual signing requires second_selector, second_algorithm and second_key_path (or second_key) together"
                );
            }
            if let (Some(second_selector), Some(second_algorithm)) =
                (&dkim.second_selector, &dkim.second_algorithm)
            {
                if second_selector.trim().is_empty() {
                    bail!("[dkim] second_selector must not be empty");
                }
                if second_selector == &dkim.selector {
                    bail!("[dkim] second_selector must differ from selector");
                }
                match second_algorithm.to_ascii_lowercase().as_str() {
                    "ed25519" | "rsa" => {}
                    other => bail!(
                        "unsupported DKIM second_algorithm '{other}' (expected ed25519 or rsa)"
                    ),
                }
            }
        }
        // Routing maps: transports must parse, BCC targets must be
        // addresses, TLS policy patterns must be non-empty.
        let _ = self.transport_rules()?;
        if let Some(routing) = &self.routing {
            let bcc_targets = routing
                .always_bcc
                .iter()
                .chain(routing.sender_bcc.values().flatten())
                .chain(routing.recipient_bcc.values().flatten());
            for target in bcc_targets {
                if !target.contains('@') {
                    bail!("BCC target '{target}' is not an email address");
                }
            }
        }
        for policy in &self.outbound.tls_policies {
            if policy.domain.trim().is_empty() {
                bail!("[[outbound.tls_policies]] domain must not be empty");
            }
        }
        if let Some(srs) = &self.srs {
            if srs.enabled && srs.secret.is_none() && srs.secret_path.is_none() {
                bail!("[srs] requires secret or secret_path");
            }
        }
        if let Some(arc) = &self.arc {
            let identity_parts = [
                arc.domain.is_some(),
                arc.selector.is_some(),
                arc.algorithm.is_some(),
                arc.key_path.is_some() || arc.key.is_some(),
            ];
            if identity_parts.iter().any(|p| *p) && !identity_parts.iter().all(|p| *p) {
                bail!(
                    "[arc] dedicated identity requires domain, selector, algorithm and key_path (or key) together; omit all to reuse the [dkim] identity"
                );
            }
            if let Some(algorithm) = &arc.algorithm {
                match algorithm.to_ascii_lowercase().as_str() {
                    "ed25519" | "rsa" => {}
                    other => {
                        bail!("unsupported ARC algorithm '{other}' (expected ed25519 or rsa)")
                    }
                }
            }
        }
        Ok(())
    }

    /// All transport-map rules (structured + string forms merged;
    /// structured entries win on duplicate patterns).
    pub fn transport_rules(&self) -> Result<Vec<(String, TransportTarget)>> {
        let mut rules: Vec<(String, TransportTarget)> = Vec::new();
        if let Some(routing) = &self.routing {
            for (pattern, value) in &routing.transport_map {
                let target = parse_transport_target(value)
                    .map_err(|e| anyhow::anyhow!("routing.transport_map[{pattern}]: {e}"))?;
                rules.push((pattern.clone(), target));
            }
            for entry in &routing.transports {
                if entry.pattern.trim().is_empty() {
                    bail!("[[routing.transports]] pattern must not be empty");
                }
                let target = if let Some(value) = &entry.transport {
                    parse_transport_target(value).map_err(|e| {
                        anyhow::anyhow!("routing.transports[{}]: {e}", entry.pattern)
                    })?
                } else if let Some(host) = &entry.host {
                    TransportTarget::SmtpRelay {
                        host: host.clone(),
                        port: entry.port.unwrap_or(25),
                        username: entry.username.clone(),
                        password: entry.password.clone(),
                        implicit_tls: entry.implicit_tls,
                        tls_level: entry.tls_level,
                    }
                } else {
                    bail!(
                        "[[routing.transports]] pattern '{}' needs transport or host",
                        entry.pattern
                    );
                };
                rules.retain(|(p, _)| !p.eq_ignore_ascii_case(&entry.pattern));
                rules.push((entry.pattern.clone(), target));
            }
        }
        Ok(rules)
    }

    /// All TLS policy-map rules (list + map forms merged).
    pub fn tls_policy_rules(&self) -> Vec<(String, TlsSecurityLevel)> {
        let mut rules: Vec<(String, TlsSecurityLevel)> = self
            .outbound
            .tls_policy_map
            .iter()
            .map(|(p, l)| (p.clone(), *l))
            .collect();
        for policy in &self.outbound.tls_policies {
            rules.retain(|(p, _)| !p.eq_ignore_ascii_case(&policy.domain));
            rules.push((policy.domain.clone(), policy.level));
        }
        rules
    }

    pub fn to_server_config(&self) -> ServerConfig {
        ServerConfig {
            hostname: self.server.hostname.clone(),
            max_message_size: self.server.max_message_size,
            max_recipients: self.server.max_recipients,
            limits: ConnectionLimits {
                max_connections: self.server.max_connections,
                max_connections_per_ip: self.server.max_connections_per_ip,
                session_timeout: Duration::from_secs(self.server.session_timeout_secs),
                command_timeout: Duration::from_secs(self.server.command_timeout_secs),
                max_line_len: self.server.max_line_len,
            },
            bare_newline_policy: self.server.bare_newline_policy,
        }
    }

    pub fn to_listener_configs(&self) -> Vec<ListenerConfig> {
        self.listeners
            .iter()
            .map(|l| ListenerConfig {
                bind_addr: l.bind,
                mode: l.mode,
                require_auth: l.require_auth,
                require_tls_for_auth: l.require_tls_for_auth,
                proxy_protocol: l.proxy_protocol,
            })
            .collect()
    }

    pub fn to_retry_policy(&self) -> RetryPolicy {
        RetryPolicy {
            initial_delay_secs: self.queue.initial_retry_secs,
            max_delay_secs: self.queue.max_retry_secs,
            backoff_multiplier: self.queue.backoff_multiplier,
            max_age_secs: self.queue.max_age_secs,
            max_attempts: self.queue.max_attempts,
        }
    }

    pub fn to_rate_limit_config(&self) -> Option<RateLimitConfig> {
        self.rate_limit.as_ref().map(|r| RateLimitConfig {
            window: Duration::from_secs(r.window_secs),
            max_messages_per_ip: r.max_messages_per_ip,
            max_messages_per_user: r.max_messages_per_user,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(dkim_toml: &str) -> Result<MxwireConfig> {
        let raw = format!(
            r#"
[server]
hostname = "mail.example.com"
max_message_size = 26214400
max_recipients = 100
max_connections = 512
max_connections_per_ip = 32
session_timeout_secs = 300
command_timeout_secs = 60

[[listeners]]
bind = "127.0.0.1:2525"
mode = "plain"

[queue]
data_dir = "./var/queue"
poll_interval_secs = 5
max_concurrency = 16
initial_retry_secs = 60
max_retry_secs = 3600
backoff_multiplier = 2.0
max_age_secs = 432000
max_attempts = 20

[outbound]
ehlo_domain = "mail.example.com"
connect_timeout_secs = 30
command_timeout_secs = 60
tls_level = "may"

{dkim_toml}
"#
        );
        let cfg: MxwireConfig = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn dual_dkim_config_parses() {
        let cfg = parse(
            r#"
[dkim]
domain = "example.com"
selector = "mailox"
algorithm = "ed25519"
key_path = "/etc/mxwire/dkim/example.com.mailox.key"
second_selector = "mailox-rsa"
second_algorithm = "rsa"
second_key_path = "/etc/mxwire/dkim/example.com.mailox-rsa.key"
"#,
        )
        .unwrap();
        let dkim = cfg.dkim.unwrap();
        assert_eq!(dkim.second_selector.as_deref(), Some("mailox-rsa"));
        assert_eq!(dkim.second_algorithm.as_deref(), Some("rsa"));
    }

    #[test]
    fn single_dkim_config_still_parses() {
        let cfg = parse(
            r#"
[dkim]
domain = "example.com"
selector = "mailox"
algorithm = "ed25519"
key_path = "/etc/mxwire/dkim/example.com.mailox.key"
"#,
        )
        .unwrap();
        assert!(cfg.dkim.unwrap().second_selector.is_none());
    }

    #[test]
    fn partial_second_dkim_config_rejected() {
        let err = parse(
            r#"
[dkim]
domain = "example.com"
selector = "mailox"
algorithm = "ed25519"
key_path = "/etc/mxwire/dkim/example.com.mailox.key"
second_selector = "mailox-rsa"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("dual signing"), "{err}");
    }

    #[test]
    fn arc_srs_routing_maps_config_parses() {
        let cfg = parse(
            r#"
[arc]
authserv_id = "mail.example.com"

[srs]
domain = "mail.example.com"
secret = "test-secret"
previous_secrets = ["old-secret"]

[routing]
virtual_domains = ["example.com"]
always_bcc = ["archive@example.com"]

[[routing.transports]]
pattern = "partner.example.com"
transport = "smtp:[relay.partner.example]:587"

[[routing.transports]]
pattern = "bulk.example.com"
host = "smtp.sendgrid.net"
port = 465
username = "apikey"
password = "secret"
implicit_tls = true
tls_level = "verify"

[routing.transport_map]
"devnull@example.com" = "discard"

[routing.sender_bcc]
"@example.com" = ["sent@example.com"]

[[outbound.tls_policies]]
domain = "bank.example.com"
level = "verify"
"#,
        )
        .unwrap();
        assert_eq!(cfg.transport_rules().unwrap().len(), 3);
        assert_eq!(cfg.tls_policy_rules().len(), 1);
        assert_eq!(cfg.srs.unwrap().previous_secrets, vec!["old-secret"]);
        assert!(cfg.arc.is_some());
    }

    #[test]
    fn srs_without_secret_rejected() {
        let err = parse(
            r#"
[srs]
domain = "mail.example.com"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("[srs] requires"), "{err}");
    }

    #[test]
    fn bad_transport_rejected() {
        let err = parse(
            r#"
[routing.transport_map]
"example.com" = "uucp:host"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unsupported transport"), "{err}");
    }

    #[test]
    fn duplicate_dkim_selector_rejected() {
        let err = parse(
            r#"
[dkim]
domain = "example.com"
selector = "mailox"
algorithm = "ed25519"
key_path = "/etc/mxwire/dkim/example.com.mailox.key"
second_selector = "mailox"
second_algorithm = "rsa"
second_key_path = "/etc/mxwire/dkim/example.com.mailox-rsa.key"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("must differ"), "{err}");
    }
}
