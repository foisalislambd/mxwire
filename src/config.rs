use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use mxwire::queue::RetryPolicy;
use mxwire::server::{
    BareNewlinePolicy, ConnectionLimits, ListenerConfig, ListenerMode, RateLimitConfig,
    ServerConfig,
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
    #[serde(default)]
    pub sender_relays: Vec<SenderRelaySection>,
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
        Ok(())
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
