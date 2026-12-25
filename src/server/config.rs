use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// TLS transport mode for an SMTP listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerMode {
    /// Plaintext SMTP (no TLS).
    Plain,
    /// Plaintext initially with `STARTTLS` upgrade (ports 25, 587).
    StartTls,
    /// Implicit TLS immediately upon TCP accept (port 465 / SMTPS).
    ImplicitTls,
}

/// Policy for bare LF (`\n` without `\r`) or bare CR (`\r` without `\n`) on the wire.
///
/// Modeled after Postfix `smtpd_forbid_bare_newline` to prevent SMTP smuggling
/// attacks (CVE-2023-51764).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BareNewlinePolicy {
    /// Reject bare LF/CR with `550 5.5.0 Bare LF/CR not allowed (SMTP smuggling protection)`
    /// and immediately close the connection (default).
    #[default]
    Reject,
    /// Normalize bare LF/CR to canonical CRLF (`\r\n`).
    Normalize,
    /// Permit bare LF/CR without modification (legacy interoperability only).
    Allow,
}

/// Configuration for a single bound SMTP listener socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerConfig {
    pub bind_addr: SocketAddr,
    pub mode: ListenerMode,
    pub require_auth: bool,
    /// Enforce `AUTH` only over TLS (defaults to `true` on `StartTls`/`ImplicitTls` when `None`).
    #[serde(default)]
    pub require_tls_for_auth: Option<bool>,
    /// Expect a HAProxy PROXY protocol header (v1 or v2) before SMTP/TLS and
    /// use its source address as the real client IP. Only enable on listeners
    /// reachable exclusively through a trusted proxy (see `trusted_proxies`).
    #[serde(default)]
    pub proxy_protocol: bool,
}

impl ListenerConfig {
    pub fn new(bind_addr: SocketAddr, mode: ListenerMode, require_auth: bool) -> Self {
        Self {
            bind_addr,
            mode,
            require_auth,
            require_tls_for_auth: None,
            proxy_protocol: false,
        }
    }
}

/// A trusted PROXY-protocol peer: a single IP or a CIDR range (`172.16.0.0/12`).
/// Also used for `trusted_relay_networks` (Postfix `mynetworks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedProxy {
    network: IpAddr,
    prefix: u8,
}

impl TrustedProxy {
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        let (addr, prefix) = if let Some((a, p)) = input.split_once('/') {
            (
                a.parse::<IpAddr>()
                    .map_err(|_| format!("invalid trusted proxy address '{input}'"))?,
                p.parse::<u8>()
                    .map_err(|_| format!("invalid trusted proxy prefix '{input}'"))?,
            )
        } else {
            let addr = input
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid trusted proxy address '{input}'"))?;
            let prefix = if addr.is_ipv4() { 32 } else { 128 };
            (addr, prefix)
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("trusted proxy prefix too large in '{input}'"));
        }
        Ok(Self {
            network: addr,
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (a, b) = match (self.network, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => (u128::from(u32::from(n)), u128::from(u32::from(i))),
            (IpAddr::V6(n), IpAddr::V6(i)) => (u128::from(n), u128::from(i)),
            _ => return false,
        };
        if self.prefix == 0 {
            return true;
        }
        let bits = if self.network.is_ipv4() { 32 } else { 128 };
        let shift = bits - u32::from(self.prefix);
        (a >> shift) == (b >> shift)
    }
}

/// Connection and session safety limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionLimits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub session_timeout: Duration,
    pub command_timeout: Duration,
    /// Maximum byte length of a single SMTP command or DATA line (anti-DoS).
    #[serde(default = "default_max_line_len")]
    pub max_line_len: usize,
}

fn default_max_line_len() -> usize {
    16 * 1024
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            max_connections_per_ip: 32,
            session_timeout: Duration::from_secs(300),
            command_timeout: Duration::from_secs(60),
            max_line_len: default_max_line_len(),
        }
    }
}

/// Sliding-window rate limit configuration for messages per IP and per authenticated user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub window: Duration,
    pub max_messages_per_ip: usize,
    pub max_messages_per_user: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(60),
            max_messages_per_ip: 120,
            max_messages_per_user: 60,
        }
    }
}

/// Top-level SMTP server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub hostname: String,
    pub max_message_size: u64,
    pub max_recipients: usize,
    pub limits: ConnectionLimits,
    pub bare_newline_policy: BareNewlinePolicy,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            hostname: "localhost".to_string(),
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            limits: ConnectionLimits::default(),
            bare_newline_policy: BareNewlinePolicy::Reject,
        }
    }
}

/// CIDR network whose peers may relay without AUTH (see `SmtpServer::with_trusted_relay_networks`).
pub type TrustedNetwork = TrustedProxy;
