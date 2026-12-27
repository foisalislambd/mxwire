use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::server::{EnvelopeContext, ServerError};
use crate::tls::TlsSecurityLevel;

/// Outcome of resolving a recipient address against the virtual routing table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteResolution {
    /// Deliver locally to one or more resolved target mailbox addresses.
    Local(Vec<String>),
    /// Relay outbound to the original recipient (allowed for authenticated submission or relay).
    Relay(String),
    /// Reject the recipient with an SMTP 5xx reason.
    Reject(String),
}

/// Verdict returned by a `RecipientValidator` hook during `RCPT TO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientVerdict {
    /// Accept the recipient as-is or expand into resolved target addresses.
    Accept(Vec<String>),
    /// Permanently reject the recipient (550 5.1.1).
    Reject { code: u16, reason: String },
    /// Temporarily reject the recipient (451 4.3.0).
    TempFail { reason: String },
}

/// Pluggable async recipient validation hook invoked on every `RCPT TO`.
#[async_trait]
pub trait RecipientValidator: Send + Sync {
    async fn validate_recipient(
        &self,
        ctx: &EnvelopeContext,
        recipient: &str,
    ) -> Result<RecipientVerdict, ServerError>;
}

/// Default recipient validator that accepts all syntactically valid recipients.
#[derive(Debug, Default)]
pub struct AcceptAllRecipientValidator;

#[async_trait]
impl RecipientValidator for AcceptAllRecipientValidator {
    async fn validate_recipient(
        &self,
        _ctx: &EnvelopeContext,
        recipient: &str,
    ) -> Result<RecipientVerdict, ServerError> {
        Ok(RecipientVerdict::Accept(vec![recipient.to_string()]))
    }
}

#[derive(Debug, Default)]
struct RoutingTable {
    virtual_domains: HashSet<String>,
    mailboxes: HashSet<String>,
    aliases: HashMap<String, Vec<String>>,
    catch_alls: HashMap<String, Vec<String>>,
}

/// Virtual domain, alias, and catch-all routing table with cycle detection.
#[derive(Debug, Clone, Default)]
pub struct VirtualRouter {
    inner: Arc<RwLock<RoutingTable>>,
    allow_authenticated_relay: bool,
}

impl VirtualRouter {
    /// Create a new empty virtual router.
    pub fn new(allow_authenticated_relay: bool) -> Self {
        Self {
            inner: Arc::new(RwLock::new(RoutingTable::default())),
            allow_authenticated_relay,
        }
    }

    /// Register a local virtual domain (e.g. `example.com`).
    pub async fn add_domain(&self, domain: &str) {
        self.inner
            .write()
            .await
            .virtual_domains
            .insert(domain.trim().to_ascii_lowercase());
    }

    /// Register an active local mailbox (e.g. `alice@example.com`), implicitly adding its domain.
    pub async fn add_mailbox(&self, address: &str) {
        let addr = address.trim().to_ascii_lowercase();
        let mut table = self.inner.write().await;
        if let Some((_, dom)) = addr.split_once('@') {
            table.virtual_domains.insert(dom.to_string());
        }
        table.mailboxes.insert(addr);
    }

    /// Register an exact alias mapping `alias -> targets`.
    pub async fn add_alias(&self, alias: &str, targets: Vec<String>) {
        let key = alias.trim().to_ascii_lowercase();
        let normalized: Vec<String> = targets
            .into_iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let mut table = self.inner.write().await;
        if let Some((_, dom)) = key.split_once('@') {
            table.virtual_domains.insert(dom.to_string());
        }
        table.aliases.insert(key, normalized);
    }

    /// Register a domain-level catch-all mapping `@domain -> targets`.
    pub async fn add_catch_all(&self, domain: &str, targets: Vec<String>) {
        let dom = domain.trim().trim_start_matches('@').to_ascii_lowercase();
        let normalized: Vec<String> = targets
            .into_iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let mut table = self.inner.write().await;
        table.virtual_domains.insert(dom.clone());
        table.catch_alls.insert(dom, normalized);
    }

    /// Atomically replace the whole routing table (config reload without
    /// restart). In-flight sessions keep resolving against either the old
    /// or the new table, never a half-updated mix.
    pub async fn replace_all(
        &self,
        virtual_domains: Vec<String>,
        mailboxes: Vec<String>,
        aliases: HashMap<String, Vec<String>>,
        catch_alls: HashMap<String, Vec<String>>,
    ) {
        let mut table = RoutingTable::default();
        for dom in virtual_domains {
            table
                .virtual_domains
                .insert(dom.trim().trim_start_matches('@').to_ascii_lowercase());
        }
        for mb in mailboxes {
            let addr = mb.trim().to_ascii_lowercase();
            if let Some((_, dom)) = addr.split_once('@') {
                table.virtual_domains.insert(dom.to_string());
            }
            table.mailboxes.insert(addr);
        }
        for (alias, targets) in aliases {
            let key = alias.trim().to_ascii_lowercase();
            if let Some((_, dom)) = key.split_once('@') {
                table.virtual_domains.insert(dom.to_string());
            }
            table.aliases.insert(
                key,
                targets
                    .into_iter()
                    .map(|t| t.trim().to_ascii_lowercase())
                    .collect(),
            );
        }
        for (dom, targets) in catch_alls {
            let dom = dom.trim().trim_start_matches('@').to_ascii_lowercase();
            table.virtual_domains.insert(dom.clone());
            table.catch_alls.insert(
                dom,
                targets
                    .into_iter()
                    .map(|t| t.trim().to_ascii_lowercase())
                    .collect(),
            );
        }
        *self.inner.write().await = table;
    }

    /// Current local/virtual domains (for sender-spoof policy).
    pub async fn virtual_domains(&self) -> Vec<String> {
        self.inner
            .read()
            .await
            .virtual_domains
            .iter()
            .cloned()
            .collect()
    }

    /// Whether `domain` is a local/virtual domain.
    pub async fn is_local_domain(&self, domain: &str) -> bool {
        self.inner
            .read()
            .await
            .virtual_domains
            .contains(&domain.trim().to_ascii_lowercase())
    }

    /// Resolve a recipient address into local targets, outbound relay, or rejection.
    pub async fn resolve(&self, recipient: &str, authenticated: bool) -> RouteResolution {
        let rcpt = recipient.trim().to_ascii_lowercase();
        let Some((_, domain)) = rcpt.split_once('@') else {
            return RouteResolution::Reject("Invalid recipient address".to_string());
        };

        let table = self.inner.read().await;
        if !table.virtual_domains.contains(domain) {
            if authenticated && self.allow_authenticated_relay {
                return RouteResolution::Relay(rcpt);
            }
            return RouteResolution::Reject(format!("Relay access denied for <{rcpt}>"));
        }

        let mut visited = HashSet::new();
        let mut resolved = Vec::new();
        let mut queue = vec![rcpt.clone()];

        while let Some(curr) = queue.pop() {
            if !visited.insert(curr.clone()) {
                // Cycle protection — except a forwarding alias that
                // lists the mailbox itself (keep-copy): the revisit is
                // the local copy, not a loop.
                if table.mailboxes.contains(&curr) && !resolved.contains(&curr) {
                    resolved.push(curr);
                }
                continue;
            }
            if let Some(targets) = table.aliases.get(&curr) {
                for t in targets {
                    queue.push(t.clone());
                }
                continue;
            }
            if table.mailboxes.contains(&curr) {
                resolved.push(curr);
                continue;
            }
            if let Some((_, curr_dom)) = curr.split_once('@') {
                if !table.virtual_domains.contains(curr_dom) {
                    // Alias forwarding to an external domain
                    resolved.push(curr);
                    continue;
                }
                if curr == rcpt {
                    if let Some(catch_targets) = table.catch_alls.get(curr_dom) {
                        for t in catch_targets {
                            queue.push(t.clone());
                        }
                    }
                }
            }
        }

        if resolved.is_empty() {
            RouteResolution::Reject(format!("User unknown in virtual mailbox table: <{rcpt}>"))
        } else {
            resolved.sort();
            resolved.dedup();
            RouteResolution::Local(resolved)
        }
    }
}

#[async_trait]
impl RecipientValidator for VirtualRouter {
    async fn validate_recipient(
        &self,
        ctx: &EnvelopeContext,
        recipient: &str,
    ) -> Result<RecipientVerdict, ServerError> {
        match self.resolve(recipient, ctx.auth_user.is_some()).await {
            RouteResolution::Local(targets) => Ok(RecipientVerdict::Accept(targets)),
            RouteResolution::Relay(target) => Ok(RecipientVerdict::Accept(vec![target])),
            RouteResolution::Reject(reason) => Ok(RecipientVerdict::Reject { code: 550, reason }),
        }
    }
}

/// Target delivery transport for Postfix-compatible `transport_maps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportTarget {
    /// Local delivery via LMTP socket/address (e.g. `127.0.0.1:24`).
    LocalLmtp(String),
    /// Outbound SMTP relay to a specific host and port, optionally with
    /// AUTH credentials, implicit TLS, and an explicit TLS security level
    /// for this next hop (overrides the recipient-domain TLS policy map).
    SmtpRelay {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        implicit_tls: bool,
        tls_level: Option<TlsSecurityLevel>,
    },
    /// Silently discard accepted mail.
    Discard,
    /// Reject mail with a custom SMTP status code and message.
    Error { code: u16, message: String },
    /// Hold mail in the queue for administrative inspection.
    Hold { reason: String },
}

impl TransportTarget {
    /// Plain SMTP relay without AUTH/TLS overrides.
    pub fn smtp_relay(host: impl Into<String>, port: u16) -> Self {
        Self::SmtpRelay {
            host: host.into(),
            port,
            username: None,
            password: None,
            implicit_tls: false,
            tls_level: None,
        }
    }
}

/// Parse a Postfix-style transport value as generated by mailox, e.g.
/// `smtp:[relay.example.net]:587`, `relay:host:25`, `lmtp:127.0.0.1:24`,
/// `discard`, `error:550 No longer accepting mail`, `hold:inspect`.
/// Brackets around the host (Postfix "no MX lookup") are accepted and
/// stripped — mxwire always connects to the named host directly.
pub fn parse_transport_target(value: &str) -> Result<TransportTarget, String> {
    let value = value.trim();
    let (kind, rest) = match value.split_once(':') {
        Some((k, r)) => (k.trim().to_ascii_lowercase(), r.trim()),
        None => (value.to_ascii_lowercase(), ""),
    };
    let parse_host_port = |rest: &str, default_port: u16| -> Result<(String, u16), String> {
        let rest = rest.trim();
        if rest.is_empty() {
            return Err(format!("transport '{value}' is missing a host"));
        }
        // [host]:port or host:port or bare host
        if let Some(stripped) = rest.strip_prefix('[') {
            if let Some((host, tail)) = stripped.split_once(']') {
                let port = tail
                    .strip_prefix(':')
                    .map(|p| {
                        p.parse::<u16>()
                            .map_err(|_| format!("bad port in '{value}'"))
                    })
                    .transpose()?
                    .unwrap_or(default_port);
                return Ok((host.to_string(), port));
            }
        }
        match rest.rsplit_once(':') {
            Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
                Ok((
                    host.trim_matches(|c| c == '[' || c == ']').to_string(),
                    port.parse::<u16>()
                        .map_err(|_| format!("bad port in '{value}'"))?,
                ))
            }
            _ => Ok((
                rest.trim_matches(|c| c == '[' || c == ']').to_string(),
                default_port,
            )),
        }
    };
    match kind.as_str() {
        "smtp" | "relay" => {
            let (host, port) = parse_host_port(rest, 25)?;
            Ok(TransportTarget::smtp_relay(host, port))
        }
        "smtps" => {
            let (host, port) = parse_host_port(rest, 465)?;
            let mut target = TransportTarget::smtp_relay(host, port);
            if let TransportTarget::SmtpRelay { implicit_tls, .. } = &mut target {
                *implicit_tls = true;
            }
            Ok(target)
        }
        "lmtp" => {
            let (host, port) = parse_host_port(rest, 24)?;
            Ok(TransportTarget::LocalLmtp(format!("{host}:{port}")))
        }
        "discard" => Ok(TransportTarget::Discard),
        "error" => {
            let (code, message) = match rest.split_once(char::is_whitespace) {
                Some((c, m)) => (
                    c.parse::<u16>()
                        .map_err(|_| format!("bad SMTP code in '{value}'"))?,
                    m.trim().to_string(),
                ),
                None if !rest.is_empty() => (
                    rest.parse::<u16>()
                        .map_err(|_| format!("bad SMTP code in '{value}'"))?,
                    "Delivery rejected by transport policy".to_string(),
                ),
                None => (550, "Delivery rejected by transport policy".to_string()),
            };
            if !(400..600).contains(&code) {
                return Err(format!("transport error code {code} is not 4xx/5xx"));
            }
            Ok(TransportTarget::Error { code, message })
        }
        "hold" => Ok(TransportTarget::Hold {
            reason: if rest.is_empty() {
                "Held by transport policy".to_string()
            } else {
                rest.to_string()
            },
        }),
        other => Err(format!(
            "unsupported transport '{other}' (expected smtp/smtps/relay/lmtp/discard/error/hold)"
        )),
    }
}

/// Postfix-compatible `transport_maps` routing table with precedence:
/// exact address > exact domain > `.parent.domain` > `*` default.
#[derive(Debug, Clone, Default)]
pub struct TransportMap {
    rules: Arc<RwLock<HashMap<String, TransportTarget>>>,
}

impl TransportMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a transport rule for an exact address (`user@example.com`), domain (`example.com`),
    /// subdomain wildcard (`.example.com`), or default (`*`).
    pub async fn add_rule(&self, pattern: &str, target: TransportTarget) {
        self.rules
            .write()
            .await
            .insert(pattern.trim().to_ascii_lowercase(), target);
    }

    /// Atomically replace all rules (config reload without restart).
    pub async fn replace_all(&self, rules: Vec<(String, TransportTarget)>) {
        *self.rules.write().await = rules
            .into_iter()
            .map(|(p, t)| (p.trim().to_ascii_lowercase(), t))
            .collect();
    }

    pub async fn is_empty(&self) -> bool {
        self.rules.read().await.is_empty()
    }

    pub async fn len(&self) -> usize {
        self.rules.read().await.len()
    }

    /// Lookup the highest-precedence transport target for `recipient`.
    pub async fn lookup(&self, recipient: &str) -> Option<TransportTarget> {
        let rcpt = recipient.trim().to_ascii_lowercase();
        let rules = self.rules.read().await;

        // 1. Exact address match
        if let Some(t) = rules.get(&rcpt) {
            return Some(t.clone());
        }

        // 2. Domain & parent-domain (.example.com) match
        if let Some((_, domain)) = rcpt.rsplit_once('@') {
            if let Some(t) = rules.get(domain) {
                return Some(t.clone());
            }
            let mut rest = domain;
            while let Some((_, parent)) = rest.split_once('.') {
                let dotted = format!(".{parent}");
                if let Some(t) = rules.get(&dotted) {
                    return Some(t.clone());
                }
                rest = parent;
            }
        }

        // 3. Default wildcard
        rules.get("*").cloned()
    }
}

/// Postfix `always_bcc` + `sender_bcc_maps` + `recipient_bcc_maps`.
///
/// Keys are exact addresses (`alice@example.com`) or domains
/// (`@example.com`); values are envelope recipients added invisibly at
/// acceptance (never written into message headers). Expansion happens
/// once, over the original recipients only, so BCC targets never trigger
/// further BCC (no archive loops).
#[derive(Debug, Clone, Default)]
pub struct BccMap {
    inner: Arc<RwLock<BccRules>>,
}

#[derive(Debug, Default)]
struct BccRules {
    always: Vec<String>,
    sender: HashMap<String, Vec<String>>,
    recipient: HashMap<String, Vec<String>>,
}

fn normalize_bcc_map(map: HashMap<String, Vec<String>>) -> HashMap<String, Vec<String>> {
    map.into_iter()
        .map(|(k, v)| {
            (
                k.trim().to_ascii_lowercase(),
                v.into_iter()
                    .map(|a| a.trim().to_ascii_lowercase())
                    .filter(|a| a.contains('@'))
                    .collect(),
            )
        })
        .collect()
}

fn bcc_lookup(map: &HashMap<String, Vec<String>>, address: &str, out: &mut Vec<String>) {
    let addr = address.trim().to_ascii_lowercase();
    if let Some(targets) = map.get(&addr) {
        out.extend(targets.iter().cloned());
    }
    if let Some((_, domain)) = addr.rsplit_once('@') {
        if let Some(targets) = map.get(&format!("@{domain}")) {
            out.extend(targets.iter().cloned());
        }
    }
}

impl BccMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically replace all BCC rules (config reload without restart).
    pub async fn replace_all(
        &self,
        always: Vec<String>,
        sender: HashMap<String, Vec<String>>,
        recipient: HashMap<String, Vec<String>>,
    ) {
        *self.inner.write().await = BccRules {
            always: always
                .into_iter()
                .map(|a| a.trim().to_ascii_lowercase())
                .filter(|a| a.contains('@'))
                .collect(),
            sender: normalize_bcc_map(sender),
            recipient: normalize_bcc_map(recipient),
        };
    }

    pub async fn is_empty(&self) -> bool {
        let rules = self.inner.read().await;
        rules.always.is_empty() && rules.sender.is_empty() && rules.recipient.is_empty()
    }

    /// BCC envelope recipients for a message from `sender` to the
    /// original `recipients`, excluding anyone already a recipient.
    pub async fn expand(&self, sender: &str, recipients: &[String]) -> Vec<String> {
        let rules = self.inner.read().await;
        let mut out: Vec<String> = Vec::new();
        out.extend(rules.always.iter().cloned());
        if !sender.trim().is_empty() {
            bcc_lookup(&rules.sender, sender, &mut out);
        }
        for rcpt in recipients {
            bcc_lookup(&rules.recipient, rcpt, &mut out);
        }
        let existing: HashSet<String> = recipients
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .collect();
        out.retain(|a| !existing.contains(a));
        out.sort();
        out.dedup();
        out
    }
}
