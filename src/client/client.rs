use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::auth::DkimSigner;
use crate::proto::{
    dot_stuff, AuthMechanism, BodyType, EsmtpExtension, ForwardPath, MailParams, RcptParams,
    ReversePath, SmtpCommand, SmtpReply,
};
use crate::tls::{
    build_client_config, build_dane_client_config, build_opportunistic_client_config, PolicyEngine,
    TlsPolicyMap, TlsPolicyResolver, TlsPolicySource, TlsSecurityLevel, TlsaRecord,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::{debug, info_span, warn, Instrument};

use crate::client::{ClientError, MxResolver, MxTarget, RelayHost, SenderRelayMap};

/// Maximum SMTP reply line length (anti-DoS bound).
const MAX_REPLY_LINE_LEN: usize = 8 * 1024;

/// Optional SASL credentials for authenticated relay/submission.
#[derive(Debug, Clone)]
pub struct AuthCredentials {
    pub username: String,
    pub password: String,
}

/// Outbound SMTP client configuration.
#[derive(Debug, Clone)]
pub struct ClientConfigOptions {
    pub ehlo_domain: String,
    pub connect_timeout: Duration,
    pub command_timeout: Duration,
    pub tls_level: TlsSecurityLevel,
    pub auth: Option<AuthCredentials>,
}

impl Default for ClientConfigOptions {
    fn default() -> Self {
        Self {
            ehlo_domain: "localhost".to_string(),
            connect_timeout: Duration::from_secs(30),
            command_timeout: Duration::from_secs(60),
            tls_level: TlsSecurityLevel::May,
            auth: None,
        }
    }
}

/// An outbound email envelope + RFC 5322 payload.
#[derive(Debug, Clone)]
pub struct OutboundMessage {
    pub mail_from: ReversePath,
    pub rcpt_to: Vec<ForwardPath>,
    pub raw_data: Vec<u8>,
}

/// Successful delivery receipt returned by the remote MTA.
#[derive(Debug, Clone)]
pub struct DeliveryReport {
    pub target: MxTarget,
    pub tls_used: bool,
    /// Delivered in plaintext after an opportunistic STARTTLS attempt
    /// failed (Postfix `may` fallback). Always `false` when TLS was used
    /// or never attempted.
    pub tls_fallback: bool,
    pub response_code: u16,
    pub response_message: String,
}

enum PooledStream {
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<tokio_rustls::client::TlsStream<TcpStream>>>),
}

struct PooledConn {
    stream: PooledStream,
    exts: Vec<EsmtpExtension>,
    tls_used: bool,
    last_used: Instant,
    uses: usize,
}

/// Outbound SMTP connection cache / pool (modeled after Postfix `scache`) that reuses
/// established (optionally STARTTLS + AUTH'd) connections across deliveries to the same MX.
pub struct SmtpConnectionPool {
    max_idle_per_host: usize,
    idle_ttl: Duration,
    max_uses: usize,
    idle: Mutex<HashMap<(String, u16), Vec<PooledConn>>>,
}

impl std::fmt::Debug for SmtpConnectionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConnectionPool")
            .field("max_idle_per_host", &self.max_idle_per_host)
            .field("idle_ttl", &self.idle_ttl)
            .field("max_uses", &self.max_uses)
            .finish_non_exhaustive()
    }
}

impl SmtpConnectionPool {
    pub fn new(max_idle_per_host: usize, idle_ttl: Duration, max_uses: usize) -> Self {
        Self {
            max_idle_per_host: max_idle_per_host.max(1),
            idle_ttl,
            max_uses: max_uses.max(1),
            idle: Mutex::new(HashMap::new()),
        }
    }

    fn take(&self, host: &str, port: u16) -> Option<PooledConn> {
        let key = (host.to_ascii_lowercase(), port);
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = guard.get_mut(&key)?;
        while let Some(conn) = list.pop() {
            if conn.last_used.elapsed() <= self.idle_ttl && conn.uses < self.max_uses {
                return Some(conn);
            }
        }
        None
    }

    fn put(&self, host: &str, port: u16, mut conn: PooledConn) {
        if conn.uses >= self.max_uses {
            return;
        }
        conn.last_used = Instant::now();
        let key = (host.to_ascii_lowercase(), port);
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = guard.entry(key).or_default();
        if list.len() < self.max_idle_per_host {
            list.push(conn);
        }
    }

    /// Number of currently cached idle connections across all destinations.
    pub fn idle_count(&self) -> usize {
        let guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.values().map(Vec::len).sum()
    }
}

/// Async outbound SMTP delivery client supporting STARTTLS, Implicit TLS (SMTPS),
/// MTA-STS/DANE TLS policy, PIPELINING, 8BITMIME, SIZE, AUTH PLAIN/LOGIN,
/// sender-dependent relayhosts, and RFC 6376 DKIM outbound signing.
#[derive(Clone)]
pub struct SmtpClient {
    options: ClientConfigOptions,
    tls_config: Arc<ClientConfig>,
    dkim_signer: Option<Arc<DkimSigner>>,
    relay_map: Option<Arc<SenderRelayMap>>,
    pool: Option<Arc<SmtpConnectionPool>>,
    /// Per-domain DANE/MTA-STS policy engine + resolver, consulted on
    /// direct-MX delivery when the configured level is opportunistic
    /// (`may`/`dane`/`mta_sts`). Never consulted for relayhosts.
    tls_policy: Option<(Arc<PolicyEngine>, Arc<dyn TlsPolicyResolver>)>,
    /// Operator per-recipient-domain TLS policy map
    /// (`smtp_tls_policy_maps`); wins over the global level.
    tls_policy_map: Option<Arc<TlsPolicyMap>>,
    /// Global smarthost (`relay_host`) used when no sender-dependent
    /// relay matches, before direct MX delivery.
    default_relay: Option<RelayHost>,
}

impl std::fmt::Debug for SmtpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpClient")
            .field("options", &self.options)
            .field("dkim_enabled", &self.dkim_signer.is_some())
            .field("relay_map_enabled", &self.relay_map.is_some())
            .field("tls_policy_enabled", &self.tls_policy.is_some())
            .field("tls_policy_map_enabled", &self.tls_policy_map.is_some())
            .field("default_relay_enabled", &self.default_relay.is_some())
            .finish_non_exhaustive()
    }
}

impl SmtpClient {
    pub fn new(options: ClientConfigOptions) -> Result<Self, ClientError> {
        let tls_config = build_client_config()?;
        Ok(Self {
            options,
            tls_config,
            dkim_signer: None,
            relay_map: None,
            pool: None,
            tls_policy: None,
            tls_policy_map: None,
            default_relay: None,
        })
    }

    pub fn with_tls_config(options: ClientConfigOptions, tls_config: Arc<ClientConfig>) -> Self {
        Self {
            options,
            tls_config,
            dkim_signer: None,
            relay_map: None,
            pool: None,
            tls_policy: None,
            tls_policy_map: None,
            default_relay: None,
        }
    }

    /// Enable outbound SMTP connection pooling/reuse.
    pub fn with_connection_pool(mut self, pool: Arc<SmtpConnectionPool>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Attach an RFC 6376 DKIM signer (Ed25519 or RSA-SHA256) to sign outbound messages automatically.
    pub fn with_dkim_signer(mut self, signer: Arc<DkimSigner>) -> Self {
        self.dkim_signer = Some(signer);
        self
    }

    /// Attach a Mailcow-style sender-dependent relayhost lookup table.
    pub fn with_sender_relay_map(mut self, map: Arc<SenderRelayMap>) -> Self {
        self.relay_map = Some(map);
        self
    }

    /// Attach the per-domain DANE/MTA-STS policy engine consulted before
    /// direct-MX delivery. Only applies when the configured TLS level is
    /// opportunistic (`may`/`dane`/`mta_sts`): a domain publishing an
    /// authenticated TLSA set or an MTA-STS `enforce` policy is upgraded to
    /// mandatory verified TLS, every other domain stays opportunistic with
    /// plaintext fallback. Explicit levels (`none`/`encrypt`/`verify`/
    /// `dane_only`) and relayhost delivery never consult it.
    pub fn with_tls_policy(
        mut self,
        engine: Arc<PolicyEngine>,
        resolver: Arc<dyn TlsPolicyResolver>,
    ) -> Self {
        self.tls_policy = Some((engine, resolver));
        self
    }

    /// Attach the operator TLS policy map (`smtp_tls_policy_maps`).
    /// A matching entry overrides the global TLS level for that
    /// recipient domain on direct-MX, transport, and relay delivery.
    pub fn with_tls_policy_map(mut self, map: Arc<TlsPolicyMap>) -> Self {
        self.tls_policy_map = Some(map);
        self
    }

    /// Attach the global smarthost (`[outbound] relay_host` with its
    /// AUTH/TLS terms). Sender-dependent relays still win over it.
    pub fn with_default_relay(mut self, relay: RelayHost) -> Self {
        self.default_relay = Some(relay);
        self
    }

    /// Clone with a different fixed TLS level (policy already resolved;
    /// per-domain lookups are not re-consulted).
    pub fn with_tls_level(&self, level: TlsSecurityLevel) -> Self {
        let mut opts = self.options.clone();
        opts.tls_level = level;
        Self {
            options: opts,
            tls_config: Arc::clone(&self.tls_config),
            dkim_signer: self.dkim_signer.clone(),
            relay_map: None,
            pool: self.pool.clone(),
            tls_policy: self.tls_policy.clone(),
            tls_policy_map: None,
            default_relay: None,
        }
    }

    /// Clone configured for one relay hop: relay AUTH (when set) and
    /// TLS level (explicit relay level, else `fallback_level`, else the
    /// global level). Recipient-domain DANE/MTA-STS publication is not
    /// consulted for a smarthost; operator policy-map levels are passed
    /// in via `fallback_level` by the caller.
    pub fn relay_client(
        &self,
        relay: &RelayHost,
        fallback_level: Option<TlsSecurityLevel>,
    ) -> Self {
        let mut opts = self.options.clone();
        if relay.auth.is_some() {
            opts.auth.clone_from(&relay.auth);
        }
        if let Some(level) = relay.tls_level.or(fallback_level) {
            opts.tls_level = level;
        }
        Self {
            options: opts,
            tls_config: Arc::clone(&self.tls_config),
            dkim_signer: self.dkim_signer.clone(),
            relay_map: None,
            pool: self.pool.clone(),
            tls_policy: None,
            tls_policy_map: None,
            default_relay: None,
        }
    }

    /// Operator policy-map level for a recipient domain, if configured.
    pub async fn tls_policy_level(&self, domain: &str) -> Option<TlsSecurityLevel> {
        match &self.tls_policy_map {
            Some(map) => map.lookup(domain).await,
            None => None,
        }
    }

    /// Resolve MX records (or relayhost) for `recipient_domain` and
    /// attempt delivery. Precedence: sender-dependent relay >
    /// global `relay_host` smarthost > direct MX. The operator TLS
    /// policy map level for the recipient domain, when configured,
    /// overrides the global level on every hop (a relay's own explicit
    /// `tls_level` still wins for that hop).
    pub async fn deliver_via_mx<R: MxResolver + ?Sized>(
        &self,
        resolver: &R,
        recipient_domain: &str,
        msg: &OutboundMessage,
    ) -> Result<DeliveryReport, ClientError> {
        let policy_level = self.tls_policy_level(recipient_domain).await;

        // 1. Sender-dependent relayhost.
        if let Some(relay_map) = &self.relay_map {
            if let Some(sender) = msg.mail_from.as_mailbox().map(ToString::to_string) {
                if let Some(relay) = relay_map.lookup(&sender) {
                    let relay_client = self.relay_client(relay, policy_level);
                    return if relay.implicit_tls {
                        relay_client
                            .deliver_to_target_implicit_tls(&relay.target, msg)
                            .await
                    } else {
                        relay_client.deliver_to_target(&relay.target, msg).await
                    };
                }
            }
        }

        // 2. Global smarthost.
        if let Some(relay) = &self.default_relay {
            let relay_client = self.relay_client(relay, policy_level);
            return if relay.implicit_tls {
                relay_client
                    .deliver_to_target_implicit_tls(&relay.target, msg)
                    .await
            } else {
                relay_client.deliver_to_target(&relay.target, msg).await
            };
        }

        // 3. Direct MX. An operator policy-map level replaces the
        // global level as the baseline for DANE/MTA-STS consultation.
        let client;
        let effective = match policy_level {
            Some(level) => {
                client = self.with_tls_level(level);
                &client
            }
            None => self,
        };
        let targets = resolver.resolve_mx(recipient_domain).await?;
        if targets.is_empty() {
            return Err(ClientError::NoMxTargets(recipient_domain.to_string()));
        }

        let mut last_err = None;
        for target in &targets {
            match effective
                .deliver_to_mx_target(recipient_domain, target, msg)
                .await
            {
                Ok(report) => return Ok(report),
                Err(e @ ClientError::PermanentRemote { .. }) => return Err(e),
                Err(e) => {
                    debug!(exchange = %target.exchange, port = target.port, error = %e, "MX target failed; trying next");
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| ClientError::NoMxTargets(recipient_domain.to_string())))
    }

    /// Deliver to one MX target, first resolving the recipient domain's
    /// DANE/MTA-STS policy when a policy engine is attached and the
    /// effective level consults it. The engine's baseline is the
    /// effective level (operator policy map wins over the global
    /// default). A policy failure (e.g. MTA-STS `enforce` MX mismatch)
    /// fails this target only; the caller tries the next MX, and the
    /// queue's bounded retry policy caps total deferral.
    async fn deliver_to_mx_target(
        &self,
        recipient_domain: &str,
        target: &MxTarget,
        msg: &OutboundMessage,
    ) -> Result<DeliveryReport, ClientError> {
        if let Some((_, resolver)) = &self.tls_policy {
            if self.options.tls_level.consults_policy() {
                let engine = PolicyEngine::new(self.options.tls_level);
                let policy = engine
                    .resolve(
                        resolver.as_ref(),
                        recipient_domain,
                        &target.exchange,
                        target.port,
                    )
                    .await
                    .map_err(|e| {
                        warn!(
                            domain = %recipient_domain,
                            exchange = %target.exchange,
                            error = %e,
                            "TLS policy resolution failed for MX target; deferring this target"
                        );
                        ClientError::Tls(e)
                    })?;
                debug!(
                    domain = %recipient_domain,
                    exchange = %target.exchange,
                    level = ?policy.level,
                    require_tls = policy.require_tls,
                    "resolved outbound TLS policy"
                );
                return self.deliver_with_policy(target, msg, &policy).await;
            }
        }
        self.deliver_to_target(target, msg).await
    }

    /// Deliver a message directly to a specific `MxTarget` using plaintext or STARTTLS.
    pub async fn deliver_to_target(
        &self,
        target: &MxTarget,
        msg: &OutboundMessage,
    ) -> Result<DeliveryReport, ClientError> {
        self.deliver_to_target_with_dane(target, msg, None).await
    }

    /// Deliver a message directly to a specific `MxTarget` with optional DANE TLSA records
    /// from `crate::tls::PolicyEngine`.
    pub async fn deliver_to_target_with_dane(
        &self,
        target: &MxTarget,
        msg: &OutboundMessage,
        dane_records: Option<Vec<TlsaRecord>>,
    ) -> Result<DeliveryReport, ClientError> {
        let span =
            info_span!("smtp_client_deliver", exchange = %target.exchange, port = target.port);
        self.deliver_starttls_inner(target, msg, dane_records)
            .instrument(span)
            .await
    }

    /// Deliver a message using Implicit TLS (SMTPS, typically port 465).
    pub async fn deliver_to_target_implicit_tls(
        &self,
        target: &MxTarget,
        msg: &OutboundMessage,
    ) -> Result<DeliveryReport, ClientError> {
        let span =
            info_span!("smtps_client_deliver", exchange = %target.exchange, port = target.port);
        async {
            let addr = format!("{}:{}", target.exchange, target.port);
            let tcp = timeout(self.options.connect_timeout, TcpStream::connect(&addr))
                .await
                .map_err(|_| ClientError::Timeout)??;

            let server_name = ServerName::try_from(target.exchange.clone()).map_err(|e| {
                ClientError::Tls(crate::tls::TlsError::Config(format!(
                    "invalid TLS SNI '{}': {e}",
                    target.exchange
                )))
            })?;

            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = timeout(
                self.options.connect_timeout,
                connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| ClientError::Timeout)??;

            let mut reader = BufReader::new(tls_stream);
            let greeting = read_reply(&mut reader, self.options.command_timeout).await?;
            expect_code(&greeting, 220)?;

            let exts = self.send_ehlo(&mut reader).await?;
            let (code, response_message) = self
                .authenticate_and_send_message(&mut reader, &exts, msg)
                .await?;

            Ok(DeliveryReport {
                target: target.clone(),
                tls_used: true,
                tls_fallback: false,
                response_code: code,
                response_message,
            })
        }
        .instrument(span)
        .await
    }

    /// Deliver a message using an evaluated `EffectiveTlsPolicy` from `crate::tls::PolicyEngine`.
    pub async fn deliver_with_policy(
        &self,
        target: &MxTarget,
        msg: &OutboundMessage,
        policy: &crate::tls::EffectiveTlsPolicy,
    ) -> Result<DeliveryReport, ClientError> {
        let mut opts = self.options.clone();
        opts.tls_level = policy.level;
        let client = SmtpClient {
            options: opts,
            tls_config: Arc::clone(&self.tls_config),
            dkim_signer: self.dkim_signer.clone(),
            relay_map: None,
            pool: self.pool.clone(),
            // Policy already resolved for this target; do not re-consult.
            tls_policy: None,
            tls_policy_map: None,
            default_relay: None,
        };
        let dane = match &policy.source {
            TlsPolicySource::Dane(recs) => Some(recs.clone()),
            _ => None,
        };
        client.deliver_to_target_with_dane(target, msg, dane).await
    }

    async fn deliver_starttls_inner(
        &self,
        target: &MxTarget,
        msg: &OutboundMessage,
        dane_records: Option<Vec<TlsaRecord>>,
    ) -> Result<DeliveryReport, ClientError> {
        let has_dane = dane_records.as_ref().is_some_and(|r| !r.is_empty());
        match self.deliver_attempt(target, msg, dane_records, false).await {
            Ok(report) => Ok(report),
            Err(attempt) => {
                // Postfix `smtp_tls_security_level = may`: an opportunistic
                // STARTTLS failure (broken handshake, expired/untrusted
                // certificate, STARTTLS refused) retries exactly once in
                // plaintext on a fresh connection instead of deferring.
                // Never when policy requires TLS (MTA-STS enforce, DANE,
                // explicit encrypt/verify/dane_only), never with AUTH
                // credentials to leak, and never after message submission
                // has begun (the failure must be in the TLS phase).
                let may_fallback = attempt.tls_phase
                    && self.options.tls_level.allows_plaintext_fallback()
                    && !has_dane
                    && self.options.auth.is_none();
                if !may_fallback {
                    return Err(attempt.error);
                }
                warn!(
                    exchange = %target.exchange,
                    port = target.port,
                    level = ?self.options.tls_level,
                    error = %attempt.error,
                    "opportunistic STARTTLS failed; retrying once in plaintext"
                );
                let mut report = self
                    .deliver_attempt(target, msg, None, true)
                    .await
                    .map_err(|e| e.error)?;
                report.tls_fallback = true;
                Ok(report)
            }
        }
    }

    /// One delivery attempt. With `force_plaintext`, STARTTLS is not
    /// attempted even if advertised (the bounded fallback retry).
    /// Errors are tagged with whether they occurred in the TLS phase
    /// (STARTTLS command, handshake/certificate validation, post-TLS EHLO),
    /// before authentication or message submission began.
    async fn deliver_attempt(
        &self,
        target: &MxTarget,
        msg: &OutboundMessage,
        dane_records: Option<Vec<TlsaRecord>>,
        force_plaintext: bool,
    ) -> Result<DeliveryReport, AttemptError> {
        let must_tls = self.options.tls_level.requires_tls();

        // Attempt pooled connection reuse first (Postfix scache parity).
        // A pooled plaintext connection must never satisfy a mandatory-TLS
        // policy, and the forced-plaintext fallback always uses a fresh
        // connection so its behaviour is exactly one plaintext attempt.
        if !force_plaintext {
            if let Some(pool) = &self.pool {
                if let Some(mut pooled) = pool.take(&target.exchange, target.port) {
                    if must_tls && !pooled.tls_used {
                        debug!(
                            exchange = %target.exchange,
                            "dropping pooled plaintext connection: TLS is required"
                        );
                    } else {
                        let rset_ok = match &mut pooled.stream {
                            PooledStream::Plain(r) => {
                                write_cmd(r, &SmtpCommand::Rset, self.options.command_timeout)
                                    .await
                                    .is_ok()
                                    && read_reply(r, self.options.command_timeout)
                                        .await
                                        .is_ok_and(|rep| rep.code == 250)
                            }
                            PooledStream::Tls(r) => {
                                write_cmd(r, &SmtpCommand::Rset, self.options.command_timeout)
                                    .await
                                    .is_ok()
                                    && read_reply(r, self.options.command_timeout)
                                        .await
                                        .is_ok_and(|rep| rep.code == 250)
                            }
                        };
                        if rset_ok {
                            let send_res = match &mut pooled.stream {
                                PooledStream::Plain(r) => {
                                    self.send_message_only(r, &pooled.exts, msg, false).await
                                }
                                PooledStream::Tls(r) => {
                                    self.send_message_only(r, &pooled.exts, msg, false).await
                                }
                            };
                            if let Ok((code, response_message)) = send_res {
                                let tls_used = pooled.tls_used;
                                pooled.uses += 1;
                                pool.put(&target.exchange, target.port, pooled);
                                return Ok(DeliveryReport {
                                    target: target.clone(),
                                    tls_used,
                                    tls_fallback: false,
                                    response_code: code,
                                    response_message,
                                });
                            }
                        }
                    }
                }
            }
        }

        let addr = format!("{}:{}", target.exchange, target.port);
        let tcp = timeout(self.options.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| AttemptError::plain(ClientError::Timeout))?
            .map_err(|e| AttemptError::plain(ClientError::from(e)))?;

        let mut reader = BufReader::new(tcp);

        // 220 greeting
        let greeting = read_reply(&mut reader, self.options.command_timeout)
            .await
            .map_err(AttemptError::plain)?;
        expect_code(&greeting, 220).map_err(AttemptError::plain)?;

        // Initial EHLO
        let exts = self
            .send_ehlo(&mut reader)
            .await
            .map_err(AttemptError::plain)?;
        let remote_supports_starttls = exts.iter().any(|e| matches!(e, EsmtpExtension::StartTls));

        let want_tls = !force_plaintext
            && self.options.tls_level != TlsSecurityLevel::None
            && remote_supports_starttls;

        if must_tls && !remote_supports_starttls {
            return Err(AttemptError::plain(ClientError::Tls(
                crate::tls::TlsError::PolicyViolation {
                    domain: target.exchange.clone(),
                    reason: "remote MTA does not advertise STARTTLS".to_string(),
                },
            )));
        }

        if want_tls {
            // Everything up to the post-TLS EHLO is the TLS phase: failures
            // here happen before AUTH/MAIL, so an opportunistic retry in
            // plaintext cannot duplicate or leak anything.
            let tls_phase = |e: ClientError| AttemptError {
                error: e,
                tls_phase: true,
            };
            write_cmd(
                &mut reader,
                &SmtpCommand::StartTls,
                self.options.command_timeout,
            )
            .await
            .map_err(tls_phase)?;
            let tls_reply = read_reply(&mut reader, self.options.command_timeout)
                .await
                .map_err(tls_phase)?;
            expect_code(&tls_reply, 220).map_err(tls_phase)?;

            let server_name = ServerName::try_from(target.exchange.clone()).map_err(|e| {
                tls_phase(ClientError::Tls(crate::tls::TlsError::Config(format!(
                    "invalid TLS SNI '{}': {e}",
                    target.exchange
                ))))
            })?;

            let tls_cfg = if let Some(recs) = dane_records.filter(|r| !r.is_empty()) {
                build_dane_client_config(recs).map_err(|e| AttemptError::plain(e.into()))?
            } else if matches!(
                self.options.tls_level,
                TlsSecurityLevel::Verify | TlsSecurityLevel::MtaSts | TlsSecurityLevel::Dane
            ) {
                // Verified PKIX: explicit verify / MTA-STS enforce, and the
                // `dane` level without TLSA records (its failure then falls
                // back to plaintext under opportunistic semantics).
                Arc::clone(&self.tls_config)
            } else {
                // `may`/`encrypt`: encrypt opportunistically even with a
                // self-signed/expired peer certificate (Postfix `may` does
                // not verify); only a broken handshake falls back.
                build_opportunistic_client_config().map_err(|e| AttemptError::plain(e.into()))?
            };

            let connector = TlsConnector::from(tls_cfg);
            let tcp_inner = reader.into_inner();
            let tls_stream = timeout(
                self.options.connect_timeout,
                connector.connect(server_name, tcp_inner),
            )
            .await
            .map_err(|_| tls_phase(ClientError::Timeout))?
            .map_err(|e| tls_phase(ClientError::from(e)))?;

            let mut tls_reader = BufReader::new(tls_stream);
            // RFC 3207 §4.2: MUST re-issue EHLO after STARTTLS
            let tls_exts = self.send_ehlo(&mut tls_reader).await.map_err(tls_phase)?;
            let keep_alive = self.pool.is_some();
            self.authenticate_session(&mut tls_reader, &tls_exts)
                .await
                .map_err(AttemptError::plain)?;
            let (code, response_message) = self
                .send_message_only(&mut tls_reader, &tls_exts, msg, !keep_alive)
                .await
                .map_err(AttemptError::plain)?;
            if let Some(pool) = &self.pool {
                pool.put(
                    &target.exchange,
                    target.port,
                    PooledConn {
                        stream: PooledStream::Tls(Box::new(tls_reader)),
                        exts: tls_exts,
                        tls_used: true,
                        last_used: Instant::now(),
                        uses: 1,
                    },
                );
            }

            Ok(DeliveryReport {
                target: target.clone(),
                tls_used: true,
                tls_fallback: false,
                response_code: code,
                response_message,
            })
        } else {
            if self.options.tls_level != TlsSecurityLevel::None
                && !remote_supports_starttls
                && !force_plaintext
            {
                debug!(
                    exchange = %target.exchange,
                    level = ?self.options.tls_level,
                    "remote MTA does not advertise STARTTLS; delivering in plaintext (opportunistic)"
                );
            }
            let keep_alive = self.pool.is_some() && !force_plaintext;
            self.authenticate_session(&mut reader, &exts)
                .await
                .map_err(AttemptError::plain)?;
            let (code, response_message) = self
                .send_message_only(&mut reader, &exts, msg, !keep_alive)
                .await
                .map_err(AttemptError::plain)?;
            if keep_alive {
                if let Some(pool) = &self.pool {
                    pool.put(
                        &target.exchange,
                        target.port,
                        PooledConn {
                            stream: PooledStream::Plain(reader),
                            exts,
                            tls_used: false,
                            last_used: Instant::now(),
                            uses: 1,
                        },
                    );
                }
            }
            Ok(DeliveryReport {
                target: target.clone(),
                tls_used: false,
                tls_fallback: false,
                response_code: code,
                response_message,
            })
        }
    }

    async fn send_ehlo<S>(
        &self,
        reader: &mut BufReader<S>,
    ) -> Result<Vec<EsmtpExtension>, ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        write_cmd(
            reader,
            &SmtpCommand::Ehlo {
                domain: self.options.ehlo_domain.clone(),
            },
            self.options.command_timeout,
        )
        .await?;
        let reply = read_reply(reader, self.options.command_timeout).await?;
        expect_2xx(&reply)?;

        let mut exts = Vec::new();
        for line in reply.lines.iter().skip(1) {
            if let Some(ext) = EsmtpExtension::parse_ehlo_line(line) {
                exts.push(ext);
            }
        }
        Ok(exts)
    }

    async fn authenticate_and_send_message<S>(
        &self,
        reader: &mut BufReader<S>,
        exts: &[EsmtpExtension],
        msg: &OutboundMessage,
    ) -> Result<(u16, String), ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.authenticate_session(reader, exts).await?;
        self.send_message_only(reader, exts, msg, true).await
    }

    async fn authenticate_session<S>(
        &self,
        reader: &mut BufReader<S>,
        exts: &[EsmtpExtension],
    ) -> Result<(), ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // Optional SASL AUTH (PLAIN preferred, fallback to LOGIN)
        if let Some(creds) = &self.options.auth {
            let advertised_mechs: Vec<AuthMechanism> = exts
                .iter()
                .find_map(|e| match e {
                    EsmtpExtension::Auth(m) => Some(m.clone()),
                    _ => None,
                })
                .unwrap_or_default();

            if advertised_mechs.contains(&AuthMechanism::Login)
                && !advertised_mechs.contains(&AuthMechanism::Plain)
            {
                write_cmd(
                    reader,
                    &SmtpCommand::Auth {
                        mechanism: AuthMechanism::Login,
                        initial_response: None,
                    },
                    self.options.command_timeout,
                )
                .await?;
                let c1 = read_reply(reader, self.options.command_timeout).await?;
                expect_code(&c1, 334)?;
                write_raw_line(
                    reader.get_mut(),
                    &format!("{}\r\n", B64.encode(creds.username.as_bytes())),
                    self.options.command_timeout,
                )
                .await?;
                let c2 = read_reply(reader, self.options.command_timeout).await?;
                expect_code(&c2, 334)?;
                write_raw_line(
                    reader.get_mut(),
                    &format!("{}\r\n", B64.encode(creds.password.as_bytes())),
                    self.options.command_timeout,
                )
                .await?;
                let ok = read_reply(reader, self.options.command_timeout).await?;
                expect_code(&ok, 235)?;
            } else {
                let mut raw = Vec::new();
                raw.push(0);
                raw.extend_from_slice(creds.username.as_bytes());
                raw.push(0);
                raw.extend_from_slice(creds.password.as_bytes());
                let token = B64.encode(raw);
                write_cmd(
                    reader,
                    &SmtpCommand::Auth {
                        mechanism: AuthMechanism::Plain,
                        initial_response: Some(token),
                    },
                    self.options.command_timeout,
                )
                .await?;
                let auth_reply = read_reply(reader, self.options.command_timeout).await?;
                expect_code(&auth_reply, 235)?;
            }
        }

        Ok(())
    }

    async fn send_message_only<S>(
        &self,
        reader: &mut BufReader<S>,
        exts: &[EsmtpExtension],
        msg: &OutboundMessage,
        send_quit: bool,
    ) -> Result<(u16, String), ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // Optional outbound DKIM signing prior to transmission. Skip when the
        // message was already signed at submission time (same domain+selector)
        // so relaying never stacks duplicate DKIM-Signature headers.
        let payload_bytes: Vec<u8> = if let Some(signer) = &self.dkim_signer {
            if signer.already_signed(&msg.raw_data) {
                msg.raw_data.clone()
            } else {
                signer.sign_message(&msg.raw_data)?
            }
        } else {
            msg.raw_data.clone()
        };

        let supports_size = exts.iter().any(|e| matches!(e, EsmtpExtension::Size(_)));
        let supports_8bit = exts
            .iter()
            .any(|e| matches!(e, EsmtpExtension::EightBitMime));
        let supports_pipelining = exts.iter().any(|e| matches!(e, EsmtpExtension::Pipelining));

        let mail_params = MailParams {
            size: supports_size.then_some(payload_bytes.len() as u64),
            body: supports_8bit.then_some(BodyType::EightBitMime),
            ..MailParams::default()
        };

        let mail_cmd = SmtpCommand::MailFrom {
            path: msg.mail_from.clone(),
            params: mail_params,
        };

        if supports_pipelining {
            // RFC 2920 PIPELINING: batch MAIL FROM + all RCPT TO + DATA in one flush
            let mut batch = String::new();
            batch.push_str(&mail_cmd.to_wire_line());
            for rcpt in &msg.rcpt_to {
                let rcpt_cmd = SmtpCommand::RcptTo {
                    path: rcpt.clone(),
                    params: RcptParams::default(),
                };
                batch.push_str(&rcpt_cmd.to_wire_line());
            }
            batch.push_str(&SmtpCommand::Data.to_wire_line());
            write_raw_line(reader.get_mut(), &batch, self.options.command_timeout).await?;

            let mf_reply = read_reply(reader, self.options.command_timeout).await?;
            expect_2xx(&mf_reply)?;
            for _ in &msg.rcpt_to {
                let rcpt_reply = read_reply(reader, self.options.command_timeout).await?;
                expect_2xx(&rcpt_reply)?;
            }
            let data_reply = read_reply(reader, self.options.command_timeout).await?;
            expect_code(&data_reply, 354)?;
        } else {
            write_cmd(reader, &mail_cmd, self.options.command_timeout).await?;
            let mf_reply = read_reply(reader, self.options.command_timeout).await?;
            expect_2xx(&mf_reply)?;

            for rcpt in &msg.rcpt_to {
                write_cmd(
                    reader,
                    &SmtpCommand::RcptTo {
                        path: rcpt.clone(),
                        params: RcptParams::default(),
                    },
                    self.options.command_timeout,
                )
                .await?;
                let rcpt_reply = read_reply(reader, self.options.command_timeout).await?;
                expect_2xx(&rcpt_reply)?;
            }

            write_cmd(reader, &SmtpCommand::Data, self.options.command_timeout).await?;
            let data_reply = read_reply(reader, self.options.command_timeout).await?;
            expect_code(&data_reply, 354)?;
        }

        // Stream dot-stuffed payload (dot_stuff already appends the terminating CRLF.CRLF)
        let stuffed = dot_stuff(&payload_bytes);
        timeout(self.options.command_timeout, async {
            reader.get_mut().write_all(&stuffed).await?;
            reader.get_mut().flush().await
        })
        .await
        .map_err(|_| ClientError::Timeout)??;

        let final_reply = read_reply(reader, self.options.command_timeout).await?;
        expect_2xx(&final_reply)?;

        if send_quit {
            let _ = write_cmd(reader, &SmtpCommand::Quit, self.options.command_timeout).await;
            let _ = read_reply(reader, self.options.command_timeout).await;
        }

        Ok((final_reply.code, final_reply.lines.join(" ")))
    }
}

/// Delivery-attempt failure tagged with its phase: `tls_phase` failures
/// happened during STARTTLS/handshake/post-TLS EHLO, before AUTH or message
/// submission, so an opportunistic plaintext retry is safe.
struct AttemptError {
    error: ClientError,
    tls_phase: bool,
}

impl AttemptError {
    fn plain(error: ClientError) -> Self {
        Self {
            error,
            tls_phase: false,
        }
    }
}

async fn write_cmd<S>(
    reader: &mut BufReader<S>,
    cmd: &SmtpCommand,
    cmd_timeout: Duration,
) -> Result<(), ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_raw_line(reader.get_mut(), &cmd.to_wire_line(), cmd_timeout).await
}

async fn write_raw_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &str,
    cmd_timeout: Duration,
) -> Result<(), ClientError> {
    timeout(cmd_timeout, async {
        writer.write_all(data.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| ClientError::Timeout)??;
    Ok(())
}

async fn read_reply<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    cmd_timeout: Duration,
) -> Result<SmtpReply, ClientError> {
    let mut code: u16;
    let mut lines = Vec::new();

    loop {
        let mut buf = Vec::new();
        let n = timeout(cmd_timeout, reader.read_until(b'\n', &mut buf))
            .await
            .map_err(|_| ClientError::Timeout)??;
        if n == 0 {
            return Err(ClientError::Protocol(
                "unexpected EOF from remote MTA".to_string(),
            ));
        }
        if buf.len() > MAX_REPLY_LINE_LEN {
            return Err(ClientError::Protocol(
                "SMTP reply line too long".to_string(),
            ));
        }
        let line = String::from_utf8_lossy(&buf)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if line.len() < 3 {
            return Err(ClientError::Protocol(format!(
                "malformed SMTP reply: '{line}'"
            )));
        }
        let parsed_code: u16 = line[..3]
            .parse()
            .map_err(|_| ClientError::Protocol(format!("invalid SMTP reply code in '{line}'")))?;
        code = parsed_code;
        let sep = line.as_bytes().get(3).copied().unwrap_or(b' ');
        let text = if line.len() > 4 {
            line[4..].to_string()
        } else {
            String::new()
        };
        lines.push(text);
        if sep != b'-' {
            break;
        }
    }

    Ok(SmtpReply::multiline(code, lines))
}

fn expect_code(reply: &SmtpReply, expected: u16) -> Result<(), ClientError> {
    if reply.code == expected {
        return Ok(());
    }
    let msg = reply.lines.join(" ");
    if (400..500).contains(&reply.code) {
        Err(ClientError::TransientRemote {
            code: reply.code,
            message: msg,
        })
    } else {
        Err(ClientError::PermanentRemote {
            code: reply.code,
            message: msg,
        })
    }
}

fn expect_2xx(reply: &SmtpReply) -> Result<(), ClientError> {
    if (200..300).contains(&reply.code) {
        return Ok(());
    }
    let msg = reply.lines.join(" ");
    if (400..500).contains(&reply.code) {
        Err(ClientError::TransientRemote {
            code: reply.code,
            message: msg,
        })
    } else {
        Err(ClientError::PermanentRemote {
            code: reply.code,
            message: msg,
        })
    }
}
