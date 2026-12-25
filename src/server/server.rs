use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::proto::{EnhancedStatusCode, SmtpReply};
use rustls::ServerConfig as RustlsServerConfig;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crate::auth::DkimSigner;
use crate::server::session::{handle_connection, SessionDeps};
use crate::server::{
    AcceptAllRecipientValidator, Authenticator, BareNewlinePolicy, ConnectionGuard,
    ConnectionGuardConfig, Greylister, ListenerConfig, ListenerMode, MailSink, NoopSpamFilter,
    RecipientValidator, RejectAllAuthenticator, ServerConfig, ServerError, ServerMetrics,
    SlidingWindowRateLimiter, SpamFilterHook, TrustedNetwork, TrustedProxy,
};

/// Async Tokio SMTP server with connection limiting, virtual routing, rate limiting,
/// SMTP smuggling protection, Prometheus metrics, and graceful connection draining on shutdown.
pub struct SmtpServer {
    config: ServerConfig,
    tls_acceptor: Option<TlsAcceptor>,
    authenticator: Arc<dyn Authenticator>,
    recipient_validator: Arc<dyn RecipientValidator>,
    spam_filter: Arc<dyn SpamFilterHook>,
    rate_limiter: Option<Arc<SlidingWindowRateLimiter>>,
    greylister: Option<Arc<Greylister>>,
    connection_guard: Arc<ConnectionGuard>,
    metrics: Arc<ServerMetrics>,
    pregreet_delay: Duration,
    enforce_sender_login_match: bool,
    /// auth_user (lowercase) -> extra MAIL FROM addresses that user may send as.
    sender_aliases: Arc<RwLock<HashMap<String, Vec<String>>>>,
    local_domains: Arc<RwLock<HashSet<String>>>,
    reject_unauthenticated_local_sender: bool,
    dkim_signer: Arc<RwLock<Option<Arc<DkimSigner>>>>,
    trusted_proxies: Vec<TrustedProxy>,
    trusted_relay_networks: Vec<TrustedNetwork>,
    sink: Arc<dyn MailSink>,
}

impl std::fmt::Debug for SmtpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpServer")
            .field("config", &self.config)
            .field("tls_enabled", &self.tls_acceptor.is_some())
            .field("rate_limiter_enabled", &self.rate_limiter.is_some())
            .finish_non_exhaustive()
    }
}

impl SmtpServer {
    pub fn new(config: ServerConfig, sink: Arc<dyn MailSink>) -> Self {
        let guard_cfg = ConnectionGuardConfig {
            max_connections_per_ip: config.limits.max_connections_per_ip.max(1),
            ..ConnectionGuardConfig::default()
        };
        Self {
            config,
            tls_acceptor: None,
            authenticator: Arc::new(RejectAllAuthenticator),
            recipient_validator: Arc::new(AcceptAllRecipientValidator),
            spam_filter: Arc::new(NoopSpamFilter),
            rate_limiter: None,
            greylister: None,
            connection_guard: Arc::new(ConnectionGuard::new(guard_cfg)),
            metrics: Arc::new(ServerMetrics::new()),
            pregreet_delay: Duration::ZERO,
            enforce_sender_login_match: false,
            sender_aliases: Arc::new(RwLock::new(HashMap::new())),
            local_domains: Arc::new(RwLock::new(HashSet::new())),
            reject_unauthenticated_local_sender: false,
            dkim_signer: Arc::new(RwLock::new(None)),
            trusted_proxies: Vec::new(),
            trusted_relay_networks: Vec::new(),
            sink,
        }
    }

    pub fn with_tls(mut self, tls_config: Arc<RustlsServerConfig>) -> Self {
        self.tls_acceptor = Some(TlsAcceptor::from(tls_config));
        self
    }

    pub fn with_authenticator(mut self, auth: Arc<dyn Authenticator>) -> Self {
        self.authenticator = auth;
        self
    }

    pub fn with_recipient_validator(mut self, validator: Arc<dyn RecipientValidator>) -> Self {
        self.recipient_validator = validator;
        self
    }

    pub fn with_spam_filter(mut self, filter: Arc<dyn SpamFilterHook>) -> Self {
        self.spam_filter = filter;
        self
    }

    pub fn with_rate_limiter(mut self, limiter: Arc<SlidingWindowRateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Enable triplet greylisting for unauthenticated inbound MX traffic.
    pub fn with_greylister(mut self, greylister: Arc<Greylister>) -> Self {
        self.greylister = Some(greylister);
        self
    }

    /// Configure a custom per-IP connection concurrency/rate limiter and AUTH tarpit guard.
    pub fn with_connection_guard(mut self, guard: Arc<ConnectionGuard>) -> Self {
        self.connection_guard = guard;
        self
    }

    /// Attach a shared `ServerMetrics` registry for `/metrics` and `/healthz` observability.
    pub fn with_metrics(mut self, metrics: Arc<ServerMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Access the server's shared `ServerMetrics` handle.
    pub fn metrics(&self) -> Arc<ServerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Override the bare-newline (SMTP smuggling protection) policy.
    pub fn with_bare_newline_policy(mut self, policy: BareNewlinePolicy) -> Self {
        self.config.bare_newline_policy = policy;
        self
    }

    /// Enable Postscreen-style pre-greeting talker detection with the given banner delay.
    pub fn with_pregreet_delay(mut self, delay: Duration) -> Self {
        self.pregreet_delay = delay;
        self
    }

    /// Enforce Postfix-style `reject_sender_login_mismatch` for authenticated sessions.
    pub fn with_enforce_sender_login_match(mut self, enforce: bool) -> Self {
        self.enforce_sender_login_match = enforce;
        self
    }

    /// Extra sender addresses each authenticated user may use
    /// (`smtpd_sender_login_maps`): map of auth user -> allowed MAIL FROM list.
    pub fn with_sender_aliases(self, aliases: HashMap<String, Vec<String>>) -> Self {
        self.reload_sender_aliases(aliases);
        self
    }

    /// Replace the sender-alias map on a running server (config reload).
    pub fn reload_sender_aliases(&self, aliases: HashMap<String, Vec<String>>) {
        let normalized = aliases
            .into_iter()
            .map(|(user, senders)| {
                (
                    user.trim().to_ascii_lowercase(),
                    senders
                        .into_iter()
                        .map(|a| a.trim().to_ascii_lowercase())
                        .collect(),
                )
            })
            .collect();
        if let Ok(mut guard) = self.sender_aliases.write() {
            *guard = normalized;
        }
    }

    /// Local/virtual domains whose senders must authenticate.
    pub fn with_local_domains<I, S>(self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.reload_local_domains(domains);
        self
    }

    /// Replace the local-domain set on a running server (config reload).
    pub fn reload_local_domains<I, S>(&self, domains: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let normalized: HashSet<String> = domains
            .into_iter()
            .map(|d| {
                d.as_ref()
                    .trim()
                    .trim_start_matches('@')
                    .to_ascii_lowercase()
            })
            .collect();
        if let Ok(mut guard) = self.local_domains.write() {
            *guard = normalized;
        }
    }

    /// Reject unauthenticated MAIL FROM claiming a local domain (spoofing).
    pub fn with_reject_unauthenticated_local_sender(mut self, reject: bool) -> Self {
        self.reject_unauthenticated_local_sender = reject;
        self
    }

    /// DKIM-sign authenticated submission mail (local LMTP and relay alike)
    /// at acceptance time, so the queued copy already carries the signature.
    pub fn with_dkim_signer(self, signer: Arc<DkimSigner>) -> Self {
        self.reload_dkim_signer(Some(signer));
        self
    }

    /// Replace/remove the DKIM signer on a running server (key rotation).
    pub fn reload_dkim_signer(&self, signer: Option<Arc<DkimSigner>>) {
        if let Ok(mut guard) = self.dkim_signer.write() {
            *guard = signer;
        }
    }

    /// Peers allowed to supply a PROXY-protocol header on listeners with
    /// `proxy_protocol = true`. Empty means any peer (only safe when the
    /// listener is reachable exclusively through the proxy).
    pub fn with_trusted_proxies(mut self, proxies: Vec<TrustedProxy>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Peers (IP/CIDR) allowed to relay without AUTH — the Postfix
    /// `mynetworks` model, for trusted internal services such as
    /// dovecrate submitting Sieve vacation replies / redirects.
    /// Trusted peers bypass the unauthenticated-local-sender check,
    /// greylisting, the spam hook and rate limiting, and their local
    /// senders are DKIM-signed like authenticated submission. Only
    /// configure networks that cannot be reached from the internet.
    pub fn with_trusted_relay_networks(mut self, networks: Vec<TrustedNetwork>) -> Self {
        self.trusted_relay_networks = networks;
        self
    }

    /// Bind a listener socket and return both the `TcpListener` and its resolved `SocketAddr`.
    pub async fn bind(addr: SocketAddr) -> Result<(TcpListener, SocketAddr), ServerError> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok((listener, local_addr))
    }

    /// Run the accept loop on `listener` until `shutdown` becomes `true`, then drain active sessions.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        listener_cfg: ListenerConfig,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), ServerError> {
        let local_addr = listener.local_addr()?;
        if listener_cfg.mode == ListenerMode::ImplicitTls && self.tls_acceptor.is_none() {
            return Err(ServerError::Config(
                "implicit TLS listener requires TLS configuration".to_string(),
            ));
        }

        let require_tls_for_auth = listener_cfg.require_tls_for_auth.unwrap_or(matches!(
            listener_cfg.mode,
            ListenerMode::StartTls | ListenerMode::ImplicitTls
        ));

        let deps = Arc::new(SessionDeps {
            server_config: self.config.clone(),
            mode: listener_cfg.mode,
            require_auth: listener_cfg.require_auth,
            require_tls_for_auth,
            tls_acceptor: self.tls_acceptor.clone(),
            authenticator: Arc::clone(&self.authenticator),
            recipient_validator: Arc::clone(&self.recipient_validator),
            spam_filter: Arc::clone(&self.spam_filter),
            rate_limiter: self.rate_limiter.clone(),
            greylister: self.greylister.clone(),
            connection_guard: Arc::clone(&self.connection_guard),
            metrics: Arc::clone(&self.metrics),
            pregreet_delay: self.pregreet_delay,
            enforce_sender_login_match: self.enforce_sender_login_match,
            sender_aliases: Arc::clone(&self.sender_aliases),
            local_domains: Arc::clone(&self.local_domains),
            reject_unauthenticated_local_sender: self.reject_unauthenticated_local_sender,
            dkim_signer: Arc::clone(&self.dkim_signer),
            proxy_protocol: listener_cfg.proxy_protocol,
            trusted_proxies: self.trusted_proxies.clone(),
            trusted_relay_networks: self.trusted_relay_networks.clone(),
            sink: Arc::clone(&self.sink),
        });

        let max_conns = self.config.limits.max_connections.max(1);
        let global_sem = Arc::new(Semaphore::new(max_conns));
        let mut active_tasks = JoinSet::new();

        info!(
            %local_addr,
            mode = ?listener_cfg.mode,
            require_auth = listener_cfg.require_auth,
            require_tls_for_auth,
            bare_newline_policy = ?self.config.bare_newline_policy,
            "mxwire SMTP listener started"
        );

        loop {
            while active_tasks.try_join_next().is_some() {}

            tokio::select! {
                accept_res = listener.accept() => {
                    let (mut stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(error = %e, "TCP accept error");
                            continue;
                        }
                    };
                    let peer_ip = peer_addr.ip();

                    // Global connection cap
                    let Ok(permit) = Arc::clone(&global_sem).try_acquire_owned() else {
                        let reply = SmtpReply::temp_fail(
                            EnhancedStatusCode(4, 3, 2),
                            "Server busy: connection limit reached",
                        );
                        let _ = timeout(Duration::from_secs(5), stream.write_all(reply.to_wire().as_bytes())).await;
                        continue;
                    };

                    // Per-IP guard runs inside the session, after any PROXY
                    // header is parsed, so limits key on the real client IP.
                    let deps = Arc::clone(&deps);
                    let session_shutdown = shutdown.clone();
                    active_tasks.spawn(async move {
                        let _global_permit = permit;
                        handle_connection(stream, peer_ip, deps, session_shutdown).await;
                    });
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!(%local_addr, active = active_tasks.len(), "mxwire SMTP listener draining connections");
                        let _ = timeout(Duration::from_secs(10), async {
                            while active_tasks.join_next().await.is_some() {}
                        }).await;
                        info!(%local_addr, "mxwire SMTP listener stopped");
                        return Ok(());
                    }
                }
            }
        }
    }
}
