mod config;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use mxwire::auth::{
    ArcSigner, DkimKeyPair, DkimSigner, DkimSigningKey, DnsResolver, HickoryDnsResolver,
    PgAuthBackend, RsaDkimKeyPair,
};
use mxwire::client::{
    AuthCredentials, ClientConfigOptions, HickoryMxResolver, LmtpClient, MxResolver, MxTarget,
    QueueDsnBounceHandler, RelayHost, RoutingDeliveryHandler, SenderRelayMap, SmtpClient,
};
use mxwire::queue::{BounceHandler, FsQueueStore, QueueScheduler, QueueStore};
use mxwire::server::{
    AuthBackendAdapter, BccMap, MxShieldHttpFilter, ObservabilityServer, QueueMailSink,
    RecipientValidator, SlidingWindowRateLimiter, SmtpServer, SrsConfig, SrsRewriter,
    TransportMap, TrustedNetwork, TrustedProxy, VirtualRouter,
};
use mxwire::tls::{
    build_server_config_from_files, HickoryTlsPolicyResolver, MtaStsCache, MtaStsPolicy,
    PolicyEngine, TlsPolicyMap, TlsPolicyResolver,
};
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use crate::config::{MxwireConfig, RoutingSection};

#[derive(Debug, Parser)]
#[command(
    name = "mxwire",
    version,
    about = "Modern async Rust SMTP MTA engine (Mailcow Postfix + postfix-tlspol replacement)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the standalone SMTP server (ports 25/465/587) and outbound/LMTP queue scheduler.
    Serve {
        /// Path to TOML configuration file.
        #[arg(short, long, default_value = "mxwire.toml")]
        config: PathBuf,
    },
    /// Inspect and manage the persistent mail queue.
    Queue {
        #[command(subcommand)]
        action: QueueCommands,
    },
    /// Fetch and validate an MTA-STS policy (live DNS+HTTPS or local file).
    #[command(name = "test-mta-sts", alias = "check-tls")]
    TestMtaSts {
        /// Target recipient domain.
        #[arg(short, long)]
        domain: String,
        /// Optional path to a local mta-sts.txt policy file to parse and validate offline.
        #[arg(short, long)]
        policy_file: Option<PathBuf>,
        /// Optional MX hostname to test against the policy's mx patterns.
        #[arg(long)]
        mx_host: Option<String>,
    },
    /// Generate and manage DKIM keys (Ed25519 or RSA-2048).
    Dkim {
        #[command(subcommand)]
        action: DkimCommands,
    },
}

#[derive(Debug, Subcommand)]
enum QueueCommands {
    /// List queued messages and summary statistics.
    List {
        /// Path to queue data directory.
        #[arg(short, long, default_value = "./var/queue")]
        dir: PathBuf,
    },
    /// Flush all deferred messages so they are retried immediately.
    Flush {
        /// Path to queue data directory.
        #[arg(short, long, default_value = "./var/queue")]
        dir: PathBuf,
    },
    /// Permanently delete a message from the queue by UUID.
    Delete {
        /// Path to queue data directory.
        #[arg(short, long, default_value = "./var/queue")]
        dir: PathBuf,
        /// Queue message UUID.
        #[arg(long)]
        id: Uuid,
    },
}

#[derive(Debug, Subcommand)]
enum DkimCommands {
    /// Generate a fresh DKIM key pair and print its DNS TXT record.
    Keygen {
        /// Signing domain (d= tag).
        #[arg(short, long)]
        domain: String,
        /// DKIM selector (s= tag).
        #[arg(short, long, default_value = "mail")]
        selector: String,
        /// Algorithm: `ed25519` or `rsa`.
        #[arg(short, long, default_value = "ed25519")]
        alg: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve { config } => run_serve(config).await,
        Commands::Queue { action } => run_queue(action).await,
        Commands::TestMtaSts {
            domain,
            policy_file,
            mx_host,
        } => run_test_mta_sts(&domain, policy_file, mx_host).await,
        Commands::Dkim { action } => run_dkim(action),
    }
}

/// Sender-alias map for `reject_sender_login_mismatch`: explicit
/// `[routing.sender_aliases]` plus every alias target may send as the alias.
fn build_sender_aliases(routing: Option<&RoutingSection>) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(routing) = routing {
        for (user, senders) in &routing.sender_aliases {
            map.entry(user.clone()).or_default().extend(senders.clone());
        }
        for (alias, targets) in &routing.aliases {
            for target in targets {
                map.entry(target.clone()).or_default().push(alias.clone());
            }
        }
    }
    map
}

/// Local domains for the unauthenticated-local-sender check.
fn build_local_domains(cfg: &MxwireConfig) -> Vec<String> {
    let mut domains: Vec<String> = cfg
        .lmtp
        .as_ref()
        .map(|l| l.local_domains.clone())
        .unwrap_or_default();
    if let Some(routing) = &cfg.routing {
        domains.extend(routing.virtual_domains.clone());
        for mb in routing.mailboxes.iter().chain(routing.aliases.keys()) {
            if let Some((_, dom)) = mb.rsplit_once('@') {
                domains.push(dom.to_string());
            }
        }
        domains.extend(routing.catch_alls.keys().cloned());
    }
    domains
}

fn load_dkim_key(
    algorithm: &str,
    key: Option<&String>,
    key_path: Option<&PathBuf>,
    label: &str,
) -> Result<DkimSigningKey> {
    let raw_key = match (key, key_path) {
        (Some(key), _) => key.clone(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .with_context(|| format!("reading {label} DKIM key {}", path.display()))?,
        (None, None) => bail!("[dkim] requires key_path or key for {label} key"),
    };
    match algorithm.to_ascii_lowercase().as_str() {
        "ed25519" => Ok(DkimSigningKey::Ed25519(DkimKeyPair::from_key_material(
            &raw_key,
        )?)),
        "rsa" => Ok(DkimSigningKey::Rsa(RsaDkimKeyPair::from_key_material(
            &raw_key,
        )?)),
        other => bail!("unsupported DKIM algorithm '{other}' (expected ed25519 or rsa)"),
    }
}

/// Load the configured DKIM signer (Ed25519 base64 seed or PEM; RSA PEM),
/// including the optional second key for dual Ed25519 + RSA signing.
fn load_dkim_signer(cfg: &MxwireConfig) -> Result<Option<Arc<DkimSigner>>> {
    let Some(dkim_cfg) = &cfg.dkim else {
        return Ok(None);
    };
    let signing_key = load_dkim_key(
        &dkim_cfg.algorithm,
        dkim_cfg.key.as_ref(),
        dkim_cfg.key_path.as_ref(),
        "primary",
    )?;
    let mut signer = DkimSigner::new(&dkim_cfg.domain, &dkim_cfg.selector, signing_key);
    if let (Some(second_selector), Some(second_algorithm)) =
        (&dkim_cfg.second_selector, &dkim_cfg.second_algorithm)
    {
        let second_key = load_dkim_key(
            second_algorithm,
            dkim_cfg.second_key.as_ref(),
            dkim_cfg.second_key_path.as_ref(),
            "second",
        )?;
        signer = signer.with_second_key(second_selector.clone(), second_key)?;
    }
    info!(
        domain = %signer.domain,
        identities = ?signer.identities(),
        "DKIM signer loaded"
    );
    Ok(Some(Arc::new(signer)))
}

/// Authentication service identifier: `[arc] authserv_id` or hostname.
fn authserv_id(cfg: &MxwireConfig) -> String {
    cfg.arc
        .as_ref()
        .and_then(|a| a.authserv_id.clone())
        .unwrap_or_else(|| cfg.server.hostname.clone())
        .to_ascii_lowercase()
}

/// Load the ARC sealer: dedicated `[arc]` identity when configured,
/// otherwise reuse the DKIM identity. `None` when sealing is disabled
/// or no signing key exists.
fn load_arc_signer(
    cfg: &MxwireConfig,
    dkim_signer: Option<&Arc<DkimSigner>>,
) -> Result<Option<Arc<ArcSigner>>> {
    if let Some(arc) = &cfg.arc {
        if !arc.enabled || !arc.seal_forwarding {
            info!("ARC sealing disabled by [arc] config");
            return Ok(None);
        }
        if let (Some(domain), Some(selector), Some(algorithm)) =
            (&arc.domain, &arc.selector, &arc.algorithm)
        {
            let key = load_dkim_key(algorithm, arc.key.as_ref(), arc.key_path.as_ref(), "ARC")?;
            info!(domain = %domain, selector = %selector, "ARC signer loaded (dedicated identity)");
            return Ok(Some(Arc::new(ArcSigner::new(
                domain.clone(),
                selector.clone(),
                authserv_id(cfg),
                key,
            ))));
        }
    }
    match dkim_signer {
        Some(signer) => {
            info!(
                domain = %signer.domain,
                selector = %signer.selector,
                "ARC sealing enabled with DKIM identity"
            );
            Ok(Some(Arc::new(signer.to_arc_signer(&authserv_id(cfg)))))
        }
        None => {
            warn!("no DKIM/ARC signing key configured; forwarded mail will not be ARC-sealed");
            Ok(None)
        }
    }
}

/// Load the SRS rewriter from `[srs]`, when configured and enabled.
fn load_srs(cfg: &MxwireConfig) -> Result<Option<Arc<SrsRewriter>>> {
    let Some(srs) = &cfg.srs else {
        warn!("no [srs] section: forwarding external senders will not be SRS-rewritten (SPF may fail at the next hop)");
        return Ok(None);
    };
    if !srs.enabled {
        info!("SRS disabled by [srs] config");
        return Ok(None);
    }
    let secret = match (&srs.secret, &srs.secret_path) {
        (Some(secret), _) => secret.clone(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .with_context(|| format!("reading SRS secret {}", path.display()))?
            .trim()
            .to_string(),
        (None, None) => bail!("[srs] requires secret or secret_path"),
    };
    let domain = srs
        .domain
        .clone()
        .unwrap_or_else(|| cfg.server.hostname.clone());
    let mut config = SrsConfig::new(domain.clone(), secret);
    config.previous_secrets = srs.previous_secrets.clone();
    config.max_age_days = srs.max_age_days;
    info!(domain = %domain, "SRS rewriting enabled");
    Ok(Some(Arc::new(SrsRewriter::new(config)?)))
}

/// BCC rules from config as (always, sender, recipient) tuples.
fn bcc_rules(
    cfg: &MxwireConfig,
) -> (
    Vec<String>,
    HashMap<String, Vec<String>>,
    HashMap<String, Vec<String>>,
) {
    match &cfg.routing {
        Some(routing) => (
            routing.always_bcc.clone(),
            routing.sender_bcc.clone(),
            routing.recipient_bcc.clone(),
        ),
        None => (Vec::new(), HashMap::new(), HashMap::new()),
    }
}

async fn run_serve(config_path: PathBuf) -> Result<()> {
    let cfg = MxwireConfig::load(&config_path)?;
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(&cfg.logging.level))
        .init();

    let queue_store = Arc::new(FsQueueStore::open(&cfg.queue.data_dir).await?);
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&queue_store)));
    let mut server = SmtpServer::new(cfg.to_server_config(), sink);

    if let Some(tls) = &cfg.tls {
        let tls_cfg = build_server_config_from_files(&tls.cert_path, &tls.key_path)
            .context("failed to load server TLS cert/key")?;
        server = server.with_tls(tls_cfg);
    }

    if let Some(auth_cfg) = &cfg.auth {
        if let Some(db_url) = &auth_cfg.database_url {
            let pool = sqlx::PgPool::connect(db_url)
                .await
                .context("failed to connect PostgreSQL auth pool")?;
            let pg_auth = Arc::new(PgAuthBackend::new(pool));
            server = server.with_authenticator(Arc::new(AuthBackendAdapter::new(pg_auth)));
        }
    }

    let mut router_handle: Option<Arc<VirtualRouter>> = None;
    if let Some(routing_cfg) = &cfg.routing {
        let router = Arc::new(VirtualRouter::new(routing_cfg.allow_authenticated_relay));
        router
            .replace_all(
                routing_cfg.virtual_domains.clone(),
                routing_cfg.mailboxes.clone(),
                routing_cfg.aliases.clone(),
                routing_cfg.catch_alls.clone(),
            )
            .await;
        let validator: Arc<dyn RecipientValidator> = Arc::clone(&router) as Arc<_>;
        server = server.with_recipient_validator(validator);
        router_handle = Some(router);
    }

    // Sender policy: on by default in the daemon (config can disable).
    server = server
        .with_enforce_sender_login_match(cfg.server.enforce_sender_login_match)
        .with_reject_unauthenticated_local_sender(cfg.server.reject_unauthenticated_local_sender)
        .with_sender_aliases(build_sender_aliases(cfg.routing.as_ref()))
        .with_local_domains(build_local_domains(&cfg));

    let trusted_proxies: Vec<TrustedProxy> = cfg
        .server
        .trusted_proxies
        .iter()
        .map(|p| TrustedProxy::parse(p).map_err(|e| anyhow::anyhow!(e)))
        .collect::<Result<_>>()?;
    server = server.with_trusted_proxies(trusted_proxies);

    let trusted_relay_networks: Vec<TrustedNetwork> = cfg
        .server
        .trusted_relay_networks
        .iter()
        .map(|n| TrustedNetwork::parse(n).map_err(|e| anyhow::anyhow!(e)))
        .collect::<Result<_>>()?;
    if !trusted_relay_networks.is_empty() {
        info!(
            networks = ?cfg.server.trusted_relay_networks,
            "trusted relay networks enabled (unauthenticated relay for internal services)"
        );
    }
    server = server.with_trusted_relay_networks(trusted_relay_networks);

    // DKIM: sign authenticated submission at acceptance (local + relay);
    // the outbound client keeps the signer for internally generated mail
    // (DSNs) and skips messages already signed at submission.
    let dkim_signer = load_dkim_signer(&cfg)?;
    if let Some(signer) = &dkim_signer {
        server = server.with_dkim_signer(Arc::clone(signer));
    }

    // ARC + SRS + BCC + inbound authentication verification.
    let arc_signer = load_arc_signer(&cfg, dkim_signer.as_ref())?;
    let srs_rewriter = load_srs(&cfg)?;
    let bcc_map = Arc::new(BccMap::new());
    {
        let (always, sender, recipient) = bcc_rules(&cfg);
        if !always.is_empty() || !sender.is_empty() || !recipient.is_empty() {
            info!("BCC maps enabled");
        }
        bcc_map.replace_all(always, sender, recipient).await;
    }
    let dns_resolver: Arc<dyn DnsResolver> = Arc::new(HickoryDnsResolver::from_system());
    let verify_arc = cfg.arc.as_ref().is_none_or(|a| a.verify_inbound);
    server = server
        .with_bcc_map(Arc::clone(&bcc_map))
        .with_srs_rewriter(srs_rewriter)
        .with_arc_signer(arc_signer)
        .with_arc_verification(Arc::clone(&dns_resolver))
        .with_verify_arc_inbound(verify_arc)
        .with_authserv_id(authserv_id(&cfg));

    if let Some(shield) = &cfg.mxshield {
        let filter = Arc::new(MxShieldHttpFilter::new(
            &shield.base_url,
            Duration::from_secs(shield.timeout_secs),
            shield.fail_open,
            shield.api_token.clone(),
        )?);
        server = server.with_spam_filter(filter);
    }

    if let Some(rl_cfg) = cfg.to_rate_limit_config() {
        server = server.with_rate_limiter(Arc::new(SlidingWindowRateLimiter::new(rl_cfg)));
    }

    let server = Arc::new(server);

    let mut smtp_client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: cfg.outbound.ehlo_domain.clone(),
        connect_timeout: Duration::from_secs(cfg.outbound.connect_timeout_secs),
        command_timeout: Duration::from_secs(cfg.outbound.command_timeout_secs),
        tls_level: cfg.outbound.tls_level,
        auth: None,
    })?;

    if !cfg.outbound.sender_relays.is_empty() {
        let mut relay_map = SenderRelayMap::new();
        for sr in &cfg.outbound.sender_relays {
            let auth = match (&sr.username, &sr.password) {
                (Some(u), Some(p)) => Some(AuthCredentials {
                    username: u.clone(),
                    password: p.clone(),
                }),
                _ => None,
            };
            relay_map.add_rule(
                &sr.sender,
                RelayHost {
                    target: MxTarget::new(sr.host.clone(), 0, sr.port),
                    auth,
                    implicit_tls: sr.implicit_tls,
                    tls_level: sr.tls_level,
                },
            );
        }
        smtp_client = smtp_client.with_sender_relay_map(Arc::new(relay_map));
    }

    if let Some(signer) = &dkim_signer {
        smtp_client = smtp_client.with_dkim_signer(Arc::clone(signer));
    }

    // Outbound TLS policy: the DANE/MTA-STS engine is always attached;
    // it is consulted when the effective level (operator policy map
    // entry, else global tls_level) is opportunistic (may/dane/mta_sts),
    // so `mta_sts` means "enforce where published, Postfix `may`
    // elsewhere" instead of verifying every MX. Explicit levels and
    // relay hops never consult recipient-domain publication.
    match HickoryTlsPolicyResolver::from_system(Duration::from_secs(10), MtaStsCache::new()) {
        Ok(resolver) => {
            smtp_client = smtp_client.with_tls_policy(
                Arc::new(PolicyEngine::new(cfg.outbound.tls_level)),
                Arc::new(resolver),
            );
        }
        Err(e) => {
            warn!(
                error = %e,
                "could not build TLS policy resolver; outbound TLS without DANE/MTA-STS enforcement"
            );
        }
    }

    // Operator TLS policy map (smtp_tls_policy_maps), reloadable.
    let tls_policy_map = Arc::new(TlsPolicyMap::new());
    tls_policy_map.replace_all(cfg.tls_policy_rules()).await;
    if !tls_policy_map.is_empty().await {
        info!("outbound TLS policy map enabled");
    }
    smtp_client = smtp_client.with_tls_policy_map(Arc::clone(&tls_policy_map));

    // Global smarthost with its AUTH/TLS terms.
    if let Some(relay) = &cfg.outbound.relay_host {
        let (host, port) = parse_host_port(relay, 25);
        let auth = match (&cfg.outbound.relay_username, &cfg.outbound.relay_password) {
            (Some(u), Some(p)) => Some(AuthCredentials {
                username: u.clone(),
                password: p.clone(),
            }),
            _ => None,
        };
        info!(host = %host, port, "global relay_host smarthost enabled");
        smtp_client = smtp_client.with_default_relay(RelayHost {
            target: MxTarget::new(host, 0, port),
            auth,
            implicit_tls: cfg.outbound.relay_implicit_tls,
            tls_level: cfg.outbound.relay_tls_level,
        });
    }

    let mx_resolver: Arc<dyn MxResolver> = Arc::new(HickoryMxResolver::from_system(25));

    let lmtp = cfg.lmtp.as_ref().map(|l| {
        (
            LmtpClient::new(
                cfg.outbound.ehlo_domain.clone(),
                Duration::from_secs(cfg.outbound.connect_timeout_secs),
                Duration::from_secs(cfg.outbound.command_timeout_secs),
            ),
            l.target_addr.clone(),
        )
    });

    // Transport map (transport_maps), reloadable.
    let transport_map = Arc::new(TransportMap::new());
    transport_map.replace_all(cfg.transport_rules()?).await;
    if !transport_map.is_empty().await {
        info!(rules = transport_map.len().await, "transport map enabled");
    }

    let delivery_handler = Arc::new(RoutingDeliveryHandler::new(
        smtp_client,
        mx_resolver,
        lmtp,
        Arc::clone(&transport_map),
        server.srs_handle(),
        server.arc_signer_handle(),
        Some(dns_resolver),
        authserv_id(&cfg),
        server.local_domains_handle(),
    ));

    let bounce_handler: Arc<dyn BounceHandler> = Arc::new(QueueDsnBounceHandler::new(
        Arc::clone(&queue_store),
        cfg.server.hostname.clone(),
    ));

    let scheduler = Arc::new(
        QueueScheduler::new(
            Arc::clone(&queue_store),
            delivery_handler,
            cfg.to_retry_policy(),
            Duration::from_secs(cfg.queue.poll_interval_secs),
            cfg.queue.max_concurrency,
        )
        .with_bounce_handler(bounce_handler),
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut handles = Vec::new();

    for lcfg in cfg.to_listener_configs() {
        let (listener, addr) = SmtpServer::bind(lcfg.bind_addr)
            .await
            .with_context(|| format!("failed to bind listener {}", lcfg.bind_addr))?;
        info!(%addr, mode = ?lcfg.mode, "bound SMTP listener");
        let srv = Arc::clone(&server);
        let rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = srv.serve(listener, lcfg, rx).await {
                error!(error = %e, "SMTP listener exited with error");
            }
        }));
    }

    if let Some(obs_cfg) = &cfg.observability {
        let (obs_listener, obs_addr) = ObservabilityServer::bind(obs_cfg.bind)
            .await
            .with_context(|| format!("failed to bind observability listener {}", obs_cfg.bind))?;
        info!(%obs_addr, "bound observability HTTP listener (/healthz, /metrics)");
        let obs_srv = ObservabilityServer::new(cfg.server.hostname.clone(), server.metrics());
        let obs_rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = obs_srv.serve(obs_listener, obs_rx).await {
                error!(error = %e, "observability server exited with error");
            }
        }));

        let metrics_q = server.metrics();
        let store_q = Arc::clone(&queue_store);
        let mut q_rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        if let Ok(stats) = store_q.stats().await {
                            let pending = stats.active.saturating_add(stats.deferred).saturating_add(stats.in_flight);
                            metrics_q.set_queue_depth(pending as u64);
                        }
                    }
                    _ = q_rx.changed() => {
                        if *q_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }));
    }

    let sched_rx = shutdown_rx.clone();
    handles.push(tokio::spawn(async move {
        if let Err(e) = scheduler.run(sched_rx).await {
            error!(error = %e, "queue scheduler exited with error");
        }
    }));

    // SIGHUP: reload routing table, sender aliases, local domains,
    // DKIM/ARC signers, SRS, BCC, transport and TLS policy maps from
    // the config file without restarting (Postfix `reload`).
    #[cfg(unix)]
    {
        let reload_server = Arc::clone(&server);
        let reload_router = router_handle.clone();
        let reload_bcc = Arc::clone(&bcc_map);
        let reload_transports = Arc::clone(&transport_map);
        let reload_tls_policies = Arc::clone(&tls_policy_map);
        let reload_path = config_path.clone();
        let mut reload_rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let Ok(mut hup) = signal(SignalKind::hangup()) else {
                return;
            };
            loop {
                tokio::select! {
                    _ = hup.recv() => {
                        match MxwireConfig::load(&reload_path) {
                            Ok(new_cfg) => {
                                if let Some(router) = &reload_router {
                                    let routing = new_cfg.routing.clone().unwrap_or_else(|| {
                                        crate::config::RoutingSection {
                                            virtual_domains: Vec::new(),
                                            mailboxes: Vec::new(),
                                            aliases: HashMap::new(),
                                            catch_alls: HashMap::new(),
                                            sender_aliases: HashMap::new(),
                                            allow_authenticated_relay: true,
                                            transports: Vec::new(),
                                            transport_map: HashMap::new(),
                                            always_bcc: Vec::new(),
                                            sender_bcc: HashMap::new(),
                                            recipient_bcc: HashMap::new(),
                                        }
                                    });
                                    router
                                        .replace_all(
                                            routing.virtual_domains,
                                            routing.mailboxes,
                                            routing.aliases,
                                            routing.catch_alls,
                                        )
                                        .await;
                                }
                                reload_server.reload_sender_aliases(build_sender_aliases(
                                    new_cfg.routing.as_ref(),
                                ));
                                reload_server
                                    .reload_local_domains(build_local_domains(&new_cfg));
                                match load_dkim_signer(&new_cfg) {
                                    Ok(signer) => {
                                        match load_arc_signer(&new_cfg, signer.as_ref()) {
                                            Ok(arc) => reload_server.reload_arc_signer(arc),
                                            Err(e) => {
                                                error!(error = %e, "SIGHUP reload: ARC signer kept (load failed)");
                                            }
                                        }
                                        reload_server.reload_dkim_signer(signer);
                                    }
                                    Err(e) => {
                                        error!(error = %e, "SIGHUP reload: DKIM signer kept (load failed)");
                                    }
                                }
                                match load_srs(&new_cfg) {
                                    Ok(srs) => reload_server.reload_srs_rewriter(srs),
                                    Err(e) => {
                                        error!(error = %e, "SIGHUP reload: SRS kept (load failed)");
                                    }
                                }
                                let (always, sender_bcc, recipient_bcc) = bcc_rules(&new_cfg);
                                reload_bcc
                                    .replace_all(always, sender_bcc, recipient_bcc)
                                    .await;
                                match new_cfg.transport_rules() {
                                    Ok(rules) => reload_transports.replace_all(rules).await,
                                    Err(e) => {
                                        error!(error = %e, "SIGHUP reload: transport map kept (parse failed)");
                                    }
                                }
                                reload_tls_policies
                                    .replace_all(new_cfg.tls_policy_rules())
                                    .await;
                                info!("SIGHUP: routing/sender-alias/local-domain/DKIM/ARC/SRS/BCC/transport/TLS-policy config reloaded");
                            }
                            Err(e) => {
                                error!(error = %e, "SIGHUP reload failed; keeping previous config");
                            }
                        }
                    }
                    _ = reload_rx.changed() => {
                        if *reload_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }));
    }

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; draining listeners and queue scheduler");
    let _ = shutdown_tx.send(true);

    for h in handles {
        let _ = h.await;
    }
    info!("mxwire daemon shut down cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_queue(action: QueueCommands) -> Result<()> {
    match action {
        QueueCommands::List { dir } => {
            let store = FsQueueStore::open(&dir).await?;
            let stats = store.stats().await?;
            let items = store.list().await?;
            println!(
                "Queue stats: active={} deferred={} in_flight={} delivered={} bounced={} held={} corrupt={} total_bytes={}",
                stats.active,
                stats.deferred,
                stats.in_flight,
                stats.delivered,
                stats.bounced,
                stats.held,
                stats.corrupt,
                stats.total_bytes
            );
            for msg in items {
                println!(
                    "{}  {:?}  attempts={}  from=<{}>  rcpts={}",
                    msg.id,
                    msg.status,
                    msg.attempts,
                    msg.sender,
                    msg.recipients.join(",")
                );
            }
        }
        QueueCommands::Flush { dir } => {
            let store = FsQueueStore::open(&dir).await?;
            let flushed = store.flush_deferred().await?;
            println!("Flushed {flushed} deferred message(s) back to Active.");
        }
        QueueCommands::Delete { dir, id } => {
            let store = FsQueueStore::open(&dir).await?;
            store.delete(id).await?;
            println!("Deleted queued message {id}.");
        }
    }
    Ok(())
}

async fn run_test_mta_sts(
    domain: &str,
    policy_file: Option<PathBuf>,
    mx_host: Option<String>,
) -> Result<()> {
    let policy = if let Some(path) = policy_file {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("reading policy file {}", path.display()))?;
        MtaStsPolicy::parse(&raw)?
    } else {
        let resolver =
            HickoryTlsPolicyResolver::from_system(Duration::from_secs(10), MtaStsCache::new())?;
        if let Some((id, p)) = resolver.lookup_mta_sts(domain).await? {
            println!("Fetched live MTA-STS policy for {domain} (DNS id={id})");
            p
        } else {
            println!("No _mta-sts.{domain} DNS TXT record found.");
            return Ok(());
        }
    };

    println!("Domain:   {domain}");
    println!("Version:  {}", policy.version);
    println!("Mode:     {:?}", policy.mode);
    println!("Max-Age:  {}s", policy.max_age);
    println!("MX rules: {}", policy.mx_patterns.join(", "));
    if let Some(mx) = mx_host {
        println!("MX match ({mx}): {}", policy.matches_mx(&mx));
    }
    Ok(())
}

fn run_dkim(action: DkimCommands) -> Result<()> {
    match action {
        DkimCommands::Keygen {
            domain,
            selector,
            alg,
        } => match alg.to_ascii_lowercase().as_str() {
            "ed25519" => {
                let kp = DkimKeyPair::generate();
                println!("Algorithm:   ed25519-sha256");
                println!("DNS Name:    {selector}._domainkey.{domain}");
                println!("DNS TXT:     {}", kp.dns_txt_record());
                println!("Secret Seed: {}", kp.secret_base64());
            }
            "rsa" => {
                let kp = RsaDkimKeyPair::generate(2048)?;
                println!("Algorithm:   rsa-sha256 (2048-bit)");
                println!("DNS Name:    {selector}._domainkey.{domain}");
                println!("DNS TXT:     {}", kp.dns_txt_record()?);
                println!("Private PEM:\n{}", kp.to_pkcs8_pem()?);
            }
            other => bail!("unsupported algorithm '{other}'; use 'ed25519' or 'rsa'"),
        },
    }
    Ok(())
}

fn parse_host_port(input: &str, default_port: u16) -> (String, u16) {
    if let Some((host, port_str)) = input.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (host.to_string(), port);
        }
    }
    (input.to_string(), default_port)
}
