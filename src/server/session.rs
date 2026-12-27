use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::auth::{
    evaluate_spf, generate_cram_md5_challenge, has_arc_headers, parse_xoauth2_payload,
    verify_arc, verify_dkim_all, ArcResult, DkimResult, DnsResolver,
};
use crate::client::SharedSrs;
use crate::proto::{
    dot_unstuff_line, has_bare_newline, is_data_terminator, normalize_line_endings,
    normalize_message_headers, AuthMechanism, EnhancedStatusCode, ForwardPath, MailTransaction,
    SessionConfig, SmtpCommand, SmtpReply, SmtpStateMachine, TransitionAction,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info_span, warn, Instrument};
use uuid::Uuid;

use crate::auth::DkimSigner;
use crate::server::{
    strip_forged_headers, Authenticator, BareNewlinePolicy, BccMap, ConnectionGuard,
    ConnectionRejectReason, EnvelopeContext, GreylistVerdict, Greylister, ListenerMode,
    MailSink, RecipientValidator, RecipientVerdict, ServerConfig, ServerMetrics,
    SlidingWindowRateLimiter, SpamFilterHook, SpamVerdict, TrustedNetwork, TrustedProxy,
};

const SMUGGLING_REJECT_MSG: &str = "Bare LF/CR not allowed (SMTP smuggling protection)";

#[allow(clippy::struct_excessive_bools)]
pub struct SessionDeps {
    pub server_config: ServerConfig,
    pub mode: ListenerMode,
    pub require_auth: bool,
    pub require_tls_for_auth: bool,
    pub tls_acceptor: Option<TlsAcceptor>,
    pub authenticator: Arc<dyn Authenticator>,
    pub recipient_validator: Arc<dyn RecipientValidator>,
    pub spam_filter: Arc<dyn SpamFilterHook>,
    pub rate_limiter: Option<Arc<SlidingWindowRateLimiter>>,
    pub greylister: Option<Arc<Greylister>>,
    pub connection_guard: Arc<ConnectionGuard>,
    pub metrics: Arc<ServerMetrics>,
    pub pregreet_delay: Duration,
    pub enforce_sender_login_match: bool,
    pub sender_aliases: Arc<RwLock<HashMap<String, Vec<String>>>>,
    pub local_domains: Arc<RwLock<HashSet<String>>>,
    pub reject_unauthenticated_local_sender: bool,
    pub dkim_signer: Arc<RwLock<Option<Arc<DkimSigner>>>>,
    pub proxy_protocol: bool,
    pub trusted_proxies: Vec<TrustedProxy>,
    pub trusted_relay_networks: Vec<TrustedNetwork>,
    pub bcc_map: Arc<BccMap>,
    pub srs: SharedSrs,
    pub arc_resolver: Option<Arc<dyn DnsResolver>>,
    pub authserv_id: String,
    pub verify_arc_inbound: bool,
    pub sink: Arc<dyn MailSink>,
}

/// Synthetic auth identity for trusted-relay peers (Sieve-generated
/// mail from dovecrate): relay-authorized and DKIM-signed like an
/// authenticated submission, without a mailbox login.
pub(crate) const TRUSTED_RELAY_USER: &str = "trusted-relay";

fn is_trusted_relay(deps: &SessionDeps, peer_ip: IpAddr) -> bool {
    deps.trusted_relay_networks
        .iter()
        .any(|n| n.contains(peer_ip))
}

struct ActiveConnMetricGuard {
    metrics: Arc<ServerMetrics>,
}

impl ActiveConnMetricGuard {
    fn new(metrics: Arc<ServerMetrics>) -> Self {
        metrics.on_connection_open();
        Self { metrics }
    }
}

impl Drop for ActiveConnMetricGuard {
    fn drop(&mut self) {
        self.metrics.on_connection_close();
    }
}

/// Drive a single incoming TCP connection through the SMTP state machine with structured tracing.
pub async fn handle_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    deps: Arc<SessionDeps>,
    shutdown: watch::Receiver<bool>,
) {
    let _conn_guard = ActiveConnMetricGuard::new(Arc::clone(&deps.metrics));
    let cmd_timeout = deps.server_config.limits.command_timeout;

    // PROXY protocol: recover the real client IP from the trusted proxy
    // before greeting/TLS, so Received, rate limits, greylisting and the
    // mxshield scan all see the actual sender instead of the proxy gateway.
    let mut client_ip = peer_ip;
    if deps.proxy_protocol {
        let trusted = deps.trusted_proxies.is_empty()
            || deps.trusted_proxies.iter().any(|p| p.contains(peer_ip));
        let parsed = if trusted {
            read_proxy_header(&mut stream, cmd_timeout).await
        } else {
            None
        };
        if let Some(ip) = parsed {
            client_ip = ip;
        } else {
            warn!(%peer_ip, trusted, "missing/invalid PROXY header on proxy listener");
            let reply = SmtpReply::perm_fail(
                421,
                EnhancedStatusCode(4, 3, 2),
                "PROXY protocol header required",
            );
            let _ = write_reply(&mut stream, &reply, cmd_timeout).await;
            return;
        }
    }

    // Per-IP concurrency & connect-rate guard, keyed on the real client IP.
    let _ip_permit = match deps.connection_guard.try_acquire(client_ip) {
        Ok(permit) => permit,
        Err(reason) => {
            let (enhanced, msg) = match reason {
                ConnectionRejectReason::MaxConcurrencyExceeded => (
                    EnhancedStatusCode(4, 3, 2),
                    "Too many connections from your IP",
                ),
                ConnectionRejectReason::ConnectRateExceeded => (
                    EnhancedStatusCode(4, 7, 1),
                    "Connection rate limit exceeded for your IP",
                ),
            };
            let reply = SmtpReply::temp_fail(enhanced, msg);
            let _ = write_reply(&mut stream, &reply, cmd_timeout).await;
            return;
        }
    };

    let session_id = Uuid::new_v4();
    let span = info_span!("smtp_session", %session_id, %client_ip, mode = ?deps.mode);
    handle_connection_inner(stream, client_ip, deps, shutdown)
        .instrument(span)
        .await;
}

/// Read a HAProxy PROXY protocol header (v1 text or v2 binary) and return
/// the original source IP. `PROXY UNKNOWN` (v1) / LOCAL (v2) yields the
/// peer address unchanged via `None` handling by the caller only when the
/// header itself is well-formed; here UNKNOWN returns the destination-less
/// sentinel by mapping to loopback is wrong, so UNKNOWN returns `Some`
/// only for TCP4/TCP6 — see `parse_proxy_v1_line`.
async fn read_proxy_header(stream: &mut TcpStream, cmd_timeout: Duration) -> Option<IpAddr> {
    // Peek the first bytes to distinguish v1 ("PROXY ") from v2 (signature).
    let mut head = [0u8; 16];
    let n = timeout(cmd_timeout, stream.peek(&mut head))
        .await
        .ok()?
        .ok()?;
    if n < 6 {
        return None;
    }
    if head[..12] == *b"\r\n\r\n\x00\r\nQUIT\n" {
        // v2: 12-byte signature, ver/cmd, family/proto, 2-byte length.
        let mut fixed = [0u8; 16];
        timeout(cmd_timeout, stream.read_exact(&mut fixed))
            .await
            .ok()?
            .ok()?;
        let len = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
        if len > 512 {
            return None;
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            timeout(cmd_timeout, stream.read_exact(&mut payload))
                .await
                .ok()?
                .ok()?;
        }
        return parse_proxy_v2(&fixed, &payload);
    }
    if &head[..6] == b"PROXY " {
        // v1: single line, max 107 bytes incl. CRLF per spec.
        let mut line = Vec::with_capacity(108);
        loop {
            let mut byte = [0u8; 1];
            timeout(cmd_timeout, stream.read_exact(&mut byte))
                .await
                .ok()?
                .ok()?;
            line.push(byte[0]);
            if line.len() > 107 {
                return None;
            }
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        return parse_proxy_v1_line(&line);
    }
    None
}

fn parse_proxy_v1_line(line: &[u8]) -> Option<IpAddr> {
    let text = std::str::from_utf8(line).ok()?.trim_end();
    let mut parts = text.split_whitespace();
    if parts.next()? != "PROXY" {
        return None;
    }
    match parts.next()? {
        "TCP4" | "TCP6" => parts.next()?.parse::<IpAddr>().ok(),
        // UNKNOWN: proxy could not determine the source; reject rather than
        // silently attributing mail to the proxy gateway.
        _ => None,
    }
}

fn parse_proxy_v2(fixed: &[u8; 16], payload: &[u8]) -> Option<IpAddr> {
    // ver_cmd: high nibble version (2), low nibble command (1 = PROXY).
    if fixed[12] != 0x21 {
        return None;
    }
    match fixed[13] {
        // AF_INET + STREAM: src addr 4, dst addr 4, src port 2, dst port 2.
        0x11 if payload.len() >= 12 => Some(IpAddr::V4(Ipv4Addr::new(
            payload[0], payload[1], payload[2], payload[3],
        ))),
        // AF_INET6 + STREAM.
        0x21 if payload.len() >= 36 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[..16]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

async fn handle_connection_inner(
    stream: TcpStream,
    peer_ip: IpAddr,
    deps: Arc<SessionDeps>,
    mut shutdown: watch::Receiver<bool>,
) {
    let implicit_tls = deps.mode == ListenerMode::ImplicitTls;
    let tls_available = deps.mode == ListenerMode::StartTls && deps.tls_acceptor.is_some();
    let cmd_timeout = deps.server_config.limits.command_timeout;

    let session_cfg = SessionConfig {
        hostname: deps.server_config.hostname.clone(),
        max_message_size: deps.server_config.max_message_size,
        max_recipients: deps.server_config.max_recipients,
        tls_available,
        allow_auth: true,
        require_auth: deps.require_auth,
        require_tls_for_auth: deps.require_tls_for_auth,
        auth_mechanisms: vec![
            AuthMechanism::Plain,
            AuthMechanism::Login,
            AuthMechanism::CramMd5,
            AuthMechanism::XOAuth2,
        ],
    };

    let mut sm = SmtpStateMachine::new(session_cfg, implicit_tls);

    if implicit_tls {
        let Some(acceptor) = &deps.tls_acceptor else {
            warn!("implicit TLS listener configured without TLS acceptor");
            return;
        };
        match timeout(cmd_timeout, acceptor.accept(stream)).await {
            Ok(Ok(tls_stream)) => {
                deps.metrics.inc_tls_handshake_ok();
                let mut reader = BufReader::new(tls_stream);
                if write_reply(reader.get_mut(), &sm.greeting(), cmd_timeout)
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = run_session_loop(&mut reader, peer_ip, &mut sm, &deps, &mut shutdown).await;
            }
            Ok(Err(e)) => {
                deps.metrics.inc_tls_handshake_failed();
                debug!(error = %e, "implicit TLS handshake failed");
            }
            Err(_) => {
                deps.metrics.inc_tls_handshake_failed();
                debug!("implicit TLS handshake timed out");
            }
        }
        return;
    }

    // Postscreen pre-greeting talker detection: if client transmits bytes before our 220 banner, reject.
    if !deps.pregreet_delay.is_zero() {
        let mut peek_buf = [0u8; 1];
        if let Ok(Ok(n)) = timeout(deps.pregreet_delay, stream.peek(&mut peek_buf)).await {
            if n > 0 {
                let mut s = stream;
                let _ = write_reply(
                    &mut s,
                    &SmtpReply::perm_fail(
                        550,
                        EnhancedStatusCode(5, 5, 1),
                        "Protocol error: premature input before greeting",
                    ),
                    cmd_timeout,
                )
                .await;
                return;
            }
        }
    }

    let mut reader = BufReader::new(stream);
    if write_reply(reader.get_mut(), &sm.greeting(), cmd_timeout)
        .await
        .is_err()
    {
        return;
    }

    match run_session_loop(&mut reader, peer_ip, &mut sm, &deps, &mut shutdown).await {
        LoopExit::UpgradeTls => {
            let Some(acceptor) = &deps.tls_acceptor else {
                return;
            };
            let tcp = reader.into_inner();
            match timeout(cmd_timeout, acceptor.accept(tcp)).await {
                Ok(Ok(tls_stream)) => {
                    deps.metrics.inc_tls_handshake_ok();
                    sm.on_tls_established();
                    let mut tls_reader = BufReader::new(tls_stream);
                    let _ =
                        run_session_loop(&mut tls_reader, peer_ip, &mut sm, &deps, &mut shutdown)
                            .await;
                }
                Ok(Err(e)) => {
                    deps.metrics.inc_tls_handshake_failed();
                    debug!(error = %e, "STARTTLS handshake failed");
                }
                Err(_) => {
                    deps.metrics.inc_tls_handshake_failed();
                    debug!("STARTTLS handshake timed out");
                }
            }
        }
        LoopExit::Done => {}
    }
}

enum LoopExit {
    Done,
    UpgradeTls,
}

async fn run_session_loop<S>(
    reader: &mut BufReader<S>,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    shutdown: &mut watch::Receiver<bool>,
) -> LoopExit
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let cmd_timeout = deps.server_config.limits.command_timeout;
    let max_line = deps.server_config.limits.max_line_len;
    let mut resolved_recipients: Vec<String> = Vec::new();
    let mut bdat_buf: Vec<u8> = Vec::new();
    let mut session_auth_failures: u32 = 0;

    loop {
        if *shutdown.borrow() {
            let _ = write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 2, 1), "Server shutting down"),
                cmd_timeout,
            )
            .await;
            return LoopExit::Done;
        }

        let mut raw_line = match read_bounded_line(reader, max_line, cmd_timeout).await {
            Ok(Some(buf)) => buf,
            Ok(None) => return LoopExit::Done,
            Err(ReadLineError::TooLong) => {
                if write_reply(
                    reader.get_mut(),
                    &SmtpReply::perm_fail(
                        500,
                        EnhancedStatusCode(5, 5, 2),
                        "Command line too long",
                    ),
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
                continue;
            }
            Err(ReadLineError::Timeout) => {
                let _ = write_reply(
                    reader.get_mut(),
                    &SmtpReply::temp_fail(
                        EnhancedStatusCode(4, 4, 2),
                        "Session idle timeout exceeded",
                    ),
                    cmd_timeout,
                )
                .await;
                return LoopExit::Done;
            }
            Err(ReadLineError::Io(e)) => {
                debug!(error = %e, "socket read error");
                return LoopExit::Done;
            }
        };

        // CVE-2023-51764 SMTP smuggling protection in command phase
        if has_bare_newline(&raw_line) {
            match deps.server_config.bare_newline_policy {
                BareNewlinePolicy::Reject => {
                    deps.metrics.inc_smuggling_rejections();
                    deps.metrics.inc_messages_rejected();
                    let _ = write_reply(
                        reader.get_mut(),
                        &SmtpReply::perm_fail(
                            550,
                            EnhancedStatusCode(5, 5, 0),
                            SMUGGLING_REJECT_MSG,
                        ),
                        cmd_timeout,
                    )
                    .await;
                    return LoopExit::Done;
                }
                BareNewlinePolicy::Normalize => {
                    raw_line = normalize_line_endings(&raw_line);
                }
                BareNewlinePolicy::Allow => {}
            }
        }

        let line = String::from_utf8_lossy(&raw_line);
        let cmd = match SmtpCommand::parse(&line) {
            Ok(c) => c,
            Err(err) => {
                if write_reply(
                    reader.get_mut(),
                    &SmtpStateMachine::error_reply(&err),
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
                continue;
            }
        };

        // Reset resolved recipient cache & BDAT buffer on new transaction or RSET/EHLO/HELO
        if matches!(
            cmd,
            SmtpCommand::MailFrom { .. }
                | SmtpCommand::Rset
                | SmtpCommand::Ehlo { .. }
                | SmtpCommand::Helo { .. }
        ) {
            resolved_recipients.clear();
            bdat_buf.clear();
        }

        // Sender policy at MAIL FROM:
        // - authenticated: reject_sender_login_mismatch (own address or a
        //   configured sender alias for that login);
        // - unauthenticated: reject claiming a local domain (spoofing).
        if let SmtpCommand::MailFrom { ref path, .. } = cmd {
            if let Some(mb) = path.as_mailbox() {
                let sender = mb.to_string();
                let sender_lc = sender.to_ascii_lowercase();
                if let Some(auth_user) = sm.authenticated_user() {
                    if deps.enforce_sender_login_match {
                        let alias_allowed = deps.sender_aliases.read().is_ok_and(|map| {
                            map.get(&auth_user.to_ascii_lowercase())
                                .is_some_and(|allowed| allowed.iter().any(|a| a == &sender_lc))
                        });
                        let verdict = if alias_allowed {
                            Ok(true)
                        } else {
                            deps.authenticator.owns_sender(auth_user, &sender).await
                        };
                        match verdict {
                            Ok(true) => {}
                            Ok(false) => {
                                if write_reply(
                                    reader.get_mut(),
                                    &SmtpReply::perm_fail(
                                        553,
                                        EnhancedStatusCode(5, 7, 1),
                                        format!(
                                            "Sender address <{sender}> rejected: not owned by user {auth_user}"
                                        ),
                                    ),
                                    cmd_timeout,
                                )
                                .await
                                .is_err()
                                {
                                    return LoopExit::Done;
                                }
                                continue;
                            }
                            Err(_) => {
                                if write_reply(
                                    reader.get_mut(),
                                    &SmtpReply::temp_fail(
                                        EnhancedStatusCode(4, 3, 0),
                                        "Temporary sender ownership lookup failure",
                                    ),
                                    cmd_timeout,
                                )
                                .await
                                .is_err()
                                {
                                    return LoopExit::Done;
                                }
                                continue;
                            }
                        }
                    }
                } else if deps.reject_unauthenticated_local_sender
                    && !is_trusted_relay(deps, peer_ip)
                {
                    let domain = sender_lc.rsplit_once('@').map(|(_, d)| d.to_string());
                    let is_local = domain.is_some_and(|d| {
                        deps.local_domains.read().is_ok_and(|set| set.contains(&d))
                    });
                    if is_local {
                        deps.metrics.inc_messages_rejected();
                        if write_reply(
                            reader.get_mut(),
                            &SmtpReply::perm_fail(
                                550,
                                EnhancedStatusCode(5, 7, 1),
                                format!(
                                    "Sender address <{sender}> rejected: local sender must authenticate"
                                ),
                            ),
                            cmd_timeout,
                        )
                        .await
                        .is_err()
                        {
                            return LoopExit::Done;
                        }
                        continue;
                    }
                }
            }
        }

        // Validate recipient with RecipientValidator hook before mutating the state machine.
        if let SmtpCommand::RcptTo { ref path, .. } = cmd {
            if let Some(tx) = sm.transaction() {
                let rcpt_str = match path {
                    ForwardPath::Postmaster => "postmaster".to_string(),
                    ForwardPath::Mailbox(mb) => mb.to_string(),
                };
                let ctx = EnvelopeContext {
                    client_ip: peer_ip,
                    helo_domain: sm.client_domain().map(ToString::to_string),
                    tls_active: sm.tls_active(),
                    auth_user: sm
                        .authenticated_user()
                        .map(ToString::to_string)
                        .or_else(|| {
                            is_trusted_relay(deps, peer_ip).then(|| TRUSTED_RELAY_USER.to_string())
                        }),
                    reverse_path: tx
                        .reverse_path
                        .as_mailbox()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                    forward_paths: resolved_recipients.clone(),
                };
                // SRS bounce reversal: mail to SRS0=/SRS1= at our SRS
                // domain is a bounce for a forwarded message; accept it
                // and resolve to the original sender. A bad/expired SRS
                // address is rejected outright (never relayed blind).
                let srs_verdict = {
                    let rewriter = deps.srs.read().ok().and_then(|g| g.clone());
                    match rewriter {
                        Some(rewriter) if rewriter.is_srs_address(&rcpt_str) => {
                            Some(rewriter.reverse(&rcpt_str))
                        }
                        _ => None,
                    }
                };
                if let Some(srs_result) = srs_verdict {
                    match srs_result {
                        Ok(Some(original)) => {
                            resolved_recipients.push(original);
                            // Fall through to the state machine with the
                            // recipient accepted.
                            match sm.handle_command(cmd) {
                                TransitionAction::Reply(reply) => {
                                    if write_reply(reader.get_mut(), &reply, cmd_timeout)
                                        .await
                                        .is_err()
                                    {
                                        return LoopExit::Done;
                                    }
                                }
                                _ => return LoopExit::Done,
                            }
                            continue;
                        }
                        _ => {
                            if write_reply(
                                reader.get_mut(),
                                &SmtpReply::perm_fail(
                                    550,
                                    EnhancedStatusCode(5, 1, 1),
                                    "Invalid or expired SRS bounce address",
                                ),
                                cmd_timeout,
                            )
                            .await
                            .is_err()
                            {
                                return LoopExit::Done;
                            }
                            continue;
                        }
                    }
                }
                match deps
                    .recipient_validator
                    .validate_recipient(&ctx, &rcpt_str)
                    .await
                {
                    Ok(RecipientVerdict::Accept(targets)) => {
                        // Triplet greylisting for unauthenticated inbound MX traffic
                        if sm.authenticated_user().is_none() && !is_trusted_relay(deps, peer_ip) {
                            if let Some(gl) = &deps.greylister {
                                if let GreylistVerdict::Defer(reason) =
                                    gl.check(peer_ip, &ctx.reverse_path, &rcpt_str).await
                                {
                                    deps.metrics.inc_messages_deferred();
                                    if write_reply(
                                        reader.get_mut(),
                                        &SmtpReply::temp_fail(EnhancedStatusCode(4, 7, 1), reason),
                                        cmd_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return LoopExit::Done;
                                    }
                                    continue;
                                }
                            }
                        }
                        resolved_recipients.extend(targets);
                    }
                    Ok(RecipientVerdict::Reject { code, reason }) => {
                        if write_reply(
                            reader.get_mut(),
                            &SmtpReply::perm_fail(code, EnhancedStatusCode(5, 1, 1), reason),
                            cmd_timeout,
                        )
                        .await
                        .is_err()
                        {
                            return LoopExit::Done;
                        }
                        continue;
                    }
                    Ok(RecipientVerdict::TempFail { reason }) => {
                        deps.metrics.inc_messages_deferred();
                        if write_reply(
                            reader.get_mut(),
                            &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), reason),
                            cmd_timeout,
                        )
                        .await
                        .is_err()
                        {
                            return LoopExit::Done;
                        }
                        continue;
                    }
                    Err(e) => {
                        warn!(error = %e, "recipient validator error");
                        deps.metrics.inc_messages_deferred();
                        if write_reply(
                            reader.get_mut(),
                            &SmtpReply::temp_fail(
                                EnhancedStatusCode(4, 3, 0),
                                "Temporary recipient validation failure",
                            ),
                            cmd_timeout,
                        )
                        .await
                        .is_err()
                        {
                            return LoopExit::Done;
                        }
                        continue;
                    }
                }
            }
        }

        match sm.handle_command(cmd) {
            TransitionAction::Reply(reply) => {
                if write_reply(reader.get_mut(), &reply, cmd_timeout)
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::StartTls(reply) => {
                if write_reply(reader.get_mut(), &reply, cmd_timeout)
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
                return LoopExit::UpgradeTls;
            }
            TransitionAction::BeginAuth {
                mechanism,
                initial_response,
            } => {
                if handle_auth(
                    reader,
                    peer_ip,
                    sm,
                    deps,
                    mechanism,
                    initial_response,
                    &mut session_auth_failures,
                    max_line,
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::ReceiveData(reply) => {
                if write_reply(reader.get_mut(), &reply, cmd_timeout)
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
                if handle_data(
                    reader,
                    peer_ip,
                    sm,
                    deps,
                    &mut resolved_recipients,
                    max_line,
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::ReceiveBdat { size, last } => {
                if handle_bdat(
                    reader,
                    peer_ip,
                    sm,
                    deps,
                    &mut resolved_recipients,
                    &mut bdat_buf,
                    size,
                    last,
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::Close(reply) => {
                let _ = write_reply(reader.get_mut(), &reply, cmd_timeout).await;
                return LoopExit::Done;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_auth<S>(
    reader: &mut BufReader<S>,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    mechanism: AuthMechanism,
    initial_response: Option<String>,
    session_auth_failures: &mut u32,
    max_line: usize,
    cmd_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match mechanism {
        AuthMechanism::Plain => {
            let b64 = if let Some(resp) = initial_response {
                resp
            } else {
                write_reply(
                    reader.get_mut(),
                    &SmtpReply::auth_challenge(""),
                    cmd_timeout,
                )
                .await?;
                read_trimmed_line(reader, max_line, cmd_timeout).await?
            };
            let Some((username, password)) = decode_sasl_plain(&b64) else {
                return handle_invalid_sasl(
                    reader.get_mut(),
                    peer_ip,
                    deps,
                    session_auth_failures,
                    cmd_timeout,
                )
                .await;
            };
            finish_password_auth(
                reader.get_mut(),
                peer_ip,
                sm,
                deps,
                username,
                &password,
                session_auth_failures,
                cmd_timeout,
            )
            .await
        }
        AuthMechanism::Login => {
            let user_b64 = if let Some(resp) = initial_response {
                resp
            } else {
                write_reply(
                    reader.get_mut(),
                    &SmtpReply::auth_challenge("VXNlcm5hbWU6"),
                    cmd_timeout,
                )
                .await?;
                read_trimmed_line(reader, max_line, cmd_timeout).await?
            };
            write_reply(
                reader.get_mut(),
                &SmtpReply::auth_challenge("UGFzc3dvcmQ6"),
                cmd_timeout,
            )
            .await?;
            let pass_b64 = read_trimmed_line(reader, max_line, cmd_timeout).await?;
            let Some((username, password)) = decode_sasl_login(&user_b64, &pass_b64) else {
                return handle_invalid_sasl(
                    reader.get_mut(),
                    peer_ip,
                    deps,
                    session_auth_failures,
                    cmd_timeout,
                )
                .await;
            };
            finish_password_auth(
                reader.get_mut(),
                peer_ip,
                sm,
                deps,
                username,
                &password,
                session_auth_failures,
                cmd_timeout,
            )
            .await
        }
        AuthMechanism::CramMd5 => {
            let challenge = generate_cram_md5_challenge(&deps.server_config.hostname);
            let challenge_b64 = B64.encode(challenge.as_bytes());
            write_reply(
                reader.get_mut(),
                &SmtpReply::auth_challenge(challenge_b64),
                cmd_timeout,
            )
            .await?;
            let resp_b64 = read_trimmed_line(reader, max_line, cmd_timeout).await?;
            let Some((username, digest_hex)) = decode_cram_md5_response(&resp_b64) else {
                return handle_invalid_sasl(
                    reader.get_mut(),
                    peer_ip,
                    deps,
                    session_auth_failures,
                    cmd_timeout,
                )
                .await;
            };
            match deps
                .authenticator
                .authenticate_cram_md5(&username, &challenge, &digest_hex)
                .await
            {
                Ok(true) => {
                    deps.metrics.inc_auth_successes();
                    deps.connection_guard.record_auth_success(peer_ip);
                    sm.on_auth_succeeded(username);
                    write_reply(reader.get_mut(), &SmtpReply::auth_ok(), cmd_timeout).await
                }
                Ok(false) => {
                    handle_auth_failure(
                        reader.get_mut(),
                        peer_ip,
                        deps,
                        session_auth_failures,
                        cmd_timeout,
                    )
                    .await
                }
                Err(_) => write_auth_temp_fail(reader.get_mut(), cmd_timeout).await,
            }
        }
        AuthMechanism::XOAuth2 => {
            let b64 = if let Some(resp) = initial_response {
                resp
            } else {
                write_reply(
                    reader.get_mut(),
                    &SmtpReply::auth_challenge(""),
                    cmd_timeout,
                )
                .await?;
                read_trimmed_line(reader, max_line, cmd_timeout).await?
            };
            let Some(decoded_bytes) = B64.decode(b64.trim()).ok() else {
                return handle_invalid_sasl(
                    reader.get_mut(),
                    peer_ip,
                    deps,
                    session_auth_failures,
                    cmd_timeout,
                )
                .await;
            };
            let Ok(decoded) = String::from_utf8(decoded_bytes) else {
                return handle_invalid_sasl(
                    reader.get_mut(),
                    peer_ip,
                    deps,
                    session_auth_failures,
                    cmd_timeout,
                )
                .await;
            };
            let Some((username, bearer_token)) = parse_xoauth2_payload(&decoded) else {
                return handle_invalid_sasl(
                    reader.get_mut(),
                    peer_ip,
                    deps,
                    session_auth_failures,
                    cmd_timeout,
                )
                .await;
            };
            match deps
                .authenticator
                .authenticate_xoauth2(&username, &bearer_token)
                .await
            {
                Ok(true) => {
                    deps.metrics.inc_auth_successes();
                    deps.connection_guard.record_auth_success(peer_ip);
                    sm.on_auth_succeeded(username);
                    write_reply(reader.get_mut(), &SmtpReply::auth_ok(), cmd_timeout).await
                }
                Ok(false) => {
                    // XOAUTH2 spec: send 334 with base64 JSON error, wait for empty client line, then 535.
                    let err_json =
                        r#"{"status":"400","schemes":"Bearer","scope":"https://mail.local/"}"#;
                    write_reply(
                        reader.get_mut(),
                        &SmtpReply::auth_challenge(B64.encode(err_json.as_bytes())),
                        cmd_timeout,
                    )
                    .await?;
                    let _ = read_trimmed_line(reader, max_line, cmd_timeout).await;
                    handle_auth_failure(
                        reader.get_mut(),
                        peer_ip,
                        deps,
                        session_auth_failures,
                        cmd_timeout,
                    )
                    .await
                }
                Err(_) => write_auth_temp_fail(reader.get_mut(), cmd_timeout).await,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_password_auth<W: AsyncWrite + Unpin>(
    writer: &mut W,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    username: String,
    password: &str,
    session_auth_failures: &mut u32,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    match deps.authenticator.authenticate(&username, password).await {
        Ok(true) => {
            deps.metrics.inc_auth_successes();
            deps.connection_guard.record_auth_success(peer_ip);
            sm.on_auth_succeeded(username);
            write_reply(writer, &SmtpReply::auth_ok(), cmd_timeout).await
        }
        Ok(false) => {
            handle_auth_failure(writer, peer_ip, deps, session_auth_failures, cmd_timeout).await
        }
        Err(_) => write_auth_temp_fail(writer, cmd_timeout).await,
    }
}

async fn handle_invalid_sasl<W: AsyncWrite + Unpin>(
    writer: &mut W,
    peer_ip: IpAddr,
    deps: &SessionDeps,
    session_auth_failures: &mut u32,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    deps.metrics.inc_auth_failures();
    *session_auth_failures = session_auth_failures.saturating_add(1);
    let (_count, delay) = deps.connection_guard.record_auth_failure(peer_ip);
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    write_reply(
        writer,
        &SmtpReply::perm_fail(
            501,
            EnhancedStatusCode(5, 5, 2),
            "Invalid base64 SASL payload",
        ),
        cmd_timeout,
    )
    .await?;
    if *session_auth_failures >= deps.connection_guard.config().max_auth_failures_per_session {
        let _ = write_reply(
            writer,
            &SmtpReply::temp_fail(
                EnhancedStatusCode(4, 7, 0),
                "Too many authentication failures",
            ),
            cmd_timeout,
        )
        .await;
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "too many authentication failures",
        ));
    }
    Ok(())
}

async fn handle_auth_failure<W: AsyncWrite + Unpin>(
    writer: &mut W,
    peer_ip: IpAddr,
    deps: &SessionDeps,
    session_auth_failures: &mut u32,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    deps.metrics.inc_auth_failures();
    *session_auth_failures = session_auth_failures.saturating_add(1);
    let (_count, delay) = deps.connection_guard.record_auth_failure(peer_ip);
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    write_reply(
        writer,
        &SmtpReply::perm_fail(
            535,
            EnhancedStatusCode(5, 7, 8),
            "Authentication credentials invalid",
        ),
        cmd_timeout,
    )
    .await?;
    if *session_auth_failures >= deps.connection_guard.config().max_auth_failures_per_session {
        let _ = write_reply(
            writer,
            &SmtpReply::temp_fail(
                EnhancedStatusCode(4, 7, 0),
                "Too many authentication failures",
            ),
            cmd_timeout,
        )
        .await;
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "too many authentication failures",
        ));
    }
    Ok(())
}

async fn write_auth_temp_fail<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    write_reply(
        writer,
        &SmtpReply::temp_fail(
            EnhancedStatusCode(4, 7, 0),
            "Temporary authentication backend failure",
        ),
        cmd_timeout,
    )
    .await
}

async fn handle_data<S>(
    reader: &mut BufReader<S>,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    resolved_recipients: &mut Vec<String>,
    max_line: usize,
    cmd_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let max_size = usize::try_from(deps.server_config.max_message_size).unwrap_or(usize::MAX);
    let mut body = Vec::new();
    let mut oversized = false;
    let mut bare_newline_reject = false;

    loop {
        let mut line_buf = match read_bounded_line(reader, max_line, cmd_timeout).await {
            Ok(Some(buf)) => buf,
            Ok(None) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF during DATA",
                ));
            }
            Err(ReadLineError::TooLong) => {
                oversized = true;
                continue;
            }
            Err(ReadLineError::Timeout) => {
                deps.metrics.inc_messages_deferred();
                return write_reply(
                    reader.get_mut(),
                    &SmtpReply::temp_fail(EnhancedStatusCode(4, 4, 2), "DATA timeout"),
                    cmd_timeout,
                )
                .await;
            }
            Err(ReadLineError::Io(e)) => return Err(e),
        };

        // CVE-2023-51764 SMTP smuggling protection in DATA phase.
        // Reject must NOT abort mid-DATA: the client is still sending, so
        // closing the socket here turns the reply into a connection reset
        // and the sender sees a dropped connection with no SMTP error
        // (this is how an oversize LF-only message lost its 552). Drain
        // to the terminating dot, then reply once below.
        if has_bare_newline(&line_buf) {
            match deps.server_config.bare_newline_policy {
                BareNewlinePolicy::Reject => {
                    if !bare_newline_reject {
                        bare_newline_reject = true;
                        deps.metrics.inc_smuggling_rejections();
                    }
                }
                BareNewlinePolicy::Normalize => {
                    line_buf = normalize_line_endings(&line_buf);
                }
                BareNewlinePolicy::Allow => {}
            }
        }

        if is_data_terminator(&line_buf) {
            break;
        }

        let unstuffed = dot_unstuff_line(&line_buf);
        if body.len().saturating_add(unstuffed.len()) > max_size {
            oversized = true;
        } else if !oversized {
            body.extend_from_slice(unstuffed);
        }
    }

    let Some(tx) = sm.finish_data() else {
        resolved_recipients.clear();
        return write_reply(
            reader.get_mut(),
            &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), "Missing transaction state"),
            cmd_timeout,
        )
        .await;
    };

    if oversized {
        deps.metrics.inc_messages_rejected();
        resolved_recipients.clear();
        return write_reply(
            reader.get_mut(),
            &SmtpReply::perm_fail(
                552,
                EnhancedStatusCode(5, 3, 4),
                "Message size exceeds fixed maximum message size",
            ),
            cmd_timeout,
        )
        .await;
    }

    if bare_newline_reject {
        deps.metrics.inc_messages_rejected();
        resolved_recipients.clear();
        return write_reply(
            reader.get_mut(),
            &SmtpReply::perm_fail(550, EnhancedStatusCode(5, 5, 0), SMUGGLING_REJECT_MSG),
            cmd_timeout,
        )
        .await;
    }

    deliver_received_message(
        reader,
        peer_ip,
        sm,
        deps,
        resolved_recipients,
        tx,
        body,
        cmd_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_bdat<S>(
    reader: &mut BufReader<S>,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    resolved_recipients: &mut Vec<String>,
    bdat_buf: &mut Vec<u8>,
    size: u64,
    last: bool,
    cmd_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let max_size = usize::try_from(deps.server_config.max_message_size).unwrap_or(usize::MAX);
    let chunk_len = usize::try_from(size).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "BDAT chunk size overflow")
    })?;
    if bdat_buf.len().saturating_add(chunk_len) > max_size {
        deps.metrics.inc_messages_rejected();
        let _ = sm.finish_data();
        resolved_recipients.clear();
        bdat_buf.clear();
        // Drain the declared chunk before replying: replying/closing while
        // the client is still sending the chunk loses the 552 in a reset.
        // Absurd declarations (far beyond any legitimate oversize) are not
        // drained; the 552 is sent and the connection closed instead.
        let drain_cap = max_size.saturating_mul(4).max(1024 * 1024);
        if chunk_len > drain_cap {
            let _ = write_reply(
                reader.get_mut(),
                &SmtpReply::perm_fail(
                    552,
                    EnhancedStatusCode(5, 3, 4),
                    "Message size exceeds fixed maximum message size",
                ),
                cmd_timeout,
            )
            .await;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "BDAT chunk exceeds max_message_size",
            ));
        }
        let mut remaining = chunk_len;
        let mut scratch = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            timeout(cmd_timeout, reader.read_exact(&mut scratch[..want]))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "BDAT drain timeout")
                })??;
            remaining -= want;
        }
        return write_reply(
            reader.get_mut(),
            &SmtpReply::perm_fail(
                552,
                EnhancedStatusCode(5, 3, 4),
                "Message size exceeds fixed maximum message size",
            ),
            cmd_timeout,
        )
        .await;
    }
    if chunk_len > 0 {
        let mut chunk = vec![0u8; chunk_len];
        timeout(cmd_timeout, reader.read_exact(&mut chunk))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "BDAT read timeout")
            })??;
        bdat_buf.extend_from_slice(&chunk);
    }

    if !last {
        return write_reply(
            reader.get_mut(),
            &SmtpReply::ok(format!("{size} octets received")),
            cmd_timeout,
        )
        .await;
    }

    let body = std::mem::take(bdat_buf);
    let Some(tx) = sm.finish_data() else {
        resolved_recipients.clear();
        return write_reply(
            reader.get_mut(),
            &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), "Missing transaction state"),
            cmd_timeout,
        )
        .await;
    };

    deliver_received_message(
        reader,
        peer_ip,
        sm,
        deps,
        resolved_recipients,
        tx,
        body,
        cmd_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn deliver_received_message<S>(
    reader: &mut BufReader<S>,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    resolved_recipients: &mut Vec<String>,
    tx: MailTransaction,
    mut body: Vec<u8>,
    cmd_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let trusted_relay = is_trusted_relay(deps, peer_ip);
    // Check sliding-window rate limiter (per-IP & per-user)
    if let Some(limiter) = &deps.rate_limiter {
        if !trusted_relay {
            if let Err(reason) = limiter
                .check_and_record(peer_ip, sm.authenticated_user())
                .await
            {
                deps.metrics.inc_messages_deferred();
                resolved_recipients.clear();
                return write_reply(
                    reader.get_mut(),
                    &SmtpReply::temp_fail(EnhancedStatusCode(4, 7, 1), reason),
                    cmd_timeout,
                )
                .await;
            }
        }
    }

    let mut forward_paths = if resolved_recipients.is_empty() {
        tx.forward_paths
            .iter()
            .map(|p| match p {
                ForwardPath::Postmaster => "postmaster".to_string(),
                ForwardPath::Mailbox(mb) => mb.to_string(),
            })
            .collect()
    } else {
        let mut out = std::mem::take(resolved_recipients);
        out.sort();
        out.dedup();
        out
    };

    let reverse_path = tx
        .reverse_path
        .as_mailbox()
        .map(ToString::to_string)
        .unwrap_or_default();
    let auth_user = sm
        .authenticated_user()
        .map(ToString::to_string)
        .or_else(|| trusted_relay.then(|| TRUSTED_RELAY_USER.to_string()));

    // BCC maps: invisible envelope copies (always/sender/recipient).
    // Targets are resolved through the recipient validator when
    // possible (local alias expansion); an external target the
    // validator would reject as relay is still added — BCC is
    // operator policy, not sender-requested relay. Unknown local
    // targets are skipped with a warning, never rejecting the mail.
    if !deps.bcc_map.is_empty().await {
        let bcc_targets = deps.bcc_map.expand(&reverse_path, &forward_paths).await;
        for target in bcc_targets {
            let ctx_probe = EnvelopeContext {
                client_ip: peer_ip,
                helo_domain: sm.client_domain().map(ToString::to_string),
                tls_active: sm.tls_active(),
                auth_user: auth_user.clone(),
                reverse_path: reverse_path.clone(),
                forward_paths: forward_paths.clone(),
            };
            match deps
                .recipient_validator
                .validate_recipient(&ctx_probe, &target)
                .await
            {
                Ok(RecipientVerdict::Accept(resolved)) => {
                    for addr in resolved {
                        if !forward_paths.contains(&addr) {
                            forward_paths.push(addr);
                        }
                    }
                }
                Ok(_) => {
                    let domain = target
                        .rsplit_once('@')
                        .map(|(_, d)| d.to_ascii_lowercase())
                        .unwrap_or_default();
                    let is_local = deps
                        .local_domains
                        .read()
                        .is_ok_and(|set| set.contains(&domain));
                    if is_local {
                        warn!(bcc = %target, "BCC target is not a known local recipient; skipping");
                    } else if !forward_paths.contains(&target) {
                        forward_paths.push(target);
                    }
                }
                Err(e) => {
                    warn!(bcc = %target, error = %e, "BCC target validation failed; skipping");
                }
            }
        }
    }

    // Strip forged trust headers before scanning/signing: inbound or
    // submitted X-MxShield-* and Authentication-Results claiming our
    // authserv-id. Trusted internal relay mail keeps its headers (the
    // ARC sealer needs our recorded results on Sieve redirects).
    if !trusted_relay {
        body = strip_forged_headers(&body, &deps.authserv_id);
    }

    let ctx = EnvelopeContext {
        client_ip: peer_ip,
        helo_domain: sm.client_domain().map(ToString::to_string),
        tls_active: sm.tls_active(),
        auth_user,
        reverse_path,
        forward_paths,
    };

    // Trusted-relay mail (Sieve vacation/redirect) was already
    // scanned on inbound; rescanning could quarantine the forward.
    let spam_verdict = if trusted_relay {
        Ok(SpamVerdict::Accept)
    } else {
        deps.spam_filter.inspect(&ctx, &body).await
    };
    match spam_verdict {
        Ok(SpamVerdict::Accept) => {}
        Ok(SpamVerdict::AddHeader { name, value }) => {
            body = prepend_headers(&[(name, value)], body);
        }
        Ok(SpamVerdict::AddHeaders(headers)) => {
            body = prepend_headers(&headers, body);
        }
        Ok(SpamVerdict::Quarantine { reason, headers }) => {
            let mut all = vec![("X-Mxwire-Quarantine".to_string(), reason)];
            all.extend(headers);
            body = prepend_headers(&all, body);
        }
        Ok(SpamVerdict::Reject { code, reason }) => {
            deps.metrics.inc_messages_rejected();
            return write_reply(
                reader.get_mut(),
                &SmtpReply::perm_fail(code, EnhancedStatusCode(5, 7, 1), reason),
                cmd_timeout,
            )
            .await;
        }
        Ok(SpamVerdict::TempFail { reason }) => {
            deps.metrics.inc_messages_deferred();
            return write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 7, 1), reason),
                cmd_timeout,
            )
            .await;
        }
        Err(e) => {
            warn!(error = %e, "anti-spam hook error");
            deps.metrics.inc_messages_deferred();
            return write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(
                    EnhancedStatusCode(4, 3, 0),
                    "Temporary anti-spam filter failure",
                ),
                cmd_timeout,
            )
            .await;
        }
    }

    // Inbound authentication evaluation: verify the ARC chain (when
    // present) and, for mail that will be forwarded onward, DKIM/SPF,
    // recording the outcome in our Authentication-Results header. The
    // ARC sealer copies these results into the AAR when forwarding.
    // Purely local mail without ARC skips the DNS work (mxshield's
    // verdict headers already cover it).
    let auth_results = if ctx.auth_user.is_none() && !trusted_relay && deps.verify_arc_inbound {
        match &deps.arc_resolver {
            Some(resolver) => {
                let has_arc = has_arc_headers(&body);
                let forwards_external = ctx.forward_paths.iter().any(|rcpt| {
                    let domain = rcpt
                        .rsplit_once('@')
                        .map(|(_, d)| d.to_ascii_lowercase())
                        .unwrap_or_default();
                    !deps
                        .local_domains
                        .read()
                        .is_ok_and(|set| set.contains(&domain))
                });
                if has_arc || forwards_external {
                    Some(
                        evaluate_inbound_auth(
                            resolver.as_ref(),
                            peer_ip,
                            &ctx,
                            &body,
                            has_arc,
                        )
                        .await,
                    )
                } else {
                    None
                }
            }
            None => None,
        }
    } else {
        None
    };

    // Normalize missing RFC 5322 Message-ID and Date headers (Postfix cleanup parity)
    let body = normalize_message_headers(
        &body,
        &deps.server_config.hostname,
        &Uuid::new_v4().to_string(),
        &Utc::now().to_rfc2822(),
    );

    // Prepend RFC 5321 / RFC 8601 Received trace header, then our
    // Authentication-Results (when evaluated) below it.
    let received_header = build_received_header(&deps.server_config.hostname, &ctx);
    let mut final_body = Vec::with_capacity(received_header.len() + body.len() + 256);
    final_body.extend_from_slice(received_header.as_bytes());
    if let Some(results) = &auth_results {
        final_body.extend_from_slice(
            format!("Authentication-Results: {}; {results}\r\n", deps.authserv_id).as_bytes(),
        );
    }
    final_body.extend_from_slice(&body);

    // DKIM-sign authenticated submission at acceptance: covers local LMTP
    // delivery and outbound relay with the configured signature(s) — both
    // Ed25519 and RSA when dual signing is configured — already present in
    // the queued copy. Unauthenticated inbound mail is never signed with
    // our key.
    if ctx.auth_user.is_some() {
        let dkim = deps.dkim_signer.read().ok().and_then(|guard| guard.clone());
        if let Some(signer) = dkim {
            if signer.covers_sender(&ctx.reverse_path) && !signer.already_signed(&final_body) {
                match signer.sign_message(&final_body) {
                    Ok(signed) => final_body = signed,
                    Err(e) => {
                        warn!(error = %e, sender = %ctx.reverse_path, "DKIM signing failed; delivering unsigned");
                    }
                }
            }
        }
    }

    match deps.sink.deliver(&ctx, final_body).await {
        Ok(queue_id) => {
            deps.metrics.inc_messages_accepted();
            write_reply(
                reader.get_mut(),
                &SmtpReply::ok(format!("Queued as {queue_id}")),
                cmd_timeout,
            )
            .await
        }
        Err(e) => {
            warn!(error = %e, "mail sink delivery error");
            deps.metrics.inc_messages_deferred();
            write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), "Temporary queue failure"),
                cmd_timeout,
            )
            .await
        }
    }
}

/// Evaluate inbound ARC/DKIM/SPF and format the result list for
/// `Authentication-Results: <authserv-id>; <results>`.
async fn evaluate_inbound_auth(
    resolver: &dyn DnsResolver,
    peer_ip: IpAddr,
    ctx: &EnvelopeContext,
    body: &[u8],
    has_arc: bool,
) -> String {
    let arc = if has_arc {
        verify_arc(resolver, body).await
    } else {
        ArcResult::None
    };
    let mut parts = vec![match &arc {
        ArcResult::Pass { instances, domain } => {
            format!("arc=pass (i={instances} d={domain})")
        }
        other => format!("arc={}", other.as_str()),
    }];

    // SPF against the envelope sender domain (HELO for null sender).
    let spf_domain = if ctx.reverse_path.is_empty() {
        ctx.helo_domain.clone().unwrap_or_default()
    } else {
        ctx.reverse_path
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default()
    };
    if !spf_domain.is_empty() {
        let spf = evaluate_spf(resolver, peer_ip, &spf_domain).await;
        if ctx.reverse_path.is_empty() {
            parts.push(format!("spf={} smtp.helo={spf_domain}", spf.as_str()));
        } else {
            parts.push(format!(
                "spf={} smtp.mailfrom={}",
                spf.as_str(),
                ctx.reverse_path
            ));
        }
    }

    // DKIM: pass if any signature passes, else fail/none.
    let dkim_results = verify_dkim_all(resolver, body).await;
    if dkim_results.is_empty() {
        parts.push("dkim=none".to_string());
    } else if let Some(DkimResult::Pass { domain, selector }) = dkim_results
        .iter()
        .find(|r| matches!(r, DkimResult::Pass { .. }))
    {
        parts.push(format!("dkim=pass header.d={domain} header.s={selector}"));
    } else if dkim_results
        .iter()
        .any(|r| matches!(r, DkimResult::TempError))
    {
        parts.push("dkim=temperror".to_string());
    } else {
        parts.push("dkim=fail".to_string());
    }

    parts.join("; ")
}

/// Prepend filter-supplied headers, dropping anything that could inject
/// extra headers (invalid field name or CR/LF in the value is stripped).
fn prepend_headers(headers: &[(String, String)], body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let valid_name =
            !name.is_empty() && name.bytes().all(|b| (33..=126).contains(&b) && b != b':');
        if !valid_name {
            warn!(header = %name, "dropping filter header with invalid name");
            continue;
        }
        let clean_value: String = value.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        out.extend_from_slice(format!("{name}: {clean_value}\r\n").as_bytes());
    }
    out.extend(body);
    out
}

fn build_received_header(hostname: &str, ctx: &EnvelopeContext) -> String {
    let helo = ctx.helo_domain.as_deref().unwrap_or("unknown");
    let proto = match (ctx.tls_active, ctx.auth_user.is_some()) {
        (true, true) => "ESMTPSA",
        (true, false) => "ESMTPS",
        (false, true) => "ESMTPA",
        (false, false) => "ESMTP",
    };
    let now = Utc::now();
    let rfc2822 = now.to_rfc2822();
    let iso8601 = now.to_rfc3339();
    let trace_id = Uuid::new_v4();
    format!(
        "Received: from {helo} ([{ip}])\r\n\tby {hostname} (mxwire) with {proto} id {trace_id}\r\n\t({iso8601}); {rfc2822}\r\n",
        ip = ctx.client_ip,
    )
}

enum ReadLineError {
    TooLong,
    Timeout,
    Io(std::io::Error),
}

/// Read a single `\n`-terminated line with a strict upper bound to prevent memory exhaustion DoS.
async fn read_bounded_line<S>(
    reader: &mut BufReader<S>,
    max_len: usize,
    cmd_timeout: Duration,
) -> Result<Option<Vec<u8>>, ReadLineError>
where
    S: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut too_long = false;

    loop {
        let avail = match timeout(cmd_timeout, reader.fill_buf()).await {
            Ok(Ok(buf)) => buf,
            Ok(Err(e)) => return Err(ReadLineError::Io(e)),
            Err(_) => return Err(ReadLineError::Timeout),
        };

        if avail.is_empty() {
            if out.is_empty() && !too_long {
                return Ok(None);
            }
            return if too_long {
                Err(ReadLineError::TooLong)
            } else {
                Ok(Some(out))
            };
        }

        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=pos];
            if !too_long && out.len().saturating_add(chunk.len()) <= max_len {
                out.extend_from_slice(chunk);
            } else {
                too_long = true;
            }
            let consumed = pos + 1;
            reader.consume(consumed);
            return if too_long {
                Err(ReadLineError::TooLong)
            } else {
                Ok(Some(out))
            };
        }

        let len = avail.len();
        if !too_long && out.len().saturating_add(len) <= max_len {
            out.extend_from_slice(avail);
        } else {
            too_long = true;
        }
        reader.consume(len);
    }
}

async fn read_trimmed_line<S>(
    reader: &mut BufReader<S>,
    max_line: usize,
    cmd_timeout: Duration,
) -> std::io::Result<String>
where
    S: AsyncRead + Unpin,
{
    match read_bounded_line(reader, max_line, cmd_timeout).await {
        Ok(Some(buf)) => Ok(String::from_utf8_lossy(&buf).trim().to_string()),
        Ok(None) => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "EOF during AUTH",
        )),
        Err(ReadLineError::TooLong) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "AUTH line exceeds maximum length",
        )),
        Err(ReadLineError::Timeout) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "AUTH timeout",
        )),
        Err(ReadLineError::Io(e)) => Err(e),
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: &SmtpReply,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    timeout(cmd_timeout, async {
        writer.write_all(reply.to_wire().as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write reply timeout"))?
}

fn decode_sasl_plain(b64: &str) -> Option<(String, String)> {
    let bytes = B64.decode(b64.trim()).ok()?;
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.len() != 3 {
        return None;
    }
    let user = String::from_utf8(parts[1].to_vec()).ok()?;
    let pass = String::from_utf8(parts[2].to_vec()).ok()?;
    Some((user, pass))
}

fn decode_sasl_login(user_b64: &str, pass_b64: &str) -> Option<(String, String)> {
    let user = String::from_utf8(B64.decode(user_b64.trim()).ok()?).ok()?;
    let pass = String::from_utf8(B64.decode(pass_b64.trim()).ok()?).ok()?;
    Some((user, pass))
}

fn decode_cram_md5_response(b64: &str) -> Option<(String, String)> {
    let raw = String::from_utf8(B64.decode(b64.trim()).ok()?).ok()?;
    let (user, digest) = raw.trim().rsplit_once(' ')?;
    if user.is_empty() || digest.is_empty() {
        return None;
    }
    Some((user.to_string(), digest.to_string()))
}
