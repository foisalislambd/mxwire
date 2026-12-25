use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::auth::DkimSigner;
use crate::proto::{
    dot_stuff, AuthMechanism, BodyType, EsmtpExtension, ForwardPath, MailParams, RcptParams,
    ReversePath, SmtpCommand, SmtpReply,
};
use crate::tls::{
    build_client_config, build_dane_client_config, build_opportunistic_client_config,
    TlsPolicySource, TlsSecurityLevel, TlsaRecord,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::{debug, info_span, Instrument};

use crate::client::{ClientError, MxResolver, MxTarget, SenderRelayMap};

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
}

impl std::fmt::Debug for SmtpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpClient")
            .field("options", &self.options)
            .field("dkim_enabled", &self.dkim_signer.is_some())
            .field("relay_map_enabled", &self.relay_map.is_some())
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
        })
    }

    pub fn with_tls_config(options: ClientConfigOptions, tls_config: Arc<ClientConfig>) -> Self {
        Self {
            options,
            tls_config,
            dkim_signer: None,
            relay_map: None,
            pool: None,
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

    /// Resolve MX records (or sender-dependent relayhost) for `recipient_domain` and attempt delivery.
    pub async fn deliver_via_mx<R: MxResolver + ?Sized>(
        &self,
        resolver: &R,
        recipient_domain: &str,
        msg: &OutboundMessage,
    ) -> Result<DeliveryReport, ClientError> {
        // Check sender-dependent relayhost first
        if let Some(relay_map) = &self.relay_map {
            if let Some(sender) = msg.mail_from.as_mailbox().map(ToString::to_string) {
                if let Some(relay) = relay_map.lookup(&sender) {
                    let mut opts = self.options.clone();
                    if relay.auth.is_some() {
                        opts.auth = relay.auth.clone();
                    }
                    let relay_client = SmtpClient {
                        options: opts,
                        tls_config: Arc::clone(&self.tls_config),
                        dkim_signer: self.dkim_signer.clone(),
                        relay_map: None,
                        pool: self.pool.clone(),
                    };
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

        let targets = resolver.resolve_mx(recipient_domain).await?;
        if targets.is_empty() {
            return Err(ClientError::NoMxTargets(recipient_domain.to_string()));
        }

        let mut last_err = None;
        for target in &targets {
            match self.deliver_to_target(target, msg).await {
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
        // Attempt pooled connection reuse first (Postfix scache parity).
        if let Some(pool) = &self.pool {
            if let Some(mut pooled) = pool.take(&target.exchange, target.port) {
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
                            response_code: code,
                            response_message,
                        });
                    }
                }
            }
        }

        let addr = format!("{}:{}", target.exchange, target.port);
        let tcp = timeout(self.options.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| ClientError::Timeout)??;

        let mut reader = BufReader::new(tcp);

        // 220 greeting
        let greeting = read_reply(&mut reader, self.options.command_timeout).await?;
        expect_code(&greeting, 220)?;

        // Initial EHLO
        let exts = self.send_ehlo(&mut reader).await?;
        let remote_supports_starttls = exts.iter().any(|e| matches!(e, EsmtpExtension::StartTls));

        let must_tls = matches!(
            self.options.tls_level,
            TlsSecurityLevel::Encrypt
                | TlsSecurityLevel::Verify
                | TlsSecurityLevel::DaneOnly
                | TlsSecurityLevel::MtaSts
        );
        let want_tls = self.options.tls_level != TlsSecurityLevel::None && remote_supports_starttls;

        if must_tls && !remote_supports_starttls {
            return Err(ClientError::Tls(crate::tls::TlsError::PolicyViolation {
                domain: target.exchange.clone(),
                reason: "remote MTA does not advertise STARTTLS".to_string(),
            }));
        }

        if want_tls {
            write_cmd(
                &mut reader,
                &SmtpCommand::StartTls,
                self.options.command_timeout,
            )
            .await?;
            let tls_reply = read_reply(&mut reader, self.options.command_timeout).await?;
            expect_code(&tls_reply, 220)?;

            let server_name = ServerName::try_from(target.exchange.clone()).map_err(|e| {
                ClientError::Tls(crate::tls::TlsError::Config(format!(
                    "invalid TLS SNI '{}': {e}",
                    target.exchange
                )))
            })?;

            let tls_cfg = if let Some(recs) = dane_records.filter(|r| !r.is_empty()) {
                build_dane_client_config(recs)?
            } else if matches!(
                self.options.tls_level,
                TlsSecurityLevel::Verify | TlsSecurityLevel::MtaSts
            ) {
                Arc::clone(&self.tls_config)
            } else {
                // Opportunistic STARTTLS: prefer verified config if custom roots were injected,
                // or opportunistic verifier for May/Encrypt when self-signed peer certs are used.
                match self.options.tls_level {
                    TlsSecurityLevel::May | TlsSecurityLevel::Encrypt => {
                        build_opportunistic_client_config()?
                    }
                    _ => Arc::clone(&self.tls_config),
                }
            };

            let connector = TlsConnector::from(tls_cfg);
            let tcp_inner = reader.into_inner();
            let tls_stream = timeout(
                self.options.connect_timeout,
                connector.connect(server_name, tcp_inner),
            )
            .await
            .map_err(|_| ClientError::Timeout)??;

            let mut tls_reader = BufReader::new(tls_stream);
            // RFC 3207 §4.2: MUST re-issue EHLO after STARTTLS
            let tls_exts = self.send_ehlo(&mut tls_reader).await?;
            let keep_alive = self.pool.is_some();
            self.authenticate_session(&mut tls_reader, &tls_exts)
                .await?;
            let (code, response_message) = self
                .send_message_only(&mut tls_reader, &tls_exts, msg, !keep_alive)
                .await?;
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
                response_code: code,
                response_message,
            })
        } else {
            let keep_alive = self.pool.is_some();
            self.authenticate_session(&mut reader, &exts).await?;
            let (code, response_message) = self
                .send_message_only(&mut reader, &exts, msg, !keep_alive)
                .await?;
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
            Ok(DeliveryReport {
                target: target.clone(),
                tls_used: false,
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
