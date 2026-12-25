use crate::proto::{
    AuthMechanism, EnhancedStatusCode, EsmtpExtension, ForwardPath, MailParams, ProtoError,
    RcptParams, ReversePath, SmtpCommand, SmtpReply,
};

/// Current phase of an SMTP server session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Connected,
    Greeted,
    MailTransaction,
    Recipients,
    Data,
    Bdat,
    Closed,
}

/// Active mail transaction envelope accumulated during `MAIL FROM` / `RCPT TO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailTransaction {
    pub reverse_path: ReversePath,
    pub forward_paths: Vec<ForwardPath>,
    pub rcpt_params: Vec<RcptParams>,
    pub params: MailParams,
}

/// Configuration for the RFC 5321 session state machine.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct SessionConfig {
    pub hostname: String,
    pub max_message_size: u64,
    pub max_recipients: usize,
    pub tls_available: bool,
    pub allow_auth: bool,
    pub require_auth: bool,
    pub require_tls_for_auth: bool,
    pub auth_mechanisms: Vec<AuthMechanism>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            hostname: "localhost".to_string(),
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            tls_available: false,
            allow_auth: true,
            require_auth: false,
            require_tls_for_auth: false,
            auth_mechanisms: vec![AuthMechanism::Plain, AuthMechanism::Login],
        }
    }
}

/// Side effect requested by the state machine after handling a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionAction {
    /// Send the reply and continue reading commands.
    Reply(SmtpReply),
    /// Send the reply, then upgrade the transport to TLS and call `on_tls_established`.
    StartTls(SmtpReply),
    /// Run SASL authentication with the given mechanism and optional initial response.
    BeginAuth {
        mechanism: AuthMechanism,
        initial_response: Option<String>,
    },
    /// Send `354` and stream RFC 5321 dot-stuffed message data until `<CRLF>.<CRLF>`.
    ReceiveData(SmtpReply),
    /// Stream `size` raw binary octets for RFC 3030 `BDAT` chunk (deliver if `last` is true).
    ReceiveBdat { size: u64, last: bool },
    /// Send `221` and close the connection.
    Close(SmtpReply),
}

/// Pure, transport-agnostic RFC 5321 / ESMTP state machine.
#[derive(Debug, Clone)]
pub struct SmtpStateMachine {
    config: SessionConfig,
    state: SessionState,
    client_domain: Option<String>,
    esmtp: bool,
    tls_active: bool,
    authenticated_user: Option<String>,
    transaction: Option<MailTransaction>,
    bdat_bytes_received: u64,
}

impl SmtpStateMachine {
    pub fn new(config: SessionConfig, implicit_tls: bool) -> Self {
        Self {
            config,
            state: SessionState::Connected,
            client_domain: None,
            esmtp: false,
            tls_active: implicit_tls,
            authenticated_user: None,
            transaction: None,
            bdat_bytes_received: 0,
        }
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn client_domain(&self) -> Option<&str> {
        self.client_domain.as_deref()
    }

    pub fn tls_active(&self) -> bool {
        self.tls_active
    }

    pub fn authenticated_user(&self) -> Option<&str> {
        self.authenticated_user.as_deref()
    }

    pub fn transaction(&self) -> Option<&MailTransaction> {
        self.transaction.as_ref()
    }

    pub fn greeting(&self) -> SmtpReply {
        SmtpReply::service_ready(&self.config.hostname)
    }

    /// Advertised ESMTP extensions based on current TLS and auth configuration.
    pub fn advertised_extensions(&self) -> Vec<EsmtpExtension> {
        let mut exts = vec![
            EsmtpExtension::Pipelining,
            EsmtpExtension::EightBitMime,
            EsmtpExtension::Size(self.config.max_message_size),
            EsmtpExtension::Chunking,
            EsmtpExtension::SmtpUtf8,
            EsmtpExtension::Dsn,
            EsmtpExtension::EnhancedStatusCodes,
        ];
        if self.config.tls_available && !self.tls_active {
            exts.push(EsmtpExtension::StartTls);
        }
        let can_auth = self.config.allow_auth
            && (!self.config.require_tls_for_auth || self.tls_active)
            && !self.config.auth_mechanisms.is_empty();
        if can_auth {
            exts.push(EsmtpExtension::Auth(self.config.auth_mechanisms.clone()));
        }
        exts
    }

    /// Called by the transport layer after a successful `STARTTLS` handshake (RFC 3207 §4.2).
    pub fn on_tls_established(&mut self) {
        self.tls_active = true;
        // RFC 3207 §4.2: discard all prior SMTP session knowledge; client must EHLO again.
        self.state = SessionState::Connected;
        self.client_domain = None;
        self.transaction = None;
        self.bdat_bytes_received = 0;
    }

    /// Record a successful SASL authentication.
    pub fn on_auth_succeeded(&mut self, username: String) {
        self.authenticated_user = Some(username);
    }

    /// Complete the `DATA` or final `BDAT LAST` phase and reset to `Greeted`, returning the finished transaction.
    pub fn finish_data(&mut self) -> Option<MailTransaction> {
        self.state = SessionState::Greeted;
        self.bdat_bytes_received = 0;
        self.transaction.take()
    }

    /// Return the configured maximum message size in bytes.
    pub fn max_message_size(&self) -> u64 {
        self.config.max_message_size
    }

    /// Process a single parsed SMTP command and produce the next action.
    pub fn handle_command(&mut self, cmd: SmtpCommand) -> TransitionAction {
        match cmd {
            SmtpCommand::Helo { domain } => {
                self.client_domain = Some(domain.clone());
                self.esmtp = false;
                self.transaction = None;
                self.state = SessionState::Greeted;
                TransitionAction::Reply(SmtpReply::new(
                    250,
                    format!("{} Hello {domain}", self.config.hostname),
                ))
            }
            SmtpCommand::Ehlo { domain } => {
                self.client_domain = Some(domain.clone());
                self.esmtp = true;
                self.transaction = None;
                self.state = SessionState::Greeted;
                let mut lines = vec![format!("{} Hello {domain}", self.config.hostname)];
                for ext in self.advertised_extensions() {
                    lines.push(ext.to_ehlo_line());
                }
                TransitionAction::Reply(SmtpReply::multiline(250, lines))
            }
            SmtpCommand::StartTls => {
                if self.tls_active {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "TLS already active",
                    ));
                }
                if !self.config.tls_available {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        454,
                        EnhancedStatusCode(4, 7, 0),
                        "TLS not available",
                    ));
                }
                if self.state == SessionState::Connected {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "Send EHLO first",
                    ));
                }
                TransitionAction::StartTls(SmtpReply::with_enhanced(
                    220,
                    EnhancedStatusCode(2, 0, 0),
                    "Ready to start TLS",
                ))
            }
            SmtpCommand::Auth {
                mechanism,
                initial_response,
            } => {
                if self.state != SessionState::Greeted {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "AUTH not permitted in current state",
                    ));
                }
                if self.authenticated_user.is_some() {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "Already authenticated",
                    ));
                }
                if !self.config.allow_auth {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        504,
                        EnhancedStatusCode(5, 5, 4),
                        "Authentication disabled",
                    ));
                }
                if self.config.require_tls_for_auth && !self.tls_active {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        538,
                        EnhancedStatusCode(5, 7, 11),
                        "Encryption required for requested authentication mechanism",
                    ));
                }
                if !self.config.auth_mechanisms.contains(&mechanism) {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        504,
                        EnhancedStatusCode(5, 5, 4),
                        "Unrecognized authentication type",
                    ));
                }
                TransitionAction::BeginAuth {
                    mechanism,
                    initial_response,
                }
            }
            SmtpCommand::MailFrom { path, params } => {
                if self.state != SessionState::Greeted {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "Bad sequence of commands (send EHLO/HELO or RSET first)",
                    ));
                }
                if self.config.require_auth && self.authenticated_user.is_none() {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        530,
                        EnhancedStatusCode(5, 7, 0),
                        "Authentication required",
                    ));
                }
                if let Some(size) = params.size {
                    if size > self.config.max_message_size {
                        return TransitionAction::Reply(SmtpReply::perm_fail(
                            552,
                            EnhancedStatusCode(5, 3, 4),
                            format!(
                                "Message size {size} exceeds fixed maximum {}",
                                self.config.max_message_size
                            ),
                        ));
                    }
                }
                self.transaction = Some(MailTransaction {
                    reverse_path: path,
                    forward_paths: Vec::new(),
                    rcpt_params: Vec::new(),
                    params,
                });
                self.bdat_bytes_received = 0;
                self.state = SessionState::MailTransaction;
                TransitionAction::Reply(SmtpReply::with_enhanced(
                    250,
                    EnhancedStatusCode(2, 1, 0),
                    "Sender OK",
                ))
            }
            SmtpCommand::RcptTo { path, params } => {
                if !matches!(
                    self.state,
                    SessionState::MailTransaction | SessionState::Recipients
                ) {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "Need MAIL command first",
                    ));
                }
                if let Some(tx) = &mut self.transaction {
                    if tx.forward_paths.len() >= self.config.max_recipients {
                        return TransitionAction::Reply(SmtpReply::perm_fail(
                            452,
                            EnhancedStatusCode(4, 5, 3),
                            "Too many recipients",
                        ));
                    }
                    tx.forward_paths.push(path);
                    tx.rcpt_params.push(params);
                    self.state = SessionState::Recipients;
                    TransitionAction::Reply(SmtpReply::with_enhanced(
                        250,
                        EnhancedStatusCode(2, 1, 5),
                        "Recipient OK",
                    ))
                } else {
                    TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "Need MAIL command first",
                    ))
                }
            }
            SmtpCommand::Data => {
                if self.state == SessionState::Bdat {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "Cannot mix BDAT and DATA in the same transaction",
                    ));
                }
                if self.state != SessionState::Recipients {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "Need RCPT command before DATA",
                    ));
                }
                self.state = SessionState::Data;
                TransitionAction::ReceiveData(SmtpReply::start_mail_input())
            }
            SmtpCommand::Bdat { size, last } => {
                if !matches!(self.state, SessionState::Recipients | SessionState::Bdat) {
                    return TransitionAction::Reply(SmtpReply::perm_fail(
                        503,
                        EnhancedStatusCode(5, 5, 1),
                        "Need RCPT command before BDAT",
                    ));
                }
                // Oversize chunks still transition to ReceiveBdat: the
                // client is about to send the chunk bytes, so replying
                // 552 here would desync the session (chunk parsed as
                // commands). The session drains the chunk, then 552s.
                let new_total = self.bdat_bytes_received.saturating_add(size);
                self.bdat_bytes_received = new_total;
                self.state = SessionState::Bdat;
                TransitionAction::ReceiveBdat { size, last }
            }
            SmtpCommand::Rset => {
                self.transaction = None;
                self.bdat_bytes_received = 0;
                if self.state != SessionState::Connected {
                    self.state = SessionState::Greeted;
                }
                TransitionAction::Reply(SmtpReply::ok("Reset state"))
            }
            SmtpCommand::Noop(_) => TransitionAction::Reply(SmtpReply::ok("OK")),
            SmtpCommand::Vrfy(_) => TransitionAction::Reply(SmtpReply::with_enhanced(
                252,
                EnhancedStatusCode(2, 5, 0),
                "Cannot VRFY user, but will accept message and attempt delivery",
            )),
            SmtpCommand::Quit => {
                self.state = SessionState::Closed;
                TransitionAction::Close(SmtpReply::closing(&self.config.hostname))
            }
        }
    }

    /// Map a command parsing error to an RFC 5321 reply.
    pub fn error_reply(err: &ProtoError) -> SmtpReply {
        match err {
            ProtoError::UnknownCommand(_) | ProtoError::EmptyCommand => {
                SmtpReply::perm_fail(500, EnhancedStatusCode(5, 5, 2), "Command not recognized")
            }
            ProtoError::LineTooLong { .. } => {
                SmtpReply::perm_fail(500, EnhancedStatusCode(5, 5, 2), "Line too long")
            }
            ProtoError::InvalidSyntax { reason, .. } => SmtpReply::perm_fail(
                501,
                EnhancedStatusCode(5, 5, 4),
                format!("Syntax error: {reason}"),
            ),
            ProtoError::InvalidAddress(reason) => SmtpReply::perm_fail(
                501,
                EnhancedStatusCode(5, 1, 7),
                format!("Bad address syntax: {reason}"),
            ),
            ProtoError::UnsupportedAuthMechanism(_) => SmtpReply::perm_fail(
                504,
                EnhancedStatusCode(5, 5, 4),
                "Unrecognized authentication mechanism",
            ),
            other => SmtpReply::perm_fail(500, EnhancedStatusCode(5, 5, 0), other.to_string()),
        }
    }
}
