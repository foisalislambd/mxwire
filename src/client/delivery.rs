//! Queue delivery routing: per-recipient transport maps, local LMTP,
//! direct MX / relay delivery, and forwarding transforms (SRS envelope
//! rewrite + ARC seal) for mail that arrived from outside and is being
//! forwarded onward.
//!
//! Precedence per recipient: transport map (`discard`/`error`/`hold`/
//! `lmtp:`/`smtp:`) > local-domain LMTP > sender-dependent relay >
//! global relay > direct MX (the last three inside
//! [`SmtpClient::deliver_via_mx`]).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use tracing::{info, warn};

use crate::auth::{verify_arc, ArcSigner, DnsResolver};
use crate::client::{
    AuthCredentials, ClientError, LmtpClient, MxResolver, MxTarget, OutboundMessage, RelayHost,
    SmtpClient,
};
use crate::proto::{ForwardPath, ReversePath};
use crate::queue::{DeliveryHandler, DeliveryOutcome, QueuedMessage};
use crate::server::{
    own_authentication_results, SrsRewriter, TransportMap, TransportTarget,
};

/// Shared, reloadable SRS handle (server + delivery handler).
pub type SharedSrs = Arc<RwLock<Option<Arc<SrsRewriter>>>>;
/// Shared, reloadable ARC signer handle (server config + delivery).
pub type SharedArcSigner = Arc<RwLock<Option<Arc<ArcSigner>>>>;
/// Shared local-domain set (server + delivery handler).
pub type SharedLocalDomains = Arc<RwLock<HashSet<String>>>;

/// Synthetic auth identity for trusted-relay peers; must match the
/// session layer's marker for Sieve-generated mail.
pub const TRUSTED_RELAY_USER: &str = "trusted-relay";

/// Delivery handler enforcing transport maps and forwarding transforms.
pub struct RoutingDeliveryHandler {
    smtp_client: SmtpClient,
    mx_resolver: Arc<dyn MxResolver>,
    lmtp_client: Option<LmtpClient>,
    lmtp_addr: Option<String>,
    transport_map: Arc<TransportMap>,
    srs: SharedSrs,
    arc_signer: SharedArcSigner,
    arc_resolver: Option<Arc<dyn DnsResolver>>,
    authserv_id: String,
    local_domains: SharedLocalDomains,
}

impl std::fmt::Debug for RoutingDeliveryHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingDeliveryHandler")
            .field("lmtp_enabled", &self.lmtp_client.is_some())
            .field("authserv_id", &self.authserv_id)
            .finish_non_exhaustive()
    }
}

impl RoutingDeliveryHandler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        smtp_client: SmtpClient,
        mx_resolver: Arc<dyn MxResolver>,
        lmtp: Option<(LmtpClient, String)>,
        transport_map: Arc<TransportMap>,
        srs: SharedSrs,
        arc_signer: SharedArcSigner,
        arc_resolver: Option<Arc<dyn DnsResolver>>,
        authserv_id: impl Into<String>,
        local_domains: SharedLocalDomains,
    ) -> Self {
        let (lmtp_client, lmtp_addr) = match lmtp {
            Some((client, addr)) => (Some(client), Some(addr)),
            None => (None, None),
        };
        Self {
            smtp_client,
            mx_resolver,
            lmtp_client,
            lmtp_addr,
            transport_map,
            srs,
            arc_signer,
            arc_resolver,
            authserv_id: authserv_id.into().to_ascii_lowercase(),
            local_domains,
        }
    }

    fn is_local_domain(&self, domain: &str) -> bool {
        self.local_domains
            .read()
            .is_ok_and(|set| set.contains(&domain.to_ascii_lowercase()))
    }

    /// Whether this queued message is a forward (arrived unauthenticated
    /// from outside, or Sieve-redirected by a trusted internal peer)
    /// rather than originating submission. Only forwards get SRS/ARC.
    fn is_forward(message: &QueuedMessage) -> bool {
        match &message.auth_user {
            None => true,
            Some(user) => user == TRUSTED_RELAY_USER,
        }
    }

    /// Envelope sender for remote delivery: SRS-rewritten when
    /// forwarding a non-local sender and SRS is configured.
    fn remote_sender(&self, message: &QueuedMessage) -> String {
        let sender = message.sender.trim();
        if sender.is_empty() || !Self::is_forward(message) {
            return sender.to_string();
        }
        let sender_domain = sender
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default();
        if self.is_local_domain(&sender_domain) {
            return sender.to_string();
        }
        let srs = self.srs.read().ok().and_then(|g| g.clone());
        match srs {
            Some(rewriter) => match rewriter.forward(sender) {
                Ok(rewritten) => {
                    if rewritten != sender {
                        info!(from = %sender, to = %rewritten, "SRS envelope rewrite for forwarded mail");
                    }
                    rewritten
                }
                Err(e) => {
                    warn!(sender = %sender, error = %e, "SRS rewrite failed; forwarding with original sender");
                    sender.to_string()
                }
            },
            None => {
                warn!(
                    sender = %sender,
                    "forwarding external sender without SRS configured ([srs] section); SPF will likely fail at the next hop"
                );
                sender.to_string()
            }
        }
    }

    /// Body for remote delivery: ARC-sealed when forwarding and a
    /// signer is configured. The AAR records the authentication
    /// results observed on receipt (our `Authentication-Results`
    /// header), and `cv=` reflects verification of any existing chain.
    async fn remote_body(&self, message: &QueuedMessage, body: &[u8]) -> Vec<u8> {
        if !Self::is_forward(message) {
            return body.to_vec();
        }
        let signer = self.arc_signer.read().ok().and_then(|g| g.clone());
        let Some(signer) = signer else {
            return body.to_vec();
        };
        let results = own_authentication_results(body, &self.authserv_id);
        let sealed = match (&self.arc_resolver, &results) {
            (Some(resolver), Some(results)) => {
                signer
                    .seal_verified(resolver.as_ref(), body, results)
                    .await
            }
            (Some(resolver), None) => {
                // No recorded results (e.g. queued before ARC was
                // enabled): report the chain state we can verify now.
                let verdict = verify_arc(resolver.as_ref(), body).await;
                let results = format!("arc={}", verdict.as_str());
                signer.seal_with_cv(body, &results, verdict.chain_validation())
            }
            (None, Some(results)) => {
                let cv = if crate::auth::has_arc_headers(body) {
                    "fail"
                } else {
                    "none"
                };
                signer.seal_with_cv(body, results, cv)
            }
            (None, None) => signer.seal_with_cv(body, "arc=none", "none"),
        };
        match sealed {
            Ok(sealed) => sealed,
            Err(e) => {
                warn!(error = %e, "ARC sealing failed; forwarding unsealed");
                body.to_vec()
            }
        }
    }
}

#[async_trait]
impl DeliveryHandler for RoutingDeliveryHandler {
    async fn deliver(&self, message: &QueuedMessage, body: &[u8]) -> DeliveryOutcome {
        // Classify recipients. A `hold` transport parks the whole queue
        // entry before anything is delivered, so releasing it cannot
        // duplicate deliveries to other recipients.
        enum Dest {
            LocalLmtp(String),
            TransportSmtp(RelayHost, String),
            RemoteMx(String),
            Discard,
        }
        let mut classified: Vec<(String, Dest)> = Vec::new();
        let mut permanent: Vec<String> = Vec::new();
        for rcpt in &message.recipients {
            let domain = rcpt
                .rsplit_once('@')
                .map(|(_, d)| d.to_ascii_lowercase())
                .unwrap_or_default();
            match self.transport_map.lookup(rcpt).await {
                Some(TransportTarget::Hold { reason }) => {
                    return DeliveryOutcome::Held(format!("{rcpt}: {reason}"));
                }
                Some(TransportTarget::Discard) => {
                    info!(recipient = %rcpt, "transport map discards recipient");
                    classified.push((rcpt.clone(), Dest::Discard));
                }
                Some(TransportTarget::Error { code, message: msg }) => {
                    permanent.push(format!("{rcpt}: {code} {msg}"));
                }
                Some(TransportTarget::LocalLmtp(addr)) => {
                    classified.push((rcpt.clone(), Dest::LocalLmtp(addr)));
                }
                Some(TransportTarget::SmtpRelay {
                    host,
                    port,
                    username,
                    password,
                    implicit_tls,
                    tls_level,
                }) => {
                    let auth = match (username, password) {
                        (Some(u), Some(p)) => Some(AuthCredentials {
                            username: u,
                            password: p,
                        }),
                        _ => None,
                    };
                    classified.push((
                        rcpt.clone(),
                        Dest::TransportSmtp(
                            RelayHost {
                                target: MxTarget::new(host, 0, port),
                                auth,
                                implicit_tls,
                                tls_level,
                            },
                            domain,
                        ),
                    ));
                }
                None => {
                    if self.lmtp_client.is_some() && self.is_local_domain(&domain) {
                        let addr = self.lmtp_addr.clone().unwrap_or_default();
                        classified.push((rcpt.clone(), Dest::LocalLmtp(addr)));
                    } else {
                        classified.push((rcpt.clone(), Dest::RemoteMx(domain)));
                    }
                }
            }
        }

        let has_remote = classified
            .iter()
            .any(|(_, d)| matches!(d, Dest::RemoteMx(_) | Dest::TransportSmtp(..)));
        let remote_sender = if has_remote {
            self.remote_sender(message)
        } else {
            message.sender.clone()
        };
        let remote_body = if has_remote {
            self.remote_body(message, body).await
        } else {
            body.to_vec()
        };

        let parse_sender = |sender: &str| -> Result<ReversePath, DeliveryOutcome> {
            if sender.is_empty() {
                Ok(ReversePath::Null)
            } else {
                ReversePath::parse(&format!("<{sender}>")).map_err(|e| {
                    DeliveryOutcome::PermanentFailure(format!("invalid sender: {e}"))
                })
            }
        };
        let local_from = match parse_sender(&message.sender) {
            Ok(p) => p,
            Err(outcome) => return outcome,
        };
        let remote_from = match parse_sender(&remote_sender) {
            Ok(p) => p,
            Err(outcome) => return outcome,
        };

        // Group by destination so each hop gets one SMTP/LMTP session.
        let mut lmtp_groups: HashMap<String, Vec<ForwardPath>> = HashMap::new();
        let mut mx_groups: HashMap<String, Vec<ForwardPath>> = HashMap::new();
        let mut transport_groups: Vec<(RelayHost, String, Vec<ForwardPath>)> = Vec::new();
        for (rcpt, dest) in classified {
            let fp = match ForwardPath::parse(&format!("<{rcpt}>")) {
                Ok(p) => p,
                Err(e) => {
                    return DeliveryOutcome::PermanentFailure(format!(
                        "invalid recipient {rcpt}: {e}"
                    ))
                }
            };
            match dest {
                Dest::Discard => {}
                Dest::LocalLmtp(addr) => lmtp_groups.entry(addr).or_default().push(fp),
                Dest::RemoteMx(domain) => mx_groups.entry(domain).or_default().push(fp),
                Dest::TransportSmtp(relay, domain) => {
                    if let Some((_, _, rcpts)) = transport_groups.iter_mut().find(|(r, d, _)| {
                        r.target == relay.target
                            && r.implicit_tls == relay.implicit_tls
                            && r.tls_level == relay.tls_level
                            && d == &domain
                    }) {
                        rcpts.push(fp);
                    } else {
                        transport_groups.push((relay, domain, vec![fp]));
                    }
                }
            }
        }

        // 1. Local LMTP groups (original envelope/body).
        for (addr, rcpts) in lmtp_groups {
            let Some(lmtp) = &self.lmtp_client else {
                return DeliveryOutcome::PermanentFailure(format!(
                    "transport requires LMTP at {addr} but no [lmtp] client is configured"
                ));
            };
            let outbound = OutboundMessage {
                mail_from: local_from.clone(),
                rcpt_to: rcpts,
                raw_data: body.to_vec(),
            };
            match lmtp.deliver(&addr, &outbound).await {
                Ok(report) if report.all_succeeded() => {}
                Ok(report) => {
                    let failed: Vec<String> = report
                        .statuses
                        .iter()
                        .filter(|s| !s.accepted)
                        .map(|s| format!("{}: {} {}", s.recipient, s.code, s.message))
                        .collect();
                    let any_4xx = report
                        .statuses
                        .iter()
                        .any(|s| !s.accepted && (400..500).contains(&s.code));
                    let summary = failed.join("; ");
                    return if any_4xx {
                        DeliveryOutcome::TransientFailure(summary)
                    } else {
                        DeliveryOutcome::PermanentFailure(summary)
                    };
                }
                Err(ClientError::PermanentRemote { code, message }) => {
                    return DeliveryOutcome::PermanentFailure(format!("{code} {message}"));
                }
                Err(e) => return DeliveryOutcome::TransientFailure(e.to_string()),
            }
        }

        // 2. Transport-map SMTP relays (SRS/ARC forwarding transforms;
        // operator TLS policy map applies unless the transport sets
        // its own level).
        for (relay, domain, rcpts) in transport_groups {
            let policy_level = self.smtp_client.tls_policy_level(&domain).await;
            let client = self.smtp_client.relay_client(&relay, policy_level);
            let outbound = OutboundMessage {
                mail_from: remote_from.clone(),
                rcpt_to: rcpts,
                raw_data: remote_body.clone(),
            };
            let result = if relay.implicit_tls {
                client
                    .deliver_to_target_implicit_tls(&relay.target, &outbound)
                    .await
            } else {
                client.deliver_to_target(&relay.target, &outbound).await
            };
            match result {
                Ok(_) => {}
                Err(ClientError::PermanentRemote { code, message }) => {
                    return DeliveryOutcome::PermanentFailure(format!("{code} {message}"));
                }
                Err(e) => return DeliveryOutcome::TransientFailure(e.to_string()),
            }
        }

        // 3. Direct MX / sender relay / global relay per domain.
        for (domain, rcpts) in mx_groups {
            let outbound = OutboundMessage {
                mail_from: remote_from.clone(),
                rcpt_to: rcpts,
                raw_data: remote_body.clone(),
            };
            match self
                .smtp_client
                .deliver_via_mx(self.mx_resolver.as_ref(), &domain, &outbound)
                .await
            {
                Ok(_) => {}
                Err(ClientError::PermanentRemote { code, message }) => {
                    return DeliveryOutcome::PermanentFailure(format!("{code} {message}"));
                }
                Err(e) => return DeliveryOutcome::TransientFailure(e.to_string()),
            }
        }

        if permanent.is_empty() {
            DeliveryOutcome::Delivered
        } else {
            DeliveryOutcome::PermanentFailure(permanent.join("; "))
        }
    }
}
