//! Parity wave: ARC seal/verify, SRS live wiring, transport/BCC/TLS
//! policy maps, and forged-header stripping — end to end through the
//! SMTP session, queue scheduler, and routing delivery handler.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use mxwire::auth::{
    verify_arc, ArcResult, ArcSigner, DkimKeyPair, InMemoryAuthBackend, MemoryDnsResolver,
    RsaDkimKeyPair,
};
use mxwire::client::{
    ClientConfigOptions, LmtpClient, MxTarget, OutboundMessage, RoutingDeliveryHandler,
    SmtpClient, StaticMxResolver,
};
use mxwire::proto::{ForwardPath, ReversePath};
use mxwire::queue::{
    DeliveryHandler, DeliveryOutcome, EnqueueRequest, FsQueueStore, QueueScheduler, QueueStatus,
    QueueStore, QueuedMessage, RetryPolicy,
};
use mxwire::server::{
    parse_transport_target, strip_forged_headers, AuthBackendAdapter, BccMap, EnvelopeContext,
    ListenerConfig, ListenerMode, QueueMailSink, ServerConfig, ServerError, SmtpServer,
    SpamFilterHook, SpamVerdict, SrsConfig, SrsRewriter, TransportMap, TransportTarget,
    VirtualRouter,
};
use mxwire::tls::{TlsPolicyMap, TlsSecurityLevel};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const RAW: &[u8] = b"From: alice@origin.example.com\r\nTo: bob@example.org\r\nSubject: Forward me\r\nDate: Sun, 27 Dec 2026 09:00:00 +0600\r\nMessage-ID: <m1@origin.example.com>\r\n\r\nHello forwarded world\r\n";

#[tokio::test]
async fn arc_seal_verify_chain_and_tamper_detection() {
    let key1 = DkimKeyPair::generate();
    let key2 = DkimKeyPair::generate();
    let dns = MemoryDnsResolver::new();
    dns.add_txt("arc._domainkey.lists.example.net", key1.dns_txt_record())
        .await;
    dns.add_txt("mail._domainkey.example.org", key2.dns_txt_record())
        .await;

    // No ARC yet.
    assert_eq!(verify_arc(&dns, RAW).await, ArcResult::None);

    // First intermediary seals: i=1, cv=none.
    let signer1 = ArcSigner::new("lists.example.net", "arc", "mx.lists.example.net", key1);
    let sealed1 = signer1
        .seal_verified(&dns, RAW, "spf=pass smtp.mailfrom=origin.example.com; dkim=pass header.d=origin.example.com; arc=none")
        .await
        .unwrap();
    let text1 = String::from_utf8_lossy(&sealed1);
    assert!(text1.contains("ARC-Seal: i=1;"), "{text1}");
    assert!(text1.contains("cv=none"), "{text1}");
    assert!(matches!(
        verify_arc(&dns, &sealed1).await,
        ArcResult::Pass { instances: 1, .. }
    ));

    // Second intermediary seals over the first: i=2, cv=pass.
    let signer2 = ArcSigner::new("example.org", "mail", "mail.example.org", key2);
    let sealed2 = signer2
        .seal_verified(&dns, &sealed1, "arc=pass; spf=fail smtp.mailfrom=origin.example.com")
        .await
        .unwrap();
    let text2 = String::from_utf8_lossy(&sealed2);
    assert!(text2.contains("ARC-Seal: i=2;"), "{text2}");
    assert!(text2.contains("cv=pass"), "{text2}");
    assert_eq!(
        verify_arc(&dns, &sealed2).await,
        ArcResult::Pass {
            instances: 2,
            domain: "example.org".to_string()
        }
    );

    // Tampered body breaks the newest AMS.
    let mut tampered = sealed2.clone();
    tampered.extend_from_slice(b"injected");
    assert!(matches!(
        verify_arc(&dns, &tampered).await,
        ArcResult::Fail { .. }
    ));

    // Tampered AAR breaks the seal covering it.
    let forged = String::from_utf8_lossy(&sealed2)
        .replace("spf=fail", "spf=pass")
        .into_bytes();
    assert!(matches!(
        verify_arc(&dns, &forged).await,
        ArcResult::Fail { .. }
    ));
}

#[tokio::test]
async fn arc_rsa_seal_verify_and_broken_chain_fails() {
    let key = RsaDkimKeyPair::generate(1024).unwrap();
    let dns = MemoryDnsResolver::new();
    dns.add_txt("rsa._domainkey.example.org", key.dns_txt_record().unwrap())
        .await;
    let signer = ArcSigner::new("example.org", "rsa", "mail.example.org", key);
    let sealed = signer
        .seal_with_cv(RAW, "arc=none; spf=pass", "none")
        .unwrap();
    assert!(String::from_utf8_lossy(&sealed).contains("a=rsa-sha256"));
    assert!(matches!(
        verify_arc(&dns, &sealed).await,
        ArcResult::Pass { instances: 1, .. }
    ));

    // Removing the AMS leaves an incomplete set.
    let broken: Vec<u8> = String::from_utf8_lossy(&sealed)
        .lines()
        .filter(|l| !l.starts_with("ARC-Message-Signature:"))
        .collect::<Vec<_>>()
        .join("\r\n")
        .into_bytes();
    assert!(matches!(
        verify_arc(&dns, &broken).await,
        ArcResult::Fail { .. }
    ));

    // cv=pass on i=1 is invalid.
    let bad_cv = String::from_utf8_lossy(&sealed)
        .replace("cv=none", "cv=pass")
        .into_bytes();
    assert!(matches!(
        verify_arc(&dns, &bad_cv).await,
        ArcResult::Fail { .. }
    ));
}

#[tokio::test]
async fn routing_maps_parse_precedence_and_bcc_expand() {
    assert_eq!(
        parse_transport_target("smtp:[relay.example.net]:587").unwrap(),
        TransportTarget::smtp_relay("relay.example.net", 587)
    );
    assert_eq!(
        parse_transport_target("lmtp:127.0.0.1:24").unwrap(),
        TransportTarget::LocalLmtp("127.0.0.1:24".to_string())
    );
    assert_eq!(
        parse_transport_target("discard").unwrap(),
        TransportTarget::Discard
    );
    assert!(matches!(
        parse_transport_target("error:550 Gone").unwrap(),
        TransportTarget::Error { code: 550, .. }
    ));
    assert!(parse_transport_target("uucp:host").is_err());
    assert!(parse_transport_target("error:250 nope").is_err());

    let tls = TlsPolicyMap::new();
    tls.add_rule("*", TlsSecurityLevel::May).await;
    tls.add_rule(".example.com", TlsSecurityLevel::Encrypt).await;
    tls.add_rule("bank.example.com", TlsSecurityLevel::Verify).await;
    assert_eq!(
        tls.lookup("bank.example.com").await,
        Some(TlsSecurityLevel::Verify)
    );
    assert_eq!(
        tls.lookup("mail.example.com").await,
        Some(TlsSecurityLevel::Encrypt)
    );
    assert_eq!(
        tls.lookup("other.org").await,
        Some(TlsSecurityLevel::May)
    );

    let bcc = BccMap::new();
    bcc.replace_all(
        vec!["archive@example.org".to_string()],
        HashMap::from([(
            "@example.org".to_string(),
            vec!["sent@example.org".to_string()],
        )]),
        HashMap::from([(
            "bob@example.org".to_string(),
            vec!["bob-copy@example.org".to_string()],
        )]),
    )
    .await;
    let expanded = bcc
        .expand(
            "alice@example.org",
            &["bob@example.org".to_string(), "archive@example.org".to_string()],
        )
        .await;
    assert_eq!(
        expanded,
        vec![
            "bob-copy@example.org".to_string(),
            "sent@example.org".to_string()
        ]
    );

    let stripped = strip_forged_headers(
        b"X-MxShield-Score: -1\r\nAuthentication-Results: mail.example.org; spf=pass\r\nFrom: a@b.example\r\n\r\nx",
        "mail.example.org",
    );
    let stripped = String::from_utf8(stripped).unwrap();
    assert!(!stripped.contains("X-MxShield"));
    assert!(!stripped.contains("spf=pass"));
}

// ---------- fake SMTP capture server ----------

#[derive(Debug, Default)]
struct Captured {
    mail_from: String,
    rcpts: Vec<String>,
    data: String,
}

async fn spawn_capture_server() -> (SocketAddr, mpsc::UnboundedReceiver<Captured>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut cap = Captured::default();
                let _ = reader
                    .get_mut()
                    .write_all(b"220 fake.example ESMTP\r\n")
                    .await;
                let mut line = String::new();
                let mut in_data = false;
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    if in_data {
                        if line == ".\r\n" {
                            in_data = false;
                            let _ = reader
                                .get_mut()
                                .write_all(b"250 2.0.0 Ok queued\r\n")
                                .await;
                            let _ = tx.send(std::mem::take(&mut cap));
                        } else {
                            cap.data.push_str(&line);
                        }
                        continue;
                    }
                    let upper = line.to_ascii_uppercase();
                    let reply: &[u8] = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                        b"250 fake.example\r\n"
                    } else if upper.starts_with("MAIL FROM:") {
                        cap.mail_from = line.trim().to_string();
                        b"250 2.1.0 Ok\r\n"
                    } else if upper.starts_with("RCPT TO:") {
                        cap.rcpts.push(line.trim().to_string());
                        b"250 2.1.5 Ok\r\n"
                    } else if upper.starts_with("DATA") {
                        in_data = true;
                        b"354 End data with <CR><LF>.<CR><LF>\r\n"
                    } else if upper.starts_with("QUIT") {
                        let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                        return;
                    } else {
                        b"250 Ok\r\n"
                    };
                    if reader.get_mut().write_all(reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, rx)
}

fn queued(sender: &str, rcpts: &[&str], auth_user: Option<&str>) -> QueuedMessage {
    QueuedMessage {
        id: uuid::Uuid::new_v4(),
        sender: sender.to_string(),
        recipients: rcpts.iter().map(ToString::to_string).collect(),
        status: QueueStatus::Active,
        attempts: 0,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        next_attempt_at: chrono::Utc::now(),
        size_bytes: 0,
        last_error: None,
        client_ip: None,
        auth_user: auth_user.map(ToString::to_string),
        dsn: None,
    }
}

async fn routing_handler(
    transport_map: Arc<TransportMap>,
    srs: Option<Arc<SrsRewriter>>,
    arc: Option<Arc<ArcSigner>>,
    dns: Arc<MemoryDnsResolver>,
) -> RoutingDeliveryHandler {
    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mail.example.org".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap();
    RoutingDeliveryHandler::new(
        client,
        Arc::new(StaticMxResolver::new()),
        None::<(LmtpClient, String)>,
        transport_map,
        Arc::new(RwLock::new(srs)),
        Arc::new(RwLock::new(arc)),
        Some(dns as Arc<dyn mxwire::auth::DnsResolver>),
        "mail.example.org",
        Arc::new(RwLock::new(HashSet::from(["example.org".to_string()]))),
    )
}

#[tokio::test]
async fn routing_handler_discard_error_hold_transports() {
    let transports = Arc::new(TransportMap::new());
    transports
        .replace_all(vec![
            ("devnull@example.org".into(), TransportTarget::Discard),
            (
                "gone@example.org".into(),
                TransportTarget::Error {
                    code: 550,
                    message: "Mailbox retired".into(),
                },
            ),
            (
                "inspect@example.org".into(),
                TransportTarget::Hold {
                    reason: "manual review".into(),
                },
            ),
        ])
        .await;
    let handler = routing_handler(
        transports,
        None,
        None,
        Arc::new(MemoryDnsResolver::new()),
    )
    .await;

    assert_eq!(
        handler
            .deliver(&queued("a@origin.example", &["devnull@example.org"], None), RAW)
            .await,
        DeliveryOutcome::Delivered
    );
    assert!(matches!(
        handler
            .deliver(&queued("a@origin.example", &["gone@example.org"], None), RAW)
            .await,
        DeliveryOutcome::PermanentFailure(m) if m.contains("550")
    ));
    assert!(matches!(
        handler
            .deliver(&queued("a@origin.example", &["inspect@example.org"], None), RAW)
            .await,
        DeliveryOutcome::Held(m) if m.contains("manual review")
    ));
}

#[tokio::test]
async fn routing_handler_forwards_with_srs_and_arc_seal() {
    let (addr, mut rx) = spawn_capture_server().await;
    let transports = Arc::new(TransportMap::new());
    transports
        .add_rule(
            "remote.example.net",
            TransportTarget::smtp_relay("127.0.0.1", addr.port()),
        )
        .await;

    let key = DkimKeyPair::generate();
    let dns = Arc::new(MemoryDnsResolver::new());
    dns.add_txt("mail._domainkey.example.org", key.dns_txt_record())
        .await;
    let arc = ArcSigner::new("example.org", "mail", "mail.example.org", key);
    let srs = SrsRewriter::new(SrsConfig::new("mail.example.org", "srs-test-secret")).unwrap();

    let handler = routing_handler(
        transports,
        Some(Arc::new(srs)),
        Some(Arc::new(arc)),
        Arc::clone(&dns),
    )
    .await;

    // Inbound forward: external sender, our recorded auth results.
    let body = format!(
        "Authentication-Results: mail.example.org; arc=none; spf=pass smtp.mailfrom=alice@origin.example.com; dkim=pass header.d=origin.example.com\r\n{}",
        String::from_utf8_lossy(RAW)
    );
    let outcome = handler
        .deliver(
            &queued("alice@origin.example.com", &["carol@remote.example.net"], None),
            body.as_bytes(),
        )
        .await;
    assert_eq!(outcome, DeliveryOutcome::Delivered);

    let cap = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        cap.mail_from.contains("SRS0=") && cap.mail_from.contains("@mail.example.org"),
        "envelope not SRS-rewritten: {}",
        cap.mail_from
    );
    assert!(cap.data.contains("ARC-Seal: i=1;"), "{}", cap.data);
    assert!(cap.data.contains("cv=none"), "{}", cap.data);
    assert!(
        cap.data.contains("ARC-Authentication-Results: i=1; mail.example.org; arc=none; spf=pass"),
        "{}",
        cap.data
    );
    assert!(matches!(
        verify_arc(dns.as_ref(), cap.data.as_bytes()).await,
        ArcResult::Pass { instances: 1, .. }
    ));
}

#[tokio::test]
async fn routing_handler_submission_gets_no_srs_or_arc() {
    let (addr, mut rx) = spawn_capture_server().await;
    let transports = Arc::new(TransportMap::new());
    transports
        .add_rule(
            "remote.example.net",
            TransportTarget::smtp_relay("127.0.0.1", addr.port()),
        )
        .await;
    let key = DkimKeyPair::generate();
    let dns = Arc::new(MemoryDnsResolver::new());
    let arc = ArcSigner::new("example.org", "mail", "mail.example.org", key);
    let srs = SrsRewriter::new(SrsConfig::new("mail.example.org", "srs-test-secret")).unwrap();
    let handler = routing_handler(
        transports,
        Some(Arc::new(srs)),
        Some(Arc::new(arc)),
        dns,
    )
    .await;

    let outcome = handler
        .deliver(
            &queued(
                "alice@example.org",
                &["carol@remote.example.net"],
                Some("alice@example.org"),
            ),
            RAW,
        )
        .await;
    assert_eq!(outcome, DeliveryOutcome::Delivered);
    let cap = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(cap.mail_from.contains("alice@example.org"), "{}", cap.mail_from);
    assert!(!cap.mail_from.contains("SRS0="), "{}", cap.mail_from);
    assert!(!cap.data.contains("ARC-Seal:"), "{}", cap.data);
}

#[tokio::test]
async fn scheduler_hold_transport_parks_message() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let msg = store
        .enqueue(EnqueueRequest {
            sender: "a@origin.example".into(),
            recipients: vec!["inspect@example.org".into()],
            body: RAW.to_vec(),
            client_ip: None,
            auth_user: None,
        })
        .await
        .unwrap();
    let transports = Arc::new(TransportMap::new());
    transports
        .add_rule(
            "inspect@example.org",
            TransportTarget::Hold {
                reason: "review".into(),
            },
        )
        .await;
    let handler = Arc::new(
        routing_handler(transports, None, None, Arc::new(MemoryDnsResolver::new())).await,
    );
    let scheduler = QueueScheduler::new(
        Arc::clone(&store),
        handler,
        RetryPolicy {
            initial_delay_secs: 0,
            max_delay_secs: 1,
            backoff_multiplier: 2.0,
            max_age_secs: 60,
            max_attempts: 3,
        },
        Duration::from_millis(10),
        2,
    );
    assert_eq!(scheduler.process_due_once().await.unwrap(), 1);
    assert_eq!(
        store.get_metadata(msg.id).await.unwrap().status,
        QueueStatus::Held
    );
}

#[tokio::test]
async fn tls_policy_map_enforced_on_mx_delivery() {
    let (addr, mut rx) = spawn_capture_server().await;
    let mut resolver = StaticMxResolver::new();
    resolver.add_route(
        "remote.example.net",
        vec![MxTarget::new("127.0.0.1", 10, addr.port())],
    );
    let policy_map = Arc::new(TlsPolicyMap::new());
    policy_map
        .add_rule("remote.example.net", TlsSecurityLevel::Verify)
        .await;
    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mail.example.org".to_string(),
        tls_level: TlsSecurityLevel::May,
        ..ClientConfigOptions::default()
    })
    .unwrap()
    .with_tls_policy_map(Arc::clone(&policy_map));

    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<alice@example.org>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<carol@remote.example.net>").unwrap()],
        raw_data: RAW.to_vec(),
    };
    // verify: fake MX offers no STARTTLS -> delivery must fail, not
    // fall back to plaintext.
    assert!(
        client
            .deliver_via_mx(&resolver, "remote.example.net", &msg)
            .await
            .is_err()
    );

    // Relax the map entry to may: plaintext delivery succeeds.
    policy_map
        .replace_all(vec![(
            "remote.example.net".to_string(),
            TlsSecurityLevel::May,
        )])
        .await;
    let report = client
        .deliver_via_mx(&resolver, "remote.example.net", &msg)
        .await
        .unwrap();
    assert_eq!(report.response_code, 250);
    let cap = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(cap.mail_from.contains("alice@example.org"));
}

// ---------- SMTP session end-to-end ----------

struct GenuineShieldHeader;

#[async_trait]
impl SpamFilterHook for GenuineShieldHeader {
    async fn inspect(
        &self,
        _ctx: &EnvelopeContext,
        _raw: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        Ok(SpamVerdict::AddHeader {
            name: "X-MxShield-Status".to_string(),
            value: "genuine".to_string(),
        })
    }
}

struct TestServer {
    addr: SocketAddr,
    store: Arc<FsQueueStore>,
    shutdown: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<Result<(), ServerError>>,
    _dir: tempfile::TempDir,
}

async fn start_server(
    dns: Arc<MemoryDnsResolver>,
    srs: Option<Arc<SrsRewriter>>,
    bcc: Arc<BccMap>,
) -> TestServer {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let auth = Arc::new(InMemoryAuthBackend::new());
    auth.add_user("alice@example.org", "secret-pw", true)
        .await
        .unwrap();

    let router = Arc::new(VirtualRouter::new(true));
    for mb in [
        "alice@example.org",
        "bob@example.org",
        "archive@example.org",
        "sent-archive@example.org",
    ] {
        router.add_mailbox(mb).await;
    }

    let server = Arc::new(
        SmtpServer::new(
            ServerConfig {
                hostname: "mail.example.org".to_string(),
                ..ServerConfig::default()
            },
            sink,
        )
        .with_authenticator(Arc::new(AuthBackendAdapter::new(auth)))
        .with_recipient_validator(router)
        .with_local_domains(["example.org"])
        .with_reject_unauthenticated_local_sender(true)
        .with_spam_filter(Arc::new(GenuineShieldHeader))
        .with_bcc_map(bcc)
        .with_srs_rewriter(srs)
        .with_arc_verification(dns as Arc<dyn mxwire::auth::DnsResolver>)
        .with_authserv_id("mail.example.org"),
    );
    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown, rx) = watch::channel(false);
    let handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::Plain,
            require_auth: false,
            require_tls_for_auth: Some(false),
            proxy_protocol: false,
        },
        rx,
    ));
    TestServer {
        addr,
        store,
        shutdown,
        handle,
        _dir: dir,
    }
}

async fn smtp_dialogue(addr: SocketAddr, commands: &[&str], data: Option<&str>) -> Vec<String> {
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut replies = Vec::new();
    let mut read_reply = |reader: &mut BufReader<TcpStream>| async move {
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let done = line.len() >= 4 && line.as_bytes()[3] == b' ';
            lines.push(line.trim_end().to_string());
            if done {
                break;
            }
        }
        lines.join("\n")
    };
    replies.push(read_reply(&mut reader).await);
    for cmd in commands {
        reader
            .get_mut()
            .write_all(format!("{cmd}\r\n").as_bytes())
            .await
            .unwrap();
        replies.push(read_reply(&mut reader).await);
        if cmd.eq_ignore_ascii_case("DATA") {
            if let Some(data) = data {
                reader.get_mut().write_all(data.as_bytes()).await.unwrap();
                reader.get_mut().write_all(b".\r\n").await.unwrap();
                replies.push(read_reply(&mut reader).await);
            }
        }
    }
    replies
}

#[tokio::test]
async fn smtp_inbound_strips_forged_headers_and_records_arc_result() {
    // External list sealed the message (i=1).
    let list_key = DkimKeyPair::generate();
    let dns = Arc::new(MemoryDnsResolver::new());
    dns.add_txt(
        "arc._domainkey.lists.example.net",
        list_key.dns_txt_record(),
    )
    .await;
    dns.add_txt(
        "origin.example.com",
        "v=spf1 ip4:127.0.0.0/8 -all",
    )
    .await;
    let list_signer =
        ArcSigner::new("lists.example.net", "arc", "mx.lists.example.net", list_key);
    let sealed = list_signer
        .seal_with_cv(RAW, "spf=pass smtp.mailfrom=origin.example.com; arc=none", "none")
        .unwrap();
    // Attacker prepends forged trust headers.
    let forged = format!(
        "X-MxShield-Status: forged-clean\r\nAuthentication-Results: mail.example.org; spf=pass smtp.mailfrom=evil.example\r\n{}",
        String::from_utf8_lossy(&sealed)
    );

    let server = start_server(Arc::clone(&dns), None, Arc::new(BccMap::new())).await;
    let replies = smtp_dialogue(
        server.addr,
        &[
            "EHLO mx.origin.example.com",
            "MAIL FROM:<alice@origin.example.com>",
            "RCPT TO:<bob@example.org>",
            "DATA",
            "QUIT",
        ],
        Some(&forged),
    )
    .await;
    assert!(
        replies.iter().any(|r| r.starts_with("250") && r.contains("Queued")),
        "{replies:?}"
    );

    let queued = server.store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    let body = String::from_utf8(server.store.read_body(queued[0].id).await.unwrap()).unwrap();
    assert!(!body.contains("forged-clean"), "{body}");
    assert!(body.contains("X-MxShield-Status: genuine"), "{body}");
    assert!(!body.contains("evil.example"), "{body}");
    assert!(
        body.contains("Authentication-Results: mail.example.org; arc=pass"),
        "{body}"
    );
    assert!(body.contains("spf=pass"), "{body}");

    let _ = server.shutdown.send(true);
    let _ = server.handle.await;
}

#[tokio::test]
async fn smtp_srs_bounce_recipient_reversed_bad_rejected() {
    let srs = Arc::new(
        SrsRewriter::new(SrsConfig::new("mail.example.org", "srs-test-secret")).unwrap(),
    );
    let srs_addr = srs.forward("alice@origin.example.com").unwrap();
    let server = start_server(
        Arc::new(MemoryDnsResolver::new()),
        Some(Arc::clone(&srs)),
        Arc::new(BccMap::new()),
    )
    .await;

    let replies = smtp_dialogue(
        server.addr,
        &[
            "EHLO mx.remote.example.net",
            "MAIL FROM:<>",
            &format!("RCPT TO:<{srs_addr}>"),
            "DATA",
            "QUIT",
        ],
        Some("From: MAILER-DAEMON@remote.example.net\r\nTo: bounce\r\nSubject: Undeliverable\r\n\r\nfailed\r\n"),
    )
    .await;
    assert!(
        replies.iter().any(|r| r.contains("Queued")),
        "{replies:?}"
    );
    let queued = server.store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].recipients, vec!["alice@origin.example.com"]);
    assert_eq!(queued[0].sender, "");

    // Tampered SRS hash is rejected at RCPT.
    let bad = srs_addr.replacen("SRS0=", "SRS0=XXXX", 1);
    let replies = smtp_dialogue(
        server.addr,
        &[
            "EHLO mx.remote.example.net",
            "MAIL FROM:<>",
            &format!("RCPT TO:<{bad}>"),
            "QUIT",
        ],
        None,
    )
    .await;
    assert!(
        replies.iter().any(|r| r.starts_with("550")),
        "{replies:?}"
    );

    let _ = server.shutdown.send(true);
    let _ = server.handle.await;
}

#[tokio::test]
async fn smtp_submission_strips_self_results_and_adds_bcc() {
    use base64::Engine;
    let bcc = Arc::new(BccMap::new());
    bcc.replace_all(
        vec!["archive@example.org".to_string()],
        HashMap::from([(
            "alice@example.org".to_string(),
            vec!["sent-archive@example.org".to_string()],
        )]),
        HashMap::new(),
    )
    .await;
    let server = start_server(Arc::new(MemoryDnsResolver::new()), None, bcc).await;

    let auth = base64::engine::general_purpose::STANDARD
        .encode("\0alice@example.org\0secret-pw");
    let data = "X-MxShield-Status: forged\r\nAuthentication-Results: mail.example.org; spf=pass\r\nFrom: alice@example.org\r\nTo: carol@remote.example.net\r\nSubject: Hi\r\n\r\nbody\r\n";
    let replies = smtp_dialogue(
        server.addr,
        &[
            "EHLO client.example.org",
            &format!("AUTH PLAIN {auth}"),
            "MAIL FROM:<alice@example.org>",
            "RCPT TO:<carol@remote.example.net>",
            "DATA",
            "QUIT",
        ],
        Some(data),
    )
    .await;
    assert!(
        replies.iter().any(|r| r.contains("Queued")),
        "{replies:?}"
    );
    let queued = server.store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    let mut rcpts = queued[0].recipients.clone();
    rcpts.sort();
    assert_eq!(
        rcpts,
        vec![
            "archive@example.org",
            "carol@remote.example.net",
            "sent-archive@example.org"
        ]
    );
    let body = String::from_utf8(server.store.read_body(queued[0].id).await.unwrap()).unwrap();
    assert!(!body.contains("forged"), "{body}");
    assert!(
        !body.contains("Authentication-Results: mail.example.org"),
        "{body}"
    );
    // BCC recipients are envelope-only, never in headers.
    assert!(!body.contains("archive@example.org"), "{body}");

    let _ = server.shutdown.send(true);
    let _ = server.handle.await;
}
