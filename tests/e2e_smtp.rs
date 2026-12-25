use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mxwire::auth::{
    compute_cram_md5_digest, verify_dkim, DkimKeyPair, DkimResult, DkimSigner, InMemoryAuthBackend,
    MemoryDnsResolver, RsaDkimKeyPair,
};
use mxwire::client::{
    AuthCredentials, ClientConfigOptions, ClientError, LmtpClient, MxTarget, OutboundMessage,
    QueueDsnBounceHandler, SmtpClient, StaticMxResolver,
};
use mxwire::proto::{ForwardPath, ReversePath};
use mxwire::queue::{
    BounceHandler, DeliveryHandler, DeliveryOutcome, EnqueueRequest, FsQueueStore, QueueScheduler,
    QueueStore, QueuedMessage, RetryPolicy,
};
use mxwire::server::{
    AuthBackendAdapter, EnvelopeContext, ListenerConfig, ListenerMode, MxShieldHttpFilter,
    QueueMailSink, ServerConfig, ServerError, SmtpServer, SpamFilterHook, SpamVerdict,
    VirtualRouter,
};
use mxwire::tls::{build_client_config_with_roots, build_server_config_from_pem, TlsSecurityLevel};
use rustls::RootCertStore;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn make_localhost_tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let server_tls = build_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client_tls = build_client_config_with_roots(roots).unwrap();
    (server_tls, client_tls)
}

#[tokio::test]
async fn e2e_starttls_auth_plain_login_cram_md5_and_queueing() {
    let (server_tls, client_tls) = make_localhost_tls();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let auth_backend = Arc::new(InMemoryAuthBackend::new());
    auth_backend
        .add_user("alice@example.com", "super-secret", true)
        .await
        .unwrap();

    let router = Arc::new(VirtualRouter::new(true));
    router.add_mailbox("bob@example.org").await;

    let server = Arc::new(
        SmtpServer::new(
            ServerConfig {
                hostname: "mx.test.local".to_string(),
                ..ServerConfig::default()
            },
            sink,
        )
        .with_tls(server_tls)
        .with_authenticator(Arc::new(AuthBackendAdapter::new(auth_backend)))
        .with_recipient_validator(router),
    );

    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::StartTls,
            require_auth: true,
            require_tls_for_auth: Some(true),
            proxy_protocol: false,
        },
        shutdown_rx,
    ));

    // 1. Verify AUTH is NOT advertised before STARTTLS, and CRAM-MD5 works after STARTTLS
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("220 "));

        reader
            .get_mut()
            .write_all(b"EHLO client.test\r\n")
            .await
            .unwrap();
        let mut ehlo_lines = Vec::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            ehlo_lines.push(line.clone());
            if line.starts_with("250 ") {
                break;
            }
        }
        assert!(ehlo_lines.iter().any(|l| l.contains("STARTTLS")));
        assert!(
            !ehlo_lines.iter().any(|l| l.contains("AUTH ")),
            "AUTH must not be advertised before STARTTLS on submission port"
        );

        // Upgrade via STARTTLS
        reader.get_mut().write_all(b"STARTTLS\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("220 "));

        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&client_tls));
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls_stream = connector
            .connect(server_name, reader.into_inner())
            .await
            .unwrap();
        let mut tls_reader = BufReader::new(tls_stream);

        // Re-EHLO after STARTTLS
        tls_reader
            .get_mut()
            .write_all(b"EHLO client.test\r\n")
            .await
            .unwrap();
        loop {
            line.clear();
            tls_reader.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }

        // Test AUTH CRAM-MD5
        tls_reader
            .get_mut()
            .write_all(b"AUTH CRAM-MD5\r\n")
            .await
            .unwrap();
        line.clear();
        tls_reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("334 "));
        let challenge_b64 = line[4..].trim();
        let challenge = String::from_utf8(B64.decode(challenge_b64).unwrap()).unwrap();
        let digest = compute_cram_md5_digest(&challenge, "super-secret");
        let resp_b64 = B64.encode(format!("alice@example.com {digest}"));
        tls_reader
            .get_mut()
            .write_all(format!("{resp_b64}\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        tls_reader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("235 "),
            "expected 235 after CRAM-MD5, got {line}"
        );

        tls_reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    }

    // 2. Test SmtpClient with STARTTLS + AUTH PLAIN
    let client = SmtpClient::with_tls_config(
        ClientConfigOptions {
            ehlo_domain: "client.test".to_string(),
            tls_level: TlsSecurityLevel::Verify,
            auth: Some(AuthCredentials {
                username: "alice@example.com".to_string(),
                password: "super-secret".to_string(),
            }),
            ..ClientConfigOptions::default()
        },
        Arc::clone(&client_tls),
    );

    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<alice@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<bob@example.org>").unwrap()],
        raw_data: b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: STARTTLS\r\n\r\nHello secure world!\r\n".to_vec(),
    };

    let target = MxTarget::new("localhost", 10, addr.port());
    let report = client.deliver_to_target(&target, &msg).await.unwrap();
    assert!(report.tls_used);
    assert_eq!(report.response_code, 250);

    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    let body = String::from_utf8(store.read_body(queued[0].id).await.unwrap()).unwrap();
    assert!(body.starts_with("Received: from client.test"));
    assert!(body.contains("ESMTPSA"));
    assert!(body.contains("Hello secure world!"));

    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2e_implicit_tls_smtps_465_submission() {
    let (server_tls, client_tls) = make_localhost_tls();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let auth_backend = Arc::new(InMemoryAuthBackend::new());
    auth_backend
        .add_user("sender@example.com", "pw-465", false)
        .await
        .unwrap();

    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink)
            .with_tls(server_tls)
            .with_authenticator(Arc::new(AuthBackendAdapter::new(auth_backend))),
    );

    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::ImplicitTls,
            require_auth: true,
            require_tls_for_auth: Some(true),
            proxy_protocol: false,
        },
        shutdown_rx,
    ));

    let client = SmtpClient::with_tls_config(
        ClientConfigOptions {
            ehlo_domain: "mua.test".to_string(),
            tls_level: TlsSecurityLevel::Verify,
            auth: Some(AuthCredentials {
                username: "sender@example.com".to_string(),
                password: "pw-465".to_string(),
            }),
            ..ClientConfigOptions::default()
        },
        client_tls,
    );

    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<sender@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<dest@example.org>").unwrap()],
        raw_data: b"Subject: SMTPS 465\r\n\r\nImplicit TLS payload\r\n".to_vec(),
    };

    let report = client
        .deliver_to_target_implicit_tls(&MxTarget::new("localhost", 0, addr.port()), &msg)
        .await
        .unwrap();
    assert!(report.tls_used);
    assert_eq!(report.response_code, 250);
    assert_eq!(store.list().await.unwrap().len(), 1);

    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap().unwrap();
}

struct MockRuleFilter;

#[async_trait]
impl SpamFilterHook for MockRuleFilter {
    async fn inspect(
        &self,
        _ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        let text = String::from_utf8_lossy(raw_message);
        if text.contains("VIAGRA-SPAM") {
            Ok(SpamVerdict::Reject {
                code: 550,
                reason: "Blocked by anti-spam rule".to_string(),
            })
        } else {
            Ok(SpamVerdict::AddHeader {
                name: "X-MxShield-Score".to_string(),
                value: "0.1 (clean)".to_string(),
            })
        }
    }
}

#[tokio::test]
async fn e2e_message_filter_reject_add_header_and_mxshield_http_adapter() {
    // Part A: Reject + AddHeader hook
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink).with_spam_filter(Arc::new(MockRuleFilter)),
    );

    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::Plain,
            require_auth: false,
            require_tls_for_auth: Some(false),
            proxy_protocol: false,
        },
        shutdown_rx,
    ));

    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "sender.test".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap();
    let target = MxTarget::new("127.0.0.1", 10, addr.port());

    let spam_msg = OutboundMessage {
        mail_from: ReversePath::parse("<spammer@evil.test>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<victim@example.org>").unwrap()],
        raw_data: b"Subject: Buy\r\n\r\nVIAGRA-SPAM\r\n".to_vec(),
    };
    let err = client
        .deliver_to_target(&target, &spam_msg)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::PermanentRemote { code: 550, .. }
    ));

    let clean_msg = OutboundMessage {
        mail_from: ReversePath::parse("<friend@good.test>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<victim@example.org>").unwrap()],
        raw_data: b"Subject: Hi\r\n\r\nLegitimate message\r\n".to_vec(),
    };
    client.deliver_to_target(&target, &clean_msg).await.unwrap();
    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    let body = String::from_utf8(store.read_body(queued[0].id).await.unwrap()).unwrap();
    assert!(body.contains("X-MxShield-Score: 0.1 (clean)"));

    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap().unwrap();

    // Part B: Live HTTP test for MxShieldHttpFilter against a minimal local TCP HTTP server
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let mock_http = tokio::spawn(async move {
        let (mut sock, _) = http_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
            .await
            .unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
        // Raw RFC 5322 contract: message body, not JSON; envelope in headers.
        assert!(request.starts_with("post /v1/scan "), "{request}");
        assert!(
            request.contains("content-type: message/rfc822"),
            "{request}"
        );
        assert!(request.contains("ip: 127.0.0.1"), "{request}");
        assert!(request.contains("from: a@b.com"), "{request}");
        assert!(request.contains("rcpt: c@d.com"), "{request}");
        assert!(request.contains("subject: test\r\n\r\nhello"), "{request}");
        assert!(!request.contains("raw_message_base64"), "{request}");
        let json = r#"{"score":9.5,"action":"quarantine","symbols":[],"headers":[["X-MxShield-Score","9.50"]],"quarantine_reason":"suspicious macro","duration_ms":1}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let shield = MxShieldHttpFilter::new(
        &format!("http://{http_addr}"),
        Duration::from_secs(5),
        false,
        None,
    )
    .unwrap();
    let ctx = EnvelopeContext {
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        helo_domain: Some("test".to_string()),
        tls_active: false,
        auth_user: None,
        reverse_path: "a@b.com".to_string(),
        forward_paths: vec!["c@d.com".to_string()],
    };
    let verdict = shield
        .inspect(&ctx, b"Subject: Test\r\n\r\nHello")
        .await
        .unwrap();
    assert_eq!(
        verdict,
        SpamVerdict::Quarantine {
            reason: "suspicious macro".to_string(),
            headers: vec![("X-MxShield-Score".to_string(), "9.50".to_string())]
        }
    );
    mock_http.await.unwrap();
}

#[tokio::test]
async fn e2e_dkim_outbound_signing_ed25519_and_rsa_over_live_smtp() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let server = Arc::new(SmtpServer::new(ServerConfig::default(), sink));

    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::Plain,
            require_auth: false,
            require_tls_for_auth: Some(false),
            proxy_protocol: false,
        },
        shutdown_rx,
    ));

    let dns = MemoryDnsResolver::new();
    let ed_key = DkimKeyPair::generate();
    dns.add_txt("ed1._domainkey.example.com", ed_key.dns_txt_record())
        .await;

    let rsa_key = RsaDkimKeyPair::generate(1024).unwrap();
    dns.add_txt(
        "rsa1._domainkey.example.com",
        rsa_key.dns_txt_record().unwrap(),
    )
    .await;

    let target = MxTarget::new("127.0.0.1", 10, addr.port());
    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<alice@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<bob@example.org>").unwrap()],
        raw_data: b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: Signed\r\n\r\nDKIM body\r\n".to_vec(),
    };

    // Ed25519 signed delivery
    let ed_client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mx.example.com".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap()
    .with_dkim_signer(Arc::new(DkimSigner::new("example.com", "ed1", ed_key)));
    ed_client.deliver_to_target(&target, &msg).await.unwrap();

    // RSA-SHA256 signed delivery
    let rsa_client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mx.example.com".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap()
    .with_dkim_signer(Arc::new(DkimSigner::new("example.com", "rsa1", rsa_key)));
    rsa_client.deliver_to_target(&target, &msg).await.unwrap();

    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 2);

    let mut verified_selectors = Vec::new();
    for item in queued {
        let raw = store.read_body(item.id).await.unwrap();
        match verify_dkim(&dns, &raw).await {
            DkimResult::Pass { domain, selector } => {
                assert_eq!(domain, "example.com");
                verified_selectors.push(selector);
            }
            other => panic!("expected DKIM Pass, got {other:?}"),
        }
    }
    verified_selectors.sort();
    assert_eq!(verified_selectors, vec!["ed1", "rsa1"]);

    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap().unwrap();
}

struct LiveSmtpDeliveryHandler {
    client: SmtpClient,
    resolver: StaticMxResolver,
}

#[async_trait]
impl DeliveryHandler for LiveSmtpDeliveryHandler {
    async fn deliver(&self, message: &QueuedMessage, body: &[u8]) -> DeliveryOutcome {
        let mail_from = if message.sender.is_empty() {
            ReversePath::Null
        } else {
            ReversePath::parse(&format!("<{}>", message.sender)).unwrap()
        };
        let rcpts = message
            .recipients
            .iter()
            .map(|r| ForwardPath::parse(&format!("<{r}>")).unwrap())
            .collect();
        let dom = message.recipients[0].split_once('@').unwrap().1;
        let outbound = OutboundMessage {
            mail_from,
            rcpt_to: rcpts,
            raw_data: body.to_vec(),
        };
        match self
            .client
            .deliver_via_mx(&self.resolver, dom, &outbound)
            .await
        {
            Ok(_) => DeliveryOutcome::Delivered,
            Err(ClientError::PermanentRemote { code, message }) => {
                DeliveryOutcome::PermanentFailure(format!("{code} {message}"))
            }
            Err(e) => DeliveryOutcome::TransientFailure(e.to_string()),
        }
    }
}

#[tokio::test]
async fn e2e_queue_outbound_delivery_and_5xx_dsn_bounce_generation() {
    // Live mock remote SMTP server that accepts good@remote.test and 550-rejects bad@remote.test
    let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_addr = remote_listener.local_addr().unwrap();

    let mock_remote = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = remote_listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 mock.remote.test ESMTP\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            let mut in_data = false;
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        reader
                            .get_mut()
                            .write_all(b"250 2.0.0 OK delivered\r\n")
                            .await
                            .unwrap();
                    }
                    continue;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    reader
                        .get_mut()
                        .write_all(b"250-mock.remote.test\r\n250 8BITMIME\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("MAIL FROM") {
                    reader
                        .get_mut()
                        .write_all(b"250 2.1.0 OK\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("RCPT TO") {
                    if upper.contains("BAD@REMOTE.TEST") {
                        reader
                            .get_mut()
                            .write_all(b"550 5.1.1 User unknown\r\n")
                            .await
                            .unwrap();
                    } else {
                        reader
                            .get_mut()
                            .write_all(b"250 2.1.5 OK\r\n")
                            .await
                            .unwrap();
                    }
                } else if upper.starts_with("DATA") {
                    in_data = true;
                    reader
                        .get_mut()
                        .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("QUIT") {
                    reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                }
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());

    let ok_msg = store
        .enqueue(EnqueueRequest {
            sender: "alice@local.test".to_string(),
            recipients: vec!["good@remote.test".to_string()],
            body: b"Subject: Good\r\n\r\nHello\r\n".to_vec(),
            client_ip: None,
            auth_user: None,
        })
        .await
        .unwrap();

    let bad_msg = store
        .enqueue(EnqueueRequest {
            sender: "alice@local.test".to_string(),
            recipients: vec!["bad@remote.test".to_string()],
            body: b"Subject: Bad\r\n\r\nWill bounce\r\n".to_vec(),
            client_ip: None,
            auth_user: None,
        })
        .await
        .unwrap();

    let mut resolver = StaticMxResolver::new();
    resolver.add_route(
        "remote.test",
        vec![MxTarget::new("127.0.0.1", 10, remote_addr.port())],
    );
    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mx.local.test".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap();

    let handler = Arc::new(LiveSmtpDeliveryHandler { client, resolver });
    let bounce_handler: Arc<dyn BounceHandler> = Arc::new(QueueDsnBounceHandler::new(
        Arc::clone(&store),
        "mx.local.test",
    ));

    let sched = QueueScheduler::new(
        Arc::clone(&store),
        handler,
        RetryPolicy::default(),
        Duration::from_millis(50),
        4,
    )
    .with_bounce_handler(bounce_handler);

    assert_eq!(sched.process_due_once().await.unwrap(), 2);
    // Delivered and bounced messages leave the queue (it must shrink);
    // only the DSN generated for the bounce remains.
    assert!(store.get_metadata(ok_msg.id).await.is_err());
    assert!(store.get_metadata(bad_msg.id).await.is_err());

    // Verify RFC 3464 DSN bounce was enqueued for alice@local.test with null <> sender
    let all = store.list().await.unwrap();
    let dsn = all
        .iter()
        .find(|m| m.sender.is_empty() && m.recipients == vec!["alice@local.test"])
        .expect("DSN bounce message should be enqueued");
    let dsn_raw = String::from_utf8(store.read_body(dsn.id).await.unwrap()).unwrap();
    assert!(dsn_raw.contains("multipart/report; report-type=delivery-status"));
    assert!(dsn_raw.contains("Final-Recipient: rfc822; bad@remote.test"));
    assert!(dsn_raw.contains("550"));

    mock_remote.await.unwrap();
}

#[tokio::test]
async fn e2e_live_lmtp_local_delivery_with_per_recipient_status() {
    let lmtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lmtp_addr = lmtp_listener.local_addr().unwrap();

    let mock_lmtp = tokio::spawn(async move {
        let (stream, _) = lmtp_listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(b"220 dovecrate.local LMTP ready\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        let mut in_data = false;
        let mut rcpts: Vec<String> = Vec::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            if in_data {
                if line == ".\r\n" {
                    in_data = false;
                    // RFC 2033: one status reply per accepted RCPT TO
                    for r in &rcpts {
                        if r.contains("quota@local.test") {
                            reader
                                .get_mut()
                                .write_all(b"552 5.2.2 Mailbox quota exceeded\r\n")
                                .await
                                .unwrap();
                        } else {
                            reader
                                .get_mut()
                                .write_all(b"250 2.1.5 Delivered to INBOX\r\n")
                                .await
                                .unwrap();
                        }
                    }
                }
                continue;
            }
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("LHLO") {
                reader
                    .get_mut()
                    .write_all(b"250-dovecrate.local\r\n250 ENHANCEDSTATUSCODES\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("MAIL FROM") {
                reader
                    .get_mut()
                    .write_all(b"250 2.1.0 OK\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("RCPT TO") {
                rcpts.push(line.to_ascii_lowercase());
                reader
                    .get_mut()
                    .write_all(b"250 2.1.5 OK\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("DATA") {
                in_data = true;
                reader
                    .get_mut()
                    .write_all(b"354 Go ahead\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("QUIT") {
                reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                break;
            }
        }
    });

    let lmtp = LmtpClient::new(
        "mx.local.test",
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<sender@example.com>").unwrap(),
        rcpt_to: vec![
            ForwardPath::parse("<alice@local.test>").unwrap(),
            ForwardPath::parse("<quota@local.test>").unwrap(),
        ],
        raw_data: b"Subject: LMTP\r\n\r\nHello dovecrate!\r\n".to_vec(),
    };

    let report = lmtp.deliver(&lmtp_addr.to_string(), &msg).await.unwrap();
    assert!(!report.all_succeeded());
    assert_eq!(report.statuses.len(), 2);
    assert!(report.statuses[0].accepted);
    assert_eq!(report.statuses[0].code, 250);
    assert!(!report.statuses[1].accepted);
    assert_eq!(report.statuses[1].code, 552);

    mock_lmtp.await.unwrap();
}

async fn read_smtp_reply<S: tokio::io::AsyncRead + Unpin>(reader: &mut BufReader<S>) -> String {
    let mut full = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap();
        if n == 0 {
            break;
        }
        full.push_str(&line);
        let bytes = line.as_bytes();
        if bytes.len() >= 4 && bytes[3] == b' ' {
            break;
        }
    }
    full
}

#[tokio::test]
async fn e2e_chunking_bdat_binary_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let server = Arc::new(SmtpServer::new(ServerConfig::default(), sink));

    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(
                listener,
                ListenerConfig {
                    bind_addr: addr,
                    mode: ListenerMode::Plain,
                    require_auth: false,
                    require_tls_for_auth: Some(false),
                    proxy_protocol: false,
                },
                rx,
            )
            .await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(tcp);
    assert!(read_smtp_reply(&mut reader).await.starts_with("220"));

    reader
        .get_mut()
        .write_all(b"EHLO chunk.test\r\n")
        .await
        .unwrap();
    let ehlo = read_smtp_reply(&mut reader).await;
    assert!(ehlo.contains("CHUNKING"));

    reader
        .get_mut()
        .write_all(b"MAIL FROM:<alice@example.com>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    reader
        .get_mut()
        .write_all(b"RCPT TO:<bob@example.org>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));

    let chunk1 = b"Subject: BDAT\r\n\r\n.dot-preserved\r\n";
    let chunk2 = b"second binary chunk";
    reader
        .get_mut()
        .write_all(format!("BDAT {}\r\n", chunk1.len()).as_bytes())
        .await
        .unwrap();
    reader.get_mut().write_all(chunk1).await.unwrap();
    let r1 = read_smtp_reply(&mut reader).await;
    assert!(r1.starts_with("250"), "unexpected BDAT chunk1 reply: {r1}");

    reader
        .get_mut()
        .write_all(format!("BDAT {} LAST\r\n", chunk2.len()).as_bytes())
        .await
        .unwrap();
    reader.get_mut().write_all(chunk2).await.unwrap();
    let r2 = read_smtp_reply(&mut reader).await;
    assert!(r2.starts_with("250"), "unexpected BDAT LAST reply: {r2}");

    reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut reader).await;

    let items = store.list().await.unwrap();
    assert_eq!(items.len(), 1);
    let body = String::from_utf8(store.read_body(items[0].id).await.unwrap()).unwrap();
    assert!(body.contains("Received:"));
    assert!(body.contains("Message-ID:"));
    assert!(body.contains("Date:"));
    assert!(body.contains(".dot-preserved\r\nsecond binary chunk"));

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn e2e_pipelining_8bitmime_smtputf8_and_size() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let cfg = ServerConfig {
        max_message_size: 2048,
        ..ServerConfig::default()
    };
    let server = Arc::new(SmtpServer::new(cfg, sink));

    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(
                listener,
                ListenerConfig {
                    bind_addr: addr,
                    mode: ListenerMode::Plain,
                    require_auth: false,
                    require_tls_for_auth: Some(false),
                    proxy_protocol: false,
                },
                rx,
            )
            .await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(tcp);
    assert!(read_smtp_reply(&mut reader).await.starts_with("220"));

    reader
        .get_mut()
        .write_all(b"EHLO pipe.test\r\n")
        .await
        .unwrap();
    let ehlo = read_smtp_reply(&mut reader).await;
    assert!(ehlo.contains("PIPELINING"));
    assert!(ehlo.contains("8BITMIME"));
    assert!(ehlo.contains("SMTPUTF8"));
    assert!(ehlo.contains("SIZE 2048"));

    // Oversized MAIL FROM SIZE rejected immediately
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<alice@example.com> SIZE=9999\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("552"));

    // Single pipelined write: MAIL FROM (8BITMIME + SMTPUTF8) + RCPT TO + DATA
    reader
        .get_mut()
        .write_all(
            b"MAIL FROM:<alice@example.com> BODY=8BITMIME SMTPUTF8 SIZE=64\r\nRCPT TO:<bob@example.org>\r\nDATA\r\n",
        )
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("354"));

    reader
        .get_mut()
        .write_all("Subject: বাংলা UTF-8\r\n\r\nহ্যালো মেইলক্স\r\n.\r\nQUIT\r\n".as_bytes())
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("221"));

    let items = store.list().await.unwrap();
    assert_eq!(items.len(), 1);
    let body = String::from_utf8(store.read_body(items[0].id).await.unwrap()).unwrap();
    assert!(body.contains("হ্যালো মেইলক্স"));

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn e2e_xoauth2_and_sender_login_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let auth_backend = Arc::new(InMemoryAuthBackend::new());
    auth_backend
        .add_user("alice@example.com", "pw123", false)
        .await
        .unwrap();
    auth_backend
        .add_oauth_token("alice@example.com", "valid-oauth-tok")
        .await
        .unwrap();

    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink)
            .with_authenticator(Arc::new(AuthBackendAdapter::new(auth_backend)))
            .with_enforce_sender_login_match(true),
    );

    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(
                listener,
                ListenerConfig {
                    bind_addr: addr,
                    mode: ListenerMode::Plain,
                    require_auth: true,
                    require_tls_for_auth: Some(false),
                    proxy_protocol: false,
                },
                rx,
            )
            .await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(tcp);
    assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
    reader
        .get_mut()
        .write_all(b"EHLO oauth.test\r\n")
        .await
        .unwrap();
    let ehlo = read_smtp_reply(&mut reader).await;
    assert!(ehlo.contains("XOAUTH2"));

    // Invalid XOAUTH2 token -> 334 JSON error -> empty line -> 535
    let bad_b64 = B64.encode(b"user=alice@example.com\x01auth=Bearer wrong-tok\x01\x01");
    reader
        .get_mut()
        .write_all(format!("AUTH XOAUTH2 {bad_b64}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("334"));
    reader.get_mut().write_all(b"\r\n").await.unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("535"));

    // Valid XOAUTH2 token -> 235
    let ok_b64 = B64.encode(b"user=alice@example.com\x01auth=Bearer valid-oauth-tok\x01\x01");
    reader
        .get_mut()
        .write_all(format!("AUTH XOAUTH2 {ok_b64}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("235"));

    // Sender-login mismatch rejected with 553
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<spoofed@example.com>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("553"));

    // Owned sender accepted
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<alice@example.com>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));

    reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut reader).await;

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn e2e_postscreen_pregreet_and_greylisting() {
    use mxwire::server::{GreylistConfig, Greylister};

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let gl = Arc::new(Greylister::new(GreylistConfig {
        min_delay: Duration::from_millis(40),
        retry_window: Duration::from_secs(60),
        whitelist_ttl: Duration::from_secs(3600),
    }));

    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink)
            .with_pregreet_delay(Duration::from_millis(60))
            .with_greylister(gl),
    );

    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(
                listener,
                ListenerConfig {
                    bind_addr: addr,
                    mode: ListenerMode::Plain,
                    require_auth: false,
                    require_tls_for_auth: Some(false),
                    proxy_protocol: false,
                },
                rx,
            )
            .await;
    });

    // 1. Pre-greeting talker sends EHLO immediately before 220 -> rejected 550
    let mut bad_tcp = TcpStream::connect(addr).await.unwrap();
    bad_tcp.write_all(b"EHLO spammer.test\r\n").await.unwrap();
    let mut bad_reader = BufReader::new(bad_tcp);
    let pregreet_reply = read_smtp_reply(&mut bad_reader).await;
    assert!(
        pregreet_reply.starts_with("550"),
        "expected 550 pregreet rejection, got: {pregreet_reply}"
    );

    // 2. Polite client waits for 220, hits greylist 451 on first RCPT TO, passes on retry after min_delay
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(tcp);
    assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
    reader
        .get_mut()
        .write_all(b"EHLO polite.test\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<ext@sender.test>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    reader
        .get_mut()
        .write_all(b"RCPT TO:<alice@local.test>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("451"));

    tokio::time::sleep(Duration::from_millis(50)).await;
    reader
        .get_mut()
        .write_all(b"RCPT TO:<alice@local.test>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut reader).await;

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn e2e_milter_v6_addheader_and_reject() {
    use mxwire::server::MilterClient;
    use tokio::io::AsyncReadExt;

    let milter_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let milter_addr = milter_listener.local_addr().unwrap();

    // Mock Milter v6 server handling 2 connections (1st clean -> ADDHEADER+ACCEPT, 2nd spam -> REPLYCODE 550)
    let mock_milter = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = milter_listener.accept().await.unwrap();
            let mut body_acc = Vec::new();
            loop {
                let mut len_buf = [0u8; 4];
                if s.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut pkt = vec![0u8; len];
                s.read_exact(&mut pkt).await.unwrap();
                let cmd = pkt[0];
                let payload = &pkt[1..];
                match cmd {
                    b'O' => {
                        // Echo OPTNEG v6
                        let mut rep = Vec::with_capacity(17);
                        rep.extend_from_slice(&13u32.to_be_bytes());
                        rep.push(b'O');
                        rep.extend_from_slice(&6u32.to_be_bytes());
                        rep.extend_from_slice(&1u32.to_be_bytes());
                        rep.extend_from_slice(&0u32.to_be_bytes());
                        s.write_all(&rep).await.unwrap();
                    }
                    b'B' => {
                        body_acc.extend_from_slice(payload);
                        s.write_all(&[0, 0, 0, 1, b'c']).await.unwrap();
                    }
                    b'E' => {
                        let body_str = String::from_utf8_lossy(&body_acc);
                        if body_str.contains("MILTER-SPAM") {
                            let msg = b"550 5.7.1 Blocked by Milter\0";
                            let l = u32::try_from(msg.len() + 1).unwrap();
                            s.write_all(&l.to_be_bytes()).await.unwrap();
                            s.write_all(b"y").await.unwrap();
                            s.write_all(msg).await.unwrap();
                        } else {
                            let hdr = b"X-Milter-Scanned\0clean\0";
                            let l = u32::try_from(hdr.len() + 1).unwrap();
                            s.write_all(&l.to_be_bytes()).await.unwrap();
                            s.write_all(b"h").await.unwrap();
                            s.write_all(hdr).await.unwrap();
                            s.write_all(&[0, 0, 0, 1, b'a']).await.unwrap();
                        }
                    }
                    b'Q' => break,
                    _ => {
                        s.write_all(&[0, 0, 0, 1, b'c']).await.unwrap();
                    }
                }
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let milter = Arc::new(MilterClient::new(
        milter_addr.to_string(),
        Duration::from_secs(5),
    ));
    let server = Arc::new(SmtpServer::new(ServerConfig::default(), sink).with_spam_filter(milter));

    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(
                listener,
                ListenerConfig {
                    bind_addr: addr,
                    mode: ListenerMode::Plain,
                    require_auth: false,
                    require_tls_for_auth: Some(false),
                    proxy_protocol: false,
                },
                rx,
            )
            .await;
    });

    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "client.test".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap();
    let target = MxTarget::new("127.0.0.1", 10, addr.port());

    // 1. Clean message -> accepted with X-Milter-Scanned: clean
    let clean_msg = OutboundMessage {
        mail_from: ReversePath::parse("<a@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<b@example.org>").unwrap()],
        raw_data: b"Subject: Clean\r\n\r\nHello Milter\r\n".to_vec(),
    };
    client.deliver_to_target(&target, &clean_msg).await.unwrap();

    let items = store.list().await.unwrap();
    assert_eq!(items.len(), 1);
    let saved = String::from_utf8(store.read_body(items[0].id).await.unwrap()).unwrap();
    assert!(saved.contains("X-Milter-Scanned: clean"));

    // 2. Spam message -> rejected 550 by Milter
    let spam_msg = OutboundMessage {
        mail_from: ReversePath::parse("<a@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<b@example.org>").unwrap()],
        raw_data: b"Subject: Bad\r\n\r\nMILTER-SPAM\r\n".to_vec(),
    };
    assert!(client.deliver_to_target(&target, &spam_msg).await.is_err());

    mock_milter.await.unwrap();
    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn e2e_outbound_smtp_connection_pooling() {
    use mxwire::client::SmtpConnectionPool;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let mock_srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(b"220 pool.test ESMTP\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        let mut in_data = false;
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            if in_data {
                if line == ".\r\n" {
                    in_data = false;
                    reader
                        .get_mut()
                        .write_all(b"250 2.0.0 OK\r\n")
                        .await
                        .unwrap();
                }
                continue;
            }
            let up = line.to_ascii_uppercase();
            if up.starts_with("EHLO") {
                reader
                    .get_mut()
                    .write_all(b"250-pool.test\r\n250 PIPELINING\r\n")
                    .await
                    .unwrap();
            } else if up.starts_with("MAIL") || up.starts_with("RCPT") || up.starts_with("RSET") {
                reader
                    .get_mut()
                    .write_all(b"250 2.0.0 OK\r\n")
                    .await
                    .unwrap();
            } else if up.starts_with("DATA") {
                in_data = true;
                reader
                    .get_mut()
                    .write_all(b"354 Go ahead\r\n")
                    .await
                    .unwrap();
            } else if up.starts_with("QUIT") {
                reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                break;
            }
        }
    });

    let pool = Arc::new(SmtpConnectionPool::new(4, Duration::from_secs(60), 10));
    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "sender.test".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap()
    .with_connection_pool(Arc::clone(&pool));

    let target = MxTarget::new("127.0.0.1", 10, addr.port());
    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<a@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<b@example.org>").unwrap()],
        raw_data: b"Subject: Pool\r\n\r\nReused TCP\r\n".to_vec(),
    };

    client.deliver_to_target(&target, &msg).await.unwrap();
    client.deliver_to_target(&target, &msg).await.unwrap();

    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(pool.idle_count(), 1);
    drop(client);
    drop(pool);
    let _ = mock_srv.await;
}

#[tokio::test]
async fn e2e_dsn_full_hdrs_delay_success_and_notify_never() {
    use mxwire::queue::DsnMetadata;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let dsn_handler = QueueDsnBounceHandler::new(Arc::clone(&store), "mx.example.com");

    // 1. RET=FULL + NOTIFY=FAILURE + 550 5.1.1 -> attaches message/rfc822 + Status 5.1.1 + ENVID/ORCPT
    let m_full = store
        .enqueue_with_dsn(
            EnqueueRequest {
                sender: "alice@example.com".to_string(),
                recipients: vec!["bad@remote.org".to_string()],
                body: b"Subject: Full\r\n\r\nSecret full body".to_vec(),
                client_ip: None,
                auth_user: None,
            },
            Some(DsnMetadata {
                envid: Some("env-99".to_string()),
                ret_full: Some(true),
                notify: Some("FAILURE".to_string()),
                orcpt: Some("rfc822;orig@remote.org".to_string()),
            }),
        )
        .await
        .unwrap();
    dsn_handler
        .on_bounce(&m_full, "550 5.1.1 User unknown")
        .await;

    // 2. RET=HDRS + NOTIFY=DELAY,SUCCESS -> delay & success DSNs with text/rfc822-headers
    let m_hdrs = store
        .enqueue_with_dsn(
            EnqueueRequest {
                sender: "bob@example.com".to_string(),
                recipients: vec!["slow@remote.org".to_string()],
                body: b"Subject: HdrsOnly\r\n\r\nShouldNotAppearInHdrsDsn".to_vec(),
                client_ip: None,
                auth_user: None,
            },
            Some(DsnMetadata {
                envid: None,
                ret_full: Some(false),
                notify: Some("DELAY,SUCCESS".to_string()),
                orcpt: None,
            }),
        )
        .await
        .unwrap();
    dsn_handler.on_delay(&m_hdrs, "451 4.4.1 Try again").await;
    dsn_handler.on_delivered(&m_hdrs).await;

    // 3. NOTIFY=NEVER -> no DSN generated on bounce
    let m_never = store
        .enqueue_with_dsn(
            EnqueueRequest {
                sender: "silent@example.com".to_string(),
                recipients: vec!["nobody@remote.org".to_string()],
                body: b"Subject: Never\r\n\r\nBody".to_vec(),
                client_ip: None,
                auth_user: None,
            },
            Some(DsnMetadata {
                envid: None,
                ret_full: None,
                notify: Some("NEVER".to_string()),
                orcpt: None,
            }),
        )
        .await
        .unwrap();
    dsn_handler.on_bounce(&m_never, "550 5.1.1 Rejected").await;

    let all = store.list().await.unwrap();
    let dsns: Vec<_> = all.iter().filter(|m| m.sender.is_empty()).collect();
    assert_eq!(dsns.len(), 3, "expected 3 DSNs (failure, delay, delivered)");

    // Verify RET=FULL failure DSN
    let alice_dsn = dsns
        .iter()
        .find(|m| m.recipients == vec!["alice@example.com"])
        .unwrap();
    let alice_raw = String::from_utf8(store.read_body(alice_dsn.id).await.unwrap()).unwrap();
    assert!(alice_raw.contains("Action: failed"));
    assert!(alice_raw.contains("Status: 5.1.1"));
    assert!(alice_raw.contains("Original-Envelope-Id: env-99"));
    assert!(alice_raw.contains("Original-Recipient: rfc822;orig@remote.org"));
    assert!(alice_raw.contains("Content-Type: message/rfc822"));
    assert!(alice_raw.contains("Secret full body"));

    // Verify RET=HDRS delay & delivered DSNs
    let mut bob_dsns = Vec::new();
    for m in dsns
        .iter()
        .filter(|m| m.recipients == vec!["bob@example.com"])
    {
        bob_dsns.push(String::from_utf8(store.read_body(m.id).await.unwrap()).unwrap());
    }
    assert_eq!(bob_dsns.len(), 2);
    assert!(bob_dsns
        .iter()
        .any(|s| s.contains("Action: delayed") && s.contains("Status: 4.4.1")));
    assert!(bob_dsns
        .iter()
        .any(|s| s.contains("Action: delivered") && s.contains("Status: 2.0.0")));
    for s in &bob_dsns {
        assert!(s.contains("Content-Type: text/rfc822-headers"));
        assert!(!s.contains("ShouldNotAppearInHdrsDsn"));
    }

    // Verify NOTIFY=NEVER produced no DSN
    assert!(!dsns
        .iter()
        .any(|m| m.recipients == vec!["silent@example.com"]));
}

#[tokio::test]
async fn e2e_oversize_data_without_size_gets_552_and_connection_survives() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let cfg = ServerConfig {
        max_message_size: 2048,
        ..ServerConfig::default()
    };
    let server = Arc::new(SmtpServer::new(cfg, sink));
    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(
                listener,
                ListenerConfig {
                    bind_addr: addr,
                    mode: ListenerMode::Plain,
                    require_auth: false,
                    require_tls_for_auth: Some(false),
                    proxy_protocol: false,
                },
                rx,
            )
            .await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(tcp);
    assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
    reader
        .get_mut()
        .write_all(b"EHLO big.test\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));

    // 1) Oversize DATA, CRLF, no SIZE declared -> 552 after the dot.
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<alice@example.com>\r\nRCPT TO:<bob@example.org>\r\nDATA\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("354"));
    let mut payload = b"Subject: big\r\n\r\n".to_vec();
    payload.extend(std::iter::repeat_n(b'A', 5000));
    payload.extend_from_slice(b"\r\n.\r\n");
    reader.get_mut().write_all(&payload).await.unwrap();
    let reply = read_smtp_reply(&mut reader).await;
    assert!(reply.starts_with("552"), "oversize DATA reply: {reply}");

    // 2) Oversize DATA with bare-LF lines (the live bug: connection was
    // dropped mid-DATA with no SMTP error) -> still a clean 552.
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<alice@example.com>\r\nRCPT TO:<bob@example.org>\r\nDATA\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("354"));
    let mut payload = b"Subject: big\n\n".to_vec();
    for _ in 0..100 {
        payload.extend(std::iter::repeat_n(b'B', 76));
        payload.push(b'\n');
    }
    payload.extend_from_slice(b".\n");
    reader.get_mut().write_all(&payload).await.unwrap();
    let reply = read_smtp_reply(&mut reader).await;
    assert!(reply.starts_with("552"), "oversize LF DATA reply: {reply}");

    // 3) Small bare-LF DATA -> clean 550, connection still usable.
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<alice@example.com>\r\nRCPT TO:<bob@example.org>\r\nDATA\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("354"));
    reader
        .get_mut()
        .write_all(b"Subject: lf\n\nhello\n.\n")
        .await
        .unwrap();
    let reply = read_smtp_reply(&mut reader).await;
    assert!(reply.starts_with("550"), "bare LF DATA reply: {reply}");

    // 4) Oversize BDAT chunk actually sent -> drained, 552, usable.
    reader
        .get_mut()
        .write_all(
            b"MAIL FROM:<alice@example.com>\r\nRCPT TO:<bob@example.org>\r\nBDAT 5000 LAST\r\n",
        )
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    reader.get_mut().write_all(&vec![b'C'; 5000]).await.unwrap();
    let reply = read_smtp_reply(&mut reader).await;
    assert!(reply.starts_with("552"), "oversize BDAT reply: {reply}");

    reader.get_mut().write_all(b"NOOP\r\n").await.unwrap();
    assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut reader).await;
    assert_eq!(store.list().await.unwrap().len(), 0);

    let _ = tx.send(true);
    let _ = srv.await;
}
