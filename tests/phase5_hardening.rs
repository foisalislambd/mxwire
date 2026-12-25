use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mxwire::auth::InMemoryAuthBackend;
use mxwire::queue::{FsQueueStore, QueueStore};
use mxwire::server::{
    AuthBackendAdapter, BareNewlinePolicy, ConnectionGuard, ConnectionGuardConfig,
    ConnectionLimits, ListenerConfig, ListenerMode, ObservabilityServer, QueueMailSink,
    ServerConfig, SmtpServer,
};
use mxwire::tls::build_server_config_from_pem;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;

async fn read_smtp_reply(reader: &mut BufReader<TcpStream>) -> String {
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

async fn spawn_plain_server(
    server: Arc<SmtpServer>,
    require_auth: bool,
) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let lcfg = ListenerConfig {
        bind_addr: addr,
        mode: ListenerMode::Plain,
        require_auth,
        require_tls_for_auth: Some(false),
        proxy_protocol: false,
    };
    let handle = tokio::spawn(async move {
        let _ = server.serve(listener, lcfg, rx).await;
    });
    (addr, tx, handle)
}

#[tokio::test]
async fn e2e_smtp_smuggling_rejects_bare_lf_cr_and_allows_valid_crlf() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    // Default BareNewlinePolicy::Reject
    let server = Arc::new(SmtpServer::new(ServerConfig::default(), sink));
    let metrics = server.metrics();
    let (addr, tx, handle) = spawn_plain_server(Arc::clone(&server), false).await;

    // 1. Smuggled payloads in DATA phase: \n.\n, \r.\n, \n.\r\n
    // Each payload ends with the real DATA terminator: the server drains
    // to the dot before rejecting, so the 550 is reliably delivered
    // instead of being lost in a mid-DATA connection reset.
    let smuggling_payloads: &[&[u8]] = &[
        b"Subject: Smuggle1\r\n\r\nhello\n.\nMAIL FROM:<spoof@evil.test>\r\n.\r\n",
        b"Subject: Smuggle2\r\n\r\nhello\r.\nMAIL FROM:<spoof@evil.test>\r\n.\r\n",
        b"Subject: Smuggle3\r\n\r\nhello\n.\r\nMAIL FROM:<spoof@evil.test>\r\n.\r\n",
    ];

    for payload in smuggling_payloads {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_smtp_reply(&mut reader).await.starts_with("220"));

        reader
            .get_mut()
            .write_all(b"EHLO attacker.test\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.org>\r\nDATA\r\n")
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("354"));

        reader.get_mut().write_all(payload).await.unwrap();
        let resp = read_smtp_reply(&mut reader).await;
        assert!(
            resp.starts_with("550 5.5.0 Bare LF/CR not allowed (SMTP smuggling protection)"),
            "expected 550 5.5.0 smuggling rejection, got: {resp:?}"
        );
    }

    // 2. Bare LF in command phase must also be rejected with 550 5.5.0
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
        reader
            .get_mut()
            .write_all(b"EHLO barelf.test\n")
            .await
            .unwrap();
        let resp = read_smtp_reply(&mut reader).await;
        assert!(
            resp.starts_with("550 5.5.0 Bare LF/CR not allowed (SMTP smuggling protection)"),
            "expected command-phase smuggling rejection, got: {resp:?}"
        );
    }

    assert_eq!(metrics.snapshot().smuggling_rejections, 4);
    assert_eq!(store.list().await.unwrap().len(), 0);

    // 3. Valid canonical CRLF message succeeds
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
        reader
            .get_mut()
            .write_all(
                b"EHLO good.test\r\nMAIL FROM:<alice@example.com>\r\nRCPT TO:<bob@example.org>\r\nDATA\r\n",
            )
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("354"));

        reader
            .get_mut()
            .write_all(b"Subject: Clean\r\n\r\nLegitimate CRLF body.\r\n.\r\nQUIT\r\n")
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("221"));
    }

    assert_eq!(store.list().await.unwrap().len(), 1);
    assert_eq!(metrics.snapshot().messages_accepted, 1);

    let _ = tx.send(true);
    let _ = handle.await;

    // 4. BareNewlinePolicy::Normalize accepts bare LF and normalizes to CRLF
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Arc::new(FsQueueStore::open(dir2.path()).await.unwrap());
    let sink2 = Arc::new(QueueMailSink::new(Arc::clone(&store2)));
    let srv_norm = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink2)
            .with_bare_newline_policy(BareNewlinePolicy::Normalize),
    );
    let (addr2, tx2, handle2) = spawn_plain_server(srv_norm, false).await;
    {
        let stream = TcpStream::connect(addr2).await.unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
        reader
            .get_mut()
            .write_all(
                b"EHLO norm.test\nMAIL FROM:<a@example.com>\nRCPT TO:<b@example.org>\nDATA\n",
            )
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("354"));
        reader
            .get_mut()
            .write_all(b"Subject: Norm\n\nBody line\n.\nQUIT\n")
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    }
    assert_eq!(store2.list().await.unwrap().len(), 1);
    let _ = tx2.send(true);
    let _ = handle2.await;
}

#[tokio::test]
async fn e2e_real_world_client_interop_quirks() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let server = Arc::new(SmtpServer::new(ServerConfig::default(), sink));
    let (addr, tx, handle) = spawn_plain_server(server, false).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    assert!(read_smtp_reply(&mut reader).await.starts_with("220"));

    // Transaction 1: mixed case, extra spaces, quoted local-part, IPv4 & IPv6 literals
    reader
        .get_mut()
        .write_all(
            concat!(
                "eHlO [192.0.2.55]\r\n",
                "mAiL   fRoM:   <\"john doe\"@Example.COM>   sIzE=200   bOdY=8bItMiMe\r\n",
                "rCpT   tO:   <ops@[192.0.2.10]>\r\n",
                "RcPt To : <admin@[IPv6:2001:db8::1]>\r\n",
                "dAtA\r\n",
                "Subject: Interop\r\n\r\nWorks!\r\n.\r\n",
                "MAIL FROM: <>\r\n",
                "RCPT TO: <Postmaster>\r\n",
                "DATA\r\n",
                "Subject: Bounce\r\n\r\nDSN body.\r\n.\r\n",
                "qUiT\r\n",
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    assert!(read_smtp_reply(&mut reader).await.starts_with("250")); // EHLO
    assert!(read_smtp_reply(&mut reader).await.starts_with("250")); // MAIL FROM
    assert!(read_smtp_reply(&mut reader).await.starts_with("250")); // RCPT IPv4
    assert!(read_smtp_reply(&mut reader).await.starts_with("250")); // RCPT IPv6
    assert!(read_smtp_reply(&mut reader).await.starts_with("354")); // DATA
    assert!(read_smtp_reply(&mut reader).await.starts_with("250")); // Queued 1
    assert!(read_smtp_reply(&mut reader).await.starts_with("250")); // MAIL FROM <>
    assert!(read_smtp_reply(&mut reader).await.starts_with("250")); // RCPT Postmaster
    assert!(read_smtp_reply(&mut reader).await.starts_with("354")); // DATA
    assert!(read_smtp_reply(&mut reader).await.starts_with("250")); // Queued 2
    assert!(read_smtp_reply(&mut reader).await.starts_with("221")); // QUIT

    assert_eq!(store.list().await.unwrap().len(), 2);

    let _ = tx.send(true);
    let _ = handle.await;
}

#[tokio::test]
async fn e2e_connection_guard_concurrency_rate_and_auth_tarpit() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let auth = Arc::new(InMemoryAuthBackend::new());
    auth.add_user("alice@example.com", "CorrectPass!", true)
        .await
        .unwrap();

    let guard = Arc::new(ConnectionGuard::new(ConnectionGuardConfig {
        max_connections_per_ip: 2,
        connect_rate_window: Duration::from_secs(60),
        max_connects_per_ip_per_window: 4,
        auth_tarpit_base_delay: Duration::from_millis(25),
        auth_tarpit_max_delay: Duration::from_millis(100),
        auth_failure_window: Duration::from_secs(60),
        max_auth_failures_per_session: 3,
    }));

    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink)
            .with_authenticator(Arc::new(AuthBackendAdapter::new(auth)))
            .with_connection_guard(Arc::clone(&guard)),
    );
    let metrics = server.metrics();
    let (addr, tx, handle) = spawn_plain_server(server, true).await;

    // 1. Open 2 concurrent connections (at cap)
    let c1 = TcpStream::connect(addr).await.unwrap();
    let mut r1 = BufReader::new(c1);
    assert!(read_smtp_reply(&mut r1).await.starts_with("220"));

    let c2 = TcpStream::connect(addr).await.unwrap();
    let mut r2 = BufReader::new(c2);
    assert!(read_smtp_reply(&mut r2).await.starts_with("220"));

    // 3rd simultaneous connection rejected with 421 4.3.2
    let c3 = TcpStream::connect(addr).await.unwrap();
    let mut r3 = BufReader::new(c3);
    let r3_reply = read_smtp_reply(&mut r3).await;
    assert!(
        r3_reply.starts_with("451 4.3.2"),
        "expected concurrency 421 4.3.2, got: {r3_reply:?}"
    );
    drop(r3);
    drop(r2);

    // 2. Progressive AUTH tarpit + disconnect after max_auth_failures_per_session (3)
    r1.get_mut()
        .write_all(b"EHLO client.test\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut r1).await.starts_with("250"));

    let started = Instant::now();
    // 3 bad AUTH PLAIN attempts -> delays: 25ms + 50ms + 100ms = >= 175ms, then 421 disconnect
    for attempt in 1..=3 {
        r1.get_mut()
            .write_all(b"AUTH PLAIN AGFsaWNlQGV4YW1wbGUuY29tAHdyb25n\r\n")
            .await
            .unwrap();
        let reply = read_smtp_reply(&mut r1).await;
        assert!(
            reply.starts_with("535"),
            "attempt {attempt} expected 535, got: {reply:?}"
        );
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(140),
        "expected progressive tarpit delay >= 140ms, got {elapsed:?}"
    );
    let disconnect_reply = read_smtp_reply(&mut r1).await;
    assert!(
        disconnect_reply.starts_with("451 4.7.0"),
        "expected 421 4.7.0 disconnect after 3 auth failures, got: {disconnect_reply:?}"
    );
    assert_eq!(metrics.snapshot().auth_failures, 3);
    drop(r1);

    // 3. Connect rate limit (4 connects allowed in window; 2 already used above -> 2 more succeed, 5th hits 421 4.7.1)
    for _ in 0..2 {
        let s = TcpStream::connect(addr).await.unwrap();
        let mut r = BufReader::new(s);
        assert!(read_smtp_reply(&mut r).await.starts_with("220"));
    }
    let s5 = TcpStream::connect(addr).await.unwrap();
    let mut r5 = BufReader::new(s5);
    let r5_reply = read_smtp_reply(&mut r5).await;
    assert!(
        r5_reply.starts_with("451 4.7.1"),
        "expected connect rate 421 4.7.1, got: {r5_reply:?}"
    );

    let _ = tx.send(true);
    let _ = handle.await;
}

#[tokio::test]
async fn e2e_adversarial_oversized_nul_truncated_bdat_auth_pipeline() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let tls_cfg = build_server_config_from_pem(
        cert.cert.pem().as_bytes(),
        cert.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();

    let server = Arc::new(
        SmtpServer::new(
            ServerConfig {
                max_message_size: 1024,
                limits: ConnectionLimits {
                    max_line_len: 2048,
                    command_timeout: Duration::from_secs(5),
                    ..ConnectionLimits::default()
                },
                ..ServerConfig::default()
            },
            sink,
        )
        .with_tls(tls_cfg),
    );
    let metrics = server.metrics();
    let (plain_addr, tx, handle) = spawn_plain_server(Arc::clone(&server), false).await;

    // Also spawn an implicit TLS listener to test truncated TLS ClientHello
    let (tls_listener, tls_addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let tls_rx = tx.subscribe();
    let tls_srv = Arc::clone(&server);
    let tls_handle = tokio::spawn(async move {
        let _ = tls_srv
            .serve(
                tls_listener,
                ListenerConfig {
                    bind_addr: tls_addr,
                    mode: ListenerMode::ImplicitTls,
                    require_auth: false,
                    require_tls_for_auth: Some(true),
                    proxy_protocol: false,
                },
                tls_rx,
            )
            .await;
    });

    // 1. Truncated TLS handshake (garbage bytes then close)
    {
        let mut s = TcpStream::connect(tls_addr).await.unwrap();
        s.write_all(&[0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00])
            .await
            .unwrap();
        let _ = s.shutdown().await;
    }

    // 2. Oversized line (>64KB), NUL bytes, malformed BDAT, invalid base64 AUTH
    {
        let stream = TcpStream::connect(plain_addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_smtp_reply(&mut reader).await.starts_with("220"));

        // 65KB command line
        let mut huge = vec![b'A'; 66_000];
        huge.extend_from_slice(b"\r\n");
        reader.get_mut().write_all(&huge).await.unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("500"));

        // NUL byte in command
        reader
            .get_mut()
            .write_all(b"EHLO bad\x00host\r\n")
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("501"));

        // Valid EHLO then invalid base64 in AUTH PLAIN & XOAUTH2
        reader
            .get_mut()
            .write_all(b"EHLO fuzz.test\r\n")
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));

        reader
            .get_mut()
            .write_all(b"AUTH PLAIN !!!not-base64!!!\r\n")
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("501"));

        reader
            .get_mut()
            .write_all(b"AUTH XOAUTH2 !!!not-base64!!!\r\n")
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("501"));

        // Malformed BDAT sizes
        reader
            .get_mut()
            .write_all(b"MAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.org>\r\nBDAT -99 LAST\r\n")
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("501"));

        // Oversized BDAT exceeding max_message_size (1024): chunk is
        // drained first, then 552, session stays in sync.
        reader
            .get_mut()
            .write_all(b"BDAT 50000 LAST\r\n")
            .await
            .unwrap();
        reader
            .get_mut()
            .write_all(&vec![b'D'; 50000])
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("552"));
        reader.get_mut().write_all(b"NOOP\r\n").await.unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
    }

    // 3. Truncated TCP stream mid-DATA and mid-BDAT
    {
        let mut s = TcpStream::connect(plain_addr).await.unwrap();
        let mut buf = [0u8; 256];
        let _ = s.read(&mut buf).await;
        s.write_all(b"EHLO cut.test\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.org>\r\nDATA\r\nPartial body without terminator")
            .await
            .unwrap();
        let _ = s.shutdown().await;
    }
    {
        let mut s = TcpStream::connect(plain_addr).await.unwrap();
        let mut buf = [0u8; 256];
        let _ = s.read(&mut buf).await;
        s.write_all(b"EHLO cut2.test\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.org>\r\nBDAT 200 LAST\r\nonly10byte")
            .await
            .unwrap();
        let _ = s.shutdown().await;
    }

    // 4. Server must still be completely healthy after all adversarial inputs
    {
        let stream = TcpStream::connect(plain_addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
        reader
            .get_mut()
            .write_all(
                b"EHLO healthy.test\r\nMAIL FROM:<ok@example.com>\r\nRCPT TO:<ok@example.org>\r\nDATA\r\nSubject: Still alive\r\n\r\nOK\r\n.\r\nQUIT\r\n",
            )
            .await
            .unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("354"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("250"));
        assert!(read_smtp_reply(&mut reader).await.starts_with("221"));
    }

    assert_eq!(store.list().await.unwrap().len(), 1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(metrics.snapshot().tls_handshakes_failed >= 1);

    let _ = tx.send(true);
    let _ = handle.await;
    let _ = tls_handle.await;
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    resp
}

#[tokio::test]
async fn e2e_observability_healthz_and_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let server = Arc::new(SmtpServer::new(
        ServerConfig {
            hostname: "mx-obs.example.com".to_string(),
            ..ServerConfig::default()
        },
        sink,
    ));
    let metrics = server.metrics();
    metrics.set_queue_depth(7);

    let (smtp_addr, tx, smtp_handle) = spawn_plain_server(Arc::clone(&server), false).await;

    let (obs_listener, obs_addr) = ObservabilityServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let obs_srv = ObservabilityServer::new("mx-obs.example.com", Arc::clone(&metrics));
    let obs_rx = tx.subscribe();
    let obs_handle = tokio::spawn(async move {
        let _ = obs_srv.serve(obs_listener, obs_rx).await;
    });

    // Generate 1 accepted message + 1 smuggling rejection
    {
        let stream = TcpStream::connect(smtp_addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
        reader
            .get_mut()
            .write_all(
                b"EHLO client.test\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.org>\r\nDATA\r\nSubject: Hi\r\n\r\nHello\r\n.\r\nQUIT\r\n",
            )
            .await
            .unwrap();
        for _ in 0..6 {
            let _ = read_smtp_reply(&mut reader).await;
        }
    }
    {
        let stream = TcpStream::connect(smtp_addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_smtp_reply(&mut reader).await.starts_with("220"));
        reader.get_mut().write_all(b"EHLO bad\n").await.unwrap();
        assert!(read_smtp_reply(&mut reader).await.starts_with("550"));
    }

    // Check /healthz JSON
    let health_resp = http_get(obs_addr, "/healthz").await;
    assert!(health_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    let body = health_resp.split("\r\n\r\n").nth(1).unwrap();
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["hostname"], "mx-obs.example.com");
    assert_eq!(json["messages_accepted"], 1);
    assert_eq!(json["smuggling_rejections"], 1);
    assert_eq!(json["queue_depth"], 7);

    // Check /metrics Prometheus exposition format
    let metrics_resp = http_get(obs_addr, "/metrics").await;
    assert!(metrics_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(metrics_resp.contains("text/plain; version=0.0.4"));
    assert!(metrics_resp.contains("mxwire_active_connections "));
    assert!(metrics_resp.contains("mxwire_messages_accepted_total 1"));
    assert!(metrics_resp.contains("mxwire_smuggling_rejections_total 1"));
    assert!(metrics_resp.contains("mxwire_queue_depth 7"));
    assert!(metrics_resp.contains("mxwire_tls_handshakes_total "));

    // Check 404 on unknown route
    let not_found = http_get(obs_addr, "/unknown").await;
    assert!(not_found.starts_with("HTTP/1.1 404 Not Found\r\n"));

    let _ = tx.send(true);
    let _ = smtp_handle.await;
    let _ = obs_handle.await;
}
