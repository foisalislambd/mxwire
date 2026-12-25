//! Wave-2 fixes: DKIM signing on submission (PEM + base64 seed), sender
//! enforcement + aliases + unauthenticated local spoof rejection, mxshield
//! raw-RFC5322 verdict handling, PROXY protocol real-IP, routing reload.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mxwire::auth::{
    verify_dkim, DkimKeyPair, DkimResult, DkimSigner, InMemoryAuthBackend, MemoryDnsResolver,
};
use mxwire::queue::{FsQueueStore, QueueStore};
use mxwire::server::{
    AuthBackendAdapter, EnvelopeContext, ListenerConfig, ListenerMode, MxShieldHttpFilter,
    QueueMailSink, RouteResolution, ServerConfig, SmtpServer, SpamFilterHook, SpamVerdict,
    TrustedNetwork, TrustedProxy, VirtualRouter,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn read_reply(reader: &mut BufReader<TcpStream>) -> String {
    let mut out = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let done = line.len() >= 4 && line.as_bytes()[3] == b' ';
        out.push_str(&line);
        if done || line.is_empty() {
            return out;
        }
    }
}

async fn cmd(reader: &mut BufReader<TcpStream>, text: &str) -> String {
    reader
        .get_mut()
        .write_all(format!("{text}\r\n").as_bytes())
        .await
        .unwrap();
    read_reply(reader).await
}

fn plain_listener(addr: SocketAddr, require_auth: bool) -> ListenerConfig {
    ListenerConfig {
        bind_addr: addr,
        mode: ListenerMode::Plain,
        require_auth,
        require_tls_for_auth: Some(false),
        proxy_protocol: false,
    }
}

#[tokio::test]
async fn dkim_pem_and_seed_load_same_key_and_verify() {
    let key = DkimKeyPair::generate();
    let pem_key = DkimKeyPair::from_key_material(&key.to_pkcs8_pem()).unwrap();
    let seed_key = DkimKeyPair::from_key_material(&key.secret_base64()).unwrap();
    assert_eq!(pem_key.public_base64(), key.public_base64());
    assert_eq!(seed_key.public_base64(), key.public_base64());

    let dns = MemoryDnsResolver::new();
    dns.add_txt("mail._domainkey.example.com", key.dns_txt_record())
        .await;
    let signer = DkimSigner::new("example.com", "mail", pem_key);
    let signed_message = signer
        .sign_message(b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: Hi\r\nDate: Fri, 25 Dec 2026 10:00:00 +0600\r\nMessage-ID: <1@example.com>\r\n\r\nhello\r\n")
        .unwrap();
    assert!(String::from_utf8_lossy(&signed_message)
        .starts_with("DKIM-Signature: v=1; a=ed25519-sha256;"));
    assert!(matches!(
        verify_dkim(&dns, &signed_message).await,
        DkimResult::Pass { .. }
    ));
    assert!(signer.already_signed(&signed_message));
    assert!(signer.covers_sender("alice@example.com"));
    assert!(signer.covers_sender("alice@sub.example.com"));
    assert!(!signer.covers_sender("alice@other.org"));
}

#[tokio::test]
async fn submission_signed_once_sender_alias_and_spoof_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let auth = Arc::new(InMemoryAuthBackend::new());
    auth.add_user("alice@example.com", "pw123", false)
        .await
        .unwrap();

    let key = DkimKeyPair::from_key_material(&DkimKeyPair::generate().to_pkcs8_pem()).unwrap();
    let dns = MemoryDnsResolver::new();
    dns.add_txt("mail._domainkey.example.com", key.dns_txt_record())
        .await;

    let mut aliases = HashMap::new();
    aliases.insert(
        "alice@example.com".to_string(),
        vec!["team@example.com".to_string()],
    );
    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink)
            .with_authenticator(Arc::new(AuthBackendAdapter::new(auth)))
            .with_enforce_sender_login_match(true)
            .with_sender_aliases(aliases)
            .with_local_domains(["example.com"])
            .with_reject_unauthenticated_local_sender(true)
            .with_dkim_signer(Arc::new(DkimSigner::new("example.com", "mail", key))),
    );
    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(Arc::clone(&server).serve(listener, plain_listener(addr, false), rx));

    // Unauthenticated local-From spoof -> 550.
    {
        let mut r = BufReader::new(TcpStream::connect(addr).await.unwrap());
        assert!(read_reply(&mut r).await.starts_with("220"));
        assert!(cmd(&mut r, "EHLO ext.test").await.starts_with("250"));
        let reply = cmd(&mut r, "MAIL FROM:<alice@example.com>").await;
        assert!(reply.starts_with("550"), "{reply}");
        // External sender still accepted at MAIL FROM stage.
        assert!(cmd(&mut r, "MAIL FROM:<bob@other.org>")
            .await
            .starts_with("250"));
        let _ = cmd(&mut r, "QUIT").await;
    }

    // Authenticated: other user rejected, alias allowed, message DKIM-signed.
    {
        let mut r = BufReader::new(TcpStream::connect(addr).await.unwrap());
        assert!(read_reply(&mut r).await.starts_with("220"));
        assert!(cmd(&mut r, "EHLO mua.test").await.starts_with("250"));
        let token = B64.encode(b"\0alice@example.com\0pw123");
        assert!(cmd(&mut r, &format!("AUTH PLAIN {token}"))
            .await
            .starts_with("235"));
        assert!(cmd(&mut r, "MAIL FROM:<ceo@external.example>")
            .await
            .starts_with("553"));
        assert!(cmd(&mut r, "MAIL FROM:<postmaster@example.com>")
            .await
            .starts_with("553"));
        assert!(cmd(&mut r, "MAIL FROM:<team@example.com>")
            .await
            .starts_with("250"));
        assert!(cmd(&mut r, "RCPT TO:<bob@example.org>")
            .await
            .starts_with("250"));
        assert!(cmd(&mut r, "DATA").await.starts_with("354"));
        r.get_mut()
            .write_all(b"From: team@example.com\r\nTo: bob@example.org\r\nSubject: Signed\r\n\r\nbody\r\n.\r\n")
            .await
            .unwrap();
        assert!(read_reply(&mut r).await.starts_with("250"));
        let _ = cmd(&mut r, "QUIT").await;
    }

    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    let body = store.read_body(queued[0].id).await.unwrap();
    let text = String::from_utf8_lossy(&body).to_string();
    assert_eq!(text.matches("DKIM-Signature:").count(), 1, "{text}");
    assert!(matches!(
        verify_dkim(&dns, &body).await,
        DkimResult::Pass { .. }
    ));

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn proxy_protocol_v1_and_v2_real_ip_in_received() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink)
            .with_trusted_proxies(vec![TrustedProxy::parse("127.0.0.0/8").unwrap()]),
    );
    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut lcfg = plain_listener(addr, false);
    lcfg.proxy_protocol = true;
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(Arc::clone(&server).serve(listener, lcfg, rx));

    // v1
    {
        let mut r = BufReader::new(TcpStream::connect(addr).await.unwrap());
        r.get_mut()
            .write_all(b"PROXY TCP4 203.0.113.9 10.0.0.1 12345 25\r\n")
            .await
            .unwrap();
        assert!(read_reply(&mut r).await.starts_with("220"));
        assert!(cmd(&mut r, "EHLO ext.test").await.starts_with("250"));
        assert!(cmd(&mut r, "MAIL FROM:<bob@other.org>")
            .await
            .starts_with("250"));
        assert!(cmd(&mut r, "RCPT TO:<alice@example.com>")
            .await
            .starts_with("250"));
        assert!(cmd(&mut r, "DATA").await.starts_with("354"));
        r.get_mut()
            .write_all(b"From: bob@other.org\r\nSubject: v1\r\n\r\nx\r\n.\r\n")
            .await
            .unwrap();
        assert!(read_reply(&mut r).await.starts_with("250"));
        let _ = cmd(&mut r, "QUIT").await;
    }
    // v2
    {
        let mut r = BufReader::new(TcpStream::connect(addr).await.unwrap());
        let mut hdr = Vec::new();
        hdr.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
        hdr.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
        hdr.extend_from_slice(&[198, 51, 100, 7]); // src
        hdr.extend_from_slice(&[10, 0, 0, 1]); // dst
        hdr.extend_from_slice(&[0x30, 0x39, 0x00, 0x19]); // ports
        r.get_mut().write_all(&hdr).await.unwrap();
        assert!(read_reply(&mut r).await.starts_with("220"));
        assert!(cmd(&mut r, "EHLO ext.test").await.starts_with("250"));
        assert!(cmd(&mut r, "MAIL FROM:<bob@other.org>")
            .await
            .starts_with("250"));
        assert!(cmd(&mut r, "RCPT TO:<alice@example.com>")
            .await
            .starts_with("250"));
        assert!(cmd(&mut r, "DATA").await.starts_with("354"));
        r.get_mut()
            .write_all(b"From: bob@other.org\r\nSubject: v2\r\n\r\nx\r\n.\r\n")
            .await
            .unwrap();
        assert!(read_reply(&mut r).await.starts_with("250"));
        let _ = cmd(&mut r, "QUIT").await;
    }
    // No PROXY header -> refused.
    {
        let mut r = BufReader::new(TcpStream::connect(addr).await.unwrap());
        r.get_mut()
            .write_all(b"EHLO direct.test\r\n")
            .await
            .unwrap();
        assert!(read_reply(&mut r).await.starts_with("421"));
    }

    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 2);
    let mut bodies = Vec::new();
    for q in &queued {
        bodies.push(String::from_utf8_lossy(&store.read_body(q.id).await.unwrap()).to_string());
        assert_ne!(q.client_ip.as_deref(), Some("127.0.0.1"));
    }
    assert!(
        bodies.iter().any(|b| b.contains("([203.0.113.9])")),
        "{bodies:?}"
    );
    assert!(
        bodies.iter().any(|b| b.contains("([198.51.100.7])")),
        "{bodies:?}"
    );

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn mxshield_verdict_mapping_raw_contract() {
    async fn verdict_for(json: &'static str) -> SpamVerdict {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(req.contains("subject: test"), "{req}");
            assert!(!req.contains("raw_message_base64"), "{req}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });
        let shield = MxShieldHttpFilter::new(
            &format!("http://{addr}"),
            Duration::from_secs(5),
            false,
            None,
        )
        .unwrap();
        let ctx = EnvelopeContext {
            client_ip: "203.0.113.9".parse().unwrap(),
            helo_domain: Some("ext.test".into()),
            tls_active: true,
            auth_user: None,
            reverse_path: "bob@other.org".into(),
            forward_paths: vec!["alice@example.com".into()],
        };
        shield
            .inspect(
                &ctx,
                b"From: bob@other.org\r\nSubject: Test\r\n\r\nhello\r\n",
            )
            .await
            .unwrap()
    }

    assert_eq!(
        verdict_for(r#"{"score":0.1,"action":"accept","symbols":[],"headers":[["X-MxShield-Score","0.10"]],"duration_ms":1}"#).await,
        SpamVerdict::AddHeaders(vec![("X-MxShield-Score".into(), "0.10".into())])
    );
    assert!(matches!(
        verdict_for(r#"{"score":20.0,"action":"reject","symbols":[],"headers":[],"action_message":"spam","duration_ms":1}"#).await,
        SpamVerdict::Reject { code: 550, .. }
    ));
    assert!(matches!(
        verdict_for(
            r#"{"score":7.0,"action":"greylist","symbols":[],"headers":[],"duration_ms":1}"#
        )
        .await,
        SpamVerdict::TempFail { .. }
    ));
    assert!(matches!(
        verdict_for(r#"{"score":9.0,"action":"quarantine","symbols":[],"headers":[["X-MxShield-Status","Yes"]],"quarantine_reason":"macro","duration_ms":1}"#).await,
        SpamVerdict::Quarantine { headers, .. } if headers.len() == 1
    ));
}

#[tokio::test]
async fn routing_replace_all_reload_without_restart() {
    let router = VirtualRouter::new(true);
    router
        .replace_all(
            vec!["example.com".into()],
            vec!["alice@example.com".into()],
            HashMap::new(),
            HashMap::new(),
        )
        .await;
    assert!(matches!(
        router.resolve("new@example.com", false).await,
        RouteResolution::Reject(_)
    ));
    // Simulate SIGHUP reload with a newly created mailbox + alias.
    let mut aliases = HashMap::new();
    aliases.insert(
        "team@example.com".to_string(),
        vec!["new@example.com".to_string()],
    );
    router
        .replace_all(
            vec!["example.com".into()],
            vec!["alice@example.com".into(), "new@example.com".into()],
            aliases,
            HashMap::new(),
        )
        .await;
    assert_eq!(
        router.resolve("team@example.com", false).await,
        RouteResolution::Local(vec!["new@example.com".to_string()])
    );
    assert!(router.is_local_domain("EXAMPLE.com").await);
}

#[test]
fn trusted_proxy_cidr_matching() {
    let p = TrustedProxy::parse("172.16.0.0/12").unwrap();
    assert!(p.contains("172.19.0.1".parse().unwrap()));
    assert!(!p.contains("203.0.113.9".parse().unwrap()));
    assert!(TrustedProxy::parse("bogus").is_err());
}

#[tokio::test]
async fn trusted_relay_network_relays_sieve_mail_without_auth() {
    // dovecrate submits vacation replies / redirects from the Docker
    // internal network: local MAIL FROM + external RCPT, no AUTH.
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let router = Arc::new(VirtualRouter::new(true));
    router.add_mailbox("alice@example.com").await;
    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink)
            .with_recipient_validator(router)
            .with_local_domains(["example.com"])
            .with_reject_unauthenticated_local_sender(true)
            .with_trusted_relay_networks(vec![TrustedNetwork::parse("127.0.0.0/8").unwrap()]),
    );
    let (listener, addr) = SmtpServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(Arc::clone(&server).serve(listener, plain_listener(addr, false), rx));

    let mut r = BufReader::new(TcpStream::connect(addr).await.unwrap());
    assert!(read_reply(&mut r).await.starts_with("220"));
    assert!(cmd(&mut r, "EHLO mail.example.com")
        .await
        .starts_with("250"));
    // Vacation reply: local sender, external recipient.
    assert!(cmd(&mut r, "MAIL FROM:<alice@example.com>")
        .await
        .starts_with("250"));
    assert!(cmd(&mut r, "RCPT TO:<bob@remote.test>")
        .await
        .starts_with("250"));
    assert!(cmd(&mut r, "DATA").await.starts_with("354"));
    r.get_mut()
        .write_all(b"From: alice@example.com\r\nTo: bob@remote.test\r\nSubject: Away\r\nAuto-Submitted: auto-replied\r\n\r\nback soon\r\n.\r\n")
        .await
        .unwrap();
    assert!(read_reply(&mut r).await.starts_with("250"));
    let _ = cmd(&mut r, "QUIT").await;

    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].auth_user.as_deref(), Some("trusted-relay"));

    let _ = tx.send(true);
    let _ = srv.await;
}
