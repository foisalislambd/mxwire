//! RFC 5321 / 5322 / 4954 / 3207 SMTP protocol parser, state machine, and ESMTP codec.

mod address;
mod command;
mod dotstuff;
mod error;
mod extension;
mod reply;
mod state;

pub use address::{ForwardPath, Mailbox, ReversePath};
pub use command::{BodyType, DsnReturn, MailParams, RcptParams, SmtpCommand, MAX_COMMAND_LINE_LEN};
pub use dotstuff::{
    dot_stuff, dot_unstuff_line, extract_headers, has_bare_newline, is_data_terminator,
    normalize_line_endings, normalize_message_headers,
};
pub use error::ProtoError;
pub use extension::{AuthMechanism, EsmtpExtension};
pub use reply::{EnhancedStatusCode, SmtpReply};
pub use state::{MailTransaction, SessionConfig, SessionState, SmtpStateMachine, TransitionAction};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ehlo_and_mail_from_with_esmtp_params() {
        let ehlo = SmtpCommand::parse("EHLO client.example.org\r\n").unwrap();
        assert_eq!(
            ehlo,
            SmtpCommand::Ehlo {
                domain: "client.example.org".to_string()
            }
        );

        let mail = SmtpCommand::parse(
            "MAIL FROM:<alice@example.com> SIZE=4096 BODY=8BITMIME SMTPUTF8 RET=HDRS ENVID=abc123\r\n",
        )
        .unwrap();
        match mail {
            SmtpCommand::MailFrom { path, params } => {
                assert_eq!(path.to_string(), "<alice@example.com>");
                assert_eq!(params.size, Some(4096));
                assert_eq!(params.body, Some(BodyType::EightBitMime));
                assert!(params.smtp_utf8);
                assert_eq!(params.ret, Some(DsnReturn::Hdrs));
                assert_eq!(params.envid.as_deref(), Some("abc123"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_null_reverse_path_and_postmaster() {
        let mail = SmtpCommand::parse("MAIL FROM:<>\r\n").unwrap();
        assert!(matches!(
            mail,
            SmtpCommand::MailFrom {
                path: ReversePath::Null,
                ..
            }
        ));

        let rcpt = SmtpCommand::parse("RCPT TO:<Postmaster> NOTIFY=FAILURE\r\n").unwrap();
        match rcpt {
            SmtpCommand::RcptTo { path, params } => {
                assert_eq!(path, ForwardPath::Postmaster);
                assert_eq!(params.notify.as_deref(), Some("FAILURE"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn dot_stuff_and_unstuff_roundtrip() {
        let raw = b"Subject: Hi\r\n\r\n.leading dot\r\n..two dots\r\nnormal line\r\n";
        let stuffed = dot_stuff(raw);
        let text = String::from_utf8(stuffed).unwrap();
        assert!(text.contains("\r\n..leading dot\r\n"));
        assert!(text.contains("\r\n...two dots\r\n"));
        assert!(text.ends_with("\r\n.\r\n"));

        assert_eq!(dot_unstuff_line(b"..leading dot\r\n"), b".leading dot\r\n");
        assert_eq!(dot_unstuff_line(b"normal\r\n"), b"normal\r\n");
        assert!(is_data_terminator(b".\r\n"));
        assert!(!is_data_terminator(b"..\r\n"));
    }

    #[test]
    fn reply_multiline_wire_format_and_parse() {
        let reply = SmtpReply::multiline(
            250,
            vec![
                "mail.example.com".to_string(),
                "PIPELINING".to_string(),
                "STARTTLS".to_string(),
            ],
        );
        let wire = reply.to_wire();
        assert_eq!(
            wire,
            "250-mail.example.com\r\n250-PIPELINING\r\n250 STARTTLS\r\n"
        );

        let lines: Vec<&str> = wire.lines().collect();
        assert_eq!(
            SmtpReply::parse_line(lines[0]).unwrap(),
            (250, true, "mail.example.com".to_string())
        );
        assert_eq!(
            SmtpReply::parse_line(lines[2]).unwrap(),
            (250, false, "STARTTLS".to_string())
        );
    }

    #[test]
    fn state_machine_full_transaction_and_starttls_reset() {
        let cfg = SessionConfig {
            hostname: "mx.example.com".to_string(),
            max_message_size: 1024,
            max_recipients: 2,
            tls_available: true,
            allow_auth: true,
            require_auth: false,
            require_tls_for_auth: true,
            auth_mechanisms: vec![AuthMechanism::Plain, AuthMechanism::Login],
        };
        let mut sm = SmtpStateMachine::new(cfg, false);

        // MAIL before EHLO rejected
        let act = sm.handle_command(SmtpCommand::parse("MAIL FROM:<a@b.com>").unwrap());
        assert!(matches!(act, TransitionAction::Reply(r) if r.code == 503));

        // EHLO advertises STARTTLS, not AUTH yet (require_tls_for_auth = true)
        let act = sm.handle_command(SmtpCommand::parse("EHLO client.test").unwrap());
        match act {
            TransitionAction::Reply(r) => {
                assert_eq!(r.code, 250);
                assert!(r.lines.iter().any(|l| l == "STARTTLS"));
                assert!(!r.lines.iter().any(|l| l.starts_with("AUTH")));
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // STARTTLS transitions and resets state to Connected
        let act = sm.handle_command(SmtpCommand::StartTls);
        assert!(matches!(act, TransitionAction::StartTls(r) if r.code == 220));
        sm.on_tls_established();
        assert_eq!(sm.state(), SessionState::Connected);
        assert!(sm.tls_active());

        // Re-EHLO now advertises AUTH and not STARTTLS
        let act = sm.handle_command(SmtpCommand::parse("EHLO client.test").unwrap());
        match act {
            TransitionAction::Reply(r) => {
                assert!(!r.lines.iter().any(|l| l == "STARTTLS"));
                assert!(r.lines.iter().any(|l| l == "AUTH PLAIN LOGIN"));
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // Oversized message rejected
        let act = sm
            .handle_command(SmtpCommand::parse("MAIL FROM:<alice@example.com> SIZE=2048").unwrap());
        assert!(matches!(act, TransitionAction::Reply(r) if r.code == 552));

        // Valid MAIL -> RCPT -> DATA -> finish
        let act = sm.handle_command(SmtpCommand::parse("MAIL FROM:<alice@example.com>").unwrap());
        assert!(matches!(act, TransitionAction::Reply(r) if r.code == 250));
        let act = sm.handle_command(SmtpCommand::parse("RCPT TO:<bob@example.org>").unwrap());
        assert!(matches!(act, TransitionAction::Reply(r) if r.code == 250));
        let act = sm.handle_command(SmtpCommand::Data);
        assert!(matches!(act, TransitionAction::ReceiveData(r) if r.code == 354));

        let tx = sm.finish_data().unwrap();
        assert_eq!(tx.forward_paths.len(), 1);
        assert_eq!(sm.state(), SessionState::Greeted);
    }

    #[test]
    fn parse_bdat_and_xoauth2_and_chunking_fsm() {
        assert_eq!(
            SmtpCommand::parse("BDAT 100\r\n").unwrap(),
            SmtpCommand::Bdat {
                size: 100,
                last: false
            }
        );
        assert_eq!(
            SmtpCommand::parse("BDAT 0 LAST\r\n").unwrap(),
            SmtpCommand::Bdat {
                size: 0,
                last: true
            }
        );
        assert!(SmtpCommand::parse("BDAT -5\r\n").is_err());
        assert!(SmtpCommand::parse("BDAT 10 EXTRA\r\n").is_err());

        let auth = SmtpCommand::parse("AUTH XOAUTH2 dXNlcj1hQGIuY29tAWF1dGg9QmVhcmVyIHRvawEB\r\n")
            .unwrap();
        assert!(matches!(
            auth,
            SmtpCommand::Auth {
                mechanism: AuthMechanism::XOAuth2,
                initial_response: Some(_)
            }
        ));

        let cfg = SessionConfig {
            hostname: "mx.example.com".to_string(),
            max_message_size: 200,
            ..SessionConfig::default()
        };
        let mut sm = SmtpStateMachine::new(cfg, false);
        let ehlo = sm.handle_command(SmtpCommand::parse("EHLO c.test").unwrap());
        assert!(
            matches!(ehlo, TransitionAction::Reply(r) if r.lines.iter().any(|l| l == "CHUNKING"))
        );

        assert!(matches!(
            sm.handle_command(SmtpCommand::parse("MAIL FROM:<a@b.com>").unwrap()),
            TransitionAction::Reply(r) if r.code == 250
        ));
        assert!(matches!(
            sm.handle_command(SmtpCommand::parse("RCPT TO:<c@d.com>").unwrap()),
            TransitionAction::Reply(r) if r.code == 250
        ));
        assert_eq!(
            sm.handle_command(SmtpCommand::Bdat {
                size: 120,
                last: false
            }),
            TransitionAction::ReceiveBdat {
                size: 120,
                last: false
            }
        );
        // Mixing DATA after BDAT must fail with 503
        assert!(matches!(
            sm.handle_command(SmtpCommand::Data),
            TransitionAction::Reply(r) if r.code == 503
        ));
        // Exceeding max_message_size across chunks still receives the
        // chunk so the session can drain it before replying 552
        // (replying here would desync: chunk bytes parsed as commands).
        assert_eq!(
            sm.handle_command(SmtpCommand::Bdat {
                size: 100,
                last: true
            }),
            TransitionAction::ReceiveBdat {
                size: 100,
                last: true
            }
        );
        // Session rejects + resets via finish_data after draining.
        assert!(sm.finish_data().is_some());
        assert!(matches!(
            sm.handle_command(SmtpCommand::parse("MAIL FROM:<a@b.com>").unwrap()),
            TransitionAction::Reply(r) if r.code == 250
        ));
        assert!(matches!(
            sm.handle_command(SmtpCommand::parse("RCPT TO:<c@d.com>").unwrap()),
            TransitionAction::Reply(r) if r.code == 250
        ));
        // Within limit succeeds
        assert_eq!(
            sm.handle_command(SmtpCommand::Bdat {
                size: 50,
                last: true
            }),
            TransitionAction::ReceiveBdat {
                size: 50,
                last: true
            }
        );
        let tx = sm.finish_data().unwrap();
        assert_eq!(tx.forward_paths.len(), 1);
        assert_eq!(sm.state(), SessionState::Greeted);
    }

    #[test]
    fn normalize_headers_adds_missing_message_id_and_date() {
        let raw = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Test\r\n\r\nBody";
        let normalized = normalize_message_headers(
            raw,
            "mx.example.com",
            "tok123",
            "Fri, 18 Dec 2026 12:00:00 +0000",
        );
        let text = String::from_utf8(normalized).unwrap();
        assert!(text.contains("Message-ID: <tok123@mx.example.com>\r\n"));
        assert!(text.contains("Date: Fri, 18 Dec 2026 12:00:00 +0000\r\n"));
        assert!(text.ends_with("\r\n\r\nBody"));

        // Existing headers must not be duplicated
        let already = b"Date: Mon, 01 Jan 2026 00:00:00 +0000\r\nMessage-ID: <keep@host>\r\n\r\nHi";
        let untouched = normalize_message_headers(already, "mx.example.com", "new", "newdate");
        assert_eq!(untouched, already);
    }
}
