# mxwire documentation

mxwire is the async Rust SMTP Mail Transfer Agent of the [mailox](https://github.com/foisalislambd/mailox) suite — it replaces Postfix (and the submission/queue/DKIM-signing parts of a classic Mailcow-style stack).

## Guides

- [Installation](installation.md) — Docker, Cargo and building from source
- [Configuration reference](configuration-reference.md) — every config key and environment variable
- [Protocols & API reference](protocols-or-api-reference.md) — ports, protocols, HTTP/CLI contracts
- [Integration with mailox](integration-with-mailox.md) — how mailox provisions and talks to mxwire
- [Operations](operations.md) — health, metrics, logs, backup
- [Troubleshooting](troubleshooting.md) — common failures and fixes
- [AI agent guide](ai-agent-guide.md) — exact commands and verification steps for automation

## The mailox suite

| Engine | Role |
| :--- | :--- |
| [mailox](https://github.com/foisalislambd/mailox) | Control plane: admin panel, webmail, provisioning, ACME TLS, watchdog, backup |
| [mxwire](https://github.com/foisalislambd/mxwire) | SMTP MTA: reception, submission, queue, DKIM signing, MTA-STS/DANE |
| [mxshield](https://github.com/foisalislambd/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, MIME/macro inspection |
| [dovecrate](https://github.com/foisalislambd/dovecrate) | Mail store: IMAP, POP3, LMTP, ManageSieve, JMAP, full-text search |
| [davbay](https://github.com/foisalislambd/davbay) | CalDAV, CardDAV, WebDAV: calendars, contacts, tasks |

Back to the [project README](../README.md).
