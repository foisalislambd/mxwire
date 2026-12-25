# mxwire integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack, mailox generates mxwire's config, certificates and DKIM keys — you do not edit them by hand.

- **Provisioning:** mailox creates mailboxes, aliases and app passwords in the shared PostgreSQL; mxwire reads them via `[auth] database_url` for submission AUTH and routing, so panel changes take effect without a config edit (routing/DKIM reload on `SIGHUP`).
- **Local delivery:** mailox points `[lmtp]` at dovecrate (`dovecrate:24` inside the stack network).
- **Spam scanning:** mailox points `[mxshield] base_url` at mxshield; every inbound/submitted message is scanned before acceptance.
- **TLS/DKIM:** certificates come from mailox's ACME handling; DKIM keys are generated per domain and the DNS records are shown in the panel.
- **Health:** the mailox watchdog polls `GET /healthz` on port 8081.

Standalone (no mailox): use static `[routing]` config, your own `[tls]` files, and optionally `[mxshield]`/`[lmtp]` pointing at your own services.

## The mailox suite

| Engine | Role |
| :--- | :--- |
| [mailox](https://github.com/foisalislambd/mailox) | Control plane: admin panel, webmail, provisioning, ACME TLS, watchdog, backup |
| [mxwire](https://github.com/foisalislambd/mxwire) | SMTP MTA: reception, submission, queue, DKIM signing, MTA-STS/DANE |
| [mxshield](https://github.com/foisalislambd/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, MIME/macro inspection |
| [dovecrate](https://github.com/foisalislambd/dovecrate) | Mail store: IMAP, POP3, LMTP, ManageSieve, JMAP, full-text search |
| [davbay](https://github.com/foisalislambd/davbay) | CalDAV, CardDAV, WebDAV: calendars, contacts, tasks |

See also: [protocols & API reference](protocols-or-api-reference.md) · [operations](operations.md)
