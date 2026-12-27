# mxwire integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack, mailox generates mxwire's config, certificates and DKIM keys — you do not edit them by hand.

- **Provisioning:** mailox creates mailboxes, aliases and app passwords in the shared PostgreSQL; mxwire reads them via `[auth] database_url` for submission AUTH and routing, so panel changes take effect without a config edit (routing/DKIM reload on `SIGHUP`).
- **Local delivery:** mailox points `[lmtp]` at dovecrate (`dovecrate:24` inside the stack network).
- **Spam scanning:** mailox points `[mxshield] base_url` at mxshield; every inbound/submitted message is scanned before acceptance.
- **TLS/DKIM:** certificates come from mailox's ACME handling; DKIM keys are generated per domain and the DNS records are shown in the panel.
- **Outbound TLS:** mailox's template may keep `tls_level = "mta_sts"`; mxwire treats that as "enforce DANE/MTA-STS where the recipient domain publishes it, opportunistic (`may`, one plaintext retry on STARTTLS failure) elsewhere", so a remote MX with an expired certificate no longer defers mail to domains without an enforcement policy.
- **Dual DKIM contract:** to sign with both Ed25519 and RSA, mailox renders one `[dkim]` table with the primary key plus the `second_*` key, e.g. for `example.com`:

  ```toml
  [dkim]
  domain = "example.com"
  selector = "mailox"
  algorithm = "ed25519"
  key_path = "/etc/mxwire/dkim/example.com.mailox.key"
  second_selector = "mailox-rsa"
  second_algorithm = "rsa"
  second_key_path = "/etc/mxwire/dkim/example.com.mailox-rsa.key"
  ```

  Key files follow the existing provisioning convention
  `{domain}.{selector}.key` in the shared DKIM directory (mailox exports
  to its `MAILOX_DKIM_DIR`, mxwire reads the same files under
  `MAILOX_MXWIRE_DKIM_DIR`, default `/etc/mxwire/dkim`), mode `0600`.
  Formats: Ed25519 file is PKCS#8 PEM (a bare base64 seed is also
  accepted); RSA file is PKCS#8 PEM (PKCS#1 also accepted), 2048-bit or
  larger. Both DNS TXT records must be published:
  `mailox._domainkey.<domain>` (`v=DKIM1; k=ed25519; p=...`) and
  `mailox-rsa._domainkey.<domain>` (`v=DKIM1; k=rsa; p=...`). mxwire then
  prepends both `DKIM-Signature` headers to authenticated submission and
  outbound relay mail, adding only signatures not already present.
  Mailox-side note: provisioning must select the active Ed25519 **and**
  active RSA key for the same domain (not just the first active key), and
  key rotation must not deactivate the other algorithm's key.
- **Forwarding (ARC/SRS):** mailox should render an `[srs]` section
  (stable secret, domain whose MX points at mxwire) so alias/Sieve
  forwards of external senders are SRS-rewritten and bounces reverse
  correctly. ARC needs no extra provisioning: inbound chains are
  verified, and forwards are sealed with the DKIM identity unless
  mailox renders a dedicated `[arc]` identity. All of
  `[arc]`/`[srs]`/BCC/transport/TLS-policy changes reload on `SIGHUP`.
- **Routing maps:** mailox renders transport maps as
  `[[routing.transports]]` (or `[routing.transport_map]` strings),
  BCC as `[routing] always_bcc` + `[routing.sender_bcc]` /
  `[routing.recipient_bcc]`, relay terms on `[outbound] relay_*` /
  `[[outbound.sender_relays]]`, and per-domain TLS policy as
  `[[outbound.tls_policies]]`. mxwire enforces them per recipient:
  transport > local LMTP > sender relay > global relay > direct MX.
- **Health:** the mailox watchdog polls `GET /healthz` on port 8081.

Standalone (no mailox): use static `[routing]` config, your own `[tls]` files, and optionally `[mxshield]`/`[lmtp]` pointing at your own services.

## The mailox suite

| Engine | Role |
| :--- | :--- |
| [mailox](https://github.com/foisalislambd/mailox) | Control plane: admin panel, webmail, provisioning, ACME TLS, watchdog, backup |
| [mxwire](https://github.com/foisalislambd/mxwire) | SMTP MTA: reception, submission, queue, DKIM/ARC/SRS, routing maps, MTA-STS/DANE |
| [mxshield](https://github.com/foisalislambd/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, MIME/macro inspection |
| [dovecrate](https://github.com/foisalislambd/dovecrate) | Mail store: IMAP, POP3, LMTP, ManageSieve, JMAP, full-text search |
| [davbay](https://github.com/foisalislambd/davbay) | CalDAV, CardDAV, WebDAV: calendars, contacts, tasks |

See also: [protocols & API reference](protocols-or-api-reference.md) · [operations](operations.md)
