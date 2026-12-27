# mxwire configuration reference

Configuration file: mxwire.toml (path passed with `--config`; start from `mxwire.example.toml`).

| Key | Default (example) | Meaning |
| :--- | :--- | :--- |
| `[server] hostname` | `mail.example.com` | SMTP banner / EHLO identity |
| `[server] max_message_size` | `26214400` (25 MiB) | Largest accepted message |
| `[server] max_recipients` | `100` | Recipients per message |
| `[server] max_connections` / `max_connections_per_ip` | `512` / `32` | Connection caps |
| `[server] session_timeout_secs` / `command_timeout_secs` | `300` / `60` | SMTP timeouts |
| `[server] max_line_len` | `16384` | Longest SMTP line |
| `[server] bare_newline_policy` | `reject` | Bare-LF handling |
| `[server] enforce_sender_login_match` | `true` | Users may only send as themselves or a configured sender alias |
| `[server] reject_unauthenticated_local_sender` | `true` | Reject unauthenticated mail claiming a local domain |
| `[server] trusted_proxies` | unset | CIDRs allowed to send PROXY-protocol headers |
| `[tls] cert_path` / `key_path` | `/etc/mxwire/tls/*.pem` | PEM chain + key for STARTTLS/implicit TLS |
| `[[listeners]] bind/mode/require_auth/require_tls_for_auth/proxy_protocol` | 25 start_tls, 587 start_tls+auth, 465 implicit_tls+auth | One entry per socket; `mode` is `start_tls` or `implicit_tls` |
| `[queue] data_dir` | `./var/queue` | Persistent queue directory |
| `[queue] poll_interval_secs` / `max_concurrency` | `5` / `16` | Scheduler cadence and parallel deliveries |
| `[queue] initial_retry_secs` / `max_retry_secs` / `backoff_multiplier` | `60` / `3600` / `2.0` | Exponential retry backoff |
| `[queue] max_age_secs` / `max_attempts` | `432000` (5 d) / `20` | Give up (bounce) after this |
| `[outbound] ehlo_domain` | `mail.example.com` | Outbound EHLO identity |
| `[outbound] connect_timeout_secs` / `command_timeout_secs` | `30` / `60` | Outbound timeouts |
| `[outbound] tls_level` | `may` | Outbound TLS level, see below |
| `[outbound] relay_host` | unset | Optional global smarthost `host:port` (sender relays win over it) |
| `[outbound] relay_username` / `relay_password` / `relay_implicit_tls` / `relay_tls_level` | unset | AUTH/TLS terms for the global smarthost |
| `[[outbound.tls_policies]] domain/level` | unset | Per-recipient-domain TLS policy map (`smtp_tls_policy_maps`); pattern is a domain, `.parent.domain`, or `*`; wins over global `tls_level` |
| `[outbound.tls_policy_map]` | unset | Map form of `tls_policies`: `"example.com" = "verify"` |
| `[[outbound.sender_relays]] sender/host/port/username/password/implicit_tls/tls_level` | unset | Per-sender relayhosts (Mailcow-style) |
| `[lmtp] target_addr` / `local_domains` | unset (e.g. `127.0.0.1:24`) | Local delivery target (dovecrate) |
| `[auth] database_url` | unset | PostgreSQL with mailboxes + app_passwords for submission AUTH |
| `[routing] virtual_domains/mailboxes/allow_authenticated_relay` | unset | Static routing when not using the database |
| `[routing.aliases]` / `[routing.catch_alls]` / `[routing.sender_aliases]` | unset | Alias, catch-all and extra MAIL FROM maps |
| `[[routing.transports]] pattern/transport` or `pattern/host/port/username/password/implicit_tls/tls_level` | unset | Transport map (`transport_maps`): `smtp:host:port`, `smtps:…`, `lmtp:host:port`, `discard`, `error:550 msg`, `hold:reason`; pattern is address/domain/`.parent.domain`/`*` |
| `[routing.transport_map]` | unset | String-map form of transports: `"example.com" = "smtp:[relay.example.net]:587"` |
| `[routing] always_bcc` | unset | Invisible envelope copy of every accepted message |
| `[routing.sender_bcc]` / `[routing.recipient_bcc]` | unset | BCC maps keyed by exact address or `@domain`; added once at acceptance, envelope-only |
| `[arc] enabled/verify_inbound/seal_forwarding/authserv_id` | on/on/on/hostname | ARC verification + forward sealing switches |
| `[arc] domain/selector/algorithm/key_path` | DKIM identity | Dedicated ARC signing identity (all four together, or omit to reuse `[dkim]`) |
| `[srs] domain/secret/secret_path/previous_secrets/max_age_days` | unset (hostname/—/—/`[]`/`21`) | SRS forwarding rewrite; secret required when the section is present |
| `[mxshield] base_url/timeout_secs/fail_open` | unset (e.g. `http://127.0.0.1:11333`, `10`, `true`) | Spam-scan hook; verdict drives accept/header/quarantine/tempfail/reject |
| `[dkim] domain/selector/algorithm/key_path` | unset | Signing identity; `algorithm` is `ed25519` or `rsa`; Ed25519 key file is a base64 seed or PKCS#8 PEM, RSA is PKCS#8/PKCS#1 PEM |
| `[dkim] second_selector/second_algorithm/second_key_path` | unset | Optional second key for dual signing (e.g. Ed25519 `mailox` + RSA `mailox-rsa`); all-or-nothing, selector must differ from `selector` |
| `[rate_limit] window_secs/max_messages_per_ip/max_messages_per_user` | `60` / `120` / `60` | Sliding-window rate limits |
| `[observability] bind` | `0.0.0.0:8081` | Health/metrics HTTP listener |
| `[logging] level` | `info` | Log level |

## Outbound TLS levels

`tls_level` follows Postfix `smtp_tls_security_level` semantics:

- `may` — opportunistic STARTTLS. If the handshake or certificate
  validation fails, or STARTTLS is refused, delivery retries **once** in
  plaintext on a fresh connection (logged as a warning) instead of
  deferring. Certificate verification is not required at this level, so an
  expired/self-signed remote certificate still gets encrypted delivery.
- `dane` / `mta_sts` — the same opportunistic baseline, plus a per-domain
  DANE TLSA / MTA-STS lookup before direct-MX delivery. A domain that
  publishes DNSSEC-authenticated TLSA records or an MTA-STS `mode: enforce`
  policy gets mandatory verified TLS with **no** plaintext fallback; a
  domain that publishes neither stays at `may`. In particular `mta_sts`
  does **not** mean "verify every MX" — an expired certificate at a domain
  with no enforcement policy must not defer mail.
- `encrypt` — TLS encryption mandatory (certificate unverified); failure
  defers. `verify` — PKIX-verified TLS mandatory for every MX.
  `dane_only` — DANE-authenticated TLS mandatory. `none` — plaintext only.
  These explicit levels are never weakened by a published policy.

Plaintext fallback never happens when AUTH credentials are configured
(they must not leak), never for relayhosts/smarthosts (their own TLS terms
govern; recipient-domain policy is not applied to them), and never after
message submission has begun. Mandatory-TLS failures defer through the
normal queue retry policy (`max_attempts`/`max_age_secs`), so deferral is
always bounded and ends in a bounce, never an infinite loop.

Routing, sender-alias, DKIM/ARC, SRS, BCC, transport-map and TLS-policy
changes reload on `SIGHUP`.

## Forwarding: ARC + SRS

Inbound mail carrying ARC sets is verified (RFC 8617) and the result is
recorded with SPF/DKIM outcomes in `Authentication-Results:
<authserv-id>; arc=…; spf=…; dkim=…`. Mail that will be forwarded to an
external domain (alias expansion, Sieve redirect via trusted relay) is
ARC-sealed at delivery with those recorded results as the
`ARC-Authentication-Results`, and its envelope sender is SRS-rewritten
when `[srs]` is configured and the sender is non-local. Originating
authenticated submission is DKIM-signed, never ARC-sealed or
SRS-rewritten. Bounces addressed to `SRS0=`/`SRS1=` at the SRS domain
are hash-verified and reversed to the original sender; invalid or
expired SRS addresses are rejected `550` at RCPT.

Forged trust headers are stripped at acceptance (inbound and
submission): `X-MxShield-*`, `X-Mxwire-Quarantine`, and
`Authentication-Results` claiming our authserv-id. Trusted internal
relay peers are exempt so Sieve redirects keep the recorded results
the ARC sealer needs.

Delivery precedence per recipient: transport map > local-domain LMTP >
sender-dependent relay > global `relay_host` > direct MX. A `hold:`
transport parks the queue entry as Held (no retry/bounce) until
released; `error:` bounces with the configured code after other
recipients are delivered; `discard` drops that recipient silently. There are no required environment variables; secrets (database URL, relay passwords) live in the config file — keep it `0600`.

See also: [installation](installation.md) · [troubleshooting](troubleshooting.md)
