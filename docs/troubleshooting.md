# Troubleshooting mxwire

| Symptom | Likely cause / fix |
| :--- | :--- |
| Container healthy but mail not accepted on 25 | Mounted config still has example hostname/domains, or `[routing]`/`[auth]` does not know the recipient domain — mail for unknown local domains is rejected by design |
| Submission AUTH always fails | `[auth] database_url` unreachable/wrong, or client trying AUTH before STARTTLS while `require_tls_for_auth = true` |
| `530` / sender rejected on submission | `enforce_sender_login_match`: the MAIL FROM is not the login or a configured sender alias |
| Outbound mail deferred with TLS/certificate errors | The recipient domain publishes MTA-STS `enforce` or DANE TLSA and its MX certificate is broken/expired, or `tls_level` is an explicit `encrypt`/`verify`/`dane_only`. Domains without an enforcement policy fall back to plaintext once at `may`/`dane`/`mta_sts` and should not defer for TLS reasons — check the warning log `opportunistic STARTTLS failed`. Deferral is bounded by `[queue] max_attempts`/`max_age_secs`, then the message bounces |
| Outbound mail stuck in queue | Check `mxwire queue list`; common causes: recipient MX unreachable, MTA-STS policy failure, relay credentials wrong. `mxwire test-mta-sts --domain <domain>` checks a policy |
| All inbound tempfailed | `[mxshield]` configured with `fail_open = false` and mxshield down — fix mxshield or set `fail_open = true` |
| TLS errors on 465/587 | `[tls] cert_path/key_path` missing or not readable by the unprivileged container user |
| Queue lost after container recreate | `[queue] data_dir` not on a volume (set it to `/var/lib/mxwire/queue` with the volume mount from the quick start) |

Still stuck? Check the logs first, then the [configuration reference](configuration-reference.md) for the exact key names — a typo'd key is the most common cause of "my setting does nothing".
