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
| `[outbound] tls_level` | `mta_sts` | Outbound TLS policy level |
| `[outbound] relay_host` | unset | Optional global smarthost `host:port` |
| `[[outbound.sender_relays]] sender/host/port/username/password/implicit_tls` | unset | Per-sender relayhosts (Mailcow-style) |
| `[lmtp] target_addr` / `local_domains` | unset (e.g. `127.0.0.1:24`) | Local delivery target (dovecrate) |
| `[auth] database_url` | unset | PostgreSQL with mailboxes + app_passwords for submission AUTH |
| `[routing] virtual_domains/mailboxes/allow_authenticated_relay` | unset | Static routing when not using the database |
| `[routing.aliases]` / `[routing.catch_alls]` / `[routing.sender_aliases]` | unset | Alias, catch-all and extra MAIL FROM maps |
| `[mxshield] base_url/timeout_secs/fail_open` | unset (e.g. `http://127.0.0.1:11333`, `10`, `true`) | Spam-scan hook; verdict drives accept/header/quarantine/tempfail/reject |
| `[dkim] domain/selector/algorithm/key_path` | unset | Signing identity; `algorithm` is `ed25519` or `rsa` |
| `[rate_limit] window_secs/max_messages_per_ip/max_messages_per_user` | `60` / `120` / `60` | Sliding-window rate limits |
| `[observability] bind` | `0.0.0.0:8081` | Health/metrics HTTP listener |
| `[logging] level` | `info` | Log level |

Routing, sender-alias and DKIM changes reload on `SIGHUP`. There are no required environment variables; secrets (database URL, relay passwords) live in the config file — keep it `0600`.

See also: [installation](installation.md) · [troubleshooting](troubleshooting.md)
