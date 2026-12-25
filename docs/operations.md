# Operating mxwire

- **Health:** `curl http://localhost:8081/healthz` (Docker healthcheck uses the same endpoint).
- **Metrics:** `GET /metrics` on the observability port (Prometheus format). Keep it private.
- **Logs:** stdout/stderr; set `[logging] level` (`error`, `warn`, `info`, `debug`).
- **Queue:** inspect with `mxwire queue list --dir <queue-dir>`, force a retry pass with `mxwire queue flush`, remove a stuck message with `mxwire queue delete --id <uuid>`. The queue directory is the state that matters — back it up / put it on a volume; messages survive restarts.
- **Reload:** send `SIGHUP` to reload routing, sender aliases and DKIM without dropping listeners.
- **Backup:** config file + TLS/DKIM keys + queue directory. Mail itself lives in dovecrate, not mxwire.

See also: [troubleshooting](troubleshooting.md) · [configuration reference](configuration-reference.md)
