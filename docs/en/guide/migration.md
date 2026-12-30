# Migrating from `trojan-go-next`

`corevx/trojan-go-next` is frozen at `v1.5.1` and formally deprecated. `trojan-rs` loads existing `/etc/tg-ops/config.yaml` and standard `trojan-go` YAML/JSON configurations without rewriting them.

## 3-Step Migration Checklist

1. **Validate existing config**: Run `trojan-rs --config /etc/tg-ops/config.yaml --check-config` to verify parsing and required fields.
2. **Switch CLI flag**: Change `-config` to `-c` or `--config` in your systemd unit or startup script.
3. **Atomic binary swap with `.bak`**: Never overwrite a running binary directly (`Text file busy`). Copy to a temporary path, `mv` into place, and keep a `.bak` of the old Go binary for rollback.

## Config Compatibility Table

| Key | Status | Notes |
|---|---|---|
| `run-type` / `run_type` | Compatible | Supports `server`, `client`, `cascade` |
| `local-addr` / `local-port` / `remote-addr` / `remote-port` | Compatible | Accepts both `kebab-case` and `snake_case` |
| `password` | Compatible | Stored in `SecretField(Zeroizing<String>)`, redacted in `Debug` |
| `log-level` | Compatible | Accepts integers `0..=5` (`trace`..`off`) and strings |
| `ip-limit` | Compatible | Wired to `IpQuotaTracker` (`0` = unlimited) |
| `ssl.*` | Compatible | `cert`, `key`, `sni`, `alpn`, `fallback-addr`, `fallback-port`, `plain-http-response`, `verify`, `verify-hostname`, `cert-pin-sha256`, `cert-check-rate`, `min-tls-version`; parses `reuse-session`, `cipher`, `prefer-server-cipher`, `curves`, `fingerprint`, `key-log` |
| `websocket.*` | Compatible | `enabled`, `path`, `host` (alias `hostname`), `plain`, `plain-addr`, `plain-port` |
| `transport-plugin` | Compatible | `{ enabled: true, type: plaintext }` maps to `ws_plain` |
| `mux.*` | Compatible | Merges `frame-min`, `frame-max`, `keepalive-jitter` into `shaping` when unset |
| `reverse.*` | Compatible | `users` accepts both list and map forms; `allow-ports` accepts mixed integers and range strings (e.g. `[27061, "27062-27065"]`) |
| Tier 3 sections (`router`, `api`, `mysql`, `shadowsocks`, `shadowtls`, `reality`, etc.) | Safely ignored | Logs a `WARN` without failing startup |

## systemd Swap Example

```bash
# 1. Stage binary and check config
install -m 0755 ./trojan-rs /usr/local/bin/trojan-rs.new
/usr/local/bin/trojan-rs.new --config /etc/tg-ops/config.yaml --check-config

# 2. Backup Go binary and swap inode atomically
cp -a /usr/local/bin/tg-ops /usr/local/bin/tg-ops.go.bak
mv /usr/local/bin/trojan-rs.new /usr/local/bin/trojan-rs

# 3. Update ExecStart (-config -> --config)
#    ExecStart=/usr/local/bin/trojan-rs --config /etc/tg-ops/config.yaml
systemctl daemon-reload
systemctl restart tg-ops.service

# 4. Verify service and listening ports
systemctl status tg-ops.service --no-pager
journalctl -u tg-ops.service -n 50 --no-pager
```

### Rollback

```bash
cp -a /usr/local/bin/tg-ops.go.bak /usr/local/bin/tg-ops.rollback
mv /usr/local/bin/tg-ops.rollback /usr/local/bin/tg-ops
# Revert ExecStart back to -config, then:
systemctl daemon-reload && systemctl restart tg-ops.service
```

## Concurrency Tuning Note

Defaults are `max-handshake-concurrency: 256` and `max-fallback-concurrency: 256`. This protects memory and CPU during probe bursts. If a server must absorb `C512`–`C1000` simultaneous full TLS handshakes without shedding excess connections, raise `max-handshake-concurrency` to `1024`.
