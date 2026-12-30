# 从 `trojan-go-next` 迁移

`corevx/trojan-go-next` 已停留在 `v1.5.1` 并正式弃用。`trojan-rs` 对 `/etc/tg-ops/config.yaml` 以及标准 `trojan-go` YAML/JSON 提供**配置零改动兼容**，同时修复了重定向半关闭截断与高并发内存开销问题。

## 迁移前核对清单

1. **校验旧配置**：使用 `trojan-rs --config /etc/tg-ops/config.yaml --check-config` 验证配置文件能被正确解析，且无关键字段缺失。
2. **更新 CLI 启动参数**：`trojan-go` 使用 `-config`，`trojan-rs` 使用 `-c` 或 `--config`。
3. **原子替换并保留 `.bak`**：不要直接覆盖正在运行的二进制（会触发 `Text file busy`），采用 `cp` 新文件后 `mv` 换 inode，并保留旧 Go 二进制备份以便随时回滚。

## 配置字段兼容明细

| 配置项 | 兼容状态 | 说明 |
|---|---|---|
| `run-type` / `run_type` | 完全兼容 | 支持 `server`、`client`、`cascade` |
| `local-addr` / `local-port` / `remote-addr` / `remote-port` | 完全兼容 | 同时支持 `kebab-case` 与 `snake_case` |
| `password` | 完全兼容 | 内部由 `SecretField(Zeroizing<String>)` 封装，日志脱敏 |
| `log-level` | 完全兼容 | 支持整数 `0..=5`（映射至 `trace`..`off`）与字符串 |
| `ip-limit` | 完全兼容 | 接入 `IpQuotaTracker`（默认 `0` 表示不限制） |
| `ssl.*` | 兼容 | 支持 `cert`、`key`、`sni`、`alpn`、`fallback-addr`、`fallback-port`、`plain-http-response`、`verify`、`verify-hostname`、`cert-pin-sha256`、`cert-check-rate`、`min-tls-version`；兼容解析 `reuse-session`、`cipher`、`prefer-server-cipher`、`curves`、`fingerprint`、`key-log` |
| `websocket.*` | 兼容 | 支持 `enabled`、`path`、`host`（及别名 `hostname`）、`plain`、`plain-addr`、`plain-port` |
| `transport-plugin` | 兼容 | `{ enabled: true, type: plaintext }` 自动映射为 `ws_plain` |
| `mux.*` | 兼容 | 其中的 `frame-min`、`frame-max`、`keepalive-jitter` 在 `shaping` 未设置时自动合并 |
| `reverse.*` | 兼容 | `users` 支持 YAML/JSON **列表**与**映射**两种格式；`allow-ports` 支持单端口整数与区间字符串混写（如 `[27061, "27062-27065"]`） |
| Tier 3 扩展段（`router`、`api`、`mysql`、`shadowsocks`、`shadowtls`、`reality` 等） | 安全忽略 | 启动时打印 `WARN` 日志提示已忽略，不阻塞服务启动 |

## 平滑切换示例（systemd）

```bash
# 1. 放置新二进制并校验配置
install -m 0755 ./trojan-rs /usr/local/bin/trojan-rs.new
/usr/local/bin/trojan-rs.new --config /etc/tg-ops/config.yaml --check-config

# 2. 原子替换并保留旧版本备份
cp -a /usr/local/bin/tg-ops /usr/local/bin/tg-ops.go.bak
mv /usr/local/bin/trojan-rs.new /usr/local/bin/trojan-rs

# 3. 修改 systemd unit 中的 ExecStart（注意 -config 改为 --config）
#    ExecStart=/usr/local/bin/trojan-rs --config /etc/tg-ops/config.yaml
systemctl daemon-reload
systemctl restart tg-ops.service

# 4. 核验服务与端口状态
systemctl status tg-ops.service --no-pager
journalctl -u tg-ops.service -n 50 --no-pager
```

### 回滚方案

如果切换后需要回退至 `trojan-go-next v1.5.1`：

```bash
cp -a /usr/local/bin/tg-ops.go.bak /usr/local/bin/tg-ops.rollback
mv /usr/local/bin/tg-ops.rollback /usr/local/bin/tg-ops
# 将 ExecStart 改回 -config 后执行：
systemctl daemon-reload && systemctl restart tg-ops.service
```

## 并发上限调优提示

`trojan-rs` 默认 `max-handshake-concurrency: 256`、`max-fallback-concurrency: 256`。在常规 `tg-ops` 场景下默认值即可在突发扫描时稳定保护内存与 CPU；如果服务端需要承受 `C512`–`C1000` 级别瞬间全量 TLS 握手洪峰且不触发限流拒绝，可显式调高至 `1024`。
