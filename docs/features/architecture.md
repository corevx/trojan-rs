# 5 Crate 架构与安全设计

`trojan-rs` 采用 5 Crate Rust Workspace（`edition = "2024"`），将协议编解码、WebSocket、多路复用、TLS 传输层与进程入口解耦，确保核心逻辑零 `unsafe`、可独立测试与审计。

## Workspace 分层结构

```text
trojan-rs/
├── crates/
│   ├── trojan-proto     # 协议头/UDP/simplesocks、SHA-224 鉴权、RewindStream、reverse 5 帧控制、PortRegistry、IpQuotaTracker
│   ├── ws-lite          # 零拷贝 RFC 6455 编解码，兼容 v1.1.0 ws_plain 非 UTF-8 TextFrame(0x1) 读取
│   ├── smux-shaped      # smux v1/v2 多路复用、ChaCha20Rng frameshape、单任务无锁双工 io_loop、Stream::into_split()
│   └── transport-tls    # tokio-rustls（aws-lc-rs / tls-ring）、HotReloadCertResolver、cert_pin_sha256、TLS/HTTP/Trojan 单次读分流
└── bins/
    └── trojan-rs        # 统一 CLI（server / client / cascade）、独立 accept 线程、listen(4096)、64 KiB 转发缓冲、优雅停机
```

## 7 条安全红线

1. **禁止 `unsafe` 代码**：Workspace 根 `Cargo.toml` 强制配置 `[workspace.lints.rust] unsafe_code = "forbid"`。
2. **禁止隐式 panic**：强制配置 `unwrap_used = "deny"`、`expect_used = "deny"`、`indexing_slicing = "deny"`。
3. **口令与私钥内存清零**：密码与 PEM 私钥均使用 `Zeroizing` / `ZeroizeOnDrop` 封装；`SecretField` 的 `Debug` 始终输出 `"[REDACTED]"`。
4. **恒定时间鉴权与哈希脱敏**：`Authenticator` 使用 `ConstantTimeEq` 比较 56B SHA-224 hex 摘要；日志仅记录 8B 前缀，严禁输出明文密码或完整哈希。
5. **证书钉扎禁用 TLS 1.3 会话恢复**：启用 `cert_pin_sha256` 时显式禁用 TLS 1.3 session resumption，避免重连绕过证书钉扎校验。
6. **受控资源边界**：全局握手信号量（默认 `256`）、独立回落信号量（默认 `256`）、30s 握手硬超时、`pending_ctrl = 32`、有限 `pending_fins` 与 `max_conns_per_port = 128`。
7. **无损抗探测回落**：64 KiB `RewindStream` 与 `HeaderScanner` 配合 `2.5s` 短嗅探窗口，确保 `GET /`、`DEAD /` 及 4 KiB 大请求头在同速回落后完整保留响应（支持客户端 TCP 半关闭）。

## 关键模块实现亮点

### `ws-lite`：RFC 6455 与历史 `v1.1.0` 兼容

- 增量式帧读取防止畸形超大长度字段触发 OOM；
- 严格拒绝握手头中的 CRLF/NUL 注入；
- 读侧接受 `BinaryFrame(0x2)` 与非 UTF-8 `TextFrame(0x1)`，无缝兼容早期 `trojan-go v1.1.0` `ws_plain` 客户端；写侧合并帧头与载荷为 `opBinary`。

### `smux-shaped`：反 DPI `frameshape` 与无锁双工 `io_loop`

- 完整支持 `smux v1`（`Cmd=0x04`）与 `smux v2`（`Cmd=0x05`），严格校验服务端奇 `sid` / 客户端偶 `sid`；
- 基于 `ChaCha20Rng` 的 `frameshape`（`frame-min`、`frame-max`、`keepalive-jitter`），并采用单缓冲 `[8B hdr | payload]` 写出，避免暴露固定 8B TLS record 指纹；
- 单任务无锁双工 `io_loop`（`pop_batch(16)`）消除底层 `TlsStream` 的 `BiLock` 争用；读侧背压暂停期间写路径仍无条件排出 `cmdPSH`/`cmdFIN`/`cmdUPD`/`cmdNOP`；
- 原生 `Stream::into_split() -> (StreamReadHalf, StreamWriteHalf)`，FIFO `VecDeque<Waker>` `pop_front()` 单唤醒消除惊群；`ClearFlagOnDrop` 守护 `rx_stream_stalled` 防止 v1 保活误杀。

### `transport-tls`：单次读分流与无锁证书热更新

- `accept_tls_or_fallback`（`[0u8; 512]`）与 `demux_http_or_trojan`（`[0u8; 64]`）均采用单次读 sniff，减少首包系统调用；
- `HotReloadCertResolver` 将读路径 `active_key: RwLock<Arc<CertifiedKey>>` 与重载路径 `snapshot: Mutex<FileSnapshot>` + `generation: AtomicU64` 解耦，磁盘 I/O 与 PEM 解析零阻塞热握手；文件快照仅保存 SHA-256 摘要，私钥读取即以 `Zeroizing` 清零。

### `bins/trojan-rs`：高并发接入与优雅停机

- `bind_high_backlog_listener` 设置 `SO_REUSEADDR` 与 `listen(4096)`；
- 独立 OS accept 线程运行 `current_thread` Tokio I/O 运行时（含 `EMFILE` 20ms 退避），通过 `main_handle.spawn` 分发连接；
- `event_interval(31)` / `global_queue_interval(31)` 与 `64 KiB` 双向转发缓冲优化多流调度；
- `reverse` 模式支持 5 帧控制协议（`BindReq`/`BindResp`/`UnbindReq`/`Ping`/`Pong`），会话断开或 `OpenStream()` 失败时彻底回收全部监听端口所有权，可选 `same_user_preempt`（带 60s 跨 IP 抢占告警）。
