# 5-Crate Architecture & Security

`trojan-rs` is structured as a 5-crate Rust workspace (`edition = "2024"`), cleanly separating wire codecs, WebSocket, multiplexing, TLS transport, and the CLI runtime.

## Workspace Layout

```text
trojan-rs/
├── crates/
│   ├── trojan-proto     # Trojan/UDP/simplesocks codecs, SHA-224 auth, RewindStream, reverse 5-frame protocol, PortRegistry, IpQuotaTracker
│   ├── ws-lite          # Zero-copy RFC 6455 codec with legacy v1.1.0 ws_plain non-UTF-8 TextFrame(0x1) read compat
│   ├── smux-shaped      # smux v1/v2 mux, ChaCha20Rng frameshape, single-task lock-free duplex io_loop, Stream::into_split()
│   └── transport-tls    # tokio-rustls (aws-lc-rs / tls-ring), HotReloadCertResolver, cert_pin_sha256, single-read TLS/HTTP/Trojan demux
└── bins/
    └── trojan-rs        # Unified CLI (server / client / cascade), dedicated accept thread, listen(4096), 64 KiB relays, graceful shutdown
```

## 7 Security Red Lines

1. **No `unsafe` code**: Workspace enforces `[workspace.lints.rust] unsafe_code = "forbid"`.
2. **No implicit panics**: Workspace enforces `unwrap_used = "deny"`, `expect_used = "deny"`, and `indexing_slicing = "deny"`.
3. **Secret zeroization**: Passwords and PEM private keys use `Zeroizing` / `ZeroizeOnDrop`; `SecretField` `Debug` always prints `"[REDACTED]"`.
4. **Constant-time auth & redacted logs**: `Authenticator` uses `ConstantTimeEq` over 56B SHA-224 hex digests; logs print at most an 8B prefix, never plaintext passwords or full hashes.
5. **Pinning disables TLS 1.3 resumption**: Enabling `cert_pin_sha256` explicitly disables TLS 1.3 session resumption so reconnects cannot bypass pinning.
6. **Bounded resources**: Handshake semaphore (default `256`), separate fallback semaphore (default `256`), 30s hard handshake timeout, `pending_ctrl = 32`, bounded `pending_fins`, and `max_conns_per_port = 128`.
7. **Lossless anti-probe fallback**: 64 KiB `RewindStream` and `HeaderScanner` with a `2.5s` sniff window preserve full HTTP responses even after client TCP half-close.

## Subsystem Highlights

### `ws-lite`
- Incremental frame reads prevent malformed oversized lengths from causing OOM.
- Rejects CRLF/NUL header injection during handshake.
- Accepts `BinaryFrame(0x2)` and non-UTF-8 `TextFrame(0x1)` on read for legacy `trojan-go v1.1.0` `ws_plain` compatibility; coalesces writes as `opBinary`.

### `smux-shaped`
- Implements `smux v1` (`Cmd=0x04`) and `v2` (`Cmd=0x05`) with strict odd/even `sid` parity enforcement.
- `ChaCha20Rng`-driven `frameshape` (`frame-min`, `frame-max`, `keepalive-jitter`) writes single coalesced `[8B hdr | payload]` buffers to avoid fixed 8B TLS record fingerprints.
- Single-task lock-free duplex `io_loop` (`pop_batch(16)`) eliminates `BiLock` contention on `TlsStream`; writes continue draining even when `rx` is backpressured.
- Native `Stream::into_split() -> (StreamReadHalf, StreamWriteHalf)`, FIFO `VecDeque<Waker>` `pop_front()` single-waiter wakeups, and `ClearFlagOnDrop` protecting `rx_stream_stalled`.

### `transport-tls`
- Single-read `accept_tls_or_fallback` (`[0u8; 512]`) and `demux_http_or_trojan` (`[0u8; 64]`).
- `HotReloadCertResolver` separates `active_key: RwLock<Arc<CertifiedKey>>` from `snapshot: Mutex<FileSnapshot>` + `generation: AtomicU64`, keeping disk I/O and PEM parsing off the hot handshake path while storing digest-only snapshots and `Zeroizing` key buffers.

### `bins/trojan-rs`
- `bind_high_backlog_listener` applies `SO_REUSEADDR` and `listen(4096)`.
- Dedicated OS accept thread running a `current_thread` Tokio I/O runtime (20ms `EMFILE` backoff) dispatches accepted sockets via `main_handle.spawn`.
- `event_interval(31)` / `global_queue_interval(31)` and `64 KiB` bidirectional relay buffers.
- Full 5-frame `reverse` control protocol (`BindReq`/`BindResp`/`UnbindReq`/`Ping`/`Pong`), complete listener cleanup on session loss, and optional `same_user_preempt` with 60s cross-IP warning rate limit.
