#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};
use ws_lite::{
    ClientConfig, RejectReason, ServerConfig, ServerHandshakeOutcome, WsStream, accept,
    accept_with_preread, compute_accept_key, connect,
};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn build_client_frame(opcode: u8, fin: bool, rsv: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    let b0 = (if fin { 0x80 } else { 0x00 }) | (rsv << 4) | (opcode & 0x0F);
    out.push(b0);
    let mask_bit = if masked { 0x80 } else { 0x00 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    let key = [0x12u8, 0x34, 0x56, 0x78];
    if masked {
        out.extend_from_slice(&key);
        for (i, b) in payload.iter().enumerate() {
            let k = key.get(i & 3).copied().unwrap_or(0);
            out.push(b ^ k);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

#[test]
fn rfc6455_accept_key_vector() {
    assert_eq!(
        compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[tokio::test]
async fn handshake_and_binary_roundtrip_with_pipelined_data() -> TestResult {
    let (client_io, server_io) = duplex(64 * 1024);
    let srv_cfg = ServerConfig {
        path: Some("/ops".to_string()),
        host: Some("frp.example.com".to_string()),
        ..Default::default()
    };
    let cli_cfg = ClientConfig::new("frp.example.com:443", "/ops?v=1");

    let srv_task = tokio::spawn(async move {
        let outcome = accept(server_io, &srv_cfg).await?;
        let ServerHandshakeOutcome::Accepted(mut ws) = outcome else {
            return Err("expected accepted handshake".into());
        };
        let mut buf = vec![0u8; 4096];
        let n = ws.read(&mut buf).await?;
        let received = buf.get(..n).ok_or("bad slice")?;
        ws.write_all(received).await?;
        ws.flush().await?;
        ws.shutdown().await?;
        Ok::<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>(received.to_vec())
    });

    let mut cli_ws = connect(client_io, &cli_cfg).await?;
    let payload: Vec<u8> = (0..1024u32).map(|i| (i & 0xFF) as u8).collect();
    cli_ws.write_all(&payload).await?;
    cli_ws.flush().await?;

    let mut echoed = vec![0u8; payload.len()];
    cli_ws.read_exact(&mut echoed).await?;
    assert_eq!(echoed, payload);

    // Server shutdown sends Close frame; client reads EOF.
    let mut tail = [0u8; 16];
    let n = cli_ws.read(&mut tail).await?;
    assert_eq!(n, 0);

    let srv_got = srv_task.await??;
    assert_eq!(srv_got, payload);
    Ok(())
}

#[tokio::test]
async fn non_ws_large_http_request_replayed_losslessly() -> TestResult {
    let (mut client_io, server_io) = duplex(32 * 1024);
    let mut big_req = String::from("GET /index.html HTTP/1.1\r\nHost: example.com\r\n");
    // Build a >8 KiB HTTP request (exceeds Go's buggy 512B buffer).
    let val = "x".repeat(900);
    for i in 0..10 {
        big_req.push_str(&format!("X-Header-{i}: {val}\r\n"));
    }
    big_req.push_str("\r\n");
    assert!(big_req.len() > 8 * 1024);

    let req_bytes = big_req.as_bytes().to_vec();
    let write_task = tokio::spawn(async move {
        client_io.write_all(&req_bytes).await?;
        Ok::<(), io::Error>(())
    });

    let cfg = ServerConfig {
        path: Some("/ws".to_string()),
        ..Default::default()
    };
    let outcome = accept(server_io, &cfg).await?;
    write_task.await??;

    match outcome {
        ServerHandshakeOutcome::Rejected { preread, reason, .. } => {
            assert_eq!(reason, RejectReason::NotWebSocketUpgrade);
            assert_eq!(preread.as_ref(), big_req.as_bytes());
        }
        _ => return Err("expected Rejected outcome".into()),
    }
    Ok(())
}

#[tokio::test]
async fn accept_with_preread_preserves_pipelined_ws_frame() -> TestResult {
    let (mut client_io, server_io) = duplex(8192);
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let mut req = format!(
        "GET /ws HTTP/1.1\r\n\
         Host: localhost\r\n\
         Upgrade: websocket\r\n\
         Connection: keep-alive, Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    )
    .into_bytes();
    let pipelined = build_client_frame(0x2, true, 0, b"pipelined-bytes", true);
    req.extend_from_slice(&pipelined);

    let cfg = ServerConfig {
        path: Some("/ws".to_string()),
        ..Default::default()
    };
    let resp_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let n = client_io.read(&mut buf).await?;
        Ok::<Vec<u8>, io::Error>(buf.get(..n).unwrap_or(&[]).to_vec())
    });

    let outcome = accept_with_preread(server_io, &req, &cfg).await?;
    let resp = resp_task.await??;
    let resp_str = std::str::from_utf8(&resp)?;
    assert!(resp_str.contains("101 Switching Protocols"));

    let ServerHandshakeOutcome::Accepted(mut ws) = outcome else {
        return Err("expected Accepted".into());
    };
    let mut got = [0u8; 32];
    let n = ws.read(&mut got).await?;
    assert_eq!(got.get(..n), Some(b"pipelined-bytes".as_slice()));
    Ok(())
}

#[tokio::test]
async fn missing_ws_key_returns_400_bad_request() -> TestResult {
    let (mut client_io, server_io) = duplex(4096);
    let req = b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    let writer = tokio::spawn(async move {
        client_io.write_all(req).await?;
        let mut resp = vec![0u8; 256];
        let n = client_io.read(&mut resp).await?;
        Ok::<Vec<u8>, io::Error>(resp.get(..n).unwrap_or(&[]).to_vec())
    });
    let cfg = ServerConfig {
        path: Some("/ws".to_string()),
        ..Default::default()
    };
    let outcome = accept(server_io, &cfg).await?;
    assert!(matches!(outcome, ServerHandshakeOutcome::BadRequest(_)));
    let resp = writer.await??;
    assert!(std::str::from_utf8(&resp)?.starts_with("HTTP/1.1 400 Bad Request"));
    Ok(())
}

#[tokio::test]
async fn legacy_v110_non_utf8_text_frame_accepted_and_writes_binary() -> TestResult {
    let (mut client_io, server_io) = duplex(8192);
    let mut srv = WsStream::new_server(server_io, BytesMut::new(), true);

    // Non-UTF-8 raw binary payload inside opText(0x1) (trojan-go v1.1.0 ws_plain quirk).
    let raw_smux: &[u8] = &[0x01, 0x02, 0xFF, 0xFE, 0x80, 0xC0, 0xAF, 0x00, 0x7F];
    let frame = build_client_frame(0x1, true, 0, raw_smux, true);
    client_io.write_all(&frame).await?;

    let mut got = [0u8; 64];
    let n = srv.read(&mut got).await?;
    assert_eq!(got.get(..n), Some(raw_smux));

    // Verify server always writes opBinary(0x2), unmasked.
    srv.write_all(raw_smux).await?;
    srv.flush().await?;
    let mut wire = vec![0u8; 64];
    let wn = client_io.read(&mut wire).await?;
    let slice = wire.get(..wn).ok_or("bad slice")?;
    assert_eq!(slice.first(), Some(&0x82)); // FIN + opBinary
    assert_eq!(slice.get(1), Some(&(raw_smux.len() as u8))); // unmasked
    assert_eq!(slice.get(2..), Some(raw_smux));
    Ok(())
}

#[tokio::test]
async fn ping_auto_pong_and_fragmented_data_with_interleaved_ping() -> TestResult {
    let (mut client_io, server_io) = duplex(8192);
    let mut srv = WsStream::new_server(server_io, BytesMut::new(), true);

    let ping1 = build_client_frame(0x9, true, 0, b"hello", true);
    let frag1 = build_client_frame(0x1, false, 0, &[0xFF, 0x01, 0x02], true); // non-UTF-8 text frag
    let ping2 = build_client_frame(0x9, true, 0, b"mid", true);
    let frag2 = build_client_frame(0x0, true, 0, &[0xFE, 0x03, 0x04], true);

    let mut batch = Vec::new();
    batch.extend_from_slice(&ping1);
    batch.extend_from_slice(&frag1);
    batch.extend_from_slice(&ping2);
    batch.extend_from_slice(&frag2);
    client_io.write_all(&batch).await?;

    let mut got = Vec::new();
    while got.len() < 6 {
        let mut tmp = [0u8; 16];
        let n = srv.read(&mut tmp).await?;
        assert!(n > 0);
        got.extend_from_slice(tmp.get(..n).ok_or("bad slice")?);
    }
    assert_eq!(got, vec![0xFF, 0x01, 0x02, 0xFE, 0x03, 0x04]);

    let mut pong_buf = vec![0u8; 64];
    let pn = client_io.read(&mut pong_buf).await?;
    let p = pong_buf.get(..pn).ok_or("bad slice")?;
    // First pong: 0x8A 0x05 "hello"
    assert_eq!(p.get(..7), Some(b"\x8a\x05hello".as_slice()));
    // Second pong: 0x8A 0x03 "mid"
    assert_eq!(p.get(7..12), Some(b"\x8a\x03mid".as_slice()));
    Ok(())
}

#[tokio::test]
async fn rejects_malformed_frames_and_huge_declared_length_without_oom() -> TestResult {
    // 1. RSV bits non-zero.
    {
        let (mut c, s) = duplex(1024);
        let mut srv = WsStream::new_server(s, BytesMut::new(), true);
        c.write_all(&build_client_frame(0x2, true, 0b010, b"x", true))
            .await?;
        let mut b = [0u8; 8];
        assert!(srv.read(&mut b).await.is_err());
    }
    // 2. Fragmented Ping control frame.
    {
        let (mut c, s) = duplex(1024);
        let mut srv = WsStream::new_server(s, BytesMut::new(), true);
        c.write_all(&build_client_frame(0x9, false, 0, b"p", true))
            .await?;
        let mut b = [0u8; 8];
        assert!(srv.read(&mut b).await.is_err());
    }
    // 3. Fragmented Close control frame.
    {
        let (mut c, s) = duplex(1024);
        let mut srv = WsStream::new_server(s, BytesMut::new(), true);
        c.write_all(&build_client_frame(0x8, false, 0, b"", true))
            .await?;
        let mut b = [0u8; 8];
        assert!(srv.read(&mut b).await.is_err());
    }
    // 4. Control frame > 125 bytes.
    {
        let (mut c, s) = duplex(1024);
        let mut srv = WsStream::new_server(s, BytesMut::new(), true);
        let mut raw = vec![0x89u8, 0x80 | 126, 0x00, 0x80, 1, 2, 3, 4];
        raw.extend_from_slice(&[0u8; 128]);
        c.write_all(&raw).await?;
        let mut b = [0u8; 8];
        assert!(srv.read(&mut b).await.is_err());
    }
    // 5. Unmasked client frame rejected by default.
    {
        let (mut c, s) = duplex(1024);
        let mut srv = WsStream::new_server(s, BytesMut::new(), true);
        c.write_all(&build_client_frame(0x2, true, 0, b"abc", false))
            .await?;
        let mut b = [0u8; 8];
        assert!(srv.read(&mut b).await.is_err());
    }
    // 6. Huge 64-bit declared length rejected instantly without allocating.
    {
        let (mut c, s) = duplex(1024);
        let mut srv = WsStream::new_server(s, BytesMut::new(), true);
        let mut hdr = [0u8; 14];
        hdr[0] = 0x82;
        hdr[1] = 0x80 | 127;
        let huge = 100u64 * 1024 * 1024 * 1024;
        if let Some(dst) = hdr.get_mut(2..10) {
            dst.copy_from_slice(&huge.to_be_bytes());
        }
        c.write_all(&hdr).await?;
        let mut b = [0u8; 8];
        assert!(srv.read(&mut b).await.is_err());
    }
    // 7. Masked server frame rejected by client.
    {
        let (mut s, c) = duplex(1024);
        let mut cli = WsStream::new_client(c, BytesMut::new());
        s.write_all(&build_client_frame(0x2, true, 0, b"abc", true))
            .await?;
        let mut b = [0u8; 8];
        assert!(cli.read(&mut b).await.is_err());
    }
    // 8. Unexpected continuation frame.
    {
        let (mut c, s) = duplex(1024);
        let mut srv = WsStream::new_server(s, BytesMut::new(), true);
        c.write_all(&build_client_frame(0x0, true, 0, b"abc", true))
            .await?;
        let mut b = [0u8; 8];
        assert!(srv.read(&mut b).await.is_err());
    }
    Ok(())
}

/// Records the exact size of every `poll_write` call to verify coalescing.
struct WriteRecorder {
    sizes: Arc<Mutex<Vec<usize>>>,
}

impl AsyncRead for WriteRecorder {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for WriteRecorder {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Ok(mut g) = self.sizes.lock() {
            g.push(buf.len());
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn coalesced_single_write_header_plus_payload() -> TestResult {
    let sizes = Arc::new(Mutex::new(Vec::new()));
    let rec = WriteRecorder {
        sizes: Arc::clone(&sizes),
    };
    let mut srv = WsStream::new_server(rec, BytesMut::new(), true);
    let payload = vec![0xABu8; 1024];
    srv.write_all(&payload).await?;
    srv.flush().await?;
    let recorded = sizes.lock().map_err(|_| "lock poisoned")?.clone();
    // 4B server header (2 + 2 ext len) + 1024B payload in ONE write.
    assert_eq!(recorded, vec![4 + 1024]);

    let cli_sizes = Arc::new(Mutex::new(Vec::new()));
    let cli_rec = WriteRecorder {
        sizes: Arc::clone(&cli_sizes),
    };
    let mut cli = WsStream::new_client(cli_rec, BytesMut::new());
    cli.write_all(&payload).await?;
    cli.flush().await?;
    let cli_recorded = cli_sizes.lock().map_err(|_| "lock poisoned")?.clone();
    // 8B client header (2 + 2 ext len + 4 mask) + 1024B payload in ONE write.
    assert_eq!(cli_recorded, vec![8 + 1024]);
    Ok(())
}

#[tokio::test]
async fn close_frame_replies_with_close_and_eof() -> TestResult {
    let (mut client_io, server_io) = duplex(1024);
    let mut srv = WsStream::new_server(server_io, BytesMut::new(), true);
    client_io
        .write_all(&build_client_frame(0x8, true, 0, &1000u16.to_be_bytes(), true))
        .await?;

    let mut buf = [0u8; 16];
    let n = srv.read(&mut buf).await?;
    assert_eq!(n, 0);

    let mut close_resp = [0u8; 16];
    let rn = client_io.read(&mut close_resp).await?;
    assert_eq!(close_resp.get(..rn), Some([0x88, 0x02, 0x03, 0xE8].as_slice()));
    Ok(())
}

#[tokio::test]
async fn streaming_fragmented_message_over_limit_rejected() -> TestResult {
    let (mut client_io, server_io) = duplex(4096);
    let mut srv = WsStream::new_server(server_io, BytesMut::new(), true).with_max_message_size(100);
    let f1 = build_client_frame(0x2, false, 0, &[1u8; 60], true);
    let f2 = build_client_frame(0x0, true, 0, &[2u8; 50], true); // total 110 > 100
    client_io.write_all(&f1).await?;
    client_io.write_all(&f2).await?;

    let mut buf = [0u8; 128];
    let _ = srv.read(&mut buf).await?; // delivers first 60B chunk
    let res = srv.read(&mut buf).await;
    assert!(res.is_err());
    Ok(())
}

/// Simulates a stalled peer (writes always return `Pending`) so we can verify
/// `pending_ctrl` stays bounded under Ping flood while still emitting `OP_CLOSE`.
struct BlockedWriteStream {
    incoming: Vec<u8>,
    pos: usize,
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
    blocked: Arc<std::sync::atomic::AtomicBool>,
}

impl AsyncRead for BlockedWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let rem = self.incoming.len().saturating_sub(self.pos);
        if rem == 0 {
            return Poll::Pending;
        }
        let take = rem.min(buf.remaining());
        let end = self.pos.saturating_add(take);
        if let Some(slice) = self.incoming.get(self.pos..end) {
            buf.put_slice(slice);
            self.pos = end;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BlockedWriteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.blocked.load(std::sync::atomic::Ordering::Acquire) {
            return Poll::Pending;
        }
        if let Ok(mut g) = self.writes.lock() {
            g.push(buf.to_vec());
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.blocked.load(std::sync::atomic::Ordering::Acquire) {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn ping_flood_bounds_pending_ctrl_and_preserves_close() -> TestResult {
    let mut incoming = Vec::new();
    // 100 Pings followed by a Close frame while write side is blocked.
    for i in 0..100u8 {
        incoming.extend_from_slice(&build_client_frame(0x9, true, 0, &[i], true));
    }
    incoming.extend_from_slice(&build_client_frame(0x8, true, 0, &1000u16.to_be_bytes(), true));

    let writes = Arc::new(Mutex::new(Vec::new()));
    let blocked = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let stream = BlockedWriteStream {
        incoming,
        pos: 0,
        writes: Arc::clone(&writes),
        blocked: Arc::clone(&blocked),
    };
    let mut srv = WsStream::new_server(stream, BytesMut::new(), true);
    let mut buf = [0u8; 32];
    let n = srv.read(&mut buf).await?;
    assert_eq!(n, 0); // Close returned EOF

    // Unblock writes and flush queued control frames.
    blocked.store(false, std::sync::atomic::Ordering::Release);
    srv.flush().await?;

    let frames = writes.lock().map_err(|_| "lock poisoned")?.clone();
    assert!(
        frames.len() <= ws_lite::MAX_PENDING_CTRL_FRAMES,
        "expected <= {} queued ctrl frames, got {}",
        ws_lite::MAX_PENDING_CTRL_FRAMES,
        frames.len()
    );
    let last_opcode = frames.last().and_then(|f| f.first()).copied();
    assert_eq!(last_opcode, Some(0x88)); // OP_CLOSE preserved!
    Ok(())
}

#[tokio::test]
async fn client_connect_rejects_crlf_injection() -> TestResult {
    let (c1, _s1) = duplex(1024);
    let bad_path = ClientConfig::new("example.com", "/ws\r\nX-Evil: 1");
    assert!(connect(c1, &bad_path).await.is_err());

    let (c2, _s2) = duplex(1024);
    let bad_host = ClientConfig::new("example.com\r\nX-Evil: 1", "/ws");
    assert!(connect(c2, &bad_host).await.is_err());

    let (c3, _s3) = duplex(1024);
    let mut bad_origin = ClientConfig::new("example.com", "/ws");
    bad_origin.origin = Some("https://example.com\r\nInjected: yes".to_string());
    assert!(connect(c3, &bad_origin).await.is_err());
    Ok(())
}

#[tokio::test]
async fn partial_write_flushes_on_poll_read() -> TestResult {
    struct OneShotBlockWriter {
        incoming: Vec<u8>,
        pos: usize,
        writes: Arc<Mutex<Vec<u8>>>,
        block_next: bool,
    }
    impl AsyncRead for OneShotBlockWriter {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos < self.incoming.len() {
                let take = (self.incoming.len() - self.pos).min(buf.remaining());
                if let Some(s) = self.incoming.get(self.pos..self.pos + take) {
                    buf.put_slice(s);
                }
                self.pos += take;
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }
    impl AsyncWrite for OneShotBlockWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.block_next {
                self.block_next = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Ok(mut w) = self.writes.lock() {
                w.extend_from_slice(buf);
            }
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let writes = Arc::new(Mutex::new(Vec::new()));
    let inner = OneShotBlockWriter {
        incoming: Vec::new(),
        pos: 0,
        writes: Arc::clone(&writes),
        block_next: true,
    };
    let mut srv = WsStream::new_server(inner, BytesMut::new(), true);
    // Write returns Ok immediately while inner blocked; frame remains in write_buf.
    let n = srv.write(b"hello").await?;
    assert_eq!(n, 5);
    assert!(writes.lock().map_err(|_| "lock")?.is_empty());

    // Calling poll_read MUST drain write_buf even with no pending_ctrl frames.
    let mut rb = [0u8; 16];
    let _ = tokio::time::timeout(std::time::Duration::from_millis(20), srv.read(&mut rb)).await;
    let drained = writes.lock().map_err(|_| "lock")?.clone();
    assert_eq!(drained.as_slice(), &[0x82, 5, b'h', b'e', b'l', b'l', b'o']);
    Ok(())
}

#[tokio::test]
async fn rejects_excessive_empty_continuation_frames() -> TestResult {
    let (mut client_io, server_io) = duplex(8192);
    let mut srv = WsStream::new_server(server_io, BytesMut::new(), true);
    let mut batch = build_client_frame(0x2, false, 0, &[], true);
    for _ in 0..20 {
        batch.extend_from_slice(&build_client_frame(0x0, false, 0, &[], true));
    }
    client_io.write_all(&batch).await?;
    let mut buf = [0u8; 32];
    assert!(srv.read(&mut buf).await.is_err());
    Ok(())
}

#[tokio::test]
async fn strict_http11_rejects_dup_host_and_checks_ws_version_after_key() -> TestResult {
    let cfg = ServerConfig {
        path: Some("/ws".to_string()),
        host: Some("example.com".to_string()),
        ..Default::default()
    };

    // Duplicate Host header -> Rejected(NotHttp).
    let (mut c1, s1) = duplex(4096);
    c1.write_all(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nHost: evil.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await?;
    assert!(matches!(
        accept(s1, &cfg).await?,
        ServerHandshakeOutcome::Rejected {
            reason: RejectReason::NotHttp,
            ..
        }
    ));

    // Invalid Sec-WebSocket-Version -> 400 BadRequest.
    let (mut c2, s2) = duplex(4096);
    c2.write_all(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 12\r\n\r\n",
    )
    .await?;
    assert!(matches!(
        accept(s2, &cfg).await?,
        ServerHandshakeOutcome::BadRequest(_)
    ));

    // Invalid non-numeric Host port -> Rejected(HostMismatch).
    let (mut c3, s3) = duplex(4096);
    c3.write_all(
        b"GET /ws HTTP/1.1\r\nHost: example.com:notaport\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await?;
    assert!(matches!(
        accept(s3, &cfg).await?,
        ServerHandshakeOutcome::Rejected {
            reason: RejectReason::HostMismatch,
            ..
        }
    ));

    // IPv6 bracketed Host with port matches bare IPv6 expected host.
    let v6_cfg = ServerConfig {
        path: Some("/ws".to_string()),
        host: Some("::1".to_string()),
        ..Default::default()
    };
    let (mut c4, s4) = duplex(4096);
    c4.write_all(
        b"GET /ws HTTP/1.1\r\nHost: [::1]:443\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await?;
    assert!(matches!(
        accept(s4, &v6_cfg).await?,
        ServerHandshakeOutcome::Accepted(_)
    ));
    Ok(())
}

#[tokio::test]
async fn truncated_frame_eof_returns_unexpected_eof() -> TestResult {
    let (mut client_io, server_io) = duplex(1024);
    let mut srv = WsStream::new_server(server_io, BytesMut::new(), true);
    client_io.write_all(&[0x82, 0x85, 0x01]).await?;
    drop(client_io);
    let mut buf = [0u8; 16];
    let err = srv.read(&mut buf).await.err().ok_or("expected EOF error")?;
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    Ok(())
}

#[tokio::test]
async fn allows_multiple_connection_header_lines() -> TestResult {
    let cfg = ServerConfig {
        path: Some("/ws".to_string()),
        host: Some("example.com".to_string()),
        ..Default::default()
    };
    let (mut cli, srv) = duplex(4096);
    cli.write_all(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await?;
    assert!(matches!(
        accept(srv, &cfg).await?,
        ServerHandshakeOutcome::Accepted(_)
    ));
    Ok(())
}
