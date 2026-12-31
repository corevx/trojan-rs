#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use smux_shaped::{
    CMD_FIN, CMD_NOP, CMD_PSH, CMD_SYN, CMD_UPD, Config, HEADER_SIZE, Role, Session, ShapingConfig,
    UpdPayload, Version,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn no_keepalive_cfg(version: Version) -> Config {
    Config {
        version,
        keepalive_disabled: true,
        ..Default::default()
    }
}

#[test]
fn config_validation_matches_go_rules() {
    let mut c = no_keepalive_cfg(Version::V1);
    assert!(c.validate().is_ok());

    c.shaping.frame_min = 1024;
    assert!(c.validate().is_err()); // min without max

    c.shaping.frame_max = 512;
    assert!(c.validate().is_err()); // min > max

    c.shaping.frame_max = 40_000;
    assert!(c.validate().is_err()); // max > max_frame_size (32768)

    c.shaping.frame_max = 16_384;
    assert!(c.validate().is_ok());

    c.shaping.keepalive_jitter = -0.1;
    assert!(c.validate().is_err());
    c.shaping.keepalive_jitter = 1.0;
    assert!(c.validate().is_err());
    c.shaping.keepalive_jitter = 0.2;
    assert!(c.validate().is_ok());
}

#[test]
fn role_sid_parity_rules() {
    assert!(Role::Client.is_valid_local_sid(1));
    assert!(Role::Client.is_valid_local_sid(3));
    assert!(!Role::Client.is_valid_local_sid(0));
    assert!(!Role::Client.is_valid_local_sid(2));

    assert!(Role::Server.is_valid_local_sid(2));
    assert!(Role::Server.is_valid_local_sid(4));
    assert!(!Role::Server.is_valid_local_sid(0));
    assert!(!Role::Server.is_valid_local_sid(1));

    assert!(Role::Client.is_valid_remote_sid(2));
    assert!(!Role::Client.is_valid_remote_sid(1));
    assert!(Role::Server.is_valid_remote_sid(1));
    assert!(!Role::Server.is_valid_remote_sid(2));
}

#[tokio::test]
async fn v1_and_v2_concurrent_multistream_roundtrip() -> TestResult {
    for version in [Version::V1, Version::V2] {
        let (c_io, s_io) = duplex(64 * 1024);
        let cli = Arc::new(Session::client(c_io, no_keepalive_cfg(version))?);
        let srv = Arc::new(Session::server(s_io, no_keepalive_cfg(version))?);

        const STREAMS: usize = 8;
        const SIZE: usize = 300 * 1024; // > 256 KiB window to exercise v2 cmdUPD!

        let srv_task = tokio::spawn({
            let srv = Arc::clone(&srv);
            async move {
                let mut tasks = Vec::new();
                for _ in 0..STREAMS {
                    let mut st = srv.accept_stream().await?;
                    assert_eq!(st.id() & 1, 1); // peer is Client -> odd sid
                    tasks.push(tokio::spawn(async move {
                        let mut buf = Vec::new();
                        st.read_to_end(&mut buf).await?;
                        st.write_all(&buf).await?;
                        st.shutdown().await?;
                        Ok::<(u32, usize), Box<dyn std::error::Error + Send + Sync>>((
                            st.id(),
                            buf.len(),
                        ))
                    }));
                }
                for t in tasks {
                    let (_sid, len) = t.await??;
                    assert_eq!(len, SIZE);
                }
                Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
            }
        });

        let mut cli_tasks = Vec::new();
        for i in 0..STREAMS {
            let cli = Arc::clone(&cli);
            cli_tasks.push(tokio::spawn(async move {
                let st = cli.open_stream().await?;
                let sid = st.id();
                assert_eq!(sid & 1, 1);
                let payload: Vec<u8> = (0..SIZE).map(|k| ((k + i * 31) & 0xFF) as u8).collect();
                let (mut r, mut w) = tokio::io::split(st);
                let write_data = payload.clone();
                let wt = tokio::spawn(async move {
                    w.write_all(&write_data).await?;
                    w.shutdown().await?;
                    Ok::<(), io::Error>(())
                });
                let mut echoed = Vec::with_capacity(SIZE);
                r.read_to_end(&mut echoed).await?;
                wt.await??;
                if echoed != payload {
                    let first_diff = echoed
                        .iter()
                        .zip(payload.iter())
                        .position(|(a, b)| a != b);
                    return Err(format!(
                        "ver={version:?} i={i} sid={sid}: got len={} want len={} first_diff={first_diff:?} got_head={:?} want_head={:?}",
                        echoed.len(),
                        payload.len(),
                        echoed.get(..8),
                        payload.get(..8)
                    )
                    .into());
                }
                Ok::<u32, Box<dyn std::error::Error + Send + Sync>>(sid)
            }));
        }

        let mut sids = HashSet::new();
        for t in cli_tasks {
            let sid = t.await??;
            assert!(sids.insert(sid));
        }
        srv_task.await??;
        cli.close().await;
        srv.close().await;
        assert!(cli.is_closed());
        assert!(srv.is_closed());
    }
    Ok(())
}

#[tokio::test]
async fn reverse_role_server_opens_even_sids() -> TestResult {
    let (agent_io, server_io) = duplex(16 * 1024);
    let agent = Session::server(agent_io, no_keepalive_cfg(Version::V1))?;
    let server = Session::client(server_io, no_keepalive_cfg(Version::V1))?;

    let s1 = agent.open_stream().await?;
    let s2 = agent.open_stream().await?;
    assert_eq!(s1.id(), 2);
    assert_eq!(s2.id(), 4);

    let r1 = server.accept_stream().await?;
    let r2 = server.accept_stream().await?;
    assert_eq!(r1.id(), 2);
    assert_eq!(r2.id(), 4);

    agent.close().await;
    server.close().await;
    Ok(())
}

/// Captures raw wire writes so we can assert:
/// 1. Every single smux frame begins with a single coalesced `[8B hdr | payload]`
///    `poll_write` call (never a lone 8B header followed by payload).
/// 2. `frameshape` produces diverse `cmdPSH` frame sizes within `[frame_min, frame_max]`.
struct WireTap<S> {
    inner: S,
    write_sizes: Arc<Mutex<Vec<(u8, u16, usize)>>>,
    remaining_in_frame: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for WireTap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WireTap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let is_frame_start = self.remaining_in_frame == 0;
        if is_frame_start && let Some(hdr) = buf.get(..HEADER_SIZE) {
            let cmd = hdr.get(1).copied().unwrap_or(255);
            let len_bytes = [
                hdr.get(2).copied().unwrap_or(0),
                hdr.get(3).copied().unwrap_or(0),
            ];
            let frame_len = u16::from_le_bytes(len_bytes);
            if let Ok(mut g) = self.write_sizes.lock() {
                g.push((cmd, frame_len, buf.len()));
            }
            self.remaining_in_frame = HEADER_SIZE + usize::from(frame_len);
        }
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            self.remaining_in_frame = self.remaining_in_frame.saturating_sub(*n);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn frameshape_distribution_and_coalesced_single_write() -> TestResult {
    let (c_io, s_io) = duplex(128 * 1024);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let tap = WireTap {
        inner: c_io,
        write_sizes: Arc::clone(&recorded),
        remaining_in_frame: 0,
    };

    let cfg = Config {
        version: Version::V1,
        keepalive_disabled: true,
        max_frame_size: 16_384,
        shaping: ShapingConfig {
            frame_min: 512,
            frame_max: 8_192,
            keepalive_jitter: 0.0,
        },
        ..Default::default()
    };

    let cli = Session::client(tap, cfg)?;
    let srv = Session::server(s_io, no_keepalive_cfg(Version::V1))?;

    let payload = vec![0x5Au8; 512 * 1024];
    let reader_task = tokio::spawn(async move {
        let mut st = srv.accept_stream().await?;
        let mut got = Vec::new();
        st.read_to_end(&mut got).await?;
        Ok::<(Vec<u8>, Session), Box<dyn std::error::Error + Send + Sync>>((got, srv))
    });

    let mut st = cli.open_stream().await?;
    st.write_all(&payload).await?;
    st.shutdown().await?;
    let (got, srv) = reader_task.await??;
    assert_eq!(got, payload);
    cli.close().await;
    srv.close().await;

    let frames = recorded.lock().map_err(|_| "lock poisoned")?.clone();
    let mut distinct_psh = HashSet::new();
    let mut saw_syn = false;
    let mut saw_fin = false;
    for (cmd, frame_len, wire_len) in frames {
        // CRITICAL anti-DPI check: EVERY write contains [8B hdr | payload] coalesced!
        assert_eq!(wire_len, HEADER_SIZE + usize::from(frame_len));
        match cmd {
            CMD_SYN => saw_syn = true,
            CMD_FIN => saw_fin = true,
            CMD_PSH => {
                distinct_psh.insert(frame_len);
                assert!(usize::from(frame_len) <= 8_192);
            }
            _ => {}
        }
    }
    assert!(saw_syn);
    assert!(saw_fin);
    assert!(
        distinct_psh.len() >= 15,
        "expected randomized frame sizes, got {} distinct",
        distinct_psh.len()
    );
    Ok(())
}

#[tokio::test]
async fn rejects_wrong_sid_parity_and_duplicate_sid() -> TestResult {
    // 1. Server receives even sid from peer (Client must only send odd).
    {
        let (mut raw_client, srv_io) = duplex(1024);
        let srv = Session::server(srv_io, no_keepalive_cfg(Version::V1))?;
        let bad_syn = [1u8, CMD_SYN, 0, 0, 2, 0, 0, 0]; // sid=2 (even!)
        raw_client.write_all(&bad_syn).await?;
        let res = srv.accept_stream().await;
        assert!(res.is_err());
        srv.close().await;
    }
    // 2. Server receives duplicate active sid=1.
    {
        let (mut raw_client, srv_io) = duplex(1024);
        let srv = Session::server(srv_io, no_keepalive_cfg(Version::V1))?;
        let syn1 = [1u8, CMD_SYN, 0, 0, 1, 0, 0, 0];
        raw_client.write_all(&syn1).await?;
        let _s1 = srv.accept_stream().await?;
        raw_client.write_all(&syn1).await?;
        // Wait briefly for recv_loop to reject duplicate SYN.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(srv.is_closed());
        srv.close().await;
    }
    // 3. v1 session rejects cmdUPD.
    {
        let (mut raw_client, srv_io) = duplex(1024);
        let srv = Session::server(srv_io, no_keepalive_cfg(Version::V1))?;
        let mut bad_upd = [1u8, CMD_UPD, 8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        bad_upd[1] = CMD_UPD;
        raw_client.write_all(&bad_upd).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(srv.is_closed());
        srv.close().await;
    }
    // 4. v2 session rejects cmdUPD where consumed > num_written.
    {
        let (mut raw_server, cli_io) = duplex(1024);
        let cli = Session::client(cli_io, no_keepalive_cfg(Version::V2))?;
        let _st = cli.open_stream().await?;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut upd = Vec::from([2u8, CMD_UPD, 8, 0, 1, 0, 0, 0]);
        upd.extend_from_slice(&1024u32.to_le_bytes()); // consumed=1024 > written=0
        upd.extend_from_slice(&262_144u32.to_le_bytes());
        raw_server.write_all(&upd).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(cli.is_closed());
        cli.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn half_close_preserves_reverse_direction_data() -> TestResult {
    let (c_io, s_io) = duplex(16 * 1024);
    let cli = Session::client(c_io, no_keepalive_cfg(Version::V1))?;
    let srv = Session::server(s_io, no_keepalive_cfg(Version::V1))?;

    let srv_task = tokio::spawn(async move {
        let mut st = srv.accept_stream().await?;
        let mut req = Vec::new();
        st.read_to_end(&mut req).await?; // waits for client FIN
        assert_eq!(req, b"request-body");
        // Write response AFTER receiving client half-close!
        st.write_all(b"response-after-half-close").await?;
        st.shutdown().await?;
        Ok::<Session, Box<dyn std::error::Error + Send + Sync>>(srv)
    });

    let mut st = cli.open_stream().await?;
    st.write_all(b"request-body").await?;
    st.shutdown().await?; // sends FIN, read half stays open!

    let mut resp = Vec::new();
    st.read_to_end(&mut resp).await?;
    assert_eq!(resp, b"response-after-half-close");

    let srv = srv_task.await??;
    srv.close().await;
    cli.close().await;
    Ok(())
}

#[tokio::test]
async fn keepalive_emits_nop_with_jitter_and_no_task_leak_on_drop() -> TestResult {
    let (mut raw_srv, cli_io) = duplex(4096);
    let cfg = Config {
        version: Version::V1,
        keepalive_disabled: false,
        keepalive_interval: Duration::from_millis(30),
        keepalive_timeout: Duration::from_millis(200),
        shaping: ShapingConfig {
            frame_min: 0,
            frame_max: 0,
            keepalive_jitter: 0.2,
        },
        ..Default::default()
    };
    let cli = Session::client(cli_io, cfg)?;
    let mut hdr = [0u8; HEADER_SIZE];
    tokio::time::timeout(Duration::from_millis(200), raw_srv.read_exact(&mut hdr)).await??;
    assert_eq!(hdr[0], 1);
    assert_eq!(hdr[1], CMD_NOP);

    // Dropping Session without calling close() triggers immediate shutdown.
    drop(cli);
    let mut tail = [0u8; 8];
    let res = tokio::time::timeout(Duration::from_millis(200), raw_srv.read(&mut tail)).await?;
    assert_eq!(res?, 0);
    Ok(())
}

#[tokio::test]
async fn max_streams_limit_enforced_cleanly() -> TestResult {
    let (c_io, s_io) = duplex(16 * 1024);
    let cfg = Config {
        max_streams: 2,
        keepalive_disabled: true,
        ..Default::default()
    };
    let cli = Session::client(c_io, cfg.clone())?;
    let srv = Session::server(s_io, cfg)?;

    let s1 = cli.open_stream().await?;
    let s2 = cli.open_stream().await?;
    assert!(cli.open_stream().await.is_err());

    let r1 = srv.accept_stream().await?;
    let r2 = srv.accept_stream().await?;
    assert_eq!(cli.num_streams(), 2);
    assert_eq!(srv.num_streams(), 2);

    drop(s1);
    drop(s2);
    drop(r1);
    drop(r2);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(cli.num_streams(), 0);
    assert_eq!(srv.num_streams(), 0);

    cli.close().await;
    srv.close().await;
    Ok(())
}

#[tokio::test]
async fn out_of_order_odd_sids_from_go_peer_accepted() -> TestResult {
    // Go smux releases nextStreamIDLock before enqueueing cmdSYN, so sid=5 can arrive before sid=3.
    let (mut raw_cli, srv_io) = duplex(4096);
    let srv = Session::server(srv_io, no_keepalive_cfg(Version::V1))?;
    raw_cli.write_all(&[1u8, CMD_SYN, 0, 0, 5, 0, 0, 0]).await?;
    raw_cli.write_all(&[1u8, CMD_SYN, 0, 0, 3, 0, 0, 0]).await?;

    let s5 = srv.accept_stream().await?;
    let s3 = srv.accept_stream().await?;
    assert_eq!(s5.id(), 5);
    assert_eq!(s3.id(), 3);
    srv.close().await;
    Ok(())
}

/// Stream whose write side permanently stalls (`Pending`) to simulate TCP window=0.
struct StalledWriteStream<R> {
    reader: R,
}

impl<R: AsyncRead + Unpin> AsyncRead for StalledWriteStream<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: AsyncRead + Unpin> AsyncWrite for StalledWriteStream<R> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn syn_flood_with_blocked_writer_closes_session_bounded() -> TestResult {
    let (mut raw_cli, srv_read) = duplex(16 * 1024);
    let stalled = StalledWriteStream { reader: srv_read };
    let cfg = Config {
        max_streams: 2,
        keepalive_disabled: true,
        ..Default::default()
    };
    let srv = Session::server(stalled, cfg)?;

    // Send 100 distinct odd SYNs while write side is stalled (exceeds max_streams=2
    // and max_pending_fins clamp=32).
    let mut burst = Vec::with_capacity(100 * HEADER_SIZE);
    for i in 0..100u32 {
        let sid = 1 + i * 2;
        burst.push(1);
        burst.push(CMD_SYN);
        burst.extend_from_slice(&0u16.to_le_bytes());
        burst.extend_from_slice(&sid.to_le_bytes());
    }
    raw_cli.write_all(&burst).await?;

    tokio::time::timeout(Duration::from_secs(2), async {
        while !srv.is_closed() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert!(srv.is_closed());
    srv.close().await;
    Ok(())
}

#[tokio::test]
async fn v1_stalled_stream_does_not_trigger_keepalive_timeout() -> TestResult {
    let (c_io, s_io) = duplex(128 * 1024);
    let srv_cfg = Config {
        version: Version::V1,
        keepalive_disabled: false,
        keepalive_interval: Duration::from_millis(25),
        keepalive_timeout: Duration::from_millis(60),
        max_frame_size: 4096,
        max_stream_buffer: 8192,
        max_receive_buffer: 1024 * 1024, // much larger than single stream cap
        ..Default::default()
    };
    let cli_cfg = Config {
        version: Version::V1,
        keepalive_disabled: true,
        max_frame_size: 4096,
        max_stream_buffer: 8192,
        max_receive_buffer: 1024 * 1024,
        ..Default::default()
    };

    let cli = Session::client(c_io, cli_cfg)?;
    let srv = Session::server(s_io, srv_cfg)?;

    let mut cst = cli.open_stream().await?;
    let mut sst = srv.accept_stream().await?;

    // Send 3x single-stream buffer without reading so recv_loop stalls on drain_notify.
    let payload = vec![0x42u8; 24 * 1024];
    let wt = tokio::spawn(async move {
        cst.write_all(&payload).await?;
        cst.shutdown().await?;
        Ok::<(Vec<u8>, Session), Box<dyn std::error::Error + Send + Sync>>((payload, cli))
    });

    // Wait >3x keepalive_timeout while stream buffer is full and unread.
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert!(
        !srv.is_closed(),
        "v1 single-stream backpressure must NOT trip KeepAliveTimeout"
    );

    // Drain stream and verify all bytes arrive intact.
    let mut got = Vec::new();
    sst.read_to_end(&mut got).await?;
    let (want, cli) = wt.await??;
    assert_eq!(got, want);

    cli.close().await;
    srv.close().await;
    Ok(())
}

#[tokio::test]
async fn into_split_lock_free_concurrent_half_close_and_drop() -> TestResult {
    for version in [Version::V1, Version::V2] {
        let (c_io, s_io) = duplex(64 * 1024);
        let cli = Session::client(c_io, no_keepalive_cfg(version))?;
        let srv = Session::server(s_io, no_keepalive_cfg(version))?;

        let srv_task = tokio::spawn(async move {
            let st = srv.accept_stream().await?;
            let (mut r, mut w) = st.into_split();
            let mut req = Vec::new();
            r.read_to_end(&mut req).await?;
            assert_eq!(req.len(), 128 * 1024);
            // Reverse write after peer dropped its write half.
            w.write_all(&req).await?;
            w.shutdown().await?;
            Ok::<Session, Box<dyn std::error::Error + Send + Sync>>(srv)
        });

        let st = cli.open_stream().await?;
        let (mut r, mut w) = st.into_split();
        assert_eq!(r.id(), w.id());
        assert_eq!(r.version(), version);
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i & 0xFF) as u8).collect();
        let write_buf = payload.clone();
        let wt = tokio::spawn(async move {
            w.write_all(&write_buf).await?;
            // Drop write half directly (must send FIN without closing read half).
            drop(w);
            Ok::<(), io::Error>(())
        });

        let mut got = Vec::new();
        r.read_to_end(&mut got).await?;
        wt.await??;
        assert_eq!(got, payload);
        drop(r);

        let srv = srv_task.await??;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(cli.num_streams(), 0);
        assert_eq!(srv.num_streams(), 0);
        cli.close().await;
        srv.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn stalled_rx_stream_does_not_block_outbound_writes() -> TestResult {
    let (c_io, s_io) = duplex(64 * 1024);
    let small_cfg = Config {
        version: Version::V1,
        keepalive_disabled: true,
        max_frame_size: 4096,
        max_stream_buffer: 8192,
        max_receive_buffer: 256 * 1024,
        ..Default::default()
    };

    let cli = Session::client(c_io, small_cfg.clone())?;
    let srv = Session::server(s_io, small_cfg)?;

    let mut cst1 = cli.open_stream().await?;
    let mut sst1 = srv.accept_stream().await?;
    let mut cst2 = cli.open_stream().await?;
    let mut sst2 = srv.accept_stream().await?;

    // Saturate sst1's 8 KiB rx buffer without reading so srv's io_loop parks on rx.
    let fill = vec![0xAAu8; 24 * 1024];
    let fill_task = tokio::spawn(async move {
        cst1.write_all(&fill).await?;
        cst1.shutdown().await?;
        Ok::<(Vec<u8>, smux_shaped::Stream), io::Error>((fill, cst1))
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    // While srv's read path is parked on sst1, srv MUST still write freely on sst2!
    let msg = b"outbound-while-rx-stalled";
    tokio::time::timeout(Duration::from_secs(2), async {
        sst2.write_all(msg).await?;
        sst2.flush().await?;
        let mut recv = vec![0u8; msg.len()];
        cst2.read_exact(&mut recv).await?;
        assert_eq!(&recv, msg);
        Ok::<(), io::Error>(())
    })
    .await??;

    // Now drain sst1 and verify zero data loss.
    let mut got = Vec::new();
    sst1.read_to_end(&mut got).await?;
    let (want, _cst1) = fill_task.await??;
    assert_eq!(got, want);

    cli.close().await;
    srv.close().await;
    Ok(())
}

#[tokio::test]
async fn burst_open_over_ctrl_queue_cap_no_deadlock() -> TestResult {
    let (c_io, s_io) = duplex(256 * 1024);
    let cli = Arc::new(Session::client(c_io, no_keepalive_cfg(Version::V1))?);
    let srv = Session::server(s_io, no_keepalive_cfg(Version::V1))?;

    let accept_task = tokio::spawn(async move {
        let mut streams = Vec::with_capacity(600);
        for _ in 0..600 {
            streams.push(srv.accept_stream().await?);
        }
        Ok::<(Vec<smux_shaped::Stream>, Session), Box<dyn std::error::Error + Send + Sync>>((
            streams, srv,
        ))
    });

    let open_res = tokio::time::timeout(Duration::from_secs(5), async {
        let mut handles = Vec::with_capacity(600);
        for _ in 0..600 {
            let c = Arc::clone(&cli);
            handles.push(tokio::spawn(async move { c.open_stream().await }));
        }
        let mut out = Vec::with_capacity(600);
        for h in handles {
            out.push(h.await??);
        }
        Ok::<Vec<smux_shaped::Stream>, Box<dyn std::error::Error + Send + Sync>>(out)
    })
    .await??;
    assert_eq!(open_res.len(), 600);
    let (accepted, srv) = tokio::time::timeout(Duration::from_secs(5), accept_task).await???;
    assert_eq!(accepted.len(), 600);
    drop(open_res);
    drop(accepted);
    cli.close().await;
    srv.close().await;
    Ok(())
}

#[tokio::test]
async fn v2_receive_window_overflow_and_bad_cmd_upd_rejected() -> TestResult {
    // 1. v2 receive window overflow closes session immediately.
    let (mut raw_cli, s_io) = duplex(64 * 1024);
    let srv_cfg = Config {
        version: Version::V2,
        keepalive_disabled: true,
        max_frame_size: 4096,
        max_stream_buffer: 4096,
        max_receive_buffer: 512 * 1024,
        ..Default::default()
    };
    let srv = Session::server(s_io, srv_cfg)?;
    let mut raw_cli_cfg_buf = Vec::new();
    let mut syn_hdr = [2u8, smux_shaped::CMD_SYN, 0, 0, 1, 0, 0, 0];
    raw_cli.write_all(&syn_hdr).await?;
    let _st = srv.accept_stream().await?;
    // Exceed INITIAL_PEER_WINDOW (256 KiB) since a compliant peer may send up to
    // the implicit initial window before observing our CMD_UPD(0, 4096).
    let chunk = vec![0x5Au8; 4096];
    let psh_hdr = [2u8, smux_shaped::CMD_PSH, 0, 16, 1, 0, 0, 0]; // 4096 LE: 0x1000
    raw_cli_cfg_buf.extend_from_slice(&psh_hdr);
    raw_cli_cfg_buf.extend_from_slice(&chunk);
    for _ in 0..65 {
        if raw_cli.write_all(&raw_cli_cfg_buf).await.is_err() {
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(srv.is_closed(), "v2 overflow must fail session");
    srv.close().await;

    // 2. cmdUPD window > i32::MAX closes session immediately.
    let (mut raw_srv, c_io) = duplex(64 * 1024);
    let cli = Session::client(c_io, no_keepalive_cfg(Version::V2))?;
    let _cst = cli.open_stream().await?;
    let mut upd_hdr = [2u8, smux_shaped::CMD_UPD, 8, 0, 1, 0, 0, 0];
    let bad_upd = UpdPayload {
        consumed: 0,
        window: 0x8000_0000,
    };
    raw_srv.write_all(&upd_hdr).await?;
    raw_srv.write_all(&bad_upd.encode()).await?;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(cli.is_closed(), "cmdUPD window > i32::MAX must fail session");
    cli.close().await;

    // 3. Non-zero length cmdSYN rejected at header decode (without sending payload).
    let (mut raw_cli2, s_io2) = duplex(64 * 1024);
    let srv2 = Session::server(s_io2, no_keepalive_cfg(Version::V1))?;
    syn_hdr = [1u8, smux_shaped::CMD_SYN, 10, 0, 1, 0, 0, 0];
    raw_cli2.write_all(&syn_hdr).await?;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(srv2.is_closed(), "non-zero cmdSYN must fail at header");
    upd_hdr[0] = 0; // silence unused warning
    let _ = upd_hdr;
    srv2.close().await;
    Ok(())
}

#[tokio::test]
async fn data_waiters_dedup_no_starvation_under_churn() -> TestResult {
    let (c_io, s_io) = duplex(16 * 1024);
    let cfg = Config {
        version: Version::V1,
        keepalive_disabled: true,
        max_frame_size: 1024,
        send_queue_capacity: 2,
        ..Default::default()
    };
    let cli = Session::client(c_io, cfg.clone())?;
    let srv = Session::server(s_io, cfg)?;

    let mut writers = Vec::new();
    for i in 0..8u8 {
        let mut st = cli.open_stream().await?;
        writers.push(tokio::spawn(async move {
            let payload = vec![i; 4096];
            st.write_all(&payload).await?;
            st.shutdown().await?;
            Ok::<(), io::Error>(())
        }));
    }

    let reader = tokio::spawn(async move {
        let mut total = 0usize;
        for _ in 0..8 {
            let mut st = srv.accept_stream().await?;
            let mut buf = Vec::new();
            st.read_to_end(&mut buf).await?;
            total += buf.len();
        }
        srv.close().await;
        Ok::<usize, Box<dyn std::error::Error + Send + Sync>>(total)
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        for w in writers {
            w.await??;
        }
        let total = reader.await??;
        assert_eq!(total, 8 * 4096);
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;

    cli.close().await;
    Ok(())
}

#[tokio::test]
async fn sustained_bulk_writes_still_flush_control_stream() -> TestResult {
    let (c_io, s_io) = duplex(16 * 1024);
    let cfg = Config {
        version: Version::V1,
        keepalive_disabled: true,
        max_frame_size: 4096,
        send_queue_capacity: 64,
        ..Default::default()
    };
    let cli = Session::client(c_io, cfg.clone())?;
    let srv = Session::server(s_io, cfg)?;

    let mut bulk_tx = cli.open_stream().await?;
    let mut bulk_rx = srv.accept_stream().await?;
    let mut ctrl_tx = cli.open_stream().await?;
    let mut ctrl_rx = srv.accept_stream().await?;

    let drain_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0usize;
        while let Ok(n) = bulk_rx.read(&mut buf).await {
            if n == 0 {
                break;
            }
            total += n;
        }
        total
    });

    let bulk_task = tokio::spawn(async move {
        let chunk = vec![0xABu8; 4096];
        for _ in 0..160 {
            if bulk_tx.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = bulk_tx.shutdown().await;
    });

    // While bulk_task continuously keeps send_queue busy, ctrl_tx.flush() MUST complete promptly.
    tokio::time::timeout(Duration::from_secs(2), async {
        ctrl_tx.write_all(b"ping").await?;
        ctrl_tx.flush().await?;
        let mut got = [0u8; 4];
        ctrl_rx.read_exact(&mut got).await?;
        assert_eq!(&got, b"ping");
        Ok::<(), io::Error>(())
    })
    .await??;

    bulk_task.await?;
    let _ = drain_task.await?;
    cli.close().await;
    srv.close().await;
    Ok(())
}

#[tokio::test]
async fn v2_peer_window_shrink_does_not_deadlock() -> TestResult {
    let (mut raw_srv, c_io) = duplex(64 * 1024);
    let cli = Session::client(c_io, no_keepalive_cfg(Version::V2))?;
    let mut cst = cli.open_stream().await?;

    // Shrink peer window to a small positive value (1024 bytes).
    let mut hdr = [0u8; HEADER_SIZE];
    raw_srv.read_exact(&mut hdr).await?;
    assert_eq!(hdr.get(1), Some(&CMD_SYN));
    let upd_hdr = [2u8, CMD_UPD, 8, 0, 1, 0, 0, 0];
    let upd = UpdPayload {
        consumed: 0,
        window: 1024,
    };
    raw_srv.write_all(&upd_hdr).await?;
    raw_srv.write_all(&upd.encode()).await?;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Writer attempting 4096 bytes must still send the 1024-byte open window immediately.
    let wt = tokio::spawn(async move {
        let data = vec![0x7Eu8; 4096];
        cst.write(&data).await
    });
    let mut psh_hdr = [0u8; HEADER_SIZE];
    tokio::time::timeout(Duration::from_secs(2), raw_srv.read_exact(&mut psh_hdr)).await??;
    assert_eq!(psh_hdr.get(1), Some(&CMD_PSH));
    let len = u16::from_le_bytes([
        psh_hdr.get(2).copied().unwrap_or(0),
        psh_hdr.get(3).copied().unwrap_or(0),
    ]);
    assert!(len > 0 && len <= 1024);
    let n = tokio::time::timeout(Duration::from_secs(2), wt).await???;
    assert_eq!(n, usize::from(len));

    cli.close().await;
    Ok(())
}
