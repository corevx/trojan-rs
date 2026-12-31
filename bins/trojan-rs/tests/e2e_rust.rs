#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore;
use sha1::{Digest, Sha1};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch};

use smux_shaped::{Config as SmuxConfig, Session as SmuxSession, ShapingConfig as SmuxShaping, Version as SmuxVersion};
use transport_tls::{ClientTlsOptions, TlsClientConnector, cert_sha256_hex};
use trojan_proto::{
    BindCode, Command, ReverseFrame, TargetAddr, UserHash, build_request_header,
    build_reverse_header, build_udp_associate_header, encode_udp_packet, read_frame,
    read_udp_packet, write_frame,
};
use trojan_rs::client::{ReverseForwardParams, run_reverse_forward_once};
use trojan_rs::config::{AppConfig, ReverseUserConfig, RunType, SecretField};
use trojan_rs::server::{RunningServer, start_server};
use ws_lite::{ClientConfig as WsClientConfig, connect as ws_connect};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn gen_self_signed_cert(dir: &Path, san: &str) -> TestResult<(String, String, String)> {
    let certified = rcgen::generate_simple_self_signed(vec![san.to_owned()])?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    let leaf_sha256 = cert_sha256_hex(certified.cert.der());
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert_pem)?;
    std::fs::write(&key_path, key_pem)?;
    Ok((
        cert_path.display().to_string(),
        key_path.display().to_string(),
        leaf_sha256,
    ))
}

async fn pick_free_port() -> TestResult<u16> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    Ok(l.local_addr()?.port())
}

async fn spawn_echo_server() -> TestResult<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(chunk) = buf.get(..n)
                                && s.write_all(chunk).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok((addr, handle))
}

async fn base_server_cfg(cert: String, key: String, pw: &str) -> TestResult<AppConfig> {
    let mut cfg = AppConfig {
        run_type: RunType::Server,
        local_addr: "127.0.0.1".to_owned(),
        local_port: pick_free_port().await?,
        password: vec![SecretField::from(pw)],
        handshake_timeout_secs: 5,
        ..Default::default()
    };
    cfg.ssl.cert = cert;
    cfg.ssl.key = key;
    cfg.ssl.cert_check_rate = 1;
    Ok(cfg)
}

fn make_tls_connector(sni: &str, verify: bool, pin: Option<String>) -> TestResult<TlsClientConnector> {
    let mut opts = ClientTlsOptions::new(sni);
    opts.verify_tls = verify;
    opts.cert_pin_sha256 = pin;
    opts.handshake_timeout = Duration::from_secs(5);
    Ok(TlsClientConnector::new(&opts)?)
}

async fn verify_echo<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, payload: &[u8]) -> TestResult {
    s.write_all(payload).await?;
    s.flush().await?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out).await?;
    if out != payload {
        return Err("echo mismatch".into());
    }
    Ok(())
}

async fn start_with_shutdown(cfg: AppConfig) -> TestResult<(RunningServer, watch::Sender<bool>)> {
    let (tx, _rx) = watch::channel(false);
    let srv = start_server(cfg, tx.clone()).await?;
    Ok((srv, tx))
}

/// Raw RFC 6455 masked client that sends **non-UTF-8 binary payload inside TextFrame(0x1)**
/// to emulate legacy `frpbin` / `trojan-go v1.1.0` `ws_plain` peers.
async fn send_ws_v110_text_frame<S: AsyncWrite + Unpin>(stream: &mut S, payload: &[u8]) -> TestResult {
    let mut mask = [0u8; 4];
    rand::rng().fill_bytes(&mut mask);
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x81); // FIN=1, opcode=Text(0x1)
    let len = payload.len();
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= usize::from(u16::MAX) {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        let m = mask.get(i & 3).copied().unwrap_or(0);
        frame.push(b ^ m);
    }
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_ws_server_frame<S: AsyncRead + Unpin>(stream: &mut S) -> TestResult<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let [b0, b1] = hdr;
    let opcode = b0 & 0x0f;
    let len7 = b1 & 0x7f;
    let len: usize = if len7 <= 125 {
        usize::from(len7)
    } else if len7 == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await?;
        usize::from(u16::from_be_bytes(ext))
    } else {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await?;
        usize::try_from(u64::from_be_bytes(ext))?
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((opcode, payload))
}

#[tokio::test]
async fn trojan_connect_tls_wss_udp() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;

    let mut cfg = base_server_cfg(cert, key, "secret-pw").await?;
    cfg.websocket.enabled = true;
    cfg.websocket.path = "/ws".to_owned();
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let user_hash = UserHash::from_password("secret-pw");

    // 1. Direct TLS Trojan Connect with cert_pin_sha256.
    let conn = make_tls_connector("localhost", false, Some(pin.clone()))?;
    let tcp = TcpStream::connect(tls_addr).await?;
    let mut tls = conn.connect(tcp, None).await?;
    let hdr = build_request_header(
        &user_hash,
        Command::Connect,
        &TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port()),
    )?;
    tls.write_all(&hdr).await?;
    verify_echo(&mut tls, b"hello-tls-connect").await?;
    drop(tls);

    // 2. WSS Trojan Connect on the SAME port (demux).
    let tcp = TcpStream::connect(tls_addr).await?;
    let tls = conn.connect(tcp, None).await?;
    let ws_cfg = WsClientConfig::new("localhost", "/ws");
    let mut ws = ws_connect(tls, &ws_cfg).await?;
    ws.write_all(&hdr).await?;
    verify_echo(&mut ws, b"hello-wss-connect").await?;
    drop(ws);

    // 3. Wrong cert pin must be rejected.
    let bad_pin = "00".repeat(32);
    let bad_conn = make_tls_connector("localhost", false, Some(bad_pin))?;
    let tcp = TcpStream::connect(tls_addr).await?;
    assert!(bad_conn.connect(tcp, None).await.is_err());

    // 4. UDP Associate round-trip over TLS.
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp_echo.local_addr()?;
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((n, from)) = udp_echo.recv_from(&mut buf).await
            && let Some(data) = buf.get(..n)
        {
            let _ = udp_echo.send_to(data, from).await;
        }
    });
    let tcp = TcpStream::connect(tls_addr).await?;
    let mut tls = conn.connect(tcp, None).await?;
    let udp_hdr = build_udp_associate_header(&user_hash)?;
    let pkt = encode_udp_packet(&TargetAddr::from_ip_port(udp_addr.ip(), udp_addr.port()), b"udp-ping")?;
    tls.write_all(&udp_hdr).await?;
    tls.write_all(&pkt).await?;
    tls.flush().await?;
    let reply = tokio::time::timeout(Duration::from_secs(5), read_udp_packet(&mut tls)).await??;
    assert_eq!(reply.payload.as_ref(), b"udp-ping");
    let _ = udp_task.await;

    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn ws_plain_v110_non_utf8_text_frame_compat() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, _) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;

    let mut cfg = base_server_cfg(cert, key, "v110-pw").await?;
    cfg.websocket.plain = true;
    cfg.websocket.path = "/".to_owned();
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let ws_addr = srv.plain_ws_addr.ok_or("missing plain_ws_addr")?;

    let mut tcp = TcpStream::connect(ws_addr).await?;
    let key_b64 = BASE64.encode(b"0123456789abcdef");
    let req = format!(
        "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key_b64}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await?;
    tcp.flush().await?;

    let mut resp_buf = [0u8; 512];
    let n = tcp.read(&mut resp_buf).await?;
    let resp = std::str::from_utf8(resp_buf.get(..n).unwrap_or(&[]))?;
    assert!(resp.contains("101 Switching Protocols"));
    let mut sha = Sha1::new();
    sha.update(key_b64.as_bytes());
    sha.update(ws_lite::WS_GUID.as_bytes());
    let expected_accept = BASE64.encode(sha.finalize());
    assert!(resp.contains(&expected_accept));

    // Send Trojan header + INVALID UTF-8 bytes ([0xFF, 0xFE, 0x80, 0xC0]) inside TextFrame(0x1)!
    let user_hash = UserHash::from_password("v110-pw");
    let mut payload = build_request_header(
        &user_hash,
        Command::Connect,
        &TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port()),
    )?
    .to_vec();
    let binary_msg = [0xffu8, 0xfe, 0x80, 0xc0, 0x01, 0x02, 0x00, 0x99];
    payload.extend_from_slice(&binary_msg);

    send_ws_v110_text_frame(&mut tcp, &payload).await?;

    let (opcode, echoed) = tokio::time::timeout(Duration::from_secs(5), read_ws_server_frame(&mut tcp)).await??;
    assert_eq!(opcode, 0x02, "server must always write BinaryFrame(0x2)");
    assert_eq!(echoed, binary_msg);

    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn reverse_lifecycle_acl_shared_registry_v2_shaping_and_preempt() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;
    let rev_port = pick_free_port().await?;
    let rev_port2 = pick_free_port().await?;
    let ws_plain_port = pick_free_port().await?;

    let mut cfg = base_server_cfg(cert, key, "non-reverse-pw").await?;
    cfg.websocket.enabled = true;
    cfg.websocket.plain_port = ws_plain_port;
    cfg.websocket.path = "/".to_owned();
    cfg.reverse.enabled = true;
    cfg.reverse.idle_timeout = 10;
    cfg.reverse.preempt_min_interval_secs = 0;
    cfg.reverse.users = vec![ReverseUserConfig {
        name: Some("agent1".to_owned()),
        password: SecretField::from("rev-pw"),
        allow_ports: vec![format!("{rev_port}-{rev_port}"), format!("{rev_port2}")],
        bind_host: "127.0.0.1".to_owned(),
        max_listeners: 1,
        same_user_preempt: Some(false),
    }];
    cfg.shaping.frame_min = 4096;
    cfg.shaping.frame_max = 16384;
    cfg.shaping.keepalive_jitter = 0.2;

    let (srv, shut_tx) = start_with_shutdown(cfg.clone()).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let plain_addr = srv.plain_ws_addr.ok_or("missing plain_ws_addr")?;
    let tls_conn = Arc::new(make_tls_connector("localhost", false, Some(pin.clone()))?);
    let rev_hash = Arc::new(UserHash::from_password("rev-pw"));
    let non_rev_hash = Arc::new(UserHash::from_password("non-reverse-pw"));

    // 1. Privileged port (<1024) refused with CodeACL.
    assert_eq!(
        try_raw_reverse_bind(tls_addr, &tls_conn, &rev_hash, 80, false).await?,
        BindCode::Acl
    );
    // 2. Unauthorized port refused with CodeACL.
    let unauth_port = pick_free_port().await?;
    assert_eq!(
        try_raw_reverse_bind(tls_addr, &tls_conn, &rev_hash, unauth_port, false).await?,
        BindCode::Acl
    );
    // 3. Valid Trojan user NOT in reverse.users refused with CodeACL.
    assert_eq!(
        try_raw_reverse_bind(tls_addr, &tls_conn, &non_rev_hash, rev_port, false).await?,
        BindCode::Acl
    );

    // 4. Reverse v1 over TLS with frameshape: bind + forward echo.
    let (c1_shut_tx, c1_shut_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = oneshot::channel();
    let params = ReverseForwardParams {
        remote_addr: tls_addr.to_string(),
        remote_port: rev_port,
        target: echo_addr.to_string(),
        user_hash: Arc::clone(&rev_hash),
        tls_connector: Some(Arc::clone(&tls_conn)),
        ws_cfg: None,
        use_v2: false,
        idle_timeout_secs: 10,
        stream_buffer: 262_144,
        stream_idle: None,
        max_conns: 128,
        handshake_timeout: Duration::from_secs(5),
        shaping: SmuxShaping {
            frame_min: 4096,
            frame_max: 16384,
            keepalive_jitter: 0.2,
        },
        shutdown_rx: c1_shut_rx,
    };
    let c1_task = tokio::spawn(async move {
        let _ = run_reverse_forward_once(&params, Some(ready_tx)).await;
    });
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await??
        .map_err(|e| format!("client1 ready failed: {e}"))?;

    // Verify forwarding over the bound reverse port (large payload exercises frameshape).
    let mut visitor = TcpStream::connect(format!("127.0.0.1:{rev_port}")).await?;
    let big = vec![0x5au8; 64 * 1024];
    verify_echo(&mut visitor, &big).await?;
    drop(visitor);

    // 5. Shared PortRegistry: trying to bind the SAME port via ws_plain MUST fail with CodeInUse!
    let ws_code = try_raw_ws_reverse_bind(plain_addr, &rev_hash, rev_port).await?;
    assert_eq!(ws_code, BindCode::InUse);

    // 6. Disconnect c1 -> port MUST be released immediately and rebindable via ReverseV2 (smux v2)!
    let _ = c1_shut_tx.send(true);
    let _ = c1_task.await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(srv.registry.active_ports(), 0);

    let (c2_shut_tx, c2_shut_rx) = watch::channel(false);
    let (ready2_tx, ready2_rx) = oneshot::channel();
    let params2 = ReverseForwardParams {
        remote_addr: plain_addr.to_string(),
        remote_port: rev_port,
        target: echo_addr.to_string(),
        user_hash: Arc::clone(&rev_hash),
        tls_connector: None,
        ws_cfg: Some(Arc::new(WsClientConfig::new("localhost", "/"))),
        use_v2: true, // Cmd=0x05 -> smux v2!
        idle_timeout_secs: 10,
        stream_buffer: 262_144,
        stream_idle: None,
        max_conns: 128,
        handshake_timeout: Duration::from_secs(5),
        shaping: SmuxShaping::default(),
        shutdown_rx: c2_shut_rx,
    };
    let c2_task = tokio::spawn(async move {
        let _ = run_reverse_forward_once(&params2, Some(ready2_tx)).await;
    });
    tokio::time::timeout(Duration::from_secs(5), ready2_rx)
        .await??
        .map_err(|e| format!("client2 v2 ready failed: {e}"))?;

    let mut visitor2 = TcpStream::connect(format!("127.0.0.1:{rev_port}")).await?;
    verify_echo(&mut visitor2, b"hello-smux-v2-over-ws-plain").await?;
    drop(visitor2);

    let _ = c2_shut_tx.send(true);
    let _ = c2_task.await;
    let _ = shut_tx.send(true);
    srv.wait().await;
    echo_task.abort();

    // 7. Test same_user_preempt = true end-to-end.
    let mut preempt_cfg = cfg;
    preempt_cfg.local_port = pick_free_port().await?;
    preempt_cfg.websocket.plain_port = 0;
    preempt_cfg.reverse.same_user_preempt = true;
    preempt_cfg.reverse.preempt_min_interval_secs = 0;
    if let Some(u) = preempt_cfg.reverse.users.first_mut() {
        u.same_user_preempt = Some(true);
    }
    let (srv2, _tx2) = start_with_shutdown(preempt_cfg).await?;
    let tls2 = srv2.tls_addr.ok_or("missing tls2")?;
    let (echo2, echo2_task) = spawn_echo_server().await?;

    let (p1_shut_tx, p1_shut_rx) = watch::channel(false);
    let (pr1_tx, pr1_rx) = oneshot::channel();
    let p1 = ReverseForwardParams {
        remote_addr: tls2.to_string(),
        remote_port: rev_port,
        target: echo2.to_string(),
        user_hash: Arc::clone(&rev_hash),
        tls_connector: Some(Arc::clone(&tls_conn)),
        ws_cfg: None,
        use_v2: false,
        idle_timeout_secs: 10,
        stream_buffer: 262_144,
        stream_idle: None,
        max_conns: 128,
        handshake_timeout: Duration::from_secs(5),
        shaping: SmuxShaping::default(),
        shutdown_rx: p1_shut_rx,
    };
    let p1_task = tokio::spawn(async move {
        let _ = run_reverse_forward_once(&p1, Some(pr1_tx)).await;
    });
    tokio::time::timeout(Duration::from_secs(5), pr1_rx)
        .await??
        .map_err(|e| format!("p1 failed: {e}"))?;

    // Second session of same user preempts first!
    let (p2_shut_tx, p2_shut_rx) = watch::channel(false);
    let (pr2_tx, pr2_rx) = oneshot::channel();
    let p2 = ReverseForwardParams {
        remote_addr: tls2.to_string(),
        remote_port: rev_port,
        target: echo2.to_string(),
        user_hash: Arc::clone(&rev_hash),
        tls_connector: Some(Arc::clone(&tls_conn)),
        ws_cfg: None,
        use_v2: false,
        idle_timeout_secs: 10,
        stream_buffer: 262_144,
        stream_idle: None,
        max_conns: 128,
        handshake_timeout: Duration::from_secs(5),
        shaping: SmuxShaping::default(),
        shutdown_rx: p2_shut_rx,
    };
    let p2_task = tokio::spawn(async move {
        let _ = run_reverse_forward_once(&p2, Some(pr2_tx)).await;
    });
    tokio::time::timeout(Duration::from_secs(5), pr2_rx)
        .await??
        .map_err(|e| format!("p2 preempt failed: {e}"))?;

    // Old session should exit cleanly and MUST NOT drop new owner's port!
    let _ = tokio::time::timeout(Duration::from_secs(3), p1_task).await;
    let mut vp = TcpStream::connect(format!("127.0.0.1:{rev_port}")).await?;
    verify_echo(&mut vp, b"after-preempt-alive").await?;
    drop(vp);
    let _ = p1_shut_tx.send(true);
    let _ = p2_shut_tx.send(true);
    let _ = p2_task.await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(srv2.registry.active_ports(), 0);
    srv2.shutdown_and_wait().await;
    echo2_task.abort();
    Ok(())
}

async fn try_raw_reverse_bind(
    tls_addr: SocketAddr,
    tls_conn: &TlsClientConnector,
    user_hash: &UserHash,
    port: u16,
    use_v2: bool,
) -> TestResult<BindCode> {
    let tcp = TcpStream::connect(tls_addr).await?;
    let mut tls = tls_conn.connect(tcp, None).await?;
    let hdr = build_reverse_header(user_hash, port, use_v2)?;
    tls.write_all(&hdr).await?;
    tls.flush().await?;
    let scfg = SmuxConfig {
        version: if use_v2 { SmuxVersion::V2 } else { SmuxVersion::V1 },
        ..Default::default()
    };
    let sess = SmuxSession::server(tls, scfg)?;
    let mut ctrl = tokio::time::timeout(Duration::from_secs(5), sess.accept_stream()).await??;
    write_frame(&mut ctrl, &ReverseFrame::BindReq { port, flags: 0, reserved: 0 }).await?;
    ctrl.flush().await?;
    let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut ctrl)).await??;
    sess.close().await;
    match frame {
        ReverseFrame::BindResp { code, .. } => Ok(code),
        other => Err(format!("unexpected frame: {other:?}").into()),
    }
}

async fn try_raw_ws_reverse_bind(
    ws_addr: SocketAddr,
    user_hash: &UserHash,
    port: u16,
) -> TestResult<BindCode> {
    let tcp = TcpStream::connect(ws_addr).await?;
    let mut ws = ws_connect(tcp, &WsClientConfig::new("localhost", "/")).await?;
    let hdr = build_reverse_header(user_hash, port, false)?;
    ws.write_all(&hdr).await?;
    ws.flush().await?;
    let sess = SmuxSession::server(ws, SmuxConfig::default())?;
    let mut ctrl = tokio::time::timeout(Duration::from_secs(5), sess.accept_stream()).await??;
    write_frame(&mut ctrl, &ReverseFrame::BindReq { port, flags: 0, reserved: 0 }).await?;
    ctrl.flush().await?;
    let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut ctrl)).await??;
    sess.close().await;
    match frame {
        ReverseFrame::BindResp { code, .. } => Ok(code),
        other => Err(format!("unexpected frame: {other:?}").into()),
    }
}

#[tokio::test]
async fn anti_probe_timing_large_header_half_close_and_slowloris() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;

    // Fallback HTTP server echoing received header length and answering AFTER client half-close.
    let fb_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    let fb_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = fb_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut total = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Some(c) = buf.get(..n) {
                                total.extend_from_slice(c);
                            }
                            if total.windows(4).any(|w| w == b"\r\n\r\n") && total.len() < 4096 {
                                // Still reply cleanly after header end or wait for half-close.
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body = format!("FALLBACK_LEN={}", total.len());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            });
        }
    });

    let mut cfg = base_server_cfg(cert, key, "probe-pw").await?;
    cfg.websocket.enabled = true;
    cfg.ssl.fallback_addr = fb_addr.ip().to_string();
    cfg.ssl.fallback_port = fb_addr.port();
    cfg.handshake_timeout_secs = 2;
    cfg.max_handshake_concurrency = 32;

    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = make_tls_connector("localhost", false, Some(pin))?;

    // 1. Timing parity: `DEAD / HTTP/1.1` vs `GET / HTTP/1.1` must both fall back immediately (<500ms).
    let t0 = Instant::now();
    let r_dead = send_tls_and_read_all(tls_addr, &tls_conn, b"DEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n", true).await?;
    let dead_dur = t0.elapsed();
    let t1 = Instant::now();
    let r_get = send_tls_and_read_all(tls_addr, &tls_conn, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", true).await?;
    let get_dur = t1.elapsed();
    assert!(r_dead.contains("FALLBACK_LEN="));
    assert!(r_get.contains("FALLBACK_LEN="));
    assert!(dead_dur < Duration::from_millis(500), "DEAD probe stalled: {dead_dur:?}");
    assert!(get_dur < Duration::from_millis(500), "GET probe stalled: {get_dur:?}");

    // 2. 4KB large HTTP header lossless fallback + client half-close response delivery.
    let big_val = "x".repeat(4200);
    let big_req = format!("GET / HTTP/1.1\r\nHost: localhost\r\nX-Big: {big_val}\r\n\r\n");
    let r_big = send_tls_and_read_all(tls_addr, &tls_conn, big_req.as_bytes(), true).await?;
    assert!(
        r_big.contains(&format!("FALLBACK_LEN={}", big_req.len())),
        "large header truncated! resp={r_big}"
    );

    // 3. Slowloris connections must NOT block normal Trojan connections.
    let mut slow_tasks = Vec::new();
    for _ in 0..8 {
        slow_tasks.push(tokio::spawn(async move {
            if let Ok(mut s) = TcpStream::connect(tls_addr).await {
                let _ = s.write_all(&[0x16, 0x03]).await;
                tokio::time::sleep(Duration::from_millis(1200)).await;
            }
        }));
    }
    let (echo_addr, echo_task) = spawn_echo_server().await?;
    let tcp = TcpStream::connect(tls_addr).await?;
    let mut tls = tls_conn.connect(tcp, None).await?;
    let hdr = build_request_header(
        &UserHash::from_password("probe-pw"),
        Command::Connect,
        &TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port()),
    )?;
    tls.write_all(&hdr).await?;
    verify_echo(&mut tls, b"not-blocked-by-slowloris").await?;
    drop(tls);
    for t in slow_tasks {
        t.abort();
    }

    srv.shutdown_and_wait().await;
    fb_task.abort();
    echo_task.abort();
    Ok(())
}

async fn send_tls_and_read_all(
    tls_addr: SocketAddr,
    tls_conn: &TlsClientConnector,
    req: &[u8],
    half_close: bool,
) -> TestResult<String> {
    let tcp = TcpStream::connect(tls_addr).await?;
    let mut tls = tls_conn.connect(tcp, None).await?;
    tls.write_all(req).await?;
    tls.flush().await?;
    if half_close {
        tls.shutdown().await?;
    }
    let mut out = Vec::new();
    tls.read_to_end(&mut out).await?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn cert_hot_reload_zero_drop_and_concurrency_stress() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin1) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;

    let mut cfg = base_server_cfg(cert.clone(), key.clone(), "reload-pw").await?;
    cfg.ssl.cert_check_rate = 1;
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let resolver = srv.cert_resolver.clone().ok_or("missing cert_resolver")?;
    let user_hash = UserHash::from_password("reload-pw");

    // Keep an active connection open across cert rotation.
    let conn1 = make_tls_connector("localhost", false, Some(pin1.clone()))?;
    let mut active_tls = conn1.connect(TcpStream::connect(tls_addr).await?, None).await?;
    let hdr = build_request_header(
        &user_hash,
        Command::Connect,
        &TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port()),
    )?;
    active_tls.write_all(&hdr).await?;
    verify_echo(&mut active_tls, b"before-reload").await?;

    // Rotate cert/key atomically on disk and reload.
    let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let pin2 = cert_sha256_hex(cert2.cert.der());
    assert_ne!(pin1, pin2);
    std::fs::write(&cert, cert2.cert.pem())?;
    std::fs::write(&key, cert2.key_pair.serialize_pem())?;
    let reloaded = resolver.reload_if_changed()?;
    assert!(reloaded);
    assert_eq!(resolver.active_leaf_sha256().as_deref(), Some(pin2.as_str()));

    // Existing connection MUST remain alive; new connections see pin2 (and reject pin1).
    verify_echo(&mut active_tls, b"after-reload-still-alive").await?;
    let conn2 = make_tls_connector("localhost", false, Some(pin2))?;
    let mut new_tls = conn2.connect(TcpStream::connect(tls_addr).await?, None).await?;
    new_tls.write_all(&hdr).await?;
    verify_echo(&mut new_tls, b"new-conn-sees-new-cert").await?;
    // Both reused pinned connector (P1-1: resumption disabled with pin) and fresh connector MUST reject old cert.
    assert!(conn1.connect(TcpStream::connect(tls_addr).await?, None).await.is_err());
    let conn1_fresh = make_tls_connector("localhost", false, Some(pin1))?;
    assert!(conn1_fresh.connect(TcpStream::connect(tls_addr).await?, None).await.is_err());

    drop(active_tls);
    drop(new_tls);

    // High-concurrency short-connection stress test (64 concurrent short TLS echoes).
    let mut joins = Vec::new();
    let conn2 = Arc::new(conn2);
    for i in 0..64usize {
        let c = Arc::clone(&conn2);
        let h = hdr.clone();
        joins.push(tokio::spawn(async move {
            let mut s = c.connect(TcpStream::connect(tls_addr).await?, None).await?;
            s.write_all(&h).await?;
            let msg = format!("burst-{i}");
            verify_echo(&mut s, msg.as_bytes()).await?;
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        }));
    }
    for j in joins {
        j.await??;
    }
    assert_eq!(srv.registry.active_ports(), 0);

    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn p1_sni_enforcement_fallback_cap_and_client_ws_timeout() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "allowed.example")?;

    // Fallback server that holds the first connection open until released.
    let fb_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    let fb_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fb_hits_clone = Arc::clone(&fb_hits);
    let fb_release = Arc::new(tokio::sync::Notify::new());
    let fb_release_clone = Arc::clone(&fb_release);
    let fb_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = fb_listener.accept().await else {
                break;
            };
            fb_hits_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let rel = Arc::clone(&fb_release_clone);
            tokio::spawn(async move {
                rel.notified().await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                let _ = s.shutdown().await;
            });
        }
    });

    let mut cfg = base_server_cfg(cert, key, "sni-pw").await?;
    cfg.ssl.sni = "allowed.example".to_owned();
    cfg.ssl.verify_hostname = true;
    cfg.ssl.fallback_addr = fb_addr.ip().to_string();
    cfg.ssl.fallback_port = fb_addr.port();
    cfg.max_fallback_concurrency = 1;
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;

    // P1-5: Wrong SNI must be rejected during TLS handshake; matching SNI succeeds.
    let wrong_sni_conn = make_tls_connector("wrong.example", false, Some(pin.clone()))?;
    assert!(wrong_sni_conn.connect(TcpStream::connect(tls_addr).await?, None).await.is_err());
    let good_sni_conn = make_tls_connector("allowed.example", false, Some(pin))?;
    let _ok_tls = good_sni_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    drop(_ok_tls);

    // P1-6: With max_fallback_concurrency = 1, a 2nd concurrent fallback must be dropped without dialing upstream.
    let mut c1 = TcpStream::connect(tls_addr).await?;
    c1.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await?;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut c2 = TcpStream::connect(tls_addr).await?;
    c2.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await?;
    let mut c2_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), c2.read_to_end(&mut c2_buf)).await?;
    assert!(c2_buf.is_empty(), "2nd fallback should be dropped cleanly");
    assert_eq!(fb_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    fb_release.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(2), c1.shutdown()).await;
    srv.shutdown_and_wait().await;
    fb_task.abort();

    // P1-7: Client ws_connect must time out cleanly when peer never sends HTTP 101.
    let hung = TcpListener::bind("127.0.0.1:0").await?;
    let hung_addr = hung.local_addr()?;
    let hung_task = tokio::spawn(async move {
        let Ok((_s, _)) = hung.accept().await else {
            return;
        };
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let (_shut_tx, shut_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = oneshot::channel();
    let params = ReverseForwardParams {
        remote_addr: hung_addr.to_string(),
        remote_port: 27061,
        target: "127.0.0.1:22".to_owned(),
        user_hash: Arc::new(UserHash::from_password("pw")),
        tls_connector: None,
        ws_cfg: Some(Arc::new(WsClientConfig::new("127.0.0.1", "/"))),
        use_v2: false,
        idle_timeout_secs: 10,
        stream_buffer: 65_536,
        stream_idle: None,
        max_conns: 8,
        handshake_timeout: Duration::from_millis(300),
        shaping: SmuxShaping::default(),
        shutdown_rx: shut_rx,
    };
    let start = Instant::now();
    let client_task = tokio::spawn(async move {
        run_reverse_forward_once(&params, Some(ready_tx)).await
    });
    let r = tokio::time::timeout(Duration::from_secs(2), ready_rx).await??;
    assert!(r.is_err());
    assert!(r.err().unwrap_or_default().contains("timeout"));
    assert!(start.elapsed() < Duration::from_secs(2));
    let _ = client_task.await;
    hung_task.abort();
    Ok(())
}

#[tokio::test]
async fn mux_simplesocks_no_crlf_and_inner_1byte_probes() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;

    // Fallback server echoing exact bytes received so we verify 1-byte 'G'/'a'/'X' all replay cleanly.
    let fb_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    let fb_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = fb_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && let Some(data) = buf.get(..n)
                {
                    let _ = s.write_all(b"FB:").await;
                    let _ = s.write_all(data).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let mut cfg = base_server_cfg(cert, key, "mux-pw").await?;
    cfg.websocket.enabled = true;
    cfg.ssl.fallback_addr = fb_addr.ip().to_string();
    cfg.ssl.fallback_port = fb_addr.port();
    cfg.handshake_timeout_secs = 15;
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = make_tls_connector("localhost", false, Some(pin))?;
    let user_hash = UserHash::from_password("mux-pw");

    // P0-W1: Trojan Mux(0x7f) + MUX_CONN + simplesocks header WITHOUT trailing CRLF.
    let mut tls = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    let mux_hdr = build_request_header(
        &user_hash,
        Command::Mux,
        &TargetAddr::domain(trojan_proto::MUX_CONN_DOMAIN, 0),
    )?;
    tls.write_all(&mux_hdr).await?;
    tls.flush().await?;

    let sess = SmuxSession::client(tls, SmuxConfig::default())?;
    let mut stream = sess.open_stream().await?;
    let mut ss_hdr = bytes::BytesMut::new();
    ss_hdr.extend_from_slice(&[Command::Connect as u8]);
    TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port()).encode(&mut ss_hdr)?;
    // Payload starts immediately after port BE (NO \r\n!).
    let payload = b"AB-mux-no-crlf-payload";
    ss_hdr.extend_from_slice(payload);
    stream.write_all(&ss_hdr).await?;
    stream.flush().await?;
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
    assert_eq!(got.as_slice(), payload);
    sess.close().await;

    // P1-W3: Stalled 1-byte 'G', 'a', 'X' probes must all fall back within ~sniff_window (not 30s/15s).
    for probe in [b'G', b'a', b'X'] {
        let start = Instant::now();
        let mut s = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
        s.write_all(&[probe]).await?;
        s.flush().await?;
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await??;
        assert_eq!(out.as_slice(), &[b'F', b'B', b':', probe]);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    srv.shutdown_and_wait().await;
    fb_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn cascade_rejects_forward_proxy_and_post_auth_malformed_tail_never_falls_back() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;
    let fb_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    let fb_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fb_hits_srv = Arc::clone(&fb_hits);
    let fb_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = fb_listener.accept().await else {
                break;
            };
            fb_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await;
            let _ = s.shutdown().await;
        }
    });

    let pw = "cascade-secret-pw";
    let mut cfg = base_server_cfg(cert, key, pw).await?;
    cfg.run_type = RunType::Cascade;
    cfg.ssl.fallback_addr = fb_addr.ip().to_string();
    cfg.ssl.fallback_port = fb_addr.port();
    cfg.reverse.enabled = true;
    cfg.reverse.users = vec![ReverseUserConfig {
        password: SecretField::from(pw),
        allow_ports: vec![pick_free_port().await?.to_string()],
        max_listeners: 1,
        ..Default::default()
    }];
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = make_tls_connector("localhost", false, Some(pin))?;
    let user_hash = UserHash::from_password(pw);

    // 1. Connect command MUST be rejected in Cascade reverse-only mode.
    let mut s1 = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    let hdr = build_request_header(
        &user_hash,
        Command::Connect,
        &TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port()),
    )?;
    s1.write_all(&hdr).await?;
    s1.write_all(b"should-not-echo").await?;
    s1.flush().await?;
    let mut out = Vec::new();
    match s1.read_to_end(&mut out).await {
        Ok(_) => assert!(out.is_empty(), "cascade must reject Connect"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
            "unexpected error closing rejected Connect: {e:?}"
        ),
    }

    // 2. Post-auth malformed tail MUST NOT reach fallback server!
    let mut s2 = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    s2.write_all(user_hash.expose_bytes()).await?;
    s2.write_all(&[0x0d, 0x0a, 0xFE, 0x01, 127, 0, 0, 1, 0, 80, 0x0d, 0x0a])
        .await?;
    s2.flush().await?;
    let mut out2 = Vec::new();
    match s2.read_to_end(&mut out2).await {
        Ok(_) => assert!(out2.is_empty()),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof),
    }
    assert_eq!(
        fb_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "verified credential hash MUST NEVER be replayed to fallback"
    );

    srv.shutdown_and_wait().await;
    fb_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn egress_block_private_blocks_loopback_when_enabled() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;
    let mut cfg = base_server_cfg(cert, key, "egress-pw").await?;
    cfg.egress_block_private = true;
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = make_tls_connector("localhost", false, Some(pin))?;
    let user_hash = UserHash::from_password("egress-pw");

    let mut s = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    let hdr = build_request_header(
        &user_hash,
        Command::Connect,
        &TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port()),
    )?;
    s.write_all(&hdr).await?;
    s.write_all(b"blocked").await?;
    s.flush().await?;
    let mut out = Vec::new();
    match s.read_to_end(&mut out).await {
        Ok(_) => assert!(out.is_empty(), "egress_block_private must block 127.0.0.1"),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof),
    }

    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn dual_stack_localhost_connect_and_udp_idle_timeout() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;
    let mut cfg = base_server_cfg(cert, key, "ds-pw").await?;
    cfg.udp_idle_timeout_secs = 1;
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = make_tls_connector("localhost", false, Some(pin))?;
    let user_hash = UserHash::from_password("ds-pw");

    // Domain `localhost` may resolve `[::1]` before `127.0.0.1`; Connect must fall back cleanly.
    let mut s = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    let hdr = build_request_header(
        &user_hash,
        Command::Connect,
        &TargetAddr::domain("localhost", echo_addr.port()),
    )?;
    s.write_all(&hdr).await?;
    s.flush().await?;
    verify_echo(&mut s, b"dual-stack-ok").await?;
    drop(s);

    // Idle UDP Associate session must close automatically after udp_idle_timeout_secs (1s).
    let mut u = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    let udp_hdr = build_udp_associate_header(&user_hash)?;
    u.write_all(&udp_hdr).await?;
    u.flush().await?;
    let mut tail = [0u8; 16];
    let res = tokio::time::timeout(Duration::from_secs(4), u.read(&mut tail)).await?;
    match res {
        Ok(n) => assert_eq!(n, 0),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof),
    }

    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn client_shutdown_sends_unbind_and_releases_port() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;
    let rev_port = pick_free_port().await?;
    let pw = "cli-shut-pw";

    let mut cfg = base_server_cfg(cert, key, pw).await?;
    cfg.reverse.enabled = true;
    cfg.reverse.users = vec![ReverseUserConfig {
        password: SecretField::from(pw),
        allow_ports: vec![rev_port.to_string()],
        max_listeners: 1,
        ..Default::default()
    }];
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = Arc::new(make_tls_connector("localhost", false, Some(pin))?);

    let (cli_shut_tx, cli_shut_rx) = watch::channel(false);
    let params = ReverseForwardParams {
        remote_addr: tls_addr.to_string(),
        remote_port: rev_port,
        target: echo_addr.to_string(),
        user_hash: Arc::new(UserHash::from_password(pw)),
        tls_connector: Some(tls_conn),
        ws_cfg: None,
        use_v2: false,
        idle_timeout_secs: 15,
        stream_buffer: 262_144,
        stream_idle: Some(Duration::from_secs(10)),
        max_conns: 16,
        handshake_timeout: Duration::from_secs(5),
        shaping: SmuxShaping::default(),
        shutdown_rx: cli_shut_rx,
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    let cli_task = tokio::spawn(async move { run_reverse_forward_once(&params, Some(ready_tx)).await });
    ready_rx.await??;
    assert!(srv.registry.is_port_bound(rev_port));

    let _ = cli_shut_tx.send(true);
    let cli_res = tokio::time::timeout(Duration::from_secs(5), cli_task).await??;
    assert!(cli_res.is_ok());

    // Server must release port promptly after client shutdown/UnbindReq.
    for _ in 0..40 {
        if !srv.registry.is_port_bound(rev_port) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!srv.registry.is_port_bound(rev_port));

    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn policy_hot_reload_updates_passwords_and_acls_zero_drop() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;
    let port1 = pick_free_port().await?;
    let port2 = pick_free_port().await?;

    let mut cfg = base_server_cfg(cert, key, "old-pw").await?;
    cfg.reverse.enabled = true;
    cfg.reverse.users = vec![ReverseUserConfig {
        name: Some("old-agent".to_owned()),
        password: SecretField::from("old-pw"),
        allow_ports: vec![port1.to_string()],
        bind_host: "127.0.0.1".to_owned(),
        max_listeners: 1,
        same_user_preempt: None,
    }];
    let (srv, _tx) = start_with_shutdown(cfg.clone()).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = make_tls_connector("localhost", false, Some(pin))?;

    let old_hash = UserHash::from_password("old-pw");
    let new_hash = UserHash::from_password("new-pw");
    let echo_target = TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port());

    // 1. Establish an active connection with the initial password before reload.
    let mut active_tls = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    active_tls
        .write_all(&build_request_header(&old_hash, Command::Connect, &echo_target)?)
        .await?;
    verify_echo(&mut active_tls, b"before-policy-reload").await?;

    // 2. Hot-reload policy: replace password with "new-pw" and grant reverse ACL on port2 only.
    let mut updated = cfg.clone();
    updated.password = vec![SecretField::from("new-pw")];
    updated.reverse.users = vec![ReverseUserConfig {
        name: Some("new-agent".to_owned()),
        password: SecretField::from("new-pw"),
        allow_ports: vec![port2.to_string()],
        bind_host: "127.0.0.1".to_owned(),
        max_listeners: 1,
        same_user_preempt: None,
    }];
    srv.reload_from_config(&updated)?;

    // 3. Existing connection MUST remain alive across policy hot-reload (zero drop).
    verify_echo(&mut active_tls, b"after-policy-reload-still-alive").await?;

    // 4. New password works for forward proxy and reverse ACL port2 (and is refused on port1).
    let mut new_tls = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    new_tls
        .write_all(&build_request_header(&new_hash, Command::Connect, &echo_target)?)
        .await?;
    verify_echo(&mut new_tls, b"new-password-works").await?;
    drop(new_tls);

    assert_eq!(
        try_raw_reverse_bind(tls_addr, &tls_conn, &new_hash, port2, false).await?,
        BindCode::Ok
    );
    assert_eq!(
        try_raw_reverse_bind(tls_addr, &tls_conn, &new_hash, port1, false).await?,
        BindCode::Acl
    );

    // 5. Revoked password MUST NOT connect as Trojan anymore.
    let mut revoked = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    revoked
        .write_all(&build_request_header(&old_hash, Command::Connect, &echo_target)?)
        .await?;
    revoked.write_all(b"should-not-echo").await?;
    revoked.flush().await?;
    let mut revoked_out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), revoked.read_to_end(&mut revoked_out)).await;
    assert_ne!(revoked_out.as_slice(), b"should-not-echo");

    // 6. Invalid config reload MUST fail cleanly while preserving the active "new-pw" policy.
    let mut invalid = updated.clone();
    invalid.password.clear();
    invalid.reverse.users.clear();
    assert!(srv.reload_from_config(&invalid).is_err());

    let mut still_ok = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    still_ok
        .write_all(&build_request_header(&new_hash, Command::Connect, &echo_target)?)
        .await?;
    verify_echo(&mut still_ok, b"policy-preserved-after-invalid-reload").await?;

    drop(active_tls);
    drop(still_ok);
    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn forward_mux_v2_auto_negotiates_and_echoes() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;

    let mut cfg = base_server_cfg(cert, key, "mux-v2-pw").await?;
    cfg.handshake_timeout_secs = 15;
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = make_tls_connector("localhost", false, Some(pin))?;
    let user_hash = UserHash::from_password("mux-v2-pw");

    let mut tls = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    let mux_hdr = build_request_header(
        &user_hash,
        Command::Mux,
        &TargetAddr::domain(trojan_proto::MUX_CONN_DOMAIN, 0),
    )?;
    tls.write_all(&mux_hdr).await?;
    tls.flush().await?;

    let smux_cfg = SmuxConfig {
        version: SmuxVersion::V2,
        ..SmuxConfig::default()
    };
    let sess = SmuxSession::client(tls, smux_cfg)?;
    let mut stream = sess.open_stream().await?;
    let mut ss_hdr = bytes::BytesMut::new();
    ss_hdr.extend_from_slice(&[Command::Connect as u8]);
    TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port()).encode(&mut ss_hdr)?;
    let payload = b"forward-mux-v2-hello-world";
    ss_hdr.extend_from_slice(payload);
    stream.write_all(&ss_hdr).await?;
    stream.flush().await?;

    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await?;
    assert_eq!(got.as_slice(), payload);
    drop(stream);

    // P2-2: Verify Command::UdpAssociate sub-stream over the same mux v2 session.
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp_echo.local_addr()?;
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((n, from)) = udp_echo.recv_from(&mut buf).await
            && let Some(data) = buf.get(..n)
        {
            let _ = udp_echo.send_to(data, from).await;
        }
    });

    let mut udp_stream = sess.open_stream().await?;
    let mut udp_ss_hdr = bytes::BytesMut::new();
    udp_ss_hdr.extend_from_slice(&[Command::UdpAssociate as u8]);
    TargetAddr::from_ip_port(udp_addr.ip(), udp_addr.port()).encode(&mut udp_ss_hdr)?;
    let udp_payload = b"forward-mux-v2-udp-ping";
    let udp_pkt = encode_udp_packet(
        &TargetAddr::from_ip_port(udp_addr.ip(), udp_addr.port()),
        udp_payload,
    )?;
    udp_stream.write_all(&udp_ss_hdr).await?;
    udp_stream.write_all(&udp_pkt).await?;
    udp_stream.flush().await?;

    let udp_reply =
        tokio::time::timeout(Duration::from_secs(5), read_udp_packet(&mut udp_stream)).await??;
    assert_eq!(udp_reply.payload.as_ref(), udp_payload);
    let _ = udp_task.await;

    drop(udp_stream);
    drop(sess);
    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn reverse_only_user_rejected_on_forward_proxy() -> TestResult {
    let dir = TempDir::new()?;
    let (cert, key, pin) = gen_self_signed_cert(dir.path(), "localhost")?;
    let (echo_addr, echo_task) = spawn_echo_server().await?;
    let rev_port = pick_free_port().await?;

    let mut cfg = base_server_cfg(cert, key, "fwd-secret").await?;
    cfg.reverse.enabled = true;
    cfg.reverse.users = vec![ReverseUserConfig {
        name: Some("rev-agent".to_owned()),
        password: SecretField::from("rev-only-secret"),
        allow_ports: vec![rev_port.to_string()],
        bind_host: "127.0.0.1".to_owned(),
        max_listeners: 1,
        same_user_preempt: Some(false),
    }];
    let (srv, _tx) = start_with_shutdown(cfg).await?;
    let tls_addr = srv.tls_addr.ok_or("missing tls_addr")?;
    let tls_conn = make_tls_connector("localhost", false, Some(pin))?;

    let fwd_hash = UserHash::from_password("fwd-secret");
    let rev_hash = UserHash::from_password("rev-only-secret");
    let echo_target = TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port());

    // 1. Reverse-only credential MUST still succeed for reverse tunnel bind.
    assert_eq!(
        try_raw_reverse_bind(tls_addr, &tls_conn, &rev_hash, rev_port, false).await?,
        BindCode::Ok
    );

    // 2. Reverse-only credential MUST be rejected on forward CONNECT.
    let mut s_conn = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    s_conn
        .write_all(&build_request_header(&rev_hash, Command::Connect, &echo_target)?)
        .await?;
    s_conn.write_all(b"should-not-echo").await?;
    s_conn.flush().await?;
    let mut out = Vec::new();
    match tokio::time::timeout(Duration::from_secs(2), s_conn.read_to_end(&mut out)).await? {
        Ok(_) => assert!(out.is_empty(), "reverse-only user must be rejected on CONNECT"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
            "unexpected error closing rejected CONNECT: {e:?}"
        ),
    }

    // 3. Reverse-only credential MUST be rejected on forward UDP Associate.
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp_echo.local_addr()?;
    let mut s_udp = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    s_udp.write_all(&build_udp_associate_header(&rev_hash)?).await?;
    let pkt = encode_udp_packet(
        &TargetAddr::from_ip_port(udp_addr.ip(), udp_addr.port()),
        b"blocked-udp",
    )?;
    s_udp.write_all(&pkt).await?;
    s_udp.flush().await?;
    let mut udp_out = Vec::new();
    match tokio::time::timeout(Duration::from_secs(2), s_udp.read_to_end(&mut udp_out)).await? {
        Ok(_) => assert!(udp_out.is_empty(), "reverse-only user must be rejected on UDP"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
            "unexpected error closing rejected UDP: {e:?}"
        ),
    }

    // 4. Forward credential MUST still succeed on forward CONNECT.
    let mut s_fwd = tls_conn.connect(TcpStream::connect(tls_addr).await?, None).await?;
    s_fwd
        .write_all(&build_request_header(&fwd_hash, Command::Connect, &echo_target)?)
        .await?;
    verify_echo(&mut s_fwd, b"fwd-secret-allowed").await?;
    drop(s_fwd);

    srv.shutdown_and_wait().await;
    echo_task.abort();
    Ok(())
}
