use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use transport_tls::{
    ClientTlsOptions, HotReloadCertResolver, InnerDemux, OuterDemux, ServerTlsOptions,
    TlsClientConnector, accept_tls_or_fallback, build_server_config, cert_sha256_hex,
    demux_http_or_trojan, install_default_crypto_provider, is_sni_matched,
    load_certs_from_pem, normalize_cert_pin, parse_server_name, relay_half_close,
    verify_cert_pin_ct,
};

fn generate_self_signed(subject_alt_names: Vec<String>) -> (String, String, String) {
    let certified = match rcgen::generate_simple_self_signed(subject_alt_names) {
        Ok(c) => c,
        Err(e) => panic!("rcgen failed: {e}"),
    };
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    let der = certified.cert.der().to_vec();
    let pin = cert_sha256_hex(&der);
    (cert_pem, key_pem, pin)
}

#[test]
fn sni_wildcard_and_server_name_parsing() {
    assert!(is_sni_matched("example.com", "example.com"));
    assert!(is_sni_matched("*.example.com", "a.example.com"));
    assert!(!is_sni_matched("*.example.com", "a.b.example.com"));
    assert!(!is_sni_matched("*.example.com", "example.com"));

    assert!(parse_server_name("frp.toimc.com").is_ok());
    assert!(parse_server_name("127.0.0.1").is_ok());
    assert!(parse_server_name("::1").is_ok());
    assert!(parse_server_name("[::1]").is_ok());
    assert!(parse_server_name("").is_err());
}

#[test]
fn cert_pin_normalization_and_ct_verify() {
    let (cert_pem, _, pin_hex) = generate_self_signed(vec!["localhost".to_owned()]);
    let certs = match load_certs_from_pem(cert_pem.as_bytes()) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    let leaf = match certs.first() {
        Some(c) => c,
        None => panic!("missing leaf"),
    };

    // Colon-separated uppercase form.
    let colon_pin = pin_hex
        .as_bytes()
        .chunks(2)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join(":")
        .to_ascii_uppercase();
    let parsed = match normalize_cert_pin(&colon_pin) {
        Ok(p) => p,
        Err(e) => panic!("{e}"),
    };
    assert!(verify_cert_pin_ct(leaf.as_ref(), &parsed).is_ok());

    let mut wrong = parsed;
    if let Some(b) = wrong.first_mut() {
        *b ^= 0xff;
    }
    assert!(verify_cert_pin_ct(leaf.as_ref(), &wrong).is_err());
    assert!(normalize_cert_pin("deadbeef").is_err());
}

#[tokio::test]
async fn client_verify_false_pin_no_san_ip_and_hot_reload() {
    let dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => panic!("{e}"),
    };
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");

    // Generate cert with NO SANs to prove verify_tls=false + pin + IP SNI works.
    let (cert1_pem, key1_pem, pin1) = generate_self_signed(vec![]);
    std::fs::write(&cert_path, &cert1_pem).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&key_path, &key1_pem).unwrap_or_else(|e| panic!("{e}"));

    let server_opts = ServerTlsOptions::new(cert_path.clone(), key_path.clone());
    let (server_cfg, resolver) = match build_server_config(&server_opts) {
        Ok(v) => v,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(resolver.generation(), 1);
    assert_eq!(resolver.active_leaf_sha256().as_deref(), Some(pin1.as_str()));

    let acceptor = TlsAcceptor::from(server_cfg);

    // 1. Handshake succeeds with IP SNI, verify_tls=false, and matching pin.
    let mut c_opts = ClientTlsOptions::new("127.0.0.1");
    c_opts.verify_tls = false;
    c_opts.cert_pin_sha256 = Some(pin1.clone());
    let connector = match TlsClientConnector::new(&c_opts) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let srv_acc = acceptor.clone();
    let srv_task = tokio::spawn(async move {
        let demux = accept_tls_or_fallback(server_io, &srv_acc, Duration::from_secs(5)).await;
        let Ok(OuterDemux::Tls(mut tls)) = demux else {
            panic!("expected TLS connection");
        };
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap_or_else(|e| panic!("{e}"));
        tls.write_all(&buf).await.unwrap_or_else(|e| panic!("{e}"));
        tls.shutdown().await.unwrap_or_else(|e| panic!("{e}"));
        // Keep connection alive briefly to verify hot-reload doesn't disrupt it.
        tls
    });

    let mut tls_c = match connector.connect(client_io, None).await {
        Ok(s) => s,
        Err(e) => panic!("client connect failed: {e}"),
    };
    tls_c.write_all(b"PING").await.unwrap_or_else(|e| panic!("{e}"));
    let mut echo = [0u8; 4];
    tls_c.read_exact(&mut echo).await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&echo, b"PING");
    let _kept_alive = srv_task.await.unwrap_or_else(|e| panic!("{e}"));

    // 2. Wrong pin is rejected.
    let mut bad_opts = ClientTlsOptions::new("127.0.0.1");
    bad_opts.verify_tls = false;
    bad_opts.cert_pin_sha256 = Some("0".repeat(64));
    let bad_connector = match TlsClientConnector::new(&bad_opts) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    let (ci2, si2) = tokio::io::duplex(16 * 1024);
    let srv_acc2 = acceptor.clone();
    let _srv2 = tokio::spawn(async move {
        let _ = accept_tls_or_fallback(si2, &srv_acc2, Duration::from_secs(5)).await;
    });
    assert!(bad_connector.connect(ci2, None).await.is_err());

    // 3. Hot-reload cert on disk (corrupt write first preserves old cert, then valid swap succeeds).
    std::fs::write(&cert_path, b"not a valid pem").unwrap_or_else(|e| panic!("{e}"));
    assert!(resolver.reload_if_changed().is_err());
    assert_eq!(resolver.generation(), 1);
    assert_eq!(resolver.active_leaf_sha256().as_deref(), Some(pin1.as_str()));

    let (cert2_pem, key2_pem, pin2) = generate_self_signed(vec!["localhost".to_owned()]);
    std::fs::write(&cert_path, &cert2_pem).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&key_path, &key2_pem).unwrap_or_else(|e| panic!("{e}"));
    let swapped = match resolver.reload_if_changed() {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    assert!(swapped);
    assert_eq!(resolver.generation(), 2);
    assert_eq!(resolver.active_leaf_sha256().as_deref(), Some(pin2.as_str()));

    // New handshake with a fresh connector matching pin2 succeeds.
    let mut c2_opts = ClientTlsOptions::new("localhost");
    c2_opts.verify_tls = false;
    c2_opts.cert_pin_sha256 = Some(pin2);
    let connector2 = match TlsClientConnector::new(&c2_opts) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    let (ci3, si3) = tokio::io::duplex(16 * 1024);
    let srv_acc3 = acceptor.clone();
    let _srv3 = tokio::spawn(async move {
        let _ = accept_tls_or_fallback(si3, &srv_acc3, Duration::from_secs(5)).await;
    });
    assert!(connector2.connect(ci3, None).await.is_ok());

    // Regression test for P1-1: REUSING the original pinned `connector` (which had
    // enable_session_resumption = true) after cert rotation MUST still reject cert2.
    let (ci4, si4) = tokio::io::duplex(16 * 1024);
    let srv_acc4 = acceptor.clone();
    let _srv4 = tokio::spawn(async move {
        let _ = accept_tls_or_fallback(si4, &srv_acc4, Duration::from_secs(5)).await;
    });
    assert!(
        connector.connect(ci4, None).await.is_err(),
        "reused pinned connector must reject rotated cert (session resumption disabled)"
    );

    // Sanity check direct HotReloadCertResolver type access.
    let provider = match install_default_crypto_provider() {
        Ok(p) => p,
        Err(e) => panic!("{e}"),
    };
    let direct = HotReloadCertResolver::from_files(cert_path, key_path, provider, false, None);
    assert!(direct.is_ok());
}

#[tokio::test]
async fn non_tls_fallback_and_inner_http_trojan_demux() {
    let dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => panic!("{e}"),
    };
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let (cert_pem, key_pem, _) = generate_self_signed(vec!["localhost".to_owned()]);
    std::fs::write(&cert_path, &cert_pem).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&key_path, &key_pem).unwrap_or_else(|e| panic!("{e}"));
    let (server_cfg, _) = match build_server_config(&ServerTlsOptions::new(cert_path, key_path)) {
        Ok(v) => v,
        Err(e) => panic!("{e}"),
    };
    let acceptor = TlsAcceptor::from(server_cfg);

    // Non-TLS HTTP request falls back verbatim.
    let (mut client, server) = tokio::io::duplex(1024);
    client
        .write_all(b"GET /health HTTP/1.1\r\n\r\n")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut out = match accept_tls_or_fallback(server, &acceptor, Duration::from_secs(2)).await {
        Ok(OuterDemux::NonTls(s)) => s,
        Ok(_) => panic!("expected NonTls"),
        Err(e) => panic!("{e}"),
    };
    let mut buf = vec![0u8; 24];
    out.read_exact(&mut buf)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(buf.as_slice(), b"GET /health HTTP/1.1\r\n\r\n");

    // Inner HTTP vs Trojan demux.
    let (mut c_http, s_http) = tokio::io::duplex(1024);
    c_http
        .write_all(b"GET /ws HTTP/1.1\r\n")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let InnerDemux::Http { prefix, mut stream } =
        (match demux_http_or_trojan(s_http, Duration::from_secs(2)).await {
            Ok(d) => d,
            Err(e) => panic!("{e}"),
        })
    else {
        panic!("expected Http");
    };
    assert!(prefix.starts_with(b"GET "));
    drop(c_http);
    let mut rest = Vec::new();
    stream
        .read_to_end(&mut rest)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut full_http = prefix;
    full_http.extend_from_slice(&rest);
    assert_eq!(full_http.as_slice(), b"GET /ws HTTP/1.1\r\n");

    let (mut c_tr, s_tr) = tokio::io::duplex(1024);
    c_tr.write_all(b"deadbeef")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let InnerDemux::Trojan { prefix: p2, stream: mut st2 } =
        (match demux_http_or_trojan(s_tr, Duration::from_secs(2)).await {
            Ok(d) => d,
            Err(e) => panic!("{e}"),
        })
    else {
        panic!("expected Trojan");
    };
    let mut tail = Vec::new();
    drop(c_tr);
    st2.read_to_end(&mut tail)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut full = p2;
    full.extend_from_slice(&tail);
    assert_eq!(full.as_slice(), b"deadbeef");

    // Regression test for P1-W3: 1-byte HTTP-method prefix ('G') that stalls past
    // the short sniff window MUST preserve the byte for fallback rather than
    // returning TimedOut and dropping the connection.
    let (mut c_one, s_one) = tokio::io::duplex(1024);
    c_one.write_all(b"G").await.unwrap_or_else(|e| panic!("{e}"));
    let InnerDemux::Trojan { prefix: p3, .. } =
        (match demux_http_or_trojan(s_one, Duration::from_millis(80)).await {
            Ok(d) => d,
            Err(e) => panic!("expected fallback prefix on partial HTTP timeout, got {e}"),
        })
    else {
        panic!("expected Trojan fallback handoff for stalled 1-byte 'G'");
    };
    assert_eq!(p3.as_slice(), b"G");
}

#[tokio::test]
async fn relay_half_close_preserves_http_response_after_client_fin() {
    let (mut client, mut relay_in) = tokio::io::duplex(4096);
    let (mut relay_out, mut backend) = tokio::io::duplex(4096);

    let relay_task = tokio::spawn(async move {
        relay_half_close(&mut relay_in, &mut relay_out, Duration::from_secs(5)).await
    });

    // Backend waits for client EOF (half-close), THEN writes full HTTP response.
    let backend_task = tokio::spawn(async move {
        let mut req = Vec::new();
        backend
            .read_to_end(&mut req)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(req.as_slice(), b"GET / HTTP/1.0\r\n\r\n");
        backend
            .write_all(b"HTTP/1.0 200 OK\r\n\r\nHALF_CLOSE_OK")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        backend.shutdown().await.unwrap_or_else(|e| panic!("{e}"));
    });

    client
        .write_all(b"GET / HTTP/1.0\r\n\r\n")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    client.shutdown().await.unwrap_or_else(|e| panic!("{e}"));

    let mut resp = Vec::new();
    client
        .read_to_end(&mut resp)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(resp.as_slice(), b"HTTP/1.0 200 OK\r\n\r\nHALF_CLOSE_OK");

    backend_task.await.unwrap_or_else(|e| panic!("{e}"));
    let relay_res = relay_task.await.unwrap_or_else(|e| panic!("{e}"));
    assert!(relay_res.is_ok());
}

struct ReadCountingStream<S> {
    inner: S,
    reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ReadCountingStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let res = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(res, std::task::Poll::Ready(Ok(()))) {
            this.reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        res
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ReadCountingStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn single_read_sniff_for_tls_and_inner_demux() {
    let dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => panic!("{e}"),
    };
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let (cert_pem, key_pem, pin) = generate_self_signed(vec!["localhost".to_owned()]);
    std::fs::write(&cert_path, &cert_pem).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&key_path, &key_pem).unwrap_or_else(|e| panic!("{e}"));
    let (server_cfg, _) = match build_server_config(&ServerTlsOptions::new(cert_path, key_path)) {
        Ok(v) => v,
        Err(e) => panic!("{e}"),
    };
    let acceptor = TlsAcceptor::from(server_cfg);

    // 1. Non-TLS HTTP request is captured in a single read syscall.
    let (mut c_plain, s_plain) = tokio::io::duplex(4096);
    let reads_plain = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted_plain = ReadCountingStream {
        inner: s_plain,
        reads: std::sync::Arc::clone(&reads_plain),
    };
    let payload = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    c_plain.write_all(payload).await.unwrap_or_else(|e| panic!("{e}"));
    let Ok(OuterDemux::NonTls(mut out)) =
        accept_tls_or_fallback(counted_plain, &acceptor, Duration::from_secs(2)).await
    else {
        panic!("expected NonTls");
    };
    assert_eq!(reads_plain.load(std::sync::atomic::Ordering::Relaxed), 1);
    let mut got = vec![0u8; payload.len()];
    out.read_exact(&mut got).await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(got.as_slice(), payload);

    // 2. Inner HTTP request is classified in a single read with full payload preserved.
    let (mut c_http, s_http) = tokio::io::duplex(4096);
    let reads_http = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted_http = ReadCountingStream {
        inner: s_http,
        reads: std::sync::Arc::clone(&reads_http),
    };
    let ws_req = b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n";
    c_http.write_all(ws_req).await.unwrap_or_else(|e| panic!("{e}"));
    let InnerDemux::Http { prefix, mut stream } =
        (match demux_http_or_trojan(counted_http, Duration::from_secs(2)).await {
            Ok(d) => d,
            Err(e) => panic!("{e}"),
        })
    else {
        panic!("expected Http");
    };
    assert_eq!(reads_http.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(prefix.as_slice(), ws_req);
    drop(c_http);
    let mut tail = Vec::new();
    stream.read_to_end(&mut tail).await.unwrap_or_else(|e| panic!("{e}"));
    assert!(tail.is_empty());

    // 3. Inner Trojan header is classified in a single read with all bytes preserved.
    let (mut c_tr, s_tr) = tokio::io::duplex(4096);
    let reads_tr = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted_tr = ReadCountingStream {
        inner: s_tr,
        reads: std::sync::Arc::clone(&reads_tr),
    };
    let tr_bytes = b"0123456789abcdef0123456789abcdef0123456789abcdef01234567\r\n";
    c_tr.write_all(tr_bytes).await.unwrap_or_else(|e| panic!("{e}"));
    let InnerDemux::Trojan { prefix: p2, .. } =
        (match demux_http_or_trojan(counted_tr, Duration::from_secs(2)).await {
            Ok(d) => d,
            Err(e) => panic!("{e}"),
        })
    else {
        panic!("expected Trojan");
    };
    assert_eq!(reads_tr.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(p2.as_slice(), tr_bytes);

    // 4. Full TLS handshake completes cleanly when ClientHello is read in one chunk.
    let mut c_opts = ClientTlsOptions::new("localhost");
    c_opts.verify_tls = false;
    c_opts.cert_pin_sha256 = Some(pin);
    let connector = match TlsClientConnector::new(&c_opts) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    let (ci, si) = tokio::io::duplex(16 * 1024);
    let srv_reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted_si = ReadCountingStream {
        inner: si,
        reads: std::sync::Arc::clone(&srv_reads),
    };
    let srv_acc = acceptor.clone();
    let srv_task = tokio::spawn(async move {
        let Ok(OuterDemux::Tls(mut tls)) =
            accept_tls_or_fallback(counted_si, &srv_acc, Duration::from_secs(5)).await
        else {
            panic!("expected TLS");
        };
        let mut buf = [0u8; 2];
        tls.read_exact(&mut buf).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(&buf, b"OK");
    });
    let mut cli_tls = match connector.connect(ci, None).await {
        Ok(s) => s,
        Err(e) => panic!("{e}"),
    };
    cli_tls.write_all(b"OK").await.unwrap_or_else(|e| panic!("{e}"));
    cli_tls.flush().await.unwrap_or_else(|e| panic!("{e}"));
    srv_task.await.unwrap_or_else(|e| panic!("{e}"));
}

#[tokio::test]
async fn demux_empty_prefix_timeout_returns_empty_timeout_not_error() {
    let (_c, s) = tokio::io::duplex(1024);
    let res = demux_http_or_trojan(s, Duration::from_millis(50))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(res, InnerDemux::EmptyTimeout { .. }));
}

#[tokio::test]
async fn relay_half_close_cancels_on_error() {
    struct FailRead;
    impl tokio::io::AsyncRead for FailRead {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "boom",
            )))
        }
    }
    impl tokio::io::AsyncWrite for FailRead {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    let mut a = FailRead;
    let (mut b, _peer) = tokio::io::duplex(1024);
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        transport_tls::relay_half_close(&mut a, &mut b, Duration::from_secs(30)),
    )
    .await
    .unwrap_or_else(|_| panic!("relay hung instead of cancelling sibling"));
    assert!(res.is_err());
}
