#![cfg(all(feature = "plugins", unix))]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use plugin_host::{
    ConnMeta, InstalledPlugin, ManifestLock, ManifestSignatureEnvelope, PayloadMode, PluginCache,
    PluginEntry, PluginError, PluginFetcher, PluginManifest, PluginPlatformAsset,
    PluginProcessSpec, PluginRole, PluginSupervisor, ReleaseSource, TrustedKey, TrustedKeyring,
    current_target_triple, sha256_hex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use trojan_core::{ClientTransportStack, OutboundDialMeta};
use trojan_proto::{Address, Command, TargetAddr, UserHash, build_request_header};
use trojan_rs::client::{run_client, run_local_inbound_uds_loop};
use trojan_rs::config::{AppConfig, InboundPluginConfig, RunType};
use trojan_rs::server::start_server;

fn spawn_mock_release_server(
    routes: BTreeMap<String, Vec<u8>>,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let handle = std::thread::spawn(move || {
        for stream_res in listener.incoming().take(16) {
            let Ok(mut stream) = stream_res else { break };
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            if let Some(body) = routes.get(path) {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(body);
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            let _ = stream.flush();
        }
    });
    (format!("http://{addr}"), handle)
}

fn generate_self_signed_cert(dir: &std::path::Path) -> (String, String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .unwrap_or_else(|e| panic!("{e}"));
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap_or_else(|e| panic!("{e}"));
    let pin = sha256_hex(cert.cert.der());
    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
        pin,
    )
}

#[test]
fn mock_release_server_sync_verify_tamper_and_rollback() {
    let target = current_target_triple();
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let keyring = TrustedKeyring::new(vec![TrustedKey {
        key_id: "k1".to_owned(),
        public_key: sk.verifying_key().to_bytes(),
    }]);

    let bin_bytes = b"#!/bin/sh\necho ok\n".to_vec();
    let bin_sha = sha256_hex(&bin_bytes);
    let asset_name = format!("plugin-demo-v0.1.0-{target}");

    let mut assets = BTreeMap::new();
    assets.insert(
        target.to_owned(),
        PluginPlatformAsset {
            asset: asset_name.clone(),
            sha256: bin_sha.clone(),
            size: None,
        },
    );
    let manifest = PluginManifest {
        manifest_epoch: 10,
        generated_at: None,
        expires_at: None,
        repo: None,
        plugins: vec![PluginEntry {
            name: "plugin-demo".to_owned(),
            version: "0.1.0".to_owned(),
            role: PluginRole::LocalInbound,
            min_core_version: "0.2.0".to_owned(),
            payload_mode: Some(PayloadMode::TrojanPlain),
            assets,
        }],
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap_or_else(|e| panic!("{e}"));
    let sig_bytes = serde_json::to_vec(&ManifestSignatureEnvelope {
        key_id: "k1".to_owned(),
        signature_hex: hex::encode(sk.sign(&manifest_bytes).to_bytes()),
    })
    .unwrap_or_else(|e| panic!("{e}"));

    let mut routes = BTreeMap::new();
    routes.insert("/manifest.json".to_owned(), manifest_bytes.clone());
    routes.insert("/manifest.json.sig".to_owned(), sig_bytes.clone());
    routes.insert(format!("/{asset_name}"), bin_bytes.clone());
    let (base_url, _srv) = spawn_mock_release_server(routes);

    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cache = PluginCache::new(dir.path().to_path_buf());
    let fetcher = PluginFetcher::new(
        ReleaseSource::custom_base(&base_url),
        keyring.clone(),
        "0.2.0",
    );

    // 1. One-shot sync succeeds and locks epoch 10.
    let synced = fetcher.sync_all(&cache).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(synced.len(), 1);
    assert!(
        cache
            .verify_cached("plugin-demo", "0.1.0", target, &bin_sha)
            .unwrap_or_else(|e| panic!("{e}"))
    );

    // 2. Tampered signature is rejected.
    let mut bad_sig_routes = BTreeMap::new();
    bad_sig_routes.insert("/manifest.json".to_owned(), manifest_bytes);
    bad_sig_routes.insert(
        "/manifest.json.sig".to_owned(),
        serde_json::to_vec(&ManifestSignatureEnvelope {
            key_id: "k1".to_owned(),
            signature_hex: "00".repeat(64),
        })
        .unwrap_or_else(|e| panic!("{e}")),
    );
    let (bad_sig_url, _bad_srv) = spawn_mock_release_server(bad_sig_routes);
    let bad_fetcher = PluginFetcher::new(
        ReleaseSource::custom_base(&bad_sig_url),
        keyring.clone(),
        "0.2.0",
    );
    assert!(matches!(
        bad_fetcher.sync_all(&cache),
        Err(PluginError::BadSignature(_))
    ));

    // 3. Older epoch (9 < 10) with valid signature is rejected by anti-rollback.
    let mut old_manifest = manifest;
    old_manifest.manifest_epoch = 9;
    let old_bytes = serde_json::to_vec(&old_manifest).unwrap_or_else(|e| panic!("{e}"));
    let old_sig = serde_json::to_vec(&ManifestSignatureEnvelope {
        key_id: "k1".to_owned(),
        signature_hex: hex::encode(sk.sign(&old_bytes).to_bytes()),
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let mut old_routes = BTreeMap::new();
    old_routes.insert("/manifest.json".to_owned(), old_bytes);
    old_routes.insert("/manifest.json.sig".to_owned(), old_sig);
    let (old_url, _old_srv) = spawn_mock_release_server(old_routes);
    let old_fetcher = PluginFetcher::new(
        ReleaseSource::custom_base(&old_url),
        keyring,
        "0.2.0",
    );
    assert!(matches!(
        old_fetcher.sync_all(&cache),
        Err(PluginError::RollbackRejected {
            incoming: 9,
            locked: 10
        })
    ));
}

#[tokio::test]
async fn server_uds_inbound_trojan_plain_and_client_local_inbound_roundtrip() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let (cert_path, key_path, pin) = generate_self_signed_cert(dir.path());
    let server_uds = dir.path().join("run").join("inbound.sock");
    let client_uds = dir.path().join("run").join("local-in.sock");

    // Local TCP echo target.
    let echo_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let echo_addr = echo_listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Some(chunk) = buf.get(..n)
                        && s.write_all(chunk).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    // Start trojan-rs server with TLS + UDS inbound bridge (trojan-plain).
    let pw = "v3-plugin-pw";
    let probe = StdTcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let free_port = probe.local_addr().unwrap_or_else(|e| panic!("{e}")).port();
    drop(probe);
    let mut cfg = AppConfig {
        run_type: RunType::Server,
        local_addr: "127.0.0.1".to_owned(),
        local_port: free_port,
        password: vec![pw.into()],
        ..Default::default()
    };
    cfg.ssl.cert = cert_path;
    cfg.ssl.key = key_path;
    cfg.ssl.verify_hostname = false;
    cfg.plugins.inbound_plugins = vec![InboundPluginConfig {
        name: "mock-shadowtls".to_owned(),
        sock_path: server_uds.to_string_lossy().into_owned(),
        payload_mode: "trojan-plain".to_owned(),
        bin_path: None,
        config_json: None,
    }];

    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
    let srv = start_server(cfg, shut_tx.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let tls_addr = srv.tls_addr.unwrap_or_else(|| panic!("missing tls_addr"));

    // 1. Test server UDS inbound bridge directly with ConnMeta carrying real client IP.
    let mut u = UnixStream::connect(&server_uds)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let meta = ConnMeta {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 54321),
        sni: Some("example.com".to_owned()),
    };
    meta.write_to(&mut u).await.unwrap_or_else(|e| panic!("{e}"));
    let user_hash = UserHash::from_password(pw);
    let target = TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port());
    let req_hdr =
        build_request_header(&user_hash, Command::Connect, &target).unwrap_or_else(|e| panic!("{e}"));
    u.write_all(&req_hdr).await.unwrap_or_else(|e| panic!("{e}"));
    u.write_all(b"hello-uds-inbound")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    u.flush().await.unwrap_or_else(|e| panic!("{e}"));
    let mut reply = [0u8; 17];
    u.read_exact(&mut reply)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&reply, b"hello-uds-inbound");
    drop(u);

    // 2. Test client local-inbound UDS forward bridge -> TLS trojan-rs server -> echo.
    let mut tls_opts = transport_tls::ClientTlsOptions::new("localhost");
    tls_opts.verify_tls = false;
    tls_opts.cert_pin_sha256 = Some(pin);
    let tls_conn = Arc::new(
        transport_tls::TlsClientConnector::new(&tls_opts).unwrap_or_else(|e| panic!("{e}")),
    );
    let stack = ClientTransportStack::from_parts(Some(tls_conn), None, Duration::from_secs(5));
    let client_task = tokio::spawn(run_local_inbound_uds_loop(
        client_uds.clone(),
        tls_addr.to_string(),
        Arc::new(user_hash),
        stack,
        None,
        Some(Duration::from_secs(10)),
        shut_rx,
    ));

    // Wait for client_uds socket to appear.
    for _ in 0..40 {
        if client_uds.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let mut c = UnixStream::connect(&client_uds)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // Write Trojan tail: CMD(0x01) + ATYP(0x01) + IPv4 + PORT + CRLF
    let mut tail = Vec::new();
    tail.push(Command::Connect as u8);
    if let Address::Ipv4(v4) = target.addr {
        tail.push(0x01);
        tail.extend_from_slice(&v4.octets());
    }
    tail.extend_from_slice(&target.port.to_be_bytes());
    tail.extend_from_slice(&[0x0d, 0x0a]);
    c.write_all(&tail).await.unwrap_or_else(|e| panic!("{e}"));
    c.write_all(b"hello-local-inbound")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    c.flush().await.unwrap_or_else(|e| panic!("{e}"));
    let mut reply2 = [0u8; 19];
    c.read_exact(&mut reply2)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&reply2, b"hello-local-inbound");
    drop(c);

    let _ = shut_tx.send(true);
    let _ = client_task.await;
    srv.shutdown_and_wait().await;
}

fn install_mock_plugin_script(
    cache: &PluginCache,
    name: &str,
    script: &str,
) -> InstalledPlugin {
    let target = current_target_triple();
    let version = "0.1.0";
    let bytes = script.as_bytes();
    let sha = sha256_hex(bytes);
    cache
        .write_binary_atomic(name, version, target, &sha, bytes)
        .unwrap_or_else(|e| panic!("write mock plugin {name}: {e}"));
    InstalledPlugin {
        name: name.to_owned(),
        version: version.to_owned(),
        target: target.to_owned(),
        sha256: sha,
    }
}

async fn spawn_echo_server() -> SocketAddr {
    let echo_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let echo_addr = echo_listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Some(chunk) = buf.get(..n)
                        && s.write_all(chunk).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    echo_addr
}

#[test]
fn plugin_fetcher_https_returns_error_without_crypto_provider_panic() {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"NOT-TLS\r\n\r\n");
            let _ = stream.flush();
        }
    });

    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let keyring = TrustedKeyring::new(vec![TrustedKey {
        key_id: "k1".to_owned(),
        public_key: sk.verifying_key().to_bytes(),
    }]);
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cache = PluginCache::new(dir.path().to_path_buf());
    let fetcher = PluginFetcher::new(
        ReleaseSource::custom_base(format!("https://{addr}")),
        keyring,
        "0.2.0",
    )
    .with_timeout(Duration::from_secs(5));

    let res = fetcher.sync_selected(&cache, &["plugin-demo".to_owned()]);
    assert!(
        matches!(res, Err(PluginError::Fetch { .. })),
        "expected PluginError::Fetch for invalid HTTPS endpoint, got {res:?}"
    );
    let _ = srv.join();
}

#[tokio::test]
async fn supervisor_restarts_crashing_plugin_and_socket_becomes_connectable() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let marker = dir.path().join("attempts");
    let sock_path = dir.path().join("run").join("restart-demo.sock");
    let script_path = dir.path().join("restart-plugin.py");

    let script = r#"#!/usr/bin/env python3
import json, os, socket, sys, threading

cfg = json.loads(sys.stdin.readline() or "{}")
marker = cfg["marker"]
sock_path = os.environ["TROJAN_PLUGIN_SOCK"]

if not os.path.exists(marker):
    with open(marker, "w", encoding="utf-8") as f:
        f.write("1\n")
    sys.exit(1)

if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
srv.settimeout(0.2)

stop = threading.Event()
def watch_stdin():
    sys.stdin.read()
    stop.set()

threading.Thread(target=watch_stdin, daemon=True).start()
while not stop.is_set():
    try:
        conn, _ = srv.accept()
        conn.close()
    except socket.timeout:
        continue
    except OSError:
        break
srv.close()
"#;

    std::fs::write(&script_path, script).unwrap_or_else(|e| panic!("{e}"));
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&script_path)
            .unwrap_or_else(|e| panic!("{e}"))
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).unwrap_or_else(|e| panic!("{e}"));
    }

    let config_json = serde_json::json!({
        "marker": marker.to_string_lossy(),
    })
    .to_string();

    // Use LocalInbound so `start()` does not fail fast on the intentional first-run exit(1),
    // allowing the supervisor loop to restart the plugin after backoff.
    let mut spec = PluginProcessSpec::new(
        "restart-demo",
        PluginRole::LocalInbound,
        script_path,
        sock_path.clone(),
        config_json,
    );
    spec.restart_backoff_base = Duration::from_millis(100);
    spec.restart_backoff_max = Duration::from_millis(500);

    let sup = PluginSupervisor::start(spec)
        .await
        .unwrap_or_else(|e| panic!("start supervisor: {e}"));

    let mut connected = false;
    for _ in 0..80 {
        if UnixStream::connect(&sock_path).await.is_ok() {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(marker.exists(), "first-run marker file should exist");
    assert!(
        connected,
        "plugin socket '{}' should become connectable after supervisor restart",
        sock_path.display()
    );

    sup.shutdown().await;
}

#[tokio::test]
async fn server_uds_inbound_conn_meta_enforces_real_client_ip_quota() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let (cert_path, key_path, _pin) = generate_self_signed_cert(dir.path());
    let server_uds = dir.path().join("run").join("quota-inbound.sock");
    let echo_addr = spawn_echo_server().await;

    let pw = "quota-test-pw";
    let probe = StdTcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let free_port = probe.local_addr().unwrap_or_else(|e| panic!("{e}")).port();
    drop(probe);

    let mut cfg = AppConfig {
        run_type: RunType::Server,
        local_addr: "127.0.0.1".to_owned(),
        local_port: free_port,
        password: vec![pw.into()],
        ip_limit: 1,
        ..Default::default()
    };
    cfg.ssl.cert = cert_path;
    cfg.ssl.key = key_path;
    cfg.ssl.verify_hostname = false;
    cfg.plugins.inbound_plugins = vec![InboundPluginConfig {
        name: "mock-inbound-quota".to_owned(),
        sock_path: server_uds.to_string_lossy().into_owned(),
        payload_mode: "trojan-plain".to_owned(),
        bin_path: None,
        config_json: None,
    }];

    let (shut_tx, _shut_rx) = tokio::sync::watch::channel(false);
    let srv = start_server(cfg, shut_tx.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let user_hash = UserHash::from_password(pw);
    let target = TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port());
    let req_hdr =
        build_request_header(&user_hash, Command::Connect, &target).unwrap_or_else(|e| panic!("{e}"));

    // 1. First connection from 198.51.100.10 succeeds and holds the quota slot.
    let mut u1 = UnixStream::connect(&server_uds)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let meta1 = ConnMeta {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 40001),
        sni: None,
    };
    meta1.write_to(&mut u1).await.unwrap_or_else(|e| panic!("{e}"));
    u1.write_all(&req_hdr).await.unwrap_or_else(|e| panic!("{e}"));
    u1.write_all(b"ping-1").await.unwrap_or_else(|e| panic!("{e}"));
    u1.flush().await.unwrap_or_else(|e| panic!("{e}"));
    let mut reply1 = [0u8; 6];
    u1.read_exact(&mut reply1)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&reply1, b"ping-1");

    // 2. Second connection with the SAME real client IP is allowed (refcount increments to 2
    //    because `IpQuotaTracker` enforces max distinct IPs per user).
    let mut u2 = UnixStream::connect(&server_uds)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let meta2 = ConnMeta {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 40002),
        sni: None,
    };
    meta2.write_to(&mut u2).await.unwrap_or_else(|e| panic!("{e}"));
    u2.write_all(&req_hdr).await.unwrap_or_else(|e| panic!("{e}"));
    u2.write_all(b"ping-2").await.unwrap_or_else(|e| panic!("{e}"));
    u2.flush().await.unwrap_or_else(|e| panic!("{e}"));
    let mut reply2 = [0u8; 6];
    u2.read_exact(&mut reply2)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&reply2, b"ping-2");

    // 3. Third connection with a DIFFERENT real client IP is rejected while 198.51.100.10 is held.
    let mut u3 = UnixStream::connect(&server_uds)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let meta3 = ConnMeta {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 40003),
        sni: None,
    };
    meta3.write_to(&mut u3).await.unwrap_or_else(|e| panic!("{e}"));
    u3.write_all(&req_hdr).await.unwrap_or_else(|e| panic!("{e}"));
    u3.write_all(b"ping-3").await.unwrap_or_else(|e| panic!("{e}"));
    let _ = u3.flush().await;
    let mut reply3 = [0u8; 6];
    let third_res = tokio::time::timeout(Duration::from_secs(3), u3.read(&mut reply3)).await;
    let third_rejected = matches!(third_res, Ok(Ok(0)) | Ok(Err(_)));
    assert!(
        third_rejected,
        "connection from different real IP should be rejected by ip_limit=1 while first IP is active, got {third_res:?}"
    );
    drop(u3);

    // 4. After both connections from 198.51.100.10 close, 198.51.100.20 is allowed.
    drop(u2);
    drop(u1);
    let mut u4_ok = false;
    for _ in 0..40 {
        let mut u4 = UnixStream::connect(&server_uds)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let meta4 = ConnMeta {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 40004),
            sni: None,
        };
        meta4.write_to(&mut u4).await.unwrap_or_else(|e| panic!("{e}"));
        u4.write_all(&req_hdr).await.unwrap_or_else(|e| panic!("{e}"));
        u4.write_all(b"ping-4").await.unwrap_or_else(|e| panic!("{e}"));
        let _ = u4.flush().await;
        let mut reply4 = [0u8; 6];
        if matches!(
            tokio::time::timeout(Duration::from_secs(1), u4.read_exact(&mut reply4)).await,
            Ok(Ok(_))
        ) && &reply4 == b"ping-4"
        {
            u4_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        u4_ok,
        "different real IP should succeed after first IP connections are closed"
    );
    let _ = shut_tx.send(true);
    srv.shutdown_and_wait().await;
}

#[tokio::test]
async fn server_control_auth_and_control_metrics_wired() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let (cert_path, key_path, _pin) = generate_self_signed_cert(dir.path());
    let cache_dir = dir.path().join("cache");
    let runtime_dir = dir.path().join("run");
    let server_uds = runtime_dir.join("control-inbound.sock");
    let metrics_log = dir.path().join("metrics.jsonl");
    let echo_addr = spawn_echo_server().await;

    let hash_a = UserHash::from_password("plugin-allowed-user");
    let hash_b = UserHash::from_password("plugin-denied-user");
    let hash_a_hex = hash_a.expose_str().to_owned();

    let auth_script = r#"#!/usr/bin/env python3
import json, os, socket, sys, threading

cfg = json.loads(sys.stdin.readline() or "{}")
allow_hash = cfg.get("allow_hash", "")
sock_path = os.environ["TROJAN_PLUGIN_SOCK"]

if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(32)
srv.settimeout(0.2)

stop = threading.Event()
def watch_stdin():
    sys.stdin.read()
    stop.set()

threading.Thread(target=watch_stdin, daemon=True).start()
while not stop.is_set():
    try:
        conn, _ = srv.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    try:
        data = b""
        while b"\n" not in data and len(data) < 4096:
            chunk = conn.recv(1024)
            if not chunk:
                break
            data += chunk
        if data:
            req = json.loads(data.decode("utf-8").strip())
            allow = req.get("hash") == allow_hash
            conn.sendall((json.dumps({"allow": allow}) + "\n").encode("utf-8"))
    finally:
        conn.close()
srv.close()
"#;

    let metrics_script = r#"#!/usr/bin/env python3
import json, os, socket, sys, threading

cfg = json.loads(sys.stdin.readline() or "{}")
out_path = cfg["output_file"]
sock_path = os.environ["TROJAN_PLUGIN_SOCK"]

if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(32)
srv.settimeout(0.2)

stop = threading.Event()
def watch_stdin():
    sys.stdin.read()
    stop.set()

threading.Thread(target=watch_stdin, daemon=True).start()
while not stop.is_set():
    try:
        conn, _ = srv.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    try:
        buf = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
        if buf:
            with open(out_path, "ab") as f:
                f.write(buf)
                f.flush()
    finally:
        conn.close()
srv.close()
"#;

    let cache = PluginCache::new(cache_dir.clone());
    let installed_auth = install_mock_plugin_script(&cache, "plugin-auth-http", auth_script);
    let installed_metrics = install_mock_plugin_script(&cache, "plugin-metrics", metrics_script);
    let mut lock = ManifestLock {
        manifest_epoch: 1,
        installed: BTreeMap::new(),
    };
    lock.installed
        .insert("plugin-auth-http".to_owned(), installed_auth);
    lock.installed
        .insert("plugin-metrics".to_owned(), installed_metrics);
    cache.write_lock(&lock).unwrap_or_else(|e| panic!("{e}"));

    let probe = StdTcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let free_port = probe.local_addr().unwrap_or_else(|e| panic!("{e}")).port();
    drop(probe);

    let mut cfg = AppConfig {
        run_type: RunType::Server,
        local_addr: "127.0.0.1".to_owned(),
        local_port: free_port,
        password: vec!["static-fallback-only-pw".into()],
        ..Default::default()
    };
    cfg.ssl.cert = cert_path;
    cfg.ssl.key = key_path;
    cfg.ssl.verify_hostname = false;
    cfg.plugins.enabled = vec![
        "plugin-auth-http".to_owned(),
        "plugin-metrics".to_owned(),
    ];
    cfg.plugins.cache_dir = Some(cache_dir.to_string_lossy().into_owned());
    cfg.plugins.runtime_dir = Some(runtime_dir.to_string_lossy().into_owned());
    cfg.plugins.auto_fetch = false;
    cfg.plugins.plugin_configs.insert(
        "plugin-auth-http".to_owned(),
        serde_json::json!({ "allow_hash": hash_a_hex }),
    );
    cfg.plugins.plugin_configs.insert(
        "plugin-metrics".to_owned(),
        serde_json::json!({ "output_file": metrics_log.to_string_lossy() }),
    );
    cfg.plugins.inbound_plugins = vec![InboundPluginConfig {
        name: "mock-inbound-control".to_owned(),
        sock_path: server_uds.to_string_lossy().into_owned(),
        payload_mode: "trojan-plain".to_owned(),
        bin_path: None,
        config_json: None,
    }];

    let (shut_tx, _shut_rx) = tokio::sync::watch::channel(false);
    let srv = start_server(cfg, shut_tx.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let target = TargetAddr::from_ip_port(echo_addr.ip(), echo_addr.port());
    let req_a =
        build_request_header(&hash_a, Command::Connect, &target).unwrap_or_else(|e| panic!("{e}"));
    let req_b =
        build_request_header(&hash_b, Command::Connect, &target).unwrap_or_else(|e| panic!("{e}"));

    // 1. Hash A is allowed by control-auth and echoes successfully.
    let mut ua = UnixStream::connect(&server_uds)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let meta_a = ConnMeta {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 50001),
        sni: None,
    };
    meta_a.write_to(&mut ua).await.unwrap_or_else(|e| panic!("{e}"));
    ua.write_all(&req_a).await.unwrap_or_else(|e| panic!("{e}"));
    ua.write_all(b"hello-auth-a")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    ua.flush().await.unwrap_or_else(|e| panic!("{e}"));
    let mut reply_a = [0u8; 12];
    ua.read_exact(&mut reply_a)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&reply_a, b"hello-auth-a");
    drop(ua);

    // 2. Hash B is rejected by control-auth and falls back (never echoes payload).
    let mut ub = UnixStream::connect(&server_uds)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let meta_b = ConnMeta {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)), 50002),
        sni: None,
    };
    meta_b.write_to(&mut ub).await.unwrap_or_else(|e| panic!("{e}"));
    ub.write_all(&req_b).await.unwrap_or_else(|e| panic!("{e}"));
    ub.write_all(b"hello-auth-b")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = ub.flush().await;
    let mut reply_b = [0u8; 64];
    let b_res = tokio::time::timeout(Duration::from_secs(3), ub.read(&mut reply_b)).await;
    if let Ok(Ok(n)) = b_res
        && let Some(slice) = reply_b.get(..n)
    {
        assert_ne!(
            slice, b"hello-auth-b",
            "denied hash B must not be proxied to echo server"
        );
    }
    drop(ub);

    // 3. Verify MetricsSnapshot JSON line arrives with expected fields and fallback_hits >= 1.
    let mut snapshot_with_fallback: Option<serde_json::Value> = None;
    for _ in 0..140 {
        if let Ok(content) = std::fs::read_to_string(&metrics_log) {
            for line in content.lines() {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                    let fb = val
                        .get("fallback_hits")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    if fb >= 1 {
                        snapshot_with_fallback = Some(val);
                        break;
                    }
                }
            }
        }
        if snapshot_with_fallback.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let snap = snapshot_with_fallback
        .unwrap_or_else(|| panic!("expected MetricsSnapshot with fallback_hits >= 1"));
    assert!(snap.get("active_connections").and_then(serde_json::Value::as_u64).is_some());
    assert!(snap.get("bytes_tx").and_then(serde_json::Value::as_u64).is_some());
    assert!(snap.get("bytes_rx").and_then(serde_json::Value::as_u64).is_some());
    assert!(
        snap.get("fallback_hits")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            >= 1
    );
    assert!(snap.get("reload_version").and_then(serde_json::Value::as_u64).is_some());

    let _ = shut_tx.send(true);
    srv.shutdown_and_wait().await;
}

#[tokio::test]
async fn declarative_enabled_socks5_and_httpupgrade_end_to_end() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let (cert_path, key_path, _pin) = generate_self_signed_cert(dir.path());
    let server_cache_dir = dir.path().join("srv-cache");
    let server_runtime_dir = dir.path().join("srv-run");
    let client_cache_dir = dir.path().join("cli-cache");
    let client_runtime_dir = dir.path().join("cli-run");
    let outbound_uds = dir.path().join("cli-out").join("httpupgrade-client.sock");
    let echo_addr = spawn_echo_server().await;

    let httpupgrade_probe = StdTcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let httpupgrade_port = httpupgrade_probe
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    drop(httpupgrade_probe);
    let httpupgrade_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), httpupgrade_port);

    let socks5_probe = StdTcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let socks5_port = socks5_probe
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    drop(socks5_probe);
    let socks5_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), socks5_port);

    let server_probe = StdTcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let server_tls_port = server_probe
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    drop(server_probe);

    let httpupgrade_script = r#"#!/usr/bin/env python3
import ipaddress, json, os, socket, struct, sys, threading

cfg = json.loads(sys.stdin.readline() or "{}")
listen_host, listen_port = cfg["listen"].rsplit(":", 1)
expected_path = cfg.get("path", "/upgrade")
sock_path = os.environ["TROJAN_PLUGIN_SOCK"]

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((listen_host, int(listen_port)))
srv.listen(32)
srv.settimeout(0.2)

stop = threading.Event()
def watch_stdin():
    sys.stdin.read()
    stop.set()

def relay(src, dst):
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(client, peer):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = client.recv(1024)
            if not chunk:
                return
            buf += chunk
        hdr_end = buf.find(b"\r\n\r\n")
        if hdr_end < 0:
            return
        hdr = buf[:hdr_end].decode("utf-8", "replace")
        preread = buf[hdr_end + 4:]
        lines = hdr.split("\r\n")
        parts = lines[0].split()
        if len(parts) != 3 or parts[0] != "GET" or parts[1] != expected_path or parts[2] != "HTTP/1.1":
            client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip().lower()
        if "httpupgrade" not in headers.get("upgrade", "") or "upgrade" not in headers.get("connection", ""):
            client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        up.connect(sock_path)
        ip_obj = ipaddress.ip_address(peer[0])
        if ip_obj.version == 4:
            meta = b"TRPM" + bytes([1, 4]) + ip_obj.packed + struct.pack("!HB", peer[1], 0)
        else:
            meta = b"TRPM" + bytes([1, 6]) + ip_obj.packed + struct.pack("!HB", peer[1], 0)
        up.sendall(meta)
        if preread:
            up.sendall(preread)
        client.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n")
        t1 = threading.Thread(target=relay, args=(client, up), daemon=True)
        t2 = threading.Thread(target=relay, args=(up, client), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
        up.close()
    except OSError:
        pass
    finally:
        client.close()

threading.Thread(target=watch_stdin, daemon=True).start()
while not stop.is_set():
    try:
        conn, peer = srv.accept()
        threading.Thread(target=handle, args=(conn, peer), daemon=True).start()
    except socket.timeout:
        continue
    except OSError:
        break
srv.close()
"#;

    let socks5_script = r#"#!/usr/bin/env python3
import json, os, socket, struct, sys, threading

cfg = json.loads(sys.stdin.readline() or "{}")
listen_host, listen_port = cfg["listen"].rsplit(":", 1)
sock_path = os.environ["TROJAN_PLUGIN_SOCK"]

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((listen_host, int(listen_port)))
srv.listen(32)
srv.settimeout(0.2)

stop = threading.Event()
def watch_stdin():
    sys.stdin.read()
    stop.set()

def recv_exact(conn, n):
    out = b""
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise OSError("eof")
        out += chunk
    return out

def relay(src, dst):
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(client):
    try:
        ver, nmethods = recv_exact(client, 2)
        if ver != 5:
            return
        methods = recv_exact(client, nmethods)
        if 0 not in methods:
            client.sendall(bytes([5, 0xFF]))
            return
        client.sendall(bytes([5, 0]))
        rver, cmd, _rsv, atyp = recv_exact(client, 4)
        if rver != 5 or cmd != 1 or atyp != 1:
            client.sendall(bytes([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]))
            return
        ip_bytes = recv_exact(client, 4)
        port_bytes = recv_exact(client, 2)
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        up.connect(sock_path)
        up.sendall(bytes([1, 1]) + ip_bytes + port_bytes + b"\r\n")
        client.sendall(bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
        t1 = threading.Thread(target=relay, args=(client, up), daemon=True)
        t2 = threading.Thread(target=relay, args=(up, client), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
        up.close()
    except OSError:
        pass
    finally:
        client.close()

threading.Thread(target=watch_stdin, daemon=True).start()
while not stop.is_set():
    try:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
    except socket.timeout:
        continue
    except OSError:
        break
srv.close()
"#;

    let server_cache = PluginCache::new(server_cache_dir.clone());
    let installed_hu =
        install_mock_plugin_script(&server_cache, "plugin-httpupgrade", httpupgrade_script);
    let mut srv_lock = ManifestLock {
        manifest_epoch: 1,
        installed: BTreeMap::new(),
    };
    srv_lock
        .installed
        .insert("plugin-httpupgrade".to_owned(), installed_hu);
    server_cache
        .write_lock(&srv_lock)
        .unwrap_or_else(|e| panic!("{e}"));

    let client_cache = PluginCache::new(client_cache_dir.clone());
    let installed_s5 = install_mock_plugin_script(&client_cache, "plugin-socks5", socks5_script);
    let mut cli_lock = ManifestLock {
        manifest_epoch: 1,
        installed: BTreeMap::new(),
    };
    cli_lock
        .installed
        .insert("plugin-socks5".to_owned(), installed_s5);
    client_cache
        .write_lock(&cli_lock)
        .unwrap_or_else(|e| panic!("{e}"));

    // 1. Start outbound HTTPUpgrade client UDS bridge (acts as outbound-transport plugin).
    let out_listener =
        plugin_host::uds::bind_plugin_socket(&outbound_uds).unwrap_or_else(|e| panic!("{e}"));
    let (out_shut_tx, mut out_shut_rx) = tokio::sync::watch::channel(false);
    let out_task = tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = out_shut_rx.changed() => break,
                res = out_listener.accept() => res,
            };
            let Ok((mut uds_stream, _)) = accept_res else {
                break;
            };
            tokio::spawn(async move {
                let Ok(meta) = OutboundDialMeta::read_from(&mut uds_stream).await else {
                    return;
                };
                let Ok(mut tcp) =
                    tokio::net::TcpStream::connect((meta.host.as_str(), meta.port)).await
                else {
                    return;
                };
                let req = format!(
                    "GET /upgrade HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n",
                    meta.sni
                );
                if tcp.write_all(req.as_bytes()).await.is_err() {
                    return;
                }
                let mut hdr_buf = Vec::with_capacity(512);
                let mut tmp = [0u8; 256];
                let hdr_end = loop {
                    let Ok(n) = tcp.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if let Some(chunk) = tmp.get(..n) {
                        hdr_buf.extend_from_slice(chunk);
                    }
                    if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if hdr_buf.len() > 4096 {
                        return;
                    }
                };
                let hdr = hdr_buf.get(..hdr_end).unwrap_or(&[]);
                if !hdr.starts_with(b"HTTP/1.1 101 ") {
                    return;
                }
                if let Some(preread) = hdr_buf.get(hdr_end..)
                    && !preread.is_empty()
                    && uds_stream.write_all(preread).await.is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut uds_stream, &mut tcp).await;
            });
        }
    });

    // 2. Start trojan-rs server declaratively with ONLY plugins.enabled = ["plugin-httpupgrade"].
    let pw = "declarative-v3-pw";
    let mut srv_cfg = AppConfig {
        run_type: RunType::Server,
        local_addr: "127.0.0.1".to_owned(),
        local_port: server_tls_port,
        password: vec![pw.into()],
        ..Default::default()
    };
    srv_cfg.ssl.cert = cert_path;
    srv_cfg.ssl.key = key_path;
    srv_cfg.ssl.verify_hostname = false;
    srv_cfg.plugins.enabled = vec!["plugin-httpupgrade".to_owned()];
    srv_cfg.plugins.cache_dir = Some(server_cache_dir.to_string_lossy().into_owned());
    srv_cfg.plugins.runtime_dir = Some(server_runtime_dir.to_string_lossy().into_owned());
    srv_cfg.plugins.auto_fetch = false;
    srv_cfg.plugins.plugin_configs.insert(
        "plugin-httpupgrade".to_owned(),
        serde_json::json!({
            "listen": httpupgrade_addr.to_string(),
            "path": "/upgrade"
        }),
    );

    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
    let srv = start_server(srv_cfg, shut_tx.clone())
        .await
        .unwrap_or_else(|e| panic!("start_server: {e}"));

    // Wait for mock plugin-httpupgrade listener.
    let mut hu_ready = false;
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(httpupgrade_addr).await.is_ok() {
            hu_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(hu_ready, "plugin-httpupgrade did not start listening");

    // 3. Start trojan-rs client declaratively with ONLY plugins.enabled = ["plugin-socks5"].
    let mut cli_cfg = AppConfig {
        run_type: RunType::Client,
        remote_addr: "127.0.0.1".to_owned(),
        remote_port: httpupgrade_port,
        password: vec![pw.into()],
        ..Default::default()
    };
    cli_cfg.websocket.plain = true;
    cli_cfg.plugins.enabled = vec!["plugin-socks5".to_owned()];
    cli_cfg.plugins.cache_dir = Some(client_cache_dir.to_string_lossy().into_owned());
    cli_cfg.plugins.runtime_dir = Some(client_runtime_dir.to_string_lossy().into_owned());
    cli_cfg.plugins.auto_fetch = false;
    cli_cfg.plugins.outbound_plugin_sock = Some(outbound_uds.to_string_lossy().into_owned());
    cli_cfg.plugins.plugin_configs.insert(
        "plugin-socks5".to_owned(),
        serde_json::json!({
            "listen": socks5_addr.to_string()
        }),
    );
    assert!(cli_cfg.validate().is_ok(), "declarative client cfg must pass validate()");

    let cli_task = tokio::spawn(async move {
        run_client(cli_cfg, shut_rx)
            .await
            .unwrap_or_else(|e| panic!("run_client: {e}"));
    });

    // Wait for mock plugin-socks5 listener.
    let mut s5_stream = None;
    for _ in 0..80 {
        if let Ok(s) = tokio::net::TcpStream::connect(socks5_addr).await {
            s5_stream = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut s5 = s5_stream.unwrap_or_else(|| panic!("plugin-socks5 did not start listening"));

    // 4. SOCKS5 Client -> trojan-rs Client -> HTTPUpgrade -> trojan-rs Server -> Echo Target.
    s5.write_all(&[0x05, 0x01, 0x00])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut greet_reply = [0u8; 2];
    s5.read_exact(&mut greet_reply)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(greet_reply, [0x05, 0x00]);

    let IpAddr::V4(echo_v4) = echo_addr.ip() else {
        panic!("expected IPv4 echo addr");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&echo_v4.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    s5.write_all(&req).await.unwrap_or_else(|e| panic!("{e}"));
    let mut conn_reply = [0u8; 10];
    s5.read_exact(&mut conn_reply)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(conn_reply.get(..2), Some(&[0x05, 0x00][..]));

    let payload = b"hello-declarative-v3";
    s5.write_all(payload).await.unwrap_or_else(|e| panic!("{e}"));
    s5.flush().await.unwrap_or_else(|e| panic!("{e}"));
    let mut echo_reply = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), s5.read_exact(&mut echo_reply))
        .await
        .unwrap_or_else(|_| panic!("echo round-trip timed out"))
        .unwrap_or_else(|e| panic!("echo read failed: {e}"));
    assert_eq!(echo_reply.as_slice(), payload);

    drop(s5);
    let _ = shut_tx.send(true);
    let _ = out_shut_tx.send(true);
    let _ = cli_task.await;
    let _ = out_task.await;
    srv.shutdown_and_wait().await;
}
