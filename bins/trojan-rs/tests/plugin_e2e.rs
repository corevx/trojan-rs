#![cfg(all(feature = "plugins", unix))]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use plugin_host::{
    ConnMeta, ManifestSignatureEnvelope, PayloadMode, PluginCache, PluginEntry, PluginError,
    PluginFetcher, PluginManifest, PluginPlatformAsset, PluginRole, ReleaseSource, TrustedKey,
    TrustedKeyring, current_target_triple, sha256_hex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use trojan_core::ClientTransportStack;
use trojan_proto::{Address, Command, TargetAddr, UserHash, build_request_header};
use trojan_rs::client::run_local_inbound_uds_loop;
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
        },
    );
    let manifest = PluginManifest {
        manifest_epoch: 10,
        generated_at: None,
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
