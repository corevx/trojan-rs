use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use plugin_host::{
    ConnMeta, InstalledPlugin, ManifestLock, ManifestSignatureEnvelope, OFFICIAL_KEY_ID,
    PayloadMode, PluginCache, PluginEntry, PluginError, PluginManifest, PluginPlatformAsset,
    PluginProcessSpec, PluginRole, PluginSupervisor, ReleaseSource, SyncLock, TrustedKey,
    TrustedKeyring, check_anti_rollback, default_trusted_keys, is_core_compatible, sha256_hex,
    verify_sha256,
};

fn sample_manifest(epoch: u64, asset_name: &str, sha256: &str) -> PluginManifest {
    let mut assets = BTreeMap::new();
    assets.insert(
        "x86_64-unknown-linux-musl".to_owned(),
        PluginPlatformAsset {
            asset: asset_name.to_owned(),
            sha256: sha256.to_owned(),
            size: None,
        },
    );
    PluginManifest {
        manifest_epoch: epoch,
        generated_at: Some("2026-12-31T00:00:00Z".to_owned()),
        expires_at: None,
        repo: None,
        plugins: vec![PluginEntry {
            name: "plugin-socks5".to_owned(),
            version: "0.1.0".to_owned(),
            role: PluginRole::LocalInbound,
            min_core_version: "0.2.0".to_owned(),
            payload_mode: Some(PayloadMode::TrojanPlain),
            assets,
        }],
    }
}

fn sign_bytes(key_id: &str, signing_key: &SigningKey, data: &[u8]) -> ManifestSignatureEnvelope {
    let sig = signing_key.sign(data);
    ManifestSignatureEnvelope {
        key_id: key_id.to_owned(),
        signature_hex: hex::encode(sig.to_bytes()),
    }
}

#[test]
fn manifest_validation_rejects_archives_and_bad_paths() {
    let ok_sha = sha256_hex(b"hello-bin");
    let valid = sample_manifest(1, "plugin-socks5-v0.1.0-x86_64-unknown-linux-musl", &ok_sha);
    assert!(valid.validate().is_ok());

    let archive = sample_manifest(1, "plugin-socks5.tar.gz", &ok_sha);
    assert!(matches!(
        archive.validate(),
        Err(PluginError::InvalidManifest(_))
    ));

    let traversal = sample_manifest(1, "../evil-bin", &ok_sha);
    assert!(matches!(
        traversal.validate(),
        Err(PluginError::InvalidManifest(_))
    ));

    let zero_epoch = sample_manifest(0, "plugin-socks5", &ok_sha);
    assert!(matches!(
        zero_epoch.validate(),
        Err(PluginError::InvalidManifest(_))
    ));

    let bad_sha = sample_manifest(1, "plugin-socks5", "deadbeef");
    assert!(matches!(
        bad_sha.validate(),
        Err(PluginError::InvalidManifest(_))
    ));
}

#[test]
fn semver_compatibility_checks() {
    assert!(is_core_compatible("0.2.0", "0.2.0").is_ok());
    assert!(is_core_compatible("v0.3.0-rc.1", "0.2.9").is_ok());
    assert!(matches!(
        is_core_compatible("0.1.9", "0.2.0"),
        Err(PluginError::IncompatibleCore { .. })
    ));
}

#[test]
fn ed25519_verification_rotation_and_tamper_rejection() {
    let primary_sk = SigningKey::from_bytes(&[11u8; 32]);
    let backup_sk = SigningKey::from_bytes(&[22u8; 32]);
    let rogue_sk = SigningKey::from_bytes(&[33u8; 32]);

    let keyring = TrustedKeyring::new(vec![
        TrustedKey {
            key_id: "primary-2026".to_owned(),
            public_key: primary_sk.verifying_key().to_bytes(),
        },
        TrustedKey {
            key_id: "backup-2027".to_owned(),
            public_key: backup_sk.verifying_key().to_bytes(),
        },
    ]);

    let manifest = sample_manifest(5, "plugin-socks5", &sha256_hex(b"bin"));
    let bytes = serde_json::to_vec(&manifest).unwrap_or_else(|e| panic!("{e}"));

    let sig_primary = sign_bytes("primary-2026", &primary_sk, &bytes);
    assert!(keyring.verify_manifest_bytes(&bytes, &sig_primary).is_ok());

    let sig_backup = sign_bytes("backup-2027", &backup_sk, &bytes);
    assert!(keyring.verify_manifest_bytes(&bytes, &sig_backup).is_ok());

    let mut tampered = bytes.clone();
    if let Some(first) = tampered.first_mut() {
        *first = b' ';
    }
    assert!(matches!(
        keyring.verify_manifest_bytes(&tampered, &sig_primary),
        Err(PluginError::BadSignature(_))
    ));

    let unknown = sign_bytes("rogue-key", &rogue_sk, &bytes);
    assert!(matches!(
        keyring.verify_manifest_bytes(&bytes, &unknown),
        Err(PluginError::UnknownKeyId(_))
    ));
}

#[test]
fn anti_rollback_blocks_older_epoch() {
    assert!(check_anti_rollback(5, Some(5), false).is_ok());
    assert!(check_anti_rollback(6, Some(5), false).is_ok());
    assert!(matches!(
        check_anti_rollback(4, Some(5), false),
        Err(PluginError::RollbackRejected {
            incoming: 4,
            locked: 5
        })
    ));
    assert!(check_anti_rollback(4, Some(5), true).is_ok());
}

#[test]
fn cache_atomic_write_lock_and_clean() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cache = PluginCache::new(dir.path().to_path_buf());

    let lock1 = SyncLock::acquire(cache.root()).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        SyncLock::acquire(cache.root()),
        Err(PluginError::CacheLocked(_))
    ));
    drop(lock1);
    let lock2 = SyncLock::acquire(cache.root()).unwrap_or_else(|e| panic!("{e}"));
    drop(lock2);

    let bin = b"#!/bin/sh\nexit 0\n";
    let digest = sha256_hex(bin);
    assert!(verify_sha256("plugin-socks5", bin, &digest).is_ok());
    assert!(matches!(
        verify_sha256("plugin-socks5", b"tampered", &digest),
        Err(PluginError::ChecksumMismatch { .. })
    ));

    let path = cache
        .write_binary_atomic(
            "plugin-socks5",
            "0.1.0",
            "x86_64-unknown-linux-musl",
            &digest,
            bin,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(path.exists());
    assert!(
        cache
            .verify_cached("plugin-socks5", "0.1.0", "x86_64-unknown-linux-musl", &digest)
            .unwrap_or_else(|e| panic!("{e}"))
    );

    // Write an older version and lock to the newer one, then clean_unused.
    let _old = cache
        .write_binary_atomic(
            "plugin-socks5",
            "0.0.9",
            "x86_64-unknown-linux-musl",
            &digest,
            bin,
        )
        .unwrap_or_else(|e| panic!("{e}"));

    let mut installed = BTreeMap::new();
    installed.insert(
        "plugin-socks5".to_owned(),
        InstalledPlugin {
            name: "plugin-socks5".to_owned(),
            version: "0.1.0".to_owned(),
            target: "x86_64-unknown-linux-musl".to_owned(),
            sha256: digest,
        },
    );
    cache
        .write_lock(&ManifestLock {
            manifest_epoch: 1,
            installed,
        })
        .unwrap_or_else(|e| panic!("{e}"));

    let removed = cache.clean_unused().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(removed, 1);
    assert!(path.exists());
    assert!(
        !cache
            .binary_path("plugin-socks5", "0.0.9", "x86_64-unknown-linux-musl")
            .exists()
    );
}

#[test]
fn release_source_uses_static_github_urls() {
    let latest = ReleaseSource::github_latest("corevx/trojan-rs");
    assert_eq!(
        latest.asset_url("manifest.json"),
        "https://github.com/corevx/trojan-rs/releases/latest/download/manifest.json"
    );
    let tagged = ReleaseSource::github_tag("corevx/trojan-rs", "plugins-v1.0.0");
    assert_eq!(
        tagged.asset_url("plugin-utls"),
        "https://github.com/corevx/trojan-rs/releases/download/plugins-v1.0.0/plugin-utls"
    );
    let mirror = ReleaseSource::custom_base("https://mirror.example/plugins/");
    assert_eq!(
        mirror.asset_url("manifest.json.sig"),
        "https://mirror.example/plugins/manifest.json.sig"
    );
}

#[tokio::test]
async fn conn_meta_roundtrip_v4_and_v6() {
    let meta4 = ConnMeta {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 44321),
        sni: Some("example.com".to_owned()),
    };
    let enc4 = meta4.encode().unwrap_or_else(|e| panic!("{e}"));
    let mut cur4 = std::io::Cursor::new(enc4);
    let dec4 = ConnMeta::read_from(&mut cur4)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(dec4, meta4);

    let meta6 = ConnMeta {
        peer_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443),
        sni: None,
    };
    let enc6 = meta6.encode().unwrap_or_else(|e| panic!("{e}"));
    let mut cur6 = std::io::Cursor::new(enc6);
    let dec6 = ConnMeta::read_from(&mut cur6)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(dec6, meta6);
}

#[cfg(unix)]
#[tokio::test]
async fn supervisor_delivers_config_over_stdin_without_secret_env_and_exits_on_eof() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let script_path = dir.path().join("mock-plugin.sh");
    let out_path = dir.path().join("captured.txt");
    let sock_path = dir.path().join("run").join("mock.sock");

    let script = format!(
        "#!/bin/sh\n\
         read -r line\n\
         printf 'SOCK=%s\\nROLE=%s\\nCFG_ENV=%s\\nSTDIN=%s\\n' \"$TROJAN_PLUGIN_SOCK\" \"$TROJAN_PLUGIN_ROLE\" \"${{TROJAN_PLUGIN_CONFIG:-UNSET}}\" \"$line\" > \"{}\"\n\
         cat >/dev/null\n",
        out_path.display()
    );
    std::fs::write(&script_path, script).unwrap_or_else(|e| panic!("{e}"));
    let mut perms = std::fs::metadata(&script_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&script_path, perms).unwrap_or_else(|e| panic!("{e}"));

    let spec = PluginProcessSpec::new(
        "mock-plugin",
        PluginRole::InboundTransport,
        PathBuf::from(&script_path),
        sock_path.clone(),
        r#"{"secret":"top-secret-token"}"#,
    );
    let sup = PluginSupervisor::start(spec)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    // Wait briefly for shell script to flush captured file.
    let mut content = String::new();
    for _ in 0..40 {
        if out_path.exists() {
            content = std::fs::read_to_string(&out_path).unwrap_or_default();
            if content.contains("STDIN=") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        content.contains(&format!("SOCK={}", sock_path.display())),
        "unexpected content: {content}"
    );
    assert!(content.contains("ROLE=inbound-transport"));
    assert!(content.contains("CFG_ENV=UNSET"));
    assert!(content.contains("top-secret-token"));

    sup.shutdown().await;
}

#[test]
fn plugin_role_host_binds_socket_matrix() {
    assert!(PluginRole::InboundTransport.host_binds_socket());
    assert!(PluginRole::LocalInbound.host_binds_socket());
    assert!(!PluginRole::OutboundTransport.host_binds_socket());
    assert!(!PluginRole::ControlAuth.host_binds_socket());
    assert!(!PluginRole::ControlRouter.host_binds_socket());
    assert!(!PluginRole::ControlMetrics.host_binds_socket());
}

#[test]
fn default_trusted_keys_contains_valid_official_key() {
    let keys = default_trusted_keys();
    assert_eq!(keys.len(), 1);
    let key = keys.first().unwrap_or_else(|| panic!("missing default key"));
    assert_eq!(key.key_id, OFFICIAL_KEY_ID);
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&key.public_key).is_ok());

    let keyring = TrustedKeyring::new(keys);
    let forged = ManifestSignatureEnvelope {
        key_id: OFFICIAL_KEY_ID.to_owned(),
        signature_hex: hex::encode([0u8; 64]),
    };
    assert!(matches!(
        keyring.verify_manifest_bytes(b"{}", &forged),
        Err(PluginError::BadSignature(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn supervisor_preserves_host_bound_socket_and_rejects_early_exit_for_plugin_bound() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));

    // 1) host_binds_socket == true: host socket MUST NOT be deleted on shutdown.
    let host_sock = dir.path().join("run").join("host.sock");
    std::fs::create_dir_all(host_sock.parent().unwrap_or_else(|| panic!("parent")))
        .unwrap_or_else(|e| panic!("{e}"));
    let _listener =
        tokio::net::UnixListener::bind(&host_sock).unwrap_or_else(|e| panic!("{e}"));
    let idle_script = dir.path().join("idle.sh");
    std::fs::write(&idle_script, "#!/bin/sh\ncat >/dev/null\n")
        .unwrap_or_else(|e| panic!("{e}"));
    let mut perms = std::fs::metadata(&idle_script)
        .unwrap_or_else(|e| panic!("{e}"))
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&idle_script, perms).unwrap_or_else(|e| panic!("{e}"));

    let spec = PluginProcessSpec::new(
        "idle-inbound",
        PluginRole::InboundTransport,
        idle_script,
        host_sock.clone(),
        "{}",
    );
    let sup = PluginSupervisor::start(spec)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    sup.shutdown().await;
    assert!(
        host_sock.exists(),
        "host-bound socket must not be removed on shutdown"
    );

    // 2) host_binds_socket == false: early exit before socket bind returns Runtime error.
    let fail_script = dir.path().join("fail.sh");
    std::fs::write(&fail_script, "#!/bin/sh\nexit 1\n").unwrap_or_else(|e| panic!("{e}"));
    let mut perms = std::fs::metadata(&fail_script)
        .unwrap_or_else(|e| panic!("{e}"))
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fail_script, perms).unwrap_or_else(|e| panic!("{e}"));

    let plugin_sock = dir.path().join("run").join("auth.sock");
    let mut fail_spec = PluginProcessSpec::new(
        "fail-auth",
        PluginRole::ControlAuth,
        fail_script,
        plugin_sock,
        "{}",
    );
    fail_spec.ready_timeout = Duration::from_secs(2);
    let res = PluginSupervisor::start(fail_spec).await;
    assert!(matches!(res, Err(PluginError::Runtime(_))));
}
