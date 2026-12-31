use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::error::TlsError;

/// Parses one or more X.509 certificates from PEM bytes.
pub fn load_certs_from_pem(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let mut reader = Cursor::new(pem_bytes);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(TlsError::Io)?;
    if certs.is_empty() {
        return Err(TlsError::NoCertificates);
    }
    Ok(certs)
}

/// Parses the first private key (PKCS#8, PKCS#1 RSA, or SEC1 EC) from PEM bytes.
pub fn load_private_key_from_pem(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
    let mut reader = Cursor::new(pem_bytes);
    rustls_pemfile::private_key(&mut reader)
        .map_err(TlsError::Io)?
        .ok_or(TlsError::NoPrivateKey)
}

/// Loads a `CertifiedKey` from PEM files using the given `CryptoProvider`.
pub fn load_certified_key(
    cert_path: &Path,
    key_path: &Path,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let cert_bytes = std::fs::read(cert_path)?;
    let key_bytes = Zeroizing::new(std::fs::read(key_path)?);
    load_certified_key_from_pem(&cert_bytes, &key_bytes, provider)
}

/// Builds a `CertifiedKey` from raw PEM byte slices.
pub fn load_certified_key_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let certs = load_certs_from_pem(cert_pem)?;
    let key = load_private_key_from_pem(key_pem)?;
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(TlsError::Rustls)?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|_| TlsError::InvalidKeyPair)?;
    Ok(Arc::new(certified))
}

/// Computes the lowercase hex SHA-256 fingerprint of a certificate's DER bytes.
pub fn cert_sha256_hex(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    hex::encode(digest)
}

/// Normalizes a `cert_pin_sha256` string (strips whitespace and colons, parses 64 hex chars).
pub fn normalize_cert_pin(pin: &str) -> Result<[u8; 32], TlsError> {
    let cleaned: String = pin
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if cleaned.len() != 64 {
        return Err(TlsError::InvalidCertPin);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(cleaned.as_bytes(), &mut out).map_err(|_| TlsError::InvalidCertPin)?;
    Ok(out)
}

/// Constant-time SHA-256 leaf DER certificate pin verification.
pub fn verify_cert_pin_ct(leaf_der: &[u8], expected_sha256: &[u8; 32]) -> Result<(), TlsError> {
    let digest = Sha256::digest(leaf_der);
    let actual: &[u8] = digest.as_slice();
    if bool::from(actual.ct_eq(expected_sha256)) {
        Ok(())
    } else {
        Err(TlsError::VerificationFailed)
    }
}

/// Matches an exact domain or single-label wildcard pattern (`*.example.com`).
/// Mirrors `trojan-go/tunnel/tls/server.go:isDomainNameMatched`.
pub fn is_sni_matched(pattern: &str, domain: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    let dom = domain.to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        if let Some(prefix) = dom.strip_suffix(suffix)
            && let Some(label) = prefix.strip_suffix('.')
        {
            return !label.is_empty() && !label.contains('.');
        }
        false
    } else {
        pat == dom
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileSnapshot {
    cert_mtime: Option<SystemTime>,
    cert_len: u64,
    #[cfg(unix)]
    cert_ino: u64,
    key_mtime: Option<SystemTime>,
    key_len: u64,
    #[cfg(unix)]
    key_ino: u64,
    cert_sha256: [u8; 32],
    key_sha256: [u8; 32],
}

#[cfg(unix)]
fn file_inode(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

fn warn_if_insecure_key_permissions(key_path: &Path, meta: &std::fs::Metadata) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %key_path.display(),
                mode = %format_args!("{mode:04o}"),
                "TLS private key file has overly permissive permissions; recommend chmod 0600"
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (key_path, meta);
    }
}

/// Thread-safe `ResolvesServerCert` implementation supporting atomic hot-reload
/// from disk without interrupting established TLS connections.
///
/// The hot-path `active_key` lock is decoupled from cold-path `snapshot` I/O and
/// PEM parsing so reloads never block concurrent TLS handshakes. If a reloaded
/// file is temporarily invalid or half-written, the previous valid `CertifiedKey`
/// stays active and an error is logged.
pub struct HotReloadCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    provider: Arc<CryptoProvider>,
    verify_sni: bool,
    expected_sni: Option<String>,
    /// Hot path: read-locked during `resolve()`, write-locked only for an atomic `Arc` swap.
    active_key: RwLock<Arc<CertifiedKey>>,
    /// Cold path: guards disk snapshot metadata/digests during periodic reloads.
    snapshot: Mutex<FileSnapshot>,
    /// Lock-free reload generation counter.
    generation: AtomicU64,
}

impl std::fmt::Debug for HotReloadCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotReloadCertResolver")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("verify_sni", &self.verify_sni)
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish()
    }
}

impl HotReloadCertResolver {
    /// Loads the initial cert/key pair from disk and creates a hot-reloadable resolver.
    pub fn from_files(
        cert_path: PathBuf,
        key_path: PathBuf,
        provider: Arc<CryptoProvider>,
        verify_sni: bool,
        expected_sni: Option<String>,
    ) -> Result<Self, TlsError> {
        let cert_meta = std::fs::metadata(&cert_path)?;
        let key_meta = std::fs::metadata(&key_path)?;
        warn_if_insecure_key_permissions(&key_path, &key_meta);
        let cert_bytes = std::fs::read(&cert_path)?;
        let key_bytes = Zeroizing::new(std::fs::read(&key_path)?);
        let key = load_certified_key_from_pem(&cert_bytes, &key_bytes, &provider)?;

        let cert_sha256 = sha256_bytes(&cert_bytes);
        let key_sha256 = sha256_bytes(&key_bytes);
        // `key_bytes` is zeroized and dropped right here; never retained on the heap.
        drop(key_bytes);

        let snapshot = FileSnapshot {
            cert_mtime: cert_meta.modified().ok(),
            cert_len: cert_meta.len(),
            #[cfg(unix)]
            cert_ino: file_inode(&cert_meta),
            key_mtime: key_meta.modified().ok(),
            key_len: key_meta.len(),
            #[cfg(unix)]
            key_ino: file_inode(&key_meta),
            cert_sha256,
            key_sha256,
        };

        Ok(Self {
            cert_path,
            key_path,
            provider,
            verify_sni,
            expected_sni,
            active_key: RwLock::new(key),
            snapshot: Mutex::new(snapshot),
            generation: AtomicU64::new(1),
        })
    }

    /// Returns the reload generation counter (increments on every successful swap).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Returns the SHA-256 hex fingerprint of the currently active leaf certificate.
    pub fn active_leaf_sha256(&self) -> Option<String> {
        let key = self.active_key.read().unwrap_or_else(|e| e.into_inner());
        key.cert.first().map(|c| cert_sha256_hex(c.as_ref()))
    }

    /// Checks disk files for modifications and atomically swaps the certificate if changed.
    ///
    /// Returns `Ok(true)` if a new key pair was installed, `Ok(false)` if unchanged.
    /// On read/parse error, preserves the currently active certificate. Disk I/O and
    /// PEM parsing run completely outside the hot-path `active_key` lock.
    pub fn reload_if_changed(&self) -> Result<bool, TlsError> {
        // Hold ONLY the cold-path snapshot mutex across I/O, parsing, and swap so
        // concurrent reloads are serialized while `resolve()` on `active_key` is
        // never blocked by disk I/O or PEM parsing.
        let mut snapshot = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());

        let cert_meta = std::fs::metadata(&self.cert_path)?;
        let key_meta = std::fs::metadata(&self.key_path)?;
        let cert_mtime = cert_meta.modified().ok();
        let key_mtime = key_meta.modified().ok();
        let cert_len = cert_meta.len();
        let key_len = key_meta.len();
        #[cfg(unix)]
        let cert_ino = file_inode(&cert_meta);
        #[cfg(unix)]
        let key_ino = file_inode(&key_meta);

        let unchanged = snapshot.cert_mtime == cert_mtime
            && snapshot.cert_len == cert_len
            && snapshot.key_mtime == key_mtime
            && snapshot.key_len == key_len;
        #[cfg(unix)]
        let unchanged = unchanged && snapshot.cert_ino == cert_ino && snapshot.key_ino == key_ino;
        if unchanged {
            return Ok(false);
        }

        let cert_bytes = std::fs::read(&self.cert_path)?;
        let key_bytes = Zeroizing::new(std::fs::read(&self.key_path)?);
        let cert_sha256 = sha256_bytes(&cert_bytes);
        let key_sha256 = sha256_bytes(&key_bytes);

        if snapshot.cert_sha256 == cert_sha256 && snapshot.key_sha256 == key_sha256 {
            // Only metadata (e.g., mtime from touch) changed; advance snapshot without reload.
            snapshot.cert_mtime = cert_mtime;
            snapshot.key_mtime = key_mtime;
            snapshot.cert_len = cert_len;
            snapshot.key_len = key_len;
            #[cfg(unix)]
            {
                snapshot.cert_ino = cert_ino;
                snapshot.key_ino = key_ino;
            }
            return Ok(false);
        }

        let new_key = load_certified_key_from_pem(&cert_bytes, &key_bytes, &self.provider)?;
        drop(key_bytes);
        let new_leaf_fp = new_key
            .cert
            .first()
            .map(|c| cert_sha256_hex(c.as_ref()))
            .unwrap_or_default();

        // Swap the active key under a minimal write lock (no I/O, no parsing).
        {
            let mut active = self.active_key.write().unwrap_or_else(|e| e.into_inner());
            *active = new_key;
        }
        let new_gen = self.generation.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        snapshot.cert_mtime = cert_mtime;
        snapshot.cert_len = cert_len;
        #[cfg(unix)]
        {
            snapshot.cert_ino = cert_ino;
            snapshot.key_ino = key_ino;
        }
        snapshot.key_mtime = key_mtime;
        snapshot.key_len = key_len;
        snapshot.cert_sha256 = cert_sha256;
        snapshot.key_sha256 = key_sha256;
        drop(snapshot);

        tracing::info!(
            generation = new_gen,
            leaf_sha256 = %new_leaf_fp,
            "TLS certificate hot-reloaded"
        );
        Ok(true)
    }

    /// Spawns a background tokio task that periodically checks for cert/key updates
    /// until `shutdown` signals `true` or drops.
    pub fn spawn_reloader(
        self: &Arc<Self>,
        interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let resolver = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // Skip immediate first tick since we just loaded from disk.
            ticker.tick().await;
            let mut last_error: Option<String> = None;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let r = Arc::clone(&resolver);
                        let res = tokio::task::spawn_blocking(move || r.reload_if_changed()).await;
                        match res {
                            Ok(Ok(_)) => {
                                if last_error.take().is_some() {
                                    tracing::info!("TLS cert hot-reload recovered");
                                }
                            }
                            Ok(Err(err)) => {
                                let msg = err.to_string();
                                if last_error.as_deref() != Some(msg.as_str()) {
                                    tracing::warn!(error = %msg, "TLS cert hot-reload failed; keeping previous certificate");
                                    last_error = Some(msg);
                                }
                            }
                            Err(join_err) => {
                                let msg = join_err.to_string();
                                if last_error.as_deref() != Some(msg.as_str()) {
                                    tracing::warn!(error = %msg, "TLS cert hot-reload task error");
                                    last_error = Some(msg);
                                }
                            }
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }
}

impl ResolvesServerCert for HotReloadCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if self.verify_sni
            && let Some(expected) = &self.expected_sni
        {
            match client_hello.server_name() {
                Some(name) if is_sni_matched(expected, name) => {}
                other => {
                    tracing::debug!(server_name = ?other, expected = %expected, "TLS SNI mismatch");
                    return None;
                }
            }
        }
        let key = self.active_key.read().unwrap_or_else(|e| e.into_inner());
        Some(Arc::clone(&key))
    }
}
