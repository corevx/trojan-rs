#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Notify, Semaphore};

const MAX_UDS_LINE_BYTES: u64 = 4096;
const MAX_CONFIG_LINE_BYTES: u64 = 16 * 1024;
const MAX_CACHE_ENTRIES: usize = 16_384;
const MAX_UDS_CONNS: usize = 256;
const MAX_HTTP_INFLIGHT: usize = 64;
const HTTP_TIMEOUT: Duration = Duration::from_millis(2200);
const HTTP_SEMAPHORE_TIMEOUT: Duration = Duration::from_millis(500);
const SINGLEFLIGHT_WAIT_TIMEOUT: Duration = Duration::from_millis(2800);

#[derive(Debug, Deserialize)]
struct AuthHttpConfig {
    webhook_url: String,
    #[serde(default = "default_cache_ttl_secs")]
    cache_ttl_secs: u64,
    #[serde(default)]
    fail_open_on_error: bool,
    #[serde(default)]
    allow_insecure_http: bool,
    #[serde(default)]
    sock_path: Option<String>,
}

fn default_cache_ttl_secs() -> u64 {
    30
}

fn validate_webhook_url(url: &str, allow_insecure_http: bool) -> Result<(), String> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        let authority = authority.split('?').next().unwrap_or(authority);
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let host = if let Some(after) = authority.strip_prefix('[') {
            after.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if allow_insecure_http
            || host.eq_ignore_ascii_case("localhost")
            || host == "127.0.0.1"
            || host == "::1"
        {
            return Ok(());
        }
        return Err(
            "webhook_url must use https:// (or loopback / explicit allow_insecure_http: true)"
                .to_owned(),
        );
    }
    Err("webhook_url must start with https:// or http://".to_owned())
}

#[derive(Debug, Serialize, Deserialize)]
struct AuthRequest {
    hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuthResponse {
    allow: bool,
    #[serde(default)]
    cached: bool,
    #[serde(default)]
    transient: bool,
}

struct CacheEntry {
    allow: bool,
    expires_at: Instant,
}

struct InflightGuard {
    inflight: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
    key: String,
    notify: Arc<Notify>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inflight.lock() {
            guard.remove(&self.key);
        }
        self.notify.notify_waiters();
    }
}

/// O(1) amortized bounded FIFO cache avoiding full-table scans under `std::sync::Mutex`.
#[derive(Default)]
struct BoundedAuthCache {
    map: HashMap<String, CacheEntry>,
    order: VecDeque<String>,
    max_entries: usize,
}

impl BoundedAuthCache {
    fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries,
        }
    }

    fn get(&self, key: &str, now: Instant) -> Option<bool> {
        self.map
            .get(key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.allow)
    }

    fn insert(&mut self, key: String, entry: CacheEntry, now: Instant) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = entry;
            return;
        }
        // First pop expired entries from the FIFO head in O(1) per entry.
        while self.map.len() >= self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(old_entry) = self.map.get(&oldest)
                && old_entry.expires_at <= now
            {
                self.map.remove(&oldest);
                continue;
            }
            self.map.remove(&oldest);
            break;
        }
        self.order.push_back(key.clone());
        self.map.insert(key, entry);
    }
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: u64,
    out: &mut String,
) -> std::io::Result<bool> {
    out.clear();
    let n = reader.take(max_bytes).read_line(out).await?;
    if n == 0 {
        return Ok(false);
    }
    if out.len() as u64 >= max_bytes && !out.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "UDS line exceeded maximum allowed length",
        ));
    }
    Ok(true)
}

#[cfg(unix)]
const fn max_sun_path_len() -> usize {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        103
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    {
        107
    }
}

#[cfg(unix)]
fn bind_private_uds(
    sock_path: &std::path::Path,
) -> Result<tokio::net::UnixListener, Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;

    let max_len = max_sun_path_len();
    let path_len = sock_path.as_os_str().as_encoded_bytes().len();
    if path_len > max_len {
        return Err(format!(
            "socket path '{}' exceeds SUN_LEN limit ({path_len} > {max_len} bytes)",
            sock_path.display()
        )
        .into());
    }
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        let meta = std::fs::symlink_metadata(parent)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(format!(
                "socket parent '{}' must be a real directory (not a symlink)",
                parent.display()
            )
            .into());
        }
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = tokio::net::UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn install_default_crypto_provider() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(feature = "tls-ring")]
    {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        Ok(())
    }
    #[cfg(all(not(feature = "tls-ring"), feature = "tls-aws-lc-rs"))]
    {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        Ok(())
    }
    #[cfg(all(not(feature = "tls-ring"), not(feature = "tls-aws-lc-rs")))]
    {
        Err("plugin-auth-http requires either tls-ring or tls-aws-lc-rs feature".into())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    install_default_crypto_provider()?;

    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut cfg_line = String::new();
    let has_cfg = read_bounded_line(&mut stdin, MAX_CONFIG_LINE_BYTES, &mut cfg_line).await?;
    if !has_cfg {
        return Err("missing JSON config on stdin".into());
    }
    let cfg: AuthHttpConfig = serde_json::from_str(cfg_line.trim())?;
    validate_webhook_url(&cfg.webhook_url, cfg.allow_insecure_http)?;

    let sock_path = cfg
        .sock_path
        .or_else(|| std::env::var("TROJAN_PLUGIN_SOCK").ok())
        .ok_or("missing TROJAN_PLUGIN_SOCK")?;
    let sock_path = PathBuf::from(sock_path);
    let ttl = Duration::from_secs(cfg.cache_ttl_secs.max(1));
    let cache: Arc<Mutex<BoundedAuthCache>> =
        Arc::new(Mutex::new(BoundedAuthCache::new(MAX_CACHE_ENTRIES)));
    let inflight: Arc<Mutex<HashMap<String, Arc<Notify>>>> = Arc::new(Mutex::new(HashMap::new()));
    let uds_sem = Arc::new(Semaphore::new(MAX_UDS_CONNS));
    let http_sem = Arc::new(Semaphore::new(MAX_HTTP_INFLIGHT));
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(HTTP_TIMEOUT))
            .max_redirects(0)
            .http_status_as_error(false)
            .build(),
    );

    let (shut_tx, mut shut_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let mut sink = [0u8; 64];
        loop {
            match stdin.read(&mut sink).await {
                Ok(0) | Err(_) => {
                    let _ = shut_tx.send(true);
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    #[cfg(unix)]
    {
        let listener = bind_private_uds(&sock_path)?;
        loop {
            let permit = tokio::select! {
                _ = shut_rx.changed() => break,
                p = uds_sem.clone().acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };
            tokio::select! {
                _ = shut_rx.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break };
                    let url = cfg.webhook_url.clone();
                    let fail_open = cfg.fail_open_on_error;
                    let cache_c = Arc::clone(&cache);
                    let inflight_c = Arc::clone(&inflight);
                    let http_sem_c = Arc::clone(&http_sem);
                    let agent_c = agent.clone();
                    tokio::spawn(async move {
                        let _uds_permit = permit;
                        let (r, mut w) = tokio::io::split(stream);
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        while let Ok(true) = read_bounded_line(&mut reader, MAX_UDS_LINE_BYTES, &mut line).await {
                            let Ok(req) = serde_json::from_str::<AuthRequest>(&line) else {
                                let _ = w.write_all(b"{\"allow\":false,\"cached\":false,\"transient\":true}\n").await;
                                let _ = w.flush().await;
                                continue;
                            };
                            let now = Instant::now();
                            let cached = cache_c
                                .lock()
                                .ok()
                                .and_then(|m| m.get(&req.hash, now));
                            let resp = if let Some(allow) = cached {
                                AuthResponse { allow, cached: true, transient: false }
                            } else {
                                // Per-hash singleflight so concurrent identical lookups share one upstream call.
                                let mut leader_guard = None;
                                let mut follower_wait = None;
                                let mut race_cached = None;
                                {
                                    let Ok(mut guard) = inflight_c.lock() else {
                                        let _ = w.write_all(b"{\"allow\":false,\"cached\":false,\"transient\":true}\n").await;
                                        let _ = w.flush().await;
                                        continue;
                                    };
                                    // Double-check cache under inflight lock to avoid missed wakeup after leader finishes.
                                    let now = Instant::now();
                                    if let Some(allow) = cache_c.lock().ok().and_then(|m| m.get(&req.hash, now)) {
                                        race_cached = Some(allow);
                                    } else if let Some(existing) = guard.get(&req.hash) {
                                        let mut wait = Box::pin(Arc::clone(existing).notified_owned());
                                        wait.as_mut().enable();
                                        follower_wait = Some(wait);
                                    } else {
                                        let n = Arc::new(Notify::new());
                                        guard.insert(req.hash.clone(), Arc::clone(&n));
                                        leader_guard = Some(InflightGuard {
                                            inflight: Arc::clone(&inflight_c),
                                            key: req.hash.clone(),
                                            notify: n,
                                        });
                                    }
                                }

                                if let Some(allow) = race_cached {
                                    AuthResponse {
                                        allow,
                                        cached: true,
                                        transient: false,
                                    }
                                } else if let Some(wait) = follower_wait {
                                    let _ = tokio::time::timeout(SINGLEFLIGHT_WAIT_TIMEOUT, wait).await;
                                    let now = Instant::now();
                                    let coalesced = cache_c.lock().ok().and_then(|m| m.get(&req.hash, now));
                                    match coalesced {
                                        Some(allow) => AuthResponse {
                                            allow,
                                            cached: true,
                                            transient: false,
                                        },
                                        None => AuthResponse {
                                            allow: fail_open,
                                            cached: false,
                                            transient: true,
                                        },
                                    }
                                } else {
                                    let _inflight_guard = leader_guard;
                                    let outcome = match tokio::time::timeout(
                                        HTTP_SEMAPHORE_TIMEOUT,
                                        http_sem_c.clone().acquire_owned(),
                                    )
                                    .await
                                    {
                                        Ok(Ok(_http_permit)) => {
                                            let url_c = url.clone();
                                            let hash_c = req.hash.clone();
                                            let a = agent_c.clone();
                                            let res = tokio::task::spawn_blocking(move || {
                                                let body = serde_json::to_vec(&AuthRequest { hash: hash_c })
                                                    .ok()?;
                                                let resp = a
                                                    .post(&url_c)
                                                    .header("Content-Type", "application/json")
                                                    .send(body.as_slice())
                                                    .ok()?;
                                                Some(resp.status().as_u16())
                                            })
                                            .await;
                                            match res {
                                                Ok(Some(200..=299)) => Some(true),
                                                Ok(Some(401 | 403)) => Some(false),
                                                _ => None,
                                            }
                                        }
                                        _ => None,
                                    };
                                    let resp = match outcome {
                                        Some(allow) => {
                                            if let Ok(mut m) = cache_c.lock() {
                                                let now = Instant::now();
                                                m.insert(
                                                    req.hash.clone(),
                                                    CacheEntry {
                                                        allow,
                                                        expires_at: now + ttl,
                                                    },
                                                    now,
                                                );
                                            }
                                            AuthResponse {
                                                allow,
                                                cached: false,
                                                transient: false,
                                            }
                                        }
                                        None => AuthResponse {
                                            allow: fail_open,
                                            cached: false,
                                            transient: true,
                                        },
                                    };
                                    drop(_inflight_guard);
                                    resp
                                }
                            };
                            if let Ok(out) = serde_json::to_string(&resp) {
                                let _ = w.write_all(format!("{out}\n").as_bytes()).await;
                                let _ = w.flush().await;
                            }
                        }
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&sock_path);
    }
    #[cfg(not(unix))]
    {
        let _ = (cache, inflight, uds_sem, http_sem, agent, ttl, sock_path, &mut shut_rx);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_evicts_expired_head_before_live() {
        let now = Instant::now();
        let mut cache = BoundedAuthCache::new(2);
        cache.insert(
            "expired".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now - Duration::from_secs(1),
            },
            now,
        );
        cache.insert(
            "live".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(10),
            },
            now,
        );
        cache.insert(
            "new".to_owned(),
            CacheEntry {
                allow: false,
                expires_at: now + Duration::from_secs(20),
            },
            now,
        );
        assert_eq!(cache.map.len(), 2);
        assert!(cache.get("expired", now).is_none());
        assert_eq!(cache.get("live", now), Some(true));
        assert_eq!(cache.get("new", now), Some(false));
    }

    #[test]
    fn cache_evicts_fifo_when_full() {
        let now = Instant::now();
        let mut cache = BoundedAuthCache::new(2);
        cache.insert(
            "first".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(60),
            },
            now,
        );
        cache.insert(
            "second".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(30),
            },
            now,
        );
        cache.insert(
            "third".to_owned(),
            CacheEntry {
                allow: false,
                expires_at: now + Duration::from_secs(60),
            },
            now,
        );
        assert_eq!(cache.map.len(), 2);
        assert!(cache.get("first", now).is_none());
        assert_eq!(cache.get("second", now), Some(true));
        assert_eq!(cache.get("third", now), Some(false));
    }

    #[test]
    fn cache_update_existing_key_does_not_evict() {
        let now = Instant::now();
        let mut cache = BoundedAuthCache::new(2);
        cache.insert(
            "a".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(10),
            },
            now,
        );
        cache.insert(
            "b".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(20),
            },
            now,
        );
        cache.insert(
            "a".to_owned(),
            CacheEntry {
                allow: false,
                expires_at: now + Duration::from_secs(30),
            },
            now,
        );
        assert_eq!(cache.map.len(), 2);
        assert_eq!(cache.get("a", now), Some(false));
        assert_eq!(cache.get("b", now), Some(true));
    }

    #[test]
    fn validate_webhook_url_enforces_https() {
        assert!(validate_webhook_url("https://auth.example.com/check", false).is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:8080/check", false).is_ok());
        assert!(validate_webhook_url("http://localhost:8080/check", false).is_ok());
        assert!(validate_webhook_url("http://[::1]:8080/check", false).is_ok());
        assert!(validate_webhook_url("http://auth.example.com/check", false).is_err());
        assert!(validate_webhook_url("http://auth.example.com/check", true).is_ok());
        assert!(validate_webhook_url("ftp://auth.example.com/check", true).is_err());
    }

    #[tokio::test]
    async fn read_bounded_line_enforces_limit() {
        let data = b"{\"hash\":\"abc\"}\n";
        let mut reader = BufReader::new(data.as_slice());
        let mut line = String::new();
        let ok = read_bounded_line(&mut reader, 64, &mut line).await;
        assert!(matches!(ok, Ok(true)));
        assert_eq!(line, "{\"hash\":\"abc\"}\n");

        let oversized = vec![b'a'; 4097];
        let mut reader = BufReader::new(oversized.as_slice());
        let err = read_bounded_line(&mut reader, MAX_UDS_LINE_BYTES, &mut line).await;
        assert!(err.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_private_uds_sets_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir();
        assert!(dir.is_ok());
        if let Ok(dir) = dir {
            let parent = dir.path().join("sockdir");
            let sock = parent.join("auth.sock");
            let listener = bind_private_uds(&sock);
            assert!(listener.is_ok());
            if let (Ok(parent_meta), Ok(sock_meta)) =
                (std::fs::metadata(&parent), std::fs::metadata(&sock))
            {
                assert_eq!(parent_meta.permissions().mode() & 0o777, 0o700);
                assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);
            } else {
                panic!("failed to read metadata");
            }
        }
    }
}
