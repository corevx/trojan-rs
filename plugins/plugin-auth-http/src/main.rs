#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const MAX_UDS_LINE_BYTES: u64 = 4096;
const MAX_CACHE_ENTRIES: usize = 16_384;

#[derive(Debug, Deserialize)]
struct AuthHttpConfig {
    webhook_url: String,
    #[serde(default = "default_cache_ttl_secs")]
    cache_ttl_secs: u64,
    #[serde(default)]
    fail_open_on_error: bool,
    #[serde(default)]
    sock_path: Option<String>,
}

fn default_cache_ttl_secs() -> u64 {
    30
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
}

struct CacheEntry {
    allow: bool,
    expires_at: Instant,
}

fn cache_insert(
    map: &mut HashMap<String, CacheEntry>,
    key: String,
    entry: CacheEntry,
    now: Instant,
    max_entries: usize,
) {
    if max_entries == 0 {
        return;
    }
    if !map.contains_key(&key) && map.len() >= max_entries {
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= max_entries
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }
    map.insert(key, entry);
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
fn bind_private_uds(
    sock_path: &std::path::Path,
) -> Result<tokio::net::UnixListener, Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = tokio::net::UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    transport_tls::install_default_crypto_provider()?;

    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut cfg_line = String::new();
    let _ = stdin.read_line(&mut cfg_line).await?;
    let cfg: AuthHttpConfig = serde_json::from_str(cfg_line.trim())?;

    let sock_path = cfg
        .sock_path
        .or_else(|| std::env::var("TROJAN_PLUGIN_SOCK").ok())
        .ok_or("missing TROJAN_PLUGIN_SOCK")?;
    let sock_path = PathBuf::from(sock_path);
    let ttl = Duration::from_secs(cfg.cache_ttl_secs.max(1));
    let cache: Arc<Mutex<HashMap<String, CacheEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(5)))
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
            tokio::select! {
                _ = shut_rx.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break };
                    let url = cfg.webhook_url.clone();
                    let fail_open = cfg.fail_open_on_error;
                    let cache_c = Arc::clone(&cache);
                    let agent_c = agent.clone();
                    tokio::spawn(async move {
                        let (r, mut w) = tokio::io::split(stream);
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        while let Ok(true) = read_bounded_line(&mut reader, MAX_UDS_LINE_BYTES, &mut line).await {
                            let Ok(req) = serde_json::from_str::<AuthRequest>(&line) else {
                                continue;
                            };
                            let now = Instant::now();
                            let cached = cache_c
                                .lock()
                                .ok()
                                .and_then(|m| m.get(&req.hash).filter(|e| e.expires_at > now).map(|e| e.allow));
                            let resp = if let Some(allow) = cached {
                                AuthResponse { allow, cached: true }
                            } else {
                                let url_c = url.clone();
                                let hash_c = req.hash.clone();
                                let a = agent_c.clone();
                                let res = tokio::task::spawn_blocking(move || {
                                    let body = match serde_json::to_vec(&AuthRequest { hash: hash_c }) {
                                        Ok(b) => b,
                                        Err(_) => return Ok(false),
                                    };
                                    a.post(&url_c)
                                        .header("Content-Type", "application/json")
                                        .send(body.as_slice())
                                        .map(|r| r.status().is_success())
                                })
                                .await;
                                let allow = match res {
                                    Ok(Ok(ok)) => {
                                        if let Ok(mut m) = cache_c.lock() {
                                            let now = Instant::now();
                                            cache_insert(
                                                &mut m,
                                                req.hash.clone(),
                                                CacheEntry {
                                                    allow: ok,
                                                    expires_at: now + ttl,
                                                },
                                                now,
                                                MAX_CACHE_ENTRIES,
                                            );
                                        }
                                        ok
                                    }
                                    _ => fail_open,
                                };
                                AuthResponse {
                                    allow,
                                    cached: false,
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
        let _ = (cache, agent, ttl, sock_path, &mut shut_rx);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_prunes_expired_before_evicting_live() {
        let now = Instant::now();
        let mut map = HashMap::new();
        cache_insert(
            &mut map,
            "expired".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now - Duration::from_secs(1),
            },
            now,
            2,
        );
        cache_insert(
            &mut map,
            "live".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(10),
            },
            now,
            2,
        );
        cache_insert(
            &mut map,
            "new".to_owned(),
            CacheEntry {
                allow: false,
                expires_at: now + Duration::from_secs(20),
            },
            now,
            2,
        );
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key("expired"));
        assert!(map.contains_key("live"));
        assert!(map.contains_key("new"));
    }

    #[test]
    fn cache_evicts_earliest_expiring_when_full() {
        let now = Instant::now();
        let mut map = HashMap::new();
        cache_insert(
            &mut map,
            "soon".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(5),
            },
            now,
            2,
        );
        cache_insert(
            &mut map,
            "later".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(30),
            },
            now,
            2,
        );
        cache_insert(
            &mut map,
            "latest".to_owned(),
            CacheEntry {
                allow: false,
                expires_at: now + Duration::from_secs(60),
            },
            now,
            2,
        );
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key("soon"));
        assert!(map.contains_key("later"));
        assert!(map.contains_key("latest"));
    }

    #[test]
    fn cache_update_existing_key_does_not_evict() {
        let now = Instant::now();
        let mut map = HashMap::new();
        cache_insert(
            &mut map,
            "a".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(10),
            },
            now,
            2,
        );
        cache_insert(
            &mut map,
            "b".to_owned(),
            CacheEntry {
                allow: true,
                expires_at: now + Duration::from_secs(20),
            },
            now,
            2,
        );
        cache_insert(
            &mut map,
            "a".to_owned(),
            CacheEntry {
                allow: false,
                expires_at: now + Duration::from_secs(30),
            },
            now,
            2,
        );
        assert_eq!(map.len(), 2);
        assert_eq!(map.get("a").map(|e| e.allow), Some(false));
        assert!(map.contains_key("b"));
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
