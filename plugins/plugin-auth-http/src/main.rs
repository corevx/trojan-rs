#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
        let _ = std::fs::remove_file(&sock_path);
        let listener = tokio::net::UnixListener::bind(&sock_path)?;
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
                        let mut lines = BufReader::new(r).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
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
                                            m.insert(
                                                req.hash.clone(),
                                                CacheEntry {
                                                    allow: ok,
                                                    expires_at: Instant::now() + ttl,
                                                },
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
