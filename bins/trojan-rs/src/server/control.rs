use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
#[cfg(all(feature = "plugins", unix))]
use tokio::sync::watch;
#[cfg(all(feature = "plugins", unix))]
use trojan_proto::PortRegistry;
use trojan_proto::UserHash;

#[cfg(all(feature = "plugins", unix))]
use crate::util::wait_shutdown;

pub const DEFAULT_AUTH_CACHE_TTL: Duration = Duration::from_secs(30);
pub const MAX_AUTH_CACHE_ENTRIES: usize = 16_384;
pub const AUTH_UDS_TIMEOUT: Duration = Duration::from_secs(3);
pub const METRICS_PUSH_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(all(feature = "plugins", unix))]
const METRICS_PUSH_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuthCacheEntry {
    allow: bool,
    expires_at: Instant,
}

#[derive(Debug, Serialize)]
struct AuthUdsRequest<'a> {
    hash: &'a str,
}

#[derive(Debug, Deserialize)]
struct AuthUdsResponse {
    allow: bool,
    #[serde(default)]
    transient: bool,
}

/// Error category for external `control-auth` UDS queries.
/// Only authoritative `Ok(false)` responses may be negative-cached for `DEFAULT_AUTH_CACHE_TTL`.
#[derive(Debug)]
enum ControlAuthError {
    Io(std::io::Error),
    Timeout,
    Protocol(String),
}

struct AuthCacheState {
    map: HashMap<String, AuthCacheEntry>,
    order: VecDeque<String>,
}

impl AuthCacheState {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

struct InflightGuard<'a> {
    inflight: &'a Mutex<HashMap<String, Arc<Notify>>>,
    key: String,
    notify: Arc<Notify>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inflight.lock() {
            guard.remove(&self.key);
        }
        self.notify.notify_waiters();
    }
}

/// Optional external `control-auth` UDS client with an O(1) bounded positive+negative cache
/// and per-hash singleflight coalescing.
///
/// Protocol (1 JSON line per request/response):
/// - Request:  `{"hash":"<56-hex>"}\n`
/// - Response: `{"allow":true|false}\n`
///
/// Any UDS connection, timeout, or parse error fails closed (`false`) without
/// poisoning the 30s negative cache.
pub struct ControlAuthClient {
    sock_path: PathBuf,
    ttl: Duration,
    max_entries: usize,
    cache: Mutex<AuthCacheState>,
    inflight: Mutex<HashMap<String, Arc<Notify>>>,
}

impl ControlAuthClient {
    pub fn new(sock_path: PathBuf) -> Self {
        Self::with_options(sock_path, DEFAULT_AUTH_CACHE_TTL, MAX_AUTH_CACHE_ENTRIES)
    }

    pub fn with_options(sock_path: PathBuf, ttl: Duration, max_entries: usize) -> Self {
        Self {
            sock_path,
            ttl,
            max_entries,
            cache: Mutex::new(AuthCacheState::new()),
            inflight: Mutex::new(HashMap::new()),
        }
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Clears all cached positive and negative external auth decisions (called on SIGHUP reload).
    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.clear();
        }
    }

    /// Looks up a cached decision for `hash_hex` at instant `now`.
    pub fn cache_lookup(&self, hash_hex: &str, now: Instant) -> Option<bool> {
        let guard = self.cache.lock().ok()?;
        let entry = guard.map.get(hash_hex).copied()?;
        if entry.expires_at > now {
            Some(entry.allow)
        } else {
            None
        }
    }

    /// Inserts a positive or negative decision into the O(1) bounded FIFO cache.
    pub fn cache_insert(&self, hash_hex: String, allow: bool, now: Instant) {
        if self.max_entries == 0 || self.ttl.is_zero() {
            return;
        }
        let Ok(mut guard) = self.cache.lock() else {
            return;
        };
        let is_new = !guard.map.contains_key(&hash_hex);
        if is_new {
            // Amortized O(1): evict expired front items and bound `order` length.
            while guard.map.len() >= self.max_entries
                || guard.order.len() >= self.max_entries.saturating_mul(2)
            {
                let Some(oldest_key) = guard.order.pop_front() else {
                    break;
                };
                if guard.map.len() < self.max_entries
                    && let Some(e) = guard.map.get(&oldest_key)
                    && e.expires_at > now
                {
                    guard.order.push_back(oldest_key);
                    break;
                }
                guard.map.remove(&oldest_key);
            }
            guard.order.push_back(hash_hex.clone());
        }
        guard.map.insert(
            hash_hex,
            AuthCacheEntry {
                allow,
                expires_at: now + self.ttl,
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        self.cache.lock().map(|g| g.map.len()).unwrap_or(0)
    }

    /// Checks a `UserHash` against the cache, coalescing concurrent lookups per hash,
    /// falling back to the `control-auth` UDS.
    ///
    /// Fails closed on any I/O, timeout, or protocol error without writing a 30s negative entry.
    pub async fn check_hash(&self, user_hash: &UserHash) -> bool {
        let hash_hex = user_hash.expose_str();
        if hash_hex.len() != 56 {
            return false;
        }
        if let Some(cached) = self.cache_lookup(hash_hex, Instant::now()) {
            return cached;
        }

        // Singleflight: coalesce concurrent identical misses onto a single UDS roundtrip.
        let mut leader_guard = None;
        let mut follower_wait = None;
        {
            let Ok(mut inf) = self.inflight.lock() else {
                return false;
            };
            // Double-check cache under inflight lock to avoid missed wakeup after leader finishes.
            if let Some(cached) = self.cache_lookup(hash_hex, Instant::now()) {
                return cached;
            }
            if let Some(existing) = inf.get(hash_hex) {
                let mut wait = Box::pin(Arc::clone(existing).notified_owned());
                wait.as_mut().enable();
                follower_wait = Some(wait);
            } else {
                let notify = Arc::new(Notify::new());
                inf.insert(hash_hex.to_owned(), Arc::clone(&notify));
                leader_guard = Some(InflightGuard {
                    inflight: &self.inflight,
                    key: hash_hex.to_owned(),
                    notify,
                });
            }
        }

        if let Some(wait) = follower_wait {
            let _ = tokio::time::timeout(AUTH_UDS_TIMEOUT, wait).await;
            return self.cache_lookup(hash_hex, Instant::now()).unwrap_or(false);
        }

        let _inflight_guard = leader_guard;
        let res = self.query_uds(hash_hex).await;
        let allow = match res {
            Ok((decision, cacheable)) => {
                if cacheable {
                    self.cache_insert(hash_hex.to_owned(), decision, Instant::now());
                } else {
                    tracing::debug!(
                        sock = %self.sock_path.display(),
                        allow = decision,
                        "control-auth UDS returned transient decision (not cached)"
                    );
                }
                decision
            }
            Err(err) => {
                match err {
                    ControlAuthError::Io(e) => tracing::debug!(
                        sock = %self.sock_path.display(),
                        error = %e,
                        "control-auth UDS query failed (fail-closed, not cached)"
                    ),
                    ControlAuthError::Timeout => tracing::debug!(
                        sock = %self.sock_path.display(),
                        "control-auth UDS query timed out (fail-closed, not cached)"
                    ),
                    ControlAuthError::Protocol(msg) => tracing::debug!(
                        sock = %self.sock_path.display(),
                        error = %msg,
                        "control-auth UDS protocol error (fail-closed, not cached)"
                    ),
                }
                false
            }
        };

        drop(_inflight_guard);
        allow
    }

    #[cfg(unix)]
    async fn query_uds(&self, hash_hex: &str) -> Result<(bool, bool), ControlAuthError> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixStream;

        let req_line = match serde_json::to_string(&AuthUdsRequest { hash: hash_hex }) {
            Ok(mut s) => {
                s.push('\n');
                s
            }
            Err(e) => return Err(ControlAuthError::Protocol(e.to_string())),
        };

        let result = tokio::time::timeout(AUTH_UDS_TIMEOUT, async {
            let mut stream = UnixStream::connect(&self.sock_path)
                .await
                .map_err(ControlAuthError::Io)?;
            stream
                .write_all(req_line.as_bytes())
                .await
                .map_err(ControlAuthError::Io)?;
            stream.flush().await.map_err(ControlAuthError::Io)?;

            let mut reader = BufReader::new(stream).take(4096);
            let mut resp_line = String::new();
            let n = reader
                .read_line(&mut resp_line)
                .await
                .map_err(ControlAuthError::Io)?;
            if n == 0 {
                return Err(ControlAuthError::Protocol("empty UDS response".to_owned()));
            }
            let parsed: AuthUdsResponse = serde_json::from_str(resp_line.trim())
                .map_err(|e| ControlAuthError::Protocol(e.to_string()))?;
            if parsed.transient {
                return Ok((parsed.allow, false));
            }
            Ok((parsed.allow, true))
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(ControlAuthError::Timeout),
        }
    }

    #[cfg(not(unix))]
    async fn query_uds(&self, _hash_hex: &str) -> Result<(bool, bool), ControlAuthError> {
        Err(ControlAuthError::Protocol("unix sockets unavailable".to_owned()))
    }
}

/// Snapshot JSON payload pushed to the `control-metrics` plugin UDS.
///
/// Field names match `plugins/plugin-metrics::MetricsSnapshot` verbatim.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub active_connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub fallback_hits: u64,
    pub reverse_ports: u64,
    pub reload_version: u64,
}

/// Lightweight lock-free server metrics counters (zero syscalls when plugins are disabled).
#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub active_connections: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub fallback_hits: AtomicU64,
    pub reload_version: AtomicU64,
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn inc_active(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn dec_active(&self) {
        let _ = self
            .active_connections
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    #[inline]
    pub fn add_bytes(&self, tx: u64, rx: u64) {
        if tx > 0 {
            self.bytes_tx.fetch_add(tx, Ordering::Relaxed);
        }
        if rx > 0 {
            self.bytes_rx.fetch_add(rx, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn inc_fallback(&self) {
        self.fallback_hits.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_reload(&self) {
        self.reload_version.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self, reverse_ports: u64) -> MetricsSnapshot {
        MetricsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            fallback_hits: self.fallback_hits.load(Ordering::Relaxed),
            reverse_ports,
            reload_version: self.reload_version.load(Ordering::Relaxed),
        }
    }
}

/// RAII guard that increments `active_connections` on creation and decrements on drop.
pub(crate) struct ActiveConnGuard {
    metrics: Arc<ServerMetrics>,
}

impl ActiveConnGuard {
    pub(crate) fn enter(metrics: &Arc<ServerMetrics>) -> Self {
        metrics.inc_active();
        Self {
            metrics: Arc::clone(metrics),
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.metrics.dec_active();
    }
}

/// Spawns a periodic ticker pushing `MetricsSnapshot` JSON lines to a `control-metrics` UDS.
#[cfg(all(feature = "plugins", unix))]
pub(crate) fn spawn_metrics_pusher(
    sock_path: PathBuf,
    metrics: Arc<ServerMetrics>,
    registry: Arc<PortRegistry>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(METRICS_PUSH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = wait_shutdown(&mut shutdown_rx) => break,
                _ = ticker.tick() => {
                    let reverse_ports = registry.active_ports() as u64;
                    let snap = metrics.snapshot(reverse_ports);
                    push_metrics_once(&sock_path, &snap).await;
                }
            }
        }
    })
}

#[cfg(all(feature = "plugins", unix))]
async fn push_metrics_once(sock_path: &Path, snap: &MetricsSnapshot) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;

    let Ok(mut line) = serde_json::to_string(snap) else {
        return;
    };
    line.push('\n');

    let res = tokio::time::timeout(METRICS_PUSH_TIMEOUT, async {
        let mut stream = UnixStream::connect(sock_path).await?;
        stream.write_all(line.as_bytes()).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await;

    if let Ok(Err(err)) = res {
        tracing::debug!(
            sock = %sock_path.display(),
            error = %err,
            "control-metrics UDS push failed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_auth_cache_positive_negative_ttl_and_clear() {
        let client = ControlAuthClient::with_options(
            PathBuf::from("/tmp/nonexistent.sock"),
            Duration::from_secs(30),
            4,
        );
        let t0 = Instant::now();
        assert_eq!(client.cache_lookup("h1", t0), None);

        client.cache_insert("h1".to_owned(), true, t0);
        client.cache_insert("h2".to_owned(), false, t0);
        assert_eq!(client.cache_lookup("h1", t0 + Duration::from_secs(10)), Some(true));
        assert_eq!(client.cache_lookup("h2", t0 + Duration::from_secs(10)), Some(false));

        // After TTL expires, lookups miss without removing from `map` so re-inserts update in place.
        assert_eq!(client.cache_lookup("h1", t0 + Duration::from_secs(31)), None);
        assert_eq!(client.cache_lookup("h2", t0 + Duration::from_secs(31)), None);
        assert_eq!(client.cache_len(), 2);

        client.cache_insert("h3".to_owned(), true, t0);
        assert_eq!(client.cache_len(), 3);
        client.clear_cache();
        assert_eq!(client.cache_len(), 0);
    }

    #[test]
    fn control_auth_cache_order_bounded_on_repeated_expiration() {
        let ttl = Duration::from_secs(30);
        let max_entries = 16;
        let client = ControlAuthClient::with_options(
            PathBuf::from("/tmp/nonexistent.sock"),
            ttl,
            max_entries,
        );
        let mut now = Instant::now();
        for i in 0..1_000 {
            let key = if i % 2 == 0 { "user-a" } else { "user-b" };
            assert_eq!(client.cache_lookup(key, now), None);
            client.cache_insert(key.to_owned(), true, now);
            now += ttl + Duration::from_secs(1);
        }
        let order_len = client
            .cache
            .lock()
            .map(|g| g.order.len())
            .unwrap_or(usize::MAX);
        assert!(order_len <= max_entries * 2, "order grew to {order_len}");
    }

    #[test]
    fn control_auth_cache_bounds_and_evicts_oldest() {
        let client = ControlAuthClient::with_options(
            PathBuf::from("/tmp/nonexistent.sock"),
            Duration::from_secs(30),
            2,
        );
        let t0 = Instant::now();
        client.cache_insert("oldest".to_owned(), true, t0);
        client.cache_insert("newer".to_owned(), true, t0 + Duration::from_secs(5));
        client.cache_insert("newest".to_owned(), false, t0 + Duration::from_secs(10));

        assert_eq!(client.cache_len(), 2);
        assert_eq!(client.cache_lookup("oldest", t0 + Duration::from_secs(11)), None);
        assert_eq!(client.cache_lookup("newer", t0 + Duration::from_secs(11)), Some(true));
        assert_eq!(client.cache_lookup("newest", t0 + Duration::from_secs(11)), Some(false));
    }

    #[test]
    fn server_metrics_atomic_snapshot_and_guard() {
        let metrics = Arc::new(ServerMetrics::new());
        {
            let _g1 = ActiveConnGuard::enter(&metrics);
            let _g2 = ActiveConnGuard::enter(&metrics);
            metrics.add_bytes(120, 340);
            metrics.inc_fallback();
            metrics.inc_reload();
            let snap = metrics.snapshot(3);
            assert_eq!(snap.active_connections, 2);
            assert_eq!(snap.bytes_tx, 120);
            assert_eq!(snap.bytes_rx, 340);
            assert_eq!(snap.fallback_hits, 1);
            assert_eq!(snap.reverse_ports, 3);
            assert_eq!(snap.reload_version, 1);
        }
        let after = metrics.snapshot(0);
        assert_eq!(after.active_connections, 0);
        assert_eq!(after.bytes_tx, 120);
        assert_eq!(after.bytes_rx, 340);
        assert_eq!(after.fallback_hits, 1);
        assert_eq!(after.reverse_ports, 0);
        assert_eq!(after.reload_version, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_auth_uds_roundtrip_and_fail_closed() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock = dir.path().join("auth.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));

        let allowed_hash = UserHash::from_password("dynamic-user");
        let expected_hex = allowed_hash.expose_str().to_owned();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap_or_else(|e| panic!("accept: {e}"));
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            let _ = BufReader::new(r).read_line(&mut line).await;
            let parsed: serde_json::Value =
                serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("json: {e}"));
            let allow = parsed.get("hash").and_then(serde_json::Value::as_str)
                == Some(expected_hex.as_str());
            let resp = format!("{{\"allow\":{allow}}}\n");
            let _ = w.write_all(resp.as_bytes()).await;
        });

        let client = ControlAuthClient::new(sock);
        assert!(client.check_hash(&allowed_hash).await);
        // Second check hits cache even though the one-shot mock server has exited.
        assert!(client.check_hash(&allowed_hash).await);
        let _ = server.await;

        // Unknown hash queries closed socket and fails closed WITHOUT poisoning 30s negative cache.
        let denied_hash = UserHash::from_password("unknown-user");
        assert!(!client.check_hash(&denied_hash).await);
        assert_eq!(client.cache_lookup(denied_hash.expose_str(), Instant::now()), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_auth_transient_response_skips_negative_cache() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock = dir.path().join("auth-transient.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));

        let user_hash = UserHash::from_password("transient-user");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap_or_else(|e| panic!("accept: {e}"));
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            let _ = BufReader::new(r).read_line(&mut line).await;
            let _ = w.write_all(br#"{"allow":false,"transient":true}"#).await;
            let _ = w.write_all(b"\n").await;
        });

        let client = ControlAuthClient::new(sock);
        assert!(!client.check_hash(&user_hash).await);
        assert_eq!(client.cache_lookup(user_hash.expose_str(), Instant::now()), None);
        let _ = server.await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_auth_transient_fail_open_allows_without_caching() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock = dir.path().join("auth-transient-open.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));

        let user_hash = UserHash::from_password("transient-open-user");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap_or_else(|e| panic!("accept: {e}"));
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            let _ = BufReader::new(r).read_line(&mut line).await;
            let _ = w.write_all(br#"{"allow":true,"transient":true}"#).await;
            let _ = w.write_all(b"\n").await;
        });

        let client = ControlAuthClient::new(sock);
        assert!(client.check_hash(&user_hash).await);
        assert_eq!(client.cache_lookup(user_hash.expose_str(), Instant::now()), None);
        let _ = server.await;
    }
}
