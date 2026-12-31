use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use trojan_proto::{Address, TargetAddr};

/// Default timeout for a single system DNS resolution call.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Default TTL for cached DNS entries.
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Short negative-cache TTL for failed / empty DNS lookups.
const NEGATIVE_DNS_CACHE_TTL: Duration = Duration::from_secs(3);

/// Default maximum number of cached domain entries.
pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 4096;

/// Returns `true` for loopback, private (RFC1918), link-local/metadata, CGNAT,
/// benchmarking (`198.18.0.0/15`, `2001:2::/48`), documentation (`2001:db8::/32`),
/// discard-only (`100::/64`), `0.0.0.0/8`, `192.0.0.0/24`, `240.0.0.0/4`,
/// multicast, broadcast, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), site-local
/// (`fec0::/10`), 6to4 (`2002::/16`), Teredo (`2001::/32`),
/// IPv4-compatible (`::a.b.c.d`), IPv4-translated (`::ffff:0:a.b.c.d`),
/// or IPv4-mapped equivalents.
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_v4(mapped);
            }
            let segs = v6.segments();
            let first = segs.first().copied().unwrap_or(0);
            let second = segs.get(1).copied().unwrap_or(0);
            let third = segs.get(2).copied().unwrap_or(0);
            let fourth = segs.get(3).copied().unwrap_or(0);
            let fifth = segs.get(4).copied().unwrap_or(0);
            let sixth = segs.get(5).copied().unwrap_or(0);
            let seventh = segs.get(6).copied().unwrap_or(0);
            let eighth = segs.get(7).copied().unwrap_or(0);
            let is_ula = (first & 0xfe00) == 0xfc00;
            let is_link_local = (first & 0xffc0) == 0xfe80;
            let is_site_local = (first & 0xffc0) == 0xfec0;
            let is_6to4 = first == 0x2002;
            let is_teredo = first == 0x2001 && second == 0x0000;
            let is_doc = first == 0x2001 && second == 0x0db8;
            let is_benchmark_v6 = first == 0x2001 && second == 0x0002 && third == 0x0000;
            let is_discard = first == 0x0100 && second == 0 && third == 0 && fourth == 0;
            let is_nat64_local = first == 0x0064 && second == 0xff9b && third == 0x0001;
            let is_nat64_well_known = first == 0x0064
                && second == 0xff9b
                && third == 0
                && fourth == 0
                && fifth == 0
                && sixth == 0;
            let is_v4_compat = first == 0
                && second == 0
                && third == 0
                && fourth == 0
                && fifth == 0
                && sixth == 0;
            let is_v4_translated = first == 0
                && second == 0
                && third == 0
                && fourth == 0
                && fifth == 0xffff
                && sixth == 0;
            if is_nat64_well_known || is_v4_translated {
                let [a, b] = seventh.to_be_bytes();
                let [c, d] = eighth.to_be_bytes();
                return is_private_v4(Ipv4Addr::new(a, b, c, d));
            }
            if is_v4_compat {
                let [a, b] = seventh.to_be_bytes();
                let [c, d] = eighth.to_be_bytes();
                return is_private_v4(Ipv4Addr::new(a, b, c, d)) || v6.is_loopback();
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
                || is_6to4
                || is_teredo
                || is_doc
                || is_benchmark_v6
                || is_discard
                || is_nat64_local
        }
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let a = o.first().copied().unwrap_or(0);
    let b = o.get(1).copied().unwrap_or(0);
    let c = o.get(2).copied().unwrap_or(0);
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_benchmark = a == 198 && (b == 18 || b == 19);
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;
    let is_this_network = a == 0;
    let is_reserved_high = a >= 240;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || is_cgnat
        || is_benchmark
        || is_ietf_protocol
        || is_this_network
        || is_reserved_high
}

#[derive(Clone)]
struct CacheEntry {
    result: Result<Vec<IpAddr>, (io::ErrorKind, String)>,
    expires_at: Instant,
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

/// Lightweight bounded async TTL DNS resolver with zero-allocation fast path for IP literals
/// and opt-in SSRF / private-IP egress enforcement.
pub struct CachedDnsResolver {
    ttl: Duration,
    timeout: Duration,
    max_entries: usize,
    cache: Mutex<HashMap<String, CacheEntry>>,
    inflight: Mutex<HashMap<String, Arc<Notify>>>,
}

impl Default for CachedDnsResolver {
    fn default() -> Self {
        Self::new(
            DEFAULT_DNS_CACHE_TTL,
            DEFAULT_DNS_TIMEOUT,
            DEFAULT_DNS_CACHE_CAPACITY,
        )
    }
}

impl CachedDnsResolver {
    pub fn new(ttl: Duration, timeout: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            timeout,
            max_entries: max_entries.max(16),
            cache: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
        }
    }

    /// Resolves `target` to one or more `SocketAddr`s, enforcing `block_private` on every IP.
    pub async fn resolve(
        &self,
        target: &TargetAddr,
        block_private: bool,
    ) -> io::Result<Vec<SocketAddr>> {
        match &target.addr {
            Address::Ipv4(v4) => {
                let ip = IpAddr::V4(*v4);
                if block_private && is_private_or_reserved_ip(ip) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "egress to private/reserved IP blocked",
                    ));
                }
                Ok(vec![SocketAddr::new(ip, target.port)])
            }
            Address::Ipv6(v6) => {
                let ip = IpAddr::V6(*v6);
                if block_private && is_private_or_reserved_ip(ip) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "egress to private/reserved IP blocked",
                    ));
                }
                Ok(vec![SocketAddr::new(ip, target.port)])
            }
            Address::Domain(domain) => {
                let ips = self.resolve_domain(domain, target.port).await?;
                if block_private && ips.iter().any(|ip| is_private_or_reserved_ip(*ip)) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "egress to resolved private/reserved IP blocked",
                    ));
                }
                Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.port))
                    .collect())
            }
        }
    }

    fn lookup_cached(&self, key: &str, now: Instant) -> Option<io::Result<Vec<IpAddr>>> {
        if self.ttl.is_zero() {
            return None;
        }
        let guard = self.cache.lock().ok()?;
        let entry = guard.get(key)?;
        if entry.expires_at > now {
            match &entry.result {
                Ok(ips) => Some(Ok(ips.clone())),
                Err((kind, msg)) => Some(Err(io::Error::new(*kind, msg.clone()))),
            }
        } else {
            None
        }
    }

    fn insert_cache(
        &self,
        key: String,
        result: Result<Vec<IpAddr>, (io::ErrorKind, String)>,
        ttl: Duration,
    ) {
        if self.ttl.is_zero() || ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() >= self.max_entries && !guard.contains_key(&key) {
                guard.retain(|_, v| v.expires_at > now);
                if guard.len() >= self.max_entries
                    && let Some(evict_key) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.expires_at)
                        .map(|(k, _)| k.clone())
                {
                    guard.remove(&evict_key);
                }
            }
            guard.insert(
                key,
                CacheEntry {
                    result,
                    expires_at: now + ttl,
                },
            );
        }
    }

    async fn resolve_domain(&self, domain: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        let key = domain.to_ascii_lowercase();

        let _inflight_guard = loop {
            if let Some(cached) = self.lookup_cached(&key, Instant::now()) {
                return cached;
            }

            let wait_notify = {
                let Ok(mut inflight) = self.inflight.lock() else {
                    break None;
                };
                // Double-check cache under inflight lock to avoid missed wakeup after leader finishes.
                if let Some(cached) = self.lookup_cached(&key, Instant::now()) {
                    return cached;
                }
                if let Some(existing) = inflight.get(&key) {
                    let notified = Arc::clone(existing);
                    let wait = notified.notified_owned();
                    drop(inflight);
                    Some(wait)
                } else {
                    let notify = Arc::new(Notify::new());
                    inflight.insert(key.clone(), Arc::clone(&notify));
                    break Some(InflightGuard {
                        inflight: &self.inflight,
                        key: key.clone(),
                        notify,
                    });
                }
            };

            if let Some(wait) = wait_notify {
                wait.await;
            }
        };

        let host_port = if domain.contains(':') && !domain.starts_with('[') {
            format!("[{domain}]:{port}")
        } else {
            format!("{domain}:{port}")
        };

        let lookup_res = tokio::time::timeout(self.timeout, tokio::net::lookup_host(&host_port))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))
            .and_then(|res| res)
            .and_then(|addrs| {
                let ips: Vec<IpAddr> = addrs.map(|addr| addr.ip()).collect();
                if ips.is_empty() {
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "DNS resolved to no addresses",
                    ))
                } else {
                    Ok(ips)
                }
            });

        match lookup_res {
            Ok(resolved) => {
                self.insert_cache(key, Ok(resolved.clone()), self.ttl);
                Ok(resolved)
            }
            Err(err) => {
                let neg_ttl = self.ttl.min(NEGATIVE_DNS_CACHE_TTL);
                self.insert_cache(key, Err((err.kind(), err.to_string())), neg_ttl);
                Err(err)
            }
        }
    }

    /// Clears all cached DNS entries.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_private_or_reserved_ip_covers_all_special_ranges() {
        let blocked = [
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "192.0.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap_or_else(|e| panic!("bad ip {s}: {e}"));
            assert!(is_private_or_reserved_ip(ip), "expected blocked: {s}");
        }
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "64:ff9b::8.8.8.8",
            "::ffff:0:8.8.8.8",
        ];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap_or_else(|e| panic!("bad ip {s}: {e}"));
            assert!(!is_private_or_reserved_ip(ip), "expected allowed: {s}");
        }
    }

    #[tokio::test]
    async fn cached_dns_resolves_localhost_and_blocks_when_requested() {
        let resolver = CachedDnsResolver::default();
        let target = TargetAddr::domain("localhost", 8080);

        let addrs = resolver.resolve(&target, false).await;
        assert!(addrs.is_ok());

        let blocked = resolver.resolve(&target, true).await;
        assert!(blocked.is_err());
    }

    #[test]
    fn dns_cache_evicts_earliest_expiring_entry_and_stores_negative_entries() {
        let resolver = CachedDnsResolver::new(Duration::from_secs(60), Duration::from_secs(2), 16);
        let now = Instant::now();
        for i in 0..16 {
            resolver.insert_cache(
                format!("h{i}.example"),
                Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]),
                Duration::from_secs(if i == 5 { 1 } else { 60 }),
            );
        }
        resolver.insert_cache(
            "new.example".to_owned(),
            Err((io::ErrorKind::NotFound, "nxdomain".to_owned())),
            Duration::from_secs(3),
        );
        assert!(resolver.lookup_cached("h5.example", now).is_none());
        assert!(resolver.lookup_cached("new.example", now).is_some_and(|r| r.is_err()));
    }
}
