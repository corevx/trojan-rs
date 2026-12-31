use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use trojan_proto::{Address, TargetAddr};

/// Default timeout for a single system DNS resolution call.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Default TTL for cached DNS entries.
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Default maximum number of cached domain entries.
pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 4096;

/// Returns `true` for loopback, private (RFC1918), link-local/metadata, CGNAT,
/// benchmarking (`198.18.0.0/15`), `0.0.0.0/8`, `240.0.0.0/4`, multicast,
/// broadcast, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), site-local (`fec0::/10`),
/// IPv4-compatible (`::a.b.c.d`), or IPv4-mapped equivalents.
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
            if is_nat64_well_known {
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
                || is_nat64_local
        }
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let a = o.first().copied().unwrap_or(0);
    let b = o.get(1).copied().unwrap_or(0);
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_benchmark = a == 198 && (b == 18 || b == 19);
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
        || is_this_network
        || is_reserved_high
}

#[derive(Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Lightweight bounded async TTL DNS resolver with zero-allocation fast path for IP literals
/// and opt-in SSRF / private-IP egress enforcement.
pub struct CachedDnsResolver {
    ttl: Duration,
    timeout: Duration,
    max_entries: usize,
    cache: Mutex<HashMap<String, CacheEntry>>,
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

    async fn resolve_domain(&self, domain: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        let key = domain.to_ascii_lowercase();
        let now = Instant::now();

        if !self.ttl.is_zero()
            && let Ok(guard) = self.cache.lock()
            && let Some(entry) = guard.get(&key)
            && entry.expires_at > now
        {
            return Ok(entry.ips.clone());
        }

        let host_port = if domain.contains(':') && !domain.starts_with('[') {
            format!("[{domain}]:{port}")
        } else {
            format!("{domain}:{port}")
        };

        let resolved: Vec<IpAddr> = tokio::time::timeout(
            self.timeout,
            tokio::net::lookup_host(&host_port),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??
        .map(|addr| addr.ip())
        .collect();

        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS resolved to no addresses",
            ));
        }

        if !self.ttl.is_zero()
            && let Ok(mut guard) = self.cache.lock()
        {
            if guard.len() >= self.max_entries {
                guard.retain(|_, v| v.expires_at > now);
                if guard.len() >= self.max_entries {
                    // Evict an arbitrary key if still full after pruning expired entries.
                    if let Some(evict_key) = guard.keys().next().cloned() {
                        guard.remove(&evict_key);
                    }
                }
            }
            guard.insert(
                key,
                CacheEntry {
                    ips: resolved.clone(),
                    expires_at: now + self.ttl,
                },
            );
        }

        Ok(resolved)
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
            "192.168.1.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::169.254.169.254",
            "::ffff:127.0.0.1",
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
        let allowed = ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "64:ff9b::8.8.8.8"];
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
}
