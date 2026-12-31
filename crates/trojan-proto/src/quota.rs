use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::auth::UserHash;

#[derive(Default)]
struct UserQuotaState {
    /// Custom per-user limit (`None` uses tracker default).
    limit: Option<usize>,
    /// Active connection count per distinct IP. Invariant: every entry is `>= 1`.
    active_ips: HashMap<IpAddr, usize>,
}

#[derive(Default)]
struct QuotaInner {
    default_limit: usize,
    users: HashMap<UserHash, UserQuotaState>,
}

/// Concurrent per-user distinct-IP quota tracker.
///
/// Unlike Go `trojan-go`'s `AddIP` bug (which stored an initial refcount of `0`),
/// a newly admitted IP is **always** inserted with refcount `1`, and is only
/// removed once its last active connection drops (`count == 0`).
#[derive(Clone)]
pub struct IpQuotaTracker {
    /// Lock-free fast path when `default_limit == 0` and no per-user overrides exist.
    unlimited: Arc<AtomicBool>,
    inner: Arc<Mutex<QuotaInner>>,
}

impl std::fmt::Debug for IpQuotaTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("IpQuotaTracker")
            .field("default_limit", &inner.default_limit)
            .field("tracked_users", &inner.users.len())
            .finish()
    }
}

impl IpQuotaTracker {
    /// Creates a new tracker. `default_limit == 0` means unlimited distinct IPs.
    pub fn new(default_limit: usize) -> Self {
        Self {
            unlimited: Arc::new(AtomicBool::new(default_limit == 0)),
            inner: Arc::new(Mutex::new(QuotaInner {
                default_limit,
                users: HashMap::new(),
            })),
        }
    }

    fn recompute_unlimited(&self, inner: &QuotaInner) {
        let has_nonzero_override = inner
            .users
            .values()
            .any(|state| state.limit.is_some_and(|l| l > 0));
        self.unlimited
            .store(inner.default_limit == 0 && !has_nonzero_override, Ordering::Release);
    }

    /// Updates the default distinct-IP limit in place while preserving active IP counts.
    ///
    /// Note: connections admitted while `default_limit == 0` hold no-op guards and are
    /// not retroactively counted if the limit later becomes non-zero.
    pub fn set_default_limit(&self, limit: usize) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.default_limit = limit;
        self.recompute_unlimited(&inner);
    }

    /// Overrides the distinct-IP limit for a specific user (`0` = unlimited).
    pub fn set_user_limit(&self, user: &UserHash, limit: usize) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let state = inner.users.entry(user.clone()).or_default();
        state.limit = Some(limit);
        self.recompute_unlimited(&inner);
    }

    /// Attempts to acquire an IP quota slot and returns a RAII guard that releases
    /// the slot deterministically on drop.
    pub fn try_acquire(&self, user: &UserHash, ip: IpAddr) -> Option<IpQuotaGuard> {
        let ip = ip.to_canonical();
        if self.unlimited.load(Ordering::Acquire) {
            return Some(IpQuotaGuard {
                tracker: None,
                user: None,
                ip,
                released: true,
            });
        }
        if self.add_ip(user, ip) {
            Some(IpQuotaGuard {
                tracker: Some(self.clone()),
                user: Some(user.clone()),
                ip,
                released: false,
            })
        } else {
            None
        }
    }

    /// Manually registers one active connection from `ip` for `user`.
    /// Returns `false` if admitting this IP would exceed the distinct-IP limit.
    pub fn add_ip(&self, user: &UserHash, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let default_limit = inner.default_limit;
        let state = inner.users.entry(user.clone()).or_default();
        let limit = state.limit.unwrap_or(default_limit);

        if let Some(count) = state.active_ips.get_mut(&ip) {
            *count = count.saturating_add(1);
            return true;
        }
        if limit > 0 && state.active_ips.len() >= limit {
            return false;
        }
        // CRITICAL: Initialize refcount to 1 (never 0!).
        state.active_ips.insert(ip, 1);
        true
    }

    /// Manually releases one active connection from `ip` for `user`.
    /// Returns `true` if an entry existed and was decremented/removed.
    pub fn del_ip(&self, user: &UserHash, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = inner.users.get_mut(user) else {
            return false;
        };
        let remove_ip = match state.active_ips.get_mut(&ip) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => true,
            None => return false,
        };
        if remove_ip {
            state.active_ips.remove(&ip);
        }
        if state.active_ips.is_empty() && state.limit.is_none() {
            inner.users.remove(user);
        }
        true
    }

    /// Returns the number of distinct active IPs currently held by `user`.
    pub fn active_ip_count(&self, user: &UserHash) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .users
            .get(user)
            .map_or(0, |state| state.active_ips.len())
    }

    /// Returns the active connection refcount for `(user, ip)`.
    pub fn ip_refcount(&self, user: &UserHash, ip: IpAddr) -> usize {
        let ip = ip.to_canonical();
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .users
            .get(user)
            .and_then(|state| state.active_ips.get(&ip).copied())
            .unwrap_or(0)
    }
}

/// RAII lease representing one active connection occupying a user's IP quota slot.
pub struct IpQuotaGuard {
    tracker: Option<IpQuotaTracker>,
    user: Option<UserHash>,
    ip: IpAddr,
    released: bool,
}

impl IpQuotaGuard {
    /// Returns the IP address held by this guard.
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// Explicitly releases the quota slot early (idempotent).
    pub fn release(&mut self) {
        if !self.released {
            self.released = true;
            if let (Some(tracker), Some(user)) = (&self.tracker, &self.user) {
                let _ = tracker.del_ip(user, self.ip);
            }
        }
    }
}

impl Drop for IpQuotaGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6_addresses() {
        let tracker = IpQuotaTracker::new(1);
        let user = UserHash::from_password("test-password");
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x642a));

        let g1 = tracker.try_acquire(&user, v4);
        assert!(g1.is_some());
        let g2 = tracker.try_acquire(&user, mapped);
        assert!(g2.is_some(), "mapped IPv4 must share quota slot with IPv4");
        assert_eq!(tracker.active_ip_count(&user), 1);
        assert_eq!(tracker.ip_refcount(&user, v4), 2);
        assert_eq!(tracker.ip_refcount(&user, mapped), 2);

        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        assert!(tracker.try_acquire(&user, other).is_none());

        drop(g1);
        assert_eq!(tracker.ip_refcount(&user, v4), 1);
        drop(g2);
        assert_eq!(tracker.active_ip_count(&user), 0);
        assert_eq!(tracker.ip_refcount(&user, mapped), 0);
    }

    #[test]
    fn recomputes_unlimited_flag_when_user_limit_cleared() {
        let tracker = IpQuotaTracker::new(0);
        let user = UserHash::from_password("override-user");
        assert!(tracker.unlimited.load(Ordering::Acquire));

        tracker.set_user_limit(&user, 2);
        assert!(!tracker.unlimited.load(Ordering::Acquire));

        tracker.set_user_limit(&user, 0);
        assert!(tracker.unlimited.load(Ordering::Acquire));

        tracker.set_default_limit(1);
        assert!(!tracker.unlimited.load(Ordering::Acquire));

        tracker.set_default_limit(0);
        assert!(tracker.unlimited.load(Ordering::Acquire));
    }
}
