use std::sync::Arc;

use trojan_proto::{Authenticator, IpQuotaTracker};

/// Hot-reloadable runtime policy snapshot shared across all server listeners.
///
/// Stored inside [`crate::HotSwap`] so `SIGHUP` or management API reloads can atomically
/// replace passwords, IP quota limits, fallback targets, and egress SSRF policy without
/// interrupting any existing active connection.
#[derive(Clone)]
pub struct ReloadablePolicy {
    /// Union authenticator covering all configured passwords (including fallback-only
    /// or forward-only entries) for constant-time wire sniffing.
    pub auth: Arc<Authenticator>,
    /// Authenticator scoped to forwardable users.
    pub forward_auth: Arc<Authenticator>,
    pub ip_quota: Arc<IpQuotaTracker>,
    pub fallback_target: Option<String>,
    pub plain_http_response: Arc<Vec<u8>>,
    pub egress_block_private: bool,
}
