use std::sync::Arc;

use trojan_proto::{Authenticator, IpQuotaTracker};

/// Hot-reloadable runtime policy snapshot shared across all server listeners.
///
/// Stored inside [`crate::HotSwap`] so `SIGHUP` or management API reloads can atomically
/// replace passwords, IP quota limits, fallback targets, and egress SSRF policy without
/// interrupting any existing active connection.
#[derive(Clone)]
pub struct ReloadablePolicy {
    pub auth: Arc<Authenticator>,
    pub ip_quota: Arc<IpQuotaTracker>,
    pub fallback_target: Option<String>,
    pub plain_http_response: Arc<Vec<u8>>,
    pub egress_block_private: bool,
}
