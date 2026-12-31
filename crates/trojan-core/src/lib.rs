#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

pub mod dialer;
pub mod dns;
pub mod hot;
pub mod runtime;
pub mod stream;
pub mod transport;

pub use dialer::{DEFAULT_CONNECT_TIMEOUT, DirectDialer, OutboundDialer};
pub use dns::{
    CachedDnsResolver, DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_DNS_CACHE_TTL, DEFAULT_DNS_TIMEOUT,
    is_private_or_reserved_ip,
};
pub use hot::HotSwap;
pub use runtime::ReloadablePolicy;
pub use stream::{BoxedStream, DynStream};
pub use transport::ClientTransportStack;
