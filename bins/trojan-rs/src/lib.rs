#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

pub mod cascade;
pub mod cli;
pub mod client;
pub mod config;
pub mod plugins;
pub mod server;
pub mod smux_cfg;
pub mod util;
