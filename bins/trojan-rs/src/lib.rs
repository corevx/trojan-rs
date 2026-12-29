#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

pub mod cascade;
pub mod cli;
pub mod client;
pub mod config;
pub mod server;
pub mod util;
