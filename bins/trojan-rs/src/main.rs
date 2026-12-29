#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[tokio::main]
async fn main() {
    if let Err(err) = trojan_rs::cli::run().await {
        eprintln!("trojan-rs error: {err}");
        std::process::exit(1);
    }
}
