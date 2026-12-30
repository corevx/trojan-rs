#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .event_interval(31)
        .global_queue_interval(31)
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("trojan-rs runtime init error: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = rt.block_on(trojan_rs::cli::run()) {
        eprintln!("trojan-rs error: {err}");
        std::process::exit(1);
    }
}
