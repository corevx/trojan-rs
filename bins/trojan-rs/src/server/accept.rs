use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::util::wait_shutdown;

const ACCEPT_BACKLOG: u32 = 4096;

/// Bind a TCP listener with `SO_REUSEADDR` and a high listen backlog (`4096`)
/// to prevent SYN-queue drops under burst TLS waves.
pub(crate) fn bind_high_backlog_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(ACCEPT_BACKLOG)
}

/// Run `listener.accept()` on a dedicated single-thread OS accept runtime so
/// CPU-heavy TLS handshakes on the main workers can never starve `accept()`.
///
/// Acquires `handshake_sem` *before* dispatching to the main runtime so TCP
/// floods shed load without allocating Tokio tasks.
pub(crate) fn spawn_dedicated_accept_thread<F>(
    thread_name: &'static str,
    listener: TcpListener,
    handshake_sem: Arc<Semaphore>,
    main_handle: tokio::runtime::Handle,
    mut shutdown_rx: watch::Receiver<bool>,
    dispatch: F,
) -> io::Result<std::thread::JoinHandle<()>>
where
    F: Fn(std::net::TcpStream, SocketAddr, OwnedSemaphorePermit, &tokio::runtime::Handle)
        + Send
        + 'static,
{
    let std_listener = listener.into_std()?;
    std_listener.set_nonblocking(true)?;

    std::thread::Builder::new()
        .name(thread_name.to_owned())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    tracing::error!(thread = thread_name, error = %err, "accept runtime init failed");
                    return;
                }
            };
            rt.block_on(async move {
                let listener = match TcpListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(err) => {
                        tracing::error!(thread = thread_name, error = %err, "accept listener wrap failed");
                        return;
                    }
                };
                loop {
                    let accepted = tokio::select! {
                        res = listener.accept() => res,
                        _ = wait_shutdown(&mut shutdown_rx) => return,
                    };
                    let (stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(thread = thread_name, error = %err, "accept error");
                            tokio::select! {
                                _ = wait_shutdown(&mut shutdown_rx) => return,
                                _ = tokio::time::sleep(Duration::from_millis(20)) => continue,
                            }
                        }
                    };
                    let permit = match Arc::clone(&handshake_sem).try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            tracing::warn!(
                                thread = thread_name,
                                peer = %peer,
                                "handshake concurrency limit reached; dropping connection pre-spawn"
                            );
                            drop(stream);
                            continue;
                        }
                    };
                    if let Ok(std_stream) = stream.into_std() {
                        let _ = std_stream.set_nonblocking(true);
                        let _ = std_stream.set_nodelay(true);
                        dispatch(std_stream, peer, permit, &main_handle);
                    }
                }
            });
        })
}
