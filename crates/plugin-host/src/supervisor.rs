use std::path::PathBuf;
use std::time::Duration;

use crate::manifest::{PayloadMode, PluginRole};

/// Launch specification for a supervised external SIP003-Next plugin subprocess.
#[derive(Debug, Clone)]
pub struct PluginProcessSpec {
    pub name: String,
    pub role: PluginRole,
    pub bin_path: PathBuf,
    pub sock_path: PathBuf,
    /// JSON configuration written over the held-open `stdin` lifelink pipe (NEVER via env var).
    pub config_json: String,
    pub payload_mode: Option<PayloadMode>,
    /// Optional SHA-256 hex digest re-verified before every initial spawn and restart.
    pub expected_sha256: Option<String>,
    pub ready_timeout: Duration,
    pub restart_backoff_base: Duration,
    pub restart_backoff_max: Duration,
}

impl PluginProcessSpec {
    pub fn new(
        name: impl Into<String>,
        role: PluginRole,
        bin_path: PathBuf,
        sock_path: PathBuf,
        config_json: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            role,
            bin_path,
            sock_path,
            config_json: config_json.into(),
            payload_mode: None,
            expected_sha256: None,
            ready_timeout: Duration::from_secs(5),
            restart_backoff_base: Duration::from_millis(200),
            restart_backoff_max: Duration::from_secs(10),
        }
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::fs;
    use std::io::Read;
    use std::process::Stdio;
    use std::time::Duration;

    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;
    use tokio::process::{Child, ChildStdin, Command};
    use tokio::sync::watch;
    use tokio::time::Instant;

    use super::PluginProcessSpec;
    use crate::PluginError;
    use crate::cache::diagnose_spawn_error;
    use crate::uds::{ENV_PLUGIN_ROLE, ENV_PLUGIN_SOCK};

    /// Supervises a single external plugin subprocess with:
    /// - non-secret env vars only (`TROJAN_PLUGIN_SOCK`, `TROJAN_PLUGIN_ROLE`)
    /// - config delivery over a held-open `stdin` lifelink pipe (EOF signals child self-exit)
    /// - exponential backoff restart on unexpected exit
    /// - graceful shutdown & UDS socket cleanup
    pub struct PluginSupervisor {
        spec: PluginProcessSpec,
        shutdown_tx: watch::Sender<bool>,
        task: Option<tokio::task::JoinHandle<()>>,
    }

    impl PluginSupervisor {
        /// Starts supervising the plugin subprocess in a background Tokio task.
        /// Validates the binary executes cleanly on first spawn. When the plugin
        /// binds the socket itself (`!spec.role.host_binds_socket()`), removes any
        /// stale socket file before spawning and polls `UnixStream::connect` until
        /// ready or `ready_timeout` elapses.
        pub async fn start(spec: PluginProcessSpec) -> Result<Self, PluginError> {
            if let Some(parent) = spec.sock_path.parent()
                && !parent.as_os_str().is_empty()
            {
                crate::uds::ensure_runtime_dir(parent)?;
            }
            let (mut child, stdin) = spawn_once(&spec).await?;
            if !spec.role.host_binds_socket()
                && let Err(e) = wait_for_socket_ready(&mut child, &spec).await
            {
                drop(stdin);
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = fs::remove_file(&spec.sock_path);
                return Err(e);
            }
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let task_spec = spec.clone();
            let task = tokio::spawn(run_loop(task_spec, Some((child, stdin)), shutdown_rx));

            Ok(Self {
                spec,
                shutdown_tx,
                task: Some(task),
            })
        }

        pub fn spec(&self) -> &PluginProcessSpec {
            &self.spec
        }

        /// Triggers graceful shutdown and waits for supervisor cleanup.
        /// Socket removal is owned solely by `run_loop` to avoid duplicate unlink races.
        pub async fn shutdown(mut self) {
            let _ = self.shutdown_tx.send(true);
            if let Some(task) = self.task.take() {
                let _ = task.await;
            }
        }
    }

    impl Drop for PluginSupervisor {
        fn drop(&mut self) {
            let _ = self.shutdown_tx.send(true);
        }
    }

    async fn wait_for_socket_ready(
        child: &mut Child,
        spec: &PluginProcessSpec,
    ) -> Result<(), PluginError> {
        const POLL_INTERVAL: Duration = Duration::from_millis(25);
        let deadline = Instant::now() + spec.ready_timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                return Err(PluginError::Runtime(format!(
                    "plugin '{}' exited early with {status} before socket '{}' was ready",
                    spec.name,
                    spec.sock_path.display()
                )));
            }
            match UnixStream::connect(&spec.sock_path).await {
                Ok(_stream) => return Ok(()),
                Err(_) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(PluginError::Runtime(format!(
                            "plugin '{}' socket '{}' did not become ready within {:?}",
                            spec.name,
                            spec.sock_path.display(),
                            spec.ready_timeout
                        )));
                    }
                    let sleep_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                    tokio::time::sleep(sleep_for).await;
                }
            }
        }
    }

    fn verify_binary_file_sha256(
        name: &str,
        path: &std::path::Path,
        expected_sha256: &str,
    ) -> Result<(), PluginError> {
        let mut file = fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                hasher.update(chunk);
            }
        }
        let actual = hex::encode(hasher.finalize());
        let expected = expected_sha256.trim().to_ascii_lowercase();
        let eq = actual.as_bytes().ct_eq(expected.as_bytes());
        if !bool::from(eq) {
            return Err(PluginError::ChecksumMismatch {
                name: name.to_owned(),
                expected,
                actual,
            });
        }
        Ok(())
    }

    async fn spawn_once(spec: &PluginProcessSpec) -> Result<(Child, Option<ChildStdin>), PluginError> {
        if let Some(expected_sha256) = spec.expected_sha256.as_deref() {
            let name = spec.name.clone();
            let bin_path = spec.bin_path.clone();
            let expected = expected_sha256.to_owned();
            tokio::task::spawn_blocking(move || {
                verify_binary_file_sha256(&name, &bin_path, &expected)
            })
            .await
            .map_err(|e| PluginError::Io(std::io::Error::other(e.to_string())))??;
        }
        if !spec.role.host_binds_socket() {
            match fs::remove_file(&spec.sock_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(PluginError::Io(e)),
            }
        }
        let mut cmd = Command::new(&spec.bin_path);
        cmd.env(ENV_PLUGIN_SOCK, &spec.sock_path)
            .env(ENV_PLUGIN_ROLE, spec.role.as_env_str())
            .stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        cmd.process_group(0);

        let mut child = cmd
            .spawn()
            .map_err(|e| PluginError::Runtime(diagnose_spawn_error(&e, &spec.bin_path)))?;

        // Deliver JSON config over stdin lifelink pipe and KEEP `stdin` alive.
        let mut stdin = child.stdin.take();
        if let Some(pipe) = stdin.as_mut() {
            let payload = format!("{}\n", spec.config_json.trim_end());
            let write_res = tokio::time::timeout(spec.ready_timeout, async {
                pipe.write_all(payload.as_bytes()).await?;
                pipe.flush().await
            })
            .await;
            match write_res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    drop(stdin);
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(PluginError::Io(e));
                }
                Err(_) => {
                    drop(stdin);
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(PluginError::Runtime(format!(
                        "plugin '{}' timed out reading stdin config after {:?}",
                        spec.name, spec.ready_timeout
                    )));
                }
            }
        }
        Ok((child, stdin))
    }

    async fn run_loop(
        spec: PluginProcessSpec,
        mut initial: Option<(Child, Option<ChildStdin>)>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut backoff = spec.restart_backoff_base;
        loop {
            let (mut child, stdin_guard) = match initial.take() {
                Some(pair) => pair,
                None => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    match spawn_once(&spec).await {
                        Ok((mut child, stdin)) => {
                            if !spec.role.host_binds_socket()
                                && let Err(e) = wait_for_socket_ready(&mut child, &spec).await
                            {
                                drop(stdin);
                                let _ = child.kill().await;
                                let _ = child.wait().await;
                                let _ = fs::remove_file(&spec.sock_path);
                                tracing::warn!(
                                    plugin = %spec.name,
                                    error = %e,
                                    backoff_ms = backoff.as_millis() as u64,
                                    "restarted plugin socket failed readiness check"
                                );
                                tokio::select! {
                                    _ = tokio::time::sleep(backoff) => {}
                                    _ = shutdown_rx.changed() => break,
                                }
                                backoff = (backoff.saturating_mul(2)).min(spec.restart_backoff_max);
                                continue;
                            }
                            tracing::info!(plugin = %spec.name, "plugin subprocess restarted");
                            backoff = spec.restart_backoff_base;
                            (child, stdin)
                        }
                        Err(e) => {
                            tracing::warn!(
                                plugin = %spec.name,
                                error = %e,
                                backoff_ms = backoff.as_millis() as u64,
                                "failed to restart plugin subprocess"
                            );
                            tokio::select! {
                                _ = tokio::time::sleep(backoff) => {}
                                _ = shutdown_rx.changed() => break,
                            }
                            backoff = (backoff.saturating_mul(2)).min(spec.restart_backoff_max);
                            continue;
                        }
                    }
                }
            };

            let exit_status = tokio::select! {
                status = child.wait() => status,
                _ = shutdown_rx.changed() => {
                    // Close lifelink pipe first so compliant plugins exit cleanly.
                    drop(stdin_guard);
                    match tokio::time::timeout(Duration::from_secs(6), child.wait()).await {
                        Ok(_) => {}
                        Err(_) => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                        }
                    }
                    break;
                }
            };

            drop(stdin_guard);
            if *shutdown_rx.borrow() {
                break;
            }
            tracing::warn!(
                plugin = %spec.name,
                status = ?exit_status,
                backoff_ms = backoff.as_millis() as u64,
                "plugin subprocess exited unexpectedly; scheduling restart"
            );
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = shutdown_rx.changed() => break,
            }
            backoff = (backoff.saturating_mul(2)).min(spec.restart_backoff_max);
        }
        if !spec.role.host_binds_socket() {
            let _ = fs::remove_file(&spec.sock_path);
        }
    }
}

#[cfg(unix)]
pub use unix_impl::PluginSupervisor;

#[cfg(not(unix))]
pub struct PluginSupervisor;

#[cfg(not(unix))]
impl PluginSupervisor {
    pub async fn start(_spec: PluginProcessSpec) -> Result<Self, crate::PluginError> {
        Err(crate::PluginError::UnsupportedPlatform("windows"))
    }

    pub async fn shutdown(self) {}
}
