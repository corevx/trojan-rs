use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::auth::UserHash;
use crate::error::ProtoError;

/// Reverse control frame version byte (big-endian framing).
pub const REVERSE_PROTO_VERSION: u8 = 0x01;

/// Maximum payload size of a single reverse control frame.
pub const MAX_REVERSE_FRAME_PAYLOAD: usize = 4096;

/// Default maximum concurrent visitor connections per bound reverse listener.
pub const DEFAULT_MAX_LISTENER_CONNS: usize = 128;

/// Default cross-IP preemption flap alerting window (60s).
pub const DEFAULT_PREEMPT_ALERT_WINDOW: Duration = Duration::from_secs(60);

/// Default minimum interval between same-user preemptions when `same_user_preempt` is enabled.
pub const DEFAULT_PREEMPT_COOLDOWN: Duration = Duration::from_secs(2);

/// Reverse control frame type byte.
pub const FRAME_BIND_REQ: u8 = 0x01;
pub const FRAME_BIND_RESP: u8 = 0x02;
pub const FRAME_PING: u8 = 0x03;
pub const FRAME_PONG: u8 = 0x04;
pub const FRAME_UNBIND_REQ: u8 = 0x05;

/// `BindResp` result codes (exact match to `trojan-go/tunnel/reverse/protocol.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BindCode {
    Ok = 0,
    Acl = 1,
    InUse = 2,
    BadParam = 3,
    Limit = 4,
}

impl BindCode {
    /// Returns `true` for permanent rejections where retrying with the same config cannot succeed.
    pub const fn is_permanent(self) -> bool {
        !matches!(self, Self::Ok | Self::InUse | Self::Limit)
    }
}

impl TryFrom<u8> for BindCode {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Acl),
            2 => Ok(Self::InUse),
            3 => Ok(Self::BadParam),
            4 => Ok(Self::Limit),
            other => Err(ProtoError::UnknownBindCode(other)),
        }
    }
}

/// The 5 big-endian reverse control stream frames: `[ver=0x01][type][len u16 BE][payload]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReverseFrame {
    BindReq {
        port: u16,
        flags: u8,
        reserved: u8,
    },
    BindResp {
        code: BindCode,
        port: u16,
        msg: String,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    UnbindReq {
        port: u16,
    },
}

impl ReverseFrame {
    /// Encodes this frame into `dst` (single contiguous buffer write).
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        let (frame_type, payload_len) = match self {
            Self::BindReq { .. } => (FRAME_BIND_REQ, 4usize),
            Self::BindResp { msg, .. } => (FRAME_BIND_RESP, 3usize.saturating_add(msg.len())),
            Self::Ping { .. } => (FRAME_PING, 8usize),
            Self::Pong { .. } => (FRAME_PONG, 8usize),
            Self::UnbindReq { .. } => (FRAME_UNBIND_REQ, 2usize),
        };
        if payload_len > MAX_REVERSE_FRAME_PAYLOAD {
            return Err(ProtoError::ReverseFrameTooLarge {
                size: payload_len,
                max: MAX_REVERSE_FRAME_PAYLOAD,
            });
        }
        let len_u16 = u16::try_from(payload_len).map_err(|_| ProtoError::ReverseFrameTooLarge {
            size: payload_len,
            max: MAX_REVERSE_FRAME_PAYLOAD,
        })?;
        dst.reserve(4 + payload_len);
        dst.put_u8(REVERSE_PROTO_VERSION);
        dst.put_u8(frame_type);
        dst.put_u16(len_u16);
        match self {
            Self::BindReq {
                port,
                flags,
                reserved,
            } => {
                dst.put_u16(*port);
                dst.put_u8(*flags);
                dst.put_u8(*reserved);
            }
            Self::BindResp { code, port, msg } => {
                dst.put_u8(*code as u8);
                dst.put_u16(*port);
                dst.put_slice(msg.as_bytes());
            }
            Self::Ping { nonce } | Self::Pong { nonce } => {
                dst.put_u64(*nonce);
            }
            Self::UnbindReq { port } => {
                dst.put_u16(*port);
            }
        }
        Ok(())
    }

    /// Parses one frame from `src`, returning `(ReverseFrame, total_bytes_consumed)`.
    pub fn decode(src: &[u8]) -> Result<(Self, usize), ProtoError> {
        let (hdr, rest) = src.split_at_checked(4).ok_or(ProtoError::UnexpectedEof)?;
        let [ver, frame_type, l0, l1] = *hdr else {
            return Err(ProtoError::UnexpectedEof);
        };
        if ver != REVERSE_PROTO_VERSION {
            return Err(ProtoError::InvalidReverseVersion(ver));
        }
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        if len > MAX_REVERSE_FRAME_PAYLOAD {
            return Err(ProtoError::ReverseFrameTooLarge {
                size: len,
                max: MAX_REVERSE_FRAME_PAYLOAD,
            });
        }
        let (payload, _) = rest.split_at_checked(len).ok_or(ProtoError::UnexpectedEof)?;
        let frame = Self::decode_payload(frame_type, payload)?;
        Ok((frame, 4 + len))
    }

    fn decode_payload(frame_type: u8, payload: &[u8]) -> Result<Self, ProtoError> {
        match frame_type {
            FRAME_BIND_REQ => {
                let [p0, p1, flags, reserved] = *payload else {
                    return Err(ProtoError::MalformedReversePayload("expected 4B BindReq"));
                };
                Ok(Self::BindReq {
                    port: u16::from_be_bytes([p0, p1]),
                    flags,
                    reserved,
                })
            }
            FRAME_BIND_RESP => {
                let (head, msg_bytes) = payload
                    .split_at_checked(3)
                    .ok_or(ProtoError::MalformedReversePayload("BindResp shorter than 3B"))?;
                let [code_b, p0, p1] = *head else {
                    return Err(ProtoError::MalformedReversePayload("BindResp shorter than 3B"));
                };
                let code = BindCode::try_from(code_b)?;
                let msg = std::str::from_utf8(msg_bytes)
                    .map_err(|_| ProtoError::InvalidUtf8)?
                    .to_owned();
                Ok(Self::BindResp {
                    code,
                    port: u16::from_be_bytes([p0, p1]),
                    msg,
                })
            }
            FRAME_PING => {
                let arr: [u8; 8] = payload
                    .try_into()
                    .map_err(|_| ProtoError::MalformedReversePayload("expected 8B Ping"))?;
                Ok(Self::Ping {
                    nonce: u64::from_be_bytes(arr),
                })
            }
            FRAME_PONG => {
                let arr: [u8; 8] = payload
                    .try_into()
                    .map_err(|_| ProtoError::MalformedReversePayload("expected 8B Pong"))?;
                Ok(Self::Pong {
                    nonce: u64::from_be_bytes(arr),
                })
            }
            FRAME_UNBIND_REQ => {
                let [p0, p1] = *payload else {
                    return Err(ProtoError::MalformedReversePayload("expected 2B UnbindReq"));
                };
                Ok(Self::UnbindReq {
                    port: u16::from_be_bytes([p0, p1]),
                })
            }
            other => Err(ProtoError::UnknownReverseFrame(other)),
        }
    }
}

/// Writes a single reverse control frame to an async writer in one `write_all`.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ReverseFrame,
) -> Result<(), ProtoError> {
    let mut buf = BytesMut::with_capacity(64);
    frame.encode(&mut buf)?;
    writer.write_all(&buf).await?;
    Ok(())
}

/// Reads a single reverse control frame from an async reader, strictly enforcing
/// `REVERSE_PROTO_VERSION` and `MAX_REVERSE_FRAME_PAYLOAD` (4096 bytes).
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<ReverseFrame, ProtoError> {
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            ProtoError::UnexpectedEof
        } else {
            ProtoError::Io(e)
        }
    })?;
    let [ver, frame_type, l0, l1] = hdr;
    if ver != REVERSE_PROTO_VERSION {
        return Err(ProtoError::InvalidReverseVersion(ver));
    }
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    if len > MAX_REVERSE_FRAME_PAYLOAD {
        return Err(ProtoError::ReverseFrameTooLarge {
            size: len,
            max: MAX_REVERSE_FRAME_PAYLOAD,
        });
    }
    // Bounded to <= 4096 bytes.
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                ProtoError::UnexpectedEof
            } else {
                ProtoError::Io(e)
            }
        })?;
    }
    ReverseFrame::decode_payload(frame_type, &payload)
}

/// Inclusive port range `[min, max]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub min: u16,
    pub max: u16,
}

impl PortRange {
    pub const fn contains(self, port: u16) -> bool {
        port >= self.min && port <= self.max
    }
}

/// Parses `allow-ports` entries in `"27061-27099"` or `"27061"` form.
pub fn parse_port_ranges(entries: &[String]) -> Result<Vec<PortRange>, ProtoError> {
    let mut ranges = Vec::with_capacity(entries.len());
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((left, right)) = entry.split_once('-') {
            let min = parse_port(left)?;
            let max = parse_port(right)?;
            if min > max {
                return Err(ProtoError::InvalidPortRange(entry.to_owned()));
            }
            ranges.push(PortRange { min, max });
        } else {
            let port = parse_port(entry)?;
            ranges.push(PortRange {
                min: port,
                max: port,
            });
        }
    }
    Ok(ranges)
}

fn parse_port(s: &str) -> Result<u16, ProtoError> {
    let trimmed = s.trim();
    let port: u16 = trimmed
        .parse()
        .map_err(|_| ProtoError::InvalidPortRange(trimmed.to_owned()))?;
    if port == 0 {
        return Err(ProtoError::InvalidPortRange(trimmed.to_owned()));
    }
    Ok(port)
}

/// Per-user ACL for reverse port binding.
#[derive(Debug, Clone)]
pub struct ReverseUserAcl {
    pub bind_host: String,
    pub max_listeners: usize,
    pub allow_ports: Vec<PortRange>,
    /// Allows a reconnecting session of the **same** `user_hash` to preempt an
    /// existing bound port. Defaults to `false`.
    pub same_user_preempt: bool,
}

impl ReverseUserAcl {
    /// Returns `true` iff `port` is non-privileged (`>= 1024`) and inside `allow_ports`.
    pub fn allows(&self, port: u16) -> bool {
        if port < 1024 {
            return false;
        }
        self.allow_ports.iter().any(|r| r.contains(port))
    }
}

/// Details emitted when `same_user_preempt` replaces an existing listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreemptEvent {
    pub user_prefix: String,
    pub port: u16,
    pub old_ip: Option<IpAddr>,
    pub new_ip: Option<IpAddr>,
    /// `true` when two different source IPs preempted the same port within 60 seconds.
    pub cross_ip_flap_alert: bool,
}

/// Result of attempting to reserve a reverse port in `PortRegistry`.
pub struct BindResult {
    pub code: BindCode,
    pub port: u16,
    pub msg: String,
    pub bind_host: Option<String>,
    /// Present iff `code == BindCode::Ok`. Dropping it automatically releases ownership
    /// (safe even if preempted — checks `session_id` before removing).
    pub guard: Option<PortGuard>,
    /// Present iff an existing session belonging to the same user was preempted.
    pub preempted: Option<PreemptEvent>,
}

struct PortOwner {
    session_id: u64,
    user: UserHash,
    client_ip: Option<IpAddr>,
    preempt_tx: Option<watch::Sender<bool>>,
}

struct PreemptHistory {
    last_at: Instant,
    last_ip: Option<IpAddr>,
}

struct RegistryInner {
    acls: Vec<(UserHash, ReverseUserAcl)>,
    port_owner: HashMap<u16, PortOwner>,
    user_listeners: HashMap<UserHash, usize>,
    /// Keyed by `(UserHash, port)` so multi-port users can reconnect separate ports independently.
    preempt_history: HashMap<(UserHash, u16), PreemptHistory>,
    preempt_alert_window: Duration,
    preempt_cooldown: Duration,
}

const PREEMPT_HISTORY_PRUNE_THRESHOLD: usize = 256;

/// Global reverse port ownership & ACL registry shared across TLS and WS underlays.
///
/// Guarantees:
/// - Strict per-user ACL (`allow_ports`, refuses `< 1024`, enforces `max_listeners`).
/// - Global port exclusivity across all users and all transport underlays.
/// - Automatic ownership release via `PortGuard::drop` (verifying `session_id` so a
///   preempted session's drop never clobbers the new owner).
/// - Optional `same_user_preempt` (default `false`) with cooldown rate-limiting and
///   60-second cross-IP flapping alerts.
#[derive(Clone)]
pub struct PortRegistry {
    inner: Arc<Mutex<RegistryInner>>,
}

impl std::fmt::Debug for PortRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("PortRegistry")
            .field("acl_users", &inner.acls.len())
            .field("active_ports", &inner.port_owner.len())
            .finish()
    }
}

impl PortRegistry {
    /// Creates a new empty `PortRegistry` with default 60s cross-IP flap alerting window.
    pub fn new() -> Self {
        Self::with_preempt_policy(DEFAULT_PREEMPT_ALERT_WINDOW, DEFAULT_PREEMPT_COOLDOWN)
    }

    /// Creates a `PortRegistry` with explicit preemption alert window and cooldown.
    pub fn with_preempt_policy(alert_window: Duration, cooldown: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RegistryInner {
                acls: Vec::new(),
                port_owner: HashMap::new(),
                user_listeners: HashMap::new(),
                preempt_history: HashMap::new(),
                preempt_alert_window: alert_window,
                preempt_cooldown: cooldown,
            })),
        }
    }

    /// Registers or replaces the ACL for a user hash.
    pub fn set_user_acl(&self, user: UserHash, acl: ReverseUserAcl) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, existing)) = inner.acls.iter_mut().find(|(h, _)| *h == user) {
            *existing = acl;
        } else {
            inner.acls.push((user, acl));
        }
    }

    /// Atomically replaces all reverse user ACL entries while preserving valid
    /// active port ownership and listener counts (used by zero-drop config hot-reload).
    ///
    /// Duplicate `UserHash` entries are deduplicated with **last-wins** semantics,
    /// matching [`Self::set_user_acl`]. Any existing bound port whose owner was
    /// removed from the ACL or no longer allowed to bind that port is evicted and
    /// signaled via its `preempt_tx` channel after releasing the registry lock.
    ///
    /// Returns the number of evicted port sessions.
    pub fn replace_all_acls(&self, new_acls: Vec<(UserHash, ReverseUserAcl)>) -> usize {
        let mut deduped: Vec<(UserHash, ReverseUserAcl)> = Vec::with_capacity(new_acls.len());
        for (user, acl) in new_acls {
            if let Some((_, existing)) = deduped.iter_mut().find(|(h, _)| *h == user) {
                *existing = acl;
            } else {
                deduped.push((user, acl));
            }
        }
        let evicted_txs = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_preempt_history(&mut inner, Instant::now());
            inner.acls = deduped;

            let revoked_ports: Vec<u16> = inner
                .port_owner
                .iter()
                .filter_map(|(&port, owner)| {
                    let allowed = Self::find_acl(&inner.acls, &owner.user)
                        .is_some_and(|acl| acl.allows(port));
                    (!allowed).then_some(port)
                })
                .collect();

            let mut txs = Vec::with_capacity(revoked_ports.len());
            for port in revoked_ports {
                if let Some(removed) = inner.port_owner.remove(&port) {
                    Self::dec_user_listener(&mut inner.user_listeners, &removed.user);
                    if let Some(tx) = removed.preempt_tx {
                        txs.push(tx);
                    }
                }
            }
            txs
        };
        let evicted = evicted_txs.len();
        for tx in evicted_txs {
            let _ = tx.send(true);
        }
        evicted
    }

    /// Returns a cloned copy of the user's ACL (constant-time scan across ACL list).
    pub fn get_user_acl(&self, user: &UserHash) -> Option<ReverseUserAcl> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::find_acl(&inner.acls, user).cloned()
    }

    fn find_acl<'a>(
        acls: &'a [(UserHash, ReverseUserAcl)],
        user: &UserHash,
    ) -> Option<&'a ReverseUserAcl> {
        let mut found = subtle::Choice::from(0u8);
        let mut matched_idx = 0usize;
        for (idx, (h, _)) in acls.iter().enumerate() {
            let eq = subtle::ConstantTimeEq::ct_eq(h, user);
            let is_first = eq & !found;
            let mask = usize::from(is_first.unwrap_u8()).wrapping_neg();
            matched_idx = (matched_idx & !mask) | (idx & mask);
            found |= eq;
        }
        if bool::from(found) {
            acls.get(matched_idx).map(|(_, acl)| acl)
        } else {
            None
        }
    }

    /// Validates ACL and atomically reserves `port` for `(user, session_id)`.
    ///
    /// Note: call this **before** binding the OS TCP listener; if the OS `bind()`
    /// subsequently fails, simply drop the returned `PortGuard` to release ownership
    /// immediately — no lock is held across syscalls!
    pub fn try_bind(
        &self,
        user: &UserHash,
        session_id: u64,
        port: u16,
        client_ip: Option<IpAddr>,
        preempt_tx: Option<watch::Sender<bool>>,
    ) -> BindResult {
        self.try_bind_at(user, session_id, port, client_ip, preempt_tx, Instant::now())
    }

    /// Like [`Self::try_bind`], with injectable `now` for deterministic tests.
    pub fn try_bind_at(
        &self,
        user: &UserHash,
        session_id: u64,
        port: u16,
        client_ip: Option<IpAddr>,
        preempt_tx: Option<watch::Sender<bool>>,
        now: Instant,
    ) -> BindResult {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(acl) = Self::find_acl(&inner.acls, user).cloned() else {
            return BindResult {
                code: BindCode::Acl,
                port,
                msg: "user is not allowed to open reverse tunnels".to_owned(),
                bind_host: None,
                guard: None,
                preempted: None,
            };
        };

        if port == 0 {
            return BindResult {
                code: BindCode::BadParam,
                port,
                msg: "invalid port".to_owned(),
                bind_host: None,
                guard: None,
                preempted: None,
            };
        }

        if !acl.allows(port) {
            return BindResult {
                code: BindCode::Acl,
                port,
                msg: format!("port {port} is not allowed"),
                bind_host: None,
                guard: None,
                preempted: None,
            };
        }

        let mut preempted_event = None;
        let mut preempt_tx_to_fire = None;

        if let Some(existing) = inner.port_owner.get(&port) {
            if existing.session_id == session_id {
                return BindResult {
                    code: BindCode::InUse,
                    port,
                    msg: format!("port {port} is already bound by this session"),
                    bind_host: None,
                    guard: None,
                    preempted: None,
                };
            }
            if existing.user != *user || !acl.same_user_preempt {
                return BindResult {
                    code: BindCode::InUse,
                    port,
                    msg: format!("port {port} is already bound"),
                    bind_host: None,
                    guard: None,
                    preempted: None,
                };
            }

            // Same-user preemption path (must be explicitly enabled in ACL).
            let cross_ip = existing.client_ip.is_some()
                && client_ip.is_some()
                && existing.client_ip != client_ip;

            let hist_key = (user.clone(), port);
            let mut cross_ip_flap_alert = false;
            if let Some(hist) = inner.preempt_history.get(&hist_key) {
                let elapsed = now.saturating_duration_since(hist.last_at);
                if elapsed < inner.preempt_cooldown {
                    return BindResult {
                        code: BindCode::Limit,
                        port,
                        msg: format!("reverse port {port} preempt rate limit exceeded"),
                        bind_host: None,
                        guard: None,
                        preempted: None,
                    };
                }
                if elapsed < inner.preempt_alert_window
                    && (cross_ip || (hist.last_ip.is_some() && hist.last_ip != client_ip))
                {
                    cross_ip_flap_alert = true;
                }
            } else if cross_ip {
                cross_ip_flap_alert = true;
            }

            if cross_ip_flap_alert {
                tracing::warn!(
                    user = user.prefix(),
                    port,
                    old_ip = ?existing.client_ip,
                    new_ip = ?client_ip,
                    "cross-IP reverse port preemption flap detected within alert window"
                );
            }

            let old_ip = existing.client_ip;
            preempt_tx_to_fire = existing.preempt_tx.clone();
            inner.preempt_history.insert(
                hist_key,
                PreemptHistory {
                    last_at: now,
                    last_ip: client_ip,
                },
            );
            if inner.preempt_history.len() > PREEMPT_HISTORY_PRUNE_THRESHOLD {
                Self::prune_preempt_history(&mut inner, now);
            }
            preempted_event = Some(PreemptEvent {
                user_prefix: user.prefix().to_owned(),
                port,
                old_ip,
                new_ip: client_ip,
                cross_ip_flap_alert,
            });
            // Keep `user_listeners` count unchanged when replacing same user's own port.
            inner.port_owner.insert(
                port,
                PortOwner {
                    session_id,
                    user: user.clone(),
                    client_ip,
                    preempt_tx,
                },
            );
        } else {
            let current = inner.user_listeners.get(user).copied().unwrap_or(0);
            if current >= acl.max_listeners {
                return BindResult {
                    code: BindCode::Limit,
                    port,
                    msg: "listener limit reached".to_owned(),
                    bind_host: None,
                    guard: None,
                    preempted: None,
                };
            }
            inner.port_owner.insert(
                port,
                PortOwner {
                    session_id,
                    user: user.clone(),
                    client_ip,
                    preempt_tx,
                },
            );
            *inner.user_listeners.entry(user.clone()).or_insert(0) += 1;
        }

        // Release mutex before signaling the preempted session (level-triggered).
        drop(inner);
        if let Some(tx) = preempt_tx_to_fire {
            let _ = tx.send(true);
        }

        BindResult {
            code: BindCode::Ok,
            port,
            msg: String::new(),
            bind_host: Some(acl.bind_host),
            guard: Some(PortGuard {
                registry: self.clone(),
                session_id,
                port,
                released: false,
            }),
            preempted: preempted_event,
        }
    }

    /// Releases `port` only if it is currently owned by `session_id`.
    pub fn release(&self, session_id: u64, port: u16) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_preempt_history(&mut inner, Instant::now());
        let is_owner = inner
            .port_owner
            .get(&port)
            .is_some_and(|o| o.session_id == session_id);
        if !is_owner {
            return false;
        }
        if let Some(removed) = inner.port_owner.remove(&port) {
            Self::dec_user_listener(&mut inner.user_listeners, &removed.user);
            return true;
        }
        false
    }

    /// Releases every port currently owned by `session_id`. Returns count released.
    pub fn release_session(&self, session_id: u64) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_preempt_history(&mut inner, Instant::now());
        let ports: Vec<u16> = inner
            .port_owner
            .iter()
            .filter_map(|(&p, o)| (o.session_id == session_id).then_some(p))
            .collect();
        let mut released = 0usize;
        for port in ports {
            if let Some(removed) = inner.port_owner.remove(&port) {
                Self::dec_user_listener(&mut inner.user_listeners, &removed.user);
                released += 1;
            }
        }
        released
    }

    fn prune_preempt_history(inner: &mut RegistryInner, now: Instant) {
        let retention = inner.preempt_alert_window.max(inner.preempt_cooldown);
        inner
            .preempt_history
            .retain(|_, hist| now.saturating_duration_since(hist.last_at) <= retention);
    }

    #[cfg(test)]
    fn preempt_history_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .preempt_history
            .len()
    }

    fn dec_user_listener(map: &mut HashMap<UserHash, usize>, user: &UserHash) {
        let remove = match map.get_mut(user) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => true,
            None => false,
        };
        if remove {
            map.remove(user);
        }
    }

    /// Returns `true` if `port` is currently reserved by any session.
    pub fn is_port_bound(&self, port: u16) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.port_owner.contains_key(&port)
    }

    /// Returns total number of bound ports across all users.
    pub fn active_ports(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.port_owner.len()
    }

    /// Returns number of bound ports held by `user`.
    pub fn user_listener_count(&self, user: &UserHash) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.user_listeners.get(user).copied().unwrap_or(0)
    }
}

impl Default for PortRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII ownership guard for a bound reverse port.
///
/// Dropping this guard releases ownership iff the port is still held by the same
/// `session_id` (making it completely safe under `same_user_preempt`).
pub struct PortGuard {
    registry: PortRegistry,
    session_id: u64,
    port: u16,
    released: bool,
}

impl PortGuard {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Explicitly releases ownership early (idempotent).
    pub fn release(&mut self) -> bool {
        if self.released {
            return false;
        }
        self.released = true;
        self.registry.release(self.session_id, self.port)
    }
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preempt_history_prunes_expired_entries_on_release() {
        let registry =
            PortRegistry::with_preempt_policy(Duration::from_millis(50), Duration::from_millis(10));
        let user = UserHash::from_password("rev-user");
        registry.set_user_acl(
            user.clone(),
            ReverseUserAcl {
                bind_host: "127.0.0.1".to_owned(),
                max_listeners: 4,
                allow_ports: vec![PortRange { min: 20000, max: 20010 }],
                same_user_preempt: true,
            },
        );

        let now = Instant::now();
        let r1 = registry.try_bind_at(&user, 1, 20001, None, None, now);
        assert_eq!(r1.code, BindCode::Ok);
        let r2 = registry.try_bind_at(&user, 2, 20001, None, None, now);
        assert_eq!(r2.code, BindCode::Ok);
        assert_eq!(registry.preempt_history_len(), 1);

        // Immediately releasing should keep recent entry within retention window.
        assert!(registry.release(2, 20001));
        assert_eq!(registry.preempt_history_len(), 1);

        // After retention elapses, replace_all_acls prunes expired history.
        std::thread::sleep(Duration::from_millis(70));
        let _ = registry.replace_all_acls(Vec::new());
        assert_eq!(registry.preempt_history_len(), 0);
    }
}
