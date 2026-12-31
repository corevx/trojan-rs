use std::collections::{HashMap, HashSet, VecDeque};
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::frame::{
    CMD_FIN, CMD_NOP, CMD_PSH, CMD_SYN, CMD_UPD, CMD_UPD_SIZE, FrameHeader, UpdPayload,
};
use crate::{Config, HEADER_SIZE, INITIAL_PEER_WINDOW, Role, SmuxError, Version};

const HIGH_WATER_MARK: usize = 256 * 1024;
const SHRINK_TARGET_CAPACITY: usize = 64 * 1024;
const READ_BUFFER_INITIAL: usize = 64 * 1024;
const CTRL_QUEUE_CAPACITY: usize = 512;
const CLOSED_SID_WINDOW_CAP: usize = 8192;
/// SID span corresponding to `CLOSED_SID_WINDOW_CAP` same-parity stream IDs (step 2).
const CLOSED_SID_WINDOW_SPAN: u32 = (CLOSED_SID_WINDOW_CAP as u32) * 2;
const DEFAULT_V1_STREAM_STALL_TIMEOUT: Duration = Duration::from_secs(10);
const SEND_BATCH_MAX: usize = 16;
const MAX_READ_FRAMES_PER_POLL: usize = 64;
const MAX_WRITE_FRAMES_PER_POLL: usize = 32;

/// Generates a randomized payload cap in `[min, max]`, or `max_frame_size` if disabled.
fn draw_frame_size(cfg: &Config, rng: Option<&mut ChaCha20Rng>) -> usize {
    if cfg.shaping.frame_randomization_enabled()
        && let Some(r) = rng
    {
        r.random_range(cfg.shaping.frame_min..=cfg.shaping.frame_max)
    } else {
        cfg.max_frame_size
    }
}

/// Computes `interval * (1 ± jitter)` clamped to at least 1 nanosecond.
#[allow(dead_code)]
pub(crate) fn jitter_interval(interval: Duration, jitter: f64, rng: &mut ChaCha20Rng) -> Duration {
    if jitter <= 0.0 {
        return interval;
    }
    let delta: f64 = 2.0 * rng.random::<f64>() - 1.0; // [-1.0, 1.0)
    let scaled = interval.as_secs_f64() * (1.0 + jitter * delta);
    if scaled <= 0.0 || !scaled.is_finite() {
        Duration::from_nanos(1)
    } else {
        Duration::from_secs_f64(scaled)
    }
}

struct ClearFlagOnDrop<'a>(&'a AtomicBool);

impl Drop for ClearFlagOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Upper bound for dynamic smux v2 per-stream receive window autotuning (4 MiB).
const MAX_AUTOTUNE_WINDOW: usize = 4 * 1024 * 1024;
/// Minimum configured `max_stream_buffer` required to enable v2 window autotuning.
const AUTOTUNE_MIN_BASE: usize = 64 * 1024;
/// If consecutive `cmdUPD` triggers arrive within this window, the stream is hot.
const AUTOTUNE_INTERVAL: Duration = Duration::from_millis(25);

struct StreamRxState {
    bufs: VecDeque<Bytes>,
    buffered_bytes: usize,
    total_received: u64,
    total_read: u64,
    max_advertised_end: u64,
    current_window: usize,
    last_upd_at: Option<Instant>,
    remote_fin: bool,
    local_dropped: bool,
    stalled_reset: bool,
    read_waker: Option<Waker>,
    drain_notify: Arc<Notify>,
    num_read: u32,
    incr: u32,
}

impl StreamRxState {
    fn new() -> Self {
        Self {
            bufs: VecDeque::new(),
            buffered_bytes: 0,
            total_received: 0,
            total_read: 0,
            max_advertised_end: INITIAL_PEER_WINDOW as u64,
            current_window: 0,
            last_upd_at: None,
            remote_fin: false,
            local_dropped: false,
            stalled_reset: false,
            read_waker: None,
            drain_notify: Arc::new(Notify::new()),
            num_read: 0,
            incr: 0,
        }
    }
}

struct StreamTxState {
    num_written: u32,
    peer_consumed: u32,
    peer_window: u32,
    write_closed: bool,
    fin_enqueued: bool,
    queued_seq: u64,
    flushed_seq: u64,
    fin_seq: Option<u64>,
    write_waker: Option<Waker>,
    flush_waker: Option<Waker>,
    shutdown_waker: Option<Waker>,
}

impl StreamTxState {
    fn new() -> Self {
        Self {
            num_written: 0,
            peer_consumed: 0,
            peer_window: INITIAL_PEER_WINDOW as u32,
            write_closed: false,
            fin_enqueued: false,
            queued_seq: 0,
            flushed_seq: 0,
            fin_seq: None,
            write_waker: None,
            flush_waker: None,
            shutdown_waker: None,
        }
    }
}

struct StreamEntry {
    sid: u32,
    rx: Mutex<StreamRxState>,
    tx: Mutex<StreamTxState>,
    half_close_rx_done: AtomicBool,
    half_close_tx_done: AtomicBool,
    read_half_dropped: AtomicBool,
    write_half_dropped: AtomicBool,
}

impl StreamEntry {
    fn new(sid: u32) -> Self {
        Self {
            sid,
            rx: Mutex::new(StreamRxState::new()),
            tx: Mutex::new(StreamTxState::new()),
            half_close_rx_done: AtomicBool::new(false),
            half_close_tx_done: AtomicBool::new(false),
            read_half_dropped: AtomicBool::new(false),
            write_half_dropped: AtomicBool::new(false),
        }
    }
}

enum EncodedFrame {
    /// Stack-encoded control or window-update frame (8B or 16B, zero heap allocation).
    Inline {
        buf: [u8; HEADER_SIZE + CMD_UPD_SIZE],
        pos: usize,
        len: usize,
    },
    /// Pre-encoded `[8B hdr | payload]` data frame (zero-copy direct write).
    Heap(Bytes),
}

impl EncodedFrame {
    fn from_header(hdr: FrameHeader) -> Self {
        let mut buf = [0u8; HEADER_SIZE + CMD_UPD_SIZE];
        let enc = hdr.encode();
        if let Some(dst) = buf.get_mut(..HEADER_SIZE) {
            dst.copy_from_slice(&enc);
        }
        Self::Inline {
            buf,
            pos: 0,
            len: HEADER_SIZE,
        }
    }

    fn from_upd(hdr: FrameHeader, upd: UpdPayload) -> Self {
        let mut buf = [0u8; HEADER_SIZE + CMD_UPD_SIZE];
        let enc = hdr.encode();
        let upd_enc = upd.encode();
        if let Some(dst) = buf.get_mut(..HEADER_SIZE) {
            dst.copy_from_slice(&enc);
        }
        if let Some(dst) = buf.get_mut(HEADER_SIZE..HEADER_SIZE + CMD_UPD_SIZE) {
            dst.copy_from_slice(&upd_enc);
        }
        Self::Inline {
            buf,
            pos: 0,
            len: HEADER_SIZE + CMD_UPD_SIZE,
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { buf, pos, len } => buf.get(*pos..*len).unwrap_or(&[]),
            Self::Heap(b) => b.as_ref(),
        }
    }

    fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    fn advance(&mut self, n: usize) {
        match self {
            Self::Inline { pos, len, .. } => {
                *pos = pos.saturating_add(n).min(*len);
            }
            Self::Heap(b) => b.advance(n),
        }
    }
}

struct QueuedData {
    entry: Arc<StreamEntry>,
    seq: u64,
    frame: Bytes,
}

struct OutboundItem {
    cmd: u8,
    entry: Option<Arc<StreamEntry>>,
    seq: u64,
    frame: EncodedFrame,
}

struct SendQueueState {
    ctrl: VecDeque<(u8, u32)>,
    upd_order: VecDeque<u32>,
    upd_pending: HashMap<u32, UpdPayload>,
    data_streams: HashMap<u32, VecDeque<QueuedData>>,
    rr_order: VecDeque<u32>,
    in_rr: HashSet<u32>,
    pending_fins: HashMap<u32, (u64, Option<Arc<StreamEntry>>)>,
    data_frame_count: usize,
    /// Deduplicated per-stream waiters parked on `send_queue_capacity`.
    data_waiters: HashMap<u32, Waker>,
    io_waker: Option<Waker>,
}

impl SendQueueState {
    fn new() -> Self {
        Self {
            ctrl: VecDeque::new(),
            upd_order: VecDeque::new(),
            upd_pending: HashMap::new(),
            data_streams: HashMap::new(),
            rr_order: VecDeque::new(),
            in_rr: HashSet::new(),
            pending_fins: HashMap::new(),
            data_frame_count: 0,
            data_waiters: HashMap::new(),
            io_waker: None,
        }
    }

    fn wake_one_or_all_data_waiters(&mut self) {
        if self.data_waiters.is_empty() {
            return;
        }
        if self.data_frame_count == 0 {
            for (_, w) in self.data_waiters.drain() {
                w.wake();
            }
        } else if let Some(&sid) = self.data_waiters.keys().next()
            && let Some(w) = self.data_waiters.remove(&sid)
        {
            w.wake();
        }
    }

    fn ensure_in_rr(&mut self, sid: u32) {
        if self.in_rr.insert(sid) {
            self.rr_order.push_back(sid);
        }
    }

    fn is_empty(&self) -> bool {
        self.ctrl.is_empty()
            && self.upd_order.is_empty()
            && self.data_frame_count == 0
            && self.pending_fins.is_empty()
    }

    fn pop_next_inner(
        &mut self,
        version: Version,
        shared_count: &AtomicUsize,
    ) -> Option<OutboundItem> {
        // Priority 1: SYN / NOP control frames.
        if let Some((cmd, sid)) = self.ctrl.pop_front() {
            let hdr = FrameHeader {
                version,
                cmd,
                length: 0,
                sid,
            };
            return Some(OutboundItem {
                cmd,
                entry: None,
                seq: 0,
                frame: EncodedFrame::from_header(hdr),
            });
        }

        // Priority 2: coalesced v2 window updates (stack-encoded, zero heap allocation).
        while let Some(sid) = self.upd_order.pop_front() {
            if let Some(upd) = self.upd_pending.remove(&sid) {
                let hdr = FrameHeader {
                    version,
                    cmd: CMD_UPD,
                    length: CMD_UPD_SIZE as u16,
                    sid,
                };
                return Some(OutboundItem {
                    cmd: CMD_UPD,
                    entry: None,
                    seq: 0,
                    frame: EncodedFrame::from_upd(hdr, upd),
                });
            }
        }

        // Priority 3: round-robin data frames (cmdPSH), emitting each stream's
        // reserved cmdFIN strictly after all of its queued cmdPSH frames.
        let spins = self.rr_order.len();
        for _ in 0..spins {
            let Some(sid) = self.rr_order.pop_front() else {
                break;
            };
            self.in_rr.remove(&sid);

            let maybe_psh = self.data_streams.get_mut(&sid).and_then(VecDeque::pop_front);
            if let Some(item) = maybe_psh {
                self.data_frame_count = self.data_frame_count.saturating_sub(1);
                shared_count.store(self.data_frame_count, Ordering::Release);
                let more_psh = self
                    .data_streams
                    .get(&sid)
                    .is_some_and(|q| !q.is_empty());
                if !more_psh {
                    self.data_streams.remove(&sid);
                }
                if more_psh || self.pending_fins.contains_key(&sid) {
                    self.ensure_in_rr(sid);
                }
                // Wake one waiter per freed slot, or all when queue drains empty.
                self.wake_one_or_all_data_waiters();
                return Some(OutboundItem {
                    cmd: CMD_PSH,
                    entry: Some(item.entry),
                    seq: item.seq,
                    frame: EncodedFrame::Heap(item.frame),
                });
            }

            self.data_streams.remove(&sid);
            if let Some((fin_seq, entry)) = self.pending_fins.remove(&sid) {
                let hdr = FrameHeader {
                    version,
                    cmd: CMD_FIN,
                    length: 0,
                    sid,
                };
                return Some(OutboundItem {
                    cmd: CMD_FIN,
                    entry,
                    seq: fin_seq,
                    frame: EncodedFrame::from_header(hdr),
                });
            }
        }

        None
    }

    /// Pops up to `max_items` outbound frames under a single lock acquisition.
    /// If no items are available, registers `waker` atomically under the same lock
    /// so no wakeup can be lost (zero `Box::pin(Notify)` allocation).
    /// Returns `true` if the queue is empty after draining.
    fn pop_batch(
        &mut self,
        version: Version,
        shared_count: &AtomicUsize,
        out: &mut VecDeque<OutboundItem>,
        max_items: usize,
        waker: &Waker,
    ) -> bool {
        for _ in 0..max_items {
            let Some(item) = self.pop_next_inner(version, shared_count) else {
                break;
            };
            out.push_back(item);
        }
        let empty = self.is_empty();
        if empty {
            self.io_waker = Some(waker.clone());
        } else {
            self.io_waker = None;
        }
        empty
    }

    fn wake_all(&mut self) {
        if let Some(w) = self.io_waker.take() {
            w.wake();
        }
        for (_, w) in self.data_waiters.drain() {
            w.wake();
        }
    }
}

struct SessionStreams {
    active: HashMap<u32, Arc<StreamEntry>>,
    closed_sids: HashSet<u32>,
    closed_order: VecDeque<u32>,
    /// Highest remote SID seen so far; any SID at or below `max_remote_sid - CLOSED_SID_WINDOW_SPAN`
    /// is unconditionally rejected while allowing small out-of-order bursts from concurrent Go peers.
    max_remote_sid: u32,
}

impl SessionStreams {
    fn new() -> Self {
        Self {
            active: HashMap::new(),
            closed_sids: HashSet::new(),
            closed_order: VecDeque::new(),
            max_remote_sid: 0,
        }
    }

    fn is_sid_replayed(&self, sid: u32) -> bool {
        let floor = self.max_remote_sid.saturating_sub(CLOSED_SID_WINDOW_SPAN);
        sid <= floor || self.active.contains_key(&sid) || self.closed_sids.contains(&sid)
    }

    fn mark_closed(&mut self, sid: u32) {
        if self.closed_sids.insert(sid) {
            self.closed_order.push_back(sid);
            if self.closed_order.len() > CLOSED_SID_WINDOW_CAP
                && let Some(old) = self.closed_order.pop_front()
            {
                self.closed_sids.remove(&old);
            }
        }
    }
}

struct SessionInner {
    role: Role,
    config: Config,
    next_sid: AtomicU32,
    go_away: AtomicBool,
    session_active: AtomicBool,
    session_buffered: AtomicU32,
    rx_stream_stalled: AtomicBool,
    v1_stream_stall_timeout: Duration,
    bucket_notify: Arc<Notify>,

    streams: Mutex<SessionStreams>,
    send_queue: Mutex<SendQueueState>,
    data_frame_count: AtomicUsize,
    ctrl_space_notify: Notify,

    closed: AtomicBool,
    error: Mutex<Option<String>>,
    shutdown_tx: watch::Sender<bool>,
}

impl SessionInner {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn get_error(&self) -> SmuxError {
        if let Ok(guard) = self.error.lock()
            && let Some(msg) = guard.as_deref()
        {
            return SmuxError::InvalidProtocol(msg.to_string());
        }
        SmuxError::SessionClosed
    }

    fn fail_with(&self, err_msg: String) {
        if let Ok(mut guard) = self.error.lock()
            && guard.is_none()
        {
            *guard = Some(err_msg);
        }
        self.begin_shutdown();
    }

    fn begin_shutdown(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.shutdown_tx.send(true);
        }
        self.ctrl_space_notify.notify_waiters();
        self.bucket_notify.notify_waiters();

        if let Ok(mut sq) = self.send_queue.lock() {
            sq.wake_all();
        }

        let entries: Vec<Arc<StreamEntry>> = self
            .streams
            .lock()
            .map(|g| g.active.values().cloned().collect())
            .unwrap_or_default();
        for entry in entries {
            if let Ok(mut rx) = entry.rx.lock() {
                rx.drain_notify.notify_waiters();
                if let Some(w) = rx.read_waker.take() {
                    w.wake();
                }
            }
            if let Ok(mut tx) = entry.tx.lock() {
                if let Some(w) = tx.write_waker.take() {
                    w.wake();
                }
                if let Some(w) = tx.flush_waker.take() {
                    w.wake();
                }
                if let Some(w) = tx.shutdown_waker.take() {
                    w.wake();
                }
            }
        }
    }

    fn add_session_tokens(&self, n: usize) {
        let n_u32 = u32::try_from(n).unwrap_or(u32::MAX);
        let mut cur = self.session_buffered.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(n_u32);
            match self.session_buffered.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn return_session_tokens(&self, n: usize) {
        if n == 0 {
            return;
        }
        let n_u32 = u32::try_from(n).unwrap_or(u32::MAX);
        let mut cur = self.session_buffered.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(n_u32);
            match self.session_buffered.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.bucket_notify.notify_waiters();
    }

    /// Detaches the stream from the active map and records its SID as closed,
    /// WITHOUT discarding unread `rx.bufs` so the live `Stream` can finish
    /// delivering buffered data before observing EOF.
    fn detach_stream(&self, sid: u32) -> Option<Arc<StreamEntry>> {
        self.streams.lock().ok().and_then(|mut g| {
            let entry = g.active.remove(&sid);
            if entry.is_some() {
                g.mark_closed(sid);
            }
            entry
        })
    }

    fn remove_stream(&self, sid: u32) {
        if let Some(entry) = self.detach_stream(sid) {
            let drained = if let Ok(mut rx) = entry.rx.lock() {
                let bytes = rx.buffered_bytes;
                rx.bufs.clear();
                rx.buffered_bytes = 0;
                rx.drain_notify.notify_waiters();
                bytes
            } else {
                0
            };
            self.return_session_tokens(drained);
        }
    }

    fn queue_upd(&self, sid: u32, consumed: u32, window: u32) {
        if self.config.version != Version::V2 || self.is_closed() {
            return;
        }
        let waker = if let Ok(mut sq) = self.send_queue.lock() {
            if !sq.upd_pending.contains_key(&sid) {
                sq.upd_order.push_back(sid);
            }
            sq.upd_pending.insert(sid, UpdPayload { consumed, window });
            sq.io_waker.take()
        } else {
            None
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn enqueue_fin(&self, entry: &Arc<StreamEntry>) -> Option<u64> {
        let mut tx = entry.tx.lock().ok()?;
        if tx.fin_enqueued {
            return tx.fin_seq;
        }
        tx.write_closed = true;
        tx.fin_enqueued = true;
        tx.queued_seq = tx.queued_seq.wrapping_add(1);
        let fin_seq = tx.queued_seq;
        tx.fin_seq = Some(fin_seq);
        if let Some(w) = tx.write_waker.take() {
            w.wake();
        }
        drop(tx);

        let waker = if let Ok(mut sq) = self.send_queue.lock() {
            sq.pending_fins
                .insert(entry.sid, (fin_seq, Some(Arc::clone(entry))));
            sq.ensure_in_rr(entry.sid);
            sq.io_waker.take()
        } else {
            None
        };
        if let Some(w) = waker {
            w.wake();
        }
        entry.half_close_tx_done.store(true, Ordering::Release);
        if entry.half_close_rx_done.load(Ordering::Acquire) {
            let _ = self.detach_stream(entry.sid);
        }
        Some(fin_seq)
    }

    fn enqueue_reject_fin(&self, sid: u32) -> bool {
        let max_pending = self.config.max_streams.saturating_mul(2).clamp(32, 4096);
        let (accepted, waker) = if let Ok(mut sq) = self.send_queue.lock() {
            if sq.pending_fins.contains_key(&sid) {
                (true, sq.io_waker.take())
            } else if sq.pending_fins.len() >= max_pending {
                (false, None)
            } else {
                sq.pending_fins.insert(sid, (0, None));
                sq.ensure_in_rr(sid);
                (true, sq.io_waker.take())
            }
        } else {
            (false, None)
        };
        if let Some(w) = waker {
            w.wake();
        }
        accepted
    }

    fn try_enqueue_ctrl(&self, cmd: u8, sid: u32) -> bool {
        let (accepted, waker) = if let Ok(mut sq) = self.send_queue.lock() {
            if sq.ctrl.len() >= CTRL_QUEUE_CAPACITY {
                (false, None)
            } else {
                sq.ctrl.push_back((cmd, sid));
                (true, sq.io_waker.take())
            }
        } else {
            (false, None)
        };
        if let Some(w) = waker {
            w.wake();
        }
        accepted
    }

    async fn enqueue_ctrl_reliable(&self, cmd: u8, sid: u32) -> Result<(), SmuxError> {
        loop {
            if self.is_closed() {
                return Err(self.get_error());
            }
            let notified = self.ctrl_space_notify.notified();
            tokio::pin!(notified);
            // Register BEFORE checking queue capacity to prevent lost wakeups.
            notified.as_mut().enable();
            if self.try_enqueue_ctrl(cmd, sid) {
                return Ok(());
            }
            notified.await;
        }
    }

    fn get_stream(&self, sid: u32) -> Option<Arc<StreamEntry>> {
        self.streams
            .lock()
            .ok()
            .and_then(|g| g.active.get(&sid).cloned())
    }
}

/// Drops the session shutdown signal when the user drops the `Session` handle.
struct SessionGuard(Arc<SessionInner>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.begin_shutdown();
    }
}

/// A multiplexed smux session supporting v1 and v2 with `frameshape`.
///
/// Dropping `Session` signals all background tasks (`io_loop`,
/// `keepalive_loop`) to terminate immediately so no Tokio tasks leak.
pub struct Session {
    guard: SessionGuard,
    accept_rx: AsyncMutex<mpsc::Receiver<Arc<StreamEntry>>>,
    shutdown_rx: watch::Receiver<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Session {
    /// Creates a new client-role smux session (allocates odd stream IDs).
    pub fn client<S>(stream: S, config: Config) -> Result<Self, SmuxError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(stream, Role::Client, config)
    }

    /// Creates a new server-role smux session (allocates even stream IDs).
    pub fn server<S>(stream: S, config: Config) -> Result<Self, SmuxError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(stream, Role::Server, config)
    }

    /// Creates a new smux session with the given [`Role`] and validated [`Config`].
    pub fn new<S>(stream: S, role: Role, config: Config) -> Result<Self, SmuxError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        config.validate()?;
        let initial_sid = match role {
            Role::Client => 1,
            Role::Server => 2,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (accept_tx, accept_rx) = mpsc::channel(config.max_streams);

        let inner = Arc::new(SessionInner {
            role,
            config: config.clone(),
            next_sid: AtomicU32::new(initial_sid),
            go_away: AtomicBool::new(false),
            session_active: AtomicBool::new(false),
            session_buffered: AtomicU32::new(0),
            rx_stream_stalled: AtomicBool::new(false),
            v1_stream_stall_timeout: DEFAULT_V1_STREAM_STALL_TIMEOUT,
            bucket_notify: Arc::new(Notify::new()),
            streams: Mutex::new(SessionStreams::new()),
            send_queue: Mutex::new(SendQueueState::new()),
            data_frame_count: AtomicUsize::new(0),
            ctrl_space_notify: Notify::new(),
            closed: AtomicBool::new(false),
            error: Mutex::new(None),
            shutdown_tx,
        });

        let mut tasks = Vec::with_capacity(2);
        tasks.push(tokio::spawn(io_loop(
            stream,
            Arc::clone(&inner),
            accept_tx,
            shutdown_rx.clone(),
        )));
        if !config.keepalive_disabled {
            tasks.push(tokio::spawn(keepalive_loop(
                Arc::clone(&inner),
                shutdown_rx.clone(),
            )));
        }

        Ok(Self {
            guard: SessionGuard(inner),
            accept_rx: AsyncMutex::new(accept_rx),
            shutdown_rx,
            tasks: Mutex::new(tasks),
        })
    }

    #[must_use]
    pub fn role(&self) -> Role {
        self.guard.0.role
    }

    #[must_use]
    pub fn version(&self) -> Version {
        self.guard.0.config.version
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.guard.0.is_closed()
    }

    #[must_use]
    pub fn num_streams(&self) -> usize {
        self.guard
            .0
            .streams
            .lock()
            .map(|g| g.active.len())
            .unwrap_or(0)
    }

    /// Opens a new outgoing stream, assigning the next role-appropriate odd/even SID.
    pub async fn open_stream(&self) -> Result<Stream, SmuxError> {
        let inner = &self.guard.0;
        if inner.is_closed() {
            return Err(inner.get_error());
        }
        if inner.go_away.load(Ordering::Acquire) {
            return Err(SmuxError::GoAway);
        }

        let (sid, entry) = {
            let mut streams = inner
                .streams
                .lock()
                .map_err(|_| SmuxError::SessionClosed)?;
            if streams.active.len() >= inner.config.max_streams {
                return Err(SmuxError::MaxStreamsReached(inner.config.max_streams));
            }
            let sid = allocate_sid(inner)?;
            let entry = Arc::new(StreamEntry::new(sid));
            if let Ok(mut rx) = entry.rx.lock()
                && rx.current_window == 0
            {
                rx.current_window = inner.config.max_stream_buffer;
            }
            // Register before sending SYN so an immediate reply is never dropped.
            streams.active.insert(sid, Arc::clone(&entry));
            (sid, entry)
        };

        if let Err(err) = inner.enqueue_ctrl_reliable(CMD_SYN, sid).await {
            inner.remove_stream(sid);
            return Err(err);
        }

        // In v2, advertise a non-default receive buffer immediately.
        if inner.config.version == Version::V2
            && inner.config.max_stream_buffer != INITIAL_PEER_WINDOW
        {
            let window = u32::try_from(inner.config.max_stream_buffer)
                .unwrap_or(INITIAL_PEER_WINDOW as u32);
            if let Ok(mut rx) = entry.rx.lock() {
                rx.max_advertised_end = rx.max_advertised_end.max(u64::from(window));
            }
            inner.queue_upd(sid, 0, window);
        }

        Ok(Stream::new(Arc::clone(inner), entry))
    }

    /// Waits for the next peer-initiated stream.
    pub async fn accept_stream(&self) -> Result<Stream, SmuxError> {
        let inner = &self.guard.0;
        if inner.is_closed() {
            return Err(inner.get_error());
        }
        let mut rx = self.accept_rx.lock().await;
        let mut shutdown_rx = self.shutdown_rx.clone();
        if inner.is_closed() || *shutdown_rx.borrow() {
            return Err(inner.get_error());
        }

        tokio::select! {
            maybe_entry = rx.recv() => match maybe_entry {
                Some(entry) => Ok(Stream::new(Arc::clone(inner), entry)),
                None => Err(inner.get_error()),
            },
            _ = shutdown_rx.changed() => Err(inner.get_error()),
        }
    }

    /// Gracefully closes the session and awaits completion of background tasks.
    pub async fn close(&self) {
        self.guard.0.begin_shutdown();
        let handles: Vec<JoinHandle<()>> = self
            .tasks
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default();
        for h in handles {
            let _ = h.await;
        }
    }
}

fn allocate_sid(inner: &SessionInner) -> Result<u32, SmuxError> {
    let mut cur = inner.next_sid.load(Ordering::Relaxed);
    loop {
        if cur == 0 || !inner.role.is_valid_local_sid(cur) {
            inner.go_away.store(true, Ordering::Release);
            return Err(SmuxError::GoAway);
        }
        let next = cur.checked_add(2).unwrap_or(0);
        match inner
            .next_sid
            .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
        {
            Ok(_) => return Ok(cur),
            Err(actual) => cur = actual,
        }
    }
}

/// Lock-free read half of a multiplexed [`Stream`] (uses `entry.rx` directly,
/// bypassing `tokio::io::split`'s `BiLock`).
pub struct StreamReadHalf {
    inner: Arc<SessionInner>,
    entry: Arc<StreamEntry>,
}

impl StreamReadHalf {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.entry.sid
    }

    #[must_use]
    pub fn version(&self) -> Version {
        self.inner.config.version
    }
}

impl Drop for StreamReadHalf {
    fn drop(&mut self) {
        let drained = if let Ok(mut rx) = self.entry.rx.lock() {
            rx.local_dropped = true;
            let bytes = rx.buffered_bytes;
            rx.bufs.clear();
            rx.buffered_bytes = 0;
            rx.drain_notify.notify_waiters();
            bytes
        } else {
            0
        };
        self.inner.return_session_tokens(drained);
        self.entry.read_half_dropped.store(true, Ordering::Release);
        if self.entry.write_half_dropped.load(Ordering::Acquire) {
            let _ = self.inner.detach_stream(self.entry.sid);
        }
    }
}

impl AsyncRead for StreamReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut consumed = 0usize;
        let mut send_upd: Option<(u32, u32)> = None;
        let mut remote_fin = false;

        {
            let Ok(mut rx) = self.entry.rx.lock() else {
                return Poll::Ready(Err(io::Error::other("smux stream lock poisoned")));
            };

            if rx.stalled_reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "smux v1 stream receive buffer stalled and reset",
                )));
            }

            while buf.remaining() > 0 {
                let (take, front_empty) = {
                    let Some(front) = rx.bufs.front_mut() else {
                        break;
                    };
                    let take = front.len().min(buf.remaining());
                    if let Some(slice) = front.get(..take) {
                        buf.put_slice(slice);
                    }
                    front.advance(take);
                    (take, front.is_empty())
                };
                rx.buffered_bytes = rx.buffered_bytes.saturating_sub(take);
                consumed = consumed.saturating_add(take);
                if front_empty {
                    rx.bufs.pop_front();
                }
            }

            if consumed > 0 {
                rx.drain_notify.notify_waiters();
                if self.inner.config.version == Version::V2 {
                    let base = self.inner.config.max_stream_buffer;
                    if rx.current_window == 0 {
                        rx.current_window = base;
                    }
                    let first_read = rx.total_read == 0;
                    rx.total_read = rx.total_read.saturating_add(consumed as u64);
                    rx.num_read = rx.total_read as u32;
                    let c_u32 = u32::try_from(consumed).unwrap_or(u32::MAX);
                    rx.incr = rx.incr.saturating_add(c_u32);
                    // Send cmdUPD at 1/4 window drained so the sender receives credit
                    // while data is still in flight (avoids stop-and-wait bubbles).
                    let threshold = u32::try_from((rx.current_window / 4).max(1)).unwrap_or(1);
                    if rx.incr >= threshold || first_read {
                        let now = Instant::now();
                        let hot_by_rate = rx
                            .last_upd_at
                            .is_some_and(|prev| now.saturating_duration_since(prev) <= AUTOTUNE_INTERVAL);
                        let hot_by_backlog = rx.buffered_bytes >= rx.current_window / 4;
                        if !first_read && (hot_by_rate || hot_by_backlog) && base >= AUTOTUNE_MIN_BASE
                        {
                            let sess_cap = self.inner.config.max_receive_buffer;
                            let autotune_cap =
                                base.max((sess_cap / 2).min(MAX_AUTOTUNE_WINDOW));
                            let sess_used =
                                self.inner.session_buffered.load(Ordering::Acquire) as usize;
                            if rx.current_window < autotune_cap && sess_used < sess_cap / 2 {
                                rx.current_window =
                                    rx.current_window.saturating_mul(2).min(autotune_cap);
                            }
                        } else if !first_read
                            && !hot_by_rate
                            && !hot_by_backlog
                            && rx.current_window > base
                        {
                            rx.current_window = (rx.current_window / 2).max(base);
                        }
                        rx.last_upd_at = Some(now);
                        rx.incr = 0;
                        // Keep the advertised right edge monotonic when shrinking `current_window`.
                        let min_window = rx.max_advertised_end.saturating_sub(rx.total_read);
                        let min_window_u32 = u32::try_from(min_window).unwrap_or(u32::MAX);
                        let window = u32::try_from(rx.current_window)
                            .unwrap_or(INITIAL_PEER_WINDOW as u32)
                            .max(min_window_u32);
                        let end = rx.total_read.saturating_add(u64::from(window));
                        rx.max_advertised_end = rx.max_advertised_end.max(end);
                        send_upd = Some((rx.num_read, window));
                    }
                }
            } else {
                remote_fin = rx.remote_fin;
                if !remote_fin && !self.inner.is_closed() {
                    rx.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
        }

        if consumed > 0 {
            self.inner.return_session_tokens(consumed);
            if let Some((num_read, window)) = send_upd {
                self.inner.queue_upd(self.entry.sid, num_read, window);
            }
            return Poll::Ready(Ok(()));
        }

        if remote_fin {
            return Poll::Ready(Ok(()));
        }

        let err = self.inner.get_error();
        if matches!(err, SmuxError::SessionClosed) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(err.into()))
        }
    }
}

/// Lock-free write half of a multiplexed [`Stream`] (uses `entry.tx` directly,
/// bypassing `tokio::io::split`'s `BiLock`).
pub struct StreamWriteHalf {
    inner: Arc<SessionInner>,
    entry: Arc<StreamEntry>,
    rng: Option<ChaCha20Rng>,
}

impl StreamWriteHalf {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.entry.sid
    }

    #[must_use]
    pub fn version(&self) -> Version {
        self.inner.config.version
    }
}

impl Drop for StreamWriteHalf {
    fn drop(&mut self) {
        if let Ok(mut sq) = self.inner.send_queue.lock() {
            sq.data_waiters.remove(&self.entry.sid);
        }
        let _ = self.inner.enqueue_fin(&self.entry);
        self.entry
            .write_half_dropped
            .store(true, Ordering::Release);
        if self.entry.read_half_dropped.load(Ordering::Acquire) {
            let _ = self.inner.detach_stream(self.entry.sid);
        }
    }
}

impl AsyncWrite for StreamWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.inner.is_closed() {
            return Poll::Ready(Err(this.inner.get_error().into()));
        }

        // Fast-path backpressure check before allocating frame memory.
        if this.inner.data_frame_count.load(Ordering::Acquire)
            >= this.inner.config.send_queue_capacity
        {
            let Ok(mut sq) = this.inner.send_queue.lock() else {
                return Poll::Ready(Err(io::Error::other("smux send queue lock poisoned")));
            };
            if sq.data_frame_count >= this.inner.config.send_queue_capacity {
                sq.data_waiters.insert(this.entry.sid, cx.waker().clone());
                return Poll::Pending;
            }
        }

        // Check stream write state & v2 sliding window.
        let win_cap = {
            let Ok(mut tx) = this.entry.tx.lock() else {
                return Poll::Ready(Err(io::Error::other("smux stream lock poisoned")));
            };
            if tx.write_closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "smux stream write half is closed",
                )));
            }
            if this.inner.config.version == Version::V2 {
                let inflight = tx.num_written.wrapping_sub(tx.peer_consumed) as i32;
                if inflight < 0 {
                    return Poll::Ready(Err(SmuxError::ConsumedMoreThanSent.into()));
                }
                let win = (tx.peer_window as i32).wrapping_sub(inflight);
                if win <= 0 {
                    tx.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                usize::try_from(win).unwrap_or(0)
            } else {
                usize::MAX
            }
        };

        // Draw randomized frame size and pre-encode `[8B hdr | payload]` OUTSIDE
        // the global `send_queue` mutex so concurrent writers never contend on memcpy.
        let frame_cap = draw_frame_size(&this.inner.config, this.rng.as_mut());
        let take = buf
            .len()
            .min(win_cap)
            .min(frame_cap)
            .min(usize::from(u16::MAX));
        let Some(slice) = buf.get(..take) else {
            return Poll::Ready(Ok(0));
        };
        let hdr = FrameHeader {
            version: this.inner.config.version,
            cmd: CMD_PSH,
            length: take as u16,
            sid: this.entry.sid,
        };
        let mut frame_buf = BytesMut::with_capacity(HEADER_SIZE + take);
        frame_buf.extend_from_slice(&hdr.encode());
        frame_buf.extend_from_slice(slice);
        let frame = frame_buf.freeze();

        // Enqueue pre-encoded frame under minimal mutex hold.
        let io_waker = {
            let Ok(mut sq) = this.inner.send_queue.lock() else {
                return Poll::Ready(Err(io::Error::other("smux send queue lock poisoned")));
            };
            if sq.data_frame_count >= this.inner.config.send_queue_capacity {
                sq.data_waiters.insert(this.entry.sid, cx.waker().clone());
                return Poll::Pending;
            }
            sq.data_waiters.remove(&this.entry.sid);

            let seq = {
                let Ok(mut tx) = this.entry.tx.lock() else {
                    return Poll::Ready(Err(io::Error::other("smux stream lock poisoned")));
                };
                if tx.write_closed {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux stream write half is closed",
                    )));
                }
                if this.inner.config.version == Version::V2 {
                    let inflight = tx.num_written.wrapping_sub(tx.peer_consumed) as i32;
                    if inflight < 0 {
                        return Poll::Ready(Err(SmuxError::ConsumedMoreThanSent.into()));
                    }
                    let win = (tx.peer_window as i32).wrapping_sub(inflight);
                    if win <= 0 {
                        tx.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    if take > usize::try_from(win).unwrap_or(0) {
                        // Window shrank between check and enqueue, but win > 0: self-wake
                        // so the next poll shrinks `take` to `win` instead of deadlocking.
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                tx.queued_seq = tx.queued_seq.wrapping_add(1);
                tx.num_written = tx
                    .num_written
                    .wrapping_add(u32::try_from(take).unwrap_or(u32::MAX));
                tx.queued_seq
            };

            let q = sq.data_streams.entry(this.entry.sid).or_default();
            q.push_back(QueuedData {
                entry: Arc::clone(&this.entry),
                seq,
                frame,
            });
            sq.data_frame_count = sq.data_frame_count.saturating_add(1);
            this.inner
                .data_frame_count
                .store(sq.data_frame_count, Ordering::Release);
            sq.ensure_in_rr(this.entry.sid);
            sq.io_waker.take()
        };

        if let Some(w) = io_waker {
            w.wake();
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.inner.is_closed() {
            return Poll::Ready(Err(self.inner.get_error().into()));
        }
        let Ok(mut tx) = self.entry.tx.lock() else {
            return Poll::Ready(Err(io::Error::other("smux stream lock poisoned")));
        };
        if tx.flushed_seq >= tx.queued_seq {
            Poll::Ready(Ok(()))
        } else {
            tx.flush_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(fin_seq) = self.inner.enqueue_fin(&self.entry) else {
            return Poll::Ready(Err(io::Error::other("smux stream lock poisoned")));
        };
        if self.inner.is_closed() {
            return Poll::Ready(Err(self.inner.get_error().into()));
        }
        let Ok(mut tx) = self.entry.tx.lock() else {
            return Poll::Ready(Err(io::Error::other("smux stream lock poisoned")));
        };
        if tx.flushed_seq >= fin_seq {
            Poll::Ready(Ok(()))
        } else {
            tx.shutdown_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

/// A single multiplexed stream inside a [`Session`].
pub struct Stream {
    read: StreamReadHalf,
    write: StreamWriteHalf,
}

impl Stream {
    fn new(inner: Arc<SessionInner>, entry: Arc<StreamEntry>) -> Self {
        let rng = if inner.config.shaping.frame_randomization_enabled() {
            Some(ChaCha20Rng::from_os_rng())
        } else {
            None
        };
        Self {
            read: StreamReadHalf {
                inner: Arc::clone(&inner),
                entry: Arc::clone(&entry),
            },
            write: StreamWriteHalf { inner, entry, rng },
        }
    }

    #[must_use]
    pub fn id(&self) -> u32 {
        self.read.id()
    }

    #[must_use]
    pub fn version(&self) -> Version {
        self.read.version()
    }

    /// Splits the stream into independent lock-free read and write halves
    /// without `tokio::io::split`'s `BiLock`.
    #[must_use]
    pub fn into_split(self) -> (StreamReadHalf, StreamWriteHalf) {
        (self.read, self.write)
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

enum RxPark {
    None,
    Bucket,
    Stream {
        entry: Arc<StreamEntry>,
        payload: Bytes,
    },
}

enum PushResult {
    Pushed,
    Backpressure,
    WindowExceeded,
}

fn try_push_psh(inner: &SessionInner, entry: &Arc<StreamEntry>, data: &Bytes) -> PushResult {
    match entry.rx.lock() {
        Ok(mut rx) => {
            if rx.local_dropped {
                return PushResult::Pushed;
            }
            let len_u64 = data.len() as u64;
            if inner.config.version == Version::V2 {
                let next_total = rx.total_received.saturating_add(len_u64);
                if next_total > rx.max_advertised_end {
                    return PushResult::WindowExceeded;
                }
                rx.total_received = next_total;
                rx.buffered_bytes = rx.buffered_bytes.saturating_add(data.len());
                rx.bufs.push_back(data.clone());
                inner.add_session_tokens(data.len());
                if let Some(w) = rx.read_waker.take() {
                    w.wake();
                }
                return PushResult::Pushed;
            }
            if rx.buffered_bytes.saturating_add(data.len()) <= inner.config.max_stream_buffer {
                rx.total_received = rx.total_received.saturating_add(len_u64);
                rx.buffered_bytes = rx.buffered_bytes.saturating_add(data.len());
                rx.bufs.push_back(data.clone());
                inner.add_session_tokens(data.len());
                if let Some(w) = rx.read_waker.take() {
                    w.wake();
                }
                PushResult::Pushed
            } else {
                PushResult::Backpressure
            }
        }
        Err(_) => PushResult::Pushed,
    }
}

fn drop_stalled_v1_stream(inner: &SessionInner, entry: &Arc<StreamEntry>) {
    let drained = if let Ok(mut rx) = entry.rx.lock() {
        rx.stalled_reset = true;
        rx.local_dropped = true;
        let bytes = rx.buffered_bytes;
        rx.bufs.clear();
        rx.buffered_bytes = 0;
        rx.drain_notify.notify_waiters();
        if let Some(w) = rx.read_waker.take() {
            w.wake();
        }
        bytes
    } else {
        0
    };
    let _ = inner.detach_stream(entry.sid);
    inner.return_session_tokens(drained);
    let _ = inner.enqueue_reject_fin(entry.sid);
}

fn process_complete_frame(
    inner: &SessionInner,
    accept_tx: &mpsc::Sender<Arc<StreamEntry>>,
    hdr: FrameHeader,
    payload: Option<Bytes>,
) -> Result<Option<(Arc<StreamEntry>, Bytes)>, ()> {
    match hdr.cmd {
        CMD_NOP => {
            if hdr.length != 0 {
                inner.fail_with("cmdNOP must have zero length".to_string());
                return Err(());
            }
            Ok(None)
        }

        CMD_SYN => {
            if hdr.length != 0 {
                inner.fail_with("cmdSYN must have zero length".to_string());
                return Err(());
            }
            if !inner.role.is_valid_remote_sid(hdr.sid) {
                inner.fail_with(SmuxError::InvalidStreamId(hdr.sid).to_string());
                return Err(());
            }
            let syn_result = inner.streams.lock().map(|mut g| {
                if g.is_sid_replayed(hdr.sid) {
                    return Err(SmuxError::DuplicateStreamId(hdr.sid));
                }
                if hdr.sid > g.max_remote_sid {
                    g.max_remote_sid = hdr.sid;
                }
                if g.active.len() >= inner.config.max_streams {
                    g.mark_closed(hdr.sid);
                    return Ok(None);
                }
                let entry = Arc::new(StreamEntry::new(hdr.sid));
                if let Ok(mut rx) = entry.rx.lock()
                    && rx.current_window == 0
                {
                    rx.current_window = inner.config.max_stream_buffer;
                }
                g.active.insert(hdr.sid, Arc::clone(&entry));
                Ok(Some(entry))
            });

            match syn_result {
                Ok(Ok(Some(entry))) => {
                    if accept_tx.try_send(Arc::clone(&entry)).is_err() {
                        inner.remove_stream(hdr.sid);
                        if !inner.enqueue_reject_fin(hdr.sid) {
                            inner.fail_with(
                                "pending FIN queue overflow (accept backlog flood)".to_string(),
                            );
                            return Err(());
                        }
                    } else if inner.config.version == Version::V2
                        && inner.config.max_stream_buffer != INITIAL_PEER_WINDOW
                    {
                        let window = u32::try_from(inner.config.max_stream_buffer)
                            .unwrap_or(INITIAL_PEER_WINDOW as u32);
                        if let Ok(mut rx) = entry.rx.lock() {
                            rx.max_advertised_end =
                                rx.max_advertised_end.max(u64::from(window));
                        }
                        inner.queue_upd(hdr.sid, 0, window);
                    }
                    Ok(None)
                }
                Ok(Ok(None)) => {
                    if !inner.enqueue_reject_fin(hdr.sid) {
                        inner.fail_with("pending FIN queue overflow (SYN flood)".to_string());
                        return Err(());
                    }
                    Ok(None)
                }
                Ok(Err(dup_err)) => {
                    inner.fail_with(dup_err.to_string());
                    Err(())
                }
                Err(_) => {
                    inner.begin_shutdown();
                    Err(())
                }
            }
        }

        CMD_FIN => {
            if hdr.length != 0 {
                inner.fail_with("cmdFIN must have zero length".to_string());
                return Err(());
            }
            if let Some(entry) = inner.get_stream(hdr.sid) {
                if let Ok(mut rx) = entry.rx.lock() {
                    rx.remote_fin = true;
                    rx.drain_notify.notify_waiters();
                    if let Some(w) = rx.read_waker.take() {
                        w.wake();
                    }
                }
                entry.half_close_rx_done.store(true, Ordering::Release);
                if entry.half_close_tx_done.load(Ordering::Acquire) {
                    let _ = inner.detach_stream(hdr.sid);
                }
            }
            Ok(None)
        }

        CMD_PSH => {
            let Some(data) = payload else {
                return Ok(None);
            };
            if data.is_empty() {
                return Ok(None);
            }
            let Some(entry) = inner.get_stream(hdr.sid) else {
                // Closed/unknown stream: discard payload safely.
                return Ok(None);
            };
            match try_push_psh(inner, &entry, &data) {
                PushResult::Pushed => Ok(None),
                PushResult::WindowExceeded => {
                    // In smux v2, peer MUST obey our advertised cmdUPD window.
                    inner.fail_with("smux v2 receive window exceeded".to_string());
                    Err(())
                }
                PushResult::Backpressure => Ok(Some((entry, data))),
            }
        }

        CMD_UPD => {
            if inner.config.version != Version::V2 {
                inner.fail_with("cmdUPD is only valid in smux v2".to_string());
                return Err(());
            }
            let Some(data) = payload else {
                inner.fail_with("cmdUPD missing payload".to_string());
                return Err(());
            };
            let Ok(upd_raw) = <[u8; CMD_UPD_SIZE]>::try_from(data.as_ref()) else {
                inner.fail_with("cmdUPD payload must be 8 bytes".to_string());
                return Err(());
            };
            let upd = UpdPayload::decode(upd_raw);
            if upd.window > i32::MAX as u32 {
                inner.fail_with("cmdUPD window exceeds i32::MAX".to_string());
                return Err(());
            }
            if let Some(entry) = inner.get_stream(hdr.sid)
                && let Ok(mut tx) = entry.tx.lock()
            {
                let consumed_delta = upd.consumed.wrapping_sub(tx.peer_consumed) as i32;
                if consumed_delta < 0 {
                    drop(tx);
                    inner.fail_with("cmdUPD consumed rolled back".to_string());
                    return Err(());
                }
                let inflight = tx.num_written.wrapping_sub(upd.consumed) as i32;
                if inflight < 0 {
                    drop(tx);
                    inner.fail_with(SmuxError::ConsumedMoreThanSent.to_string());
                    return Err(());
                }
                tx.peer_consumed = upd.consumed;
                tx.peer_window = upd.window;
                if let Some(w) = tx.write_waker.take() {
                    w.wake();
                }
            }
            Ok(None)
        }

        other => {
            inner.fail_with(format!("unknown smux command: {other}"));
            Err(())
        }
    }
}

fn mark_pending_flushed(pending: &mut HashMap<u32, (Arc<StreamEntry>, u64)>) {
    for (_, (entry, seq)) in pending.drain() {
        if let Ok(mut tx) = entry.tx.lock() {
            if seq > tx.flushed_seq {
                tx.flushed_seq = seq;
            }
            if tx.flushed_seq >= tx.queued_seq
                && let Some(w) = tx.flush_waker.take()
            {
                w.wake();
            }
            if let Some(fin_seq) = tx.fin_seq
                && tx.flushed_seq >= fin_seq
                && let Some(w) = tx.shutdown_waker.take()
            {
                w.wake();
            }
        }
    }
}

/// Single-task lock-free duplex I/O loop driving `poll_read` and `poll_write`
/// directly on `stream` without `tokio::io::split`'s `BiLock`.
///
/// Key invariants:
/// - Batches outgoing dequeues (`SEND_BATCH_MAX`) under one mutex acquisition
///   while still encoding/writing each smux frame individually (`[8B hdr | payload]`)
///   so `frameshape` boundaries remain exact.
/// - Reads in 64 KiB chunks into a reusable `BytesMut` and dispatches `cmdPSH`
///   payloads via zero-copy `split_to(len).freeze()` (no per-frame 8B syscalls
///   and no `memset(0)`).
/// - When per-stream (256 KiB) or session receive backpressure pauses reading,
///   the write path continues draining `cmdPSH`/`cmdFIN`/`cmdUPD`/`cmdNOP`
///   unconditionally, and `rx_stream_stalled` prevents v1 keepalive false timeouts.
async fn io_loop<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    inner: Arc<SessionInner>,
    accept_tx: mpsc::Sender<Arc<StreamEntry>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _stall_guard = ClearFlagOnDrop(&inner.rx_stream_stalled);

    let mut rd_buf = BytesMut::with_capacity(READ_BUFFER_INITIAL);
    let mut rx_park = RxPark::None;
    let mut rx_park_wait: Option<Pin<Box<tokio::sync::futures::OwnedNotified>>> = None;
    let mut rx_stream_stall_timer: Option<Pin<Box<tokio::time::Sleep>>> = None;

    let mut out_batch: VecDeque<OutboundItem> = VecDeque::with_capacity(SEND_BATCH_MAX);
    let mut in_flight: Option<OutboundItem> = None;
    let mut pending_flush: HashMap<u32, (Arc<StreamEntry>, u64)> = HashMap::new();
    let mut wrote_since_flush = false;
    let mut frames_since_flush = 0usize;
    let mut queue_empty = true;
    let mut shutting_down = false;
    let mut shutdown_timer: Option<Pin<Box<tokio::time::Sleep>>> = None;

    let shutdown_check = shutdown_rx.clone();
    let mut shutdown_wait = Box::pin(shutdown_rx.changed());

    poll_fn(|cx: &mut Context<'_>| -> Poll<()> {
        if !shutting_down
            && (*shutdown_check.borrow()
                || inner.is_closed()
                || shutdown_wait.as_mut().poll(cx).is_ready())
        {
            shutting_down = true;
            shutdown_timer = Some(Box::pin(tokio::time::sleep(Duration::from_secs(2))));
        }

        if shutting_down {
            // Bounded best-effort flush + shutdown so WsStream/TlsStream close_notify
            // is not dropped when `Poll::Pending` occurs on teardown.
            if let Some(timer) = shutdown_timer.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(());
            }
            if wrote_since_flush {
                match Pin::new(&mut stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        wrote_since_flush = false;
                        mark_pending_flushed(&mut pending_flush);
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => return Poll::Pending,
                }
            }
            return match Pin::new(&mut stream).poll_shutdown(cx) {
                Poll::Ready(_) => Poll::Ready(()),
                Poll::Pending => Poll::Pending,
            };
        }

        // ---- WRITE PATH (always runs, never blocked by rx backpressure) ----
        let mut writes_this_poll = 0usize;
        let mut write_blocked = false;
        while writes_this_poll < MAX_WRITE_FRAMES_PER_POLL {
            if in_flight.is_none() {
                if out_batch.is_empty() {
                    queue_empty = inner
                        .send_queue
                        .lock()
                        .map(|mut sq| {
                            sq.pop_batch(
                                inner.config.version,
                                &inner.data_frame_count,
                                &mut out_batch,
                                SEND_BATCH_MAX,
                                cx.waker(),
                            )
                        })
                        .unwrap_or(true);
                }

                let Some(item) = out_batch.pop_front() else {
                    break;
                };
                if item.cmd == CMD_SYN || item.cmd == CMD_NOP {
                    inner.ctrl_space_notify.notify_waiters();
                }
                in_flight = Some(item);
            }

            let Some(item) = in_flight.as_mut() else {
                break;
            };
            match Pin::new(&mut stream).poll_write(cx, item.frame.as_slice()) {
                Poll::Ready(Ok(0)) => {
                    inner.fail_with("socket write error: write zero".to_string());
                    return Poll::Ready(());
                }
                Poll::Ready(Ok(n)) => {
                    item.frame.advance(n);
                    if item.frame.is_empty() {
                        wrote_since_flush = true;
                        frames_since_flush = frames_since_flush.saturating_add(1);
                        writes_this_poll = writes_this_poll.saturating_add(1);
                        if let Some(done_item) = in_flight.take()
                            && (done_item.cmd == CMD_PSH || done_item.cmd == CMD_FIN)
                            && done_item.seq > 0
                            && let Some(entry) = done_item.entry
                        {
                            let sid = entry.sid;
                            pending_flush
                                .entry(sid)
                                .and_modify(|(_, max_seq)| {
                                    if done_item.seq > *max_seq {
                                        *max_seq = done_item.seq;
                                    }
                                })
                                .or_insert((entry, done_item.seq));
                        }
                    }
                }
                Poll::Ready(Err(e)) => {
                    inner.fail_with(format!("socket write error: {e}"));
                    return Poll::Ready(());
                }
                Poll::Pending => {
                    write_blocked = true;
                    break;
                }
            }
        }

        if in_flight.is_none() && !write_blocked {
            let idle_flush = out_batch.is_empty() && queue_empty;
            let periodic_flush =
                writes_this_poll >= MAX_WRITE_FRAMES_PER_POLL || frames_since_flush >= MAX_WRITE_FRAMES_PER_POLL;
            if wrote_since_flush && (idle_flush || periodic_flush) {
                match Pin::new(&mut stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        wrote_since_flush = false;
                        frames_since_flush = 0;
                        mark_pending_flushed(&mut pending_flush);
                    }
                    Poll::Ready(Err(e)) => {
                        inner.fail_with(format!("socket flush error: {e}"));
                        return Poll::Ready(());
                    }
                    Poll::Pending => {}
                }
            }
            if !out_batch.is_empty() || !queue_empty {
                // More frames pending; yield fairly after MAX_WRITE_FRAMES_PER_POLL.
                cx.waker().wake_by_ref();
            }
        }

        // ---- READ PATH (pauses only read side on rx backpressure) ----
        let mut frames_this_poll = 0usize;

        'rx: loop {
            // 1. Resolve any parked frame / session bucket stall before reading more.
            match std::mem::replace(&mut rx_park, RxPark::None) {
                RxPark::Stream { entry, payload } => {
                    let stall_expired = {
                        let timer = rx_stream_stall_timer.get_or_insert_with(|| {
                            Box::pin(tokio::time::sleep(inner.v1_stream_stall_timeout))
                        });
                        timer.as_mut().poll(cx).is_ready()
                    };
                    if let Some(waiter) = rx_park_wait.as_mut()
                        && let Poll::Pending = waiter.as_mut().poll(cx)
                    {
                        match try_push_psh(&inner, &entry, &payload) {
                            PushResult::Pushed => {
                                rx_park_wait = None;
                                rx_stream_stall_timer = None;
                                inner.rx_stream_stalled.store(false, Ordering::Release);
                            }
                            PushResult::WindowExceeded => {
                                inner.fail_with("smux v2 receive window exceeded".to_string());
                                return Poll::Ready(());
                            }
                            PushResult::Backpressure => {
                                if stall_expired {
                                    drop_stalled_v1_stream(&inner, &entry);
                                    rx_park_wait = None;
                                    rx_stream_stall_timer = None;
                                    inner.rx_stream_stalled.store(false, Ordering::Release);
                                    continue 'rx;
                                }
                                rx_park = RxPark::Stream { entry, payload };
                                inner.rx_stream_stalled.store(true, Ordering::Release);
                                break 'rx;
                            }
                        }
                    } else {
                        // Prepare notification before checking condition to prevent lost wakeups.
                        let notify = entry
                            .rx
                            .lock()
                            .ok()
                            .map(|rx| Arc::clone(&rx.drain_notify));
                        if let Some(n) = notify {
                            let mut waiter = Box::pin(n.notified_owned());
                            waiter.as_mut().enable();
                            match try_push_psh(&inner, &entry, &payload) {
                                PushResult::Pushed => {
                                    rx_park_wait = None;
                                    rx_stream_stall_timer = None;
                                    inner.rx_stream_stalled.store(false, Ordering::Release);
                                }
                                PushResult::WindowExceeded => {
                                    inner.fail_with("smux v2 receive window exceeded".to_string());
                                    return Poll::Ready(());
                                }
                                PushResult::Backpressure => {
                                    if stall_expired {
                                        drop_stalled_v1_stream(&inner, &entry);
                                        rx_park_wait = None;
                                        rx_stream_stall_timer = None;
                                        inner.rx_stream_stalled.store(false, Ordering::Release);
                                        continue 'rx;
                                    }
                                    if let Poll::Ready(()) = waiter.as_mut().poll(cx) {
                                        rx_park = RxPark::Stream { entry, payload };
                                        rx_park_wait = None;
                                        continue 'rx;
                                    }
                                    rx_park = RxPark::Stream { entry, payload };
                                    rx_park_wait = Some(waiter);
                                    inner.rx_stream_stalled.store(true, Ordering::Release);
                                    break 'rx;
                                }
                            }
                        } else {
                            rx_park_wait = None;
                            rx_stream_stall_timer = None;
                            inner.rx_stream_stalled.store(false, Ordering::Release);
                        }
                    }
                }
                RxPark::Bucket => {
                    if inner.session_buffered.load(Ordering::Acquire) as usize
                        >= inner.config.max_receive_buffer
                    {
                        if let Some(waiter) = rx_park_wait.as_mut()
                            && let Poll::Pending = waiter.as_mut().poll(cx)
                        {
                            rx_park = RxPark::Bucket;
                            break 'rx;
                        }
                        let mut waiter = Box::pin(Arc::clone(&inner.bucket_notify).notified_owned());
                        waiter.as_mut().enable();
                        if inner.session_buffered.load(Ordering::Acquire) as usize
                            >= inner.config.max_receive_buffer
                        {
                            if let Poll::Ready(()) = waiter.as_mut().poll(cx) {
                                rx_park_wait = None;
                                continue 'rx;
                            }
                            rx_park = RxPark::Bucket;
                            rx_park_wait = Some(waiter);
                            break 'rx;
                        }
                    }
                    rx_park_wait = None;
                }
                RxPark::None => {}
            }

            if frames_this_poll >= MAX_READ_FRAMES_PER_POLL {
                cx.waker().wake_by_ref();
                break 'rx;
            }

            // 2. Check session-level receive buffer cap.
            if inner.session_buffered.load(Ordering::Acquire) as usize
                >= inner.config.max_receive_buffer
            {
                let mut waiter = Box::pin(Arc::clone(&inner.bucket_notify).notified_owned());
                waiter.as_mut().enable();
                if inner.session_buffered.load(Ordering::Acquire) as usize
                    >= inner.config.max_receive_buffer
                {
                    if let Poll::Ready(()) = waiter.as_mut().poll(cx) {
                        continue 'rx;
                    }
                    rx_park = RxPark::Bucket;
                    rx_park_wait = Some(waiter);
                    break 'rx;
                }
            }

            // 3. Parse all complete frames already in `rd_buf` (zero-copy payload split).
            if let Some(hdr_slice) = rd_buf.get(..HEADER_SIZE)
                && let Ok(hdr_raw) = <[u8; HEADER_SIZE]>::try_from(hdr_slice)
            {
                let hdr = match FrameHeader::decode(hdr_raw) {
                    Ok(h) => h,
                    Err(e) => {
                        inner.fail_with(e.to_string());
                        return Poll::Ready(());
                    }
                };
                if hdr.version != inner.config.version {
                    inner.fail_with(format!(
                        "version mismatch: expected {}, got {}",
                        inner.config.version.as_u8(),
                        hdr.version.as_u8()
                    ));
                    return Poll::Ready(());
                }

                let payload_len = usize::from(hdr.length);
                match hdr.cmd {
                    CMD_SYN | CMD_FIN | CMD_NOP if payload_len != 0 => {
                        inner.fail_with(format!(
                            "smux control cmd {} must have zero length (got {payload_len})",
                            hdr.cmd
                        ));
                        return Poll::Ready(());
                    }
                    CMD_UPD => {
                        if inner.config.version != Version::V2 {
                            inner.fail_with("cmdUPD is only valid in smux v2".to_string());
                            return Poll::Ready(());
                        }
                        if payload_len != CMD_UPD_SIZE {
                            inner.fail_with("cmdUPD payload must be 8 bytes".to_string());
                            return Poll::Ready(());
                        }
                    }
                    CMD_PSH => {
                        let max_len = if inner.config.version == Version::V2 {
                            inner.config.max_stream_buffer.max(INITIAL_PEER_WINDOW)
                        } else {
                            inner.config.max_stream_buffer
                        };
                        if payload_len > max_len {
                            inner.fail_with(format!(
                                "cmdPSH length {payload_len} exceeds max_stream_buffer {max_len}"
                            ));
                            return Poll::Ready(());
                        }
                    }
                    CMD_SYN | CMD_FIN | CMD_NOP => {}
                    other => {
                        inner.fail_with(format!("unknown smux command: {other}"));
                        return Poll::Ready(());
                    }
                }

                let total_frame = HEADER_SIZE.saturating_add(payload_len);
                if rd_buf.len() >= total_frame {
                    rd_buf.advance(HEADER_SIZE);
                    let payload = if payload_len > 0 {
                        Some(rd_buf.split_to(payload_len).freeze())
                    } else {
                        None
                    };
                    if rd_buf.is_empty() && rd_buf.capacity() > HIGH_WATER_MARK {
                        rd_buf = BytesMut::with_capacity(SHRINK_TARGET_CAPACITY);
                    }

                    inner.session_active.store(true, Ordering::Release);
                    frames_this_poll = frames_this_poll.saturating_add(1);

                    match process_complete_frame(&inner, &accept_tx, hdr, payload) {
                        Ok(None) => continue 'rx,
                        Ok(Some((entry, data))) => {
                            rx_park = RxPark::Stream {
                                entry,
                                payload: data,
                            };
                            continue 'rx;
                        }
                        Err(()) => return Poll::Ready(()),
                    }
                }
            }

            // 4. Need more bytes from underlying stream (direct zero-copy into rd_buf).
            if rd_buf.capacity().saturating_sub(rd_buf.len()) < 16 * 1024 {
                rd_buf.reserve(READ_BUFFER_INITIAL);
            }
            match tokio_util::io::poll_read_buf(Pin::new(&mut stream), cx, &mut rd_buf) {
                Poll::Ready(Ok(0)) => {
                    inner.begin_shutdown();
                    return Poll::Ready(());
                }
                Poll::Ready(Ok(_)) => continue 'rx,
                Poll::Ready(Err(e)) => {
                    if e.kind() != io::ErrorKind::UnexpectedEof {
                        inner.fail_with(format!("socket read error: {e}"));
                    } else {
                        inner.begin_shutdown();
                    }
                    return Poll::Ready(());
                }
                Poll::Pending => break 'rx,
            }
        }

        let _ = &rx_park_wait;

        if inner.is_closed() {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await;
}

async fn keepalive_loop(inner: Arc<SessionInner>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut rng = ChaCha20Rng::from_os_rng();
    let interval = inner.config.keepalive_interval;
    let timeout = inner.config.keepalive_timeout;
    let jitter = inner.config.shaping.keepalive_jitter;

    let mut ping_delay = jitter_interval(interval, jitter, &mut rng);
    let mut timeout_timer = tokio::time::interval(timeout);
    let max_stall_grace = timeout.saturating_mul(10);
    let mut stalled_since: Option<tokio::time::Instant> = None;
    // Skip immediate first tick.
    timeout_timer.tick().await;

    loop {
        tokio::select! {
            _ = tokio::time::sleep(ping_delay) => {
                if inner.is_closed() {
                    return;
                }
                let _ = inner.try_enqueue_ctrl(CMD_NOP, 0);
                inner.bucket_notify.notify_waiters();
                ping_delay = jitter_interval(interval, jitter, &mut rng);
            }
            _ = timeout_timer.tick() => {
                if inner.is_closed() {
                    return;
                }
                if !inner.session_active.swap(false, Ordering::AcqRel) {
                    let stalled_on_bucket = inner.session_buffered.load(Ordering::Acquire) as usize
                        >= inner.config.max_receive_buffer;
                    let stalled_on_stream = inner.rx_stream_stalled.load(Ordering::Acquire);
                    if !stalled_on_bucket && !stalled_on_stream {
                        inner.fail_with(SmuxError::KeepAliveTimeout.to_string());
                        return;
                    }
                    // Allow bounded stall grace in v1 (prevents zombie sessions forever
                    // while preserving normal single-stream backpressure tolerance).
                    let since = *stalled_since.get_or_insert_with(tokio::time::Instant::now);
                    if since.elapsed() >= max_stall_grace {
                        inner.fail_with(SmuxError::KeepAliveTimeout.to_string());
                        return;
                    }
                } else {
                    stalled_since = None;
                }
            }
            _ = shutdown_rx.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn v2_small_stream_buffer_absorbs_initial_window_burst() {
        let (client_io, mut server_io) = tokio::io::duplex(512 * 1024);
        let cfg = Config {
            version: Version::V2,
            max_stream_buffer: 64 * 1024,
            max_receive_buffer: 512 * 1024,
            keepalive_disabled: true,
            ..Config::default()
        };
        let session = match Session::client(client_io, cfg) {
            Ok(s) => s,
            Err(e) => panic!("session init failed: {e}"),
        };

        // Simulate peer opening stream 2 and immediately sending 128 KiB (> 64 KiB)
        // before observing our CMD_UPD(0, 65536).
        let syn = FrameHeader {
            version: Version::V2,
            cmd: CMD_SYN,
            length: 0,
            sid: 2,
        };
        assert!(server_io.write_all(&syn.encode()).await.is_ok());

        let chunk = vec![0x42u8; 32 * 1024];
        for _ in 0..4 {
            let psh = FrameHeader {
                version: Version::V2,
                cmd: CMD_PSH,
                length: chunk.len() as u16,
                sid: 2,
            };
            assert!(server_io.write_all(&psh.encode()).await.is_ok());
            assert!(server_io.write_all(&chunk).await.is_ok());
        }
        assert!(server_io.flush().await.is_ok());

        let mut stream = match session.accept_stream().await {
            Ok(s) => s,
            Err(e) => panic!("accept_stream failed: {e}"),
        };
        let mut received = vec![0u8; 128 * 1024];
        assert!(stream.read_exact(&mut received).await.is_ok());
        assert!(!session.is_closed());
        session.close().await;
    }

    #[tokio::test]
    async fn v2_exceeding_initial_window_still_fails_session() {
        let (client_io, mut server_io) = tokio::io::duplex(512 * 1024);
        let cfg = Config {
            version: Version::V2,
            max_stream_buffer: 64 * 1024,
            max_receive_buffer: 1024 * 1024,
            keepalive_disabled: true,
            ..Config::default()
        };
        let session = match Session::client(client_io, cfg) {
            Ok(s) => s,
            Err(e) => panic!("session init failed: {e}"),
        };

        let syn = FrameHeader {
            version: Version::V2,
            cmd: CMD_SYN,
            length: 0,
            sid: 2,
        };
        assert!(server_io.write_all(&syn.encode()).await.is_ok());

        // Send 256 KiB + 1 byte (exceeds INITIAL_PEER_WINDOW).
        let chunk = vec![0x11u8; 32 * 1024];
        for _ in 0..8 {
            let psh = FrameHeader {
                version: Version::V2,
                cmd: CMD_PSH,
                length: chunk.len() as u16,
                sid: 2,
            };
            assert!(server_io.write_all(&psh.encode()).await.is_ok());
            assert!(server_io.write_all(&chunk).await.is_ok());
        }
        let extra = FrameHeader {
            version: Version::V2,
            cmd: CMD_PSH,
            length: 1,
            sid: 2,
        };
        assert!(server_io.write_all(&extra.encode()).await.is_ok());
        assert!(server_io.write_all(&[0x99]).await.is_ok());
        assert!(server_io.flush().await.is_ok());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !session.is_closed() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(session.is_closed());
        session.close().await;
    }

    #[tokio::test]
    async fn monotonic_remote_sid_rejects_replayed_old_sid_beyond_8192() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let cfg = Config {
            version: Version::V1,
            max_streams: 16,
            keepalive_disabled: true,
            ..Config::default()
        };
        let session = match Session::client(client_io, cfg) {
            Ok(s) => s,
            Err(e) => panic!("session init failed: {e}"),
        };
        let (accept_tx, _accept_rx) = mpsc::channel(16);

        // First accept SID 2, then jump far past 8192 streams (SID 20000).
        let syn_2 = FrameHeader {
            version: Version::V1,
            cmd: CMD_SYN,
            length: 0,
            sid: 2,
        };
        assert!(process_complete_frame(&session.guard.0, &accept_tx, syn_2, None).is_ok());
        let syn_20000 = FrameHeader {
            version: Version::V1,
            cmd: CMD_SYN,
            length: 0,
            sid: 20_000,
        };
        assert!(process_complete_frame(&session.guard.0, &accept_tx, syn_20000, None).is_ok());

        // Replaying SID 2 must be rejected even after >8192 SIDs.
        assert!(process_complete_frame(&session.guard.0, &accept_tx, syn_2, None).is_err());
        assert!(session.is_closed());

        drop(server_io);
        session.close().await;
    }

    #[tokio::test]
    async fn open_stream_does_not_advance_next_sid_when_max_streams_reached() {
        let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
        let cfg = Config {
            version: Version::V1,
            max_streams: 1,
            keepalive_disabled: true,
            ..Config::default()
        };
        let session = match Session::client(client_io, cfg) {
            Ok(s) => s,
            Err(e) => panic!("session init failed: {e}"),
        };

        let s1 = session.open_stream().await;
        assert!(s1.is_ok());
        let sid_after_first = session.guard.0.next_sid.load(Ordering::Acquire);
        assert_eq!(sid_after_first, 3);

        let s2 = session.open_stream().await;
        assert!(matches!(s2, Err(SmuxError::MaxStreamsReached(1))));
        assert_eq!(
            session.guard.0.next_sid.load(Ordering::Acquire),
            sid_after_first
        );

        session.close().await;
    }

    #[tokio::test]
    async fn v1_stalled_stream_drops_itself_without_freezing_session() {
        let (client_io, mut server_io) = tokio::io::duplex(512 * 1024);
        let cfg = Config {
            version: Version::V1,
            max_stream_buffer: 4096,
            max_receive_buffer: 64 * 1024,
            keepalive_disabled: true,
            ..Config::default()
        };
        let session = match Session::client(client_io, cfg) {
            Ok(s) => s,
            Err(e) => panic!("session init failed: {e}"),
        };

        // Use a short stall timeout via direct io_loop invocation for fast test execution.
        let (io2, mut peer2) = tokio::io::duplex(512 * 1024);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (accept_tx, mut accept_rx) = mpsc::channel(16);
        let inner = Arc::new(SessionInner {
            role: Role::Client,
            config: Config {
                version: Version::V1,
                max_stream_buffer: 4096,
                max_receive_buffer: 64 * 1024,
                keepalive_disabled: true,
                ..Config::default()
            },
            next_sid: AtomicU32::new(1),
            go_away: AtomicBool::new(false),
            session_active: AtomicBool::new(false),
            session_buffered: AtomicU32::new(0),
            rx_stream_stalled: AtomicBool::new(false),
            v1_stream_stall_timeout: Duration::from_millis(80),
            bucket_notify: Arc::new(Notify::new()),
            streams: Mutex::new(SessionStreams::new()),
            send_queue: Mutex::new(SendQueueState::new()),
            data_frame_count: AtomicUsize::new(0),
            ctrl_space_notify: Notify::new(),
            closed: AtomicBool::new(false),
            error: Mutex::new(None),
            shutdown_tx,
        });
        let task = tokio::spawn(io_loop(io2, Arc::clone(&inner), accept_tx, shutdown_rx));

        // Open stalled stream 2 (never read) and fill > 4096 bytes.
        let syn2 = FrameHeader {
            version: Version::V1,
            cmd: CMD_SYN,
            length: 0,
            sid: 2,
        };
        assert!(peer2.write_all(&syn2.encode()).await.is_ok());
        let psh2 = FrameHeader {
            version: Version::V1,
            cmd: CMD_PSH,
            length: 4096,
            sid: 2,
        };
        assert!(peer2.write_all(&psh2.encode()).await.is_ok());
        assert!(peer2.write_all(&vec![0xAAu8; 4096]).await.is_ok());
        // Overflow frame that triggers RxPark::Stream.
        let psh2_over = FrameHeader {
            version: Version::V1,
            cmd: CMD_PSH,
            length: 64,
            sid: 2,
        };
        assert!(peer2.write_all(&psh2_over.encode()).await.is_ok());
        assert!(peer2.write_all(&[0xBBu8; 64]).await.is_ok());

        // Open healthy stream 4 right behind it.
        let syn4 = FrameHeader {
            version: Version::V1,
            cmd: CMD_SYN,
            length: 0,
            sid: 4,
        };
        assert!(peer2.write_all(&syn4.encode()).await.is_ok());
        let psh4 = FrameHeader {
            version: Version::V1,
            cmd: CMD_PSH,
            length: 5,
            sid: 4,
        };
        assert!(peer2.write_all(&psh4.encode()).await.is_ok());
        assert!(peer2.write_all(b"hello").await.is_ok());
        assert!(peer2.flush().await.is_ok());

        // Accept stalled stream 2 (do NOT read it until after timeout).
        let stalled = accept_rx.recv().await;
        assert!(stalled.is_some());
        // Healthy stream 4 must be accepted and readable after the 80ms stall timeout.
        let healthy = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
            .await
            .ok()
            .flatten();
        assert!(healthy.is_some());
        if let Some(entry4) = healthy {
            let mut s4 = Stream::new(Arc::clone(&inner), entry4);
            let mut buf = [0u8; 5];
            assert!(
                tokio::time::timeout(Duration::from_secs(2), s4.read_exact(&mut buf))
                    .await
                    .is_ok()
            );
            assert_eq!(&buf, b"hello");
        }
        if let Some(entry2) = stalled {
            let mut s2 = Stream::new(Arc::clone(&inner), entry2);
            let mut buf = [0u8; 16];
            let err = match s2.read(&mut buf).await {
                Err(e) => e,
                Ok(n) => panic!("stalled stream must return TimedOut, got Ok({n})"),
            };
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
        assert!(!inner.is_closed());

        inner.begin_shutdown();
        let _ = task.await;
        let _ = server_io.shutdown().await;
        session.close().await;
    }

    #[tokio::test]
    async fn v2_dynamic_window_autotunes_hot_stream() {
        let (a, b) = tokio::io::duplex(4 * 1024 * 1024);
        let cfg = Config {
            version: Version::V2,
            keepalive_disabled: true,
            max_stream_buffer: 64 * 1024,
            max_receive_buffer: 4 * 1024 * 1024,
            ..Config::default()
        };
        let Ok(client) = Session::new(a, Role::Client, cfg.clone()) else {
            panic!("client session");
        };
        let Ok(server) = Session::new(b, Role::Server, cfg) else {
            panic!("server session");
        };

        let server_task = tokio::spawn(async move {
            let Ok(mut s) = server.accept_stream().await else {
                panic!("accept_stream");
            };
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0usize;
            while total < 4 * 1024 * 1024 {
                match s.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) => panic!("read failed: {e}"),
                }
            }
            let current_window = s.read.entry.rx.lock().map(|rx| rx.current_window).unwrap_or(0);
            (total, current_window)
        });

        let Ok(mut c) = client.open_stream().await else {
            panic!("open_stream");
        };
        let payload = vec![0x7Eu8; 32 * 1024];
        for _ in 0..128 {
            assert!(c.write_all(&payload).await.is_ok());
        }
        let _ = c.shutdown().await;

        let (total, current_window) = server_task.await.unwrap_or((0, 0));
        assert_eq!(total, 4 * 1024 * 1024);
        assert!(
            current_window > 64 * 1024,
            "expected hot v2 stream window to grow above 64 KiB, got {current_window}"
        );
        assert!(current_window <= 2 * 1024 * 1024);

        client.close().await;
    }

    #[tokio::test]
    async fn v2_window_wraps_cleanly_across_4gib_boundary() {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let window = 64 * 1024usize;
        let inner = Arc::new(SessionInner {
            role: Role::Client,
            config: Config {
                version: Version::V2,
                max_stream_buffer: window,
                max_receive_buffer: window * 2,
                keepalive_disabled: true,
                ..Config::default()
            },
            next_sid: AtomicU32::new(1),
            go_away: AtomicBool::new(false),
            session_active: AtomicBool::new(false),
            session_buffered: AtomicU32::new(0),
            rx_stream_stalled: AtomicBool::new(false),
            v1_stream_stall_timeout: DEFAULT_V1_STREAM_STALL_TIMEOUT,
            bucket_notify: Arc::new(Notify::new()),
            streams: Mutex::new(SessionStreams::new()),
            send_queue: Mutex::new(SendQueueState::new()),
            data_frame_count: AtomicUsize::new(0),
            ctrl_space_notify: Notify::new(),
            closed: AtomicBool::new(false),
            error: Mutex::new(None),
            shutdown_tx,
        });

        let entry = Arc::new(StreamEntry::new(2));
        let start_u32 = u32::MAX - 32 * 1024;
        let start_u64 = u64::from(start_u32);
        {
            let Ok(mut rx) = entry.rx.lock() else {
                panic!("rx lock poisoned");
            };
            rx.total_received = start_u64;
            rx.total_read = start_u64;
            rx.max_advertised_end = start_u64 + window as u64;
            rx.current_window = window;
            rx.num_read = start_u32;
        }
        let mut stream = Stream::new(Arc::clone(&inner), Arc::clone(&entry));

        let chunk = Bytes::from(vec![0x5Au8; 32 * 1024]);
        let mut read_buf = vec![0u8; 32 * 1024];
        for _ in 0..4 {
            let res = try_push_psh(&inner, &entry, &chunk);
            assert!(
                matches!(res, PushResult::Pushed),
                "expected PushResult::Pushed across 4 GiB boundary"
            );
            assert!(stream.read_exact(&mut read_buf).await.is_ok());
        }

        let expected_total = start_u64 + 128 * 1024;
        let expected_num_read = expected_total as u32;
        let upd = match inner.send_queue.lock() {
            Ok(sq) => sq.upd_pending.get(&2).copied(),
            Err(e) => panic!("send_queue lock poisoned: {e}"),
        };
        let Some(upd) = upd else {
            panic!("expected cmdUPD queued");
        };
        assert_eq!(upd.consumed, expected_num_read);
        let (total_read, max_advertised_end, num_read) = match entry.rx.lock() {
            Ok(rx) => (rx.total_read, rx.max_advertised_end, rx.num_read),
            Err(e) => panic!("rx lock poisoned: {e}"),
        };
        assert_eq!(total_read, expected_total);
        assert_eq!(num_read, expected_num_read);
        assert!(
            max_advertised_end >= expected_total + window as u64,
            "max_advertised_end {max_advertised_end} must advance past 4 GiB"
        );
        assert!(!inner.is_closed());
    }

    #[tokio::test]
    async fn v2_window_shrink_preserves_monotonic_right_edge() {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let base = 64 * 1024usize;
        let inner = Arc::new(SessionInner {
            role: Role::Client,
            config: Config {
                version: Version::V2,
                max_stream_buffer: base,
                max_receive_buffer: base * 4,
                keepalive_disabled: true,
                ..Config::default()
            },
            next_sid: AtomicU32::new(1),
            go_away: AtomicBool::new(false),
            session_active: AtomicBool::new(false),
            session_buffered: AtomicU32::new(0),
            rx_stream_stalled: AtomicBool::new(false),
            v1_stream_stall_timeout: DEFAULT_V1_STREAM_STALL_TIMEOUT,
            bucket_notify: Arc::new(Notify::new()),
            streams: Mutex::new(SessionStreams::new()),
            send_queue: Mutex::new(SendQueueState::new()),
            data_frame_count: AtomicUsize::new(0),
            ctrl_space_notify: Notify::new(),
            closed: AtomicBool::new(false),
            error: Mutex::new(None),
            shutdown_tx,
        });

        let entry = Arc::new(StreamEntry::new(2));
        let initial_read = 16 * 1024u64;
        let initial_window = base * 2;
        let initial_end = initial_read + initial_window as u64;
        {
            let Ok(mut rx) = entry.rx.lock() else {
                panic!("rx lock poisoned");
            };
            rx.total_received = initial_read;
            rx.total_read = initial_read;
            rx.num_read = initial_read as u32;
            rx.current_window = initial_window;
            rx.max_advertised_end = initial_end;
            rx.last_upd_at = Instant::now().checked_sub(AUTOTUNE_INTERVAL * 2);
        }
        let mut stream = Stream::new(Arc::clone(&inner), Arc::clone(&entry));

        let chunk = Bytes::from(vec![0x33u8; 32 * 1024]);
        let mut read_buf = vec![0u8; 32 * 1024];
        assert!(matches!(try_push_psh(&inner, &entry, &chunk), PushResult::Pushed));
        assert!(stream.read_exact(&mut read_buf).await.is_ok());

        let (total_read, current_window, max_advertised_end) = match entry.rx.lock() {
            Ok(rx) => (rx.total_read, rx.current_window, rx.max_advertised_end),
            Err(e) => panic!("rx lock poisoned: {e}"),
        };
        assert_eq!(current_window, base);
        assert_eq!(max_advertised_end, initial_end);
        let upd = match inner.send_queue.lock() {
            Ok(sq) => sq.upd_pending.get(&2).copied(),
            Err(e) => panic!("send_queue lock poisoned: {e}"),
        };
        let Some(upd) = upd else {
            panic!("expected cmdUPD queued");
        };
        assert_eq!(upd.consumed, total_read as u32);
        assert!(
            total_read.saturating_add(u64::from(upd.window)) >= initial_end,
            "advertised right edge regressed: total_read={total_read}, window={}, initial_end={initial_end}",
            upd.window
        );
    }
}
