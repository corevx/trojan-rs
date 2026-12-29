use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::frame::{
    CMD_FIN, CMD_NOP, CMD_PSH, CMD_SYN, CMD_UPD, CMD_UPD_SIZE, FrameHeader, UpdPayload,
};
use crate::{Config, HEADER_SIZE, INITIAL_PEER_WINDOW, Role, SmuxError, Version};

const HIGH_WATER_MARK: usize = 256 * 1024;
const SHRINK_TARGET_CAPACITY: usize = 64 * 1024;
const CTRL_QUEUE_CAPACITY: usize = 512;
const CLOSED_SID_WINDOW_CAP: usize = 8192;

/// Generates a randomized payload cap in `[min, max]`, or `max_frame_size` if disabled.
fn draw_frame_size(cfg: &Config, rng: &mut ChaCha20Rng) -> usize {
    if cfg.shaping.frame_randomization_enabled() {
        rng.random_range(cfg.shaping.frame_min..=cfg.shaping.frame_max)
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

struct StreamRxState {
    bufs: VecDeque<Bytes>,
    buffered_bytes: usize,
    remote_fin: bool,
    local_dropped: bool,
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
            remote_fin: false,
            local_dropped: false,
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
}

impl StreamEntry {
    fn new(sid: u32) -> Self {
        Self {
            sid,
            rx: Mutex::new(StreamRxState::new()),
            tx: Mutex::new(StreamTxState::new()),
            half_close_rx_done: AtomicBool::new(false),
            half_close_tx_done: AtomicBool::new(false),
        }
    }
}

struct QueuedData {
    entry: Arc<StreamEntry>,
    seq: u64,
    payload: Bytes,
}

struct OutboundItem {
    cmd: u8,
    sid: u32,
    entry: Option<Arc<StreamEntry>>,
    seq: u64,
    payload: Bytes,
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
    ctrl_waiters: Vec<Waker>,
    data_waiters: Vec<Waker>,
    rng: ChaCha20Rng,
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
            ctrl_waiters: Vec::new(),
            data_waiters: Vec::new(),
            rng: ChaCha20Rng::from_os_rng(),
        }
    }

    fn ensure_in_rr(&mut self, sid: u32) {
        if self.in_rr.insert(sid) {
            self.rr_order.push_back(sid);
        }
    }

    fn pop_next(&mut self) -> Option<OutboundItem> {
        // Priority 1: SYN / NOP control frames.
        if let Some((cmd, sid)) = self.ctrl.pop_front() {
            for w in self.ctrl_waiters.drain(..) {
                w.wake();
            }
            return Some(OutboundItem {
                cmd,
                sid,
                entry: None,
                seq: 0,
                payload: Bytes::new(),
            });
        }

        // Priority 2: coalesced v2 window updates.
        while let Some(sid) = self.upd_order.pop_front() {
            if let Some(upd) = self.upd_pending.remove(&sid) {
                return Some(OutboundItem {
                    cmd: CMD_UPD,
                    sid,
                    entry: None,
                    seq: 0,
                    payload: Bytes::copy_from_slice(&upd.encode()),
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
                for w in self.data_waiters.drain(..) {
                    w.wake();
                }
                return Some(OutboundItem {
                    cmd: CMD_PSH,
                    sid: item.entry.sid,
                    entry: Some(item.entry),
                    seq: item.seq,
                    payload: item.payload,
                });
            }

            self.data_streams.remove(&sid);
            if let Some((fin_seq, entry)) = self.pending_fins.remove(&sid) {
                return Some(OutboundItem {
                    cmd: CMD_FIN,
                    sid,
                    entry,
                    seq: fin_seq,
                    payload: Bytes::new(),
                });
            }
        }

        None
    }

    fn wake_all(&mut self) {
        for w in self.ctrl_waiters.drain(..) {
            w.wake();
        }
        for w in self.data_waiters.drain(..) {
            w.wake();
        }
    }
}

struct SessionStreams {
    active: HashMap<u32, Arc<StreamEntry>>,
    closed_sids: HashSet<u32>,
    closed_order: VecDeque<u32>,
}

impl SessionStreams {
    fn new() -> Self {
        Self {
            active: HashMap::new(),
            closed_sids: HashSet::new(),
            closed_order: VecDeque::new(),
        }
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
    bucket_notify: Notify,

    streams: Mutex<SessionStreams>,
    send_queue: Mutex<SendQueueState>,
    send_notify: Notify,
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
        self.send_notify.notify_waiters();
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
        if let Ok(mut sq) = self.send_queue.lock() {
            if !sq.upd_pending.contains_key(&sid) {
                sq.upd_order.push_back(sid);
            }
            sq.upd_pending.insert(sid, UpdPayload { consumed, window });
            drop(sq);
            self.send_notify.notify_one();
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

        if let Ok(mut sq) = self.send_queue.lock() {
            sq.pending_fins
                .insert(entry.sid, (fin_seq, Some(Arc::clone(entry))));
            sq.ensure_in_rr(entry.sid);
        }
        self.send_notify.notify_one();
        entry.half_close_tx_done.store(true, Ordering::Release);
        if entry.half_close_rx_done.load(Ordering::Acquire) {
            let _ = self.detach_stream(entry.sid);
        }
        Some(fin_seq)
    }

    fn enqueue_reject_fin(&self, sid: u32) -> bool {
        let max_pending = self.config.max_streams.saturating_mul(2).clamp(32, 4096);
        let accepted = if let Ok(mut sq) = self.send_queue.lock() {
            if sq.pending_fins.contains_key(&sid) {
                true
            } else if sq.pending_fins.len() >= max_pending {
                false
            } else {
                sq.pending_fins.insert(sid, (0, None));
                sq.ensure_in_rr(sid);
                true
            }
        } else {
            false
        };
        if accepted {
            self.send_notify.notify_one();
        }
        accepted
    }

    fn try_enqueue_ctrl(&self, cmd: u8, sid: u32) -> bool {
        if let Ok(mut sq) = self.send_queue.lock() {
            if sq.ctrl.len() >= CTRL_QUEUE_CAPACITY {
                return false;
            }
            sq.ctrl.push_back((cmd, sid));
            drop(sq);
            self.send_notify.notify_one();
            true
        } else {
            false
        }
    }

    async fn enqueue_ctrl_reliable(&self, cmd: u8, sid: u32) -> Result<(), SmuxError> {
        loop {
            if self.is_closed() {
                return Err(self.get_error());
            }
            let notified = self.ctrl_space_notify.notified();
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
/// Dropping `Session` signals all background tasks (`recv_loop`, `send_loop`,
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
            bucket_notify: Notify::new(),
            streams: Mutex::new(SessionStreams::new()),
            send_queue: Mutex::new(SendQueueState::new()),
            send_notify: Notify::new(),
            ctrl_space_notify: Notify::new(),
            closed: AtomicBool::new(false),
            error: Mutex::new(None),
            shutdown_tx,
        });

        let (reader, writer) = tokio::io::split(stream);
        let mut tasks = Vec::with_capacity(3);

        tasks.push(tokio::spawn(recv_loop(
            reader,
            Arc::clone(&inner),
            accept_tx,
            shutdown_rx.clone(),
        )));
        tasks.push(tokio::spawn(send_loop(
            writer,
            Arc::clone(&inner),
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

        let sid = allocate_sid(inner)?;
        let entry = Arc::new(StreamEntry::new(sid));

        {
            let mut streams = inner
                .streams
                .lock()
                .map_err(|_| SmuxError::SessionClosed)?;
            if streams.active.len() >= inner.config.max_streams {
                return Err(SmuxError::MaxStreamsReached(inner.config.max_streams));
            }
            // Register before sending SYN so an immediate reply is never dropped.
            streams.active.insert(sid, Arc::clone(&entry));
        }

        if let Err(err) = inner.enqueue_ctrl_reliable(CMD_SYN, sid).await {
            inner.remove_stream(sid);
            return Err(err);
        }

        // In v2, advertise a non-default receive buffer immediately.
        if inner.config.version == Version::V2
            && inner.config.max_stream_buffer != INITIAL_PEER_WINDOW
        {
            inner.queue_upd(sid, 0, inner.config.max_stream_buffer as u32);
        }

        Ok(Stream {
            inner: Arc::clone(inner),
            entry,
        })
    }

    /// Waits for the next peer-initiated stream.
    pub async fn accept_stream(&self) -> Result<Stream, SmuxError> {
        let inner = &self.guard.0;
        let mut rx = self.accept_rx.lock().await;
        let mut shutdown_rx = self.shutdown_rx.clone();

        tokio::select! {
            maybe_entry = rx.recv() => match maybe_entry {
                Some(entry) => Ok(Stream {
                    inner: Arc::clone(inner),
                    entry,
                }),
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

/// A single multiplexed stream inside a [`Session`].
pub struct Stream {
    inner: Arc<SessionInner>,
    entry: Arc<StreamEntry>,
}

impl Stream {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.entry.sid
    }

    #[must_use]
    pub fn version(&self) -> Version {
        self.inner.config.version
    }
}

impl Drop for Stream {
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
        let _ = self.inner.enqueue_fin(&self.entry);
        self.inner.remove_stream(self.entry.sid);
    }
}

impl AsyncRead for Stream {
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
                    let first_read = rx.num_read == 0;
                    let c_u32 = u32::try_from(consumed).unwrap_or(u32::MAX);
                    rx.num_read = rx.num_read.wrapping_add(c_u32);
                    rx.incr = rx.incr.saturating_add(c_u32);
                    let threshold =
                        u32::try_from((self.inner.config.max_stream_buffer / 2).max(1))
                            .unwrap_or(1);
                    if rx.incr >= threshold || first_read {
                        rx.incr = 0;
                        send_upd = Some((
                            rx.num_read,
                            u32::try_from(self.inner.config.max_stream_buffer)
                                .unwrap_or(INITIAL_PEER_WINDOW as u32),
                        ));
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

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.inner.is_closed() {
            return Poll::Ready(Err(self.inner.get_error().into()));
        }

        // Check stream write state & v2 sliding window.
        let win_cap = {
            let Ok(mut tx) = self.entry.tx.lock() else {
                return Poll::Ready(Err(io::Error::other("smux stream lock poisoned")));
            };
            if tx.write_closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "smux stream write half is closed",
                )));
            }
            if self.inner.config.version == Version::V2 {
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

        // Check bounded send queue capacity and draw randomized frame size.
        let (seq, chunk) = {
            let Ok(mut sq) = self.inner.send_queue.lock() else {
                return Poll::Ready(Err(io::Error::other("smux send queue lock poisoned")));
            };
            if sq.data_frame_count >= self.inner.config.send_queue_capacity {
                sq.data_waiters.push(cx.waker().clone());
                return Poll::Pending;
            }
            let frame_cap = draw_frame_size(&self.inner.config, &mut sq.rng);
            let take = buf.len().min(win_cap).min(frame_cap);
            let Some(slice) = buf.get(..take) else {
                return Poll::Ready(Ok(0));
            };
            let payload = Bytes::copy_from_slice(slice);

            let seq = {
                let Ok(mut tx) = self.entry.tx.lock() else {
                    return Poll::Ready(Err(io::Error::other("smux stream lock poisoned")));
                };
                if tx.write_closed {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux stream write half is closed",
                    )));
                }
                tx.queued_seq = tx.queued_seq.wrapping_add(1);
                tx.num_written = tx
                    .num_written
                    .wrapping_add(u32::try_from(take).unwrap_or(u32::MAX));
                tx.queued_seq
            };

            let q = sq.data_streams.entry(self.entry.sid).or_default();
            q.push_back(QueuedData {
                entry: Arc::clone(&self.entry),
                seq,
                payload,
            });
            sq.data_frame_count = sq.data_frame_count.saturating_add(1);
            sq.ensure_in_rr(self.entry.sid);
            (seq, take)
        };

        let _ = seq;
        self.inner.send_notify.notify_one();
        Poll::Ready(Ok(chunk))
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

async fn read_exact_or_shutdown<R: AsyncRead + Unpin>(
    reader: &mut R,
    dst: &mut [u8],
    shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<bool> {
    tokio::select! {
        res = reader.read_exact(dst) => {
            match res {
                Ok(_) => Ok(true),
                Err(e) => Err(e),
            }
        }
        _ = shutdown_rx.changed() => Ok(false),
    }
}

async fn recv_loop<R: AsyncRead + Unpin>(
    mut reader: R,
    inner: Arc<SessionInner>,
    accept_tx: mpsc::Sender<Arc<StreamEntry>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut hdr_buf = [0u8; HEADER_SIZE];
    let mut payload_buf = BytesMut::new();

    loop {
        if *shutdown_rx.borrow() {
            return;
        }

        // Session-level receive buffer backpressure (mirrors Go smux bucket).
        while inner.session_buffered.load(Ordering::Acquire) as usize
            >= inner.config.max_receive_buffer
        {
            if inner.is_closed() {
                return;
            }
            let notified = inner.bucket_notify.notified();
            tokio::select! {
                _ = notified => {}
                _ = shutdown_rx.changed() => return,
            }
        }

        match read_exact_or_shutdown(&mut reader, &mut hdr_buf, &mut shutdown_rx).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                if e.kind() != io::ErrorKind::UnexpectedEof {
                    inner.fail_with(format!("socket read error: {e}"));
                } else {
                    inner.begin_shutdown();
                }
                return;
            }
        }

        let hdr = match FrameHeader::decode(hdr_buf) {
            Ok(h) => h,
            Err(e) => {
                inner.fail_with(e.to_string());
                return;
            }
        };

        if hdr.version != inner.config.version {
            inner.fail_with(format!(
                "version mismatch: expected {}, got {}",
                inner.config.version.as_u8(),
                hdr.version.as_u8()
            ));
            return;
        }

        inner.session_active.store(true, Ordering::Release);

        match hdr.cmd {
            CMD_NOP => {
                if hdr.length != 0 {
                    inner.fail_with("cmdNOP must have zero length".to_string());
                    return;
                }
            }

            CMD_SYN => {
                if hdr.length != 0 {
                    inner.fail_with("cmdSYN must have zero length".to_string());
                    return;
                }
                if !inner.role.is_valid_remote_sid(hdr.sid) {
                    inner.fail_with(SmuxError::InvalidStreamId(hdr.sid).to_string());
                    return;
                }
                let syn_result = inner.streams.lock().map(|mut g| {
                    if g.active.contains_key(&hdr.sid) || g.closed_sids.contains(&hdr.sid) {
                        return Err(SmuxError::DuplicateStreamId(hdr.sid));
                    }
                    if g.active.len() >= inner.config.max_streams {
                        return Ok(None);
                    }
                    let entry = Arc::new(StreamEntry::new(hdr.sid));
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
                                return;
                            }
                        } else if inner.config.version == Version::V2
                            && inner.config.max_stream_buffer != INITIAL_PEER_WINDOW
                        {
                            inner.queue_upd(
                                hdr.sid,
                                0,
                                u32::try_from(inner.config.max_stream_buffer)
                                    .unwrap_or(INITIAL_PEER_WINDOW as u32),
                            );
                        }
                    }
                    Ok(Ok(None)) => {
                        // Concurrency limit reached: refuse cleanly unless reject FIN queue overflows.
                        if !inner.enqueue_reject_fin(hdr.sid) {
                            inner.fail_with("pending FIN queue overflow (SYN flood)".to_string());
                            return;
                        }
                    }
                    Ok(Err(dup_err)) => {
                        inner.fail_with(dup_err.to_string());
                        return;
                    }
                    Err(_) => {
                        inner.begin_shutdown();
                        return;
                    }
                }
            }

            CMD_FIN => {
                if hdr.length != 0 {
                    inner.fail_with("cmdFIN must have zero length".to_string());
                    return;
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
            }

            CMD_PSH => {
                let len = usize::from(hdr.length);
                if len == 0 {
                    continue;
                }
                if len > inner.config.max_stream_buffer {
                    inner.fail_with(format!(
                        "cmdPSH length {len} exceeds max_stream_buffer {}",
                        inner.config.max_stream_buffer
                    ));
                    return;
                }

                payload_buf.clear();
                payload_buf.resize(len, 0);
                match read_exact_or_shutdown(&mut reader, &mut payload_buf, &mut shutdown_rx).await {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(e) => {
                        inner.fail_with(format!("socket read error in cmdPSH: {e}"));
                        return;
                    }
                }

                let data = payload_buf.split().freeze();
                if payload_buf.is_empty() && payload_buf.capacity() > HIGH_WATER_MARK {
                    payload_buf = BytesMut::with_capacity(SHRINK_TARGET_CAPACITY);
                }

                let Some(entry) = inner.get_stream(hdr.sid) else {
                    // Closed/unknown stream: discard payload safely.
                    continue;
                };

                // Enforce per-stream hard receive buffer cap via async backpressure.
                loop {
                    let (pushed, wait_notify) = match entry.rx.lock() {
                        Ok(mut rx) => {
                            if rx.local_dropped {
                                (true, None)
                            } else if rx.buffered_bytes.saturating_add(data.len())
                                <= inner.config.max_stream_buffer
                            {
                                rx.buffered_bytes = rx.buffered_bytes.saturating_add(data.len());
                                rx.bufs.push_back(data.clone());
                                inner.add_session_tokens(data.len());
                                if let Some(w) = rx.read_waker.take() {
                                    w.wake();
                                }
                                (true, None)
                            } else {
                                (false, Some(Arc::clone(&rx.drain_notify)))
                            }
                        }
                        Err(_) => (true, None),
                    };

                    if pushed {
                        break;
                    }
                    if let Some(notify) = wait_notify {
                        struct StallGuard<'a>(&'a AtomicBool);
                        impl Drop for StallGuard<'_> {
                            fn drop(&mut self) {
                                self.0.store(false, Ordering::Release);
                            }
                        }
                        inner.rx_stream_stalled.store(true, Ordering::Release);
                        let _stall_guard = StallGuard(&inner.rx_stream_stalled);
                        let notified = notify.notified();
                        tokio::select! {
                            _ = notified => {}
                            _ = shutdown_rx.changed() => return,
                        }
                    }
                }
            }

            CMD_UPD => {
                if inner.config.version != Version::V2 {
                    inner.fail_with("cmdUPD is only valid in smux v2".to_string());
                    return;
                }
                if usize::from(hdr.length) != CMD_UPD_SIZE {
                    inner.fail_with("cmdUPD payload must be 8 bytes".to_string());
                    return;
                }
                let mut upd_raw = [0u8; CMD_UPD_SIZE];
                match read_exact_or_shutdown(&mut reader, &mut upd_raw, &mut shutdown_rx).await {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(e) => {
                        inner.fail_with(format!("socket read error in cmdUPD: {e}"));
                        return;
                    }
                }
                let upd = UpdPayload::decode(upd_raw);
                if let Some(entry) = inner.get_stream(hdr.sid)
                    && let Ok(mut tx) = entry.tx.lock()
                {
                    let inflight = tx.num_written.wrapping_sub(upd.consumed) as i32;
                    if inflight < 0 {
                        drop(tx);
                        inner.fail_with(SmuxError::ConsumedMoreThanSent.to_string());
                        return;
                    }
                    tx.peer_consumed = upd.consumed;
                    tx.peer_window = upd.window;
                    if let Some(w) = tx.write_waker.take() {
                        w.wake();
                    }
                }
            }

            other => {
                inner.fail_with(format!("unknown smux command: {other}"));
                return;
            }
        }
    }
}

async fn send_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    inner: Arc<SessionInner>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Reusable single contiguous buffer: [8B LE header | payload].
    // Written in ONE write_all call per frame to eliminate 8B TLS record fingerprints.
    let mut frame_buf = BytesMut::with_capacity(HEADER_SIZE + inner.config.max_frame_size);

    loop {
        let next_item = inner.send_queue.lock().ok().and_then(|mut sq| sq.pop_next());

        let Some(item) = next_item else {
            if *shutdown_rx.borrow() || inner.is_closed() {
                let _ = writer.shutdown().await;
                return;
            }
            let notified = inner.send_notify.notified();
            tokio::select! {
                _ = notified => continue,
                _ = shutdown_rx.changed() => {
                    // Drain any already-enqueued frames briefly? On shutdown exit promptly.
                    let _ = writer.shutdown().await;
                    return;
                }
            }
        };

        let len = match u16::try_from(item.payload.len()) {
            Ok(l) => l,
            Err(_) => {
                inner.fail_with("outgoing frame exceeds u16::MAX".to_string());
                return;
            }
        };

        let hdr = FrameHeader {
            version: inner.config.version,
            cmd: item.cmd,
            length: len,
            sid: item.sid,
        };
        frame_buf.clear();
        frame_buf.extend_from_slice(&hdr.encode());
        frame_buf.extend_from_slice(&item.payload);

        // Notify waiters that queue slot space opened.
        if item.cmd == CMD_SYN || item.cmd == CMD_NOP {
            inner.ctrl_space_notify.notify_waiters();
        }

        let write_res = tokio::select! {
            res = writer.write_all(&frame_buf) => res,
            _ = shutdown_rx.changed() => {
                let _ = writer.shutdown().await;
                return;
            }
        };
        if let Err(e) = write_res {
            inner.fail_with(format!("socket write error: {e}"));
            return;
        }
        // Flush immediately when queue is drained to keep latency low.
        let queue_empty = inner
            .send_queue
            .lock()
            .ok()
            .is_some_and(|sq| sq.ctrl.is_empty() && sq.upd_order.is_empty() && sq.data_frame_count == 0 && sq.pending_fins.is_empty());
        if queue_empty {
            tokio::select! {
                _ = writer.flush() => {}
                _ = shutdown_rx.changed() => {
                    let _ = writer.shutdown().await;
                    return;
                }
            }
        }

        if frame_buf.capacity() > HIGH_WATER_MARK {
            frame_buf = BytesMut::with_capacity(SHRINK_TARGET_CAPACITY);
        }

        if (item.cmd == CMD_PSH || item.cmd == CMD_FIN)
            && item.seq > 0
            && let Some(entry) = item.entry.as_ref()
            && let Ok(mut tx) = entry.tx.lock()
        {
            if item.seq > tx.flushed_seq {
                tx.flushed_seq = item.seq;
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

async fn keepalive_loop(inner: Arc<SessionInner>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut rng = ChaCha20Rng::from_os_rng();
    let interval = inner.config.keepalive_interval;
    let timeout = inner.config.keepalive_timeout;
    let jitter = inner.config.shaping.keepalive_jitter;

    let mut ping_delay = jitter_interval(interval, jitter, &mut rng);
    let mut timeout_timer = tokio::time::interval(timeout);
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
                }
            }
            _ = shutdown_rx.changed() => return,
        }
    }
}
