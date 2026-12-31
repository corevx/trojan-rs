use std::sync::Arc;

use tokio::sync::watch;

/// RCU-style atomic snapshot holder for read-mostly runtime policy and credentials.
///
/// Readers call [`Self::load`] to obtain an owned `Arc<T>` snapshot without blocking
/// writers or holding locks across `.await` points. Writers build a complete replacement
/// `Arc<T>` off the hot path and publish it atomically via [`Self::store`].
///
/// Backed by `tokio::sync::watch` so it requires zero extra dependencies, works offline,
/// obeys `#![forbid(unsafe_code)]`, and supports async change notification via
/// [`Self::subscribe`]. Can be swapped internally to `arc_swap::ArcSwap` without
/// changing any caller API.
#[derive(Debug)]
pub struct HotSwap<T> {
    tx: watch::Sender<Arc<T>>,
    rx: watch::Receiver<Arc<T>>,
}

impl<T> Clone for HotSwap<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            rx: self.rx.clone(),
        }
    }
}

impl<T> HotSwap<T> {
    /// Creates a new `HotSwap` initialized with `initial`.
    pub fn new(initial: Arc<T>) -> Self {
        let (tx, rx) = watch::channel(initial);
        Self { tx, rx }
    }

    /// Loads a cloned `Arc<T>` snapshot of the current value.
    #[inline]
    pub fn load(&self) -> Arc<T> {
        Arc::clone(&self.rx.borrow())
    }

    /// Atomically publishes a new `Arc<T>` snapshot, returning the previous snapshot.
    pub fn store(&self, next: Arc<T>) -> Arc<T> {
        self.tx.send_replace(next)
    }

    /// Returns a `watch::Receiver` that notifies subscribers whenever a new snapshot is stored.
    pub fn subscribe(&self) -> watch::Receiver<Arc<T>> {
        self.tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_swap_load_and_store_preserves_old_snapshots() {
        let hot = HotSwap::new(Arc::new(42usize));
        let snap1 = hot.load();
        assert_eq!(*snap1, 42);

        let prev = hot.store(Arc::new(99usize));
        assert_eq!(*prev, 42);
        assert_eq!(*hot.load(), 99);
        // Existing snapshot held by an in-flight connection stays valid and unchanged.
        assert_eq!(*snap1, 42);
    }
}
