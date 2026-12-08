//! Per-extent HTTP write coalescing at the top of the per-extent sink chain.
//!
//! [`CoalescingSink`] sits above [`crate::network::ByteTally`] and
//! [`crate::heartbeat::ExtentHeartbeat`] (`transport -> CoalescingSink ->
//! ByteTally -> ExtentHeartbeat -> SourceTaggedSink -> ThrottledSink ->
//! HttpGridSink -> FileSink -> PartFile`).
//!
//! Placing coalescing above `ExtentHeartbeat` guarantees two properties at
//! once:
//! - **Strict crash consistency**: neither `ExtentHeartbeat` nor the grid
//!   bitmap observes buffered bytes until [`CoalescingSink`] flushes them
//!   through to disk, so persisted/recorded blocks never run ahead of bytes
//!   written via `pwrite_all`.
//! - **End-to-end per-chunk overhead compression**: small transport chunks
//!   (typically 16 KiB) merge into contiguous 256 KiB batches before entering
//!   all downstream accounting, rate-sampling, and blocking-I/O layers.
//!
//! Latency and fairness safeguards:
//! - The first non-empty chunk of every extent passes straight through without
//!   buffering so TTFB measurement, `ByteTally` progress reporting, and
//!   cut-attribution remain exact.
//! - When an attached [`HttpLimiter`] currently enforces a finite download
//!   rate limit (checked dynamically per write), any pending buffer is flushed
//!   first and writes pass straight through so fine-grained rate pacing is
//!   preserved even across hot-updated limits.
//! - Buffers flush whenever they reach `batch_bytes`, age past `max_age`,
//!   encounter a non-contiguous offset/segment, or reach a shrunk endgame
//!   [`ExtentLive::end_byte`] bound.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::future::BoxFuture;

use crate::coordinator::ExtentLive;
use crate::error::Result;
use crate::limiter::HttpLimiter;
use crate::traits::{SegId, SegmentSink};

/// Default per-extent coalescing batch target (256 KiB; 16 workers <= 4 MiB).
pub const DEFAULT_WRITE_COALESCE_BYTES: usize = 256 * 1024;

/// Default maximum buffer age before flushing a partially filled batch
/// (aligned with [`crate::rate`] minimum rate-sampling window to keep slow
/// streams responsive).
pub const DEFAULT_WRITE_COALESCE_MAX_AGE: Duration = Duration::from_millis(50);

/// Default upper bound on pooled coalescing buffers per task (20 × 256 KiB <= 5 MiB).
pub const DEFAULT_WRITE_BUF_POOL_CAP: usize = 20;

/// Bounded per-task recycling pool of coalescing write buffers.
///
/// Workers check out `Vec<u8>` buffers of `batch_bytes` capacity and wrap
/// flushed batches in [`Bytes::from_owner`] so that once the disk writer
/// finishes `pwrite_all` and drops the [`Bytes`], the allocation returns here
/// instead of churning cross-thread allocator magazines. Dropping the task
/// drops the pool and returns all memory to the allocator.
#[derive(Debug)]
pub struct WriteBufPool {
    free: Mutex<Vec<Vec<u8>>>,
    max_pooled: usize,
}

impl WriteBufPool {
    /// Create a bounded pool retaining at most `max_pooled` buffers.
    pub fn new(max_pooled: usize) -> Self {
        WriteBufPool {
            free: Mutex::new(Vec::new()),
            max_pooled,
        }
    }

    fn acquire(&self, cap: usize) -> Vec<u8> {
        let mut free = crate::lock(&self.free);
        if let Some(mut buf) = free.pop() {
            buf.clear();
            if buf.capacity() < cap {
                buf.reserve(cap - buf.len());
            }
            return buf;
        }
        drop(free);
        Vec::with_capacity(cap)
    }

    fn release(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 {
            return;
        }
        buf.clear();
        let mut free = crate::lock(&self.free);
        if free.len() < self.max_pooled {
            free.push(buf);
        }
    }

    #[cfg(test)]
    fn pooled_len(&self) -> usize {
        crate::lock(&self.free).len()
    }
}

impl Default for WriteBufPool {
    fn default() -> Self {
        Self::new(DEFAULT_WRITE_BUF_POOL_CAP)
    }
}

struct PooledBuf {
    buf: Vec<u8>,
    pool: Arc<WriteBufPool>,
}

impl AsRef<[u8]> for PooledBuf {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        self.pool.release(buf);
    }
}

struct BufferState {
    first_flushed: bool,
    buf: Vec<u8>,
    seg: SegId,
    start_off: u64,
    first_at: Option<Instant>,
}

impl BufferState {
    fn new() -> Self {
        BufferState {
            first_flushed: false,
            buf: Vec::new(),
            seg: SegId {
                source: 0,
                extent: 0,
            },
            start_off: 0,
            first_at: None,
        }
    }

    fn take_pending(&mut self, pool: Option<&Arc<WriteBufPool>>) -> Option<(SegId, u64, Bytes)> {
        if self.buf.is_empty() {
            self.first_at = None;
            return None;
        }
        let seg = self.seg;
        let off = self.start_off;
        let raw = std::mem::take(&mut self.buf);
        // Transfer unique Vec ownership into Bytes (returning to `pool` on
        // drop when pooled so writer-thread frees never churn allocator zones).
        let data = match pool {
            Some(pool) => Bytes::from_owner(PooledBuf {
                buf: raw,
                pool: Arc::clone(pool),
            }),
            None => Bytes::from(raw),
        };
        self.first_at = None;
        Some((seg, off, data))
    }
}

enum WriteAction {
    Buffered,
    Direct(SegId, u64, Bytes),
    FlushOne(SegId, u64, Bytes),
    FlushTwo((SegId, u64, Bytes), (SegId, u64, Bytes)),
}

/// Per-extent contiguous write coalescer wrapping a [`SegmentSink`].
pub struct CoalescingSink<'a> {
    inner: &'a dyn SegmentSink,
    batch_bytes: usize,
    max_age: Duration,
    limiter: Option<HttpLimiter>,
    live: Option<Arc<ExtentLive>>,
    pool: Option<Arc<WriteBufPool>>,
    state: Mutex<BufferState>,
}

impl<'a> CoalescingSink<'a> {
    /// Construct a coalescing sink with explicit batch size and max-age limits.
    ///
    /// Setting `batch_bytes == 0` disables buffering and turns every write into
    /// an immediate pass-through.
    pub fn new(
        inner: &'a dyn SegmentSink,
        batch_bytes: usize,
        max_age: Duration,
        limiter: Option<HttpLimiter>,
        live: Option<Arc<ExtentLive>>,
    ) -> Self {
        CoalescingSink {
            inner,
            batch_bytes,
            max_age,
            limiter,
            live,
            pool: None,
            state: Mutex::new(BufferState::new()),
        }
    }

    /// Attach a per-task [`WriteBufPool`] so flushed buffers recycle back to
    /// workers after disk writes finish.
    pub fn with_pool(mut self, pool: Arc<WriteBufPool>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Construct a coalescing sink using default batch parameters when
    /// `enabled` is `true`, or pure pass-through when `enabled` is `false`.
    pub fn with_defaults(
        inner: &'a dyn SegmentSink,
        enabled: bool,
        limiter: Option<HttpLimiter>,
        live: Option<Arc<ExtentLive>>,
    ) -> Self {
        let batch_bytes = if enabled {
            DEFAULT_WRITE_COALESCE_BYTES
        } else {
            0
        };
        Self::new(
            inner,
            batch_bytes,
            DEFAULT_WRITE_COALESCE_MAX_AGE,
            limiter,
            live,
        )
    }

    /// Flush any pending buffered bytes to the inner sink.
    pub async fn flush(&self) -> Result<()> {
        let pending = {
            let mut state = crate::lock(&self.state);
            state.take_pending(self.pool.as_ref())
        };
        if let Some((seg, off, bytes)) = pending {
            self.inner.write_at(seg, off, bytes).await?;
        }
        Ok(())
    }

    /// Discard any pending buffered bytes without writing them downstream.
    ///
    /// Used on fetch error, cancellation, or write-right loss so unconfirmed
    /// or stolen tail bytes are never flushed to disk.
    pub fn discard(&self) {
        let mut state = crate::lock(&self.state);
        let old = std::mem::take(&mut state.buf);
        state.first_at = None;
        drop(state);
        if let Some(pool) = &self.pool {
            pool.release(old);
        }
    }
}

impl SegmentSink for CoalescingSink<'_> {
    fn write_at(&self, seg: SegId, off: u64, bytes: Bytes) -> BoxFuture<'_, Result<()>> {
        if self.batch_bytes == 0 {
            return self.inner.write_at(seg, off, bytes);
        }

        let bypass = bytes.is_empty()
            || self
                .limiter
                .as_ref()
                .is_some_and(HttpLimiter::is_down_limited);

        let action = {
            let mut state = crate::lock(&self.state);
            if bypass {
                if !bytes.is_empty() {
                    state.first_flushed = true;
                }
                match state.take_pending(self.pool.as_ref()) {
                    Some(pending) => WriteAction::FlushTwo(pending, (seg, off, bytes)),
                    None => WriteAction::Direct(seg, off, bytes),
                }
            } else if !state.first_flushed {
                state.first_flushed = true;
                WriteAction::Direct(seg, off, bytes)
            } else {
                let non_contiguous = !state.buf.is_empty()
                    && (state.seg != seg
                        || state.start_off.saturating_add(state.buf.len() as u64) != off);
                let would_overflow = !state.buf.is_empty()
                    && state.buf.len().saturating_add(bytes.len()) > self.batch_bytes;
                let prior = if non_contiguous || would_overflow {
                    state.take_pending(self.pool.as_ref())
                } else {
                    None
                };

                if state.buf.is_empty() && bytes.len() >= self.batch_bytes {
                    match prior {
                        Some(p) => WriteAction::FlushTwo(p, (seg, off, bytes)),
                        None => WriteAction::Direct(seg, off, bytes),
                    }
                } else {
                    if state.buf.is_empty() {
                        state.seg = seg;
                        state.start_off = off;
                        state.first_at = Some(Instant::now());
                        state.buf = match &self.pool {
                            Some(pool) => pool.acquire(self.batch_bytes),
                            None => Vec::with_capacity(self.batch_bytes),
                        };
                    }
                    state.buf.extend_from_slice(&bytes);

                    let size_ready = state.buf.len() >= self.batch_bytes;
                    let age_ready = state.first_at.is_some_and(|t| t.elapsed() >= self.max_age);
                    let bound_ready = self.live.as_ref().is_some_and(|l| {
                        state.start_off.saturating_add(state.buf.len() as u64) >= l.end_byte()
                    });

                    let ready = if size_ready || age_ready || bound_ready {
                        state.take_pending(self.pool.as_ref())
                    } else {
                        None
                    };

                    match (prior, ready) {
                        (Some(p), Some(r)) => WriteAction::FlushTwo(p, r),
                        (Some(p), None) => WriteAction::FlushOne(p.0, p.1, p.2),
                        (None, Some(r)) => WriteAction::FlushOne(r.0, r.1, r.2),
                        (None, None) => WriteAction::Buffered,
                    }
                }
            }
        };

        match action {
            WriteAction::Buffered => Box::pin(std::future::ready(Ok(()))),
            WriteAction::Direct(s, o, b) | WriteAction::FlushOne(s, o, b) => {
                self.inner.write_at(s, o, b)
            }
            WriteAction::FlushTwo((s1, o1, b1), (s2, o2, b2)) => Box::pin(async move {
                self.inner.write_at(s1, o1, b1).await?;
                self.inner.write_at(s2, o2, b2).await
            }),
        }
    }

    fn complete_block(&self, block: u64) -> BoxFuture<'_, Result<()>> {
        self.inner.complete_block(block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grid::{BlockGrid, MIN_BLOCK_SIZE};
    use crate::heartbeat::ExtentHeartbeat;
    use crate::scheduler::{GuidedConfig, GuidedPlan};
    use std::sync::Mutex as StdMutex;
    use taiji_io::rate_limit::{LimiterPair, LimiterSet};

    const CHUNK: usize = 16 * 1024;

    #[derive(Default)]
    struct CaptureSink {
        writes: StdMutex<Vec<(SegId, u64, Bytes)>>,
        blocks: StdMutex<Vec<u64>>,
    }

    impl CaptureSink {
        fn writes(&self) -> Vec<(SegId, u64, Bytes)> {
            self.writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        fn blocks(&self) -> Vec<u64> {
            self.blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        fn reassemble(&self, total: usize) -> Vec<u8> {
            let mut out = vec![0u8; total];
            for (_, off, data) in self.writes() {
                let start = off as usize;
                out[start..start + data.len()].copy_from_slice(&data);
            }
            out
        }
    }

    impl SegmentSink for CaptureSink {
        fn write_at(&self, seg: SegId, off: u64, bytes: Bytes) -> BoxFuture<'_, Result<()>> {
            self.writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((seg, off, bytes));
            Box::pin(std::future::ready(Ok(())))
        }

        fn complete_block(&self, block: u64) -> BoxFuture<'_, Result<()>> {
            self.blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(block);
            Box::pin(std::future::ready(Ok(())))
        }
    }

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
            .collect()
    }

    fn seg_id(source: u32, extent: u64) -> SegId {
        SegId { source, extent }
    }

    #[tokio::test]
    async fn coalescing_reduces_writes_and_preserves_exact_bytes() {
        const TOTAL: usize = 64 * CHUNK; // 1 MiB
        let payload = pattern_bytes(TOTAL);
        let inner = CaptureSink::default();
        let sink = CoalescingSink::with_defaults(&inner, true, None, None);
        let seg = seg_id(0, 1);

        for i in 0..64 {
            let off = i * CHUNK;
            sink.write_at(
                seg,
                off as u64,
                Bytes::copy_from_slice(&payload[off..off + CHUNK]),
            )
            .await
            .unwrap_or_else(|e| panic!("write_at {i}: {e}"));
        }
        // Before final flush: chunk #1 (16 KiB) + 3 full 256 KiB batches = 4 writes.
        assert_eq!(inner.writes().len(), 4);

        sink.flush().await.unwrap_or_else(|e| panic!("flush: {e}"));
        let writes = inner.writes();
        assert_eq!(
            writes.len(),
            5,
            "64 x 16 KiB should coalesce into 5 writes (16K + 3x256K + 240K)"
        );
        let sizes: Vec<usize> = writes.iter().map(|(_, _, b)| b.len()).collect();
        assert_eq!(
            sizes,
            vec![
                CHUNK,
                DEFAULT_WRITE_COALESCE_BYTES,
                DEFAULT_WRITE_COALESCE_BYTES,
                DEFAULT_WRITE_COALESCE_BYTES,
                15 * CHUNK,
            ]
        );
        let offsets: Vec<u64> = writes.iter().map(|(_, o, _)| *o).collect();
        assert_eq!(
            offsets,
            vec![
                0,
                CHUNK as u64,
                (CHUNK + DEFAULT_WRITE_COALESCE_BYTES) as u64,
                (CHUNK + 2 * DEFAULT_WRITE_COALESCE_BYTES) as u64,
                (CHUNK + 3 * DEFAULT_WRITE_COALESCE_BYTES) as u64,
            ]
        );
        assert_eq!(inner.reassemble(TOTAL), payload);
    }

    #[tokio::test]
    async fn disabled_coalescing_forwards_one_to_one() {
        const TOTAL: usize = 64 * CHUNK;
        let payload = pattern_bytes(TOTAL);
        let inner = CaptureSink::default();
        let sink = CoalescingSink::with_defaults(&inner, false, None, None);
        let seg = seg_id(0, 2);

        for i in 0..64 {
            let off = i * CHUNK;
            sink.write_at(
                seg,
                off as u64,
                Bytes::copy_from_slice(&payload[off..off + CHUNK]),
            )
            .await
            .unwrap_or_else(|e| panic!("write_at {i}: {e}"));
        }
        sink.flush().await.unwrap_or_else(|e| panic!("flush: {e}"));

        let writes = inner.writes();
        assert_eq!(writes.len(), 64, "disabled coalescing must forward 1:1");
        assert_eq!(inner.reassemble(TOTAL), payload);
    }

    #[tokio::test]
    async fn non_contiguous_write_flushes_pending_before_buffering_new_range() {
        let inner = CaptureSink::default();
        let sink = CoalescingSink::with_defaults(&inner, true, None, None);
        let seg = seg_id(0, 3);
        let c1 = Bytes::from(vec![1u8; CHUNK]);
        let c2 = Bytes::from(vec![2u8; CHUNK]);
        let c3 = Bytes::from(vec![3u8; CHUNK]);

        // Chunk #1 passes straight through.
        sink.write_at(seg, 0, c1.clone())
            .await
            .unwrap_or_else(|e| panic!("c1: {e}"));
        assert_eq!(inner.writes().len(), 1);

        // Chunk #2 is buffered at [16K..32K).
        sink.write_at(seg, CHUNK as u64, c2.clone())
            .await
            .unwrap_or_else(|e| panic!("c2: {e}"));
        assert_eq!(inner.writes().len(), 1);

        // Non-contiguous write at [100K..116K) flushes [16K..32K) first and buffers [100K..116K).
        let gap_off = 100 * 1024u64;
        sink.write_at(seg, gap_off, c3.clone())
            .await
            .unwrap_or_else(|e| panic!("c3: {e}"));
        let mid = inner.writes();
        assert_eq!(mid.len(), 2);
        assert_eq!(mid[1], (seg, CHUNK as u64, c2));

        // Final flush delivers [100K..116K) at its exact offset.
        sink.flush().await.unwrap_or_else(|e| panic!("flush: {e}"));
        let final_writes = inner.writes();
        assert_eq!(final_writes.len(), 3);
        assert_eq!(final_writes[0], (seg, 0, c1));
        assert_eq!(final_writes[2], (seg, gap_off, c3));
    }

    #[tokio::test]
    async fn max_age_triggers_flush_before_batch_threshold() {
        let inner = CaptureSink::default();
        let max_age = Duration::from_millis(30);
        let sink = CoalescingSink::new(&inner, DEFAULT_WRITE_COALESCE_BYTES, max_age, None, None);
        let seg = seg_id(0, 4);
        let c1 = Bytes::from(vec![11u8; CHUNK]);
        let c2 = Bytes::from(vec![22u8; CHUNK]);
        let c3 = Bytes::from(vec![33u8; CHUNK]);

        // Chunk #1 passes through.
        sink.write_at(seg, 0, c1.clone())
            .await
            .unwrap_or_else(|e| panic!("c1: {e}"));
        assert_eq!(inner.writes().len(), 1);

        // Chunk #2 opens the buffer.
        sink.write_at(seg, CHUNK as u64, c2.clone())
            .await
            .unwrap_or_else(|e| panic!("c2: {e}"));
        assert_eq!(inner.writes().len(), 1);

        // Wait past max_age, then write chunk #3 -> flushes [c2 + c3] together.
        tokio::time::sleep(max_age + Duration::from_millis(15)).await;
        sink.write_at(seg, (2 * CHUNK) as u64, c3.clone())
            .await
            .unwrap_or_else(|e| panic!("c3: {e}"));

        let writes = inner.writes();
        assert_eq!(writes.len(), 2, "max_age must flush buffered [c2 + c3]");
        assert_eq!(writes[1].1, CHUNK as u64);
        let mut expected = Vec::with_capacity(2 * CHUNK);
        expected.extend_from_slice(&c2);
        expected.extend_from_slice(&c3);
        assert_eq!(writes[1].2.as_ref(), expected.as_slice());
    }

    #[tokio::test]
    async fn rate_limited_bypass_and_hot_toggle() {
        let seg = seg_id(0, 5);
        // Finite download limit -> immediate 1:1 pass-through.
        let limits = Arc::new(LimiterSet {
            global: LimiterPair::new(0, 0),
            per_torrent: LimiterPair::new(128 * 1024, 0),
        });
        let limiter = HttpLimiter::new(Some(Arc::clone(&limits)));
        assert!(limiter.is_down_limited());

        let inner = CaptureSink::default();
        let sink = CoalescingSink::with_defaults(&inner, true, Some(limiter.clone()), None);
        for i in 0..8 {
            sink.write_at(seg, (i * CHUNK) as u64, Bytes::from(vec![i as u8; CHUNK]))
                .await
                .unwrap_or_else(|e| panic!("limited write {i}: {e}"));
        }
        assert_eq!(
            inner.writes().len(),
            8,
            "rate-limited writes must pass straight through 1:1"
        );

        // Hot-clear limit to unlimited -> coalescing engages immediately.
        limits.per_torrent.down.set_rate(0);
        assert!(!limiter.is_down_limited());
        for i in 8..12 {
            sink.write_at(seg, (i * CHUNK) as u64, Bytes::from(vec![i as u8; CHUNK]))
                .await
                .unwrap_or_else(|e| panic!("unlimited write {i}: {e}"));
        }
        assert_eq!(
            inner.writes().len(),
            8,
            "once unlimited, sub-batch chunks must buffer"
        );

        // Hot-re-enable limit -> flushes buffered [8..12) first, then forwards chunk #12 in order.
        limits.per_torrent.down.set_rate(64 * 1024);
        assert!(limiter.is_down_limited());
        sink.write_at(seg, (12 * CHUNK) as u64, Bytes::from(vec![12u8; CHUNK]))
            .await
            .unwrap_or_else(|e| panic!("relimited write 12: {e}"));
        let writes = inner.writes();
        assert_eq!(writes.len(), 10);
        assert_eq!(writes[8].1, (8 * CHUNK) as u64);
        assert_eq!(writes[8].2.len(), 4 * CHUNK);
        assert_eq!(writes[9].1, (12 * CHUNK) as u64);
        assert_eq!(writes[9].2.len(), CHUNK);
    }

    #[tokio::test]
    async fn endgame_live_bound_flushes_immediately() {
        let inner = CaptureSink::default();
        let live = Arc::new(ExtentLive::new(0, 1024 * 1024));
        let sink = CoalescingSink::with_defaults(&inner, true, None, Some(Arc::clone(&live)));
        let seg = seg_id(0, 6);

        // Chunk #1 [0..16K) passes through; chunks #2..#3 [16K..48K) buffer.
        for i in 0..3 {
            sink.write_at(seg, (i * CHUNK) as u64, Bytes::from(vec![i as u8; CHUNK]))
                .await
                .unwrap_or_else(|e| panic!("write {i}: {e}"));
        }
        assert_eq!(inner.writes().len(), 1);

        // Midpoint split shrinks the live end bound to 64 KiB.
        live.shrink_end((4 * CHUNK) as u64);
        // Chunk #4 [48K..64K) reaches live.end_byte() and must flush immediately.
        sink.write_at(seg, (3 * CHUNK) as u64, Bytes::from(vec![3u8; CHUNK]))
            .await
            .unwrap_or_else(|e| panic!("write 3: {e}"));

        let writes = inner.writes();
        assert_eq!(
            writes.len(),
            2,
            "reaching shrunk ExtentLive::end_byte must flush immediately"
        );
        assert_eq!(writes[1].1, CHUNK as u64);
        assert_eq!(writes[1].2.len(), 3 * CHUNK);
    }

    #[tokio::test]
    async fn discard_drops_buffered_bytes_without_writing_to_inner() {
        let inner = CaptureSink::default();
        let sink = CoalescingSink::with_defaults(&inner, true, None, None);
        let seg = seg_id(0, 7);

        sink.write_at(seg, 0, Bytes::from(vec![1u8; CHUNK]))
            .await
            .unwrap_or_else(|e| panic!("c1: {e}"));
        sink.write_at(seg, CHUNK as u64, Bytes::from(vec![2u8; CHUNK]))
            .await
            .unwrap_or_else(|e| panic!("c2: {e}"));
        sink.write_at(seg, (2 * CHUNK) as u64, Bytes::from(vec![3u8; CHUNK]))
            .await
            .unwrap_or_else(|e| panic!("c3: {e}"));
        assert_eq!(inner.writes().len(), 1);

        sink.discard();
        sink.flush().await.unwrap_or_else(|e| panic!("flush: {e}"));
        assert_eq!(
            inner.writes().len(),
            1,
            "discarded bytes must never reach the inner sink"
        );
    }

    #[tokio::test]
    async fn large_single_chunk_passes_through_without_buffering() {
        let inner = CaptureSink::default();
        let sink = CoalescingSink::with_defaults(&inner, true, None, None);
        let seg = seg_id(0, 8);

        // Chunk #1 passes through.
        sink.write_at(seg, 0, Bytes::from(vec![1u8; CHUNK]))
            .await
            .unwrap_or_else(|e| panic!("c1: {e}"));
        // Large chunk >= batch_bytes passes straight through without buffering.
        let big = Bytes::from(vec![9u8; DEFAULT_WRITE_COALESCE_BYTES]);
        sink.write_at(seg, CHUNK as u64, big.clone())
            .await
            .unwrap_or_else(|e| panic!("big: {e}"));
        let writes = inner.writes();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[1], (seg, CHUNK as u64, big));
    }

    #[tokio::test]
    async fn crash_consistency_with_extent_heartbeat() {
        // 1 block of MIN_BLOCK_SIZE (256 KiB) split into 16 x 16 KiB chunks.
        // With batch_bytes = 256 KiB:
        // - chunk #1 (16 KiB) passes through immediately -> hb sees 16 KiB, block 0 incomplete;
        // - chunks #2..#15 (224 KiB) sit inside CoalescingSink -> hb STILL sees only 16 KiB,
        //   live.written_end() == 16 KiB, and block 0 is NOT completed;
        // - chunk #16 arrives (240 KiB buffered, still < 256 KiB, live=None) -> STILL buffered
        //   and block 0 STILL NOT completed;
        // - flush() delivers the 240 KiB -> hb sees full 256 KiB and completes block 0.
        let bs = MIN_BLOCK_SIZE; // 256 KiB
        let total = bs;
        let grid = BlockGrid::new(bs, total).unwrap_or_else(|e| panic!("grid: {e}"));
        let plan = GuidedPlan::build(
            total,
            &GuidedConfig {
                block_size: bs,
                max_chunk: bs,
                ..GuidedConfig::default()
            },
            &|b| grid.is_recorded(b),
        )
        .unwrap_or_else(|e| panic!("plan: {e}"));

        let disk = Arc::new(CaptureSink::default());
        let (coord, actor) = crate::coordinator::spawn_dynamic(
            "8000000000009901",
            grid,
            plan,
            Arc::clone(&disk) as Arc<dyn SegmentSink>,
            1,
            Duration::from_secs(10),
            crate::aimd::AimdConfig::new(1),
        );
        let alloc = coord
            .acquire(0)
            .await
            .unwrap_or_else(|e| panic!("acquire: {e}"))
            .unwrap_or_else(|| panic!("alloc expected"));
        let live = coord.extent_live(alloc.seg.extent);
        let hb = ExtentHeartbeat::with_end_and_live(
            coord.clone(),
            0,
            alloc.seg.extent,
            alloc.extent.start,
            alloc.extent.end(),
            bs,
            live.clone(),
            Arc::clone(&disk) as Arc<dyn SegmentSink>,
        );
        // Pass live = None to CoalescingSink here so chunk #16 stays buffered until explicit flush(),
        // verifying that buffered bytes never advance ExtentHeartbeat or complete blocks early.
        let coalescer = CoalescingSink::with_defaults(&hb, true, None, None);

        let payload = pattern_bytes(total as usize);
        let chunks = (total as usize) / CHUNK;
        assert_eq!(chunks, 16);

        // Chunk #1 passes straight through.
        coalescer
            .write_at(alloc.seg, 0, Bytes::copy_from_slice(&payload[..CHUNK]))
            .await
            .unwrap_or_else(|e| panic!("chunk 0: {e}"));
        assert_eq!(hb.written_bytes(), CHUNK as u64);
        assert_eq!(live.as_ref().map(|l| l.written_end()), Some(CHUNK as u64));
        assert!(disk.blocks().is_empty());

        // Chunks #2..#16 buffer inside CoalescingSink: ExtentHeartbeat must see ZERO progress
        // beyond chunk #1 and must NOT complete block 0 before flush().
        for i in 1..chunks {
            let off = i * CHUNK;
            coalescer
                .write_at(
                    alloc.seg,
                    off as u64,
                    Bytes::copy_from_slice(&payload[off..off + CHUNK]),
                )
                .await
                .unwrap_or_else(|e| panic!("chunk {i}: {e}"));
        }
        assert_eq!(
            hb.written_bytes(),
            CHUNK as u64,
            "buffered bytes must not advance ExtentHeartbeat before flush"
        );
        assert_eq!(
            live.as_ref().map(|l| l.written_end()),
            Some(CHUNK as u64),
            "buffered bytes must not advance ExtentLive::written_end before flush"
        );
        assert!(
            disk.blocks().is_empty(),
            "block 0 must not be marked complete while tail bytes remain buffered"
        );

        // Explicit flush delivers the remaining 240 KiB to ExtentHeartbeat -> disk -> complete_block(0).
        coalescer
            .flush()
            .await
            .unwrap_or_else(|e| panic!("flush: {e}"));
        hb.flush().await;
        assert_eq!(hb.written_bytes(), total);
        assert_eq!(live.as_ref().map(|l| l.written_end()), Some(total));
        assert_eq!(disk.reassemble(total as usize), payload);
        assert_eq!(disk.blocks(), vec![0]);

        drop(coalescer);
        drop(hb);
        drop(coord);
        actor
            .await
            .unwrap_or_else(|e| panic!("actor join: {e}"))
            .unwrap_or_else(|e| panic!("actor result: {e}"));
    }

    #[tokio::test]
    async fn pooled_buffers_recycle_across_flushes_without_growth() {
        /// Sink that drops each incoming `Bytes` immediately (simulating `PartFile`).
        struct DropSink {
            writes: std::sync::atomic::AtomicUsize,
            bytes: std::sync::atomic::AtomicU64,
        }
        impl SegmentSink for DropSink {
            fn write_at(&self, _seg: SegId, _off: u64, bytes: Bytes) -> BoxFuture<'_, Result<()>> {
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.bytes
                    .fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                drop(bytes);
                Box::pin(std::future::ready(Ok(())))
            }
            fn complete_block(&self, _block: u64) -> BoxFuture<'_, Result<()>> {
                Box::pin(std::future::ready(Ok(())))
            }
        }

        let inner = DropSink {
            writes: std::sync::atomic::AtomicUsize::new(0),
            bytes: std::sync::atomic::AtomicU64::new(0),
        };
        let pool = Arc::new(WriteBufPool::new(4));
        let sink =
            CoalescingSink::with_defaults(&inner, true, None, None).with_pool(Arc::clone(&pool));
        let seg = SegId {
            source: 0,
            extent: 1,
        };
        // Feed 10 batches worth of 16 KiB chunks sequentially; each batch
        // drops immediately in DropSink and returns its Vec to `pool`, so
        // at most 1 buffer ever accumulates in the pool.
        let chunk = Bytes::from(vec![0xAB; 16 * 1024]);
        for i in 0u64..161 {
            sink.write_at(seg, i * 16 * 1024, chunk.clone())
                .await
                .unwrap_or_else(|e| panic!("write {i}: {e}"));
        }
        sink.flush().await.unwrap_or_else(|e| panic!("flush: {e}"));
        assert_eq!(
            inner.bytes.load(std::sync::atomic::Ordering::Relaxed),
            161 * 16 * 1024
        );
        assert_eq!(pool.pooled_len(), 1);
    }
}
