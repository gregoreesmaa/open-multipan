// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity, zero-allocation, lock-free SPSC byte and frame ring buffer.
//!
//! Uses `core::sync::atomic` (`Acquire`/`Release` ordering) with monotonic
//! double-wrapped indices (`0..2*N`) so all `N` bytes of storage are usable
//! without requiring `N` to be a power of two.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Errors returned by [`SpscRing`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    /// The ring does not have enough free space for the requested write.
    Full,
    /// The ring does not contain a complete frame to read.
    Empty,
    /// Frame payload exceeds the maximum representable 16-bit frame length (`u16::MAX`).
    FrameTooLarge,
    /// Caller-supplied output buffer is smaller than the queued frame.
    BufferTooSmall {
        /// Exact payload length required to pop the next frame.
        needed: usize,
    },
    /// Internal framing metadata was inconsistent (e.g., mixed raw byte & frame usage).
    Corrupted,
}

impl core::fmt::Display for RingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Full => f.write_str("ring buffer full"),
            Self::Empty => f.write_str("ring buffer empty"),
            Self::FrameTooLarge => f.write_str("frame payload exceeds u16::MAX"),
            Self::BufferTooSmall { needed } => {
                write!(f, "output buffer too small (needed {needed} bytes)")
            }
            Self::Corrupted => f.write_str("corrupted ring frame metadata"),
        }
    }
}

impl core::error::Error for RingError {}

/// High-water-mark backpressure state reported by [`SpscRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackpressureState {
    /// Fill level is strictly below the configured high-water mark.
    Normal,
    /// Fill level has reached or exceeded the high-water mark, but space remains.
    HighWater,
    /// Ring is completely full (`free() == 0`).
    Full,
}

/// Cache-line-aligned wrapper preventing dual-core false sharing between
/// producer-written and consumer-written atomic cursors.
///
/// Uses 32-byte alignment on 32-bit MCUs (matching ESP32-S3 Xtensa LX7 32 B D-cache
/// lines) and 64-byte alignment on 64-bit SMP hosts.
#[cfg_attr(target_pointer_width = "64", repr(align(64)))]
#[cfg_attr(not(target_pointer_width = "64"), repr(align(32)))]
struct CachePadded<T>(T);

/// Producer-owned atomic cursors placed together on a dedicated cache line.
struct ProducerMeta {
    /// Producer write cursor in `0..(2 * N)`.
    tail: AtomicUsize,
    /// Peak observed occupancy in bytes (monotonic telemetry).
    peak_used: AtomicUsize,
}

/// Fixed-capacity, zero-allocation, lock-free single-producer single-consumer
/// byte and length-delimited frame ring buffer.
///
/// # Concurrency Contract
///
/// `SpscRing` is `Send` and deliberately `!Sync`. For concurrent lock-free SPSC
/// use across two threads or ISR/main contexts, call [`SpscRing::split`] to obtain
/// a unique `(`[`SpscProducer`]`, `[`SpscConsumer`]`)` pair — each handle is `Send`
/// and `!Sync`, enforcing the single-producer / single-consumer invariant at compile time.
pub struct SpscRing<const N: usize> {
    /// Consumer read cursor in `0..(2 * N)` on its own 64-byte cache line.
    head: CachePadded<AtomicUsize>,
    /// Producer write cursor and peak telemetry on a separate 64-byte cache line.
    producer: CachePadded<ProducerMeta>,
    /// High-water-mark threshold in bytes.
    high_water: usize,
    buf: UnsafeCell<[u8; N]>,
}

// SAFETY: Owning an `SpscRing` exclusively allows moving it across threads.
// Concurrent SPSC sharing is mediated solely through `split(&mut self)`.
unsafe impl<const N: usize> Send for SpscRing<N> {}

/// Single-producer handle returned by [`SpscRing::split`].
///
/// Implements `Send` (not `Sync`) so at most one producer can push concurrently
/// with a single [`SpscConsumer`].
pub struct SpscProducer<'a, const N: usize> {
    ring: &'a SpscRing<N>,
    cached_head: usize,
}

/// Single-consumer handle returned by [`SpscRing::split`].
///
/// Implements `Send` (not `Sync`) so at most one consumer can pop concurrently
/// with a single [`SpscProducer`].
pub struct SpscConsumer<'a, const N: usize> {
    ring: &'a SpscRing<N>,
    cached_tail: usize,
}

// SAFETY: `SpscRing::split(&mut self)` borrows the ring mutably and hands out
// exactly one `SpscProducer` (exclusive writer to `tail` and free slots) and
// one `SpscConsumer` (exclusive writer to `head` and reader of occupied slots).
// Neither handle implements `Sync`.
unsafe impl<const N: usize> Send for SpscProducer<'_, N> {}
unsafe impl<const N: usize> Send for SpscConsumer<'_, N> {}

impl<const N: usize> SpscRing<N> {
    /// Creates an empty ring buffer with a default high-water mark at 75% of `N`.
    pub const fn new() -> Self {
        const {
            assert!(N <= usize::MAX / 4);
        }
        let default_hw = (N * 3) / 4;
        Self::with_high_water(if default_hw == 0 && N > 0 {
            N
        } else {
            default_hw
        })
    }

    /// Creates an empty ring buffer with an explicit high-water-mark threshold in bytes.
    ///
    /// Threshold values greater than `N` are clamped to `N`.
    pub const fn with_high_water(high_water: usize) -> Self {
        const {
            assert!(N <= usize::MAX / 4);
        }
        let clamped = if high_water > N { N } else { high_water };
        Self {
            head: CachePadded(AtomicUsize::new(0)),
            producer: CachePadded(ProducerMeta {
                tail: AtomicUsize::new(0),
                peak_used: AtomicUsize::new(0),
            }),
            high_water: clamped,
            buf: UnsafeCell::new([0u8; N]),
        }
    }

    /// Initializes an [`SpscRing`] in place at `dst` with the default high-water mark
    /// (75% of `N`) without constructing a temporary `[u8; N]` buffer on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `SpscRing<N>`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place(dst: *mut Self) {
        const {
            assert!(N <= usize::MAX / 4);
        }
        let default_hw = (N * 3) / 4;
        let hw = if default_hw == 0 && N > 0 {
            N
        } else {
            default_hw
        };
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned,
        // and points to uninitialized or already-dropped memory.
        unsafe {
            Self::init_in_place_with_high_water(dst, hw);
        }
    }

    /// Initializes an [`SpscRing`] in place at `dst` with an explicit high-water-mark
    /// threshold in bytes (clamped to `N`) without constructing `[u8; N]` on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `SpscRing<N>`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place_with_high_water(dst: *mut Self, high_water: usize) {
        const {
            assert!(N <= usize::MAX / 4);
        }
        let clamped = if high_water > N { N } else { high_water };
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned, and points to
        // uninitialized or already-dropped memory. Each field is initialized exactly once via
        // `addr_of_mut!` without materializing `&mut Self` or `[0u8; N]` on the stack.
        unsafe {
            core::ptr::addr_of_mut!((*dst).head).write(CachePadded(AtomicUsize::new(0)));
            core::ptr::addr_of_mut!((*dst).producer).write(CachePadded(ProducerMeta {
                tail: AtomicUsize::new(0),
                peak_used: AtomicUsize::new(0),
            }));
            core::ptr::addr_of_mut!((*dst).high_water).write(clamped);
            core::ptr::write_bytes(core::ptr::addr_of_mut!((*dst).buf).cast::<u8>(), 0, N);
        }
    }

    /// Total byte capacity `N`.
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Configured high-water-mark threshold in bytes.
    #[inline]
    pub const fn high_water_threshold(&self) -> usize {
        self.high_water
    }

    /// Splits the ring into a statically-enforced single-producer / single-consumer pair.
    #[inline]
    pub fn split(&mut self) -> (SpscProducer<'_, N>, SpscConsumer<'_, N>) {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Relaxed);
        (
            SpscProducer {
                ring: self,
                cached_head: head,
            },
            SpscConsumer {
                ring: self,
                cached_tail: tail,
            },
        )
    }

    /// Number of bytes currently stored in the ring.
    #[inline]
    pub fn len(&self) -> usize {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Relaxed);
        Self::distance(head, tail).min(N)
    }

    /// Returns `true` if no bytes are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.head.0.load(Ordering::Relaxed) == self.producer.0.tail.load(Ordering::Relaxed)
    }

    /// Returns `true` if no free byte capacity remains.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.len() == N
    }

    /// Number of free bytes available for writing.
    #[inline]
    pub fn free(&self) -> usize {
        N.saturating_sub(self.len())
    }

    /// Peak occupancy observed since creation or last [`reset`](Self::reset).
    #[inline]
    pub fn peak_used(&self) -> usize {
        self.producer.0.peak_used.load(Ordering::Relaxed)
    }

    /// Returns `true` if current occupancy is at or above the high-water mark.
    #[inline]
    pub fn is_high_water(&self) -> bool {
        N > 0 && self.len() >= self.high_water
    }

    /// Current backpressure state based on fill level and high-water mark.
    #[inline]
    pub fn backpressure(&self) -> BackpressureState {
        let used = self.len();
        if used >= N {
            BackpressureState::Full
        } else if used >= self.high_water {
            BackpressureState::HighWater
        } else {
            BackpressureState::Normal
        }
    }

    /// Current fill level as an integer percentage (`0..=100`).
    #[inline]
    pub fn fill_percent(&self) -> u8 {
        if N == 0 {
            return 100;
        }
        if N <= usize::MAX / 100 {
            ((self.len() * 100) / N).min(100) as u8
        } else {
            (((self.len() as u128) * 100) / (N as u128)).min(100) as u8
        }
    }

    /// Resets the ring buffer with exclusive access, clearing contents and peak telemetry.
    pub fn reset(&mut self) {
        self.head.0.store(0, Ordering::Relaxed);
        self.producer.0.tail.store(0, Ordering::Relaxed);
        self.producer.0.peak_used.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot of the producer's current write cursor (`tail`).
    #[inline]
    pub fn tail_snapshot(&self) -> usize {
        self.producer.0.tail.load(Ordering::Relaxed)
    }

    /// Consumer-side lock-free flush: drops all currently queued bytes/frames.
    ///
    /// Safe to call from the consumer context without interrupting a concurrent producer.
    #[inline]
    pub fn flush_consumer(&self) {
        let tail = self.producer.0.tail.load(Ordering::Acquire);
        self.head.0.store(tail, Ordering::Release);
    }

    /// Consumer-side lock-free partial flush: advances `head` to `target_tail`
    /// only if `target_tail` lies within the currently occupied range `[head, tail]`.
    #[inline]
    pub fn flush_consumer_to(&self, target_tail: usize) {
        if N == 0 || target_tail >= 2 * N {
            return;
        }
        let cur_head = self.head.0.load(Ordering::Relaxed);
        let cur_tail = self.producer.0.tail.load(Ordering::Acquire);
        if Self::distance(cur_head, target_tail) <= Self::distance(cur_head, cur_tail) {
            self.head.0.store(target_tail, Ordering::Release);
        }
    }

    /// Pushes a single byte into the ring (producer side).
    #[inline]
    pub fn push_byte(&self, byte: u8) -> Result<(), RingError> {
        let tail = self.producer.0.tail.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let used = Self::distance(head, tail);
        if used >= N {
            return Err(RingError::Full);
        }

        self.write_byte_at(tail, byte);

        let next_tail = Self::advance(tail, 1);
        self.producer.0.tail.store(next_tail, Ordering::Release);
        self.record_peak(used + 1);
        Ok(())
    }

    /// Pops a single byte from the ring (consumer side).
    #[inline]
    pub fn pop_byte(&self) -> Option<u8> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }

        let byte = self.read_byte_at(head);

        let next_head = Self::advance(head, 1);
        self.head.0.store(next_head, Ordering::Release);
        Some(byte)
    }

    /// Pushes all bytes from `data` atomically, or returns `Err(RingError::Full)` without writing.
    #[inline]
    pub fn push_slice(&self, data: &[u8]) -> Result<(), RingError> {
        if data.is_empty() {
            return Ok(());
        }
        let tail = self.producer.0.tail.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let used = Self::distance(head, tail);
        if N.saturating_sub(used) < data.len() {
            return Err(RingError::Full);
        }

        self.write_at(tail, data);
        let next_tail = Self::advance(tail, data.len());
        self.producer.0.tail.store(next_tail, Ordering::Release);
        self.record_peak(used + data.len());
        Ok(())
    }

    /// Pops up to `out.len()` bytes into `out`, returning the number of bytes read.
    #[inline]
    pub fn pop_slice(&self, out: &mut [u8]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Acquire);
        let avail = Self::distance(head, tail);
        let to_read = if avail < out.len() { avail } else { out.len() };
        if to_read == 0 {
            return 0;
        }

        self.read_at(head, &mut out[..to_read]);
        let next_head = Self::advance(head, to_read);
        self.head.0.store(next_head, Ordering::Release);
        to_read
    }

    /// Atomically pushes a length-prefixed frame (`u16` LE header + payload).
    ///
    /// Either the entire frame is published in a single `Release` store, or
    /// `Err(RingError::Full)` is returned with zero side effects.
    #[inline]
    pub fn push_frame(&self, frame: &[u8]) -> Result<(), RingError> {
        if frame.len() > u16::MAX as usize {
            return Err(RingError::FrameTooLarge);
        }
        let Some(needed) = 2usize.checked_add(frame.len()) else {
            return Err(RingError::FrameTooLarge);
        };
        let tail = self.producer.0.tail.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let used = Self::distance(head, tail);
        if N.saturating_sub(used) < needed {
            return Err(RingError::Full);
        }

        self.write_frame_at(tail, frame);

        let next_tail = Self::advance(tail, needed);
        self.producer.0.tail.store(next_tail, Ordering::Release);
        self.record_peak(used + needed);
        Ok(())
    }

    /// Peeks the payload length of the next queued frame without consuming it.
    #[inline]
    pub fn peek_frame_len(&self) -> Option<usize> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Acquire);
        let avail = Self::distance(head, tail);
        if avail < 2 {
            return None;
        }
        let start = Self::phys(head);
        let len = self.read_u16_le_at(start) as usize;
        if avail - 2 < len {
            return None;
        }
        Some(len)
    }

    /// Copies the next queued frame into `out` without advancing `head`.
    #[inline]
    pub fn peek_frame(&self, out: &mut [u8]) -> Result<usize, RingError> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Acquire);
        let avail = Self::distance(head, tail);
        if avail < 2 {
            return Err(RingError::Empty);
        }

        let start = Self::phys(head);
        let len = self.read_u16_le_at(start) as usize;
        if avail - 2 < len {
            return Err(RingError::Corrupted);
        }
        if out.len() < len {
            return Err(RingError::BufferTooSmall { needed: len });
        }

        let payload_pos = Self::advance(head, 2);
        self.read_at(payload_pos, &mut out[..len]);
        Ok(len)
    }

    /// Discards the next queued frame, advancing `head` with `Release` ordering.
    #[inline]
    pub fn discard_frame(&self) -> Result<usize, RingError> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Acquire);
        let avail = Self::distance(head, tail);
        if avail < 2 {
            return Err(RingError::Empty);
        }

        let start = Self::phys(head);
        let len = self.read_u16_le_at(start) as usize;
        if avail - 2 < len {
            return Err(RingError::Corrupted);
        }
        let Some(total) = 2usize.checked_add(len) else {
            return Err(RingError::Corrupted);
        };

        let next_head = Self::advance(head, total);
        self.head.0.store(next_head, Ordering::Release);
        Ok(len)
    }

    /// Pops the next length-prefixed frame into `out`, returning its payload length.
    ///
    /// If `out` is too small, returns `Err(RingError::BufferTooSmall { needed })`
    /// without consuming the frame.
    #[inline]
    pub fn pop_frame(&self, out: &mut [u8]) -> Result<usize, RingError> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Acquire);
        let avail = Self::distance(head, tail);
        if avail < 2 {
            return Err(RingError::Empty);
        }

        let start = Self::phys(head);
        let len = self.read_u16_le_at(start) as usize;
        if avail - 2 < len {
            return Err(RingError::Corrupted);
        }
        if out.len() < len {
            return Err(RingError::BufferTooSmall { needed: len });
        }
        let Some(total) = 2usize.checked_add(len) else {
            return Err(RingError::Corrupted);
        };

        let payload_pos = Self::advance(head, 2);
        self.read_at(payload_pos, &mut out[..len]);

        let next_head = Self::advance(head, total);
        self.head.0.store(next_head, Ordering::Release);
        Ok(len)
    }

    /// Zero-copy consumer pop: borrows the next queued frame's 1 or 2 contiguous payload
    /// slices directly from the ring buffer, passes them to `f`, and advances `head` with
    /// a single `Release` store only if `f` returns `Ok(r)`.
    ///
    /// Returns `Ok(None)` if no complete frame is available. If `f` returns `Err(e)`,
    /// the frame remains queued intact and `Err(e)` is propagated.
    #[inline]
    pub fn try_pop_frame_with<R, E>(
        &mut self,
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, E>,
    ) -> Result<Option<R>, E> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.producer.0.tail.load(Ordering::Acquire);
        let avail = Self::distance(head, tail);
        if avail < 2 {
            return Ok(None);
        }

        let start = Self::phys(head);
        let len = self.read_u16_le_at(start) as usize;
        if avail - 2 < len {
            return Ok(None);
        }

        self.consume_frame_slices_with(head, start, len, f)
            .map(Some)
    }

    #[inline]
    fn consume_frame_slices_with<R, E>(
        &self,
        head: usize,
        start: usize,
        len: usize,
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, E>,
    ) -> Result<R, E> {
        let result = if start + 2 + len <= N {
            // Contiguous non-wrapping fast path: header and payload sit within [start, N).
            // SAFETY: Caller verified `2 + len` bytes starting at `head` lie strictly within
            // the consumer-owned occupied region `[head, tail)` synchronized by `Acquire` on `tail`.
            // `start + 2 + len <= N`, so `[start + 2, start + 2 + len)` is in-bounds and disjoint
            // from any concurrent producer writes. Raw pointer derivation via
            // `UnsafeCell::get().cast::<u8>()` never materializes `&[u8; N]`.
            unsafe {
                let base = self.buf.get().cast::<u8>().cast_const();
                let first = core::slice::from_raw_parts(base.add(start + 2), len);
                f(first, &[])
            }
        } else {
            let payload_pos = Self::advance(head, 2);
            let payload_start = Self::phys(payload_pos);
            let first_len = (N - payload_start).min(len);
            let second_len = len - first_len;

            // SAFETY: Caller verified `2 + len` bytes starting at `head` lie strictly within
            // the consumer-owned occupied region `[head, tail)` synchronized by `Acquire` on `tail`.
            // `payload_start + first_len <= N` and `second_len <= payload_start`, so the two slices
            // are in-bounds, disjoint, and never alias any concurrent producer writes. Raw pointer
            // derivation via `UnsafeCell::get().cast::<u8>()` never materializes `&[u8; N]`.
            unsafe {
                let base = self.buf.get().cast::<u8>().cast_const();
                let first = core::slice::from_raw_parts(base.add(payload_start), first_len);
                let second = if second_len > 0 {
                    core::slice::from_raw_parts(base, second_len)
                } else {
                    &[]
                };
                f(first, second)
            }
        }?;

        let next_head = Self::advance(head, 2 + len);
        self.head.0.store(next_head, Ordering::Release);
        Ok(result)
    }

    #[inline]
    fn write_frame_at(&self, tail: usize, frame: &[u8]) {
        let len_bytes = (frame.len() as u16).to_le_bytes();
        let needed = 2 + frame.len();
        let start = Self::phys(tail);
        if N - start >= needed {
            // Contiguous non-wrapping fast path: write 2-byte header + payload directly.
            // SAFETY: Caller verified `needed = 2 + frame.len()` bytes starting at `tail` lie
            // strictly within the producer-owned free region `[tail, head + N)`, and
            // `start + needed <= N`, so both writes are in-bounds and disjoint from any
            // concurrent consumer reads. Raw pointer access via `UnsafeCell::get().cast::<u8>()`
            // never materializes `&mut [u8; N]`.
            unsafe {
                let base = self.buf.get().cast::<u8>().add(start);
                core::ptr::copy_nonoverlapping(len_bytes.as_ptr(), base, 2);
                if !frame.is_empty() {
                    core::ptr::copy_nonoverlapping(frame.as_ptr(), base.add(2), frame.len());
                }
            }
        } else {
            self.write_at(tail, &len_bytes);
            let payload_pos = Self::advance(tail, 2);
            self.write_at(payload_pos, frame);
        }
    }

    #[inline]
    fn distance(head: usize, tail: usize) -> usize {
        if N.is_power_of_two() && (N << 1) != 0 {
            tail.wrapping_sub(head) & ((N << 1) - 1)
        } else if tail >= head {
            tail - head
        } else {
            (2 * N) - head + tail
        }
    }

    #[inline]
    fn phys(cursor: usize) -> usize {
        if N.is_power_of_two() && (N << 1) != 0 {
            cursor & (N - 1)
        } else if cursor >= N {
            cursor - N
        } else {
            cursor
        }
    }

    #[inline]
    fn advance(cursor: usize, delta: usize) -> usize {
        if N.is_power_of_two() && (N << 1) != 0 {
            cursor.wrapping_add(delta) & ((N << 1) - 1)
        } else {
            let sum = cursor + delta;
            let limit = 2 * N;
            if sum >= limit {
                sum - limit
            } else {
                sum
            }
        }
    }

    #[inline]
    fn record_peak(&self, used: usize) {
        let prev = self.producer.0.peak_used.load(Ordering::Relaxed);
        if used > prev {
            self.producer.0.peak_used.store(used, Ordering::Relaxed);
        }
    }

    #[inline]
    fn write_byte_at(&self, cursor: usize, byte: u8) {
        let idx = Self::phys(cursor);
        // SAFETY: `idx` is strictly within the free region `[tail, head + N)` owned by the producer.
        // We use raw pointer element access via `.cast::<u8>()` without ever materializing
        // `&[u8; N]` or `&mut [u8; N]`, avoiding any aliasing UB with a concurrent consumer.
        unsafe {
            let base = self.buf.get().cast::<u8>();
            base.add(idx).write(byte);
        }
    }

    #[inline]
    fn read_u16_le_at(&self, start: usize) -> u16 {
        // SAFETY: Caller verified at least 2 bytes are available at physical index `start`
        // inside the consumer-owned occupied region published via Acquire on `tail`.
        // Raw pointer derivation via `UnsafeCell::get().cast::<u8>()` never materializes `&[u8; N]`.
        unsafe {
            let base = self.buf.get().cast::<u8>().cast_const();
            let b0 = base.add(start).read();
            let b1 = if start + 1 < N {
                base.add(start + 1).read()
            } else {
                base.read()
            };
            u16::from_le_bytes([b0, b1])
        }
    }

    #[inline]
    fn read_byte_at(&self, cursor: usize) -> u8 {
        let idx = Self::phys(cursor);
        // SAFETY: `idx` is within `[head, tail)` owned by the consumer and visible after Acquire.
        // Raw pointer read avoids materializing a shared reference over the entire array.
        unsafe {
            let base = self.buf.get().cast::<u8>().cast_const();
            base.add(idx).read()
        }
    }

    #[inline]
    fn write_at(&self, start_cursor: usize, src: &[u8]) {
        if src.is_empty() {
            return;
        }
        let start = Self::phys(start_cursor);
        let first = (N - start).min(src.len());
        // SAFETY: Caller verified `src.len()` bytes starting at `start_cursor` lie in the
        // producer-owned free region, disjoint from any concurrent consumer reads.
        // Uses raw pointer arithmetic directly from `UnsafeCell::get().cast::<u8>()`.
        unsafe {
            let base = self.buf.get().cast::<u8>();
            core::ptr::copy_nonoverlapping(src.as_ptr(), base.add(start), first);
            if first < src.len() {
                core::ptr::copy_nonoverlapping(src.as_ptr().add(first), base, src.len() - first);
            }
        }
    }

    #[inline]
    fn read_at(&self, start_cursor: usize, dst: &mut [u8]) {
        if dst.is_empty() {
            return;
        }
        let start = Self::phys(start_cursor);
        let first = (N - start).min(dst.len());
        // SAFETY: Caller verified `dst.len()` bytes starting at `start_cursor` lie in the
        // consumer-owned occupied region published via Acquire on `tail`.
        // Uses raw pointer arithmetic directly from `UnsafeCell::get().cast::<u8>()`.
        unsafe {
            let base = self.buf.get().cast::<u8>().cast_const();
            core::ptr::copy_nonoverlapping(base.add(start), dst.as_mut_ptr(), first);
            if first < dst.len() {
                core::ptr::copy_nonoverlapping(
                    base,
                    dst.as_mut_ptr().add(first),
                    dst.len() - first,
                );
            }
        }
    }
}

impl<const N: usize> SpscProducer<'_, N> {
    /// Total byte capacity `N`.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.ring.capacity()
    }

    /// Number of bytes currently stored in the ring.
    #[inline]
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    /// Returns `true` if no bytes are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    /// Returns `true` if no free byte capacity remains.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.ring.is_full()
    }

    /// Number of free bytes available for writing.
    #[inline]
    pub fn free(&self) -> usize {
        self.ring.free()
    }

    /// Current backpressure state.
    #[inline]
    pub fn backpressure(&self) -> BackpressureState {
        let tail = self.ring.producer.0.tail.load(Ordering::Relaxed);
        if SpscRing::<N>::distance(self.cached_head, tail) < self.ring.high_water {
            return BackpressureState::Normal;
        }
        self.ring.backpressure()
    }

    /// Returns a snapshot of the producer's current write cursor (`tail`).
    #[inline]
    pub fn tail_snapshot(&self) -> usize {
        self.ring.producer.0.tail.load(Ordering::Relaxed)
    }

    /// Current fill level as an integer percentage (`0..=100`).
    #[inline]
    pub fn fill_percent(&self) -> u8 {
        self.ring.fill_percent()
    }

    /// Peak occupancy observed since creation or last reset.
    #[inline]
    pub fn peak_used(&self) -> usize {
        self.ring.peak_used()
    }

    /// Pushes a single byte into the ring.
    #[inline]
    pub fn push_byte(&mut self, byte: u8) -> Result<(), RingError> {
        let tail = self.ring.producer.0.tail.load(Ordering::Relaxed);
        let Some((used, head_refreshed)) = self.ensure_free(tail, 1) else {
            return Err(RingError::Full);
        };

        self.ring.write_byte_at(tail, byte);
        let next_tail = SpscRing::<N>::advance(tail, 1);
        self.ring
            .producer
            .0
            .tail
            .store(next_tail, Ordering::Release);
        self.record_producer_peak(if head_refreshed { used + 1 } else { 1 });
        Ok(())
    }

    /// Pushes all bytes from `data` atomically.
    #[inline]
    pub fn push_slice(&mut self, data: &[u8]) -> Result<(), RingError> {
        if data.is_empty() {
            return Ok(());
        }
        let tail = self.ring.producer.0.tail.load(Ordering::Relaxed);
        let Some((used, head_refreshed)) = self.ensure_free(tail, data.len()) else {
            return Err(RingError::Full);
        };

        self.ring.write_at(tail, data);
        let next_tail = SpscRing::<N>::advance(tail, data.len());
        self.ring
            .producer
            .0
            .tail
            .store(next_tail, Ordering::Release);
        self.record_producer_peak(if head_refreshed {
            used + data.len()
        } else {
            data.len()
        });
        Ok(())
    }

    /// Atomically pushes a length-prefixed frame (`u16` LE header + payload).
    #[inline]
    pub fn push_frame(&mut self, frame: &[u8]) -> Result<(), RingError> {
        if frame.len() > u16::MAX as usize {
            return Err(RingError::FrameTooLarge);
        }
        let Some(needed) = 2usize.checked_add(frame.len()) else {
            return Err(RingError::FrameTooLarge);
        };
        let tail = self.ring.producer.0.tail.load(Ordering::Relaxed);
        let Some((used, head_refreshed)) = self.ensure_free(tail, needed) else {
            return Err(RingError::Full);
        };

        self.ring.write_frame_at(tail, frame);

        let next_tail = SpscRing::<N>::advance(tail, needed);
        self.ring
            .producer
            .0
            .tail
            .store(next_tail, Ordering::Release);
        self.record_producer_peak(if head_refreshed {
            used + needed
        } else {
            needed
        });
        Ok(())
    }

    /// Records producer-side peak occupancy without ever issuing an extra cross-core
    /// `Acquire` load on `head` (preserving `cached_head` cache-line isolation on steady-state
    /// pushes; exact occupancy is recorded whenever `ensure_free` refreshes `cached_head`).
    #[inline]
    fn record_producer_peak(&mut self, observed_used: usize) {
        self.ring.record_peak(observed_used.min(N));
    }

    #[inline]
    fn ensure_free(&mut self, tail: usize, needed: usize) -> Option<(usize, bool)> {
        let mut used = SpscRing::<N>::distance(self.cached_head, tail);
        let mut refreshed = false;
        if N.saturating_sub(used) < needed {
            self.cached_head = self.ring.head.0.load(Ordering::Acquire);
            used = SpscRing::<N>::distance(self.cached_head, tail);
            refreshed = true;
            if N.saturating_sub(used) < needed {
                return None;
            }
        }
        Some((used, refreshed))
    }
}

impl<const N: usize> SpscConsumer<'_, N> {
    /// Total byte capacity `N`.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.ring.capacity()
    }

    /// Number of bytes currently stored in the ring.
    #[inline]
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    /// Returns `true` if no bytes are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    /// Returns `true` if at least one byte is available, refreshing `cached_tail`
    /// with `Acquire` ordering only when the locally cached range is exhausted.
    #[inline]
    pub fn has_data(&mut self) -> bool {
        let head = self.ring.head.0.load(Ordering::Relaxed);
        if head != self.cached_tail {
            return true;
        }
        self.cached_tail = self.ring.producer.0.tail.load(Ordering::Acquire);
        head != self.cached_tail
    }

    /// Returns `true` if no free byte capacity remains.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.ring.is_full()
    }

    /// Number of free bytes available for writing.
    #[inline]
    pub fn free(&self) -> usize {
        self.ring.free()
    }

    /// Current backpressure state.
    #[inline]
    pub fn backpressure(&self) -> BackpressureState {
        self.ring.backpressure()
    }

    /// Current fill level as an integer percentage (`0..=100`).
    #[inline]
    pub fn fill_percent(&self) -> u8 {
        self.ring.fill_percent()
    }

    /// Drops all currently queued bytes/frames from the consumer side.
    #[inline]
    pub fn flush(&mut self) {
        let tail = self.ring.producer.0.tail.load(Ordering::Acquire);
        self.cached_tail = tail;
        self.ring.head.0.store(tail, Ordering::Release);
    }

    /// Advances `head` to `target_tail` if `target_tail` lies within the
    /// currently occupied range `[head, tail]`, discarding stale bytes up to
    /// `target_tail` while preserving any newer bytes enqueued after it.
    #[inline]
    pub fn flush_to(&mut self, target_tail: usize) {
        if N == 0 || target_tail >= 2 * N {
            return;
        }
        let cur_head = self.ring.head.0.load(Ordering::Relaxed);
        let cur_tail = self.ring.producer.0.tail.load(Ordering::Acquire);
        if SpscRing::<N>::distance(cur_head, target_tail)
            <= SpscRing::<N>::distance(cur_head, cur_tail)
        {
            self.ring.head.0.store(target_tail, Ordering::Release);
            self.cached_tail = cur_tail;
        }
    }

    /// Pops a single byte from the ring.
    #[inline]
    pub fn pop_byte(&mut self) -> Option<u8> {
        let head = self.ring.head.0.load(Ordering::Relaxed);
        if self.ensure_avail(head, 1) == 0 {
            return None;
        }

        let byte = self.ring.read_byte_at(head);
        let next_head = SpscRing::<N>::advance(head, 1);
        self.ring.head.0.store(next_head, Ordering::Release);
        Some(byte)
    }

    /// Pops up to `out.len()` bytes into `out`.
    #[inline]
    pub fn pop_slice(&mut self, out: &mut [u8]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let head = self.ring.head.0.load(Ordering::Relaxed);
        let avail = self.ensure_avail(head, out.len());
        let to_read = if avail < out.len() { avail } else { out.len() };
        if to_read == 0 {
            return 0;
        }

        self.ring.read_at(head, &mut out[..to_read]);
        let next_head = SpscRing::<N>::advance(head, to_read);
        self.ring.head.0.store(next_head, Ordering::Release);
        to_read
    }

    /// Peeks the payload length of the next queued frame without consuming it.
    #[inline]
    pub fn peek_frame_len(&self) -> Option<usize> {
        self.ring.peek_frame_len()
    }

    /// Copies the next queued frame into `out` without advancing `head`.
    #[inline]
    pub fn peek_frame(&self, out: &mut [u8]) -> Result<usize, RingError> {
        self.ring.peek_frame(out)
    }

    /// Discards the next queued frame.
    #[inline]
    pub fn discard_frame(&mut self) -> Result<usize, RingError> {
        let head = self.ring.head.0.load(Ordering::Relaxed);
        let mut avail = self.ensure_avail(head, 2);
        if avail < 2 {
            return Err(RingError::Empty);
        }

        let start = SpscRing::<N>::phys(head);
        let len = self.ring.read_u16_le_at(start) as usize;
        let Some(total) = 2usize.checked_add(len) else {
            return Err(RingError::Corrupted);
        };
        if avail < total {
            avail = self.ensure_avail(head, total);
            if avail < total {
                return Err(RingError::Corrupted);
            }
        }

        let next_head = SpscRing::<N>::advance(head, total);
        self.ring.head.0.store(next_head, Ordering::Release);
        Ok(len)
    }

    /// Pops the next length-prefixed frame into `out`.
    #[inline]
    pub fn pop_frame(&mut self, out: &mut [u8]) -> Result<usize, RingError> {
        let head = self.ring.head.0.load(Ordering::Relaxed);
        let mut avail = self.ensure_avail(head, 2);
        if avail < 2 {
            return Err(RingError::Empty);
        }

        let start = SpscRing::<N>::phys(head);
        let len = self.ring.read_u16_le_at(start) as usize;
        let Some(total) = 2usize.checked_add(len) else {
            return Err(RingError::Corrupted);
        };
        if avail < total {
            avail = self.ensure_avail(head, total);
            if avail < total {
                return Err(RingError::Corrupted);
            }
        }
        if out.len() < len {
            return Err(RingError::BufferTooSmall { needed: len });
        }

        let payload_pos = SpscRing::<N>::advance(head, 2);
        self.ring.read_at(payload_pos, &mut out[..len]);

        let next_head = SpscRing::<N>::advance(head, total);
        self.ring.head.0.store(next_head, Ordering::Release);
        Ok(len)
    }

    /// Zero-copy consumer pop: borrows the next queued frame's 1 or 2 contiguous payload
    /// slices directly from the ring buffer, passes them to `f`, and advances `head` with
    /// a single `Release` store only if `f` returns `Ok(r)`.
    ///
    /// Returns `Ok(None)` if no complete frame is available. If `f` returns `Err(e)`,
    /// the frame remains queued intact and `Err(e)` is propagated.
    #[inline]
    pub fn try_pop_frame_with<R, E>(
        &mut self,
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, E>,
    ) -> Result<Option<R>, E> {
        let head = self.ring.head.0.load(Ordering::Relaxed);
        let mut avail = self.ensure_avail(head, 2);
        if avail < 2 {
            return Ok(None);
        }

        let start = SpscRing::<N>::phys(head);
        let len = self.ring.read_u16_le_at(start) as usize;
        let Some(total) = 2usize.checked_add(len) else {
            return Ok(None);
        };
        if avail < total {
            avail = self.ensure_avail(head, total);
            if avail < total {
                return Ok(None);
            }
        }

        self.ring
            .consume_frame_slices_with(head, start, len, f)
            .map(Some)
    }

    #[inline]
    fn ensure_avail(&mut self, head: usize, needed: usize) -> usize {
        let mut avail = SpscRing::<N>::distance(head, self.cached_tail);
        if avail < needed {
            self.cached_tail = self.ring.producer.0.tail.load(Ordering::Acquire);
            avail = SpscRing::<N>::distance(head, self.cached_tail);
        }
        avail
    }
}

impl<const N: usize> Default for SpscRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_wraparound_non_power_of_two() {
        let ring: SpscRing<7> = SpscRing::new();
        assert_eq!(ring.capacity(), 7);
        assert!(ring.is_empty());

        for round in 0..20u8 {
            let chunk = [
                round,
                round.wrapping_add(1),
                round.wrapping_add(2),
                round.wrapping_add(3),
                round.wrapping_add(4),
            ];
            ring.push_slice(&chunk).unwrap();
            assert_eq!(ring.len(), 5);
            assert_eq!(ring.free(), 2);

            let mut out = [0u8; 5];
            assert_eq!(ring.pop_slice(&mut out), 5);
            assert_eq!(out, chunk);
            assert!(ring.is_empty());
        }
    }

    #[test]
    fn frame_wraparound_and_exact_capacity() {
        let ring: SpscRing<16> = SpscRing::with_high_water(12);
        // 2-byte header + 6-byte payload = 8 bytes -> fits twice exactly.
        ring.push_frame(b"abcdef").unwrap();
        assert_eq!(ring.backpressure(), BackpressureState::Normal);
        ring.push_frame(b"123456").unwrap();
        assert_eq!(ring.backpressure(), BackpressureState::Full);
        assert_eq!(ring.push_frame(b"x"), Err(RingError::Full));

        let mut buf = [0u8; 4];
        assert_eq!(
            ring.pop_frame(&mut buf),
            Err(RingError::BufferTooSmall { needed: 6 })
        );
        // Frame must still be intact after BufferTooSmall.
        assert_eq!(ring.peek_frame_len(), Some(6));

        let mut big = [0u8; 16];
        let n = ring.pop_frame(&mut big).unwrap();
        assert_eq!(&big[..n], b"abcdef");

        // Push a frame that wraps across the end of the 16-byte backing array.
        ring.push_frame(b"WRAPS!").unwrap();
        assert_eq!(ring.backpressure(), BackpressureState::Full);

        let n = ring.pop_frame(&mut big).unwrap();
        assert_eq!(&big[..n], b"123456");
        let n = ring.pop_frame(&mut big).unwrap();
        assert_eq!(&big[..n], b"WRAPS!");
        assert_eq!(ring.pop_frame(&mut big), Err(RingError::Empty));
        assert_eq!(ring.peak_used(), 16);
    }

    #[test]
    fn high_water_mark_backpressure_and_flush() {
        let ring: SpscRing<20> = SpscRing::with_high_water(10);
        assert_eq!(ring.backpressure(), BackpressureState::Normal);
        ring.push_slice(&[1u8; 9]).unwrap();
        assert!(!ring.is_high_water());
        assert_eq!(ring.backpressure(), BackpressureState::Normal);

        ring.push_byte(2).unwrap();
        assert!(ring.is_high_water());
        assert_eq!(ring.backpressure(), BackpressureState::HighWater);
        assert_eq!(ring.fill_percent(), 50);

        ring.flush_consumer();
        assert!(ring.is_empty());
        assert_eq!(ring.backpressure(), BackpressureState::Normal);
    }

    #[test]
    fn concurrent_spsc_frame_wraparound() {
        use std::thread;

        let mut ring = SpscRing::<64>::new();
        let (mut prod, mut cons) = ring.split();
        let total = 2_000u32;

        thread::scope(|s| {
            s.spawn(move || {
                for seq in 0..total {
                    let mut frame = [0u8; 9];
                    frame[0..4].copy_from_slice(&seq.to_le_bytes());
                    frame[4..9].copy_from_slice(&[0xAA, 0x55, (seq & 0xFF) as u8, 0x7E, 0x7D]);
                    while prod.push_frame(&frame).is_err() {
                        thread::yield_now();
                    }
                    // Exercise concurrent len/free/fill_percent without panicking or underflowing.
                    let _ = prod.len();
                    let _ = prod.free();
                    assert!(prod.fill_percent() <= 100);
                }
            });

            let mut buf = [0u8; 16];
            for expected in 0..total {
                let n = loop {
                    match cons.pop_frame(&mut buf) {
                        Ok(n) => break n,
                        Err(RingError::Empty) => thread::yield_now(),
                        Err(e) => panic!("unexpected ring error: {e:?}"),
                    }
                };
                assert_eq!(n, 9);
                let got = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                assert_eq!(got, expected);
                assert_eq!(buf[6], (expected & 0xFF) as u8);
                assert!(cons.len() <= cons.capacity());
                assert!(cons.free() <= cons.capacity());
                assert!(cons.fill_percent() <= 100);
            }
        });

        assert!(ring.is_empty());
    }

    #[test]
    fn cache_line_separation_between_head_and_producer() {
        assert!(core::mem::align_of::<SpscRing<64>>() >= 64);
        let ring: SpscRing<64> = SpscRing::new();
        let head_addr = (&ring.head.0 as *const AtomicUsize) as usize;
        let tail_addr = (&ring.producer.0.tail as *const AtomicUsize) as usize;
        assert!(
            head_addr.abs_diff(tail_addr) >= 64,
            "head ({head_addr:#x}) and tail ({tail_addr:#x}) must be on distinct 64-byte cache lines"
        );
    }

    #[test]
    fn try_pop_frame_with_wraparound_error_and_flush() {
        let mut ring: SpscRing<16> = SpscRing::new();
        let (mut prod, mut cons) = ring.split();

        // Fill with two 8-byte frames (2 hdr + 6 payload), pop first so head=8.
        prod.push_frame(b"first!").unwrap();
        prod.push_frame(b"second").unwrap();
        let popped = cons
            .try_pop_frame_with(|a, b| -> Result<Vec<u8>, ()> {
                let mut v = a.to_vec();
                v.extend_from_slice(b);
                Ok(v)
            })
            .unwrap()
            .unwrap();
        assert_eq!(popped, b"first!");

        // Push a 6-byte frame that wraps across the physical end (tail=16 -> phys 0..8,
        // wait: push 1 byte first? Instead push 4-byte frame so head moves to 16, then 6-byte wraps).
        // Pop "second" (head=16 -> phys 0), push 10-byte frame (tail=12), pop it (head=12),
        // then push 6-byte frame starting at phys 12: hdr at 12..14, payload at 14..16 + 0..4!
        let _ = cons.discard_frame().unwrap();
        prod.push_frame(b"0123456789").unwrap();
        let _ = cons.discard_frame().unwrap();
        prod.push_frame(b"WRAPPY").unwrap();

        // Returning Err must NOT advance head.
        let err: Result<Option<()>, &'static str> = cons.try_pop_frame_with(|a, b| {
            assert_eq!(a, b"WR");
            assert_eq!(b, b"APPY");
            Err("retry")
        });
        assert_eq!(err, Err("retry"));

        // Retry succeeds and advances head.
        let ok = cons
            .try_pop_frame_with(|a, b| -> Result<Vec<u8>, ()> {
                assert_eq!(a, b"WR");
                assert_eq!(b, b"APPY");
                let mut v = a.to_vec();
                v.extend_from_slice(b);
                Ok(v)
            })
            .unwrap()
            .unwrap();
        assert_eq!(ok, b"WRAPPY");
        assert_eq!(
            cons.try_pop_frame_with(|_, _| Ok::<(), ()>(())).unwrap(),
            None
        );

        // Verify flush keeps cached_tail coherent for subsequent pushes.
        prod.push_frame(b"stale").unwrap();
        cons.flush();
        assert_eq!(
            cons.try_pop_frame_with(|_, _| Ok::<(), ()>(())).unwrap(),
            None
        );
        prod.push_frame(b"fresh").unwrap();
        let got = cons
            .try_pop_frame_with(|a, b| -> Result<Vec<u8>, ()> {
                let mut v = a.to_vec();
                v.extend_from_slice(b);
                Ok(v)
            })
            .unwrap()
            .unwrap();
        assert_eq!(got, b"fresh");
    }

    #[test]
    fn producer_peak_used_accurate_on_alternating_push_pop() {
        let mut ring: SpscRing<64> = SpscRing::new();
        {
            let (mut prod, mut cons) = ring.split();
            for i in 0..64u8 {
                prod.push_byte(i).unwrap();
                assert_eq!(cons.pop_byte(), Some(i));
            }
        }
        assert!(
            ring.peak_used() <= 2,
            "alternating 1-byte push/pop must not inflate peak_used (got {})",
            ring.peak_used()
        );
    }

    #[test]
    fn producer_backpressure_fast_path_and_flush_to_preserves_newer_frames() {
        let mut ring: SpscRing<32> = SpscRing::with_high_water(16);
        let (mut prod, mut cons) = ring.split();

        assert_eq!(prod.backpressure(), BackpressureState::Normal);
        // Push two 6-byte frames (each 8 bytes = 16 bytes total -> HighWater).
        prod.push_frame(b"stale1").unwrap();
        assert_eq!(prod.backpressure(), BackpressureState::Normal);
        prod.push_frame(b"stale2").unwrap();
        assert_eq!(prod.backpressure(), BackpressureState::HighWater);

        let disconnect_tail = prod.tail_snapshot();

        // Push a fresh post-reconnect frame (8 bytes -> 24 bytes total -> still HighWater).
        prod.push_frame(b"fresh!").unwrap();
        assert_eq!(prod.backpressure(), BackpressureState::HighWater);

        // flush_to(disconnect_tail) discards stale1 + stale2 but preserves fresh!
        cons.flush_to(disconnect_tail);
        assert_eq!(prod.backpressure(), BackpressureState::Normal);

        let mut buf = [0u8; 16];
        let n = cons.pop_frame(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"fresh!");
        assert_eq!(cons.pop_frame(&mut buf), Err(RingError::Empty));

        // Calling flush_to with an already-passed target_tail must be a safe no-op.
        prod.push_frame(b"after!").unwrap();
        cons.flush_to(disconnect_tail);
        let n = cons.pop_frame(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"after!");
    }

    fn assert_flush_out_of_range_noop<const N: usize>() {
        let bad_targets = [2 * N, 2 * N + 1, 2 * N + 3, usize::MAX];

        // 1. Direct SpscRing::flush_consumer_to — unwrapped cursors (head < tail).
        let ring: SpscRing<N> = SpscRing::new();
        ring.push_slice(&[0x11, 0x22, 0x33, 0x44]).unwrap();
        for &target in &bad_targets {
            ring.flush_consumer_to(target);
            assert!(!ring.is_empty());
            assert_eq!(ring.len(), 4);
        }
        let mut out = [0u8; 4];
        assert_eq!(ring.pop_slice(&mut out), 4);
        assert_eq!(out, [0x11, 0x22, 0x33, 0x44]);
        assert!(ring.is_empty());

        // 2. Direct SpscRing::flush_consumer_to — wrapped cursors (head > tail in 0..2*N).
        // Advance both cursors close to 2*N, then push across 2*N wrap boundary.
        let step = N - 2;
        let mut scratch = [0u8; 16];
        for _ in 0..3 {
            ring.push_slice(&[0xAA; 16][..step]).unwrap();
            assert_eq!(ring.pop_slice(&mut scratch[..step]), step);
        }
        // Now head == tail in the upper half (>= N); push bytes so tail wraps past 2*N.
        let mut wrapped = false;
        for _ in 0..4 {
            ring.push_slice(&[0x51, 0x52, 0x53, 0x54, 0x55]).unwrap();
            let h = ring.head.0.load(Ordering::Relaxed);
            let t = ring.producer.0.tail.load(Ordering::Relaxed);
            if h > t {
                wrapped = true;
                for &target in &bad_targets {
                    ring.flush_consumer_to(target);
                    assert!(!ring.is_empty());
                    assert_eq!(ring.len(), 5);
                }
                let mut got = [0u8; 5];
                assert_eq!(ring.pop_slice(&mut got), 5);
                assert_eq!(got, [0x51, 0x52, 0x53, 0x54, 0x55]);
                assert!(ring.is_empty());
                break;
            }
            let mut got = [0u8; 5];
            assert_eq!(ring.pop_slice(&mut got), 5);
        }
        assert!(
            wrapped,
            "expected to exercise wrapped cursor state (head > tail)"
        );

        // 3. Split SpscConsumer::flush_to — unwrapped and wrapped cursors + empty ring.
        let mut split_ring: SpscRing<N> = SpscRing::new();
        let (mut prod, mut cons) = split_ring.split();

        // Empty ring: out-of-range flush_to must not corrupt is_empty().
        for &target in &bad_targets {
            cons.flush_to(target);
            assert!(cons.is_empty());
            assert_eq!(cons.len(), 0);
            assert_eq!(cons.pop_byte(), None);
        }

        // Unwrapped non-empty ring.
        prod.push_slice(&[0xA1, 0xA2, 0xA3]).unwrap();
        for &target in &bad_targets {
            cons.flush_to(target);
            assert!(!cons.is_empty());
            assert_eq!(cons.len(), 3);
        }
        let mut out3 = [0u8; 3];
        assert_eq!(cons.pop_slice(&mut out3), 3);
        assert_eq!(out3, [0xA1, 0xA2, 0xA3]);
        assert!(cons.is_empty());

        // Wrapped non-empty ring on split consumer.
        let mut split_wrapped = false;
        for _ in 0..8 {
            prod.push_slice(&[0xB1, 0xB2, 0xB3, 0xB4, 0xB5]).unwrap();
            let h = cons.ring.head.0.load(Ordering::Relaxed);
            let t = cons.ring.producer.0.tail.load(Ordering::Relaxed);
            if h > t {
                split_wrapped = true;
                for &target in &bad_targets {
                    cons.flush_to(target);
                    assert!(!cons.is_empty());
                    assert_eq!(cons.len(), 5);
                }
                let mut got = [0u8; 5];
                assert_eq!(cons.pop_slice(&mut got), 5);
                assert_eq!(got, [0xB1, 0xB2, 0xB3, 0xB4, 0xB5]);
                assert!(cons.is_empty());
                break;
            }
            let mut got = [0u8; 5];
            assert_eq!(cons.pop_slice(&mut got), 5);
        }
        assert!(
            split_wrapped,
            "expected split consumer test to exercise wrapped cursor state (head > tail)"
        );
    }

    #[test]
    fn flush_to_out_of_range_target_is_noop_pow2_and_non_pow2() {
        assert_flush_out_of_range_noop::<16>();
        assert_flush_out_of_range_noop::<10>();

        // Zero-capacity ring guard: must be a safe no-op.
        let mut zero_ring: SpscRing<0> = SpscRing::new();
        zero_ring.flush_consumer_to(0);
        zero_ring.flush_consumer_to(usize::MAX);
        assert!(zero_ring.is_empty());
        let (_prod, mut cons) = zero_ring.split();
        cons.flush_to(0);
        cons.flush_to(usize::MAX);
        assert!(cons.is_empty());
    }

    fn run_boundary_capacity_torture<const N: usize>() {
        let mut ring: SpscRing<N> = SpscRing::new();
        assert_eq!(ring.capacity(), N);
        assert!(ring.is_empty());
        assert_eq!(ring.len(), 0);
        assert_eq!(ring.free(), N);

        if N == 0 {
            assert!(ring.is_full());
            assert_eq!(ring.fill_percent(), 100);
            assert_eq!(ring.backpressure(), BackpressureState::Full);
            assert_eq!(ring.push_byte(0x42), Err(RingError::Full));
            assert_eq!(ring.push_slice(&[0x42]), Err(RingError::Full));
            assert_eq!(ring.push_slice(&[]), Ok(()));
            assert_eq!(ring.push_frame(&[]), Err(RingError::Full));
            assert_eq!(ring.pop_byte(), None);
            let mut out = [0u8; 4];
            assert_eq!(ring.pop_slice(&mut out), 0);
            assert_eq!(ring.pop_frame(&mut out), Err(RingError::Empty));
            assert_eq!(ring.peek_frame_len(), None);
            assert_eq!(
                ring.try_pop_frame_with(|_, _| Ok::<(), ()>(())).unwrap(),
                None
            );
            ring.flush_consumer();
            ring.flush_consumer_to(0);
            return;
        }

        // Sweep every possible starting cursor offset in 0..(2*N).
        for offset in 0..(2 * N) {
            ring.reset();
            for step in 0..offset {
                ring.push_byte((step as u8).wrapping_add(1)).unwrap();
                assert_eq!(ring.pop_byte(), Some((step as u8).wrapping_add(1)));
            }
            assert_eq!(ring.head.0.load(Ordering::Relaxed), offset);
            assert_eq!(ring.producer.0.tail.load(Ordering::Relaxed), offset);
            assert!(ring.is_empty());

            // 1. Byte fill to exact capacity N and drain.
            let payload: Vec<u8> = (0..N)
                .map(|i| (offset as u8).wrapping_mul(13).wrapping_add(i as u8))
                .collect();
            for &b in &payload {
                ring.push_byte(b).unwrap();
            }
            assert_eq!(ring.len(), N);
            assert_eq!(ring.free(), 0);
            assert!(ring.is_full());
            assert_eq!(ring.fill_percent(), 100);
            assert_eq!(ring.backpressure(), BackpressureState::Full);
            assert_eq!(ring.push_byte(0xFF), Err(RingError::Full));

            let mut popped = Vec::with_capacity(N);
            while let Some(b) = ring.pop_byte() {
                popped.push(b);
            }
            assert_eq!(popped, payload);
            assert!(ring.is_empty());

            // 2. Slice push/pop wraparound from this exact cursor offset.
            ring.reset();
            for step in 0..offset {
                ring.push_byte(step as u8).unwrap();
                let _ = ring.pop_byte().unwrap();
            }
            ring.push_slice(&payload).unwrap();
            assert!(ring.is_full());
            let mut slice_out = vec![0u8; N];
            assert_eq!(ring.pop_slice(&mut slice_out), N);
            assert_eq!(slice_out, payload);
            assert!(ring.is_empty());

            // 3. Frame push/pop/try_pop_frame_with across every valid payload length 0..=(N-2).
            if N >= 2 {
                for frame_len in 0..=(N - 2) {
                    ring.reset();
                    for step in 0..offset {
                        ring.push_byte(step as u8).unwrap();
                        let _ = ring.pop_byte().unwrap();
                    }
                    let frame: Vec<u8> = (0..frame_len)
                        .map(|i| (offset as u8).wrapping_add((i as u8).wrapping_mul(7)))
                        .collect();
                    ring.push_frame(&frame).unwrap();
                    assert_eq!(ring.len(), 2 + frame_len);
                    assert_eq!(ring.peek_frame_len(), Some(frame_len));

                    // Err in try_pop_frame_with must leave frame intact.
                    let err_res: Result<Option<()>, usize> = ring.try_pop_frame_with(|a, b| {
                        assert_eq!(a.len() + b.len(), frame_len);
                        Err(frame_len)
                    });
                    assert_eq!(err_res, Err(frame_len));
                    assert_eq!(ring.len(), 2 + frame_len);

                    // Retry succeeds and matches exact payload bytes.
                    let got = ring
                        .try_pop_frame_with(|a, b| -> Result<Vec<u8>, ()> {
                            let mut v = Vec::with_capacity(a.len() + b.len());
                            v.extend_from_slice(a);
                            v.extend_from_slice(b);
                            Ok(v)
                        })
                        .unwrap()
                        .unwrap();
                    assert_eq!(got, frame);
                    assert!(ring.is_empty());
                }

                // Frame of length N-1 requires N+1 bytes -> must fail with Full.
                let too_big = vec![0xEE; N - 1];
                assert_eq!(ring.push_frame(&too_big), Err(RingError::Full));
            } else {
                // N == 1: even a 0-byte frame needs 2 header bytes -> Full.
                assert_eq!(ring.push_frame(&[]), Err(RingError::Full));
            }
        }
    }

    #[test]
    fn spsc_ring_boundary_capacity_torture() {
        run_boundary_capacity_torture::<0>();
        run_boundary_capacity_torture::<1>();
        run_boundary_capacity_torture::<2>();
        run_boundary_capacity_torture::<3>();
        run_boundary_capacity_torture::<7>();
        run_boundary_capacity_torture::<15>();
        run_boundary_capacity_torture::<16>();
        run_boundary_capacity_torture::<17>();
    }

    fn run_exhaustive_flush_matrix<const N: usize>() {
        let mut ring: SpscRing<N> = SpscRing::new();
        let mut split_ring: SpscRing<N> = SpscRing::new();
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(0x30);
        }

        let extra_targets = [2 * N, 2 * N + 1, usize::MAX];

        for head in 0..(2 * N) {
            for used in 0..=N {
                let data = &bytes[..used];

                for target in (0..(2 * N)).chain(extra_targets.iter().copied()) {
                    let in_range = target < 2 * N && SpscRing::<N>::distance(head, target) <= used;
                    let expected_discard = if in_range {
                        SpscRing::<N>::distance(head, target)
                    } else {
                        0
                    };
                    let expected_rem = &data[expected_discard..];

                    // 1. Direct SpscRing::flush_consumer_to
                    ring.reset();
                    ring.head.0.store(head, Ordering::Relaxed);
                    ring.producer.0.tail.store(head, Ordering::Relaxed);
                    ring.push_slice(data).unwrap();
                    ring.flush_consumer_to(target);

                    let mut out = [0u8; 32];
                    let got_n = ring.pop_slice(&mut out[..N]);
                    assert_eq!(
                        &out[..got_n],
                        expected_rem,
                        "flush_consumer_to mismatch: N={N} head={head} used={used} target={target}"
                    );
                    assert!(ring.is_empty());

                    // 2. Split SpscConsumer::flush_to
                    split_ring.reset();
                    split_ring.head.0.store(head, Ordering::Relaxed);
                    split_ring.producer.0.tail.store(head, Ordering::Relaxed);
                    {
                        let (mut prod, mut cons) = split_ring.split();
                        prod.push_slice(data).unwrap();
                        cons.flush_to(target);

                        let got_n = cons.pop_slice(&mut out[..N]);
                        assert_eq!(
                            &out[..got_n],
                            expected_rem,
                            "SpscConsumer::flush_to mismatch: N={N} head={head} used={used} target={target}"
                        );
                        assert!(cons.is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn exhaustive_flush_to_and_flush_consumer_to_wraparound_matrix() {
        run_exhaustive_flush_matrix::<7>();
        run_exhaustive_flush_matrix::<15>();
        run_exhaustive_flush_matrix::<16>();
        run_exhaustive_flush_matrix::<17>();
    }

    fn verify_poisoned_spsc_init_in_place<const N: usize>() {
        use core::mem::{align_of, size_of, MaybeUninit};

        assert!(
            align_of::<SpscRing<N>>() >= 64,
            "SpscRing<{N}> must be >= 64-byte aligned"
        );

        let mut slot: MaybeUninit<SpscRing<N>> = MaybeUninit::uninit();
        // SAFETY: `slot` is valid for writes of `size_of::<SpscRing<N>>()` bytes.
        unsafe {
            core::ptr::write_bytes(
                slot.as_mut_ptr().cast::<u8>(),
                0xA5,
                size_of::<SpscRing<N>>(),
            );
            SpscRing::init_in_place(slot.as_mut_ptr());
        }
        // SAFETY: `init_in_place` initialized all fields.
        let ring = unsafe { slot.assume_init() };

        let fresh: SpscRing<N> = SpscRing::new();
        assert_eq!(ring.capacity(), N);
        assert_eq!(ring.high_water_threshold(), fresh.high_water_threshold());
        assert!(ring.is_empty());
        assert_eq!(ring.len(), 0);
        assert_eq!(ring.peak_used(), 0);

        let head_addr = (&ring.head.0 as *const AtomicUsize) as usize;
        let tail_addr = (&ring.producer.0.tail as *const AtomicUsize) as usize;
        assert!(
            head_addr.abs_diff(tail_addr) >= 64,
            "SpscRing<{N}> head ({head_addr:#x}) and tail ({tail_addr:#x}) share cache line"
        );

        if N >= 4 {
            ring.push_frame(&[0x12, 0x34]).unwrap();
            let mut out = [0u8; 4];
            assert_eq!(ring.pop_frame(&mut out).unwrap(), 2);
            assert_eq!(&out[..2], &[0x12, 0x34]);
        } else if N > 0 {
            ring.push_byte(0x7F).unwrap();
            assert_eq!(ring.pop_byte(), Some(0x7F));
        }

        // Also test init_in_place_with_high_water on 0xA5-poisoned memory.
        let mut slot2: MaybeUninit<SpscRing<N>> = MaybeUninit::uninit();
        let requested_hw = N / 2;
        // SAFETY: `slot2` is valid for writes of `size_of::<SpscRing<N>>()` bytes.
        unsafe {
            core::ptr::write_bytes(
                slot2.as_mut_ptr().cast::<u8>(),
                0xA5,
                size_of::<SpscRing<N>>(),
            );
            SpscRing::init_in_place_with_high_water(slot2.as_mut_ptr(), requested_hw);
        }
        // SAFETY: `init_in_place_with_high_water` initialized all fields.
        let ring2 = unsafe { slot2.assume_init() };
        assert_eq!(ring2.high_water_threshold(), requested_hw);
        assert!(ring2.is_empty());
        assert_eq!(ring2.peak_used(), 0);
    }

    #[test]
    fn poison_memory_init_in_place_and_alignment_checks() {
        use crate::hdlc::{HdlcDecoder, HdlcEncoder};
        use crate::mux::{DualCdcBridge, HostPort, SchedulerConfig};
        use core::mem::{align_of, size_of, MaybeUninit};

        // 1. SpscRing across boundary and production capacities.
        verify_poisoned_spsc_init_in_place::<0>();
        verify_poisoned_spsc_init_in_place::<1>();
        verify_poisoned_spsc_init_in_place::<7>();
        verify_poisoned_spsc_init_in_place::<16>();
        verify_poisoned_spsc_init_in_place::<17>();
        verify_poisoned_spsc_init_in_place::<2048>();

        // 2. HdlcDecoder on 0xA5-poisoned memory.
        let mut dec_slot: MaybeUninit<HdlcDecoder<64>> = MaybeUninit::uninit();
        // SAFETY: `dec_slot` is valid for writes of `size_of::<HdlcDecoder<64>>()` bytes.
        unsafe {
            core::ptr::write_bytes(
                dec_slot.as_mut_ptr().cast::<u8>(),
                0xA5,
                size_of::<HdlcDecoder<64>>(),
            );
            HdlcDecoder::init_in_place(dec_slot.as_mut_ptr());
        }
        // SAFETY: `init_in_place` initialized all fields.
        let mut dec = unsafe { dec_slot.assume_init() };
        let payload = [0x81, 0x02, 0x7E, 0x7D, 0xF8];
        let mut wire = [0u8; 32];
        let n = HdlcEncoder::encode(&payload, &mut wire).unwrap();
        let mut decoded = None;
        dec.feed_slice(&wire[..n], |res| {
            decoded = Some(res.unwrap().to_vec());
        });
        assert_eq!(decoded.as_deref(), Some(payload.as_slice()));

        // 3. DualCdcBridge on 0xA5-poisoned memory + 64-byte alignment check.
        assert!(align_of::<DualCdcBridge<256, 256, 64>>() >= 64);
        let mut br_slot: MaybeUninit<DualCdcBridge<256, 256, 64>> = MaybeUninit::uninit();
        // SAFETY: `br_slot` is valid for writes of `size_of::<DualCdcBridge<256, 256, 64>>()` bytes.
        unsafe {
            core::ptr::write_bytes(
                br_slot.as_mut_ptr().cast::<u8>(),
                0xA5,
                size_of::<DualCdcBridge<256, 256, 64>>(),
            );
            DualCdcBridge::init_in_place_with_config(
                br_slot.as_mut_ptr(),
                SchedulerConfig {
                    max_consecutive_thread: 3,
                },
            );
        }
        // SAFETY: `init_in_place_with_config` initialized all fields.
        let mut bridge = unsafe { br_slot.assume_init() };
        assert_eq!(bridge.config().max_consecutive_thread, 3);
        assert!(!bridge.is_host_connected(HostPort::Thread));
        assert!(!bridge.is_host_connected(HostPort::Zigbee));
        assert_eq!(bridge.feed_host_bytes(HostPort::Thread, &wire[..n]), 1);
        let mut out = [0u8; 64];
        let (port, len) = bridge.poll_radio_tx_frame(&mut out).unwrap().unwrap();
        assert_eq!(port, HostPort::Thread);
        assert_eq!(&out[..len], &payload);
    }

    fn run_multithreaded_spsc_flush_and_retry_torture<const N: usize>(total_frames: u32) {
        use std::sync::atomic::AtomicBool;
        use std::thread;

        let mut ring: SpscRing<N> = SpscRing::new();
        let (mut prod, mut cons) = ring.split();

        let done = AtomicBool::new(false);
        let flush_target = AtomicUsize::new(0);
        let flush_epoch = AtomicUsize::new(0);

        let max_payload = (N - 2).min(12);
        assert!(max_payload >= 5);

        let (popped_count, retry_count, flush_count, last_seq) = thread::scope(|s| {
            s.spawn(|| {
                let mut frame = [0u8; 12];
                for seq in 0..total_frames {
                    let len = 5 + ((seq as usize).wrapping_mul(7) % (max_payload - 4));
                    frame[0..4].copy_from_slice(&seq.to_le_bytes());
                    let mut checksum = 0x5Au8;
                    for (i, slot) in frame[4..len].iter_mut().enumerate() {
                        let v = (seq as u8).wrapping_mul(19).wrapping_add(i as u8);
                        *slot = v;
                        checksum ^= v;
                    }
                    // Store checksum in last byte of payload.
                    frame[len - 1] ^= checksum;

                    while prod.push_frame(&frame[..len]).is_err() {
                        thread::yield_now();
                    }

                    // Periodically publish a tail snapshot for concurrent flush_to, leaving
                    // the final 32 frames un-flushed so consumer observes the tail end too.
                    if seq > 0 && seq % 250 == 0 && seq + 32 < total_frames {
                        let snap = prod.tail_snapshot();
                        flush_target.store(snap, Ordering::Release);
                        flush_epoch.fetch_add(1, Ordering::Release);
                    }
                }
                done.store(true, Ordering::Release);
            });

            let mut popped = 0u64;
            let mut retries = 0u64;
            let mut flushes = 0u64;
            let mut seen_epoch = 0usize;
            let mut last_seq: Option<u32> = None;
            let mut pending_retry_seq: Option<u32> = None;
            let mut attempt = 0u64;
            let mut idle_spins = 0u32;

            loop {
                // Check for a newly published flush_to target from the producer.
                let cur_epoch = flush_epoch.load(Ordering::Acquire);
                if cur_epoch != seen_epoch {
                    let snap = flush_target.load(Ordering::Acquire);
                    cons.flush_to(snap);
                    seen_epoch = cur_epoch;
                    flushes += 1;
                    pending_retry_seq = None;
                }

                attempt = attempt.wrapping_add(1);
                let force_err = (attempt & 3) == 0; // 25% Err retries

                let res: Result<Option<(u32, usize)>, u32> = cons.try_pop_frame_with(|a, b| {
                    let total_len = a.len() + b.len();
                    assert!(
                        (5..=max_payload).contains(&total_len),
                        "corrupted frame length {total_len} for N={N}"
                    );
                    let mut buf = [0u8; 12];
                    buf[..a.len()].copy_from_slice(a);
                    buf[a.len()..total_len].copy_from_slice(b);

                    let seq = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let expected_len = 5 + ((seq as usize).wrapping_mul(7) % (max_payload - 4));
                    assert_eq!(total_len, expected_len, "length mismatch for seq={seq}");

                    // Verify payload integrity.
                    let mut checksum = 0x5Au8;
                    for i in 0..(total_len - 4) {
                        let expected_v = (seq as u8).wrapping_mul(19).wrapping_add(i as u8);
                        if i + 1 < total_len - 4 {
                            assert_eq!(buf[4 + i], expected_v, "payload corruption at seq={seq}");
                            checksum ^= expected_v;
                        } else {
                            assert_eq!(buf[4 + i], checksum, "checksum mismatch at seq={seq}");
                        }
                    }

                    if force_err {
                        Err(seq)
                    } else {
                        Ok((seq, total_len))
                    }
                });

                match res {
                    Ok(Some((seq, _))) => {
                        idle_spins = 0;
                        if let Some(prev_retry) = pending_retry_seq.take() {
                            assert_eq!(
                                seq, prev_retry,
                                "Err retry in try_pop_frame_with must preserve exact same frame"
                            );
                        }
                        if let Some(prev) = last_seq {
                            assert!(
                                seq > prev,
                                "non-monotonic sequence: got {seq} after {prev} (N={N})"
                            );
                        }
                        last_seq = Some(seq);
                        popped += 1;
                    }
                    Ok(None) => {
                        if done.load(Ordering::Acquire) {
                            idle_spins += 1;
                            if idle_spins > 64 {
                                break;
                            }
                        }
                        thread::yield_now();
                    }
                    Err(seq) => {
                        idle_spins = 0;
                        if let Some(prev_retry) = pending_retry_seq {
                            assert_eq!(seq, prev_retry);
                        } else {
                            pending_retry_seq = Some(seq);
                        }
                        retries += 1;
                    }
                }
            }

            (popped, retries, flushes, last_seq)
        });

        assert!(ring.is_empty());
        assert!(popped_count > 0);
        assert!(retry_count > 0);
        assert!(flush_count > 0);
        assert_eq!(
            last_seq,
            Some(total_frames - 1),
            "consumer must receive final un-flushed frame for N={N}"
        );
    }

    #[test]
    fn multithreaded_spsc_try_pop_frame_with_retries_and_concurrent_flush_to_torture() {
        // 8,000 * 3 = 24,000 frames total across N = 17, 63, 64.
        run_multithreaded_spsc_flush_and_retry_torture::<17>(8_000);
        run_multithreaded_spsc_flush_and_retry_torture::<63>(8_000);
        run_multithreaded_spsc_flush_and_retry_torture::<64>(8_000);
    }

    #[test]
    fn degenerate_capacities_and_error_paths() {
        // 1. SpscRing::<0>
        let mut ring0: SpscRing<0> = SpscRing::new();
        assert_eq!(ring0.capacity(), 0);
        assert_eq!(ring0.high_water_threshold(), 0);
        assert!(ring0.is_empty());
        assert!(ring0.is_full());
        assert_eq!(ring0.len(), 0);
        assert_eq!(ring0.free(), 0);
        assert_eq!(ring0.fill_percent(), 100);
        assert!(!ring0.is_high_water());
        assert_eq!(ring0.backpressure(), BackpressureState::Full);
        assert_eq!(ring0.push_byte(0x42), Err(RingError::Full));
        assert_eq!(ring0.push_slice(&[1]), Err(RingError::Full));
        assert_eq!(ring0.push_slice(&[]), Ok(()));
        assert_eq!(ring0.push_frame(&[]), Err(RingError::Full));
        assert_eq!(ring0.pop_byte(), None);
        let mut out = [0u8; 8];
        assert_eq!(ring0.pop_slice(&mut out), 0);
        assert_eq!(ring0.peek_frame_len(), None);
        assert_eq!(ring0.peek_frame(&mut out), Err(RingError::Empty));
        assert_eq!(ring0.pop_frame(&mut out), Err(RingError::Empty));
        assert_eq!(ring0.discard_frame(), Err(RingError::Empty));
        assert_eq!(ring0.try_pop_frame_with(|_, _| Ok::<(), ()>(())), Ok(None));
        ring0.flush_consumer();
        ring0.flush_consumer_to(0);

        // 2. SpscRing::<1>
        let ring1: SpscRing<1> = SpscRing::new();
        assert_eq!(ring1.capacity(), 1);
        assert_eq!(ring1.high_water_threshold(), 1);
        assert_eq!(ring1.fill_percent(), 0);
        assert_eq!(ring1.backpressure(), BackpressureState::Normal);
        assert_eq!(ring1.push_frame(&[]), Err(RingError::Full));
        assert_eq!(ring1.push_byte(0xAA), Ok(()));
        assert_eq!(ring1.len(), 1);
        assert!(ring1.is_full());
        assert_eq!(ring1.fill_percent(), 100);
        assert_eq!(ring1.backpressure(), BackpressureState::Full);
        assert_eq!(ring1.push_byte(0xBB), Err(RingError::Full));
        assert_eq!(ring1.pop_frame(&mut out), Err(RingError::Empty));
        assert_eq!(ring1.pop_byte(), Some(0xAA));
        assert!(ring1.is_empty());
        assert_eq!(ring1.fill_percent(), 0);

        // 3. with_high_water(0)
        let ring_hw0: SpscRing<8> = SpscRing::with_high_water(0);
        assert_eq!(ring_hw0.high_water_threshold(), 0);
        assert!(ring_hw0.is_high_water());
        assert_eq!(ring_hw0.backpressure(), BackpressureState::HighWater);
        ring_hw0.push_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(ring_hw0.backpressure(), BackpressureState::Full);
        assert_eq!(ring_hw0.fill_percent(), 100);

        // 4. FrameTooLarge (> u16::MAX)
        let mut ring_big: SpscRing<64> = SpscRing::new();
        let oversized = vec![0x5Au8; (u16::MAX as usize) + 1];
        assert_eq!(
            ring_big.push_frame(&oversized),
            Err(RingError::FrameTooLarge)
        );
        assert!(ring_big.is_empty());
        {
            let (mut prod, _cons) = ring_big.split();
            assert_eq!(prod.push_frame(&oversized), Err(RingError::FrameTooLarge));
            assert!(prod.is_empty());
        }

        // 5. Corrupted truncated length header (header claims 10 bytes, only 3 bytes present)
        let mut ring_corrupt: SpscRing<16> = SpscRing::new();
        ring_corrupt
            .push_slice(&[10u8, 0u8, 0xAA, 0xBB, 0xCC])
            .unwrap();
        assert_eq!(ring_corrupt.peek_frame_len(), None);
        assert_eq!(ring_corrupt.peek_frame(&mut out), Err(RingError::Corrupted));
        assert_eq!(ring_corrupt.pop_frame(&mut out), Err(RingError::Corrupted));
        assert_eq!(ring_corrupt.discard_frame(), Err(RingError::Corrupted));
        assert_eq!(
            ring_corrupt.try_pop_frame_with(|_, _| Ok::<(), ()>(())),
            Ok(None)
        );
        {
            let (_prod, mut cons) = ring_corrupt.split();
            assert_eq!(cons.peek_frame_len(), None);
            assert_eq!(cons.peek_frame(&mut out), Err(RingError::Corrupted));
            assert_eq!(cons.pop_frame(&mut out), Err(RingError::Corrupted));
            assert_eq!(cons.discard_frame(), Err(RingError::Corrupted));
            assert_eq!(cons.try_pop_frame_with(|_, _| Ok::<(), ()>(())), Ok(None));
        }
    }
}
