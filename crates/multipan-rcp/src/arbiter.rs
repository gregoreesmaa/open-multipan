// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cross-stack TX Arbiter with Thread CSL deadline protection, frame-boundary awareness,
//! anti-starvation scheduling, and local-deferral vs CCA-failure separation.

use crate::hal::CsmaParams;
use ieee802154_core::frame::MAX_PSDU_LEN;
use ieee802154_core::spinel::Iid;

/// Default bounded capacity per TX queue.
pub const DEFAULT_QUEUE_CAP: usize = 16;

/// Maximum number of simultaneously reserved Thread CSL windows.
pub const MAX_CSL_WINDOWS: usize = 64;

/// Rolling measurement window duration for [`ChannelLoadEstimator`] (250 ms).
pub const CHANNEL_LOAD_WINDOW_US: u64 = 250_000;

/// In-window CCA failure burst threshold that immediately activates [`WIDENED_CSMA_PARAMS`]
/// and elevated pacing without waiting up to [`CHANNEL_LOAD_WINDOW_US`] (250 ms) for EWMA
/// window rollover (e.g., during simultaneous Thread + Zigbee cold-boot bursts).
pub const IN_WINDOW_CCA_BURST_THRESHOLD: u16 = 4;

/// Light-load IEEE 802.15.4 CSMA-CA parameters for Zigbee (`IID 1`) on initial
/// unscheduled TX (`csma_retries == 0`) when channel load is clean (`busy_pct < 18%`,
/// `cca_fail_pct < 5%`, `window_cca_fails < 4`): `min_be = 1` saves ~0.96 ms avg backoff.
pub const LIGHT_LOAD_ZIGBEE_CSMA_PARAMS: CsmaParams = CsmaParams {
    max_backoffs: 4,
    min_be: 1,
    max_be: 5,
    cca_enabled: true,
};

/// Light-load Zigbee CSL guard band (us) when `min_be = 1` (`1 * 320 + 260 = 580`, rounded to `600`).
pub const LIGHT_LOAD_ZIGBEE_CSL_GUARD_US: u64 = 600;

/// Widened IEEE 802.15.4 CSMA-CA parameters recommended under elevated channel load
/// (`busy_pct >= 18%` or `cca_fail_pct >= 5%`).
pub const WIDENED_CSMA_PARAMS: CsmaParams = CsmaParams {
    max_backoffs: 4,
    min_be: 3,
    max_be: 5,
    cca_enabled: true,
};

/// Default anti-starvation cap: maximum consecutive Thread transmissions while
/// Zigbee has pending traffic before yielding a slot to Zigbee.
pub const DEFAULT_MAX_CONSECUTIVE_THREAD_TX: u8 = 1;

/// Bounded consecutive distinct CSL deferral escape cap: if a ready frame is locally
/// deferred across this many distinct consecutive CSL windows without any deferred-eligible
/// TX succeeding, the arbiter escapes deferral once outside an active CSL window so
/// `DeferredLocal` can never livelock (e.g., when frame airtime exceeds `period_us - window_us`).
pub const DEFAULT_MAX_CONSECUTIVE_CSL_DEFERRALS: u8 = 4;

/// Default IEEE 802.15.4 `macMaxCSMABackoffs` retry limit.
pub const DEFAULT_MAX_CSMA_RETRIES: u8 = 4;

/// IEEE 802.15.4 `aUnitBackoffPeriod` (20 symbols at 16 us/symbol = 320 us).
pub const A_UNIT_BACKOFF_PERIOD_US: u64 = 320;

/// Non-zero default seed for the deterministic `xorshift32` CSMA-CA backoff PRNG.
const DEFAULT_RNG_SEED: u32 = 0x9E37_79B9;

/// TX priority class within the arbiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPriority {
    /// High-priority time-critical traffic (e.g., Thread CSL, MLE, Child Update).
    High,
    /// Normal / bulk traffic.
    Normal,
}

/// Errors returned by [`TxArbiter`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArbiterError {
    /// Target IID's bounded TX queue is full.
    QueueFull,
    /// Frame is empty (0 bytes).
    EmptyFrame,
    /// Frame exceeds [`MAX_PSDU_LEN`] (127 bytes).
    InvalidFrameLen,
    /// IID is not a radio data stack (`Thread` or `Zigbee`).
    UnsupportedIid,
    /// CSL window table is full or `end_us <= start_us`.
    InvalidOrFullCslWindow,
}

impl core::fmt::Display for ArbiterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::QueueFull => f.write_str("TX arbiter queue full"),
            Self::EmptyFrame => f.write_str("TX frame is empty"),
            Self::InvalidFrameLen => f.write_str("TX frame exceeds MAX_PSDU_LEN"),
            Self::UnsupportedIid => f.write_str("unsupported Spinel IID for TX arbiter"),
            Self::InvalidOrFullCslWindow => f.write_str("CSL window invalid or table full"),
        }
    }
}

impl core::error::Error for ArbiterError {}

/// A queued IEEE 802.15.4 TX frame owned by a specific Spinel IID.
#[derive(Clone, Copy, Debug)]
pub struct TxRequest {
    /// Scheduled hardware TX timestamp in microseconds (valid when `has_tx_time` is true).
    pub tx_time_us: u64,
    /// Earliest timestamp (us) at which this frame may retry after a CSMA-CA backoff (`0` = none).
    pub backoff_until_us: u64,
    /// Stamped IEEE 802.15.4 MAC frame counter when `header_updated` is `true` (`0` otherwise).
    pub tx_frame_counter: u32,
    /// Whether `tx_time_us` holds a scheduled hardware TX timestamp.
    pub has_tx_time: bool,
    pub iid: Iid,
    pub priority: TxPriority,
    pub len: u8,
    /// Number of hardware CCA failures already consumed by this frame.
    /// NOT incremented on [`ArbiterDecision::DeferredLocal`].
    pub csma_retries: u8,
    /// Maximum hardware CCA retries before reporting `ChannelAccessFailure`.
    pub max_csma_retries: u8,
    /// Number of MAC frame retransmissions (`NO_ACK`) already consumed by this frame.
    pub frame_retries: u8,
    /// Maximum MAC frame retransmissions on `NO_ACK` (`StreamRawTxMeta::max_frame_retries`).
    pub max_frame_retries: u8,
    /// Whether CSMA-CA / CCA is enabled for this transmission (`true` by default).
    pub csma_ca_enabled: bool,
    /// Whether the RCP updated the MAC header (e.g., stamped a frame counter) during TX preparation.
    pub header_updated: bool,
    /// Stamped IEEE 802.15.4 MAC key index when `header_updated` is `true` (`0` otherwise).
    pub tx_key_id: u8,
    /// Spinel Transaction ID (TID) for reporting TX status back to the host.
    pub tid: u8,
    /// Target IEEE 802.15.4 channel for opportunistic micro-hops (`0` = dynamic home channel).
    pub channel: u8,
    pub frame: [u8; MAX_PSDU_LEN],
}

impl TxRequest {
    const EMPTY: Self = Self {
        tx_time_us: 0,
        backoff_until_us: 0,
        tx_frame_counter: 0,
        has_tx_time: false,
        iid: Iid::Thread,
        priority: TxPriority::Normal,
        len: 0,
        csma_retries: 0,
        max_csma_retries: DEFAULT_MAX_CSMA_RETRIES,
        frame_retries: 0,
        max_frame_retries: 0,
        csma_ca_enabled: true,
        header_updated: false,
        tx_key_id: 0,
        tid: 0,
        channel: 0,
        frame: [0u8; MAX_PSDU_LEN],
    };

    /// Creates a new [`TxRequest`] from a raw IEEE 802.15.4 frame slice.
    pub fn new(
        iid: Iid,
        priority: TxPriority,
        raw_frame: &[u8],
        tx_time_us: Option<u64>,
        tid: u8,
    ) -> Result<Self, ArbiterError> {
        if raw_frame.is_empty() {
            return Err(ArbiterError::EmptyFrame);
        }
        if raw_frame.len() > MAX_PSDU_LEN {
            return Err(ArbiterError::InvalidFrameLen);
        }
        let mut frame = [0u8; MAX_PSDU_LEN];
        frame[..raw_frame.len()].copy_from_slice(raw_frame);
        Ok(Self {
            tx_time_us: tx_time_us.unwrap_or(0),
            backoff_until_us: 0,
            tx_frame_counter: 0,
            has_tx_time: tx_time_us.is_some(),
            iid,
            priority,
            len: raw_frame.len() as u8,
            csma_retries: 0,
            max_csma_retries: DEFAULT_MAX_CSMA_RETRIES,
            frame_retries: 0,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            header_updated: false,
            tx_key_id: 0,
            tid,
            channel: 0,
            frame,
        })
    }

    /// Returns the optional scheduled hardware TX timestamp in microseconds.
    #[inline]
    pub const fn tx_time_us(&self) -> Option<u64> {
        if self.has_tx_time {
            Some(self.tx_time_us)
        } else {
            None
        }
    }

    /// Returns the earliest timestamp at which this request is eligible to transmit,
    /// combining any scheduled `tx_time_us` with any CSMA-CA `backoff_until_us`.
    #[inline]
    pub const fn ready_time_us(&self) -> Option<u64> {
        match (self.tx_time_us(), self.backoff_until_us) {
            (Some(ts), b) => Some(if ts > b { ts } else { b }),
            (None, 0) => None,
            (None, b) => Some(b),
        }
    }

    /// Returns `true` if this request is eligible to transmit at `now_us`
    /// (neither waiting on a future scheduled `tx_time_us` nor in CSMA-CA backoff).
    #[inline]
    pub const fn is_ready_at(&self, now_us: u64) -> bool {
        self.is_ready_at_with_lead(now_us, 0)
    }

    /// Returns `true` if this request is eligible to transmit at `now_us` when scheduled
    /// transmissions are dispatched `schedule_lead_us` early for hardware ramp-up.
    #[inline]
    pub const fn is_ready_at_with_lead(&self, now_us: u64, schedule_lead_us: u64) -> bool {
        (!self.has_tx_time || now_us.saturating_add(schedule_lead_us) >= self.tx_time_us)
            && now_us >= self.backoff_until_us
    }

    /// Returns the valid frame bytes slice.
    #[inline]
    pub fn frame_bytes(&self) -> &[u8] {
        &self.frame[..self.len as usize]
    }

    /// Returns `true` if the IEEE 802.15.4 FCF Ack Request bit (bit 5 of byte 0) is set.
    #[inline]
    pub fn ack_requested(&self) -> bool {
        self.len >= 2 && (self.frame[0] & 0x20) != 0
    }

    /// Returns `true` if the IEEE 802.15.4 FCF Frame Version field (bits 4..6 of byte 1)
    /// indicates IEEE 802.15.4-2015 (`0b10` == 2).
    #[inline]
    pub fn is_2015_frame(&self) -> bool {
        self.len >= 2 && ((self.frame[1] >> 4) & 0x03) == 2
    }
}

impl PartialEq for TxRequest {
    fn eq(&self, other: &Self) -> bool {
        self.iid == other.iid
            && self.priority == other.priority
            && self.tx_time_us() == other.tx_time_us()
            && self.backoff_until_us == other.backoff_until_us
            && self.csma_retries == other.csma_retries
            && self.max_csma_retries == other.max_csma_retries
            && self.frame_retries == other.frame_retries
            && self.max_frame_retries == other.max_frame_retries
            && self.csma_ca_enabled == other.csma_ca_enabled
            && self.header_updated == other.header_updated
            && self.tx_key_id == other.tx_key_id
            && self.tx_frame_counter == other.tx_frame_counter
            && self.tid == other.tid
            && self.channel == other.channel
            && self.frame_bytes() == other.frame_bytes()
    }
}

impl Eq for TxRequest {}

/// Scheduling decision returned by [`TxArbiter::poll_next`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArbiterDecision {
    /// All TX queues are empty.
    Idle,
    /// Radio is currently executing an active TX/ACK exchange (frame-boundary protection).
    Busy,
    /// Selected frame is ready to perform CCA and transmit.
    Transmit(TxRequest),
    /// Head frame has a future hardware TX timestamp (`now_us < tx_time_us`) and remains
    /// queued until `tx_time_us` so CCA runs right at the scheduled transmission instant.
    ScheduledWait { iid: Iid, tx_time_us: u64 },
    /// Frame was deferred locally (e.g., Zigbee airtime overlaps a Thread CSL window).
    ///
    /// The frame remains queued and its `csma_retries` counter is NOT incremented.
    DeferredLocal { iid: Iid, retry_after_us: u64 },
}

/// Outcome of reporting a hardware CCA failure via [`TxArbiter::on_cca_failure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcaFailureOutcome {
    /// Frame was re-queued at the front of its queue for another CSMA-CA attempt.
    RetryQueued { retries: u8 },
    /// Frame exhausted `max_csma_retries` and was dropped (`ChannelAccessFailure`).
    RetriesExhausted { iid: Iid, tid: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CslWindow {
    start_us: u64,
    end_us: u64,
}

impl CslWindow {
    const EMPTY: Self = Self {
        start_us: 0,
        end_us: 0,
    };
}

/// Computes `n % (d as u64)` without emitting software 64-bit division (`__aeabi_uldivmod`).
#[inline]
const fn rem_u64_by_u32(n: u64, d: u32) -> u32 {
    if n <= u32::MAX as u64 {
        (n as u32) % d
    } else {
        let mut rem = ((n >> 32) as u32) % d;
        let lo = n as u32;
        if d < (1u32 << 24) {
            rem = ((rem << 8) | ((lo >> 24) & 0xFF)) % d;
            rem = ((rem << 8) | ((lo >> 16) & 0xFF)) % d;
            rem = ((rem << 8) | ((lo >> 8) & 0xFF)) % d;
            ((rem << 8) | (lo & 0xFF)) % d
        } else {
            let d64 = d as u64;
            let mut r = rem as u64;
            let mut bit = 32u32;
            while bit > 0 {
                bit -= 1;
                r = (r << 1) | (((lo >> bit) & 1) as u64);
                if r >= d64 {
                    r -= d64;
                }
            }
            r as u32
        }
    }
}

/// Periodic Thread CSL RX sample schedule for O(1) overlap protection in [`TxArbiter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodicCslSchedule {
    /// CSL period in microseconds (`csl_period * 160`).
    pub period_us: u32,
    /// Reference CSL sample timestamp in microseconds.
    pub phase_ref_us: u64,
    /// Active RX sample window duration in microseconds (e.g., `2_000` us).
    pub window_us: u64,
}

impl PeriodicCslSchedule {
    /// Returns `Some(end_us)` of the latest periodic CSL window `[sample, sample + window_us)`
    /// overlapping `[start_us, end_us)`, or `None` if no periodic window overlaps.
    #[inline]
    pub const fn overlap_end(&self, start_us: u64, end_us: u64) -> Option<u64> {
        if self.period_us == 0
            || self.window_us == 0
            || (self.period_us as u64) <= self.window_us
            || end_us <= start_us
        {
            return None;
        }
        let t = end_us - 1;
        let last_sample = if t >= self.phase_ref_us {
            let rem = rem_u64_by_u32(t - self.phase_ref_us, self.period_us);
            t - (rem as u64)
        } else {
            let rem = rem_u64_by_u32(self.phase_ref_us - t, self.period_us);
            if rem == 0 {
                t
            } else {
                let back = (self.period_us - rem) as u64;
                match t.checked_sub(back) {
                    Some(s) => s,
                    None => return None,
                }
            }
        };
        let win_end = last_sample.saturating_add(self.window_us);
        if win_end > start_us {
            Some(win_end)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveTx {
    iid: Iid,
    until_us: u64,
}

/// Fixed-capacity `no_std` circular buffer of [`TxRequest`]s.
struct BoundedTxQueue<const N: usize> {
    slots: [TxRequest; N],
    head: usize,
    len: usize,
}

impl<const N: usize> BoundedTxQueue<N> {
    const fn new() -> Self {
        const {
            assert!(N > 0);
        }
        Self {
            slots: [TxRequest::EMPTY; N],
            head: 0,
            len: 0,
        }
    }

    unsafe fn init_in_place(dst: *mut Self) {
        const {
            assert!(N > 0);
        }
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned, and points to
        // uninitialized or already-dropped memory. Each field is initialized exactly once via
        // `addr_of_mut!` without materializing `[TxRequest; N]` on the stack.
        unsafe {
            let slots_ptr = core::ptr::addr_of_mut!((*dst).slots).cast::<TxRequest>();
            for i in 0..N {
                slots_ptr.add(i).write(TxRequest::EMPTY);
            }
            core::ptr::addr_of_mut!((*dst).head).write(0);
            core::ptr::addr_of_mut!((*dst).len).write(0);
        }
    }

    #[inline]
    const fn wrap(x: usize) -> usize {
        if N.is_power_of_two() {
            x & (N - 1)
        } else {
            x % N
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    fn push_back(&mut self, req: TxRequest) -> Result<(), ArbiterError> {
        if self.len >= N {
            return Err(ArbiterError::QueueFull);
        }
        let tail = Self::wrap(self.head + self.len);
        self.slots[tail] = req;
        self.len += 1;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_back_raw(
        &mut self,
        iid: Iid,
        priority: TxPriority,
        raw_frame: &[u8],
        tx_time_us: Option<u64>,
        tid: u8,
        csma_ca_enabled: bool,
        max_csma_retries: u8,
        max_frame_retries: u8,
        header_updated: bool,
        tx_key_id: u8,
        tx_frame_counter: u32,
        channel: u8,
    ) -> Result<(), ArbiterError> {
        if self.len >= N {
            return Err(ArbiterError::QueueFull);
        }
        let tail = Self::wrap(self.head + self.len);
        let slot = &mut self.slots[tail];
        let prev_len = slot.len as usize;
        slot.tx_time_us = tx_time_us.unwrap_or(0);
        slot.backoff_until_us = 0;
        slot.tx_frame_counter = tx_frame_counter;
        slot.has_tx_time = tx_time_us.is_some();
        slot.iid = iid;
        slot.priority = priority;
        slot.len = raw_frame.len() as u8;
        slot.csma_retries = 0;
        slot.max_csma_retries = max_csma_retries;
        slot.frame_retries = 0;
        slot.max_frame_retries = max_frame_retries;
        slot.csma_ca_enabled = csma_ca_enabled;
        slot.header_updated = header_updated;
        slot.tx_key_id = tx_key_id;
        slot.tid = tid;
        slot.channel = channel;
        slot.frame[..raw_frame.len()].copy_from_slice(raw_frame);
        if prev_len > raw_frame.len() {
            slot.frame[raw_frame.len()..prev_len].fill(0);
        }
        self.len += 1;
        Ok(())
    }

    #[inline]
    fn edf_key(req: &TxRequest) -> (bool, u64) {
        (req.has_tx_time, req.tx_time_us)
    }

    /// Inserts `req` in Earliest-Deadline-First order (`has_tx_time == false` immediate frames
    /// first, then ascending `tx_time_us`, preserving FIFO order on ties). O(N) for N <= 16.
    fn push_edf(&mut self, req: TxRequest) -> Result<(), ArbiterError> {
        self.push_back(req)?;
        self.bubble_tail_edf();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_edf_raw(
        &mut self,
        iid: Iid,
        priority: TxPriority,
        raw_frame: &[u8],
        tx_time_us: Option<u64>,
        tid: u8,
        csma_ca_enabled: bool,
        max_csma_retries: u8,
        max_frame_retries: u8,
        header_updated: bool,
        tx_key_id: u8,
        tx_frame_counter: u32,
        channel: u8,
    ) -> Result<(), ArbiterError> {
        self.push_back_raw(
            iid,
            priority,
            raw_frame,
            tx_time_us,
            tid,
            csma_ca_enabled,
            max_csma_retries,
            max_frame_retries,
            header_updated,
            tx_key_id,
            tx_frame_counter,
            channel,
        )?;
        self.bubble_tail_edf();
        Ok(())
    }

    fn bubble_tail_edf(&mut self) {
        let mut offset = self.len.saturating_sub(1);
        while offset > 0 {
            let cur = Self::wrap(self.head + offset);
            let prev = Self::wrap(self.head + offset - 1);
            if Self::edf_key(&self.slots[prev]) <= Self::edf_key(&self.slots[cur]) {
                break;
            }
            self.slots.swap(prev, cur);
            offset -= 1;
        }
    }

    fn push_front(&mut self, req: TxRequest) -> Result<(), ArbiterError> {
        if self.len >= N {
            return Err(ArbiterError::QueueFull);
        }
        self.head = Self::wrap(self.head + N - 1);
        self.slots[self.head] = req;
        self.len += 1;
        Ok(())
    }

    #[inline]
    fn peek(&self) -> Option<&TxRequest> {
        if self.len == 0 {
            None
        } else {
            Some(&self.slots[self.head])
        }
    }

    fn pop_front(&mut self) -> Option<TxRequest> {
        if self.len == 0 {
            return None;
        }
        let item = self.slots[self.head];
        self.head = Self::wrap(self.head + 1);
        self.len -= 1;
        Some(item)
    }

    /// Returns `true` if any entry in the queue is ready at `now_us` with `lead_us`.
    #[inline]
    fn has_ready(&self, now_us: u64, lead_us: u64) -> bool {
        for i in 0..self.len {
            let idx = Self::wrap(self.head + i);
            if self.slots[idx].is_ready_at_with_lead(now_us, lead_us) {
                return true;
            }
        }
        false
    }

    /// Scans the queue from front to back, removes and returns the first element matching
    /// `pred`, preserving the relative FIFO/EDF order of all remaining elements.
    fn pop_first_matching<F>(&mut self, mut pred: F) -> Option<TxRequest>
    where
        F: FnMut(&TxRequest) -> bool,
    {
        for i in 0..self.len {
            let idx = Self::wrap(self.head + i);
            if pred(&self.slots[idx]) {
                let item = self.slots[idx];
                if i == 0 {
                    self.head = Self::wrap(self.head + 1);
                } else {
                    for j in i..(self.len - 1) {
                        let dst = Self::wrap(self.head + j);
                        let src = Self::wrap(self.head + j + 1);
                        self.slots[dst] = self.slots[src];
                    }
                }
                self.len -= 1;
                return Some(item);
            }
        }
        None
    }

    /// Scans the queue for the earliest future `ready_time_us() > now_us` among entries
    /// matching `pred`.
    fn earliest_future_ready_matching<F>(&self, now_us: u64, mut pred: F) -> Option<u64>
    where
        F: FnMut(&TxRequest) -> bool,
    {
        let mut earliest: Option<u64> = None;
        for i in 0..self.len {
            let idx = Self::wrap(self.head + i);
            let r = &self.slots[idx];
            if pred(r) {
                if let Some(ts) = r.ready_time_us() {
                    if now_us < ts && earliest.is_none_or(|e| ts < e) {
                        earliest = Some(ts);
                    }
                }
            }
        }
        earliest
    }

    #[inline]
    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

/// Integer-only (Q8 fixed-point, zero-float) rolling channel load and CCA failure estimator
/// over 250 ms windows (`CHANNEL_LOAD_WINDOW_US`), providing adaptive TX pacing and CSMA-CA
/// parameter recommendations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelLoadEstimator {
    window_start_us: u64,
    window_airtime_us: u32,
    window_cca_total: u16,
    window_cca_fails: u16,
    /// Smoothed airtime utilization in Q8 percent (`0..=25_600`, where `256 == 1.00%`).
    busy_q8: u16,
    /// Smoothed CCA failure rate in Q8 percent (`0..=25_600`, where `256 == 1.00%`).
    cca_fail_q8: u16,
    initialized: bool,
}

impl ChannelLoadEstimator {
    /// 100.00% in Q8 fixed-point (`100 << 8`).
    const MAX_PCT_Q8: u16 = 100 << 8;

    /// Creates a new zeroed [`ChannelLoadEstimator`].
    pub const fn new() -> Self {
        Self {
            window_start_us: 0,
            window_airtime_us: 0,
            window_cca_total: 0,
            window_cca_fails: 0,
            busy_q8: 0,
            cca_fail_q8: 0,
            initialized: false,
        }
    }

    /// Resets all rolling statistics and window state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Advances rolling 250 ms windows up to `now_us`, folding completed windows into the
    /// Q8 EWMA (`alpha = 1/2`) and decaying across any elapsed idle windows.
    pub fn advance(&mut self, now_us: u64) {
        if !self.initialized {
            self.window_start_us = now_us;
            self.initialized = true;
            return;
        }
        if now_us < self.window_start_us {
            return;
        }
        let elapsed = now_us - self.window_start_us;
        if elapsed < CHANNEL_LOAD_WINDOW_US {
            return;
        }
        const WINDOW_US_U32: u32 = CHANNEL_LOAD_WINDOW_US as u32;
        const _: () = assert!(CHANNEL_LOAD_WINDOW_US == 250_000);

        if elapsed > u32::MAX as u64 {
            // More than ~71.5 minutes (>17,179 windows) elapsed: EWMA decays completely to 0.
            // Reset directly to `now_us` without invoking 64-bit software division (`__aeabi_uldivmod`).
            self.busy_q8 = 0;
            self.cca_fail_q8 = 0;
            self.window_start_us = now_us;
            self.window_airtime_us = 0;
            self.window_cca_total = 0;
            self.window_cca_fails = 0;
            return;
        }
        let windows_elapsed = (elapsed as u32) / WINDOW_US_U32;

        // Fold the completed active window into the Q8 EWMA (alpha = 1/2) using 32-bit UDIV:
        // (clamped_airtime * 25_600) / 250_000 == (clamped_airtime * 256) / 2_500.
        let clamped_airtime = self.window_airtime_us.min(WINDOW_US_U32);
        let sample_busy_q8 = ((clamped_airtime * 256) / 2_500).min(Self::MAX_PCT_Q8 as u32) as u16;
        let busy_round = u32::from(sample_busy_q8 > self.busy_q8);
        self.busy_q8 = ((self.busy_q8 as u32 + sample_busy_q8 as u32 + busy_round) >> 1) as u16;

        if self.window_cca_total > 0 {
            let sample_cca_q8 = (((self.window_cca_fails as u32) * (Self::MAX_PCT_Q8 as u32))
                / (self.window_cca_total as u32))
                .min(Self::MAX_PCT_Q8 as u32) as u16;
            let cca_round = u32::from(sample_cca_q8 > self.cca_fail_q8);
            self.cca_fail_q8 =
                ((self.cca_fail_q8 as u32 + sample_cca_q8 as u32 + cca_round) >> 1) as u16;
        } else {
            self.cca_fail_q8 >>= 1;
        }

        // Decay across any completely idle windows skipped between the active window and `now_us`.
        let extra_idle = windows_elapsed - 1;
        if extra_idle >= 16 {
            self.busy_q8 = 0;
            self.cca_fail_q8 = 0;
        } else if extra_idle > 0 {
            self.busy_q8 >>= extra_idle;
            self.cca_fail_q8 >>= extra_idle;
        }

        self.window_start_us = self
            .window_start_us
            .saturating_add((windows_elapsed as u64) * CHANNEL_LOAD_WINDOW_US);
        self.window_airtime_us = 0;
        self.window_cca_total = 0;
        self.window_cca_fails = 0;
    }

    /// Advances rolling 250 ms windows up to `now_us` if the estimator has already been
    /// initialized by a prior observation, decaying stale load/CCA burst state without
    /// initializing an unused estimator.
    #[inline]
    pub fn advance_if_initialized(&mut self, now_us: u64) {
        if self.initialized {
            self.advance(now_us);
        }
    }

    /// Records `airtime_us` of radio channel airtime at timestamp `now_us`.
    pub fn record_airtime_us(&mut self, now_us: u64, airtime_us: u32) {
        self.advance(now_us);
        self.window_airtime_us = self.window_airtime_us.saturating_add(airtime_us);
    }

    /// Records a single hardware CCA result (`passed == true` for channel clear,
    /// `passed == false` for channel busy) at timestamp `now_us`.
    pub fn record_cca_result(&mut self, now_us: u64, passed: bool) {
        self.advance(now_us);
        self.window_cca_total = self.window_cca_total.saturating_add(1);
        if !passed {
            self.window_cca_fails = self.window_cca_fails.saturating_add(1);
        }
    }

    /// Returns the smoothed channel airtime utilization percentage (`0..=100`).
    #[inline]
    pub const fn busy_pct(&self) -> u8 {
        let pct = self.busy_q8 >> 8;
        if pct > 100 {
            100
        } else {
            pct as u8
        }
    }

    /// Returns the smoothed CCA failure rate percentage (`0..=100`).
    #[inline]
    pub const fn cca_fail_pct(&self) -> u8 {
        let pct = self.cca_fail_q8 >> 8;
        if pct > 100 {
            100
        } else {
            pct as u8
        }
    }

    /// Returns the raw Q8 fixed-point airtime utilization (`0..=25_600`).
    #[inline]
    pub const fn busy_q8(&self) -> u16 {
        self.busy_q8
    }

    /// Returns the raw Q8 fixed-point CCA failure rate (`0..=25_600`).
    #[inline]
    pub const fn cca_fail_q8(&self) -> u16 {
        self.cca_fail_q8
    }

    /// Returns the recommended inter-frame TX pacing interval in microseconds:
    /// - `0` us when `busy_pct < 12`, `cca_fail_pct <= 5`, and in-window CCA failures `< 2`
    /// - `3_000` us when `12 <= busy_pct < 20`, `cca_fail_pct <= 5`, and in-window CCA failures `< 2`
    /// - `10_000` us when `busy_pct >= 20`, `cca_fail_pct > 5`, or in-window CCA failures `>= 2`
    #[inline]
    pub const fn recommended_pacing_us(&self) -> u32 {
        let busy = self.busy_pct();
        let cca_fail = self.cca_fail_pct();
        if busy >= 20 || cca_fail > 5 || self.window_cca_fails >= IN_WINDOW_CCA_BURST_THRESHOLD {
            10_000
        } else if busy >= 12 {
            3_000
        } else {
            0
        }
    }

    /// Returns `true` when channel load or CCA failure rate exceeds clean-channel thresholds
    /// (`busy_pct >= 18`, `cca_fail_pct >= 5`, or in-window CCA failures `>= 4`).
    #[inline]
    pub const fn is_congested(&self) -> bool {
        self.busy_pct() >= 18
            || self.cca_fail_pct() >= 5
            || self.window_cca_fails >= IN_WINDOW_CCA_BURST_THRESHOLD
    }

    /// Returns the recommended IEEE 802.15.4 CSMA-CA parameters:
    /// - [`CsmaParams::DEFAULT_802154`] under light load
    /// - [`WIDENED_CSMA_PARAMS`] (`min_be=3, max_be=5, max_backoffs=4`) when
    ///   `busy_pct >= 18`, `cca_fail_pct >= 5`, or in-window CCA failures `>= 4`
    ///   (fast-react burst protection during cold-boot / sudden contention before
    ///   the 250 ms EWMA window rolls over)
    #[inline]
    pub const fn recommended_csma(&self) -> CsmaParams {
        if self.is_congested() {
            WIDENED_CSMA_PARAMS
        } else {
            CsmaParams::DEFAULT_802154
        }
    }

    /// Returns per-IID recommended IEEE 802.15.4 CSMA-CA parameters for an unscheduled TX.
    ///
    /// On clean channels (`!is_congested()`) and initial attempts (`csma_retries == 0`),
    /// Zigbee (`Iid::Zigbee`) uses [`LIGHT_LOAD_ZIGBEE_CSMA_PARAMS`] (`min_be = 1`) while
    /// Thread (`Iid::Thread`) stays at [`CsmaParams::DEFAULT_802154`] (`min_be = 3`).
    /// Any retry (`csma_retries > 0`) or congested channel widens back to [`WIDENED_CSMA_PARAMS`].
    #[inline]
    pub const fn recommended_csma_for(&self, iid: Iid, csma_retries: u8) -> CsmaParams {
        if csma_retries > 0 || self.is_congested() {
            WIDENED_CSMA_PARAMS
        } else if matches!(iid, Iid::Zigbee) {
            LIGHT_LOAD_ZIGBEE_CSMA_PARAMS
        } else {
            CsmaParams::DEFAULT_802154
        }
    }
}

impl Default for ChannelLoadEstimator {
    fn default() -> Self {
        Self::new()
    }
}

/// Cross-stack IEEE 802.15.4 TX arbiter coordinating Thread (`IID 0`) and Zigbee (`IID 1`).
pub struct TxArbiter<const QCAP: usize = DEFAULT_QUEUE_CAP> {
    thread_high: BoundedTxQueue<QCAP>,
    thread_normal: BoundedTxQueue<QCAP>,
    zigbee_high: BoundedTxQueue<QCAP>,
    zigbee_normal: BoundedTxQueue<QCAP>,
    csl_windows: [CslWindow; MAX_CSL_WINDOWS],
    csl_window_count: u8,
    periodic_csl: Option<PeriodicCslSchedule>,
    active_tx: Option<ActiveTx>,
    active_ack_until_us: u64,
    max_consecutive_thread_tx: u8,
    consecutive_thread_tx: u8,
    consecutive_csl_deferrals: u8,
    last_csl_defer_until_us: u64,
    backoff_until_us: u64,
    rng_state: u32,
    csma_guard_us: u64,
    schedule_lead_us: u64,
    load_estimator: ChannelLoadEstimator,
}

impl<const QCAP: usize> TxArbiter<QCAP> {
    /// Creates a new [`TxArbiter`] with default anti-starvation cap (`2`).
    pub const fn new() -> Self {
        Self::with_max_consecutive_thread_tx(DEFAULT_MAX_CONSECUTIVE_THREAD_TX)
    }

    /// Creates a new [`TxArbiter`] with a custom anti-starvation cap.
    pub const fn with_max_consecutive_thread_tx(max_consecutive_thread_tx: u8) -> Self {
        Self {
            thread_high: BoundedTxQueue::new(),
            thread_normal: BoundedTxQueue::new(),
            zigbee_high: BoundedTxQueue::new(),
            zigbee_normal: BoundedTxQueue::new(),
            csl_windows: [CslWindow::EMPTY; MAX_CSL_WINDOWS],
            csl_window_count: 0,
            periodic_csl: None,
            active_tx: None,
            active_ack_until_us: 0,
            max_consecutive_thread_tx,
            consecutive_thread_tx: 0,
            consecutive_csl_deferrals: 0,
            last_csl_defer_until_us: 0,
            backoff_until_us: 0,
            rng_state: DEFAULT_RNG_SEED,
            csma_guard_us: 0,
            schedule_lead_us: 0,
            load_estimator: ChannelLoadEstimator::new(),
        }
    }

    /// Initializes a [`TxArbiter`] in place at `dst` with default anti-starvation cap (`2`)
    /// without constructing the multi-kilobyte TX queues on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `TxArbiter<QCAP>`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place(dst: *mut Self) {
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned,
        // and points to uninitialized or already-dropped memory.
        unsafe {
            Self::init_in_place_with_max_consecutive_thread_tx(
                dst,
                DEFAULT_MAX_CONSECUTIVE_THREAD_TX,
            );
        }
    }

    /// Initializes a [`TxArbiter`] in place at `dst` with a custom anti-starvation cap
    /// without constructing the multi-kilobyte TX queues on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `TxArbiter<QCAP>`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place_with_max_consecutive_thread_tx(
        dst: *mut Self,
        max_consecutive_thread_tx: u8,
    ) {
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned, and points to
        // uninitialized or already-dropped memory. Each field is initialized exactly once via
        // `addr_of_mut!` and sub-queue in-place initializers without large stack temporaries.
        unsafe {
            BoundedTxQueue::init_in_place(core::ptr::addr_of_mut!((*dst).thread_high));
            BoundedTxQueue::init_in_place(core::ptr::addr_of_mut!((*dst).thread_normal));
            BoundedTxQueue::init_in_place(core::ptr::addr_of_mut!((*dst).zigbee_high));
            BoundedTxQueue::init_in_place(core::ptr::addr_of_mut!((*dst).zigbee_normal));
            let csl_ptr = core::ptr::addr_of_mut!((*dst).csl_windows).cast::<CslWindow>();
            for i in 0..MAX_CSL_WINDOWS {
                csl_ptr.add(i).write(CslWindow::EMPTY);
            }
            core::ptr::addr_of_mut!((*dst).csl_window_count).write(0);
            core::ptr::addr_of_mut!((*dst).periodic_csl).write(None);
            core::ptr::addr_of_mut!((*dst).active_tx).write(None);
            core::ptr::addr_of_mut!((*dst).active_ack_until_us).write(0);
            core::ptr::addr_of_mut!((*dst).max_consecutive_thread_tx)
                .write(max_consecutive_thread_tx);
            core::ptr::addr_of_mut!((*dst).consecutive_thread_tx).write(0);
            core::ptr::addr_of_mut!((*dst).consecutive_csl_deferrals).write(0);
            core::ptr::addr_of_mut!((*dst).last_csl_defer_until_us).write(0);
            core::ptr::addr_of_mut!((*dst).backoff_until_us).write(0);
            core::ptr::addr_of_mut!((*dst).rng_state).write(DEFAULT_RNG_SEED);
            core::ptr::addr_of_mut!((*dst).csma_guard_us).write(0);
            core::ptr::addr_of_mut!((*dst).schedule_lead_us).write(0);
            core::ptr::addr_of_mut!((*dst).load_estimator).write(ChannelLoadEstimator::new());
        }
    }

    /// Over-the-air duration for a frame of `frame_len` PSDU bytes
    /// (`192` us SHR/PHR + `frame_len * 32` us payload) plus turnaround + ACK window
    /// when `ack_requested` is true:
    /// - IEEE 802.15.4-2003/2006 (`!is_2015`): `192` us turnaround + `352` us Imm-Ack + `96` us guard = `640` us.
    /// - IEEE 802.15.4-2015 (`is_2015`): `192` us turnaround + `1600` us Enh-Ack window = `1792` us.
    #[inline]
    pub const fn airtime_us_for_frame(frame_len: usize, ack_requested: bool, is_2015: bool) -> u64 {
        let ack_us = if !ack_requested {
            0
        } else if is_2015 {
            192 + 1600
        } else {
            192 + 352 + 96
        };
        192 + (frame_len as u64) * 32 + ack_us
    }

    /// Conservative over-the-air duration for a frame of `frame_len` PSDU bytes
    /// (assumes IEEE 802.15.4-2015 Enh-Ack window when `ack_requested` is true).
    #[inline]
    pub const fn airtime_us(frame_len: usize, ack_requested: bool) -> u64 {
        Self::airtime_us_for_frame(frame_len, ack_requested, true)
    }

    /// Over-the-air duration for an ACK frame of `ack_len` PSDU bytes
    /// (`192` us SHR/PHR + `ack_len * 32` us).
    #[inline]
    pub const fn ack_airtime_us(ack_len: usize) -> u64 {
        192 + (ack_len as u64) * 32
    }

    /// Returns the configured anti-starvation cap.
    #[inline]
    pub const fn max_consecutive_thread_tx(&self) -> u8 {
        self.max_consecutive_thread_tx
    }

    /// Updates the anti-starvation cap.
    #[inline]
    pub fn set_max_consecutive_thread_tx(&mut self, cap: u8) {
        self.max_consecutive_thread_tx = cap;
    }

    /// Returns the configured CSMA backoff guard band (us) added to Zigbee
    /// CSL window overlap and scheduled Thread deadline checks.
    #[inline]
    pub const fn csma_guard_us(&self) -> u64 {
        self.csma_guard_us
    }

    /// Sets the CSMA backoff guard band (us) added to Zigbee CSL window overlap
    /// and scheduled Thread deadline checks (e.g., `2_240` us for worst-case
    /// initial IEEE 802.15.4 CSMA-CA backoff).
    #[inline]
    pub fn set_csma_guard_us(&mut self, guard_us: u64) {
        self.csma_guard_us = guard_us;
    }

    /// Returns the effective CSMA backoff guard band (us) used in `poll_next` and
    /// `csl_overlap_end_with_guard`. When `self.csma_guard_us > 0`, scales dynamically with
    /// [`ChannelLoadEstimator::recommended_csma`] (`2_500` us at `min_be = 3`,
    /// `5_060` us at `min_be = 4`) so widened CSMA-CA backoffs do not collide
    /// with Thread CSL windows or scheduled Thread deadlines.
    #[inline]
    pub fn effective_csma_guard_us(&self) -> u64 {
        if self.csma_guard_us > 0 {
            let min_be = self.load_estimator.recommended_csma().min_be;
            self.csma_guard_us
                .max(((1u64 << min_be) - 1) * A_UNIT_BACKOFF_PERIOD_US + 260)
        } else {
            0
        }
    }

    /// Returns the effective CSMA backoff guard band (us) for a specific [`TxRequest`].
    ///
    /// Returns `0` when CSMA-CA is disabled for `req` or `self.csma_guard_us == 0`.
    /// For light-load unscheduled Zigbee initial attempts (`req.iid == Iid::Zigbee &&
    /// !req.has_tx_time && req.csma_retries == 0 && !is_congested()`), scales the guard
    /// down to [`LIGHT_LOAD_ZIGBEE_CSL_GUARD_US`] (`600` us, matching `min_be = 1`).
    /// For Thread, congested channels, or CCA retries (`csma_retries > 0`), uses
    /// `min_be >= 3` (`2_500` us).
    #[inline]
    pub fn effective_csma_guard_for_req_us(&self, req: &TxRequest) -> u64 {
        if !req.csma_ca_enabled || self.csma_guard_us == 0 {
            return 0;
        }
        if matches!(req.iid, Iid::Zigbee)
            && !req.has_tx_time
            && req.csma_retries == 0
            && !self.load_estimator.is_congested()
        {
            return self.csma_guard_us.min(LIGHT_LOAD_ZIGBEE_CSL_GUARD_US);
        }
        let min_be = if !req.has_tx_time && req.csma_retries > 0 {
            self.load_estimator
                .recommended_csma()
                .min_be
                .max(WIDENED_CSMA_PARAMS.min_be)
        } else {
            self.load_estimator.recommended_csma().min_be
        };
        self.csma_guard_us
            .max(((1u64 << min_be) - 1) * A_UNIT_BACKOFF_PERIOD_US + 260)
    }

    /// Returns the configured lead time (us) before `tx_time_us` at which scheduled
    /// transmissions are dispatched to the radio HAL (default `0`).
    #[inline]
    pub const fn schedule_lead_us(&self) -> u64 {
        self.schedule_lead_us
    }

    /// Sets the lead time (us) before `tx_time_us` at which scheduled transmissions are
    /// dispatched so hardware timers/synthesizers have time to ramp up before `tx_time_us`.
    #[inline]
    pub fn set_schedule_lead_us(&mut self, lead_us: u64) {
        self.schedule_lead_us = lead_us;
    }

    /// Returns the latest CSMA-CA backoff deadline (us) recorded by [`TxArbiter::on_cca_failure_at`].
    #[inline]
    pub const fn backoff_until_us(&self) -> u64 {
        self.backoff_until_us
    }

    /// Returns a shared reference to the rolling [`ChannelLoadEstimator`].
    #[inline]
    pub const fn channel_load(&self) -> &ChannelLoadEstimator {
        &self.load_estimator
    }

    /// Returns a mutable reference to the rolling [`ChannelLoadEstimator`].
    #[inline]
    pub fn channel_load_mut(&mut self) -> &mut ChannelLoadEstimator {
        &mut self.load_estimator
    }

    /// Records `airtime_us` of radio channel airtime into the rolling [`ChannelLoadEstimator`].
    #[inline]
    pub fn record_airtime_us(&mut self, now_us: u64, airtime_us: u32) {
        self.load_estimator.record_airtime_us(now_us, airtime_us);
    }

    /// Records a hardware CCA outcome into the rolling [`ChannelLoadEstimator`].
    #[inline]
    pub fn record_cca_result(&mut self, now_us: u64, passed: bool) {
        self.load_estimator.record_cca_result(now_us, passed);
    }

    /// Returns the adaptive inter-frame TX pacing interval (us) from [`ChannelLoadEstimator`].
    #[inline]
    pub const fn recommended_pacing_us(&self) -> u32 {
        self.load_estimator.recommended_pacing_us()
    }

    /// Returns the adaptive IEEE 802.15.4 CSMA-CA parameters from [`ChannelLoadEstimator`].
    #[inline]
    pub const fn recommended_csma(&self) -> CsmaParams {
        self.load_estimator.recommended_csma()
    }

    /// Returns per-IID adaptive IEEE 802.15.4 CSMA-CA parameters from [`ChannelLoadEstimator`].
    #[inline]
    pub const fn recommended_csma_for(&self, iid: Iid, csma_retries: u8) -> CsmaParams {
        self.load_estimator.recommended_csma_for(iid, csma_retries)
    }

    /// Deterministic `xorshift32` PRNG for IEEE 802.15.4 CSMA-CA backoff slot selection.
    #[inline]
    fn next_rand(&mut self) -> u32 {
        let mut x = self.rng_state;
        if x == 0 {
            x = DEFAULT_RNG_SEED;
        }
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.rng_state = x;
        x
    }

    /// Returns the effective enqueue capacity for `iid`, reserving 1 headroom slot
    /// while an outbound `active_tx` is in flight for `iid` so [`requeue_front`](Self::requeue_front)
    /// and [`on_cca_failure_at`](Self::on_cca_failure_at) can always reclaim that slot
    /// without dropping a retry on a full queue.
    #[inline]
    const fn effective_enqueue_cap(&self, iid: Iid) -> usize {
        let has_active_for_iid = match self.active_tx {
            Some(a) => matches!(
                (a.iid, iid),
                (Iid::Thread, Iid::Thread) | (Iid::Zigbee, Iid::Zigbee)
            ),
            None => false,
        };
        if has_active_for_iid {
            QCAP.saturating_sub(1)
        } else {
            QCAP
        }
    }

    /// Returns `true` if the target bounded TX queue for `(iid, priority)` has capacity
    /// for at least one more frame (reserving 1 headroom slot while an `active_tx` is
    /// in flight for `iid`).
    #[inline]
    pub const fn has_space(&self, iid: Iid, priority: TxPriority) -> bool {
        let cap = self.effective_enqueue_cap(iid);
        match (iid, priority) {
            (Iid::Thread, TxPriority::High) => self.thread_high.len() < cap,
            (Iid::Thread, TxPriority::Normal) => self.thread_normal.len() < cap,
            (Iid::Zigbee, TxPriority::High) => self.zigbee_high.len() < cap,
            (Iid::Zigbee, TxPriority::Normal) => self.zigbee_normal.len() < cap,
            _ => false,
        }
    }

    /// Enqueues a TX request into the bounded queue for `req.iid` and `req.priority`.
    pub fn enqueue(&mut self, req: TxRequest) -> Result<(), ArbiterError> {
        if req.len == 0 {
            return Err(ArbiterError::EmptyFrame);
        }
        if (req.len as usize) > MAX_PSDU_LEN {
            return Err(ArbiterError::InvalidFrameLen);
        }
        let cap = self.effective_enqueue_cap(req.iid);
        match (req.iid, req.priority) {
            (Iid::Thread, TxPriority::High) => {
                if self.thread_high.len() >= cap {
                    return Err(ArbiterError::QueueFull);
                }
                self.thread_high.push_edf(req)
            }
            (Iid::Thread, TxPriority::Normal) => {
                if self.thread_normal.len() >= cap {
                    return Err(ArbiterError::QueueFull);
                }
                self.thread_normal.push_back(req)
            }
            (Iid::Zigbee, TxPriority::High) => {
                if self.zigbee_high.len() >= cap {
                    return Err(ArbiterError::QueueFull);
                }
                self.zigbee_high.push_edf(req)
            }
            (Iid::Zigbee, TxPriority::Normal) => {
                if self.zigbee_normal.len() >= cap {
                    return Err(ArbiterError::QueueFull);
                }
                self.zigbee_normal.push_back(req)
            }
            _ => Err(ArbiterError::UnsupportedIid),
        }
    }

    /// Enqueues a raw IEEE 802.15.4 frame directly into the target bounded queue slot
    /// without constructing an intermediate stack [`TxRequest`], using default CSMA-CA parameters.
    pub fn enqueue_raw(
        &mut self,
        iid: Iid,
        priority: TxPriority,
        raw_frame: &[u8],
        tx_time_us: Option<u64>,
        tid: u8,
    ) -> Result<(), ArbiterError> {
        self.enqueue_raw_with_csma(
            iid,
            priority,
            raw_frame,
            tx_time_us,
            tid,
            true,
            DEFAULT_MAX_CSMA_RETRIES,
        )
    }

    /// Enqueues a raw IEEE 802.15.4 frame directly into the target bounded queue slot
    /// with explicit per-frame CSMA-CA settings (`csma_ca_enabled` and `max_csma_retries`).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_raw_with_csma(
        &mut self,
        iid: Iid,
        priority: TxPriority,
        raw_frame: &[u8],
        tx_time_us: Option<u64>,
        tid: u8,
        csma_ca_enabled: bool,
        max_csma_retries: u8,
    ) -> Result<(), ArbiterError> {
        self.enqueue_raw_with_meta(
            iid,
            priority,
            raw_frame,
            tx_time_us,
            tid,
            csma_ca_enabled,
            max_csma_retries,
            false,
            0,
            0,
        )
    }

    /// Enqueues a raw IEEE 802.15.4 frame directly into the target bounded queue slot
    /// with explicit per-frame CSMA-CA settings and `header_updated` / security metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_raw_with_meta(
        &mut self,
        iid: Iid,
        priority: TxPriority,
        raw_frame: &[u8],
        tx_time_us: Option<u64>,
        tid: u8,
        csma_ca_enabled: bool,
        max_csma_retries: u8,
        header_updated: bool,
        tx_key_id: u8,
        tx_frame_counter: u32,
    ) -> Result<(), ArbiterError> {
        self.enqueue_raw_with_meta_and_retries(
            iid,
            priority,
            raw_frame,
            tx_time_us,
            tid,
            csma_ca_enabled,
            max_csma_retries,
            0,
            header_updated,
            tx_key_id,
            tx_frame_counter,
        )
    }

    /// Enqueues a raw IEEE 802.15.4 frame directly into the target bounded queue slot
    /// with explicit per-frame CSMA-CA settings, `max_frame_retries`, and security metadata
    /// on the home channel (`channel == 0`).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_raw_with_meta_and_retries(
        &mut self,
        iid: Iid,
        priority: TxPriority,
        raw_frame: &[u8],
        tx_time_us: Option<u64>,
        tid: u8,
        csma_ca_enabled: bool,
        max_csma_retries: u8,
        max_frame_retries: u8,
        header_updated: bool,
        tx_key_id: u8,
        tx_frame_counter: u32,
    ) -> Result<(), ArbiterError> {
        self.enqueue_raw_with_meta_retries_and_channel(
            iid,
            priority,
            raw_frame,
            tx_time_us,
            tid,
            csma_ca_enabled,
            max_csma_retries,
            max_frame_retries,
            header_updated,
            tx_key_id,
            tx_frame_counter,
            0,
        )
    }

    /// Enqueues a raw IEEE 802.15.4 frame directly into the target bounded queue slot
    /// with explicit per-frame CSMA-CA settings, `max_frame_retries`, security metadata,
    /// and target channel (`0` = dynamic home channel, `11..=26` = off-channel micro-hop).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_raw_with_meta_retries_and_channel(
        &mut self,
        iid: Iid,
        priority: TxPriority,
        raw_frame: &[u8],
        tx_time_us: Option<u64>,
        tid: u8,
        csma_ca_enabled: bool,
        max_csma_retries: u8,
        max_frame_retries: u8,
        header_updated: bool,
        tx_key_id: u8,
        tx_frame_counter: u32,
        channel: u8,
    ) -> Result<(), ArbiterError> {
        if raw_frame.is_empty() {
            return Err(ArbiterError::EmptyFrame);
        }
        if raw_frame.len() > MAX_PSDU_LEN {
            return Err(ArbiterError::InvalidFrameLen);
        }
        let cap = self.effective_enqueue_cap(iid);
        match (iid, priority) {
            (Iid::Thread, TxPriority::High) => {
                if self.thread_high.len() >= cap {
                    return Err(ArbiterError::QueueFull);
                }
                self.thread_high.push_edf_raw(
                    iid,
                    priority,
                    raw_frame,
                    tx_time_us,
                    tid,
                    csma_ca_enabled,
                    max_csma_retries,
                    max_frame_retries,
                    header_updated,
                    tx_key_id,
                    tx_frame_counter,
                    channel,
                )
            }
            (Iid::Thread, TxPriority::Normal) => {
                if self.thread_normal.len() >= cap {
                    return Err(ArbiterError::QueueFull);
                }
                self.thread_normal.push_back_raw(
                    iid,
                    priority,
                    raw_frame,
                    tx_time_us,
                    tid,
                    csma_ca_enabled,
                    max_csma_retries,
                    max_frame_retries,
                    header_updated,
                    tx_key_id,
                    tx_frame_counter,
                    channel,
                )
            }
            (Iid::Zigbee, TxPriority::High) => {
                if self.zigbee_high.len() >= cap {
                    return Err(ArbiterError::QueueFull);
                }
                self.zigbee_high.push_edf_raw(
                    iid,
                    priority,
                    raw_frame,
                    tx_time_us,
                    tid,
                    csma_ca_enabled,
                    max_csma_retries,
                    max_frame_retries,
                    header_updated,
                    tx_key_id,
                    tx_frame_counter,
                    channel,
                )
            }
            (Iid::Zigbee, TxPriority::Normal) => {
                if self.zigbee_normal.len() >= cap {
                    return Err(ArbiterError::QueueFull);
                }
                self.zigbee_normal.push_back_raw(
                    iid,
                    priority,
                    raw_frame,
                    tx_time_us,
                    tid,
                    csma_ca_enabled,
                    max_csma_retries,
                    max_frame_retries,
                    header_updated,
                    tx_key_id,
                    tx_frame_counter,
                    channel,
                )
            }
            _ => Err(ArbiterError::UnsupportedIid),
        }
    }

    /// Re-queues a popped TX request at the front of its queue (e.g., on `HalError::RadioBusy`)
    /// without incrementing `csma_retries`.
    pub fn requeue_front(&mut self, req: TxRequest) -> Result<(), ArbiterError> {
        if req.len == 0 {
            return Err(ArbiterError::EmptyFrame);
        }
        if (req.len as usize) > MAX_PSDU_LEN {
            return Err(ArbiterError::InvalidFrameLen);
        }
        match (req.iid, req.priority) {
            (Iid::Thread, TxPriority::High) => self.thread_high.push_front(req),
            (Iid::Thread, TxPriority::Normal) => self.thread_normal.push_front(req),
            (Iid::Zigbee, TxPriority::High) => self.zigbee_high.push_front(req),
            (Iid::Zigbee, TxPriority::Normal) => self.zigbee_normal.push_front(req),
            _ => Err(ArbiterError::UnsupportedIid),
        }
    }

    /// Reserves a Thread CSL/MLE deadline window `[start_us, end_us)`.
    ///
    /// Zigbee transmissions whose airtime would overlap this window will be locally
    /// deferred via [`ArbiterDecision::DeferredLocal`] without burning MAC CSMA retry counters.
    pub fn reserve_csl_window(&mut self, start_us: u64, end_us: u64) -> Result<(), ArbiterError> {
        if end_us <= start_us || (self.csl_window_count as usize) >= MAX_CSL_WINDOWS {
            return Err(ArbiterError::InvalidOrFullCslWindow);
        }
        self.csl_windows[self.csl_window_count as usize] = CslWindow { start_us, end_us };
        self.csl_window_count += 1;
        Ok(())
    }

    /// Removes all reserved CSL windows whose end time has elapsed (`end_us <= now_us`).
    #[inline]
    pub fn expire_csl_windows(&mut self, now_us: u64) {
        if self.csl_window_count != 0 {
            let mut i = 0usize;
            while i < self.csl_window_count as usize {
                if self.csl_windows[i].end_us <= now_us {
                    self.csl_window_count -= 1;
                    self.csl_windows[i] = self.csl_windows[self.csl_window_count as usize];
                } else {
                    i += 1;
                }
            }
        }
        if self.csl_window_count == 0 && self.periodic_csl.is_none() {
            self.consecutive_csl_deferrals = 0;
            self.last_csl_defer_until_us = 0;
        }
    }

    /// Removes all reserved CSL windows.
    #[inline]
    pub fn clear_csl_windows(&mut self) {
        self.csl_window_count = 0;
        self.consecutive_csl_deferrals = 0;
        self.last_csl_defer_until_us = 0;
    }

    /// Configures a periodic Thread CSL RX sample schedule for O(1) overlap checks in
    /// [`poll_next`](Self::poll_next) and [`has_csl_window_overlapping`](Self::has_csl_window_overlapping).
    /// Passing `period_us == 0`, `window_us == 0`, or `period_us <= window_us` clears the periodic schedule.
    #[inline]
    pub fn set_periodic_csl(&mut self, period_us: u32, phase_ref_us: u64, window_us: u64) {
        if period_us == 0 || window_us == 0 || u64::from(period_us) <= window_us {
            self.periodic_csl = None;
        } else {
            self.periodic_csl = Some(PeriodicCslSchedule {
                period_us,
                phase_ref_us,
                window_us,
            });
        }
        self.consecutive_csl_deferrals = 0;
        self.last_csl_defer_until_us = 0;
    }

    /// Clears any configured periodic Thread CSL RX sample schedule.
    #[inline]
    pub fn clear_periodic_csl(&mut self) {
        self.periodic_csl = None;
        self.consecutive_csl_deferrals = 0;
        self.last_csl_defer_until_us = 0;
    }

    /// Returns the currently configured periodic Thread CSL RX schedule, if any.
    #[inline]
    pub const fn periodic_csl(&self) -> Option<PeriodicCslSchedule> {
        self.periodic_csl
    }

    /// Returns `true` if any reserved or periodic Thread CSL window overlaps `[start_us, end_us)`.
    #[inline]
    pub fn has_csl_window_overlapping(&self, start_us: u64, end_us: u64) -> bool {
        if end_us <= start_us {
            return false;
        }
        if self
            .periodic_csl
            .is_some_and(|p| p.overlap_end(start_us, end_us).is_some())
        {
            return true;
        }
        if self.csl_window_count == 0 {
            return false;
        }
        for w in &self.csl_windows[..self.csl_window_count as usize] {
            if start_us < w.end_us && end_us > w.start_us {
                return true;
            }
        }
        false
    }

    /// Returns `true` if any queued `thread_high` TX is either immediate (`!has_tx_time`)
    /// or has a launch deadline (`tx_time_us - schedule_lead_us`) strictly before `end_us`.
    #[inline]
    pub fn has_scheduled_thread_tx_before(&self, end_us: u64) -> bool {
        let lead = self.schedule_lead_us;
        for i in 0..self.thread_high.len {
            let idx = BoundedTxQueue::<QCAP>::wrap(self.thread_high.head + i);
            let req = &self.thread_high.slots[idx];
            match req.tx_time_us() {
                Some(ts) => {
                    if ts.saturating_sub(lead) < end_us {
                        return true;
                    }
                }
                None => return true,
            }
        }
        false
    }

    /// Polls only `iid`'s TX queues for frames tagged with `target_channel` at `now_us`,
    /// leaving both the sibling IID's queued frames and any home-channel frames from `iid`
    /// untouched until the radio snaps back from an opportunistic off-channel micro-hop.
    pub fn poll_next_for_iid(
        &mut self,
        iid: Iid,
        target_channel: u8,
        now_us: u64,
    ) -> ArbiterDecision {
        if now_us < self.active_ack_until_us {
            return ArbiterDecision::Busy;
        }
        if let Some(active) = self.active_tx {
            if now_us < active.until_us {
                return ArbiterDecision::Busy;
            }
            self.active_tx = None;
        }
        self.expire_csl_windows(now_us);

        let lead = self.schedule_lead_us;
        let zb_any_pending = (self.zigbee_high.len | self.zigbee_normal.len) != 0;
        let (high_q, norm_q) = match iid {
            Iid::Thread => (&mut self.thread_high, &mut self.thread_normal),
            Iid::Zigbee => (&mut self.zigbee_high, &mut self.zigbee_normal),
            _ => return ArbiterDecision::Idle,
        };
        if let Some(req) = high_q.pop_first_matching(|r| {
            r.channel == target_channel && r.is_ready_at_with_lead(now_us, lead)
        }) {
            match iid {
                Iid::Thread => {
                    if zb_any_pending {
                        self.consecutive_thread_tx = self.consecutive_thread_tx.saturating_add(1);
                    } else {
                        self.consecutive_thread_tx = 0;
                    }
                }
                Iid::Zigbee => {
                    self.consecutive_thread_tx = 0;
                }
                _ => {}
            }
            return ArbiterDecision::Transmit(req);
        }
        if let Some(req) = norm_q.pop_first_matching(|r| {
            r.channel == target_channel && r.is_ready_at_with_lead(now_us, lead)
        }) {
            match iid {
                Iid::Thread => {
                    if zb_any_pending {
                        self.consecutive_thread_tx = self.consecutive_thread_tx.saturating_add(1);
                    } else {
                        self.consecutive_thread_tx = 0;
                    }
                }
                Iid::Zigbee => {
                    self.consecutive_thread_tx = 0;
                }
                _ => {}
            }
            return ArbiterDecision::Transmit(req);
        }
        let high_wait =
            high_q.earliest_future_ready_matching(now_us, |r| r.channel == target_channel);
        let norm_wait =
            norm_q.earliest_future_ready_matching(now_us, |r| r.channel == target_channel);
        match (high_wait, norm_wait) {
            (Some(a), Some(b)) => ArbiterDecision::ScheduledWait {
                iid,
                tx_time_us: if a <= b { a } else { b },
            },
            (Some(ts), None) | (None, Some(ts)) => ArbiterDecision::ScheduledWait {
                iid,
                tx_time_us: ts,
            },
            (None, None) => ArbiterDecision::Idle,
        }
    }

    /// Marks the radio as busy executing an active TX/ACK exchange until `until_us`.
    ///
    /// Guarantees frame-boundary-aware scheduling: no other stack can preempt the radio
    /// until `now_us >= until_us` or [`mark_tx_complete`](Self::mark_tx_complete) is called.
    pub fn mark_tx_started(&mut self, iid: Iid, until_us: u64) {
        self.active_tx = Some(ActiveTx { iid, until_us });
    }

    /// Marks the radio as busy transmitting an RX-ACK until `until_us` without clobbering
    /// any in-flight outbound `ActiveTx` (e.g., an active `PendingAckWait`).
    #[inline]
    pub fn mark_ack_tx_started(&mut self, until_us: u64) {
        if until_us > self.active_ack_until_us {
            self.active_ack_until_us = until_us;
        }
    }

    /// Explicitly marks the current RX-ACK transmission as complete without clearing any
    /// in-flight outbound `ActiveTx`.
    #[inline]
    pub fn mark_ack_tx_complete(&mut self) {
        self.active_ack_until_us = 0;
    }

    /// Explicitly marks the current outbound TX/ACK exchange as complete (e.g., on TX_DONE/ACK_RX ISR)
    /// without clearing any active RX-ACK guard window.
    pub fn mark_tx_complete(&mut self) {
        self.active_tx = None;
    }

    /// Returns `true` if an active TX/ACK exchange or RX-ACK is still in progress at `now_us`.
    #[inline]
    pub fn is_busy(&self, now_us: u64) -> bool {
        now_us < self.active_ack_until_us
            || match self.active_tx {
                Some(a) => now_us < a.until_us,
                None => false,
            }
    }

    /// Returns the IID of the currently active TX/ACK exchange at `now_us`, if still in progress.
    #[inline]
    pub const fn active_tx_iid_at(&self, now_us: u64) -> Option<Iid> {
        match self.active_tx {
            Some(a) if now_us < a.until_us => Some(a.iid),
            _ => None,
        }
    }

    /// Returns the number of queued TX frames for `iid`.
    pub fn pending_count(&self, iid: Iid) -> usize {
        match iid {
            Iid::Thread => self.thread_high.len() + self.thread_normal.len(),
            Iid::Zigbee => self.zigbee_high.len() + self.zigbee_normal.len(),
            _ => 0,
        }
    }

    /// Returns total queued TX frames across all IIDs.
    pub fn total_pending(&self) -> usize {
        self.thread_high.len()
            + self.thread_normal.len()
            + self.zigbee_high.len()
            + self.zigbee_normal.len()
    }

    /// Peeks the head Zigbee request (preferring `zigbee_high` over `zigbee_normal`) without removing it.
    pub fn peek_zigbee(&self) -> Option<&TxRequest> {
        self.zigbee_high
            .peek()
            .or_else(|| self.zigbee_normal.peek())
    }

    /// Clears ONLY `iid`'s TX queue(s) (and CSL windows if `iid == Iid::Thread`).
    ///
    /// Used during stack-isolated soft reset; the sibling IID's queue is untouched.
    pub fn clear_iid(&mut self, iid: Iid) {
        match iid {
            Iid::Thread => {
                self.thread_high.clear();
                self.thread_normal.clear();
                self.clear_csl_windows();
                self.clear_periodic_csl();
                self.consecutive_thread_tx = 0;
            }
            Iid::Zigbee => {
                self.zigbee_high.clear();
                self.zigbee_normal.clear();
            }
            _ => {}
        }
        if let Some(active) = self.active_tx {
            if active.iid == iid {
                self.active_tx = None;
            }
        }
        if self.total_pending() == 0 {
            self.backoff_until_us = 0;
        }
    }

    /// Reports a real hardware CCA failure for a previously dequeued `req` at timestamp `now_us`.
    ///
    /// Increments `req.csma_retries` and, if retries remain, computes an IEEE 802.15.4
    /// exponential random backoff (`be = (3 + retries - 1).min(5)`,
    /// `slots = 1 + (rng % (1 << be))`, `delay_us = slots * 320`), stores
    /// `backoff_until_us = now_us.saturating_add(delay_us)`,
    /// clears any expired scheduled `tx_time_us`, and re-queues `req` at the front of its queue.
    /// Drops the frame if `max_csma_retries` has been exceeded.
    pub fn on_cca_failure_at(&mut self, mut req: TxRequest, now_us: u64) -> CcaFailureOutcome {
        if req.csma_retries >= req.max_csma_retries {
            return CcaFailureOutcome::RetriesExhausted {
                iid: req.iid,
                tid: req.tid,
            };
        }
        req.csma_retries += 1;
        let retries = req.csma_retries;
        let be = 3u8.saturating_add(retries - 1).min(5);
        let slots = 1 + (self.next_rand() % (1u32 << be));
        let delay_us = (slots as u64).saturating_mul(A_UNIT_BACKOFF_PERIOD_US);
        let backoff_until = now_us.saturating_add(delay_us);
        req.backoff_until_us = backoff_until;
        req.has_tx_time = false;
        req.tx_time_us = 0;
        self.backoff_until_us = backoff_until;

        // Demote Thread High CCA retries to Normal (when Normal has capacity) so a backed-off
        // retry can never head-of-line shadow a scheduled CSL frame in `thread_high`.
        if req.iid == Iid::Thread
            && req.priority == TxPriority::High
            && self.thread_normal.len() < QCAP
        {
            req.priority = TxPriority::Normal;
        }

        let push_res = match (req.iid, req.priority) {
            (Iid::Thread, TxPriority::High) => self.thread_high.push_front(req),
            (Iid::Thread, TxPriority::Normal) => self.thread_normal.push_front(req),
            (Iid::Zigbee, TxPriority::High) => self.zigbee_high.push_front(req),
            (Iid::Zigbee, TxPriority::Normal) => self.zigbee_normal.push_front(req),
            _ => Err(ArbiterError::UnsupportedIid),
        };
        if push_res.is_ok() {
            CcaFailureOutcome::RetryQueued { retries }
        } else {
            CcaFailureOutcome::RetriesExhausted {
                iid: req.iid,
                tid: req.tid,
            }
        }
    }

    /// Backwards-compatible wrapper around [`on_cca_failure_at`](Self::on_cca_failure_at)
    /// using `now_us = 0`.
    #[inline]
    pub fn on_cca_failure(&mut self, req: TxRequest) -> CcaFailureOutcome {
        self.on_cca_failure_at(req, 0)
    }

    /// Re-queues a frame after a `NO_ACK` timeout at timestamp `now_us`, applying capped
    /// exponential random backoff (`[1..2]`, `[2..4]`, `[4..8]` ms) when `backoff_enabled`
    /// is `true` so retries survive transient peer busy windows and allow the sibling PAN
    /// to transmit during the backoff gap.
    ///
    /// Also demotes `TxPriority::High` retries to `TxPriority::Normal` (when `thread_normal`
    /// has capacity) so a `NO_ACK` retry can never head-of-line shadow a scheduled CSL frame
    /// in `thread_high`.
    pub fn on_no_ack_retry_at(
        &mut self,
        mut req: TxRequest,
        now_us: u64,
        backoff_enabled: bool,
    ) -> Result<u8, ArbiterError> {
        req.frame_retries = req.frame_retries.saturating_add(1);
        req.csma_retries = 0;
        req.has_tx_time = false;
        req.tx_time_us = 0;
        if backoff_enabled {
            let shift = (req.frame_retries - 1).min(2); // 0, 1, 2 -> [1..2], [2..4], [4..8] ms
            let half_us = 1_024u64 << shift; // 1024, 2048, 4096 us
            let jitter_us = (self.next_rand() as u64) & (half_us - 1);
            let backoff_until = now_us.saturating_add(half_us + jitter_us);
            req.backoff_until_us = backoff_until;
            self.backoff_until_us = backoff_until;
        } else {
            req.backoff_until_us = 0;
        }
        let can_demote_to_normal = match req.iid {
            Iid::Thread => self.thread_normal.len() < QCAP,
            Iid::Zigbee => self.zigbee_normal.len() < QCAP,
            _ => false,
        };
        if req.priority == TxPriority::High && can_demote_to_normal {
            req.priority = TxPriority::Normal;
        }
        self.requeue_front(req)?;
        Ok(req.frame_retries)
    }

    /// Polls the arbiter at hardware timestamp `now_us` for the next scheduling decision.
    pub fn poll_next(&mut self, now_us: u64) -> ArbiterDecision {
        // 1. Frame-boundary-aware check: never preempt an active RX-ACK or TX/ACK exchange.
        if now_us < self.active_ack_until_us {
            return ArbiterDecision::Busy;
        }
        if let Some(active) = self.active_tx {
            if now_us < active.until_us {
                return ArbiterDecision::Busy;
            }
            self.active_tx = None;
        }

        // 2. Expire past CSL windows in place via swap-remove (O(1) skip when count == 0).
        self.expire_csl_windows(now_us);

        if (self.thread_high.len
            | self.thread_normal.len
            | self.zigbee_high.len
            | self.zigbee_normal.len)
            == 0
        {
            return ArbiterDecision::Idle;
        }

        // Advance rolling channel-load windows so idle gaps decay stale CCA burst / EWMA
        // escalation before CSL guard and CSMA recommendations are evaluated.
        self.load_estimator.advance_if_initialized(now_us);

        let lead = self.schedule_lead_us;

        // Fast path: no active CSL windows (one-shot or periodic) and no High-priority frames -
        // skip all CSL overlap, airtime, and scheduled-deadline checks.
        if self.csl_window_count == 0
            && self.periodic_csl.is_none()
            && self.thread_high.len == 0
            && self.zigbee_high.len == 0
        {
            self.consecutive_csl_deferrals = 0;
            self.last_csl_defer_until_us = 0;
            let th_norm_ready = self
                .thread_normal
                .peek()
                .is_some_and(|r| r.is_ready_at_with_lead(now_us, lead));
            let zb_ready = self
                .zigbee_normal
                .peek()
                .is_some_and(|r| r.is_ready_at_with_lead(now_us, lead));

            if zb_ready && self.consecutive_thread_tx >= self.max_consecutive_thread_tx {
                if let Some(req) = self.zigbee_normal.pop_front() {
                    self.consecutive_thread_tx = 0;
                    return ArbiterDecision::Transmit(req);
                }
            }
            if th_norm_ready {
                if let Some(req) = self.thread_normal.pop_front() {
                    if self.zigbee_normal.len() > 0 {
                        self.consecutive_thread_tx = self.consecutive_thread_tx.saturating_add(1);
                    } else {
                        self.consecutive_thread_tx = 0;
                    }
                    return ArbiterDecision::Transmit(req);
                }
            }
            if zb_ready {
                if let Some(req) = self.zigbee_normal.pop_front() {
                    self.consecutive_thread_tx = 0;
                    return ArbiterDecision::Transmit(req);
                }
            }

            let th_wait = self
                .thread_normal
                .peek()
                .and_then(|r| r.ready_time_us())
                .filter(|&ts| now_us < ts);
            let zb_wait = self
                .zigbee_normal
                .peek()
                .and_then(|r| r.ready_time_us())
                .filter(|&ts| now_us < ts);
            return match (th_wait, zb_wait) {
                (Some(t), Some(z)) => {
                    if t <= z {
                        ArbiterDecision::ScheduledWait {
                            iid: Iid::Thread,
                            tx_time_us: t,
                        }
                    } else {
                        ArbiterDecision::ScheduledWait {
                            iid: Iid::Zigbee,
                            tx_time_us: z,
                        }
                    }
                }
                (Some(t), None) => ArbiterDecision::ScheduledWait {
                    iid: Iid::Thread,
                    tx_time_us: t,
                },
                (None, Some(z)) => ArbiterDecision::ScheduledWait {
                    iid: Iid::Zigbee,
                    tx_time_us: z,
                },
                (None, None) => ArbiterDecision::Idle,
            };
        }

        let th_high_ready = self.thread_high.has_ready(now_us, lead);
        let th_norm_ready = self
            .thread_normal
            .peek()
            .is_some_and(|r| r.is_ready_at_with_lead(now_us, lead));
        let zb_high_ready = self
            .zigbee_high
            .peek()
            .is_some_and(|r| r.is_ready_at_with_lead(now_us, lead));
        let zb_norm_ready = self
            .zigbee_normal
            .peek()
            .is_some_and(|r| r.is_ready_at_with_lead(now_us, lead));
        let zb_any_ready = zb_high_ready || zb_norm_ready;
        let zb_any_pending = (self.zigbee_high.len | self.zigbee_normal.len) != 0;

        let th_high_sched: Option<u64> = (0..self.thread_high.len)
            .filter_map(|i| {
                let idx = BoundedTxQueue::<QCAP>::wrap(self.thread_high.head + i);
                self.thread_high.slots[idx].tx_time_us()
            })
            .min()
            .map(|ts| ts.saturating_sub(lead));

        let yield_to_zigbee =
            zb_any_ready && self.consecutive_thread_tx >= self.max_consecutive_thread_tx;
        let starvation_ceiling = self.max_consecutive_thread_tx.saturating_mul(2).max(1);
        let starvation_escape = zb_any_ready && self.consecutive_thread_tx >= starvation_ceiling;
        let csl_deferral_escape = (self.consecutive_csl_deferrals
            >= DEFAULT_MAX_CONSECUTIVE_CSL_DEFERRALS
            && !self.has_csl_window_overlapping(now_us, now_us.saturating_add(1)))
            || self.consecutive_csl_deferrals
                >= DEFAULT_MAX_CONSECUTIVE_CSL_DEFERRALS.saturating_mul(2);

        // 3. Anti-starvation yield to Zigbee (preferring `zigbee_high` over `zigbee_normal`,
        //    only when Zigbee is ready now, does not violate a CSL window, and fits before any
        //    pending scheduled Thread High deadline).
        //    When `consecutive_thread_tx` reaches the hard starvation ceiling
        //    (`2 * max_consecutive_thread_tx`), fall back from the widened CCA guard to the
        //    non-widened baseline `csma_guard_us` so Wi-Fi/CCA escalation cannot indefinitely
        //    starve Zigbee behind continuous `thread_high` traffic while still respecting active
        //    CSL RX windows and hard scheduled deadlines.
        //    Cache `csl_overlap_end` (only when using the normal widened guard) so later steps do
        //    not rescan CSL windows.
        let mut zb_high_csl_overlap_cached: Option<Option<u64>> = None;
        let mut zb_norm_csl_overlap_cached: Option<Option<u64>> = None;
        if yield_to_zigbee {
            if zb_high_ready {
                if let Some(zb_head) = self.zigbee_high.peek() {
                    let zb_guard = if starvation_escape {
                        if zb_head.csma_ca_enabled {
                            self.csma_guard_us
                        } else {
                            0
                        }
                    } else {
                        self.effective_csma_guard_for_req_us(zb_head)
                    };
                    let csl_end = if csl_deferral_escape {
                        None
                    } else {
                        self.csl_overlap_end_with_guard(
                            now_us,
                            zb_head.len as usize,
                            zb_head.ack_requested(),
                            zb_head.is_2015_frame(),
                            zb_guard,
                        )
                    };
                    if !starvation_escape && !csl_deferral_escape {
                        zb_high_csl_overlap_cached = Some(csl_end);
                    }
                    if csl_end.is_none()
                        && Self::fits_before_sched(now_us, zb_head, th_high_sched, zb_guard)
                    {
                        if let Some(req) = self.zigbee_high.pop_front() {
                            self.consecutive_thread_tx = 0;
                            self.consecutive_csl_deferrals = 0;
                            self.last_csl_defer_until_us = 0;
                            return ArbiterDecision::Transmit(req);
                        }
                    }
                }
            }
            if zb_norm_ready {
                if let Some(zb_head) = self.zigbee_normal.peek() {
                    let zb_guard = if starvation_escape {
                        if zb_head.csma_ca_enabled {
                            self.csma_guard_us
                        } else {
                            0
                        }
                    } else {
                        self.effective_csma_guard_for_req_us(zb_head)
                    };
                    let csl_end = if csl_deferral_escape {
                        None
                    } else {
                        self.csl_overlap_end_with_guard(
                            now_us,
                            zb_head.len as usize,
                            zb_head.ack_requested(),
                            zb_head.is_2015_frame(),
                            zb_guard,
                        )
                    };
                    if !starvation_escape && !csl_deferral_escape {
                        zb_norm_csl_overlap_cached = Some(csl_end);
                    }
                    if csl_end.is_none()
                        && Self::fits_before_sched(now_us, zb_head, th_high_sched, zb_guard)
                    {
                        if let Some(req) = self.zigbee_normal.pop_front() {
                            self.consecutive_thread_tx = 0;
                            self.consecutive_csl_deferrals = 0;
                            self.last_csl_defer_until_us = 0;
                            return ArbiterDecision::Transmit(req);
                        }
                    }
                }
            }
        }

        // 4. Thread high-priority / CSL frames ready now (scan past any backed-off head retry
        //    so a scheduled CSL frame behind it is never HOL-blocked).
        if th_high_ready {
            if let Some(req) = self
                .thread_high
                .pop_first_matching(|r| r.is_ready_at_with_lead(now_us, lead))
            {
                if zb_any_pending {
                    self.consecutive_thread_tx = self.consecutive_thread_tx.saturating_add(1);
                } else {
                    self.consecutive_thread_tx = 0;
                }
                return ArbiterDecision::Transmit(req);
            }
        }

        // 5. Zigbee high-priority frames ready now (drained before `thread_normal` and
        //    `zigbee_normal`, while still respecting CSL windows and scheduled Thread High
        //    deadlines).
        let mut zb_deferred_retry_after: Option<u64> = None;
        if zb_high_ready {
            if let Some(zb_head) = self.zigbee_high.peek() {
                let zb_guard = self.effective_csma_guard_for_req_us(zb_head);
                let csl_end = if csl_deferral_escape {
                    None
                } else {
                    match zb_high_csl_overlap_cached {
                        Some(cached) => cached,
                        None => self.csl_overlap_end_with_guard(
                            now_us,
                            zb_head.len as usize,
                            zb_head.ack_requested(),
                            zb_head.is_2015_frame(),
                            zb_guard,
                        ),
                    }
                };
                if let Some(end_us) = csl_end {
                    zb_deferred_retry_after = Some(end_us);
                } else if Self::fits_before_sched(now_us, zb_head, th_high_sched, zb_guard) {
                    if let Some(req) = self.zigbee_high.pop_front() {
                        self.consecutive_thread_tx = 0;
                        self.consecutive_csl_deferrals = 0;
                        self.last_csl_defer_until_us = 0;
                        return ArbiterDecision::Transmit(req);
                    }
                }
            }
        }

        // 6. Thread normal frames ready now (must not overlap reserved Thread CSL windows
        //    and must fit before any scheduled Thread High deadline).
        let mut th_norm_deferred_retry_after: Option<u64> = None;
        if th_norm_ready {
            if let Some(th_norm_head) = self.thread_normal.peek() {
                let th_guard = self.effective_csma_guard_for_req_us(th_norm_head);
                let csl_end = if csl_deferral_escape {
                    None
                } else {
                    self.csl_overlap_end_with_guard(
                        now_us,
                        th_norm_head.len as usize,
                        th_norm_head.ack_requested(),
                        th_norm_head.is_2015_frame(),
                        th_guard,
                    )
                };
                if let Some(end_us) = csl_end {
                    th_norm_deferred_retry_after = Some(end_us);
                } else if Self::fits_before_sched(now_us, th_norm_head, th_high_sched, th_guard) {
                    if let Some(req) = self.thread_normal.pop_front() {
                        if zb_any_pending {
                            self.consecutive_thread_tx =
                                self.consecutive_thread_tx.saturating_add(1);
                        } else {
                            self.consecutive_thread_tx = 0;
                        }
                        self.consecutive_csl_deferrals = 0;
                        self.last_csl_defer_until_us = 0;
                        return ArbiterDecision::Transmit(req);
                    }
                }
            }
        }

        // 7. Zigbee normal/bulk frames ready now (protected against CSL windows and
        //    scheduled Thread High deadlines).
        if zb_norm_ready {
            if let Some(zb_head) = self.zigbee_normal.peek() {
                let zb_guard = self.effective_csma_guard_for_req_us(zb_head);
                let csl_end = if csl_deferral_escape {
                    None
                } else {
                    match zb_norm_csl_overlap_cached {
                        Some(cached) => cached,
                        None => self.csl_overlap_end_with_guard(
                            now_us,
                            zb_head.len as usize,
                            zb_head.ack_requested(),
                            zb_head.is_2015_frame(),
                            zb_guard,
                        ),
                    }
                };
                if let Some(end_us) = csl_end {
                    zb_deferred_retry_after = Some(match zb_deferred_retry_after {
                        Some(prev) if prev < end_us => prev,
                        _ => end_us,
                    });
                } else if Self::fits_before_sched(now_us, zb_head, th_high_sched, zb_guard) {
                    if let Some(req) = self.zigbee_normal.pop_front() {
                        self.consecutive_thread_tx = 0;
                        self.consecutive_csl_deferrals = 0;
                        self.last_csl_defer_until_us = 0;
                        return ArbiterDecision::Transmit(req);
                    }
                }
            }
        }

        // 8. Fallback when no queue could transmit now: pick earliest upcoming ScheduledWait
        //    across all 4 queues (scheduled TX or CSMA-CA backoff), preferring it over
        //    DeferredLocal if it occurs sooner.
        let th_high_earliest = self
            .thread_high
            .earliest_future_ready_matching(now_us, |_| true)
            .map(|ts| (Iid::Thread, ts));
        let earliest_sched = [
            th_high_earliest,
            self.thread_normal.peek().and_then(|r| {
                r.ready_time_us()
                    .filter(|&ts| now_us < ts)
                    .map(|ts| (r.iid, ts))
            }),
            self.zigbee_high.peek().and_then(|r| {
                r.ready_time_us()
                    .filter(|&ts| now_us < ts)
                    .map(|ts| (r.iid, ts))
            }),
            self.zigbee_normal.peek().and_then(|r| {
                r.ready_time_us()
                    .filter(|&ts| now_us < ts)
                    .map(|ts| (r.iid, ts))
            }),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|&(_, ts)| ts);

        let earliest_deferred = match (th_norm_deferred_retry_after, zb_deferred_retry_after) {
            (Some(t_end), Some(z_end)) => {
                if t_end <= z_end {
                    Some((Iid::Thread, t_end))
                } else {
                    Some((Iid::Zigbee, z_end))
                }
            }
            (Some(t_end), None) => Some((Iid::Thread, t_end)),
            (None, Some(z_end)) => Some((Iid::Zigbee, z_end)),
            (None, None) => None,
        };

        if let Some((def_iid, retry_after_us)) = earliest_deferred {
            if let Some((iid, ts)) = earliest_sched {
                if ts < retry_after_us {
                    return ArbiterDecision::ScheduledWait {
                        iid,
                        tx_time_us: ts,
                    };
                }
            }
            if retry_after_us != self.last_csl_defer_until_us {
                self.last_csl_defer_until_us = retry_after_us;
                self.consecutive_csl_deferrals = self.consecutive_csl_deferrals.saturating_add(1);
            }
            return ArbiterDecision::DeferredLocal {
                iid: def_iid,
                retry_after_us,
            };
        }

        if let Some((iid, ts)) = earliest_sched {
            return ArbiterDecision::ScheduledWait {
                iid,
                tx_time_us: ts,
            };
        }

        ArbiterDecision::Idle
    }

    /// Returns `true` if `req` starting at `now_us` (plus `extra_guard_us`) finishes on or
    /// before `sched_ts` (or if no future higher-priority scheduled deadline exists).
    #[inline]
    fn fits_before_sched(
        now_us: u64,
        req: &TxRequest,
        sched_ts: Option<u64>,
        extra_guard_us: u64,
    ) -> bool {
        sched_ts.is_none_or(|ts| {
            now_us
                .saturating_add(Self::airtime_us_for_frame(
                    req.len as usize,
                    req.ack_requested(),
                    req.is_2015_frame(),
                ))
                .saturating_add(extra_guard_us)
                <= ts
        })
    }

    /// Returns `Some(end_us)` if a frame of `frame_len` starting at `now_us` (including
    /// `guard_us`) would overlap any active one-shot or periodic Thread CSL window.
    #[inline]
    fn csl_overlap_end_with_guard(
        &self,
        now_us: u64,
        frame_len: usize,
        ack_requested: bool,
        is_2015: bool,
        guard_us: u64,
    ) -> Option<u64> {
        if self.csl_window_count == 0 && self.periodic_csl.is_none() {
            return None;
        }
        let airtime = Self::airtime_us_for_frame(frame_len, ack_requested, is_2015);
        let effective_guard = if let Some(p) = self.periodic_csl {
            let gap = u64::from(p.period_us).saturating_sub(p.window_us);
            if gap < airtime.saturating_add(guard_us) {
                0
            } else {
                guard_us
            }
        } else {
            guard_us
        };
        let tx_end = now_us
            .saturating_add(airtime)
            .saturating_add(effective_guard);
        let mut latest_end: Option<u64> = self
            .periodic_csl
            .and_then(|p| p.overlap_end(now_us, tx_end));
        for w in &self.csl_windows[..self.csl_window_count as usize] {
            if now_us < w.end_us && tx_end > w.start_us {
                latest_end = Some(match latest_end {
                    Some(prev) if prev > w.end_us => prev,
                    _ => w.end_us,
                });
            }
        }
        latest_end
    }
}

impl<const QCAP: usize> Default for TxArbiter<QCAP> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_frame_rejected_with_empty_frame_error() {
        assert_eq!(
            TxRequest::new(Iid::Thread, TxPriority::Normal, &[], None, 1),
            Err(ArbiterError::EmptyFrame)
        );
        let mut arb: TxArbiter<4> = TxArbiter::new();
        assert_eq!(
            arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &[], None, 1),
            Err(ArbiterError::EmptyFrame)
        );
        let empty_req = TxRequest::EMPTY;
        assert_eq!(arb.enqueue(empty_req), Err(ArbiterError::EmptyFrame));
        assert_eq!(arb.requeue_front(empty_req), Err(ArbiterError::EmptyFrame));

        // Oversized frame still returns InvalidFrameLen.
        let oversized = [0xAAu8; MAX_PSDU_LEN + 1];
        assert_eq!(
            arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &oversized, None, 2),
            Err(ArbiterError::InvalidFrameLen)
        );
    }

    #[test]
    fn enqueue_raw_slot_reuse_partial_eq_and_tail_zeroing() {
        // Capacity 2 so pushing 2 long frames, popping both, then pushing shorter frames
        // reuses the exact same slots in the ring buffer.
        let mut arb: TxArbiter<2> = TxArbiter::new();
        let long_frame = [0xCCu8; 40];
        let short_frame = [0x11u8, 0x22, 0x33, 0x44, 0x55];

        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &long_frame, None, 1)
            .unwrap();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &long_frame, None, 2)
            .unwrap();
        assert!(matches!(arb.poll_next(100), ArbiterDecision::Transmit(_)));
        assert!(matches!(arb.poll_next(200), ArbiterDecision::Transmit(_)));

        // Reuse slot 0 with a shorter frame.
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &short_frame, None, 3)
            .unwrap();
        let expected =
            TxRequest::new(Iid::Zigbee, TxPriority::Normal, &short_frame, None, 3).unwrap();
        let got = match arb.poll_next(300) {
            ArbiterDecision::Transmit(req) => req,
            other => panic!("expected Transmit, got {other:?}"),
        };

        assert_eq!(got, expected);
        assert_eq!(got.frame_bytes(), &short_frame);
        // Shrinking tail bytes [short_frame.len()..long_frame.len()] must be zeroed.
        assert!(
            got.frame[short_frame.len()..long_frame.len()]
                .iter()
                .all(|&b| b == 0),
            "stale tail bytes must be zeroed on slot reuse"
        );

        // Manual PartialEq must ignore stale padding bytes and irrelevant tx_time_us when has_tx_time=false.
        let mut dirty = expected;
        dirty.frame[short_frame.len()] = 0xFF;
        dirty.tx_time_us = 999_999;
        assert!(!dirty.has_tx_time);
        assert_eq!(dirty, expected);
    }

    #[test]
    fn cca_failure_clears_expired_tx_time_us_and_uses_mac_min_be_3() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x41; 20], Some(10_000), 7)
            .unwrap();
        let popped = match arb.poll_next(10_000) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected Transmit, got {other:?}"),
        };
        assert_eq!(popped.tx_time_us(), Some(10_000));

        assert_eq!(
            arb.on_cca_failure_at(popped, 10_000),
            CcaFailureOutcome::RetryQueued { retries: 1 }
        );
        let backoff_until = arb.backoff_until_us();
        let max_be3 = (1u64 << 3) * A_UNIT_BACKOFF_PERIOD_US;
        assert!(
            backoff_until >= 10_000 + A_UNIT_BACKOFF_PERIOD_US && backoff_until - 10_000 <= max_be3
        );

        let retried = match arb.poll_next(backoff_until) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected retried Transmit, got {other:?}"),
        };
        assert!(!retried.has_tx_time);
        assert_eq!(retried.tx_time_us(), None);
        assert_eq!(retried.tx_time_us, 0);
        assert_eq!(retried.csma_retries, 1);
    }

    #[test]
    fn thread_normal_deferred_around_reserved_csl_window() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        // 20-byte frame without ACK request -> airtime = 832 us.
        arb.reserve_csl_window(10_500, 12_000).unwrap();
        arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &[0x41; 20], None, 1)
            .unwrap();

        // Starting at 10_000 would end at 10_832 > 10_500 -> must defer until 12_000.
        assert_eq!(
            arb.poll_next(10_000),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Thread,
                retry_after_us: 12_000,
            }
        );

        // Once past the CSL window, thread_normal transmits.
        assert!(matches!(
            arb.poll_next(12_000),
            ArbiterDecision::Transmit(r) if r.iid == Iid::Thread && r.tid == 1
        ));
    }

    #[test]
    fn sustained_1000_step_saturation_fairness() {
        let mut arb: TxArbiter<16> = TxArbiter::new();
        let mut thread_tx = 0usize;
        let mut zigbee_tx = 0usize;
        let mut run_thread = 0usize;
        let mut max_run_thread = 0usize;
        let mut t = 1_000u64;

        for step in 0..1_000usize {
            // Keep both Thread and Zigbee queues continuously non-empty (saturated).
            if arb.pending_count(Iid::Thread) < 4 {
                let prio = if step % 3 == 0 {
                    TxPriority::High
                } else {
                    TxPriority::Normal
                };
                arb.enqueue_raw(Iid::Thread, prio, &[0x41; 20], None, (step & 0x0F) as u8)
                    .unwrap();
            }
            if arb.pending_count(Iid::Zigbee) < 4 {
                arb.enqueue_raw(
                    Iid::Zigbee,
                    TxPriority::Normal,
                    &[0x41; 20],
                    None,
                    (step & 0x0F) as u8,
                )
                .unwrap();
            }

            match arb.poll_next(t) {
                ArbiterDecision::Transmit(req) => {
                    if req.iid == Iid::Thread {
                        thread_tx += 1;
                        run_thread += 1;
                        if run_thread > max_run_thread {
                            max_run_thread = run_thread;
                        }
                    } else {
                        assert_eq!(req.iid, Iid::Zigbee);
                        zigbee_tx += 1;
                        run_thread = 0;
                    }
                    t += 5_000;
                }
                other => panic!("step {step}: expected Transmit under saturation, got {other:?}"),
            }
        }

        assert_eq!(thread_tx + zigbee_tx, 1_000);
        // Default anti-starvation cap = 1 -> exact 1:1 ratio (500 Thread, 500 Zigbee).
        assert_eq!(thread_tx, 500);
        assert_eq!(zigbee_tx, 500);
        assert_eq!(max_run_thread, DEFAULT_MAX_CONSECUTIVE_THREAD_TX as usize);
    }

    #[test]
    fn max_csl_windows_overflow_overlapping_and_reclaim() {
        let mut arb: TxArbiter<4> = TxArbiter::new();

        // Invalid windows (end <= start) rejected.
        assert_eq!(
            arb.reserve_csl_window(10_000, 10_000),
            Err(ArbiterError::InvalidOrFullCslWindow)
        );
        assert_eq!(
            arb.reserve_csl_window(10_000, 9_999),
            Err(ArbiterError::InvalidOrFullCslWindow)
        );

        // Fill all MAX_CSL_WINDOWS (64) slots, including 3 overlapping windows around [10_000, 20_000).
        assert_eq!(MAX_CSL_WINDOWS, 64);
        assert_eq!(arb.reserve_csl_window(10_000, 15_000), Ok(()));
        assert_eq!(arb.reserve_csl_window(12_000, 18_000), Ok(()));
        assert_eq!(arb.reserve_csl_window(14_000, 20_000), Ok(()));
        for i in 3..MAX_CSL_WINDOWS {
            let s = (i as u64) * 10_000;
            assert_eq!(arb.reserve_csl_window(s, s + 2_000), Ok(()));
        }

        // 65th reservation overflows MAX_CSL_WINDOWS.
        assert_eq!(
            arb.reserve_csl_window(900_000, 902_000),
            Err(ArbiterError::InvalidOrFullCslWindow)
        );

        // Enqueue a 100-byte Zigbee frame (airtime 192 + 3200 = 3392 us without ACK req).
        // At t = 11_000, tx_end = 14_392 overlaps [10_000,15_000), [12_000,18_000), and [14_000,20_000)
        // -> must report the LATEST overlapping end_us = 20_000!
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41; 100], None, 5)
            .unwrap();
        assert_eq!(
            arb.poll_next(11_000),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 20_000,
            }
        );

        // At t = 20_000, the first 3 windows have expired and are reclaimed -> Zigbee transmits,
        // and 3 new CSL reservations succeed (while a 4th overflows again)!
        assert!(matches!(
            arb.poll_next(20_000),
            ArbiterDecision::Transmit(r) if r.iid == Iid::Zigbee && r.tid == 5
        ));
        assert_eq!(arb.reserve_csl_window(900_000, 902_000), Ok(()));
        assert_eq!(arb.reserve_csl_window(910_000, 912_000), Ok(()));
        assert_eq!(arb.reserve_csl_window(920_000, 922_000), Ok(()));
        assert_eq!(
            arb.reserve_csl_window(930_000, 932_000),
            Err(ArbiterError::InvalidOrFullCslWindow)
        );
    }

    #[test]
    fn csma_backoff_exhaustion_returns_retries_exhausted() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.enqueue_raw_with_csma(
            Iid::Thread,
            TxPriority::Normal,
            &[0x41; 20],
            None,
            9,
            true,
            3,
        )
        .unwrap();

        let mut t = 5_000u64;
        for expected_retry in 1..=3u8 {
            let req = match arb.poll_next(t) {
                ArbiterDecision::Transmit(r) => r,
                other => panic!("retry {expected_retry}: expected Transmit, got {other:?}"),
            };
            assert_eq!(
                arb.on_cca_failure_at(req, t),
                CcaFailureOutcome::RetryQueued {
                    retries: expected_retry,
                }
            );
            t = arb.backoff_until_us();
        }

        // 4th CCA failure exceeds max_csma_retries (3) -> RetriesExhausted.
        let req = match arb.poll_next(t) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("final attempt: expected Transmit, got {other:?}"),
        };
        assert_eq!(
            arb.on_cca_failure_at(req, t),
            CcaFailureOutcome::RetriesExhausted {
                iid: Iid::Thread,
                tid: 9,
            }
        );
        assert_eq!(arb.poll_next(t + 10_000), ArbiterDecision::Idle);
    }

    #[test]
    fn anti_starvation_yield_does_not_preempt_due_scheduled_thread_high() {
        let mut arb: TxArbiter<8> = TxArbiter::with_max_consecutive_thread_tx(2);

        // Queue a Zigbee frame and 2 Thread Normal frames to drive
        // `consecutive_thread_tx == max_consecutive_thread_tx (2)`.
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41; 20], None, 10)
            .unwrap();
        arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &[0x41; 20], None, 1)
            .unwrap();
        arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &[0x41; 20], None, 2)
            .unwrap();

        let r1 = match arb.poll_next(1_000) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected Thread #1, got {other:?}"),
        };
        assert_eq!((r1.iid, r1.tid), (Iid::Thread, 1));
        arb.mark_tx_complete();

        let r2 = match arb.poll_next(2_000) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected Thread #2, got {other:?}"),
        };
        assert_eq!((r2.iid, r2.tid), (Iid::Thread, 2));
        arb.mark_tx_complete();

        // Now `consecutive_thread_tx == max_consecutive_thread_tx (2)` and Zigbee is ready.
        // Enqueue a scheduled Thread::High frame due at `due_ts = 5_000`.
        let due_ts = 5_000u64;
        arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x41; 20], Some(due_ts), 7)
            .unwrap();

        // At `now_us == due_ts`, anti-starvation yield must NOT preempt the due Thread::High frame.
        let r3 = match arb.poll_next(due_ts) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected scheduled Thread::High at due_ts, got {other:?}"),
        };
        assert_eq!(
            (r3.iid, r3.priority, r3.tid),
            (Iid::Thread, TxPriority::High, 7)
        );
        arb.mark_tx_complete();

        // Once Thread::High is gone, Zigbee is immediately dispatched via anti-starvation yield.
        let r4 = match arb.poll_next(due_ts + 1_000) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected Zigbee after Thread::High, got {other:?}"),
        };
        assert_eq!((r4.iid, r4.tid), (Iid::Zigbee, 10));
    }

    #[test]
    fn thread_normal_csma_guard_respects_scheduled_thread_high() {
        let mut arb: TxArbiter<8> = TxArbiter::new();
        arb.set_csma_guard_us(2_240);
        let frame = [0x41u8; 20];
        let airtime = TxArbiter::<8>::airtime_us_for_frame(frame.len(), false, false);
        let now = 10_000u64;
        // Schedule Thread::High so that `airtime` alone fits, but `airtime + csma_guard_us` does NOT.
        let sched_ts = now + airtime + 100;

        arb.enqueue_raw(Iid::Thread, TxPriority::High, &frame, Some(sched_ts), 1)
            .unwrap();
        // Enqueue Thread::Normal with csma_ca_enabled = true -> must NOT transmit before sched_ts.
        arb.enqueue_raw_with_meta(
            Iid::Thread,
            TxPriority::Normal,
            &frame,
            None,
            2,
            true,
            DEFAULT_MAX_CSMA_RETRIES,
            false,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            arb.poll_next(now),
            ArbiterDecision::ScheduledWait {
                iid: Iid::Thread,
                tx_time_us: sched_ts,
            }
        );

        // Now verify Thread::Normal with csma_ca_enabled = false CAN transmit in that same gap.
        let mut arb_nocsma: TxArbiter<8> = TxArbiter::new();
        arb_nocsma.set_csma_guard_us(2_240);
        arb_nocsma
            .enqueue_raw(Iid::Thread, TxPriority::High, &frame, Some(sched_ts), 1)
            .unwrap();
        arb_nocsma
            .enqueue_raw_with_meta(
                Iid::Thread,
                TxPriority::Normal,
                &frame,
                None,
                3,
                false,
                0,
                false,
                0,
                0,
            )
            .unwrap();
        match arb_nocsma.poll_next(now) {
            ArbiterDecision::Transmit(req) => assert_eq!(req.tid, 3),
            other => panic!("expected non-CSMA Thread::Normal to fit, got {other:?}"),
        }
    }

    #[test]
    fn mark_tx_complete_preserves_active_ack_guard_window() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.mark_tx_started(Iid::Thread, 2_000);
        arb.mark_ack_tx_started(5_000);
        assert!(arb.is_busy(1_000));

        // Completing outbound host TX must NOT clobber the active RX-ACK guard window.
        arb.mark_tx_complete();
        assert_eq!(arb.active_tx_iid_at(1_000), None);
        assert!(arb.is_busy(1_000));
        assert!(arb.is_busy(4_999));
        assert!(!arb.is_busy(5_000));

        // Explicit `mark_ack_tx_complete()` clears the RX-ACK guard window.
        arb.mark_ack_tx_started(9_000);
        assert!(arb.is_busy(6_000));
        arb.mark_ack_tx_complete();
        assert!(!arb.is_busy(6_000));
    }

    #[test]
    fn active_tx_reserves_headroom_slot_for_requeue_front() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        let frame = [0x41u8; 20];

        // Launch an active Thread TX and pop it from the queue.
        arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &frame, None, 1)
            .unwrap();
        let in_flight = match arb.poll_next(1_000) {
            ArbiterDecision::Transmit(req) => req,
            other => panic!("expected Transmit, got {other:?}"),
        };
        arb.mark_tx_started(Iid::Thread, 20_000);

        // With `active_tx` in flight for Thread, only QCAP - 1 = 3 slots are available to enqueue.
        for tid in 2u8..=4 {
            assert!(arb.has_space(Iid::Thread, TxPriority::Normal));
            arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &frame, None, tid)
                .unwrap();
        }
        assert!(!arb.has_space(Iid::Thread, TxPriority::Normal));
        assert_eq!(
            arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &frame, None, 5),
            Err(ArbiterError::QueueFull)
        );
        let extra = TxRequest::new(Iid::Thread, TxPriority::Normal, &frame, None, 6).unwrap();
        assert_eq!(arb.enqueue(extra), Err(ArbiterError::QueueFull));

        // Sibling IID (Zigbee) does NOT reserve headroom for Thread's active_tx and can fill all 4 slots.
        for tid in 1u8..=4 {
            assert!(arb.has_space(Iid::Zigbee, TxPriority::Normal));
            arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame, None, tid)
                .unwrap();
        }
        assert!(!arb.has_space(Iid::Zigbee, TxPriority::Normal));

        // `requeue_front` MUST succeed by reclaiming the reserved 4th slot for Thread.
        assert_eq!(arb.requeue_front(in_flight), Ok(()));
        assert_eq!(arb.pending_count(Iid::Thread), 4);

        // Once active_tx completes, the requeued frame is dispatched first, and space opens up.
        arb.mark_tx_complete();
        let first_out = match arb.poll_next(2_000) {
            ArbiterDecision::Transmit(req) => req,
            other => panic!("expected requeued Transmit, got {other:?}"),
        };
        assert_eq!(first_out.tid, 1);
        assert!(arb.has_space(Iid::Thread, TxPriority::Normal));
        arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &frame, None, 7)
            .unwrap();
        assert_eq!(arb.pending_count(Iid::Thread), 4);
    }

    #[test]
    fn csma_backoff_is_always_at_least_one_unit_backoff_period() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        let frame = [0x41u8; 20];
        let mut now = 10_000u64;

        // Exercise 64 CCA failures across many PRNG states and BE values (3, 4, 5).
        for i in 0..64u64 {
            let mut req = TxRequest::new(
                Iid::Thread,
                TxPriority::Normal,
                &frame,
                None,
                (i & 0x0F) as u8,
            )
            .unwrap();
            req.max_csma_retries = 5;
            req.csma_retries = (i % 4) as u8;
            let expected_retries = req.csma_retries + 1;
            let be = 3u8.saturating_add(expected_retries - 1).min(5);
            let max_delay = (1u64 << be) * A_UNIT_BACKOFF_PERIOD_US;

            assert_eq!(
                arb.on_cca_failure_at(req, now),
                CcaFailureOutcome::RetryQueued {
                    retries: expected_retries,
                }
            );
            let delay = arb.backoff_until_us() - now;
            assert!(
                delay >= A_UNIT_BACKOFF_PERIOD_US,
                "iter {i}: backoff delay {delay} us must be >= {A_UNIT_BACKOFF_PERIOD_US} us"
            );
            assert!(
                delay <= max_delay,
                "iter {i}: backoff delay {delay} us exceeded max {max_delay} us for be={be}"
            );
            assert_eq!(delay % A_UNIT_BACKOFF_PERIOD_US, 0);

            // Drain the requeued frame so the next iteration starts cleanly.
            now = arb.backoff_until_us();
            assert!(matches!(arb.poll_next(now), ArbiterDecision::Transmit(_)));
        }
    }

    #[test]
    fn tx_request_size_unchanged_with_frame_retries() {
        // `frame_retries: u8` fits in existing trailing padding of `TxRequest` (160 bytes).
        assert_eq!(core::mem::size_of::<TxRequest>(), 160);
    }

    #[test]
    fn no_ack_retry_backoff_ranges_demotion_and_disable() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        let frame = [0x61u8; 20];
        let mut req =
            TxRequest::new(Iid::Thread, TxPriority::High, &frame, Some(5_000), 3).unwrap();
        req.csma_retries = 2;
        req.max_frame_retries = 4;

        let expected_ranges: [(u64, u64); 4] = [
            (1_024, 2_047), // retry 1 -> shift 0
            (2_048, 4_095), // retry 2 -> shift 1
            (4_096, 8_191), // retry 3 -> shift 2
            (4_096, 8_191), // retry 4 -> capped at shift 2
        ];

        let mut now = 10_000u64;
        for (idx, &(min_us, max_us)) in expected_ranges.iter().enumerate() {
            let expected_retry = (idx + 1) as u8;
            let got_retry = arb.on_no_ack_retry_at(req, now, true).unwrap();
            assert_eq!(got_retry, expected_retry);

            let backoff_until = arb.backoff_until_us();
            let delay = backoff_until - now;
            assert!(
                (min_us..=max_us).contains(&delay),
                "retry {expected_retry}: delay {delay} us outside [{min_us}..={max_us}]"
            );

            // While in backoff, arbiter reports ScheduledWait and does not transmit early.
            assert_eq!(
                arb.poll_next(backoff_until - 1),
                ArbiterDecision::ScheduledWait {
                    iid: Iid::Thread,
                    tx_time_us: backoff_until,
                }
            );

            // At `backoff_until`, frame is dispatched with reset CSMA/tx_time and High->Normal demotion.
            req = match arb.poll_next(backoff_until) {
                ArbiterDecision::Transmit(r) => r,
                other => panic!("retry {expected_retry}: expected Transmit, got {other:?}"),
            };
            assert_eq!(req.frame_retries, expected_retry);
            assert_eq!(req.csma_retries, 0);
            assert!(!req.has_tx_time);
            assert_eq!(req.tx_time_us, 0);
            assert_eq!(req.priority, TxPriority::Normal);
            now = backoff_until;
        }

        // Verify High->Normal demotion prevents HoL-shadowing a scheduled CSL frame in `thread_high`.
        let mut arb_csl: TxArbiter<4> = TxArbiter::new();
        let high_retry =
            TxRequest::new(Iid::Thread, TxPriority::High, &frame, Some(20_000), 4).unwrap();
        // Scheduled CSL frame due at t = 21_000.
        arb_csl
            .enqueue_raw(Iid::Thread, TxPriority::High, &frame, Some(21_000), 5)
            .unwrap();
        // Retry enters backoff at t = 20_500 (earliest retry >= 21_524 > 21_000) and demotes to Normal.
        arb_csl
            .on_no_ack_retry_at(high_retry, 20_500, true)
            .unwrap();
        // At t = 21_000, the scheduled CSL frame in `thread_high` MUST transmit immediately.
        match arb_csl.poll_next(21_000) {
            ArbiterDecision::Transmit(r) => {
                assert_eq!(r.tid, 5);
                assert_eq!(r.priority, TxPriority::High);
            }
            other => panic!("expected scheduled CSL frame (tid=5) to transmit, got {other:?}"),
        }

        // Verify `backoff_enabled = false` sets `backoff_until_us = 0` and dispatches immediately.
        let mut arb_nobackoff: TxArbiter<4> = TxArbiter::new();
        let req_nb = TxRequest::new(Iid::Thread, TxPriority::Normal, &frame, None, 6).unwrap();
        assert_eq!(
            arb_nobackoff.on_no_ack_retry_at(req_nb, 30_000, false),
            Ok(1)
        );
        match arb_nobackoff.poll_next(30_000) {
            ArbiterDecision::Transmit(r) => {
                assert_eq!(r.tid, 6);
                assert_eq!(r.frame_retries, 1);
                assert_eq!(r.backoff_until_us, 0);
            }
            other => panic!("expected immediate Transmit with backoff disabled, got {other:?}"),
        }
    }

    #[test]
    fn cca_failure_demotes_thread_high_to_normal_preventing_csl_hol_shadow() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        let frame = [0x61u8; 24];
        let high_cca_fail =
            TxRequest::new(Iid::Thread, TxPriority::High, &frame, Some(20_000), 1).unwrap();
        // Scheduled CSL frame due at t = 20_500.
        arb.enqueue_raw(Iid::Thread, TxPriority::High, &frame, Some(20_500), 2)
            .unwrap();
        // CCA failure at t = 20_300 enters backoff (>= 20_620 > 20_500) and demotes to Normal.
        assert_eq!(
            arb.on_cca_failure_at(high_cca_fail, 20_300),
            CcaFailureOutcome::RetryQueued { retries: 1 }
        );
        // At t = 20_500, the scheduled CSL frame in `thread_high` MUST transmit immediately.
        match arb.poll_next(20_500) {
            ArbiterDecision::Transmit(r) => {
                assert_eq!(r.tid, 2);
                assert_eq!(r.priority, TxPriority::High);
            }
            other => panic!("expected scheduled CSL frame (tid=2) to transmit, got {other:?}"),
        }
        // Once backoff expires, the demoted CCA retry transmits as Normal.
        let retry_at = arb.backoff_until_us();
        match arb.poll_next(retry_at) {
            ArbiterDecision::Transmit(r) => {
                assert_eq!(r.tid, 1);
                assert_eq!(r.priority, TxPriority::Normal);
                assert_eq!(r.csma_retries, 1);
            }
            other => panic!("expected demoted CCA retry (tid=1) to transmit, got {other:?}"),
        }
    }

    #[test]
    fn consecutive_thread_tx_counts_while_zigbee_is_in_backoff() {
        assert_eq!(DEFAULT_MAX_CONSECUTIVE_THREAD_TX, 1);
        let mut arb: TxArbiter<8> = TxArbiter::new();
        let frame = [0x41u8; 20];

        // Put a Zigbee frame into CSMA backoff at t = 10_000 (backoff_until > 10_000).
        let zb_req = TxRequest::new(Iid::Zigbee, TxPriority::Normal, &frame, None, 10).unwrap();
        assert_eq!(
            arb.on_cca_failure_at(zb_req, 10_000),
            CcaFailureOutcome::RetryQueued { retries: 1 }
        );
        let zb_ready_at = arb.backoff_until_us();
        assert!(zb_ready_at > 10_000);

        // Queue 3 Thread Normal frames.
        for tid in 1..=3u8 {
            arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &frame, None, tid)
                .unwrap();
        }

        // Transmit 1 Thread frame while Zigbee is still in backoff (`!zb_ready`, but `zigbee_normal.len() > 0`).
        match arb.poll_next(10_001) {
            ArbiterDecision::Transmit(r) => assert_eq!((r.iid, r.tid), (Iid::Thread, 1)),
            other => panic!("expected Thread #1, got {other:?}"),
        }

        // Now Zigbee's backoff expires: because `consecutive_thread_tx` reached 1 while Zigbee
        // was queued in backoff, Zigbee MUST immediately win the next slot instead of granting
        // Thread extra consecutive slots.
        match arb.poll_next(zb_ready_at) {
            ArbiterDecision::Transmit(r) => assert_eq!((r.iid, r.tid), (Iid::Zigbee, 10)),
            other => panic!("expected Zigbee yield immediately after backoff, got {other:?}"),
        }
    }

    #[test]
    fn zigbee_high_preempts_zigbee_normal_and_yields_fairly_against_thread_high() {
        let mut arb: TxArbiter<8> = TxArbiter::new();
        let frame = [0x41u8; 20];

        // Enqueue Zigbee Normal first, then Zigbee High -> Zigbee High MUST drain first.
        arb.enqueue(TxRequest::new(Iid::Zigbee, TxPriority::Normal, &frame, None, 1).unwrap())
            .unwrap();
        arb.enqueue(TxRequest::new(Iid::Zigbee, TxPriority::Normal, &frame, None, 2).unwrap())
            .unwrap();
        arb.enqueue(TxRequest::new(Iid::Zigbee, TxPriority::High, &frame, None, 10).unwrap())
            .unwrap();
        arb.enqueue(TxRequest::new(Iid::Zigbee, TxPriority::High, &frame, None, 11).unwrap())
            .unwrap();

        assert_eq!(arb.pending_count(Iid::Zigbee), 4);
        assert_eq!(arb.peek_zigbee().unwrap().tid, 10);

        let mut tids = [0u8; 4];
        for (idx, slot) in tids.iter_mut().enumerate() {
            match arb.poll_next(1_000 + (idx as u64) * 5_000) {
                ArbiterDecision::Transmit(r) => {
                    assert_eq!(r.iid, Iid::Zigbee);
                    *slot = r.tid;
                }
                other => panic!("step {idx}: expected Zigbee Transmit, got {other:?}"),
            }
        }
        assert_eq!(tids, [10, 11, 1, 2]);

        // Fair anti-starvation against Thread High: with 4 immediate Thread High frames +
        // 2 Zigbee High frames + 1 Zigbee Normal frame, default cap = 1 yields to Zigbee
        // after every Thread High frame.
        for tid in 1..=4u8 {
            arb.enqueue_raw(Iid::Thread, TxPriority::High, &frame, None, tid)
                .unwrap();
        }
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame, None, 30)
            .unwrap();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::High, &frame, None, 20)
            .unwrap();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::High, &frame, None, 21)
            .unwrap();

        let mut seq = [(Iid::Thread, 0u8); 7];
        for (idx, slot) in seq.iter_mut().enumerate() {
            match arb.poll_next(50_000 + (idx as u64) * 5_000) {
                ArbiterDecision::Transmit(r) => *slot = (r.iid, r.tid),
                other => panic!("anti-starvation step {idx}: expected Transmit, got {other:?}"),
            }
        }
        assert_eq!(
            seq,
            [
                (Iid::Thread, 1),
                (Iid::Zigbee, 20),
                (Iid::Thread, 2),
                (Iid::Zigbee, 21),
                (Iid::Thread, 3),
                (Iid::Zigbee, 30),
                (Iid::Thread, 4),
            ]
        );
    }

    #[test]
    fn sixty_four_concurrent_csl_windows_accepted_without_overflow() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        assert_eq!(MAX_CSL_WINDOWS, 64);

        for i in 0..64u64 {
            let start = 100_000 + i * 10_000;
            let end = start + 2_000;
            assert_eq!(arb.reserve_csl_window(start, end), Ok(()));
        }

        // 65th concurrent window overflows cleanly.
        assert_eq!(
            arb.reserve_csl_window(900_000, 902_000),
            Err(ArbiterError::InvalidOrFullCslWindow)
        );

        // Verify window #64 (at [730_000, 732_000)) actively defers an overlapping Zigbee frame.
        arb.enqueue_raw(Iid::Zigbee, TxPriority::High, &[0x41; 40], None, 9)
            .unwrap();
        assert_eq!(
            arb.poll_next(729_500),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 732_000,
            }
        );
        // Once past window #64, all 64 windows have expired and Zigbee High transmits.
        assert!(matches!(
            arb.poll_next(732_000),
            ArbiterDecision::Transmit(r) if r.iid == Iid::Zigbee && r.priority == TxPriority::High && r.tid == 9
        ));
    }

    #[test]
    fn channel_load_estimator_transitions_pacing_and_csma_on_airtime_and_cca_failures() {
        let mut est = ChannelLoadEstimator::new();
        assert_eq!(est.busy_pct(), 0);
        assert_eq!(est.cca_fail_pct(), 0);
        assert_eq!(est.recommended_pacing_us(), 0);
        assert_eq!(est.recommended_csma(), CsmaParams::DEFAULT_802154);

        // Phase 1: Heavy airtime (>20%, specifically 28% = 70_000 us per 250_000 us window).
        // Window 0 (0..250ms) -> EWMA = 14% -> pacing = 3_000 us, CSMA = DEFAULT_802154.
        est.record_airtime_us(10_000, 70_000);
        est.advance(10_000 + CHANNEL_LOAD_WINDOW_US);
        assert_eq!(est.busy_pct(), 14);
        assert_eq!(est.recommended_pacing_us(), 3_000);
        assert_eq!(est.recommended_csma(), CsmaParams::DEFAULT_802154);

        // Window 1 (250..500ms) -> EWMA = (14 + 28) / 2 = 21% -> pacing = 10_000 us, CSMA = WIDENED.
        est.record_airtime_us(10_000 + CHANNEL_LOAD_WINDOW_US + 1_000, 70_000);
        est.advance(10_000 + 2 * CHANNEL_LOAD_WINDOW_US);
        assert_eq!(est.busy_pct(), 21);
        assert_eq!(est.recommended_pacing_us(), 10_000);
        assert_eq!(est.recommended_csma(), WIDENED_CSMA_PARAMS);
        assert_eq!(est.recommended_csma().min_be, 3);
        assert_eq!(est.recommended_csma().max_be, 5);
        assert_eq!(est.recommended_csma().max_backoffs, 4);

        // Phase 2: Idle recovery across 3 quiet windows -> EWMA decays below 12%, back to unpaced/default.
        est.advance(10_000 + 5 * CHANNEL_LOAD_WINDOW_US);
        assert!(est.busy_pct() < 12);
        assert_eq!(est.recommended_pacing_us(), 0);
        assert_eq!(est.recommended_csma(), CsmaParams::DEFAULT_802154);

        // Phase 3: Low airtime (0%), high CCA failure rate (20% = 2 fails out of 10 attempts).
        let t_base = 10_000 + 5 * CHANNEL_LOAD_WINDOW_US;
        for i in 0..10u64 {
            est.record_cca_result(t_base + i * 1_000, i >= 2);
        }
        est.advance(t_base + CHANNEL_LOAD_WINDOW_US);
        // EWMA CCA fail = (0 + 20) / 2 = 10% (> 5%) -> pacing = 10_000 us, CSMA = WIDENED.
        assert_eq!(est.cca_fail_pct(), 10);
        assert_eq!(est.recommended_pacing_us(), 10_000);
        assert_eq!(est.recommended_csma(), WIDENED_CSMA_PARAMS);

        // Verify TxArbiter delegates load estimator cleanly without altering default poll_next behavior.
        let mut arb: TxArbiter<4> = TxArbiter::new();
        assert_eq!(arb.recommended_pacing_us(), 0);
        assert_eq!(arb.recommended_csma(), CsmaParams::DEFAULT_802154);
        arb.record_airtime_us(0, 125_000); // 50% busy in window 0
        arb.channel_load_mut().advance(CHANNEL_LOAD_WINDOW_US);
        assert_eq!(arb.channel_load().busy_pct(), 25);
        assert_eq!(arb.recommended_pacing_us(), 10_000);
        assert_eq!(arb.recommended_csma(), WIDENED_CSMA_PARAMS);
    }

    #[test]
    fn effective_csma_guard_scales_with_widened_csma_and_protects_csl_windows() {
        let mut arb: TxArbiter<4> = TxArbiter::new();

        // When csma_guard_us == 0, effective guard stays 0 even under widened CSMA.
        assert_eq!(arb.effective_csma_guard_us(), 0);
        arb.record_airtime_us(0, 125_000); // 50% busy -> EWMA 25% -> WIDENED_CSMA_PARAMS
        arb.channel_load_mut().advance(CHANNEL_LOAD_WINDOW_US);
        assert_eq!(arb.recommended_csma(), WIDENED_CSMA_PARAMS);
        assert_eq!(arb.effective_csma_guard_us(), 0);

        // Reset to light load (min_be = 3) and enable CSMA guard.
        arb.channel_load_mut().reset();
        arb.set_csma_guard_us(2_240);
        assert_eq!(arb.recommended_csma(), CsmaParams::DEFAULT_802154);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);

        // 20-byte Zigbee frame without ACK request -> airtime = 832 us.
        // Gap before CSL window = 4_000 us (> 832 + 2_500 = 3_332 us, < 832 + 5_060 = 5_892 us).
        let zb_frame = [0x41u8; 20];
        let now_light = 10_000u64;
        arb.reserve_csl_window(now_light + 4_000, now_light + 6_000)
            .unwrap();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, 1)
            .unwrap();
        assert!(matches!(
            arb.poll_next(now_light),
            ArbiterDecision::Transmit(r) if r.iid == Iid::Zigbee && r.tid == 1
        ));

        // Trigger WIDENED_CSMA_PARAMS (min_be = 3) -> effective guard stays 2_500 us.
        let t_load = 100_000u64;
        arb.record_airtime_us(t_load, 125_000);
        arb.channel_load_mut()
            .advance(t_load + CHANNEL_LOAD_WINDOW_US);
        assert_eq!(arb.recommended_csma(), WIDENED_CSMA_PARAMS);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);

        // A 2_000 us gap before CSL window MUST defer locally under the 2_500 us guard.
        let now_busy = t_load + CHANNEL_LOAD_WINDOW_US + 1_000;
        let csl_start = now_busy + 2_000;
        let csl_end = csl_start + 2_000;
        arb.reserve_csl_window(csl_start, csl_end).unwrap();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, 2)
            .unwrap();
        assert_eq!(
            arb.poll_next(now_busy),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: csl_end,
            }
        );

        // After idle decay back to DEFAULT_802154 (min_be = 3), guard remains 2_500 us.
        arb.channel_load_mut()
            .advance(t_load + 5 * CHANNEL_LOAD_WINDOW_US);
        assert_eq!(arb.recommended_csma(), CsmaParams::DEFAULT_802154);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);
    }

    #[test]
    fn channel_load_estimator_fast_reacts_to_in_window_cca_burst_without_250ms_lag() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.set_csma_guard_us(2_240);

        // Cold boot: 3 CCA failures (< IN_WINDOW_CCA_BURST_THRESHOLD = 4) inside window 0
        // do not prematurely widen unrelated frames.
        for i in 0..3u64 {
            arb.record_cca_result(10_000 + i * 1_000, false);
        }
        assert_eq!(arb.recommended_csma(), CsmaParams::DEFAULT_802154);
        assert_eq!(arb.recommended_pacing_us(), 0);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);

        // 4th CCA failure within the same 250 ms window immediately widens CSMA and pacing
        // without waiting for window rollover.
        arb.record_cca_result(15_000, false);
        assert_eq!(arb.recommended_csma(), WIDENED_CSMA_PARAMS);
        assert_eq!(arb.recommended_pacing_us(), 10_000);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);

        // Once the burst subsides and idle windows elapse, EWMA decays cleanly back to DEFAULT_802154.
        arb.channel_load_mut()
            .advance(10_000 + 6 * CHANNEL_LOAD_WINDOW_US);
        assert_eq!(arb.recommended_csma(), CsmaParams::DEFAULT_802154);
        assert_eq!(arb.recommended_pacing_us(), 0);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);
    }

    #[test]
    fn poll_next_scans_thread_high_past_backed_off_head_for_scheduled_slot() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        let mut backed_off =
            TxRequest::new(Iid::Thread, TxPriority::High, &[0x41u8; 10], None, 1).unwrap();
        backed_off.backoff_until_us = 20_000;
        arb.enqueue(backed_off).unwrap();
        // Scheduled Thread High frame at 11_000 sits behind the backed-off immediate frame in EDF order.
        arb.enqueue_raw(
            Iid::Thread,
            TxPriority::High,
            &[0x41u8; 10],
            Some(11_000),
            2,
        )
        .unwrap();
        // Long Zigbee frame (airtime > 2_000 us) at now=10_000 would overrun 11_000 if not guarded.
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41u8; 80], None, 3)
            .unwrap();
        let dec = arb.poll_next(10_000);
        assert!(
            !matches!(dec, ArbiterDecision::Transmit(r) if r.iid == Iid::Zigbee),
            "Zigbee must not launch when a scheduled thread_high slot behind a backed-off head would be overrun: {dec:?}"
        );
    }

    #[test]
    fn zigbee_not_starved_under_widened_cca_and_continuous_thread_high() {
        let mut arb: TxArbiter<8> = TxArbiter::new();
        arb.set_csma_guard_us(2_240);
        arb.set_max_consecutive_thread_tx(2);

        // Trigger widened CCA (cca_fail_pct = 10% >= 5%) -> effective_csma_guard_us() == 2_500 us.
        let t0 = 10_000u64;
        for i in 0..10u64 {
            arb.record_cca_result(t0 + i * 1_000, i >= 2);
        }
        arb.channel_load_mut().advance(t0 + CHANNEL_LOAD_WINDOW_US);
        assert_eq!(arb.channel_load().cca_fail_pct(), 10);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);

        // 100-byte IEEE 802.15.4-2006 Zigbee frame with ACK requested:
        // airtime = 192 + 100*32 + 192 + 352 + 96 = 4_032 us.
        // With widened guard (2_500 us) it needs 6_532 us; with baseline guard (2_240 us) 6_272 us.
        let mut zb_frame = [0xAAu8; 100];
        zb_frame[0] = 0x61; // Data frame, ACK requested
        zb_frame[1] = 0x88; // IEEE 802.15.4-2006 (version 1)
        let now = t0 + CHANNEL_LOAD_WINDOW_US + 1_000;
        let sched_ts = now + 6_400; // > 6_272 us (baseline), < 6_532 us (widened)

        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, 99)
            .unwrap();
        // Scheduled Thread High frame 7.5 ms ahead + continuous unscheduled Thread High frames.
        arb.enqueue_raw(
            Iid::Thread,
            TxPriority::High,
            &[0x41u8; 20],
            Some(sched_ts),
            50,
        )
        .unwrap();

        // First 4 polls (up to 2 * max_consecutive_thread_tx) dispatch unscheduled Thread High
        // because widened guard (5_060 us) prevents Zigbee from fitting before `sched_ts`.
        for tid in 1u8..=4 {
            arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x41u8; 20], None, tid)
                .unwrap();
            let dec = arb.poll_next(now);
            assert!(
                matches!(dec, ArbiterDecision::Transmit(r) if r.iid == Iid::Thread && r.tid == tid),
                "expected Thread High tid={tid} before starvation ceiling, got {dec:?}"
            );
        }

        // On the 5th poll (`consecutive_thread_tx == 4 >= 2 * 2`), starvation escape drops back to
        // baseline `csma_guard_us` (2_240 us), allowing Zigbee to fit before `sched_ts` and
        // preempt the next unscheduled Thread High frame.
        arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x41u8; 20], None, 5)
            .unwrap();
        let dec = arb.poll_next(now);
        assert!(
            matches!(dec, ArbiterDecision::Transmit(r) if r.iid == Iid::Zigbee && r.tid == 99),
            "expected Zigbee starvation escape to preempt unscheduled Thread High, got {dec:?}"
        );

        // Verify active CSL RX windows are STILL respected even when starvation_escape is active.
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, 100)
            .unwrap();
        arb.reserve_csl_window(now.saturating_sub(200), now + 2_000)
            .unwrap();
        for tid in 10u8..=14 {
            arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x41u8; 20], None, tid)
                .unwrap();
            let dec = arb.poll_next(now);
            assert!(
                matches!(dec, ArbiterDecision::Transmit(r) if r.iid == Iid::Thread),
                "active CSL RX window must never be violated by Zigbee starvation escape: {dec:?}"
            );
        }
        arb.clear_csl_windows();

        // Verify a hard scheduled deadline too close for `airtime + baseline_guard` (3_000 < 6_272)
        // is STILL respected even when starvation_escape is active.
        arb.clear_iid(Iid::Thread);
        arb.enqueue_raw(
            Iid::Thread,
            TxPriority::High,
            &[0x41u8; 20],
            Some(now + 3_000),
            60,
        )
        .unwrap();
        for tid in 20u8..=25 {
            arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x41u8; 20], None, tid)
                .unwrap();
            let dec = arb.poll_next(now);
            assert!(
                matches!(dec, ArbiterDecision::Transmit(r) if r.iid == Iid::Thread),
                "hard scheduled Thread High deadline must not be overrun by Zigbee: {dec:?}"
            );
        }
    }

    #[test]
    fn channel_load_estimator_advance_32bit_udiv_accuracy_and_large_jump() {
        // Verify exact match against 64-bit reference formula across boundary and representative
        // airtime values.
        let test_airtimes: &[u32] = &[
            0, 1, 9, 10, 976, 977, 2_500, 12_345, 62_500, 70_000, 125_000, 187_500, 249_999,
            250_000, 500_000, // exceeds window, must clamp to 250_000
        ];
        for &airtime in test_airtimes {
            let mut est = ChannelLoadEstimator::new();
            est.record_airtime_us(1_000, airtime);
            est.advance(1_000 + CHANNEL_LOAD_WINDOW_US);

            let clamped = (airtime as u64).min(CHANNEL_LOAD_WINDOW_US);
            let expected_sample_q8 =
                ((clamped * (ChannelLoadEstimator::MAX_PCT_Q8 as u64)) / CHANNEL_LOAD_WINDOW_US)
                    .min(ChannelLoadEstimator::MAX_PCT_Q8 as u64) as u16;
            // First window folds into initial busy_q8 = 0 with alpha = 1/2 (rounding toward sample).
            let expected_busy_q8 = (expected_sample_q8 + u16::from(expected_sample_q8 > 0)) >> 1;
            assert_eq!(
                est.busy_q8, expected_busy_q8,
                "Q8 mismatch for airtime={airtime}"
            );
            assert_eq!(est.busy_pct(), (expected_busy_q8 >> 8).min(100) as u8);
        }

        // Verify multi-window idle decay and > u32::MAX timestamp jump (~71.5 min).
        let mut est = ChannelLoadEstimator::new();
        est.record_airtime_us(5_000, 250_000); // 100% -> EWMA 50%
        est.advance(5_000 + CHANNEL_LOAD_WINDOW_US);
        assert_eq!(est.busy_pct(), 50);

        // Advance by 3 windows (1 active idle + 2 extra idle -> >> 3): 50% -> 6.25% (6%).
        est.advance(5_000 + 4 * CHANNEL_LOAD_WINDOW_US);
        assert_eq!(est.busy_pct(), 6);

        // Jump by > u32::MAX microseconds (5_000_000_000 us = 5,000 s > 71.5 min).
        let far_future = 5_000 + 4 * CHANNEL_LOAD_WINDOW_US + 5_000_000_000;
        est.advance(far_future);
        assert_eq!(est.busy_pct(), 0);
        assert_eq!(est.cca_fail_pct(), 0);

        // Estimator must resume normal 250 ms window tracking cleanly after the large jump.
        est.record_airtime_us(far_future + 100, 125_000); // 50% -> EWMA 25%
        est.advance(far_future + CHANNEL_LOAD_WINDOW_US);
        assert_eq!(est.busy_pct(), 25);
        assert_eq!(est.recommended_csma(), WIDENED_CSMA_PARAMS);
    }

    #[test]
    fn periodic_csl_defers_normal_tx_in_poll_next_and_clears_on_thread_reset() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        // Periodic CSL: period = 160_000 us, ref = 10_000 us, window = 2_000 us.
        // Windows: [10_000, 12_000), [170_000, 172_000), [330_000, 332_000), ...
        arb.set_periodic_csl(160_000, 10_000, 2_000);
        assert!(arb.has_csl_window_overlapping(169_500, 170_500));
        assert!(arb.has_csl_window_overlapping(170_500, 171_000));
        assert!(!arb.has_csl_window_overlapping(172_000, 175_000));
        assert!(!arb.has_csl_window_overlapping(0, 10_000));
        // > u32::MAX timestamp check (10_000 + 30_000 * 160_000 = 4_800_010_000).
        let far_win = 10_000u64 + 30_000u64 * 160_000u64;
        assert!(arb.has_csl_window_overlapping(far_win - 100, far_win + 100));
        assert!(!arb.has_csl_window_overlapping(far_win + 2_000, far_win + 5_000));

        // 20-byte AckReq=0 frame -> 832 us airtime; no High-priority frames or one-shot windows
        // so poll_next MUST bypass the fast path when periodic_csl is active.
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41; 20], None, 1)
            .unwrap();
        assert_eq!(
            arb.poll_next(169_500),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 172_000,
            }
        );
        assert_eq!(
            arb.poll_next(170_500),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 172_000,
            }
        );
        assert!(matches!(
            arb.poll_next(172_000),
            ArbiterDecision::Transmit(req) if req.iid == Iid::Zigbee && req.tid == 1
        ));

        // Clearing Zigbee preserves periodic CSL; clearing Thread removes it.
        arb.clear_iid(Iid::Zigbee);
        assert!(arb.periodic_csl().is_some());
        arb.clear_iid(Iid::Thread);
        assert!(arb.periodic_csl().is_none());
        assert!(!arb.has_csl_window_overlapping(169_500, 170_500));
    }

    #[test]
    fn csl_guard_fallback_and_bounded_deferral_escape_prevent_livelock() {
        // 1. Guard fallback: period = 6_400 us, window = 2_000 us -> gap = 4_400 us.
        //    20-byte AckReq=0 frame has airtime 832 us; with csma_guard_us = 4_000 us,
        //    airtime + guard = 4_832 us > gap (4_400 us), so csl_overlap_end_with_guard
        //    MUST fall back guard to 0 so the frame transmits in the gap!
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.set_csma_guard_us(4_000);
        arb.set_periodic_csl(6_400, 10_000, 2_000);
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41; 20], None, 1)
            .unwrap();
        // Right after window [10_000, 12_000) ends, gap is [12_000, 16_400).
        // With guard fallback to 0, tx_end = 12_832 <= 16_400 -> transmits immediately!
        assert!(matches!(
            arb.poll_next(12_000),
            ArbiterDecision::Transmit(req) if req.iid == Iid::Zigbee && req.tid == 1
        ));

        // 2. Degenerate period <= window is cleared / never overlaps.
        arb.set_periodic_csl(2_000, 10_000, 2_000);
        assert!(arb.periodic_csl().is_none());
        let deg = PeriodicCslSchedule {
            period_us: 1_600,
            phase_ref_us: 10_000,
            window_us: 2_000,
        };
        assert_eq!(deg.overlap_end(10_000, 11_000), None);

        // 3. Bounded consecutive deferral escape: 127-byte AckReq=1 2015 frame has airtime
        //    192 + 127*32 + 1792 = 6_048 us > gap (4_400 us for period=6_400, window=2_000).
        //    Must defer for DEFAULT_MAX_CONSECUTIVE_CSL_DEFERRALS distinct windows and then
        //    escape outside a CSL window rather than livelocking forever!
        let mut arb2: TxArbiter<4> = TxArbiter::new();
        arb2.set_periodic_csl(6_400, 10_000, 2_000);
        let mut big = [0u8; 127];
        big[0] = 0x61; // Data, AckReq=1
        big[1] = 0x20; // IEEE 2015
        arb2.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &big, None, 2)
            .unwrap();

        let mut now = 12_000u64;
        let mut deferrals = 0u8;
        let mut transmitted = false;
        for _ in 0..16 {
            match arb2.poll_next(now) {
                ArbiterDecision::DeferredLocal { retry_after_us, .. } => {
                    deferrals += 1;
                    now = retry_after_us;
                }
                ArbiterDecision::Transmit(req) => {
                    assert_eq!(req.tid, 2);
                    transmitted = true;
                    break;
                }
                other => panic!("unexpected decision {other:?}"),
            }
        }
        assert!(transmitted, "must escape DeferredLocal livelock");
        assert_eq!(deferrals, DEFAULT_MAX_CONSECUTIVE_CSL_DEFERRALS);
    }

    #[test]
    fn poll_next_for_iid_scans_past_home_channel_head_preserving_order() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        // Enqueue 2 home-channel (channel=0) Zigbee frames followed by an off-channel (channel=20)
        // frame, then another home-channel frame.
        arb.enqueue_raw_with_meta_retries_and_channel(
            Iid::Zigbee,
            TxPriority::Normal,
            &[0x41; 12],
            None,
            1,
            true,
            4,
            0,
            false,
            0,
            0,
            0,
        )
        .unwrap();
        arb.enqueue_raw_with_meta_retries_and_channel(
            Iid::Zigbee,
            TxPriority::Normal,
            &[0x41; 12],
            None,
            2,
            true,
            4,
            0,
            false,
            0,
            0,
            0,
        )
        .unwrap();
        arb.enqueue_raw_with_meta_retries_and_channel(
            Iid::Zigbee,
            TxPriority::Normal,
            &[0x41; 12],
            None,
            3,
            true,
            4,
            0,
            false,
            0,
            0,
            20,
        )
        .unwrap();
        arb.enqueue_raw_with_meta_retries_and_channel(
            Iid::Zigbee,
            TxPriority::Normal,
            &[0x41; 12],
            None,
            4,
            true,
            4,
            0,
            false,
            0,
            0,
            0,
        )
        .unwrap();

        // Polling for off-channel 20 must pop tid=3 without being HOL-blocked by tid=1/2!
        match arb.poll_next_for_iid(Iid::Zigbee, 20, 10_000) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.tid, 3);
                assert_eq!(req.channel, 20);
            }
            other => panic!("expected Transmit(tid=3), got {other:?}"),
        }
        // Remaining home-channel frames must drain in exact FIFO order: 1, 2, 4.
        for expected_tid in [1u8, 2, 4] {
            match arb.poll_next(10_000) {
                ArbiterDecision::Transmit(req) => assert_eq!(req.tid, expected_tid),
                other => panic!("expected tid={expected_tid}, got {other:?}"),
            }
        }
        assert_eq!(arb.poll_next(10_000), ArbiterDecision::Idle);
    }

    #[test]
    fn mp12_backed_off_thread_high_retry_does_not_hol_block_ready_csl_frame() {
        let mut arb: TxArbiter<2> = TxArbiter::new();
        // Fill thread_normal completely (cap=2) so CCA retry cannot demote to thread_normal.
        arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &[0x41; 10], None, 10)
            .unwrap();
        arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &[0x41; 10], None, 11)
            .unwrap();

        // Enqueue an immediate Thread High frame (tid=1) and a scheduled CSL frame (tid=2) at t=10_100.
        arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x41; 10], None, 1)
            .unwrap();
        arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x41; 10], Some(10_100), 2)
            .unwrap();

        // Pop tid=1 at t=10_000 and report CCA failure -> stays at front of thread_high with backoff > 10_100.
        let req1 = match arb.poll_next(10_000) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected tid=1, got {other:?}"),
        };
        assert_eq!(req1.tid, 1);
        assert!(matches!(
            arb.on_cca_failure_at(req1, 10_000),
            CcaFailureOutcome::RetryQueued { retries: 1 }
        ));
        let backoff_until = arb.backoff_until_us();
        assert!(backoff_until >= 10_320);

        // At t=10_100 (before tid=1's backoff expires), scheduled CSL tid=2 IS ready and MUST transmit!
        match arb.poll_next(10_100) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(
                    req.tid, 2,
                    "ready scheduled CSL frame must bypass backed-off retry"
                );
            }
            other => panic!("expected Transmit(tid=2), got {other:?}"),
        }
    }

    #[test]
    fn expired_csl_deferrals_reset_before_new_one_shot_csl_window() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41; 40], None, 1)
            .unwrap();

        // Trigger >= DEFAULT_MAX_CONSECUTIVE_CSL_DEFERRALS distinct one-shot CSL deferrals.
        let mut t = 10_000u64;
        for _ in 0..DEFAULT_MAX_CONSECUTIVE_CSL_DEFERRALS {
            arb.reserve_csl_window(t + 100, t + 1_100).unwrap();
            assert!(matches!(
                arb.poll_next(t),
                ArbiterDecision::DeferredLocal {
                    iid: Iid::Zigbee,
                    ..
                }
            ));
            t += 2_000;
        }

        // Advance past all reserved windows so they expire and traffic flows via the fast path.
        let after_expiry = t + 5_000;
        match arb.poll_next(after_expiry) {
            ArbiterDecision::Transmit(req) => assert_eq!(req.tid, 1),
            other => panic!("expected fast-path Transmit(tid=1), got {other:?}"),
        }

        // Enqueue a fresh Zigbee frame and reserve a brand-new one-shot CSL window:
        // deferral #0 MUST defer (NOT immediately bypass using stale consecutive_csl_deferrals).
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41; 40], None, 2)
            .unwrap();
        let next_t = after_expiry + 10_000;
        arb.reserve_csl_window(next_t + 100, next_t + 1_100)
            .unwrap();
        match arb.poll_next(next_t) {
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us,
            } => {
                assert_eq!(retry_after_us, next_t + 1_100);
            }
            other => panic!("fresh one-shot CSL window must defer on deferral #0, got {other:?}"),
        }
    }

    #[test]
    fn per_request_csma_guard_defers_cca_retry_against_csl_window() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.set_csma_guard_us(2_500);

        // Record a single CCA failure (window_cca_fails == 1 < burst threshold 2),
        // so the global load estimator still recommends DEFAULT_802154 (min_be = 3, guard = 2_500).
        arb.record_cca_result(10_000, false);
        assert_eq!(arb.recommended_csma(), CsmaParams::DEFAULT_802154);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);

        // Enqueue a 20-byte AckReq=0 Zigbee frame (airtime = 192 + 20*32 = 832 us).
        let frame = [0x41u8; 20];
        let airtime = TxArbiter::<4>::airtime_us_for_frame(frame.len(), false, false);
        assert_eq!(airtime, 832);
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame, None, 7)
            .unwrap();
        // Initial Zigbee attempt on clean channel uses light-load guard (600 us, min_be = 1).
        assert_eq!(
            arb.effective_csma_guard_for_req_us(arb.peek_zigbee().unwrap()),
            LIGHT_LOAD_ZIGBEE_CSL_GUARD_US
        );

        // Pop the frame and report 1 CCA failure -> csma_retries == 1, unscheduled retry.
        let req = match arb.poll_next(10_000) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected initial Transmit, got {other:?}"),
        };
        assert!(matches!(
            arb.on_cca_failure_at(req, 10_000),
            CcaFailureOutcome::RetryQueued { retries: 1 }
        ));
        let retry_head = arb.peek_zigbee().unwrap();
        assert_eq!(retry_head.csma_retries, 1);
        assert!(!retry_head.has_tx_time);
        // Per-request guard uses WIDENED_CSMA_PARAMS.min_be (3 -> 2_500 us).
        assert_eq!(arb.effective_csma_guard_for_req_us(retry_head), 2_500);

        // Place a CSL window `airtime + 2_000` us ahead (< 2_500 retry guard).
        let now = arb.backoff_until_us();
        let csl_start = now + airtime + 2_000;
        let csl_end = csl_start + 2_000;
        arb.reserve_csl_window(csl_start, csl_end).unwrap();

        match arb.poll_next(now) {
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us,
            } => {
                assert_eq!(retry_after_us, csl_end);
            }
            other => panic!(
                "csma_retries=1 Zigbee retry must defer against CSL window airtime+2_000 ahead, got {other:?}"
            ),
        }
    }

    #[test]
    fn poll_next_advances_load_estimator_and_decays_cca_burst_without_manual_advance() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.set_csma_guard_us(2_500);

        // Trigger in-window CCA burst escalation (4 failures -> WIDENED_CSMA_PARAMS, pacing = 10_000).
        for i in 0..IN_WINDOW_CCA_BURST_THRESHOLD {
            arb.record_cca_result(10_000 + (i as u64) * 1_000, false);
        }
        assert_eq!(arb.recommended_csma(), WIDENED_CSMA_PARAMS);
        assert_eq!(arb.recommended_pacing_us(), 10_000);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);

        // Enqueue a frame and jump forward >= 6 * CHANNEL_LOAD_WINDOW_US with NO manual advance().
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41; 20], None, 9)
            .unwrap();
        let after_idle = 10_000 + 6 * CHANNEL_LOAD_WINDOW_US;
        match arb.poll_next(after_idle) {
            ArbiterDecision::Transmit(req) => assert_eq!(req.tid, 9),
            other => panic!("expected Transmit after idle jump, got {other:?}"),
        }

        assert_eq!(arb.recommended_csma(), CsmaParams::DEFAULT_802154);
        assert_eq!(arb.recommended_pacing_us(), 0);
        assert_eq!(arb.effective_csma_guard_us(), 2_500);
    }

    #[test]
    fn default_arbiter_enforces_strict_one_to_one_alternation_and_preserves_csl_preemption() {
        let mut arb: TxArbiter<16> = TxArbiter::new();
        let frame = [0x41u8; 20];

        for tid in 1..=6u8 {
            arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &frame, None, tid)
                .unwrap();
            arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame, None, 100 + tid)
                .unwrap();
        }

        let mut iids = [Iid::Thread; 12];
        for (idx, slot) in iids.iter_mut().enumerate() {
            match arb.poll_next(10_000 + (idx as u64) * 5_000) {
                ArbiterDecision::Transmit(r) => *slot = r.iid,
                other => panic!("step {idx}: expected Transmit, got {other:?}"),
            }
        }
        assert_eq!(
            iids,
            [
                Iid::Thread,
                Iid::Zigbee,
                Iid::Thread,
                Iid::Zigbee,
                Iid::Thread,
                Iid::Zigbee,
                Iid::Thread,
                Iid::Zigbee,
                Iid::Thread,
                Iid::Zigbee,
                Iid::Thread,
                Iid::Zigbee,
            ]
        );

        // Verify thread_high scheduled CSL frame still preempts zigbee_normal immediately.
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame, None, 200)
            .unwrap();
        arb.enqueue_raw(Iid::Thread, TxPriority::High, &frame, Some(100_000), 201)
            .unwrap();
        match arb.poll_next(100_000) {
            ArbiterDecision::Transmit(r) => {
                assert_eq!(r.iid, Iid::Thread);
                assert_eq!(r.priority, TxPriority::High);
                assert_eq!(r.tid, 201);
            }
            other => panic!("expected Thread High CSL preemption, got {other:?}"),
        }
    }

    #[test]
    fn light_load_zigbee_uses_min_be_1_and_600us_guard_while_thread_and_busy_retry_use_min_be_3() {
        let mut arb: TxArbiter<16> = TxArbiter::new();
        arb.set_csma_guard_us(2_500);
        let frame = [0x41u8; 20];

        // 1. Clean channel, initial attempt: Zigbee gets min_be = 1 & 600 us guard; Thread stays min_be = 3 & 2_500 us.
        assert_eq!(
            arb.recommended_csma_for(Iid::Zigbee, 0),
            LIGHT_LOAD_ZIGBEE_CSMA_PARAMS
        );
        assert_eq!(arb.recommended_csma_for(Iid::Zigbee, 0).min_be, 1);
        assert_eq!(
            arb.recommended_csma_for(Iid::Thread, 0),
            CsmaParams::DEFAULT_802154
        );
        assert_eq!(arb.recommended_csma_for(Iid::Thread, 0).min_be, 3);

        let zb_init = TxRequest::new(Iid::Zigbee, TxPriority::Normal, &frame, None, 1).unwrap();
        let th_init = TxRequest::new(Iid::Thread, TxPriority::Normal, &frame, None, 2).unwrap();
        assert_eq!(
            arb.effective_csma_guard_for_req_us(&zb_init),
            LIGHT_LOAD_ZIGBEE_CSL_GUARD_US
        );
        assert_eq!(arb.effective_csma_guard_for_req_us(&zb_init), 600);
        assert_eq!(arb.effective_csma_guard_for_req_us(&th_init), 2_500);

        // 2. Zigbee retry (csma_retries > 0) widens back to min_be = 3 & 2_500 us guard even on clean channel.
        assert_eq!(
            arb.recommended_csma_for(Iid::Zigbee, 1),
            WIDENED_CSMA_PARAMS
        );
        assert_eq!(arb.recommended_csma_for(Iid::Zigbee, 1).min_be, 3);
        let mut zb_retry = zb_init;
        zb_retry.csma_retries = 1;
        assert_eq!(arb.effective_csma_guard_for_req_us(&zb_retry), 2_500);

        // 3. Congested channel (4 in-window CCA failures) widens Zigbee initial attempt back to min_be = 3 & 2_500 us.
        for i in 0..IN_WINDOW_CCA_BURST_THRESHOLD {
            arb.record_cca_result(10_000 + (i as u64) * 500, false);
        }
        assert_eq!(
            arb.recommended_csma_for(Iid::Zigbee, 0),
            WIDENED_CSMA_PARAMS
        );
        assert_eq!(arb.recommended_csma_for(Iid::Zigbee, 0).min_be, 3);
        assert_eq!(arb.effective_csma_guard_for_req_us(&zb_init), 2_500);
        assert_eq!(
            arb.recommended_csma_for(Iid::Thread, 0),
            WIDENED_CSMA_PARAMS
        );
        assert_eq!(arb.effective_csma_guard_for_req_us(&th_init), 2_500);
    }
}
