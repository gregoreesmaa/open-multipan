//! Deterministic microsecond-accurate 2.4 GHz 250 kbps IEEE 802.15.4 virtual RF medium
//! (`VirtualRfMedium`) and [`SimRadioHal`] implementing [`multipan_rcp::RadioHal`].

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::rc::Rc;

use ieee802154_core::frame::{parse_header_prefix, MAX_PSDU_LEN};
use multipan_rcp::{HalError, RadioHal, A_TURNAROUND_TIME_US};

use crate::pcap::PcapWriter;

/// IEEE 802.15.4 2.4 GHz O-QPSK airtime per byte: 250 kbps = 32 us/byte.
pub const BYTE_AIRTIME_US: u64 = 32;

/// IEEE 802.15.4 PHY header overhead: 4-byte preamble + 1-byte SFD + 1-byte PHR = 6 bytes.
pub const PHY_OVERHEAD_BYTES: usize = 6;

/// IEEE 802.15.4 PHY header airtime: `6 * 32 = 192` us.
pub const PHY_OVERHEAD_US: u64 = (PHY_OVERHEAD_BYTES as u64) * BYTE_AIRTIME_US;

/// IEEE 802.15.4 `aTurnaroundTime` = 12 symbol periods = 192 us.
pub const ACK_TURNAROUND_US: u64 = A_TURNAROUND_TIME_US;

/// Strict IEEE 802.15.4 ACK turnaround tolerance (`+/- 16 us`, 1 symbol period).
pub const ACK_TURNAROUND_TOLERANCE_US: u64 = 16;

/// Computes exact over-the-air duration in microseconds for a PSDU of `psdu_len` bytes
/// (including trailing 2-byte FCS) plus 6-byte PHY preamble/SFD/PHR.
#[inline]
pub const fn frame_airtime_us(psdu_len: usize) -> u64 {
    PHY_OVERHEAD_US + (psdu_len as u64) * BYTE_AIRTIME_US
}

/// Error returned when an ACK starts outside `rx_end_us + 192 +/- 16 us`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckTimingError {
    pub rx_end_us: u64,
    pub ack_tx_start_us: u64,
    pub expected_us: u64,
    pub delta_us: i64,
}

impl std::fmt::Display for AckTimingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ACK timing violation: rx_end={} us, ack_tx_start={} us, expected={} us (delta={:+} us)",
            self.rx_end_us, self.ack_tx_start_us, self.expected_us, self.delta_us
        )
    }
}

impl std::error::Error for AckTimingError {}

/// Enforces strict IEEE 802.15.4 `192 us` ACK turnaround timing (`+/- 16 us`).
///
/// Returns `Ok(delta_us)` (where `0` means exact `rx_end_us + 192`) or `Err(AckTimingError)`
/// if the ACK falls outside `[rx_end_us + 176, rx_end_us + 208]` (a real 802.15.4 timeout).
pub fn verify_ack_timing(rx_end_us: u64, ack_tx_start_us: u64) -> Result<i64, AckTimingError> {
    let expected_us = rx_end_us.saturating_add(ACK_TURNAROUND_US);
    let delta = (ack_tx_start_us as i128) - (expected_us as i128);
    if delta.unsigned_abs() <= ACK_TURNAROUND_TOLERANCE_US as u128 {
        Ok(delta as i64)
    } else {
        Err(AckTimingError {
            rx_end_us,
            ack_tx_start_us,
            expected_us,
            delta_us: delta as i64,
        })
    }
}

/// Identifier for a radio transceiver participating on the virtual RF medium.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeId {
    /// The MultiPAN EFR32MG24 RCP.
    Rcp,
    /// Simulated Zigbee bulb identified by its 16-bit short address.
    ZigbeeBulb(u16),
    /// Simulated Thread device identified by its 64-bit extended address.
    ThreadNode(u64),
    /// Simulated Sleepy End Device identified by its 16-bit short address.
    SleepyDevice(u16),
    /// Custom/test transmitter.
    Custom(u32),
}

/// Inline, `Copy` IEEE 802.15.4 PSDU buffer (`<= MAX_PSDU_LEN = 127` bytes).
///
/// Eliminates per-frame heap allocation and drop glue on [`OnAirFrame`].
#[derive(Clone, Copy, Debug)]
pub struct PsduBuf {
    data: [u8; MAX_PSDU_LEN],
    len: u8,
}

impl PsduBuf {
    /// Copies `bytes` into an inline [`PsduBuf`], panicking if `bytes.len() > MAX_PSDU_LEN`.
    #[inline]
    pub fn from_slice(bytes: &[u8]) -> Self {
        assert!(
            bytes.len() <= MAX_PSDU_LEN,
            "PSDU length {} exceeds MAX_PSDU_LEN ({})",
            bytes.len(),
            MAX_PSDU_LEN
        );
        let mut data = [0u8; MAX_PSDU_LEN];
        data[..bytes.len()].copy_from_slice(bytes);
        Self {
            data,
            len: bytes.len() as u8,
        }
    }

    /// Returns the valid PSDU byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len as usize]
    }
}

impl std::ops::Deref for PsduBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for PsduBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for PsduBuf {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for PsduBuf {}

impl From<&[u8]> for PsduBuf {
    #[inline]
    fn from(bytes: &[u8]) -> Self {
        Self::from_slice(bytes)
    }
}

/// Maximum number of distinct overlapping interferer [`NodeId`]s tracked inline per [`OnAirFrame`]
/// for per-receiver spatial-reuse collision evaluation.
pub const MAX_COLLIDING_SENDERS: usize = 8;

/// An IEEE 802.15.4 frame transmitted onto the virtual RF medium.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnAirFrame {
    pub id: u64,
    pub tx_start_us: u64,
    pub tx_end_us: u64,
    pub sender: NodeId,
    pub channel: u8,
    pub bytes: PsduBuf,
    pub collided: bool,
    /// Inline set of distinct same-channel overlapping interferer senders for per-receiver
    /// spatial-reuse collision evaluation.
    pub colliding_senders: [NodeId; MAX_COLLIDING_SENDERS],
    /// Number of valid entries in `colliding_senders` (`0..=MAX_COLLIDING_SENDERS`).
    pub colliding_sender_count: u8,
    /// Set if more than [`MAX_COLLIDING_SENDERS`] distinct interferers overlapped this frame
    /// (conservatively treated as collided for all receivers).
    pub collision_overflow: bool,
    pub delivered: bool,
    /// Discrete mid-frame `BCMATCH` timestamp (`tx_start_us + PHY_OVERHEAD_US + prefix_len * BYTE_AIRTIME_US`).
    pub bcmatch_us: Option<u64>,
    /// Number of header prefix bytes available at `bcmatch_us`.
    pub bcmatch_prefix_len: usize,
    /// Whether the discrete `BCMATCH` event has already fired.
    pub bcmatch_delivered: bool,
}

impl OnAirFrame {
    /// Records an overlapping same-channel `interferer` on this frame for per-receiver
    /// spatial-reuse collision evaluation.
    #[inline]
    pub(crate) fn record_collision(&mut self, interferer: NodeId) {
        self.collided = true;
        let count = self.colliding_sender_count as usize;
        if self.colliding_senders[..count].contains(&interferer) {
            return;
        }
        if count < MAX_COLLIDING_SENDERS {
            self.colliding_senders[count] = interferer;
            self.colliding_sender_count = (count + 1) as u8;
        } else {
            self.collision_overflow = true;
        }
    }
}

/// Compact L1-resident metadata entry for active on-air transmissions (40 bytes/entry).
///
/// Allows CCA, half-duplex, collision scan, and active-window pruning to avoid touching
/// `transmissions[idx]` unless an actual collision occurs.
#[derive(Clone, Copy)]
struct ActiveEntry {
    tx_start_us: u64,
    tx_end_us: u64,
    sender: NodeId,
    idx: u32,
    channel: u8,
}

/// Maximum airtime of a full-size IEEE 802.15.4 frame (`MAX_PSDU_LEN = 127` bytes).
const MAX_FRAME_AIRTIME_US: u64 = frame_airtime_us(MAX_PSDU_LEN);

/// Deterministic microsecond-accurate 2.4 GHz IEEE 802.15.4 virtual RF medium.
///
/// Models:
/// - Exact 250 kbps airtime (`192 us` PHY overhead + `32 us/byte`)
/// - Same-channel time-overlap RF collision detection (corrupts both overlapping frames)
/// - Half-duplex TX-blinds-RX (a node transmitting during `[t0, t1)` cannot receive overlapping frames)
/// - Optional bidirectional RF reachability / hidden-node mask (`block_link`, `can_hear`)
/// - Global and node-scoped CCA energy detection (`is_channel_clear`, `is_channel_clear_for`)
/// - Chronologically ordered `.pcap` generation (`build_pcap`)
pub struct VirtualRfMedium {
    now_us: u64,
    next_frame_id: u64,
    transmissions: Vec<OnAirFrame>,
    collision_events: u64,
    /// Min-heap of `(bcmatch_us, frame_id, idx)` for O(1) peek / O(k log A) pop.
    pending_bcmatch: BinaryHeap<Reverse<(u64, u64, usize)>>,
    /// Min-heap of `(tx_end_us, frame_id, idx)` for O(1) peek / O(k log A) pop.
    pending_end: BinaryHeap<Reverse<(u64, u64, usize)>>,
    /// Compact active-window entries covering all frames with `tx_end_us > window_floor_us`.
    active_window: Vec<ActiveEntry>,
    /// Monotonic floor timestamp: every frame with `tx_end_us > window_floor_us` is in `active_window`.
    window_floor_us: u64,
    /// Optional bidirectional RF link-block table for multi-hop and hidden-node topologies.
    /// Empty by default (zero overhead for star-topology scenarios).
    blocked_links: Vec<(NodeId, NodeId)>,
}

impl Default for VirtualRfMedium {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualRfMedium {
    /// Creates a new virtual RF medium starting at `t = 0 us`.
    pub fn new() -> Self {
        Self {
            now_us: 0,
            next_frame_id: 1,
            transmissions: Vec::new(),
            collision_events: 0,
            pending_bcmatch: BinaryHeap::new(),
            pending_end: BinaryHeap::new(),
            active_window: Vec::new(),
            window_floor_us: 0,
            blocked_links: Vec::new(),
        }
    }

    /// Creates a new virtual RF medium starting at `t = 0 us`, pre-allocating internal buffers
    /// for up to `cap` transmissions.
    pub fn with_capacity(cap: usize) -> Self {
        let window_cap = cap.min(64);
        Self {
            now_us: 0,
            next_frame_id: 1,
            transmissions: Vec::with_capacity(cap),
            collision_events: 0,
            pending_bcmatch: BinaryHeap::with_capacity(window_cap),
            pending_end: BinaryHeap::with_capacity(window_cap),
            active_window: Vec::with_capacity(window_cap),
            window_floor_us: 0,
            blocked_links: Vec::new(),
        }
    }

    /// Blocks direct RF propagation bidirectionally between `a` and `b`.
    ///
    /// Neither node will receive frames or sense CCA energy from the other, enabling
    /// multi-hop router-relay topologies and hidden-node collision testing.
    pub fn block_link(&mut self, a: NodeId, b: NodeId) {
        if a == b {
            return;
        }
        let already = self
            .blocked_links
            .iter()
            .any(|&(x, y)| (x == a && y == b) || (x == b && y == a));
        if !already {
            self.blocked_links.push((a, b));
        }
    }

    /// Returns `true` if any RF link has been blocked via [`Self::block_link`].
    #[inline]
    pub fn has_blocked_links(&self) -> bool {
        !self.blocked_links.is_empty()
    }

    /// Returns `true` if `receiver` is within direct RF range of `sender` (i.e. their link
    /// has not been blocked via [`Self::block_link`]).
    #[inline]
    pub fn can_hear(&self, sender: NodeId, receiver: NodeId) -> bool {
        if self.blocked_links.is_empty() {
            return true;
        }
        !self
            .blocked_links
            .iter()
            .any(|&(a, b)| (a == sender && b == receiver) || (a == receiver && b == sender))
    }

    /// Returns the current simulation clock in microseconds.
    #[inline]
    pub fn now_us(&self) -> u64 {
        self.now_us
    }

    /// Advances the simulation clock monotonically to `target_us`.
    #[inline]
    pub fn advance_to(&mut self, target_us: u64) {
        if target_us > self.now_us {
            self.now_us = target_us;
        }
    }

    /// Returns the number of RF collision events detected on the medium.
    #[inline]
    pub fn collision_count(&self) -> u64 {
        self.collision_events
    }

    /// Returns the total number of frames transmitted onto the medium.
    #[inline]
    pub fn total_frames(&self) -> usize {
        self.transmissions.len()
    }

    /// Returns a reference to all recorded on-air transmissions.
    #[inline]
    pub fn transmissions(&self) -> &[OnAirFrame] {
        &self.transmissions
    }

    /// Returns a reference to the recorded [`OnAirFrame`] at `idx`.
    #[inline]
    pub fn frame(&self, idx: usize) -> &OnAirFrame {
        &self.transmissions[idx]
    }

    /// Builds a chronologically sorted [`PcapWriter`] from all recorded transmissions,
    /// ordered by `(tx_start_us, id)`.
    pub fn build_pcap(&self) -> PcapWriter {
        let mut sorted: Vec<&OnAirFrame> = self.transmissions.iter().collect();
        sorted.sort_by_key(|f| (f.tx_start_us, f.id));
        let mut pcap = PcapWriter::with_capacity(self.transmissions.len() * 64 + 24);
        for f in sorted {
            pcap.record_frame(f.tx_start_us, &f.bytes);
        }
        pcap
    }

    fn maybe_prune_active_window(&mut self) {
        if self.active_window.len() <= 32 {
            return;
        }
        let earliest_undelivered_tx_start_us = self
            .active_window
            .iter()
            .filter_map(|entry| {
                let f = &self.transmissions[entry.idx as usize];
                (!f.delivered).then_some(entry.tx_start_us)
            })
            .min()
            .unwrap_or(u64::MAX);
        let cutoff = self
            .now_us
            .saturating_sub(MAX_FRAME_AIRTIME_US)
            .min(earliest_undelivered_tx_start_us);
        if cutoff > self.window_floor_us {
            self.active_window.retain(|entry| entry.tx_end_us > cutoff);
            self.window_floor_us = self.window_floor_us.max(cutoff);
        }
    }

    fn transmit_inner(
        &mut self,
        sender: NodeId,
        channel: u8,
        tx_start_us: u64,
        bytes: &[u8],
    ) -> usize {
        let psdu = PsduBuf::from_slice(bytes);
        let tx_end_us = tx_start_us.saturating_add(frame_airtime_us(bytes.len()));
        let mut collided = false;
        let mut colliding_senders = [NodeId::Rcp; MAX_COLLIDING_SENDERS];
        let mut colliding_sender_count: u8 = 0;
        let mut collision_overflow = false;

        let mut record_new_collision = |interferer: NodeId| {
            collided = true;
            let count = colliding_sender_count as usize;
            if colliding_senders[..count].contains(&interferer) {
                return;
            }
            if count < MAX_COLLIDING_SENDERS {
                colliding_senders[count] = interferer;
                colliding_sender_count = (count + 1) as u8;
            } else {
                collision_overflow = true;
            }
        };

        if tx_start_us >= self.window_floor_us {
            for entry in &self.active_window {
                if entry.channel == channel
                    && entry.tx_start_us < tx_end_us
                    && tx_start_us < entry.tx_end_us
                {
                    self.transmissions[entry.idx as usize].record_collision(sender);
                    record_new_collision(entry.sender);
                    self.collision_events += 1;
                }
            }
        } else {
            for existing in &mut self.transmissions {
                if existing.channel == channel
                    && existing.tx_start_us < tx_end_us
                    && tx_start_us < existing.tx_end_us
                {
                    existing.record_collision(sender);
                    record_new_collision(existing.sender);
                    self.collision_events += 1;
                }
            }
        }

        let (bcmatch_us, bcmatch_prefix_len) = if bytes.len() >= 4 {
            let body = &bytes[..bytes.len() - 2];
            match parse_header_prefix(body) {
                Ok(prefix) => {
                    let prefix_len = prefix.header_len.min(body.len());
                    let t = tx_start_us
                        .saturating_add(PHY_OVERHEAD_US)
                        .saturating_add((prefix_len as u64) * BYTE_AIRTIME_US);
                    (Some(t), prefix_len)
                }
                Err(_) => (None, 0),
            }
        } else {
            (None, 0)
        };

        let id = self.next_frame_id;
        self.next_frame_id += 1;
        let idx = self.transmissions.len();
        self.transmissions.push(OnAirFrame {
            id,
            tx_start_us,
            tx_end_us,
            sender,
            channel,
            bytes: psdu,
            collided,
            colliding_senders,
            colliding_sender_count,
            collision_overflow,
            delivered: false,
            bcmatch_us,
            bcmatch_prefix_len,
            bcmatch_delivered: false,
        });
        if let Some(t) = bcmatch_us {
            self.pending_bcmatch.push(Reverse((t, id, idx)));
        }
        self.pending_end.push(Reverse((tx_end_us, id, idx)));
        let idx_u32 = u32::try_from(idx).expect("transmissions count exceeds u32::MAX");
        self.active_window.push(ActiveEntry {
            tx_start_us,
            tx_end_us,
            sender,
            idx: idx_u32,
            channel,
        });
        self.maybe_prune_active_window();
        idx
    }

    /// Places a transmission onto the virtual RF medium starting at `tx_start_us`.
    ///
    /// If any existing transmission on the same `channel` overlaps `[tx_start_us, tx_end_us)`,
    /// BOTH transmissions are marked `collided = true` and `collision_count` is incremented.
    pub fn transmit(
        &mut self,
        sender: NodeId,
        channel: u8,
        tx_start_us: u64,
        bytes: &[u8],
    ) -> OnAirFrame {
        let idx = self.transmit_inner(sender, channel, tx_start_us, bytes);
        self.transmissions[idx]
    }

    /// Places a transmission onto the virtual RF medium starting at `tx_start_us` and
    /// returns its `tx_end_us` without cloning the stored [`OnAirFrame`].
    pub fn transmit_end_us(
        &mut self,
        sender: NodeId,
        channel: u8,
        tx_start_us: u64,
        bytes: &[u8],
    ) -> u64 {
        let idx = self.transmit_inner(sender, channel, tx_start_us, bytes);
        self.transmissions[idx].tx_end_us
    }

    /// Clear Channel Assessment (CCA): returns `false` if any node is currently transmitting
    /// on `channel` at `now_us`.
    pub fn is_channel_clear(&self, channel: u8, now_us: u64) -> bool {
        if now_us >= self.window_floor_us {
            !self.active_window.iter().any(|entry| {
                entry.channel == channel && entry.tx_start_us <= now_us && now_us < entry.tx_end_us
            })
        } else {
            !self.transmissions.iter().any(|tx| {
                tx.channel == channel && tx.tx_start_us <= now_us && now_us < tx.tx_end_us
            })
        }
    }

    /// Node-scoped Clear Channel Assessment (CCA): returns `false` if any node audible to `node`
    /// (per [`Self::can_hear`]) is currently transmitting on `channel` at `now_us`.
    ///
    /// Hidden nodes whose RF link to `node` is blocked via [`Self::block_link`] do not trip
    /// `node`'s CCA, reproducing real IEEE 802.15.4 hidden-node collisions at a mutual receiver.
    pub fn is_channel_clear_for(&self, node: NodeId, channel: u8, now_us: u64) -> bool {
        if self.blocked_links.is_empty() {
            return self.is_channel_clear(channel, now_us);
        }
        if now_us >= self.window_floor_us {
            !self.active_window.iter().any(|entry| {
                entry.channel == channel
                    && entry.tx_start_us <= now_us
                    && now_us < entry.tx_end_us
                    && self.can_hear(entry.sender, node)
            })
        } else {
            !self.transmissions.iter().any(|tx| {
                tx.channel == channel
                    && tx.tx_start_us <= now_us
                    && now_us < tx.tx_end_us
                    && self.can_hear(tx.sender, node)
            })
        }
    }

    /// Returns `true` if `node` is transmitting during any part of `[start_us, end_us)`
    /// (half-duplex TX-blinds-RX).
    pub fn is_node_transmitting(&self, node: NodeId, start_us: u64, end_us: u64) -> bool {
        if start_us >= self.window_floor_us {
            self.active_window.iter().any(|entry| {
                entry.sender == node && entry.tx_start_us < end_us && start_us < entry.tx_end_us
            })
        } else {
            self.transmissions
                .iter()
                .any(|tx| tx.sender == node && tx.tx_start_us < end_us && start_us < tx.tx_end_us)
        }
    }

    /// Returns `true` if `node` has an in-flight or scheduled transmission that has not
    /// yet completed (`tx_end_us > now_us`).
    pub fn has_pending_tx(&self, node: NodeId, now_us: u64) -> bool {
        if now_us >= self.window_floor_us {
            self.active_window
                .iter()
                .any(|entry| entry.sender == node && entry.tx_end_us > now_us)
        } else {
            self.transmissions
                .iter()
                .any(|tx| tx.sender == node && tx.tx_end_us > now_us)
        }
    }

    /// Returns `true` if `frame` overlapped a same-channel interferer that is audible to
    /// `receiver` (or if the inline interferer list overflowed).
    ///
    /// Enables per-receiver spatial reuse: when node A and node B collide at a mutual receiver C,
    /// a fourth node D that can hear A but cannot hear B still sees `has_audible_collision == false`.
    #[inline]
    pub fn has_audible_collision(&self, receiver: NodeId, frame: &OnAirFrame) -> bool {
        if !frame.collided {
            return false;
        }
        if frame.collision_overflow || self.blocked_links.is_empty() {
            return true;
        }
        let count = (frame.colliding_sender_count as usize).min(MAX_COLLIDING_SENDERS);
        if count == 0 {
            return true;
        }
        frame.colliding_senders[..count]
            .iter()
            .any(|&interferer| self.can_hear(interferer, receiver))
    }

    /// Returns `true` if `receiver` tuned to `receiver_channel` can cleanly receive `frame`
    /// without self-reception, blocked RF link, channel mismatch, audible RF collision, or
    /// half-duplex TX-blinds-RX deafness.
    pub fn can_node_receive(
        &self,
        receiver: NodeId,
        receiver_channel: u8,
        frame: &OnAirFrame,
    ) -> bool {
        if frame.sender == receiver
            || frame.channel != receiver_channel
            || !self.can_hear(frame.sender, receiver)
            || self.has_audible_collision(receiver, frame)
        {
            return false;
        }
        !self.is_node_transmitting(receiver, frame.tx_start_us, frame.tx_end_us)
    }

    /// Returns `true` if `receiver` tuned to `receiver_channel` cleanly received the header
    /// portion `[frame.tx_start_us, header_end_us)` of `frame` (independent of any later
    /// mid-payload collision occurring at or after `header_end_us`).
    pub fn can_node_receive_header(
        &self,
        receiver: NodeId,
        receiver_channel: u8,
        frame: &OnAirFrame,
        header_end_us: u64,
    ) -> bool {
        if frame.sender == receiver
            || frame.channel != receiver_channel
            || !self.can_hear(frame.sender, receiver)
        {
            return false;
        }
        if !frame.collided {
            return !self.is_node_transmitting(receiver, frame.tx_start_us, header_end_us);
        }
        if frame.tx_start_us >= self.window_floor_us {
            !self.active_window.iter().any(|entry| {
                let overlaps_header =
                    entry.tx_start_us < header_end_us && frame.tx_start_us < entry.tx_end_us;
                if !overlaps_header {
                    return false;
                }
                entry.sender == receiver
                    || (entry.channel == frame.channel
                        && (entry.idx as u64) + 1 != frame.id
                        && self.can_hear(entry.sender, receiver))
            })
        } else {
            !self.transmissions.iter().any(|other| {
                let overlaps_header =
                    other.tx_start_us < header_end_us && frame.tx_start_us < other.tx_end_us;
                if !overlaps_header {
                    return false;
                }
                other.sender == receiver
                    || (other.channel == frame.channel
                        && other.id != frame.id
                        && self.can_hear(other.sender, receiver))
            })
        }
    }

    /// Returns the earliest `bcmatch_us` among frames whose `BCMATCH` event has not yet fired.
    pub fn next_undelivered_bcmatch_us(&self) -> Option<u64> {
        if let Some(&Reverse((t, _, idx))) = self.pending_bcmatch.peek() {
            let tx = &self.transmissions[idx];
            if !tx.bcmatch_delivered && !tx.delivered {
                return Some(t);
            }
            return self
                .pending_bcmatch
                .iter()
                .filter_map(|&Reverse((t, _, i))| {
                    let f = &self.transmissions[i];
                    (!f.bcmatch_delivered && !f.delivered).then_some(t)
                })
                .min();
        }
        None
    }

    /// Pops indices of all frames whose discrete mid-frame `BCMATCH` timestamp is `<= up_to_us`
    /// into `out` (clearing `out` first), marking them `bcmatch_delivered = true`, sorted by
    /// `(bcmatch_us, id)`. Zero per-frame cloning.
    pub fn pop_due_bcmatch_indices(&mut self, up_to_us: u64, out: &mut Vec<usize>) {
        out.clear();
        while let Some(&Reverse((t, _, idx))) = self.pending_bcmatch.peek() {
            if t > up_to_us {
                break;
            }
            self.pending_bcmatch.pop();
            let tx = &mut self.transmissions[idx];
            if !tx.bcmatch_delivered && !tx.delivered {
                tx.bcmatch_delivered = true;
                out.push(idx);
            }
        }
    }

    /// Pops all frames whose discrete mid-frame `BCMATCH` timestamp is `<= up_to_us`,
    /// marking them `bcmatch_delivered = true`, sorted by `(bcmatch_us, id)`.
    pub fn pop_due_bcmatch_frames(&mut self, up_to_us: u64) -> Vec<OnAirFrame> {
        let mut idxs = Vec::new();
        self.pop_due_bcmatch_indices(up_to_us, &mut idxs);
        idxs.into_iter()
            .map(|idx| self.transmissions[idx])
            .collect()
    }

    /// Returns the earliest `tx_end_us` among undelivered frames, if any.
    pub fn next_undelivered_end_us(&self) -> Option<u64> {
        self.pending_end.peek().map(|&Reverse((t, _, _))| t)
    }

    /// Pops indices of all undelivered frames whose `tx_end_us <= up_to_us` into `out`
    /// (clearing `out` first), marking them delivered, sorted by `(tx_end_us, id)`.
    /// Zero per-frame cloning.
    pub fn pop_completed_indices(&mut self, up_to_us: u64, out: &mut Vec<usize>) {
        out.clear();
        while let Some(&Reverse((t, _, idx))) = self.pending_end.peek() {
            if t > up_to_us {
                break;
            }
            self.pending_end.pop();
            let tx = &mut self.transmissions[idx];
            if !tx.delivered {
                tx.delivered = true;
                out.push(idx);
            }
        }
        self.maybe_prune_active_window();
    }

    /// Pops all undelivered frames whose `tx_end_us <= up_to_us`, marking them delivered,
    /// sorted by `(tx_end_us, id)`.
    pub fn pop_completed_frames(&mut self, up_to_us: u64) -> Vec<OnAirFrame> {
        let mut idxs = Vec::new();
        self.pop_completed_indices(up_to_us, &mut idxs);
        idxs.into_iter()
            .map(|idx| self.transmissions[idx])
            .collect()
    }
}

/// [`multipan_rcp::RadioHal`] implementation backed by a shared [`VirtualRfMedium`].
pub struct SimRadioHal {
    medium: Rc<RefCell<VirtualRfMedium>>,
    channel: u8,
    tx_power_dbm: i8,
    last_tx_end_us: u64,
}

impl SimRadioHal {
    /// Creates a new [`SimRadioHal`] bound to `medium` on `channel`.
    pub fn new(medium: Rc<RefCell<VirtualRfMedium>>, channel: u8) -> Self {
        Self {
            medium,
            channel,
            tx_power_dbm: 0,
            last_tx_end_us: 0,
        }
    }

    /// Returns a handle to the shared [`VirtualRfMedium`].
    #[inline]
    pub fn medium(&self) -> &Rc<RefCell<VirtualRfMedium>> {
        &self.medium
    }

    /// Returns the active IEEE 802.15.4 channel.
    #[inline]
    pub fn channel(&self) -> u8 {
        self.channel
    }

    /// Returns the active TX power in dBm.
    #[inline]
    pub fn tx_power_dbm(&self) -> i8 {
        self.tx_power_dbm
    }

    /// Returns the end timestamp of the most recent RCP transmission.
    #[inline]
    pub fn last_tx_end_us(&self) -> u64 {
        self.last_tx_end_us
    }
}

impl RadioHal for SimRadioHal {
    fn now_us(&self) -> u64 {
        self.medium.borrow().now_us()
    }

    fn set_channel(&mut self, channel: u8) {
        self.channel = channel;
    }

    fn set_tx_power(&mut self, dbm: i8) {
        self.tx_power_dbm = dbm;
    }

    fn cca_clear(&mut self) -> bool {
        let m = self.medium.borrow();
        m.is_channel_clear_for(NodeId::Rcp, self.channel, m.now_us())
    }

    fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() || frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        let mut m = self.medium.borrow_mut();
        let now = m.now_us();
        let tx_end_us = now.saturating_add(frame_airtime_us(frame.len()));
        if m.is_node_transmitting(NodeId::Rcp, now, tx_end_us) {
            return Err(HalError::RadioBusy);
        }
        self.last_tx_end_us = m.transmit_end_us(NodeId::Rcp, self.channel, now, frame);
        Ok(())
    }

    fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() || frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        let mut m = self.medium.borrow_mut();
        if tx_time_us < m.now_us() {
            return Err(HalError::TxDeadlineMissed);
        }
        let tx_end_us = tx_time_us.saturating_add(frame_airtime_us(frame.len()));
        if m.is_node_transmitting(NodeId::Rcp, tx_time_us, tx_end_us) {
            return Err(HalError::RadioBusy);
        }
        self.last_tx_end_us = m.transmit_end_us(NodeId::Rcp, self.channel, tx_time_us, frame);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collision_cca_half_duplex_and_ack_timing_checks() {
        let mut m = VirtualRfMedium::new();
        // 10-byte frame -> airtime = 192 + 320 = 512 us -> [1000, 1512)
        let f1 = m.transmit(NodeId::Custom(1), 15, 1_000, &[0xAA; 10]);
        assert_eq!(f1.tx_end_us, 1_512);
        assert!(!f1.collided);
        assert!(!m.is_channel_clear(15, 1_200));
        assert!(m.is_channel_clear(15, 1_512));
        assert!(m.is_channel_clear(20, 1_200)); // different channel is clear

        // Half-duplex: Custom(1) cannot receive during [1000, 1512)
        assert!(m.is_node_transmitting(NodeId::Custom(1), 1_100, 1_300));
        assert!(!m.is_node_transmitting(NodeId::Custom(1), 1_512, 1_800));

        // Overlapping TX on same channel -> BOTH marked collided!
        let f2 = m.transmit(NodeId::Custom(2), 15, 1_200, &[0xBB; 10]);
        assert!(f2.collided);
        assert!(m.transmissions()[0].collided);
        assert_eq!(m.collision_count(), 1);
        assert!(!m.can_node_receive(NodeId::Rcp, 15, &m.transmissions()[0]));

        // Channel mismatch rejected by can_node_receive
        let f3 = m.transmit(NodeId::Custom(3), 20, 5_000, &[0xCC; 10]);
        assert!(m.can_node_receive(NodeId::Rcp, 20, &f3));
        assert!(!m.can_node_receive(NodeId::Rcp, 15, &f3));

        // has_pending_tx tracks in-flight / scheduled TXs
        assert!(m.has_pending_tx(NodeId::Custom(3), 4_000));
        assert!(m.has_pending_tx(NodeId::Custom(3), 5_511));
        assert!(!m.has_pending_tx(NodeId::Custom(3), 5_512));

        // Strict 192 +/- 16 us ACK turnaround enforcement
        assert_eq!(verify_ack_timing(10_000, 10_192), Ok(0));
        assert_eq!(verify_ack_timing(10_000, 10_176), Ok(-16));
        assert_eq!(verify_ack_timing(10_000, 10_208), Ok(16));
        let early_err = verify_ack_timing(10_000, 10_175).unwrap_err();
        let late_err = verify_ack_timing(10_000, 10_209).unwrap_err();
        let err_obj: &dyn std::error::Error = &early_err;
        assert!(err_obj.to_string().contains("-17"));
        assert!(late_err.to_string().contains("+17"));
    }

    #[test]
    fn active_window_pruning_and_historical_query_fallback() {
        let mut m = VirtualRfMedium::new();
        let mut t = 1_000u64;
        for i in 0..80u32 {
            m.advance_to(t);
            let end = m.transmit_end_us(NodeId::Custom(i % 4), 15, t, &[0xAA; 10]);
            assert_eq!(end, t + 512);
            m.advance_to(end);
            let popped = m.pop_completed_frames(end);
            assert_eq!(popped.len(), 1);
            assert_eq!(popped[0].tx_end_us, end);
            t = end + 1_000;
        }

        // Pruning must have advanced window_floor_us and kept active_window small.
        assert!(m.window_floor_us > 10_000);
        assert!(m.active_window.len() <= 32);

        // Historical query before window_floor_us must still see frame #0 at [1000, 1512)!
        assert!(!m.is_channel_clear(15, 1_200));
        assert!(m.is_node_transmitting(NodeId::Custom(0), 1_100, 1_300));
        assert!(m.has_pending_tx(NodeId::Custom(0), 1_200));

        // Historical out-of-order transmission overlapping frame #0 still detects collision.
        let late = m.transmit(NodeId::Custom(99), 15, 1_100, &[0xBB; 10]);
        assert!(late.collided);
        assert!(m.transmissions()[0].collided);
        assert_eq!(m.collision_count(), 1);
    }

    #[test]
    fn psdu_buf_active_entry_layout_and_can_node_receive_header_paths() {
        assert_eq!(std::mem::size_of::<ActiveEntry>(), 40);

        let a = PsduBuf::from_slice(&[1, 2, 3]);
        let b: PsduBuf = (&[1u8, 2, 3][..]).into();
        let c = PsduBuf::from_slice(&[1, 2, 3, 4]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(&*a, &[1, 2, 3]);
        assert_eq!(a.as_ref(), &[1, 2, 3]);

        // Uncollided fast path: clean reception vs half-duplex TX-blinds-RX.
        let mut m = VirtualRfMedium::with_capacity(16);
        let f1 = m.transmit(NodeId::Custom(1), 15, 1_000, &[0xAA; 20]); // [1000, 1832)
        assert!(!f1.collided);
        assert!(m.can_node_receive_header(NodeId::Rcp, 15, &f1, 1_300));
        // RCP transmits on another channel during header -> half-duplex deafens RCP!
        let _rcp_tx = m.transmit(NodeId::Rcp, 20, 1_100, &[0xCC; 5]);
        assert!(!m.can_node_receive_header(NodeId::Rcp, 15, &f1, 1_300));
        // Another node not transmitting still receives the uncollided header cleanly.
        assert!(m.can_node_receive_header(NodeId::Custom(2), 15, &f1, 1_300));

        // Collided fused path: mid-payload collision (after header_end_us) still permits header RX,
        // while header-overlapping collision rejects header RX.
        let mut m2 = VirtualRfMedium::with_capacity(16);
        let _f_main = m2.transmit(NodeId::Custom(1), 15, 5_000, &[0xAA; 20]); // [5000, 5832)
        let _f_late_coll = m2.transmit(NodeId::Custom(2), 15, 5_500, &[0xBB; 10]); // collides at 5500
        let f_main_after = m2.transmissions()[0];
        assert!(f_main_after.collided);
        // Header [5000, 5350) ended before collision at 5500 -> header cleanly received!
        assert!(m2.can_node_receive_header(NodeId::Rcp, 15, &f_main_after, 5_350));
        // Header [5000, 5600) overlaps collision at 5500 -> header corrupted!
        assert!(!m2.can_node_receive_header(NodeId::Rcp, 15, &f_main_after, 5_600));
    }

    #[test]
    fn blocked_links_reachability_and_hidden_node_cca() {
        let mut m = VirtualRfMedium::new();
        let node_a = NodeId::Custom(10);
        let node_b = NodeId::Custom(20);
        let router = NodeId::ZigbeeBulb(0x1001);

        // By default, all links are open (star topology).
        assert!(m.can_hear(node_a, node_b));
        assert!(m.can_hear(node_a, NodeId::Rcp));

        // Block A <-> B (bidirectional, deduplicated).
        m.block_link(node_a, node_b);
        m.block_link(node_b, node_a);
        assert_eq!(m.blocked_links.len(), 1);
        assert!(!m.can_hear(node_a, node_b));
        assert!(!m.can_hear(node_b, node_a));
        assert!(m.can_hear(node_a, NodeId::Rcp));
        assert!(m.can_hear(node_b, NodeId::Rcp));
        assert!(m.can_hear(node_a, router));

        // A transmits [1000, 1512): RCP and router hear A, B does NOT.
        let fa = m.transmit(node_a, 15, 1_000, &[0xAA; 10]);
        assert!(m.can_node_receive(NodeId::Rcp, 15, &fa));
        assert!(m.can_node_receive(router, 15, &fa));
        assert!(!m.can_node_receive(node_b, 15, &fa));
        assert!(!m.can_node_receive_header(node_b, 15, &fa, 1_250));
        assert!(m.can_node_receive_header(NodeId::Rcp, 15, &fa, 1_250));

        // CCA at t = 1200: global and RCP CCA are busy, but hidden node B sees CCA CLEAR!
        assert!(!m.is_channel_clear(15, 1_200));
        assert!(!m.is_channel_clear_for(NodeId::Rcp, 15, 1_200));
        assert!(m.is_channel_clear_for(node_b, 15, 1_200));

        // B transmits because its CCA was clear -> real hidden-node collision at mutual RCP!
        let fb = m.transmit(node_b, 15, 1_200, &[0xBB; 10]);
        assert!(fb.collided);
        assert!(m.transmissions()[0].collided);
        assert_eq!(m.collision_count(), 1);
        assert!(!m.can_node_receive(NodeId::Rcp, 15, &m.transmissions()[0]));
        assert!(!m.can_node_receive(NodeId::Rcp, 15, &fb));
    }

    #[test]
    fn spatial_reuse_per_receiver_collision_evaluation() {
        let mut m = VirtualRfMedium::new();
        let node_a = NodeId::Custom(100);
        let node_b = NodeId::Custom(200);
        let node_c = NodeId::Rcp;
        let node_d = NodeId::Custom(400);

        // Topology:
        // - C can hear both A and B (collision zone).
        // - D can hear A, CANNOT hear B (spatial reuse).
        // - A and B cannot hear each other (hidden nodes).
        m.block_link(node_a, node_b);
        m.block_link(node_b, node_d);

        // A transmits [1000, 1512) and B transmits overlapping [1200, 1712) on channel 15.
        let _ = m.transmit(node_a, 15, 1_000, &[0xAA; 10]);
        let _ = m.transmit(node_b, 15, 1_200, &[0xBB; 10]);
        let frame_a = m.transmissions()[0];
        let frame_b = m.transmissions()[1];

        assert!(frame_a.collided && frame_b.collided);
        assert_eq!(frame_a.colliding_sender_count, 1);
        assert_eq!(frame_a.colliding_senders[0], node_b);
        assert_eq!(frame_b.colliding_sender_count, 1);
        assert_eq!(frame_b.colliding_senders[0], node_a);

        // Mutual receiver C hears both A and B -> both frames collide at C!
        assert!(m.has_audible_collision(node_c, &frame_a));
        assert!(m.has_audible_collision(node_c, &frame_b));
        assert!(!m.can_node_receive(node_c, 15, &frame_a));
        assert!(!m.can_node_receive(node_c, 15, &frame_b));
        assert!(!m.can_node_receive_header(node_c, 15, &frame_a, 1_300));

        // Node D hears A, does NOT hear B -> D receives A cleanly despite B colliding with A at C!
        assert!(!m.has_audible_collision(node_d, &frame_a));
        assert!(m.can_node_receive(node_d, 15, &frame_a));
        assert!(m.can_node_receive_header(node_d, 15, &frame_a, 1_300));
        // D cannot hear B at all.
        assert!(!m.can_node_receive(node_d, 15, &frame_b));

        // If a third node E (audible to D) also collides with A, D must now see a collision!
        let node_e = NodeId::Custom(500);
        let _ = m.transmit(node_e, 15, 1_250, &[0xEE; 10]);
        let frame_a_after = m.transmissions()[0];
        assert_eq!(frame_a_after.colliding_sender_count, 2);
        assert!(m.has_audible_collision(node_d, &frame_a_after));
        assert!(!m.can_node_receive(node_d, 15, &frame_a_after));
    }
}
