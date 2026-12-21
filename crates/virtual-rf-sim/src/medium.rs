// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic microsecond-accurate 2.4 GHz 250 kbps IEEE 802.15.4 virtual RF medium
//! (`VirtualRfMedium`) and [`SimRadioHal`] implementing [`multipan_rcp::RadioHal`].

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::rc::Rc;

use ieee802154_core::frame::{parse_header_prefix, MAX_PSDU_LEN};
use multipan_rcp::{CsmaParams, HalError, RadioHal, A_TURNAROUND_TIME_US};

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

/// Maximum number of distinct overlapping interferer [`NodeId`]s tracked per collided frame
/// for per-receiver spatial-reuse collision evaluation when RF links are blocked.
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
    pub delivered: bool,
    /// Discrete mid-frame `BCMATCH` timestamp (`tx_start_us + PHY_OVERHEAD_US + prefix_len * BYTE_AIRTIME_US`).
    pub bcmatch_us: Option<u64>,
    /// Number of header prefix bytes available at `bcmatch_us`.
    pub bcmatch_prefix_len: usize,
    /// Whether the discrete `BCMATCH` event has already fired.
    pub bcmatch_delivered: bool,
}

/// Sparse per-frame interferer record, allocated only when RF links are blocked
/// (`!blocked_links.is_empty()`) and a frame experiences a same-channel collision.
#[derive(Clone, Copy, Debug)]
struct CollisionRecord {
    frame_id: u64,
    senders: [NodeId; MAX_COLLIDING_SENDERS],
    count: u8,
    overflow: bool,
}

impl CollisionRecord {
    #[inline]
    fn new(frame_id: u64, first_interferer: NodeId) -> Self {
        let mut senders = [NodeId::Rcp; MAX_COLLIDING_SENDERS];
        senders[0] = first_interferer;
        Self {
            frame_id,
            senders,
            count: 1,
            overflow: false,
        }
    }

    #[inline]
    fn record(&mut self, interferer: NodeId) {
        let count = self.count as usize;
        if self.senders[..count].contains(&interferer) {
            return;
        }
        if count < MAX_COLLIDING_SENDERS {
            self.senders[count] = interferer;
            self.count = (count + 1) as u8;
        } else {
            self.overflow = true;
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

/// First IEEE 802.15.4 2.4 GHz channel number.
const CH_MIN: u8 = 11;
/// Number of IEEE 802.15.4 2.4 GHz channels (`11..=26`).
const CH_COUNT: usize = 16;

/// Maps a [`NodeId`] to a conservative `[0..32)` slot for O(1) `sender_max_end_us` fast-path
/// rejection in `is_node_transmitting` / `has_pending_tx`.
///
/// Disjoint per variant so `Rcp`, `ZigbeeBulb`, `ThreadNode`, `SleepyDevice`, and `Custom`
/// never alias each other; same-variant aliasing is conservatively sound (falls back to scan).
#[inline]
const fn sender_slot(node: NodeId) -> usize {
    match node {
        NodeId::Rcp => 0,
        NodeId::ZigbeeBulb(a) => 1 + ((a as usize) & 7),
        NodeId::ThreadNode(a) => 9 + ((a as usize) & 3),
        NodeId::SleepyDevice(a) => 13 + ((a as usize) & 1),
        NodeId::Custom(a) => 16 + ((a as usize) & 15),
    }
}

#[inline]
const fn channel_slot(channel: u8) -> Option<usize> {
    if channel >= CH_MIN && (channel - CH_MIN) < CH_COUNT as u8 {
        Some((channel - CH_MIN) as usize)
    } else {
        None
    }
}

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
    /// Min-heap of `(bcmatch_us, idx)` for O(1) peek / O(k log A) pop (`id == idx + 1`).
    pending_bcmatch: BinaryHeap<Reverse<(u64, u32)>>,
    /// Min-heap of `(tx_end_us, idx)` for O(1) peek / O(k log A) pop (`id == idx + 1`).
    pending_end: BinaryHeap<Reverse<(u64, u32)>>,
    /// Compact active-window entries covering all frames with `tx_end_us > window_floor_us`.
    active_window: Vec<ActiveEntry>,
    /// Monotonic floor timestamp: every frame with `tx_end_us > window_floor_us` is in `active_window`.
    window_floor_us: u64,
    /// Optional bidirectional RF link-block table for multi-hop and hidden-node topologies.
    /// Empty by default (zero overhead for star-topology scenarios).
    blocked_links: Vec<(NodeId, NodeId)>,
    /// Optional directional `(sender, receiver)` RF link-block table for asymmetric TX-power
    /// topologies (`sender` cannot be heard by `receiver`, while `receiver -> sender` may still work).
    blocked_oneway_links: Vec<(NodeId, NodeId)>,
    /// Sparse per-frame interferer records sorted by `frame_id`, populated ONLY when
    /// `!blocked_links.is_empty()` and a same-channel collision occurs.
    collision_records: Vec<CollisionRecord>,
    /// Per-channel (`11..=26`) maximum `tx_end_us` seen so far for O(1) CCA and collision-free
    /// fast-path skips.
    channel_max_end_us: [u64; CH_COUNT],
    /// Conservative per-sender-slot maximum `tx_end_us` seen so far for O(1) half-duplex and
    /// `has_pending_tx` fast-path skips.
    sender_max_end_us: [u64; 32],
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
            blocked_oneway_links: Vec::new(),
            collision_records: Vec::new(),
            channel_max_end_us: [0; CH_COUNT],
            sender_max_end_us: [0; 32],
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
            blocked_oneway_links: Vec::new(),
            collision_records: Vec::new(),
            channel_max_end_us: [0; CH_COUNT],
            sender_max_end_us: [0; 32],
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
            let was_empty = !self.has_blocked_links();
            self.blocked_links.push((a, b));
            if was_empty && self.collision_events > 0 {
                self.backfill_collision_records();
            }
        }
    }

    /// Blocks direct RF propagation directionally from `sender` to `receiver` only.
    ///
    /// `receiver` will not receive frames or sense CCA energy from `sender`, while
    /// `sender` can still hear `receiver` unless the reverse direction is also blocked.
    /// Models asymmetric TX-power links (e.g., high-power RCP reaching a weak end-node
    /// whose replies cannot reach back directly).
    pub fn block_link_oneway(&mut self, sender: NodeId, receiver: NodeId) {
        if sender == receiver {
            return;
        }
        let already = self
            .blocked_oneway_links
            .iter()
            .any(|&(s, r)| s == sender && r == receiver);
        if !already {
            let was_empty = !self.has_blocked_links();
            self.blocked_oneway_links.push((sender, receiver));
            if was_empty && self.collision_events > 0 {
                self.backfill_collision_records();
            }
        }
    }

    /// Returns `true` if any RF link has been blocked via [`Self::block_link`] or
    /// [`Self::block_link_oneway`].
    #[inline]
    pub fn has_blocked_links(&self) -> bool {
        !self.blocked_links.is_empty() || !self.blocked_oneway_links.is_empty()
    }

    /// Returns `true` if `receiver` is within direct RF range of `sender` (i.e. their link
    /// has not been blocked via [`Self::block_link`] or [`Self::block_link_oneway`]).
    #[inline]
    pub fn can_hear(&self, sender: NodeId, receiver: NodeId) -> bool {
        if !self.has_blocked_links() {
            return true;
        }
        !self
            .blocked_links
            .iter()
            .any(|&(a, b)| (a == sender && b == receiver) || (a == receiver && b == sender))
            && !self
                .blocked_oneway_links
                .iter()
                .any(|&(s, r)| s == sender && r == receiver)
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

    #[inline]
    fn maybe_prune_active_window(&mut self) {
        if self.active_window.len() <= 10 {
            return;
        }
        self.prune_active_window_slow();
    }

    #[cold]
    fn prune_active_window_slow(&mut self) {
        // Every undelivered frame has `tx_end_us >= min_undelivered_end` and duration
        // `<= MAX_FRAME_AIRTIME_US`, so `tx_start_us >= min_undelivered_end - MAX_FRAME_AIRTIME_US`.
        let min_undelivered_end = self
            .pending_end
            .peek()
            .map_or(u64::MAX, |&Reverse((t, _))| t);
        let cutoff = self
            .now_us
            .min(min_undelivered_end)
            .saturating_sub(MAX_FRAME_AIRTIME_US);
        if cutoff > self.window_floor_us {
            self.active_window.retain(|entry| entry.tx_end_us > cutoff);
            self.window_floor_us = cutoff;
        }
    }

    #[cold]
    fn backfill_collision_records(&mut self) {
        debug_assert!(self.collision_records.is_empty());
        let collided_indices: Vec<usize> = self
            .transmissions
            .iter()
            .enumerate()
            .filter_map(|(i, f)| f.collided.then_some(i))
            .collect();
        self.collision_records.reserve(collided_indices.len());
        for &i in &collided_indices {
            let fi = &self.transmissions[i];
            let mut rec: Option<CollisionRecord> = None;
            for &j in &collided_indices {
                if i == j {
                    continue;
                }
                let fj = &self.transmissions[j];
                if fi.channel == fj.channel
                    && fi.tx_start_us < fj.tx_end_us
                    && fj.tx_start_us < fi.tx_end_us
                {
                    match &mut rec {
                        Some(r) => r.record(fj.sender),
                        None => rec = Some(CollisionRecord::new(fi.id, fj.sender)),
                    }
                }
            }
            if let Some(r) = rec {
                self.collision_records.push(r);
            }
        }
    }

    #[cold]
    fn record_collision_interferer(
        collision_records: &mut Vec<CollisionRecord>,
        frame_id: u64,
        interferer: NodeId,
    ) {
        match collision_records.binary_search_by_key(&frame_id, |r| r.frame_id) {
            Ok(pos) => collision_records[pos].record(interferer),
            Err(pos) => collision_records.insert(pos, CollisionRecord::new(frame_id, interferer)),
        }
    }

    /// Returns the distinct same-channel interferer senders recorded for `frame_id` when
    /// RF link blocking is active (empty if uncollided or if no links were blocked).
    pub fn colliding_senders(&self, frame_id: u64) -> &[NodeId] {
        match self
            .collision_records
            .binary_search_by_key(&frame_id, |r| r.frame_id)
        {
            Ok(pos) => {
                let rec = &self.collision_records[pos];
                &rec.senders[..(rec.count as usize).min(MAX_COLLIDING_SENDERS)]
            }
            Err(_) => &[],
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
        let id = self.next_frame_id;
        self.next_frame_id += 1;
        let idx = self.transmissions.len();
        let idx_u32 = u32::try_from(idx).expect("transmissions count exceeds u32::MAX");
        let mut collided = false;
        let ch_slot = channel_slot(channel);
        let may_collide = match ch_slot {
            Some(slot) => tx_start_us < self.channel_max_end_us[slot],
            None => true,
        };

        if may_collide {
            if !self.has_blocked_links() {
                if tx_start_us >= self.window_floor_us {
                    for entry in &self.active_window {
                        if tx_start_us < entry.tx_end_us
                            && entry.channel == channel
                            && entry.tx_start_us < tx_end_us
                        {
                            self.transmissions[entry.idx as usize].collided = true;
                            collided = true;
                            self.collision_events += 1;
                        }
                    }
                } else {
                    for existing in &mut self.transmissions {
                        if tx_start_us < existing.tx_end_us
                            && existing.channel == channel
                            && existing.tx_start_us < tx_end_us
                        {
                            existing.collided = true;
                            collided = true;
                            self.collision_events += 1;
                        }
                    }
                }
            } else if tx_start_us >= self.window_floor_us {
                let mut new_rec: Option<CollisionRecord> = None;
                for entry in &self.active_window {
                    if tx_start_us < entry.tx_end_us
                        && entry.channel == channel
                        && entry.tx_start_us < tx_end_us
                    {
                        self.transmissions[entry.idx as usize].collided = true;
                        collided = true;
                        self.collision_events += 1;
                        match &mut new_rec {
                            Some(rec) => rec.record(entry.sender),
                            None => new_rec = Some(CollisionRecord::new(id, entry.sender)),
                        }
                        let existing_id = self.transmissions[entry.idx as usize].id;
                        Self::record_collision_interferer(
                            &mut self.collision_records,
                            existing_id,
                            sender,
                        );
                    }
                }
                if let Some(rec) = new_rec {
                    self.collision_records.push(rec);
                }
            } else {
                let mut new_rec: Option<CollisionRecord> = None;
                for existing in &mut self.transmissions {
                    if tx_start_us < existing.tx_end_us
                        && existing.channel == channel
                        && existing.tx_start_us < tx_end_us
                    {
                        existing.collided = true;
                        collided = true;
                        self.collision_events += 1;
                        match &mut new_rec {
                            Some(rec) => rec.record(existing.sender),
                            None => new_rec = Some(CollisionRecord::new(id, existing.sender)),
                        }
                        Self::record_collision_interferer(
                            &mut self.collision_records,
                            existing.id,
                            sender,
                        );
                    }
                }
                if let Some(rec) = new_rec {
                    self.collision_records.push(rec);
                }
            }
        }

        if let Some(slot) = ch_slot {
            if tx_end_us > self.channel_max_end_us[slot] {
                self.channel_max_end_us[slot] = tx_end_us;
            }
        }
        let s_slot = sender_slot(sender);
        if tx_end_us > self.sender_max_end_us[s_slot] {
            self.sender_max_end_us[s_slot] = tx_end_us;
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

        self.transmissions.push(OnAirFrame {
            id,
            tx_start_us,
            tx_end_us,
            sender,
            channel,
            bytes: psdu,
            collided,
            delivered: false,
            bcmatch_us,
            bcmatch_prefix_len,
            bcmatch_delivered: false,
        });
        if let Some(t) = bcmatch_us {
            self.pending_bcmatch.push(Reverse((t, idx_u32)));
        }
        self.pending_end.push(Reverse((tx_end_us, idx_u32)));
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
    #[inline]
    pub fn is_channel_clear(&self, channel: u8, now_us: u64) -> bool {
        if let Some(slot) = channel_slot(channel) {
            if now_us >= self.channel_max_end_us[slot] {
                return true;
            }
        }
        if now_us >= self.window_floor_us {
            !self.active_window.iter().any(|entry| {
                now_us < entry.tx_end_us && entry.channel == channel && entry.tx_start_us <= now_us
            })
        } else {
            !self.transmissions.iter().any(|tx| {
                now_us < tx.tx_end_us && tx.channel == channel && tx.tx_start_us <= now_us
            })
        }
    }

    /// Node-scoped Clear Channel Assessment (CCA): returns `false` if any node audible to `node`
    /// (per [`Self::can_hear`]) is currently transmitting on `channel` at `now_us`.
    ///
    /// Hidden nodes whose RF link to `node` is blocked via [`Self::block_link`] do not trip
    /// `node`'s CCA, reproducing real IEEE 802.15.4 hidden-node collisions at a mutual receiver.
    #[inline]
    pub fn is_channel_clear_for(&self, node: NodeId, channel: u8, now_us: u64) -> bool {
        if !self.has_blocked_links() {
            return self.is_channel_clear(channel, now_us);
        }
        if let Some(slot) = channel_slot(channel) {
            if now_us >= self.channel_max_end_us[slot] {
                return true;
            }
        }
        if now_us >= self.window_floor_us {
            !self.active_window.iter().any(|entry| {
                now_us < entry.tx_end_us
                    && entry.channel == channel
                    && entry.tx_start_us <= now_us
                    && self.can_hear(entry.sender, node)
            })
        } else {
            !self.transmissions.iter().any(|tx| {
                now_us < tx.tx_end_us
                    && tx.channel == channel
                    && tx.tx_start_us <= now_us
                    && self.can_hear(tx.sender, node)
            })
        }
    }

    /// Returns `true` if `node` is transmitting during any part of `[start_us, end_us)`
    /// (half-duplex TX-blinds-RX).
    #[inline]
    pub fn is_node_transmitting(&self, node: NodeId, start_us: u64, end_us: u64) -> bool {
        if start_us >= self.sender_max_end_us[sender_slot(node)] {
            return false;
        }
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
    #[inline]
    pub fn has_pending_tx(&self, node: NodeId, now_us: u64) -> bool {
        if now_us >= self.sender_max_end_us[sender_slot(node)] {
            return false;
        }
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
    /// `receiver` (or if the interferer list overflowed).
    ///
    /// Enables per-receiver spatial reuse: when node A and node B collide at a mutual receiver C,
    /// a fourth node D that can hear A but cannot hear B still sees `has_audible_collision == false`.
    #[inline]
    pub fn has_audible_collision(&self, receiver: NodeId, frame: &OnAirFrame) -> bool {
        if !frame.collided {
            return false;
        }
        if !self.has_blocked_links() {
            return true;
        }
        self.has_audible_collision_blocked(receiver, frame.id)
    }

    #[cold]
    fn has_audible_collision_blocked(&self, receiver: NodeId, frame_id: u64) -> bool {
        let Ok(pos) = self
            .collision_records
            .binary_search_by_key(&frame_id, |r| r.frame_id)
        else {
            return true;
        };
        let rec = &self.collision_records[pos];
        if rec.overflow || rec.count == 0 {
            return true;
        }
        let count = (rec.count as usize).min(MAX_COLLIDING_SENDERS);
        rec.senders[..count]
            .iter()
            .any(|&interferer| self.can_hear(interferer, receiver))
    }

    /// Returns `true` if `receiver` tuned to `receiver_channel` can cleanly receive `frame`
    /// without self-reception, blocked RF link, channel mismatch, audible RF collision, or
    /// half-duplex TX-blinds-RX deafness.
    #[inline]
    pub fn can_node_receive(
        &self,
        receiver: NodeId,
        receiver_channel: u8,
        frame: &OnAirFrame,
    ) -> bool {
        if frame.channel != receiver_channel
            || frame.sender == receiver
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
    #[inline]
    pub fn can_node_receive_header(
        &self,
        receiver: NodeId,
        receiver_channel: u8,
        frame: &OnAirFrame,
        header_end_us: u64,
    ) -> bool {
        if frame.channel != receiver_channel
            || frame.sender == receiver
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
    #[inline]
    pub fn next_undelivered_bcmatch_us(&self) -> Option<u64> {
        if let Some(&Reverse((t, idx))) = self.pending_bcmatch.peek() {
            let tx = &self.transmissions[idx as usize];
            if !tx.bcmatch_delivered && !tx.delivered {
                return Some(t);
            }
            return self
                .pending_bcmatch
                .iter()
                .filter_map(|&Reverse((t, i))| {
                    let f = &self.transmissions[i as usize];
                    (!f.bcmatch_delivered && !f.delivered).then_some(t)
                })
                .min();
        }
        None
    }

    /// Pops indices of all frames whose discrete mid-frame `BCMATCH` timestamp is `<= up_to_us`
    /// into `out` (clearing `out` first), marking them `bcmatch_delivered = true`, sorted by
    /// `(bcmatch_us, id)`. Zero per-frame cloning.
    #[inline]
    pub fn pop_due_bcmatch_indices(&mut self, up_to_us: u64, out: &mut Vec<usize>) {
        out.clear();
        while let Some(&Reverse((t, idx))) = self.pending_bcmatch.peek() {
            if t > up_to_us {
                break;
            }
            self.pending_bcmatch.pop();
            let idx = idx as usize;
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
    #[inline]
    pub fn next_undelivered_end_us(&self) -> Option<u64> {
        self.pending_end.peek().map(|&Reverse((t, _))| t)
    }

    /// Pops indices of all undelivered frames whose `tx_end_us <= up_to_us` into `out`
    /// (clearing `out` first), marking them delivered, sorted by `(tx_end_us, id)`.
    /// Zero per-frame cloning.
    #[inline]
    pub fn pop_completed_indices(&mut self, up_to_us: u64, out: &mut Vec<usize>) {
        out.clear();
        while let Some(&Reverse((t, idx))) = self.pending_end.peek() {
            if t > up_to_us {
                break;
            }
            self.pending_end.pop();
            let idx = idx as usize;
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

/// Configuration toggles modeling Silicon Labs EFR32MG24 RAIL firmware behavior across
/// v3.4 / v3.5 / v3.6 fixes for mutation-proof simulation testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RailBugConfig {
    /// When `true` (v3.6 fix), unscheduled host TX (`tx_time_us == None`) defers with
    /// `HalError::RadioBusy` while an incoming on-air frame is actively being received
    /// (`g_rx_in_progress`), and paused CSMA backoff waits while RX is in progress.
    /// When `false` (v3.4 bug), host TX starts during active RX, aborting the in-progress
    /// RX frame and forcing CSMA against the active on-air frame.
    pub defer_tx_during_rx: bool,
    /// When `true` (v3.6 fix), a scheduled 192 us Enh-Ack / Imm-Ack (`transmit_at`) preempts
    /// a paused CSMA-backoff host TX (latching `Some(Err(HalError::RadioBusy))` in
    /// `poll_tx_complete()` so `MultipanRcp` cleanly requeues the host TX).
    /// When `false` (v3.5 bug), `transmit_at` returns `Err(HalError::RadioBusy)` and drops
    /// the 192 us ACK.
    pub preempt_paused_csma_for_ack: bool,
    /// Host TX watchdog timeout in microseconds (default `65_000` us, matching
    /// `RAIL_HAL_HOST_TX_WATCHDOG_US` on EFR32MG24 hardware).
    pub host_tx_watchdog_us: u64,
}

impl RailBugConfig {
    /// Healthy v3.6 EFR32MG24 RAIL configuration with all ZBT-2 fixes enabled.
    pub const FIXED_V3_6: Self = Self {
        defer_tx_during_rx: true,
        preempt_paused_csma_for_ack: true,
        host_tx_watchdog_us: 65_000,
    };
}

impl Default for RailBugConfig {
    fn default() -> Self {
        Self::FIXED_V3_6
    }
}

/// Telemetry counters exposed by [`AsyncSimRadioHal`] for diagnostics and mutation tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AsyncHalStats {
    pub tx_deferred_during_rx: u64,
    pub rx_aborted_by_tx: u64,
    pub csma_preempted_for_ack: u64,
    pub ack_dropped_by_csma: u64,
    pub cca_failures: u64,
    pub watchdog_aborts: u64,
}

#[derive(Clone, Debug)]
enum AsyncTxState {
    Idle,
    CsmaBackoff {
        frame: PsduBuf,
        csma: CsmaParams,
        attempt: u8,
        next_cca_us: u64,
        deadline_us: u64,
    },
    Transmitting {
        tx_end_us: u64,
    },
}

/// Asynchronous hardware-CSMA [`multipan_rcp::RadioHal`] implementation (`ASYNC_TX = true`,
/// `HW_CSMA_BACKOFF = true`) backed by [`VirtualRfMedium`].
///
/// Models real EFR32MG24 RAIL asynchronous DMA TX behavior:
/// - Deterministic IEEE 802.15.4 CSMA-CA backoff (`320..=2240 us` per attempt)
/// - `g_rx_in_progress` deferral (controlled by [`RailBugConfig::defer_tx_during_rx`])
/// - 192 us Enh-Ack / Imm-Ack preemption of paused CSMA host TX
///   (controlled by [`RailBugConfig::preempt_paused_csma_for_ack`])
/// - `host_tx_watchdog_us` safety timeout (`65 ms` default)
/// - Non-blocking completion reporting via [`RadioHal::poll_tx_complete`]
pub struct AsyncSimRadioHal {
    medium: Rc<RefCell<VirtualRfMedium>>,
    channel: u8,
    tx_power_dbm: i8,
    last_tx_end_us: u64,
    config: RailBugConfig,
    prng_state: u64,
    rx_in_progress: bool,
    rx_aborted_by_tx: bool,
    tx_state: AsyncTxState,
    pending_completion: Option<Result<(), HalError>>,
    stats: AsyncHalStats,
}

impl AsyncSimRadioHal {
    /// Creates a new [`AsyncSimRadioHal`] bound to `medium` on `channel` with `config`.
    pub fn new(medium: Rc<RefCell<VirtualRfMedium>>, channel: u8, config: RailBugConfig) -> Self {
        Self {
            medium,
            channel,
            tx_power_dbm: 0,
            last_tx_end_us: 0,
            config,
            prng_state: 0x9E37_79B9_7F4A_7C15,
            rx_in_progress: false,
            rx_aborted_by_tx: false,
            tx_state: AsyncTxState::Idle,
            pending_completion: None,
            stats: AsyncHalStats::default(),
        }
    }

    /// Returns a handle to the shared [`VirtualRfMedium`].
    #[inline]
    pub fn medium(&self) -> &Rc<RefCell<VirtualRfMedium>> {
        &self.medium
    }

    /// Returns the active [`RailBugConfig`].
    #[inline]
    pub fn config(&self) -> RailBugConfig {
        self.config
    }

    /// Returns diagnostic counters recorded by this HAL.
    #[inline]
    pub fn stats(&self) -> AsyncHalStats {
        self.stats
    }

    /// Returns `true` if the radio is currently receiving an on-air frame (`g_rx_in_progress`).
    #[inline]
    pub fn is_rx_in_progress(&self) -> bool {
        self.rx_in_progress
    }

    /// Returns `true` and clears the latch if a host TX aborted the current in-progress RX
    /// frame (occurs only when `config.defer_tx_during_rx == false`).
    #[inline]
    pub fn take_rx_aborted_by_tx(&mut self) -> bool {
        let v = self.rx_aborted_by_tx;
        self.rx_aborted_by_tx = false;
        v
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

    /// Returns the next discrete-event wake-up timestamp (in us) for pending async CSMA/TX work.
    pub fn next_event_us(&self) -> Option<u64> {
        if self.pending_completion.is_some() {
            return Some(self.medium.borrow().now_us());
        }
        match self.tx_state {
            AsyncTxState::Idle => None,
            AsyncTxState::CsmaBackoff {
                next_cca_us,
                deadline_us,
                ..
            } => Some(next_cca_us.min(deadline_us)),
            AsyncTxState::Transmitting { tx_end_us } => Some(tx_end_us),
        }
    }

    /// Deterministic xorshift64 backoff in `320..=2240 us` (`1..=7` IEEE 802.15.4 backoff slots).
    #[inline]
    fn sample_backoff_us(&mut self) -> u64 {
        let mut x = self.prng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng_state = x;
        let slots = (x % 7) + 1;
        slots * 320
    }
}

impl RadioHal for AsyncSimRadioHal {
    const ASYNC_TX: bool = true;
    const HW_CSMA_BACKOFF: bool = true;

    fn now_us(&self) -> u64 {
        self.medium.borrow().now_us()
    }

    fn set_channel(&mut self, channel: u8) {
        self.channel = channel;
    }

    fn set_tx_power(&mut self, dbm: i8) {
        self.tx_power_dbm = dbm;
    }

    fn abort_tx(&mut self) {
        self.tx_state = AsyncTxState::Idle;
        self.pending_completion = None;
    }

    fn cca_clear(&mut self) -> bool {
        let m = self.medium.borrow();
        m.is_channel_clear_for(NodeId::Rcp, self.channel, m.now_us())
    }

    fn on_rx_frame_start(&mut self) {
        self.rx_in_progress = true;
        self.rx_aborted_by_tx = false;
    }

    fn on_rx_frame_end(&mut self) {
        self.rx_in_progress = false;
    }

    fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.transmit_with_cca(
            None,
            frame,
            CsmaParams {
                cca_enabled: false,
                ..CsmaParams::DEFAULT_802154
            },
        )
    }

    fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() || frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        let now = self.medium.borrow().now_us();
        if tx_time_us < now {
            return Err(HalError::TxDeadlineMissed);
        }

        match self.tx_state {
            AsyncTxState::CsmaBackoff { .. } => {
                if self.config.preempt_paused_csma_for_ack {
                    self.tx_state = AsyncTxState::Idle;
                    self.pending_completion = Some(Err(HalError::RadioBusy));
                    self.stats.csma_preempted_for_ack += 1;
                } else {
                    self.stats.ack_dropped_by_csma += 1;
                    return Err(HalError::RadioBusy);
                }
            }
            AsyncTxState::Transmitting { tx_end_us } if tx_time_us < tx_end_us => {
                return Err(HalError::RadioBusy);
            }
            _ => {}
        }

        let mut m = self.medium.borrow_mut();
        let tx_end_us = tx_time_us.saturating_add(frame_airtime_us(frame.len()));
        if m.is_node_transmitting(NodeId::Rcp, tx_time_us, tx_end_us) {
            return Err(HalError::RadioBusy);
        }
        self.last_tx_end_us = m.transmit_end_us(NodeId::Rcp, self.channel, tx_time_us, frame);
        Ok(())
    }

    fn transmit_with_cca(
        &mut self,
        tx_time_us: Option<u64>,
        frame: &[u8],
        csma: CsmaParams,
    ) -> Result<(), HalError> {
        if frame.is_empty() || frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        if self.pending_completion.is_some() || !matches!(self.tx_state, AsyncTxState::Idle) {
            return Err(HalError::RadioBusy);
        }

        if tx_time_us.is_none() && self.rx_in_progress {
            if self.config.defer_tx_during_rx {
                self.stats.tx_deferred_during_rx += 1;
                return Err(HalError::RadioBusy);
            }
            // v3.4 bug (M1): starting host TX during active RX aborts the incoming RX frame.
            self.rx_aborted_by_tx = true;
            self.rx_in_progress = false;
            self.stats.rx_aborted_by_tx += 1;
        }

        let now = self.medium.borrow().now_us();

        if let Some(ts) = tx_time_us {
            if ts < now {
                return Err(HalError::TxDeadlineMissed);
            }
            let mut m = self.medium.borrow_mut();
            if csma.cca_enabled && !m.is_channel_clear_for(NodeId::Rcp, self.channel, ts) {
                self.stats.cca_failures += 1;
                return Err(HalError::ChannelBusy);
            }
            let tx_end_us = ts.saturating_add(frame_airtime_us(frame.len()));
            if m.is_node_transmitting(NodeId::Rcp, ts, tx_end_us) {
                return Err(HalError::RadioBusy);
            }
            self.last_tx_end_us = m.transmit_end_us(NodeId::Rcp, self.channel, ts, frame);
            self.tx_state = AsyncTxState::Transmitting { tx_end_us };
            return Ok(());
        }

        if !csma.cca_enabled {
            let mut m = self.medium.borrow_mut();
            let tx_end_us = now.saturating_add(frame_airtime_us(frame.len()));
            if m.is_node_transmitting(NodeId::Rcp, now, tx_end_us) {
                return Err(HalError::RadioBusy);
            }
            self.last_tx_end_us = m.transmit_end_us(NodeId::Rcp, self.channel, now, frame);
            self.tx_state = AsyncTxState::Transmitting { tx_end_us };
            return Ok(());
        }

        let backoff_us = self.sample_backoff_us();
        let next_cca_us = now.saturating_add(backoff_us);
        let deadline_us = now.saturating_add(self.config.host_tx_watchdog_us);
        self.tx_state = AsyncTxState::CsmaBackoff {
            frame: PsduBuf::from_slice(frame),
            csma,
            attempt: 0,
            next_cca_us,
            deadline_us,
        };
        Ok(())
    }

    fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
        if let Some(res) = self.pending_completion.take() {
            return Some(res);
        }

        let now = self.medium.borrow().now_us();
        match self.tx_state.clone() {
            AsyncTxState::Idle => None,
            AsyncTxState::Transmitting { tx_end_us } => {
                if now >= tx_end_us {
                    self.tx_state = AsyncTxState::Idle;
                    Some(Ok(()))
                } else {
                    None
                }
            }
            AsyncTxState::CsmaBackoff {
                frame,
                csma,
                mut attempt,
                mut next_cca_us,
                deadline_us,
            } => {
                if now >= deadline_us {
                    self.tx_state = AsyncTxState::Idle;
                    self.stats.watchdog_aborts += 1;
                    self.stats.cca_failures += 1;
                    return Some(Err(HalError::ChannelBusy));
                }

                while now >= next_cca_us {
                    // Pause CSMA backoff while an incoming frame is actively being received
                    // under v3.6 (`defer_tx_during_rx = true`).
                    if self.rx_in_progress && self.config.defer_tx_during_rx {
                        next_cca_us = now.saturating_add(160);
                        self.tx_state = AsyncTxState::CsmaBackoff {
                            frame,
                            csma,
                            attempt,
                            next_cca_us,
                            deadline_us,
                        };
                        return None;
                    }

                    // Under v3.4 bug (`defer_tx_during_rx = false`), a CSMA wake-up during RX
                    // aborts the ongoing RX frame.
                    if self.rx_in_progress && !self.config.defer_tx_during_rx {
                        self.rx_aborted_by_tx = true;
                        self.rx_in_progress = false;
                        self.stats.rx_aborted_by_tx += 1;
                    }

                    let tx_start = next_cca_us;
                    let airtime = frame_airtime_us(frame.len());
                    let tx_end = tx_start.saturating_add(airtime);
                    let can_tx = {
                        let m = self.medium.borrow();
                        m.is_channel_clear_for(NodeId::Rcp, self.channel, tx_start)
                            && !m.is_node_transmitting(NodeId::Rcp, tx_start, tx_end)
                    };

                    if can_tx {
                        let actual_end = self.medium.borrow_mut().transmit_end_us(
                            NodeId::Rcp,
                            self.channel,
                            tx_start,
                            &frame,
                        );
                        self.last_tx_end_us = actual_end;
                        if now >= actual_end {
                            self.tx_state = AsyncTxState::Idle;
                            return Some(Ok(()));
                        }
                        self.tx_state = AsyncTxState::Transmitting {
                            tx_end_us: actual_end,
                        };
                        return None;
                    }

                    // CCA reported channel busy.
                    if attempt >= csma.max_backoffs {
                        self.tx_state = AsyncTxState::Idle;
                        self.stats.cca_failures += 1;
                        return Some(Err(HalError::ChannelBusy));
                    }
                    attempt += 1;
                    let backoff = self.sample_backoff_us();
                    next_cca_us = next_cca_us.saturating_add(backoff);
                    if next_cca_us >= deadline_us {
                        self.tx_state = AsyncTxState::Idle;
                        self.stats.watchdog_aborts += 1;
                        self.stats.cca_failures += 1;
                        return Some(Err(HalError::ChannelBusy));
                    }
                }

                self.tx_state = AsyncTxState::CsmaBackoff {
                    frame,
                    csma,
                    attempt,
                    next_cca_us,
                    deadline_us,
                };
                None
            }
        }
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
        assert_eq!(m.colliding_senders(frame_a.id), &[node_b]);
        assert_eq!(m.colliding_senders(frame_b.id), &[node_a]);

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
        assert_eq!(m.colliding_senders(frame_a_after.id), &[node_b, node_e]);
        assert!(m.has_audible_collision(node_d, &frame_a_after));
        assert!(!m.can_node_receive(node_d, 15, &frame_a_after));
    }

    #[test]
    fn block_link_after_collision_backfills_interferer_records() {
        let mut m = VirtualRfMedium::new();
        let node_a = NodeId::Custom(101);
        let node_b = NodeId::Custom(202);
        let node_c = NodeId::Rcp;
        let node_e = NodeId::Custom(505);

        // Collision between A and B happens BEFORE any link is blocked.
        let _ = m.transmit(node_a, 15, 1_000, &[0xAA; 10]); // [1000, 1512)
        let _ = m.transmit(node_b, 15, 1_200, &[0xBB; 10]); // [1200, 1712)
        let uncollided = m.transmit(node_a, 15, 3_000, &[0xCC; 10]); // [3000, 3512)
        let frame_a = m.transmissions()[0];
        let frame_b = m.transmissions()[1];

        assert!(frame_a.collided && frame_b.collided);
        assert!(!uncollided.collided);
        assert!(m.colliding_senders(frame_a.id).is_empty());

        // Block E <-> C after the earlier A/B collision: backfill must populate A and B's records.
        m.block_link(node_e, node_c);
        assert_eq!(m.colliding_senders(frame_a.id), &[node_b]);
        assert_eq!(m.colliding_senders(frame_b.id), &[node_a]);
        assert!(m.colliding_senders(uncollided.id).is_empty());
        assert!(m.has_audible_collision(node_c, &frame_a));
        assert!(!m.can_node_receive(node_c, 15, &frame_a));

        // Now E (inaudible to C) also collides with A. C must STILL detect the audible collision
        // with B rather than seeing only inaudible E.
        let _ = m.transmit(node_e, 15, 1_250, &[0xEE; 10]); // [1250, 1762)
        let frame_a_after = m.transmissions()[0];
        assert_eq!(m.colliding_senders(frame_a_after.id), &[node_b, node_e]);
        assert!(m.has_audible_collision(node_c, &frame_a_after));
        assert!(!m.can_node_receive(node_c, 15, &frame_a_after));
    }

    #[test]
    fn block_link_oneway_enforces_directional_asymmetry() {
        let mut m = VirtualRfMedium::new();
        let high_power = NodeId::Rcp;
        let weak_node = NodeId::ZigbeeBulb(0x1001);

        // Block weak_node -> high_power only (deduplicated).
        m.block_link_oneway(weak_node, high_power);
        m.block_link_oneway(weak_node, high_power);
        assert_eq!(m.blocked_oneway_links.len(), 1);
        assert!(m.has_blocked_links());

        assert!(m.can_hear(high_power, weak_node));
        assert!(!m.can_hear(weak_node, high_power));

        // High-power RCP TX is audible to weak_node and trips weak_node's CCA.
        let f_down = m.transmit(high_power, 15, 1_000, &[0xAA; 10]);
        assert!(m.can_node_receive(weak_node, 15, &f_down));
        assert!(!m.is_channel_clear_for(weak_node, 15, 1_200));

        // Weak-node TX is NOT audible to high_power RCP and does NOT trip RCP's CCA.
        let f_up = m.transmit(weak_node, 15, 3_000, &[0xBB; 10]);
        assert!(!m.can_node_receive(high_power, 15, &f_up));
        assert!(m.is_channel_clear_for(high_power, 15, 3_200));
    }

    #[test]
    fn async_sim_radio_hal_v36_deferral_and_ack_preemption_vs_mutations() {
        // 1. FIXED_V3_6: defers host TX during RX and preempts paused CSMA for 192 us ACK.
        let m = Rc::new(RefCell::new(VirtualRfMedium::new()));
        let mut hal = AsyncSimRadioHal::new(Rc::clone(&m), 15, RailBugConfig::FIXED_V3_6);
        const { assert!(AsyncSimRadioHal::ASYNC_TX) };
        const { assert!(AsyncSimRadioHal::HW_CSMA_BACKOFF) };

        m.borrow_mut().advance_to(1_000);
        hal.on_rx_frame_start();
        assert!(hal.is_rx_in_progress());
        assert_eq!(
            hal.transmit_with_cca(None, &[0xAA; 20], CsmaParams::DEFAULT_802154),
            Err(HalError::RadioBusy)
        );
        assert_eq!(hal.stats().tx_deferred_during_rx, 1);
        assert!(!hal.take_rx_aborted_by_tx());
        hal.on_rx_frame_end();

        // Start async CSMA host TX, then preempt it with a 192 us ACK via transmit_at.
        assert_eq!(
            hal.transmit_with_cca(None, &[0xBB; 20], CsmaParams::DEFAULT_802154),
            Ok(())
        );
        let next_cca = hal.next_event_us().unwrap();
        assert!((1_320..=3_240).contains(&next_cca));
        assert_eq!(
            hal.transmit_at(1_192, &[0x02, 0x00, 0x01, 0x00, 0x00]),
            Ok(())
        );
        assert_eq!(hal.stats().csma_preempted_for_ack, 1);
        assert_eq!(hal.poll_tx_complete(), Some(Err(HalError::RadioBusy)));

        // 2. Mutation M1 (defer_tx_during_rx = false): aborts in-progress RX.
        let m1 = Rc::new(RefCell::new(VirtualRfMedium::new()));
        let mut hal_m1 = AsyncSimRadioHal::new(
            Rc::clone(&m1),
            15,
            RailBugConfig {
                defer_tx_during_rx: false,
                ..RailBugConfig::FIXED_V3_6
            },
        );
        m1.borrow_mut().advance_to(1_000);
        hal_m1.on_rx_frame_start();
        assert_eq!(
            hal_m1.transmit_with_cca(None, &[0xAA; 20], CsmaParams::DEFAULT_802154),
            Ok(())
        );
        assert!(hal_m1.take_rx_aborted_by_tx());
        assert_eq!(hal_m1.stats().rx_aborted_by_tx, 1);

        // 3. Mutation M2 (preempt_paused_csma_for_ack = false): drops 192 us ACK during CSMA.
        let m2 = Rc::new(RefCell::new(VirtualRfMedium::new()));
        let mut hal_m2 = AsyncSimRadioHal::new(
            Rc::clone(&m2),
            15,
            RailBugConfig {
                preempt_paused_csma_for_ack: false,
                ..RailBugConfig::FIXED_V3_6
            },
        );
        m2.borrow_mut().advance_to(1_000);
        assert_eq!(
            hal_m2.transmit_with_cca(None, &[0xBB; 20], CsmaParams::DEFAULT_802154),
            Ok(())
        );
        assert_eq!(
            hal_m2.transmit_at(1_192, &[0x02, 0x00, 0x01, 0x00, 0x00]),
            Err(HalError::RadioBusy)
        );
        assert_eq!(hal_m2.stats().ack_dropped_by_csma, 1);
    }
}
