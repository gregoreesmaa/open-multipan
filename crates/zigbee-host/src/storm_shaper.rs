//! Zigbee Burst & Storm Shaper:
//! - Token-bucket NWK broadcast rate limiter (default: 1 broadcast / 2s, burst capacity 2)
//! - Multi-bulb Groupcast Coalescer (collapses e.g. 20-light Siri stampede within 100 ms into 1 APS Groupcast)
//! - State-aware command deduplication (skips lights already known to be in the target state)
//! - Paced unicast TX queue with APS ACK tracking, bounded retries (max 3 retries, 1,500 ms timeout), and dedup

use std::collections::VecDeque;

use crate::aps_zcl::{build_zcl_on_off, OnOffCmd, CLUSTER_ON_OFF, PROFILE_HA};
use crate::fxhash::FxHashMap;

/// Configuration for [`StormShaper`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StormShaperConfig {
    /// Refill interval for 1 NWK broadcast token in microseconds (default: `2_000_000` us = 2 s).
    pub broadcast_refill_interval_us: u64,
    /// Maximum NWK broadcast burst capacity (default: `2`).
    pub broadcast_burst_capacity: u32,
    /// Coalescing window for multi-bulb `OnOff` bursts in microseconds (default: `100_000` us = 100 ms).
    pub coalesce_window_us: u64,
    /// Minimum pacing gap between consecutive unicast transmissions in microseconds (default: `20_000` us = 20 ms).
    pub unicast_pacing_us: u64,
    /// APS ACK timeout before retrying a unicast in microseconds (default: `1_500_000` us = 1,500 ms).
    pub aps_ack_timeout_us: u64,
    /// Maximum number of APS unicast retries after initial transmission (default: `3`).
    pub max_aps_retries: u8,
    /// Maximum queued NWK broadcasts awaiting tokens.
    pub max_broadcast_queue: usize,
    /// Maximum queued paced unicasts.
    pub max_unicast_queue: usize,
}

impl Default for StormShaperConfig {
    fn default() -> Self {
        Self {
            broadcast_refill_interval_us: 2_000_000,
            broadcast_burst_capacity: 2,
            coalesce_window_us: 100_000,
            unicast_pacing_us: 20_000,
            aps_ack_timeout_us: 1_500_000,
            max_aps_retries: 3,
            max_broadcast_queue: 16,
            max_unicast_queue: 64,
        }
    }
}

/// Token-bucket rate limiter for Zigbee NWK broadcasts.
#[derive(Clone, Debug)]
pub struct BroadcastTokenBucket {
    refill_interval_us: u64,
    capacity: u32,
    tokens: u32,
    last_refill_us: u64,
}

impl BroadcastTokenBucket {
    pub const fn new(refill_interval_us: u64, capacity: u32) -> Self {
        Self {
            refill_interval_us,
            capacity,
            tokens: capacity,
            last_refill_us: 0,
        }
    }

    fn refill(&mut self, now_us: u64) {
        if self.tokens >= self.capacity {
            self.last_refill_us = now_us;
            return;
        }
        if self.refill_interval_us == 0 {
            self.tokens = self.capacity;
            self.last_refill_us = now_us;
            return;
        }
        let elapsed = now_us.saturating_sub(self.last_refill_us);
        let gained = (elapsed / self.refill_interval_us).min(u64::from(self.capacity)) as u32;
        if gained > 0 {
            self.tokens = self.tokens.saturating_add(gained).min(self.capacity);
            if self.tokens >= self.capacity {
                self.last_refill_us = now_us;
            } else {
                self.last_refill_us = self
                    .last_refill_us
                    .saturating_add(u64::from(gained) * self.refill_interval_us);
            }
        }
    }

    /// Attempt to consume 1 broadcast token at `now_us`.
    pub fn try_acquire(&mut self, now_us: u64) -> bool {
        self.refill(now_us);
        if self.tokens > 0 {
            if self.tokens == self.capacity {
                self.last_refill_us = now_us;
            }
            self.tokens -= 1;
            true
        } else {
            false
        }
    }

    /// Return currently available tokens at `now_us`.
    pub fn available_tokens(&mut self, now_us: u64) -> u32 {
        self.refill(now_us);
        self.tokens
    }
}

/// A queued or in-flight APS unicast request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnicastTx {
    pub dst_addr: u16,
    pub dst_ep: u8,
    pub src_ep: u8,
    pub cluster_id: u16,
    pub profile_id: u16,
    pub aps_counter: u8,
    pub payload: Vec<u8>,
    pub retries: u8,
    pub last_tx_us: u64,
}

/// A queued NWK broadcast payload (e.g., MTORR, Device_annce, or APS broadcast).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastTx {
    pub dst_addr: u16,
    pub is_nwk_command: bool,
    pub payload: Vec<u8>,
}

/// Output transmission scheduled by [`StormShaper::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduledTx {
    /// Collapsed multi-bulb APS Groupcast `OnOff` frame.
    GroupcastOnOff { group_id: u16, on: bool },
    /// Paced APS Unicast frame (initial transmission or APS retry).
    Unicast(UnicastTx),
    /// Rate-limited NWK Broadcast frame.
    Broadcast(BroadcastTx),
}

/// Telemetry counters for [`StormShaper`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StormShaperStats {
    pub coalesced_groupcasts: u64,
    pub coalesced_commands_saved: u64,
    pub deduped_commands: u64,
    pub broadcasts_sent: u64,
    pub broadcasts_throttled: u64,
    pub unicasts_sent: u64,
    pub aps_acks_received: u64,
    pub aps_retries_sent: u64,
    pub aps_tx_failures: u64,
}

#[derive(Clone, Debug)]
struct QueuedBroadcast {
    tx: BroadcastTx,
    throttled_counted: bool,
}

/// Compact inline list of group IDs a bulb belongs to (24 bytes, matching `Vec<u16>`).
/// Avoids heap allocation and pointer chasing for the common case of <= 4 groups per bulb.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SmallGroupList {
    Inline { len: u8, buf: [u16; 4] },
    Heap(Vec<u16>),
}

impl Default for SmallGroupList {
    #[inline]
    fn default() -> Self {
        Self::Inline {
            len: 0,
            buf: [0; 4],
        }
    }
}

impl SmallGroupList {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u16] {
        match self {
            Self::Inline { len, buf } => &buf[..usize::from(*len)],
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Inline { len, .. } => *len == 0,
            Self::Heap(v) => v.is_empty(),
        }
    }

    pub(crate) fn push(&mut self, gid: u16) {
        match self {
            Self::Inline { len, buf } => {
                let idx = usize::from(*len);
                if idx < buf.len() {
                    buf[idx] = gid;
                    *len += 1;
                } else {
                    let mut v = Vec::with_capacity(8);
                    v.extend_from_slice(&buf[..]);
                    v.push(gid);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => v.push(gid),
        }
    }

    pub(crate) fn retain_not(&mut self, gid: u16) {
        match self {
            Self::Inline { len, buf } => {
                let mut write = 0usize;
                let count = usize::from(*len);
                for read in 0..count {
                    if buf[read] != gid {
                        buf[write] = buf[read];
                        write += 1;
                    }
                }
                *len = write as u8;
            }
            Self::Heap(v) => {
                v.retain(|&g| g != gid);
                if v.len() <= 4 {
                    let mut buf = [0u16; 4];
                    let len = v.len() as u8;
                    buf[..v.len()].copy_from_slice(v);
                    *self = Self::Inline { len, buf };
                }
            }
        }
    }
}

/// O(M + T) two-pointer safety check over sorted `members` and sorted `targets`:
/// every group member must be either in `targets` or already known to be in `target_on`.
fn group_safe_two_pointer(
    members: &[u16],
    targets: &[u16],
    known_light_states: &FxHashMap<u16, bool>,
    target_on: bool,
) -> bool {
    let mut mi = 0;
    let mut ti = 0;
    while mi < members.len() {
        let m = members[mi];
        while ti < targets.len() && targets[ti] < m {
            ti += 1;
        }
        if ti < targets.len() && targets[ti] == m {
            ti += 1;
        } else if known_light_states.get(&m) != Some(&target_on) {
            return false;
        }
        mi += 1;
    }
    true
}

/// O(T + M) in-place sorted difference: removes all elements in sorted `to_remove`
/// from sorted `targets`, preserving sorted order with zero allocations.
fn remove_sorted_in_place(targets: &mut Vec<u16>, to_remove: &[u16]) {
    let mut write = 0;
    let mut ri = 0;
    for read in 0..targets.len() {
        let t = targets[read];
        while ri < to_remove.len() && to_remove[ri] < t {
            ri += 1;
        }
        if ri < to_remove.len() && to_remove[ri] == t {
            ri += 1;
        } else {
            targets[write] = t;
            write += 1;
        }
    }
    targets.truncate(write);
}

/// Zigbee Burst & Storm Shaper.
#[derive(Clone, Debug)]
pub struct StormShaper {
    config: StormShaperConfig,
    broadcast_bucket: BroadcastTokenBucket,
    broadcast_queue: VecDeque<QueuedBroadcast>,
    /// Registered Zigbee groups: `group_id -> sorted, deduped member short addresses`.
    groups: FxHashMap<u16, Vec<u16>>,
    /// Reverse index: `member short address -> registered group_ids`.
    member_to_groups: FxHashMap<u16, SmallGroupList>,
    /// Known light On/Off states for state-based deduplication.
    known_light_states: FxHashMap<u16, bool>,
    /// Pending `OnOff` commands collected in the current coalescing window.
    pending_on_off: FxHashMap<u16, bool>,
    coalesce_window_start_us: Option<u64>,
    /// Paced unicast queue awaiting initial TX.
    unicast_queue: VecDeque<UnicastTx>,
    last_unicast_tx_us: Option<u64>,
    /// In-flight unicasts awaiting APS ACK, keyed by `(dst_addr, aps_counter)`.
    in_flight: FxHashMap<(u16, u8), UnicastTx>,
    next_aps_counter: u8,
    next_zcl_tsn: u8,
    stats: StormShaperStats,
    /// Reusable scratch buffer for `Off` target short addresses during `flush_coalescer`.
    targets_off_scratch: Vec<u16>,
    /// Reusable scratch buffer for `On` target short addresses during `flush_coalescer`.
    targets_on_scratch: Vec<u16>,
    /// Reusable sorted scratch buffer for `(group_id, matched_count)` during `flush_coalescer`.
    cand_scratch: Vec<(u16, usize)>,
}

impl StormShaper {
    pub fn new(config: StormShaperConfig) -> Self {
        Self {
            broadcast_bucket: BroadcastTokenBucket::new(
                config.broadcast_refill_interval_us,
                config.broadcast_burst_capacity,
            ),
            config,
            broadcast_queue: VecDeque::new(),
            groups: FxHashMap::default(),
            member_to_groups: FxHashMap::default(),
            known_light_states: FxHashMap::default(),
            pending_on_off: FxHashMap::default(),
            coalesce_window_start_us: None,
            unicast_queue: VecDeque::new(),
            last_unicast_tx_us: None,
            in_flight: FxHashMap::default(),
            next_aps_counter: 1,
            next_zcl_tsn: 1,
            stats: StormShaperStats::default(),
            targets_off_scratch: Vec::new(),
            targets_on_scratch: Vec::new(),
            cand_scratch: Vec::new(),
        }
    }

    pub fn config(&self) -> &StormShaperConfig {
        &self.config
    }

    pub fn stats(&self) -> StormShaperStats {
        self.stats
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn queued_broadcast_count(&self) -> usize {
        self.broadcast_queue.len()
    }

    pub fn queued_unicast_count(&self) -> usize {
        self.unicast_queue.len()
    }

    /// Register a Zigbee Group and its member short addresses for automatic burst coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        // Remove stale reverse-index entries if re-registering an existing group.
        if let Some(old_members) = self.groups.remove(&group_id) {
            for old_m in old_members {
                if let Some(gids) = self.member_to_groups.get_mut(&old_m) {
                    gids.retain_not(group_id);
                    if gids.is_empty() {
                        self.member_to_groups.remove(&old_m);
                    }
                }
            }
        }
        let mut new_members: Vec<u16> = members.into_iter().collect();
        new_members.sort_unstable();
        new_members.dedup();
        for &m in &new_members {
            self.member_to_groups.entry(m).or_default().push(group_id);
        }
        self.groups.insert(group_id, new_members);
    }

    /// Record a light's known On/Off state (e.g., from `ReportAttributes` or confirmed command)
    /// so redundant commands (like turning off an already-off bulb) are deduplicated.
    pub fn update_light_state(&mut self, short_addr: u16, on: bool) {
        self.known_light_states.insert(short_addr, on);
    }

    pub fn known_light_state(&self, short_addr: u16) -> Option<bool> {
        self.known_light_states.get(&short_addr).copied()
    }

    /// Enqueue a light `OnOff` command into the coalescing window.
    ///
    /// Returns `false` if deduplicated because the light is already known to be in state `on`.
    pub fn enqueue_light_on_off(&mut self, short_addr: u16, on: bool, now_us: u64) -> bool {
        if self.known_light_states.get(&short_addr) == Some(&on) {
            self.pending_on_off.remove(&short_addr);
            if self.pending_on_off.is_empty() {
                self.coalesce_window_start_us = None;
            }
            self.stats.deduped_commands += 1;
            return false;
        }
        if self.coalesce_window_start_us.is_none() {
            self.coalesce_window_start_us = Some(now_us);
        }
        if self.pending_on_off.insert(short_addr, on).is_some() {
            self.stats.deduped_commands += 1;
        }
        true
    }

    /// Enqueue an APS unicast frame with deduplication on `(dst_addr, dst_ep, cluster_id)`.
    pub fn enqueue_unicast(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        payload: Vec<u8>,
    ) {
        // Deduplicate against queued (untransmitted) unicast to the same endpoint & cluster.
        if let Some(existing) = self
            .unicast_queue
            .iter_mut()
            .find(|u| u.dst_addr == dst_addr && u.dst_ep == dst_ep && u.cluster_id == cluster_id)
        {
            existing.payload = payload;
            self.stats.deduped_commands += 1;
            return;
        }

        if self.unicast_queue.len() >= self.config.max_unicast_queue {
            self.unicast_queue.pop_front();
        }
        let aps_counter = self.alloc_aps_counter();
        self.unicast_queue.push_back(UnicastTx {
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            aps_counter,
            payload,
            retries: 0,
            last_tx_us: 0,
        });
    }

    /// Enqueue a NWK broadcast frame subject to the token-bucket rate limiter.
    pub fn enqueue_broadcast(&mut self, tx: BroadcastTx) -> bool {
        if self.broadcast_queue.len() >= self.config.max_broadcast_queue {
            self.stats.broadcasts_throttled += 1;
            return false;
        }
        self.broadcast_queue.push_back(QueuedBroadcast {
            tx,
            throttled_counted: false,
        });
        true
    }

    /// Notify the shaper that an APS ACK arrived from `src_addr` for `aps_counter`.
    pub fn on_aps_ack(&mut self, src_addr: u16, aps_counter: u8) -> bool {
        if self.in_flight.remove(&(src_addr, aps_counter)).is_some() {
            self.stats.aps_acks_received += 1;
            true
        } else {
            false
        }
    }

    /// Advance the shaper to `now_us` and append all frames ready for transmission into `out`.
    pub fn tick_into(&mut self, now_us: u64, out: &mut Vec<ScheduledTx>) {
        // 1. Check in-flight APS unicasts for retry timeouts in a single pass.
        if !self.in_flight.is_empty() {
            let ack_timeout_us = self.config.aps_ack_timeout_us;
            let max_retries = self.config.max_aps_retries;
            let stats = &mut self.stats;
            self.in_flight.retain(|_, tx| {
                if now_us.saturating_sub(tx.last_tx_us) >= ack_timeout_us {
                    if tx.retries < max_retries {
                        tx.retries += 1;
                        tx.last_tx_us = now_us;
                        stats.aps_retries_sent += 1;
                        out.push(ScheduledTx::Unicast(tx.clone()));
                        true
                    } else {
                        stats.aps_tx_failures += 1;
                        false
                    }
                } else {
                    true
                }
            });
        }

        // 2. Flush multi-bulb coalescing window if elapsed.
        if let Some(start) = self.coalesce_window_start_us {
            if now_us.saturating_sub(start) >= self.config.coalesce_window_us {
                self.flush_coalescer(out);
            }
        }

        // 3. Drain NWK broadcast queue respecting token bucket.
        while !self.broadcast_queue.is_empty() {
            if self.broadcast_bucket.try_acquire(now_us) {
                if let Some(item) = self.broadcast_queue.pop_front() {
                    self.stats.broadcasts_sent += 1;
                    out.push(ScheduledTx::Broadcast(item.tx));
                }
            } else {
                for item in &mut self.broadcast_queue {
                    if !item.throttled_counted {
                        item.throttled_counted = true;
                        self.stats.broadcasts_throttled += 1;
                    }
                }
                break;
            }
        }

        // 4. Drain paced unicast queue.
        let can_send_unicast = match self.last_unicast_tx_us {
            None => true,
            Some(last) => now_us.saturating_sub(last) >= self.config.unicast_pacing_us,
        };
        if can_send_unicast {
            if let Some(mut tx) = self.unicast_queue.pop_front() {
                tx.last_tx_us = now_us;
                self.last_unicast_tx_us = Some(now_us);
                self.stats.unicasts_sent += 1;
                self.in_flight
                    .insert((tx.dst_addr, tx.aps_counter), tx.clone());
                out.push(ScheduledTx::Unicast(tx));
            }
        }
    }

    /// Advance the shaper to `now_us` and return all frames ready for transmission.
    pub fn tick(&mut self, now_us: u64) -> Vec<ScheduledTx> {
        let mut out = Vec::new();
        self.tick_into(now_us, &mut out);
        out
    }

    fn flush_coalescer(&mut self, out: &mut Vec<ScheduledTx>) {
        self.coalesce_window_start_us = None;
        if self.pending_on_off.is_empty() {
            return;
        }

        self.targets_off_scratch.clear();
        self.targets_on_scratch.clear();
        for (addr, on) in self.pending_on_off.drain() {
            if on {
                self.targets_on_scratch.push(addr);
            } else {
                self.targets_off_scratch.push(addr);
            }
        }

        if !self.targets_off_scratch.is_empty() {
            let mut targets = std::mem::take(&mut self.targets_off_scratch);
            self.coalesce_polarity(false, &mut targets, out);
            targets.clear();
            self.targets_off_scratch = targets;
        }
        if !self.targets_on_scratch.is_empty() {
            let mut targets = std::mem::take(&mut self.targets_on_scratch);
            self.coalesce_polarity(true, &mut targets, out);
            targets.clear();
            self.targets_on_scratch = targets;
        }
    }

    fn coalesce_polarity(
        &mut self,
        target_on: bool,
        targets: &mut Vec<u16>,
        out: &mut Vec<ScheduledTx>,
    ) {
        let mut targets_sorted = false;

        // Greedily collapse matching registered groups (largest coverage first)
        // using the reverse member->groups index, O(1) full-group fast paths, and
        // O(M + T) two-pointer merges for partial groups.
        loop {
            self.cand_scratch.clear();
            for &addr in targets.iter() {
                if let Some(gids) = self.member_to_groups.get(&addr) {
                    for &gid in gids.as_slice() {
                        if let Some(last) = self.cand_scratch.last_mut() {
                            if last.0 == gid {
                                last.1 += 1;
                                continue;
                            }
                        }
                        match self.cand_scratch.binary_search_by_key(&gid, |&(g, _)| g) {
                            Ok(pos) => self.cand_scratch[pos].1 += 1,
                            Err(pos) => self.cand_scratch.insert(pos, (gid, 1)),
                        }
                    }
                }
            }

            let mut best_group: Option<(usize, u16)> = None;
            for &(gid, matched) in &self.cand_scratch {
                if matched < 2 {
                    continue;
                }
                if let Some((best_matched, _)) = best_group {
                    if matched < best_matched {
                        continue;
                    }
                }
                let Some(members) = self.groups.get(&gid) else {
                    continue;
                };
                let safe = if matched == members.len() {
                    true
                } else {
                    if !targets_sorted {
                        targets.sort_unstable();
                        targets_sorted = true;
                    }
                    group_safe_two_pointer(members, targets, &self.known_light_states, target_on)
                };
                if safe {
                    best_group = Some((matched, gid));
                }
            }

            match best_group {
                Some((matched, gid)) => {
                    self.stats.coalesced_groupcasts += 1;
                    self.stats.coalesced_commands_saved += (matched.saturating_sub(1)) as u64;
                    out.push(ScheduledTx::GroupcastOnOff {
                        group_id: gid,
                        on: target_on,
                    });
                    if matched == targets.len() {
                        targets.clear();
                        break;
                    }
                    if !targets_sorted {
                        targets.sort_unstable();
                        targets_sorted = true;
                    }
                    if let Some(members) = self.groups.get(&gid) {
                        remove_sorted_in_place(targets, members);
                    }
                }
                None => break,
            }
        }

        // Remaining lights not covered by a groupcast go to the paced unicast queue
        // in deterministic sorted short-address order.
        if !targets.is_empty() {
            if !targets_sorted {
                targets.sort_unstable();
            }
            for &addr in targets.iter() {
                let tsn = self.alloc_zcl_tsn();
                let cmd = if target_on {
                    OnOffCmd::On
                } else {
                    OnOffCmd::Off
                };
                let zcl = build_zcl_on_off(tsn, cmd);
                self.enqueue_unicast(addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl);
            }
        }
    }

    /// Allocate the next monotonic APS counter.
    pub fn alloc_aps_counter(&mut self) -> u8 {
        let c = self.next_aps_counter;
        self.next_aps_counter = self.next_aps_counter.wrapping_add(1);
        c
    }

    /// Allocate the next monotonic ZCL transaction sequence number.
    pub fn alloc_zcl_tsn(&mut self) -> u8 {
        let t = self.next_zcl_tsn;
        self.next_zcl_tsn = self.next_zcl_tsn.wrapping_add(1);
        t
    }
}
