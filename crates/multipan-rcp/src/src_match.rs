// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-allocation O(1) open-addressing SRAM source-match table for `BCMATCH` FPB lookup.
//!
//! Keyed by `(Iid, pan_id, MatchAddr)` so Thread (`IID 0`) and Zigbee (`IID 1`)
//! maintain completely isolated Frame Pending Bit (FPB) child tables inside a
//! single static SRAM buffer, with stack-isolated [`SourceMatchTable::clear_iid`].

use ieee802154_core::spinel::Iid;

/// IEEE 802.15.4 child address stored in [`SourceMatchTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchAddr {
    /// 16-bit short MAC address.
    Short(u16),
    /// 64-bit extended (EUI-64) MAC address.
    Ext(u64),
}

/// Composite lookup key isolating entries per Spinel IID and PAN ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchKey {
    pub iid: Iid,
    pub pan_id: u16,
    pub addr: MatchAddr,
}

/// Errors returned by [`SourceMatchTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrcMatchError {
    /// All `CAP` slots in the static SRAM table are occupied.
    TableFull,
}

impl core::fmt::Display for SrcMatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TableFull => f.write_str("source-match table full"),
        }
    }
}

impl core::error::Error for SrcMatchError {}

const TAG_IS_EXT: u8 = 0x40;
const TAG_IID_MASK: u8 = 0x03;

const META_KEY_MASK: u32 = 0x00FF_FFFF;
const META_DIST_SHIFT: u32 = 24;
const META_DIST_STEP: u32 = 0x0100_0000;
const META_DIST_SATURATED: u32 = 0xFF00_0000;

/// Compact 12-byte Robin Hood open-addressing slot.
///
/// `meta` layout:
/// - bits `0..16`: `pan_id: u16`
/// - bits `16..24`: `tag: u8` (`is_ext (0x40) | iid (0..=3)`)
/// - bits `24..32`: `dist_plus_1: u8` (`0` = empty, `1..=255` = `min(probe_dist + 1, 255)`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PackedSlot {
    addr_lo: u32,
    addr_hi: u32,
    meta: u32,
}

const _: () = assert!(core::mem::size_of::<PackedSlot>() == 12);

impl PackedSlot {
    const EMPTY: Self = Self {
        addr_lo: 0,
        addr_hi: 0,
        meta: 0,
    };

    #[inline]
    const fn is_empty(&self) -> bool {
        self.meta < META_DIST_STEP
    }

    #[inline]
    const fn dist_plus_1(&self) -> u8 {
        (self.meta >> META_DIST_SHIFT) as u8
    }

    #[inline]
    const fn with_dist_plus_1(self, d1: u8) -> Self {
        Self {
            addr_lo: self.addr_lo,
            addr_hi: self.addr_hi,
            meta: (self.meta & META_KEY_MASK) | ((d1 as u32) << META_DIST_SHIFT),
        }
    }

    #[inline]
    const fn same_key(self, other: Self) -> bool {
        (((self.meta ^ other.meta) & META_KEY_MASK)
            | (self.addr_lo ^ other.addr_lo)
            | (self.addr_hi ^ other.addr_hi))
            == 0
    }

    #[inline]
    const fn from_key(key: MatchKey) -> Self {
        match key.addr {
            MatchAddr::Short(s) => {
                let tag = (key.iid as u8) & TAG_IID_MASK;
                Self {
                    addr_lo: s as u32,
                    addr_hi: 0,
                    meta: (key.pan_id as u32) | ((tag as u32) << 16),
                }
            }
            MatchAddr::Ext(e) => {
                let tag = TAG_IS_EXT | ((key.iid as u8) & TAG_IID_MASK);
                Self {
                    addr_lo: e as u32,
                    addr_hi: (e >> 32) as u32,
                    meta: (key.pan_id as u32) | ((tag as u32) << 16),
                }
            }
        }
    }

    #[inline]
    const fn to_key(self) -> MatchKey {
        let pan_id = self.meta as u16;
        let tag = (self.meta >> 16) as u8;
        let iid = match tag & TAG_IID_MASK {
            0 => Iid::Thread,
            1 => Iid::Zigbee,
            2 => Iid::Control,
            _ => Iid::Reserved,
        };
        let addr = if (tag & TAG_IS_EXT) != 0 {
            MatchAddr::Ext(((self.addr_hi as u64) << 32) | (self.addr_lo as u64))
        } else {
            MatchAddr::Short(self.addr_lo as u16)
        };
        MatchKey { iid, pan_id, addr }
    }
}

/// Default per-IID slot ceiling in MultiPAN mode (`128` out of `256` total slots),
/// guaranteeing that neither Thread nor Zigbee can exhaust the sibling IID's FPB entries.
pub const MAX_SRC_MATCH_PER_IID: usize = 128;

/// Zero-allocation O(1) Robin Hood open-addressing hash table for IEEE 802.15.4 source matching.
///
/// Uses compact 12-byte slots with 1-indexed probe distance packed into the top byte of `meta`,
/// Robin Hood insertion with early-exit lookup, backward-shift deletion (zero tombstones, zero
/// re-hashing on the common path), and single-multiply Fibonacci hashing (with `fmix32` fallback
/// for non-power-of-2 capacities) so mid-frame `BCMATCH` ISR lookups stay O(1) even under high
/// load and unbounded churn.
pub struct SourceMatchTable<const CAP: usize = 256> {
    slots: [PackedSlot; CAP],
    counts: [usize; 4],
    short_counts: [u16; 4],
    ext_counts: [u16; 4],
    total_len: usize,
    max_per_iid: usize,
}

impl<const CAP: usize> SourceMatchTable<CAP> {
    /// Creates an empty source-match table in static SRAM with per-IID limit equal to `CAP`.
    pub const fn new() -> Self {
        Self::with_max_per_iid(CAP)
    }

    /// Creates an empty source-match table in static SRAM enforcing a per-IID slot ceiling
    /// (clamped to `CAP`).
    pub const fn with_max_per_iid(max_per_iid: usize) -> Self {
        Self {
            slots: [PackedSlot::EMPTY; CAP],
            counts: [0; 4],
            short_counts: [0; 4],
            ext_counts: [0; 4],
            total_len: 0,
            max_per_iid: if max_per_iid > CAP { CAP } else { max_per_iid },
        }
    }

    /// Initializes an empty [`SourceMatchTable`] in place at `dst` without placing
    /// `[PackedSlot; CAP]` on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `SourceMatchTable<CAP>`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place(dst: *mut Self) {
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned, and points to
        // uninitialized or already-dropped memory.
        unsafe {
            Self::init_in_place_with_max_per_iid(dst, CAP);
        }
    }

    /// Initializes an empty [`SourceMatchTable`] in place at `dst` with a per-IID slot ceiling
    /// (clamped to `CAP`) without placing `[PackedSlot; CAP]` on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `SourceMatchTable<CAP>`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place_with_max_per_iid(dst: *mut Self, max_per_iid: usize) {
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned, and points to
        // uninitialized or already-dropped memory. Each field is initialized exactly once via
        // `addr_of_mut!` without materializing `[PackedSlot; CAP]` on the stack.
        unsafe {
            let slots_ptr = core::ptr::addr_of_mut!((*dst).slots).cast::<PackedSlot>();
            for i in 0..CAP {
                slots_ptr.add(i).write(PackedSlot::EMPTY);
            }
            core::ptr::addr_of_mut!((*dst).counts).write([0; 4]);
            core::ptr::addr_of_mut!((*dst).short_counts).write([0; 4]);
            core::ptr::addr_of_mut!((*dst).ext_counts).write([0; 4]);
            core::ptr::addr_of_mut!((*dst).total_len).write(0);
            core::ptr::addr_of_mut!((*dst).max_per_iid).write(if max_per_iid > CAP {
                CAP
            } else {
                max_per_iid
            });
        }
    }

    #[inline]
    const fn mask(x: usize) -> usize {
        if CAP.is_power_of_two() {
            x & (CAP - 1)
        } else {
            x % CAP
        }
    }

    #[inline]
    const fn encode_dist_plus_1(dist: usize) -> u8 {
        if dist < 254 {
            (dist + 1) as u8
        } else {
            255
        }
    }

    #[inline]
    const fn home_index(slot: PackedSlot) -> usize {
        let key_meta = slot.meta & META_KEY_MASK;
        let h = slot.addr_lo ^ key_meta.rotate_left(16) ^ slot.addr_hi.rotate_left(13);
        if CAP.is_power_of_two() && CAP >= 2 {
            // Single-multiply Fibonacci/Murmur mix into the top log2(CAP) bits:
            // full avalanche from sequential low address bits with ~1/2 the latency of 2-mul fmix32.
            let mixed = (h ^ (h >> 16)).wrapping_mul(0x9E37_79B9);
            (mixed >> (32 - CAP.trailing_zeros())) as usize
        } else {
            Self::mask(fmix32(h) as usize)
        }
    }

    #[inline]
    fn slot_dist(idx: usize, slot: PackedSlot) -> usize {
        let d1 = slot.dist_plus_1();
        if d1 < 255 {
            (d1 - 1) as usize
        } else {
            let home = Self::home_index(slot);
            Self::mask(idx + CAP - home)
        }
    }

    /// Returns the compile-time slot capacity `CAP`.
    #[inline]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    /// Returns the maximum number of entries permitted for any single IID.
    #[inline]
    pub const fn max_per_iid(&self) -> usize {
        self.max_per_iid
    }

    /// Returns total occupied entries across all IIDs.
    #[inline]
    pub const fn len(&self) -> usize {
        self.total_len
    }

    /// Returns `true` if no entries are stored for any IID.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Returns the number of occupied entries belonging to `iid`.
    #[inline]
    pub const fn count_iid(&self, iid: Iid) -> usize {
        self.counts[iid as usize]
    }

    /// Returns the number of occupied short-address entries belonging to `iid`.
    #[inline]
    pub const fn count_iid_short(&self, iid: Iid) -> usize {
        self.short_counts[iid as usize] as usize
    }

    /// Returns the number of occupied extended-address entries belonging to `iid`.
    #[inline]
    pub const fn count_iid_ext(&self, iid: Iid) -> usize {
        self.ext_counts[iid as usize] as usize
    }

    /// Inserts `(iid, pan_id, addr)` into the table.
    ///
    /// Returns:
    /// - `Ok(true)` if newly inserted
    /// - `Ok(false)` if already present (idempotent)
    /// - `Err(SrcMatchError::TableFull)` if all `CAP` slots are occupied
    pub fn insert(
        &mut self,
        iid: Iid,
        pan_id: u16,
        addr: MatchAddr,
    ) -> Result<bool, SrcMatchError> {
        if CAP == 0 {
            return Err(SrcMatchError::TableFull);
        }
        if self.total_len == CAP || self.counts[iid as usize] >= self.max_per_iid {
            return if self.contains(iid, pan_id, addr) {
                Ok(false)
            } else {
                Err(SrcMatchError::TableFull)
            };
        }

        let target = PackedSlot::from_key(MatchKey { iid, pan_id, addr });
        let mut idx = Self::home_index(target);
        let mut cur = target;
        let mut cur_dist: usize = 0;
        let mut displaced = false;

        loop {
            let slot = self.slots[idx];
            if slot.is_empty() {
                self.slots[idx] = cur.with_dist_plus_1(Self::encode_dist_plus_1(cur_dist));
                self.counts[iid as usize] += 1;
                match addr {
                    MatchAddr::Short(_) => {
                        self.short_counts[iid as usize] =
                            self.short_counts[iid as usize].saturating_add(1);
                    }
                    MatchAddr::Ext(_) => {
                        self.ext_counts[iid as usize] =
                            self.ext_counts[iid as usize].saturating_add(1);
                    }
                }
                self.total_len += 1;
                return Ok(true);
            }

            if !displaced && slot.same_key(cur) {
                return Ok(false);
            }

            let slot_dist = Self::slot_dist(idx, slot);
            if cur_dist > slot_dist {
                self.slots[idx] = cur.with_dist_plus_1(Self::encode_dist_plus_1(cur_dist));
                cur = slot;
                cur_dist = slot_dist;
                displaced = true;
            }

            idx = Self::mask(idx + 1);
            cur_dist += 1;
        }
    }

    /// Removes `(iid, pan_id, addr)` from the table using Robin Hood backward-shift deletion.
    ///
    /// Returns `true` if the entry was present and removed, `false` otherwise.
    pub fn remove(&mut self, iid: Iid, pan_id: u16, addr: MatchAddr) -> bool {
        let type_count = match addr {
            MatchAddr::Short(_) => self.short_counts[iid as usize],
            MatchAddr::Ext(_) => self.ext_counts[iid as usize],
        };
        if CAP == 0 || type_count == 0 {
            return false;
        }
        let target = PackedSlot::from_key(MatchKey { iid, pan_id, addr });
        let mut idx = Self::home_index(target);
        let limit = if CAP < 255 { CAP } else { 255 };
        let mut probe_threshold = META_DIST_STEP;
        let mut target_meta = target.meta | META_DIST_STEP;

        for _ in 0..limit {
            let slot = self.slots[idx];
            if slot.meta < probe_threshold {
                return false;
            }
            if ((slot.meta ^ target_meta)
                | (slot.addr_lo ^ target.addr_lo)
                | (slot.addr_hi ^ target.addr_hi))
                == 0
            {
                self.counts[iid as usize] -= 1;
                match addr {
                    MatchAddr::Short(_) => {
                        self.short_counts[iid as usize] =
                            self.short_counts[iid as usize].saturating_sub(1);
                    }
                    MatchAddr::Ext(_) => {
                        self.ext_counts[iid as usize] =
                            self.ext_counts[iid as usize].saturating_sub(1);
                    }
                }
                self.total_len -= 1;
                self.remove_at(idx);
                return true;
            }
            idx = Self::mask(idx + 1);
            probe_threshold = probe_threshold.wrapping_add(META_DIST_STEP);
            target_meta = target_meta.wrapping_add(META_DIST_STEP);
        }

        if CAP > 255 {
            let saturated_meta = target.meta | META_DIST_SATURATED;
            for _ in 255..CAP {
                let slot = self.slots[idx];
                if slot.meta < META_DIST_SATURATED {
                    return false;
                }
                if ((slot.meta ^ saturated_meta)
                    | (slot.addr_lo ^ target.addr_lo)
                    | (slot.addr_hi ^ target.addr_hi))
                    == 0
                {
                    self.counts[iid as usize] -= 1;
                    match addr {
                        MatchAddr::Short(_) => {
                            self.short_counts[iid as usize] =
                                self.short_counts[iid as usize].saturating_sub(1);
                        }
                        MatchAddr::Ext(_) => {
                            self.ext_counts[iid as usize] =
                                self.ext_counts[iid as usize].saturating_sub(1);
                        }
                    }
                    self.total_len -= 1;
                    self.remove_at(idx);
                    return true;
                }
                idx = Self::mask(idx + 1);
            }
        }
        false
    }

    /// O(1) expected-time lookup for `BCMATCH` mid-frame ISR Frame Pending Bit decision.
    #[inline]
    pub fn contains(&self, iid: Iid, pan_id: u16, addr: MatchAddr) -> bool {
        let type_count = match addr {
            MatchAddr::Short(_) => self.short_counts[iid as usize],
            MatchAddr::Ext(_) => self.ext_counts[iid as usize],
        };
        if CAP == 0 || type_count == 0 {
            return false;
        }
        let target = PackedSlot::from_key(MatchKey { iid, pan_id, addr });
        let mut idx = Self::home_index(target);
        let limit = if CAP < 255 { CAP } else { 255 };
        let mut probe_threshold = META_DIST_STEP;
        let mut target_meta = target.meta | META_DIST_STEP;

        for _ in 0..limit {
            let slot = self.slots[idx];
            if slot.meta < probe_threshold {
                return false;
            }
            if ((slot.meta ^ target_meta)
                | (slot.addr_lo ^ target.addr_lo)
                | (slot.addr_hi ^ target.addr_hi))
                == 0
            {
                return true;
            }
            idx = Self::mask(idx + 1);
            probe_threshold = probe_threshold.wrapping_add(META_DIST_STEP);
            target_meta = target_meta.wrapping_add(META_DIST_STEP);
        }

        if CAP > 255 {
            let saturated_meta = target.meta | META_DIST_SATURATED;
            for _ in 255..CAP {
                let slot = self.slots[idx];
                if slot.meta < META_DIST_SATURATED {
                    return false;
                }
                if ((slot.meta ^ saturated_meta)
                    | (slot.addr_lo ^ target.addr_lo)
                    | (slot.addr_hi ^ target.addr_hi))
                    == 0
                {
                    return true;
                }
                idx = Self::mask(idx + 1);
            }
        }
        false
    }

    /// Clears ONLY entries belonging to `iid`, compacting in place with zero tombstones.
    ///
    /// Used during stack-isolated soft reset (`SpinelCmd::SoftResetIid` / `Reset([0x02])`).
    pub fn clear_iid(&mut self, iid: Iid) {
        if self.counts[iid as usize] == 0 {
            return;
        }
        self.retain(|k| k.iid != iid);
    }

    /// Clears ONLY short-address entries belonging to `iid`, compacting in place with zero tombstones.
    pub fn clear_iid_short(&mut self, iid: Iid) {
        if self.short_counts[iid as usize] == 0 {
            return;
        }
        self.retain(|k| !(k.iid == iid && matches!(k.addr, MatchAddr::Short(_))));
    }

    /// Clears ONLY extended-address entries belonging to `iid`, compacting in place with zero tombstones.
    pub fn clear_iid_ext(&mut self, iid: Iid) {
        if self.ext_counts[iid as usize] == 0 {
            return;
        }
        self.retain(|k| !(k.iid == iid && matches!(k.addr, MatchAddr::Ext(_))));
    }

    /// Clears all entries across all IIDs.
    pub fn clear_all(&mut self) {
        for slot in self.slots.iter_mut() {
            *slot = PackedSlot::EMPTY;
        }
        self.counts = [0; 4];
        self.short_counts = [0; 4];
        self.ext_counts = [0; 4];
        self.total_len = 0;
    }

    /// Robin Hood backward-shift deletion at `del_idx`:
    /// shifts subsequent displaced slots back by 1 while `(next.meta >> 24) > 1`,
    /// restoring the Robin Hood invariant in place with zero tombstones and zero
    /// `hash_slot` calls on the common non-saturated path.
    fn remove_at(&mut self, del_idx: usize) {
        let mut hole = del_idx;
        let mut next_idx = Self::mask(hole + 1);
        while next_idx != del_idx {
            let next = self.slots[next_idx];
            let d1 = next.meta >> META_DIST_SHIFT;
            if d1 <= 1 {
                break;
            }
            let shifted = if d1 < 255 {
                PackedSlot {
                    addr_lo: next.addr_lo,
                    addr_hi: next.addr_hi,
                    meta: next.meta - META_DIST_STEP,
                }
            } else {
                let home = Self::home_index(next);
                let new_dist = Self::mask(hole + CAP - home);
                next.with_dist_plus_1(Self::encode_dist_plus_1(new_dist))
            };
            self.slots[hole] = shifted;
            hole = next_idx;
            next_idx = Self::mask(next_idx + 1);
        }
        self.slots[hole] = PackedSlot::EMPTY;
    }

    fn retain<F: Fn(MatchKey) -> bool>(&mut self, keep: F) {
        let mut idx = 0;
        while idx < CAP {
            let slot = self.slots[idx];
            if !slot.is_empty() {
                let k = slot.to_key();
                if !keep(k) {
                    self.counts[k.iid as usize] -= 1;
                    match k.addr {
                        MatchAddr::Short(_) => {
                            self.short_counts[k.iid as usize] =
                                self.short_counts[k.iid as usize].saturating_sub(1);
                        }
                        MatchAddr::Ext(_) => {
                            self.ext_counts[k.iid as usize] =
                                self.ext_counts[k.iid as usize].saturating_sub(1);
                        }
                    }
                    self.total_len -= 1;
                    self.remove_at(idx);
                    continue;
                }
            }
            idx += 1;
        }
    }

    /// Returns the worst-case probe length (1-indexed) among all currently occupied entries,
    /// or `0` if the table is empty.
    pub fn max_probe_len(&self) -> usize {
        if CAP == 0 || self.total_len == 0 {
            return 0;
        }
        let mut max_len = 0usize;
        for (idx, &slot) in self.slots.iter().enumerate() {
            if !slot.is_empty() {
                let dist = Self::slot_dist(idx, slot) + 1;
                if dist > max_len {
                    max_len = dist;
                }
            }
        }
        max_len
    }
}

impl<const CAP: usize> Default for SourceMatchTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
const fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EB_CA6B);
    h ^= h >> 13;
    h = h.wrapping_mul(0xC2B2_AE35);
    h ^ (h >> 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_robin_hood_invariant<const CAP: usize>(tbl: &SourceMatchTable<CAP>) {
        let mut occupied = 0usize;
        for (idx, &slot) in tbl.slots.iter().enumerate() {
            if slot.is_empty() {
                assert_eq!(slot.meta, 0);
                continue;
            }
            occupied += 1;
            let home = SourceMatchTable::<CAP>::home_index(slot);
            let true_dist = SourceMatchTable::<CAP>::mask(idx + CAP - home);
            let expected_d1 = SourceMatchTable::<CAP>::encode_dist_plus_1(true_dist);
            assert_eq!(
                slot.dist_plus_1(),
                expected_d1,
                "slot {idx} stored dist_plus_1 mismatch"
            );
            // Every slot along the probe path from `home` to `idx` must be occupied with
            // probe distance >= step (Robin Hood invariant).
            for step in 0..true_dist {
                let p = SourceMatchTable::<CAP>::mask(home + step);
                let prev = tbl.slots[p];
                assert!(!prev.is_empty(), "hole at {p} on probe path to {idx}");
                let prev_dist = SourceMatchTable::<CAP>::slot_dist(p, prev);
                assert!(
                    prev_dist >= step,
                    "Robin Hood violation at {p}: prev_dist={prev_dist} < step={step}"
                );
            }
        }
        assert_eq!(occupied, tbl.len());
    }

    #[test]
    fn packed_slot_is_12_bytes() {
        assert_eq!(core::mem::size_of::<PackedSlot>(), 12);
    }

    #[test]
    fn robin_hood_full_table_churn_and_selective_clears() {
        let mut tbl: SourceMatchTable<64> = SourceMatchTable::new();

        // Fill to 100% capacity: 32 Thread (16 short + 16 ext) + 32 Zigbee (16 short + 16 ext).
        for i in 0..16u16 {
            assert_eq!(
                tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x1000 + i)),
                Ok(true)
            );
            assert_eq!(
                tbl.insert(
                    Iid::Thread,
                    0xB18F,
                    MatchAddr::Ext(0x0011_2233_4455_0000 + i as u64)
                ),
                Ok(true)
            );
            assert_eq!(
                tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0x2000 + i)),
                Ok(true)
            );
            assert_eq!(
                tbl.insert(
                    Iid::Zigbee,
                    0x1234,
                    MatchAddr::Ext(0xAABB_CCDD_EEFF_0000 + i as u64)
                ),
                Ok(true)
            );
        }
        assert_eq!(tbl.len(), 64);
        assert_robin_hood_invariant(&tbl);

        // At 100% load: duplicate insert MUST return Ok(false), new key MUST return Err(TableFull).
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x1000)),
            Ok(false)
        );
        assert_eq!(
            tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Ext(0xAABB_CCDD_EEFF_000F)),
            Ok(false)
        );
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x9999)),
            Err(SrcMatchError::TableFull)
        );

        // 1,000 churn cycles (remove + insert at 100% load) preserving all invariants.
        for cycle in 0..1000u16 {
            let old_addr = MatchAddr::Short(0x1000 + cycle);
            let new_addr = MatchAddr::Short(0x1000 + cycle + 16);
            assert!(tbl.remove(Iid::Thread, 0xB18F, old_addr));
            assert!(!tbl.contains(Iid::Thread, 0xB18F, old_addr));
            assert_eq!(tbl.insert(Iid::Thread, 0xB18F, new_addr), Ok(true));
            assert!(tbl.contains(Iid::Thread, 0xB18F, new_addr));
            if cycle % 100 == 0 {
                assert_robin_hood_invariant(&tbl);
            }
        }
        assert_eq!(tbl.len(), 64);
        assert_robin_hood_invariant(&tbl);

        // clear_iid_short on Thread preserves Thread ext and all Zigbee entries.
        tbl.clear_iid_short(Iid::Thread);
        assert_eq!(tbl.count_iid(Iid::Thread), 16);
        assert_eq!(tbl.count_iid(Iid::Zigbee), 32);
        assert_eq!(tbl.len(), 48);
        assert_robin_hood_invariant(&tbl);
        for i in 0..16u16 {
            assert!(!tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x1000 + 1000 + i)));
            assert!(tbl.contains(
                Iid::Thread,
                0xB18F,
                MatchAddr::Ext(0x0011_2233_4455_0000 + i as u64)
            ));
            assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(0x2000 + i)));
            assert!(tbl.contains(
                Iid::Zigbee,
                0x1234,
                MatchAddr::Ext(0xAABB_CCDD_EEFF_0000 + i as u64)
            ));
        }

        // clear_iid_ext on Zigbee preserves Zigbee short and Thread ext entries.
        tbl.clear_iid_ext(Iid::Zigbee);
        assert_eq!(tbl.count_iid(Iid::Zigbee), 16);
        assert_eq!(tbl.count_iid(Iid::Thread), 16);
        assert_eq!(tbl.len(), 32);
        assert_robin_hood_invariant(&tbl);
        for i in 0..16u16 {
            assert!(!tbl.contains(
                Iid::Zigbee,
                0x1234,
                MatchAddr::Ext(0xAABB_CCDD_EEFF_0000 + i as u64)
            ));
            assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(0x2000 + i)));
            assert!(tbl.contains(
                Iid::Thread,
                0xB18F,
                MatchAddr::Ext(0x0011_2233_4455_0000 + i as u64)
            ));
        }
    }

    #[test]
    fn robin_hood_cap_256_and_over_256_fallback() {
        // Fill CAP=256 to 100% load and verify every entry + duplicate + removal.
        let mut tbl256: SourceMatchTable<256> = SourceMatchTable::new();
        for i in 0..256u16 {
            assert_eq!(
                tbl256.insert(Iid::Thread, 0xB18F, MatchAddr::Short(i)),
                Ok(true)
            );
        }
        assert_eq!(tbl256.len(), 256);
        assert_robin_hood_invariant(&tbl256);
        for i in 0..256u16 {
            assert!(tbl256.contains(Iid::Thread, 0xB18F, MatchAddr::Short(i)));
            assert_eq!(
                tbl256.insert(Iid::Thread, 0xB18F, MatchAddr::Short(i)),
                Ok(false)
            );
        }
        assert!(!tbl256.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x9999)));

        // General CAP > 256 fallback.
        let mut tbl512: SourceMatchTable<512> = SourceMatchTable::new();
        for i in 0..300u16 {
            assert_eq!(
                tbl512.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(i)),
                Ok(true)
            );
        }
        assert_robin_hood_invariant(&tbl512);
        for i in 0..300u16 {
            assert!(tbl512.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(i)));
        }
        for i in 0..150u16 {
            assert!(tbl512.remove(Iid::Zigbee, 0x1234, MatchAddr::Short(i)));
        }
        assert_robin_hood_invariant(&tbl512);
        for i in 150..300u16 {
            assert!(tbl512.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(i)));
        }
    }

    /// Helper to find `count` distinct short addresses that all hash to `target_home` in `CAP`.
    fn craft_keys_for_home<const CAP: usize>(
        iid: Iid,
        pan_id: u16,
        target_home: usize,
        count: usize,
    ) -> std::vec::Vec<MatchAddr> {
        let mut out = std::vec::Vec::with_capacity(count);
        for candidate in 0u64.. {
            let addr = if candidate <= u16::MAX as u64 {
                MatchAddr::Short(candidate as u16)
            } else {
                MatchAddr::Ext(candidate)
            };
            let slot = PackedSlot::from_key(MatchKey { iid, pan_id, addr });
            if SourceMatchTable::<CAP>::home_index(slot) == target_home {
                out.push(addr);
                if out.len() == count {
                    break;
                }
            }
        }
        out
    }

    #[test]
    fn crafted_hash_collision_wraparound_cluster_delete() {
        let mut tbl: SourceMatchTable<32> = SourceMatchTable::new();
        // Craft keys hashing to 30, 31, and 0 so the linear-probe cluster wraps 30 -> 31 -> 0 -> 1 -> 2 -> 3.
        let k30 = craft_keys_for_home::<32>(Iid::Thread, 0xB18F, 30, 3);
        let k31 = craft_keys_for_home::<32>(Iid::Thread, 0xB18F, 31, 3);
        let k0 = craft_keys_for_home::<32>(Iid::Thread, 0xB18F, 0, 2);

        for &a in k30.iter().chain(k31.iter()).chain(k0.iter()) {
            assert_eq!(tbl.insert(Iid::Thread, 0xB18F, a), Ok(true));
        }
        assert_eq!(tbl.len(), 8);
        assert_robin_hood_invariant(&tbl);

        // Delete head of cluster at home 30, then middle at home 31 across the wrap boundary.
        assert!(tbl.remove(Iid::Thread, 0xB18F, k30[0]));
        assert_robin_hood_invariant(&tbl);
        assert!(tbl.remove(Iid::Thread, 0xB18F, k31[0]));
        assert_robin_hood_invariant(&tbl);
        assert!(tbl.remove(Iid::Thread, 0xB18F, k30[1]));
        assert_robin_hood_invariant(&tbl);

        // All remaining wrapped keys must still be found and cleanly removable.
        let remaining = [k30[2], k31[1], k31[2], k0[0], k0[1]];
        for &a in &remaining {
            assert!(tbl.contains(Iid::Thread, 0xB18F, a));
        }
        for &a in &remaining {
            assert!(tbl.remove(Iid::Thread, 0xB18F, a));
            assert!(!tbl.contains(Iid::Thread, 0xB18F, a));
            assert_robin_hood_invariant(&tbl);
        }
        assert!(tbl.is_empty());
    }

    #[test]
    fn cap_512_saturated_probe_distance_ge_255_lookup_and_delete() {
        let mut tbl: SourceMatchTable<512> = SourceMatchTable::new();
        // Craft 261 keys all hashing to home = 400 (wraps past 511 -> 0 and exceeds probe dist 254!).
        let colliding = craft_keys_for_home::<512>(Iid::Thread, 0xB18F, 400, 261);
        let present = &colliding[..260];
        let absent = colliding[260];

        for &a in present {
            assert_eq!(tbl.insert(Iid::Thread, 0xB18F, a), Ok(true));
        }
        assert_eq!(tbl.len(), 260);
        // Worst-case 1-indexed probe length MUST be 260 (> 255 saturated threshold).
        assert_eq!(tbl.max_probe_len(), 260);
        assert_robin_hood_invariant(&tbl);

        // Verify lookup succeeds for all 260 keys (including dist >= 255) and returns false for absent.
        for &a in present {
            assert!(tbl.contains(Iid::Thread, 0xB18F, a));
        }
        assert!(!tbl.contains(Iid::Thread, 0xB18F, absent));

        // Remove keys before, at, and beyond the 255 probe-distance saturation boundary.
        for idx in [0usize, 128, 253, 254, 255, 258, 259] {
            assert!(tbl.remove(Iid::Thread, 0xB18F, present[idx]));
            assert!(!tbl.contains(Iid::Thread, 0xB18F, present[idx]));
            assert_robin_hood_invariant(&tbl);
        }

        // All remaining 253 keys must still be present.
        for (i, &a) in present.iter().enumerate() {
            if ![0usize, 128, 253, 254, 255, 258, 259].contains(&i) {
                assert!(tbl.contains(Iid::Thread, 0xB18F, a));
            }
        }
    }

    #[test]
    fn non_pow2_cap_200_and_degenerate_cap_0_1() {
        // Degenerate CAP = 0
        let mut tbl0: SourceMatchTable<0> = SourceMatchTable::new();
        assert_eq!(tbl0.capacity(), 0);
        assert!(tbl0.is_empty());
        assert_eq!(tbl0.max_probe_len(), 0);
        assert_eq!(
            tbl0.insert(Iid::Thread, 0xB18F, MatchAddr::Short(1)),
            Err(SrcMatchError::TableFull)
        );
        assert!(!tbl0.contains(Iid::Thread, 0xB18F, MatchAddr::Short(1)));
        assert!(!tbl0.remove(Iid::Thread, 0xB18F, MatchAddr::Short(1)));
        tbl0.clear_iid(Iid::Thread);
        tbl0.clear_all();

        // Degenerate CAP = 1
        let mut tbl1: SourceMatchTable<1> = SourceMatchTable::new();
        assert_eq!(
            tbl1.insert(Iid::Thread, 0xB18F, MatchAddr::Short(1)),
            Ok(true)
        );
        assert_eq!(
            tbl1.insert(Iid::Thread, 0xB18F, MatchAddr::Short(1)),
            Ok(false)
        );
        assert_eq!(
            tbl1.insert(Iid::Thread, 0xB18F, MatchAddr::Short(2)),
            Err(SrcMatchError::TableFull)
        );
        assert!(tbl1.contains(Iid::Thread, 0xB18F, MatchAddr::Short(1)));
        assert!(!tbl1.contains(Iid::Thread, 0xB18F, MatchAddr::Short(2)));
        assert_eq!(tbl1.max_probe_len(), 1);
        assert_robin_hood_invariant(&tbl1);
        assert!(tbl1.remove(Iid::Thread, 0xB18F, MatchAddr::Short(1)));
        assert!(tbl1.is_empty());
        assert_eq!(
            tbl1.insert(Iid::Zigbee, 0x1234, MatchAddr::Ext(0x42)),
            Ok(true)
        );
        assert_robin_hood_invariant(&tbl1);

        // Non-power-of-2 CAP = 200 (exercises fmix32 + modulo path)
        let mut tbl200: SourceMatchTable<200> = SourceMatchTable::new();
        for i in 0..200u16 {
            let iid = if i % 2 == 0 { Iid::Thread } else { Iid::Zigbee };
            let addr = if i % 3 == 0 {
                MatchAddr::Ext(0xABCD_0000_0000 + i as u64)
            } else {
                MatchAddr::Short(i)
            };
            assert_eq!(tbl200.insert(iid, 0x1234, addr), Ok(true));
        }
        assert_eq!(tbl200.len(), 200);
        assert_robin_hood_invariant(&tbl200);
        assert_eq!(
            tbl200.insert(Iid::Thread, 0x1234, MatchAddr::Short(0x9999)),
            Err(SrcMatchError::TableFull)
        );
        for i in 0..100u16 {
            let iid = if i % 2 == 0 { Iid::Thread } else { Iid::Zigbee };
            let addr = if i % 3 == 0 {
                MatchAddr::Ext(0xABCD_0000_0000 + i as u64)
            } else {
                MatchAddr::Short(i)
            };
            assert!(tbl200.remove(iid, 0x1234, addr));
        }
        assert_eq!(tbl200.len(), 100);
        assert_robin_hood_invariant(&tbl200);
        tbl200.clear_iid(Iid::Thread);
        assert_eq!(tbl200.count_iid(Iid::Thread), 0);
        assert_eq!(tbl200.count_iid(Iid::Zigbee), 50);
        assert_robin_hood_invariant(&tbl200);
    }

    #[test]
    fn ten_thousand_cycle_mixed_churn_at_90_to_100_percent_load() {
        let mut tbl: SourceMatchTable<128> = SourceMatchTable::new();
        let mut live: std::vec::Vec<(Iid, u16, MatchAddr)> = std::vec::Vec::with_capacity(128);
        let mut rng: u32 = 0x1234_5678;
        let mut next_rand = || -> u32 {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            rng
        };

        let mut next_id: u64 = 1;
        // Pre-fill to 95% load (122 / 128).
        while live.len() < 122 {
            let r = next_rand();
            let iid = if (r & 1) == 0 {
                Iid::Thread
            } else {
                Iid::Zigbee
            };
            let pan_id = if iid == Iid::Thread { 0xB18F } else { 0x1234 };
            let addr = if (r & 2) == 0 {
                MatchAddr::Short(next_id as u16)
            } else {
                MatchAddr::Ext(0x0011_2233_0000_0000 + next_id)
            };
            next_id += 1;
            assert_eq!(tbl.insert(iid, pan_id, addr), Ok(true));
            live.push((iid, pan_id, addr));
        }
        assert_robin_hood_invariant(&tbl);

        // 10,000 mixed insert/remove/duplicate/lookup cycles keeping load in [115..=128] (90%-100%).
        for cycle in 0..10_000u32 {
            let r = next_rand();
            let should_remove = live.len() >= 128 || (live.len() > 116 && (r & 1) == 0);
            if should_remove {
                let idx = (r as usize) % live.len();
                let (iid, pan_id, addr) = live.swap_remove(idx);
                assert!(tbl.remove(iid, pan_id, addr));
                assert!(!tbl.contains(iid, pan_id, addr));
            } else {
                let iid = if (r & 2) == 0 {
                    Iid::Thread
                } else {
                    Iid::Zigbee
                };
                let pan_id = if iid == Iid::Thread { 0xB18F } else { 0x1234 };
                let addr = if (r & 4) == 0 {
                    MatchAddr::Short(next_id as u16)
                } else {
                    MatchAddr::Ext(0x0011_2233_0000_0000 + next_id)
                };
                next_id += 1;
                if tbl.contains(iid, pan_id, addr) {
                    assert_eq!(tbl.insert(iid, pan_id, addr), Ok(false));
                } else {
                    assert_eq!(tbl.insert(iid, pan_id, addr), Ok(true));
                    live.push((iid, pan_id, addr));
                }
            }
            assert_eq!(tbl.len(), live.len());
            if cycle % 500 == 0 {
                assert_robin_hood_invariant(&tbl);
            }
        }

        assert_robin_hood_invariant(&tbl);
        for &(iid, pan_id, addr) in &live {
            assert!(tbl.contains(iid, pan_id, addr));
        }
    }

    #[test]
    fn mp11_per_iid_ceiling_128_protects_sibling_iid() {
        let mut tbl: SourceMatchTable<256> =
            SourceMatchTable::with_max_per_iid(MAX_SRC_MATCH_PER_IID);
        assert_eq!(tbl.max_per_iid(), 128);

        // Thread fills its 128-entry quota.
        for i in 0..128u16 {
            assert_eq!(
                tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(i)),
                Ok(true)
            );
        }
        // Idempotent re-insert of existing Thread entry succeeds with Ok(false).
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0)),
            Ok(false)
        );
        // 129th distinct Thread entry is rejected with TableFull even though 128 global slots are free.
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(128)),
            Err(SrcMatchError::TableFull)
        );
        assert_eq!(tbl.count_iid(Iid::Thread), 128);

        // Sibling Zigbee IID still gets all 128 of its own slots.
        for i in 0..128u16 {
            assert_eq!(
                tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(i)),
                Ok(true)
            );
        }
        assert_eq!(tbl.count_iid(Iid::Zigbee), 128);
        assert_eq!(tbl.len(), 256);
        assert_eq!(
            tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(128)),
            Err(SrcMatchError::TableFull)
        );
    }
}
