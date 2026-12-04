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
    total_len: usize,
}

impl<const CAP: usize> SourceMatchTable<CAP> {
    /// Creates an empty source-match table in static SRAM.
    pub const fn new() -> Self {
        Self {
            slots: [PackedSlot::EMPTY; CAP],
            counts: [0; 4],
            total_len: 0,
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
        // uninitialized or already-dropped memory. Each field is initialized exactly once via
        // `addr_of_mut!` without materializing `[PackedSlot; CAP]` on the stack.
        unsafe {
            let slots_ptr = core::ptr::addr_of_mut!((*dst).slots).cast::<PackedSlot>();
            for i in 0..CAP {
                slots_ptr.add(i).write(PackedSlot::EMPTY);
            }
            core::ptr::addr_of_mut!((*dst).counts).write([0; 4]);
            core::ptr::addr_of_mut!((*dst).total_len).write(0);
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
        if self.total_len == CAP {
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
        if CAP == 0 || self.counts[iid as usize] == 0 {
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
        if CAP == 0 || self.counts[iid as usize] == 0 {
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
        if self.counts[iid as usize] == 0 {
            return;
        }
        self.retain(|k| !(k.iid == iid && matches!(k.addr, MatchAddr::Short(_))));
    }

    /// Clears ONLY extended-address entries belonging to `iid`, compacting in place with zero tombstones.
    pub fn clear_iid_ext(&mut self, iid: Iid) {
        if self.counts[iid as usize] == 0 {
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
}
