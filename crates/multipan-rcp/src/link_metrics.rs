// SPDX-License-Identifier: MIT OR Apache-2.0
//! Thread 1.2+ Link Metrics Enh-Ack Probing (`SPINEL_PROP_RCP_ENH_ACK_PROBING`).
//!
//! Pure-Rust `#![no_std]`, zero-allocation table and IEEE 802.15.4-2015 Vendor Header IE
//! encoder for Thread 1.2+ Enhanced-ACK based Link Metrics probing (Thread Spec §4.11.3.4.4.6).
//!
//! # Spinel Property Note
//! In upstream OpenThread (`src/lib/spinel/spinel.h`), `SPINEL_PROP_RCP_ENH_ACK_PROBING` is
//! `SPINEL_PROP_RCP__BEGIN + 3 = 0x0803` (`2051`) — NOT `0x1305` (which is
//! `SPINEL_PROP_MAC_SRC_MATCH_EXTENDED_ADDRESSES`).
//!
//! Its `PROP_VALUE_SET` payload uses Spinel datatype `SEC` (11 bytes):
//! - `S`: `short_addr` (`u16`, little-endian; `0xFFFE` = invalid/unused, `0xFFFF` = broadcast)
//! - `E`: `ext_addr` (8-byte IEEE EUI-64, big-endian, matching `decode_eui64_be`)
//! - `C`: `metrics_flags` (`u8` bitmask: bit 0 = `PDU_COUNT`, bit 1 = `LQI`,
//!   bit 2 = `LINK_MARGIN`, bit 3 = `RSSI`; `0` clears the peer entry)
//!
//! # Wire Format (IEEE 802.15.4-2015 Vendor Header IE)
//! - Bytes `0..2`: Header IE descriptor (`u16` LE):
//!   - Bits `0..=6`: Content length (`4 + metric_count`, i.e. `5..=7` bytes)
//!   - Bits `7..=14`: Element ID = `0x00` (Vendor Specific Header IE, Table 7-7)
//!   - Bit `15`: Type = `0` (Header IE)
//! - Bytes `2..5`: Thread Vendor OUI `[0x9B, 0xB8, 0xEA]` (`0xEAB89B` LSB-first)
//! - Byte `5`: Thread Vendor IE Subtype `0x00` (Enh-Ack Probing / Link Metrics)
//! - Bytes `6..6+k`: Requested metric values in canonical order (`LQI`, `LINK_MARGIN`, `RSSI`)

use ieee802154_core::frame::Addr;
use ieee802154_core::spinel::decode_eui64_be;

/// OpenThread `SPINEL_PROP_RCP_ENH_ACK_PROBING` (`SPINEL_PROP_RCP__BEGIN + 3 = 0x0803` / `2051`).
pub const SPINEL_PROP_RCP_ENH_ACK_PROBING: u32 = 0x0803;

/// Exact Spinel `PROP_VALUE_SET` payload length for `SPINEL_PROP_RCP_ENH_ACK_PROBING`
/// (`S` u16 LE + `E` 8-byte EUI-64 + `C` u8 flags = 11 bytes).
pub const SPINEL_ENH_ACK_PROBING_PAYLOAD_LEN: usize = 11;

/// IEEE 802.15.4-2015 Header IE Element ID for Vendor Specific Header IE (Table 7-7).
pub const IE_ID_VENDOR_SPECIFIC: u8 = 0x00;

/// Thread Group Vendor OUI (`0xEAB89B`), transmitted LSB-first on the wire.
pub const THREAD_VENDOR_OUI: [u8; 3] = [0x9B, 0xB8, 0xEA];

/// Thread Vendor Header IE subtype for Enh-Ack Probing Link Metrics.
pub const THREAD_IE_SUBTYPE_LINK_METRICS: u8 = 0x00;

/// Maximum encoded Vendor Header IE content length (3 B OUI + 1 B subtype + 3 B metrics).
pub const MAX_ENH_ACK_PROBING_IE_CONTENT_LEN: usize = 7;

/// Maximum encoded Vendor Header IE total length (2 B IE descriptor + 7 B content).
pub const MAX_ENH_ACK_PROBING_IE_LEN: usize = 2 + MAX_ENH_ACK_PROBING_IE_CONTENT_LEN;

/// Default concurrent probed peer capacity (~256 B SRAM).
pub const DEFAULT_LINK_METRICS_CAPACITY: usize = 16;

/// IEEE 802.15.4 invalid/unassigned short address (`0xFFFE`).
pub const SHORT_ADDR_INVALID: u16 = 0xFFFE;

/// IEEE 802.15.4 broadcast short address (`0xFFFF`).
pub const SHORT_ADDR_BROADCAST: u16 = 0xFFFF;

/// Default 2.4 GHz O-QPSK receiver noise floor (dBm) when no dynamic floor is supplied.
pub const DEFAULT_NOISE_FLOOR_DBM: i8 = -100;

/// Spinel `SPINEL_THREAD_LINK_METRIC_PDU_COUNT` (`1 << 0`).
pub const SPINEL_THREAD_LINK_METRIC_PDU_COUNT: u8 = 1 << 0;
/// Spinel `SPINEL_THREAD_LINK_METRIC_LQI` (`1 << 1`).
pub const SPINEL_THREAD_LINK_METRIC_LQI: u8 = 1 << 1;
/// Spinel `SPINEL_THREAD_LINK_METRIC_LINK_MARGIN` (`1 << 2`).
pub const SPINEL_THREAD_LINK_METRIC_LINK_MARGIN: u8 = 1 << 2;
/// Spinel `SPINEL_THREAD_LINK_METRIC_RSSI` (`1 << 3`).
pub const SPINEL_THREAD_LINK_METRIC_RSSI: u8 = 1 << 3;

/// Errors returned by Link Metrics Enh-Ack probing parsing, table ops, or IE encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkMetricsError {
    /// Spinel payload length is not [`SPINEL_ENH_ACK_PROBING_PAYLOAD_LEN`] (11 bytes).
    InvalidPayloadLength,
    /// Reserved bit(s) (`0xF0`) set in `metrics_flags`.
    InvalidFlags,
    /// Metric flag is unsupported for Enh-Ack probing (e.g. `PDU_COUNT` set, or no
    /// Enh-Ack metrics requested when encoding an IE).
    UnsupportedMetric,
    /// Neither a valid unicast short address nor a non-zero extended address was provided.
    InvalidAddress,
    /// Probing table is full (`N` concurrent peers already active).
    TableFull,
    /// Caller output buffer is too small for the encoded Vendor Header IE.
    BufferTooSmall,
}

impl core::fmt::Display for LinkMetricsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidPayloadLength => {
                f.write_str("invalid SPINEL_PROP_RCP_ENH_ACK_PROBING payload length")
            }
            Self::InvalidFlags => f.write_str("reserved bits set in Link Metrics flags"),
            Self::UnsupportedMetric => f.write_str("metric unsupported for Thread Enh-Ack probing"),
            Self::InvalidAddress => f.write_str("no valid short or extended peer address"),
            Self::TableFull => f.write_str("Link Metrics Enh-Ack probing table is full"),
            Self::BufferTooSmall => {
                f.write_str("output buffer too small for Link Metrics Vendor Header IE")
            }
        }
    }
}

impl core::error::Error for LinkMetricsError {}

/// Bitmask of Thread Link Metrics flags (`SPINEL_THREAD_LINK_METRIC_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct LinkMetricsFlags(u8);

impl LinkMetricsFlags {
    /// No metrics requested (used in `SPINEL_PROP_RCP_ENH_ACK_PROBING` to clear a peer).
    pub const EMPTY: Self = Self(0);
    /// `SPINEL_THREAD_LINK_METRIC_PDU_COUNT` (`bit 0`).
    pub const PDU_COUNT: Self = Self(SPINEL_THREAD_LINK_METRIC_PDU_COUNT);
    /// `SPINEL_THREAD_LINK_METRIC_LQI` (`bit 1`).
    pub const LQI: Self = Self(SPINEL_THREAD_LINK_METRIC_LQI);
    /// `SPINEL_THREAD_LINK_METRIC_LINK_MARGIN` (`bit 2`).
    pub const LINK_MARGIN: Self = Self(SPINEL_THREAD_LINK_METRIC_LINK_MARGIN);
    /// `SPINEL_THREAD_LINK_METRIC_RSSI` (`bit 3`).
    pub const RSSI: Self = Self(SPINEL_THREAD_LINK_METRIC_RSSI);

    /// Mask of all defined `SPINEL_THREAD_LINK_METRIC_*` bits (`0x0F`).
    pub const VALID_MASK: u8 = SPINEL_THREAD_LINK_METRIC_PDU_COUNT
        | SPINEL_THREAD_LINK_METRIC_LQI
        | SPINEL_THREAD_LINK_METRIC_LINK_MARGIN
        | SPINEL_THREAD_LINK_METRIC_RSSI;

    /// Construct from raw Spinel flags byte, rejecting reserved bits (`0xF0`).
    #[inline]
    pub const fn from_bits(raw: u8) -> Result<Self, LinkMetricsError> {
        if (raw & !Self::VALID_MASK) != 0 {
            return Err(LinkMetricsError::InvalidFlags);
        }
        Ok(Self(raw))
    }

    /// Return the raw Spinel flags byte.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Combine two flag sets (bitwise OR).
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if no metric bits are set (`0`).
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if `PDU_COUNT` (`bit 0`) is set.
    #[inline]
    pub const fn pdu_count(self) -> bool {
        (self.0 & SPINEL_THREAD_LINK_METRIC_PDU_COUNT) != 0
    }

    /// Returns `true` if `LQI` (`bit 1`) is set.
    #[inline]
    pub const fn lqi(self) -> bool {
        (self.0 & SPINEL_THREAD_LINK_METRIC_LQI) != 0
    }

    /// Returns `true` if `LINK_MARGIN` (`bit 2`) is set.
    #[inline]
    pub const fn link_margin(self) -> bool {
        (self.0 & SPINEL_THREAD_LINK_METRIC_LINK_MARGIN) != 0
    }

    /// Returns `true` if `RSSI` (`bit 3`) is set.
    #[inline]
    pub const fn rssi(self) -> bool {
        (self.0 & SPINEL_THREAD_LINK_METRIC_RSSI) != 0
    }

    /// Number of Enh-Ack metric bytes (`LQI`, `LINK_MARGIN`, `RSSI`: `0..=3`).
    #[inline]
    pub const fn enh_ack_metric_count(self) -> usize {
        (self.lqi() as usize) + (self.link_margin() as usize) + (self.rssi() as usize)
    }

    /// Encoded Vendor Header IE content length (`4 + enh_ack_metric_count()`).
    #[inline]
    pub const fn ie_content_len(self) -> usize {
        4 + self.enh_ack_metric_count()
    }

    /// Encoded Vendor Header IE total length including 2-byte descriptor
    /// (`6 + enh_ack_metric_count()`).
    #[inline]
    pub const fn ie_total_len(self) -> usize {
        2 + self.ie_content_len()
    }
}

/// Decoded `SPINEL_PROP_RCP_ENH_ACK_PROBING` (`SEC`) configuration payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnhAckProbingConfig {
    /// Peer IEEE 802.15.4 short address (`0xFFFE` = invalid/unused).
    pub short_addr: u16,
    /// Peer IEEE 802.15.4 extended address (EUI-64, big-endian wire order decoded to `u64`).
    pub ext_addr: u64,
    /// Requested Link Metrics flags (`LinkMetricsFlags::EMPTY` clears the peer).
    pub flags: LinkMetricsFlags,
}

impl EnhAckProbingConfig {
    /// Parse a Spinel `PROP_VALUE_SET` payload (`S` u16 LE + `E` 8-byte BE EUI-64 + `C` u8 flags).
    #[inline]
    pub fn from_spinel_payload(payload: &[u8]) -> Result<Self, LinkMetricsError> {
        if payload.len() != SPINEL_ENH_ACK_PROBING_PAYLOAD_LEN {
            return Err(LinkMetricsError::InvalidPayloadLength);
        }
        let short_addr = u16::from_le_bytes([payload[0], payload[1]]);
        let ext_addr =
            decode_eui64_be(&payload[2..10]).map_err(|_| LinkMetricsError::InvalidPayloadLength)?;
        let flags = LinkMetricsFlags::from_bits(payload[10])?;
        Ok(Self {
            short_addr,
            ext_addr,
            flags,
        })
    }
}

/// Measured RX radio sample used to populate an Enh-Ack Link Metrics Vendor Header IE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkMetricsSample {
    /// Received frame Link Quality Indicator (`0..=255`).
    pub lqi: u8,
    /// Received frame RSSI in dBm (typical 2.4 GHz range `-128..=0`).
    pub rssi_dbm: i8,
    /// Receiver noise floor in dBm (e.g. [`DEFAULT_NOISE_FLOOR_DBM`] = `-100`).
    pub noise_floor_dbm: i8,
}

/// Scale Link Margin (`rssi_dbm - noise_floor_dbm`, clamped to `0..=130` dB)
/// linearly onto `0..=255` per Thread 1.2+ Spec §4.11.3.4.4.6.
#[inline]
pub const fn scale_link_margin(rssi_dbm: i8, noise_floor_dbm: i8) -> u8 {
    let raw = (rssi_dbm as i32) - (noise_floor_dbm as i32);
    let clamped = if raw <= 0 {
        0u32
    } else if raw >= 130 {
        130u32
    } else {
        raw as u32
    };
    ((clamped * 255) / 130) as u8
}

/// Scale RSSI (`rssi_dbm`, clamped to `-130..=0` dBm) linearly onto `0..=255`
/// per Thread 1.2+ Spec §4.11.3.4.4.6: `(rssi + 130) * 255 / 130`.
#[inline]
pub const fn scale_rssi(rssi_dbm: i8) -> u8 {
    let raw = (rssi_dbm as i32) + 130;
    let clamped = if raw <= 0 {
        0u32
    } else if raw >= 130 {
        130u32
    } else {
        raw as u32
    };
    ((clamped * 255) / 130) as u8
}

/// Encode ONLY the Vendor Header IE content (without the 2-byte Header IE descriptor):
/// `[0x9B, 0xB8, 0xEA, 0x00, <requested metrics...>]`.
///
/// Useful when passing `HeaderIe::Unknown { element_id: IE_ID_VENDOR_SPECIFIC, data }`
/// to an external IEEE 802.15.4 frame builder.
///
/// Returns the number of content bytes written (`5..=7`).
#[inline]
pub fn encode_enh_ack_probing_ie_content(
    flags: LinkMetricsFlags,
    sample: LinkMetricsSample,
    out: &mut [u8],
) -> Result<usize, LinkMetricsError> {
    if flags.pdu_count() || flags.enh_ack_metric_count() == 0 {
        return Err(LinkMetricsError::UnsupportedMetric);
    }
    let content_len = flags.ie_content_len();
    if out.len() < content_len {
        return Err(LinkMetricsError::BufferTooSmall);
    }

    out[0] = THREAD_VENDOR_OUI[0];
    out[1] = THREAD_VENDOR_OUI[1];
    out[2] = THREAD_VENDOR_OUI[2];
    out[3] = THREAD_IE_SUBTYPE_LINK_METRICS;

    let mut pos = 4usize;
    if flags.lqi() {
        out[pos] = sample.lqi;
        pos += 1;
    }
    if flags.link_margin() {
        out[pos] = scale_link_margin(sample.rssi_dbm, sample.noise_floor_dbm);
        pos += 1;
    }
    if flags.rssi() {
        out[pos] = scale_rssi(sample.rssi_dbm);
        pos += 1;
    }
    Ok(pos)
}

/// Encode a complete IEEE 802.15.4-2015 Vendor Header IE (2-byte descriptor + Thread OUI
/// + subtype `0x00` + requested metrics) into `out`.
///
/// Returns the total number of bytes written (`7..=9`).
#[inline]
pub fn encode_enh_ack_probing_ie(
    flags: LinkMetricsFlags,
    sample: LinkMetricsSample,
    out: &mut [u8],
) -> Result<usize, LinkMetricsError> {
    if flags.pdu_count() || flags.enh_ack_metric_count() == 0 {
        return Err(LinkMetricsError::UnsupportedMetric);
    }
    let total_len = flags.ie_total_len();
    if out.len() < total_len {
        return Err(LinkMetricsError::BufferTooSmall);
    }
    let content_len = encode_enh_ack_probing_ie_content(flags, sample, &mut out[2..])?;
    // IEEE 802.15.4-2015 Header IE descriptor:
    // bits 0..=6 = content_len, bits 7..=14 = Element ID (0x00), bit 15 = Type (0 = Header IE).
    let desc: u16 = ((content_len as u16) & 0x007F) | ((IE_ID_VENDOR_SPECIFIC as u16) << 7);
    let desc_le = desc.to_le_bytes();
    out[0] = desc_le[0];
    out[1] = desc_le[1];
    Ok(2 + content_len)
}

#[inline]
const fn is_valid_unicast_short(short_addr: u16) -> bool {
    short_addr != SHORT_ADDR_INVALID && short_addr != SHORT_ADDR_BROADCAST
}

/// Compact 16-byte entry in [`LinkMetricsTable`].
///
/// An entry is occupied iff `!self.flags.is_empty()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LinkMetricsEntry {
    ext_addr: u64,
    short_addr: u16,
    flags: LinkMetricsFlags,
}

impl LinkMetricsEntry {
    const EMPTY: Self = Self {
        ext_addr: 0,
        short_addr: SHORT_ADDR_INVALID,
        flags: LinkMetricsFlags::EMPTY,
    };

    #[inline]
    const fn is_occupied(&self) -> bool {
        !self.flags.is_empty()
    }

    #[inline]
    const fn matches_pair(&self, short_addr: Option<u16>, ext_addr: Option<u64>) -> bool {
        if !self.is_occupied() {
            return false;
        }
        if let Some(ext) = ext_addr {
            if ext != 0 && self.ext_addr != 0 {
                return self.ext_addr == ext;
            }
        }
        if let Some(short) = short_addr {
            if is_valid_unicast_short(short) && self.short_addr == short {
                return true;
            }
        }
        false
    }
}

/// Fixed-capacity, `#![no_std]`, zero-allocation table of peers configured for
/// Thread 1.2+ Link Metrics Enh-Ack probing (`SPINEL_PROP_RCP_ENH_ACK_PROBING`).
///
/// With the default `N = 16`, the backing array occupies 256 bytes of contiguous SRAM
/// and performs O(N) lookups in a single cache line sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkMetricsTable<const N: usize = DEFAULT_LINK_METRICS_CAPACITY> {
    entries: [LinkMetricsEntry; N],
    count: usize,
}

impl<const N: usize> Default for LinkMetricsTable<N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LinkMetricsTable<N> {
    /// Create an empty probing table.
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: [LinkMetricsEntry::EMPTY; N],
            count: 0,
        }
    }

    /// Maximum number of concurrent probed peers supported (`N`).
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Number of currently active probed peers.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no peers are currently configured for Enh-Ack probing.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Remove all entries (e.g. on Thread IID soft-reset).
    #[inline]
    pub fn clear(&mut self) {
        self.entries = [LinkMetricsEntry::EMPTY; N];
        self.count = 0;
    }

    /// Configure, update, or clear Enh-Ack probing for a peer.
    ///
    /// - When `flags.is_empty()` (`0`), removes any matching peer entry and returns
    ///   `Ok(true)` if an entry was removed or `Ok(false)` if none existed.
    /// - When `flags` is non-empty, rejects `PDU_COUNT` with [`LinkMetricsError::UnsupportedMetric`],
    ///   updates an existing matching entry in place (returning `Ok(false)`), or inserts
    ///   into a free slot (returning `Ok(true)`).
    pub fn configure(
        &mut self,
        short_addr: u16,
        ext_addr: u64,
        flags: LinkMetricsFlags,
    ) -> Result<bool, LinkMetricsError> {
        let short_opt = is_valid_unicast_short(short_addr).then_some(short_addr);
        let ext_opt = (ext_addr != 0).then_some(ext_addr);
        if short_opt.is_none() && ext_opt.is_none() {
            return Err(LinkMetricsError::InvalidAddress);
        }

        if flags.is_empty() {
            let mut ext_match_idx: Option<usize> = None;
            let mut short_match_idx: Option<usize> = None;
            for (idx, slot) in self.entries.iter().enumerate() {
                if !slot.is_occupied() {
                    continue;
                }
                if ext_match_idx.is_none()
                    && ext_opt.is_some_and(|ext| slot.ext_addr != 0 && slot.ext_addr == ext)
                {
                    ext_match_idx = Some(idx);
                } else if short_match_idx.is_none()
                    && short_opt.is_some_and(|short| slot.short_addr == short)
                    && (ext_opt.is_none() || slot.ext_addr == 0)
                {
                    short_match_idx = Some(idx);
                }
            }
            if let Some(idx) = ext_match_idx.or(short_match_idx) {
                self.entries[idx] = LinkMetricsEntry::EMPTY;
                self.count -= 1;
                return Ok(true);
            }
            return Ok(false);
        }

        if flags.pdu_count() || flags.enh_ack_metric_count() == 0 {
            return Err(LinkMetricsError::UnsupportedMetric);
        }

        // First scan for an existing matching peer to update in place (preventing duplicates).
        // Exact `ext_addr` match always takes precedence over a short-only match.
        let mut ext_match_idx: Option<usize> = None;
        let mut short_match_idx: Option<usize> = None;
        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.entries.iter().enumerate() {
            if !slot.is_occupied() {
                if free_idx.is_none() {
                    free_idx = Some(idx);
                }
                continue;
            }
            if ext_match_idx.is_none()
                && ext_opt.is_some_and(|ext| slot.ext_addr != 0 && slot.ext_addr == ext)
            {
                ext_match_idx = Some(idx);
            } else if short_match_idx.is_none()
                && short_opt.is_some_and(|short| slot.short_addr == short)
                && (ext_opt.is_none() || slot.ext_addr == 0)
            {
                short_match_idx = Some(idx);
            }
        }
        let matched_idx = ext_match_idx.or(short_match_idx);

        let (target_idx, inserted) = if let Some(idx) = matched_idx {
            self.entries[idx].short_addr = short_addr;
            self.entries[idx].ext_addr = ext_addr;
            self.entries[idx].flags = flags;
            (idx, false)
        } else {
            let Some(idx) = free_idx else {
                return Err(LinkMetricsError::TableFull);
            };
            self.entries[idx] = LinkMetricsEntry {
                ext_addr,
                short_addr,
                flags,
            };
            self.count += 1;
            (idx, true)
        };

        // Scrub any reassigned unicast short_addr or duplicate ext_addr from other
        // occupied slots so lookups never collide and no zombie slot is leaked.
        for (idx, slot) in self.entries.iter_mut().enumerate() {
            if idx == target_idx || !slot.is_occupied() {
                continue;
            }
            if ext_opt.is_some_and(|ext| slot.ext_addr != 0 && slot.ext_addr == ext) {
                *slot = LinkMetricsEntry::EMPTY;
                self.count -= 1;
                continue;
            }
            if short_opt.is_some_and(|short| slot.short_addr == short) {
                slot.short_addr = SHORT_ADDR_INVALID;
                if slot.ext_addr == 0 {
                    *slot = LinkMetricsEntry::EMPTY;
                    self.count -= 1;
                }
            }
        }

        Ok(inserted)
    }

    /// Parse and apply a raw `SPINEL_PROP_RCP_ENH_ACK_PROBING` `PROP_VALUE_SET` payload.
    ///
    /// Returns `Ok(true)` if an entry was inserted or removed, `Ok(false)` if updated in place
    /// or clearing a non-existent peer.
    #[inline]
    pub fn handle_spinel_set(&mut self, payload: &[u8]) -> Result<bool, LinkMetricsError> {
        let cfg = EnhAckProbingConfig::from_spinel_payload(payload)?;
        self.configure(cfg.short_addr, cfg.ext_addr, cfg.flags)
    }

    /// Look up configured Link Metrics flags by optional `(short_addr, ext_addr)` in O(N).
    #[inline]
    pub fn lookup(
        &self,
        short_addr: Option<u16>,
        ext_addr: Option<u64>,
    ) -> Option<LinkMetricsFlags> {
        if self.count == 0 {
            return None;
        }
        for slot in &self.entries {
            if slot.matches_pair(short_addr, ext_addr) {
                return Some(slot.flags);
            }
        }
        None
    }

    /// Look up configured Link Metrics flags directly by an IEEE 802.15.4 source [`Addr`].
    #[inline]
    pub fn lookup_addr(&self, src_addr: Addr) -> Option<LinkMetricsFlags> {
        match src_addr {
            Addr::Short(s) => self.lookup(Some(s), None),
            Addr::Extended(e) => self.lookup(None, Some(e)),
            Addr::None => None,
        }
    }

    /// Look up `src_addr` and, if probed, encode the complete IEEE 802.15.4-2015 Vendor
    /// Header IE into `out`.
    ///
    /// Returns `Ok(None)` if `src_addr` is not probed, or `Ok(Some(len))` with the number
    /// of IE bytes written (`7..=9`).
    #[inline]
    pub fn encode_enh_ack_ie_for_addr(
        &self,
        src_addr: Addr,
        sample: LinkMetricsSample,
        out: &mut [u8],
    ) -> Result<Option<usize>, LinkMetricsError> {
        let Some(flags) = self.lookup_addr(src_addr) else {
            return Ok(None);
        };
        encode_enh_ack_probing_ie(flags, sample, out).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_spinel_payload(short_addr: u16, ext_addr: u64, flags: u8) -> [u8; 11] {
        let mut buf = [0u8; 11];
        buf[0..2].copy_from_slice(&short_addr.to_le_bytes());
        buf[2..10].copy_from_slice(&ext_addr.to_be_bytes());
        buf[10] = flags;
        buf
    }

    #[test]
    fn entry_and_table_sram_footprint_are_compact() {
        assert_eq!(core::mem::size_of::<LinkMetricsEntry>(), 16);
        assert_eq!(
            core::mem::size_of::<[LinkMetricsEntry; DEFAULT_LINK_METRICS_CAPACITY]>(),
            256
        );
    }

    #[test]
    fn parse_spinel_payload_valid_and_invalid() {
        let ext: u64 = 0x1122_3344_5566_7788;
        let payload = make_spinel_payload(
            0x1234,
            ext,
            SPINEL_THREAD_LINK_METRIC_LQI | SPINEL_THREAD_LINK_METRIC_RSSI,
        );
        let cfg = EnhAckProbingConfig::from_spinel_payload(&payload).unwrap();
        assert_eq!(cfg.short_addr, 0x1234);
        assert_eq!(cfg.ext_addr, ext);
        assert!(cfg.flags.lqi());
        assert!(!cfg.flags.link_margin());
        assert!(cfg.flags.rssi());
        assert!(!cfg.flags.pdu_count());

        // Short / oversized payloads rejected.
        assert_eq!(
            EnhAckProbingConfig::from_spinel_payload(&payload[..10]),
            Err(LinkMetricsError::InvalidPayloadLength)
        );
        let mut too_long = [0u8; 12];
        too_long[..11].copy_from_slice(&payload);
        assert_eq!(
            EnhAckProbingConfig::from_spinel_payload(&too_long),
            Err(LinkMetricsError::InvalidPayloadLength)
        );

        // Reserved flag bits (0xF0) rejected.
        let bad_flags = make_spinel_payload(0x1234, ext, 0x10);
        assert_eq!(
            EnhAckProbingConfig::from_spinel_payload(&bad_flags),
            Err(LinkMetricsError::InvalidFlags)
        );
    }

    #[test]
    fn scaling_formulas_match_thread_spec() {
        // Link Margin: (rssi - noise_floor) clamped to [0, 130], scaled * 255 / 130.
        assert_eq!(scale_link_margin(-100, -100), 0);
        assert_eq!(scale_link_margin(-120, -100), 0); // negative margin clamps to 0
        assert_eq!(scale_link_margin(-35, -100), 127); // 65 * 255 / 130 = 127
        assert_eq!(scale_link_margin(30, -100), 255); // 130 * 255 / 130 = 255
        assert_eq!(scale_link_margin(50, -100), 255); // >130 clamps to 255
        assert_eq!(scale_link_margin(-60, -100), ((40u32 * 255) / 130) as u8);

        // RSSI: (rssi + 130) clamped to [0, 130], scaled * 255 / 130.
        assert_eq!(scale_rssi(0), 255);
        assert_eq!(scale_rssi(10), 255); // >0 dBm clamps to 0 dBm -> 255
        assert_eq!(scale_rssi(127), 255); // OT_RADIO_RSSI_INVALID clamps cleanly
        assert_eq!(scale_rssi(-65), 127); // 65 * 255 / 130 = 127
        assert_eq!(scale_rssi(-128), ((2u32 * 255) / 130) as u8);
        assert_eq!(scale_rssi(-80), ((50u32 * 255) / 130) as u8);
    }

    #[test]
    fn table_insert_update_lookup_clear_and_capacity() {
        let mut tbl: LinkMetricsTable<4> = LinkMetricsTable::new();
        assert!(tbl.is_empty());
        assert_eq!(tbl.capacity(), 4);

        let ext1: u64 = 0xAA00_0000_0000_0001;
        let ext2: u64 = 0xAA00_0000_0000_0002;
        let ext3: u64 = 0xAA00_0000_0000_0003;
        let ext4: u64 = 0xAA00_0000_0000_0004;
        let ext5: u64 = 0xAA00_0000_0000_0005;

        // Insert via Spinel payload.
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                0x1001,
                ext1,
                SPINEL_THREAD_LINK_METRIC_LQI | SPINEL_THREAD_LINK_METRIC_RSSI,
            )),
            Ok(true)
        );
        assert_eq!(tbl.len(), 1);

        // Lookup by short addr, ext addr, and Addr enum.
        let expected = LinkMetricsFlags::LQI.union(LinkMetricsFlags::RSSI);
        assert_eq!(tbl.lookup(Some(0x1001), None), Some(expected));
        assert_eq!(tbl.lookup(None, Some(ext1)), Some(expected));
        assert_eq!(tbl.lookup_addr(Addr::Short(0x1001)), Some(expected));
        assert_eq!(tbl.lookup_addr(Addr::Extended(ext1)), Some(expected));
        assert_eq!(tbl.lookup_addr(Addr::None), None);
        assert_eq!(tbl.lookup_addr(Addr::Short(SHORT_ADDR_INVALID)), None);
        assert_eq!(tbl.lookup_addr(Addr::Short(SHORT_ADDR_BROADCAST)), None);

        // Update existing peer in place (no duplicate, short addr updated).
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                0x2001,
                ext1,
                SPINEL_THREAD_LINK_METRIC_LINK_MARGIN,
            )),
            Ok(false)
        );
        assert_eq!(tbl.len(), 1);
        assert_eq!(tbl.lookup_addr(Addr::Short(0x1001)), None);
        assert_eq!(
            tbl.lookup_addr(Addr::Short(0x2001)),
            Some(LinkMetricsFlags::LINK_MARGIN)
        );

        // PDU_COUNT rejected for Enh-Ack probing.
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                0x1002,
                ext2,
                SPINEL_THREAD_LINK_METRIC_PDU_COUNT | SPINEL_THREAD_LINK_METRIC_LQI,
            )),
            Err(LinkMetricsError::UnsupportedMetric)
        );

        // Invalid address (0xFFFE + ext=0) rejected.
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                SHORT_ADDR_INVALID,
                0,
                SPINEL_THREAD_LINK_METRIC_LQI,
            )),
            Err(LinkMetricsError::InvalidAddress)
        );

        // Fill remaining 3 slots (including ext-only peer with short_addr = 0xFFFE).
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                SHORT_ADDR_INVALID,
                ext2,
                SPINEL_THREAD_LINK_METRIC_LQI,
            )),
            Ok(true)
        );
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                0x1003,
                ext3,
                SPINEL_THREAD_LINK_METRIC_RSSI,
            )),
            Ok(true)
        );
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                0x1004,
                ext4,
                SPINEL_THREAD_LINK_METRIC_LINK_MARGIN,
            )),
            Ok(true)
        );
        assert_eq!(tbl.len(), 4);

        // 5th distinct peer returns TableFull.
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                0x1005,
                ext5,
                SPINEL_THREAD_LINK_METRIC_LQI,
            )),
            Err(LinkMetricsError::TableFull)
        );

        // Lookup of 0xFFFE must NOT match ext2's entry!
        assert_eq!(tbl.lookup_addr(Addr::Short(SHORT_ADDR_INVALID)), None);
        assert_eq!(
            tbl.lookup_addr(Addr::Extended(ext2)),
            Some(LinkMetricsFlags::LQI)
        );

        // flags == 0 clears the peer entry and frees the slot.
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(0x1003, ext3, 0)),
            Ok(true)
        );
        assert_eq!(tbl.len(), 3);
        assert_eq!(tbl.lookup_addr(Addr::Short(0x1003)), None);
        assert_eq!(tbl.lookup_addr(Addr::Extended(ext3)), None);

        // Clearing a non-existent peer is idempotent and returns Ok(false).
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(0x1003, ext3, 0)),
            Ok(false)
        );

        // Freed slot can now accept ext5.
        assert_eq!(
            tbl.handle_spinel_set(&make_spinel_payload(
                0x1005,
                ext5,
                SPINEL_THREAD_LINK_METRIC_LQI,
            )),
            Ok(true)
        );
        assert_eq!(tbl.len(), 4);

        // Table clear resets all entries.
        tbl.clear();
        assert!(tbl.is_empty());
        assert_eq!(tbl.lookup_addr(Addr::Extended(ext1)), None);
    }

    #[test]
    fn vendor_header_ie_encoding_exact_wire_bytes() {
        let mut tbl: LinkMetricsTable = LinkMetricsTable::new();
        let peer_ext: u64 = 0x0011_2233_4455_6677;
        let flags = SPINEL_THREAD_LINK_METRIC_LQI
            | SPINEL_THREAD_LINK_METRIC_LINK_MARGIN
            | SPINEL_THREAD_LINK_METRIC_RSSI;
        tbl.handle_spinel_set(&make_spinel_payload(0x4200, peer_ext, flags))
            .unwrap();

        let sample = LinkMetricsSample {
            lqi: 210,
            rssi_dbm: -65,
            noise_floor_dbm: -100,
        };
        let expected_margin = scale_link_margin(-65, -100); // 35 * 255 / 130 = 68
        let expected_rssi = scale_rssi(-65); // 65 * 255 / 130 = 127
        assert_eq!(expected_margin, 68);
        assert_eq!(expected_rssi, 127);

        let mut buf = [0u8; MAX_ENH_ACK_PROBING_IE_LEN];
        let written = tbl
            .encode_enh_ack_ie_for_addr(Addr::Short(0x4200), sample, &mut buf)
            .unwrap()
            .unwrap();

        // 2 B Header IE descriptor (len=7, elem_id=0x00, type=0 -> 0x0007 LE = [0x07, 0x00])
        // + 3 B Thread OUI [0x9B, 0xB8, 0xEA]
        // + 1 B Subtype [0x00]
        // + 3 B Metrics [LQI=210, Margin=68, RSSI=127]
        assert_eq!(written, 9);
        assert_eq!(
            &buf[..written],
            &[0x07, 0x00, 0x9B, 0xB8, 0xEA, 0x00, 210, 68, 127]
        );

        // Single metric (Link Margin only): len=5 -> descriptor [0x05, 0x00], total 7 bytes.
        let mut buf_single = [0u8; 7];
        let n_single =
            encode_enh_ack_probing_ie(LinkMetricsFlags::LINK_MARGIN, sample, &mut buf_single)
                .unwrap();
        assert_eq!(n_single, 7);
        assert_eq!(
            &buf_single[..n_single],
            &[0x05, 0x00, 0x9B, 0xB8, 0xEA, 0x00, 68]
        );

        // Unprobed peer returns Ok(None).
        assert_eq!(
            tbl.encode_enh_ack_ie_for_addr(Addr::Short(0x9999), sample, &mut buf),
            Ok(None)
        );

        // Undersized output buffer returns BufferTooSmall.
        let mut tiny = [0u8; 6];
        assert_eq!(
            encode_enh_ack_probing_ie(LinkMetricsFlags::LINK_MARGIN, sample, &mut tiny),
            Err(LinkMetricsError::BufferTooSmall)
        );

        // Empty or PDU_COUNT flags cannot encode an Enh-Ack IE.
        assert_eq!(
            encode_enh_ack_probing_ie(LinkMetricsFlags::EMPTY, sample, &mut buf),
            Err(LinkMetricsError::UnsupportedMetric)
        );
        assert_eq!(
            encode_enh_ack_probing_ie(LinkMetricsFlags::PDU_COUNT, sample, &mut buf),
            Err(LinkMetricsError::UnsupportedMetric)
        );
    }

    #[test]
    fn w6_02_strict_ext_addr_match_and_reassigned_short_addr_scrub() {
        let mut tbl: LinkMetricsTable<8> = LinkMetricsTable::new();
        let peer_a_ext = 0x1111_2222_3333_4444u64;
        let peer_b_ext = 0x5555_6666_7777_8888u64;

        // Peer A registered with short 0x1001 + ext A.
        assert_eq!(
            tbl.configure(0x1001, peer_a_ext, LinkMetricsFlags::RSSI),
            Ok(true)
        );
        assert_eq!(tbl.len(), 1);

        // Peer B gets reassigned short 0x1001 with distinct ext B:
        // MUST insert a new entry (not overwrite Peer A!) and scrub 0x1001 from Peer A.
        assert_eq!(
            tbl.configure(0x1001, peer_b_ext, LinkMetricsFlags::LQI),
            Ok(true)
        );
        assert_eq!(tbl.len(), 2);

        // Short-only lookup for 0x1001 must resolve strictly to Peer B (LQI), not Peer A.
        assert_eq!(tbl.lookup(Some(0x1001), None), Some(LinkMetricsFlags::LQI));
        // Extended lookup for Peer A still resolves to Peer A (RSSI).
        assert_eq!(
            tbl.lookup(None, Some(peer_a_ext)),
            Some(LinkMetricsFlags::RSSI)
        );
        // Pair lookup with Peer A's ext and reassigned short 0x1001 matches strictly on ext A.
        assert_eq!(
            tbl.lookup(Some(0x1001), Some(peer_a_ext)),
            Some(LinkMetricsFlags::RSSI)
        );
        // Clearing Peer B by (0x1001, peer_b_ext) removes only Peer B, leaving Peer A intact.
        assert_eq!(
            tbl.configure(0x1001, peer_b_ext, LinkMetricsFlags::EMPTY),
            Ok(true)
        );
        assert_eq!(tbl.len(), 1);
        assert_eq!(tbl.lookup(Some(0x1001), None), None);
        assert_eq!(
            tbl.lookup(None, Some(peer_a_ext)),
            Some(LinkMetricsFlags::RSSI)
        );

        // Updating an existing peer's short address also scrubs that short from another peer.
        let peer_c_ext = 0x9999_AAAA_BBBB_CCCCu64;
        assert_eq!(
            tbl.configure(0x2002, peer_c_ext, LinkMetricsFlags::LINK_MARGIN),
            Ok(true)
        );
        assert_eq!(
            tbl.configure(0x2002, peer_a_ext, LinkMetricsFlags::RSSI),
            Ok(false)
        );
        assert_eq!(tbl.lookup(Some(0x2002), None), Some(LinkMetricsFlags::RSSI));
        assert_eq!(
            tbl.lookup(None, Some(peer_c_ext)),
            Some(LinkMetricsFlags::LINK_MARGIN)
        );
    }

    #[test]
    fn configure_merges_ext_and_short_only_slots_without_zombie_or_duplicate() {
        let ext = 0xAABB_CCDD_EEFF_0011u64;

        // Layout (a): slot 0 ext-only, slot 1 short-only -> configure(short, ext)
        // must update slot 0 and clear slot 1 completely (no zombie slot leaked).
        let mut tbl_a: LinkMetricsTable<4> = LinkMetricsTable::new();
        assert_eq!(
            tbl_a.configure(SHORT_ADDR_INVALID, ext, LinkMetricsFlags::LQI),
            Ok(true)
        );
        assert_eq!(tbl_a.configure(0x1234, 0, LinkMetricsFlags::RSSI), Ok(true));
        assert_eq!(tbl_a.len(), 2);

        assert_eq!(
            tbl_a.configure(0x1234, ext, LinkMetricsFlags::LINK_MARGIN),
            Ok(false)
        );
        assert_eq!(
            tbl_a.len(),
            1,
            "short-only slot must be cleared, not leaked as zombie"
        );
        assert_eq!(
            tbl_a.lookup(Some(0x1234), None),
            Some(LinkMetricsFlags::LINK_MARGIN)
        );
        assert_eq!(
            tbl_a.lookup(None, Some(ext)),
            Some(LinkMetricsFlags::LINK_MARGIN)
        );
        assert_eq!(
            tbl_a.configure(0x1234, ext, LinkMetricsFlags::EMPTY),
            Ok(true)
        );
        assert!(tbl_a.is_empty());

        // Layout (b): slot 0 short-only, slot 1 ext-only -> configure(short, ext)
        // must prioritize ext_addr match (slot 1), clear slot 0, and leave no duplicate ext_addr.
        let mut tbl_b: LinkMetricsTable<4> = LinkMetricsTable::new();
        assert_eq!(tbl_b.configure(0x1234, 0, LinkMetricsFlags::RSSI), Ok(true));
        assert_eq!(
            tbl_b.configure(SHORT_ADDR_INVALID, ext, LinkMetricsFlags::LQI),
            Ok(true)
        );
        assert_eq!(tbl_b.len(), 2);

        assert_eq!(
            tbl_b.configure(0x1234, ext, LinkMetricsFlags::LINK_MARGIN),
            Ok(false)
        );
        assert_eq!(
            tbl_b.len(),
            1,
            "must not leave duplicate ext_addr or zombie slot"
        );
        assert_eq!(
            tbl_b.lookup(Some(0x1234), None),
            Some(LinkMetricsFlags::LINK_MARGIN)
        );
        assert_eq!(
            tbl_b.lookup(None, Some(ext)),
            Some(LinkMetricsFlags::LINK_MARGIN)
        );
        assert_eq!(
            tbl_b.configure(0x1234, ext, LinkMetricsFlags::EMPTY),
            Ok(true)
        );
        assert!(tbl_b.is_empty());
        assert_eq!(tbl_b.lookup(None, Some(ext)), None);
    }

    #[test]
    fn configure_empty_clear_prioritizes_exact_ext_addr_match() {
        let ext_a = 0x1122_3344_5566_7788u64;
        let mut tbl: LinkMetricsTable<4> = LinkMetricsTable::new();

        // Slot 0: short-only (0x1234, 0); Slot 1: ext-only (0xFFFE, ext_a).
        assert_eq!(tbl.configure(0x1234, 0, LinkMetricsFlags::RSSI), Ok(true));
        assert_eq!(
            tbl.configure(SHORT_ADDR_INVALID, ext_a, LinkMetricsFlags::LQI),
            Ok(true)
        );
        assert_eq!(tbl.len(), 2);

        // Clearing (0x1234, ext_a, EMPTY) must remove slot 1 (exact ext_a match),
        // leaving slot 0 (short-only 0x1234) intact.
        assert_eq!(
            tbl.configure(0x1234, ext_a, LinkMetricsFlags::EMPTY),
            Ok(true)
        );
        assert_eq!(tbl.len(), 1);
        assert_eq!(tbl.lookup(None, Some(ext_a)), None);
        assert_eq!(tbl.lookup(Some(0x1234), None), Some(LinkMetricsFlags::RSSI));
    }
}
