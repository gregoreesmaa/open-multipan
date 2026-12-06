//! Multi-PAN Radio Co-Processor (`MultipanRcp`) implementing promiscuous same-channel RX,
//! `BCMATCH` pre-EOF Imm-Ack/Enh-Ack preparation, 192 us turnaround enforcement,
//! Multi-IID Spinel command handling, and stack-isolated per-IID soft reset.

use ieee802154_core::aes_ccm::{
    build_nonce, ccm_star_encrypt_with_backend, Aes128, KeyedAes128Cipher, SecurityLevel,
};
use ieee802154_core::crc::{ieee802154_fcs, verify_ieee802154_fcs};
use ieee802154_core::frame::{
    build_enh_ack_with_cached_cipher_opt_fcs, build_imm_ack, build_imm_ack_no_fcs,
    parse_frame_without_fcs_check, parse_header_prefix, Addr, AuxSecurityHeader,
    CachedEnhAckParams, CslIe, EnhAckCachedSecurity, FrameType, FrameVersion, HeaderPrefix,
    KeyIdentifier, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_eui64_be, decode_spinel_frame, decode_stream_raw_tx, encode_eui64_be,
    encode_stream_raw_rx, encode_uint21, Iid, SpinelCmd, SpinelError, SpinelFrame, SpinelHeader,
    SpinelProp, StreamRawRxMeta, RADIO_CAPS_ACK_TIMEOUT, RADIO_CAPS_CSMA_BACKOFF,
    RADIO_CAPS_RECEIVE_TIMING, RADIO_CAPS_RX_ON_WHEN_IDLE, RADIO_CAPS_SLEEP_TO_TX,
    RADIO_CAPS_TRANSMIT_RETRIES, RADIO_CAPS_TRANSMIT_SEC, RADIO_CAPS_TRANSMIT_TIMING,
    SPINEL_MD_FLAG_ACKED_FP, SPINEL_MD_FLAG_ACKED_SEC, STREAM_RAW_RX_META_OVERHEAD,
    STREAM_RAW_RX_STRUCT_LEN,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::arbiter::{
    ArbiterDecision, ArbiterError, CcaFailureOutcome, TxArbiter, TxPriority, TxRequest,
    DEFAULT_MAX_CSMA_RETRIES, DEFAULT_QUEUE_CAP,
};
use crate::hal::{CsmaParams, HalError, RadioHal, A_TURNAROUND_TIME_US};
use crate::src_match::{MatchAddr, SourceMatchTable};

/// Maximum encoded Spinel packet length emitted by [`MultipanRcp`].
pub const MAX_SPINEL_PACKET_LEN: usize = 192;

/// Pre-TX CSMA safety deadline (us) used when [`RadioHal::ASYNC_TX`] is `true` while
/// waiting for hardware CSMA-CA + packet transmission to complete (`TX_PACKET_SENT`).
/// Found on real ZBT-2 hardware (2026-12-05), updated for Rev2-5 widened CSMA:
/// Keep async pre-CSMA deadline (110 ms) strictly above `RAIL_HAL_HOST_TX_WATCHDOG_US`
/// (95 ms) and worst-case 5-try widened IEEE 802.15.4 CSMA (~80.1 ms) so RAIL always
/// resolves/clears `g_host_tx_in_flight` before `pending_ack_wait` expires and can
/// never orphan an in-flight TX (`80.1 ms < 95 ms < 110 ms`).
const ASYNC_TX_PRE_CSMA_DEADLINE_US: u64 = 110_000;

/// Maximum IEEE 802.15.4 ACK PSDU length (5-byte Imm-Ack or secured Enh-Ack with CSL IE).
pub const MAX_ACK_LEN: usize = 64;

/// Default Thread CSL sample guard window (us) reserved in [`TxArbiter`] when
/// `RcpEnableCsl` enables a non-zero CSL period.
pub const CSL_DEFAULT_SAMPLE_WINDOW_US: u64 = 2_000;

/// Default IEEE 802.15.4 ACK wait timeout after TX frame end (us).
///
/// Covers `aTurnaroundTime` (192 us) plus worst-case secured IEEE 802.15.4-2015
/// Enh-Ack with CSL IE and hardware/turnaround margin.
pub const DEFAULT_ACK_TIMEOUT_US: u64 = 4_000;

/// Extracts the IEEE 802.15.4 MAC sequence number from a raw PSDU, respecting
/// IEEE 802.15.4-2015 sequence number suppression (FCF byte 1 bit 0).
#[inline]
fn extract_tx_seq_num(frame: &[u8]) -> Option<u8> {
    if frame.len() < 3 {
        return None;
    }
    let frame_version = (frame[1] >> 4) & 0x03;
    let seq_suppressed = frame_version == 2 && (frame[1] & 0x01) != 0;
    if seq_suppressed {
        None
    } else {
        Some(frame[2])
    }
}

/// Maximum signed 32-bit time offset (us) accepted by `SPINEL_PROP_MAC_RX_AT`
/// (matching upstream OpenThread `NcpBase::HandlePropertySet<SPINEL_PROP_MAC_RX_AT>`).
const MAC_RX_AT_MAX_TIME_OFFSET_US: u64 = 0x7FFF_FFFF;

/// Spinel `SPINEL_STATUS_OK`.
pub const SPINEL_STATUS_OK: u8 = 0;
/// Spinel `SPINEL_STATUS_FAILURE`.
pub const SPINEL_STATUS_FAILURE: u8 = 1;
/// Spinel `SPINEL_STATUS_UNIMPLEMENTED`.
pub const SPINEL_STATUS_UNIMPLEMENTED: u8 = 2;
/// Spinel `SPINEL_STATUS_INVALID_ARGUMENT`.
pub const SPINEL_STATUS_INVALID_ARGUMENT: u8 = 3;
/// Spinel `SPINEL_STATUS_INVALID_STATE`.
pub const SPINEL_STATUS_INVALID_STATE: u8 = 4;
/// Spinel `SPINEL_STATUS_NOMEM`.
pub const SPINEL_STATUS_NOMEM: u8 = 11;
/// Spinel `SPINEL_STATUS_DROPPED` (maps to `OT_ERROR_ABORT` in OpenThread).
pub const SPINEL_STATUS_DROPPED: u8 = 14;
/// Spinel `SPINEL_STATUS_NO_ACK`.
pub const SPINEL_STATUS_NO_ACK: u8 = 17;
/// Spinel `SPINEL_STATUS_CCA_FAILURE`.
pub const SPINEL_STATUS_CCA_FAILURE: u8 = 18;
/// Spinel `SPINEL_STATUS_RESET_SOFTWARE`.
pub const SPINEL_STATUS_RESET_SOFTWARE: u8 = 114;

/// Spinel `RESET_STACK` argument (`0x02`) for stack-isolated soft reset.
pub const SPINEL_RESET_STACK: u8 = 0x02;

/// Spinel protocol version (4.3).
pub const SPINEL_PROTOCOL_VERSION_MAJOR: u8 = 4;
pub const SPINEL_PROTOCOL_VERSION_MINOR: u8 = 3;

/// Spinel `SPINEL_PROTOCOL_TYPE_THREAD` / IEEE 802.15.4 interface type (`3`).
pub const SPINEL_INTERFACE_TYPE_802_15_4: u8 = 3;
/// OpenThread 1.4 RCP Spinel API version (`SPINEL_RCP_API_VERSION = 11`).
pub const SPINEL_RCP_API_VERSION: u32 = 11;
/// OpenThread RCP Spinel API version (`SPINEL_PROP_RCP_API_VERSION`).
pub const RCP_API_VERSION: u8 = SPINEL_RCP_API_VERSION as u8;
/// Minimum host Spinel API version supported (`SPINEL_PROP_RCP_MIN_HOST_API_VERSION`).
pub const RCP_MIN_HOST_API_VERSION: u8 = 4;
/// Supported IEEE 802.15.4 2.4 GHz channels (`11..=26`) for `SPINEL_PROP_PHY_CHAN_SUPPORTED`.
pub const PHY_CHANNELS_24GHZ: [u8; 16] = [
    11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
];
// Found on real ZBT-2 hardware (2026-12-05): aiospinel.protocol.probe() / universal-silabs-flasher splits on ';'
/// NUL-terminated UTF-8 NCP/RCP version string (`SPINEL_PROP_NCP_VERSION`).
pub const NCP_VERSION_STRING: &[u8] =
    b"OPENTHREAD/0.1.0-open-multipan; EFR32MG24; 2026-12-07-ca80279\0";

/// Spinel capability: IEEE 802.15.4 2.4 GHz O-QPSK (`SPINEL_CAP_802_15_4_2450MHZ_OQPSK`).
pub const SPINEL_CAP_802_15_4_2450MHZ_OQPSK: u32 = 24;
/// Spinel capability: Radio-only RCP configuration (`SPINEL_CAP_CONFIG_RADIO`).
pub const SPINEL_CAP_CONFIG_RADIO: u32 = 34;
/// Spinel capability: RCP API version property supported (`SPINEL_CAP_RCP_API_VERSION`).
pub const SPINEL_CAP_RCP_API_VERSION: u32 = 64;
/// Spinel capability: RCP minimum host API version property supported (`SPINEL_CAP_RCP_MIN_HOST_API_VERSION`).
pub const SPINEL_CAP_RCP_MIN_HOST_API_VERSION: u32 = 65;
/// Spinel capability: Raw IEEE 802.15.4 MAC stream (`SPINEL_CAP_MAC_RAW`).
pub const SPINEL_CAP_MAC_RAW: u32 = 513;

/// Default OpenThread radio capabilities advertised via `SPINEL_PROP_RADIO_CAPS` (`0x120B`).
///
/// Includes the Thread 1.2+/1.4 required capabilities (`TRANSMIT_RETRIES`, `TRANSMIT_SEC`,
/// `TRANSMIT_TIMING`) alongside `ACK_TIMEOUT`, `CSMA_BACKOFF`, `SLEEP_TO_TX`,
/// `RECEIVE_TIMING`, and `RX_ON_WHEN_IDLE`.
pub const RCP_RADIO_CAPS: u32 = RADIO_CAPS_ACK_TIMEOUT
    | RADIO_CAPS_TRANSMIT_RETRIES
    | RADIO_CAPS_CSMA_BACKOFF
    | RADIO_CAPS_SLEEP_TO_TX
    | RADIO_CAPS_TRANSMIT_SEC
    | RADIO_CAPS_TRANSMIT_TIMING
    | RADIO_CAPS_RECEIVE_TIMING
    | RADIO_CAPS_RX_ON_WHEN_IDLE;

/// Parses a Spinel `DATA_WLEN` (`d`) field: 2-byte LE length followed by that many bytes.
#[inline]
fn parse_spinel_data_wlen(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len_bytes, rest) = data.split_first_chunk::<2>()?;
    let len = u16::from_le_bytes(*len_bytes) as usize;
    rest.split_at_checked(len)
}

/// Computes the previous IEEE 802.15.4 / Thread MAC key index in the `1..=128` ring
/// (`key_id = (keySequence & 0x7f) + 1`), where `prev_mac_key_id(1) == 128`.
#[inline]
pub const fn prev_mac_key_id(key_id: u8) -> u8 {
    if key_id <= 1 || key_id > 128 {
        128
    } else {
        key_id - 1
    }
}

/// Computes the next IEEE 802.15.4 / Thread MAC key index in the `1..=128` ring
/// (`key_id = (keySequence & 0x7f) + 1`), where `next_mac_key_id(128) == 1`.
#[inline]
pub const fn next_mac_key_id(key_id: u8) -> u8 {
    if key_id == 0 || key_id >= 128 {
        1
    } else {
        key_id + 1
    }
}

/// Extracts `(SecurityLevel, Option<key_index>)` from an IEEE 802.15.4 Auxiliary Security
/// Header starting at `bytes[header_len..]` when enough bytes are available.
///
/// Restricted to Key ID Mode 1 (`KeyIdentifier::KeyIndex(k)`); returns `None` for key_id on
/// Modes 0, 2, and 3.
#[inline]
fn extract_incoming_aux_sec(
    bytes: &[u8],
    header_len: usize,
) -> (Option<SecurityLevel>, Option<u8>) {
    if bytes.len() <= header_len {
        return (None, None);
    }
    let sec_ctrl = bytes[header_len];
    let sec_level = SecurityLevel::from_u8(sec_ctrl & 0x07);
    let fc_len = if (sec_ctrl & 0x20) != 0 { 0 } else { 4 };
    let key_id_mode = (sec_ctrl >> 3) & 0x03;
    let key_id = if key_id_mode == 1 {
        bytes.get(header_len + 1 + fc_len).copied()
    } else {
        None
    };
    (sec_level, key_id)
}

#[inline]
fn ct_opt_key_eq(a: &Option<[u8; 16]>, b: &Option<[u8; 16]>) -> bool {
    match (a, b) {
        (Some(ka), Some(kb)) => bool::from(ka.ct_eq(kb)),
        (None, None) => true,
        _ => false,
    }
}

/// Per-IID IEEE 802.15.4 PAN configuration and Thread CSL/security state.
#[derive(Clone)]
pub struct PanConfig {
    pub pan_id: u16,
    pub short_addr: u16,
    pub ext_addr: u64,
    pub enabled: bool,
    pub src_match_enabled: bool,
    pub max_children: u8,
    pub security_key: Option<[u8; 16]>,
    pub security_key_prev: Option<[u8; 16]>,
    pub security_key_next: Option<[u8; 16]>,
    pub key_index: u8,
    pub frame_counter: u32,
    /// Thread CSL period in units of 10 symbol periods (160 us). `0` disables CSL IE.
    pub csl_period: u16,
    /// Reference timestamp (us) of a CSL sample point for computing `csl_phase`.
    pub csl_phase_ref_us: u64,
    /// Thread CSL timeout in seconds (`SPINEL_PROP_THREAD_CSL_TIMEOUT`).
    pub csl_timeout_s: u32,
    /// Thread CSL channel (`SPINEL_PROP_THREAD_CSL_CHANNEL`; `0` = network channel or `11..=26`).
    pub csl_channel: u8,
    /// CSL peer short address filter (`0xFFFF` = unset / wildcard when `csl_peer_ext_addr == 0`).
    pub csl_peer_short_addr: u16,
    /// CSL peer extended address filter (`0` = unset / wildcard when `csl_peer_short_addr == 0xFFFF`).
    pub csl_peer_ext_addr: u64,
    /// Radio PHY enabled state (`SPINEL_PROP_PHY_ENABLED`).
    pub phy_enabled: bool,
    /// MAC promiscuous mode (`0 = OFF`, `1 = NETWORK`, `2 = FULL`).
    pub promiscuous_mode: u8,
    /// MAC RX-on-when-idle state (`SPINEL_PROP_MAC_RX_ON_WHEN_IDLE`, `59` / `0x3B`).
    pub rx_on_when_idle: bool,
    /// Raw MAC stream enabled state (`SPINEL_PROP_MAC_RAW_STREAM_ENABLED`).
    pub raw_stream_enabled: bool,
    /// When `true`, `PROP_STREAM_RAW` RX/TX frames use full OpenThread Spinel wire metadata
    /// (`u16 LE psdu_len || psdu || metadata...`). Default `false` (bare PSDU).
    pub stream_raw_ot_metadata: bool,
    /// MAC scan state (`SPINEL_PROP_MAC_SCAN_STATE`, `0 = IDLE`, `1 = BEACON`, `2 = ENERGY`, `3 = DISCOVER`).
    pub mac_scan_state: u8,
    /// MAC scan channel mask (`SPINEL_PROP_MAC_SCAN_MASK`, `A(C)`).
    pub mac_scan_mask: [u8; 16],
    /// Number of valid channels in `mac_scan_mask`.
    pub mac_scan_mask_len: u8,
    /// MAC scan period in milliseconds (`SPINEL_PROP_MAC_SCAN_PERIOD`, `S`: `u16 LE`).
    pub mac_scan_period: u16,
    /// Radio transmit output power in dBm (`SPINEL_PROP_PHY_TX_POWER`).
    pub tx_power_dbm: i8,
    /// Clear Channel Assessment energy-detection threshold in dBm (`SPINEL_PROP_PHY_CCA_THRESHOLD`).
    pub cca_threshold_dbm: i8,
}

impl PartialEq for PanConfig {
    fn eq(&self, other: &Self) -> bool {
        ct_opt_key_eq(&self.security_key, &other.security_key)
            && ct_opt_key_eq(&self.security_key_prev, &other.security_key_prev)
            && ct_opt_key_eq(&self.security_key_next, &other.security_key_next)
            && self.pan_id == other.pan_id
            && self.short_addr == other.short_addr
            && self.ext_addr == other.ext_addr
            && self.enabled == other.enabled
            && self.src_match_enabled == other.src_match_enabled
            && self.max_children == other.max_children
            && self.key_index == other.key_index
            && self.frame_counter == other.frame_counter
            && self.csl_period == other.csl_period
            && self.csl_phase_ref_us == other.csl_phase_ref_us
            && self.csl_timeout_s == other.csl_timeout_s
            && self.csl_channel == other.csl_channel
            && self.csl_peer_short_addr == other.csl_peer_short_addr
            && self.csl_peer_ext_addr == other.csl_peer_ext_addr
            && self.phy_enabled == other.phy_enabled
            && self.promiscuous_mode == other.promiscuous_mode
            && self.rx_on_when_idle == other.rx_on_when_idle
            && self.raw_stream_enabled == other.raw_stream_enabled
            && self.stream_raw_ot_metadata == other.stream_raw_ot_metadata
            && self.mac_scan_state == other.mac_scan_state
            && self.mac_scan_mask_len == other.mac_scan_mask_len
            && self.mac_scan_mask[..self.mac_scan_mask_len as usize]
                == other.mac_scan_mask[..other.mac_scan_mask_len as usize]
            && self.mac_scan_period == other.mac_scan_period
            && self.tx_power_dbm == other.tx_power_dbm
            && self.cca_threshold_dbm == other.cca_threshold_dbm
    }
}

impl Eq for PanConfig {}

impl core::fmt::Debug for PanConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PanConfig")
            .field("pan_id", &self.pan_id)
            .field("short_addr", &self.short_addr)
            .field("ext_addr", &self.ext_addr)
            .field("enabled", &self.enabled)
            .field("src_match_enabled", &self.src_match_enabled)
            .field("max_children", &self.max_children)
            .field(
                "security_key",
                &self.security_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "security_key_prev",
                &self.security_key_prev.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "security_key_next",
                &self.security_key_next.as_ref().map(|_| "[REDACTED]"),
            )
            .field("key_index", &self.key_index)
            .field("frame_counter", &self.frame_counter)
            .field("csl_period", &self.csl_period)
            .field("csl_phase_ref_us", &self.csl_phase_ref_us)
            .field("csl_timeout_s", &self.csl_timeout_s)
            .field("csl_channel", &self.csl_channel)
            .field("csl_peer_short_addr", &self.csl_peer_short_addr)
            .field("csl_peer_ext_addr", &self.csl_peer_ext_addr)
            .field("phy_enabled", &self.phy_enabled)
            .field("promiscuous_mode", &self.promiscuous_mode)
            .field("rx_on_when_idle", &self.rx_on_when_idle)
            .field("raw_stream_enabled", &self.raw_stream_enabled)
            .field("stream_raw_ot_metadata", &self.stream_raw_ot_metadata)
            .field("mac_scan_state", &self.mac_scan_state)
            .field(
                "mac_scan_mask",
                &&self.mac_scan_mask[..self.mac_scan_mask_len as usize],
            )
            .field("mac_scan_period", &self.mac_scan_period)
            .field("tx_power_dbm", &self.tx_power_dbm)
            .field("cca_threshold_dbm", &self.cca_threshold_dbm)
            .finish()
    }
}

impl Drop for PanConfig {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.security_key {
            key.zeroize();
        }
        if let Some(ref mut key) = self.security_key_prev {
            key.zeroize();
        }
        if let Some(ref mut key) = self.security_key_next {
            key.zeroize();
        }
    }
}

impl Default for PanConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl PanConfig {
    /// Creates a disabled default PAN configuration.
    pub const fn new() -> Self {
        Self {
            pan_id: 0xFFFF,
            short_addr: 0xFFFF,
            ext_addr: 0,
            enabled: false,
            src_match_enabled: false,
            max_children: 32,
            security_key: None,
            security_key_prev: None,
            security_key_next: None,
            key_index: 1,
            frame_counter: 0,
            csl_period: 0,
            csl_phase_ref_us: 0,
            csl_timeout_s: 20,
            csl_channel: 0,
            csl_peer_short_addr: 0xFFFF,
            csl_peer_ext_addr: 0,
            phy_enabled: true,
            promiscuous_mode: 0,
            rx_on_when_idle: true,
            raw_stream_enabled: false,
            stream_raw_ot_metadata: false,
            mac_scan_state: 0,
            mac_scan_mask: PHY_CHANNELS_24GHZ,
            mac_scan_mask_len: PHY_CHANNELS_24GHZ.len() as u8,
            mac_scan_period: 200,
            tx_power_dbm: 0,
            cca_threshold_dbm: -75,
        }
    }

    /// Returns `true` if Enh-Acks for frames from `src_addr` should include a Thread CSL IE.
    ///
    /// Emits CSL IE when `csl_period > 0` and either no peer filter is configured
    /// (`csl_peer_short_addr == 0xFFFF && csl_peer_ext_addr == 0`, preserving 2-byte
    /// `RcpEnableCsl` callers) or `src_addr` matches the configured CSL peer address.
    #[inline]
    pub const fn should_emit_csl_ie(&self, src_addr: Addr) -> bool {
        if self.csl_period == 0 {
            return false;
        }
        if self.csl_peer_short_addr == 0xFFFF && self.csl_peer_ext_addr == 0 {
            return true;
        }
        match src_addr {
            Addr::Short(s) => s != 0xFFFF && s != 0xFFFE && s == self.csl_peer_short_addr,
            Addr::Extended(e) => e != 0 && e == self.csl_peer_ext_addr,
            Addr::None => false,
        }
    }

    /// Selects the MAC key matching `key_id` across the active key rotation window
    /// (`prev`, `curr`, `next`) using the Thread `1..=128` key index ring.
    ///
    /// When `key_id == 0` (implicit / unspecified), returns the current `security_key`.
    #[inline]
    pub fn key_for_id(&self, key_id: u8) -> Option<&[u8; 16]> {
        if key_id == 0 || key_id == self.key_index {
            self.security_key.as_ref()
        } else if key_id == prev_mac_key_id(self.key_index) {
            self.security_key_prev.as_ref()
        } else if key_id == next_mac_key_id(self.key_index) {
            self.security_key_next.as_ref()
        } else {
            None
        }
    }
}

/// Fixed-size `no_std` buffer holding a raw Spinel frame (before HDLC-Lite framing).
///
/// Uses `MaybeUninit<u8>` so hot-path packet creation avoids zero-initializing unused tail bytes.
pub struct SpinelPacket {
    buf: [core::mem::MaybeUninit<u8>; MAX_SPINEL_PACKET_LEN],
    len: u16,
}

impl Copy for SpinelPacket {}

impl Clone for SpinelPacket {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl PartialEq for SpinelPacket {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for SpinelPacket {}

impl core::fmt::Debug for SpinelPacket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpinelPacket")
            .field("len", &self.len)
            .field("bytes", &self.as_bytes())
            .finish()
    }
}

impl SpinelPacket {
    #[inline]
    const fn uninit() -> Self {
        Self {
            buf: [core::mem::MaybeUninit::uninit(); MAX_SPINEL_PACKET_LEN],
            len: 0,
        }
    }

    /// Returns the encoded Spinel frame bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: All constructors initialize `0..self.len as usize` before setting `self.len`,
        // and enforce `self.len as usize <= MAX_SPINEL_PACKET_LEN`.
        unsafe { core::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>(), self.len as usize) }
    }

    /// Returns the length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Directly encodes a Spinel `PROP_VALUE_IS(STREAM_RAW)` packet for `iid` with TID `0`,
    /// writing `[0x80 | ((iid as u8) << 4), 0x06, 0x71]` followed by `raw_frame` into `buf`
    /// without zero-initializing unused tail bytes or invoking varint encoding.
    #[inline]
    pub fn from_stream_raw(iid: Iid, raw_frame: &[u8]) -> Result<Self, SpinelError> {
        let total = 3usize.saturating_add(raw_frame.len());
        if total > MAX_SPINEL_PACKET_LEN {
            return Err(SpinelError::BufferTooSmall);
        }
        let mut pkt = Self::uninit();
        let ptr = pkt.buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `total <= MAX_SPINEL_PACKET_LEN`, so writing 3 header bytes and copying
        // `raw_frame.len()` bytes at offset 3 is strictly in-bounds and non-overlapping.
        unsafe {
            *ptr = 0x80 | ((iid as u8) << 4);
            *ptr.add(1) = 0x06;
            *ptr.add(2) = 0x71;
            core::ptr::copy_nonoverlapping(raw_frame.as_ptr(), ptr.add(3), raw_frame.len());
        }
        pkt.len = total as u16;
        Ok(pkt)
    }

    /// Directly encodes a Spinel `PROP_VALUE_IS(STREAM_RAW)` packet with OpenThread RX metadata
    /// (`d c c S t(C C X) t(i) t(C L)`) straight into `SpinelPacket::uninit()`, eliminating the
    /// intermediate `[0u8; MAX_SPINEL_PACKET_LEN]` stack buffer zero-init and copy.
    #[inline]
    pub fn from_stream_raw_with_rx_meta(
        iid: Iid,
        raw_frame: &[u8],
        meta: &StreamRawRxMeta,
    ) -> Result<Self, SpinelError> {
        if raw_frame.len() > u16::MAX as usize {
            return Err(SpinelError::FrameTooLong);
        }
        let mut err_buf = [0u8; 3];
        let err_len = encode_uint21(u32::from(meta.rx_error), &mut err_buf)?;
        // Found on real ZBT-2 hardware (2026-12-05): HA OTBR 3.5.0 (OpenThread 1.4
        // `RadioSpinel::ParseRadioFrame()`) unconditionally unpacks the trailing
        // `t(C L)` ACK-security struct on `PROP_STREAM_RAW` RX even when
        // `SPINEL_MD_FLAG_ACKED_SEC` is unset. Omitting it causes
        // `Handle radio frame failed: Parse` and drops 100% of Thread RX frames.
        // For Zigbee (IID 1, IEEE 802.15.4-2006 Imm-Acks have no ACK security),
        // omit the 7-byte trailer to save 152 us per Zigbee RX frame at 460,800 bps.
        let include_ack_sec = iid == Iid::Thread;
        let tail_len = 18 + err_len + if include_ack_sec { 7 } else { 0 };
        let payload_len = (2 + tail_len)
            .checked_add(raw_frame.len())
            .ok_or(SpinelError::BufferTooSmall)?;
        let total = 3usize
            .checked_add(payload_len)
            .ok_or(SpinelError::BufferTooSmall)?;
        if total > MAX_SPINEL_PACKET_LEN {
            return Err(SpinelError::BufferTooSmall);
        }

        let psdu_len_bytes = (raw_frame.len() as u16).to_le_bytes();
        let flags = meta.flags.to_le_bytes();
        let slen = (STREAM_RAW_RX_STRUCT_LEN as u16).to_le_bytes();
        let ts = meta.timestamp_us.to_le_bytes();
        let vlen = (err_len as u16).to_le_bytes();
        let mut tail = [0u8; 18 + 3 + 7];
        tail[..18].copy_from_slice(&[
            meta.rssi as u8,
            meta.noise_floor as u8,
            flags[0],
            flags[1],
            slen[0],
            slen[1],
            meta.channel,
            meta.lqi,
            ts[0],
            ts[1],
            ts[2],
            ts[3],
            ts[4],
            ts[5],
            ts[6],
            ts[7],
            vlen[0],
            vlen[1],
        ]);
        tail[18..18 + err_len].copy_from_slice(&err_buf[..err_len]);
        if include_ack_sec {
            let ack_fc = meta.ack_frame_counter.to_le_bytes();
            // OpenThread 1.4 `t(C L)` trailing struct (ack_key_id: u8, ack_frame_counter: u32 LE).
            tail[18 + err_len..tail_len].copy_from_slice(&[
                5,
                0,
                meta.ack_key_id,
                ack_fc[0],
                ack_fc[1],
                ack_fc[2],
                ack_fc[3],
            ]);
        }

        let mut pkt = Self::uninit();
        let ptr = pkt.buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `total == 3 + 2 + raw_frame.len() + tail_len <= MAX_SPINEL_PACKET_LEN`,
        // so all writes are strictly in-bounds and non-overlapping, initializing `0..total`.
        unsafe {
            *ptr = 0x80 | ((iid as u8) << 4);
            *ptr.add(1) = 0x06;
            *ptr.add(2) = 0x71;
            *ptr.add(3) = psdu_len_bytes[0];
            *ptr.add(4) = psdu_len_bytes[1];
            core::ptr::copy_nonoverlapping(raw_frame.as_ptr(), ptr.add(5), raw_frame.len());
            core::ptr::copy_nonoverlapping(tail.as_ptr(), ptr.add(5 + raw_frame.len()), tail_len);
        }
        pkt.len = total as u16;
        Ok(pkt)
    }

    fn from_frame(frame: &SpinelFrame<'_>) -> Result<Self, SpinelError> {
        let mut hdr = [0u8; 7];
        let mut pos = 0;
        hdr[pos] = frame.header.to_byte();
        pos += 1;
        pos += encode_uint21(frame.cmd as u32, &mut hdr[pos..])?;
        if let Some(prop) = frame.prop {
            pos += encode_uint21(prop.to_u32(), &mut hdr[pos..])?;
        }
        let total = pos.saturating_add(frame.payload.len());
        if total > MAX_SPINEL_PACKET_LEN {
            return Err(SpinelError::BufferTooSmall);
        }
        let mut pkt = Self::uninit();
        let ptr = pkt.buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `total == pos + frame.payload.len() <= MAX_SPINEL_PACKET_LEN`, and
        // `hdr` and `frame.payload` do not overlap `pkt.buf`.
        unsafe {
            core::ptr::copy_nonoverlapping(hdr.as_ptr(), ptr, pos);
            core::ptr::copy_nonoverlapping(
                frame.payload.as_ptr(),
                ptr.add(pos),
                frame.payload.len(),
            );
        }
        pkt.len = total as u16;
        Ok(pkt)
    }
}

/// Pre-built ACK frame prepared during the `BCMATCH` mid-frame interrupt before EOF arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingAckPlan {
    pub iid: Iid,
    pub seq_num: Option<u8>,
    pub src_addr: Addr,
    pub frame_version: FrameVersion,
    pub security_enabled: bool,
    pub sec_level: Option<SecurityLevel>,
    pub key_id: Option<u8>,
    pub frame_pending: bool,
    pub is_enh_ack: bool,
    pub ack_dst_pan_id: Option<u16>,
    pub used_fc: Option<u32>,
    pub ack_frame: [u8; MAX_ACK_LEN],
    pub ack_len: u8,
    pub ack_tx_time_us: Option<u64>,
    pub csl_phase: Option<u16>,
    pub csl_period: Option<u16>,
}

impl PendingAckPlan {
    const EMPTY: Self = Self {
        iid: Iid::Thread,
        seq_num: None,
        src_addr: Addr::None,
        frame_version: FrameVersion::Ieee2003,
        security_enabled: false,
        sec_level: None,
        key_id: None,
        frame_pending: false,
        is_enh_ack: false,
        ack_dst_pan_id: None,
        used_fc: None,
        ack_frame: [0u8; MAX_ACK_LEN],
        ack_len: 0,
        ack_tx_time_us: None,
        csl_phase: None,
        csl_period: None,
    };

    /// Returns the pre-built ACK frame bytes (including trailing 2-byte FCS).
    #[inline]
    pub fn ack_bytes(&self) -> &[u8] {
        &self.ack_frame[..self.ack_len as usize]
    }
}

/// Outcome of processing a completed RX frame in [`MultipanRcp::on_frame_received`].
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxOutcome {
    /// Frame passed FCS and PAN filtering, optional ACK was scheduled, and one or more
    /// Spinel `PROP_STREAM_RAW` notifications were emitted (wildcard-PAN `0xFFFF` broadcasts
    /// fan out to every enabled IID).
    Received {
        iid: Iid,
        ack_sent: bool,
        ack_was_enh: bool,
        ack_tx_time_us: Option<u64>,
        packets: [Option<SpinelPacket>; 2],
        count: usize,
    },
    /// Frame failed trailing 2-byte IEEE 802.15.4 FCS check.
    DroppedFcs,
    /// Frame had valid FCS but did not match any enabled PAN configuration.
    DroppedPanFilter,
    /// Frame had malformed MAC header or Spinel encoding failed.
    DroppedInvalidFrame,
}

impl RxOutcome {
    /// Iterates over all emitted Spinel `PROP_STREAM_RAW` packets.
    pub fn iter_packets(&self) -> impl Iterator<Item = &SpinelPacket> {
        let slice: &[Option<SpinelPacket>] = match self {
            Self::Received { packets, count, .. } => &packets[..*count],
            _ => &[],
        };
        slice.iter().flatten()
    }
}

/// Outcome of polling the TX arbiter and radio in [`MultipanRcp::poll_tx`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPollOutcome {
    Idle,
    Busy,
    ScheduledWait { iid: Iid, tx_time_us: u64 },
    DeferredLocal { iid: Iid, retry_after_us: u64 },
    Transmitted { iid: Iid, tid: u8 },
    CcaRetryQueued { iid: Iid, retries: u8 },
    ChannelAccessFailure { iid: Iid, tid: u8 },
    HalError { iid: Iid, tid: u8, err: HalError },
}

/// RCP telemetry counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RcpTelemetry {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub imm_acks_sent: u64,
    pub enh_acks_sent: u64,
    pub acks_dropped: u64,
    pub csl_deferrals: u64,
    pub soft_resets: u64,
    pub fcs_drops: u64,
    pub pan_filter_drops: u64,
}

/// Snapshot of the MAC header prefix bytes and PAN/CSL config captured during `BCMATCH`
/// (`on_header_prefix`) so `on_frame_received` can skip redundant `parse_header_prefix`,
/// `match_pan`, and `compute_csl_phase` when EOF arrives on schedule.
#[derive(Clone, Copy)]
struct PendingHeaderCache {
    ext_addr: u64,
    csl_phase_ref_us: u64,
    csl_peer_ext_addr: u64,
    pan_id: u16,
    short_addr: u16,
    csl_period: u16,
    csl_peer_short_addr: u16,
    hdr_len: u8,
    hdr_bytes: [u8; 23],
}

impl PendingHeaderCache {
    const EMPTY: Self = Self {
        ext_addr: 0,
        csl_phase_ref_us: 0,
        csl_peer_ext_addr: 0,
        pan_id: 0,
        short_addr: 0,
        csl_period: 0,
        csl_peer_short_addr: 0xFFFF,
        hdr_len: 0,
        hdr_bytes: [0u8; 23],
    };
}

/// Cached pre-expanded AES-128 cipher paired with its 16-byte key (zeroized on drop).
struct CachedCipher<C> {
    key: [u8; 16],
    cipher: C,
}

impl<C: KeyedAes128Cipher> CachedCipher<C> {
    #[inline]
    fn new(key: &[u8; 16]) -> Self {
        Self {
            key: *key,
            cipher: C::from_key(key),
        }
    }

    #[inline]
    fn matches_key(&self, key: &[u8; 16]) -> bool {
        bool::from(self.key.ct_eq(key))
    }
}

impl<C> Drop for CachedCipher<C> {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// In-flight `AckReq=1` TX awaiting an over-the-air Imm-Ack or IEEE 802.15.4-2015 Enh-Ack.
#[derive(Clone, Copy, Debug)]
struct PendingAckWait {
    iid: Iid,
    tid: u8,
    seq_num: Option<u8>,
    deadline_us: u64,
    tx_sent: bool,
    retries_remaining: u8,
    header_updated: bool,
    tx_key_id: u8,
    tx_frame_counter: u32,
    tx_req: TxRequest,
}

/// Host TX security work prepared under a short critical section so AES-128-CCM*
/// can run in thread mode with IRQs enabled (eliminating `PRIMASK` blackout on EFR32MG24).
struct TxSecurityWork {
    key: [u8; 16],
    nonce: [u8; 13],
    aad_len: u8,
    payload_end: u8,
    sec_level: SecurityLevel,
}

impl Drop for TxSecurityWork {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Validated, frame-counter-stamped `PROP_STREAM_RAW` TX frame ready for lock-free
/// AES-128-CCM* encryption outside a `PRIMASK` critical section, followed by
/// [`MultipanRcp::commit_prepared_stream_raw_tx`].
pub struct PreparedStreamRawTx {
    iid: Iid,
    tid: u8,
    priority: TxPriority,
    channel: u8,
    scheduled: Option<u64>,
    csma_ca_enabled: bool,
    max_csma_backoffs: u8,
    max_frame_retries: u8,
    header_updated: bool,
    stamped_key_id: u8,
    stamped_fc: u32,
    tx_buf: [u8; MAX_PSDU_LEN],
    len: usize,
    security: Option<TxSecurityWork>,
}

impl PreparedStreamRawTx {
    /// Executes AES-128-CCM* encryption (if required) and stamps the IEEE 802.15.4 FCS
    /// (or `[0, 0]` when `hw_fcs` is true). Safe to run with Cortex-M33 IRQs enabled when
    /// `C` uses an ISR-preemptible hardware backend (e.g., EFR32MG24 `sli_ccm_zigbee`).
    pub fn encrypt_and_finalize_fcs<C: KeyedAes128Cipher>(&mut self, hw_fcs: bool) -> bool {
        if let Some(work) = self.security.take() {
            let aad_len = work.aad_len as usize;
            let payload_end = work.payload_end as usize;
            let (aad, rest) = self.tx_buf[..self.len - 2].split_at_mut(aad_len);
            let (payload_slice, mic_out) = rest.split_at_mut(payload_end - aad_len);
            let cipher = C::from_key(&work.key);
            if ccm_star_encrypt_with_backend(
                &cipher,
                &work.nonce,
                aad,
                payload_slice,
                work.sec_level,
                mic_out,
            )
            .is_err()
            {
                return false;
            }
            // `work` drops here and zeroizes `work.key`.
        }
        if hw_fcs {
            self.tx_buf[self.len - 2] = 0;
            self.tx_buf[self.len - 1] = 0;
        } else {
            let fcs = ieee802154_fcs(&self.tx_buf[..self.len - 2]);
            self.tx_buf[self.len - 2..self.len].copy_from_slice(&fcs.to_le_bytes());
        }
        true
    }

    /// Returns `(iid, tid)` for emitting a failure status if encryption fails.
    #[inline]
    pub const fn iid_tid(&self) -> (Iid, u8) {
        (self.iid, self.tid)
    }
}

/// Result of [`MultipanRcp::handle_spinel_frame_split`].
#[allow(clippy::large_enum_variant)]
pub enum SpinelDispatchOutcome {
    /// Command completed immediately inside the short critical section.
    Immediate(Option<SpinelPacket>),
    /// Secured `PROP_STREAM_RAW` TX frame prepared for lock-free CCM* encryption
    /// outside the critical section, followed by [`MultipanRcp::commit_prepared_stream_raw_tx`].
    NeedsTxSecurity(PreparedStreamRawTx),
}

/// Multi-PAN IEEE 802.15.4 Radio Co-Processor state machine.
///
/// # Embedded ISR vs Main-Loop Concurrency Boundary
///
/// `MultipanRcp` is a single-owner state machine designed for bare-metal or RTOS
/// radio MCUs (e.g., EFR32MG24, ESP32-H2, nRF54L15):
///
/// - **Radio ISR priority**: [`on_header_prefix`](Self::on_header_prefix) (`BCMATCH`
///   mid-frame interrupt), [`on_frame_received`](Self::on_frame_received) (RX EOF
///   interrupt), and [`on_rx_abort`](Self::on_rx_abort) (RX abort interrupt) run at
///   radio interrupt priority to satisfy the 192 us `aTurnaroundTime` ACK deadline.
/// - **Main-loop / task priority**: [`handle_spinel_frame`](Self::handle_spinel_frame),
///   [`poll_tx`](Self::poll_tx), and [`poll_tx_with_spinel`](Self::poll_tx_with_spinel)
///   run in the main loop (or RTOS task) and must serialize `&mut MultipanRcp<H, C>`
///   access against the radio ISR via a critical section, RTIC resource lock, or
///   dedicated SPSC command/event queues.
///
/// On stack-constrained MCUs, prefer [`MultipanRcp::init_in_place`] over
/// [`MultipanRcp::new`] to initialize the multi-kilobyte state machine directly in
/// static SRAM without placing a temporary copy on the stack.
pub struct MultipanRcp<H: RadioHal, C: KeyedAes128Cipher = Aes128> {
    hal: H,
    channel: u8,
    last_rx_rssi_dbm: i8,
    region_code: u16,
    hw_addrs: [u64; 2],
    pans: [PanConfig; 2],
    cached_aes: [Option<CachedCipher<C>>; 2],
    src_match: SourceMatchTable<1024>,
    arbiter: TxArbiter,
    pending_ack: PendingAckPlan,
    pending_ack_valid: bool,
    pending_hdr_cache: PendingHeaderCache,
    rcp_ack_wait: bool,
    no_ack_retry_backoff_enabled: bool,
    ack_timeout_us: u64,
    last_tx_seq_num: Option<u8>,
    active_tx_req: Option<TxRequest>,
    pending_ack_wait: Option<PendingAckWait>,
    pending_tx_done: Option<SpinelPacket>,
    last_tx_header_updated: bool,
    last_tx_key_id: u8,
    last_tx_frame_counter: u32,
    telemetry: RcpTelemetry,
}

impl<H: RadioHal> MultipanRcp<H, Aes128> {
    /// Creates a new [`MultipanRcp`] wrapping `hal` with the default software [`Aes128`] backend.
    pub const fn new(hal: H) -> Self {
        Self::new_with_cipher(hal)
    }
}

impl<H: RadioHal, C: KeyedAes128Cipher> MultipanRcp<H, C> {
    /// Creates a new [`MultipanRcp`] wrapping `hal` with a custom [`KeyedAes128Cipher`] backend.
    pub const fn new_with_cipher(hal: H) -> Self {
        Self {
            hal,
            channel: 15,
            last_rx_rssi_dbm: -90,
            region_code: 0,
            hw_addrs: [0, 0],
            pans: [PanConfig::new(), PanConfig::new()],
            cached_aes: [None, None],
            src_match: SourceMatchTable::new(),
            arbiter: TxArbiter::new(),
            pending_ack: PendingAckPlan::EMPTY,
            pending_ack_valid: false,
            pending_hdr_cache: PendingHeaderCache::EMPTY,
            rcp_ack_wait: true,
            no_ack_retry_backoff_enabled: true,
            ack_timeout_us: DEFAULT_ACK_TIMEOUT_US,
            last_tx_seq_num: None,
            active_tx_req: None,
            pending_ack_wait: None,
            pending_tx_done: None,
            last_tx_header_updated: false,
            last_tx_key_id: 0,
            last_tx_frame_counter: 0,
            telemetry: RcpTelemetry {
                rx_frames: 0,
                tx_frames: 0,
                imm_acks_sent: 0,
                enh_acks_sent: 0,
                acks_dropped: 0,
                csl_deferrals: 0,
                soft_resets: 0,
                fcs_drops: 0,
                pan_filter_drops: 0,
            },
        }
    }

    /// Initializes a [`MultipanRcp`] in place at `dst` without constructing the
    /// multi-kilobyte RCP state machine by value on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `MultipanRcp<H>`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place(dst: *mut Self, hal: H) {
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned, and points to
        // uninitialized or already-dropped memory. Each field is initialized exactly once via
        // `addr_of_mut!` and sub-field in-place initializers without large stack temporaries.
        unsafe {
            core::ptr::addr_of_mut!((*dst).hal).write(hal);
            core::ptr::addr_of_mut!((*dst).channel).write(15);
            core::ptr::addr_of_mut!((*dst).last_rx_rssi_dbm).write(-90);
            core::ptr::addr_of_mut!((*dst).region_code).write(0);
            core::ptr::addr_of_mut!((*dst).hw_addrs).write([0, 0]);
            core::ptr::addr_of_mut!((*dst).pans).write([PanConfig::new(), PanConfig::new()]);
            core::ptr::addr_of_mut!((*dst).cached_aes).write([None, None]);
            SourceMatchTable::init_in_place(core::ptr::addr_of_mut!((*dst).src_match));
            TxArbiter::init_in_place(core::ptr::addr_of_mut!((*dst).arbiter));
            core::ptr::addr_of_mut!((*dst).pending_ack).write(PendingAckPlan::EMPTY);
            core::ptr::addr_of_mut!((*dst).pending_ack_valid).write(false);
            core::ptr::addr_of_mut!((*dst).pending_hdr_cache).write(PendingHeaderCache::EMPTY);
            core::ptr::addr_of_mut!((*dst).rcp_ack_wait).write(true);
            core::ptr::addr_of_mut!((*dst).no_ack_retry_backoff_enabled).write(true);
            core::ptr::addr_of_mut!((*dst).ack_timeout_us).write(DEFAULT_ACK_TIMEOUT_US);
            core::ptr::addr_of_mut!((*dst).last_tx_seq_num).write(None);
            core::ptr::addr_of_mut!((*dst).active_tx_req).write(None);
            core::ptr::addr_of_mut!((*dst).pending_ack_wait).write(None);
            core::ptr::addr_of_mut!((*dst).pending_tx_done).write(None);
            core::ptr::addr_of_mut!((*dst).last_tx_header_updated).write(false);
            core::ptr::addr_of_mut!((*dst).last_tx_key_id).write(0);
            core::ptr::addr_of_mut!((*dst).last_tx_frame_counter).write(0);
            core::ptr::addr_of_mut!((*dst).telemetry).write(RcpTelemetry::default());
        }
    }

    #[inline]
    fn clear_pending_ack(&mut self) {
        self.pending_ack_valid = false;
        self.pending_hdr_cache.hdr_len = 0;
    }

    /// Returns a shared reference to the underlying [`RadioHal`].
    #[inline]
    pub const fn hal(&self) -> &H {
        &self.hal
    }

    /// Returns a mutable reference to the underlying [`RadioHal`].
    #[inline]
    pub fn hal_mut(&mut self) -> &mut H {
        &mut self.hal
    }

    /// Returns the active IEEE 802.15.4 channel (`11..=26`).
    #[inline]
    pub const fn channel(&self) -> u8 {
        self.channel
    }

    /// Returns the active radio TX power in dBm for the primary (Thread) PAN.
    #[inline]
    pub const fn tx_power_dbm(&self) -> i8 {
        self.pans[0].tx_power_dbm
    }

    /// Sets the cached radio TX power in dBm across both PANs (e.g., to sync boot-time
    /// hardware initialization into `SPINEL_PROP_PHY_TX_POWER` without triggering a HAL write).
    #[inline]
    pub fn set_tx_power_dbm(&mut self, dbm: i8) {
        self.pans[0].tx_power_dbm = dbm;
        self.pans[1].tx_power_dbm = dbm;
    }

    /// Returns the configured CCA energy detection threshold in dBm (`SPINEL_PROP_PHY_CCA_THRESHOLD`)
    /// for the primary (Thread) PAN.
    #[inline]
    pub const fn cca_threshold_dbm(&self) -> i8 {
        self.pans[0].cca_threshold_dbm
    }

    /// Returns the configured IEEE 802.15.4 regulatory region code (`SPINEL_PROP_PHY_REGION_CODE`).
    #[inline]
    pub const fn region_code(&self) -> u16 {
        self.region_code
    }

    /// Clamps a requested conducted TX power (dBm) to ZBT-2 regulatory limits
    /// (4.16 dBi external dipole, FCC ID `2A8ZE04` / CE ETSI EN 300 328):
    /// - Channel 26 (2480 MHz band-edge): `<= 0 dBm` conducted everywhere.
    /// - FCC/US/CA/MX/AU/NZ/JP regions: `<= 8 dBm` conducted.
    /// - EU/ETSI and default/unset (`0x0000`) regions: `<= 6 dBm` conducted (`~10 dBm` EIRP).
    #[inline]
    pub const fn clamp_tx_power_for_region(region_code: u16, channel: u8, requested_dbm: i8) -> i8 {
        let max_dbm: i8 = if channel == 26 {
            0
        } else {
            match region_code {
                // ISO 3166-1 alpha-2 ASCII (big-endian or little-endian encoding):
                // US, CA, MX, AU, NZ, JP -> 8 dBm conducted (FCC / non-ETSI ceiling)
                0x5553 | 0x5355 // "US"
                | 0x4341 | 0x4143 // "CA"
                | 0x4D58 | 0x584D // "MX"
                | 0x4155 | 0x5541 // "AU"
                | 0x4E5A | 0x5A4E // "NZ"
                | 0x4A50 | 0x504A // "JP"
                => 8,
                // EU/ETSI & unset (0x0000): 6 dBm conducted (+4.16 dBi dipole ~= 10 dBm EIRP)
                _ => 6,
            }
        };
        if requested_dbm > max_dbm {
            max_dbm
        } else if requested_dbm < -30 {
            -30
        } else {
            requested_dbm
        }
    }

    /// Returns the effective regulatory-clamped conducted TX power (dBm) for `iid`.
    #[inline]
    pub fn effective_tx_power_dbm(&self, iid: Iid) -> i8 {
        let req = self.pan_config(iid).map_or(0, |p| p.tx_power_dbm);
        Self::clamp_tx_power_for_region(self.region_code, self.channel, req)
    }

    /// Returns the RSSI (dBm) of the most recently received valid-FCS frame
    /// (`SPINEL_PROP_PHY_RSSI`, default `-90`).
    #[inline]
    pub const fn last_rx_rssi_dbm(&self) -> i8 {
        self.last_rx_rssi_dbm
    }

    /// Returns whether in-RCP ACK-window correlation and `max_frame_retries`
    /// (`PendingAckWait`) is enabled for `ot_meta == true` `AckReq == 1` TX frames.
    #[inline]
    pub const fn rcp_ack_wait(&self) -> bool {
        self.rcp_ack_wait
    }

    /// Enables or disables in-RCP ACK-window correlation (`PendingAckWait`) in
    /// [`poll_tx_with_spinel`](Self::poll_tx_with_spinel).
    ///
    /// Defaults to `true`. External RF bridges that implement their own transport-scale
    /// ACK correlation may disable this with `set_rcp_ack_wait(false)`.
    #[inline]
    pub fn set_rcp_ack_wait(&mut self, enabled: bool) {
        self.rcp_ack_wait = enabled;
        if !enabled {
            self.pending_ack_wait = None;
            self.pending_tx_done = None;
        }
    }

    /// Returns whether exponential random backoff is enabled on `NO_ACK` frame retries
    /// (default `true`).
    #[inline]
    pub const fn no_ack_retry_backoff_enabled(&self) -> bool {
        self.no_ack_retry_backoff_enabled
    }

    /// Enables or disables exponential random backoff on `NO_ACK` frame retries
    /// (default `true`).
    #[inline]
    pub fn set_no_ack_retry_backoff_enabled(&mut self, enabled: bool) {
        self.no_ack_retry_backoff_enabled = enabled;
    }

    /// Returns the configured post-TX ACK wait timeout in microseconds.
    #[inline]
    pub const fn ack_timeout_us(&self) -> u64 {
        self.ack_timeout_us
    }

    /// Sets the post-TX ACK wait timeout in microseconds (default [`DEFAULT_ACK_TIMEOUT_US`]).
    #[inline]
    pub fn set_ack_timeout_us(&mut self, timeout_us: u64) {
        self.ack_timeout_us = timeout_us;
    }

    /// Returns `true` if an `AckReq == 1` TX is currently awaiting an over-the-air ACK.
    #[inline]
    pub const fn has_pending_ack_wait(&self) -> bool {
        self.pending_ack_wait.is_some()
    }

    /// Configures the lead time (us) before `tx_time_us` at which scheduled transmissions
    /// are dispatched to the radio HAL.
    #[inline]
    pub fn set_schedule_lead_us(&mut self, lead_us: u64) {
        self.arbiter.set_schedule_lead_us(lead_us);
    }

    /// Encodes an unsolicited TID=0 `PROP_VALUE_IS(LAST_STATUS, status)` Spinel frame
    /// (e.g., for proactive boot or crash-reset notification on bare-metal targets).
    #[inline]
    pub fn encode_reset_status_frame(iid: Iid, status: u8, out: &mut [u8]) -> Option<usize> {
        encode_reset_status_frame(iid, status, out)
    }

    #[inline]
    fn effective_ack_timeout_us(&self, is_2015: bool) -> u64 {
        if self.ack_timeout_us == DEFAULT_ACK_TIMEOUT_US {
            if is_2015 {
                DEFAULT_ACK_TIMEOUT_US
            } else {
                // IEEE 802.15.4-2006 macAckWaitDuration (864 us) + Imm-Ack airtime (352 us) = 1,216 us;
                // 1,400 us leaves +184 us margin while saving 600 us per NO_ACK.
                1_400
            }
        } else {
            self.ack_timeout_us
        }
    }

    /// Returns a snapshot reference to [`RcpTelemetry`].
    #[inline]
    pub const fn telemetry(&self) -> &RcpTelemetry {
        &self.telemetry
    }

    /// Returns whether the most recent terminal TX attempt had its MAC header updated
    /// by the RCP (e.g., monotonic frame counter stamped during TX security processing).
    #[inline]
    pub const fn last_tx_header_updated(&self) -> bool {
        self.last_tx_header_updated
    }

    /// Returns the [`PanConfig`] for `iid` (`Thread` or `Zigbee`).
    #[inline]
    pub const fn pan_config(&self, iid: Iid) -> Option<&PanConfig> {
        match iid {
            Iid::Thread => Some(&self.pans[0]),
            Iid::Zigbee => Some(&self.pans[1]),
            _ => None,
        }
    }

    /// Returns a mutable [`PanConfig`] for `iid` (`Thread` or `Zigbee`).
    ///
    /// Invalidates any pending `BCMATCH` ACK plan for `iid` so mutations cannot leave a
    /// stale pre-built ACK cached.
    #[inline]
    pub fn pan_config_mut(&mut self, iid: Iid) -> Option<&mut PanConfig> {
        if self.pending_ack_valid && self.pending_ack.iid == iid {
            self.clear_pending_ack();
        }
        match iid {
            Iid::Thread => Some(&mut self.pans[0]),
            Iid::Zigbee => Some(&mut self.pans[1]),
            _ => None,
        }
    }

    /// Enables or disables OpenThread wire-metadata framing on `PROP_STREAM_RAW` for `iid`.
    #[inline]
    pub fn set_stream_raw_ot_metadata(&mut self, iid: Iid, enabled: bool) {
        if let Some(pan) = self.pan_config_mut(iid) {
            pan.stream_raw_ot_metadata = enabled;
        }
    }

    /// Configures the factory/hardware IEEE EUI-64 address for `iid` (`SPINEL_PROP_HWADDR`).
    ///
    /// Unlike [`PanConfig::ext_addr`], this value is preserved across `CmdReset` and
    /// `SoftResetIid`.
    #[inline]
    pub fn set_hw_addr(&mut self, iid: Iid, hw_addr: u64) {
        match iid {
            Iid::Thread => self.hw_addrs[0] = hw_addr,
            Iid::Zigbee => self.hw_addrs[1] = hw_addr,
            _ => {}
        }
    }

    /// Returns the hardware EUI-64 address for `iid` (`hw_addr` if explicitly configured,
    /// otherwise falling back to `PanConfig::ext_addr`).
    #[inline]
    pub const fn hw_addr(&self, iid: Iid) -> Option<u64> {
        let idx = match iid {
            Iid::Thread => 0,
            Iid::Zigbee => 1,
            _ => return None,
        };
        if self.hw_addrs[idx] != 0 {
            Some(self.hw_addrs[idx])
        } else {
            Some(self.pans[idx].ext_addr)
        }
    }

    /// Allocates the next MAC frame counter for `iid` from the unified monotonic counter
    /// shared with RCP-generated IEEE 802.15.4-2015 Enh-Acks.
    ///
    /// Returns `Some(fc)` and increments the stored counter with `checked_add(1)`, or `None`
    /// if `iid` is unsupported or `frame_counter == u32::MAX` (refusing to wrap).
    /// Invalidates any pending `BCMATCH` ACK plan for `iid` so it cannot reuse `fc`.
    pub fn allocate_tx_frame_counter(&mut self, iid: Iid) -> Option<u32> {
        let pan = self.pan_config_mut(iid)?;
        let fc = pan.frame_counter;
        let next = fc.checked_add(1)?;
        pan.frame_counter = next;
        if self.pending_ack_valid && self.pending_ack.iid == iid {
            self.clear_pending_ack();
        }
        Some(fc)
    }

    /// Sets the unified MAC frame counter for `iid` (shared between host TX frames and
    /// RCP-generated IEEE 802.15.4-2015 Enh-Acks).
    ///
    /// Invalidates any pending `BCMATCH` ACK plan for `iid` so it cannot emit a stale counter.
    pub fn set_mac_frame_counter(&mut self, iid: Iid, fc: u32) {
        if let Some(pan) = self.pan_config_mut(iid) {
            pan.frame_counter = fc;
            if self.pending_ack_valid && self.pending_ack.iid == iid {
                self.clear_pending_ack();
            }
        }
    }

    /// Builds an OpenThread Spinel asynchronous TX-done confirmation packet:
    /// `PropValueIs(LastStatus, [status, frame_pending, header_updated, ...])`
    /// matching upstream OpenThread `NcpBase::HandleTransmitDone` (`ncp_base_radio.cpp:285-298`)
    /// and [`poll_tx_with_spinel`](Self::poll_tx_with_spinel):
    /// - If and only if `status == SPINEL_STATUS_OK`, appends the ACK `ParseRadioFrame`
    ///   encoded via `encode_stream_raw_rx` (`ack_psdu.unwrap_or(&[])` + `StreamRawRxMeta`).
    /// - If `header_sec` is `Some((key_id, frame_counter))` (`header_updated == 1`), appends
    ///   `key_id: u8` and `frame_counter: u32 LE` immediately after.
    ///
    /// Writes directly into `SpinelPacket::uninit()` without zero-initializing unused tail bytes.
    /// Returns `None` if the encoded frame would exceed [`MAX_SPINEL_PACKET_LEN`].
    pub fn build_tx_done_spinel(
        &self,
        iid: Iid,
        tid: u8,
        status: u8,
        ack_psdu: Option<&[u8]>,
        header_sec: Option<(u8, u32)>,
    ) -> Option<SpinelPacket> {
        self.build_tx_done_spinel_with_meta(iid, tid, status, ack_psdu, 0, 0, 0, 0, header_sec)
    }

    /// Variant of [`build_tx_done_spinel`](Self::build_tx_done_spinel) that populates
    /// real ACK radio metadata (`rssi`, `noise_floor`, `lqi`, `timestamp_us`) when
    /// `status == SPINEL_STATUS_OK`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_tx_done_spinel_with_meta(
        &self,
        iid: Iid,
        tid: u8,
        status: u8,
        ack_psdu: Option<&[u8]>,
        rssi: i8,
        noise_floor: i8,
        lqi: u8,
        timestamp_us: u64,
        header_sec: Option<(u8, u32)>,
    ) -> Option<SpinelPacket> {
        let mut status_buf = [0u8; 3];
        let status_len = encode_uint21(u32::from(status), &mut status_buf).ok()?;
        let frame_pending = ack_psdu.is_some_and(|ack| ack.len() >= 2 && (ack[0] & (1 << 4)) != 0);
        let ack_bytes = ack_psdu.unwrap_or(&[]);
        let ack_total = if status == SPINEL_STATUS_OK {
            ack_bytes.len().checked_add(STREAM_RAW_RX_META_OVERHEAD)?
        } else {
            0
        };
        let sec_len = if header_sec.is_some() { 5 } else { 0 };
        let total = 3usize
            .checked_add(status_len)?
            .checked_add(2)?
            .checked_add(ack_total)?
            .checked_add(sec_len)?;
        if total > MAX_SPINEL_PACKET_LEN {
            return None;
        }

        let mut pkt = SpinelPacket::uninit();
        let ptr = pkt.buf.as_mut_ptr().cast::<u8>();
        let mut pos;
        // SAFETY: `total <= MAX_SPINEL_PACKET_LEN`, and each write below stays strictly
        // within `0..total` before `pkt.len` is set to `pos as u16`.
        unsafe {
            *ptr = SpinelHeader::new(iid, tid).to_byte();
            *ptr.add(1) = SpinelCmd::PropValueIs as u8;
            *ptr.add(2) = SpinelProp::LastStatus.to_u32() as u8;
            pos = 3;
            core::ptr::copy_nonoverlapping(status_buf.as_ptr(), ptr.add(pos), status_len);
            pos += status_len;
            *ptr.add(pos) = u8::from(frame_pending);
            *ptr.add(pos + 1) = u8::from(header_sec.is_some());
            pos += 2;
        }

        if status == SPINEL_STATUS_OK {
            let ack_meta = StreamRawRxMeta {
                rssi,
                noise_floor,
                flags: 0,
                channel: self.channel,
                lqi,
                timestamp_us,
                rx_error: 0,
                ack_key_id: 0,
                ack_frame_counter: 0,
            };
            // SAFETY: `pos + ack_total <= total <= MAX_SPINEL_PACKET_LEN`; initializing
            // `0..ack_total` before creating `&mut [u8]` avoids UB on uninitialized memory.
            let ack_slice = unsafe {
                core::ptr::write_bytes(ptr.add(pos), 0, ack_total);
                core::slice::from_raw_parts_mut(ptr.add(pos), ack_total)
            };
            let written = encode_stream_raw_rx(ack_bytes, &ack_meta, ack_slice).ok()?;
            pos += written;
        }

        if let Some((key_id, fc)) = header_sec {
            let fc_bytes = fc.to_le_bytes();
            // SAFETY: `pos + 5 <= total <= MAX_SPINEL_PACKET_LEN`.
            unsafe {
                *ptr.add(pos) = key_id;
                core::ptr::copy_nonoverlapping(fc_bytes.as_ptr(), ptr.add(pos + 1), 4);
            }
            pos += 5;
        }

        pkt.len = pos as u16;
        Some(pkt)
    }

    /// Returns a shared reference to the O(1) source-match table.
    #[inline]
    pub const fn src_match(&self) -> &SourceMatchTable<1024> {
        &self.src_match
    }

    /// Returns a mutable reference to the O(1) source-match table.
    ///
    /// Invalidates any pending `BCMATCH` ACK plan so FPB changes take effect immediately.
    #[inline]
    pub fn src_match_mut(&mut self) -> &mut SourceMatchTable<1024> {
        self.clear_pending_ack();
        &mut self.src_match
    }

    /// Returns a shared reference to the cross-stack TX arbiter.
    #[inline]
    pub const fn arbiter(&self) -> &TxArbiter {
        &self.arbiter
    }

    /// Returns a mutable reference to the cross-stack TX arbiter.
    #[inline]
    pub fn arbiter_mut(&mut self) -> &mut TxArbiter {
        &mut self.arbiter
    }

    /// Performs a stack-isolated soft reset of ONLY `iid`:
    /// clears its TX queue, clears its source-match entries, resets its [`PanConfig`] back to
    /// clean defaults (zeroizing any security key while preserving factory `hw_addr`),
    /// and cancels any pending ACK plan for `iid`.
    ///
    /// The sibling IID's PAN config, TX queue, source-match entries, and counters
    /// remain completely untouched.
    pub fn soft_reset_iid(&mut self, iid: Iid) {
        self.arbiter.clear_iid(iid);
        self.src_match.clear_iid(iid);
        match iid {
            Iid::Thread => {
                if let Some(ref mut key) = self.pans[0].security_key {
                    key.zeroize();
                }
                if let Some(ref mut key) = self.pans[0].security_key_prev {
                    key.zeroize();
                }
                if let Some(ref mut key) = self.pans[0].security_key_next {
                    key.zeroize();
                }
                self.pans[0] = PanConfig::default();
                self.cached_aes[0] = None;
            }
            Iid::Zigbee => {
                if let Some(ref mut key) = self.pans[1].security_key {
                    key.zeroize();
                }
                if let Some(ref mut key) = self.pans[1].security_key_prev {
                    key.zeroize();
                }
                if let Some(ref mut key) = self.pans[1].security_key_next {
                    key.zeroize();
                }
                self.pans[1] = PanConfig::default();
                self.cached_aes[1] = None;
            }
            _ => {}
        }
        if self.pending_ack_valid && self.pending_ack.iid == iid {
            self.clear_pending_ack();
        }
        if self.pending_ack_wait.as_ref().is_some_and(|w| w.iid == iid) {
            self.pending_ack_wait = None;
            self.last_tx_seq_num = None;
        }
        if self.active_tx_req.as_ref().is_some_and(|r| r.iid == iid) {
            self.hal.abort_tx();
            self.active_tx_req = None;
            self.last_tx_seq_num = None;
        }
        if let Some(ref pkt) = self.pending_tx_done {
            if pkt
                .as_bytes()
                .first()
                .and_then(|&b| SpinelHeader::from_byte(b).ok())
                .is_some_and(|h| h.iid == iid)
            {
                self.pending_tx_done = None;
            }
        }
        self.telemetry.soft_resets += 1;
    }

    /// Cancels any pre-built `BCMATCH` ACK plan when an RX frame is aborted mid-air.
    #[inline]
    pub fn on_rx_abort(&mut self) {
        self.clear_pending_ack();
    }

    /// `BCMATCH` mid-frame ISR hook: parses the arriving MAC header prefix BEFORE EOF,
    /// matches `(dst_pan_id, dst_addr)` against active PANs, performs O(1) source-match
    /// FPB lookup, and pre-builds the Imm-Ack or encrypted Thread 2015 Enh-Ack (with CSL IE).
    ///
    /// When `phr_psdu_len` is `Some(len)`, computes exact `expected_rx_end_us = rx_start_us + 192 + len * 32`
    /// so `csl_phase` reflects the exact Enh-Ack MHR transmission timestamp (`expected_rx_end_us + 192 + 192`).
    pub fn on_header_prefix(
        &mut self,
        prefix_bytes: &[u8],
        rx_start_us: u64,
        phr_psdu_len: Option<usize>,
    ) -> Option<PendingAckPlan> {
        self.clear_pending_ack();

        let prefix = parse_header_prefix(prefix_bytes).ok()?;
        if !prefix.fcf.ack_request || prefix.fcf.frame_type == FrameType::Ack {
            return None;
        }
        let (iid, idx) = self.match_unicast_pan(&prefix)?;

        let expected_rx_end_us = phr_psdu_len.map(|len| {
            rx_start_us
                .saturating_add(192)
                .saturating_add((len as u64) * 32)
        });
        let (incoming_sec_level, incoming_key_id) = if prefix.fcf.security_enabled {
            extract_incoming_aux_sec(prefix_bytes, prefix.header_len)
        } else {
            (None, None)
        };
        let mac_cmd_id =
            if prefix.fcf.frame_type == FrameType::MacCommand && !prefix.fcf.security_enabled {
                prefix_bytes.get(prefix.header_len).copied()
            } else {
                None
            };
        if !self.build_ack_plan_into_idx(
            iid,
            idx,
            &prefix,
            incoming_sec_level,
            incoming_key_id,
            mac_cmd_id,
            true,
            rx_start_us,
            expected_rx_end_us,
        ) {
            return None;
        }

        let hdr_len = prefix.header_len;
        if hdr_len > 0 && hdr_len <= 23 && prefix_bytes.len() >= hdr_len {
            let pan = &self.pans[idx];
            self.pending_hdr_cache.hdr_bytes[..hdr_len].copy_from_slice(&prefix_bytes[..hdr_len]);
            self.pending_hdr_cache.hdr_len = hdr_len as u8;
            self.pending_hdr_cache.pan_id = pan.pan_id;
            self.pending_hdr_cache.short_addr = pan.short_addr;
            self.pending_hdr_cache.ext_addr = pan.ext_addr;
            self.pending_hdr_cache.csl_period = pan.csl_period;
            self.pending_hdr_cache.csl_phase_ref_us = pan.csl_phase_ref_us;
            self.pending_hdr_cache.csl_peer_short_addr = pan.csl_peer_short_addr;
            self.pending_hdr_cache.csl_peer_ext_addr = pan.csl_peer_ext_addr;
        }

        Some(self.pending_ack)
    }

    /// EOF RX handler: verifies FCS, fires the pre-built Imm-Ack or Enh-Ack at exact
    /// hardware timestamp `rx_end_us + 192` us (`A_TURNAROUND_TIME_US`), and emits one or
    /// more Spinel `PROP_STREAM_RAW` `PropValueIs` frames tagged with each matching `Iid`.
    ///
    /// Wrapper around [`on_frame_received_with_rssi`](Self::on_frame_received_with_rssi)
    /// using default `rssi_dbm = -50` and `lqi = 255`.
    pub fn on_frame_received(&mut self, raw_frame: &[u8], rx_end_us: u64) -> RxOutcome {
        self.on_frame_received_with_rssi(raw_frame, rx_end_us, -50, 255)
    }

    /// EOF RX handler with explicit radio `rssi_dbm` and `lqi` metadata:
    /// verifies FCS, updates [`last_rx_rssi_dbm`](Self::last_rx_rssi_dbm) for
    /// `SPINEL_PROP_PHY_RSSI`, correlates incoming ACKs against any active
    /// `PendingAckWait`, fires any pre-built Imm-Ack/Enh-Ack at `rx_end_us + 192` us,
    /// and propagates real `rssi_dbm`/`lqi` into `StreamRawRxMeta`.
    pub fn on_frame_received_with_rssi(
        &mut self,
        raw_frame: &[u8],
        rx_end_us: u64,
        rssi_dbm: i8,
        lqi: u8,
    ) -> RxOutcome {
        if raw_frame.len() > MAX_PSDU_LEN {
            self.clear_pending_ack();
            return RxOutcome::DroppedInvalidFrame;
        }
        let fcs_ok = if H::HW_FCS {
            raw_frame.len() >= 5
        } else {
            raw_frame.len() >= 4 && verify_ieee802154_fcs(raw_frame)
        };
        if !fcs_ok {
            self.clear_pending_ack();
            self.telemetry.fcs_drops += 1;
            return RxOutcome::DroppedFcs;
        }

        self.last_rx_rssi_dbm = rssi_dbm;
        let body = &raw_frame[..raw_frame.len() - 2];

        // BCMATCH -> EOF fast path: skip redundant `parse_header_prefix`, `match_pan`, and
        // ACK rebuild when the pre-built ACK plan matches exact header bytes, timing/CSL phase,
        // and unchanged PAN/CSL parameters.
        if self.pending_ack_valid {
            let plan = &self.pending_ack;
            let tx_time = rx_end_us.saturating_add(A_TURNAROUND_TIME_US);
            let hdr_len = self.pending_hdr_cache.hdr_len as usize;
            let idx = (plan.iid as usize) & 1;
            let pan = &self.pans[idx];
            let sibling = &self.pans[1 - idx];
            let sibling_promisc = sibling.phy_enabled && sibling.promiscuous_mode != 0;
            let sec_level_ok = if plan.is_enh_ack && plan.security_enabled {
                let (body_sec_level, body_key_id) = extract_incoming_aux_sec(body, hdr_len);
                body_sec_level.is_some()
                    && body_sec_level == plan.sec_level
                    && body_key_id.is_some_and(|k| k != 0 && plan.key_id == Some(k))
            } else {
                true
            };
            let timing_ok = match plan.csl_period {
                None => true,
                Some(period) => {
                    period > 0
                        && pan.csl_period == period
                        && plan.csl_phase
                            == Some(compute_csl_phase(pan, tx_time.saturating_add(192)))
                }
            };
            if timing_ok
                && hdr_len > 0
                && body.len() >= hdr_len
                && body[..hdr_len] == self.pending_hdr_cache.hdr_bytes[..hdr_len]
                && sec_level_ok
                && (pan.src_match_enabled
                    || plan.frame_version == FrameVersion::Ieee2015
                    || (body[0] & 0x07) != 0x03
                    || plan.security_enabled
                    || plan.frame_pending == (body.get(hdr_len).copied() == Some(0x04)))
                && pan.phy_enabled
                && pan.enabled
                && !sibling_promisc
                && pan.pan_id == self.pending_hdr_cache.pan_id
                && pan.short_addr == self.pending_hdr_cache.short_addr
                && pan.ext_addr == self.pending_hdr_cache.ext_addr
                && pan.csl_period == self.pending_hdr_cache.csl_period
                && pan.csl_phase_ref_us == self.pending_hdr_cache.csl_phase_ref_us
                && pan.csl_peer_short_addr == self.pending_hdr_cache.csl_peer_short_addr
                && pan.csl_peer_ext_addr == self.pending_hdr_cache.csl_peer_ext_addr
            {
                let iid = plan.iid;
                let plan_frame_pending = plan.frame_pending;
                let ot_meta = pan.stream_raw_ot_metadata;
                let pan_tx_power = Self::clamp_tx_power_for_region(
                    self.region_code,
                    self.channel,
                    pan.tx_power_dbm,
                );
                self.hal.set_tx_power(pan_tx_power);
                let tx_ok = match transmit_ack_with_fallback(
                    &mut self.hal,
                    tx_time,
                    rx_end_us,
                    plan.ack_bytes(),
                ) {
                    Ok(actual_tx_time) => Some((
                        actual_tx_time,
                        plan.used_fc,
                        plan.ack_len,
                        plan.is_enh_ack,
                        plan.key_id.zip(plan.used_fc),
                    )),
                    Err(_) => None,
                };
                self.clear_pending_ack();

                let (ack_sent, ack_was_enh, ack_tx_time_us, ack_sec) =
                    if let Some((actual_tx_time, used_fc, ack_len, is_enh_ack, ack_sec)) = tx_ok {
                        if let Some(fc) = used_fc {
                            self.pans[idx].frame_counter = fc + 1;
                        }
                        self.arbiter
                            .mark_ack_tx_started(actual_tx_time.saturating_add(TxArbiter::<
                                DEFAULT_QUEUE_CAP,
                            >::ack_airtime_us(
                                ack_len as usize
                            )));
                        if is_enh_ack {
                            self.telemetry.enh_acks_sent += 1;
                        } else {
                            self.telemetry.imm_acks_sent += 1;
                        }
                        (true, is_enh_ack, Some(actual_tx_time), ack_sec)
                    } else {
                        self.telemetry.acks_dropped += 1;
                        (false, false, None, None)
                    };

                let Ok(pkt) = self.build_rx_stream_raw_packet_with_meta(
                    iid,
                    ot_meta,
                    raw_frame,
                    rx_end_us,
                    rssi_dbm,
                    lqi,
                    ack_sent,
                    ack_sec,
                    plan_frame_pending,
                ) else {
                    return RxOutcome::DroppedInvalidFrame;
                };
                self.arbiter.record_airtime_us(
                    rx_end_us,
                    (192u64 + (raw_frame.len() as u64) * 32u64) as u32,
                );
                self.telemetry.rx_frames += 1;
                return RxOutcome::Received {
                    iid,
                    ack_sent,
                    ack_was_enh,
                    ack_tx_time_us,
                    packets: [Some(pkt), None],
                    count: 1,
                };
            }
        }

        let Ok(prefix) = parse_header_prefix(body) else {
            self.clear_pending_ack();
            return RxOutcome::DroppedInvalidFrame;
        };

        // Correlate incoming Imm-Ack / 2015 Enh-Ack against an in-flight `PendingAckWait`.
        if prefix.fcf.frame_type == FrameType::Ack {
            if let Some(wait) = self.pending_ack_wait.as_ref() {
                if self.ack_matches_pending_wait(&prefix, wait) {
                    let wait_tx_sent = wait.tx_sent;
                    let wait_tx_len = wait.tx_req.len;
                    let wait_csma_ca_enabled = wait.tx_req.csma_ca_enabled;
                    let wait_iid = wait.iid;
                    let wait_tid = wait.tid;
                    let wait_header_updated = wait.header_updated;
                    let wait_tx_key_id = wait.tx_key_id;
                    let wait_tx_frame_counter = wait.tx_frame_counter;
                    if !wait_tx_sent {
                        let tx_airtime_us = (192u64 + (wait_tx_len as u64) * 32u64) as u32;
                        self.arbiter.record_airtime_us(rx_end_us, tx_airtime_us);
                        if wait_csma_ca_enabled {
                            self.arbiter.record_cca_result(rx_end_us, true);
                        }
                        self.hal.abort_tx();
                    }
                    self.clear_pending_ack();
                    self.pending_ack_wait = None;
                    self.active_tx_req = None;
                    self.last_tx_seq_num = None;
                    if self.arbiter.active_tx_iid_at(rx_end_us) == Some(wait_iid) {
                        self.arbiter.mark_tx_complete();
                    }
                    self.last_tx_header_updated = wait_header_updated;
                    self.last_tx_key_id = wait_tx_key_id;
                    self.last_tx_frame_counter = wait_tx_frame_counter;
                    let header_sec = if wait_header_updated {
                        Some((wait_tx_key_id, wait_tx_frame_counter))
                    } else {
                        None
                    };
                    let ack_ts = rx_end_us.saturating_sub(32u64 + (raw_frame.len() as u64) * 32u64);
                    // Per Spinel §3.1, TID = 0 is fire-and-forget: suppress LastStatus reply.
                    self.pending_tx_done = if wait_tid == 0 {
                        None
                    } else {
                        self.build_tx_done_spinel_with_meta(
                            wait_iid,
                            wait_tid,
                            SPINEL_STATUS_OK,
                            Some(raw_frame),
                            rssi_dbm,
                            self.hal.ambient_rssi_dbm(),
                            lqi,
                            ack_ts,
                            header_sec,
                        )
                    };

                    // Deliver to a promiscuous sibling observer if enabled, but do NOT
                    // duplicate our own matched ACK as an unsolicited StreamRaw RX on `wait.iid`.
                    let mut packets = [None; 2];
                    let mut count = 0usize;
                    let sibling_idx = 1 - ((wait_iid as usize) & 1);
                    let sibling_iid = if sibling_idx == 0 {
                        Iid::Thread
                    } else {
                        Iid::Zigbee
                    };
                    if self.pans[sibling_idx].phy_enabled
                        && self.pans[sibling_idx].promiscuous_mode != 0
                    {
                        if let Ok(pkt) = self.build_rx_stream_raw_packet(
                            sibling_iid,
                            raw_frame,
                            rx_end_us,
                            rssi_dbm,
                            lqi,
                            false,
                            None,
                            false,
                        ) {
                            packets[0] = Some(pkt);
                            count = 1;
                        }
                    }
                    self.arbiter.record_airtime_us(
                        rx_end_us,
                        (192u64 + (raw_frame.len() as u64) * 32u64) as u32,
                    );
                    self.telemetry.rx_frames += 1;
                    return RxOutcome::Received {
                        iid: wait_iid,
                        ack_sent: false,
                        ack_was_enh: false,
                        ack_tx_time_us: None,
                        packets,
                        count,
                    };
                }
            }
        }

        let (matches, count) = self.match_pan(&prefix, rx_end_us);
        if count == 0 {
            self.clear_pending_ack();
            self.arbiter.record_airtime_us(
                rx_end_us,
                (192u64 + (raw_frame.len() as u64) * 32u64) as u32,
            );
            self.telemetry.pan_filter_drops += 1;
            return RxOutcome::DroppedPanFilter;
        }

        let (iid, is_unicast) = matches[0].unwrap();

        // Found on real ZBT-2 hardware (2026-12-05): Never allow a stray (unmatched)
        // Imm-Ack/Enh-Ack to clobber `active_tx_req` or `arbiter` when `pending_ack_wait`
        // is active or `H::ASYNC_TX` is true (otherwise an in-flight `AckReq=0` broadcast
        // or active `PendingAckWait` loses its Spinel `LastStatus` -> 5 s `otbr-agent` timeout).
        if prefix.fcf.frame_type == FrameType::Ack
            && self.pending_ack_wait.is_none()
            && !H::ASYNC_TX
        {
            let is_addrless_imm_ack =
                prefix.dst_pan_id.is_none() && matches!(prefix.dst_addr, Addr::None);
            // S-05: an addressless 2006 Imm-Ack MUST match the active TX's sequence number
            // (`last_tx_seq_num`) before clearing `active_tx`, so a stray neighbor Imm-Ack
            // cannot prematurely terminate our TX/ACK window.
            let imm_ack_seq_matches = self
                .last_tx_seq_num
                .is_some_and(|seq| prefix.seq_num == Some(seq));
            for entry in matches[..count].iter().flatten() {
                let addressed_to_iid = entry.1
                    || (is_addrless_imm_ack
                        && imm_ack_seq_matches
                        && self.pans[(entry.0 as usize) & 1].enabled);
                if addressed_to_iid && self.arbiter.active_tx_iid_at(rx_end_us) == Some(entry.0) {
                    self.arbiter.mark_tx_complete();
                    self.last_tx_seq_num = None;
                    self.active_tx_req = None;
                }
            }
        }

        let mut ack_sent = false;
        let mut ack_was_enh = false;
        let mut ack_tx_time_us = None;
        let mut ack_frame_pending = false;
        let mut ack_sec: Option<(u8, u32)> = None;

        let (incoming_sec_level, incoming_key_id) = if prefix.fcf.security_enabled {
            extract_incoming_aux_sec(body, prefix.header_len)
        } else {
            (None, None)
        };

        let needs_ack =
            is_unicast && prefix.fcf.ack_request && prefix.fcf.frame_type != FrameType::Ack;
        if needs_ack {
            let tx_time = rx_end_us.saturating_add(A_TURNAROUND_TIME_US);
            let idx = match iid {
                Iid::Thread => 0,
                Iid::Zigbee => 1,
                _ => 0,
            };
            let (actual_csl_phase, actual_csl_period) = if prefix.fcf.frame_version
                == FrameVersion::Ieee2015
                && self.pans[idx].should_emit_csl_ie(prefix.src_addr)
            {
                (
                    Some(compute_csl_phase(
                        &self.pans[idx],
                        tx_time.saturating_add(192),
                    )),
                    Some(self.pans[idx].csl_period),
                )
            } else {
                (None, None)
            };

            let mac_cmd_id =
                if prefix.fcf.frame_type == FrameType::MacCommand && !prefix.fcf.security_enabled {
                    body.get(prefix.header_len).copied()
                } else {
                    None
                };
            let reuse_pending = self.pending_ack_valid && {
                let p = &self.pending_ack;
                let pan = &self.pans[idx];
                let cache = &self.pending_hdr_cache;
                let fpb_consistent = pan.src_match_enabled
                    || prefix.fcf.frame_version == FrameVersion::Ieee2015
                    || prefix.fcf.frame_type != FrameType::MacCommand
                    || prefix.fcf.security_enabled
                    || p.frame_pending == (mac_cmd_id == Some(0x04));
                p.iid == iid
                    && p.seq_num == prefix.seq_num
                    && p.src_addr == prefix.src_addr
                    && p.frame_version == prefix.fcf.frame_version
                    && p.security_enabled == prefix.fcf.security_enabled
                    && fpb_consistent
                    && (!p.is_enh_ack
                        || (p.ack_dst_pan_id == prefix.src_pan_id.or(prefix.dst_pan_id)
                            && p.sec_level == incoming_sec_level
                            && (!prefix.fcf.security_enabled
                                || incoming_key_id.is_some_and(|k| k != 0 && p.key_id == Some(k)))))
                    && p.csl_phase == actual_csl_phase
                    && p.csl_period == actual_csl_period
                    && pan.pan_id == cache.pan_id
                    && pan.ext_addr == cache.ext_addr
                    && pan.csl_period == cache.csl_period
                    && pan.csl_phase_ref_us == cache.csl_phase_ref_us
                    && pan.csl_peer_short_addr == cache.csl_peer_short_addr
                    && pan.csl_peer_ext_addr == cache.csl_peer_ext_addr
            };

            if reuse_pending {
                let eff_dbm = Self::clamp_tx_power_for_region(
                    self.region_code,
                    self.channel,
                    self.pans[idx].tx_power_dbm,
                );
                self.hal.set_tx_power(eff_dbm);
                let tx_ok = {
                    let plan = &self.pending_ack;
                    match transmit_ack_with_fallback(
                        &mut self.hal,
                        tx_time,
                        rx_end_us,
                        plan.ack_bytes(),
                    ) {
                        Ok(actual_tx_time) => Some((
                            actual_tx_time,
                            plan.used_fc,
                            plan.ack_len,
                            plan.is_enh_ack,
                            plan.frame_pending,
                            plan.key_id.zip(plan.used_fc),
                        )),
                        Err(_) => None,
                    }
                };
                self.clear_pending_ack();
                if let Some((actual_tx_time, used_fc, ack_len, is_enh_ack, fpb, sec)) = tx_ok {
                    if let Some(fc) = used_fc {
                        self.pans[idx].frame_counter = fc + 1;
                    }
                    self.arbiter
                        .mark_ack_tx_started(actual_tx_time.saturating_add(TxArbiter::<
                            DEFAULT_QUEUE_CAP,
                        >::ack_airtime_us(
                            ack_len as usize
                        )));
                    ack_sent = true;
                    ack_was_enh = is_enh_ack;
                    ack_tx_time_us = Some(actual_tx_time);
                    ack_frame_pending = fpb;
                    ack_sec = sec;
                    if is_enh_ack {
                        self.telemetry.enh_acks_sent += 1;
                    } else {
                        self.telemetry.imm_acks_sent += 1;
                    }
                } else {
                    self.telemetry.acks_dropped += 1;
                }
            } else {
                self.clear_pending_ack();
                if self.build_ack_plan_into_idx(
                    iid,
                    idx,
                    &prefix,
                    incoming_sec_level,
                    incoming_key_id,
                    mac_cmd_id,
                    false,
                    rx_end_us,
                    Some(rx_end_us),
                ) {
                    let eff_dbm = Self::clamp_tx_power_for_region(
                        self.region_code,
                        self.channel,
                        self.pans[idx].tx_power_dbm,
                    );
                    self.hal.set_tx_power(eff_dbm);
                    let tx_ok = {
                        let plan = &self.pending_ack;
                        match transmit_ack_with_fallback(
                            &mut self.hal,
                            tx_time,
                            rx_end_us,
                            plan.ack_bytes(),
                        ) {
                            Ok(actual_tx_time) => Some((
                                actual_tx_time,
                                plan.used_fc,
                                plan.ack_len,
                                plan.is_enh_ack,
                                plan.frame_pending,
                                plan.key_id.zip(plan.used_fc),
                            )),
                            Err(_) => None,
                        }
                    };
                    self.clear_pending_ack();
                    if let Some((actual_tx_time, used_fc, ack_len, is_enh_ack, fpb, sec)) = tx_ok {
                        if let Some(fc) = used_fc {
                            self.pans[idx].frame_counter = fc + 1;
                        }
                        self.arbiter
                            .mark_ack_tx_started(actual_tx_time.saturating_add(TxArbiter::<
                                DEFAULT_QUEUE_CAP,
                            >::ack_airtime_us(
                                ack_len as usize
                            )));
                        ack_sent = true;
                        ack_was_enh = is_enh_ack;
                        ack_tx_time_us = Some(actual_tx_time);
                        ack_frame_pending = fpb;
                        ack_sec = sec;
                        if is_enh_ack {
                            self.telemetry.enh_acks_sent += 1;
                        } else {
                            self.telemetry.imm_acks_sent += 1;
                        }
                    } else {
                        self.telemetry.acks_dropped += 1;
                    }
                }
            }
        } else {
            self.clear_pending_ack();
        }

        let mut packets = [None; 2];
        for (slot, entry) in packets.iter_mut().zip(matches[..count].iter().flatten()) {
            let is_acked_iid = ack_sent && entry.0 == iid;
            let Ok(pkt) = self.build_rx_stream_raw_packet(
                entry.0,
                raw_frame,
                rx_end_us,
                rssi_dbm,
                lqi,
                is_acked_iid,
                if is_acked_iid { ack_sec } else { None },
                is_acked_iid && ack_frame_pending,
            ) else {
                return RxOutcome::DroppedInvalidFrame;
            };
            *slot = Some(pkt);
        }

        self.arbiter.record_airtime_us(
            rx_end_us,
            (192u64 + (raw_frame.len() as u64) * 32u64) as u32,
        );
        self.telemetry.rx_frames += 1;
        RxOutcome::Received {
            iid,
            ack_sent,
            ack_was_enh,
            ack_tx_time_us,
            packets,
            count,
        }
    }

    /// Polls the cross-stack TX arbiter and executes CCA + radio TX via [`RadioHal`].
    pub fn poll_tx(&mut self) -> TxPollOutcome {
        self.poll_tx_inner(false)
    }

    /// Returns `(header_updated, tx_key_id, tx_frame_counter)` from the most recent
    /// terminal TX completion.
    #[inline]
    pub const fn last_tx_sec_meta(&self) -> (bool, u8, u32) {
        (
            self.last_tx_header_updated,
            self.last_tx_key_id,
            self.last_tx_frame_counter,
        )
    }

    /// Writes a Spinel TX-done `PropValueIs(LastStatus, ...)` (without ACK PSDU) into
    /// `out_spinel` using `self.last_tx_*` header security metadata.
    fn write_tx_done_status(
        &self,
        iid: Iid,
        tid: u8,
        status: u8,
        out_spinel: &mut [u8],
    ) -> Option<usize> {
        // Per Spinel §3.1, TID = 0 is fire-and-forget: suppress unused LastStatus replies.
        if tid == 0 {
            return None;
        }
        let required_len =
            6 + if status == SPINEL_STATUS_OK {
                STREAM_RAW_RX_META_OVERHEAD
            } else {
                0
            } + if self.last_tx_header_updated { 5 } else { 0 };
        if out_spinel.len() < required_len {
            return None;
        }

        out_spinel[0] = SpinelHeader::new(iid, tid).to_byte();
        out_spinel[1] = SpinelCmd::PropValueIs as u8;
        out_spinel[2] = SpinelProp::LastStatus.to_u32() as u8;
        out_spinel[3] = status;
        out_spinel[4] = 0; // frame_pending
        out_spinel[5] = self.last_tx_header_updated as u8;
        let mut end = 6;
        if status == SPINEL_STATUS_OK {
            let empty_ack = StreamRawRxMeta {
                rssi: 0,
                noise_floor: 0,
                flags: 0,
                channel: self.channel,
                lqi: 0,
                timestamp_us: 0,
                rx_error: 0,
                ack_key_id: 0,
                ack_frame_counter: 0,
            };
            let meta_len = encode_stream_raw_rx(&[], &empty_ack, &mut out_spinel[end..]).ok()?;
            end += meta_len;
        }
        if self.last_tx_header_updated {
            if end + 5 > out_spinel.len() {
                return None;
            }
            out_spinel[end] = self.last_tx_key_id;
            out_spinel[end + 1..end + 5].copy_from_slice(&self.last_tx_frame_counter.to_le_bytes());
            end += 5;
        }
        Some(end)
    }

    /// Polls the cross-stack TX arbiter, executes CCA + radio TX via [`RadioHal`], tracks
    /// `PendingAckWait` timeouts and `max_frame_retries` retransmissions, polls async HAL
    /// completion (`hal.poll_tx_complete()`), and when a TX reaches a terminal completion,
    /// encodes the `PropValueIs(LastStatus, ...)` TX-done Spinel frame into `out_spinel`.
    ///
    /// Returns `(outcome, Some(len))` when a TX-done Spinel frame was written to `out_spinel`,
    /// or `(outcome, None)` when no TX completed (including while awaiting an ACK) or
    /// `out_spinel` was too small.
    pub fn poll_tx_with_spinel(&mut self, out_spinel: &mut [u8]) -> (TxPollOutcome, Option<usize>) {
        // 1. Drain any completed TX-done packet produced by an incoming matched ACK.
        if let Some(pkt) = self.pending_tx_done {
            let len = pkt.len();
            if out_spinel.len() < len {
                return (TxPollOutcome::Busy, None);
            }
            self.pending_tx_done = None;
            out_spinel[..len].copy_from_slice(pkt.as_bytes());
            let (iid, tid) = pkt
                .as_bytes()
                .first()
                .and_then(|&b| SpinelHeader::from_byte(b).ok())
                .map_or((Iid::Thread, 0), |h| (h.iid, h.tid));
            return (TxPollOutcome::Transmitted { iid, tid }, Some(len));
        }

        // 2. Poll asynchronous DMA HAL TX completion / async CCA failure.
        if let Some(async_res) = self.hal.poll_tx_complete() {
            match async_res {
                Ok(()) => {
                    if let Some(wait) = self.pending_ack_wait.as_ref() {
                        let need_arm = H::ASYNC_TX && !wait.tx_sent;
                        let is_2015 = wait.tx_req.is_2015_frame();
                        let wait_iid = wait.iid;
                        let tx_airtime_us = (192u64 + (wait.tx_req.len as u64) * 32u64) as u32;
                        let cca_enabled = wait.tx_req.csma_ca_enabled;
                        let now = self.hal.now_us();
                        self.active_tx_req = None;
                        self.arbiter.record_airtime_us(now, tx_airtime_us);
                        if cca_enabled {
                            self.arbiter.record_cca_result(now, true);
                        }
                        if need_arm {
                            let ack_timeout = self.effective_ack_timeout_us(is_2015);
                            let deadline = now.saturating_add(ack_timeout);
                            if let Some(wait_mut) = self.pending_ack_wait.as_mut() {
                                wait_mut.tx_sent = true;
                                wait_mut.deadline_us = deadline;
                            }
                            self.arbiter.mark_tx_started(wait_iid, deadline);
                        }
                    } else {
                        let completed_req = self.active_tx_req.take();
                        self.last_tx_seq_num = None;
                        self.arbiter.mark_tx_complete();
                        if let Some(ref req) = completed_req {
                            let now = self.hal.now_us();
                            let tx_airtime_us = (192u64 + (req.len as u64) * 32u64) as u32;
                            self.arbiter.record_airtime_us(now, tx_airtime_us);
                            if req.csma_ca_enabled {
                                self.arbiter.record_cca_result(now, true);
                            }
                        }
                        if H::ASYNC_TX {
                            if let Some(req) = completed_req {
                                self.record_tx_header_metadata(&req);
                                let written = self.write_tx_done_status(
                                    req.iid,
                                    req.tid,
                                    SPINEL_STATUS_OK,
                                    out_spinel,
                                );
                                return (
                                    TxPollOutcome::Transmitted {
                                        iid: req.iid,
                                        tid: req.tid,
                                    },
                                    written,
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    let failed_req = self
                        .pending_ack_wait
                        .take()
                        .map(|w| w.tx_req)
                        .or_else(|| self.active_tx_req.take());
                    self.active_tx_req = None;
                    self.last_tx_seq_num = None;
                    self.arbiter.mark_tx_complete();
                    if let Some(req) = failed_req {
                        let now = self.hal.now_us();
                        if matches!(err, HalError::ChannelBusy) {
                            self.arbiter.record_cca_result(now, false);
                            // Found on real ZBT-2 hardware (2026-12-05): With HW_CSMA_BACKOFF = true,
                            // allow 1 software CSMA retry (max 2 hardware CSMA bursts = 10 CCA tries,
                            // capped ~25 ms) before emitting SPINEL_STATUS_CCA_FAILURE, eliminating
                            // both 130 ms stalls and spurious TxErrCca on transient Wi-Fi bursts.
                            if H::HW_CSMA_BACKOFF
                                && (req.csma_retries >= 1
                                    || req.csma_retries >= req.max_csma_retries)
                            {
                                self.record_tx_header_metadata(&req);
                                let written = self.write_tx_done_status(
                                    req.iid,
                                    req.tid,
                                    SPINEL_STATUS_CCA_FAILURE,
                                    out_spinel,
                                );
                                return (
                                    TxPollOutcome::ChannelAccessFailure {
                                        iid: req.iid,
                                        tid: req.tid,
                                    },
                                    written,
                                );
                            }
                            match self.arbiter.on_cca_failure_at(req, now) {
                                CcaFailureOutcome::RetryQueued { retries } => {
                                    return (
                                        TxPollOutcome::CcaRetryQueued {
                                            iid: req.iid,
                                            retries,
                                        },
                                        None,
                                    );
                                }
                                CcaFailureOutcome::RetriesExhausted { iid, tid } => {
                                    self.record_tx_header_metadata(&req);
                                    let written = self.write_tx_done_status(
                                        iid,
                                        tid,
                                        SPINEL_STATUS_CCA_FAILURE,
                                        out_spinel,
                                    );
                                    return (
                                        TxPollOutcome::ChannelAccessFailure { iid, tid },
                                        written,
                                    );
                                }
                            }
                        } else if matches!(err, HalError::RadioBusy) {
                            // Found on real ZBT-2 hardware (2026-12-05): never silently
                            // drop `req` if `requeue_front` fails (queue full); emit
                            // `SPINEL_STATUS_CCA_FAILURE` so OTBR never hits a 2 s
                            // `radio tx timeout` -> `RCP recovery`.
                            if self.arbiter.requeue_front(req).is_err() {
                                self.record_tx_header_metadata(&req);
                                let written = self.write_tx_done_status(
                                    req.iid,
                                    req.tid,
                                    SPINEL_STATUS_CCA_FAILURE,
                                    out_spinel,
                                );
                                return (
                                    TxPollOutcome::ChannelAccessFailure {
                                        iid: req.iid,
                                        tid: req.tid,
                                    },
                                    written,
                                );
                            }
                            return (
                                TxPollOutcome::HalError {
                                    iid: req.iid,
                                    tid: req.tid,
                                    err,
                                },
                                None,
                            );
                        } else {
                            // Found on real ZBT-2 hardware (2026-12-05): NEVER emit
                            // `SPINEL_STATUS_FAILURE` on TX-done — OpenThread
                            // `SubMac::HandleTransmitDone()` asserts `false` (SIGABRT)
                            // on `OT_ERROR_FAILED`. Use `SPINEL_STATUS_CCA_FAILURE`.
                            self.record_tx_header_metadata(&req);
                            let written = self.write_tx_done_status(
                                req.iid,
                                req.tid,
                                SPINEL_STATUS_CCA_FAILURE,
                                out_spinel,
                            );
                            return (
                                TxPollOutcome::HalError {
                                    iid: req.iid,
                                    tid: req.tid,
                                    err,
                                },
                                written,
                            );
                        }
                    }
                }
            }
        }

        // 3. Enforce active `PendingAckWait` deadline and `max_frame_retries`.
        if let Some(wait) = self.pending_ack_wait.as_ref() {
            let now = self.hal.now_us();
            if now < wait.deadline_us {
                return (TxPollOutcome::Busy, None);
            }
            let wait = self.pending_ack_wait.take().unwrap();
            self.active_tx_req = None;
            self.last_tx_seq_num = None;
            self.arbiter.mark_tx_complete();

            // Pre-CSMA deadline (`ASYNC_TX_PRE_CSMA_DEADLINE_US`) expired before the
            // hardware radio ever finished transmitting: abort any stale queued/deferred
            // hardware TX before reporting `SPINEL_STATUS_CCA_FAILURE`.
            if !wait.tx_sent {
                self.hal.abort_tx();
                self.last_tx_header_updated = wait.header_updated;
                self.last_tx_key_id = wait.tx_key_id;
                self.last_tx_frame_counter = wait.tx_frame_counter;
                let written = self.write_tx_done_status(
                    wait.iid,
                    wait.tid,
                    SPINEL_STATUS_CCA_FAILURE,
                    out_spinel,
                );
                return (
                    TxPollOutcome::ChannelAccessFailure {
                        iid: wait.iid,
                        tid: wait.tid,
                    },
                    written,
                );
            }

            if wait.retries_remaining > 0 {
                let mut retry_req = wait.tx_req;
                retry_req.max_frame_retries = wait.retries_remaining - 1;
                // Found on real ZBT-2 hardware (2026-12-05): Never silently drop
                // `retry_req` if the queue is full — emit `SPINEL_STATUS_NO_ACK`
                // so OTBR never stalls into a 2 s `radio tx timeout` -> `RCP recovery`.
                if self
                    .arbiter
                    .on_no_ack_retry_at(retry_req, now, self.no_ack_retry_backoff_enabled)
                    .is_err()
                {
                    self.last_tx_header_updated = wait.header_updated;
                    self.last_tx_key_id = wait.tx_key_id;
                    self.last_tx_frame_counter = wait.tx_frame_counter;
                    let written = self.write_tx_done_status(
                        wait.iid,
                        wait.tid,
                        SPINEL_STATUS_NO_ACK,
                        out_spinel,
                    );
                    return (
                        TxPollOutcome::Transmitted {
                            iid: wait.iid,
                            tid: wait.tid,
                        },
                        written,
                    );
                }
            } else {
                self.last_tx_header_updated = wait.header_updated;
                self.last_tx_key_id = wait.tx_key_id;
                self.last_tx_frame_counter = wait.tx_frame_counter;
                let written =
                    self.write_tx_done_status(wait.iid, wait.tid, SPINEL_STATUS_NO_ACK, out_spinel);
                return (
                    TxPollOutcome::Transmitted {
                        iid: wait.iid,
                        tid: wait.tid,
                    },
                    written,
                );
            }
        }

        // Found on real ZBT-2 hardware (2026-12-05): For async HALs (EFR32MG24 RAIL),
        // NEVER launch a second host TX while `active_tx_req` is still in flight
        // (e.g., an AckReq=0 broadcast whose CSMA exceeded arbiter `active_tx.until_us`).
        // Overwriting `active_tx_req` permanently drops the first frame's Spinel
        // `LastStatus`, stalling `otbr-agent` into a 2 s `radio tx timeout` -> `RCP recovery`.
        if H::ASYNC_TX && self.active_tx_req.is_some() {
            return (TxPollOutcome::Busy, None);
        }

        let outcome = self.poll_tx_inner(self.rcp_ack_wait);

        // If `poll_tx_inner` armed `PendingAckWait`, or `H::ASYNC_TX` defers `AckReq == 0`
        // TX-done until `poll_tx_complete()`, do not emit `LastStatus` yet.
        if matches!(outcome, TxPollOutcome::Transmitted { .. })
            && (self.pending_ack_wait.is_some() || H::ASYNC_TX)
        {
            return (outcome, None);
        }

        if out_spinel.len() < 6 {
            return (outcome, None);
        }

        let (iid, tid, status) = match outcome {
            TxPollOutcome::Transmitted { iid, tid } => (iid, tid, SPINEL_STATUS_OK),
            TxPollOutcome::ChannelAccessFailure { iid, tid } => {
                (iid, tid, SPINEL_STATUS_CCA_FAILURE)
            }
            TxPollOutcome::HalError { iid, tid, err } if !matches!(err, HalError::RadioBusy) => {
                // Found on real ZBT-2 hardware (2026-12-05): NEVER emit
                // `SPINEL_STATUS_FAILURE` on TX-done (causes SIGABRT in OpenThread
                // `SubMac::HandleTransmitDone()`). Map all terminal TX HAL errors
                // to `SPINEL_STATUS_CCA_FAILURE`.
                (iid, tid, SPINEL_STATUS_CCA_FAILURE)
            }
            _ => return (outcome, None),
        };

        // Terminal TX-done emitted immediately (AckReq == 0, !ot_meta, or sync error):
        // clear `active_tx_req` so a late async `hal.poll_tx_complete()` error cannot
        // retry an already-completed frame or emit a duplicate `LastStatus` for `tid`.
        self.active_tx_req = None;
        let written = self.write_tx_done_status(iid, tid, status, out_spinel);
        (outcome, written)
    }

    #[inline]
    fn record_tx_header_metadata(&mut self, req: &TxRequest) {
        self.last_tx_header_updated = req.header_updated;
        if req.header_updated {
            self.last_tx_key_id = req.tx_key_id;
            self.last_tx_frame_counter = req.tx_frame_counter;
        } else {
            self.last_tx_key_id = 0;
            self.last_tx_frame_counter = 0;
        }
    }

    #[inline]
    fn ack_matches_pending_wait(&self, prefix: &HeaderPrefix, wait: &PendingAckWait) -> bool {
        if prefix.fcf.frame_type != FrameType::Ack {
            return false;
        }
        // When an async TX is still in flight (e.g., executing hardware CSMA-CA backoff before
        // TX_PACKET_SENT has fired), an incoming ACK cannot be a reply to this un-transmitted
        // frame. Reject it so a colliding seq_num from another node never aborts our TX.
        if H::ASYNC_TX && !wait.tx_sent && self.hal.is_tx_in_flight() {
            return false;
        }
        // IEEE 802.15.4-2015 frames require a 2015 Enh-Ack; reject addressless 2003/2006
        // Imm-Acks so a concurrent Zigbee Imm-Ack on the same channel with a 1/256 matching
        // `seq_num` can never abort an in-flight Thread 2015 TX and fake `SPINEL_STATUS_OK`.
        if wait.tx_req.is_2015_frame() && prefix.fcf.frame_version != FrameVersion::Ieee2015 {
            return false;
        }
        if prefix.seq_num != wait.seq_num {
            return false;
        }
        let is_addrless = prefix.dst_pan_id.is_none() && matches!(prefix.dst_addr, Addr::None);
        if is_addrless && wait.seq_num.is_none() {
            return false;
        }
        if let Some(cfg) = self.pan_config(wait.iid) {
            if let Some(ack_pan) = prefix.dst_pan_id {
                if cfg.pan_id != 0xFFFF && cfg.pan_id != ack_pan {
                    return false;
                }
            }
            match prefix.dst_addr {
                Addr::Short(s) => {
                    if cfg.short_addr != 0xFFFF && s != cfg.short_addr {
                        return false;
                    }
                }
                Addr::Extended(e) => {
                    if cfg.ext_addr != 0 && e != cfg.ext_addr {
                        return false;
                    }
                }
                Addr::None => {}
            }
        }
        true
    }

    #[inline]
    fn poll_tx_inner(&mut self, arm_ack_wait: bool) -> TxPollOutcome {
        let now = self.hal.now_us();
        match self.arbiter.poll_next(now) {
            ArbiterDecision::Idle => TxPollOutcome::Idle,
            ArbiterDecision::Busy => TxPollOutcome::Busy,
            ArbiterDecision::ScheduledWait { iid, tx_time_us } => {
                TxPollOutcome::ScheduledWait { iid, tx_time_us }
            }
            ArbiterDecision::DeferredLocal {
                iid,
                retry_after_us,
            } => {
                self.telemetry.csl_deferrals += 1;
                TxPollOutcome::DeferredLocal {
                    iid,
                    retry_after_us,
                }
            }
            ArbiterDecision::Transmit(req) => {
                if let Some(pan) = self.pan_config(req.iid) {
                    let pan_tx_power = Self::clamp_tx_power_for_region(
                        self.region_code,
                        self.channel,
                        pan.tx_power_dbm,
                    );
                    let pan_cca = pan.cca_threshold_dbm;
                    self.hal.set_tx_power(pan_tx_power);
                    let _ = self.hal.set_cca_threshold(pan_cca);
                }
                let base_csma = if req.tx_time_us().is_none() {
                    self.arbiter.recommended_csma()
                } else {
                    CsmaParams::DEFAULT_802154
                };
                let csma = CsmaParams {
                    max_backoffs: req.max_csma_retries,
                    min_be: base_csma.min_be,
                    max_be: base_csma.max_be,
                    cca_enabled: req.csma_ca_enabled,
                };
                let tx_res = self
                    .hal
                    .transmit_with_cca(req.tx_time_us(), req.frame_bytes(), csma);

                match tx_res {
                    Ok(()) => {
                        if !H::ASYNC_TX {
                            let tx_airtime_us = (192u64 + (req.len as u64) * 32u64) as u32;
                            self.arbiter.record_airtime_us(now, tx_airtime_us);
                            if req.csma_ca_enabled {
                                self.arbiter.record_cca_result(now, true);
                            }
                        }
                        let start = req.tx_time_us().map_or(now, |ts| ts.max(now));
                        let mut until = start.saturating_add(
                            TxArbiter::<DEFAULT_QUEUE_CAP>::airtime_us_for_frame(
                                req.len as usize,
                                req.ack_requested(),
                                req.is_2015_frame(),
                            ),
                        );
                        let seq_num = extract_tx_seq_num(req.frame_bytes());
                        self.last_tx_seq_num = seq_num;
                        self.active_tx_req = Some(req);

                        let ot_meta = self
                            .pan_config(req.iid)
                            .is_some_and(|p| p.stream_raw_ot_metadata);
                        let is_ack_frame = req.len >= 1 && (req.frame_bytes()[0] & 0x07) == 0x02;
                        if arm_ack_wait && ot_meta && req.ack_requested() && !is_ack_frame {
                            let (tx_sent, deadline_us) = if H::ASYNC_TX {
                                (false, start.saturating_add(ASYNC_TX_PRE_CSMA_DEADLINE_US))
                            } else {
                                let tx_end_us = start
                                    .saturating_add(192)
                                    .saturating_add((req.len as u64) * 32);
                                let ack_timeout =
                                    self.effective_ack_timeout_us(req.is_2015_frame());
                                (true, tx_end_us.saturating_add(ack_timeout))
                            };
                            if deadline_us > until {
                                until = deadline_us;
                            }
                            self.pending_ack_wait = Some(PendingAckWait {
                                iid: req.iid,
                                tid: req.tid,
                                seq_num,
                                deadline_us,
                                tx_sent,
                                retries_remaining: req.max_frame_retries,
                                header_updated: req.header_updated,
                                tx_key_id: req.tx_key_id,
                                tx_frame_counter: req.tx_frame_counter,
                                tx_req: req,
                            });
                        } else if H::ASYNC_TX {
                            let pre_csma = start.saturating_add(ASYNC_TX_PRE_CSMA_DEADLINE_US);
                            if pre_csma > until {
                                until = pre_csma;
                            }
                        }

                        self.arbiter.mark_tx_started(req.iid, until);
                        self.telemetry.tx_frames += 1;
                        self.record_tx_header_metadata(&req);
                        TxPollOutcome::Transmitted {
                            iid: req.iid,
                            tid: req.tid,
                        }
                    }
                    Err(HalError::ChannelBusy) => {
                        self.arbiter.record_cca_result(now, false);
                        // Found on real ZBT-2 hardware (2026-12-05): Allow 1 software CSMA retry
                        // when HW_CSMA_BACKOFF is true (2 hardware CSMA bursts max) before failing.
                        if H::HW_CSMA_BACKOFF
                            && (req.csma_retries >= 1 || req.csma_retries >= req.max_csma_retries)
                        {
                            self.record_tx_header_metadata(&req);
                            TxPollOutcome::ChannelAccessFailure {
                                iid: req.iid,
                                tid: req.tid,
                            }
                        } else {
                            match self.arbiter.on_cca_failure_at(req, now) {
                                CcaFailureOutcome::RetryQueued { retries } => {
                                    TxPollOutcome::CcaRetryQueued {
                                        iid: req.iid,
                                        retries,
                                    }
                                }
                                CcaFailureOutcome::RetriesExhausted { iid, tid } => {
                                    self.record_tx_header_metadata(&req);
                                    TxPollOutcome::ChannelAccessFailure { iid, tid }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let iid = req.iid;
                        let tid = req.tid;
                        if matches!(err, HalError::RadioBusy) {
                            // Found on real ZBT-2 hardware (2026-12-05): Never silently
                            // drop `req` if `requeue_front` fails (queue full); emit
                            // `ChannelAccessFailure` so OTBR never hits a 2 s `radio tx timeout`.
                            if self.arbiter.requeue_front(req).is_err() {
                                self.record_tx_header_metadata(&req);
                                return TxPollOutcome::ChannelAccessFailure { iid, tid };
                            }
                        } else {
                            self.record_tx_header_metadata(&req);
                        }
                        TxPollOutcome::HalError { iid, tid, err }
                    }
                }
            }
        }
    }

    /// Processes an incoming Multi-IID Spinel command frame and produces an optional
    /// immediate response packet.
    ///
    /// Returns `Ok(None)` for accepted `PROP_STREAM_RAW` TX frames when `ot_meta == true`
    /// (`stream_raw_ot_metadata`), matching upstream OpenThread `ncp_base_radio.cpp` where
    /// the single TX-done `PropValueIs(LastStatus, ...)` reply is emitted asynchronously
    /// by [`poll_tx_with_spinel`](Self::poll_tx_with_spinel).
    pub fn handle_spinel_frame(
        &mut self,
        raw_spinel: &[u8],
    ) -> Result<Option<SpinelPacket>, SpinelError> {
        match self.handle_spinel_frame_split(raw_spinel)? {
            SpinelDispatchOutcome::Immediate(resp) => Ok(resp),
            SpinelDispatchOutcome::NeedsTxSecurity(mut prepared) => {
                if !prepared.encrypt_and_finalize_fcs::<C>(H::HW_FCS) {
                    let (iid, tid) = prepared.iid_tid();
                    return self
                        .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_FAILURE)
                        .map(Some);
                }
                self.commit_prepared_stream_raw_tx(prepared)
            }
        }
    }

    /// Splits Spinel frame dispatch so secured `PROP_STREAM_RAW` TX frames can run
    /// AES-128-CCM* encryption OUTSIDE a `PRIMASK` critical section on Cortex-M33
    /// hardware (keeping IRQ blackout <5 us so 192 us SIFS Enh-Ack ISRs are never
    /// delayed by host TX crypto).
    pub fn handle_spinel_frame_split(
        &mut self,
        raw_spinel: &[u8],
    ) -> Result<SpinelDispatchOutcome, SpinelError> {
        let frame = decode_spinel_frame(raw_spinel)?;
        let iid = frame.header.iid;
        let tid = frame.header.tid;

        match frame.cmd {
            SpinelCmd::SoftResetIid => {
                if !frame.payload.is_empty() && frame.payload[0] != iid as u8 {
                    return self
                        .reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT)
                        .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
                }
                self.soft_reset_iid(iid);
                self.reply_status(iid, tid, SPINEL_STATUS_RESET_SOFTWARE)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p)))
            }
            SpinelCmd::Reset => {
                // Always stack-isolated: never allow one IID to reset its sibling.
                self.soft_reset_iid(iid);
                self.reply_status(iid, tid, SPINEL_STATUS_RESET_SOFTWARE)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p)))
            }
            SpinelCmd::PropValueGet => self
                .handle_prop_get(iid, tid, frame.prop)
                .map(|p| SpinelDispatchOutcome::Immediate(Some(p))),
            SpinelCmd::PropValueSet => {
                if frame.prop == Some(SpinelProp::StreamRaw) {
                    return self.prepare_prop_set_stream_raw(iid, tid, frame.payload);
                }
                self.handle_prop_set_sync(iid, tid, frame.prop, frame.payload)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p)))
            }
            SpinelCmd::PropValueInsert => self
                .handle_prop_insert(iid, tid, frame.prop, frame.payload)
                .map(|p| SpinelDispatchOutcome::Immediate(Some(p))),
            SpinelCmd::PropValueRemove => self
                .handle_prop_remove(iid, tid, frame.prop, frame.payload)
                .map(|p| SpinelDispatchOutcome::Immediate(Some(p))),
            SpinelCmd::PropValueIs | SpinelCmd::PropValueInserted | SpinelCmd::PropValueRemoved => {
                self.reply_status(iid, tid, SPINEL_STATUS_UNIMPLEMENTED)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p)))
            }
        }
    }

    /// Commits a [`PreparedStreamRawTx`] after [`PreparedStreamRawTx::encrypt_and_finalize_fcs`]
    /// has completed outside the critical section.
    pub fn commit_prepared_stream_raw_tx(
        &mut self,
        prepared: PreparedStreamRawTx,
    ) -> Result<Option<SpinelPacket>, SpinelError> {
        if prepared.channel != 0 && prepared.channel != self.channel {
            self.channel = prepared.channel;
            self.hal.set_channel(prepared.channel);
            self.clear_pending_ack();
        }

        match self.arbiter.enqueue_raw_with_meta_and_retries(
            prepared.iid,
            prepared.priority,
            &prepared.tx_buf[..prepared.len],
            prepared.scheduled,
            prepared.tid,
            prepared.csma_ca_enabled,
            prepared.max_csma_backoffs,
            prepared.max_frame_retries,
            prepared.header_updated,
            prepared.stamped_key_id,
            prepared.stamped_fc,
        ) {
            Ok(()) => Ok(None),
            Err(
                ArbiterError::EmptyFrame
                | ArbiterError::InvalidFrameLen
                | ArbiterError::UnsupportedIid,
            ) => self
                .reply_stream_raw_tx_error(
                    prepared.iid,
                    prepared.tid,
                    SPINEL_STATUS_INVALID_ARGUMENT,
                )
                .map(Some),
            Err(_) => self
                .reply_stream_raw_tx_error(prepared.iid, prepared.tid, SPINEL_STATUS_CCA_FAILURE)
                .map(Some),
        }
    }

    /// Builds a `PropValueIs(LastStatus, status)` response packet for `(iid, tid)`.
    #[inline]
    pub fn build_status_reply(
        &self,
        iid: Iid,
        tid: u8,
        status: u8,
    ) -> Result<SpinelPacket, SpinelError> {
        self.reply_status(iid, tid, status)
    }

    fn handle_prop_get(
        &self,
        iid: Iid,
        tid: u8,
        prop: Option<SpinelProp>,
    ) -> Result<SpinelPacket, SpinelError> {
        let Some(prop) = prop else {
            return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
        };

        match prop {
            SpinelProp::ProtocolVersion => {
                let payload = [SPINEL_PROTOCOL_VERSION_MAJOR, SPINEL_PROTOCOL_VERSION_MINOR];
                self.reply_prop(iid, tid, SpinelProp::ProtocolVersion, &payload)
            }
            SpinelProp::NcpVersion => {
                self.reply_prop(iid, tid, SpinelProp::NcpVersion, NCP_VERSION_STRING)
            }
            SpinelProp::InterfaceType => self.reply_prop(
                iid,
                tid,
                SpinelProp::InterfaceType,
                &[SPINEL_INTERFACE_TYPE_802_15_4],
            ),
            SpinelProp::RcpApiVersion => {
                let mut payload = [0u8; 3];
                let n = encode_uint21(SPINEL_RCP_API_VERSION, &mut payload)?;
                self.reply_prop(iid, tid, SpinelProp::RcpApiVersion, &payload[..n])
            }
            SpinelProp::RcpMinHostApiVersion => {
                let mut payload = [0u8; 3];
                let n = encode_uint21(RCP_MIN_HOST_API_VERSION as u32, &mut payload)?;
                self.reply_prop(iid, tid, SpinelProp::RcpMinHostApiVersion, &payload[..n])
            }
            SpinelProp::RcpTimestamp => self.reply_prop(
                iid,
                tid,
                SpinelProp::RcpTimestamp,
                &self.hal.now_us().to_le_bytes(),
            ),
            SpinelProp::RcpCslAccuracy => {
                self.reply_prop(iid, tid, SpinelProp::RcpCslAccuracy, &[20u8])
            }
            SpinelProp::RcpCslUncertainty => {
                self.reply_prop(iid, tid, SpinelProp::RcpCslUncertainty, &[20u8])
            }
            SpinelProp::RcpMacFrameCounter => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::RcpMacFrameCounter,
                    &pan.frame_counter.to_le_bytes(),
                )
            }
            SpinelProp::Caps => {
                let mut payload = [0u8; 32];
                let mut pos = 0;
                pos += encode_uint21(SPINEL_CAP_802_15_4_2450MHZ_OQPSK, &mut payload[pos..])?;
                pos += encode_uint21(SPINEL_CAP_CONFIG_RADIO, &mut payload[pos..])?;
                pos += encode_uint21(SPINEL_CAP_RCP_API_VERSION, &mut payload[pos..])?;
                pos += encode_uint21(SPINEL_CAP_RCP_MIN_HOST_API_VERSION, &mut payload[pos..])?;
                pos += encode_uint21(SPINEL_CAP_MAC_RAW, &mut payload[pos..])?;
                self.reply_prop(iid, tid, SpinelProp::Caps, &payload[..pos])
            }
            SpinelProp::HwAddr => {
                let Some(hw_addr) = self.hw_addr(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(iid, tid, SpinelProp::HwAddr, &encode_eui64_be(hw_addr))
            }
            SpinelProp::RadioCaps => {
                let mut payload = [0u8; 4];
                let n = encode_uint21(RCP_RADIO_CAPS, &mut payload)?;
                self.reply_prop(iid, tid, SpinelProp::RadioCaps, &payload[..n])
            }
            SpinelProp::PhyEnabled => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(iid, tid, SpinelProp::PhyEnabled, &[pan.phy_enabled as u8])
            }
            SpinelProp::PhyChan => self.reply_prop(iid, tid, SpinelProp::PhyChan, &[self.channel]),
            SpinelProp::PhyChanSupported => {
                self.reply_prop(iid, tid, SpinelProp::PhyChanSupported, &PHY_CHANNELS_24GHZ)
            }
            SpinelProp::PhyChanPreferred => {
                let sibling_active = match iid {
                    Iid::Thread => self.pans[1].enabled && self.pans[1].phy_enabled,
                    Iid::Zigbee => self.pans[0].enabled && self.pans[0].phy_enabled,
                    _ => false,
                };
                if sibling_active {
                    self.reply_prop(iid, tid, SpinelProp::PhyChanPreferred, &[self.channel])
                } else {
                    self.reply_prop(iid, tid, SpinelProp::PhyChanPreferred, &PHY_CHANNELS_24GHZ)
                }
            }
            SpinelProp::PhyTxPower => {
                let dbm = self.effective_tx_power_dbm(iid);
                self.reply_prop(iid, tid, SpinelProp::PhyTxPower, &[dbm as u8])
            }
            SpinelProp::PhyCcaThreshold => {
                let dbm = self.pan_config(iid).map_or(-75i8, |p| p.cca_threshold_dbm);
                self.reply_prop(iid, tid, SpinelProp::PhyCcaThreshold, &[dbm as u8])
            }
            // Found on real ZBT-2 hardware (2026-12-05): PhyRssi reports instantaneous ambient RSSI, not stale last_rx_rssi_dbm.
            SpinelProp::PhyRssi => self.reply_prop(
                iid,
                tid,
                SpinelProp::PhyRssi,
                &[self.hal.ambient_rssi_dbm() as u8],
            ),
            SpinelProp::PhyRxSensitivity => self.reply_prop(
                iid,
                tid,
                SpinelProp::PhyRxSensitivity,
                &[self.hal.rx_sensitivity_dbm() as u8],
            ),
            SpinelProp::PhyRegionCode => self.reply_prop(
                iid,
                tid,
                SpinelProp::PhyRegionCode,
                &self.region_code.to_le_bytes(),
            ),
            SpinelProp::MacScanState => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(iid, tid, SpinelProp::MacScanState, &[pan.mac_scan_state])
            }
            SpinelProp::MacScanMask => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                let len = pan.mac_scan_mask_len as usize;
                self.reply_prop(iid, tid, SpinelProp::MacScanMask, &pan.mac_scan_mask[..len])
            }
            SpinelProp::MacScanPeriod => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::MacScanPeriod,
                    &pan.mac_scan_period.to_le_bytes(),
                )
            }
            SpinelProp::MacPromiscuousMode => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::MacPromiscuousMode,
                    &[pan.promiscuous_mode],
                )
            }
            SpinelProp::MacRxOnWhenIdle => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::MacRxOnWhenIdle,
                    &[u8::from(pan.rx_on_when_idle)],
                )
            }
            SpinelProp::MacRawStreamEnabled => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::MacRawStreamEnabled,
                    &[pan.raw_stream_enabled as u8],
                )
            }
            SpinelProp::Mac154PanId => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(iid, tid, SpinelProp::Mac154PanId, &pan.pan_id.to_le_bytes())
            }
            SpinelProp::Mac154Saddr => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::Mac154Saddr,
                    &pan.short_addr.to_le_bytes(),
                )
            }
            SpinelProp::Mac154Laddr => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::Mac154Laddr,
                    &encode_eui64_be(pan.ext_addr),
                )
            }
            SpinelProp::MacSrcMatchEnabled => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::MacSrcMatchEnabled,
                    &[pan.src_match_enabled as u8],
                )
            }
            SpinelProp::MaxChildren => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(iid, tid, SpinelProp::MaxChildren, &[pan.max_children])
            }
            SpinelProp::ThreadCslPeriod => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                let period_us = u32::from(pan.csl_period) * 160;
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::ThreadCslPeriod,
                    &period_us.to_le_bytes(),
                )
            }
            SpinelProp::ThreadCslTimeout => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::ThreadCslTimeout,
                    &pan.csl_timeout_s.to_le_bytes(),
                )
            }
            SpinelProp::ThreadCslChannel => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(iid, tid, SpinelProp::ThreadCslChannel, &[pan.csl_channel])
            }
            SpinelProp::RcpEnableCsl => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::RcpEnableCsl,
                    &pan.csl_period.to_le_bytes(),
                )
            }
            SpinelProp::RcpUpdateCslSampleTime => {
                let Some(pan) = self.pan_config(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                let sample_u32 = pan.csl_phase_ref_us as u32;
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::RcpUpdateCslSampleTime,
                    &sample_u32.to_le_bytes(),
                )
            }
            _ => self.reply_status(iid, tid, SPINEL_STATUS_UNIMPLEMENTED),
        }
    }

    fn handle_prop_set_sync(
        &mut self,
        iid: Iid,
        tid: u8,
        prop: Option<SpinelProp>,
        payload: &[u8],
    ) -> Result<SpinelPacket, SpinelError> {
        let Some(prop) = prop else {
            return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
        };

        match prop {
            SpinelProp::PhyEnabled => {
                if payload.len() != 1 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let enabled = payload[0] != 0;
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.phy_enabled = enabled;
                self.reply_prop(iid, tid, SpinelProp::PhyEnabled, &[enabled as u8])
            }
            SpinelProp::PhyChan => {
                if self.pan_config(iid).is_none() {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                if payload.len() != 1 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let ch = payload[0];
                if ch == 0 {
                    // Uninitialized `mChannel == 0` during early `RestoreProperties()` on
                    // stock OpenThread (`radio_spinel.cpp:2252`): keep current radio channel
                    // and reply with `self.channel` so `otbr-agent` does not exit with code 2.
                    return self.reply_prop(iid, tid, SpinelProp::PhyChan, &[self.channel]);
                }
                if !(11..=26).contains(&ch) {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                if self.channel != ch {
                    let sibling_active = match iid {
                        Iid::Thread => self.pans[1].enabled && self.pans[1].phy_enabled,
                        Iid::Zigbee => self.pans[0].enabled && self.pans[0].phy_enabled,
                        _ => false,
                    };
                    if !sibling_active {
                        self.channel = ch;
                        self.hal.set_channel(ch);
                        self.clear_pending_ack();
                    }
                }
                self.reply_prop(iid, tid, SpinelProp::PhyChan, &[self.channel])
            }
            SpinelProp::PhyTxPower => {
                if self.pan_config(iid).is_none() {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                if payload.len() != 1 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let dbm = payload[0] as i8;
                let eff = Self::clamp_tx_power_for_region(self.region_code, self.channel, dbm);
                if let Some(pan) = self.pan_config_mut(iid) {
                    if pan.tx_power_dbm != dbm {
                        pan.tx_power_dbm = dbm;
                        self.hal.set_tx_power(eff);
                    }
                }
                self.reply_prop(iid, tid, SpinelProp::PhyTxPower, &[eff as u8])
            }
            SpinelProp::PhyCcaThreshold => {
                if self.pan_config(iid).is_none() {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                if payload.len() != 1 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let dbm = payload[0] as i8;
                if let Some(pan) = self.pan_config_mut(iid) {
                    pan.cca_threshold_dbm = dbm;
                }
                let _ = self.hal.set_cca_threshold(dbm);
                self.reply_prop(iid, tid, SpinelProp::PhyCcaThreshold, &[dbm as u8])
            }
            SpinelProp::PhyRegionCode => {
                if self.pan_config(iid).is_none() {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                if payload.len() != 2 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                self.region_code = u16::from_le_bytes([payload[0], payload[1]]);
                let eff = self.effective_tx_power_dbm(iid);
                self.hal.set_tx_power(eff);
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::PhyRegionCode,
                    &self.region_code.to_le_bytes(),
                )
            }
            SpinelProp::MacScanState => {
                if payload.len() != 1 || payload[0] > 3 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let state = payload[0];
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.mac_scan_state = state;
                self.reply_prop(iid, tid, SpinelProp::MacScanState, &[state])
            }
            SpinelProp::MacScanMask => {
                if payload.len() > 16 || payload.iter().any(|&ch| !(11..=26).contains(&ch)) {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.mac_scan_mask[..payload.len()].copy_from_slice(payload);
                pan.mac_scan_mask_len = payload.len() as u8;
                self.reply_prop(iid, tid, SpinelProp::MacScanMask, payload)
            }
            SpinelProp::MacScanPeriod => {
                if payload.len() != 2 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let period = u16::from_le_bytes([payload[0], payload[1]]);
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.mac_scan_period = period;
                self.reply_prop(iid, tid, SpinelProp::MacScanPeriod, &period.to_le_bytes())
            }
            SpinelProp::RcpMacKey => {
                let idx = match iid {
                    Iid::Thread => 0,
                    Iid::Zigbee => 1,
                    _ => return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT),
                };
                if payload.len() < 2 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let _key_id_mode = payload[0];
                let key_id = payload[1];
                if !(1..=128).contains(&key_id) {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let Some((prev_key, rest)) = parse_spinel_data_wlen(&payload[2..]) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                let Some((curr_key, rest)) = parse_spinel_data_wlen(rest) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                let Some((next_key, _rest)) = parse_spinel_data_wlen(rest) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                if curr_key.len() != 16
                    || (!prev_key.is_empty() && prev_key.len() != 16)
                    || (!next_key.is_empty() && next_key.len() != 16)
                {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let mut key = [0u8; 16];
                key.copy_from_slice(curr_key);
                let mut prev = if prev_key.len() == 16 {
                    let mut k = [0u8; 16];
                    k.copy_from_slice(prev_key);
                    Some(k)
                } else {
                    None
                };
                let mut next = if next_key.len() == 16 {
                    let mut k = [0u8; 16];
                    k.copy_from_slice(next_key);
                    Some(k)
                } else {
                    None
                };
                let pan = &mut self.pans[idx];
                if let Some(ref mut old_key) = pan.security_key {
                    old_key.zeroize();
                }
                if let Some(ref mut old_key) = pan.security_key_prev {
                    old_key.zeroize();
                }
                if let Some(ref mut old_key) = pan.security_key_next {
                    old_key.zeroize();
                }
                pan.key_index = key_id;
                pan.security_key = Some(key);
                pan.security_key_prev = prev;
                pan.security_key_next = next;
                self.cached_aes[idx] = Some(CachedCipher::new(&key));
                key.zeroize();
                if let Some(ref mut k) = prev {
                    k.zeroize();
                }
                if let Some(ref mut k) = next {
                    k.zeroize();
                }
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                self.reply_status(iid, tid, SPINEL_STATUS_OK)
            }
            SpinelProp::RcpMacFrameCounter => {
                if payload.len() != 4 && payload.len() != 5 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let fc = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let set_if_larger = payload.len() == 5 && payload[4] != 0;
                let (stored_fc, updated) = {
                    let Some(pan) = self.pan_config_mut(iid) else {
                        return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                    };
                    let updated = !set_if_larger || fc > pan.frame_counter;
                    if updated {
                        pan.frame_counter = fc;
                    }
                    (pan.frame_counter, updated)
                };
                if updated && self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::RcpMacFrameCounter,
                    &stored_fc.to_le_bytes(),
                )
            }
            SpinelProp::Mac154PanId => {
                if payload.len() != 2 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let pan_id = u16::from_le_bytes([payload[0], payload[1]]);
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.pan_id = pan_id;
                pan.enabled = pan_id != 0xFFFF;
                self.src_match.clear_iid(iid);
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                self.reply_prop(iid, tid, SpinelProp::Mac154PanId, &pan_id.to_le_bytes())
            }
            SpinelProp::Mac154Saddr => {
                if payload.len() != 2 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let saddr = u16::from_le_bytes([payload[0], payload[1]]);
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.short_addr = saddr;
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                self.reply_prop(iid, tid, SpinelProp::Mac154Saddr, &saddr.to_le_bytes())
            }
            SpinelProp::Mac154Laddr => {
                let Ok(laddr) = decode_eui64_be(payload) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.ext_addr = laddr;
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                self.reply_prop(iid, tid, SpinelProp::Mac154Laddr, &encode_eui64_be(laddr))
            }
            SpinelProp::MacSrcMatchEnabled => {
                if payload.len() != 1 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let enabled = payload[0] != 0;
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.src_match_enabled = enabled;
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                self.reply_prop(iid, tid, SpinelProp::MacSrcMatchEnabled, &[enabled as u8])
            }
            SpinelProp::MacPromiscuousMode => {
                if payload.len() != 1 || payload[0] > 2 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let mode = payload[0];
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.promiscuous_mode = mode;
                self.reply_prop(iid, tid, SpinelProp::MacPromiscuousMode, &[mode])
            }
            SpinelProp::MacRxOnWhenIdle => {
                if payload.len() != 1 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let rx_on = payload[0] != 0;
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.rx_on_when_idle = rx_on;
                self.reply_prop(iid, tid, SpinelProp::MacRxOnWhenIdle, &[u8::from(rx_on)])
            }
            SpinelProp::MacRxAt => {
                // Upstream OpenThread `SPINEL_PROP_MAC_RX_AT` (`XLC`):
                // `when_us: u64 LE` (8) || `duration_us: u32 LE` (4) || `channel: u8` (1) = 13 bytes.
                if payload.len() != 13 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                if self.pan_config(iid).is_none() {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let mut when_bytes = [0u8; 8];
                when_bytes.copy_from_slice(&payload[0..8]);
                let when_us = u64::from_le_bytes(when_bytes);
                let duration_us =
                    u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
                let channel = payload[12];
                if duration_us == 0 || !(11..=26).contains(&channel) || channel != self.channel {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let now = self.hal.now_us();
                let dur_u64 = u64::from(duration_us);
                if when_us > now {
                    if when_us - now > MAC_RX_AT_MAX_TIME_OFFSET_US {
                        return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                    }
                } else {
                    let elapsed = now - when_us;
                    if elapsed >= dur_u64 || elapsed > MAC_RX_AT_MAX_TIME_OFFSET_US {
                        return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                    }
                }
                let Some(end_us) = when_us.checked_add(dur_u64) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                if iid == Iid::Thread {
                    self.arbiter.expire_csl_windows(now);
                    if self.arbiter.reserve_csl_window(when_us, end_us).is_err() {
                        return self.reply_status(iid, tid, SPINEL_STATUS_NOMEM);
                    }
                }
                self.reply_status(iid, tid, SPINEL_STATUS_OK)
            }
            SpinelProp::MacRawStreamEnabled => {
                if payload.len() != 1 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let enabled = payload[0] != 0;
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.raw_stream_enabled = enabled;
                if enabled {
                    pan.stream_raw_ot_metadata = true;
                }
                self.reply_prop(iid, tid, SpinelProp::MacRawStreamEnabled, &[enabled as u8])
            }
            SpinelProp::MacSrcMatchShortEntries => {
                // OpenThread Spinel: setting entries with empty payload clears only short entries.
                if payload.is_empty() {
                    self.src_match.clear_iid_short(iid);
                    if self.pending_ack_valid && self.pending_ack.iid == iid {
                        self.clear_pending_ack();
                    }
                    self.reply_status(iid, tid, SPINEL_STATUS_OK)
                } else {
                    self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT)
                }
            }
            SpinelProp::MacSrcMatchExtEntries => {
                // OpenThread Spinel: setting entries with empty payload clears only extended entries.
                if payload.is_empty() {
                    self.src_match.clear_iid_ext(iid);
                    if self.pending_ack_valid && self.pending_ack.iid == iid {
                        self.clear_pending_ack();
                    }
                    self.reply_status(iid, tid, SPINEL_STATUS_OK)
                } else {
                    self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT)
                }
            }
            SpinelProp::MaxChildren => {
                if payload.len() != 1 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let max_children = payload[0];
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.max_children = max_children;
                self.reply_prop(iid, tid, SpinelProp::MaxChildren, &[max_children])
            }
            SpinelProp::ThreadCslPeriod => {
                if payload.len() != 4 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let period_us =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if !period_us.is_multiple_of(160) {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let Ok(period_ten_symbols) = u16::try_from(period_us / 160) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.csl_period = period_ten_symbols;
                if period_ten_symbols == 0 {
                    pan.csl_peer_short_addr = 0xFFFF;
                    pan.csl_peer_ext_addr = 0;
                }
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                if iid == Iid::Thread && period_ten_symbols == 0 {
                    self.arbiter.clear_csl_windows();
                }
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::ThreadCslPeriod,
                    &period_us.to_le_bytes(),
                )
            }
            SpinelProp::ThreadCslTimeout => {
                if payload.len() != 4 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let timeout_s =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.csl_timeout_s = timeout_s;
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::ThreadCslTimeout,
                    &timeout_s.to_le_bytes(),
                )
            }
            SpinelProp::ThreadCslChannel => {
                if payload.len() != 1 || (payload[0] != 0 && !(11..=26).contains(&payload[0])) {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let ch = payload[0];
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.csl_channel = ch;
                self.reply_prop(iid, tid, SpinelProp::ThreadCslChannel, &[ch])
            }
            SpinelProp::RcpEnableCsl => {
                if payload.len() != 2 && payload.len() != 12 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let csl_period = u16::from_le_bytes([payload[0], payload[1]]);
                let addr_update = if payload.len() == 12 {
                    let short_addr = u16::from_le_bytes([payload[2], payload[3]]);
                    let Ok(ext_addr) = decode_eui64_be(&payload[4..12]) else {
                        return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                    };
                    Some((short_addr, ext_addr))
                } else {
                    None
                };
                let Some(csl_phase_ref_us) = self.pan_config(iid).map(|p| p.csl_phase_ref_us)
                else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                if iid == Iid::Thread && csl_period > 0 {
                    let now = self.hal.now_us();
                    let period_us_u32 = u32::from(csl_period) * 160;
                    let period_us = u64::from(period_us_u32);
                    let start_us = if csl_phase_ref_us > 0 {
                        if csl_phase_ref_us >= now {
                            let rem = rem_u64_by_u32_csl(csl_phase_ref_us - now, period_us_u32);
                            now.saturating_add(u64::from(rem))
                        } else {
                            let rem = rem_u64_by_u32_csl(now - csl_phase_ref_us, period_us_u32);
                            if rem == 0 {
                                now
                            } else {
                                now.saturating_add(u64::from(period_us_u32 - rem))
                            }
                        }
                    } else {
                        now.saturating_add(period_us)
                    };
                    let end_us = start_us.saturating_add(CSL_DEFAULT_SAMPLE_WINDOW_US);
                    self.arbiter.expire_csl_windows(now);
                    if self.arbiter.reserve_csl_window(start_us, end_us).is_err() {
                        return self.reply_status(iid, tid, SPINEL_STATUS_NOMEM);
                    }
                }
                if let Some(pan) = self.pan_config_mut(iid) {
                    pan.csl_period = csl_period;
                    if csl_period == 0 {
                        pan.csl_peer_short_addr = 0xFFFF;
                        pan.csl_peer_ext_addr = 0;
                    } else if let Some((short_addr, ext_addr)) = addr_update {
                        pan.csl_peer_short_addr = short_addr;
                        pan.csl_peer_ext_addr = ext_addr;
                    } else {
                        pan.csl_peer_short_addr = 0xFFFF;
                        pan.csl_peer_ext_addr = 0;
                    }
                }
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                if iid == Iid::Thread && csl_period == 0 {
                    self.arbiter.clear_csl_windows();
                }
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::RcpEnableCsl,
                    &csl_period.to_le_bytes(),
                )
            }
            SpinelProp::RcpUpdateCslSampleTime => {
                if payload.len() != 4 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let sample_time_u32 =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let now = self.hal.now_us();
                let sample_time_us = resolve_tx_delay_time_us(now, sample_time_u32, 0);
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.csl_phase_ref_us = sample_time_us;
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                self.reply_prop(
                    iid,
                    tid,
                    SpinelProp::RcpUpdateCslSampleTime,
                    &sample_time_u32.to_le_bytes(),
                )
            }
            SpinelProp::MacSecurityKey => {
                let idx = match iid {
                    Iid::Thread => 0,
                    Iid::Zigbee => 1,
                    _ => return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT),
                };
                if payload.is_empty() {
                    if let Some(ref mut key) = self.pans[idx].security_key {
                        key.zeroize();
                    }
                    if let Some(ref mut key) = self.pans[idx].security_key_prev {
                        key.zeroize();
                    }
                    if let Some(ref mut key) = self.pans[idx].security_key_next {
                        key.zeroize();
                    }
                    self.pans[idx].security_key = None;
                    self.pans[idx].security_key_prev = None;
                    self.pans[idx].security_key_next = None;
                    self.cached_aes[idx] = None;
                    if self.pending_ack_valid && self.pending_ack.iid == iid {
                        self.clear_pending_ack();
                    }
                    return self.reply_status(iid, tid, SPINEL_STATUS_OK);
                }
                if payload.len() != 21 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let key_index = payload[0];
                let mut key = [0u8; 16];
                key.copy_from_slice(&payload[1..17]);
                let initial_fc =
                    u32::from_le_bytes([payload[17], payload[18], payload[19], payload[20]]);
                let pan = &mut self.pans[idx];
                let same_key_or_index = pan
                    .security_key
                    .as_ref()
                    .is_some_and(|prev| bool::from(prev.ct_eq(&key)))
                    || (pan.frame_counter > 0 && pan.key_index == key_index);
                if let Some(ref mut prev_key) = pan.security_key {
                    prev_key.zeroize();
                }
                if let Some(ref mut old_key) = pan.security_key_prev {
                    old_key.zeroize();
                }
                if let Some(ref mut old_key) = pan.security_key_next {
                    old_key.zeroize();
                }
                pan.key_index = key_index;
                pan.security_key = Some(key);
                pan.security_key_prev = None;
                pan.security_key_next = None;
                pan.frame_counter = if same_key_or_index {
                    pan.frame_counter.max(initial_fc)
                } else {
                    initial_fc
                };
                self.cached_aes[idx] = Some(CachedCipher::new(&key));
                key.zeroize();
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                self.reply_status(iid, tid, SPINEL_STATUS_OK)
            }
            SpinelProp::MacCslConfig => {
                if payload.len() != 10 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let csl_period = u16::from_le_bytes([payload[0], payload[1]]);
                let mut ref_bytes = [0u8; 8];
                ref_bytes.copy_from_slice(&payload[2..10]);
                let csl_phase_ref_us = u64::from_le_bytes(ref_bytes);
                let Some(pan) = self.pan_config_mut(iid) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                pan.csl_period = csl_period;
                pan.csl_phase_ref_us = csl_phase_ref_us;
                if csl_period == 0 {
                    pan.csl_peer_short_addr = 0xFFFF;
                    pan.csl_peer_ext_addr = 0;
                }
                if self.pending_ack_valid && self.pending_ack.iid == iid {
                    self.clear_pending_ack();
                }
                if iid == Iid::Thread && csl_period == 0 {
                    self.arbiter.clear_csl_windows();
                }
                self.reply_status(iid, tid, SPINEL_STATUS_OK)
            }
            SpinelProp::MacCslWindowReserve => {
                if iid != Iid::Thread {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                if payload.is_empty() {
                    self.arbiter.clear_csl_windows();
                    return self.reply_status(iid, tid, SPINEL_STATUS_OK);
                }
                if payload.len() != 16 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let mut start_bytes = [0u8; 8];
                let mut end_bytes = [0u8; 8];
                start_bytes.copy_from_slice(&payload[0..8]);
                end_bytes.copy_from_slice(&payload[8..16]);
                let start_us = u64::from_le_bytes(start_bytes);
                let end_us = u64::from_le_bytes(end_bytes);
                if end_us <= start_us {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                self.arbiter.expire_csl_windows(self.hal.now_us());
                match self.arbiter.reserve_csl_window(start_us, end_us) {
                    Ok(()) => self.reply_status(iid, tid, SPINEL_STATUS_OK),
                    Err(_) => self.reply_status(iid, tid, SPINEL_STATUS_NOMEM),
                }
            }
            SpinelProp::StreamRawScheduled => {
                if payload.len() < 9 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let frame = &payload[9..];
                if frame.is_empty() {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let mut ts_bytes = [0u8; 8];
                ts_bytes.copy_from_slice(&payload[0..8]);
                let tx_time_us = u64::from_le_bytes(ts_bytes);
                let priority = match payload[8] {
                    0 => TxPriority::Normal,
                    1 => TxPriority::High,
                    _ => return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT),
                };
                match self
                    .arbiter
                    .enqueue_raw(iid, priority, frame, Some(tx_time_us), tid)
                {
                    Ok(()) => self.reply_status(iid, tid, SPINEL_STATUS_OK),
                    Err(
                        ArbiterError::EmptyFrame
                        | ArbiterError::InvalidFrameLen
                        | ArbiterError::UnsupportedIid,
                    ) => self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT),
                    Err(_) => self.reply_status(iid, tid, SPINEL_STATUS_NOMEM),
                }
            }
            _ => self.reply_status(iid, tid, SPINEL_STATUS_UNIMPLEMENTED),
        }
    }

    fn prepare_prop_set_stream_raw(
        &mut self,
        iid: Iid,
        tid: u8,
        payload: &[u8],
    ) -> Result<SpinelDispatchOutcome, SpinelError> {
        let ot_meta = self
            .pan_config(iid)
            .is_some_and(|p| p.stream_raw_ot_metadata);
        if !ot_meta {
            return match self.arbiter.enqueue_raw_with_meta(
                iid,
                TxPriority::Normal,
                payload,
                None,
                tid,
                true,
                DEFAULT_MAX_CSMA_RETRIES,
                false,
                0,
                0,
            ) {
                Ok(()) => self
                    .reply_status(iid, tid, SPINEL_STATUS_OK)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p))),
                Err(
                    ArbiterError::EmptyFrame
                    | ArbiterError::InvalidFrameLen
                    | ArbiterError::UnsupportedIid,
                ) => self
                    .reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p))),
                Err(_) => self
                    .reply_status(iid, tid, SPINEL_STATUS_NOMEM)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p))),
            };
        }

        let Ok((frame, meta)) = decode_stream_raw_tx(payload) else {
            return self
                .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
        };
        let len = frame.len();
        if !(5..=MAX_PSDU_LEN).contains(&len) {
            return self
                .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
        }

        if meta.channel != 0 {
            if !(11..=26).contains(&meta.channel) {
                return self
                    .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
            }
            if meta.channel != self.channel {
                let sibling_active = match iid {
                    Iid::Thread => self.pans[1].enabled && self.pans[1].phy_enabled,
                    Iid::Zigbee => self.pans[0].enabled && self.pans[0].phy_enabled,
                    _ => false,
                };
                if sibling_active {
                    return self
                        .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_CCA_FAILURE)
                        .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
                }
            }
        }

        let scheduled = if meta.tx_delay_us > 0 {
            Some(resolve_tx_delay_time_us(
                self.hal.now_us(),
                meta.tx_delay_base_time_us,
                meta.tx_delay_us,
            ))
        } else {
            None
        };
        let priority = if iid == Iid::Thread && scheduled.is_some() {
            TxPriority::High
        } else if iid == Iid::Zigbee && matches!(frame[0] & 0x07, 0x00 | 0x03) {
            // Route Zigbee MAC Beacons (0x00) and MAC Commands (0x03, e.g., Association Response)
            // to `zigbee_high` (still strictly subordinate to `thread_high` and Thread CSL windows).
            TxPriority::High
        } else {
            TxPriority::Normal
        };

        // Check arbiter capacity BEFORE allocating a frame counter or running AES-CCM*.
        if !self.arbiter.has_space(iid, priority) {
            return self
                .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_CCA_FAILURE)
                .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
        }

        let mut tx_buf = [0u8; MAX_PSDU_LEN];
        tx_buf[..len].copy_from_slice(frame);
        let mut header_updated = false;
        let mut stamped_key_id = 0u8;
        let mut stamped_fc = 0u32;
        let mut security_work: Option<TxSecurityWork> = None;

        // Perform IEEE 802.15.4-2015 TX security when Security Enabled bit is set
        // in FCF and the host has not already processed security (`RADIO_CAPS_TRANSMIT_SEC`).
        if (tx_buf[0] & 0x08) != 0 && !meta.is_security_processed {
            let idx = match iid {
                Iid::Thread => 0,
                Iid::Zigbee => 1,
                _ => {
                    return self
                        .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                        .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
                }
            };
            // Parse MHR, AuxSec, and Header IEs without verifying the host's
            // placeholder FCS bytes; final FCS is computed once after CCM* encryption.
            let (aux, prefix_len, mhr_len, mic_len, is_legacy_mac_cmd) = {
                let Ok(parsed) = parse_frame_without_fcs_check(&tx_buf[..len]) else {
                    return self
                        .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                        .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
                };
                let Some(aux) = parsed.aux_security else {
                    return self
                        .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                        .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
                };
                let is_legacy_mac_cmd = parsed.prefix.fcf.frame_type == FrameType::MacCommand
                    && parsed.prefix.fcf.frame_version != FrameVersion::Ieee2015;
                (
                    aux,
                    parsed.prefix.header_len,
                    parsed.mhr_len,
                    aux.sec_level.mic_len(),
                    is_legacy_mac_cmd,
                )
            };

            if aux.sec_level != SecurityLevel::None
                && (aux.asn_in_nonce || aux.frame_counter.is_none())
            {
                return self
                    .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
            }

            let needs_key_id_stamp =
                !meta.is_header_updated && matches!(aux.key_id, KeyIdentifier::KeyIndex(0));
            let effective_key_id = if needs_key_id_stamp {
                self.pans[idx].key_index
            } else {
                match aux.key_id {
                    KeyIdentifier::KeyIndex(k) => k,
                    KeyIdentifier::KeySource4Index { key_index, .. }
                    | KeyIdentifier::KeySource8Index { key_index, .. } => key_index,
                    KeyIdentifier::Implicit => 0,
                }
            };

            // Verify a matching security key is configured BEFORE advancing the frame counter.
            if aux.sec_level != SecurityLevel::None
                && self.pans[idx].key_for_id(effective_key_id).is_none()
            {
                return self
                    .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                    .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
            }

            if needs_key_id_stamp {
                let key_id_off = prefix_len + 1 + if aux.frame_counter.is_some() { 4 } else { 0 };
                tx_buf[key_id_off] = effective_key_id;
                header_updated = true;
                stamped_key_id = effective_key_id;
            }

            // Allocate and stamp monotonic frame counter when host has not updated the header.
            let fc = if !meta.is_header_updated && aux.frame_counter.is_some() {
                let Some(allocated_fc) = self.allocate_tx_frame_counter(iid) else {
                    return self
                        .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                        .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
                };
                tx_buf[prefix_len + 1..prefix_len + 5].copy_from_slice(&allocated_fc.to_le_bytes());
                header_updated = true;
                stamped_key_id = effective_key_id;
                stamped_fc = allocated_fc;
                allocated_fc
            } else {
                aux.frame_counter.unwrap_or(0)
            };

            if aux.sec_level != SecurityLevel::None {
                let Some(key) = self.pans[idx].key_for_id(effective_key_id) else {
                    return self
                        .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                        .map(|p| SpinelDispatchOutcome::Immediate(Some(p)));
                };
                let nonce = build_nonce(self.pans[idx].ext_addr, fc, aux.sec_level);
                let payload_end = len - 2 - mic_len;
                // Per IEEE 802.15.4-2006 §7.6.3.1, the 1-byte Command Frame Identifier
                // in legacy (2003/2006) MAC Command frames (e.g., Data Request 0x04)
                // is authenticated in AAD (`a`) rather than encrypted in payload (`m`).
                let aad_len = if is_legacy_mac_cmd && mhr_len < payload_end {
                    mhr_len + 1
                } else {
                    mhr_len
                };
                security_work = Some(TxSecurityWork {
                    key: *key,
                    nonce,
                    aad_len: aad_len as u8,
                    payload_end: payload_end as u8,
                    sec_level: aux.sec_level,
                });
            }
        }

        if security_work.is_some() {
            return Ok(SpinelDispatchOutcome::NeedsTxSecurity(
                PreparedStreamRawTx {
                    iid,
                    tid,
                    priority,
                    channel: meta.channel,
                    scheduled,
                    csma_ca_enabled: meta.csma_ca_enabled,
                    max_csma_backoffs: meta.max_csma_backoffs,
                    max_frame_retries: meta.max_frame_retries,
                    header_updated,
                    stamped_key_id,
                    stamped_fc,
                    tx_buf,
                    len,
                    security: security_work,
                },
            ));
        }

        // Unsecured or pre-secured frame: finalize FCS and enqueue immediately.
        if H::HW_FCS {
            tx_buf[len - 2] = 0;
            tx_buf[len - 1] = 0;
        } else {
            let fcs = ieee802154_fcs(&tx_buf[..len - 2]);
            tx_buf[len - 2..len].copy_from_slice(&fcs.to_le_bytes());
        }

        if meta.channel != 0 && meta.channel != self.channel {
            self.channel = meta.channel;
            self.hal.set_channel(meta.channel);
            self.clear_pending_ack();
        }

        match self.arbiter.enqueue_raw_with_meta_and_retries(
            iid,
            priority,
            &tx_buf[..len],
            scheduled,
            tid,
            meta.csma_ca_enabled,
            meta.max_csma_backoffs,
            meta.max_frame_retries,
            header_updated,
            stamped_key_id,
            stamped_fc,
        ) {
            Ok(()) => Ok(SpinelDispatchOutcome::Immediate(None)),
            Err(
                ArbiterError::EmptyFrame
                | ArbiterError::InvalidFrameLen
                | ArbiterError::UnsupportedIid,
            ) => self
                .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_DROPPED)
                .map(|p| SpinelDispatchOutcome::Immediate(Some(p))),
            Err(_) => self
                .reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_CCA_FAILURE)
                .map(|p| SpinelDispatchOutcome::Immediate(Some(p))),
        }
    }

    fn handle_prop_insert(
        &mut self,
        iid: Iid,
        tid: u8,
        prop: Option<SpinelProp>,
        payload: &[u8],
    ) -> Result<SpinelPacket, SpinelError> {
        let Some(pan_id) = self.pan_config(iid).map(|p| p.pan_id) else {
            return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
        };
        match prop {
            Some(SpinelProp::MacSrcMatchShortEntries) => {
                if payload.len() != 2 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let addr = u16::from_le_bytes([payload[0], payload[1]]);
                match self.src_match.insert(iid, pan_id, MatchAddr::Short(addr)) {
                    Ok(_) => {
                        if self.pending_ack_valid
                            && self.pending_ack.iid == iid
                            && self.pending_ack.src_addr == Addr::Short(addr)
                        {
                            self.clear_pending_ack();
                        }
                        self.reply_status(iid, tid, SPINEL_STATUS_OK)
                    }
                    Err(_) => self.reply_status(iid, tid, SPINEL_STATUS_NOMEM),
                }
            }
            Some(SpinelProp::MacSrcMatchExtEntries) => {
                let Ok(addr) = decode_eui64_be(payload) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                match self.src_match.insert(iid, pan_id, MatchAddr::Ext(addr)) {
                    Ok(_) => {
                        if self.pending_ack_valid
                            && self.pending_ack.iid == iid
                            && self.pending_ack.src_addr == Addr::Extended(addr)
                        {
                            self.clear_pending_ack();
                        }
                        self.reply_status(iid, tid, SPINEL_STATUS_OK)
                    }
                    Err(_) => self.reply_status(iid, tid, SPINEL_STATUS_NOMEM),
                }
            }
            _ => self.reply_status(iid, tid, SPINEL_STATUS_UNIMPLEMENTED),
        }
    }

    fn handle_prop_remove(
        &mut self,
        iid: Iid,
        tid: u8,
        prop: Option<SpinelProp>,
        payload: &[u8],
    ) -> Result<SpinelPacket, SpinelError> {
        let Some(pan_id) = self.pan_config(iid).map(|p| p.pan_id) else {
            return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
        };
        match prop {
            Some(SpinelProp::MacSrcMatchShortEntries) => {
                if payload.len() != 2 {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                }
                let addr = u16::from_le_bytes([payload[0], payload[1]]);
                if self.src_match.remove(iid, pan_id, MatchAddr::Short(addr))
                    && self.pending_ack_valid
                    && self.pending_ack.iid == iid
                    && self.pending_ack.src_addr == Addr::Short(addr)
                {
                    self.clear_pending_ack();
                }
                self.reply_status(iid, tid, SPINEL_STATUS_OK)
            }
            Some(SpinelProp::MacSrcMatchExtEntries) => {
                let Ok(addr) = decode_eui64_be(payload) else {
                    return self.reply_status(iid, tid, SPINEL_STATUS_INVALID_ARGUMENT);
                };
                if self.src_match.remove(iid, pan_id, MatchAddr::Ext(addr))
                    && self.pending_ack_valid
                    && self.pending_ack.iid == iid
                    && self.pending_ack.src_addr == Addr::Extended(addr)
                {
                    self.clear_pending_ack();
                }
                self.reply_status(iid, tid, SPINEL_STATUS_OK)
            }
            _ => self.reply_status(iid, tid, SPINEL_STATUS_UNIMPLEMENTED),
        }
    }

    fn reply_prop(
        &self,
        iid: Iid,
        tid: u8,
        prop: SpinelProp,
        payload: &[u8],
    ) -> Result<SpinelPacket, SpinelError> {
        SpinelPacket::from_frame(&SpinelFrame {
            header: SpinelHeader::new(iid, tid),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(prop),
            payload,
        })
    }

    fn reply_status(&self, iid: Iid, tid: u8, status: u8) -> Result<SpinelPacket, SpinelError> {
        self.reply_prop(iid, tid, SpinelProp::LastStatus, &[status])
    }

    /// Formats a synchronous `PROP_VALUE_SET(SPINEL_PROP_STREAM_RAW)` TX error reply.
    ///
    /// When `stream_raw_ot_metadata` is enabled for `iid`, OpenThread's
    /// `RadioSpinel::HandleTransmitDone()` requires a 3-byte `[status, framePending, headerUpdated]`
    /// payload (1-byte `LastStatus` returns `OT_ERROR_PARSE` and triggers `RecoverFromRcpFailure()`),
    /// and `SubMac::HandleTransmitDone()` asserts on any error other than `OK`, `NO_ACK`,
    /// `CCA_FAILURE`, or `DROPPED` (`OT_ERROR_ABORT`).
    pub fn reply_stream_raw_tx_error(
        &self,
        iid: Iid,
        tid: u8,
        status: u8,
    ) -> Result<SpinelPacket, SpinelError> {
        let ot_meta = self
            .pan_config(iid)
            .is_some_and(|p| p.stream_raw_ot_metadata);
        if ot_meta {
            let mapped = match status {
                SPINEL_STATUS_OK
                | SPINEL_STATUS_NO_ACK
                | SPINEL_STATUS_CCA_FAILURE
                | SPINEL_STATUS_DROPPED => status,
                _ => SPINEL_STATUS_DROPPED,
            };
            self.reply_prop(iid, tid, SpinelProp::LastStatus, &[mapped, 0u8, 0u8])
        } else {
            self.reply_status(iid, tid, status)
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn build_rx_stream_raw_packet(
        &self,
        iid: Iid,
        raw_frame: &[u8],
        rx_end_us: u64,
        rssi_dbm: i8,
        lqi: u8,
        ack_sent: bool,
        ack_sec: Option<(u8, u32)>,
        ack_frame_pending: bool,
    ) -> Result<SpinelPacket, SpinelError> {
        let ot_meta = self
            .pan_config(iid)
            .is_some_and(|p| p.stream_raw_ot_metadata);
        self.build_rx_stream_raw_packet_with_meta(
            iid,
            ot_meta,
            raw_frame,
            rx_end_us,
            rssi_dbm,
            lqi,
            ack_sent,
            ack_sec,
            ack_frame_pending,
        )
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn build_rx_stream_raw_packet_with_meta(
        &self,
        iid: Iid,
        ot_meta: bool,
        raw_frame: &[u8],
        rx_end_us: u64,
        rssi_dbm: i8,
        lqi: u8,
        ack_sent: bool,
        ack_sec: Option<(u8, u32)>,
        ack_frame_pending: bool,
    ) -> Result<SpinelPacket, SpinelError> {
        if ot_meta {
            let mut flags = 0u16;
            if ack_sent && ack_frame_pending {
                flags |= SPINEL_MD_FLAG_ACKED_FP;
            }
            let (ack_key_id, ack_frame_counter) = if ack_sent {
                if let Some((key_id, fc)) = ack_sec {
                    flags |= SPINEL_MD_FLAG_ACKED_SEC;
                    (key_id, fc)
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            };
            let meta = StreamRawRxMeta {
                rssi: rssi_dbm,
                noise_floor: self.hal.ambient_rssi_dbm(),
                flags,
                channel: self.channel,
                lqi,
                // Per OpenThread `radio.h:450-453`, RX timestamp is end-of-SFD (start of PHR):
                // subtract 1-byte PHR (32 us) + PSDU duration (`raw_frame.len() * 32` us).
                timestamp_us: rx_end_us.saturating_sub(32u64 + (raw_frame.len() as u64) * 32u64),
                rx_error: 0,
                ack_key_id,
                ack_frame_counter,
            };
            SpinelPacket::from_stream_raw_with_rx_meta(iid, raw_frame, &meta)
        } else {
            SpinelPacket::from_stream_raw(iid, raw_frame)
        }
    }

    /// Fast unicast-only PAN match used by both `on_header_prefix` (`BCMATCH`) and `match_pan`.
    ///
    /// Returns `Some((iid, pan_idx))` when `(dst_pan_id, dst_addr)` matches an enabled PAN's
    /// short or extended address with `phy_enabled == true`.
    #[inline]
    fn match_unicast_pan(&self, prefix: &HeaderPrefix) -> Option<(Iid, usize)> {
        self.match_unicast_pan_with_preference(prefix, None)
    }

    #[inline]
    fn match_unicast_pan_with_preference(
        &self,
        prefix: &HeaderPrefix,
        preferred_iid: Option<Iid>,
    ) -> Option<(Iid, usize)> {
        let order = if preferred_iid == Some(Iid::Zigbee) {
            [1usize, 0]
        } else {
            [0usize, 1]
        };
        match prefix.dst_addr {
            Addr::Short(dst) if dst != 0xFFFF && dst != 0xFFFE => {
                for idx in order {
                    let cfg = &self.pans[idx];
                    if cfg.phy_enabled
                        && cfg.enabled
                        && dst == cfg.short_addr
                        && (prefix.dst_pan_id == Some(cfg.pan_id)
                            || prefix.dst_pan_id == Some(0xFFFF)
                            || (prefix.fcf.frame_version == FrameVersion::Ieee2015
                                && prefix.dst_pan_id.is_none()))
                    {
                        let iid = if idx == 0 { Iid::Thread } else { Iid::Zigbee };
                        return Some((iid, idx));
                    }
                }
                None
            }
            Addr::Extended(dst) if dst != 0 => {
                for idx in order {
                    let cfg = &self.pans[idx];
                    if cfg.phy_enabled
                        && cfg.enabled
                        && dst == cfg.ext_addr
                        && (prefix.dst_pan_id == Some(cfg.pan_id)
                            || prefix.dst_pan_id == Some(0xFFFF)
                            || prefix.dst_pan_id.is_none())
                    {
                        let iid = if idx == 0 { Iid::Thread } else { Iid::Zigbee };
                        return Some((iid, idx));
                    }
                }
                None
            }
            // IEEE 802.15.4-2003/2006 implicit PAN Coordinator addressing:
            // DstAddrMode == None with SrcPanId matching the coordinator's PAN ID.
            Addr::None
                if prefix.fcf.frame_version != FrameVersion::Ieee2015
                    && matches!(
                        prefix.fcf.frame_type,
                        FrameType::Data | FrameType::MacCommand
                    ) =>
            {
                for idx in order {
                    let cfg = &self.pans[idx];
                    if cfg.phy_enabled
                        && cfg.enabled
                        && cfg.short_addr == 0x0000
                        && cfg.pan_id != 0xFFFF
                        && prefix.src_pan_id == Some(cfg.pan_id)
                    {
                        let iid = if idx == 0 { Iid::Thread } else { Iid::Zigbee };
                        return Some((iid, idx));
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Matches `(dst_pan_id, dst_addr)` against active `PanConfig`s.
    ///
    /// Returns `([Option<(Iid, bool)>; 2], count)` where `bool` is `is_unicast`.
    /// - PANs with `phy_enabled == false` are skipped.
    /// - Wildcard-PAN (`0xFFFF`) broadcasts and `FrameType::Beacon` frames fan out to
    ///   every active PAN (`enabled && phy_enabled`).
    /// - PANs with `promiscuous_mode != 0` and `phy_enabled == true` receive all valid-FCS
    ///   frames as non-unicast observers without suppressing a sibling PAN's unicast ACK.
    fn match_pan(&self, prefix: &HeaderPrefix, now_us: u64) -> ([Option<(Iid, bool)>; 2], usize) {
        let mut out = [None; 2];
        let mut count = 0usize;

        // Incoming 2006 Imm-Ack carries no PAN ID or addresses: route to the active TX's IID
        // (and any promiscuous sibling PAN with PHY enabled).
        if prefix.fcf.frame_type == FrameType::Ack
            && prefix.dst_pan_id.is_none()
            && matches!(prefix.dst_addr, Addr::None)
        {
            let active_iid = self.arbiter.active_tx_iid_at(now_us);
            for (idx, iid) in [(0, Iid::Thread), (1, Iid::Zigbee)] {
                let cfg = &self.pans[idx];
                if !cfg.phy_enabled {
                    continue;
                }
                let is_active_tx = active_iid == Some(iid) && cfg.enabled;
                if is_active_tx || cfg.promiscuous_mode != 0 {
                    out[count] = Some((iid, false));
                    count += 1;
                }
            }
            if count > 0 {
                return (out, count);
            }
        }

        // First pass: exact unicast match (short or extended address).
        // For compressed-PAN Enh-Acks (`FrameType::Ack` with `dst_pan_id.is_none()`), prefer
        // the currently active TX IID if both PANs share the same destination address.
        let preferred_ack_iid =
            if prefix.fcf.frame_type == FrameType::Ack && prefix.dst_pan_id.is_none() {
                self.arbiter.active_tx_iid_at(now_us)
            } else {
                None
            };
        if let Some((matched_iid, idx)) =
            self.match_unicast_pan_with_preference(prefix, preferred_ack_iid)
        {
            out[0] = Some((matched_iid, true));
            let sibling_idx = 1 - idx;
            let sibling = &self.pans[sibling_idx];
            if sibling.phy_enabled && sibling.promiscuous_mode != 0 {
                let sibling_iid = if sibling_idx == 0 {
                    Iid::Thread
                } else {
                    Iid::Zigbee
                };
                out[1] = Some((sibling_iid, false));
                return (out, 2);
            }
            return (out, 1);
        }

        // Second pass: beacons, broadcast / PAN-directed frames, or promiscuous PANs.
        let is_beacon = prefix.fcf.frame_type == FrameType::Beacon;
        let is_bcast_or_none = matches!(prefix.dst_addr, Addr::Short(0xFFFF) | Addr::None);
        for (idx, iid) in [(0, Iid::Thread), (1, Iid::Zigbee)] {
            let cfg = &self.pans[idx];
            if !cfg.phy_enabled {
                continue;
            }
            if cfg.promiscuous_mode != 0 {
                out[count] = Some((iid, false));
                count += 1;
                continue;
            }
            if !cfg.enabled {
                continue;
            }
            // Found on real ZBT-2 hardware (2026-12-05): Zigbee 3.0 never uses IEEE 802.15.4
            // MAC-layer security (`fcf.security_enabled == true`), whereas Thread MLE / discovery
            // broadcasts use `0xFFFF` wildcard PAN with MAC security enabled. Do not leak
            // MAC-secured broadcasts into non-promiscuous `Iid::Zigbee` (avoids Z2M/zoh
            // `Unsupported MAC frame: security enabled` errors).
            if iid == Iid::Zigbee && prefix.fcf.security_enabled {
                continue;
            }
            if is_beacon
                || (is_bcast_or_none
                    && (prefix.dst_pan_id == Some(cfg.pan_id) || prefix.dst_pan_id == Some(0xFFFF)))
            {
                out[count] = Some((iid, false));
                count += 1;
            }
        }

        (out, count)
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn build_ack_plan_into_idx(
        &mut self,
        iid: Iid,
        idx: usize,
        prefix: &HeaderPrefix,
        incoming_sec_level: Option<SecurityLevel>,
        incoming_key_id: Option<u8>,
        mac_cmd_id: Option<u8>,
        speculative_aux: bool,
        rx_start_us: u64,
        expected_rx_end_us: Option<u64>,
    ) -> bool {
        let cfg_pan_id = self.pans[idx].pan_id;
        let src_match_enabled = self.pans[idx].src_match_enabled;
        let frame_pending = if src_match_enabled {
            match prefix.src_addr {
                Addr::Short(s) => self
                    .src_match
                    .contains(iid, cfg_pan_id, MatchAddr::Short(s)),
                Addr::Extended(e) => self.src_match.contains(iid, cfg_pan_id, MatchAddr::Ext(e)),
                Addr::None => false,
            }
        } else {
            match prefix.fcf.frame_version {
                // Per OpenThread RCP spec, disabled source-match conservatively sets FPB = 1
                // on IEEE 802.15.4-2015 Enh-Acks.
                FrameVersion::Ieee2015 => true,
                // On 2003/2006 frames (e.g. Zigbee), only MAC Command Data Requests (0x04)
                // should receive fallback FPB = 1; Data frames get FPB = 0 so sleepy end
                // devices do not stay awake polling for non-existent indirect messages.
                FrameVersion::Ieee2003 | FrameVersion::Ieee2006 => {
                    prefix.fcf.frame_type == FrameType::MacCommand
                        && mac_cmd_id.is_none_or(|cmd| cmd == 0x04)
                }
            }
        };

        let ack_tx_time_us = expected_rx_end_us.map(|e| e.saturating_add(A_TURNAROUND_TIME_US));

        if prefix.fcf.frame_version == FrameVersion::Ieee2015 {
            // IEEE 802.15.4-2015 §7.4.2.3: CSL Phase is measured from the first symbol of the
            // Enh-Ack MHR (`rx_end_us + A_TURNAROUND_TIME_US (192) + PHY SHR/PHR (192)`).
            let ack_mhr_tx_us = expected_rx_end_us
                .unwrap_or(rx_start_us)
                .saturating_add(A_TURNAROUND_TIME_US)
                .saturating_add(192);

            let (csl_ie, csl_phase) = if self.pans[idx].should_emit_csl_ie(prefix.src_addr) {
                let phase = compute_csl_phase(&self.pans[idx], ack_mhr_tx_us);
                (
                    Some(CslIe {
                        csl_phase: phase,
                        csl_period: self.pans[idx].csl_period,
                    }),
                    Some(phase),
                )
            } else {
                (None, None)
            };

            let dst_pan_id = prefix.src_pan_id.or(prefix.dst_pan_id);
            let (build_res, sec_level, ack_key_id, used_fc) = if prefix.fcf.security_enabled {
                // Never silently downgrade a secured frame to an unsecured Enh-Ack.
                if !speculative_aux && (incoming_sec_level.is_none() || incoming_key_id.is_none()) {
                    return false;
                }
                let (effective_key_id, key) = match incoming_key_id {
                    Some(0) => return false,
                    Some(k) => {
                        let Some(key) = self.pans[idx].key_for_id(k) else {
                            return false;
                        };
                        (k, key)
                    }
                    None => {
                        let Some(ref key) = self.pans[idx].security_key else {
                            return false;
                        };
                        (self.pans[idx].key_index, key)
                    }
                };
                let fc = self.pans[idx].frame_counter;
                if fc == u32::MAX {
                    return false;
                }
                let level = incoming_sec_level.unwrap_or(SecurityLevel::EncMic32);
                if level.mic_len() == 0 {
                    return false;
                }
                let aux_security = AuxSecurityHeader {
                    sec_level: level,
                    key_id: KeyIdentifier::KeyIndex(effective_key_id),
                    frame_counter: Some(fc),
                    asn_in_nonce: false,
                };
                let source_ext_addr = self.pans[idx].ext_addr;
                let cached = self.cached_aes[idx]
                    .as_ref()
                    .filter(|c| c.matches_key(key))
                    .map(|c| &c.cipher);
                let slot = &mut self.pending_ack;
                let res = if let Some(cipher) = cached {
                    // Zero 16 B key copy & zero Drop-zeroize on the 192 us SIFS ISR stack.
                    let params = CachedEnhAckParams {
                        seq_num: prefix.seq_num,
                        frame_pending,
                        dst_pan_id,
                        dst_addr: prefix.src_addr,
                        csl_ie,
                        security: Some(EnhAckCachedSecurity {
                            cipher,
                            source_ext_addr,
                            aux_security,
                        }),
                        payload: &[],
                    };
                    build_enh_ack_with_cached_cipher_opt_fcs(
                        &params,
                        H::HW_FCS,
                        &mut slot.ack_frame,
                    )
                } else {
                    let temp_cipher = C::from_key(key);
                    let params = CachedEnhAckParams {
                        seq_num: prefix.seq_num,
                        frame_pending,
                        dst_pan_id,
                        dst_addr: prefix.src_addr,
                        csl_ie,
                        security: Some(EnhAckCachedSecurity {
                            cipher: &temp_cipher,
                            source_ext_addr,
                            aux_security,
                        }),
                        payload: &[],
                    };
                    build_enh_ack_with_cached_cipher_opt_fcs(
                        &params,
                        H::HW_FCS,
                        &mut slot.ack_frame,
                    )
                };
                (res, Some(level), Some(effective_key_id), Some(fc))
            } else {
                let slot = &mut self.pending_ack;
                let params = CachedEnhAckParams::<C, _> {
                    seq_num: prefix.seq_num,
                    frame_pending,
                    dst_pan_id,
                    dst_addr: prefix.src_addr,
                    csl_ie,
                    security: None,
                    payload: &[],
                };
                let res = build_enh_ack_with_cached_cipher_opt_fcs(
                    &params,
                    H::HW_FCS,
                    &mut slot.ack_frame,
                );
                (res, None, None, None)
            };

            let slot = &mut self.pending_ack;
            match build_res {
                Ok(ack_len) => {
                    slot.iid = iid;
                    slot.seq_num = prefix.seq_num;
                    slot.src_addr = prefix.src_addr;
                    slot.frame_version = prefix.fcf.frame_version;
                    slot.security_enabled = prefix.fcf.security_enabled;
                    slot.sec_level = sec_level;
                    slot.key_id = ack_key_id;
                    slot.frame_pending = frame_pending;
                    slot.is_enh_ack = true;
                    slot.ack_dst_pan_id = dst_pan_id;
                    slot.used_fc = used_fc;
                    slot.ack_len = ack_len as u8;
                    slot.ack_tx_time_us = ack_tx_time_us;
                    slot.csl_phase = csl_phase;
                    slot.csl_period = csl_ie.map(|ie| ie.csl_period);
                    self.pending_ack_valid = true;
                    true
                }
                Err(_) => {
                    slot.ack_len = 0;
                    self.pending_ack_valid = false;
                    false
                }
            }
        } else {
            let seq = prefix.seq_num.unwrap_or(0);
            let imm = if H::HW_FCS {
                build_imm_ack_no_fcs(seq, frame_pending)
            } else {
                build_imm_ack(seq, frame_pending)
            };
            let slot = &mut self.pending_ack;
            slot.ack_frame[..5].copy_from_slice(&imm);
            slot.iid = iid;
            slot.seq_num = prefix.seq_num;
            slot.src_addr = prefix.src_addr;
            slot.frame_version = prefix.fcf.frame_version;
            slot.security_enabled = prefix.fcf.security_enabled;
            slot.sec_level = None;
            slot.key_id = None;
            slot.frame_pending = frame_pending;
            slot.is_enh_ack = false;
            slot.ack_dst_pan_id = None;
            slot.used_fc = None;
            slot.ack_len = 5;
            slot.ack_tx_time_us = ack_tx_time_us;
            slot.csl_phase = None;
            slot.csl_period = None;
            self.pending_ack_valid = true;
            true
        }
    }
}

/// Schedules an ACK frame at `tx_time` (`rx_end_us + 192` us), falling back once to
/// `transmit_immediate` if the hardware reports `TxDeadlineMissed` while still within
/// 500 us of `rx_end_us`.
#[inline]
fn transmit_ack_with_fallback<H: RadioHal>(
    hal: &mut H,
    tx_time: u64,
    rx_end_us: u64,
    ack_bytes: &[u8],
) -> Result<u64, HalError> {
    match hal.transmit_at(tx_time, ack_bytes) {
        Ok(()) => Ok(tx_time),
        Err(HalError::TxDeadlineMissed) if hal.now_us().saturating_sub(rx_end_us) < 500 => {
            hal.transmit_immediate(ack_bytes).map(|()| hal.now_us())
        }
        Err(e) => Err(e),
    }
}

/// Encodes an unsolicited TID=0 `PROP_VALUE_IS(LAST_STATUS, status)` Spinel frame
/// (e.g., for proactive boot or crash-reset notification on bare-metal targets).
pub fn encode_reset_status_frame(iid: Iid, status: u8, out: &mut [u8]) -> Option<usize> {
    if out.len() < 4 {
        return None;
    }
    out[0] = SpinelHeader::new(iid, 0).to_byte();
    out[1] = SpinelCmd::PropValueIs as u8;
    out[2] = SpinelProp::LastStatus.to_u32() as u8;
    let n = encode_uint21(u32::from(status), &mut out[3..]).ok()?;
    Some(3 + n)
}

/// Resolves an OpenThread Spinel 32-bit `tx_delay_base_time_us` + `tx_delay_us` pair
/// against the 64-bit monotonic hardware clock `now_us` using signed 32-bit modular
/// arithmetic, ensuring exact wraparound across `0xFFFF_FFFF -> 0x0000_0000` (71.58 min).
#[inline]
pub const fn resolve_tx_delay_time_us(now_us: u64, base_time_u32: u32, delay_us: u32) -> u64 {
    let base_delta = base_time_u32.wrapping_sub(now_us as u32) as i32;
    let base_64 = (now_us as i64).saturating_add(base_delta as i64);
    let target = base_64.saturating_add(delay_us as i64);
    if target < 0 {
        0
    } else {
        target as u64
    }
}

/// Computes `n % d` for any `u64` dividend and any CSL period divisor `0 < d < 2^24`
/// (max `65535 * 160 = 10_485_600`) using strictly 32-bit hardware `UDIV`, eliminating
/// the 866-byte software `__aeabi_uldivmod` / `u64_div_rem` routine from Cortex-M33 Flash.
#[inline]
const fn rem_u64_by_u32_csl(n: u64, d: u32) -> u32 {
    if n <= u32::MAX as u64 {
        (n as u32) % d
    } else {
        // `d <= 10_485_600 < 2^24`, so `rem < 2^24` and `(rem << 8) | byte < 2^32`
        // (guaranteed overflow-free in 32-bit arithmetic).
        let mut rem = ((n >> 32) as u32) % d;
        let lo = n as u32;
        rem = ((rem << 8) | ((lo >> 24) & 0xFF)) % d;
        rem = ((rem << 8) | ((lo >> 16) & 0xFF)) % d;
        rem = ((rem << 8) | ((lo >> 8) & 0xFF)) % d;
        ((rem << 8) | (lo & 0xFF)) % d
    }
}

/// Computes the IEEE 802.15.4-2015 CSL Phase (in 160 us units) from `ack_mhr_tx_us` to the
/// next CSL sample point, using strictly 32-bit `UDIV` arithmetic (never software `u64_div_rem`).
#[inline]
fn compute_csl_phase(pan: &PanConfig, ack_mhr_tx_us: u64) -> u16 {
    let period_us = (pan.csl_period as u32) * 160;
    let ref_us = pan.csl_phase_ref_us;
    let delta_us: u32 = if ref_us >= ack_mhr_tx_us {
        rem_u64_by_u32_csl(ref_us - ack_mhr_tx_us, period_us)
    } else {
        let elapsed = rem_u64_by_u32_csl(ack_mhr_tx_us - ref_us, period_us);
        if elapsed == 0 {
            0
        } else {
            period_us - elapsed
        }
    };
    (delta_us / 160) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use ieee802154_core::spinel::encode_spinel_frame;

    #[test]
    fn spinel_packet_from_stream_raw_matches_encode_spinel_frame() {
        let payload = [0x61u8, 0x88, 0x55, 0x34, 0x12, 0x00, 0x00, 0xCD, 0xAB];
        for iid in [Iid::Thread, Iid::Zigbee, Iid::Control, Iid::Reserved] {
            let direct = SpinelPacket::from_stream_raw(iid, &payload).unwrap();
            let frame = SpinelFrame {
                header: SpinelHeader::new(iid, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &payload,
            };
            let mut expected = [0u8; MAX_SPINEL_PACKET_LEN];
            let n = encode_spinel_frame(&frame, &mut expected).unwrap();
            assert_eq!(direct.as_bytes(), &expected[..n]);
            assert_eq!(direct.len(), n);
            assert!(!direct.is_empty());

            let via_frame = SpinelPacket::from_frame(&frame).unwrap();
            assert_eq!(direct, via_frame);
            assert_eq!(direct.clone(), direct);
        }

        // Rejects oversized raw frames (> MAX_SPINEL_PACKET_LEN - 3).
        let oversized = [0xAAu8; MAX_SPINEL_PACKET_LEN - 2];
        assert_eq!(
            SpinelPacket::from_stream_raw(Iid::Thread, &oversized),
            Err(SpinelError::BufferTooSmall)
        );

        // `from_stream_raw_with_rx_meta` matches `encode_stream_raw_rx` + `from_stream_raw`.
        let meta = StreamRawRxMeta {
            rssi: -55,
            noise_floor: -95,
            flags: SPINEL_MD_FLAG_ACKED_FP | SPINEL_MD_FLAG_ACKED_SEC,
            channel: 15,
            lqi: 255,
            timestamp_us: 0x0123_4567_89AB_CDEF,
            rx_error: 0,
            ack_key_id: 9,
            ack_frame_counter: 0xDEAD_BEEF,
        };
        let direct_meta =
            SpinelPacket::from_stream_raw_with_rx_meta(Iid::Thread, &payload, &meta).unwrap();
        let mut meta_buf = [0u8; MAX_SPINEL_PACKET_LEN];
        let meta_n = encode_stream_raw_rx(&payload, &meta, &mut meta_buf).unwrap();
        let via_two_step = SpinelPacket::from_stream_raw(Iid::Thread, &meta_buf[..meta_n]).unwrap();
        assert_eq!(direct_meta, via_two_step);
    }

    #[test]
    fn src_match_disabled_sets_fpb_true_and_enabled_uses_table() {
        use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};

        struct StubHal;
        impl RadioHal for StubHal {
            fn now_us(&self) -> u64 {
                0
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(StubHal);
        let pan_id = 0x1234u16;
        let coord_short = 0x0000u16;
        let child_matched = 0x2001u16;
        let child_unmatched = 0x2002u16;

        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = pan_id;
        pan.short_addr = coord_short;
        pan.enabled = true;
        pan.src_match_enabled = false;

        let build_poll = |src_short: u16, seq: u8| -> ([u8; 32], usize) {
            let mut buf = [0u8; 32];
            let len = build_frame(
                &FrameBuilder {
                    fcf: FrameControl {
                        frame_type: FrameType::MacCommand,
                        security_enabled: false,
                        frame_pending: false,
                        ack_request: true,
                        pan_id_compression: true,
                        seq_num_suppression: false,
                        ie_present: false,
                        dst_addr_mode: AddrMode::Short,
                        frame_version: FrameVersion::Ieee2006,
                        src_addr_mode: AddrMode::Short,
                    },
                    seq_num: Some(seq),
                    dst_pan_id: Some(pan_id),
                    dst_addr: Addr::Short(coord_short),
                    src_pan_id: None,
                    src_addr: Addr::Short(src_short),
                    aux_security: None,
                    header_ies: &[],
                    payload: &[0x04], // Data Request
                },
                &mut buf,
            )
            .unwrap();
            (buf, len)
        };

        // When src_match_enabled == false, OpenThread RCP spec requires FPB = 1 conservatively.
        let (frame_unmatched, len_u) = build_poll(child_unmatched, 1);
        let plan = rcp
            .on_header_prefix(&frame_unmatched[..len_u - 2], 1_000, Some(len_u))
            .expect("ACK plan built");
        assert!(plan.frame_pending, "src_match_enabled=false must set FPB=1");

        // Enable source-address matching and insert only `child_matched`.
        rcp.pan_config_mut(Iid::Thread).unwrap().src_match_enabled = true;
        rcp.src_match_mut()
            .insert(Iid::Thread, pan_id, MatchAddr::Short(child_matched))
            .unwrap();

        let (frame_matched, len_m) = build_poll(child_matched, 2);
        let plan_m = rcp
            .on_header_prefix(&frame_matched[..len_m - 2], 2_000, Some(len_m))
            .expect("ACK plan built for matched child");
        assert!(
            plan_m.frame_pending,
            "src_match_enabled=true with matching child must set FPB=1"
        );

        let plan_u = rcp
            .on_header_prefix(&frame_unmatched[..len_u - 2], 3_000, Some(len_u))
            .expect("ACK plan built for unmatched child");
        assert!(
            !plan_u.frame_pending,
            "src_match_enabled=true with unmatched child must set FPB=0"
        );
    }

    #[test]
    fn enh_ack_rejects_zero_mic_security_levels_without_burning_frame_counter() {
        use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};

        struct StubHal;
        impl RadioHal for StubHal {
            fn now_us(&self) -> u64 {
                0
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(StubHal);
        let pan_id = 0xBEEFu16;
        let coord_short = 0x0001u16;
        let peer_short = 0x0002u16;
        let key = [0x42u8; 16];

        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = pan_id;
        pan.short_addr = coord_short;
        pan.ext_addr = 0x0102_0304_0506_0708;
        pan.enabled = true;
        pan.security_key = Some(key);
        pan.key_index = 1;
        pan.frame_counter = 100;

        for zero_mic_level in [SecurityLevel::None, SecurityLevel::Enc] {
            let mut buf = [0u8; 64];
            let len = build_frame(
                &FrameBuilder {
                    fcf: FrameControl {
                        frame_type: FrameType::Data,
                        security_enabled: true,
                        frame_pending: false,
                        ack_request: true,
                        pan_id_compression: true,
                        seq_num_suppression: false,
                        ie_present: false,
                        dst_addr_mode: AddrMode::Short,
                        frame_version: FrameVersion::Ieee2015,
                        src_addr_mode: AddrMode::Short,
                    },
                    seq_num: Some(7),
                    dst_pan_id: Some(pan_id),
                    dst_addr: Addr::Short(coord_short),
                    src_pan_id: None,
                    src_addr: Addr::Short(peer_short),
                    aux_security: Some(AuxSecurityHeader {
                        sec_level: zero_mic_level,
                        key_id: KeyIdentifier::KeyIndex(1),
                        frame_counter: Some(1),
                        asn_in_nonce: false,
                    }),
                    header_ies: &[],
                    payload: &[0xAA, 0xBB],
                },
                &mut buf,
            )
            .unwrap();

            assert!(
                rcp.on_header_prefix(&buf[..len - 2], 10_000, Some(len))
                    .is_none(),
                "0-MIC level {zero_mic_level:?} must not build an Enh-Ack plan"
            );
            match rcp.on_frame_received(&buf[..len], 12_000) {
                RxOutcome::Received {
                    ack_sent,
                    ack_was_enh,
                    ..
                } => {
                    assert!(
                        !ack_sent,
                        "0-MIC level {zero_mic_level:?} must not send ACK"
                    );
                    assert!(!ack_was_enh);
                }
                other => panic!("expected Received without ACK, got {other:?}"),
            }
            assert_eq!(
                rcp.pan_config(Iid::Thread).unwrap().frame_counter,
                100,
                "frame_counter must not advance when Enh-Ack is rejected"
            );
        }
    }

    #[test]
    fn pan_config_and_aes128_debug_redact_keys() {
        extern crate alloc;
        use alloc::format;

        let secret = [
            0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x13, 0x37, 0x42, 0x99, 0x88, 0x77,
            0x66, 0x55,
        ];
        let aes = Aes128::new(&secret);
        assert_eq!(format!("{aes:?}"), "Aes128([REDACTED])");

        let mut cfg = PanConfig::new();
        assert!(format!("{cfg:?}").contains("security_key: None"));
        cfg.security_key = Some(secret);
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("security_key: Some(\"[REDACTED]\")"));
        assert!(!dbg.contains("222")); // 0xDE
    }

    #[test]
    fn resolve_tx_delay_time_us_handles_32bit_wraparound() {
        // Case 1: now_us near 2^32 - 1, delay crosses 0xFFFF_FFFF -> 0x0000_0000.
        let now_before_wrap: u64 = 0xFFFF_F000;
        let base_before_wrap: u32 = 0xFFFF_F000;
        let delay: u32 = 10_000;
        assert_eq!(
            resolve_tx_delay_time_us(now_before_wrap, base_before_wrap, delay),
            0xFFFF_F000u64 + 10_000
        );

        // Case 2: now_us slightly after 2^32 wrap, base_time_u32 slightly before wrap.
        let now_after_wrap: u64 = 0x1_0000_0500;
        let base_just_before_wrap: u32 = 0xFFFF_FF00;
        assert_eq!(
            resolve_tx_delay_time_us(now_after_wrap, base_just_before_wrap, 5_000),
            0xFFFF_FF00u64 + 5_000
        );

        // Case 3: now_us slightly before 2^32 wrap, base_time_u32 slightly after wrap.
        assert_eq!(
            resolve_tx_delay_time_us(0xFFFF_FF00, 0x0000_0100, 1_000),
            0x1_0000_0100u64 + 1_000
        );

        // Case 4: high upper 32-bit epoch preserved across wrap.
        let high_now: u64 = 0x0005_0000_0500;
        assert_eq!(
            resolve_tx_delay_time_us(high_now, 0xFFFF_FF00, 2_000),
            0x0004_FFFF_FF00u64 + 2_000
        );
    }

    #[test]
    fn init_in_place_matches_new_behavior() {
        struct StubHal {
            now: u64,
            channel: u8,
        }
        impl RadioHal for StubHal {
            fn now_us(&self) -> u64 {
                self.now
            }
            fn set_channel(&mut self, channel: u8) {
                self.channel = channel;
            }
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
        }

        let mut uninit = core::mem::MaybeUninit::<MultipanRcp<StubHal>>::uninit();
        // SAFETY: `uninit.as_mut_ptr()` is valid for writes, properly aligned, and uninitialized.
        let mut in_place = unsafe {
            MultipanRcp::init_in_place(
                uninit.as_mut_ptr(),
                StubHal {
                    now: 42_000,
                    channel: 15,
                },
            );
            uninit.assume_init()
        };
        let mut by_val = MultipanRcp::new(StubHal {
            now: 42_000,
            channel: 15,
        });

        assert_eq!(in_place.channel(), by_val.channel());
        assert_eq!(in_place.tx_power_dbm(), by_val.tx_power_dbm());
        assert_eq!(in_place.cca_threshold_dbm(), by_val.cca_threshold_dbm());
        assert_eq!(in_place.telemetry(), by_val.telemetry());
        assert_eq!(
            in_place.pan_config(Iid::Thread),
            by_val.pan_config(Iid::Thread)
        );
        assert_eq!(
            in_place.pan_config(Iid::Zigbee),
            by_val.pan_config(Iid::Zigbee)
        );
        assert_eq!(in_place.src_match().len(), by_val.src_match().len());
        assert_eq!(
            in_place.arbiter().pending_count(Iid::Thread),
            by_val.arbiter().pending_count(Iid::Thread)
        );

        // Verify Spinel command handling & TX polling behave identically.
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Thread, 1),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(SpinelProp::PhyChan),
            payload: &[25],
        };
        let mut raw = [0u8; 32];
        let n = encode_spinel_frame(&frame, &mut raw).unwrap();
        let resp_ip = in_place.handle_spinel_frame(&raw[..n]).unwrap().unwrap();
        let resp_bv = by_val.handle_spinel_frame(&raw[..n]).unwrap().unwrap();
        assert_eq!(resp_ip, resp_bv);
        assert_eq!(in_place.channel(), 25);
        assert_eq!(in_place.hal().channel, 25);
        assert_eq!(in_place.poll_tx(), by_val.poll_tx());

        // Exercise default RadioHal lifecycle hooks for backwards compatibility.
        in_place.hal_mut().on_rx_frame_start();
        in_place.hal_mut().on_rx_frame_end();
        assert_eq!(in_place.hal_mut().poll_tx_complete(), None);
        assert_eq!(in_place.region_code(), by_val.region_code());
    }

    #[test]
    fn ot14_spinel_rcp_and_phy_properties() {
        struct StubHal {
            now: u64,
            tx_power: i8,
            set_chan_calls: u32,
            set_tx_power_calls: u32,
        }
        impl RadioHal for StubHal {
            fn now_us(&self) -> u64 {
                self.now
            }
            fn set_channel(&mut self, _channel: u8) {
                self.set_chan_calls += 1;
            }
            fn set_tx_power(&mut self, dbm: i8) {
                self.tx_power = dbm;
                self.set_tx_power_calls += 1;
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
        }

        let send = |rcp: &mut MultipanRcp<StubHal>,
                    cmd: SpinelCmd,
                    prop: SpinelProp,
                    payload: &[u8]|
         -> SpinelPacket {
            let mut raw = [0u8; 128];
            let n = encode_spinel_frame(
                &SpinelFrame {
                    header: SpinelHeader::new(Iid::Thread, 3),
                    cmd,
                    prop: Some(prop),
                    payload,
                },
                &mut raw,
            )
            .unwrap();
            rcp.handle_spinel_frame(&raw[..n]).unwrap().unwrap()
        };

        let mut rcp = MultipanRcp::new(StubHal {
            now: 0x0102_0304_0506_0708,
            tx_power: 0,
            set_chan_calls: 0,
            set_tx_power_calls: 0,
        });

        // RcpApiVersion (0x120B) -> [11]
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::RcpApiVersion,
            &[],
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::RcpApiVersion));
        assert_eq!(f.payload, &[11u8]);

        // RcpMinHostApiVersion (0x120C) -> [4]
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::RcpMinHostApiVersion,
            &[],
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::RcpMinHostApiVersion));
        assert_eq!(f.payload, &[4u8]);

        // PhyChanSupported (0x22) -> 11..=26
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyChanSupported,
            &[],
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyChanSupported));
        assert_eq!(
            f.payload,
            &[11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26]
        );

        // PhyChanPreferred (0x29 / 41) -> 11..=26 (otbr-agent GetRadioChannelMask)
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyChanPreferred,
            &[],
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyChanPreferred));
        assert_eq!(
            f.payload,
            &[11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26]
        );

        // PhyRxSensitivity (0x27) -> [-100i8 as u8]
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyRxSensitivity,
            &[],
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyRxSensitivity));
        assert_eq!(f.payload, &[(-100i8) as u8]);

        // PhyTxPower (0x25) GET/SET
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyTxPower,
            &[],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[0u8]);
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyTxPower,
            &[(-4i8) as u8],
        );
        assert_eq!(
            decode_spinel_frame(p.as_bytes()).unwrap().payload,
            &[(-4i8) as u8]
        );
        assert_eq!(rcp.tx_power_dbm(), -4);
        assert_eq!(rcp.hal().tx_power, -4);
        assert_eq!(rcp.hal().set_tx_power_calls, 1);

        // Redundant same-TX-power and same-channel SETs must not invoke HAL re-tunes
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyTxPower,
            &[(-4i8) as u8],
        );
        assert_eq!(
            decode_spinel_frame(p.as_bytes()).unwrap().payload,
            &[(-4i8) as u8]
        );
        assert_eq!(rcp.hal().set_tx_power_calls, 1);

        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyChan,
            &[15],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[15]);
        assert_eq!(rcp.hal().set_chan_calls, 0);
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyChan,
            &[20],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[20]);
        assert_eq!(rcp.hal().set_chan_calls, 1);
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyChan,
            &[20],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[20]);
        assert_eq!(rcp.hal().set_chan_calls, 1);

        // PhyCcaThreshold (0x24) GET/SET
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyCcaThreshold,
            &[],
        );
        assert_eq!(
            decode_spinel_frame(p.as_bytes()).unwrap().payload,
            &[(-75i8) as u8]
        );
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyCcaThreshold,
            &[(-82i8) as u8],
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyCcaThreshold));
        assert_eq!(f.payload, &[(-82i8) as u8]);
        assert_eq!(rcp.cca_threshold_dbm(), -82);
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyCcaThreshold,
            &[],
        );
        assert_eq!(
            decode_spinel_frame(p.as_bytes()).unwrap().payload,
            &[(-82i8) as u8]
        );

        // PhyRegionCode (0x2C) GET/SET (2-byte LE u16)
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyRegionCode,
            &[],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[0, 0]);
        let us_code: u16 = 0x5553; // "US"
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyRegionCode,
            &us_code.to_le_bytes(),
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyRegionCode));
        assert_eq!(f.payload, &us_code.to_le_bytes());
        assert_eq!(rcp.region_code(), us_code);

        // RcpTimestamp (0x1202) GET
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::RcpTimestamp,
            &[],
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::RcpTimestamp));
        assert_eq!(f.payload, &0x0102_0304_0506_0708u64.to_le_bytes());

        // RcpCslAccuracy (0x1204) & RcpCslUncertainty (0x1205) GET
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::RcpCslAccuracy,
            &[],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[20u8]);
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::RcpCslUncertainty,
            &[],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[20u8]);

        // RcpMacKey (0x0800) SET: key_id_mode(1) | key_id(1) | prev(D) | curr(D) | next(D)
        let prev_key = [0x11u8; 16];
        let curr_key = [0x22u8; 16];
        let next_key = [0x33u8; 16];
        let mut key_payload = [0u8; 2 + (2 + 16) * 3];
        key_payload[0] = 1; // key_id_mode
        key_payload[1] = 7; // key_id
        key_payload[2..4].copy_from_slice(&16u16.to_le_bytes());
        key_payload[4..20].copy_from_slice(&prev_key);
        key_payload[20..22].copy_from_slice(&16u16.to_le_bytes());
        key_payload[22..38].copy_from_slice(&curr_key);
        key_payload[38..40].copy_from_slice(&16u16.to_le_bytes());
        key_payload[40..56].copy_from_slice(&next_key);

        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::RcpMacKey,
            &key_payload,
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::LastStatus));
        assert_eq!(f.payload, &[SPINEL_STATUS_OK]);
        let pan = rcp.pan_config(Iid::Thread).unwrap();
        assert_eq!(pan.security_key, Some(curr_key));
        assert_eq!(pan.key_index, 7);

        // Malformed RcpMacKey (truncated) rejected with INVALID_ARGUMENT
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::RcpMacKey,
            &key_payload[..10],
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::LastStatus));
        assert_eq!(f.payload, &[SPINEL_STATUS_INVALID_ARGUMENT]);

        // RcpMacFrameCounter (0x1201) SET without set_if_larger, then with set_if_larger
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::RcpMacFrameCounter,
            &1000u32.to_le_bytes(),
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::RcpMacFrameCounter));
        assert_eq!(f.payload, &1000u32.to_le_bytes());
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 1000);

        // set_if_larger = true with smaller value (500) must NOT decrease counter
        let mut fc_smaller = [0u8; 5];
        fc_smaller[..4].copy_from_slice(&500u32.to_le_bytes());
        fc_smaller[4] = 1;
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::RcpMacFrameCounter,
            &fc_smaller,
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::RcpMacFrameCounter));
        assert_eq!(f.payload, &1000u32.to_le_bytes());
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 1000);

        // set_if_larger = true with larger value (2000) MUST advance counter
        let mut fc_larger = [0u8; 5];
        fc_larger[..4].copy_from_slice(&2000u32.to_le_bytes());
        fc_larger[4] = 1;
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::RcpMacFrameCounter,
            &fc_larger,
        );
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::RcpMacFrameCounter));
        assert_eq!(f.payload, &2000u32.to_le_bytes());
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 2000);

        // PhyEnabled & MacPromiscuousMode GET/SET
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyEnabled,
            &[0],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[0]);
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyEnabled,
            &[],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[0]);

        let p = send(
            &mut rcp,
            SpinelCmd::PropValueSet,
            SpinelProp::MacPromiscuousMode,
            &[2],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[2]);
        let p = send(
            &mut rcp,
            SpinelCmd::PropValueGet,
            SpinelProp::MacPromiscuousMode,
            &[],
        );
        assert_eq!(decode_spinel_frame(p.as_bytes()).unwrap().payload, &[2]);
    }

    #[test]
    fn pan_config_equality_constant_time_security_key() {
        let mut a = PanConfig::new();
        let mut b = PanConfig::new();
        assert_eq!(a, b);

        a.security_key = Some([0x11; 16]);
        assert_ne!(a, b);

        b.security_key = Some([0x11; 16]);
        assert_eq!(a, b);

        b.security_key = Some([0x22; 16]);
        assert_ne!(a, b);

        // Matching key but different non-key field
        b.security_key = Some([0x11; 16]);
        b.pan_id = 0x1234;
        assert_ne!(a, b);
    }

    #[test]
    fn phy_chan_set_rejects_retune_when_sibling_iid_active() {
        struct ChanTrackHal {
            channel: u8,
            set_chan_calls: u32,
        }
        impl RadioHal for ChanTrackHal {
            fn now_us(&self) -> u64 {
                1_000
            }
            fn set_channel(&mut self, channel: u8) {
                self.channel = channel;
                self.set_chan_calls += 1;
            }
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
        }

        let send = |rcp: &mut MultipanRcp<ChanTrackHal>,
                    iid: Iid,
                    tid: u8,
                    prop: SpinelProp,
                    payload: &[u8]|
         -> SpinelPacket {
            let mut raw = [0u8; 64];
            let n = encode_spinel_frame(
                &SpinelFrame {
                    header: SpinelHeader::new(iid, tid),
                    cmd: SpinelCmd::PropValueSet,
                    prop: Some(prop),
                    payload,
                },
                &mut raw,
            )
            .unwrap();
            rcp.handle_spinel_frame(&raw[..n]).unwrap().unwrap()
        };

        let mut rcp = MultipanRcp::new(ChanTrackHal {
            channel: 15,
            set_chan_calls: 0,
        });

        // Enable Thread (IID 0) on Ch 15 via Mac154PanId.
        send(
            &mut rcp,
            Iid::Thread,
            1,
            SpinelProp::Mac154PanId,
            &0xB18Fu16.to_le_bytes(),
        );
        assert!(rcp.pan_config(Iid::Thread).unwrap().enabled);
        assert_eq!(rcp.channel(), 15);

        // Zigbee (IID 1) trying to retune to Ch 20 while Thread is active MUST NOT switch
        // the radio, and replies with `PropValueIs(PhyChan, &[15])` so stock OTBR never dies.
        let p = send(&mut rcp, Iid::Zigbee, 2, SpinelProp::PhyChan, &[20]);
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.header.iid, Iid::Zigbee);
        assert_eq!(f.prop, Some(SpinelProp::PhyChan));
        assert_eq!(f.payload, &[15]);
        assert_eq!(rcp.channel(), 15);
        assert_eq!(rcp.hal().channel, 15);
        assert_eq!(rcp.hal().set_chan_calls, 0);

        // Zigbee setting PhyChan(15) (matching active channel) MUST succeed!
        let p = send(&mut rcp, Iid::Zigbee, 3, SpinelProp::PhyChan, &[15]);
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyChan));
        assert_eq!(f.payload, &[15]);
        assert_eq!(rcp.channel(), 15);

        // Once Thread disables its PAN (0xFFFF), Zigbee CAN retune to Ch 20.
        send(
            &mut rcp,
            Iid::Thread,
            4,
            SpinelProp::Mac154PanId,
            &0xFFFFu16.to_le_bytes(),
        );
        assert!(!rcp.pan_config(Iid::Thread).unwrap().enabled);

        let p = send(&mut rcp, Iid::Zigbee, 5, SpinelProp::PhyChan, &[20]);
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyChan));
        assert_eq!(f.payload, &[20]);
        assert_eq!(rcp.channel(), 20);
        assert_eq!(rcp.hal().channel, 20);
        assert_eq!(rcp.hal().set_chan_calls, 1);

        // Symmetric check: enable Zigbee on Ch 20 -> Thread trying Ch 11 does NOT switch
        // (replies with active channel 20); once Zigbee disables PHY (`PhyEnabled = 0`),
        // Thread CAN retune to Ch 11.
        send(
            &mut rcp,
            Iid::Zigbee,
            6,
            SpinelProp::Mac154PanId,
            &0x1234u16.to_le_bytes(),
        );
        let p = send(&mut rcp, Iid::Thread, 7, SpinelProp::PhyChan, &[11]);
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyChan));
        assert_eq!(f.payload, &[20]);
        assert_eq!(rcp.channel(), 20);
        assert_eq!(rcp.hal().channel, 20);

        send(&mut rcp, Iid::Zigbee, 8, SpinelProp::PhyEnabled, &[0]);
        let p = send(&mut rcp, Iid::Thread, 9, SpinelProp::PhyChan, &[11]);
        let f = decode_spinel_frame(p.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyChan));
        assert_eq!(f.payload, &[11]);
        assert_eq!(rcp.channel(), 11);
        assert_eq!(rcp.hal().channel, 11);
        assert_eq!(rcp.hal().set_chan_calls, 2);
    }

    #[test]
    fn compute_csl_phase_past_ref_u32_fallback_period_extremes_and_u64_max() {
        let mut pan = PanConfig::new();

        // 1. Past reference (ack_mhr_tx_us > ref_us): period = 100 (16_000 us).
        pan.csl_period = 100;
        pan.csl_phase_ref_us = 10_000;
        // elapsed = 3_200 -> remaining = 12_800 -> phase = 80.
        assert_eq!(compute_csl_phase(&pan, 13_200), 80);
        // Exact period multiple -> elapsed == 0 -> phase == 0.
        assert_eq!(compute_csl_phase(&pan, 10_000 + 3 * 16_000), 0);

        // 2. elapsed > u32::MAX (64-bit modulo fallback) in BOTH directions.
        let period_us: u64 = 100 * 160; // 16_000 us
        let big_delta: u64 = (u32::MAX as u64) + 1_000_000;
        // 2a. ref_us > ack_mhr_tx_us by > u32::MAX
        pan.csl_phase_ref_us = 50_000 + big_delta;
        let expected_fwd = ((big_delta % period_us) / 160) as u16;
        assert_eq!(compute_csl_phase(&pan, 50_000), expected_fwd);

        // 2b. ack_mhr_tx_us > ref_us by > u32::MAX
        pan.csl_phase_ref_us = 50_000;
        let elapsed_rem = big_delta % period_us;
        let expected_past = if elapsed_rem == 0 {
            0
        } else {
            ((period_us - elapsed_rem) / 160) as u16
        };
        assert_eq!(compute_csl_phase(&pan, 50_000 + big_delta), expected_past);

        // 3. csl_period = 1 (minimum non-zero: 160 us -> phase is always 0).
        pan.csl_period = 1;
        pan.csl_phase_ref_us = 1_000;
        assert_eq!(compute_csl_phase(&pan, 950), 0);
        assert_eq!(compute_csl_phase(&pan, 1_050), 0);
        assert_eq!(compute_csl_phase(&pan, u64::MAX - 10), 0);

        // 4. csl_period = u16::MAX (65_535 -> period_us = 10_485_600 us).
        pan.csl_period = u16::MAX;
        let max_period_us = (u16::MAX as u64) * 160;
        pan.csl_phase_ref_us = max_period_us * 2;
        assert_eq!(compute_csl_phase(&pan, max_period_us * 2), 0);
        assert_eq!(compute_csl_phase(&pan, max_period_us + 160), u16::MAX - 1);
        assert_eq!(
            compute_csl_phase(&pan, max_period_us * 2 + 160),
            u16::MAX - 1
        );

        // 5. ack_mhr_tx_us near u64::MAX (no overflow or panic).
        pan.csl_period = 3125; // 500_000 us
        pan.csl_phase_ref_us = 0;
        let near_max = u64::MAX - 500;
        let rem = near_max % 500_000;
        let expected_near_max = if rem == 0 {
            0
        } else {
            ((500_000 - rem) / 160) as u16
        };
        assert_eq!(compute_csl_phase(&pan, near_max), expected_near_max);

        pan.csl_phase_ref_us = u64::MAX;
        assert_eq!(compute_csl_phase(&pan, u64::MAX - 480), 3);
    }

    #[test]
    fn resolve_tx_delay_time_us_exact_wrap_and_negative_clamp() {
        // Explicit 32-bit wraparound: 0xFFFF_F000 + 0x3000 -> 0x1_0000_2000.
        assert_eq!(
            resolve_tx_delay_time_us(0xFFFF_F000, 0xFFFF_F000, 0x3000),
            0x1_0000_2000
        );
        // Same target when now_us has already crossed 2^32.
        assert_eq!(
            resolve_tx_delay_time_us(0x1_0000_0100, 0xFFFF_F000, 0x3000),
            0x1_0000_2000
        );
        // Negative clamp: now_us = 100, base_time_u32 = 0xFFFF_FF00 -> signed delta = -356,
        // base_64 = -256, + delay 50 = -206 < 0 -> clamped to 0.
        assert_eq!(resolve_tx_delay_time_us(100, 0xFFFF_FF00, 50), 0);
        // Edge case: base_64 = -256, + delay 256 = 0 -> exact 0.
        assert_eq!(resolve_tx_delay_time_us(100, 0xFFFF_FF00, 256), 0);
        // Edge case: base_64 = -256, + delay 257 = 1.
        assert_eq!(resolve_tx_delay_time_us(100, 0xFFFF_FF00, 257), 1);
    }

    #[test]
    fn rem_u64_by_u32_csl_matches_u64_modulo_across_64bit_range() {
        let dividends = [
            0u64,
            1,
            159,
            160,
            u32::MAX as u64,
            (u32::MAX as u64) + 1,
            0x0001_2345_6789_ABCD,
            0x8000_0000_0000_0000,
            u64::MAX - 1,
            u64::MAX,
        ];
        let periods = [1u16, 10, 100, 3125, 4096, u16::MAX];
        for &p in &periods {
            let d = u32::from(p) * 160;
            for &n in &dividends {
                assert_eq!(rem_u64_by_u32_csl(n, d), (n % u64::from(d)) as u32);
            }
        }
    }

    #[test]
    fn from_stream_raw_with_rx_meta_always_includes_ack_sec_struct_for_otbr() {
        // Found on real ZBT-2 hardware (2026-12-05): HA OTBR 3.5.0
        // `RadioSpinel::ParseRadioFrame()` unconditionally unpacks the trailing
        // `t(C L)` struct on `PROP_STREAM_RAW` RX even when `SPINEL_MD_FLAG_ACKED_SEC`
        // is unset; omitting it causes `Handle radio frame failed: Parse`.
        use ieee802154_core::spinel::{
            decode_stream_raw_rx, encode_stream_raw_rx, STREAM_RAW_RX_META_OVERHEAD,
        };
        let payload = [0x61u8, 0x88, 0x55, 0x34, 0x12, 0x00, 0x00, 0xCD, 0xAB];
        let meta = StreamRawRxMeta {
            rssi: -60,
            noise_floor: -95,
            flags: SPINEL_MD_FLAG_ACKED_FP, // NO SPINEL_MD_FLAG_ACKED_SEC
            channel: 15,
            lqi: 240,
            timestamp_us: 123_456,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        };
        let pkt = SpinelPacket::from_stream_raw_with_rx_meta(Iid::Thread, &payload, &meta).unwrap();
        assert_eq!(pkt.len(), 3 + payload.len() + STREAM_RAW_RX_META_OVERHEAD);
        let mut expected = [0u8; MAX_SPINEL_PACKET_LEN];
        let n = encode_stream_raw_rx(&payload, &meta, &mut expected).unwrap();
        assert_eq!(&pkt.as_bytes()[3..], &expected[..n]);
        let (dec_psdu, dec_meta) = decode_stream_raw_rx(&pkt.as_bytes()[3..]).unwrap();
        assert_eq!(dec_psdu, &payload);
        assert_eq!(dec_meta, meta);
    }

    #[test]
    fn zigbee_does_not_receive_mac_secured_broadcasts() {
        // Found on real ZBT-2 hardware (2026-12-05): Thread MLE/discovery broadcasts
        // use 0xFFFF wildcard PAN with MAC security enabled (`fcf.security_enabled == true`).
        // Non-promiscuous Zigbee 3.0 never uses IEEE 802.15.4 MAC-layer security and must
        // not receive these frames (prevents Z2M/zoh `Unsupported MAC frame: security enabled`).
        use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};

        struct StubHal;
        impl RadioHal for StubHal {
            fn now_us(&self) -> u64 {
                10_000
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(StubHal);
        rcp.pan_config_mut(Iid::Thread).unwrap().enabled = true;
        rcp.pan_config_mut(Iid::Thread).unwrap().phy_enabled = true;
        rcp.pan_config_mut(Iid::Thread).unwrap().pan_id = 0x1234;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().enabled = true;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().phy_enabled = true;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().pan_id = 0x5678;

        // Build a MAC-secured 2015 broadcast to wildcard PAN 0xFFFF / dst 0xFFFF.
        let mut frame = [0u8; MAX_PSDU_LEN];
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x11),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Extended(0x1122_3344_5566_7788),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(42),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        };
        let n = build_frame(&fb, &mut frame).unwrap();

        let outcome = rcp.on_frame_received(&frame[..n], 12_000);
        match outcome {
            RxOutcome::Received { count, packets, .. } => {
                assert_eq!(count, 1, "only Thread should receive MAC-secured broadcast");
                let hdr =
                    SpinelHeader::from_byte(packets[0].as_ref().unwrap().as_bytes()[0]).unwrap();
                assert_eq!(hdr.iid, Iid::Thread);
            }
            other => panic!("expected Received for Thread only, got {other:?}"),
        }
    }

    #[test]
    fn hw_csma_backoff_allows_one_sw_retry_before_cca_failure() {
        // Found on real ZBT-2 hardware (2026-12-05): With HW_CSMA_BACKOFF = true,
        // a single ChannelBusy must trigger 1 software CSMA retry before failing with
        // SPINEL_STATUS_CCA_FAILURE.
        struct HwCsmaHal {
            now_us: u64,
            busy_count: u8,
            tx_attempts: u8,
        }
        impl RadioHal for HwCsmaHal {
            const HW_CSMA_BACKOFF: bool = true;
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_with_cca(
                &mut self,
                _tx_time_us: Option<u64>,
                _frame: &[u8],
                _csma: CsmaParams,
            ) -> Result<(), HalError> {
                self.tx_attempts += 1;
                if self.busy_count > 0 {
                    self.busy_count -= 1;
                    Err(HalError::ChannelBusy)
                } else {
                    Ok(())
                }
            }
        }

        // Case 1: 1 busy burst -> retries once and succeeds on attempt 2.
        let mut rcp = MultipanRcp::new(HwCsmaHal {
            now_us: 10_000,
            busy_count: 1,
            tx_attempts: 0,
        });
        let raw_psdu = [
            0x41u8, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x00, 0xAA, 0xBB,
        ];
        rcp.arbiter_mut()
            .enqueue_raw_with_meta_and_retries(
                Iid::Thread,
                TxPriority::Normal,
                &raw_psdu,
                None,
                5,
                true,
                4,
                0,
                false,
                0,
                0,
            )
            .unwrap();
        let mut out = [0u8; MAX_SPINEL_PACKET_LEN];
        let (o1, s1) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o1,
            TxPollOutcome::CcaRetryQueued { retries: 1, .. }
        ));
        assert!(s1.is_none());

        rcp.hal_mut().now_us += 20_000;
        let (o2, s2) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o2,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 5
            }
        ));
        assert!(s2.is_some());
        assert_eq!(rcp.hal().tx_attempts, 2);

        // Case 2: 2 consecutive busy bursts -> fails with ChannelAccessFailure on attempt 2.
        let mut rcp2 = MultipanRcp::new(HwCsmaHal {
            now_us: 10_000,
            busy_count: 2,
            tx_attempts: 0,
        });
        rcp2.arbiter_mut()
            .enqueue_raw_with_meta_and_retries(
                Iid::Thread,
                TxPriority::Normal,
                &raw_psdu,
                None,
                6,
                true,
                4,
                0,
                false,
                0,
                0,
            )
            .unwrap();
        let (o1, _) = rcp2.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o1,
            TxPollOutcome::CcaRetryQueued { retries: 1, .. }
        ));
        rcp2.hal_mut().now_us += 20_000;
        let (o2, s2) = rcp2.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o2,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Thread,
                tid: 6
            }
        ));
        assert!(s2.is_some());
        assert_eq!(rcp2.hal().tx_attempts, 2);
    }

    #[test]
    fn radio_busy_requeue_front_full_emits_cca_failure_never_silently_drops() {
        // Found on real ZBT-2 hardware (2026-12-05): When an async HAL returns
        // `HalError::RadioBusy` while the arbiter queue is already full, silently
        // discarding `req` (`let _ = requeue_front(req)`) omits Spinel `LastStatus`
        // and stalls `otbr-agent` into a 2 s `radio tx timeout` -> `RCP recovery`.
        // Verify `SPINEL_STATUS_CCA_FAILURE` is emitted immediately instead.
        struct AsyncRadioBusyHal {
            now_us: u64,
            pending_err: Option<Result<(), HalError>>,
        }
        impl RadioHal for AsyncRadioBusyHal {
            const ASYNC_TX: bool = true;
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _ch: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _f: &[u8]) -> Result<(), HalError> {
                self.pending_err = Some(Err(HalError::RadioBusy));
                Ok(())
            }
            fn transmit_at(&mut self, _t: u64, _f: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
                self.pending_err.take()
            }
        }

        let mut rcp = MultipanRcp::new(AsyncRadioBusyHal {
            now_us: 10_000,
            pending_err: None,
        });
        let raw_psdu = [0x41u8, 0x88, 0x05, 0x34, 0x12, 0xFF, 0xFF, 0xAA, 0xBB];
        // Enqueue first frame (tid 9) and launch it into async TX.
        rcp.arbiter_mut()
            .enqueue_raw_with_meta_and_retries(
                Iid::Thread,
                TxPriority::Normal,
                &raw_psdu,
                None,
                9,
                true,
                4,
                0,
                false,
                0,
                0,
            )
            .unwrap();
        let mut out = [0u8; MAX_SPINEL_PACKET_LEN];
        let (o1, s1) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 9
            }
        ));
        assert!(s1.is_none());

        // Saturate `thread_normal` completely (QCAP - 1 via enqueue headroom limit +
        // 1 via `requeue_front`) so the defensive `requeue_front` failure path is exercised.
        for tid in 1u8..=(DEFAULT_QUEUE_CAP as u8 - 1) {
            rcp.arbiter_mut()
                .enqueue_raw_with_meta_and_retries(
                    Iid::Thread,
                    TxPriority::Normal,
                    &raw_psdu,
                    None,
                    tid & 0x0F,
                    true,
                    4,
                    0,
                    false,
                    0,
                    0,
                )
                .unwrap();
        }
        let filler = TxRequest::new(Iid::Thread, TxPriority::Normal, &raw_psdu, None, 15).unwrap();
        rcp.arbiter_mut().requeue_front(filler).unwrap();

        // Now async `poll_tx_complete()` reports `HalError::RadioBusy`. Because the
        // queue is full, `requeue_front` fails and must emit `SPINEL_STATUS_CCA_FAILURE`
        // for tid 9 (never silently dropping it).
        let (o2, s2) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o2,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Thread,
                tid: 9
            }
        ));
        let n2 = s2.expect("full-queue RadioBusy must emit Spinel TX-done status");
        let dec = decode_spinel_frame(&out[..n2]).unwrap();
        assert_eq!(dec.header.iid, Iid::Thread);
        assert_eq!(dec.header.tid, 9);
        assert_eq!(dec.payload[0], SPINEL_STATUS_CCA_FAILURE);
    }

    #[test]
    fn async_broadcast_tx_never_overwritten_when_arbiter_window_expires() {
        // Found on real ZBT-2 hardware (2026-12-05): For AckReq=0 broadcasts on
        // async HALs (`ASYNC_TX = true`), `pending_ack_wait` is None. If CSMA
        // takes longer than `arbiter.active_tx.until_us`, calling `poll_tx_inner()`
        // while `active_tx_req` is still Some would launch frame #2 and overwrite
        // `active_tx_req`, permanently dropping frame #1's Spinel `LastStatus`
        // (causing a 2 s `radio tx timeout` -> `RCP recovery` in `otbr-agent`).
        struct SlowAsyncBroadcastHal {
            now_us: u64,
            tx_launches: usize,
            pending_done: Option<Result<(), HalError>>,
        }
        impl RadioHal for SlowAsyncBroadcastHal {
            const ASYNC_TX: bool = true;
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _ch: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _f: &[u8]) -> Result<(), HalError> {
                self.tx_launches += 1;
                Ok(())
            }
            fn transmit_at(&mut self, _t: u64, _f: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
                self.pending_done.take()
            }
        }

        let mut rcp = MultipanRcp::new(SlowAsyncBroadcastHal {
            now_us: 10_000,
            tx_launches: 0,
            pending_done: None,
        });
        // AckReq == 0 broadcast frame (FCF 0x8841 -> no ACK requested).
        let bcast = [0x41u8, 0x88, 0x07, 0x34, 0x12, 0xFF, 0xFF, 0xAA, 0xBB];
        rcp.arbiter_mut()
            .enqueue_raw_with_meta_and_retries(
                Iid::Thread,
                TxPriority::Normal,
                &bcast,
                None,
                5,
                true,
                4,
                0,
                false,
                0,
                0,
            )
            .unwrap();
        rcp.arbiter_mut()
            .enqueue_raw_with_meta_and_retries(
                Iid::Thread,
                TxPriority::Normal,
                &bcast,
                None,
                6,
                true,
                4,
                0,
                false,
                0,
                0,
            )
            .unwrap();

        let mut out = [0u8; MAX_SPINEL_PACKET_LEN];
        // Launch frame #1 (tid 5).
        let (o1, s1) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 5
            }
        ));
        assert!(s1.is_none());
        assert_eq!(rcp.hal().tx_launches, 1);

        // Advance time well past `ASYNC_TX_PRE_CSMA_DEADLINE_US` so arbiter `active_tx`
        // expires while HAL still hasn't reported completion for tid 5.
        rcp.hal_mut().now_us += ASYNC_TX_PRE_CSMA_DEADLINE_US + 50_000;
        let (o2, s2) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(o2, TxPollOutcome::Busy));
        assert!(s2.is_none());
        // Must NOT have launched tid 6 yet!
        assert_eq!(rcp.hal().tx_launches, 1);

        // Now HAL completes tid 5 -> must emit SPINEL_STATUS_OK for tid 5!
        rcp.hal_mut().pending_done = Some(Ok(()));
        let (o3, s3) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o3,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 5
            }
        ));
        let n3 = s3.expect("tid 5 must emit Spinel LastStatus");
        let dec3 = decode_spinel_frame(&out[..n3]).unwrap();
        assert_eq!(dec3.header.tid, 5);
        assert_eq!(dec3.payload[0], SPINEL_STATUS_OK);

        // Only now may tid 6 launch!
        let (o4, s4) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o4,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 6
            }
        ));
        assert!(s4.is_none());
        assert_eq!(rcp.hal().tx_launches, 2);
    }

    #[test]
    fn exp02_exp04_enh_ack_timeout_abort_tx_stray_ack_and_tx_power_sync() {
        struct AsyncAbortHal {
            now_us: u64,
            abort_calls: usize,
            pending_done: Option<Result<(), HalError>>,
        }
        impl RadioHal for AsyncAbortHal {
            const HW_FCS: bool = true;
            const ASYNC_TX: bool = true;
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _ch: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn abort_tx(&mut self) {
                self.abort_calls += 1;
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _f: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _t: u64, _f: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
                self.pending_done.take()
            }
        }

        let mut rcp = MultipanRcp::new(AsyncAbortHal {
            now_us: 10_000,
            abort_calls: 0,
            pending_done: None,
        });

        // 1. Verify `effective_ack_timeout_us(true)` is restored to `DEFAULT_ACK_TIMEOUT_US` (4000 us).
        assert_eq!(rcp.effective_ack_timeout_us(true), DEFAULT_ACK_TIMEOUT_US);
        assert_eq!(rcp.effective_ack_timeout_us(true), 4_000);
        assert_eq!(rcp.effective_ack_timeout_us(false), 1_400);

        // 2. Verify `set_tx_power_dbm(10)` syncs cached `tx_power_dbm`.
        rcp.set_tx_power_dbm(10);
        assert_eq!(rcp.tx_power_dbm(), 10);

        // Configure Thread PAN for ACK correlation.
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.enabled = true;
        pan.phy_enabled = true;
        pan.stream_raw_ot_metadata = true;
        pan.pan_id = 0xB18F;
        pan.short_addr = 0x1111;

        // 3. Enqueue an AckReq=1 2015 frame (seq=0x42) and launch it on ASYNC_TX HAL.
        //    `wait.tx_sent` is `false` until `poll_tx_complete()` reports `Ok(())`.
        let tx_frame = [
            0x61u8, 0xA8,
            0x42, // FCF: Data, AckReq=1, PanComp=1, 2015, Short dst/src; seq=0x42
            0x8F, 0xB1, 0x22, 0x22, 0x11, 0x11, // PAN 0xB18F, dst 0x2222, src 0x1111
            0xAA, 0xBB, 0x00, 0x00, // payload + 2B FCS placeholder
        ];
        rcp.arbiter_mut()
            .enqueue_raw_with_meta_and_retries(
                Iid::Thread,
                TxPriority::Normal,
                &tx_frame,
                None,
                7,
                true,
                4,
                1,
                false,
                0,
                0,
            )
            .unwrap();
        let mut out = [0u8; MAX_SPINEL_PACKET_LEN];
        let _ = rcp.poll_tx_with_spinel(&mut out);
        assert!(rcp.has_pending_ack_wait());
        assert!(rcp.active_tx_req.is_some());

        // 4. Incoming stray addressed Enh-Ack (wrong seq=0x99) MUST NOT clobber
        //    `active_tx_req` or `pending_ack_wait` or `arbiter`.
        let stray_enh_ack = [
            0x42u8, 0xA8, 0x99, // FCF: Ack, PanComp=1, 2015, Short dst/src; seq=0x99
            0x8F, 0xB1, 0x11, 0x11, 0x22, 0x22, // addressed to us
            0x00, 0x00,
        ];
        let _ = rcp.on_frame_received_with_rssi(&stray_enh_ack, 10_500, -50, 255);
        assert!(rcp.has_pending_ack_wait());
        assert!(rcp.active_tx_req.is_some());
        assert_eq!(rcp.hal().abort_calls, 0);

        // 5. Matching ACK arriving while `!wait.tx_sent` MUST call `self.hal.abort_tx()`.
        let matching_ack = [
            0x42u8, 0xA8, 0x42, // seq=0x42 matches PendingAckWait
            0x8F, 0xB1, 0x11, 0x11, 0x22, 0x22, 0x00, 0x00,
        ];
        let _ = rcp.on_frame_received_with_rssi(&matching_ack, 10_800, -50, 255);
        assert!(!rcp.has_pending_ack_wait());
        assert!(rcp.active_tx_req.is_none());
        assert_eq!(rcp.hal().abort_calls, 1);
    }

    #[test]
    fn pre_csma_deadline_expiry_aborts_tx_and_emits_cca_failure() {
        struct StalledAsyncHal {
            now_us: u64,
            abort_calls: usize,
        }
        impl RadioHal for StalledAsyncHal {
            const HW_FCS: bool = true;
            const ASYNC_TX: bool = true;
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _ch: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn abort_tx(&mut self) {
                self.abort_calls += 1;
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _f: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_at(&mut self, _t: u64, _f: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
                None
            }
        }

        let mut rcp = MultipanRcp::new(StalledAsyncHal {
            now_us: 10_000,
            abort_calls: 0,
        });
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.enabled = true;
        pan.phy_enabled = true;
        pan.stream_raw_ot_metadata = true;
        pan.pan_id = 0xB18F;
        pan.short_addr = 0x1111;

        // AckReq=1 2015 frame with max_frame_retries=2: if pre-CSMA deadline expires
        // while `!wait.tx_sent`, RCP must call `hal.abort_tx()` and emit
        // `SPINEL_STATUS_CCA_FAILURE` (not `NO_ACK` / silent retry).
        let tx_frame = [
            0x61u8, 0xA8, 0x55, 0x8F, 0xB1, 0x22, 0x22, 0x11, 0x11, 0xAA, 0xBB, 0x00, 0x00,
        ];
        rcp.arbiter_mut()
            .enqueue_raw_with_meta_and_retries(
                Iid::Thread,
                TxPriority::Normal,
                &tx_frame,
                None,
                11,
                true,
                4,
                2,
                false,
                0,
                0,
            )
            .unwrap();

        let mut out = [0u8; MAX_SPINEL_PACKET_LEN];
        let (o1, s1) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 11
            }
        ));
        assert!(s1.is_none());
        assert!(rcp.has_pending_ack_wait());
        assert_eq!(rcp.hal().abort_calls, 0);

        // Before `ASYNC_TX_PRE_CSMA_DEADLINE_US` expires, polling returns Busy without aborting.
        rcp.hal_mut().now_us = 10_000 + ASYNC_TX_PRE_CSMA_DEADLINE_US - 1;
        let (o2, s2) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(o2, TxPollOutcome::Busy);
        assert!(s2.is_none());
        assert_eq!(rcp.hal().abort_calls, 0);

        // At `ASYNC_TX_PRE_CSMA_DEADLINE_US`, `!wait.tx_sent` triggers `abort_tx()` and
        // emits `SPINEL_STATUS_CCA_FAILURE`.
        rcp.hal_mut().now_us = 10_000 + ASYNC_TX_PRE_CSMA_DEADLINE_US;
        let (o3, s3) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            o3,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Thread,
                tid: 11,
            }
        );
        let n3 = s3.expect("pre-CSMA deadline expiry must emit Spinel LastStatus");
        let dec = decode_spinel_frame(&out[..n3]).unwrap();
        assert_eq!(dec.header.iid, Iid::Thread);
        assert_eq!(dec.header.tid, 11);
        assert_eq!(dec.payload[0], SPINEL_STATUS_CCA_FAILURE);
        assert_eq!(rcp.hal().abort_calls, 1);
        assert!(!rcp.has_pending_ack_wait());
        assert!(rcp.active_tx_req.is_none());
    }

    #[test]
    fn per_iid_tx_power_and_cca_threshold_are_isolated_and_applied_before_tx() {
        use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};

        struct PowerTrackingHal {
            now_us: u64,
            tx_power: i8,
            cca_threshold: i8,
            tx_log: std::vec::Vec<(i8, i8)>,
            ack_tx_power_log: std::vec::Vec<i8>,
        }
        impl RadioHal for PowerTrackingHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _ch: u8) {}
            fn set_tx_power(&mut self, dbm: i8) {
                self.tx_power = dbm;
            }
            fn set_cca_threshold(&mut self, dbm: i8) -> Result<(), HalError> {
                self.cca_threshold = dbm;
                Ok(())
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _f: &[u8]) -> Result<(), HalError> {
                self.tx_log.push((self.tx_power, self.cca_threshold));
                Ok(())
            }
            fn transmit_at(&mut self, _t: u64, _f: &[u8]) -> Result<(), HalError> {
                self.ack_tx_power_log.push(self.tx_power);
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(PowerTrackingHal {
            now_us: 10_000,
            tx_power: 0,
            cca_threshold: -75,
            tx_log: std::vec::Vec::new(),
            ack_tx_power_log: std::vec::Vec::new(),
        });

        let send_cmd = |rcp: &mut MultipanRcp<PowerTrackingHal>,
                        iid: Iid,
                        cmd: SpinelCmd,
                        prop: SpinelProp,
                        payload: &[u8]| {
            let mut buf = [0u8; 32];
            let n = encode_spinel_frame(
                &SpinelFrame {
                    header: SpinelHeader::new(iid, 1),
                    cmd,
                    prop: Some(prop),
                    payload,
                },
                &mut buf,
            )
            .unwrap();
            rcp.handle_spinel_frame(&buf[..n]).unwrap().unwrap()
        };

        // Configure distinct TX power and CCA threshold per IID.
        send_cmd(
            &mut rcp,
            Iid::Thread,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyTxPower,
            &[10u8],
        );
        send_cmd(
            &mut rcp,
            Iid::Thread,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyCcaThreshold,
            &[(-75i8) as u8],
        );
        send_cmd(
            &mut rcp,
            Iid::Zigbee,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyTxPower,
            &[4u8],
        );
        send_cmd(
            &mut rcp,
            Iid::Zigbee,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyCcaThreshold,
            &[(-82i8) as u8],
        );

        // Verify GET returns each IID's own values independently.
        let p_th = send_cmd(
            &mut rcp,
            Iid::Thread,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyTxPower,
            &[],
        );
        let p_zb = send_cmd(
            &mut rcp,
            Iid::Zigbee,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyTxPower,
            &[],
        );
        assert_eq!(
            decode_spinel_frame(p_th.as_bytes()).unwrap().payload,
            &[6u8]
        );
        assert_eq!(
            decode_spinel_frame(p_zb.as_bytes()).unwrap().payload,
            &[4u8]
        );

        let c_th = send_cmd(
            &mut rcp,
            Iid::Thread,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyCcaThreshold,
            &[],
        );
        let c_zb = send_cmd(
            &mut rcp,
            Iid::Zigbee,
            SpinelCmd::PropValueGet,
            SpinelProp::PhyCcaThreshold,
            &[],
        );
        assert_eq!(
            decode_spinel_frame(c_th.as_bytes()).unwrap().payload,
            &[(-75i8) as u8]
        );
        assert_eq!(
            decode_spinel_frame(c_zb.as_bytes()).unwrap().payload,
            &[(-82i8) as u8]
        );

        // Enqueue Thread then Zigbee TX and verify HAL receives each IID's power & CCA before TX.
        let frame = [
            0x41u8, 0x88, 0x01, 0xCD, 0xAB, 0x22, 0x22, 0x11, 0x11, 0x00, 0x00,
        ];
        rcp.arbiter_mut()
            .enqueue_raw(Iid::Thread, TxPriority::Normal, &frame, None, 1)
            .unwrap();
        rcp.arbiter_mut()
            .enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame, None, 2)
            .unwrap();

        assert!(matches!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 1
            }
        ));
        rcp.hal_mut().now_us += 10_000;
        assert!(matches!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 2
            }
        ));
        assert_eq!(rcp.hal().tx_log, &[(6, -75), (4, -82)]);

        // Also verify RX ACK for Thread uses Thread's clamped TX power (6) even though Zigbee TX'd last (4).
        {
            let th = rcp.pan_config_mut(Iid::Thread).unwrap();
            th.enabled = true;
            th.phy_enabled = true;
            th.pan_id = 0xB18F;
            th.short_addr = 0x1111;
        }
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x33),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1111),
            src_pan_id: None,
            src_addr: Addr::Short(0x2222),
            aux_security: None,
            header_ies: &[],
            payload: b"hi",
        };
        let mut raw = [0u8; 64];
        let len = build_frame(&fb, &mut raw).unwrap();
        let _ = rcp.on_frame_received(&raw[..len], 40_000);
        assert_eq!(rcp.hal().ack_tx_power_log, &[6]);

        // Verify region-aware clamp: "US" raises ceiling to 8 dBm, "EE" lowers back to 6 dBm, Ch 26 rolls off to 0 dBm.
        let us_code: u16 = 0x5553;
        send_cmd(
            &mut rcp,
            Iid::Thread,
            SpinelCmd::PropValueSet,
            SpinelProp::PhyRegionCode,
            &us_code.to_le_bytes(),
        );
        assert_eq!(rcp.effective_tx_power_dbm(Iid::Thread), 8);
        assert_eq!(rcp.effective_tx_power_dbm(Iid::Zigbee), 4);
        assert_eq!(
            MultipanRcp::<PowerTrackingHal>::clamp_tx_power_for_region(0x4545, 15, 10),
            6
        );
        assert_eq!(
            MultipanRcp::<PowerTrackingHal>::clamp_tx_power_for_region(0x5553, 26, 10),
            0
        );
    }

    #[test]
    fn async_tx_in_flight_rejects_colliding_imm_ack_but_accepts_fast_ack_after_tx_sent() {
        struct InFlightAsyncHal {
            now_us: u64,
            tx_in_flight: bool,
            abort_calls: usize,
        }
        impl RadioHal for InFlightAsyncHal {
            const ASYNC_TX: bool = true;
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _ch: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn abort_tx(&mut self) {
                self.abort_calls += 1;
                self.tx_in_flight = false;
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _f: &[u8]) -> Result<(), HalError> {
                self.tx_in_flight = true;
                Ok(())
            }
            fn transmit_at(&mut self, _t: u64, _f: &[u8]) -> Result<(), HalError> {
                self.tx_in_flight = true;
                Ok(())
            }
            fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
                None
            }
            fn is_tx_in_flight(&self) -> bool {
                self.tx_in_flight
            }
        }

        let mut rcp = MultipanRcp::new(InFlightAsyncHal {
            now_us: 10_000,
            tx_in_flight: false,
            abort_calls: 0,
        });
        {
            let zb = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            zb.enabled = true;
            zb.phy_enabled = true;
            zb.stream_raw_ot_metadata = true;
            zb.pan_id = 0x1A2B;
            zb.short_addr = 0x0000;
        }

        // Enqueue 2006 AckReq=1 Zigbee frame with seq_num = 0x55.
        let tx_frame = [
            0x61u8, 0x88, 0x55, 0x2B, 0x1A, 0x12, 0x34, 0x00, 0x00, 0xAA, 0x00, 0x00,
        ];
        rcp.arbiter_mut()
            .enqueue_raw_with_meta_and_retries(
                Iid::Zigbee,
                TxPriority::Normal,
                &tx_frame,
                None,
                7,
                true,
                4,
                0,
                false,
                0,
                0,
            )
            .unwrap();

        let mut out = [0u8; MAX_SPINEL_PACKET_LEN];
        let (o1, s1) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(
            o1,
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 7
            }
        ));
        assert!(s1.is_none());
        assert!(rcp.has_pending_ack_wait());
        assert!(rcp.hal().is_tx_in_flight());

        // Build a 2006 Imm-Ack with colliding seq_num = 0x55.
        let ack = ieee802154_core::frame::build_imm_ack(0x55, false);

        // While TX is still in CSMA (`tx_in_flight == true`), colliding Imm-Ack MUST be rejected
        // and MUST NOT call `abort_tx()` or clear `pending_ack_wait`.
        let _ = rcp.on_frame_received(&ack, 10_500);
        assert!(rcp.has_pending_ack_wait());
        assert_eq!(rcp.hal().abort_calls, 0);
        assert!(rcp.pending_tx_done.is_none());

        // Now TX_PACKET_SENT fires in ISR and clears `tx_in_flight = false`, BEFORE thread-mode
        // `poll_tx_complete()` has run (`wait.tx_sent` is still `false`). A fast 192 us Imm-Ack
        // MUST now match and emit SPINEL_STATUS_OK!
        rcp.hal_mut().tx_in_flight = false;
        let _ = rcp.on_frame_received(&ack, 11_500);
        assert!(!rcp.has_pending_ack_wait());
        let (_, s2) = rcp.poll_tx_with_spinel(&mut out);
        let n2 = s2.expect("fast Imm-Ack after TX_PACKET_SENT must emit SPINEL_STATUS_OK");
        let dec = decode_spinel_frame(&out[..n2]).unwrap();
        assert_eq!(dec.header.iid, Iid::Zigbee);
        assert_eq!(dec.header.tid, 7);
        assert_eq!(dec.payload[0], SPINEL_STATUS_OK);
    }

    #[test]
    fn fallback_fpb_when_src_match_disabled_restricted_on_2006_frames() {
        use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};

        struct AckCaptureHal {
            now_us: u64,
            last_ack: std::vec::Vec<u8>,
        }
        impl RadioHal for AckCaptureHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _ch: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
                self.last_ack = frame.to_vec();
                Ok(())
            }
            fn transmit_at(&mut self, _t: u64, frame: &[u8]) -> Result<(), HalError> {
                self.last_ack = frame.to_vec();
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(AckCaptureHal {
            now_us: 10_000,
            last_ack: std::vec::Vec::new(),
        });
        {
            let th = rcp.pan_config_mut(Iid::Thread).unwrap();
            th.enabled = true;
            th.phy_enabled = true;
            th.src_match_enabled = false;
            th.pan_id = 0xB18F;
            th.short_addr = 0x1111;
        }
        {
            let zb = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            zb.enabled = true;
            zb.phy_enabled = true;
            zb.src_match_enabled = false;
            zb.pan_id = 0x1A2B;
            zb.short_addr = 0x0000;
        }

        // 1. IEEE 802.15.4-2015 Data frame -> FPB = 1 (OpenThread spec).
        let fb_2015 = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x10),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1111),
            src_pan_id: None,
            src_addr: Addr::Short(0x2222),
            aux_security: None,
            header_ies: &[],
            payload: b"t",
        };
        let mut raw = [0u8; 64];
        let len = build_frame(&fb_2015, &mut raw).unwrap();
        let _ = rcp.on_frame_received(&raw[..len], 20_000);
        assert_ne!(rcp.hal().last_ack[0] & 0x10, 0, "2015 Data must get FPB=1");

        // 2. IEEE 802.15.4-2006 Data frame -> FPB = 0.
        let fb_2006_data = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x11),
            dst_pan_id: Some(0x1A2B),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0x3333),
            aux_security: None,
            header_ies: &[],
            payload: b"z",
        };
        let len = build_frame(&fb_2006_data, &mut raw).unwrap();
        let _ = rcp.on_frame_received(&raw[..len], 30_000);
        assert_eq!(rcp.hal().last_ack[0] & 0x10, 0, "2006 Data must get FPB=0");

        // 3. IEEE 802.15.4-2006 MAC Command Data Request (0x04) -> FPB = 1.
        let fb_2006_poll = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x12),
            dst_pan_id: Some(0x1A2B),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0x3333),
            aux_security: None,
            header_ies: &[],
            payload: &[0x04],
        };
        let len = build_frame(&fb_2006_poll, &mut raw).unwrap();
        let _ = rcp.on_frame_received(&raw[..len], 40_000);
        assert_ne!(
            rcp.hal().last_ack[0] & 0x10,
            0,
            "2006 MAC Command Data Request (0x04) must get FPB=1"
        );

        // 4. IEEE 802.15.4-2006 MAC Command non-Data Request (0x01 Assoc Req) -> FPB = 0
        //    even if BCMATCH header prefix ran without the command ID byte!
        let fb_2006_assoc = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x13),
            dst_pan_id: Some(0x1A2B),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0x3333),
            aux_security: None,
            header_ies: &[],
            payload: &[0x01, 0x8E],
        };
        let len = build_frame(&fb_2006_assoc, &mut raw).unwrap();
        // Simulate BCMATCH with only the 9-byte MHR (no command ID byte yet), then EOF.
        let _ = rcp.on_header_prefix(&raw[..9], 50_000, Some(len));
        let _ = rcp.on_frame_received(&raw[..len], 50_600);
        assert_eq!(
            rcp.hal().last_ack[0] & 0x10,
            0,
            "2006 non-Data-Request MAC Command (0x01) must get FPB=0 at EOF"
        );
    }

    #[test]
    fn implicit_pan_coordinator_dst_none_2006_matches_and_acks_coordinator_only() {
        use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};

        struct AckCountHal {
            now_us: u64,
            acks_tx: usize,
        }
        impl RadioHal for AckCountHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _ch: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _f: &[u8]) -> Result<(), HalError> {
                self.acks_tx += 1;
                Ok(())
            }
            fn transmit_at(&mut self, _t: u64, _f: &[u8]) -> Result<(), HalError> {
                self.acks_tx += 1;
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(AckCountHal {
            now_us: 10_000,
            acks_tx: 0,
        });
        {
            let zb = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            zb.enabled = true;
            zb.phy_enabled = true;
            zb.pan_id = 0x1A2B;
            zb.short_addr = 0x0000;
        }
        {
            let th = rcp.pan_config_mut(Iid::Thread).unwrap();
            th.enabled = true;
            th.phy_enabled = true;
            th.pan_id = 0xB18F;
            th.short_addr = 0x1000; // Not PAN coordinator (0x0000)
        }

        // 1. 2006 Data Request with DstAddrMode=None, SrcPanId=0x1A2B -> matches Zigbee coordinator & ACKs.
        let fb_coord = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::None,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x42),
            dst_pan_id: None,
            dst_addr: Addr::None,
            src_pan_id: Some(0x1A2B),
            src_addr: Addr::Short(0x1234),
            aux_security: None,
            header_ies: &[],
            payload: &[0x04],
        };
        let mut raw = [0u8; 64];
        let len = build_frame(&fb_coord, &mut raw).unwrap();
        let outcome = rcp.on_frame_received(&raw[..len], 20_000);
        assert_eq!(rcp.hal().acks_tx, 1);
        match outcome {
            RxOutcome::Received {
                iid,
                ack_sent,
                count,
                ..
            } => {
                assert_eq!(iid, Iid::Zigbee);
                assert!(ack_sent);
                assert_eq!(count, 1);
            }
            other => panic!("expected Received with ACK, got {other:?}"),
        }

        // 2. Non-coordinator PAN (short_addr = 0x1000) with DstAddrMode=None -> NOT matched as unicast.
        let fb_non_coord = FrameBuilder {
            src_pan_id: Some(0xB18F),
            ..fb_coord
        };
        let len = build_frame(&fb_non_coord, &mut raw).unwrap();
        let outcome2 = rcp.on_frame_received(&raw[..len], 30_000);
        assert_eq!(rcp.hal().acks_tx, 1);
        assert!(matches!(outcome2, RxOutcome::DroppedPanFilter));

        // 3. IEEE 802.15.4-2015 with DstAddrMode=None -> NOT matched by 2003/2006 implicit coordinator rule.
        let fb_2015 = FrameBuilder {
            fcf: FrameControl {
                frame_version: FrameVersion::Ieee2015,
                ..fb_coord.fcf
            },
            ..fb_coord
        };
        let len = build_frame(&fb_2015, &mut raw).unwrap();
        let outcome3 = rcp.on_frame_received(&raw[..len], 40_000);
        assert_eq!(rcp.hal().acks_tx, 1);
        assert!(matches!(outcome3, RxOutcome::DroppedPanFilter));
    }

    #[test]
    fn tid_zero_suppresses_tx_done_last_status_on_immediate_and_matched_ack() {
        use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct TestHal {
            now_us: u64,
        }
        impl RadioHal for TestHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
        }

        let mut rcp = MultipanRcp::new(TestHal { now_us: 10_000 });
        {
            let pan = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            pan.enabled = true;
            pan.phy_enabled = true;
            pan.stream_raw_ot_metadata = true;
            pan.pan_id = 0x1A2B;
            pan.short_addr = 0x0000;
        }
        rcp.set_no_ack_retry_backoff_enabled(false);

        let default_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: true,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };

        // 1. AckReq == 0 with TID == 0 -> transmitted, LastStatus suppressed (`None`), state cleared.
        let bcast = [0x41u8, 0x88, 0x11, 0x2B, 0x1A, 0xFF, 0xFF, 0x00, 0x00, 0, 0];
        let mut sp = [0u8; 64];
        let sp_len = encode_stream_raw_tx(&bcast, &default_meta, &mut sp).unwrap();
        let mut cmd = [0u8; 96];
        let cmd_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::StreamRaw),
                payload: &sp[..sp_len],
            },
            &mut cmd,
        )
        .unwrap();
        assert!(rcp.handle_spinel_frame(&cmd[..cmd_len]).unwrap().is_none());

        let mut out = [0u8; 128];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 0
            }
        );
        assert!(written.is_none(), "TID=0 must suppress LastStatus");
        assert!(!rcp.has_pending_ack_wait());
        assert!(rcp.active_tx_req.is_none());

        // Advance past TX airtime so arbiter is idle.
        rcp.hal_mut().now_us += 5_000;

        // 2. AckReq == 1 with TID == 0 + matched Imm-Ack -> clears pending_ack_wait & arbiter,
        //    leaves pending_tx_done == None.
        let unicast = [0x61u8, 0x88, 0x22, 0x2B, 0x1A, 0x34, 0x12, 0x00, 0x00, 0, 0];
        let sp_len2 = encode_stream_raw_tx(&unicast, &default_meta, &mut sp).unwrap();
        let cmd_len2 = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::StreamRaw),
                payload: &sp[..sp_len2],
            },
            &mut cmd,
        )
        .unwrap();
        assert!(rcp.handle_spinel_frame(&cmd[..cmd_len2]).unwrap().is_none());
        let (outcome2, written2) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            outcome2,
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 0
            }
        );
        assert!(written2.is_none());
        assert!(rcp.has_pending_ack_wait());

        let mut ack_buf = [0u8; 16];
        let ack_len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Ack,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::None,
                    frame_version: FrameVersion::Ieee2006,
                    src_addr_mode: AddrMode::None,
                },
                seq_num: Some(0x22),
                dst_pan_id: None,
                dst_addr: Addr::None,
                src_pan_id: None,
                src_addr: Addr::None,
                aux_security: None,
                header_ies: &[],
                payload: &[],
            },
            &mut ack_buf,
        )
        .unwrap();
        let rx_time = rcp.hal().now_us + 700;
        let _ = rcp.on_frame_received_with_rssi(&ack_buf[..ack_len], rx_time, -55, 240);
        assert!(!rcp.has_pending_ack_wait());
        assert!(rcp.active_tx_req.is_none());
        assert!(rcp.pending_tx_done.is_none());
        assert_eq!(
            rcp.poll_tx_with_spinel(&mut out),
            (TxPollOutcome::Idle, None)
        );

        // 3. Contrast: non-zero TID == 5 still emits LastStatus normally.
        let sp_len3 = encode_stream_raw_tx(&bcast, &default_meta, &mut sp).unwrap();
        let cmd_len3 = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 5),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::StreamRaw),
                payload: &sp[..sp_len3],
            },
            &mut cmd,
        )
        .unwrap();
        assert!(rcp.handle_spinel_frame(&cmd[..cmd_len3]).unwrap().is_none());
        let (outcome3, written3) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            outcome3,
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 5
            }
        );
        assert!(written3.is_some(), "TID != 0 must still emit LastStatus");
    }

    #[test]
    fn from_stream_raw_with_rx_meta_omits_ack_sec_trailer_on_zigbee_only() {
        use ieee802154_core::spinel::{
            decode_stream_raw_rx, encode_stream_raw_rx, STREAM_RAW_RX_META_OVERHEAD,
        };
        let payload = [0x61u8, 0x88, 0x55, 0x34, 0x12, 0x00, 0x00, 0xCD, 0xAB];
        let meta = StreamRawRxMeta {
            rssi: -60,
            noise_floor: -95,
            flags: SPINEL_MD_FLAG_ACKED_FP,
            channel: 15,
            lqi: 240,
            timestamp_us: 123_456,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        };

        // Thread (IID 0): retains full 7-byte `t(C L)` ACK-Sec trailer (bit-for-bit identical).
        let th_pkt =
            SpinelPacket::from_stream_raw_with_rx_meta(Iid::Thread, &payload, &meta).unwrap();
        assert_eq!(
            th_pkt.len(),
            3 + payload.len() + STREAM_RAW_RX_META_OVERHEAD
        );
        let mut expected = [0u8; MAX_SPINEL_PACKET_LEN];
        let n = encode_stream_raw_rx(&payload, &meta, &mut expected).unwrap();
        assert_eq!(&th_pkt.as_bytes()[3..], &expected[..n]);

        // Zigbee (IID 1): omits 7-byte `t(C L)` trailer, still decodes cleanly.
        let zb_pkt =
            SpinelPacket::from_stream_raw_with_rx_meta(Iid::Zigbee, &payload, &meta).unwrap();
        assert_eq!(
            zb_pkt.len(),
            3 + payload.len() + STREAM_RAW_RX_META_OVERHEAD - 7
        );
        let (dec_psdu, dec_meta) = decode_stream_raw_rx(&zb_pkt.as_bytes()[3..]).unwrap();
        assert_eq!(dec_psdu, &payload);
        assert_eq!(dec_meta, meta);
    }

    #[test]
    fn zigbee_mac_beacon_and_command_route_to_zigbee_high_lane() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct RecordingHal {
            now_us: u64,
            tx_seq_nums: [u8; 8],
            tx_count: usize,
        }
        impl RadioHal for RecordingHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn transmit_at(&mut self, _tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
                if self.tx_count < self.tx_seq_nums.len() && frame.len() >= 3 {
                    self.tx_seq_nums[self.tx_count] = frame[2];
                    self.tx_count += 1;
                }
                Ok(())
            }
            fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
                self.transmit_at(self.now_us, frame)
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
        }

        let mut rcp = MultipanRcp::new(RecordingHal {
            now_us: 10_000,
            tx_seq_nums: [0; 8],
            tx_count: 0,
        });
        for iid in [Iid::Thread, Iid::Zigbee] {
            let pan = rcp.pan_config_mut(iid).unwrap();
            pan.enabled = true;
            pan.phy_enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        let base_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: true,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };

        let send_raw = |rcp: &mut MultipanRcp<RecordingHal>,
                        iid: Iid,
                        tid: u8,
                        psdu: &[u8],
                        meta: &StreamRawTxMeta| {
            let mut sp = [0u8; 64];
            let sp_len = encode_stream_raw_tx(psdu, meta, &mut sp).unwrap();
            let mut cmd = [0u8; 96];
            let cmd_len = encode_spinel_frame(
                &SpinelFrame {
                    header: SpinelHeader::new(iid, tid),
                    cmd: SpinelCmd::PropValueSet,
                    prop: Some(SpinelProp::StreamRaw),
                    payload: &sp[..sp_len],
                },
                &mut cmd,
            )
            .unwrap();
            rcp.handle_spinel_frame(&cmd[..cmd_len]).unwrap();
        };

        // Enqueue Zigbee Data (seq=0x01, ftype=0x01) FIRST, then MAC Command (seq=0x02, ftype=0x03)
        // and MAC Beacon (seq=0x03, ftype=0x00).
        let zb_data = [0x41u8, 0x88, 0x01, 0x2B, 0x1A, 0x34, 0x12, 0x00, 0x00, 0, 0];
        let zb_cmd = [
            0x43u8, 0x88, 0x02, 0x2B, 0x1A, 0x34, 0x12, 0x00, 0x00, 0x02, 0, 0,
        ];
        let zb_beacon = [0x00u8, 0x80, 0x03, 0x2B, 0x1A, 0x00, 0x00, 0, 0];
        send_raw(&mut rcp, Iid::Zigbee, 1, &zb_data, &base_meta);
        send_raw(&mut rcp, Iid::Zigbee, 2, &zb_cmd, &base_meta);
        send_raw(&mut rcp, Iid::Zigbee, 3, &zb_beacon, &base_meta);

        // Also enqueue a scheduled Thread frame (seq=0xAA) due right at now_us = 10_000 -> must win first!
        let th_sched = [0x41u8, 0x88, 0xAA, 0x8F, 0xB1, 0x11, 0x11, 0x00, 0x00, 0, 0];
        let sched_meta = StreamRawTxMeta {
            tx_delay_us: 1,
            tx_delay_base_time_us: 9_999,
            ..base_meta
        };
        send_raw(&mut rcp, Iid::Thread, 4, &th_sched, &sched_meta);

        let mut out = [0u8; 128];
        for _ in 0..4 {
            let (outcome, _) = rcp.poll_tx_with_spinel(&mut out);
            assert!(matches!(outcome, TxPollOutcome::Transmitted { .. }));
            rcp.hal_mut().now_us += 5_000;
        }
        assert_eq!(rcp.hal().tx_count, 4);
        // Order: thread_high (0xAA) -> zigbee_high MAC Command (0x02) -> zigbee_high Beacon (0x03) -> zigbee_normal Data (0x01).
        assert_eq!(&rcp.hal().tx_seq_nums[..4], &[0xAA, 0x02, 0x03, 0x01]);
    }

    #[test]
    fn channel_load_estimator_widens_csma_be_for_unscheduled_tx_only() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct CsmaSpyHal {
            now_us: u64,
            fail_next_cca: bool,
            last_csma: Option<CsmaParams>,
        }
        impl RadioHal for CsmaSpyHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_with_cca(
                &mut self,
                _tx_time_us: Option<u64>,
                _frame: &[u8],
                csma: CsmaParams,
            ) -> Result<(), HalError> {
                self.last_csma = Some(csma);
                if self.fail_next_cca {
                    self.fail_next_cca = false;
                    return Err(HalError::ChannelBusy);
                }
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(CsmaSpyHal {
            now_us: 10_000,
            fail_next_cca: false,
            last_csma: None,
        });
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.enabled = true;
            pan.phy_enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        // Trigger a CCA failure in window 0, then advance past the 250 ms window so EWMA
        // folds 100% CCA fail -> 50% (> 5%), activating WIDENED_CSMA_PARAMS (min_be=4, max_be=6).
        rcp.hal_mut().fail_next_cca = true;
        let psdu = [0x41u8, 0x88, 0x10, 0x8F, 0xB1, 0xFF, 0xFF, 0x00, 0x00, 0, 0];
        let unsched_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 2,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: true,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 64];
        let mut cmd = [0u8; 96];
        let sp_len = encode_stream_raw_tx(&psdu, &unsched_meta, &mut sp).unwrap();
        let cmd_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 1),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::StreamRaw),
                payload: &sp[..sp_len],
            },
            &mut cmd,
        )
        .unwrap();
        rcp.handle_spinel_frame(&cmd[..cmd_len]).unwrap();

        let mut out = [0u8; 128];
        let (o1, _) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(o1, TxPollOutcome::CcaRetryQueued { .. }));
        assert_eq!(
            rcp.hal().last_csma,
            Some(CsmaParams {
                max_backoffs: 2,
                min_be: 3,
                max_be: 5,
                cca_enabled: true,
            })
        );

        // Advance past 250 ms rolling window and feed a valid RX frame so ChannelLoadEstimator folds.
        rcp.hal_mut().now_us += 260_000;
        let rx_now = rcp.hal().now_us;
        let mut rx_frame = [0x41u8, 0x88, 0x77, 0x8F, 0xB1, 0xFF, 0xFF, 0x22, 0x22, 0, 0];
        let fcs = ieee802154_fcs(&rx_frame[..9]).to_le_bytes();
        rx_frame[9] = fcs[0];
        rx_frame[10] = fcs[1];
        let _ = rcp.on_frame_received(&rx_frame, rx_now);

        // Retry of the unscheduled frame must now use widened min_be=4, max_be=6 while keeping
        // max_backoffs=2 and cca_enabled=true.
        let (o2, _) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(o2, TxPollOutcome::Transmitted { .. }));
        assert_eq!(
            rcp.hal().last_csma,
            Some(CsmaParams {
                max_backoffs: 2,
                min_be: 4,
                max_be: 6,
                cca_enabled: true,
            })
        );

        // Scheduled frame (`tx_time_us.is_some()`) must keep DEFAULT_802154 min_be=3, max_be=5.
        rcp.hal_mut().now_us += 5_000;
        let now = rcp.hal().now_us;
        let sched_meta = StreamRawTxMeta {
            tx_delay_us: 1,
            tx_delay_base_time_us: (now - 1) as u32,
            ..unsched_meta
        };
        let sp_len2 = encode_stream_raw_tx(&psdu, &sched_meta, &mut sp).unwrap();
        let cmd_len2 = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 2),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::StreamRaw),
                payload: &sp[..sp_len2],
            },
            &mut cmd,
        )
        .unwrap();
        rcp.handle_spinel_frame(&cmd[..cmd_len2]).unwrap();
        let (o3, _) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(o3, TxPollOutcome::Transmitted { .. }));
        assert_eq!(
            rcp.hal().last_csma,
            Some(CsmaParams {
                max_backoffs: 2,
                min_be: 3,
                max_be: 5,
                cca_enabled: true,
            })
        );
    }

    #[test]
    fn fast_acked_async_tx_records_airtime_and_cca_pass_before_abort_tx() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct FastAckAsyncHal {
            now_us: u64,
            abort_tx_calls: usize,
            tx_in_flight: bool,
        }
        impl RadioHal for FastAckAsyncHal {
            const ASYNC_TX: bool = true;

            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn is_tx_in_flight(&self) -> bool {
                self.tx_in_flight
            }
            fn abort_tx(&mut self) {
                self.abort_tx_calls += 1;
                self.tx_in_flight = false;
            }
        }

        let mut rcp = MultipanRcp::new(FastAckAsyncHal {
            now_us: 10_000,
            abort_tx_calls: 0,
            tx_in_flight: false,
        });
        {
            let pan = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            pan.enabled = true;
            pan.phy_enabled = true;
            pan.pan_id = 0x1A62;
            pan.short_addr = 0x0000;
            pan.stream_raw_ot_metadata = true;
        }

        // Seed 1 CCA failure in the active 250 ms window so a subsequent CCA pass
        // dilutes the window failure rate from 100% (folded 50%) to 50% (folded 25%).
        rcp.arbiter.record_cca_result(10_000, false);

        // Queue a 125-byte IEEE 802.15.4-2006 unicast Data frame with AckReq=1 and CSMA enabled.
        let mut psdu = [0u8; 125];
        psdu[0] = 0x61; // Data, AckReq=1, PanIdCompression=1
        psdu[1] = 0x88; // Short dst, short src, 2006 version
        psdu[2] = 0x42; // SeqNum
        psdu[3..5].copy_from_slice(&0x1A62u16.to_le_bytes());
        psdu[5..7].copy_from_slice(&0x1234u16.to_le_bytes());
        psdu[7..9].copy_from_slice(&0x0000u16.to_le_bytes());

        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: true,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 192];
        let mut cmd = [0u8; 256];
        let sp_len = encode_stream_raw_tx(&psdu, &meta, &mut sp).unwrap();
        let cmd_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 3),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::StreamRaw),
                payload: &sp[..sp_len],
            },
            &mut cmd,
        )
        .unwrap();
        rcp.handle_spinel_frame(&cmd[..cmd_len]).unwrap();

        // Dispatch the async TX; `PendingAckWait` is armed with `tx_sent == false`.
        let mut out = [0u8; 128];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut out);
        assert!(matches!(outcome, TxPollOutcome::Transmitted { .. }));
        assert!(written.is_none());

        // Deliver the matching 5-byte Imm-Ack BEFORE `poll_tx_complete()` fires.
        let mut ack = [0x02u8, 0x00, 0x42, 0, 0];
        let fcs = ieee802154_fcs(&ack[..3]).to_le_bytes();
        ack[3] = fcs[0];
        ack[4] = fcs[1];
        let rx_end_us = 15_000;
        let rx_outcome = rcp.on_frame_received(&ack, rx_end_us);
        assert!(matches!(
            rx_outcome,
            RxOutcome::Received {
                iid: Iid::Zigbee,
                ..
            }
        ));
        assert_eq!(rcp.hal().abort_tx_calls, 1);

        // Fold the 250 ms window and verify both CCA pass and TX+ACK airtime were accounted.
        rcp.arbiter.channel_load_mut().advance(10_000 + 250_000);
        // 1 fail + 1 pass = 50% sample -> EWMA (alpha=1/2) from 0 = 25% (6400 Q8).
        assert_eq!(rcp.arbiter.channel_load().cca_fail_q8(), 6_400);
        assert_eq!(rcp.arbiter.channel_load().cca_fail_pct(), 25);
        // TX airtime = 192 + 125*32 = 4192 us; ACK airtime = 192 + 5*32 = 352 us; total = 4544 us.
        // sample_busy_q8 = (4544 * 25600) / 250000 = 465 -> EWMA from 0 = 232.
        assert_eq!(rcp.arbiter.channel_load().busy_q8(), 232);
    }

    #[test]
    fn ot_meta_off_channel_stream_raw_returns_3byte_tx_done_cca_failure() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct ChanTrackHal {
            channel: u8,
            set_chan_calls: usize,
        }
        impl RadioHal for ChanTrackHal {
            fn now_us(&self) -> u64 {
                10_000
            }
            fn set_channel(&mut self, channel: u8) {
                self.channel = channel;
                self.set_chan_calls += 1;
            }
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(ChanTrackHal {
            channel: 15,
            set_chan_calls: 0,
        });
        {
            let t = rcp.pan_config_mut(Iid::Thread).unwrap();
            t.pan_id = 0xB18F;
            t.short_addr = 0x0400;
            t.enabled = true;
            t.phy_enabled = true;
            t.stream_raw_ot_metadata = true;
        }
        {
            let z = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            z.pan_id = 0x1A62;
            z.short_addr = 0x0000;
            z.enabled = true;
            z.phy_enabled = true;
        }

        let raw_psdu = [
            0x41u8, 0x88, 0x01, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00,
        ];
        let meta = StreamRawTxMeta {
            channel: 25,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: true,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 160];
        let sp_len = encode_stream_raw_tx(&raw_psdu, &meta, &mut sp).unwrap();
        let mut cmd = [0u8; 256];
        let cmd_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 5),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::StreamRaw),
                payload: &sp[..sp_len],
            },
            &mut cmd,
        )
        .unwrap();

        let resp = rcp
            .handle_spinel_frame(&cmd[..cmd_len])
            .unwrap()
            .expect("off-channel StreamRaw rejection must return synchronous TX-done status");
        let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(dec.header.iid, Iid::Thread);
        assert_eq!(dec.header.tid, 5);
        assert_eq!(dec.cmd, SpinelCmd::PropValueIs);
        assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(dec.payload, &[SPINEL_STATUS_CCA_FAILURE, 0, 0]);
        assert_eq!(rcp.channel(), 15);
        assert_eq!(rcp.hal().channel, 15);
        assert_eq!(rcp.hal().set_chan_calls, 0);
    }

    #[test]
    fn phy_chan_zero_and_sibling_active_return_current_channel_without_switching() {
        struct ChanTrackHal {
            channel: u8,
            set_chan_calls: usize,
        }
        impl RadioHal for ChanTrackHal {
            fn now_us(&self) -> u64 {
                10_000
            }
            fn set_channel(&mut self, channel: u8) {
                self.channel = channel;
                self.set_chan_calls += 1;
            }
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                Ok(())
            }
        }

        let send = |rcp: &mut MultipanRcp<ChanTrackHal>,
                    iid: Iid,
                    tid: u8,
                    payload: &[u8]|
         -> SpinelPacket {
            let mut raw = [0u8; 64];
            let n = encode_spinel_frame(
                &SpinelFrame {
                    header: SpinelHeader::new(iid, tid),
                    cmd: SpinelCmd::PropValueSet,
                    prop: Some(SpinelProp::PhyChan),
                    payload,
                },
                &mut raw,
            )
            .unwrap();
            rcp.handle_spinel_frame(&raw[..n]).unwrap().unwrap()
        };

        let mut rcp = MultipanRcp::new(ChanTrackHal {
            channel: 15,
            set_chan_calls: 0,
        });
        {
            let z = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            z.pan_id = 0x1A62;
            z.enabled = true;
            z.phy_enabled = true;
        }

        // 1. PhyChan(0) during early OTBR RestoreProperties() must return current channel (15).
        let p0 = send(&mut rcp, Iid::Thread, 1, &[0]);
        let f0 = decode_spinel_frame(p0.as_bytes()).unwrap();
        assert_eq!(f0.header.iid, Iid::Thread);
        assert_eq!(f0.header.tid, 1);
        assert_eq!(f0.cmd, SpinelCmd::PropValueIs);
        assert_eq!(f0.prop, Some(SpinelProp::PhyChan));
        assert_eq!(f0.payload, &[15]);
        assert_eq!(rcp.channel(), 15);
        assert_eq!(rcp.hal().channel, 15);
        assert_eq!(rcp.hal().set_chan_calls, 0);

        // 2. PhyChan(25) while Zigbee sibling is active on Ch 15 must return &[15] without switching.
        let p25 = send(&mut rcp, Iid::Thread, 2, &[25]);
        let f25 = decode_spinel_frame(p25.as_bytes()).unwrap();
        assert_eq!(f25.header.iid, Iid::Thread);
        assert_eq!(f25.header.tid, 2);
        assert_eq!(f25.cmd, SpinelCmd::PropValueIs);
        assert_eq!(f25.prop, Some(SpinelProp::PhyChan));
        assert_eq!(f25.payload, &[15]);
        assert_eq!(rcp.channel(), 15);
        assert_eq!(rcp.hal().channel, 15);
        assert_eq!(rcp.hal().set_chan_calls, 0);

        // 3. Out-of-range non-zero channels (10, 27) still return INVALID_ARGUMENT.
        for bad_ch in [10u8, 27u8] {
            let p_bad = send(&mut rcp, Iid::Thread, 3, &[bad_ch]);
            let f_bad = decode_spinel_frame(p_bad.as_bytes()).unwrap();
            assert_eq!(f_bad.prop, Some(SpinelProp::LastStatus));
            assert_eq!(f_bad.payload, &[SPINEL_STATUS_INVALID_ARGUMENT]);
            assert_eq!(rcp.channel(), 15);
            assert_eq!(rcp.hal().channel, 15);
            assert_eq!(rcp.hal().set_chan_calls, 0);
        }
    }
}
