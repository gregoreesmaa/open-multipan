// SPDX-License-Identifier: MIT OR Apache-2.0
//! Compact, versioned, zero-allocation binary telemetry encoder/decoder for
//! live MG24 Multi-PAN diagnostics over Spinel (`SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY`).
//!
//! Enables Home Assistant and host diagnostic tools to query both Rust-layer
//! [`RcpTelemetry`] counters and C-layer RAIL/EUSART hardware counters
//! ([`RailDiagCounters`]) over the existing Spinel UART/CDC link without SWD.

use crate::rcp::RcpTelemetry;

/// Vendor Spinel property ID for live Multi-PAN diagnostic telemetry (v1)
/// (in the OpenThread Spinel vendor-private range `0x3C00..=0x3FFF`).
pub const SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY: u32 = 0x3F00;

/// Vendor Spinel property ID for coordinated Multi-PAN home channel control/status.
///
/// - `GET`: returns `[active_ch, req_iid0, req_iid1, flags]` where `flags` bits are
///   `bit 0 = iid0_active`, `bit 1 = iid1_active`, `bit 2 = pending_channel_switch`.
/// - `SET &[ch]`: forces coordinated home channel (`11..=26`) across both IIDs; applies
///   immediately if radio is idle, otherwise defers via `pending_channel_switch`.
pub const SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL: u32 = 0x3F01;

/// Vendor Spinel property ID for live Multi-PAN diagnostic telemetry (v2).
///
/// Extends v1 with `cca_fail_count`, `tx_aborted_count`, and the 4-byte channel state
/// tuple `[active_ch, req_iid0, req_iid1, flags]`.
pub const SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY_V2: u32 = 0x3F02;

/// Binary wire format version 1.
pub const TELEMETRY_FORMAT_V1: u8 = 1;

/// Binary wire format version 2.
pub const TELEMETRY_FORMAT_V2: u8 = 2;

/// Fixed v1 header length in bytes: `version (u8) + flags (u8) + total_len (u16 LE)`.
pub const TELEMETRY_V1_HEADER_LEN: usize = 4;

/// Exact encoded byte length of a v1 telemetry payload:
/// `4 (header) + 9 * 8 (RcpTelemetry) + 5 * 4 (RailDiagCounters) = 96` bytes.
/// Fits comfortably inside [`crate::rcp::MAX_SPINEL_PACKET_LEN`] (192 bytes).
pub const TELEMETRY_V1_LEN: usize = TELEMETRY_V1_HEADER_LEN + (9 * 8) + (5 * 4);

/// Exact encoded byte length of a v2 telemetry payload:
/// `4 (header) + 11 * 8 (RcpTelemetry) + 5 * 4 (RailDiagCounters) + 4 (channel_state) = 116` bytes.
/// Fits comfortably inside [`crate::rcp::MAX_SPINEL_PACKET_LEN`] (192 bytes).
pub const TELEMETRY_V2_LEN: usize = TELEMETRY_V1_HEADER_LEN + (11 * 8) + (5 * 4) + 4;

/// Snapshot of low-level MG24 RAIL and EUSART hardware diagnostic counters.
///
/// Field names mirror `rail_hal_diag_counters_t` in
/// `firmware/efr32mg24-rail-shim/include/rail_hal_shim.h` plus
/// `zbt2_get_eusart_rxof_count()` from `zbt2_app/main_zbt2.c`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RailDiagCounters {
    /// Host TX operations preempted by a 192 us Enh-Ack turnaround.
    pub enh_ack_preempt_count: u32,
    /// Enh-Ack transmissions that fell back to immediate TX past the scheduled target.
    pub enh_ack_late_fallback_count: u32,
    /// Stuck-RX watchdog recoveries triggered by `RAIL_HAL_RX_IN_PROGRESS_WATCHDOG_US`.
    pub rx_watchdog_reset_count: u32,
    /// Hardware RAIL RX FIFO overflow events (`RAIL_EVENT_RX_FIFO_OVERFLOW`).
    pub rx_fifo_overflow_count: u32,
    /// EUSART0 host-UART RX FIFO overflow events (`EUSART_IF_RXOF`).
    pub eusart_rxof_count: u32,
}

/// Encodes [`RcpTelemetry`] and [`RailDiagCounters`] into `out` using the
/// versioned v1 little-endian wire layout (zero allocation, panic-free).
///
/// # Wire layout (`TELEMETRY_V1_LEN = 96` bytes, all multi-byte fields little-endian)
/// - `0`: `version` (`u8` = [`TELEMETRY_FORMAT_V1`])
/// - `1`: `flags` (`u8` = `0`, reserved)
/// - `2..4`: `total_len` (`u16` = `96`)
/// - `4..12`: `rx_frames` (`u64`)
/// - `12..20`: `tx_frames` (`u64`)
/// - `20..28`: `imm_acks_sent` (`u64`)
/// - `28..36`: `enh_acks_sent` (`u64`)
/// - `36..44`: `acks_dropped` (`u64`)
/// - `44..52`: `csl_deferrals` (`u64`)
/// - `52..60`: `soft_resets` (`u64`)
/// - `60..68`: `fcs_drops` (`u64`)
/// - `68..76`: `pan_filter_drops` (`u64`)
/// - `76..80`: `enh_ack_preempt_count` (`u32`)
/// - `80..84`: `enh_ack_late_fallback_count` (`u32`)
/// - `84..88`: `rx_watchdog_reset_count` (`u32`)
/// - `88..92`: `rx_fifo_overflow_count` (`u32`)
/// - `92..96`: `eusart_rxof_count` (`u32`)
///
/// Returns `TELEMETRY_V1_LEN` on success, or `0` if `out.len() < TELEMETRY_V1_LEN`.
pub fn encode_telemetry_v1(rcp: &RcpTelemetry, rail: &RailDiagCounters, out: &mut [u8]) -> usize {
    if out.len() < TELEMETRY_V1_LEN {
        return 0;
    }

    out[0] = TELEMETRY_FORMAT_V1;
    out[1] = 0;
    out[2..4].copy_from_slice(&(TELEMETRY_V1_LEN as u16).to_le_bytes());

    let mut off = TELEMETRY_V1_HEADER_LEN;
    let rcp_fields: [u64; 9] = [
        rcp.rx_frames,
        rcp.tx_frames,
        rcp.imm_acks_sent,
        rcp.enh_acks_sent,
        rcp.acks_dropped,
        rcp.csl_deferrals,
        rcp.soft_resets,
        rcp.fcs_drops,
        rcp.pan_filter_drops,
    ];
    for val in rcp_fields {
        out[off..off + 8].copy_from_slice(&val.to_le_bytes());
        off += 8;
    }

    let rail_fields: [u32; 5] = [
        rail.enh_ack_preempt_count,
        rail.enh_ack_late_fallback_count,
        rail.rx_watchdog_reset_count,
        rail.rx_fifo_overflow_count,
        rail.eusart_rxof_count,
    ];
    for val in rail_fields {
        out[off..off + 4].copy_from_slice(&val.to_le_bytes());
        off += 4;
    }

    debug_assert_eq!(off, TELEMETRY_V1_LEN);
    TELEMETRY_V1_LEN
}

/// Decodes a v1 telemetry payload produced by [`encode_telemetry_v1`].
///
/// Accepts forward-compatible payloads where `total_len >= TELEMETRY_V1_LEN`
/// and `bytes.len() >= total_len` while ignoring trailing extension bytes.
/// Returns `None` if the version does not match [`TELEMETRY_FORMAT_V1`] or the
/// slice is truncated.
pub fn decode_telemetry_v1(bytes: &[u8]) -> Option<(RcpTelemetry, RailDiagCounters)> {
    if bytes.len() < TELEMETRY_V1_LEN {
        return None;
    }
    if bytes[0] != TELEMETRY_FORMAT_V1 {
        return None;
    }
    let declared_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if declared_len < TELEMETRY_V1_LEN || bytes.len() < declared_len {
        return None;
    }

    let read_u64 = |off: usize| -> u64 {
        u64::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ])
    };
    let read_u32 = |off: usize| -> u32 {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    };

    let rcp = RcpTelemetry {
        rx_frames: read_u64(4),
        tx_frames: read_u64(12),
        imm_acks_sent: read_u64(20),
        enh_acks_sent: read_u64(28),
        acks_dropped: read_u64(36),
        csl_deferrals: read_u64(44),
        soft_resets: read_u64(52),
        fcs_drops: read_u64(60),
        pan_filter_drops: read_u64(68),
        cca_fail_count: 0,
        tx_aborted_count: 0,
    };

    let rail = RailDiagCounters {
        enh_ack_preempt_count: read_u32(76),
        enh_ack_late_fallback_count: read_u32(80),
        rx_watchdog_reset_count: read_u32(84),
        rx_fifo_overflow_count: read_u32(88),
        eusart_rxof_count: read_u32(92),
    };

    Some((rcp, rail))
}

/// Encodes [`RcpTelemetry`], [`RailDiagCounters`], and the 4-byte coordinated channel
/// state `[active_ch, req_iid0, req_iid1, flags]` into `out` using the versioned v2
/// little-endian wire layout (zero allocation, panic-free).
///
/// # Wire layout (`TELEMETRY_V2_LEN = 116` bytes, all multi-byte fields little-endian)
/// - `0`: `version` (`u8` = [`TELEMETRY_FORMAT_V2`])
/// - `1`: `flags` (`u8` = `0`, reserved)
/// - `2..4`: `total_len` (`u16` = `116`)
/// - `4..12`: `rx_frames` (`u64`)
/// - `12..20`: `tx_frames` (`u64`)
/// - `20..28`: `imm_acks_sent` (`u64`)
/// - `28..36`: `enh_acks_sent` (`u64`)
/// - `36..44`: `acks_dropped` (`u64`)
/// - `44..52`: `csl_deferrals` (`u64`)
/// - `52..60`: `soft_resets` (`u64`)
/// - `60..68`: `fcs_drops` (`u64`)
/// - `68..76`: `pan_filter_drops` (`u64`)
/// - `76..84`: `cca_fail_count` (`u64`)
/// - `84..92`: `tx_aborted_count` (`u64`)
/// - `92..96`: `enh_ack_preempt_count` (`u32`)
/// - `96..100`: `enh_ack_late_fallback_count` (`u32`)
/// - `100..104`: `rx_watchdog_reset_count` (`u32`)
/// - `104..108`: `rx_fifo_overflow_count` (`u32`)
/// - `108..112`: `eusart_rxof_count` (`u32`)
/// - `112..116`: `channel_state` (`[u8; 4]` = `[active_ch, req_iid0, req_iid1, flags]`)
///
/// Returns `TELEMETRY_V2_LEN` on success, or `0` if `out.len() < TELEMETRY_V2_LEN`.
pub fn encode_telemetry_v2(
    rcp: &RcpTelemetry,
    rail: &RailDiagCounters,
    channel_state: [u8; 4],
    out: &mut [u8],
) -> usize {
    if out.len() < TELEMETRY_V2_LEN {
        return 0;
    }

    out[0] = TELEMETRY_FORMAT_V2;
    out[1] = 0;
    out[2..4].copy_from_slice(&(TELEMETRY_V2_LEN as u16).to_le_bytes());

    let mut off = TELEMETRY_V1_HEADER_LEN;
    let rcp_fields: [u64; 11] = [
        rcp.rx_frames,
        rcp.tx_frames,
        rcp.imm_acks_sent,
        rcp.enh_acks_sent,
        rcp.acks_dropped,
        rcp.csl_deferrals,
        rcp.soft_resets,
        rcp.fcs_drops,
        rcp.pan_filter_drops,
        rcp.cca_fail_count,
        rcp.tx_aborted_count,
    ];
    for val in rcp_fields {
        out[off..off + 8].copy_from_slice(&val.to_le_bytes());
        off += 8;
    }

    let rail_fields: [u32; 5] = [
        rail.enh_ack_preempt_count,
        rail.enh_ack_late_fallback_count,
        rail.rx_watchdog_reset_count,
        rail.rx_fifo_overflow_count,
        rail.eusart_rxof_count,
    ];
    for val in rail_fields {
        out[off..off + 4].copy_from_slice(&val.to_le_bytes());
        off += 4;
    }

    out[off..off + 4].copy_from_slice(&channel_state);
    off += 4;

    debug_assert_eq!(off, TELEMETRY_V2_LEN);
    TELEMETRY_V2_LEN
}

/// Decodes a v2 telemetry payload produced by [`encode_telemetry_v2`].
///
/// Accepts forward-compatible payloads where `total_len >= TELEMETRY_V2_LEN`
/// and `bytes.len() >= total_len` while ignoring trailing extension bytes.
/// Returns `None` if the version does not match [`TELEMETRY_FORMAT_V2`] or the
/// slice is truncated.
pub fn decode_telemetry_v2(bytes: &[u8]) -> Option<(RcpTelemetry, RailDiagCounters, [u8; 4])> {
    if bytes.len() < TELEMETRY_V2_LEN {
        return None;
    }
    if bytes[0] != TELEMETRY_FORMAT_V2 {
        return None;
    }
    let declared_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if declared_len < TELEMETRY_V2_LEN || bytes.len() < declared_len {
        return None;
    }

    let read_u64 = |off: usize| -> u64 {
        u64::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ])
    };
    let read_u32 = |off: usize| -> u32 {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    };

    let rcp = RcpTelemetry {
        rx_frames: read_u64(4),
        tx_frames: read_u64(12),
        imm_acks_sent: read_u64(20),
        enh_acks_sent: read_u64(28),
        acks_dropped: read_u64(36),
        csl_deferrals: read_u64(44),
        soft_resets: read_u64(52),
        fcs_drops: read_u64(60),
        pan_filter_drops: read_u64(68),
        cca_fail_count: read_u64(76),
        tx_aborted_count: read_u64(84),
    };

    let rail = RailDiagCounters {
        enh_ack_preempt_count: read_u32(92),
        enh_ack_late_fallback_count: read_u32(96),
        rx_watchdog_reset_count: read_u32(100),
        rx_fifo_overflow_count: read_u32(104),
        eusart_rxof_count: read_u32(108),
    };

    let channel_state = [bytes[112], bytes[113], bytes[114], bytes[115]];

    Some((rcp, rail, channel_state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_v1_round_trip_and_layout() {
        let rcp = RcpTelemetry {
            rx_frames: 0x0102_0304_0506_0708,
            tx_frames: 0x1112_1314_1516_1718,
            imm_acks_sent: 42,
            enh_acks_sent: 1001,
            acks_dropped: 3,
            csl_deferrals: 7,
            soft_resets: 2,
            fcs_drops: 19,
            pan_filter_drops: 512,
            cca_fail_count: 0,
            tx_aborted_count: 0,
        };
        let rail = RailDiagCounters {
            enh_ack_preempt_count: 11,
            enh_ack_late_fallback_count: 22,
            rx_watchdog_reset_count: 33,
            rx_fifo_overflow_count: 44,
            eusart_rxof_count: 55,
        };

        let mut buf = [0xAAu8; TELEMETRY_V1_LEN + 8];
        let n = encode_telemetry_v1(&rcp, &rail, &mut buf);
        assert_eq!(n, TELEMETRY_V1_LEN);
        assert_eq!(buf[0], TELEMETRY_FORMAT_V1);
        assert_eq!(buf[1], 0);
        assert_eq!(
            u16::from_le_bytes([buf[2], buf[3]]),
            TELEMETRY_V1_LEN as u16
        );
        assert_eq!(
            u64::from_le_bytes(buf[4..12].try_into().unwrap()),
            rcp.rx_frames
        );
        assert_eq!(
            u32::from_le_bytes(buf[92..96].try_into().unwrap()),
            rail.eusart_rxof_count
        );
        // Trailing bytes untouched.
        assert_eq!(&buf[TELEMETRY_V1_LEN..], &[0xAAu8; 8]);

        let (dec_rcp, dec_rail) = decode_telemetry_v1(&buf[..n]).unwrap();
        assert_eq!(dec_rcp, rcp);
        assert_eq!(dec_rail, rail);
    }

    #[test]
    fn encode_v1_rejects_short_buffer() {
        let rcp = RcpTelemetry::default();
        let rail = RailDiagCounters::default();
        let mut short = [0u8; TELEMETRY_V1_LEN - 1];
        assert_eq!(encode_telemetry_v1(&rcp, &rail, &mut short), 0);
    }

    #[test]
    fn decode_v1_rejects_bad_version_or_truncation() {
        let rcp = RcpTelemetry::default();
        let rail = RailDiagCounters::default();
        let mut buf = [0u8; TELEMETRY_V1_LEN];
        assert_eq!(encode_telemetry_v1(&rcp, &rail, &mut buf), TELEMETRY_V1_LEN);

        // Truncated slice.
        assert!(decode_telemetry_v1(&buf[..TELEMETRY_V1_LEN - 1]).is_none());

        // Wrong version.
        let mut bad_ver = buf;
        bad_ver[0] = 2;
        assert!(decode_telemetry_v1(&bad_ver).is_none());

        // Declared length exceeds buffer.
        let mut bad_len = buf;
        bad_len[2..4].copy_from_slice(&((TELEMETRY_V1_LEN + 4) as u16).to_le_bytes());
        assert!(decode_telemetry_v1(&bad_len).is_none());
    }

    #[test]
    fn encode_decode_v2_round_trip_and_layout() {
        assert_eq!(TELEMETRY_V2_LEN, 116);
        let rcp = RcpTelemetry {
            rx_frames: 10,
            tx_frames: 20,
            imm_acks_sent: 30,
            enh_acks_sent: 40,
            acks_dropped: 5,
            csl_deferrals: 6,
            soft_resets: 2,
            fcs_drops: 77,
            pan_filter_drops: 88,
            cca_fail_count: 99,
            tx_aborted_count: 111,
        };
        let rail = RailDiagCounters {
            enh_ack_preempt_count: 1,
            enh_ack_late_fallback_count: 2,
            rx_watchdog_reset_count: 3,
            rx_fifo_overflow_count: 4,
            eusart_rxof_count: 5,
        };
        let ch_state = [25, 25, 15, 0b0111];

        let mut buf = [0x55u8; TELEMETRY_V2_LEN + 4];
        let n = encode_telemetry_v2(&rcp, &rail, ch_state, &mut buf);
        assert_eq!(n, TELEMETRY_V2_LEN);
        assert_eq!(buf[0], TELEMETRY_FORMAT_V2);
        assert_eq!(buf[1], 0);
        assert_eq!(
            u16::from_le_bytes([buf[2], buf[3]]),
            TELEMETRY_V2_LEN as u16
        );
        assert_eq!(
            u64::from_le_bytes(buf[76..84].try_into().unwrap()),
            rcp.cca_fail_count
        );
        assert_eq!(
            u64::from_le_bytes(buf[84..92].try_into().unwrap()),
            rcp.tx_aborted_count
        );
        assert_eq!(&buf[112..116], &ch_state);
        assert_eq!(&buf[TELEMETRY_V2_LEN..], &[0x55u8; 4]);

        let (dec_rcp, dec_rail, dec_ch) = decode_telemetry_v2(&buf[..n]).unwrap();
        assert_eq!(dec_rcp, rcp);
        assert_eq!(dec_rail, rail);
        assert_eq!(dec_ch, ch_state);

        // Short buffer / wrong version / truncated / length mismatch.
        let mut short = [0u8; TELEMETRY_V2_LEN - 1];
        assert_eq!(encode_telemetry_v2(&rcp, &rail, ch_state, &mut short), 0);
        assert!(decode_telemetry_v2(&buf[..TELEMETRY_V2_LEN - 1]).is_none());
        let mut bad_ver = buf;
        bad_ver[0] = TELEMETRY_FORMAT_V1;
        assert!(decode_telemetry_v2(&bad_ver[..n]).is_none());
        let mut bad_len = buf;
        bad_len[2..4].copy_from_slice(&((TELEMETRY_V2_LEN + 4) as u16).to_le_bytes());
        assert!(decode_telemetry_v2(&bad_len[..n]).is_none());
    }
}
