// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust `#![no_std]` Multi-PAN IEEE 802.15.4 Radio Co-Processor (`multipan-rcp`).
//!
//! Provides:
//! - [`hal::RadioHal`]: Deterministic microsecond radio timing & TX abstraction
//!   (`A_TURNAROUND_TIME_US = 192`, `MAX_ACK_GEN_BUDGET_US = 152`)
//! - [`src_match::SourceMatchTable`]: Zero-allocation O(1) SRAM open-addressing hash table
//!   keyed by `(Iid, pan_id, MatchAddr)` with stack-isolated `clear_iid`
//! - [`arbiter::TxArbiter`]: Cross-stack TX arbiter with Thread CSL window protection,
//!   frame-boundary scheduling, anti-starvation, and local-deferral vs CCA-failure separation
//! - [`rcp::MultipanRcp`]: Promiscuous same-channel RX with `BCMATCH` pre-EOF Imm-Ack /
//!   encrypted Thread 2015 Enh-Ack generation and Multi-IID Spinel command handling
//! - [`link_metrics::LinkMetricsTable`]: Thread 1.2+ Link Metrics Enh-Ack Probing table and
//!   Vendor Header IE encoder (`SPINEL_PROP_RCP_ENH_ACK_PROBING`)
//! - [`telemetry`]: Compact, versioned binary telemetry encoder/decoder for live Multi-PAN
//!   diagnostics over Spinel (`SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY`)
//! - `hal_conformance` (enabled with `feature = "conformance"` or `cfg(test)`): Reusable
//!   `#![no_std]` [`hal::RadioHal`] contract conformance test suite

#![cfg_attr(not(any(feature = "std", test)), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod arbiter;
pub mod hal;
#[cfg(any(test, feature = "conformance"))]
pub mod hal_conformance;
pub mod link_metrics;
pub mod rcp;
pub mod src_match;
pub mod telemetry;

pub use arbiter::{
    ArbiterDecision, ArbiterError, CcaFailureOutcome, TxArbiter, TxPriority, TxRequest,
    A_UNIT_BACKOFF_PERIOD_US, DEFAULT_MAX_CONSECUTIVE_CSL_DEFERRALS,
    DEFAULT_MAX_CONSECUTIVE_THREAD_TX, DEFAULT_MAX_CSMA_RETRIES, DEFAULT_QUEUE_CAP,
};
pub use hal::{CsmaParams, HalError, RadioHal, A_TURNAROUND_TIME_US, MAX_ACK_GEN_BUDGET_US};
pub use link_metrics::{
    encode_enh_ack_probing_ie, encode_enh_ack_probing_ie_content, scale_link_margin, scale_rssi,
    EnhAckProbingConfig, LinkMetricsError, LinkMetricsFlags, LinkMetricsSample, LinkMetricsTable,
    DEFAULT_LINK_METRICS_CAPACITY, DEFAULT_NOISE_FLOOR_DBM, IE_ID_VENDOR_SPECIFIC,
    MAX_ENH_ACK_PROBING_IE_CONTENT_LEN, MAX_ENH_ACK_PROBING_IE_LEN,
    SPINEL_ENH_ACK_PROBING_PAYLOAD_LEN, SPINEL_PROP_RCP_ENH_ACK_PROBING,
    SPINEL_THREAD_LINK_METRIC_LINK_MARGIN, SPINEL_THREAD_LINK_METRIC_LQI,
    SPINEL_THREAD_LINK_METRIC_PDU_COUNT, SPINEL_THREAD_LINK_METRIC_RSSI,
    THREAD_IE_SUBTYPE_LINK_METRICS, THREAD_VENDOR_OUI,
};
pub use rcp::{
    encode_reset_status_frame, next_mac_key_id, prev_mac_key_id, resolve_tx_delay_time_us,
    MicroHopState, MultipanRcp, PanConfig, PendingAckPlan, PendingEnergySample, PollTxSplitOutcome,
    PreparedStreamRawTx, RcpTelemetry, RxOutcome, SpinelDispatchOutcome, SpinelPacket,
    TxPollOutcome, CSL_DEFAULT_SAMPLE_WINDOW_US, DEFAULT_ACK_TIMEOUT_US, MAX_ACK_LEN,
    MAX_SPINEL_PACKET_LEN, MICRO_HOP_COOLDOWN_US, MICRO_HOP_DWELL_US, MICRO_HOP_LISTEN_US,
    MICRO_HOP_MAX_TOTAL_US, NCP_VERSION_STRING, PHY_CHANNELS_24GHZ, RCP_API_VERSION,
    RCP_MIN_HOST_API_VERSION, RCP_RADIO_CAPS, SPINEL_CAP_802_15_4_2450MHZ_OQPSK,
    SPINEL_CAP_CONFIG_RADIO, SPINEL_CAP_MAC_RAW, SPINEL_CAP_RCP_API_VERSION,
    SPINEL_CAP_RCP_MIN_HOST_API_VERSION, SPINEL_INTERFACE_TYPE_802_15_4,
    SPINEL_PROP_PHY_CHAN_MAX_POWER, SPINEL_RCP_API_VERSION, SPINEL_RESET_STACK,
    SPINEL_STATUS_CCA_FAILURE, SPINEL_STATUS_DROPPED, SPINEL_STATUS_FAILURE,
    SPINEL_STATUS_INVALID_ARGUMENT, SPINEL_STATUS_INVALID_STATE, SPINEL_STATUS_NOMEM,
    SPINEL_STATUS_NO_ACK, SPINEL_STATUS_OK, SPINEL_STATUS_PROP_NOT_FOUND,
    SPINEL_STATUS_RESET_SOFTWARE, SPINEL_STATUS_UNIMPLEMENTED,
};
pub use src_match::{MatchAddr, MatchKey, SourceMatchTable, SrcMatchError, MAX_SRC_MATCH_PER_IID};
pub use telemetry::{
    decode_telemetry_v1, decode_telemetry_v2, encode_telemetry_v1, encode_telemetry_v2,
    RailDiagCounters, SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL,
    SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY, SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY_V2,
    TELEMETRY_FORMAT_V1, TELEMETRY_FORMAT_V2, TELEMETRY_V1_HEADER_LEN, TELEMETRY_V1_LEN,
    TELEMETRY_V2_LEN,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ieee802154_core::aes_ccm::{build_nonce, ccm_star_decrypt, SecurityLevel};
    use ieee802154_core::frame::{
        build_frame, parse_frame, Addr, AddrMode, AuxSecurityHeader, CslIe, FrameBuilder,
        FrameControl, FrameType, FrameVersion, KeyIdentifier,
    };
    use ieee802154_core::spinel::{
        decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader,
        SpinelProp,
    };

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedTx {
        tx_time_us: Option<u64>,
        frame: Vec<u8>,
    }

    struct MockRadioHal {
        now_us: u64,
        channel: u8,
        tx_power_dbm: i8,
        cca_is_clear: bool,
        force_tx_err: Option<HalError>,
        tx_log: Vec<RecordedTx>,
    }

    impl MockRadioHal {
        fn new(now_us: u64) -> Self {
            Self {
                now_us,
                channel: 15,
                tx_power_dbm: 0,
                cca_is_clear: true,
                force_tx_err: None,
                tx_log: Vec::new(),
            }
        }
    }

    impl RadioHal for MockRadioHal {
        fn now_us(&self) -> u64 {
            self.now_us
        }

        fn set_channel(&mut self, channel: u8) {
            self.channel = channel;
        }

        fn set_tx_power(&mut self, dbm: i8) {
            self.tx_power_dbm = dbm;
        }

        fn cca_clear(&mut self) -> bool {
            self.cca_is_clear
        }

        fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
            if let Some(err) = self.force_tx_err {
                return Err(err);
            }
            if frame.len() > ieee802154_core::frame::MAX_PSDU_LEN {
                return Err(HalError::FrameTooLong);
            }
            self.tx_log.push(RecordedTx {
                tx_time_us: None,
                frame: frame.to_vec(),
            });
            Ok(())
        }

        fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
            if let Some(err) = self.force_tx_err {
                return Err(err);
            }
            if frame.len() > ieee802154_core::frame::MAX_PSDU_LEN {
                return Err(HalError::FrameTooLong);
            }
            if tx_time_us < self.now_us {
                return Err(HalError::TxDeadlineMissed);
            }
            self.tx_log.push(RecordedTx {
                tx_time_us: Some(tx_time_us),
                frame: frame.to_vec(),
            });
            Ok(())
        }
    }

    fn spinel_cmd(
        iid: Iid,
        tid: u8,
        cmd: SpinelCmd,
        prop: Option<SpinelProp>,
        payload: &[u8],
    ) -> Vec<u8> {
        let f = SpinelFrame {
            header: SpinelHeader::new(iid, tid),
            cmd,
            prop,
            payload,
        };
        let mut buf = [0u8; 256];
        let n = encode_spinel_frame(&f, &mut buf).unwrap();
        buf[..n].to_vec()
    }

    #[test]
    fn src_match_o1_220_entries_tombstone_reuse_and_iid_isolation() {
        let mut tbl: SourceMatchTable<256> = SourceMatchTable::new();
        assert!(tbl.is_empty());
        assert_eq!(tbl.max_probe_len(), 0);

        // Insert 120 Thread entries (60 short + 60 ext) and 100 Zigbee entries (50 short + 50 ext).
        for i in 0..60u16 {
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
        }
        // At 120/256 (~47% load), verify O(1) low worst-case probe length.
        assert!(tbl.max_probe_len() > 0 && tbl.max_probe_len() < 16);

        for i in 0..50u16 {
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

        // Duplicate insert is idempotent.
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x1000)),
            Ok(false)
        );
        assert_eq!(tbl.len(), 220);
        assert_eq!(tbl.count_iid(Iid::Thread), 120);
        assert_eq!(tbl.count_iid(Iid::Zigbee), 100);
        assert!(tbl.max_probe_len() > 0 && tbl.max_probe_len() <= tbl.capacity());

        // Verify all 220 entries are found and cross-IID lookups return false.
        for i in 0..60u16 {
            assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x1000 + i)));
            assert!(!tbl.contains(Iid::Zigbee, 0xB18F, MatchAddr::Short(0x1000 + i)));
            assert!(tbl.contains(
                Iid::Thread,
                0xB18F,
                MatchAddr::Ext(0x0011_2233_4455_0000 + i as u64)
            ));
        }

        // Remove 20 Zigbee entries and re-insert 20 new ones to exercise tombstone reuse.
        for i in 0..20u16 {
            assert!(tbl.remove(Iid::Zigbee, 0x1234, MatchAddr::Short(0x2000 + i)));
        }
        assert_eq!(tbl.count_iid(Iid::Zigbee), 80);
        for i in 0..20u16 {
            assert_eq!(
                tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0x3000 + i)),
                Ok(true)
            );
        }
        assert_eq!(tbl.count_iid(Iid::Zigbee), 100);
        assert_eq!(tbl.len(), 220);

        // Stack-isolated clear_iid(Zigbee) leaves all 120 Thread entries intact.
        tbl.clear_iid(Iid::Zigbee);
        assert_eq!(tbl.count_iid(Iid::Zigbee), 0);
        assert_eq!(tbl.count_iid(Iid::Thread), 120);
        assert_eq!(tbl.len(), 120);
        for i in 0..60u16 {
            assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x1000 + i)));
        }
    }

    #[test]
    fn bcmatch_and_exact_192us_turnaround_for_zigbee_imm_ack() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Configure Zigbee PAN 0x1234, coordinator short addr 0x0000, src match enabled.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0x1234u16.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &0x0000u16.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchEnabled),
            &[1],
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            4,
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &0xABCDu16.to_le_bytes(),
        ))
        .unwrap();

        // Build a Zigbee 2006 Data frame from child 0xABCD -> 0x0000 requesting ACK.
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
            seq_num: Some(0x55),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0xABCD),
            aux_security: None,
            header_ies: &[],
            payload: b"zigbee-data-poll",
        };
        let mut raw = [0u8; 64];
        let len = build_frame(&fb, &mut raw).unwrap();

        // BCMATCH fires after only the first 9 header bytes arrive (before payload & FCS).
        let plan = rcp.on_header_prefix(&raw[..9], 50_000, Some(len)).unwrap();
        assert_eq!(plan.iid, Iid::Zigbee);
        assert_eq!(plan.seq_num, Some(0x55));
        assert!(plan.frame_pending);
        assert!(!plan.is_enh_ack);
        assert_eq!(plan.ack_len, 5);

        // EOF arrives at rx_end_us = 50_864 -> ACK MUST be scheduled at 50_864 + 192 = 51_056.
        let outcome = rcp.on_frame_received(&raw[..len], 50_864);
        match outcome {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ack_tx_time_us,
                count,
                ..
            } => {
                assert_eq!(iid, Iid::Zigbee);
                assert!(ack_sent);
                assert!(!ack_was_enh);
                assert_eq!(ack_tx_time_us, Some(50_864 + A_TURNAROUND_TIME_US));
                assert_eq!(count, 1);

                let spinel_rx = outcome.iter_packets().next().unwrap();
                let sp = decode_spinel_frame(spinel_rx.as_bytes()).unwrap();
                assert_eq!(sp.header.iid, Iid::Zigbee);
                assert_eq!(sp.cmd, SpinelCmd::PropValueIs);
                assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
                assert_eq!(sp.payload, &raw[..len]);
            }
            other => panic!("unexpected RxOutcome: {:?}", other),
        }

        // Verify mock HAL recorded exact rx_end_us + 192 scheduling and valid Imm-Ack with FPB=1.
        assert_eq!(rcp.hal().tx_log.len(), 1);
        assert_eq!(
            rcp.hal().tx_log[0].tx_time_us,
            Some(50_864 + A_TURNAROUND_TIME_US)
        );
        let parsed_ack = parse_frame(&rcp.hal().tx_log[0].frame).unwrap();
        assert_eq!(parsed_ack.prefix.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed_ack.prefix.seq_num, Some(0x55));
        assert!(parsed_ack.prefix.fcf.frame_pending);
        assert_eq!(rcp.telemetry().imm_acks_sent, 1);
        assert_eq!(rcp.telemetry().rx_frames, 1);
    }

    #[test]
    fn bcmatch_encrypted_thread_2015_enh_ack_with_csl_ie_and_ccm_verification() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
        let key: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let child_ext: u64 = 0x1122_3344_5566_7788;

        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
            pan.src_match_enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 2;
            pan.frame_counter = 0x0000_0100;
            pan.csl_period = 3125; // 500 ms in 160 us units
            pan.csl_phase_ref_us = 200_000;
        }
        rcp.src_match_mut()
            .insert(Iid::Thread, 0xB18F, MatchAddr::Ext(child_ext))
            .unwrap();

        // Build an incoming secured IEEE 802.15.4-2015 Thread Data frame from child_ext -> coord_ext.
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x7B),
            dst_pan_id: None, // 2015 Ext+Ext with compression=true omits PAN IDs
            dst_addr: Addr::Extended(coord_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(2),
                frame_counter: Some(42),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"thread-mle-child-update",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();

        // BCMATCH fires mid-frame (first 19 bytes = FCF(2)+Seq(1)+DstExt(8)+SrcExt(8)).
        // With phr_psdu_len = Some(len), expected_rx_end_us = rx_start_us + 192 + len * 32,
        // and ack_mhr_tx_us = expected_rx_end_us + 192 + 192.
        let rx_start_us = 104_000;
        let rx_end_us = rx_start_us + 192 + (len as u64) * 32;
        let ack_mhr_tx_us = rx_end_us + 192 + 192;
        let expected_csl_phase = ((200_000 - ack_mhr_tx_us) / 160) as u16;

        let plan = rcp
            .on_header_prefix(&raw[..19], rx_start_us, Some(len))
            .unwrap();
        assert_eq!(plan.iid, Iid::Thread);
        assert!(plan.is_enh_ack);
        assert!(plan.frame_pending);
        assert_eq!(plan.used_fc, Some(0x0000_0100));
        // Frame counter must NOT be incremented yet during BCMATCH!
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            0x0000_0100
        );

        let outcome = rcp.on_frame_received(&raw[..len], rx_end_us);
        match outcome {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ack_tx_time_us,
                count,
                ..
            } => {
                assert_eq!(iid, Iid::Thread);
                assert!(ack_sent);
                assert!(ack_was_enh);
                assert_eq!(ack_tx_time_us, Some(rx_end_us + 192));
                assert_eq!(count, 1);
            }
            other => panic!("unexpected outcome: {:?}", other),
        }
        // Frame counter is committed ONLY after FCS passes & ACK TX succeeds.
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            0x0000_0101
        );

        // Parse & cryptographically verify the transmitted Enh-Ack frame!
        assert_eq!(rcp.hal().tx_log.len(), 1);
        let enh_bytes = &rcp.hal().tx_log[0].frame;
        assert_eq!(rcp.hal().tx_log[0].tx_time_us, Some(rx_end_us + 192));

        let parsed = parse_frame(enh_bytes).unwrap();
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
        assert!(parsed.prefix.fcf.security_enabled);
        assert!(parsed.prefix.fcf.frame_pending);
        assert!(parsed.prefix.fcf.ie_present);
        assert_eq!(parsed.prefix.seq_num, Some(0x7B));
        // Incoming 2015 Ext+Ext frame omitted PAN IDs (`dst_pan_id=None, src_pan_id=None`),
        // so Enh-Ack mirrors PAN ID absence per OpenThread `mac_frame.cpp:1028-1035`.
        assert_eq!(parsed.prefix.dst_pan_id, None);
        assert_eq!(parsed.prefix.dst_addr, Addr::Extended(child_ext));
        assert_eq!(
            parsed.csl_ie,
            Some(CslIe {
                csl_phase: expected_csl_phase,
                csl_period: 3125,
            })
        );
        let aux = parsed.aux_security.unwrap();
        assert_eq!(aux.sec_level, SecurityLevel::EncMic32);
        assert_eq!(aux.key_id, KeyIdentifier::KeyIndex(2));
        assert_eq!(aux.frame_counter, Some(0x0000_0100));
        assert_eq!(parsed.mic.len(), 4);

        // Verify AES-128-CCM* MIC using parsed MHR as AAD.
        let nonce = build_nonce(coord_ext, 0x0000_0100, SecurityLevel::EncMic32);
        let mut empty_payload = [];
        ccm_star_decrypt(
            &key,
            &nonce,
            &enh_bytes[..parsed.mhr_len],
            &mut empty_payload,
            parsed.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();
        assert_eq!(rcp.telemetry().enh_acks_sent, 1);

        // Also verify bad FCS after BCMATCH suppresses ACK transmission AND does not burn FC!
        let _ = rcp.on_header_prefix(&raw[..19], rx_start_us + 10_000, Some(len));
        let mut bad_frame = raw;
        bad_frame[len - 1] ^= 0xFF;
        assert_eq!(
            rcp.on_frame_received(&bad_frame[..len], rx_end_us + 10_000),
            RxOutcome::DroppedFcs
        );
        assert_eq!(rcp.hal().tx_log.len(), 1); // No second ACK sent!
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            0x0000_0101
        );
        assert_eq!(rcp.telemetry().fcs_drops, 1);
    }

    #[test]
    fn arbiter_csl_window_defers_zigbee_without_burning_retries_and_enforces_anti_starvation() {
        let mut arb: TxArbiter = TxArbiter::new();

        // Reserve Thread CSL window [20_000, 24_000).
        arb.reserve_csl_window(20_000, 24_000).unwrap();

        // Queue a 100-byte Zigbee frame -> airtime = 100 * 32 + 1000 = 4200 us.
        let zb_req =
            TxRequest::new(Iid::Zigbee, TxPriority::Normal, &[0xAA; 100], None, 1).unwrap();
        arb.enqueue(zb_req).unwrap();

        // At t = 17_000, tx_end = 21_200 > 20_000 -> MUST defer locally without burning retries!
        for t in [17_000u64, 18_500, 21_000, 23_999] {
            assert_eq!(
                arb.poll_next(t),
                ArbiterDecision::DeferredLocal {
                    iid: Iid::Zigbee,
                    retry_after_us: 24_000,
                }
            );
            assert_eq!(arb.peek_zigbee().unwrap().csma_retries, 0);
        }

        // At t = 24_000, CSL window has expired -> Zigbee transmits with csma_retries == 0.
        match arb.poll_next(24_000) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.iid, Iid::Zigbee);
                assert_eq!(req.csma_retries, 0);

                // Simulate a real hardware CCA failure -> DOES increment csma_retries.
                assert_eq!(
                    arb.on_cca_failure(req),
                    CcaFailureOutcome::RetryQueued { retries: 1 }
                );
            }
            other => panic!("expected Transmit, got {:?}", other),
        }
        assert_eq!(arb.peek_zigbee().unwrap().csma_retries, 1);

        // Drain the re-queued Zigbee frame and test frame-boundary protection + anti-starvation.
        let _ = arb.poll_next(25_000);
        arb.mark_tx_started(Iid::Zigbee, 30_000);

        // Enqueue 6 Thread frames + 2 Zigbee frames while radio is busy.
        for i in 0..6u8 {
            arb.enqueue(
                TxRequest::new(Iid::Thread, TxPriority::Normal, &[0x11; 20], None, i).unwrap(),
            )
            .unwrap();
        }
        for i in 0..2u8 {
            arb.enqueue(
                TxRequest::new(Iid::Zigbee, TxPriority::Normal, &[0x22; 20], None, i).unwrap(),
            )
            .unwrap();
        }

        // Frame-boundary check: radio busy at 29_999 -> Busy (no preemption).
        assert_eq!(arb.poll_next(29_999), ArbiterDecision::Busy);

        // After 30_000, anti-starvation cap = 1: T, Z, T, Z, T, T, T, T.
        let mut order = Vec::new();
        let mut t = 30_000;
        while let ArbiterDecision::Transmit(req) = arb.poll_next(t) {
            order.push(req.iid);
            t += 5_000;
        }
        assert_eq!(
            order,
            vec![
                Iid::Thread,
                Iid::Zigbee,
                Iid::Thread,
                Iid::Zigbee,
                Iid::Thread,
                Iid::Thread,
                Iid::Thread,
                Iid::Thread,
            ]
        );
    }

    #[test]
    fn zigbee_soft_reset_via_both_commands_leaves_thread_completely_untouched() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(1_000));

        // Configure both Thread and Zigbee PANs, source-match entries, frame counters, and TX queues.
        for (iid, pan_id, saddr) in [
            (Iid::Thread, 0xB18Fu16, 0x0400u16),
            (Iid::Zigbee, 0x1234, 0x0000),
        ] {
            rcp.handle_spinel_frame(&spinel_cmd(
                iid,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154PanId),
                &pan_id.to_le_bytes(),
            ))
            .unwrap();
            rcp.handle_spinel_frame(&spinel_cmd(
                iid,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Saddr),
                &saddr.to_le_bytes(),
            ))
            .unwrap();
            rcp.handle_spinel_frame(&spinel_cmd(
                iid,
                3,
                SpinelCmd::PropValueInsert,
                Some(SpinelProp::MacSrcMatchShortEntries),
                &0x5555u16.to_le_bytes(),
            ))
            .unwrap();
            rcp.handle_spinel_frame(&spinel_cmd(
                iid,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &[0x01, 0x02, 0x03, 0x04, 0x05],
            ))
            .unwrap();
        }
        rcp.pan_config_mut(Iid::Thread).unwrap().frame_counter = 777;
        rcp.pan_config_mut(Iid::Thread).unwrap().security_key = Some([0x11; 16]);
        rcp.pan_config_mut(Iid::Zigbee).unwrap().frame_counter = 999;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().security_key = Some([0x22; 16]);

        // 1. Soft-reset Zigbee via SpinelCmd::Reset (even bare Reset without RESET_STACK
        //    must NEVER reset sibling Thread!).
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(Iid::Zigbee, 5, SpinelCmd::Reset, None, &[]))
            .unwrap()
            .unwrap();
        let decoded = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(decoded.header.iid, Iid::Zigbee);
        assert_eq!(decoded.prop, Some(SpinelProp::LastStatus));
        assert_eq!(decoded.payload, &[SPINEL_STATUS_RESET_SOFTWARE]);

        // Zigbee queues/src_match/PanConfig reset to clean defaults;
        // Thread state completely untouched!
        assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 0);
        assert_eq!(rcp.src_match().count_iid(Iid::Zigbee), 0);
        assert_eq!(*rcp.pan_config(Iid::Zigbee).unwrap(), PanConfig::default());

        assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 1);
        assert_eq!(rcp.src_match().count_iid(Iid::Thread), 1);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().pan_id, 0xB18F);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().short_addr, 0x0400);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 777);
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().security_key,
            Some([0x11; 16])
        );
        assert_eq!(rcp.telemetry().soft_resets, 1);

        // 2. Cross-IID SoftResetIid from Zigbee targeting Thread MUST be rejected!
        let cross_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                6,
                SpinelCmd::SoftResetIid,
                None,
                &[Iid::Thread as u8],
            ))
            .unwrap()
            .unwrap();
        let decoded_cross = decode_spinel_frame(cross_resp.as_bytes()).unwrap();
        assert_eq!(decoded_cross.payload, &[SPINEL_STATUS_INVALID_ARGUMENT]);
        assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 1);
        assert_eq!(rcp.src_match().count_iid(Iid::Thread), 1);
        assert_eq!(rcp.telemetry().soft_resets, 1);

        // 3. Re-populate Zigbee, then soft-reset Zigbee via its own IID SoftResetIid.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            6,
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &0x1234_5678_9ABC_DEF0u64.to_be_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &[0xAA, 0xBB, 0xCC, 0xDD],
        ))
        .unwrap();
        assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 1);
        assert_eq!(rcp.src_match().count_iid(Iid::Zigbee), 1);

        let resp2 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                8,
                SpinelCmd::SoftResetIid,
                None,
                &[Iid::Zigbee as u8],
            ))
            .unwrap()
            .unwrap();
        let decoded2 = decode_spinel_frame(resp2.as_bytes()).unwrap();
        assert_eq!(decoded2.header.iid, Iid::Zigbee);
        assert_eq!(decoded2.payload, &[SPINEL_STATUS_RESET_SOFTWARE]);

        assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 0);
        assert_eq!(rcp.src_match().count_iid(Iid::Zigbee), 0);
        assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 1);
        assert_eq!(rcp.src_match().count_iid(Iid::Thread), 1);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 777);
        assert_eq!(rcp.telemetry().soft_resets, 2);
    }

    #[test]
    fn spinel_properties_and_poll_tx_integration() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(5_000));

        // ProtocolVersion & Caps
        let pv = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::ProtocolVersion),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(decode_spinel_frame(pv.as_bytes()).unwrap().payload, &[4, 3]);

        let caps = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                2,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::Caps),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert!(!decode_spinel_frame(caps.as_bytes())
            .unwrap()
            .payload
            .is_empty());

        // PhyChan, PhyTxPower, MaxChildren, Mac154Laddr
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyChan),
            &[20],
        ))
        .unwrap();
        assert_eq!(rcp.channel(), 20);
        assert_eq!(rcp.hal().channel, 20);

        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyTxPower),
            &[(-4i8) as u8],
        ))
        .unwrap();
        assert_eq!(rcp.tx_power_dbm(), -4);
        assert_eq!(rcp.hal().tx_power_dbm, -4);

        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MaxChildren),
            &[64],
        ))
        .unwrap();
        let mc = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                6,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MaxChildren),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(decode_spinel_frame(mc.as_bytes()).unwrap().payload, &[64]);

        // Enqueue Zigbee frame via Spinel StreamRaw, reserve CSL window, verify poll_tx defers.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &[0xDE; 40],
        ))
        .unwrap();
        rcp.arbiter_mut().reserve_csl_window(6_000, 9_000).unwrap();

        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 9_000,
            }
        );
        assert_eq!(rcp.telemetry().csl_deferrals, 1);

        // Advance time past CSL window -> transmits cleanly.
        rcp.hal_mut().now_us = 9_500;
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 7,
            }
        );
        assert_eq!(rcp.telemetry().tx_frames, 1);
        assert_eq!(rcp.hal().tx_log.len(), 1);

        // Foreign PAN frame is rejected by PAN filter.
        let foreign_fb = FrameBuilder {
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
            seq_num: Some(1),
            dst_pan_id: Some(0x9999),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: None,
            header_ies: &[],
            payload: b"foreign",
        };
        let mut fbuf = [0u8; 64];
        let flen = build_frame(&foreign_fb, &mut fbuf).unwrap();
        assert_eq!(
            rcp.on_frame_received(&fbuf[..flen], 12_000),
            RxOutcome::DroppedPanFilter
        );
        assert_eq!(rcp.telemetry().pan_filter_drops, 1);
    }

    #[test]
    fn src_match_knuth_backward_shift_1000_churn_cycles_preserves_o1() {
        let mut tbl: SourceMatchTable<256> = SourceMatchTable::new();

        // Insert 1 resident Thread entry.
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x0401)),
            Ok(true)
        );

        // Run 1,000 Zigbee insert/remove churn cycles (would fill a tombstone table!).
        for i in 0..1_000u16 {
            let addr = MatchAddr::Short(0x4000u16.wrapping_add(i));
            assert_eq!(tbl.insert(Iid::Zigbee, 0x1234, addr), Ok(true));
            assert!(tbl.contains(Iid::Zigbee, 0x1234, addr));
            assert!(tbl.remove(Iid::Zigbee, 0x1234, addr));
            assert!(!tbl.contains(Iid::Zigbee, 0x1234, addr));
        }

        // Zero tombstones left behind: resident Thread entry is still O(1) with max_probe_len <= 8.
        assert_eq!(tbl.len(), 1);
        assert_eq!(tbl.count_iid(Iid::Thread), 1);
        assert_eq!(tbl.count_iid(Iid::Zigbee), 0);
        assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x0401)));
        assert!(tbl.max_probe_len() <= 8);

        // Verify clear_iid_short vs clear_iid_ext independence.
        tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0x1111))
            .unwrap();
        tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Ext(0x2222_3333_4444_5555))
            .unwrap();
        tbl.clear_iid_short(Iid::Zigbee);
        assert!(!tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(0x1111)));
        assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Ext(0x2222_3333_4444_5555)));
        tbl.clear_iid_ext(Iid::Zigbee);
        assert_eq!(tbl.count_iid(Iid::Zigbee), 0);
        assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x0401)));
    }

    #[test]
    fn enh_ack_refuses_unsecured_downgrade_and_u32_max_fc_and_rx_abort() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let child_ext: u64 = 0x1122_3344_5566_7788;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
            pan.security_key = None; // No key provisioned!
        }

        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x33),
            dst_pan_id: None,
            dst_addr: Addr::Extended(coord_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(1),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"secured-data",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();

        // Missing key: must NOT silently downgrade to an unsecured Enh-Ack!
        assert!(rcp
            .on_header_prefix(&raw[..19], 10_000, Some(len))
            .is_none());
        let outcome = rcp.on_frame_received(&raw[..len], 12_000);
        match outcome {
            RxOutcome::Received { ack_sent, .. } => assert!(!ack_sent),
            other => panic!("expected Received, got {:?}", other),
        }
        assert!(rcp.hal().tx_log.is_empty());

        // Provision key with frame_counter = u32::MAX -> must refuse to wrap FC.
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.security_key = Some([0x77; 16]);
            pan.frame_counter = u32::MAX;
        }
        assert!(rcp
            .on_header_prefix(&raw[..19], 20_000, Some(len))
            .is_none());

        // Provision valid FC and test on_rx_abort cancels PendingAckPlan without incrementing FC.
        rcp.pan_config_mut(Iid::Thread).unwrap().frame_counter = 50;
        assert!(rcp
            .on_header_prefix(&raw[..19], 30_000, Some(len))
            .is_some());
        rcp.on_rx_abort();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 50);
    }

    #[test]
    fn broadcast_pan_ffff_fans_out_to_both_enabled_iids() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(1_000));
        rcp.pan_config_mut(Iid::Thread).unwrap().pan_id = 0xB18F;
        rcp.pan_config_mut(Iid::Thread).unwrap().enabled = true;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().pan_id = 0x1234;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().enabled = true;

        // Zigbee Beacon Request: dst_pan = 0xFFFF, dst_addr = 0xFFFF.
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::None,
            },
            seq_num: Some(0x01),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[0x07], // Beacon Request command ID
        };
        let mut raw = [0u8; 32];
        let len = build_frame(&fb, &mut raw).unwrap();

        let outcome = rcp.on_frame_received(&raw[..len], 5_000);
        match outcome {
            RxOutcome::Received {
                count, ack_sent, ..
            } => {
                assert_eq!(count, 2);
                assert!(!ack_sent);
                let iids: Vec<Iid> = outcome
                    .iter_packets()
                    .map(|p| decode_spinel_frame(p.as_bytes()).unwrap().header.iid)
                    .collect();
                assert_eq!(iids, vec![Iid::Thread, Iid::Zigbee]);
            }
            other => panic!("expected Received with fan-out, got {:?}", other),
        }
    }

    #[test]
    fn ack_tx_tracking_incoming_ack_and_hal_busy_requeue() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        rcp.pan_config_mut(Iid::Zigbee).unwrap().pan_id = 0x1234;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().short_addr = 0x0000;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().enabled = true;

        // Enqueue a Zigbee TX frame and simulate HalError::RadioBusy -> must re-queue!
        let tx_frame = [
            0x61, 0x88, 0x10, 0x34, 0x12, 0x01, 0x00, 0x00, 0x00, 0xAA, 0xBB,
        ];
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_frame,
        ))
        .unwrap();

        rcp.hal_mut().force_tx_err = Some(HalError::RadioBusy);
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::HalError {
                iid: Iid::Zigbee,
                tid: 9,
                err: HalError::RadioBusy,
            }
        );
        // Frame must still be queued at front of arbiter!
        assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 1);

        // Clear forced error -> transmits cleanly and marks arbiter busy.
        rcp.hal_mut().force_tx_err = None;
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 9,
            }
        );
        assert!(rcp.arbiter().is_busy(10_000));
        assert_eq!(rcp.arbiter().active_tx_iid_at(10_000), Some(Iid::Zigbee));

        // Incoming 2006 Imm-Ack completes active TX early!
        let imm_ack = ieee802154_core::frame::build_imm_ack(0x10, false);
        let ack_outcome = rcp.on_frame_received(&imm_ack, 10_600);
        assert!(matches!(
            ack_outcome,
            RxOutcome::Received {
                iid: Iid::Zigbee,
                ..
            }
        ));
        assert!(!rcp.arbiter().is_busy(10_600));
    }

    #[test]
    fn vendor_spinel_props_configure_security_csl_and_scheduled_tx() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(50_000));

        // 1. MacSecurityKey
        let mut key_payload = [0u8; 21];
        key_payload[0] = 3;
        key_payload[1..17].copy_from_slice(&[0xAB; 16]);
        key_payload[17..21].copy_from_slice(&0x1234u32.to_le_bytes());
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &key_payload,
        ))
        .unwrap();
        let pan = rcp.pan_config(Iid::Thread).unwrap();
        assert_eq!(pan.key_index, 3);
        assert_eq!(pan.security_key, Some([0xAB; 16]));
        assert_eq!(pan.frame_counter, 0x1234);

        // 2. MacCslConfig
        let mut csl_payload = [0u8; 10];
        csl_payload[0..2].copy_from_slice(&3125u16.to_le_bytes());
        csl_payload[2..10].copy_from_slice(&500_000u64.to_le_bytes());
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacCslConfig),
            &csl_payload,
        ))
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().csl_period, 3125);
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().csl_phase_ref_us,
            500_000
        );

        // 3. MacCslWindowReserve
        let mut win_payload = [0u8; 16];
        win_payload[0..8].copy_from_slice(&60_000u64.to_le_bytes());
        win_payload[8..16].copy_from_slice(&65_000u64.to_le_bytes());
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacCslWindowReserve),
            &win_payload,
        ))
        .unwrap();

        // 4. StreamRawScheduled (High priority Thread frame at t=61_000)
        let mut sched_payload = Vec::new();
        sched_payload.extend_from_slice(&61_000u64.to_le_bytes());
        sched_payload.push(1); // High
        sched_payload.extend_from_slice(&[0x41, 0x98, 0x01, 0xAA, 0xBB]);
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRawScheduled),
            &sched_payload,
        ))
        .unwrap();
        assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 1);
        // Before tx_time_us = 61_000, poll_tx returns ScheduledWait without popping or burning csl_deferrals.
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::ScheduledWait {
                iid: Iid::Thread,
                tx_time_us: 61_000,
            }
        );
        assert_eq!(rcp.telemetry().csl_deferrals, 0);
        assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 1);

        // Advance to exact scheduled timestamp -> CCA runs and transmit_at fires!
        rcp.hal_mut().now_us = 61_000;
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 4,
            }
        );
        assert_eq!(rcp.hal().tx_log[0].tx_time_us, Some(61_000));

        // 5. Mac154PanId change clears stale src_match entries for that IID.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0xB18Fu16.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            6,
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &0x0101u16.to_le_bytes(),
        ))
        .unwrap();
        assert_eq!(rcp.src_match().count_iid(Iid::Thread), 1);
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0xB190u16.to_le_bytes(),
        ))
        .unwrap();
        assert_eq!(rcp.src_match().count_iid(Iid::Thread), 0);
    }

    #[test]
    fn stale_active_tx_does_not_bypass_pan_filter_for_foreign_imm_ack() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        rcp.pan_config_mut(Iid::Zigbee).unwrap().pan_id = 0x1234;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().short_addr = 0x0000;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().enabled = true;

        // Start a Zigbee TX whose active window ends at t = 12_000.
        rcp.arbiter_mut().mark_tx_started(Iid::Zigbee, 12_000);
        assert_eq!(rcp.arbiter().active_tx_iid_at(11_999), Some(Iid::Zigbee));
        assert_eq!(rcp.arbiter().active_tx_iid_at(12_000), None);

        // A foreign 2006 Imm-Ack arriving after active_tx expired (t = 12_500) must be dropped!
        let foreign_ack = ieee802154_core::frame::build_imm_ack(0x42, false);
        assert_eq!(
            rcp.on_frame_received(&foreign_ack, 12_500),
            RxOutcome::DroppedPanFilter
        );
        assert_eq!(rcp.telemetry().pan_filter_drops, 1);
    }

    #[test]
    fn hal_channel_busy_counts_cca_retries_and_terminates_without_livelock() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let tx_frame = [
            0x61, 0x88, 0x11, 0x34, 0x12, 0x01, 0x00, 0x00, 0x00, 0xAA, 0xBB,
        ];
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_frame,
        ))
        .unwrap();

        rcp.hal_mut().force_tx_err = Some(HalError::ChannelBusy);
        for expected_retry in 1..=DEFAULT_MAX_CSMA_RETRIES {
            let before = rcp.hal().now_us;
            assert_eq!(
                rcp.poll_tx(),
                TxPollOutcome::CcaRetryQueued {
                    iid: Iid::Zigbee,
                    retries: expected_retry,
                }
            );
            let backoff_until = rcp.arbiter().backoff_until_us();
            let be = (3 + expected_retry - 1).min(5);
            let max_delay = ((1u64 << be) - 1) * A_UNIT_BACKOFF_PERIOD_US;
            assert!(
                backoff_until >= before && backoff_until - before <= max_delay,
                "backoff out of [0, {max_delay}] (before={before}, backoff_until={backoff_until})"
            );
            if backoff_until > before {
                // Immediately polling again MUST respect the internal CSMA-CA backoff timer
                // instead of burning retries in microseconds.
                assert_eq!(
                    rcp.poll_tx(),
                    TxPollOutcome::ScheduledWait {
                        iid: Iid::Zigbee,
                        tx_time_us: backoff_until,
                    }
                );
                rcp.hal_mut().now_us = backoff_until;
            }
        }
        // Final attempt exhausts retries instead of livelocking forever.
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Zigbee,
                tid: 3,
            }
        );
        assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 0);
    }

    #[test]
    fn zigbee_cannot_reserve_or_clear_thread_csl_windows() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Thread reserves CSL window [12_000, 15_000).
        let mut win_payload = [0u8; 16];
        win_payload[0..8].copy_from_slice(&12_000u64.to_le_bytes());
        win_payload[8..16].copy_from_slice(&15_000u64.to_le_bytes());
        let ok_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacCslWindowReserve),
                &win_payload,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(ok_resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );

        // Zigbee tries to clear Thread's CSL windows (empty payload) -> MUST be rejected!
        let clear_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacCslWindowReserve),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(clear_resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_INVALID_ARGUMENT]
        );

        // Zigbee tries to reserve a CSL window -> MUST also be rejected!
        let reserve_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacCslWindowReserve),
                &win_payload,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(reserve_resp.as_bytes())
                .unwrap()
                .payload,
            &[SPINEL_STATUS_INVALID_ARGUMENT]
        );

        // Verify Thread's CSL window is still active and defers Zigbee!
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &[0xAA; 80],
        ))
        .unwrap();
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 15_000,
            }
        );
    }

    #[test]
    fn mac_security_key_reprovisioning_preserves_monotonic_fc_and_invalidates_pending_ack() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let child_ext: u64 = 0x1122_3344_5566_7788;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
        }

        let mk_key_payload = |idx: u8, key: [u8; 16], fc: u32| -> [u8; 21] {
            let mut p = [0u8; 21];
            p[0] = idx;
            p[1..17].copy_from_slice(&key);
            p[17..21].copy_from_slice(&fc.to_le_bytes());
            p
        };

        // 1. Initial provision with key_index = 2, key = [0x11; 16], fc = 500.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &mk_key_payload(2, [0x11; 16], 500),
        ))
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 500);

        // 2. Clearing security_key via empty MacSecurityKey preserves frame_counter = 500 and key_index = 2.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &[],
        ))
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().security_key, None);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 500);

        // 3. Re-provisioning same key_index = 2 with lower fc = 100 MUST keep fc = 500!
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &mk_key_payload(2, [0x11; 16], 100),
        ))
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 500);

        // 4. Re-provisioning same key bytes with higher fc = 700 advances to 700.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &mk_key_payload(3, [0x11; 16], 700),
        ))
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 700);

        // 5. Prepare a BCMATCH pending_ack, then rotate to a genuinely new key & index with fc = 0:
        //    pending_ack MUST be invalidated so stale-key Enh-Ack is never transmitted.
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x44),
            dst_pan_id: None,
            dst_addr: Addr::Extended(coord_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(3),
                frame_counter: Some(1),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"hello",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();
        assert!(rcp
            .on_header_prefix(&raw[..19], 10_000, Some(len))
            .is_some());

        // Rotate to brand-new key_index = 4 and key = [0x22; 16] with initial_fc = 10.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &mk_key_payload(4, [0x22; 16], 10),
        ))
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 10);

        // Completing the stale key_index = 3 frame after rotating to key_index = 4 (with no
        // prev key) MUST NOT transmit the stale (3, 700) plan OR sign with the wrong key (4)!
        match rcp.on_frame_received(&raw[..len], 12_000) {
            RxOutcome::Received { ack_sent, .. } => assert!(!ack_sent),
            other => panic!("expected Received without ACK, got {other:?}"),
        }
        assert!(rcp.hal().tx_log.is_empty());

        // A frame arriving with the NEW key_index (4) builds an Enh-Ack with (4, 10).
        let mut fb_new = fb;
        fb_new.aux_security = Some(AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::KeyIndex(4),
            frame_counter: Some(2),
            asn_in_nonce: false,
        });
        let len_new = build_frame(&fb_new, &mut raw).unwrap();
        let _ = rcp.on_frame_received(&raw[..len_new], 14_000);
        let parsed_ack = parse_frame(&rcp.hal().tx_log[0].frame).unwrap();
        let aux = parsed_ack.aux_security.unwrap();
        assert_eq!(aux.key_id, KeyIdentifier::KeyIndex(4));
        assert_eq!(aux.frame_counter, Some(10));
    }

    #[test]
    fn future_scheduled_thread_high_does_not_hol_block_fitting_immediate_zigbee_or_thread_normal() {
        let mut arb: TxArbiter = TxArbiter::new();

        // Schedule a Thread High frame at ts = 50_000 us.
        arb.enqueue(
            TxRequest::new(Iid::Thread, TxPriority::High, &[0x01; 20], Some(50_000), 1).unwrap(),
        )
        .unwrap();

        // Queue an immediate Thread Normal frame (20 B, no ACK -> airtime = 192 + 640 = 832 us)
        // and an immediate Zigbee frame (20 B, no ACK -> airtime = 832 us).
        arb.enqueue(TxRequest::new(Iid::Thread, TxPriority::Normal, &[0x02; 20], None, 2).unwrap())
            .unwrap();
        arb.enqueue(TxRequest::new(Iid::Zigbee, TxPriority::Normal, &[0x03; 20], None, 3).unwrap())
            .unwrap();

        // At t = 40_000, Thread Normal fits before 50_000 (40_832 <= 50_000) -> transmits immediately!
        match arb.poll_next(40_000) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.iid, Iid::Thread);
                assert_eq!(req.tid, 2);
            }
            other => panic!("expected fitting Thread Normal Transmit, got {:?}", other),
        }

        // At t = 42_000, Zigbee fits before 50_000 (42_832 <= 50_000) -> transmits immediately!
        match arb.poll_next(42_000) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.iid, Iid::Zigbee);
                assert_eq!(req.tid, 3);
            }
            other => panic!("expected fitting Zigbee Transmit, got {:?}", other),
        }

        // Now enqueue a Thread Normal frame and a Zigbee frame that WOULD overrun ts = 50_000 at t = 49_500
        // (49_500 + 832 = 50_332 > 50_000) -> must wait for ScheduledWait { tx_time_us: 50_000 }!
        arb.enqueue(TxRequest::new(Iid::Thread, TxPriority::Normal, &[0x04; 20], None, 4).unwrap())
            .unwrap();
        arb.enqueue(TxRequest::new(Iid::Zigbee, TxPriority::Normal, &[0x05; 20], None, 5).unwrap())
            .unwrap();

        assert_eq!(
            arb.poll_next(49_500),
            ArbiterDecision::ScheduledWait {
                iid: Iid::Thread,
                tx_time_us: 50_000,
            }
        );

        // At t = 50_000, Thread High transmits first, followed by Zigbee (1:1 fairness) and Thread Normal.
        match arb.poll_next(50_000) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.iid, Iid::Thread);
                assert_eq!(req.tid, 1);
            }
            other => panic!("expected Thread High Transmit at 50_000, got {:?}", other),
        }
        match arb.poll_next(52_000) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.iid, Iid::Zigbee);
                assert_eq!(req.tid, 5);
            }
            other => panic!(
                "expected Zigbee Transmit after Thread High under 1:1 fairness, got {:?}",
                other
            ),
        }
        match arb.poll_next(54_000) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.iid, Iid::Thread);
                assert_eq!(req.tid, 4);
            }
            other => panic!(
                "expected Thread Normal Transmit after Zigbee, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn future_scheduled_zigbee_u64_max_cannot_starve_thread_under_anti_starvation() {
        let mut arb: TxArbiter = TxArbiter::with_max_consecutive_thread_tx(4);

        // Queue a Zigbee frame scheduled far in the future (u64::MAX).
        arb.enqueue(
            TxRequest::new(
                Iid::Zigbee,
                TxPriority::Normal,
                &[0xAA; 20],
                Some(u64::MAX),
                99,
            )
            .unwrap(),
        )
        .unwrap();

        // Queue 8 immediate Thread frames (> max_consecutive_thread_tx = 4).
        for i in 0..8u8 {
            arb.enqueue(
                TxRequest::new(Iid::Thread, TxPriority::Normal, &[0x11; 20], None, i).unwrap(),
            )
            .unwrap();
        }

        // All 8 Thread frames MUST transmit without ever stalling on the unready Zigbee frame!
        let mut tids = Vec::new();
        let mut t = 10_000u64;
        for _ in 0..8 {
            match arb.poll_next(t) {
                ArbiterDecision::Transmit(req) => {
                    assert_eq!(req.iid, Iid::Thread);
                    tids.push(req.tid);
                    t += 2_000;
                }
                other => panic!(
                    "Thread must not be deadlocked by u64::MAX Zigbee, got {:?}",
                    other
                ),
            }
        }
        assert_eq!(tids, vec![0, 1, 2, 3, 4, 5, 6, 7]);

        // Only after Thread queues are drained should arbiter report ScheduledWait for Zigbee.
        assert_eq!(
            arb.poll_next(t),
            ArbiterDecision::ScheduledWait {
                iid: Iid::Zigbee,
                tx_time_us: u64::MAX,
            }
        );
    }

    #[test]
    fn cached_aes_key_hit_and_direct_pan_config_mutation_fallback() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let child_ext: u64 = 0x1122_3344_5566_7788;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
        }

        let key1 = [0x33u8; 16];
        let mut key_payload = [0u8; 21];
        key_payload[0] = 5;
        key_payload[1..17].copy_from_slice(&key1);
        key_payload[17..21].copy_from_slice(&100u32.to_le_bytes());
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &key_payload,
        ))
        .unwrap();

        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x21),
            dst_pan_id: None,
            dst_addr: Addr::Extended(coord_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(5),
                frame_counter: Some(1),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"cached-aes-test",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();

        // 1. Cached AES-128 path produces valid CCM* MIC under key1.
        let _ = rcp.on_header_prefix(&raw[..19], 10_000, Some(len)).unwrap();
        let _ = rcp.on_frame_received(&raw[..len], 10_000 + 192 + (len as u64) * 32);
        let ack1 = &rcp.hal().tx_log[0].frame;
        let p1 = parse_frame(ack1).unwrap();
        let nonce1 = build_nonce(coord_ext, 100, SecurityLevel::EncMic32);
        let mut empty = [];
        ccm_star_decrypt(
            &key1,
            &nonce1,
            &ack1[..p1.mhr_len],
            &mut empty,
            p1.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();

        // 2. Direct pan_config_mut().security_key mutation invalidates cache match and falls back to key2.
        let key2 = [0x99u8; 16];
        rcp.pan_config_mut(Iid::Thread).unwrap().security_key = Some(key2);
        let _ = rcp.on_header_prefix(&raw[..19], 20_000, Some(len)).unwrap();
        let _ = rcp.on_frame_received(&raw[..len], 20_000 + 192 + (len as u64) * 32);
        let ack2 = &rcp.hal().tx_log[1].frame;
        let p2 = parse_frame(ack2).unwrap();
        let nonce2 = build_nonce(coord_ext, 101, SecurityLevel::EncMic32);
        ccm_star_decrypt(
            &key2,
            &nonce2,
            &ack2[..p2.mhr_len],
            &mut empty,
            p2.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();
    }

    #[test]
    fn jitter_tolerant_csl_phase_reuse_and_u32_overflow_fallback() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
        let key = [0x5Au8; 16];
        let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let child_ext: u64 = 0x1122_3344_5566_7788;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 1;
            pan.frame_counter = 200;
            pan.csl_period = 3125; // 500_000 us
            pan.csl_phase_ref_us = 200_000;
        }

        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x88),
            dst_pan_id: None,
            dst_addr: Addr::Extended(coord_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(1),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"csl-jitter-test",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();

        // Choose rx_start_us so (200_000 - ack_mhr_tx_us) % 160 == 80 (mid-bucket, 80 us margin).
        // 50_000 = 312 * 160 + 80, so ack_mhr_tx_us = 150_000 -> delta = 50_000 (phase 312).
        let frame_dur = 192 + (len as u64) * 32;
        let expected_rx_end = 150_000 - 384;
        let rx_start_us = expected_rx_end - frame_dur;
        let plan = rcp
            .on_header_prefix(&raw[..19], rx_start_us, Some(len))
            .unwrap();
        assert_eq!(plan.csl_phase, Some((50_000 / 160) as u16));

        // +5 us jitter stays in the same 160 us CSL bucket (phase 312) and reuses the
        // pre-built BCMATCH plan (FC 200, phase 312, period 3125).
        assert_eq!(plan.csl_period, Some(3125));
        let _ = rcp.on_frame_received(&raw[..len], expected_rx_end + 5);
        let parsed = parse_frame(&rcp.hal().tx_log[0].frame).unwrap();
        assert_eq!(parsed.aux_security.unwrap().frame_counter, Some(200));
        assert_eq!(parsed.csl_ie.unwrap().csl_phase, (50_000 / 160) as u16);

        // Crossing a 160 us bucket boundary (+200 us) MUST rebuild with the new phase & FC!
        let _ = rcp
            .on_header_prefix(&raw[..19], rx_start_us, Some(len))
            .unwrap();
        let _ = rcp.on_frame_received(&raw[..len], expected_rx_end + 200);
        let parsed2 = parse_frame(&rcp.hal().tx_log[1].frame).unwrap();
        assert_eq!(parsed2.aux_security.unwrap().frame_counter, Some(201));
        assert_eq!(
            parsed2.csl_ie.unwrap().csl_phase,
            ((50_000 - 200) / 160) as u16
        );

        // 64-bit diff > u32::MAX fallback computes exact phase.
        let far_ref = (u32::MAX as u64) + 500_000 * 10 + 160 * 42 + 150_000;
        rcp.pan_config_mut(Iid::Thread).unwrap().csl_phase_ref_us = far_ref;
        let plan_far = rcp
            .on_header_prefix(&raw[..19], rx_start_us, Some(len))
            .unwrap();
        let expected_far_delta = (far_ref - (expected_rx_end + 384)) % 500_000;
        assert_eq!(plan_far.csl_phase, Some((expected_far_delta / 160) as u16));
    }

    #[test]
    fn airtime_us_for_frame_differentiates_imm_ack_vs_enh_ack_and_dense_csl_windows() {
        // 2006 Data frame with ack_request=1: byte0 = 0x61, byte1 = 0x88 (version 0).
        let mut frame_2006 = [0u8; 20];
        frame_2006[0] = 0x61;
        frame_2006[1] = 0x88;
        let req_2006 =
            TxRequest::new(Iid::Zigbee, TxPriority::Normal, &frame_2006, None, 1).unwrap();
        assert!(req_2006.ack_requested());
        assert!(!req_2006.is_2015_frame());

        // 2015 Data frame with ack_request=1: byte0 = 0x61, byte1 = 0xA8 (version 2).
        let mut frame_2015 = [0u8; 20];
        frame_2015[0] = 0x61;
        frame_2015[1] = 0xA8;
        let req_2015 =
            TxRequest::new(Iid::Zigbee, TxPriority::Normal, &frame_2015, None, 2).unwrap();
        assert!(req_2015.ack_requested());
        assert!(req_2015.is_2015_frame());

        // 192 + 20*32 + (192 + 352 + 96) = 1472 us for Imm-Ack vs 192 + 20*32 + (192 + 1600) = 2624 us for Enh-Ack.
        assert_eq!(
            TxArbiter::<DEFAULT_QUEUE_CAP>::airtime_us_for_frame(20, true, false),
            1472
        );
        assert_eq!(
            TxArbiter::<DEFAULT_QUEUE_CAP>::airtime_us_for_frame(20, true, true),
            2624
        );
        assert_eq!(TxArbiter::<DEFAULT_QUEUE_CAP>::airtime_us(20, true), 2624);

        // At t = 10_000, CSL window starts at 11_500 (1500 us away):
        // 2006 frame (1472 us) fits and transmits; 2015 frame (2624 us) defers!
        let mut arb: TxArbiter = TxArbiter::new();
        arb.reserve_csl_window(11_500, 13_000).unwrap();
        arb.reserve_csl_window(15_000, 17_000).unwrap();
        arb.reserve_csl_window(20_000, 22_000).unwrap();

        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame_2006, None, 1)
            .unwrap();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame_2015, None, 2)
            .unwrap();

        match arb.poll_next(10_000) {
            ArbiterDecision::Transmit(r) => assert_eq!(r.tid, 1),
            other => panic!(
                "2006 Imm-Ack frame should fit before CSL window, got {:?}",
                other
            ),
        }
        assert_eq!(
            arb.poll_next(10_000),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 13_000,
            }
        );

        // Advance past first two windows (17_500): swap-remove expires [11_500,13_000) and [15_000,17_000)
        // while keeping [20_000, 22_000) active (17_500 + 2624 = 20_124 > 20_000 -> defers to 22_000!).
        assert_eq!(
            arb.poll_next(17_500),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 22_000,
            }
        );
        match arb.poll_next(22_000) {
            ArbiterDecision::Transmit(r) => assert_eq!(r.tid, 2),
            other => panic!(
                "expected Transmit after all CSL windows expired, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn radio_spinel_init_startup_handshake_and_unknown_prop_unimplemented() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(1_000));

        // 1. Reset -> PropValueIs(LastStatus, [SPINEL_STATUS_RESET_SOFTWARE])
        let reset_resp = rcp
            .handle_spinel_frame(&spinel_cmd(Iid::Thread, 0, SpinelCmd::Reset, None, &[]))
            .unwrap()
            .unwrap();
        let reset_dec = decode_spinel_frame(reset_resp.as_bytes()).unwrap();
        assert_eq!(reset_dec.cmd, SpinelCmd::PropValueIs);
        assert_eq!(reset_dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(reset_dec.payload, &[SPINEL_STATUS_RESET_SOFTWARE]);

        // 2. ProtocolVersion -> [4, 3]
        let pv = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::ProtocolVersion),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(decode_spinel_frame(pv.as_bytes()).unwrap().payload, &[4, 3]);

        // 3. InterfaceType -> [SPINEL_INTERFACE_TYPE_802_15_4 = 3]
        let itype = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                2,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::InterfaceType),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(itype.as_bytes()).unwrap().payload,
            &[SPINEL_INTERFACE_TYPE_802_15_4]
        );

        // 4. NcpVersion -> NUL-terminated semicolon-delimited OpenThread-style version string
        let ncp_ver = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::NcpVersion),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(ncp_ver.as_bytes()).unwrap().payload,
            NCP_VERSION_STRING
        );

        // 5. RcpApiVersion & RcpMinHostApiVersion
        let api_ver = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::RcpApiVersion),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(api_ver.as_bytes()).unwrap().payload,
            &[RCP_API_VERSION]
        );

        let min_host = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::RcpMinHostApiVersion),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(min_host.as_bytes()).unwrap().payload,
            &[RCP_MIN_HOST_API_VERSION]
        );

        // 6. Caps
        let caps = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                6,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::Caps),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert!(!decode_spinel_frame(caps.as_bytes())
            .unwrap()
            .payload
            .is_empty());

        // 7. PhyEnabled, MacPromiscuousMode, MacRawStreamEnabled SET + GET
        let phy_set = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(phy_set.as_bytes()).unwrap().payload,
            &[1]
        );

        let prom_set = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                8,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacPromiscuousMode),
                &[2],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(prom_set.as_bytes()).unwrap().payload,
            &[2]
        );

        let raw_set = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(raw_set.as_bytes()).unwrap().payload,
            &[1]
        );
        assert!(rcp.pan_config(Iid::Thread).unwrap().stream_raw_ot_metadata);

        // 8. Unknown Spinel property MUST return SPINEL_STATUS_PROP_NOT_FOUND (13, never drop or UNIMPLEMENTED!)
        let unk = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                10,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::Unknown(0x3FFF)),
                &[],
            ))
            .unwrap()
            .unwrap();
        let unk_dec = decode_spinel_frame(unk.as_bytes()).unwrap();
        assert_eq!(unk_dec.header.iid, Iid::Thread);
        assert_eq!(unk_dec.header.tid, 10);
        assert_eq!(unk_dec.cmd, SpinelCmd::PropValueIs);
        assert_eq!(unk_dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(unk_dec.payload, &[SPINEL_STATUS_PROP_NOT_FOUND]);
    }

    #[test]
    fn stream_raw_ot_metadata_rx_tx_and_build_tx_done_spinel() {
        use ieee802154_core::frame::build_imm_ack;
        use ieee802154_core::spinel::{
            decode_stream_raw_rx, encode_stream_raw_tx, StreamRawTxMeta, SPINEL_MD_FLAG_ACKED_FP,
        };

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.src_match_enabled = false; // FPB = 1 conservatively
        }
        rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

        // 1. RX with ot_metadata = true produces u16 LE psdu_len || psdu || StreamRawRxMeta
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
            seq_num: Some(0x2A),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x0400),
            src_pan_id: None,
            src_addr: Addr::Short(0x2001),
            aux_security: None,
            header_ies: &[],
            payload: b"ot-meta-rx",
        };
        let mut raw = [0u8; 64];
        let len = build_frame(&fb, &mut raw).unwrap();

        let outcome = rcp.on_frame_received(&raw[..len], 55_000);
        let rx_pkt = outcome.iter_packets().next().unwrap();
        let sp = decode_spinel_frame(rx_pkt.as_bytes()).unwrap();
        assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
        let (rx_psdu, rx_meta) = decode_stream_raw_rx(sp.payload).unwrap();
        assert_eq!(rx_psdu, &raw[..len]);
        assert_eq!(rx_meta.channel, rcp.channel());
        assert_eq!(
            rx_meta.timestamp_us,
            55_000u64 - (32u64 + (len as u64) * 32u64)
        );
        // 2006 Data frame with src_match_enabled = false gets FPB = 0 (only 2015 or
        // 2003/2006 MAC Command Data Request gets fallback FPB = 1).
        assert_eq!(rx_meta.flags & SPINEL_MD_FLAG_ACKED_FP, 0);

        // 2. TX PROP_STREAM_RAW with ot_metadata = true decodes StreamRawTxMeta, schedules TX,
        //    and returns `Ok(None)` (deferred async TX-done `LastStatus` from `poll_tx_with_spinel`).
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 3,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut tx_payload = [0u8; 128];
        let tx_n = encode_stream_raw_tx(&raw[..len], &tx_meta, &mut tx_payload).unwrap();
        let set_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_payload[..tx_n],
            ))
            .unwrap();
        assert!(
            set_resp.is_none(),
            "ot_meta StreamRaw TX must defer LastStatus reply to poll_tx_with_spinel"
        );
        rcp.hal_mut().now_us = 70_000;
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 4,
            }
        );
        assert_eq!(rcp.hal().tx_log.last().unwrap().frame, raw[..len]);

        // 3. build_tx_done_spinel with ACK PSDU, without ACK on OK, with header_sec, and on NO_ACK
        let ack = build_imm_ack(0x2A, true);
        let done_with_ack = rcp
            .build_tx_done_spinel(Iid::Thread, 4, SPINEL_STATUS_OK, Some(&ack), None)
            .unwrap();
        let done_dec = decode_spinel_frame(done_with_ack.as_bytes()).unwrap();
        assert_eq!(done_dec.header.iid, Iid::Thread);
        assert_eq!(done_dec.header.tid, 4);
        assert_eq!(done_dec.cmd, SpinelCmd::PropValueIs);
        assert_eq!(done_dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(done_dec.payload[0], SPINEL_STATUS_OK);
        assert_eq!(done_dec.payload[1], 1); // frame_pending extracted from ACK FCF
        assert_eq!(done_dec.payload[2], 0); // header_updated
        let (ack_psdu_dec, ack_meta_dec) = decode_stream_raw_rx(&done_dec.payload[3..]).unwrap();
        assert_eq!(ack_psdu_dec, &ack);
        assert_eq!(ack_meta_dec.channel, rcp.channel());

        let done_with_sec = rcp
            .build_tx_done_spinel(
                Iid::Thread,
                4,
                SPINEL_STATUS_OK,
                None,
                Some((7, 0x1122_3344)),
            )
            .unwrap();
        assert_eq!(done_with_sec.len(), 39);
        assert_eq!(done_with_sec.as_bytes()[5], 1); // header_updated
        assert_eq!(done_with_sec.as_bytes()[34], 7); // key_id
        assert_eq!(
            &done_with_sec.as_bytes()[35..39],
            &0x1122_3344u32.to_le_bytes()
        );

        let done_no_ack = rcp
            .build_tx_done_spinel(Iid::Thread, 5, SPINEL_STATUS_NO_ACK, None, None)
            .unwrap();
        let no_ack_dec = decode_spinel_frame(done_no_ack.as_bytes()).unwrap();
        assert_eq!(no_ack_dec.payload, &[SPINEL_STATUS_NO_ACK, 0, 0]);

        let done_no_ack_sec = rcp
            .build_tx_done_spinel(
                Iid::Thread,
                5,
                SPINEL_STATUS_NO_ACK,
                None,
                Some((3, 0xAABB_CCDD)),
            )
            .unwrap();
        let no_ack_sec_dec = decode_spinel_frame(done_no_ack_sec.as_bytes()).unwrap();
        assert_eq!(no_ack_sec_dec.payload.len(), 8);
        assert_eq!(&no_ack_sec_dec.payload[..3], &[SPINEL_STATUS_NO_ACK, 0, 1]);
        assert_eq!(no_ack_sec_dec.payload[3], 3);
        assert_eq!(&no_ack_sec_dec.payload[4..8], &0xAABB_CCDDu32.to_le_bytes());
    }

    #[test]
    fn enh_ack_2015_seq_suppression_and_mirrored_security_levels_e2e() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key = [0x5Au8; 16];
        let coord_ext: u64 = 0xDEAD_BEEF_0000_0001;
        let child_ext: u64 = 0x1122_3344_5566_7788;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
            pan.src_match_enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 1;
            pan.frame_counter = 10;
        }

        // Incoming 2015 frame with seq_num_suppression = true and SecurityLevel::EncMic64 (8-byte MIC).
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: true,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: None,
            dst_pan_id: None,
            dst_addr: Addr::Extended(coord_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic64,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(99),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"seq-suppressed-encmic64",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();

        // BCMATCH prefix without AuxSec byte (18 bytes = FCF(2)+DstExt(8)+SrcExt(8)), then EOF
        // must detect EncMic64 mismatch and rebuild the Enh-Ack with EncMic64 + seq_num_suppression!
        let rx_start_us = 20_000;
        let rx_end_us = rx_start_us + 192 + (len as u64) * 32;
        let _ = rcp.on_header_prefix(&raw[..18], rx_start_us, Some(len));
        let outcome = rcp.on_frame_received(&raw[..len], rx_end_us);
        assert!(matches!(
            outcome,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));

        let ack_bytes = &rcp.hal().tx_log[0].frame;
        let parsed_ack = parse_frame(ack_bytes).unwrap();
        assert!(parsed_ack.prefix.fcf.seq_num_suppression);
        assert_eq!(parsed_ack.prefix.seq_num, None);
        assert_eq!(
            parsed_ack.aux_security.unwrap().sec_level,
            SecurityLevel::EncMic64
        );
        assert_eq!(parsed_ack.mic.len(), 8);

        let nonce = build_nonce(coord_ext, 10, SecurityLevel::EncMic64);
        let mut empty = [];
        ccm_star_decrypt(
            &key,
            &nonce,
            &ack_bytes[..parsed_ack.mhr_len],
            &mut empty,
            parsed_ack.mic,
            SecurityLevel::EncMic64,
        )
        .unwrap();
    }

    #[test]
    fn radio_hal_transmit_with_cca_atomic_override_and_default_fallback() {
        // 1. Atomic hardware HAL override: MultipanRcp::poll_tx must call `transmit_with_cca`
        //    directly without ever invoking the separate `cca_clear` / `transmit_*` methods.
        struct AtomicCcaHal {
            now_us: u64,
            atomic_calls: Vec<(Option<u64>, Vec<u8>, CsmaParams)>,
            separate_calls: u32,
            next_result: Result<(), HalError>,
        }

        impl RadioHal for AtomicCcaHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                self.separate_calls += 1;
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                self.separate_calls += 1;
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                self.separate_calls += 1;
                Ok(())
            }
            fn transmit_with_cca(
                &mut self,
                tx_time_us: Option<u64>,
                frame: &[u8],
                csma: CsmaParams,
            ) -> Result<(), HalError> {
                self.atomic_calls.push((tx_time_us, frame.to_vec(), csma));
                self.next_result
            }
        }

        let hal = AtomicCcaHal {
            now_us: 20_000,
            atomic_calls: Vec::new(),
            separate_calls: 0,
            next_result: Ok(()),
        };
        let mut rcp = MultipanRcp::new(hal);
        let frame = [0x41u8, 0x88, 0x01, 0x34, 0x12, 0x01, 0x00, 0x02, 0x00, 0xAB];
        rcp.arbiter_mut()
            .enqueue_raw(Iid::Zigbee, TxPriority::Normal, &frame, None, 7)
            .unwrap();

        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 7,
            }
        );
        assert_eq!(rcp.hal().separate_calls, 0);
        assert_eq!(rcp.hal().atomic_calls.len(), 1);
        assert_eq!(rcp.hal().atomic_calls[0].0, None);
        assert_eq!(rcp.hal().atomic_calls[0].1, frame);
        assert_eq!(
            rcp.hal().atomic_calls[0].2,
            crate::arbiter::LIGHT_LOAD_ZIGBEE_CSMA_PARAMS
        );

        // 2. Default fallback on MockRadioHal: respects `cca_enabled`, delegates to
        //    `transmit_immediate` / `transmit_at`, and returns `ChannelBusy` when CCA fails.
        let mut mock = MockRadioHal::new(30_000);
        mock.cca_is_clear = false;
        assert_eq!(
            mock.transmit_with_cca(None, &frame, CsmaParams::DEFAULT_802154),
            Err(HalError::ChannelBusy)
        );
        assert!(mock.tx_log.is_empty());

        // With `cca_enabled = false`, bypasses CCA and dispatches `transmit_at`.
        let no_cca = CsmaParams {
            cca_enabled: false,
            ..CsmaParams::DEFAULT_802154
        };
        assert_eq!(mock.transmit_with_cca(Some(35_000), &frame, no_cca), Ok(()));
        assert_eq!(mock.tx_log.len(), 1);
        assert_eq!(mock.tx_log[0].tx_time_us, Some(35_000));
        assert_eq!(mock.tx_log[0].frame, frame);
    }

    #[test]
    fn arbiter_internal_csma_exponential_backoff_waits_and_does_not_block_sibling() {
        let mut arb: TxArbiter = TxArbiter::new();
        let zb_req = TxRequest::new(Iid::Zigbee, TxPriority::Normal, &[0x41; 20], None, 9).unwrap();
        arb.enqueue(zb_req).unwrap();

        let mut now = 50_000u64;
        for expected_retry in 1..=DEFAULT_MAX_CSMA_RETRIES {
            let popped = match arb.poll_next(now) {
                ArbiterDecision::Transmit(r) => r,
                other => panic!("expected Transmit at retry {expected_retry}, got {other:?}"),
            };
            assert_eq!(popped.csma_retries, expected_retry - 1);

            assert_eq!(
                arb.on_cca_failure_at(popped, now),
                CcaFailureOutcome::RetryQueued {
                    retries: expected_retry,
                }
            );
            let backoff_until = arb.backoff_until_us();
            let be = (3 + expected_retry - 1).min(5);
            let max_delay = ((1u64 << be) - 1) * A_UNIT_BACKOFF_PERIOD_US;
            assert!(
                backoff_until >= now,
                "retry {expected_retry} backoff_until {backoff_until} < now {now}"
            );
            let delay = backoff_until - now;
            assert!(
                delay <= max_delay,
                "retry {expected_retry} delay {delay} us out of [0, {max_delay}]"
            );
            assert_eq!(delay % A_UNIT_BACKOFF_PERIOD_US, 0);

            if delay > 0 {
                // Polling before `backoff_until` MUST return ScheduledWait, never Transmit!
                assert_eq!(
                    arb.poll_next(now),
                    ArbiterDecision::ScheduledWait {
                        iid: Iid::Zigbee,
                        tx_time_us: backoff_until,
                    }
                );
                assert_eq!(
                    arb.poll_next(backoff_until - 1),
                    ArbiterDecision::ScheduledWait {
                        iid: Iid::Zigbee,
                        tx_time_us: backoff_until,
                    }
                );

                // While Zigbee is in CSMA backoff, a ready Thread frame can still transmit!
                if expected_retry == 1 {
                    arb.enqueue_raw(Iid::Thread, TxPriority::Normal, &[0x21; 15], None, 4)
                        .unwrap();
                    match arb.poll_next(now + 100) {
                        ArbiterDecision::Transmit(th) => {
                            assert_eq!(th.iid, Iid::Thread);
                            assert_eq!(th.tid, 4);
                        }
                        other => {
                            panic!("Thread should not be blocked by Zigbee backoff: {other:?}")
                        }
                    }
                }
            }

            now = backoff_until;
        }

        // 5th CCA failure exhausts retries.
        let final_pop = match arb.poll_next(now) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("expected final Transmit, got {other:?}"),
        };
        assert_eq!(
            arb.on_cca_failure_at(final_pop, now),
            CcaFailureOutcome::RetriesExhausted {
                iid: Iid::Zigbee,
                tid: 9,
            }
        );
        assert_eq!(arb.poll_next(now), ArbiterDecision::Idle);
    }

    #[test]
    fn arbiter_csma_guard_us_protects_csl_windows_and_scheduled_thread_deadlines() {
        // 20-byte Zigbee frame without ACK request -> airtime = 192 + 20*32 = 832 us.
        let zb_frame = [0x41u8; 20];
        let zb_airtime = TxArbiter::<DEFAULT_QUEUE_CAP>::airtime_us_for_frame(20, false, false);
        assert_eq!(zb_airtime, 832);

        // 1. Default csma_guard_us == 0: frame starting at t=10_000 ends at 10_832 <= 12_000 -> transmits.
        let mut arb_no_guard: TxArbiter = TxArbiter::new();
        assert_eq!(arb_no_guard.csma_guard_us(), 0);
        arb_no_guard.reserve_csl_window(12_000, 15_000).unwrap();
        arb_no_guard
            .enqueue_raw(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, 1)
            .unwrap();
        assert!(matches!(
            arb_no_guard.poll_next(10_000),
            ArbiterDecision::Transmit(_)
        ));

        // 2. With csma_guard_us = 2_240 us (light-load Zigbee scales to 600 us for min_be = 1):
        //    CSL window at 11_200..15_000 -> 10_000 + 832 + 600 = 11_432 > 11_200 -> MUST defer locally!
        let mut arb: TxArbiter = TxArbiter::new();
        arb.set_csma_guard_us(2_240);
        assert_eq!(arb.csma_guard_us(), 2_240);
        arb.reserve_csl_window(11_200, 15_000).unwrap();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, 2)
            .unwrap();
        assert_eq!(
            arb.poll_next(10_000),
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 15_000,
            }
        );
        // After CSL window ends at 15_000, Zigbee transmits with csma_retries still 0.
        match arb.poll_next(15_000) {
            ArbiterDecision::Transmit(r) => {
                assert_eq!(r.iid, Iid::Zigbee);
                assert_eq!(r.csma_retries, 0);
            }
            other => panic!("expected Transmit after CSL window, got {other:?}"),
        }

        // 3. Also protects scheduled Thread High deadline via `fits_before_sched`:
        //    Thread High scheduled at 21_200; Zigbee at 20_000 has airtime 832 + light-load guard 600 = 1_432
        //    -> 21_432 > 21_200 -> waits for Thread High instead of colliding!
        arb.enqueue_raw(Iid::Thread, TxPriority::High, &[0x61; 15], Some(21_200), 10)
            .unwrap();
        arb.enqueue_raw(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, 11)
            .unwrap();
        assert_eq!(
            arb.poll_next(20_000),
            ArbiterDecision::ScheduledWait {
                iid: Iid::Thread,
                tx_time_us: 21_200,
            }
        );
        // At 21_200 Thread High transmits first, then Zigbee transmits after.
        match arb.poll_next(21_200) {
            ArbiterDecision::Transmit(r) => assert_eq!(r.iid, Iid::Thread),
            other => panic!("expected Thread High Transmit, got {other:?}"),
        }
        match arb.poll_next(21_200) {
            ArbiterDecision::Transmit(r) => assert_eq!(r.iid, Iid::Zigbee),
            other => panic!("expected Zigbee Transmit after Thread High, got {other:?}"),
        }
    }

    #[test]
    fn spinel_eui64_be_hwaddr_and_radio_caps_interop() {
        use ieee802154_core::spinel::{
            decode_eui64_be, decode_uint21, RADIO_CAPS_ACK_TIMEOUT, RADIO_CAPS_CSMA_BACKOFF,
            RADIO_CAPS_RECEIVE_TIMING, RADIO_CAPS_TRANSMIT_RETRIES, RADIO_CAPS_TRANSMIT_SEC,
            RADIO_CAPS_TRANSMIT_TIMING,
        };

        let mut rcp = MultipanRcp::new(MockRadioHal::new(1_000));
        let hw_eui: u64 = 0x0102_0304_0506_0708;
        let laddr_eui: u64 = 0xAA11_BB22_CC33_DD44;
        rcp.set_hw_addr(Iid::Thread, hw_eui);

        // 1. GET SPINEL_PROP_HWADDR (8) returns factory EUI-64 in big-endian wire order.
        let hw_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::HwAddr),
                &[],
            ))
            .unwrap()
            .unwrap();
        let hw_dec = decode_spinel_frame(hw_resp.as_bytes()).unwrap();
        assert_eq!(hw_dec.prop, Some(SpinelProp::HwAddr));
        assert_eq!(
            hw_dec.payload,
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
        assert_eq!(decode_eui64_be(hw_dec.payload), Ok(hw_eui));

        // 2. SET/GET SPINEL_PROP_MAC_15_4_LADDR (52) uses Spinel EUI-64 big-endian byte order
        //    (SPINEL_DATATYPE_EUI64_S, matching OpenThread otbr-agent).
        let set_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Laddr),
                &laddr_eui.to_be_bytes(),
            ))
            .unwrap()
            .unwrap();
        let set_dec = decode_spinel_frame(set_resp.as_bytes()).unwrap();
        assert_eq!(set_dec.prop, Some(SpinelProp::Mac154Laddr));
        assert_eq!(
            set_dec.payload,
            &[0xAA, 0x11, 0xBB, 0x22, 0xCC, 0x33, 0xDD, 0x44]
        );
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().ext_addr, laddr_eui);

        let get_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::Mac154Laddr),
                &[],
            ))
            .unwrap()
            .unwrap();
        let get_dec = decode_spinel_frame(get_resp.as_bytes()).unwrap();
        assert_eq!(get_dec.payload, &laddr_eui.to_be_bytes());

        // 3. GET SPINEL_PROP_CAPS (5) advertises 2.4GHz O-QPSK (18), CONFIG_RADIO (34), MAC_RAW (513).
        assert_eq!(SPINEL_CAP_CONFIG_RADIO, 34);
        assert_eq!(SPINEL_CAP_MAC_RAW, 513);
        let prop_caps_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::Caps),
                &[],
            ))
            .unwrap()
            .unwrap();
        let prop_caps_dec = decode_spinel_frame(prop_caps_resp.as_bytes()).unwrap();
        assert_eq!(prop_caps_dec.prop, Some(SpinelProp::Caps));
        let mut decoded_caps = Vec::new();
        let mut off = 0;
        while off < prop_caps_dec.payload.len() {
            let (cap, n) = decode_uint21(&prop_caps_dec.payload[off..]).unwrap();
            decoded_caps.push(cap);
            off += n;
        }
        assert_eq!(
            decoded_caps,
            vec![
                SPINEL_CAP_802_15_4_2450MHZ_OQPSK,
                SPINEL_CAP_CONFIG_RADIO,
                SPINEL_CAP_RCP_API_VERSION,
                SPINEL_CAP_RCP_MIN_HOST_API_VERSION,
                SPINEL_CAP_MAC_RAW,
            ]
        );

        // 4. GET SPINEL_PROP_RADIO_CAPS (104) returns honest capabilities only
        //    (no TRANSMIT_SEC or TRANSMIT_RETRIES).
        let caps_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::RadioCaps),
                &[],
            ))
            .unwrap()
            .unwrap();
        let caps_dec = decode_spinel_frame(caps_resp.as_bytes()).unwrap();
        assert_eq!(caps_dec.prop, Some(SpinelProp::RadioCaps));
        let (caps_val, consumed) = decode_uint21(caps_dec.payload).unwrap();
        assert_eq!(consumed, caps_dec.payload.len());
        assert_eq!(caps_val, RCP_RADIO_CAPS);
        assert_ne!(caps_val & RADIO_CAPS_ACK_TIMEOUT, 0);
        assert_ne!(caps_val & RADIO_CAPS_CSMA_BACKOFF, 0);
        assert_ne!(caps_val & RADIO_CAPS_TRANSMIT_RETRIES, 0);
        assert_ne!(caps_val & RADIO_CAPS_TRANSMIT_SEC, 0);
        assert_ne!(caps_val & RADIO_CAPS_TRANSMIT_TIMING, 0);
        assert_ne!(caps_val & RADIO_CAPS_RECEIVE_TIMING, 0);
    }

    #[test]
    fn cmd_reset_clears_stale_pan_config_on_target_iid_preserving_hwaddr_and_sibling() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(1_000));
        rcp.set_hw_addr(Iid::Thread, 0x0011_2233_4455_6677);
        rcp.set_hw_addr(Iid::Zigbee, 0x8899_AABB_CCDD_EEFF);

        {
            let th = rcp.pan_config_mut(Iid::Thread).unwrap();
            th.pan_id = 0xB18F;
            th.short_addr = 0x0400;
            th.ext_addr = 0x1111_2222_3333_4444;
            th.enabled = true;
            th.src_match_enabled = true;
            th.security_key = Some([0xAA; 16]);
            th.frame_counter = 1234;
            th.csl_period = 3125;
            th.promiscuous_mode = 2;
            th.stream_raw_ot_metadata = true;
        }
        {
            let zb = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            zb.pan_id = 0x1234;
            zb.short_addr = 0x0000;
            zb.ext_addr = 0x5555_6666_7777_8888;
            zb.enabled = true;
            zb.src_match_enabled = true;
            zb.security_key = Some([0xBB; 16]);
            zb.frame_counter = 5678;
        }
        rcp.src_match_mut()
            .insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x1001))
            .unwrap();
        rcp.src_match_mut()
            .insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0x2001))
            .unwrap();
        rcp.arbiter_mut()
            .enqueue_raw(Iid::Thread, TxPriority::Normal, &[0x01; 10], None, 1)
            .unwrap();
        rcp.arbiter_mut()
            .enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x02; 10], None, 2)
            .unwrap();

        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(Iid::Thread, 9, SpinelCmd::Reset, None, &[]))
            .unwrap()
            .unwrap();
        let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(dec.header.iid, Iid::Thread);
        assert_eq!(dec.header.tid, 9);
        assert_eq!(dec.payload, &[SPINEL_STATUS_RESET_SOFTWARE]);

        // Target IID (Thread) PanConfig, src_match, and arbiter queue are completely reset,
        // while factory hw_addr is preserved.
        assert_eq!(*rcp.pan_config(Iid::Thread).unwrap(), PanConfig::default());
        assert_eq!(rcp.hw_addr(Iid::Thread), Some(0x0011_2233_4455_6677));
        assert_eq!(rcp.src_match().count_iid(Iid::Thread), 0);
        assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 0);

        // Sibling IID (Zigbee) PanConfig, src_match, and arbiter queue are untouched.
        let zb = rcp.pan_config(Iid::Zigbee).unwrap();
        assert_eq!(zb.pan_id, 0x1234);
        assert_eq!(zb.short_addr, 0x0000);
        assert_eq!(zb.ext_addr, 0x5555_6666_7777_8888);
        assert!(zb.enabled);
        assert!(zb.src_match_enabled);
        assert_eq!(zb.security_key, Some([0xBB; 16]));
        assert_eq!(zb.frame_counter, 5678);
        assert_eq!(rcp.src_match().count_iid(Iid::Zigbee), 1);
        assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 1);
    }

    #[test]
    fn poll_tx_with_spinel_emits_tx_done_status_with_matching_iid_and_tid() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Enqueue a Thread frame via PROP_STREAM_RAW with TID = 7.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &[
                0x41, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x00, 0x00, 0xAA, 0xBB,
            ],
        ))
        .unwrap();

        let mut spinel_out = [0u8; MAX_SPINEL_PACKET_LEN];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut spinel_out);
        assert_eq!(
            outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 7,
            }
        );
        let len = written.expect("TX-done Spinel frame must be emitted on OK");
        let dec = decode_spinel_frame(&spinel_out[..len]).unwrap();
        assert_eq!(dec.header.iid, Iid::Thread);
        assert_eq!(dec.header.tid, 7);
        assert_eq!(dec.cmd, SpinelCmd::PropValueIs);
        assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(&dec.payload[..3], &[SPINEL_STATUS_OK, 0, 0]);
        assert_eq!(
            dec.payload.len(),
            3 + ieee802154_core::spinel::STREAM_RAW_RX_META_OVERHEAD
        );

        // Also verify CCA failure exhaustion emits SPINEL_STATUS_CCA_FAILURE with matching IID/TID.
        rcp.hal_mut().now_us = 20_000;
        rcp.hal_mut().cca_is_clear = false;
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            11,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &[
                0x41, 0x88, 0x02, 0x34, 0x12, 0x00, 0x00, 0x01, 0x00, 0xCC, 0xDD,
            ],
        ))
        .unwrap();

        let mut t = 20_000u64;
        let mut final_written = None;
        for _ in 0..10 {
            rcp.hal_mut().now_us = t;
            let (out, w) = rcp.poll_tx_with_spinel(&mut spinel_out);
            match out {
                TxPollOutcome::ChannelAccessFailure { iid, tid } => {
                    assert_eq!(iid, Iid::Zigbee);
                    assert_eq!(tid, 11);
                    final_written = w;
                    break;
                }
                TxPollOutcome::CcaRetryQueued { .. } | TxPollOutcome::ScheduledWait { .. } => {
                    assert!(w.is_none());
                    t += 20_000;
                }
                other => panic!("unexpected outcome during CCA exhaustion: {other:?}"),
            }
        }
        let cca_len = final_written.expect("TX-done Spinel frame must be emitted on CCA failure");
        let cca_dec = decode_spinel_frame(&spinel_out[..cca_len]).unwrap();
        assert_eq!(cca_dec.header.iid, Iid::Zigbee);
        assert_eq!(cca_dec.header.tid, 11);
        assert_eq!(cca_dec.cmd, SpinelCmd::PropValueIs);
        assert_eq!(cca_dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(cca_dec.payload, &[SPINEL_STATUS_CCA_FAILURE, 0, 0]);
    }

    #[test]
    fn unified_tx_frame_counter_and_enh_ack_are_strictly_monotonic_and_collision_free() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key = [0x33u8; 16];
        let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let child_ext: u64 = 0x1122_3344_5566_7788;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 1;
        }
        rcp.set_mac_frame_counter(Iid::Thread, 100);

        let build_secured_data = |seq: u8| -> ([u8; 64], usize) {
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
                        dst_addr_mode: AddrMode::Extended,
                        frame_version: FrameVersion::Ieee2015,
                        src_addr_mode: AddrMode::Extended,
                    },
                    seq_num: Some(seq),
                    dst_pan_id: None,
                    dst_addr: Addr::Extended(coord_ext),
                    src_pan_id: None,
                    src_addr: Addr::Extended(child_ext),
                    aux_security: Some(AuxSecurityHeader {
                        sec_level: SecurityLevel::EncMic32,
                        key_id: KeyIdentifier::KeyIndex(1),
                        frame_counter: Some(seq as u32),
                        asn_in_nonce: false,
                    }),
                    header_ies: &[],
                    payload: b"ping",
                },
                &mut buf,
            )
            .unwrap();
            (buf, len)
        };

        // Interleave host TX counter allocations with RCP-generated 2015 Enh-Acks.
        let mut observed_fcs = Vec::new();

        // Host TX #1 -> FC 100
        observed_fcs.push(rcp.allocate_tx_frame_counter(Iid::Thread).unwrap());

        // Enh-Ack #1 -> FC 101
        let (f1, l1) = build_secured_data(1);
        let _ = rcp.on_frame_received(&f1[..l1], 20_000);
        let ack1 = parse_frame(&rcp.hal().tx_log[0].frame).unwrap();
        observed_fcs.push(ack1.aux_security.unwrap().frame_counter.unwrap());

        // Host TX #2 -> FC 102 (even if a BCMATCH plan was pre-built for f2 first,
        // allocate_tx_frame_counter must invalidate it so Enh-Ack #2 uses FC 103!)
        let (f2, l2) = build_secured_data(2);
        let _ = rcp.on_header_prefix(&f2[..l2 - 2], 30_000, Some(l2));
        observed_fcs.push(rcp.allocate_tx_frame_counter(Iid::Thread).unwrap());

        // Enh-Ack #2 -> FC 103
        let _ = rcp.on_frame_received(&f2[..l2], 32_000);
        let ack2 = parse_frame(&rcp.hal().tx_log[1].frame).unwrap();
        observed_fcs.push(ack2.aux_security.unwrap().frame_counter.unwrap());

        // Host TX #3 -> FC 104
        observed_fcs.push(rcp.allocate_tx_frame_counter(Iid::Thread).unwrap());

        assert_eq!(observed_fcs, vec![100, 101, 102, 103, 104]);

        // Verify u32::MAX exhaustion returns None and refuses to wrap.
        rcp.set_mac_frame_counter(Iid::Thread, u32::MAX);
        assert_eq!(rcp.allocate_tx_frame_counter(Iid::Thread), None);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, u32::MAX);
    }

    #[test]
    fn stream_raw_tx_meta_propagates_csma_enabled_and_max_backoffs() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct RecordingCsmaHal {
            now_us: u64,
            calls: Vec<CsmaParams>,
        }

        impl RadioHal for RecordingCsmaHal {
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
                csma: CsmaParams,
            ) -> Result<(), HalError> {
                self.calls.push(csma);
                Ok(())
            }
        }

        let mut rcp = MultipanRcp::new(RecordingCsmaHal {
            now_us: 10_000,
            calls: Vec::new(),
        });
        rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

        let psdu = [
            0x41u8, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x00, 0x00, 0xAA, 0xBB,
        ];
        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 2,
            max_frame_retries: 0,
            csma_ca_enabled: false,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut tx_payload = [0u8; 64];
        let n = encode_stream_raw_tx(&psdu, &meta, &mut tx_payload).unwrap();
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_payload[..n],
            ))
            .unwrap();
        assert!(resp.is_none());

        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 6,
            }
        );
        assert_eq!(rcp.hal().calls.len(), 1);
        assert!(!rcp.hal().calls[0].cca_enabled);
        assert_eq!(rcp.hal().calls[0].max_backoffs, 2);
    }

    #[test]
    fn match_pan_passes_beacons_and_honors_phy_enabled_and_promiscuous_mode() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Configure Thread (PAN 0xB18F, short 0x0400) and Zigbee (PAN 0x1234, short 0x0000).
        {
            let th = rcp.pan_config_mut(Iid::Thread).unwrap();
            th.pan_id = 0xB18F;
            th.short_addr = 0x0400;
            th.enabled = true;
            th.phy_enabled = true;
        }
        {
            let zb = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            zb.pan_id = 0x1234;
            zb.short_addr = 0x0000;
            zb.enabled = true;
            zb.phy_enabled = true;
        }

        // 1. IEEE 802.15.4 Beacon frame (dst_pan_id = None, dst_addr = None, src_pan_id = 0x5678).
        let beacon_fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Beacon,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::None,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x11),
            dst_pan_id: None,
            dst_addr: Addr::None,
            src_pan_id: Some(0x5678),
            src_addr: Addr::Short(0x0000),
            aux_security: None,
            header_ies: &[],
            payload: &[0xFF, 0xCF, 0x00, 0x00],
        };
        let mut beacon_raw = [0u8; 64];
        let beacon_len = build_frame(&beacon_fb, &mut beacon_raw).unwrap();

        // Both active PANs receive the Beacon frame (not dropped!).
        let outcome = rcp.on_frame_received(&beacon_raw[..beacon_len], 20_000);
        match outcome {
            RxOutcome::Received {
                ack_sent, count, ..
            } => {
                assert!(!ack_sent);
                assert_eq!(count, 2);
                let iids: Vec<Iid> = outcome
                    .iter_packets()
                    .map(|p| decode_spinel_frame(p.as_bytes()).unwrap().header.iid)
                    .collect();
                assert_eq!(iids, vec![Iid::Thread, Iid::Zigbee]);
            }
            other => panic!("expected Beacon Received by both active PANs, got {other:?}"),
        }

        // 2. Disable Zigbee PHY (`phy_enabled = false`) -> only Thread receives Beacon.
        rcp.pan_config_mut(Iid::Zigbee).unwrap().phy_enabled = false;
        let outcome2 = rcp.on_frame_received(&beacon_raw[..beacon_len], 25_000);
        match outcome2 {
            RxOutcome::Received { iid, count, .. } => {
                assert_eq!(count, 1);
                assert_eq!(iid, Iid::Thread);
            }
            other => panic!("expected Beacon Received by Thread only, got {other:?}"),
        }

        // 3. Disable Thread PHY too -> Beacon is dropped.
        rcp.pan_config_mut(Iid::Thread).unwrap().phy_enabled = false;
        assert_eq!(
            rcp.on_frame_received(&beacon_raw[..beacon_len], 30_000),
            RxOutcome::DroppedPanFilter
        );

        // 4. Foreign unicast frame (PAN 0x9999, dst 0x7777): dropped when promiscuous_mode == 0,
        //    received when promiscuous_mode == 1 and phy_enabled == true (without sending ACK).
        rcp.pan_config_mut(Iid::Thread).unwrap().phy_enabled = true;
        rcp.pan_config_mut(Iid::Zigbee).unwrap().phy_enabled = true;
        let foreign_fb = FrameBuilder {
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
            seq_num: Some(0x22),
            dst_pan_id: Some(0x9999),
            dst_addr: Addr::Short(0x7777),
            src_pan_id: None,
            src_addr: Addr::Short(0x8888),
            aux_security: None,
            header_ies: &[],
            payload: b"foreign",
        };
        let mut foreign_raw = [0u8; 64];
        let foreign_len = build_frame(&foreign_fb, &mut foreign_raw).unwrap();
        assert_eq!(
            rcp.on_frame_received(&foreign_raw[..foreign_len], 35_000),
            RxOutcome::DroppedPanFilter
        );

        rcp.pan_config_mut(Iid::Zigbee).unwrap().promiscuous_mode = 1;
        let promisc_out = rcp.on_frame_received(&foreign_raw[..foreign_len], 40_000);
        match promisc_out {
            RxOutcome::Received {
                iid,
                ack_sent,
                count,
                ..
            } => {
                assert_eq!(iid, Iid::Zigbee);
                assert!(!ack_sent, "promiscuous observer must not ACK foreign frame");
                assert_eq!(count, 1);
            }
            other => panic!("expected promiscuous Received for Zigbee, got {other:?}"),
        }

        // 5. Unicast frame to Thread while Zigbee is promiscuous: Thread still ACKs AND Zigbee observes.
        let thread_unicast_fb = FrameBuilder {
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
            dst_addr: Addr::Short(0x0400),
            src_pan_id: None,
            src_addr: Addr::Short(0x1111),
            aux_security: None,
            header_ies: &[],
            payload: b"to-thread",
        };
        let mut tu_raw = [0u8; 64];
        let tu_len = build_frame(&thread_unicast_fb, &mut tu_raw).unwrap();
        let tu_out = rcp.on_frame_received(&tu_raw[..tu_len], 45_000);
        match tu_out {
            RxOutcome::Received {
                iid,
                ack_sent,
                count,
                ..
            } => {
                assert_eq!(iid, Iid::Thread);
                assert!(
                    ack_sent,
                    "Thread must still ACK while Zigbee is promiscuous"
                );
                assert_eq!(count, 2);
            }
            other => panic!("expected Thread ACK + Zigbee promiscuous copy, got {other:?}"),
        }
    }

    #[test]
    fn hal_conformance_suite_passes_against_mock_hal() {
        let hal = MockRadioHal::new(10_000);
        let rcp = crate::hal_conformance::run_hal_conformance_suite(hal, |h, busy| {
            h.cca_is_clear = !busy;
        });
        assert_eq!(rcp.channel(), 15);
        assert_eq!(rcp.telemetry().rx_frames, 1);
        assert_eq!(rcp.telemetry().imm_acks_sent, 1);
        assert_eq!(rcp.telemetry().tx_frames, 1);
    }

    #[test]
    fn bcmatch_tx_deadline_missed_recovery_and_fast_path_invalidation() {
        use ieee802154_core::spinel::{
            decode_stream_raw_rx, SPINEL_MD_FLAG_ACKED_FP, SPINEL_MD_FLAG_ACKED_SEC,
        };

        let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
        let key: [u8; 16] = [0x5A; 16];
        let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0010;
        let child_ext: u64 = 0x1122_3344_5566_7799;

        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
            pan.src_match_enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 3;
            pan.frame_counter = 500;
            pan.csl_period = 3125;
            pan.csl_phase_ref_us = 300_000;
            pan.stream_raw_ot_metadata = true;
        }
        rcp.src_match_mut()
            .insert(Iid::Thread, 0xB18F, MatchAddr::Ext(child_ext))
            .unwrap();

        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x44),
            dst_pan_id: None,
            dst_addr: Addr::Extended(coord_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(3),
                frame_counter: Some(10),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"deadline-test",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();

        // 1. BCMATCH TxDeadlineMissed recovery (fast path):
        //    ack_sent == false, frame_counter NOT burned, RX StreamRaw still delivered
        //    with ACKED_FP=0 and ACKED_SEC=0.
        let rx_start_us = 104_000;
        let rx_end_us = rx_start_us + 192 + (len as u64) * 32;
        let plan = rcp
            .on_header_prefix(&raw[..25], rx_start_us, Some(len))
            .expect("BCMATCH plan prepared");
        assert!(plan.is_enh_ack);
        assert!(plan.frame_pending);
        assert_eq!(plan.used_fc, Some(500));

        rcp.hal_mut().force_tx_err = Some(HalError::TxDeadlineMissed);
        let outcome = rcp.on_frame_received(&raw[..len], rx_end_us);
        match outcome {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ack_tx_time_us,
                count,
                ..
            } => {
                assert_eq!(iid, Iid::Thread);
                assert!(!ack_sent);
                assert!(!ack_was_enh);
                assert_eq!(ack_tx_time_us, None);
                assert_eq!(count, 1);

                let pkt = outcome.iter_packets().next().unwrap();
                let sp = decode_spinel_frame(pkt.as_bytes()).unwrap();
                assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
                let (psdu, meta) = decode_stream_raw_rx(sp.payload).unwrap();
                assert_eq!(psdu, &raw[..len]);
                assert_eq!(meta.flags & SPINEL_MD_FLAG_ACKED_FP, 0);
                assert_eq!(meta.flags & SPINEL_MD_FLAG_ACKED_SEC, 0);
            }
            other => panic!("expected Received with ack_sent=false, got {other:?}"),
        }
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            500,
            "TxDeadlineMissed must NOT burn frame_counter"
        );
        assert_eq!(rcp.telemetry().enh_acks_sent, 0);
        assert_eq!(rcp.telemetry().rx_frames, 1);
        rcp.hal_mut().force_tx_err = None;

        // 2. Fast-path invalidation when `src_match` mutates between BCMATCH and EOF:
        //    Child is matched at BCMATCH (FPB=1), removed via Spinel before EOF -> rebuilt ACK has FPB=0.
        let plan2 = rcp
            .on_header_prefix(&raw[..25], rx_start_us + 10_000, Some(len))
            .expect("BCMATCH plan prepared with FPB=1");
        assert!(plan2.frame_pending);
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueRemove,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &child_ext.to_be_bytes(),
        ))
        .unwrap();
        let out2 = rcp.on_frame_received(&raw[..len], rx_end_us + 10_000);
        match out2 {
            RxOutcome::Received {
                ack_sent,
                ack_was_enh,
                ..
            } => {
                assert!(ack_sent);
                assert!(ack_was_enh);
            }
            other => panic!("expected rebuilt Enh-Ack, got {other:?}"),
        }
        let parsed_ack2 = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        assert!(
            !parsed_ack2.prefix.fcf.frame_pending,
            "rebuilt Enh-Ack after src_match removal must have FPB=0"
        );
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 501);

        // 3. Fast-path invalidation when `csl_period` mutates directly between BCMATCH and EOF:
        //    Rebuilt Enh-Ack must carry the updated csl_period!
        let _ = rcp
            .on_header_prefix(&raw[..25], rx_start_us + 20_000, Some(len))
            .expect("BCMATCH plan prepared with old csl_period");
        rcp.pan_config_mut(Iid::Thread).unwrap().csl_period = 1000;
        let out3 = rcp.on_frame_received(&raw[..len], rx_end_us + 20_000);
        assert!(matches!(
            out3,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let parsed_ack3 = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        assert_eq!(parsed_ack3.csl_ie.unwrap().csl_period, 1000);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 502);

        // 4. Fast-path invalidation when `pan_id` mutates directly between BCMATCH and EOF:
        //    Use a short-address frame with explicit dst_pan_id = 0xB18F so changing pan_id invalidates match.
        let short_fb = FrameBuilder {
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
            seq_num: Some(0x55),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x0400),
            src_pan_id: None,
            src_addr: Addr::Short(0x1111),
            aux_security: None,
            header_ies: &[],
            payload: b"pan-change",
        };
        let mut sraw = [0u8; 64];
        let slen = build_frame(&short_fb, &mut sraw).unwrap();
        let s_start = rx_start_us + 30_000;
        let s_end = s_start + 192 + (slen as u64) * 32;
        assert!(rcp
            .on_header_prefix(&sraw[..9], s_start, Some(slen))
            .is_some());
        let tx_count_before = rcp.hal().tx_log.len();
        rcp.pan_config_mut(Iid::Thread).unwrap().pan_id = 0xCAFE;
        assert_eq!(
            rcp.on_frame_received(&sraw[..slen], s_end),
            RxOutcome::DroppedPanFilter
        );
        assert_eq!(
            rcp.hal().tx_log.len(),
            tx_count_before,
            "stale ACK must NOT be transmitted after pan_id mutation"
        );
    }

    #[test]
    fn rcp_mac_key_rotation_and_u32_max_frame_counter_exhaustion() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let coord_ext: u64 = 0xCAFE_BABE_0000_0001;
        let child_ext: u64 = 0xCAFE_BABE_0000_0002;
        let key_n = [0x11u8; 16];
        let key_n1 = [0x22u8; 16];

        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
        }

        let make_rcp_mac_key = |key_id: u8, curr_key: &[u8; 16]| -> Vec<u8> {
            let mut p = Vec::with_capacity(2 + (2 + 16) * 3);
            p.push(1); // key_id_mode = 1
            p.push(key_id);
            for k in [&[0u8; 16], curr_key, &[0u8; 16]] {
                p.extend_from_slice(&16u16.to_le_bytes());
                p.extend_from_slice(k);
            }
            p
        };

        // Install KeyIndex N = 5 with key_n and frame_counter = 100.
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacKey),
                &make_rcp_mac_key(5, &key_n),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &100u32.to_le_bytes(),
        ))
        .unwrap();

        let make_sec_frame = |seq: u8, key_idx: u8| -> ([u8; 127], usize) {
            let fb = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: true,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Extended,
                    frame_version: FrameVersion::Ieee2015,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(seq),
                dst_pan_id: None,
                dst_addr: Addr::Extended(coord_ext),
                src_pan_id: None,
                src_addr: Addr::Extended(child_ext),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(key_idx),
                    frame_counter: Some(seq as u32),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: b"rotate",
            };
            let mut buf = [0u8; 127];
            let n = build_frame(&fb, &mut buf).unwrap();
            (buf, n)
        };

        // Enh-Ack #1 uses KeyIndex 5 and key_n, FC 100 -> 101.
        let (f1, l1) = make_sec_frame(1, 5);
        assert!(matches!(
            rcp.on_frame_received(&f1[..l1], 20_000),
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let ack1 = &rcp.hal().tx_log[0].frame;
        let parsed1 = parse_frame(ack1).unwrap();
        let aux1 = parsed1.aux_security.unwrap();
        assert_eq!(aux1.key_id, KeyIdentifier::KeyIndex(5));
        assert_eq!(aux1.frame_counter, Some(100));
        let nonce1 = build_nonce(coord_ext, 100, SecurityLevel::EncMic32);
        let mut empty = [];
        ccm_star_decrypt(
            &key_n,
            &nonce1,
            &ack1[..parsed1.mhr_len],
            &mut empty,
            parsed1.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 101);

        // Rotate key via RcpMacKey (0x0800): KeyIndex 5 -> 6, key_n -> key_n1.
        let resp2 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacKey),
                &make_rcp_mac_key(6, &key_n1),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp2.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );

        // Enh-Ack #2 must use KeyIndex 6 and key_n1 (NOT stale cached key_n!), FC 101 -> 102.
        let (f2, l2) = make_sec_frame(2, 6);
        assert!(matches!(
            rcp.on_frame_received(&f2[..l2], 30_000),
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let ack2 = &rcp.hal().tx_log[1].frame;
        let parsed2 = parse_frame(ack2).unwrap();
        let aux2 = parsed2.aux_security.unwrap();
        assert_eq!(aux2.key_id, KeyIdentifier::KeyIndex(6));
        assert_eq!(aux2.frame_counter, Some(101));
        let nonce2 = build_nonce(coord_ext, 101, SecurityLevel::EncMic32);
        assert!(
            ccm_star_decrypt(
                &key_n,
                &nonce2,
                &ack2[..parsed2.mhr_len],
                &mut empty,
                parsed2.mic,
                SecurityLevel::EncMic32,
            )
            .is_err(),
            "old key must NOT verify rotated Enh-Ack"
        );
        ccm_star_decrypt(
            &key_n1,
            &nonce2,
            &ack2[..parsed2.mhr_len],
            &mut empty,
            parsed2.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 102);

        // Exhaust frame counter at u32::MAX: neither allocate_tx_frame_counter nor Enh-Ack may wrap!
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &u32::MAX.to_le_bytes(),
        ))
        .unwrap();
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, u32::MAX);
        assert_eq!(rcp.allocate_tx_frame_counter(Iid::Thread), None);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, u32::MAX);

        let (f3, l3) = make_sec_frame(3, 6);
        assert!(rcp.on_header_prefix(&f3[..25], 40_000, Some(l3)).is_none());
        match rcp.on_frame_received(&f3[..l3], 42_000) {
            RxOutcome::Received {
                ack_sent,
                ack_was_enh,
                ..
            } => {
                assert!(
                    !ack_sent,
                    "u32::MAX FC exhaustion must suppress secured Enh-Ack"
                );
                assert!(!ack_was_enh);
            }
            other => panic!("expected Received without ACK, got {other:?}"),
        }
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            u32::MAX,
            "frame_counter must NEVER wrap around from u32::MAX"
        );
        assert_eq!(rcp.hal().tx_log.len(), 2);
    }

    #[test]
    fn csma_backoff_exhaustion_emits_spinel_cca_failure() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        rcp.hal_mut().cca_is_clear = false;

        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            0x0B,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &[0x41, 0x88, 0x01, 0x34, 0x12, 0x00, 0x00, 0xAA, 0xBB],
        ))
        .unwrap();

        let mut spinel_out = [0u8; 32];
        // Retries 1..=DEFAULT_MAX_CSMA_RETRIES (4) re-queue with backoff.
        for expected_retry in 1..=DEFAULT_MAX_CSMA_RETRIES {
            let (outcome, written) = rcp.poll_tx_with_spinel(&mut spinel_out);
            assert_eq!(
                outcome,
                TxPollOutcome::CcaRetryQueued {
                    iid: Iid::Zigbee,
                    retries: expected_retry,
                }
            );
            assert_eq!(written, None);
            // Advance clock to backoff deadline so the next poll attempts CCA again.
            let next_t = rcp.arbiter().backoff_until_us();
            rcp.hal_mut().now_us = next_t;
        }

        // 5th CCA failure exhausts max_csma_retries and emits SPINEL_STATUS_CCA_FAILURE.
        let (final_outcome, written) = rcp.poll_tx_with_spinel(&mut spinel_out);
        assert_eq!(
            final_outcome,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Zigbee,
                tid: 0x0B,
            }
        );
        let n = written.expect("ChannelAccessFailure must emit TX-done Spinel frame");
        let decoded = decode_spinel_frame(&spinel_out[..n]).unwrap();
        assert_eq!(decoded.header.iid, Iid::Zigbee);
        assert_eq!(decoded.header.tid, 0x0B);
        assert_eq!(decoded.cmd, SpinelCmd::PropValueIs);
        assert_eq!(decoded.prop, Some(SpinelProp::LastStatus));
        assert_eq!(decoded.payload, &[SPINEL_STATUS_CCA_FAILURE, 0, 0]);
        assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 0);
    }

    #[test]
    fn stream_raw_tx_ot_meta_encrypts_stamps_fc_mic_fcs_and_sets_header_updated() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let src_ext: u64 = 0xDEAD_BEEF_CAFE_0042;
        let dst_ext: u64 = 0x1122_3344_5566_7788;
        let initial_fc: u32 = 0x0000_0042;

        // Configure Thread PAN via Spinel (including RcpMacKey, RcpMacFrameCounter, Mac154Laddr, MacRawStreamEnabled).
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0xB18Fu16.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Laddr),
            &src_ext.to_be_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &initial_fc.to_le_bytes(),
        ))
        .unwrap();

        let mut key_payload = [0u8; 2 + (2 + 16) * 3];
        key_payload[0] = 1; // key_id_mode = KeyIndex
        key_payload[1] = 3; // key_id = 3
        key_payload[2..4].copy_from_slice(&16u16.to_le_bytes());
        key_payload[4..20].copy_from_slice(&[0xAA; 16]); // prev
        key_payload[20..22].copy_from_slice(&16u16.to_le_bytes());
        key_payload[22..38].copy_from_slice(&key); // curr
        key_payload[38..40].copy_from_slice(&16u16.to_le_bytes());
        key_payload[40..56].copy_from_slice(&[0xBB; 16]); // next
        let key_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacKey),
                &key_payload,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(key_resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );

        // Build plaintext IEEE 802.15.4-2015 secured frame with placeholder FC=0, 4-byte reserved MIC,
        // and garbage placeholder FCS (matching how otbr-agent sends unencrypted TX frames).
        let plaintext = b"thread-otbr-tx-sec-payload";
        let mut payload_with_mic_space = Vec::with_capacity(plaintext.len() + 4);
        payload_with_mic_space.extend_from_slice(plaintext);
        payload_with_mic_space.extend_from_slice(&[0u8; 4]);

        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x33),
            dst_pan_id: None,
            dst_addr: Addr::Extended(dst_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(src_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(3),
                frame_counter: Some(0), // placeholder to be stamped by RCP
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: &payload_with_mic_space,
        };
        let mut raw_tx = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw_tx).unwrap();
        // Corrupt trailing 2-byte FCS to prove RCP does not require valid input FCS and stamps a fresh one.
        raw_tx[raw_len - 2] = 0xDE;
        raw_tx[raw_len - 1] = 0xAD;

        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 3,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut spinel_payload = [0u8; 160];
        let sp_len =
            encode_stream_raw_tx(&raw_tx[..raw_len], &tx_meta, &mut spinel_payload).unwrap();
        let set_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &spinel_payload[..sp_len],
            ))
            .unwrap();
        assert!(set_resp.is_none());
        // Frame counter must have advanced monotonically from initial_fc -> initial_fc + 1.
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            initial_fc + 1
        );

        let mut tx_done = [0u8; 96];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 7,
            }
        );
        // AckReq=1 frame arms PendingAckWait; TX-done is emitted once matching ACK arrives.
        assert!(written.is_none());
        let tx_seq = rcp.hal().tx_log[0].frame[2];
        let mut ack_buf = [0u8; 64];
        let ack_len = ieee802154_core::frame::build_enh_ack(
            &ieee802154_core::frame::EnhAckParams {
                seq_num: Some(tx_seq),
                frame_pending: false,
                dst_pan_id: Some(0xB18F),
                dst_addr: Addr::Extended(src_ext),
                csl_ie: None,
                security: None,
                payload: &[],
            },
            &mut ack_buf,
        )
        .unwrap();
        let _ = rcp.on_frame_received(&ack_buf[..ack_len], 51_000);
        let (done_outcome, done_written) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            done_outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 7,
            }
        );
        let n = done_written.expect("Matched ACK must emit TX-done Spinel frame");
        let done_dec = decode_spinel_frame(&tx_done[..n]).unwrap();
        assert_eq!(done_dec.header.iid, Iid::Thread);
        assert_eq!(done_dec.header.tid, 7);
        assert_eq!(done_dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(done_dec.payload[..3], [SPINEL_STATUS_OK, 0, 1]);
        assert_eq!(
            &done_dec.payload[done_dec.payload.len() - 5..],
            &[3, 0x42, 0, 0, 0]
        );
        assert_eq!(rcp.last_tx_sec_meta(), (true, 3, 0x42));
        assert!(rcp.last_tx_header_updated());

        // Inspect transmitted on-air frame: valid FCS, stamped FC, encrypted payload, valid MIC.
        assert_eq!(rcp.hal().tx_log.len(), 1);
        let on_air = &rcp.hal().tx_log[0].frame;
        assert_eq!(on_air.len(), raw_len);

        let parsed = parse_frame(on_air).expect("on-air frame must have valid FCS and header");
        let aux = parsed.aux_security.expect("AuxSecurityHeader present");
        assert_eq!(aux.sec_level, SecurityLevel::EncMic32);
        assert_eq!(aux.frame_counter, Some(initial_fc));
        assert_eq!(aux.key_id, KeyIdentifier::KeyIndex(3));
        assert_eq!(parsed.payload.len(), plaintext.len());
        assert_eq!(parsed.mic.len(), 4);
        assert_ne!(parsed.payload, plaintext, "payload must be encrypted");

        // Decrypt with peer key and verify exact plaintext + MIC authentication.
        let nonce = build_nonce(src_ext, initial_fc, SecurityLevel::EncMic32);
        let aad = &on_air[..parsed.mhr_len];
        let mut decrypted = parsed.payload.to_vec();
        ccm_star_decrypt(
            &key,
            &nonce,
            aad,
            &mut decrypted,
            parsed.mic,
            SecurityLevel::EncMic32,
        )
        .expect("CCM* decryption and MIC verification must succeed");
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn stream_raw_tx_ot_meta_security_processed_preserves_payload_stamps_fcs_and_clears_header_updated(
    ) {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(20_000));
        let key = [0x77u8; 16];
        let src_ext: u64 = 0x1020_3040_5060_7080;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.ext_addr = src_ext;
            pan.enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 1;
            pan.frame_counter = 100;
            pan.stream_raw_ot_metadata = true;
        }

        // Pre-encrypted secured frame with arbitrary ciphertext + MIC bytes and invalid FCS placeholder.
        let pre_encrypted_body = [0xCA, 0xFE, 0xBA, 0xBE, 0x11, 0x22, 0x33, 0x44, 0x99, 0x88];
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
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x12),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(0x0400),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(77),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: &pre_encrypted_body,
        };
        let mut raw_tx = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw_tx).unwrap();
        let expected_fcs = [raw_tx[raw_len - 2], raw_tx[raw_len - 1]];
        // Replace FCS with zero placeholder as otbr-agent does before sending to RCP.
        raw_tx[raw_len - 2] = 0x00;
        raw_tx[raw_len - 1] = 0x00;

        let tx_meta = StreamRawTxMeta {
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
        let mut spinel_payload = [0u8; 160];
        let sp_len =
            encode_stream_raw_tx(&raw_tx[..raw_len], &tx_meta, &mut spinel_payload).unwrap();
        let set_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &spinel_payload[..sp_len],
            ))
            .unwrap();
        assert!(set_resp.is_none());
        // Frame counter must NOT be touched when is_security_processed = true.
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 100);

        let mut tx_done = [0u8; 64];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 9,
            }
        );
        let n = written.expect("Transmitted must emit TX-done Spinel frame");
        let done_dec = decode_spinel_frame(&tx_done[..n]).unwrap();
        assert_eq!(
            &done_dec.payload[..3],
            &[SPINEL_STATUS_OK, 0, 0],
            "header_updated must be 0 when security was already processed"
        );
        assert_eq!(
            done_dec.payload.len(),
            3 + ieee802154_core::spinel::STREAM_RAW_RX_META_OVERHEAD
        );
        assert!(!rcp.last_tx_header_updated());

        // On-air frame must preserve header & pre-encrypted payload verbatim and have valid FCS stamped.
        let on_air = &rcp.hal().tx_log[0].frame;
        assert_eq!(&on_air[..raw_len - 2], &raw_tx[..raw_len - 2]);
        assert_eq!(&on_air[raw_len - 2..raw_len], &expected_fcs);
        assert!(parse_frame(on_air).is_ok());
    }

    #[test]
    fn legacy_2006_mac_command_tx_security_keeps_cmd_id_in_aad() {
        use ieee802154_core::crc::verify_ieee802154_fcs;
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key: [u8; 16] = [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED,
            0xFE, 0x0F,
        ];
        let pan_id: u16 = 0xB18F;
        let src_ext: u64 = 0xDEAD_BEEF_CAFE_0101;
        let initial_fc: u32 = 0x0000_0055;

        // Configure Thread PAN via Spinel.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &pan_id.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Laddr),
            &src_ext.to_be_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &initial_fc.to_le_bytes(),
        ))
        .unwrap();

        let mut key_payload = [0u8; 2 + (2 + 16) * 3];
        key_payload[0] = 1; // key_id_mode = KeyIndex
        key_payload[1] = 2; // key_id = 2
        key_payload[2..4].copy_from_slice(&16u16.to_le_bytes());
        key_payload[4..20].copy_from_slice(&[0xAA; 16]); // prev
        key_payload[20..22].copy_from_slice(&16u16.to_le_bytes());
        key_payload[22..38].copy_from_slice(&key); // curr
        key_payload[38..40].copy_from_slice(&16u16.to_le_bytes());
        key_payload[40..56].copy_from_slice(&[0xBB; 16]); // next
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &key_payload,
        ))
        .unwrap();

        // Build IEEE 802.15.4-2006 secured MacCommand (Data Request = 0x04, empty cmd payload,
        // 4-byte placeholder MIC, 2-byte placeholder FCS).
        let payload_with_mic_space = [0x04u8, 0, 0, 0, 0];
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x17),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0x0401),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(2),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: &payload_with_mic_space,
        };
        let mut raw_tx = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw_tx).unwrap();
        raw_tx[raw_len - 2] = 0x00;
        raw_tx[raw_len - 1] = 0x00;

        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 3,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut spinel_payload = [0u8; 160];
        let sp_len =
            encode_stream_raw_tx(&raw_tx[..raw_len], &tx_meta, &mut spinel_payload).unwrap();
        let set_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &spinel_payload[..sp_len],
            ))
            .unwrap();
        assert!(set_resp.is_none());

        let mut tx_done = [0u8; 96];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 6,
            }
        );
        assert!(written.is_none());
        let ack = ieee802154_core::frame::build_imm_ack(0x17, false);
        let _ = rcp.on_frame_received(&ack, 61_000);
        let (done_out, done_written) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            done_out,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 6,
            }
        );
        assert!(done_written.is_some());

        let tx = &rcp.hal().tx_log[0].frame;
        assert!(verify_ieee802154_fcs(tx));
        let parsed = parse_frame(tx).expect("transmitted 2006 MacCommand must parse");
        assert_eq!(
            tx[parsed.mhr_len], 0x04,
            "2006 MacCommand ID must remain plaintext in AAD"
        );

        let nonce = build_nonce(src_ext, initial_fc, SecurityLevel::EncMic32);
        let aad = &tx[..parsed.mhr_len + 1];
        let mic = &tx[parsed.mhr_len + 1..tx.len() - 2];
        let mut empty_payload = [];
        ccm_star_decrypt(
            &key,
            &nonce,
            aad,
            &mut empty_payload,
            mic,
            SecurityLevel::EncMic32,
        )
        .expect("CCM* auth over MHR || CommandID with empty encrypted payload must succeed");
    }

    #[test]
    fn mac_raw_stream_disable_preserves_ot_metadata_and_src_match_ext_is_be() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let pan_id: u16 = 0xB18F;
        let ext: u64 = 0x0123_4567_89AB_CDEF;

        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &pan_id.to_le_bytes(),
        ))
        .unwrap();

        // Enable then disable raw stream (e.g. SED entering sleep): OT metadata framing must stay enabled.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ))
        .unwrap();
        assert!(rcp.pan_config(Iid::Thread).unwrap().stream_raw_ot_metadata);

        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[0],
        ))
        .unwrap();
        assert!(
            rcp.pan_config(Iid::Thread).unwrap().stream_raw_ot_metadata,
            "disabling MacRawStreamEnabled must preserve stream_raw_ot_metadata"
        );

        // Insert extended address in big-endian wire order (Spinel EUI-64 convention).
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &ext.to_be_bytes(),
        ))
        .unwrap();
        assert!(rcp
            .src_match()
            .contains(Iid::Thread, pan_id, MatchAddr::Ext(ext)));

        // Remove extended address in big-endian wire order.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueRemove,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &ext.to_be_bytes(),
        ))
        .unwrap();
        assert!(!rcp
            .src_match()
            .contains(Iid::Thread, pan_id, MatchAddr::Ext(ext)));
    }

    #[test]
    fn rcp_mac_key_prev_curr_next_rotation_and_wraparound_for_enh_ack_and_tx() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let pan_id: u16 = 0xB18F;
        let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let child_ext: u64 = 0x1122_3344_5566_7788;

        let prev_key = [0x11u8; 16];
        let curr_key = [0x22u8; 16];
        let next_key = [0x33u8; 16];

        // Configure Thread PAN via Spinel.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &pan_id.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Laddr),
            &coord_ext.to_be_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &100u32.to_le_bytes(),
        ))
        .unwrap();

        let set_mac_keys = |rcp: &mut MultipanRcp<MockRadioHal>,
                            key_id: u8,
                            prev: &[u8; 16],
                            curr: &[u8; 16],
                            next: &[u8; 16]| {
            let mut payload = [0u8; 2 + (2 + 16) * 3];
            payload[0] = 1; // key_id_mode = KeyIndex
            payload[1] = key_id;
            payload[2..4].copy_from_slice(&16u16.to_le_bytes());
            payload[4..20].copy_from_slice(prev);
            payload[20..22].copy_from_slice(&16u16.to_le_bytes());
            payload[22..38].copy_from_slice(curr);
            payload[38..40].copy_from_slice(&16u16.to_le_bytes());
            payload[40..56].copy_from_slice(next);
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    5,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::RcpMacKey),
                    &payload,
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_spinel_frame(resp.as_bytes()).unwrap().payload,
                &[SPINEL_STATUS_OK]
            );
        };

        let verify_enh_ack_for_key =
            |rcp: &mut MultipanRcp<MockRadioHal>, key_id: u8, expected_key: &[u8; 16], seq: u8| {
                let ts = rcp.hal().now_us + 2_000;
                let fb = FrameBuilder {
                    fcf: FrameControl {
                        frame_type: FrameType::Data,
                        security_enabled: true,
                        frame_pending: false,
                        ack_request: true,
                        pan_id_compression: true,
                        seq_num_suppression: false,
                        ie_present: false,
                        dst_addr_mode: AddrMode::Extended,
                        frame_version: FrameVersion::Ieee2015,
                        src_addr_mode: AddrMode::Extended,
                    },
                    seq_num: Some(seq),
                    dst_pan_id: None,
                    dst_addr: Addr::Extended(coord_ext),
                    src_pan_id: None,
                    src_addr: Addr::Extended(child_ext),
                    aux_security: Some(AuxSecurityHeader {
                        sec_level: SecurityLevel::EncMic32,
                        key_id: KeyIdentifier::KeyIndex(key_id),
                        frame_counter: Some(10),
                        asn_in_nonce: false,
                    }),
                    header_ies: &[],
                    payload: b"thread-rot-rx",
                };
                let mut raw = [0u8; 127];
                let len = build_frame(&fb, &mut raw).unwrap();
                let rx_end_us = ts + 192 + (len as u64) * 32;

                // Exercise BCMATCH with only 19 header bytes (before AuxSec arrives),
                // ensuring EOF detects key_id mismatch and rebuilds Enh-Ack with the matching key.
                let _ = rcp.on_header_prefix(&raw[..19], ts, Some(len));
                let before_tx = rcp.hal().tx_log.len();
                let outcome = rcp.on_frame_received(&raw[..len], rx_end_us);
                match outcome {
                    RxOutcome::Received {
                        ack_sent,
                        ack_was_enh,
                        ..
                    } => {
                        assert!(ack_sent, "Enh-Ack must be sent for key_id={key_id}");
                        assert!(ack_was_enh);
                    }
                    other => panic!("unexpected outcome: {other:?}"),
                }
                assert_eq!(rcp.hal().tx_log.len(), before_tx + 1);
                let enh_bytes = &rcp.hal().tx_log[before_tx].frame;
                let parsed = parse_frame(enh_bytes).unwrap();
                let aux = parsed.aux_security.unwrap();
                assert_eq!(aux.key_id, KeyIdentifier::KeyIndex(key_id));
                let fc = aux.frame_counter.unwrap();
                let nonce = build_nonce(coord_ext, fc, SecurityLevel::EncMic32);
                let mut empty = [];
                ccm_star_decrypt(
                    expected_key,
                    &nonce,
                    &enh_bytes[..parsed.mhr_len],
                    &mut empty,
                    parsed.mic,
                    SecurityLevel::EncMic32,
                )
                .expect("Enh-Ack MIC must verify under expected rotation key");
                rcp.hal_mut().now_us = rx_end_us + 5_000;
            };

        let verify_tx_for_key =
            |rcp: &mut MultipanRcp<MockRadioHal>, key_id: u8, expected_key: &[u8; 16], seq: u8| {
                let plaintext = b"thread-rot-tx-payload";
                let mut payload_with_mic = Vec::with_capacity(plaintext.len() + 4);
                payload_with_mic.extend_from_slice(plaintext);
                payload_with_mic.extend_from_slice(&[0u8; 4]);

                let fb = FrameBuilder {
                    fcf: FrameControl {
                        frame_type: FrameType::Data,
                        security_enabled: true,
                        frame_pending: false,
                        ack_request: true,
                        pan_id_compression: true,
                        seq_num_suppression: false,
                        ie_present: false,
                        dst_addr_mode: AddrMode::Extended,
                        frame_version: FrameVersion::Ieee2015,
                        src_addr_mode: AddrMode::Extended,
                    },
                    seq_num: Some(seq),
                    dst_pan_id: None,
                    dst_addr: Addr::Extended(child_ext),
                    src_pan_id: None,
                    src_addr: Addr::Extended(coord_ext),
                    aux_security: Some(AuxSecurityHeader {
                        sec_level: SecurityLevel::EncMic32,
                        key_id: KeyIdentifier::KeyIndex(key_id),
                        frame_counter: Some(0),
                        asn_in_nonce: false,
                    }),
                    header_ies: &[],
                    payload: &payload_with_mic,
                };
                let mut raw_tx = [0u8; 127];
                let raw_len = build_frame(&fb, &mut raw_tx).unwrap();
                let tx_meta = StreamRawTxMeta {
                    channel: 15,
                    max_csma_backoffs: 4,
                    max_frame_retries: 0,
                    csma_ca_enabled: true,
                    is_header_updated: false,
                    is_a_retransmit: false,
                    is_security_processed: false,
                    tx_delay_us: 0,
                    tx_delay_base_time_us: 0,
                };
                let mut sp_buf = [0u8; 160];
                let sp_len =
                    encode_stream_raw_tx(&raw_tx[..raw_len], &tx_meta, &mut sp_buf).unwrap();
                let resp = rcp
                    .handle_spinel_frame(&spinel_cmd(
                        Iid::Thread,
                        7,
                        SpinelCmd::PropValueSet,
                        Some(SpinelProp::StreamRaw),
                        &sp_buf[..sp_len],
                    ))
                    .unwrap();
                assert!(resp.is_none());

                let before_tx = rcp.hal().tx_log.len();
                let mut tx_done = [0u8; 96];
                let (outcome, _) = rcp.poll_tx_with_spinel(&mut tx_done);
                assert!(matches!(outcome, TxPollOutcome::Transmitted { .. }));
                let on_air = &rcp.hal().tx_log[before_tx].frame;
                let tx_seq = on_air[2];
                let parsed = parse_frame(on_air).unwrap();
                let aux = parsed.aux_security.unwrap();
                assert_eq!(aux.key_id, KeyIdentifier::KeyIndex(key_id));
                let fc = aux.frame_counter.unwrap();
                let nonce = build_nonce(coord_ext, fc, SecurityLevel::EncMic32);
                let mut decrypted = parsed.payload.to_vec();
                ccm_star_decrypt(
                    expected_key,
                    &nonce,
                    &on_air[..parsed.mhr_len],
                    &mut decrypted,
                    parsed.mic,
                    SecurityLevel::EncMic32,
                )
                .expect("TX frame must decrypt under expected rotation key");
                assert_eq!(decrypted.as_slice(), plaintext);
                // Complete PendingAckWait with matching 2015 Enh-Ack and drain TX-done before next TX.
                let mut ack_buf = [0u8; 64];
                let ack_len = ieee802154_core::frame::build_enh_ack(
                    &ieee802154_core::frame::EnhAckParams {
                        seq_num: Some(tx_seq),
                        frame_pending: false,
                        dst_pan_id: Some(pan_id),
                        dst_addr: Addr::Extended(coord_ext),
                        csl_ie: None,
                        security: None,
                        payload: &[],
                    },
                    &mut ack_buf,
                )
                .unwrap();
                let ack_ts = rcp.hal().now_us() + 1_000;
                let _ = rcp.on_frame_received(&ack_buf[..ack_len], ack_ts);
                let (_, ack_done) = rcp.poll_tx_with_spinel(&mut tx_done);
                assert!(ack_done.is_some());
                // Advance mock clock past active TX airtime before next TX.
                rcp.hal_mut().now_us += 10_000;
            };

        // 1. Standard rotation window: key_id = 2 -> prev = 1, curr = 2, next = 3.
        set_mac_keys(&mut rcp, 2, &prev_key, &curr_key, &next_key);
        {
            let pan = rcp.pan_config(Iid::Thread).unwrap();
            assert_eq!(pan.key_for_id(1), Some(&prev_key));
            assert_eq!(pan.key_for_id(2), Some(&curr_key));
            assert_eq!(pan.key_for_id(3), Some(&next_key));
            assert_eq!(pan.key_for_id(4), None);
        }
        verify_enh_ack_for_key(&mut rcp, 1, &prev_key, 0x10);
        verify_enh_ack_for_key(&mut rcp, 2, &curr_key, 0x11);
        verify_enh_ack_for_key(&mut rcp, 3, &next_key, 0x12);
        verify_tx_for_key(&mut rcp, 1, &prev_key, 0x20);
        verify_tx_for_key(&mut rcp, 2, &curr_key, 0x21);
        verify_tx_for_key(&mut rcp, 3, &next_key, 0x22);

        // Unknown key_id = 4 must reject TX with INVALID_STATE without advancing frame_counter.
        let fc_before = rcp.pan_config(Iid::Thread).unwrap().frame_counter;
        let bad_fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x23),
            dst_pan_id: None,
            dst_addr: Addr::Extended(child_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(coord_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(4),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: &[0xAA, 0xBB, 0, 0, 0, 0],
        };
        let mut raw_bad = [0u8; 127];
        let bad_len = build_frame(&bad_fb, &mut raw_bad).unwrap();
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp_bad = [0u8; 160];
        let sp_bad_len = encode_stream_raw_tx(&raw_bad[..bad_len], &tx_meta, &mut sp_bad).unwrap();
        let bad_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                8,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp_bad[..sp_bad_len],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(bad_resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_DROPPED, 0, 0]
        );
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            fc_before
        );

        // 2. Wraparound at lower boundary: key_id = 1 -> prev = 128, curr = 1, next = 2.
        assert_eq!(prev_mac_key_id(1), 128);
        assert_eq!(next_mac_key_id(1), 2);
        set_mac_keys(&mut rcp, 1, &prev_key, &curr_key, &next_key);
        verify_enh_ack_for_key(&mut rcp, 128, &prev_key, 0x30);
        verify_enh_ack_for_key(&mut rcp, 1, &curr_key, 0x31);
        verify_enh_ack_for_key(&mut rcp, 2, &next_key, 0x32);
        verify_tx_for_key(&mut rcp, 128, &prev_key, 0x33);

        // 3. Wraparound at upper boundary: key_id = 128 -> prev = 127, curr = 128, next = 1.
        assert_eq!(prev_mac_key_id(128), 127);
        assert_eq!(next_mac_key_id(128), 1);
        set_mac_keys(&mut rcp, 128, &prev_key, &curr_key, &next_key);
        verify_enh_ack_for_key(&mut rcp, 127, &prev_key, 0x40);
        verify_enh_ack_for_key(&mut rcp, 128, &curr_key, 0x41);
        verify_enh_ack_for_key(&mut rcp, 1, &next_key, 0x42);
        verify_tx_for_key(&mut rcp, 1, &next_key, 0x43);

        // 4. SoftResetIid clears prev/curr/next keys.
        rcp.soft_reset_iid(Iid::Thread);
        let pan = rcp.pan_config(Iid::Thread).unwrap();
        assert_eq!(pan.security_key, None);
        assert_eq!(pan.security_key_prev, None);
        assert_eq!(pan.security_key_next, None);
    }

    #[test]
    fn tx_cca_failure_and_hal_error_report_failed_frame_key_id_and_frame_counter() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key5 = [0x55u8; 16];
        let key6 = [0x66u8; 16];
        let src_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let dst_ext: u64 = 0x1122_3344_5566_7788;

        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.ext_addr = src_ext;
            pan.enabled = true;
            pan.security_key = Some(key5);
            pan.security_key_next = Some(key6);
            pan.key_index = 5;
            pan.frame_counter = 0x0000_0100;
            pan.stream_raw_ot_metadata = true;
        }

        let enqueue_secured = |rcp: &mut MultipanRcp<MockRadioHal>,
                               tid: u8,
                               key_id: u8,
                               seq: u8,
                               max_csma_backoffs: u8| {
            let mut payload = b"cca-sec-test".to_vec();
            payload.extend_from_slice(&[0u8; 4]);
            let fb = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: true,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Extended,
                    frame_version: FrameVersion::Ieee2015,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(seq),
                dst_pan_id: None,
                dst_addr: Addr::Extended(dst_ext),
                src_pan_id: None,
                src_addr: Addr::Extended(src_ext),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(key_id),
                    frame_counter: Some(0),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &payload,
            };
            let mut raw = [0u8; 127];
            let raw_len = build_frame(&fb, &mut raw).unwrap();
            let meta = StreamRawTxMeta {
                channel: 15,
                max_csma_backoffs,
                max_frame_retries: 0,
                csma_ca_enabled: true,
                is_header_updated: false,
                is_a_retransmit: false,
                is_security_processed: false,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            };
            let mut sp = [0u8; 160];
            let sp_len = encode_stream_raw_tx(&raw[..raw_len], &meta, &mut sp).unwrap();
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    tid,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::StreamRaw),
                    &sp[..sp_len],
                ))
                .unwrap();
            assert!(resp.is_none());
        };

        // 1. First secured TX succeeds with (key_id=5, fc=0x100) so stale state is non-zero.
        enqueue_secured(&mut rcp, 1, 5, 0x10, 0);
        let mut tx_done = [0u8; 64];
        let (out1, len1) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 1
            }
        );
        assert!(len1.is_some());
        assert_eq!(rcp.last_tx_sec_meta(), (true, 5, 0x0000_0100));

        // 2. Second secured TX (key_id=6, fc=0x101) hits CCA failure (retries exhausted).
        //    Must report (key_id=6, fc=0x101), NOT (0, 0) and NOT stale (5, 0x100)!
        rcp.hal_mut().now_us += 10_000;
        rcp.hal_mut().cca_is_clear = false;
        enqueue_secured(&mut rcp, 2, 6, 0x11, 0);
        let (out2, len2) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out2,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Thread,
                tid: 2,
            }
        );
        let n2 = len2.expect("ChannelAccessFailure must emit TX-done Spinel frame");
        let dec2 = decode_spinel_frame(&tx_done[..n2]).unwrap();
        assert_eq!(dec2.header.iid, Iid::Thread);
        assert_eq!(dec2.header.tid, 2);
        assert_eq!(dec2.prop, Some(SpinelProp::LastStatus));
        assert_eq!(dec2.payload[..3], [SPINEL_STATUS_CCA_FAILURE, 0, 1]);
        assert_eq!(
            &dec2.payload[dec2.payload.len() - 5..],
            &[6, 0x01, 0x01, 0x00, 0x00]
        );
        assert_eq!(rcp.last_tx_sec_meta(), (true, 6, 0x0000_0101));

        // 3. Third secured TX (key_id=6, fc=0x102) hits non-RadioBusy HalError.
        //    Must report (key_id=6, fc=0x102) in TX-done Spinel frame.
        rcp.hal_mut().cca_is_clear = true;
        rcp.hal_mut().force_tx_err = Some(HalError::TxDeadlineMissed);
        enqueue_secured(&mut rcp, 3, 6, 0x12, 0);
        let (out3, len3) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out3,
            TxPollOutcome::HalError {
                iid: Iid::Thread,
                tid: 3,
                err: HalError::TxDeadlineMissed,
            }
        );
        let n3 = len3.expect("non-RadioBusy HalError must emit TX-done Spinel frame");
        let dec3 = decode_spinel_frame(&tx_done[..n3]).unwrap();
        // Found on real ZBT-2 hardware (2026-12-05): OpenThread SubMac::HandleTransmitDone()
        // asserts `false` (SIGABRT) on SPINEL_STATUS_FAILURE (OT_ERROR_FAILED), so all
        // terminal TX HAL errors map to SPINEL_STATUS_CCA_FAILURE.
        assert_eq!(dec3.payload[..3], [SPINEL_STATUS_CCA_FAILURE, 0, 1]);
        assert_eq!(
            &dec3.payload[dec3.payload.len() - 5..],
            &[6, 0x02, 0x01, 0x00, 0x00]
        );
        assert_eq!(rcp.last_tx_sec_meta(), (true, 6, 0x0000_0102));

        // 4. Subsequent unencrypted TX (`header_updated == false`) resets metadata to (false, 0, 0).
        rcp.hal_mut().force_tx_err = None;
        rcp.hal_mut().cca_is_clear = false;
        let plain_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 0,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp_plain = [0u8; 64];
        let sp_plain_len = encode_stream_raw_tx(
            &[0x01, 0x08, 0x01, 0xAA, 0xBB, 0x00, 0x00],
            &plain_meta,
            &mut sp_plain,
        )
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &sp_plain[..sp_plain_len],
        ))
        .unwrap();
        let (out4, _) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out4,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Thread,
                tid: 4,
            }
        );
        assert_eq!(rcp.last_tx_sec_meta(), (false, 0, 0));
    }

    #[test]
    fn scheduled_thread_stream_raw_tx_uses_high_priority_and_defers_overlapping_zigbee() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

        // Enqueue a scheduled Thread CSL TX via StreamRaw (`tx_delay_us = 3_000` -> tx_time = 13_000).
        let th_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: true,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 3_000,
            tx_delay_base_time_us: 10_000,
        };
        let mut sp_th = [0u8; 64];
        let sp_th_len = encode_stream_raw_tx(
            &[0x41, 0xD8, 0x01, 0x11, 0x22, 0x33, 0x44],
            &th_meta,
            &mut sp_th,
        )
        .unwrap();
        let resp_th = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp_th[..sp_th_len],
            ))
            .unwrap();
        assert!(resp_th.is_none());

        // Enqueue a concurrent long (120-byte, ~4.84 ms airtime) immediate Zigbee frame that
        // would overrun Thread's 13_000 us scheduled CSL TX deadline if allowed to transmit at 10_000.
        let mut zb_frame = [0xAAu8; 120];
        zb_frame[0] = 0x61; // Data frame with ACK requested
        zb_frame[1] = 0x88;
        let resp_zb = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &zb_frame,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp_zb.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );

        // At t = 10_000, Zigbee MUST be deferred (`ScheduledWait` for Thread's 13_000 us deadline)
        // so it does not overrun Thread's CSL deadline, without burning Zigbee CSMA retries.
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::ScheduledWait {
                iid: Iid::Thread,
                tx_time_us: 13_000,
            }
        );
        assert!(rcp.hal().tx_log.is_empty());
        assert_eq!(rcp.arbiter().peek_zigbee().unwrap().csma_retries, 0);

        // At t = 13_000, Thread scheduled TX fires on time.
        rcp.hal_mut().now_us = 13_000;
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 1,
            }
        );
        assert_eq!(rcp.hal().tx_log.len(), 1);
        assert_eq!(rcp.hal().tx_log[0].tx_time_us, Some(13_000));

        // After Thread TX completes, the deferred Zigbee frame transmits cleanly.
        rcp.hal_mut().now_us = 25_000;
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 2,
            }
        );
        assert_eq!(rcp.hal().tx_log.len(), 2);
    }

    #[test]
    fn on_frame_received_rejects_oversized_130_byte_valid_fcs_frame_without_acking() {
        use ieee802154_core::crc::ieee802154_fcs;

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        {
            let pan = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            pan.pan_id = 0x1234;
            pan.short_addr = 0x0000;
            pan.enabled = true;
        }

        // Construct a 130-byte (> MAX_PSDU_LEN = 127) unicast Data frame with Ack Request=1
        // and a valid trailing IEEE 802.15.4 CRC-16 FCS.
        let mut oversized = [0u8; 130];
        // FCF: Data (1), AckReq (0x20), PanIdComp (0x40) -> 0x61; DstShort|SrcShort|2006 -> 0x98
        oversized[0] = 0x61;
        oversized[1] = 0x98;
        oversized[2] = 0x42; // seq_num
        oversized[3..5].copy_from_slice(&0x1234u16.to_le_bytes()); // dst PAN
        oversized[5..7].copy_from_slice(&0x0000u16.to_le_bytes()); // dst short
        oversized[7..9].copy_from_slice(&0xABCDu16.to_le_bytes()); // src short
        oversized[9..128].fill(0x5A);
        let fcs = ieee802154_fcs(&oversized[..128]);
        oversized[128..130].copy_from_slice(&fcs.to_le_bytes());

        // Even if BCMATCH had previously prepared a pending ACK plan, oversized EOF must
        // clear it, emit 0 ACK bytes on air, and return DroppedInvalidFrame.
        let _ = rcp.on_header_prefix(&oversized[..9], 50_000, Some(127));
        let outcome = rcp.on_frame_received(&oversized, 54_256);
        assert_eq!(outcome, RxOutcome::DroppedInvalidFrame);
        assert!(
            rcp.hal().tx_log.is_empty(),
            "oversized frame must NEVER be ACKed on air"
        );
        assert_eq!(rcp.telemetry().imm_acks_sent, 0);
        assert_eq!(rcp.telemetry().rx_frames, 0);
        assert_eq!(rcp.telemetry().fcs_drops, 0);
    }

    #[test]
    fn poll_tx_with_spinel_short_buffer_returns_none_when_header_updated() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key = [0x42u8; 16];
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = 0x1122_3344_5566_7788;
            pan.enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 3;
            pan.frame_counter = 0x0000_0200;
            pan.stream_raw_ot_metadata = true;
        }

        let fb = FrameBuilder {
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
            seq_num: Some(0x21),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1234),
            src_pan_id: None,
            src_addr: Addr::Short(0x0400),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(3),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"hello\0\0\0\0",
        };
        let mut raw = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw).unwrap();
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 0,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp_buf = [0u8; 160];
        let sp_len = encode_stream_raw_tx(&raw[..raw_len], &tx_meta, &mut sp_buf).unwrap();
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp_buf[..sp_len],
            ))
            .unwrap();
        assert!(resp.is_none());

        // 16-byte buffer is >= 6 but < 6 + STREAM_RAW_RX_META_OVERHEAD + 5:
        // must return (Transmitted, None) and leave out_spinel completely untouched.
        let mut short_buf = [0xEEu8; 16];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut short_buf);
        assert_eq!(
            outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 7,
            }
        );
        assert_eq!(written, None);
        assert_eq!(short_buf, [0xEEu8; 16]);
        assert_eq!(rcp.last_tx_sec_meta(), (true, 3, 0x0000_0200));
    }

    #[test]
    fn ssed_csl_spinel_props_stamp_enh_ack_ie_and_defer_zigbee_tx() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
        let key: [u8; 16] = [
            0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45,
            0x23, 0x01,
        ];
        let ssed_ext: u64 = 0xAA11_2233_4455_6677;
        let parent_ext: u64 = 0xBB88_99AA_BBCC_DDEE;

        // Configure Thread SSED PAN & Zigbee sibling PAN on shared channel 15.
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0xB18Fu16.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &0x0401u16.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Laddr),
            &ssed_ext.to_be_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Zigbee,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0x1234u16.to_le_bytes(),
        ))
        .unwrap();

        // Install Thread MAC security key + initial frame counter.
        let mut key_payload = [0u8; 21];
        key_payload[0] = 2; // key_index
        key_payload[1..17].copy_from_slice(&key);
        key_payload[17..21].copy_from_slice(&0x0000_0050u32.to_le_bytes());
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacSecurityKey),
                &key_payload,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );

        // 1. UpdateCslSampleTime (u32 LE = 200_000 us) populates pan.csl_phase_ref_us.
        let sample_time_u32: u32 = 200_000;
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpUpdateCslSampleTime),
                &sample_time_u32.to_le_bytes(),
            ))
            .unwrap()
            .unwrap();
        let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(dec.prop, Some(SpinelProp::RcpUpdateCslSampleTime));
        assert_eq!(dec.payload, &sample_time_u32.to_le_bytes());
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().csl_phase_ref_us,
            200_000
        );

        // 2. EnableCsl (csl_period = 3125 -> 500 ms in 160 us units) populates pan.csl_period
        //    and reserves the upcoming CSL sample window.
        let csl_period: u16 = 3125;
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &csl_period.to_le_bytes(),
            ))
            .unwrap()
            .unwrap();
        let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(dec.prop, Some(SpinelProp::RcpEnableCsl));
        assert_eq!(dec.payload, &csl_period.to_le_bytes());
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().csl_period, 3125);

        // Verify standard ThreadCslPeriod / ThreadCslTimeout / ThreadCslChannel GET/SET.
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                7,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::ThreadCslPeriod),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &(3125u32 * 160).to_le_bytes()
        );
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                8,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::ThreadCslTimeout),
                &30u32.to_le_bytes(),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &30u32.to_le_bytes()
        );
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::ThreadCslChannel),
                &[15u8],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &[15u8]
        );

        // 3. ReceiveAt (SPINEL_PROP_MAC_RX_AT, format XLC: when=110_000, dur=4_000, ch=15)
        //    reserves [110_000, 114_000) in arbiter so overlapping Zigbee TX is deferred.
        let rx_when_us: u64 = 110_000;
        let rx_duration_us: u32 = 4_000;
        let mut rx_at_payload = [0u8; 13];
        rx_at_payload[0..8].copy_from_slice(&rx_when_us.to_le_bytes());
        rx_at_payload[8..12].copy_from_slice(&rx_duration_us.to_le_bytes());
        rx_at_payload[12] = 15;
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                10,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRxAt),
                &rx_at_payload,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );

        // Verify an incoming secured IEEE 802.15.4-2015 frame from parent -> SSED gets an
        // encrypted Enh-Ack stamped with the exact CSL IE (csl_period=3125, csl_phase).
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x33),
            dst_pan_id: None,
            dst_addr: Addr::Extended(ssed_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(parent_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(2),
                frame_counter: Some(9),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"csl-parent-to-ssed",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();

        let rx_start_us = 104_000;
        let rx_end_us = rx_start_us + 192 + (len as u64) * 32;
        let ack_mhr_tx_us = rx_end_us + 192 + 192;
        let expected_csl_phase = ((200_000 - ack_mhr_tx_us) / 160) as u16;

        let plan = rcp
            .on_header_prefix(&raw[..19], rx_start_us, Some(len))
            .unwrap();
        assert!(plan.is_enh_ack);
        assert_eq!(plan.csl_phase, Some(expected_csl_phase));

        match rcp.on_frame_received(&raw[..len], rx_end_us) {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ..
            } => {
                assert_eq!(iid, Iid::Thread);
                assert!(ack_sent);
                assert!(ack_was_enh);
            }
            other => panic!("unexpected RxOutcome: {other:?}"),
        }

        let enh_bytes = &rcp.hal().tx_log[0].frame;
        let parsed = parse_frame(enh_bytes).unwrap();
        assert_eq!(
            parsed.csl_ie,
            Some(CslIe {
                csl_phase: expected_csl_phase,
                csl_period: 3125,
            })
        );
        let nonce = build_nonce(ssed_ext, 0x0000_0050, SecurityLevel::EncMic32);
        let mut empty_payload = [];
        ccm_star_decrypt(
            &key,
            &nonce,
            &enh_bytes[..parsed.mhr_len],
            &mut empty_payload,
            parsed.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();

        // 4. Queue a 100-byte Zigbee TX (airtime = 100 * 32 + 1000 = 4200 us) at t = 108_000:
        //    tx_end = 112_200 overlaps ReceiveAt window [110_000, 114_000) -> MUST defer!
        rcp.hal_mut().now_us = 108_000;
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &[0xCC; 100],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );

        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: 114_000,
            }
        );
        assert!(rcp.telemetry().csl_deferrals > 0);
        assert_eq!(rcp.arbiter().peek_zigbee().unwrap().csma_retries, 0);

        // Once clock advances past ReceiveAt window (t = 114_000), Zigbee TX proceeds cleanly.
        rcp.hal_mut().now_us = 114_000;
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 2,
            }
        );
    }

    #[test]
    fn mac_rx_at_12_consecutive_calls_prune_expired_csl_windows_without_poll_next() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Call SPINEL_PROP_MAC_RX_AT 12 consecutive times across advancing timestamps
        // (exceeding MAX_CSL_WINDOWS = 8) without ever calling poll_next() / poll_tx().
        // Each window is [now + 1_000, now + 3_000); advancing now by 10_000 us per step
        // ensures prior windows have expired and must be pruned before reserving the next.
        let mut last_when_us = 0u64;
        let duration_us: u32 = 2_000;
        for i in 0..12u64 {
            let now_us = 10_000 + i * 10_000;
            rcp.hal_mut().now_us = now_us;
            let when_us = now_us + 1_000;
            last_when_us = when_us;

            let mut payload = [0u8; 13];
            payload[0..8].copy_from_slice(&when_us.to_le_bytes());
            payload[8..12].copy_from_slice(&duration_us.to_le_bytes());
            payload[12] = 15;

            let tid = ((i as u8) % 15) + 1;
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    tid,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::MacRxAt),
                    &payload,
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_spinel_frame(resp.as_bytes()).unwrap().payload,
                &[SPINEL_STATUS_OK],
                "MacRxAt call {} must prune expired CSL windows and succeed (not SPINEL_STATUS_NOMEM)",
                i + 1
            );
        }

        // Verify the 12th reserved CSL window [last_when_us, last_when_us + duration_us) is active
        // by enqueueing an overlapping Zigbee frame and confirming local deferral.
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &[0xCC; 100],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: last_when_us + u64::from(duration_us),
            }
        );
    }

    #[test]
    fn rcp_enable_csl_12_byte_updates_short_and_ext_addr() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let pan_id = 0x1234u16;
        let local_short = 0x1001u16;
        let local_ext = 0xAABB_CCDD_EEFF_0011u64;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = pan_id;
            pan.short_addr = local_short;
            pan.ext_addr = local_ext;
            pan.enabled = true;
            pan.csl_phase_ref_us = 20_000;
        }

        // Initial CSL state before 12-byte RcpEnableCsl.
        let pan_before = rcp.pan_config(Iid::Thread).unwrap();
        assert_eq!(pan_before.csl_period, 0);
        assert_eq!(pan_before.short_addr, local_short);
        assert_eq!(pan_before.ext_addr, local_ext);
        assert_eq!(pan_before.csl_peer_short_addr, 0xFFFF);
        assert_eq!(pan_before.csl_peer_ext_addr, 0);

        // Build 12-byte RcpEnableCsl payload:
        // [csl_period: u16 LE, peer_short_addr: u16 LE, peer_ext_addr: E (8 bytes BE)]
        let csl_period: u16 = 3125;
        let peer_short: u16 = 0x4801;
        let peer_ext: u64 = 0x1122_3344_5566_7788;
        let mut payload = [0u8; 12];
        payload[0..2].copy_from_slice(&csl_period.to_le_bytes());
        payload[2..4].copy_from_slice(&peer_short.to_le_bytes());
        payload[4..12].copy_from_slice(&peer_ext.to_be_bytes());

        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &payload,
            ))
            .unwrap()
            .unwrap();
        let decoded = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(decoded.header.iid, Iid::Thread);
        assert_eq!(decoded.cmd, SpinelCmd::PropValueIs);
        assert_eq!(decoded.prop, Some(SpinelProp::RcpEnableCsl));
        assert_eq!(decoded.payload, &csl_period.to_le_bytes());

        // Local short_addr / ext_addr MUST be preserved; CSL peer filter fields updated.
        let pan_after = rcp.pan_config(Iid::Thread).unwrap();
        assert_eq!(pan_after.csl_period, csl_period);
        assert_eq!(pan_after.short_addr, local_short);
        assert_eq!(pan_after.ext_addr, local_ext);
        assert_eq!(pan_after.csl_peer_short_addr, peer_short);
        assert_eq!(pan_after.csl_peer_ext_addr, peer_ext);

        let build_2015_rx = |src_addr: Addr, seq: u8| -> ([u8; 48], usize) {
            let mut buf = [0u8; 48];
            let len = build_frame(
                &FrameBuilder {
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
                        src_addr_mode: src_addr.mode(),
                    },
                    seq_num: Some(seq),
                    dst_pan_id: Some(pan_id),
                    dst_addr: Addr::Short(local_short),
                    src_pan_id: None,
                    src_addr,
                    aux_security: None,
                    header_ies: &[],
                    payload: &[0xDE, 0xAD],
                },
                &mut buf,
            )
            .unwrap();
            (buf, len)
        };

        // Frame from matching peer short address -> Enh-Ack includes CSL IE.
        let (rx_match_short, len_ms) = build_2015_rx(Addr::Short(peer_short), 10);
        let out_ms = rcp.on_frame_received(&rx_match_short[..len_ms], 12_000);
        assert!(matches!(
            out_ms,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let ack_ms = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        assert_eq!(ack_ms.csl_ie.map(|ie| ie.csl_period), Some(csl_period));

        // Frame from matching peer ext address -> Enh-Ack includes CSL IE.
        let (rx_match_ext, len_me) = build_2015_rx(Addr::Extended(peer_ext), 11);
        let out_me = rcp.on_frame_received(&rx_match_ext[..len_me], 13_000);
        assert!(matches!(
            out_me,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let ack_me = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        assert_eq!(ack_me.csl_ie.map(|ie| ie.csl_period), Some(csl_period));

        // Frame from non-matching peer -> Enh-Ack omits CSL IE.
        let (rx_other, len_o) = build_2015_rx(Addr::Short(0x9999), 12);
        let out_o = rcp.on_frame_received(&rx_other[..len_o], 14_000);
        assert!(matches!(
            out_o,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let ack_o = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        assert_eq!(ack_o.csl_ie, None);

        // 12-byte disable (0, 0xFFFF, 0) clears CSL peer filter while preserving local addresses.
        let mut disable_payload = [0u8; 12];
        disable_payload[0..2].copy_from_slice(&0u16.to_le_bytes());
        disable_payload[2..4].copy_from_slice(&0xFFFFu16.to_le_bytes());
        disable_payload[4..12].copy_from_slice(&0u64.to_be_bytes());
        let resp_dis = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &disable_payload,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp_dis.as_bytes()).unwrap().payload,
            &0u16.to_le_bytes()
        );
        let pan_dis = rcp.pan_config(Iid::Thread).unwrap();
        assert_eq!(pan_dis.csl_period, 0);
        assert_eq!(pan_dis.short_addr, local_short);
        assert_eq!(pan_dis.ext_addr, local_ext);
        assert_eq!(pan_dis.csl_peer_short_addr, 0xFFFF);
        assert_eq!(pan_dis.csl_peer_ext_addr, 0);

        // Subsequent 2-byte RcpEnableCsl with unset peer filter emits CSL IE for any peer.
        let resp_2b = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &csl_period.to_le_bytes(),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp_2b.as_bytes()).unwrap().payload,
            &csl_period.to_le_bytes()
        );
        let (rx_any, len_a) = build_2015_rx(Addr::Short(0x9999), 13);
        let out_a = rcp.on_frame_received(&rx_any[..len_a], 15_000);
        assert!(matches!(
            out_a,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let ack_a = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        assert_eq!(ack_a.csl_ie.map(|ie| ie.csl_period), Some(csl_period));
    }

    #[test]
    fn max_csma_retries_u8_max_exhausts_cleanly_on_256th_cca_failure() {
        let mut arb: TxArbiter<4> = TxArbiter::new();
        arb.enqueue_raw_with_csma(
            Iid::Thread,
            TxPriority::Normal,
            &[0x41; 20],
            None,
            11,
            true,
            u8::MAX,
        )
        .unwrap();

        let mut t = 1_000u64;
        for expected_retry in 1..=u8::MAX {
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

        // 256th CCA failure MUST return RetriesExhausted instead of saturating at 255 forever.
        let final_req = match arb.poll_next(t) {
            ArbiterDecision::Transmit(r) => r,
            other => panic!("256th attempt: expected Transmit, got {other:?}"),
        };
        assert_eq!(final_req.csma_retries, u8::MAX);
        assert_eq!(
            arb.on_cca_failure_at(final_req, t),
            CcaFailureOutcome::RetriesExhausted {
                iid: Iid::Thread,
                tid: 11,
            }
        );
        assert_eq!(arb.poll_next(t + 10_000), ArbiterDecision::Idle);
    }

    #[test]
    fn mac_csl_window_reserve_expires_stale_windows_without_tx_poll() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Reserve all 8 CSL window slots without ever polling TX.
        for i in 0..8u64 {
            let start_us = 12_000 + i * 3_000;
            let end_us = start_us + 2_000;
            let mut win_payload = [0u8; 16];
            win_payload[0..8].copy_from_slice(&start_us.to_le_bytes());
            win_payload[8..16].copy_from_slice(&end_us.to_le_bytes());
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    (i as u8) + 1,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::MacCslWindowReserve),
                    &win_payload,
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_spinel_frame(resp.as_bytes()).unwrap().payload,
                &[SPINEL_STATUS_OK]
            );
        }

        // Advance time past all 8 windows without calling `poll_tx()`.
        rcp.hal_mut().now_us += 100_000;

        // Reserving a 9th window must expire the stale windows first and succeed with OK.
        let mut win9 = [0u8; 16];
        win9[0..8].copy_from_slice(&120_000u64.to_le_bytes());
        win9[8..16].copy_from_slice(&122_000u64.to_le_bytes());
        let resp9 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacCslWindowReserve),
                &win9,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp9.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );
    }

    #[test]
    fn multipan_rcp_custom_keyed_aes_backend_handles_enh_ack_and_tx_sec() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use ieee802154_core::aes_ccm::{Aes128, Aes128BlockCipher, KeyedAes128Cipher};
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        static ENCRYPT_CALLS: AtomicUsize = AtomicUsize::new(0);
        struct CountingAes(Aes128);
        impl Aes128BlockCipher for CountingAes {
            fn encrypt_block(&self, block: &mut [u8; 16]) {
                ENCRYPT_CALLS.fetch_add(1, Ordering::Relaxed);
                self.0.encrypt_block(block);
            }
        }
        impl KeyedAes128Cipher for CountingAes {
            fn from_key(key: &[u8; 16]) -> Self {
                Self(Aes128::new(key))
            }
        }

        ENCRYPT_CALLS.store(0, Ordering::Relaxed);
        let mut rcp =
            MultipanRcp::<MockRadioHal, CountingAes>::new_with_cipher(MockRadioHal::new(10_000));
        let key = [0x5Au8; 16];
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = 0x1234;
        pan.short_addr = 0x0001;
        pan.ext_addr = 0x0102_0304_0506_0708;
        pan.enabled = true;
        pan.stream_raw_ot_metadata = true;
        pan.security_key = Some(key);
        pan.key_index = 3;
        pan.frame_counter = 50;

        // 1. Incoming secured 2015 frame -> Enh-Ack uses CountingAes.
        let mut rx_buf = [0u8; 64];
        let rx_len = build_frame(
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
                seq_num: Some(0x21),
                dst_pan_id: Some(0x1234),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(3),
                    frame_counter: Some(1),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &[0xAA, 0xBB],
            },
            &mut rx_buf,
        )
        .unwrap();
        let outcome = rcp.on_frame_received(&rx_buf[..rx_len], 12_000);
        assert!(matches!(
            outcome,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let calls_after_ack = ENCRYPT_CALLS.load(Ordering::Relaxed);
        assert!(
            calls_after_ack > 0,
            "Enh-Ack must invoke custom AES backend"
        );

        // 2. Outgoing secured StreamRaw TX -> uses CountingAes.
        let mut tx_frame = [0u8; 64];
        let tx_len = build_frame(
            &FrameBuilder {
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
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(0x22),
                dst_pan_id: Some(0x1234),
                dst_addr: Addr::Short(0x0002),
                src_pan_id: None,
                src_addr: Addr::Short(0x0001),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(3),
                    frame_counter: Some(0),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0], // 4B payload + 4B MIC placeholder
            },
            &mut tx_frame,
        )
        .unwrap();
        let mut payload = [0u8; 96];
        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let pn = encode_stream_raw_tx(&tx_frame[..tx_len], &meta, &mut payload).unwrap();
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &payload[..pn],
            ))
            .unwrap();
        assert!(resp.is_none());
        assert!(
            ENCRYPT_CALLS.load(Ordering::Relaxed) > calls_after_ack,
            "StreamRaw TX security must invoke custom AES backend"
        );
    }

    #[test]
    fn compressed_pan_2015_short_dst_and_enh_ack_active_tx_tiebreak() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Configure both Thread and Zigbee with the SAME short_addr 0x0000 (different PAN IDs).
        let th = rcp.pan_config_mut(Iid::Thread).unwrap();
        th.pan_id = 0x1111;
        th.short_addr = 0x0000;
        th.enabled = true;
        let zb = rcp.pan_config_mut(Iid::Zigbee).unwrap();
        zb.pan_id = 0x2222;
        zb.short_addr = 0x0000;
        zb.enabled = true;

        // 1. 2015 Data frame with compressed/omitted Dst PAN ID (`dst_pan_id: None`) and Short Dst
        //    address must match `match_unicast_pan`.
        let mut data_buf = [0u8; 64];
        let data_len = build_frame(
            &FrameBuilder {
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
                    src_addr_mode: AddrMode::None,
                },
                seq_num: Some(0x33),
                dst_pan_id: None,
                dst_addr: Addr::Short(0x0000),
                src_pan_id: None,
                src_addr: Addr::None,
                aux_security: None,
                header_ies: &[],
                payload: &[0xDE, 0xAD],
            },
            &mut data_buf,
        )
        .unwrap();
        assert!(
            rcp.on_header_prefix(&data_buf[..data_len - 2], 10_000, Some(data_len))
                .is_some(),
            "2015 DstShort with dst_pan_id=None must match unicast PAN"
        );
        rcp.on_rx_abort();

        // 2. Incoming 2015 Enh-Ack with `dst_pan_id: None` and `dst_addr: Addr::Short(0x0000)`:
        //    when Zigbee is the active TX, it must route to Zigbee (not Thread).
        let mut ack_buf = [0u8; 32];
        let ack_len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Ack,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2015,
                    src_addr_mode: AddrMode::None,
                },
                seq_num: Some(0x44),
                dst_pan_id: None,
                dst_addr: Addr::Short(0x0000),
                src_pan_id: None,
                src_addr: Addr::None,
                aux_security: None,
                header_ies: &[],
                payload: &[],
            },
            &mut ack_buf,
        )
        .unwrap();

        rcp.arbiter_mut().mark_tx_started(Iid::Zigbee, 20_000);
        match rcp.on_frame_received(&ack_buf[..ack_len], 15_000) {
            RxOutcome::Received { iid, .. } => assert_eq!(iid, Iid::Zigbee),
            other => panic!("expected Zigbee to receive compressed Enh-Ack, got {other:?}"),
        }

        // When Thread is the active TX, it must route to Thread.
        rcp.arbiter_mut().mark_tx_started(Iid::Thread, 30_000);
        match rcp.on_frame_received(&ack_buf[..ack_len], 25_000) {
            RxOutcome::Received { iid, .. } => assert_eq!(iid, Iid::Thread),
            other => panic!("expected Thread to receive compressed Enh-Ack, got {other:?}"),
        }
    }

    #[test]
    fn rx_stream_raw_meta_acked_sec_flag_and_ack_key_id_fc_populated_only_for_secured_enh_ack() {
        use ieee802154_core::spinel::{decode_stream_raw_rx, SPINEL_MD_FLAG_ACKED_SEC};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = 0x1234;
        pan.short_addr = 0x0001;
        pan.ext_addr = 0x1122_3344_5566_7788;
        pan.enabled = true;
        pan.stream_raw_ot_metadata = true;
        pan.security_key = Some([0x77u8; 16]);
        pan.key_index = 5;
        pan.frame_counter = 900;

        // 1. Unsecured 2015 frame -> unsecured Enh-Ack: ACKED_SEC must be 0, ack_key_id/fc == 0.
        let mut unsec_buf = [0u8; 64];
        let unsec_len = build_frame(
            &FrameBuilder {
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
                seq_num: Some(1),
                dst_pan_id: Some(0x1234),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: None,
                header_ies: &[],
                payload: &[0x01, 0x02],
            },
            &mut unsec_buf,
        )
        .unwrap();
        let out_unsec = rcp.on_frame_received(&unsec_buf[..unsec_len], 11_000);
        let pkt_unsec = out_unsec.iter_packets().next().unwrap();
        let sf_unsec = decode_spinel_frame(pkt_unsec.as_bytes()).unwrap();
        let (_, meta_unsec) = decode_stream_raw_rx(sf_unsec.payload).unwrap();
        assert_eq!(meta_unsec.flags & SPINEL_MD_FLAG_ACKED_SEC, 0);
        assert_eq!(meta_unsec.ack_key_id, 0);
        assert_eq!(meta_unsec.ack_frame_counter, 0);

        // 2. Secured 2015 frame via BCMATCH fast-path -> ACKED_SEC set, ack_key_id=5, ack_fc=900.
        let mut sec_buf = [0u8; 64];
        let sec_len = build_frame(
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
                seq_num: Some(2),
                dst_pan_id: Some(0x1234),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(5),
                    frame_counter: Some(10),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &[0xAA, 0xBB],
            },
            &mut sec_buf,
        )
        .unwrap();
        let rx_start = 20_000u64;
        let expected_end = rx_start + 192 + (sec_len as u64) * 32;
        assert!(rcp
            .on_header_prefix(&sec_buf[..sec_len - 2], rx_start, Some(sec_len))
            .is_some());
        let out_fast = rcp.on_frame_received(&sec_buf[..sec_len], expected_end);
        let pkt_fast = out_fast.iter_packets().next().unwrap();
        let sf_fast = decode_spinel_frame(pkt_fast.as_bytes()).unwrap();
        let (_, meta_fast) = decode_stream_raw_rx(sf_fast.payload).unwrap();
        assert_ne!(meta_fast.flags & SPINEL_MD_FLAG_ACKED_SEC, 0);
        assert_eq!(meta_fast.ack_key_id, 5);
        assert_eq!(meta_fast.ack_frame_counter, 900);

        // 3. Secured 2015 frame via slow-path (no BCMATCH) -> ACKED_SEC set, ack_key_id=5, ack_fc=901.
        let out_slow = rcp.on_frame_received(&sec_buf[..sec_len], expected_end + 5_000);
        let pkt_slow = out_slow.iter_packets().next().unwrap();
        let sf_slow = decode_spinel_frame(pkt_slow.as_bytes()).unwrap();
        let (_, meta_slow) = decode_stream_raw_rx(sf_slow.payload).unwrap();
        assert_ne!(meta_slow.flags & SPINEL_MD_FLAG_ACKED_SEC, 0);
        assert_eq!(meta_slow.ack_key_id, 5);
        assert_eq!(meta_slow.ack_frame_counter, 901);
    }

    #[test]
    fn stream_raw_tx_key_index_zero_stamps_pan_key_index_and_reports_it() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key = [0x99u8; 16];
        let ext_addr = 0xAABB_CCDD_EEFF_0011u64;
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = 0x1234;
        pan.short_addr = 0x0001;
        pan.ext_addr = ext_addr;
        pan.enabled = true;
        pan.stream_raw_ot_metadata = true;
        pan.security_key = Some(key);
        pan.key_index = 7;
        pan.frame_counter = 1234;

        let plaintext = [0x10u8, 0x20, 0x30, 0x40];
        let mut frame_buf = [0u8; 64];
        let frame_len = build_frame(
            &FrameBuilder {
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
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(9),
                dst_pan_id: Some(0x1234),
                dst_addr: Addr::Short(0x0002),
                src_pan_id: None,
                src_addr: Addr::Short(0x0001),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(0), // Unstamped placeholder
                    frame_counter: Some(0),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &[0x10, 0x20, 0x30, 0x40, 0, 0, 0, 0],
            },
            &mut frame_buf,
        )
        .unwrap();

        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut tx_payload = [0u8; 96];
        let tx_n = encode_stream_raw_tx(&frame_buf[..frame_len], &meta, &mut tx_payload).unwrap();
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_payload[..tx_n],
            ))
            .unwrap();
        assert!(resp.is_none());

        let outcome = rcp.poll_tx();
        assert_eq!(
            outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 4,
            }
        );
        assert_eq!(rcp.last_tx_sec_meta(), (true, 7, 1234));

        // Verify over-the-air frame has KeyIndex(7) stamped and authenticates/decrypts cleanly.
        let air = &rcp.hal().tx_log.last().unwrap().frame;
        let parsed = parse_frame(air).unwrap();
        let aux = parsed.aux_security.unwrap();
        assert_eq!(aux.key_id, KeyIdentifier::KeyIndex(7));
        assert_eq!(aux.frame_counter, Some(1234));
        let mut dec = parsed.payload.to_vec();
        let nonce = build_nonce(ext_addr, 1234, SecurityLevel::EncMic32);
        ccm_star_decrypt(
            &key,
            &nonce,
            &air[..parsed.mhr_len],
            &mut dec,
            parsed.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();
        assert_eq!(dec, plaintext);
    }

    #[test]
    fn rcp_enable_csl_resets_peer_addr_on_2byte_or_zero_and_propagates_nomem() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // 1. 12-byte RcpEnableCsl sets peer short + ext addr.
        let mut p12 = [0u8; 12];
        p12[0..2].copy_from_slice(&500u16.to_le_bytes());
        p12[2..4].copy_from_slice(&0x1234u16.to_le_bytes());
        p12[4..12].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &p12,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().prop,
            Some(SpinelProp::RcpEnableCsl)
        );
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().csl_peer_short_addr,
            0x1234
        );
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().csl_peer_ext_addr,
            0x0102_0304_0506_0708
        );

        // 2. 2-byte RcpEnableCsl resets peer short/ext addr to wildcard.
        let resp2 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &600u16.to_le_bytes(),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp2.as_bytes()).unwrap().prop,
            Some(SpinelProp::RcpEnableCsl)
        );
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().csl_peer_short_addr,
            0xFFFF
        );
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().csl_peer_ext_addr, 0);

        // 3. 12-byte RcpEnableCsl with csl_period == 0 resets peer addr and clears CSL windows.
        let _ = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &p12,
            ))
            .unwrap()
            .unwrap();
        p12[0..2].copy_from_slice(&0u16.to_le_bytes());
        let _ = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &p12,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().csl_peer_short_addr,
            0xFFFF
        );
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().csl_peer_ext_addr, 0);

        // 4. All CSL window slots must be free after csl_period == 0 cleared them;
        //    filling all future CSL windows causes RcpEnableCsl to return SPINEL_STATUS_NOMEM.
        for i in 0..arbiter::MAX_CSL_WINDOWS as u64 {
            rcp.arbiter_mut()
                .reserve_csl_window(50_000 + i * 5_000, 52_000 + i * 5_000)
                .unwrap();
        }
        let resp_full = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &500u16.to_le_bytes(),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp_full.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_NOMEM]
        );
    }

    #[test]
    fn mac_rx_at_rejects_mismatched_channel_and_phy_chan_rejects_non_pan_iid() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        // Sibling Zigbee is disabled by default; MacRxAt with channel != 15 must STILL fail.
        let mut rx_at = [0u8; 13];
        rx_at[0..8].copy_from_slice(&20_000u64.to_le_bytes());
        rx_at[8..12].copy_from_slice(&5_000u32.to_le_bytes());
        rx_at[12] = 20; // != self.channel (15)
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRxAt),
                &rx_at,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_INVALID_ARGUMENT]
        );

        // PhyChan SET on non-PAN IIDs (Control, Reserved) must return INVALID_ARGUMENT.
        for bad_iid in [Iid::Control, Iid::Reserved] {
            let resp_ch = rcp
                .handle_spinel_frame(&spinel_cmd(
                    bad_iid,
                    2,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::PhyChan),
                    &[20],
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_spinel_frame(resp_ch.as_bytes()).unwrap().payload,
                &[SPINEL_STATUS_INVALID_ARGUMENT]
            );
        }
        assert_eq!(rcp.channel(), 15);
    }

    #[test]
    fn rcp_mac_key_validates_key_id_range_and_enh_ack_rejects_incoming_key_id_zero() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        let build_mac_key_payload = |key_id: u8| -> Vec<u8> {
            let mut v = Vec::new();
            v.push(1); // key_id_mode = 1
            v.push(key_id);
            v.extend_from_slice(&0u16.to_le_bytes()); // prev empty
            v.extend_from_slice(&16u16.to_le_bytes());
            v.extend_from_slice(&[0xABu8; 16]); // curr
            v.extend_from_slice(&0u16.to_le_bytes()); // next empty
            v
        };

        for bad_id in [0u8, 129, 255] {
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    1,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::RcpMacKey),
                    &build_mac_key_payload(bad_id),
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_spinel_frame(resp.as_bytes()).unwrap().payload,
                &[SPINEL_STATUS_INVALID_ARGUMENT],
                "key_id={bad_id} must be rejected"
            );
        }
        for good_id in [1u8, 128] {
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    2,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::RcpMacKey),
                    &build_mac_key_payload(good_id),
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_spinel_frame(resp.as_bytes()).unwrap().payload,
                &[SPINEL_STATUS_OK],
                "key_id={good_id} must be accepted"
            );
        }

        // Incoming secured 2015 frame with KeyIndex(0) must NOT generate an Enh-Ack or burn FC.
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = 0x1234;
        pan.short_addr = 0x0001;
        pan.ext_addr = 0x1122_3344_5566_7788;
        pan.enabled = true;
        pan.frame_counter = 77;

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
                seq_num: Some(5),
                dst_pan_id: Some(0x1234),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(0),
                    frame_counter: Some(1),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &[0xAA, 0xBB],
            },
            &mut buf,
        )
        .unwrap();
        assert!(rcp
            .on_header_prefix(&buf[..len - 2], 10_000, Some(len))
            .is_none());
        match rcp.on_frame_received(&buf[..len], 12_000) {
            RxOutcome::Received { ack_sent, .. } => assert!(!ack_sent),
            other => panic!("expected Received without ACK, got {other:?}"),
        }
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 77);
    }

    #[test]
    fn mac_raw_stream_enabled_get_set_tracks_flag_while_keeping_ot_metadata_sticky() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Initial GET returns 0.
        let get0 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(decode_spinel_frame(get0.as_bytes()).unwrap().payload, &[0]);

        // SET 1 -> GET returns 1, stream_raw_ot_metadata = true.
        let _ = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ))
            .unwrap()
            .unwrap();
        let get1 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(decode_spinel_frame(get1.as_bytes()).unwrap().payload, &[1]);
        assert!(rcp.pan_config(Iid::Thread).unwrap().raw_stream_enabled);
        assert!(rcp.pan_config(Iid::Thread).unwrap().stream_raw_ot_metadata);

        // SET 0 -> GET returns 0, raw_stream_enabled = false, stream_raw_ot_metadata stays true.
        let _ = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[0],
            ))
            .unwrap()
            .unwrap();
        let get2 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(decode_spinel_frame(get2.as_bytes()).unwrap().payload, &[0]);
        assert!(!rcp.pan_config(Iid::Thread).unwrap().raw_stream_enabled);
        assert!(rcp.pan_config(Iid::Thread).unwrap().stream_raw_ot_metadata);
    }

    #[test]
    fn mac_csl_config_zero_period_clears_csl_windows_and_peer_addr() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.csl_period = 500;
        pan.csl_peer_short_addr = 0x4321;
        pan.csl_peer_ext_addr = 0xDEAD_BEEF_CAFE_BABE;
        rcp.arbiter_mut()
            .reserve_csl_window(10_000, 15_000)
            .unwrap();
        rcp.arbiter_mut()
            .enqueue_raw(Iid::Zigbee, TxPriority::Normal, &[0x41; 20], None, 1)
            .unwrap();
        assert!(matches!(
            rcp.poll_tx(),
            TxPollOutcome::DeferredLocal {
                iid: Iid::Zigbee,
                ..
            }
        ));

        let mut cfg = [0u8; 10];
        cfg[0..2].copy_from_slice(&0u16.to_le_bytes());
        cfg[2..10].copy_from_slice(&0u64.to_le_bytes());
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacCslConfig),
                &cfg,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(resp.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 1,
            }
        );
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().csl_peer_short_addr,
            0xFFFF
        );
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().csl_peer_ext_addr, 0);
    }

    #[test]
    fn secured_2006_imm_ack_uses_bcmatch_fast_path_and_reuse_pending() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let pan = rcp.pan_config_mut(Iid::Zigbee).unwrap();
        pan.pan_id = 0xCAFE;
        pan.short_addr = 0x0000;
        pan.enabled = true;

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
                    frame_version: FrameVersion::Ieee2006,
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(0x7A),
                dst_pan_id: Some(0xCAFE),
                dst_addr: Addr::Short(0x0000),
                src_pan_id: None,
                src_addr: Addr::Short(0x1111),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(1),
                    frame_counter: Some(42),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &[0x11, 0x22, 0x33],
            },
            &mut buf,
        )
        .unwrap();

        // 1. Exact timestamp -> BCMATCH fast path sends 5-byte Imm-Ack.
        let rx_start = 10_000u64;
        let expected_end = rx_start + 192 + (len as u64) * 32;
        let plan = rcp
            .on_header_prefix(&buf[..len - 2], rx_start, Some(len))
            .expect("2006 secured frame builds Imm-Ack plan");
        assert!(!plan.is_enh_ack);
        assert_eq!(plan.ack_len, 5);
        match rcp.on_frame_received(&buf[..len], expected_end) {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ..
            } => {
                assert_eq!(iid, Iid::Zigbee);
                assert!(ack_sent);
                assert!(!ack_was_enh);
            }
            other => panic!("expected Received, got {other:?}"),
        }

        // 2. Shifted timestamp -> slow-path `reuse_pending` also reuses the Imm-Ack plan.
        let _ = rcp
            .on_header_prefix(&buf[..len - 2], rx_start + 10_000, Some(len))
            .expect("2006 secured frame builds Imm-Ack plan");
        match rcp.on_frame_received(&buf[..len], expected_end + 10_064) {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ..
            } => {
                assert_eq!(iid, Iid::Zigbee);
                assert!(ack_sent);
                assert!(!ack_was_enh);
            }
            other => panic!("expected Received, got {other:?}"),
        }
        assert_eq!(rcp.telemetry().imm_acks_sent, 2);
    }

    #[test]
    fn pan_config_mut_and_src_match_mut_invalidate_pending_ack_plan() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(15));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = 0xDEAD_BEEF_CAFE_0001;
            pan.enabled = true;
            pan.src_match_enabled = true;
            pan.security_key = Some([0x44; 16]);
            pan.key_index = 1;
            pan.frame_counter = 100;
        }

        let fb = FrameBuilder {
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
            seq_num: Some(0x31),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x0400),
            src_pan_id: None,
            src_addr: Addr::Short(0x1234),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(1),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"mut-inval",
        };
        let mut raw = [0u8; 127];
        let len = build_frame(&fb, &mut raw).unwrap();
        let rx_start = 10_000u64;
        let expected_end = rx_start + 192 + (len as u64) * 32;

        // 1. Mutating PanConfig via pan_config_mut invalidates pending_ack so new FC is used.
        let plan = rcp
            .on_header_prefix(&raw[..len - 2], rx_start, Some(len))
            .unwrap();
        assert_eq!(plan.used_fc, Some(100));
        rcp.pan_config_mut(Iid::Thread).unwrap().frame_counter = 555;
        let _ = rcp.on_frame_received(&raw[..len], expected_end);
        let parsed = parse_frame(&rcp.hal().tx_log[0].frame).unwrap();
        assert_eq!(parsed.aux_security.unwrap().frame_counter, Some(555));

        // 2. Mutating source-match via src_match_mut invalidates pending_ack so new FPB=true is used.
        let plan2 = rcp
            .on_header_prefix(&raw[..len - 2], rx_start + 50_000, Some(len))
            .unwrap();
        assert!(!plan2.frame_pending);
        rcp.src_match_mut()
            .insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x1234))
            .unwrap();
        let _ = rcp.on_frame_received(&raw[..len], expected_end + 50_000);
        let parsed2 = parse_frame(&rcp.hal().tx_log[1].frame).unwrap();
        assert!(parsed2.prefix.fcf.frame_pending);
    }

    #[test]
    fn promiscuous_observer_enh_ack_does_not_complete_active_tx() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(15));
        {
            let t = rcp.pan_config_mut(Iid::Thread).unwrap();
            t.pan_id = 0xB18F;
            t.short_addr = 0x0400;
            t.enabled = true;
            t.promiscuous_mode = 2; // FULL promiscuous observer
        }
        {
            let z = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            z.pan_id = 0xCAFE;
            z.short_addr = 0x0000;
            z.enabled = true;
        }

        // Thread dispatches a 2015 AckReq=1 TX (seq=0x13); active_tx_iid is Thread during ACK wait.
        rcp.hal_mut().now_us = 9_900;
        let tx_2015_frame = [
            0x61u8, 0xA8, 0x13, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00,
        ];
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            8,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_2015_frame,
        ))
        .unwrap();
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 8,
            }
        );
        assert_eq!(rcp.arbiter().active_tx_iid_at(10_000), Some(Iid::Thread));

        // A third-party / sibling-PAN Enh-Ack addressed to Zigbee (0xCAFE, 0x0000) arrives.
        // Thread receives it as a promiscuous observer (!entry.1), NOT as unicast addressee.
        let mut ack_buf = [0u8; 64];
        let ack_len = ieee802154_core::frame::build_enh_ack(
            &ieee802154_core::frame::EnhAckParams {
                seq_num: Some(0x12),
                frame_pending: false,
                dst_pan_id: Some(0xCAFE),
                dst_addr: Addr::Short(0x0000),
                csl_ie: None,
                security: None,
                payload: &[],
            },
            &mut ack_buf,
        )
        .unwrap();
        let _ = rcp.on_frame_received(&ack_buf[..ack_len], 10_000);
        // Thread's active TX MUST still be in progress!
        assert_eq!(rcp.arbiter().active_tx_iid_at(10_100), Some(Iid::Thread));

        // Now an Enh-Ack actually addressed to Thread (0xB18F, 0x0400) arrives -> completes TX.
        let ack_len2 = ieee802154_core::frame::build_enh_ack(
            &ieee802154_core::frame::EnhAckParams {
                seq_num: Some(0x13),
                frame_pending: false,
                dst_pan_id: Some(0xB18F),
                dst_addr: Addr::Short(0x0400),
                csl_ie: None,
                security: None,
                payload: &[],
            },
            &mut ack_buf,
        )
        .unwrap();
        let _ = rcp.on_frame_received(&ack_buf[..ack_len2], 12_000);
        assert_eq!(rcp.arbiter().active_tx_iid_at(12_100), None);

        // S-05: address-less Imm-Ack without a matching dispatched TX seq_num MUST NOT clear active_tx.
        rcp.arbiter_mut().mark_tx_started(Iid::Thread, 80_000);
        let stray_imm = ieee802154_core::frame::build_imm_ack(0x14, false);
        let _ = rcp.on_frame_received(&stray_imm, 60_000);
        assert_eq!(rcp.arbiter().active_tx_iid_at(60_100), Some(Iid::Thread));

        // Once a real Thread TX with seq_num=0x14 is dispatched, matching Imm-Ack(0x14) completes TX.
        rcp.arbiter_mut().mark_tx_complete();
        rcp.hal_mut().now_us = 81_000;
        let tx_frame = [
            0x61u8, 0x88, 0x14, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00,
        ];
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_frame,
        ))
        .unwrap();
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 9,
            }
        );
        assert_eq!(rcp.arbiter().active_tx_iid_at(81_100), Some(Iid::Thread));
        let _ = rcp.on_frame_received(&stray_imm, 81_200);
        assert_eq!(rcp.arbiter().active_tx_iid_at(81_300), None);
    }

    #[test]
    fn unsupported_iid_rejected_for_phy_setters_and_stream_raw() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(15));
        let initial_power = rcp.tx_power_dbm();
        let initial_cca = rcp.cca_threshold_dbm();
        let initial_region = rcp.region_code();

        // PhyTxPower, PhyCcaThreshold, PhyRegionCode SET with unsupported IID -> INVALID_ARGUMENT
        for (prop, payload) in [
            (SpinelProp::PhyTxPower, &[8u8][..]),
            (SpinelProp::PhyCcaThreshold, &[(-70i8) as u8][..]),
            (SpinelProp::PhyRegionCode, &0x5553u16.to_le_bytes()[..]),
        ] {
            let pkt = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Reserved,
                    1,
                    SpinelCmd::PropValueSet,
                    Some(prop),
                    payload,
                ))
                .unwrap()
                .unwrap();
            let f = decode_spinel_frame(pkt.as_bytes()).unwrap();
            assert_eq!(f.prop, Some(SpinelProp::LastStatus));
            assert_eq!(f.payload, &[SPINEL_STATUS_INVALID_ARGUMENT]);
        }
        assert_eq!(rcp.tx_power_dbm(), initial_power);
        assert_eq!(rcp.cca_threshold_dbm(), initial_cca);
        assert_eq!(rcp.region_code(), initial_region);

        // StreamRaw and StreamRawScheduled with unsupported IID -> INVALID_ARGUMENT (not NOMEM)
        let pkt_raw = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Reserved,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &[0x41, 0x88, 0x01, 0xAA, 0xBB],
            ))
            .unwrap()
            .unwrap();
        let f_raw = decode_spinel_frame(pkt_raw.as_bytes()).unwrap();
        assert_eq!(f_raw.prop, Some(SpinelProp::LastStatus));
        assert_eq!(f_raw.payload, &[SPINEL_STATUS_INVALID_ARGUMENT]);

        let mut sched_payload = [0u8; 14];
        sched_payload[..8].copy_from_slice(&100_000u64.to_le_bytes());
        sched_payload[8] = 0; // Normal priority
        sched_payload[9..].copy_from_slice(&[0x41, 0x88, 0x01, 0xAA, 0xBB]);
        let pkt_sched = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Reserved,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRawScheduled),
                &sched_payload,
            ))
            .unwrap()
            .unwrap();
        let f_sched = decode_spinel_frame(pkt_sched.as_bytes()).unwrap();
        assert_eq!(f_sched.prop, Some(SpinelProp::LastStatus));
        assert_eq!(f_sched.payload, &[SPINEL_STATUS_INVALID_ARGUMENT]);
    }

    #[test]
    fn phy_chan_preferred_narrows_to_active_channel_when_sibling_pan_active() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(15));
        // Set active channel to 20 via PhyChan SET while single-PAN.
        let _ = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                0,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[20],
            ))
            .unwrap()
            .unwrap();
        // Single-PAN: Zigbee disabled -> Thread sees full 2.4 GHz channel mask.
        {
            let t = rcp.pan_config_mut(Iid::Thread).unwrap();
            t.pan_id = 0xB18F;
            t.enabled = true;
            t.phy_enabled = true;
        }
        let pkt = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::PhyChanPreferred),
                &[],
            ))
            .unwrap()
            .unwrap();
        let f = decode_spinel_frame(pkt.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::PhyChanPreferred));
        assert_eq!(f.payload, &PHY_CHANNELS_24GHZ);

        // Dual-PAN: enable Zigbee -> Thread sees only &[20], Zigbee sees only &[20].
        {
            let z = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            z.pan_id = 0xCAFE;
            z.enabled = true;
            z.phy_enabled = true;
        }
        for iid in [Iid::Thread, Iid::Zigbee] {
            let pkt = rcp
                .handle_spinel_frame(&spinel_cmd(
                    iid,
                    2,
                    SpinelCmd::PropValueGet,
                    Some(SpinelProp::PhyChanPreferred),
                    &[],
                ))
                .unwrap()
                .unwrap();
            let f = decode_spinel_frame(pkt.as_bytes()).unwrap();
            assert_eq!(f.prop, Some(SpinelProp::PhyChanPreferred));
            assert_eq!(f.payload, &[20]);
        }

        // Disabling Zigbee PHY restores full preferred mask for Thread.
        rcp.pan_config_mut(Iid::Zigbee).unwrap().phy_enabled = false;
        let pkt = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::PhyChanPreferred),
                &[],
            ))
            .unwrap()
            .unwrap();
        let f = decode_spinel_frame(pkt.as_bytes()).unwrap();
        assert_eq!(f.payload, &PHY_CHANNELS_24GHZ);
    }

    #[test]
    fn thread_csl_period_zero_clears_peer_addr_and_should_emit_csl_ie_excludes_0xfffe() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(15));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.csl_period = 100;
            pan.csl_peer_short_addr = 0xFFFE;
            pan.csl_peer_ext_addr = 0;
            // 0xFFFE must never match as a valid short address!
            assert!(!pan.should_emit_csl_ie(Addr::Short(0xFFFE)));
            pan.csl_peer_short_addr = 0x1234;
            pan.csl_peer_ext_addr = 0x1122_3344_5566_7788;
            assert!(pan.should_emit_csl_ie(Addr::Short(0x1234)));
        }

        // Setting ThreadCslPeriod to 0 must reset both peer short & ext addresses.
        let pkt = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::ThreadCslPeriod),
                &0u32.to_le_bytes(),
            ))
            .unwrap()
            .unwrap();
        let f = decode_spinel_frame(pkt.as_bytes()).unwrap();
        assert_eq!(f.prop, Some(SpinelProp::ThreadCslPeriod));
        assert_eq!(f.payload, &0u32.to_le_bytes());

        let pan = rcp.pan_config(Iid::Thread).unwrap();
        assert_eq!(pan.csl_period, 0);
        assert_eq!(pan.csl_peer_short_addr, 0xFFFF);
        assert_eq!(pan.csl_peer_ext_addr, 0);
    }

    #[test]
    fn enh_ack_rejects_non_mode1_key_ids_and_key_id_zero_even_after_speculative_bcmatch() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(15));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = 0xDEAD_BEEF_CAFE_0001;
            pan.enabled = true;
            pan.security_key = Some([0x77; 16]);
            pan.key_index = 2;
            pan.frame_counter = 50;
        }

        let bad_key_ids = [
            KeyIdentifier::Implicit,
            KeyIdentifier::KeyIndex(0),
            KeyIdentifier::KeySource4Index {
                key_source: [1, 2, 3, 4],
                key_index: 2,
            },
            KeyIdentifier::KeySource8Index {
                key_source: [1, 2, 3, 4, 5, 6, 7, 8],
                key_index: 2,
            },
        ];

        for (i, key_id) in bad_key_ids.into_iter().enumerate() {
            let fb = FrameBuilder {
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
                seq_num: Some(0x50 + i as u8),
                dst_pan_id: Some(0xB18F),
                dst_addr: Addr::Short(0x0400),
                src_pan_id: None,
                src_addr: Addr::Short(0x2222),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id,
                    frame_counter: Some(10 + i as u32),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: b"bad-key-mode",
            };
            let mut raw = [0u8; 127];
            let len = build_frame(&fb, &mut raw).unwrap();

            // Speculative BCMATCH with only 9-byte MHR prefix (no AuxSec yet) succeeds speculatively...
            let rx_start = 10_000u64 + (i as u64) * 50_000;
            let expected_end = rx_start + 192 + (len as u64) * 32;
            assert!(rcp
                .on_header_prefix(&raw[..9], rx_start, Some(len))
                .is_some());

            // ...but EOF MUST reject the non-Mode-1 / key_id=0 frame and send NO Enh-Ack!
            match rcp.on_frame_received(&raw[..len], expected_end) {
                RxOutcome::Received { ack_sent, .. } => {
                    assert!(!ack_sent, "expected no Enh-Ack for {key_id:?}");
                }
                other => panic!("expected Received, got {other:?}"),
            }

            // Also without BCMATCH (slow path directly): MUST send NO Enh-Ack!
            match rcp.on_frame_received(&raw[..len], expected_end + 10_000) {
                RxOutcome::Received { ack_sent, .. } => {
                    assert!(!ack_sent, "expected no slow-path Enh-Ack for {key_id:?}");
                }
                other => panic!("expected Received, got {other:?}"),
            }
        }
        assert_eq!(rcp.telemetry().enh_acks_sent, 0);
        assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 50);
    }

    #[test]
    fn stream_raw_tx_rejects_fc_suppressed_and_asn_in_nonce_without_advancing_fc() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(15));
        let pan_id: u16 = 0xB18F;
        let src_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
        let initial_fc: u32 = 123;
        let key = [0x42u8; 16];

        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &pan_id.to_le_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Laddr),
            &src_ext.to_be_bytes(),
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ))
        .unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &initial_fc.to_le_bytes(),
        ))
        .unwrap();

        let mut key_payload = [0u8; 2 + (2 + 16) * 3];
        key_payload[0] = 1; // key_id_mode = KeyIndex
        key_payload[1] = 2; // key_id = 2
        key_payload[2..4].copy_from_slice(&16u16.to_le_bytes());
        key_payload[4..20].copy_from_slice(&[0xAA; 16]);
        key_payload[20..22].copy_from_slice(&16u16.to_le_bytes());
        key_payload[22..38].copy_from_slice(&key);
        key_payload[38..40].copy_from_slice(&16u16.to_le_bytes());
        key_payload[40..56].copy_from_slice(&[0xBB; 16]);
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &key_payload,
        ))
        .unwrap();

        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 3,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };

        let cases = [
            // fc_suppressed = 1 (sec_ctrl = 0x2D: EncMic32 | KeyIndex | fc_suppressed)
            (
                0x2Du8,
                AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(2),
                    frame_counter: None,
                    asn_in_nonce: false,
                },
            ),
            // asn_in_nonce = 1 (sec_ctrl = 0x4D: EncMic32 | KeyIndex | asn_in_nonce)
            (
                0x4Du8,
                AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(2),
                    frame_counter: Some(0),
                    asn_in_nonce: true,
                },
            ),
        ];

        for (i, (expected_sec_ctrl, aux_sec)) in cases.into_iter().enumerate() {
            let payload_with_mic_space = [0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0];
            let fb = FrameBuilder {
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
                seq_num: Some(0x30 + i as u8),
                dst_pan_id: Some(pan_id),
                dst_addr: Addr::Short(0x0000),
                src_pan_id: None,
                src_addr: Addr::Short(0x0401),
                aux_security: Some(aux_sec),
                header_ies: &[],
                payload: &payload_with_mic_space,
            };
            let mut raw_tx = [0u8; 127];
            let raw_len = build_frame(&fb, &mut raw_tx).unwrap();
            // MHR prefix is 9 bytes (FCF 2 + Seq 1 + DstPan 2 + DstShort 2 + SrcShort 2).
            assert_eq!(raw_tx[9], expected_sec_ctrl);
            raw_tx[raw_len - 2] = 0x00;
            raw_tx[raw_len - 1] = 0x00;

            let mut spinel_payload = [0u8; 160];
            let sp_len =
                encode_stream_raw_tx(&raw_tx[..raw_len], &tx_meta, &mut spinel_payload).unwrap();
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    6 + i as u8,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::StreamRaw),
                    &spinel_payload[..sp_len],
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_spinel_frame(resp.as_bytes()).unwrap().payload,
                &[SPINEL_STATUS_DROPPED, 0, 0],
                "expected 3-byte SPINEL_STATUS_DROPPED for sec_ctrl={expected_sec_ctrl:#04x}"
            );
            assert_eq!(
                rcp.pan_config(Iid::Thread).unwrap().frame_counter,
                initial_fc,
                "frame_counter must not advance for sec_ctrl={expected_sec_ctrl:#04x}"
            );
        }

        assert!(rcp.hal().tx_log.is_empty());
    }

    #[test]
    fn upstream_parity_caps_nomem_and_mac_scan_properties() {
        use ieee802154_core::spinel::decode_uint21;

        assert_eq!(SPINEL_CAP_802_15_4_2450MHZ_OQPSK, 24);
        assert_eq!(SPINEL_CAP_RCP_API_VERSION, 64);
        assert_eq!(SPINEL_CAP_RCP_MIN_HOST_API_VERSION, 65);
        assert_eq!(SPINEL_STATUS_NOMEM, 11);

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // 1. Caps includes 24, 34, 64, 65, 513.
        let caps_pkt = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::Caps),
                &[],
            ))
            .unwrap()
            .unwrap();
        let caps_dec = decode_spinel_frame(caps_pkt.as_bytes()).unwrap();
        let mut caps = Vec::new();
        let mut off = 0;
        while off < caps_dec.payload.len() {
            let (v, n) = decode_uint21(&caps_dec.payload[off..]).unwrap();
            caps.push(v);
            off += n;
        }
        assert!(caps.contains(&24));
        assert!(caps.contains(&64));
        assert!(caps.contains(&65));

        // 2. MacScanState(0) SET (as called by OTRCPDriver.resetStack()) -> PropValueIs(MacScanState, &[0]).
        let scan_set = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanState),
                &[0],
            ))
            .unwrap()
            .unwrap();
        let scan_dec = decode_spinel_frame(scan_set.as_bytes()).unwrap();
        assert_eq!(scan_dec.prop, Some(SpinelProp::MacScanState));
        assert_eq!(scan_dec.payload, &[0]);

        // Invalid MacScanState (> 3) rejected with INVALID_ARGUMENT.
        let bad_scan = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanState),
                &[4],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(bad_scan.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_INVALID_ARGUMENT]
        );

        // 3. MacScanMask GET/SET (array of channels 11..=26) & MacScanPeriod GET/SET (u16 LE).
        let mask_set = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanMask),
                &[15, 20, 25],
            ))
            .unwrap()
            .unwrap();
        let mask_dec = decode_spinel_frame(mask_set.as_bytes()).unwrap();
        assert_eq!(mask_dec.prop, Some(SpinelProp::MacScanMask));
        assert_eq!(mask_dec.payload, &[15, 20, 25]);

        let mask_get = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                5,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MacScanMask),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(mask_get.as_bytes()).unwrap().payload,
            &[15, 20, 25]
        );

        let period_set = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanPeriod),
                &350u16.to_le_bytes(),
            ))
            .unwrap()
            .unwrap();
        let period_dec = decode_spinel_frame(period_set.as_bytes()).unwrap();
        assert_eq!(period_dec.prop, Some(SpinelProp::MacScanPeriod));
        assert_eq!(period_dec.payload, &350u16.to_le_bytes());

        let period_get = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                7,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MacScanPeriod),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(period_get.as_bytes()).unwrap().payload,
            &350u16.to_le_bytes()
        );
    }

    #[test]
    fn upstream_parity_deferred_stream_raw_tx_and_poll_tx_status_ne_ok_offset6() {
        use ieee802154_core::spinel::{
            encode_stream_raw_tx, StreamRawTxMeta, STREAM_RAW_RX_META_OVERHEAD,
        };

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key = [0x55u8; 16];
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = 0x1122_3344_5566_7788;
            pan.enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 4;
            pan.frame_counter = 0x1234_5678;
            pan.stream_raw_ot_metadata = true;
        }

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
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x31),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1234),
            src_pan_id: None,
            src_addr: Addr::Short(0x0400),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(4),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"test\0\0\0\0",
        };
        let mut raw = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw).unwrap();
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 0,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp_buf = [0u8; 160];
        let sp_len = encode_stream_raw_tx(&raw[..raw_len], &tx_meta, &mut sp_buf).unwrap();

        // 1. ot_meta == true accepted StreamRaw TX returns Ok(None) (no immediate LastStatus(OK)).
        rcp.hal_mut().cca_is_clear = false;
        let immediate = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp_buf[..sp_len],
            ))
            .unwrap();
        assert!(immediate.is_none());

        // 2. On status != OK (CCA_FAILURE) with header_updated == true:
        //    NO 28-byte empty ACK metadata; (key_id, fc) sits directly at wire offset 6 (total 11 bytes).
        let mut out = [0u8; 64];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            outcome,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Thread,
                tid: 5,
            }
        );
        let n = written.expect("CCA failure must emit TX-done frame");
        assert_eq!(
            n, 11,
            "status != OK with header_updated must be exactly 11 bytes"
        );
        assert_eq!(out[3], SPINEL_STATUS_CCA_FAILURE);
        assert_eq!(out[4], 0); // frame_pending
        assert_eq!(out[5], 1); // header_updated
        assert_eq!(out[6], 4); // tx_key_id at offset 6
        assert_eq!(&out[7..11], &0x1234_5678u32.to_le_bytes()); // tx_frame_counter at offset 7..11

        // 3. On status == OK with header_updated == false:
        //    28-byte empty ACK metadata IS emitted (total 6 + 28 = 34 bytes).
        rcp.hal_mut().cca_is_clear = true;
        rcp.hal_mut().now_us += 10_000;
        let legacy_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &[
                    0x41, 0x88, 0x01, 0x34, 0x12, 0x00, 0x00, 0x01, 0x00, 0xAA, 0xBB,
                ],
            ))
            .unwrap();
        assert!(
            legacy_resp.is_some(),
            "legacy !ot_meta StreamRaw TX keeps immediate LastStatus(OK)"
        );
        let (ok_out, ok_len) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            ok_out,
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: 6,
            }
        );
        assert_eq!(ok_len, Some(6 + STREAM_RAW_RX_META_OVERHEAD));
    }

    #[test]
    fn upstream_parity_csl_rx_end_of_sfd_timestamp_and_enh_ack_pan_id_mirroring() {
        use ieee802154_core::spinel::decode_stream_raw_rx;

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let coord_ext = 0xAA11_2233_4455_6677u64;
        let child_ext = 0xBB88_99AA_BBCC_DDEFu64;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0001;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        // Case A: Incoming 2015 frame WITH dst_pan_id = Some(0xB18F) -> Enh-Ack mirrors Some(0xB18F),
        //         and RX timestamp is end-of-SFD = rx_end_us - (32 + raw_frame.len() * 32).
        let mut with_pan = [0u8; 64];
        let len_with_pan = build_frame(
            &FrameBuilder {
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
                seq_num: Some(0x11),
                dst_pan_id: Some(0xB18F),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: None,
                header_ies: &[],
                payload: &[0xDE, 0xAD],
            },
            &mut with_pan,
        )
        .unwrap();
        let rx_end_a = 100_000u64;
        let out_a = rcp.on_frame_received(&with_pan[..len_with_pan], rx_end_a);
        let pkt_a = out_a.iter_packets().next().unwrap();
        let sp_a = decode_spinel_frame(pkt_a.as_bytes()).unwrap();
        let (_, meta_a) = decode_stream_raw_rx(sp_a.payload).unwrap();
        assert_eq!(
            meta_a.timestamp_us,
            rx_end_a - (32 + (len_with_pan as u64) * 32)
        );
        let ack_a = parse_frame(&rcp.hal().tx_log[0].frame).unwrap();
        assert_eq!(ack_a.prefix.dst_pan_id, Some(0xB18F));

        // Case B: Incoming 2015 Ext+Ext frame WITHOUT PAN IDs -> Enh-Ack mirrors None.
        let mut no_pan = [0u8; 64];
        let len_no_pan = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Extended,
                    frame_version: FrameVersion::Ieee2015,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(0x12),
                dst_pan_id: None,
                dst_addr: Addr::Extended(coord_ext),
                src_pan_id: None,
                src_addr: Addr::Extended(child_ext),
                aux_security: None,
                header_ies: &[],
                payload: &[0xBE, 0xEF],
            },
            &mut no_pan,
        )
        .unwrap();
        let rx_end_b = 120_000u64;
        let out_b = rcp.on_frame_received(&no_pan[..len_no_pan], rx_end_b);
        let pkt_b = out_b.iter_packets().next().unwrap();
        let sp_b = decode_spinel_frame(pkt_b.as_bytes()).unwrap();
        let (_, meta_b) = decode_stream_raw_rx(sp_b.payload).unwrap();
        assert_eq!(
            meta_b.timestamp_us,
            rx_end_b - (32 + (len_no_pan as u64) * 32)
        );
        let ack_b = parse_frame(&rcp.hal().tx_log[1].frame).unwrap();
        assert_eq!(ack_b.prefix.dst_pan_id, None);
    }

    #[test]
    fn mac_scan_state_prop_value_get_and_radio_caps_energy_scan() {
        use ieee802154_core::spinel::RADIO_CAPS_ENERGY_SCAN;

        assert_ne!(
            RCP_RADIO_CAPS & RADIO_CAPS_ENERGY_SCAN,
            0,
            "RCP_RADIO_CAPS must advertise ENERGY_SCAN"
        );

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // Default MacScanState GET -> 0 (IDLE).
        let get0 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MacScanState),
                &[],
            ))
            .unwrap()
            .unwrap();
        let dec0 = decode_spinel_frame(get0.as_bytes()).unwrap();
        assert_eq!(dec0.prop, Some(SpinelProp::MacScanState));
        assert_eq!(dec0.payload, &[0]);

        // Set MacScanState(1) -> GET returns 1.
        let set1 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanState),
                &[1],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(decode_spinel_frame(set1.as_bytes()).unwrap().payload, &[1]);

        let get1 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MacScanState),
                &[],
            ))
            .unwrap()
            .unwrap();
        let dec1 = decode_spinel_frame(get1.as_bytes()).unwrap();
        assert_eq!(dec1.prop, Some(SpinelProp::MacScanState));
        assert_eq!(dec1.payload, &[1]);

        // Set MacScanState(0) (OTRCPDriver.resetStack()) -> GET returns 0.
        let set0 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanState),
                &[0],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(decode_spinel_frame(set0.as_bytes()).unwrap().payload, &[0]);

        let get_back = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::MacScanState),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(get_back.as_bytes()).unwrap().payload,
            &[0]
        );
    }

    #[test]
    fn ot_meta_stream_raw_tx_status_ok_with_header_updated_39byte_layout() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key = [0x33u8; 16];
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = 0x0102_0304_0506_0708;
            pan.enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 6;
            pan.frame_counter = 0x0A0B_0C0D;
            pan.stream_raw_ot_metadata = true;
        }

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
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x41),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1234),
            src_pan_id: None,
            src_addr: Addr::Short(0x0400),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(6),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"hello\0\0\0\0",
        };
        let mut raw = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw).unwrap();
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp_buf = [0u8; 160];
        let sp_len = encode_stream_raw_tx(&raw[..raw_len], &tx_meta, &mut sp_buf).unwrap();

        let immediate = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp_buf[..sp_len],
            ))
            .unwrap();
        assert!(immediate.is_none());

        let mut out = [0u8; 64];
        let (outcome, written) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 7,
            }
        );
        assert_eq!(
            written,
            Some(39),
            "status == OK + header_updated == true must be exactly 39 bytes"
        );
        assert_eq!(out[3], SPINEL_STATUS_OK);
        assert_eq!(out[4], 0); // frame_pending
        assert_eq!(out[5], 1); // header_updated
        assert_eq!(out[34], 6); // tx_key_id at 34
        assert_eq!(&out[35..39], &0x0A0B_0C0Du32.to_le_bytes()); // tx_frame_counter at 35..39
    }

    #[test]
    fn ot_meta_stream_raw_tx_full_queue_returns_nomem_without_burning_fc() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let key = [0x77u8; 16];
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = 0x1122_3344_5566_7788;
            pan.enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 2;
            pan.frame_counter = 500;
            pan.stream_raw_ot_metadata = true;
        }

        // Fill Thread normal TX queue completely (DEFAULT_QUEUE_CAP = 16).
        let dummy = [0x41u8, 0x88, 0x01, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x00];
        for i in 0..DEFAULT_QUEUE_CAP {
            rcp.arbiter_mut()
                .enqueue_raw(Iid::Thread, TxPriority::Normal, &dummy, None, (i as u8) + 1)
                .unwrap();
        }
        assert!(!rcp.arbiter().has_space(Iid::Thread, TxPriority::Normal));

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
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x55),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1234),
            src_pan_id: None,
            src_addr: Addr::Short(0x0400),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(2),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"full\0\0\0\0",
        };
        let mut raw = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw).unwrap();
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp_buf = [0u8; 160];
        let sp_len = encode_stream_raw_tx(&raw[..raw_len], &tx_meta, &mut sp_buf).unwrap();

        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp_buf[..sp_len],
            ))
            .unwrap()
            .expect("full queue must return synchronous LastStatus(NOMEM)");
        let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(dec.payload, &[SPINEL_STATUS_CCA_FAILURE, 0, 0]);
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            500,
            "frame_counter must NOT advance when queue is full"
        );
    }

    #[test]
    fn ot_meta_stream_raw_tx_channel_validation_and_single_pan_retune() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        {
            let t = rcp.pan_config_mut(Iid::Thread).unwrap();
            t.pan_id = 0xB18F;
            t.short_addr = 0x0400;
            t.enabled = true;
            t.stream_raw_ot_metadata = true;
        }
        {
            let z = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            z.pan_id = 0x1234;
            z.short_addr = 0x0000;
            z.enabled = true;
            z.phy_enabled = true;
        }

        let raw_psdu = [
            0x41u8, 0x88, 0x01, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00,
        ];
        let send_tx = |rcp: &mut MultipanRcp<MockRadioHal>, tid: u8, ch: u8| {
            let meta = StreamRawTxMeta {
                channel: ch,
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
            let n = encode_stream_raw_tx(&raw_psdu, &meta, &mut sp).unwrap();
            rcp.handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                tid,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..n],
            ))
            .unwrap()
        };

        // 1. Invalid channel (10, 27) rejected with 3-byte TX-done SPINEL_STATUS_DROPPED.
        for bad_ch in [10u8, 27u8] {
            let resp = send_tx(&mut rcp, 1, bad_ch).expect("invalid channel must reply");
            let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
            assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
            assert_eq!(dec.payload, &[SPINEL_STATUS_DROPPED, 0, 0]);
            assert_eq!(rcp.channel(), 15);
            assert_eq!(rcp.hal().channel, 15);
        }

        // 2. Sibling-active channel mismatch (ch 20 != 15 while Zigbee enabled+phy_enabled):
        // 1st off-channel StreamRaw triggers an opportunistic micro-hop onto ch 20 while
        // preserving home channel 15; a 2nd off-channel StreamRaw inside the active hop /
        // cooldown window returns 3-byte TX-done SPINEL_STATUS_CCA_FAILURE.
        let resp1 = send_tx(&mut rcp, 2, 20);
        assert!(
            resp1.is_none(),
            "first eligible off-channel StreamRaw must trigger micro-hop"
        );
        assert_eq!(rcp.channel(), 15);
        assert_eq!(rcp.hal().channel, 20);
        assert!(rcp.micro_hop_state().active);
        let mut tx_done_buf = [0u8; MAX_SPINEL_PACKET_LEN];
        let (out1, len1) = rcp.poll_tx_with_spinel(&mut tx_done_buf);
        assert!(matches!(
            out1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 2
            }
        ));
        assert!(len1.is_some());

        // Snap back after MICRO_HOP_DWELL_US, then verify 2nd off-channel TX inside cooldown
        // returns 3-byte [SPINEL_STATUS_CCA_FAILURE, 0, 0] without retuning HAL.
        rcp.hal_mut().now_us += MICRO_HOP_DWELL_US;
        let _ = rcp.poll_tx_with_spinel(&mut tx_done_buf);
        assert!(!rcp.micro_hop_state().active);
        assert_eq!(rcp.channel(), 15);
        assert_eq!(rcp.hal().channel, 15);

        let resp2 = send_tx(&mut rcp, 4, 20).expect("cooldown off-channel mismatch must reply");
        let dec = decode_spinel_frame(resp2.as_bytes()).unwrap();
        assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(dec.payload, &[SPINEL_STATUS_CCA_FAILURE, 0, 0]);
        assert_eq!(rcp.channel(), 15);
        assert_eq!(rcp.hal().channel, 15);

        // 3. Disable sibling (Zigbee) -> single-PAN retune to ch 20 succeeds and retunes HAL.
        rcp.pan_config_mut(Iid::Zigbee).unwrap().enabled = false;
        let resp = send_tx(&mut rcp, 3, 20);
        assert!(
            resp.is_none(),
            "valid single-PAN retune TX must be accepted"
        );
        assert_eq!(rcp.channel(), 20);
        assert_eq!(rcp.hal().channel, 20);
    }

    #[test]
    fn reuse_pending_rejects_enh_ack_pan_id_presence_mismatch() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        let coord_ext = 0xAA11_2233_4455_6677u64;
        let child_ext = 0xBB88_99AA_BBCC_DDEFu64;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0001;
            pan.ext_addr = coord_ext;
            pan.enabled = true;
        }

        // Frame 1 (BCMATCH): Ext+Ext WITH dst_pan_id = Some(0xB18F) (pan_id_compression = false).
        let mut frame_with_pan = [0u8; 64];
        let len_with = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Extended,
                    frame_version: FrameVersion::Ieee2015,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(0x22),
                dst_pan_id: Some(0xB18F),
                dst_addr: Addr::Extended(coord_ext),
                src_pan_id: None,
                src_addr: Addr::Extended(child_ext),
                aux_security: None,
                header_ies: &[],
                payload: &[0x01, 0x02],
            },
            &mut frame_with_pan,
        )
        .unwrap();

        let plan = rcp
            .on_header_prefix(&frame_with_pan[..len_with - 2], 50_000, Some(len_with))
            .expect("BCMATCH plan built with Some(pan_id)");
        assert_eq!(plan.ack_dst_pan_id, Some(0xB18F));

        // Frame 2 (EOF): same seq_num & src_addr, but Ext+Ext WITHOUT PAN ID (pan_id_compression = true).
        // Header bytes differ so BCMATCH fast path falls through to `reuse_pending`, which MUST
        // reject the cached plan because `ack_dst_pan_id` is `Some(0xB18F)` != `None`!
        let mut frame_no_pan = [0u8; 64];
        let len_no = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Extended,
                    frame_version: FrameVersion::Ieee2015,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(0x22),
                dst_pan_id: None,
                dst_addr: Addr::Extended(coord_ext),
                src_pan_id: None,
                src_addr: Addr::Extended(child_ext),
                aux_security: None,
                header_ies: &[],
                payload: &[0x01, 0x02],
            },
            &mut frame_no_pan,
        )
        .unwrap();

        let out = rcp.on_frame_received(&frame_no_pan[..len_no], 60_000);
        match out {
            RxOutcome::Received {
                ack_sent,
                ack_was_enh,
                ..
            } => {
                assert!(ack_sent);
                assert!(ack_was_enh);
            }
            other => panic!("expected Received with Enh-Ack, got {other:?}"),
        }
        let sent_ack = parse_frame(&rcp.hal().tx_log[0].frame).unwrap();
        assert_eq!(
            sent_ack.prefix.dst_pan_id, None,
            "reuse_pending must reject PAN ID presence mismatch and rebuild Enh-Ack with dst_pan_id=None"
        );
    }

    #[test]
    fn bcmatch_eof_fast_path_tolerates_sfd_jitter_and_hw_fcs_skips_sw_crc() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        // 1. Non-CSL BCMATCH -> EOF with +/-10 us SFD jitter reuses pre-built plan at actual tx_time.
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0001;
            pan.ext_addr = 0xAA11_2233_4455_6677;
            pan.enabled = true;
        }
        let mut frame = [0u8; 64];
        let len = build_frame(
            &FrameBuilder {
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
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: None,
                header_ies: &[],
                payload: &[0x11, 0x22],
            },
            &mut frame,
        )
        .unwrap();

        let rx_start = 50_000u64;
        let expected_rx_end = rx_start + 192 + (len as u64) * 32;
        for jitter in [-10i64, 10i64] {
            let plan = rcp
                .on_header_prefix(&frame[..len - 2], rx_start, Some(len))
                .expect("non-CSL plan built");
            assert!(plan.csl_period.is_none());
            let actual_rx_end = (expected_rx_end as i64 + jitter) as u64;
            let out = rcp.on_frame_received(&frame[..len], actual_rx_end);
            match out {
                RxOutcome::Received {
                    ack_sent,
                    ack_tx_time_us,
                    ..
                } => {
                    assert!(ack_sent);
                    assert_eq!(ack_tx_time_us, Some(actual_rx_end + A_TURNAROUND_TIME_US));
                }
                other => panic!("expected Received, got {other:?}"),
            }
            assert_eq!(
                rcp.hal().tx_log.last().unwrap().tx_time_us,
                Some(actual_rx_end + A_TURNAROUND_TIME_US)
            );
        }

        // 2. CSL BCMATCH -> EOF with +/-10 us SFD jitter within same 160 us CSL phase bucket.
        let key = [0x44u8; 16];
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.security_key = Some(key);
            pan.key_index = 1;
            pan.frame_counter = 10;
            pan.csl_period = 100; // 16_000 us
                                  // Anchor ref_us so expected_ack_mhr_tx_us sits near the middle of a 160 us bucket
                                  // (+/-10 us stays in the exact same CSL phase).
            pan.csl_phase_ref_us = 1_000_000 + 80;
        }
        let mut frame_csl = [0u8; 64];
        let len_csl = build_frame(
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
                seq_num: Some(0x34),
                dst_pan_id: Some(0xB18F),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(1),
                    frame_counter: Some(1),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &[0xAA, 0xBB, 0x00, 0x00, 0x00, 0x00],
            },
            &mut frame_csl,
        )
        .unwrap();

        let csl_rx_start = 200_000u64;
        let csl_expected_end = csl_rx_start + 192 + (len_csl as u64) * 32;
        // Align ref_us to (csl_expected_end + 192 + 192) + 80 + 16_000 so +/-10 us keeps same phase.
        rcp.pan_config_mut(Iid::Thread).unwrap().csl_phase_ref_us =
            csl_expected_end + A_TURNAROUND_TIME_US + 192 + 80 + 16_000;

        for jitter in [-10i64, 10i64] {
            let plan = rcp
                .on_header_prefix(&frame_csl[..len_csl - 2], csl_rx_start, Some(len_csl))
                .expect("CSL plan built");
            assert_eq!(plan.csl_period, Some(100));
            let actual_rx_end = (csl_expected_end as i64 + jitter) as u64;
            let out = rcp.on_frame_received(&frame_csl[..len_csl], actual_rx_end);
            match out {
                RxOutcome::Received {
                    ack_sent,
                    ack_was_enh,
                    ack_tx_time_us,
                    ..
                } => {
                    assert!(ack_sent);
                    assert!(ack_was_enh);
                    assert_eq!(ack_tx_time_us, Some(actual_rx_end + A_TURNAROUND_TIME_US));
                }
                other => panic!("expected Received with CSL Enh-Ack, got {other:?}"),
            }
            assert_eq!(
                rcp.hal().tx_log.last().unwrap().frame,
                plan.ack_bytes(),
                "same-CSL-phase +/-10 us jitter must reuse pre-built Enh-Ack bytes"
            );
        }

        // 3. HW_FCS = true skips software FCS verification on RX (still enforces len >= 5)
        //    and writes 2 placeholder zero bytes on TX instead of software CRC.
        struct HwFcsHal {
            inner: MockRadioHal,
        }
        impl RadioHal for HwFcsHal {
            const HW_FCS: bool = true;
            fn now_us(&self) -> u64 {
                self.inner.now_us()
            }
            fn set_channel(&mut self, channel: u8) {
                self.inner.set_channel(channel);
            }
            fn set_tx_power(&mut self, dbm: i8) {
                self.inner.set_tx_power(dbm);
            }
            fn cca_clear(&mut self) -> bool {
                self.inner.cca_clear()
            }
            fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
                self.inner.transmit_immediate(frame)
            }
            fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
                self.inner.transmit_at(tx_time_us, frame)
            }
        }

        let mut hw_rcp = MultipanRcp::new(HwFcsHal {
            inner: MockRadioHal::new(10_000),
        });
        {
            let pan = hw_rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0001;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        // RX frame < 5 bytes still dropped as DroppedFcs.
        assert_eq!(
            hw_rcp.on_frame_received(&[0x02, 0x00, 0x01, 0x00], 20_000),
            RxOutcome::DroppedFcs
        );

        // RX frame with deliberately bogus trailing FCS bytes is ACCEPTED when HW_FCS == true.
        let mut bogus_fcs = frame;
        bogus_fcs[len - 2] ^= 0xFF;
        bogus_fcs[len - 1] ^= 0xFF;
        assert!(matches!(
            hw_rcp.on_frame_received(&bogus_fcs[..len], 30_000),
            RxOutcome::Received { ack_sent: true, .. }
        ));

        // TX with ot_meta == true and HW_FCS == true writes [0, 0] placeholder FCS bytes.
        let tx_meta = StreamRawTxMeta {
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
        let mut sp = [0u8; 160];
        let sp_n = encode_stream_raw_tx(&bogus_fcs[..len], &tx_meta, &mut sp).unwrap();
        assert!(hw_rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..sp_n],
            ))
            .unwrap()
            .is_none());
        hw_rcp.hal_mut().inner.now_us = 40_000;
        assert_eq!(
            hw_rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 1,
            }
        );
        let sent = &hw_rcp.hal().inner.tx_log.last().unwrap().frame;
        assert_eq!(sent.len(), len);
        assert_eq!(&sent[len - 2..len], &[0, 0]);
    }

    #[test]
    fn ack_wait_matches_imm_ack_fp1_and_2015_enh_ack_with_real_rssi_lqi_and_header_sec() {
        use ieee802154_core::frame::{build_enh_ack, build_imm_ack, EnhAckParams};
        use ieee802154_core::spinel::{
            decode_stream_raw_rx, encode_stream_raw_tx, StreamRawTxMeta,
        };

        let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
        let key = [0x42u8; 16];
        let ext_addr = 0x0011_2233_4455_6677u64;
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = ext_addr;
            pan.enabled = true;
            pan.security_key = Some(key);
            pan.key_index = 4;
            pan.frame_counter = 0x0000_0100;
            pan.stream_raw_ot_metadata = true;
        }

        // 1. Send secured AckReq=1 frame -> waits for matching Imm-Ack with FP=1.
        let payload_with_mic = [0xAAu8, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0];
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x5A),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1234),
            src_pan_id: None,
            src_addr: Addr::Short(0x0400),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(4),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: &payload_with_mic,
        };
        let mut raw_tx = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw_tx).unwrap();
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 2,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 160];
        let sp_len = encode_stream_raw_tx(&raw_tx[..raw_len], &tx_meta, &mut sp).unwrap();
        assert!(rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                11,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..sp_len],
            ))
            .unwrap()
            .is_none());

        let mut tx_done = [0u8; MAX_SPINEL_PACKET_LEN];
        let (out1, w1) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 11,
            }
        );
        assert!(w1.is_none(), "AckReq=1 TX must wait for ACK");
        assert!(rcp.has_pending_ack_wait());

        // Polling again before ACK arrives or deadline expires must return Busy, None.
        rcp.hal_mut().now_us = 100_500;
        assert_eq!(
            rcp.poll_tx_with_spinel(&mut tx_done),
            (TxPollOutcome::Busy, None)
        );

        // Feed matching Imm-Ack with FP=1 and explicit RSSI=-58, LQI=224.
        let imm_ack = build_imm_ack(0x5A, true);
        let rx_out = rcp.on_frame_received_with_rssi(&imm_ack, 101_200, -58, 224);
        assert!(matches!(
            rx_out,
            RxOutcome::Received {
                iid: Iid::Thread,
                count: 0,
                ..
            }
        ));
        assert!(!rcp.has_pending_ack_wait());
        assert!(!rcp.arbiter().is_busy(101_200));

        // Next poll_tx_with_spinel emits LastStatus(OK) with FP=1, real ACK PSDU, RSSI, LQI, and (key_id=4, fc=0x100).
        let (done_out, done_len) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            done_out,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 11,
            }
        );
        let n = done_len.expect("matched Imm-Ack must emit TX-done packet");
        let dec = decode_spinel_frame(&tx_done[..n]).unwrap();
        assert_eq!(dec.header.iid, Iid::Thread);
        assert_eq!(dec.header.tid, 11);
        assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
        assert_eq!(dec.payload[0], SPINEL_STATUS_OK);
        assert_eq!(dec.payload[1], 1, "FP=1 must propagate from Imm-Ack FCF");
        assert_eq!(dec.payload[2], 1, "header_updated must be 1");
        let (ack_psdu, ack_meta) =
            decode_stream_raw_rx(&dec.payload[3..dec.payload.len() - 5]).unwrap();
        assert_eq!(ack_psdu, &imm_ack);
        assert_eq!(ack_meta.rssi, -58);
        assert_eq!(ack_meta.lqi, 224);
        assert_eq!(ack_meta.channel, 15);
        assert_eq!(dec.payload[dec.payload.len() - 5], 4);
        assert_eq!(
            &dec.payload[dec.payload.len() - 4..],
            &0x0000_0100u32.to_le_bytes()
        );

        // 2. Send IEEE 802.15.4-2015 AckReq=1 frame -> waits for matching 2015 Enh-Ack.
        rcp.hal_mut().now_us = 110_000;
        let fb_2015 = FrameBuilder {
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
            seq_num: Some(0x7C),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1234),
            src_pan_id: None,
            src_addr: Addr::Short(0x0400),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(4),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: &payload_with_mic,
        };
        let raw_len2 = build_frame(&fb_2015, &mut raw_tx).unwrap();
        let sp_len2 = encode_stream_raw_tx(&raw_tx[..raw_len2], &tx_meta, &mut sp).unwrap();
        assert!(rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                12,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..sp_len2],
            ))
            .unwrap()
            .is_none());
        let (_, w2) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert!(w2.is_none());

        let mut enh_buf = [0u8; 64];
        let enh_len = build_enh_ack(
            &EnhAckParams {
                seq_num: Some(0x7C),
                frame_pending: true,
                dst_pan_id: Some(0xB18F),
                dst_addr: Addr::Short(0x0400),
                csl_ie: None,
                security: None,
                payload: &[],
            },
            &mut enh_buf,
        )
        .unwrap();
        let _ = rcp.on_frame_received_with_rssi(&enh_buf[..enh_len], 111_500, -44, 240);

        let (done2_out, done2_len) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            done2_out,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 12,
            }
        );
        let n2 = done2_len.expect("matched 2015 Enh-Ack must emit TX-done packet");
        let dec2 = decode_spinel_frame(&tx_done[..n2]).unwrap();
        assert_eq!(dec2.payload[0], SPINEL_STATUS_OK);
        assert_eq!(dec2.payload[1], 1, "FP=1 must propagate from Enh-Ack FCF");
        assert_eq!(dec2.payload[2], 1);
        let (enh_psdu, enh_meta) =
            decode_stream_raw_rx(&dec2.payload[3..dec2.payload.len() - 5]).unwrap();
        assert_eq!(enh_psdu, &enh_buf[..enh_len]);
        assert_eq!(enh_meta.rssi, -44);
        assert_eq!(enh_meta.lqi, 240);
        assert_eq!(dec2.payload[dec2.payload.len() - 5], 4);
        assert_eq!(
            &dec2.payload[dec2.payload.len() - 4..],
            &0x0000_0101u32.to_le_bytes()
        );
    }

    #[test]
    fn ack_wait_timeout_retries_max_frame_retries_then_emits_no_ack_with_offset6_sec() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.ext_addr = 0xDEAD_BEEF_CAFE_0001;
            pan.enabled = true;
            pan.security_key = Some([0x77u8; 16]);
            pan.key_index = 6;
            pan.frame_counter = 0x0000_0555;
            pan.stream_raw_ot_metadata = true;
        }

        let payload_with_mic = [0x11u8, 0x22, 0x33, 0x44, 0, 0, 0, 0];
        let fb = FrameBuilder {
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
            seq_num: Some(0x31),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x9999),
            src_pan_id: None,
            src_addr: Addr::Short(0x0400),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(6),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: &payload_with_mic,
        };
        let mut raw_tx = [0u8; 127];
        let raw_len = build_frame(&fb, &mut raw_tx).unwrap();
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 2,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 160];
        let sp_len = encode_stream_raw_tx(&raw_tx[..raw_len], &tx_meta, &mut sp).unwrap();
        assert!(rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..sp_len],
            ))
            .unwrap()
            .is_none());

        let mut tx_done = [0u8; MAX_SPINEL_PACKET_LEN];
        // Initial transmission (attempt 1 of 3).
        let (out0, w0) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out0,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 5,
            }
        );
        assert!(w0.is_none());
        assert_eq!(rcp.hal().tx_log.len(), 1);

        // Timeout 1 -> arms jittered retry backoff, then triggers retry #1 (attempt 2 of 3).
        rcp.hal_mut().now_us += DEFAULT_ACK_TIMEOUT_US + 5_000;
        let (wait1, w1_wait) = rcp.poll_tx_with_spinel(&mut tx_done);
        let tx_time1 = match wait1 {
            TxPollOutcome::ScheduledWait {
                iid: Iid::Thread,
                tx_time_us,
            } => tx_time_us,
            other => panic!("expected ScheduledWait after ACK timeout 1, got {other:?}"),
        };
        assert!(w1_wait.is_none());
        assert_eq!(rcp.hal().tx_log.len(), 1);
        rcp.hal_mut().now_us = tx_time1;
        let (out1, w1) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 5,
            }
        );
        assert!(w1.is_none());
        assert_eq!(rcp.hal().tx_log.len(), 2);

        // Timeout 2 -> arms jittered retry backoff, then triggers retry #2 (attempt 3 of 3).
        rcp.hal_mut().now_us += DEFAULT_ACK_TIMEOUT_US + 5_000;
        let (wait2, w2_wait) = rcp.poll_tx_with_spinel(&mut tx_done);
        let tx_time2 = match wait2 {
            TxPollOutcome::ScheduledWait {
                iid: Iid::Thread,
                tx_time_us,
            } => tx_time_us,
            other => panic!("expected ScheduledWait after ACK timeout 2, got {other:?}"),
        };
        assert!(w2_wait.is_none());
        assert_eq!(rcp.hal().tx_log.len(), 2);
        rcp.hal_mut().now_us = tx_time2;
        let (out2, w2) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out2,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 5,
            }
        );
        assert!(w2.is_none());
        assert_eq!(rcp.hal().tx_log.len(), 3);
        // All 3 transmissions must carry the identical frame (no extra frame counter burn).
        assert_eq!(rcp.hal().tx_log[0].frame, rcp.hal().tx_log[1].frame);
        assert_eq!(rcp.hal().tx_log[0].frame, rcp.hal().tx_log[2].frame);
        assert_eq!(
            rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            0x0000_0556
        );

        // Timeout 3 -> retries exhausted -> emits SPINEL_STATUS_NO_ACK with offset-6 (key_id=6, fc=0x555).
        rcp.hal_mut().now_us += DEFAULT_ACK_TIMEOUT_US + 5_000;
        let (out3, w3) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out3,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 5,
            }
        );
        let n = w3.expect("exhausted retries must emit SPINEL_STATUS_NO_ACK");
        assert_eq!(
            n, 11,
            "NO_ACK + header_updated=1 must be 11 bytes (key_id/fc at offset 6)"
        );
        assert_eq!(tx_done[3], SPINEL_STATUS_NO_ACK);
        assert_eq!(tx_done[4], 0); // frame_pending
        assert_eq!(tx_done[5], 1); // header_updated
        assert_eq!(tx_done[6], 6); // key_id at offset 6
        assert_eq!(&tx_done[7..11], &0x0000_0555u32.to_le_bytes());
        assert!(!rcp.has_pending_ack_wait());
        assert_eq!(rcp.hal().tx_log.len(), 3);
    }

    #[test]
    fn stray_neighbor_imm_ack_wrong_seq_does_not_satisfy_ack_wait_or_clear_active_tx() {
        use ieee802154_core::frame::build_imm_ack;
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(20_000));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        let psdu = [
            0x61u8, 0x88, 0x42, // Data | AckReq | PanIdComp, seq = 0x42
            0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0x00, 0x00,
        ];
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 64];
        let sp_len = encode_stream_raw_tx(&psdu, &tx_meta, &mut sp).unwrap();
        assert!(rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..sp_len],
            ))
            .unwrap()
            .is_none());

        let mut tx_done = [0u8; MAX_SPINEL_PACKET_LEN];
        let (_, w) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert!(w.is_none());
        assert!(rcp.has_pending_ack_wait());
        assert_eq!(rcp.arbiter().active_tx_iid_at(20_500), Some(Iid::Thread));

        // Stray neighbor Imm-Ack with wrong seq_num = 0x99 MUST NOT satisfy pending_ack_wait or clear active_tx!
        let stray_ack = build_imm_ack(0x99, false);
        let _ = rcp.on_frame_received_with_rssi(&stray_ack, 20_600, -70, 180);
        assert!(rcp.has_pending_ack_wait());
        assert_eq!(rcp.arbiter().active_tx_iid_at(20_700), Some(Iid::Thread));
        assert_eq!(
            rcp.poll_tx_with_spinel(&mut tx_done),
            (TxPollOutcome::Busy, None)
        );

        // Matching Imm-Ack with seq_num = 0x42 DOES satisfy pending_ack_wait and clears active_tx.
        let good_ack = build_imm_ack(0x42, false);
        let _ = rcp.on_frame_received_with_rssi(&good_ack, 20_800, -52, 230);
        assert!(!rcp.has_pending_ack_wait());
        assert_eq!(rcp.arbiter().active_tx_iid_at(20_900), None);
        let (done_out, done_len) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            done_out,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 3,
            }
        );
        assert!(done_len.is_some());
        assert_eq!(tx_done[3], SPINEL_STATUS_OK);
    }

    #[test]
    fn rx_with_rssi_propagates_real_rssi_lqi_and_updates_phy_rssi_get() {
        use ieee802154_core::spinel::decode_stream_raw_rx;

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        // Default PhyRssi GET reports HAL ambient_rssi_dbm() (-95 dBm), not last_rx_rssi_dbm.
        let rssi0 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::PhyRssi),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(rssi0.as_bytes()).unwrap().payload,
            &[(-95i8) as u8]
        );

        // Build a valid Data frame addressed to Thread (0xB18F, 0x0400).
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x11),
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x0400),
            src_pan_id: None,
            src_addr: Addr::Short(0x1234),
            aux_security: None,
            header_ies: &[],
            payload: b"rssi-test",
        };
        let mut raw = [0u8; 64];
        let len = build_frame(&fb, &mut raw).unwrap();

        let outcome = rcp.on_frame_received_with_rssi(&raw[..len], 12_000, -63, 198);
        let pkt = outcome
            .iter_packets()
            .next()
            .expect("must emit StreamRaw RX");
        let sp = decode_spinel_frame(pkt.as_bytes()).unwrap();
        assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
        let (rx_psdu, rx_meta) = decode_stream_raw_rx(sp.payload).unwrap();
        assert_eq!(rx_psdu, &raw[..len]);
        assert_eq!(rx_meta.rssi, -63);
        assert_eq!(rx_meta.lqi, 198);

        // PhyRssi GET still reports HAL ambient_rssi_dbm() (-95 dBm), while last_rx_rssi_dbm tracks -63 dBm.
        let rssi1 = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                2,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::PhyRssi),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(rssi1.as_bytes()).unwrap().payload,
            &[(-95i8) as u8]
        );
        assert_eq!(rcp.last_rx_rssi_dbm(), -63);

        // Bad-FCS frame must NOT overwrite last_rx_rssi_dbm.
        let mut bad = raw;
        bad[len - 1] ^= 0xFF;
        assert_eq!(
            rcp.on_frame_received_with_rssi(&bad[..len], 13_000, -20, 255),
            RxOutcome::DroppedFcs
        );
        assert_eq!(rcp.last_rx_rssi_dbm(), -63);
    }

    #[test]
    fn async_hal_poll_tx_complete_cca_failure_triggers_retry_and_spinel_cca_failure() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct AsyncCcaFailHal {
            now_us: u64,
            pending_result: Option<Result<(), HalError>>,
            tx_starts: usize,
        }
        impl RadioHal for AsyncCcaFailHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                self.tx_starts += 1;
                self.pending_result = Some(Err(HalError::ChannelBusy));
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                self.tx_starts += 1;
                self.pending_result = Some(Err(HalError::ChannelBusy));
                Ok(())
            }
            fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
                self.pending_result.take()
            }
        }

        let mut rcp = MultipanRcp::new(AsyncCcaFailHal {
            now_us: 1_000,
            pending_result: None,
            tx_starts: 0,
        });
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        let psdu = [
            0x61u8, 0x88, 0x22, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0xAA, 0xBB, 0x00, 0x00,
        ];
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 1, // 1 retry, then exhaust on 2nd failure
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 64];
        let sp_len = encode_stream_raw_tx(&psdu, &tx_meta, &mut sp).unwrap();
        assert!(rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                8,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..sp_len],
            ))
            .unwrap()
            .is_none());

        let mut tx_done = [0u8; MAX_SPINEL_PACKET_LEN];
        // Start async TX #1 -> returns (Transmitted, None) and arms PendingAckWait.
        let (out1, w1) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 8,
            }
        );
        assert!(w1.is_none());
        assert!(rcp.has_pending_ack_wait());

        // Next poll observes async HalError::ChannelBusy -> cancels PendingAckWait & queues CSMA retry #1.
        let (out2, w2) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out2,
            TxPollOutcome::CcaRetryQueued {
                iid: Iid::Thread,
                retries: 1,
            }
        );
        assert!(w2.is_none());
        assert!(!rcp.has_pending_ack_wait());

        // Advance past CSMA backoff -> starts async TX #2.
        rcp.hal_mut().now_us = rcp.arbiter().backoff_until_us() + 1;
        let (out3, w3) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out3,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 8,
            }
        );
        assert!(w3.is_none());
        assert_eq!(rcp.hal().tx_starts, 2);

        // Next poll observes 2nd async ChannelBusy -> exhausts CSMA retries and emits SPINEL_STATUS_CCA_FAILURE!
        let (out4, w4) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out4,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Thread,
                tid: 8,
            }
        );
        let n = w4.expect("async CCA exhaustion must emit SPINEL_STATUS_CCA_FAILURE");
        assert_eq!(n, 6);
        assert_eq!(tx_done[3], SPINEL_STATUS_CCA_FAILURE);
    }

    #[test]
    fn async_hal_late_cca_error_after_ackreq0_immediate_tx_done_does_not_retry_or_duplicate_status()
    {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct AsyncCcaFailHal {
            now_us: u64,
            pending_result: Option<Result<(), HalError>>,
            tx_starts: usize,
        }
        impl RadioHal for AsyncCcaFailHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                self.tx_starts += 1;
                self.pending_result = Some(Err(HalError::ChannelBusy));
                Ok(())
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                self.tx_starts += 1;
                self.pending_result = Some(Err(HalError::ChannelBusy));
                Ok(())
            }
            fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
                self.pending_result.take()
            }
        }

        let mut rcp = MultipanRcp::new(AsyncCcaFailHal {
            now_us: 1_000,
            pending_result: None,
            tx_starts: 0,
        });
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        // Data frame with AckReq == 0 (FCF byte 0 = 0x41: Data + PAN ID compression, no ACK req).
        let psdu = [
            0x41u8, 0x88, 0x23, 0x8F, 0xB1, 0xFF, 0xFF, 0x00, 0x04, 0xAA, 0xBB, 0x00, 0x00,
        ];
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 2,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 64];
        let sp_len = encode_stream_raw_tx(&psdu, &tx_meta, &mut sp).unwrap();
        assert!(rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..sp_len],
            ))
            .unwrap()
            .is_none());

        let mut tx_done = [0u8; MAX_SPINEL_PACKET_LEN];
        // AckReq == 0 completes immediately with SPINEL_STATUS_OK and does not arm PendingAckWait.
        let (out1, w1) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out1,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 9,
            }
        );
        let n1 = w1.expect("AckReq == 0 TX must emit immediate LastStatus");
        let done_frame = decode_spinel_frame(&tx_done[..n1]).unwrap();
        assert_eq!(done_frame.header.iid, Iid::Thread);
        assert_eq!(done_frame.header.tid, 9);
        assert_eq!(done_frame.cmd, SpinelCmd::PropValueIs);
        assert_eq!(done_frame.prop, Some(SpinelProp::LastStatus));
        assert_eq!(done_frame.payload.first().copied(), Some(SPINEL_STATUS_OK));
        assert!(!rcp.has_pending_ack_wait());
        assert_eq!(rcp.hal().tx_starts, 1);

        // Subsequent hal.poll_tx_complete() == Some(Err(HalError::ChannelBusy)) must NOT retry
        // the already-completed frame or emit a duplicate LastStatus.
        let (out2, w2) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(out2, TxPollOutcome::Idle);
        assert!(w2.is_none());
        assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 0);
        assert_eq!(rcp.hal().tx_starts, 1);

        // Advancing time confirms no retry was scheduled.
        rcp.hal_mut().now_us += 100_000;
        let (out3, w3) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(out3, TxPollOutcome::Idle);
        assert!(w3.is_none());
        assert_eq!(rcp.hal().tx_starts, 1);
    }

    // Found on real ZBT-2 hardware (2026-12-05): aiospinel.protocol.probe() / universal-silabs-flasher splits on ';'
    #[test]
    fn ncp_version_string_has_semicolon_delimiters_for_aiospinel_probe() {
        assert_eq!(NCP_VERSION_STRING.last().copied(), Some(0));
        let s = core::str::from_utf8(&NCP_VERSION_STRING[..NCP_VERSION_STRING.len() - 1]).unwrap();
        let parts: Vec<&str> = s.split(';').collect();
        assert!(
            parts.len() >= 3,
            "NCP_VERSION_STRING must have >= 3 ';'-delimited segments for aiospinel.protocol.probe(), got {s:?}"
        );
        assert!(parts[0].starts_with("OPENTHREAD/"));
    }

    // Found on real ZBT-2 hardware (2026-12-05): PhyRssi must return instantaneous ambient RSSI, not stale last_rx_rssi_dbm.
    #[test]
    fn phy_rssi_and_noise_floor_use_hal_ambient_rssi_not_stale_last_rx() {
        use ieee802154_core::spinel::decode_stream_raw_rx;

        struct AmbientHal {
            ambient: i8,
            sensitivity: i8,
            cca_threshold: i8,
        }
        impl RadioHal for AmbientHal {
            fn now_us(&self) -> u64 {
                50_000
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn ambient_rssi_dbm(&self) -> i8 {
                self.ambient
            }
            fn rx_sensitivity_dbm(&self) -> i8 {
                self.sensitivity
            }
            fn set_cca_threshold(&mut self, dbm: i8) -> Result<(), HalError> {
                self.cca_threshold = dbm;
                Ok(())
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

        let mut rcp = MultipanRcp::new(AmbientHal {
            ambient: -91,
            sensitivity: -104,
            cca_threshold: -75,
        });
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        // Receive a loud frame at -35 dBm.
        let mut raw = [0u8; 64];
        let len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2006,
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0xB18F),
                dst_addr: Addr::Short(0x0400),
                src_pan_id: None,
                src_addr: Addr::Short(0x1111),
                aux_security: None,
                header_ies: &[],
                payload: b"loud",
            },
            &mut raw,
        )
        .unwrap();
        let outcome = rcp.on_frame_received_with_rssi(&raw[..len], 50_000, -35, 250);
        let pkt = outcome.iter_packets().next().unwrap();
        let sp = decode_spinel_frame(pkt.as_bytes()).unwrap();
        let (_psdu, rx_meta) = decode_stream_raw_rx(sp.payload).unwrap();
        assert_eq!(rx_meta.rssi, -35);
        assert_eq!(rx_meta.noise_floor, -91);

        // PhyRssi must report ambient (-91), NOT stale last_rx_rssi_dbm (-35).
        let rssi = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                1,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::PhyRssi),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(rssi.as_bytes()).unwrap().payload,
            &[(-91i8) as u8]
        );
        // PhyRxSensitivity reports hal.rx_sensitivity_dbm() (-104).
        let sens = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                2,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::PhyRxSensitivity),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(sens.as_bytes()).unwrap().payload,
            &[(-104i8) as u8]
        );
        // PhyCcaThreshold SET forwards to hal.set_cca_threshold().
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyCcaThreshold),
            &[(-83i8) as u8],
        ))
        .unwrap()
        .unwrap();
        assert_eq!(rcp.hal().cca_threshold, -83);
    }

    // Found on real ZBT-2 hardware (2026-12-05): HW_CSMA_BACKOFF = true must not 5x-multiply CCA retries.
    #[test]
    fn hw_csma_backoff_does_not_multiply_cca_retries_in_software() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct HwCsmaBusyHal {
            now_us: u64,
            tx_attempts: usize,
        }
        impl RadioHal for HwCsmaBusyHal {
            const HW_CSMA_BACKOFF: bool = true;
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                false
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
                Err(HalError::ChannelBusy)
            }
        }

        let mut rcp = MultipanRcp::new(HwCsmaBusyHal {
            now_us: 10_000,
            tx_attempts: 0,
        });
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        let psdu = [0x41u8, 0x88, 0x05, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0, 0];
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut sp = [0u8; 64];
        let sp_len = encode_stream_raw_tx(&psdu, &tx_meta, &mut sp).unwrap();
        assert!(rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &sp[..sp_len],
            ))
            .unwrap()
            .is_none());

        // Found on real ZBT-2 hardware (2026-12-05): With HW_CSMA_BACKOFF = true, allow
        // at most 1 software CSMA retry (2 hardware CSMA bursts = 10 CCA tries max, ~25 ms)
        // instead of 5x (130 ms) or 0x (spurious TxErrCca on transient Wi-Fi bursts).
        let mut tx_done = [0u8; MAX_SPINEL_PACKET_LEN];
        let (out1, written1) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out1,
            TxPollOutcome::CcaRetryQueued {
                iid: Iid::Thread,
                retries: 1,
            }
        );
        assert!(written1.is_none());

        rcp.hal_mut().now_us += 20_000;
        let (out, written) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out,
            TxPollOutcome::ChannelAccessFailure {
                iid: Iid::Thread,
                tid: 4,
            }
        );
        let n = written.expect("terminal CCA failure must emit LastStatus after 1 SW retry");
        let f = decode_spinel_frame(&tx_done[..n]).unwrap();
        assert_eq!(f.payload.first().copied(), Some(SPINEL_STATUS_CCA_FAILURE));
        assert_eq!(
            rcp.hal().tx_attempts,
            2,
            "HW_CSMA_BACKOFF must invoke hardware at most twice (1 SW retry), not 5x"
        );
        assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 0);
    }

    // Found on real ZBT-2 hardware (2026-12-05): ASYNC_TX = true arms PendingAckWait on TX_PACKET_SENT and defers AckReq == 0 TX-done.
    #[test]
    fn async_tx_arms_ack_wait_on_tx_sent_and_defers_no_ack_tx_done() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        struct AsyncTxHal {
            now_us: u64,
            tx_complete: Option<Result<(), HalError>>,
        }
        impl RadioHal for AsyncTxHal {
            const ASYNC_TX: bool = true;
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
            fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
                self.tx_complete.take()
            }
        }

        let mut rcp = MultipanRcp::new(AsyncTxHal {
            now_us: 10_000,
            tx_complete: None,
        });
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }

        let mut tx_done = [0u8; MAX_SPINEL_PACKET_LEN];

        let default_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        // Part A: AckReq == 0 must defer SPINEL_STATUS_OK until poll_tx_complete() == Some(Ok(())).
        let no_ack_psdu = [0x41u8, 0x88, 0x10, 0x8F, 0xB1, 0xFF, 0xFF, 0x00, 0x04, 0, 0];
        let mut sp = [0u8; 64];
        let sp_len = encode_stream_raw_tx(&no_ack_psdu, &default_meta, &mut sp).unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &sp[..sp_len],
        ))
        .unwrap();

        let (out_start, w_start) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out_start,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 2,
            }
        );
        assert!(
            w_start.is_none(),
            "ASYNC_TX AckReq==0 must defer TX-done until poll_tx_complete()"
        );

        // Still in flight -> Busy, no TX-done.
        rcp.hal_mut().now_us += 5_000;
        let (out_busy, w_busy) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(out_busy, TxPollOutcome::Busy);
        assert!(w_busy.is_none());

        // Hardware signals TX_PACKET_SENT -> now emits SPINEL_STATUS_OK.
        rcp.hal_mut().tx_complete = Some(Ok(()));
        let (out_done, w_done) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(
            out_done,
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 2,
            }
        );
        let n = w_done.expect("poll_tx_complete Ok(()) must emit SPINEL_STATUS_OK for AckReq==0");
        assert_eq!(
            decode_spinel_frame(&tx_done[..n]).unwrap().payload[0],
            SPINEL_STATUS_OK
        );

        // Part B: AckReq == 1 (non-2015 Imm-Ack) waits up to 35_000 us pre-CSMA, then arms 1_000 us ACK timeout on TX_PACKET_SENT.
        let ack_req_psdu = [0x61u8, 0x88, 0x22, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0, 0];
        let sp_len2 = encode_stream_raw_tx(&ack_req_psdu, &default_meta, &mut sp).unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &sp[..sp_len2],
        ))
        .unwrap();

        let (_, w_arm) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert!(w_arm.is_none());
        assert!(rcp.has_pending_ack_wait());

        // Even after 10_000 us of CSMA backoff, pre-TX safety deadline (35_000 us) has NOT expired!
        rcp.hal_mut().now_us += 10_000;
        let (out_wait, w_wait) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(out_wait, TxPollOutcome::Busy);
        assert!(w_wait.is_none());
        assert!(rcp.has_pending_ack_wait());

        // TX_PACKET_SENT fires -> arms 1_050 us Imm-Ack timeout from now_us.
        rcp.hal_mut().tx_complete = Some(Ok(()));
        let (out_sent, w_sent) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert_eq!(out_sent, TxPollOutcome::Busy);
        assert!(w_sent.is_none());
        assert!(rcp.has_pending_ack_wait());

        // 900 us later -> still waiting for ACK (1_050 us window for 2006 Imm-Ack).
        rcp.hal_mut().now_us += 900;
        assert_eq!(
            rcp.poll_tx_with_spinel(&mut tx_done),
            (TxPollOutcome::Busy, None)
        );

        // 200 us later (total 1_100 us > 1_050 us) -> NO_ACK emitted!
        rcp.hal_mut().now_us += 200;
        let (_, w_noack) = rcp.poll_tx_with_spinel(&mut tx_done);
        let n2 = w_noack.expect("ACK timeout after TX_PACKET_SENT must emit NO_ACK");
        assert_eq!(
            decode_spinel_frame(&tx_done[..n2]).unwrap().payload[0],
            SPINEL_STATUS_NO_ACK
        );
        assert!(!rcp.has_pending_ack_wait());
    }

    // Found on real ZBT-2 hardware (2026-12-05): TxDeadlineMissed within 500 us falls back to transmit_immediate.
    #[test]
    fn ack_tx_deadline_missed_within_500us_falls_back_to_immediate_and_counts_drops() {
        struct LateAckHal {
            now_us: u64,
            immediate_calls: usize,
            immediate_should_fail: bool,
        }
        impl RadioHal for LateAckHal {
            fn now_us(&self) -> u64 {
                self.now_us
            }
            fn set_channel(&mut self, _channel: u8) {}
            fn set_tx_power(&mut self, _dbm: i8) {}
            fn cca_clear(&mut self) -> bool {
                true
            }
            fn transmit_immediate(&mut self, _frame: &[u8]) -> Result<(), HalError> {
                self.immediate_calls += 1;
                if self.immediate_should_fail {
                    Err(HalError::HardwareFault)
                } else {
                    Ok(())
                }
            }
            fn transmit_at(&mut self, _tx_time_us: u64, _frame: &[u8]) -> Result<(), HalError> {
                Err(HalError::TxDeadlineMissed)
            }
        }

        let mut rcp = MultipanRcp::new(LateAckHal {
            now_us: 10_250, // 250 us after rx_end_us (10_000): missed 192 us turnaround, but < 500 us
            immediate_calls: 0,
            immediate_should_fail: false,
        });
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
        }

        let mut raw = [0u8; 64];
        let len = build_frame(
            &FrameBuilder {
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
                dst_addr: Addr::Short(0x0400),
                src_pan_id: None,
                src_addr: Addr::Short(0x1111),
                aux_security: None,
                header_ies: &[],
                payload: b"ack-me",
            },
            &mut raw,
        )
        .unwrap();

        match rcp.on_frame_received(&raw[..len], 10_000) {
            RxOutcome::Received { ack_sent, .. } => assert!(ack_sent),
            other => panic!("expected Received with fallback ACK, got {other:?}"),
        }
        assert_eq!(rcp.hal().immediate_calls, 1);
        assert_eq!(rcp.telemetry().imm_acks_sent, 1);
        assert_eq!(rcp.telemetry().acks_dropped, 0);

        // If > 500 us late, do NOT attempt immediate fallback; increment acks_dropped.
        rcp.hal_mut().now_us = 10_600;
        match rcp.on_frame_received(&raw[..len], 10_000) {
            RxOutcome::Received { ack_sent, .. } => assert!(!ack_sent),
            other => panic!("expected Received with dropped ACK, got {other:?}"),
        }
        assert_eq!(rcp.hal().immediate_calls, 1);
        assert_eq!(rcp.telemetry().acks_dropped, 1);
    }

    // Found on real ZBT-2 hardware (2026-12-05): schedule_lead_us dispatches scheduled CSL TX early.
    #[test]
    fn schedule_lead_us_dispatches_scheduled_tx_early_and_edf_orders_thread_high() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(9_000));
        rcp.set_schedule_lead_us(500);

        // Enqueue later deadline (20_000) BEFORE earlier deadline (10_000) -> EDF must dispatch 10_000 first!
        rcp.arbiter_mut()
            .enqueue_raw(Iid::Thread, TxPriority::High, &[0x41; 12], Some(20_000), 2)
            .unwrap();
        rcp.arbiter_mut()
            .enqueue_raw(Iid::Thread, TxPriority::High, &[0x41; 12], Some(10_000), 1)
            .unwrap();

        // At 9_000 (1_000 us before 10_000, > 500 us lead): still ScheduledWait for 10_000.
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::ScheduledWait {
                iid: Iid::Thread,
                tx_time_us: 10_000,
            }
        );

        // At 9_500 (500 us before 10_000, == schedule_lead_us): dispatches tid=1 early!
        rcp.hal_mut().now_us = 9_500;
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid: 1,
            }
        );
        assert_eq!(rcp.hal().tx_log.len(), 1);
        assert_eq!(rcp.hal().tx_log[0].tx_time_us, Some(10_000));
    }

    // Found on real ZBT-2 hardware (2026-12-05): active_tx must not be clobbered by an RX-ACK during PendingAckWait.
    #[test]
    fn rx_ack_does_not_clobber_active_tx_during_pending_ack_wait() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.pan_id = 0xB18F;
            pan.short_addr = 0x0400;
            pan.enabled = true;
            pan.stream_raw_ot_metadata = true;
        }
        {
            let pan = rcp.pan_config_mut(Iid::Zigbee).unwrap();
            pan.pan_id = 0x1234;
            pan.short_addr = 0x0000;
            pan.enabled = true;
        }

        // Start a Thread AckReq=1 TX -> arms PendingAckWait and sets arbiter active_tx = Thread.
        let tx_psdu = [0x61u8, 0x88, 0x44, 0x8F, 0xB1, 0x01, 0x00, 0x00, 0x04, 0, 0];
        let mut sp = [0u8; 64];
        let tx_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let sp_len = encode_stream_raw_tx(&tx_psdu, &tx_meta, &mut sp).unwrap();
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &sp[..sp_len],
        ))
        .unwrap();

        let mut tx_done = [0u8; MAX_SPINEL_PACKET_LEN];
        let (_, w) = rcp.poll_tx_with_spinel(&mut tx_done);
        assert!(w.is_none());
        assert!(rcp.has_pending_ack_wait());
        assert_eq!(rcp.arbiter().active_tx_iid_at(10_100), Some(Iid::Thread));

        // While Thread is awaiting its ACK, a unicast Zigbee frame arrives and triggers an RX-ACK!
        let mut zb_raw = [0u8; 64];
        let zb_len = build_frame(
            &FrameBuilder {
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
                seq_num: Some(0x77),
                dst_pan_id: Some(0x1234),
                dst_addr: Addr::Short(0x0000),
                src_pan_id: None,
                src_addr: Addr::Short(0x2222),
                aux_security: None,
                header_ies: &[],
                payload: b"zb",
            },
            &mut zb_raw,
        )
        .unwrap();
        match rcp.on_frame_received(&zb_raw[..zb_len], 10_100) {
            RxOutcome::Received { iid, ack_sent, .. } => {
                assert_eq!(iid, Iid::Zigbee);
                assert!(ack_sent);
            }
            other => panic!("expected Zigbee RX with ACK, got {other:?}"),
        }

        // Arbiter's active_tx_iid MUST still be Thread (NOT clobbered to Zigbee)!
        assert_eq!(rcp.arbiter().active_tx_iid_at(10_200), Some(Iid::Thread));
        assert!(rcp.has_pending_ack_wait());

        // Also verify encode_reset_status_frame encodes TID=0 PROP_VALUE_IS(LAST_STATUS, status).
        let mut reset_buf = [0u8; 8];
        let n =
            encode_reset_status_frame(Iid::Thread, SPINEL_STATUS_RESET_SOFTWARE, &mut reset_buf)
                .unwrap();
        let rf = decode_spinel_frame(&reset_buf[..n]).unwrap();
        assert_eq!(rf.header.iid, Iid::Thread);
        assert_eq!(rf.header.tid, 0);
        assert_eq!(rf.cmd, SpinelCmd::PropValueIs);
        assert_eq!(rf.prop, Some(SpinelProp::LastStatus));
        assert_eq!(rf.payload, &[SPINEL_STATUS_RESET_SOFTWARE]);
    }

    #[test]
    fn otbr_forward_compat_prop_not_found_chan_max_power_and_submac_tx_done_sanitization() {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));

        // 1. Unknown/unsupported properties across GET, SET, INSERT, REMOVE MUST return
        //    SPINEL_STATUS_PROP_NOT_FOUND (13) - never UNIMPLEMENTED (2) or FAILURE (1).
        for (cmd, prop, payload) in [
            (SpinelCmd::PropValueGet, SpinelProp::Unknown(42), &[][..]), // PHY_FEM_LNA_GAIN
            (SpinelCmd::PropValueSet, SpinelProp::Unknown(42), &[0u8][..]),
            (SpinelCmd::PropValueGet, SpinelProp::Unknown(43), &[][..]), // PHY_CHAN_MAX_POWER (write-only)
            (
                SpinelCmd::PropValueSet,
                SpinelProp::Unknown(0x120D), // future PHY_CHAN_TARGET_POWER / calibration
                &[15u8, 0, 0][..],
            ),
            (SpinelCmd::PropValueGet, SpinelProp::Unknown(67), &[][..]),
            (SpinelCmd::PropValueSet, SpinelProp::Unknown(67), &[3u8][..]),
            (
                SpinelCmd::PropValueInsert,
                SpinelProp::Unknown(0x3FFF),
                &[1u8][..],
            ),
            (
                SpinelCmd::PropValueRemove,
                SpinelProp::Unknown(0x3FFF),
                &[1u8][..],
            ),
        ] {
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(Iid::Thread, 2, cmd, Some(prop), payload))
                .unwrap()
                .unwrap();
            let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
            assert_eq!(dec.cmd, SpinelCmd::PropValueIs);
            assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
            assert_eq!(
                dec.payload,
                &[SPINEL_STATUS_PROP_NOT_FOUND],
                "expected PROP_NOT_FOUND (13) for {cmd:?} {prop:?}"
            );
        }

        // 2. RCP API version negotiation properties match OpenThread 1.4+ / OTBR 3.5-4.x.
        let api_v = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                3,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::RcpApiVersion),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(api_v.as_bytes()).unwrap().payload,
            &[11u8]
        );
        let min_host = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                4,
                SpinelCmd::PropValueGet,
                Some(SpinelProp::RcpMinHostApiVersion),
                &[],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(min_host.as_bytes()).unwrap().payload,
            &[4u8]
        );

        // 3. SPINEL_PROP_PHY_CHAN_MAX_POWER (43 / 0x2B) SET clamps TX power per channel,
        //    updates active HAL power immediately, and clears cap on 0x7F (i8::MAX).
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyTxPower),
            &[6u8],
        ))
        .unwrap();
        assert_eq!(rcp.effective_tx_power_dbm(Iid::Thread), 6);
        assert_eq!(rcp.hal().tx_power_dbm, 6);

        let set_cap = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Unknown(SPINEL_PROP_PHY_CHAN_MAX_POWER)),
                &[15u8, 2u8],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(set_cap.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );
        assert_eq!(rcp.chan_max_power_dbm(15), Some(2));
        assert_eq!(rcp.effective_tx_power_dbm(Iid::Thread), 2);
        assert_eq!(rcp.hal().tx_power_dbm, 2);

        // Clearing channel cap with OT_RADIO_POWER_INVALID (0x7F = i8::MAX) restores 6 dBm.
        let clear_cap = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Unknown(SPINEL_PROP_PHY_CHAN_MAX_POWER)),
                &[15u8, i8::MAX as u8],
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_spinel_frame(clear_cap.as_bytes()).unwrap().payload,
            &[SPINEL_STATUS_OK]
        );
        assert_eq!(rcp.effective_tx_power_dbm(Iid::Thread), 6);
        assert_eq!(rcp.hal().tx_power_dbm, 6);

        // Invalid channel or wrong length rejected with INVALID_ARGUMENT.
        for bad in [&[10u8, 0u8][..], &[27u8, 0u8][..], &[15u8][..]] {
            let err = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    8,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::Unknown(SPINEL_PROP_PHY_CHAN_MAX_POWER)),
                    bad,
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_spinel_frame(err.as_bytes()).unwrap().payload,
                &[SPINEL_STATUS_INVALID_ARGUMENT]
            );
        }

        // 4. OpenThread SubMac::HandleTransmitDone() status sanitization:
        //    Every disallowed status passed to build_tx_done_spinel / reply_stream_raw_tx_error
        //    for Iid::Thread MUST map to SPINEL_STATUS_DROPPED (14 = OT_ERROR_ABORT).
        rcp.pan_config_mut(Iid::Thread)
            .unwrap()
            .stream_raw_ot_metadata = true;
        for disallowed in [
            SPINEL_STATUS_FAILURE,
            SPINEL_STATUS_UNIMPLEMENTED,
            SPINEL_STATUS_INVALID_ARGUMENT,
            SPINEL_STATUS_INVALID_STATE,
            SPINEL_STATUS_NOMEM,
            SPINEL_STATUS_PROP_NOT_FOUND,
        ] {
            let pkt = rcp
                .build_tx_done_spinel(Iid::Thread, 9, disallowed, None, None)
                .unwrap();
            let dec = decode_spinel_frame(pkt.as_bytes()).unwrap();
            assert_eq!(dec.payload, &[SPINEL_STATUS_DROPPED, 0, 0]);

            let sync_err = rcp
                .reply_stream_raw_tx_error(Iid::Thread, 9, disallowed)
                .unwrap()
                .unwrap();
            let sync_dec = decode_spinel_frame(sync_err.as_bytes()).unwrap();
            assert_eq!(sync_dec.payload, &[SPINEL_STATUS_DROPPED, 0, 0]);
        }

        // Allowed SubMac statuses pass through unchanged.
        for allowed in [
            SPINEL_STATUS_OK,
            SPINEL_STATUS_NO_ACK,
            SPINEL_STATUS_CCA_FAILURE,
            SPINEL_STATUS_DROPPED,
        ] {
            let pkt = rcp
                .build_tx_done_spinel(Iid::Thread, 10, allowed, None, None)
                .unwrap();
            let dec = decode_spinel_frame(pkt.as_bytes()).unwrap();
            assert_eq!(dec.payload[0], allowed);
        }
    }
}
