// SPDX-License-Identifier: MIT OR Apache-2.0
//! Clean-room RCP specification tests (P0 catalog: CR03, CR05, CR17, CR25/CR26,
//! CR28/CR29/CR30, CR31/CR32, CR36).

use ieee802154_core::aes_ccm::{build_nonce, ccm_star_decrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, AuxSecurityHeader, FrameBuilder, FrameControl,
    FrameType, FrameVersion, KeyIdentifier, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_tx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawTxMeta,
};
use multipan_rcp::{
    ArbiterDecision, ArbiterError, HalError, MatchAddr, MultipanRcp, RadioHal, RxOutcome,
    SourceMatchTable, TxArbiter, TxPollOutcome, TxPriority, TxRequest, A_TURNAROUND_TIME_US,
    SPINEL_STATUS_CCA_FAILURE, SPINEL_STATUS_RESET_SOFTWARE,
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
    deadline_missed_count: u64,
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
            deadline_missed_count: 0,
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
        if frame.len() > MAX_PSDU_LEN {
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
        if frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        if tx_time_us < self.now_us {
            self.deadline_missed_count += 1;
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

fn make_rcp_mac_key_payload(
    key_id: u8,
    prev: Option<&[u8; 16]>,
    curr: &[u8; 16],
    next: Option<&[u8; 16]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 2 + 16 + 2 + 16 + 2 + 16);
    out.push(1); // KeyIdMode = 1 (KeyIndex)
    out.push(key_id);
    match prev {
        Some(k) => {
            out.extend_from_slice(&16u16.to_le_bytes());
            out.extend_from_slice(k);
        }
        None => out.extend_from_slice(&0u16.to_le_bytes()),
    }
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(curr);
    match next {
        Some(k) => {
            out.extend_from_slice(&16u16.to_le_bytes());
            out.extend_from_slice(k);
        }
        None => out.extend_from_slice(&0u16.to_le_bytes()),
    }
    out
}

fn build_short_data_frame(
    version: FrameVersion,
    ack_request: bool,
    seq: u8,
    pan_id: u16,
    dst: u16,
    src: u16,
) -> Vec<u8> {
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: version,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(dst),
        src_pan_id: None,
        src_addr: Addr::Short(src),
        aux_security: None,
        header_ies: &[],
        payload: b"clean-room-payload",
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut raw).unwrap();
    raw[..n].to_vec()
}

fn build_secured_2015_ext_frame(
    ack_request: bool,
    seq: u8,
    dst_ext: u64,
    src_ext: u64,
    key_index: u8,
    frame_counter: u32,
    payload: &[u8],
) -> Vec<u8> {
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: true,
            frame_pending: false,
            ack_request,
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
            key_id: KeyIdentifier::KeyIndex(key_index),
            frame_counter: Some(frame_counter),
            asn_in_nonce: false,
        }),
        header_ies: &[],
        payload,
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut raw).unwrap();
    raw[..n].to_vec()
}

fn verify_encrypted_enh_ack(
    ack_bytes: &[u8],
    key: &[u8; 16],
    coord_ext: u64,
    expected_seq: u8,
    expected_fc: u32,
    expected_fpb: bool,
) {
    let parsed = parse_frame(ack_bytes).expect("Enh-Ack must parse");
    assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
    assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
    assert!(parsed.prefix.fcf.security_enabled);
    assert_eq!(parsed.prefix.fcf.frame_pending, expected_fpb);
    assert_eq!(parsed.prefix.seq_num, Some(expected_seq));

    let aux = parsed.aux_security.expect("Enh-Ack must have AuxSec");
    assert_eq!(aux.sec_level, SecurityLevel::EncMic32);
    assert_eq!(aux.frame_counter, Some(expected_fc));

    let mic_len = aux.sec_level.mic_len();
    let payload_end = ack_bytes.len() - 2 - mic_len;
    let aad = &ack_bytes[..parsed.mhr_len];
    let ciphertext = &ack_bytes[parsed.mhr_len..payload_end];
    let mic = &ack_bytes[payload_end..ack_bytes.len() - 2];
    let nonce = build_nonce(coord_ext, expected_fc, aux.sec_level);
    let mut pt = ciphertext.to_vec();
    ccm_star_decrypt(key, &nonce, aad, &mut pt, mic, aux.sec_level)
        .expect("Enh-Ack CCM* authentication must succeed");
}

#[test]
fn cr03_imm_ack_vs_enh_ack_version_selection_and_ar0_matrix() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
    {
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = 0xB18F;
        pan.short_addr = 0x0001;
        pan.ext_addr = 0x0011_2233_4455_6677;
        pan.enabled = true;
    }

    // 1. AR=1 with 2003 and 2006 frames -> 5-byte Imm-Ack.
    for (idx, version) in [FrameVersion::Ieee2003, FrameVersion::Ieee2006]
        .into_iter()
        .enumerate()
    {
        let seq = 0x10 + idx as u8;
        let frame = build_short_data_frame(version, true, seq, 0xB18F, 0x0001, 0x2222);
        let rx_end = 20_000 + (idx as u64) * 5_000;

        let plan = rcp
            .on_header_prefix(&frame[..9], rx_end - 1_000, Some(frame.len()))
            .expect("AR=1 2003/2006 frame must produce Imm-Ack plan");
        assert!(!plan.is_enh_ack);
        assert_eq!(plan.ack_len, 5);
        assert_eq!(plan.seq_num, Some(seq));

        let tx_before = rcp.hal().tx_log.len();
        match rcp.on_frame_received(&frame, rx_end) {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ack_tx_time_us,
                ..
            } => {
                assert_eq!(iid, Iid::Thread);
                assert!(ack_sent);
                assert!(!ack_was_enh);
                assert_eq!(ack_tx_time_us, Some(rx_end + A_TURNAROUND_TIME_US));
            }
            other => panic!("unexpected outcome for {:?}: {:?}", version, other),
        }

        assert_eq!(rcp.hal().tx_log.len(), tx_before + 1);
        let ack = &rcp.hal().tx_log.last().unwrap().frame;
        assert_eq!(
            ack.len(),
            5,
            "{:?} Imm-Ack must be exactly 5 bytes",
            version
        );
        let parsed = parse_frame(ack).unwrap();
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert_ne!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
        assert_eq!(parsed.prefix.seq_num, Some(seq));
    }
    assert_eq!(rcp.telemetry().imm_acks_sent, 2);
    assert_eq!(rcp.telemetry().enh_acks_sent, 0);

    // 2. AR=1 with 2015 frame -> IEEE 802.15.4-2015 Enh-Ack (> 5 bytes).
    let f2015 = build_short_data_frame(FrameVersion::Ieee2015, true, 0x33, 0xB18F, 0x0001, 0x2222);
    let plan2015 = rcp
        .on_header_prefix(&f2015[..9], 39_000, Some(f2015.len()))
        .expect("AR=1 2015 frame must produce Enh-Ack plan");
    assert!(plan2015.is_enh_ack);
    assert!(plan2015.ack_len > 5);

    let tx_before = rcp.hal().tx_log.len();
    match rcp.on_frame_received(&f2015, 40_000) {
        RxOutcome::Received {
            iid,
            ack_sent,
            ack_was_enh,
            ack_tx_time_us,
            ..
        } => {
            assert_eq!(iid, Iid::Thread);
            assert!(ack_sent);
            assert!(ack_was_enh);
            assert_eq!(ack_tx_time_us, Some(40_000 + A_TURNAROUND_TIME_US));
        }
        other => panic!("unexpected outcome for 2015 AR=1: {:?}", other),
    }
    assert_eq!(rcp.hal().tx_log.len(), tx_before + 1);
    let enh_ack = &rcp.hal().tx_log.last().unwrap().frame;
    assert!(enh_ack.len() > 5);
    let parsed_enh = parse_frame(enh_ack).unwrap();
    assert_eq!(parsed_enh.prefix.fcf.frame_type, FrameType::Ack);
    assert_eq!(parsed_enh.prefix.fcf.frame_version, FrameVersion::Ieee2015);
    assert_eq!(parsed_enh.prefix.seq_num, Some(0x33));
    assert_eq!(rcp.telemetry().enh_acks_sent, 1);

    // 3. AR=0 for ALL versions (2003, 2006, 2015) -> 0 ACK bytes emitted.
    let tx_count_before_ar0 = rcp.hal().tx_log.len();
    for (idx, version) in [
        FrameVersion::Ieee2003,
        FrameVersion::Ieee2006,
        FrameVersion::Ieee2015,
    ]
    .into_iter()
    .enumerate()
    {
        let frame =
            build_short_data_frame(version, false, 0x40 + idx as u8, 0xB18F, 0x0001, 0x2222);
        let rx_end = 60_000 + (idx as u64) * 5_000;
        assert!(
            rcp.on_header_prefix(&frame[..9], rx_end - 1_000, Some(frame.len()))
                .is_none(),
            "AR=0 {:?} must not produce an ACK plan",
            version
        );
        match rcp.on_frame_received(&frame, rx_end) {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ack_tx_time_us,
                ..
            } => {
                assert_eq!(iid, Iid::Thread);
                assert!(!ack_sent, "AR=0 {:?} must not send ACK", version);
                assert!(!ack_was_enh);
                assert_eq!(ack_tx_time_us, None);
            }
            other => panic!("unexpected outcome for AR=0 {:?}: {:?}", version, other),
        }
    }
    assert_eq!(rcp.hal().tx_log.len(), tx_count_before_ar0);
    assert_eq!(rcp.telemetry().imm_acks_sent, 2);
    assert_eq!(rcp.telemetry().enh_acks_sent, 1);
}

#[test]
fn cr05_csl_ie_period_0_1_65535_and_u32_wraparound_math() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(0));
    {
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = 0xB18F;
        pan.short_addr = 0x0001;
        pan.ext_addr = 0xCAFE_BABE_0000_0001;
        pan.enabled = true;
    }

    let frame = build_short_data_frame(FrameVersion::Ieee2015, true, 0x01, 0xB18F, 0x0001, 0x1234);

    // Reference modular CSL phase math in u128 (cannot overflow).
    let expected_phase = |period: u16, ref_us: u64, ack_mhr_tx_us: u64| -> u16 {
        let period_us = (period as u128) * 160;
        let delta_us = if ref_us >= ack_mhr_tx_us {
            ((ref_us as u128) - (ack_mhr_tx_us as u128)) % period_us
        } else {
            let elapsed = ((ack_mhr_tx_us as u128) - (ref_us as u128)) % period_us;
            if elapsed == 0 {
                0
            } else {
                period_us - elapsed
            }
        };
        let phase = (delta_us / 160) as u16;
        assert!(phase < period);
        phase
    };

    // 1. period = 0 -> zero divide-by-zero panic; Enh-Ack emitted without CSL IE.
    {
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.csl_period = 0;
        pan.csl_phase_ref_us = 123_456;
    }
    rcp.hal_mut().now_us = 10_000;
    let plan0 = rcp
        .on_header_prefix(&frame[..9], 9_000, Some(frame.len()))
        .unwrap();
    assert_eq!(plan0.csl_phase, None);
    let outcome0 = rcp.on_frame_received(&frame, 10_000);
    assert!(matches!(
        outcome0,
        RxOutcome::Received {
            ack_sent: true,
            ack_was_enh: true,
            ..
        }
    ));
    let parsed0 = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
    assert!(parsed0.csl_ie.is_none());

    // 2. period = 1 (160 us) -> phase is always 0 in [0, 0].
    for &(ref_us, rx_end_us) in &[
        (100_000u64, 50_000u64),
        (50_000, 50_000),
        (50_000, 100_000),
        ((u32::MAX as u64) + 500, (u32::MAX as u64) - 500),
    ] {
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.csl_period = 1;
            pan.csl_phase_ref_us = ref_us;
        }
        rcp.hal_mut().now_us = rx_end_us;
        let outcome = rcp.on_frame_received(&frame, rx_end_us);
        assert!(matches!(
            outcome,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let parsed = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        let csl = parsed.csl_ie.expect("period=1 must emit CSL IE");
        assert_eq!(csl.csl_period, 1);
        assert_eq!(csl.csl_phase, 0);
    }

    // 3. period = 65535 and timestamps straddling u32::MAX (both < u32::MAX delta and > u32::MAX delta).
    let cases: &[(u16, u64, u64)] = &[
        // Straddling u32::MAX with small forward delta
        (
            65535,
            (u32::MAX as u64) + 12_345,
            (u32::MAX as u64) - 10_000,
        ),
        // Straddling u32::MAX with small backward delta
        (
            65535,
            (u32::MAX as u64) - 10_000,
            (u32::MAX as u64) + 12_345,
        ),
        // Exact boundary: ref_us just below period_us wrap
        (65535, 100_000 + (65535u64 * 160) - 160, 100_000 - 384),
        // Forward delta > u32::MAX
        (65535, (u32::MAX as u64) + 5_000_000_000, 1_000_000),
        // Backward delta > u32::MAX
        (65535, 1_000_000, (u32::MAX as u64) + 5_000_000_000),
        // Mid-range period straddling u32::MAX
        (
            3125,
            (u32::MAX as u64) + 160_000,
            (u32::MAX as u64) - 80_000,
        ),
    ];

    for &(period, ref_us, rx_end_us) in cases {
        {
            let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
            pan.csl_period = period;
            pan.csl_phase_ref_us = ref_us;
        }
        rcp.hal_mut().now_us = rx_end_us;
        let outcome = rcp.on_frame_received(&frame, rx_end_us);
        assert!(matches!(
            outcome,
            RxOutcome::Received {
                ack_sent: true,
                ack_was_enh: true,
                ..
            }
        ));
        let parsed = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        let csl = parsed.csl_ie.expect("non-zero period must emit CSL IE");
        assert_eq!(csl.csl_period, period);
        // Enh-Ack MHR TX timestamp = rx_end_us + 192 (turnaround) + 192 (SHR+PHR) = rx_end_us + 384.
        let ack_mhr_tx_us = rx_end_us + A_TURNAROUND_TIME_US + 192;
        let want = expected_phase(period, ref_us, ack_mhr_tx_us);
        assert_eq!(
            csl.csl_phase, want,
            "mismatch for period={}, ref_us={}, rx_end_us={}",
            period, ref_us, rx_end_us
        );
        assert!(csl.csl_phase < period);
    }
}

#[test]
fn cr17_cmd_reset_on_iid1_preserves_iid0_live_rx_ack_tx_keys_and_channel() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));

    let thread_prev = [0x11u8; 16];
    let thread_key = [0x22u8; 16];
    let thread_next = [0x33u8; 16];
    let zigbee_key = [0xAAu8; 16];
    let thread_ext: u64 = 0xDEAD_BEEF_0000_0001;
    let thread_child_ext: u64 = 0x1122_3344_5566_7788;

    // Configure IID 0 (Thread): Ch 15, PAN 0xB18F, ext/short, RcpMacKey, SourceMatch, queued TX.
    for cmd in [
        spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyChan),
            &[15],
        ),
        spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0xB18Fu16.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &0x0400u16.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Laddr),
            &thread_ext.to_be_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &make_rcp_mac_key_payload(3, Some(&thread_prev), &thread_key, Some(&thread_next)),
        ),
        spinel_cmd(
            Iid::Thread,
            6,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &250u32.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchEnabled),
            &[1],
        ),
        spinel_cmd(
            Iid::Thread,
            8,
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &thread_child_ext.to_be_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            9,
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &0x1234u16.to_le_bytes(),
        ),
    ] {
        rcp.handle_spinel_frame(&cmd).unwrap();
    }

    // Queue a Thread TX frame on IID 0.
    let thread_tx =
        build_short_data_frame(FrameVersion::Ieee2015, true, 0x09, 0xB18F, 0x1234, 0x0400);
    rcp.handle_spinel_frame(&spinel_cmd(
        Iid::Thread,
        10,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &thread_tx,
    ))
    .unwrap();

    // Configure IID 1 (Zigbee): Ch 15, PAN 0x1234, RcpMacKey, SourceMatch, queued TX.
    for cmd in [
        spinel_cmd(
            Iid::Zigbee,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyChan),
            &[15],
        ),
        spinel_cmd(
            Iid::Zigbee,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0x1234u16.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Zigbee,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &0x0000u16.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Zigbee,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &make_rcp_mac_key_payload(1, None, &zigbee_key, None),
        ),
        spinel_cmd(
            Iid::Zigbee,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchEnabled),
            &[1],
        ),
        spinel_cmd(
            Iid::Zigbee,
            6,
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &0xABCDu16.to_le_bytes(),
        ),
    ] {
        rcp.handle_spinel_frame(&cmd).unwrap();
    }

    let zigbee_tx =
        build_short_data_frame(FrameVersion::Ieee2006, true, 0x0A, 0x1234, 0xABCD, 0x0000);
    rcp.handle_spinel_frame(&spinel_cmd(
        Iid::Zigbee,
        7,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &zigbee_tx,
    ))
    .unwrap();

    assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 1);
    assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 1);
    assert_eq!(rcp.src_match().count_iid(Iid::Thread), 2);
    assert_eq!(rcp.src_match().count_iid(Iid::Zigbee), 1);

    // Send CMD_RESET on IID 1, then SoftResetIid on IID 1.
    for reset_cmd in [SpinelCmd::Reset, SpinelCmd::SoftResetIid] {
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(Iid::Zigbee, 0, reset_cmd, None, &[]))
            .unwrap()
            .unwrap();
        let decoded = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(decoded.header.iid, Iid::Zigbee);
        assert_eq!(decoded.payload, &[SPINEL_STATUS_RESET_SOFTWARE]);
    }

    // IID 1 must be completely wiped.
    let zb_pan = rcp.pan_config(Iid::Zigbee).unwrap();
    assert!(!zb_pan.enabled);
    assert_eq!(zb_pan.security_key, None);
    assert_eq!(zb_pan.pan_id, 0xFFFF);
    assert_eq!(rcp.src_match().count_iid(Iid::Zigbee), 0);
    assert_eq!(rcp.arbiter().pending_count(Iid::Zigbee), 0);

    // IID 0 must retain channel 15, keys, SourceMatch entries, and queued TX.
    assert_eq!(rcp.channel(), 15);
    assert_eq!(rcp.hal().channel, 15);
    let th_pan = rcp.pan_config(Iid::Thread).unwrap();
    assert!(th_pan.enabled);
    assert_eq!(th_pan.pan_id, 0xB18F);
    assert_eq!(th_pan.security_key, Some(thread_key));
    assert_eq!(th_pan.security_key_prev, Some(thread_prev));
    assert_eq!(th_pan.security_key_next, Some(thread_next));
    assert_eq!(th_pan.frame_counter, 250);
    assert_eq!(rcp.src_match().count_iid(Iid::Thread), 2);
    assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 1);

    // Live RX on IID 0 from matched child gets encrypted Enh-Ack with FPB=1.
    let incoming = build_secured_2015_ext_frame(
        true,
        0x77,
        thread_ext,
        thread_child_ext,
        3,
        42,
        b"child-poll",
    );
    let rx_outcome = rcp.on_frame_received(&incoming, 105_000);
    assert!(matches!(
        rx_outcome,
        RxOutcome::Received {
            iid: Iid::Thread,
            ack_sent: true,
            ack_was_enh: true,
            ..
        }
    ));
    assert_eq!(rcp.hal().tx_log.len(), 1);
    verify_encrypted_enh_ack(
        &rcp.hal().tx_log[0].frame,
        &thread_key,
        thread_ext,
        0x77,
        250,
        true,
    );
    assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 251);

    // Advance past ACK airtime and verify IID 0's queued TX transmits with 0 errors.
    rcp.hal_mut().now_us = 120_000;
    assert_eq!(
        rcp.poll_tx(),
        TxPollOutcome::Transmitted {
            iid: Iid::Thread,
            tid: 10,
        }
    );
    assert_eq!(rcp.arbiter().pending_count(Iid::Thread), 0);
    assert_eq!(rcp.hal().tx_log.len(), 2);
    assert_eq!(rcp.hal().tx_log[1].frame, thread_tx);
}

#[test]
fn cr25_cr26_source_match_table_tombstone_churn_and_idempotency() {
    let mut tbl: SourceMatchTable<256> = SourceMatchTable::new();

    // Maintain a permanent anchor set (40 short + 40 ext across Thread & Zigbee)
    // while churning 600+ transient short & ext entries through repeated insert/remove cycles.
    for i in 0..20u16 {
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x0100 + i)),
            Ok(true)
        );
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Ext(0x0100 + i as u64)),
            Ok(true)
        );
        assert_eq!(
            tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0x0200 + i)),
            Ok(true)
        );
        assert_eq!(
            tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Ext(0x0200 + i as u64)),
            Ok(true)
        );
    }
    assert_eq!(tbl.len(), 80);

    // Short vs Ext independence with identical numeric values on the same (Iid, pan_id).
    assert_eq!(
        tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x5555)),
        Ok(true)
    );
    assert_eq!(
        tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Ext(0x5555)),
        Ok(true)
    );
    assert!(tbl.remove(Iid::Thread, 0xB18F, MatchAddr::Short(0x5555)));
    assert!(!tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x5555)));
    assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Ext(0x5555)));
    assert!(tbl.remove(Iid::Thread, 0xB18F, MatchAddr::Ext(0x5555)));
    assert!(!tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Ext(0x5555)));
    assert_eq!(tbl.len(), 80);

    // 10 churn rounds x 64 entries (32 short + 32 ext) = 640 transient inserts + 640 removes.
    let mut churned_total = 0usize;
    for round in 0..10u16 {
        let base_short = 0x4000u16.wrapping_add(round * 64);
        let base_ext = 0xAA00_0000_0000_0000u64 + (round as u64) * 64;

        for j in 0..32u16 {
            let s = MatchAddr::Short(base_short + j);
            let e = MatchAddr::Ext(base_ext + j as u64);
            let iid = if j % 2 == 0 { Iid::Thread } else { Iid::Zigbee };
            let pan = if iid == Iid::Thread { 0xB18F } else { 0x1234 };

            assert_eq!(tbl.insert(iid, pan, s), Ok(true));
            // Duplicate insert must be idempotent (Ok(false), length unchanged).
            let len_after_s = tbl.len();
            assert_eq!(tbl.insert(iid, pan, s), Ok(false));
            assert_eq!(tbl.len(), len_after_s);

            assert_eq!(tbl.insert(iid, pan, e), Ok(true));
            let len_after_e = tbl.len();
            assert_eq!(tbl.insert(iid, pan, e), Ok(false));
            assert_eq!(tbl.len(), len_after_e);

            churned_total += 2;
        }
        assert_eq!(tbl.len(), 80 + 64);

        // Verify all 64 newly inserted entries and all 80 anchors are found.
        for j in 0..32u16 {
            let iid = if j % 2 == 0 { Iid::Thread } else { Iid::Zigbee };
            let pan = if iid == Iid::Thread { 0xB18F } else { 0x1234 };
            assert!(tbl.contains(iid, pan, MatchAddr::Short(base_short + j)));
            assert!(tbl.contains(iid, pan, MatchAddr::Ext(base_ext + j as u64)));
        }
        for i in 0..20u16 {
            assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x0100 + i)));
            assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Ext(0x0100 + i as u64)));
            assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(0x0200 + i)));
            assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Ext(0x0200 + i as u64)));
        }

        // Remove all 64 transient entries; second remove returns false.
        for j in 0..32u16 {
            let iid = if j % 2 == 0 { Iid::Thread } else { Iid::Zigbee };
            let pan = if iid == Iid::Thread { 0xB18F } else { 0x1234 };
            assert!(tbl.remove(iid, pan, MatchAddr::Short(base_short + j)));
            assert!(!tbl.remove(iid, pan, MatchAddr::Short(base_short + j)));
            assert!(tbl.remove(iid, pan, MatchAddr::Ext(base_ext + j as u64)));
            assert!(!tbl.remove(iid, pan, MatchAddr::Ext(base_ext + j as u64)));
        }
        assert_eq!(tbl.len(), 80);
    }

    assert!(churned_total >= 500);
    // Zero lost lookups on the anchor set after 640+ churns.
    for i in 0..20u16 {
        assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(0x0100 + i)));
        assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Ext(0x0100 + i as u64)));
        assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(0x0200 + i)));
        assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Ext(0x0200 + i as u64)));
    }
}

#[test]
fn cr28_cr29_cr30_tx_arbiter_zero_backoff_csl_deferrals_8_windows_and_u64_max() {
    // CR28: max_csma_retries = 0 survives 5 consecutive CSL window deferrals with csma_retries == 0.
    let mut arb: TxArbiter = TxArbiter::new();
    let frame = build_short_data_frame(FrameVersion::Ieee2006, true, 0x01, 0x1234, 0x0001, 0x0002);
    let mut req = TxRequest::new(Iid::Zigbee, TxPriority::Normal, &frame, None, 7).unwrap();
    req.max_csma_retries = 0;
    arb.enqueue(req).unwrap();

    for i in 0..5u64 {
        let win_start = 10_000 + i * 5_000;
        let win_end = win_start + 1_000;
        arb.clear_csl_windows();
        arb.reserve_csl_window(win_start, win_end).unwrap();

        let decision = arb.poll_next(win_start - 100);
        assert_eq!(
            decision,
            ArbiterDecision::DeferredLocal {
                iid: Iid::Zigbee,
                retry_after_us: win_end,
            },
            "deferral #{} must be DeferredLocal",
            i + 1
        );
        let queued = arb.peek_zigbee().expect("Zigbee frame must stay queued");
        assert_eq!(
            queued.csma_retries, 0,
            "CSL deferral must not burn csma_retries"
        );
        assert_eq!(queued.max_csma_retries, 0);
    }

    // After the 5th window ends, the frame transmits cleanly with csma_retries == 0.
    let final_win_end = 10_000 + 4 * 5_000 + 1_000;
    match arb.poll_next(final_win_end) {
        ArbiterDecision::Transmit(tx) => {
            assert_eq!(tx.iid, Iid::Zigbee);
            assert_eq!(tx.tid, 7);
            assert_eq!(tx.csma_retries, 0);
            assert_eq!(tx.max_csma_retries, 0);
        }
        other => panic!("expected Transmit after 5th CSL window, got {:?}", other),
    }

    // CR29: MAX_CSL_WINDOWS simultaneous overlapping CSL windows prune cleanly.
    let mut arb8: TxArbiter = TxArbiter::new();
    let max_csl = multipan_rcp::arbiter::MAX_CSL_WINDOWS as u64;
    for i in 0..max_csl {
        let start = 50_000 + i * 200;
        let end = 52_000 + i * 200;
        arb8.reserve_csl_window(start, end)
            .expect("up to MAX_CSL_WINDOWS overlapping CSL windows must fit");
    }
    // (MAX_CSL_WINDOWS + 1)th window must fail with InvalidOrFullCslWindow while all are active.
    assert_eq!(
        arb8.reserve_csl_window(55_000, 56_000),
        Err(ArbiterError::InvalidOrFullCslWindow)
    );

    // Advance past the first 4 windows (end <= 52_600) and poll -> prunes expired windows.
    assert_eq!(arb8.poll_next(52_700), ArbiterDecision::Idle);
    for i in 0..4u64 {
        arb8.reserve_csl_window(60_000 + i * 200, 61_000 + i * 200)
            .expect("pruned slots must be reusable");
    }
    // Advance past all remaining windows -> all MAX_CSL_WINDOWS slots free again.
    assert_eq!(arb8.poll_next(90_000), ArbiterDecision::Idle);
    for i in 0..max_csl {
        arb8.reserve_csl_window(100_000 + i * 100, 101_000 + i * 100)
            .expect("all CSL window slots must be free after full prune");
    }

    // CR30: timestamps near u64::MAX - 10_000 must not overflow or panic.
    let mut arb_max: TxArbiter = TxArbiter::new();
    let near_max = u64::MAX - 10_000;
    arb_max
        .reserve_csl_window(u64::MAX - 1_500, u64::MAX - 500)
        .unwrap();

    let zb_near = TxRequest::new(Iid::Zigbee, TxPriority::Normal, &frame, None, 1).unwrap();
    arb_max.enqueue(zb_near).unwrap();
    // Airtime saturates cleanly near u64::MAX and overlaps [u64::MAX - 1500, u64::MAX - 500].
    let d1 = arb_max.poll_next(u64::MAX - 2_000);
    assert_eq!(
        d1,
        ArbiterDecision::DeferredLocal {
            iid: Iid::Zigbee,
            retry_after_us: u64::MAX - 500,
        }
    );

    // Scheduled Thread TX near u64::MAX - 400 (clear Zigbee first so Thread is sole pending frame).
    arb_max.clear_iid(Iid::Zigbee);
    let th_near = TxRequest::new(
        Iid::Thread,
        TxPriority::High,
        &frame,
        Some(u64::MAX - 400),
        2,
    )
    .unwrap();
    arb_max.enqueue(th_near).unwrap();
    assert_eq!(
        arb_max.poll_next(near_max),
        ArbiterDecision::ScheduledWait {
            iid: Iid::Thread,
            tx_time_us: u64::MAX - 400,
        }
    );

    // Poll at u64::MAX - 400 -> transmits Thread frame; simulate CCA failure near u64::MAX (saturating backoff).
    let tx_th = match arb_max.poll_next(u64::MAX - 400) {
        ArbiterDecision::Transmit(tx) => tx,
        other => panic!("expected Thread Transmit near u64::MAX, got {:?}", other),
    };
    let _ = arb_max.on_cca_failure_at(tx_th, u64::MAX - 200);
    // Polling right at u64::MAX must not overflow or panic.
    let _ = arb_max.poll_next(u64::MAX);
    arb_max.mark_tx_started(Iid::Thread, u64::MAX);
    assert_eq!(arb_max.poll_next(u64::MAX - 1), ArbiterDecision::Busy);
    assert_ne!(arb_max.poll_next(u64::MAX), ArbiterDecision::Busy);
}

#[test]
fn cr31_cr32_bcmatch_eof_crc_abort_no_fc_leak_and_deadline_missed() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
    let key = [0x42u8; 16];
    let coord_ext: u64 = 0x1111_2222_3333_4444;
    let child_ext: u64 = 0x5555_6666_7777_8888;

    {
        let pan = rcp.pan_config_mut(Iid::Thread).unwrap();
        pan.pan_id = 0xB18F;
        pan.short_addr = 0x0001;
        pan.ext_addr = coord_ext;
        pan.enabled = true;
        pan.security_key = Some(key);
        pan.key_index = 4;
        pan.frame_counter = 1_000;
    }

    let valid_frame =
        build_secured_2015_ext_frame(true, 0x21, coord_ext, child_ext, 4, 10, b"secure-data");

    // CR31a: BCMATCH fires, then radio aborts mid-frame (on_rx_abort; EOF never arrives).
    // Must emit 0 Enh-Ack bytes and MUST NOT burn frame_counter.
    let plan = rcp
        .on_header_prefix(&valid_frame[..25], 100_000, Some(valid_frame.len()))
        .expect("BCMATCH must pre-build Enh-Ack plan");
    assert!(plan.is_enh_ack);
    rcp.on_rx_abort();
    assert!(rcp.hal().tx_log.is_empty());
    assert_eq!(rcp.telemetry().enh_acks_sent, 0);
    assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 1_000);

    // CR31b: BCMATCH fires, then EOF arrives with corrupted CRC/FCS.
    // Must drop frame, emit 0 Enh-Ack bytes, increment fcs_drops, and MUST NOT burn frame_counter.
    let mut bad_crc_frame = valid_frame.clone();
    let last = bad_crc_frame.len() - 1;
    bad_crc_frame[last] ^= 0xFF;

    let plan2 = rcp
        .on_header_prefix(&bad_crc_frame[..25], 110_000, Some(bad_crc_frame.len()))
        .expect("BCMATCH sees valid header before corrupt EOF");
    assert!(plan2.is_enh_ack);

    let rx_end_bad = 110_000 + 192 + (bad_crc_frame.len() as u64) * 32;
    assert_eq!(
        rcp.on_frame_received(&bad_crc_frame, rx_end_bad),
        RxOutcome::DroppedFcs
    );
    assert!(rcp.hal().tx_log.is_empty());
    assert_eq!(rcp.telemetry().fcs_drops, 1);
    assert_eq!(rcp.telemetry().enh_acks_sent, 0);
    assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 1_000);

    // CR32a: Advance HAL clock past rx_end_us + 192 us (A_TURNAROUND_TIME_US) ->
    // HAL returns TxDeadlineMissed; RCP handles it cleanly without emitting ACK or burning FC.
    let rx_start_late = 120_000u64;
    let rx_end_late = rx_start_late + 192 + (valid_frame.len() as u64) * 32;
    let plan3 = rcp
        .on_header_prefix(&valid_frame[..25], rx_start_late, Some(valid_frame.len()))
        .expect("BCMATCH plan built");
    assert!(plan3.is_enh_ack);

    // Push HAL clock past both the 192 us turnaround deadline and the 500 us
    // immediate-fallback grace window so ACK TX must be dropped without burning FC.
    rcp.hal_mut().now_us = rx_end_late + 500;
    match rcp.on_frame_received(&valid_frame, rx_end_late) {
        RxOutcome::Received {
            iid,
            ack_sent,
            ack_was_enh,
            ack_tx_time_us,
            ..
        } => {
            assert_eq!(iid, Iid::Thread);
            assert!(!ack_sent, "late ACK must fail deadline");
            assert!(!ack_was_enh);
            assert_eq!(ack_tx_time_us, None);
        }
        other => panic!("unexpected outcome on missed ACK deadline: {:?}", other),
    }
    assert_eq!(rcp.hal().deadline_missed_count, 1);
    assert!(rcp.hal().tx_log.is_empty());
    assert_eq!(rcp.telemetry().enh_acks_sent, 0);
    assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 1_000);

    // CR32b: Scheduled TX past HAL clock triggers HalError::TxDeadlineMissed cleanly in poll_tx_with_spinel.
    let scheduled_frame =
        build_short_data_frame(FrameVersion::Ieee2015, false, 0x99, 0xB18F, 0x0002, 0x0001);
    let late_tx = TxRequest::new(
        Iid::Thread,
        TxPriority::High,
        &scheduled_frame,
        Some(rx_end_late), // already in the past relative to hal.now_us
        12,
    )
    .unwrap();
    rcp.arbiter_mut().enqueue(late_tx).unwrap();

    let mut sp_buf = [0u8; 128];
    let (poll_outcome, sp_len) = rcp.poll_tx_with_spinel(&mut sp_buf);
    assert_eq!(
        poll_outcome,
        TxPollOutcome::HalError {
            iid: Iid::Thread,
            tid: 12,
            err: HalError::TxDeadlineMissed,
        }
    );
    let sp_len = sp_len.expect("TxDeadlineMissed must emit Spinel TX-done status");
    let sp = decode_spinel_frame(&sp_buf[..sp_len]).unwrap();
    assert_eq!(sp.header.iid, Iid::Thread);
    assert_eq!(sp.header.tid, 12);
    // Found on real ZBT-2 hardware (2026-12-05): OpenThread SubMac::HandleTransmitDone()
    // asserts `false` (SIGABRT) on SPINEL_STATUS_FAILURE; all terminal TX HAL errors
    // map to SPINEL_STATUS_CCA_FAILURE.
    assert_eq!(sp.payload[0], SPINEL_STATUS_CCA_FAILURE);
    assert_eq!(rcp.hal().deadline_missed_count, 2);

    // Subsequent on-time EOF still consumes FC 1_000 (proving zero leaked counters across abort, CRC fail, and deadline miss).
    let rx_start_ok = 200_000u64;
    let rx_end_ok = rx_start_ok + 192 + (valid_frame.len() as u64) * 32;
    rcp.hal_mut().now_us = rx_end_ok;
    let _ = rcp
        .on_header_prefix(&valid_frame[..25], rx_start_ok, Some(valid_frame.len()))
        .unwrap();
    assert!(matches!(
        rcp.on_frame_received(&valid_frame, rx_end_ok),
        RxOutcome::Received {
            ack_sent: true,
            ack_was_enh: true,
            ..
        }
    ));
    assert_eq!(rcp.hal().tx_log.len(), 1);
    verify_encrypted_enh_ack(
        &rcp.hal().tx_log[0].frame,
        &key,
        coord_ext,
        0x21,
        1_000,
        true, // src_match_enabled=false conservatively sets FPB=1 per OpenThread RCP spec
    );
    assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 1_001);
}

#[test]
fn cr36_mac_raw_stream_sleep_wake_preserves_keys_and_frame_counter() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
    let key = [0x9Au8; 16];
    let coord_ext: u64 = 0xABCD_EF01_2345_6789;
    let peer_ext: u64 = 0x0102_0304_0506_0708;

    // Configure IID 0 via Spinel: PAN, ext/short, RcpMacKey, FC=500, MacRawStreamEnabled=1.
    for cmd in [
        spinel_cmd(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0xB18Fu16.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &0x0400u16.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Laddr),
            &coord_ext.to_be_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &make_rcp_mac_key_payload(7, None, &key, None),
        ),
        spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &500u32.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            6,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
    ] {
        rcp.handle_spinel_frame(&cmd).unwrap();
    }

    let send_encrypted_tx = |rcp: &mut MultipanRcp<MockRadioHal>, tid: u8, seq: u8, pt: &[u8]| {
        // Reserve 4 bytes at end of plaintext for CCM* MIC-32 (host hands unencrypted PSDU + MIC space).
        let mut payload_with_mic = Vec::with_capacity(pt.len() + 4);
        payload_with_mic.extend_from_slice(pt);
        payload_with_mic.extend_from_slice(&[0u8; 4]);
        let psdu = build_secured_2015_ext_frame(
            true,
            seq,
            peer_ext,
            coord_ext,
            7,
            0, // placeholder FC stamped by RCP
            &payload_with_mic,
        );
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
        let mut raw_payload = [0u8; 200];
        let n = encode_stream_raw_tx(&psdu, &meta, &mut raw_payload).unwrap();
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                tid,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &raw_payload[..n],
            ))
            .unwrap();
        assert!(resp.is_none());
        assert_eq!(
            rcp.poll_tx(),
            TxPollOutcome::Transmitted {
                iid: Iid::Thread,
                tid,
            }
        );
    };

    let verify_tx_ccm = |tx_bytes: &[u8], expected_fc: u32, expected_pt: &[u8]| {
        let parsed = parse_frame(tx_bytes).unwrap();
        let aux = parsed.aux_security.unwrap();
        assert_eq!(aux.frame_counter, Some(expected_fc));
        assert_eq!(aux.key_id, KeyIdentifier::KeyIndex(7));
        let mic_len = aux.sec_level.mic_len();
        let payload_end = tx_bytes.len() - 2 - mic_len;
        let aad = &tx_bytes[..parsed.mhr_len];
        let ct = &tx_bytes[parsed.mhr_len..payload_end];
        let mic = &tx_bytes[payload_end..tx_bytes.len() - 2];
        let nonce = build_nonce(coord_ext, expected_fc, aux.sec_level);
        let mut out = ct.to_vec();
        ccm_star_decrypt(&key, &nonce, aad, &mut out, mic, aux.sec_level)
            .expect("TX frame CCM* decryption must succeed");
        assert_eq!(out.as_slice(), expected_pt);
    };

    // 1. Encrypted TX before sleep: uses FC 500 -> 501.
    send_encrypted_tx(&mut rcp, 10, 0x01, b"before-sleep");
    verify_tx_ccm(&rcp.hal().tx_log[0].frame, 500, b"before-sleep");
    assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 501);

    // 2. Cycle MacRawStreamEnabled: 1 -> 0 -> 1 WITHOUT re-sending RcpMacKey or frame counter.
    let sleep_resp = rcp
        .handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            11,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[0],
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        decode_spinel_frame(sleep_resp.as_bytes()).unwrap().payload,
        &[0]
    );

    let wake_resp = rcp
        .handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            12,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        decode_spinel_frame(wake_resp.as_bytes()).unwrap().payload,
        &[1]
    );

    // Keys and frame counter must be completely preserved.
    let pan = rcp.pan_config(Iid::Thread).unwrap();
    assert_eq!(pan.security_key, Some(key));
    assert_eq!(pan.key_index, 7);
    assert_eq!(pan.frame_counter, 501);

    // 3. Immediate encrypted TX after wake: uses monotonic FC 501 -> 502.
    rcp.hal_mut().now_us = 120_000;
    send_encrypted_tx(&mut rcp, 13, 0x02, b"after-wake");
    verify_tx_ccm(&rcp.hal().tx_log[1].frame, 501, b"after-wake");
    assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 502);

    // 4. Immediate encrypted Enh-Ack after wake: uses monotonic FC 502 -> 503.
    let incoming =
        build_secured_2015_ext_frame(true, 0x5A, coord_ext, peer_ext, 7, 99, b"peer-after-wake");
    rcp.hal_mut().now_us = 140_000;
    assert!(matches!(
        rcp.on_frame_received(&incoming, 140_000),
        RxOutcome::Received {
            iid: Iid::Thread,
            ack_sent: true,
            ack_was_enh: true,
            ..
        }
    ));
    verify_encrypted_enh_ack(&rcp.hal().tx_log[2].frame, &key, coord_ext, 0x5A, 502, true);
    assert_eq!(rcp.pan_config(Iid::Thread).unwrap().frame_counter, 503);
}
