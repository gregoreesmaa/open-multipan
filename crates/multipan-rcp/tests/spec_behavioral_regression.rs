//! Spec-driven black-box behavioral & stress regression tests for `multipan-rcp`.
//!
//! Tests strictly against IEEE 802.15.4-2015, OpenThread Spinel RCP, and MultiPAN
//! coexistence behavioral invariants using only public crate APIs.

use std::collections::{HashMap, HashSet};

use ieee802154_core::aes_ccm::{build_nonce, ccm_star_decrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, AuxSecurityHeader, FrameBuilder, FrameControl,
    FrameType, FrameVersion, KeyIdentifier, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_tx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawTxMeta,
};
use multipan_rcp::arbiter::{ChannelLoadEstimator, CHANNEL_LOAD_WINDOW_US};
use multipan_rcp::{
    ArbiterDecision, HalError, MatchAddr, MultipanRcp, RadioHal, RxOutcome, SourceMatchTable,
    SrcMatchError, TxArbiter, TxPollOutcome, TxPriority, TxRequest, A_TURNAROUND_TIME_US,
    SPINEL_STATUS_OK,
};

// ---------------------------------------------------------------------------
// Shared black-box test helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RecordedTx {
    frame: Vec<u8>,
}

struct MockRadioHal {
    now_us: u64,
    channel: u8,
    tx_power_dbm: i8,
    cca_pattern: Vec<bool>,
    cca_cursor: usize,
    tx_log: Vec<RecordedTx>,
}

impl MockRadioHal {
    fn new(now_us: u64) -> Self {
        Self {
            now_us,
            channel: 15,
            tx_power_dbm: 0,
            cca_pattern: vec![true],
            cca_cursor: 0,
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
        let res = self.cca_pattern[self.cca_cursor % self.cca_pattern.len()];
        self.cca_cursor += 1;
        res
    }

    fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        self.tx_log.push(RecordedTx {
            frame: frame.to_vec(),
        });
        Ok(())
    }

    fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
        if frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        if tx_time_us < self.now_us {
            return Err(HalError::TxDeadlineMissed);
        }
        self.tx_log.push(RecordedTx {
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
    let n = encode_spinel_frame(&f, &mut buf).expect("encode_spinel_frame");
    buf[..n].to_vec()
}

fn make_rcp_mac_key_payload(
    key_id: u8,
    prev: Option<&[u8; 16]>,
    curr: &[u8; 16],
    next: Option<&[u8; 16]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(1u8); // key_id_mode = 1 (KeyIndex)
    out.push(key_id);
    for k in [prev, Some(curr), next] {
        if let Some(bytes) = k {
            out.extend_from_slice(&16u16.to_le_bytes());
            out.extend_from_slice(bytes);
        } else {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    out
}

fn make_enable_csl_payload(csl_period: u16, short_addr: u16, ext_addr: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&csl_period.to_le_bytes());
    out.extend_from_slice(&short_addr.to_le_bytes());
    out.extend_from_slice(&ext_addr.to_be_bytes());
    out
}

fn build_secured_2015_ext_frame(
    ack_request: bool,
    seq: u8,
    dst_ext: u64,
    src_ext: u64,
    key_id: u8,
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
            key_id: KeyIdentifier::KeyIndex(key_id),
            frame_counter: Some(frame_counter),
            asn_in_nonce: false,
        }),
        header_ies: &[],
        payload,
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&fb, &mut raw).expect("build_frame");
    raw[..len].to_vec()
}

fn build_unsecured_zigbee_frame(seq: u8, pan_id: u16, dst_short: u16, src_short: u16) -> Vec<u8> {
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
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(dst_short),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: b"zigbee-payload-data",
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&fb, &mut raw).expect("build_frame");
    raw[..len].to_vec()
}

fn verify_and_record_secured_tx(
    tx: &RecordedTx,
    coord_ext: u64,
    keys: &HashMap<u8, [u8; 16]>,
    seen_nonces: &mut HashSet<(u8, u32)>,
    last_fc_by_key: &mut HashMap<u8, u32>,
    allow_queued_preemption: bool,
    context: &str,
) {
    let parsed = parse_frame(&tx.frame).expect("emitted frame must be valid IEEE 802.15.4");
    assert!(
        parsed.prefix.fcf.security_enabled,
        "{context}: expected secured frame"
    );
    let aux = parsed
        .aux_security
        .expect("secured frame must have AuxSecurityHeader");
    let key_id = match aux.key_id {
        KeyIdentifier::KeyIndex(id) => id,
        other => panic!("{context}: unexpected key_id mode {other:?}"),
    };
    let fc = aux
        .frame_counter
        .expect("secured frame must carry 32-bit frame counter");

    // 1. Strict global nonce uniqueness: (key_id, fc) must NEVER repeat.
    assert!(
        seen_nonces.insert((key_id, fc)),
        "{context}: AES-CCM* NONCE REUSE DETECTED! Duplicate (key_id={key_id}, frame_counter={fc}) on {:?}",
        parsed.prefix.fcf.frame_type
    );

    // 2. Strict counter monotonicity per key_id when not preempted in TX queue by an Enh-Ack.
    if let Some(&prev_fc) = last_fc_by_key.get(&key_id) {
        if !allow_queued_preemption {
            assert!(
                fc > prev_fc,
                "{context}: frame counter regressed or stalled for key_id={key_id}: prev={prev_fc}, now={fc}"
            );
        }
        if fc > prev_fc {
            last_fc_by_key.insert(key_id, fc);
        }
    } else {
        last_fc_by_key.insert(key_id, fc);
    }

    // 3. Cryptographic verification with AES-128-CCM*.
    let key = keys.get(&key_id).expect("unknown key_id in emitted frame");
    let nonce = build_nonce(coord_ext, fc, aux.sec_level);
    let mut payload = parsed.payload.to_vec();
    ccm_star_decrypt(
        key,
        &nonce,
        &tx.frame[..parsed.mhr_len],
        &mut payload,
        parsed.mic,
        aux.sec_level,
    )
    .unwrap_or_else(|e| {
        panic!("{context}: AES-CCM* MIC/decrypt failed for (key_id={key_id}, fc={fc}): {e:?}")
    });
}

// ===========================================================================
// 1. IEEE 802.15.4-2015 Enh-Ack & Host TX Nonce Uniqueness / Counter Monotonicity
// ===========================================================================

#[test]
fn stress_enh_ack_and_host_tx_nonce_uniqueness_and_monotonic_counter() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

    let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0001;
    let peer_ext: u64 = 0x1122_3344_5566_7788;
    let key_id: u8 = 5;
    let key: [u8; 16] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];
    let mut keys = HashMap::new();
    keys.insert(key_id, key);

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
            &coord_ext.to_be_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &make_rcp_mac_key_payload(key_id, None, &key, None),
        ),
        spinel_cmd(
            Iid::Thread,
            6,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &1_000u32.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
    ] {
        rcp.handle_spinel_frame(&cmd).unwrap();
    }

    let mut seen_nonces: HashSet<(u8, u32)> = HashSet::new();
    let mut last_fc_by_key: HashMap<u8, u32> = HashMap::new();
    let mut verified_tx_count = 0usize;
    let mut enh_ack_count = 0usize;
    let mut host_tx_count = 0usize;
    let mut high_water_pan_fc = rcp.pan_config(Iid::Thread).unwrap().frame_counter;

    let mut now_us: u64 = 200_000;
    let mut tid: u8 = 1;
    let next_tid = |t: &mut u8| {
        let cur = *t;
        *t = if *t >= 15 { 1 } else { *t + 1 };
        cur
    };

    for round in 0..64u32 {
        now_us += 10_000;
        rcp.hal_mut().now_us = now_us;

        // Build an incoming secured Thread 2015 frame requiring Enh-Ack.
        let rx_seq = (round & 0xFF) as u8;
        let rx_frame = build_secured_2015_ext_frame(
            true,
            rx_seq,
            coord_ext,
            peer_ext,
            key_id,
            10_000 + round,
            b"thread-rx-stress",
        );
        let rx_start = now_us;
        let rx_end = rx_start + 192 + (rx_frame.len() as u64) * 32;

        // BCMATCH fires mid-frame.
        let plan = rcp.on_header_prefix(&rx_frame[..19], rx_start, Some(rx_frame.len()));
        assert!(plan.is_some(), "round {round}: BCMATCH should plan Enh-Ack");

        // On every 4th round, interleave a host PROP_STREAM_RAW secured TX *between*
        // BCMATCH and RX EOF — this is the hardest real-world concurrency hazard!
        let interleaved_host_tx = round % 4 == 1;
        if interleaved_host_tx {
            let mut pt_with_mic = b"interleaved-tx".to_vec();
            pt_with_mic.extend_from_slice(&[0u8; 4]);
            let psdu = build_secured_2015_ext_frame(
                false,
                rx_seq.wrapping_add(100),
                peer_ext,
                coord_ext,
                key_id,
                0,
                &pt_with_mic,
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
            let t = next_tid(&mut tid);
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    t,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::StreamRaw),
                    &raw_payload[..n],
                ))
                .unwrap();
            assert!(resp.is_none());
        }

        // On every 8th round, simulate a bad FCS after BCMATCH (must not emit Enh-Ack or corrupt FC).
        if round % 8 == 7 {
            let mut corrupted = rx_frame.clone();
            let last = corrupted.len() - 1;
            corrupted[last] ^= 0x5A;
            rcp.hal_mut().now_us = rx_end;
            assert_eq!(
                rcp.on_frame_received(&corrupted, rx_end),
                RxOutcome::DroppedFcs
            );
        } else {
            rcp.hal_mut().now_us = rx_end;
            match rcp.on_frame_received(&rx_frame, rx_end) {
                RxOutcome::Received {
                    iid,
                    ack_sent,
                    ack_was_enh,
                    ack_tx_time_us,
                    ..
                } => {
                    assert_eq!(iid, Iid::Thread);
                    assert!(ack_sent, "round {round}: Enh-Ack must be sent");
                    assert!(ack_was_enh, "round {round}: ACK must be Enh-Ack");
                    assert_eq!(ack_tx_time_us, Some(rx_end + A_TURNAROUND_TIME_US));
                    enh_ack_count += 1;
                }
                other => panic!("round {round}: unexpected RxOutcome {other:?}"),
            }
        }

        // Advance past ACK turnaround & drain any queued host TX.
        now_us = rx_end + 4_000;
        rcp.hal_mut().now_us = now_us;
        if interleaved_host_tx {
            match rcp.poll_tx() {
                TxPollOutcome::Transmitted { iid, .. } => {
                    assert_eq!(iid, Iid::Thread);
                    host_tx_count += 1;
                }
                other => panic!("round {round}: expected interleaved host TX, got {other:?}"),
            }
        }

        // Also submit a normal host secured PROP_STREAM_RAW TX after EOF.
        {
            now_us += 4_000;
            rcp.hal_mut().now_us = now_us;
            let mut pt_with_mic = format!("host-tx-round-{round}").into_bytes();
            pt_with_mic.extend_from_slice(&[0u8; 4]);
            let psdu = build_secured_2015_ext_frame(
                false,
                rx_seq.wrapping_add(50),
                peer_ext,
                coord_ext,
                key_id,
                0,
                &pt_with_mic,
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
            let t = next_tid(&mut tid);
            let resp = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Thread,
                    t,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::StreamRaw),
                    &raw_payload[..n],
                ))
                .unwrap();
            assert!(resp.is_none());
            match rcp.poll_tx() {
                TxPollOutcome::Transmitted { iid, tid: tx_tid } => {
                    assert_eq!(iid, Iid::Thread);
                    assert_eq!(tx_tid, t);
                    host_tx_count += 1;
                }
                other => panic!("round {round}: expected normal host TX, got {other:?}"),
            }
        }

        // Periodically inject SPINEL_PROP_RCP_MAC_FRAME_COUNTER updates:
        // - jumps forward
        // - attempted backward sets (both set_if_larger=true and bare 4-byte)
        if round % 5 == 0 {
            let cur_fc = rcp.pan_config(Iid::Thread).unwrap().frame_counter;
            let jump_fc = cur_fc + 100;
            let t = next_tid(&mut tid);
            rcp.handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                t,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacFrameCounter),
                &jump_fc.to_le_bytes(),
            ))
            .unwrap();
            assert!(
                rcp.pan_config(Iid::Thread).unwrap().frame_counter >= jump_fc,
                "forward FC jump must take effect"
            );
        } else if round % 5 == 2 {
            // Attempt backward set with set_if_larger = true (5-byte Spinel `Lb` format).
            let cur_fc = rcp.pan_config(Iid::Thread).unwrap().frame_counter;
            let backward_fc = cur_fc.saturating_sub(50);
            let mut payload = [0u8; 5];
            payload[..4].copy_from_slice(&backward_fc.to_le_bytes());
            payload[4] = 1; // set_if_larger = true
            let t = next_tid(&mut tid);
            rcp.handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                t,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacFrameCounter),
                &payload,
            ))
            .unwrap();
            assert!(
                rcp.pan_config(Iid::Thread).unwrap().frame_counter >= cur_fc,
                "set_if_larger=true MUST reject backward FC regression ({cur_fc} -> {backward_fc})"
            );
        } else if round % 5 == 3 {
            // Attempt backward set with set_if_larger = true to 0.
            let cur_fc = rcp.pan_config(Iid::Thread).unwrap().frame_counter;
            let payload = [0u8, 0, 0, 0, 1];
            let t = next_tid(&mut tid);
            rcp.handle_spinel_frame(&spinel_cmd(
                Iid::Thread,
                t,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacFrameCounter),
                &payload,
            ))
            .unwrap();
            assert!(
                rcp.pan_config(Iid::Thread).unwrap().frame_counter >= cur_fc,
                "set_if_larger=true to 0 MUST NOT regress FC"
            );
        }

        // Verify pan_config.frame_counter NEVER regressed.
        let cur_pan_fc = rcp.pan_config(Iid::Thread).unwrap().frame_counter;
        assert!(
            cur_pan_fc >= high_water_pan_fc,
            "round={round}: pan frame_counter regressed: prev={high_water_pan_fc}, now={cur_pan_fc}"
        );
        high_water_pan_fc = cur_pan_fc;

        // Verify every newly logged TX/Enh-Ack immediately.
        let total = rcp.hal().tx_log.len();
        for idx in verified_tx_count..total {
            let tx = &rcp.hal().tx_log[idx];
            verify_and_record_secured_tx(
                tx,
                coord_ext,
                &keys,
                &mut seen_nonces,
                &mut last_fc_by_key,
                interleaved_host_tx,
                &format!("round={round} tx_idx={idx}"),
            );
        }
        verified_tx_count = total;
    }

    assert!(
        enh_ack_count >= 50,
        "expected >= 50 Enh-Acks, got {enh_ack_count}"
    );
    assert!(
        host_tx_count >= 64,
        "expected >= 64 host TXs, got {host_tx_count}"
    );
    assert_eq!(seen_nonces.len(), enh_ack_count + host_tx_count);
}

#[test]
fn bcmatch_followed_by_fc_jump_before_eof_never_reuses_or_regresses_nonce() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

    let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0002;
    let peer_ext: u64 = 0xAABB_CCDD_EEFF_0011;
    let key_id: u8 = 3;
    let key: [u8; 16] = [0x42; 16];
    let mut keys = HashMap::new();
    keys.insert(key_id, key);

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
            Some(SpinelProp::Mac154Laddr),
            &coord_ext.to_be_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &make_rcp_mac_key_payload(key_id, None, &key, None),
        ),
        spinel_cmd(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &500u32.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
    ] {
        rcp.handle_spinel_frame(&cmd).unwrap();
    }

    let mut seen_nonces = HashSet::new();
    let mut last_fc_by_key = HashMap::new();

    // 1. Incoming secured RX triggers BCMATCH (tentatively plans FC=500).
    let rx_frame = build_secured_2015_ext_frame(
        true,
        0x11,
        coord_ext,
        peer_ext,
        key_id,
        1,
        b"thread-mid-jump",
    );
    let rx_start = 100_000u64;
    let rx_end = rx_start + 192 + (rx_frame.len() as u64) * 32;
    assert!(rcp
        .on_header_prefix(&rx_frame[..19], rx_start, Some(rx_frame.len()))
        .is_some());

    // 2. Host jumps frame counter forward to 2000 BEFORE RX EOF arrives!
    rcp.handle_spinel_frame(&spinel_cmd(
        Iid::Thread,
        6,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::RcpMacFrameCounter),
        &2_000u32.to_le_bytes(),
    ))
    .unwrap();

    // 3. RX EOF completes -> Enh-Ack sent.
    rcp.hal_mut().now_us = rx_end;
    match rcp.on_frame_received(&rx_frame, rx_end) {
        RxOutcome::Received { ack_sent, .. } => assert!(ack_sent),
        other => panic!("unexpected {other:?}"),
    }

    // 4. Subsequent host TX MUST have a strictly larger counter than the Enh-Ack and >= 2000.
    let next_now = rx_end + 5_000;
    rcp.hal_mut().now_us = next_now;
    let mut pt = b"post-jump".to_vec();
    pt.extend_from_slice(&[0u8; 4]);
    let psdu = build_secured_2015_ext_frame(false, 0x12, peer_ext, coord_ext, key_id, 0, &pt);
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
    rcp.handle_spinel_frame(&spinel_cmd(
        Iid::Thread,
        7,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &raw_payload[..n],
    ))
    .unwrap();
    assert_eq!(
        rcp.poll_tx(),
        TxPollOutcome::Transmitted {
            iid: Iid::Thread,
            tid: 7,
        }
    );

    assert_eq!(rcp.hal().tx_log.len(), 2);
    for (idx, tx) in rcp.hal().tx_log.iter().enumerate() {
        verify_and_record_secured_tx(
            tx,
            coord_ext,
            &keys,
            &mut seen_nonces,
            &mut last_fc_by_key,
            false,
            &format!("jump_case tx_idx={idx}"),
        );
    }
    // Both must be >= 2000 or strictly monotonic with no regression.
    assert!(
        rcp.pan_config(Iid::Thread).unwrap().frame_counter > 2_000,
        "FC must remain above jumped value 2000"
    );
}

// ===========================================================================
// 2. MultiPAN Coexistence Fairness Under Co-Channel Interference + CSL
// ===========================================================================

#[test]
fn multipan_coexistence_fairness_under_interference_csl_and_thread_high() {
    let mut arb: TxArbiter<32> = TxArbiter::new();

    // Periodic Thread CSL RX windows: every 50 ms, duration 4 ms, over 2 seconds (40 windows).
    let mut csl_windows: Vec<(u64, u64)> = Vec::new();
    for k in 1..=40u64 {
        let start = k * 50_000;
        let end = start + 4_000;
        arb.reserve_csl_window(start, end).unwrap();
        csl_windows.push((start, end));
    }

    // Hard-scheduled thread_high deadlines (well outside CSL RX windows).
    let scheduled_deadlines: Vec<u64> = (0..10u64).map(|i| 75_000 + i * 150_000).collect();
    let mut next_sched_idx = 0usize;
    let mut scheduled_dispatched: Vec<(u64, u64)> = Vec::new(); // (target_us, actual_us)

    let zb_frame = build_unsecured_zigbee_frame(1, 0x1234, 0x2222, 0x0000);
    let th_frame = [0x41u8; 40]; // 40-byte Thread frame

    // Deterministic 20% CCA failure rate (>= 10% co-channel interference).
    let cca_pattern = [true, true, true, true, false];
    let mut cca_cursor = 0usize;

    let mut now_us: u64 = 10_000;
    let mut zigbee_dispatched = 0usize;
    let mut thread_dispatched = 0usize;
    let mut max_consecutive_thread_while_zb_queued = 0usize;
    let mut cur_consecutive_thread_while_zb_queued = 0usize;
    let mut zb_tid: u8 = 1;
    let mut th_tid: u8 = 1;

    // Seed initial queues.
    for _ in 0..8 {
        arb.enqueue(
            TxRequest::new(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, zb_tid).unwrap(),
        )
        .unwrap();
        zb_tid = zb_tid.wrapping_add(1).max(1);
    }

    while now_us < 1_800_000 {
        // Keep continuous unscheduled thread_high traffic arriving.
        if arb.pending_count(Iid::Thread) < 6 {
            let _ = arb.enqueue(
                TxRequest::new(Iid::Thread, TxPriority::High, &th_frame, None, th_tid).unwrap(),
            );
            th_tid = th_tid.wrapping_add(1).max(1);
        }

        // Inject upcoming hard-scheduled thread_high frame 10 ms ahead of its deadline.
        if next_sched_idx < scheduled_deadlines.len()
            && now_us + 10_000 >= scheduled_deadlines[next_sched_idx]
        {
            let target = scheduled_deadlines[next_sched_idx];
            if arb
                .enqueue(
                    TxRequest::new(
                        Iid::Thread,
                        TxPriority::High,
                        &th_frame,
                        Some(target),
                        0xF0 + (next_sched_idx as u8),
                    )
                    .unwrap(),
                )
                .is_ok()
            {
                next_sched_idx += 1;
            }
        }

        // Keep Zigbee queue continuously fed to test fairness under sustained load.
        if arb.pending_count(Iid::Zigbee) < 4 {
            let _ = arb.enqueue(
                TxRequest::new(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, zb_tid).unwrap(),
            );
            zb_tid = zb_tid.wrapping_add(1).max(1);
        }

        let zb_was_queued = arb.pending_count(Iid::Zigbee) > 0;
        let decision = arb.poll_next(now_us);
        match decision {
            ArbiterDecision::Transmit(req) => {
                // Check CSL RX window invariant for Zigbee.
                if req.iid == Iid::Zigbee {
                    let airtime = TxArbiter::<32>::airtime_us_for_frame(
                        req.frame_bytes().len(),
                        req.ack_requested(),
                        req.is_2015_frame(),
                    );
                    let tx_end = now_us + airtime;
                    for &(csl_start, csl_end) in &csl_windows {
                        let overlaps = now_us < csl_end && tx_end > csl_start;
                        assert!(
                            !overlaps,
                            "CSL VIOLATION: Zigbee TX [{now_us}, {tx_end}) overlaps CSL window [{csl_start}, {csl_end})"
                        );
                    }
                }

                // Simulate CCA with 20% failure rate (scheduled Thread frames may skip CCA or use it).
                let cca_ok = if req.has_tx_time {
                    true
                } else {
                    let ok = cca_pattern[cca_cursor % cca_pattern.len()];
                    cca_cursor += 1;
                    ok
                };
                arb.record_cca_result(now_us, cca_ok);

                if !cca_ok {
                    let _ = arb.on_cca_failure_at(req, now_us);
                    now_us += 500;
                    continue;
                }

                let airtime = TxArbiter::<32>::airtime_us_for_frame(
                    req.frame_bytes().len(),
                    req.ack_requested(),
                    req.is_2015_frame(),
                );
                arb.mark_tx_started(req.iid, now_us + airtime);
                arb.record_airtime_us(now_us, airtime as u32);

                if req.iid == Iid::Zigbee {
                    zigbee_dispatched += 1;
                    cur_consecutive_thread_while_zb_queued = 0;
                } else {
                    thread_dispatched += 1;
                    if let Some(target) = req.tx_time_us() {
                        scheduled_dispatched.push((target, now_us));
                    }
                    if zb_was_queued {
                        cur_consecutive_thread_while_zb_queued += 1;
                        if cur_consecutive_thread_while_zb_queued
                            > max_consecutive_thread_while_zb_queued
                        {
                            max_consecutive_thread_while_zb_queued =
                                cur_consecutive_thread_while_zb_queued;
                        }
                    }
                }
                now_us += airtime + 100;
            }
            ArbiterDecision::DeferredLocal { retry_after_us, .. } => {
                // Advance cleanly to retry_after_us (or by 500 us).
                now_us = retry_after_us.max(now_us + 500);
            }
            ArbiterDecision::ScheduledWait { tx_time_us, .. } => {
                now_us = tx_time_us.max(now_us + 200);
            }
            ArbiterDecision::Busy | ArbiterDecision::Idle => {
                now_us += 500;
            }
        }
    }

    // (a) Bounded forward progress: Zigbee must NOT be starved by continuous thread_high + 20% CCA failures!
    assert!(
        zigbee_dispatched >= 20,
        "Zigbee starved under continuous thread_high + 20% CCA failure! zigbee={zigbee_dispatched}, thread={thread_dispatched}"
    );
    assert!(
        thread_dispatched >= 40,
        "expected substantial Thread throughput, got {thread_dispatched}"
    );
    // Ensure Zigbee isn't locked out for hundreds of consecutive Thread transmissions.
    assert!(
        max_consecutive_thread_while_zb_queued <= 12,
        "excessive consecutive Thread bursts while Zigbee queued: {max_consecutive_thread_while_zb_queued}"
    );

    // (c) Hard-scheduled thread_high deadlines respected.
    assert_eq!(
        scheduled_dispatched.len(),
        scheduled_deadlines.len(),
        "every hard-scheduled thread_high frame must be dispatched"
    );
    for (target, actual) in scheduled_dispatched {
        assert!(
            actual + arb.schedule_lead_us() >= target,
            "scheduled thread_high dispatched too early: actual={actual}, target={target}"
        );
        // Should be dispatched close to target (within one frame airtime + step slack, e.g. 6 ms).
        assert!(
            actual <= target + 6_000,
            "scheduled thread_high missed deadline by {} us (actual={actual}, target={target})",
            actual - target
        );
    }
}

// ===========================================================================
// 3. CSL Phase Reference Edge Cases (0, u32::MAX, 32-bit wrap-around)
// ===========================================================================

#[test]
fn csl_phase_reference_zero_u32_max_and_wraparound_with_micro_hop_protection() {
    let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0003;
    let child_ext: u64 = 0x1122_3344_5566_7799;
    let key: [u8; 16] = [0x77; 16];
    let csl_period_units: u16 = 3125; // 3125 * 160 us = 500_000 us (500 ms)

    // Test three boundary scenarios:
    // A) sample_time = 0 (explicit zero timestamp!)
    // B) sample_time = u32::MAX
    // C) 32-bit wrap-around (clock crosses 2^32 us)
    let cases: [(&str, u64, u32, u64); 3] = [
        ("sample_time_zero", 1_000, 0u32, 4_000),
        (
            "sample_time_u32_max",
            0xFFFF_D000u64,
            u32::MAX,
            0xFFFF_E000u64,
        ),
        (
            "sample_time_wraparound",
            0x0000_0001_0000_1000u64,
            0xFFFF_FC00u32,
            0x0000_0001_0000_2000u64,
        ),
    ];

    for (name, init_now_us, sample_time_u32, rx_start_us) in cases {
        let mut rcp = MultipanRcp::new(MockRadioHal::new(init_now_us));
        rcp.set_stream_raw_ot_metadata(Iid::Thread, true);
        rcp.set_stream_raw_ot_metadata(Iid::Zigbee, true);

        for (idx, cmd) in [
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
                &coord_ext.to_be_bytes(),
            ),
            spinel_cmd(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacKey),
                &make_rcp_mac_key_payload(1, None, &key, None),
            ),
            spinel_cmd(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacFrameCounter),
                &10u32.to_le_bytes(),
            ),
            spinel_cmd(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpEnableCsl),
                &make_enable_csl_payload(csl_period_units, 0x1234, child_ext),
            ),
            spinel_cmd(
                Iid::Thread,
                8,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpUpdateCslSampleTime),
                &sample_time_u32.to_le_bytes(),
            ),
            // Also enable Zigbee on PAN 0x1234.
            spinel_cmd(
                Iid::Zigbee,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154PanId),
                &0x1234u16.to_le_bytes(),
            ),
            spinel_cmd(
                Iid::Zigbee,
                10,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Saddr),
                &0x0000u16.to_le_bytes(),
            ),
            spinel_cmd(
                Iid::Zigbee,
                11,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ),
        ]
        .iter()
        .enumerate()
        {
            let reply = rcp.handle_spinel_frame(cmd).unwrap();
            if let Some(pkt) = reply {
                let dec = decode_spinel_frame(pkt.as_bytes()).unwrap();
                if dec.prop == Some(SpinelProp::LastStatus) {
                    assert_eq!(
                        dec.payload,
                        &[SPINEL_STATUS_OK],
                        "{name}: setup command #{idx} failed with LastStatus payload={:?}",
                        dec.payload
                    );
                }
            }
        }
        let pan = rcp.pan_config(Iid::Thread).unwrap();
        assert_eq!(
            pan.csl_period, csl_period_units,
            "{name}: RcpEnableCsl did not set csl_period (got {})",
            pan.csl_period
        );
        assert!(
            pan.csl_phase_ref_valid,
            "{name}: RcpUpdateCslSampleTime did not mark csl_phase_ref_valid"
        );

        // 1. Verify Enh-Ack carries a valid CSL IE (even when sample_time == 0 or u32::MAX or wrapped).
        let rx_frame =
            build_secured_2015_ext_frame(true, 0x33, coord_ext, child_ext, 1, 7, b"csl-edge-probe");
        let rx_end = rx_start_us + 192 + (rx_frame.len() as u64) * 32;
        rcp.hal_mut().now_us = rx_start_us;
        let plan = rcp
            .on_header_prefix(&rx_frame[..19], rx_start_us, Some(rx_frame.len()))
            .unwrap_or_else(|| panic!("{name}: BCMATCH must plan Enh-Ack"));
        assert!(plan.is_enh_ack, "{name}: expected Enh-Ack");

        rcp.hal_mut().now_us = rx_end;
        match rcp.on_frame_received(&rx_frame, rx_end) {
            RxOutcome::Received {
                ack_sent,
                ack_was_enh,
                ..
            } => {
                assert!(
                    ack_sent && ack_was_enh,
                    "{name}: Enh-Ack must be transmitted"
                );
            }
            other => panic!("{name}: unexpected RxOutcome {other:?}"),
        }

        let enh_bytes = &rcp.hal().tx_log.last().unwrap().frame;
        let parsed = parse_frame(enh_bytes).unwrap();
        let csl_ie = parsed
            .csl_ie
            .unwrap_or_else(|| panic!("{name}: Enh-Ack MUST include CSL IE when CSL is enabled"));
        assert_eq!(
            csl_ie.csl_period, csl_period_units,
            "{name}: csl_period mismatch"
        );
        assert!(
            csl_ie.csl_phase < csl_period_units,
            "{name}: csl_phase={} must be < csl_period={}",
            csl_ie.csl_phase,
            csl_period_units
        );

        // 2. Verify opportunistic micro-hop on channel 20 respects the CSL window!
        // Compute the next CSL sample point >= (rx_end + 2_000) in 64-bit time and position
        // `now_us` 1_000 us before that CSL sample point. A micro-hop (which takes up to 20 ms)
        // MUST NOT start and collide with the imminent CSL window!
        let period_us = (csl_period_units as u64) * 160;
        let ref_us = rcp.pan_config(Iid::Thread).unwrap().csl_phase_ref_us;
        let base_t = rx_end + 2_000;
        let next_csl_sample_us = if ref_us >= base_t {
            let steps_back = (ref_us - base_t) / period_us;
            ref_us - steps_back * period_us
        } else {
            let steps_fwd = (base_t - ref_us).div_ceil(period_us);
            ref_us + steps_fwd * period_us
        };
        let imminent_now = next_csl_sample_us.saturating_sub(1_000);
        rcp.hal_mut().now_us = imminent_now;

        // Queue a Zigbee TX targeting off-channel 20 (triggers micro-hop check).
        let zb_psdu = build_unsecured_zigbee_frame(0x44, 0x1234, 0x5678, 0x0000);
        let zb_meta = StreamRawTxMeta {
            channel: 20, // off home channel 15 -> requires micro-hop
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
        let n = encode_stream_raw_tx(&zb_psdu, &zb_meta, &mut raw_payload).unwrap();
        let zb_resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                Iid::Zigbee,
                12,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &raw_payload[..n],
            ))
            .unwrap();
        // Either rejected immediately at enqueue (DROPPED) or deferred locally on poll_tx —
        // in BOTH cases, the radio MUST NOT hop off home channel 15 into the imminent CSL window!
        if zb_resp.is_none() {
            let poll = rcp.poll_tx();
            assert!(
                matches!(poll, TxPollOutcome::DeferredLocal { iid: Iid::Zigbee, .. }),
                "{name}: off-channel micro-hop MUST defer when CSL sample is 1 ms away (got {poll:?}, radio_ch={})",
                rcp.active_radio_channel()
            );
        }
        assert_eq!(
            rcp.active_radio_channel(),
            15,
            "{name}: radio must stay on home channel 15 during imminent CSL window"
        );
        assert!(
            !rcp.micro_hop_state().active,
            "{name}: micro-hop must NOT be active during imminent CSL window"
        );

        // 3. Advance to 100 ms AFTER the CSL sample point (400 ms before the next one —
        //    plenty of room for a bounded 20 ms micro-hop). Off-channel TX MUST now succeed!
        let safe_now = next_csl_sample_us + 100_000;
        rcp.hal_mut().now_us = safe_now;
        if zb_resp.is_some() {
            let zb_resp2 = rcp
                .handle_spinel_frame(&spinel_cmd(
                    Iid::Zigbee,
                    13,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::StreamRaw),
                    &raw_payload[..n],
                ))
                .unwrap();
            assert!(
                zb_resp2.is_none(),
                "{name}: off-channel micro-hop far from CSL window should be accepted"
            );
        }
        let poll_safe = rcp.poll_tx();
        assert!(
            matches!(
                poll_safe,
                TxPollOutcome::Transmitted {
                    iid: Iid::Zigbee,
                    ..
                }
            ),
            "{name}: off-channel micro-hop far from CSL window must transmit (got {poll_safe:?})"
        );
        // After micro-hop completes / expires, maybe_finish_micro_hop snaps back to home channel 15.
        rcp.hal_mut().now_us = safe_now + 25_000;
        rcp.maybe_finish_micro_hop(safe_now + 25_000);
        assert_eq!(
            rcp.active_radio_channel(),
            15,
            "{name}: radio must snap back to home channel 15 after micro-hop"
        );
    }
}

// ===========================================================================
// 4. SourceMatchTable Capacity & Churn
// ===========================================================================

#[test]
fn source_match_table_capacity_256_churn_and_iid_isolation() {
    let mut tbl: SourceMatchTable<256> = SourceMatchTable::new();
    assert_eq!(tbl.capacity(), 256);
    assert!(tbl.is_empty());

    // Fill all 256 slots: 64 Thread short, 64 Thread ext, 64 Zigbee short, 64 Zigbee ext.
    let mut live_thread_short: Vec<u16> = Vec::new();
    let mut live_thread_ext: Vec<u64> = Vec::new();
    let mut live_zigbee_short: Vec<u16> = Vec::new();
    let mut live_zigbee_ext: Vec<u64> = Vec::new();

    for i in 0..64u16 {
        let ts = 0x1000 + i;
        let te = 0x0001_0000_0000_0000 + i as u64;
        let zs = 0x2000 + i;
        let ze = 0x0002_0000_0000_0000 + i as u64;

        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(ts)),
            Ok(true)
        );
        assert_eq!(
            tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Ext(te)),
            Ok(true)
        );
        assert_eq!(
            tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(zs)),
            Ok(true)
        );
        assert_eq!(
            tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Ext(ze)),
            Ok(true)
        );

        live_thread_short.push(ts);
        live_thread_ext.push(te);
        live_zigbee_short.push(zs);
        live_zigbee_ext.push(ze);
    }

    assert_eq!(tbl.len(), 256);
    assert_eq!(tbl.count_iid(Iid::Thread), 128);
    assert_eq!(tbl.count_iid(Iid::Zigbee), 128);

    // 257th insert MUST return TableFull across both IIDs and both address types.
    assert_eq!(
        tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x9999)),
        Err(SrcMatchError::TableFull)
    );
    assert_eq!(
        tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Ext(0x9999_9999_9999_9999)),
        Err(SrcMatchError::TableFull)
    );
    assert_eq!(
        tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0x8888)),
        Err(SrcMatchError::TableFull)
    );
    assert_eq!(
        tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Ext(0x8888_8888_8888_8888)),
        Err(SrcMatchError::TableFull)
    );

    // Duplicate insert of an existing entry at full capacity must be idempotent Ok(false).
    assert_eq!(
        tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(0x1000)),
        Ok(false)
    );

    // Removing one entry immediately frees a slot.
    assert!(tbl.remove(Iid::Zigbee, 0x1234, MatchAddr::Short(live_zigbee_short[0])));
    assert_eq!(tbl.len(), 255);
    assert!(!tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(live_zigbee_short[0])));
    live_zigbee_short[0] = 0x7000;
    assert_eq!(
        tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(live_zigbee_short[0])),
        Ok(true)
    );
    assert_eq!(tbl.len(), 256);

    // Heavy churn at 100% occupancy (1,024 remove + insert cycles) to stress tombstones.
    for step in 0..1024u32 {
        let idx = (step as usize) % 64;
        match step % 4 {
            0 => {
                let old = live_thread_short[idx];
                let new_val = 0x4000u16.wrapping_add(step as u16);
                assert!(tbl.remove(Iid::Thread, 0xB18F, MatchAddr::Short(old)));
                assert!(!tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(old)));
                assert_eq!(
                    tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Short(new_val)),
                    Ok(true)
                );
                live_thread_short[idx] = new_val;
            }
            1 => {
                let old = live_thread_ext[idx];
                let new_val = 0x0010_0000_0000_0000 + step as u64;
                assert!(tbl.remove(Iid::Thread, 0xB18F, MatchAddr::Ext(old)));
                assert!(!tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Ext(old)));
                assert_eq!(
                    tbl.insert(Iid::Thread, 0xB18F, MatchAddr::Ext(new_val)),
                    Ok(true)
                );
                live_thread_ext[idx] = new_val;
            }
            2 => {
                let old = live_zigbee_short[idx];
                let new_val = 0x8000u16.wrapping_add(step as u16);
                assert!(tbl.remove(Iid::Zigbee, 0x1234, MatchAddr::Short(old)));
                assert!(!tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(old)));
                assert_eq!(
                    tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(new_val)),
                    Ok(true)
                );
                live_zigbee_short[idx] = new_val;
            }
            _ => {
                let old = live_zigbee_ext[idx];
                let new_val = 0x0020_0000_0000_0000 + step as u64;
                assert!(tbl.remove(Iid::Zigbee, 0x1234, MatchAddr::Ext(old)));
                assert!(!tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Ext(old)));
                assert_eq!(
                    tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Ext(new_val)),
                    Ok(true)
                );
                live_zigbee_ext[idx] = new_val;
            }
        }
        assert_eq!(tbl.len(), 256);
    }

    // Verify all 256 live entries are present and isolated across IIDs.
    for &s in &live_thread_short {
        assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(s)));
        assert!(!tbl.contains(Iid::Zigbee, 0xB18F, MatchAddr::Short(s)));
    }
    for &e in &live_thread_ext {
        assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Ext(e)));
        assert!(!tbl.contains(Iid::Zigbee, 0xB18F, MatchAddr::Ext(e)));
    }
    for &s in &live_zigbee_short {
        assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(s)));
        assert!(!tbl.contains(Iid::Thread, 0x1234, MatchAddr::Short(s)));
    }
    for &e in &live_zigbee_ext {
        assert!(tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Ext(e)));
        assert!(!tbl.contains(Iid::Thread, 0x1234, MatchAddr::Ext(e)));
    }

    // clear_iid(IID 1 / Zigbee) MUST NEVER delete any IID 0 / Thread entry.
    tbl.clear_iid(Iid::Zigbee);
    assert_eq!(tbl.count_iid(Iid::Zigbee), 0);
    assert_eq!(tbl.count_iid(Iid::Thread), 128);
    assert_eq!(tbl.len(), 128);
    for &s in &live_thread_short {
        assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Short(s)));
    }
    for &e in &live_thread_ext {
        assert!(tbl.contains(Iid::Thread, 0xB18F, MatchAddr::Ext(e)));
    }
    for &s in &live_zigbee_short {
        assert!(!tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Short(s)));
    }
    for &e in &live_zigbee_ext {
        assert!(!tbl.contains(Iid::Zigbee, 0x1234, MatchAddr::Ext(e)));
    }

    // Freed 128 slots must be immediately reusable up to 256.
    for i in 0..128u16 {
        assert_eq!(
            tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0xA000 + i)),
            Ok(true)
        );
    }
    assert_eq!(tbl.len(), 256);
    assert_eq!(
        tbl.insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0xB000)),
        Err(SrcMatchError::TableFull)
    );
}

// ===========================================================================
// 5. Channel Load Estimator Behavioral Invariants
// ===========================================================================

#[test]
fn channel_load_estimator_monotonicity_and_idle_decay_including_72min_gap() {
    let mut est = ChannelLoadEstimator::new();
    assert_eq!(est.busy_q8(), 0);
    assert_eq!(est.busy_pct(), 0);
    assert_eq!(est.cca_fail_q8(), 0);
    assert_eq!(est.cca_fail_pct(), 0);

    // 1. Monotonic increase across rolling windows as airtime accumulates.
    let mut prev_busy_q8 = 0u16;
    let mut prev_busy_pct = 0u8;
    let base_us: u64 = 1_000_000;
    for i in 0..8u64 {
        let win_start = base_us + i * CHANNEL_LOAD_WINDOW_US;
        est.record_airtime_us(win_start + 10_000, 125_000);
        est.advance(win_start + CHANNEL_LOAD_WINDOW_US);
        let cur_q8 = est.busy_q8();
        let cur_pct = est.busy_pct();
        assert!(
            cur_q8 >= prev_busy_q8,
            "busy_q8 must be monotonically non-decreasing under constant load: prev={prev_busy_q8}, cur={cur_q8}"
        );
        assert!(
            cur_pct >= prev_busy_pct,
            "busy_pct must be monotonically non-decreasing: prev={prev_busy_pct}, cur={cur_pct}"
        );
        prev_busy_q8 = cur_q8;
        prev_busy_pct = cur_pct;
    }
    assert!(est.busy_q8() > 0);
    assert!(est.busy_pct() > 0);

    // Drive load and CCA failures high (near saturation).
    let mut t = base_us + 8 * CHANNEL_LOAD_WINDOW_US;
    for _ in 0..16 {
        est.record_airtime_us(t + 1_000, (CHANNEL_LOAD_WINDOW_US as u32) * 4);
        for j in 0..10u64 {
            est.record_cca_result(t + 2_000 + j * 1_000, false);
        }
        t += CHANNEL_LOAD_WINDOW_US;
        est.advance(t);
    }
    assert!(
        est.busy_pct() >= 95,
        "busy_pct should be near 100%, got {}",
        est.busy_pct()
    );
    assert!(
        est.cca_fail_pct() >= 95,
        "cca_fail_pct should be near 100%, got {}",
        est.cca_fail_pct()
    );

    // Extreme u32::MAX airtime must never overflow or wrap below high load.
    let before_max_q8 = est.busy_q8();
    est.record_airtime_us(t + 1_000, u32::MAX);
    t += CHANNEL_LOAD_WINDOW_US;
    est.advance(t);
    assert!(
        est.busy_q8() >= before_max_q8 && est.busy_pct() <= 100,
        "u32::MAX airtime must saturate without wrapping: q8={}, pct={}",
        est.busy_q8(),
        est.busy_pct()
    );

    // 2. Monotonic decay over multi-second idle gaps.
    let mut prev_b = est.busy_q8();
    let mut prev_c = est.cca_fail_q8();
    for _ in 0..64 {
        t += CHANNEL_LOAD_WINDOW_US;
        est.advance(t);
        assert!(
            est.busy_q8() <= prev_b,
            "busy_q8 must monotonically decay during idle: prev={prev_b}, cur={}",
            est.busy_q8()
        );
        assert!(
            est.cca_fail_q8() <= prev_c,
            "cca_fail_q8 must monotonically decay during idle: prev={prev_c}, cur={}",
            est.cca_fail_q8()
        );
        prev_b = est.busy_q8();
        prev_c = est.cca_fail_q8();
    }
    assert_eq!(
        est.busy_q8(),
        0,
        "busy_q8 must reach 0 after multi-second idle"
    );
    assert_eq!(est.busy_pct(), 0);
    assert_eq!(
        est.cca_fail_q8(),
        0,
        "cca_fail_q8 must reach 0 after multi-second idle"
    );
    assert_eq!(est.cca_fail_pct(), 0);

    // 3. Re-saturate, then advance across a > 72-minute (> u32::MAX us) idle gap!
    // Must NOT truncate elapsed_us to u32 or fail to decay.
    for _ in 0..16 {
        est.record_airtime_us(t + 1_000, (CHANNEL_LOAD_WINDOW_US as u32) * 2);
        for j in 0..5u64 {
            est.record_cca_result(t + 2_000 + j * 100, false);
        }
        t += CHANNEL_LOAD_WINDOW_US;
        est.advance(t);
    }
    assert!(est.busy_pct() >= 95);
    assert!(est.cca_fail_pct() >= 95);

    let after_72min_gap = t + (u32::MAX as u64) + 50_000_000; // ~72.4 minutes later
    est.advance(after_72min_gap);
    assert_eq!(
        est.busy_q8(),
        0,
        "busy_q8 must decay completely to 0 after >72-minute idle gap"
    );
    assert_eq!(est.busy_pct(), 0);
    assert_eq!(
        est.cca_fail_q8(),
        0,
        "cca_fail_q8 must decay completely to 0 after >72-minute idle gap"
    );
    assert_eq!(est.cca_fail_pct(), 0);

    // Verify backwards/stale timestamp does not panic or corrupt state.
    est.advance(after_72min_gap.saturating_sub(1_000_000));
    assert_eq!(est.busy_q8(), 0);

    // Verify normal measurement resumes cleanly after the >72-minute gap.
    est.record_airtime_us(after_72min_gap + 1_000, 125_000);
    est.advance(after_72min_gap + CHANNEL_LOAD_WINDOW_US + 1_000);
    assert!(
        est.busy_q8() > 0,
        "fresh load after >72-minute idle gap must register positive busy_q8"
    );
}

#[test]
fn channel_load_estimator_saturation_reaches_100_percent() {
    let mut est = ChannelLoadEstimator::new();
    let mut t: u64 = 1_000_000;
    // Feed 100% airtime and 100% CCA failures for 100 consecutive 250 ms windows (25 seconds).
    for _ in 0..100 {
        est.record_airtime_us(t + 1_000, (CHANNEL_LOAD_WINDOW_US as u32) * 2);
        for j in 0..8u64 {
            est.record_cca_result(t + 2_000 + j * 100, false);
        }
        t += CHANNEL_LOAD_WINDOW_US;
        est.advance(t);
    }
    assert_eq!(
        est.busy_pct(),
        100,
        "sustained 100% airtime over 100 windows must saturate at 100% (busy_q8={}, busy_pct={})",
        est.busy_q8(),
        est.busy_pct()
    );
    assert_eq!(
        est.cca_fail_pct(),
        100,
        "sustained 100% CCA failure over 100 windows must saturate at 100% (cca_fail_q8={}, cca_fail_pct={})",
        est.cca_fail_q8(),
        est.cca_fail_pct()
    );
}
