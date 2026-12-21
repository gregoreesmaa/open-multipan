// SPDX-License-Identifier: MIT OR Apache-2.0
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
    CSL_DEFAULT_SAMPLE_WINDOW_US, SPINEL_STATUS_INVALID_ARGUMENT, SPINEL_STATUS_NOMEM,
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

// ===========================================================================
// 6. Periodic CSL Enforcement Across 20+ Consecutive Periods
// ===========================================================================

fn spinel_cmd_large(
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
    let mut buf = vec![0u8; payload.len() + 64];
    let n = encode_spinel_frame(&f, &mut buf).expect("encode_spinel_frame");
    buf.truncate(n);
    buf
}

fn decode_last_status(resp: Option<multipan_rcp::SpinelPacket>) -> u8 {
    let pkt = resp.expect("expected Spinel LastStatus response");
    let dec = decode_spinel_frame(pkt.as_bytes()).expect("decode_spinel_frame");
    assert_eq!(
        dec.prop,
        Some(SpinelProp::LastStatus),
        "expected LastStatus property, got {:?}",
        dec.prop
    );
    assert!(
        !dec.payload.is_empty(),
        "LastStatus payload must not be empty"
    );
    dec.payload[0]
}

#[test]
fn periodic_csl_enforcement_across_25_consecutive_periods_arbiter_and_rcp() {
    // Part A: Direct TxArbiter::poll_next black-box check across 25 consecutive CSL periods
    // for BOTH Zigbee (Normal) and Thread (Normal) TX.
    let csl_period_units: u16 = 250; // 250 * 160 us = 40_000 us (40 ms)
    let period_us: u64 = (csl_period_units as u64) * 160;
    let window_us: u64 = CSL_DEFAULT_SAMPLE_WINDOW_US; // 2_000 us
    let phase_ref_us: u64 = 100_000;

    let mut arb: TxArbiter<32> = TxArbiter::new();
    arb.set_periodic_csl(period_us as u32, phase_ref_us, window_us);

    let zb_frame = build_unsecured_zigbee_frame(1, 0x1234, 0x2222, 0x0000);
    let th_frame = [0x41u8; 40];

    let mut arb_zb_dispatched = 0usize;
    let mut arb_th_normal_dispatched = 0usize;

    for k in 0..25u64 {
        let sample_start = phase_ref_us + k * period_us;
        let sample_end = sample_start + window_us;

        // Probe timestamps right before and inside the k-th CSL RX window.
        // Neither Zigbee nor thread_normal may EVER be dispatched overlapping [sample_start, sample_end).
        for probe_us in [
            sample_start - 1_500,
            sample_start - 500,
            sample_start,
            sample_start + 500,
            sample_start + window_us - 100,
        ] {
            // 1. Zigbee Normal TX
            let mut zb_arb: TxArbiter<8> = TxArbiter::new();
            zb_arb.set_periodic_csl(period_us as u32, phase_ref_us, window_us);
            zb_arb
                .enqueue(
                    TxRequest::new(Iid::Zigbee, TxPriority::Normal, &zb_frame, None, 1).unwrap(),
                )
                .unwrap();
            match zb_arb.poll_next(probe_us) {
                ArbiterDecision::Transmit(req) => {
                    let airtime = TxArbiter::<8>::airtime_us_for_frame(
                        req.frame_bytes().len(),
                        req.ack_requested(),
                        req.is_2015_frame(),
                    );
                    let tx_end = probe_us + airtime;
                    let overlaps = probe_us < sample_end && tx_end > sample_start;
                    assert!(
                        !overlaps,
                        "period {k}: TxArbiter dispatched Zigbee TX [{probe_us}, {tx_end}) overlapping CSL window [{sample_start}, {sample_end})"
                    );
                }
                ArbiterDecision::DeferredLocal { retry_after_us, .. } => {
                    assert!(
                        retry_after_us >= sample_end,
                        "period {k}: Zigbee DeferredLocal retry_after_us={retry_after_us} must be >= sample_end={sample_end}"
                    );
                }
                other => {
                    panic!("period {k} probe={probe_us}: unexpected Zigbee decision {other:?}")
                }
            }

            // 2. Thread Normal TX
            let mut th_arb: TxArbiter<8> = TxArbiter::new();
            th_arb.set_periodic_csl(period_us as u32, phase_ref_us, window_us);
            th_arb
                .enqueue(
                    TxRequest::new(Iid::Thread, TxPriority::Normal, &th_frame, None, 2).unwrap(),
                )
                .unwrap();
            match th_arb.poll_next(probe_us) {
                ArbiterDecision::Transmit(req) => {
                    let airtime = TxArbiter::<8>::airtime_us_for_frame(
                        req.frame_bytes().len(),
                        req.ack_requested(),
                        req.is_2015_frame(),
                    );
                    let tx_end = probe_us + airtime;
                    let overlaps = probe_us < sample_end && tx_end > sample_start;
                    assert!(
                        !overlaps,
                        "period {k}: TxArbiter dispatched thread_normal TX [{probe_us}, {tx_end}) overlapping CSL window [{sample_start}, {sample_end})"
                    );
                }
                ArbiterDecision::DeferredLocal { retry_after_us, .. } => {
                    assert!(
                        retry_after_us >= sample_end,
                        "period {k}: thread_normal DeferredLocal retry_after_us={retry_after_us} must be >= sample_end={sample_end}"
                    );
                }
                other => {
                    panic!(
                        "period {k} probe={probe_us}: unexpected thread_normal decision {other:?}"
                    )
                }
            }
        }

        // Safe gap well after the k-th CSL window (15 ms after sample_end): both MUST dispatch.
        let safe_us = sample_end + 15_000;
        arb.enqueue(
            TxRequest::new(
                Iid::Zigbee,
                TxPriority::Normal,
                &zb_frame,
                None,
                ((k % 15) + 1) as u8,
            )
            .unwrap(),
        )
        .unwrap();
        match arb.poll_next(safe_us) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.iid, Iid::Zigbee);
                let airtime = TxArbiter::<32>::airtime_us_for_frame(
                    req.frame_bytes().len(),
                    req.ack_requested(),
                    req.is_2015_frame(),
                );
                arb.mark_tx_started(req.iid, safe_us + airtime);
                arb_zb_dispatched += 1;
            }
            other => panic!("period {k}: expected Zigbee TX in safe gap, got {other:?}"),
        }

        let safe_th_us = safe_us + 5_000;
        arb.enqueue(
            TxRequest::new(
                Iid::Thread,
                TxPriority::Normal,
                &th_frame,
                None,
                ((k % 15) + 1) as u8,
            )
            .unwrap(),
        )
        .unwrap();
        match arb.poll_next(safe_th_us) {
            ArbiterDecision::Transmit(req) => {
                assert_eq!(req.iid, Iid::Thread);
                let airtime = TxArbiter::<32>::airtime_us_for_frame(
                    req.frame_bytes().len(),
                    req.ack_requested(),
                    req.is_2015_frame(),
                );
                arb.mark_tx_started(req.iid, safe_th_us + airtime);
                arb_th_normal_dispatched += 1;
            }
            other => panic!("period {k}: expected thread_normal TX in safe gap, got {other:?}"),
        }
    }
    assert_eq!(arb_zb_dispatched, 25);
    assert_eq!(arb_th_normal_dispatched, 25);

    // Part B: End-to-end MultipanRcp via Spinel RcpEnableCsl + RcpUpdateCslSampleTime
    // across 25 consecutive CSL periods (without ever calling RcpUpdateCslSampleTime again).
    let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0010;
    let child_ext: u64 = 0x1122_3344_5566_77AA;
    let mut rcp = MultipanRcp::new(MockRadioHal::new(phase_ref_us - 10_000));
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);
    rcp.set_stream_raw_ot_metadata(Iid::Zigbee, true);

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
            Some(SpinelProp::RcpEnableCsl),
            &make_enable_csl_payload(csl_period_units, 0x1234, child_ext),
        ),
        spinel_cmd(
            Iid::Thread,
            6,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpUpdateCslSampleTime),
            &(phase_ref_us as u32).to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
        spinel_cmd(
            Iid::Zigbee,
            8,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0x1234u16.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Zigbee,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &0x0000u16.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Zigbee,
            10,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
    ] {
        rcp.handle_spinel_frame(&cmd).unwrap();
    }

    let zb_meta = StreamRawTxMeta {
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
    let mut zb_raw = [0u8; 200];
    let zb_raw_len = encode_stream_raw_tx(&zb_frame, &zb_meta, &mut zb_raw).unwrap();

    // Unscheduled Thread Data frame (normal priority in StreamRaw).
    let th_data_frame = build_unsecured_zigbee_frame(2, 0xB18F, 0x1234, 0x0400);
    let mut th_raw = [0u8; 200];
    let th_raw_len = encode_stream_raw_tx(&th_data_frame, &zb_meta, &mut th_raw).unwrap();

    let mut rcp_zb_sent = 0usize;
    let mut rcp_th_sent = 0usize;

    // Advance strictly monotonically across 50 consecutive CSL periods (25 Zigbee + 25 thread_normal).
    for k in 0..50u64 {
        let sample_start = phase_ref_us + k * period_us;
        let sample_end = sample_start + window_us;
        let tid = ((k % 14) + 1) as u8;
        let is_zigbee = k % 2 == 0;
        let (iid, raw_slice, label) = if is_zigbee {
            (Iid::Zigbee, &zb_raw[..zb_raw_len], "Zigbee")
        } else {
            (Iid::Thread, &th_raw[..th_raw_len], "thread_normal")
        };

        // Enqueue TX right before the k-th CSL window; poll_tx MUST defer across the window!
        rcp.hal_mut().now_us = sample_start - 800;
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd(
                iid,
                tid,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                raw_slice,
            ))
            .unwrap();
        assert!(resp.is_none());

        for probe_us in [sample_start - 800, sample_start, sample_start + 1_000] {
            rcp.hal_mut().now_us = probe_us;
            let out = rcp.poll_tx();
            assert!(
                matches!(out, TxPollOutcome::DeferredLocal { iid: got, .. } if got == iid),
                "period {k} probe={probe_us}: MultipanRcp MUST defer {label} TX overlapping CSL window [{sample_start}, {sample_end}), got {out:?}"
            );
        }

        // Advance past CSL window -> TX MUST now transmit cleanly.
        rcp.hal_mut().now_us = sample_end + 1_000;
        match rcp.poll_tx() {
            TxPollOutcome::Transmitted { iid: got, .. } if got == iid => {
                if is_zigbee {
                    rcp_zb_sent += 1;
                } else {
                    rcp_th_sent += 1;
                }
            }
            other => panic!("period {k}: expected {label} TX after CSL window, got {other:?}"),
        }
    }

    assert_eq!(rcp_zb_sent, 25);
    assert_eq!(rcp_th_sent, 25);
}

// ===========================================================================
// 7. MacSrcMatchShortEntries & MacSrcMatchExtEntries Bulk SET
// ===========================================================================

fn build_short_data_req_from_child(
    seq: u8,
    pan_id: u16,
    coord_short: u16,
    child_short: u16,
) -> Vec<u8> {
    let fb = FrameBuilder {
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
        src_addr: Addr::Short(child_short),
        aux_security: None,
        header_ies: &[],
        payload: &[0x04], // IEEE 802.15.4 Data Request MAC command
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&fb, &mut raw).expect("build_frame");
    raw[..len].to_vec()
}

fn probe_short_fp(
    rcp: &mut MultipanRcp<MockRadioHal>,
    pan_id: u16,
    coord_short: u16,
    child_short: u16,
    seq: u8,
) -> bool {
    let frame = build_short_data_req_from_child(seq, pan_id, coord_short, child_short);
    let start = rcp.hal().now_us + 5_000;
    let end = start + 192 + (frame.len() as u64) * 32;
    rcp.hal_mut().now_us = start;
    rcp.on_header_prefix(&frame[..11], start, Some(frame.len()));
    rcp.hal_mut().now_us = end;
    match rcp.on_frame_received(&frame, end) {
        RxOutcome::Received { ack_sent: true, .. } => {
            let ack = &rcp.hal().tx_log.last().unwrap().frame;
            parse_frame(ack).unwrap().prefix.fcf.frame_pending
        }
        other => panic!("expected Received with ack_sent=true, got {other:?}"),
    }
}

fn probe_ext_fp(
    rcp: &mut MultipanRcp<MockRadioHal>,
    coord_ext: u64,
    child_ext: u64,
    key_id: u8,
    seq: u8,
) -> bool {
    let frame = build_secured_2015_ext_frame(
        true,
        seq,
        coord_ext,
        child_ext,
        key_id,
        100 + seq as u32,
        b"poll",
    );
    let start = rcp.hal().now_us + 5_000;
    let end = start + 192 + (frame.len() as u64) * 32;
    rcp.hal_mut().now_us = start;
    rcp.on_header_prefix(&frame[..19], start, Some(frame.len()));
    rcp.hal_mut().now_us = end;
    match rcp.on_frame_received(&frame, end) {
        RxOutcome::Received { ack_sent: true, .. } => {
            let ack = &rcp.hal().tx_log.last().unwrap().frame;
            parse_frame(ack).unwrap().prefix.fcf.frame_pending
        }
        other => panic!("expected Received with ack_sent=true, got {other:?}"),
    }
}

#[test]
fn mac_src_match_short_and_ext_bulk_set_alignment_and_overcapacity() {
    let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0020;
    let coord_short: u16 = 0x0400;
    let thread_pan: u16 = 0xB18F;
    let zigbee_pan: u16 = 0x1234;
    let key: [u8; 16] = [0x33; 16];

    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);
    rcp.set_stream_raw_ot_metadata(Iid::Zigbee, true);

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
            &thread_pan.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &coord_short.to_le_bytes(),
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
            Some(SpinelProp::MacSrcMatchEnabled),
            &[1],
        ),
        spinel_cmd(
            Iid::Thread,
            8,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
        spinel_cmd(
            Iid::Zigbee,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &zigbee_pan.to_le_bytes(),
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
            Some(SpinelProp::MacSrcMatchEnabled),
            &[1],
        ),
        spinel_cmd(
            Iid::Zigbee,
            12,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
    ] {
        rcp.handle_spinel_frame(&cmd).unwrap();
    }

    // 1. Bulk SET short entries [0x1001, 0x1002, 0x1003].
    let mut short_v1 = Vec::new();
    for s in [0x1001u16, 0x1002, 0x1003] {
        short_v1.extend_from_slice(&s.to_le_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &short_v1,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_OK);
    assert!(probe_short_fp(&mut rcp, thread_pan, coord_short, 0x1001, 1));
    assert!(probe_short_fp(&mut rcp, thread_pan, coord_short, 0x1002, 2));
    assert!(probe_short_fp(&mut rcp, thread_pan, coord_short, 0x1003, 3));
    assert!(!probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x1099,
        4
    ));

    // 2. Bulk SET ext entries [ext1, ext2, ext3] — must NOT disturb short entries.
    let ext1 = 0x1122_3344_5566_0001u64;
    let ext2 = 0x1122_3344_5566_0002u64;
    let ext3 = 0x1122_3344_5566_0003u64;
    let mut ext_v1 = Vec::new();
    for e in [ext1, ext2, ext3] {
        ext_v1.extend_from_slice(&e.to_be_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &ext_v1,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_OK);
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext1, 1, 5));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext2, 1, 6));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext3, 1, 7));
    assert!(probe_short_fp(&mut rcp, thread_pan, coord_short, 0x1001, 8));

    // 3. Bulk REPLACE short entries with [0x2001, 0x2002] — old shorts gone, ext preserved.
    let mut short_v2 = Vec::new();
    for s in [0x2001u16, 0x2002] {
        short_v2.extend_from_slice(&s.to_le_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &short_v2,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_OK);
    assert!(!probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x1001,
        9
    ));
    assert!(!probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x1002,
        10
    ));
    assert!(probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x2001,
        11
    ));
    assert!(probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x2002,
        12
    ));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext1, 1, 13));

    // 4. Bulk REPLACE ext entries with [ext4, ext5] — old exts gone, shorts preserved.
    let ext4 = 0x1122_3344_5566_0004u64;
    let ext5 = 0x1122_3344_5566_0005u64;
    let mut ext_v2 = Vec::new();
    for e in [ext4, ext5] {
        ext_v2.extend_from_slice(&e.to_be_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &ext_v2,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_OK);
    assert!(!probe_ext_fp(&mut rcp, coord_ext, ext1, 1, 14));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext4, 1, 15));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext5, 1, 16));
    assert!(probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x2001,
        17
    ));

    // 5. Bad alignment MUST return SPINEL_STATUS_INVALID_ARGUMENT without corrupting tables.
    for bad_short in [&[0xAAu8][..], &[0xAA, 0xBB, 0xCC][..]] {
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd_large(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacSrcMatchShortEntries),
                bad_short,
            ))
            .unwrap();
        assert_eq!(
            decode_last_status(resp),
            SPINEL_STATUS_INVALID_ARGUMENT,
            "unaligned short payload len={} must return INVALID_ARGUMENT",
            bad_short.len()
        );
    }
    for bad_ext in [&[0xAAu8][..], &[0u8; 7][..], &[0u8; 9][..]] {
        let resp = rcp
            .handle_spinel_frame(&spinel_cmd_large(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacSrcMatchExtEntries),
                bad_ext,
            ))
            .unwrap();
        assert_eq!(
            decode_last_status(resp),
            SPINEL_STATUS_INVALID_ARGUMENT,
            "unaligned ext payload len={} must return INVALID_ARGUMENT",
            bad_ext.len()
        );
    }
    // Existing entries still intact!
    assert!(probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x2001,
        18
    ));
    assert!(probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x2002,
        19
    ));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext4, 1, 20));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext5, 1, 21));

    // 6. Direct over-capacity (>256 unique entries) MUST return SPINEL_STATUS_NOMEM
    //    without losing existing entries.
    let mut over_short = Vec::with_capacity(257 * 2);
    for i in 0..257u16 {
        over_short.extend_from_slice(&(0x5000 + i).to_le_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &over_short,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_NOMEM);
    assert!(probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x2001,
        22
    ));
    assert!(probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x2002,
        23
    ));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext4, 1, 24));

    let mut over_ext = Vec::with_capacity(257 * 8);
    for i in 0..257u64 {
        over_ext.extend_from_slice(&(0xAA00_0000_0000_0000 + i).to_be_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            8,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &over_ext,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_NOMEM);
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext4, 1, 25));
    assert!(probe_ext_fp(&mut rcp, coord_ext, ext5, 1, 26));
    assert!(probe_short_fp(
        &mut rcp,
        thread_pan,
        coord_short,
        0x2001,
        27
    ));

    // 7. Mixed short+ext over-capacity on the SAME IID:
    //    Install 120 ext entries on Thread (alongside existing 2 short entries [0x2001, 0x2002]).
    //    Then attempt bulk SET of 150 unique short entries (120 + 150 = 270 > 256).
    //    MUST return SPINEL_STATUS_NOMEM AND preserve existing short [0x2001, 0x2002] + all 120 ext!
    let mut ext_120 = Vec::with_capacity(120 * 8);
    for i in 0..120u64 {
        ext_120.extend_from_slice(&(0xBB00_0000_0000_0000 + i).to_be_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &ext_120,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_OK);

    let mut short_150 = Vec::with_capacity(150 * 2);
    for i in 0..150u16 {
        short_150.extend_from_slice(&(0x6000 + i).to_le_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            10,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &short_150,
        ))
        .unwrap();
    assert_eq!(
        decode_last_status(resp),
        SPINEL_STATUS_NOMEM,
        "120 ext + 150 short (>256) must return NOMEM"
    );
    assert!(
        probe_short_fp(&mut rcp, thread_pan, coord_short, 0x2001, 28),
        "existing short 0x2001 must NOT be lost after failed over-capacity bulk SET"
    );
    assert!(
        probe_short_fp(&mut rcp, thread_pan, coord_short, 0x2002, 29),
        "existing short 0x2002 must NOT be lost after failed over-capacity bulk SET"
    );
    assert!(
        probe_ext_fp(&mut rcp, coord_ext, 0xBB00_0000_0000_0000, 1, 30),
        "existing ext entry must NOT be lost after failed over-capacity short bulk SET"
    );

    // 8. Reverse mixed over-capacity: install 120 short entries on Thread, keep 2 ext entries,
    //    then attempt bulk SET of 150 unique ext entries (120 + 150 = 270 > 256).
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            11,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &ext_v2,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_OK);
    let mut short_120 = Vec::with_capacity(120 * 2);
    for i in 0..120u16 {
        short_120.extend_from_slice(&(0x7000 + i).to_le_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            12,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &short_120,
        ))
        .unwrap();
    assert_eq!(decode_last_status(resp), SPINEL_STATUS_OK);

    let mut ext_150 = Vec::with_capacity(150 * 8);
    for i in 0..150u64 {
        ext_150.extend_from_slice(&(0xCC00_0000_0000_0000 + i).to_be_bytes());
    }
    let resp = rcp
        .handle_spinel_frame(&spinel_cmd_large(
            Iid::Thread,
            13,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &ext_150,
        ))
        .unwrap();
    assert_eq!(
        decode_last_status(resp),
        SPINEL_STATUS_NOMEM,
        "120 short + 150 ext (>256) must return NOMEM"
    );
    assert!(
        probe_ext_fp(&mut rcp, coord_ext, ext4, 1, 31),
        "existing ext4 must NOT be lost after failed over-capacity ext bulk SET"
    );
    assert!(
        probe_ext_fp(&mut rcp, coord_ext, ext5, 1, 32),
        "existing ext5 must NOT be lost after failed over-capacity ext bulk SET"
    );
}

// ===========================================================================
// 8. MacSrcMatchEnabled BCMATCH-to-EOF Race
// ===========================================================================

#[test]
fn mac_src_match_enabled_bcmatch_to_eof_race_clears_stale_frame_pending() {
    let coord_ext: u64 = 0xDEAD_BEEF_CAFE_0030;
    let coord_short: u16 = 0x0400;
    let child_short: u16 = 0x3333;
    let child_ext: u64 = 0x1122_3344_5566_3333;
    let pan_id: u16 = 0xB18F;
    let key: [u8; 16] = [0x55; 16];

    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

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
            &pan_id.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &coord_short.to_le_bytes(),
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
            Some(SpinelProp::MacSrcMatchEnabled),
            &[1],
        ),
        spinel_cmd(
            Iid::Thread,
            8,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &child_short.to_le_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &child_ext.to_be_bytes(),
        ),
        spinel_cmd(
            Iid::Thread,
            10,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
    ] {
        rcp.handle_spinel_frame(&cmd).unwrap();
    }

    // Case A: IEEE 802.15.4-2006 Data frame Imm-Ack race (matching short child).
    // 1. BCMATCH with src_match_enabled = true -> matching child plans FP=1.
    let imm_frame = build_unsecured_zigbee_frame(0x41, pan_id, coord_short, child_short);
    let rx_start = 110_000u64;
    let rx_end = rx_start + 192 + (imm_frame.len() as u64) * 32;
    rcp.hal_mut().now_us = rx_start;
    let plan = rcp
        .on_header_prefix(&imm_frame[..11], rx_start, Some(imm_frame.len()))
        .expect("BCMATCH must plan Imm-Ack");
    assert!(
        plan.frame_pending,
        "BCMATCH with src_match_enabled=true and matching child must plan FP=1"
    );

    // 2. Host toggles MacSrcMatchEnabled = false BEFORE EOF!
    //    (For 2006 Data frames, disabled src_match must yield FP=0, never stale FP=1.)
    rcp.handle_spinel_frame(&spinel_cmd(
        Iid::Thread,
        11,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::MacSrcMatchEnabled),
        &[0],
    ))
    .unwrap();

    // 3. EOF arrives -> emitted Imm-Ack MUST have frame_pending == false (no stale FP=1!).
    rcp.hal_mut().now_us = rx_end;
    match rcp.on_frame_received(&imm_frame, rx_end) {
        RxOutcome::Received {
            iid,
            ack_sent: true,
            ack_was_enh: false,
            ..
        } => {
            assert_eq!(iid, Iid::Thread);
        }
        other => panic!("Imm-Ack race: unexpected RxOutcome {other:?}"),
    }
    let imm_ack = &rcp.hal().tx_log.last().unwrap().frame;
    let parsed_imm = parse_frame(imm_ack).expect("parse Imm-Ack");
    assert!(
        !parsed_imm.prefix.fcf.frame_pending,
        "Imm-Ack MUST have frame_pending == false after MacSrcMatchEnabled toggled false before EOF"
    );

    // Case B: IEEE 802.15.4-2015 secured Enh-Ack race (unmatched ext child, false -> true).
    // Currently MacSrcMatchEnabled = false -> BCMATCH conservatively plans FP=1.
    let unmatched_ext: u64 = 0x1122_3344_5566_9999;
    let enh_frame =
        build_secured_2015_ext_frame(true, 0x42, coord_ext, unmatched_ext, 1, 55, b"enh-race");
    let rx_start_b = rx_end + 10_000;
    let rx_end_b = rx_start_b + 192 + (enh_frame.len() as u64) * 32;
    rcp.hal_mut().now_us = rx_start_b;
    let plan_b = rcp
        .on_header_prefix(&enh_frame[..19], rx_start_b, Some(enh_frame.len()))
        .expect("BCMATCH must plan Enh-Ack");
    assert!(plan_b.is_enh_ack);
    assert!(
        plan_b.frame_pending,
        "BCMATCH with src_match_enabled=false on 2015 frame must conservatively plan FP=1"
    );

    // Host enables MacSrcMatchEnabled = true BEFORE EOF (child is NOT in table -> FP must become 0!).
    rcp.handle_spinel_frame(&spinel_cmd(
        Iid::Thread,
        12,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::MacSrcMatchEnabled),
        &[1],
    ))
    .unwrap();

    // EOF arrives -> emitted Enh-Ack MUST have frame_pending == false (no stale FP=1!).
    rcp.hal_mut().now_us = rx_end_b;
    match rcp.on_frame_received(&enh_frame, rx_end_b) {
        RxOutcome::Received {
            iid,
            ack_sent: true,
            ack_was_enh: true,
            ..
        } => {
            assert_eq!(iid, Iid::Thread);
        }
        other => panic!("Enh-Ack race (false->true): unexpected RxOutcome {other:?}"),
    }
    let enh_ack = &rcp.hal().tx_log.last().unwrap().frame;
    let parsed_enh = parse_frame(enh_ack).expect("parse Enh-Ack");
    assert!(
        !parsed_enh.prefix.fcf.frame_pending,
        "Enh-Ack MUST have frame_pending == false after MacSrcMatchEnabled toggled true before EOF for unmatched child"
    );

    // Case C: IEEE 802.15.4-2015 secured Enh-Ack race (unmatched ext child, true -> false).
    // Currently MacSrcMatchEnabled = true -> BCMATCH plans FP=0 for unmatched child.
    let enh_frame_c =
        build_secured_2015_ext_frame(true, 0x43, coord_ext, unmatched_ext, 1, 56, b"enh-race-c");
    let rx_start_c = rx_end_b + 10_000;
    let rx_end_c = rx_start_c + 192 + (enh_frame_c.len() as u64) * 32;
    rcp.hal_mut().now_us = rx_start_c;
    let plan_c = rcp
        .on_header_prefix(&enh_frame_c[..19], rx_start_c, Some(enh_frame_c.len()))
        .expect("BCMATCH must plan Enh-Ack");
    assert!(!plan_c.frame_pending);

    // Host disables MacSrcMatchEnabled = false BEFORE EOF (per OT spec, 2015 FP must become 1!).
    rcp.handle_spinel_frame(&spinel_cmd(
        Iid::Thread,
        13,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::MacSrcMatchEnabled),
        &[0],
    ))
    .unwrap();

    rcp.hal_mut().now_us = rx_end_c;
    match rcp.on_frame_received(&enh_frame_c, rx_end_c) {
        RxOutcome::Received {
            iid,
            ack_sent: true,
            ack_was_enh: true,
            ..
        } => {
            assert_eq!(iid, Iid::Thread);
        }
        other => panic!("Enh-Ack race (true->false): unexpected RxOutcome {other:?}"),
    }
    let enh_ack_c = &rcp.hal().tx_log.last().unwrap().frame;
    let parsed_enh_c = parse_frame(enh_ack_c).expect("parse Enh-Ack");
    assert!(
        parsed_enh_c.prefix.fcf.frame_pending,
        "Enh-Ack MUST have frame_pending == true after MacSrcMatchEnabled toggled false before EOF"
    );
}

#[test]
fn thread_link_metrics_enh_ack_probing_emits_vendor_ie_on_air() {
    use multipan_rcp::link_metrics::{
        scale_link_margin, scale_rssi, SPINEL_PROP_RCP_ENH_ACK_PROBING,
        SPINEL_THREAD_LINK_METRIC_LINK_MARGIN, SPINEL_THREAD_LINK_METRIC_LQI,
        SPINEL_THREAD_LINK_METRIC_RSSI, THREAD_IE_SUBTYPE_LINK_METRICS, THREAD_VENDOR_OUI,
    };

    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

    let coord_ext: u64 = 0xDEAD_BEEF_CAFE_2015;
    let peer_ext: u64 = 0x1122_3344_5566_7788;
    let peer_short: u16 = 0x4455;
    let key_id: u8 = 1;
    let key: [u8; 16] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];

    for (tid, prop, payload) in [
        (1u8, SpinelProp::PhyEnabled, vec![1u8]),
        (2, SpinelProp::PhyChan, vec![15u8]),
        (3, SpinelProp::Mac154PanId, 0x1234u16.to_le_bytes().to_vec()),
        (4, SpinelProp::Mac154Saddr, 0x0001u16.to_le_bytes().to_vec()),
        (5, SpinelProp::Mac154Laddr, coord_ext.to_be_bytes().to_vec()),
        (
            6,
            SpinelProp::RcpMacKey,
            make_rcp_mac_key_payload(key_id, None, &key, None),
        ),
        (
            7,
            SpinelProp::RcpMacFrameCounter,
            100u32.to_le_bytes().to_vec(),
        ),
        (8, SpinelProp::MacSrcMatchEnabled, vec![1u8]),
        (9, SpinelProp::MacRawStreamEnabled, vec![1u8]),
    ] {
        rcp.handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            tid,
            SpinelCmd::PropValueSet,
            Some(prop),
            &payload,
        ))
        .expect("Thread setup command");
    }

    let make_probing_payload = |short: u16, ext: u64, flags: u8| -> [u8; 11] {
        let mut p = [0u8; 11];
        p[0..2].copy_from_slice(&short.to_le_bytes());
        p[2..10].copy_from_slice(&ext.to_be_bytes());
        p[10] = flags;
        p
    };

    // 1. Enable Link Metrics Enh-Ack probing for LQI | LINK_MARGIN | RSSI.
    let flags = SPINEL_THREAD_LINK_METRIC_LQI
        | SPINEL_THREAD_LINK_METRIC_LINK_MARGIN
        | SPINEL_THREAD_LINK_METRIC_RSSI;
    let set_resp = rcp
        .handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            10,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Unknown(SPINEL_PROP_RCP_ENH_ACK_PROBING)),
            &make_probing_payload(peer_short, peer_ext, flags),
        ))
        .expect("enable enh-ack probing")
        .expect("status reply");
    let decoded = decode_spinel_frame(set_resp.as_bytes()).expect("decode set_resp");
    assert_eq!(decoded.payload, &[SPINEL_STATUS_OK]);

    // Helper to verify CCM* authentication on emitted Enh-Ack and return its Header IE bytes.
    let verify_ack_and_header_ies = |ack: &[u8]| -> (bool, Vec<u8>) {
        let parsed = parse_frame(ack).expect("parse Enh-Ack");
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
        assert!(parsed.prefix.fcf.security_enabled);
        let aux = parsed.aux_security.expect("Enh-Ack AuxSecurityHeader");
        let fc = aux.frame_counter.expect("Enh-Ack frame counter");
        let nonce = build_nonce(coord_ext, fc, aux.sec_level);
        let mut payload = parsed.payload.to_vec();
        ccm_star_decrypt(
            &key,
            &nonce,
            &ack[..parsed.mhr_len],
            &mut payload,
            parsed.mic,
            aux.sec_level,
        )
        .expect("Enh-Ack CCM* authentication must pass with Vendor Header IE in AAD");
        // Aux security header with KeyIndex + 4-byte FC is always 6 bytes (1 ctrl + 4 fc + 1 key_id).
        let aux_end = parsed.prefix.header_len + 6;
        (
            parsed.prefix.fcf.ie_present,
            ack[aux_end..parsed.mhr_len].to_vec(),
        )
    };

    // 2. Receive secured Thread 2015 frame #1 (with BCMATCH prefix first, then EOF with real RSSI/LQI).
    let f1 = build_secured_2015_ext_frame(true, 0x31, coord_ext, peer_ext, key_id, 10, b"probe-1");
    let rx_start_1 = 200_000u64;
    let rx_end_1 = rx_start_1 + 192 + (f1.len() as u64) * 32;
    rcp.hal_mut().now_us = rx_start_1;
    let _ = rcp.on_header_prefix(&f1[..19], rx_start_1, Some(f1.len()));

    let rssi_1: i8 = -62;
    let lqi_1: u8 = 212;
    let noise_floor = rcp.hal().ambient_rssi_dbm();
    rcp.hal_mut().now_us = rx_end_1;
    match rcp.on_frame_received_with_rssi(&f1, rx_end_1, rssi_1, lqi_1) {
        RxOutcome::Received {
            iid,
            ack_sent: true,
            ack_was_enh: true,
            ..
        } => assert_eq!(iid, Iid::Thread),
        other => panic!("probe-1: unexpected RxOutcome {other:?}"),
    }

    let ack1 = rcp.hal().tx_log.last().unwrap().frame.clone();
    let (ie_present_1, header_ies_1) = verify_ack_and_header_ies(&ack1);
    assert!(
        ie_present_1,
        "Enh-Ack for probed peer MUST have fcf.ie_present == true"
    );
    let expected_ie_1: [u8; 9] = [
        0x07,
        0x00, // Header IE descriptor: len=7, element_id=0x00 (Vendor Specific), type=0
        THREAD_VENDOR_OUI[0],
        THREAD_VENDOR_OUI[1],
        THREAD_VENDOR_OUI[2],
        THREAD_IE_SUBTYPE_LINK_METRICS,
        lqi_1,
        scale_link_margin(rssi_1, noise_floor),
        scale_rssi(rssi_1),
    ];
    assert_eq!(
        header_ies_1.as_slice(),
        &expected_ie_1,
        "Enh-Ack must carry exact 9-byte Thread Link Metrics Vendor Header IE with real packet metrics"
    );

    // 3. Second frame with different RSSI/LQI proves metrics are measured per-packet at EOF.
    let f2 = build_secured_2015_ext_frame(true, 0x32, coord_ext, peer_ext, key_id, 11, b"probe-2");
    let rx_start_2 = rx_end_1 + 10_000;
    let rx_end_2 = rx_start_2 + 192 + (f2.len() as u64) * 32;
    rcp.hal_mut().now_us = rx_start_2;
    let _ = rcp.on_header_prefix(&f2[..19], rx_start_2, Some(f2.len()));

    let rssi_2: i8 = -78;
    let lqi_2: u8 = 165;
    rcp.hal_mut().now_us = rx_end_2;
    match rcp.on_frame_received_with_rssi(&f2, rx_end_2, rssi_2, lqi_2) {
        RxOutcome::Received {
            iid,
            ack_sent: true,
            ack_was_enh: true,
            ..
        } => assert_eq!(iid, Iid::Thread),
        other => panic!("probe-2: unexpected RxOutcome {other:?}"),
    }

    let ack2 = rcp.hal().tx_log.last().unwrap().frame.clone();
    let (ie_present_2, header_ies_2) = verify_ack_and_header_ies(&ack2);
    assert!(ie_present_2);
    let expected_ie_2: [u8; 9] = [
        0x07,
        0x00,
        THREAD_VENDOR_OUI[0],
        THREAD_VENDOR_OUI[1],
        THREAD_VENDOR_OUI[2],
        THREAD_IE_SUBTYPE_LINK_METRICS,
        lqi_2,
        scale_link_margin(rssi_2, noise_floor),
        scale_rssi(rssi_2),
    ];
    assert_eq!(header_ies_2.as_slice(), &expected_ie_2);

    // 4. Clear probing (flags = 0) -> subsequent Enh-Ack omits the Vendor Header IE.
    let clr_resp = rcp
        .handle_spinel_frame(&spinel_cmd(
            Iid::Thread,
            11,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Unknown(SPINEL_PROP_RCP_ENH_ACK_PROBING)),
            &make_probing_payload(peer_short, peer_ext, 0),
        ))
        .expect("clear enh-ack probing")
        .expect("status reply");
    let decoded_clr = decode_spinel_frame(clr_resp.as_bytes()).expect("decode clr_resp");
    assert_eq!(decoded_clr.payload, &[SPINEL_STATUS_OK]);

    let f3 = build_secured_2015_ext_frame(true, 0x33, coord_ext, peer_ext, key_id, 12, b"probe-3");
    let rx_start_3 = rx_end_2 + 10_000;
    let rx_end_3 = rx_start_3 + 192 + (f3.len() as u64) * 32;
    rcp.hal_mut().now_us = rx_start_3;
    let _ = rcp.on_header_prefix(&f3[..19], rx_start_3, Some(f3.len()));

    rcp.hal_mut().now_us = rx_end_3;
    match rcp.on_frame_received_with_rssi(&f3, rx_end_3, -55, 240) {
        RxOutcome::Received {
            iid,
            ack_sent: true,
            ack_was_enh: true,
            ..
        } => assert_eq!(iid, Iid::Thread),
        other => panic!("probe-3: unexpected RxOutcome {other:?}"),
    }

    let ack3 = rcp.hal().tx_log.last().unwrap().frame.clone();
    let (ie_present_3, header_ies_3) = verify_ack_and_header_ies(&ack3);
    assert!(
        !ie_present_3,
        "Enh-Ack after clearing probing MUST omit Vendor Header IE"
    );
    assert!(header_ies_3.is_empty());
}
