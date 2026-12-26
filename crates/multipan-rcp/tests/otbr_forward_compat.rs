// SPDX-License-Identifier: MIT OR Apache-2.0
//! OTBR Forward-Compatibility & Upgrade-Storm Regression Test Suite.
//!
//! Simulates unattended HA OTBR upgrades across OpenThread versions (3.5 -> 3.6 -> 4.x):
//! 1. Full `RadioSpinel::Init()` handshake + unknown/future Spinel property resilience.
//! 2. `SubMac::HandleTransmitDone` assert-safety matrix across all Thread TX failure paths.
//! 3. Unattended OTBR upgrade/restart storm (5 back-to-back Thread resets) while Zigbee IID 1
//!    stays live with 0 dropped TX/RX frames and intact PAN/SrcMatch/PHY state.

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_eui64_be, decode_spinel_frame, decode_uint21, encode_eui64_be, encode_spinel_frame,
    encode_stream_raw_tx, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp, StreamRawTxMeta,
};
use multipan_rcp::rcp::SPINEL_STATUS_PROP_NOT_FOUND;
use multipan_rcp::{
    HalError, MatchAddr, MultipanRcp, RadioHal, RxOutcome, TxPollOutcome, A_TURNAROUND_TIME_US,
    DEFAULT_ACK_TIMEOUT_US, DEFAULT_QUEUE_CAP, MAX_SPINEL_PACKET_LEN, RCP_MIN_HOST_API_VERSION,
    RCP_RADIO_CAPS, SPINEL_CAP_802_15_4_2450MHZ_OQPSK, SPINEL_CAP_CONFIG_RADIO, SPINEL_CAP_MAC_RAW,
    SPINEL_CAP_RCP_API_VERSION, SPINEL_CAP_RCP_MIN_HOST_API_VERSION, SPINEL_RCP_API_VERSION,
    SPINEL_RESET_STACK, SPINEL_STATUS_CCA_FAILURE, SPINEL_STATUS_DROPPED, SPINEL_STATUS_FAILURE,
    SPINEL_STATUS_INVALID_ARGUMENT, SPINEL_STATUS_INVALID_STATE, SPINEL_STATUS_NOMEM,
    SPINEL_STATUS_NO_ACK, SPINEL_STATUS_OK, SPINEL_STATUS_RESET_SOFTWARE,
    SPINEL_STATUS_UNIMPLEMENTED,
};

/// `SPINEL_STATUS_INTERNAL_ERROR` per OpenThread `src/lib/spinel/spinel.h` (value 7).
const SPINEL_STATUS_INTERNAL_ERROR: u8 = 7;

const THREAD_PAN_ID: u16 = 0xB18F;
const THREAD_SHORT_ADDR: u16 = 0x0400;
const THREAD_EXT_ADDR: u64 = 0xDEAD_BEEF_CAFE_0001;
const THREAD_HW_ADDR: u64 = 0x1020_3040_5060_7080;

const ZIGBEE_PAN_ID: u16 = 0x1A2B;
const ZIGBEE_SHORT_ADDR: u16 = 0x0000;
const ZIGBEE_EXT_ADDR: u64 = 0x0012_4B00_0001_0002;
const ZIGBEE_CHILD_SHORT_A: u16 = 0xABCD;
const ZIGBEE_CHILD_SHORT_B: u16 = 0xBEEF;
const ZIGBEE_CHILD_EXT: u64 = 0x0015_8D00_0102_0304;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedTx {
    channel: u8,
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

    fn advance_us(&mut self, delta_us: u64) {
        self.now_us = self.now_us.saturating_add(delta_us);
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
            channel: self.channel,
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
            return Err(HalError::TxDeadlineMissed);
        }
        self.tx_log.push(RecordedTx {
            channel: self.channel,
            tx_time_us: Some(tx_time_us),
            frame: frame.to_vec(),
        });
        Ok(())
    }
}

fn encode_cmd(
    iid: Iid,
    tid: u8,
    cmd: SpinelCmd,
    prop: Option<SpinelProp>,
    payload: &[u8],
) -> Vec<u8> {
    let frame = SpinelFrame {
        header: SpinelHeader::new(iid, tid),
        cmd,
        prop,
        payload,
    };
    let mut buf = [0u8; 256];
    let n = encode_spinel_frame(&frame, &mut buf).expect("encode_spinel_frame must succeed");
    buf[..n].to_vec()
}

fn send_expect_reply(
    rcp: &mut MultipanRcp<MockRadioHal>,
    iid: Iid,
    tid: u8,
    cmd: SpinelCmd,
    prop: Option<SpinelProp>,
    payload: &[u8],
) -> Vec<u8> {
    let raw = encode_cmd(iid, tid, cmd, prop, payload);
    rcp.handle_spinel_frame(&raw)
        .expect("handle_spinel_frame must not fail")
        .expect("expected immediate Spinel reply")
        .as_bytes()
        .to_vec()
}

fn build_short_data_frame(
    version: FrameVersion,
    ack_request: bool,
    seq: u8,
    pan_id: u16,
    dst: u16,
    src: u16,
    payload: &[u8],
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
        payload,
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut raw).expect("build_frame must succeed");
    raw[..n].to_vec()
}

fn encode_ot_tx_payload(psdu: &[u8], meta: StreamRawTxMeta) -> Vec<u8> {
    let mut out = [0u8; 256];
    let n = encode_stream_raw_tx(psdu, &meta, &mut out).expect("encode_stream_raw_tx must succeed");
    out[..n].to_vec()
}

/// Decodes a packed list of Spinel uint21 capability IDs.
fn decode_uint21_list(mut bytes: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (val, consumed) = decode_uint21(bytes).expect("valid packed uint21 in CAPS");
        out.push(val);
        bytes = &bytes[consumed..];
    }
    out
}

/// Verifies that a Thread `StreamRaw` TX-done `LastStatus` reply is strictly within
/// OpenThread's `SubMac::HandleTransmitDone` assert-safe set:
/// `OK` (0 -> `OT_ERROR_NONE`), `DROPPED` (14 -> `OT_ERROR_ABORT`),
/// `NO_ACK` (17 -> `OT_ERROR_NO_ACK`), `CCA_FAILURE` (18 -> `OT_ERROR_CHANNEL_ACCESS_FAILURE`)
/// and NEVER `FAILURE` (1), `UNIMPLEMENTED` (2), `INVALID_ARGUMENT` (3),
/// `INVALID_STATE` (4), `INTERNAL_ERROR` (7), `NOMEM` (11), or `PROP_NOT_FOUND` (13).
fn assert_submac_tx_done_safe(scenario: &str, reply_bytes: &[u8], expected_tid: u8) -> u8 {
    let dec = decode_spinel_frame(reply_bytes)
        .unwrap_or_else(|e| panic!("{scenario}: failed to decode Spinel TX-done reply: {e:?}"));
    assert_eq!(dec.header.iid, Iid::Thread, "{scenario}: wrong IID");
    assert_eq!(dec.header.tid, expected_tid, "{scenario}: wrong TID");
    assert_eq!(
        dec.cmd,
        SpinelCmd::PropValueIs,
        "{scenario}: expected PropValueIs"
    );
    assert_eq!(
        dec.prop,
        Some(SpinelProp::LastStatus),
        "{scenario}: expected LastStatus"
    );
    assert!(
        dec.payload.len() >= 3,
        "{scenario}: OpenThread RadioSpinel::HandleTransmitDone requires >= 3-byte [status, fp, hdrUpdated] payload, got {:?}",
        dec.payload
    );
    let status = dec.payload[0];
    for forbidden in [
        SPINEL_STATUS_FAILURE,
        SPINEL_STATUS_UNIMPLEMENTED,
        SPINEL_STATUS_INVALID_ARGUMENT,
        SPINEL_STATUS_INVALID_STATE,
        SPINEL_STATUS_INTERNAL_ERROR,
        SPINEL_STATUS_NOMEM,
        SPINEL_STATUS_PROP_NOT_FOUND,
    ] {
        assert_ne!(
            status, forbidden,
            "{scenario}: status {status} triggers OT_ASSERT in SubMac::HandleTransmitDone"
        );
    }
    assert!(
        matches!(
            status,
            SPINEL_STATUS_OK
                | SPINEL_STATUS_DROPPED
                | SPINEL_STATUS_NO_ACK
                | SPINEL_STATUS_CCA_FAILURE
        ),
        "{scenario}: status {status} is outside OpenThread SubMac::HandleTransmitDone assert-safe set {{OK(0), DROPPED/ABORT(14), NO_ACK(17), CCA_FAILURE(18)}}"
    );
    status
}

/// Executes the full OpenThread `RadioSpinel::Init()` sequence on IID 0 (Thread).
fn run_radio_spinel_init_handshake(
    rcp: &mut MultipanRcp<MockRadioHal>,
    reset_cmd: SpinelCmd,
    reset_payload: &[u8],
) {
    // 1. CMD_RESET / SoftResetIid
    let reply = send_expect_reply(rcp, Iid::Thread, 1, reset_cmd, None, reset_payload);
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.header.iid, Iid::Thread);
    assert_eq!(dec.header.tid, 1);
    assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
    assert_eq!(dec.payload, &[SPINEL_STATUS_RESET_SOFTWARE]);

    // 2. PROP_PROTOCOL_VERSION
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        2,
        SpinelCmd::PropValueGet,
        Some(SpinelProp::ProtocolVersion),
        &[],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::ProtocolVersion));
    assert_eq!(dec.payload, &[4, 3]);

    // 3. PROP_NCP_VERSION
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        3,
        SpinelCmd::PropValueGet,
        Some(SpinelProp::NcpVersion),
        &[],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::NcpVersion));
    assert!(
        dec.payload.ends_with(&[0]),
        "NCP_VERSION must be NUL-terminated"
    );
    let ver_str = std::str::from_utf8(&dec.payload[..dec.payload.len() - 1])
        .expect("NCP_VERSION must be valid UTF-8");
    assert!(
        ver_str.contains("OPENTHREAD/") && ver_str.contains(';'),
        "NCP_VERSION must be semicolon-delimited for OTBR/aiospinel: {ver_str}"
    );

    // 4. PROP_CAPS
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        4,
        SpinelCmd::PropValueGet,
        Some(SpinelProp::Caps),
        &[],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::Caps));
    let caps = decode_uint21_list(dec.payload);
    for required_cap in [
        SPINEL_CAP_802_15_4_2450MHZ_OQPSK,
        SPINEL_CAP_CONFIG_RADIO,
        SPINEL_CAP_RCP_API_VERSION,
        SPINEL_CAP_RCP_MIN_HOST_API_VERSION,
        SPINEL_CAP_MAC_RAW,
    ] {
        assert!(
            caps.contains(&required_cap),
            "PROP_CAPS missing required capability {required_cap}; got {caps:?}"
        );
    }

    // 5. PROP_RADIO_CAPS
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        5,
        SpinelCmd::PropValueGet,
        Some(SpinelProp::RadioCaps),
        &[],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::RadioCaps));
    let (radio_caps, _) = decode_uint21(dec.payload).unwrap();
    assert_eq!(radio_caps, RCP_RADIO_CAPS);

    // 6. PROP_RCP_API_VERSION
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        6,
        SpinelCmd::PropValueGet,
        Some(SpinelProp::RcpApiVersion),
        &[],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::RcpApiVersion));
    let (api_ver, _) = decode_uint21(dec.payload).unwrap();
    assert_eq!(api_ver, SPINEL_RCP_API_VERSION);

    // 7. PROP_RCP_MIN_HOST_API_VERSION
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        7,
        SpinelCmd::PropValueGet,
        Some(SpinelProp::RcpMinHostApiVersion),
        &[],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::RcpMinHostApiVersion));
    let (min_host_ver, _) = decode_uint21(dec.payload).unwrap();
    assert_eq!(min_host_ver, u32::from(RCP_MIN_HOST_API_VERSION));
    assert!(min_host_ver <= api_ver);

    // 8. PROP_HWADDR
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        8,
        SpinelCmd::PropValueGet,
        Some(SpinelProp::HwAddr),
        &[],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::HwAddr));
    assert_eq!(decode_eui64_be(dec.payload).unwrap(), THREAD_HW_ADDR);

    // 9. PROP_PHY_CHAN
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        9,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::PhyChan),
        &[15],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::PhyChan));
    assert_eq!(dec.payload, &[15]);

    // 10. PROP_PHY_TX_POWER
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        10,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::PhyTxPower),
        &[6i8 as u8],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::PhyTxPower));
    assert_eq!(dec.payload, &[6i8 as u8]);

    // 11. PROP_MAC_15_4_PANID
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        11,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154PanId),
        &THREAD_PAN_ID.to_le_bytes(),
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::Mac154PanId));
    assert_eq!(dec.payload, &THREAD_PAN_ID.to_le_bytes());

    // 12. PROP_MAC_15_4_SADDR
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        12,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154Saddr),
        &THREAD_SHORT_ADDR.to_le_bytes(),
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::Mac154Saddr));
    assert_eq!(dec.payload, &THREAD_SHORT_ADDR.to_le_bytes());

    // 13. PROP_MAC_15_4_LADDR
    let laddr_be = encode_eui64_be(THREAD_EXT_ADDR);
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        13,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154Laddr),
        &laddr_be,
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::Mac154Laddr));
    assert_eq!(dec.payload, &laddr_be);

    // 14. PROP_PHY_ENABLED(1)
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        14,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::PhyEnabled),
        &[1],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::PhyEnabled));
    assert_eq!(dec.payload, &[1]);

    // 15. PROP_MAC_RAW_STREAM_ENABLED(1)
    let reply = send_expect_reply(
        rcp,
        Iid::Thread,
        15,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::MacRawStreamEnabled),
        &[1],
    );
    let dec = decode_spinel_frame(&reply).unwrap();
    assert_eq!(dec.prop, Some(SpinelProp::MacRawStreamEnabled));
    assert_eq!(dec.payload, &[1]);
}

#[test]
fn radio_spinel_init_handshake_full_sequence() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(10_000));
    rcp.set_hw_addr(Iid::Thread, THREAD_HW_ADDR);
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

    run_radio_spinel_init_handshake(&mut rcp, SpinelCmd::Reset, &[SPINEL_RESET_STACK]);

    // Verify all configured radio/MAC state took effect cleanly.
    assert_eq!(rcp.channel(), 15);
    assert_eq!(rcp.hal().channel, 15);
    assert_eq!(rcp.hal().tx_power_dbm, 6);
    let th = rcp.pan_config(Iid::Thread).unwrap();
    assert_eq!(th.pan_id, THREAD_PAN_ID);
    assert_eq!(th.short_addr, THREAD_SHORT_ADDR);
    assert_eq!(th.ext_addr, THREAD_EXT_ADDR);
    assert!(th.phy_enabled);
    assert!(th.raw_stream_enabled);
    assert!(th.enabled);

    // Post-init smoke check: Thread can immediately transmit a StreamRaw frame and get OK.
    let psdu = build_short_data_frame(
        FrameVersion::Ieee2015,
        false,
        0x42,
        THREAD_PAN_ID,
        0x2222,
        THREAD_SHORT_ADDR,
        b"post-init-thread-tx",
    );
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
    let raw_cmd = encode_cmd(
        Iid::Thread,
        1,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &encode_ot_tx_payload(&psdu, meta),
    );
    assert!(
        rcp.handle_spinel_frame(&raw_cmd).unwrap().is_none(),
        "valid OT metadata StreamRaw TX must enqueue asynchronously"
    );

    let mut out = [0u8; MAX_SPINEL_PACKET_LEN];
    let (outcome, written) = rcp.poll_tx_with_spinel(&mut out);
    assert_eq!(
        outcome,
        TxPollOutcome::Transmitted {
            iid: Iid::Thread,
            tid: 1,
        }
    );
    let status = assert_submac_tx_done_safe(
        "post-init Thread TX",
        &out[..written.expect("expected TX-done Spinel frame")],
        1,
    );
    assert_eq!(status, SPINEL_STATUS_OK);
}

#[test]
fn unknown_future_spinel_properties_return_prop_not_found_without_corrupting_state() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(20_000));
    rcp.set_hw_addr(Iid::Thread, THREAD_HW_ADDR);
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);
    run_radio_spinel_init_handshake(&mut rcp, SpinelCmd::Reset, &[SPINEL_RESET_STACK]);

    // Also add a source-match entry to verify state integrity after unknown-property probes.
    let ins_reply = send_expect_reply(
        &mut rcp,
        Iid::Thread,
        1,
        SpinelCmd::PropValueInsert,
        Some(SpinelProp::MacSrcMatchShortEntries),
        &0x1111u16.to_le_bytes(),
    );
    assert_eq!(
        decode_spinel_frame(&ins_reply).unwrap().payload,
        &[SPINEL_STATUS_OK]
    );

    // 12 unknown/future Spinel property IDs spanning OpenThread 3.6 -> 4.x & vendor ranges.
    // (Note: 0x0804/0x0805 are the implemented RcpCslAccuracy/RcpCslUncertainty properties.)
    let future_props: [u32; 12] = [
        0x000F, 0x004F, 0x007F, 0x0806, 0x0808, 0x0809, 0x0900, 0x1000, 0x12FF, 0x1500, 0x2000,
        0x3F99,
    ];

    let mut tid_counter = 1u8;
    for prop_id in future_props {
        for (cmd, payload) in [
            (SpinelCmd::PropValueGet, &[][..]),
            (SpinelCmd::PropValueSet, &[0x01, 0x02, 0x03, 0x04][..]),
            (SpinelCmd::PropValueInsert, &[0xAA, 0xBB][..]),
            (SpinelCmd::PropValueRemove, &[0xAA, 0xBB][..]),
        ] {
            let tid = tid_counter;
            tid_counter = if tid_counter >= 15 {
                1
            } else {
                tid_counter + 1
            };

            let reply = send_expect_reply(
                &mut rcp,
                Iid::Thread,
                tid,
                cmd,
                Some(SpinelProp::Unknown(prop_id)),
                payload,
            );
            let dec = decode_spinel_frame(&reply).unwrap();
            assert_eq!(dec.header.iid, Iid::Thread);
            assert_eq!(dec.header.tid, tid);
            assert_eq!(dec.cmd, SpinelCmd::PropValueIs);
            assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
            assert_eq!(
                dec.payload,
                &[SPINEL_STATUS_PROP_NOT_FOUND],
                "unknown property 0x{prop_id:04X} via {cmd:?} must return SPINEL_STATUS_PROP_NOT_FOUND ({SPINEL_STATUS_PROP_NOT_FOUND}), got {:?}",
                dec.payload
            );
        }
    }

    // Assert zero state corruption after all 48 unknown-property probes.
    assert_eq!(rcp.channel(), 15);
    assert_eq!(rcp.hal().tx_power_dbm, 6);
    let th = rcp.pan_config(Iid::Thread).unwrap();
    assert_eq!(th.pan_id, THREAD_PAN_ID);
    assert_eq!(th.short_addr, THREAD_SHORT_ADDR);
    assert_eq!(th.ext_addr, THREAD_EXT_ADDR);
    assert!(th.phy_enabled);
    assert!(th.raw_stream_enabled);
    assert!(rcp
        .src_match()
        .contains(Iid::Thread, THREAD_PAN_ID, MatchAddr::Short(0x1111)));
}

#[test]
fn submac_handle_transmit_done_assert_safety_matrix() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(50_000));
    rcp.set_hw_addr(Iid::Thread, THREAD_HW_ADDR);
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);
    rcp.set_rcp_ack_wait(true);
    run_radio_spinel_init_handshake(&mut rcp, SpinelCmd::Reset, &[SPINEL_RESET_STACK]);

    let base_meta = StreamRawTxMeta {
        channel: 15,
        max_csma_backoffs: 1,
        max_frame_retries: 0,
        csma_ca_enabled: true,
        is_header_updated: true,
        is_a_retransmit: false,
        is_security_processed: true,
        tx_delay_us: 0,
        tx_delay_base_time_us: 0,
    };
    let no_ack_psdu = build_short_data_frame(
        FrameVersion::Ieee2015,
        false,
        0x10,
        THREAD_PAN_ID,
        0x2222,
        THREAD_SHORT_ADDR,
        b"thread-tx-matrix",
    );
    let ack_req_psdu = build_short_data_frame(
        FrameVersion::Ieee2015,
        true,
        0x11,
        THREAD_PAN_ID,
        0x2222,
        THREAD_SHORT_ADDR,
        b"thread-tx-ack-req",
    );

    // -------------------------------------------------------------------------
    // Scenario 1: Queue full
    // -------------------------------------------------------------------------
    for i in 0..DEFAULT_QUEUE_CAP {
        let tid = ((i % 15) + 1) as u8;
        let cmd = encode_cmd(
            Iid::Thread,
            tid,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &encode_ot_tx_payload(&no_ack_psdu, base_meta),
        );
        assert!(
            rcp.handle_spinel_frame(&cmd).unwrap().is_none(),
            "queue slot {i} should enqueue"
        );
    }
    let overflow_tid = 2u8;
    let overflow_reply = send_expect_reply(
        &mut rcp,
        Iid::Thread,
        overflow_tid,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &encode_ot_tx_payload(&no_ack_psdu, base_meta),
    );
    let status = assert_submac_tx_done_safe("queue full", &overflow_reply, overflow_tid);
    assert_eq!(status, SPINEL_STATUS_CCA_FAILURE);

    // Drain the queued frames cleanly before next scenario.
    let mut out = [0u8; MAX_SPINEL_PACKET_LEN];
    for _ in 0..DEFAULT_QUEUE_CAP {
        rcp.hal_mut().advance_us(10_000);
        let (_, written) = rcp.poll_tx_with_spinel(&mut out);
        assert!(written.is_some());
    }

    // -------------------------------------------------------------------------
    // Scenario 2: CCA failure (retries exhausted)
    // -------------------------------------------------------------------------
    rcp.hal_mut().cca_is_clear = false;
    let cca_tid = 3u8;
    let cca_cmd = encode_cmd(
        Iid::Thread,
        cca_tid,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &encode_ot_tx_payload(&no_ack_psdu, base_meta),
    );
    assert!(rcp.handle_spinel_frame(&cca_cmd).unwrap().is_none());
    let mut cca_reply = None;
    for _ in 0..10 {
        rcp.hal_mut().advance_us(20_000);
        let (_, written) = rcp.poll_tx_with_spinel(&mut out);
        if let Some(n) = written {
            cca_reply = Some(out[..n].to_vec());
            break;
        }
    }
    let status = assert_submac_tx_done_safe(
        "CCA failure",
        &cca_reply.expect("expected CCA failure LastStatus"),
        cca_tid,
    );
    assert_eq!(status, SPINEL_STATUS_CCA_FAILURE);
    rcp.hal_mut().cca_is_clear = true;

    // -------------------------------------------------------------------------
    // Scenario 3: NoAck (AR=1, ACK timeout expires)
    // -------------------------------------------------------------------------
    let noack_tid = 4u8;
    let noack_cmd = encode_cmd(
        Iid::Thread,
        noack_tid,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &encode_ot_tx_payload(&ack_req_psdu, base_meta),
    );
    assert!(rcp.handle_spinel_frame(&noack_cmd).unwrap().is_none());
    rcp.hal_mut().advance_us(10_000);
    let (_, first_written) = rcp.poll_tx_with_spinel(&mut out);
    assert!(
        first_written.is_none(),
        "AR=1 frame with rcp_ack_wait must wait for ACK"
    );
    rcp.hal_mut().advance_us(DEFAULT_ACK_TIMEOUT_US + 5_000);
    let (_, noack_written) = rcp.poll_tx_with_spinel(&mut out);
    let status = assert_submac_tx_done_safe(
        "NoAck timeout",
        &out[..noack_written.expect("expected NoAck LastStatus")],
        noack_tid,
    );
    assert_eq!(status, SPINEL_STATUS_NO_ACK);

    // -------------------------------------------------------------------------
    // Scenario 4: TX abort / HAL errors (HardwareFault, TxDeadlineMissed, FrameTooLong)
    // -------------------------------------------------------------------------
    for (idx, hal_err) in [
        HalError::HardwareFault,
        HalError::TxDeadlineMissed,
        HalError::FrameTooLong,
    ]
    .into_iter()
    .enumerate()
    {
        let tid = 5u8 + idx as u8;
        rcp.hal_mut().force_tx_err = Some(hal_err);
        let cmd = encode_cmd(
            Iid::Thread,
            tid,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &encode_ot_tx_payload(&no_ack_psdu, base_meta),
        );
        assert!(rcp.handle_spinel_frame(&cmd).unwrap().is_none());
        rcp.hal_mut().advance_us(10_000);
        let (_, written) = rcp.poll_tx_with_spinel(&mut out);
        assert_submac_tx_done_safe(
            &format!("TX abort ({hal_err:?})"),
            &out[..written.expect("expected TX abort LastStatus")],
            tid,
        );
    }
    rcp.hal_mut().force_tx_err = None;

    // -------------------------------------------------------------------------
    // Scenario 5: Radio disabled (PROP_PHY_ENABLED = 0) – SLEEP_TO_TX still allows TX
    // -------------------------------------------------------------------------
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Thread,
        8,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::PhyEnabled),
        &[0],
    );
    let disabled_tid = 9u8;
    let disabled_cmd = encode_cmd(
        Iid::Thread,
        disabled_tid,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &encode_ot_tx_payload(&no_ack_psdu, base_meta),
    );
    assert!(
        rcp.handle_spinel_frame(&disabled_cmd).unwrap().is_none(),
        "RADIO_CAPS_SLEEP_TO_TX allows enqueueing TX when PROP_PHY_ENABLED = 0"
    );
    rcp.hal_mut().advance_us(10_000);
    let (_, written) = rcp.poll_tx_with_spinel(&mut out);
    let disabled_reply =
        out[..written.expect("expected LastStatus for radio-disabled TX")].to_vec();
    let status = assert_submac_tx_done_safe("radio disabled", &disabled_reply, disabled_tid);
    assert_eq!(status, SPINEL_STATUS_OK);

    // Re-enable Thread PHY for Scenario 6.
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Thread,
        10,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::PhyEnabled),
        &[1],
    );

    // -------------------------------------------------------------------------
    // Scenario 6: Off-channel rejection (sibling active + scheduled off-channel & invalid channel)
    // -------------------------------------------------------------------------
    {
        let zb = rcp.pan_config_mut(Iid::Zigbee).unwrap();
        zb.pan_id = ZIGBEE_PAN_ID;
        zb.short_addr = ZIGBEE_SHORT_ADDR;
        zb.enabled = true;
        zb.phy_enabled = true;
    }
    // 6a. Scheduled off-channel TX while sibling Zigbee is active -> rejected immediately.
    let off_sched_tid = 11u8;
    let off_sched_meta = StreamRawTxMeta {
        channel: 20,
        tx_delay_us: 10_000,
        tx_delay_base_time_us: rcp.hal().now_us() as u32,
        ..base_meta
    };
    let off_sched_reply = send_expect_reply(
        &mut rcp,
        Iid::Thread,
        off_sched_tid,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &encode_ot_tx_payload(&no_ack_psdu, off_sched_meta),
    );
    let status = assert_submac_tx_done_safe(
        "off-channel scheduled rejection",
        &off_sched_reply,
        off_sched_tid,
    );
    assert_eq!(status, SPINEL_STATUS_CCA_FAILURE);

    // 6b. Out-of-band invalid channel (27) rejection -> returns SPINEL_STATUS_DROPPED (OT_ERROR_ABORT, assert-safe).
    let invalid_ch_tid = 12u8;
    let invalid_ch_meta = StreamRawTxMeta {
        channel: 27,
        ..base_meta
    };
    let invalid_ch_reply = send_expect_reply(
        &mut rcp,
        Iid::Thread,
        invalid_ch_tid,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &encode_ot_tx_payload(&no_ack_psdu, invalid_ch_meta),
    );
    let status = assert_submac_tx_done_safe(
        "off-channel invalid channel (27) rejection",
        &invalid_ch_reply,
        invalid_ch_tid,
    );
    assert_eq!(status, SPINEL_STATUS_DROPPED);
}

#[test]
fn unattended_otbr_upgrade_restart_storm_preserves_live_zigbee() {
    let mut rcp = MultipanRcp::new(MockRadioHal::new(100_000));
    rcp.set_hw_addr(Iid::Thread, THREAD_HW_ADDR);
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);

    // 1. Bring IID 0 (Thread) online via full RadioSpinel::Init().
    run_radio_spinel_init_handshake(&mut rcp, SpinelCmd::Reset, &[SPINEL_RESET_STACK]);

    // 2. Bring IID 1 (Zigbee) online with PAN, short/ext addr, PHY, RawStream, and SrcMatch entries.
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        1,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154PanId),
        &ZIGBEE_PAN_ID.to_le_bytes(),
    );
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        2,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154Saddr),
        &ZIGBEE_SHORT_ADDR.to_le_bytes(),
    );
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        3,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154Laddr),
        &encode_eui64_be(ZIGBEE_EXT_ADDR),
    );
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        4,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::PhyEnabled),
        &[1],
    );
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        5,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::MacRawStreamEnabled),
        &[1],
    );
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        6,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::MacSrcMatchEnabled),
        &[1],
    );
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        7,
        SpinelCmd::PropValueInsert,
        Some(SpinelProp::MacSrcMatchShortEntries),
        &ZIGBEE_CHILD_SHORT_A.to_le_bytes(),
    );
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        8,
        SpinelCmd::PropValueInsert,
        Some(SpinelProp::MacSrcMatchShortEntries),
        &ZIGBEE_CHILD_SHORT_B.to_le_bytes(),
    );
    let _ = send_expect_reply(
        &mut rcp,
        Iid::Zigbee,
        9,
        SpinelCmd::PropValueInsert,
        Some(SpinelProp::MacSrcMatchExtEntries),
        &encode_eui64_be(ZIGBEE_CHILD_EXT),
    );

    let reset_cycles: [(SpinelCmd, &[u8]); 5] = [
        (SpinelCmd::Reset, &[SPINEL_RESET_STACK]),
        (SpinelCmd::Reset, &[]),
        (SpinelCmd::SoftResetIid, &[Iid::Thread as u8]),
        (SpinelCmd::Reset, &[SPINEL_RESET_STACK]),
        (SpinelCmd::SoftResetIid, &[]),
    ];

    let mut zigbee_tx_submitted = 0usize;
    let mut zigbee_tx_completed = 0usize;
    let mut zigbee_rx_injected = 0usize;
    let mut zigbee_rx_received = 0usize;
    let mut out = [0u8; MAX_SPINEL_PACKET_LEN];

    for (cycle_idx, &(reset_cmd, reset_payload)) in reset_cycles.iter().enumerate() {
        let seq_base = (cycle_idx as u8) * 10;

        // Enqueue a Zigbee TX BEFORE the Thread reset so it stays queued across the reset!
        let zb_tx_before = build_short_data_frame(
            FrameVersion::Ieee2006,
            false,
            seq_base + 1,
            ZIGBEE_PAN_ID,
            ZIGBEE_CHILD_SHORT_A,
            ZIGBEE_SHORT_ADDR,
            b"zb-tx-across-otbr-reset",
        );
        let zb_meta = StreamRawTxMeta {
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
        let tid_before = ((cycle_idx * 2) % 15 + 1) as u8;
        let zb_cmd_before = encode_cmd(
            Iid::Zigbee,
            tid_before,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &encode_ot_tx_payload(&zb_tx_before, zb_meta),
        );
        assert!(
            rcp.handle_spinel_frame(&zb_cmd_before).unwrap().is_none(),
            "cycle {cycle_idx}: Zigbee OT-meta StreamRaw TX must enqueue asynchronously"
        );
        zigbee_tx_submitted += 1;

        // Also enqueue a pending Thread TX that SHOULD be purged by the Thread reset.
        let th_tx = build_short_data_frame(
            FrameVersion::Ieee2015,
            false,
            seq_base + 2,
            THREAD_PAN_ID,
            0x2222,
            THREAD_SHORT_ADDR,
            b"th-tx-purged-by-reset",
        );
        let th_meta = StreamRawTxMeta {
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
        let th_cmd = encode_cmd(
            Iid::Thread,
            14,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &encode_ot_tx_payload(&th_tx, th_meta),
        );
        assert!(rcp.handle_spinel_frame(&th_cmd).unwrap().is_none());

        // Trigger the OTBR container upgrade/restart reset + full Thread re-init!
        run_radio_spinel_init_handshake(&mut rcp, reset_cmd, reset_payload);

        // Immediately verify Zigbee IID 1 configuration & SrcMatch survived 100% intact.
        assert_eq!(rcp.channel(), 15, "cycle {cycle_idx}: home channel drifted");
        let zb = rcp.pan_config(Iid::Zigbee).unwrap();
        assert_eq!(
            zb.pan_id, ZIGBEE_PAN_ID,
            "cycle {cycle_idx}: Zigbee PAN lost"
        );
        assert_eq!(
            zb.short_addr, ZIGBEE_SHORT_ADDR,
            "cycle {cycle_idx}: Zigbee short addr lost"
        );
        assert_eq!(
            zb.ext_addr, ZIGBEE_EXT_ADDR,
            "cycle {cycle_idx}: Zigbee ext addr lost"
        );
        assert!(zb.phy_enabled, "cycle {cycle_idx}: Zigbee PhyEnabled lost");
        assert!(
            zb.raw_stream_enabled,
            "cycle {cycle_idx}: Zigbee RawStreamEnabled lost"
        );
        assert!(
            zb.src_match_enabled,
            "cycle {cycle_idx}: Zigbee SrcMatchEnabled lost"
        );
        assert_eq!(
            rcp.src_match().count_iid(Iid::Zigbee),
            3,
            "cycle {cycle_idx}: Zigbee SrcMatch entries lost"
        );
        assert!(rcp.src_match().contains(
            Iid::Zigbee,
            ZIGBEE_PAN_ID,
            MatchAddr::Short(ZIGBEE_CHILD_SHORT_A)
        ));
        assert!(rcp.src_match().contains(
            Iid::Zigbee,
            ZIGBEE_PAN_ID,
            MatchAddr::Short(ZIGBEE_CHILD_SHORT_B)
        ));
        assert!(rcp.src_match().contains(
            Iid::Zigbee,
            ZIGBEE_PAN_ID,
            MatchAddr::Ext(ZIGBEE_CHILD_EXT)
        ));
        assert_eq!(
            rcp.arbiter().pending_count(Iid::Thread),
            0,
            "cycle {cycle_idx}: Thread queue must be purged on Thread reset"
        );
        assert_eq!(
            rcp.arbiter().pending_count(Iid::Zigbee),
            1,
            "cycle {cycle_idx}: Zigbee queued TX must survive Thread reset"
        );

        // Drain the Zigbee TX that survived across the Thread reset.
        rcp.hal_mut().advance_us(10_000);
        let (poll_outcome, written) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            poll_outcome,
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: tid_before,
            },
            "cycle {cycle_idx}: pre-reset Zigbee TX must transmit cleanly"
        );
        let zb_done_dec =
            decode_spinel_frame(&out[..written.expect("expected Zigbee TX-done LastStatus")])
                .unwrap();
        assert_eq!(zb_done_dec.header.iid, Iid::Zigbee);
        assert_eq!(zb_done_dec.header.tid, tid_before);
        assert_eq!(zb_done_dec.payload[0], SPINEL_STATUS_OK);
        zigbee_tx_completed += 1;

        // Inject a Zigbee RX frame (AR=1 from source-matched child) right after the reset
        // and verify BCMATCH + 192 us Imm-Ack with Frame Pending = 1.
        let zb_rx = build_short_data_frame(
            FrameVersion::Ieee2006,
            true,
            seq_base + 5,
            ZIGBEE_PAN_ID,
            ZIGBEE_SHORT_ADDR,
            ZIGBEE_CHILD_SHORT_A,
            b"zb-rx-poll-during-storm",
        );
        rcp.hal_mut().advance_us(10_000);
        let rx_start = rcp.hal().now_us();
        let rx_end = rx_start + 192 + (zb_rx.len() as u64) * 32;
        let plan = rcp
            .on_header_prefix(&zb_rx[..9], rx_start, Some(zb_rx.len()))
            .expect("cycle Zigbee BCMATCH must succeed");
        assert_eq!(plan.iid, Iid::Zigbee);
        assert!(
            plan.frame_pending,
            "cycle {cycle_idx}: FPB must be 1 for matched child"
        );
        rcp.hal_mut().now_us = rx_end;
        let tx_log_before = rcp.hal().tx_log.len();
        zigbee_rx_injected += 1;
        match rcp.on_frame_received(&zb_rx, rx_end) {
            RxOutcome::Received {
                iid,
                ack_sent,
                ack_was_enh,
                ack_tx_time_us,
                ..
            } => {
                assert_eq!(iid, Iid::Zigbee);
                assert!(ack_sent);
                assert!(!ack_was_enh);
                assert_eq!(ack_tx_time_us, Some(rx_end + A_TURNAROUND_TIME_US));
                zigbee_rx_received += 1;
            }
            other => panic!("cycle {cycle_idx}: unexpected Zigbee RX outcome: {other:?}"),
        }
        assert_eq!(rcp.hal().tx_log.len(), tx_log_before + 1);
        let ack_parsed = parse_frame(&rcp.hal().tx_log.last().unwrap().frame).unwrap();
        assert_eq!(ack_parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert!(ack_parsed.prefix.fcf.frame_pending);

        // Also send and drain a post-reset Zigbee TX.
        let zb_tx_after = build_short_data_frame(
            FrameVersion::Ieee2006,
            false,
            seq_base + 6,
            ZIGBEE_PAN_ID,
            ZIGBEE_CHILD_SHORT_B,
            ZIGBEE_SHORT_ADDR,
            b"zb-tx-post-otbr-reset",
        );
        let tid_after = ((cycle_idx * 2 + 1) % 15 + 1) as u8;
        let zb_cmd_after = encode_cmd(
            Iid::Zigbee,
            tid_after,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &encode_ot_tx_payload(&zb_tx_after, zb_meta),
        );
        assert!(
            rcp.handle_spinel_frame(&zb_cmd_after).unwrap().is_none(),
            "cycle {cycle_idx}: post-reset Zigbee TX must enqueue"
        );
        zigbee_tx_submitted += 1;
        rcp.hal_mut().advance_us(10_000);
        let (poll_outcome2, written2) = rcp.poll_tx_with_spinel(&mut out);
        assert_eq!(
            poll_outcome2,
            TxPollOutcome::Transmitted {
                iid: Iid::Zigbee,
                tid: tid_after,
            }
        );
        let zb_done_dec2 =
            decode_spinel_frame(&out[..written2.expect("expected post-reset Zigbee TX-done")])
                .unwrap();
        assert_eq!(zb_done_dec2.header.iid, Iid::Zigbee);
        assert_eq!(zb_done_dec2.header.tid, tid_after);
        assert_eq!(zb_done_dec2.payload[0], SPINEL_STATUS_OK);
        zigbee_tx_completed += 1;
    }

    assert_eq!(zigbee_tx_submitted, 10);
    assert_eq!(
        zigbee_tx_completed, zigbee_tx_submitted,
        "0 Zigbee TX frames may be dropped"
    );
    assert_eq!(zigbee_rx_injected, 5);
    assert_eq!(
        zigbee_rx_received, zigbee_rx_injected,
        "0 Zigbee RX frames may be dropped"
    );
    assert_eq!(
        rcp.telemetry().soft_resets,
        6,
        "1 initial Thread init reset + 5 upgrade-storm resets = 6 soft resets"
    );
}
