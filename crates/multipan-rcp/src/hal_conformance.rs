// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reusable `#![no_std]` [`RadioHal`] contract conformance test suite.
//!
//! Hardware transceiver HAL crates (e.g., EFR32MG24 RAIL, ESP32-H2, nRF54L15) and mock HALs
//! can enable the `conformance` feature on `multipan-rcp` and invoke these assertions to verify
//! timing, channel/power bounds, deterministic turnaround, CCA semantics, lifecycle hooks, and
//! end-to-end [`MultipanRcp`] integration.

use ieee802154_core::frame::{
    build_frame, build_imm_ack, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
    FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};

use crate::hal::{CsmaParams, HalError, RadioHal, A_TURNAROUND_TIME_US};
use crate::rcp::{MultipanRcp, RxOutcome, TxPollOutcome, PHY_CHANNELS_24GHZ, SPINEL_STATUS_OK};

/// Verifies that [`RadioHal::now_us`] is monotonically non-decreasing across `samples` reads.
pub fn assert_monotonic_clock<H: RadioHal>(hal: &H, samples: usize) {
    assert!(samples >= 2, "monotonic clock test requires >= 2 samples");
    let mut prev = hal.now_us();
    for _ in 1..samples {
        let cur = hal.now_us();
        assert!(
            cur >= prev,
            "RadioHal::now_us went backwards: prev={prev}, cur={cur}"
        );
        prev = cur;
    }
}

/// Verifies that [`RadioHal::set_channel`] accepts every 2.4 GHz IEEE 802.15.4 channel
/// (`11..=26`) and [`RadioHal::set_tx_power`] accepts representative dBm bounds without panicking.
///
/// Restores channel `15` and TX power `0` dBm on completion.
pub fn assert_channel_and_tx_power_bounds<H: RadioHal>(hal: &mut H) {
    for &ch in &PHY_CHANNELS_24GHZ {
        hal.set_channel(ch);
    }
    hal.set_channel(15);

    for dbm in [-20i8, -10, -4, 0, 4, 8, 10] {
        hal.set_tx_power(dbm);
    }
    hal.set_tx_power(0);
}

/// Verifies [`RadioHal::transmit_at`] and [`RadioHal::transmit_immediate`] contract:
/// 1. Exact `A_TURNAROUND_TIME_US` (`192` us) future timestamp succeeds for a valid 5-byte Imm-Ack.
/// 2. Past timestamp (`now_us - 1` and `0` when `now_us > 0`) returns [`HalError::TxDeadlineMissed`].
/// 3. Oversized frame (`MAX_PSDU_LEN + 1 = 128` bytes) returns [`HalError::FrameTooLong`] on both
///    `transmit_at` and `transmit_immediate`.
pub fn assert_transmit_at_contract<H: RadioHal>(hal: &mut H) {
    let imm_ack = build_imm_ack(0x42, true);
    let now = hal.now_us();
    let exact_turnaround_ts = now.saturating_add(A_TURNAROUND_TIME_US);
    assert_eq!(
        hal.transmit_at(exact_turnaround_ts, &imm_ack),
        Ok(()),
        "transmit_at at now + A_TURNAROUND_TIME_US must succeed"
    );

    if now > 0 {
        let past_ts = now - 1;
        assert_eq!(
            hal.transmit_at(past_ts, &imm_ack),
            Err(HalError::TxDeadlineMissed),
            "transmit_at with timestamp in the past must return TxDeadlineMissed"
        );
        assert_eq!(
            hal.transmit_at(0, &imm_ack),
            Err(HalError::TxDeadlineMissed),
            "transmit_at(0) when now_us > 0 must return TxDeadlineMissed"
        );
    }

    let oversized = [0xAAu8; MAX_PSDU_LEN + 1];
    let future_ts = hal.now_us().saturating_add(A_TURNAROUND_TIME_US);
    assert_eq!(
        hal.transmit_at(future_ts, &oversized),
        Err(HalError::FrameTooLong),
        "transmit_at with >127B frame must return FrameTooLong"
    );
    assert_eq!(
        hal.transmit_immediate(&oversized),
        Err(HalError::FrameTooLong),
        "transmit_immediate with >127B frame must return FrameTooLong"
    );
}

/// Verifies [`RadioHal::transmit_with_cca`] respects `CsmaParams::cca_enabled`:
/// - When channel is busy and `cca_enabled == true`, returns [`HalError::ChannelBusy`].
/// - When channel is busy and `cca_enabled == false`, bypasses CCA and returns `Ok(())`.
/// - When channel is clear and `cca_enabled == true`, returns `Ok(())`.
///
/// Restores the channel to clear on completion.
pub fn assert_transmit_with_cca_contract<H: RadioHal>(
    hal: &mut H,
    mut set_channel_busy: impl FnMut(&mut H, bool),
) {
    let frame = [0x41u8, 0x88, 0x01, 0x34, 0x12, 0x00, 0x00, 0x01, 0x02];

    set_channel_busy(hal, true);
    let csma_on = CsmaParams {
        cca_enabled: true,
        ..CsmaParams::DEFAULT_802154
    };
    assert_eq!(
        hal.transmit_with_cca(None, &frame, csma_on),
        Err(HalError::ChannelBusy),
        "transmit_with_cca(cca_enabled=true) on busy channel must return ChannelBusy"
    );

    let csma_off = CsmaParams {
        cca_enabled: false,
        ..CsmaParams::DEFAULT_802154
    };
    assert_eq!(
        hal.transmit_with_cca(None, &frame, csma_off),
        Ok(()),
        "transmit_with_cca(cca_enabled=false) must bypass CCA even when channel is busy"
    );

    set_channel_busy(hal, false);
    assert_eq!(
        hal.transmit_with_cca(None, &frame, csma_on),
        Ok(()),
        "transmit_with_cca(cca_enabled=true) on clear channel must succeed"
    );
}

/// Verifies optional [`RadioHal`] ISR/DMA lifecycle hooks (`on_rx_frame_start`, `on_rx_frame_end`,
/// `poll_tx_complete`) execute cleanly without panicking.
pub fn assert_lifecycle_hooks<H: RadioHal>(hal: &mut H) {
    hal.on_rx_frame_start();
    hal.on_rx_frame_end();
    if let Some(res) = hal.poll_tx_complete() {
        assert!(
            res.is_ok(),
            "unexpected HAL error from poll_tx_complete during idle conformance check: {res:?}"
        );
    }
}

fn encode_cmd(
    iid: Iid,
    tid: u8,
    cmd: SpinelCmd,
    prop: Option<SpinelProp>,
    payload: &[u8],
    out: &mut [u8; 64],
) -> usize {
    let frame = SpinelFrame {
        header: SpinelHeader::new(iid, tid),
        cmd,
        prop,
        payload,
    };
    encode_spinel_frame(&frame, out).expect("Spinel frame fits in 64B buffer")
}

/// End-to-end [`MultipanRcp`] smoke runner exercising dual-PAN Spinel setup, sibling channel
/// protection, `BCMATCH` + 192 us Imm-Ack turnaround, and arbiter TX polling.
pub fn run_multipan_rcp_smoke<H: RadioHal>(hal: H) -> MultipanRcp<H> {
    let mut rcp = MultipanRcp::new(hal);
    let mut buf = [0u8; 64];

    // Configure Thread (IID 0) PAN 0xB18F on Ch 15.
    let n = encode_cmd(
        Iid::Thread,
        1,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154PanId),
        &0xB18Fu16.to_le_bytes(),
        &mut buf,
    );
    rcp.handle_spinel_frame(&buf[..n]).unwrap();
    let n = encode_cmd(
        Iid::Thread,
        2,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154Saddr),
        &0x0400u16.to_le_bytes(),
        &mut buf,
    );
    rcp.handle_spinel_frame(&buf[..n]).unwrap();

    // Sibling Zigbee attempting to retune away from active Thread Ch 15 must NOT switch
    // the radio, and replies with `PropValueIs(PhyChan, &[15])` so stock OTBR never dies.
    let n = encode_cmd(
        Iid::Zigbee,
        3,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::PhyChan),
        &[20],
        &mut buf,
    );
    let resp = rcp.handle_spinel_frame(&buf[..n]).unwrap().unwrap();
    let decoded = decode_spinel_frame(resp.as_bytes()).unwrap();
    assert_eq!(decoded.prop, Some(SpinelProp::PhyChan));
    assert_eq!(decoded.payload, &[15]);
    assert_eq!(rcp.channel(), 15);

    // Configure Zigbee (IID 1) PAN 0x1234 on shared Ch 15 with source-match enabled.
    let n = encode_cmd(
        Iid::Zigbee,
        4,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::PhyChan),
        &[15],
        &mut buf,
    );
    let resp = rcp.handle_spinel_frame(&buf[..n]).unwrap().unwrap();
    assert_eq!(decode_spinel_frame(resp.as_bytes()).unwrap().payload, &[15]);
    let n = encode_cmd(
        Iid::Zigbee,
        5,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154PanId),
        &0x1234u16.to_le_bytes(),
        &mut buf,
    );
    rcp.handle_spinel_frame(&buf[..n]).unwrap();
    let n = encode_cmd(
        Iid::Zigbee,
        6,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::Mac154Saddr),
        &0x0000u16.to_le_bytes(),
        &mut buf,
    );
    rcp.handle_spinel_frame(&buf[..n]).unwrap();
    let n = encode_cmd(
        Iid::Zigbee,
        7,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::MacSrcMatchEnabled),
        &[1],
        &mut buf,
    );
    rcp.handle_spinel_frame(&buf[..n]).unwrap();
    let n = encode_cmd(
        Iid::Zigbee,
        8,
        SpinelCmd::PropValueInsert,
        Some(SpinelProp::MacSrcMatchShortEntries),
        &0x2001u16.to_le_bytes(),
        &mut buf,
    );
    rcp.handle_spinel_frame(&buf[..n]).unwrap();

    // BCMATCH + EOF Imm-Ack turnaround on Zigbee.
    let mut raw = [0u8; 48];
    let frame_len = build_frame(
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
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0x2001),
            aux_security: None,
            header_ies: &[],
            payload: b"smoke",
        },
        &mut raw,
    )
    .unwrap();

    let rx_start_us = rcp.hal().now_us().saturating_add(1_000);
    let rx_end_us = rx_start_us
        .saturating_add(192)
        .saturating_add((frame_len as u64) * 32);
    rcp.hal_mut().on_rx_frame_start();
    let plan = rcp
        .on_header_prefix(&raw[..9], rx_start_us, Some(frame_len))
        .expect("BCMATCH must pre-build Zigbee Imm-Ack");
    assert!(plan.frame_pending);
    assert!(!plan.is_enh_ack);

    match rcp.on_frame_received(&raw[..frame_len], rx_end_us) {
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
            assert_eq!(ack_tx_time_us, Some(rx_end_us + A_TURNAROUND_TIME_US));
            assert_eq!(count, 1);
        }
        other => panic!("unexpected RxOutcome in smoke runner: {other:?}"),
    }
    rcp.hal_mut().on_rx_frame_end();

    // Mark ACK TX complete and verify Thread StreamRaw TX succeeds via poll_tx.
    rcp.arbiter_mut().mark_ack_tx_complete();
    let n = encode_cmd(
        Iid::Thread,
        9,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &raw[..frame_len],
        &mut buf,
    );
    let resp = rcp.handle_spinel_frame(&buf[..n]).unwrap().unwrap();
    assert_eq!(
        decode_spinel_frame(resp.as_bytes()).unwrap().payload,
        &[SPINEL_STATUS_OK]
    );
    assert_eq!(
        rcp.poll_tx(),
        TxPollOutcome::Transmitted {
            iid: Iid::Thread,
            tid: 9,
        }
    );
    assert_eq!(rcp.telemetry().rx_frames, 1);
    assert_eq!(rcp.telemetry().imm_acks_sent, 1);
    assert_eq!(rcp.telemetry().tx_frames, 1);

    rcp
}

/// Runs the complete [`RadioHal`] contract conformance suite followed by the end-to-end
/// [`MultipanRcp`] smoke runner.
pub fn run_hal_conformance_suite<H: RadioHal>(
    mut hal: H,
    set_channel_busy: impl FnMut(&mut H, bool),
) -> MultipanRcp<H> {
    assert_monotonic_clock(&hal, 16);
    assert_channel_and_tx_power_bounds(&mut hal);
    assert_transmit_at_contract(&mut hal);
    assert_transmit_with_cca_contract(&mut hal, set_channel_busy);
    assert_lifecycle_hooks(&mut hal);
    run_multipan_rcp_smoke(hal)
}
