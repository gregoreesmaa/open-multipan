// SPDX-License-Identifier: MIT OR Apache-2.0
//! Real-world smart-home chaos integration tests (`RW-02`, `RW-03`, `RW-06`, `RW-13`, `RW-17`,
//! `RW-38`) exercising the full Open-MultiPAN stack end-to-end:
//! `ZigbeeHost (IID 1)` + `SimThreadHost (IID 0)` <-> `DualCdcBridge` (HDLC-Lite)
//! <-> `MultipanRcp<SimRadioHal>` <-> `VirtualRfMedium` <-> simulated COTS devices.

use esp32s3_bridge::HostPort;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use multipan_rcp::MatchAddr;
use virtual_rf_sim::scenarios::{
    SimHarness, THREAD_COORD_EXT, THREAD_COORD_SHORT, THREAD_KEY, THREAD_KEY_INDEX, ZIGBEE_NWK_KEY,
    ZIGBEE_PAN_ID,
};
use virtual_rf_sim::{verify_ack_timing, NodeId, SimThreadNode, MAC_CMD_DATA_REQUEST};
use zigbee_host::aps_zcl::{
    build_zcl_move_to_level_with_on_off, parse_zcl_move_to_level_with_on_off, parse_zcl_on_off,
};
use zigbee_host::{
    decrypt_nwk_frame, parse_zigbee_beacon_payload, ApsDeliveryMode, ApsHeader, OnOffCmd,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
    MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_ASSOCIATION_RESPONSE,
};

const MAC_CMD_BEACON_REQUEST: u8 = 0x07;
const THREAD_ALT_PAN_ID: u16 = 0xABCD;
const FOREIGN_PAN_ID: u16 = 0xBEEF;

/// Helper: ticks `ZigbeeHost` at `now_us`, sends all emitted Spinel frames into the bridge,
/// and advances the simulation to `step_until_us`.
fn tick_zigbee_and_step(h: &mut SimHarness, tick_us: u64, step_until_us: u64) {
    let frames = h.zigbee_host.tick(tick_us);
    for f in &frames {
        h.send_host_spinel(HostPort::Zigbee, f);
    }
    h.step_to(step_until_us);
}

/// Helper: reconfigures the Thread stack (RCP IID 0 + `SimThreadHost` + all `SimThreadNode`s
/// and `SimSleepyDevice`s) to use `pan_id`.
fn reconfigure_thread_pan_id(h: &mut SimHarness, pan_id: u16) {
    let mut buf = [0u8; 32];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Thread, 7),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(SpinelProp::Mac154PanId),
            payload: &pan_id.to_le_bytes(),
        },
        &mut buf,
    )
    .expect("encode Thread Mac154PanId");
    h.send_host_spinel(HostPort::Thread, &buf[..n]);
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    h.thread_host.pan_id = pan_id;
    for node in &mut h.thread_nodes {
        node.pan_id = pan_id;
    }
    for sed in &mut h.sleepy_devices {
        sed.pan_id = pan_id;
    }
    assert_eq!(
        h.rcp.pan_config(Iid::Thread).unwrap().pan_id,
        pan_id,
        "RCP Thread PAN ID must update via Spinel IID 0"
    );
}

/// Helper: builds an IEEE 802.15.4-2006 short-addressed MAC Data Request (`0x04`) frame.
fn build_short_data_request(pan_id: u16, dst_short: u16, src_short: u16, seq: u8) -> Vec<u8> {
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
        dst_addr: Addr::Short(dst_short),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_DATA_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).expect("valid short MAC Data Request");
    psdu[..n].to_vec()
}

/// RW-02: Apple Home 10 Hz brightness slider drag (10%, 20%, ..., 100%) every 100 ms to a Zigbee
/// bulb whose first 5 APS ACKs are dropped/lost -> verifies `StormShaper` supersedes stale
/// in-flight retries (zero rubber-banding back to 10%..50%), the bulb finishes at 100%, and
/// concurrent Thread traffic has 0 drops.
#[test]
fn rw02_apple_home_10hz_slider_drag_supersedes_stale_in_flight() {
    let mut h = SimHarness::new();
    h.step_to(10_000);

    let target_bulb: u16 = 0x1001;
    // Drop the first 5 updates' ACKs by cutting bulb RX/ACK path during updates 1..=5.
    h.bulbs[0].powered_off = true;

    let thread_exts: Vec<u64> = h.thread_nodes.iter().map(|n| n.ext_addr).collect();

    // 10 rapid LevelControl updates every 100 ms: 10%, 20%, ..., 100% (levels 25..=254).
    let mut t: u64 = 100_000;
    for step in 1u8..=10u8 {
        h.step_to(t);
        if step == 6 {
            // Link recovers before the 6th update (60%..100% will be received and ACKed).
            h.bulbs[0].powered_off = false;
        }

        let level = ((u16::from(step) * 254) / 10) as u8;
        let zcl = build_zcl_move_to_level_with_on_off(step, level, 1);
        h.zigbee_host
            .command_unicast_zcl(target_bulb, 1, CLUSTER_LEVEL_CONTROL, zcl);

        // Interleave a concurrent Thread light-off command on every slider step (10 total).
        h.send_thread_light_command(thread_exts[(step - 1) as usize], false);

        // Flush this step's Zigbee unicast + concurrent Thread frame and let ACKs settle.
        tick_zigbee_and_step(&mut h, t, t + 50_000);
        t += 100_000;
    }

    // Advance well past `aps_ack_timeout_us` (1,500 ms) while ticking `ZigbeeHost` regularly:
    // if updates 1..=5 had NOT been superseded in `StormShaper::in_flight`, their stale retries
    // would fire around t = 1.6s..2.0s and rubber-band the bulb back down to 10%..50%!
    for _ in 0..30 {
        tick_zigbee_and_step(&mut h, t, t + 100_000);
        t += 100_000;
    }

    // Decode every LevelControl frame transmitted by the RCP to bulb 0x1001 on the virtual medium.
    let mut all_tx_levels: Vec<u8> = Vec::new();
    let mut acked_phase_levels: Vec<u8> = Vec::new();
    {
        let medium = h.medium.borrow();
        for frame in medium.transmissions() {
            if frame.sender != NodeId::Rcp || frame.collided {
                continue;
            }
            let Ok(parsed) = parse_frame(&frame.bytes) else {
                continue;
            };
            if parsed.prefix.fcf.frame_type != FrameType::Data
                || parsed.prefix.dst_pan_id != Some(ZIGBEE_PAN_ID)
                || parsed.prefix.dst_addr != Addr::Short(target_bulb)
            {
                continue;
            }
            let Ok(nwk) = decrypt_nwk_frame(parsed.payload, &ZIGBEE_NWK_KEY, None) else {
                continue;
            };
            let Ok((aps, aps_len)) = ApsHeader::parse(&nwk.payload) else {
                continue;
            };
            if aps.cluster_id == Some(CLUSTER_LEVEL_CONTROL) {
                let (_zcl_hdr, cmd) = parse_zcl_move_to_level_with_on_off(&nwk.payload[aps_len..])
                    .expect("valid MoveToLevelWithOnOff ZCL payload");
                all_tx_levels.push(cmd.level);
                if frame.tx_start_us >= 600_000 {
                    acked_phase_levels.push(cmd.level);
                }
            }
        }
    }

    // Verify strictly monotonic progression (zero rubber-banding) and final level = 100% (254).
    assert_eq!(
        all_tx_levels.len(),
        10,
        "exactly 10 LevelControl frames should be transmitted (0 stale retries): {all_tx_levels:?}"
    );
    for w in all_tx_levels.windows(2) {
        assert!(
            w[1] > w[0],
            "slider rubber-banding detected: level stepped backwards from {} to {}",
            w[0],
            w[1]
        );
    }
    assert_eq!(
        *all_tx_levels.last().unwrap(),
        254,
        "bulb must finish at 100% (level 254)"
    );
    assert_eq!(
        acked_phase_levels,
        vec![152, 177, 203, 228, 254],
        "bulb must receive 60%..=100% monotonically with zero stale retries"
    );

    let stats = h.zigbee_host.shaper_stats();
    assert_eq!(
        stats.aps_retries_sent, 0,
        "StormShaper must supersede un-ACKed in-flight slider commands (0 stale retries)"
    );
    assert_eq!(stats.aps_tx_failures, 0, "0 APS TX failures");
    assert_eq!(
        h.zigbee_host.in_flight_count(),
        0,
        "no stale in-flight transactions left"
    );
    assert_eq!(
        h.bulbs[0].aps_acks_sent, 5,
        "bulb 0x1001 must ACK updates 6..=10"
    );

    // Verify concurrent Thread traffic had 0 drops.
    let thread_off = h.thread_nodes.iter().filter(|n| !n.on).count();
    assert_eq!(
        thread_off, 10,
        "10/10 concurrent Thread devices must turn OFF"
    );
    assert_eq!(
        h.thread_host.rx_enh_ack_count, 10,
        "0 dropped Thread Enh-Acks during 10 Hz Zigbee slider drag"
    );
    assert_eq!(h.medium.borrow().collision_count(), 0, "0 RF collisions");
}

/// RW-03: Contradictory Home Assistant automations (motion sensor turns 6 room bulbs ON, followed
/// 40 ms later by timer turning 3 of them OFF, within the 100 ms coalescing window) -> verifies
/// deterministic final state (3 ON, 3 OFF) and zero stale reversals.
#[test]
fn rw03_contradictory_ha_automations_motion_on_vs_timer_off() {
    let mut h = SimHarness::new();
    h.step_to(10_000);

    // Configure a 6-bulb room group (`0x0002`) for bulbs `0x1001..=0x1006`:
    // - 0x1001..=0x1003 start OFF (will be commanded ON -> must end ON)
    // - 0x1004..=0x1006 start ON (commanded ON then overridden OFF 40 ms later -> must end OFF)
    let room_group: u16 = 0x0002;
    h.zigbee_host
        .register_group(room_group, 0x1001u16..=0x1006u16);
    for (idx, bulb) in h.bulbs.iter_mut().take(6).enumerate() {
        bulb.group_id = room_group;
        bulb.on = idx >= 3;
    }

    // Automation A (Motion ON) at t = 10 ms: turn all 6 room bulbs ON.
    for addr in 0x1001u16..=0x1006u16 {
        assert!(
            h.zigbee_host.command_light_on_off(addr, true, 10_000),
            "Motion ON command for {addr:#06x} must be accepted"
        );
    }

    // Automation B (Timer OFF) 40 ms later at t = 50 ms (inside 100 ms coalescing window):
    // turn 0x1004..=0x1006 OFF.
    h.step_to(50_000);
    for addr in 0x1004u16..=0x1006u16 {
        assert!(
            h.zigbee_host.command_light_on_off(addr, false, 50_000),
            "Timer OFF command for {addr:#06x} must be accepted"
        );
    }

    // Tick at 110 ms (coalescing window flushes) and pace all resulting unicasts + verify beyond
    // APS retry timeout (2.5 s) that zero stale reversals occur.
    let mut t = 110_000u64;
    for _ in 0..40 {
        tick_zigbee_and_step(&mut h, t, t + 50_000);
        t += 50_000;
    }

    // Verify deterministic final physical state: 3 ON (0x1001..=0x1003), 3 OFF (0x1004..=0x1006).
    for (i, bulb) in h.bulbs.iter().take(3).enumerate() {
        assert!(
            bulb.on,
            "room bulb {} ({:#06x}) must end ON",
            i, bulb.short_addr
        );
    }
    for (i, bulb) in h.bulbs.iter().skip(3).take(3).enumerate() {
        assert!(
            !bulb.on,
            "room bulb {} ({:#06x}) must end OFF",
            i + 3,
            bulb.short_addr
        );
    }

    // Verify the 3 superseded ON commands were collapsed in the coalescing window and NEVER hit
    // the air (zero stale reversal).
    assert!(
        h.zigbee_host.shaper_stats().deduped_commands >= 3,
        "3 overridden ON commands must be collapsed in the coalescing window"
    );
    assert_eq!(h.zigbee_host.in_flight_count(), 0);
    assert_eq!(h.zigbee_host.shaper_stats().aps_tx_failures, 0);

    {
        let medium = h.medium.borrow();
        for frame in medium.transmissions() {
            if frame.sender != NodeId::Rcp || frame.collided {
                continue;
            }
            let Ok(parsed) = parse_frame(&frame.bytes) else {
                continue;
            };
            if parsed.prefix.fcf.frame_type != FrameType::Data
                || parsed.prefix.dst_pan_id != Some(ZIGBEE_PAN_ID)
            {
                continue;
            }
            let Ok(nwk) = decrypt_nwk_frame(parsed.payload, &ZIGBEE_NWK_KEY, None) else {
                continue;
            };
            let Ok((aps, aps_len)) = ApsHeader::parse(&nwk.payload) else {
                continue;
            };
            if aps.cluster_id != Some(CLUSTER_ON_OFF) {
                continue;
            }
            let Ok((_hdr, cmd)) = parse_zcl_on_off(&nwk.payload[aps_len..]) else {
                continue;
            };
            assert_ne!(
                aps.delivery_mode,
                ApsDeliveryMode::Group,
                "split 3-ON / 3-OFF room burst must NOT emit a whole-room Groupcast"
            );
            if (0x1004..=0x1006).contains(&nwk.header.dst_addr) {
                assert_eq!(
                    cmd,
                    OnOffCmd::Off,
                    "bulb {:#06x} must only receive Off (never stale On)",
                    nwk.header.dst_addr
                );
            } else if (0x1001..=0x1003).contains(&nwk.header.dst_addr) {
                assert_eq!(
                    cmd,
                    OnOffCmd::On,
                    "bulb {:#06x} must only receive On",
                    nwk.header.dst_addr
                );
            }
        }
    }
    assert_eq!(h.medium.borrow().collision_count(), 0, "0 RF collisions");
}

/// RW-06: 20 Zigbee bulbs where 5 have wall-switch power cut (drop all RX / never ACK) + 10 Thread
/// devices -> verifies 15/15 online bulbs turn OFF, 5 offline bulbs exhaust bounded APS retries
/// cleanly without wedging the coordinator or RCP, and 10/10 Thread devices succeed with 0 drops.
#[test]
fn rw06_wall_switch_killed_bulbs_do_not_starve_thread_or_online_bulbs() {
    let mut h = SimHarness::new();
    // Enable post-Groupcast verification sweep so all 20 bulbs receive staggered unicast
    // ReadAttributes(OnOff) probes (with APS ACK) after the Groupcast, forcing the 5 killed bulbs
    // to exercise bounded APS retry exhaustion while online bulbs confirm cleanly.
    h.zigbee_host.set_verification_sweep(true, 150_000, 25_000);

    // Cut wall-switch power on 5 bulbs (0x1010..=0x1014).
    for bulb in &mut h.bulbs[15..20] {
        bulb.powered_off = true;
    }

    h.step_to(10_000);

    // Fire Off for all 20 Zigbee bulbs inside the coalescing window.
    for (i, addr) in (0x1001u16..=0x1014u16).enumerate() {
        let accepted = h
            .zigbee_host
            .command_light_on_off(addr, false, 10_000 + (i as u64) * 2_000);
        assert!(accepted, "Off command for {addr:#06x} must be accepted");
    }

    // Wave 1: Fire 10 concurrent Thread light-off commands alongside the Zigbee burst.
    let thread_exts: Vec<u64> = h.thread_nodes.iter().map(|n| n.ext_addr).collect();
    for &ext in &thread_exts {
        h.send_thread_light_command(ext, false);
    }

    // Step through Groupcast flush, staggered verification probes, and all 3 bounded APS retries
    // (~6.5 seconds total). Fire Wave 2 of 10 Thread commands mid-retry-storm at t = 2.5 s to
    // prove offline Zigbee retries never starve Thread.
    let mut wave2_sent = false;
    let mut t = 115_000u64;
    while t <= 8_000_000 {
        if !wave2_sent && t >= 2_500_000 {
            wave2_sent = true;
            for &ext in &thread_exts {
                h.send_thread_light_command(ext, false);
            }
        }
        tick_zigbee_and_step(&mut h, t, t + 25_000);
        t += 25_000;
    }

    // 15/15 online bulbs must be OFF.
    let online_off = h.bulbs[0..15].iter().filter(|b| !b.on).count();
    assert_eq!(online_off, 15, "15/15 online bulbs must turn OFF");

    // 5/5 wall-switch-killed bulbs never received anything.
    for bulb in &h.bulbs[15..20] {
        assert_eq!(
            bulb.rx_frames, 0,
            "powered-off bulb {:#06x} must not receive frames",
            bulb.short_addr
        );
    }

    // 5 offline bulbs must exhaust bounded retries cleanly (3 retries each = 15 retries, 5 failures)
    // with zero wedged in-flight or RCP arbiter entries.
    let stats = h.zigbee_host.shaper_stats();
    assert_eq!(
        stats.aps_tx_failures, 5,
        "all 5 powered-off bulbs must exhaust bounded APS retries cleanly"
    );
    assert_eq!(
        stats.aps_retries_sent, 15,
        "5 offline bulbs * 3 max_aps_retries = 15 retries"
    );
    assert_eq!(
        h.zigbee_host.in_flight_count(),
        0,
        "ZigbeeHost must not wedge with leftover in-flight entries"
    );
    assert_eq!(
        h.rcp.arbiter().pending_count(Iid::Zigbee),
        0,
        "RCP Zigbee TX queue must be clear"
    );
    assert_eq!(
        h.rcp.arbiter().pending_count(Iid::Thread),
        0,
        "RCP Thread TX queue must be clear"
    );

    // 10/10 Thread devices must succeed across both waves with 0 drops.
    let thread_off = h.thread_nodes.iter().filter(|n| !n.on).count();
    assert_eq!(thread_off, 10, "10/10 Thread devices must turn OFF");
    assert_eq!(
        h.thread_host.rx_enh_ack_count, 20,
        "20/20 Thread Enh-Acks across initial burst + mid-retry-storm wave (0 drops)"
    );
}

/// RW-13: Neighbor foreign-PAN (`0xBEEF`) flood of 200 frames on shared Ch 15 interleaved with
/// legitimate Zigbee (`0x1A62`) and Thread (`0xABCD`) traffic -> verifies 0 false ACKs for the
/// foreign PAN, 0 host RX pollution, and 100% legitimate delivery.
#[test]
fn rw13_neighbor_foreign_pan_0xbeef_flood_on_shared_ch15() {
    let mut h = SimHarness::new();
    reconfigure_thread_pan_id(&mut h, THREAD_ALT_PAN_ID);
    h.step_to(10_000);

    let thread_exts: Vec<u64> = h.thread_nodes.iter().map(|n| n.ext_addr).collect();
    let baseline_zb_events = h.zigbee_events;
    let baseline_th_data = h.thread_host.rx_data_count;

    // Schedule 200 foreign-PAN (0xBEEF) frames with `ack_request = true` targeting both
    // coordinator short addresses (0x0000 and 0x0400) and broadcast (0xFFFF), spaced across
    // 10 interleaved rounds (20 foreign frames per round, 2 ms apart) with quiet windows for
    // legitimate Zigbee & Thread exchanges.
    let mut foreign_tx_intervals: Vec<(u64, u64, u8)> = Vec::with_capacity(200);
    let mut t = 20_000u64;

    for round in 0u32..10u32 {
        // Inject 20 foreign-PAN (0xBEEF) frames in this round.
        for j in 0u32..20u32 {
            let idx = round * 20 + j;
            let seq = (idx as u8).wrapping_add(1);
            let dst_short = match idx % 3 {
                0 => 0x0000,             // collides with Zigbee coordinator short addr, wrong PAN
                1 => THREAD_COORD_SHORT, // collides with Thread coordinator short addr, wrong PAN
                _ => 0xFFFF,
            };
            let fb = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: dst_short != 0xFFFF,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2006,
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(FOREIGN_PAN_ID),
                dst_addr: Addr::Short(dst_short),
                src_pan_id: None,
                src_addr: Addr::Short(0x4000 + (idx as u16)),
                aux_security: None,
                header_ies: &[],
                payload: &[0xDE, 0xAD, 0xBE, 0xEF, seq],
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let n = build_frame(&fb, &mut psdu).expect("valid foreign-PAN frame");
            h.schedule_device_tx(t, NodeId::Custom(0xBEEF), psdu[..n].to_vec(), None);
            let airtime = virtual_rf_sim::frame_airtime_us(n);
            foreign_tx_intervals.push((t, t + airtime, seq));
            t += 2_000;
        }

        // Advance through the 20 foreign-PAN frames.
        h.step_to(t + 5_000);
        t += 5_000;

        // Interleave 1 legitimate Zigbee unicast Off (bulb 0x1001 + round) + 1 legitimate Thread Off.
        let zb_addr = 0x1001u16 + (round as u16);
        let zcl_off = zigbee_host::aps_zcl::build_zcl_on_off((round as u8) + 1, OnOffCmd::Off);
        h.zigbee_host
            .command_unicast_zcl(zb_addr, 1, CLUSTER_ON_OFF, zcl_off);
        h.send_thread_light_command(thread_exts[round as usize], false);

        tick_zigbee_and_step(&mut h, t, t + 25_000);
        t += 25_000;
    }

    // 1. Verify 0 false ACKs were transmitted by the RCP for any of the 200 foreign-PAN frames.
    {
        let medium = h.medium.borrow();
        let foreign_count = medium
            .transmissions()
            .iter()
            .filter(|f| f.sender == NodeId::Custom(0xBEEF))
            .count();
        assert_eq!(foreign_count, 200, "all 200 foreign-PAN frames must air");

        for &(f_start, f_end, f_seq) in &foreign_tx_intervals {
            let false_ack = medium.transmissions().iter().any(|ack| {
                ack.sender == NodeId::Rcp
                    && ack.tx_start_us >= f_end
                    && ack.tx_start_us <= f_end + 500
                    && parse_frame(&ack.bytes)
                        .is_ok_and(|p| p.prefix.fcf.frame_type == FrameType::Ack)
            });
            assert!(
                !false_ack,
                "RCP transmitted a false ACK for foreign-PAN 0xBEEF frame (start={f_start}, seq={f_seq})"
            );
        }
    }

    // 2. Verify 0 host RX pollution:
    // - Thread host saw 0 data frames and 0 crypto errors (only its 10 legitimate Enh-Acks).
    assert_eq!(
        h.thread_host.rx_data_count, baseline_th_data,
        "Thread host must receive 0 foreign-PAN data frames"
    );
    assert_eq!(
        h.thread_host.crypto_errors, 0,
        "Thread host must suffer 0 crypto errors from foreign-PAN flood"
    );
    // - Zigbee host saw ONLY the 10 TX-accepted + 10 TX-done + 10 APS ACK events (30 total),
    //   zero foreign-PAN frames leaked to IID 1.
    let zb_new_events = h.zigbee_events - baseline_zb_events;
    assert_eq!(
        h.zigbee_host.shaper_stats().aps_acks_received,
        10,
        "10/10 legitimate Zigbee APS ACKs received"
    );
    assert_eq!(
        zb_new_events, 30,
        "Zigbee host must see exactly 30 legitimate events (10 TX-ack + 10 TX-done + 10 APS-ACK), 0 foreign-PAN frames"
    );

    // 3. Verify 100% legitimate delivery on both Zigbee (0x1A62) and Thread (0xABCD).
    let zb_off = h.bulbs[0..10].iter().filter(|b| !b.on).count();
    assert_eq!(zb_off, 10, "10/10 targeted Zigbee bulbs must turn OFF");
    let th_off = h.thread_nodes.iter().filter(|n| !n.on).count();
    assert_eq!(th_off, 10, "10/10 Thread devices must turn OFF");
    assert_eq!(
        h.thread_host.rx_enh_ack_count, 10,
        "10/10 Thread Enh-Acks received"
    );
    assert_eq!(h.medium.borrow().collision_count(), 0, "0 RF collisions");
}

/// RW-17: High-gain gravity well defense — 20 sleepy Zigbee sensors (RFDs) send Beacon Requests
/// and RFD Association Requests to the MultiPAN coordinator while Permit-Join is OPEN -> verifies
/// every Beacon replies with `end_device_capacity = false` (`router_capacity = true`) and every
/// RFD Association is rejected (`PAN_AT_CAPACITY`, `assigned_short = 0xFFFF`) so SEDs attach to
/// mains routers instead of turning the MultiPAN stick into a poll bottleneck.
#[test]
fn rw17_high_gain_gravity_well_beacon_end_device_capacity_false() {
    let mut h = SimHarness::new();
    h.step_to(10_000);

    // Open Permit-Join so rejection is strictly due to `MAX_END_DEVICE_CHILDREN = 0`
    // (not simply closed permit-join!).
    h.zigbee_host.permit_join(255, 10_000);

    let mut t = 20_000u64;
    let sensor_count = 20usize;

    // Phase 1: 20 sleepy Zigbee sensors broadcast IEEE 802.15.4 Beacon Requests (`0x07`).
    for i in 0..sensor_count {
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
            seq_num: Some((i as u8) + 1),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_BEACON_REQUEST],
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut psdu).expect("valid Beacon Request");
        h.schedule_device_tx(t, NodeId::Custom(100 + i as u32), psdu[..n].to_vec(), None);
        h.step_to(t + 3_000);
        tick_zigbee_and_step(&mut h, t + 3_000, t + 10_000);
        // Space Beacon Requests >= BEACON_COOLDOWN_OPEN_US (50 ms) so each sensor receives a reply.
        t += 50_000;
    }

    // Phase 2: All 20 sleepy sensors send RFD Association Requests (`capability = 0x80`:
    // allocate_addr=1, is_ffd=0, mains_power=0, rx_on_when_idle=0).
    let mut rfd_ieees: Vec<u64> = Vec::with_capacity(sensor_count);
    for i in 0..sensor_count {
        let sensor_ieee = 0x0015_8D00_AA00_0001u64 + (i as u64);
        rfd_ieees.push(sensor_ieee);
        let capability_rfd: u8 = 0x80; // RFD sleepy end device (bit 1 = 0)
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x40 + i as u8),
            dst_pan_id: Some(ZIGBEE_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(sensor_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOCIATION_REQUEST, capability_rfd],
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut psdu).expect("valid RFD Association Request");
        h.schedule_device_tx(t, NodeId::Custom(200 + i as u32), psdu[..n].to_vec(), None);
        h.step_to(t + 3_000);
        tick_zigbee_and_step(&mut h, t + 3_000, t + 6_000);
        // IEEE 802.15.4-2015 §6.4.1: joining device polls via Data Request to retrieve Association Response.
        let poll_fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x80 + i as u8),
            dst_pan_id: Some(ZIGBEE_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Extended(sensor_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[0x04], // MAC_CMD_DATA_REQUEST
        };
        let pn = build_frame(&poll_fb, &mut psdu).expect("valid RFD Data Request");
        h.schedule_device_tx(
            t + 6_500,
            NodeId::Custom(200 + i as u32),
            psdu[..pn].to_vec(),
            None,
        );
        h.step_to(t + 9_500);
        tick_zigbee_and_step(&mut h, t + 9_500, t + 14_000);
        // Space sensors 100 ms apart (10/sec) to stay within zigbee-host's 16/sec open-assoc DoS cap.
        t += 100_000;
    }

    // Control check: a mains-powered FFD router (`capability = 0x8E`, `is_ffd = 1`) IS accepted!
    let router_ieee = 0x0015_8D00_BB00_0001u64;
    let router_fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(0xF0),
        dst_pan_id: Some(ZIGBEE_PAN_ID),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: Some(0xFFFF),
        src_addr: Addr::Extended(router_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E], // FFD router
    };
    let mut router_psdu = [0u8; MAX_PSDU_LEN];
    let router_len = build_frame(&router_fb, &mut router_psdu).expect("valid FFD Assoc Req");
    h.schedule_device_tx(
        t,
        NodeId::Custom(999),
        router_psdu[..router_len].to_vec(),
        None,
    );
    h.step_to(t + 3_000);
    tick_zigbee_and_step(&mut h, t + 3_000, t + 6_000);
    let router_poll_fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(0xF1),
        dst_pan_id: Some(ZIGBEE_PAN_ID),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Extended(router_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[0x04], // MAC_CMD_DATA_REQUEST
    };
    let router_poll_len =
        build_frame(&router_poll_fb, &mut router_psdu).expect("valid FFD Data Request");
    h.schedule_device_tx(
        t + 6_500,
        NodeId::Custom(999),
        router_psdu[..router_poll_len].to_vec(),
        None,
    );
    h.step_to(t + 9_500);
    tick_zigbee_and_step(&mut h, t + 9_500, t + 14_000);

    // Inspect all on-air Beacon and Association Response frames transmitted by `NodeId::Rcp`.
    let mut beacons_checked = 0usize;
    let mut rfd_rejections = 0usize;
    let mut ffd_accepted = false;

    {
        let medium = h.medium.borrow();
        for frame in medium.transmissions() {
            if frame.sender != NodeId::Rcp || frame.collided {
                continue;
            }
            let Ok(parsed) = parse_frame(&frame.bytes) else {
                continue;
            };
            match parsed.prefix.fcf.frame_type {
                FrameType::Beacon => {
                    assert!(
                        parsed.payload.len() >= 19,
                        "Zigbee coordinator beacon must carry 4B MAC superframe + 15B Zigbee payload"
                    );
                    let zb_beacon = parse_zigbee_beacon_payload(&parsed.payload[4..])
                        .expect("valid Zigbee beacon payload");
                    assert!(
                        !zb_beacon.end_device_capacity,
                        "Coordinator beacon MUST advertise end_device_capacity = false"
                    );
                    assert!(
                        zb_beacon.router_capacity,
                        "Coordinator beacon must still advertise router_capacity = true"
                    );
                    beacons_checked += 1;
                }
                FrameType::MacCommand
                    if parsed.payload.first() == Some(&MAC_CMD_ASSOCIATION_RESPONSE)
                        && parsed.payload.len() >= 4 =>
                {
                    let assigned_short = u16::from_le_bytes([parsed.payload[1], parsed.payload[2]]);
                    let status = parsed.payload[3];
                    if let Addr::Extended(dst_ieee) = parsed.prefix.dst_addr {
                        if rfd_ieees.contains(&dst_ieee) {
                            assert_eq!(
                                status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                                "RFD sleepy sensor {dst_ieee:#018x} must be rejected with PAN_AT_CAPACITY"
                            );
                            assert_eq!(
                                assigned_short, 0xFFFF,
                                "rejected RFD must receive unassigned short addr 0xFFFF"
                            );
                            rfd_rejections += 1;
                        } else if dst_ieee == router_ieee {
                            assert_eq!(
                                status, MAC_ASSOC_STATUS_SUCCESS,
                                "mains FFD router must be accepted when permit-join is open"
                            );
                            assert_ne!(assigned_short, 0xFFFF);
                            ffd_accepted = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    assert_eq!(
        beacons_checked, sensor_count,
        "all 20 Beacon Requests must receive a Beacon reply with end_device_capacity = false"
    );
    assert_eq!(
        rfd_rejections, sensor_count,
        "all 20 RFD Association Requests must be rejected"
    );
    assert!(
        ffd_accepted,
        "control FFD mains router must be accepted while RFD SEDs are rejected"
    );
    assert_eq!(h.medium.borrow().collision_count(), 0, "0 RF collisions");
}

/// RW-38: Cross-PAN short address collision (`0x1001` active simultaneously on Thread PAN `0xABCD`
/// and Zigbee PAN `0x1A62` on shared Ch 15) with independent `SourceMatchTable` entries
/// (`FPB = 1` on Thread only, `FPB = 0` on Zigbee, then reversed) -> verifies zero cross-PAN FPB
/// bleed and 100% independent ACK and data delivery.
#[test]
fn rw38_cross_pan_short_addr_collision_0x1001_isolation() {
    let mut h = SimHarness::new();
    reconfigure_thread_pan_id(&mut h, THREAD_ALT_PAN_ID);
    h.step_to(10_000);

    let shared_short: u16 = 0x1001;
    let thread_0x1001_ext: u64 = 0x1122_3344_5566_1001;

    // Add a Thread node whose short address is ALSO `0x1001` (same short addr as Zigbee bulb 0!).
    h.thread_nodes.push(SimThreadNode::new(
        shared_short,
        thread_0x1001_ext,
        THREAD_ALT_PAN_ID,
        THREAD_COORD_EXT,
        THREAD_KEY,
        THREAD_KEY_INDEX,
    ));

    // Enable MAC source-address matching on Zigbee (IID 1) via Spinel so FPB reflects the
    // Zigbee SourceMatchTable rather than the conservative `src_match_enabled=false -> FPB=1` mode.
    let mut zb_sme_buf = [0u8; 32];
    let zb_sme_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 8),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(SpinelProp::MacSrcMatchEnabled),
            payload: &[1],
        },
        &mut zb_sme_buf,
    )
    .expect("encode Zigbee MacSrcMatchEnabled=1");
    h.send_host_spinel(HostPort::Zigbee, &zb_sme_buf[..zb_sme_len]);

    // Insert `0x1001` into Thread's SourceMatchTable ONLY (IID 0); Zigbee (IID 1) has NO entry.
    let th_ins = h.thread_host.insert_src_match_short(shared_short);
    h.send_host_spinel(HostPort::Thread, &th_ins);
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    assert_eq!(
        h.rcp.src_match().count_iid(Iid::Zigbee),
        0,
        "Zigbee SourceMatchTable must be empty"
    );
    assert!(
        h.rcp.src_match().contains(
            Iid::Thread,
            THREAD_ALT_PAN_ID,
            MatchAddr::Short(shared_short)
        ),
        "Thread SourceMatchTable must match 0x1001 on PAN 0xABCD"
    );
    assert!(
        !h.rcp
            .src_match()
            .contains(Iid::Zigbee, ZIGBEE_PAN_ID, MatchAddr::Short(shared_short)),
        "Zigbee SourceMatchTable must NOT match 0x1001 on PAN 0x1A62"
    );

    // Phase 1: 5 interleaved polls from Thread `0x1001` (PAN 0xABCD -> FPB=1) and
    // Zigbee `0x1001` (PAN 0x1A62 -> FPB=0).
    let mut t = 20_000u64;
    let mut phase1_checks: Vec<(u64, u8, bool, &'static str)> = Vec::new();
    for round in 0u8..5u8 {
        let th_seq = 0x10 + round;
        let th_poll =
            build_short_data_request(THREAD_ALT_PAN_ID, THREAD_COORD_SHORT, shared_short, th_seq);
        let th_airtime = virtual_rf_sim::frame_airtime_us(th_poll.len());
        h.schedule_device_tx(t, NodeId::Custom(3801), th_poll, None);
        phase1_checks.push((t + th_airtime, th_seq, true, "Thread 0x1001 (FPB=1)"));
        h.step_to(t + 4_000);
        t += 5_000;

        let zb_seq = 0x50 + round;
        let zb_poll = build_short_data_request(ZIGBEE_PAN_ID, 0x0000, shared_short, zb_seq);
        let zb_airtime = virtual_rf_sim::frame_airtime_us(zb_poll.len());
        h.schedule_device_tx(t, NodeId::Custom(3802), zb_poll, None);
        phase1_checks.push((t + zb_airtime, zb_seq, false, "Zigbee 0x1001 (FPB=0)"));
        h.step_to(t + 4_000);
        t += 5_000;
    }

    // Phase 2: Independent data delivery to BOTH `0x1001` devices (Zigbee bulb 0x1001 on 0x1A62
    // and Thread node 0x1001 on 0xABCD).
    let zcl_off = zigbee_host::aps_zcl::build_zcl_on_off(1, OnOffCmd::Off);
    h.zigbee_host
        .command_unicast_zcl(shared_short, 1, CLUSTER_ON_OFF, zcl_off);
    h.send_thread_light_command(thread_0x1001_ext, false);
    tick_zigbee_and_step(&mut h, t, t + 40_000);
    t += 45_000;

    // Phase 3: Reverse isolation — remove `0x1001` from Thread (IID 0) and insert `0x1001` into
    // Zigbee (IID 1), then poll both again -> Thread must now get FPB=0, Zigbee must get FPB=1!
    let mut rm_buf = [0u8; 32];
    let rm_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Thread, 9),
            cmd: SpinelCmd::PropValueRemove,
            prop: Some(SpinelProp::MacSrcMatchShortEntries),
            payload: &shared_short.to_le_bytes(),
        },
        &mut rm_buf,
    )
    .expect("encode Thread remove 0x1001");
    h.send_host_spinel(HostPort::Thread, &rm_buf[..rm_len]);

    let mut ins_buf = [0u8; 32];
    let ins_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 9),
            cmd: SpinelCmd::PropValueInsert,
            prop: Some(SpinelProp::MacSrcMatchShortEntries),
            payload: &shared_short.to_le_bytes(),
        },
        &mut ins_buf,
    )
    .expect("encode Zigbee insert 0x1001");
    h.send_host_spinel(HostPort::Zigbee, &ins_buf[..ins_len]);
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    let mut phase3_checks: Vec<(u64, u8, bool, &'static str)> = Vec::new();
    let th_seq2 = 0xA1;
    let th_poll2 =
        build_short_data_request(THREAD_ALT_PAN_ID, THREAD_COORD_SHORT, shared_short, th_seq2);
    let th_air2 = virtual_rf_sim::frame_airtime_us(th_poll2.len());
    h.schedule_device_tx(t, NodeId::Custom(3801), th_poll2, None);
    phase3_checks.push((
        t + th_air2,
        th_seq2,
        false,
        "Thread 0x1001 after swap (FPB=0)",
    ));
    h.step_to(t + 4_000);
    t += 5_000;

    let zb_seq2 = 0xB1;
    let zb_poll2 = build_short_data_request(ZIGBEE_PAN_ID, 0x0000, shared_short, zb_seq2);
    let zb_air2 = virtual_rf_sim::frame_airtime_us(zb_poll2.len());
    h.schedule_device_tx(t, NodeId::Custom(3802), zb_poll2, None);
    phase3_checks.push((
        t + zb_air2,
        zb_seq2,
        true,
        "Zigbee 0x1001 after swap (FPB=1)",
    ));
    h.step_to(t + 4_000);

    // Verify every single poll received a 192 us ACK with the EXACT expected FPB bit.
    {
        let medium = h.medium.borrow();
        for &(req_end_us, expected_seq, expected_fpb, label) in
            phase1_checks.iter().chain(phase3_checks.iter())
        {
            let ack = medium
                .transmissions()
                .iter()
                .find(|f| {
                    f.sender == NodeId::Rcp
                        && f.tx_start_us >= req_end_us
                        && f.tx_start_us <= req_end_us + 300
                        && parse_frame(&f.bytes).is_ok_and(|p| {
                            p.prefix.fcf.frame_type == FrameType::Ack
                                && p.prefix.seq_num == Some(expected_seq)
                        })
                })
                .unwrap_or_else(|| panic!("missing 192 us ACK for {label} (seq={expected_seq})"));

            verify_ack_timing(req_end_us, ack.tx_start_us)
                .unwrap_or_else(|e| panic!("ACK timing error for {label}: {e}"));
            let parsed = parse_frame(&ack.bytes).unwrap();
            assert_eq!(
                parsed.prefix.fcf.frame_pending, expected_fpb,
                "cross-PAN FPB bleed detected for {label}: expected FPB={expected_fpb}, got {}",
                parsed.prefix.fcf.frame_pending
            );
        }
    }

    // Verify 100% independent data delivery on both PANs for short address 0x1001.
    assert!(
        !h.bulbs[0].on,
        "Zigbee bulb 0x1001 (PAN 0x1A62) must turn OFF independently"
    );
    assert_eq!(
        h.bulbs[0].aps_acks_sent, 1,
        "Zigbee bulb 0x1001 must send its APS ACK"
    );
    let th_1001 = h
        .thread_nodes
        .iter()
        .find(|n| n.ext_addr == thread_0x1001_ext)
        .unwrap();
    assert!(
        !th_1001.on,
        "Thread node 0x1001 (PAN 0xABCD) must turn OFF independently"
    );
    assert_eq!(
        h.thread_host.rx_enh_ack_count, 1,
        "Thread node 0x1001 Enh-Ack must be received"
    );
    assert_eq!(h.medium.borrow().collision_count(), 0, "0 RF collisions");
}

/// Scenario 12 (SIM-01 / SIM-03 / SIM-06 / SIM-07 / SIM-10):
/// Unified >200-light Matter-over-Thread + Dual-Stack + 6LoWPAN + Mutation-Proof suite.
///
/// Verifies:
/// 1. Healthy v3.6 config (`RailBugConfig::FIXED_V3_6`) passes every strict SLA:
///    - 200 ON + 200 OFF = 400 light transitions / 600 Matter RPCs completed
///    - `radio_tx_timeouts == 0`, 100% 1:1 `(iid, tid)` accounting, 0 `SPINEL_STATUS_FAILURE`
///    - 0 OTBR 1.4 `ParseRadioFrame` / `t(C L)` parse errors
///    - `mrp_retries_gt_1 == 0`, `p99 < 500 ms`, `max_4bulb_spread < 250 ms`
///    - `TxErrCca < 0.5%`, `RxDuplicated < 2.0%`, 0 6LoWPAN fragment aborts
///    - 100% final light state convergence
/// 2. Mutation M1 (`defer_tx_during_rx = false`, v3.4 bug) deterministically reproduces the
///    real ZBT-2 failure mode and violates the healthy SLAs.
/// 3. Mutation M2 (`preempt_paused_csma_for_ack = false`, v3.5 bug) deterministically reproduces
///    the real ZBT-2 failure mode and violates the healthy SLAs.
#[test]
fn matter_200_light_burst_passes_and_v34_v35_mutations_deterministically_fail() {
    use virtual_rf_sim::{run_matter_200_light_burst_with_config, RailBugConfig};

    // 1. Healthy v3.6 configuration must pass all strict SLAs.
    let healthy = run_matter_200_light_burst_with_config(RailBugConfig::FIXED_V3_6);
    assert_eq!(healthy.light_on_ops, 200, "200 ON ops");
    assert_eq!(healthy.light_off_ops, 200, "200 OFF ops");
    assert_eq!(healthy.matter_rpcs_completed, 600, "600 Matter RPCs");
    assert_eq!(healthy.radio_tx_timeouts, 0, "0 radio_tx_timeouts");
    assert_eq!(
        healthy.tx_submitted, healthy.tx_acked_tid,
        "100% 1:1 (iid, tid) LastStatus accounting"
    );
    assert_eq!(healthy.unmatched_tid_count, 0, "0 unmatched tids");
    assert_eq!(
        healthy.spinel_failure_count, 0,
        "0 SPINEL_STATUS_FAILURE (SIGABRT hazard)"
    );
    assert_eq!(
        healthy.ot_metadata_parse_errors, 0,
        "0 OTBR 1.4 ParseRadioFrame t(C L) errors"
    );
    assert_eq!(healthy.mrp_retries_gt_1, 0, "mrp_retries_gt_1 == 0");
    assert!(
        healthy.p99_latency_us < 500_000,
        "p99 latency {} us must be < 500 ms; healthy={healthy:#?}",
        healthy.p99_latency_us
    );
    assert!(
        healthy.max_4bulb_spread_us < 250_000,
        "max 4-bulb spread {} us must be < 250 ms",
        healthy.max_4bulb_spread_us
    );
    assert!(
        healthy.tx_err_cca_pct() < 0.5,
        "TxErrCca {:.2}% must be < 0.5%",
        healthy.tx_err_cca_pct()
    );
    assert!(
        healthy.rx_duplicated_pct() < 2.0,
        "RxDuplicated {:.2}% must be < 2.0%; healthy={healthy:#?}",
        healthy.rx_duplicated_pct()
    );
    assert_eq!(
        healthy.sixlowpan_fragment_aborts, 0,
        "0 6LoWPAN fragment aborts"
    );
    assert_eq!(
        healthy.sixlowpan_packets_reassembled, healthy.sixlowpan_packets_sent,
        "all 6LoWPAN 5-frag (458 B) and 7-frag (646 B) packets must reassemble"
    );
    assert_eq!(
        healthy.mle_broadcasts_acked, healthy.mle_broadcasts_sent,
        "all AckReq=0 MLE broadcasts must receive LastStatus(OK)"
    );
    assert!(
        healthy.final_state_converged,
        "100% final light state convergence"
    );
    assert!(
        healthy.meets_slas(),
        "FIXED_V3_6 must satisfy all Scenario 12 SLAs: {healthy:#?}"
    );

    // 2. Mutation M1 (v3.4 bug: defer_tx_during_rx = false) must deterministically fail.
    let m1 = run_matter_200_light_burst_with_config(RailBugConfig {
        defer_tx_during_rx: false,
        ..RailBugConfig::FIXED_V3_6
    });
    assert!(
        !m1.meets_slas(),
        "Mutation M1 (defer_tx_during_rx = false) must FAIL healthy SLAs"
    );
    let m1_reproduced = m1.mrp_retransmissions > 0
        || m1.rx_duplicated_pct() >= 5.0
        || m1.tx_err_cca_pct() >= 2.0
        || m1.max_4bulb_spread_us >= 4_000_000;
    assert!(
        m1_reproduced,
        "Mutation M1 must reproduce real ZBT-2 failure mode (MRP={}, RxDup={:.2}%, TxErrCca={:.2}%, spread={}ms, rx_aborted={})",
        m1.mrp_retransmissions,
        m1.rx_duplicated_pct(),
        m1.tx_err_cca_pct(),
        m1.max_4bulb_spread_us / 1_000,
        m1.hal_stats.rx_aborted_by_tx
    );

    // 3. Mutation M2 (v3.5 bug: preempt_paused_csma_for_ack = false) must deterministically fail.
    let m2 = run_matter_200_light_burst_with_config(RailBugConfig {
        preempt_paused_csma_for_ack: false,
        ..RailBugConfig::FIXED_V3_6
    });
    assert!(
        !m2.meets_slas(),
        "Mutation M2 (preempt_paused_csma_for_ack = false) must FAIL healthy SLAs"
    );
    let m2_reproduced = m2.mrp_retransmissions > 0
        || m2.rx_duplicated_pct() >= 5.0
        || m2.tx_err_cca_pct() >= 2.0
        || m2.max_4bulb_spread_us >= 4_000_000;
    assert!(
        m2_reproduced,
        "Mutation M2 must reproduce real ZBT-2 failure mode (MRP={}, RxDup={:.2}%, TxErrCca={:.2}%, spread={}ms, ack_dropped={})",
        m2.mrp_retransmissions,
        m2.rx_duplicated_pct(),
        m2.tx_err_cca_pct(),
        m2.max_4bulb_spread_us / 1_000,
        m2.hal_stats.ack_dropped_by_csma
    );
}
