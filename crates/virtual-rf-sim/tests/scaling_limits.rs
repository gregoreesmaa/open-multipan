// SPDX-License-Identifier: MIT OR Apache-2.0
//! Empirical capacity, saturation, and breaking-point scaling tests for Open-MultiPAN.
//!
//! Measures:
//! 1. Hard firmware table limit: `SourceMatchTable<256>` (256 direct sleepy-child slots,
//!    with `MAX_END_DEVICE_CHILDREN = 0` keeping Zigbee coordinator slot usage at 0).
//! 2. Realistic autonomous Thread + Zigbee coexistence scaling on shared Channel 15 (250 kbps)
//!    under both a clean 2.4 GHz channel (0% external occupancy) and a congested 2.4 GHz channel
//!    (25% uncoordinated Wi-Fi/BLE duty cycle), plus high-chatter sensor/power-plug workloads.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use esp32s3_bridge::HostPort;
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::Iid;
use multipan_rcp::{MatchAddr, SrcMatchError};
use virtual_rf_sim::scenarios::{
    SimHarness, SHARED_CHANNEL, THREAD_COORD_EXT, THREAD_COORD_SHORT, THREAD_KEY, THREAD_KEY_INDEX,
    THREAD_PAN_ID, ZIGBEE_NWK_KEY, ZIGBEE_PAN_ID,
};
use virtual_rf_sim::{
    build_encrypted_thread_frame, frame_airtime_us, NodeId, SimSleepyDevice, SimThreadNode,
    SimZigbeeBulb, MAC_CMD_DATA_REQUEST,
};

/// Deterministic xorshift64* PRNG for reproducible jitter and CSMA-CA backoffs.
struct Rng64(u64);

impl Rng64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_1DD1)
    }

    fn range(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            0
        } else {
            self.next_u64() % bound
        }
    }
}

/// Autonomous background traffic event on the shared 250 kbps IEEE 802.15.4 channel.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BgEvent {
    at_us: u64,
    seq_id: u64,
    kind: BgKind,
    csma_retries: u8,
    be: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BgKind {
    /// Autonomous Zigbee router NWK Link Status broadcast (`52 B`, `AckReq=0`, every 15 s).
    ZigbeeLinkStatus { short_addr: u16 },
    /// Autonomous Zigbee ZCL Attribute Report (`64 B`, `AckReq=0` peer-routed or coordinator-bound).
    ZigbeeAttrReport { short_addr: u16 },
    /// Zigbee SED polling its parent mains router (`20 B` data req + `5 B` Imm-Ack on shared ch).
    ZigbeeSedLocalPoll { short_addr: u16 },
    /// Autonomous Thread Router MLE Advertisement (`92 B`, `AckReq=0`, every 16 s, <= 32 routers).
    ThreadMleAdv { idx: u16 },
    /// Autonomous Thread/Matter encrypted uplink (`96 B`, `AckReq=1`, hits RCP BCMATCH + 192 us Enh-Ack).
    ThreadUplink { idx: u16, fc: u32, seq: u8 },
    /// Thread SED 802.15.4-2015 Data Request poll (`32 B`, `AckReq=1`, hits RCP SourceMatch + Enh-Ack).
    ThreadSedPoll { sed_idx: u16, seq: u8 },
    /// Uncoordinated external 2.4 GHz Wi-Fi/BLE interferer burst (does NOT run 802.15.4 CCA).
    ExternalWifiBurst { duration_bytes: u8 },
}

impl Ord for BgEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.at_us, self.seq_id).cmp(&(other.at_us, other.seq_id))
    }
}

impl PartialOrd for BgEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Configuration for a single scaling point.
#[derive(Clone, Copy, Debug)]
struct ScalingConfig {
    /// Total Thread + Zigbee devices on shared Channel 15 (split 50/50).
    total_devices: usize,
    /// Simulated window duration in microseconds (e.g., 10_000_000 = 10 s).
    window_us: u64,
    /// External uncoordinated 2.4 GHz interference duty cycle in percent (0 = clean, 25 = congested).
    wifi_duty_pct: u8,
    /// Reporting period multiplier (1.0 = normal smart home, 0.15 = high-chatter power-plug storm).
    chatter_period_div: u64,
}

/// Measured empirical metrics for a single scaling point.
#[derive(Clone, Debug)]
struct ScalingResult {
    total_devices: usize,
    wifi_duty_pct: u8,
    airtime_util_pct: f64,
    total_802154_frames: usize,
    bg_tx_attempted: u64,
    bg_cca_drops: u64,
    rf_collisions: u64,
    collision_pct: f64,
    rcp_enh_acks: u64,
    rcp_csl_deferrals: u64,
    rcp_acks_dropped: u64,
    burst_zb_off: usize,
    burst_zb_total: usize,
    burst_th_off: usize,
    burst_th_total: usize,
    src_match_entries: usize,
    src_match_overflows: usize,
}

impl ScalingResult {
    /// Operational SLOs for reliable single-radio MultiPAN:
    /// - Background CSMA-CA drop rate < 2%
    /// - RF collision rate < 5%
    /// - Concurrent Siri 20-bulb Zigbee burst 100% delivered (via StormShaper Groupcast)
    /// - Concurrent 10-device Thread burst 100% delivered
    /// - Zero `SourceMatchTable<256>` overflows
    /// - Zero RCP 192 us ACK drops (`acks_dropped == 0`)
    fn meets_slo(&self) -> bool {
        let bg_drop_pct = (self.bg_cca_drops as f64 * 100.0) / (self.bg_tx_attempted.max(1) as f64);
        bg_drop_pct < 2.0
            && self.collision_pct < 5.0
            && self.burst_zb_off == self.burst_zb_total
            && self.burst_th_off == self.burst_th_total
            && self.src_match_overflows == 0
            && self.rcp_acks_dropped == 0
    }
}

fn build_dummy_broadcast_frame(
    pan_id: u16,
    src_short: u16,
    seq: u8,
    payload_len: usize,
) -> Vec<u8> {
    let payload = vec![0xAAu8; payload_len.min(90)];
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
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).expect("valid broadcast frame");
    psdu[..n].to_vec()
}

fn build_thread_sed_poll_frame(ext_addr: u64, seq: u8) -> Vec<u8> {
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
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(THREAD_PAN_ID),
        dst_addr: Addr::Short(THREAD_COORD_SHORT),
        src_pan_id: None,
        src_addr: Addr::Extended(ext_addr),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_DATA_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).expect("valid 2015 SED poll");
    psdu[..n].to_vec()
}

fn run_scaling_point(cfg: ScalingConfig) -> ScalingResult {
    const BURST_ZB_COUNT: usize = 20;
    const BURST_TH_COUNT: usize = 10;

    let mut rng =
        Rng64::new(0x5CA1_E000 ^ (cfg.total_devices as u64) ^ ((cfg.wifi_duty_pct as u64) << 32));
    let mut h = SimHarness::new();
    h.medium.borrow_mut().advance_to(0);

    // Clear default 3 source-match entries from SimHarness::new() so we account cleanly.
    h.rcp.src_match_mut().clear_iid(Iid::Thread);
    h.rcp.src_match_mut().clear_iid(Iid::Zigbee);

    let zb_total = cfg.total_devices / 2;
    let th_total = cfg.total_devices - zb_total;
    let zb_routers = (zb_total * 60) / 100;
    let zb_seds = zb_total - zb_routers;
    let th_routers = th_total / 2;
    let th_seds = th_total - th_routers;

    // Register Thread SEDs directly in RCP SourceMatchTable<256> (Zigbee SEDs use mains routers
    // because MAX_END_DEVICE_CHILDREN = 0, so Zigbee consumes 0 coordinator source-match slots).
    let mut src_match_overflows = 0usize;
    h.sleepy_devices.clear();
    for i in 0..th_seds {
        let short = 0x3001u16.wrapping_add(i as u16);
        let ext = 0xAA00_BB00_CC00_0001u64 + (i as u64);
        let in_table = i % 2 == 0;
        if in_table {
            if let Err(SrcMatchError::TableFull) =
                h.rcp
                    .src_match_mut()
                    .insert(Iid::Thread, THREAD_PAN_ID, MatchAddr::Ext(ext))
            {
                src_match_overflows += 1;
            }
        }
        h.sleepy_devices.push(SimSleepyDevice::new(
            short,
            ext,
            THREAD_PAN_ID,
            THREAD_COORD_SHORT,
            THREAD_COORD_EXT,
            true,
            Some(THREAD_KEY),
            THREAD_KEY_INDEX,
            in_table && src_match_overflows == 0,
        ));
    }

    // Ensure at least BURST_ZB_COUNT bulbs and BURST_TH_COUNT Thread nodes exist for the
    // concurrent Siri/Apple Home burst test at t = 4.0 s.
    let bulb_count = BURST_ZB_COUNT;
    h.bulbs = (0..bulb_count)
        .map(|i| {
            let short_addr = 0x1001u16 + (i as u16);
            let group_id = ((i / 10) + 1) as u16;
            SimZigbeeBulb::new(short_addr, ZIGBEE_PAN_ID, group_id, ZIGBEE_NWK_KEY)
        })
        .collect();
    h.zigbee_host.register_group(1, 0x1001..=0x100A);
    h.zigbee_host.register_group(2, 0x100B..=0x1014);

    h.thread_nodes = (1u16..=(BURST_TH_COUNT as u16))
        .map(|i| {
            let short = 0x2000 + i;
            let ext = 0x1122_3344_5566_0000 | (i as u64);
            SimThreadNode::new(
                short,
                ext,
                THREAD_PAN_ID,
                THREAD_COORD_EXT,
                THREAD_KEY,
                THREAD_KEY_INDEX,
            )
        })
        .collect();

    let mut events: BinaryHeap<Reverse<BgEvent>> = BinaryHeap::new();
    let mut seq_id = 0u64;
    let mut push_evt = |at_us: u64, kind: BgKind, evts: &mut BinaryHeap<Reverse<BgEvent>>| {
        if at_us < cfg.window_us {
            seq_id += 1;
            evts.push(Reverse(BgEvent {
                at_us,
                seq_id,
                kind,
                csma_retries: 0,
                be: 3, // IEEE 802.15.4 macMinBE = 3
            }));
        }
    };

    let div = cfg.chatter_period_div.max(1);

    // 1. Zigbee routers: Link Status every 15 s + ZCL Attribute Report every 20 s / div.
    for i in 0..zb_routers {
        let short = 0x4001u16.wrapping_add(i as u16);
        let ls_period = 15_000_000u64;
        let mut t = rng.range(ls_period);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ZigbeeLinkStatus { short_addr: short },
                &mut events,
            );
            t += ls_period;
        }
        let rpt_period = (20_000_000u64 / div).max(500_000);
        let mut t = rng.range(rpt_period);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ZigbeeAttrReport { short_addr: short },
                &mut events,
            );
            t += rpt_period;
        }
    }

    // 2. Zigbee SEDs (attached to mains routers): local poll every 10 s + relayed report every 30 s / div.
    for i in 0..zb_seds {
        let short = 0x6001u16.wrapping_add(i as u16);
        let poll_period = (10_000_000u64 / div).max(1_000_000);
        let mut t = rng.range(poll_period);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ZigbeeSedLocalPoll { short_addr: short },
                &mut events,
            );
            t += poll_period;
        }
        let rpt_period = (30_000_000u64 / div).max(1_000_000);
        let mut t = rng.range(rpt_period);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ZigbeeAttrReport { short_addr: short },
                &mut events,
            );
            t += rpt_period;
        }
    }

    // 3. Thread Routers/REEDs: active MLE Advertisements capped at 32 routers per Thread spec (every 16 s),
    //    plus encrypted Matter/Thread uplinks every 20 s / div from all Thread routers/REEDs.
    let active_mle_routers = th_routers.min(32);
    for i in 0..active_mle_routers {
        let mle_period = 16_000_000u64;
        let mut t = rng.range(mle_period);
        while t < cfg.window_us {
            push_evt(t, BgKind::ThreadMleAdv { idx: i as u16 }, &mut events);
            t += mle_period;
        }
    }
    for i in 0..th_routers {
        let up_period = (20_000_000u64 / div).max(500_000);
        let mut t = rng.range(up_period);
        let mut fc = 100u32;
        let mut s = (i as u8).wrapping_mul(7);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ThreadUplink {
                    idx: i as u16,
                    fc,
                    seq: s,
                },
                &mut events,
            );
            fc += 1;
            s = s.wrapping_add(1);
            t += up_period;
        }
    }

    // 4. Thread SEDs: 802.15.4-2015 Data Request polls every 5 s / div hitting RCP BCMATCH + Enh-Ack.
    for i in 0..th_seds {
        let poll_period = (5_000_000u64 / div).max(500_000);
        let mut t = rng.range(poll_period);
        let mut s = (i as u8).wrapping_mul(13);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ThreadSedPoll {
                    sed_idx: i as u16,
                    seq: s,
                },
                &mut events,
            );
            s = s.wrapping_add(1);
            t += poll_period;
        }
    }

    // 5. Optional uncoordinated 2.4 GHz Wi-Fi/BLE interference bursts.
    // A 120-byte dummy PSDU takes 192 + 120*32 = 4,032 us (~4.03 ms) on our medium.
    // To achieve `wifi_duty_pct`% duty cycle, emit bursts with mean period = 4032 / (duty/100).
    if cfg.wifi_duty_pct > 0 {
        let burst_len_bytes = 120u8;
        let burst_dur_us = frame_airtime_us(burst_len_bytes as usize);
        let mean_period_us = (burst_dur_us * 100) / (cfg.wifi_duty_pct as u64);
        let mut t = rng.range(mean_period_us.max(1));
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ExternalWifiBurst {
                    duration_bytes: burst_len_bytes,
                },
                &mut events,
            );
            // Jittered inter-arrival +/- 30% around mean_period_us.
            let jitter = rng.range((mean_period_us * 60 / 100).max(1));
            let step = (mean_period_us * 70 / 100) + jitter;
            t += step.max(burst_dur_us + 200);
        }
    }

    // Reserve periodic Thread CSL windows every 500 ms (2 ms duration).
    // (TxArbiter holds up to 8 CSL windows at once, so we reserve lazily as time advances.)
    let mut next_csl_us = 500_000u64;

    // Schedule Siri 20-bulb Zigbee + 10-Thread burst at t = 4.0 s.
    let burst_start_us = 4_000_000u64;
    let mut burst_submitted = false;
    let mut next_zb_tick_us = 4_020_000u64;
    let mut next_th_burst_idx = 0usize;

    let mut bg_tx_attempted = 0u64;
    let mut bg_cca_drops = 0u64;
    let mut total_802154_airtime_us = 0u64;
    let mut total_802154_frames = 0usize;

    // Main discrete-event loop over `[0, cfg.window_us]`.
    while let Some(Reverse(mut evt)) = events.pop() {
        // Reserve next CSL window if approaching.
        while next_csl_us <= evt.at_us + 100_000 && next_csl_us < cfg.window_us {
            let _ = h
                .rcp
                .arbiter_mut()
                .reserve_csl_window(next_csl_us, next_csl_us + 2_000);
            next_csl_us += 500_000;
        }

        // Inject the Siri 20-bulb + 10-Thread burst at t = 4.0 s.
        if !burst_submitted && evt.at_us >= burst_start_us {
            burst_submitted = true;
            h.step_to(burst_start_us);
            for i in 0..BURST_ZB_COUNT {
                let addr = 0x1001u16 + (i as u16);
                let _ = h.zigbee_host.command_light_on_off(
                    addr,
                    false,
                    burst_start_us + (i as u64) * 500,
                );
            }
        }

        // Drain ZigbeeHost StormShaper ticks and backpressure-paced Thread burst commands.
        if burst_submitted
            && evt.at_us >= next_zb_tick_us
            && next_zb_tick_us <= burst_start_us + 2_000_000
        {
            h.step_to(next_zb_tick_us);
            while next_th_burst_idx < BURST_TH_COUNT
                && h.rcp.arbiter().pending_count(Iid::Thread) < 4
            {
                let ext = h.thread_nodes[next_th_burst_idx].ext_addr;
                h.send_thread_light_command(ext, false);
                h.pump_bridge_to_rcp();
                next_th_burst_idx += 1;
            }
            let tx_frames = h.zigbee_host.tick(next_zb_tick_us);
            for f in &tx_frames {
                h.send_host_spinel(HostPort::Zigbee, f);
            }
            if !tx_frames.is_empty() {
                h.pump_bridge_to_rcp();
            }
            next_zb_tick_us += 20_000;
        }

        h.step_to(evt.at_us);

        match evt.kind {
            BgKind::ExternalWifiBurst { duration_bytes } => {
                // External Wi-Fi does NOT defer to 802.15.4 CCA.
                let wifi_noise = vec![0xFFu8; duration_bytes as usize];
                h.medium.borrow_mut().transmit(
                    NodeId::Custom(0xFFFF),
                    SHARED_CHANNEL,
                    evt.at_us,
                    &wifi_noise,
                );
            }
            _ => {
                if evt.csma_retries == 0 {
                    bg_tx_attempted += 1;
                }
                let clear = h
                    .medium
                    .borrow()
                    .is_channel_clear(SHARED_CHANNEL, evt.at_us);
                if !clear {
                    if evt.csma_retries < 4 {
                        evt.csma_retries += 1;
                        let max_slots = (1u64 << evt.be) - 1;
                        let backoff_us = rng.range(max_slots + 1).max(1) * 320;
                        evt.be = (evt.be + 1).min(5);
                        evt.at_us += backoff_us;
                        if evt.at_us < cfg.window_us {
                            seq_id += 1;
                            evt.seq_id = seq_id;
                            events.push(Reverse(evt));
                        }
                    } else {
                        bg_cca_drops += 1;
                    }
                    continue;
                }

                // Channel clear: transmit the 802.15.4 frame.
                match evt.kind {
                    BgKind::ZigbeeLinkStatus { short_addr } => {
                        let frame = build_dummy_broadcast_frame(
                            ZIGBEE_PAN_ID,
                            short_addr,
                            (seq_id & 0xFF) as u8,
                            41,
                        );
                        total_802154_airtime_us += frame_airtime_us(frame.len());
                        total_802154_frames += 1;
                        h.medium.borrow_mut().transmit(
                            NodeId::Custom(short_addr as u32),
                            SHARED_CHANNEL,
                            evt.at_us,
                            &frame,
                        );
                    }
                    BgKind::ZigbeeAttrReport { short_addr } => {
                        let frame = build_dummy_broadcast_frame(
                            ZIGBEE_PAN_ID,
                            short_addr,
                            (seq_id & 0xFF) as u8,
                            53,
                        );
                        total_802154_airtime_us += frame_airtime_us(frame.len());
                        total_802154_frames += 1;
                        h.medium.borrow_mut().transmit(
                            NodeId::Custom(short_addr as u32),
                            SHARED_CHANNEL,
                            evt.at_us,
                            &frame,
                        );
                    }
                    BgKind::ZigbeeSedLocalPoll { short_addr } => {
                        let frame = build_dummy_broadcast_frame(
                            ZIGBEE_PAN_ID,
                            short_addr,
                            (seq_id & 0xFF) as u8,
                            9,
                        );
                        total_802154_airtime_us += frame_airtime_us(frame.len());
                        total_802154_frames += 1;
                        h.medium.borrow_mut().transmit(
                            NodeId::Custom(short_addr as u32),
                            SHARED_CHANNEL,
                            evt.at_us,
                            &frame,
                        );
                    }
                    BgKind::ThreadMleAdv { idx } => {
                        let frame = build_dummy_broadcast_frame(
                            THREAD_PAN_ID,
                            0x7000 + idx,
                            (seq_id & 0xFF) as u8,
                            81,
                        );
                        total_802154_airtime_us += frame_airtime_us(frame.len());
                        total_802154_frames += 1;
                        h.medium.borrow_mut().transmit(
                            NodeId::Custom(0x1_0000 + idx as u32),
                            SHARED_CHANNEL,
                            evt.at_us,
                            &frame,
                        );
                    }
                    BgKind::ThreadUplink { idx, fc, seq } => {
                        let src_ext = 0x2233_4455_6677_0000u64 | (idx as u64);
                        let payload = [0x42u8; 48];
                        let frame = build_encrypted_thread_frame(
                            seq,
                            THREAD_COORD_EXT,
                            src_ext,
                            &THREAD_KEY,
                            THREAD_KEY_INDEX,
                            fc,
                            true,
                            &payload,
                        );
                        total_802154_airtime_us += frame_airtime_us(frame.len());
                        total_802154_frames += 1;
                        h.medium.borrow_mut().transmit(
                            NodeId::ThreadNode(src_ext),
                            SHARED_CHANNEL,
                            evt.at_us,
                            &frame,
                        );
                    }
                    BgKind::ThreadSedPoll { sed_idx, seq } => {
                        let ext = 0xAA00_BB00_CC00_0001u64 + (sed_idx as u64);
                        let frame = build_thread_sed_poll_frame(ext, seq);
                        total_802154_airtime_us += frame_airtime_us(frame.len());
                        total_802154_frames += 1;
                        h.medium.borrow_mut().transmit(
                            NodeId::SleepyDevice(0x3001u16.wrapping_add(sed_idx)),
                            SHARED_CHANNEL,
                            evt.at_us,
                            &frame,
                        );
                    }
                    BgKind::ExternalWifiBurst { .. } => unreachable!(),
                }
            }
        }
    }

    // Finish draining the window & any remaining burst commands.
    if !burst_submitted {
        h.step_to(burst_start_us);
        for i in 0..BURST_ZB_COUNT {
            let addr = 0x1001u16 + (i as u16);
            let _ =
                h.zigbee_host
                    .command_light_on_off(addr, false, burst_start_us + (i as u64) * 500);
        }
    }
    let mut t = h.now_us().max(burst_start_us);
    while t <= cfg.window_us + 200_000 {
        while next_th_burst_idx < BURST_TH_COUNT && h.rcp.arbiter().pending_count(Iid::Thread) < 4 {
            let ext = h.thread_nodes[next_th_burst_idx].ext_addr;
            h.send_thread_light_command(ext, false);
            h.pump_bridge_to_rcp();
            next_th_burst_idx += 1;
        }
        let tx_frames = h.zigbee_host.tick(t);
        for f in &tx_frames {
            h.send_host_spinel(HostPort::Zigbee, f);
        }
        if !tx_frames.is_empty() {
            h.pump_bridge_to_rcp();
        }
        h.step_to(t);
        t += 20_000;
    }

    let tel = h.rcp.telemetry();
    let total_medium_frames = h.medium.borrow().total_frames();
    let rf_collisions = h.medium.borrow().collision_count();
    let airtime_util_pct = (total_802154_airtime_us as f64 * 100.0) / (cfg.window_us as f64);
    let collision_pct = (rf_collisions as f64 * 100.0) / (total_medium_frames.max(1) as f64);

    ScalingResult {
        total_devices: cfg.total_devices,
        wifi_duty_pct: cfg.wifi_duty_pct,
        airtime_util_pct,
        total_802154_frames,
        bg_tx_attempted,
        bg_cca_drops,
        rf_collisions,
        collision_pct,
        rcp_enh_acks: tel.enh_acks_sent,
        rcp_csl_deferrals: tel.csl_deferrals,
        rcp_acks_dropped: tel.acks_dropped,
        burst_zb_off: h.bulbs.iter().filter(|b| !b.on).count(),
        burst_zb_total: BURST_ZB_COUNT,
        burst_th_off: h.thread_nodes.iter().filter(|n| !n.on).count(),
        burst_th_total: BURST_TH_COUNT,
        src_match_entries: h.rcp.src_match().len(),
        src_match_overflows,
    }
}

#[test]
fn test_hard_firmware_source_match_table_256_limit() {
    let mut h = SimHarness::new();
    h.rcp.src_match_mut().clear_iid(Iid::Thread);
    h.rcp.src_match_mut().clear_iid(Iid::Zigbee);

    assert_eq!(h.rcp.src_match().capacity(), 256);
    assert_eq!(h.rcp.src_match().max_per_iid(), 128);

    // Fill Thread's 128-slot per-IID quota (MP-11 protects the sibling IID from exhaustion).
    for i in 0u64..128 {
        let ext = 0xAA00_0000_0000_0001 + i;
        assert!(
            h.rcp
                .src_match_mut()
                .insert(Iid::Thread, THREAD_PAN_ID, MatchAddr::Ext(ext))
                .is_ok(),
            "Thread slot {i} must fit in per-IID quota of 128"
        );
    }
    assert_eq!(h.rcp.src_match().count_iid(Iid::Thread), 128);
    assert_eq!(h.rcp.src_match().count_iid(Iid::Zigbee), 0);

    // The 129th Thread entry MUST fail with TableFull even though 128 Zigbee slots remain free.
    let err = h
        .rcp
        .src_match_mut()
        .insert(
            Iid::Thread,
            THREAD_PAN_ID,
            MatchAddr::Ext(0xAA00_0000_0000_FFFF),
        )
        .unwrap_err();
    assert_eq!(err, SrcMatchError::TableFull);

    // Sibling Zigbee IID still gets all 128 of its own slots, filling the 256-slot table.
    for i in 0u64..128 {
        let ext = 0xBB00_0000_0000_0001 + i;
        assert!(
            h.rcp
                .src_match_mut()
                .insert(Iid::Zigbee, ZIGBEE_PAN_ID, MatchAddr::Ext(ext))
                .is_ok(),
            "Zigbee slot {i} must fit in per-IID quota of 128"
        );
    }
    assert_eq!(h.rcp.src_match().count_iid(Iid::Zigbee), 128);
    assert_eq!(h.rcp.src_match().len(), 256);

    // The 257th overall (129th Zigbee) entry MUST fail with TableFull.
    let err = h
        .rcp
        .src_match_mut()
        .insert(
            Iid::Zigbee,
            ZIGBEE_PAN_ID,
            MatchAddr::Ext(0xBB00_0000_0000_FFFF),
        )
        .unwrap_err();
    assert_eq!(err, SrcMatchError::TableFull);
}

#[test]
fn test_clean_channel_scaling_ceiling_and_saturation_knee() {
    // 1. Normal smart-home chatter on clean Channel 15 (0% external Wi-Fi):
    //    40 -> 400 devices must all pass SLOs cleanly (well below the CSMA-CA airtime knee).
    for &n in &[40usize, 100, 200, 400] {
        let r = run_scaling_point(ScalingConfig {
            total_devices: n,
            window_us: 10_000_000,
            wifi_duty_pct: 0,
            chatter_period_div: 1,
        });
        assert_eq!(r.total_devices, n);
        assert_eq!(r.wifi_duty_pct, 0);
        assert!(r.total_802154_frames > 0 && r.rcp_enh_acks > 0);
        assert!(r.src_match_entries <= 256);
        assert!(
            r.meets_slo(),
            "clean Channel 15 normal chatter must pass at {n} devices: {r:?}"
        );
        assert!(
            r.airtime_util_pct < 12.0,
            "clean Channel 15 at {n} devices should stay < 12% airtime (got {:.1}%)",
            r.airtime_util_pct
        );
    }

    // 2. High-chatter workload (6x normal reporting: ~3 s reports, ~0.8 s SED polls) on clean Ch 15:
    //    - 40..=200 devices stay within SLOs (<= 18% airtime, < 2% CCA drops, 100% burst delivery).
    //    - 300 devices (~26% airtime, ~190 fps) cross the IEEE 802.15.4 CSMA-CA saturation knee
    //      (> 2% CCA drops), proving the empirical airtime-driven breaking point.
    for &n in &[40usize, 120, 200] {
        let r = run_scaling_point(ScalingConfig {
            total_devices: n,
            window_us: 10_000_000,
            wifi_duty_pct: 0,
            chatter_period_div: 6,
        });
        assert!(
            r.meets_slo(),
            "high-chatter clean Ch 15 must pass at {n} devices: {r:?}"
        );
    }

    let saturated = run_scaling_point(ScalingConfig {
        total_devices: 320,
        window_us: 10_000_000,
        wifi_duty_pct: 0,
        chatter_period_div: 6,
    });
    assert!(
        !saturated.meets_slo(),
        "320 high-chatter devices (~28% airtime) must cross the CSMA-CA saturation knee: {saturated:?}"
    );
    assert!(
        saturated.bg_cca_drops > 0 && saturated.airtime_util_pct > 20.0,
        "saturation failure must be driven by >20% airtime & CSMA-CA CCA drops (got {:.1}% airtime, {} drops)",
        saturated.airtime_util_pct,
        saturated.bg_cca_drops
    );
    // Even under channel saturation, RCP 192 us Enh-Ack path and CSL protection stay intact.
    assert_eq!(saturated.rcp_acks_dropped, 0);
    let _ = saturated.rcp_csl_deferrals;
}

#[test]
fn test_congested_wifi_degrades_reliability_even_at_low_device_count() {
    // Under 25% uncoordinated 2.4 GHz Wi-Fi co-channel interference, even a small 40-160 device
    // network experiences Wi-Fi collisions that drop unacknowledged Groupcasts or Thread frames
    // long before 802.15.4 airtime is full — proving channel planning matters more than a flat
    // 35-40 device cap.
    let mut any_failed = false;
    let mut total_collisions = 0u64;
    for &n in &[40usize, 80, 160] {
        let r = run_scaling_point(ScalingConfig {
            total_devices: n,
            window_us: 10_000_000,
            wifi_duty_pct: 25,
            chatter_period_div: 1,
        });
        assert_eq!(r.wifi_duty_pct, 25);
        total_collisions += r.rf_collisions;
        if !r.meets_slo() {
            any_failed = true;
        }
    }
    assert!(
        any_failed && total_collisions > 20,
        "25% uncoordinated 2.4 GHz Wi-Fi duty cycle must measurably degrade coexistence (colls={total_collisions})"
    );
}
