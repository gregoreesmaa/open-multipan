// SPDX-License-Identifier: MIT OR Apache-2.0
//! Self-contained release-mode micro-benchmark suite (no external benchmark framework) for Open-MultiPAN hot paths.
//!
//! Invoked via `cargo run --release -p virtual-rf-sim -- --bench`.

use std::hint::black_box;
use std::time::Instant;

use esp32s3_bridge::{DualCdcBridge, HdlcEncoder, HostPort};
use ieee802154_core::aes_ccm::{build_nonce, ccm_star_encrypt_with_cipher, Aes128, SecurityLevel};
use ieee802154_core::crc::ieee802154_fcs;
use ieee802154_core::frame::{
    build_frame, parse_header_prefix, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
    FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use multipan_rcp::{HalError, MatchAddr, MultipanRcp, RadioHal, SourceMatchTable};
use zigbee_host::aps_zcl::build_aps_ack;
use zigbee_host::{
    encrypt_nwk_frame_with_cipher, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    StormShaper, StormShaperConfig, ZigbeeHost, ZigbeeHostConfig, CLUSTER_ON_OFF,
};

use crate::devices::{build_encrypted_thread_frame, SimThreadHost};
use crate::medium::{frame_airtime_us, NodeId, VirtualRfMedium};
use crate::scenarios::{
    SHARED_CHANNEL, THREAD_COORD_EXT, THREAD_COORD_SHORT, THREAD_CSL_PERIOD,
    THREAD_CSL_PHASE_REF_US, THREAD_KEY, THREAD_KEY_INDEX, THREAD_PAN_ID, ZIGBEE_COORD_EXT,
    ZIGBEE_NWK_KEY, ZIGBEE_PAN_ID,
};

struct BenchRadioHal {
    now_us: u64,
    channel: u8,
    tx_power_dbm: i8,
}

impl BenchRadioHal {
    fn new(channel: u8) -> Self {
        Self {
            now_us: 0,
            channel,
            tx_power_dbm: 0,
        }
    }
}

impl RadioHal for BenchRadioHal {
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
        true
    }

    fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
        black_box(frame);
        Ok(())
    }

    fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
        black_box((tx_time_us, frame));
        Ok(())
    }
}

struct BenchRow {
    name: &'static str,
    iters: usize,
    primary: String,
    secondary: String,
}

fn bench_crc16_ccitt() -> BenchRow {
    const ITERS: usize = 2_000_000;
    const WARMUP: usize = ITERS / 10;

    let mut data = [0u8; 64];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(0x5A);
    }

    let mut acc = 0u16;
    for _ in 0..WARMUP {
        acc ^= ieee802154_fcs(black_box(&data));
    }
    black_box(acc);

    let t0 = Instant::now();
    for _ in 0..ITERS {
        acc ^= ieee802154_fcs(black_box(&data));
    }
    let elapsed = t0.elapsed();
    black_box(acc);

    let ns_per_op = elapsed.as_secs_f64() * 1e9 / (ITERS as f64);
    let mb_per_s = (64.0 * ITERS as f64) / (elapsed.as_secs_f64() * 1e6);

    BenchRow {
        name: "1. crc16_ccitt (64B)",
        iters: ITERS,
        primary: format!("{ns_per_op:>8.2} ns/op"),
        secondary: format!("{mb_per_s:>9.1} MB/s"),
    }
}

fn bench_aes_ccm_encrypt() -> BenchRow {
    const ITERS: usize = 200_000;
    const WARMUP: usize = ITERS / 10;

    let aes = Aes128::new(&THREAD_KEY);
    let aad = [0xA5u8; 30];
    let orig_payload = [0x5Au8; 18]; // 30B AAD + 18B payload = 48B Enh-Ack
    let mut payload = orig_payload;
    let mut mic = [0u8; 4];

    for i in 0..WARMUP {
        payload.copy_from_slice(&orig_payload);
        let nonce = build_nonce(THREAD_COORD_EXT, i as u32, SecurityLevel::EncMic32);
        let _ = ccm_star_encrypt_with_cipher(
            black_box(&aes),
            black_box(&nonce),
            black_box(&aad),
            black_box(&mut payload),
            SecurityLevel::EncMic32,
            black_box(&mut mic),
        );
    }
    black_box((payload, mic));

    let t0 = Instant::now();
    for i in 0..ITERS {
        payload.copy_from_slice(&orig_payload);
        let nonce = build_nonce(THREAD_COORD_EXT, i as u32, SecurityLevel::EncMic32);
        let _ = ccm_star_encrypt_with_cipher(
            black_box(&aes),
            black_box(&nonce),
            black_box(&aad),
            black_box(&mut payload),
            SecurityLevel::EncMic32,
            black_box(&mut mic),
        );
    }
    let elapsed = t0.elapsed();
    black_box((payload, mic));

    let ns_per_op = elapsed.as_secs_f64() * 1e9 / (ITERS as f64);
    let frames_per_s = 1e9 / ns_per_op;

    BenchRow {
        name: "2. aes_ccm_encrypt (48B Enh-Ack, pre-expanded Aes128)",
        iters: ITERS,
        primary: format!("{ns_per_op:>8.1} ns/op"),
        secondary: format!("{frames_per_s:>9.0} frames/s"),
    }
}

fn bench_source_match_table() -> BenchRow {
    const ITERS: usize = 2_000_000;
    const WARMUP: usize = ITERS / 10;

    let mut table: SourceMatchTable<256> = SourceMatchTable::new();
    for i in 0u16..100 {
        table
            .insert(Iid::Thread, THREAD_PAN_ID, MatchAddr::Short(0x3000 + i))
            .expect("insert short");
        table
            .insert(
                Iid::Thread,
                THREAD_PAN_ID,
                MatchAddr::Ext(0xAA00_BB00_CC00_0000 | (i as u64)),
            )
            .expect("insert ext");
    }
    assert_eq!(table.len(), 200);

    let mut hits = 0usize;
    for i in 0..WARMUP {
        let idx = (i % 100) as u16;
        let hit = if (i & 1) == 0 {
            table.contains(
                Iid::Thread,
                THREAD_PAN_ID,
                black_box(MatchAddr::Short(0x3000 + idx)),
            )
        } else {
            table.contains(
                Iid::Thread,
                THREAD_PAN_ID,
                black_box(MatchAddr::Ext(0xAA00_BB00_CC00_0000 | (idx as u64))),
            )
        };
        let miss = table.contains(
            Iid::Thread,
            THREAD_PAN_ID,
            black_box(MatchAddr::Short(0x9000 + idx)),
        );
        hits += usize::from(hit) + usize::from(miss);
    }
    black_box(hits);

    let t0 = Instant::now();
    for i in 0..ITERS {
        let idx = (i % 100) as u16;
        let hit = if (i & 1) == 0 {
            table.contains(
                Iid::Thread,
                THREAD_PAN_ID,
                black_box(MatchAddr::Short(0x3000 + idx)),
            )
        } else {
            table.contains(
                Iid::Thread,
                THREAD_PAN_ID,
                black_box(MatchAddr::Ext(0xAA00_BB00_CC00_0000 | (idx as u64))),
            )
        };
        let miss = table.contains(
            Iid::Thread,
            THREAD_PAN_ID,
            black_box(MatchAddr::Short(0x9000 + idx)),
        );
        hits += usize::from(hit) + usize::from(miss);
    }
    let elapsed = t0.elapsed();
    black_box(hits);

    // Each loop iteration executes 2 lookups (1 hit + 1 miss).
    let total_lookups = (ITERS * 2) as f64;
    let ns_per_op = elapsed.as_secs_f64() * 1e9 / total_lookups;

    BenchRow {
        name: "3. SourceMatchTable::contains (200 entries, hit/miss avg)",
        iters: ITERS * 2,
        primary: format!("{ns_per_op:>8.2} ns/op"),
        secondary: "O(1) open-addressing".to_string(),
    }
}

fn bench_bcmatch_enh_ack_isr() -> BenchRow {
    const ITERS: usize = 100_000;
    const WARMUP: usize = ITERS / 10;

    let hal = BenchRadioHal::new(SHARED_CHANNEL);
    let mut rcp = MultipanRcp::new(hal);
    let mut host = SimThreadHost::new(
        THREAD_PAN_ID,
        THREAD_COORD_SHORT,
        THREAD_COORD_EXT,
        SHARED_CHANNEL,
        THREAD_KEY,
        THREAD_KEY_INDEX,
    );

    for sp in host.init_spinel_frames() {
        rcp.handle_spinel_frame(&sp).expect("init spinel");
    }
    let sec_sp = host.set_security_key_spinel(1);
    let csl_sp = host.set_csl_config_spinel(THREAD_CSL_PERIOD, THREAD_CSL_PHASE_REF_US);
    let src_ext = 0x1122_3344_5566_0001u64;
    let match_sp = host.insert_src_match_ext(src_ext);
    rcp.handle_spinel_frame(&sec_sp).expect("sec key");
    rcp.handle_spinel_frame(&csl_sp).expect("csl cfg");
    rcp.handle_spinel_frame(&match_sp).expect("src match");

    let frame = build_encrypted_thread_frame(
        0x42,
        THREAD_COORD_EXT,
        src_ext,
        &THREAD_KEY,
        THREAD_KEY_INDEX,
        100,
        true,
        b"thread-mle-child-update",
    );
    let body = &frame[..frame.len() - 2];
    let prefix_len = parse_header_prefix(body)
        .expect("valid header prefix")
        .header_len
        .min(body.len());
    let prefix = &frame[..prefix_len];
    let airtime_us = frame_airtime_us(frame.len());

    let mut t_us = 10_000u64;
    for _ in 0..WARMUP {
        rcp.hal_mut().now_us = t_us + 512;
        let _ = black_box(rcp.on_header_prefix(black_box(prefix), t_us, Some(frame.len())));
        let rx_end_us = t_us + airtime_us;
        rcp.hal_mut().now_us = rx_end_us;
        let _ = black_box(rcp.on_frame_received(black_box(&frame), rx_end_us));
        t_us += 5_000;
    }

    let before_acks = rcp.telemetry().enh_acks_sent;
    let t0 = Instant::now();
    for _ in 0..ITERS {
        rcp.hal_mut().now_us = t_us + 512;
        let _ = black_box(rcp.on_header_prefix(black_box(prefix), t_us, Some(frame.len())));
        let rx_end_us = t_us + airtime_us;
        rcp.hal_mut().now_us = rx_end_us;
        let _ = black_box(rcp.on_frame_received(black_box(&frame), rx_end_us));
        t_us += 5_000;
    }
    let elapsed = t0.elapsed();
    assert_eq!(
        rcp.telemetry().enh_acks_sent - before_acks,
        ITERS as u64,
        "every BCMATCH -> EOF iteration must emit an Enh-Ack"
    );

    let ns_per_op = elapsed.as_secs_f64() * 1e9 / (ITERS as f64);
    let frames_per_s = 1e9 / ns_per_op;

    BenchRow {
        name: "4. BCMATCH -> Enh-Ack ISR path (host CPU)",
        iters: ITERS,
        primary: format!("{ns_per_op:>8.1} ns/op"),
        secondary: format!("{frames_per_s:>9.0} frames/s"),
    }
}

fn bench_dual_cdc_bridge_roundtrip() -> BenchRow {
    const ITERS: usize = 200_000;
    const WARMUP: usize = ITERS / 10;

    let mut bridge: DualCdcBridge<4096, 4096, 512> = DualCdcBridge::new();
    bridge.on_control_line_state(HostPort::Thread, true, true);

    // 64-byte Spinel IID 0 frame (header byte 0x81 = FLAG|IID0|TID1).
    let mut payload = [0x33u8; 64];
    payload[0] = 0x81;
    let mut tx_wire = [0u8; 256];
    let mut radio_wire = [0u8; 256];
    let mut rx_wire = [0u8; 256];

    let mut total_rx = 0usize;
    for _ in 0..WARMUP {
        let n = HdlcEncoder::encode(black_box(&payload), &mut tx_wire).expect("encode");
        bridge.feed_host_bytes(HostPort::Thread, &tx_wire[..n]);
        let (_, rn) = bridge
            .poll_radio_tx_hdlc(&mut radio_wire)
            .expect("poll radio")
            .expect("frame present");
        bridge.feed_radio_bytes(&radio_wire[..rn]);
        let hn = bridge
            .poll_host_rx_hdlc(HostPort::Thread, &mut rx_wire)
            .expect("poll host")
            .expect("rx present");
        total_rx += hn;
    }
    black_box(total_rx);

    let t0 = Instant::now();
    for _ in 0..ITERS {
        let n = HdlcEncoder::encode(black_box(&payload), &mut tx_wire).expect("encode");
        bridge.feed_host_bytes(HostPort::Thread, &tx_wire[..n]);
        let (_, rn) = bridge
            .poll_radio_tx_hdlc(&mut radio_wire)
            .expect("poll radio")
            .expect("frame present");
        bridge.feed_radio_bytes(&radio_wire[..rn]);
        let hn = bridge
            .poll_host_rx_hdlc(HostPort::Thread, &mut rx_wire)
            .expect("poll host")
            .expect("rx present");
        total_rx += hn;
    }
    let elapsed = t0.elapsed();
    black_box(total_rx);

    let ns_per_op = elapsed.as_secs_f64() * 1e9 / (ITERS as f64);
    let frames_per_s = 1e9 / ns_per_op;

    BenchRow {
        name: "5. DualCdcBridge HDLC+SPSC roundtrip (64B)",
        iters: ITERS,
        primary: format!("{ns_per_op:>8.1} ns/op"),
        secondary: format!("{frames_per_s:>9.0} frames/s"),
    }
}

fn bench_storm_shaper_20_bulb_burst() -> BenchRow {
    const ITERS: usize = 50_000;
    const WARMUP: usize = ITERS / 10;
    const NUM_GROUPS: u16 = 16;

    let mut shaper = StormShaper::new(StormShaperConfig::default());
    for g in 0..NUM_GROUPS {
        let base = 0x1001u16 + g * 0x0100;
        shaper.register_group(g + 1, base..=(base + 19));
    }

    let mut t_us = 10_000u64;
    let mut target_on = false;
    let mut emitted = 0usize;

    for iter in 0..WARMUP {
        let base = 0x1001u16 + ((iter % NUM_GROUPS as usize) as u16) * 0x0100;
        for i in 0u16..20 {
            shaper.enqueue_light_on_off(base + i, target_on, t_us + (i as u64) * 2_000);
        }
        let txs = shaper.tick(t_us + 120_000);
        emitted += txs.len();
        target_on = !target_on;
        t_us += 200_000;
    }
    black_box(emitted);

    let t0 = Instant::now();
    for iter in 0..ITERS {
        let base = 0x1001u16 + ((iter % NUM_GROUPS as usize) as u16) * 0x0100;
        for i in 0u16..20 {
            shaper.enqueue_light_on_off(base + i, target_on, t_us + (i as u64) * 2_000);
        }
        let txs = shaper.tick(t_us + 120_000);
        emitted += black_box(txs.len());
        target_on = !target_on;
        t_us += 200_000;
    }
    let elapsed = t0.elapsed();
    black_box(emitted);
    assert_eq!(
        shaper.stats().coalesced_groupcasts,
        (WARMUP + ITERS) as u64,
        "every 20-bulb burst must coalesce into exactly 1 Groupcast"
    );

    let ns_per_burst = elapsed.as_secs_f64() * 1e9 / (ITERS as f64);
    let ns_per_cmd = ns_per_burst / 20.0;

    BenchRow {
        name: "6. StormShaper 20-bulb Groupcast burst (16 groups)",
        iters: ITERS,
        primary: format!("{ns_per_burst:>8.1} ns/burst"),
        secondary: format!("{ns_per_cmd:>8.1} ns/cmd"),
    }
}

fn bench_virtual_rf_medium_1000_frame_soak() -> BenchRow {
    const FRAMES_PER_SOAK: usize = 1_000;
    const ITERS: usize = 50;
    const WARMUP: usize = 5;

    let sample_frame = build_encrypted_thread_frame(
        1,
        THREAD_COORD_EXT,
        0x1122_3344_5566_0001,
        &THREAD_KEY,
        THREAD_KEY_INDEX,
        1,
        true,
        b"soak-payload-01234567",
    );

    let receivers = [
        (NodeId::Rcp, SHARED_CHANNEL),
        (NodeId::ZigbeeBulb(0x1001), 20),
        (NodeId::ThreadNode(0x1122_3344_5566_0001), 25),
    ];

    let run_soak = || -> (usize, u64) {
        let mut m = VirtualRfMedium::with_capacity(1024);
        let mut bc_scratch = Vec::with_capacity(16);
        let mut done_scratch = Vec::with_capacity(16);
        let mut delivered = 0usize;
        let mut t = 1_000u64;

        // Interleave overlapping/multi-channel transmissions (channels 15, 20, 25, 15)
        // staggered every 1,200 us so channels 20/25 deliver cleanly without collisions
        // while consecutive channel 15 frames overlap to exercise collision detection.
        for i in 0..FRAMES_PER_SOAK {
            let ch = match i % 4 {
                0 => SHARED_CHANNEL,
                1 => 20,
                2 => 25,
                _ => SHARED_CHANNEL,
            };
            m.advance_to(t);
            let _ = black_box(m.is_channel_clear(ch, t));
            let sender = NodeId::Custom((i % 16) as u32);
            let _ = m.transmit_end_us(sender, ch, t, &sample_frame);

            m.pop_due_bcmatch_indices(t, &mut bc_scratch);
            for &idx in &bc_scratch {
                let f = m.frame(idx);
                let bc_t = f.bcmatch_us.unwrap_or(t);
                let _ = black_box(m.can_node_receive_header(NodeId::Rcp, SHARED_CHANNEL, f, bc_t));
            }

            m.pop_completed_indices(t, &mut done_scratch);
            for &idx in &done_scratch {
                let f = m.frame(idx);
                for &(node, node_ch) in &receivers {
                    if m.can_node_receive(node, node_ch, f) {
                        delivered += 1;
                    }
                }
            }
            t += 1_200;
        }

        // Drain all remaining in-flight BCMATCH and completion events.
        while let Some(end_t) = m.next_undelivered_end_us() {
            let next_t = m
                .next_undelivered_bcmatch_us()
                .map_or(end_t, |bc_t| bc_t.min(end_t));
            m.advance_to(next_t);
            m.pop_due_bcmatch_indices(next_t, &mut bc_scratch);
            for &idx in &bc_scratch {
                let f = m.frame(idx);
                let bc_t = f.bcmatch_us.unwrap_or(next_t);
                let _ = black_box(m.can_node_receive_header(NodeId::Rcp, SHARED_CHANNEL, f, bc_t));
            }
            m.pop_completed_indices(next_t, &mut done_scratch);
            for &idx in &done_scratch {
                let f = m.frame(idx);
                for &(node, node_ch) in &receivers {
                    if m.can_node_receive(node, node_ch, f) {
                        delivered += 1;
                    }
                }
            }
        }

        (delivered, m.collision_count())
    };

    let mut delivered = 0usize;
    let mut collisions = 0u64;
    for _ in 0..WARMUP {
        let (d, c) = run_soak();
        delivered += d;
        collisions += c;
    }
    black_box((delivered, collisions));

    let t0 = Instant::now();
    for _ in 0..ITERS {
        let (d, c) = black_box(run_soak());
        delivered += d;
        collisions += c;
    }
    let elapsed = t0.elapsed();
    black_box(delivered);
    assert!(
        delivered > 0 && collisions > 0,
        "interleaved multi-channel soak must exercise both uncollided RX delivery and same-channel collision detection"
    );

    let ms_per_soak = elapsed.as_secs_f64() * 1e3 / (ITERS as f64);
    let us_per_frame = (ms_per_soak * 1_000.0) / (FRAMES_PER_SOAK as f64);
    let frames_per_s = 1e6 / us_per_frame;

    BenchRow {
        name: "7. VirtualRfMedium 1,000-frame soak (interleaved)",
        iters: ITERS,
        primary: format!("{ms_per_soak:>8.3} ms/soak"),
        secondary: format!("{us_per_frame:>6.2} us/frame ({frames_per_s:>8.0} frames/s)"),
    }
}

fn bench_zigbee_host_tx_rx_roundtrip() -> BenchRow {
    const ITERS: usize = 50_000;
    const WARMUP: usize = 5_000;
    const TOTAL: usize = WARMUP + ITERS;
    const BULB_SHORT: u16 = 0x1001;
    const BULB_EXT: u64 = 0x000B_57FF_FE00_1001;

    let cfg = ZigbeeHostConfig::new(
        ZIGBEE_PAN_ID,
        ZIGBEE_COORD_EXT,
        ZIGBEE_NWK_KEY,
        SHARED_CHANNEL,
    );
    let mut host = ZigbeeHost::new(cfg);

    // Pre-generate WARMUP + ITERS valid encrypted Spinel IID 1 StreamRaw APS ACK frames
    // from bulb 0x1001 before Instant::now().
    let aes = Aes128::new(&ZIGBEE_NWK_KEY);
    let mut rx_acks: Vec<Vec<u8>> = Vec::with_capacity(TOTAL);
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 16];

    for i in 0..TOTAL {
        let aps_counter = (i as u8).wrapping_add(1);
        let req_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, true);
        let aps_ack_bytes = build_aps_ack(&req_aps);
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x0000,
            src_addr: BULB_SHORT,
            radius: 10,
            seq_num: i as u8,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key((i as u32) + 1, BULB_EXT, 0);
        let enc_nwk = encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, &aps_ack_bytes, &aes)
            .expect("encrypt bulb APS ACK");
        let mac_fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(i as u8),
            dst_pan_id: Some(ZIGBEE_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(BULB_SHORT),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let psdu_len = build_frame(&mac_fb, &mut psdu).expect("build MAC frame");
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let sp_len = encode_spinel_frame(&sp, &mut sp_buf).expect("encode Spinel frame");
        rx_acks.push(sp_buf[..sp_len].to_vec());
    }

    let mut t_us = 10_000u64;
    let mut tx_count = 0usize;

    for rx_ack in rx_acks.iter().take(WARMUP) {
        host.command_unicast_zcl(BULB_SHORT, 1, CLUSTER_ON_OFF, vec![0x11, 0x01, 0x00]);
        let tx_frames = black_box(host.tick(t_us));
        tx_count += tx_frames.len();
        let _ = black_box(
            host.handle_spinel_rx(black_box(rx_ack), t_us + 2_000)
                .expect("warmup APS ACK rx"),
        );
        t_us += 25_000;
    }
    black_box(tx_count);

    let t0 = Instant::now();
    for rx_ack in rx_acks.iter().skip(WARMUP) {
        host.command_unicast_zcl(BULB_SHORT, 1, CLUSTER_ON_OFF, vec![0x11, 0x01, 0x00]);
        let tx_frames = black_box(host.tick(t_us));
        tx_count += tx_frames.len();
        let _ = black_box(
            host.handle_spinel_rx(black_box(rx_ack), t_us + 2_000)
                .expect("bench APS ACK rx"),
        );
        t_us += 25_000;
    }
    let elapsed = t0.elapsed();
    black_box(tx_count);

    assert_eq!(host.in_flight_count(), 0, "all unicasts must be ACKed");
    assert_eq!(
        host.shaper_stats().aps_acks_received,
        TOTAL as u64,
        "every iteration must match its encrypted APS ACK"
    );

    let ns_per_op = elapsed.as_secs_f64() * 1e9 / (ITERS as f64);
    let roundtrips_per_s = 1e9 / ns_per_op;

    BenchRow {
        name: "8. ZigbeeHost Encrypted NWK+APS+ZCL TX+RX roundtrip",
        iters: ITERS,
        primary: format!("{ns_per_op:>8.1} ns/op"),
        secondary: format!("{roundtrips_per_s:>9.0} ops/s"),
    }
}

/// Runs all 8 Open-MultiPAN micro-benchmarks and prints a formatted summary table.
pub fn run_all_benchmarks() {
    let rows = vec![
        bench_crc16_ccitt(),
        bench_aes_ccm_encrypt(),
        bench_source_match_table(),
        bench_bcmatch_enh_ack_isr(),
        bench_dual_cdc_bridge_roundtrip(),
        bench_storm_shaper_20_bulb_burst(),
        bench_virtual_rf_medium_1000_frame_soak(),
        bench_zigbee_host_tx_rx_roundtrip(),
    ];

    println!("========================================================================================================================");
    println!(
        "  Open-MultiPAN Release-Mode Micro-Benchmark Suite (10% warmup, std::hint::black_box)"
    );
    println!("========================================================================================================================");
    println!(
        "{:<58} | {:>10} | {:>17} | Throughput / Budget",
        "Benchmark", "Iters", "Latency"
    );
    println!("------------------------------------------------------------------------------------------------------------------------");
    for r in &rows {
        println!(
            "{:<58} | {:>10} | {:>17} | {}",
            r.name, r.iters, r.primary, r.secondary
        );
    }
    println!("========================================================================================================================");
}
