// SPDX-License-Identifier: MIT OR Apache-2.0
//! 10x Scaling Verification Suite for Open-MultiPAN on shared Channel 15 (250 kbps).
//!
//! Empirically proves and quantifies three complementary scaling upgrades:
//! 1. **Short 16-bit Thread RLOC16 addressing vs 64-bit Extended addressing**:
//!    Exact byte and microsecond airtime savings on encrypted IEEE 802.15.4-2015
//!    Thread uplinks and Thread SED Data Request polls + 192 us Enh-Acks.
//! 2. **Adaptive CSMA-CA backoff (`min_be=4, max_be=6, max_backoffs=5`) vs IEEE default (`3/5/4`)**:
//!    Direct head-to-head comparison at the 300-device high-chatter saturation knee
//!    showing CCA drop reduction and clean-channel knee extension.
//! 3. **Combined 10x Protocol-Dieted + Short-Addressing + Adaptive-CSMA Scaling (`300 -> 3,000` devices)**:
//!    Proves 2,000-3,000 devices coexist on a single clean Channel 15 under `< 20%` airtime,
//!    `< 2%` CCA drops, `< 2%` RF collisions, and `100%` concurrent Siri 20-bulb Groupcast +
//!    10-Thread burst delivery.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use esp32s3_bridge::HostPort;
use ieee802154_core::aes_ccm::{build_nonce, ccm_star_encrypt_with_cipher, Aes128, SecurityLevel};
use ieee802154_core::crc::ieee802154_fcs;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, AuxSecurityHeader, FrameBuilder, FrameControl,
    FrameType, FrameVersion, KeyIdentifier, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::Iid;
use multipan_rcp::{MatchAddr, SrcMatchError};
use virtual_rf_sim::scenarios::{
    SimHarness, SHARED_CHANNEL, THREAD_COORD_EXT, THREAD_COORD_SHORT, THREAD_KEY, THREAD_KEY_INDEX,
    THREAD_PAN_ID, ZIGBEE_NWK_KEY, ZIGBEE_PAN_ID,
};
use virtual_rf_sim::{
    build_encrypted_thread_frame_with_cipher, frame_airtime_us, NodeId, SimThreadNode,
    SimZigbeeBulb, BYTE_AIRTIME_US, MAC_CMD_DATA_REQUEST,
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

/// CSMA-CA backoff parameters for simulated channel transmitters.
#[derive(Clone, Copy, Debug)]
struct CsmaProfile {
    min_be: u8,
    max_be: u8,
    max_backoffs: u8,
}

impl CsmaProfile {
    /// IEEE 802.15.4 default (`macMinBE=3, macMaxBE=5, macMaxCSMABackoffs=4`).
    const DEFAULT: Self = Self {
        min_be: 3,
        max_be: 5,
        max_backoffs: 4,
    };

    /// Adaptive widened backoff (`min_be=4, max_be=6, max_backoffs=5`) for dense channels.
    const ADAPTIVE: Self = Self {
        min_be: 4,
        max_be: 6,
        max_backoffs: 5,
    };
}

/// Builds an AES-128-CCM* encrypted IEEE 802.15.4-2015 Thread Data frame using
/// 16-bit short RLOC16 addressing (`dst_short`, `src_short`, `dst_pan_id=Some(pan_id)`,
/// `pan_id_compression=true`). Per IEEE 802.15.4-2015, the CCM* nonce still uses the
/// sender's 64-bit extended address `src_ext`.
#[allow(clippy::too_many_arguments)]
fn build_short_encrypted_thread_frame(
    seq_num: u8,
    pan_id: u16,
    dst_short: u16,
    src_short: u16,
    src_ext: u64,
    aes: &Aes128,
    key_index: u8,
    frame_counter: u32,
    ack_request: bool,
    plaintext: &[u8],
) -> Vec<u8> {
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: true,
        frame_pending: false,
        ack_request,
        pan_id_compression: true, // Short+Short with compression=true carries DstPAN only (2 B)
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Short,
    };
    let aux = AuxSecurityHeader {
        sec_level: SecurityLevel::EncMic32,
        key_id: KeyIdentifier::KeyIndex(key_index),
        frame_counter: Some(frame_counter),
        asn_in_nonce: false,
    };
    let fb_hdr = FrameBuilder {
        fcf,
        seq_num: Some(seq_num),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(dst_short),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: Some(aux),
        header_ies: &[],
        payload: &[],
    };
    let mut hdr_buf = [0u8; MAX_PSDU_LEN];
    let hdr_with_fcs_len = build_frame(&fb_hdr, &mut hdr_buf).expect("valid short Thread MHR");
    let mhr_len = hdr_with_fcs_len - 2;

    let mut ciphertext = plaintext.to_vec();
    let nonce = build_nonce(src_ext, frame_counter, SecurityLevel::EncMic32);
    let mut mic = [0u8; 4];
    ccm_star_encrypt_with_cipher(
        aes,
        &nonce,
        &hdr_buf[..mhr_len],
        &mut ciphertext,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("short Thread CCM* encrypt");

    let mut frame = Vec::with_capacity(mhr_len + ciphertext.len() + 4 + 2);
    frame.extend_from_slice(&hdr_buf[..mhr_len]);
    frame.extend_from_slice(&ciphertext);
    frame.extend_from_slice(&mic);
    let fcs = ieee802154_fcs(&frame);
    frame.extend_from_slice(&fcs.to_le_bytes());
    frame
}

/// Builds an AES-128-CCM* encrypted IEEE 802.15.4-2015 Thread Data frame using
/// 64-bit Extended addressing WITH explicit DstPAN (`pan_id_compression=false`),
/// representing the unoptimized Thread extended-address baseline (+12 B vs RLOC16).
#[allow(clippy::too_many_arguments)]
fn build_ext_pan_encrypted_thread_frame(
    seq_num: u8,
    pan_id: u16,
    dst_ext: u64,
    src_ext: u64,
    aes: &Aes128,
    key_index: u8,
    frame_counter: u32,
    ack_request: bool,
    plaintext: &[u8],
) -> Vec<u8> {
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: true,
        frame_pending: false,
        ack_request,
        pan_id_compression: false, // Ext+Ext with compression=false carries DstPAN (2 B)
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Extended,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Extended,
    };
    let aux = AuxSecurityHeader {
        sec_level: SecurityLevel::EncMic32,
        key_id: KeyIdentifier::KeyIndex(key_index),
        frame_counter: Some(frame_counter),
        asn_in_nonce: false,
    };
    let fb_hdr = FrameBuilder {
        fcf,
        seq_num: Some(seq_num),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Extended(dst_ext),
        src_pan_id: None,
        src_addr: Addr::Extended(src_ext),
        aux_security: Some(aux),
        header_ies: &[],
        payload: &[],
    };
    let mut hdr_buf = [0u8; MAX_PSDU_LEN];
    let hdr_with_fcs_len = build_frame(&fb_hdr, &mut hdr_buf).expect("valid ext+PAN Thread MHR");
    let mhr_len = hdr_with_fcs_len - 2;

    let mut ciphertext = plaintext.to_vec();
    let nonce = build_nonce(src_ext, frame_counter, SecurityLevel::EncMic32);
    let mut mic = [0u8; 4];
    ccm_star_encrypt_with_cipher(
        aes,
        &nonce,
        &hdr_buf[..mhr_len],
        &mut ciphertext,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("ext+PAN Thread CCM* encrypt");

    let mut frame = Vec::with_capacity(mhr_len + ciphertext.len() + 4 + 2);
    frame.extend_from_slice(&hdr_buf[..mhr_len]);
    frame.extend_from_slice(&ciphertext);
    frame.extend_from_slice(&mic);
    let fcs = ieee802154_fcs(&frame);
    frame.extend_from_slice(&fcs.to_le_bytes());
    frame
}

fn build_thread_sed_poll_ext(ext_addr: u64, seq: u8) -> Vec<u8> {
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
    let n = build_frame(&fb, &mut psdu).expect("valid 2015 ext SED poll");
    psdu[..n].to_vec()
}

fn build_thread_sed_poll_short(short_addr: u16, seq: u8, ack_request: bool) -> Vec<u8> {
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(THREAD_PAN_ID),
        dst_addr: Addr::Short(THREAD_COORD_SHORT),
        src_pan_id: None,
        src_addr: Addr::Short(short_addr),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_DATA_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).expect("valid 2015 short SED poll");
    psdu[..n].to_vec()
}

fn build_dummy_broadcast_frame(
    pan_id: u16,
    src_short: u16,
    seq: u8,
    payload_len: usize,
) -> Vec<u8> {
    let payload = [0xAAu8; 90];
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
        payload: &payload[..payload_len.min(90)],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).expect("valid broadcast frame");
    psdu[..n].to_vec()
}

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
    ZigbeeLinkStatus {
        short_addr: u16,
    },
    ZigbeeAttrReport {
        short_addr: u16,
    },
    ZigbeeSedLocalPoll {
        short_addr: u16,
    },
    ThreadMleAdv {
        idx: u16,
    },
    ThreadUplink {
        idx: u16,
        fc: u32,
        seq: u8,
    },
    ThreadSedPoll {
        sed_idx: u16,
        seq: u8,
        direct_rcp: bool,
    },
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

/// Traffic and protocol configuration for scaling runs.
#[derive(Clone, Copy, Debug)]
struct WorkloadConfig {
    total_devices: usize,
    window_us: u64,
    /// Zigbee active router cap (`None` = 60% of Zigbee devices; `Some(40)` = dieted).
    max_zb_routers: Option<usize>,
    /// Zigbee attribute reporting period (us).
    zb_report_period_us: u64,
    /// Zigbee SED local poll period (us).
    zb_sed_poll_period_us: u64,
    /// Thread router/REED uplink period (us).
    th_uplink_period_us: u64,
    /// Thread SED poll/check-in period (us).
    th_sed_poll_period_us: u64,
    /// Maximum Thread SEDs directly attached to the Border Router RCP (<= 256).
    /// Additional Thread SEDs attach to the 32 Thread routers on the same shared channel.
    max_direct_rcp_seds: usize,
    /// Use short 16-bit RLOC16 addressing for Thread uplinks & SED polls.
    short_thread_addr: bool,
    /// CSMA-CA backoff profile for background nodes.
    csma: CsmaProfile,
}

#[derive(Clone, Debug)]
struct RunMetrics {
    total_devices: usize,
    airtime_util_pct: f64,
    total_802154_frames: usize,
    bg_tx_attempted: u64,
    bg_cca_drops: u64,
    bg_cca_drop_pct: f64,
    rf_collisions: u64,
    collision_pct: f64,
    rcp_enh_acks: u64,
    rcp_acks_dropped: u64,
    burst_zb_off: usize,
    burst_zb_total: usize,
    burst_th_off: usize,
    burst_th_total: usize,
    src_match_entries: usize,
    src_match_overflows: usize,
}

impl RunMetrics {
    fn meets_strict_10x_slo(&self) -> bool {
        self.airtime_util_pct < 20.0
            && self.bg_cca_drop_pct < 2.0
            && self.collision_pct < 2.0
            && self.burst_zb_off == self.burst_zb_total
            && self.burst_th_off == self.burst_th_total
            && self.src_match_overflows == 0
            && self.rcp_acks_dropped == 0
    }
}

fn run_workload(cfg: WorkloadConfig) -> RunMetrics {
    const BURST_ZB_COUNT: usize = 20;
    const BURST_TH_COUNT: usize = 10;

    let mut rng = Rng64::new(0x5CA1_E000 ^ (cfg.total_devices as u64));
    let thread_aes = Aes128::new(&THREAD_KEY);

    let mut h = SimHarness::new();
    h.medium.borrow_mut().advance_to(0);
    h.rcp.src_match_mut().clear_iid(Iid::Thread);
    h.rcp.src_match_mut().clear_iid(Iid::Zigbee);
    h.sleepy_devices.clear();

    let zb_total = cfg.total_devices / 2;
    let th_total = cfg.total_devices - zb_total;
    let zb_routers = match cfg.max_zb_routers {
        Some(cap) => ((zb_total * 60) / 100).min(cap),
        None => (zb_total * 60) / 100,
    };
    let zb_seds = zb_total - zb_routers;
    let th_routers = th_total / 2;
    let th_seds = th_total - th_routers;
    let direct_rcp_seds = th_seds.min(cfg.max_direct_rcp_seds);

    // Register direct RCP Thread SEDs in SourceMatchTable<256> (50% with pending data).
    let mut src_match_overflows = 0usize;
    for i in 0..direct_rcp_seds {
        if i % 2 == 0 {
            let entry = if cfg.short_thread_addr {
                MatchAddr::Short(0x3001u16.wrapping_add(i as u16))
            } else {
                MatchAddr::Ext(0xAA00_BB00_CC00_0001u64 + (i as u64))
            };
            if let Err(SrcMatchError::TableFull) =
                h.rcp
                    .src_match_mut()
                    .insert(Iid::Thread, THREAD_PAN_ID, entry)
            {
                src_match_overflows += 1;
            }
        }
    }

    // Configure 20 Zigbee bulbs (2 groups of 10) + 10 Thread nodes for the t=4.0 s Siri burst.
    h.bulbs = (0..BURST_ZB_COUNT)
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
    let init_be = cfg.csma.min_be;
    let mut push_evt = |at_us: u64, kind: BgKind, evts: &mut BinaryHeap<Reverse<BgEvent>>| {
        if at_us < cfg.window_us {
            seq_id += 1;
            evts.push(Reverse(BgEvent {
                at_us,
                seq_id,
                kind,
                csma_retries: 0,
                be: init_be,
            }));
        }
    };

    // 1. Zigbee active routers: NWK Link Status every 15 s + ZCL Attribute Report.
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
        let mut t = rng.range(cfg.zb_report_period_us);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ZigbeeAttrReport { short_addr: short },
                &mut events,
            );
            t += cfg.zb_report_period_us;
        }
    }

    // 2. Zigbee SEDs (attached to mains routers): local poll + relayed attribute report.
    for i in 0..zb_seds {
        let short = 0x6001u16.wrapping_add(i as u16);
        let mut t = rng.range(cfg.zb_sed_poll_period_us);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ZigbeeSedLocalPoll { short_addr: short },
                &mut events,
            );
            t += cfg.zb_sed_poll_period_us;
        }
        let sed_rpt_period = (cfg.zb_report_period_us * 3) / 2;
        let mut t = rng.range(sed_rpt_period);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ZigbeeAttrReport { short_addr: short },
                &mut events,
            );
            t += sed_rpt_period;
        }
    }

    // 3. Thread Routers/REEDs: <= 32 active MLE routers + encrypted uplinks from all Thread routers/REEDs.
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
        let mut t = rng.range(cfg.th_uplink_period_us);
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
            t += cfg.th_uplink_period_us;
        }
    }

    // 4. Thread SEDs: direct RCP SEDs trigger real RCP BCMATCH + Enh-Ack;
    //    router-attached SEDs transmit identical-length polls on the same shared channel.
    for i in 0..th_seds {
        let direct_rcp = i < direct_rcp_seds;
        let mut t = rng.range(cfg.th_sed_poll_period_us);
        let mut s = (i as u8).wrapping_mul(13);
        while t < cfg.window_us {
            push_evt(
                t,
                BgKind::ThreadSedPoll {
                    sed_idx: i as u16,
                    seq: s,
                    direct_rcp,
                },
                &mut events,
            );
            s = s.wrapping_add(1);
            t += cfg.th_sed_poll_period_us;
        }
    }

    let mut next_csl_us = 500_000u64;
    let burst_start_us = 4_000_000u64;
    let mut burst_submitted = false;
    let mut next_zb_tick_us = 4_020_000u64;
    let mut next_th_burst_idx = 0usize;

    let mut bg_tx_attempted = 0u64;
    let mut bg_cca_drops = 0u64;
    let mut total_802154_airtime_us = 0u64;
    let mut total_802154_frames = 0usize;

    while let Some(Reverse(mut evt)) = events.pop() {
        while next_csl_us <= evt.at_us + 100_000 && next_csl_us < cfg.window_us {
            let _ = h
                .rcp
                .arbiter_mut()
                .reserve_csl_window(next_csl_us, next_csl_us + 2_000);
            next_csl_us += 500_000;
        }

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

        if evt.csma_retries == 0 {
            bg_tx_attempted += 1;
        }
        let clear = h
            .medium
            .borrow()
            .is_channel_clear(SHARED_CHANNEL, evt.at_us);
        if !clear {
            if evt.csma_retries < cfg.csma.max_backoffs {
                evt.csma_retries += 1;
                let max_slots = (1u64 << evt.be) - 1;
                let backoff_us = rng.range(max_slots + 1).max(1) * 320;
                evt.be = (evt.be + 1).min(cfg.csma.max_be);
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
                let frame = if cfg.short_thread_addr {
                    let src_short = 0x8001u16.wrapping_add(idx);
                    build_short_encrypted_thread_frame(
                        seq,
                        THREAD_PAN_ID,
                        THREAD_COORD_SHORT,
                        src_short,
                        src_ext,
                        &thread_aes,
                        THREAD_KEY_INDEX,
                        fc,
                        true,
                        &payload,
                    )
                } else {
                    build_encrypted_thread_frame_with_cipher(
                        seq,
                        THREAD_COORD_EXT,
                        src_ext,
                        &thread_aes,
                        THREAD_KEY_INDEX,
                        fc,
                        true,
                        &payload,
                    )
                };
                total_802154_airtime_us += frame_airtime_us(frame.len());
                total_802154_frames += 1;
                h.medium.borrow_mut().transmit(
                    NodeId::ThreadNode(src_ext),
                    SHARED_CHANNEL,
                    evt.at_us,
                    &frame,
                );
            }
            BgKind::ThreadSedPoll {
                sed_idx,
                seq,
                direct_rcp,
            } => {
                let short_addr = 0x3001u16.wrapping_add(sed_idx);
                let frame = if cfg.short_thread_addr {
                    // Direct RCP SEDs request Enh-Ack from the RCP; router-attached SEDs
                    // are addressed to their parent router (same frame length, no RCP ACK).
                    if direct_rcp {
                        build_thread_sed_poll_short(short_addr, seq, true)
                    } else {
                        let parent_short = 0x7000u16.wrapping_add(sed_idx % 32);
                        let fb = FrameBuilder {
                            fcf: FrameControl {
                                frame_type: FrameType::MacCommand,
                                security_enabled: false,
                                frame_pending: false,
                                ack_request: false,
                                pan_id_compression: true,
                                seq_num_suppression: false,
                                ie_present: false,
                                dst_addr_mode: AddrMode::Short,
                                frame_version: FrameVersion::Ieee2015,
                                src_addr_mode: AddrMode::Short,
                            },
                            seq_num: Some(seq),
                            dst_pan_id: Some(THREAD_PAN_ID),
                            dst_addr: Addr::Short(parent_short),
                            src_pan_id: None,
                            src_addr: Addr::Short(short_addr),
                            aux_security: None,
                            header_ies: &[],
                            payload: &[MAC_CMD_DATA_REQUEST],
                        };
                        let mut psdu = [0u8; MAX_PSDU_LEN];
                        let n = build_frame(&fb, &mut psdu).expect("valid router SED poll");
                        psdu[..n].to_vec()
                    }
                } else {
                    let ext = 0xAA00_BB00_CC00_0001u64 + (sed_idx as u64);
                    build_thread_sed_poll_ext(ext, seq)
                };
                total_802154_airtime_us += frame_airtime_us(frame.len());
                total_802154_frames += 1;
                h.medium.borrow_mut().transmit(
                    NodeId::SleepyDevice(short_addr),
                    SHARED_CHANNEL,
                    evt.at_us,
                    &frame,
                );
            }
        }
    }

    // Drain any remaining Siri/Thread burst commands.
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
    let bg_cca_drop_pct = (bg_cca_drops as f64 * 100.0) / (bg_tx_attempted.max(1) as f64);

    RunMetrics {
        total_devices: cfg.total_devices,
        airtime_util_pct,
        total_802154_frames,
        bg_tx_attempted,
        bg_cca_drops,
        bg_cca_drop_pct,
        rf_collisions,
        collision_pct,
        rcp_enh_acks: tel.enh_acks_sent,
        rcp_acks_dropped: tel.acks_dropped,
        burst_zb_off: h.bulbs.iter().filter(|b| !b.on).count(),
        burst_zb_total: BURST_ZB_COUNT,
        burst_th_off: h.thread_nodes.iter().filter(|n| !n.on).count(),
        burst_th_total: BURST_TH_COUNT,
        src_match_entries: h.rcp.src_match().len(),
        src_match_overflows,
    }
}

/// 1. Benchmarks short 16-bit Thread RLOC16 addressing vs 64-bit Extended addressing
///    end-to-end through `MultipanRcp` + `VirtualRfMedium`, verifying exact byte & airtime
///    reductions on both encrypted uplinks and SED Data Request polls + 192 us Enh-Acks.
#[test]
fn test_short_16bit_thread_addressing_airtime_reduction() {
    let aes = Aes128::new(&THREAD_KEY);
    let payload = [0x42u8; 48];
    let src_ext = 0x2233_4455_6677_0001u64;
    let src_short = 0x8001u16;

    // --- A. Encrypted Thread Uplink frame comparison ---
    let uplink_ext_pan = build_ext_pan_encrypted_thread_frame(
        1,
        THREAD_PAN_ID,
        THREAD_COORD_EXT,
        src_ext,
        &aes,
        THREAD_KEY_INDEX,
        100,
        true,
        &payload,
    );
    let uplink_ext_comp = build_encrypted_thread_frame_with_cipher(
        2,
        THREAD_COORD_EXT,
        src_ext,
        &aes,
        THREAD_KEY_INDEX,
        101,
        true,
        &payload,
    );
    let uplink_short = build_short_encrypted_thread_frame(
        3,
        THREAD_PAN_ID,
        THREAD_COORD_SHORT,
        src_short,
        src_ext,
        &aes,
        THREAD_KEY_INDEX,
        102,
        true,
        &payload,
    );

    // Exact uplink byte & microsecond savings:
    // Ext+PAN (81 B) vs Short RLOC16 (69 B) => 12 B = 384 us saved on the uplink.
    // Ext PAN-compressed (79 B) vs Short RLOC16 (69 B) => 10 B = 320 us saved on the uplink.
    let uplink_saved_vs_ext_pan_bytes = uplink_ext_pan.len() - uplink_short.len();
    let uplink_saved_vs_ext_pan_us =
        frame_airtime_us(uplink_ext_pan.len()) - frame_airtime_us(uplink_short.len());
    assert_eq!(uplink_saved_vs_ext_pan_bytes, 12);
    assert_eq!(uplink_saved_vs_ext_pan_us, 12 * BYTE_AIRTIME_US);
    assert_eq!(uplink_saved_vs_ext_pan_us, 384);

    let uplink_saved_vs_ext_comp_bytes = uplink_ext_comp.len() - uplink_short.len();
    let uplink_saved_vs_ext_comp_us =
        frame_airtime_us(uplink_ext_comp.len()) - frame_airtime_us(uplink_short.len());
    assert_eq!(uplink_saved_vs_ext_comp_bytes, 10);
    assert_eq!(uplink_saved_vs_ext_comp_us, 320);

    // --- B. Thread SED Poll + RCP 192 us Enh-Ack end-to-end comparison ---
    let mut h = SimHarness::new();
    h.medium.borrow_mut().advance_to(0);
    h.rcp.src_match_mut().clear_iid(Iid::Thread);

    let sed_ext = 0xAA00_BB00_CC00_0042u64;
    let sed_short = 0x3042u16;
    h.rcp
        .src_match_mut()
        .insert(Iid::Thread, THREAD_PAN_ID, MatchAddr::Ext(sed_ext))
        .expect("insert ext sed");
    h.rcp
        .src_match_mut()
        .insert(Iid::Thread, THREAD_PAN_ID, MatchAddr::Short(sed_short))
        .expect("insert short sed");

    let poll_ext = build_thread_sed_poll_ext(sed_ext, 10);
    let poll_short = build_thread_sed_poll_short(sed_short, 11, true);

    assert_eq!(poll_ext.len() - poll_short.len(), 6);
    assert_eq!(
        frame_airtime_us(poll_ext.len()) - frame_airtime_us(poll_short.len()),
        192
    );

    // Helper to transmit a frame, step the RCP, and capture the RCP's Enh-Ack PSDU.
    let mut tx_and_capture_enh_ack = |t_us: u64, sender: NodeId, psdu: &[u8]| -> Vec<u8> {
        let before = h.medium.borrow().total_frames();
        h.step_to(t_us);
        h.medium
            .borrow_mut()
            .transmit(sender, SHARED_CHANNEL, t_us, psdu);
        h.step_to(t_us + 20_000);
        let frames = h.medium.borrow();
        let total = frames.total_frames();
        let ack = (before..total)
            .map(|idx| frames.frame(idx))
            .find(|f| f.sender == NodeId::Rcp)
            .expect("RCP must transmit 192 us Enh-Ack");
        ack.bytes.as_slice().to_vec()
    };

    // 1) Extended SED poll -> RCP Enh-Ack
    let ack_poll_ext = tx_and_capture_enh_ack(100_000, NodeId::SleepyDevice(0x3041), &poll_ext);
    let parsed_ack_poll_ext = parse_frame(&ack_poll_ext).expect("valid ext poll Enh-Ack");
    assert_eq!(parsed_ack_poll_ext.prefix.fcf.frame_type, FrameType::Ack);
    assert_eq!(parsed_ack_poll_ext.prefix.dst_addr, Addr::Extended(sed_ext));
    assert!(parsed_ack_poll_ext.prefix.fcf.frame_pending);

    // 2) Short RLOC16 SED poll -> RCP Enh-Ack
    let ack_poll_short =
        tx_and_capture_enh_ack(200_000, NodeId::SleepyDevice(sed_short), &poll_short);
    let parsed_ack_poll_short = parse_frame(&ack_poll_short).expect("valid short poll Enh-Ack");
    assert_eq!(parsed_ack_poll_short.prefix.fcf.frame_type, FrameType::Ack);
    assert_eq!(
        parsed_ack_poll_short.prefix.dst_addr,
        Addr::Short(sed_short)
    );
    assert!(parsed_ack_poll_short.prefix.fcf.frame_pending);

    let poll_ack_saved_bytes = ack_poll_ext.len() - ack_poll_short.len();
    let poll_ack_saved_us =
        frame_airtime_us(ack_poll_ext.len()) - frame_airtime_us(ack_poll_short.len());
    assert_eq!(poll_ack_saved_bytes, 6);
    assert_eq!(poll_ack_saved_us, 192);

    // Total SED poll + Enh-Ack savings: 6 B + 6 B = 12 B = 384 us!
    let poll_total_saved_bytes = (poll_ext.len() - poll_short.len()) + poll_ack_saved_bytes;
    let poll_total_saved_us =
        (frame_airtime_us(poll_ext.len()) - frame_airtime_us(poll_short.len())) + poll_ack_saved_us;
    assert_eq!(poll_total_saved_bytes, 12);
    assert_eq!(poll_total_saved_us, 384);

    // 3) Extended+PAN uplink vs Short RLOC16 uplink -> RCP secured Enh-Ack
    let ack_up_ext_pan =
        tx_and_capture_enh_ack(300_000, NodeId::ThreadNode(src_ext), &uplink_ext_pan);
    let ack_up_short = tx_and_capture_enh_ack(400_000, NodeId::ThreadNode(src_ext), &uplink_short);
    let parsed_ack_up_short = parse_frame(&ack_up_short).expect("valid short uplink Enh-Ack");
    assert_eq!(parsed_ack_up_short.prefix.fcf.frame_type, FrameType::Ack);
    assert_eq!(parsed_ack_up_short.prefix.dst_addr, Addr::Short(src_short));
    assert!(parsed_ack_up_short.prefix.fcf.security_enabled);

    let up_ack_saved_bytes = ack_up_ext_pan.len() - ack_up_short.len();
    let up_ack_saved_us =
        frame_airtime_us(ack_up_ext_pan.len()) - frame_airtime_us(ack_up_short.len());
    assert_eq!(up_ack_saved_bytes, 6);
    assert_eq!(up_ack_saved_us, 192);

    assert_eq!(h.rcp.telemetry().acks_dropped, 0);
    assert!(h.rcp.telemetry().enh_acks_sent >= 4);

    println!(
        "[SHORT-16BIT] Uplink: ext+PAN={}B ({}us) vs ext_comp={}B ({}us) vs short={}B ({}us) => saves {}B/{}us (vs ext+PAN) + {}B/{}us Enh-Ack; SED Poll+Ack: {}B+{}B vs {}B+{}B => saves 6B+6B = {}B/{}us",
        uplink_ext_pan.len(),
        frame_airtime_us(uplink_ext_pan.len()),
        uplink_ext_comp.len(),
        frame_airtime_us(uplink_ext_comp.len()),
        uplink_short.len(),
        frame_airtime_us(uplink_short.len()),
        uplink_saved_vs_ext_pan_bytes,
        uplink_saved_vs_ext_pan_us,
        up_ack_saved_bytes,
        up_ack_saved_us,
        poll_ext.len(),
        ack_poll_ext.len(),
        poll_short.len(),
        ack_poll_short.len(),
        poll_total_saved_bytes,
        poll_total_saved_us,
    );
}

/// 2. Compares Adaptive CSMA-CA backoff (`min_be=4, max_be=6, max_backoffs=5`) against
///    IEEE 802.15.4 default (`3/5/4`) at the 300-device and 350-device high-chatter
///    saturation knee, proving both >50% CCA-drop reduction and knee lift.
#[test]
fn test_adaptive_csma_lifts_300_device_high_chatter_knee() {
    // High-chatter (6x normal reporting) workload from scaling_limits.rs:
    // - ZB report: 20s / 6 = 3.333s
    // - ZB SED poll: 10s / 6 = 1.666s
    // - Thread uplink: 20s / 6 = 3.333s
    // - Thread SED poll: 5s / 6 = 0.833s
    let make_cfg = |total_devices: usize, csma: CsmaProfile| WorkloadConfig {
        total_devices,
        window_us: 10_000_000,
        max_zb_routers: None,
        zb_report_period_us: 20_000_000 / 6,
        zb_sed_poll_period_us: 10_000_000 / 6,
        th_uplink_period_us: 20_000_000 / 6,
        th_sed_poll_period_us: 5_000_000 / 6,
        max_direct_rcp_seds: 256,
        short_thread_addr: false,
        csma,
    };

    let default_300 = run_workload(make_cfg(300, CsmaProfile::DEFAULT));
    let adaptive_300 = run_workload(make_cfg(300, CsmaProfile::ADAPTIVE));
    let default_350 = run_workload(make_cfg(350, CsmaProfile::DEFAULT));
    let adaptive_350 = run_workload(make_cfg(350, CsmaProfile::ADAPTIVE));

    for (label, r) in [
        ("300 Default(3/5/4)", &default_300),
        ("300 Adaptive(4/6/5)", &adaptive_300),
        ("350 Default(3/5/4)", &default_350),
        ("350 Adaptive(4/6/5)", &adaptive_350),
    ] {
        println!(
            "[ADAPTIVE-CSMA @ {label:<19}] airtime={:5.2}%, attempted={:>4}, cca_drops={:>2} ({:.2}%), collisions={:>3} ({:.2}%), burst={}/{}+{}/{}",
            r.airtime_util_pct,
            r.bg_tx_attempted,
            r.bg_cca_drops,
            r.bg_cca_drop_pct,
            r.rf_collisions,
            r.collision_pct,
            r.burst_zb_off,
            r.burst_zb_total,
            r.burst_th_off,
            r.burst_th_total,
        );
    }

    // At 300 high-chatter devices (~26% airtime), Adaptive 4/6/5 cuts CCA drops by >2x (>50%).
    assert!(
        adaptive_300.bg_cca_drops * 2 < default_300.bg_cca_drops,
        "adaptive CSMA 4/6/5 must cut 300-device CCA drops by >2x (default={}, adaptive={})",
        default_300.bg_cca_drops,
        adaptive_300.bg_cca_drops
    );
    assert!(adaptive_300.bg_cca_drop_pct < 1.0);
    assert_eq!(adaptive_300.rcp_acks_dropped, 0);
    assert_eq!(adaptive_300.burst_zb_off, adaptive_300.burst_zb_total);
    assert_eq!(adaptive_300.burst_th_off, adaptive_300.burst_th_total);

    // At 350 high-chatter devices (~30% airtime), Default 3/5/4 crosses the >=2% CCA-drop
    // saturation knee, while Adaptive 4/6/5 stays cleanly below 2% (lifting the knee).
    assert!(
        default_350.bg_cca_drop_pct >= 2.0,
        "default CSMA 3/5/4 must cross >=2% CCA drop knee at 350 high-chatter devices (got {:.2}%)",
        default_350.bg_cca_drop_pct
    );
    assert!(
        adaptive_350.bg_cca_drop_pct < 2.0,
        "adaptive CSMA 4/6/5 must stay <2% CCA drops at 350 high-chatter devices (got {:.2}%)",
        adaptive_350.bg_cca_drop_pct
    );
    assert!(
        adaptive_350.bg_cca_drops * 2 < default_350.bg_cca_drops,
        "adaptive CSMA 4/6/5 must cut 350-device CCA drops by >2x (default={}, adaptive={})",
        default_350.bg_cca_drops,
        adaptive_350.bg_cca_drops
    );
    assert_eq!(adaptive_350.rcp_acks_dropped, 0);
    assert_eq!(adaptive_350.burst_zb_off, adaptive_350.burst_zb_total);
    assert_eq!(adaptive_350.burst_th_off, adaptive_350.burst_th_total);
}

/// 3. Combined 10x Scaling Proof (`300 -> 3,000` devices on 1 clean Channel 15):
///    Protocol-dieted smart-home traffic (delta-gated Zigbee ~45s reports, `genPollCtrl` 45s
///    Zigbee SED polls, <=40 active Zigbee routers, Matter 1.4 LIT ICD Thread SEDs at 60s
///    check-in, short 16-bit Thread RLOC16 addressing, adaptive CSMA 4/6/5) + concurrent
///    Siri 20-bulb Groupcast + 10-Thread burst.
#[test]
fn test_combined_10x_scaling_300_to_3000_devices_on_clean_channel_15() {
    for &n in &[300usize, 1_000, 2_000, 3_000] {
        let r = run_workload(WorkloadConfig {
            total_devices: n,
            window_us: 10_000_000,
            max_zb_routers: Some(40),
            zb_report_period_us: 45_000_000,
            zb_sed_poll_period_us: 45_000_000,
            th_uplink_period_us: 60_000_000,
            th_sed_poll_period_us: 60_000_000,
            // Border Router hosts up to 128 direct sleepy children (well inside 256-entry table);
            // remaining Thread SEDs attach to the 32 Thread routers on the same shared channel.
            max_direct_rcp_seds: 128,
            short_thread_addr: true,
            csma: CsmaProfile::ADAPTIVE,
        });

        println!(
            "[10X-SCALE n={:>4}] airtime={:5.2}%, frames={:>4}, attempted={:>4}, cca_drops={:>2} ({:.2}%), collisions={:>2} ({:.2}%), enh_acks={:>3}, burst={}/{}+{}/{}, src_match={}/256",
            r.total_devices,
            r.airtime_util_pct,
            r.total_802154_frames,
            r.bg_tx_attempted,
            r.bg_cca_drops,
            r.bg_cca_drop_pct,
            r.rf_collisions,
            r.collision_pct,
            r.rcp_enh_acks,
            r.burst_zb_off,
            r.burst_zb_total,
            r.burst_th_off,
            r.burst_th_total,
            r.src_match_entries,
        );

        assert_eq!(r.total_devices, n);
        assert!(r.total_802154_frames > 0 && r.rcp_enh_acks > 0);
        assert!(r.src_match_entries <= 256);
        assert!(
            r.meets_strict_10x_slo(),
            "10x dieted + short-addr + adaptive-CSMA must pass strict SLOs (<20% airtime, <2% CCA drops, <2% collisions, 100% burst) at {n} devices: {r:?}"
        );
    }
}
