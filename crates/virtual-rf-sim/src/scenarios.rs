// SPDX-License-Identifier: MIT OR Apache-2.0
//! Full end-to-end MultiPAN simulation harness and 5 stress-test scenarios wiring:
//! `ZigbeeHost (IID 1)` + `SimThreadHost (IID 0)` <-> `DualCdcBridge` (HDLC over dual USB-CDC)
//! <-> `MultipanRcp<SimRadioHal>` <-> `VirtualRfMedium` <-> 35 simulated COTS devices.

use std::cell::RefCell;
use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::path::Path;
use std::rc::Rc;

use esp32s3_bridge::{DualCdcBridge, HdlcDecoder, HdlcEncoder, HostPort};
use ieee802154_core::crc::verify_ieee802154_fcs;
use ieee802154_core::frame::{
    parse_frame, parse_header_prefix, Addr, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use multipan_rcp::{MultipanRcp, RxOutcome, TxPollOutcome};
use zigbee_host::{ZigbeeHost, ZigbeeHostConfig};

use crate::devices::{SimSleepyDevice, SimThreadHost, SimThreadNode, SimZigbeeBulb};
use crate::medium::{NodeId, SimRadioHal, VirtualRfMedium};
use crate::pcap::{
    LINKTYPE_IEEE802_15_4_WITHFCS, PCAP_MAGIC_USEC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
};

pub const SHARED_CHANNEL: u8 = 15;
pub const THREAD_PAN_ID: u16 = 0xB18F;
pub const THREAD_COORD_SHORT: u16 = 0x0400;
pub const THREAD_COORD_EXT: u64 = 0xDEAD_BEEF_CAFE_0001;
pub const THREAD_KEY_INDEX: u8 = 2;
pub const THREAD_RCP_INITIAL_FC: u32 = 0x0000_0100;
pub const THREAD_CSL_PERIOD: u16 = 3125; // 500 ms in 160 us units
pub const THREAD_CSL_PHASE_REF_US: u64 = 500_000;
pub const THREAD_KEY: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
];

pub const ZIGBEE_PAN_ID: u16 = 0x1A62;
pub const ZIGBEE_COORD_EXT: u64 = 0x0012_4B00_14A5_0001;
pub const ZIGBEE_GROUP_ID: u16 = 0x0001;
pub const ZIGBEE_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

/// Summary metrics produced by each end-to-end stress scenario.
#[derive(Clone, Debug)]
pub struct ScenarioMetrics {
    pub name: &'static str,
    pub passed: bool,
    pub total_air_frames: usize,
    pub rf_collisions: u64,
    pub thread_enh_acks: u64,
    pub imm_acks: u64,
    pub csl_deferrals: u64,
    pub soft_resets: u64,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScheduledDeviceTx {
    tx_start_us: u64,
    seq_id: u64,
    sender: NodeId,
    bytes: Vec<u8>,
    expect_ack_seq: Option<u8>,
}

impl Ord for ScheduledDeviceTx {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.tx_start_us, self.seq_id).cmp(&(other.tx_start_us, other.seq_id))
    }
}

impl PartialOrd for ScheduledDeviceTx {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Complete end-to-end virtual RF simulation harness with 35 simulated devices:
/// - 20 IKEA Zigbee bulbs (`0x1001..=0x1014`, Group `0x0001`)
/// - 10 Thread KAJPLATS/Matter devices (`0x2001..=0x200A`)
/// - 5 Sleepy End Devices (`0x3001..=0x3005`)
pub struct SimHarness {
    pub medium: Rc<RefCell<VirtualRfMedium>>,
    pub rcp: MultipanRcp<SimRadioHal>,
    pub bridge: DualCdcBridge<4096, 4096, 512>,
    pub thread_host: SimThreadHost,
    pub zigbee_host: ZigbeeHost,
    pub bulbs: Vec<SimZigbeeBulb>,
    pub thread_nodes: Vec<SimThreadNode>,
    pub sleepy_devices: Vec<SimSleepyDevice>,
    rcp_hdlc_dec: HdlcDecoder<512>,
    thread_hdlc_dec: HdlcDecoder<512>,
    zigbee_hdlc_dec: HdlcDecoder<512>,
    scheduled_device_tx: BinaryHeap<Reverse<ScheduledDeviceTx>>,
    next_scheduled_tx_seq: u64,
    bcmatch_scratch: Vec<usize>,
    completed_scratch: Vec<usize>,
    rcp_poll_ready_us: u64,
    rcp_poll_waiting_on_busy: bool,
    rcp_poll_in_backoff: bool,
    pub zigbee_events: usize,
    pub thread_events: usize,
    pub zigbee_attr_reports: Vec<(u16, u8, u16, Vec<zigbee_host::AttributeReport>)>,
}

impl Default for SimHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl SimHarness {
    /// Creates and initializes a full 35-device MultiPAN simulation harness on Channel 15.
    pub fn new() -> Self {
        let medium = Rc::new(RefCell::new(VirtualRfMedium::new()));
        let hal = SimRadioHal::new(Rc::clone(&medium), SHARED_CHANNEL);
        let rcp = MultipanRcp::new(hal);
        let bridge: DualCdcBridge<4096, 4096, 512> = DualCdcBridge::new();

        let thread_host = SimThreadHost::new(
            THREAD_PAN_ID,
            THREAD_COORD_SHORT,
            THREAD_COORD_EXT,
            SHARED_CHANNEL,
            THREAD_KEY,
            THREAD_KEY_INDEX,
        );

        let mut zb_cfg = ZigbeeHostConfig::new(
            ZIGBEE_PAN_ID,
            ZIGBEE_COORD_EXT,
            ZIGBEE_NWK_KEY,
            SHARED_CHANNEL,
        );
        // The multi-room Apple Home / Matter-Hub burst scenarios stagger 20-200 bulb
        // commands across 72-86 ms and assert full coalescing within a 100 ms window,
        // 20 ms unicast pacing, and 1.5 s APS ACK timeout (open-znp v1.0.0 lowered
        // the production defaults to 25 ms / 6 ms / 750 ms for lower single-room
        // interactive latency).
        zb_cfg.shaper.coalesce_window_us = 100_000;
        zb_cfg.shaper.unicast_pacing_us = 20_000;
        zb_cfg.shaper.aps_ack_timeout_us = 1_500_000;
        let mut zigbee_host = ZigbeeHost::new(zb_cfg);

        // 20 IKEA Zigbee bulbs: short addrs 0x1001..=0x1014, all in Group 0x0001.
        let bulbs: Vec<SimZigbeeBulb> = (0x1001u16..=0x1014u16)
            .map(|addr| SimZigbeeBulb::new(addr, ZIGBEE_PAN_ID, ZIGBEE_GROUP_ID, ZIGBEE_NWK_KEY))
            .collect();
        zigbee_host.register_group(ZIGBEE_GROUP_ID, 0x1001u16..=0x1014u16);

        // 10 Thread KAJPLATS/Matter devices: short 0x2001..=0x200A.
        let thread_nodes: Vec<SimThreadNode> = (1u16..=10u16)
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

        // 5 Sleepy End Devices:
        // - 0x3001, 0x3002: 2006 Imm-Ack, IN source-match table (expected_fpb = true)
        // - 0x3003: 2006 Imm-Ack, NOT in source-match table (expected_fpb = false)
        // - 0x3004: 2015 Enh-Ack, IN source-match table (expected_fpb = true)
        // - 0x3005: 2015 Enh-Ack, NOT in source-match table (expected_fpb = false)
        let sleepy_devices = vec![
            SimSleepyDevice::new(
                0x3001,
                0xAA00_BB00_CC00_0001,
                THREAD_PAN_ID,
                THREAD_COORD_SHORT,
                THREAD_COORD_EXT,
                false,
                None,
                THREAD_KEY_INDEX,
                true,
            ),
            SimSleepyDevice::new(
                0x3002,
                0xAA00_BB00_CC00_0002,
                THREAD_PAN_ID,
                THREAD_COORD_SHORT,
                THREAD_COORD_EXT,
                false,
                None,
                THREAD_KEY_INDEX,
                true,
            ),
            SimSleepyDevice::new(
                0x3003,
                0xAA00_BB00_CC00_0003,
                THREAD_PAN_ID,
                THREAD_COORD_SHORT,
                THREAD_COORD_EXT,
                false,
                None,
                THREAD_KEY_INDEX,
                false,
            ),
            SimSleepyDevice::new(
                0x3004,
                0xAA00_BB00_CC00_0004,
                THREAD_PAN_ID,
                THREAD_COORD_SHORT,
                THREAD_COORD_EXT,
                true,
                Some(THREAD_KEY),
                THREAD_KEY_INDEX,
                true,
            ),
            SimSleepyDevice::new(
                0x3005,
                0xAA00_BB00_CC00_0005,
                THREAD_PAN_ID,
                THREAD_COORD_SHORT,
                THREAD_COORD_EXT,
                true,
                Some(THREAD_KEY),
                THREAD_KEY_INDEX,
                false,
            ),
        ];

        let mut harness = Self {
            medium,
            rcp,
            bridge,
            thread_host,
            zigbee_host,
            bulbs,
            thread_nodes,
            sleepy_devices,
            rcp_hdlc_dec: HdlcDecoder::new(),
            thread_hdlc_dec: HdlcDecoder::new(),
            zigbee_hdlc_dec: HdlcDecoder::new(),
            scheduled_device_tx: BinaryHeap::new(),
            next_scheduled_tx_seq: 0,
            bcmatch_scratch: Vec::new(),
            completed_scratch: Vec::new(),
            rcp_poll_ready_us: 0,
            rcp_poll_waiting_on_busy: false,
            rcp_poll_in_backoff: false,
            zigbee_events: 0,
            thread_events: 0,
            zigbee_attr_reports: Vec::new(),
        };

        harness.initialize_stacks();
        harness
    }

    /// Initializes both Thread (IID 0) and Zigbee (IID 1) over the `DualCdcBridge` HDLC-Lite link.
    fn initialize_stacks(&mut self) {
        self.bridge
            .on_control_line_state(HostPort::Thread, true, true);
        self.bridge
            .on_control_line_state(HostPort::Zigbee, true, true);

        let t_init = self.thread_host.init_spinel_frames();
        for frame in &t_init {
            self.send_host_spinel(HostPort::Thread, frame);
        }

        let z_init = self.zigbee_host.init_spinel_frames();
        for frame in &z_init {
            self.send_host_spinel(HostPort::Zigbee, frame);
        }

        self.pump_bridge_to_rcp();
        self.pump_bridge_to_hosts();

        // Configure Thread MAC security & CSL parameters on the RCP strictly via Spinel IID 0.
        // Both RCP Enh-Acks and `SimThreadHost` TX commands share a single monotonic IEEE 802.15.4-2015
        // frame counter space starting at `THREAD_RCP_INITIAL_FC`, synchronized via
        // `SimHarness::sync_thread_frame_counter` and `SpinelProp::RcpMacFrameCounter(set_if_larger = 1)`.
        let sec_key_sp = self
            .thread_host
            .set_security_key_spinel(THREAD_RCP_INITIAL_FC);
        let csl_cfg_sp = self
            .thread_host
            .set_csl_config_spinel(THREAD_CSL_PERIOD, THREAD_CSL_PHASE_REF_US);
        self.send_host_spinel(HostPort::Thread, &sec_key_sp);
        self.send_host_spinel(HostPort::Thread, &csl_cfg_sp);

        // Populate Thread SourceMatchTable via Spinel IID 0 for SEDs expecting FPB=1.
        let m1 = self.thread_host.insert_src_match_short(0x3001);
        let m2 = self.thread_host.insert_src_match_short(0x3002);
        let m4 = self.thread_host.insert_src_match_ext(0xAA00_BB00_CC00_0004);
        self.send_host_spinel(HostPort::Thread, &m1);
        self.send_host_spinel(HostPort::Thread, &m2);
        self.send_host_spinel(HostPort::Thread, &m4);

        self.pump_bridge_to_rcp();
        self.pump_bridge_to_hosts();
    }

    #[inline]
    fn bulb_idx(&self, short: u16) -> Option<usize> {
        if let Some(offset) = short.checked_sub(0x1001) {
            let idx = usize::from(offset);
            if self.bulbs.get(idx).is_some_and(|b| b.short_addr == short) {
                return Some(idx);
            }
        }
        self.bulbs.iter().position(|b| b.short_addr == short)
    }

    #[inline]
    fn thread_idx_by_ext(&self, ext: u64) -> Option<usize> {
        if let Some(idx) = ext
            .checked_sub(0x1122_3344_5566_0001)
            .and_then(|d| usize::try_from(d).ok())
        {
            if self
                .thread_nodes
                .get(idx)
                .is_some_and(|n| n.ext_addr == ext)
            {
                return Some(idx);
            }
        }
        self.thread_nodes.iter().position(|n| n.ext_addr == ext)
    }

    #[inline]
    fn sed_idx_by_short(&self, short: u16) -> Option<usize> {
        if let Some(offset) = short.checked_sub(0x3001) {
            let idx = usize::from(offset);
            if self
                .sleepy_devices
                .get(idx)
                .is_some_and(|s| s.short_addr == short)
            {
                return Some(idx);
            }
        }
        self.sleepy_devices
            .iter()
            .position(|s| s.short_addr == short)
    }

    #[inline]
    fn sed_idx_by_ext(&self, ext: u64) -> Option<usize> {
        if let Some(idx) = ext
            .checked_sub(0xAA00_BB00_CC00_0001)
            .and_then(|d| usize::try_from(d).ok())
        {
            if self
                .sleepy_devices
                .get(idx)
                .is_some_and(|s| s.ext_addr == ext)
            {
                return Some(idx);
            }
        }
        self.sleepy_devices.iter().position(|s| s.ext_addr == ext)
    }

    /// Returns the current virtual RF simulation clock in microseconds.
    #[inline]
    pub fn now_us(&self) -> u64 {
        self.medium.borrow().now_us()
    }

    /// HDLC-encodes a Spinel frame and feeds it into `DualCdcBridge` on `port`.
    pub fn send_host_spinel(&mut self, port: HostPort, spinel_frame: &[u8]) {
        let mut wire = [0u8; 1040];
        let n = HdlcEncoder::encode(spinel_frame, &mut wire).expect("HDLC encode host->bridge");
        let count = self.bridge.feed_host_bytes(port, &wire[..n]);
        assert_eq!(count, 1, "bridge should accept valid HDLC frame");
    }

    /// Synchronizes [`SimThreadHost`]'s outgoing Thread MAC frame counter with the RCP's
    /// current Enh-Ack frame counter so host TX and RCP Enh-Acks share a single strictly
    /// monotonic counter space under the coordinator's extended address.
    pub fn sync_thread_frame_counter(&mut self) {
        if let Some(pan) = self.rcp.pan_config(Iid::Thread) {
            self.thread_host.sync_frame_counter(pan.frame_counter);
        }
    }

    /// Syncs the unified Thread MAC frame counter from the RCP, emits a pre-encrypted
    /// Thread/Matter light command, advances the RCP's `RcpMacFrameCounter` (`set_if_larger = 1`),
    /// and feeds both Spinel `IID 0` frames into `DualCdcBridge`.
    pub fn send_thread_light_command(&mut self, dst_ext: u64, on: bool) {
        self.sync_thread_frame_counter();
        let sp = self.thread_host.build_light_command_spinel(dst_ext, on);
        let next_fc = self.thread_host.frame_counter();
        let fc_sync = self.thread_host.set_rcp_frame_counter_spinel(next_fc, true);
        self.send_host_spinel(HostPort::Thread, &fc_sync);
        self.send_host_spinel(HostPort::Thread, &sp);
    }

    /// Syncs the unified Thread MAC frame counter from the RCP, emits a scheduled
    /// `StreamRawScheduled` Thread/Matter light command, advances the RCP's `RcpMacFrameCounter`
    /// (`set_if_larger = 1`), and feeds both Spinel `IID 0` frames into `DualCdcBridge`.
    pub fn send_thread_scheduled_light_command(
        &mut self,
        dst_ext: u64,
        on: bool,
        tx_time_us: u64,
        high_priority: bool,
    ) {
        self.sync_thread_frame_counter();
        let sp = self.thread_host.build_scheduled_light_command_spinel(
            dst_ext,
            on,
            tx_time_us,
            high_priority,
        );
        let next_fc = self.thread_host.frame_counter();
        let fc_sync = self.thread_host.set_rcp_frame_counter_spinel(next_fc, true);
        self.send_host_spinel(HostPort::Thread, &fc_sync);
        self.send_host_spinel(HostPort::Thread, &sp);
    }

    /// Pumps all queued HDLC frames from `DualCdcBridge` -> `MultipanRcp` and feeds replies back.
    pub fn pump_bridge_to_rcp(&mut self) {
        let mut wire = [0u8; 1040];
        let mut reply_wire = [0u8; 1040];

        while let Ok(Some((_port, n))) = self.bridge.poll_radio_tx_hdlc(&mut wire) {
            for &b in &wire[..n] {
                if let Ok(Some(spinel_payload)) = self.rcp_hdlc_dec.feed_byte(b) {
                    let pending_before = self.rcp.arbiter().pending_count(Iid::Thread)
                        + self.rcp.arbiter().pending_count(Iid::Zigbee);
                    let reply = self
                        .rcp
                        .handle_spinel_frame(spinel_payload)
                        .expect("RCP Spinel handle");
                    let pending_after = self.rcp.arbiter().pending_count(Iid::Thread)
                        + self.rcp.arbiter().pending_count(Iid::Zigbee);
                    if pending_after > pending_before && !self.rcp_poll_in_backoff {
                        self.rcp_poll_ready_us = 0;
                    }
                    if let Some(reply) = reply {
                        let rn = HdlcEncoder::encode(reply.as_bytes(), &mut reply_wire)
                            .expect("HDLC encode rcp->bridge");
                        self.bridge.feed_radio_bytes(&reply_wire[..rn]);
                    }
                }
            }
        }
    }

    /// Pumps all queued HDLC frames from `DualCdcBridge` -> `SimThreadHost` & `ZigbeeHost`.
    pub fn pump_bridge_to_hosts(&mut self) {
        let mut wire = [0u8; 1040];
        let now = self.now_us();

        // Thread host (IID 0)
        if self.bridge.is_host_connected(HostPort::Thread) {
            while let Ok(Some(n)) = self.bridge.poll_host_rx_hdlc(HostPort::Thread, &mut wire) {
                for &b in &wire[..n] {
                    if let Ok(Some(spinel_payload)) = self.thread_hdlc_dec.feed_byte(b) {
                        if self.thread_host.handle_spinel_rx(spinel_payload).is_ok() {
                            self.thread_events += 1;
                        }
                    }
                }
            }
        }

        // Zigbee host (IID 1)
        if self.bridge.is_host_connected(HostPort::Zigbee) {
            while let Ok(Some(n)) = self.bridge.poll_host_rx_hdlc(HostPort::Zigbee, &mut wire) {
                for &b in &wire[..n] {
                    if let Ok(Some(spinel_payload)) = self.zigbee_hdlc_dec.feed_byte(b) {
                        if let Ok(event) = self.zigbee_host.handle_spinel_rx(spinel_payload, now) {
                            self.zigbee_events += 1;
                            if let zigbee_host::HostEvent::AttributeReports {
                                src_addr,
                                src_ep,
                                cluster_id,
                                reports,
                            } = event
                            {
                                self.zigbee_attr_reports
                                    .push((src_addr, src_ep, cluster_id, reports));
                            }
                        }
                    }
                }
            }
        }
    }

    /// Schedules a simulated device transmission on the virtual RF medium.
    pub fn schedule_device_tx(
        &mut self,
        tx_start_us: u64,
        sender: NodeId,
        bytes: Vec<u8>,
        expect_ack_seq: Option<u8>,
    ) {
        let seq_id = self.next_scheduled_tx_seq;
        self.next_scheduled_tx_seq += 1;
        self.scheduled_device_tx.push(Reverse(ScheduledDeviceTx {
            tx_start_us,
            seq_id,
            sender,
            bytes,
            expect_ack_seq,
        }));
    }

    /// Fires the discrete mid-frame `BCMATCH` ISR hook on the RCP when the header prefix
    /// finishes arriving on-air (independent of any later mid-payload collision).
    fn deliver_bcmatch(&mut self, frame_idx: usize) {
        let rcp_ch = self.rcp.channel();
        let medium = self.medium.borrow();
        let frame = medium.frame(frame_idx);
        let Some(bcmatch_us) = frame.bcmatch_us else {
            return;
        };
        if frame.bcmatch_prefix_len == 0 || frame.bcmatch_prefix_len > frame.bytes.len() {
            return;
        }
        if medium.can_node_receive_header(NodeId::Rcp, rcp_ch, frame, bcmatch_us) {
            let _ = self.rcp.on_header_prefix(
                &frame.bytes[..frame.bcmatch_prefix_len],
                frame.tx_start_us,
                Some(frame.bytes.len()),
            );
        }
    }

    /// Delivers a completed on-air frame to the RCP (or aborts RX on collision) and all 35 devices.
    fn deliver_completed_frame(&mut self, frame_idx: usize) {
        let rcp_ch = self.rcp.channel();

        // 1. Copy frame bytes to a stack buffer before dropping the `medium` borrow so
        //    `rcp.on_frame_received` can safely `borrow_mut()` `medium` when transmitting an ACK.
        let mut stack_buf = [0u8; MAX_PSDU_LEN];
        let (rcp_can_rx, rcp_abort, tx_end_us, frame_len) = {
            let medium = self.medium.borrow();
            let frame = medium.frame(frame_idx);
            let can_rx = medium.can_node_receive(NodeId::Rcp, rcp_ch, frame);
            if can_rx {
                let len = frame.bytes.len();
                stack_buf[..len].copy_from_slice(&frame.bytes);
                (true, false, frame.tx_end_us, len)
            } else {
                let abort = frame.sender != NodeId::Rcp
                    && frame.channel == rcp_ch
                    && medium.has_audible_collision(NodeId::Rcp, frame)
                    && medium.can_hear(frame.sender, NodeId::Rcp);
                (false, abort, frame.tx_end_us, 0)
            }
        };

        if rcp_can_rx {
            let outcome = self
                .rcp
                .on_frame_received(&stack_buf[..frame_len], tx_end_us);
            if matches!(outcome, RxOutcome::Received { .. }) {
                let mut wire = [0u8; 1040];
                for pkt in outcome.iter_packets() {
                    let n =
                        HdlcEncoder::encode(pkt.as_bytes(), &mut wire).expect("HDLC encode RCP RX");
                    self.bridge.feed_radio_bytes(&wire[..n]);
                }
                // An incoming ACK may have cleared `arbiter.active_tx`; wake up Busy waits.
                if self.rcp_poll_waiting_on_busy {
                    self.rcp_poll_ready_us = 0;
                    self.rcp_poll_waiting_on_busy = false;
                }
            }
        } else if rcp_abort {
            // Frame collided mid-air (possibly after BCMATCH prepared a pending ACK):
            // discard pending_ack without advancing frame_counter.
            self.rcp.on_rx_abort();
        }

        let medium = self.medium.borrow();
        let frame = medium.frame(frame_idx);
        if (frame.collided && !medium.has_blocked_links()) || frame.channel != SHARED_CHANNEL {
            return;
        }
        let Ok(parsed) = parse_frame(&frame.bytes) else {
            return;
        };
        let push_replies = |sender: NodeId,
                            replies: Vec<(u64, Vec<u8>)>,
                            scheduled: &mut BinaryHeap<Reverse<ScheduledDeviceTx>>,
                            next_seq: &mut u64| {
            for (tx_start_us, bytes) in replies {
                let seq_id = *next_seq;
                *next_seq += 1;
                scheduled.push(Reverse(ScheduledDeviceTx {
                    tx_start_us,
                    seq_id,
                    sender,
                    bytes,
                    expect_ack_seq: None,
                }));
            }
        };

        // 2. Deliver to IKEA Zigbee bulbs (O(1) unicast lookup, full fan-out only on 0xFFFF broadcast)
        if parsed.prefix.fcf.frame_type == FrameType::Data {
            match parsed.prefix.dst_addr {
                Addr::Short(0xFFFF) => {
                    for bulb in &mut self.bulbs {
                        let id = bulb.node_id();
                        if medium.can_node_receive(id, SHARED_CHANNEL, frame) {
                            let replies = bulb.on_air_rx_parsed(frame, &parsed);
                            push_replies(
                                id,
                                replies,
                                &mut self.scheduled_device_tx,
                                &mut self.next_scheduled_tx_seq,
                            );
                        }
                    }
                }
                Addr::Short(short) => {
                    if let Some(idx) = self.bulb_idx(short) {
                        let bulb = &mut self.bulbs[idx];
                        let id = bulb.node_id();
                        if medium.can_node_receive(id, SHARED_CHANNEL, frame) {
                            let replies = bulb.on_air_rx_parsed(frame, &parsed);
                            push_replies(
                                id,
                                replies,
                                &mut self.scheduled_device_tx,
                                &mut self.next_scheduled_tx_seq,
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        // 3. Deliver to Thread KAJPLATS nodes (O(1) extended-address lookup)
        if parsed.prefix.fcf.frame_version == FrameVersion::Ieee2015
            && matches!(
                parsed.prefix.fcf.frame_type,
                FrameType::Ack | FrameType::Data
            )
        {
            if let Addr::Extended(ext) = parsed.prefix.dst_addr {
                if let Some(idx) = self.thread_idx_by_ext(ext) {
                    let node = &mut self.thread_nodes[idx];
                    let id = node.node_id();
                    if medium.can_node_receive(id, SHARED_CHANNEL, frame) {
                        let replies = node.on_air_rx_parsed(frame, &parsed);
                        push_replies(
                            id,
                            replies,
                            &mut self.scheduled_device_tx,
                            &mut self.next_scheduled_tx_seq,
                        );
                    }
                }
            }
        }

        // 4. Deliver to Sleepy End Devices (O(1) extended lookup for 2015 Enh-Ack, scan for 2006 Imm-Ack)
        if parsed.prefix.fcf.frame_type == FrameType::Ack {
            if parsed.prefix.fcf.frame_version == FrameVersion::Ieee2015 {
                if let Addr::Extended(ext) = parsed.prefix.dst_addr {
                    if let Some(idx) = self.sed_idx_by_ext(ext) {
                        let sed = &mut self.sleepy_devices[idx];
                        let id = sed.node_id();
                        if medium.can_node_receive(id, SHARED_CHANNEL, frame) {
                            sed.on_air_rx_parsed(frame, &parsed);
                        }
                    }
                }
            } else {
                for sed in &mut self.sleepy_devices {
                    let id = sed.node_id();
                    if medium.can_node_receive(id, SHARED_CHANNEL, frame) {
                        sed.on_air_rx_parsed(frame, &parsed);
                    }
                }
            }
        }
    }

    /// Fires any scheduled device transmissions at or before `up_to_us`.
    fn fire_scheduled_device_tx(&mut self, up_to_us: u64) {
        while self
            .scheduled_device_tx
            .peek()
            .is_some_and(|Reverse(item)| item.tx_start_us <= up_to_us)
        {
            let Reverse(item) = self.scheduled_device_tx.pop().unwrap();
            let tx_end_us = self.medium.borrow_mut().transmit_end_us(
                item.sender,
                SHARED_CHANNEL,
                item.tx_start_us,
                &item.bytes,
            );
            if let Some(seq) = item.expect_ack_seq {
                match item.sender {
                    NodeId::ThreadNode(ext) => {
                        if let Some(idx) = self.thread_idx_by_ext(ext) {
                            self.thread_nodes[idx].expect_enh_ack(seq, tx_end_us);
                        }
                    }
                    NodeId::SleepyDevice(short) => {
                        if let Some(idx) = self.sed_idx_by_short(short) {
                            self.sleepy_devices[idx].expect_ack(seq, tx_end_us);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Advances the deterministic discrete-event simulation cleanly up to `target_us`.
    ///
    /// Exercises real CCA busy + `CcaRetryQueued` / CSMA-CA backoff without any omniscient
    /// lookahead into future device transmissions: `rcp.poll_tx()` is guarded ONLY by the RCP's
    /// own physical half-duplex radio state (`!has_pending_tx(NodeId::Rcp, now)`) and its own
    /// backoff / deferral timer.
    pub fn step_to(&mut self, target_us: u64) {
        let mut guard = 0usize;
        while guard < 100_000 {
            guard += 1;
            self.pump_bridge_to_rcp();
            self.pump_bridge_to_hosts();

            let cur = self.now_us();
            let mut progressed = false;

            // 1. Fire any scheduled device TXs due at or before cur.
            let has_due_dev_tx = self
                .scheduled_device_tx
                .peek()
                .is_some_and(|Reverse(d)| d.tx_start_us <= cur);
            if has_due_dev_tx {
                self.fire_scheduled_device_tx(cur);
                progressed = true;
            }

            // 2. Fire any discrete mid-frame BCMATCH events due at or before cur.
            self.medium
                .borrow_mut()
                .pop_due_bcmatch_indices(cur, &mut self.bcmatch_scratch);
            if !self.bcmatch_scratch.is_empty() {
                for i in 0..self.bcmatch_scratch.len() {
                    let idx = self.bcmatch_scratch[i];
                    self.deliver_bcmatch(idx);
                }
                progressed = true;
            }

            // 3. Deliver any on-air frames completing at or before cur.
            self.medium
                .borrow_mut()
                .pop_completed_indices(cur, &mut self.completed_scratch);
            if !self.completed_scratch.is_empty() {
                for i in 0..self.completed_scratch.len() {
                    let idx = self.completed_scratch[i];
                    self.deliver_completed_frame(idx);
                }
                progressed = true;
            }

            if progressed {
                self.pump_bridge_to_rcp();
                self.pump_bridge_to_hosts();
                continue;
            }

            // 4. Poll RCP TX honestly whenever queued, guarded ONLY by RCP's own radio state
            //    (`!has_pending_tx(NodeId::Rcp, cur)`) and its own backoff/deferral timer.
            let rcp_has_tx = self.rcp.arbiter().pending_count(Iid::Thread) > 0
                || self.rcp.arbiter().pending_count(Iid::Zigbee) > 0;
            if rcp_has_tx
                && cur >= self.rcp_poll_ready_us
                && !self.medium.borrow().has_pending_tx(NodeId::Rcp, cur)
            {
                self.rcp_poll_waiting_on_busy = false;
                match self.rcp.poll_tx() {
                    TxPollOutcome::Transmitted { .. } => {
                        self.rcp_poll_ready_us = 0;
                        self.rcp_poll_in_backoff = false;
                        continue;
                    }
                    TxPollOutcome::CcaRetryQueued { .. } => {
                        // Honor the RCP arbiter's internal IEEE 802.15.4 CSMA-CA backoff timer.
                        self.rcp_poll_ready_us = self.rcp.arbiter().backoff_until_us();
                        self.rcp_poll_in_backoff = true;
                    }
                    TxPollOutcome::DeferredLocal { retry_after_us, .. } => {
                        self.rcp_poll_ready_us = retry_after_us;
                        self.rcp_poll_in_backoff = false;
                    }
                    TxPollOutcome::ScheduledWait { tx_time_us, .. } => {
                        self.rcp_poll_ready_us = tx_time_us;
                        self.rcp_poll_in_backoff = false;
                    }
                    TxPollOutcome::Busy => {
                        self.rcp_poll_ready_us = cur.saturating_add(250);
                        self.rcp_poll_waiting_on_busy = true;
                        self.rcp_poll_in_backoff = false;
                    }
                    TxPollOutcome::HalError { .. } => {
                        self.rcp_poll_ready_us = cur.saturating_add(250);
                        self.rcp_poll_in_backoff = true;
                    }
                    TxPollOutcome::Idle | TxPollOutcome::ChannelAccessFailure { .. } => {
                        self.rcp_poll_ready_us = 0;
                        self.rcp_poll_in_backoff = false;
                    }
                }
            }

            // 5. Compute earliest discrete event strictly after cur, up to target_us.
            let mut next_event = target_us;
            if let Some(Reverse(d)) = self.scheduled_device_tx.peek() {
                if d.tx_start_us < next_event {
                    next_event = d.tx_start_us;
                }
            }
            if let Some(t) = self.medium.borrow().next_undelivered_bcmatch_us() {
                if t < next_event {
                    next_event = t;
                }
            }
            if let Some(t) = self.medium.borrow().next_undelivered_end_us() {
                if t < next_event {
                    next_event = t;
                }
            }
            if rcp_has_tx && self.rcp_poll_ready_us > cur && self.rcp_poll_ready_us < next_event {
                next_event = self.rcp_poll_ready_us;
            }

            if next_event > cur {
                self.medium.borrow_mut().advance_to(next_event);
            } else {
                break;
            }
        }

        self.pump_bridge_to_rcp();
        self.pump_bridge_to_hosts();
    }
}

/// Scenario 1: Fires 20 Zigbee light-off commands + 10 Thread light-off commands simultaneously.
/// Proves 20/20 Zigbee bulbs turn OFF (collapsed into 1 Groupcast!) AND 10/10 Thread devices
/// turn OFF with 0 dropped Thread Enh-Acks and 0 RF collisions.
pub fn scenario_siri_20_bulb_plus_10_thread_burst() -> ScenarioMetrics {
    let mut h = SimHarness::new();
    h.step_to(10_000);

    // Fire 20 Zigbee light-off commands over 40 ms (inside the 100 ms coalescing window).
    for (i, addr) in (0x1001u16..=0x1014u16).enumerate() {
        let cmd_t = 10_000 + (i as u64) * 2_000;
        let accepted = h.zigbee_host.command_light_on_off(addr, false, cmd_t);
        assert!(
            accepted,
            "Zigbee bulb {:#06x} command should be accepted",
            addr
        );
    }

    // Simultaneously fire 10 encrypted IEEE 802.15.4-2015 Thread light-off commands!
    let thread_exts: Vec<u64> = h.thread_nodes.iter().map(|n| n.ext_addr).collect();
    for ext in thread_exts {
        h.send_thread_light_command(ext, false);
    }

    // Step through the Thread burst + Zigbee 100 ms coalescing window.
    h.step_to(120_000);

    // Tick ZigbeeHost at 120 ms -> emits ONE single coalesced APS Groupcast for all 20 bulbs!
    let zb_frames = h.zigbee_host.tick(120_000);
    assert_eq!(
        zb_frames.len(),
        1,
        "20 Zigbee bulb commands MUST collapse into 1 APS Groupcast"
    );
    for f in &zb_frames {
        h.send_host_spinel(HostPort::Zigbee, f);
    }

    h.step_to(250_000);

    let bulbs_off = h.bulbs.iter().filter(|b| !b.on).count();
    let thread_off = h.thread_nodes.iter().filter(|n| !n.on).count();
    let thread_acks = h.thread_host.rx_enh_ack_count;
    let collisions = h.medium.borrow().collision_count();
    let coalesced = h.zigbee_host.shaper_stats().coalesced_groupcasts;

    assert_eq!(bulbs_off, 20, "20/20 Zigbee bulbs must turn OFF");
    assert_eq!(coalesced, 1, "must collapse into exactly 1 Groupcast");
    assert_eq!(thread_off, 10, "10/10 Thread devices must turn OFF");
    assert_eq!(
        thread_acks, 10,
        "0 dropped Thread Enh-Acks (10/10 received)"
    );
    assert_eq!(collisions, 0, "0 RF collisions");

    let total_air_frames = h.medium.borrow().total_frames();
    ScenarioMetrics {
        name: "1. Siri 20-Bulb + 10-Thread Burst",
        passed: true,
        total_air_frames,
        rf_collisions: collisions,
        thread_enh_acks: thread_acks,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: format!(
            "20/20 Zigbee OFF (1 Groupcast), 10/10 Thread OFF, {}/10 Enh-Acks",
            thread_acks
        ),
    }
}

/// Scenario 2: Triggers Zigbee DTR/RTS disconnect mid-Thread traffic.
/// Proves ESP32-S3 injects `SoftResetIid`, clears only Zigbee state, Thread loses 0 frames,
/// and Zigbee cleanly resumes after reconnect!
pub fn scenario_zigbee_crash_hot_restart_zero_thread_loss() -> ScenarioMetrics {
    let mut h = SimHarness::new();
    h.step_to(10_000);

    // Populate a Zigbee source-match entry strictly via Spinel IID 1 through DualCdcBridge.
    let pre_crash_zb = h.zigbee_host.command_light_on_off(0x1001, false, 10_000);
    assert!(pre_crash_zb);
    let mut zb_src_match_buf = [0u8; 32];
    let zb_src_match_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 1),
            cmd: SpinelCmd::PropValueInsert,
            prop: Some(SpinelProp::MacSrcMatchShortEntries),
            payload: &0x1001u16.to_le_bytes(),
        },
        &mut zb_src_match_buf,
    )
    .expect("encode Zigbee MacSrcMatchShortEntries");
    h.send_host_spinel(HostPort::Zigbee, &zb_src_match_buf[..zb_src_match_len]);
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();
    let thread_src_match_before = h.rcp.src_match().count_iid(Iid::Thread);
    let thread_fc_before = h.rcp.pan_config(Iid::Thread).unwrap().frame_counter;
    assert_eq!(h.rcp.src_match().count_iid(Iid::Zigbee), 1);

    // Enqueue 4 Thread commands before the crash, plus a stale Zigbee frame in the bridge TX ring.
    for i in 0..4 {
        let ext = h.thread_nodes[i].ext_addr;
        h.send_thread_light_command(ext, false);
    }
    let stale_zb = h.zigbee_host.init_spinel_frames()[0].clone();
    h.send_host_spinel(HostPort::Zigbee, &stale_zb);

    // Mid-Thread traffic: zigbeed crashes on Pi 5 -> USB CDC DTR/RTS drops!
    h.bridge
        .on_control_line_state(HostPort::Zigbee, false, false);
    assert_eq!(
        h.bridge
            .telemetry()
            .port(HostPort::Zigbee)
            .soft_resets_injected,
        1
    );

    // Enqueue 4 more Thread commands while Zigbee is down!
    for i in 4..8 {
        let ext = h.thread_nodes[i].ext_addr;
        h.send_thread_light_command(ext, false);
    }

    h.step_to(100_000);

    // Verify SoftResetIid cleared ONLY Zigbee state and left Thread completely untouched!
    assert_eq!(h.rcp.telemetry().soft_resets, 1);
    assert_eq!(h.rcp.src_match().count_iid(Iid::Zigbee), 0);
    assert_eq!(h.rcp.arbiter().pending_count(Iid::Zigbee), 0);
    assert_eq!(
        h.rcp.src_match().count_iid(Iid::Thread),
        thread_src_match_before
    );
    assert_eq!(
        h.rcp.pan_config(Iid::Thread).unwrap().frame_counter,
        thread_fc_before + 8
    );
    assert_eq!(
        h.thread_host.rx_enh_ack_count, 8,
        "Thread must lose 0 frames across Zigbee crash"
    );
    let thread_off = h.thread_nodes.iter().take(8).filter(|n| !n.on).count();
    assert_eq!(thread_off, 8);

    // Zigbee host restarts and reconnects on USB CDC (DTR/RTS asserted), restoring monotonic NV FC.
    let saved_zb_fc = h.zigbee_host.nwk_frame_counter().saturating_add(1_000);
    h.bridge.on_control_line_state(HostPort::Zigbee, true, true);
    let mut zb_restart_cfg = ZigbeeHostConfig::new(
        ZIGBEE_PAN_ID,
        ZIGBEE_COORD_EXT,
        ZIGBEE_NWK_KEY,
        SHARED_CHANNEL,
    );
    zb_restart_cfg.initial_nwk_frame_counter = saved_zb_fc;
    h.zigbee_host = ZigbeeHost::new(zb_restart_cfg);
    h.zigbee_host
        .register_group(ZIGBEE_GROUP_ID, 0x1001u16..=0x1014u16);
    let reinit = h.zigbee_host.init_spinel_frames();
    for f in &reinit {
        h.send_host_spinel(HostPort::Zigbee, f);
    }
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    // Send a fresh Zigbee light burst after hot-restart to prove clean recovery!
    for (i, addr) in (0x1001u16..=0x1014u16).enumerate() {
        assert!(h
            .zigbee_host
            .command_light_on_off(addr, false, 110_000 + (i as u64) * 2_000));
    }
    let post_frames = h.zigbee_host.tick(220_000);
    assert_eq!(post_frames.len(), 1);
    for f in &post_frames {
        h.send_host_spinel(HostPort::Zigbee, f);
    }

    h.step_to(260_000);

    let bulbs_off = h.bulbs.iter().filter(|b| !b.on).count();
    let collisions = h.medium.borrow().collision_count();
    assert_eq!(bulbs_off, 20, "Zigbee cleanly resumed and turned off group");
    assert_eq!(collisions, 0);

    let total_air_frames = h.medium.borrow().total_frames();
    ScenarioMetrics {
        name: "2. Zigbee Crash & Hot-Restart",
        passed: true,
        total_air_frames,
        rf_collisions: collisions,
        thread_enh_acks: h.thread_host.rx_enh_ack_count,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: "SoftResetIid=1, Thread loss=0/8, Zigbee resumed 20/20".to_string(),
    }
}

/// Scenario 3: Runs sleepy sensor Data Requests + Thread 2015 encrypted frames.
/// Proves every Imm-Ack and Enh-Ack lands strictly within 192 us, decrypts cleanly with
/// valid MIC & CSL IE, and sets exact FPB (`frame_pending`).
pub fn scenario_sed_poll_storm_and_192us_enh_ack() -> ScenarioMetrics {
    let mut h = SimHarness::new();
    let mut t = 10_000u64;

    // 2 rounds of polls from all 5 Sleepy End Devices (6 Imm-Ack polls + 4 Enh-Ack polls = 10).
    for _round in 0..2 {
        for idx in 0..h.sleepy_devices.len() {
            let sender = h.sleepy_devices[idx].node_id();
            let (seq, frame) = h.sleepy_devices[idx].build_data_request();
            h.schedule_device_tx(t, sender, frame, Some(seq));
            t += 5_000;
        }
    }

    // 5 Thread KAJPLATS devices send encrypted 2015 uplink frames expecting encrypted Enh-Ack + CSL IE.
    for idx in 0..5 {
        let sender = h.thread_nodes[idx].node_id();
        let (seq, frame) = h.thread_nodes[idx].build_uplink_frame(b"thread-mle-child-update");
        h.schedule_device_tx(t, sender, frame, Some(seq));
        t += 5_000;
    }

    h.step_to(t + 20_000);

    // Helper matching IEEE 802.15.4-2015 §7.4.2.3 exact CSL Phase from Enh-Ack MHR TX timestamp.
    let expected_csl_phase = |ack_tx_start_us: u64| -> u16 {
        let ack_mhr_tx_us = ack_tx_start_us.saturating_add(192);
        let period_us = (THREAD_CSL_PERIOD as u64) * 160;
        let ref_us = THREAD_CSL_PHASE_REF_US;
        let delta_us = if ref_us >= ack_mhr_tx_us {
            (ref_us - ack_mhr_tx_us) % period_us
        } else {
            let elapsed = (ack_mhr_tx_us - ref_us) % period_us;
            if elapsed == 0 {
                0
            } else {
                period_us - elapsed
            }
        };
        (delta_us / 160) as u16
    };

    // Verify all 5 SEDs: 2 verified ACKs each, 0 timing errors, 0 FPB mismatches, 0 crypto errors.
    let mut sed_acks_verified = 0u64;
    for sed in &h.sleepy_devices {
        assert_eq!(
            sed.acks_verified, 2,
            "SED {:#06x} must verify 2 ACKs",
            sed.short_addr
        );
        assert_eq!(
            sed.timing_errors, 0,
            "SED {:#06x} 192 us timing violation",
            sed.short_addr
        );
        assert_eq!(
            sed.fpb_mismatches, 0,
            "SED {:#06x} FPB mismatch",
            sed.short_addr
        );
        assert_eq!(
            sed.crypto_errors, 0,
            "SED {:#06x} CCM* error",
            sed.short_addr
        );
        assert_eq!(
            sed.replay_drops, 0,
            "SED {:#06x} replay drop",
            sed.short_addr
        );
        assert_eq!(sed.last_ack_fpb, Some(sed.expected_fpb));
        if sed.use_2015_enh_ack {
            let csl = sed
                .last_csl_ie
                .expect("2015 SED Enh-Ack must carry valid CSL IE");
            assert_eq!(csl.csl_period, THREAD_CSL_PERIOD);
            let ack_ts = sed
                .last_ack_tx_start_us
                .expect("2015 SED must record Enh-Ack tx_start_us");
            assert_eq!(
                csl.csl_phase,
                expected_csl_phase(ack_ts),
                "2015 SED {:#06x} Enh-Ack csl_phase must match exact MHR TX timestamp",
                sed.short_addr
            );
        }
        sed_acks_verified += sed.acks_verified;
    }

    // Verify all 5 Thread nodes: valid 192 us Enh-Ack, valid CCM* MIC, exact CSL IE phase & period.
    let mut node_enh_acks_verified = 0u64;
    let mut csl_ies_parsed = 0u64;
    for node in h.thread_nodes.iter().take(5) {
        assert_eq!(node.enh_acks_verified, 1);
        assert_eq!(node.csl_ies_parsed, 1);
        assert_eq!(node.ack_timing_errors, 0);
        assert_eq!(node.crypto_errors, 0);
        let csl = node.last_csl_ie.expect("Thread node must parse CSL IE");
        assert_eq!(csl.csl_period, THREAD_CSL_PERIOD);
        let ack_ts = node
            .last_ack_tx_start_us
            .expect("Thread node must record Enh-Ack tx_start_us");
        assert_eq!(
            csl.csl_phase,
            expected_csl_phase(ack_ts),
            "Thread node {:#06x} Enh-Ack csl_phase must match exact MHR TX timestamp",
            node.short_addr
        );
        node_enh_acks_verified += node.enh_acks_verified;
        csl_ies_parsed += node.csl_ies_parsed;
    }

    let collisions = h.medium.borrow().collision_count();
    assert_eq!(collisions, 0);
    assert_eq!(h.rcp.telemetry().imm_acks_sent, 6);
    assert_eq!(h.rcp.telemetry().enh_acks_sent, 9); // 4 from 2015 SEDs + 5 from Thread nodes

    let total_air_frames = h.medium.borrow().total_frames();
    ScenarioMetrics {
        name: "3. SED Poll Storm & 192us Enh-Ack",
        passed: true,
        total_air_frames,
        rf_collisions: collisions,
        thread_enh_acks: h.rcp.telemetry().enh_acks_sent,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: format!(
            "SED ACKs={}/10 (0 FPB err), Thread Enh-Acks={}/5, CSL IEs={}, 0 timing err",
            sed_acks_verified, node_enh_acks_verified, csl_ies_parsed
        ),
    }
}

/// Scenario 4: Reserves a Thread CSL window while Zigbee bulk traffic is queued.
/// Proves Zigbee defers locally (`DeferredLocal`) without burning CSMA retries,
/// Thread CSL frame transmits cleanly, and exports a valid `DLT_IEEE802_15_4_WITHFCS` `.pcap`.
pub fn scenario_csl_window_protection_and_pcap_export(pcap_path: &Path) -> ScenarioMetrics {
    let mut h = SimHarness::new();
    h.step_to(48_000);

    // Reserve Thread CSL window [50_000, 60_000) strictly via Spinel IID 0 through DualCdcBridge.
    let csl_win_sp = h.thread_host.reserve_csl_window_spinel(50_000, 60_000);
    h.send_host_spinel(HostPort::Thread, &csl_win_sp);
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    // Enqueue Zigbee bulk traffic (single unicast to bulb 0x1001, not coalesced since only 1 bulb)
    // directly through ZigbeeHost -> DualCdcBridge -> RCP at t = 48_000 us.
    // Note: 0x1001 is in Group 0x0001; use an ungrouped bulb 0x1099 or enqueue via command_unicast_zcl
    // so it goes as a Zigbee unicast to bulb 0x1001!
    h.zigbee_host.command_unicast_zcl(
        0x1001,
        1,
        zigbee_host::CLUSTER_ON_OFF,
        zigbee_host::aps_zcl::build_zcl_on_off(1, zigbee_host::OnOffCmd::Off),
    );
    let zb_tx = h.zigbee_host.tick(48_000);
    assert_eq!(zb_tx.len(), 1);
    h.send_host_spinel(HostPort::Zigbee, &zb_tx[0]);
    h.pump_bridge_to_rcp();

    // At t = 48_000, Zigbee frame airtime (~2500 us) overlaps CSL start 50_000 -> MUST defer locally!
    let poll_res = h.rcp.poll_tx();
    assert_eq!(
        poll_res,
        TxPollOutcome::DeferredLocal {
            iid: Iid::Zigbee,
            retry_after_us: 60_000,
        }
    );
    assert_eq!(
        h.rcp.arbiter().peek_zigbee().unwrap().csma_retries,
        0,
        "local CSL deferral must NOT burn CSMA retries"
    );

    // Enqueue high-priority Thread CSL frame scheduled inside the protected window at t = 52_000
    // strictly via Spinel IID 0 `StreamRawScheduled` through DualCdcBridge.
    let target_ext = h.thread_nodes[0].ext_addr;
    h.send_thread_scheduled_light_command(target_ext, false, 52_000, true);
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    // Step through the CSL window and past t = 60_000 so deferred Zigbee also completes!
    h.step_to(90_000);

    assert!(
        !h.thread_nodes[0].on,
        "Thread CSL frame must turn off node 0"
    );
    assert!(
        !h.bulbs[0].on,
        "Deferred Zigbee frame must turn off bulb 0x1001 after CSL window"
    );
    assert!(h.rcp.telemetry().csl_deferrals >= 1);
    assert_eq!(h.medium.borrow().collision_count(), 0);

    // Export and validate chronologically ordered standard libpcap DLT_IEEE802_15_4_WITHFCS (.pcap) file.
    let pcap = h.medium.borrow().build_pcap();
    pcap.write_to_file(pcap_path)
        .expect("write sim_capture.pcap");

    let raw_pcap = std::fs::read(pcap_path).expect("read back exported pcap");
    verify_pcap_bytes(&raw_pcap, h.medium.borrow().total_frames());

    let total_air_frames = h.medium.borrow().total_frames();
    let rf_collisions = h.medium.borrow().collision_count();
    let pcap_packets = pcap.packet_count();
    ScenarioMetrics {
        name: "4. CSL Window Protection & PCAP",
        passed: true,
        total_air_frames,
        rf_collisions,
        thread_enh_acks: h.thread_host.rx_enh_ack_count,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: format!(
            "CSL deferrals={} (0 CSMA retries burned), PCAP={} pkts ({} B)",
            h.rcp.telemetry().csl_deferrals,
            pcap_packets,
            raw_pcap.len()
        ),
    }
}

/// Scenario 5: Multi-hop Zigbee Router Relay (`MAX_END_DEVICE_CHILDREN = 0`) + Hidden-Node RF Collision.
///
/// - **Part A (2-hop router relay):** Blocks direct RF between `NodeId::Rcp` and a distant sleepy
///   sensor (`0x4001`); a mains-powered Zigbee Router (`0x1001`, audible to both) receives the
///   sensor's encrypted NWK+APS+ZCL `ReportAttributes` frame, sends a 192 us MAC Imm-Ack on hop 1,
///   and re-encrypts/relays hop 2 (`aux.source_ieee = router_ieee`, end-to-end `nwk.src_addr = 0x4001`)
///   to `NodeId::Rcp` -> `ZigbeeHost::handle_spinel_rx`, verifying 2-hop delivery AND hop-accurate
///   `short_to_ieee` preservation.
/// - **Part B (Hidden-node collision):** Blocks RF between two Thread nodes `A` and `B` while both
///   can hear `NodeId::Rcp`; both check `is_channel_clear_for` -> `true` and transmit simultaneously,
///   producing a real hidden-node collision (`collided == true`) at `NodeId::Rcp`.
pub fn scenario_multihop_router_relay_and_hidden_node() -> ScenarioMetrics {
    use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};
    use zigbee_host::aps_zcl::{
        build_zcl_report_attributes, ApsHeader, AttributeReport, ZclValue, CLUSTER_ON_OFF,
    };
    use zigbee_host::{
        encrypt_nwk_frame, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
        MAX_END_DEVICE_CHILDREN,
    };

    let mut h = SimHarness::new();
    assert_eq!(MAX_END_DEVICE_CHILDREN, 0);
    assert_eq!(h.zigbee_host.config().max_end_device_children, 0);

    // ---- Part A: 2-hop Zigbee Router Relay ----
    let sensor_short: u16 = 0x4001;
    let sensor_ieee: u64 = 0x0015_8D00_0400_4001;
    let sensor_node = NodeId::SleepyDevice(sensor_short);
    let router_short: u16 = h.bulbs[0].short_addr;
    let router_ieee: u64 = h.bulbs[0].ext_addr;
    let router_node = h.bulbs[0].node_id();

    // Distant sensor cannot hear RCP directly; mains-powered router hears both.
    h.medium.borrow_mut().block_link(NodeId::Rcp, sensor_node);
    {
        let m = h.medium.borrow();
        assert!(!m.can_hear(sensor_node, NodeId::Rcp));
        assert!(!m.can_hear(NodeId::Rcp, sensor_node));
        assert!(m.can_hear(sensor_node, router_node));
        assert!(m.can_hear(router_node, NodeId::Rcp));
    }

    let zcl_report = build_zcl_report_attributes(
        1,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    );
    let aps_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false);
    let mut aps_payload = aps_hdr.encode();
    aps_payload.extend_from_slice(&zcl_report);

    let mut nwk_fcf = NwkFrameControl::data_secured();
    nwk_fcf.src_ieee = true;
    let hop1_nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: 0x0000,
        src_addr: sensor_short,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(sensor_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let hop1_aux = NwkAuxSecHeader::network_key(1, sensor_ieee, 0);
    let hop1_enc_nwk =
        encrypt_nwk_frame(&hop1_nwk_hdr, &hop1_aux, &aps_payload, &ZIGBEE_NWK_KEY).unwrap();

    let build_mac = |dst_short: u16, src_short: u16, seq: u8, payload: &[u8]| -> Vec<u8> {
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
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(ZIGBEE_PAN_ID),
            dst_addr: Addr::Short(dst_short),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut psdu).unwrap();
        psdu[..n].to_vec()
    };

    // Router establishes its authenticated 1-hop `short_to_ieee` binding (`mac.src == nwk.src_addr`)
    // via a direct NWK Link Status before relaying multi-hop traffic (unauthenticated MAC headers
    // with `mac.src != nwk.src_addr` are intentionally never trusted to learn `short_to_ieee`).
    let wrap_spinel = |mac: &[u8]| -> Vec<u8> {
        let mut buf = [0u8; 256];
        let len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: mac,
            },
            &mut buf,
        )
        .unwrap();
        buf[..len].to_vec()
    };
    // Open permit-join so ZigbeeHost can learn uncommissioned router/sensor bindings on the fly.
    h.zigbee_host.permit_join(60, 0);
    {
        let router_ls_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: 0x0000,
            src_addr: router_short,
            radius: 1,
            seq_num: 0,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let router_ls_aux = NwkAuxSecHeader::network_key(0, router_ieee, 0);
        let router_ls_payload = zigbee_host::build_link_status_cmd(&[], true, true);
        let router_ls_nwk = encrypt_nwk_frame(
            &router_ls_hdr,
            &router_ls_aux,
            &router_ls_payload,
            &ZIGBEE_NWK_KEY,
        )
        .unwrap();
        let router_ls_sp = wrap_spinel(&build_mac(0x0000, router_short, 0, &router_ls_nwk));
        h.zigbee_host
            .handle_spinel_rx(&router_ls_sp, 5_000)
            .unwrap();
    }

    let hop1_mac = build_mac(router_short, sensor_short, 1, &hop1_enc_nwk);
    h.schedule_device_tx(10_000, sensor_node, hop1_mac, None);
    h.step_to(30_000);

    // Verify hop-1 ACK, hop-2 router relay, and end-to-end delivery to ZigbeeHost.
    assert_eq!(
        h.bulbs[0].imm_acks_sent, 1,
        "router must ACK distant sensor on hop 1"
    );
    assert_eq!(
        h.bulbs[0].relayed_frames, 1,
        "router must re-encrypt and relay hop 2 to coordinator"
    );
    assert_eq!(
        h.rcp.telemetry().rx_frames,
        1,
        "RCP must receive only hop 2 from router (direct hop 1 blocked)"
    );
    assert_eq!(
        h.rcp.telemetry().imm_acks_sent,
        1,
        "RCP must send MAC Imm-Ack for hop-2 relay"
    );
    assert_eq!(h.zigbee_attr_reports.len(), 1);
    let (rep_src, rep_ep, rep_cluster, ref rep_attrs) = h.zigbee_attr_reports[0];
    assert_eq!(rep_src, sensor_short);
    assert_eq!(rep_ep, 1);
    assert_eq!(rep_cluster, CLUSTER_ON_OFF);
    assert_eq!(rep_attrs.len(), 1);
    assert_eq!(rep_attrs[0].attr_id, 0x0000);
    assert_eq!(rep_attrs[0].value, ZclValue::Bool(true));
    assert_eq!(h.medium.borrow().collision_count(), 0);

    // Verify `short_to_ieee` preserved `router_short -> router_ieee` without clobbering AND
    // did NOT passively bind `sensor_short` from a multi-hop relayed `nwk.src_ieee`.
    // Then establish `sensor_short -> sensor_ieee` via an authenticated 1-hop frame (`mac.src == nwk.src_addr`)
    // and prove cryptographically via compact-aux (`extended_nonce = false`) frames that BOTH
    // `router_short -> router_ieee` and `sensor_short -> sensor_ieee` coexist without clobbering!
    assert_eq!(h.zigbee_host.short_to_ieee(router_short), Some(router_ieee));
    assert_eq!(
        h.zigbee_host.short_to_ieee(sensor_short),
        None,
        "multi-hop relayed nwk.src_ieee must not passively bind short_to_ieee"
    );

    let compact_nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: sensor_short,
        radius: 9,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };

    // Compact frame from router_short -> must resolve router_ieee from short_to_ieee[router_short].
    // Use distinct APS counters (2, 3, 4) so APS duplicate-rejection doesn't drop them as replays.
    let mut router_compact_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
    router_compact_aps.extend_from_slice(&zcl_report);
    let router_compact_aux = NwkAuxSecHeader::network_key_compact(2, router_ieee, 0);
    let router_compact_nwk = encrypt_nwk_frame(
        &compact_nwk_hdr,
        &router_compact_aux,
        &router_compact_aps,
        &ZIGBEE_NWK_KEY,
    )
    .unwrap();
    let router_compact_sp = wrap_spinel(&build_mac(0x0000, router_short, 2, &router_compact_nwk));
    let router_compact_res = h.zigbee_host.handle_spinel_rx(&router_compact_sp, 31_000);
    assert!(
        matches!(
            router_compact_res,
            Ok(HostEvent::AttributeReports { src_addr, .. }) if src_addr == sensor_short
        ),
        "router_compact_sp failed: {router_compact_res:?}"
    );

    // Establish `sensor_short -> sensor_ieee` via an authenticated 1-hop frame (`extended_nonce = true`),
    // then verify a subsequent compact-aux frame from `sensor_short` resolves `sensor_ieee` (NOT `router_ieee`).
    let mut sensor_bind_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 3, false).encode();
    sensor_bind_aps.extend_from_slice(&zcl_report);
    let sensor_bind_aux = NwkAuxSecHeader::network_key(1, sensor_ieee, 0);
    let sensor_bind_nwk = encrypt_nwk_frame(
        &compact_nwk_hdr,
        &sensor_bind_aux,
        &sensor_bind_aps,
        &ZIGBEE_NWK_KEY,
    )
    .unwrap();
    let sensor_bind_sp = wrap_spinel(&build_mac(0x0000, sensor_short, 3, &sensor_bind_nwk));
    assert!(matches!(
        h.zigbee_host.handle_spinel_rx(&sensor_bind_sp, 31_500),
        Ok(HostEvent::AttributeReports { src_addr, .. }) if src_addr == sensor_short
    ));
    assert_eq!(h.zigbee_host.short_to_ieee(sensor_short), Some(sensor_ieee));
    assert_eq!(h.zigbee_host.short_to_ieee(router_short), Some(router_ieee));

    let mut sensor_compact_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 4, false).encode();
    sensor_compact_aps.extend_from_slice(&zcl_report);
    let sensor_compact_aux = NwkAuxSecHeader::network_key_compact(2, sensor_ieee, 0);
    let sensor_compact_nwk = encrypt_nwk_frame(
        &compact_nwk_hdr,
        &sensor_compact_aux,
        &sensor_compact_aps,
        &ZIGBEE_NWK_KEY,
    )
    .unwrap();
    let sensor_compact_sp = wrap_spinel(&build_mac(0x0000, sensor_short, 4, &sensor_compact_nwk));
    assert!(matches!(
        h.zigbee_host.handle_spinel_rx(&sensor_compact_sp, 32_000),
        Ok(HostEvent::AttributeReports { src_addr, .. }) if src_addr == sensor_short
    ));

    let fcs = h.zigbee_host.export_incoming_frame_counters();
    assert!(fcs.contains(&(router_ieee, 2)));
    assert!(fcs.contains(&(sensor_ieee, 2)));

    // ---- Part B: Hidden-Node RF Collision ----
    let hidden_a = h.thread_nodes[0].node_id();
    let hidden_b = h.thread_nodes[1].node_id();
    h.medium.borrow_mut().block_link(hidden_a, hidden_b);
    {
        let m = h.medium.borrow();
        assert!(!m.can_hear(hidden_a, hidden_b));
        assert!(!m.can_hear(hidden_b, hidden_a));
        assert!(m.can_hear(hidden_a, NodeId::Rcp));
        assert!(m.can_hear(hidden_b, NodeId::Rcp));
    }

    let t_hidden = 50_000u64;
    h.step_to(t_hidden);
    let rcp_rx_before_hidden = h.rcp.telemetry().rx_frames;

    let (_, frame_a_bytes) = h.thread_nodes[0].build_uplink_frame(b"hidden-node-a");
    let (_, frame_b_bytes) = h.thread_nodes[1].build_uplink_frame(b"hidden-node-b");

    // Node A checks CCA -> clear -> begins transmitting at t_hidden.
    assert!(h
        .medium
        .borrow()
        .is_channel_clear_for(hidden_a, SHARED_CHANNEL, t_hidden));
    let frame_a =
        h.medium
            .borrow_mut()
            .transmit(hidden_a, SHARED_CHANNEL, t_hidden, &frame_a_bytes);
    assert!(!frame_a.collided);

    // 100 us later (while Node A is mid-air): RCP hears busy channel, but hidden Node B sees CCA CLEAR!
    let t_b = t_hidden + 100;
    {
        let m = h.medium.borrow();
        assert!(!m.is_channel_clear(SHARED_CHANNEL, t_b));
        assert!(!m.is_channel_clear_for(NodeId::Rcp, SHARED_CHANNEL, t_b));
        assert!(
            m.is_channel_clear_for(hidden_b, SHARED_CHANNEL, t_b),
            "hidden node B must see CCA clear while hidden node A transmits"
        );
    }

    // Node B transmits -> real hidden-node collision at mutual receiver NodeId::Rcp!
    let frame_b = h
        .medium
        .borrow_mut()
        .transmit(hidden_b, SHARED_CHANNEL, t_b, &frame_b_bytes);
    assert!(
        frame_b.collided,
        "hidden-node TX B must collide with TX A at mutual RCP"
    );
    {
        let m = h.medium.borrow();
        let stored_a = m
            .transmissions()
            .iter()
            .find(|f| f.id == frame_a.id)
            .unwrap();
        let stored_b = m
            .transmissions()
            .iter()
            .find(|f| f.id == frame_b.id)
            .unwrap();
        assert!(stored_a.collided && stored_b.collided);
        assert!(!m.can_node_receive(NodeId::Rcp, SHARED_CHANNEL, stored_a));
        assert!(!m.can_node_receive(NodeId::Rcp, SHARED_CHANNEL, stored_b));
        assert_eq!(m.collision_count(), 1);
    }

    h.step_to(70_000);
    assert_eq!(
        h.rcp.telemetry().rx_frames,
        rcp_rx_before_hidden,
        "collided hidden-node frames must not be received by RCP"
    );
    assert_eq!(h.rcp.telemetry().enh_acks_sent, 0);

    let total_air_frames = h.medium.borrow().total_frames();
    let rf_collisions = h.medium.borrow().collision_count();
    ScenarioMetrics {
        name: "5. Multi-Hop Relay & Hidden-Node",
        passed: true,
        total_air_frames,
        rf_collisions,
        thread_enh_acks: h.thread_host.rx_enh_ack_count,
        imm_acks: h.rcp.telemetry().imm_acks_sent + h.bulbs[0].imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: format!(
            "2-hop relay=1 (short_to_ieee hop-accurate), hidden-node colls={}",
            rf_collisions
        ),
    }
}

/// Scenario 6: Apartment-Door 26-Bulb / 280 ms Apple Home Burst + Stubborn Bulb +
/// Powered-Off Bulb + Verification Sweep.
///
/// - 26 IKEA Zigbee bulbs across 3 room groups (`10 + 8 + 8`), all initially ON.
/// - Apple Home bursts all 26 `Off` commands across 280 ms alongside 10 simultaneous Thread
///   `Off` commands.
/// - Bulb `0x1006` has `drop_next_groupcast = true` (misses its room's Groupcast, stays ON).
/// - Bulb `0x101A` has `powered_off = true` (wall switch OFF; never ACKs or responds).
/// - Post-Groupcast verification sweep probes all 26 bulbs via ZCL `ReadAttributes(OnOff)`:
///   - Stubborn bulb `0x1006` replies `ReadAttributesResponse(On)` -> `ZigbeeHost` feeds it into
///     `confirm_light_state` -> corrective unicast `Off` rescues it -> 25/26 bulbs OFF!
///   - Powered-off bulb `0x101A` exhausts its 3 APS retries cleanly (`aps_tx_failures >= 1`).
///   - 10/10 Thread devices turn OFF with 10/10 Enh-Acks (0 Thread loss) and 0 RF collisions!
pub fn scenario_apartment_door_26_bulb_burst_and_verification_sweep() -> ScenarioMetrics {
    let mut h = SimHarness::new();

    // Expand to 26 IKEA Zigbee bulbs across 3 room groups:
    // Group 0x0001: 0x1001..=0x100A (10 bulbs)
    // Group 0x0002: 0x100B..=0x1012 (8 bulbs)
    // Group 0x0003: 0x1013..=0x101A (8 bulbs)
    h.bulbs = (0x1001u16..=0x101Au16)
        .map(|addr| {
            let gid = if addr <= 0x100A {
                0x0001
            } else if addr <= 0x1012 {
                0x0002
            } else {
                0x0003
            };
            SimZigbeeBulb::new(addr, ZIGBEE_PAN_ID, gid, ZIGBEE_NWK_KEY)
        })
        .collect();
    h.zigbee_host.register_group(0x0001, 0x1001u16..=0x100Au16);
    h.zigbee_host.register_group(0x0002, 0x100Bu16..=0x1012u16);
    h.zigbee_host.register_group(0x0003, 0x1013u16..=0x101Au16);

    // Enable post-Groupcast staggered unicast verification sweep.
    h.zigbee_host.set_verification_sweep(true, 150_000, 30_000);

    // Fault injection:
    // - Bulb 0x1006 (index 5) drops its Groupcast (stubborn bulb).
    // - Bulb 0x101A (index 25) is physically powered off at the wall switch.
    h.bulbs[5].drop_next_groupcast = true;
    h.bulbs[25].powered_off = true;

    h.step_to(10_000);

    // Apple Home / Matter-Hub 280 ms apartment-door burst:
    // Room 1 (10 bulbs): t = 10..82 ms   (flushes at 110 ms -> Groupcast #1)
    // Room 2 (8 bulbs):  t = 120..176 ms (flushes at 220 ms -> Groupcast #2)
    // Room 3 (8 bulbs):  t = 230..286 ms (flushes at 330 ms -> Groupcast #3)
    let mut cmd_schedule: Vec<(u64, u16)> = Vec::with_capacity(26);
    for (i, addr) in (0x1001u16..=0x100Au16).enumerate() {
        cmd_schedule.push((10_000 + (i as u64) * 8_000, addr));
    }
    for (i, addr) in (0x100Bu16..=0x1012u16).enumerate() {
        cmd_schedule.push((120_000 + (i as u64) * 8_000, addr));
    }
    for (i, addr) in (0x1013u16..=0x101Au16).enumerate() {
        cmd_schedule.push((230_000 + (i as u64) * 8_000, addr));
    }
    cmd_schedule.sort_by_key(|&(t, _)| t);

    // Simultaneously fire 10 encrypted IEEE 802.15.4-2015 Thread light-off commands!
    let thread_exts: Vec<u64> = h.thread_nodes.iter().map(|n| n.ext_addr).collect();
    for ext in thread_exts {
        h.send_thread_light_command(ext, false);
    }

    // Drive simulation in 10 ms ticks up to 8.5 seconds so:
    // 1. All 3 room Groupcasts fire during the 280 ms burst.
    // 2. Verification sweep probes all 26 bulbs (staggered 30 ms apart).
    // 3. Stubborn bulb 0x1006 responds ReadAttributesResponse(On) -> corrective unicast Off.
    // 4. Powered-off bulb 0x101A exhausts its 3 APS retries cleanly (3 * 1.5s = 4.5s).
    let mut next_cmd = 0usize;
    let mut t = 10_000u64;
    while t <= 8_500_000 {
        while next_cmd < cmd_schedule.len() && cmd_schedule[next_cmd].0 <= t {
            let (cmd_t, addr) = cmd_schedule[next_cmd];
            assert!(h.zigbee_host.command_light_on_off(addr, false, cmd_t));
            next_cmd += 1;
        }
        h.step_to(t);
        let tx_frames = h.zigbee_host.tick(t);
        for f in &tx_frames {
            h.send_host_spinel(HostPort::Zigbee, f);
        }
        t += 10_000;
    }
    h.step_to(8_600_000);

    let bulbs_off = h.bulbs.iter().filter(|b| !b.on).count();
    let thread_off = h.thread_nodes.iter().filter(|n| !n.on).count();
    let thread_acks = h.thread_host.rx_enh_ack_count;
    let collisions = h.medium.borrow().collision_count();
    let stats = h.zigbee_host.shaper_stats();

    assert_eq!(
        bulbs_off, 25,
        "25/26 Zigbee bulbs must be OFF (including rescued stubborn bulb 0x1006)"
    );
    assert!(
        !h.bulbs[5].on,
        "stubborn bulb 0x1006 must be rescued by verification sweep"
    );
    assert!(h.bulbs[25].on, "powered-off bulb 0x101A stays unreachable");
    assert_eq!(
        stats.coalesced_groupcasts, 3,
        "26 bulbs must collapse into 3 room Groupcasts"
    );
    assert!(
        stats.verification_probes_sent >= 26,
        "verification sweep must probe all 26 bulbs (got {})",
        stats.verification_probes_sent
    );
    assert!(
        stats.verification_retries_enqueued >= 1,
        "stubborn bulb ReadAttributesResponse(On) must trigger corrective unicast Off"
    );
    assert!(
        stats.aps_tx_failures >= 1,
        "powered-off bulb must cleanly exhaust APS retries"
    );
    assert_eq!(
        h.zigbee_host.in_flight_count(),
        0,
        "no stale in-flight APS tx"
    );
    assert_eq!(thread_off, 10, "10/10 Thread devices must turn OFF");
    assert_eq!(
        thread_acks, 10,
        "0 dropped Thread Enh-Acks (10/10 received)"
    );
    assert_eq!(collisions, 0, "0 RF collisions");

    let total_air_frames = h.medium.borrow().total_frames();
    ScenarioMetrics {
        name: "6. 26-Bulb 280ms Burst & Sweep",
        passed: true,
        total_air_frames,
        rf_collisions: collisions,
        thread_enh_acks: thread_acks,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: format!(
            "25/26 OFF (3 Groupcasts, stubborn rescued, dead failed={} retries), 10/10 Thread",
            stats.aps_tx_failures
        ),
    }
}

/// Scenario 7: Coordinator Reboot & NV Frame-Counter Persistence.
///
/// Captures live encrypted incoming NWK+APS frames and outgoing coordinator frames,
/// crashes/restarts `ZigbeeHost` via USB CDC `SoftResetIid`, restores exported incoming &
/// outgoing NWK/APS frame counters, replays all captured frames (100% rejected as replays!),
/// sends fresh frames (100% accepted!), with 0 Thread loss across the reboot.
pub fn scenario_coordinator_reboot_nv_frame_counter_persistence() -> ScenarioMetrics {
    use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
    use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};
    use zigbee_host::aps_zcl::{
        build_zcl_on_off, build_zcl_report_attributes, ApsHeader, AttributeReport,
        UpdateDeviceCommand, UpdateDeviceStatus, ZclValue, ZIGBEE_ALLIANCE_09_KEY,
    };
    use zigbee_host::{
        build_zigbee_nonce, encrypt_nwk_frame, HostError, HostEvent, NwkAuxSecHeader, NwkError,
        NwkFrameControl, NwkHeader, OnOffCmd, ZigbeeKeyType, CLUSTER_ON_OFF,
    };

    let mut h = SimHarness::new();
    h.step_to(10_000);

    let wrap_spinel_rx = |mac: &[u8]| -> Vec<u8> {
        let mut buf = [0u8; 256];
        let len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: mac,
            },
            &mut buf,
        )
        .unwrap();
        buf[..len].to_vec()
    };

    let build_bulb_nwk_spinel =
        |bulb_short: u16, bulb_ext: u64, nwk_fc: u32, seq: u8, aps_payload: &[u8]| -> Vec<u8> {
            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::data_secured(),
                dst_addr: 0x0000,
                src_addr: bulb_short,
                radius: 10,
                seq_num: seq,
                dst_ieee: None,
                src_ieee: Some(bulb_ext),
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(nwk_fc, bulb_ext, 0);
            let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, &ZIGBEE_NWK_KEY).unwrap();
            let mac_fb = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(ZIGBEE_PAN_ID),
                dst_addr: Addr::Short(0x0000),
                src_pan_id: None,
                src_addr: Addr::Short(bulb_short),
                aux_security: None,
                header_ies: &[],
                payload: &enc_nwk,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let n = build_frame(&mac_fb, &mut psdu).unwrap();
            wrap_spinel_rx(&psdu[..n])
        };

    let build_aps_secured_update_device =
        |aps_counter: u8, aps_fc: u32, src_ieee: u64| -> Vec<u8> {
            let upd = UpdateDeviceCommand {
                device_ieee: 0x0015_8D00_0000_9999,
                device_short: 0x4321,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            };
            let aps_hdr = ApsHeader::command(aps_counter, true, false).encode();
            let aux = NwkAuxSecHeader {
                key_type: ZigbeeKeyType::DataKey,
                extended_nonce: true,
                sec_ctrl_upper: 0,
                frame_counter: aps_fc,
                source_ieee: Some(src_ieee),
                key_seq_num: None,
            };
            let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
            aad.extend_from_slice(&aps_hdr);
            aad.extend_from_slice(&aux.encode_crypto());
            let mut ct = upd.encode().to_vec();
            let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
            let mut mic = [0u8; 4];
            ccm_star_encrypt(
                &ZIGBEE_ALLIANCE_09_KEY,
                &nonce,
                &aad,
                &mut ct,
                SecurityLevel::EncMic32,
                &mut mic,
            )
            .unwrap();
            let mut out = aps_hdr;
            out.extend_from_slice(&aux.encode_wire());
            out.extend_from_slice(&ct);
            out.extend_from_slice(&mic);
            out
        };

    // 1. Live pre-crash traffic: coordinator sends unicast to bulb 0x1001, plus bulbs send
    //    encrypted NWK+APS frames (ReportAttributes + APS-encrypted Update-Device).
    h.zigbee_host.command_unicast_zcl(
        0x1001,
        1,
        CLUSTER_ON_OFF,
        build_zcl_on_off(1, OnOffCmd::Off),
    );
    let pre_tx = h.zigbee_host.tick(10_000);
    assert_eq!(pre_tx.len(), 1);
    h.send_host_spinel(HostPort::Zigbee, &pre_tx[0]);
    h.step_to(25_000);
    assert!(!h.bulbs[0].on);

    // Capture the live on-air coordinator->bulb frame for post-reboot replay test against bulb.
    let captured_coord_air = h
        .medium
        .borrow()
        .transmissions()
        .iter()
        .find(|f| {
            f.sender == NodeId::Rcp
                && parse_frame(&f.bytes).is_ok_and(|p| p.prefix.dst_addr == Addr::Short(0x1001))
        })
        .copied()
        .expect("must capture live coordinator unicast frame");

    // Capture 2 live incoming encrypted NWK+APS frames from bulb 0x1002 (NWK FC=10, and APS FC=5).
    let bulb2_short = h.bulbs[1].short_addr;
    let bulb2_ext = h.bulbs[1].ext_addr;
    // Register bulb2 as a known joined router so APS Update-Device from bulb2 is accepted.
    h.zigbee_host
        .import_backup_device(bulb2_short, bulb2_ext, None);
    let mut rep_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    rep_aps.extend_from_slice(&build_zcl_report_attributes(
        1,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    ));
    let captured_in_nwk = build_bulb_nwk_spinel(bulb2_short, bulb2_ext, 10, 1, &rep_aps);
    assert!(matches!(
        h.zigbee_host.handle_spinel_rx(&captured_in_nwk, 26_000),
        Ok(HostEvent::AttributeReports { src_addr, .. }) if src_addr == bulb2_short
    ));

    h.zigbee_host.permit_join(60, 26_500);
    let aps_sec_cmd = build_aps_secured_update_device(2, 5, bulb2_ext);
    let captured_in_aps = build_bulb_nwk_spinel(bulb2_short, bulb2_ext, 11, 2, &aps_sec_cmd);
    let captured_in_aps_res = h.zigbee_host.handle_spinel_rx(&captured_in_aps, 27_000);
    assert!(
        matches!(captured_in_aps_res, Ok(HostEvent::UpdateDevice { .. })),
        "captured_in_aps failed: {captured_in_aps_res:?}"
    );

    // Export NV persistence state before crash!
    let saved_out_nwk_fc = h.zigbee_host.nwk_frame_counter().saturating_add(1_000);
    let saved_out_aps_fc = h.zigbee_host.aps_frame_counter().saturating_add(1_000);
    let saved_in_nwk_fcs = h.zigbee_host.export_incoming_frame_counters();
    let saved_in_aps_fcs = h.zigbee_host.export_incoming_aps_frame_counters();
    assert!(!saved_in_nwk_fcs.is_empty());
    assert!(!saved_in_aps_fcs.is_empty());

    // 2. Concurrent Thread traffic + ZigbeeHost crash via USB CDC DTR/RTS drop -> SoftResetIid!
    for i in 0..4 {
        let ext = h.thread_nodes[i].ext_addr;
        h.send_thread_light_command(ext, false);
    }
    h.bridge
        .on_control_line_state(HostPort::Zigbee, false, false);
    for i in 4..8 {
        let ext = h.thread_nodes[i].ext_addr;
        h.send_thread_light_command(ext, false);
    }
    h.step_to(110_000);
    assert_eq!(h.rcp.telemetry().soft_resets, 1);
    assert_eq!(
        h.thread_host.rx_enh_ack_count, 8,
        "0 Thread loss across crash"
    );

    // 3. Restart ZigbeeHost with restored NV outgoing + incoming NWK & APS frame counters!
    h.bridge.on_control_line_state(HostPort::Zigbee, true, true);
    let mut restart_cfg = ZigbeeHostConfig::new(
        ZIGBEE_PAN_ID,
        ZIGBEE_COORD_EXT,
        ZIGBEE_NWK_KEY,
        SHARED_CHANNEL,
    );
    restart_cfg.initial_nwk_frame_counter = saved_out_nwk_fc;
    restart_cfg.initial_aps_frame_counter = saved_out_aps_fc;
    h.zigbee_host = ZigbeeHost::new(restart_cfg);
    h.zigbee_host
        .import_backup_device(bulb2_short, bulb2_ext, None);
    h.zigbee_host
        .restore_incoming_frame_counters(&saved_in_nwk_fcs);
    h.zigbee_host
        .restore_incoming_aps_frame_counters(&saved_in_aps_fcs);
    for f in &h.zigbee_host.init_spinel_frames() {
        h.send_host_spinel(HostPort::Zigbee, f);
    }
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    // 4. Replay ALL captured pre-crash frames -> 100% REJECTED!
    assert_eq!(
        h.zigbee_host.handle_spinel_rx(&captured_in_nwk, 120_000),
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "replayed pre-crash NWK frame must be rejected after NV restore"
    );
    assert_eq!(
        h.zigbee_host.handle_spinel_rx(&captured_in_aps, 121_000),
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "replayed pre-crash NWK+APS frame must be rejected after NV restore"
    );
    // Even with a fresh NWK FC=12, replaying the old APS FC=5 must be rejected at APS layer!
    let replayed_aps_fresh_nwk = build_bulb_nwk_spinel(bulb2_short, bulb2_ext, 12, 3, &aps_sec_cmd);
    assert_eq!(
        h.zigbee_host
            .handle_spinel_rx(&replayed_aps_fresh_nwk, 122_000),
        Err(HostError::ApsZcl(zigbee_host::ApsZclError::ReplayDetected)),
        "replayed pre-crash APS frame counter must be rejected even under fresh NWK FC"
    );
    // Replay captured coordinator->bulb frame -> bulb drops it as replay!
    let replay_drops_before = h.bulbs[0].replay_drops;
    let _ = h.bulbs[0].on_air_rx(&captured_coord_air);
    assert_eq!(
        h.bulbs[0].replay_drops,
        replay_drops_before + 1,
        "bulb must reject replayed pre-crash coordinator frame"
    );

    // 5. Fresh frames with strictly higher counters -> 100% ACCEPTED!
    let fresh_in_nwk = build_bulb_nwk_spinel(bulb2_short, bulb2_ext, 13, 4, &rep_aps);
    assert!(matches!(
        h.zigbee_host.handle_spinel_rx(&fresh_in_nwk, 125_000),
        Ok(HostEvent::AttributeReports { src_addr, .. }) if src_addr == bulb2_short
    ));
    h.zigbee_host.permit_join(60, 125_500);
    let fresh_aps_cmd = build_aps_secured_update_device(3, 6, bulb2_ext);
    let fresh_in_aps = build_bulb_nwk_spinel(bulb2_short, bulb2_ext, 14, 5, &fresh_aps_cmd);
    assert!(matches!(
        h.zigbee_host.handle_spinel_rx(&fresh_in_aps, 126_000),
        Ok(HostEvent::UpdateDevice { .. })
    ));
    // Drain the Transport-Key reply queued in response to Update-Device.
    let _ = h.zigbee_host.tick(127_000);

    // Fresh outgoing coordinator unicast to bulb 0x1001 (Turn ON) -> accepted by bulb!
    h.zigbee_host
        .command_unicast_zcl(0x1001, 1, CLUSTER_ON_OFF, build_zcl_on_off(2, OnOffCmd::On));
    let post_tx = h.zigbee_host.tick(130_000);
    assert_eq!(post_tx.len(), 1);
    h.send_host_spinel(HostPort::Zigbee, &post_tx[0]);
    h.step_to(160_000);
    assert!(
        h.bulbs[0].on,
        "fresh post-reboot coordinator command must be accepted by bulb"
    );
    assert_eq!(h.zigbee_host.in_flight_count(), 0);
    assert_eq!(h.medium.borrow().collision_count(), 0);

    let total_air_frames = h.medium.borrow().total_frames();
    let rf_collisions = h.medium.borrow().collision_count();
    ScenarioMetrics {
        name: "7. Reboot & NV Frame-Counter",
        passed: true,
        total_air_frames,
        rf_collisions,
        thread_enh_acks: h.thread_host.rx_enh_ack_count,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: "NV FC restored: 4/4 replays rejected, 3/3 fresh accepted, 0/8 Thread loss"
            .to_string(),
    }
}

/// Scenario 8: Asymmetric RF Matrix & Cross-Protocol Hidden-Node Collisions.
///
/// - **Part A (TX-Power Asymmetry via `block_link_oneway`):** High-power RCP reaches weak bulb
///   `0x1001` (`can_hear(Rcp, bulb) == true`), while weak bulb cannot reach RCP directly
///   (`can_hear(bulb, Rcp) == false`). Proves bulb receives command & turns OFF while its
///   direct MAC/APS ACKs never reach RCP, whereas a nearby router `0x1002` still hears `0x1001`.
/// - **Part B (Cross-Protocol Zigbee-vs-Thread Hidden-Node Collision & Recovery):** Blocks RF
///   between Zigbee bulb `0x1003` and Thread node `0x2001` while both hear `NodeId::Rcp`;
///   both see CCA clear and transmit simultaneously -> cross-protocol collision at RCP ->
///   both retransmit cleanly after backoff and recover 100%!
pub fn scenario_asymmetric_rf_and_cross_protocol_hidden_node() -> ScenarioMetrics {
    use ieee802154_core::frame::{build_frame, AddrMode, FrameBuilder, FrameControl};
    use zigbee_host::aps_zcl::{
        build_zcl_on_off, build_zcl_report_attributes, ApsHeader, AttributeReport, ZclValue,
    };
    use zigbee_host::{
        encrypt_nwk_frame, NwkAuxSecHeader, NwkFrameControl, NwkHeader, OnOffCmd, CLUSTER_ON_OFF,
    };

    let mut h = SimHarness::new();
    h.step_to(10_000);

    // ---- Part A: Directional TX-Power Asymmetry ----
    let weak_bulb = h.bulbs[0].node_id(); // 0x1001
    let nearby_router = h.bulbs[1].node_id(); // 0x1002
    h.medium
        .borrow_mut()
        .block_link_oneway(weak_bulb, NodeId::Rcp);
    {
        let m = h.medium.borrow();
        assert!(
            m.can_hear(NodeId::Rcp, weak_bulb),
            "RCP -> weak bulb must be audible"
        );
        assert!(
            !m.can_hear(weak_bulb, NodeId::Rcp),
            "weak bulb -> RCP must be blocked"
        );
        assert!(
            m.can_hear(weak_bulb, nearby_router),
            "weak bulb -> nearby router stays audible"
        );
    }

    let rcp_rx_before = h.rcp.telemetry().rx_frames;
    h.zigbee_host.command_unicast_zcl(
        0x1001,
        1,
        CLUSTER_ON_OFF,
        build_zcl_on_off(1, OnOffCmd::Off),
    );
    let tx = h.zigbee_host.tick(10_000);
    assert_eq!(tx.len(), 1);
    h.send_host_spinel(HostPort::Zigbee, &tx[0]);
    h.step_to(30_000);

    // Weak bulb received the high-power RCP command and turned OFF, sent Imm-Ack + APS ACK,
    // but RCP could not hear either reply due to one-way link asymmetry!
    assert!(
        !h.bulbs[0].on,
        "weak bulb must receive RCP downlink and turn OFF"
    );
    assert_eq!(h.bulbs[0].imm_acks_sent, 1);
    assert_eq!(h.bulbs[0].aps_acks_sent, 1);
    assert_eq!(
        h.rcp.telemetry().rx_frames,
        rcp_rx_before,
        "RCP must not hear weak bulb's blocked uplink replies"
    );

    // ---- Part B: Cross-Protocol Zigbee-vs-Thread Hidden-Node Collision & Recovery ----
    let zb_hidden = h.bulbs[2].node_id(); // 0x1003
    let zb_short = h.bulbs[2].short_addr;
    let zb_ext = h.bulbs[2].ext_addr;
    let th_hidden = h.thread_nodes[0].node_id(); // 0x2001

    h.medium.borrow_mut().block_link(zb_hidden, th_hidden);
    {
        let m = h.medium.borrow();
        assert!(!m.can_hear(zb_hidden, th_hidden));
        assert!(!m.can_hear(th_hidden, zb_hidden));
        assert!(m.can_hear(zb_hidden, NodeId::Rcp));
        assert!(m.can_hear(th_hidden, NodeId::Rcp));
    }

    let build_zb_report_mac = |nwk_fc: u32, mac_seq: u8| -> Vec<u8> {
        let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, mac_seq, false).encode();
        aps.extend_from_slice(&build_zcl_report_attributes(
            mac_seq,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(false),
            }],
        ));
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x0000,
            src_addr: zb_short,
            radius: 10,
            seq_num: mac_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(nwk_fc, zb_ext, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &ZIGBEE_NWK_KEY).unwrap();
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
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(ZIGBEE_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(zb_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut psdu).unwrap();
        psdu[..n].to_vec()
    };

    let t_coll = 50_000u64;
    h.step_to(t_coll);
    let zb_frame1 = build_zb_report_mac(1, 1);
    let (th_seq1, th_frame1) = h.thread_nodes[0].build_uplink_frame(b"cross-proto-thread-1");

    // Zigbee starts transmitting at t_coll; 100 us later Thread sees CCA CLEAR (hidden!) and collides!
    assert!(h
        .medium
        .borrow()
        .is_channel_clear_for(zb_hidden, SHARED_CHANNEL, t_coll));
    let f_zb = h
        .medium
        .borrow_mut()
        .transmit(zb_hidden, SHARED_CHANNEL, t_coll, &zb_frame1);
    assert!(!f_zb.collided);

    let t_th = t_coll + 100;
    assert!(
        h.medium
            .borrow()
            .is_channel_clear_for(th_hidden, SHARED_CHANNEL, t_th),
        "hidden Thread node must see CCA clear while hidden Zigbee bulb transmits"
    );
    let f_th = h
        .medium
        .borrow_mut()
        .transmit(th_hidden, SHARED_CHANNEL, t_th, &th_frame1);
    assert!(
        f_th.collided,
        "cross-protocol hidden-node TX must collide at RCP"
    );
    let _ = th_seq1;

    h.step_to(70_000);
    assert_eq!(
        h.zigbee_attr_reports.len(),
        0,
        "collided Zigbee frame dropped"
    );
    assert_eq!(
        h.thread_nodes[0].enh_acks_verified, 0,
        "collided Thread frame unacked"
    );
    assert_eq!(h.medium.borrow().collision_count(), 1);

    // Recovery: both nodes retransmit sequentially after CSMA backoff!
    let zb_frame2 = build_zb_report_mac(2, 2);
    h.schedule_device_tx(80_000, zb_hidden, zb_frame2, None);
    let (th_seq2, th_frame2) = h.thread_nodes[0].build_uplink_frame(b"cross-proto-thread-recover");
    h.schedule_device_tx(95_000, th_hidden, th_frame2, Some(th_seq2));

    h.step_to(120_000);
    assert_eq!(
        h.zigbee_attr_reports.len(),
        1,
        "recovered Zigbee report must reach ZigbeeHost"
    );
    assert_eq!(h.zigbee_attr_reports[0].0, zb_short);
    assert_eq!(
        h.thread_nodes[0].enh_acks_verified, 1,
        "recovered Thread uplink must receive verified 192 us Enh-Ack"
    );
    assert_eq!(
        h.medium.borrow().collision_count(),
        1,
        "no further collisions on recovery"
    );

    let total_air_frames = h.medium.borrow().total_frames();
    let rf_collisions = h.medium.borrow().collision_count();
    ScenarioMetrics {
        name: "8. Asymmetric RF & Cross-Proto",
        passed: true,
        total_air_frames,
        rf_collisions,
        thread_enh_acks: h.rcp.telemetry().enh_acks_sent,
        imm_acks: h.rcp.telemetry().imm_acks_sent + h.bulbs[0].imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: "1-way link asymmetry verified; Zigbee+Thread hidden-node collision recovered 100%"
            .to_string(),
    }
}

/// Scenario 9: Closed-Apartment-Door DIRIGERA Regression ("Stubborn Desk Lamp").
///
/// Reproduces the exact real-world failure that motivated Open-MultiPAN (README: "The Mystery
/// Behind the Closed Apartment Door"):
/// - 26 parallel `Off` commands fired over 280 ms: 20 Zigbee bulbs (`0x1001..=0x1014`, all
///   initially physically ON in Group `0x0001`, with bulb #20 `0x1014` as the stubborn desk lamp)
///   plus 6 encrypted IEEE 802.15.4-2015 Thread devices (`0x2001..=0x2006`) on Channel 15.
/// - Proves the 20 Zigbee `Off` commands coalesce into **1 APS Groupcast** (no 20-unicast popcorn
///   storm).
/// - Injects transient RF loss ONLY on the desk lamp (`0x1014`) during the Groupcast window and
///   proves right after Groupcast delivery that 19/20 bulbs are physically OFF while the desk lamp
///   is still physically ON.
/// - Proves Open-MultiPAN's staggered post-Groupcast `ReadAttributes(OnOff)` verification sweep
///   catches the stubborn desk lamp (`ReadAttributesResponse(OnOff = true)`), automatically sends
///   a corrective confirmed APS unicast `Off`, receives the APS ACK, and heals it well under
///   DIRIGERA's 8.2 s snap-back: **20/20 Zigbee bulbs OFF** and **6/6 Thread devices OFF** with
///   0 Thread drops and 0 RF collisions.
pub fn scenario_dirigera_closed_door_stubborn_desk_lamp() -> ScenarioMetrics {
    let mut h = SimHarness::new();

    // 20 Zigbee bulbs (0x1001..=0x1014) are already registered in ZIGBEE_GROUP_ID and ON.
    // Designate bulb #20 (0x1014, index 19) as the "stubborn desk lamp".
    const DESK_LAMP_IDX: usize = 19;
    assert_eq!(h.bulbs.len(), 20);
    assert_eq!(h.bulbs[DESK_LAMP_IDX].short_addr, 0x1014);
    assert!(h.bulbs.iter().all(|b| b.on), "all 20 bulbs start ON");

    // Enable staggered post-Groupcast ReadAttributes(OnOff) verification sweep.
    h.zigbee_host.set_verification_sweep(true, 150_000, 25_000);

    // Inject transient RF loss ONLY on the desk lamp during the initial Groupcast window.
    h.bulbs[DESK_LAMP_IDX].drop_next_groupcast = true;

    h.step_to(10_000);

    // 26 parallel `Off` commands across a 280 ms window (t = 10 ms ..= 290 ms):
    // - 20 Zigbee `Off` commands at t = 10..=86 ms (4 ms spacing, inside the 100 ms coalescing window).
    // - 6 encrypted Thread `Off` commands staggered across the full 280 ms span (10..=290 ms).
    let zb_schedule: Vec<(u64, u16)> = (0x1001u16..=0x1014u16)
        .enumerate()
        .map(|(i, addr)| (10_000 + (i as u64) * 4_000, addr))
        .collect();
    let thread_schedule: Vec<(u64, u64)> = h.thread_nodes[..6]
        .iter()
        .enumerate()
        .map(|(i, node)| (10_000 + (i as u64) * 56_000, node.ext_addr))
        .collect();
    assert_eq!(zb_schedule.len() + thread_schedule.len(), 26);
    assert_eq!(
        thread_schedule.last().unwrap().0 - zb_schedule.first().unwrap().0,
        280_000,
        "26-command burst must span 280 ms"
    );

    let mut next_zb = 0usize;
    let mut next_th = 0usize;

    // Phase 1: Deliver the 20 Zigbee commands -> 1 coalesced APS Groupcast (flushes at 110 ms),
    // stopping at 145 ms (after Groupcast delivery, before the first verification probe at 260 ms).
    let mut t = 10_000u64;
    while t <= 140_000 {
        while next_zb < zb_schedule.len() && zb_schedule[next_zb].0 <= t {
            let (cmd_t, addr) = zb_schedule[next_zb];
            assert!(h.zigbee_host.command_light_on_off(addr, false, cmd_t));
            next_zb += 1;
        }
        while next_th < thread_schedule.len() && thread_schedule[next_th].0 <= t {
            let ext = thread_schedule[next_th].1;
            h.send_thread_light_command(ext, false);
            next_th += 1;
        }
        h.step_to(t);
        let tx_frames = h.zigbee_host.tick(t);
        for f in &tx_frames {
            h.send_host_spinel(HostPort::Zigbee, f);
        }
        t += 10_000;
    }
    h.step_to(145_000);

    // Prove NO 20-unicast popcorn storm AND prove the transient desk-lamp failure happened!
    assert_eq!(
        h.zigbee_host.shaper_stats().coalesced_groupcasts,
        1,
        "20 Zigbee Off commands must coalesce into 1 APS Groupcast (not 20 unicasts)"
    );
    assert_eq!(
        h.bulbs.iter().filter(|b| !b.on).count(),
        19,
        "19/20 Zigbee bulbs must be physically OFF right after the Groupcast"
    );
    assert!(
        h.bulbs[DESK_LAMP_IDX].on,
        "stubborn desk lamp (0x1014) must still be physically ON after missing the Groupcast"
    );
    assert_eq!(
        h.bulbs[DESK_LAMP_IDX].groupcast_rx, 0,
        "stubborn desk lamp must have missed the initial APS Groupcast"
    );
    assert!(
        !h.bulbs[DESK_LAMP_IDX].drop_next_groupcast,
        "transient RF drop flag cleared after Groupcast window"
    );

    // Phase 2: Advance through the remainder of the 280 ms Thread burst and the staggered
    // ReadAttributes(OnOff) verification sweep (well under DIRIGERA's 8.2 s snap-back).
    let mut desk_lamp_healed_us: Option<u64> = None;
    while t <= 2_500_000 {
        while next_th < thread_schedule.len() && thread_schedule[next_th].0 <= t {
            let ext = thread_schedule[next_th].1;
            h.send_thread_light_command(ext, false);
            next_th += 1;
        }
        h.step_to(t);
        let tx_frames = h.zigbee_host.tick(t);
        for f in &tx_frames {
            h.send_host_spinel(HostPort::Zigbee, f);
        }
        if desk_lamp_healed_us.is_none() && !h.bulbs[DESK_LAMP_IDX].on {
            desk_lamp_healed_us = Some(t);
        }
        t += 10_000;
    }
    h.step_to(2_600_000);

    let healed_us =
        desk_lamp_healed_us.expect("stubborn desk lamp must be healed by verification sweep");
    assert!(
        healed_us < 8_200_000,
        "stubborn desk lamp must heal well under DIRIGERA's 8.2 s snap-back (healed at {} ms)",
        healed_us / 1_000
    );

    let bulbs_off = h.bulbs.iter().filter(|b| !b.on).count();
    let thread_off = h.thread_nodes[..6].iter().filter(|n| !n.on).count();
    let thread_acks = h.thread_host.rx_enh_ack_count;
    let collisions = h.medium.borrow().collision_count();
    let stats = h.zigbee_host.shaper_stats();

    assert_eq!(
        bulbs_off, 20,
        "20/20 Zigbee bulbs must be physically OFF (including stubborn desk lamp 0x1014)"
    );
    assert!(
        !h.bulbs[DESK_LAMP_IDX].on,
        "stubborn desk lamp 0x1014 must be physically OFF"
    );
    assert_eq!(
        stats.coalesced_groupcasts, 1,
        "20 Zigbee commands must stay collapsed into exactly 1 APS Groupcast"
    );
    assert!(
        stats.verification_probes_sent >= 20,
        "verification sweep must probe all 20 bulbs (got {})",
        stats.verification_probes_sent
    );
    assert!(
        stats.verification_retries_enqueued >= 1,
        "ReadAttributesResponse(OnOff=true) from desk lamp must enqueue corrective APS unicast Off"
    );
    assert_eq!(
        stats.aps_tx_failures, 0,
        "corrective unicast and all verification probes must receive APS ACKs"
    );
    assert_eq!(
        h.zigbee_host.in_flight_count(),
        0,
        "no stale in-flight APS transactions"
    );
    assert!(
        h.bulbs[DESK_LAMP_IDX].unicast_rx >= 2,
        "desk lamp must receive ReadAttributes probe + corrective Off unicast"
    );
    assert!(
        h.bulbs[DESK_LAMP_IDX].aps_acks_sent >= 2,
        "desk lamp must send APS ACKs for probe + corrective Off"
    );
    assert_eq!(thread_off, 6, "6/6 Thread devices must turn OFF");
    assert_eq!(
        thread_acks, 6,
        "6/6 Thread Enh-Acks received (0 Thread drops)"
    );
    assert_eq!(collisions, 0, "0 RF collisions");

    let total_air_frames = h.medium.borrow().total_frames();
    ScenarioMetrics {
        name: "9. DIRIGERA Stubborn Desk Lamp",
        passed: true,
        total_air_frames,
        rf_collisions: collisions,
        thread_enh_acks: thread_acks,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: format!(
            "20/20 OFF (1 Groupcast, desk lamp healed in {} ms < 8200 ms), 6/6 Thread",
            healed_us / 1_000
        ),
    }
}

/// Scenario 10: MegaScale-400 - 200 Zigbee 3.0 Bulbs (10 Room Groups) + 200 Encrypted
/// Matter-over-Thread 1.4 Devices on One Shared Channel 15 Radio.
///
/// Stress-tests the entire MultiPAN stack (`ZigbeeHost` + `SimThreadHost` -> `DualCdcBridge` ->
/// `MultipanRcp<SimRadioHal>` -> `VirtualRfMedium`) under a whole-mansion "Hey Siri, turn off all
/// 400 devices" burst:
/// - 200 Zigbee bulbs (`0x1001..=0x10C8`) across 10 room groups (`0x0001..=0x000A`, 20/room),
///   with 10 stubborn bulbs (1 per room, 5% RF loss) dropping their initial APS Groupcast.
/// - 200 encrypted IEEE 802.15.4-2015 Thread 1.4 devices (`0x2001..=0x20C8`) streamed under
///   real `DualCdcBridge` / `TxArbiter` backpressure alongside the 10 Zigbee Groupcasts.
/// - Proves 200 Zigbee commands collapse into **10 APS Groupcasts** (95% airtime reduction),
///   all 10 stubborn bulbs are caught by `StormShaper`'s post-Groupcast `ReadAttributes(OnOff)`
///   verification sweep and healed via corrective confirmed APS unicast `Off`, and final state is
///   **200/200 Zigbee OFF**, **200/200 Thread OFF & Enh-ACKed**, **0 RF collisions**.
pub fn scenario_megascale_200_zigbee_200_thread() -> ScenarioMetrics {
    let wall_start = std::time::Instant::now();

    const ROOM_COUNT: usize = 10;
    const BULBS_PER_ROOM: usize = 20;
    const TOTAL_BULBS: usize = ROOM_COUNT * BULBS_PER_ROOM; // 200
    const TOTAL_THREAD: usize = 200;

    let mut h = SimHarness::new();
    h.medium.borrow_mut().advance_to(0);

    // 1. Provision 200 Zigbee 3.0 bulbs (0x1001..=0x10C8) across 10 room groups (0x0001..=0x000A).
    h.bulbs = (0..TOTAL_BULBS)
        .map(|i| {
            let short_addr = 0x1001u16 + (i as u16);
            let group_id = ((i / BULBS_PER_ROOM) + 1) as u16;
            SimZigbeeBulb::new(short_addr, ZIGBEE_PAN_ID, group_id, ZIGBEE_NWK_KEY)
        })
        .collect();
    for room in 0..ROOM_COUNT {
        let gid = (room + 1) as u16;
        let start = 0x1001u16 + (room * BULBS_PER_ROOM) as u16;
        let end = start + (BULBS_PER_ROOM as u16) - 1;
        h.zigbee_host.register_group(gid, start..=end);
    }

    // Designate 10 stubborn bulbs (last bulb in each room: 5% transient Groupcast RF loss).
    let stubborn_indices: Vec<usize> = (0..ROOM_COUNT)
        .map(|r| r * BULBS_PER_ROOM + (BULBS_PER_ROOM - 1))
        .collect();
    for &idx in &stubborn_indices {
        h.bulbs[idx].drop_next_groupcast = true;
    }

    // 2. Provision 200 Matter-over-Thread 1.4 devices (0x2001..=0x20C8) on shared Channel 15.
    h.thread_nodes = (1u16..=(TOTAL_THREAD as u16))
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

    assert_eq!(h.bulbs.len(), TOTAL_BULBS);
    assert_eq!(h.thread_nodes.len(), TOTAL_THREAD);
    assert!(h.bulbs.iter().all(|b| b.on), "all 200 bulbs start ON");
    assert!(
        h.thread_nodes.iter().all(|n| n.on),
        "all 200 Thread devices start ON"
    );

    // Enable staggered post-Groupcast ReadAttributes(OnOff) verification sweep.
    // Start 750 ms after Groupcasts flush (t = 860 ms) so the 200-device Thread burst finishes
    // interleaving with the 10 Groupcasts first, then sweep all 200 bulbs at 20 ms pacing.
    h.zigbee_host.set_verification_sweep(true, 750_000, 20_000);

    h.step_to(10_000);

    // Schedule all 200 Zigbee Off commands inside a single 80 ms burst (t = 10..89.6 ms),
    // inside the 100 ms coalescing window so all 10 room Groupcasts flush together at 110 ms.
    let zb_schedule: Vec<(u64, u16)> = (0..TOTAL_BULBS)
        .map(|i| (10_000 + (i as u64) * 400, 0x1001u16 + (i as u16)))
        .collect();
    let thread_exts: Vec<u64> = h.thread_nodes.iter().map(|n| n.ext_addr).collect();

    let mut next_zb = 0usize;
    let mut next_th = 0usize;
    let mut t = 10_000u64;

    // Phase 1: Simultaneous 400-device burst (t = 10 ms ..= 750 ms).
    // Stream all 200 Thread 1.4 commands as fast as RCP TxArbiter backpressure allows (keeping
    // <= 4 Thread frames queued so the 16-slot queue never overflows while saturating Ch 15),
    // while ZigbeeHost flushes all 10 APS Groupcasts right into the middle of the Thread burst!
    while t <= 750_000 {
        while next_zb < zb_schedule.len() && zb_schedule[next_zb].0 <= t {
            let (cmd_t, addr) = zb_schedule[next_zb];
            assert!(
                h.zigbee_host.command_light_on_off(addr, false, cmd_t),
                "Zigbee bulb {:#06x} command must be accepted",
                addr
            );
            next_zb += 1;
        }

        // Backpressure-paced Thread TX feeding (like real otbr-agent respecting RCP queue depth).
        while next_th < thread_exts.len() && h.rcp.arbiter().pending_count(Iid::Thread) < 4 {
            h.send_thread_light_command(thread_exts[next_th], false);
            h.pump_bridge_to_rcp();
            next_th += 1;
        }

        h.step_to(t);

        let tx_frames = h.zigbee_host.tick(t);
        for f in &tx_frames {
            h.send_host_spinel(HostPort::Zigbee, f);
        }
        if !tx_frames.is_empty() {
            h.pump_bridge_to_rcp();
        }

        // Fine 2 ms stepping while Thread burst is actively draining, 10 ms once Thread is done.
        t += if next_th < thread_exts.len() || h.rcp.arbiter().pending_count(Iid::Thread) > 0 {
            2_000
        } else {
            10_000
        };
    }
    h.step_to(800_000);

    // Mid-scenario checkpoint (after 200 Thread commands + coalescing of all 10 room Groupcasts):
    // Under the Zigbee PRO 9 s BTT governor (<= 7 multi-hop broadcasts / 9 s, 250 ms priority
    // spacing), the first 3 room Groupcasts have fired by t = 800 ms while the remaining 7 are
    // paced cleanly without overflowing router BTT tables.
    assert_eq!(next_zb, TOTAL_BULBS, "all 200 Zigbee commands submitted");
    assert_eq!(next_th, TOTAL_THREAD, "all 200 Thread commands submitted");
    assert_eq!(
        h.zigbee_host.shaper_stats().coalesced_groupcasts,
        ROOM_COUNT as u64,
        "200 Zigbee Off commands must coalesce into exactly 10 APS Groupcasts (1 per room)"
    );
    let mid_bulbs_off = h.bulbs.iter().filter(|b| !b.on).count();
    assert!(
        mid_bulbs_off >= (BULBS_PER_ROOM - 1)
            && mid_bulbs_off <= TOTAL_BULBS - stubborn_indices.len(),
        "BTT-paced Groupcasts must have turned off initial rooms by 800 ms (got {mid_bulbs_off})"
    );
    for &idx in &stubborn_indices {
        assert!(
            h.bulbs[idx].on,
            "stubborn bulb {:#06x} must still be physically ON after dropping Groupcast",
            h.bulbs[idx].short_addr
        );
        assert_eq!(
            h.bulbs[idx].groupcast_rx, 0,
            "stubborn bulb {:#06x} must have missed its Groupcast",
            h.bulbs[idx].short_addr
        );
    }
    assert_eq!(
        h.thread_nodes.iter().filter(|n| !n.on).count(),
        TOTAL_THREAD,
        "200/200 Thread devices must be OFF after burst"
    );
    assert_eq!(
        h.thread_host.rx_enh_ack_count, TOTAL_THREAD as u64,
        "200/200 Thread Enh-Acks must be verified after burst"
    );

    // Phase 2: BTT-governed release of remaining room Groupcasts (rooms 4..=7 within window 1,
    // rooms 8..=10 after the 9 s BTT window opens) + staggered post-Groupcast
    // ReadAttributes(OnOff) verification sweep across all 200 bulbs + corrective confirmed APS
    // unicast Off rescue of all 10 stubborn bulbs.
    let mut completed_sim_us: Option<u64> = None;
    t = 820_000;
    while t <= 15_000_000 {
        h.step_to(t);
        let tx_frames = h.zigbee_host.tick(t);
        for f in &tx_frames {
            h.send_host_spinel(HostPort::Zigbee, f);
        }
        if !tx_frames.is_empty() {
            h.pump_bridge_to_rcp();
        }
        if completed_sim_us.is_none()
            && h.zigbee_host.shaper_stats().verification_probes_sent >= TOTAL_BULBS as u64
            && h.zigbee_host.in_flight_count() == 0
            && h.bulbs.iter().all(|b| !b.on)
        {
            completed_sim_us = Some(t);
            break;
        }
        t += 20_000;
    }
    h.step_to(t.saturating_add(50_000));

    let sim_done_us =
        completed_sim_us.expect("all 200 Zigbee bulbs must be verified & healed within 15 s");
    let wall_ms = wall_start.elapsed().as_secs_f64() * 1_000.0;

    let bulbs_off = h.bulbs.iter().filter(|b| !b.on).count();
    let thread_off = h.thread_nodes.iter().filter(|n| !n.on).count();
    let thread_acks = h.thread_host.rx_enh_ack_count;
    let collisions = h.medium.borrow().collision_count();
    let stats = h.zigbee_host.shaper_stats();

    assert_eq!(bulbs_off, TOTAL_BULBS, "200/200 Zigbee bulbs must be OFF");
    assert_eq!(
        stats.coalesced_groupcasts, ROOM_COUNT as u64,
        "200 Zigbee commands must stay collapsed into exactly 10 APS Groupcasts"
    );
    assert!(
        stats.verification_probes_sent >= TOTAL_BULBS as u64,
        "verification sweep must probe all 200 bulbs (got {})",
        stats.verification_probes_sent
    );
    assert!(
        stats.verification_retries_enqueued >= stubborn_indices.len() as u64,
        "all 10 stubborn bulbs must trigger corrective APS unicast Off (got {})",
        stats.verification_retries_enqueued
    );
    assert_eq!(
        stats.aps_tx_failures, 0,
        "all 200 verification probes and 10 corrective unicasts must receive APS ACKs"
    );
    assert_eq!(
        h.zigbee_host.in_flight_count(),
        0,
        "no stale in-flight APS transactions"
    );
    for &idx in &stubborn_indices {
        assert!(
            h.bulbs[idx].unicast_rx >= 2,
            "stubborn bulb {:#06x} must receive ReadAttributes probe + corrective Off",
            h.bulbs[idx].short_addr
        );
        assert!(
            h.bulbs[idx].aps_acks_sent >= 2,
            "stubborn bulb {:#06x} must send APS ACKs for probe + corrective Off",
            h.bulbs[idx].short_addr
        );
    }
    assert_eq!(
        thread_off, TOTAL_THREAD,
        "200/200 Thread devices must be OFF"
    );
    assert_eq!(
        thread_acks, TOTAL_THREAD as u64,
        "200/200 Thread Enh-Acks received (0 Thread drops)"
    );
    assert_eq!(h.thread_host.crypto_errors, 0, "0 Thread crypto errors");
    assert_eq!(h.thread_host.replay_drops, 0, "0 Thread replay drops");
    assert_eq!(collisions, 0, "0 RF collisions across 400 devices");

    let total_air_frames = h.medium.borrow().total_frames();
    ScenarioMetrics {
        name: "10. MegaScale 200 ZB + 200 Thread",
        passed: true,
        total_air_frames,
        rf_collisions: collisions,
        thread_enh_acks: thread_acks,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals: h.rcp.telemetry().csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: format!(
            "200/200 ZB OFF (10 Grpc, 10/10 stubborn healed), 200/200 Thread, sim={}ms wall={:.1}ms",
            sim_done_us / 1_000,
            wall_ms
        ),
    }
}

/// Scenario 11 (`OPT-18`): Adversarial Kitchen-Sink Coexistence Stress Test.
///
/// Combines concurrently on shared Channel 15:
/// - A 10-fragment 1280 B Matter 6LoWPAN uplink burst (10 full-MTU IEEE 802.15.4-2015 frames)
/// - A 20-bulb Zigbee scene OFF (with 2 wall-switch-offline bulbs + post-Groupcast verification sweep)
/// - 5 Thread/Zigbee Sleepy End Device (SED) indirect polls
/// - A protected Thread CSL window coinciding with the Zigbee Groupcast flush
///
/// Asserts 0 missed Enh-Acks, 0 CSL violations, 0 RF collisions, 100% online bulb delivery
/// (18/18 online bulbs OFF), and clean bounded retry exhaustion for the 2 offline bulbs.
pub fn scenario_adversarial_kitchen_sink() -> ScenarioMetrics {
    let mut h = SimHarness::new();
    h.zigbee_host.set_verification_sweep(true, 150_000, 25_000);

    // 2 of the 20 Zigbee bulbs are wall-switch offline (0x1013, 0x1014).
    h.bulbs[18].powered_off = true;
    h.bulbs[19].powered_off = true;

    h.step_to(10_000);

    // 1. Fire 20-bulb Zigbee scene OFF inside the 100 ms coalescing window (t = 10..48 ms).
    for (i, addr) in (0x1001u16..=0x1014u16).enumerate() {
        let cmd_t = 10_000 + (i as u64) * 2_000;
        assert!(
            h.zigbee_host.command_light_on_off(addr, false, cmd_t),
            "Zigbee bulb {addr:#06x} command must be accepted"
        );
    }

    // 2. Schedule 10-fragment 1280 B Matter 6LoWPAN burst from Thread node 0 (t = 15..69 ms).
    //    RFC 4944 FRAG1 (0xC5, 0x00 = 1280 B) + FRAGN (0xE5, 0x00) across 10 encrypted 2015 frames.
    let frag_sender = h.thread_nodes[0].node_id();
    let mut frag_t = 15_000u64;
    for frag_idx in 0u8..10u8 {
        let mut payload = [0u8; 88];
        if frag_idx == 0 {
            // FRAG1: dispatch=0b11000, datagram_size=1280 (0x0500), tag=0x1234
            payload[0] = 0xC5;
            payload[1] = 0x00;
            payload[2] = 0x12;
            payload[3] = 0x34;
        } else {
            // FRAGN: dispatch=0b11100, datagram_size=1280 (0x0500), tag=0x1234, offset
            payload[0] = 0xE5;
            payload[1] = 0x00;
            payload[2] = 0x12;
            payload[3] = 0x34;
            payload[4] = frag_idx * 16;
        }
        for (j, b) in payload[5..].iter_mut().enumerate() {
            *b = frag_idx.wrapping_mul(31).wrapping_add(j as u8);
        }
        let (seq, frame) = h.thread_nodes[0].build_uplink_frame(&payload);
        h.schedule_device_tx(frag_t, frag_sender, frame, Some(seq));
        frag_t += 6_000;
    }

    // 3. Schedule 5 Thread/Zigbee SED polls interleaved right after the 6LoWPAN burst (t = 75..95 ms).
    let mut poll_t = 75_000u64;
    for idx in 0..h.sleepy_devices.len() {
        let sender = h.sleepy_devices[idx].node_id();
        let (seq, frame) = h.sleepy_devices[idx].build_data_request();
        h.schedule_device_tx(poll_t, sender, frame, Some(seq));
        poll_t += 5_000;
    }

    // Advance through the 10-fragment 6LoWPAN burst and all 5 SED polls.
    h.step_to(110_000);

    // 4. Reserve a Thread CSL window [111_000, 121_000) right as the Zigbee coalescer flushes
    //    at t = 110_000 so the Zigbee Groupcast defers cleanly behind the CSL window!
    let csl_win_sp = h.thread_host.reserve_csl_window_spinel(111_000, 121_000);
    h.send_host_spinel(HostPort::Thread, &csl_win_sp);
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    let zb_flush = h.zigbee_host.tick(110_000);
    assert_eq!(
        zb_flush.len(),
        1,
        "20-bulb scene must collapse into 1 APS Groupcast"
    );
    for f in &zb_flush {
        h.send_host_spinel(HostPort::Zigbee, f);
    }
    h.pump_bridge_to_rcp();

    // Schedule high-priority Thread CSL frame inside [111_000, 121_000) at t = 113_000.
    let csl_target_ext = h.thread_nodes[1].ext_addr;
    h.send_thread_scheduled_light_command(csl_target_ext, false, 113_000, true);
    h.pump_bridge_to_rcp();
    h.pump_bridge_to_hosts();

    // 5. Step through CSL window, deferred Zigbee Groupcast, staggered verification probes,
    //    and bounded APS retry exhaustion for the 2 offline bulbs (~7.5 s).
    let mut t = 130_000u64;
    while t <= 7_500_000 {
        let frames = h.zigbee_host.tick(t);
        for f in &frames {
            h.send_host_spinel(HostPort::Zigbee, f);
        }
        h.step_to(t + 25_000);
        t += 25_000;
    }

    // Assertions:
    // (a) 0 missed Enh-Acks across 10-fragment 1280 B Matter 6LoWPAN burst + CSL downlink + SEDs.
    assert_eq!(
        h.thread_nodes[0].enh_acks_verified, 10,
        "all 10 Matter 6LoWPAN fragments must receive 192 us Enh-Ack"
    );
    assert_eq!(
        h.thread_nodes[0].csl_ies_parsed, 10,
        "all 10 fragment Enh-Acks must carry valid CSL IE"
    );
    assert_eq!(
        h.thread_nodes[0].ack_timing_errors, 0,
        "0 Enh-Ack 192 us timing violations"
    );
    assert_eq!(
        h.thread_nodes[0].crypto_errors, 0,
        "0 Thread CCM* crypto errors"
    );
    assert_eq!(
        h.thread_host.rx_data_count, 15,
        "Thread host must receive all 10 6LoWPAN fragments + 5 SED polls"
    );
    assert_eq!(
        h.thread_host.rx_enh_ack_count, 1,
        "CSL downlink frame must receive Enh-Ack"
    );
    assert!(
        !h.thread_nodes[1].on,
        "Thread CSL-scheduled node 1 must turn OFF"
    );

    for sed in &h.sleepy_devices {
        assert_eq!(
            sed.acks_verified, 1,
            "SED {:#06x} must receive verified ACK",
            sed.short_addr
        );
        assert_eq!(sed.timing_errors, 0, "SED 192 us timing error");
        assert_eq!(sed.fpb_mismatches, 0, "SED FPB mismatch");
        assert_eq!(sed.crypto_errors, 0, "SED CCM* error");
    }

    // (b) 0 CSL violations & 0 RF collisions.
    let csl_deferrals = h.rcp.telemetry().csl_deferrals;
    let collisions = h.medium.borrow().collision_count();
    assert!(
        csl_deferrals >= 1,
        "Zigbee Groupcast must defer locally for protected Thread CSL window"
    );
    assert_eq!(collisions, 0, "0 RF collisions (0 CSL violations)");

    // (c) 100% online bulb delivery (18/18 OFF) + clean bounded retry exhaustion on 2 offline bulbs.
    let online_off = h.bulbs[0..18].iter().filter(|b| !b.on).count();
    assert_eq!(online_off, 18, "18/18 online Zigbee bulbs must turn OFF");
    assert_eq!(h.bulbs[18].rx_frames, 0);
    assert_eq!(h.bulbs[19].rx_frames, 0);
    let stats = h.zigbee_host.shaper_stats();
    assert_eq!(stats.coalesced_groupcasts, 1);
    assert_eq!(
        stats.aps_tx_failures, 2,
        "2 offline bulbs must exhaust bounded APS retries cleanly"
    );
    assert_eq!(stats.aps_retries_sent, 6, "2 offline bulbs * 3 retries = 6");
    assert_eq!(
        h.zigbee_host.in_flight_count(),
        0,
        "0 wedged in-flight entries"
    );

    let total_air_frames = h.medium.borrow().total_frames();
    let thread_enh_acks = h.rcp.telemetry().enh_acks_sent + h.thread_host.rx_enh_ack_count;
    ScenarioMetrics {
        name: "11. Adversarial Kitchen-Sink",
        passed: true,
        total_air_frames,
        rf_collisions: collisions,
        thread_enh_acks,
        imm_acks: h.rcp.telemetry().imm_acks_sent,
        csl_deferrals,
        soft_resets: h.rcp.telemetry().soft_resets,
        detail: format!(
            "10/10 6LoWPAN frags, 18/18 online ZB OFF (2 offline bounded), 5/5 SED polls, CSL def={csl_deferrals}, 0 colls"
        ),
    }
}

/// Exports a deterministic Wireshark `tshark` oracle `.pcap` (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`)
/// exercising every IEEE 802.15.4 / Thread / Zigbee PRO wire format produced by Open-MultiPAN:
/// 1. 802.15.4-2006 Data (encrypted Zigbee PRO NWK + APS + ZCL Unicast `OnOff::Off`)
/// 2. 802.15.4-2006 Imm-Ack (`fpb = 0`)
/// 3. 802.15.4-2006 Imm-Ack (`fpb = 1`)
/// 4. 802.15.4-2015 Data (Thread AES-128-CCM* `EncMic32`)
/// 5. 802.15.4-2015 Enh-Ack with CSL IE + CCM* (`EncMic32`)
/// 6. Encrypted Zigbee PRO NWK + APS + ZCL Groupcast (`OnOff::Off`)
/// 7. Encrypted Zigbee PRO NWK `LinkStatus` (`0x08`)
/// 8. Encrypted Zigbee PRO NWK `MTORR` (Route Request `0x01`)
/// 9. IEEE 802.15.4 Zigbee Beacon (`end_device_capacity = false`)
/// 10. APS-encrypted `Transport-Key` (under `ZigBeeAlliance09`)
pub fn export_oracle_pcap(pcap_path: &Path) -> std::io::Result<usize> {
    use ieee802154_core::aes_ccm::SecurityLevel;
    use ieee802154_core::frame::{
        build_enh_ack, build_frame, build_imm_ack, AddrMode, AuxSecurityHeader, CslIe,
        EnhAckParams, EnhAckSecurity, FrameBuilder, FrameControl, KeyIdentifier,
    };
    use ieee802154_core::spinel::decode_spinel_frame;
    use zigbee_host::aps_zcl::{build_zcl_on_off, ZIGBEE_ALLIANCE_09_KEY};
    use zigbee_host::{OnOffCmd, CLUSTER_ON_OFF};

    use crate::devices::build_encrypted_thread_frame;
    use crate::pcap::PcapWriter;

    let mut pcap = PcapWriter::new();
    let mut ts_us = 10_000u64;

    let cfg = ZigbeeHostConfig::new(
        ZIGBEE_PAN_ID,
        ZIGBEE_COORD_EXT,
        ZIGBEE_NWK_KEY,
        SHARED_CHANNEL,
    );
    let mut host = ZigbeeHost::new(cfg);
    host.register_group(ZIGBEE_GROUP_ID, [0x1001, 0x1002]);

    let extract_psdu = |spinel_raw: &[u8]| -> Vec<u8> {
        let sp = decode_spinel_frame(spinel_raw).expect("valid Spinel StreamRaw");
        sp.payload.to_vec()
    };

    // 1. 802.15.4-2006 Data: encrypted Zigbee PRO NWK + APS + ZCL Unicast (OnOff::Off)
    host.command_unicast_zcl(
        0x1001,
        1,
        CLUSTER_ON_OFF,
        build_zcl_on_off(1, OnOffCmd::Off),
    );
    let unicast_tx = host.tick(ts_us);
    let unicast_psdu = extract_psdu(&unicast_tx[0]);
    let unicast_seq = parse_frame(&unicast_psdu)
        .expect("valid unicast MAC")
        .prefix
        .seq_num
        .unwrap_or(1);
    pcap.record_frame(ts_us, &unicast_psdu);
    ts_us += 2_000;

    // 2. 802.15.4-2006 Imm-Ack (fpb = 0)
    let imm_ack_0 = build_imm_ack(unicast_seq, false);
    pcap.record_frame(ts_us, &imm_ack_0);
    ts_us += 2_000;

    // 3. 802.15.4-2006 Imm-Ack (fpb = 1)
    let imm_ack_1 = build_imm_ack(unicast_seq.wrapping_add(1), true);
    pcap.record_frame(ts_us, &imm_ack_1);
    ts_us += 5_000;

    // 4. 802.15.4-2015 Data (Thread AES-128-CCM* EncMic32)
    let thread_peer_ext = 0x1122_3344_5566_0001u64;
    let thread_data = build_encrypted_thread_frame(
        7,
        THREAD_COORD_EXT,
        thread_peer_ext,
        &THREAD_KEY,
        THREAD_KEY_INDEX,
        100,
        true,
        b"open-multipan-thread-2015-oracle",
    );
    pcap.record_frame(ts_us, &thread_data);
    ts_us += 2_000;

    // 5. 802.15.4-2015 Enh-Ack with CSL IE + CCM* (EncMic32)
    let enh_ack_params = EnhAckParams {
        seq_num: 7,
        frame_pending: false,
        dst_pan_id: Some(THREAD_PAN_ID),
        dst_addr: Addr::Extended(thread_peer_ext),
        csl_ie: Some(CslIe {
            csl_phase: 1234,
            csl_period: THREAD_CSL_PERIOD,
        }),
        security: Some(EnhAckSecurity {
            key: THREAD_KEY,
            source_ext_addr: THREAD_COORD_EXT,
            aux_security: AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(THREAD_KEY_INDEX),
                frame_counter: Some(256),
                asn_in_nonce: false,
            },
        }),
        payload: &[],
    };
    let mut enh_buf = [0u8; MAX_PSDU_LEN];
    let enh_len = build_enh_ack(&enh_ack_params, &mut enh_buf).expect("valid Enh-Ack");
    pcap.record_frame(ts_us, &enh_buf[..enh_len]);
    ts_us += 5_000;

    // 6. Encrypted Zigbee PRO NWK + APS + ZCL Groupcast (OnOff::Off)
    assert!(host.command_light_on_off(0x1001, false, ts_us));
    assert!(host.command_light_on_off(0x1002, false, ts_us + 2_000));
    ts_us += 120_000;
    let gc_tx = host.tick(ts_us);
    assert_eq!(gc_tx.len(), 1);
    pcap.record_frame(ts_us, &extract_psdu(&gc_tx[0]));
    ts_us += 50_000;

    // 7. Encrypted Zigbee PRO NWK LinkStatus (0x08)
    assert!(host.enqueue_link_status());
    let ls_tx = host.tick(ts_us);
    assert_eq!(ls_tx.len(), 1);
    pcap.record_frame(ts_us, &extract_psdu(&ls_tx[0]));
    ts_us += 550_000;

    // 8. Encrypted Zigbee PRO NWK MTORR (Route Request 0x01)
    assert!(host.enqueue_mtorr(true));
    let mtorr_tx = host.tick(ts_us);
    assert_eq!(mtorr_tx.len(), 1);
    pcap.record_frame(ts_us, &extract_psdu(&mtorr_tx[0]));
    ts_us += 5_000;

    // 9. IEEE 802.15.4 Zigbee Beacon (via MAC Beacon Request -> ZigbeeHost)
    let req_fb = FrameBuilder {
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
        seq_num: Some(1),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &[0x07], // MAC_CMD_BEACON_REQUEST
    };
    let mut req_psdu = [0u8; MAX_PSDU_LEN];
    let req_len = build_frame(&req_fb, &mut req_psdu).expect("valid beacon req");
    let mut req_sp_buf = [0u8; 64];
    let req_sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &req_psdu[..req_len],
        },
        &mut req_sp_buf,
    )
    .expect("encode beacon req spinel");
    host.handle_spinel_rx(&req_sp_buf[..req_sp_len], ts_us)
        .expect("handle beacon req");
    let beacon_tx = host.tick(ts_us);
    assert_eq!(beacon_tx.len(), 1);
    pcap.record_frame(ts_us, &extract_psdu(&beacon_tx[0]));
    ts_us += 5_000;

    // 10. APS-encrypted Transport-Key (Standard Network Key under ZigBeeAlliance09)
    let tk_spinel = host
        .build_transport_key_spinel(0x1001, 0x0015_8D00_0234_5678, 1, &ZIGBEE_ALLIANCE_09_KEY)
        .expect("valid Transport-Key");
    pcap.record_frame(ts_us, &extract_psdu(&tk_spinel));

    pcap.write_to_file(pcap_path)?;
    Ok(pcap.packet_count())
}

/// Validates a `.pcap` byte buffer: global header (`0xa1b2c3d4`, v2.4, `LINKTYPE = 195`)
/// and every packet record's length and trailing IEEE 802.15.4 FCS.
pub fn verify_pcap_bytes(raw: &[u8], expected_packets: usize) {
    assert!(raw.len() >= 24, "pcap shorter than global header");
    assert_eq!(
        u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        PCAP_MAGIC_USEC
    );
    assert_eq!(
        u16::from_le_bytes(raw[4..6].try_into().unwrap()),
        PCAP_VERSION_MAJOR
    );
    assert_eq!(
        u16::from_le_bytes(raw[6..8].try_into().unwrap()),
        PCAP_VERSION_MINOR
    );
    assert_eq!(
        u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        LINKTYPE_IEEE802_15_4_WITHFCS
    );

    let mut pos = 24usize;
    let mut count = 0usize;
    let mut ack_seen = false;
    let mut prev_ts_us = 0u64;
    while pos < raw.len() {
        assert!(pos + 16 <= raw.len(), "truncated pcap packet header");
        let ts_sec = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as u64;
        let ts_usec = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as u64;
        let ts_us = ts_sec * 1_000_000 + ts_usec;
        assert!(
            ts_us >= prev_ts_us,
            "pcap packet #{} timestamp {} is out of chronological order (prev {})",
            count,
            ts_us,
            prev_ts_us
        );
        prev_ts_us = ts_us;
        let incl_len = u32::from_le_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize;
        let orig_len = u32::from_le_bytes(raw[pos + 12..pos + 16].try_into().unwrap()) as usize;
        assert_eq!(incl_len, orig_len);
        pos += 16;
        assert!(pos + incl_len <= raw.len(), "truncated pcap packet body");
        let frame = &raw[pos..pos + incl_len];
        assert!(
            verify_ieee802154_fcs(frame),
            "captured frame #{} has invalid IEEE 802.15.4 FCS",
            count
        );
        if let Ok(hdr) = parse_header_prefix(&frame[..frame.len() - 2]) {
            if hdr.fcf.frame_type == FrameType::Ack {
                ack_seen = true;
            }
        }
        pos += incl_len;
        count += 1;
    }
    assert_eq!(count, expected_packets, "pcap packet count mismatch");
    assert!(ack_seen, "pcap should contain captured ACK frames");
}

// ============================================================================
// Scenario 12: Unified >200-Light Matter-over-Thread + Dual-Stack + 6LoWPAN +
//              Mutation-Proof Coexistence Suite (AsyncSimRadioHal + OT Metadata)
// ============================================================================

/// Matter MRP retransmission schedule (us): `4 s / 4 s / 7 s`.
const MATTER_MRP_BACKOFFS_US: [u64; 3] = [4_000_000, 4_000_000, 7_000_000];
/// OTBR `kRadioTxTimeout` for AckReq=1 frames (`2 s`).
const OTBR_RADIO_TX_TIMEOUT_ACK_US: u64 = 2_000_000;
/// OTBR `kRadioTxTimeout` for AckReq=0 broadcasts (`5 s`).
const OTBR_RADIO_TX_TIMEOUT_NO_ACK_US: u64 = 5_000_000;
/// Peer IEEE 802.15.4 ACK wait timeout before MAC retransmission (`4 ms`).
const PEER_MAC_ACK_TIMEOUT_US: u64 = 4_000;
/// Peer IEEE 802.15.4 `macMaxFrameRetries` (`3`).
const PEER_MAX_MAC_RETRIES: u8 = 3;

const MATTER_OP_COLOR_TEMP: u8 = 1;
const MATTER_OP_LEVEL_ON: u8 = 2;
const MATTER_OP_OFF: u8 = 3;

/// Detailed metrics report produced by [`run_matter_200_light_burst_with_config`].
#[derive(Clone, Debug)]
pub struct MatterBurstReport {
    pub config: crate::medium::RailBugConfig,
    pub light_on_ops: u64,
    pub light_off_ops: u64,
    pub matter_rpcs_sent: u64,
    pub matter_rpcs_completed: u64,
    pub mrp_retransmissions: u64,
    pub mrp_retries_gt_1: u64,
    pub radio_tx_timeouts: u64,
    pub tx_submitted: u64,
    pub tx_acked_tid: u64,
    pub unmatched_tid_count: u64,
    pub spinel_failure_count: u64,
    pub ot_metadata_parse_errors: u64,
    pub tx_err_cca: u64,
    pub tx_err_no_ack: u64,
    pub rx_total_frames: u64,
    pub rx_duplicated: u64,
    pub sixlowpan_packets_sent: u64,
    pub sixlowpan_packets_reassembled: u64,
    pub sixlowpan_fragment_aborts: u64,
    pub mle_broadcasts_sent: u64,
    pub mle_broadcasts_acked: u64,
    pub zigbee_cmds_completed: u64,
    pub sed_polls_sent: u64,
    pub sed_acks_verified: u64,
    pub p50_latency_us: u64,
    pub p99_latency_us: u64,
    pub max_latency_us: u64,
    pub max_4bulb_spread_us: u64,
    pub final_state_converged: bool,
    pub total_air_frames: usize,
    pub rf_collisions: u64,
    pub thread_enh_acks: u64,
    pub imm_acks: u64,
    pub hal_stats: crate::medium::AsyncHalStats,
}

impl MatterBurstReport {
    /// Percentage of Thread TX submissions that failed with `SPINEL_STATUS_CCA_FAILURE`.
    pub fn tx_err_cca_pct(&self) -> f64 {
        (self.tx_err_cca as f64 * 100.0) / (self.tx_submitted.max(1) as f64)
    }

    /// Percentage of Thread RX frames that were duplicate MAC retransmissions (`RxDuplicated`).
    pub fn rx_duplicated_pct(&self) -> f64 {
        (self.rx_duplicated as f64 * 100.0) / (self.rx_total_frames.max(1) as f64)
    }

    /// Evaluates all strict Scenario 12 SLAs for a healthy (`RailBugConfig::FIXED_V3_6`) run.
    pub fn meets_slas(&self) -> bool {
        self.light_on_ops == 200
            && self.light_off_ops == 200
            && self.matter_rpcs_completed == 600
            && self.radio_tx_timeouts == 0
            && self.tx_submitted > 0
            && self.tx_submitted == self.tx_acked_tid
            && self.unmatched_tid_count == 0
            && self.spinel_failure_count == 0
            && self.ot_metadata_parse_errors == 0
            && self.mrp_retries_gt_1 == 0
            && self.p99_latency_us < 500_000
            && self.max_4bulb_spread_us < 250_000
            && self.tx_err_cca_pct() < 0.5
            && self.rx_duplicated_pct() < 2.0
            && self.sixlowpan_fragment_aborts == 0
            && self.sixlowpan_packets_sent > 0
            && self.sixlowpan_packets_reassembled == self.sixlowpan_packets_sent
            && self.mle_broadcasts_sent > 0
            && self.mle_broadcasts_acked == self.mle_broadcasts_sent
            && self.final_state_converged
    }
}

#[derive(Clone, Debug)]
struct MatterRpcState {
    rpc_id: u32,
    bulb_idx: usize,
    op_code: u8,
    cycle: u16,
    initial_sent_us: u64,
    mrp_attempt: u8,
    next_mrp_us: u64,
    completed: bool,
}

#[derive(Clone, Debug)]
struct OtbrQueuedTx {
    psdu: Vec<u8>,
    ack_req: bool,
    is_mle: bool,
}

#[derive(Clone, Debug)]
struct OtbrInFlightTx {
    tid: u8,
    timeout_us: u64,
    is_mle: bool,
}

#[derive(Clone, Debug)]
struct PeerUplinkPending {
    sender: NodeId,
    sender_ext: u64,
    seq_num: u8,
    frame_bytes: Vec<u8>,
    deadline_us: u64,
    retries_left: u8,
}

#[derive(Clone, Debug)]
struct SixLowpanReassembly {
    total_frags: u8,
    received_mask: u16,
    total_bytes: usize,
    received_bytes: usize,
    completed: bool,
    aborted: bool,
}

#[derive(Clone, Copy, Debug)]
struct MatterBurstParams {
    config: crate::medium::RailBugConfig,
    cycles: u16,
    enable_no_ack_retry_backoff: bool,
    ack_timeout_us: Option<u64>,
    peer_busy_bulb_idx: Option<usize>,
    peer_busy_duration_us: u64,
}

/// Runs a deterministic 1-cycle 4-bulb Hallway Matter burst where 1 bulb (`target_bulb_idx = 2`,
/// i.e. `koridor_3`) experiences a transient `busy_duration_us` peer-busy / co-channel blackout
/// starting on the first frame arriving at that bulb.
///
/// Reuses the full Scenario 12 (`12_matter_200_light_mrp_coex`) harness (`AsyncSimRadioHal`,
/// `RailBugConfig::FIXED_V3_6`, `rcp_ack_wait = true`, `stream_raw_ot_metadata = true`,
/// `max_frame_retries = 3`) with `rcp.set_no_ack_retry_backoff_enabled(enable_no_ack_retry_backoff)`
/// and IEEE 802.15.4-2015 `macAckWaitDuration` (`2_000 us` Enh-Ack timeout).
pub fn run_matter_4bulb_peer_busy_burst(
    busy_duration_us: u64,
    enable_no_ack_retry_backoff: bool,
) -> MatterBurstReport {
    run_matter_burst_internal(MatterBurstParams {
        config: crate::medium::RailBugConfig::FIXED_V3_6,
        cycles: 1,
        enable_no_ack_retry_backoff,
        ack_timeout_us: Some(2_000),
        peer_busy_bulb_idx: Some(2),
        peer_busy_duration_us: busy_duration_us,
    })
}

/// Runs the unified >200-light Matter-over-Thread + Dual-Stack + 6LoWPAN + Coexistence
/// simulation with the supplied [`crate::medium::RailBugConfig`].
///
/// Exercises:
/// - `AsyncSimRadioHal` (`ASYNC_TX = true`, `HW_CSMA_BACKOFF = true`) + `MultipanRcp::poll_tx_with_spinel()`
/// - `stream_raw_ot_metadata = true` (OTBR 1.4 `ParseRadioFrame` + `t(C L)` validation) + `rcp_ack_wait = true`
/// - 50 cycles of 4-bulb Hallway bursts (`moveToColorTemperature` -> on reply `moveToLevelWithOnOff`
///   -> `onOff.off`: 200 ON + 200 OFF = 400 light transitions / 600 Matter RPCs + 600 Matter replies)
/// - Interleaved multi-hop 6LoWPAN fragmented packets (`458 B` = 5 frags, `646 B` = 7 frags)
/// - Periodic `AckReq=0` Thread MLE broadcasts
/// - Concurrent Ch 15 Zigbee (`StormShaper`) light commands + Thread SED polls
/// - Matter MRP retransmission timers (`4 s / 4 s / 7 s`), peer MAC retries (`RxDuplicated`),
///   and OTBR `kRadioTxTimeout` (`2 s / 5 s`) with strict 1:1 `(iid, tid)` `LastStatus` accounting.
pub fn run_matter_200_light_burst_with_config(
    config: crate::medium::RailBugConfig,
) -> MatterBurstReport {
    run_matter_burst_internal(MatterBurstParams {
        config,
        cycles: 50,
        enable_no_ack_retry_backoff: true,
        ack_timeout_us: None,
        peer_busy_bulb_idx: None,
        peer_busy_duration_us: 0,
    })
}

fn run_matter_burst_internal(params: MatterBurstParams) -> MatterBurstReport {
    let config = params.config;
    use std::collections::{HashMap, VecDeque};

    use ieee802154_core::aes_ccm::{Aes128, SecurityLevel};
    use ieee802154_core::frame::{
        build_enh_ack_with_cipher, AuxSecurityHeader, EnhAckParams, EnhAckSecurity, KeyIdentifier,
    };
    use ieee802154_core::spinel::{
        decode_spinel_frame, decode_stream_raw_rx, decode_uint21, encode_stream_raw_tx,
        StreamRawTxMeta, SPINEL_MD_FLAG_ACKED_SEC,
    };
    use multipan_rcp::{
        RadioHal, SPINEL_STATUS_CCA_FAILURE, SPINEL_STATUS_FAILURE, SPINEL_STATUS_NO_ACK,
        SPINEL_STATUS_OK,
    };

    use crate::devices::{build_encrypted_thread_frame_with_cipher, decrypt_parsed_thread_frame};
    use crate::medium::{verify_ack_timing, AsyncSimRadioHal, ACK_TURNAROUND_US, PHY_OVERHEAD_US};

    let medium = Rc::new(RefCell::new(VirtualRfMedium::with_capacity(8192)));
    let hal = AsyncSimRadioHal::new(Rc::clone(&medium), SHARED_CHANNEL, config);
    let mut rcp = MultipanRcp::new(hal);
    rcp.set_rcp_ack_wait(true);
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);
    rcp.set_no_ack_retry_backoff_enabled(params.enable_no_ack_retry_backoff);

    let mut bridge: DualCdcBridge<4096, 4096, 512> = DualCdcBridge::new();
    bridge.on_control_line_state(HostPort::Thread, true, true);
    bridge.on_control_line_state(HostPort::Zigbee, true, true);

    let thread_aes = Aes128::new(&THREAD_KEY);

    // Initialize ZigbeeHost (IID 1) with 4 bulbs on Ch 15 (Group 0x0001).
    let zb_cfg = ZigbeeHostConfig::new(
        ZIGBEE_PAN_ID,
        ZIGBEE_COORD_EXT,
        ZIGBEE_NWK_KEY,
        SHARED_CHANNEL,
    );
    let mut zigbee_host = ZigbeeHost::new(zb_cfg);
    let mut zb_bulbs: Vec<SimZigbeeBulb> = (0x1001u16..=0x1004u16)
        .map(|addr| SimZigbeeBulb::new(addr, ZIGBEE_PAN_ID, ZIGBEE_GROUP_ID, ZIGBEE_NWK_KEY))
        .collect();
    zigbee_host.register_group(ZIGBEE_GROUP_ID, 0x1001u16..=0x1004u16);

    // 4 Hallway Thread/Matter bulbs (0x2001..=0x2004).
    const HALLWAY_BULBS: usize = 4;
    let cycles: u16 = params.cycles;
    let bulb_exts: [u64; HALLWAY_BULBS] = [
        0x1122_3344_5566_0001,
        0x1122_3344_5566_0002,
        0x1122_3344_5566_0003,
        0x1122_3344_5566_0004,
    ];
    let mut bulb_on = [false; HALLWAY_BULBS];
    let mut bulb_color_temp = [2700u16; HALLWAY_BULBS];
    let mut bulb_fc = [100u32; HALLWAY_BULBS];
    let mut bulb_seq = [1u8; HALLWAY_BULBS];
    let mut bulb_last_rx_fc = [0u32; HALLWAY_BULBS];
    let mut bulb_on_transitions = [0u64; HALLWAY_BULBS];
    let mut bulb_off_transitions = [0u64; HALLWAY_BULBS];

    // Multi-hop 6LoWPAN relay router (0x2005) -> 2-hop end node (0x2006).
    let router_ext: u64 = 0x1122_3344_5566_0005;
    let end_node_ext: u64 = 0x1122_3344_5566_0006;
    let mut router_fc: u32 = 100;
    let mut router_seq: u8 = 1;
    let mut router_last_rx_fc: u32 = 0;
    let mut router_next_tx_us: u64 = 0;
    let mut end_node_fc: u32 = 100;
    let mut end_node_seen_fcs: std::collections::HashSet<u32> = std::collections::HashSet::new();
    // Block direct links between 2-hop end_node and RCP / Hallway bulbs / SEDs / Zigbee bulbs
    // so 6LoWPAN packets MUST traverse the router hop with realistic 2-hop spatial isolation.
    {
        let mut m = medium.borrow_mut();
        let end_nid = NodeId::ThreadNode(end_node_ext);
        m.block_link(NodeId::Rcp, end_nid);
        for &b_ext in &bulb_exts {
            m.block_link(NodeId::ThreadNode(b_ext), end_nid);
        }
        for zb in &zb_bulbs {
            m.block_link(zb.node_id(), end_nid);
        }
        m.block_link(NodeId::SleepyDevice(0x3004), end_nid);
        m.block_link(NodeId::SleepyDevice(0x3005), end_nid);
    }

    // 2 Thread 2015 Sleepy End Devices (0x3004 FPB=1, 0x3005 FPB=0).
    let mut seds = vec![
        SimSleepyDevice::new(
            0x3004,
            0xAA00_BB00_CC00_0004,
            THREAD_PAN_ID,
            THREAD_COORD_SHORT,
            THREAD_COORD_EXT,
            true,
            Some(THREAD_KEY),
            THREAD_KEY_INDEX,
            true,
        ),
        SimSleepyDevice::new(
            0x3005,
            0xAA00_BB00_CC00_0005,
            THREAD_PAN_ID,
            THREAD_COORD_SHORT,
            THREAD_COORD_EXT,
            true,
            Some(THREAD_KEY),
            THREAD_KEY_INDEX,
            false,
        ),
    ];

    // Configure RCP PANs via Spinel.
    let mut init_thread_host = SimThreadHost::new(
        THREAD_PAN_ID,
        THREAD_COORD_SHORT,
        THREAD_COORD_EXT,
        SHARED_CHANNEL,
        THREAD_KEY,
        THREAD_KEY_INDEX,
    );
    let mut rcp_hdlc_dec: HdlcDecoder<512> = HdlcDecoder::new();
    let mut thread_hdlc_dec: HdlcDecoder<512> = HdlcDecoder::new();
    let mut zigbee_hdlc_dec: HdlcDecoder<512> = HdlcDecoder::new();

    let send_host_spinel =
        |bridge: &mut DualCdcBridge<4096, 4096, 512>, port: HostPort, frame: &[u8]| {
            let mut wire = [0u8; 1040];
            let n = HdlcEncoder::encode(frame, &mut wire).expect("HDLC encode");
            let c = bridge.feed_host_bytes(port, &wire[..n]);
            assert_eq!(c, 1);
        };

    for f in init_thread_host.init_spinel_frames() {
        send_host_spinel(&mut bridge, HostPort::Thread, &f);
    }
    for f in zigbee_host.init_spinel_frames() {
        send_host_spinel(&mut bridge, HostPort::Zigbee, &f);
    }
    let sec_key_sp = init_thread_host.set_security_key_spinel(THREAD_RCP_INITIAL_FC);
    let src_match_sp = init_thread_host.insert_src_match_ext(0xAA00_BB00_CC00_0004);
    send_host_spinel(&mut bridge, HostPort::Thread, &sec_key_sp);
    send_host_spinel(&mut bridge, HostPort::Thread, &src_match_sp);

    // Pump init frames into RCP and drain init replies.
    {
        let mut rcp_rx_buf = [0u8; 1040];
        let mut hdlc_out = [0u8; 1040];
        while let Ok(Some((_port, n))) = bridge.poll_radio_tx_hdlc(&mut rcp_rx_buf) {
            for &b in &rcp_rx_buf[..n] {
                if let Ok(Some(sp)) = rcp_hdlc_dec.feed_byte(b) {
                    if let Ok(Some(resp)) = rcp.handle_spinel_frame(sp) {
                        let hn = HdlcEncoder::encode(resp.as_bytes(), &mut hdlc_out).unwrap();
                        bridge.feed_radio_bytes(&hdlc_out[..hn]);
                    }
                }
            }
        }
        let mut tmp = [0u8; 1040];
        while let Ok(Some(_)) = bridge.poll_host_rx_hdlc(HostPort::Thread, &mut tmp) {}
        while let Ok(Some(_)) = bridge.poll_host_rx_hdlc(HostPort::Zigbee, &mut tmp) {}
    }
    // Ensure OT metadata stays enabled after init.
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);
    rcp.set_rcp_ack_wait(true);
    rcp.set_no_ack_retry_backoff_enabled(params.enable_no_ack_retry_backoff);
    if let Some(ack_timeout_us) = params.ack_timeout_us {
        rcp.set_ack_timeout_us(ack_timeout_us);
    }

    // Event scheduling state.
    let mut scheduled_device_tx: BinaryHeap<Reverse<ScheduledDeviceTx>> = BinaryHeap::new();
    let mut next_sched_seq: u64 = 0;
    let mut pending_rx_start: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
    let mut bcmatch_scratch: Vec<usize> = Vec::new();
    let mut completed_scratch: Vec<usize> = Vec::new();

    // OTBR TX queue + 1:1 (iid, tid) accounting.
    let mut otbr_tx_queue: VecDeque<OtbrQueuedTx> = VecDeque::new();
    let mut otbr_in_flight: Option<OtbrInFlightTx> = None;
    let mut host_tid: u8 = 1;
    let mut host_mac_seq: u8 = 1;
    let mut host_fc: u32 = THREAD_RCP_INITIAL_FC;

    // Peer MAC pending ACKs (for 192 us Enh-Ack verification & retransmission -> RxDuplicated).
    let mut peer_pending_acks: Vec<PeerUplinkPending> = Vec::new();
    let mut host_last_rx_seq: HashMap<u64, u8> = HashMap::new();

    // Matter RPC / MRP tracking.
    let mut next_rpc_id: u32 = 1;
    let mut active_rpcs: Vec<MatterRpcState> = Vec::new();
    let mut rpc_latencies_us: Vec<u64> = Vec::with_capacity(600);
    let mut max_4bulb_spread_us: u64 = 0;

    // 6LoWPAN reassembly tracking at 2-hop end node.
    let mut sixlowpan_rx: HashMap<u16, SixLowpanReassembly> = HashMap::new();
    let mut next_6lp_pkt_id: u16 = 1;

    // Counters.
    let mut matter_rpcs_sent: u64 = 0;
    let mut matter_rpcs_completed: u64 = 0;
    let mut mrp_retransmissions: u64 = 0;
    let mut mrp_retries_gt_1: u64 = 0;
    let mut radio_tx_timeouts: u64 = 0;
    let mut tx_submitted: u64 = 0;
    let mut tx_acked_tid: u64 = 0;
    let mut unmatched_tid_count: u64 = 0;
    let mut spinel_failure_count: u64 = 0;
    let mut ot_metadata_parse_errors: u64 = 0;
    let mut tx_err_cca: u64 = 0;
    let mut tx_err_no_ack: u64 = 0;
    let mut rx_total_frames: u64 = 0;
    let mut rx_duplicated: u64 = 0;
    let mut sixlowpan_packets_sent: u64 = 0;
    let mut sixlowpan_packets_reassembled: u64 = 0;
    let mut sixlowpan_fragment_aborts: u64 = 0;
    let mut mle_broadcasts_sent: u64 = 0;
    let mut mle_broadcasts_acked: u64 = 0;

    // Helper closure to enqueue an encrypted Thread frame from host.
    let enqueue_thread_data = |rcp: &mut MultipanRcp<AsyncSimRadioHal>,
                               otbr_tx_queue: &mut VecDeque<OtbrQueuedTx>,
                               host_mac_seq: &mut u8,
                               host_fc: &mut u32,
                               dst_ext: u64,
                               ack_req: bool,
                               is_mle: bool,
                               plaintext: &[u8]| {
        if let Some(pan) = rcp.pan_config(Iid::Thread) {
            if *host_fc < pan.frame_counter {
                *host_fc = pan.frame_counter;
            }
        }
        let seq = *host_mac_seq;
        *host_mac_seq = host_mac_seq.wrapping_add(1);
        let fc = *host_fc;
        *host_fc += 1;
        if let Some(pan) = rcp.pan_config_mut(Iid::Thread) {
            if pan.frame_counter < *host_fc {
                pan.frame_counter = *host_fc;
            }
        }
        let psdu = build_encrypted_thread_frame_with_cipher(
            seq,
            dst_ext,
            THREAD_COORD_EXT,
            &thread_aes,
            THREAD_KEY_INDEX,
            fc,
            ack_req,
            plaintext,
        );
        otbr_tx_queue.push_back(OtbrQueuedTx {
            psdu,
            ack_req,
            is_mle,
        });
    };

    // Helper to enqueue a Matter RPC downlink frame.
    let encode_matter_cmd = |op: u8, rpc_id: u32, cycle: u16, arg: u16| -> [u8; 13] {
        let mut buf = [0u8; 13];
        buf[0..4].copy_from_slice(b"MTR:");
        buf[4] = op;
        buf[5..9].copy_from_slice(&rpc_id.to_le_bytes());
        buf[9..11].copy_from_slice(&cycle.to_le_bytes());
        buf[11..13].copy_from_slice(&arg.to_le_bytes());
        buf
    };

    let mut last_zb_tick_us: u64 = 0;
    let mut rcp_poll_ready_us: u64 = 0;
    let mut bulb_busy_until_us: Option<u64> = None;

    // Run `cycles` of 4-bulb Hallway bursts + interleaved 6LoWPAN + MLE + Zigbee + SEDs.
    for cycle in 0..cycles {
        let cycle_start_us = medium.borrow().now_us().max(10_000);
        medium.borrow_mut().advance_to(cycle_start_us);

        // Phase tracking for this cycle:
        // - `color_done`: 4 bulbs finished moveToColorTemperature (triggers moveToLevelWithOnOff)
        // - `on_done_us`: timestamp when each bulb finished moveToLevelWithOnOff (ON)
        // - `off_started`: whether onOff.off burst has been dispatched
        // - `off_done_us`: timestamp when each bulb finished onOff.off (OFF)
        let mut on_done_us: [Option<u64>; HALLWAY_BULBS] = [None; HALLWAY_BULBS];
        let mut off_started = false;
        let mut off_done_us: [Option<u64>; HALLWAY_BULBS] = [None; HALLWAY_BULBS];
        let mut color_done_count = 0usize;
        let mut on_done_count = 0usize;
        let mut off_done_count = 0usize;

        // 1. Dispatch 4-bulb Hallway `moveToColorTemperature` burst simultaneously.
        for (b_idx, &ext) in bulb_exts.iter().enumerate() {
            let rpc_id = next_rpc_id;
            next_rpc_id += 1;
            let payload = encode_matter_cmd(MATTER_OP_COLOR_TEMP, rpc_id, cycle, 350);
            enqueue_thread_data(
                &mut rcp,
                &mut otbr_tx_queue,
                &mut host_mac_seq,
                &mut host_fc,
                ext,
                true,
                false,
                &payload,
            );
            active_rpcs.push(MatterRpcState {
                rpc_id,
                bulb_idx: b_idx,
                op_code: MATTER_OP_COLOR_TEMP,
                cycle,
                initial_sent_us: cycle_start_us,
                mrp_attempt: 0,
                next_mrp_us: cycle_start_us + MATTER_MRP_BACKOFFS_US[0],
                completed: false,
            });
            matter_rpcs_sent += 1;
        }

        // 2. Interleave periodic AckReq=0 Thread MLE broadcast every cycle.
        {
            let mle_seq = u32::from(cycle) + 1;
            let mut mle = [0u8; 12];
            mle[0..8].copy_from_slice(b"MLE:ADV:");
            mle[8..12].copy_from_slice(&mle_seq.to_le_bytes());
            enqueue_thread_data(
                &mut rcp,
                &mut otbr_tx_queue,
                &mut host_mac_seq,
                &mut host_fc,
                0xFFFF_FFFF_FFFF_FFFF,
                false,
                true,
                &mle,
            );
            mle_broadcasts_sent += 1;
        }

        // 3. Every 5 cycles, interleave multi-hop 6LoWPAN 458 B (5 frags) + 646 B (7 frags) packets.
        if cycle % 5 == 0 {
            for &(total_len, total_frags) in &[(458usize, 5u8), (646usize, 7u8)] {
                let pkt_id = next_6lp_pkt_id;
                next_6lp_pkt_id += 1;
                sixlowpan_packets_sent += 1;
                let base_chunk = total_len / (total_frags as usize);
                let rem = total_len % (total_frags as usize);
                for f_idx in 0..total_frags {
                    let chunk_len = base_chunk + usize::from((f_idx as usize) < rem);
                    let mut frag = Vec::with_capacity(11 + chunk_len);
                    frag.extend_from_slice(b"6LP:");
                    frag.extend_from_slice(&pkt_id.to_le_bytes());
                    frag.push(f_idx);
                    frag.push(total_frags);
                    frag.push(0); // hop 0: RCP -> Router
                    frag.extend_from_slice(&(total_len as u16).to_le_bytes());
                    // Keep IEEE 802.15.4 PSDU <= 127 B (19 MHR + 6 AuxSec + payload + 4 MIC + 2 FCS <= 127 => payload <= 96 B).
                    // Carry the chunk payload size in header + representative bytes within 84 B.
                    let wire_body = chunk_len.min(82);
                    frag.resize(11 + wire_body, (f_idx ^ 0xA5).wrapping_add(cycle as u8));
                    enqueue_thread_data(
                        &mut rcp,
                        &mut otbr_tx_queue,
                        &mut host_mac_seq,
                        &mut host_fc,
                        router_ext,
                        true,
                        false,
                        &frag,
                    );
                }
            }
        }

        // 4. Interleave concurrent Ch 15 Zigbee StormShaper commands every 2 cycles.
        if cycle % 2 == 0 {
            let target_on = (cycle / 2) % 2 == 0;
            for (i, addr) in (0x1001u16..=0x1004u16).enumerate() {
                let _ = zigbee_host.command_light_on_off(
                    addr,
                    target_on,
                    cycle_start_us + (i as u64) * 500,
                );
            }
        }

        // 5. Schedule concurrent Thread SED polls right inside the Hallway burst window.
        for (s_idx, sed) in seds.iter_mut().enumerate() {
            let (seq, frame) = sed.build_data_request();
            let tx_t = cycle_start_us + 1_200 + (s_idx as u64) * 3_500;
            let nid = sed.node_id();
            scheduled_device_tx.push(Reverse(ScheduledDeviceTx {
                tx_start_us: tx_t,
                seq_id: next_sched_seq,
                sender: nid,
                bytes: frame,
                expect_ack_seq: Some(seq),
            }));
            next_sched_seq += 1;
        }

        let cycle_deadline_us = cycle_start_us + 20_000_000;

        // Discrete-event loop until all 4 bulbs finish ON + OFF and their final Enh-Acks clear (or cycle deadline).
        while (off_done_count < HALLWAY_BULBS || !peer_pending_acks.is_empty())
            && medium.borrow().now_us() < cycle_deadline_us
        {
            let now = medium.borrow().now_us();

            // A. Submit next queued OTBR Thread TX if no Thread TX is currently in-flight.
            if otbr_in_flight.is_none() {
                if let Some(item) = otbr_tx_queue.pop_front() {
                    let tid = host_tid;
                    host_tid = (host_tid % 15) + 1;
                    let meta = StreamRawTxMeta {
                        channel: SHARED_CHANNEL,
                        max_csma_backoffs: 4,
                        max_frame_retries: if item.ack_req { 3 } else { 0 },
                        csma_ca_enabled: true,
                        is_header_updated: true,
                        is_a_retransmit: false,
                        is_security_processed: true,
                        tx_delay_us: 0,
                        tx_delay_base_time_us: 0,
                    };
                    let mut raw_payload = [0u8; 160];
                    let plen = encode_stream_raw_tx(&item.psdu, &meta, &mut raw_payload)
                        .expect("encode_stream_raw_tx");
                    let sp_frame = SpinelFrame {
                        header: SpinelHeader::new(Iid::Thread, tid),
                        cmd: SpinelCmd::PropValueSet,
                        prop: Some(SpinelProp::StreamRaw),
                        payload: &raw_payload[..plen],
                    };
                    let mut sp_buf = [0u8; 192];
                    let sn = encode_spinel_frame(&sp_frame, &mut sp_buf).expect("encode spinel");
                    send_host_spinel(&mut bridge, HostPort::Thread, &sp_buf[..sn]);
                    tx_submitted += 1;
                    let timeout_dur = if item.ack_req {
                        OTBR_RADIO_TX_TIMEOUT_ACK_US
                    } else {
                        OTBR_RADIO_TX_TIMEOUT_NO_ACK_US
                    };
                    otbr_in_flight = Some(OtbrInFlightTx {
                        tid,
                        timeout_us: now + timeout_dur,
                        is_mle: item.is_mle,
                    });
                    rcp_poll_ready_us = 0;
                }
            }

            // B. Tick ZigbeeHost periodically (every 20 ms) so StormShaper flushes onto Ch 15.
            if now >= last_zb_tick_us.saturating_add(20_000) {
                last_zb_tick_us = now;
                let zb_frames = zigbee_host.tick(now);
                for f in &zb_frames {
                    send_host_spinel(&mut bridge, HostPort::Zigbee, f);
                    rcp_poll_ready_us = 0;
                }
            }

            // C. Pump bridge -> RCP.
            {
                let mut rcp_rx_buf = [0u8; 1040];
                let mut hdlc_out = [0u8; 1040];
                while let Ok(Some((_port, n))) = bridge.poll_radio_tx_hdlc(&mut rcp_rx_buf) {
                    for &b in &rcp_rx_buf[..n] {
                        if let Ok(Some(sp)) = rcp_hdlc_dec.feed_byte(b) {
                            if let Ok(Some(resp)) = rcp.handle_spinel_frame(sp) {
                                let hn =
                                    HdlcEncoder::encode(resp.as_bytes(), &mut hdlc_out).unwrap();
                                bridge.feed_radio_bytes(&hdlc_out[..hn]);
                            }
                            rcp_poll_ready_us = 0;
                        }
                    }
                }
            }

            // D. Poll RCP TX + async HAL completion via `poll_tx_with_spinel()`.
            if now >= rcp_poll_ready_us {
                let mut out_sp = [0u8; 256];
                let mut hdlc_out = [0u8; 560];
                for _ in 0..8 {
                    let (outcome, maybe_len) = rcp.poll_tx_with_spinel(&mut out_sp);
                    if let Some(len) = maybe_len {
                        let hn = HdlcEncoder::encode(&out_sp[..len], &mut hdlc_out).unwrap();
                        bridge.feed_radio_bytes(&hdlc_out[..hn]);
                    }
                    match outcome {
                        TxPollOutcome::Idle => break,
                        TxPollOutcome::Busy => {
                            rcp_poll_ready_us =
                                rcp.hal().next_event_us().unwrap_or(now.saturating_add(160));
                            break;
                        }
                        TxPollOutcome::DeferredLocal { retry_after_us, .. } => {
                            rcp_poll_ready_us = retry_after_us;
                            break;
                        }
                        TxPollOutcome::ScheduledWait { tx_time_us, .. } => {
                            rcp_poll_ready_us = tx_time_us;
                            break;
                        }
                        TxPollOutcome::CcaRetryQueued { .. } => {
                            rcp_poll_ready_us = now.saturating_add(320);
                            break;
                        }
                        TxPollOutcome::HalError {
                            err: multipan_rcp::HalError::RadioBusy,
                            ..
                        } => {
                            // Deferred due to g_rx_in_progress or CSMA preemption - retry after RX/ACK.
                            rcp_poll_ready_us = now.saturating_add(160);
                            break;
                        }
                        TxPollOutcome::Transmitted { .. }
                        | TxPollOutcome::ChannelAccessFailure { .. }
                        | TxPollOutcome::HalError { .. } => {
                            // Continue draining if another packet is ready.
                            if maybe_len.is_none() {
                                break;
                            }
                        }
                    }
                }
            }

            // E. Pump RCP -> Hosts (decode Thread `LastStatus` & `StreamRaw` OT metadata, Zigbee frames).
            {
                let mut host_buf = [0u8; 1040];
                while let Ok(Some(n)) = bridge.poll_host_rx_hdlc(HostPort::Thread, &mut host_buf) {
                    for &b in &host_buf[..n] {
                        if let Ok(Some(sp_bytes)) = thread_hdlc_dec.feed_byte(b) {
                            let Ok(sp) = decode_spinel_frame(sp_bytes) else {
                                ot_metadata_parse_errors += 1;
                                continue;
                            };
                            if sp.cmd == SpinelCmd::PropValueIs
                                && sp.prop == Some(SpinelProp::LastStatus)
                            {
                                let tid = sp.header.tid;
                                let Ok((status_u32, status_len)) = decode_uint21(sp.payload) else {
                                    ot_metadata_parse_errors += 1;
                                    continue;
                                };
                                let status = status_u32 as u8;
                                if status == SPINEL_STATUS_FAILURE {
                                    spinel_failure_count += 1;
                                }
                                if let Some(in_fl) = otbr_in_flight.take() {
                                    if in_fl.tid == tid {
                                        tx_acked_tid += 1;
                                        if status == SPINEL_STATUS_OK {
                                            if in_fl.is_mle {
                                                mle_broadcasts_acked += 1;
                                            }
                                            // Validate OTBR 1.4 `ParseRadioFrame` + `t(C L)` trailing struct.
                                            let rest = sp.payload.get(status_len + 2..);
                                            if let Some(ack_meta_bytes) = rest {
                                                if decode_stream_raw_rx(ack_meta_bytes).is_err() {
                                                    ot_metadata_parse_errors += 1;
                                                }
                                            } else {
                                                ot_metadata_parse_errors += 1;
                                            }
                                        } else if status == SPINEL_STATUS_CCA_FAILURE {
                                            tx_err_cca += 1;
                                        } else if status == SPINEL_STATUS_NO_ACK {
                                            tx_err_no_ack += 1;
                                        }
                                    } else {
                                        unmatched_tid_count += 1;
                                        otbr_in_flight = Some(in_fl);
                                    }
                                } else {
                                    unmatched_tid_count += 1;
                                }
                            } else if sp.cmd == SpinelCmd::PropValueIs
                                && sp.prop == Some(SpinelProp::StreamRaw)
                            {
                                rx_total_frames += 1;
                                let Ok((psdu, rx_meta)) = decode_stream_raw_rx(sp.payload) else {
                                    ot_metadata_parse_errors += 1;
                                    continue;
                                };
                                // Verify OTBR 1.4 `t(C L)` struct is populated when `SPINEL_MD_FLAG_ACKED_SEC` is set.
                                if (rx_meta.flags & SPINEL_MD_FLAG_ACKED_SEC) != 0
                                    && rx_meta.ack_key_id == 0
                                {
                                    ot_metadata_parse_errors += 1;
                                }
                                let Ok(parsed) = parse_frame(psdu) else {
                                    continue;
                                };
                                if parsed.prefix.fcf.frame_type != FrameType::Data
                                    || !parsed.prefix.fcf.security_enabled
                                {
                                    continue;
                                }
                                let Addr::Extended(src_ext) = parsed.prefix.src_addr else {
                                    continue;
                                };
                                // Duplicate MAC sequence detection (`RxDuplicated`).
                                if let Some(seq) = parsed.prefix.seq_num {
                                    if host_last_rx_seq.get(&src_ext) == Some(&seq) {
                                        rx_duplicated += 1;
                                        continue;
                                    }
                                    host_last_rx_seq.insert(src_ext, seq);
                                }
                                let Ok(pt) = decrypt_parsed_thread_frame(
                                    psdu,
                                    &parsed,
                                    src_ext,
                                    &thread_aes,
                                ) else {
                                    continue;
                                };
                                // Handle Matter InvokeResponse uplink: `b"RSP:" || op || rpc_id || cycle || on_state`.
                                if pt.len() >= 12 && &pt[0..4] == b"RSP:" {
                                    let op = pt[4];
                                    let rpc_id = u32::from_le_bytes([pt[5], pt[6], pt[7], pt[8]]);
                                    let rsp_cycle = u16::from_le_bytes([pt[9], pt[10]]);
                                    if let Some(rpc) = active_rpcs
                                        .iter_mut()
                                        .find(|r| r.rpc_id == rpc_id && !r.completed)
                                    {
                                        rpc.completed = true;
                                        matter_rpcs_completed += 1;
                                        let lat = now.saturating_sub(rpc.initial_sent_us);
                                        rpc_latencies_us.push(lat);
                                        let b_idx = rpc.bulb_idx;
                                        if rsp_cycle == cycle {
                                            match op {
                                                MATTER_OP_COLOR_TEMP => {
                                                    color_done_count += 1;
                                                    // Immediately chain `moveToLevelWithOnOff` (ON) on reply!
                                                    let new_rpc_id = next_rpc_id;
                                                    next_rpc_id += 1;
                                                    let payload = encode_matter_cmd(
                                                        MATTER_OP_LEVEL_ON,
                                                        new_rpc_id,
                                                        cycle,
                                                        254,
                                                    );
                                                    enqueue_thread_data(
                                                        &mut rcp,
                                                        &mut otbr_tx_queue,
                                                        &mut host_mac_seq,
                                                        &mut host_fc,
                                                        bulb_exts[b_idx],
                                                        true,
                                                        false,
                                                        &payload,
                                                    );
                                                    active_rpcs.push(MatterRpcState {
                                                        rpc_id: new_rpc_id,
                                                        bulb_idx: b_idx,
                                                        op_code: MATTER_OP_LEVEL_ON,
                                                        cycle,
                                                        initial_sent_us: now,
                                                        mrp_attempt: 0,
                                                        next_mrp_us: now
                                                            + MATTER_MRP_BACKOFFS_US[0],
                                                        completed: false,
                                                    });
                                                    matter_rpcs_sent += 1;
                                                }
                                                MATTER_OP_LEVEL_ON => {
                                                    if on_done_us[b_idx].is_none() {
                                                        on_done_us[b_idx] = Some(now);
                                                        on_done_count += 1;
                                                    }
                                                }
                                                MATTER_OP_OFF if off_done_us[b_idx].is_none() => {
                                                    off_done_us[b_idx] = Some(now);
                                                    off_done_count += 1;
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                while let Ok(Some(n)) = bridge.poll_host_rx_hdlc(HostPort::Zigbee, &mut host_buf) {
                    for &b in &host_buf[..n] {
                        if let Ok(Some(sp_bytes)) = zigbee_hdlc_dec.feed_byte(b) {
                            let _ = zigbee_host.handle_spinel_rx(sp_bytes, now);
                        }
                    }
                }
            }

            // Trigger OFF burst once all 4 bulbs have completed `moveToLevelWithOnOff` (ON).
            if on_done_count == HALLWAY_BULBS && !off_started {
                off_started = true;
                let min_on = on_done_us.iter().flatten().copied().min().unwrap_or(now);
                let max_on = on_done_us.iter().flatten().copied().max().unwrap_or(now);
                max_4bulb_spread_us = max_4bulb_spread_us.max(max_on.saturating_sub(min_on));

                for (b_idx, &ext) in bulb_exts.iter().enumerate() {
                    let rpc_id = next_rpc_id;
                    next_rpc_id += 1;
                    let payload = encode_matter_cmd(MATTER_OP_OFF, rpc_id, cycle, 0);
                    enqueue_thread_data(
                        &mut rcp,
                        &mut otbr_tx_queue,
                        &mut host_mac_seq,
                        &mut host_fc,
                        ext,
                        true,
                        false,
                        &payload,
                    );
                    active_rpcs.push(MatterRpcState {
                        rpc_id,
                        bulb_idx: b_idx,
                        op_code: MATTER_OP_OFF,
                        cycle,
                        initial_sent_us: now,
                        mrp_attempt: 0,
                        next_mrp_us: now + MATTER_MRP_BACKOFFS_US[0],
                        completed: false,
                    });
                    matter_rpcs_sent += 1;
                }
                continue;
            }

            if off_done_count == HALLWAY_BULBS {
                let min_off = off_done_us.iter().flatten().copied().min().unwrap_or(now);
                let max_off = off_done_us.iter().flatten().copied().max().unwrap_or(now);
                max_4bulb_spread_us = max_4bulb_spread_us.max(max_off.saturating_sub(min_off));
                if peer_pending_acks.is_empty() && otbr_in_flight.is_none() {
                    break;
                }
            }

            // F. Check OTBR `kRadioTxTimeout` (2 s / 5 s).
            if let Some(in_fl) = &otbr_in_flight {
                if now >= in_fl.timeout_us {
                    radio_tx_timeouts += 1;
                    otbr_in_flight = None;
                }
            }

            // G. Check Matter MRP retransmission timers (`4 s / 4 s / 7 s`).
            for rpc in &mut active_rpcs {
                if !rpc.completed && now >= rpc.next_mrp_us && (rpc.mrp_attempt as usize) < 3 {
                    rpc.mrp_attempt += 1;
                    mrp_retransmissions += 1;
                    if rpc.mrp_attempt > 1 {
                        mrp_retries_gt_1 += 1;
                    }
                    let next_delay = MATTER_MRP_BACKOFFS_US
                        [(rpc.mrp_attempt as usize).min(MATTER_MRP_BACKOFFS_US.len() - 1)];
                    rpc.next_mrp_us = now + next_delay;
                    let arg = match rpc.op_code {
                        MATTER_OP_COLOR_TEMP => 350,
                        MATTER_OP_LEVEL_ON => 254,
                        _ => 0,
                    };
                    let payload = encode_matter_cmd(rpc.op_code, rpc.rpc_id, rpc.cycle, arg);
                    enqueue_thread_data(
                        &mut rcp,
                        &mut otbr_tx_queue,
                        &mut host_mac_seq,
                        &mut host_fc,
                        bulb_exts[rpc.bulb_idx],
                        true,
                        false,
                        &payload,
                    );
                }
            }

            // H. Check peer MAC ACK timeouts -> peer MAC retransmission (`RxDuplicated`).
            let mut idx = 0;
            while idx < peer_pending_acks.len() {
                if now >= peer_pending_acks[idx].deadline_us {
                    let mut p = peer_pending_acks.swap_remove(idx);
                    if p.retries_left > 0 {
                        p.retries_left -= 1;
                        let retry_start = now + 960;
                        scheduled_device_tx.push(Reverse(ScheduledDeviceTx {
                            tx_start_us: retry_start,
                            seq_id: next_sched_seq,
                            sender: p.sender,
                            bytes: p.frame_bytes.clone(),
                            expect_ack_seq: Some(p.seq_num),
                        }));
                        next_sched_seq += 1;
                        p.deadline_us = retry_start
                            + crate::medium::frame_airtime_us(p.frame_bytes.len())
                            + PEER_MAC_ACK_TIMEOUT_US;
                        peer_pending_acks.push(p);
                    }
                } else {
                    idx += 1;
                }
            }

            // I. Compute next discrete event timestamp.
            let mut next_t = cycle_deadline_us;
            if let Some(Reverse(ev)) = scheduled_device_tx.peek() {
                next_t = next_t.min(ev.tx_start_us);
            }
            if let Some(&Reverse((t, _))) = pending_rx_start.peek() {
                next_t = next_t.min(t);
            }
            if let Some(t) = medium.borrow().next_undelivered_bcmatch_us() {
                next_t = next_t.min(t);
            }
            if let Some(t) = medium.borrow().next_undelivered_end_us() {
                next_t = next_t.min(t);
            }
            if let Some(t) = rcp.hal().next_event_us() {
                next_t = next_t.min(t);
            }
            if rcp_poll_ready_us > now {
                next_t = next_t.min(rcp_poll_ready_us);
            } else if otbr_in_flight.is_none() && !otbr_tx_queue.is_empty() {
                next_t = next_t.min(now);
            }
            if let Some(in_fl) = &otbr_in_flight {
                next_t = next_t.min(in_fl.timeout_us);
            }
            for rpc in &active_rpcs {
                if !rpc.completed && (rpc.mrp_attempt as usize) < 3 {
                    next_t = next_t.min(rpc.next_mrp_us);
                }
            }
            for p in &peer_pending_acks {
                next_t = next_t.min(p.deadline_us);
            }
            next_t = next_t.min(last_zb_tick_us.saturating_add(20_000));

            if next_t > now {
                medium.borrow_mut().advance_to(next_t);
            }
            let cur_now = medium.borrow().now_us();

            // J. Deliver completed on-air frames FIRST at `cur_now` so any 192 us ACKs
            //    triggered by `tx_end_us == cur_now` are scheduled before new CSMA TXs sense CCA.
            medium
                .borrow_mut()
                .pop_completed_indices(cur_now, &mut completed_scratch);
            let mut hdlc_out = [0u8; 560];
            for &f_idx in &completed_scratch {
                let frame = *medium.borrow().frame(f_idx);
                let Ok(parsed) = parse_frame(&frame.bytes) else {
                    if frame.sender != NodeId::Rcp {
                        let _ = rcp.hal_mut().take_rx_aborted_by_tx();
                        rcp.hal_mut().on_rx_frame_end();
                    }
                    continue;
                };

                // 1. RCP reception.
                if frame.sender != NodeId::Rcp {
                    let rx_aborted = rcp.hal_mut().take_rx_aborted_by_tx();
                    rcp.hal_mut().on_rx_frame_end();
                    if rx_aborted {
                        rcp.on_rx_abort();
                    } else if medium
                        .borrow()
                        .can_node_receive(NodeId::Rcp, SHARED_CHANNEL, &frame)
                    {
                        let outcome = rcp.on_frame_received(&frame.bytes, frame.tx_end_us);
                        for pkt in outcome.iter_packets() {
                            let hn = HdlcEncoder::encode(pkt.as_bytes(), &mut hdlc_out).unwrap();
                            bridge.feed_radio_bytes(&hdlc_out[..hn]);
                        }
                        rcp_poll_ready_us = 0;
                    }
                }

                // 2. Peer Enh-Ack reception (from RCP or 2-hop end_node) -> clear `peer_pending_acks` & update SEDs.
                if (frame.sender == NodeId::Rcp || frame.sender == NodeId::ThreadNode(end_node_ext))
                    && parsed.prefix.fcf.frame_type == FrameType::Ack
                    && parsed.prefix.fcf.frame_version == FrameVersion::Ieee2015
                {
                    if let (Addr::Extended(dst_ext), Some(seq)) =
                        (parsed.prefix.dst_addr, parsed.prefix.seq_num)
                    {
                        if let Some(pos) = peer_pending_acks
                            .iter()
                            .position(|p| p.sender_ext == dst_ext && p.seq_num == seq)
                        {
                            let rx_ok = medium.borrow().can_node_receive(
                                peer_pending_acks[pos].sender,
                                SHARED_CHANNEL,
                                &frame,
                            );
                            let expected_end =
                                peer_pending_acks[pos].deadline_us - PEER_MAC_ACK_TIMEOUT_US;
                            if rx_ok && verify_ack_timing(expected_end, frame.tx_start_us).is_ok() {
                                peer_pending_acks.remove(pos);
                            }
                        }
                    }
                    for sed in &mut seds {
                        if medium
                            .borrow()
                            .can_node_receive(sed.node_id(), SHARED_CHANNEL, &frame)
                        {
                            sed.on_air_rx_parsed(&frame, &parsed);
                        }
                    }
                }

                // 3. Zigbee bulbs reception.
                if parsed.prefix.dst_pan_id == Some(ZIGBEE_PAN_ID) {
                    for bulb in &mut zb_bulbs {
                        if medium
                            .borrow()
                            .can_node_receive(bulb.node_id(), SHARED_CHANNEL, &frame)
                        {
                            let replies = bulb.on_air_rx_parsed(&frame, &parsed);
                            for (tx_t, reply_bytes) in replies {
                                scheduled_device_tx.push(Reverse(ScheduledDeviceTx {
                                    tx_start_us: tx_t,
                                    seq_id: next_sched_seq,
                                    sender: bulb.node_id(),
                                    bytes: reply_bytes,
                                    expect_ack_seq: None,
                                }));
                                next_sched_seq += 1;
                            }
                        }
                    }
                }

                // 4. Hallway Thread/Matter bulbs reception (decrypt, apply state, send 192 us Enh-Ack + Matter InvokeResponse uplink).
                if parsed.prefix.fcf.frame_type == FrameType::Data
                    && parsed.prefix.fcf.frame_version == FrameVersion::Ieee2015
                    && parsed.prefix.fcf.security_enabled
                {
                    if let Addr::Extended(dst_ext) = parsed.prefix.dst_addr {
                        if let Some(b_idx) = bulb_exts.iter().position(|&e| e == dst_ext) {
                            let nid = NodeId::ThreadNode(dst_ext);
                            if medium
                                .borrow()
                                .can_node_receive(nid, SHARED_CHANNEL, &frame)
                            {
                                if params.peer_busy_bulb_idx == Some(b_idx)
                                    && params.peer_busy_duration_us > 0
                                {
                                    let busy_until = *bulb_busy_until_us.get_or_insert(
                                        frame
                                            .tx_end_us
                                            .saturating_add(params.peer_busy_duration_us),
                                    );
                                    if frame.tx_end_us < busy_until {
                                        continue;
                                    }
                                }
                                if let Ok(pt) = decrypt_parsed_thread_frame(
                                    &frame.bytes,
                                    &parsed,
                                    THREAD_COORD_EXT,
                                    &thread_aes,
                                ) {
                                    let fc = parsed
                                        .aux_security
                                        .and_then(|a| a.frame_counter)
                                        .unwrap_or(0);
                                    let is_fresh = fc > bulb_last_rx_fc[b_idx];
                                    if is_fresh {
                                        bulb_last_rx_fc[b_idx] = fc;
                                    }
                                    // Always send 192 us Enh-Ack if AckReq=1.
                                    if parsed.prefix.fcf.ack_request {
                                        if let Some(seq) = parsed.prefix.seq_num {
                                            let ack_fc = bulb_fc[b_idx];
                                            bulb_fc[b_idx] += 1;
                                            let params = EnhAckParams {
                                                seq_num: seq,
                                                frame_pending: false,
                                                dst_pan_id: Some(THREAD_PAN_ID),
                                                dst_addr: Addr::Extended(THREAD_COORD_EXT),
                                                csl_ie: None,
                                                security: Some(EnhAckSecurity {
                                                    key: THREAD_KEY,
                                                    source_ext_addr: dst_ext,
                                                    aux_security: AuxSecurityHeader {
                                                        sec_level: SecurityLevel::EncMic32,
                                                        key_id: KeyIdentifier::KeyIndex(
                                                            THREAD_KEY_INDEX,
                                                        ),
                                                        frame_counter: Some(ack_fc),
                                                        asn_in_nonce: false,
                                                    },
                                                }),
                                                payload: &[],
                                            };
                                            let mut ack_buf = [0u8; MAX_PSDU_LEN];
                                            if let Ok(n) = build_enh_ack_with_cipher(
                                                &params,
                                                Some(&thread_aes),
                                                &mut ack_buf,
                                            ) {
                                                scheduled_device_tx.push(Reverse(
                                                    ScheduledDeviceTx {
                                                        tx_start_us: frame
                                                            .tx_end_us
                                                            .saturating_add(ACK_TURNAROUND_US),
                                                        seq_id: next_sched_seq,
                                                        sender: nid,
                                                        bytes: ack_buf[..n].to_vec(),
                                                        expect_ack_seq: None,
                                                    },
                                                ));
                                                next_sched_seq += 1;
                                            }
                                        }
                                    }

                                    // Execute Matter command & schedule Matter InvokeResponse uplink.
                                    if is_fresh && pt.len() >= 13 && &pt[0..4] == b"MTR:" {
                                        let op = pt[4];
                                        let rpc_id =
                                            u32::from_le_bytes([pt[5], pt[6], pt[7], pt[8]]);
                                        let cmd_cycle = u16::from_le_bytes([pt[9], pt[10]]);
                                        let arg = u16::from_le_bytes([pt[11], pt[12]]);
                                        match op {
                                            MATTER_OP_COLOR_TEMP => {
                                                bulb_color_temp[b_idx] = arg;
                                            }
                                            MATTER_OP_LEVEL_ON => {
                                                if !bulb_on[b_idx] {
                                                    bulb_on[b_idx] = true;
                                                    bulb_on_transitions[b_idx] += 1;
                                                }
                                            }
                                            MATTER_OP_OFF if bulb_on[b_idx] => {
                                                bulb_on[b_idx] = false;
                                                bulb_off_transitions[b_idx] += 1;
                                            }
                                            _ => {}
                                        }

                                        let mut rsp = [0u8; 12];
                                        rsp[0..4].copy_from_slice(b"RSP:");
                                        rsp[4] = op;
                                        rsp[5..9].copy_from_slice(&rpc_id.to_le_bytes());
                                        rsp[9..11].copy_from_slice(&cmd_cycle.to_le_bytes());
                                        rsp[11] = u8::from(bulb_on[b_idx]);

                                        let up_seq = bulb_seq[b_idx];
                                        bulb_seq[b_idx] = bulb_seq[b_idx].wrapping_add(1);
                                        let up_fc = bulb_fc[b_idx];
                                        bulb_fc[b_idx] += 1;
                                        let up_frame = build_encrypted_thread_frame_with_cipher(
                                            up_seq,
                                            THREAD_COORD_EXT,
                                            dst_ext,
                                            &thread_aes,
                                            THREAD_KEY_INDEX,
                                            up_fc,
                                            true,
                                            &rsp,
                                        );
                                        // Bulb sends InvokeResponse ~1.4 ms after receiving command
                                        // (right while host is bursting the next bulbs!).
                                        let rsp_tx_us =
                                            frame.tx_end_us + 1_400 + (b_idx as u64) * 320;
                                        scheduled_device_tx.push(Reverse(ScheduledDeviceTx {
                                            tx_start_us: rsp_tx_us,
                                            seq_id: next_sched_seq,
                                            sender: nid,
                                            bytes: up_frame,
                                            expect_ack_seq: Some(up_seq),
                                        }));
                                        next_sched_seq += 1;
                                    }
                                }
                            }
                        } else if dst_ext == router_ext {
                            // 5. Multi-hop 6LoWPAN Router relay (Hop 0 -> Hop 1).
                            let nid = NodeId::ThreadNode(router_ext);
                            if medium
                                .borrow()
                                .can_node_receive(nid, SHARED_CHANNEL, &frame)
                            {
                                if let Ok(mut pt) = decrypt_parsed_thread_frame(
                                    &frame.bytes,
                                    &parsed,
                                    THREAD_COORD_EXT,
                                    &thread_aes,
                                ) {
                                    let fc = parsed
                                        .aux_security
                                        .and_then(|a| a.frame_counter)
                                        .unwrap_or(0);
                                    let is_fresh = fc > router_last_rx_fc;
                                    if is_fresh {
                                        router_last_rx_fc = fc;
                                    }
                                    if parsed.prefix.fcf.ack_request {
                                        if let Some(seq) = parsed.prefix.seq_num {
                                            let ack_fc = router_fc;
                                            router_fc += 1;
                                            let params = EnhAckParams {
                                                seq_num: seq,
                                                frame_pending: false,
                                                dst_pan_id: Some(THREAD_PAN_ID),
                                                dst_addr: Addr::Extended(THREAD_COORD_EXT),
                                                csl_ie: None,
                                                security: Some(EnhAckSecurity {
                                                    key: THREAD_KEY,
                                                    source_ext_addr: router_ext,
                                                    aux_security: AuxSecurityHeader {
                                                        sec_level: SecurityLevel::EncMic32,
                                                        key_id: KeyIdentifier::KeyIndex(
                                                            THREAD_KEY_INDEX,
                                                        ),
                                                        frame_counter: Some(ack_fc),
                                                        asn_in_nonce: false,
                                                    },
                                                }),
                                                payload: &[],
                                            };
                                            let mut ack_buf = [0u8; MAX_PSDU_LEN];
                                            if let Ok(n) = build_enh_ack_with_cipher(
                                                &params,
                                                Some(&thread_aes),
                                                &mut ack_buf,
                                            ) {
                                                scheduled_device_tx.push(Reverse(
                                                    ScheduledDeviceTx {
                                                        tx_start_us: frame
                                                            .tx_end_us
                                                            .saturating_add(ACK_TURNAROUND_US),
                                                        seq_id: next_sched_seq,
                                                        sender: nid,
                                                        bytes: ack_buf[..n].to_vec(),
                                                        expect_ack_seq: None,
                                                    },
                                                ));
                                                next_sched_seq += 1;
                                            }
                                        }
                                    }
                                    if is_fresh && pt.len() >= 11 && &pt[0..4] == b"6LP:" {
                                        pt[8] = 1; // hop 1: Router -> End Node
                                        let r_seq = router_seq;
                                        router_seq = router_seq.wrapping_add(1);
                                        let r_fc = router_fc;
                                        router_fc += 1;
                                        let relay_frame = build_encrypted_thread_frame_with_cipher(
                                            r_seq,
                                            end_node_ext,
                                            router_ext,
                                            &thread_aes,
                                            THREAD_KEY_INDEX,
                                            r_fc,
                                            false,
                                            &pt,
                                        );
                                        let hop1_tx_us =
                                            (frame.tx_end_us + 2_200).max(router_next_tx_us);
                                        router_next_tx_us = hop1_tx_us + 5_000;
                                        scheduled_device_tx.push(Reverse(ScheduledDeviceTx {
                                            tx_start_us: hop1_tx_us,
                                            seq_id: next_sched_seq,
                                            sender: nid,
                                            bytes: relay_frame,
                                            expect_ack_seq: None,
                                        }));
                                        next_sched_seq += 1;
                                    }
                                }
                            }
                        } else if dst_ext == end_node_ext {
                            // 6. 2-hop 6LoWPAN destination reassembly (5-frag 458 B & 7-frag 646 B).
                            let nid = NodeId::ThreadNode(end_node_ext);
                            if medium
                                .borrow()
                                .can_node_receive(nid, SHARED_CHANNEL, &frame)
                            {
                                if let Ok(pt) = decrypt_parsed_thread_frame(
                                    &frame.bytes,
                                    &parsed,
                                    router_ext,
                                    &thread_aes,
                                ) {
                                    let fc = parsed
                                        .aux_security
                                        .and_then(|a| a.frame_counter)
                                        .unwrap_or(0);
                                    if end_node_seen_fcs.insert(fc)
                                        && pt.len() >= 11
                                        && &pt[0..4] == b"6LP:"
                                    {
                                        let pkt_id = u16::from_le_bytes([pt[4], pt[5]]);
                                        let f_idx = pt[6];
                                        let total_frags = pt[7];
                                        let total_len =
                                            u16::from_le_bytes([pt[9], pt[10]]) as usize;
                                        let entry = sixlowpan_rx.entry(pkt_id).or_insert(
                                            SixLowpanReassembly {
                                                total_frags,
                                                received_mask: 0,
                                                total_bytes: total_len,
                                                received_bytes: 0,
                                                completed: false,
                                                aborted: false,
                                            },
                                        );
                                        if !entry.completed && !entry.aborted {
                                            let bit = 1u16 << (f_idx as u32);
                                            if (entry.received_mask & bit) == 0 {
                                                entry.received_mask |= bit;
                                                let base_chunk = total_len / (total_frags as usize);
                                                let rem = total_len % (total_frags as usize);
                                                let chunk_len = base_chunk
                                                    + usize::from((f_idx as usize) < rem);
                                                entry.received_bytes += chunk_len;
                                                let full_mask =
                                                    (1u16 << (entry.total_frags as u32)) - 1;
                                                if entry.received_mask == full_mask
                                                    && entry.received_bytes == entry.total_bytes
                                                {
                                                    entry.completed = true;
                                                    sixlowpan_packets_reassembled += 1;
                                                }
                                            }
                                        }
                                    }
                                    if parsed.prefix.fcf.ack_request {
                                        if let Some(seq) = parsed.prefix.seq_num {
                                            let ack_fc = end_node_fc;
                                            end_node_fc += 1;
                                            let params = EnhAckParams {
                                                seq_num: seq,
                                                frame_pending: false,
                                                dst_pan_id: Some(THREAD_PAN_ID),
                                                dst_addr: Addr::Extended(router_ext),
                                                csl_ie: None,
                                                security: Some(EnhAckSecurity {
                                                    key: THREAD_KEY,
                                                    source_ext_addr: end_node_ext,
                                                    aux_security: AuxSecurityHeader {
                                                        sec_level: SecurityLevel::EncMic32,
                                                        key_id: KeyIdentifier::KeyIndex(
                                                            THREAD_KEY_INDEX,
                                                        ),
                                                        frame_counter: Some(ack_fc),
                                                        asn_in_nonce: false,
                                                    },
                                                }),
                                                payload: &[],
                                            };
                                            let mut ack_buf = [0u8; MAX_PSDU_LEN];
                                            if let Ok(n) = build_enh_ack_with_cipher(
                                                &params,
                                                Some(&thread_aes),
                                                &mut ack_buf,
                                            ) {
                                                scheduled_device_tx.push(Reverse(
                                                    ScheduledDeviceTx {
                                                        tx_start_us: frame
                                                            .tx_end_us
                                                            .saturating_add(ACK_TURNAROUND_US),
                                                        seq_id: next_sched_seq,
                                                        sender: nid,
                                                        bytes: ack_buf[..n].to_vec(),
                                                        expect_ack_seq: None,
                                                    },
                                                ));
                                                next_sched_seq += 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // K. Fire due `on_rx_frame_start()` (SFD/PHR detected at RCP -> `g_rx_in_progress = true`).
            while let Some(&Reverse((t, f_idx))) = pending_rx_start.peek() {
                if t > cur_now {
                    break;
                }
                pending_rx_start.pop();
                let can_hear = {
                    let m = medium.borrow();
                    let f = m.frame(f_idx);
                    m.can_node_receive_header(NodeId::Rcp, SHARED_CHANNEL, f, t)
                };
                if can_hear {
                    rcp.hal_mut().on_rx_frame_start();
                }
            }

            // L. Fire due `BCMATCH` mid-frame header events at RCP.
            medium
                .borrow_mut()
                .pop_due_bcmatch_indices(cur_now, &mut bcmatch_scratch);
            for &f_idx in &bcmatch_scratch {
                let (frame, bcmatch_t) = {
                    let m = medium.borrow();
                    let f = *m.frame(f_idx);
                    (f, f.bcmatch_us.unwrap_or(cur_now))
                };
                if frame.sender != NodeId::Rcp
                    && rcp.hal().is_rx_in_progress()
                    && medium.borrow().can_node_receive_header(
                        NodeId::Rcp,
                        SHARED_CHANNEL,
                        &frame,
                        bcmatch_t,
                    )
                {
                    let prefix_end = frame.bcmatch_prefix_len.min(frame.bytes.len());
                    let _ = rcp.on_header_prefix(
                        &frame.bytes[..prefix_end],
                        frame.tx_start_us,
                        Some(frame.bytes.len()),
                    );
                }
            }

            // M. Fire due scheduled device transmissions (with peer CCA check for non-ACK frames).
            while let Some(Reverse(ev)) = scheduled_device_tx.peek() {
                if ev.tx_start_us > cur_now {
                    break;
                }
                let ev = scheduled_device_tx.pop().unwrap().0;
                let is_ack_frame =
                    parse_header_prefix(&ev.bytes[..ev.bytes.len().saturating_sub(2)])
                        .is_ok_and(|p| p.fcf.frame_type == FrameType::Ack);
                let cca_busy = if is_ack_frame {
                    false
                } else {
                    let frame_end =
                        cur_now.saturating_add(crate::medium::frame_airtime_us(ev.bytes.len()));
                    let m = medium.borrow();
                    let medium_busy = !m.is_channel_clear_for(ev.sender, SHARED_CHANNEL, cur_now)
                        || !m.is_channel_clear_for(
                            ev.sender,
                            SHARED_CHANNEL,
                            cur_now.saturating_add(ACK_TURNAROUND_US),
                        )
                        || !m.is_channel_clear_for(
                            ev.sender,
                            SHARED_CHANNEL,
                            frame_end.saturating_sub(1),
                        )
                        || m.is_node_transmitting(NodeId::Rcp, cur_now, frame_end);
                    let imminent_ack = scheduled_device_tx.iter().any(|Reverse(other)| {
                        other.tx_start_us < frame_end
                            && parse_header_prefix(
                                &other.bytes[..other.bytes.len().saturating_sub(2)],
                            )
                            .is_ok_and(|p| p.fcf.frame_type == FrameType::Ack)
                            && m.can_hear(other.sender, ev.sender)
                    });
                    medium_busy || imminent_ack
                };
                if cca_busy {
                    // Peer CSMA backoff (640..1920 us deterministic jitter; FIFO-preserving 640 us for router).
                    let backoff = if ev.sender == NodeId::ThreadNode(router_ext) {
                        640
                    } else {
                        640 + (ev.seq_id % 5) * 320
                    };
                    scheduled_device_tx.push(Reverse(ScheduledDeviceTx {
                        tx_start_us: cur_now + backoff,
                        seq_id: next_sched_seq,
                        sender: ev.sender,
                        bytes: ev.bytes,
                        expect_ack_seq: ev.expect_ack_seq,
                    }));
                    next_sched_seq += 1;
                    continue;
                }

                let frame_idx = medium.borrow().total_frames();
                let tx_end_us = medium.borrow_mut().transmit_end_us(
                    ev.sender,
                    SHARED_CHANNEL,
                    cur_now,
                    &ev.bytes,
                );
                if ev.sender != NodeId::Rcp {
                    let rx_start_us = cur_now.saturating_add(PHY_OVERHEAD_US);
                    pending_rx_start.push(Reverse((rx_start_us, frame_idx)));
                }
                if let Some(seq) = ev.expect_ack_seq {
                    match ev.sender {
                        NodeId::SleepyDevice(short) => {
                            if let Some(sed) = seds.iter_mut().find(|s| s.short_addr == short) {
                                sed.expect_ack(seq, tx_end_us);
                                if let Some(existing) = peer_pending_acks
                                    .iter_mut()
                                    .find(|p| p.sender == ev.sender && p.seq_num == seq)
                                {
                                    existing.deadline_us = tx_end_us + PEER_MAC_ACK_TIMEOUT_US;
                                } else {
                                    peer_pending_acks.push(PeerUplinkPending {
                                        sender: ev.sender,
                                        sender_ext: sed.ext_addr,
                                        seq_num: seq,
                                        frame_bytes: ev.bytes,
                                        deadline_us: tx_end_us + PEER_MAC_ACK_TIMEOUT_US,
                                        retries_left: PEER_MAX_MAC_RETRIES,
                                    });
                                }
                            }
                        }
                        NodeId::ThreadNode(ext) => {
                            if let Some(existing) = peer_pending_acks
                                .iter_mut()
                                .find(|p| p.sender == ev.sender && p.seq_num == seq)
                            {
                                existing.deadline_us = tx_end_us + PEER_MAC_ACK_TIMEOUT_US;
                            } else {
                                peer_pending_acks.push(PeerUplinkPending {
                                    sender: ev.sender,
                                    sender_ext: ext,
                                    seq_num: seq,
                                    frame_bytes: ev.bytes,
                                    deadline_us: tx_end_us + PEER_MAC_ACK_TIMEOUT_US,
                                    retries_left: PEER_MAX_MAC_RETRIES,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // If a cycle timed out before all 4 bulbs completed ON/OFF, record worst-case spread.
        let end_now = medium.borrow().now_us();
        if color_done_count < HALLWAY_BULBS || off_done_count < HALLWAY_BULBS {
            max_4bulb_spread_us = max_4bulb_spread_us.max(end_now.saturating_sub(cycle_start_us));
        }
        // Small inter-cycle spacing (10 ms).
        medium.borrow_mut().advance_to(end_now + 10_000);
    }

    // Drain any trailing in-flight frames (e.g. final 6LoWPAN relay hops / Zigbee ACKs) for 150 ms.
    let drain_until = medium.borrow().now_us() + 300_000;
    while medium.borrow().now_us() < drain_until {
        let now = medium.borrow().now_us();
        if now >= last_zb_tick_us.saturating_add(20_000) {
            last_zb_tick_us = now;
            let zb_frames = zigbee_host.tick(now);
            for f in &zb_frames {
                send_host_spinel(&mut bridge, HostPort::Zigbee, f);
            }
        }
        {
            let mut rcp_rx_buf = [0u8; 1040];
            let mut hdlc_out = [0u8; 1040];
            while let Ok(Some((_port, n))) = bridge.poll_radio_tx_hdlc(&mut rcp_rx_buf) {
                for &b in &rcp_rx_buf[..n] {
                    if let Ok(Some(sp)) = rcp_hdlc_dec.feed_byte(b) {
                        if let Ok(Some(resp)) = rcp.handle_spinel_frame(sp) {
                            let hn = HdlcEncoder::encode(resp.as_bytes(), &mut hdlc_out).unwrap();
                            bridge.feed_radio_bytes(&hdlc_out[..hn]);
                        }
                    }
                }
            }
        }
        let mut out_sp = [0u8; 256];
        let mut hdlc_out = [0u8; 560];
        let (_, maybe_len) = rcp.poll_tx_with_spinel(&mut out_sp);
        if let Some(len) = maybe_len {
            let hn = HdlcEncoder::encode(&out_sp[..len], &mut hdlc_out).unwrap();
            bridge.feed_radio_bytes(&hdlc_out[..hn]);
        }
        {
            let mut host_buf = [0u8; 1040];
            while let Ok(Some(n)) = bridge.poll_host_rx_hdlc(HostPort::Thread, &mut host_buf) {
                for &b in &host_buf[..n] {
                    if let Ok(Some(sp_bytes)) = thread_hdlc_dec.feed_byte(b) {
                        if let Ok(sp) = decode_spinel_frame(sp_bytes) {
                            if sp.cmd == SpinelCmd::PropValueIs
                                && sp.prop == Some(SpinelProp::LastStatus)
                            {
                                if let Ok((status_u32, _)) = decode_uint21(sp.payload) {
                                    let status = status_u32 as u8;
                                    if status == SPINEL_STATUS_FAILURE {
                                        spinel_failure_count += 1;
                                    }
                                    if let Some(in_fl) = otbr_in_flight.take() {
                                        if in_fl.tid == sp.header.tid {
                                            tx_acked_tid += 1;
                                            if status == SPINEL_STATUS_OK && in_fl.is_mle {
                                                mle_broadcasts_acked += 1;
                                            }
                                        } else {
                                            unmatched_tid_count += 1;
                                            otbr_in_flight = Some(in_fl);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            while let Ok(Some(n)) = bridge.poll_host_rx_hdlc(HostPort::Zigbee, &mut host_buf) {
                for &b in &host_buf[..n] {
                    if let Ok(Some(sp_bytes)) = zigbee_hdlc_dec.feed_byte(b) {
                        let _ = zigbee_host.handle_spinel_rx(sp_bytes, now);
                    }
                }
            }
        }

        let mut next_t = drain_until;
        if let Some(Reverse(ev)) = scheduled_device_tx.peek() {
            next_t = next_t.min(ev.tx_start_us);
        }
        if let Some(t) = medium.borrow().next_undelivered_end_us() {
            next_t = next_t.min(t);
        }
        if let Some(t) = rcp.hal().next_event_us() {
            next_t = next_t.min(t);
        }
        if next_t > now {
            medium.borrow_mut().advance_to(next_t);
        } else {
            medium.borrow_mut().advance_to(now + 1_000);
        }
        let cur_now = medium.borrow().now_us();

        while let Some(Reverse(ev)) = scheduled_device_tx.peek() {
            if ev.tx_start_us > cur_now {
                break;
            }
            let ev = scheduled_device_tx.pop().unwrap().0;
            let _ =
                medium
                    .borrow_mut()
                    .transmit_end_us(ev.sender, SHARED_CHANNEL, cur_now, &ev.bytes);
        }
        medium
            .borrow_mut()
            .pop_completed_indices(cur_now, &mut completed_scratch);
        for &f_idx in &completed_scratch {
            let frame = *medium.borrow().frame(f_idx);
            let Ok(parsed) = parse_frame(&frame.bytes) else {
                continue;
            };
            if frame.sender != NodeId::Rcp
                && medium
                    .borrow()
                    .can_node_receive(NodeId::Rcp, SHARED_CHANNEL, &frame)
            {
                let outcome = rcp.on_frame_received(&frame.bytes, frame.tx_end_us);
                for pkt in outcome.iter_packets() {
                    let hn = HdlcEncoder::encode(pkt.as_bytes(), &mut hdlc_out).unwrap();
                    bridge.feed_radio_bytes(&hdlc_out[..hn]);
                }
            }
            if parsed.prefix.dst_pan_id == Some(ZIGBEE_PAN_ID) {
                for bulb in &mut zb_bulbs {
                    if medium
                        .borrow()
                        .can_node_receive(bulb.node_id(), SHARED_CHANNEL, &frame)
                    {
                        let _ = bulb.on_air_rx_parsed(&frame, &parsed);
                    }
                }
            }
            if parsed.prefix.fcf.frame_type == FrameType::Data
                && parsed.prefix.dst_addr == Addr::Extended(end_node_ext)
            {
                let nid = NodeId::ThreadNode(end_node_ext);
                if medium
                    .borrow()
                    .can_node_receive(nid, SHARED_CHANNEL, &frame)
                {
                    if let Ok(pt) =
                        decrypt_parsed_thread_frame(&frame.bytes, &parsed, router_ext, &thread_aes)
                    {
                        if pt.len() >= 11 && &pt[0..4] == b"6LP:" {
                            let pkt_id = u16::from_le_bytes([pt[4], pt[5]]);
                            let f_idx = pt[6];
                            let total_frags = pt[7];
                            let total_len = u16::from_le_bytes([pt[9], pt[10]]) as usize;
                            let entry = sixlowpan_rx.entry(pkt_id).or_insert(SixLowpanReassembly {
                                total_frags,
                                received_mask: 0,
                                total_bytes: total_len,
                                received_bytes: 0,
                                completed: false,
                                aborted: false,
                            });
                            if !entry.completed && !entry.aborted {
                                let bit = 1u16 << (f_idx as u32);
                                if (entry.received_mask & bit) == 0 {
                                    entry.received_mask |= bit;
                                    let base_chunk = total_len / (total_frags as usize);
                                    let rem = total_len % (total_frags as usize);
                                    let chunk_len =
                                        base_chunk + usize::from((f_idx as usize) < rem);
                                    entry.received_bytes += chunk_len;
                                    let full_mask = (1u16 << (entry.total_frags as u32)) - 1;
                                    if entry.received_mask == full_mask
                                        && entry.received_bytes == entry.total_bytes
                                    {
                                        entry.completed = true;
                                        sixlowpan_packets_reassembled += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Any incomplete 6LoWPAN reassembly counts as a fragment abort.
    for entry in sixlowpan_rx.values() {
        if !entry.completed {
            sixlowpan_fragment_aborts += 1;
        }
    }
    if sixlowpan_packets_reassembled < sixlowpan_packets_sent {
        sixlowpan_fragment_aborts =
            sixlowpan_fragment_aborts.max(sixlowpan_packets_sent - sixlowpan_packets_reassembled);
    }

    let zigbee_cmds_completed: u64 = zb_bulbs.iter().map(|b| b.rx_frames).sum();
    let sed_polls_sent: u64 = seds.iter().map(|s| s.polls_sent).sum();
    let sed_acks_verified: u64 = seds.iter().map(|s| s.acks_verified).sum();

    let light_on_ops: u64 = bulb_on_transitions.iter().sum();
    let light_off_ops: u64 = bulb_off_transitions.iter().sum();
    // Final state convergence: all 4 Hallway bulbs must end OFF after `cycles` ON/OFF cycles,
    // and all 4 Zigbee bulbs must converge to the last Zigbee command state.
    let expected_light_ops = u64::from(cycles) * (HALLWAY_BULBS as u64);
    let last_zb_cycle = (cycles.saturating_sub(1) / 2) * 2;
    let expected_zb_on = (last_zb_cycle / 2).is_multiple_of(2);
    let final_state_converged = bulb_on.iter().all(|&on| !on)
        && zb_bulbs.iter().all(|b| b.on == expected_zb_on)
        && light_on_ops == expected_light_ops
        && light_off_ops == expected_light_ops;

    rpc_latencies_us.sort_unstable();
    let p50_latency_us = if rpc_latencies_us.is_empty() {
        0
    } else {
        rpc_latencies_us[rpc_latencies_us.len() / 2]
    };
    let p99_latency_us = if rpc_latencies_us.is_empty() {
        0
    } else {
        let idx = ((rpc_latencies_us.len() * 99) / 100).min(rpc_latencies_us.len() - 1);
        rpc_latencies_us[idx]
    };
    let max_latency_us = rpc_latencies_us.last().copied().unwrap_or(0);

    let m = medium.borrow();
    MatterBurstReport {
        config,
        light_on_ops,
        light_off_ops,
        matter_rpcs_sent,
        matter_rpcs_completed,
        mrp_retransmissions,
        mrp_retries_gt_1,
        radio_tx_timeouts,
        tx_submitted,
        tx_acked_tid,
        unmatched_tid_count,
        spinel_failure_count,
        ot_metadata_parse_errors,
        tx_err_cca,
        tx_err_no_ack,
        rx_total_frames,
        rx_duplicated,
        sixlowpan_packets_sent,
        sixlowpan_packets_reassembled,
        sixlowpan_fragment_aborts,
        mle_broadcasts_sent,
        mle_broadcasts_acked,
        zigbee_cmds_completed,
        sed_polls_sent,
        sed_acks_verified,
        p50_latency_us,
        p99_latency_us,
        max_latency_us,
        max_4bulb_spread_us,
        final_state_converged,
        total_air_frames: m.total_frames(),
        rf_collisions: m.collision_count(),
        thread_enh_acks: rcp.telemetry().enh_acks_sent,
        imm_acks: rcp.telemetry().imm_acks_sent,
        hal_stats: rcp.hal().stats(),
    }
}

/// Scenario 12: Unified >200-light Matter-over-Thread + Dual-Stack + 6LoWPAN + Coexistence
/// stress test running on `AsyncSimRadioHal` (`RailBugConfig::FIXED_V3_6`) with OTBR 1.4
/// Spinel metadata (`stream_raw_ot_metadata = true`) and `rcp_ack_wait = true`.
pub fn scenario_matter_200_light_burst_mrp_coexistence() -> ScenarioMetrics {
    let report = run_matter_200_light_burst_with_config(crate::medium::RailBugConfig::FIXED_V3_6);
    let passed = report.meets_slas();

    ScenarioMetrics {
        name: "12_matter_200_light_mrp_coex",
        passed,
        total_air_frames: report.total_air_frames,
        rf_collisions: report.rf_collisions,
        thread_enh_acks: report.thread_enh_acks,
        imm_acks: report.imm_acks,
        csl_deferrals: 0,
        soft_resets: 0,
        detail: format!(
            "ON={} OFF={} RPCs={}/{} p99={:.1}ms spread={:.1}ms MRP={} CCA={:.2}% Dup={:.2}% 6LP={}/{} MLE={}/{} ZB={}",
            report.light_on_ops,
            report.light_off_ops,
            report.matter_rpcs_completed,
            report.matter_rpcs_sent,
            report.p99_latency_us as f64 / 1_000.0,
            report.max_4bulb_spread_us as f64 / 1_000.0,
            report.mrp_retransmissions,
            report.tx_err_cca_pct(),
            report.rx_duplicated_pct(),
            report.sixlowpan_packets_reassembled,
            report.sixlowpan_packets_sent,
            report.mle_broadcasts_acked,
            report.mle_broadcasts_sent,
            report.zigbee_cmds_completed,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::medium::OnAirFrame;

    #[test]
    fn test_scenario_siri_20_bulb_plus_10_thread_burst() {
        let m = scenario_siri_20_bulb_plus_10_thread_burst();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
    }

    #[test]
    fn test_scenario_zigbee_crash_hot_restart_zero_thread_loss() {
        let m = scenario_zigbee_crash_hot_restart_zero_thread_loss();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
        assert_eq!(m.soft_resets, 1);
    }

    #[test]
    fn test_scenario_sed_poll_storm_and_192us_enh_ack() {
        let m = scenario_sed_poll_storm_and_192us_enh_ack();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
    }

    #[test]
    fn test_scenario_csl_window_protection_and_pcap_export() {
        let path = std::env::temp_dir().join("open_multipan_test_capture.pcap");
        let m = scenario_csl_window_protection_and_pcap_export(&path);
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
        assert!(m.csl_deferrals >= 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_scenario_multihop_router_relay_and_hidden_node() {
        let m = scenario_multihop_router_relay_and_hidden_node();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 1);
        assert_eq!(m.imm_acks, 2);
    }

    #[test]
    fn test_scenario_apartment_door_26_bulb_burst_and_verification_sweep() {
        let m = scenario_apartment_door_26_bulb_burst_and_verification_sweep();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
        assert_eq!(m.thread_enh_acks, 10);
    }

    #[test]
    fn test_scenario_coordinator_reboot_nv_frame_counter_persistence() {
        let m = scenario_coordinator_reboot_nv_frame_counter_persistence();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
        assert_eq!(m.soft_resets, 1);
        assert_eq!(m.thread_enh_acks, 8);
    }

    #[test]
    fn test_scenario_asymmetric_rf_and_cross_protocol_hidden_node() {
        let m = scenario_asymmetric_rf_and_cross_protocol_hidden_node();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 1);
    }

    #[test]
    fn test_scenario_dirigera_closed_door_stubborn_desk_lamp() {
        let m = scenario_dirigera_closed_door_stubborn_desk_lamp();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
        assert_eq!(m.thread_enh_acks, 6);
    }

    #[test]
    fn test_scenario_megascale_200_zigbee_200_thread() {
        let m = scenario_megascale_200_zigbee_200_thread();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
        assert_eq!(m.thread_enh_acks, 200);
    }

    #[test]
    fn test_scenario_adversarial_kitchen_sink() {
        let m = scenario_adversarial_kitchen_sink();
        assert!(m.passed);
        assert_eq!(m.rf_collisions, 0);
        assert!(m.csl_deferrals >= 1);
    }

    #[test]
    fn test_export_oracle_pcap_valid_fcs_and_packet_count() {
        let path = std::env::temp_dir().join("open_multipan_oracle_test.pcap");
        let count = export_oracle_pcap(&path).expect("export oracle pcap");
        assert_eq!(count, 10);
        let raw = std::fs::read(&path).expect("read oracle pcap");
        verify_pcap_bytes(&raw, count);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn differential_hdlc_lite_and_crc16_oracle_core_vs_bridge() {
        use esp32s3_bridge::{
            fcs16_update as bridge_fcs_update, HdlcDecoder as BridgeHdlcDecoder,
            HdlcEncoder as BridgeHdlcEncoder, HDLC_FCS_INIT as BRIDGE_FCS_INIT,
        };
        use ieee802154_core::crc::hdlc_fcs as core_hdlc_fcs;
        use ieee802154_core::spinel::{
            encode_hdlc as core_encode_hdlc, HdlcDecoder as CoreHdlcDecoder,
        };

        // Deterministic xorshift64 PRNG across 1,024 varied payloads (0..256 bytes,
        // including escape-heavy edge cases).
        let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || -> u64 {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            rng_state
        };

        let mut core_wire = [0u8; 600];
        let mut bridge_wire = [0u8; 600];

        let edge_cases: [&[u8]; 4] = [
            &[],
            &[0x7E, 0x7D, 0x11, 0x13, 0xF8],
            &[0x7E; 32],
            &[0x00, 0xFF, 0x7D, 0x7E, 0x11, 0x13, 0xF8, 0x20],
        ];

        for iter in 0..1_024usize {
            let payload: Vec<u8> = if iter < edge_cases.len() {
                edge_cases[iter].to_vec()
            } else {
                let len = (next_u64() as usize) % 257;
                (0..len).map(|_| (next_u64() & 0xFF) as u8).collect()
            };

            // 1. Differential CRC-16 PPP FCS check.
            let core_fcs = core_hdlc_fcs(&payload);
            let mut bridge_running = BRIDGE_FCS_INIT;
            for &b in &payload {
                bridge_running = bridge_fcs_update(bridge_running, b);
            }
            let bridge_fcs = !bridge_running;
            assert_eq!(
                core_fcs,
                bridge_fcs,
                "CRC-16 mismatch on iter {iter} (len={})",
                payload.len()
            );

            // 2. Encode with both crates and assert byte-for-byte wire identity.
            let core_len = core_encode_hdlc(&payload, &mut core_wire).expect("core encode_hdlc");
            let bridge_len =
                BridgeHdlcEncoder::encode(&payload, &mut bridge_wire).expect("bridge encode");
            assert_eq!(
                &core_wire[..core_len],
                &bridge_wire[..bridge_len],
                "HDLC-Lite wire mismatch on iter {iter}"
            );

            // 3. Cross-decode: bridge decodes core's wire, core decodes bridge's wire.
            let mut b_dec: BridgeHdlcDecoder<512> = BridgeHdlcDecoder::new();
            let mut b_out: Option<Vec<u8>> = None;
            for &byte in &core_wire[..core_len] {
                if let Ok(Some(frame)) = b_dec.feed_byte(byte) {
                    b_out = Some(frame.to_vec());
                }
            }
            assert_eq!(
                b_out.as_deref(),
                Some(payload.as_slice()),
                "bridge failed to decode core wire on iter {iter}"
            );

            let mut c_dec: CoreHdlcDecoder<512> = CoreHdlcDecoder::new();
            let mut c_out: Option<Vec<u8>> = None;
            for &byte in &bridge_wire[..bridge_len] {
                if let Some(res) = c_dec.push_byte(byte) {
                    c_out = Some(res.expect("core decode bridge wire").to_vec());
                }
            }
            assert_eq!(
                c_out.as_deref(),
                Some(payload.as_slice()),
                "core failed to decode bridge wire on iter {iter}"
            );

            // 4. Bit-flip corruption between opening and closing flags -> BOTH decoders reject!
            if core_len > 4 {
                let mut corrupted = core_wire[..core_len].to_vec();
                let flip_idx = 1 + ((next_u64() as usize) % (core_len - 2));
                // Avoid turning a byte into 0x7E flag (which splits the frame instead of corrupting it).
                let mask = if (corrupted[flip_idx] ^ 0x01) == 0x7E {
                    0x02
                } else {
                    0x01
                };
                corrupted[flip_idx] ^= mask;

                let mut b_dec_bad: BridgeHdlcDecoder<512> = BridgeHdlcDecoder::new();
                let mut b_accepted = false;
                for &byte in &corrupted {
                    if let Ok(Some(_)) = b_dec_bad.feed_byte(byte) {
                        b_accepted = true;
                    }
                }
                assert!(
                    !b_accepted,
                    "bridge accepted corrupted HDLC frame on iter {iter}"
                );

                let mut c_dec_bad: CoreHdlcDecoder<512> = CoreHdlcDecoder::new();
                let mut c_accepted = false;
                for &byte in &corrupted {
                    if let Some(Ok(_)) = c_dec_bad.push_byte(byte) {
                        c_accepted = true;
                    }
                }
                assert!(
                    !c_accepted,
                    "core accepted corrupted HDLC frame on iter {iter}"
                );
            }
        }
    }

    #[test]
    fn adversarial_rf_collision_corrupts_overlapping_frames() {
        let mut h = SimHarness::new();
        let fc_before = h.rcp.pan_config(Iid::Thread).unwrap().frame_counter;

        // Frame 1: valid encrypted Thread 2015 uplink from node 0 starting at t = 10_000.
        let (seq1, f1) = h.thread_nodes[0].build_uplink_frame(b"thread-collision-victim-payload");
        let s1 = h.thread_nodes[0].node_id();
        // Frame 2: second transmitter starting mid-payload (after Frame 1's BCMATCH header ends,
        // before Frame 1's EOF) so BCMATCH fires & prepares pending_ack, then mid-payload collision
        // forces rcp.on_rx_abort() to discard pending_ack without advancing frame_counter!
        let (seq2, f2) = h.thread_nodes[1].build_uplink_frame(b"thread-collision-interferer");
        let s2 = h.thread_nodes[1].node_id();

        let body1 = &f1[..f1.len() - 2];
        let p1 = parse_header_prefix(body1).unwrap();
        let bcmatch1_us = 10_000
            + crate::medium::PHY_OVERHEAD_US
            + (p1.header_len.min(body1.len()) as u64) * crate::medium::BYTE_AIRTIME_US;

        h.schedule_device_tx(10_000, s1, f1, Some(seq1));
        h.schedule_device_tx(bcmatch1_us + 64, s2, f2, Some(seq2));

        // Also test simultaneous collision at t = 30_000 (both start at exact same timestamp).
        let (_, f3) = h.thread_nodes[2].build_uplink_frame(b"simul-a");
        let s3 = h.thread_nodes[2].node_id();
        let (_, f4) = h.thread_nodes[3].build_uplink_frame(b"simul-b");
        let s4 = h.thread_nodes[3].node_id();
        h.schedule_device_tx(30_000, s3, f3, None);
        h.schedule_device_tx(30_000, s4, f4, None);

        h.step_to(50_000);

        let m = h.medium.borrow();
        assert_eq!(
            m.total_frames(),
            4,
            "no ACKs should be sent for collided frames"
        );
        assert!(m.transmissions().iter().all(|tx| tx.collided));
        assert_eq!(m.collision_count(), 2);
        drop(m);

        assert_eq!(h.rcp.telemetry().rx_frames, 0);
        assert_eq!(h.rcp.telemetry().enh_acks_sent, 0);
        assert_eq!(
            h.rcp.pan_config(Iid::Thread).unwrap().frame_counter,
            fc_before,
            "rcp.on_rx_abort() must discard pending_ack without advancing frame_counter"
        );
    }

    #[test]
    fn adversarial_late_ack_beyond_192us_rejected() {
        use ieee802154_core::aes_ccm::SecurityLevel;
        use ieee802154_core::frame::{
            build_enh_ack, Addr, AuxSecurityHeader, EnhAckParams, EnhAckSecurity, KeyIdentifier,
            MAX_PSDU_LEN,
        };

        // 1. Direct verify_ack_timing rejection at rx_end_us + 250 us (> 192 + 16 us).
        let rx_end_us = 10_000u64;
        let late_tx_start_us = rx_end_us + 250;
        let err = crate::medium::verify_ack_timing(rx_end_us, late_tx_start_us)
            .expect_err("ACK at +250 us must be rejected");
        assert_eq!(err.delta_us, 58);

        // 2. SimThreadNode rejects a cryptographically valid Enh-Ack arriving at rx_end_us + 250 us.
        let mut node = SimThreadNode::new(
            0x2001,
            0x1122_3344_5566_0001,
            THREAD_PAN_ID,
            THREAD_COORD_EXT,
            THREAD_KEY,
            THREAD_KEY_INDEX,
        );
        let (seq, _uplink) = node.build_uplink_frame(b"ping");
        node.expect_enh_ack(seq, rx_end_us);

        let params = EnhAckParams {
            seq_num: seq,
            frame_pending: false,
            dst_pan_id: Some(THREAD_PAN_ID),
            dst_addr: Addr::Extended(node.ext_addr),
            csl_ie: None,
            security: Some(EnhAckSecurity {
                key: THREAD_KEY,
                source_ext_addr: THREAD_COORD_EXT,
                aux_security: AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(THREAD_KEY_INDEX),
                    frame_counter: Some(500),
                    asn_in_nonce: false,
                },
            }),
            payload: &[],
        };
        let mut ack_buf = [0u8; MAX_PSDU_LEN];
        let ack_len = build_enh_ack(&params, &mut ack_buf).unwrap();

        let late_frame = OnAirFrame {
            id: 1,
            tx_start_us: late_tx_start_us,
            tx_end_us: late_tx_start_us + crate::medium::frame_airtime_us(ack_len),
            sender: NodeId::Rcp,
            channel: SHARED_CHANNEL,
            bytes: crate::medium::PsduBuf::from_slice(&ack_buf[..ack_len]),
            collided: false,
            delivered: false,
            bcmatch_us: None,
            bcmatch_prefix_len: 0,
            bcmatch_delivered: false,
        };
        let _ = node.on_air_rx(&late_frame);
        assert_eq!(node.enh_acks_verified, 0);
        assert_eq!(node.ack_timing_errors, 1);
    }

    #[test]
    fn adversarial_tampered_and_replayed_frames_rejected() {
        use ieee802154_core::crc::ieee802154_fcs;
        use ieee802154_core::frame::{
            build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameVersion, MAX_PSDU_LEN,
        };
        use zigbee_host::aps_zcl::{build_aps_ack, build_zcl_on_off, ApsHeader};
        use zigbee_host::{
            encrypt_nwk_frame, HostError, HostEvent, NwkAuxSecHeader, NwkError, NwkFrameControl,
            NwkHeader, OnOffCmd, CLUSTER_ON_OFF,
        };

        fn tamper_payload_and_recompute_fcs(orig: &[u8]) -> Vec<u8> {
            let mut tampered = orig.to_vec();
            let mid = tampered.len() - 4;
            tampered[mid] ^= 0x01;
            let body_len = tampered.len() - 2;
            let fcs = ieee802154_fcs(&tampered[..body_len]).to_le_bytes();
            tampered[body_len..].copy_from_slice(&fcs);
            tampered
        }

        // 1. SimZigbeeBulb: rejects bit-flipped frame and replayed NWK frame counter.
        let mut bulb = SimZigbeeBulb::new(0x1001, ZIGBEE_PAN_ID, ZIGBEE_GROUP_ID, ZIGBEE_NWK_KEY);
        let zcl = build_zcl_on_off(1, OnOffCmd::Off);
        let aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, true);
        let mut aps_payload = aps.encode();
        aps_payload.extend_from_slice(&zcl);
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1001,
            src_addr: 0x0000,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let nwk_aux = NwkAuxSecHeader::network_key(42, ZIGBEE_COORD_EXT, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &nwk_aux, &aps_payload, &ZIGBEE_NWK_KEY).unwrap();
        let mac_fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(1),
            dst_pan_id: Some(ZIGBEE_PAN_ID),
            dst_addr: Addr::Short(0x1001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0000),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&mac_fb, &mut psdu).unwrap();
        let valid_zb_bytes = psdu[..n].to_vec();
        let tampered_zb_bytes = tamper_payload_and_recompute_fcs(&valid_zb_bytes);

        let mk_air = |bytes: Vec<u8>| OnAirFrame {
            id: 1,
            tx_start_us: 1_000,
            tx_end_us: 2_000,
            sender: NodeId::Rcp,
            channel: SHARED_CHANNEL,
            bytes: crate::medium::PsduBuf::from_slice(&bytes),
            collided: false,
            delivered: false,
            bcmatch_us: None,
            bcmatch_prefix_len: 0,
            bcmatch_delivered: false,
        };

        let _ = bulb.on_air_rx(&mk_air(tampered_zb_bytes));
        assert!(bulb.on, "tampered Zigbee frame must not toggle bulb");
        assert_eq!(bulb.rx_frames, 0);
        assert_eq!(bulb.crypto_errors, 1);

        let _ = bulb.on_air_rx(&mk_air(valid_zb_bytes.clone()));
        assert!(!bulb.on, "valid Zigbee frame must turn bulb OFF");
        assert_eq!(bulb.rx_frames, 1);

        let _ = bulb.on_air_rx(&mk_air(valid_zb_bytes));
        assert_eq!(bulb.rx_frames, 1, "replayed Zigbee frame must be dropped");
        assert_eq!(bulb.replay_drops, 1);

        // 2. SimThreadNode: rejects bit-flipped frame and replayed MAC frame counter.
        let mut node = SimThreadNode::new(
            0x2001,
            0x1122_3344_5566_0001,
            THREAD_PAN_ID,
            THREAD_COORD_EXT,
            THREAD_KEY,
            THREAD_KEY_INDEX,
        );
        let valid_thread_bytes = crate::devices::build_encrypted_thread_frame(
            7,
            node.ext_addr,
            THREAD_COORD_EXT,
            &THREAD_KEY,
            THREAD_KEY_INDEX,
            77,
            false,
            b"MATTER:OFF",
        );
        let tampered_thread_bytes = tamper_payload_and_recompute_fcs(&valid_thread_bytes);

        let _ = node.on_air_rx(&mk_air(tampered_thread_bytes));
        assert!(node.on, "tampered Thread frame must not toggle node");
        assert_eq!(node.rx_commands, 0);
        assert_eq!(node.crypto_errors, 1);

        let _ = node.on_air_rx(&mk_air(valid_thread_bytes.clone()));
        assert!(!node.on, "valid Thread frame must turn node OFF");
        assert_eq!(node.rx_commands, 1);

        let _ = node.on_air_rx(&mk_air(valid_thread_bytes));
        assert_eq!(node.rx_commands, 1, "replayed Thread frame must be dropped");
        assert_eq!(node.replay_drops, 1);

        // 3. ZigbeeHost: rejects bit-flipped and replayed incoming NWK frames.
        let mut zb_host = ZigbeeHost::new(ZigbeeHostConfig::new(
            ZIGBEE_PAN_ID,
            ZIGBEE_COORD_EXT,
            ZIGBEE_NWK_KEY,
            SHARED_CHANNEL,
        ));
        let aps_ack = build_aps_ack(&aps);
        let bulb_ext = 0x000B_57FF_FE00_1001u64;
        let rx_nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x0000,
            src_addr: 0x1001,
            radius: 10,
            seq_num: 3,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let rx_nwk_aux = NwkAuxSecHeader::network_key(99, bulb_ext, 0);
        let rx_enc_nwk =
            encrypt_nwk_frame(&rx_nwk_hdr, &rx_nwk_aux, &aps_ack, &ZIGBEE_NWK_KEY).unwrap();
        let rx_mac_fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(9),
            dst_pan_id: Some(ZIGBEE_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0x1001),
            aux_security: None,
            header_ies: &[],
            payload: &rx_enc_nwk,
        };
        let mut rx_psdu = [0u8; MAX_PSDU_LEN];
        let rx_n = build_frame(&rx_mac_fb, &mut rx_psdu).unwrap();
        let valid_rx_mac = rx_psdu[..rx_n].to_vec();
        let tampered_rx_mac = tamper_payload_and_recompute_fcs(&valid_rx_mac);

        let wrap_spinel = |mac: &[u8]| -> Vec<u8> {
            let mut buf = [0u8; 256];
            let len = encode_spinel_frame(
                &SpinelFrame {
                    header: SpinelHeader::new(Iid::Zigbee, 0),
                    cmd: SpinelCmd::PropValueIs,
                    prop: Some(SpinelProp::StreamRaw),
                    payload: mac,
                },
                &mut buf,
            )
            .unwrap();
            buf[..len].to_vec()
        };

        let tampered_sp = wrap_spinel(&tampered_rx_mac);
        assert!(matches!(
            zb_host.handle_spinel_rx(&tampered_sp, 5_000),
            Err(HostError::Nwk(NwkError::Crypto(_)))
        ));

        let valid_sp = wrap_spinel(&valid_rx_mac);
        assert!(matches!(
            zb_host.handle_spinel_rx(&valid_sp, 6_000),
            Ok(HostEvent::ApsAck {
                src_addr: 0x1001,
                ..
            })
        ));

        assert_eq!(
            zb_host.handle_spinel_rx(&valid_sp, 7_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );

        // 4. SimZigbeeBulb: rejects unsecured NWK injection (security = false).
        let mut bulb_unsec =
            SimZigbeeBulb::new(0x1002, ZIGBEE_PAN_ID, ZIGBEE_GROUP_ID, ZIGBEE_NWK_KEY);
        let mut unsec_fcf = NwkFrameControl::data_secured();
        unsec_fcf.security = false;
        let unsec_nwk_hdr = NwkHeader {
            frame_ctrl: unsec_fcf,
            dst_addr: 0x1002,
            src_addr: 0x0000,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let mut unsec_nwk = unsec_nwk_hdr.encode();
        unsec_nwk.extend_from_slice(&aps_payload);
        let unsec_mac_fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(2),
            dst_pan_id: Some(ZIGBEE_PAN_ID),
            dst_addr: Addr::Short(0x1002),
            src_pan_id: None,
            src_addr: Addr::Short(0x0000),
            aux_security: None,
            header_ies: &[],
            payload: &unsec_nwk,
        };
        let mut unsec_psdu = [0u8; MAX_PSDU_LEN];
        let unsec_n = build_frame(&unsec_mac_fb, &mut unsec_psdu).unwrap();
        let _ = bulb_unsec.on_air_rx(&mk_air(unsec_psdu[..unsec_n].to_vec()));
        assert!(
            bulb_unsec.on,
            "unsecured Zigbee NWK injection must not toggle bulb"
        );
        assert_eq!(bulb_unsec.rx_frames, 0);
        assert_eq!(bulb_unsec.crypto_errors, 1);

        // 5. SecurityLevel::None Thread forgery must be rejected by decrypt_thread_frame & SimThreadNode.
        use ieee802154_core::aes_ccm::SecurityLevel;
        use ieee802154_core::frame::{
            build_enh_ack, AuxSecurityHeader, EnhAckParams, EnhAckSecurity, KeyIdentifier,
        };
        let mut node_sec0 = SimThreadNode::new(
            0x2002,
            0x1122_3344_5566_0002,
            THREAD_PAN_ID,
            THREAD_COORD_EXT,
            THREAD_KEY,
            THREAD_KEY_INDEX,
        );
        let forged_sec0_fb = FrameBuilder {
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
            seq_num: Some(15),
            dst_pan_id: None,
            dst_addr: Addr::Extended(node_sec0.ext_addr),
            src_pan_id: None,
            src_addr: Addr::Extended(THREAD_COORD_EXT),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::None,
                key_id: KeyIdentifier::KeyIndex(THREAD_KEY_INDEX),
                frame_counter: Some(999),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"MATTER:OFF",
        };
        let mut forged_sec0_buf = [0u8; MAX_PSDU_LEN];
        let forged_sec0_len = build_frame(&forged_sec0_fb, &mut forged_sec0_buf).unwrap();
        assert!(
            crate::devices::decrypt_thread_frame(
                &forged_sec0_buf[..forged_sec0_len],
                THREAD_COORD_EXT,
                &THREAD_KEY,
            )
            .is_err(),
            "decrypt_thread_frame must reject SecurityLevel::None"
        );
        let _ = node_sec0.on_air_rx(&mk_air(forged_sec0_buf[..forged_sec0_len].to_vec()));
        assert!(
            node_sec0.on,
            "SecurityLevel::None Thread forgery must not toggle node"
        );
        assert_eq!(node_sec0.rx_commands, 0);
        assert_eq!(node_sec0.crypto_errors, 1);

        // 6. SimSleepyDevice: rejects tampered and replayed 2015 Enh-Acks.
        let mut sed = SimSleepyDevice::new(
            0x3004,
            0xAA00_BB00_CC00_0004,
            THREAD_PAN_ID,
            THREAD_COORD_SHORT,
            THREAD_COORD_EXT,
            true,
            Some(THREAD_KEY),
            THREAD_KEY_INDEX,
            true,
        );
        let enh_params = EnhAckParams {
            seq_num: 1,
            frame_pending: true,
            dst_pan_id: Some(THREAD_PAN_ID),
            dst_addr: Addr::Extended(sed.ext_addr),
            csl_ie: None,
            security: Some(EnhAckSecurity {
                key: THREAD_KEY,
                source_ext_addr: THREAD_COORD_EXT,
                aux_security: AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(THREAD_KEY_INDEX),
                    frame_counter: Some(500),
                    asn_in_nonce: false,
                },
            }),
            payload: &[],
        };
        let mut enh_buf = [0u8; MAX_PSDU_LEN];
        let enh_len = build_enh_ack(&enh_params, &mut enh_buf).unwrap();
        let valid_enh = enh_buf[..enh_len].to_vec();
        let tampered_enh = tamper_payload_and_recompute_fcs(&valid_enh);

        let mk_sed_ack = |bytes: Vec<u8>, tx_start_us: u64| OnAirFrame {
            id: 2,
            tx_start_us,
            tx_end_us: tx_start_us + crate::medium::frame_airtime_us(bytes.len()),
            sender: NodeId::Rcp,
            channel: SHARED_CHANNEL,
            bytes: crate::medium::PsduBuf::from_slice(&bytes),
            collided: false,
            delivered: false,
            bcmatch_us: None,
            bcmatch_prefix_len: 0,
            bcmatch_delivered: false,
        };

        // Tampered Enh-Ack -> crypto_errors == 1, acks_verified == 0.
        sed.expect_ack(1, 10_000);
        sed.on_air_rx(&mk_sed_ack(tampered_enh, 10_192));
        assert_eq!(sed.crypto_errors, 1);
        assert_eq!(sed.acks_verified, 0);

        // Valid Enh-Ack with FC=500 -> acks_verified == 1.
        sed.expect_ack(1, 20_000);
        sed.on_air_rx(&mk_sed_ack(valid_enh.clone(), 20_192));
        assert_eq!(sed.acks_verified, 1);
        assert_eq!(sed.replay_drops, 0);

        // Replayed Enh-Ack with same FC=500 -> replay_drops == 1, acks_verified stays 1.
        sed.expect_ack(1, 30_000);
        sed.on_air_rx(&mk_sed_ack(valid_enh, 30_192));
        assert_eq!(sed.acks_verified, 1, "replayed SED Enh-Ack must be dropped");
        assert_eq!(sed.replay_drops, 1);
    }

    #[test]
    fn adversarial_off_channel_frame_ignored() {
        let mut h = SimHarness::new();
        assert_eq!(h.rcp.channel(), SHARED_CHANNEL);

        // Transmit a valid encrypted Thread 2015 uplink frame on channel 20 (RCP is tuned to 15).
        let (_, frame) = h.thread_nodes[0].build_uplink_frame(b"off-channel-frame");
        let sender = h.thread_nodes[0].node_id();
        h.medium.borrow_mut().transmit(sender, 20, 10_000, &frame);

        h.step_to(25_000);

        assert_eq!(
            h.rcp.telemetry().rx_frames,
            0,
            "off-channel frame must be ignored by RCP"
        );
        assert_eq!(h.rcp.telemetry().enh_acks_sent, 0);
        assert_eq!(h.thread_host.rx_stream_raw_count, 0);
    }

    #[test]
    fn thread_csl_enqueue_wakes_rcp_poll_after_zigbee_deferred_local() {
        let mut h = SimHarness::new();
        h.step_to(48_000);

        // Reserve Thread CSL window [50_000, 60_000) via Spinel IID 0.
        let csl_win_sp = h.thread_host.reserve_csl_window_spinel(50_000, 60_000);
        h.send_host_spinel(HostPort::Thread, &csl_win_sp);
        h.pump_bridge_to_rcp();
        h.pump_bridge_to_hosts();

        // Enqueue a Zigbee unicast at t = 48_000 whose airtime overlaps [50_000, 60_000).
        h.zigbee_host.command_unicast_zcl(
            0x1001,
            1,
            zigbee_host::CLUSTER_ON_OFF,
            zigbee_host::aps_zcl::build_zcl_on_off(1, zigbee_host::OnOffCmd::Off),
        );
        let zb_tx = h.zigbee_host.tick(48_000);
        assert_eq!(zb_tx.len(), 1);
        h.send_host_spinel(HostPort::Zigbee, &zb_tx[0]);

        // Step to 49_000: step_to() polls RCP, hits DeferredLocal { retry_after_us: 60_000 },
        // and parks rcp_poll_ready_us at 60_000 (not in CCA backoff).
        h.step_to(49_000);
        assert!(h.rcp.telemetry().csl_deferrals >= 1);
        assert_eq!(h.rcp_poll_ready_us, 60_000);
        assert!(!h.rcp_poll_in_backoff);

        // At t = 49_000, enqueue a Thread CSL frame scheduled inside [50_000, 60_000) at 52_000.
        let target_ext = h.thread_nodes[0].ext_addr;
        h.send_thread_scheduled_light_command(target_ext, false, 52_000, true);
        h.pump_bridge_to_rcp();

        // Enqueuing Thread CSL frame must wake rcp_poll_ready_us immediately.
        assert_eq!(
            h.rcp_poll_ready_us, 0,
            "enqueuing Thread CSL frame after DeferredLocal must wake rcp_poll_ready_us"
        );

        // Step only up to 59_999: Thread CSL frame MUST transmit inside [50_000, 60_000)!
        h.step_to(59_999);
        assert!(
            !h.thread_nodes[0].on,
            "Thread CSL frame must transmit and turn off node 0 inside [50_000, 60_000)"
        );
        let rcp_csl_tx = h
            .medium
            .borrow()
            .transmissions()
            .iter()
            .find(|f| f.sender == NodeId::Rcp && f.tx_start_us >= 50_000 && f.tx_start_us < 60_000)
            .cloned()
            .expect("RCP must transmit Thread CSL frame inside [50_000, 60_000)");
        assert_eq!(rcp_csl_tx.tx_start_us, 52_000);
        assert!(
            h.bulbs[0].on,
            "deferred Zigbee frame must still wait until after CSL window ends at 60_000"
        );

        // Stepping past 60_000 lets the deferred Zigbee frame complete cleanly with 0 collisions.
        h.step_to(90_000);
        assert!(
            !h.bulbs[0].on,
            "deferred Zigbee frame must complete after 60_000"
        );
        assert_eq!(h.medium.borrow().collision_count(), 0);
    }

    #[test]
    fn thread_host_and_rcp_frame_counters_are_disjoint_with_zero_nonce_reuse() {
        use std::collections::HashSet;

        let mut h = SimHarness::new();
        let rcp_fc_init = h.rcp.pan_config(Iid::Thread).unwrap().frame_counter;
        let host_fc_init = h.thread_host.frame_counter();
        assert_eq!(rcp_fc_init, THREAD_RCP_INITIAL_FC);
        assert_eq!(
            host_fc_init, THREAD_RCP_INITIAL_FC,
            "SimThreadHost and RCP must start unified at THREAD_RCP_INITIAL_FC"
        );

        // 1. Trigger Thread uplinks from nodes 0..5 so RCP generates Enh-Acks at FC 0x100..0x104.
        let mut t = 10_000u64;
        for i in 0..5 {
            let (seq, frame) = h.thread_nodes[i].build_uplink_frame(b"uplink-ping");
            let nid = h.thread_nodes[i].node_id();
            h.schedule_device_tx(t, nid, frame, Some(seq));
            t += 5_000;
        }
        h.step_to(t + 10_000);
        t += 10_000;
        for node in &h.thread_nodes[..5] {
            assert_eq!(node.enh_acks_verified, 1);
            assert_eq!(node.replay_drops, 0);
            assert_eq!(node.crypto_errors, 0);
        }

        // 2. Interleave downlink -> uplink (Enh-Ack) -> downlink -> uplink (Enh-Ack) on nodes 0..5.
        //    Under IEEE 802.15.4-2015 §9.2.4, each node enforces a single monotonic incoming FC
        //    from the coordinator; a split host/RCP counter range would drop every Enh-Ack after
        //    the first downlink as a replay.
        let mut total_host_cmds = 0u64;
        for round in 0..2u64 {
            for i in 0..5 {
                let ext = h.thread_nodes[i].ext_addr;
                let cmds_before = h.thread_nodes[i].rx_commands;
                h.send_thread_light_command(ext, round % 2 == 1);
                h.pump_bridge_to_rcp();
                total_host_cmds += 1;
                t += 5_000;
                h.step_to(t);
                assert_eq!(
                    h.thread_nodes[i].rx_commands,
                    cmds_before + 1,
                    "node {i} round {round} downlink must be accepted"
                );
                assert_eq!(h.thread_nodes[i].replay_drops, 0);
                assert_eq!(h.thread_nodes[i].crypto_errors, 0);

                let acks_before = h.thread_nodes[i].enh_acks_verified;
                let (seq, frame) = h.thread_nodes[i].build_uplink_frame(b"interleaved-uplink");
                let nid = h.thread_nodes[i].node_id();
                h.schedule_device_tx(t, nid, frame, Some(seq));
                t += 5_000;
                h.step_to(t);
                assert_eq!(
                    h.thread_nodes[i].enh_acks_verified,
                    acks_before + 1,
                    "node {i} round {round} Enh-Ack after downlink must pass anti-replay"
                );
                assert_eq!(h.thread_nodes[i].replay_drops, 0);
                assert_eq!(h.thread_nodes[i].crypto_errors, 0);
            }
        }

        // 3. Send 300 SimThreadHost TX commands (exceeding the old 0x100 gap) across nodes 0..10.
        let burst_cmds = 300usize;
        for step in 0..burst_cmds {
            let ext = h.thread_nodes[step % h.thread_nodes.len()].ext_addr;
            h.send_thread_light_command(ext, step % 2 == 1);
            h.pump_bridge_to_rcp();
            total_host_cmds += 1;
            t += 5_000;
            h.step_to(t);
        }
        h.step_to(t + 20_000);
        t += 20_000;

        // 4. Follow the 300-command downlink burst with uplinks from all 10 nodes to verify
        //    RCP Enh-Acks continue monotonically above the host TX burst.
        for i in 0..h.thread_nodes.len() {
            let acks_before = h.thread_nodes[i].enh_acks_verified;
            let (seq, frame) = h.thread_nodes[i].build_uplink_frame(b"post-burst-uplink");
            let nid = h.thread_nodes[i].node_id();
            h.schedule_device_tx(t, nid, frame, Some(seq));
            t += 5_000;
            h.step_to(t);
            assert_eq!(
                h.thread_nodes[i].enh_acks_verified,
                acks_before + 1,
                "node {i} post-burst Enh-Ack must pass anti-replay"
            );
        }

        assert_eq!(h.thread_host.rx_enh_ack_count, total_host_cmds);
        assert_eq!(h.thread_host.crypto_errors, 0);
        assert_eq!(h.thread_host.replay_drops, 0);
        for (i, node) in h.thread_nodes.iter().enumerate() {
            let expected_enh_acks = if i < 5 { 4 } else { 1 };
            assert_eq!(
                node.enh_acks_verified, expected_enh_acks,
                "node 0x{:04X} enh_acks_verified",
                node.short_addr
            );
            assert_eq!(
                node.crypto_errors, 0,
                "node 0x{:04X} crypto_errors",
                node.short_addr
            );
            assert_eq!(
                node.replay_drops, 0,
                "node 0x{:04X} replay_drops",
                node.short_addr
            );
        }

        // 5. Verify every secured IEEE 802.15.4-2015 frame transmitted by RCP (both host Data
        //    and RCP Enh-Ack) used a strictly unique, strictly increasing CCM* frame counter.
        let mut seen_coord_fcs = HashSet::new();
        let mut prev_fc: Option<u32> = None;
        for frame in h.medium.borrow().transmissions() {
            if frame.sender != NodeId::Rcp {
                continue;
            }
            if let Ok(parsed) = parse_frame(&frame.bytes) {
                if parsed.prefix.fcf.frame_version == FrameVersion::Ieee2015
                    && parsed.prefix.fcf.security_enabled
                {
                    if let Some(fc) = parsed.aux_security.and_then(|a| a.frame_counter) {
                        assert!(
                            seen_coord_fcs.insert(fc),
                            "duplicate Thread coordinator CCM* frame_counter 0x{fc:08X} detected on air!"
                        );
                        if let Some(prev) = prev_fc {
                            assert!(
                                fc > prev,
                                "non-monotonic Thread coordinator FC: 0x{fc:08X} after 0x{prev:08X}"
                            );
                        }
                        prev_fc = Some(fc);
                    }
                }
            }
        }
        let expected_min_frames = (total_host_cmds as usize) + 5 + 10 + 10;
        assert!(
            seen_coord_fcs.len() >= expected_min_frames,
            "expected at least {expected_min_frames} unique coordinator FCs, saw {}",
            seen_coord_fcs.len()
        );
    }

    #[test]
    fn test_matter_4bulb_15ms_peer_busy_without_retry_backoff_stalls_mrp() {
        let report = run_matter_4bulb_peer_busy_burst(15_000, false);
        assert!(
            report.tx_err_no_ack >= 1,
            "without NO_ACK retry backoff, 15 ms peer-busy must exhaust MAC retries (tx_err_no_ack={})",
            report.tx_err_no_ack
        );
        assert!(
            report.mrp_retransmissions >= 1,
            "without NO_ACK retry backoff, 15 ms peer-busy must trigger Matter MRP retransmission (mrp_retransmissions={})",
            report.mrp_retransmissions
        );
        assert!(
            report.max_4bulb_spread_us >= 2_000_000,
            "without NO_ACK retry backoff, 15 ms peer-busy must hit >=2000 ms Matter MRP stall (max_4bulb_spread_us={})",
            report.max_4bulb_spread_us
        );
    }

    #[test]
    fn test_matter_4bulb_15ms_peer_busy_with_retry_backoff_zero_mrp_stall() {
        let report = run_matter_4bulb_peer_busy_burst(15_000, true);
        assert_eq!(
            report.tx_err_no_ack, 0,
            "with NO_ACK retry backoff, 15 ms peer-busy must recover within 3 MAC retries"
        );
        assert_eq!(
            report.mrp_retransmissions, 0,
            "with NO_ACK retry backoff, 15 ms peer-busy must incur 0 Matter MRP retransmissions"
        );
        assert!(
            report.max_4bulb_spread_us < 45_000,
            "with NO_ACK retry backoff, 4-bulb spread must stay <45 ms (max_4bulb_spread_us={})",
            report.max_4bulb_spread_us
        );
        assert_eq!(report.radio_tx_timeouts, 0);
        assert_eq!(report.unmatched_tid_count, 0);
        assert_eq!(report.spinel_failure_count, 0);
        assert!(
            report.final_state_converged,
            "all 4 hallway bulbs and Zigbee bulbs must converge cleanly"
        );
    }
}
