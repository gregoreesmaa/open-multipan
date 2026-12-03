//! `ZigbeeHost` Coordinator State Machine:
//! - Emits Spinel `IID 1` (`Iid::Zigbee`) configuration frames (`PhyChan`, `Mac154PanId`,
//!   `Mac154Saddr`, `Mac154Laddr`, `MaxChildren`) and `StreamRaw` MAC frames wrapped in full
//!   IEEE 802.15.4 + encrypted Zigbee PRO NWK + APS + ZCL.
//! - Ingests incoming Spinel `IID 1` `StreamRaw` frames, decrypts NWK CCM*, processes APS ACKs,
//!   ZDO `Device_annce`, ZCL `ReportAttributes`, NWK `Route Record`, and IEEE 802.15.4 Beacon
//!   Requests (replying with `end_device_capacity = false` when `max_end_device_children == 0`).

use std::collections::hash_map::Entry;
use std::collections::VecDeque;

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameError, FrameType,
    FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelError, SpinelFrame,
    SpinelHeader, SpinelProp,
};

use crate::aps_zcl::{
    build_aps_ack_into, build_transport_key_aps, parse_zcl_report_attributes, ApsFrameType,
    ApsHeader, ApsZclError, AttributeReport, DeviceAnnce, OnOffCmd, TransportKeyCommand,
    ZclFrameType, ZclHeader, ZclValue, CLUSTER_ON_OFF, PROFILE_HA, PROFILE_ZDO,
    ZCL_CMD_REPORT_ATTRIBUTES, ZDO_DEVICE_ANNCE,
};
use crate::fxhash::FxHashMap;
use crate::nwk::{
    build_link_status_cmd, build_mtorr_cmd, decrypt_nwk_frame_into, encode_zigbee_beacon_payload,
    encrypt_nwk_frame_into, encrypt_nwk_frame_with_relays_into, parse_route_record_cmd, DeviceType,
    LinkStatusEntry, NeighborEntry, NeighborTable, NwkAuxSecHeader, NwkError, NwkFrameControl,
    NwkFrameType, NwkHeader, SourceRouteCache, ZigbeeBeaconPayload, ZigbeeKeyType,
    MAX_END_DEVICE_CHILDREN, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_ROUTE_RECORD,
};
use crate::storm_shaper::{
    BroadcastTx, ScheduledTx, StormShaper, StormShaperConfig, StormShaperStats, UnicastTx,
};

/// IEEE 802.15.4 MAC Command ID for Beacon Request (`0x07`).
pub const MAC_CMD_BEACON_REQUEST: u8 = 0x07;

/// IEEE 802.15.4 MAC Broadcast Short Address (`0xFFFF`).
pub const MAC_BROADCAST_ADDR: u16 = 0xFFFF;

/// Coordinator short address (`0x0000`).
pub const COORDINATOR_SHORT_ADDR: u16 = 0x0000;

/// Errors returned by [`ZigbeeHost`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    WrongIid(Iid),
    Spinel(SpinelError),
    Frame(FrameError),
    Nwk(NwkError),
    ApsZcl(ApsZclError),
}

impl From<SpinelError> for HostError {
    fn from(e: SpinelError) -> Self {
        Self::Spinel(e)
    }
}

impl From<FrameError> for HostError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<NwkError> for HostError {
    fn from(e: NwkError) -> Self {
        Self::Nwk(e)
    }
}

impl From<ApsZclError> for HostError {
    fn from(e: ApsZclError) -> Self {
        Self::ApsZcl(e)
    }
}

/// Configuration for [`ZigbeeHost`].
#[derive(Clone, Debug)]
pub struct ZigbeeHostConfig {
    pub pan_id: u16,
    pub extended_pan_id: u64,
    pub ext_addr: u64,
    pub network_key: [u8; 16],
    pub network_key_seq_num: u8,
    /// Initial outgoing NWK security frame counter (load from NV storage on restart; default `1`).
    pub initial_nwk_frame_counter: u32,
    pub channel: u8,
    /// Maximum direct end-device children (default `0` -> `end_device_capacity = false`).
    pub max_end_device_children: u8,
    pub nwk_update_id: u8,
    /// When `true`, unicasts to devices whose IEEE address is known omit the 8-byte
    /// `source_ieee` from the NWK Aux Security Header (`extended_nonce = false`), saving
    /// 8 bytes (256 us RF airtime) per frame. Default: `false`.
    pub compact_unicast_nonce: bool,
    pub shaper: StormShaperConfig,
}

impl Drop for ZigbeeHostConfig {
    fn drop(&mut self) {
        for byte in &mut self.network_key {
            // SAFETY: `byte` is a valid, aligned mutable reference to a `u8` owned by `self`.
            unsafe {
                core::ptr::write_volatile(byte, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl ZigbeeHostConfig {
    /// Construct a coordinator config with `max_end_device_children = 0` and default storm shaper.
    pub fn new(pan_id: u16, ext_addr: u64, network_key: [u8; 16], channel: u8) -> Self {
        Self {
            pan_id,
            extended_pan_id: ext_addr,
            ext_addr,
            network_key,
            network_key_seq_num: 0,
            initial_nwk_frame_counter: 1,
            channel,
            max_end_device_children: MAX_END_DEVICE_CHILDREN,
            nwk_update_id: 0,
            compact_unicast_nonce: false,
            shaper: StormShaperConfig::default(),
        }
    }
}

/// Events produced by [`ZigbeeHost::handle_spinel_rx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostEvent {
    /// Non-`StreamRaw` Spinel frame ignored or acknowledged.
    SpinelControl {
        cmd: SpinelCmd,
        prop: Option<SpinelProp>,
    },
    /// Replied to an IEEE 802.15.4 Beacon Request with a coordinator Beacon frame.
    BeaconRequestReplied { beacon: ZigbeeBeaconPayload },
    /// Received an APS Acknowledgment matching (or unmatched against) an in-flight unicast.
    ApsAck {
        src_addr: u16,
        aps_counter: u8,
        matched_in_flight: bool,
    },
    /// Received a ZDO `Device_annce` (`0x0013`) and updated the neighbor table.
    DeviceAnnounced(DeviceAnnce),
    /// Received ZCL `ReportAttributes` (`0x0A`) from a device.
    AttributeReports {
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        reports: Vec<AttributeReport>,
    },
    /// Received an NWK command (e.g., `Route Record` `0x05`).
    NwkCommand { src_addr: u16, cmd_id: u8 },
    /// Received any other ZCL/APS data frame.
    ZclFrame {
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        payload: Vec<u8>,
    },
    /// MAC frame type ignored by the Zigbee coordinator (e.g., ACK or Beacon).
    IgnoredMacFrame(FrameType),
}

/// Pure-Rust Zigbee PRO Coordinator Host state machine speaking Multi-IID Spinel (`IID 1`).
pub struct ZigbeeHost {
    config: ZigbeeHostConfig,
    nwk_cipher: Aes128,
    shaper: StormShaper,
    neighbors: NeighborTable,
    source_routes: SourceRouteCache,
    short_to_ieee: FxHashMap<u16, u64>,
    incoming_frame_counters: FxHashMap<u64, u32>,
    current_end_device_children: u8,
    spinel_tid: u8,
    mac_seq: u8,
    nwk_seq: u8,
    nwk_frame_counter: u32,
    route_req_id: u8,
    immediate_tx: VecDeque<Vec<u8>>,
    scheduled_scratch: Vec<ScheduledTx>,
}

impl ZigbeeHost {
    pub fn new(config: ZigbeeHostConfig) -> Self {
        let nwk_cipher = Aes128::new(&config.network_key);
        let shaper = StormShaper::new(config.shaper);
        let initial_fc = config.initial_nwk_frame_counter;
        Self {
            config,
            nwk_cipher,
            shaper,
            neighbors: NeighborTable::new(),
            source_routes: SourceRouteCache::new(),
            short_to_ieee: FxHashMap::default(),
            incoming_frame_counters: FxHashMap::default(),
            current_end_device_children: 0,
            spinel_tid: 1,
            mac_seq: 1,
            nwk_seq: 1,
            nwk_frame_counter: initial_fc,
            route_req_id: 1,
            immediate_tx: VecDeque::new(),
            scheduled_scratch: Vec::new(),
        }
    }

    pub fn config(&self) -> &ZigbeeHostConfig {
        &self.config
    }

    /// Return the next outgoing NWK security frame counter for NV persistence across restarts.
    pub fn nwk_frame_counter(&self) -> u32 {
        self.nwk_frame_counter
    }

    pub fn shaper_stats(&self) -> StormShaperStats {
        self.shaper.stats()
    }

    pub fn neighbors(&self) -> &NeighborTable {
        &self.neighbors
    }

    pub fn source_routes(&self) -> &SourceRouteCache {
        &self.source_routes
    }

    pub fn in_flight_count(&self) -> usize {
        self.shaper.in_flight_count()
    }

    /// Emit Spinel `IID 1` (`Iid::Zigbee`) configuration frames for initializing the RCP:
    /// `PhyChan`, `Mac154PanId`, `Mac154Saddr`, `Mac154Laddr`, and `MaxChildren`.
    pub fn init_spinel_frames(&mut self) -> Vec<Vec<u8>> {
        let pan = self.config.pan_id.to_le_bytes();
        let saddr = COORDINATOR_SHORT_ADDR.to_le_bytes();
        let laddr = self.config.ext_addr.to_le_bytes();
        let chan = [self.config.channel];
        let max_children = [self.config.max_end_device_children];

        vec![
            self.encode_spinel_set(SpinelProp::PhyChan, &chan),
            self.encode_spinel_set(SpinelProp::Mac154PanId, &pan),
            self.encode_spinel_set(SpinelProp::Mac154Saddr, &saddr),
            self.encode_spinel_set(SpinelProp::Mac154Laddr, &laddr),
            self.encode_spinel_set(SpinelProp::MaxChildren, &max_children),
        ]
    }

    /// Register a Zigbee Group and its member short addresses for automatic burst coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        self.shaper.register_group(group_id, members);
    }

    /// Record a light's known On/Off state for redundant command deduplication.
    pub fn update_light_state(&mut self, short_addr: u16, on: bool) {
        self.shaper.update_light_state(short_addr, on);
    }

    /// High-level API: command a light's `OnOff` state through the storm shaper & coalescer.
    pub fn command_light_on_off(&mut self, short_addr: u16, on: bool, now_us: u64) -> bool {
        self.shaper.enqueue_light_on_off(short_addr, on, now_us)
    }

    /// Enqueue an arbitrary ZCL unicast command through the paced unicast queue.
    pub fn command_unicast_zcl(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
        zcl_payload: Vec<u8>,
    ) {
        self.shaper
            .enqueue_unicast(dst_addr, dst_ep, 1, cluster_id, PROFILE_HA, zcl_payload);
    }

    /// Enqueue a Zigbee PRO Many-to-One Route Request (`MTORR`) through the broadcast rate limiter.
    pub fn enqueue_mtorr(&mut self, with_route_record_table: bool) -> bool {
        let req_id = self.route_req_id;
        self.route_req_id = self.route_req_id.wrapping_add(1);
        let payload = build_mtorr_cmd(req_id, with_route_record_table);
        self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            payload,
        })
    }

    /// Enqueue a Zigbee PRO `Link Status` (`0x08`) broadcast built from the current router table.
    pub fn enqueue_link_status(&mut self) -> bool {
        let entries: Vec<LinkStatusEntry> = self
            .neighbors
            .sorted_routers()
            .into_iter()
            .map(|r| LinkStatusEntry {
                neighbor_addr: r.short_addr,
                incoming_cost: r.incoming_cost,
                outgoing_cost: r.outgoing_cost,
            })
            .collect();
        let payload = build_link_status_cmd(&entries, true, true);
        self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            payload,
        })
    }

    /// Build a full Spinel `IID 1` `StreamRaw` frame carrying an APS-encrypted `Transport-Key`
    /// command (encrypted under the Trust Center Link Key, e.g., `ZIGBEE_ALLIANCE_09_KEY`).
    pub fn build_transport_key_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        aps_frame_counter: u32,
        tc_link_key: &[u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let cmd = TransportKeyCommand {
            network_key: self.config.network_key,
            key_seq_num: self.config.network_key_seq_num,
            dst_ieee,
            src_ieee: self.config.ext_addr,
        };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_bytes = build_transport_key_aps(&cmd, aps_cnt, aps_frame_counter, tc_link_key)?;

        // Initial Transport-Key is sent with NWK security disabled (APS layer is encrypted with TC link key).
        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.security = false;
        nwk_fcf.dst_ieee = true;
        nwk_fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: dst_short,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 1,
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: Some(dst_ieee),
            src_ieee: Some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let hdr_len = nwk_hdr.encoded_len();
        let total_nwk = hdr_len + aps_bytes.len();
        if total_nwk > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        nwk_hdr.encode_into(&mut nwk_buf[..hdr_len]);
        nwk_buf[hdr_len..total_nwk].copy_from_slice(&aps_bytes);

        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len =
            self.wrap_mac_data_into(dst_short, true, &nwk_buf[..total_nwk], &mut psdu)?;
        Ok(self.encode_spinel_set(SpinelProp::StreamRaw, &psdu[..psdu_len]))
    }

    /// Advance the host state machine to `now_us` and return all Spinel `IID 1` frames
    /// ready to transmit to the RCP / bridge.
    pub fn tick(&mut self, now_us: u64) -> Vec<Vec<u8>> {
        let mut scheduled = std::mem::take(&mut self.scheduled_scratch);
        scheduled.clear();
        self.shaper.tick_into(now_us, &mut scheduled);
        let mut frames = Vec::with_capacity(self.immediate_tx.len() + scheduled.len());

        while let Some(imm) = self.immediate_tx.pop_front() {
            frames.push(imm);
        }

        for item in scheduled.drain(..) {
            match item {
                ScheduledTx::GroupcastOnOff { group_id, on } => {
                    if let Ok(frame) = self.build_groupcast_on_off_spinel(group_id, on) {
                        frames.push(frame);
                    }
                }
                ScheduledTx::Unicast(tx) => {
                    if let Ok(frame) = self.build_unicast_spinel(&tx) {
                        frames.push(frame);
                    }
                }
                ScheduledTx::Broadcast(bcast) => {
                    if let Ok(frame) = self.build_broadcast_spinel(&bcast) {
                        frames.push(frame);
                    }
                }
            }
        }
        self.scheduled_scratch = scheduled;

        frames
    }

    /// Ingest an incoming Spinel `IID 1` frame from the RCP / bridge.
    pub fn handle_spinel_rx(
        &mut self,
        raw_spinel: &[u8],
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        let sp = decode_spinel_frame(raw_spinel)?;
        if sp.header.iid != Iid::Zigbee {
            return Err(HostError::WrongIid(sp.header.iid));
        }
        if sp.prop != Some(SpinelProp::StreamRaw) {
            return Ok(HostEvent::SpinelControl {
                cmd: sp.cmd,
                prop: sp.prop,
            });
        }

        let mac = parse_frame(sp.payload)?;
        match mac.prefix.fcf.frame_type {
            FrameType::MacCommand => {
                if mac.payload.first() == Some(&MAC_CMD_BEACON_REQUEST) {
                    let beacon = ZigbeeBeaconPayload::for_coordinator(
                        self.config.extended_pan_id,
                        self.config.nwk_update_id,
                        self.config.max_end_device_children,
                        self.current_end_device_children,
                    );
                    let beacon_spinel = self.build_beacon_spinel(&beacon)?;
                    self.immediate_tx.push_back(beacon_spinel);
                    return Ok(HostEvent::BeaconRequestReplied { beacon });
                }
                Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
            }
            FrameType::Data => {
                let fallback_ieee = match mac.prefix.src_addr {
                    Addr::Extended(e) => Some(e),
                    Addr::Short(s) => self.short_to_ieee.get(&s).copied(),
                    Addr::None => None,
                };
                let mut plaintext = [0u8; MAX_PSDU_LEN];
                let (nwk_header, aux_sec, payload_len) = decrypt_nwk_frame_into(
                    mac.payload,
                    &self.nwk_cipher,
                    fallback_ieee,
                    &mut plaintext,
                )?;
                let nwk_payload = &plaintext[..payload_len];
                if !nwk_header.frame_ctrl.security {
                    return Err(HostError::Nwk(NwkError::SecurityNotEnabled));
                }
                let aux = aux_sec.ok_or(HostError::Nwk(NwkError::SecurityNotEnabled))?;
                if aux.key_type != ZigbeeKeyType::NetworkKey {
                    return Err(HostError::Nwk(NwkError::InvalidKeyType(aux.key_type as u8)));
                }
                if aux.key_seq_num != Some(self.config.network_key_seq_num) {
                    return Err(HostError::Nwk(NwkError::InvalidKeySeqNum(
                        aux.key_seq_num.unwrap_or(0),
                    )));
                }
                let auth_src_ieee = aux
                    .source_ieee
                    .or(nwk_header.src_ieee)
                    .or(fallback_ieee)
                    .ok_or(HostError::Nwk(NwkError::MissingSourceIeee))?;
                match self.incoming_frame_counters.entry(auth_src_ieee) {
                    Entry::Occupied(mut e) => {
                        if aux.frame_counter <= *e.get() {
                            return Err(HostError::Nwk(NwkError::ReplayDetected));
                        }
                        *e.get_mut() = aux.frame_counter;
                    }
                    Entry::Vacant(e) => {
                        e.insert(aux.frame_counter);
                    }
                }

                let src_addr = nwk_header.src_addr;
                if let (Addr::Short(mac_src), Some(aux_ieee)) =
                    (mac.prefix.src_addr, aux.source_ieee)
                {
                    if fallback_ieee != Some(aux_ieee) {
                        self.short_to_ieee.insert(mac_src, aux_ieee);
                    }
                }
                if let Some(nwk_ieee) = nwk_header.src_ieee {
                    self.short_to_ieee.insert(src_addr, nwk_ieee);
                }

                if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command {
                    let cmd_id = *nwk_payload.first().ok_or(NwkError::TooShort)?;
                    if cmd_id == NWK_CMD_ROUTE_RECORD {
                        let relays = parse_route_record_cmd(nwk_payload)?;
                        self.source_routes.insert(src_addr, relays, now_us);
                    }
                    return Ok(HostEvent::NwkCommand { src_addr, cmd_id });
                }

                let (aps, aps_len) = ApsHeader::parse(nwk_payload)?;
                let aps_payload = &nwk_payload[aps_len..];

                if aps.frame_type == ApsFrameType::Ack {
                    let matched = self.shaper.on_aps_ack(src_addr, aps.aps_counter);
                    return Ok(HostEvent::ApsAck {
                        src_addr,
                        aps_counter: aps.aps_counter,
                        matched_in_flight: matched,
                    });
                }

                if aps.ack_request {
                    let mut ack_buf = [0u8; 8];
                    let ack_len = build_aps_ack_into(&aps, &mut ack_buf);
                    if let Ok(ack_spinel) =
                        self.build_encrypted_nwk_data_spinel(src_addr, true, &ack_buf[..ack_len])
                    {
                        self.immediate_tx.push_back(ack_spinel);
                    }
                }

                if aps.profile_id == Some(PROFILE_ZDO) && aps.cluster_id == Some(ZDO_DEVICE_ANNCE) {
                    let annce = DeviceAnnce::parse(aps_payload)?;
                    self.short_to_ieee.insert(annce.nwk_addr, annce.ieee_addr);
                    let dev_type = if annce.is_ffd() {
                        DeviceType::Router
                    } else {
                        DeviceType::EndDevice
                    };
                    self.neighbors.upsert(NeighborEntry {
                        short_addr: annce.nwk_addr,
                        ext_addr: Some(annce.ieee_addr),
                        device_type: dev_type,
                        incoming_cost: 1,
                        outgoing_cost: 1,
                        age: 0,
                        lqi: 255,
                        last_seen_us: now_us,
                    });
                    return Ok(HostEvent::DeviceAnnounced(annce));
                }

                let src_ep = aps.src_endpoint.unwrap_or(0);
                let cluster_id = aps.cluster_id.unwrap_or(0);

                if aps.profile_id == Some(PROFILE_HA) {
                    if let Ok((zcl_hdr, _)) = ZclHeader::parse(aps_payload) {
                        if zcl_hdr.frame_type == ZclFrameType::Global
                            && zcl_hdr.cmd_id == ZCL_CMD_REPORT_ATTRIBUTES
                        {
                            let (_, reports) = parse_zcl_report_attributes(aps_payload)?;
                            if cluster_id == CLUSTER_ON_OFF {
                                for r in &reports {
                                    if r.attr_id == 0x0000 {
                                        if let ZclValue::Bool(on) = r.value {
                                            self.shaper.update_light_state(src_addr, on);
                                        }
                                    }
                                }
                            }
                            return Ok(HostEvent::AttributeReports {
                                src_addr,
                                src_ep,
                                cluster_id,
                                reports,
                            });
                        }
                    }
                }

                Ok(HostEvent::ZclFrame {
                    src_addr,
                    src_ep,
                    cluster_id,
                    payload: aps_payload.to_vec(),
                })
            }
            other => Ok(HostEvent::IgnoredMacFrame(other)),
        }
    }

    fn build_groupcast_on_off_spinel(
        &mut self,
        group_id: u16,
        on: bool,
    ) -> Result<Vec<u8>, HostError> {
        let tsn = self.shaper.alloc_zcl_tsn();
        let cmd = if on { OnOffCmd::On } else { OnOffCmd::Off };
        let aps_cnt = self.shaper.alloc_aps_counter();

        let mut aps_buf = [0u8; MAX_PSDU_LEN];
        let aps_hdr = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_ON_OFF, aps_cnt);
        let aps_len = aps_hdr.encode_into(&mut aps_buf);
        let mut zcl_buf = [0u8; 5];
        let zcl_len = ZclHeader::cluster_cmd(tsn, cmd as u8).encode_into(&mut zcl_buf);
        aps_buf[aps_len..aps_len + zcl_len].copy_from_slice(&zcl_buf[..zcl_len]);

        // Zigbee PRO APS Groupcast uses NWK broadcast to 0xFFFD (all RxOnWhenIdle devices)
        // and MAC broadcast 0xFFFF (no MAC ACK).
        self.build_encrypted_nwk_data_spinel(
            NWK_BROADCAST_RX_ON_IDLE,
            false,
            &aps_buf[..aps_len + zcl_len],
        )
    }

    fn build_unicast_spinel(&mut self, tx: &UnicastTx) -> Result<Vec<u8>, HostError> {
        let mut aps_hdr =
            ApsHeader::unicast_ha(tx.dst_ep, tx.src_ep, tx.cluster_id, tx.aps_counter, true);
        aps_hdr.profile_id = Some(tx.profile_id);
        let mut aps_buf = [0u8; MAX_PSDU_LEN];
        let aps_len = aps_hdr.encode_into(&mut aps_buf);
        let total = aps_len + tx.payload.len();
        if total > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        aps_buf[aps_len..total].copy_from_slice(&tx.payload);

        self.build_encrypted_nwk_data_spinel(tx.dst_addr, true, &aps_buf[..total])
    }

    fn build_broadcast_spinel(&mut self, bcast: &BroadcastTx) -> Result<Vec<u8>, HostError> {
        let nwk_fcf = if bcast.is_nwk_command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        };
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: bcast.dst_addr,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(
            self.alloc_nwk_frame_counter()?,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_into(
            &nwk_hdr,
            &aux,
            &bcast.payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len =
            self.wrap_mac_data_into(MAC_BROADCAST_ADDR, false, &nwk_buf[..nwk_len], &mut psdu)?;
        Ok(self.encode_spinel_set(SpinelProp::StreamRaw, &psdu[..psdu_len]))
    }

    fn build_encrypted_nwk_data_spinel(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        aps_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let nwk_fc = self.alloc_nwk_frame_counter()?;

        let sr_relays = if is_unicast {
            self.source_routes.get_relays(nwk_dst)
        } else {
            None
        };
        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.source_route = sr_relays.is_some();

        let mac_dst = if !is_unicast {
            MAC_BROADCAST_ADDR
        } else if let Some(relays) = sr_relays {
            *relays.last().unwrap_or(&nwk_dst)
        } else {
            nwk_dst
        };

        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let use_compact = self.config.compact_unicast_nonce
            && is_unicast
            && self.short_to_ieee.contains_key(&nwk_dst);
        let aux = if use_compact {
            NwkAuxSecHeader::network_key_compact(
                nwk_fc,
                self.config.ext_addr,
                self.config.network_key_seq_num,
            )
        } else {
            NwkAuxSecHeader::network_key(
                nwk_fc,
                self.config.ext_addr,
                self.config.network_key_seq_num,
            )
        };
        let sr_arg = sr_relays.map(|relays| ((relays.len() - 1) as u8, relays));

        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_with_relays_into(
            &nwk_hdr,
            sr_arg,
            &aux,
            aps_payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len =
            self.wrap_mac_data_into(mac_dst, is_unicast, &nwk_buf[..nwk_len], &mut psdu)?;
        Ok(self.encode_spinel_set(SpinelProp::StreamRaw, &psdu[..psdu_len]))
    }

    fn build_beacon_spinel(&mut self, beacon: &ZigbeeBeaconPayload) -> Result<Vec<u8>, HostError> {
        let zigbee_payload = encode_zigbee_beacon_payload(beacon);
        let assoc_permit = beacon.router_capacity || beacon.end_device_capacity;
        // Superframe Spec: BO=15, SO=15, FinalCAP=15, PAN Coordinator=1 (bit 14), AssocPermit (bit 15)
        let superframe: u16 = 0x0FFF | (1 << 14) | ((assoc_permit as u16) << 15);

        let mut mac_payload = [0u8; 19];
        mac_payload[0..2].copy_from_slice(&superframe.to_le_bytes());
        mac_payload[2] = 0x00; // GTS spec
        mac_payload[3] = 0x00; // Pending address spec
        mac_payload[4..19].copy_from_slice(&zigbee_payload);

        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Beacon,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::None,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(self.alloc_mac_seq()),
            dst_pan_id: None,
            dst_addr: Addr::None,
            src_pan_id: Some(self.config.pan_id),
            src_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: &mac_payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&builder, &mut psdu)?;
        Ok(self.encode_spinel_set(SpinelProp::StreamRaw, &psdu[..len]))
    }

    fn wrap_mac_data_into(
        &mut self,
        mac_dst: u16,
        ack_request: bool,
        nwk_frame: &[u8],
        psdu: &mut [u8; MAX_PSDU_LEN],
    ) -> Result<usize, HostError> {
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(self.alloc_mac_seq()),
            dst_pan_id: Some(self.config.pan_id),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: nwk_frame,
        };
        Ok(build_frame(&builder, psdu)?)
    }

    fn encode_spinel_set(&mut self, prop: SpinelProp, payload: &[u8]) -> Vec<u8> {
        let tid = self.alloc_spinel_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(prop),
            payload,
        };
        let mut out = vec![0u8; payload.len() + 16];
        let len = encode_spinel_frame(&frame, &mut out).expect("spinel buffer sized");
        out.truncate(len);
        out
    }

    fn alloc_spinel_tid(&mut self) -> u8 {
        let t = self.spinel_tid;
        self.spinel_tid = (self.spinel_tid % 15) + 1;
        t
    }

    fn alloc_mac_seq(&mut self) -> u8 {
        let s = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        s
    }

    fn alloc_nwk_seq(&mut self) -> u8 {
        let s = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        s
    }

    fn alloc_nwk_frame_counter(&mut self) -> Result<u32, NwkError> {
        let fc = self.nwk_frame_counter;
        self.nwk_frame_counter = self
            .nwk_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;
        Ok(fc)
    }
}
