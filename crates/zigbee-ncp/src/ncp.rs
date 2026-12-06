//! Core `ZigbeeNcp<N: NvStore>` state machine wiring `ZnpServer` ↔ `ZigbeeHost`.

use alloc::vec;
use alloc::vec::Vec;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zeroize::Zeroize;
use zigbee_host::aps_zcl::build_zcl_report_attributes;
use zigbee_host::{
    build_zcl_read_attributes_response, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType,
    ApsHeader, HostError, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    SourceRouteSubframe, UpdateDeviceStatus, ZigbeeHost, ZigbeeHostConfig,
    MAC_ASSOC_STATUS_SUCCESS, NWK_CMD_ROUTE_RECORD, PROFILE_HA,
};
use zigbee_znp::{
    bdb_mode, AfIncomingMsg, AfSendRequest, AppCnfBdbCommissioningNotification, MtFrame,
    MtFrameDecoder, NvStore, ZdoEndDeviceAnnceInd, ZdoLeaveInd, ZdoMsgCbIncoming, ZdoSrcRtgInd,
    ZdoTcDevInd, ZnpAction, ZnpServer, ZnpStatus,
};

/// Default fallback 128-bit Zigbee network key when the host forms a network
/// without first writing `NV_PRECFGKEY` and no `tclk_seed` was supplied.
const FALLBACK_NETWORK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

/// Coordinator short address (`0x0000`).
const COORD_SHORT_ADDR: u16 = 0x0000;
/// IEEE 802.15.4 MAC broadcast short address (`0xFFFF`).
const MAC_BROADCAST_ADDR: u16 = 0xFFFF;
/// Zigbee NWK broadcast to all rx-on-when-idle devices (`0xFFFD`).
const NWK_BROADCAST_RX_ON_IDLE: u16 = 0xFFFD;
/// Zigbee NWK broadcast to all routers & coordinator (`0xFFFC`).
const NWK_BROADCAST_ROUTERS: u16 = 0xFFFC;
/// Zigbee ZDO Device_annce cluster ID (`0x0013`).
const ZDO_DEVICE_ANNCE_CLUSTER: u16 = 0x0013;

/// Complete onboard Zigbee 3.0 Network Co-Processor bridging Z-Stack 3.x.0 ZNP
/// serial MT frames to OpenThread Multi-IID Spinel (`IID 1`) radio frames.
pub struct ZigbeeNcp<N: NvStore> {
    server: ZnpServer<N>,
    decoder: MtFrameDecoder,
    host: Option<ZigbeeHost>,
    coordinator_ieee: u64,
    tclk_seed: Option<[u8; 32]>,
    znp_tx: Vec<Vec<u8>>,
    spinel_tx: Vec<Vec<u8>>,
    permit_join_was_open: bool,
    pending_install_codes: Vec<(u64, Vec<u8>)>,
    spinel_tid: u8,
    extra_mac_seq: u8,
    extra_nwk_seq: u8,
    extra_aps_cnt: u8,
    extra_nwk_fc: u32,
    extra_aps_fc: u32,
}

impl<N: NvStore> Drop for ZigbeeNcp<N> {
    fn drop(&mut self) {
        if let Some(ref mut seed) = self.tclk_seed {
            seed.zeroize();
        }
        for (_, code) in &mut self.pending_install_codes {
            code.zeroize();
        }
    }
}

impl<N: NvStore> ZigbeeNcp<N> {
    /// Construct a new `ZigbeeNcp` with the given NV backend, coordinator 64-bit
    /// IEEE address, and optional 32-byte CSPRNG seed for per-device TCLKs.
    pub fn new(nv: N, coordinator_ieee: u64, tclk_seed: Option<[u8; 32]>) -> Self {
        let server = ZnpServer::new(nv, coordinator_ieee.to_le_bytes());
        Self {
            server,
            decoder: MtFrameDecoder::new(),
            host: None,
            coordinator_ieee,
            tclk_seed,
            znp_tx: Vec::new(),
            spinel_tx: Vec::new(),
            permit_join_was_open: false,
            pending_install_codes: Vec::new(),
            spinel_tid: 1,
            extra_mac_seq: 1,
            extra_nwk_seq: 1,
            extra_aps_cnt: 1,
            extra_nwk_fc: 1,
            extra_aps_fc: 1,
        }
    }

    /// Borrow the inner [`ZnpServer`].
    pub fn server(&self) -> &ZnpServer<N> {
        &self.server
    }

    /// Mutably borrow the inner [`ZnpServer`].
    pub fn server_mut(&mut self) -> &mut ZnpServer<N> {
        &mut self.server
    }

    /// Borrow the inner [`ZigbeeHost`], if the network has been formed.
    pub fn host(&self) -> Option<&ZigbeeHost> {
        self.host.as_ref()
    }

    /// Mutably borrow the inner [`ZigbeeHost`], if the network has been formed.
    pub fn host_mut(&mut self) -> Option<&mut ZigbeeHost> {
        self.host.as_mut()
    }

    /// Feed raw serial bytes received from the ZNP host (e.g. Zigbee2MQTT / ZHA).
    ///
    /// Decodes complete MT frames, dispatches them through [`ZnpServer::handle_frame`],
    /// queues all immediate `SRSP`/`AREQ` responses into `znp_tx`, and executes
    /// every emitted [`ZnpAction`] against [`ZigbeeHost`] / Spinel `IID 1`.
    pub fn feed_znp_bytes(&mut self, bytes: &[u8], now_us: u64) {
        let frames = self.decoder.feed(bytes);
        for frame in frames {
            let output = self.server.handle_frame(&frame);
            for rsp in output.responses {
                self.push_znp_frame(&rsp);
            }
            for action in output.actions {
                self.execute_action(action, now_us);
            }
        }
    }

    /// Feed one decoded Spinel `IID 1` frame received from the MultiPAN RCP (MG24).
    ///
    /// Dispatches into [`ZigbeeHost::handle_spinel_rx`], flushes immediate Spinel
    /// replies into `spinel_tx`, and translates [`HostEvent`]s into ZNP `AREQ`
    /// indications queued into `znp_tx`.
    pub fn feed_spinel_frame(
        &mut self,
        frame: &[u8],
        now_us: u64,
    ) -> Result<Option<HostEvent>, HostError> {
        let event = match self.host.as_mut() {
            Some(host) => host.handle_spinel_rx(frame, now_us)?,
            None => return Ok(None),
        };

        // Flush any immediate Spinel replies generated by `handle_spinel_rx`
        // (Beacon response, Association response, Rejoin response, APS ACK,
        // ZDO auto-replies, TCLK Transport-Key/Confirm-Key).
        self.flush_host_spinel(now_us);

        // Translate `HostEvent` into ZNP AREQ indications + Trust Center actions.
        self.handle_host_event(&event, now_us);

        Ok(Some(event))
    }

    /// Advance periodic timers to `now_us`:
    /// - Detects Permit-Join expiry and emits `ZDO_PERMIT_JOIN_IND(0)`
    /// - Ticks `ZigbeeHost::tick(now_us)` (15 s Link Status, StormShaper
    ///   coalescing/pacing/retries, indirect TX persistence expiration).
    pub fn tick(&mut self, now_us: u64) {
        let expired_permit_join = if let Some(host) = self.host.as_ref() {
            self.permit_join_was_open && !host.is_permit_join_open(now_us)
        } else {
            false
        };

        if expired_permit_join {
            self.permit_join_was_open = false;
            let ind = self.server.build_zdo_permit_join_ind(0);
            self.push_znp_frame(&ind);
        }

        self.flush_host_spinel(now_us);
    }

    /// Handle USB/serial host disconnect without tearing down the Zigbee network
    /// or Spinel `IID 1` radio state.
    pub fn on_host_disconnect(&mut self) {
        self.decoder.reset();
        self.znp_tx.clear();
    }

    /// Drain all queued outbound ZNP MT wire frames (ready to write to host serial/USB).
    pub fn drain_znp_tx(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.znp_tx)
    }

    /// Drain all queued outbound Spinel `IID 1` frames (ready to send to MG24 RCP).
    pub fn drain_spinel_tx(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.spinel_tx)
    }

    // -----------------------------------------------------------------------
    // ZnpAction execution
    // -----------------------------------------------------------------------

    fn execute_action(&mut self, action: ZnpAction, now_us: u64) {
        match action {
            ZnpAction::FormNetwork {
                channel_mask,
                pan_id,
                extended_pan_id,
                network_key,
            } => {
                let channel =
                    first_channel_from_mask(channel_mask).unwrap_or(self.server.channel());
                let key = network_key.unwrap_or_else(|| self.derive_default_network_key());
                let ext_pan_u64 = u64::from_le_bytes(extended_pan_id);
                let coord_ieee = u64::from_le_bytes(self.server.ieee_addr());
                self.coordinator_ieee = coord_ieee;

                let mut cfg = ZigbeeHostConfig::new(pan_id, coord_ieee, key, channel);
                cfg.extended_pan_id = ext_pan_u64;
                cfg.tclk_rng_seed = self.tclk_seed;

                let mut host = ZigbeeHost::new(cfg);
                host.set_periodic_link_status(true);

                // Apply any install codes registered prior to network formation.
                let pending = core::mem::take(&mut self.pending_install_codes);
                for (ieee, code) in pending {
                    let _ = host.register_install_code(ieee, &code);
                }

                // Emit Spinel IID 1 radio setup:
                // PhyChan, Mac154PanId, Mac154Saddr, Mac154Laddr, MaxChildren,
                // PhyEnabled, MacRawStreamEnabled.
                let init_frames = host.init_spinel_frames();
                self.spinel_tx.extend(init_frames);
                let phy_en = self.encode_spinel_set(SpinelProp::PhyEnabled, &[1]);
                let raw_en = self.encode_spinel_set(SpinelProp::MacRawStreamEnabled, &[1]);
                self.spinel_tx.push(phy_en);
                self.spinel_tx.push(raw_en);

                self.host = Some(host);
                self.permit_join_was_open = false;

                // Notify ZnpServer -> emits ZDO_STATE_CHANGE_IND(0x09) +
                // APP_CNF_BDB_COMMISSIONING_NOTIFICATION(SUCCESS).
                let formed_inds = self
                    .server
                    .set_network_formed(pan_id, extended_pan_id, channel);
                for ind in formed_inds {
                    self.push_znp_frame(&ind);
                }
            }
            ZnpAction::StartNetworkSteering => {
                const STEERING_DURATION_SECS: u8 = 180;
                if let Some(host) = self.host.as_mut() {
                    if let Ok(frame) =
                        host.permit_join_with_broadcast(STEERING_DURATION_SECS, now_us)
                    {
                        self.spinel_tx.push(frame);
                    }
                    self.permit_join_was_open = true;
                }
                let pj_ind = self
                    .server
                    .build_zdo_permit_join_ind(STEERING_DURATION_SECS);
                self.push_znp_frame(&pj_ind);
                let notif = AppCnfBdbCommissioningNotification {
                    status: ZnpStatus::Success.as_u8(),
                    commissioning_mode: bdb_mode::NETWORK_STEERING,
                    remaining_commissioning_modes: 0,
                }
                .to_frame();
                self.push_znp_frame(&notif);
            }
            ZnpAction::PermitJoin {
                addr_mode: _,
                dst_addr,
                duration,
                tc_significance: _,
            } => {
                if let Some(host) = self.host.as_mut() {
                    if dst_addr == NWK_BROADCAST_ROUTERS || dst_addr == MAC_BROADCAST_ADDR {
                        if let Ok(frame) = host.permit_join_with_broadcast(duration, now_us) {
                            self.spinel_tx.push(frame);
                        }
                    } else {
                        host.permit_join(duration, now_us);
                    }
                    self.permit_join_was_open = duration > 0;
                }
                let pj_ind = self.server.build_zdo_permit_join_ind(duration);
                self.push_znp_frame(&pj_ind);
                let pj_rsp = self
                    .server
                    .build_zdo_mgmt_permit_join_rsp(COORD_SHORT_ADDR, ZnpStatus::Success.as_u8());
                self.push_znp_frame(&pj_rsp);
            }
            ZnpAction::SendAfData(req) => {
                self.handle_send_af_data(req, now_us);
            }
            ZnpAction::SendZdo {
                cluster_id,
                payload,
            } => {
                self.handle_send_zdo(cluster_id, &payload);
            }
            ZnpAction::AddInstallCode {
                format: _,
                ieee_addr,
                code,
            } => {
                let ieee = u64::from_le_bytes(ieee_addr);
                if let Some(host) = self.host.as_mut() {
                    let _ = host.register_install_code(ieee, &code);
                } else {
                    self.pending_install_codes.push((ieee, code));
                }
            }
            ZnpAction::SetTxPower { dbm } => {
                let frame = self.encode_spinel_set(SpinelProp::PhyTxPower, &[dbm as u8]);
                self.spinel_tx.push(frame);
            }
            ZnpAction::SoftReset { reset_type: _ } => {
                self.host = None;
                self.permit_join_was_open = false;
                self.pending_install_codes.clear();
                let reset_frame = self.encode_spinel_soft_reset_iid();
                self.spinel_tx.push(reset_frame);
            }
        }
    }

    fn handle_send_af_data(&mut self, req: AfSendRequest, now_us: u64) {
        let Some(host) = self.host.as_mut() else {
            let cnf = self.server.build_af_data_confirm(
                ZnpStatus::Failure.as_u8(),
                req.src_endpoint,
                req.trans_id,
            );
            self.push_znp_frame(&cnf);
            return;
        };

        let profile_id = self
            .server
            .endpoints()
            .get(&req.src_endpoint)
            .map_or(PROFILE_HA, |ep| ep.app_prof_id);

        let dst_short = req.dst_short_addr();
        let tx_ok = match req.dst_addr_mode {
            // Groupcast
            0x01 => {
                let aps_cnt = self.alloc_extra_aps_cnt();
                let mut aps =
                    ApsHeader::groupcast_ha(dst_short, req.src_endpoint, req.cluster_id, aps_cnt);
                aps.profile_id = Some(profile_id);
                let mut aps_bytes = aps.encode();
                aps_bytes.extend_from_slice(&req.data);
                if let Some(sp) = self.build_encrypted_nwk_spinel(
                    NWK_BROADCAST_RX_ON_IDLE,
                    MAC_BROADCAST_ADDR,
                    req.radius,
                    None,
                    &aps_bytes,
                ) {
                    self.spinel_tx.push(sp);
                    true
                } else {
                    false
                }
            }
            // Broadcast
            0x0F => {
                let nwk_dst = if dst_short >= 0xFFF8 {
                    dst_short
                } else {
                    NWK_BROADCAST_RX_ON_IDLE
                };
                let aps_cnt = self.alloc_extra_aps_cnt();
                let aps = ApsHeader {
                    frame_type: ApsFrameType::Data,
                    delivery_mode: ApsDeliveryMode::Broadcast,
                    ack_format: false,
                    security: false,
                    ack_request: false,
                    extended_header: false,
                    dst_endpoint: Some(req.dst_endpoint),
                    group_id: None,
                    cluster_id: Some(req.cluster_id),
                    profile_id: Some(profile_id),
                    src_endpoint: Some(req.src_endpoint),
                    aps_counter: aps_cnt,
                };
                let mut aps_bytes = aps.encode();
                aps_bytes.extend_from_slice(&req.data);
                if let Some(sp) = self.build_encrypted_nwk_spinel(
                    nwk_dst,
                    MAC_BROADCAST_ADDR,
                    req.radius,
                    None,
                    &aps_bytes,
                ) {
                    self.spinel_tx.push(sp);
                    true
                } else {
                    false
                }
            }
            // Short unicast (or broadcast if dst_short >= 0xFFF8) or IEEE unicast
            _ => {
                if dst_short >= 0xFFF8 && req.dst_addr_mode == 0x02 {
                    let aps_cnt = self.alloc_extra_aps_cnt();
                    let aps = ApsHeader {
                        frame_type: ApsFrameType::Data,
                        delivery_mode: ApsDeliveryMode::Broadcast,
                        ack_format: false,
                        security: false,
                        ack_request: false,
                        extended_header: false,
                        dst_endpoint: Some(req.dst_endpoint),
                        group_id: None,
                        cluster_id: Some(req.cluster_id),
                        profile_id: Some(profile_id),
                        src_endpoint: Some(req.src_endpoint),
                        aps_counter: aps_cnt,
                    };
                    let mut aps_bytes = aps.encode();
                    aps_bytes.extend_from_slice(&req.data);
                    if let Some(sp) = self.build_encrypted_nwk_spinel(
                        dst_short,
                        MAC_BROADCAST_ADDR,
                        req.radius,
                        None,
                        &aps_bytes,
                    ) {
                        self.spinel_tx.push(sp);
                        true
                    } else {
                        false
                    }
                } else if !req.relay_list.is_empty() {
                    let aps_cnt = self.alloc_extra_aps_cnt();
                    let mut aps = ApsHeader::unicast_ha(
                        req.dst_endpoint,
                        req.src_endpoint,
                        req.cluster_id,
                        aps_cnt,
                        (req.options & 0x10) != 0,
                    );
                    aps.profile_id = Some(profile_id);
                    let mut aps_bytes = aps.encode();
                    aps_bytes.extend_from_slice(&req.data);
                    let next_hop = *req.relay_list.last().unwrap_or(&dst_short);
                    let sr = SourceRouteSubframe {
                        relay_index: req.relay_list.len().saturating_sub(1) as u8,
                        relays: req.relay_list,
                    };
                    if let Some(sp) = self.build_encrypted_nwk_spinel(
                        dst_short,
                        next_hop,
                        req.radius,
                        Some(sr),
                        &aps_bytes,
                    ) {
                        self.spinel_tx.push(sp);
                        true
                    } else {
                        false
                    }
                } else {
                    host.command_unicast_zcl(dst_short, req.dst_endpoint, req.cluster_id, req.data);
                    self.flush_host_spinel(now_us);
                    true
                }
            }
        };

        let status = if tx_ok {
            ZnpStatus::Success.as_u8()
        } else {
            ZnpStatus::BufferFull.as_u8()
        };
        let cnf = self
            .server
            .build_af_data_confirm(status, req.src_endpoint, req.trans_id);
        self.push_znp_frame(&cnf);
    }

    fn handle_send_zdo(&mut self, cluster_id: u16, payload: &[u8]) {
        if self.host.is_none() {
            return;
        }
        let dst_short = if payload.len() >= 3 {
            u16::from_le_bytes([payload[1], payload[2]])
        } else {
            NWK_BROADCAST_ROUTERS
        };
        let is_bcast = dst_short >= 0xFFF8;
        let delivery_mode = if is_bcast {
            ApsDeliveryMode::Broadcast
        } else {
            ApsDeliveryMode::Unicast
        };
        let aps_cnt = self.alloc_extra_aps_cnt();
        let mut aps_bytes = ApsHeader::zdo(delivery_mode, cluster_id, aps_cnt, !is_bcast).encode();
        aps_bytes.extend_from_slice(payload);
        let mac_dst = if is_bcast {
            MAC_BROADCAST_ADDR
        } else {
            dst_short
        };
        if let Some(sp) = self.build_encrypted_nwk_spinel(dst_short, mac_dst, 30, None, &aps_bytes)
        {
            self.spinel_tx.push(sp);
        }
    }

    // -----------------------------------------------------------------------
    // HostEvent -> ZNP AREQ translation
    // -----------------------------------------------------------------------

    fn handle_host_event(&mut self, event: &HostEvent, now_us: u64) {
        match event {
            HostEvent::AssociationResponded {
                device_ieee,
                assigned_short,
                status,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS {
                    // Send APS-encrypted Transport-Key so the newly joined device
                    // receives the network key immediately.
                    if let Some(host) = self.host.as_mut() {
                        let tc_key = host.device_link_key(*device_ieee);
                        let aps_fc = self.extra_aps_fc.max(host.aps_frame_counter());
                        self.extra_aps_fc = aps_fc.saturating_add(1);
                        if let Ok(tk_frame) = host.build_transport_key_spinel(
                            *assigned_short,
                            *device_ieee,
                            aps_fc,
                            &tc_key,
                        ) {
                            self.spinel_tx.push(tk_frame);
                        }
                    }
                    let tc_ind = self.server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
                        src_nwk_addr: *assigned_short,
                        ext_addr: device_ieee.to_le_bytes(),
                        parent_addr: COORD_SHORT_ADDR,
                    });
                    self.push_znp_frame(&tc_ind);
                }
            }
            HostEvent::RejoinResponded {
                device_ieee,
                assigned_short,
                status,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS {
                    let tc_ind = self.server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
                        src_nwk_addr: *assigned_short,
                        ext_addr: device_ieee.to_le_bytes(),
                        parent_addr: COORD_SHORT_ADDR,
                    });
                    self.push_znp_frame(&tc_ind);
                }
            }
            HostEvent::UpdateDevice(cmd) => {
                if cmd.status != UpdateDeviceStatus::DeviceLeft {
                    let tc_ind = self.server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
                        src_nwk_addr: cmd.device_short,
                        ext_addr: cmd.device_ieee.to_le_bytes(),
                        parent_addr: COORD_SHORT_ADDR,
                    });
                    self.push_znp_frame(&tc_ind);
                }
            }
            HostEvent::DeviceAnnounced(annce) => {
                let ind = self
                    .server
                    .build_zdo_end_device_annce_ind(&ZdoEndDeviceAnnceInd {
                        src_addr: annce.nwk_addr,
                        nwk_addr: annce.nwk_addr,
                        ieee_addr: annce.ieee_addr.to_le_bytes(),
                        capabilities: annce.capability,
                    });
                self.push_znp_frame(&ind);

                // Also emit ZDO_MSG_CB_INCOMING if the host registered for 0x0013.
                let mut zdo_data = Vec::with_capacity(11);
                zdo_data.extend_from_slice(&annce.nwk_addr.to_le_bytes());
                zdo_data.extend_from_slice(&annce.ieee_addr.to_le_bytes());
                zdo_data.push(annce.capability);
                let cb = ZdoMsgCbIncoming {
                    src_addr: annce.nwk_addr,
                    was_broadcast: 1,
                    cluster_id: ZDO_DEVICE_ANNCE_CLUSTER,
                    security_use: 1,
                    seq_num: annce.tsn,
                    mac_dst_addr: MAC_BROADCAST_ADDR,
                    data: zdo_data,
                };
                if let Some(cb_frame) = self.server.build_zdo_msg_cb_incoming(&cb) {
                    self.push_znp_frame(&cb_frame);
                }
            }
            HostEvent::DeviceLeft { short_addr, ieee } => {
                let ind = self.server.build_zdo_leave_ind(&ZdoLeaveInd {
                    src_addr: *short_addr,
                    ext_addr: ieee.to_le_bytes(),
                    request: 0,
                    remove: 0,
                    rejoin: 0,
                });
                self.push_znp_frame(&ind);
            }
            HostEvent::NwkCommand { src_addr, cmd_id } => {
                if *cmd_id == NWK_CMD_ROUTE_RECORD {
                    if let Some(relays) = self
                        .host
                        .as_ref()
                        .and_then(|h| h.source_routes().build_subframe(*src_addr))
                        .map(|sub| sub.relays)
                    {
                        let ind = self.server.build_zdo_src_rtg_ind(&ZdoSrcRtgInd {
                            dst_addr: *src_addr,
                            relay_list: relays,
                        });
                        self.push_znp_frame(&ind);
                    }
                }
            }
            HostEvent::ZclFrame {
                src_addr,
                src_ep,
                cluster_id,
                payload,
            } => {
                if *src_ep == 0 {
                    // ZDO message on endpoint 0 -> ZDO_MSG_CB_INCOMING.
                    let (seq_num, data) = if let Some((&seq, rest)) = payload.split_first() {
                        (seq, rest.to_vec())
                    } else {
                        (0, Vec::new())
                    };
                    let cb = ZdoMsgCbIncoming {
                        src_addr: *src_addr,
                        was_broadcast: 0,
                        cluster_id: *cluster_id,
                        security_use: 1,
                        seq_num,
                        mac_dst_addr: COORD_SHORT_ADDR,
                        data,
                    };
                    if let Some(cb_frame) = self.server.build_zdo_msg_cb_incoming(&cb) {
                        self.push_znp_frame(&cb_frame);
                    }
                } else {
                    let msg = AfIncomingMsg {
                        group_id: 0x0000,
                        cluster_id: *cluster_id,
                        src_addr: *src_addr,
                        src_endpoint: *src_ep,
                        dst_endpoint: 1,
                        was_broadcast: 0,
                        link_quality: 200,
                        security_use: 1,
                        timestamp: (now_us / 1_000) as u32,
                        trans_seq_num: payload.get(1).copied().unwrap_or(0),
                        data: payload.clone(),
                        mac_src_addr: Some(*src_addr),
                        msg_result_radius: Some(30),
                    };
                    let frame = self.server.build_af_incoming_msg(&msg);
                    self.push_znp_frame(&frame);
                }
            }
            HostEvent::AttributeReports {
                src_addr,
                src_ep,
                cluster_id,
                reports,
            } => {
                let data = build_zcl_report_attributes(0, reports);
                let msg = AfIncomingMsg {
                    group_id: 0x0000,
                    cluster_id: *cluster_id,
                    src_addr: *src_addr,
                    src_endpoint: *src_ep,
                    dst_endpoint: 1,
                    was_broadcast: 0,
                    link_quality: 200,
                    security_use: 1,
                    timestamp: (now_us / 1_000) as u32,
                    trans_seq_num: 0,
                    data,
                    mac_src_addr: Some(*src_addr),
                    msg_result_radius: Some(30),
                };
                let frame = self.server.build_af_incoming_msg(&msg);
                self.push_znp_frame(&frame);
            }
            HostEvent::ReadAttributesResponse {
                src_addr,
                src_ep,
                cluster_id,
                records,
            } => {
                let data = build_zcl_read_attributes_response(0, records);
                let msg = AfIncomingMsg {
                    group_id: 0x0000,
                    cluster_id: *cluster_id,
                    src_addr: *src_addr,
                    src_endpoint: *src_ep,
                    dst_endpoint: 1,
                    was_broadcast: 0,
                    link_quality: 200,
                    security_use: 1,
                    timestamp: (now_us / 1_000) as u32,
                    trans_seq_num: 0,
                    data,
                    mac_src_addr: Some(*src_addr),
                    msg_result_radius: Some(30),
                };
                let frame = self.server.build_af_incoming_msg(&msg);
                self.push_znp_frame(&frame);
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // Internal Spinel & NWK helpers
    // -----------------------------------------------------------------------

    fn flush_host_spinel(&mut self, now_us: u64) {
        if let Some(host) = self.host.as_mut() {
            let frames = host.tick(now_us);
            self.spinel_tx.extend(frames);
        }
    }

    fn push_znp_frame(&mut self, frame: &MtFrame) {
        self.znp_tx.push(frame.encode());
    }

    fn alloc_spinel_tid(&mut self) -> u8 {
        let tid = self.spinel_tid;
        self.spinel_tid = if tid >= 15 { 1 } else { tid + 1 };
        tid
    }

    fn alloc_extra_mac_seq(&mut self) -> u8 {
        let s = self.extra_mac_seq;
        self.extra_mac_seq = s.wrapping_add(1);
        s
    }

    fn alloc_extra_nwk_seq(&mut self) -> u8 {
        let s = self.extra_nwk_seq;
        self.extra_nwk_seq = s.wrapping_add(1);
        s
    }

    fn alloc_extra_aps_cnt(&mut self) -> u8 {
        let c = self.extra_aps_cnt;
        self.extra_aps_cnt = c.wrapping_add(1);
        c
    }

    fn alloc_extra_nwk_fc(&mut self, host_fc: u32) -> u32 {
        let fc = self.extra_nwk_fc.max(host_fc.saturating_add(1));
        self.extra_nwk_fc = fc.saturating_add(1);
        fc
    }

    fn encode_spinel_set(&mut self, prop: SpinelProp, payload: &[u8]) -> Vec<u8> {
        let tid = self.alloc_spinel_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(prop),
            payload,
        };
        let mut buf = vec![0u8; payload.len() + 16];
        let len = encode_spinel_frame(&frame, &mut buf).unwrap_or(0);
        buf.truncate(len);
        buf
    }

    fn encode_spinel_soft_reset_iid(&mut self) -> Vec<u8> {
        let tid = self.alloc_spinel_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd: SpinelCmd::SoftResetIid,
            prop: None,
            payload: &[],
        };
        let mut buf = vec![0u8; 16];
        let len = encode_spinel_frame(&frame, &mut buf).unwrap_or(0);
        buf.truncate(len);
        buf
    }

    fn build_encrypted_nwk_spinel(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        radius: u8,
        source_route: Option<SourceRouteSubframe>,
        aps_payload: &[u8],
    ) -> Option<Vec<u8>> {
        let (pan_id, ext_addr, nwk_key, key_seq_num, host_fc) = {
            let host = self.host.as_ref()?;
            let cfg = host.config();
            (
                cfg.pan_id,
                cfg.ext_addr,
                cfg.network_key,
                cfg.network_key_seq_num,
                host.nwk_frame_counter(),
            )
        };

        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.source_route = source_route.is_some();
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORD_SHORT_ADDR,
            radius: if radius == 0 { 30 } else { radius },
            seq_num: self.alloc_extra_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route,
        };
        let nwk_fc = self.alloc_extra_nwk_fc(host_fc);
        let aux = NwkAuxSecHeader::network_key(nwk_fc, ext_addr, key_seq_num);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, &nwk_key).ok()?;

        let ack_req = mac_dst != MAC_BROADCAST_ADDR;
        let mac_builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: ack_req,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(self.alloc_extra_mac_seq()),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(COORD_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };

        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).ok()?;
        Some(self.encode_spinel_set(SpinelProp::StreamRaw, &psdu[..psdu_len]))
    }

    fn derive_default_network_key(&self) -> [u8; 16] {
        if let Some(seed) = self.tclk_seed {
            let mut key = [0u8; 16];
            let ieee = self.coordinator_ieee.to_le_bytes();
            for i in 0..16 {
                key[i] = seed[i] ^ seed[i + 16] ^ ieee[i % 8];
            }
            if key != [0u8; 16] {
                return key;
            }
        }
        FALLBACK_NETWORK_KEY
    }
}

/// Extract the lowest IEEE 802.15.4 channel (11..=26) set in `mask`.
fn first_channel_from_mask(mask: u32) -> Option<u8> {
    (11u8..=26u8).find(|&ch| (mask & (1u32 << ch)) != 0)
}
