//! Pure-Rust Zigbee PRO Coordinator Host (`std`) speaking OpenThread Multi-IID Spinel (`IID 1`).
//!
//! Designed specifically for MultiPAN (Thread + Zigbee on a single radio):
//! - `MAX_END_DEVICE_CHILDREN = 0` (`end_device_capacity = false` in beacons) so sleepy end
//!   devices attach to mains-powered routers instead of the MultiPAN coordinator.
//! - ZCL `disable_default_response = true` by default to cut Zigbee airtime by ~40%.
//! - Storm Shaper with 2s token-bucket NWK broadcast limiter, 100 ms multi-bulb Groupcast
//!   coalescer, state-aware deduplication, and paced APS unicast queue with bounded retries.

pub mod aps_zcl;
pub(crate) mod fxhash;
pub mod host;
pub mod nwk;
pub mod storm_shaper;

pub use aps_zcl::{
    build_aps_ack_into, zigbee_alliance_09_key_transport_key, ApsDeliveryMode, ApsFrameType,
    ApsHeader, ApsZclError, AttributeReport, DeviceAnnce, MoveToLevelWithOnOff, OnOffCmd,
    ReportingConfig, TransportKeyCommand, ZclDirection, ZclFrameType, ZclHeader, ZclValue,
    CLUSTER_GROUPS, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, PROFILE_ZDO,
    REPORTING_DISABLED_INTERVAL, ZIGBEE_ALLIANCE_09_KEY,
};
pub use host::{HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig};
pub use nwk::{
    build_link_status_cmd, build_mtorr_cmd, build_zigbee_nonce, decrypt_nwk_frame,
    decrypt_nwk_frame_into, decrypt_nwk_frame_with_cipher, encode_zigbee_beacon_payload,
    encrypt_nwk_frame, encrypt_nwk_frame_into, encrypt_nwk_frame_with_cipher,
    parse_zigbee_beacon_payload, DeviceType, LinkStatusEntry, NeighborEntry, NeighborTable,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    SourceRouteCache, SourceRouteSubframe, ZigbeeBeaconPayload, ZigbeeKeyType,
    MAX_END_DEVICE_CHILDREN,
};
pub use storm_shaper::{
    BroadcastTokenBucket, BroadcastTx, ScheduledTx, StormShaper, StormShaperConfig,
    StormShaperStats, UnicastTx,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aps_zcl::{
        aes_mmo_hash, build_active_ep_req, build_aps_ack, build_simple_desc_req,
        build_transport_key_aps, build_zcl_add_group, build_zcl_configure_reporting,
        build_zcl_move_to_level_with_on_off, build_zcl_on_off, build_zcl_report_attributes,
        parse_active_ep_req, parse_aps_ack, parse_simple_desc_req, parse_transport_key_aps,
        parse_zcl_add_group, parse_zcl_configure_reporting, parse_zcl_move_to_level_with_on_off,
        parse_zcl_on_off, parse_zcl_report_attributes, ZCL_CMD_CONFIGURE_REPORTING,
        ZCL_CMD_REPORT_ATTRIBUTES, ZCL_TYPE_BOOL, ZCL_TYPE_UINT16, ZCL_TYPE_UINT8,
        ZDO_DEVICE_ANNCE,
    };
    use crate::host::{COORDINATOR_SHORT_ADDR, MAC_CMD_BEACON_REQUEST};
    use crate::nwk::{parse_link_status_cmd, parse_route_record_cmd, NWK_CMD_ROUTE_RECORD};
    use ieee802154_core::aes_ccm::CcmError;
    use ieee802154_core::frame::{
        build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
        FrameVersion, MAX_PSDU_LEN,
    };
    use ieee802154_core::spinel::{
        decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader,
        SpinelProp,
    };

    const TEST_NWK_KEY: [u8; 16] = [
        0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C,
        0x0D,
    ];
    const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
    const DEVICE_IEEE: u64 = 0x0015_8D00_0234_5678;

    fn wrap_device_spinel_data(
        pan_id: u16,
        src_short: u16,
        src_ieee: u64,
        nwk_key: &[u8; 16],
        frame_counter: u32,
        nwk_frame_type: NwkFrameType,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut nwk_fcf = if nwk_frame_type == NwkFrameType::Command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        };
        nwk_fcf.security = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: src_short,
            radius: 10,
            seq_num: 42,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(frame_counter, src_ieee, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, payload, nwk_key).unwrap();

        let mac_builder = FrameBuilder {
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
            seq_num: Some(7),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();

        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        raw
    }

    #[test]
    fn nwk_ccm_star_encrypt_decrypt_and_tamper_rejection() {
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 30,
            seq_num: 9,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(0x0000_0042, COORD_IEEE, 0);
        let plaintext = b"zigbee-aps-zcl-payload-bytes";

        let encrypted = encrypt_nwk_frame(&hdr, &aux, plaintext, &TEST_NWK_KEY).unwrap();
        // Verify nonce layout: src_ieee_le(8) | frame_counter_le(4) | sec_ctrl(1)
        let nonce = build_zigbee_nonce(COORD_IEEE, 0x0000_0042, aux.sec_ctrl_crypto());
        assert_eq!(&nonce[0..8], &COORD_IEEE.to_le_bytes());
        assert_eq!(&nonce[8..12], &0x0000_0042u32.to_le_bytes());
        assert_eq!(nonce[12], aux.sec_ctrl_crypto());

        // Valid decryption
        let dec = decrypt_nwk_frame(&encrypted, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(dec.header, hdr);
        assert_eq!(dec.aux_sec, Some(aux));
        assert_eq!(dec.payload, plaintext);

        // Tamper ciphertext byte -> AuthFailed
        let mut bad_ct = encrypted.clone();
        let ct_idx = bad_ct.len() - 6;
        bad_ct[ct_idx] ^= 0x01;
        assert_eq!(
            decrypt_nwk_frame(&bad_ct, &TEST_NWK_KEY, None),
            Err(NwkError::Crypto(CcmError::AuthFailed))
        );

        // Tamper MIC byte -> AuthFailed
        let mut bad_mic = encrypted.clone();
        *bad_mic.last_mut().unwrap() ^= 0x80;
        assert_eq!(
            decrypt_nwk_frame(&bad_mic, &TEST_NWK_KEY, None),
            Err(NwkError::Crypto(CcmError::AuthFailed))
        );

        // Tamper NWK header (AAD) -> AuthFailed
        let mut bad_aad = encrypted.clone();
        bad_aad[2] ^= 0x10;
        assert_eq!(
            decrypt_nwk_frame(&bad_aad, &TEST_NWK_KEY, None),
            Err(NwkError::Crypto(CcmError::AuthFailed))
        );

        // Wrong network key -> AuthFailed
        let mut wrong_key = TEST_NWK_KEY;
        wrong_key[0] ^= 0xFF;
        assert_eq!(
            decrypt_nwk_frame(&encrypted, &wrong_key, None),
            Err(NwkError::Crypto(CcmError::AuthFailed))
        );
    }

    #[test]
    fn beacon_encoding_sets_end_device_capacity_false_for_multipan() {
        assert_eq!(MAX_END_DEVICE_CHILDREN, 0);
        let beacon = ZigbeeBeaconPayload::for_coordinator(COORD_IEEE, 3, 0, 0);
        assert!(beacon.router_capacity);
        assert!(!beacon.end_device_capacity);

        let encoded = encode_zigbee_beacon_payload(&beacon);
        assert_eq!(encoded[0], 0x00); // Zigbee Protocol ID
        assert_eq!(encoded[1], 0x22); // Stack Profile 2 | Protocol Version 2
        assert_ne!(encoded[2] & (1 << 2), 0); // router_capacity = true
        assert_eq!(encoded[2] & (1 << 7), 0); // end_device_capacity = false

        let decoded = parse_zigbee_beacon_payload(&encoded).unwrap();
        assert_eq!(decoded, beacon);
    }

    #[test]
    fn neighbor_table_source_route_link_status_and_mtorr() {
        let mut table = NeighborTable::new();
        table.upsert(NeighborEntry {
            short_addr: 0x2000,
            ext_addr: Some(0xAAAA),
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 2,
            age: 0,
            lqi: 240,
            last_seen_us: 1_000,
        });
        table.upsert(NeighborEntry {
            short_addr: 0x1000,
            ext_addr: Some(0xBBBB),
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 255,
            last_seen_us: 1_000,
        });
        table.upsert(NeighborEntry {
            short_addr: 0x3000,
            ext_addr: Some(0xCCCC),
            device_type: DeviceType::EndDevice,
            incoming_cost: 3,
            outgoing_cost: 3,
            age: 0,
            lqi: 180,
            last_seen_us: 1_000,
        });

        let routers = table.sorted_routers();
        assert_eq!(routers.len(), 2);
        assert_eq!(routers[0].short_addr, 0x1000);
        assert_eq!(routers[1].short_addr, 0x2000);

        let ls_entries: Vec<LinkStatusEntry> = routers
            .iter()
            .map(|r| LinkStatusEntry {
                neighbor_addr: r.short_addr,
                incoming_cost: r.incoming_cost,
                outgoing_cost: r.outgoing_cost,
            })
            .collect();
        let ls_bytes = build_link_status_cmd(&ls_entries, true, true);
        let (first, last, parsed_ls) = parse_link_status_cmd(&ls_bytes).unwrap();
        assert!(first && last);
        assert_eq!(parsed_ls, ls_entries);

        let mtorr = build_mtorr_cmd(7, true);
        assert_eq!(mtorr[0], 0x01); // Route Request
        assert_eq!(mtorr[1], 0x08); // many_to_one = 1 (with route record table)
        assert_eq!(mtorr[2], 7);
        assert_eq!(u16::from_le_bytes([mtorr[3], mtorr[4]]), 0xFFFC);

        let mut sr_cache = SourceRouteCache::new();
        let rr_payload = [NWK_CMD_ROUTE_RECORD, 2, 0x00, 0x10, 0x00, 0x20];
        let relays = parse_route_record_cmd(&rr_payload).unwrap();
        assert_eq!(relays, vec![0x1000, 0x2000]);
        sr_cache.insert(0x4567, relays, 5_000);
        let sub = sr_cache.build_subframe(0x4567).unwrap();
        assert_eq!(sub.relay_index, 1);
        assert_eq!(sub.relays, vec![0x1000, 0x2000]);
    }

    #[test]
    fn trust_center_transport_key_aps_ccm_roundtrip_and_tamper_rejection() {
        assert_eq!(&ZIGBEE_ALLIANCE_09_KEY, b"ZigBeeAlliance09");
        let cmd = TransportKeyCommand {
            network_key: TEST_NWK_KEY,
            key_seq_num: 1,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let aps_bytes =
            build_transport_key_aps(&cmd, 0x15, 0x0000_0007, &ZIGBEE_ALLIANCE_09_KEY).unwrap();

        let (aps_hdr, fc, decoded) =
            parse_transport_key_aps(&aps_bytes, &ZIGBEE_ALLIANCE_09_KEY, None).unwrap();
        assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
        assert!(aps_hdr.security);
        assert_eq!(aps_hdr.aps_counter, 0x15);
        assert_eq!(fc, 7);
        assert_eq!(decoded, cmd);

        // Tamper 1 bit -> AuthFailed
        let mut tampered = aps_bytes.clone();
        tampered[20] ^= 0x01;
        assert_eq!(
            parse_transport_key_aps(&tampered, &ZIGBEE_ALLIANCE_09_KEY, None),
            Err(ApsZclError::Crypto(CcmError::AuthFailed))
        );

        // Wrong TC link key -> AuthFailed
        let wrong_tc = *b"WrongLinkKey0000";
        assert_eq!(
            parse_transport_key_aps(&aps_bytes, &wrong_tc, None),
            Err(ApsZclError::Crypto(CcmError::AuthFailed))
        );
    }

    #[test]
    fn zcl_disable_default_response_and_cluster_codecs() {
        // OnOff
        let off = build_zcl_on_off(1, OnOffCmd::Off);
        let (hdr, cmd) = parse_zcl_on_off(&off).unwrap();
        assert!(hdr.disable_default_response);
        assert_eq!(cmd, OnOffCmd::Off);

        // LevelControl MoveToLevelWithOnOff
        let lvl = build_zcl_move_to_level_with_on_off(2, 200, 15);
        let (hdr, mv) = parse_zcl_move_to_level_with_on_off(&lvl).unwrap();
        assert!(hdr.disable_default_response);
        assert_eq!(mv.level, 200);
        assert_eq!(mv.transition_time_ds, 15);

        // Groups AddGroup
        let grp = build_zcl_add_group(3, 0x1001, "Living");
        let (hdr, ag) = parse_zcl_add_group(&grp).unwrap();
        assert!(hdr.disable_default_response);
        assert_eq!(ag.group_id, 0x1001);
        assert_eq!(ag.group_name, "Living");

        // ConfigureReporting with max_interval = 0xFFFF (silence chatty plug)
        let cfg = vec![ReportingConfig::disable(0x050B, ZCL_TYPE_UINT16)];
        let cr = build_zcl_configure_reporting(4, &cfg);
        let (hdr, parsed_cfg) = parse_zcl_configure_reporting(&cr).unwrap();
        assert!(hdr.disable_default_response);
        assert_eq!(parsed_cfg.len(), 1);
        assert_eq!(parsed_cfg[0].max_interval, REPORTING_DISABLED_INTERVAL);

        // ReportAttributes
        let reports = vec![
            AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(false),
            },
            AttributeReport {
                attr_id: 0x050B,
                value: ZclValue::Int16(42),
            },
        ];
        let ra = build_zcl_report_attributes(5, &reports);
        let (_, parsed_ra) = parse_zcl_report_attributes(&ra).unwrap();
        assert_eq!(parsed_ra, reports);

        // ZDO helpers
        let aep = build_active_ep_req(10, 0x1234);
        assert_eq!(parse_active_ep_req(&aep).unwrap(), (10, 0x1234));
        let sd = build_simple_desc_req(11, 0x1234, 1);
        assert_eq!(parse_simple_desc_req(&sd).unwrap(), (11, 0x1234, 1));

        // APS ACK roundtrip
        let req = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x77, true);
        let ack_bytes = build_aps_ack(&req);
        let ack = parse_aps_ack(&ack_bytes).unwrap();
        assert_eq!(ack.frame_type, ApsFrameType::Ack);
        assert_eq!(ack.aps_counter, 0x77);
    }

    #[test]
    fn twenty_bulb_burst_coalesces_into_single_aps_groupcast() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Register 20 living-room bulbs in Zigbee Group 0x1001.
        let bulbs: Vec<u16> = (0x2001..=0x2014).collect();
        assert_eq!(bulbs.len(), 20);
        host.register_group(0x1001, bulbs.iter().copied());

        // Mark 3 of them as already OFF to verify state-aware deduplication!
        host.update_light_state(0x2001, false);
        host.update_light_state(0x2002, false);
        host.update_light_state(0x2003, false);

        // Siri fires "turn off all 20 lights" within 40 ms (inside 100 ms coalescing window).
        let mut accepted = 0;
        for (i, &bulb) in bulbs.iter().enumerate() {
            if host.command_light_on_off(bulb, false, (i as u64) * 2_000) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 17); // 3 already-off bulbs deduplicated immediately!

        // Before coalescing window expires (at 50 ms), nothing transmitted yet.
        assert!(host.tick(50_000).is_empty());

        // At 110 ms (> 100 ms window), all 20 bulbs collapse into ONE single APS Groupcast!
        let frames = host.tick(110_000);
        assert_eq!(frames.len(), 1);
        assert_eq!(host.shaper_stats().coalesced_groupcasts, 1);
        assert_eq!(host.shaper_stats().deduped_commands, 3);

        // Verify the emitted Spinel IID 1 -> MAC -> Encrypted NWK -> APS Groupcast -> ZCL Off!
        let sp = decode_spinel_frame(&frames[0]).unwrap();
        assert_eq!(sp.header.iid, Iid::Zigbee);
        assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
        let mac = parse_frame(sp.payload).unwrap();
        assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
        assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
        assert_eq!(aps.group_id, Some(0x1001));
        assert!(!aps.ack_request);
        let (zcl_hdr, on_off) = parse_zcl_on_off(&nwk.payload[aps_len..]).unwrap();
        assert!(zcl_hdr.disable_default_response);
        assert_eq!(on_off, OnOffCmd::Off);
    }

    #[test]
    fn broadcast_token_bucket_throttles_to_one_per_two_seconds_with_burst_two() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());

        // Enqueue 5 NWK broadcasts at t = 0.
        for i in 0..5u8 {
            assert!(shaper.enqueue_broadcast(BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: true,
                payload: build_mtorr_cmd(i, true),
            }));
        }

        // At t = 0: burst capacity is 2 -> exactly 2 sent immediately.
        let t0 = shaper.tick(0);
        assert_eq!(t0.len(), 2);
        assert_eq!(shaper.queued_broadcast_count(), 3);

        // At t = 1.9 s: still 0 tokens -> 0 sent.
        assert!(shaper.tick(1_900_000).is_empty());

        // At t = 2.0 s: 1 token refilled -> 1 sent.
        assert_eq!(shaper.tick(2_000_000).len(), 1);
        assert_eq!(shaper.queued_broadcast_count(), 2);

        // At t = 4.0 s: 1 more sent.
        assert_eq!(shaper.tick(4_000_000).len(), 1);
        // At t = 6.0 s: final 5th broadcast sent.
        assert_eq!(shaper.tick(6_000_000).len(), 1);
        assert_eq!(shaper.queued_broadcast_count(), 0);
        assert_eq!(shaper.stats().broadcasts_sent, 5);
    }

    #[test]
    fn aps_unicast_retry_and_ack_completion() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Send a unicast to bulb 0x3333 (not in any group).
        host.command_light_on_off(0x3333, true, 0);

        // Coalescing window expires at 100 ms -> initial unicast TX emitted.
        let initial = host.tick(100_000);
        assert_eq!(initial.len(), 1);
        assert_eq!(host.in_flight_count(), 1);

        // Extract APS counter from the emitted encrypted frame.
        let sp = decode_spinel_frame(&initial[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (aps, _) = ApsHeader::parse(&nwk.payload).unwrap();
        assert!(aps.ack_request);

        // Before 1,500 ms timeout -> no retry.
        assert!(host.tick(1_500_000).is_empty());

        // At 1,600 ms (1,500 ms after initial TX at 100 ms) -> retry #1 emitted.
        let retry1 = host.tick(1_600_000);
        assert_eq!(retry1.len(), 1);
        assert_eq!(host.shaper_stats().aps_retries_sent, 1);

        // Device replies with encrypted APS ACK -> completes in-flight transaction!
        let ack_payload = build_aps_ack(&aps);
        let rx_spinel = wrap_device_spinel_data(
            0x1A62,
            0x3333,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &ack_payload,
        );
        let ev = host.handle_spinel_rx(&rx_spinel, 1_700_000).unwrap();
        assert_eq!(
            ev,
            HostEvent::ApsAck {
                src_addr: 0x3333,
                aps_counter: aps.aps_counter,
                matched_in_flight: true,
            }
        );
        assert_eq!(host.in_flight_count(), 0);

        // No further retries after ACK.
        assert!(host.tick(5_000_000).is_empty());
        assert_eq!(host.shaper_stats().aps_acks_received, 1);
        assert_eq!(host.shaper_stats().aps_tx_failures, 0);
    }

    #[test]
    fn aps_unicast_drops_after_max_three_retries() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.enqueue_unicast(
            0x4444,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(1, OnOffCmd::On),
        );

        assert_eq!(shaper.tick(0).len(), 1); // initial TX
        assert_eq!(shaper.tick(1_500_000).len(), 1); // retry 1
        assert_eq!(shaper.tick(3_000_000).len(), 1); // retry 2
        assert_eq!(shaper.tick(4_500_000).len(), 1); // retry 3
        assert_eq!(shaper.tick(6_000_000).len(), 0); // exhausted -> dropped
        assert_eq!(shaper.in_flight_count(), 0);
        assert_eq!(shaper.stats().aps_retries_sent, 3);
        assert_eq!(shaper.stats().aps_tx_failures, 1);
    }

    #[test]
    fn host_init_frames_beacon_request_device_annce_and_report_attributes() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. Init Spinel IID 1 frames
        let init = host.init_spinel_frames();
        assert_eq!(init.len(), 5);
        let props: Vec<Option<SpinelProp>> = init
            .iter()
            .map(|raw| {
                let f = decode_spinel_frame(raw).unwrap();
                assert_eq!(f.header.iid, Iid::Zigbee);
                assert_eq!(f.cmd, SpinelCmd::PropValueSet);
                f.prop
            })
            .collect();
        assert_eq!(
            props,
            vec![
                Some(SpinelProp::PhyChan),
                Some(SpinelProp::Mac154PanId),
                Some(SpinelProp::Mac154Saddr),
                Some(SpinelProp::Mac154Laddr),
                Some(SpinelProp::MaxChildren),
            ]
        );
        // MaxChildren payload is [0]
        assert_eq!(decode_spinel_frame(&init[4]).unwrap().payload, &[0]);

        // 2. Incoming MAC Beacon Request -> Coordinator replies with end_device_capacity = false
        let req_builder = FrameBuilder {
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
            payload: &[MAC_CMD_BEACON_REQUEST],
        };
        let mut req_psdu = [0u8; MAX_PSDU_LEN];
        let req_len = build_frame(&req_builder, &mut req_psdu).unwrap();
        let req_sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &req_psdu[..req_len],
        };
        let mut req_raw = vec![0u8; req_len + 16];
        let sp_len = encode_spinel_frame(&req_sp, &mut req_raw).unwrap();
        req_raw.truncate(sp_len);

        let ev = host.handle_spinel_rx(&req_raw, 1_000).unwrap();
        match ev {
            HostEvent::BeaconRequestReplied { beacon } => {
                assert!(beacon.router_capacity);
                assert!(!beacon.end_device_capacity);
            }
            other => panic!("unexpected event: {:?}", other),
        }
        let tx = host.tick(1_000);
        assert_eq!(tx.len(), 1);
        let beacon_sp = decode_spinel_frame(&tx[0]).unwrap();
        let beacon_mac = parse_frame(beacon_sp.payload).unwrap();
        assert_eq!(beacon_mac.prefix.fcf.frame_type, FrameType::Beacon);
        // Superframe(2) + GTS(1) + Pending(1) = 4 bytes before 15-byte Zigbee beacon payload
        let zb_beacon = parse_zigbee_beacon_payload(&beacon_mac.payload[4..]).unwrap();
        assert!(zb_beacon.router_capacity);
        assert!(!zb_beacon.end_device_capacity);

        // 3. Incoming ZDO Device_annce -> updates neighbor table
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: 0x5555,
            ieee_addr: DEVICE_IEEE,
            capability: 0b0000_1110, // FFD + mains + rx_on_when_idle
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            10,
            NwkFrameType::Data,
            &zdo_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&annce_rx, 2_000).unwrap(),
            HostEvent::DeviceAnnounced(annce)
        );
        assert_eq!(
            host.neighbors().get(0x5555).unwrap().device_type,
            DeviceType::Router
        );

        // 4. Incoming ZCL ReportAttributes (OnOff = false) -> updates known state & deduplicates Off
        let mut rep_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
        rep_aps.extend_from_slice(&build_zcl_report_attributes(
            9,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(false),
            }],
        ));
        let rep_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            11,
            NwkFrameType::Data,
            &rep_aps,
        );
        match host.handle_spinel_rx(&rep_rx, 3_000).unwrap() {
            HostEvent::AttributeReports { src_addr, .. } => assert_eq!(src_addr, 0x5555),
            other => panic!("unexpected event: {:?}", other),
        }
        // Now commanding 0x5555 OFF is deduplicated!
        assert!(!host.command_light_on_off(0x5555, false, 4_000));
    }

    fn wrap_raw_nwk_spinel(pan_id: u16, src_short: u16, nwk_bytes: &[u8]) -> Vec<u8> {
        let mac_builder = FrameBuilder {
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
            seq_num: Some(9),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        raw
    }

    #[test]
    fn reject_unsecured_wrong_key_seq_and_replayed_nwk_frames() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let mut aps_payload = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
        aps_payload.extend_from_slice(&build_zcl_report_attributes(
            1,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(true),
            }],
        ));

        // 1. Unsecured NWK frame must be rejected with SecurityNotEnabled.
        let mut unsecured_fcf = NwkFrameControl::data_secured();
        unsecured_fcf.security = false;
        let unsecured_hdr = NwkHeader {
            frame_ctrl: unsecured_fcf,
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: 0x5555,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: Some(DEVICE_IEEE),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut unsecured_nwk = unsecured_hdr.encode();
        unsecured_nwk.extend_from_slice(&aps_payload);
        let unsecured_sp = wrap_raw_nwk_spinel(0x1A62, 0x5555, &unsecured_nwk);
        assert_eq!(
            host.handle_spinel_rx(&unsecured_sp, 1_000),
            Err(HostError::Nwk(NwkError::SecurityNotEnabled))
        );

        // 2. Wrong key sequence number must be rejected with InvalidKeySeqNum.
        let secured_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: 0x5555,
            radius: 10,
            seq_num: 2,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let wrong_ksn_aux = NwkAuxSecHeader::network_key(5, DEVICE_IEEE, 1);
        let wrong_ksn_nwk =
            encrypt_nwk_frame(&secured_hdr, &wrong_ksn_aux, &aps_payload, &TEST_NWK_KEY).unwrap();
        let wrong_ksn_sp = wrap_raw_nwk_spinel(0x1A62, 0x5555, &wrong_ksn_nwk);
        assert_eq!(
            host.handle_spinel_rx(&wrong_ksn_sp, 2_000),
            Err(HostError::Nwk(NwkError::InvalidKeySeqNum(1)))
        );

        // 3. Wrong key type (DataKey instead of NetworkKey) must be rejected.
        let wrong_kt_aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            frame_counter: 6,
            source_ieee: Some(DEVICE_IEEE),
            key_seq_num: None,
        };
        let wrong_kt_nwk =
            encrypt_nwk_frame(&secured_hdr, &wrong_kt_aux, &aps_payload, &TEST_NWK_KEY).unwrap();
        let wrong_kt_sp = wrap_raw_nwk_spinel(0x1A62, 0x5555, &wrong_kt_nwk);
        assert_eq!(
            host.handle_spinel_rx(&wrong_kt_sp, 2_500),
            Err(HostError::Nwk(NwkError::InvalidKeyType(
                ZigbeeKeyType::DataKey as u8
            )))
        );

        // 4. Valid frame with counter 10 succeeds.
        let rx_10 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            10,
            NwkFrameType::Data,
            &aps_payload,
        );
        assert!(host.handle_spinel_rx(&rx_10, 3_000).is_ok());

        // 5. Replaying counter 10 or sending stale counter 9 fails with ReplayDetected.
        assert_eq!(
            host.handle_spinel_rx(&rx_10, 4_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
        let rx_9 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            9,
            NwkFrameType::Data,
            &aps_payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx_9, 5_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );

        // 6. Forged frame with huge frame_counter (bad key / bad MIC) must NOT poison anti-replay state!
        let mut wrong_key = TEST_NWK_KEY;
        wrong_key[0] ^= 0xFF;
        let forged_max = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &wrong_key,
            u32::MAX,
            NwkFrameType::Data,
            &aps_payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&forged_max, 6_000),
            Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
        );

        // Legitimate frame with counter 11 still succeeds after the forged attempt.
        let rx_11 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            11,
            NwkFrameType::Data,
            &aps_payload,
        );
        assert!(host.handle_spinel_rx(&rx_11, 7_000).is_ok());
    }

    #[test]
    fn outgoing_nwk_frame_counter_nv_restore_and_exhaustion() {
        // Restore counter from NV storage at 5000.
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.initial_nwk_frame_counter = 5_000;
        let mut host = ZigbeeHost::new(cfg);
        assert_eq!(host.nwk_frame_counter(), 5_000);

        host.command_light_on_off(0x3333, true, 0);
        let frames = host.tick(100_000);
        assert_eq!(frames.len(), 1);
        let sp = decode_spinel_frame(&frames[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(nwk.aux_sec.unwrap().frame_counter, 5_000);
        assert_eq!(host.nwk_frame_counter(), 5_001);

        // Exhaustion at u32::MAX must never wrap around.
        let mut cfg_max = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg_max.initial_nwk_frame_counter = u32::MAX - 1;
        let mut host_max = ZigbeeHost::new(cfg_max);

        host_max.command_light_on_off(0x3333, true, 0);
        let f1 = host_max.tick(100_000);
        assert_eq!(f1.len(), 1);
        let sp1 = decode_spinel_frame(&f1[0]).unwrap();
        let mac1 = parse_frame(sp1.payload).unwrap();
        let nwk1 = decrypt_nwk_frame(mac1.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(nwk1.aux_sec.unwrap().frame_counter, u32::MAX - 1);
        assert_eq!(host_max.nwk_frame_counter(), u32::MAX);

        // Next transmission hits FrameCounterExhausted -> no frame emitted, counter never wraps to 0.
        host_max.command_light_on_off(0x3334, true, 200_000);
        let f2 = host_max.tick(300_000);
        assert!(f2.is_empty());
        assert_eq!(host_max.nwk_frame_counter(), u32::MAX);
    }

    #[test]
    fn groupcast_no_optimistic_lockout_and_coalescer_cancels_opposite_cmd() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002]);
        shaper.update_light_state(0x2001, true);
        shaper.update_light_state(0x2002, true);

        // Enqueue OFF for both bulbs -> coalesces into 1 unacked GroupcastOnOff.
        assert!(shaper.enqueue_light_on_off(0x2001, false, 0));
        assert!(shaper.enqueue_light_on_off(0x2002, false, 10_000));
        let out = shaper.tick(100_000);
        assert_eq!(
            out,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: false
            }]
        );

        // Unacknowledged groupcast MUST NOT optimistically overwrite known_light_states!
        assert_eq!(shaper.known_light_state(0x2001), Some(true));
        assert_eq!(shaper.known_light_state(0x2002), Some(true));
        // Re-sending OFF (e.g., if groupcast was dropped on air) is accepted, not locked out!
        assert!(shaper.enqueue_light_on_off(0x2001, false, 200_000));

        // Coalescer cancel: light 0x3001 is known OFF, command ON, then command OFF inside window.
        shaper.update_light_state(0x3001, false);
        assert!(shaper.enqueue_light_on_off(0x3001, true, 210_000));
        // Re-commanding known state OFF returns false AND cancels the pending ON.
        assert!(!shaper.enqueue_light_on_off(0x3001, false, 220_000));

        // Flush at 310ms: only 0x2001 OFF should emit; 0x3001 ON was cancelled!
        let out2 = shaper.tick(310_000);
        assert_eq!(out2.len(), 1);
        match &out2[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x2001),
            other => panic!("expected unicast for 0x2001, got {:?}", other),
        }
    }

    #[test]
    fn broadcasts_throttled_counts_each_throttled_broadcast_once() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        for i in 0..5u8 {
            assert!(shaper.enqueue_broadcast(BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: true,
                payload: build_mtorr_cmd(i, true),
            }));
        }

        // t=0: 2 sent, 3 throttled.
        assert_eq!(shaper.tick(0).len(), 2);
        assert_eq!(shaper.stats().broadcasts_throttled, 3);

        // Repeated ticks before token refill must NOT inflate broadcasts_throttled!
        for t in [100_000, 500_000, 1_000_000, 1_500_000, 1_900_000] {
            assert!(shaper.tick(t).is_empty());
        }
        assert_eq!(shaper.stats().broadcasts_throttled, 3);
    }

    #[test]
    fn zcl_cluster_specific_0x0a_not_misparsed_as_report_attributes() {
        // Cluster-specific command 0x0A (e.g. ColorControl MoveToColorTemperature).
        let mut cluster_0a = ZclHeader::cluster_cmd(7, ZCL_CMD_REPORT_ATTRIBUTES).encode();
        cluster_0a.extend_from_slice(&[0xFA, 0x00, 0x0A, 0x00]);
        assert_eq!(
            parse_zcl_report_attributes(&cluster_0a),
            Err(ApsZclError::InvalidFrameControl)
        );

        // Cluster-specific command 0x06 must be rejected by parse_zcl_configure_reporting.
        let mut cluster_06 = ZclHeader::cluster_cmd(8, ZCL_CMD_CONFIGURE_REPORTING).encode();
        cluster_06.extend_from_slice(&[0x00; 8]);
        assert_eq!(
            parse_zcl_configure_reporting(&cluster_06),
            Err(ApsZclError::InvalidFrameControl)
        );

        // End-to-end through ZigbeeHost::handle_spinel_rx -> delivered as HostEvent::ZclFrame!
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        let mut aps = ApsHeader::unicast_ha(1, 1, 0x0300, 3, false).encode();
        aps.extend_from_slice(&cluster_0a);
        let rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 1_000).unwrap(),
            HostEvent::ZclFrame {
                src_addr: 0x5555,
                src_ep: 1,
                cluster_id: 0x0300,
                payload: cluster_0a,
            }
        );
    }

    #[test]
    fn configure_reporting_disable_includes_analog_reportable_change() {
        let analog_u16 = ReportingConfig::disable(0x050B, ZCL_TYPE_UINT16);
        assert_eq!(analog_u16.reportable_change, vec![0x00, 0x00]);

        let analog_u8 = ReportingConfig::disable(0x0000, ZCL_TYPE_UINT8);
        assert_eq!(analog_u8.reportable_change, vec![0x00]);

        let discrete_bool = ReportingConfig::disable(0x0000, ZCL_TYPE_BOOL);
        assert!(discrete_bool.reportable_change.is_empty());

        let configs = vec![analog_u16, discrete_bool, analog_u8];
        let encoded = build_zcl_configure_reporting(12, &configs);
        let (hdr, parsed) = parse_zcl_configure_reporting(&encoded).unwrap();
        assert_eq!(hdr.frame_type, ZclFrameType::Global);
        assert_eq!(parsed, configs);

        // Missing reportable_change on disabled analog attribute must fail with TooShort.
        let truncated = &encoded[..encoded.len() - 1];
        assert_eq!(
            parse_zcl_configure_reporting(truncated),
            Err(ApsZclError::TooShort)
        );
    }

    #[test]
    fn single_monotonic_aps_counter_and_zcl_tsn_across_host_and_shaper() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        host.register_group(0x1001, [0x2001, 0x2002]);

        // 1. Groupcast (uses shaper's alloc_zcl_tsn + alloc_aps_counter)
        host.command_light_on_off(0x2001, true, 0);
        host.command_light_on_off(0x2002, true, 1_000);
        // 2. Unicast (uses shaper's alloc_zcl_tsn + alloc_aps_counter)
        host.command_light_on_off(0x3001, true, 2_000);

        let frames = host.tick(100_000);
        assert_eq!(frames.len(), 2);

        let extract_aps_zcl = |raw: &[u8]| -> (u8, u8) {
            let sp = decode_spinel_frame(raw).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
            let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
            let (zcl, _) = ZclHeader::parse(&nwk.payload[aps_len..]).unwrap();
            (aps.aps_counter, zcl.tsn)
        };

        let (aps1, tsn1) = extract_aps_zcl(&frames[0]);
        let (aps2, tsn2) = extract_aps_zcl(&frames[1]);
        assert_ne!(aps1, aps2);
        assert_ne!(tsn1, tsn2);
        assert_eq!([aps1, aps2].into_iter().min().unwrap(), 1);
        assert_eq!([aps1, aps2].into_iter().max().unwrap(), 2);
        assert_eq!([tsn1, tsn2].into_iter().min().unwrap(), 1);
        assert_eq!([tsn1, tsn2].into_iter().max().unwrap(), 2);

        // 3. Transport-Key also shares the same monotonic APS counter -> gets 3!
        let tk_raw = host
            .build_transport_key_spinel(0x4001, DEVICE_IEEE, 1, &ZIGBEE_ALLIANCE_09_KEY)
            .unwrap();
        let tk_sp = decode_spinel_frame(&tk_raw).unwrap();
        let tk_mac = parse_frame(tk_sp.payload).unwrap();
        let (_, nwk_len) = NwkHeader::parse(tk_mac.payload).unwrap();
        let (tk_aps, _, _) =
            parse_transport_key_aps(&tk_mac.payload[nwk_len..], &ZIGBEE_ALLIANCE_09_KEY, None)
                .unwrap();
        assert_eq!(tk_aps.aps_counter, 3);
    }

    #[test]
    fn broadcast_token_bucket_handles_huge_elapsed_without_u32_truncation() {
        let mut bucket = BroadcastTokenBucket::new(1, 2);
        assert!(bucket.try_acquire(0));
        assert!(bucket.try_acquire(0));
        assert!(!bucket.try_acquire(0));

        // 1u64 << 32 would truncate to 0 under `as u32` without clamping!
        let huge_now = 1u64 << 32;
        assert_eq!(bucket.available_tokens(huge_now), 2);
        assert!(bucket.try_acquire(huge_now));
    }

    #[test]
    fn aes_mmo_hash_handles_8192_bytes_and_above_per_annex_b6() {
        // 8192 bytes -> bit_len = 65536 = 0x1_0000 (previously wrapped to 0 as u16!).
        let data_8192 = vec![0xA5u8; 8192];
        let hash_8192 = aes_mmo_hash(&data_8192);
        assert_ne!(hash_8192, aes_mmo_hash(&[]));

        // Verify against explicit Annex B.6 block-by-block padding for 8192 bytes:
        // 8192 data bytes + 0x80 + 9 zero bytes (8202 % 16 == 10) + 0x00010000u32 BE + [0, 0] = 8208 bytes.
        let mut expected_padded = data_8192.clone();
        expected_padded.push(0x80);
        expected_padded.extend_from_slice(&[0x00; 9]);
        expected_padded.extend_from_slice(&(65_536u32).to_be_bytes());
        expected_padded.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(expected_padded.len(), 8208);

        let mut ref_hash = [0u8; 16];
        for chunk in expected_padded.chunks_exact(16) {
            let aes = ieee802154_core::aes_ccm::Aes128::new(&ref_hash);
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            let mut enc = block;
            aes.encrypt_block(&mut enc);
            for i in 0..16 {
                ref_hash[i] = enc[i] ^ block[i];
            }
        }
        assert_eq!(hash_8192, ref_hash);

        // Also check 8200 bytes (crosses block boundary in the >= 0x1_0000 branch).
        let data_8200 = vec![0x5Au8; 8200];
        assert_ne!(aes_mmo_hash(&data_8200), hash_8192);
    }

    #[test]
    fn transport_key_parse_rejects_non_standard_nwk_key_type() {
        let cmd = TransportKeyCommand {
            network_key: TEST_NWK_KEY,
            key_seq_num: 0,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let mut bytes = cmd.encode();
        bytes[1] = 0x04; // Not TRANSPORT_KEY_TYPE_STANDARD_NWK (0x01)
        assert_eq!(
            TransportKeyCommand::parse(&bytes),
            Err(ApsZclError::InvalidCommand(0x04))
        );
    }

    #[test]
    fn aps_header_parse_rejects_extended_header() {
        let hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x22, true);
        let mut bytes = hdr.encode();
        bytes[0] |= 1 << 7; // Set extended_header bit
        assert_eq!(
            ApsHeader::parse(&bytes),
            Err(ApsZclError::UnsupportedExtendedHeader)
        );
    }

    #[test]
    fn multihop_nwk_frame_does_not_corrupt_originator_short_to_ieee_with_relay_ieee() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let relay_short = 0x2222u16;
        let relay_ieee = 0xAAAA_BBBB_CCCC_2222u64;
        let origin_short = 0x5555u16;
        let origin_ieee = DEVICE_IEEE;

        // 1. Register origin's true IEEE via Device_annce (direct or relayed).
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: origin_short,
            ieee_addr: origin_ieee,
            capability: 0b0000_1110,
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            origin_short,
            origin_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &zdo_aps,
        );
        assert!(host.handle_spinel_rx(&annce_rx, 1_000).is_ok());

        // 2. Multi-hop frame: MAC src = relay_short (0x2222), NWK aux.source_ieee = relay_ieee,
        //    NWK header src_addr = origin_short (0x5555), NWK header src_ieee = None.
        let mut rep_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
        rep_aps.extend_from_slice(&build_zcl_report_attributes(
            2,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(true),
            }],
        ));
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: origin_short,
            radius: 10,
            seq_num: 2,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(10, relay_ieee, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &rep_aps, &TEST_NWK_KEY).unwrap();
        let relayed_sp = wrap_raw_nwk_spinel(0x1A62, relay_short, &enc_nwk);
        assert!(host.handle_spinel_rx(&relayed_sp, 2_000).is_ok());

        // 3. Origin later sends a direct frame with extended_nonce = false (no aux.source_ieee),
        //    relying on short_to_ieee[origin_short] == origin_ieee!
        //    If step 2 had overwritten short_to_ieee[origin_short] with relay_ieee, CCM* decrypt fails!
        let direct_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: origin_short,
            radius: 10,
            seq_num: 3,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let direct_aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::NetworkKey,
            extended_nonce: false,
            frame_counter: 20,
            source_ieee: None,
            key_seq_num: Some(0),
        };
        // Build wire bytes with extended_nonce = false and CCM* nonce using origin_ieee.
        let hdr_bytes = direct_hdr.encode();
        let aux_wire = direct_aux.encode_wire();
        let aux_crypto = direct_aux.encode_crypto();
        let mut aad = Vec::new();
        aad.extend_from_slice(&hdr_bytes);
        aad.extend_from_slice(&aux_crypto);
        let nonce = build_zigbee_nonce(origin_ieee, 20, direct_aux.sec_ctrl_crypto());
        let mut ct = rep_aps.clone();
        let mut mic = [0u8; 4];
        ieee802154_core::aes_ccm::ccm_star_encrypt(
            &TEST_NWK_KEY,
            &nonce,
            &aad,
            &mut ct,
            ieee802154_core::aes_ccm::SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();
        let mut direct_nwk = Vec::new();
        direct_nwk.extend_from_slice(&hdr_bytes);
        direct_nwk.extend_from_slice(&aux_wire);
        direct_nwk.extend_from_slice(&ct);
        direct_nwk.extend_from_slice(&mic);

        let direct_sp = wrap_raw_nwk_spinel(0x1A62, origin_short, &direct_nwk);
        assert!(
            host.handle_spinel_rx(&direct_sp, 3_000).is_ok(),
            "origin_short's IEEE mapping must not be overwritten by relay_ieee"
        );
    }

    #[test]
    fn coalescer_resets_window_when_last_pending_command_is_cancelled() {
        let mut shaper = StormShaper::new(StormShaperConfig::default()); // 100 ms window
        shaper.register_group(0x1001, [0x2001, 0x2002]);
        shaper.update_light_state(0x3001, false);

        // t = 0: enqueue ON for 0x3001 (starts window at 0), then cancel it at t = 10 ms.
        assert!(shaper.enqueue_light_on_off(0x3001, true, 0));
        assert!(!shaper.enqueue_light_on_off(0x3001, false, 10_000));

        // t = 95 ms: enqueue 0x2001 OFF. Because the window was reset when pending_on_off emptied,
        // the new window MUST start at 95 ms (not expire prematurely at 100 ms!).
        assert!(shaper.enqueue_light_on_off(0x2001, false, 95_000));
        assert!(
            shaper.tick(100_000).is_empty(),
            "coalescer must not flush prematurely using stale window start"
        );

        // t = 120 ms: enqueue 0x2002 OFF inside the fresh [95 ms, 195 ms] window -> coalesces!
        assert!(shaper.enqueue_light_on_off(0x2002, false, 120_000));
        let out = shaper.tick(195_000);
        assert_eq!(
            out,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: false,
            }]
        );
    }

    #[test]
    fn cluster_specific_zcl_parsers_reject_global_frame_type() {
        // Global command 0x00 (ReadAttributes) must NOT parse as OnOff::Off or Groups::AddGroup.
        let mut global_00 = ZclHeader::global_cmd(1, 0x00).encode();
        global_00.extend_from_slice(&[0x01, 0x00, 0x00]); // extra bytes matching AddGroup min len
        assert_eq!(
            parse_zcl_on_off(&global_00),
            Err(ApsZclError::InvalidFrameControl)
        );
        assert_eq!(
            parse_zcl_add_group(&global_00),
            Err(ApsZclError::InvalidFrameControl)
        );

        // Global command 0x04 (WriteAttributesResponse) must NOT parse as MoveToLevelWithOnOff.
        let mut global_04 = ZclHeader::global_cmd(2, 0x04).encode();
        global_04.extend_from_slice(&[0x80, 0x0A, 0x00]);
        assert_eq!(
            parse_zcl_move_to_level_with_on_off(&global_04),
            Err(ApsZclError::InvalidFrameControl)
        );
    }

    #[test]
    fn cached_zigbee_alliance_09_ktk_matches_derive_key_transport_key() {
        let derived = crate::aps_zcl::derive_key_transport_key(&ZIGBEE_ALLIANCE_09_KEY);
        assert_eq!(*zigbee_alliance_09_key_transport_key(), derived);
        // Second call hits cache and matches identically.
        assert_eq!(*zigbee_alliance_09_key_transport_key(), derived);
    }

    #[test]
    fn streaming_aes_mmo_hash_matches_reference_across_block_boundaries() {
        fn ref_aes_mmo_hash(data: &[u8]) -> [u8; 16] {
            let bit_len = (data.len() as u64) * 8;
            let mut padded = Vec::with_capacity(data.len() + 22);
            padded.extend_from_slice(data);
            padded.push(0x80);
            if bit_len < 0x1_0000 {
                while padded.len() % 16 != 14 {
                    padded.push(0x00);
                }
                padded.extend_from_slice(&(bit_len as u16).to_be_bytes());
            } else {
                while padded.len() % 16 != 10 {
                    padded.push(0x00);
                }
                padded.extend_from_slice(&(bit_len as u32).to_be_bytes());
                padded.extend_from_slice(&[0x00, 0x00]);
            }
            let mut hash = [0u8; 16];
            for chunk in padded.chunks_exact(16) {
                let aes = ieee802154_core::aes_ccm::Aes128::new(&hash);
                let mut block = [0u8; 16];
                block.copy_from_slice(chunk);
                let mut enc = block;
                aes.encrypt_block(&mut enc);
                for i in 0..16 {
                    hash[i] = enc[i] ^ block[i];
                }
            }
            hash
        }

        for len in [
            0usize, 1, 13, 14, 15, 16, 17, 32, 8191, 8192, 8201, 8202, 8208,
        ] {
            let data: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
                .collect();
            assert_eq!(
                aes_mmo_hash(&data),
                ref_aes_mmo_hash(&data),
                "mismatch at length {len}"
            );
        }
    }

    #[test]
    fn compact_unicast_nonce_saves_eight_bytes_and_decrypts_cleanly() {
        // 1. Default config (compact_unicast_nonce = false): emits 14-byte NWK aux header.
        let cfg_std = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        assert!(!cfg_std.compact_unicast_nonce);
        let mut host_std = ZigbeeHost::new(cfg_std);

        // 2. Compact config (compact_unicast_nonce = true): emits 6-byte NWK aux header
        //    once the destination's IEEE address is known.
        let mut cfg_cmp = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg_cmp.compact_unicast_nonce = true;
        let mut host_cmp = ZigbeeHost::new(cfg_cmp);

        // Register 0x5555's IEEE via Device_annce on both hosts.
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: 0x5555,
            ieee_addr: DEVICE_IEEE,
            capability: 0b0000_1110,
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &zdo_aps,
        );
        host_std.handle_spinel_rx(&annce_rx, 1_000).unwrap();
        host_cmp.handle_spinel_rx(&annce_rx, 1_000).unwrap();

        // Send identical unicast OnOff::On to 0x5555 on both hosts.
        host_std.command_light_on_off(0x5555, true, 10_000);
        host_cmp.command_light_on_off(0x5555, true, 10_000);
        let std_frames = host_std.tick(120_000);
        let cmp_frames = host_cmp.tick(120_000);
        assert_eq!(std_frames.len(), 1);
        assert_eq!(cmp_frames.len(), 1);

        let std_mac = parse_frame(decode_spinel_frame(&std_frames[0]).unwrap().payload).unwrap();
        let cmp_mac = parse_frame(decode_spinel_frame(&cmp_frames[0]).unwrap().payload).unwrap();

        // Compact frame saves exactly 8 bytes on the wire (256 us RF airtime)!
        assert_eq!(cmp_mac.payload.len() + 8, std_mac.payload.len());

        // Receiver decrypts compact frame cleanly using coordinator's IEEE address as fallback.
        let dec_std = decrypt_nwk_frame(std_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let dec_cmp = decrypt_nwk_frame(cmp_mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        assert!(dec_std.aux_sec.unwrap().extended_nonce);
        assert!(!dec_cmp.aux_sec.unwrap().extended_nonce);
        assert_eq!(dec_cmp.aux_sec.unwrap().source_ieee, None);
        assert_eq!(dec_cmp.payload, dec_std.payload);

        // Unknown device (not in short_to_ieee) still uses full 14-byte extended nonce.
        host_cmp.command_light_on_off(0x6666, true, 200_000);
        let unk_frames = host_cmp.tick(310_000);
        assert_eq!(unk_frames.len(), 1);
        let unk_mac = parse_frame(decode_spinel_frame(&unk_frames[0]).unwrap().payload).unwrap();
        let dec_unk = decrypt_nwk_frame(unk_mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert!(dec_unk.aux_sec.unwrap().extended_nonce);
        assert_eq!(dec_unk.aux_sec.unwrap().source_ieee, Some(COORD_IEEE));
    }

    #[test]
    fn storm_shaper_group_reregister_cleans_stale_reverse_index() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002, 0x2003]);
        // Re-register group 0x1001 without 0x2001 and 0x2002, replacing with 0x2004/0x2005.
        shaper.register_group(0x1001, [0x2004, 0x2005]);

        // Commanding old members 0x2001 + 0x2002 must NOT coalesce into 0x1001!
        assert!(shaper.enqueue_light_on_off(0x2001, false, 0));
        assert!(shaper.enqueue_light_on_off(0x2002, false, 1_000));
        let out = shaper.tick(100_000);
        assert_eq!(shaper.stats().coalesced_groupcasts, 0);
        assert_eq!(out.len(), 1); // 1 paced unicast emitted; second waits 20ms pacing
        assert!(matches!(out[0], ScheduledTx::Unicast(_)));

        // Commanding new members 0x2004 + 0x2005 DOES coalesce into 0x1001!
        assert!(shaper.enqueue_light_on_off(0x2004, true, 200_000));
        assert!(shaper.enqueue_light_on_off(0x2005, true, 201_000));
        let out2 = shaper.tick(300_000);
        assert!(out2.iter().any(|t| {
            matches!(
                t,
                ScheduledTx::GroupcastOnOff {
                    group_id: 0x1001,
                    on: true
                }
            )
        }));
    }

    #[test]
    fn zero_alloc_nwk_into_and_source_route_borrowed_relays_match_wire_format() {
        let aes = ieee802154_core::aes_ccm::Aes128::new(&TEST_NWK_KEY);
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x4567,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: 12,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: Some(SourceRouteSubframe {
                relay_index: 1,
                relays: vec![0x1000, 0x2000],
            }),
        };
        let aux = NwkAuxSecHeader::network_key(77, COORD_IEEE, 0);
        let plaintext = b"aps-payload-for-source-routed-unicast";

        let expected = encrypt_nwk_frame(&hdr, &aux, plaintext, &TEST_NWK_KEY).unwrap();
        let with_cipher = encrypt_nwk_frame_with_cipher(&hdr, &aux, plaintext, &aes).unwrap();
        assert_eq!(with_cipher, expected);

        let mut stack_out = [0u8; MAX_PSDU_LEN];
        let stack_len =
            encrypt_nwk_frame_into(&hdr, &aux, plaintext, &aes, &mut stack_out).unwrap();
        assert_eq!(&stack_out[..stack_len], expected.as_slice());

        let mut dec_buf = [0u8; MAX_PSDU_LEN];
        let (dec_hdr, dec_aux, dec_len) =
            decrypt_nwk_frame_into(&stack_out[..stack_len], &aes, None, &mut dec_buf).unwrap();
        assert_eq!(dec_hdr.source_route, hdr.source_route);
        assert_eq!(dec_aux, Some(aux));
        assert_eq!(&dec_buf[..dec_len], plaintext);
    }

    #[test]
    fn small_group_list_inline_heap_spill_and_removal() {
        use crate::storm_shaper::SmallGroupList;

        assert_eq!(
            std::mem::size_of::<SmallGroupList>(),
            std::mem::size_of::<Vec<u16>>()
        );

        let mut list = SmallGroupList::default();
        assert!(list.is_empty());
        assert_eq!(list.as_slice(), &[]);

        // Up to 4 elements remain inline with zero heap allocation.
        for gid in [0x1001, 0x1002, 0x1003, 0x1004] {
            list.push(gid);
        }
        assert!(matches!(list, SmallGroupList::Inline { len: 4, .. }));
        assert_eq!(list.as_slice(), &[0x1001, 0x1002, 0x1003, 0x1004]);

        // 5th element spills to Heap.
        list.push(0x1005);
        assert!(matches!(list, SmallGroupList::Heap(_)));
        assert_eq!(list.as_slice(), &[0x1001, 0x1002, 0x1003, 0x1004, 0x1005]);

        // 6th element stays on Heap.
        list.push(0x1006);
        assert!(matches!(list, SmallGroupList::Heap(_)));
        assert_eq!(
            list.as_slice(),
            &[0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1006]
        );

        // Removing 1 element keeps 5 on Heap.
        list.retain_not(0x1003);
        assert!(matches!(list, SmallGroupList::Heap(_)));
        assert_eq!(list.as_slice(), &[0x1001, 0x1002, 0x1004, 0x1005, 0x1006]);

        // Removing another shrinks back to Inline (len == 4).
        list.retain_not(0x1001);
        assert!(matches!(list, SmallGroupList::Inline { len: 4, .. }));
        assert_eq!(list.as_slice(), &[0x1002, 0x1004, 0x1005, 0x1006]);

        // Removing remaining elements empties the inline list.
        for gid in [0x1002, 0x1004, 0x1005, 0x1006] {
            list.retain_not(gid);
        }
        assert!(list.is_empty());
        assert_eq!(list.as_slice(), &[]);
    }

    #[test]
    fn storm_shaper_full_group_fast_path_and_partial_two_pointer_coalescing() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        // Group A (0x1001): 4 bulbs; Group B (0x1002): 3 bulbs.
        shaper.register_group(0x1001, [0x2004, 0x2002, 0x2001, 0x2003, 0x2002]);
        shaper.register_group(0x1002, [0x3003, 0x3001, 0x3002]);

        // 1. O(1) full-group fast path: all 4 members of 0x1001 targeted ON.
        for addr in [0x2003, 0x2001, 0x2004, 0x2002] {
            assert!(shaper.enqueue_light_on_off(addr, true, 0));
        }
        let out = shaper.tick(100_000);
        assert_eq!(
            out,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: true
            }]
        );
        assert_eq!(shaper.queued_unicast_count(), 0);
        assert_eq!(shaper.stats().coalesced_groupcasts, 1);
        assert_eq!(shaper.stats().coalesced_commands_saved, 3);

        // 2. Partial group safety check: 0x3001 & 0x3002 targeted OFF, 0x3003 is UNKNOWN -> UNSAFE!
        //    Must NOT coalesce; falls back to deterministic sorted unicasts (0x3001 first, then 0x3002).
        assert!(shaper.enqueue_light_on_off(0x3002, false, 200_000));
        assert!(shaper.enqueue_light_on_off(0x3001, false, 201_000));
        let out2 = shaper.tick(300_000);
        assert_eq!(out2.len(), 1);
        match &out2[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x3001),
            other => panic!("expected sorted unicast 0x3001, got {:?}", other),
        }
        let out2b = shaper.tick(320_000);
        assert_eq!(out2b.len(), 1);
        match &out2b[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x3002),
            other => panic!("expected sorted unicast 0x3002, got {:?}", other),
        }
        assert_eq!(shaper.stats().coalesced_groupcasts, 1);

        // 3. Partial group + extra ungrouped bulbs (two-pointer safety check + two-pointer difference):
        //    Mark 0x3003 known OFF, then command 0x3002, 0x3001, plus ungrouped 0x4005 and 0x4001 OFF.
        shaper.update_light_state(0x3003, false);
        for addr in [0x4005, 0x3002, 0x4001, 0x3001] {
            assert!(shaper.enqueue_light_on_off(addr, false, 400_000));
        }
        let out3 = shaper.tick(500_000);
        // Should emit Groupcast 0x1002 OFF + first deterministic sorted leftover unicast (0x4001).
        assert_eq!(out3.len(), 2);
        assert_eq!(
            out3[0],
            ScheduledTx::GroupcastOnOff {
                group_id: 0x1002,
                on: false
            }
        );
        match &out3[1] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x4001),
            other => panic!("expected sorted leftover unicast 0x4001, got {:?}", other),
        }
        let out3b = shaper.tick(520_000);
        assert_eq!(out3b.len(), 1);
        match &out3b[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x4005),
            other => panic!("expected sorted leftover unicast 0x4005, got {:?}", other),
        }
        assert_eq!(shaper.stats().coalesced_groupcasts, 2);
    }

    #[test]
    fn storm_shaper_tick_into_reuses_buffer_across_ticks() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002]);

        let mut buf: Vec<ScheduledTx> = Vec::with_capacity(8);
        let initial_ptr = buf.as_ptr();
        let initial_cap = buf.capacity();

        // First burst -> groupcast appended into `buf`.
        shaper.enqueue_light_on_off(0x2001, false, 0);
        shaper.enqueue_light_on_off(0x2002, false, 1_000);
        buf.clear();
        shaper.tick_into(100_000, &mut buf);
        assert_eq!(
            buf,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: false
            }]
        );
        assert_eq!(buf.as_ptr(), initial_ptr);
        assert_eq!(buf.capacity(), initial_cap);

        // Second burst -> reuses the exact same backing allocation.
        shaper.enqueue_light_on_off(0x2001, true, 200_000);
        shaper.enqueue_light_on_off(0x2002, true, 201_000);
        buf.clear();
        shaper.tick_into(300_000, &mut buf);
        assert_eq!(
            buf,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: true
            }]
        );
        assert_eq!(buf.as_ptr(), initial_ptr);
        assert_eq!(buf.capacity(), initial_cap);
    }
}
