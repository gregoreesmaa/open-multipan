// SPDX-License-Identifier: MIT OR Apache-2.0
//! Realistic simulated COTS IEEE 802.15.4 devices and OpenThread host stack:
//! - [`SimZigbeeBulb`]: IKEA Zigbee PRO bulb with real NWK AES-128-CCM* decryption,
//!   APS/ZCL `OnOff` state machine, MAC Imm-Ack (192 us), and encrypted APS ACK.
//! - [`SimThreadNode`]: Thread/Matter KAJPLATS device with real IEEE 802.15.4-2015
//!   AES-128-CCM* frames, Enh-Ack verification, CSL IE parsing, and strict 192 us turnaround.
//! - [`SimSleepyDevice`]: Sleepy End Device issuing MAC Data Requests (`0x04`) and verifying
//!   exact `frame_pending` (FPB) bit and 192 us turnaround in the RCP's ACK.
//! - [`SimThreadHost`]: Simulated OpenThread host (`otbr-agent`) speaking Spinel `IID 0`.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

/// Tiny zero-dependency FxHash hasher for internal `u64`-keyed anti-replay tables.
#[derive(Clone, Copy, Debug, Default)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn add(&mut self, i: u64) {
        self.hash = (self.hash.rotate_left(5) ^ i).wrapping_mul(FX_HASH_K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let chunk = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.add(chunk);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let chunk = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            self.add(u64::from(chunk));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let chunk = u16::from_ne_bytes([bytes[0], bytes[1]]);
            self.add(u64::from(chunk));
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add(u64::from(b));
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }
}

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

use ieee802154_core::aes_ccm::{
    build_nonce, ccm_star_decrypt_with_cipher, ccm_star_encrypt_with_cipher, Aes128, SecurityLevel,
};
use ieee802154_core::crc::ieee802154_fcs;
use ieee802154_core::frame::{
    build_enh_ack_with_cipher, build_frame, build_imm_ack, parse_frame, Addr, AddrMode,
    AuxSecurityHeader, CslIe, EnhAckParams, EnhAckSecurity, FrameBuilder, FrameControl, FrameType,
    FrameVersion, KeyIdentifier, ParsedFrame, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelError, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_aps_ack, build_zcl_read_attributes_response, parse_zcl_on_off, parse_zcl_read_attributes,
    ReadAttributeStatusRecord, ZclValue, ZCL_ATTR_ON_OFF, ZCL_STATUS_SUCCESS,
};
use zigbee_host::{
    decrypt_nwk_frame_with_cipher, encrypt_nwk_frame_with_cipher, ApsDeliveryMode, ApsHeader,
    NwkAuxSecHeader, NwkFrameControl, NwkFrameType, NwkHeader, OnOffCmd, CLUSTER_ON_OFF,
};

use crate::medium::{verify_ack_timing, NodeId, OnAirFrame, ACK_TURNAROUND_US};

/// IEEE 802.15.4 MAC Command ID for Data Request (`0x04`).
pub const MAC_CMD_DATA_REQUEST: u8 = 0x04;

/// A scheduled over-the-air reply returned by a simulated device: `(tx_start_us, frame_bytes)`.
pub type ScheduledAirTx = (u64, Vec<u8>);

/// Builds a real AES-128-CCM* encrypted IEEE 802.15.4-2015 Thread Data frame (with 4-byte MIC
/// and trailing 2-byte IEEE 802.15.4 FCS) using a pre-expanded [`Aes128`] cipher.
#[allow(clippy::too_many_arguments)]
pub fn build_encrypted_thread_frame_with_cipher(
    seq_num: u8,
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
        pan_id_compression: true, // 2015 Ext+Ext with compression=true omits PAN IDs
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

    // Build MHR first with empty payload so we get exact MHR bytes for CCM* AAD.
    let fb_hdr = FrameBuilder {
        fcf,
        seq_num: Some(seq_num),
        dst_pan_id: None,
        dst_addr: Addr::Extended(dst_ext),
        src_pan_id: None,
        src_addr: Addr::Extended(src_ext),
        aux_security: Some(aux),
        header_ies: &[],
        payload: &[],
    };
    let mut hdr_buf = [0u8; MAX_PSDU_LEN];
    let hdr_with_fcs_len = build_frame(&fb_hdr, &mut hdr_buf).expect("valid Thread MHR");
    let mhr_len = hdr_with_fcs_len - 2;
    assert!(
        mhr_len + plaintext.len() + 4 + 2 <= MAX_PSDU_LEN,
        "Thread frame exceeds MAX_PSDU_LEN"
    );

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
    .expect("Thread CCM* encrypt");

    let mut out = Vec::with_capacity(mhr_len + ciphertext.len() + 4 + 2);
    out.extend_from_slice(&hdr_buf[..mhr_len]);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&mic);
    let fcs = ieee802154_fcs(&out);
    out.extend_from_slice(&fcs.to_le_bytes());
    out
}

/// Builds a real AES-128-CCM* encrypted IEEE 802.15.4-2015 Thread Data frame (with 4-byte MIC
/// and trailing 2-byte IEEE 802.15.4 FCS).
#[allow(clippy::too_many_arguments)]
pub fn build_encrypted_thread_frame(
    seq_num: u8,
    dst_ext: u64,
    src_ext: u64,
    key: &[u8; 16],
    key_index: u8,
    frame_counter: u32,
    ack_request: bool,
    plaintext: &[u8],
) -> Vec<u8> {
    let aes = Aes128::new(key);
    build_encrypted_thread_frame_with_cipher(
        seq_num,
        dst_ext,
        src_ext,
        &aes,
        key_index,
        frame_counter,
        ack_request,
        plaintext,
    )
}

/// Verifies MIC and decrypts an already-parsed IEEE 802.15.4-2015 encrypted frame from
/// `sender_ext` using a pre-expanded [`Aes128`] cipher.
pub fn decrypt_parsed_thread_frame(
    raw_frame: &[u8],
    parsed: &ParsedFrame<'_>,
    sender_ext: u64,
    aes: &Aes128,
) -> Result<Vec<u8>, &'static str> {
    let aux = parsed.aux_security.ok_or("missing aux security header")?;
    if aux.sec_level != SecurityLevel::EncMic32 {
        return Err("unsupported security level");
    }
    let fc = aux.frame_counter.ok_or("missing frame counter")?;
    let nonce = build_nonce(sender_ext, fc, aux.sec_level);
    let mut plaintext = parsed.payload.to_vec();
    ccm_star_decrypt_with_cipher(
        aes,
        &nonce,
        &raw_frame[..parsed.mhr_len],
        &mut plaintext,
        parsed.mic,
        aux.sec_level,
    )
    .map_err(|_| "CCM* authentication failed")?;
    Ok(plaintext)
}

/// Verifies MIC and decrypts an IEEE 802.15.4-2015 encrypted frame from `sender_ext`.
pub fn decrypt_thread_frame(
    raw_frame: &[u8],
    sender_ext: u64,
    key: &[u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let parsed = parse_frame(raw_frame).map_err(|_| "parse_frame failed")?;
    let aes = Aes128::new(key);
    decrypt_parsed_thread_frame(raw_frame, &parsed, sender_ext, &aes)
}

/// Simulated IKEA Zigbee PRO light bulb (router/mains-powered) belonging to a Zigbee Group.
#[derive(Clone, Debug)]
pub struct SimZigbeeBulb {
    pub short_addr: u16,
    pub ext_addr: u64,
    pub pan_id: u16,
    pub group_id: u16,
    nwk_key: [u8; 16],
    aes: Aes128,
    pub on: bool,
    /// Fault injection: when `true`, the bulb is physically powered off (wall switch off)
    /// and ignores all frames, sending neither MAC Imm-Ack nor APS ACK.
    pub powered_off: bool,
    /// Fault injection: when `true`, the bulb silently drops the next incoming APS Groupcast
    /// addressed to its group (then clears the flag), simulating a missed unacknowledged broadcast.
    pub drop_next_groupcast: bool,
    mac_seq: u8,
    nwk_seq: u8,
    nwk_fc: u32,
    aps_counter: u8,
    last_rx_fc: FxHashMap<u64, u32>,
    pub rx_frames: u64,
    pub groupcast_rx: u64,
    pub unicast_rx: u64,
    pub imm_acks_sent: u64,
    pub aps_acks_sent: u64,
    pub relayed_frames: u64,
    pub crypto_errors: u64,
    pub replay_drops: u64,
}

impl SimZigbeeBulb {
    /// Creates a new simulated IKEA Zigbee bulb initially powered ON.
    pub fn new(short_addr: u16, pan_id: u16, group_id: u16, nwk_key: [u8; 16]) -> Self {
        Self {
            short_addr,
            ext_addr: 0x000B_57FF_FE00_0000 | (short_addr as u64),
            pan_id,
            group_id,
            nwk_key,
            aes: Aes128::new(&nwk_key),
            on: true,
            powered_off: false,
            drop_next_groupcast: false,
            mac_seq: 1,
            nwk_seq: 1,
            nwk_fc: 1,
            aps_counter: 1,
            last_rx_fc: FxHashMap::default(),
            rx_frames: 0,
            groupcast_rx: 0,
            unicast_rx: 0,
            imm_acks_sent: 0,
            aps_acks_sent: 0,
            relayed_frames: 0,
            crypto_errors: 0,
            replay_drops: 0,
        }
    }

    #[inline]
    pub fn node_id(&self) -> NodeId {
        NodeId::ZigbeeBulb(self.short_addr)
    }

    /// Returns the bulb's current 128-bit Zigbee NWK key.
    #[inline]
    pub fn nwk_key(&self) -> &[u8; 16] {
        &self.nwk_key
    }

    /// Updates the bulb's 128-bit Zigbee NWK key and re-expands its cached AES-128 key schedule atomically.
    #[inline]
    pub fn set_nwk_key(&mut self, nwk_key: [u8; 16]) {
        self.nwk_key = nwk_key;
        self.aes = Aes128::new(&nwk_key);
    }

    /// Processes a completed on-air IEEE 802.15.4 frame, returning any scheduled MAC Imm-Ack
    /// and/or encrypted APS ACK frames.
    pub fn on_air_rx(&mut self, frame: &OnAirFrame) -> Vec<ScheduledAirTx> {
        let Ok(parsed) = parse_frame(&frame.bytes) else {
            return Vec::new();
        };
        self.on_air_rx_parsed(frame, &parsed)
    }

    /// Processes an already-parsed completed on-air IEEE 802.15.4 frame without re-parsing.
    pub fn on_air_rx_parsed(
        &mut self,
        frame: &OnAirFrame,
        parsed: &ParsedFrame<'_>,
    ) -> Vec<ScheduledAirTx> {
        let mut replies = Vec::new();
        if self.powered_off {
            return replies;
        }
        if parsed.prefix.fcf.frame_type != FrameType::Data {
            return replies;
        }
        if parsed.prefix.dst_pan_id != Some(self.pan_id) {
            return replies;
        }

        let is_unicast = parsed.prefix.dst_addr == Addr::Short(self.short_addr);
        let is_broadcast = parsed.prefix.dst_addr == Addr::Short(0xFFFF);
        if !is_unicast && !is_broadcast {
            return replies;
        }

        // Send 5-byte MAC Imm-Ack at exact 192 us turnaround for unicast frames requesting ACK.
        if is_unicast && parsed.prefix.fcf.ack_request {
            if let Some(seq) = parsed.prefix.seq_num {
                let imm_ack = build_imm_ack(seq, false);
                replies.push((
                    frame.tx_end_us.saturating_add(ACK_TURNAROUND_US),
                    imm_ack.to_vec(),
                ));
                self.imm_acks_sent += 1;
            }
        }

        // Decrypt Zigbee PRO NWK frame using pre-expanded AES-128-CCM*.
        let Ok(nwk) = decrypt_nwk_frame_with_cipher(parsed.payload, &self.aes, None) else {
            self.crypto_errors += 1;
            return replies;
        };
        let Some(ref aux) = nwk.aux_sec else {
            self.crypto_errors += 1;
            return replies;
        };
        let sender_key = aux.source_ieee.unwrap_or(nwk.header.src_addr as u64);
        if self
            .last_rx_fc
            .get(&sender_key)
            .is_some_and(|&last| aux.frame_counter <= last)
        {
            self.replay_drops += 1;
            return replies;
        }
        self.last_rx_fc.insert(sender_key, aux.frame_counter);

        // Zigbee PRO Router relay: unicast MAC frame addressed to this router whose NWK
        // destination is the Coordinator (0x0000). Decrement radius, preserve end-to-end
        // `nwk.src_addr`/`nwk.src_ieee`, and re-encrypt hop 2 with this router's 1-hop
        // `aux.source_ieee = self.ext_addr` and frame counter.
        if is_unicast && nwk.header.dst_addr == 0x0000 && nwk.header.radius > 1 {
            let mut relay_hdr = nwk.header.clone();
            relay_hdr.radius -= 1;
            let relay_aux = NwkAuxSecHeader::network_key(self.nwk_fc, self.ext_addr, 0);
            self.nwk_fc = self
                .nwk_fc
                .checked_add(1)
                .expect("frame counter exhausted; rekey required");
            if let Ok(enc_nwk) =
                encrypt_nwk_frame_with_cipher(&relay_hdr, &relay_aux, &nwk.payload, &self.aes)
            {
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
                    seq_num: Some(self.mac_seq),
                    dst_pan_id: Some(self.pan_id),
                    dst_addr: Addr::Short(0x0000),
                    src_pan_id: None,
                    src_addr: Addr::Short(self.short_addr),
                    aux_security: None,
                    header_ies: &[],
                    payload: &enc_nwk,
                };
                self.mac_seq = self.mac_seq.wrapping_add(1);
                let mut psdu = [0u8; MAX_PSDU_LEN];
                if let Ok(n) = build_frame(&mac_fb, &mut psdu) {
                    // Schedule hop-2 relay after hop-1 MAC Imm-Ack clears the medium.
                    replies.push((frame.tx_end_us.saturating_add(1_500), psdu[..n].to_vec()));
                    self.relayed_frames += 1;
                }
            }
            return replies;
        }

        if nwk.header.frame_ctrl.frame_type != NwkFrameType::Data {
            return replies;
        }

        let Ok((aps, aps_len)) = ApsHeader::parse(&nwk.payload) else {
            return replies;
        };

        let addressed_to_me = match aps.delivery_mode {
            ApsDeliveryMode::Group => aps.group_id == Some(self.group_id),
            ApsDeliveryMode::Unicast => nwk.header.dst_addr == self.short_addr,
            ApsDeliveryMode::Broadcast => true,
        };
        if !addressed_to_me {
            return replies;
        }

        if aps.delivery_mode == ApsDeliveryMode::Group && self.drop_next_groupcast {
            self.drop_next_groupcast = false;
            return replies;
        }

        self.rx_frames += 1;
        if aps.delivery_mode == ApsDeliveryMode::Group {
            self.groupcast_rx += 1;
        } else {
            self.unicast_rx += 1;
        }

        // Execute ZCL OnOff cluster state machine (On/Off/Toggle + ReadAttributes).
        let mut read_attr_rsp_zcl: Option<Vec<u8>> = None;
        if aps.cluster_id == Some(CLUSTER_ON_OFF) {
            if let Ok((_zcl_hdr, cmd)) = parse_zcl_on_off(&nwk.payload[aps_len..]) {
                match cmd {
                    OnOffCmd::Off => self.on = false,
                    OnOffCmd::On => self.on = true,
                    OnOffCmd::Toggle => self.on = !self.on,
                }
            } else if let Ok((zcl_hdr, attr_ids)) =
                parse_zcl_read_attributes(&nwk.payload[aps_len..])
            {
                if attr_ids.contains(&ZCL_ATTR_ON_OFF) {
                    read_attr_rsp_zcl = Some(build_zcl_read_attributes_response(
                        zcl_hdr.tsn,
                        &[ReadAttributeStatusRecord {
                            attr_id: ZCL_ATTR_ON_OFF,
                            status: ZCL_STATUS_SUCCESS,
                            value: Some(ZclValue::Bool(self.on)),
                        }],
                    ));
                }
            }
        }

        // If unicast with APS ACK requested, emit an encrypted NWK + APS ACK back to coordinator.
        if is_unicast && aps.ack_request {
            let aps_ack_bytes = build_aps_ack(&aps);
            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::data_secured(),
                dst_addr: 0x0000,
                src_addr: self.short_addr,
                radius: 10,
                seq_num: self.nwk_seq,
                dst_ieee: None,
                src_ieee: None,
                multicast_ctrl: None,
                source_route: None,
            };
            self.nwk_seq = self.nwk_seq.wrapping_add(1);
            let aux = NwkAuxSecHeader::network_key(self.nwk_fc, self.ext_addr, 0);
            self.nwk_fc = self
                .nwk_fc
                .checked_add(1)
                .expect("frame counter exhausted; rekey required");

            if let Ok(enc_nwk) =
                encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, &aps_ack_bytes, &self.aes)
            {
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
                    seq_num: Some(self.mac_seq),
                    dst_pan_id: Some(self.pan_id),
                    dst_addr: Addr::Short(0x0000),
                    src_pan_id: None,
                    src_addr: Addr::Short(self.short_addr),
                    aux_security: None,
                    header_ies: &[],
                    payload: &enc_nwk,
                };
                self.mac_seq = self.mac_seq.wrapping_add(1);
                let mut psdu = [0u8; MAX_PSDU_LEN];
                if let Ok(n) = build_frame(&mac_fb, &mut psdu) {
                    // Schedule APS ACK after MAC Imm-Ack clears the medium.
                    replies.push((frame.tx_end_us.saturating_add(2_000), psdu[..n].to_vec()));
                    self.aps_acks_sent += 1;
                }
            }
        }

        // If a ZCL ReadAttributes(OnOff) arrived, emit encrypted ReadAttributesResponse.
        if let Some(zcl_rsp) = read_attr_rsp_zcl {
            let aps_cnt = self.aps_counter;
            self.aps_counter = self.aps_counter.wrapping_add(1);
            let mut aps_bytes = ApsHeader::unicast_ha(
                aps.src_endpoint.unwrap_or(1),
                aps.dst_endpoint.unwrap_or(1),
                CLUSTER_ON_OFF,
                aps_cnt,
                false,
            )
            .encode();
            aps_bytes.extend_from_slice(&zcl_rsp);

            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::data_secured(),
                dst_addr: 0x0000,
                src_addr: self.short_addr,
                radius: 10,
                seq_num: self.nwk_seq,
                dst_ieee: None,
                src_ieee: None,
                multicast_ctrl: None,
                source_route: None,
            };
            self.nwk_seq = self.nwk_seq.wrapping_add(1);
            let aux = NwkAuxSecHeader::network_key(self.nwk_fc, self.ext_addr, 0);
            self.nwk_fc = self
                .nwk_fc
                .checked_add(1)
                .expect("frame counter exhausted; rekey required");

            if let Ok(enc_nwk) =
                encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, &aps_bytes, &self.aes)
            {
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
                    seq_num: Some(self.mac_seq),
                    dst_pan_id: Some(self.pan_id),
                    dst_addr: Addr::Short(0x0000),
                    src_pan_id: None,
                    src_addr: Addr::Short(self.short_addr),
                    aux_security: None,
                    header_ies: &[],
                    payload: &enc_nwk,
                };
                self.mac_seq = self.mac_seq.wrapping_add(1);
                let mut psdu = [0u8; MAX_PSDU_LEN];
                if let Ok(n) = build_frame(&mac_fb, &mut psdu) {
                    // Schedule after MAC Imm-Ack (+192 us) and APS ACK (+2000 us) clear the air.
                    replies.push((frame.tx_end_us.saturating_add(5_500), psdu[..n].to_vec()));
                }
            }
        }

        replies
    }
}

/// Simulated Thread KAJPLATS/Matter device speaking IEEE 802.15.4-2015 AES-128-CCM*.
#[derive(Clone, Debug)]
pub struct SimThreadNode {
    pub short_addr: u16,
    pub ext_addr: u64,
    pub pan_id: u16,
    pub coord_ext_addr: u64,
    key: [u8; 16],
    aes: Aes128,
    pub key_index: u8,
    pub on: bool,
    frame_counter: u32,
    mac_seq: u8,
    pending_ack: Option<(u8, u64)>,
    last_rx_fc: Option<u32>,
    pub rx_commands: u64,
    pub enh_acks_sent: u64,
    pub enh_acks_verified: u64,
    pub csl_ies_parsed: u64,
    pub last_csl_ie: Option<CslIe>,
    pub last_ack_tx_start_us: Option<u64>,
    pub ack_timing_errors: u64,
    pub crypto_errors: u64,
    pub replay_drops: u64,
}

impl SimThreadNode {
    /// Creates a new simulated Thread KAJPLATS/Matter light initially powered ON.
    pub fn new(
        short_addr: u16,
        ext_addr: u64,
        pan_id: u16,
        coord_ext_addr: u64,
        key: [u8; 16],
        key_index: u8,
    ) -> Self {
        Self {
            short_addr,
            ext_addr,
            pan_id,
            coord_ext_addr,
            key,
            aes: Aes128::new(&key),
            key_index,
            on: true,
            frame_counter: 100,
            mac_seq: 1,
            pending_ack: None,
            last_rx_fc: None,
            rx_commands: 0,
            enh_acks_sent: 0,
            enh_acks_verified: 0,
            csl_ies_parsed: 0,
            last_csl_ie: None,
            last_ack_tx_start_us: None,
            ack_timing_errors: 0,
            crypto_errors: 0,
            replay_drops: 0,
        }
    }

    #[inline]
    pub fn node_id(&self) -> NodeId {
        NodeId::ThreadNode(self.ext_addr)
    }

    /// Returns the node's current 128-bit Thread MAC security key.
    #[inline]
    pub fn key(&self) -> &[u8; 16] {
        &self.key
    }

    /// Updates the node's 128-bit Thread MAC security key and re-expands its cached AES-128 key schedule atomically.
    #[inline]
    pub fn set_key(&mut self, key: [u8; 16]) {
        self.key = key;
        self.aes = Aes128::new(&key);
    }

    /// Builds an encrypted IEEE 802.15.4-2015 uplink frame requesting an Enh-Ack from the RCP.
    pub fn build_uplink_frame(&mut self, payload: &[u8]) -> (u8, Vec<u8>) {
        let seq = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        let fc = self.frame_counter;
        self.frame_counter = self
            .frame_counter
            .checked_add(1)
            .expect("frame counter exhausted; rekey required");
        let bytes = build_encrypted_thread_frame_with_cipher(
            seq,
            self.coord_ext_addr,
            self.ext_addr,
            &self.aes,
            self.key_index,
            fc,
            true,
            payload,
        );
        (seq, bytes)
    }

    /// Records that this node just finished transmitting frame `seq` at `tx_end_us` and
    /// expects a 2015 Enh-Ack at `tx_end_us + 192 us`.
    pub fn expect_enh_ack(&mut self, seq: u8, tx_end_us: u64) {
        self.pending_ack = Some((seq, tx_end_us));
    }

    /// Processes a completed on-air IEEE 802.15.4 frame.
    pub fn on_air_rx(&mut self, frame: &OnAirFrame) -> Vec<ScheduledAirTx> {
        let Ok(parsed) = parse_frame(&frame.bytes) else {
            return Vec::new();
        };
        self.on_air_rx_parsed(frame, &parsed)
    }

    /// Processes an already-parsed completed on-air IEEE 802.15.4 frame without re-parsing.
    pub fn on_air_rx_parsed(
        &mut self,
        frame: &OnAirFrame,
        parsed: &ParsedFrame<'_>,
    ) -> Vec<ScheduledAirTx> {
        let mut replies = Vec::new();

        // 1. Incoming IEEE 802.15.4-2015 Enh-Ack from the RCP for our uplink frame.
        if parsed.prefix.fcf.frame_type == FrameType::Ack
            && parsed.prefix.fcf.frame_version == FrameVersion::Ieee2015
            && parsed.prefix.dst_addr == Addr::Extended(self.ext_addr)
        {
            if let Some((expected_seq, req_tx_end_us)) = self.pending_ack {
                if parsed.prefix.seq_num == Some(expected_seq) {
                    self.pending_ack = None;
                    if verify_ack_timing(req_tx_end_us, frame.tx_start_us).is_err() {
                        self.ack_timing_errors += 1;
                        return replies;
                    }
                    // Verify real AES-128-CCM* MIC on the Enh-Ack and enforce monotonic frame counter.
                    match decrypt_parsed_thread_frame(
                        &frame.bytes,
                        parsed,
                        self.coord_ext_addr,
                        &self.aes,
                    ) {
                        Ok(_) => {
                            if let Some(fc) = parsed.aux_security.and_then(|a| a.frame_counter) {
                                if self.last_rx_fc.is_some_and(|last| fc <= last) {
                                    self.replay_drops += 1;
                                    return replies;
                                }
                                self.last_rx_fc = Some(fc);
                            }
                            self.enh_acks_verified += 1;
                            self.last_ack_tx_start_us = Some(frame.tx_start_us);
                            if let Some(csl) = parsed.csl_ie {
                                self.csl_ies_parsed += 1;
                                self.last_csl_ie = Some(csl);
                            }
                        }
                        Err(_) => {
                            self.crypto_errors += 1;
                        }
                    }
                }
            }
            return replies;
        }

        // 2. Incoming encrypted Thread/Matter Data command addressed to this node.
        if parsed.prefix.fcf.frame_type == FrameType::Data
            && parsed.prefix.fcf.frame_version == FrameVersion::Ieee2015
            && parsed.prefix.dst_addr == Addr::Extended(self.ext_addr)
        {
            match decrypt_parsed_thread_frame(&frame.bytes, parsed, self.coord_ext_addr, &self.aes)
            {
                Ok(plaintext) => {
                    if let Some(fc) = parsed.aux_security.and_then(|a| a.frame_counter) {
                        if self.last_rx_fc.is_some_and(|last| fc <= last) {
                            self.replay_drops += 1;
                            return replies;
                        }
                        self.last_rx_fc = Some(fc);
                    }
                    self.rx_commands += 1;
                    if plaintext == b"MATTER:OFF" {
                        self.on = false;
                    } else if plaintext == b"MATTER:ON" {
                        self.on = true;
                    }

                    if parsed.prefix.fcf.ack_request {
                        if let Some(seq) = parsed.prefix.seq_num {
                            let fc = self.frame_counter;
                            self.frame_counter = self
                                .frame_counter
                                .checked_add(1)
                                .expect("frame counter exhausted; rekey required");
                            let params = EnhAckParams {
                                seq_num: seq,
                                frame_pending: false,
                                dst_pan_id: Some(self.pan_id),
                                dst_addr: Addr::Extended(self.coord_ext_addr),
                                csl_ie: None,
                                security: Some(EnhAckSecurity {
                                    key: self.key,
                                    source_ext_addr: self.ext_addr,
                                    aux_security: AuxSecurityHeader {
                                        sec_level: SecurityLevel::EncMic32,
                                        key_id: KeyIdentifier::KeyIndex(self.key_index),
                                        frame_counter: Some(fc),
                                        asn_in_nonce: false,
                                    },
                                }),
                                payload: &[],
                            };
                            let mut ack_buf = [0u8; MAX_PSDU_LEN];
                            if let Ok(n) =
                                build_enh_ack_with_cipher(&params, Some(&self.aes), &mut ack_buf)
                            {
                                replies.push((
                                    frame.tx_end_us.saturating_add(ACK_TURNAROUND_US),
                                    ack_buf[..n].to_vec(),
                                ));
                                self.enh_acks_sent += 1;
                            }
                        }
                    }
                }
                Err(_) => {
                    self.crypto_errors += 1;
                }
            }
        }

        replies
    }
}

/// Simulated Sleepy End Device (SED) issuing MAC Data Requests (`0x04`) and verifying
/// strict `192 us` ACK turnaround and exact `frame_pending` (FPB) bit.
#[derive(Clone, Debug)]
pub struct SimSleepyDevice {
    pub short_addr: u16,
    pub ext_addr: u64,
    pub pan_id: u16,
    pub coord_short: u16,
    pub coord_ext: u64,
    pub use_2015_enh_ack: bool,
    key: Option<[u8; 16]>,
    aes: Option<Aes128>,
    pub key_index: u8,
    pub expected_fpb: bool,
    mac_seq: u8,
    frame_counter: u32,
    pending_poll: Option<(u8, u64)>,
    last_rx_fc: Option<u32>,
    pub polls_sent: u64,
    pub acks_verified: u64,
    pub last_ack_fpb: Option<bool>,
    pub last_csl_ie: Option<CslIe>,
    pub last_ack_tx_start_us: Option<u64>,
    pub fpb_mismatches: u64,
    pub timing_errors: u64,
    pub crypto_errors: u64,
    pub replay_drops: u64,
}

impl SimSleepyDevice {
    /// Creates a new Sleepy End Device.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        short_addr: u16,
        ext_addr: u64,
        pan_id: u16,
        coord_short: u16,
        coord_ext: u64,
        use_2015_enh_ack: bool,
        key: Option<[u8; 16]>,
        key_index: u8,
        expected_fpb: bool,
    ) -> Self {
        Self {
            short_addr,
            ext_addr,
            pan_id,
            coord_short,
            coord_ext,
            use_2015_enh_ack,
            aes: key.as_ref().map(Aes128::new),
            key,
            key_index,
            expected_fpb,
            mac_seq: 1,
            frame_counter: 1,
            pending_poll: None,
            last_rx_fc: None,
            polls_sent: 0,
            acks_verified: 0,
            last_ack_fpb: None,
            last_csl_ie: None,
            last_ack_tx_start_us: None,
            fpb_mismatches: 0,
            timing_errors: 0,
            crypto_errors: 0,
            replay_drops: 0,
        }
    }

    #[inline]
    pub fn node_id(&self) -> NodeId {
        NodeId::SleepyDevice(self.short_addr)
    }

    /// Returns the device's optional 128-bit IEEE 802.15.4-2015 security key.
    #[inline]
    pub fn key(&self) -> Option<&[u8; 16]> {
        self.key.as_ref()
    }

    /// Updates the device's optional 128-bit security key and re-expands its cached AES-128 key schedule atomically.
    #[inline]
    pub fn set_key(&mut self, key: Option<[u8; 16]>) {
        self.aes = key.as_ref().map(Aes128::new);
        self.key = key;
    }

    /// Builds a MAC Data Request (`0x04`) frame with `ack_request = true`.
    pub fn build_data_request(&mut self) -> (u8, Vec<u8>) {
        let seq = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        self.polls_sent += 1;

        if self.use_2015_enh_ack {
            let fc = self.frame_counter;
            self.frame_counter = self
                .frame_counter
                .checked_add(1)
                .expect("frame counter exhausted; rekey required");
            let fcf = FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: self.aes.is_some(),
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            };
            if let Some(ref aes) = self.aes {
                let aux = AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(self.key_index),
                    frame_counter: Some(fc),
                    asn_in_nonce: false,
                };
                let fb_hdr = FrameBuilder {
                    fcf,
                    seq_num: Some(seq),
                    dst_pan_id: None,
                    dst_addr: Addr::Extended(self.coord_ext),
                    src_pan_id: None,
                    src_addr: Addr::Extended(self.ext_addr),
                    aux_security: Some(aux),
                    header_ies: &[],
                    payload: &[],
                };
                let mut hdr_buf = [0u8; MAX_PSDU_LEN];
                let hdr_with_fcs_len =
                    build_frame(&fb_hdr, &mut hdr_buf).expect("valid 2015 Data Request MHR");
                let mhr_len = hdr_with_fcs_len - 2;
                let mut ciphertext = [MAC_CMD_DATA_REQUEST];
                assert!(
                    mhr_len + ciphertext.len() + 4 + 2 <= MAX_PSDU_LEN,
                    "2015 Data Request exceeds MAX_PSDU_LEN"
                );
                let nonce = build_nonce(self.ext_addr, fc, SecurityLevel::EncMic32);
                let mut mic = [0u8; 4];
                ccm_star_encrypt_with_cipher(
                    aes,
                    &nonce,
                    &hdr_buf[..mhr_len],
                    &mut ciphertext,
                    SecurityLevel::EncMic32,
                    &mut mic,
                )
                .expect("2015 Data Request CCM* encrypt");

                let mut out = Vec::with_capacity(mhr_len + ciphertext.len() + 4 + 2);
                out.extend_from_slice(&hdr_buf[..mhr_len]);
                out.extend_from_slice(&ciphertext);
                out.extend_from_slice(&mic);
                let fcs = ieee802154_fcs(&out);
                out.extend_from_slice(&fcs.to_le_bytes());
                (seq, out)
            } else {
                let fb = FrameBuilder {
                    fcf,
                    seq_num: Some(seq),
                    dst_pan_id: None,
                    dst_addr: Addr::Extended(self.coord_ext),
                    src_pan_id: None,
                    src_addr: Addr::Extended(self.ext_addr),
                    aux_security: None,
                    header_ies: &[],
                    payload: &[MAC_CMD_DATA_REQUEST],
                };
                let mut buf = [0u8; MAX_PSDU_LEN];
                let n = build_frame(&fb, &mut buf).expect("valid unsecured 2015 Data Request");
                (seq, buf[..n].to_vec())
            }
        } else {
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
                dst_pan_id: Some(self.pan_id),
                dst_addr: Addr::Short(self.coord_short),
                src_pan_id: None,
                src_addr: Addr::Short(self.short_addr),
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_DATA_REQUEST],
            };
            let mut buf = [0u8; MAX_PSDU_LEN];
            let n = build_frame(&fb, &mut buf).expect("valid 2006 Data Request");
            (seq, buf[..n].to_vec())
        }
    }

    /// Marks that the Data Request with `seq` finished TX at `tx_end_us`.
    pub fn expect_ack(&mut self, seq: u8, tx_end_us: u64) {
        self.pending_poll = Some((seq, tx_end_us));
    }

    /// Inspects incoming on-air ACK frames, verifying strict 192 us timing, CCM* MIC (for Enh-Ack),
    /// and exact `frame_pending` (FPB) bit.
    pub fn on_air_rx(&mut self, frame: &OnAirFrame) {
        if self.pending_poll.is_none() {
            return;
        }
        let Ok(parsed) = parse_frame(&frame.bytes) else {
            return;
        };
        self.on_air_rx_parsed(frame, &parsed);
    }

    /// Inspects an already-parsed incoming on-air ACK frame without re-parsing.
    pub fn on_air_rx_parsed(&mut self, frame: &OnAirFrame, parsed: &ParsedFrame<'_>) {
        let Some((expected_seq, req_tx_end_us)) = self.pending_poll else {
            return;
        };
        if parsed.prefix.fcf.frame_type != FrameType::Ack {
            return;
        }
        if (parsed.prefix.fcf.frame_version == FrameVersion::Ieee2015) != self.use_2015_enh_ack {
            return;
        }
        if parsed.prefix.seq_num != Some(expected_seq) {
            return;
        }
        if self.use_2015_enh_ack && parsed.prefix.dst_addr != Addr::Extended(self.ext_addr) {
            return;
        }

        self.pending_poll = None;

        if verify_ack_timing(req_tx_end_us, frame.tx_start_us).is_err() {
            self.timing_errors += 1;
            return;
        }

        if self.use_2015_enh_ack {
            if let Some(ref aes) = self.aes {
                if decrypt_parsed_thread_frame(&frame.bytes, parsed, self.coord_ext, aes).is_err() {
                    self.crypto_errors += 1;
                    return;
                }
                if let Some(fc) = parsed.aux_security.and_then(|a| a.frame_counter) {
                    if self.last_rx_fc.is_some_and(|last| fc <= last) {
                        self.replay_drops += 1;
                        return;
                    }
                    self.last_rx_fc = Some(fc);
                }
            }
            self.last_csl_ie = parsed.csl_ie;
        }

        let fpb = parsed.prefix.fcf.frame_pending;
        self.last_ack_fpb = Some(fpb);
        self.last_ack_tx_start_us = Some(frame.tx_start_us);
        if fpb != self.expected_fpb {
            self.fpb_mismatches += 1;
        } else {
            self.acks_verified += 1;
        }
    }
}

/// Events decoded by [`SimThreadHost`] from Spinel `IID 0` RX frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThreadHostEvent {
    /// Received a verified IEEE 802.15.4-2015 Enh-Ack over Spinel `StreamRaw`.
    RxEnhAck {
        seq_num: Option<u8>,
        frame_pending: bool,
    },
    /// Received a verified IEEE 802.15.4 Data/Command frame over Spinel `StreamRaw`.
    RxData { src_addr: Addr, len: usize },
    /// Dropped a Spinel `StreamRaw` frame due to version/MIC/seq/replay failure.
    Dropped { reason: &'static str },
    /// Received a Spinel control/status reply.
    Control {
        cmd: SpinelCmd,
        prop: Option<SpinelProp>,
    },
}

/// Simulated OpenThread Host (`otbr-agent`) speaking Spinel `IID 0` over `DualCdcBridge`.
#[derive(Clone, Debug)]
pub struct SimThreadHost {
    pub pan_id: u16,
    pub short_addr: u16,
    pub ext_addr: u64,
    pub channel: u8,
    key: [u8; 16],
    aes: Aes128,
    pub key_index: u8,
    frame_counter: u32,
    mac_seq: u8,
    spinel_tid: u8,
    pending_tx: [Option<u64>; 256],
    last_rx_fc: FxHashMap<u64, u32>,
    pub rx_stream_raw_count: u64,
    pub rx_enh_ack_count: u64,
    pub rx_data_count: u64,
    pub tx_command_count: u64,
    pub control_reply_count: u64,
    pub crypto_errors: u64,
    pub replay_drops: u64,
}

impl SimThreadHost {
    /// Creates a new simulated OpenThread Border Router host.
    pub fn new(
        pan_id: u16,
        short_addr: u16,
        ext_addr: u64,
        channel: u8,
        key: [u8; 16],
        key_index: u8,
    ) -> Self {
        Self {
            pan_id,
            short_addr,
            ext_addr,
            channel,
            key,
            aes: Aes128::new(&key),
            key_index,
            frame_counter: 1,
            mac_seq: 1,
            spinel_tid: 1,
            pending_tx: [None; 256],
            last_rx_fc: FxHashMap::default(),
            rx_stream_raw_count: 0,
            rx_enh_ack_count: 0,
            rx_data_count: 0,
            tx_command_count: 0,
            control_reply_count: 0,
            crypto_errors: 0,
            replay_drops: 0,
        }
    }

    /// Returns the host's current 128-bit Thread MAC security key.
    #[inline]
    pub fn key(&self) -> &[u8; 16] {
        &self.key
    }

    /// Updates the host's 128-bit Thread MAC security key and re-expands its cached AES-128 key schedule atomically.
    #[inline]
    pub fn set_key(&mut self, key: [u8; 16]) {
        self.key = key;
        self.aes = Aes128::new(&key);
    }

    fn next_tid(&mut self) -> u8 {
        let tid = self.spinel_tid;
        self.spinel_tid = (self.spinel_tid % 15) + 1;
        tid
    }

    fn encode_spinel(
        &mut self,
        cmd: SpinelCmd,
        prop: Option<SpinelProp>,
        payload: &[u8],
    ) -> Vec<u8> {
        let tid = self.next_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Thread, tid),
            cmd,
            prop,
            payload,
        };
        let mut buf = [0u8; 256];
        let n = encode_spinel_frame(&frame, &mut buf).expect("Spinel encode");
        buf[..n].to_vec()
    }

    /// Emits Spinel `IID 0` initialization frames (`PhyChan`, `Mac154PanId`, `Mac154Saddr`,
    /// `Mac154Laddr`, `MacSrcMatchEnabled`).
    pub fn init_spinel_frames(&mut self) -> Vec<Vec<u8>> {
        let chan = [self.channel];
        let pan = self.pan_id.to_le_bytes();
        let saddr = self.short_addr.to_le_bytes();
        let laddr = self.ext_addr.to_be_bytes();
        vec![
            self.encode_spinel(SpinelCmd::PropValueSet, Some(SpinelProp::PhyChan), &chan),
            self.encode_spinel(SpinelCmd::PropValueSet, Some(SpinelProp::Mac154PanId), &pan),
            self.encode_spinel(
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Saddr),
                &saddr,
            ),
            self.encode_spinel(
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Laddr),
                &laddr,
            ),
            self.encode_spinel(
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacSrcMatchEnabled),
                &[1],
            ),
        ]
    }

    /// Emits a Spinel `IID 0` `PropValueInsert` for a short source-match entry.
    pub fn insert_src_match_short(&mut self, short_addr: u16) -> Vec<u8> {
        self.encode_spinel(
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchShortEntries),
            &short_addr.to_le_bytes(),
        )
    }

    /// Emits a Spinel `IID 0` `PropValueInsert` for an extended source-match entry.
    pub fn insert_src_match_ext(&mut self, ext_addr: u64) -> Vec<u8> {
        self.encode_spinel(
            SpinelCmd::PropValueInsert,
            Some(SpinelProp::MacSrcMatchExtEntries),
            &ext_addr.to_be_bytes(),
        )
    }

    /// Returns the host's next outgoing Thread MAC frame counter.
    #[inline]
    pub fn frame_counter(&self) -> u32 {
        self.frame_counter
    }

    /// Sets the host's next outgoing Thread MAC frame counter.
    #[inline]
    pub fn set_frame_counter(&mut self, fc: u32) {
        self.frame_counter = fc;
    }

    /// Advances the host's outgoing Thread MAC frame counter so it is at least `rcp_fc`,
    /// unifying host pre-encrypted TX frames and RCP Enh-Acks on a single monotonic counter space.
    #[inline]
    pub fn sync_frame_counter(&mut self, rcp_fc: u32) {
        if self.frame_counter < rcp_fc {
            self.frame_counter = rcp_fc;
        }
    }

    /// Emits a Spinel `IID 0` `PropValueSet(RcpMacFrameCounter)` frame
    /// (`[frame_counter: u32 LE, set_if_larger: u8]`) to synchronize the RCP's
    /// Thread MAC frame counter with host-encrypted transmissions.
    pub fn set_rcp_frame_counter_spinel(&mut self, fc: u32, set_if_larger: bool) -> Vec<u8> {
        let mut payload = [0u8; 5];
        payload[0..4].copy_from_slice(&fc.to_le_bytes());
        payload[4] = u8::from(set_if_larger);
        self.encode_spinel(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacFrameCounter),
            &payload,
        )
    }

    /// Emits a Spinel `IID 0` `PropValueSet(MacSecurityKey)` frame
    /// (`[key_index: u8, key: [u8; 16], initial_fc: u32 LE]`) and aligns
    /// [`SimThreadHost`]'s outgoing MAC frame counter with `initial_fc` so host TX
    /// and RCP Enh-Acks share a single monotonic IEEE 802.15.4-2015 counter space.
    pub fn set_security_key_spinel(&mut self, initial_fc: u32) -> Vec<u8> {
        self.sync_frame_counter(initial_fc);
        let mut payload = [0u8; 21];
        payload[0] = self.key_index;
        payload[1..17].copy_from_slice(&self.key);
        payload[17..21].copy_from_slice(&initial_fc.to_le_bytes());
        self.encode_spinel(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &payload,
        )
    }

    /// Emits a Spinel `IID 0` `PropValueSet(MacCslConfig)` frame
    /// (`[csl_period: u16 LE, csl_phase_ref_us: u64 LE]`).
    pub fn set_csl_config_spinel(&mut self, csl_period: u16, csl_phase_ref_us: u64) -> Vec<u8> {
        let mut payload = [0u8; 10];
        payload[0..2].copy_from_slice(&csl_period.to_le_bytes());
        payload[2..10].copy_from_slice(&csl_phase_ref_us.to_le_bytes());
        self.encode_spinel(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacCslConfig),
            &payload,
        )
    }

    /// Emits a Spinel `IID 0` `PropValueSet(MacCslWindowReserve)` frame
    /// (`[start_us: u64 LE, end_us: u64 LE]`).
    pub fn reserve_csl_window_spinel(&mut self, start_us: u64, end_us: u64) -> Vec<u8> {
        let mut payload = [0u8; 16];
        payload[0..8].copy_from_slice(&start_us.to_le_bytes());
        payload[8..16].copy_from_slice(&end_us.to_le_bytes());
        self.encode_spinel(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacCslWindowReserve),
            &payload,
        )
    }

    /// Builds a Spinel `IID 0` `StreamRaw` frame containing a real AES-128-CCM* encrypted
    /// IEEE 802.15.4-2015 Thread/Matter light On/Off command (`ack_request = true`).
    pub fn build_light_command_spinel(&mut self, dst_ext: u64, on: bool) -> Vec<u8> {
        let seq = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        let fc = self.frame_counter;
        self.frame_counter = self
            .frame_counter
            .checked_add(1)
            .expect("frame counter exhausted; rekey required");
        let payload = if on {
            b"MATTER:ON".as_slice()
        } else {
            b"MATTER:OFF".as_slice()
        };
        let mac_frame = build_encrypted_thread_frame_with_cipher(
            seq,
            dst_ext,
            self.ext_addr,
            &self.aes,
            self.key_index,
            fc,
            true,
            payload,
        );
        self.pending_tx[seq as usize] = Some(dst_ext);
        self.tx_command_count += 1;
        self.encode_spinel(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &mac_frame,
        )
    }

    /// Builds a Spinel `IID 0` `StreamRawScheduled` frame (`[tx_time_us: u64 LE, priority: u8, psdu..]`)
    /// containing a real AES-128-CCM* encrypted Thread/Matter light On/Off command.
    pub fn build_scheduled_light_command_spinel(
        &mut self,
        dst_ext: u64,
        on: bool,
        tx_time_us: u64,
        high_priority: bool,
    ) -> Vec<u8> {
        let seq = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        let fc = self.frame_counter;
        self.frame_counter = self
            .frame_counter
            .checked_add(1)
            .expect("frame counter exhausted; rekey required");
        let payload = if on {
            b"MATTER:ON".as_slice()
        } else {
            b"MATTER:OFF".as_slice()
        };
        let mac_frame = build_encrypted_thread_frame_with_cipher(
            seq,
            dst_ext,
            self.ext_addr,
            &self.aes,
            self.key_index,
            fc,
            true,
            payload,
        );
        self.pending_tx[seq as usize] = Some(dst_ext);
        self.tx_command_count += 1;
        let mut sched_payload = Vec::with_capacity(9 + mac_frame.len());
        sched_payload.extend_from_slice(&tx_time_us.to_le_bytes());
        sched_payload.push(if high_priority { 1 } else { 0 });
        sched_payload.extend_from_slice(&mac_frame);
        self.encode_spinel(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRawScheduled),
            &sched_payload,
        )
    }

    /// Processes an incoming Spinel `IID 0` frame delivered by `DualCdcBridge`.
    pub fn handle_spinel_rx(&mut self, raw_spinel: &[u8]) -> Result<ThreadHostEvent, SpinelError> {
        let sp = decode_spinel_frame(raw_spinel)?;
        if sp.cmd == SpinelCmd::PropValueIs && sp.prop == Some(SpinelProp::StreamRaw) {
            self.rx_stream_raw_count += 1;
            let Ok(parsed) = parse_frame(sp.payload) else {
                self.crypto_errors += 1;
                return Ok(ThreadHostEvent::Dropped {
                    reason: "invalid 802.15.4 frame",
                });
            };
            if parsed.prefix.fcf.frame_type == FrameType::Ack {
                if parsed.prefix.fcf.frame_version != FrameVersion::Ieee2015 {
                    self.crypto_errors += 1;
                    return Ok(ThreadHostEvent::Dropped {
                        reason: "non-2015 ACK on Thread host",
                    });
                }
                let Some(seq) = parsed.prefix.seq_num else {
                    self.crypto_errors += 1;
                    return Ok(ThreadHostEvent::Dropped {
                        reason: "Enh-Ack missing seq_num",
                    });
                };
                let Some(expected_sender_ext) = self.pending_tx[seq as usize] else {
                    self.crypto_errors += 1;
                    return Ok(ThreadHostEvent::Dropped {
                        reason: "unmatched Enh-Ack seq_num",
                    });
                };
                if decrypt_parsed_thread_frame(sp.payload, &parsed, expected_sender_ext, &self.aes)
                    .is_err()
                {
                    self.crypto_errors += 1;
                    return Ok(ThreadHostEvent::Dropped {
                        reason: "Enh-Ack CCM* MIC verification failed",
                    });
                }
                if let Some(fc) = parsed.aux_security.and_then(|a| a.frame_counter) {
                    if self
                        .last_rx_fc
                        .get(&expected_sender_ext)
                        .is_some_and(|&last| fc <= last)
                    {
                        self.replay_drops += 1;
                        return Ok(ThreadHostEvent::Dropped {
                            reason: "replayed Enh-Ack frame counter",
                        });
                    }
                    self.last_rx_fc.insert(expected_sender_ext, fc);
                }
                self.pending_tx[seq as usize] = None;
                self.rx_enh_ack_count += 1;
                return Ok(ThreadHostEvent::RxEnhAck {
                    seq_num: Some(seq),
                    frame_pending: parsed.prefix.fcf.frame_pending,
                });
            }

            // Incoming Data or MacCommand frame: decrypt & verify MIC + anti-replay if secured.
            if parsed.prefix.fcf.security_enabled {
                if parsed.prefix.fcf.frame_version != FrameVersion::Ieee2015 {
                    self.crypto_errors += 1;
                    return Ok(ThreadHostEvent::Dropped {
                        reason: "secured non-2015 frame on Thread host",
                    });
                }
                let Addr::Extended(sender_ext) = parsed.prefix.src_addr else {
                    self.crypto_errors += 1;
                    return Ok(ThreadHostEvent::Dropped {
                        reason: "secured Thread frame missing extended src_addr",
                    });
                };
                if decrypt_parsed_thread_frame(sp.payload, &parsed, sender_ext, &self.aes).is_err()
                {
                    self.crypto_errors += 1;
                    return Ok(ThreadHostEvent::Dropped {
                        reason: "Thread RxData CCM* decryption failed",
                    });
                }
                if let Some(fc) = parsed.aux_security.and_then(|a| a.frame_counter) {
                    if self
                        .last_rx_fc
                        .get(&sender_ext)
                        .is_some_and(|&last| fc <= last)
                    {
                        self.replay_drops += 1;
                        return Ok(ThreadHostEvent::Dropped {
                            reason: "replayed Thread RxData frame counter",
                        });
                    }
                    self.last_rx_fc.insert(sender_ext, fc);
                }
            }
            self.rx_data_count += 1;
            return Ok(ThreadHostEvent::RxData {
                src_addr: parsed.prefix.src_addr,
                len: sp.payload.len(),
            });
        }
        self.control_reply_count += 1;
        Ok(ThreadHostEvent::Control {
            cmd: sp.cmd,
            prop: sp.prop,
        })
    }
}
