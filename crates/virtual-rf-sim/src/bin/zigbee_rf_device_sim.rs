// SPDX-License-Identifier: MIT OR Apache-2.0
//! Standalone virtual Zigbee 3.0 Router Bulb connected to `otbr_stdio_bridge`'s
//! `--rf-hub-listen` TCP RF hub.
//!
//! Wire framing (matching `otbr_stdio_bridge.rs`):
//!   `[channel: u8, rssi: i8 as u8, len_lo: u8, len_hi: u8, psdu_with_fcs: [u8; len]]`
//!
//! Implements:
//! - IEEE 802.15.4 5-byte MAC Imm-Ack (`AR=1`) for unicast Data frames
//! - Zigbee PRO NWK AES-128-CCM* decryption + per-sender frame counter anti-replay
//! - Encrypted APS ACK replies when requested
//! - ZCL `OnOff` (`Off` / `On` / `Toggle` + `ReadAttributes` -> `ReadAttributesResponse`)
//! - ZCL `LevelControl` (`MoveToLevelWithOnOff` / `MoveToLevel` + `ReadAttributes`)
//! - ZCL `Groups` (`AddGroup`) and APS Groupcast delivery (with `--drop-next-groupcast` fault injection)
//! - Structured stdout event logs (`ZIGBEE_SIM_READY`, `ZIGBEE_SIM_ONOFF`, `ZIGBEE_SIM_READ_ATTR_RSP`, ...)

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{
    build_frame, build_imm_ack, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
    FrameVersion, MAX_PSDU_LEN,
};
use zigbee_host::aps_zcl::{
    build_aps_ack, build_zcl_read_attributes_response, parse_zcl_add_group,
    parse_zcl_move_to_level_with_on_off, parse_zcl_on_off, parse_zcl_read_attributes, ApsFrameType,
    ReadAttributeStatusRecord, ZclFrameType, ZclHeader, ZclValue, CLUSTER_GROUPS,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, ZCL_ATTR_ON_OFF, ZCL_STATUS_SUCCESS,
};
use zigbee_host::{
    decrypt_nwk_frame_with_cipher, encrypt_nwk_frame_with_cipher, ApsDeliveryMode, ApsHeader,
    NwkAuxSecHeader, NwkFrameControl, NwkFrameType, NwkHeader, OnOffCmd,
};

const DEFAULT_CHANNEL: u8 = 15;
const DEFAULT_PAN_ID: u16 = 0x1A62;
const DEFAULT_SHORT_ADDR: u16 = 0x1001;
const DEFAULT_GROUP_ID: u16 = 0x0001;
const DEFAULT_IEEE_PREFIX: u64 = 0x000B_57FF_FE00_0000;
const DEFAULT_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

const ZCL_ATTR_CURRENT_LEVEL: u16 = 0x0000;
const ZCL_CMD_MOVE_TO_LEVEL: u8 = 0x00;

const RF_DEFAULT_RSSI: i8 = -55;
const RF_HUB_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(200);
const RF_HUB_MAX_PENDING_TX: usize = 64 * 1024;
const RF_HUB_MAX_RX_BUF: usize = 4096;
const RF_HUB_MAX_PSDU_LEN: usize = 127;
const POLL_INTERVAL: Duration = Duration::from_millis(1);

#[derive(Clone, Debug, PartialEq, Eq)]
struct CliConfig {
    rf_hub_connect: String,
    channel: u8,
    pan_id: u16,
    short_addr: u16,
    ieee: u64,
    nwk_key: [u8; 16],
    group_id: u16,
    drop_next_groupcast: bool,
}

fn parse_hex_u16(raw: &str) -> Result<u16, String> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u16::from_str_radix(trimmed, 16).map_err(|e| format!("invalid hex u16 '{raw}': {e}"))
}

fn parse_hex_u64(raw: &str) -> Result<u64, String> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u64::from_str_radix(trimmed, 16).map_err(|e| format!("invalid hex u64 '{raw}': {e}"))
}

fn parse_hex_key16(raw: &str) -> Result<[u8; 16], String> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    let cleaned: String = trimmed.chars().filter(|c| *c != ':' && *c != '-').collect();
    if cleaned.len() != 32 {
        return Err(format!(
            "invalid 128-bit hex key '{raw}': expected 32 hex chars, got {}",
            cleaned.len()
        ));
    }
    let mut key = [0u8; 16];
    for (i, slot) in key.iter_mut().enumerate() {
        let byte_str = &cleaned[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(byte_str, 16)
            .map_err(|e| format!("invalid hex byte '{byte_str}' in key: {e}"))?;
    }
    Ok(key)
}

fn print_usage() {
    eprintln!(
        "Usage: zigbee_rf_device_sim --rf-hub-connect <addr> [options]\n\
         Options:\n\
         \x20 --rf-hub-connect <addr>   RF hub TCP address (or OPEN_MULTIPAN_RF_HUB_CONNECT)\n\
         \x20 --channel <11..26>        IEEE 802.15.4 channel (default: 15)\n\
         \x20 --pan-id <hex>            Zigbee PAN ID (default: 0x1A62)\n\
         \x20 --short-addr <hex>        Zigbee 16-bit short address (default: 0x1001)\n\
         \x20 --ieee <hex>              64-bit IEEE address (default: 0x000B57FFFE00<short>)\n\
         \x20 --nwk-key <hex>           128-bit NWK key as 32 hex chars\n\
         \x20 --group-id <hex>          Initial Zigbee group ID (default: 0x0001)\n\
         \x20 --drop-next-groupcast     Silently drop the first incoming groupcast\n\
         \x20 -h, --help                Show this help"
    );
}

fn parse_args<I>(args: I) -> Result<Option<CliConfig>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut rf_hub_connect = env::var("OPEN_MULTIPAN_RF_HUB_CONNECT").ok();
    let mut channel = DEFAULT_CHANNEL;
    let mut pan_id = DEFAULT_PAN_ID;
    let mut short_addr = DEFAULT_SHORT_ADDR;
    let mut ieee: Option<u64> = None;
    let mut nwk_key = DEFAULT_NWK_KEY;
    let mut group_id = DEFAULT_GROUP_ID;
    let mut drop_next_groupcast = false;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--rf-hub-connect" => {
                rf_hub_connect = Some(
                    it.next()
                        .ok_or_else(|| "missing value for --rf-hub-connect".to_string())?,
                );
            }
            "--channel" => {
                let raw = it
                    .next()
                    .ok_or_else(|| "missing value for --channel".to_string())?;
                channel = raw
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --channel '{raw}': {e}"))?;
                if !(11..=26).contains(&channel) {
                    return Err(format!("--channel must be in 11..=26, got {channel}"));
                }
            }
            "--pan-id" => {
                let raw = it
                    .next()
                    .ok_or_else(|| "missing value for --pan-id".to_string())?;
                pan_id = parse_hex_u16(&raw)?;
            }
            "--short-addr" => {
                let raw = it
                    .next()
                    .ok_or_else(|| "missing value for --short-addr".to_string())?;
                short_addr = parse_hex_u16(&raw)?;
            }
            "--ieee" => {
                let raw = it
                    .next()
                    .ok_or_else(|| "missing value for --ieee".to_string())?;
                ieee = Some(parse_hex_u64(&raw)?);
            }
            "--nwk-key" => {
                let raw = it
                    .next()
                    .ok_or_else(|| "missing value for --nwk-key".to_string())?;
                nwk_key = parse_hex_key16(&raw)?;
            }
            "--group-id" => {
                let raw = it
                    .next()
                    .ok_or_else(|| "missing value for --group-id".to_string())?;
                group_id = parse_hex_u16(&raw)?;
            }
            "--drop-next-groupcast" => {
                drop_next_groupcast = true;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let rf_hub_connect = rf_hub_connect
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required --rf-hub-connect <addr>".to_string())?;

    let ieee = ieee.unwrap_or(DEFAULT_IEEE_PREFIX | u64::from(short_addr));

    Ok(Some(CliConfig {
        rf_hub_connect,
        channel,
        pan_id,
        short_addr,
        ieee,
        nwk_key,
        group_id,
        drop_next_groupcast,
    }))
}

#[derive(Clone, Copy)]
struct RfPacket {
    channel: u8,
    #[cfg_attr(not(test), allow(dead_code))]
    rssi: i8,
    psdu: [u8; RF_HUB_MAX_PSDU_LEN],
    len: u8,
}

impl RfPacket {
    fn from_parts(channel: u8, rssi: i8, bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > RF_HUB_MAX_PSDU_LEN {
            return None;
        }
        let mut psdu = [0u8; RF_HUB_MAX_PSDU_LEN];
        psdu[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            channel,
            rssi,
            psdu,
            len: bytes.len() as u8,
        })
    }

    fn as_slice(&self) -> &[u8] {
        &self.psdu[..self.len as usize]
    }
}

fn encode_rf_frame(channel: u8, rssi: i8, psdu: &[u8], out: &mut Vec<u8>) -> bool {
    if psdu.is_empty() || psdu.len() > RF_HUB_MAX_PSDU_LEN {
        return false;
    }
    let len_le = (psdu.len() as u16).to_le_bytes();
    out.reserve(4 + psdu.len());
    out.push(channel);
    out.push(rssi as u8);
    out.extend_from_slice(&len_le);
    out.extend_from_slice(psdu);
    true
}

struct RfPeer {
    stream: TcpStream,
    rx_buf: Vec<u8>,
    rx_off: usize,
    tx_buf: Vec<u8>,
    tx_off: usize,
}

impl RfPeer {
    fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            rx_buf: Vec::with_capacity(512),
            rx_off: 0,
            tx_buf: Vec::with_capacity(512),
            tx_off: 0,
        })
    }

    fn flush_tx(&mut self) -> bool {
        while self.tx_off < self.tx_buf.len() {
            match self.stream.write(&self.tx_buf[self.tx_off..]) {
                Ok(0) => return false,
                Ok(n) => self.tx_off += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return false,
            }
        }
        if self.tx_off >= self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_off = 0;
        } else if self.tx_off > 1024 {
            self.tx_buf.drain(..self.tx_off);
            self.tx_off = 0;
        }
        true
    }

    fn queue_frame(&mut self, channel: u8, rssi: i8, psdu: &[u8]) -> bool {
        if psdu.is_empty() || psdu.len() > RF_HUB_MAX_PSDU_LEN {
            return true;
        }
        let queued = self.tx_buf.len().saturating_sub(self.tx_off);
        if queued.saturating_add(4 + psdu.len()) > RF_HUB_MAX_PENDING_TX {
            return false;
        }
        encode_rf_frame(channel, rssi, psdu, &mut self.tx_buf);
        self.flush_tx()
    }

    fn read_frames(&mut self, out: &mut Vec<RfPacket>) -> bool {
        let mut tmp = [0u8; 512];
        let mut alive = true;
        for _ in 0..16 {
            let unread = self.rx_buf.len().saturating_sub(self.rx_off);
            let cap = RF_HUB_MAX_RX_BUF.saturating_sub(unread).min(tmp.len());
            if cap == 0 {
                break;
            }
            match self.stream.read(&mut tmp[..cap]) {
                Ok(0) => {
                    alive = false;
                    break;
                }
                Ok(n) => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    alive = false;
                    break;
                }
            }
        }

        loop {
            let avail = self.rx_buf.len().saturating_sub(self.rx_off);
            if avail < 4 {
                break;
            }
            let hdr = &self.rx_buf[self.rx_off..self.rx_off + 4];
            let channel = hdr[0];
            let rssi = hdr[1] as i8;
            let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            if len == 0 || len > RF_HUB_MAX_PSDU_LEN {
                return false;
            }
            if avail < 4 + len {
                break;
            }
            let psdu = &self.rx_buf[self.rx_off + 4..self.rx_off + 4 + len];
            if let Some(pkt) = RfPacket::from_parts(channel, rssi, psdu) {
                out.push(pkt);
            }
            self.rx_off += 4 + len;
        }

        if self.rx_off >= self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_off = 0;
        } else if self.rx_off > 1024 {
            self.rx_buf.drain(..self.rx_off);
            self.rx_off = 0;
        }
        alive
    }
}

struct RfHubClient {
    addr: String,
    peer: Option<RfPeer>,
    last_connect_attempt: Option<Instant>,
}

impl RfHubClient {
    fn new(addr: String) -> Self {
        let mut client = Self {
            addr,
            peer: None,
            last_connect_attempt: None,
        };
        client.maybe_connect();
        client
    }

    fn is_connected(&self) -> bool {
        self.peer.is_some()
    }

    fn maybe_connect(&mut self) {
        if self.peer.is_some() {
            return;
        }
        if let Some(last) = self.last_connect_attempt {
            if last.elapsed() < RF_HUB_CONNECT_RETRY_INTERVAL {
                return;
            }
        }
        self.last_connect_attempt = Some(Instant::now());

        let Ok(mut addrs) = self.addr.to_socket_addrs() else {
            return;
        };
        let Some(sock_addr) = addrs.next() else {
            return;
        };
        if let Ok(stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(20)) {
            if let Ok(peer) = RfPeer::new(stream) {
                self.peer = Some(peer);
            }
        }
    }

    fn send_local_tx(&mut self, channel: u8, rssi: i8, psdu: &[u8]) {
        self.maybe_connect();
        if let Some(ref mut peer) = self.peer {
            if !peer.queue_frame(channel, rssi, psdu) {
                self.peer = None;
            }
        }
    }

    fn poll_rx(&mut self, out: &mut Vec<RfPacket>) {
        self.maybe_connect();
        if let Some(ref mut peer) = self.peer {
            if !peer.flush_tx() || !peer.read_frames(out) {
                self.peer = None;
            }
        }
    }

    fn flush_tx(&mut self) {
        if let Some(ref mut peer) = self.peer {
            if !peer.flush_tx() {
                self.peer = None;
            }
        }
    }
}

/// Virtual Zigbee 3.0 Router Bulb operating directly over raw 802.15.4 PSDUs.
struct VirtualZigbeeBulb {
    channel: u8,
    pan_id: u16,
    short_addr: u16,
    ext_addr: u64,
    groups: BTreeSet<u16>,
    aes: Aes128,
    on: bool,
    level: u8,
    drop_next_groupcast: bool,
    mac_seq: u8,
    nwk_seq: u8,
    nwk_fc: u32,
    aps_counter: u8,
    last_rx_fc: HashMap<u64, u32>,
}

impl VirtualZigbeeBulb {
    fn new(cfg: &CliConfig) -> Self {
        let mut groups = BTreeSet::new();
        groups.insert(cfg.group_id);
        Self {
            channel: cfg.channel,
            pan_id: cfg.pan_id,
            short_addr: cfg.short_addr,
            ext_addr: cfg.ieee,
            groups,
            aes: Aes128::new(&cfg.nwk_key),
            on: true,
            level: 254,
            drop_next_groupcast: cfg.drop_next_groupcast,
            mac_seq: 1,
            nwk_seq: 1,
            nwk_fc: 1,
            aps_counter: 1,
            last_rx_fc: HashMap::new(),
        }
    }

    fn state_str(&self) -> &'static str {
        if self.on {
            "ON"
        } else {
            "OFF"
        }
    }

    fn ready_event(&self) -> String {
        let primary_group = self.groups.iter().next().copied().unwrap_or(0);
        format!(
            "ZIGBEE_SIM_READY channel={} pan_id=0x{:04X} short_addr=0x{:04X} ieee=0x{:016X} group_id=0x{:04X} state={} level={}",
            self.channel,
            self.pan_id,
            self.short_addr,
            self.ext_addr,
            primary_group,
            self.state_str(),
            self.level,
        )
    }

    fn build_encrypted_mac_reply(&mut self, dst_short: u16, aps_payload: &[u8]) -> Option<Vec<u8>> {
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: dst_short,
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
        self.nwk_fc = self.nwk_fc.checked_add(1)?;

        let enc_nwk = encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, aps_payload, &self.aes).ok()?;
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
            dst_addr: Addr::Short(dst_short),
            src_pan_id: None,
            src_addr: Addr::Short(self.short_addr),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        self.mac_seq = self.mac_seq.wrapping_add(1);
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&mac_fb, &mut psdu).ok()?;
        Some(psdu[..n].to_vec())
    }

    /// Process a single incoming 802.15.4 PSDU (with trailing FCS).
    /// Returns `(tx_frames, log_events)` in transmission order (Imm-Ack first).
    fn handle_rx_psdu(&mut self, psdu: &[u8]) -> (Vec<Vec<u8>>, Vec<String>) {
        let mut tx_frames = Vec::new();
        let mut events = Vec::new();

        let Ok(parsed) = parse_frame(psdu) else {
            return (tx_frames, events);
        };
        if parsed.prefix.fcf.frame_type != FrameType::Data {
            return (tx_frames, events);
        }
        if parsed.prefix.dst_pan_id != Some(self.pan_id) {
            return (tx_frames, events);
        }

        let is_unicast = parsed.prefix.dst_addr == Addr::Short(self.short_addr)
            || parsed.prefix.dst_addr == Addr::Extended(self.ext_addr);
        let is_broadcast = parsed.prefix.dst_addr == Addr::Short(0xFFFF);
        if !is_unicast && !is_broadcast {
            return (tx_frames, events);
        }

        // 1. Reply with 5-byte IEEE 802.15.4 Imm-Ack when AR=1 on unicast Data frames.
        if is_unicast && parsed.prefix.fcf.ack_request {
            if let Some(seq) = parsed.prefix.seq_num {
                tx_frames.push(build_imm_ack(seq, false).to_vec());
            }
        }

        // 2. Decrypt Zigbee PRO NWK frame and enforce per-sender anti-replay.
        let Ok(nwk) = decrypt_nwk_frame_with_cipher(parsed.payload, &self.aes, None) else {
            return (tx_frames, events);
        };
        let Some(ref aux) = nwk.aux_sec else {
            return (tx_frames, events);
        };
        let sender_key = aux
            .source_ieee
            .or(nwk.header.src_ieee)
            .unwrap_or(u64::from(nwk.header.src_addr));
        if self
            .last_rx_fc
            .get(&sender_key)
            .is_some_and(|&last| aux.frame_counter <= last)
        {
            return (tx_frames, events);
        }
        self.last_rx_fc.insert(sender_key, aux.frame_counter);

        // 3. Zigbee PRO Router relay toward Coordinator if unicast to us with NWK dst 0x0000.
        if is_unicast && nwk.header.dst_addr == 0x0000 && nwk.header.radius > 1 {
            let mut relay_hdr = nwk.header.clone();
            relay_hdr.radius -= 1;
            let relay_aux = NwkAuxSecHeader::network_key(self.nwk_fc, self.ext_addr, 0);
            if let Some(next_fc) = self.nwk_fc.checked_add(1) {
                self.nwk_fc = next_fc;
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
                    let mut buf = [0u8; MAX_PSDU_LEN];
                    if let Ok(n) = build_frame(&mac_fb, &mut buf) {
                        tx_frames.push(buf[..n].to_vec());
                    }
                }
            }
            return (tx_frames, events);
        }

        // 4. Parse APS header and verify addressing.
        if nwk.header.frame_ctrl.frame_type != NwkFrameType::Data {
            return (tx_frames, events);
        }
        let Ok((aps, aps_len)) = ApsHeader::parse(&nwk.payload) else {
            return (tx_frames, events);
        };
        let addressed_to_me = match aps.delivery_mode {
            ApsDeliveryMode::Group => aps.group_id.is_some_and(|gid| self.groups.contains(&gid)),
            ApsDeliveryMode::Unicast => nwk.header.dst_addr == self.short_addr,
            ApsDeliveryMode::Broadcast => true,
        };
        if !addressed_to_me {
            return (tx_frames, events);
        }

        if aps.delivery_mode == ApsDeliveryMode::Group && self.drop_next_groupcast {
            self.drop_next_groupcast = false;
            events.push(format!(
                "ZIGBEE_SIM_GROUPCAST_DROPPED group=0x{:04X} short_addr=0x{:04X}",
                aps.group_id.unwrap_or(0),
                self.short_addr
            ));
            return (tx_frames, events);
        }

        let mode_str = match aps.delivery_mode {
            ApsDeliveryMode::Unicast => "unicast",
            ApsDeliveryMode::Group => "groupcast",
            ApsDeliveryMode::Broadcast => "broadcast",
        };
        let reply_dst = nwk.header.src_addr;
        let zcl_bytes = &nwk.payload[aps_len..];

        // 5. Execute ZCL cluster handlers (OnOff, LevelControl, Groups) only for HA APS Data frames.
        let mut read_attr_rsp: Option<(u16, Vec<u8>)> = None;

        if aps.frame_type == ApsFrameType::Data && aps.profile_id == Some(PROFILE_HA) {
            match aps.cluster_id {
                Some(CLUSTER_ON_OFF) => {
                    if let Ok((_zcl_hdr, cmd)) = parse_zcl_on_off(zcl_bytes) {
                        match cmd {
                            OnOffCmd::Off => self.on = false,
                            OnOffCmd::On => self.on = true,
                            OnOffCmd::Toggle => self.on = !self.on,
                        }
                        events.push(format!(
                            "ZIGBEE_SIM_ONOFF state={} short_addr=0x{:04X} src=0x{:04X} mode={}",
                            self.state_str(),
                            self.short_addr,
                            reply_dst,
                            mode_str
                        ));
                    } else if let Ok((zcl_hdr, attr_ids)) = parse_zcl_read_attributes(zcl_bytes) {
                        if attr_ids.contains(&ZCL_ATTR_ON_OFF) {
                            let rsp = build_zcl_read_attributes_response(
                                zcl_hdr.tsn,
                                &[ReadAttributeStatusRecord {
                                    attr_id: ZCL_ATTR_ON_OFF,
                                    status: ZCL_STATUS_SUCCESS,
                                    value: Some(ZclValue::Bool(self.on)),
                                }],
                            );
                            events.push(format!(
                                "ZIGBEE_SIM_READ_ATTR_RSP state={} attr=0x{:04X} tsn={} short_addr=0x{:04X}",
                                self.state_str(),
                                ZCL_ATTR_ON_OFF,
                                zcl_hdr.tsn,
                                self.short_addr
                            ));
                            read_attr_rsp = Some((CLUSTER_ON_OFF, rsp));
                        }
                    }
                }
                Some(CLUSTER_LEVEL_CONTROL) => {
                    if let Ok((_zcl_hdr, cmd)) = parse_zcl_move_to_level_with_on_off(zcl_bytes) {
                        self.level = cmd.level;
                        self.on = cmd.level > 0;
                        events.push(format!(
                            "ZIGBEE_SIM_LEVEL level={} state={} short_addr=0x{:04X} src=0x{:04X} mode={}",
                            self.level,
                            self.state_str(),
                            self.short_addr,
                            reply_dst,
                            mode_str
                        ));
                    } else if let Ok((zcl_hdr, pos)) = ZclHeader::parse(zcl_bytes) {
                        if zcl_hdr.frame_type == ZclFrameType::ClusterSpecific
                            && zcl_hdr.cmd_id == ZCL_CMD_MOVE_TO_LEVEL
                            && zcl_bytes.len() >= pos + 3
                        {
                            self.level = zcl_bytes[pos];
                            events.push(format!(
                                "ZIGBEE_SIM_LEVEL level={} state={} short_addr=0x{:04X} src=0x{:04X} mode={}",
                                self.level,
                                self.state_str(),
                                self.short_addr,
                                reply_dst,
                                mode_str
                            ));
                        } else if let Ok((hdr, attr_ids)) = parse_zcl_read_attributes(zcl_bytes) {
                            if attr_ids.contains(&ZCL_ATTR_CURRENT_LEVEL) {
                                let rsp = build_zcl_read_attributes_response(
                                    hdr.tsn,
                                    &[ReadAttributeStatusRecord {
                                        attr_id: ZCL_ATTR_CURRENT_LEVEL,
                                        status: ZCL_STATUS_SUCCESS,
                                        value: Some(ZclValue::Uint8(self.level)),
                                    }],
                                );
                                events.push(format!(
                                    "ZIGBEE_SIM_READ_ATTR_RSP state={} level={} attr=0x{:04X} tsn={} short_addr=0x{:04X}",
                                    self.state_str(),
                                    self.level,
                                    ZCL_ATTR_CURRENT_LEVEL,
                                    hdr.tsn,
                                    self.short_addr
                                ));
                                read_attr_rsp = Some((CLUSTER_LEVEL_CONTROL, rsp));
                            }
                        }
                    }
                }
                Some(CLUSTER_GROUPS) => {
                    if let Ok((_zcl_hdr, cmd)) = parse_zcl_add_group(zcl_bytes) {
                        self.groups.insert(cmd.group_id);
                        events.push(format!(
                            "ZIGBEE_SIM_GROUP_ADD group=0x{:04X} name={:?} short_addr=0x{:04X}",
                            cmd.group_id, cmd.group_name, self.short_addr
                        ));
                    }
                }
                _ => {}
            }
        }

        // 6. Send encrypted APS ACK when requested on unicast non-ACK frames.
        if is_unicast && aps.frame_type != ApsFrameType::Ack && aps.ack_request {
            let aps_ack_bytes = build_aps_ack(&aps);
            if let Some(frame) = self.build_encrypted_mac_reply(reply_dst, &aps_ack_bytes) {
                tx_frames.push(frame);
            }
        }

        // 7. Send encrypted ZCL ReadAttributesResponse when queued.
        if let Some((cluster_id, zcl_rsp)) = read_attr_rsp {
            let aps_cnt = self.aps_counter;
            self.aps_counter = self.aps_counter.wrapping_add(1);
            let mut aps_bytes = ApsHeader::unicast_ha(
                aps.src_endpoint.unwrap_or(1),
                aps.dst_endpoint.unwrap_or(1),
                cluster_id,
                aps_cnt,
                false,
            )
            .encode();
            aps_bytes.extend_from_slice(&zcl_rsp);
            if let Some(frame) = self.build_encrypted_mac_reply(reply_dst, &aps_bytes) {
                tx_frames.push(frame);
            }
        }

        (tx_frames, events)
    }
}

fn emit_line(line: &str) {
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{line}");
    let _ = stdout.flush();
}

fn main() -> ExitCode {
    let cfg = match parse_args(env::args().skip(1)) {
        Ok(Some(c)) => c,
        Ok(None) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("zigbee_rf_device_sim: {err}");
            print_usage();
            return ExitCode::FAILURE;
        }
    };

    let mut bulb = VirtualZigbeeBulb::new(&cfg);
    let mut hub = RfHubClient::new(cfg.rf_hub_connect.clone());
    let mut announced_ready = false;
    let mut rx_packets = Vec::with_capacity(16);

    loop {
        rx_packets.clear();
        hub.poll_rx(&mut rx_packets);

        if !announced_ready && hub.is_connected() {
            emit_line(&bulb.ready_event());
            announced_ready = true;
        }

        for pkt in &rx_packets {
            if pkt.channel != bulb.channel {
                continue;
            }
            let (tx_frames, events) = bulb.handle_rx_psdu(pkt.as_slice());
            for frame in &tx_frames {
                hub.send_local_tx(bulb.channel, RF_DEFAULT_RSSI, frame);
            }
            for event in &events {
                emit_line(event);
            }
        }

        hub.flush_tx();
        thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ieee802154_core::crc::verify_ieee802154_fcs;
    use std::net::TcpListener;
    use zigbee_host::aps_zcl::{
        build_zcl_add_group, build_zcl_move_to_level_with_on_off, build_zcl_on_off,
        build_zcl_read_attributes, parse_zcl_read_attributes_response, PROFILE_ZDO,
    };
    use zigbee_host::nwk::ZigbeeKeyType;

    const COORD_IEEE: u64 = 0x0012_4B00_0002_0001;

    fn test_config() -> CliConfig {
        CliConfig {
            rf_hub_connect: "127.0.0.1:19999".to_string(),
            channel: DEFAULT_CHANNEL,
            pan_id: DEFAULT_PAN_ID,
            short_addr: DEFAULT_SHORT_ADDR,
            ieee: DEFAULT_IEEE_PREFIX | u64::from(DEFAULT_SHORT_ADDR),
            nwk_key: DEFAULT_NWK_KEY,
            group_id: DEFAULT_GROUP_ID,
            drop_next_groupcast: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_coord_unicast_zcl(
        pan_id: u16,
        dst_short: u16,
        cluster_id: u16,
        mac_seq: u8,
        nwk_seq: u8,
        nwk_fc: u32,
        aps_cnt: u8,
        aps_ack_req: bool,
        zcl_payload: &[u8],
        nwk_key: &[u8; 16],
    ) -> Vec<u8> {
        let mut aps = ApsHeader::unicast_ha(1, 1, cluster_id, aps_cnt, aps_ack_req).encode();
        aps.extend_from_slice(zcl_payload);

        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: dst_short,
            src_addr: 0x0000,
            radius: 10,
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(nwk_fc, COORD_IEEE, 0);
        let aes = Aes128::new(nwk_key);
        let enc_nwk = encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, &aps, &aes).expect("nwk enc");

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
            seq_num: Some(mac_seq),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(dst_short),
            src_pan_id: None,
            src_addr: Addr::Short(0x0000),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&mac_fb, &mut psdu).expect("mac build");
        psdu[..n].to_vec()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_coord_groupcast_zcl(
        pan_id: u16,
        group_id: u16,
        cluster_id: u16,
        mac_seq: u8,
        nwk_seq: u8,
        nwk_fc: u32,
        aps_cnt: u8,
        zcl_payload: &[u8],
        nwk_key: &[u8; 16],
    ) -> Vec<u8> {
        let mut aps = ApsHeader::groupcast_ha(group_id, 1, cluster_id, aps_cnt).encode();
        aps.extend_from_slice(zcl_payload);

        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0xFFFD,
            src_addr: 0x0000,
            radius: 10,
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(nwk_fc, COORD_IEEE, 0);
        let aes = Aes128::new(nwk_key);
        let enc_nwk = encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, &aps, &aes).expect("nwk enc");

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
            seq_num: Some(mac_seq),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(0x0000),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&mac_fb, &mut psdu).expect("mac build");
        psdu[..n].to_vec()
    }

    #[test]
    fn test_on_off_off_imm_ack_aps_ack_and_read_attributes_response() {
        let cfg = test_config();
        let mut bulb = VirtualZigbeeBulb::new(&cfg);
        let aes = Aes128::new(&cfg.nwk_key);
        assert!(bulb.on);

        // 1. Send encrypted ZCL OnOff::Off with MAC AR=1 and APS ACK requested.
        let zcl_off = build_zcl_on_off(0x11, OnOffCmd::Off);
        let off_psdu = build_coord_unicast_zcl(
            cfg.pan_id,
            cfg.short_addr,
            CLUSTER_ON_OFF,
            0x42,
            0x10,
            100,
            0x21,
            true,
            &zcl_off,
            &cfg.nwk_key,
        );

        let (replies, events) = bulb.handle_rx_psdu(&off_psdu);
        assert!(!bulb.on, "bulb state must toggle to OFF");
        assert_eq!(replies.len(), 2, "expected Imm-Ack + encrypted APS ACK");
        assert!(
            events
                .iter()
                .any(|e| e.contains("ZIGBEE_SIM_ONOFF state=OFF")),
            "expected ZIGBEE_SIM_ONOFF state=OFF log, got {events:?}"
        );

        // Verify 5-byte IEEE 802.15.4 Imm-Ack.
        let imm_ack = &replies[0];
        assert_eq!(imm_ack.len(), 5);
        assert!(verify_ieee802154_fcs(imm_ack));
        assert_eq!(imm_ack[0] & 0x07, 0x02, "Imm-Ack frame type");
        assert_eq!(imm_ack[2], 0x42, "Imm-Ack DSN must match MAC seq");

        // Verify encrypted APS ACK.
        let aps_ack_mac = parse_frame(&replies[1]).expect("parse APS ACK MAC");
        assert_eq!(aps_ack_mac.prefix.dst_addr, Addr::Short(0x0000));
        assert_eq!(aps_ack_mac.prefix.src_addr, Addr::Short(cfg.short_addr));
        let aps_ack_nwk =
            decrypt_nwk_frame_with_cipher(aps_ack_mac.payload, &aes, None).expect("decrypt nwk");
        let (aps_ack_hdr, _) = ApsHeader::parse(&aps_ack_nwk.payload).expect("parse APS ACK");
        assert_eq!(aps_ack_hdr.frame_type, ApsFrameType::Ack);
        assert_eq!(aps_ack_hdr.aps_counter, 0x21);

        // 2. Send encrypted ZCL ReadAttributes(OnOff) and verify ReadAttributesResponse(false).
        let zcl_read = build_zcl_read_attributes(0x33, &[ZCL_ATTR_ON_OFF]);
        let read_psdu = build_coord_unicast_zcl(
            cfg.pan_id,
            cfg.short_addr,
            CLUSTER_ON_OFF,
            0x43,
            0x11,
            101,
            0x22,
            true,
            &zcl_read,
            &cfg.nwk_key,
        );

        let (read_replies, read_events) = bulb.handle_rx_psdu(&read_psdu);
        assert_eq!(
            read_replies.len(),
            3,
            "expected Imm-Ack + APS ACK + ReadAttributesResponse"
        );
        assert!(
            read_events
                .iter()
                .any(|e| e.contains("ZIGBEE_SIM_READ_ATTR_RSP state=OFF")),
            "expected ZIGBEE_SIM_READ_ATTR_RSP state=OFF log, got {read_events:?}"
        );

        // Verify Imm-Ack DSN.
        assert_eq!(read_replies[0].len(), 5);
        assert_eq!(read_replies[0][2], 0x43);

        // Verify encrypted ReadAttributesResponse(OnOff = false).
        let rsp_mac = parse_frame(&read_replies[2]).expect("parse ReadAttrRsp MAC");
        let rsp_nwk =
            decrypt_nwk_frame_with_cipher(rsp_mac.payload, &aes, None).expect("decrypt rsp nwk");
        let (rsp_aps, rsp_aps_len) = ApsHeader::parse(&rsp_nwk.payload).expect("parse rsp APS");
        assert_eq!(rsp_aps.frame_type, ApsFrameType::Data);
        assert_eq!(rsp_aps.cluster_id, Some(CLUSTER_ON_OFF));

        let (zcl_hdr, records) =
            parse_zcl_read_attributes_response(&rsp_nwk.payload[rsp_aps_len..])
                .expect("parse ReadAttributesResponse");
        assert_eq!(zcl_hdr.tsn, 0x33);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].attr_id, ZCL_ATTR_ON_OFF);
        assert_eq!(records[0].status, ZCL_STATUS_SUCCESS);
        assert_eq!(records[0].value, Some(ZclValue::Bool(false)));
    }

    #[test]
    fn test_groupcast_drop_next_and_add_group() {
        let mut cfg = test_config();
        cfg.drop_next_groupcast = true;
        let mut bulb = VirtualZigbeeBulb::new(&cfg);
        assert!(bulb.on);

        // First groupcast to 0x0001 must be dropped.
        let zcl_off = build_zcl_on_off(1, OnOffCmd::Off);
        let gc1 = build_coord_groupcast_zcl(
            cfg.pan_id,
            cfg.group_id,
            CLUSTER_ON_OFF,
            1,
            1,
            200,
            1,
            &zcl_off,
            &cfg.nwk_key,
        );
        let (tx1, ev1) = bulb.handle_rx_psdu(&gc1);
        assert!(tx1.is_empty());
        assert!(bulb.on, "first groupcast should have been dropped");
        assert!(ev1
            .iter()
            .any(|e| e.contains("ZIGBEE_SIM_GROUPCAST_DROPPED")));

        // Second groupcast succeeds.
        let gc2 = build_coord_groupcast_zcl(
            cfg.pan_id,
            cfg.group_id,
            CLUSTER_ON_OFF,
            2,
            2,
            201,
            2,
            &zcl_off,
            &cfg.nwk_key,
        );
        let (_tx2, _ev2) = bulb.handle_rx_psdu(&gc2);
        assert!(!bulb.on, "second groupcast should turn bulb OFF");

        // Add group 0x0042 via ZCL Groups::AddGroup, then toggle via groupcast to 0x0042.
        let add_grp = build_zcl_add_group(3, 0x0042, "Living");
        let add_psdu = build_coord_unicast_zcl(
            cfg.pan_id,
            cfg.short_addr,
            CLUSTER_GROUPS,
            3,
            3,
            202,
            3,
            true,
            &add_grp,
            &cfg.nwk_key,
        );
        let (_tx3, ev3) = bulb.handle_rx_psdu(&add_psdu);
        assert!(ev3
            .iter()
            .any(|e| e.contains("ZIGBEE_SIM_GROUP_ADD group=0x0042")));

        let zcl_toggle = build_zcl_on_off(4, OnOffCmd::Toggle);
        let gc3 = build_coord_groupcast_zcl(
            cfg.pan_id,
            0x0042,
            CLUSTER_ON_OFF,
            4,
            4,
            203,
            4,
            &zcl_toggle,
            &cfg.nwk_key,
        );
        bulb.handle_rx_psdu(&gc3);
        assert!(bulb.on, "groupcast to newly added group should toggle ON");
    }

    #[test]
    fn test_level_control_move_to_level_with_on_off() {
        let cfg = test_config();
        let mut bulb = VirtualZigbeeBulb::new(&cfg);

        let zcl_dim = build_zcl_move_to_level_with_on_off(7, 0, 10);
        let dim_psdu = build_coord_unicast_zcl(
            cfg.pan_id,
            cfg.short_addr,
            CLUSTER_LEVEL_CONTROL,
            9,
            9,
            300,
            9,
            false,
            &zcl_dim,
            &cfg.nwk_key,
        );
        let (tx, ev) = bulb.handle_rx_psdu(&dim_psdu);
        assert_eq!(tx.len(), 1, "Imm-Ack only when aps_ack_request=false");
        assert_eq!(bulb.level, 0);
        assert!(!bulb.on);
        assert!(ev
            .iter()
            .any(|e| e.contains("ZIGBEE_SIM_LEVEL level=0 state=OFF")));

        let zcl_bright = build_zcl_move_to_level_with_on_off(8, 128, 5);
        let bright_psdu = build_coord_unicast_zcl(
            cfg.pan_id,
            cfg.short_addr,
            CLUSTER_LEVEL_CONTROL,
            10,
            10,
            301,
            10,
            false,
            &zcl_bright,
            &cfg.nwk_key,
        );
        bulb.handle_rx_psdu(&bright_psdu);
        assert_eq!(bulb.level, 128);
        assert!(bulb.on);
    }

    #[test]
    fn test_rf_hub_wire_framing_tcp_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        listener.set_nonblocking(true).expect("nonblocking");

        let mut client = RfHubClient::new(addr.to_string());
        assert!(client.is_connected());

        let (server_stream, _) = listener.accept().expect("accept");
        let mut server_peer = RfPeer::new(server_stream).expect("server peer");

        let ack = build_imm_ack(0x5A, false);
        client.send_local_tx(15, -55, &ack);
        client.flush_tx();

        let mut rx = Vec::new();
        for _ in 0..50 {
            assert!(server_peer.read_frames(&mut rx));
            if !rx.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(rx.len(), 1);
        assert_eq!(rx[0].channel, 15);
        assert_eq!(rx[0].rssi, -55);
        assert_eq!(rx[0].as_slice(), &ack);
    }

    #[test]
    fn test_cli_parse_args() {
        let parsed = parse_args(vec![
            "--rf-hub-connect".into(),
            "127.0.0.1:9100".into(),
            "--pan-id".into(),
            "0x2B44".into(),
            "--short-addr".into(),
            "0x1234".into(),
            "--ieee".into(),
            "0x00124B0000001234".into(),
            "--nwk-key".into(),
            "0102030405060708090a0b0c0d0e0f10".into(),
            "--group-id".into(),
            "0x0007".into(),
            "--drop-next-groupcast".into(),
        ])
        .expect("parse ok")
        .expect("not help");

        assert_eq!(parsed.rf_hub_connect, "127.0.0.1:9100");
        assert_eq!(parsed.channel, 15);
        assert_eq!(parsed.pan_id, 0x2B44);
        assert_eq!(parsed.short_addr, 0x1234);
        assert_eq!(parsed.ieee, 0x0012_4B00_0000_1234);
        assert_eq!(
            parsed.nwk_key,
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
        assert_eq!(parsed.group_id, 0x0007);
        assert!(parsed.drop_next_groupcast);
    }

    #[test]
    fn test_nwk_command_frame_not_misinterpreted_as_aps_zcl_on_off() {
        let cfg = test_config();
        let mut bulb = VirtualZigbeeBulb::new(&cfg);
        assert!(bulb.on);

        // Craft NWK payload bytes that would decode as a valid APS unicast (ack_request=true) + ZCL OnOff::Off.
        let zcl_off = build_zcl_on_off(0x11, OnOffCmd::Off);
        let mut aps_payload = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x25, true).encode();
        aps_payload.extend_from_slice(&zcl_off);

        let mut frame_ctrl = NwkFrameControl::data_secured();
        frame_ctrl.frame_type = NwkFrameType::Command;
        let nwk_hdr = NwkHeader {
            frame_ctrl,
            dst_addr: cfg.short_addr,
            src_addr: 0x0000,
            radius: 10,
            seq_num: 0x12,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(400, COORD_IEEE, 0);
        let aes = Aes128::new(&cfg.nwk_key);
        let enc_nwk =
            encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, &aps_payload, &aes).expect("nwk enc");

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
            seq_num: Some(0x55),
            dst_pan_id: Some(cfg.pan_id),
            dst_addr: Addr::Short(cfg.short_addr),
            src_pan_id: None,
            src_addr: Addr::Short(0x0000),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&mac_fb, &mut psdu).expect("mac build");

        let (replies, events) = bulb.handle_rx_psdu(&psdu[..n]);
        assert!(
            bulb.on,
            "NWK Command frame must not mutate bulb on_off state"
        );
        assert_eq!(
            replies.len(),
            1,
            "expected only 5-byte MAC Imm-Ack and no APS ACK / ZCL response"
        );
        assert_eq!(replies[0].len(), 5);
        assert!(
            events.is_empty(),
            "NWK Command frame must not emit ZCL events, got {events:?}"
        );
    }

    #[test]
    fn rf_peer_read_frames_drains_buffered_frame_before_returning_eof() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        let mut client = TcpStream::connect(addr).expect("connect client");
        let (server_stream, _) = listener.accept().expect("accept peer");
        let mut peer = RfPeer::new(server_stream).expect("peer init");

        let psdu = [0x02u8, 0x00, 0x7B, 0x33, 0x44];
        let mut wire = Vec::new();
        encode_rf_frame(15, -55, &psdu, &mut wire);
        client.write_all(&wire).expect("write frame");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        drop(client);

        thread::sleep(Duration::from_millis(20));

        let mut out = Vec::new();
        let mut alive = true;
        for _ in 0..50 {
            alive = peer.read_frames(&mut out);
            if !alive {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(!alive, "read_frames must report peer closed (false) on EOF");
        assert_eq!(
            out.len(),
            1,
            "buffered RF frame must still be delivered on EOF"
        );
        assert_eq!(out[0].channel, 15);
        assert_eq!(out[0].rssi, -55);
        assert_eq!(out[0].as_slice(), &psdu);
    }

    #[test]
    fn test_compact_aux_sec_replay_rejected() {
        let cfg = test_config();
        let mut bulb = VirtualZigbeeBulb::new(&cfg);
        let aes = Aes128::new(&cfg.nwk_key);
        assert!(bulb.on);

        // 1. Legitimate standard frame (aux.source_ieee = Some(COORD_IEEE)) at FC=500 turns bulb OFF.
        let zcl_off = build_zcl_on_off(0x01, OnOffCmd::Off);
        let first_psdu = build_coord_unicast_zcl(
            cfg.pan_id,
            cfg.short_addr,
            CLUSTER_ON_OFF,
            0x60,
            0x20,
            500,
            0x30,
            true,
            &zcl_off,
            &cfg.nwk_key,
        );
        let (_replies1, _events1) = bulb.handle_rx_psdu(&first_psdu);
        assert!(!bulb.on, "initial standard frame must turn bulb OFF");

        // Helper to build a compact-AuxSec frame (`aux.source_ieee = None`, `nwk.header.src_ieee = Some(COORD_IEEE)`).
        let build_compact_aux = |mac_seq: u8, nwk_seq: u8, nwk_fc: u32, cmd: OnOffCmd| -> Vec<u8> {
            let zcl = build_zcl_on_off(0x02, cmd);
            let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x31, true).encode();
            aps.extend_from_slice(&zcl);

            let mut frame_ctrl = NwkFrameControl::data_secured();
            frame_ctrl.src_ieee = true;
            let nwk_hdr = NwkHeader {
                frame_ctrl,
                dst_addr: cfg.short_addr,
                src_addr: 0x0000,
                radius: 10,
                seq_num: nwk_seq,
                dst_ieee: None,
                src_ieee: Some(COORD_IEEE),
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader {
                key_type: ZigbeeKeyType::NetworkKey,
                extended_nonce: false,
                sec_ctrl_upper: 0,
                frame_counter: nwk_fc,
                source_ieee: None,
                key_seq_num: Some(0),
            };
            let enc_nwk =
                encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, &aps, &aes).expect("compact nwk enc");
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
                seq_num: Some(mac_seq),
                dst_pan_id: Some(cfg.pan_id),
                dst_addr: Addr::Short(cfg.short_addr),
                src_pan_id: None,
                src_addr: Addr::Short(0x0000),
                aux_security: None,
                header_ies: &[],
                payload: &enc_nwk,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let n = build_frame(&mac_fb, &mut psdu).expect("mac build");
            psdu[..n].to_vec()
        };

        // 2. Compact-AuxSec replay at FC=500 must be rejected under COORD_IEEE anti-replay key.
        let replay_psdu = build_compact_aux(0x61, 0x21, 500, OnOffCmd::On);
        let (replay_tx, replay_ev) = bulb.handle_rx_psdu(&replay_psdu);
        assert!(
            !bulb.on,
            "compact-AuxSec replay with FC=500 must be rejected and not mutate bulb state"
        );
        assert_eq!(
            replay_tx.len(),
            1,
            "replayed frame should emit only MAC Imm-Ack, no APS ACK"
        );
        assert_eq!(replay_tx[0].len(), 5);
        assert!(replay_ev.is_empty());

        // 3. Fresh compact-AuxSec frame at FC=501 is accepted and turns bulb ON,
        //    then replaying FC=501 is rejected.
        let fresh_psdu = build_compact_aux(0x62, 0x22, 501, OnOffCmd::On);
        let (fresh_tx, fresh_ev) = bulb.handle_rx_psdu(&fresh_psdu);
        assert!(bulb.on, "fresh compact-AuxSec frame at FC=501 must succeed");
        assert_eq!(fresh_tx.len(), 2, "expected Imm-Ack + APS ACK");
        assert!(fresh_ev
            .iter()
            .any(|e| e.contains("ZIGBEE_SIM_ONOFF state=ON")));

        let replay2_psdu = build_compact_aux(0x63, 0x23, 501, OnOffCmd::Off);
        let (replay2_tx, replay2_ev) = bulb.handle_rx_psdu(&replay2_psdu);
        assert!(bulb.on, "replayed compact-AuxSec FC=501 must be rejected");
        assert_eq!(replay2_tx.len(), 1);
        assert!(replay2_ev.is_empty());
    }

    #[test]
    fn test_zdo_match_desc_req_and_aps_ack_do_not_mutate_on_off() {
        let cfg = test_config();
        let mut bulb = VirtualZigbeeBulb::new(&cfg);
        let aes = Aes128::new(&cfg.nwk_key);
        assert!(bulb.on);

        let wrap_aps_in_mac =
            |aps_bytes: &[u8], mac_seq: u8, nwk_seq: u8, nwk_fc: u32| -> Vec<u8> {
                let nwk_hdr = NwkHeader {
                    frame_ctrl: NwkFrameControl::data_secured(),
                    dst_addr: cfg.short_addr,
                    src_addr: 0x0000,
                    radius: 10,
                    seq_num: nwk_seq,
                    dst_ieee: None,
                    src_ieee: None,
                    multicast_ctrl: None,
                    source_route: None,
                };
                let aux = NwkAuxSecHeader::network_key(nwk_fc, COORD_IEEE, 0);
                let enc_nwk = encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux, aps_bytes, &aes)
                    .expect("nwk enc");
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
                    seq_num: Some(mac_seq),
                    dst_pan_id: Some(cfg.pan_id),
                    dst_addr: Addr::Short(cfg.short_addr),
                    src_pan_id: None,
                    src_addr: Addr::Short(0x0000),
                    aux_security: None,
                    header_ies: &[],
                    payload: &enc_nwk,
                };
                let mut psdu = [0u8; MAX_PSDU_LEN];
                let n = build_frame(&mac_fb, &mut psdu).expect("mac build");
                psdu[..n].to_vec()
            };

        // 1. ZDO MatchDescReq (profile_id = PROFILE_ZDO = 0x0000, cluster_id = 0x0006 == CLUSTER_ON_OFF)
        //    carrying bytes that would decode as ZCL OnOff::Off if dispatched to HA ZCL.
        let zdo_hdr = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: true,
            extended_header: false,
            dst_endpoint: Some(0),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF), // 0x0006 == ZDO Match_Desc_req
            profile_id: Some(PROFILE_ZDO),
            src_endpoint: Some(0),
            aps_counter: 0x41,
            ext_hdr: None,
        };
        let mut zdo_aps = zdo_hdr.encode();
        zdo_aps.extend_from_slice(&build_zcl_on_off(0x11, OnOffCmd::Off));
        let zdo_psdu = wrap_aps_in_mac(&zdo_aps, 0x70, 0x30, 600);

        let (zdo_tx, zdo_ev) = bulb.handle_rx_psdu(&zdo_psdu);
        assert!(
            bulb.on,
            "ZDO MatchDescReq (profile 0x0000, cluster 0x0006) must NOT mutate bulb on state"
        );
        assert!(
            zdo_ev.is_empty(),
            "ZDO MatchDescReq must not emit ZCL events, got {zdo_ev:?}"
        );
        assert_eq!(
            zdo_tx.len(),
            2,
            "unicast ZDO Data with ack_request=true should still emit Imm-Ack + APS ACK"
        );

        // 2. APS ACK frame with ack_request=true and HA profile / CLUSTER_ON_OFF must NOT
        //    mutate bulb state AND must NOT generate a nested APS ACK.
        let aps_ack_hdr = ApsHeader {
            frame_type: ApsFrameType::Ack,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: true,
            extended_header: false,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: 0x42,
            ext_hdr: None,
        };
        let mut ack_aps = aps_ack_hdr.encode();
        ack_aps.extend_from_slice(&build_zcl_on_off(0x12, OnOffCmd::Off));
        let ack_psdu = wrap_aps_in_mac(&ack_aps, 0x71, 0x31, 601);

        let (ack_tx, ack_ev) = bulb.handle_rx_psdu(&ack_psdu);
        assert!(bulb.on, "APS ACK frame must NOT mutate bulb on state");
        assert!(ack_ev.is_empty());
        assert_eq!(
            ack_tx.len(),
            1,
            "APS ACK must NOT trigger an APS ACK reply (only 5-byte MAC Imm-Ack)"
        );
        assert_eq!(ack_tx[0].len(), 5);
    }
}
