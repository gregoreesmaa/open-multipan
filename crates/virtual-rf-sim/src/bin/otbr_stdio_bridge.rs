// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-hardware `stdin`/`stdout` HDLC-Lite Spinel bridge for upstream `otbr-agent`.
//!
//! Wires a live `otbr-agent` process (via `spinel+hdlc+forkpty:///usr/local/bin/otbr_stdio_bridge`)
//! directly into the Open-MultiPAN stack:
//! `otbr-agent (IID 0, stdin/stdout)` <-> `DualCdcBridge` <-> `MultipanRcp<SimRadioHal>`
//! <-> `VirtualRfMedium` (clocked from `std::time::Instant`).
//!
//! When `--zigbee-chaos` (or `OPEN_MULTIPAN_ZIGBEE_CHAOS=1`) is enabled, an in-process
//! `ZigbeeHost` (`IID 1`) periodically injects a full Zigbee init + 20-bulb Groupcast burst
//! followed by a USB CDC DTR disconnect (`SoftResetIid` on IID 1) to verify Thread survival
//! under concurrent Zigbee traffic and crashes.
//!
//! When `--zigbee-tcp <addr>` (or `OPEN_MULTIPAN_ZIGBEE_TCP=<addr>`) is enabled, Port 1
//! (`HostPort::Zigbee`) is exposed over a non-blocking TCP socket so a live external
//! Zigbee host such as `zigbee-herdsman` (`adapter: zoh`) can share the same RCP
//! concurrently with `otbr-agent`.
//!
//! When `--rf-hub-listen <addr>` (or `OPEN_MULTIPAN_RF_HUB_LISTEN=<addr>`) or
//! `--rf-hub-connect <addr>` (or `OPEN_MULTIPAN_RF_HUB_CONNECT=<addr>`) is enabled,
//! multiple `otbr_stdio_bridge` instances form a virtual 802.15.4 RF medium over TCP
//! with real over-the-air RX and OpenThread ACK correlation.
//!
//! When `--pcap <path>` (or `OPEN_MULTIPAN_PCAP=<path>`) is enabled, every over-the-air
//! 802.15.4 TX frame (with valid FCS) and incoming RF hub RX frame (including ACKs) is
//! streamed live to a Wireshark-compatible libpcap `.pcap` file (`DLT 195`,
//! `LINKTYPE_IEEE802_15_4_WITHFCS`) and flushed after every packet.

use std::cell::RefCell;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use esp32s3_bridge::{DualCdcBridge, HdlcEncoder, HostPort};
use ieee802154_core::crc::{ieee802154_fcs, verify_ieee802154_fcs};
use ieee802154_core::frame::{parse_header_prefix, Addr, FrameType};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_rx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawRxMeta,
};
use multipan_rcp::{
    MultipanRcp, RadioHal, RxOutcome, TxPollOutcome, MAX_SPINEL_PACKET_LEN, SPINEL_STATUS_NO_ACK,
    SPINEL_STATUS_OK,
};
use virtual_rf_sim::medium::{frame_airtime_us, SimRadioHal, VirtualRfMedium};
use virtual_rf_sim::pcap::{PcapWriter, PCAP_DEFAULT_SNAPLEN};
use zigbee_host::{ZigbeeHost, ZigbeeHostConfig};

const THREAD_HW_ADDR_BASE: u64 = 0x0012_4B00_0001_0000;
const ZIGBEE_HW_ADDR_BASE: u64 = 0x0012_4B00_0002_0000;
const ZIGBEE_PAN_ID: u16 = 0x1A62;
const ZIGBEE_GROUP_ID: u16 = 0x0001;
const SHARED_CHANNEL: u8 = 15;
const SPINEL_STATUS_RESET_POWER_ON: u8 = 112;
const ZIGBEE_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

const POLL_INTERVAL: Duration = Duration::from_millis(2);
const POLL_INTERVAL_RF_HUB: Duration = Duration::from_millis(1);
const ZIGBEE_CHAOS_INTERVAL: Duration = Duration::from_secs(2);
const RF_DEFAULT_RSSI: i8 = -55;
const RF_NOISE_FLOOR: i8 = -95;
const PENDING_ACK_TIMEOUT: Duration = Duration::from_millis(40);
const RF_HUB_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(200);
const RF_HUB_MAX_PENDING_TX: usize = 64 * 1024;
const RF_HUB_MAX_RX_BUF: usize = 4096;
const RF_HUB_MAX_PSDU_LEN: usize = 127;

const fn thread_hw_addr(node_id: u8) -> u64 {
    THREAD_HW_ADDR_BASE | (node_id as u64)
}

const fn zigbee_hw_addr(node_id: u8) -> u64 {
    ZIGBEE_HW_ADDR_BASE | (node_id as u64)
}

const fn iid_idx(iid: Iid) -> Option<usize> {
    match iid {
        Iid::Thread => Some(0),
        Iid::Zigbee => Some(1),
        Iid::Control | Iid::Reserved => None,
    }
}

struct PendingAckWait {
    iid: Iid,
    tid: u8,
    dsn: u8,
    header_updated: u8,
    tx_key_id: u8,
    tx_frame_counter: u32,
    deadline: Instant,
}

#[derive(Clone, Copy)]
struct RfPacket {
    channel: u8,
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

struct RfHubServer {
    listener: TcpListener,
    peers: Vec<RfPeer>,
    alive_scratch: Vec<bool>,
    forward_scratch: Vec<(usize, RfPacket)>,
}

impl RfHubServer {
    fn bind(addr: &str) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            peers: Vec::new(),
            alive_scratch: Vec::new(),
            forward_scratch: Vec::new(),
        })
    }

    #[cfg(test)]
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    fn poll_accept(&mut self) {
        for _ in 0..16 {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Ok(peer) = RfPeer::new(stream) {
                        self.peers.push(peer);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    fn broadcast_local_tx(&mut self, channel: u8, rssi: i8, psdu: &[u8]) {
        self.poll_accept();
        self.peers
            .retain_mut(|peer| peer.queue_frame(channel, rssi, psdu));
    }

    fn poll_rx(&mut self, out: &mut Vec<RfPacket>) {
        self.poll_accept();
        self.alive_scratch.clear();
        self.alive_scratch.resize(self.peers.len(), true);
        self.forward_scratch.clear();

        for (i, peer) in self.peers.iter_mut().enumerate() {
            if !peer.flush_tx() {
                self.alive_scratch[i] = false;
                continue;
            }
            let before = out.len();
            if !peer.read_frames(out) {
                self.alive_scratch[i] = false;
            }
            for pkt in &out[before..] {
                self.forward_scratch.push((i, *pkt));
            }
        }

        // Forward every frame received from peer `src` to all other connected peers.
        for &(src, ref pkt) in &self.forward_scratch {
            for (dst, peer) in self.peers.iter_mut().enumerate() {
                if dst != src
                    && self.alive_scratch[dst]
                    && !peer.queue_frame(pkt.channel, pkt.rssi, pkt.as_slice())
                {
                    self.alive_scratch[dst] = false;
                }
            }
        }

        let mut idx = 0;
        let alive = &self.alive_scratch;
        self.peers.retain(|_| {
            let keep = alive[idx];
            idx += 1;
            keep
        });
    }

    fn flush_tx(&mut self) {
        self.peers.retain_mut(RfPeer::flush_tx);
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

struct PcapSink {
    writer: BufWriter<File>,
    packet_count: usize,
}

impl PcapSink {
    fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        let global_hdr = PcapWriter::with_capacity(24);
        writer.write_all(global_hdr.as_bytes())?;
        writer.flush()?;
        Ok(Self {
            writer,
            packet_count: 0,
        })
    }

    fn record_frame(&mut self, timestamp_us: u64, frame_with_fcs: &[u8]) {
        if frame_with_fcs.is_empty() {
            return;
        }
        let ts_sec = (timestamp_us / 1_000_000) as u32;
        let ts_usec = (timestamp_us % 1_000_000) as u32;
        let orig_len = u32::try_from(frame_with_fcs.len()).unwrap_or(u32::MAX);
        let incl_len = orig_len.min(PCAP_DEFAULT_SNAPLEN);

        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
        hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        hdr[8..12].copy_from_slice(&incl_len.to_le_bytes());
        hdr[12..16].copy_from_slice(&orig_len.to_le_bytes());

        if self.writer.write_all(&hdr).is_ok()
            && self
                .writer
                .write_all(&frame_with_fcs[..incl_len as usize])
                .is_ok()
            && self.writer.flush().is_ok()
        {
            self.packet_count += 1;
        }
    }

    fn packet_count(&self) -> usize {
        self.packet_count
    }
}

fn stamp_fcs_if_needed<'a>(psdu: &'a [u8], buf: &'a mut [u8; RF_HUB_MAX_PSDU_LEN]) -> &'a [u8] {
    // Real 802.15.4 hardware computes and appends the 2-byte FCS on TX; OpenThread
    // Spinel StreamRaw TX leaves placeholder FCS bytes. Stamp a valid FCS if needed so
    // peer RCPs and Wireshark pass `verify_ieee802154_fcs`.
    if psdu.len() >= 4 && !verify_ieee802154_fcs(psdu) {
        let len = psdu.len();
        buf[..len - 2].copy_from_slice(&psdu[..len - 2]);
        let fcs = ieee802154_fcs(&buf[..len - 2]).to_le_bytes();
        buf[len - 2] = fcs[0];
        buf[len - 1] = fcs[1];
        &buf[..len]
    } else {
        psdu
    }
}

enum RfHub {
    Server(RfHubServer),
    Client(RfHubClient),
}

impl RfHub {
    fn send_stamped_tx(&mut self, channel: u8, psdu: &[u8]) {
        if psdu.is_empty() || psdu.len() > RF_HUB_MAX_PSDU_LEN {
            return;
        }
        match self {
            Self::Server(s) => s.broadcast_local_tx(channel, RF_DEFAULT_RSSI, psdu),
            Self::Client(c) => c.send_local_tx(channel, RF_DEFAULT_RSSI, psdu),
        }
    }

    fn poll_rx(&mut self, out: &mut Vec<RfPacket>) {
        match self {
            Self::Server(s) => s.poll_rx(out),
            Self::Client(c) => c.poll_rx(out),
        }
    }

    fn flush_tx(&mut self) {
        match self {
            Self::Server(s) => s.flush_tx(),
            Self::Client(c) => c.flush_tx(),
        }
    }
}

struct StdioBridgeState {
    start: Instant,
    sim_time_offset_us: u64,
    rf_clock_drift_ppm: i32,
    rf_ack_drop_pct: u8,
    ack_drop_rng: u64,
    medium: Rc<RefCell<VirtualRfMedium>>,
    rcp: MultipanRcp<SimRadioHal>,
    bridge: DualCdcBridge<4096, 4096, 512>,
    zigbee_host: ZigbeeHost,
    completed_scratch: Vec<usize>,
    pending_ack_wait: [Option<PendingAckWait>; 2],
    trace_file: Option<File>,
    pcap: Option<PcapSink>,
    chaos_cycles: u64,
    chaos_toggle_on: bool,
}

impl StdioBridgeState {
    #[cfg(test)]
    fn new(trace: bool) -> Self {
        Self::with_node_id(trace, 1)
    }

    fn with_node_id(trace: bool, node_id: u8) -> Self {
        let trace_file = if trace {
            File::create("/tmp/bridge-trace.log").ok()
        } else {
            None
        };
        let t_hw_addr = thread_hw_addr(node_id);
        let z_hw_addr = zigbee_hw_addr(node_id);
        let medium = Rc::new(RefCell::new(VirtualRfMedium::new()));
        let hal = SimRadioHal::new(Rc::clone(&medium), SHARED_CHANNEL);
        let mut rcp = MultipanRcp::new(hal);
        // The multi-container TCP RF-hub simulator tracks per-node ACK waits
        // across asynchronous TCP links; disable RCP-local ACK wait here while
        // bare-metal EFR32MG24 hardware keeps `rcp_ack_wait = true` by default.
        rcp.set_rcp_ack_wait(false);
        rcp.set_hw_addr(Iid::Thread, t_hw_addr);
        rcp.set_hw_addr(Iid::Zigbee, z_hw_addr);

        let mut bridge: DualCdcBridge<4096, 4096, 512> = DualCdcBridge::new();
        bridge.on_control_line_state(HostPort::Thread, true, true);
        bridge.on_control_line_state(HostPort::Zigbee, true, true);

        let zb_cfg =
            ZigbeeHostConfig::new(ZIGBEE_PAN_ID, z_hw_addr, ZIGBEE_NWK_KEY, SHARED_CHANNEL);
        let mut zigbee_host = ZigbeeHost::new(zb_cfg);
        zigbee_host.register_group(ZIGBEE_GROUP_ID, 0x1001u16..=0x1014u16);

        let ack_drop_seed = 0x9E37_79B9_7F4A_7C15u64 ^ (u64::from(node_id) << 32) ^ 0xA5A5_5A5A;
        let mut state = Self {
            start: Instant::now(),
            sim_time_offset_us: 0,
            rf_clock_drift_ppm: 0,
            rf_ack_drop_pct: 0,
            ack_drop_rng: if ack_drop_seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                ack_drop_seed
            },
            medium,
            rcp,
            bridge,
            zigbee_host,
            completed_scratch: Vec::with_capacity(16),
            pending_ack_wait: [None, None],
            trace_file,
            pcap: None,
            chaos_cycles: 0,
            chaos_toggle_on: false,
        };
        state.emit_power_on_reset(Iid::Thread);
        state
    }

    fn set_sim_time_offset_us(&mut self, offset_us: u64) {
        self.sim_time_offset_us = offset_us;
        self.medium.borrow_mut().advance_to(offset_us);
    }

    fn set_rf_clock_drift_ppm(&mut self, drift_ppm: i32) {
        self.rf_clock_drift_ppm = drift_ppm;
    }

    fn set_rf_ack_drop_pct(&mut self, drop_pct: u8) {
        self.rf_ack_drop_pct = drop_pct.min(100);
    }

    fn sim_time_for_elapsed_us(&self, elapsed_us: u64) -> u64 {
        let drift_delta =
            (i128::from(elapsed_us) * i128::from(self.rf_clock_drift_ppm)) / 1_000_000;
        let skewed_us =
            u64::try_from((i128::from(elapsed_us) + drift_delta).max(0)).unwrap_or(u64::MAX);
        self.sim_time_offset_us.wrapping_add(skewed_us)
    }

    fn now_us(&self) -> u64 {
        self.sim_time_for_elapsed_us(self.start.elapsed().as_micros() as u64)
    }

    fn should_drop_ack(&mut self) -> bool {
        if self.rf_ack_drop_pct == 0 {
            return false;
        }
        if self.rf_ack_drop_pct >= 100 {
            return true;
        }
        // Fast deterministic xorshift64*.
        let mut x = self.ack_drop_rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.ack_drop_rng = x;
        let roll = x.wrapping_mul(0x2545_F491_4F6C_DD1D) % 100;
        roll < u64::from(self.rf_ack_drop_pct)
    }

    fn set_pcap_sink(&mut self, pcap: PcapSink) {
        self.pcap = Some(pcap);
    }

    fn log_trace(&mut self, args: std::fmt::Arguments<'_>) {
        if let Some(ref mut f) = self.trace_file {
            let _ = writeln!(f, "{args}");
            let _ = f.flush();
        }
    }

    #[cfg(test)]
    fn advance_clock(&mut self, now_us: u64) {
        self.advance_clock_with_hub(now_us, None);
    }

    fn advance_clock_with_hub(&mut self, now_us: u64, mut rf_hub: Option<&mut RfHub>) {
        let mut medium = self.medium.borrow_mut();
        medium.advance_to(now_us);
        medium.pop_completed_indices(now_us, &mut self.completed_scratch);
        if rf_hub.is_some() || self.pcap.is_some() {
            let mut fcs_buf = [0u8; RF_HUB_MAX_PSDU_LEN];
            for &idx in &self.completed_scratch {
                let frame = medium.frame(idx);
                let psdu = frame.bytes.as_slice();
                if psdu.is_empty() || psdu.len() > RF_HUB_MAX_PSDU_LEN {
                    continue;
                }
                let channel = frame.channel;
                let stamped = stamp_fcs_if_needed(psdu, &mut fcs_buf);
                if let Some(hub) = rf_hub.as_deref_mut() {
                    hub.send_stamped_tx(channel, stamped);
                }
                if let Some(ref mut pcap) = self.pcap {
                    pcap.record_frame(now_us, stamped);
                }
            }
        }
    }

    fn flush_immediate_ack_to_hub(&mut self, up_to_us: u64, now_us: u64, hub: &mut RfHub) {
        let mut medium = self.medium.borrow_mut();
        medium.pop_completed_indices(up_to_us, &mut self.completed_scratch);
        let mut fcs_buf = [0u8; RF_HUB_MAX_PSDU_LEN];
        for &idx in &self.completed_scratch {
            let frame = medium.frame(idx);
            let psdu = frame.bytes.as_slice();
            if psdu.is_empty() || psdu.len() > RF_HUB_MAX_PSDU_LEN {
                continue;
            }
            let channel = frame.channel;
            let stamped = stamp_fcs_if_needed(psdu, &mut fcs_buf);
            hub.send_stamped_tx(channel, stamped);
            if let Some(ref mut pcap) = self.pcap {
                pcap.record_frame(now_us, stamped);
            }
        }
    }

    fn emit_tx_done_no_ack(&mut self, pending: PendingAckWait) {
        let mut resp = [0u8; 64];
        resp[0] = SpinelHeader::new(pending.iid, pending.tid).to_byte();
        resp[1] = SpinelCmd::PropValueIs as u8;
        resp[2] = SpinelProp::LastStatus.to_u32() as u8;
        resp[3] = SPINEL_STATUS_NO_ACK;
        resp[4] = 0;
        resp[5] = pending.header_updated;
        let mut len = 6;
        if pending.header_updated != 0 {
            resp[len] = pending.tx_key_id;
            resp[len + 1..len + 5].copy_from_slice(&pending.tx_frame_counter.to_le_bytes());
            len += 5;
        }
        self.log_trace(format_args!(
            "[rf-hub ack-timeout] iid={:?} tid={} dsn={}",
            pending.iid, pending.tid, pending.dsn
        ));
        self.feed_radio_spinel(&resp[..len]);
    }

    fn emit_tx_done_with_ack(
        &mut self,
        pending: PendingAckWait,
        channel: u8,
        rssi: i8,
        ack_psdu: &[u8],
        now_us: u64,
    ) {
        let mut buf = [0u8; 256];
        buf[0] = SpinelHeader::new(pending.iid, pending.tid).to_byte();
        buf[1] = SpinelCmd::PropValueIs as u8;
        buf[2] = SpinelProp::LastStatus.to_u32() as u8;
        buf[3] = SPINEL_STATUS_OK;
        buf[4] = u8::from((ack_psdu[0] & 0x10) != 0);
        buf[5] = pending.header_updated;
        let meta = StreamRawRxMeta {
            rssi,
            noise_floor: RF_NOISE_FLOOR,
            flags: 0,
            channel,
            lqi: 255,
            timestamp_us: now_us,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        };
        if let Ok(meta_len) = encode_stream_raw_rx(ack_psdu, &meta, &mut buf[6..]) {
            let mut total = 6 + meta_len;
            if pending.header_updated != 0 && total + 5 <= buf.len() {
                buf[total] = pending.tx_key_id;
                buf[total + 1..total + 5].copy_from_slice(&pending.tx_frame_counter.to_le_bytes());
                total += 5;
            }
            self.log_trace(format_args!(
                "[rf-hub ack-rx] iid={:?} tid={} dsn={} ack_len={} hdr_upd={}",
                pending.iid,
                pending.tid,
                pending.dsn,
                ack_psdu.len(),
                pending.header_updated
            ));
            self.feed_radio_spinel(&buf[..total]);
        }
    }

    fn clear_pending_ack_wait(&mut self, iid: Iid) {
        if let Some(slot) = iid_idx(iid) {
            self.pending_ack_wait[slot] = None;
        }
    }

    fn check_pending_ack_timeout(&mut self) {
        let now = Instant::now();
        for idx in 0..self.pending_ack_wait.len() {
            if self.pending_ack_wait[idx]
                .as_ref()
                .is_some_and(|p| now >= p.deadline)
            {
                if let Some(pending) = self.pending_ack_wait[idx].take() {
                    self.emit_tx_done_no_ack(pending);
                }
            }
        }
    }

    fn handle_rf_rx(&mut self, pkt: &RfPacket, now_us: u64, rf_hub: &mut RfHub) {
        if pkt.channel != self.rcp.channel() {
            return;
        }
        let psdu = pkt.as_slice();
        if let Some(ref mut pcap) = self.pcap {
            pcap.record_frame(now_us, psdu);
        }
        if psdu.len() >= 5 && (psdu[0] & 0x07) == 0x02 && verify_ieee802154_fcs(psdu) {
            if self.should_drop_ack() {
                let drop_pct = self.rf_ack_drop_pct;
                self.log_trace(format_args!(
                    "[rf-hub ack-drop] pct={drop_pct} dsn={}",
                    psdu[2]
                ));
                return;
            }
            if let Ok(ack_hdr) = parse_header_prefix(&psdu[..psdu.len() - 2]) {
                if let Some(ack_dsn) = ack_hdr.seq_num {
                    let rcp = &self.rcp;
                    if let Some(slot) = self.pending_ack_wait.iter_mut().find(|slot| {
                        slot.as_ref().is_some_and(|p| {
                            if ack_dsn != p.dsn {
                                return false;
                            }
                            if let Some(cfg) = rcp.pan_config(p.iid) {
                                if let Some(ack_pan) = ack_hdr.dst_pan_id {
                                    if cfg.pan_id != 0xFFFF && cfg.pan_id != ack_pan {
                                        return false;
                                    }
                                }
                                match ack_hdr.dst_addr {
                                    Addr::Short(s) => {
                                        if cfg.short_addr != 0xFFFF && s != cfg.short_addr {
                                            return false;
                                        }
                                    }
                                    Addr::Extended(e) => {
                                        if cfg.ext_addr != 0 && e != cfg.ext_addr {
                                            return false;
                                        }
                                    }
                                    Addr::None => {}
                                }
                            }
                            true
                        })
                    }) {
                        if let Some(pending) = slot.take() {
                            if self.rcp.arbiter().active_tx_iid_at(self.rcp.hal().now_us())
                                == Some(pending.iid)
                            {
                                self.rcp.arbiter_mut().mark_tx_complete();
                            }
                            self.emit_tx_done_with_ack(
                                pending,
                                pkt.channel,
                                pkt.rssi,
                                psdu,
                                now_us,
                            );
                        }
                        return;
                    }
                }
            }
        }

        let rx_now_us = now_us
            .max(self.medium.borrow().now_us())
            .max(self.rcp.hal().last_tx_end_us());
        let rx_start_us = rx_now_us.saturating_sub(frame_airtime_us(psdu.len()));
        self.rcp
            .on_header_prefix(&psdu[..psdu.len().min(32)], rx_start_us, Some(psdu.len()));
        if let RxOutcome::Received {
            packets,
            count,
            ack_sent,
            ..
        } = self.rcp.on_frame_received(psdu, rx_now_us)
        {
            for spinel_pkt in packets[..count].iter().flatten() {
                self.feed_radio_spinel(spinel_pkt.as_bytes());
            }
            if ack_sent {
                self.flush_immediate_ack_to_hub(rx_now_us.saturating_add(4_000), now_us, rf_hub);
            }
        }
    }

    fn emit_power_on_reset(&mut self, iid: Iid) {
        let frame = SpinelFrame {
            header: SpinelHeader::new(iid, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::LastStatus),
            payload: &[SPINEL_STATUS_RESET_POWER_ON],
        };
        let mut raw = [0u8; 32];
        if let Ok(n) = encode_spinel_frame(&frame, &mut raw) {
            self.feed_radio_spinel(&raw[..n]);
        }
    }

    fn feed_radio_spinel(&mut self, spinel_bytes: &[u8]) {
        let mut hdlc = [0u8; 1040];
        if let Ok(n) = HdlcEncoder::encode(spinel_bytes, &mut hdlc) {
            self.bridge.feed_radio_bytes(&hdlc[..n]);
        }
    }

    fn feed_host_spinel(&mut self, port: HostPort, spinel_bytes: &[u8]) {
        let mut hdlc = [0u8; 1040];
        if let Ok(n) = HdlcEncoder::encode(spinel_bytes, &mut hdlc) {
            self.bridge.feed_host_bytes(port, &hdlc[..n]);
        }
    }

    fn feed_thread_bytes(&mut self, chunk: &[u8]) {
        self.bridge.feed_host_bytes(HostPort::Thread, chunk);
    }

    fn pump_bridge_to_rcp(&mut self) {
        let mut frame_buf = [0u8; 512];
        while let Ok(Some((_port, len))) = self.bridge.poll_radio_tx_frame(&mut frame_buf) {
            let raw = &frame_buf[..len];
            let decoded_meta = decode_spinel_frame(raw)
                .ok()
                .map(|f| (f.header.iid, f.header.tid, f.cmd, f.prop, f.payload.len()));

            if let Some((iid, tid, cmd, prop, payload_len)) = decoded_meta {
                self.log_trace(format_args!(
                    "[spinel host->rcp] iid={iid:?} tid={tid} cmd={cmd:?} prop={prop:?} len={payload_len}"
                ));
            } else {
                self.log_trace(format_args!(
                    "[spinel host->rcp] raw_len={len} (decode error) hex={raw:02X?}"
                ));
            }

            let is_stream_raw_tx = matches!(
                decoded_meta,
                Some((
                    _,
                    _,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::StreamRaw),
                    _
                ))
            );

            match self.rcp.handle_spinel_frame(raw) {
                Ok(Some(resp)) => {
                    if let Some((iid, _, SpinelCmd::SoftResetIid | SpinelCmd::Reset, _, _)) =
                        decoded_meta
                    {
                        self.clear_pending_ack_wait(iid);
                    }
                    // For legacy `!ot_meta` `StreamRaw` TX commands that still return an
                    // immediate `SPINEL_STATUS_OK`, suppress it so the host receives only
                    // the single TX-done `PropValueIs(LastStatus, ...)` emitted by
                    // `poll_tx_with_spinel` when the radio actually completes TX.
                    // (`ot_meta == true` already returns `Ok(None)`.)
                    let defer_to_tx_done = is_stream_raw_tx
                        && decode_spinel_frame(resp.as_bytes()).is_ok_and(|r| {
                            r.cmd == SpinelCmd::PropValueIs
                                && r.prop == Some(SpinelProp::LastStatus)
                                && r.payload == [SPINEL_STATUS_OK]
                        });

                    if !defer_to_tx_done {
                        if self.trace_file.is_some() {
                            if let Ok(r) = decode_spinel_frame(resp.as_bytes()) {
                                self.log_trace(format_args!(
                                    "[spinel rcp->host] iid={:?} tid={} cmd={:?} prop={:?} len={} payload={:02X?}",
                                    r.header.iid,
                                    r.header.tid,
                                    r.cmd,
                                    r.prop,
                                    r.payload.len(),
                                    &r.payload[..r.payload.len().min(24)]
                                ));
                            }
                        }
                        self.feed_radio_spinel(resp.as_bytes());
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    self.log_trace(format_args!("[spinel rcp err] {err}"));
                }
            }
        }
    }

    #[cfg(test)]
    fn poll_rcp_tx(&mut self) {
        self.poll_rcp_tx_with_hub(false);
    }

    fn poll_rcp_tx_with_hub(&mut self, rf_hub_active: bool) {
        let mut tx_done_buf = [0u8; MAX_SPINEL_PACKET_LEN];
        for _ in 0..64 {
            let tx_count_before = self.medium.borrow().total_frames();
            let (outcome, written) = self.rcp.poll_tx_with_spinel(&mut tx_done_buf);
            if let Some(n) = written {
                let mut deferred_for_ack = false;
                if rf_hub_active {
                    if let TxPollOutcome::Transmitted { iid, tid } = outcome {
                        let ack_req_dsn = {
                            let medium = self.medium.borrow();
                            let after = medium.total_frames();
                            if after > tx_count_before {
                                let psdu = medium.frame(after - 1).bytes.as_slice();
                                if psdu.len() >= 2 {
                                    parse_header_prefix(&psdu[..psdu.len() - 2]).ok().and_then(
                                        |hdr| {
                                            if hdr.fcf.ack_request
                                                && hdr.fcf.frame_type != FrameType::Ack
                                            {
                                                hdr.seq_num
                                            } else {
                                                None
                                            }
                                        },
                                    )
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        };
                        if let (Some(dsn), Some(slot)) = (ack_req_dsn, iid_idx(iid)) {
                            if let Some(old) = self.pending_ack_wait[slot].take() {
                                self.emit_tx_done_no_ack(old);
                            }
                            let (hdr_upd, tx_key_id, tx_frame_counter) =
                                self.rcp.last_tx_sec_meta();
                            let header_updated = u8::from(hdr_upd);
                            self.pending_ack_wait[slot] = Some(PendingAckWait {
                                iid,
                                tid,
                                dsn,
                                header_updated,
                                tx_key_id,
                                tx_frame_counter,
                                deadline: Instant::now() + PENDING_ACK_TIMEOUT,
                            });
                            self.log_trace(format_args!(
                                "[rf-hub ack-wait] iid={iid:?} tid={tid} dsn={dsn}"
                            ));
                            deferred_for_ack = true;
                        }
                    }
                }
                if !deferred_for_ack {
                    self.log_trace(format_args!("[spinel tx-done] outcome={outcome:?} len={n}"));
                    self.feed_radio_spinel(&tx_done_buf[..n]);
                }
            }
            match outcome {
                TxPollOutcome::Idle
                | TxPollOutcome::Busy
                | TxPollOutcome::ScheduledWait { .. }
                | TxPollOutcome::DeferredLocal { .. }
                | TxPollOutcome::CcaRetryQueued { .. } => break,
                TxPollOutcome::Transmitted { .. }
                | TxPollOutcome::ChannelAccessFailure { .. }
                | TxPollOutcome::HalError { .. } => {}
            }
        }
    }

    fn drain_thread_stdout(&mut self, stdout: &mut impl Write) -> io::Result<()> {
        let mut out_buf = [0u8; 1040];
        let mut wrote_any = false;
        while let Ok(Some(n)) = self
            .bridge
            .poll_host_rx_hdlc(HostPort::Thread, &mut out_buf)
        {
            stdout.write_all(&out_buf[..n])?;
            wrote_any = true;
        }
        if wrote_any {
            stdout.flush()?;
        }
        Ok(())
    }

    fn drain_zigbee_rx(&mut self, now_us: u64) {
        let mut frame_buf = [0u8; 512];
        while let Ok(Some(n)) = self
            .bridge
            .pop_host_rx_frame(HostPort::Zigbee, &mut frame_buf)
        {
            let _ = self.zigbee_host.handle_spinel_rx(&frame_buf[..n], now_us);
        }
    }

    fn drain_zigbee_rx_discard(&mut self) {
        let mut out_buf = [0u8; 1040];
        while let Ok(Some(_)) = self
            .bridge
            .poll_host_rx_hdlc(HostPort::Zigbee, &mut out_buf)
        {}
    }

    fn on_zigbee_tcp_connect(&mut self) {
        self.clear_pending_ack_wait(Iid::Zigbee);
        self.drain_zigbee_rx_discard();
        self.bridge
            .on_control_line_state(HostPort::Zigbee, true, true);
        self.emit_power_on_reset(Iid::Zigbee);
        self.log_trace(format_args!("[zigbee-tcp] client connected"));
    }

    fn on_zigbee_tcp_disconnect(&mut self) {
        self.clear_pending_ack_wait(Iid::Zigbee);
        self.bridge.on_host_disconnect(HostPort::Zigbee);
        self.pump_bridge_to_rcp();
        self.log_trace(format_args!(
            "[zigbee-tcp] client disconnected -> SoftResetIid(Zigbee)"
        ));
        self.drain_zigbee_rx_discard();
    }

    fn inject_zigbee_chaos_cycle(&mut self, now_us: u64, rf_hub_active: bool) {
        self.chaos_cycles += 1;
        self.chaos_toggle_on = !self.chaos_toggle_on;

        // Reconnect Zigbee CDC port and re-initialize IID 1 on the RCP.
        self.bridge
            .on_control_line_state(HostPort::Zigbee, true, true);
        let init_frames = self.zigbee_host.init_spinel_frames();
        for frame in &init_frames {
            self.feed_host_spinel(HostPort::Zigbee, frame);
        }

        // Fire a 20-bulb burst (coalesced into 1 Groupcast by StormShaper).
        for addr in 0x1001u16..=0x1014u16 {
            self.zigbee_host
                .command_light_on_off(addr, self.chaos_toggle_on, now_us);
        }
        let burst_frames = self.zigbee_host.tick(now_us.saturating_add(150_000));
        for frame in &burst_frames {
            self.feed_host_spinel(HostPort::Zigbee, frame);
        }

        // Pump Zigbee frames into the RCP & arbiter before simulating a host crash.
        self.pump_bridge_to_rcp();
        self.poll_rcp_tx_with_hub(rf_hub_active);

        // Simulate Zigbee host crash / USB CDC DTR drop -> injects SoftResetIid on IID 1 only.
        self.clear_pending_ack_wait(Iid::Zigbee);
        self.bridge.on_host_disconnect(HostPort::Zigbee);
        self.pump_bridge_to_rcp();
        self.drain_zigbee_rx(now_us);

        let t = self.rcp.telemetry();
        let soft_resets = t.soft_resets;
        let tx_frames = t.tx_frames;
        let csl_deferrals = t.csl_deferrals;
        let cycles = self.chaos_cycles;
        self.log_trace(format_args!(
            "[zigbee-chaos] cycle={} init={} burst={} soft_resets={} rcp_tx={} csl_deferrals={}",
            cycles,
            init_frames.len(),
            burst_frames.len(),
            soft_resets,
            tx_frames,
            csl_deferrals,
        ));
    }
}

const ZIGBEE_TCP_MAX_PENDING_TX: usize = 64 * 1024;
const ZIGBEE_TCP_MAX_TX_FRAMES_PER_TICK: usize = 16;

struct ZigbeeTcpServer {
    listener: TcpListener,
    client: Option<TcpStream>,
    pending_tx: Vec<u8>,
    pending_tx_off: usize,
}

impl ZigbeeTcpServer {
    fn bind(addr: &str) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            client: None,
            pending_tx: Vec::new(),
            pending_tx_off: 0,
        })
    }

    #[cfg(test)]
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    fn clear_pending_tx(&mut self) {
        self.pending_tx.clear();
        self.pending_tx_off = 0;
    }

    fn disconnect_client(&mut self, state: &mut StdioBridgeState) {
        self.client = None;
        self.clear_pending_tx();
        state.on_zigbee_tcp_disconnect();
    }

    fn poll_accept_and_rx(&mut self, state: &mut StdioBridgeState) {
        if self.client.is_none() {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
                    if let Err(err) = stream.set_nonblocking(true) {
                        state.log_trace(format_args!(
                            "[zigbee-tcp] rejecting client: set_nonblocking failed: {err}"
                        ));
                    } else {
                        let _ = stream.set_nodelay(true);
                        self.clear_pending_tx();
                        self.client = Some(stream);
                        state.on_zigbee_tcp_connect();
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => {
                    state.log_trace(format_args!("[zigbee-tcp] accept error: {err}"));
                }
            }
        }

        let mut disconnected = false;
        if let Some(ref mut stream) = self.client {
            let mut buf = [0u8; 512];
            for _ in 0..16 {
                match stream.read(&mut buf) {
                    Ok(0) => {
                        disconnected = true;
                        break;
                    }
                    Ok(n) => {
                        state.bridge.feed_host_bytes(HostPort::Zigbee, &buf[..n]);
                        state.pump_bridge_to_rcp();
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }

        if disconnected {
            self.disconnect_client(state);
        }
    }

    fn drain_tx(&mut self, state: &mut StdioBridgeState) -> bool {
        let mut wrote_any = false;
        let mut disconnected = false;

        if let Some(ref mut stream) = self.client {
            let mut would_block = false;

            // 1. Flush any buffered remainder from a previous non-blocking write.
            while self.pending_tx_off < self.pending_tx.len() {
                match stream.write(&self.pending_tx[self.pending_tx_off..]) {
                    Ok(0) => {
                        disconnected = true;
                        break;
                    }
                    Ok(n) => {
                        self.pending_tx_off += n;
                        wrote_any = true;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        would_block = true;
                        break;
                    }
                    Err(_) => {
                        disconnected = true;
                        break;
                    }
                }
            }

            if self.pending_tx_off >= self.pending_tx.len() {
                self.pending_tx.clear();
                self.pending_tx_off = 0;
            }

            // 2. Only pop new HDLC frames once pending_tx is completely drained.
            if !disconnected && !would_block {
                let mut out_buf = [0u8; 1040];
                for _ in 0..ZIGBEE_TCP_MAX_TX_FRAMES_PER_TICK {
                    let Ok(Some(n)) = state
                        .bridge
                        .poll_host_rx_hdlc(HostPort::Zigbee, &mut out_buf)
                    else {
                        break;
                    };

                    let queued = self.pending_tx.len().saturating_sub(self.pending_tx_off);
                    if queued.saturating_add(n) > ZIGBEE_TCP_MAX_PENDING_TX {
                        disconnected = true;
                        break;
                    }
                    self.pending_tx.extend_from_slice(&out_buf[..n]);

                    while self.pending_tx_off < self.pending_tx.len() {
                        match stream.write(&self.pending_tx[self.pending_tx_off..]) {
                            Ok(0) => {
                                disconnected = true;
                                break;
                            }
                            Ok(written) => {
                                self.pending_tx_off += written;
                                wrote_any = true;
                            }
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                would_block = true;
                                break;
                            }
                            Err(_) => {
                                disconnected = true;
                                break;
                            }
                        }
                    }

                    if self.pending_tx_off >= self.pending_tx.len() {
                        self.pending_tx.clear();
                        self.pending_tx_off = 0;
                    }

                    if disconnected || would_block {
                        break;
                    }
                }
            }
        }

        if disconnected {
            self.disconnect_client(state);
        }

        wrote_any
    }
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn parse_opt_arg(args: &[String], flag: &str, env_var: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut i = 1;
    while i < args.len() {
        if args[i] == flag {
            if let Some(val) = args.get(i + 1) {
                if !val.is_empty() {
                    return Some(val.clone());
                }
            }
        } else if let Some(val) = args[i].strip_prefix(&prefix) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
        i += 1;
    }
    std::env::var(env_var).ok().filter(|v| !v.is_empty())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let trace = args.iter().any(|a| a == "--trace") || env_flag_enabled("OPEN_MULTIPAN_TRACE");
    let zigbee_chaos = args.iter().any(|a| a == "--zigbee-chaos")
        || env_flag_enabled("OPEN_MULTIPAN_ZIGBEE_CHAOS");
    let zigbee_tcp_addr = parse_opt_arg(&args, "--zigbee-tcp", "OPEN_MULTIPAN_ZIGBEE_TCP");
    let rf_hub_listen = parse_opt_arg(&args, "--rf-hub-listen", "OPEN_MULTIPAN_RF_HUB_LISTEN");
    let rf_hub_connect = parse_opt_arg(&args, "--rf-hub-connect", "OPEN_MULTIPAN_RF_HUB_CONNECT");
    let pcap_path = parse_opt_arg(&args, "--pcap", "OPEN_MULTIPAN_PCAP");
    let node_id: u8 = match parse_opt_arg(&args, "--node-id", "OPEN_MULTIPAN_NODE_ID") {
        Some(raw) => match raw.parse::<u8>() {
            Ok(v) => v,
            Err(err) => {
                eprintln!("[otbr_stdio_bridge] invalid --node-id '{raw}': {err}");
                return ExitCode::FAILURE;
            }
        },
        None => 1,
    };
    let sim_time_offset_us: u64 = match parse_opt_arg(
        &args,
        "--sim-time-offset-us",
        "OPEN_MULTIPAN_SIM_TIME_OFFSET_US",
    ) {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => v,
            Err(err) => {
                eprintln!("[otbr_stdio_bridge] invalid --sim-time-offset-us '{raw}': {err}");
                return ExitCode::FAILURE;
            }
        },
        None => 0,
    };
    let rf_clock_drift_ppm: i32 = match parse_opt_arg(
        &args,
        "--rf-clock-drift-ppm",
        "OPEN_MULTIPAN_RF_CLOCK_DRIFT_PPM",
    ) {
        Some(raw) => match raw.parse::<i32>() {
            Ok(v) => v,
            Err(err) => {
                eprintln!("[otbr_stdio_bridge] invalid --rf-clock-drift-ppm '{raw}': {err}");
                return ExitCode::FAILURE;
            }
        },
        None => 0,
    };
    let rf_ack_drop_pct: u8 =
        match parse_opt_arg(&args, "--rf-ack-drop-pct", "OPEN_MULTIPAN_RF_ACK_DROP_PCT") {
            Some(raw) => match raw.parse::<u8>() {
                Ok(v) if v <= 100 => v,
                Ok(v) => {
                    eprintln!(
                        "[otbr_stdio_bridge] invalid --rf-ack-drop-pct '{v}': must be in 0..=100"
                    );
                    return ExitCode::FAILURE;
                }
                Err(err) => {
                    eprintln!("[otbr_stdio_bridge] invalid --rf-ack-drop-pct '{raw}': {err}");
                    return ExitCode::FAILURE;
                }
            },
            None => 0,
        };

    let mut state = StdioBridgeState::with_node_id(trace, node_id);
    state.set_sim_time_offset_us(sim_time_offset_us);
    state.set_rf_clock_drift_ppm(rf_clock_drift_ppm);
    state.set_rf_ack_drop_pct(rf_ack_drop_pct);
    if let Some(ref path) = pcap_path {
        match PcapSink::create(path) {
            Ok(sink) => {
                state.log_trace(format_args!(
                    "[pcap] capturing live 802.15.4 frames to {path}"
                ));
                state.set_pcap_sink(sink);
            }
            Err(err) => {
                state.log_trace(format_args!("[pcap] failed to create {path}: {err}"));
                eprintln!("[otbr_stdio_bridge] failed to create --pcap {path}: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    let mut zigbee_tcp = match zigbee_tcp_addr {
        Some(ref addr) => match ZigbeeTcpServer::bind(addr) {
            Ok(server) => {
                state.log_trace(format_args!("[zigbee-tcp] listening on {addr}"));
                Some(server)
            }
            Err(err) => {
                state.log_trace(format_args!("[zigbee-tcp] failed to bind {addr}: {err}"));
                eprintln!("[otbr_stdio_bridge] failed to bind --zigbee-tcp {addr}: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let mut rf_hub = if let Some(ref addr) = rf_hub_listen {
        match RfHubServer::bind(addr) {
            Ok(server) => {
                state.log_trace(format_args!("[rf-hub] listening on {addr}"));
                Some(RfHub::Server(server))
            }
            Err(err) => {
                state.log_trace(format_args!("[rf-hub] failed to bind {addr}: {err}"));
                eprintln!("[otbr_stdio_bridge] failed to bind --rf-hub-listen {addr}: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(ref addr) = rf_hub_connect {
        state.log_trace(format_args!("[rf-hub] connecting to {addr}"));
        Some(RfHub::Client(RfHubClient::new(addr.clone())))
    } else {
        None
    };

    let poll_interval = if rf_hub.is_some() {
        POLL_INTERVAL_RF_HUB
    } else {
        POLL_INTERVAL
    };

    state.log_trace(format_args!(
        "[otbr_stdio_bridge] starting node_id={node_id} trace={trace} zigbee_chaos={zigbee_chaos} zigbee_tcp={:?} rf_hub_listen={:?} rf_hub_connect={:?} pcap={:?} ch={SHARED_CHANNEL} sim_time_offset_us={sim_time_offset_us} rf_clock_drift_ppm={rf_clock_drift_ppm} rf_ack_drop_pct={rf_ack_drop_pct}",
        zigbee_tcp_addr, rf_hub_listen, rf_hub_connect, pcap_path
    ));

    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut buf = [0u8; 512];
        loop {
            match stdin.read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut last_chaos = Instant::now();
    let mut stdout = io::stdout().lock();
    let mut rf_rx_scratch: Vec<RfPacket> = Vec::with_capacity(16);

    // Flush initial unsolicited RESET_POWER_ON frame.
    if state.drain_thread_stdout(&mut stdout).is_err() {
        return ExitCode::SUCCESS;
    }

    loop {
        match rx.recv_timeout(poll_interval) {
            Ok(chunk) => {
                state.feed_thread_bytes(&chunk);
                while let Ok(more) = rx.try_recv() {
                    state.feed_thread_bytes(&more);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        if let Some(ref mut tcp) = zigbee_tcp {
            tcp.poll_accept_and_rx(&mut state);
        }

        let now_us = state.now_us();
        state.advance_clock_with_hub(now_us, rf_hub.as_mut());

        if let Some(ref mut hub) = rf_hub {
            rf_rx_scratch.clear();
            hub.poll_rx(&mut rf_rx_scratch);
            for pkt in &rf_rx_scratch {
                state.handle_rf_rx(pkt, now_us, hub);
            }
            state.check_pending_ack_timeout();
        }

        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(rf_hub.is_some());

        if let Some(ref mut hub) = rf_hub {
            hub.flush_tx();
        }

        if zigbee_tcp.is_none() && zigbee_chaos && last_chaos.elapsed() >= ZIGBEE_CHAOS_INTERVAL {
            last_chaos = Instant::now();
            state.inject_zigbee_chaos_cycle(now_us, rf_hub.is_some());
        }

        if let Some(ref mut tcp) = zigbee_tcp {
            tcp.drain_tx(&mut state);
        } else {
            state.drain_zigbee_rx(now_us);
        }

        if state.drain_thread_stdout(&mut stdout).is_err() {
            break;
        }
    }

    if trace {
        let t = state.rcp.telemetry();
        let pcap_packets = state.pcap.as_ref().map_or(0, PcapSink::packet_count);
        eprintln!(
            "[otbr_stdio_bridge] exiting rcp_tx={} rcp_rx={} soft_resets={} csl_deferrals={} chaos_cycles={} pcap_packets={}",
            t.tx_frames,
            t.rx_frames,
            t.soft_resets,
            t.csl_deferrals,
            state.chaos_cycles,
            pcap_packets
        );
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp32s3_bridge::HdlcDecoder;
    use multipan_rcp::SPINEL_STATUS_RESET_SOFTWARE;

    fn encode_host_hdlc(
        iid: Iid,
        tid: u8,
        cmd: SpinelCmd,
        prop: Option<SpinelProp>,
        payload: &[u8],
    ) -> Vec<u8> {
        let frame = SpinelFrame {
            header: SpinelHeader::new(iid, tid),
            cmd,
            prop,
            payload,
        };
        let mut spinel = [0u8; 256];
        let sn = encode_spinel_frame(&frame, &mut spinel).unwrap();
        let mut hdlc = [0u8; 512];
        let hn = HdlcEncoder::encode(&spinel[..sn], &mut hdlc).unwrap();
        hdlc[..hn].to_vec()
    }

    fn decode_all_hdlc(bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut dec: HdlcDecoder<512> = HdlcDecoder::new();
        let mut out = Vec::new();
        for &b in bytes {
            if let Ok(Some(payload)) = dec.feed_byte(b) {
                out.push(payload.to_vec());
            }
        }
        out
    }

    #[test]
    fn otbr_init_stream_raw_tx_and_zigbee_chaos_survival() {
        let mut state = StdioBridgeState::new(false);
        let mut out = Vec::new();

        // 1. Initial power-on reset notification is emitted on startup.
        state.drain_thread_stdout(&mut out).unwrap();
        let boot_frames = decode_all_hdlc(&out);
        assert_eq!(boot_frames.len(), 1);
        let boot = decode_spinel_frame(&boot_frames[0]).unwrap();
        assert_eq!(boot.header.iid, Iid::Thread);
        assert_eq!(boot.prop, Some(SpinelProp::LastStatus));
        assert_eq!(boot.payload, &[SPINEL_STATUS_RESET_POWER_ON]);

        // 2. Host sends Reset + HwAddr GET + Mac154PanId SET + MacRawStreamEnabled SET.
        out.clear();
        state.advance_clock(10_000);
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            0,
            SpinelCmd::Reset,
            None,
            &[],
        ));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            1,
            SpinelCmd::PropValueGet,
            Some(SpinelProp::HwAddr),
            &[],
        ));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0xB18Fu16.to_le_bytes(),
        ));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ));
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx();
        state.drain_thread_stdout(&mut out).unwrap();

        let replies = decode_all_hdlc(&out);
        assert_eq!(replies.len(), 4);
        assert_eq!(
            decode_spinel_frame(&replies[0]).unwrap().payload,
            &[SPINEL_STATUS_RESET_SOFTWARE]
        );
        assert_eq!(
            decode_spinel_frame(&replies[1]).unwrap().payload,
            &thread_hw_addr(1).to_be_bytes()
        );
        assert_eq!(
            decode_spinel_frame(&replies[2]).unwrap().payload,
            &0xB18Fu16.to_le_bytes()
        );
        assert_eq!(decode_spinel_frame(&replies[3]).unwrap().payload, &[1]);

        // 3. Inject Zigbee chaos cycle (Init + 20-bulb Groupcast + DTR disconnect SoftResetIid).
        state.advance_clock(2_000_000);
        state.inject_zigbee_chaos_cycle(2_000_000, false);
        assert_eq!(state.chaos_cycles, 1);
        // Thread PAN config must remain completely untouched after Zigbee SoftResetIid!
        assert_eq!(state.rcp.pan_config(Iid::Thread).unwrap().pan_id, 0xB18F);
        assert!(state.rcp.pan_config(Iid::Thread).unwrap().enabled);
        assert!(
            state
                .rcp
                .pan_config(Iid::Thread)
                .unwrap()
                .stream_raw_ot_metadata
        );

        // 4. Thread transmits a StreamRaw frame (with OT metadata) and gets a single 3-byte TX-done reply.
        out.clear();
        let psdu = [
            0x41u8, 0x88, 0x01, 0x8F, 0xB1, 0xFF, 0xFF, 0x00, 0x04, 0xAA, 0xBB,
        ];
        let tx_meta = ieee802154_core::spinel::StreamRawTxMeta {
            channel: SHARED_CHANNEL,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut tx_payload = [0u8; 64];
        let tx_len =
            ieee802154_core::spinel::encode_stream_raw_tx(&psdu, &tx_meta, &mut tx_payload)
                .unwrap();

        state.advance_clock(2_050_000);
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_payload[..tx_len],
        ));
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx();
        state.drain_thread_stdout(&mut out).unwrap();

        let tx_replies = decode_all_hdlc(&out);
        assert_eq!(
            tx_replies.len(),
            1,
            "StreamRaw TX must emit exactly one TX-done confirmation"
        );
        let tx_done = decode_spinel_frame(&tx_replies[0]).unwrap();
        assert_eq!(tx_done.header.iid, Iid::Thread);
        assert_eq!(tx_done.header.tid, 7);
        assert_eq!(tx_done.prop, Some(SpinelProp::LastStatus));
        assert_eq!(&tx_done.payload[..3], &[SPINEL_STATUS_OK, 0, 0]);
        assert_eq!(
            tx_done.payload.len(),
            3 + ieee802154_core::spinel::STREAM_RAW_RX_META_OVERHEAD
        );
    }

    #[test]
    fn zigbee_tcp_connect_exchange_disconnect_soft_reset_and_reconnect() {
        let mut state = StdioBridgeState::new(false);
        let mut tcp = ZigbeeTcpServer::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();

        // Configure Thread PAN first so we can verify Zigbee disconnect preserves it.
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0xB18Fu16.to_le_bytes(),
        ));
        state.pump_bridge_to_rcp();
        let mut thread_out = Vec::new();
        state.drain_thread_stdout(&mut thread_out).unwrap();
        assert_eq!(state.rcp.pan_config(Iid::Thread).unwrap().pan_id, 0xB18F);

        // 1. Connect Zigbee TCP client; verify it receives RESET_POWER_ON.
        let mut client1 = TcpStream::connect(addr).unwrap();
        client1
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for _ in 0..20 {
            tcp.poll_accept_and_rx(&mut state);
            if tcp.client.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(tcp.client.is_some());
        tcp.drain_tx(&mut state);

        let mut buf = [0u8; 256];
        let n = client1.read(&mut buf).unwrap();
        let boot_frames = decode_all_hdlc(&buf[..n]);
        assert_eq!(boot_frames.len(), 1);
        let boot = decode_spinel_frame(&boot_frames[0]).unwrap();
        assert_eq!(boot.prop, Some(SpinelProp::LastStatus));
        assert_eq!(boot.payload, &[SPINEL_STATUS_RESET_POWER_ON]);

        // 2. Client sends PropValueGet(HwAddr) and receives ZIGBEE_HW_ADDR.
        let req = encode_host_hdlc(
            Iid::Thread,
            3,
            SpinelCmd::PropValueGet,
            Some(SpinelProp::HwAddr),
            &[],
        );
        client1.write_all(&req).unwrap();
        client1.flush().unwrap();

        for _ in 0..20 {
            tcp.poll_accept_and_rx(&mut state);
            state.pump_bridge_to_rcp();
            state.poll_rcp_tx();
            if tcp.drain_tx(&mut state) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let n = client1.read(&mut buf).unwrap();
        let replies = decode_all_hdlc(&buf[..n]);
        assert_eq!(replies.len(), 1);
        let hw = decode_spinel_frame(&replies[0]).unwrap();
        assert_eq!(hw.header.tid, 3);
        assert_eq!(hw.payload, &zigbee_hw_addr(1).to_be_bytes());

        // 3. Hard-drop TCP client; verify SoftResetIid(Zigbee) fires and Thread PAN survives.
        let resets_before = state.rcp.telemetry().soft_resets;
        drop(client1);
        for _ in 0..20 {
            tcp.poll_accept_and_rx(&mut state);
            if tcp.client.is_none() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(tcp.client.is_none());
        assert_eq!(state.rcp.telemetry().soft_resets, resets_before + 1);
        assert_eq!(state.rcp.pan_config(Iid::Thread).unwrap().pan_id, 0xB18F);

        // 4. Reconnect a second Zigbee TCP client; verify clean RESET_POWER_ON.
        let mut client2 = TcpStream::connect(addr).unwrap();
        client2
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for _ in 0..20 {
            tcp.poll_accept_and_rx(&mut state);
            if tcp.client.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(tcp.client.is_some());
        tcp.drain_tx(&mut state);
        let n = client2.read(&mut buf).unwrap();
        let boot2 = decode_all_hdlc(&buf[..n]);
        assert_eq!(boot2.len(), 1);
        assert_eq!(
            decode_spinel_frame(&boot2[0]).unwrap().payload,
            &[SPINEL_STATUS_RESET_POWER_ON]
        );
    }

    #[test]
    fn rf_hub_unicast_data_rx_and_ack_correlation() {
        use ieee802154_core::spinel::{
            decode_stream_raw_rx, encode_stream_raw_tx, StreamRawTxMeta,
        };

        let mut node1 = StdioBridgeState::with_node_id(false, 1);
        let mut node2 = StdioBridgeState::with_node_id(false, 2);

        let server = RfHubServer::bind("127.0.0.1:0").unwrap();
        let hub_addr = server.local_addr().unwrap();
        let mut hub1 = RfHub::Server(server);
        let mut hub2 = RfHub::Client(RfHubClient::new(hub_addr.to_string()));

        // Helper to configure a Thread node on PAN 0xB18F with short/ext addr and OT metadata.
        let configure_node = |node: &mut StdioBridgeState, saddr: u16, node_id: u8| {
            let mut drain = Vec::new();
            node.drain_thread_stdout(&mut drain).unwrap();
            node.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ));
            node.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[SHARED_CHANNEL],
            ));
            node.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154PanId),
                &0xB18Fu16.to_le_bytes(),
            ));
            node.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Saddr),
                &saddr.to_le_bytes(),
            ));
            node.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Laddr),
                &thread_hw_addr(node_id).to_be_bytes(),
            ));
            node.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRxOnWhenIdle),
                &[1],
            ));
            node.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ));
            node.pump_bridge_to_rcp();
            drain.clear();
            node.drain_thread_stdout(&mut drain).unwrap();
        };

        configure_node(&mut node1, 0x0001, 1);
        configure_node(&mut node2, 0x0002, 2);

        // Distinct hardware EUI-64 addresses per node_id.
        assert_eq!(node1.rcp.hw_addr(Iid::Thread), Some(0x0012_4B00_0001_0001));
        assert_eq!(node2.rcp.hw_addr(Iid::Thread), Some(0x0012_4B00_0001_0002));
        assert_eq!(node1.rcp.hw_addr(Iid::Zigbee), Some(0x0012_4B00_0002_0001));
        assert_eq!(node2.rcp.hw_addr(Iid::Zigbee), Some(0x0012_4B00_0002_0002));

        // Build an IEEE 802.15.4 unicast Data frame (ack_request = 1, pan_id_comp = 1,
        // short dst = 0x0002, short src = 0x0001, DSN = 0x42) with placeholder FCS (auto-stamped).
        let dsn = 0x42u8;
        let psdu = [
            0x61u8, 0x88,
            dsn, // FCF: Data(1) | AckReq(0x20) | PanIdComp(0x40), Dst=Short, Src=Short
            0x8F, 0xB1, // Dst PAN 0xB18F
            0x02, 0x00, // Dst Short 0x0002 (Node 2)
            0x01, 0x00, // Src Short 0x0001 (Node 1)
            0xDE, 0xAD, 0xBE, 0xEF, // Payload
            0x00, 0x00, // Placeholder FCS (auto-stamped by RfHub)
        ];
        let tx_meta = StreamRawTxMeta {
            channel: SHARED_CHANNEL,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut tx_payload = [0u8; 64];
        let tx_len = encode_stream_raw_tx(&psdu, &tx_meta, &mut tx_payload).unwrap();

        // Node 1 initiates StreamRaw TX on TID 9.
        let mut now_us = 10_000u64;
        node1.advance_clock_with_hub(now_us, Some(&mut hub1));
        node2.advance_clock_with_hub(now_us, Some(&mut hub2));
        node1.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_payload[..tx_len],
        ));
        node1.pump_bridge_to_rcp();
        node1.poll_rcp_tx_with_hub(true);

        // TX-done must be held while waiting for ACK over the RF hub.
        assert!(node1.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some());
        let mut node1_out = Vec::new();
        node1.drain_thread_stdout(&mut node1_out).unwrap();
        assert!(
            node1_out.is_empty(),
            "TX-done must be held until ACK arrives"
        );

        // Step both nodes over TCP until Node 2 receives StreamRaw RX and Node 1 gets TX-done + ACK.
        let mut node2_out = Vec::new();
        let mut rx_buf1 = Vec::new();
        let mut rx_buf2 = Vec::new();
        for _ in 0..40 {
            now_us += 2_000;
            node1.advance_clock_with_hub(now_us, Some(&mut hub1));
            node2.advance_clock_with_hub(now_us, Some(&mut hub2));

            rx_buf2.clear();
            hub2.poll_rx(&mut rx_buf2);
            for pkt in &rx_buf2 {
                node2.handle_rf_rx(pkt, now_us, &mut hub2);
            }
            hub2.flush_tx();

            rx_buf1.clear();
            hub1.poll_rx(&mut rx_buf1);
            for pkt in &rx_buf1 {
                node1.handle_rf_rx(pkt, now_us, &mut hub1);
            }
            hub1.flush_tx();

            node1.drain_thread_stdout(&mut node1_out).unwrap();
            node2.drain_thread_stdout(&mut node2_out).unwrap();
            if !node1_out.is_empty() && !node2_out.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        // Verify Node 2 received the StreamRaw RX frame with valid payload.
        let node2_frames = decode_all_hdlc(&node2_out);
        assert_eq!(
            node2_frames.len(),
            1,
            "Node 2 should receive 1 StreamRaw RX"
        );
        let rx_spinel = decode_spinel_frame(&node2_frames[0]).unwrap();
        assert_eq!(rx_spinel.header.iid, Iid::Thread);
        assert_eq!(rx_spinel.cmd, SpinelCmd::PropValueIs);
        assert_eq!(rx_spinel.prop, Some(SpinelProp::StreamRaw));
        let (rx_psdu, rx_meta) = decode_stream_raw_rx(rx_spinel.payload).unwrap();
        assert_eq!(rx_psdu.len(), psdu.len());
        assert_eq!(&rx_psdu[..psdu.len() - 2], &psdu[..psdu.len() - 2]);
        assert!(verify_ieee802154_fcs(rx_psdu));
        assert_eq!(rx_meta.channel, SHARED_CHANNEL);

        // Verify Node 1 received PropValueIs(LastStatus) with SPINEL_STATUS_OK + real ACK PSDU.
        assert!(node1.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_none());
        let node1_frames = decode_all_hdlc(&node1_out);
        assert_eq!(
            node1_frames.len(),
            1,
            "Node 1 should receive 1 TX-done frame with ACK"
        );
        let tx_done = decode_spinel_frame(&node1_frames[0]).unwrap();
        assert_eq!(tx_done.header.iid, Iid::Thread);
        assert_eq!(tx_done.header.tid, 9);
        assert_eq!(tx_done.cmd, SpinelCmd::PropValueIs);
        assert_eq!(tx_done.prop, Some(SpinelProp::LastStatus));
        assert!(tx_done.payload.len() > 3);
        assert_eq!(tx_done.payload[0], SPINEL_STATUS_OK);
        assert_eq!(tx_done.payload[2], 0); // header_updated = 0
        let (ack_psdu, ack_meta) = decode_stream_raw_rx(&tx_done.payload[3..]).unwrap();
        assert_eq!(tx_done.payload[1], u8::from((ack_psdu[0] & 0x10) != 0));
        assert!(ack_psdu.len() >= 5);
        assert_eq!(ack_psdu[0] & 0x07, 0x02, "ACK frame type must be 0x02");
        assert_eq!(ack_psdu[2], dsn, "ACK DSN must match transmitted frame");
        assert!(verify_ieee802154_fcs(ack_psdu));
        assert_eq!(ack_meta.channel, SHARED_CHANNEL);
        assert_eq!(ack_meta.rssi, RF_DEFAULT_RSSI);
        assert_eq!(ack_meta.noise_floor, RF_NOISE_FLOOR);
        assert_eq!(ack_meta.lqi, 255);
    }

    #[test]
    fn pcap_sink_writes_valid_dlt195_header_and_packet_record() {
        use virtual_rf_sim::pcap::{
            LINKTYPE_IEEE802_15_4_WITHFCS, PCAP_MAGIC_USEC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
        };

        let tmp_path = std::env::temp_dir().join(format!(
            "otbr_stdio_bridge_pcap_test_{}.pcap",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp_path);

        let mut sink = PcapSink::create(&tmp_path).unwrap();
        let sample_ack = [0x02u8, 0x00, 0x42, 0x11, 0x22];
        sink.record_frame(1_234_567, &sample_ack);
        assert_eq!(sink.packet_count(), 1);
        drop(sink);

        let raw = fs::read(&tmp_path).unwrap();
        let _ = fs::remove_file(&tmp_path);

        assert_eq!(raw.len(), 24 + 16 + sample_ack.len());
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
            u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            PCAP_DEFAULT_SNAPLEN
        );
        assert_eq!(
            u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            LINKTYPE_IEEE802_15_4_WITHFCS
        );

        assert_eq!(u32::from_le_bytes(raw[24..28].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(raw[28..32].try_into().unwrap()), 234_567);
        assert_eq!(u32::from_le_bytes(raw[32..36].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(raw[36..40].try_into().unwrap()), 5);
        assert_eq!(&raw[40..45], &sample_ack);
    }

    #[test]
    fn concurrent_per_iid_pending_ack_wait_isolated_and_correlated() {
        use ieee802154_core::spinel::{
            decode_stream_raw_rx, encode_stream_raw_tx, StreamRawTxMeta,
        };

        let mut state = StdioBridgeState::with_node_id(false, 1);
        let server = RfHubServer::bind("127.0.0.1:0").unwrap();
        let mut hub = RfHub::Server(server);

        let drain_port = |state: &mut StdioBridgeState, port: HostPort| -> Vec<Vec<u8>> {
            let mut raw = Vec::new();
            let mut out_buf = [0u8; 1040];
            while let Ok(Some(n)) = state.bridge.poll_host_rx_hdlc(port, &mut out_buf) {
                raw.extend_from_slice(&out_buf[..n]);
            }
            decode_all_hdlc(&raw)
        };

        // Drain initial power-on reset on Thread.
        let _ = drain_port(&mut state, HostPort::Thread);

        // Configure both IID 0 (Thread) and IID 1 (Zigbee) for StreamRaw TX on SHARED_CHANNEL.
        for (port, pan_id) in [(HostPort::Thread, 0xB18Fu16), (HostPort::Zigbee, 0x1A62u16)] {
            state.bridge.feed_host_bytes(
                port,
                &encode_host_hdlc(
                    Iid::Thread,
                    1,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::PhyEnabled),
                    &[1],
                ),
            );
            state.bridge.feed_host_bytes(
                port,
                &encode_host_hdlc(
                    Iid::Thread,
                    2,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::PhyChan),
                    &[SHARED_CHANNEL],
                ),
            );
            state.bridge.feed_host_bytes(
                port,
                &encode_host_hdlc(
                    Iid::Thread,
                    3,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::Mac154PanId),
                    &pan_id.to_le_bytes(),
                ),
            );
            state.bridge.feed_host_bytes(
                port,
                &encode_host_hdlc(
                    Iid::Thread,
                    4,
                    SpinelCmd::PropValueSet,
                    Some(SpinelProp::MacRawStreamEnabled),
                    &[1],
                ),
            );
        }
        state.pump_bridge_to_rcp();
        let _ = drain_port(&mut state, HostPort::Thread);
        let _ = drain_port(&mut state, HostPort::Zigbee);

        let make_tx_payload = |dsn: u8, pan_id: u16| -> (Vec<u8>, usize) {
            let pan = pan_id.to_le_bytes();
            let psdu = [
                0x61u8, 0x88, dsn, // Data | AckReq | PanIdComp
                pan[0], pan[1], 0x02, 0x00, 0x01, 0x00, 0xCA, 0xFE, 0x00, 0x00,
            ];
            let tx_meta = StreamRawTxMeta {
                channel: SHARED_CHANNEL,
                max_csma_backoffs: 4,
                max_frame_retries: 0,
                csma_ca_enabled: true,
                is_header_updated: false,
                is_a_retransmit: false,
                is_security_processed: true,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            };
            let mut buf = [0u8; 64];
            let n = encode_stream_raw_tx(&psdu, &tx_meta, &mut buf).unwrap();
            (buf[..n].to_vec(), n)
        };

        let make_ack_pkt = |dsn: u8| -> RfPacket {
            let mut ack = [0x02u8, 0x00, dsn, 0x00, 0x00];
            let fcs = ieee802154_fcs(&ack[..3]).to_le_bytes();
            ack[3] = fcs[0];
            ack[4] = fcs[1];
            RfPacket::from_parts(SHARED_CHANNEL, RF_DEFAULT_RSSI, &ack).unwrap()
        };

        let seq_a = 0xA1u8;
        let seq_b = 0xB2u8;
        let (tx_a, _) = make_tx_payload(seq_a, 0xB18F);
        let (tx_b, _) = make_tx_payload(seq_b, 0x1A62);

        // 1. Thread (IID 0) transmits unicast seq A (TID 5).
        let mut now_us = 10_000u64;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.bridge.feed_host_bytes(
            HostPort::Thread,
            &encode_host_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_a,
            ),
        );
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);
        assert_eq!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()]
                .as_ref()
                .map(|p| (p.iid, p.tid, p.dsn)),
            Some((Iid::Thread, 5, seq_a))
        );

        // 2. Advance past Thread TX airtime; Zigbee (IID 1) transmits unicast seq B (TID 9).
        now_us += 5_000;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.bridge.feed_host_bytes(
            HostPort::Zigbee,
            &encode_host_hdlc(
                Iid::Thread,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_b,
            ),
        );
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);

        // Both IID 0 and IID 1 must hold concurrent pending_ack_wait entries simultaneously.
        assert_eq!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()]
                .as_ref()
                .map(|p| (p.iid, p.tid, p.dsn)),
            Some((Iid::Thread, 5, seq_a))
        );
        assert_eq!(
            state.pending_ack_wait[iid_idx(Iid::Zigbee).unwrap()]
                .as_ref()
                .map(|p| (p.iid, p.tid, p.dsn)),
            Some((Iid::Zigbee, 9, seq_b))
        );
        assert!(drain_port(&mut state, HostPort::Thread).is_empty());
        assert!(drain_port(&mut state, HostPort::Zigbee).is_empty());

        // 3. Incoming ACK for seq B completes IID 1 (Zigbee) without clobbering IID 0 (Thread).
        now_us += 1_000;
        let ack_b = make_ack_pkt(seq_b);
        state.handle_rf_rx(&ack_b, now_us, &mut hub);

        assert!(state.pending_ack_wait[iid_idx(Iid::Zigbee).unwrap()].is_none());
        assert_eq!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()]
                .as_ref()
                .map(|p| (p.iid, p.tid, p.dsn)),
            Some((Iid::Thread, 5, seq_a)),
            "ACK for Zigbee must not clobber Thread pending_ack_wait"
        );
        assert!(drain_port(&mut state, HostPort::Thread).is_empty());

        let zb_replies = drain_port(&mut state, HostPort::Zigbee);
        assert_eq!(zb_replies.len(), 1);
        let zb_done = decode_spinel_frame(&zb_replies[0]).unwrap();
        assert_eq!(zb_done.header.tid, 9);
        assert_eq!(zb_done.prop, Some(SpinelProp::LastStatus));
        assert_eq!(zb_done.payload[0], SPINEL_STATUS_OK);
        let (zb_ack_psdu, _) = decode_stream_raw_rx(&zb_done.payload[3..]).unwrap();
        assert_eq!(zb_ack_psdu[2], seq_b);

        // 4. Incoming ACK for seq A completes IID 0 (Thread).
        now_us += 1_000;
        let ack_a = make_ack_pkt(seq_a);
        state.handle_rf_rx(&ack_a, now_us, &mut hub);

        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_none());
        let th_replies = drain_port(&mut state, HostPort::Thread);
        assert_eq!(th_replies.len(), 1);
        let th_done = decode_spinel_frame(&th_replies[0]).unwrap();
        assert_eq!(th_done.header.iid, Iid::Thread);
        assert_eq!(th_done.header.tid, 5);
        assert_eq!(th_done.prop, Some(SpinelProp::LastStatus));
        assert_eq!(th_done.payload[0], SPINEL_STATUS_OK);
        let (th_ack_psdu, _) = decode_stream_raw_rx(&th_done.payload[3..]).unwrap();
        assert_eq!(th_ack_psdu[2], seq_a);

        // 5. Zigbee disconnect / SoftResetIid clears only IID 1's slot, preserving IID 0.
        now_us += 5_000;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.bridge.feed_host_bytes(
            HostPort::Thread,
            &encode_host_hdlc(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_a,
            ),
        );
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);
        now_us += 5_000;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.bridge.feed_host_bytes(
            HostPort::Zigbee,
            &encode_host_hdlc(
                Iid::Thread,
                10,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_b,
            ),
        );
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);
        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some());
        assert!(state.pending_ack_wait[iid_idx(Iid::Zigbee).unwrap()].is_some());

        state.on_zigbee_tcp_disconnect();
        assert!(state.pending_ack_wait[iid_idx(Iid::Zigbee).unwrap()].is_none());
        assert_eq!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()]
                .as_ref()
                .map(|p| (p.iid, p.tid, p.dsn)),
            Some((Iid::Thread, 6, seq_a)),
            "Zigbee disconnect must not clear Thread pending_ack_wait"
        );
    }

    #[test]
    fn rf_hub_server_poll_rx_reuses_scratch_buffers_without_reallocating() {
        let mut server = RfHubServer::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap().to_string();
        let mut client1 = RfHubClient::new(addr.clone());
        let mut client2 = RfHubClient::new(addr);

        let mut rx_buf = Vec::new();
        for _ in 0..20 {
            rx_buf.clear();
            server.poll_rx(&mut rx_buf);
            if server.peers.len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(server.peers.len(), 2);

        // Warm up forward_scratch with one packet from client1.
        let sample_psdu = [0x02u8, 0x00, 0x11, 0x22, 0x33];
        client1.send_local_tx(SHARED_CHANNEL, RF_DEFAULT_RSSI, &sample_psdu);
        for _ in 0..20 {
            rx_buf.clear();
            server.poll_rx(&mut rx_buf);
            if !rx_buf.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(rx_buf.len(), 1);

        // Drain forwarded frame on client2.
        let mut c2_rx = Vec::new();
        for _ in 0..20 {
            client2.poll_rx(&mut c2_rx);
            if !c2_rx.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(c2_rx.len(), 1);

        // Capture steady-state scratch capacities & heap pointers.
        let alive_cap = server.alive_scratch.capacity();
        let alive_ptr = server.alive_scratch.as_ptr();
        let fwd_cap = server.forward_scratch.capacity();
        let fwd_ptr = server.forward_scratch.as_ptr();
        assert!(alive_cap >= 2);
        assert!(fwd_cap >= 1);

        // Repeated steady-state ticks (both idle and with single-frame traffic) must not reallocate.
        for seq in 0..10u8 {
            rx_buf.clear();
            server.poll_rx(&mut rx_buf);
            assert_eq!(server.alive_scratch.capacity(), alive_cap);
            assert_eq!(server.alive_scratch.as_ptr(), alive_ptr);
            assert_eq!(server.forward_scratch.capacity(), fwd_cap);
            assert_eq!(server.forward_scratch.as_ptr(), fwd_ptr);

            let pkt = [0x02u8, 0x00, seq, 0x22, 0x33];
            client1.send_local_tx(SHARED_CHANNEL, RF_DEFAULT_RSSI, &pkt);
            for _ in 0..20 {
                rx_buf.clear();
                server.poll_rx(&mut rx_buf);
                if !rx_buf.is_empty() {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(server.alive_scratch.capacity(), alive_cap);
            assert_eq!(server.alive_scratch.as_ptr(), alive_ptr);
            assert_eq!(server.forward_scratch.capacity(), fwd_cap);
            assert_eq!(server.forward_scratch.as_ptr(), fwd_ptr);
            c2_rx.clear();
            client2.poll_rx(&mut c2_rx);
        }
    }

    #[test]
    fn handle_rf_rx_releases_tx_arbiter_immediately_on_matching_ack() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut state = StdioBridgeState::with_node_id(false, 1);
        let server = RfHubServer::bind("127.0.0.1:0").unwrap();
        let mut hub = RfHub::Server(server);

        // Configure Thread IID 0 on SHARED_CHANNEL.
        for (tid, prop, payload) in [
            (1u8, SpinelProp::PhyEnabled, &[1u8][..]),
            (2, SpinelProp::PhyChan, &[SHARED_CHANNEL][..]),
            (3, SpinelProp::Mac154PanId, &0xB18Fu16.to_le_bytes()[..]),
            (4, SpinelProp::MacRawStreamEnabled, &[1u8][..]),
        ] {
            state.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                tid,
                SpinelCmd::PropValueSet,
                Some(prop),
                payload,
            ));
        }
        state.pump_bridge_to_rcp();

        let dsn = 0x5Au8;
        let psdu = [
            0x61u8, 0x88, dsn, 0x8F, 0xB1, 0x02, 0x00, 0x01, 0x00, 0xCA, 0xFE, 0x00, 0x00,
        ];
        let tx_meta = StreamRawTxMeta {
            channel: SHARED_CHANNEL,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut tx_buf = [0u8; 64];
        let tx_len = encode_stream_raw_tx(&psdu, &tx_meta, &mut tx_buf).unwrap();

        let now_us = 10_000u64;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_buf[..tx_len],
        ));
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);

        // Right after TX, arbiter is Busy for the airtime + ACK window.
        assert!(
            state.rcp.arbiter().is_busy(now_us + 200),
            "arbiter should be busy during TX/ACK window before ACK arrives"
        );

        // Deliver matching ACK at now_us + 200 (well before the ~1.8 ms ACK window expires).
        let mut ack = [0x02u8, 0x00, dsn, 0x00, 0x00];
        let fcs = ieee802154_fcs(&ack[..3]).to_le_bytes();
        ack[3] = fcs[0];
        ack[4] = fcs[1];
        let ack_pkt = RfPacket::from_parts(SHARED_CHANNEL, RF_DEFAULT_RSSI, &ack).unwrap();

        state.advance_clock_with_hub(now_us + 200, Some(&mut hub));
        state.handle_rf_rx(&ack_pkt, now_us + 200, &mut hub);

        // Arbiter must be released immediately on matching ACK.
        assert!(
            !state.rcp.arbiter().is_busy(now_us + 200),
            "arbiter should be released immediately once matching ACK is received"
        );
    }

    #[test]
    fn sim_time_offset_us_crosses_u32_max_cleanly() {
        let mut state = StdioBridgeState::new(false);
        let seed_offset = 4_294_907_295u64; // u32::MAX - 60_000
        state.set_sim_time_offset_us(seed_offset);

        let before = state.sim_time_for_elapsed_us(0);
        let at_max = state.sim_time_for_elapsed_us(60_000);
        let after = state.sim_time_for_elapsed_us(100_000);

        assert_eq!(before, seed_offset);
        assert_eq!(at_max, u64::from(u32::MAX));
        assert_eq!(after, seed_offset + 100_000);
        assert!(before < at_max && at_max < after);
        assert_eq!(at_max as u32, u32::MAX);
        assert_eq!(after as u32, 39_999);
        assert!(state.now_us() >= seed_offset);

        // Also test 60 s before u32::MAX (u32::MAX - 60_000_000).
        let sixty_sec_before = u64::from(u32::MAX) - 60_000_000;
        state.set_sim_time_offset_us(sixty_sec_before);
        let crossed = state.sim_time_for_elapsed_us(65_000_000);
        assert_eq!(crossed, u64::from(u32::MAX) + 5_000_000);
        assert_eq!(crossed as u32, 4_999_999);
    }

    #[test]
    fn rf_clock_drift_ppm_applies_deterministic_skew() {
        let mut fast = StdioBridgeState::new(false);
        fast.set_rf_clock_drift_ppm(40);
        assert_eq!(fast.sim_time_for_elapsed_us(1_000_000), 1_000_040);
        assert_eq!(fast.sim_time_for_elapsed_us(1_000_000_000), 1_000_040_000);

        let mut slow = StdioBridgeState::new(false);
        slow.set_rf_clock_drift_ppm(-40);
        assert_eq!(slow.sim_time_for_elapsed_us(1_000_000), 999_960);
        assert_eq!(slow.sim_time_for_elapsed_us(1_000_000_000), 999_960_000);

        // Drift combines cleanly with sim_time_offset_us across u32::MAX.
        fast.set_sim_time_offset_us(u64::from(u32::MAX) - 500_000);
        assert_eq!(
            fast.sim_time_for_elapsed_us(1_000_000),
            u64::from(u32::MAX) + 500_040
        );
    }

    #[test]
    fn rf_ack_drop_pct_100_drops_incoming_acks_cleanly() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut state = StdioBridgeState::with_node_id(false, 1);
        let server = RfHubServer::bind("127.0.0.1:0").unwrap();
        let mut hub = RfHub::Server(server);

        let mut drain = Vec::new();
        state.drain_thread_stdout(&mut drain).unwrap();
        for (tid, prop, payload) in [
            (1u8, SpinelProp::PhyEnabled, &[1u8][..]),
            (2, SpinelProp::PhyChan, &[SHARED_CHANNEL][..]),
            (3, SpinelProp::Mac154PanId, &0xB18Fu16.to_le_bytes()[..]),
            (4, SpinelProp::MacRawStreamEnabled, &[1u8][..]),
        ] {
            state.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                tid,
                SpinelCmd::PropValueSet,
                Some(prop),
                payload,
            ));
        }
        state.pump_bridge_to_rcp();
        drain.clear();
        state.drain_thread_stdout(&mut drain).unwrap();

        let dsn = 0x33u8;
        let psdu = [
            0x61u8, 0x88, dsn, 0x8F, 0xB1, 0x02, 0x00, 0x01, 0x00, 0xCA, 0xFE, 0x00, 0x00,
        ];
        let tx_meta = StreamRawTxMeta {
            channel: SHARED_CHANNEL,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut tx_buf = [0u8; 64];
        let tx_len = encode_stream_raw_tx(&psdu, &tx_meta, &mut tx_buf).unwrap();

        let now_us = 10_000u64;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_buf[..tx_len],
        ));
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);
        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some());

        let mut ack = [0x02u8, 0x00, dsn, 0x00, 0x00];
        let fcs = ieee802154_fcs(&ack[..3]).to_le_bytes();
        ack[3] = fcs[0];
        ack[4] = fcs[1];
        let ack_pkt = RfPacket::from_parts(SHARED_CHANNEL, RF_DEFAULT_RSSI, &ack).unwrap();

        // With 100% ACK drop, incoming ACK must be dropped cleanly and pending wait must remain.
        state.set_rf_ack_drop_pct(100);
        state.handle_rf_rx(&ack_pkt, now_us + 200, &mut hub);
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some(),
            "ACK must be dropped when rf_ack_drop_pct=100"
        );
        drain.clear();
        state.drain_thread_stdout(&mut drain).unwrap();
        assert!(
            drain.is_empty(),
            "no TX-done should be emitted when ACK is dropped"
        );

        // Once ACK drop is disabled, the retry ACK correlates and completes TX cleanly.
        state.set_rf_ack_drop_pct(0);
        state.handle_rf_rx(&ack_pkt, now_us + 400, &mut hub);
        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_none());
        drain.clear();
        state.drain_thread_stdout(&mut drain).unwrap();
        let replies = decode_all_hdlc(&drain);
        assert_eq!(replies.len(), 1);
        assert_eq!(
            decode_spinel_frame(&replies[0]).unwrap().payload[0],
            SPINEL_STATUS_OK
        );

        // Deterministic PRNG check at 50%: two states with the same node_id match identically.
        let mut s1 = StdioBridgeState::with_node_id(false, 7);
        let mut s2 = StdioBridgeState::with_node_id(false, 7);
        s1.set_rf_ack_drop_pct(50);
        s2.set_rf_ack_drop_pct(50);
        let mut drops = 0usize;
        for _ in 0..1_000 {
            let d1 = s1.should_drop_ack();
            let d2 = s2.should_drop_ack();
            assert_eq!(d1, d2);
            if d1 {
                drops += 1;
            }
        }
        assert!(
            (400..=600).contains(&drops),
            "expected ~50% drops, got {drops}/1000"
        );
    }

    #[test]
    fn hardened_enh_ack_correlation_verifies_dst_pan_id() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut state = StdioBridgeState::with_node_id(false, 1);
        let server = RfHubServer::bind("127.0.0.1:0").unwrap();
        let mut hub = RfHub::Server(server);

        let drain_port = |state: &mut StdioBridgeState, port: HostPort| -> Vec<Vec<u8>> {
            let mut raw = Vec::new();
            let mut out_buf = [0u8; 1040];
            while let Ok(Some(n)) = state.bridge.poll_host_rx_hdlc(port, &mut out_buf) {
                raw.extend_from_slice(&out_buf[..n]);
            }
            decode_all_hdlc(&raw)
        };

        let _ = drain_port(&mut state, HostPort::Thread);

        for (port, pan_id) in [(HostPort::Thread, 0xB18Fu16), (HostPort::Zigbee, 0x1A62u16)] {
            for (tid, prop, payload) in [
                (1u8, SpinelProp::PhyEnabled, &[1u8][..]),
                (2, SpinelProp::PhyChan, &[SHARED_CHANNEL][..]),
                (3, SpinelProp::Mac154PanId, &pan_id.to_le_bytes()[..]),
                (4, SpinelProp::MacRawStreamEnabled, &[1u8][..]),
            ] {
                state.bridge.feed_host_bytes(
                    port,
                    &encode_host_hdlc(
                        Iid::Thread,
                        tid,
                        SpinelCmd::PropValueSet,
                        Some(prop),
                        payload,
                    ),
                );
            }
        }
        state.pump_bridge_to_rcp();
        let _ = drain_port(&mut state, HostPort::Thread);
        let _ = drain_port(&mut state, HostPort::Zigbee);

        let make_tx_payload = |dsn: u8, pan_id: u16| -> Vec<u8> {
            let pan = pan_id.to_le_bytes();
            let psdu = [
                0x61u8, 0x88, dsn, pan[0], pan[1], 0x02, 0x00, 0x01, 0x00, 0xCA, 0xFE, 0x00, 0x00,
            ];
            let tx_meta = StreamRawTxMeta {
                channel: SHARED_CHANNEL,
                max_csma_backoffs: 4,
                max_frame_retries: 0,
                csma_ca_enabled: true,
                is_header_updated: false,
                is_a_retransmit: false,
                is_security_processed: true,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            };
            let mut buf = [0u8; 64];
            let n = encode_stream_raw_tx(&psdu, &tx_meta, &mut buf).unwrap();
            buf[..n].to_vec()
        };

        // Build a 2015 Enh-Ack carrying dst_pan_id + short dst_addr (FCF: Ack=2, Ver=2015(2<<12), Dst=Short(2<<10)).
        let make_enh_ack_pkt = |dsn: u8, dst_pan: u16| -> RfPacket {
            let pan = dst_pan.to_le_bytes();
            let mut ack = [
                0x02u8,
                0x28, // FCF = 0x2802: Ack | Ieee2015 | Dst=Short | Src=None | PanIdComp=0 -> dst_pan present
                dsn, pan[0], pan[1], 0x01, 0x00, // Dst Short 0x0001
                0x00, 0x00, // FCS placeholder
            ];
            let fcs = ieee802154_fcs(&ack[..7]).to_le_bytes();
            ack[7] = fcs[0];
            ack[8] = fcs[1];
            RfPacket::from_parts(SHARED_CHANNEL, RF_DEFAULT_RSSI, &ack).unwrap()
        };

        // Both Thread (0xB18F) and Zigbee (0x1A62) transmit with the SAME DSN 0x77.
        let shared_dsn = 0x77u8;
        let tx_thread = make_tx_payload(shared_dsn, 0xB18F);
        let tx_zigbee = make_tx_payload(shared_dsn, 0x1A62);

        let mut now_us = 10_000u64;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.bridge.feed_host_bytes(
            HostPort::Thread,
            &encode_host_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_thread,
            ),
        );
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);

        now_us += 5_000;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.bridge.feed_host_bytes(
            HostPort::Zigbee,
            &encode_host_hdlc(
                Iid::Thread,
                9,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &tx_zigbee,
            ),
        );
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);

        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some());
        assert!(state.pending_ack_wait[iid_idx(Iid::Zigbee).unwrap()].is_some());

        // 1. Enh-Ack for Zigbee's PAN (0x1A62) with colliding DSN 0x77 must match Zigbee, NOT Thread.
        now_us += 1_000;
        let enh_ack_zb = make_enh_ack_pkt(shared_dsn, 0x1A62);
        state.handle_rf_rx(&enh_ack_zb, now_us, &mut hub);
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some(),
            "Enh-Ack for Zigbee PAN must not satisfy Thread pending_ack_wait"
        );
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Zigbee).unwrap()].is_none(),
            "Enh-Ack for Zigbee PAN must satisfy Zigbee pending_ack_wait"
        );
        assert!(drain_port(&mut state, HostPort::Thread).is_empty());
        assert_eq!(drain_port(&mut state, HostPort::Zigbee).len(), 1);

        // 2. Enh-Ack for an unrelated PAN (0xDEAD) with DSN 0x77 must NOT satisfy Thread.
        now_us += 500;
        let enh_ack_wrong = make_enh_ack_pkt(shared_dsn, 0xDEAD);
        state.handle_rf_rx(&enh_ack_wrong, now_us, &mut hub);
        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some());
        assert!(drain_port(&mut state, HostPort::Thread).is_empty());

        // 3. Enh-Ack for Thread's PAN (0xB18F) with DSN 0x77 satisfies Thread cleanly.
        now_us += 500;
        let enh_ack_th = make_enh_ack_pkt(shared_dsn, 0xB18F);
        state.handle_rf_rx(&enh_ack_th, now_us, &mut hub);
        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_none());
        assert_eq!(drain_port(&mut state, HostPort::Thread).len(), 1);
    }

    #[test]
    fn enh_ack_correlation_rejects_other_node_dst_addr_bad_fcs_and_seq_suppressed_tx() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut state = StdioBridgeState::with_node_id(false, 1);
        let server = RfHubServer::bind("127.0.0.1:0").unwrap();
        let mut hub = RfHub::Server(server);

        let drain_thread = |state: &mut StdioBridgeState| -> Vec<Vec<u8>> {
            let mut raw = Vec::new();
            state.drain_thread_stdout(&mut raw).unwrap();
            decode_all_hdlc(&raw)
        };
        let _ = drain_thread(&mut state);

        let our_pan = 0xB18Fu16;
        let our_short = 0x0001u16;
        let other_short = 0x0002u16;
        let our_ext = 0x0012_4B00_0001_0001u64;
        let other_ext = 0x0012_4B00_0001_0099u64;

        for (tid, prop, payload) in [
            (1u8, SpinelProp::PhyEnabled, &[1u8][..]),
            (2, SpinelProp::PhyChan, &[SHARED_CHANNEL][..]),
            (3, SpinelProp::Mac154PanId, &our_pan.to_le_bytes()[..]),
            (4, SpinelProp::Mac154Saddr, &our_short.to_le_bytes()[..]),
            (5, SpinelProp::Mac154Laddr, &our_ext.to_be_bytes()[..]),
            (6, SpinelProp::MacRawStreamEnabled, &[1u8][..]),
        ] {
            state.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                tid,
                SpinelCmd::PropValueSet,
                Some(prop),
                payload,
            ));
        }
        state.pump_bridge_to_rcp();
        let _ = drain_thread(&mut state);

        let tx_meta = StreamRawTxMeta {
            channel: SHARED_CHANNEL,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };

        // 1. IEEE 802.15.4-2015 TX frame with Sequence Number Suppression + AckReq must NOT arm pending_ack_wait.
        // FCF = 0xA961: Data(1) | AckReq(1<<5) | PanIdComp(1<<6) | SeqNumSuppress(1<<8) | Dst=Short(2<<10) | Ver=2015(2<<12) | Src=Short(2<<14)
        let seq_suppressed_psdu = [
            0x61u8, 0xA9, 0x8F, 0xB1, 0x02, 0x00, 0x01, 0x00, 0xAA, 0xBB, 0x00, 0x00,
        ];
        let mut tx_buf = [0u8; 64];
        let tx_len = encode_stream_raw_tx(&seq_suppressed_psdu, &tx_meta, &mut tx_buf).unwrap();
        let mut now_us = 10_000u64;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_buf[..tx_len],
        ));
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_none(),
            "sequence-number-suppressed 2015 TX frame must not arm pending_ack_wait"
        );
        let _ = drain_thread(&mut state);

        // 2. Normal AckReq TX with DSN 0x42 arms pending_ack_wait.
        let dsn = 0x42u8;
        let pan = our_pan.to_le_bytes();
        let normal_psdu = [
            0x61u8, 0x88, dsn, pan[0], pan[1], 0x02, 0x00, 0x01, 0x00, 0xCA, 0xFE, 0x00, 0x00,
        ];
        let tx_len = encode_stream_raw_tx(&normal_psdu, &tx_meta, &mut tx_buf).unwrap();
        now_us += 5_000;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            8,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_buf[..tx_len],
        ));
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);
        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some());

        // Helper: 2015 Enh-Ack with Short dst_addr (FCF = 0x2802).
        let make_short_enh_ack =
            |dsn: u8, dst_pan: u16, dst_short: u16, valid_fcs: bool| -> RfPacket {
                let p = dst_pan.to_le_bytes();
                let a = dst_short.to_le_bytes();
                let mut ack = [0x02u8, 0x28, dsn, p[0], p[1], a[0], a[1], 0x00, 0x00];
                let fcs = ieee802154_fcs(&ack[..7]).to_le_bytes();
                ack[7] = if valid_fcs { fcs[0] } else { fcs[0] ^ 0xFF };
                ack[8] = fcs[1];
                RfPacket::from_parts(SHARED_CHANNEL, RF_DEFAULT_RSSI, &ack).unwrap()
            };

        // Helper: 2015 Enh-Ack with Extended dst_addr (FCF = 0x2C02).
        let make_ext_enh_ack = |dsn: u8, dst_pan: u16, dst_ext: u64| -> RfPacket {
            let p = dst_pan.to_le_bytes();
            let e = dst_ext.to_le_bytes();
            let mut ack = [
                0x02u8, 0x2C, dsn, p[0], p[1], e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7],
                0x00, 0x00,
            ];
            let fcs = ieee802154_fcs(&ack[..13]).to_le_bytes();
            ack[13] = fcs[0];
            ack[14] = fcs[1];
            RfPacket::from_parts(SHARED_CHANNEL, RF_DEFAULT_RSSI, &ack).unwrap()
        };

        // 3. Enh-Ack with matching dst_pan_id + dsn but DIFFERENT short dst_addr must NOT complete our wait.
        now_us += 500;
        let other_short_ack = make_short_enh_ack(dsn, our_pan, other_short, true);
        state.handle_rf_rx(&other_short_ack, now_us, &mut hub);
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some(),
            "Enh-Ack for another short address on the same PAN must not complete our pending_ack_wait"
        );
        assert!(drain_thread(&mut state).is_empty());

        // 4. Enh-Ack with matching dst_pan_id + dsn but DIFFERENT extended dst_addr must NOT complete our wait.
        now_us += 500;
        let other_ext_ack = make_ext_enh_ack(dsn, our_pan, other_ext);
        state.handle_rf_rx(&other_ext_ack, now_us, &mut hub);
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some(),
            "Enh-Ack for another extended address on the same PAN must not complete our pending_ack_wait"
        );
        assert!(drain_thread(&mut state).is_empty());

        // 5. Enh-Ack with matching dst_pan_id + dsn + our short dst_addr but CORRUPT FCS must NOT complete our wait.
        now_us += 500;
        let bad_fcs_ack = make_short_enh_ack(dsn, our_pan, our_short, false);
        state.handle_rf_rx(&bad_fcs_ack, now_us, &mut hub);
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some(),
            "Enh-Ack with invalid FCS must not complete our pending_ack_wait"
        );
        assert!(drain_thread(&mut state).is_empty());

        // 6. Valid Enh-Ack with matching dst_pan_id + dsn + our short dst_addr + valid FCS completes cleanly.
        now_us += 500;
        let good_ack = make_short_enh_ack(dsn, our_pan, our_short, true);
        state.handle_rf_rx(&good_ack, now_us, &mut hub);
        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_none());
        let replies = drain_thread(&mut state);
        assert_eq!(replies.len(), 1);
        assert_eq!(
            decode_spinel_frame(&replies[0]).unwrap().payload[0],
            SPINEL_STATUS_OK
        );

        // 7. Re-arm pending_ack_wait and verify Enh-Ack addressed to our extended address correlates positively.
        let dsn_ext = 0x43u8;
        let normal_psdu_2 = [
            0x61u8, 0x88, dsn_ext, pan[0], pan[1], 0x02, 0x00, 0x01, 0x00, 0xCA, 0xFE, 0x00, 0x00,
        ];
        let tx_len_2 = encode_stream_raw_tx(&normal_psdu_2, &tx_meta, &mut tx_buf).unwrap();
        now_us += 5_000;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_buf[..tx_len_2],
        ));
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);
        assert!(state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_some());

        now_us += 500;
        let good_ext_ack = make_ext_enh_ack(dsn_ext, our_pan, our_ext);
        state.handle_rf_rx(&good_ext_ack, now_us, &mut hub);
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_none(),
            "Enh-Ack addressed to our extended address must complete pending_ack_wait"
        );
        let ext_replies = drain_thread(&mut state);
        assert_eq!(ext_replies.len(), 1);
        assert_eq!(
            decode_spinel_frame(&ext_replies[0]).unwrap().payload[0],
            SPINEL_STATUS_OK
        );
    }

    #[test]
    fn max_127_byte_psdu_tx_arms_and_clears_pending_ack_wait() {
        use ieee802154_core::spinel::{encode_stream_raw_tx, StreamRawTxMeta};

        let mut state = StdioBridgeState::with_node_id(false, 1);
        let server = RfHubServer::bind("127.0.0.1:0").unwrap();
        let mut hub = RfHub::Server(server);

        let drain_thread = |state: &mut StdioBridgeState| -> Vec<Vec<u8>> {
            let mut raw = Vec::new();
            state.drain_thread_stdout(&mut raw).unwrap();
            decode_all_hdlc(&raw)
        };
        let _ = drain_thread(&mut state);

        let our_pan = 0xB18Fu16;
        let our_short = 0x0001u16;
        for (tid, prop, payload) in [
            (1u8, SpinelProp::PhyEnabled, &[1u8][..]),
            (2, SpinelProp::PhyChan, &[SHARED_CHANNEL][..]),
            (3, SpinelProp::Mac154PanId, &our_pan.to_le_bytes()[..]),
            (4, SpinelProp::Mac154Saddr, &our_short.to_le_bytes()[..]),
            (5, SpinelProp::MacRawStreamEnabled, &[1u8][..]),
        ] {
            state.feed_thread_bytes(&encode_host_hdlc(
                Iid::Thread,
                tid,
                SpinelCmd::PropValueSet,
                Some(prop),
                payload,
            ));
        }
        state.pump_bridge_to_rcp();
        let _ = drain_thread(&mut state);

        // Build a max-length 127-byte IEEE 802.15.4 PSDU (125-byte header+payload + 2-byte FCS) with ack_request=1.
        let dsn = 0x5Bu8;
        let pan = our_pan.to_le_bytes();
        let mut psdu = [0xA5u8; RF_HUB_MAX_PSDU_LEN];
        psdu[0] = 0x61; // Data | AckReq | PanIdComp
        psdu[1] = 0x88; // Dst=Short | Ver=2003 | Src=Short
        psdu[2] = dsn;
        psdu[3] = pan[0];
        psdu[4] = pan[1];
        psdu[5] = 0x02;
        psdu[6] = 0x00;
        psdu[7] = 0x01;
        psdu[8] = 0x00;
        let fcs = ieee802154_fcs(&psdu[..125]).to_le_bytes();
        psdu[125] = fcs[0];
        psdu[126] = fcs[1];

        let tx_meta = StreamRawTxMeta {
            channel: SHARED_CHANNEL,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut tx_buf = [0u8; 256];
        let tx_len = encode_stream_raw_tx(&psdu, &tx_meta, &mut tx_buf).unwrap();

        let mut now_us = 20_000u64;
        state.advance_clock_with_hub(now_us, Some(&mut hub));
        state.feed_thread_bytes(&encode_host_hdlc(
            Iid::Thread,
            6,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &tx_buf[..tx_len],
        ));
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx_with_hub(true);

        let wait = state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()]
            .as_ref()
            .expect("127-byte AckReq TX must arm pending_ack_wait");
        assert_eq!(wait.dsn, dsn);

        // Deliver a valid 5-byte Imm-Ack matching DSN and verify pending_ack_wait clears with SPINEL_STATUS_OK.
        let mut imm_ack = [0x02u8, 0x00, dsn, 0x00, 0x00];
        let ack_fcs = ieee802154_fcs(&imm_ack[..3]).to_le_bytes();
        imm_ack[3] = ack_fcs[0];
        imm_ack[4] = ack_fcs[1];
        let ack_pkt = RfPacket::from_parts(SHARED_CHANNEL, RF_DEFAULT_RSSI, &imm_ack).unwrap();

        now_us += 500;
        state.handle_rf_rx(&ack_pkt, now_us, &mut hub);
        assert!(
            state.pending_ack_wait[iid_idx(Iid::Thread).unwrap()].is_none(),
            "valid Imm-Ack must clear pending_ack_wait for 127-byte TX"
        );
        let replies = drain_thread(&mut state);
        assert_eq!(replies.len(), 1);
        assert_eq!(
            decode_spinel_frame(&replies[0]).unwrap().payload[0],
            SPINEL_STATUS_OK
        );
    }

    #[test]
    fn rf_peer_read_frames_drains_buffered_frame_before_returning_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        let mut client = TcpStream::connect(addr).expect("connect client");
        let (server_stream, _) = listener.accept().expect("accept peer");
        let mut peer = RfPeer::new(server_stream).expect("peer init");

        let psdu = [0x02u8, 0x00, 0x7A, 0x11, 0x22];
        let mut wire = Vec::new();
        encode_rf_frame(15, -55, &psdu, &mut wire);
        client.write_all(&wire).expect("write frame");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        drop(client);

        // Wait briefly so both the frame bytes and TCP FIN sit in the receive buffer
        // before a single read_frames() call reads data and immediately sees EOF.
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
    fn set_sim_time_offset_us_advances_medium_immediately() {
        let mut state = StdioBridgeState::new(false);
        let offset_us = 4_234_967_295u64;
        state.set_sim_time_offset_us(offset_us);

        assert!(
            state.medium.borrow().now_us() >= offset_us,
            "medium.now_us() must advance immediately to offset_us before any advance_clock_with_hub call"
        );
        assert!(
            state.rcp.hal().now_us() >= offset_us,
            "rcp.hal().now_us() must reflect offset_us immediately before any advance_clock_with_hub call"
        );
    }

    #[test]
    fn emit_tx_done_no_ack_encodes_6b_and_11b_header_updated_frames() {
        let mut state = StdioBridgeState::new(false);
        let mut boot = Vec::new();
        state.drain_thread_stdout(&mut boot).unwrap();

        // Case 1: header_updated == 0 -> exact 6-byte Spinel frame.
        state.emit_tx_done_no_ack(PendingAckWait {
            iid: Iid::Thread,
            tid: 5,
            dsn: 0x33,
            header_updated: 0,
            tx_key_id: 0xAA,
            tx_frame_counter: 0x1122_3344,
            deadline: Instant::now(),
        });
        let mut raw = Vec::new();
        state.drain_thread_stdout(&mut raw).unwrap();
        let frames = decode_all_hdlc(&raw);
        assert_eq!(frames.len(), 1);
        let f0 = &frames[0];
        assert_eq!(
            f0.len(),
            6,
            "header_updated==0 NO_ACK frame must be 6 bytes"
        );
        assert_eq!(f0[0], SpinelHeader::new(Iid::Thread, 5).to_byte());
        assert_eq!(f0[1], SpinelCmd::PropValueIs as u8);
        assert_eq!(f0[2], SpinelProp::LastStatus.to_u32() as u8);
        assert_eq!(f0[3], SPINEL_STATUS_NO_ACK);
        assert_eq!(f0[4], 0);
        assert_eq!(f0[5], 0);

        // Case 2: header_updated == 1 -> exact 11-byte Spinel frame with (key_id, fc) at offset 6.
        let expected_fc = 0xDEAD_BEEFu32;
        state.emit_tx_done_no_ack(PendingAckWait {
            iid: Iid::Thread,
            tid: 7,
            dsn: 0x44,
            header_updated: 1,
            tx_key_id: 0x2A,
            tx_frame_counter: expected_fc,
            deadline: Instant::now(),
        });
        raw.clear();
        state.drain_thread_stdout(&mut raw).unwrap();
        let frames = decode_all_hdlc(&raw);
        assert_eq!(frames.len(), 1);
        let f1 = &frames[0];
        assert_eq!(
            f1.len(),
            11,
            "header_updated==1 NO_ACK frame must be 11 bytes"
        );
        assert_eq!(f1[0], SpinelHeader::new(Iid::Thread, 7).to_byte());
        assert_eq!(f1[3], SPINEL_STATUS_NO_ACK);
        assert_eq!(f1[4], 0);
        assert_eq!(f1[5], 1);
        assert_eq!(f1[6], 0x2A);
        assert_eq!(&f1[7..11], &expected_fc.to_le_bytes());
    }

    #[test]
    fn check_pending_ack_timeout_emits_spinel_status_no_ack() {
        let mut state = StdioBridgeState::new(false);
        let mut boot = Vec::new();
        state.drain_thread_stdout(&mut boot).unwrap();

        let slot = iid_idx(Iid::Thread).unwrap();
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(5))
            .unwrap_or_else(Instant::now);
        state.pending_ack_wait[slot] = Some(PendingAckWait {
            iid: Iid::Thread,
            tid: 9,
            dsn: 0x77,
            header_updated: 1,
            tx_key_id: 0x05,
            tx_frame_counter: 0x0102_0304,
            deadline: expired,
        });

        state.check_pending_ack_timeout();
        assert!(
            state.pending_ack_wait[slot].is_none(),
            "expired pending_ack_wait must be cleared on timeout"
        );

        let mut raw = Vec::new();
        state.drain_thread_stdout(&mut raw).unwrap();
        let frames = decode_all_hdlc(&raw);
        assert_eq!(frames.len(), 1);
        let decoded = decode_spinel_frame(&frames[0]).unwrap();
        assert_eq!(decoded.header.iid, Iid::Thread);
        assert_eq!(decoded.header.tid, 9);
        assert_eq!(decoded.cmd, SpinelCmd::PropValueIs);
        assert_eq!(decoded.prop, Some(SpinelProp::LastStatus));
        assert_eq!(decoded.payload[0], SPINEL_STATUS_NO_ACK);
        assert_eq!(decoded.payload[2], 1);
        assert_eq!(decoded.payload[3], 0x05);
        assert_eq!(&decoded.payload[4..8], &0x0102_0304u32.to_le_bytes());
    }

    #[test]
    fn emit_tx_done_with_ack_appends_security_meta_when_header_updated() {
        let mut state = StdioBridgeState::new(false);
        let mut boot = Vec::new();
        state.drain_thread_stdout(&mut boot).unwrap();

        // Build a valid 5-byte Imm-Ack with FramePending=1 (0x12).
        let mut ack_psdu = [0x12u8, 0x00, 0x55, 0x00, 0x00];
        let fcs = ieee802154_fcs(&ack_psdu[..3]).to_le_bytes();
        ack_psdu[3] = fcs[0];
        ack_psdu[4] = fcs[1];

        let expected_key_id = 0x3Cu8;
        let expected_fc = 0xCAFE_BABEu32;
        state.emit_tx_done_with_ack(
            PendingAckWait {
                iid: Iid::Thread,
                tid: 11,
                dsn: 0x55,
                header_updated: 1,
                tx_key_id: expected_key_id,
                tx_frame_counter: expected_fc,
                deadline: Instant::now() + PENDING_ACK_TIMEOUT,
            },
            SHARED_CHANNEL,
            RF_DEFAULT_RSSI,
            &ack_psdu,
            123_456,
        );

        let mut raw = Vec::new();
        state.drain_thread_stdout(&mut raw).unwrap();
        let frames = decode_all_hdlc(&raw);
        assert_eq!(frames.len(), 1);
        let f = &frames[0];
        assert_eq!(f[0], SpinelHeader::new(Iid::Thread, 11).to_byte());
        assert_eq!(f[1], SpinelCmd::PropValueIs as u8);
        assert_eq!(f[2], SpinelProp::LastStatus.to_u32() as u8);
        assert_eq!(f[3], SPINEL_STATUS_OK);
        assert_eq!(f[4], 1, "frame_pending bit must mirror ACK FCF bit 4");
        assert_eq!(f[5], 1, "header_updated byte must be 1");
        assert!(f.len() >= 11);
        assert_eq!(f[f.len() - 5], expected_key_id);
        assert_eq!(&f[f.len() - 4..], &expected_fc.to_le_bytes());
    }

    #[test]
    fn inject_zigbee_chaos_cycle_with_rf_hub_preserves_thread_pending_ack_wait() {
        let mut state = StdioBridgeState::new(false);
        let mut boot = Vec::new();
        state.drain_thread_stdout(&mut boot).unwrap();

        let thread_slot = iid_idx(Iid::Thread).unwrap();
        let zigbee_slot = iid_idx(Iid::Zigbee).unwrap();
        state.pending_ack_wait[thread_slot] = Some(PendingAckWait {
            iid: Iid::Thread,
            tid: 13,
            dsn: 0x6E,
            header_updated: 0,
            tx_key_id: 0,
            tx_frame_counter: 0,
            deadline: Instant::now() + PENDING_ACK_TIMEOUT,
        });

        state.inject_zigbee_chaos_cycle(2_000_000, true);

        let preserved = state.pending_ack_wait[thread_slot]
            .as_ref()
            .expect("Thread pending_ack_wait must be preserved across Zigbee chaos cycle");
        assert_eq!(preserved.iid, Iid::Thread);
        assert_eq!(preserved.tid, 13);
        assert_eq!(preserved.dsn, 0x6E);
        assert!(
            state.pending_ack_wait[zigbee_slot].is_none(),
            "Zigbee pending_ack_wait must be cleared by Zigbee disconnect in chaos cycle"
        );
    }
}
