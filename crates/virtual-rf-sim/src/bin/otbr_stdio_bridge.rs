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

use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use esp32s3_bridge::{DualCdcBridge, HdlcEncoder, HostPort};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use multipan_rcp::{MultipanRcp, TxPollOutcome, MAX_SPINEL_PACKET_LEN, SPINEL_STATUS_OK};
use virtual_rf_sim::medium::{SimRadioHal, VirtualRfMedium};
use zigbee_host::{ZigbeeHost, ZigbeeHostConfig};

const THREAD_HW_ADDR: u64 = 0x0012_4B00_0001_0001;
const ZIGBEE_HW_ADDR: u64 = 0x0012_4B00_0002_0002;
const ZIGBEE_PAN_ID: u16 = 0x1A62;
const ZIGBEE_GROUP_ID: u16 = 0x0001;
const SHARED_CHANNEL: u8 = 15;
const SPINEL_STATUS_RESET_POWER_ON: u8 = 112;
const ZIGBEE_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

const POLL_INTERVAL: Duration = Duration::from_millis(2);
const ZIGBEE_CHAOS_INTERVAL: Duration = Duration::from_secs(2);

struct StdioBridgeState {
    medium: Rc<RefCell<VirtualRfMedium>>,
    rcp: MultipanRcp<SimRadioHal>,
    bridge: DualCdcBridge<4096, 4096, 512>,
    zigbee_host: ZigbeeHost,
    completed_scratch: Vec<usize>,
    trace_file: Option<File>,
    chaos_cycles: u64,
    chaos_toggle_on: bool,
}

impl StdioBridgeState {
    fn new(trace: bool) -> Self {
        let trace_file = if trace {
            File::create("/tmp/bridge-trace.log").ok()
        } else {
            None
        };
        let medium = Rc::new(RefCell::new(VirtualRfMedium::new()));
        let hal = SimRadioHal::new(Rc::clone(&medium), SHARED_CHANNEL);
        let mut rcp = MultipanRcp::new(hal);
        rcp.set_hw_addr(Iid::Thread, THREAD_HW_ADDR);
        rcp.set_hw_addr(Iid::Zigbee, ZIGBEE_HW_ADDR);

        let mut bridge: DualCdcBridge<4096, 4096, 512> = DualCdcBridge::new();
        bridge.on_control_line_state(HostPort::Thread, true, true);
        bridge.on_control_line_state(HostPort::Zigbee, true, true);

        let zb_cfg = ZigbeeHostConfig::new(
            ZIGBEE_PAN_ID,
            ZIGBEE_HW_ADDR,
            ZIGBEE_NWK_KEY,
            SHARED_CHANNEL,
        );
        let mut zigbee_host = ZigbeeHost::new(zb_cfg);
        zigbee_host.register_group(ZIGBEE_GROUP_ID, 0x1001u16..=0x1014u16);

        let mut state = Self {
            medium,
            rcp,
            bridge,
            zigbee_host,
            completed_scratch: Vec::with_capacity(16),
            trace_file,
            chaos_cycles: 0,
            chaos_toggle_on: false,
        };
        state.emit_power_on_reset(Iid::Thread);
        state
    }

    fn log_trace(&mut self, args: std::fmt::Arguments<'_>) {
        if let Some(ref mut f) = self.trace_file {
            let _ = writeln!(f, "{args}");
            let _ = f.flush();
        }
    }

    fn advance_clock(&mut self, now_us: u64) {
        let mut medium = self.medium.borrow_mut();
        medium.advance_to(now_us);
        medium.pop_completed_indices(now_us, &mut self.completed_scratch);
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
                Ok(resp) => {
                    // For accepted `StreamRaw` TX commands, suppress the immediate 1-byte
                    // `SPINEL_STATUS_OK` reply so the host receives the single 3-byte
                    // TX-done `PropValueIs(LastStatus, [status, fp, hdr_updated])` emitted
                    // by `poll_tx_with_spinel` when the radio actually completes TX.
                    let defer_to_tx_done = is_stream_raw_tx
                        && decode_spinel_frame(resp.as_bytes()).is_ok_and(|r| {
                            r.cmd == SpinelCmd::PropValueIs
                                && r.prop == Some(SpinelProp::LastStatus)
                                && r.payload == [SPINEL_STATUS_OK]
                        });

                    if !defer_to_tx_done {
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
                        self.feed_radio_spinel(resp.as_bytes());
                    }
                }
                Err(err) => {
                    self.log_trace(format_args!("[spinel rcp err] {err}"));
                }
            }
        }
    }

    fn poll_rcp_tx(&mut self) {
        let mut tx_done_buf = [0u8; MAX_SPINEL_PACKET_LEN];
        for _ in 0..64 {
            let (outcome, written) = self.rcp.poll_tx_with_spinel(&mut tx_done_buf);
            if let Some(n) = written {
                self.log_trace(format_args!("[spinel tx-done] outcome={outcome:?} len={n}"));
                self.feed_radio_spinel(&tx_done_buf[..n]);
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

    fn inject_zigbee_chaos_cycle(&mut self, now_us: u64) {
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
        self.poll_rcp_tx();

        // Simulate Zigbee host crash / USB CDC DTR drop -> injects SoftResetIid on IID 1 only.
        self.bridge.on_host_disconnect(HostPort::Zigbee);
        self.pump_bridge_to_rcp();
        self.drain_zigbee_rx(now_us);

        let soft_resets = self.rcp.telemetry().soft_resets;
        let tx_frames = self.rcp.telemetry().tx_frames;
        let cycles = self.chaos_cycles;
        self.log_trace(format_args!(
            "[zigbee-chaos] cycle={} init={} burst={} soft_resets={} rcp_tx={}",
            cycles,
            init_frames.len(),
            burst_frames.len(),
            soft_resets,
            tx_frames,
        ));
    }
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let trace = args.iter().any(|a| a == "--trace") || env_flag_enabled("OPEN_MULTIPAN_TRACE");
    let zigbee_chaos = args.iter().any(|a| a == "--zigbee-chaos")
        || env_flag_enabled("OPEN_MULTIPAN_ZIGBEE_CHAOS");

    let mut state = StdioBridgeState::new(trace);
    state.log_trace(format_args!(
        "[otbr_stdio_bridge] starting trace={trace} zigbee_chaos={zigbee_chaos} ch={SHARED_CHANNEL}"
    ));

    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut buf = [0u8; 512];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let start = Instant::now();
    let mut last_chaos = start;
    let mut stdout = io::stdout().lock();

    // Flush initial unsolicited RESET_POWER_ON frame.
    if state.drain_thread_stdout(&mut stdout).is_err() {
        return ExitCode::SUCCESS;
    }

    loop {
        match rx.recv_timeout(POLL_INTERVAL) {
            Ok(chunk) => {
                state.feed_thread_bytes(&chunk);
                while let Ok(more) = rx.try_recv() {
                    state.feed_thread_bytes(&more);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        let now_us = start.elapsed().as_micros() as u64;
        state.advance_clock(now_us);
        state.pump_bridge_to_rcp();
        state.poll_rcp_tx();

        if zigbee_chaos && last_chaos.elapsed() >= ZIGBEE_CHAOS_INTERVAL {
            last_chaos = Instant::now();
            state.inject_zigbee_chaos_cycle(now_us);
        }

        state.drain_zigbee_rx(now_us);
        if state.drain_thread_stdout(&mut stdout).is_err() {
            break;
        }
    }

    if trace {
        let t = state.rcp.telemetry();
        eprintln!(
            "[otbr_stdio_bridge] exiting rcp_tx={} rcp_rx={} soft_resets={} chaos_cycles={}",
            t.tx_frames, t.rx_frames, t.soft_resets, state.chaos_cycles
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
            &THREAD_HW_ADDR.to_be_bytes()
        );
        assert_eq!(
            decode_spinel_frame(&replies[2]).unwrap().payload,
            &0xB18Fu16.to_le_bytes()
        );
        assert_eq!(decode_spinel_frame(&replies[3]).unwrap().payload, &[1]);

        // 3. Inject Zigbee chaos cycle (Init + 20-bulb Groupcast + DTR disconnect SoftResetIid).
        state.advance_clock(2_000_000);
        state.inject_zigbee_chaos_cycle(2_000_000);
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
        assert_eq!(tx_done.payload, &[SPINEL_STATUS_OK, 0, 0]);
    }
}
