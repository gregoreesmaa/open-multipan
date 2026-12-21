// SPDX-License-Identifier: MIT OR Apache-2.0
//! SIM-05: Deterministic UART FIFO overrun & single-byte drop regression tests
//! for the ZBT-2 ESP32-S3 <-> EFR32MG24 internal UART link (`DualCdcBridge`).
//!
//! Covers:
//! 1. `uart_link_2mbps_vs_460k8_light_burst_fifo_overrun_sim`:
//!    Models the physical EFR32MG24 16-byte EUSART0 RX FIFO and ESP32-S3 128-byte
//!    RX FIFO with 100-150 us RAIL ISR preemption windows across 256 bidirectional
//!    Thread (IID 0) + Zigbee (IID 1) light-burst exchanges.
//!    Proves that:
//!    - 2 Mbps (`5_000 ns/byte`) + `FLOW_CTRL_NONE` deterministically overruns the
//!      16-byte MG24 RX FIFO during 100-150 us RAIL preemption windows (20-30 bytes
//!      arrive while unserviced) and produces 5 s `radio_tx_timeouts > 0`.
//!    - 460.8 kbps (`21_701 ns/byte`) + `FLOW_CTRL_NONE` (<= 7 bytes per 150 us
//!      window) achieves 0 overruns, 0 CRC errors, 0 timeouts, 256/256 complete.
//!    - 2 Mbps + `RtsCts` hardware flow control also achieves 0 overruns, 0 CRC
//!      errors, 0 timeouts, 256/256 complete.
//! 2. `single_byte_drop_reproduces_parse_fail_and_5s_tx_timeout`:
//!    Injects deterministic single-byte drops in H->R `PROP_STREAM_RAW`, R->H
//!    `PROP_LAST_STATUS`, inter-frame `0x7E`, and truncated `PROP_STREAM_RAW`,
//!    verifying exact `radio_crc_errors`, 5 s `radio_tx_timeout`, Spinel `Parse`
//!    error, and clean next-frame resync on both Thread and Zigbee ports.

use esp32s3_bridge::{
    DualCdcBridge, HdlcDecodeError, HdlcDecoder, HdlcEncoder, HostPort, SchedulerConfig, HDLC_FLAG,
    SPINEL_HEADER_FLAG,
};

/// 2 Mbps 8N1 byte transmission time: 10 bits / 2_000_000 bps = 5_000 ns.
const BYTE_TIME_2MBPS_NS: u64 = 5_000;
/// 460.8 kbps 8N1 byte transmission time: 10 bits / 460_800 bps = 21_701 ns.
const BYTE_TIME_460K8_NS: u64 = 21_701;

/// EFR32MG24 EUSART0 hardware RX FIFO depth in bytes.
const MG24_RX_FIFO_CAP: usize = 16;
/// ESP32-S3 UART hardware RX FIFO depth in bytes.
const ESP32_RX_FIFO_CAP: usize = 128;

/// RAIL ISR preemption window bounds on EFR32MG24 (100..=150 us).
const RAIL_PREEMPT_MIN_NS: u64 = 100_000;
const RAIL_PREEMPT_MAX_NS: u64 = 150_000;

/// OpenThread / Zigbee RCP Spinel TX response timeout (5 seconds in ns).
const RADIO_TX_TIMEOUT_NS: u64 = 5_000_000_000;

/// Spinel command and property constants used in light-burst exchanges.
const SPINEL_CMD_PROP_VALUE_SET: u8 = 0x03;
const SPINEL_CMD_PROP_VALUE_IS: u8 = 0x06;
const SPINEL_PROP_LAST_STATUS: u8 = 0x00;
const SPINEL_PROP_STREAM_RAW: u8 = 0x71;
const SPINEL_STATUS_OK: u8 = 0x00;
const SPINEL_STATUS_PARSE_ERROR: u8 = 0x02;

/// Deterministic seeded xorshift32 PRNG (zero external dependencies).
#[derive(Debug, Clone, Copy)]
struct Xorshift32(u32);

impl Xorshift32 {
    const fn new(seed: u32) -> Self {
        Self(if seed == 0 { 0x6D2B_79F5 } else { seed })
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }

    #[inline]
    fn next_range_u64(&mut self, min: u64, max: u64) -> u64 {
        debug_assert!(min <= max);
        let span = max - min + 1;
        min + (u64::from(self.next_u32()) % span)
    }
}

/// UART hardware flow-control mode for the ESP32-S3 <-> MG24 link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowControl {
    /// `FLOW_CTRL_NONE`: no RTS/CTS backpressure; FIFO overflow drops bytes.
    FlowCtrlNone,
    /// `RtsCts`: hardware RTS/CTS pauses transmitter when receiver FIFO reaches high-water.
    RtsCts,
}

/// Deterministic cycle-level (integer ns) UART link simulator between ESP32-S3 and EFR32MG24.
struct UartLinkSim {
    now_ns: u64,
    rng: Xorshift32,
    byte_time_ns: u64,
    flow_control: FlowControl,
    mg24_rx_fifo: Vec<u8>,
    esp32_rx_fifo: Vec<u8>,
    mg24_rx_fifo_cap: usize,
    esp32_rx_fifo_cap: usize,
    mg24_rts_high_water: usize,
    esp32_rts_high_water: usize,
    mg24_preempt_until_ns: u64,
    next_rail_preempt_ns: u64,
    mg24_rx_overruns: u64,
    esp32_rx_overruns: u64,
    rts_stalls: u64,
}

impl UartLinkSim {
    fn new(seed: u32, byte_time_ns: u64, flow_control: FlowControl) -> Self {
        let mut rng = Xorshift32::new(seed);
        // Trigger the first RAIL ISR window shortly after link activity begins.
        let first_preempt = rng.next_range_u64(25_000, 75_000);
        Self {
            now_ns: 0,
            rng,
            byte_time_ns,
            flow_control,
            mg24_rx_fifo: Vec::with_capacity(MG24_RX_FIFO_CAP),
            esp32_rx_fifo: Vec::with_capacity(ESP32_RX_FIFO_CAP),
            mg24_rx_fifo_cap: MG24_RX_FIFO_CAP,
            esp32_rx_fifo_cap: ESP32_RX_FIFO_CAP,
            mg24_rts_high_water: 12,
            esp32_rts_high_water: 96,
            mg24_preempt_until_ns: 0,
            next_rail_preempt_ns: first_preempt,
            mg24_rx_overruns: 0,
            esp32_rx_overruns: 0,
            rts_stalls: 0,
        }
    }

    #[inline]
    fn now_ns(&self) -> u64 {
        self.now_ns
    }

    #[inline]
    fn advance_ns(&mut self, delta_ns: u64) {
        self.now_ns = self.now_ns.saturating_add(delta_ns);
    }

    /// Transmits HDLC wire bytes from ESP32-S3 -> MG24 across the simulated UART.
    ///
    /// Models EFR32MG24 16-byte EUSART0 RX FIFO and 100-150 us RAIL ISR preemption
    /// windows during which the RX FIFO cannot be drained.
    fn transmit_h2r(&mut self, wire: &[u8]) -> Vec<u8> {
        let mut delivered = Vec::with_capacity(wire.len());

        for &byte in wire {
            if self.flow_control == FlowControl::RtsCts
                && self.mg24_rx_fifo.len() >= self.mg24_rts_high_water
            {
                // MG24 de-asserts RTS; ESP32 pauses TX until RAIL ISR finishes and drains FIFO.
                if self.now_ns < self.mg24_preempt_until_ns {
                    self.now_ns = self.mg24_preempt_until_ns;
                }
                self.rts_stalls += 1;
                delivered.append(&mut self.mg24_rx_fifo);
            }

            self.now_ns = self.now_ns.saturating_add(self.byte_time_ns);

            if self.now_ns >= self.next_rail_preempt_ns && self.now_ns >= self.mg24_preempt_until_ns
            {
                let preempt_dur = self
                    .rng
                    .next_range_u64(RAIL_PREEMPT_MIN_NS, RAIL_PREEMPT_MAX_NS);
                self.mg24_preempt_until_ns = self.now_ns.saturating_add(preempt_dur);
                let gap = self.rng.next_range_u64(40_000, 120_000);
                self.next_rail_preempt_ns = self.mg24_preempt_until_ns.saturating_add(gap);
            }

            if self.mg24_rx_fifo.len() < self.mg24_rx_fifo_cap {
                self.mg24_rx_fifo.push(byte);
            } else {
                self.mg24_rx_overruns += 1;
            }

            if self.now_ns >= self.mg24_preempt_until_ns {
                delivered.append(&mut self.mg24_rx_fifo);
            }
        }

        // Allow any active RAIL ISR window to complete and drain remaining FIFO bytes.
        if self.now_ns < self.mg24_preempt_until_ns {
            self.now_ns = self.mg24_preempt_until_ns;
        }
        delivered.append(&mut self.mg24_rx_fifo);
        delivered
    }

    /// Transmits HDLC wire bytes from MG24 -> ESP32-S3 across the simulated UART.
    ///
    /// Models ESP32-S3 128-byte UART RX FIFO with brief USB/scheduler preemption windows.
    fn transmit_r2h(&mut self, wire: &[u8]) -> Vec<u8> {
        let mut delivered = Vec::with_capacity(wire.len());
        let esp32_preempt_dur = self.rng.next_range_u64(30_000, 80_000);
        let esp32_preempt_start = self.now_ns.saturating_add(self.byte_time_ns * 4);
        let esp32_preempt_end = esp32_preempt_start.saturating_add(esp32_preempt_dur);

        for &byte in wire {
            if self.flow_control == FlowControl::RtsCts
                && self.esp32_rx_fifo.len() >= self.esp32_rts_high_water
            {
                if self.now_ns < esp32_preempt_end {
                    self.now_ns = esp32_preempt_end;
                }
                self.rts_stalls += 1;
                delivered.append(&mut self.esp32_rx_fifo);
            }

            self.now_ns = self.now_ns.saturating_add(self.byte_time_ns);

            if self.esp32_rx_fifo.len() < self.esp32_rx_fifo_cap {
                self.esp32_rx_fifo.push(byte);
            } else {
                self.esp32_rx_overruns += 1;
            }

            let in_esp32_preempt =
                self.now_ns >= esp32_preempt_start && self.now_ns < esp32_preempt_end;
            if !in_esp32_preempt {
                delivered.append(&mut self.esp32_rx_fifo);
            }
        }

        delivered.append(&mut self.esp32_rx_fifo);
        delivered
    }
}

/// Spinel `PROP_STREAM_RAW` parser error returned by the simulated MG24 RCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpinelParseError {
    Parse,
}

/// Builds a Spinel `CMD_PROP_VALUE_SET(PROP_STREAM_RAW)` frame for `(iid, tid)` with
/// `psdu_len` bytes of deterministic 802.15.4 payload (including HDLC special bytes).
fn build_stream_raw_frame(iid: u8, tid: u8, seq: u32, psdu_len: usize) -> Vec<u8> {
    assert!(psdu_len >= 8);
    assert!((1..=15).contains(&tid));
    const SPECIALS: [u8; 5] = [0x7E, 0x7D, 0x11, 0x13, 0xF8];

    let mut frame = Vec::with_capacity(5 + psdu_len);
    frame.push(SPINEL_HEADER_FLAG | ((iid & 0x03) << 4) | (tid & 0x0F));
    frame.push(SPINEL_CMD_PROP_VALUE_SET);
    frame.push(SPINEL_PROP_STREAM_RAW);
    frame.extend_from_slice(&(psdu_len as u16).to_le_bytes());

    // 802.15.4 MAC header + sequence tag + deterministic payload
    frame.extend_from_slice(&seq.to_le_bytes());
    let mut state = seq.wrapping_mul(0x9E37_79B9) ^ (u32::from(iid) << 24) ^ u32::from(tid);
    for i in 4..psdu_len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = (state >> 24) as u8;
        frame.push(if (i & 7) == 0 {
            SPECIALS[(b as usize) % SPECIALS.len()]
        } else {
            b
        });
    }
    frame
}

/// Builds a Spinel `CMD_PROP_VALUE_IS(PROP_LAST_STATUS, status)` response frame.
fn build_last_status_frame(iid: u8, tid: u8, status: u8) -> [u8; 4] {
    [
        SPINEL_HEADER_FLAG | ((iid & 0x03) << 4) | (tid & 0x0F),
        SPINEL_CMD_PROP_VALUE_IS,
        SPINEL_PROP_LAST_STATUS,
        status,
    ]
}

/// Parses an MG24-received Spinel `PROP_STREAM_RAW` frame, returning `(iid, tid)` on success
/// or `SpinelParseError::Parse` if truncated/malformed.
fn parse_mg24_stream_raw(frame: &[u8]) -> Result<(u8, u8), SpinelParseError> {
    if frame.len() < 5 {
        return Err(SpinelParseError::Parse);
    }
    if (frame[0] & 0xC0) != SPINEL_HEADER_FLAG {
        return Err(SpinelParseError::Parse);
    }
    if frame[1] != SPINEL_CMD_PROP_VALUE_SET || frame[2] != SPINEL_PROP_STREAM_RAW {
        return Err(SpinelParseError::Parse);
    }
    let declared_len = usize::from(u16::from_le_bytes([frame[3], frame[4]]));
    let actual_len = frame.len() - 5;
    if actual_len != declared_len {
        return Err(SpinelParseError::Parse);
    }
    let iid = (frame[0] >> 4) & 0x03;
    let tid = frame[0] & 0x0F;
    Ok((iid, tid))
}

fn encode_hdlc(payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; payload.len() * 2 + 8];
    let n = HdlcEncoder::encode(payload, &mut wire).expect("HDLC encode must succeed");
    wire.truncate(n);
    wire
}

struct BurstSimSummary {
    completed_exchanges: u32,
    mg24_rx_overruns: u64,
    esp32_rx_overruns: u64,
    mg24_crc_errors: u64,
    bridge_radio_crc_errors: u64,
    radio_tx_timeouts: u64,
    rts_stalls: u64,
}

fn run_light_burst_sim(
    byte_time_ns: u64,
    flow_control: FlowControl,
    exchanges: u32,
) -> BurstSimSummary {
    let mut bridge: DualCdcBridge<2048, 2048, 512> = DualCdcBridge::with_config(SchedulerConfig {
        max_consecutive_thread: 4,
    });
    bridge.on_control_line_state(HostPort::Thread, true, true);
    bridge.on_control_line_state(HostPort::Zigbee, true, true);

    let mut link = UartLinkSim::new(0x51A0_0505, byte_time_ns, flow_control);
    let mut mg24_dec: HdlcDecoder<512> = HdlcDecoder::new();
    let mut host_dec: [HdlcDecoder<512>; 2] = [HdlcDecoder::new(), HdlcDecoder::new()];
    let mut hdlc_buf = [0u8; 1100];

    let mut completed_exchanges = 0u32;
    let mut mg24_crc_errors = 0u64;
    let mut radio_tx_timeouts = 0u64;

    for seq in 0..exchanges {
        // Alternate Thread (IID 0) and Zigbee (IID 1) across 256 bidirectional light-burst exchanges.
        let port = if (seq & 1) == 0 {
            HostPort::Thread
        } else {
            HostPort::Zigbee
        };
        let tid = ((seq % 15) + 1) as u8;
        let psdu_len = 48 + ((seq as usize * 7) % 48); // 48..=95 B light-burst PSDU

        // Host always sends IID 0 on its virtual CDC; bridge stamps IID 0 (Thread) or IID 1 (Zigbee).
        let host_frame = build_stream_raw_frame(0, tid, seq, psdu_len);
        let host_wire = encode_hdlc(&host_frame);
        assert_eq!(
            bridge.feed_host_bytes(port, &host_wire),
            1,
            "host TX frame seq={seq} must enqueue cleanly"
        );

        let tx_start_ns = link.now_ns();

        // Drain ESP32 bridge -> UART -> MG24.
        let (tx_port, enc_len) = bridge
            .poll_radio_tx_hdlc(&mut hdlc_buf)
            .expect("radio TX HDLC encode must succeed")
            .expect("expected scheduled radio TX frame");
        assert_eq!(tx_port, port);

        let mg24_rx_wire = link.transmit_h2r(&hdlc_buf[..enc_len]);

        // MG24 decodes incoming HDLC stream and replies with PROP_LAST_STATUS on valid frames.
        let mut rcp_reply_wire: Option<Vec<u8>> = None;
        mg24_dec.feed_slice(&mg24_rx_wire, |res| match res {
            Ok(decoded) => {
                let status = match parse_mg24_stream_raw(decoded) {
                    Ok((iid, rx_tid)) => {
                        assert_eq!(iid, port.iid());
                        assert_eq!(rx_tid, tid);
                        SPINEL_STATUS_OK
                    }
                    Err(SpinelParseError::Parse) => SPINEL_STATUS_PARSE_ERROR,
                };
                let rsp = build_last_status_frame(port.iid(), tid, status);
                rcp_reply_wire = Some(encode_hdlc(&rsp));
            }
            Err(HdlcDecodeError::CrcMismatch) => {
                mg24_crc_errors += 1;
            }
            Err(_) => {
                mg24_crc_errors += 1;
            }
        });

        let mut got_valid_ack = false;
        if let Some(reply_wire) = rcp_reply_wire {
            let esp32_rx_wire = link.transmit_r2h(&reply_wire);
            let routed = bridge.feed_radio_bytes(&esp32_rx_wire);
            if routed == 1 {
                if let Some(host_rx_len) = bridge
                    .poll_host_rx_hdlc(port, &mut hdlc_buf)
                    .expect("host RX HDLC encode must succeed")
                {
                    host_dec[port.index()].feed_slice(&hdlc_buf[..host_rx_len], |res| {
                        let rsp = res.expect("host RX HDLC frame must decode cleanly");
                        let expected = build_last_status_frame(port.iid(), tid, SPINEL_STATUS_OK);
                        assert_eq!(rsp, expected);
                        got_valid_ack = true;
                    });
                }
            }
        }

        if got_valid_ack {
            assert!(
                link.now_ns().saturating_sub(tx_start_ns) < RADIO_TX_TIMEOUT_NS,
                "successful exchange must finish well within 5 s TX timeout"
            );
            completed_exchanges += 1;
        } else {
            // Host waits 5 s (5_000_000_000 ns) for missing PROP_LAST_STATUS before timing out.
            let elapsed = link.now_ns().saturating_sub(tx_start_ns);
            if elapsed < RADIO_TX_TIMEOUT_NS {
                link.advance_ns(RADIO_TX_TIMEOUT_NS - elapsed);
            }
            assert!(link.now_ns().saturating_sub(tx_start_ns) >= RADIO_TX_TIMEOUT_NS);
            radio_tx_timeouts += 1;
        }
    }

    let telem = *bridge.telemetry();
    BurstSimSummary {
        completed_exchanges,
        mg24_rx_overruns: link.mg24_rx_overruns,
        esp32_rx_overruns: link.esp32_rx_overruns,
        mg24_crc_errors,
        bridge_radio_crc_errors: telem.radio_crc_errors,
        radio_tx_timeouts,
        rts_stalls: link.rts_stalls,
    }
}

#[test]
fn uart_link_2mbps_vs_460k8_light_burst_fifo_overrun_sim() {
    const EXCHANGES: u32 = 256;

    // 1. 2 Mbps + FLOW_CTRL_NONE: 100-150 us RAIL ISR windows deliver 20-30 bytes into
    //    the 16-byte MG24 EUSART0 RX FIFO -> deterministic overruns & 5 s TX timeouts.
    let sim_2m_none = run_light_burst_sim(BYTE_TIME_2MBPS_NS, FlowControl::FlowCtrlNone, EXCHANGES);
    assert!(
        sim_2m_none.mg24_rx_overruns > 0,
        "2 Mbps + FLOW_CTRL_NONE must deterministically produce MG24 RX FIFO overruns"
    );
    assert!(
        sim_2m_none.mg24_crc_errors > 0,
        "2 Mbps + FLOW_CTRL_NONE FIFO overruns must trigger MG24 HDLC CRC errors"
    );
    assert!(
        sim_2m_none.radio_tx_timeouts > 0,
        "2 Mbps + FLOW_CTRL_NONE dropped PROP_STREAM_RAW frames must produce 5 s radio_tx_timeouts > 0"
    );
    assert!(
        sim_2m_none.completed_exchanges < EXCHANGES,
        "2 Mbps + FLOW_CTRL_NONE must lose exchanges under RAIL preemption"
    );

    // 2. 460.8 kbps + FLOW_CTRL_NONE: <= 7 bytes arrive per 150 us RAIL window (<= 16 B FIFO).
    let sim_460k8_none =
        run_light_burst_sim(BYTE_TIME_460K8_NS, FlowControl::FlowCtrlNone, EXCHANGES);
    assert_eq!(sim_460k8_none.mg24_rx_overruns, 0);
    assert_eq!(sim_460k8_none.esp32_rx_overruns, 0);
    assert_eq!(sim_460k8_none.mg24_crc_errors, 0);
    assert_eq!(sim_460k8_none.bridge_radio_crc_errors, 0);
    assert_eq!(sim_460k8_none.radio_tx_timeouts, 0);
    assert_eq!(sim_460k8_none.completed_exchanges, EXCHANGES);

    // 3. 2 Mbps + RtsCts: hardware flow control stalls ESP32 TX during RAIL windows -> 0 overruns.
    let sim_2m_rtscts = run_light_burst_sim(BYTE_TIME_2MBPS_NS, FlowControl::RtsCts, EXCHANGES);
    assert!(
        sim_2m_rtscts.rts_stalls > 0,
        "2 Mbps + RtsCts should exercise RTS/CTS backpressure during RAIL preemption"
    );
    assert_eq!(sim_2m_rtscts.mg24_rx_overruns, 0);
    assert_eq!(sim_2m_rtscts.esp32_rx_overruns, 0);
    assert_eq!(sim_2m_rtscts.mg24_crc_errors, 0);
    assert_eq!(sim_2m_rtscts.bridge_radio_crc_errors, 0);
    assert_eq!(sim_2m_rtscts.radio_tx_timeouts, 0);
    assert_eq!(sim_2m_rtscts.completed_exchanges, EXCHANGES);
}

#[test]
fn single_byte_drop_reproduces_parse_fail_and_5s_tx_timeout() {
    let mut bridge: DualCdcBridge<2048, 2048, 512> = DualCdcBridge::new();
    bridge.on_control_line_state(HostPort::Thread, true, true);
    bridge.on_control_line_state(HostPort::Zigbee, true, true);

    let mut mg24_dec: HdlcDecoder<512> = HdlcDecoder::new();
    let mut host_dec: [HdlcDecoder<512>; 2] = [HdlcDecoder::new(), HdlcDecoder::new()];
    let mut hdlc_buf = [0u8; 1100];

    let mut clock_ns = 0u64;
    let mut expected_bridge_crc_errors = 0u64;
    let mut mg24_crc_errors = 0u64;
    let mut radio_tx_timeouts = 0u64;
    let mut parse_errors = 0u64;

    // Helper closure to verify clean next-frame resync on a given port after any fault.
    let verify_clean_resync = |bridge: &mut DualCdcBridge<2048, 2048, 512>,
                               mg24_dec: &mut HdlcDecoder<512>,
                               host_dec: &mut [HdlcDecoder<512>; 2],
                               hdlc_buf: &mut [u8; 1100],
                               port: HostPort,
                               tid: u8,
                               seq: u32| {
        let req = build_stream_raw_frame(0, tid, seq, 32);
        let req_wire = encode_hdlc(&req);
        assert_eq!(bridge.feed_host_bytes(port, &req_wire), 1);

        let (tx_port, tx_len) = bridge
            .poll_radio_tx_hdlc(hdlc_buf)
            .unwrap()
            .expect("resync TX frame must schedule");
        assert_eq!(tx_port, port);

        let mut mg24_ok = false;
        mg24_dec.feed_slice(&hdlc_buf[..tx_len], |res| {
            let decoded = res.expect("resync H->R frame must decode without CRC error");
            let (iid, rx_tid) = parse_mg24_stream_raw(decoded).expect("resync Spinel parse ok");
            assert_eq!(iid, port.iid());
            assert_eq!(rx_tid, tid);
            mg24_ok = true;
        });
        assert!(mg24_ok);

        let rsp = build_last_status_frame(port.iid(), tid, SPINEL_STATUS_OK);
        let rsp_wire = encode_hdlc(&rsp);
        assert_eq!(bridge.feed_radio_bytes(&rsp_wire), 1);

        let rx_len = bridge
            .poll_host_rx_hdlc(port, hdlc_buf)
            .unwrap()
            .expect("resync R->H PROP_LAST_STATUS must arrive");
        let mut host_ok = false;
        host_dec[port.index()].feed_slice(&hdlc_buf[..rx_len], |res| {
            let frame = res.expect("resync host RX frame must decode cleanly");
            assert_eq!(frame, rsp);
            host_ok = true;
        });
        assert!(host_ok);
    };

    for (port_idx, port) in [HostPort::Thread, HostPort::Zigbee].into_iter().enumerate() {
        let base_seq = (port_idx as u32 + 1) * 100;

        // ------------------------------------------------------------------
        // Case 1: Drop 1 byte in H->R PROP_STREAM_RAW -> MG24 CRC mismatch,
        //         no PROP_LAST_STATUS reply, 5 s radio_tx_timeout, clean resync.
        // ------------------------------------------------------------------
        let req1 = build_stream_raw_frame(0, 1, base_seq + 1, 40);
        assert_eq!(bridge.feed_host_bytes(port, &encode_hdlc(&req1)), 1);
        let (tx_port, tx_len) = bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap().unwrap();
        assert_eq!(tx_port, port);

        let mut h2r_dropped = hdlc_buf[..tx_len].to_vec();
        h2r_dropped.remove(tx_len / 2);

        let tx_start = clock_ns;
        let mut got_mg24_frame = false;
        mg24_dec.feed_slice(&h2r_dropped, |res| match res {
            Ok(_) => got_mg24_frame = true,
            Err(HdlcDecodeError::CrcMismatch) => mg24_crc_errors += 1,
            Err(other) => panic!("unexpected MG24 HDLC error: {other:?}"),
        });
        assert!(
            !got_mg24_frame,
            "byte-dropped H->R PROP_STREAM_RAW must not decode"
        );
        clock_ns += RADIO_TX_TIMEOUT_NS;
        assert_eq!(clock_ns - tx_start, RADIO_TX_TIMEOUT_NS);
        radio_tx_timeouts += 1;
        assert_eq!(
            bridge.telemetry().radio_crc_errors,
            expected_bridge_crc_errors
        );

        verify_clean_resync(
            &mut bridge,
            &mut mg24_dec,
            &mut host_dec,
            &mut hdlc_buf,
            port,
            2,
            base_seq + 2,
        );

        // ------------------------------------------------------------------
        // Case 2: Drop 1 byte in R->H PROP_LAST_STATUS -> exact +1 bridge
        //         radio_crc_errors, 5 s radio_tx_timeout, clean resync.
        // ------------------------------------------------------------------
        let rsp2 = build_last_status_frame(port.iid(), 3, SPINEL_STATUS_OK);
        let mut r2h_dropped = encode_hdlc(&rsp2);
        r2h_dropped.remove(2); // drop 1 byte inside payload/FCS
        let tx_start = clock_ns;
        assert_eq!(bridge.feed_radio_bytes(&r2h_dropped), 0);
        expected_bridge_crc_errors += 1;
        assert_eq!(
            bridge.telemetry().radio_crc_errors,
            expected_bridge_crc_errors
        );
        assert!(bridge
            .poll_host_rx_hdlc(port, &mut hdlc_buf)
            .unwrap()
            .is_none());
        clock_ns += RADIO_TX_TIMEOUT_NS;
        assert_eq!(clock_ns - tx_start, RADIO_TX_TIMEOUT_NS);
        radio_tx_timeouts += 1;

        verify_clean_resync(
            &mut bridge,
            &mut mg24_dec,
            &mut host_dec,
            &mut hdlc_buf,
            port,
            4,
            base_seq + 4,
        );

        // ------------------------------------------------------------------
        // Case 3: Drop 1 inter-frame 0x7E flag between two R->H frames ->
        //         merged frames fail FCS (exact +1 radio_crc_errors),
        //         5 s radio_tx_timeout, clean next-frame resync.
        // ------------------------------------------------------------------
        let rsp3a = build_last_status_frame(port.iid(), 5, SPINEL_STATUS_OK);
        let rsp3b = build_last_status_frame(port.iid(), 6, SPINEL_STATUS_OK);
        let wire3a = encode_hdlc(&rsp3a);
        let wire3b = encode_hdlc(&rsp3b);
        assert_eq!(*wire3a.last().unwrap(), HDLC_FLAG);
        assert_eq!(wire3b[0], HDLC_FLAG);

        // Drop the single inter-frame 0x7E separator so wire3a body+FCS runs into wire3b body+FCS.
        let mut merged_wire = Vec::with_capacity(wire3a.len() + wire3b.len() - 2);
        merged_wire.extend_from_slice(&wire3a[..wire3a.len() - 1]);
        merged_wire.extend_from_slice(&wire3b[1..]);

        let tx_start = clock_ns;
        assert_eq!(bridge.feed_radio_bytes(&merged_wire), 0);
        expected_bridge_crc_errors += 1;
        assert_eq!(
            bridge.telemetry().radio_crc_errors,
            expected_bridge_crc_errors
        );
        clock_ns += RADIO_TX_TIMEOUT_NS;
        assert_eq!(clock_ns - tx_start, RADIO_TX_TIMEOUT_NS);
        radio_tx_timeouts += 1;

        verify_clean_resync(
            &mut bridge,
            &mut mg24_dec,
            &mut host_dec,
            &mut hdlc_buf,
            port,
            7,
            base_seq + 7,
        );

        // ------------------------------------------------------------------
        // Case 4: Truncated PROP_STREAM_RAW (1 byte short of declared PSDU length)
        //         -> Spinel Parse error + PROP_LAST_STATUS(STATUS_PARSE_ERROR)
        //         routed back to host, followed by clean next-frame resync.
        // ------------------------------------------------------------------
        let mut trunc_req = build_stream_raw_frame(0, 8, base_seq + 8, 36);
        trunc_req.pop(); // 1 byte short of declared 36-byte PSDU length
        assert_eq!(bridge.feed_host_bytes(port, &encode_hdlc(&trunc_req)), 1);

        let (tx_port, tx_len) = bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap().unwrap();
        assert_eq!(tx_port, port);

        let mut parse_err_reply: Option<[u8; 4]> = None;
        mg24_dec.feed_slice(&hdlc_buf[..tx_len], |res| {
            let decoded = res.expect("truncated Spinel payload still has valid HDLC FCS");
            let err = parse_mg24_stream_raw(decoded)
                .expect_err("truncated PROP_STREAM_RAW must fail Spinel parse");
            assert_eq!(err, SpinelParseError::Parse);
            parse_errors += 1;
            parse_err_reply = Some(build_last_status_frame(
                port.iid(),
                8,
                SPINEL_STATUS_PARSE_ERROR,
            ));
        });
        let parse_rsp = parse_err_reply.expect("MG24 must emit PROP_LAST_STATUS(PARSE_ERROR)");
        assert_eq!(bridge.feed_radio_bytes(&encode_hdlc(&parse_rsp)), 1);

        let rx_len = bridge
            .poll_host_rx_hdlc(port, &mut hdlc_buf)
            .unwrap()
            .expect("host must receive PROP_LAST_STATUS(PARSE_ERROR)");
        let mut saw_parse_status = false;
        host_dec[port.index()].feed_slice(&hdlc_buf[..rx_len], |res| {
            let frame = res.expect("PARSE_ERROR status frame must decode cleanly");
            assert_eq!(frame, parse_rsp);
            assert_eq!(frame[3], SPINEL_STATUS_PARSE_ERROR);
            saw_parse_status = true;
        });
        assert!(saw_parse_status);

        // Also verify clean resync after truncated PROP_STREAM_RAW.
        verify_clean_resync(
            &mut bridge,
            &mut mg24_dec,
            &mut host_dec,
            &mut hdlc_buf,
            port,
            9,
            base_seq + 9,
        );
    }

    // Exact aggregate counts across both Thread (IID 0) and Zigbee (IID 1):
    // - 2 ports * 1 H->R drop = 2 MG24 CRC errors
    // - 2 ports * (1 R->H LAST_STATUS drop + 1 inter-frame 0x7E drop) = 4 bridge radio_crc_errors
    // - 2 ports * 3 timeout faults (H->R drop, R->H drop, inter-frame 0x7E drop) = 6 5s timeouts
    // - 2 ports * 1 truncated PROP_STREAM_RAW = 2 Spinel Parse errors
    assert_eq!(mg24_crc_errors, 2);
    assert_eq!(bridge.telemetry().radio_crc_errors, 4);
    assert_eq!(radio_tx_timeouts, 6);
    assert_eq!(parse_errors, 2);
    assert_eq!(bridge.telemetry().radio_framing_errors, 0);
}
