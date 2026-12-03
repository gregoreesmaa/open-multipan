//! Dual virtual USB CDC-ACM to single RCP Spinel multiplexer (`DualCdcBridge`).
//!
//! Multiplexes two independent host endpoints (`HostPort::Thread = IID 0` and
//! `HostPort::Zigbee = IID 1`) onto a single internal HDLC-Lite UART/SPI link
//! to the EFR32MG24 RCP with:
//! - Strict Thread priority + anti-starvation credit accounting for Zigbee
//! - Per-port backpressure isolation (a stalled Zigbee host never blocks Thread)
//! - Stack-isolated DTR/RTS disconnect recovery injecting Spinel `SoftResetIid`

use crate::hdlc::{HdlcDecodeError, HdlcDecoder, HdlcEncodeError, HdlcEncoder};
use crate::ring::{BackpressureState, RingError, SpscRing};

/// Spinel header flag bits (`0b1000_0000`).
pub const SPINEL_HEADER_FLAG: u8 = 0x80;
/// Spinel IID bitmask inside byte 0 (`bits 5..4`).
const SPINEL_HEADER_IID_MASK: u8 = 0x30;
/// Spinel IID bit shift inside byte 0.
const SPINEL_HEADER_IID_SHIFT: u8 = 4;
/// Spinel `CMD_RESET` command ID.
pub const SPINEL_CMD_RESET: u8 = 0x01;
/// Spinel `RESET_STACK` argument: soft-resets only the addressed IID without rebooting the RCP MCU.
pub const SPINEL_RESET_STACK: u8 = 0x02;
/// Spinel vendor `SoftResetIid` command ID (`0x3C00`).
const SPINEL_CMD_SOFT_RESET_IID: u32 = 0x3C00;
/// Packed `uint21` encoding of vendor `SoftResetIid` (`0x3C00`).
const SPINEL_CMD_SOFT_RESET_IID_WIRE: [u8; 2] = [0x80, 0x78];

/// Decodes a Spinel packed unsigned 21-bit integer (1 to 3 bytes, 7 bits per byte).
#[inline]
fn decode_uint21(bytes: &[u8]) -> Option<(u32, usize)> {
    let &b0 = bytes.first()?;
    if b0 < 0x80 {
        return Some((u32::from(b0), 1));
    }
    decode_uint21_multibyte(bytes)
}

#[cold]
#[inline(never)]
fn decode_uint21_multibyte(bytes: &[u8]) -> Option<(u32, usize)> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for (i, &b) in bytes.iter().take(3).enumerate() {
        val |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
    }
    None
}

/// Virtual USB CDC-ACM host endpoint mapped to a Spinel Interface ID (IID).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HostPort {
    /// OpenThread host stack (`otbr-agent`) — Spinel IID 0 (strict priority).
    Thread = 0,
    /// Zigbee host stack (`zigbeed` / ZHA) — Spinel IID 1.
    Zigbee = 1,
}

impl HostPort {
    /// Returns the Spinel Interface ID (`0` for Thread, `1` for Zigbee).
    #[inline]
    pub const fn iid(self) -> u8 {
        self as u8
    }

    /// Maps a Spinel Interface ID (`0` or `1`) back to a [`HostPort`].
    #[inline]
    pub const fn from_iid(iid: u8) -> Option<Self> {
        match iid {
            0 => Some(Self::Thread),
            1 => Some(Self::Zigbee),
            _ => None,
        }
    }

    /// Zero-based array index (`0` or `1`).
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Constructs the 3-byte Spinel `SoftResetIid` frame for this port's IID.
    #[inline]
    pub const fn soft_reset_frame(self) -> [u8; 3] {
        [
            SPINEL_HEADER_FLAG | ((self.iid() & 0x03) << SPINEL_HEADER_IID_SHIFT),
            SPINEL_CMD_RESET,
            SPINEL_RESET_STACK,
        ]
    }
}

/// Priority and anti-starvation scheduler parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerConfig {
    /// Maximum consecutive Thread (`IID 0`) frames sent to the radio while Zigbee (`IID 1`)
    /// has queued traffic before yielding 1 slot to Zigbee.
    ///
    /// A value of `0` yields immediately (1:1 alternation when both are active);
    /// the default is `4` (4 Thread frames per 1 Zigbee slot under contention).
    pub max_consecutive_thread: u8,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_consecutive_thread: 4,
        }
    }
}

/// Per-port telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortTelemetry {
    /// Spinel frames scheduled and transmitted from this host port toward the radio.
    pub frames_tx: u64,
    /// Spinel frames received from the radio and enqueued for this host port.
    pub frames_rx: u64,
    /// Host->radio frames dropped because this port's TX ring was full.
    pub tx_drops: u64,
    /// Radio->host frames dropped because this port's RX ring was full (host stalled).
    pub rx_drops: u64,
    /// HDLC FCS-16 CRC errors detected on bytes received from this host port.
    pub crc_errors: u64,
    /// HDLC framing errors (aborts, overflows, short frames) on this host port.
    pub framing_errors: u64,
    /// Number of Spinel `SoftResetIid` frames injected due to host disconnect.
    pub soft_resets_injected: u64,
}

/// Aggregate telemetry counters for [`DualCdcBridge`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeTelemetry {
    /// Per-port counters indexed by [`HostPort::index`].
    pub ports: [PortTelemetry; 2],
    /// HDLC FCS-16 CRC errors detected on the radio UART/SPI link.
    pub radio_crc_errors: u64,
    /// HDLC framing errors (aborts, overflows, short frames) on the radio link.
    pub radio_framing_errors: u64,
    /// Radio frames dropped due to empty payload or unrecognized Spinel IID (`>= 2`).
    pub unknown_iid_drops: u64,
    /// Number of times the scheduler yielded a radio TX slot to Zigbee to prevent starvation.
    pub priority_yields: u64,
}

impl BridgeTelemetry {
    /// Returns telemetry counters for the given [`HostPort`].
    #[inline]
    pub const fn port(&self, port: HostPort) -> &PortTelemetry {
        &self.ports[port.index()]
    }
}

/// Dual virtual USB CDC-ACM to single RCP Spinel multiplexer.
///
/// - `HOST_TX_CAP`: Per-port host->radio frame ring capacity in bytes.
/// - `HOST_RX_CAP`: Per-port radio->host frame ring capacity in bytes.
/// - `MAX_FRAME`: Maximum Spinel payload size in bytes (excluding HDLC flags/FCS).
pub struct DualCdcBridge<
    const HOST_TX_CAP: usize = 2048,
    const HOST_RX_CAP: usize = 2048,
    const MAX_FRAME: usize = 512,
> {
    host_decoders: [HdlcDecoder<MAX_FRAME>; 2],
    radio_decoder: HdlcDecoder<MAX_FRAME>,
    host_tx_rings: [SpscRing<HOST_TX_CAP>; 2],
    host_rx_rings: [SpscRing<HOST_RX_CAP>; 2],
    host_dtr: [bool; 2],
    host_rts: [bool; 2],
    config: SchedulerConfig,
    consecutive_thread: u8,
    telemetry: BridgeTelemetry,
}

impl<const HOST_TX_CAP: usize, const HOST_RX_CAP: usize, const MAX_FRAME: usize>
    DualCdcBridge<HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>
{
    /// Creates a new bridge with default [`SchedulerConfig`].
    pub const fn new() -> Self {
        Self::with_config(SchedulerConfig {
            max_consecutive_thread: 4,
        })
    }

    /// Creates a new bridge with custom [`SchedulerConfig`].
    pub const fn with_config(config: SchedulerConfig) -> Self {
        Self {
            host_decoders: [HdlcDecoder::new(), HdlcDecoder::new()],
            radio_decoder: HdlcDecoder::new(),
            host_tx_rings: [SpscRing::new(), SpscRing::new()],
            host_rx_rings: [SpscRing::new(), SpscRing::new()],
            host_dtr: [false, false],
            host_rts: [false, false],
            config,
            consecutive_thread: 0,
            telemetry: BridgeTelemetry {
                ports: [
                    PortTelemetry {
                        frames_tx: 0,
                        frames_rx: 0,
                        tx_drops: 0,
                        rx_drops: 0,
                        crc_errors: 0,
                        framing_errors: 0,
                        soft_resets_injected: 0,
                    },
                    PortTelemetry {
                        frames_tx: 0,
                        frames_rx: 0,
                        tx_drops: 0,
                        rx_drops: 0,
                        crc_errors: 0,
                        framing_errors: 0,
                        soft_resets_injected: 0,
                    },
                ],
                radio_crc_errors: 0,
                radio_framing_errors: 0,
                unknown_iid_drops: 0,
                priority_yields: 0,
            },
        }
    }

    /// Returns a snapshot reference to bridge telemetry counters.
    #[inline]
    pub const fn telemetry(&self) -> &BridgeTelemetry {
        &self.telemetry
    }

    /// Returns the active [`SchedulerConfig`].
    #[inline]
    pub const fn config(&self) -> SchedulerConfig {
        self.config
    }

    /// Reports the current backpressure state of `port`'s host-RX ring (radio -> host).
    #[inline]
    pub fn host_rx_backpressure(&self, port: HostPort) -> BackpressureState {
        self.host_rx_rings[port.index()].backpressure()
    }

    /// Reports the current backpressure state of `port`'s host-TX ring (host -> radio).
    #[inline]
    pub fn host_tx_backpressure(&self, port: HostPort) -> BackpressureState {
        self.host_tx_rings[port.index()].backpressure()
    }

    /// Returns `true` if the host currently asserts DTR on `port`.
    #[inline]
    pub const fn is_host_connected(&self, port: HostPort) -> bool {
        self.host_dtr[port.index()]
    }

    /// Processes a USB CDC-ACM `SET_CONTROL_LINE_STATE` update (`DTR`/`RTS`).
    ///
    /// A falling edge on `DTR` (host daemon closed port or crashed) triggers
    /// [`on_host_disconnect`](Self::on_host_disconnect) for `port` only, keeping
    /// the RCP alive and the sibling protocol uninterrupted.
    pub fn on_control_line_state(&mut self, port: HostPort, dtr: bool, rts: bool) {
        let idx = port.index();
        let was_connected = self.host_dtr[idx];
        self.host_dtr[idx] = dtr;
        self.host_rts[idx] = rts;

        if was_connected && !dtr {
            self.on_host_disconnect(port);
        }
    }

    /// Stack-isolated crash/restart recovery for a single host port.
    ///
    /// Flushes ONLY `port`'s TX/RX rings and HDLC decoder, then injects a Spinel
    /// `SoftResetIid` frame for `port.iid()` toward the RCP. The sibling port's
    /// rings, HDLC state, and scheduler progress are untouched.
    pub fn on_host_disconnect(&mut self, port: HostPort) {
        let idx = port.index();
        self.host_decoders[idx].reset();
        self.host_tx_rings[idx].flush_consumer();
        self.host_rx_rings[idx].flush_consumer();
        self.host_dtr[idx] = false;

        let reset_frame = port.soft_reset_frame();
        if self.host_tx_rings[idx].push_frame(&reset_frame).is_ok() {
            self.telemetry.ports[idx].soft_resets_injected += 1;
        } else {
            self.telemetry.ports[idx].tx_drops += 1;
        }
    }

    /// Feeds raw HDLC-Lite bytes arriving from a virtual USB CDC-ACM host endpoint.
    ///
    /// Each valid Spinel frame has its header IID bits stamped with `port.iid()`
    /// and is enqueued into `port`'s isolated TX ring. Returns the number of valid
    /// frames enqueued.
    pub fn feed_host_bytes(&mut self, port: HostPort, bytes: &[u8]) -> usize {
        let idx = port.index();
        let iid_bits = (port.iid() & 0x03) << SPINEL_HEADER_IID_SHIFT;
        let port_iid = port.iid();
        let decoder = &mut self.host_decoders[idx];
        let tx_ring = &self.host_tx_rings[idx];
        let port_telemetry = &mut self.telemetry.ports[idx];
        let mut enqueued = 0usize;

        decoder.feed_slice_mut(bytes, |result| match result {
            Ok(frame) => {
                if frame.is_empty() {
                    port_telemetry.framing_errors += 1;
                    return;
                }
                // Stamp Spinel header byte in-place with the port's assigned IID.
                let stamped_hdr = (frame[0] & !SPINEL_HEADER_IID_MASK) | iid_bits;
                frame[0] = stamped_hdr;

                // Cross-IID reset isolation:
                // 1. Any host CMD_RESET (bare, full, or overlong uint21 encoding) is normalized
                //    to stack-only RESET_STACK scoped to `port.iid()`.
                // 2. Any vendor SoftResetIid (0x3C00, canonical or overlong uint21 encoding)
                //    targeting another IID is rewritten to the sender's own `port.iid()`.
                let res = match decode_uint21(&frame[1..]) {
                    Some((cmd, _)) if cmd == u32::from(SPINEL_CMD_RESET) && MAX_FRAME >= 3 => {
                        let normalized = [stamped_hdr, SPINEL_CMD_RESET, SPINEL_RESET_STACK];
                        tx_ring.push_frame(&normalized)
                    }
                    Some((cmd, _)) if cmd == SPINEL_CMD_SOFT_RESET_IID && MAX_FRAME >= 4 => {
                        let normalized = [
                            stamped_hdr,
                            SPINEL_CMD_SOFT_RESET_IID_WIRE[0],
                            SPINEL_CMD_SOFT_RESET_IID_WIRE[1],
                            port_iid,
                        ];
                        tx_ring.push_frame(&normalized)
                    }
                    _ => tx_ring.push_frame(frame),
                };

                match res {
                    Ok(()) => enqueued += 1,
                    Err(RingError::Full) | Err(RingError::FrameTooLarge) => {
                        port_telemetry.tx_drops += 1;
                    }
                    Err(_) => {}
                }
            }
            Err(HdlcDecodeError::CrcMismatch) => {
                port_telemetry.crc_errors += 1;
            }
            Err(
                HdlcDecodeError::Aborted
                | HdlcDecodeError::FrameOverflow
                | HdlcDecodeError::FrameTooShort,
            ) => {
                port_telemetry.framing_errors += 1;
            }
        });

        enqueued
    }

    /// Feeds raw HDLC-Lite bytes arriving from the internal radio UART/SPI link.
    ///
    /// Inspects each valid Spinel frame's IID and routes it to the matching
    /// host port's RX ring. If one port's RX ring is full (e.g., stalled Zigbee
    /// consumer), only that port drops frames — the sibling port is unaffected.
    ///
    /// Returns the number of frames successfully routed to host RX rings.
    pub fn feed_radio_bytes(&mut self, bytes: &[u8]) -> usize {
        let decoder = &mut self.radio_decoder;
        let rx_rings = &self.host_rx_rings;
        let telemetry = &mut self.telemetry;
        let mut routed = 0usize;

        decoder.feed_slice(bytes, |result| match result {
            Ok(frame) => {
                if frame.is_empty() {
                    telemetry.unknown_iid_drops += 1;
                    return;
                }
                let iid = (frame[0] & SPINEL_HEADER_IID_MASK) >> SPINEL_HEADER_IID_SHIFT;
                let Some(port) = HostPort::from_iid(iid) else {
                    telemetry.unknown_iid_drops += 1;
                    return;
                };

                let idx = port.index();
                match rx_rings[idx].push_frame(frame) {
                    Ok(()) => {
                        telemetry.ports[idx].frames_rx += 1;
                        routed += 1;
                    }
                    Err(RingError::Full) | Err(RingError::FrameTooLarge) => {
                        telemetry.ports[idx].rx_drops += 1;
                    }
                    Err(_) => {}
                }
            }
            Err(HdlcDecodeError::CrcMismatch) => {
                telemetry.radio_crc_errors += 1;
            }
            Err(
                HdlcDecodeError::Aborted
                | HdlcDecodeError::FrameOverflow
                | HdlcDecodeError::FrameTooShort,
            ) => {
                telemetry.radio_framing_errors += 1;
            }
        });

        routed
    }

    /// Runs the priority + anti-starvation scheduler and pops the next Spinel frame
    /// to transmit over the internal radio link into `out`.
    ///
    /// Returns `Ok(Some((port, len)))` if a frame was popped, `Ok(None)` if both
    /// TX queues are empty, or `Err(RingError::BufferTooSmall { needed })` if `out`
    /// is too small (without consuming the frame).
    pub fn poll_radio_tx_frame(
        &mut self,
        out: &mut [u8],
    ) -> Result<Option<(HostPort, usize)>, RingError> {
        let Some((port, yielded, zigbee_ready)) = self.select_next_tx_port() else {
            return Ok(None);
        };

        let len = self.host_tx_rings[port.index()].pop_frame(out)?;
        self.commit_tx_schedule(port, yielded, zigbee_ready);
        Ok(Some((port, len)))
    }

    /// Runs the priority + anti-starvation scheduler and HDLC-encodes the next
    /// frame for the internal radio UART/SPI link directly into `out`.
    ///
    /// Returns `Ok(Some((port, encoded_len)))` if a frame was encoded, `Ok(None)` if
    /// idle, or `Err(HdlcEncodeError::BufferTooSmall)` if `out` cannot hold the
    /// encoded HDLC frame (without consuming the frame from the TX ring).
    pub fn poll_radio_tx_hdlc(
        &mut self,
        out: &mut [u8],
    ) -> Result<Option<(HostPort, usize)>, HdlcEncodeError> {
        let Some((port, yielded, zigbee_ready)) = self.select_next_tx_port() else {
            return Ok(None);
        };

        let Some(encoded) = self.host_tx_rings[port.index()]
            .try_pop_frame_with(|first, second| HdlcEncoder::encode_slices(first, second, out))?
        else {
            return Ok(None);
        };

        self.commit_tx_schedule(port, yielded, zigbee_ready);
        Ok(Some((port, encoded)))
    }

    /// Pops the next Spinel frame queued for a host CDC endpoint into `out`.
    pub fn pop_host_rx_frame(
        &mut self,
        port: HostPort,
        out: &mut [u8],
    ) -> Result<Option<usize>, RingError> {
        match self.host_rx_rings[port.index()].pop_frame(out) {
            Ok(n) => Ok(Some(n)),
            Err(RingError::Empty) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Pops the next frame queued for `port` and HDLC-encodes it into `out` for
    /// transmission over the virtual USB CDC-ACM IN endpoint.
    ///
    /// If `out` is too small, returns `Err(HdlcEncodeError::BufferTooSmall)` without
    /// consuming the queued frame.
    pub fn poll_host_rx_hdlc(
        &mut self,
        port: HostPort,
        out: &mut [u8],
    ) -> Result<Option<usize>, HdlcEncodeError> {
        self.host_rx_rings[port.index()]
            .try_pop_frame_with(|first, second| HdlcEncoder::encode_slices(first, second, out))
    }

    /// Chooses the next port to transmit onto the radio link.
    ///
    /// Returns `Some((port, yielded_to_zigbee, zigbee_ready))`.
    #[inline]
    fn select_next_tx_port(&self) -> Option<(HostPort, bool, bool)> {
        let thread_ready = !self.host_tx_rings[HostPort::Thread.index()].is_empty();
        let zigbee_ready = !self.host_tx_rings[HostPort::Zigbee.index()].is_empty();

        match (thread_ready, zigbee_ready) {
            (true, true) => {
                if self.consecutive_thread >= self.config.max_consecutive_thread {
                    Some((HostPort::Zigbee, true, true))
                } else {
                    Some((HostPort::Thread, false, true))
                }
            }
            (true, false) => Some((HostPort::Thread, false, false)),
            (false, true) => Some((HostPort::Zigbee, false, true)),
            (false, false) => None,
        }
    }

    #[inline]
    fn commit_tx_schedule(&mut self, port: HostPort, yielded: bool, zigbee_ready: bool) {
        self.telemetry.ports[port.index()].frames_tx += 1;
        match port {
            HostPort::Thread => {
                if zigbee_ready {
                    self.consecutive_thread = self.consecutive_thread.saturating_add(1);
                } else {
                    self.consecutive_thread = 0;
                }
            }
            HostPort::Zigbee => {
                self.consecutive_thread = 0;
                if yielded {
                    self.telemetry.priority_yields += 1;
                }
            }
        }
    }
}

impl<const HOST_TX_CAP: usize, const HOST_RX_CAP: usize, const MAX_FRAME: usize> Default
    for DualCdcBridge<HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; payload.len() * 2 + 8];
        let n = HdlcEncoder::encode(payload, &mut out).unwrap();
        out.truncate(n);
        out
    }

    #[test]
    fn iid_stamping_and_bidirectional_routing() {
        let mut bridge: DualCdcBridge<512, 512, 128> = DualCdcBridge::new();

        // Both hosts send IID 0 frames (host stacks unaware of IID multiplexing).
        let thread_in = encode_frame(&[0x81, 0x02, 0x10]);
        let zigbee_in = encode_frame(&[0x82, 0x03, 0x20]);

        assert_eq!(bridge.feed_host_bytes(HostPort::Thread, &thread_in), 1);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &zigbee_in), 1);

        // Radio receives Thread first (priority), stamped with IID 0; then Zigbee stamped with IID 1.
        let mut frame = [0u8; 128];
        let (p1, n1) = bridge.poll_radio_tx_frame(&mut frame).unwrap().unwrap();
        assert_eq!(p1, HostPort::Thread);
        assert_eq!(&frame[..n1], &[0x81, 0x02, 0x10]);

        let (p2, n2) = bridge.poll_radio_tx_frame(&mut frame).unwrap().unwrap();
        assert_eq!(p2, HostPort::Zigbee);
        assert_eq!(&frame[..n2], &[0x92, 0x03, 0x20]); // IID 1 stamped into bits 5..4

        // Radio responds to IID 1 (Zigbee) and IID 0 (Thread) over the single link.
        let radio_rx_zigbee = encode_frame(&[0x92, 0x06, 0xAA]);
        let radio_rx_thread = encode_frame(&[0x81, 0x06, 0xBB]);
        let mut combined = Vec::new();
        combined.extend_from_slice(&radio_rx_zigbee);
        combined.extend_from_slice(&radio_rx_thread);
        assert_eq!(bridge.feed_radio_bytes(&combined), 2);

        let n = bridge
            .pop_host_rx_frame(HostPort::Zigbee, &mut frame)
            .unwrap()
            .unwrap();
        assert_eq!(&frame[..n], &[0x92, 0x06, 0xAA]);

        let n = bridge
            .pop_host_rx_frame(HostPort::Thread, &mut frame)
            .unwrap()
            .unwrap();
        assert_eq!(&frame[..n], &[0x81, 0x06, 0xBB]);
    }

    #[test]
    fn priority_and_anti_starvation_scheduling() {
        let mut bridge: DualCdcBridge<1024, 1024, 64> =
            DualCdcBridge::with_config(SchedulerConfig {
                max_consecutive_thread: 3,
            });

        // Queue 8 Thread frames and 4 Zigbee frames simultaneously.
        for i in 0..8u8 {
            let wire = encode_frame(&[0x80 | (i & 0x0F), 0x02, i]);
            assert_eq!(bridge.feed_host_bytes(HostPort::Thread, &wire), 1);
        }
        for i in 0..4u8 {
            let wire = encode_frame(&[0x80 | (i & 0x0F), 0x03, i]);
            assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &wire), 1);
        }

        let mut order = Vec::new();
        let mut buf = [0u8; 64];
        while let Some((port, _)) = bridge.poll_radio_tx_frame(&mut buf).unwrap() {
            order.push(port);
        }

        // Expected: T, T, T, Z (yield #1), T, T, T, Z (yield #2), T, T, Z, Z
        assert_eq!(
            order,
            vec![
                HostPort::Thread,
                HostPort::Thread,
                HostPort::Thread,
                HostPort::Zigbee,
                HostPort::Thread,
                HostPort::Thread,
                HostPort::Thread,
                HostPort::Zigbee,
                HostPort::Thread,
                HostPort::Thread,
                HostPort::Zigbee,
                HostPort::Zigbee,
            ]
        );
        assert_eq!(bridge.telemetry().priority_yields, 2);
        assert_eq!(bridge.telemetry().port(HostPort::Thread).frames_tx, 8);
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).frames_tx, 4);
    }

    #[test]
    fn zigbee_host_stall_never_drops_or_blocks_thread() {
        // Small 64-byte RX rings so Zigbee fills up quickly while stalled.
        let mut bridge: DualCdcBridge<256, 64, 32> = DualCdcBridge::new();

        let mut thread_received = 0u64;
        let mut buf = [0u8; 64];

        // Flood 50 Zigbee frames (consumer NEVER reads Zigbee!) interleaved with 50 Thread frames
        // (Thread consumer reads steadily).
        for seq in 0..50u8 {
            let z_wire = encode_frame(&[0x90, 0x06, seq, 0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
            let t_wire = encode_frame(&[0x80, 0x06, seq, 0xCA, 0xFE]);

            bridge.feed_radio_bytes(&z_wire);
            bridge.feed_radio_bytes(&t_wire);

            // Thread host consumes promptly; Zigbee host is completely wedged.
            while let Some(n) = bridge
                .pop_host_rx_frame(HostPort::Thread, &mut buf)
                .unwrap()
            {
                assert_eq!(buf[0], 0x80);
                assert_eq!(buf[2], seq);
                assert_eq!(n, 5);
                thread_received += 1;
            }
        }

        // Thread lost ZERO frames; Zigbee absorbed all backpressure locally.
        assert_eq!(thread_received, 50);
        assert_eq!(bridge.telemetry().port(HostPort::Thread).frames_rx, 50);
        assert_eq!(bridge.telemetry().port(HostPort::Thread).rx_drops, 0);
        assert_eq!(
            bridge.host_rx_backpressure(HostPort::Thread),
            BackpressureState::Normal
        );

        assert!(bridge.telemetry().port(HostPort::Zigbee).rx_drops > 40);
        assert_ne!(
            bridge.host_rx_backpressure(HostPort::Zigbee),
            BackpressureState::Normal
        );
    }

    #[test]
    fn dtr_disconnect_injects_soft_reset_and_preserves_sibling() {
        let mut bridge: DualCdcBridge<512, 512, 128> = DualCdcBridge::new();

        // Both daemons connect (DTR asserted).
        bridge.on_control_line_state(HostPort::Thread, true, true);
        bridge.on_control_line_state(HostPort::Zigbee, true, true);
        assert!(bridge.is_host_connected(HostPort::Thread));
        assert!(bridge.is_host_connected(HostPort::Zigbee));

        // Queue traffic on both ports (both TX and RX).
        let t_tx = encode_frame(&[0x81, 0x02, 0x77]);
        let z_tx = encode_frame(&[0x82, 0x02, 0x88]);
        bridge.feed_host_bytes(HostPort::Thread, &t_tx);
        bridge.feed_host_bytes(HostPort::Zigbee, &z_tx);

        let t_rx = encode_frame(&[0x81, 0x06, 0x11]);
        let z_rx = encode_frame(&[0x92, 0x06, 0x22]);
        bridge.feed_radio_bytes(&t_rx);
        bridge.feed_radio_bytes(&z_rx);

        // Also leave a half-received HDLC frame in Zigbee's decoder to prove it gets reset.
        bridge.feed_host_bytes(HostPort::Zigbee, &[0x7E, 0x85, 0x7D]);

        // Simulate zigbeed crashing on Pi 5 (USB CDC DTR drops).
        bridge.on_control_line_state(HostPort::Zigbee, false, false);
        assert!(!bridge.is_host_connected(HostPort::Zigbee));
        assert!(bridge.is_host_connected(HostPort::Thread));
        assert_eq!(
            bridge
                .telemetry()
                .port(HostPort::Zigbee)
                .soft_resets_injected,
            1
        );
        assert_eq!(
            bridge
                .telemetry()
                .port(HostPort::Thread)
                .soft_resets_injected,
            0
        );

        // Zigbee's stale RX frame was flushed; Thread's RX frame is untouched.
        let mut buf = [0u8; 128];
        assert_eq!(
            bridge
                .pop_host_rx_frame(HostPort::Zigbee, &mut buf)
                .unwrap(),
            None
        );
        let n = bridge
            .pop_host_rx_frame(HostPort::Thread, &mut buf)
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &[0x81, 0x06, 0x11]);

        // Radio TX drains Thread's intact frame first, then Zigbee's injected SoftResetIid
        // (and NOT Zigbee's stale pre-crash TX frame).
        let (p1, n1) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p1, HostPort::Thread);
        assert_eq!(&buf[..n1], &[0x81, 0x02, 0x77]);

        let (p2, n2) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p2, HostPort::Zigbee);
        assert_eq!(
            &buf[..n2],
            &[
                SPINEL_HEADER_FLAG | (1 << 4),
                SPINEL_CMD_RESET,
                SPINEL_RESET_STACK
            ]
        );
        assert_eq!(bridge.poll_radio_tx_frame(&mut buf).unwrap(), None);

        // Zigbee reconnects and sends a fresh frame immediately without decoder corruption.
        bridge.on_control_line_state(HostPort::Zigbee, true, true);
        let z_new = encode_frame(&[0x83, 0x02, 0x99]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &z_new), 1);
        let (p3, n3) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p3, HostPort::Zigbee);
        assert_eq!(&buf[..n3], &[0x93, 0x02, 0x99]);
    }

    #[test]
    fn radio_hdlc_corruption_and_unknown_iid_telemetry() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();

        let mut bad_crc = encode_frame(&[0x80, 0x06, 0x42]);
        bad_crc[2] ^= 0xFF;
        let unknown_iid = encode_frame(&[0xA0, 0x06, 0x01]); // IID 2
        let valid_thread = encode_frame(&[0x80, 0x06, 0x77]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&bad_crc);
        stream.extend_from_slice(&unknown_iid);
        stream.extend_from_slice(&valid_thread);

        assert_eq!(bridge.feed_radio_bytes(&stream), 1);
        assert_eq!(bridge.telemetry().radio_crc_errors, 1);
        assert_eq!(bridge.telemetry().unknown_iid_drops, 1);
        assert_eq!(bridge.telemetry().port(HostPort::Thread).frames_rx, 1);

        // Verify HDLC-encoded host RX polling roundtrips cleanly.
        let mut wire = [0u8; 64];
        let n = bridge
            .poll_host_rx_hdlc(HostPort::Thread, &mut wire)
            .unwrap()
            .unwrap();
        assert_eq!(&wire[..n], valid_thread.as_slice());
    }

    #[test]
    fn poll_radio_tx_hdlc_encodes_valid_frames_and_preserves_on_small_buf() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let z_in = encode_frame(&[0x85, 0x7E, 0x7D]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &z_in), 1);

        // 3 payload bytes + 2 flags + 2 FCS = 7 unescaped, but 0x7E and 0x7D add 2 escape bytes
        // -> 9+ bytes needed. Passing an 8-byte buffer must fail without dropping the frame.
        let mut tiny = [0u8; 8];
        assert_eq!(
            bridge.poll_radio_tx_hdlc(&mut tiny),
            Err(HdlcEncodeError::BufferTooSmall)
        );
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).frames_tx, 0);

        let mut wire = [0u8; 64];
        let (port, n) = bridge.poll_radio_tx_hdlc(&mut wire).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).frames_tx, 1);

        // Decode with an independent HDLC decoder to verify FCS and IID stamping.
        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut decoded = None;
        for &b in &wire[..n] {
            if let Some(f) = dec.feed_byte(b).unwrap() {
                decoded = Some(f.to_vec());
            }
        }
        assert_eq!(decoded.as_deref(), Some([0x95, 0x7E, 0x7D].as_slice()));
    }

    #[test]
    fn zigbee_cannot_reset_thread_via_cmd_reset_or_soft_reset_iid() {
        let mut bridge: DualCdcBridge<512, 512, 128> = DualCdcBridge::new();
        let mut buf = [0u8; 128];

        // 1. Zigbee host sends bare CMD_RESET (which would normally reset the entire RCP).
        let bare_reset = encode_frame(&[0x81, SPINEL_CMD_RESET]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &bare_reset), 1);
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(
            &buf[..n],
            &[0x91, SPINEL_CMD_RESET, SPINEL_RESET_STACK],
            "bare CMD_RESET must be normalized to RESET_STACK for Zigbee IID"
        );

        // 2. Zigbee host sends CMD_RESET with RESET_POWER_ON (0x01) + spoofed Thread IID.
        let full_reset = encode_frame(&[0x82, SPINEL_CMD_RESET, 0x01]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &full_reset), 1);
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(
            &buf[..n],
            &[0x92, SPINEL_CMD_RESET, SPINEL_RESET_STACK],
            "full CMD_RESET must be normalized to RESET_STACK for Zigbee IID"
        );

        // 3. Zigbee host sends vendor SoftResetIid (0x3C00) attempting to target Thread (IID 0).
        let spoofed_soft_reset = encode_frame(&[0x83, 0x80, 0x78, HostPort::Thread.iid()]);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Zigbee, &spoofed_soft_reset),
            1
        );
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(
            &buf[..n],
            &[0x93, 0x80, 0x78, HostPort::Zigbee.iid()],
            "SoftResetIid target IID must be rewritten to sender's own port IID"
        );
    }

    #[test]
    fn overlong_varint_reset_and_soft_reset_iid_normalized() {
        let mut bridge: DualCdcBridge<512, 512, 128> = DualCdcBridge::new();
        let mut buf = [0u8; 128];

        // 1. Overlong uint21 [0x81, 0x00] decodes to CMD_RESET (1) with RESET_POWER_ON (0x01).
        let overlong_reset = encode_frame(&[0x84, 0x81, 0x00, 0x01]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &overlong_reset), 1);
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(
            &buf[..n],
            &[0x94, SPINEL_CMD_RESET, SPINEL_RESET_STACK],
            "overlong CMD_RESET must be normalized to canonical RESET_STACK for Zigbee IID"
        );

        // 2. Overlong uint21 [0x80, 0xF8, 0x00] decodes to SoftResetIid (0x3C00) targeting Thread (0).
        let overlong_soft_reset = encode_frame(&[0x85, 0x80, 0xF8, 0x00, HostPort::Thread.iid()]);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Zigbee, &overlong_soft_reset),
            1
        );
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(
            &buf[..n],
            &[0x95, 0x80, 0x78, HostPort::Zigbee.iid()],
            "overlong SoftResetIid must be normalized to canonical wire bytes with sender's own IID"
        );
    }
}
