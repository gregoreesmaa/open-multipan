// SPDX-License-Identifier: MIT OR Apache-2.0
//! Dual virtual USB CDC-ACM to single RCP Spinel multiplexer (`DualCdcBridge`).
//!
//! Multiplexes two independent host endpoints (`HostPort::Thread = IID 0` and
//! `HostPort::Zigbee = IID 1`) onto a single internal HDLC-Lite UART/SPI link
//! to the EFR32MG24 RCP with:
//! - Strict Thread priority + anti-starvation credit accounting for Zigbee
//! - Per-port backpressure isolation (a stalled Zigbee host never blocks Thread)
//! - Stack-isolated DTR/RTS disconnect recovery injecting Spinel `SoftResetIid`

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use crate::hdlc::{HdlcDecodeError, HdlcDecoder, HdlcEncodeError, HdlcEncoder};
use crate::ring::{BackpressureState, RingError, SpscConsumer, SpscProducer, SpscRing};

/// Spinel header flag bits (`0b1000_0000`).
pub const SPINEL_HEADER_FLAG: u8 = 0x80;
/// Spinel header flag bitmask (`bits 7..6`, must equal `0b10` = [`SPINEL_HEADER_FLAG`]).
const SPINEL_HEADER_FLAG_MASK: u8 = 0xC0;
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
        if i > 0 && b == 0 {
            return None;
        }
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
    /// OpenThread host stack (`otbr-agent`) - Spinel IID 0 (strict priority).
    Thread = 0,
    /// Zigbee host stack (`zigbeed` / ZHA) - Spinel IID 1.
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
    /// A value of `0` is treated as `1` (1:1 alternation when both are active);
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
    /// HDLC or Spinel framing errors (aborts, overflows, short/malformed frames) on the radio link.
    pub radio_framing_errors: u64,
    /// Radio frames dropped due to an unrecognized Spinel IID (`>= 2`).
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

/// Per-port telemetry counters owned by Core 0 ([`UsbCoreHalf`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbPortTelemetry {
    /// Host->radio frames dropped because this port's TX ring was full.
    pub tx_drops: u64,
    /// HDLC FCS-16 CRC errors detected on bytes received from this host port.
    pub crc_errors: u64,
    /// HDLC framing errors (aborts, overflows, short frames) on this host port.
    pub framing_errors: u64,
    /// Number of Spinel `SoftResetIid` frames injected due to host disconnect.
    pub soft_resets_injected: u64,
}

/// Aggregate telemetry counters owned by Core 0 ([`UsbCoreHalf`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbCoreTelemetry {
    /// Per-port USB-side counters indexed by [`HostPort::index`].
    pub ports: [UsbPortTelemetry; 2],
}

impl UsbCoreTelemetry {
    /// Returns USB-side telemetry counters for the given [`HostPort`].
    #[inline]
    pub const fn port(&self, port: HostPort) -> &UsbPortTelemetry {
        &self.ports[port.index()]
    }
}

/// Per-port telemetry counters owned by Core 1 ([`RadioCoreHalf`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RadioPortTelemetry {
    /// Spinel frames scheduled and transmitted from this host port toward the radio.
    pub frames_tx: u64,
    /// Spinel frames received from the radio and enqueued for this host port.
    pub frames_rx: u64,
    /// Radio->host frames dropped because this port's RX ring was full (host stalled).
    pub rx_drops: u64,
}

/// Aggregate telemetry counters owned by Core 1 ([`RadioCoreHalf`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RadioCoreTelemetry {
    /// Per-port radio-side counters indexed by [`HostPort::index`].
    pub ports: [RadioPortTelemetry; 2],
    /// HDLC FCS-16 CRC errors detected on the radio UART/SPI link.
    pub radio_crc_errors: u64,
    /// HDLC or Spinel framing errors (aborts, overflows, short/malformed frames) on the radio link.
    pub radio_framing_errors: u64,
    /// Radio frames dropped due to an unrecognized Spinel IID (`>= 2`).
    pub unknown_iid_drops: u64,
    /// Number of times the scheduler yielded a radio TX slot to Zigbee to prevent starvation.
    pub priority_yields: u64,
}

impl RadioCoreTelemetry {
    /// Returns radio-side telemetry counters for the given [`HostPort`].
    #[inline]
    pub const fn port(&self, port: HostPort) -> &RadioPortTelemetry {
        &self.ports[port.index()]
    }
}

/// Core 0 (USB CDC-ACM) half of a split [`DualCdcBridge`].
///
/// Owns exclusive producer access to both host->radio SPSC rings, exclusive
/// consumer access to both radio->host SPSC rings, both host HDLC decoders, and
/// USB CDC control-line state. Implements `Send` and `!Sync`, enabling
/// lock-free concurrent execution alongside [`RadioCoreHalf`] on a second core
/// or thread with zero mutexes.
pub struct UsbCoreHalf<
    'a,
    const HOST_TX_CAP: usize = 2048,
    const HOST_RX_CAP: usize = 2048,
    const MAX_FRAME: usize = 512,
> {
    host_decoders: &'a mut [HdlcDecoder<MAX_FRAME>; 2],
    host_tx_producers: [SpscProducer<'a, HOST_TX_CAP>; 2],
    host_rx_consumers: [SpscConsumer<'a, HOST_RX_CAP>; 2],
    host_dtr: &'a mut [bool; 2],
    host_rts: &'a mut [bool; 2],
    in_boot: &'a mut bool,
    pending_soft_reset: &'a [AtomicU32; 2],
    flush_until_tail: &'a [AtomicUsize; 2],
    telemetry: UsbCoreTelemetry,
}

/// Core 1 (UART/SPI radio link) half of a split [`DualCdcBridge`].
///
/// Owns exclusive consumer access to both host->radio SPSC rings, exclusive
/// producer access to both radio->host SPSC rings, the radio HDLC decoder, and
/// the priority/anti-starvation scheduler state. Implements `Send` and `!Sync`,
/// enabling lock-free concurrent execution alongside [`UsbCoreHalf`] on a second
/// core or thread with zero mutexes.
pub struct RadioCoreHalf<
    'a,
    const HOST_TX_CAP: usize = 2048,
    const HOST_RX_CAP: usize = 2048,
    const MAX_FRAME: usize = 512,
> {
    radio_decoder: &'a mut HdlcDecoder<MAX_FRAME>,
    host_tx_consumers: [SpscConsumer<'a, HOST_TX_CAP>; 2],
    host_rx_producers: [SpscProducer<'a, HOST_RX_CAP>; 2],
    config: SchedulerConfig,
    consecutive_thread: &'a mut u8,
    pending_soft_reset: &'a [AtomicU32; 2],
    flush_until_tail: &'a [AtomicUsize; 2],
    telemetry: RadioCoreTelemetry,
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
    in_boot: bool,
    pending_soft_reset: [AtomicU32; 2],
    flush_until_tail: [AtomicUsize; 2],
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
            in_boot: false,
            pending_soft_reset: [AtomicU32::new(0), AtomicU32::new(0)],
            flush_until_tail: [AtomicUsize::new(0), AtomicUsize::new(0)],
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

    /// Initializes a [`DualCdcBridge`] in place at `dst` with default [`SchedulerConfig`]
    /// without constructing the ~11 KB bridge struct by value on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `Self`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place(dst: *mut Self) {
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned,
        // and points to uninitialized or already-dropped memory.
        unsafe {
            Self::init_in_place_with_config(
                dst,
                SchedulerConfig {
                    max_consecutive_thread: 4,
                },
            );
        }
    }

    /// Initializes a [`DualCdcBridge`] in place at `dst` with custom [`SchedulerConfig`]
    /// without constructing the ~11 KB bridge struct by value on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `Self`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place_with_config(dst: *mut Self, config: SchedulerConfig) {
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned, and points to
        // uninitialized or already-dropped memory. Each field is initialized exactly once via
        // `addr_of_mut!` and sub-field in-place initializers so no large array temporaries are
        // materialized on the stack.
        unsafe {
            let host_decoders =
                core::ptr::addr_of_mut!((*dst).host_decoders).cast::<HdlcDecoder<MAX_FRAME>>();
            HdlcDecoder::init_in_place(host_decoders);
            HdlcDecoder::init_in_place(host_decoders.add(1));

            HdlcDecoder::init_in_place(core::ptr::addr_of_mut!((*dst).radio_decoder));

            let tx_rings =
                core::ptr::addr_of_mut!((*dst).host_tx_rings).cast::<SpscRing<HOST_TX_CAP>>();
            SpscRing::init_in_place(tx_rings);
            SpscRing::init_in_place(tx_rings.add(1));

            let rx_rings =
                core::ptr::addr_of_mut!((*dst).host_rx_rings).cast::<SpscRing<HOST_RX_CAP>>();
            SpscRing::init_in_place(rx_rings);
            SpscRing::init_in_place(rx_rings.add(1));

            core::ptr::addr_of_mut!((*dst).host_dtr).write([false, false]);
            core::ptr::addr_of_mut!((*dst).host_rts).write([false, false]);
            core::ptr::addr_of_mut!((*dst).in_boot).write(false);
            core::ptr::addr_of_mut!((*dst).pending_soft_reset)
                .write([AtomicU32::new(0), AtomicU32::new(0)]);
            core::ptr::addr_of_mut!((*dst).flush_until_tail)
                .write([AtomicUsize::new(0), AtomicUsize::new(0)]);
            core::ptr::addr_of_mut!((*dst).config).write(config);
            core::ptr::addr_of_mut!((*dst).consecutive_thread).write(0);
            core::ptr::addr_of_mut!((*dst).telemetry).write(BridgeTelemetry::default());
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

    /// Returns `true` when `port`'s host->radio TX ring is at
    /// [`BackpressureState::HighWater`] or [`BackpressureState::Full`].
    ///
    /// A USB CDC-ACM driver (e.g., ESP32-S3 TinyUSB) should NAK USB OUT packets
    /// for `port` while this returns `true` so flow control propagates back to
    /// the host instead of silently dropping frames.
    #[inline]
    pub fn should_nak_usb_out(&self, port: HostPort) -> bool {
        matches!(
            self.host_tx_backpressure(port),
            BackpressureState::HighWater | BackpressureState::Full
        )
    }

    /// Splits the bridge into lock-free Core 0 ([`UsbCoreHalf`]) and Core 1
    /// ([`RadioCoreHalf`]) handles.
    ///
    /// Both halves are `Send` and `!Sync` (enforced by [`SpscProducer`] and
    /// [`SpscConsumer`]), enabling concurrent dual-core execution with zero
    /// mutexes and zero data races.
    pub fn split(
        &mut self,
    ) -> (
        UsbCoreHalf<'_, HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>,
        RadioCoreHalf<'_, HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>,
    ) {
        let [tx_thread_ring, tx_zigbee_ring] = &mut self.host_tx_rings;
        let (tx_thread_prod, tx_thread_cons) = tx_thread_ring.split();
        let (tx_zigbee_prod, tx_zigbee_cons) = tx_zigbee_ring.split();

        let [rx_thread_ring, rx_zigbee_ring] = &mut self.host_rx_rings;
        let (rx_thread_prod, rx_thread_cons) = rx_thread_ring.split();
        let (rx_zigbee_prod, rx_zigbee_cons) = rx_zigbee_ring.split();

        let usb = UsbCoreHalf {
            host_decoders: &mut self.host_decoders,
            host_tx_producers: [tx_thread_prod, tx_zigbee_prod],
            host_rx_consumers: [rx_thread_cons, rx_zigbee_cons],
            host_dtr: &mut self.host_dtr,
            host_rts: &mut self.host_rts,
            in_boot: &mut self.in_boot,
            pending_soft_reset: &self.pending_soft_reset,
            flush_until_tail: &self.flush_until_tail,
            telemetry: UsbCoreTelemetry::default(),
        };

        let radio = RadioCoreHalf {
            radio_decoder: &mut self.radio_decoder,
            host_tx_consumers: [tx_thread_cons, tx_zigbee_cons],
            host_rx_producers: [rx_thread_prod, rx_zigbee_prod],
            config: self.config,
            consecutive_thread: &mut self.consecutive_thread,
            pending_soft_reset: &self.pending_soft_reset,
            flush_until_tail: &self.flush_until_tail,
            telemetry: RadioCoreTelemetry::default(),
        };

        (usb, radio)
    }

    /// Returns `true` if the host currently asserts DTR on `port`.
    #[inline]
    pub const fn is_host_connected(&self, port: HostPort) -> bool {
        self.host_dtr[port.index()]
    }

    /// Sets whether the bridge is in MG24 Gecko Bootloader passthrough mode.
    ///
    /// While `in_boot` is `true`, [`is_host_tx_ready`](Self::is_host_tx_ready) suppresses
    /// outbound USB TX on `HostPort::Zigbee` (CDC 1) while keeping `HostPort::Thread` (CDC 0)
    /// available for bootloader traffic.
    #[inline]
    pub fn set_bootloader_mode(&mut self, in_boot: bool) {
        self.in_boot = in_boot;
    }

    /// Returns `true` if the bridge is currently in MG24 bootloader passthrough mode.
    #[inline]
    pub const fn is_bootloader_mode(&self) -> bool {
        self.in_boot
    }

    /// Returns whether the USB host is ready to accept outbound USB TX bytes on `port`,
    /// matching C99 `bridge_ctrl_host_ready()`.
    ///
    /// Found on real ZBT-2 hardware (2026-12-05): HA OTBR 3.5.0's startup
    /// settings-migration script (`serialx` + `aiospinel`) explicitly clears
    /// DTR/RTS (`ModemPins[!dtr !rts]`, TIOCMBIC 0x06) before sending Spinel
    /// `CMD_RESET`. Gating USB TX on `DTR == 1` (`is_host_connected`) caused
    /// the bridge to drop the Spinel reply and stall OTBR boot. Gate USB TX on
    /// `usb_ready` (USB mounted & CDC interface active), while suppressing
    /// `HostPort::Zigbee` (CDC 1) during MG24 bootloader passthrough.
    #[inline]
    pub const fn is_host_tx_ready(&self, port: HostPort, usb_ready: bool) -> bool {
        if matches!(port, HostPort::Zigbee) && self.in_boot {
            return false;
        }
        usb_ready
    }

    /// Handles a USB device unmount (`tud_umount_cb`), matching C99 `bridge_ctrl_on_umount()`.
    ///
    /// Clears cached `DTR`/`RTS` line states on both ports and resets both host HDLC decoders
    /// without injecting spurious Spinel soft resets.
    pub fn on_usb_unmount(&mut self) {
        self.host_dtr = [false, false];
        self.host_rts = [false, false];
        self.host_decoders[0].reset();
        self.host_decoders[1].reset();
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
        if self.host_tx_rings[idx].push_frame(&reset_frame).is_err() {
            let tail = self.host_tx_rings[idx].tail_snapshot();
            self.flush_until_tail[idx].store(tail, Ordering::Release);
            self.pending_soft_reset[idx].fetch_add(1, Ordering::Release);
        }
        self.telemetry.ports[idx].soft_resets_injected += 1;
    }

    /// Feeds raw HDLC-Lite bytes arriving from a virtual USB CDC-ACM host endpoint.
    ///
    /// Each valid Spinel frame has its header IID bits stamped with `port.iid()`
    /// and is enqueued into `port`'s isolated TX ring. Returns the number of valid
    /// frames enqueued.
    pub fn feed_host_bytes(&mut self, port: HostPort, bytes: &[u8]) -> usize {
        let idx = port.index();
        let tx_ring = &self.host_tx_rings[idx];
        let port_telemetry = &mut self.telemetry.ports[idx];
        feed_host_bytes_impl(
            port,
            bytes,
            &mut self.host_decoders[idx],
            |frame| tx_ring.push_frame(frame),
            &mut port_telemetry.tx_drops,
            &mut port_telemetry.crc_errors,
            &mut port_telemetry.framing_errors,
        )
    }

    /// Feeds raw HDLC-Lite bytes arriving from the internal radio UART/SPI link.
    ///
    /// Validates each decoded Spinel frame (`len >= 2` and header flag bits
    /// `7..6 == 0b10`), inspects its IID, and routes it to the matching host
    /// port's RX ring. If one port's RX ring is full (e.g., stalled Zigbee
    /// consumer), only that port drops frames - the sibling port is unaffected.
    ///
    /// Note: `DualCdcBridge` intentionally preserves the Spinel IID bits in the
    /// forwarded header (unlike the C firmware `spinel_iid_mux.c`, which strips
    /// IID back to 0 for single-IID external daemons), because Rust consumers
    /// (`ZigbeeHost::handle_spinel_rx`, `otbr_stdio_bridge`, and `virtual-rf-sim`)
    /// explicitly validate `header.iid == Iid::Zigbee`.
    ///
    /// Returns the number of frames successfully routed to host RX rings.
    pub fn feed_radio_bytes(&mut self, bytes: &[u8]) -> usize {
        let rx_rings = &self.host_rx_rings;
        let telemetry = &mut self.telemetry;
        feed_radio_bytes_impl(
            bytes,
            &mut self.radio_decoder,
            |port, frame| rx_rings[port.index()].push_frame(frame),
            |port, ok| {
                if ok {
                    telemetry.ports[port.index()].frames_rx += 1;
                } else {
                    telemetry.ports[port.index()].rx_drops += 1;
                }
            },
            &mut telemetry.radio_crc_errors,
            &mut telemetry.radio_framing_errors,
            &mut telemetry.unknown_iid_drops,
        )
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
        let tx_rings = &self.host_tx_rings;
        if let Some((port, len)) = poll_pending_soft_reset_frame(
            &self.pending_soft_reset,
            &self.flush_until_tail,
            out,
            |port, target_tail| tx_rings[port.index()].flush_consumer_to(target_tail),
        )? {
            self.telemetry.ports[port.index()].frames_tx += 1;
            return Ok(Some((port, len)));
        }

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
        let tx_rings = &self.host_tx_rings;
        if let Some((port, encoded)) = poll_pending_soft_reset_hdlc(
            &self.pending_soft_reset,
            &self.flush_until_tail,
            out,
            |port, target_tail| tx_rings[port.index()].flush_consumer_to(target_tail),
        )? {
            self.telemetry.ports[port.index()].frames_tx += 1;
            return Ok(Some((port, encoded)));
        }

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
        select_next_tx_port_impl(
            !self.host_tx_rings[HostPort::Thread.index()].is_empty(),
            !self.host_tx_rings[HostPort::Zigbee.index()].is_empty(),
            self.consecutive_thread,
            self.config.max_consecutive_thread,
        )
    }

    #[inline]
    fn commit_tx_schedule(&mut self, port: HostPort, yielded: bool, zigbee_ready: bool) {
        commit_tx_schedule_impl(
            port,
            yielded,
            zigbee_ready,
            &mut self.consecutive_thread,
            &mut self.telemetry.ports[port.index()].frames_tx,
            &mut self.telemetry.priority_yields,
        );
    }
}

impl<const HOST_TX_CAP: usize, const HOST_RX_CAP: usize, const MAX_FRAME: usize> Default
    for DualCdcBridge<HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const HOST_TX_CAP: usize, const HOST_RX_CAP: usize, const MAX_FRAME: usize>
    UsbCoreHalf<'_, HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>
{
    /// Returns a snapshot reference to Core 0 (USB) telemetry counters.
    #[inline]
    pub const fn telemetry(&self) -> &UsbCoreTelemetry {
        &self.telemetry
    }

    /// Reports the current backpressure state of `port`'s host-RX ring (radio -> host).
    #[inline]
    pub fn host_rx_backpressure(&self, port: HostPort) -> BackpressureState {
        self.host_rx_consumers[port.index()].backpressure()
    }

    /// Reports the current backpressure state of `port`'s host-TX ring (host -> radio).
    #[inline]
    pub fn host_tx_backpressure(&self, port: HostPort) -> BackpressureState {
        self.host_tx_producers[port.index()].backpressure()
    }

    /// Returns `true` when `port`'s host->radio TX ring is at
    /// [`BackpressureState::HighWater`] or [`BackpressureState::Full`].
    ///
    /// A USB CDC-ACM driver (e.g., ESP32-S3 TinyUSB) should NAK USB OUT packets
    /// for `port` while this returns `true` so flow control propagates back to
    /// the host instead of silently dropping frames.
    #[inline]
    pub fn should_nak_usb_out(&self, port: HostPort) -> bool {
        matches!(
            self.host_tx_backpressure(port),
            BackpressureState::HighWater | BackpressureState::Full
        )
    }

    /// Returns `true` if the host currently asserts DTR on `port`.
    #[inline]
    pub const fn is_host_connected(&self, port: HostPort) -> bool {
        self.host_dtr[port.index()]
    }

    /// Sets whether the bridge is in MG24 Gecko Bootloader passthrough mode.
    #[inline]
    pub fn set_bootloader_mode(&mut self, in_boot: bool) {
        *self.in_boot = in_boot;
    }

    /// Returns `true` if the bridge is currently in MG24 bootloader passthrough mode.
    #[inline]
    pub const fn is_bootloader_mode(&self) -> bool {
        *self.in_boot
    }

    /// Returns whether the USB host is ready to accept outbound USB TX bytes on `port`,
    /// matching C99 `bridge_ctrl_host_ready()`.
    ///
    /// Found on real ZBT-2 hardware (2026-12-05): HA OTBR 3.5.0's startup
    /// settings-migration script (`serialx` + `aiospinel`) explicitly clears
    /// DTR/RTS (`ModemPins[!dtr !rts]`, TIOCMBIC 0x06) before sending Spinel
    /// `CMD_RESET`. Gate USB TX on `usb_ready` (USB mounted & CDC interface active),
    /// while suppressing `HostPort::Zigbee` (CDC 1) during MG24 bootloader passthrough.
    #[inline]
    pub const fn is_host_tx_ready(&self, port: HostPort, usb_ready: bool) -> bool {
        if matches!(port, HostPort::Zigbee) && *self.in_boot {
            return false;
        }
        usb_ready
    }

    /// Handles a USB device unmount (`tud_umount_cb`) on Core 0, matching C99
    /// `bridge_ctrl_on_umount()`.
    ///
    /// Clears cached `DTR`/`RTS` line states on both ports and resets both host HDLC decoders
    /// without touching Core 1 or injecting Spinel soft resets.
    pub fn on_usb_unmount(&mut self) {
        *self.host_dtr = [false, false];
        *self.host_rts = [false, false];
        self.host_decoders[0].reset();
        self.host_decoders[1].reset();
    }

    /// Processes a USB CDC-ACM `SET_CONTROL_LINE_STATE` update (`DTR`/`RTS`).
    ///
    /// A falling edge on `DTR` triggers [`on_host_disconnect`](Self::on_host_disconnect)
    /// for `port` only without disturbing the sibling port or Core 1.
    pub fn on_control_line_state(&mut self, port: HostPort, dtr: bool, rts: bool) {
        let idx = port.index();
        let was_connected = self.host_dtr[idx];
        self.host_dtr[idx] = dtr;
        self.host_rts[idx] = rts;

        if was_connected && !dtr {
            self.on_host_disconnect(port);
        }
    }

    /// Lock-free, race-free disconnect recovery for a single host port on Core 0.
    ///
    /// Resets `port`'s host HDLC decoder, flushes `port`'s radio->host
    /// [`SpscConsumer`] cleanly, and signals Core 1 via the atomic soft-reset
    /// mailbox to flush stale pre-disconnect TX frames up to the current tail
    /// snapshot and emit a Spinel `SoftResetIid` frame without touching Core 1's
    /// consumer cursor.
    pub fn on_host_disconnect(&mut self, port: HostPort) {
        let idx = port.index();
        self.host_decoders[idx].reset();
        self.host_rx_consumers[idx].flush();
        self.host_dtr[idx] = false;

        let tail = self.host_tx_producers[idx].tail_snapshot();
        self.flush_until_tail[idx].store(tail, Ordering::Release);
        self.pending_soft_reset[idx].fetch_add(1, Ordering::Release);
        self.telemetry.ports[idx].soft_resets_injected += 1;
    }

    /// Feeds raw HDLC-Lite bytes arriving from a virtual USB CDC-ACM host endpoint.
    ///
    /// Each valid Spinel frame has its header IID bits stamped with `port.iid()`,
    /// reset commands normalized to stack-isolated resets, and is enqueued into
    /// `port`'s isolated host->radio [`SpscProducer`]. Returns the number of
    /// valid frames enqueued.
    pub fn feed_host_bytes(&mut self, port: HostPort, bytes: &[u8]) -> usize {
        let idx = port.index();
        let tx_prod = &mut self.host_tx_producers[idx];
        let port_telemetry = &mut self.telemetry.ports[idx];
        feed_host_bytes_impl(
            port,
            bytes,
            &mut self.host_decoders[idx],
            |frame| tx_prod.push_frame(frame),
            &mut port_telemetry.tx_drops,
            &mut port_telemetry.crc_errors,
            &mut port_telemetry.framing_errors,
        )
    }

    /// Pops the next Spinel frame queued for a host CDC endpoint into `out`.
    pub fn pop_host_rx_frame(
        &mut self,
        port: HostPort,
        out: &mut [u8],
    ) -> Result<Option<usize>, RingError> {
        match self.host_rx_consumers[port.index()].pop_frame(out) {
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
        self.host_rx_consumers[port.index()]
            .try_pop_frame_with(|first, second| HdlcEncoder::encode_slices(first, second, out))
    }
}

impl<const HOST_TX_CAP: usize, const HOST_RX_CAP: usize, const MAX_FRAME: usize>
    RadioCoreHalf<'_, HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>
{
    /// Returns a snapshot reference to Core 1 (radio) telemetry counters.
    #[inline]
    pub const fn telemetry(&self) -> &RadioCoreTelemetry {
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
        self.host_rx_producers[port.index()].backpressure()
    }

    /// Reports the current backpressure state of `port`'s host-TX ring (host -> radio).
    #[inline]
    pub fn host_tx_backpressure(&self, port: HostPort) -> BackpressureState {
        self.host_tx_consumers[port.index()].backpressure()
    }

    /// Feeds raw HDLC-Lite bytes arriving from the internal radio UART/SPI link.
    ///
    /// Validates each decoded Spinel frame (`len >= 2` and header flag bits
    /// `7..6 == 0b10`), inspects its IID, and routes it to the matching host
    /// port's RX [`SpscProducer`] while preserving the Spinel IID bits (required
    /// by `ZigbeeHost::handle_spinel_rx` / `otbr_stdio_bridge`). Returns the
    /// number of frames routed.
    pub fn feed_radio_bytes(&mut self, bytes: &[u8]) -> usize {
        let rx_producers = &mut self.host_rx_producers;
        let telemetry = &mut self.telemetry;
        feed_radio_bytes_impl(
            bytes,
            self.radio_decoder,
            |port, frame| rx_producers[port.index()].push_frame(frame),
            |port, ok| {
                if ok {
                    telemetry.ports[port.index()].frames_rx += 1;
                } else {
                    telemetry.ports[port.index()].rx_drops += 1;
                }
            },
            &mut telemetry.radio_crc_errors,
            &mut telemetry.radio_framing_errors,
            &mut telemetry.unknown_iid_drops,
        )
    }

    /// Runs the priority + anti-starvation scheduler and pops the next Spinel frame
    /// to transmit over the internal radio link into `out`.
    pub fn poll_radio_tx_frame(
        &mut self,
        out: &mut [u8],
    ) -> Result<Option<(HostPort, usize)>, RingError> {
        let tx_consumers = &mut self.host_tx_consumers;
        if let Some((port, len)) = poll_pending_soft_reset_frame(
            self.pending_soft_reset,
            self.flush_until_tail,
            out,
            |port, target_tail| tx_consumers[port.index()].flush_to(target_tail),
        )? {
            self.telemetry.ports[port.index()].frames_tx += 1;
            return Ok(Some((port, len)));
        }

        let Some((port, yielded, zigbee_ready)) = self.select_next_tx_port() else {
            return Ok(None);
        };

        // Re-check after `select_next_tx_port()`'s Acquire load of the ring tail
        // so a disconnect + post-reconnect frame racing between the initial check
        // and `pop_frame` always delivers `SoftResetIid` before any post-reconnect frame.
        if self.pending_soft_reset[port.index()].load(Ordering::Acquire) > 0 {
            let tx_consumers = &mut self.host_tx_consumers;
            let res = poll_pending_soft_reset_frame_slow(
                self.pending_soft_reset,
                self.flush_until_tail,
                out,
                |p, target_tail| tx_consumers[p.index()].flush_to(target_tail),
            );
            if let Ok(Some((reset_port, _))) = res {
                self.telemetry.ports[reset_port.index()].frames_tx += 1;
            }
            return res;
        }

        let len = self.host_tx_consumers[port.index()].pop_frame(out)?;
        self.commit_tx_schedule(port, yielded, zigbee_ready);
        Ok(Some((port, len)))
    }

    /// Runs the priority + anti-starvation scheduler and HDLC-encodes the next
    /// frame for the internal radio UART/SPI link directly into `out`.
    pub fn poll_radio_tx_hdlc(
        &mut self,
        out: &mut [u8],
    ) -> Result<Option<(HostPort, usize)>, HdlcEncodeError> {
        let tx_consumers = &mut self.host_tx_consumers;
        if let Some((port, encoded)) = poll_pending_soft_reset_hdlc(
            self.pending_soft_reset,
            self.flush_until_tail,
            out,
            |port, target_tail| tx_consumers[port.index()].flush_to(target_tail),
        )? {
            self.telemetry.ports[port.index()].frames_tx += 1;
            return Ok(Some((port, encoded)));
        }

        let Some((port, yielded, zigbee_ready)) = self.select_next_tx_port() else {
            return Ok(None);
        };

        // Re-check after `select_next_tx_port()`'s Acquire load of the ring tail
        // so a disconnect + post-reconnect frame racing between the initial check
        // and `try_pop_frame_with` always delivers `SoftResetIid` before any post-reconnect frame.
        if self.pending_soft_reset[port.index()].load(Ordering::Acquire) > 0 {
            let tx_consumers = &mut self.host_tx_consumers;
            let res = poll_pending_soft_reset_hdlc_slow(
                self.pending_soft_reset,
                self.flush_until_tail,
                out,
                |p, target_tail| tx_consumers[p.index()].flush_to(target_tail),
            );
            if let Ok(Some((reset_port, _))) = res {
                self.telemetry.ports[reset_port.index()].frames_tx += 1;
            }
            return res;
        }

        let Some(encoded) = self.host_tx_consumers[port.index()]
            .try_pop_frame_with(|first, second| HdlcEncoder::encode_slices(first, second, out))?
        else {
            return Ok(None);
        };

        self.commit_tx_schedule(port, yielded, zigbee_ready);
        Ok(Some((port, encoded)))
    }

    #[inline]
    fn select_next_tx_port(&mut self) -> Option<(HostPort, bool, bool)> {
        let thread_ready = self.host_tx_consumers[HostPort::Thread.index()].has_data();
        let zigbee_ready = self.host_tx_consumers[HostPort::Zigbee.index()].has_data();
        select_next_tx_port_impl(
            thread_ready,
            zigbee_ready,
            *self.consecutive_thread,
            self.config.max_consecutive_thread,
        )
    }

    #[inline]
    fn commit_tx_schedule(&mut self, port: HostPort, yielded: bool, zigbee_ready: bool) {
        commit_tx_schedule_impl(
            port,
            yielded,
            zigbee_ready,
            self.consecutive_thread,
            &mut self.telemetry.ports[port.index()].frames_tx,
            &mut self.telemetry.priority_yields,
        );
    }
}

#[inline]
fn feed_host_bytes_impl<const MAX_FRAME: usize>(
    port: HostPort,
    bytes: &[u8],
    decoder: &mut HdlcDecoder<MAX_FRAME>,
    mut push_frame: impl FnMut(&[u8]) -> Result<(), RingError>,
    tx_drops: &mut u64,
    crc_errors: &mut u64,
    framing_errors: &mut u64,
) -> usize {
    let iid_bits = (port.iid() & 0x03) << SPINEL_HEADER_IID_SHIFT;
    let port_iid = port.iid();
    let mut enqueued = 0usize;

    decoder.feed_slice_mut(bytes, |result| match result {
        Ok(frame) => {
            // Match C `spinel_iid_mux.c`: a valid Spinel frame has at least 2 bytes
            // (header + command) and header flag bits 7..6 == 0b10.
            if frame.len() < 2 || (frame[0] & SPINEL_HEADER_FLAG_MASK) != SPINEL_HEADER_FLAG {
                *framing_errors += 1;
                return;
            }
            // Stamp Spinel header byte in-place with the port's assigned IID.
            let stamped_hdr = (frame[0] & !SPINEL_HEADER_IID_MASK) | iid_bits;
            frame[0] = stamped_hdr;

            // Cross-IID reset isolation:
            // Fast path: normal single-byte non-reset Spinel commands skip uint21 decoding.
            // 1. Any canonical host CMD_RESET (bare or full) is normalized to stack-only
            //    RESET_STACK scoped to `port.iid()`.
            // 2. Any canonical vendor SoftResetIid (0x3C00) targeting another IID is
            //    rewritten to the sender's own `port.iid()`.
            // 3. Any malformed, truncated, >3-byte, or overlong uint21 command varint is
            //    rejected and counted as a framing error (never laundered or forwarded).
            let res = if frame[1] == SPINEL_CMD_RESET || frame[1] >= 0x80 {
                match decode_uint21(&frame[1..]) {
                    Some((cmd, _)) if cmd == u32::from(SPINEL_CMD_RESET) => {
                        let normalized = [stamped_hdr, SPINEL_CMD_RESET, SPINEL_RESET_STACK];
                        push_frame(&normalized)
                    }
                    Some((cmd, _)) if cmd == SPINEL_CMD_SOFT_RESET_IID => {
                        let normalized = [
                            stamped_hdr,
                            SPINEL_CMD_SOFT_RESET_IID_WIRE[0],
                            SPINEL_CMD_SOFT_RESET_IID_WIRE[1],
                            port_iid,
                        ];
                        push_frame(&normalized)
                    }
                    Some(_) => push_frame(frame),
                    None => {
                        *framing_errors += 1;
                        return;
                    }
                }
            } else {
                push_frame(frame)
            };

            match res {
                Ok(()) => enqueued += 1,
                Err(RingError::Full) | Err(RingError::FrameTooLarge) => {
                    *tx_drops += 1;
                }
                Err(RingError::Empty | RingError::BufferTooSmall { .. } | RingError::Corrupted) => {
                }
            }
        }
        Err(HdlcDecodeError::CrcMismatch) => {
            *crc_errors += 1;
        }
        Err(
            HdlcDecodeError::Aborted
            | HdlcDecodeError::FrameOverflow
            | HdlcDecodeError::FrameTooShort,
        ) => {
            *framing_errors += 1;
        }
    });

    enqueued
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn feed_radio_bytes_impl<const MAX_FRAME: usize>(
    bytes: &[u8],
    decoder: &mut HdlcDecoder<MAX_FRAME>,
    mut push_for_port: impl FnMut(HostPort, &[u8]) -> Result<(), RingError>,
    mut on_rx_result: impl FnMut(HostPort, bool),
    radio_crc_errors: &mut u64,
    radio_framing_errors: &mut u64,
    unknown_iid_drops: &mut u64,
) -> usize {
    let mut routed = 0usize;

    decoder.feed_slice(bytes, |result| match result {
        Ok(frame) => {
            // Match C `spinel_iid_mux.c`: a valid Spinel frame has at least 2 bytes
            // (header + command) and header flag bits 7..6 == 0b10.
            if frame.len() < 2 || (frame[0] & SPINEL_HEADER_FLAG_MASK) != SPINEL_HEADER_FLAG {
                *radio_framing_errors += 1;
                return;
            }
            let iid = (frame[0] & SPINEL_HEADER_IID_MASK) >> SPINEL_HEADER_IID_SHIFT;
            let Some(port) = HostPort::from_iid(iid) else {
                *unknown_iid_drops += 1;
                return;
            };

            // Preserve the Spinel IID bits in `frame[0]` (do NOT strip with `& 0xCF`):
            // `ZigbeeHost::handle_spinel_rx` (used by `otbr_stdio_bridge` and
            // `virtual-rf-sim`) explicitly validates `sp.header.iid == Iid::Zigbee`.
            match push_for_port(port, frame) {
                Ok(()) => {
                    on_rx_result(port, true);
                    routed += 1;
                }
                Err(RingError::Full) | Err(RingError::FrameTooLarge) => {
                    on_rx_result(port, false);
                }
                Err(RingError::Empty | RingError::BufferTooSmall { .. } | RingError::Corrupted) => {
                }
            }
        }
        Err(HdlcDecodeError::CrcMismatch) => {
            *radio_crc_errors += 1;
        }
        Err(
            HdlcDecodeError::Aborted
            | HdlcDecodeError::FrameOverflow
            | HdlcDecodeError::FrameTooShort,
        ) => {
            *radio_framing_errors += 1;
        }
    });

    routed
}

#[inline]
fn poll_pending_soft_reset_frame(
    pending_soft_reset: &[AtomicU32; 2],
    flush_until_tail: &[AtomicUsize; 2],
    out: &mut [u8],
    flush_to: impl FnOnce(HostPort, usize),
) -> Result<Option<(HostPort, usize)>, RingError> {
    if pending_soft_reset[0].load(Ordering::Relaxed) == 0
        && pending_soft_reset[1].load(Ordering::Relaxed) == 0
    {
        return Ok(None);
    }
    poll_pending_soft_reset_frame_slow(pending_soft_reset, flush_until_tail, out, flush_to)
}

#[cold]
#[inline(never)]
fn poll_pending_soft_reset_frame_slow(
    pending_soft_reset: &[AtomicU32; 2],
    flush_until_tail: &[AtomicUsize; 2],
    out: &mut [u8],
    flush_to: impl FnOnce(HostPort, usize),
) -> Result<Option<(HostPort, usize)>, RingError> {
    for port in [HostPort::Thread, HostPort::Zigbee] {
        let idx = port.index();
        if pending_soft_reset[idx].load(Ordering::Acquire) > 0 {
            let reset_frame = port.soft_reset_frame();
            if out.len() < reset_frame.len() {
                return Err(RingError::BufferTooSmall {
                    needed: reset_frame.len(),
                });
            }
            out[..reset_frame.len()].copy_from_slice(&reset_frame);
            let target_tail = flush_until_tail[idx].load(Ordering::Acquire);
            flush_to(port, target_tail);
            pending_soft_reset[idx].fetch_sub(1, Ordering::AcqRel);
            return Ok(Some((port, reset_frame.len())));
        }
    }
    Ok(None)
}

#[inline]
fn poll_pending_soft_reset_hdlc(
    pending_soft_reset: &[AtomicU32; 2],
    flush_until_tail: &[AtomicUsize; 2],
    out: &mut [u8],
    flush_to: impl FnOnce(HostPort, usize),
) -> Result<Option<(HostPort, usize)>, HdlcEncodeError> {
    if pending_soft_reset[0].load(Ordering::Relaxed) == 0
        && pending_soft_reset[1].load(Ordering::Relaxed) == 0
    {
        return Ok(None);
    }
    poll_pending_soft_reset_hdlc_slow(pending_soft_reset, flush_until_tail, out, flush_to)
}

#[cold]
#[inline(never)]
fn poll_pending_soft_reset_hdlc_slow(
    pending_soft_reset: &[AtomicU32; 2],
    flush_until_tail: &[AtomicUsize; 2],
    out: &mut [u8],
    flush_to: impl FnOnce(HostPort, usize),
) -> Result<Option<(HostPort, usize)>, HdlcEncodeError> {
    for port in [HostPort::Thread, HostPort::Zigbee] {
        let idx = port.index();
        if pending_soft_reset[idx].load(Ordering::Acquire) > 0 {
            let reset_frame = port.soft_reset_frame();
            let encoded = HdlcEncoder::encode(&reset_frame, out)?;
            let target_tail = flush_until_tail[idx].load(Ordering::Acquire);
            flush_to(port, target_tail);
            pending_soft_reset[idx].fetch_sub(1, Ordering::AcqRel);
            return Ok(Some((port, encoded)));
        }
    }
    Ok(None)
}

#[inline]
fn select_next_tx_port_impl(
    thread_ready: bool,
    zigbee_ready: bool,
    consecutive_thread: u8,
    max_consecutive_thread: u8,
) -> Option<(HostPort, bool, bool)> {
    match (thread_ready, zigbee_ready) {
        (true, true) => {
            if consecutive_thread >= max_consecutive_thread.max(1) {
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
fn commit_tx_schedule_impl(
    port: HostPort,
    yielded: bool,
    zigbee_ready: bool,
    consecutive_thread: &mut u8,
    frames_tx: &mut u64,
    priority_yields: &mut u64,
) {
    *frames_tx += 1;
    match port {
        HostPort::Thread => {
            if zigbee_ready {
                *consecutive_thread = consecutive_thread.saturating_add(1);
            } else {
                *consecutive_thread = 0;
            }
        }
        HostPort::Zigbee => {
            *consecutive_thread = 0;
            if yielded {
                *priority_yields += 1;
            }
        }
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

        // 1. Overlong uint21 [0x81, 0x00] for CMD_RESET must be rejected (not laundered or forwarded).
        let overlong_reset = encode_frame(&[0x84, 0x81, 0x00, 0x01]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &overlong_reset), 0);
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).framing_errors, 1);
        assert_eq!(bridge.poll_radio_tx_frame(&mut buf).unwrap(), None);

        // 2. Overlong uint21 [0x80, 0xF8, 0x00] for SoftResetIid targeting Thread (0) must be rejected.
        let overlong_soft_reset = encode_frame(&[0x85, 0x80, 0xF8, 0x00, HostPort::Thread.iid()]);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Zigbee, &overlong_soft_reset),
            0
        );
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).framing_errors, 2);
        assert_eq!(bridge.poll_radio_tx_frame(&mut buf).unwrap(), None);

        // 3. >3-byte malformed uint21 must also be rejected and counted in framing_errors.
        let malformed_4byte = encode_frame(&[0x86, 0x81, 0x80, 0x80, 0x01]);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Zigbee, &malformed_4byte),
            0
        );
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).framing_errors, 3);
        assert_eq!(bridge.poll_radio_tx_frame(&mut buf).unwrap(), None);

        // 4. Canonical CMD_RESET continues to be normalized to RESET_STACK for Zigbee IID.
        let canonical_reset = encode_frame(&[0x87, SPINEL_CMD_RESET, 0x01]);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Zigbee, &canonical_reset),
            1
        );
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(
            &buf[..n],
            &[0x97, SPINEL_CMD_RESET, SPINEL_RESET_STACK],
            "canonical CMD_RESET must be normalized to RESET_STACK for Zigbee IID"
        );

        // 5. Canonical SoftResetIid targeting Thread continues to be rewritten to sender's own IID.
        let canonical_soft_reset = encode_frame(&[0x88, 0x80, 0x78, HostPort::Thread.iid()]);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Zigbee, &canonical_soft_reset),
            1
        );
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(
            &buf[..n],
            &[0x98, 0x80, 0x78, HostPort::Zigbee.iid()],
            "canonical SoftResetIid must be rewritten to sender's own IID"
        );
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).framing_errors, 3);
    }

    #[test]
    fn should_nak_usb_out_tracks_high_water_and_full_on_bridge_and_usb_half() {
        // Capacity 64 bytes -> default high-water mark is 48 bytes (75%).
        let mut bridge: DualCdcBridge<64, 64, 32> = DualCdcBridge::new();

        assert!(!bridge.should_nak_usb_out(HostPort::Thread));
        assert!(!bridge.should_nak_usb_out(HostPort::Zigbee));

        // Each 14-byte Spinel frame uses 2 + 14 = 16 bytes in the TX ring.
        let payload = [0x81, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let wire = encode_frame(&payload);

        // 2 frames = 32 bytes (< 48) -> Normal, no NAK.
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &wire), 1);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &wire), 1);
        assert_eq!(
            bridge.host_tx_backpressure(HostPort::Zigbee),
            BackpressureState::Normal
        );
        assert!(!bridge.should_nak_usb_out(HostPort::Zigbee));
        assert!(!bridge.should_nak_usb_out(HostPort::Thread));

        // 3rd frame = 48 bytes (>= 48 high-water) -> HighWater -> NAK Zigbee only.
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &wire), 1);
        assert_eq!(
            bridge.host_tx_backpressure(HostPort::Zigbee),
            BackpressureState::HighWater
        );
        assert!(bridge.should_nak_usb_out(HostPort::Zigbee));
        assert!(!bridge.should_nak_usb_out(HostPort::Thread));

        // 4th frame = 64 bytes (Full) -> Full -> still NAK Zigbee only.
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &wire), 1);
        assert_eq!(
            bridge.host_tx_backpressure(HostPort::Zigbee),
            BackpressureState::Full
        );
        assert!(bridge.should_nak_usb_out(HostPort::Zigbee));
        assert!(!bridge.should_nak_usb_out(HostPort::Thread));

        // Now split and verify UsbCoreHalf::should_nak_usb_out tracks the same states.
        let (mut usb, mut radio) = bridge.split();
        assert!(usb.should_nak_usb_out(HostPort::Zigbee));
        assert!(!usb.should_nak_usb_out(HostPort::Thread));

        // Drain 2 frames on Core 1 -> 32 bytes remain -> Normal -> NAK clears.
        let mut buf = [0u8; 32];
        assert!(radio.poll_radio_tx_frame(&mut buf).unwrap().is_some());
        assert!(usb.should_nak_usb_out(HostPort::Zigbee)); // 48 bytes = HighWater
        assert!(radio.poll_radio_tx_frame(&mut buf).unwrap().is_some());
        assert!(!usb.should_nak_usb_out(HostPort::Zigbee)); // 32 bytes = Normal

        // Push 3 frames on Thread via UsbCoreHalf -> Thread hits HighWater, Zigbee stays Normal.
        for _ in 0..3 {
            assert_eq!(usb.feed_host_bytes(HostPort::Thread, &wire), 1);
        }
        assert!(usb.should_nak_usb_out(HostPort::Thread));
        assert!(!usb.should_nak_usb_out(HostPort::Zigbee));
    }

    #[test]
    fn split_halves_are_send_and_on_host_disconnect_is_race_free() {
        fn assert_send<T: Send>() {}
        assert_send::<UsbCoreHalf<'_, 256, 256, 64>>();
        assert_send::<RadioCoreHalf<'_, 256, 256, 64>>();

        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let (mut usb, mut radio) = bridge.split();

        // Both hosts connect.
        usb.on_control_line_state(HostPort::Thread, true, true);
        usb.on_control_line_state(HostPort::Zigbee, true, true);
        assert!(usb.is_host_connected(HostPort::Thread));
        assert!(usb.is_host_connected(HostPort::Zigbee));

        // Radio queues RX frames for both ports.
        let t_rx = encode_frame(&[0x81, 0x06, 0xAA]);
        let z_rx = encode_frame(&[0x92, 0x06, 0xBB]);
        assert_eq!(radio.feed_radio_bytes(&t_rx), 1);
        assert_eq!(radio.feed_radio_bytes(&z_rx), 1);

        // Leave a partial HDLC frame in Zigbee's host decoder.
        assert_eq!(
            usb.feed_host_bytes(HostPort::Zigbee, &[0x7E, 0x85, 0x7D]),
            0
        );

        // Disconnect Zigbee on Core 0: must flush Zigbee RX consumer, reset Zigbee decoder,
        // inject SoftResetIid into Zigbee TX producer, and leave Thread untouched.
        usb.on_control_line_state(HostPort::Zigbee, false, false);
        assert!(!usb.is_host_connected(HostPort::Zigbee));
        assert!(usb.is_host_connected(HostPort::Thread));
        assert_eq!(
            usb.telemetry().port(HostPort::Zigbee).soft_resets_injected,
            1
        );
        assert_eq!(
            usb.telemetry().port(HostPort::Thread).soft_resets_injected,
            0
        );

        let mut buf = [0u8; 64];
        // Zigbee RX was flushed cleanly on Core 0.
        assert_eq!(
            usb.pop_host_rx_frame(HostPort::Zigbee, &mut buf).unwrap(),
            None
        );
        // Thread RX is intact.
        let n = usb
            .pop_host_rx_frame(HostPort::Thread, &mut buf)
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &[0x81, 0x06, 0xAA]);

        // Core 1 receives the injected SoftResetIid for Zigbee.
        let (port, n) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(&buf[..n], &HostPort::Zigbee.soft_reset_frame());
        assert_eq!(radio.telemetry().port(HostPort::Zigbee).frames_tx, 1);
    }

    #[test]
    fn dual_core_concurrent_stress_500_thread_500_zigbee() {
        const FRAMES_PER_PORT: usize = 500;
        const TOTAL_FRAMES: usize = FRAMES_PER_PORT * 2;

        // Moderately sized rings to force heavy wraparound and NAK backpressure across cores.
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let (mut usb, mut radio) = bridge.split();

        let (usb_tel, radio_tel) = std::thread::scope(|s| {
            // Core 0: USB CDC-ACM host endpoint thread.
            let core0 = s.spawn(move || {
                let mut sent_thread = 0usize;
                let mut sent_zigbee = 0usize;
                let mut recv_thread = 0usize;
                let mut recv_zigbee = 0usize;

                let mut thread_dec: HdlcDecoder<64> = HdlcDecoder::new();
                let mut zigbee_dec: HdlcDecoder<64> = HdlcDecoder::new();
                let mut hdlc_buf = [0u8; 140];

                while recv_thread < FRAMES_PER_PORT || recv_zigbee < FRAMES_PER_PORT {
                    let mut progressed = false;

                    // Feed Thread host->radio frame if USB OUT is not NAK'd.
                    if sent_thread < FRAMES_PER_PORT && !usb.should_nak_usb_out(HostPort::Thread) {
                        let seq = sent_thread as u16;
                        let payload = [
                            0x80 | ((seq as u8) & 0x0F),
                            0x02,
                            (seq & 0xFF) as u8,
                            (seq >> 8) as u8,
                            0x7E, // HDLC flag byte in payload to exercise escaping
                            0x7D, // HDLC escape byte in payload
                            0xA5,
                        ];
                        let wire = encode_frame(&payload);
                        assert_eq!(usb.feed_host_bytes(HostPort::Thread, &wire), 1);
                        sent_thread += 1;
                        progressed = true;
                    }

                    // Feed Zigbee host->radio frame if USB OUT is not NAK'd.
                    if sent_zigbee < FRAMES_PER_PORT && !usb.should_nak_usb_out(HostPort::Zigbee) {
                        let seq = sent_zigbee as u16;
                        let payload = [
                            0x80 | ((seq as u8) & 0x0F), // host sends IID 0; bridge stamps IID 1
                            0x03,
                            (seq & 0xFF) as u8,
                            (seq >> 8) as u8,
                            0x11, // XON byte to exercise escaping
                            0x13, // XOFF byte to exercise escaping
                            0x5A,
                        ];
                        let wire = encode_frame(&payload);
                        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &wire), 1);
                        sent_zigbee += 1;
                        progressed = true;
                    }

                    // Drain Thread radio->host RX frames via HDLC encoder.
                    while let Some(n) = usb
                        .poll_host_rx_hdlc(HostPort::Thread, &mut hdlc_buf)
                        .unwrap()
                    {
                        thread_dec.feed_slice(&hdlc_buf[..n], |res| {
                            let frame = res.expect("valid Thread RX HDLC frame");
                            let seq = recv_thread as u16;
                            assert_eq!(
                                frame,
                                &[
                                    0x80 | ((seq as u8) & 0x0F),
                                    0x02,
                                    (seq & 0xFF) as u8,
                                    (seq >> 8) as u8,
                                    0x7E,
                                    0x7D,
                                    0xA5,
                                ]
                            );
                            recv_thread += 1;
                        });
                        progressed = true;
                    }

                    // Drain Zigbee radio->host RX frames via HDLC encoder.
                    while let Some(n) = usb
                        .poll_host_rx_hdlc(HostPort::Zigbee, &mut hdlc_buf)
                        .unwrap()
                    {
                        zigbee_dec.feed_slice(&hdlc_buf[..n], |res| {
                            let frame = res.expect("valid Zigbee RX HDLC frame");
                            let seq = recv_zigbee as u16;
                            assert_eq!(
                                frame,
                                &[
                                    0x90 | ((seq as u8) & 0x0F), // IID 1 preserved
                                    0x03,
                                    (seq & 0xFF) as u8,
                                    (seq >> 8) as u8,
                                    0x11,
                                    0x13,
                                    0x5A,
                                ]
                            );
                            recv_zigbee += 1;
                        });
                        progressed = true;
                    }

                    if !progressed {
                        std::thread::yield_now();
                    }
                }

                assert_eq!(sent_thread, FRAMES_PER_PORT);
                assert_eq!(sent_zigbee, FRAMES_PER_PORT);
                assert_eq!(recv_thread + recv_zigbee, TOTAL_FRAMES);
                *usb.telemetry()
            });

            // Core 1: UART/SPI radio link thread (echoes every HDLC frame back to host).
            let core1 = s.spawn(move || {
                let mut echoed = 0usize;
                let mut hdlc_buf = [0u8; 140];

                while echoed < TOTAL_FRAMES {
                    // Only pop from TX when the destination RX ring has headroom so we test
                    // lossless concurrent round-tripping across both cores.
                    if let Some((port, n)) = radio.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap() {
                        // Wait until Core 0 drains enough RX headroom to avoid RX drops.
                        while radio.host_rx_backpressure(port) == BackpressureState::Full
                            || radio.host_rx_backpressure(port) == BackpressureState::HighWater
                        {
                            std::thread::yield_now();
                        }
                        assert_eq!(radio.feed_radio_bytes(&hdlc_buf[..n]), 1);
                        echoed += 1;
                    } else {
                        std::thread::yield_now();
                    }
                }

                *radio.telemetry()
            });

            (core0.join().unwrap(), core1.join().unwrap())
        });

        assert_eq!(usb_tel.port(HostPort::Thread).tx_drops, 0);
        assert_eq!(usb_tel.port(HostPort::Zigbee).tx_drops, 0);
        assert_eq!(usb_tel.port(HostPort::Thread).crc_errors, 0);
        assert_eq!(usb_tel.port(HostPort::Zigbee).crc_errors, 0);
        assert_eq!(usb_tel.port(HostPort::Thread).framing_errors, 0);
        assert_eq!(usb_tel.port(HostPort::Zigbee).framing_errors, 0);

        assert_eq!(
            radio_tel.port(HostPort::Thread).frames_tx,
            FRAMES_PER_PORT as u64
        );
        assert_eq!(
            radio_tel.port(HostPort::Zigbee).frames_tx,
            FRAMES_PER_PORT as u64
        );
        assert_eq!(
            radio_tel.port(HostPort::Thread).frames_rx,
            FRAMES_PER_PORT as u64
        );
        assert_eq!(
            radio_tel.port(HostPort::Zigbee).frames_rx,
            FRAMES_PER_PORT as u64
        );
        assert_eq!(radio_tel.port(HostPort::Thread).rx_drops, 0);
        assert_eq!(radio_tel.port(HostPort::Zigbee).rx_drops, 0);
        assert_eq!(radio_tel.radio_crc_errors, 0);
        assert_eq!(radio_tel.radio_framing_errors, 0);
        assert_eq!(radio_tel.unknown_iid_drops, 0);
    }

    #[test]
    fn init_in_place_matches_new_behavior() {
        let mut uninit = core::mem::MaybeUninit::<DualCdcBridge>::uninit();
        // SAFETY: `uninit.as_mut_ptr()` is valid for writes, properly aligned, and uninitialized.
        let mut in_place = unsafe {
            DualCdcBridge::init_in_place(uninit.as_mut_ptr());
            uninit.assume_init()
        };
        let mut by_val: DualCdcBridge = DualCdcBridge::new();

        assert_eq!(in_place.config(), by_val.config());
        assert_eq!(in_place.telemetry(), by_val.telemetry());
        assert_eq!(
            in_place.is_host_connected(HostPort::Thread),
            by_val.is_host_connected(HostPort::Thread)
        );
        assert_eq!(
            in_place.is_host_connected(HostPort::Zigbee),
            by_val.is_host_connected(HostPort::Zigbee)
        );
        assert_eq!(
            in_place.host_tx_backpressure(HostPort::Thread),
            BackpressureState::Normal
        );
        assert_eq!(
            in_place.host_rx_backpressure(HostPort::Zigbee),
            BackpressureState::Normal
        );

        let thread_payload = [0x81u8, 0x02, 0x01, 0xAA, 0xBB];
        let zigbee_payload = [0x81u8, 0x02, 0x02, 0xCC, 0xDD];
        let mut w_t = [0u8; 32];
        let mut w_z = [0u8; 32];
        let nt = HdlcEncoder::encode(&thread_payload, &mut w_t).unwrap();
        let nz = HdlcEncoder::encode(&zigbee_payload, &mut w_z).unwrap();

        assert_eq!(
            in_place.feed_host_bytes(HostPort::Thread, &w_t[..nt]),
            by_val.feed_host_bytes(HostPort::Thread, &w_t[..nt])
        );
        assert_eq!(
            in_place.feed_host_bytes(HostPort::Zigbee, &w_z[..nz]),
            by_val.feed_host_bytes(HostPort::Zigbee, &w_z[..nz])
        );

        for _ in 0..2 {
            let mut out_ip = [0u8; 64];
            let mut out_bv = [0u8; 64];
            let r_ip = in_place.poll_radio_tx_hdlc(&mut out_ip).unwrap().unwrap();
            let r_bv = by_val.poll_radio_tx_hdlc(&mut out_bv).unwrap().unwrap();
            assert_eq!(r_ip, r_bv);
            assert_eq!(&out_ip[..r_ip.1], &out_bv[..r_bv.1]);

            assert_eq!(
                in_place.feed_radio_bytes(&out_ip[..r_ip.1]),
                by_val.feed_radio_bytes(&out_bv[..r_bv.1])
            );
        }

        for port in [HostPort::Thread, HostPort::Zigbee] {
            let mut rx_ip = [0u8; 64];
            let mut rx_bv = [0u8; 64];
            let n_ip = in_place
                .pop_host_rx_frame(port, &mut rx_ip)
                .unwrap()
                .unwrap();
            let n_bv = by_val.pop_host_rx_frame(port, &mut rx_bv).unwrap().unwrap();
            assert_eq!(n_ip, n_bv);
            assert_eq!(&rx_ip[..n_ip], &rx_bv[..n_bv]);
        }

        assert_eq!(in_place.telemetry(), by_val.telemetry());
    }

    #[test]
    fn pending_soft_reset_mailbox_guarantees_delivery_under_full_tx_ring() {
        // 32-byte TX ring: each 14-byte Spinel frame occupies 2 + 14 = 16 bytes -> 2 frames fill it.
        let mut bridge: DualCdcBridge<32, 32, 32> = DualCdcBridge::new();
        let (mut usb, mut radio) = bridge.split();

        let payload = [0x81, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let wire = encode_frame(&payload);

        // Fill Zigbee TX ring to 100% capacity.
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &wire), 1);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &wire), 1);
        assert_eq!(
            usb.host_tx_backpressure(HostPort::Zigbee),
            BackpressureState::Full
        );

        // Disconnect Zigbee while its TX ring is completely full: push_frame fails,
        // so the atomic pending_soft_reset mailbox MUST arm with zero tx_drops!
        usb.on_host_disconnect(HostPort::Zigbee);
        assert_eq!(
            usb.telemetry().port(HostPort::Zigbee).soft_resets_injected,
            1
        );
        assert_eq!(usb.telemetry().port(HostPort::Zigbee).tx_drops, 0);

        // 1. poll_radio_tx_frame with too-small buffer must fail AND re-arm the flag.
        let mut tiny = [0u8; 2];
        assert_eq!(
            radio.poll_radio_tx_frame(&mut tiny),
            Err(RingError::BufferTooSmall { needed: 3 })
        );

        // 2. Subsequent poll_radio_tx_frame emits SoftResetIid directly BEFORE draining the ring.
        let mut buf = [0u8; 32];
        let (port, n) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(&buf[..n], &HostPort::Zigbee.soft_reset_frame());
        assert_eq!(radio.telemetry().port(HostPort::Zigbee).frames_tx, 1);

        // 3. Test HDLC path too: trigger another disconnect on full ring (Thread this time).
        assert_eq!(usb.feed_host_bytes(HostPort::Thread, &wire), 1);
        assert_eq!(usb.feed_host_bytes(HostPort::Thread, &wire), 1);
        assert_eq!(
            usb.host_tx_backpressure(HostPort::Thread),
            BackpressureState::Full
        );
        usb.on_host_disconnect(HostPort::Thread);
        assert_eq!(
            usb.telemetry().port(HostPort::Thread).soft_resets_injected,
            1
        );
        assert_eq!(usb.telemetry().port(HostPort::Thread).tx_drops, 0);

        // Too-small HDLC buffer re-arms the flag.
        let mut tiny_hdlc = [0u8; 4];
        assert_eq!(
            radio.poll_radio_tx_hdlc(&mut tiny_hdlc),
            Err(HdlcEncodeError::BufferTooSmall)
        );

        // Full HDLC buffer emits valid HDLC-encoded SoftResetIid for Thread.
        let mut hdlc_out = [0u8; 32];
        let (port, hdlc_n) = radio.poll_radio_tx_hdlc(&mut hdlc_out).unwrap().unwrap();
        assert_eq!(port, HostPort::Thread);
        let mut dec: HdlcDecoder<32> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        dec.feed_slice(&hdlc_out[..hdlc_n], |res| {
            decoded.push(res.unwrap().to_vec());
        });
        assert_eq!(decoded, vec![HostPort::Thread.soft_reset_frame().to_vec()]);
    }

    #[test]
    fn max_consecutive_thread_zero_alternates_one_to_one() {
        let mut bridge: DualCdcBridge<1024, 1024, 64> =
            DualCdcBridge::with_config(SchedulerConfig {
                max_consecutive_thread: 0,
            });

        for i in 0..3u8 {
            let wire = encode_frame(&[0x80 | (i & 0x0F), 0x02, i]);
            assert_eq!(bridge.feed_host_bytes(HostPort::Thread, &wire), 1);
            let wire = encode_frame(&[0x80 | (i & 0x0F), 0x03, i]);
            assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &wire), 1);
        }

        let mut order = Vec::new();
        let mut buf = [0u8; 64];
        while let Some((port, _)) = bridge.poll_radio_tx_frame(&mut buf).unwrap() {
            order.push(port);
        }

        assert_eq!(
            order,
            vec![
                HostPort::Thread,
                HostPort::Zigbee,
                HostPort::Thread,
                HostPort::Zigbee,
                HostPort::Thread,
                HostPort::Zigbee,
            ]
        );
        assert_eq!(bridge.telemetry().priority_yields, 2);
    }

    #[test]
    fn consecutive_on_host_disconnect_does_not_lose_updates() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let (mut usb, mut radio) = bridge.split();

        let stale1 = encode_frame(&[0x81, 0x02, 0xAA]);
        let stale2 = encode_frame(&[0x82, 0x02, 0xBB]);
        let fresh = encode_frame(&[0x83, 0x02, 0xCC]);

        // Two consecutive disconnects on Core 0 before Core 1 polls.
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &stale1), 1);
        usb.on_host_disconnect(HostPort::Zigbee);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &stale2), 1);
        usb.on_host_disconnect(HostPort::Zigbee);
        // Host reconnects after the second disconnect and queues a fresh frame.
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &fresh), 1);

        assert_eq!(
            usb.telemetry().port(HostPort::Zigbee).soft_resets_injected,
            2
        );

        // Core 1 must emit BOTH SoftResetIid frames (no lost update from AtomicBool overwrite),
        // flush both stale frames, and then deliver the post-reconnect fresh frame.
        let mut buf = [0u8; 64];
        for expected_tx in 1..=2u64 {
            let (port, n) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
            assert_eq!(port, HostPort::Zigbee);
            assert_eq!(&buf[..n], &HostPort::Zigbee.soft_reset_frame());
            assert_eq!(
                radio.telemetry().port(HostPort::Zigbee).frames_tx,
                expected_tx
            );
        }

        let (port, n) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(&buf[..n], &[0x93, 0x02, 0xCC]);
        assert_eq!(radio.poll_radio_tx_frame(&mut buf).unwrap(), None);
    }

    #[test]
    fn stale_pre_crash_frames_flushed_while_post_reconnect_frames_preserved() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let (mut usb, mut radio) = bridge.split();

        // 1. Frame path (Zigbee): enqueue stale pre-crash frames, disconnect, then immediately
        //    enqueue post-reconnect frame before Core 1 polls.
        let stale_z1 = encode_frame(&[0x81, 0x02, 0x11]);
        let stale_z2 = encode_frame(&[0x82, 0x02, 0x22]);
        let fresh_z = encode_frame(&[0x83, 0x02, 0x33]);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &stale_z1), 1);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &stale_z2), 1);
        usb.on_host_disconnect(HostPort::Zigbee);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &fresh_z), 1);

        let mut buf = [0u8; 64];
        let (p1, n1) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p1, HostPort::Zigbee);
        assert_eq!(&buf[..n1], &HostPort::Zigbee.soft_reset_frame());

        // Stale frames are gone; post-reconnect frame is preserved and delivered next.
        let (p2, n2) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p2, HostPort::Zigbee);
        assert_eq!(&buf[..n2], &[0x93, 0x02, 0x33]);
        assert_eq!(radio.poll_radio_tx_frame(&mut buf).unwrap(), None);

        // 2. HDLC path (Thread): same race with stale pre-crash + post-reconnect frames.
        let stale_t = encode_frame(&[0x84, 0x02, 0x44]);
        let fresh_t = encode_frame(&[0x85, 0x02, 0x55]);
        assert_eq!(usb.feed_host_bytes(HostPort::Thread, &stale_t), 1);
        usb.on_host_disconnect(HostPort::Thread);
        assert_eq!(usb.feed_host_bytes(HostPort::Thread, &fresh_t), 1);

        let mut hdlc_buf = [0u8; 64];
        let (p3, n3) = radio.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap().unwrap();
        assert_eq!(p3, HostPort::Thread);
        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        dec.feed_slice(&hdlc_buf[..n3], |r| decoded.push(r.unwrap().to_vec()));
        assert_eq!(decoded, vec![HostPort::Thread.soft_reset_frame().to_vec()]);

        let (p4, n4) = radio.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap().unwrap();
        assert_eq!(p4, HostPort::Thread);
        decoded.clear();
        dec.feed_slice(&hdlc_buf[..n4], |r| decoded.push(r.unwrap().to_vec()));
        assert_eq!(decoded, vec![vec![0x85, 0x02, 0x55]]);
        assert_eq!(radio.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap(), None);
    }

    #[test]
    fn buffer_too_small_does_not_consume_pending_soft_reset_or_flush() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let (mut usb, mut radio) = bridge.split();

        let stale = encode_frame(&[0x81, 0x02, 0xFA]);
        let fresh = encode_frame(&[0x82, 0x02, 0xFB]);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &stale), 1);
        usb.on_host_disconnect(HostPort::Zigbee);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &fresh), 1);

        // Frame path: 2-byte buffer fails without decrementing counter or flushing.
        let mut tiny_frame = [0u8; 2];
        assert_eq!(
            radio.poll_radio_tx_frame(&mut tiny_frame),
            Err(RingError::BufferTooSmall { needed: 3 })
        );
        assert_eq!(radio.telemetry().port(HostPort::Zigbee).frames_tx, 0);

        // HDLC path: 4-byte buffer fails without decrementing counter or flushing.
        let mut tiny_hdlc = [0u8; 4];
        assert_eq!(
            radio.poll_radio_tx_hdlc(&mut tiny_hdlc),
            Err(HdlcEncodeError::BufferTooSmall)
        );
        assert_eq!(radio.telemetry().port(HostPort::Zigbee).frames_tx, 0);

        // Retrying with an adequate buffer succeeds, emits SoftResetIid, flushes stale,
        // and leaves fresh intact.
        let mut buf = [0u8; 64];
        let (p1, n1) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p1, HostPort::Zigbee);
        assert_eq!(&buf[..n1], &HostPort::Zigbee.soft_reset_frame());
        assert_eq!(radio.telemetry().port(HostPort::Zigbee).frames_tx, 1);

        let (p2, n2) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p2, HostPort::Zigbee);
        assert_eq!(&buf[..n2], &[0x92, 0x02, 0xFB]);
        assert_eq!(radio.poll_radio_tx_frame(&mut buf).unwrap(), None);
    }

    #[test]
    fn multibyte_non_reset_vendor_command_passes_through_with_iid_stamped() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let mut buf = [0u8; 64];

        // 2-byte canonical uint21 vendor command 0x3C01 ([0x81, 0x78]) with payload from Zigbee.
        let vendor_2b = encode_frame(&[0x81, 0x81, 0x78, 0xDE, 0xAD]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &vendor_2b), 1);
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).framing_errors, 0);
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(&buf[..n], &[0x91, 0x81, 0x78, 0xDE, 0xAD]);

        // 3-byte canonical uint21 vendor command 0x4002 ([0x82, 0x80, 0x01]) from Thread with spoofed IID 3.
        let vendor_3b = encode_frame(&[0xB3, 0x82, 0x80, 0x01, 0xCA, 0xFE]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Thread, &vendor_3b), 1);
        assert_eq!(bridge.telemetry().port(HostPort::Thread).framing_errors, 0);
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Thread);
        assert_eq!(&buf[..n], &[0x83, 0x82, 0x80, 0x01, 0xCA, 0xFE]);
    }

    #[test]
    fn soft_reset_iid_missing_target_or_trailing_bytes_normalized() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let mut buf = [0u8; 64];

        // 1. SoftResetIid missing target-IID byte -> normalized to canonical 4-byte frame with sender's IID.
        let missing_iid = encode_frame(&[0x81, 0x80, 0x78]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &missing_iid), 1);
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(&buf[..n], &[0x91, 0x80, 0x78, HostPort::Zigbee.iid()]);

        // 2. SoftResetIid with extra trailing bytes -> stripped and target-IID rewritten to sender's IID.
        let trailing = encode_frame(&[0x82, 0x80, 0x78, HostPort::Thread.iid(), 0xAA, 0xBB]);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &trailing), 1);
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(&buf[..n], &[0x92, 0x80, 0x78, HostPort::Zigbee.iid()]);
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).framing_errors, 0);
    }

    #[test]
    fn simultaneous_thread_and_zigbee_disconnect_ordering_in_split_mode() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let (mut usb, mut radio) = bridge.split();

        // 1. Frame path: disconnect Zigbee first, then Thread; queue fresh frames on both.
        let stale_t = encode_frame(&[0x81, 0x02, 0x11]);
        let stale_z = encode_frame(&[0x82, 0x02, 0x22]);
        let fresh_t = encode_frame(&[0x83, 0x02, 0x33]);
        let fresh_z = encode_frame(&[0x84, 0x02, 0x44]);

        assert_eq!(usb.feed_host_bytes(HostPort::Thread, &stale_t), 1);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &stale_z), 1);
        usb.on_host_disconnect(HostPort::Zigbee);
        usb.on_host_disconnect(HostPort::Thread);
        assert_eq!(usb.feed_host_bytes(HostPort::Thread, &fresh_t), 1);
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &fresh_z), 1);

        // Thread SoftResetIid MUST be emitted before Zigbee SoftResetIid, then fresh frames.
        let mut buf = [0u8; 64];
        let (p1, n1) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p1, HostPort::Thread);
        assert_eq!(&buf[..n1], &HostPort::Thread.soft_reset_frame());

        let (p2, n2) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p2, HostPort::Zigbee);
        assert_eq!(&buf[..n2], &HostPort::Zigbee.soft_reset_frame());

        let (p3, n3) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p3, HostPort::Thread);
        assert_eq!(&buf[..n3], &[0x83, 0x02, 0x33]);

        let (p4, n4) = radio.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(p4, HostPort::Zigbee);
        assert_eq!(&buf[..n4], &[0x94, 0x02, 0x44]);
        assert_eq!(radio.poll_radio_tx_frame(&mut buf).unwrap(), None);

        // 2. HDLC path: same simultaneous disconnect ordering.
        usb.on_host_disconnect(HostPort::Zigbee);
        usb.on_host_disconnect(HostPort::Thread);
        let mut hdlc_buf = [0u8; 64];
        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut decoded = Vec::new();

        let (hp1, hn1) = radio.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap().unwrap();
        assert_eq!(hp1, HostPort::Thread);
        dec.feed_slice(&hdlc_buf[..hn1], |r| decoded.push(r.unwrap().to_vec()));
        assert_eq!(decoded, vec![HostPort::Thread.soft_reset_frame().to_vec()]);

        decoded.clear();
        let (hp2, hn2) = radio.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap().unwrap();
        assert_eq!(hp2, HostPort::Zigbee);
        dec.feed_slice(&hdlc_buf[..hn2], |r| decoded.push(r.unwrap().to_vec()));
        assert_eq!(decoded, vec![HostPort::Zigbee.soft_reset_frame().to_vec()]);
        assert_eq!(radio.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap(), None);
    }

    #[test]
    fn unsplit_host_tx_cap_below_5_falls_back_to_pending_soft_reset_mailbox() {
        // HOST_TX_CAP = 4 < 5 (2B length header + 3B SoftResetIid): push_frame fails,
        // so DualCdcBridge::on_host_disconnect must fall back to the atomic mailbox.
        let mut bridge: DualCdcBridge<4, 4, 32> = DualCdcBridge::new();

        // 1. Frame path on Zigbee.
        bridge.on_host_disconnect(HostPort::Zigbee);
        assert_eq!(
            bridge
                .telemetry()
                .port(HostPort::Zigbee)
                .soft_resets_injected,
            1
        );
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).tx_drops, 0);

        let mut buf = [0u8; 32];
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(&buf[..n], &HostPort::Zigbee.soft_reset_frame());
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).frames_tx, 1);
        assert_eq!(bridge.poll_radio_tx_frame(&mut buf).unwrap(), None);

        // 2. HDLC path on Thread.
        bridge.on_host_disconnect(HostPort::Thread);
        assert_eq!(
            bridge
                .telemetry()
                .port(HostPort::Thread)
                .soft_resets_injected,
            1
        );
        assert_eq!(bridge.telemetry().port(HostPort::Thread).tx_drops, 0);

        let mut hdlc_buf = [0u8; 32];
        let (port, hn) = bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Thread);
        assert_eq!(bridge.telemetry().port(HostPort::Thread).frames_tx, 1);

        let mut dec: HdlcDecoder<32> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        dec.feed_slice(&hdlc_buf[..hn], |r| decoded.push(r.unwrap().to_vec()));
        assert_eq!(decoded, vec![HostPort::Thread.soft_reset_frame().to_vec()]);
        assert_eq!(bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap(), None);
    }

    #[test]
    fn malformed_spinel_frames_dropped_cleanly_on_host_and_radio_links() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();
        let mut buf = [0u8; 64];

        // Host -> Radio: empty, 1-byte, and invalid header flag bits (0b00, 0b01, 0b11)
        // must all be dropped without corrupting state, followed by a valid frame.
        let malformed_host: [&[u8]; 5] = [
            &[],                 // len 0 (< 2)
            &[0x81],             // len 1 (< 2)
            &[0x01, 0x02],       // flag bits 0b00 != 0b10
            &[0x41, 0x02],       // flag bits 0b01 != 0b10
            &[0xC1, 0x02, 0x33], // flag bits 0b11 != 0b10
        ];
        let mut host_stream = Vec::new();
        for f in malformed_host {
            host_stream.extend_from_slice(&encode_frame(f));
        }
        host_stream.extend_from_slice(&encode_frame(&[0x85, 0x02, 0xAB]));

        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &host_stream), 1);
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).framing_errors, 5);
        assert_eq!(bridge.telemetry().port(HostPort::Zigbee).crc_errors, 0);
        let (port, n) = bridge.poll_radio_tx_frame(&mut buf).unwrap().unwrap();
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(&buf[..n], &[0x95, 0x02, 0xAB]);
        assert_eq!(bridge.poll_radio_tx_frame(&mut buf).unwrap(), None);

        // Radio -> Host: empty, 1-byte, and invalid header flag bits (0b00, 0b01, 0b11)
        // must increment `radio_framing_errors` (not `unknown_iid_drops`), followed by a valid frame.
        let malformed_radio: [&[u8]; 5] = [
            &[],
            &[0x91],
            &[0x11, 0x06, 0xAA], // flag bits 0b00
            &[0x51, 0x06, 0xAA], // flag bits 0b01
            &[0xD1, 0x06, 0xAA], // flag bits 0b11
        ];
        let mut radio_stream = Vec::new();
        for f in malformed_radio {
            radio_stream.extend_from_slice(&encode_frame(f));
        }
        radio_stream.extend_from_slice(&encode_frame(&[0x92, 0x06, 0xCD]));

        assert_eq!(bridge.feed_radio_bytes(&radio_stream), 1);
        assert_eq!(bridge.telemetry().radio_framing_errors, 5);
        assert_eq!(bridge.telemetry().unknown_iid_drops, 0);
        assert_eq!(bridge.telemetry().radio_crc_errors, 0);
        let n = bridge
            .pop_host_rx_frame(HostPort::Zigbee, &mut buf)
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &[0x92, 0x06, 0xCD]);
        assert_eq!(
            bridge
                .pop_host_rx_frame(HostPort::Zigbee, &mut buf)
                .unwrap(),
            None
        );
    }

    #[test]
    fn host_tx_ready_bootloader_gating_and_usb_unmount_parity() {
        let mut bridge: DualCdcBridge<256, 256, 64> = DualCdcBridge::new();

        // Normal mode: USB TX readiness follows `usb_ready` regardless of DTR
        // (matching C99 `bridge_ctrl_host_ready` for HA OTBR 3.5.0 `!dtr !rts` startup).
        assert!(!bridge.is_host_connected(HostPort::Thread));
        assert!(bridge.is_host_tx_ready(HostPort::Thread, true));
        assert!(!bridge.is_host_tx_ready(HostPort::Thread, false));
        assert!(bridge.is_host_tx_ready(HostPort::Zigbee, true));
        assert!(!bridge.is_host_tx_ready(HostPort::Zigbee, false));

        // Bootloader passthrough: Thread (CDC 0) stays ready when usb_ready, Zigbee (CDC 1) suppressed.
        bridge.set_bootloader_mode(true);
        assert!(bridge.is_bootloader_mode());
        assert!(bridge.is_host_tx_ready(HostPort::Thread, true));
        assert!(!bridge.is_host_tx_ready(HostPort::Thread, false));
        assert!(!bridge.is_host_tx_ready(HostPort::Zigbee, true));
        assert!(!bridge.is_host_tx_ready(HostPort::Zigbee, false));

        // Exit bootloader: Zigbee (CDC 1) resumes.
        bridge.set_bootloader_mode(false);
        assert!(bridge.is_host_tx_ready(HostPort::Zigbee, true));

        // USB unmount clears DTR/RTS and resets both host HDLC decoders without injecting soft resets.
        bridge.on_control_line_state(HostPort::Thread, true, true);
        bridge.on_control_line_state(HostPort::Zigbee, true, true);
        // Feed partial HDLC frame bytes to both decoders.
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Thread, &[0x7E, 0x81, 0x02]),
            0
        );
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Zigbee, &[0x7E, 0x91, 0x02]),
            0
        );
        bridge.on_usb_unmount();
        assert!(!bridge.is_host_connected(HostPort::Thread));
        assert!(!bridge.is_host_connected(HostPort::Zigbee));
        assert_eq!(
            bridge
                .telemetry()
                .port(HostPort::Thread)
                .soft_resets_injected,
            0
        );
        assert_eq!(
            bridge
                .telemetry()
                .port(HostPort::Zigbee)
                .soft_resets_injected,
            0
        );
        // After unmount, a fresh valid frame decodes cleanly with zero CRC/framing errors.
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Thread, &encode_frame(&[0x81, 0x02, 0xAA])),
            1
        );
        assert_eq!(bridge.telemetry().port(HostPort::Thread).crc_errors, 0);
        assert_eq!(bridge.telemetry().port(HostPort::Thread).framing_errors, 0);

        // Verify identical parity on split UsbCoreHalf.
        let (mut usb, _radio) = bridge.split();
        assert!(usb.is_host_tx_ready(HostPort::Thread, true));
        assert!(usb.is_host_tx_ready(HostPort::Zigbee, true));
        usb.set_bootloader_mode(true);
        assert!(usb.is_bootloader_mode());
        assert!(usb.is_host_tx_ready(HostPort::Thread, true));
        assert!(!usb.is_host_tx_ready(HostPort::Zigbee, true));
        usb.set_bootloader_mode(false);
        assert!(usb.is_host_tx_ready(HostPort::Zigbee, true));

        usb.on_control_line_state(HostPort::Thread, true, true);
        usb.on_control_line_state(HostPort::Zigbee, true, true);
        usb.on_usb_unmount();
        assert!(!usb.is_host_connected(HostPort::Thread));
        assert!(!usb.is_host_connected(HostPort::Zigbee));
        assert_eq!(
            usb.telemetry().port(HostPort::Thread).soft_resets_injected,
            0
        );
        assert_eq!(
            usb.telemetry().port(HostPort::Zigbee).soft_resets_injected,
            0
        );
    }
}
