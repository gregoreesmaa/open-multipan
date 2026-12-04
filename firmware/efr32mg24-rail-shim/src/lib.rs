//! `#![no_std]` Silicon Labs EFR32MG24 RAIL + CRYPTOACC BSP shim for `open-multipan`.
//!
//! Provides two hardware-backed implementations:
//! - [`Efr32RailHal`]: implements [`multipan_rcp::RadioHal`] over the C ABI in
//!   `include/rail_hal_shim.h` (`src/rail_hal_shim.c`), including atomic
//!   hardware CCA/CSMA-CA (`RAIL_StartCcaCsmaTx`), 64-bit extended `RAIL_GetTime`,
//!   and asynchronous DMA TX completion polling.
//! - [`Efr32CryptoAccAes`]: implements [`ieee802154_core::aes_ccm::Aes128BlockCipher`]
//!   over the EFR32MG24 CRYPTOACC / Secure Element (`sl_se_aes_crypt_ecb`),
//!   offloading Thread 2015 Enh-Ack CCM\* encryption inside the 152 us CPU budget.
//!
//! Also provides `extern "C"` ISR trampolines ([`rail_isr_callbacks`]) that wire
//! RAIL `BCMATCH` (`on_header_prefix`), RX EOF (`on_frame_received`), and RX abort
//! (`on_rx_abort`) interrupts directly into [`multipan_rcp::MultipanRcp`].

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::c_void;
use core::ptr;
use core::slice;
use core::sync::atomic::{compiler_fence, Ordering};

use ieee802154_core::aes_ccm::Aes128BlockCipher;
use multipan_rcp::{CsmaParams, HalError, MultipanRcp, RadioHal, RxOutcome};

// ---------------------------------------------------------------------------
// Raw C ABI matching `include/rail_hal_shim.h`
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RailHalStatus {
    Ok = 0,
    ChannelBusy = 1,
    RadioBusy = 2,
    TxDeadlineMissed = 3,
    FrameTooLong = 4,
    RadioDisabled = 5,
    HardwareFault = 6,
}

impl RailHalStatus {
    #[inline]
    fn into_result(self) -> Result<(), HalError> {
        match self {
            Self::Ok => Ok(()),
            Self::ChannelBusy => Err(HalError::ChannelBusy),
            Self::RadioBusy => Err(HalError::RadioBusy),
            Self::TxDeadlineMissed => Err(HalError::TxDeadlineMissed),
            Self::FrameTooLong => Err(HalError::FrameTooLong),
            Self::RadioDisabled => Err(HalError::RadioDisabled),
            Self::HardwareFault => Err(HalError::HardwareFault),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RailHalTxPoll {
    InFlight = 0,
    CompleteOk = 1,
    CompleteChannelBusy = 2,
    CompleteFault = 3,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RailHalCsma {
    pub max_backoffs: u8,
    pub min_be: u8,
    pub max_be: u8,
    pub cca_enabled: bool,
}

impl From<CsmaParams> for RailHalCsma {
    #[inline]
    fn from(p: CsmaParams) -> Self {
        Self {
            max_backoffs: p.max_backoffs,
            min_be: p.min_be,
            max_be: p.max_be,
            cca_enabled: p.cca_enabled,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RailHalRxCallbacks {
    pub on_rx_frame_start: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub on_header_prefix: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            prefix: *const u8,
            prefix_len: usize,
            rx_start_us: u64,
            phr_psdu_len: u8,
        ),
    >,
    pub on_frame_received: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            psdu: *const u8,
            psdu_len: usize,
            rx_end_us: u64,
            rssi_dbm: i8,
            lqi: u8,
        ),
    >,
    pub on_rx_abort: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub ctx: *mut c_void,
}

extern "C" {
    fn rail_hal_init(
        callbacks: *const RailHalRxCallbacks,
        initial_channel: u8,
        initial_tx_power_dbm: i8,
    ) -> RailHalStatus;
    fn rail_hal_now_us() -> u64;
    fn rail_hal_set_channel(channel: u8);
    fn rail_hal_set_tx_power(dbm: i8);
    fn rail_hal_cca_clear() -> bool;
    fn rail_hal_transmit_immediate(frame: *const u8, len: usize) -> RailHalStatus;
    fn rail_hal_transmit_at(tx_time_us: u64, frame: *const u8, len: usize) -> RailHalStatus;
    fn rail_hal_transmit_with_cca(
        has_tx_time: bool,
        tx_time_us: u64,
        frame: *const u8,
        len: usize,
        csma: *const RailHalCsma,
    ) -> RailHalStatus;
    fn rail_hal_on_rx_frame_start();
    fn rail_hal_on_rx_frame_end();
    fn rail_hal_poll_tx_complete() -> RailHalTxPoll;

    fn efr32_cryptoacc_aes128_ecb_encrypt_blocks(
        key: *const u8,
        blocks: *mut u8,
        num_blocks: usize,
    ) -> RailHalStatus;
}

// ---------------------------------------------------------------------------
// Efr32RailHal: `multipan_rcp::RadioHal` over RAIL 2.x C shim
// ---------------------------------------------------------------------------

/// Singleton handle to the EFR32MG24 IEEE 802.15.4 RAIL transceiver.
///
/// Construct via [`Efr32RailHal::init`] once during board startup, after which
/// ownership is moved into [`MultipanRcp::new`].
pub struct Efr32RailHal {
    _private: (),
}

impl Efr32RailHal {
    /// Initializes RAIL in promiscuous IEEE 802.15.4 2.4 GHz mode with
    /// hardware auto-ACK disabled and registers `callbacks` for radio ISRs.
    ///
    /// # Safety
    ///
    /// - Must be called at most once before any other `Efr32RailHal` methods.
    /// - `callbacks.ctx` must remain valid and properly synchronized with the
    ///   main loop for the entire lifetime of the radio ISR.
    pub unsafe fn init(
        callbacks: &RailHalRxCallbacks,
        initial_channel: u8,
        initial_tx_power_dbm: i8,
    ) -> Result<Self, HalError> {
        // SAFETY: Caller guarantees single initialization and valid callback context.
        let st = unsafe { rail_hal_init(callbacks, initial_channel, initial_tx_power_dbm) };
        st.into_result()?;
        Ok(Self { _private: () })
    }
}

impl RadioHal for Efr32RailHal {
    #[inline]
    fn now_us(&self) -> u64 {
        // SAFETY: `rail_hal_now_us` uses an IRQ-safe critical section internally.
        unsafe { rail_hal_now_us() }
    }

    #[inline]
    fn set_channel(&mut self, channel: u8) {
        // SAFETY: Exclusive `&mut self` ensures single-owner radio register access.
        unsafe { rail_hal_set_channel(channel) };
    }

    #[inline]
    fn set_tx_power(&mut self, dbm: i8) {
        // SAFETY: Exclusive `&mut self` ensures single-owner radio register access.
        unsafe { rail_hal_set_tx_power(dbm) };
    }

    #[inline]
    fn cca_clear(&mut self) -> bool {
        // SAFETY: Exclusive `&mut self` ensures single-owner radio access.
        unsafe { rail_hal_cca_clear() }
    }

    #[inline]
    fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
        // SAFETY: `frame.as_ptr()` is valid for `frame.len()` bytes for the call duration.
        unsafe { rail_hal_transmit_immediate(frame.as_ptr(), frame.len()) }.into_result()
    }

    #[inline]
    fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
        // SAFETY: `frame.as_ptr()` is valid for `frame.len()` bytes for the call duration.
        unsafe { rail_hal_transmit_at(tx_time_us, frame.as_ptr(), frame.len()) }.into_result()
    }

    /// Overrides the default split `cca_clear` + `transmit_*` path with atomic
    /// hardware `RAIL_StartCcaCsmaTx` / `RAIL_StartScheduledCcaCsmaTx`.
    #[inline]
    fn transmit_with_cca(
        &mut self,
        tx_time_us: Option<u64>,
        frame: &[u8],
        csma: CsmaParams,
    ) -> Result<(), HalError> {
        let raw_csma = RailHalCsma::from(csma);
        let (has_ts, ts) = match tx_time_us {
            Some(t) => (true, t),
            None => (false, 0),
        };
        // SAFETY: `frame` and `raw_csma` are valid for the duration of the FFI call.
        unsafe {
            rail_hal_transmit_with_cca(has_ts, ts, frame.as_ptr(), frame.len(), &raw_csma)
        }
        .into_result()
    }

    #[inline]
    fn on_rx_frame_start(&mut self) {
        // SAFETY: Called from radio ISR lifecycle hook.
        unsafe { rail_hal_on_rx_frame_start() };
    }

    #[inline]
    fn on_rx_frame_end(&mut self) {
        // SAFETY: Called from radio ISR lifecycle hook.
        unsafe { rail_hal_on_rx_frame_end() };
    }

    #[inline]
    fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
        // SAFETY: Single-owner non-blocking status read.
        match unsafe { rail_hal_poll_tx_complete() } {
            RailHalTxPoll::InFlight => None,
            RailHalTxPoll::CompleteOk => Some(Ok(())),
            RailHalTxPoll::CompleteChannelBusy => Some(Err(HalError::ChannelBusy)),
            RailHalTxPoll::CompleteFault => Some(Err(HalError::HardwareFault)),
        }
    }
}

// ---------------------------------------------------------------------------
// Efr32CryptoAccAes: `Aes128BlockCipher` over EFR32MG24 CRYPTOACC / SE
// ---------------------------------------------------------------------------

/// Hardware-accelerated AES-128-ECB block cipher backed by the EFR32MG24
/// CRYPTOACC / Secure Element (`sl_se_aes_crypt_ecb`).
///
/// Key material is scrubbed with volatile writes on [`Drop`].
pub struct Efr32CryptoAccAes {
    key: [u8; 16],
}

impl Efr32CryptoAccAes {
    /// Creates a new CRYPTOACC AES-128 cipher handle holding a copy of `key`.
    #[inline]
    pub const fn new(key: &[u8; 16]) -> Self {
        Self { key: *key }
    }
}

impl Drop for Efr32CryptoAccAes {
    fn drop(&mut self) {
        for byte in &mut self.key {
            // SAFETY: `byte` is a valid, aligned mutable reference to owned memory.
            unsafe { ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Aes128BlockCipher for Efr32CryptoAccAes {
    #[inline]
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        // SAFETY: `self.key` is 16 bytes and `block` is 16 bytes (1 block).
        let st = unsafe {
            efr32_cryptoacc_aes128_ecb_encrypt_blocks(self.key.as_ptr(), block.as_mut_ptr(), 1)
        };
        debug_assert_eq!(st, RailHalStatus::Ok, "CRYPTOACC AES-128-ECB fault");
    }

    /// Batches both independent CCM* blocks (`B_0` + `A_0`, or `CBC` + `CTR`)
    /// into a single 32-byte CRYPTOACC/SE ECB call to halve per-call overhead.
    #[inline]
    fn encrypt_two_blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        let mut pair = [0u8; 32];
        pair[..16].copy_from_slice(b0);
        pair[16..].copy_from_slice(b1);

        // SAFETY: `self.key` is 16 bytes and `pair` is 32 bytes (2 contiguous blocks).
        let st = unsafe {
            efr32_cryptoacc_aes128_ecb_encrypt_blocks(self.key.as_ptr(), pair.as_mut_ptr(), 2)
        };
        debug_assert_eq!(st, RailHalStatus::Ok, "CRYPTOACC batched AES-128-ECB fault");

        b0.copy_from_slice(&pair[..16]);
        b1.copy_from_slice(&pair[16..]);

        // Scrub transient stack buffer holding intermediate CBC/keystream blocks.
        for byte in &mut pair {
            // SAFETY: `byte` is a valid mutable reference to local stack memory.
            unsafe { ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// RAIL ISR -> MultipanRcp<Efr32RailHal> wiring helpers
// ---------------------------------------------------------------------------

/// Context passed through [`RailHalRxCallbacks::ctx`] to dispatch RAIL radio
/// interrupts directly into [`MultipanRcp<Efr32RailHal>`].
///
/// The board application must synchronize access to `rcp` between the RAIL ISR
/// and the main Spinel/TX loop (e.g., via `cortex_m::interrupt::free`, RTIC
/// priority ceiling lock, or a single-owner critical section).
pub struct RailIsrContext<'a> {
    pub rcp: &'a mut MultipanRcp<Efr32RailHal>,
    /// Callback invoked with each completed Spinel `PROP_STREAM_RAW` RX packet
    /// to push it into the UART/SPI DMA TX ring toward the ESP32-S3 bridge.
    pub on_rx_outcome: fn(&RxOutcome),
}

/// Builds a [`RailHalRxCallbacks`] table bound to `ctx`.
///
/// # Safety
///
/// `ctx` must remain pinned and exclusively synchronized with main-loop access
/// to `ctx.rcp` for as long as RAIL interrupts are enabled.
pub unsafe fn rail_isr_callbacks(ctx: *mut RailIsrContext<'_>) -> RailHalRxCallbacks {
    RailHalRxCallbacks {
        on_rx_frame_start: Some(trampoline_rx_start),
        on_header_prefix: Some(trampoline_header_prefix),
        on_frame_received: Some(trampoline_frame_received),
        on_rx_abort: Some(trampoline_rx_abort),
        ctx: ctx.cast::<c_void>(),
    }
}

unsafe extern "C" fn trampoline_rx_start(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: Caller of `rail_isr_callbacks` guarantees `ctx` is a valid `RailIsrContext`.
    let isr = unsafe { &mut *ctx.cast::<RailIsrContext<'_>>() };
    isr.rcp.hal_mut().on_rx_frame_start();
}

unsafe extern "C" fn trampoline_header_prefix(
    ctx: *mut c_void,
    prefix: *const u8,
    prefix_len: usize,
    rx_start_us: u64,
    phr_psdu_len: u8,
) {
    if ctx.is_null() || prefix.is_null() || prefix_len == 0 {
        return;
    }
    // SAFETY: RAIL shim passes a valid prefix slice for the duration of the ISR callback.
    let isr = unsafe { &mut *ctx.cast::<RailIsrContext<'_>>() };
    let bytes = unsafe { slice::from_raw_parts(prefix, prefix_len) };
    let _ = isr
        .rcp
        .on_header_prefix(bytes, rx_start_us, Some(phr_psdu_len as usize));
}

unsafe extern "C" fn trampoline_frame_received(
    ctx: *mut c_void,
    psdu: *const u8,
    psdu_len: usize,
    rx_end_us: u64,
    _rssi_dbm: i8,
    _lqi: u8,
) {
    if ctx.is_null() || psdu.is_null() || psdu_len == 0 {
        return;
    }
    // SAFETY: RAIL shim passes a valid PSDU slice (including 2-byte FCS) for this ISR.
    let isr = unsafe { &mut *ctx.cast::<RailIsrContext<'_>>() };
    let bytes = unsafe { slice::from_raw_parts(psdu, psdu_len) };
    let outcome = isr.rcp.on_frame_received(bytes, rx_end_us);
    isr.rcp.hal_mut().on_rx_frame_end();
    (isr.on_rx_outcome)(&outcome);
}

unsafe extern "C" fn trampoline_rx_abort(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `ctx` is a valid `RailIsrContext`.
    let isr = unsafe { &mut *ctx.cast::<RailIsrContext<'_>>() };
    isr.rcp.on_rx_abort();
    isr.rcp.hal_mut().on_rx_frame_end();
}
