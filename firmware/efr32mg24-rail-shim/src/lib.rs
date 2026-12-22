// SPDX-License-Identifier: MIT OR Apache-2.0
//! `#![no_std]` Silicon Labs EFR32MG24 RAIL + CRYPTOACC BSP shim for `open-multipan`.
//!
//! Provides two hardware-backed implementations:
//! - [`Efr32RailHal`]: implements [`multipan_rcp::RadioHal`] over the C ABI in
//!   `include/rail_hal_shim.h` (`src/rail_hal_shim.c`), including atomic
//!   hardware CCA/CSMA-CA (`RAIL_StartCcaCsmaTx`), 64-bit extended `RAIL_GetTime`,
//!   and asynchronous DMA TX completion polling.
//! - [`Efr32CryptoAccAes`]: implements [`ieee802154_core::aes_ccm::Aes128BlockCipher`]
//!   over the EFR32MG24 direct-MMIO RADIOAES (`sli_aes_crypt_ecb_radio`),
//!   offloading Thread 2015 Enh-Ack CCM\* encryption inside the 152 us CPU budget.
//!
//! Also provides `extern "C"` ISR trampolines ([`rail_isr_callbacks`]) that wire
//! RAIL `BCMATCH` (`on_header_prefix`), RX EOF (`on_frame_received`), and RX abort
//! (`on_rx_abort`) interrupts directly into [`multipan_rcp::MultipanRcp`].

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;
use core::slice;
use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use ieee802154_core::aes_ccm::{Aes128, Aes128BlockCipher, KeyedAes128Cipher, SecurityLevel};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_hdlc, HdlcDecoder, Iid, SpinelCmd, SpinelProp,
};
use multipan_rcp::{
    CsmaParams, HalError, MultipanRcp, PendingEnergySample, PollTxSplitOutcome, RadioHal,
    RailDiagCounters, RxOutcome, SpinelDispatchOutcome, SpinelPacket, TxPollOutcome,
    MAX_SPINEL_PACKET_LEN, SPINEL_STATUS_CCA_FAILURE,
};

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    #[cfg(target_arch = "arm")]
    {
        // Trigger a clean Cortex-M33 system reset via SCB->AIRCR
        // (VECTKEY = 0x05FA, SYSRESETREQ = bit 2 -> 0x05FA_0004) so a
        // transient fault recovers in <20 ms instead of wedging the dongle.
        const SCB_AIRCR: *mut u32 = 0xE000_ED0C as *mut u32;
        const AIRCR_SYSRESETREQ: u32 = 0x05FA_0004;
        // SAFETY: Writing VECTKEY + SYSRESETREQ to SCB->AIRCR in privileged
        // Cortex-M33 mode initiates an immediate NVIC system reset.
        unsafe {
            core::arch::asm!("cpsid i", "dsb", options(nomem, nostack, preserves_flags));
            ptr::write_volatile(SCB_AIRCR, AIRCR_SYSRESETREQ);
            core::arch::asm!("dsb", options(nomem, nostack, preserves_flags));
        }
    }
    loop {
        core::hint::spin_loop();
    }
}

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
    CompletePreempted = 4,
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RailHalDiagCounters {
    pub enh_ack_preempt_count: u32,
    pub enh_ack_late_fallback_count: u32,
    pub rx_watchdog_reset_count: u32,
    pub rx_fifo_overflow_count: u32,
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
    fn rail_hal_get_eui64() -> u64;
    fn rail_hal_now_us() -> u64;
    fn rail_hal_set_channel(channel: u8) -> bool;
    fn rail_hal_set_tx_power(dbm: i8);
    fn rail_hal_set_cca_threshold(dbm: i8);
    fn rail_hal_get_rssi_dbm() -> i8;
    fn rail_hal_sample_energy_dbm(channel: u8, duration_us: u32) -> i8;
    fn rail_hal_abort_tx();
    fn rail_hal_is_radio_tx_busy() -> bool;
    fn rail_hal_has_unconsumed_tx_error() -> bool;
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
    fn rail_hal_needs_tx_poll() -> bool;
    fn rail_hal_poll_tx_complete() -> RailHalTxPoll;
    fn rail_hal_service_calibration(allow_cal: bool);
    fn rail_hal_service_rx_watchdog();
    fn rail_hal_get_diag_counters(out: *mut RailHalDiagCounters);

    fn efr32_cryptoacc_aes128_ecb_encrypt_blocks(
        key: *const u8,
        blocks: *mut u8,
        num_blocks: usize,
    ) -> RailHalStatus;

    fn efr32_radioaes_ccm_star_encrypt(
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: u32,
        payload: *mut u8,
        payload_len: u32,
        mic_out: *mut u8,
        mic_len: u8,
    ) -> i32;
}

#[cfg(target_arch = "arm")]
extern "C" {
    fn zbt2_get_eusart_rxof_count() -> u32;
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

static LAST_TX_POLL: AtomicU8 = AtomicU8::new(RailHalTxPoll::InFlight as u8);

impl RadioHal for Efr32RailHal {
    /// EFR32MG24 RAIL validates RX CRC-16 in hardware (`RAIL_RX_PACKET_READY_SUCCESS`)
    /// and strips/appends TX CRC-16 in hardware (`load_tx_fifo` strips the 2 trailing bytes).
    const HW_FCS: bool = true;
    /// RAIL executes the full IEEE 802.15.4 CSMA-CA backoff sequence in hardware.
    const HW_CSMA_BACKOFF: bool = true;
    /// RAIL TX operations complete asynchronously via `RAIL_EVENT_TX_*` ISRs.
    const ASYNC_TX: bool = true;

    #[inline]
    fn now_us(&self) -> u64 {
        // SAFETY: `rail_hal_now_us` uses an IRQ-safe critical section internally.
        unsafe { rail_hal_now_us() }
    }

    #[inline]
    fn set_channel(&mut self, channel: u8) {
        // SAFETY: Exclusive `&mut self` ensures single-owner radio register access.
        let changed = unsafe { rail_hal_set_channel(channel) };
        if changed {
            RX_IN_PROGRESS.store(false, Ordering::Release);
        }
    }

    #[inline]
    fn set_tx_power(&mut self, dbm: i8) {
        // SAFETY: Exclusive `&mut self` ensures single-owner radio register access.
        unsafe { rail_hal_set_tx_power(dbm) };
    }

    #[inline]
    fn ambient_rssi_dbm(&self) -> i8 {
        // SAFETY: `rail_hal_get_rssi_dbm` is a non-blocking RAIL_GetRssi(false) read.
        unsafe { rail_hal_get_rssi_dbm() }
    }

    #[inline]
    fn sample_energy_dbm(&mut self, channel: u8, duration_us: u32) -> i8 {
        // SAFETY: Exclusive `&mut self` ensures single-owner radio state access.
        unsafe { rail_hal_sample_energy_dbm(channel, duration_us) }
    }

    #[inline]
    fn rx_sensitivity_dbm(&self) -> i8 {
        -105
    }

    #[inline]
    fn set_cca_threshold(&mut self, dbm: i8) -> Result<(), HalError> {
        // SAFETY: Exclusive `&mut self` ensures single-owner radio state access.
        unsafe { rail_hal_set_cca_threshold(dbm) };
        Ok(())
    }

    #[inline]
    fn abort_tx(&mut self) {
        // Found on real ZBT-2 hardware (2026-12-05): Clear any latched pre-reset
        // completion in `LAST_TX_POLL` so stale completions can never leak into
        // the first post-reset TX.
        LAST_TX_POLL.store(RailHalTxPoll::InFlight as u8, Ordering::Release);
        // SAFETY: Exclusive `&mut self` and internal atomic critical section in C shim.
        unsafe { rail_hal_abort_tx() };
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
        unsafe { rail_hal_transmit_with_cca(has_ts, ts, frame.as_ptr(), frame.len(), &raw_csma) }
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
        let latched = LAST_TX_POLL.swap(RailHalTxPoll::InFlight as u8, Ordering::AcqRel);
        if latched == RailHalTxPoll::CompleteOk as u8 {
            return Some(Ok(()));
        }
        if latched == RailHalTxPoll::CompleteChannelBusy as u8 {
            return Some(Err(HalError::ChannelBusy));
        }
        if latched == RailHalTxPoll::CompleteFault as u8 {
            return Some(Err(HalError::HardwareFault));
        }
        if latched == RailHalTxPoll::CompletePreempted as u8 {
            return Some(Err(HalError::RadioBusy));
        }
        None
    }

    #[inline]
    fn is_tx_in_flight(&self) -> bool {
        let latched = LAST_TX_POLL.load(Ordering::Acquire);
        let has_latched_err =
            latched != RailHalTxPoll::InFlight as u8 && latched != RailHalTxPoll::CompleteOk as u8;
        // SAFETY: All C shim helpers read volatile TX state atomically.
        has_latched_err
            || unsafe { rail_hal_is_radio_tx_busy() || rail_hal_has_unconsumed_tx_error() }
    }

    #[inline]
    fn diag_counters(&self) -> RailDiagCounters {
        let mut c = RailHalDiagCounters::default();
        // SAFETY: `c` is a valid aligned struct; the C shim snapshots counters atomically.
        unsafe { rail_hal_get_diag_counters(&mut c) };
        #[cfg(target_arch = "arm")]
        // SAFETY: `zbt2_get_eusart_rxof_count` reads a volatile `uint32_t` counter.
        let eusart_rxof_count = unsafe { zbt2_get_eusart_rxof_count() };
        #[cfg(not(target_arch = "arm"))]
        let eusart_rxof_count = 0;
        RailDiagCounters {
            enh_ack_preempt_count: c.enh_ack_preempt_count,
            enh_ack_late_fallback_count: c.enh_ack_late_fallback_count,
            rx_watchdog_reset_count: c.rx_watchdog_reset_count,
            rx_fifo_overflow_count: c.rx_fifo_overflow_count,
            eusart_rxof_count,
        }
    }
}

// ---------------------------------------------------------------------------
// Efr32CryptoAccAes: `Aes128BlockCipher` over EFR32MG24 CRYPTOACC / SE
// ---------------------------------------------------------------------------

/// Hardware-accelerated AES-128-ECB block cipher backed by the EFR32MG24
/// direct-MMIO RADIOAES (`sli_aes_crypt_ecb_radio`).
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

impl KeyedAes128Cipher for Efr32CryptoAccAes {
    #[inline]
    fn from_key(key: &[u8; 16]) -> Self {
        Self::new(key)
    }
}

impl Aes128BlockCipher for Efr32CryptoAccAes {
    #[inline]
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        // SAFETY: `self.key` is 16 bytes and `block` is 16 bytes (1 block).
        let st = unsafe {
            efr32_cryptoacc_aes128_ecb_encrypt_blocks(self.key.as_ptr(), block.as_mut_ptr(), 1)
        };
        if st != RailHalStatus::Ok {
            // Never leave plaintext unmodified if hardware RADIOAES fails;
            // fall back to software AES-128 so encryption/MIC still succeeds.
            let sw = Aes128::new(&self.key);
            sw.encrypt_block(block);
        }
    }

    #[inline]
    fn ccm_star_encrypt_hw(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        mic_out: &mut [u8],
        sec_level: SecurityLevel,
    ) -> bool {
        let mic_len = sec_level.mic_len();
        // `sli_ccm_zigbee` accelerates authenticated+encrypted levels and auth-only
        // with empty payload (Thread 2015 Enh-Ack). Fall back to ECB for Enc-only
        // (`mic_len == 0`) or auth-only with non-empty payload.
        if mic_len == 0
            || mic_out.len() < mic_len
            || (!sec_level.is_encrypted() && !payload.is_empty())
        {
            return false;
        }
        // SAFETY: All slices are valid for their lengths for the duration of the FFI call.
        let rc = unsafe {
            efr32_radioaes_ccm_star_encrypt(
                self.key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len() as u32,
                payload.as_mut_ptr(),
                payload.len() as u32,
                mic_out.as_mut_ptr(),
                mic_len as u8,
            )
        };
        rc == 0
    }
}

// ---------------------------------------------------------------------------
// RAIL ISR -> MultipanRcp<Efr32RailHal> wiring helpers
// ---------------------------------------------------------------------------

/// Context passed through [`RailHalRxCallbacks::ctx`] to dispatch RAIL radio
/// interrupts directly into [`MultipanRcp<Efr32RailHal, Efr32CryptoAccAes>`](MultipanRcp).
///
/// The board application must synchronize access to `rcp` between the RAIL ISR
/// and the main Spinel/TX loop (e.g., via `cortex_m::interrupt::free`, RTIC
/// priority ceiling lock, or a single-owner critical section).
pub struct RailIsrContext<'a> {
    pub rcp: &'a mut MultipanRcp<Efr32RailHal, Efr32CryptoAccAes>,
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
    rssi_dbm: i8,
    lqi: u8,
) {
    if ctx.is_null() || psdu.is_null() || psdu_len == 0 {
        return;
    }
    // SAFETY: RAIL shim passes a valid PSDU slice (including 2-byte FCS) for this ISR.
    let isr = unsafe { &mut *ctx.cast::<RailIsrContext<'_>>() };
    let bytes = unsafe { slice::from_raw_parts(psdu, psdu_len) };
    let outcome = isr
        .rcp
        .on_frame_received_with_rssi(bytes, rx_end_us, rssi_dbm, lqi);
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

// ---------------------------------------------------------------------------
// Static EFR32MG24 RCP runtime & C ABI entry points for `main_zbt2.c`
// ---------------------------------------------------------------------------

/// Total capacity of the single UART TX ring (bytes).
/// Found on real ZBT-2 hardware (2026-12-05): Splitting into two independent
/// `ByteRing`s caused `open_multipan_rcp_poll_uart_tx` to interleave control
/// bytes into the middle of partially-drained HDLC RX frames! A single ring
/// with a 2048 B reserved control watermark guarantees 0 HDLC interleaving
/// while protecting control/TX-done frames from RX storms.
const UART_TX_RING_CAP: usize = 8192;

/// Maximum occupancy allowed when pushing unsolicited unicast `StreamRaw` RX frames
/// (leaves 2048 B strictly reserved for control replies and TX-done `LastStatus`).
const UART_RX_TX_WATERMARK: usize = 6144;

/// Maximum occupancy allowed when pushing unsolicited MAC broadcast (`dst_addr == 0xFFFF`)
/// `StreamRaw` RX frames (leaves 5120 B headroom for unicast RX + control/LastStatus).
const UART_BCAST_RX_WATERMARK: usize = 3072;

/// Worst-case HDLC-Lite encoded length for a `MAX_SPINEL_PACKET_LEN` Spinel frame:
/// opening flag (1) + escaped payload (`2 * MAX_SPINEL_PACKET_LEN`) + escaped FCS-16 (4)
/// + closing flag (1) + 2 B margin.
const MAX_HDLC_ENCODED_FRAME_LEN: usize = 2 * MAX_SPINEL_PACKET_LEN + 8;

/// Default Spinel `SPINEL_STATUS_RESET_POWER_ON` (`112`) for legacy `open_multipan_rcp_init()`.
const SPINEL_STATUS_RESET_POWER_ON: u8 = 112;

/// Internal `Sync` wrapper for single-core Cortex-M33 static state synchronized
/// via PRIMASK critical sections.
struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: Access to static `SyncCell` instances is serialized via
// `with_critical_section` (disabling Cortex-M33 IRQs via PRIMASK) or restricted
// to the single main-loop UART RX context.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    #[inline]
    fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Fixed-capacity FIFO byte ring for UART HDLC-Lite framing.
struct ByteRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const N: usize> ByteRing<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    #[inline]
    const fn free_space(&self) -> usize {
        N - self.len
    }

    /// Appends a pre-encoded byte slice into `self.buf` using at most two
    /// contiguous `copy_from_slice` copies, returning `false` without mutating
    /// the ring if insufficient space remains.
    fn push_raw_slice(&mut self, data: &[u8]) -> bool {
        let count = data.len();
        if count == 0 {
            return true;
        }
        if count > N - self.len {
            return false;
        }
        let first = (N - self.tail).min(count);
        self.buf[self.tail..self.tail + first].copy_from_slice(&data[..first]);
        let second = count - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&data[first..]);
        }
        self.tail = (self.tail + count) % N;
        self.len += count;
        true
    }

    /// Returns a contiguous readable slice starting at `self.head` without
    /// advancing `self.head` or decrementing `self.len`, so `free_space()`
    /// continues to protect in-flight DMA bytes from being overwritten.
    #[inline]
    fn peek_contiguous(&self) -> &[u8] {
        if self.len == 0 {
            return &[];
        }
        let contig = (N - self.head).min(self.len);
        &self.buf[self.head..self.head + contig]
    }

    /// Advances `self.head` by `n` (clamped to `self.len`) after a zero-copy
    /// DMA transfer of a previously peeked slice has completed.
    #[inline]
    fn consume(&mut self, n: usize) {
        let count = n.min(self.len);
        self.head = (self.head + count) % N;
        self.len -= count;
    }

    /// Drains up to `out.len()` bytes into `out`, returning the number of bytes copied.
    fn pop_slice(&mut self, out: &mut [u8]) -> usize {
        let count = self.len.min(out.len());
        if count == 0 {
            return 0;
        }
        let first = (N - self.head).min(count);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let second = count - first;
        if second > 0 {
            out[first..count].copy_from_slice(&self.buf[..second]);
        }
        self.head = (self.head + count) % N;
        self.len -= count;
        count
    }
}

/// Power-of-two capacity of the lock-free ISR -> thread-mode RX Spinel SPSC ring
/// (32 slots * ~196 B = ~6.3 KB SRAM).
const RX_SPINEL_RING_CAP: usize = 32;
const RX_SPINEL_RING_MASK: usize = RX_SPINEL_RING_CAP - 1;
/// Number of trailing slots in `RX_SPINEL_RING` reserved exclusively for unicast RX
/// so MAC broadcast storms cannot starve unicast replies.
const RX_SPINEL_UNICAST_RESERVE: usize = 4;

/// Classifies whether an IEEE 802.15.4 PSDU carries a 16-bit short destination
/// address of `0xFFFF` (MAC broadcast).
#[inline]
fn is_mac_broadcast_psdu(psdu: &[u8]) -> bool {
    if psdu.len() < 4 {
        return false;
    }
    let fcf = u16::from_le_bytes([psdu[0], psdu[1]]);
    let dst_mode = (fcf >> 10) & 0x03;
    if dst_mode != 0b10 {
        return false;
    }
    let frame_ver = (fcf >> 12) & 0x03;
    let src_mode = (fcf >> 14) & 0x03;
    let pan_id_comp = (fcf & 0x0040) != 0;
    let seq_suppressed = frame_ver == 2 && (fcf & 0x0100) != 0;

    let mut off: usize = 2;
    if !seq_suppressed {
        off += 1;
    }
    // IEEE 802.15.4-2003/2006: Dst PAN ID is always present when dst_mode != 0.
    // IEEE 802.15.4-2015 Table 7-2: when dst_mode == Short (0b10), Dst PAN ID is
    // present unless (src_mode == None && pan_id_comp == true).
    let dst_pan_present = if frame_ver == 2 {
        !(src_mode == 0 && pan_id_comp)
    } else {
        true
    };
    if dst_pan_present {
        off += 2;
    }
    if off + 2 > psdu.len() {
        return false;
    }
    u16::from_le_bytes([psdu[off], psdu[off + 1]]) == 0xFFFF
}

/// Minimum interval (us) between idle/waiting `poll_tx_with_spinel()` passes when
/// no new TX completion, RX frame, RX abort, or UART command has arrived.
/// Cuts thread-mode critical-section hammering while preserving sub-100 us wakeup
/// accuracy for 320 us backoff slots and 1.05 ms / 4 ms ACK waits.
const TX_POLL_THROTTLE_US: u32 = 100;

#[derive(Clone, Copy)]
struct RxSpinelEntry {
    pkt: SpinelPacket,
    is_bcast: bool,
}

/// Lock-free single-producer (RAIL ISR) / single-consumer (thread-mode `open_multipan_rcp_tick`)
/// ring buffer decoupling raw RX `SpinelPacket` capture from HDLC-Lite FCS-16 + escaping.
struct RxSpinelRing {
    slots: [UnsafeCell<MaybeUninit<RxSpinelEntry>>; RX_SPINEL_RING_CAP],
    head: AtomicUsize,
    tail: AtomicUsize,
}

// SAFETY: Single producer (non-reentrant RAIL RX ISR) writes only to `slots[tail & MASK]`
// before releasing `tail`; single consumer (main-loop `open_multipan_rcp_tick`) reads only
// from `slots[head & MASK]` after acquiring `tail` and before releasing `head`.
unsafe impl Sync for RxSpinelRing {}

impl RxSpinelRing {
    const fn new() -> Self {
        Self {
            slots: [const { UnsafeCell::new(MaybeUninit::uninit()) }; RX_SPINEL_RING_CAP],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn clear(&self) {
        self.head.store(0, Ordering::Release);
        self.tail.store(0, Ordering::Release);
    }

    /// Producer-only (RAIL ISR): pushes `pkt` without locking or HDLC encoding.
    /// Drops MAC broadcast frames once only `RX_SPINEL_UNICAST_RESERVE` slots remain.
    #[inline]
    fn push(&self, pkt: &SpinelPacket, is_bcast: bool) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let used = tail.wrapping_sub(head);
        if used >= RX_SPINEL_RING_CAP {
            return false;
        }
        if is_bcast && used >= RX_SPINEL_RING_CAP - RX_SPINEL_UNICAST_RESERVE {
            return false;
        }
        // SAFETY: `tail & MASK` is exclusively owned by the producer while
        // `tail.wrapping_sub(head) < RX_SPINEL_RING_CAP`.
        unsafe {
            (*self.slots[tail & RX_SPINEL_RING_MASK].get()).write(RxSpinelEntry {
                pkt: *pkt,
                is_bcast,
            });
        }
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Consumer-only (thread mode): pops the oldest queued RX `RxSpinelEntry`.
    #[inline]
    fn pop(&self) -> Option<RxSpinelEntry> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        // SAFETY: `head & MASK` was initialized by the producer prior to the
        // `Release` store on `tail` synchronized by our `Acquire` load above.
        let entry = unsafe { (*self.slots[head & RX_SPINEL_RING_MASK].get()).assume_init_read() };
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(entry)
    }
}

/// Thread-mode-only cached software `Aes128` key schedule (1 slot per IID:
/// slot 0 = `Iid::Thread`, slot 1 = `Iid::Zigbee`).
///
/// Eliminates 10-round AES key expansion on 99.99% of secured host TX frames
/// while keeping 0 us ISR blackout and scrubbing key material with volatile
/// writes on key rotation, clear, and drop.
struct CachedSwAes {
    key: [u8; 16],
    cipher: Aes128,
}

impl CachedSwAes {
    #[inline]
    fn new(key: &[u8; 16]) -> Self {
        Self {
            key: *key,
            cipher: Aes128::new(key),
        }
    }

    #[inline]
    fn matches_key(&self, key: &[u8; 16]) -> bool {
        let mut diff = 0u8;
        for (&a, &b) in self.key.iter().zip(key.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Drop for CachedSwAes {
    fn drop(&mut self) {
        for byte in &mut self.key {
            // SAFETY: `byte` is a valid, aligned mutable reference to owned memory.
            unsafe { ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

struct SwAesKeyCache {
    slots: [Option<CachedSwAes>; 2],
    #[cfg(test)]
    expansions: usize,
}

impl SwAesKeyCache {
    const fn new() -> Self {
        Self {
            slots: [None, None],
            #[cfg(test)]
            expansions: 0,
        }
    }

    #[inline]
    fn slot_index(iid: Iid) -> usize {
        match iid {
            Iid::Thread => 0,
            _ => 1,
        }
    }

    /// Drops and zeroizes all cached keys and expanded round-key schedules.
    fn clear(&mut self) {
        self.slots[0] = None;
        self.slots[1] = None;
        #[cfg(test)]
        {
            self.expansions = 0;
        }
    }

    /// Drops and zeroizes the cached key and expanded round-key schedule for `iid`.
    fn clear_iid(&mut self, iid: Iid) {
        let idx = Self::slot_index(iid);
        self.slots[idx] = None;
    }

    /// Returns the cached `Aes128` for `(iid, key)`, expanding (and zeroizing
    /// any previous key) only on cache miss or key rotation.
    fn get_or_expand(&mut self, iid: Iid, key: &[u8; 16]) -> &Aes128 {
        let idx = Self::slot_index(iid);
        let hit = self.slots[idx]
            .as_ref()
            .is_some_and(|entry| entry.matches_key(key));
        if !hit {
            // Drop old entry first so previous key material is zeroized immediately.
            self.slots[idx] = None;
            #[cfg(test)]
            {
                self.expansions += 1;
            }
            return &self.slots[idx].insert(CachedSwAes::new(key)).cipher;
        }
        &self.slots[idx]
            .get_or_insert_with(|| CachedSwAes::new(key))
            .cipher
    }
}

static RCP_INITIALIZED: AtomicBool = AtomicBool::new(false);
static RCP_STATE: SyncCell<MaybeUninit<MultipanRcp<Efr32RailHal, Efr32CryptoAccAes>>> =
    SyncCell::new(MaybeUninit::uninit());
static HDLC_RX_DECODER: SyncCell<MaybeUninit<HdlcDecoder<512>>> =
    SyncCell::new(MaybeUninit::uninit());
static SW_AES_CACHE: SyncCell<SwAesKeyCache> = SyncCell::new(SwAesKeyCache::new());
static UART_TX_RING: SyncCell<ByteRing<UART_TX_RING_CAP>> = SyncCell::new(ByteRing::new());
static RX_SPINEL_RING: RxSpinelRing = RxSpinelRing::new();
static UART_TX_NON_EMPTY: AtomicBool = AtomicBool::new(false);
static HAS_PENDING_ACK_WAIT: AtomicBool = AtomicBool::new(false);
static HAS_PENDING_TX_DONE: AtomicBool = AtomicBool::new(false);
static TX_POLL_NEEDED: AtomicBool = AtomicBool::new(false);
static TX_POLL_THROTTLED: AtomicBool = AtomicBool::new(false);
static NEXT_POLL_DUE_US: AtomicU32 = AtomicU32::new(0);
static RX_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Monotonic drop counters always tracked in firmware.
static RX_SPINEL_RING_DROPS: AtomicU32 = AtomicU32::new(0);
static UART_RX_WATERMARK_DROPS: AtomicU32 = AtomicU32::new(0);
static UART_TX_RING_DROPS: AtomicU32 = AtomicU32::new(0);

#[cfg(test)]
static CRIT_SECTION_DEPTH: AtomicU32 = AtomicU32::new(0);
#[cfg(test)]
static CRIT_SECTION_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// Returns the number of RX Spinel packets dropped because `RX_SPINEL_RING` was full.
#[inline]
pub fn rx_spinel_ring_drops() -> u32 {
    RX_SPINEL_RING_DROPS.load(Ordering::Relaxed)
}

/// Returns the number of RX Spinel frames dropped at `UART_RX_TX_WATERMARK`.
#[inline]
pub fn uart_rx_watermark_drops() -> u32 {
    UART_RX_WATERMARK_DROPS.load(Ordering::Relaxed)
}

/// Returns the number of control/LastStatus frames dropped because `UART_TX_RING` was full.
#[inline]
pub fn uart_tx_ring_drops() -> u32 {
    UART_TX_RING_DROPS.load(Ordering::Relaxed)
}

/// Executes `f` inside a nested-safe Cortex-M33 `BASEPRI` critical section
/// (`BASEPRI = 1 << 4 = 0x10`, matching `CORE_ATOMIC_BASE_PRIORITY_LEVEL = 1`
/// in `open_multipan_zbt2.slcp` for 4-bit NVIC priority).
///
/// Priority-0 RAIL internal timer/CSMA interrupts (`FRC_PRI_IRQn`) are never
/// masked, while priority >= 1 RAIL callbacks and UART/LDMA IRQs are serialized.
#[inline]
fn with_critical_section<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(target_arch = "arm")]
    {
        // EFR32MG24 has 4 NVIC priority bits (__NVIC_PRIO_BITS = 4):
        // priority level 1 -> 1 << (8 - 4) = 0x10.
        const BASEPRI_LEVEL_1: u32 = 1u32 << 4;
        let prev_basepri: u32;
        // SAFETY: Reading BASEPRI and writing BASEPRI_MAX is valid in privileged
        // Cortex-M33 thread and handler modes; BASEPRI_MAX never weakens an
        // existing stricter mask, and saving/restoring `prev_basepri` is nested-safe.
        unsafe {
            core::arch::asm!(
                "mrs {prev}, basepri",
                "msr basepri_max, {new}",
                prev = out(reg) prev_basepri,
                new = in(reg) BASEPRI_LEVEL_1,
                options(nomem, nostack, preserves_flags)
            );
        }
        compiler_fence(Ordering::SeqCst);
        let result = f();
        compiler_fence(Ordering::SeqCst);
        // SAFETY: Restores the exact BASEPRI value saved on entry.
        unsafe {
            core::arch::asm!(
                "msr basepri, {prev}",
                prev = in(reg) prev_basepri,
                options(nomem, nostack, preserves_flags)
            );
        }
        result
    }
    #[cfg(not(target_arch = "arm"))]
    {
        #[cfg(test)]
        struct CritGuard;
        #[cfg(test)]
        impl Drop for CritGuard {
            fn drop(&mut self) {
                CRIT_SECTION_DEPTH.fetch_sub(1, Ordering::SeqCst);
            }
        }
        #[cfg(test)]
        let _crit_guard = {
            CRIT_SECTION_DEPTH.fetch_add(1, Ordering::SeqCst);
            CRIT_SECTION_ENTRIES.fetch_add(1, Ordering::SeqCst);
            CritGuard
        };
        compiler_fence(Ordering::SeqCst);
        let result = f();
        compiler_fence(Ordering::SeqCst);
        result
    }
}

/// Thread-mode RX HDLC-Lite drain: pops up to `RX_SPINEL_RING_CAP` queued RX
/// `SpinelPacket`s from `RX_SPINEL_RING`, runs `encode_hdlc` outside any
/// interrupt mask, and appends into `UART_TX_RING` under `UART_BCAST_RX_WATERMARK`
/// (broadcast) or `UART_RX_TX_WATERMARK` (unicast) so broadcast bursts never
/// starve unicast RX or the 2048 B control/LastStatus reserve.
fn drain_rx_spinel_ring_to_uart_tx() {
    let Some(first) = RX_SPINEL_RING.pop() else {
        return;
    };
    let mut hdlc_buf = [0u8; MAX_HDLC_ENCODED_FRAME_LEN];
    let mut next = Some(first);
    let mut drained = 0usize;
    while let Some(entry) = next {
        let watermark = if entry.is_bcast {
            UART_BCAST_RX_WATERMARK
        } else {
            UART_RX_TX_WATERMARK
        };
        if let Ok(encoded_len) = encode_hdlc(entry.pkt.as_bytes(), &mut hdlc_buf) {
            with_critical_section(|| {
                // SAFETY: BASEPRI critical section serializes `UART_TX_RING` access.
                let tx_ring = unsafe { &mut *UART_TX_RING.get() };
                if tx_ring.len < watermark
                    && tx_ring.push_raw_slice(&hdlc_buf[..encoded_len])
                {
                    UART_TX_NON_EMPTY.store(true, Ordering::Release);
                } else {
                    UART_RX_WATERMARK_DROPS.fetch_add(1, Ordering::Relaxed);
                    #[cfg(test)]
                    preemption_watermark_tests::note_rx_watermark_drop();
                }
            });
        }
        drained += 1;
        if drained >= RX_SPINEL_RING_CAP {
            break;
        }
        next = RX_SPINEL_RING.pop();
    }
}

/// Thread-mode HDLC-Lite encoder: computes FCS-16 and HDLC byte-stuffing
/// **outside** `PRIMASK` into a scratch buffer, then pushes the pre-encoded
/// slice into `UART_TX_RING` inside a brief critical section (`push_raw_slice`).
///
/// Used only for thread-mode control replies and TX-done `LastStatus` frames
/// (never subject to `UART_RX_TX_WATERMARK`).
fn enqueue_spinel_hdlc_thread_mode(spinel_frame: &[u8]) {
    let mut hdlc_buf = [0u8; MAX_HDLC_ENCODED_FRAME_LEN];
    let Ok(encoded_len) = encode_hdlc(spinel_frame, &mut hdlc_buf) else {
        return;
    };
    with_critical_section(|| {
        // SAFETY: PRIMASK critical section serializes `UART_TX_RING` access.
        let tx_ring = unsafe { &mut *UART_TX_RING.get() };
        if tx_ring.push_raw_slice(&hdlc_buf[..encoded_len]) {
            UART_TX_NON_EMPTY.store(true, Ordering::Release);
        } else {
            UART_TX_RING_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    });
}

/// Initializes the static `MultipanRcp<Efr32RailHal>`, `HdlcDecoder<512>`, priority-separated
/// UART TX rings, proactive dual-IID `LAST_STATUS(reset_status)` notifications, and registers
/// the RAIL ISR callbacks via `rail_hal_init`.
#[no_mangle]
pub extern "C" fn open_multipan_rcp_init_with_reset_cause(reset_status: u8) {
    with_critical_section(|| {
        // SAFETY: Exclusive access is guaranteed by the PRIMASK critical section.
        unsafe {
            (*HDLC_RX_DECODER.get()).write(HdlcDecoder::new());
            (*SW_AES_CACHE.get()).clear();
            (*UART_TX_RING.get()).clear();
            RX_SPINEL_RING.clear();
            UART_TX_NON_EMPTY.store(false, Ordering::Release);
            HAS_PENDING_ACK_WAIT.store(false, Ordering::Release);
            HAS_PENDING_TX_DONE.store(false, Ordering::Release);
            TX_POLL_NEEDED.store(false, Ordering::Release);
            TX_POLL_THROTTLED.store(false, Ordering::Release);
            NEXT_POLL_DUE_US.store(0, Ordering::Release);
            RX_IN_PROGRESS.store(false, Ordering::Release);
            LAST_TX_POLL.store(RailHalTxPoll::InFlight as u8, Ordering::Release);
            RX_SPINEL_RING_DROPS.store(0, Ordering::Release);
            UART_RX_WATERMARK_DROPS.store(0, Ordering::Release);
            UART_TX_RING_DROPS.store(0, Ordering::Release);

            let rcp_slot = RCP_STATE.get();
            if RCP_INITIALIZED.load(Ordering::Acquire) {
                RCP_INITIALIZED.store(false, Ordering::Release);
                ptr::drop_in_place((*rcp_slot).as_mut_ptr());
            }
            MultipanRcp::init_in_place((*rcp_slot).as_mut_ptr(), Efr32RailHal { _private: () });
            let eui64 = rail_hal_get_eui64();
            let rcp = (*rcp_slot).assume_init_mut();
            rcp.set_hw_addr(Iid::Thread, eui64);
            rcp.set_hw_addr(Iid::Zigbee, eui64 ^ 0x0200_0000_0000_0001);
            rcp.set_tx_power_dbm(5);
            rcp.set_schedule_lead_us(500);
            rcp.arbiter_mut().set_csma_guard_us(2_500);

            // Proactive dual-IID `LAST_STATUS(RESET_*)` so otbr-agent / zigpy immediately
            // observe hardware reset cause on cold boot or watchdog recovery.
            let tx_ring = &mut *UART_TX_RING.get();
            let mut reset_buf = [0u8; 16];
            let mut hdlc_buf = [0u8; 24];
            for iid in [Iid::Thread, Iid::Zigbee] {
                if let Some(n) =
                    MultipanRcp::<Efr32RailHal, Efr32CryptoAccAes>::encode_reset_status_frame(
                        iid,
                        reset_status,
                        &mut reset_buf,
                    )
                {
                    if let Ok(encoded_len) = encode_hdlc(&reset_buf[..n], &mut hdlc_buf) {
                        if tx_ring.push_raw_slice(&hdlc_buf[..encoded_len]) {
                            UART_TX_NON_EMPTY.store(true, Ordering::Release);
                        }
                    }
                }
            }

            // Leave `RCP_INITIALIZED` false until `rail_hal_init()` succeeds.
        }
    });

    let callbacks = RailHalRxCallbacks {
        on_rx_frame_start: Some(open_multipan_on_rx_frame_start),
        on_header_prefix: Some(open_multipan_on_header_prefix),
        on_frame_received: Some(open_multipan_on_frame_received),
        on_rx_abort: Some(open_multipan_on_rx_abort),
        ctx: ptr::null_mut(),
    };
    // SAFETY: `RCP_STATE` is now initialized and `callbacks` points to static
    // `extern "C"` ISR functions valid for the entire firmware lifetime.
    // Boot at +5 dBm conducted (+9.16 dBm EIRP on ZBT-2's +4.16 dBi dipole),
    // staying below EU ETSI EN 300 328 (10 dBm EIRP) and US FCC limits by default.
    let init_status = unsafe { rail_hal_init(&callbacks, 15, 5) };
    if init_status != RailHalStatus::Ok {
        #[cfg(target_arch = "arm")]
        panic!("rail_hal_init failed");
        #[cfg(not(target_arch = "arm"))]
        return;
    }
    RCP_INITIALIZED.store(true, Ordering::Release);
}

/// Initializes the static `MultipanRcp<Efr32RailHal>`, `HdlcDecoder<512>`, UART TX rings,
/// and registers the RAIL ISR callbacks via `rail_hal_init` with `RESET_POWER_ON`.
#[no_mangle]
pub extern "C" fn open_multipan_rcp_init() {
    open_multipan_rcp_init_with_reset_cause(SPINEL_STATUS_RESET_POWER_ON);
}

/// Feeds HDLC-Lite bytes received from EUSART0 RX into `HdlcDecoder<512>`,
/// dispatches each complete Spinel frame to `MultipanRcp::handle_spinel_frame`,
/// and HDLC-encodes any Spinel response directly into `UART_CTRL_TX_RING`.
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn open_multipan_rcp_feed_uart_bytes(data: *const u8, len: usize) {
    if data.is_null() || len == 0 || !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }

    // SAFETY: Caller guarantees `data` is valid for `len` bytes for this call.
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    // SAFETY: `RCP_INITIALIZED` is true (checked with Acquire above), so
    // `HDLC_RX_DECODER` was initialized in `open_multipan_rcp_init`, and it is
    // only accessed from main-loop UART RX processing.
    let decoder = unsafe { (*HDLC_RX_DECODER.get()).assume_init_mut() };

    let mut offset = 0;
    while offset < bytes.len() {
        let (consumed, result) = decoder.push_slice(&bytes[offset..]);
        offset += consumed;

        if let Some(Ok(spinel_frame)) = result {
            // Zeroize the per-IID software AES key cache on Reset, SoftResetIid,
            // or any RcpMacKey / MacSecurityKey PropValueSet.
            if let Ok(decoded) = decode_spinel_frame(spinel_frame) {
                let clear_cache = match decoded.cmd {
                    SpinelCmd::Reset => true,
                    SpinelCmd::SoftResetIid => {
                        decoded.payload.is_empty() || decoded.payload[0] == decoded.header.iid as u8
                    }
                    SpinelCmd::PropValueSet => matches!(
                        decoded.prop,
                        Some(SpinelProp::RcpMacKey | SpinelProp::MacSecurityKey)
                    ),
                    _ => false,
                };
                if clear_cache {
                    // SAFETY: `SW_AES_CACHE` is accessed exclusively from thread mode
                    // (`open_multipan_rcp_feed_uart_bytes` and init).
                    unsafe { (*SW_AES_CACHE.get()).clear_iid(decoded.header.iid) };
                }
            }
            // Found on real ZBT-2 hardware (2026-12-05): Split secured PROP_STREAM_RAW TX
            // so software AES-128 CCM* (`Aes128`) runs OUTSIDE `PRIMASK` (`cpsid i`),
            // keeping IRQ blackout <5 us so 192 us SIFS Enh-Ack ISRs are never delayed
            // and hardware RADIOAES (`sli_ccm_zigbee`) remains exclusively owned by the ISR.
            let dispatch = with_critical_section(|| {
                if !RCP_INITIALIZED.load(Ordering::Acquire) {
                    return None;
                }
                // SAFETY: `RCP_INITIALIZED` is true and PRIMASK critical section
                // serializes access against RAIL radio ISRs.
                let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
                let out = rcp.handle_spinel_frame_split(spinel_frame).ok();
                let ack_wait = rcp.has_pending_ack_wait();
                HAS_PENDING_ACK_WAIT.store(ack_wait, Ordering::Release);
                if ack_wait
                    || rcp.arbiter().total_pending() > 0
                    || rcp.micro_hop_state().active
                    || rcp.has_active_energy_scan()
                {
                    TX_POLL_NEEDED.store(true, Ordering::Release);
                    TX_POLL_THROTTLED.store(false, Ordering::Release);
                }
                out
            });
            let resp = match dispatch {
                Some(SpinelDispatchOutcome::Immediate(resp)) => resp,
                Some(SpinelDispatchOutcome::NeedsTxSecurity(mut prepared)) => {
                    // Run software AES-128 CCM* with Cortex-M33 IRQs ENABLED using the
                    // thread-mode cached key schedule (1 slot per IID) so hardware
                    // RADIOAES (`sli_ccm_zigbee`) remains 100% exclusively owned by the
                    // 192 us Enh-Ack ISR and 10-round key expansion is skipped on 99.99%
                    // of secured host TX frames.
                    let (iid, _) = prepared.iid_tid();
                    let enc_ok = if let Some(mut key) = prepared.security_key().copied() {
                        // SAFETY: `SW_AES_CACHE` is accessed exclusively from thread mode
                        // (`open_multipan_rcp_feed_uart_bytes` and init).
                        let cache = unsafe { &mut *SW_AES_CACHE.get() };
                        let cipher = cache.get_or_expand(iid, &key);
                        for byte in &mut key {
                            // SAFETY: `byte` is a valid mutable reference to local stack memory.
                            unsafe { ptr::write_volatile(byte, 0) };
                        }
                        compiler_fence(Ordering::SeqCst);
                        prepared.encrypt_and_finalize_fcs_with_cipher(cipher, Efr32RailHal::HW_FCS)
                    } else {
                        prepared.encrypt_and_finalize_fcs::<Aes128>(Efr32RailHal::HW_FCS)
                    };
                    with_critical_section(|| {
                        if !RCP_INITIALIZED.load(Ordering::Acquire) {
                            return None;
                        }
                        // SAFETY: `RCP_INITIALIZED` is true and PRIMASK critical section
                        // serializes access against RAIL radio ISRs.
                        let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
                        let out = if enc_ok {
                            rcp.commit_prepared_stream_raw_tx(prepared).ok().flatten()
                        } else {
                            let (iid, tid) = prepared.iid_tid();
                            rcp.reply_stream_raw_tx_error(iid, tid, SPINEL_STATUS_CCA_FAILURE)
                                .ok()
                                .flatten()
                        };
                        let ack_wait = rcp.has_pending_ack_wait();
                        HAS_PENDING_ACK_WAIT.store(ack_wait, Ordering::Release);
                        if ack_wait
                            || rcp.arbiter().total_pending() > 0
                            || rcp.micro_hop_state().active
                            || rcp.has_active_energy_scan()
                        {
                            TX_POLL_NEEDED.store(true, Ordering::Release);
                            TX_POLL_THROTTLED.store(false, Ordering::Release);
                        }
                        out
                    })
                }
                None => None,
            };
            // Service any deferred RX watchdog abort outside `with_critical_section`
            // (after `&mut MultipanRcp` has been released) to guarantee zero aliasing UB.
            // SAFETY: Thread-mode context with no live `&mut MultipanRcp` borrow.
            unsafe { rail_hal_service_rx_watchdog() };
            if let Some(resp) = resp {
                enqueue_spinel_hdlc_thread_mode(resp.as_bytes());
            }
        }

        if consumed == 0 {
            break;
        }
    }
}

/// Drains up to `max_len` HDLC-Lite bytes from the priority-separated UART TX rings
/// (`UART_CTRL_TX_RING` first, then `UART_RX_TX_RING`) into `out` for EUSART0 TX.
/// Returns the number of bytes written.
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn open_multipan_rcp_poll_uart_tx(out: *mut u8, max_len: usize) -> usize {
    if out.is_null()
        || max_len == 0
        || !RCP_INITIALIZED.load(Ordering::Acquire)
        || !UART_TX_NON_EMPTY.load(Ordering::Acquire)
    {
        return 0;
    }

    // SAFETY: Caller guarantees `out` is valid for writes of `max_len` bytes.
    let dst = unsafe { slice::from_raw_parts_mut(out, max_len) };
    let written = with_critical_section(|| {
        // SAFETY: BASEPRI critical section serializes access to `UART_TX_RING`.
        let tx_ring = unsafe { &mut *UART_TX_RING.get() };
        let written = tx_ring.pop_slice(dst);
        UART_TX_NON_EMPTY.store(tx_ring.len > 0, Ordering::Release);
        written
    });
    if written > 0 {
        // Wake `open_multipan_rcp_tick` immediately if it was throttled on UART backpressure.
        TX_POLL_THROTTLED.store(false, Ordering::Release);
    }
    written
}

/// Zero-copy peek of the next contiguous readable slice in `UART_TX_RING` for
/// EUSART0 M2P LDMA without advancing `head`, so `free_space()` continues to
/// protect in-flight DMA bytes until `open_multipan_rcp_consume_uart_tx_chunk`.
///
/// Returns `true` and writes `*ptr_out` / `*len_out` when at least 1 byte is
/// available; returns `false` (writing null / 0) when empty or uninitialized.
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn open_multipan_rcp_peek_uart_tx_chunk(
    ptr_out: *mut *const u8,
    len_out: *mut usize,
) -> bool {
    if ptr_out.is_null() || len_out.is_null() {
        return false;
    }
    if !RCP_INITIALIZED.load(Ordering::Acquire) || !UART_TX_NON_EMPTY.load(Ordering::Acquire) {
        // SAFETY: Non-null output pointers verified above.
        unsafe {
            *ptr_out = ptr::null();
            *len_out = 0;
        }
        return false;
    }
    let (ptr, len) = with_critical_section(|| {
        // SAFETY: BASEPRI critical section serializes access to `UART_TX_RING`.
        let tx_ring = unsafe { &*UART_TX_RING.get() };
        let chunk = tx_ring.peek_contiguous();
        if chunk.is_empty() {
            UART_TX_NON_EMPTY.store(false, Ordering::Release);
            (ptr::null(), 0)
        } else {
            (chunk.as_ptr(), chunk.len())
        }
    });
    // SAFETY: Non-null output pointers verified above.
    unsafe {
        *ptr_out = ptr;
        *len_out = len;
    }
    len > 0
}

/// Consumes `n` bytes from the head of `UART_TX_RING` after a zero-copy
/// EUSART0 M2P LDMA transfer of a previously peeked slice has completed.
/// Clears `TX_POLL_THROTTLED` so `open_multipan_rcp_tick` resumes immediately
/// if it was throttled on UART backpressure.
#[no_mangle]
pub extern "C" fn open_multipan_rcp_consume_uart_tx_chunk(n: usize) {
    if n == 0 || !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    with_critical_section(|| {
        // SAFETY: BASEPRI critical section serializes access to `UART_TX_RING`.
        let tx_ring = unsafe { &mut *UART_TX_RING.get() };
        tx_ring.consume(n);
        UART_TX_NON_EMPTY.store(tx_ring.len > 0, Ordering::Release);
    });
    TX_POLL_THROTTLED.store(false, Ordering::Release);
}

/// Advances the TX arbiter and polls asynchronous RAIL TX completion, pushing
/// any completed TX-done Spinel notification (HDLC-encoded) into `UART_CTRL_TX_RING`.
#[no_mangle]
pub extern "C" fn open_multipan_rcp_tick() {
    if !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }

    // Drain any RX `SpinelPacket`s captured in the RAIL ISR and HDLC-encode them
    // here in thread mode (completely outside the RAIL ISR and `RCP_STATE` lock).
    drain_rx_spinel_ring_to_uart_tx();

    // Lock-free calibration gate: updated under BASEPRI on every `pending_ack_wait`
    // transition so idle ticks avoid a critical-section toggle. Also suppress calibration
    // whenever `TX_POLL_NEEDED` is armed or a TX completion is latched in `LAST_TX_POLL`
    // so `RAIL_Calibrate` never fires mid-burst.
    let allow_cal = !HAS_PENDING_ACK_WAIT.load(Ordering::Acquire)
        && !TX_POLL_NEEDED.load(Ordering::Acquire)
        && LAST_TX_POLL.load(Ordering::Acquire) == RailHalTxPoll::InFlight as u8;

    // Service pending RAIL calibrations (`RAIL_EVENT_CAL_NEEDED`) in thread mode
    // with IRQs unmasked (never inside `with_critical_section`), gated on `allow_cal`.
    // SAFETY: `RCP_INITIALIZED` is true and `rail_hal_service_calibration` is
    // designed for thread-mode invocation with IRQs enabled.
    unsafe { rail_hal_service_calibration(allow_cal) };

    // Atomically transfer any completed RAIL TX poll result into `LAST_TX_POLL`
    // inside `with_critical_section` so no RAIL RX ISR can preempt in the gap
    // between clearing `g_tx_poll_state` in C and storing `LAST_TX_POLL` in Rust.
    // Found on real ZBT-2 hardware (2026-12-05): Only load a new completion into
    // `LAST_TX_POLL` if the previous slot was already consumed (`InFlight`), and
    // run up to 2 `poll_tx_with_spinel` passes so an early `pending_tx_done` drain
    // never leaves `LAST_TX_POLL` stale across ticks.
    if LAST_TX_POLL.load(Ordering::Acquire) == RailHalTxPoll::InFlight as u8
        && unsafe { rail_hal_needs_tx_poll() }
    {
        with_critical_section(|| {
            if LAST_TX_POLL.load(Ordering::Acquire) == RailHalTxPoll::InFlight as u8 {
                // SAFETY: `RCP_INITIALIZED` is true and `rail_hal_poll_tx_complete` is
                // fast, non-blocking, and safe under a nested BASEPRI critical section.
                let polled = unsafe { rail_hal_poll_tx_complete() };
                if polled != RailHalTxPoll::InFlight {
                    LAST_TX_POLL.store(polled as u8, Ordering::Release);
                    TX_POLL_NEEDED.store(true, Ordering::Release);
                    TX_POLL_THROTTLED.store(false, Ordering::Release);
                }
            }
        });
    }

    // Service any deferred RX watchdog abort outside any `&mut MultipanRcp` borrow.
    // SAFETY: Thread-mode context with no live `&mut MultipanRcp` borrow.
    unsafe { rail_hal_service_rx_watchdog() };

    // Lock-free idle fast path: skip `with_critical_section` when no TX, ACK wait,
    // or pending TX-done completion exists.
    let has_tx_completion = LAST_TX_POLL.load(Ordering::Acquire) != RailHalTxPoll::InFlight as u8
        || HAS_PENDING_TX_DONE.load(Ordering::Acquire);
    if !TX_POLL_NEEDED.load(Ordering::Acquire) && !has_tx_completion {
        return;
    }

    // Wakeup throttle: when waiting on an in-flight TX, ACK timeout, backoff, or
    // micro-hop dwell with no new TX completion, avoid hammering `with_critical_section`
    // at 100k/sec - poll at most once per `TX_POLL_THROTTLE_US` (250 us) unless
    // woken immediately by an RX frame, TX completion, or UART event.
    if !has_tx_completion && TX_POLL_THROTTLED.load(Ordering::Acquire) {
        // SAFETY: `rail_hal_now_us` is IRQ-safe.
        let now32 = unsafe { rail_hal_now_us() } as u32;
        let due32 = NEXT_POLL_DUE_US.load(Ordering::Acquire);
        if (now32.wrapping_sub(due32) as i32) < 0 {
            return;
        }
        TX_POLL_THROTTLED.store(false, Ordering::Release);
    }

    enum TickStep {
        Done(Option<usize>),
        NeedsEnergySample(PendingEnergySample),
    }

    let mut spinel_buf = [0u8; MAX_SPINEL_PACKET_LEN];
    for _ in 0..2 {
        let has_tx_completion = LAST_TX_POLL.load(Ordering::Acquire)
            != RailHalTxPoll::InFlight as u8
            || HAS_PENDING_TX_DONE.load(Ordering::Acquire);
        // While an incoming packet is actively being received (SYNC1..EOF):
        // - Do NOT block TX-done (`LastStatus`) draining (`has_tx_completion`).
        // - Do NOT expire `PendingAckWait` (a mid-air Imm-Ack/Enh-Ack may be 50 us from EOF).
        // - Do NOT launch a new host TX or spin `with_critical_section`.
        if RX_IN_PROGRESS.load(Ordering::Acquire) && !has_tx_completion {
            break;
        }
        let step = with_critical_section(|| {
            if !RCP_INITIALIZED.load(Ordering::Acquire) {
                return TickStep::Done(None);
            }
            // SAFETY: `RCP_INITIALIZED` is true and BASEPRI critical section
            // serializes access to `UART_TX_RING` and `RCP_STATE` against RAIL ISRs.
            let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
            let now_us = rcp.hal().now_us();
            if rcp.micro_hop_state().active {
                rcp.maybe_finish_micro_hop(now_us);
            }
            let tx_ring = unsafe { &*UART_TX_RING.get() };
            if tx_ring.free_space() < MAX_HDLC_ENCODED_FRAME_LEN {
                // Defer polling until UART TX drains enough headroom for a worst-case
                // HDLC-encoded Spinel LastStatus frame so it is never dropped.
                NEXT_POLL_DUE_US.store(
                    (now_us as u32).wrapping_add(TX_POLL_THROTTLE_US),
                    Ordering::Release,
                );
                TX_POLL_THROTTLED.store(true, Ordering::Release);
                return TickStep::Done(None);
            }
            match rcp.poll_tx_with_spinel_split(&mut spinel_buf) {
                PollTxSplitOutcome::Done(outcome, maybe_len) => {
                    HAS_PENDING_TX_DONE.store(false, Ordering::Release);
                    let ack_wait = rcp.has_pending_ack_wait();
                    HAS_PENDING_ACK_WAIT.store(ack_wait, Ordering::Release);
                    if matches!(outcome, TxPollOutcome::Idle)
                        && maybe_len.is_none()
                        && rcp.arbiter().total_pending() == 0
                        && !ack_wait
                        && !rcp.micro_hop_state().active
                        && !rcp.has_active_energy_scan()
                    {
                        TX_POLL_NEEDED.store(false, Ordering::Release);
                        TX_POLL_THROTTLED.store(false, Ordering::Release);
                    } else if maybe_len.is_none() {
                        NEXT_POLL_DUE_US.store(
                            (now_us as u32).wrapping_add(TX_POLL_THROTTLE_US),
                            Ordering::Release,
                        );
                        TX_POLL_THROTTLED.store(true, Ordering::Release);
                    }
                    TickStep::Done(maybe_len)
                }
                PollTxSplitOutcome::NeedsEnergySample { outcome: _, sample } => {
                    HAS_PENDING_TX_DONE.store(false, Ordering::Release);
                    let ack_wait = rcp.has_pending_ack_wait();
                    HAS_PENDING_ACK_WAIT.store(ack_wait, Ordering::Release);
                    TX_POLL_NEEDED.store(true, Ordering::Release);
                    TX_POLL_THROTTLED.store(false, Ordering::Release);
                    TickStep::NeedsEnergySample(sample)
                }
            }
        });
        // Service any RX watchdog abort armed by `transmit_*` inside `poll_tx_with_spinel_split`
        // right after releasing the `&mut MultipanRcp` borrow.
        // SAFETY: Thread-mode context with no live `&mut MultipanRcp` borrow.
        unsafe { rail_hal_service_rx_watchdog() };
        match step {
            TickStep::Done(Some(n)) => {
                enqueue_spinel_hdlc_thread_mode(&spinel_buf[..n]);
            }
            TickStep::Done(None) => {
                break;
            }
            TickStep::NeedsEnergySample(sample) => {
                // Run blocking hardware ED RSSI sampling OUTSIDE `with_critical_section()`
                // with IRQs unmasked so 192 us Enh-Ack ISRs and EUSART0 LDMA never see blackout.
                // SAFETY: Thread-mode context with IRQs enabled and no live `&mut MultipanRcp` borrow.
                let rssi_dbm =
                    unsafe { rail_hal_sample_energy_dbm(sample.channel, sample.duration_us) };
                // Clear RX_IN_PROGRESS only when off-channel ED tuning actually left
                // the active channel so an in-progress on-channel RX is not clobbered.
                if sample.off_channel {
                    RX_IN_PROGRESS.store(false, Ordering::Release);
                }
                let maybe_len = with_critical_section(|| {
                    if !RCP_INITIALIZED.load(Ordering::Acquire) {
                        return None;
                    }
                    // SAFETY: `RCP_INITIALIZED` is true and BASEPRI critical section
                    // serializes access to `RCP_STATE` against RAIL ISRs.
                    let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
                    let written = rcp.commit_energy_sample(sample, rssi_dbm, &mut spinel_buf);
                    let ack_wait = rcp.has_pending_ack_wait();
                    HAS_PENDING_ACK_WAIT.store(ack_wait, Ordering::Release);
                    if rcp.has_active_energy_scan()
                        || ack_wait
                        || rcp.arbiter().total_pending() > 0
                        || rcp.micro_hop_state().active
                    {
                        TX_POLL_NEEDED.store(true, Ordering::Release);
                        TX_POLL_THROTTLED.store(false, Ordering::Release);
                    } else {
                        TX_POLL_NEEDED.store(false, Ordering::Release);
                        TX_POLL_THROTTLED.store(false, Ordering::Release);
                    }
                    written
                });
                if let Some(n) = maybe_len {
                    enqueue_spinel_hdlc_thread_mode(&spinel_buf[..n]);
                }
                break;
            }
        }
    }
}

/// RAIL ISR callback for `RAIL_EVENT_RX_SYNC1_DETECT` (SFD/PHR frame start).
///
/// # Safety
///
/// Intended to be invoked by the EFR32MG24 RAIL radio ISR registered via
/// `rail_hal_init`. RAIL radio IRQs are non-reentrant and thread-mode callers
/// hold PRIMASK when accessing `RCP_STATE`, so no `cpsid i` is needed here
/// (avoiding global IRQ blackout on EUSART0 LDMA).
#[no_mangle]
#[cfg_attr(target_arch = "arm", link_section = "text_application_ram")]
pub unsafe extern "C" fn open_multipan_on_rx_frame_start(_ctx: *mut c_void) {
    if !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    RX_IN_PROGRESS.store(true, Ordering::Release);
    // SAFETY: `rail_hal_on_rx_frame_start` is an ISR-safe lifecycle hook that does
    // not touch `RCP_STATE`, avoiding any `PRIMASK` toggle or aliasing risk.
    unsafe { rail_hal_on_rx_frame_start() };
}

/// RAIL ISR callback for `RAIL_EVENT_RX_FIFO_ALMOST_FULL` (`BCMATCH` pre-EOF trigger).
///
/// # Safety
///
/// `prefix` must be valid for `prefix_len` bytes for the duration of the callback.
/// Access to `RCP_STATE` is serialized via `with_critical_section` (nested-safe
/// PRIMASK) across multi-priority RAIL IRQs and thread mode.
#[no_mangle]
#[cfg_attr(target_arch = "arm", link_section = "text_application_ram")]
pub unsafe extern "C" fn open_multipan_on_header_prefix(
    _ctx: *mut c_void,
    prefix: *const u8,
    prefix_len: usize,
    rx_start_us: u64,
    phr_psdu_len: u8,
) {
    if prefix.is_null() || prefix_len == 0 {
        return;
    }
    // SAFETY: Caller (RAIL shim ISR) guarantees `prefix` is valid for `prefix_len` bytes.
    let bytes = unsafe { slice::from_raw_parts(prefix, prefix_len) };
    with_critical_section(|| {
        if !RCP_INITIALIZED.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: `RCP_INITIALIZED` is true and nested-safe PRIMASK critical section
        // serializes access across multi-priority RAIL IRQs and thread mode.
        let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
        let _ = rcp.on_header_prefix(bytes, rx_start_us, Some(phr_psdu_len as usize));
    });
}

/// RAIL ISR callback for `RAIL_EVENT_RX_PACKET_RECEIVED` (EOF).
///
/// Verifies FCS, schedules Imm-Ack / Enh-Ack at `rx_end_us + 192 us`, and pushes
/// any resulting `StreamRaw` Spinel notifications (HDLC-encoded) into the UART TX ring.
///
/// # Safety
///
/// `psdu` must be valid for `psdu_len` bytes for the duration of the callback.
/// Access to `RCP_STATE` and `UART_TX_RING` is serialized via `with_critical_section`
/// (nested-safe PRIMASK), while HDLC-Lite FCS-16 + escaping runs outside the
/// critical section to minimize IRQ blackout on EUSART0 LDMA.
#[no_mangle]
#[cfg_attr(target_arch = "arm", link_section = "text_application_ram")]
pub unsafe extern "C" fn open_multipan_on_frame_received(
    _ctx: *mut c_void,
    psdu: *const u8,
    psdu_len: usize,
    rx_end_us: u64,
    rssi_dbm: i8,
    lqi: u8,
) {
    RX_IN_PROGRESS.store(false, Ordering::Release);
    if psdu.is_null() || psdu_len == 0 {
        return;
    }
    // SAFETY: Caller (RAIL shim ISR) guarantees `psdu` is valid for `psdu_len` bytes.
    let bytes = unsafe { slice::from_raw_parts(psdu, psdu_len) };
    let is_bcast = is_mac_broadcast_psdu(bytes);
    with_critical_section(|| {
        if !RCP_INITIALIZED.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: `RCP_INITIALIZED` is true and nested-safe BASEPRI critical section
        // serializes access to `RCP_STATE` across multi-priority RAIL IRQs and thread mode.
        let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
        // Zero-copy sink pushes each completed RX `SpinelPacket` directly into the
        // lock-free SPSC `RX_SPINEL_RING`, eliminating the ~424 B `RxOutcome` stack
        // return and ~800 B memcpy per RX EOF ISR.
        let _ = rcp.on_frame_received_with_sink(bytes, rx_end_us, rssi_dbm, lqi, |pkt| {
            if !RX_SPINEL_RING.push(pkt, is_bcast) {
                RX_SPINEL_RING_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        });
        let now_ack_wait = rcp.has_pending_ack_wait();
        let had_ack_wait = HAS_PENDING_ACK_WAIT.swap(now_ack_wait, Ordering::AcqRel);
        if had_ack_wait && !now_ack_wait {
            HAS_PENDING_TX_DONE.store(true, Ordering::Release);
        }
        if had_ack_wait
            || now_ack_wait
            || rcp.arbiter().total_pending() > 0
            || rcp.micro_hop_state().active
        {
            TX_POLL_NEEDED.store(true, Ordering::Release);
            TX_POLL_THROTTLED.store(false, Ordering::Release);
        }
        rcp.hal_mut().on_rx_frame_end();
    });
}

/// RAIL ISR callback for aborted/corrupted RX frames.
///
/// # Safety
///
/// Intended to be invoked by the EFR32MG24 RAIL radio ISR registered via
/// `rail_hal_init`. Access to `RCP_STATE` is serialized via `with_critical_section`
/// (nested-safe BASEPRI) across multi-priority RAIL IRQs and thread mode.
#[no_mangle]
#[cfg_attr(target_arch = "arm", link_section = "text_application_ram")]
pub unsafe extern "C" fn open_multipan_on_rx_abort(_ctx: *mut c_void) {
    RX_IN_PROGRESS.store(false, Ordering::Release);
    TX_POLL_THROTTLED.store(false, Ordering::Release);
    with_critical_section(|| {
        if !RCP_INITIALIZED.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: `RCP_INITIALIZED` is true and nested-safe PRIMASK critical section
        // serializes access across multi-priority RAIL IRQs and thread mode.
        let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
        rcp.on_rx_abort();
        rcp.hal_mut().on_rx_frame_end();
    });
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod preemption_watermark_tests {
    use super::*;
    use core::sync::atomic::{AtomicU64, AtomicUsize};
    use std::sync::Mutex;
    use std::vec::Vec;

    use ieee802154_core::aes_ccm::Aes128;
    use ieee802154_core::frame::{
        build_frame, Addr, AddrMode, AuxSecurityHeader, FrameBuilder, FrameControl, FrameType,
        FrameVersion, KeyIdentifier, MAX_PSDU_LEN,
    };
    use ieee802154_core::spinel::{
        decode_spinel_frame, encode_spinel_frame, encode_stream_raw_tx, SpinelCmd, SpinelFrame,
        SpinelHeader, SpinelProp, StreamRawTxMeta, HDLC_FLAG,
    };
    use multipan_rcp::SPINEL_STATUS_OK;

    const TEST_PAN_ID: u16 = 0xB18F;
    const TEST_SHORT_ADDR: u16 = 0x1111;
    const TEST_EXT_ADDR: u64 = 0x0200_0000_0000_1111;
    const PEER_SHORT_ADDR: u16 = 0x2222;
    const PEER_EXT_ADDR: u64 = 0x0200_0000_0000_2222;
    const TEST_KEY: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F,
    ];

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    // Mock RAIL / RADIOAES state for all 17 extern "C" symbols.
    static MOCK_NOW_US: AtomicU64 = AtomicU64::new(100_000);
    static MOCK_TX_PENDING: AtomicU8 = AtomicU8::new(RailHalTxPoll::InFlight as u8);
    static PREEMPT_ENABLED: AtomicBool = AtomicBool::new(false);
    static IN_PREEMPT_HOOK: AtomicBool = AtomicBool::new(false);

    static PREEMPT_COUNT: AtomicUsize = AtomicUsize::new(0);
    static RADIOAES_CCM_CALLS: AtomicUsize = AtomicUsize::new(0);
    static ENH_ACK_TX_COUNT: AtomicUsize = AtomicUsize::new(0);
    static HOST_TX_LAUNCHED: AtomicUsize = AtomicUsize::new(0);
    static HW_TX_POLLED_NON_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
    static ABORT_TX_COUNT: AtomicUsize = AtomicUsize::new(0);
    static RX_DROPPED_AT_WATERMARK: AtomicUsize = AtomicUsize::new(0);
    static RX_STORM_SEQ: AtomicU8 = AtomicU8::new(1);
    static LAST_ALLOW_CAL: AtomicBool = AtomicBool::new(true);
    static MOCK_CHANNEL: AtomicU8 = AtomicU8::new(15);
    static MOCK_RADIO_TX_BUSY: AtomicBool = AtomicBool::new(false);
    static MOCK_RAIL_INIT_FAIL: AtomicBool = AtomicBool::new(false);
    static MOCK_ECB_FAIL: AtomicBool = AtomicBool::new(false);
    static SAMPLE_ENERGY_CALLS: AtomicUsize = AtomicUsize::new(0);
    static LAST_SAMPLE_ENERGY_CHANNEL: AtomicU8 = AtomicU8::new(0);
    static MOCK_SAMPLE_ENERGY_SIMULATE_RX_START: AtomicBool = AtomicBool::new(false);

    pub(super) fn note_rx_watermark_drop() {
        RX_DROPPED_AT_WATERMARK.fetch_add(1, Ordering::Relaxed);
    }

    fn reset_mock_state() {
        MOCK_NOW_US.store(100_000, Ordering::SeqCst);
        MOCK_TX_PENDING.store(RailHalTxPoll::InFlight as u8, Ordering::SeqCst);
        PREEMPT_ENABLED.store(false, Ordering::SeqCst);
        IN_PREEMPT_HOOK.store(false, Ordering::SeqCst);
        PREEMPT_COUNT.store(0, Ordering::SeqCst);
        RADIOAES_CCM_CALLS.store(0, Ordering::SeqCst);
        ENH_ACK_TX_COUNT.store(0, Ordering::SeqCst);
        HOST_TX_LAUNCHED.store(0, Ordering::SeqCst);
        HW_TX_POLLED_NON_INFLIGHT.store(0, Ordering::SeqCst);
        ABORT_TX_COUNT.store(0, Ordering::SeqCst);
        RX_DROPPED_AT_WATERMARK.store(0, Ordering::SeqCst);
        RX_STORM_SEQ.store(1, Ordering::SeqCst);
        LAST_ALLOW_CAL.store(true, Ordering::SeqCst);
        MOCK_CHANNEL.store(15, Ordering::SeqCst);
        MOCK_RADIO_TX_BUSY.store(false, Ordering::SeqCst);
        MOCK_RAIL_INIT_FAIL.store(false, Ordering::SeqCst);
        MOCK_ECB_FAIL.store(false, Ordering::SeqCst);
        SAMPLE_ENERGY_CALLS.store(0, Ordering::SeqCst);
        LAST_SAMPLE_ENERGY_CHANNEL.store(0, Ordering::SeqCst);
        MOCK_SAMPLE_ENERGY_SIMULATE_RX_START.store(false, Ordering::SeqCst);
    }

    fn inject_isr_enh_ack_and_rx_storm() {
        let count = PREEMPT_COUNT.fetch_add(1, Ordering::Relaxed);
        let now = MOCK_NOW_US.fetch_add(500, Ordering::AcqRel);
        let seq = RX_STORM_SEQ.fetch_add(1, Ordering::Relaxed);

        // 1. BCMATCH header prefix + EOF for a secured 2015 frame requiring an
        //    Enh-Ack (exercises hardware `efr32_radioaes_ccm_star_encrypt` on the ISR path).
        let enh_frame = build_incoming_enh_ack_trigger(seq, 10_000 + count as u32);
        let prefix_len = enh_frame.len().min(32);
        // SAFETY: `enh_frame` is a valid slice.
        unsafe {
            open_multipan_on_header_prefix(
                ptr::null_mut(),
                enh_frame.as_ptr(),
                prefix_len,
                now,
                enh_frame.len() as u8,
            );
            open_multipan_on_frame_received(
                ptr::null_mut(),
                enh_frame.as_ptr(),
                enh_frame.len(),
                now + 800,
                -55,
                220,
            );
        }

        // 2. Inject RX storm frames into `RX_SPINEL_RING` (drained into `UART_TX_RING`
        //    by `open_multipan_rcp_tick()`), saturating `UART_TX_RING` past
        //    `UART_RX_TX_WATERMARK` (6144 B) without encroaching on the 2048 B reserve.
        for k in 0..16u8 {
            let storm = build_rx_storm_frame(seq.wrapping_add(k).wrapping_add(1));
            // SAFETY: `storm` is a valid slice.
            unsafe {
                open_multipan_on_frame_received(
                    ptr::null_mut(),
                    storm.as_ptr(),
                    storm.len(),
                    now + 1_000 + (k as u64) * 50,
                    -60,
                    200,
                );
            }
        }
    }

    fn build_incoming_enh_ack_trigger(seq: u8, fc: u32) -> Vec<u8> {
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: None,
            dst_addr: Addr::Extended(TEST_EXT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Extended(PEER_EXT_ADDR),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(fc),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"isr-preempt-enh-ack-trigger-payload",
        };
        let mut raw = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut raw).unwrap();
        raw[..n].to_vec()
    }

    fn build_rx_storm_frame(seq: u8) -> Vec<u8> {
        let payload = [0xA5u8; 80];
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(PEER_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        };
        let mut raw = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut raw).unwrap();
        raw[..n].to_vec()
    }

    // --- Mock implementations of all 17 extern "C" RAIL + CRYPTOACC/RADIOAES symbols ---

    #[no_mangle]
    extern "C" fn rail_hal_init(
        _callbacks: *const RailHalRxCallbacks,
        _initial_channel: u8,
        _initial_tx_power_dbm: i8,
    ) -> RailHalStatus {
        if MOCK_RAIL_INIT_FAIL.load(Ordering::Acquire) {
            RailHalStatus::HardwareFault
        } else {
            RailHalStatus::Ok
        }
    }

    #[no_mangle]
    extern "C" fn rail_hal_get_eui64() -> u64 {
        TEST_EXT_ADDR
    }

    #[no_mangle]
    extern "C" fn rail_hal_now_us() -> u64 {
        MOCK_NOW_US.load(Ordering::Acquire)
    }

    #[no_mangle]
    extern "C" fn rail_hal_set_channel(channel: u8) -> bool {
        if !(11..=26).contains(&channel) {
            return false;
        }
        MOCK_CHANNEL.swap(channel, Ordering::AcqRel) != channel
    }

    #[no_mangle]
    extern "C" fn rail_hal_set_tx_power(_dbm: i8) {}

    #[no_mangle]
    extern "C" fn rail_hal_set_cca_threshold(_dbm: i8) {}

    #[no_mangle]
    extern "C" fn rail_hal_get_rssi_dbm() -> i8 {
        -90
    }

    #[no_mangle]
    extern "C" fn rail_hal_sample_energy_dbm(channel: u8, _duration_us: u32) -> i8 {
        assert_eq!(
            CRIT_SECTION_DEPTH.load(Ordering::SeqCst),
            0,
            "blocking rail_hal_sample_energy_dbm must NEVER run inside with_critical_section()"
        );
        SAMPLE_ENERGY_CALLS.fetch_add(1, Ordering::Relaxed);
        LAST_SAMPLE_ENERGY_CHANNEL.store(channel, Ordering::Release);
        if MOCK_SAMPLE_ENERGY_SIMULATE_RX_START.load(Ordering::Acquire) {
            // Simulate RAIL_EVENT_RX_SYNC1_DETECT arriving during the unmasked ED dwell.
            // SAFETY: Single-threaded test holding `TEST_LOCK`; null ctx is ignored by handler.
            unsafe { open_multipan_on_rx_frame_start(ptr::null_mut()) };
        }
        -90
    }

    #[no_mangle]
    extern "C" fn rail_hal_abort_tx() {
        MOCK_TX_PENDING.store(RailHalTxPoll::InFlight as u8, Ordering::Release);
        ABORT_TX_COUNT.fetch_add(1, Ordering::Relaxed);
    }

    #[no_mangle]
    extern "C" fn rail_hal_is_radio_tx_busy() -> bool {
        MOCK_RADIO_TX_BUSY.load(Ordering::Acquire)
    }

    #[no_mangle]
    extern "C" fn rail_hal_has_unconsumed_tx_error() -> bool {
        let v = MOCK_TX_PENDING.load(Ordering::Acquire);
        v != RailHalTxPoll::InFlight as u8 && v != RailHalTxPoll::CompleteOk as u8
    }

    #[no_mangle]
    extern "C" fn rail_hal_cca_clear() -> bool {
        true
    }

    #[no_mangle]
    unsafe extern "C" fn rail_hal_transmit_immediate(
        frame: *const u8,
        len: usize,
    ) -> RailHalStatus {
        if !frame.is_null() && len >= 1 {
            // SAFETY: Caller passes valid frame pointer for `len` bytes.
            let fcf0 = unsafe { *frame };
            if (fcf0 & 0x07) == 0x02 {
                ENH_ACK_TX_COUNT.fetch_add(1, Ordering::Relaxed);
                return RailHalStatus::Ok;
            }
        }
        HOST_TX_LAUNCHED.fetch_add(1, Ordering::Relaxed);
        MOCK_TX_PENDING.store(RailHalTxPoll::CompleteOk as u8, Ordering::Release);
        RailHalStatus::Ok
    }

    #[no_mangle]
    unsafe extern "C" fn rail_hal_transmit_at(
        _tx_time_us: u64,
        frame: *const u8,
        len: usize,
    ) -> RailHalStatus {
        // SAFETY: Delegates to `rail_hal_transmit_immediate` with the same pointer/len.
        unsafe { rail_hal_transmit_immediate(frame, len) }
    }

    #[no_mangle]
    unsafe extern "C" fn rail_hal_transmit_with_cca(
        _has_tx_time: bool,
        _tx_time_us: u64,
        frame: *const u8,
        len: usize,
        _csma: *const RailHalCsma,
    ) -> RailHalStatus {
        // SAFETY: Delegates to `rail_hal_transmit_immediate` with the same pointer/len.
        unsafe { rail_hal_transmit_immediate(frame, len) }
    }

    #[no_mangle]
    extern "C" fn rail_hal_on_rx_frame_start() {}

    #[no_mangle]
    extern "C" fn rail_hal_on_rx_frame_end() {}

    #[no_mangle]
    extern "C" fn rail_hal_service_calibration(allow_cal: bool) {
        assert_eq!(
            CRIT_SECTION_DEPTH.load(Ordering::SeqCst),
            0,
            "rail_hal_service_calibration must run outside with_critical_section()"
        );
        LAST_ALLOW_CAL.store(allow_cal, Ordering::Release);
    }

    #[no_mangle]
    extern "C" fn rail_hal_needs_tx_poll() -> bool {
        MOCK_TX_PENDING.load(Ordering::Acquire) != RailHalTxPoll::InFlight as u8
    }

    #[no_mangle]
    extern "C" fn rail_hal_poll_tx_complete() -> RailHalTxPoll {
        assert!(
            CRIT_SECTION_DEPTH.load(Ordering::SeqCst) > 0,
            "rail_hal_poll_tx_complete() -> LAST_TX_POLL.store() must run inside with_critical_section()"
        );
        let v = MOCK_TX_PENDING.swap(RailHalTxPoll::InFlight as u8, Ordering::AcqRel);
        if v != RailHalTxPoll::InFlight as u8 {
            HW_TX_POLLED_NON_INFLIGHT.fetch_add(1, Ordering::Relaxed);
        }
        match v {
            1 => RailHalTxPoll::CompleteOk,
            2 => RailHalTxPoll::CompleteChannelBusy,
            3 => RailHalTxPoll::CompleteFault,
            4 => RailHalTxPoll::CompletePreempted,
            _ => RailHalTxPoll::InFlight,
        }
    }

    #[no_mangle]
    extern "C" fn rail_hal_service_rx_watchdog() {
        assert_eq!(
            CRIT_SECTION_DEPTH.load(Ordering::SeqCst),
            0,
            "rail_hal_service_rx_watchdog must run outside with_critical_section()"
        );
    }

    static MOCK_DIAG_PREEMPT: AtomicU32 = AtomicU32::new(0);
    static MOCK_DIAG_LATE_FALLBACK: AtomicU32 = AtomicU32::new(0);
    static MOCK_DIAG_WATCHDOG_RESET: AtomicU32 = AtomicU32::new(0);
    static MOCK_DIAG_RX_FIFO_OVERFLOW: AtomicU32 = AtomicU32::new(0);

    #[no_mangle]
    unsafe extern "C" fn rail_hal_get_diag_counters(out: *mut RailHalDiagCounters) {
        if out.is_null() {
            return;
        }
        // SAFETY: Caller passes a valid aligned `RailHalDiagCounters` pointer.
        unsafe {
            *out = RailHalDiagCounters {
                enh_ack_preempt_count: MOCK_DIAG_PREEMPT.load(Ordering::Relaxed),
                enh_ack_late_fallback_count: MOCK_DIAG_LATE_FALLBACK.load(Ordering::Relaxed),
                rx_watchdog_reset_count: MOCK_DIAG_WATCHDOG_RESET.load(Ordering::Relaxed),
                rx_fifo_overflow_count: MOCK_DIAG_RX_FIFO_OVERFLOW.load(Ordering::Relaxed),
            };
        }
    }

    #[no_mangle]
    unsafe extern "C" fn efr32_cryptoacc_aes128_ecb_encrypt_blocks(
        key: *const u8,
        blocks: *mut u8,
        num_blocks: usize,
    ) -> RailHalStatus {
        if MOCK_ECB_FAIL.load(Ordering::Acquire) {
            return RailHalStatus::HardwareFault;
        }
        if key.is_null() || (blocks.is_null() && num_blocks > 0) {
            return RailHalStatus::HardwareFault;
        }
        // SAFETY: Test harness passes valid 16-byte key and `num_blocks * 16` output bytes.
        let key_slice = unsafe { slice::from_raw_parts(key, 16) };
        let mut key_arr = [0u8; 16];
        key_arr.copy_from_slice(key_slice);
        let cipher = Aes128::new(&key_arr);
        for i in 0..num_blocks {
            // SAFETY: Each block is within `num_blocks * 16` bounds.
            let blk = unsafe { slice::from_raw_parts_mut(blocks.add(i * 16), 16) };
            let mut arr = [0u8; 16];
            arr.copy_from_slice(blk);
            cipher.encrypt_block(&mut arr);
            blk.copy_from_slice(&arr);
        }
        RailHalStatus::Ok
    }

    #[no_mangle]
    unsafe extern "C" fn efr32_radioaes_ccm_star_encrypt(
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: u32,
        payload: *mut u8,
        payload_len: u32,
        mic_out: *mut u8,
        mic_len: u8,
    ) -> i32 {
        RADIOAES_CCM_CALLS.fetch_add(1, Ordering::Relaxed);

        if key.is_null() || nonce.is_null() || mic_out.is_null() {
            return -1;
        }
        let sec_level = match mic_len {
            4 => SecurityLevel::EncMic32,
            8 => SecurityLevel::EncMic64,
            16 => SecurityLevel::EncMic128,
            _ => return -1,
        };
        // SAFETY: Callers provide valid buffers matching the passed lengths.
        let key_slice = unsafe { slice::from_raw_parts(key, 16) };
        let nonce_slice = unsafe { slice::from_raw_parts(nonce, 13) };
        let aad_slice = if aad_len == 0 || aad.is_null() {
            &[]
        } else {
            // SAFETY: Non-null `aad` valid for `aad_len` bytes.
            unsafe { slice::from_raw_parts(aad, aad_len as usize) }
        };
        let payload_slice = if payload_len == 0 || payload.is_null() {
            &mut []
        } else {
            // SAFETY: Non-null `payload` valid for `payload_len` bytes.
            unsafe { slice::from_raw_parts_mut(payload, payload_len as usize) }
        };
        // SAFETY: Non-null `mic_out` valid for `mic_len` bytes.
        let mic_slice = unsafe { slice::from_raw_parts_mut(mic_out, mic_len as usize) };

        let mut key_arr = [0u8; 16];
        key_arr.copy_from_slice(key_slice);
        let mut nonce_arr = [0u8; 13];
        nonce_arr.copy_from_slice(nonce_slice);

        let cipher = Aes128::new(&key_arr);
        match cipher.ccm_star_encrypt(&nonce_arr, aad_slice, payload_slice, sec_level, mic_slice) {
            Ok(_) => 0,
            Err(_) => -1,
        }
    }

    fn encode_spinel_hdlc(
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
        let mut spinel_buf = [0u8; MAX_SPINEL_PACKET_LEN];
        let n = encode_spinel_frame(&frame, &mut spinel_buf).unwrap();
        let mut hdlc_buf = [0u8; 600];
        let h = encode_hdlc(&spinel_buf[..n], &mut hdlc_buf).unwrap();
        hdlc_buf[..h].to_vec()
    }

    fn feed_hdlc(bytes: &[u8]) {
        open_multipan_rcp_feed_uart_bytes(bytes.as_ptr(), bytes.len());
    }

    fn make_rcp_mac_key_payload(key_id: u8, curr: &[u8; 16]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 2 + 2 + 16 + 2);
        out.push(1); // KeyIdMode = 1 (KeyIndex)
        out.push(key_id);
        out.extend_from_slice(&0u16.to_le_bytes()); // prev = None
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(curr);
        out.extend_from_slice(&0u16.to_le_bytes()); // next = None
        out
    }

    fn build_host_secured_tx_psdu(seq: u8) -> Vec<u8> {
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Extended(TEST_EXT_ADDR),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"host-secured-tx-payload-sim09",
        };
        let mut raw = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut raw).unwrap();
        raw[..n].to_vec()
    }

    struct UartCapture {
        decoder: HdlcDecoder<512>,
        hdlc_errors: usize,
        last_status_frames: Vec<(Iid, u8, u8)>,
        ctrl_phy_chan_replies: Vec<(Iid, u8, u8)>,
        rx_stream_frames: usize,
    }

    impl UartCapture {
        fn new() -> Self {
            Self {
                decoder: HdlcDecoder::new(),
                hdlc_errors: 0,
                last_status_frames: Vec::new(),
                ctrl_phy_chan_replies: Vec::new(),
                rx_stream_frames: 0,
            }
        }

        fn drain_chunk(&mut self, max_len: usize) -> usize {
            let mut chunk = std::vec![0u8; max_len];
            let n = open_multipan_rcp_poll_uart_tx(chunk.as_mut_ptr(), chunk.len());
            let mut offset = 0;
            while offset < n {
                let (consumed, res) = self.decoder.push_slice(&chunk[offset..n]);
                offset += consumed;
                match res {
                    Some(Ok(spinel)) => {
                        let dec = decode_spinel_frame(spinel).expect("valid Spinel inside HDLC");
                        match (dec.cmd, dec.prop) {
                            (SpinelCmd::PropValueIs, Some(SpinelProp::LastStatus)) => {
                                assert!(!dec.payload.is_empty());
                                self.last_status_frames.push((
                                    dec.header.iid,
                                    dec.header.tid,
                                    dec.payload[0],
                                ));
                            }
                            (SpinelCmd::PropValueIs, Some(SpinelProp::PhyChan)) => {
                                assert!(!dec.payload.is_empty());
                                self.ctrl_phy_chan_replies.push((
                                    dec.header.iid,
                                    dec.header.tid,
                                    dec.payload[0],
                                ));
                            }
                            (SpinelCmd::PropValueIs, Some(SpinelProp::StreamRaw)) => {
                                self.rx_stream_frames += 1;
                            }
                            _ => {}
                        }
                    }
                    Some(Err(_)) => {
                        self.hdlc_errors += 1;
                    }
                    None => {}
                }
                if consumed == 0 {
                    break;
                }
            }
            n
        }

        fn drain_all_irregular(&mut self) {
            const CHUNKS: [usize; 9] = [1, 3, 7, 13, 29, 64, 17, 5, 113];
            let mut idx = 0;
            loop {
                let n = self.drain_chunk(CHUNKS[idx % CHUNKS.len()]);
                idx += 1;
                if n == 0 {
                    break;
                }
            }
        }
    }

    #[test]
    fn preemption_and_watermark_256_secured_tx_frames() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();

        open_multipan_rcp_init();

        // Drain initial dual-IID RESET_POWER_ON notifications.
        let mut boot_cap = UartCapture::new();
        boot_cap.drain_all_irregular();
        assert_eq!(boot_cap.hdlc_errors, 0);
        assert_eq!(boot_cap.last_status_frames.len(), 2);

        // Configure Thread PAN + security key + frame counter.
        let key_payload = make_rcp_mac_key_payload(1, &TEST_KEY);
        let setup_cmds = [
            encode_spinel_hdlc(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[15],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154PanId),
                &TEST_PAN_ID.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Saddr),
                &TEST_SHORT_ADDR.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Laddr),
                &TEST_EXT_ADDR.to_be_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacKey),
                &key_payload,
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacFrameCounter),
                &100u32.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                8,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ),
        ];
        for cmd in &setup_cmds {
            feed_hdlc(cmd);
        }
        boot_cap.drain_all_irregular();
        assert_eq!(boot_cap.hdlc_errors, 0);

        // Verify boot TX power (+5 dBm conducted) was synced into `MultipanRcp`.
        let rcp_tx_power = with_critical_section(|| {
            // SAFETY: `open_multipan_rcp_init` initialized `RCP_STATE`.
            unsafe { (*RCP_STATE.get()).assume_init_ref().tx_power_dbm() }
        });
        assert_eq!(rcp_tx_power, 5, "boot TX power must be synced to +5 dBm");

        // Enable ISR Enh-Ack + RX storm interleaving on every secured host TX iteration.
        PREEMPT_ENABLED.store(true, Ordering::Release);

        const TOTAL_TX: usize = 256;
        let mut cap = UartCapture::new();
        let mut expected_ctrl_probes = 0usize;
        let irregular_sizes = [7usize, 19, 3, 41, 11, 83, 5, 29, 127, 13];

        for i in 0..TOTAL_TX {
            let tx_tid = ((i % 14) + 1) as u8;
            let psdu = build_host_secured_tx_psdu((i as u8).wrapping_add(1));
            let meta = StreamRawTxMeta {
                channel: 15,
                max_csma_backoffs: 4,
                max_frame_retries: 0,
                csma_ca_enabled: true,
                is_header_updated: false,
                is_a_retransmit: false,
                is_security_processed: false,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            };
            let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
            let plen = encode_stream_raw_tx(&psdu, &meta, &mut raw_payload).unwrap();
            let tx_hdlc = encode_spinel_hdlc(
                Iid::Thread,
                tx_tid,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &raw_payload[..plen],
            );

            // Feed secured host TX -> runs software `Aes128` CCM* outside PRIMASK
            // (MUST NOT invoke hardware `efr32_radioaes_ccm_star_encrypt`).
            let hw_ccm_before = RADIOAES_CCM_CALLS.load(Ordering::Acquire);
            feed_hdlc(&tx_hdlc);
            assert_eq!(
                RADIOAES_CCM_CALLS.load(Ordering::Acquire),
                hw_ccm_before,
                "host TX CCM* must run in software Aes128 and never touch hardware RADIOAES"
            );

            // Interleave Enh-Ack ISR (using hardware RADIOAES) + RX storm saturating
            // `UART_TX_RING` past `UART_RX_TX_WATERMARK`.
            inject_isr_enh_ack_and_rx_storm();

            // Interleave a control `PropValueGet(PhyChan)` probe every 4th frame while
            // the UART TX ring is saturated at watermark.
            if i % 4 == 0 {
                let probe_tid = 15u8;
                let probe = encode_spinel_hdlc(
                    Iid::Thread,
                    probe_tid,
                    SpinelCmd::PropValueGet,
                    Some(SpinelProp::PhyChan),
                    &[],
                );
                feed_hdlc(&probe);
                expected_ctrl_probes += 1;
            }

            // Tick 1 (after Enh-Ack guard window completes) launches the host TX into mock RAIL;
            // Tick 2 polls `LAST_TX_POLL` and pushes `LastStatus(OK)` into the 2048 B reserved
            // headroom above watermark.
            MOCK_NOW_US.fetch_add(2_500, Ordering::AcqRel);
            open_multipan_rcp_tick();
            MOCK_NOW_US.fetch_add(1_500, Ordering::AcqRel);
            open_multipan_rcp_tick();

            // Irregular partial UART drains (keeps ring oscillating across watermark).
            let chunk_sz = irregular_sizes[i % irregular_sizes.len()];
            cap.drain_chunk(chunk_sz);
            cap.drain_chunk(chunk_sz * 3);
            // Periodically drain enough so the 2048 B control reserve stays healthy
            // while remaining saturated at the 6144 B RX watermark.
            if i % 8 == 7 {
                for _ in 0..8 {
                    cap.drain_chunk(67);
                }
            }
        }

        // Final irregular full drain.
        cap.drain_all_irregular();

        // (a) 0 HDLC CRC / interleaving errors.
        assert_eq!(
            cap.hdlc_errors, 0,
            "single-ring UART TX must produce 0 HDLC CRC/interleaving errors"
        );

        // (b) 100% control + 256/256 LastStatus delivery (with rx_dropped_at_watermark > 0).
        assert_eq!(
            cap.ctrl_phy_chan_replies.len(),
            expected_ctrl_probes,
            "100% of control PropValueGet probes must be delivered under watermark saturation"
        );
        for &(iid, tid, ch) in &cap.ctrl_phy_chan_replies {
            assert_eq!(iid, Iid::Thread);
            assert_eq!(tid, 15);
            assert_eq!(ch, 15);
        }
        assert_eq!(
            cap.last_status_frames.len(),
            TOTAL_TX,
            "256/256 host TX LastStatus replies must be delivered"
        );
        for (i, &(iid, tid, status)) in cap.last_status_frames.iter().enumerate() {
            assert_eq!(iid, Iid::Thread);
            assert_eq!(tid, ((i % 14) + 1) as u8);
            assert_eq!(status, SPINEL_STATUS_OK);
        }
        assert!(
            RX_DROPPED_AT_WATERMARK.load(Ordering::Acquire) > 0,
            "RX storm must have hit UART_RX_TX_WATERMARK and dropped excess RX frames"
        );
        assert!(
            PREEMPT_COUNT.load(Ordering::Acquire) >= TOTAL_TX,
            "every host TX CCM* must have exercised the preemption hook"
        );
        assert!(
            ENH_ACK_TX_COUNT.load(Ordering::Acquire) > 0,
            "Enh-Ack ISR must have encrypted & transmitted 2015 Enh-Acks"
        );
        assert_eq!(
            RADIOAES_CCM_CALLS.load(Ordering::Acquire),
            ENH_ACK_TX_COUNT.load(Ordering::Acquire),
            "hardware RADIOAES CCM* must be 100% exclusively used by the Enh-Ack ISR"
        );
        assert!(cap.rx_stream_frames > 0);

        // (c) 0 LAST_TX_POLL loss/leak.
        assert_eq!(
            LAST_TX_POLL.load(Ordering::Acquire),
            RailHalTxPoll::InFlight as u8,
            "no stale LAST_TX_POLL may remain latched after drain"
        );
        assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), TOTAL_TX);
        assert_eq!(HW_TX_POLLED_NON_INFLIGHT.load(Ordering::Acquire), TOTAL_TX);
    }

    #[test]
    fn abort_tx_clears_latched_last_tx_poll() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();

        let mut hal = Efr32RailHal { _private: () };
        LAST_TX_POLL.store(RailHalTxPoll::CompleteOk as u8, Ordering::Release);
        hal.abort_tx();

        assert_eq!(
            LAST_TX_POLL.load(Ordering::Acquire),
            RailHalTxPoll::InFlight as u8,
            "abort_tx must clear stale LAST_TX_POLL"
        );
        assert_eq!(hal.poll_tx_complete(), None);
        assert_eq!(ABORT_TX_COUNT.load(Ordering::Acquire), 1);
    }

    fn setup_thread_pan_for_tx_tests() {
        open_multipan_rcp_init();
        let mut boot_cap = UartCapture::new();
        boot_cap.drain_all_irregular();
        let setup_cmds = [
            encode_spinel_hdlc(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[15],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154PanId),
                &TEST_PAN_ID.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Saddr),
                &TEST_SHORT_ADDR.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ),
        ];
        for cmd in &setup_cmds {
            feed_hdlc(cmd);
        }
        boot_cap.drain_all_irregular();
    }

    fn build_unsecured_tx_psdu(seq: u8, ack_request: bool) -> Vec<u8> {
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(PEER_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(TEST_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: b"perf02-tx",
        };
        let mut raw = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut raw).unwrap();
        raw[..n].to_vec()
    }

    fn build_imm_ack_psdu(seq: u8) -> Vec<u8> {
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Ack,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::None,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::None,
            },
            seq_num: Some(seq),
            dst_pan_id: None,
            dst_addr: Addr::None,
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[],
        };
        let mut raw = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut raw).unwrap();
        raw[..n].to_vec()
    }

    #[test]
    fn idle_fast_path_and_ack_wait_flags() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();
        setup_thread_pan_for_tx_tests();

        // After init + config, idle tick takes the lock-free fast path.
        assert!(!TX_POLL_NEEDED.load(Ordering::Acquire));
        assert!(!HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));
        open_multipan_rcp_tick();
        assert!(LAST_ALLOW_CAL.load(Ordering::Acquire));
        assert!(!TX_POLL_NEEDED.load(Ordering::Acquire));

        // Enqueue an AckReq=1 host TX -> TX_POLL_NEEDED becomes true.
        let seq = 0x42u8;
        let psdu = build_unsecured_tx_psdu(seq, true);
        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
        let plen = encode_stream_raw_tx(&psdu, &meta, &mut raw_payload).unwrap();
        let tx_hdlc = encode_spinel_hdlc(
            Iid::Thread,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen],
        );
        feed_hdlc(&tx_hdlc);
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Tick 1 launches TX -> enters pending_ack_wait (HAS_PENDING_ACK_WAIT = true).
        open_multipan_rcp_tick();
        assert!(HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Tick 2 polls TX complete while awaiting ACK -> allow_cal MUST be false.
        open_multipan_rcp_tick();
        assert!(!LAST_ALLOW_CAL.load(Ordering::Acquire));
        assert!(HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Incoming matching Imm-Ack via ISR clears HAS_PENDING_ACK_WAIT and keeps
        // TX_POLL_NEEDED = true so `pending_tx_done` is drained on the next tick.
        let ack = build_imm_ack_psdu(seq);
        let now = MOCK_NOW_US.fetch_add(300, Ordering::AcqRel);
        // SAFETY: `ack` is a valid PSDU slice.
        unsafe {
            open_multipan_on_frame_received(
                ptr::null_mut(),
                ack.as_ptr(),
                ack.len(),
                now + 300,
                -50,
                220,
            );
        }
        assert!(!HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Tick 3 drains pending_tx_done (pass 0) and reaches Idle (pass 1) -> TX_POLL_NEEDED = false.
        // Because TX_POLL_NEEDED was still armed on entry, allow_cal stays false during Tick 3.
        open_multipan_rcp_tick();
        assert!(!LAST_ALLOW_CAL.load(Ordering::Acquire));
        assert!(!TX_POLL_NEEDED.load(Ordering::Acquire));

        // Tick 4 (fully idle) re-enables calibration.
        open_multipan_rcp_tick();
        assert!(LAST_ALLOW_CAL.load(Ordering::Acquire));
        assert!(!TX_POLL_NEEDED.load(Ordering::Acquire));

        let mut cap = UartCapture::new();
        cap.drain_all_irregular();
        assert_eq!(cap.hdlc_errors, 0);
        assert_eq!(
            cap.last_status_frames,
            std::vec![(Iid::Thread, 9, SPINEL_STATUS_OK)]
        );
    }

    #[test]
    fn ring_full_backpressure_preserves_last_status() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();
        setup_thread_pan_for_tx_tests();

        let psdu = build_unsecured_tx_psdu(0x77, false);
        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
        let plen = encode_stream_raw_tx(&psdu, &meta, &mut raw_payload).unwrap();
        let tx_hdlc = encode_spinel_hdlc(
            Iid::Thread,
            11,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen],
        );
        feed_hdlc(&tx_hdlc);

        // Tick 1 launches the broadcast TX into mock RAIL (completes immediately in mock).
        open_multipan_rcp_tick();
        assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), 1);

        // Artificially fill `UART_TX_RING` so free_space() < MAX_HDLC_ENCODED_FRAME_LEN.
        with_critical_section(|| {
            // SAFETY: Single-threaded test holding `TEST_LOCK`.
            let tx_ring = unsafe { &mut *UART_TX_RING.get() };
            let fill_len = UART_TX_RING_CAP - (MAX_HDLC_ENCODED_FRAME_LEN - 1);
            let filler = std::vec![HDLC_FLAG; fill_len];
            assert!(tx_ring.push_raw_slice(&filler));
            UART_TX_NON_EMPTY.store(true, Ordering::Release);
            assert!(tx_ring.free_space() < MAX_HDLC_ENCODED_FRAME_LEN);
        });

        // Tick 2 must defer `poll_tx_with_spinel` instead of dropping LastStatus.
        open_multipan_rcp_tick();
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));
        assert_eq!(
            LAST_TX_POLL.load(Ordering::Acquire),
            RailHalTxPoll::CompleteOk as u8,
            "deferred poll must preserve LAST_TX_POLL until ring has headroom"
        );

        // Drain the filler bytes so ring has plenty of headroom, then tick again.
        let mut cap = UartCapture::new();
        cap.drain_all_irregular();
        assert!(cap.last_status_frames.is_empty());

        open_multipan_rcp_tick();
        assert!(!TX_POLL_NEEDED.load(Ordering::Acquire));

        cap.drain_all_irregular();
        assert_eq!(cap.hdlc_errors, 0);
        assert_eq!(
            cap.last_status_frames,
            std::vec![(Iid::Thread, 11, SPINEL_STATUS_OK)]
        );
    }

    #[test]
    fn byte_ring_push_raw_slice_wraparound() {
        let mut ring: ByteRing<16> = ByteRing::new();
        assert_eq!(ring.free_space(), 16);
        assert!(ring.push_raw_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]));
        assert_eq!(ring.free_space(), 6);

        let mut out = [0u8; 8];
        assert_eq!(ring.pop_slice(&mut out), 8);
        assert_eq!(out, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(ring.free_space(), 14);

        // Wraparound push spanning tail=10..16 (6 B) + 0..6 (6 B) = 12 B.
        let wrap = [11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22];
        assert!(ring.push_raw_slice(&wrap));
        assert_eq!(ring.free_space(), 2);

        // Oversized push fails atomically without mutating ring.
        assert!(!ring.push_raw_slice(&[99, 98, 97]));
        assert_eq!(ring.free_space(), 2);

        let mut all = [0u8; 14];
        assert_eq!(ring.pop_slice(&mut all), 14);
        assert_eq!(all, [9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22]);
        assert_eq!(ring.free_space(), 16);
    }

    #[test]
    fn no_ack_retry_backoff_keeps_tx_poll_needed_armed_until_wakeup() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();
        setup_thread_pan_for_tx_tests();

        // Part 1: Deterministic backoff/delayed TX (TxPollOutcome::Idle with arbiter.total_pending() > 0)
        // must keep TX_POLL_NEEDED armed and allow_cal == false across intermediate ticks until wakeup.
        let now0 = MOCK_NOW_US.load(Ordering::Acquire);
        let delayed_psdu = build_unsecured_tx_psdu(0x31, false);
        let delayed_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 10_000,
            tx_delay_base_time_us: now0 as u32,
        };
        let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
        let plen = encode_stream_raw_tx(&delayed_psdu, &delayed_meta, &mut raw_payload).unwrap();
        let delayed_hdlc = encode_spinel_hdlc(
            Iid::Thread,
            6,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen],
        );
        feed_hdlc(&delayed_hdlc);
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Intermediate ticks before wakeup: arbiter returns Idle, but total_pending() == 1 ->
        // TX_POLL_NEEDED MUST stay true and allow_cal MUST stay false.
        for _ in 0..4 {
            MOCK_NOW_US.fetch_add(1_000, Ordering::AcqRel);
            open_multipan_rcp_tick();
            assert!(
                TX_POLL_NEEDED.load(Ordering::Acquire),
                "TX_POLL_NEEDED must stay armed while a delayed/backed-off TX is queued"
            );
            assert!(
                !LAST_ALLOW_CAL.load(Ordering::Acquire),
                "allow_cal must stay false while TX_POLL_NEEDED is armed"
            );
            assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), 0);
        }

        // Advance past tx_delay_us with ZERO new UART/ISR events -> frame launches cleanly.
        MOCK_NOW_US.fetch_add(7_000, Ordering::AcqRel);
        open_multipan_rcp_tick();
        assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), 1);
        open_multipan_rcp_tick();
        assert!(!TX_POLL_NEEDED.load(Ordering::Acquire));

        let mut cap = UartCapture::new();
        cap.drain_all_irregular();
        assert_eq!(cap.hdlc_errors, 0);
        assert_eq!(
            cap.last_status_frames,
            std::vec![(Iid::Thread, 6, SPINEL_STATUS_OK)]
        );
        cap.last_status_frames.clear();

        // Part 2: PendingAckWait timeout + max_frame_retries=1 -> TX_POLL_NEEDED stays armed
        // and allow_cal stays false across all intermediate ticks until attempt 2 launches
        // with ZERO new UART or ISR events.
        let seq = 0x5Au8;
        let retry_psdu = build_unsecured_tx_psdu(seq, true);
        let retry_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 1,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let plen2 = encode_stream_raw_tx(&retry_psdu, &retry_meta, &mut raw_payload).unwrap();
        let retry_hdlc = encode_spinel_hdlc(
            Iid::Thread,
            7,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen2],
        );
        feed_hdlc(&retry_hdlc);
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Tick 1 launches attempt 1; Tick 2 polls CompleteOk and arms ACK timeout.
        open_multipan_rcp_tick();
        assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), 2);
        assert!(HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));
        open_multipan_rcp_tick();
        assert!(!LAST_ALLOW_CAL.load(Ordering::Acquire));
        assert!(HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Advance past DEFAULT_ACK_TIMEOUT_US (4_000 us) with NO incoming ACK -> PendingAckWait expires.
        MOCK_NOW_US.fetch_add(4_500, Ordering::AcqRel);
        open_multipan_rcp_tick();
        assert!(
            TX_POLL_NEEDED.load(Ordering::Acquire),
            "TX_POLL_NEEDED must remain armed after NO_ACK timeout while retry is pending/backed-off"
        );
        assert!(!LAST_ALLOW_CAL.load(Ordering::Acquire));

        // Step clock forward in 500 us increments with zero UART/ISR events until attempt 2 launches.
        let mut ticks = 0usize;
        while HOST_TX_LAUNCHED.load(Ordering::Acquire) < 3 && ticks < 100 {
            assert!(
                TX_POLL_NEEDED.load(Ordering::Acquire),
                "TX_POLL_NEEDED dropped prematurely during NO_ACK retry backoff (tick {ticks})"
            );
            MOCK_NOW_US.fetch_add(500, Ordering::AcqRel);
            open_multipan_rcp_tick();
            assert!(
                !LAST_ALLOW_CAL.load(Ordering::Acquire),
                "allow_cal must remain false while NO_ACK retry backoff is active"
            );
            ticks += 1;
        }
        assert_eq!(
            HOST_TX_LAUNCHED.load(Ordering::Acquire),
            3,
            "attempt 2 must launch autonomously on wakeup with zero new UART/ISR events"
        );
        assert!(HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Poll attempt 2 CompleteOk, then deliver matching Imm-Ack via ISR.
        open_multipan_rcp_tick();
        let ack = build_imm_ack_psdu(seq);
        let now_ack = MOCK_NOW_US.fetch_add(300, Ordering::AcqRel);
        // SAFETY: `ack` is a valid PSDU slice.
        unsafe {
            open_multipan_on_frame_received(
                ptr::null_mut(),
                ack.as_ptr(),
                ack.len(),
                now_ack + 300,
                -52,
                225,
            );
        }
        open_multipan_rcp_tick();
        assert!(!TX_POLL_NEEDED.load(Ordering::Acquire));
        // Next idle tick re-enables calibration.
        open_multipan_rcp_tick();
        assert!(LAST_ALLOW_CAL.load(Ordering::Acquire));

        cap.drain_all_irregular();
        assert_eq!(cap.hdlc_errors, 0);
        assert_eq!(
            cap.last_status_frames,
            std::vec![(Iid::Thread, 7, SPINEL_STATUS_OK)]
        );
    }

    #[test]
    fn rx_in_progress_defers_tick_until_eof_or_abort() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();
        setup_thread_pan_for_tx_tests();

        let psdu = build_unsecured_tx_psdu(0x63, false);
        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
        let plen = encode_stream_raw_tx(&psdu, &meta, &mut raw_payload).unwrap();
        let tx_hdlc = encode_spinel_hdlc(
            Iid::Thread,
            8,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen],
        );
        feed_hdlc(&tx_hdlc);
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Simulate SYNC1_DETECT -> RX_IN_PROGRESS becomes true.
        // SAFETY: Null ctx is accepted by `open_multipan_on_rx_frame_start`.
        unsafe { open_multipan_on_rx_frame_start(ptr::null_mut()) };
        assert!(RX_IN_PROGRESS.load(Ordering::Acquire));

        // Tick while RX is in progress (and no ACK wait): skips critical section / TX launch,
        // keeps TX_POLL_NEEDED armed and allow_cal == false.
        open_multipan_rcp_tick();
        assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), 0);
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));
        assert!(!LAST_ALLOW_CAL.load(Ordering::Acquire));

        // RX abort (or 5 ms stuck-RX watchdog callback) clears RX_IN_PROGRESS.
        // SAFETY: Null ctx is accepted by `open_multipan_on_rx_abort`.
        unsafe { open_multipan_on_rx_abort(ptr::null_mut()) };
        assert!(!RX_IN_PROGRESS.load(Ordering::Acquire));

        // Next tick immediately launches the queued host TX.
        open_multipan_rcp_tick();
        assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), 1);
        open_multipan_rcp_tick();
        assert!(!TX_POLL_NEEDED.load(Ordering::Acquire));
    }

    #[test]
    fn rx_in_progress_drains_tx_done_and_preserves_pending_ack_wait() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();
        setup_thread_pan_for_tx_tests();

        // Part 1: Broadcast (AckReq=0) TX completes while RX_IN_PROGRESS == true ->
        // LastStatus(OK) MUST still drain immediately (not blocked by RX_IN_PROGRESS).
        let bcast = build_unsecured_tx_psdu(0x71, false);
        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
        let plen = encode_stream_raw_tx(&bcast, &meta, &mut raw_payload).unwrap();
        let tx_hdlc = encode_spinel_hdlc(
            Iid::Thread,
            12,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen],
        );
        feed_hdlc(&tx_hdlc);
        open_multipan_rcp_tick();
        assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), 1);

        // Start incoming RX before polling TX completion.
        // SAFETY: Null ctx is accepted by `open_multipan_on_rx_frame_start`.
        unsafe { open_multipan_on_rx_frame_start(ptr::null_mut()) };
        assert!(RX_IN_PROGRESS.load(Ordering::Acquire));

        open_multipan_rcp_tick();
        let mut cap = UartCapture::new();
        cap.drain_all_irregular();
        assert_eq!(cap.hdlc_errors, 0);
        assert_eq!(
            cap.last_status_frames,
            std::vec![(Iid::Thread, 12, SPINEL_STATUS_OK)],
            "TX-done LastStatus must drain even while RX_IN_PROGRESS is true"
        );
        cap.last_status_frames.clear();
        // SAFETY: Null ctx is accepted by `open_multipan_on_rx_abort`.
        unsafe { open_multipan_on_rx_abort(ptr::null_mut()) };

        // Part 2: PendingAckWait MUST NOT expire while RX_IN_PROGRESS == true (mid-air ACK).
        let seq = 0x72u8;
        let unicast = build_unsecured_tx_psdu(seq, true);
        let plen2 = encode_stream_raw_tx(&unicast, &meta, &mut raw_payload).unwrap();
        let tx_hdlc2 = encode_spinel_hdlc(
            Iid::Thread,
            13,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen2],
        );
        feed_hdlc(&tx_hdlc2);
        // Launch + arm PendingAckWait deadline.
        open_multipan_rcp_tick();
        open_multipan_rcp_tick();
        assert!(HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));

        // Incoming Imm-Ack starts (SYNC1) and clock crosses DEFAULT_ACK_TIMEOUT_US before EOF.
        // SAFETY: Null ctx is accepted by `open_multipan_on_rx_frame_start`.
        unsafe { open_multipan_on_rx_frame_start(ptr::null_mut()) };
        MOCK_NOW_US.fetch_add(4_500, Ordering::AcqRel);
        open_multipan_rcp_tick();
        assert!(
            HAS_PENDING_ACK_WAIT.load(Ordering::Acquire),
            "PendingAckWait must not expire while an incoming ACK is mid-air (RX_IN_PROGRESS)"
        );

        // Deliver matching Imm-Ack EOF 50 us later -> matches and reports SPINEL_STATUS_OK!
        let ack = build_imm_ack_psdu(seq);
        let now_eof = MOCK_NOW_US.fetch_add(50, Ordering::AcqRel) + 50;
        // SAFETY: `ack` is a valid PSDU slice.
        unsafe {
            open_multipan_on_frame_received(
                ptr::null_mut(),
                ack.as_ptr(),
                ack.len(),
                now_eof,
                -50,
                220,
            );
        }
        assert!(!RX_IN_PROGRESS.load(Ordering::Acquire));
        assert!(!HAS_PENDING_ACK_WAIT.load(Ordering::Acquire));
        assert!(HAS_PENDING_TX_DONE.load(Ordering::Acquire));

        // Even if another RX starts immediately before next tick, pending_tx_done still drains!
        // SAFETY: Null ctx is accepted by `open_multipan_on_rx_frame_start`.
        unsafe { open_multipan_on_rx_frame_start(ptr::null_mut()) };
        open_multipan_rcp_tick();
        cap.drain_all_irregular();
        assert_eq!(cap.hdlc_errors, 0);
        assert_eq!(
            cap.last_status_frames,
            std::vec![(Iid::Thread, 13, SPINEL_STATUS_OK)]
        );
    }

    #[test]
    fn is_tx_in_flight_guards_unconsumed_tx_errors() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();
        LAST_TX_POLL.store(RailHalTxPoll::InFlight as u8, Ordering::Release);

        let hal = Efr32RailHal { _private: () };
        assert!(!hal.is_tx_in_flight());

        // CompleteOk in LAST_TX_POLL or C shim is NOT an unconsumed error.
        LAST_TX_POLL.store(RailHalTxPoll::CompleteOk as u8, Ordering::Release);
        assert!(!hal.is_tx_in_flight());
        LAST_TX_POLL.store(RailHalTxPoll::InFlight as u8, Ordering::Release);
        MOCK_TX_PENDING.store(RailHalTxPoll::CompleteOk as u8, Ordering::Release);
        assert!(!hal.is_tx_in_flight());
        MOCK_TX_PENDING.store(RailHalTxPoll::InFlight as u8, Ordering::Release);

        // Non-OK error states in LAST_TX_POLL must report is_tx_in_flight() == true.
        for err_state in [
            RailHalTxPoll::CompleteChannelBusy,
            RailHalTxPoll::CompleteFault,
            RailHalTxPoll::CompletePreempted,
        ] {
            LAST_TX_POLL.store(err_state as u8, Ordering::Release);
            assert!(
                hal.is_tx_in_flight(),
                "LAST_TX_POLL={err_state:?} must keep is_tx_in_flight() == true"
            );
        }
        LAST_TX_POLL.store(RailHalTxPoll::InFlight as u8, Ordering::Release);

        // Non-OK error states in C shim (MOCK_TX_PENDING) must also report is_tx_in_flight() == true.
        for err_state in [
            RailHalTxPoll::CompleteChannelBusy,
            RailHalTxPoll::CompleteFault,
            RailHalTxPoll::CompletePreempted,
        ] {
            MOCK_TX_PENDING.store(err_state as u8, Ordering::Release);
            assert!(
                hal.is_tx_in_flight(),
                "C shim state {err_state:?} must keep is_tx_in_flight() == true"
            );
        }
        MOCK_TX_PENDING.store(RailHalTxPoll::InFlight as u8, Ordering::Release);
        assert!(!hal.is_tx_in_flight());
    }

    #[test]
    fn micro_hop_keeps_tx_poll_needed_armed_and_snaps_back_even_when_uart_ring_full() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();
        setup_thread_pan_for_tx_tests();

        // Enable sibling Zigbee PAN so off-channel StreamRaw triggers an opportunistic micro-hop.
        let zb_pan = encode_spinel_hdlc(
            Iid::Zigbee,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &0x1A62u16.to_le_bytes(),
        );
        let zb_phy = encode_spinel_hdlc(
            Iid::Zigbee,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyEnabled),
            &[1],
        );
        feed_hdlc(&zb_pan);
        feed_hdlc(&zb_phy);
        let mut cap = UartCapture::new();
        cap.drain_all_irregular();

        // Verify Efr32RailHal::is_tx_in_flight() reflects rail_hal_is_radio_tx_busy().
        let mut hal = Efr32RailHal { _private: () };
        assert!(!hal.is_tx_in_flight());
        MOCK_RADIO_TX_BUSY.store(true, Ordering::Release);
        assert!(hal.is_tx_in_flight());
        MOCK_RADIO_TX_BUSY.store(false, Ordering::Release);

        // Verify Efr32RailHal::set_channel() preserves RX_IN_PROGRESS on no-op or invalid
        // channel, and clears RX_IN_PROGRESS only when the channel actually changes.
        RX_IN_PROGRESS.store(true, Ordering::Release);
        hal.set_channel(15); // same channel -> no-op
        assert!(RX_IN_PROGRESS.load(Ordering::Acquire));
        hal.set_channel(99); // invalid channel -> no-op
        assert!(RX_IN_PROGRESS.load(Ordering::Acquire));
        hal.set_channel(20); // actual change -> clears RX_IN_PROGRESS
        assert!(!RX_IN_PROGRESS.load(Ordering::Acquire));
        hal.set_channel(15); // restore home Ch 15

        // Send off-channel Thread probe on Ch 25.
        let psdu = build_unsecured_tx_psdu(0x88, false);
        let meta = StreamRawTxMeta {
            channel: 25,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
        let plen = encode_stream_raw_tx(&psdu, &meta, &mut raw_payload).unwrap();
        let tx_hdlc = encode_spinel_hdlc(
            Iid::Thread,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen],
        );
        feed_hdlc(&tx_hdlc);
        assert_eq!(MOCK_CHANNEL.load(Ordering::Acquire), 25);
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));

        // Launch + complete off-channel TX; TX_POLL_NEEDED MUST stay true and allow_cal false
        // while the 12 ms listen dwell is still active!
        open_multipan_rcp_tick();
        open_multipan_rcp_tick();
        open_multipan_rcp_tick();
        assert_eq!(MOCK_CHANNEL.load(Ordering::Acquire), 25);
        assert!(
            TX_POLL_NEEDED.load(Ordering::Acquire),
            "TX_POLL_NEEDED must stay armed while micro-hop is active"
        );
        assert!(
            !LAST_ALLOW_CAL.load(Ordering::Acquire),
            "allow_cal must stay false while off-channel"
        );

        // Saturate UART_TX_RING below MAX_HDLC_ENCODED_FRAME_LEN free space, advance clock
        // past micro-hop deadline, and tick: snap-back MUST still run before the UART ring check!
        with_critical_section(|| {
            // SAFETY: Single-threaded test under TEST_LOCK.
            let tx_ring = unsafe { &mut *UART_TX_RING.get() };
            let filler = [0xAAu8; 256];
            while tx_ring.free_space() >= MAX_HDLC_ENCODED_FRAME_LEN {
                let _ = tx_ring.push_raw_slice(&filler);
            }
        });
        MOCK_NOW_US.fetch_add(25_000, Ordering::AcqRel);
        open_multipan_rcp_tick();
        assert_eq!(
            MOCK_CHANNEL.load(Ordering::Acquire),
            15,
            "micro-hop must snap back to home Ch 15 even when UART_TX_RING is full"
        );
    }

    #[test]
    fn rx_hdlc_deferred_from_isr_to_tick_and_poll_throttle() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();
        setup_thread_pan_for_tx_tests();

        // 1. Receiving a frame in RAIL ISR must NOT push into UART_TX_RING directly;
        //    it queues into RX_SPINEL_RING and only encodes into UART_TX_RING on tick.
        let storm = build_rx_storm_frame(0x33);
        let now = MOCK_NOW_US.load(Ordering::Acquire);
        // SAFETY: `storm` is a valid PSDU slice.
        unsafe {
            open_multipan_on_frame_received(
                ptr::null_mut(),
                storm.as_ptr(),
                storm.len(),
                now + 100,
                -58,
                215,
            );
        }
        assert!(
            !UART_TX_NON_EMPTY.load(Ordering::Acquire),
            "ISR must defer HDLC encoding out of UART_TX_RING until open_multipan_rcp_tick()"
        );

        open_multipan_rcp_tick();
        assert!(
            UART_TX_NON_EMPTY.load(Ordering::Acquire),
            "open_multipan_rcp_tick() must drain & HDLC-encode RX_SPINEL_RING into UART_TX_RING"
        );
        let mut cap = UartCapture::new();
        cap.drain_all_irregular();
        assert_eq!(cap.hdlc_errors, 0);
        assert_eq!(cap.rx_stream_frames, 1);

        // 2. While waiting on a delayed TX, open_multipan_rcp_tick() arms TX_POLL_THROTTLED
        //    and skips redundant polls until TX_POLL_THROTTLE_US (100 us) elapses.
        let now0 = MOCK_NOW_US.load(Ordering::Acquire);
        let delayed_psdu = build_unsecured_tx_psdu(0x44, false);
        let delayed_meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: true,
            tx_delay_us: 2_000,
            tx_delay_base_time_us: now0 as u32,
        };
        let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
        let plen = encode_stream_raw_tx(&delayed_psdu, &delayed_meta, &mut raw_payload).unwrap();
        let delayed_hdlc = encode_spinel_hdlc(
            Iid::Thread,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::StreamRaw),
            &raw_payload[..plen],
        );
        feed_hdlc(&delayed_hdlc);
        assert!(TX_POLL_NEEDED.load(Ordering::Acquire));
        assert!(!TX_POLL_THROTTLED.load(Ordering::Acquire));

        open_multipan_rcp_tick();
        assert!(
            TX_POLL_THROTTLED.load(Ordering::Acquire),
            "waiting on delayed TX must arm TX_POLL_THROTTLED"
        );

        // Advance only 50 us (< 100 us): remains throttled.
        MOCK_NOW_US.fetch_add(50, Ordering::AcqRel);
        open_multipan_rcp_tick();
        assert!(TX_POLL_THROTTLED.load(Ordering::Acquire));

        // Advance past 2_000 us delay: wakes and launches cleanly.
        MOCK_NOW_US.fetch_add(2_500, Ordering::AcqRel);
        open_multipan_rcp_tick();
        assert_eq!(HOST_TX_LAUNCHED.load(Ordering::Acquire), 1);
    }

    #[test]
    fn peek_consume_wraparound_and_free_space_protection() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();

        // Part 1: Direct ByteRing<16> wraparound + free_space protection while peeked.
        let mut ring: ByteRing<16> = ByteRing::new();
        assert!(ring.peek_contiguous().is_empty());
        assert!(ring.push_raw_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]));
        assert_eq!(ring.free_space(), 6);

        // Peeking does NOT advance head or free space, protecting in-flight DMA bytes.
        assert_eq!(ring.peek_contiguous(), &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(ring.free_space(), 6);
        assert!(ring.push_raw_slice(&[11, 12, 13, 14, 15, 16]));
        assert_eq!(ring.free_space(), 0);
        assert!(!ring.push_raw_slice(&[99]));

        // Consume first 8 bytes (simulating DMA completion) -> head = 8, len = 8.
        ring.consume(8);
        assert_eq!(ring.free_space(), 8);
        assert_eq!(ring.peek_contiguous(), &[9, 10, 11, 12, 13, 14, 15, 16]);

        // Push 6 bytes wrapping into indices 0..6 -> free_space = 2.
        assert!(ring.push_raw_slice(&[17, 18, 19, 20, 21, 22]));
        assert_eq!(ring.free_space(), 2);
        // Contiguous peek stops at buffer end [8..16] (never crosses wrap boundary).
        assert_eq!(ring.peek_contiguous(), &[9, 10, 11, 12, 13, 14, 15, 16]);
        // In-flight bytes remain protected: 3-byte push must fail.
        assert!(!ring.push_raw_slice(&[100, 101, 102]));

        // Consume tail segment -> head wraps to 0; next peek returns wrapped prefix [0..6].
        ring.consume(8);
        assert_eq!(ring.free_space(), 10);
        assert_eq!(ring.peek_contiguous(), &[17, 18, 19, 20, 21, 22]);

        // Consume remaining bytes (even over-consume clamps safely to len).
        ring.consume(99);
        assert_eq!(ring.free_space(), 16);
        assert!(ring.peek_contiguous().is_empty());

        // Part 2: C ABI peek/consume wraparound on global UART_TX_RING + throttle wake.
        open_multipan_rcp_init();
        // Null pointer guards.
        let mut p: *const u8 = ptr::null();
        let mut l: usize = 123;
        assert!(!open_multipan_rcp_peek_uart_tx_chunk(
            ptr::null_mut(),
            &mut l
        ));
        assert!(!open_multipan_rcp_peek_uart_tx_chunk(
            &mut p,
            ptr::null_mut()
        ));

        // Drain initial reset notifications via peek/consume.
        while open_multipan_rcp_peek_uart_tx_chunk(&mut p, &mut l) {
            assert!(!p.is_null() && l > 0);
            open_multipan_rcp_consume_uart_tx_chunk(l);
        }
        assert!(!UART_TX_NON_EMPTY.load(Ordering::Acquire));
        assert!(p.is_null() && l == 0);

        // Advance head near end of 8192 B ring so next push wraps across index 0.
        with_critical_section(|| {
            // SAFETY: Single-threaded test holding `TEST_LOCK`.
            let tx_ring = unsafe { &mut *UART_TX_RING.get() };
            tx_ring.clear();
            let pad = std::vec![0x11u8; UART_TX_RING_CAP - 100];
            assert!(tx_ring.push_raw_slice(&pad));
            tx_ring.consume(UART_TX_RING_CAP - 100);
            assert_eq!(tx_ring.head, UART_TX_RING_CAP - 100);
            assert_eq!(tx_ring.len, 0);

            // Push 250 bytes: 100 bytes at [8092..8192] + 150 bytes wrapped at [0..150].
            let mut pattern = Vec::with_capacity(250);
            for i in 0..250u8 {
                pattern.push(i);
            }
            assert!(tx_ring.push_raw_slice(&pattern));
            UART_TX_NON_EMPTY.store(true, Ordering::Release);
        });

        // Peek segment 1: exactly 100 bytes before wrap, free_space unchanged.
        assert!(open_multipan_rcp_peek_uart_tx_chunk(&mut p, &mut l));
        assert_eq!(l, 100);
        // SAFETY: `p` points into `UART_TX_RING.buf` for `l` bytes.
        let seg1 = unsafe { slice::from_raw_parts(p, l) }.to_vec();
        assert_eq!(seg1, (0..100u8).collect::<Vec<u8>>());
        with_critical_section(|| {
            // SAFETY: Single-threaded test holding `TEST_LOCK`.
            let tx_ring = unsafe { &*UART_TX_RING.get() };
            assert_eq!(tx_ring.free_space(), UART_TX_RING_CAP - 250);
        });

        // Consume segment 1 -> clears TX_POLL_THROTTLED and exposes wrapped segment 2.
        TX_POLL_THROTTLED.store(true, Ordering::Release);
        open_multipan_rcp_consume_uart_tx_chunk(100);
        assert!(!TX_POLL_THROTTLED.load(Ordering::Acquire));
        assert!(UART_TX_NON_EMPTY.load(Ordering::Acquire));

        assert!(open_multipan_rcp_peek_uart_tx_chunk(&mut p, &mut l));
        assert_eq!(l, 150);
        // SAFETY: `p` points into `UART_TX_RING.buf` for `l` bytes.
        let seg2 = unsafe { slice::from_raw_parts(p, l) }.to_vec();
        assert_eq!(seg2, (100..250u8).collect::<Vec<u8>>());

        open_multipan_rcp_consume_uart_tx_chunk(150);
        assert!(!UART_TX_NON_EMPTY.load(Ordering::Acquire));
        assert!(!open_multipan_rcp_peek_uart_tx_chunk(&mut p, &mut l));
        assert!(p.is_null() && l == 0);
    }

    #[test]
    fn cached_sw_aes_key_rotation_and_zeroization() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_mock_state();

        // Part 1: Direct SwAesKeyCache hit/miss, per-IID isolation, rotation, and clear.
        let key_a1 = [0x11u8; 16];
        let key_a2 = [0x22u8; 16];
        let key_b1 = [0x33u8; 16];
        let mut cache = SwAesKeyCache::new();
        assert_eq!(cache.expansions, 0);

        let mut blk_cached = [0x5Au8; 16];
        cache
            .get_or_expand(Iid::Thread, &key_a1)
            .encrypt_block(&mut blk_cached);
        assert_eq!(cache.expansions, 1);

        let mut blk_ref = [0x5Au8; 16];
        Aes128::new(&key_a1).encrypt_block(&mut blk_ref);
        assert_eq!(blk_cached, blk_ref);

        // Cache hit on Thread with same key: zero additional expansions.
        let _ = cache.get_or_expand(Iid::Thread, &key_a1);
        assert_eq!(cache.expansions, 1);

        // Independent Zigbee slot expands once; Thread slot stays hot.
        let mut zb_blk = [0xA5u8; 16];
        cache
            .get_or_expand(Iid::Zigbee, &key_b1)
            .encrypt_block(&mut zb_blk);
        assert_eq!(cache.expansions, 2);
        let _ = cache.get_or_expand(Iid::Thread, &key_a1);
        let _ = cache.get_or_expand(Iid::Zigbee, &key_b1);
        assert_eq!(cache.expansions, 2);

        // Key rotation on Thread invalidates old slot and matches fresh Aes128::new(&key_a2).
        let mut rot_cached = [0x5Au8; 16];
        cache
            .get_or_expand(Iid::Thread, &key_a2)
            .encrypt_block(&mut rot_cached);
        assert_eq!(cache.expansions, 3);
        let mut rot_ref = [0x5Au8; 16];
        Aes128::new(&key_a2).encrypt_block(&mut rot_ref);
        assert_eq!(rot_cached, rot_ref);
        assert_ne!(rot_cached, blk_ref);

        // Clear zeroizes and drops both slots.
        cache.clear();
        assert!(cache.slots[0].is_none());
        assert!(cache.slots[1].is_none());
        assert_eq!(cache.expansions, 0);

        // Part 2: End-to-end secured host TX via open_multipan_rcp_feed_uart_bytes.
        open_multipan_rcp_init();
        let mut cap = UartCapture::new();
        cap.drain_all_irregular();

        let key1_payload = make_rcp_mac_key_payload(1, &TEST_KEY);
        let setup_cmds = [
            encode_spinel_hdlc(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[15],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154PanId),
                &TEST_PAN_ID.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Saddr),
                &TEST_SHORT_ADDR.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Laddr),
                &TEST_EXT_ADDR.to_be_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacKey),
                &key1_payload,
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                6,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::RcpMacFrameCounter),
                &200u32.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                7,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                8,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ),
        ];
        for cmd in &setup_cmds {
            feed_hdlc(cmd);
        }
        cap.drain_all_irregular();

        let meta = StreamRawTxMeta {
            channel: 15,
            max_csma_backoffs: 4,
            max_frame_retries: 0,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: false,
            is_security_processed: false,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        };
        let send_secured = |seq: u8, tid: u8| {
            let psdu = build_host_secured_tx_psdu(seq);
            let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
            let plen = encode_stream_raw_tx(&psdu, &meta, &mut raw_payload).unwrap();
            let tx_hdlc = encode_spinel_hdlc(
                Iid::Thread,
                tid,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::StreamRaw),
                &raw_payload[..plen],
            );
            feed_hdlc(&tx_hdlc);
            MOCK_NOW_US.fetch_add(1_000, Ordering::AcqRel);
            open_multipan_rcp_tick();
            MOCK_NOW_US.fetch_add(1_000, Ordering::AcqRel);
            open_multipan_rcp_tick();
        };

        // 3 secured host TX frames with key1 -> exactly 1 key expansion, 0 HW RADIOAES calls.
        for i in 0..3u8 {
            send_secured(10 + i, 1 + i);
        }
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        assert_eq!(unsafe { (*SW_AES_CACHE.get()).expansions }, 1);
        assert_eq!(RADIOAES_CCM_CALLS.load(Ordering::Acquire), 0);

        // Rotate Thread key to key2 and send 2 more secured frames -> 1 more expansion (total 2).
        let key2 = [0x99u8; 16];
        let key2_payload = make_rcp_mac_key_payload(1, &key2);
        let rot_cmd = encode_spinel_hdlc(
            Iid::Thread,
            9,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &key2_payload,
        );
        feed_hdlc(&rot_cmd);
        for i in 0..2u8 {
            send_secured(20 + i, 4 + i);
        }
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        assert_eq!(unsafe { (*SW_AES_CACHE.get()).expansions }, 2);
        assert_eq!(RADIOAES_CCM_CALLS.load(Ordering::Acquire), 0);

        // Re-init clears and zeroizes SW_AES_CACHE.
        open_multipan_rcp_init_with_reset_cause(SPINEL_STATUS_RESET_POWER_ON);
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        let (s0, s1, exp) = unsafe {
            let c = &*SW_AES_CACHE.get();
            (c.slots[0].is_none(), c.slots[1].is_none(), c.expansions)
        };
        assert!(
            s0 && s1 && exp == 0,
            "init must clear and zeroize SW_AES_CACHE"
        );
    }

    #[test]
    fn efr32_rail_hal_diag_counters_reads_c_shim() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        MOCK_DIAG_PREEMPT.store(11, Ordering::Relaxed);
        MOCK_DIAG_LATE_FALLBACK.store(22, Ordering::Relaxed);
        MOCK_DIAG_WATCHDOG_RESET.store(33, Ordering::Relaxed);
        MOCK_DIAG_RX_FIFO_OVERFLOW.store(44, Ordering::Relaxed);

        let hal = Efr32RailHal { _private: () };
        let diag = hal.diag_counters();
        assert_eq!(
            diag,
            RailDiagCounters {
                enh_ack_preempt_count: 11,
                enh_ack_late_fallback_count: 22,
                rx_watchdog_reset_count: 33,
                rx_fifo_overflow_count: 44,
                eusart_rxof_count: 0,
            }
        );

        MOCK_DIAG_PREEMPT.store(0, Ordering::Relaxed);
        MOCK_DIAG_LATE_FALLBACK.store(0, Ordering::Relaxed);
        MOCK_DIAG_WATCHDOG_RESET.store(0, Ordering::Relaxed);
        MOCK_DIAG_RX_FIFO_OVERFLOW.store(0, Ordering::Relaxed);
    }

    #[test]
    fn cryptoacc_ecb_error_falls_back_to_sw_aes128() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        let key = TEST_KEY;
        let plaintext = [
            0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let mut expected = plaintext;
        Aes128::new(&key).encrypt_block(&mut expected);

        MOCK_ECB_FAIL.store(true, Ordering::Release);
        let hw = Efr32CryptoAccAes::new(&key);
        let mut actual = plaintext;
        hw.encrypt_block(&mut actual);
        MOCK_ECB_FAIL.store(false, Ordering::Release);

        assert_ne!(
            actual, plaintext,
            "failed HW ECB must never leave plaintext unmodified"
        );
        assert_eq!(
            actual, expected,
            "failed HW ECB must fall back to valid software Aes128 ciphertext"
        );
    }

    #[test]
    fn reset_and_soft_reset_iid_clear_only_target_sw_aes_cache_slot() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        open_multipan_rcp_init();

        // Populate both Thread (slot 0) and Zigbee (slot 1) in SW_AES_CACHE.
        let key_t = [0x11u8; 16];
        let key_z = [0x22u8; 16];
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &mut *SW_AES_CACHE.get();
            let _ = cache.get_or_expand(Iid::Thread, &key_t);
            let _ = cache.get_or_expand(Iid::Zigbee, &key_z);
            assert!(cache.slots[0].is_some());
            assert!(cache.slots[1].is_some());
        }

        // Cross-IID SoftResetIid from Zigbee targeting Thread (0) must NOT clear either slot.
        let bad_soft_reset = encode_spinel_hdlc(
            Iid::Zigbee,
            1,
            SpinelCmd::SoftResetIid,
            None,
            &[Iid::Thread as u8],
        );
        feed_hdlc(&bad_soft_reset);
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &*SW_AES_CACHE.get();
            assert!(cache.slots[0].is_some());
            assert!(cache.slots[1].is_some());
        }

        // Valid same-IID SoftResetIid for Zigbee clears only slot 1; Thread slot 0 survives.
        let zb_soft_reset = encode_spinel_hdlc(
            Iid::Zigbee,
            2,
            SpinelCmd::SoftResetIid,
            None,
            &[Iid::Zigbee as u8],
        );
        feed_hdlc(&zb_soft_reset);
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &*SW_AES_CACHE.get();
            assert!(
                cache.slots[0].is_some(),
                "Thread key cache must survive Zigbee SoftResetIid"
            );
            assert!(
                cache.slots[1].is_none(),
                "Zigbee key cache must be cleared on SoftResetIid"
            );
        }

        // SpinelCmd::Reset on Thread clears slot 0.
        let th_reset = encode_spinel_hdlc(Iid::Thread, 3, SpinelCmd::Reset, None, &[]);
        feed_hdlc(&th_reset);
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &*SW_AES_CACHE.get();
            assert!(
                cache.slots[0].is_none(),
                "Thread key cache must be cleared on Reset"
            );
        }
    }

    #[test]
    fn rail_hal_init_failure_leaves_rcp_uninitialized() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        MOCK_RAIL_INIT_FAIL.store(true, Ordering::Release);

        open_multipan_rcp_init();
        assert!(
            !RCP_INITIALIZED.load(Ordering::Acquire),
            "failed rail_hal_init must leave RCP_INITIALIZED == false"
        );

        MOCK_RAIL_INIT_FAIL.store(false, Ordering::Release);
        open_multipan_rcp_init();
        assert!(
            RCP_INITIALIZED.load(Ordering::Acquire),
            "successful rail_hal_init must set RCP_INITIALIZED == true"
        );
    }

    #[test]
    fn drop_counters_track_rx_ring_watermark_and_uart_tx_ring_overflows() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        open_multipan_rcp_init();
        assert_eq!(rx_spinel_ring_drops(), 0);
        assert_eq!(uart_rx_watermark_drops(), 0);
        assert_eq!(uart_tx_ring_drops(), 0);

        // Configure Thread RX so frames push into RX_SPINEL_RING.
        let setup_cmds = [
            encode_spinel_hdlc(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[15],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154PanId),
                &TEST_PAN_ID.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ),
        ];
        for cmd in &setup_cmds {
            feed_hdlc(cmd);
        }

        // 1. Overflow RX_SPINEL_RING broadcast ceiling (cap 32 - 4 unicast reserve = 28)
        // by injecting 32 broadcast RX frames without ticking.
        for k in 0..32u8 {
            let storm = build_rx_storm_frame(k.wrapping_add(1));
            // SAFETY: `storm` is a valid slice.
            unsafe {
                open_multipan_on_frame_received(
                    ptr::null_mut(),
                    storm.as_ptr(),
                    storm.len(),
                    100_000 + (k as u64) * 50,
                    -60,
                    200,
                );
            }
        }
        assert!(
            rx_spinel_ring_drops() >= 4,
            "RX_SPINEL_RING overflow must increment rx_spinel_ring_drops()"
        );

        // 2. Fill UART_TX_RING past UART_RX_TX_WATERMARK (6144 B) -> watermark drops increment.
        let fill = [0x42u8; UART_RX_TX_WATERMARK];
        with_critical_section(|| {
            // SAFETY: Single-threaded test holding `TEST_LOCK`.
            let tx_ring = unsafe { &mut *UART_TX_RING.get() };
            tx_ring.clear();
            assert!(tx_ring.push_raw_slice(&fill));
        });
        open_multipan_rcp_tick();
        assert!(
            uart_rx_watermark_drops() > 0,
            "watermark rejection must increment uart_rx_watermark_drops()"
        );

        // 3. Fill UART_TX_RING completely (8192 B) -> enqueue_spinel_hdlc_thread_mode drops increment.
        with_critical_section(|| {
            // SAFETY: Single-threaded test holding `TEST_LOCK`.
            let tx_ring = unsafe { &mut *UART_TX_RING.get() };
            let rem = tx_ring.free_space();
            let pad = std::vec![0x55u8; rem];
            assert!(tx_ring.push_raw_slice(&pad));
        });
        enqueue_spinel_hdlc_thread_mode(&[0x81, 0x06, 0x00, 0x00]);
        assert_eq!(
            uart_tx_ring_drops(),
            1,
            "full UART_TX_RING must increment uart_tx_ring_drops()"
        );
    }

    #[test]
    fn critical_section_depth_tracks_nesting_and_guards_blocking_hal() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        assert_eq!(CRIT_SECTION_DEPTH.load(Ordering::SeqCst), 0);

        // Calling blocking `sample_energy_dbm` outside critical section succeeds.
        let mut hal = Efr32RailHal { _private: () };
        assert_eq!(hal.sample_energy_dbm(15, 1000), -90);

        // Nested `with_critical_section` tracks exact depth and unwinds cleanly.
        with_critical_section(|| {
            assert_eq!(CRIT_SECTION_DEPTH.load(Ordering::SeqCst), 1);
            with_critical_section(|| {
                assert_eq!(CRIT_SECTION_DEPTH.load(Ordering::SeqCst), 2);
            });
            assert_eq!(CRIT_SECTION_DEPTH.load(Ordering::SeqCst), 1);
        });
        assert_eq!(CRIT_SECTION_DEPTH.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn ed_scan_runs_rail_hal_sample_energy_dbm_outside_critical_section() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        open_multipan_rcp_init();

        // Drain initial boot notifications.
        let mut cap = UartCapture::new();
        cap.drain_all_irregular();

        // Configure Thread PHY + start a 2-channel ED scan (channels 15 and 20).
        let cmds = [
            encode_spinel_hdlc(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[15],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanMask),
                &[15, 20],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanPeriod),
                &2u16.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanState),
                &[2], // SPINEL_SCAN_STATE_ENERGY
            ),
        ];
        for cmd in &cmds {
            feed_hdlc(cmd);
        }
        cap.drain_all_irregular();

        // Advance through the ED scan; each tick must invoke `rail_hal_sample_energy_dbm`
        // with `CRIT_SECTION_DEPTH == 0` (asserted inside the mock!).
        for _ in 0..8 {
            MOCK_NOW_US.fetch_add(200_000, Ordering::AcqRel);
            open_multipan_rcp_tick();
        }
        assert!(
            SAMPLE_ENERGY_CALLS.load(Ordering::Acquire) >= 2,
            "ED scan must invoke rail_hal_sample_energy_dbm for both scanned channels outside critical section"
        );
        assert_eq!(CRIT_SECTION_DEPTH.load(Ordering::SeqCst), 0);

        // Drain emitted Spinel frames and confirm 0 HDLC errors.
        cap.drain_all_irregular();
        assert_eq!(cap.hdlc_errors, 0);
    }

    #[test]
    fn prop_value_set_empty_mac_security_key_clears_sw_aes_cache_for_iid() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        open_multipan_rcp_init();

        // Populate both Thread (slot 0) and Zigbee (slot 1) in SW_AES_CACHE.
        let key_t = [0x33u8; 16];
        let key_z = [0x44u8; 16];
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &mut *SW_AES_CACHE.get();
            let _ = cache.get_or_expand(Iid::Thread, &key_t);
            let _ = cache.get_or_expand(Iid::Zigbee, &key_z);
            assert!(cache.slots[0].is_some());
            assert!(cache.slots[1].is_some());
        }

        // Any PropValueSet(MacSecurityKey) on Thread clears Thread's slot immediately
        // (zeroizing stale key material) while preserving Zigbee's slot.
        let set_key_cmd = encode_spinel_hdlc(
            Iid::Thread,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &[0x55u8; 16],
        );
        feed_hdlc(&set_key_cmd);
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &mut *SW_AES_CACHE.get();
            assert!(
                cache.slots[0].is_none(),
                "Thread SW_AES_CACHE slot must be cleared on PropValueSet(MacSecurityKey)"
            );
            assert!(
                cache.slots[1].is_some(),
                "Zigbee SW_AES_CACHE slot must survive Thread PropValueSet(MacSecurityKey)"
            );
            // Repopulate Thread slot to verify RcpMacKey and Zigbee isolation below.
            let _ = cache.get_or_expand(Iid::Thread, &key_t);
            assert!(cache.slots[0].is_some());
        }

        // PropValueSet(RcpMacKey) on Thread clears ONLY Thread's slot.
        let set_rcp_key_cmd = encode_spinel_hdlc(
            Iid::Thread,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::RcpMacKey),
            &[0x00, 0x01, 0x01],
        );
        feed_hdlc(&set_rcp_key_cmd);
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &mut *SW_AES_CACHE.get();
            assert!(
                cache.slots[0].is_none(),
                "Thread SW_AES_CACHE slot must be cleared on PropValueSet(RcpMacKey)"
            );
            assert!(
                cache.slots[1].is_some(),
                "Zigbee SW_AES_CACHE slot must survive Thread PropValueSet(RcpMacKey)"
            );
            let _ = cache.get_or_expand(Iid::Thread, &key_t);
            assert!(cache.slots[0].is_some());
        }

        // Empty PropValueSet(MacSecurityKey, &[]) on Zigbee clears ONLY Zigbee's slot.
        let clear_zb_key = encode_spinel_hdlc(
            Iid::Zigbee,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &[],
        );
        feed_hdlc(&clear_zb_key);
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &*SW_AES_CACHE.get();
            assert!(
                cache.slots[0].is_some(),
                "Thread SW_AES_CACHE slot must survive Zigbee empty MacSecurityKey"
            );
            assert!(
                cache.slots[1].is_none(),
                "Zigbee SW_AES_CACHE slot must be cleared on empty MacSecurityKey"
            );
        }

        // Empty PropValueSet(MacSecurityKey, &[]) on Thread clears Thread's slot.
        let clear_th_key = encode_spinel_hdlc(
            Iid::Thread,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSecurityKey),
            &[],
        );
        feed_hdlc(&clear_th_key);
        // SAFETY: Single-threaded test holding `TEST_LOCK`.
        unsafe {
            let cache = &*SW_AES_CACHE.get();
            assert!(
                cache.slots[0].is_none(),
                "Thread SW_AES_CACHE slot must be cleared on empty MacSecurityKey"
            );
        }
    }

    #[test]
    fn ed_scan_home_channel_preserves_rx_in_progress_off_channel_clears_it() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        open_multipan_rcp_init();

        let mut cap = UartCapture::new();
        cap.drain_all_irregular();

        // Configure Thread PHY on home channel 15 and start a 2-channel ED scan [15, 20].
        let cmds = [
            encode_spinel_hdlc(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[15],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanMask),
                &[15, 20],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanPeriod),
                &2u16.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacScanState),
                &[2], // SPINEL_SCAN_STATE_ENERGY
            ),
        ];
        for cmd in &cmds {
            feed_hdlc(cmd);
        }
        cap.drain_all_irregular();

        // Simulate an incoming RX starting during each unmasked ED dwell.
        MOCK_SAMPLE_ENERGY_SIMULATE_RX_START.store(true, Ordering::Release);
        RX_IN_PROGRESS.store(false, Ordering::Release);

        // 1. Home-channel ED sample (ch 15, off_channel == false) MUST preserve RX_IN_PROGRESS == true.
        let mut saw_home_channel = false;
        for _ in 0..4 {
            MOCK_NOW_US.fetch_add(200_000, Ordering::AcqRel);
            open_multipan_rcp_tick();
            if LAST_SAMPLE_ENERGY_CHANNEL.load(Ordering::Acquire) == 15 {
                saw_home_channel = true;
                assert!(
                    RX_IN_PROGRESS.load(Ordering::Acquire),
                    "home-channel ED sample (off_channel == false) must preserve RX_IN_PROGRESS == true"
                );
                break;
            }
        }
        assert!(saw_home_channel, "expected home-channel ED sample on ch 15");

        // Finish the simulated on-channel RX so the next tick can sample off-channel ch 20.
        RX_IN_PROGRESS.store(false, Ordering::Release);

        // 2. Off-channel ED sample (ch 20, off_channel == true) MUST clear RX_IN_PROGRESS to false.
        let mut saw_off_channel = false;
        for _ in 0..4 {
            MOCK_NOW_US.fetch_add(200_000, Ordering::AcqRel);
            open_multipan_rcp_tick();
            if LAST_SAMPLE_ENERGY_CHANNEL.load(Ordering::Acquire) == 20 {
                saw_off_channel = true;
                assert!(
                    !RX_IN_PROGRESS.load(Ordering::Acquire),
                    "off-channel ED sample (off_channel == true) must clear RX_IN_PROGRESS to false"
                );
                break;
            }
        }
        assert!(saw_off_channel, "expected off-channel ED sample on ch 20");
    }

    #[test]
    fn idle_tick_skips_critical_section_via_needs_tx_poll() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        open_multipan_rcp_init();

        let mut cap = UartCapture::new();
        cap.drain_all_irregular();

        // Completely idle tick: `rail_hal_needs_tx_poll()` is false -> 0 critical section entries.
        let entries_before = CRIT_SECTION_ENTRIES.load(Ordering::SeqCst);
        open_multipan_rcp_tick();
        assert_eq!(
            CRIT_SECTION_ENTRIES.load(Ordering::SeqCst),
            entries_before,
            "idle open_multipan_rcp_tick() must not enter with_critical_section()"
        );

        // Once a TX completion is pending in RAIL, `rail_hal_needs_tx_poll()` returns true
        // and `open_multipan_rcp_tick()` enters `with_critical_section()` to poll it.
        MOCK_TX_PENDING.store(RailHalTxPoll::CompleteOk as u8, Ordering::Release);
        open_multipan_rcp_tick();
        assert!(
            CRIT_SECTION_ENTRIES.load(Ordering::SeqCst) > entries_before,
            "pending TX completion must trigger critical-section poll"
        );
        assert_eq!(HW_TX_POLLED_NON_INFLIGHT.load(Ordering::Acquire), 1);
    }

    #[test]
    fn unicast_reserve_and_broadcast_watermark_prioritize_unicast_rx() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_mock_state();
        open_multipan_rcp_init();

        // 1. Verify IEEE 802.15.4 MHR broadcast classifier across 2006/2015 variants.
        let bcast_2006 = build_rx_storm_frame(1);
        assert!(is_mac_broadcast_psdu(&bcast_2006));

        let build_unicast_short = |seq: u8| -> Vec<u8> {
            let fb = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2006,
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(TEST_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(PEER_SHORT_ADDR),
                aux_security: None,
                header_ies: &[],
                payload: b"unicast-reply",
            };
            let mut raw = [0u8; MAX_PSDU_LEN];
            let n = build_frame(&fb, &mut raw).unwrap();
            raw[..n].to_vec()
        };
        let unicast_2006 = build_unicast_short(2);
        assert!(!is_mac_broadcast_psdu(&unicast_2006));

        // IEEE 802.15.4-2015 with seq suppressed (fcf bit 8) and dst PAN present -> dst_addr at offset 4..6.
        let bcast_2015_noseq = [0x41u8, 0xA9, 0x8F, 0xB1, 0xFF, 0xFF, 0x22, 0x22];
        assert!(is_mac_broadcast_psdu(&bcast_2015_noseq));
        // IEEE 802.15.4-2015 with src_mode=None, pan_id_comp=1, seq present -> dst_addr at offset 3..5.
        let bcast_2015_nopan = [0x41u8, 0x28, 0x01, 0xFF, 0xFF];
        assert!(is_mac_broadcast_psdu(&bcast_2015_nopan));
        // Extended destination address -> never classified as broadcast.
        let unicast_ext = build_incoming_enh_ack_trigger(3, 1);
        assert!(!is_mac_broadcast_psdu(&unicast_ext));

        // 2. Configure Thread RX so frames push into RX_SPINEL_RING.
        let setup_cmds = [
            encode_spinel_hdlc(
                Iid::Thread,
                1,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyChan),
                &[15],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                2,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154PanId),
                &TEST_PAN_ID.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                3,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::Mac154Saddr),
                &TEST_SHORT_ADDR.to_le_bytes(),
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                4,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::PhyEnabled),
                &[1],
            ),
            encode_spinel_hdlc(
                Iid::Thread,
                5,
                SpinelCmd::PropValueSet,
                Some(SpinelProp::MacRawStreamEnabled),
                &[1],
            ),
        ];
        for cmd in &setup_cmds {
            feed_hdlc(cmd);
        }

        // Fill 28 slots (RX_SPINEL_RING_CAP - 4) with broadcast frames -> 0 drops.
        for k in 0..(RX_SPINEL_RING_CAP - RX_SPINEL_UNICAST_RESERVE) as u8 {
            let storm = build_rx_storm_frame(k.wrapping_add(1));
            unsafe {
                open_multipan_on_frame_received(
                    ptr::null_mut(),
                    storm.as_ptr(),
                    storm.len(),
                    100_000 + (k as u64) * 50,
                    -60,
                    200,
                );
            }
        }
        assert_eq!(rx_spinel_ring_drops(), 0);

        // 29th broadcast frame MUST be dropped to preserve the 4-slot unicast reserve.
        let extra_bcast = build_rx_storm_frame(99);
        unsafe {
            open_multipan_on_frame_received(
                ptr::null_mut(),
                extra_bcast.as_ptr(),
                extra_bcast.len(),
                105_000,
                -60,
                200,
            );
        }
        assert_eq!(rx_spinel_ring_drops(), 1);

        // 4 unicast frames MUST still be admitted into slots 28..32.
        for k in 0..RX_SPINEL_UNICAST_RESERVE as u8 {
            let uni = build_unicast_short(200 + k);
            unsafe {
                open_multipan_on_frame_received(
                    ptr::null_mut(),
                    uni.as_ptr(),
                    uni.len(),
                    106_000 + (k as u64) * 50,
                    -55,
                    220,
                );
            }
        }
        assert_eq!(rx_spinel_ring_drops(), 1);

        // 5th unicast frame hits full ring (32/32) -> dropped.
        let overflow_uni = build_unicast_short(250);
        unsafe {
            open_multipan_on_frame_received(
                ptr::null_mut(),
                overflow_uni.as_ptr(),
                overflow_uni.len(),
                107_000,
                -55,
                220,
            );
        }
        assert_eq!(rx_spinel_ring_drops(), 2);

        // 3. Pre-fill UART_TX_RING to UART_BCAST_RX_WATERMARK (3072 B):
        //    ticking must drop all 28 broadcast frames while admitting all 4 unicast frames!
        let fill = [0x42u8; UART_BCAST_RX_WATERMARK];
        with_critical_section(|| {
            let tx_ring = unsafe { &mut *UART_TX_RING.get() };
            tx_ring.clear();
            assert!(tx_ring.push_raw_slice(&fill));
        });
        open_multipan_rcp_tick();
        assert_eq!(
            uart_rx_watermark_drops(),
            (RX_SPINEL_RING_CAP - RX_SPINEL_UNICAST_RESERVE) as u32,
            "all 28 broadcast frames must be dropped at UART_BCAST_RX_WATERMARK"
        );
        let final_len = with_critical_section(|| unsafe { (*UART_TX_RING.get()).len });
        assert!(
            final_len > UART_BCAST_RX_WATERMARK && final_len < UART_RX_TX_WATERMARK,
            "4 unicast frames must be admitted between UART_BCAST_RX_WATERMARK and UART_RX_TX_WATERMARK (got {final_len})"
        );
    }
}
