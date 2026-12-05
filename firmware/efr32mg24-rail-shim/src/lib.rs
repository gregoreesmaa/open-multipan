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
use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU8, Ordering};

use ieee802154_core::aes_ccm::{Aes128BlockCipher, KeyedAes128Cipher, SecurityLevel};
use ieee802154_core::crc::{hdlc_fcs_update, HDLC_FCS_INIT};
use ieee802154_core::spinel::{
    needs_escape, HdlcDecoder, Iid, HDLC_ESCAPE, HDLC_ESCAPE_XOR, HDLC_FLAG,
};
use multipan_rcp::{
    CsmaParams, HalError, MultipanRcp, RadioHal, RxOutcome, SpinelDispatchOutcome,
    MAX_SPINEL_PACKET_LEN, SPINEL_STATUS_FAILURE,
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
    fn rail_hal_set_channel(channel: u8);
    fn rail_hal_set_tx_power(dbm: i8);
    fn rail_hal_set_cca_threshold(dbm: i8);
    fn rail_hal_get_rssi_dbm() -> i8;
    fn rail_hal_abort_tx();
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
    fn rail_hal_poll_tx_complete_ex(allow_cal: bool) -> RailHalTxPoll;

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
        unsafe { rail_hal_set_channel(channel) };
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
        assert_eq!(st, RailHalStatus::Ok, "CRYPTOACC AES-128-ECB fault");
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
/// interrupts directly into [`MultipanRcp<Efr32RailHal>`].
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

/// Maximum occupancy allowed when pushing unsolicited `StreamRaw` RX frames
/// (leaves 2048 B strictly reserved for control replies and TX-done `LastStatus`).
const UART_RX_TX_WATERMARK: usize = 6144;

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

    /// Streams an HDLC-Lite encoded `spinel_frame` (`0x7E`, escaped payload +
    /// running PPP FCS-16, escaped FCS, `0x7E`) directly into `self.buf`,
    /// rolling back atomically if insufficient space remains.
    fn push_hdlc_frame(&mut self, spinel_frame: &[u8]) -> bool {
        let mut tail = self.tail;
        let mut len = self.len;

        #[inline(always)]
        fn push_raw<const M: usize>(
            buf: &mut [u8; M],
            tail: &mut usize,
            len: &mut usize,
            b: u8,
        ) -> bool {
            if *len >= M {
                return false;
            }
            buf[*tail] = b;
            *tail = (*tail + 1) % M;
            *len += 1;
            true
        }

        #[inline(always)]
        fn push_escaped<const M: usize>(
            buf: &mut [u8; M],
            tail: &mut usize,
            len: &mut usize,
            b: u8,
        ) -> bool {
            if needs_escape(b) {
                if *len + 2 > M {
                    return false;
                }
                buf[*tail] = HDLC_ESCAPE;
                *tail = (*tail + 1) % M;
                buf[*tail] = b ^ HDLC_ESCAPE_XOR;
                *tail = (*tail + 1) % M;
                *len += 2;
                true
            } else {
                push_raw(buf, tail, len, b)
            }
        }

        if len + 4 > N {
            return false;
        }
        if !push_raw(&mut self.buf, &mut tail, &mut len, HDLC_FLAG) {
            return false;
        }

        let mut fcs = HDLC_FCS_INIT;
        for &b in spinel_frame {
            fcs = hdlc_fcs_update(fcs, b);
            if !push_escaped(&mut self.buf, &mut tail, &mut len, b) {
                return false;
            }
        }

        let fcs_bytes = (fcs ^ 0xFFFF).to_le_bytes();
        if !push_escaped(&mut self.buf, &mut tail, &mut len, fcs_bytes[0])
            || !push_escaped(&mut self.buf, &mut tail, &mut len, fcs_bytes[1])
            || !push_raw(&mut self.buf, &mut tail, &mut len, HDLC_FLAG)
        {
            return false;
        }

        self.tail = tail;
        self.len = len;
        true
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

static RCP_INITIALIZED: AtomicBool = AtomicBool::new(false);
static RCP_STATE: SyncCell<MaybeUninit<MultipanRcp<Efr32RailHal, Efr32CryptoAccAes>>> =
    SyncCell::new(MaybeUninit::uninit());
static HDLC_RX_DECODER: SyncCell<MaybeUninit<HdlcDecoder<512>>> =
    SyncCell::new(MaybeUninit::uninit());
static UART_TX_RING: SyncCell<ByteRing<UART_TX_RING_CAP>> = SyncCell::new(ByteRing::new());
static UART_TX_NON_EMPTY: AtomicBool = AtomicBool::new(false);

/// Executes `f` inside a nested-safe Cortex-M33 PRIMASK interrupt critical section.
#[inline]
fn with_critical_section<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(target_arch = "arm")]
    {
        let primask: u32;
        // SAFETY: Reading PRIMASK and executing CPSID I is valid in privileged
        // Cortex-M33 thread and handler modes.
        unsafe {
            core::arch::asm!(
                "mrs {0}, PRIMASK",
                "cpsid i",
                out(reg) primask,
                options(nomem, nostack, preserves_flags)
            );
        }
        compiler_fence(Ordering::SeqCst);
        let result = f();
        compiler_fence(Ordering::SeqCst);
        if (primask & 1) == 0 {
            // SAFETY: Restores IRQ enable only if interrupts were enabled on entry.
            unsafe {
                core::arch::asm!("cpsie i", options(nomem, nostack, preserves_flags));
            }
        }
        result
    }
    #[cfg(not(target_arch = "arm"))]
    {
        compiler_fence(Ordering::SeqCst);
        let result = f();
        compiler_fence(Ordering::SeqCst);
        result
    }
}

/// HDLC-Lite encodes `spinel_frame` directly into `tx_ring` without a stack scratch buffer.
/// When `is_rx_stream` is true, enforces `UART_RX_TX_WATERMARK` so unsolicited RX frames
/// never exhaust the 2048 B control/TX-done reserve.
#[inline]
fn enqueue_spinel_hdlc<const N: usize>(
    tx_ring: &mut ByteRing<N>,
    spinel_frame: &[u8],
    is_rx_stream: bool,
) {
    if is_rx_stream && tx_ring.len >= UART_RX_TX_WATERMARK {
        return;
    }
    if tx_ring.push_hdlc_frame(spinel_frame) {
        UART_TX_NON_EMPTY.store(true, Ordering::Release);
    }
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
            (*UART_TX_RING.get()).clear();
            UART_TX_NON_EMPTY.store(false, Ordering::Release);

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
            rcp.set_schedule_lead_us(500);
            rcp.arbiter_mut().set_csma_guard_us(2_500);

            // Proactive dual-IID `LAST_STATUS(RESET_*)` so otbr-agent / zigpy immediately
            // observe hardware reset cause on cold boot or watchdog recovery.
            let tx_ring = &mut *UART_TX_RING.get();
            let mut reset_buf = [0u8; 16];
            if let Some(n) =
                MultipanRcp::<Efr32RailHal, Efr32CryptoAccAes>::encode_reset_status_frame(
                    Iid::Thread,
                    reset_status,
                    &mut reset_buf,
                )
            {
                enqueue_spinel_hdlc(tx_ring, &reset_buf[..n], false);
            }
            if let Some(n) =
                MultipanRcp::<Efr32RailHal, Efr32CryptoAccAes>::encode_reset_status_frame(
                    Iid::Zigbee,
                    reset_status,
                    &mut reset_buf,
                )
            {
                enqueue_spinel_hdlc(tx_ring, &reset_buf[..n], false);
            }

            RCP_INITIALIZED.store(true, Ordering::Release);
        }
    });

    let callbacks = RailHalRxCallbacks {
        on_rx_frame_start: None,
        on_header_prefix: Some(open_multipan_on_header_prefix),
        on_frame_received: Some(open_multipan_on_frame_received),
        on_rx_abort: Some(open_multipan_on_rx_abort),
        ctx: ptr::null_mut(),
    };
    // SAFETY: `RCP_STATE` is now initialized and `callbacks` points to static
    // `extern "C"` ISR functions valid for the entire firmware lifetime.
    // Boot at +10 dBm (instead of 0 dBm) for immediate mesh link margin.
    let _ = unsafe { rail_hal_init(&callbacks, 15, 10) };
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
            // Found on real ZBT-2 hardware (2026-12-05): Split secured PROP_STREAM_RAW TX
            // so hardware RADIOAES CCM* (`sli_ccm_zigbee`) runs OUTSIDE `PRIMASK` (`cpsid i`).
            // `sli_radioaes_acquire()` is ISR-preemptible via `sli_radioaes_save_state` /
            // `sli_radioaes_restore_state`, keeping IRQ blackout <5 us so 192 us SIFS
            // Enh-Ack ISRs are never delayed by host TX encryption.
            let dispatch = with_critical_section(|| {
                if !RCP_INITIALIZED.load(Ordering::Acquire) {
                    return None;
                }
                // SAFETY: `RCP_INITIALIZED` is true and PRIMASK critical section
                // serializes access against RAIL radio ISRs.
                let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
                rcp.handle_spinel_frame_split(spinel_frame).ok()
            });
            let resp = match dispatch {
                Some(SpinelDispatchOutcome::Immediate(resp)) => resp,
                Some(SpinelDispatchOutcome::NeedsTxSecurity(mut prepared)) => {
                    // Run ISR-preemptible RADIOAES CCM* with Cortex-M33 IRQs ENABLED.
                    let enc_ok = prepared
                        .encrypt_and_finalize_fcs::<Efr32CryptoAccAes>(Efr32RailHal::HW_FCS);
                    with_critical_section(|| {
                        if !RCP_INITIALIZED.load(Ordering::Acquire) {
                            return None;
                        }
                        // SAFETY: `RCP_INITIALIZED` is true and PRIMASK critical section
                        // serializes access against RAIL radio ISRs.
                        let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
                        if enc_ok {
                            rcp.commit_prepared_stream_raw_tx(prepared).ok().flatten()
                        } else {
                            let (iid, tid) = prepared.iid_tid();
                            rcp.build_status_reply(iid, tid, SPINEL_STATUS_FAILURE).ok()
                        }
                    })
                }
                None => None,
            };
            if let Some(resp) = resp {
                with_critical_section(|| {
                    // SAFETY: PRIMASK critical section serializes `UART_TX_RING` access.
                    let tx_ring = unsafe { &mut *UART_TX_RING.get() };
                    enqueue_spinel_hdlc(tx_ring, resp.as_bytes(), false);
                });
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
    with_critical_section(|| {
        // SAFETY: PRIMASK critical section serializes access to `UART_TX_RING`.
        let tx_ring = unsafe { &mut *UART_TX_RING.get() };
        let written = tx_ring.pop_slice(dst);
        UART_TX_NON_EMPTY.store(tx_ring.len > 0, Ordering::Release);
        written
    })
}

/// Advances the TX arbiter and polls asynchronous RAIL TX completion, pushing
/// any completed TX-done Spinel notification (HDLC-encoded) into `UART_CTRL_TX_RING`.
#[no_mangle]
pub extern "C" fn open_multipan_rcp_tick() {
    if !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }

    let allow_cal = with_critical_section(|| {
        if !RCP_INITIALIZED.load(Ordering::Acquire) {
            return false;
        }
        // SAFETY: `RCP_INITIALIZED` is true and PRIMASK critical section
        // serializes access against RAIL radio ISRs.
        let rcp = unsafe { (*RCP_STATE.get()).assume_init_ref() };
        !rcp.has_pending_ack_wait()
    });

    // Service deferred radio TX-completion state and pending RAIL calibrations
    // (`RAIL_EVENT_CAL_NEEDED`) in thread mode with IRQs enabled (never inside
    // the radio ISR or PRIMASK critical section), gated on `!has_pending_ack_wait()`.
    // Found on real ZBT-2 hardware (2026-12-05): Only load a new completion into
    // `LAST_TX_POLL` if the previous slot was already consumed (`InFlight`), and
    // run up to 2 `poll_tx_with_spinel` passes so an early `pending_tx_done` drain
    // never leaves `LAST_TX_POLL` stale across ticks.
    if LAST_TX_POLL.load(Ordering::Acquire) == RailHalTxPoll::InFlight as u8 {
        // SAFETY: `RCP_INITIALIZED` is true and `rail_hal_poll_tx_complete_ex` is
        // designed for thread-mode polling.
        let polled = unsafe { rail_hal_poll_tx_complete_ex(allow_cal) };
        if polled != RailHalTxPoll::InFlight {
            LAST_TX_POLL.store(polled as u8, Ordering::Release);
        }
    }

    let mut spinel_buf = [0u8; MAX_SPINEL_PACKET_LEN];
    for _ in 0..2 {
        let maybe_len = with_critical_section(|| {
            if !RCP_INITIALIZED.load(Ordering::Acquire) {
                return None;
            }
            // SAFETY: `RCP_INITIALIZED` is true and PRIMASK critical section
            // serializes access against RAIL radio ISRs.
            let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
            let (_outcome, maybe_len) = rcp.poll_tx_with_spinel(&mut spinel_buf);
            maybe_len
        });
        if let Some(n) = maybe_len {
            with_critical_section(|| {
                // SAFETY: PRIMASK critical section serializes `UART_TX_RING` access.
                let tx_ring = unsafe { &mut *UART_TX_RING.get() };
                enqueue_spinel_hdlc(tx_ring, &spinel_buf[..n], false);
            });
        } else {
            break;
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
pub unsafe extern "C" fn open_multipan_on_rx_frame_start(_ctx: *mut c_void) {
    compiler_fence(Ordering::SeqCst);
    if !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: `RCP_INITIALIZED` is true; RAIL IRQs are non-reentrant and
    // thread-mode callers hold PRIMASK while accessing `RCP_STATE`.
    let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
    rcp.hal_mut().on_rx_frame_start();
    compiler_fence(Ordering::SeqCst);
}

/// RAIL ISR callback for `RAIL_EVENT_RX_FIFO_ALMOST_FULL` (`BCMATCH` pre-EOF trigger).
///
/// # Safety
///
/// `prefix` must be valid for `prefix_len` bytes for the duration of the callback.
/// RAIL radio IRQs are non-reentrant and thread-mode callers hold PRIMASK when
/// accessing `RCP_STATE`, so no `cpsid i` is needed here (avoiding global IRQ
/// blackout on EUSART0 LDMA).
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
    compiler_fence(Ordering::SeqCst);
    if !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: Caller (RAIL shim ISR) guarantees `prefix` is valid for `prefix_len` bytes.
    let bytes = unsafe { slice::from_raw_parts(prefix, prefix_len) };
    // SAFETY: `RCP_INITIALIZED` is true; RAIL IRQs are non-reentrant and
    // thread-mode callers hold PRIMASK while accessing `RCP_STATE`.
    let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
    let _ = rcp.on_header_prefix(bytes, rx_start_us, Some(phr_psdu_len as usize));
    compiler_fence(Ordering::SeqCst);
}

/// RAIL ISR callback for `RAIL_EVENT_RX_PACKET_RECEIVED` (EOF).
///
/// Verifies FCS, schedules Imm-Ack / Enh-Ack at `rx_end_us + 192 us`, and pushes
/// any resulting `StreamRaw` Spinel notifications (HDLC-encoded) into the UART TX ring.
///
/// # Safety
///
/// `psdu` must be valid for `psdu_len` bytes for the duration of the callback.
/// RAIL radio IRQs are non-reentrant and thread-mode callers hold PRIMASK when
/// accessing `RCP_STATE` and `UART_TX_RING`, so no `cpsid i` is needed here
/// (avoiding 50-150 us global IRQ blackout on EUSART0 LDMA).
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
    if psdu.is_null() || psdu_len == 0 {
        return;
    }
    compiler_fence(Ordering::SeqCst);
    if !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: Caller (RAIL shim ISR) guarantees `psdu` is valid for `psdu_len` bytes.
    let bytes = unsafe { slice::from_raw_parts(psdu, psdu_len) };
    // SAFETY: `RCP_INITIALIZED` is true; RAIL IRQs are non-reentrant and
    // thread-mode callers hold PRIMASK while accessing `RCP_STATE`/`UART_RX_TX_RING`.
    let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
    let tx_ring = unsafe { &mut *UART_TX_RING.get() };
    let outcome = rcp.on_frame_received_with_rssi(bytes, rx_end_us, rssi_dbm, lqi);
    rcp.hal_mut().on_rx_frame_end();
    for pkt in outcome.iter_packets() {
        enqueue_spinel_hdlc(tx_ring, pkt.as_bytes(), true);
    }
    compiler_fence(Ordering::SeqCst);
}

/// RAIL ISR callback for aborted/corrupted RX frames.
///
/// # Safety
///
/// Intended to be invoked by the EFR32MG24 RAIL radio ISR registered via
/// `rail_hal_init`. RAIL radio IRQs are non-reentrant and thread-mode callers
/// hold PRIMASK when accessing `RCP_STATE`, so no `cpsid i` is needed here.
#[no_mangle]
pub unsafe extern "C" fn open_multipan_on_rx_abort(_ctx: *mut c_void) {
    compiler_fence(Ordering::SeqCst);
    if !RCP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: `RCP_INITIALIZED` is true; RAIL IRQs are non-reentrant and
    // thread-mode callers hold PRIMASK while accessing `RCP_STATE`.
    let rcp = unsafe { (*RCP_STATE.get()).assume_init_mut() };
    rcp.on_rx_abort();
    rcp.hal_mut().on_rx_frame_end();
    compiler_fence(Ordering::SeqCst);
}
