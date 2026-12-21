/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file rail_hal_shim.h
 * @brief C ABI shim bridging Silicon Labs EFR32MG24 RAIL 2.x + CRYPTOACC/SE
 *        to the pure-Rust `multipan_rcp::RadioHal` and
 *        `ieee802154_core::aes_ccm::Aes128BlockCipher` traits.
 *
 * Design contract (Nabu Casa ZBT-2 / EFR32MG24B210F1536IM48):
 * - RAIL is configured in promiscuous IEEE 802.15.4 2.4 GHz mode with
 *   hardware auto-ACK DISABLED (`autoAckConfig.enable = false`) and hardware
 *   address filtering bypassed. `multipan_rcp::MultipanRcp` owns all Multi-PAN
 *   filtering, 256-entry O(1) `SourceMatchTable` FPB lookup, and Imm-Ack /
 *   encrypted Thread 2015 Enh-Ack construction.
 * - `RAIL_EVENT_RX_FIFO_ALMOST_FULL` (threshold = 18 bytes + 1 B PHR = 19 B) acts as the
 *   `BCMATCH` pre-EOF trigger, invoking `on_header_prefix` so ACK assembly and
 *   CRYPTOACC AES-128-CCM* MIC generation finish inside the 152 us CPU budget
 *   (`MAX_ACK_GEN_BUDGET_US`), leaving 40 us for RX->TX ramp inside the 192 us
 *   IEEE 802.15.4 `aTurnaroundTime` window.
 * - All frames passed across the TX boundary include the trailing 2-byte
 *   IEEE 802.15.4 FCS-16 (PSDU <= 127 bytes).
 */

#ifndef OPEN_MULTIPAN_RAIL_HAL_SHIM_H
#define OPEN_MULTIPAN_RAIL_HAL_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** IEEE 802.15.4 `aTurnaroundTime` (12 symbols * 16 us = 192 us). */
#define RAIL_HAL_A_TURNAROUND_TIME_US 192u

/** Maximum IEEE 802.15.4 PHY PSDU length in bytes (including 2-byte FCS). */
#define RAIL_HAL_MAX_PSDU_LEN 127u

/**
 * Pre-EOF header prefix threshold in bytes (`BCMATCH` equivalent).
 * 18 bytes (FIFO threshold 18 + 1 = 19 bytes including PHR) fires pre-EOF on
 * 22-byte Thread SED Data Polls while still containing the full 15-17 B MHR
 * + AuxSec header (FCF 2 + Seq 1 + Dst PAN 2 + Dst/Src addr + AuxSec).
 */
#define RAIL_HAL_BCMATCH_THRESHOLD_BYTES 18u

/**
 * Status codes mapped 1-to-1 to `multipan_rcp::HalError`.
 */
typedef enum {
    RAIL_HAL_OK = 0,
    RAIL_HAL_ERR_CHANNEL_BUSY = 1,      /**< HalError::ChannelBusy */
    RAIL_HAL_ERR_RADIO_BUSY = 2,        /**< HalError::RadioBusy */
    RAIL_HAL_ERR_TX_DEADLINE_MISSED = 3,/**< HalError::TxDeadlineMissed */
    RAIL_HAL_ERR_FRAME_TOO_LONG = 4,    /**< HalError::FrameTooLong */
    RAIL_HAL_ERR_RADIO_DISABLED = 5,    /**< HalError::RadioDisabled */
    RAIL_HAL_ERR_HARDWARE_FAULT = 6,    /**< HalError::HardwareFault */
} rail_hal_status_t;

/**
 * Asynchronous DMA TX completion poll state mapped to
 * `Option<Result<(), multipan_rcp::HalError>>`.
 */
typedef enum {
    RAIL_HAL_TX_IN_FLIGHT = 0,          /**< None (idle or TX still active) */
    RAIL_HAL_TX_COMPLETE_OK = 1,        /**< Some(Ok(())) */
    RAIL_HAL_TX_COMPLETE_CHANNEL_BUSY = 2, /**< Some(Err(HalError::ChannelBusy)) */
    RAIL_HAL_TX_COMPLETE_FAULT = 3,     /**< Some(Err(HalError::HardwareFault)) */
    RAIL_HAL_TX_COMPLETE_PREEMPTED = 4, /**< Some(Err(HalError::RadioBusy)) - preempted by ACK TX */
} rail_hal_tx_poll_t;

/**
 * IEEE 802.15.4 CSMA-CA parameters matching `multipan_rcp::CsmaParams`.
 */
typedef struct {
    uint8_t max_backoffs;
    uint8_t min_be;
    uint8_t max_be;
    bool cca_enabled;
} rail_hal_csma_t;

/**
 * Radio ISR callback table registered by Rust so RAIL interrupts dispatch
 * directly into `multipan_rcp::MultipanRcp` with minimal latency.
 *
 * All callbacks execute in RAIL radio ISR context (high NVIC priority).
 */
typedef struct {
    /** Invoked on SFD/PHR detection (`RAIL_EVENT_RX_SYNC1_DETECT`). */
    void (*on_rx_frame_start)(void *ctx);

    /**
     * Invoked when the first `prefix_len` PSDU bytes are in the RX FIFO
     * (`BCMATCH` pre-EOF trigger via `RAIL_EVENT_RX_FIFO_ALMOST_FULL`).
     * `rx_start_us` is the SFD/PHR timestamp; `phr_psdu_len` is the PHR length.
     */
    void (*on_header_prefix)(
        void *ctx,
        const uint8_t *prefix,
        size_t prefix_len,
        uint64_t rx_start_us,
        uint8_t phr_psdu_len);

    /**
     * Invoked on complete packet reception (`RAIL_EVENT_RX_PACKET_RECEIVED`).
     * `psdu` contains `psdu_len` bytes including trailing 2-byte FCS-16.
     * `rx_end_us` is the hardware packet-end timestamp used to compute
     * `rx_end_us + 192` for Imm-Ack / Enh-Ack transmission.
     */
    void (*on_frame_received)(
        void *ctx,
        const uint8_t *psdu,
        size_t psdu_len,
        uint64_t rx_end_us,
        int8_t rssi_dbm,
        uint8_t lqi);

    /**
     * Invoked on aborted/corrupted reception (`RAIL_EVENT_RX_PACKET_ABORTED`,
     * `RAIL_EVENT_RX_FRAME_ERROR`, or `RAIL_EVENT_RX_FIFO_OVERFLOW`).
     */
    void (*on_rx_abort)(void *ctx);

    /** Opaque context pointer passed verbatim to every callback. */
    void *ctx;
} rail_hal_rx_callbacks_t;

/**
 * Initialize RAIL for IEEE 802.15.4 2.4 GHz promiscuous Multi-PAN operation,
 * disable hardware auto-ACK, configure the BCMATCH RX FIFO threshold, and
 * enter RX on `initial_channel` (11..=26).
 */
rail_hal_status_t rail_hal_init(
    const rail_hal_rx_callbacks_t *callbacks,
    uint8_t initial_channel,
    int8_t initial_tx_power_dbm);

/**
 * Returns the factory IEEE EUI-64 burned into EFR32MG24 `DEVINFO->EUI64H/L`
 * (or a deterministic non-zero locally-administered fallback in stub builds).
 */
uint64_t rail_hal_get_eui64(void);

/**
 * Returns a monotonic 64-bit microsecond radio timestamp derived from
 * `RAIL_GetTime()` with atomic 32-bit wrap-around extension.
 */
uint64_t rail_hal_now_us(void);

/**
 * Tunes the EFR32MG24 transceiver to IEEE 802.15.4 channel `channel` (11..=26).
 * Returns true if the active channel actually changed, false if no-op or invalid.
 */
bool rail_hal_set_channel(uint8_t channel);

/** Sets the PA transmit output power in dBm (converted to deci-dBm for RAIL). */
void rail_hal_set_tx_power(int8_t dbm);

/** Configures the hardware CCA energy-detection threshold in dBm (default -75 dBm). */
void rail_hal_set_cca_threshold(int8_t dbm);

/** Samples ambient RSSI from RAIL while idle and refreshes the cached floor. */
void rail_hal_refresh_ambient_rssi(void);

/** Returns instantaneous ambient RSSI in dBm (or -95 dBm if RAIL_RSSI_INVALID). */
int8_t rail_hal_get_rssi_dbm(void);

/**
 * Tunes to `channel` (11..=26) and samples peak RSSI over `duration_us`
 * microseconds for IEEE 802.15.4 Energy Detection (ED) scanning.
 * Returns peak energy in dBm (or -95 dBm if invalid).
 */
int8_t rail_hal_sample_energy_dbm(uint8_t channel, uint32_t duration_us);

/** Aborts any active or pending host TX and clears in-flight TX tracking state. */
void rail_hal_abort_tx(void);

/** Returns true while a host TX is in flight in RAIL (CSMA backoff or on-air). */
bool rail_hal_is_host_tx_in_flight(void);

/**
 * Returns true while any radio TX (host TX, ACK TX, or RAIL hardware TX state)
 * is active, guarding channel switches and micro-hop transitions.
 */
bool rail_hal_is_radio_tx_busy(void);

/**
 * Returns true if a non-OK TX completion error (ChannelBusy, Fault, or Preempted)
 * is latched in `g_tx_poll_state` and has not yet been consumed by polling.
 */
bool rail_hal_has_unconsumed_tx_error(void);

/** Performs a single-shot Clear Channel Assessment (`RAIL_GetRssi` vs threshold). */
bool rail_hal_cca_clear(void);

/** Transmits `frame` (`len` bytes, including 2-byte FCS) immediately without CCA. */
rail_hal_status_t rail_hal_transmit_immediate(const uint8_t *frame, size_t len);

/**
 * Schedules `frame` (`len` bytes, including 2-byte FCS) to begin over-the-air TX
 * at exact 64-bit hardware timestamp `tx_time_us` (used for 192 us Imm-Ack / Enh-Ack).
 */
rail_hal_status_t rail_hal_transmit_at(uint64_t tx_time_us, const uint8_t *frame, size_t len);

/**
 * Atomic hardware CCA/CSMA-CA + TX via `RAIL_StartCcaCsmaTx` (or scheduled
 * `RAIL_StartScheduledCcaCsmaTx` when `has_tx_time` is true), eliminating
 * software TOCTOU between CCA and TX ramp-up.
 */
rail_hal_status_t rail_hal_transmit_with_cca(
    bool has_tx_time,
    uint64_t tx_time_us,
    const uint8_t *frame,
    size_t len,
    const rail_hal_csma_t *csma);

/** Radio ISR lifecycle hook invoked on frame reception start (coex/DMA prep). */
void rail_hal_on_rx_frame_start(void);

/** Radio ISR lifecycle hook invoked on frame reception end/abort (release RX handle). */
void rail_hal_on_rx_frame_end(void);

/**
 * Lock-free fast-path predicate returning true when `rail_hal_poll_tx_complete()`
 * has pending TX completion, active TX watchdog, stuck-RX watchdog, or deferred
 * channel/power/FIFO sync work. Lets idle/active-RX ticks skip BASEPRI masking.
 */
bool rail_hal_needs_tx_poll(void);

/**
 * Fast, non-blocking poll for asynchronous DMA TX completion and deferred
 * TX/RX sync maintenance. Does NOT run RF calibration, so it is safe to call
 * inside a nested BASEPRI critical section.
 */
rail_hal_tx_poll_t rail_hal_poll_tx_complete(void);

/**
 * Service pending RAIL RF calibrations (`RAIL_EVENT_CAL_NEEDED`) in thread mode
 * with IRQs unmasked (`allow_cal = false` while awaiting an over-the-air ACK or
 * during active TX bursts).
 */
void rail_hal_service_calibration(bool allow_cal);

/**
 * Compatibility helper combining `rail_hal_poll_tx_complete()` and
 * `rail_hal_service_calibration(allow_cal)` for thread-mode callers with IRQs
 * unmasked.
 */
rail_hal_tx_poll_t rail_hal_poll_tx_complete_ex(bool allow_cal);

/**
 * Service any deferred stuck-RX watchdog abort outside any live Rust
 * `&mut MultipanRcp` borrow. Invokes `on_rx_abort` inside `CORE_ENTER_ATOMIC()`
 * gated on `!g_rx_in_progress` so a newly arriving RX ISR cannot be clobbered.
 */
void rail_hal_service_rx_watchdog(void);

/**
 * Lightweight monotonic RAIL diagnostic counters for field observability
 * (preempted host TX on Enh-Ack, late Enh-Ack immediate fallback, and
 * stuck-RX watchdog resets).
 */
typedef struct {
    uint32_t enh_ack_preempt_count;
    uint32_t enh_ack_late_fallback_count;
    uint32_t rx_watchdog_reset_count;
    uint32_t rx_fifo_overflow_count;
} rail_hal_diag_counters_t;

/**
 * Snapshot the current RAIL HAL diagnostic counters atomically into `out`.
 * Safe no-op if `out == NULL`.
 */
void rail_hal_get_diag_counters(rail_hal_diag_counters_t *out);

/**
 * Hardware AES-128-ECB encryption of `num_blocks` contiguous 16-byte blocks
 * in place using the EFR32MG24 direct-MMIO RADIOAES (`sli_aes_crypt_ecb_radio`).
 *
 * Used by `Efr32CryptoAccAes` implementing `ieee802154_core::aes_ccm::Aes128BlockCipher`
 * to accelerate Thread 2015 Enh-Ack CCM* MIC computation inside the 152 us budget.
 */
rail_hal_status_t efr32_cryptoacc_aes128_ecb_encrypt_blocks(
    const uint8_t key[16],
    uint8_t *blocks,
    size_t num_blocks);

/**
 * Single-shot hardware DMA RADIOAES CCM* encrypt/authenticate via `sli_ccm_zigbee`.
 * Returns `0` on success, `-1` if unsupported (e.g. `mic_len == 0` or host test) or error.
 */
int32_t efr32_radioaes_ccm_star_encrypt(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    uint32_t aad_len,
    uint8_t *payload,
    uint32_t payload_len,
    uint8_t *mic_out,
    uint8_t mic_len);

/* ---------------------------------------------------------------------------
 * Rust staticlib (`libefr32mg24_rail_shim.a`) entry points for `main_zbt2.c`
 * --------------------------------------------------------------------------- */

/**
 * Initialize the static `MultipanRcp<Efr32RailHal>`, `HdlcDecoder<512>`, UART
 * TX ring buffers, and register the RAIL ISR callbacks via `rail_hal_init`,
 * enqueueing proactive dual-IID `LAST_STATUS(reset_status)` notifications.
 */
void open_multipan_rcp_init_with_reset_cause(uint8_t reset_status);

/**
 * Initialize the static `MultipanRcp<Efr32RailHal>`, `HdlcDecoder<512>`, UART
 * TX ring buffers, and register the RAIL ISR callbacks via `rail_hal_init`
 * with `SPINEL_STATUS_RESET_POWER_ON`.
 */
void open_multipan_rcp_init(void);

/**
 * Feed HDLC-Lite bytes received from EUSART0 RX into `HdlcDecoder<512>`,
 * dispatch complete Spinel frames to `MultipanRcp::handle_spinel_frame`,
 * and push HDLC-encoded responses into the UART TX ring.
 */
void open_multipan_rcp_feed_uart_bytes(const uint8_t *data, size_t len);

/**
 * Drain up to `max_len` HDLC-Lite bytes from the UART TX ring into `out`
 * for EUSART0 TX transmission. Returns the number of bytes written.
 */
size_t open_multipan_rcp_poll_uart_tx(uint8_t *out, size_t max_len);

/**
 * Zero-copy peek of the next contiguous readable slice in `UART_TX_RING` for
 * EUSART0 M2P LDMA without advancing `head`, so `free_space()` continues to
 * protect in-flight DMA bytes until `open_multipan_rcp_consume_uart_tx_chunk`.
 */
bool open_multipan_rcp_peek_uart_tx_chunk(const uint8_t **ptr_out, size_t *len_out);

/**
 * Consumes `n` bytes from the head of `UART_TX_RING` after a zero-copy
 * EUSART0 M2P LDMA transfer of a previously peeked slice has completed.
 */
void open_multipan_rcp_consume_uart_tx_chunk(size_t n);

/**
 * Advance the Multi-PAN TX arbiter and poll asynchronous RAIL TX completion,
 * pushing any TX-done Spinel notification into the UART TX ring.
 */
void open_multipan_rcp_tick(void);

/** Exported RAIL ISR callback for `RAIL_EVENT_RX_SYNC1_DETECT`. */
void open_multipan_on_rx_frame_start(void *ctx);

/** Exported RAIL ISR callback for `RAIL_EVENT_RX_FIFO_ALMOST_FULL` (BCMATCH). */
void open_multipan_on_header_prefix(
    void *ctx,
    const uint8_t *prefix,
    size_t prefix_len,
    uint64_t rx_start_us,
    uint8_t phr_psdu_len);

/** Exported RAIL ISR callback for `RAIL_EVENT_RX_PACKET_RECEIVED` (EOF). */
void open_multipan_on_frame_received(
    void *ctx,
    const uint8_t *psdu,
    size_t psdu_len,
    uint64_t rx_end_us,
    int8_t rssi_dbm,
    uint8_t lqi);

/** Exported RAIL ISR callback for RX abort / frame error / FIFO overflow. */
void open_multipan_on_rx_abort(void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* OPEN_MULTIPAN_RAIL_HAL_SHIM_H */
