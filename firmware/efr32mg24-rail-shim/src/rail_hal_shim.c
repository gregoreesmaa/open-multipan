/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file rail_hal_shim.c
 * @brief Silicon Labs EFR32MG24 RAIL 2.x + CRYPTOACC/SE implementation of
 *        `rail_hal_shim.h` for `open-multipan`.
 *
 * Compile with `-DEFR32MG24_GSDK_PRESENT` inside a Simplicity SDK / Gecko SDK
 * project (Cortex-M33 `thumbv8m.main-none-eabihf`) that links `librail_efr32xg24`
 * and `sli_protocol_crypto` (direct-MMIO RADIOAES). Without `-DEFR32MG24_GSDK_PRESENT`,
 * the file compiles as a clean diagnostic stub so syntax and ABI checks can run
 * on host toolchains.
 */

#include "rail_hal_shim.h"

#if defined(EFR32MG24_GSDK_PRESENT) && defined(SL_CATALOG_NVM3_PRESENT)
#error "EFR32MG24 RCP must remain 100% flash-stateless at runtime (no NVM3) to protect the 192us Enh-Ack ISR."
#endif


#include <string.h>

#ifdef EFR32MG24_GSDK_PRESENT
#include "em_core.h"
#include "em_device.h"
#include "rail.h"
#include "rail_ieee802154.h"
#include "sl_rail_util_compatible_pa.h"
#include "sli_protocol_crypto.h"
#include "sl_interrupt_manager.h"
#endif

/** Default IEEE 802.15.4 2.4 GHz CCA energy-detect threshold (-75 dBm). */
#define RAIL_HAL_CCA_THRESHOLD_DBM (-75)

/** TX FIFO buffer size (power of 2, >= 64 and >= 128 + PHR). */
#define RAIL_HAL_TX_FIFO_BYTES 256u

/** Minimum lead time (us) required by RAIL for scheduled TX ramp-up. */
#define RAIL_HAL_MIN_SCHEDULE_LEAD_US 30u

/** IEEE 802.15.4 2.4 GHz 8-symbol CCA duration (128 us), subtracted from
 *  scheduled CCA TX timestamps so the preamble starts at `tx_time_us`
 *  (matching upstream Silicon Labs `ot-efr32/radio.c`). */
#define RAIL_HAL_CCA_DURATION_US 128u

#ifdef EFR32MG24_GSDK_PRESENT
#ifndef RAIL_MAX_CSMA_EXPONENT
#define RAIL_MAX_CSMA_EXPONENT 8u
#endif
#ifndef RAIL_MAX_LBT_TRIES
#define RAIL_MAX_LBT_TRIES 15u
#endif
#endif

/* Place hot 192 us SIFS ISR functions in 0-wait-state SRAM (`text_application_ram`)
 * on Cortex-M33 hardware to eliminate 2-wait-state Flash / 16 B ICACHE miss jitter. */
#if defined(EFR32MG24_GSDK_PRESENT) && !defined(RAIL_HAL_HOST_TEST) && (defined(__GNUC__) || defined(__clang__))
#define RAIL_HAL_RAMFUNC __attribute__((section("text_application_ram")))
#else
#define RAIL_HAL_RAMFUNC
#endif

static rail_hal_rx_callbacks_t g_callbacks;
static volatile uint8_t g_active_channel = 15u;
static volatile int8_t g_active_tx_power_dbm = INT8_MIN;
static volatile int8_t g_requested_tx_power_dbm = 0;
static volatile bool g_has_requested_tx_power = false;
static int8_t g_cca_threshold_dbm = RAIL_HAL_CCA_THRESHOLD_DBM;

/* Regulatory conducted TX power ceilings for Home Assistant Connect ZBT-2
 * (4.16 dBi external dipole, FCC ID 2A8ZE04 / CE ETSI EN 300 328):
 * - Channels 11..25: hard ceiling 10 dBm conducted (matches ZBT-2 spec max;
 *   prevents host misconfiguration from driving the 20 dBm PA above limits).
 * - Channel 26 (2480 MHz): 0 dBm conducted band-edge roll-off to protect the
 *   2483.5 MHz FCC Part 15.247 / ETSI restricted band. */
#define RAIL_HAL_MAX_TX_POWER_DBM      10
#define RAIL_HAL_CH26_MAX_TX_POWER_DBM 0
#define RAIL_HAL_MIN_TX_POWER_DBM      (-30)

static RAIL_HAL_RAMFUNC int8_t rail_hal_clamp_requested_tx_power_dbm(int8_t dbm)
{
    if (dbm > (int8_t)RAIL_HAL_MAX_TX_POWER_DBM) {
        return (int8_t)RAIL_HAL_MAX_TX_POWER_DBM;
    }
    if (dbm < (int8_t)RAIL_HAL_MIN_TX_POWER_DBM) {
        return (int8_t)RAIL_HAL_MIN_TX_POWER_DBM;
    }
    return dbm;
}

static RAIL_HAL_RAMFUNC int8_t rail_hal_clamp_tx_power_dbm(uint8_t channel, int8_t dbm)
{
    int8_t max_dbm = (channel == 26u)
        ? (int8_t)RAIL_HAL_CH26_MAX_TX_POWER_DBM
        : (int8_t)RAIL_HAL_MAX_TX_POWER_DBM;
    if (dbm > max_dbm) {
        return max_dbm;
    }
    if (dbm < (int8_t)RAIL_HAL_MIN_TX_POWER_DBM) {
        return (int8_t)RAIL_HAL_MIN_TX_POWER_DBM;
    }
    return dbm;
}
static volatile int8_t g_last_valid_rssi_dbm = -95;
static volatile rail_hal_tx_poll_t g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
static volatile bool g_ack_tx_in_flight = false;
static volatile bool g_host_tx_in_flight = false;
static volatile uint8_t g_pending_tx_aborts_to_ignore = 0u;
static volatile uint64_t g_ack_tx_started_us = 0ULL;
static volatile uint64_t g_host_tx_deadline_us = 0ULL;
static volatile bool g_initialized = false;
static volatile bool g_rx_watchdog_abort_pending = false;

/* Lightweight monotonic diagnostic counters (incremented inside atomic sections). */
static volatile uint32_t g_diag_enh_ack_preempt_count = 0u;
static volatile uint32_t g_diag_enh_ack_late_fallback_count = 0u;
static volatile uint32_t g_diag_rx_watchdog_reset_count = 0u;
static volatile uint32_t g_diag_rx_fifo_overflow_count = 0u;

#define RAIL_HAL_ACK_TX_WATCHDOG_US          3000ULL
/* Immediate late-ACK fallback window beyond `tx_time_us` (rx_end_us + 192 + 320 = 512 us > 500 us)
 * so `MultipanRcp::transmit_ack_with_fallback` (<= 500 us) always hits the ACK-classified
 * `g_ack_tx_in_flight = true` path instead of falling back to host `transmit_immediate`. */
#define RAIL_HAL_ACK_LATE_FALLBACK_WINDOW_US 320ULL
/* Found on real ZBT-2 hardware (2026-12-05), updated for Rev2-5 widened CSMA:
 * Keep host TX watchdog (95 ms) strictly above worst-case 5-try widened
 * IEEE 802.15.4 CSMA burst (~80.1 ms at min_be=4, max_be=6, max_backoffs=4)
 * and strictly below MultipanRcp's ASYNC_TX_PRE_CSMA_DEADLINE_US (110 ms),
 * so RAIL always resolves/clears g_host_tx_in_flight before pending_ack_wait
 * can ever expire and orphan an in-flight TX. */
#define RAIL_HAL_HOST_TX_WATCHDOG_US 95000ULL

/* 32-bit RAIL_GetTime() -> 64-bit monotonic microsecond extension state. */
static uint32_t g_last_rail_time_32 = 0u;
static uint64_t g_time_high_32 = 0u;

#ifdef EFR32MG24_GSDK_PRESENT

static RAIL_Handle_t g_rail_handle = NULL;
static uint8_t g_tx_fifo[RAIL_HAL_TX_FIFO_BYTES] __attribute__((aligned(4)));
static uint8_t g_rx_scratch[RAIL_HAL_MAX_PSDU_LEN + 1u] __attribute__((aligned(4)));
static volatile bool g_bcmatch_fired = false;
static volatile uint8_t g_bcmatch_stage = 0u;
static volatile bool g_rx_in_progress = false;
static volatile uint64_t g_rx_start_us = 0u;
static volatile uint32_t g_rx_frame_epoch = 0u;
static volatile bool g_cal_needed = false;
static volatile uint64_t g_cal_retry_after_us = 0ULL;
static volatile uint32_t g_cal_retry_after_32 = 0u;
static volatile bool g_cal_retry_backoff_active = false;
static volatile bool g_pending_rx_channel_sync = false;
static volatile bool g_pending_tx_power_sync = false;
static volatile bool g_pending_rx_fifo_reset = false;

#define RAIL_HAL_RX_IN_PROGRESS_WATCHDOG_US 5000ULL
#define RAIL_HAL_CAL_RETRY_BACKOFF_US       1000000ULL
#define RAIL_HAL_CAL_IDLE_TIMEOUT_US        2000u

/**
 * Internal locked 64-bit monotonic timestamp helper (caller must hold CORE_ENTER_ATOMIC).
 */
static inline RAIL_HAL_RAMFUNC uint64_t rail_hal_now_us_locked(void)
{
    uint32_t now32 = RAIL_GetTime();
    if (now32 < g_last_rail_time_32) {
        g_time_high_32 += (1ULL << 32);
    }
    g_last_rail_time_32 = now32;
    return g_time_high_32 | (uint64_t)now32;
}

/**
 * Reset stuck RX-in-progress / BCMATCH state if an RX frame has exceeded
 * `RAIL_HAL_RX_IN_PROGRESS_WATCHDOG_US` without completing or aborting.
 * Defers `on_rx_abort` via `g_rx_watchdog_abort_pending` so callers holding
 * `&mut MultipanRcp` never trigger re-entrant aliasing UB; thread-mode callers
 * invoke `rail_hal_service_rx_watchdog()` after releasing the borrow.
 * Caller must hold `CORE_ENTER_ATOMIC()`.
 */
static inline void rail_hal_check_rx_watchdog_locked(uint64_t now)
{
    if (g_rx_in_progress && (now - g_rx_start_us) > RAIL_HAL_RX_IN_PROGRESS_WATCHDOG_US) {
        g_rx_in_progress = false;
        g_bcmatch_fired = false;
        g_bcmatch_stage = 0u;
        g_rx_frame_epoch++;
        g_diag_rx_watchdog_reset_count++;
        g_rx_watchdog_abort_pending = true;
    }
}

/**
 * Extend a historical 32-bit RAIL hardware timestamp (e.g. RX packet-end time)
 * into 64-bit monotonic microseconds relative to the current `rail_hal_now_us()`
 * without mutating the monotonic wraparound state.
 */
static RAIL_HAL_RAMFUNC uint64_t extend_historical_rail_time_us(uint32_t hw_ts32)
{
    uint64_t now64 = rail_hal_now_us();
    int32_t delta = (int32_t)(hw_ts32 - (uint32_t)now64);
    return (uint64_t)((int64_t)now64 + (int64_t)delta);
}

static RAIL_HAL_RAMFUNC rail_hal_status_t map_rail_status(RAIL_Status_t st)
{
    switch (st) {
        case RAIL_STATUS_NO_ERROR:
            return RAIL_HAL_OK;
        case RAIL_STATUS_INVALID_STATE:
            return RAIL_HAL_ERR_RADIO_BUSY;
        case RAIL_STATUS_INVALID_PARAMETER:
            return RAIL_HAL_ERR_HARDWARE_FAULT;
        default:
            return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
}

/**
 * Stop any active TX separately from any pending scheduled TX so cancelling a
 * pending scheduled TX (which emits no `RAIL_EVENT_TX_ABORTED`) never increments
 * `g_pending_tx_aborts_to_ignore`. Returns true iff an active TX was stopped.
 * Caller must hold `CORE_ENTER_ATOMIC()`.
 */
static inline RAIL_HAL_RAMFUNC bool rail_hal_stop_tx_split_locked(void)
{
    RAIL_Status_t active_stop = RAIL_StopTx(g_rail_handle, RAIL_STOP_MODE_ACTIVE);
    (void)RAIL_StopTx(g_rail_handle, RAIL_STOP_MODE_PENDING);
    return active_stop == RAIL_STATUS_NO_ERROR;
}

static inline RAIL_HAL_RAMFUNC void rail_hal_note_stopped_active_tx_locked(void)
{
    if (g_pending_tx_aborts_to_ignore < UINT8_MAX) {
        g_pending_tx_aborts_to_ignore++;
    }
}

/**
 * Ensure PA output power matches the channel-clamped requested power before
 * launching any TX. Caller must hold `CORE_ENTER_ATOMIC()` with no TX active.
 * Refuses TX (`false`) if clamping on Channel 26 fails so band-edge limits
 * are never violated.
 */
static RAIL_HAL_RAMFUNC bool rail_hal_ensure_tx_power_clamped_locked(void)
{
    if (!g_has_requested_tx_power) {
        g_pending_tx_power_sync = false;
        return true;
    }
    int8_t clamped = rail_hal_clamp_tx_power_dbm(
        g_active_channel, g_requested_tx_power_dbm);
    if (g_active_tx_power_dbm == clamped) {
        g_pending_tx_power_sync = false;
        return true;
    }
    if (g_rail_handle != NULL
        && RAIL_SetTxPowerDbm(
               g_rail_handle, (RAIL_TxPower_t)((int16_t)clamped * 10))
           == RAIL_STATUS_NO_ERROR) {
        g_active_tx_power_dbm = clamped;
        g_pending_tx_power_sync = false;
        return true;
    }
    g_pending_tx_power_sync = true;
    if (g_active_channel == 26u
        && (g_active_tx_power_dbm == INT8_MIN
            || g_active_tx_power_dbm > (int8_t)RAIL_HAL_CH26_MAX_TX_POWER_DBM)) {
        return false;
    }
    return true;
}

/**
 * Write IEEE 802.15.4 PHR + PSDU into RAIL's TX FIFO in a single `RAIL_WriteTxFifo` call.
 *
 * `RadioHal` frames include the trailing 2-byte IEEE 802.15.4 FCS-16.
 * RAIL appends hardware CRC-16-CCITT when `RAIL_TX_OPTION_NONE` is used, so we
 * strip the software FCS (writing `1 + (len - 2) = len - 1` bytes with PHR = `len`).
 * Merging PHR + body into a single stack buffer cuts RAIL TX FIFO call overhead in half
 * inside the 192 us SIFS Enh-Ack window.
 */
static RAIL_HAL_RAMFUNC rail_hal_status_t load_tx_fifo(const uint8_t *frame, size_t len)
{
    if (frame == NULL || len < 3u) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    if (len > RAIL_HAL_MAX_PSDU_LEN) {
        return RAIL_HAL_ERR_FRAME_TOO_LONG;
    }

    size_t body_len = len - 2u; /* Hardware appends matching IEEE 802.15.4 FCS */
    uint8_t tx_buf[RAIL_HAL_MAX_PSDU_LEN]; /* 1 B PHR + <=125 B body = <=126 B */
    tx_buf[0] = (uint8_t)len; /* IEEE 802.15.4 PHR = PSDU length incl. 2B FCS */
    memcpy(&tx_buf[1], frame, body_len);

    uint16_t total_len = (uint16_t)(body_len + 1u);
    if (RAIL_WriteTxFifo(g_rail_handle, tx_buf, total_len, true) != total_len) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    return RAIL_HAL_OK;
}

/**
 * Primary RAIL radio interrupt callback (runs at high NVIC priority in 0-wait-state SRAM).
 */
static RAIL_HAL_RAMFUNC void rail_event_handler(RAIL_Handle_t handle, RAIL_Events_t events)
{
    /* 1. Asynchronous DMA TX completion events (handled BEFORE RX callbacks so
     *    a completed host TX is latched before an RX ISR can schedule an ACK TX,
     *    and ISR-scheduled ACK TX completions clear `g_ack_tx_in_flight` without
     *    clobbering host `g_tx_poll_state`). Wrapped in CORE_ENTER_ATOMIC() so
     *    multi-priority RAIL IRQs cannot race on shared TX/RX flags (MP-03). */
    if ((events & (RAIL_EVENT_TX_PACKET_SENT
                   | RAIL_EVENT_TX_CHANNEL_BUSY
                   | RAIL_EVENT_TX_ABORTED
                   | RAIL_EVENT_TX_BLOCKED
                   | RAIL_EVENT_TX_UNDERFLOW
                   | RAIL_EVENT_TX_SCHEDULED_TX_MISSED)) != 0u) {
        CORE_DECLARE_IRQ_STATE;
        CORE_ENTER_ATOMIC();
        if ((events & RAIL_EVENT_TX_PACKET_SENT) != 0u) {
            g_pending_tx_aborts_to_ignore = 0u;
            if (g_ack_tx_in_flight) {
                g_ack_tx_in_flight = false;
            } else if (g_host_tx_in_flight) {
                g_host_tx_in_flight = false;
                g_tx_poll_state = RAIL_HAL_TX_COMPLETE_OK;
            }
        } else if ((events & RAIL_EVENT_TX_CHANNEL_BUSY) != 0u) {
            g_pending_tx_aborts_to_ignore = 0u;
            if (g_ack_tx_in_flight) {
                g_ack_tx_in_flight = false;
            } else if (g_host_tx_in_flight) {
                g_host_tx_in_flight = false;
                g_tx_poll_state = RAIL_HAL_TX_COMPLETE_CHANNEL_BUSY;
            }
        } else {
            if ((events & RAIL_EVENT_TX_ABORTED) != 0u
                && (events & (RAIL_EVENT_TX_BLOCKED
                              | RAIL_EVENT_TX_UNDERFLOW
                              | RAIL_EVENT_TX_SCHEDULED_TX_MISSED)) == 0u
                && g_pending_tx_aborts_to_ignore > 0u) {
                /* Found on real ZBT-2 hardware (2026-12-05): Swallow the deferred
                 * TX_ABORTED from a stopped active TX (abort_tx or CSMA-backoff host TX
                 * preempted by a 192 us Enh-Ack) so it cannot clobber a subsequent TX. */
                g_pending_tx_aborts_to_ignore--;
            } else if (g_ack_tx_in_flight) {
                g_pending_tx_aborts_to_ignore = 0u;
                g_ack_tx_in_flight = false;
            } else if (g_host_tx_in_flight) {
                g_pending_tx_aborts_to_ignore = 0u;
                g_host_tx_in_flight = false;
                g_tx_poll_state = RAIL_HAL_TX_COMPLETE_FAULT;
            }
        }
        if ((g_pending_rx_channel_sync || g_pending_tx_power_sync)
            && !g_ack_tx_in_flight
            && !g_host_tx_in_flight) {
            if (!g_has_requested_tx_power) {
                g_pending_tx_power_sync = false;
            } else {
                int8_t clamped = rail_hal_clamp_tx_power_dbm(
                    g_active_channel, g_requested_tx_power_dbm);
                if (clamped == g_active_tx_power_dbm) {
                    g_pending_tx_power_sync = false;
                } else if (RAIL_SetTxPowerDbm(
                               handle, (RAIL_TxPower_t)((int16_t)clamped * 10))
                           == RAIL_STATUS_NO_ERROR) {
                    g_active_tx_power_dbm = clamped;
                    g_pending_tx_power_sync = false;
                } else {
                    g_pending_tx_power_sync = true;
                }
            }
            if (g_pending_rx_channel_sync
                && RAIL_StartRx(handle, g_active_channel, NULL) == RAIL_STATUS_NO_ERROR) {
                g_pending_rx_channel_sync = false;
            }
        }
        CORE_EXIT_ATOMIC();
    }

    /* 2. Frame start (SFD/PHR detected): latch preamble-aligned rx_start_us
     *    (SFD detection is 160 us = 10 symbols after preamble start) and arm BCMATCH. */
    if ((events & RAIL_EVENT_RX_SYNC1_DETECT) != 0u) {
        {
            CORE_DECLARE_IRQ_STATE;
            CORE_ENTER_ATOMIC();
            uint64_t now = rail_hal_now_us_locked();
            g_rx_start_us = (now >= 160ULL) ? (now - 160ULL) : 0ULL;
            g_rx_in_progress = true;
            g_rx_watchdog_abort_pending = false;
            g_bcmatch_fired = false;
            g_bcmatch_stage = 0u;
            g_rx_frame_epoch++;
            (void)RAIL_SetRxFifoThreshold(handle, RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u);
            CORE_EXIT_ATOMIC();
        }
        if (g_callbacks.on_rx_frame_start != NULL) {
            g_callbacks.on_rx_frame_start(g_callbacks.ctx);
        }
    }

    /* 3. BCMATCH pre-EOF trigger: disarm level-triggered threshold immediately
     *    to prevent ISR storm, then read live incoming PHR + MHR prefix while
     *    payload is still on air into a stack-local buffer (MP-03: never share
     *    static `g_rx_scratch` with `RX_PACKET_RECEIVED` across nested RAIL IRQs).
     *    Found on real ZBT-2 hardware (2026-12-05): RAIL_PeekRxPacket(NEWEST)
     *    only inspects COMPLETED packets, yielding 0% BCMATCH hit rate during
     *    active RX; RAIL_GetRxIncomingPacketInfo() reads live in-progress bytes
     *    (handling RX FIFO wrap across firstPortionData + lastPortionData).
     *    2-stage dynamic BCMATCH: stage 0 fires at 18 B (+1 PHR = 19 B) for
     *    short-addr Thread SED Data Polls; if Extended Dst/Src (mode == 3) needs
     *    up to 37 B (e.g., 29 B for ExtDst+ExtSrc+DstPAN+SrcPAN+6 B Mode-1 AuxSec)
     *    and the frame is long enough, re-arm threshold once (stage 1). */
    if ((events & RAIL_EVENT_RX_FIFO_ALMOST_FULL) != 0u) {
        (void)RAIL_SetRxFifoThreshold(handle, RAIL_FIFO_THRESHOLD_DISABLED);
        bool bcmatch_ready = false;
        uint8_t bcmatch_stage = 0u;
        uint64_t rx_start_us = 0ULL;
        uint32_t rx_epoch = 0u;
        {
            CORE_DECLARE_IRQ_STATE;
            CORE_ENTER_ATOMIC();
            bcmatch_ready = !g_bcmatch_fired;
            bcmatch_stage = g_bcmatch_stage;
            rx_start_us = g_rx_start_us;
            rx_epoch = g_rx_frame_epoch;
            CORE_EXIT_ATOMIC();
        }
        if (bcmatch_ready) {
            RAIL_RxPacketInfo_t in_info;
            if (RAIL_GetRxIncomingPacketInfo(handle, &in_info) == RAIL_STATUS_NO_ERROR
                && in_info.packetBytes >= 4u
                && in_info.firstPortionData != NULL) {
                uint8_t bcmatch_scratch[38]; /* 1 B PHR + up to 37 B MHR/AuxSec */
                uint16_t max_copy = (uint16_t)sizeof(bcmatch_scratch);
                uint16_t copy_len = (in_info.packetBytes > max_copy)
                    ? max_copy
                    : in_info.packetBytes;
                uint16_t first = (in_info.firstPortionBytes > copy_len)
                    ? copy_len
                    : in_info.firstPortionBytes;
                if (first > 0u) {
                    memcpy(bcmatch_scratch, in_info.firstPortionData, first);
                }
                uint16_t avail = first;
                if (first < copy_len && in_info.lastPortionData != NULL) {
                    uint16_t second = (uint16_t)(copy_len - first);
                    memcpy(bcmatch_scratch + first, in_info.lastPortionData, second);
                    avail = copy_len;
                }
                if (avail >= 4u) {
                    uint8_t phr_psdu_len = bcmatch_scratch[0] & 0x7Fu;
                    if (bcmatch_stage == 0u) {
                        uint16_t fcf = (uint16_t)bcmatch_scratch[1]
                            | ((uint16_t)bcmatch_scratch[2] << 8);
                        uint8_t dst_mode = (uint8_t)((fcf >> 10) & 0x3u);
                        uint8_t src_mode = (uint8_t)((fcf >> 14) & 0x3u);
                        if (dst_mode == 3u || src_mode == 3u) {
                            uint8_t frame_ver = (uint8_t)((fcf >> 12) & 0x3u);
                            bool seq_suppress = (frame_ver == 2u) && ((fcf & (1u << 8)) != 0u);
                            bool pan_compress = (fcf & (1u << 6)) != 0u;
                            bool sec_enabled = (fcf & (1u << 3)) != 0u;
                            uint16_t needed = seq_suppress ? 2u : 3u;
                            if (frame_ver == 2u && dst_mode == 3u && src_mode == 3u) {
                                /* IEEE 802.15.4-2015 Table 7-2 (Ext, Ext):
                                 * pan_compress=1 omits Dst PAN -> dst=8, src=8 (saves 2 B / 64 us).
                                 * pan_compress=0 keeps Dst PAN only -> dst=10, src=8. */
                                needed = (uint16_t)(needed + (pan_compress ? 8u : 10u) + 8u);
                            } else {
                                if (dst_mode == 2u) {
                                    needed = (uint16_t)(needed + 4u);
                                } else if (dst_mode == 3u) {
                                    needed = (uint16_t)(needed + 10u);
                                }
                                if (src_mode == 2u) {
                                    needed = (uint16_t)(needed + (pan_compress ? 2u : 4u));
                                } else if (src_mode == 3u) {
                                    needed = (uint16_t)(needed + (pan_compress ? 8u : 10u));
                                }
                            }
                            if (sec_enabled) {
                                /* SecCtrl (1) + FrameCounter (4) + KeyIndex (1) */
                                needed = (uint16_t)(needed + 6u);
                            }
                            if (needed > 37u) {
                                needed = 37u;
                            }
                            if (needed > RAIL_HAL_BCMATCH_THRESHOLD_BYTES
                                && phr_psdu_len > (uint8_t)(needed + 2u)
                                && avail < (uint16_t)(needed + 1u)) {
                                CORE_DECLARE_IRQ_STATE;
                                CORE_ENTER_ATOMIC();
                                if (g_rx_frame_epoch == rx_epoch && !g_bcmatch_fired) {
                                    g_bcmatch_stage = 1u;
                                    (void)RAIL_SetRxFifoThreshold(handle, (uint16_t)(needed + 1u));
                                }
                                CORE_EXIT_ATOMIC();
                                goto after_bcmatch;
                            }
                        }
                    }
                    bool fire_cb = false;
                    {
                        CORE_DECLARE_IRQ_STATE;
                        CORE_ENTER_ATOMIC();
                        if (g_rx_frame_epoch == rx_epoch && !g_bcmatch_fired) {
                            g_bcmatch_fired = true;
                            fire_cb = true;
                        }
                        CORE_EXIT_ATOMIC();
                    }
                    if (fire_cb && g_callbacks.on_header_prefix != NULL) {
                        g_callbacks.on_header_prefix(
                            g_callbacks.ctx,
                            &bcmatch_scratch[1],
                            (size_t)(avail - 1u),
                            rx_start_us,
                            phr_psdu_len);
                    }
                }
            }
        }
    }
after_bcmatch:

    /* 4. Complete packet received (EOF): drain all completed RX packets in FIFO
     *    order via RAIL_RX_PACKET_HANDLE_OLDEST_COMPLETE (bounded to 8 per ISR)
     *    so back-to-back short frames are never silently skipped. */
    if ((events & RAIL_EVENT_RX_PACKET_RECEIVED) != 0u) {
        {
            CORE_DECLARE_IRQ_STATE;
            CORE_ENTER_ATOMIC();
            g_rx_in_progress = false;
            g_rx_watchdog_abort_pending = false;
            g_bcmatch_fired = false;
            g_bcmatch_stage = 0u;
            g_rx_frame_epoch++;
            CORE_EXIT_ATOMIC();
        }
        bool processed_any = false;
        for (uint8_t rx_iter = 0u; rx_iter < 8u; rx_iter++) {
            RAIL_RxPacketInfo_t pkt_info;
            RAIL_RxPacketHandle_t pkt_handle = RAIL_GetRxPacketInfo(
                handle,
                RAIL_RX_PACKET_HANDLE_OLDEST_COMPLETE,
                &pkt_info);
            if (pkt_handle == RAIL_RX_PACKET_HANDLE_INVALID) {
                break;
            }
            processed_any = true;
            if (pkt_info.packetStatus == RAIL_RX_PACKET_READY_SUCCESS) {
                RAIL_RxPacketDetails_t details = {
                    .timeReceived = {
                        .timePosition = RAIL_PACKET_TIME_AT_PACKET_END,
                        .totalPacketBytes = pkt_info.packetBytes,
                    },
                };
                RAIL_Status_t det_st = RAIL_GetRxPacketDetailsAlt(handle, pkt_handle, &details);
                if (det_st != RAIL_STATUS_NO_ERROR
                    || details.channel != (uint16_t)g_active_channel) {
                    /* MP-07: Missing packet details (never pass 0 dBm / 0 LQI or bypass
                     * the stale-channel filter) or stale pre-switch RX packet completed
                     * on a previous channel: abort and drop it. */
                    if (g_callbacks.on_rx_abort != NULL) {
                        g_callbacks.on_rx_abort(g_callbacks.ctx);
                    }
                } else {
                    details.timeReceived.totalPacketBytes = pkt_info.packetBytes;
                    RAIL_Status_t ts_st = RAIL_GetRxTimeFrameEndAlt(handle, &details);
                    uint64_t rx_end_us = (ts_st == RAIL_STATUS_NO_ERROR)
                        ? extend_historical_rail_time_us(details.timeReceived.packetTime)
                        : rail_hal_now_us();

                    /* Extract PHR + PSDU (packetBytes includes 1-byte PHR).
                     * Use zero-copy fast path when the packet is contiguous in RX FIFO. */
                    uint16_t total = pkt_info.packetBytes;
                    if (total >= 2u && total <= (RAIL_HAL_MAX_PSDU_LEN + 1u)) {
                        const uint8_t *psdu_ptr;
                        if (pkt_info.firstPortionBytes == total
                            && pkt_info.firstPortionData != NULL) {
                            psdu_ptr = pkt_info.firstPortionData + 1u;
                        } else {
                            RAIL_CopyRxPacket(g_rx_scratch, &pkt_info);
                            psdu_ptr = &g_rx_scratch[1];
                        }
                        size_t psdu_len = (size_t)(total - 1u);
                        if (g_callbacks.on_frame_received != NULL) {
                            g_callbacks.on_frame_received(
                                g_callbacks.ctx,
                                psdu_ptr,
                                psdu_len,
                                rx_end_us,
                                details.rssi,
                                details.lqi);
                        }
                    } else if (g_callbacks.on_rx_abort != NULL) {
                        g_callbacks.on_rx_abort(g_callbacks.ctx);
                    }
                }
            } else if (g_callbacks.on_rx_abort != NULL) {
                g_callbacks.on_rx_abort(g_callbacks.ctx);
            }
            (void)RAIL_ReleaseRxPacket(handle, pkt_handle);
        }
        if (!processed_any && g_callbacks.on_rx_abort != NULL) {
            g_callbacks.on_rx_abort(g_callbacks.ctx);
        }
        /* MP-06: After draining completed packets, check whether a subsequent
         * packet is actively being received right now (e.g., back-to-back
         * coalesced `RX_PACKET_RECEIVED | RX_SYNC1_DETECT`). On same-packet
         * coalescing, `RAIL_GetRxIncomingPacketInfo` returns an error so
         * `g_rx_in_progress` stays false and never wedges. */
        RAIL_RxPacketInfo_t incoming_info;
        if (RAIL_GetRxIncomingPacketInfo(handle, &incoming_info) == RAIL_STATUS_NO_ERROR
            && incoming_info.packetStatus == RAIL_RX_PACKET_RECEIVING) {
            {
                CORE_DECLARE_IRQ_STATE;
                CORE_ENTER_ATOMIC();
                g_rx_in_progress = true;
                g_rx_watchdog_abort_pending = false;
                g_bcmatch_fired = false;
                g_bcmatch_stage = 0u;
                if ((events & RAIL_EVENT_RX_SYNC1_DETECT) == 0u) {
                    g_rx_start_us = rail_hal_now_us_locked();
                }
                (void)RAIL_SetRxFifoThreshold(handle, RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u);
                CORE_EXIT_ATOMIC();
            }
            if (g_callbacks.on_rx_frame_start != NULL) {
                g_callbacks.on_rx_frame_start(g_callbacks.ctx);
            }
        }
    }

    /* 5. RX abort / frame error / FIFO overflow: cancel any pending BCMATCH ACK plan. */
    if ((events & (RAIL_EVENT_RX_PACKET_ABORTED
                   | RAIL_EVENT_RX_FRAME_ERROR
                   | RAIL_EVENT_RX_FIFO_OVERFLOW)) != 0u) {
        {
            CORE_DECLARE_IRQ_STATE;
            CORE_ENTER_ATOMIC();
            if ((events & RAIL_EVENT_RX_FIFO_OVERFLOW) != 0u) {
                /* Defer RAIL_Idle(ABORT) + RAIL_ResetFifo to thread-mode poll so we never
                 * reset RX FIFO from inside the RAIL ISR while the radio is active. */
                g_pending_rx_fifo_reset = true;
                g_diag_rx_fifo_overflow_count++;
            }
            g_rx_in_progress = false;
            g_rx_watchdog_abort_pending = false;
            g_bcmatch_fired = false;
            g_bcmatch_stage = 0u;
            g_rx_frame_epoch++;
            CORE_EXIT_ATOMIC();
        }
        if (g_callbacks.on_rx_abort != NULL) {
            g_callbacks.on_rx_abort(g_callbacks.ctx);
        }
    }

    /* 6. Temperature/RF calibration requested by RAIL: defer to main loop. */
    if ((events & RAIL_EVENT_CAL_NEEDED) != 0u) {
        g_cal_needed = true;
    }
}

#endif /* EFR32MG24_GSDK_PRESENT */

rail_hal_status_t rail_hal_init(
    const rail_hal_rx_callbacks_t *callbacks,
    uint8_t initial_channel,
    int8_t initial_tx_power_dbm)
{
    if (callbacks != NULL) {
        g_callbacks = *callbacks;
    } else {
        memset(&g_callbacks, 0, sizeof(g_callbacks));
    }
    g_active_channel = (initial_channel >= 11u && initial_channel <= 26u) ? initial_channel : 15u;
    g_active_tx_power_dbm = INT8_MIN;
    g_requested_tx_power_dbm = rail_hal_clamp_requested_tx_power_dbm(initial_tx_power_dbm);
    g_has_requested_tx_power = true;
    int8_t clamped_tx_power_dbm = rail_hal_clamp_tx_power_dbm(g_active_channel, g_requested_tx_power_dbm);
    g_cca_threshold_dbm = RAIL_HAL_CCA_THRESHOLD_DBM;
    g_last_valid_rssi_dbm = -95;
    g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    g_ack_tx_in_flight = false;
    g_host_tx_in_flight = false;
    g_pending_tx_aborts_to_ignore = 0u;
    g_rx_watchdog_abort_pending = false;
    g_last_rail_time_32 = 0u;
    g_time_high_32 = 0u;
    g_initialized = false;
    g_diag_enh_ack_preempt_count = 0u;
    g_diag_enh_ack_late_fallback_count = 0u;
    g_diag_rx_watchdog_reset_count = 0u;
    g_diag_rx_fifo_overflow_count = 0u;

#ifdef EFR32MG24_GSDK_PRESENT
    g_cal_needed = false;
    g_cal_retry_after_us = 0ULL;
    g_cal_retry_after_32 = 0u;
    g_cal_retry_backoff_active = false;
    g_pending_rx_channel_sync = false;
    g_pending_tx_power_sync = false;
    g_pending_rx_fifo_reset = false;
    g_rx_in_progress = false;
    g_bcmatch_fired = false;
    g_bcmatch_stage = 0u;
    g_rx_frame_epoch = 0u;
    static RAIL_Config_t rail_cfg = {
        .eventsCallback = &rail_event_handler,
    };

    g_rail_handle = RAIL_Init(&rail_cfg, NULL);
    if (g_rail_handle == NULL) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }

    if (RAIL_ConfigCal(g_rail_handle, RAIL_CAL_ALL) != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }

    if (RAIL_SetTxFifo(g_rail_handle, g_tx_fifo, 0u, RAIL_HAL_TX_FIFO_BYTES)
        < RAIL_HAL_TX_FIFO_BYTES) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }

    /* Configure IEEE 802.15.4 2.4 GHz PHY with promiscuous mode & NO hardware auto-ACK. */
    RAIL_IEEE802154_Config_t cfg_154 = {
        .addresses = NULL,
        .ackConfig = {
            .enable = false, /* MultipanRcp owns Imm-Ack & encrypted Enh-Ack */
            .ackTimeout = 0u,
            .rxTransitions = {
                .success = RAIL_RF_STATE_RX,
                .error = RAIL_RF_STATE_RX,
            },
            .txTransitions = {
                .success = RAIL_RF_STATE_RX,
                .error = RAIL_RF_STATE_RX,
            },
        },
        .timings = {
            .idleToTx = 100u,
            .idleToRx = 100u,
            .rxToTx = RAIL_HAL_A_TURNAROUND_TIME_US,
            /* Match Silicon Labs OpenThread radio_interface.cpp (192 - 10 = 182 us)
             * to give 10 us RX settling margin before a peer's 192 us ACK preamble. */
            .txToRx = RAIL_HAL_A_TURNAROUND_TIME_US - 10u,
            .rxSearchTimeout = 0u,
            .txToRxSearchTimeout = 0u,
        },
        .framesMask = RAIL_IEEE802154_ACCEPT_STANDARD_FRAMES,
        .promiscuousMode = true,
        .isPanCoordinator = false,
        .defaultFramePendingInOutgoingAcks = false,
    };

    if (RAIL_IEEE802154_Init(g_rail_handle, &cfg_154) != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    if (RAIL_IEEE802154_Config2p4GHzRadio(g_rail_handle) != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    /* Found on real ZBT-2 hardware (2026-12-05): Run initial boot IR/RF calibration
     * while the radio is still IDLE so cold-boot frames are calibrated immediately. */
    (void)RAIL_Calibrate(g_rail_handle, NULL, RAIL_CAL_ALL_PENDING);

    /* Found on real ZBT-2 hardware (2026-12-05): Keep default RAIL RSSI CCA mode
     * (matching Silicon Labs ot-efr32) and STORE_CRC-only RX options (no FAST_RX2RX)
     * and NEVER flatten RAIL's internal NVIC priority hierarchy (FRC_PRI_IRQn must
     * remain higher priority than FRC_IRQn/MODEM_IRQn so RAIL's internal timers and
     * CSMA state machine are never starved by RX callbacks). */
    if (RAIL_ConfigTxPower(g_rail_handle, sl_rail_util_pa_get_tx_power_config_2p4ghz())
        != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    (void)RAIL_IEEE802154_SetPromiscuousMode(g_rail_handle, true);

    /* Keep raw FCS bytes in RX FIFO so MultipanRcp::on_frame_received verifies FCS-16. */
    if (RAIL_ConfigRxOptions(
            g_rail_handle,
            RAIL_RX_OPTION_STORE_CRC,
            RAIL_RX_OPTION_STORE_CRC) != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }

    /* Keep UART/LDMA IRQs at lower priority (4) than RAIL's native NVIC hierarchy
     * without flattening RAIL's internal IRQ priorities against each other. */
    sl_interrupt_manager_set_irq_priority(LDMA_IRQn, 4u);
    sl_interrupt_manager_set_irq_priority(EUSART0_RX_IRQn, 4u);
    sl_interrupt_manager_set_irq_priority(EUSART0_TX_IRQn, 4u);

    /* Arm BCMATCH pre-EOF threshold (1 byte PHR + 18 bytes header prefix = 19 B). */
    (void)RAIL_SetRxFifoThreshold(g_rail_handle, RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u);

    RAIL_Events_t mask =
        RAIL_EVENT_RX_SYNC1_DETECT
        | RAIL_EVENT_RX_FIFO_ALMOST_FULL
        | RAIL_EVENT_RX_PACKET_RECEIVED
        | RAIL_EVENT_RX_PACKET_ABORTED
        | RAIL_EVENT_RX_FRAME_ERROR
        | RAIL_EVENT_RX_FIFO_OVERFLOW
        | RAIL_EVENT_TX_PACKET_SENT
        | RAIL_EVENT_TX_CHANNEL_BUSY
        | RAIL_EVENT_TX_ABORTED
        | RAIL_EVENT_TX_BLOCKED
        | RAIL_EVENT_TX_UNDERFLOW
        | RAIL_EVENT_TX_SCHEDULED_TX_MISSED
        | RAIL_EVENT_CAL_NEEDED;
    if (RAIL_ConfigEvents(g_rail_handle, RAIL_EVENTS_ALL, mask) != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }

    if (RAIL_SetTxPowerDbm(g_rail_handle, (RAIL_TxPower_t)((int16_t)clamped_tx_power_dbm * 10))
        != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    g_active_tx_power_dbm = clamped_tx_power_dbm;
    /* Found on real ZBT-2 hardware (2026-12-05): Warm up RADIOAES masking seed once
     * in thread mode BEFORE enabling RX interrupts. `sli_radioaes_acquire()` seeds
     * `sli_radioaes_mask` via `sl_se_get_random()` on the first thread-mode acquire
     * and asserts `EFM_ASSERT(sli_radioaes_mask != 0)` if entered from ISR context
     * first. Running a single dummy ECB op here guarantees `sli_radioaes_mask != 0`
     * before any Enh-Ack ISR can fire and keeps `sl_se_get_random()` completely out
     * of the 192 us SIFS window. */
    {
        static const uint8_t k_warmup_key[16] = { 0u };
        uint8_t warmup_blk[16] = { 0u };
        (void)sli_aes_crypt_ecb_radio(true, k_warmup_key, 128u, warmup_blk, warmup_blk);
    }

    g_initialized = true;
    if (RAIL_StartRx(g_rail_handle, g_active_channel, NULL) != RAIL_STATUS_NO_ERROR) {
        g_initialized = false;
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
#else
    g_active_tx_power_dbm = clamped_tx_power_dbm;
    g_initialized = true;
#endif

    return RAIL_HAL_OK;
}

uint64_t rail_hal_get_eui64(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    return ((uint64_t)DEVINFO->EUI64H << 32) | (uint64_t)DEVINFO->EUI64L;
#else
    return 0x020000005A425432ULL;
#endif
}

RAIL_HAL_RAMFUNC uint64_t rail_hal_now_us(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    if (g_rail_handle == NULL) {
        return 0u;
    }
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    uint64_t full = rail_hal_now_us_locked();
    CORE_EXIT_ATOMIC();
    return full;
#else
    return g_time_high_32;
#endif
}

bool rail_hal_set_channel(uint8_t channel)
{
    if (channel < 11u || channel > 26u) {
        return false;
    }
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    bool changed = (g_active_channel != channel);
    g_active_channel = channel;
    if (changed) {
        g_rx_in_progress = false;
        g_bcmatch_fired = false;
        g_bcmatch_stage = 0u;
        g_rx_frame_epoch++;
        g_rx_watchdog_abort_pending = false;
    }
    bool tx_busy = g_ack_tx_in_flight
        || g_host_tx_in_flight
        || (g_rail_handle != NULL
            && (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) != 0u);
    if (tx_busy) {
        /* Never mutate PA TX power or restart RX while a TX is active/scheduled;
         * defer both to post-TX ISR / poll_tx_complete_ex. */
        g_pending_rx_channel_sync = true;
        g_pending_tx_power_sync = true;
    } else {
        /* Re-apply channel-dependent regulatory TX power ceiling (e.g. Ch 26 band-edge). */
        if (g_has_requested_tx_power) {
            int8_t clamped = rail_hal_clamp_tx_power_dbm(
                g_active_channel, g_requested_tx_power_dbm);
            if (g_active_tx_power_dbm == clamped) {
                g_pending_tx_power_sync = false;
            } else if (g_rail_handle != NULL) {
                if (RAIL_SetTxPowerDbm(
                        g_rail_handle, (RAIL_TxPower_t)((int16_t)clamped * 10))
                    == RAIL_STATUS_NO_ERROR) {
                    g_active_tx_power_dbm = clamped;
                    g_pending_tx_power_sync = false;
                } else {
                    g_pending_tx_power_sync = true;
                }
            } else {
                g_active_tx_power_dbm = clamped;
                g_pending_tx_power_sync = false;
            }
        }
        if (g_rail_handle != NULL) {
            if (changed) {
                (void)RAIL_SetRxFifoThreshold(
                    g_rail_handle, RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u);
            }
            if (changed || g_pending_rx_channel_sync) {
                if (RAIL_StartRx(g_rail_handle, g_active_channel, NULL)
                    != RAIL_STATUS_NO_ERROR) {
                    g_pending_rx_channel_sync = true;
                } else {
                    g_pending_rx_channel_sync = false;
                }
            }
        }
    }
    CORE_EXIT_ATOMIC();
    return changed;
#else
    bool changed = (g_active_channel != channel);
    g_active_channel = channel;
    if (g_has_requested_tx_power) {
        rail_hal_set_tx_power(g_requested_tx_power_dbm);
    }
    return changed;
#endif
}

void rail_hal_set_tx_power(int8_t dbm)
{
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    int8_t req = rail_hal_clamp_requested_tx_power_dbm(dbm);
    g_requested_tx_power_dbm = req;
    g_has_requested_tx_power = true;
    int8_t clamped = rail_hal_clamp_tx_power_dbm(g_active_channel, req);
    if (g_active_tx_power_dbm == clamped) {
        g_pending_tx_power_sync = false;
        CORE_EXIT_ATOMIC();
        return;
    }
    if (g_rail_handle != NULL) {
        bool tx_busy = g_ack_tx_in_flight
            || g_host_tx_in_flight
            || (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) != 0u;
        if (tx_busy) {
            g_pending_tx_power_sync = true;
        } else if (RAIL_SetTxPowerDbm(
                       g_rail_handle, (RAIL_TxPower_t)((int16_t)clamped * 10))
                   == RAIL_STATUS_NO_ERROR) {
            g_active_tx_power_dbm = clamped;
            g_pending_tx_power_sync = false;
        } else {
            g_pending_tx_power_sync = true;
        }
    } else {
        g_active_tx_power_dbm = clamped;
        g_pending_tx_power_sync = false;
    }
    CORE_EXIT_ATOMIC();
#else
    int8_t req = rail_hal_clamp_requested_tx_power_dbm(dbm);
    g_requested_tx_power_dbm = req;
    g_has_requested_tx_power = true;
    g_active_tx_power_dbm = rail_hal_clamp_tx_power_dbm(g_active_channel, req);
#endif
}

void rail_hal_set_cca_threshold(int8_t dbm)
{
    if (g_cca_threshold_dbm == dbm) {
        return;
    }
    g_cca_threshold_dbm = dbm;
}

void rail_hal_refresh_ambient_rssi(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    if (g_rail_handle == NULL
        || g_rx_in_progress
        || g_ack_tx_in_flight
        || g_host_tx_in_flight) {
        return;
    }
    int16_t rssi_qdbm = RAIL_GetRssi(g_rail_handle, false);
    if (rssi_qdbm == RAIL_RSSI_INVALID) {
        return;
    }
    int16_t dbm = rssi_qdbm / 4;
    if (dbm < -128) {
        dbm = -128;
    } else if (dbm > 127) {
        dbm = 127;
    }
    g_last_valid_rssi_dbm = (int8_t)dbm;
#endif
}

RAIL_HAL_RAMFUNC int8_t rail_hal_get_rssi_dbm(void)
{
    return g_last_valid_rssi_dbm;
}

int8_t rail_hal_sample_energy_dbm(uint8_t channel, uint32_t duration_us)
{
    if (!g_initialized || channel < 11u || channel > 26u) {
        return g_last_valid_rssi_dbm;
    }
    /* Hard upper bound (8 ms < MICRO_HOP_LISTEN_US = 12 ms) so an ED sample can
     * never stall the radio or exceed the MultiPAN micro-hop safety envelope. */
    uint32_t clamped_us = (duration_us > 8000u) ? 8000u : duration_us;
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    if (g_rail_handle == NULL
        || g_ack_tx_in_flight
        || g_host_tx_in_flight
        || (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) != 0u) {
        int8_t fallback = g_last_valid_rssi_dbm;
        CORE_EXIT_ATOMIC();
        return fallback;
    }
    if (g_active_channel != channel || g_pending_rx_channel_sync) {
        g_active_channel = channel;
        g_rx_in_progress = false;
        g_bcmatch_fired = false;
        g_bcmatch_stage = 0u;
        g_rx_frame_epoch++;
        g_rx_watchdog_abort_pending = false;
        if (RAIL_StartRx(g_rail_handle, channel, NULL) != RAIL_STATUS_NO_ERROR) {
            g_pending_rx_channel_sync = true;
            int8_t fallback = g_last_valid_rssi_dbm;
            CORE_EXIT_ATOMIC();
            return fallback;
        }
        (void)RAIL_SetRxFifoThreshold(
            g_rail_handle, RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u);
        g_pending_rx_channel_sync = false;
    }
    uint32_t start_32 = RAIL_GetTime();
    CORE_EXIT_ATOMIC();

    int16_t max_qdbm = RAIL_RSSI_INVALID;
    /* Bounded IEEE 802.15.4 8-symbol (128 us) peak-hold RSSI sampling loop.
     * Runs with IRQs UNMASKED and uses lock-free wrap-safe 32-bit RAIL_GetTime()
     * deltas so EUSART RX, RAIL SYNC1/BCMATCH/EOF, and 192 us Enh-Ack ISRs run
     * with zero BASEPRI churn; bails out immediately if preempted.
     * Both time-bounded (<= 8 ms) and iteration-bounded (<= 64 samples) so host
     * mock tests with a static RAIL_GetTime() always terminate cleanly. */
    uint32_t max_samples = (clamped_us / 128u) + 1u;
    if (max_samples > 64u) {
        max_samples = 64u;
    }
    for (uint32_t i = 0u; i < max_samples; i++) {
        if (g_ack_tx_in_flight
            || g_host_tx_in_flight
            || g_active_channel != channel) {
            break;
        }
        int16_t rssi_qdbm = RAIL_GetRssi(g_rail_handle, false);
        if (rssi_qdbm != RAIL_RSSI_INVALID
            && (max_qdbm == RAIL_RSSI_INVALID || rssi_qdbm > max_qdbm)) {
            max_qdbm = rssi_qdbm;
        }
        if (clamped_us == 0u
            || g_ack_tx_in_flight
            || g_host_tx_in_flight
            || g_active_channel != channel) {
            break;
        }
        uint32_t sample_start_32 = RAIL_GetTime();
        if ((uint32_t)(sample_start_32 - start_32) >= clamped_us) {
            break;
        }
        for (uint32_t spin = 0u; spin < 4096u; spin++) {
            if (g_ack_tx_in_flight
                || g_host_tx_in_flight
                || g_active_channel != channel) {
                break;
            }
            uint32_t now_32 = RAIL_GetTime();
            if ((uint32_t)(now_32 - sample_start_32) >= 128u
                || (uint32_t)(now_32 - start_32) >= clamped_us) {
                break;
            }
        }
    }
    if (max_qdbm == RAIL_RSSI_INVALID) {
        return g_last_valid_rssi_dbm;
    }
    int16_t dbm = max_qdbm / 4;
    if (dbm < -128) {
        dbm = -128;
    } else if (dbm > 127) {
        dbm = 127;
    }
    return (int8_t)dbm;
#else
    (void)clamped_us;
    return g_last_valid_rssi_dbm;
#endif
}

void rail_hal_abort_tx(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    if (g_rail_handle == NULL) {
        return;
    }
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    if (g_host_tx_in_flight && !g_ack_tx_in_flight) {
        if (rail_hal_stop_tx_split_locked()) {
            rail_hal_note_stopped_active_tx_locked();
        }
    }
    g_host_tx_in_flight = false;
    g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    CORE_EXIT_ATOMIC();
#else
    g_host_tx_in_flight = false;
    g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
#endif
}

bool rail_hal_is_host_tx_in_flight(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    bool in_flight = g_host_tx_in_flight;
    CORE_EXIT_ATOMIC();
    return in_flight;
#else
    return g_host_tx_in_flight;
#endif
}

bool rail_hal_is_radio_tx_busy(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    bool busy = g_host_tx_in_flight
        || g_ack_tx_in_flight
        || (g_rail_handle != NULL
            && (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) != 0u);
    CORE_EXIT_ATOMIC();
    return busy;
#else
    return g_host_tx_in_flight || g_ack_tx_in_flight;
#endif
}

bool rail_hal_has_unconsumed_tx_error(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    rail_hal_tx_poll_t st = g_tx_poll_state;
    CORE_EXIT_ATOMIC();
    return st != RAIL_HAL_TX_IN_FLIGHT && st != RAIL_HAL_TX_COMPLETE_OK;
#else
    rail_hal_tx_poll_t st = g_tx_poll_state;
    return st != RAIL_HAL_TX_IN_FLIGHT && st != RAIL_HAL_TX_COMPLETE_OK;
#endif
}

bool rail_hal_cca_clear(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    if (g_rail_handle == NULL) {
        return false;
    }
    /* RAIL_GetRssi returns quarter-dBm; wait=true samples the active RX channel. */
    int16_t rssi_qdbm = RAIL_GetRssi(g_rail_handle, true);
    if (rssi_qdbm == RAIL_RSSI_INVALID) {
        return false;
    }
    return rssi_qdbm < ((int16_t)g_cca_threshold_dbm * 4);
#else
    return g_initialized;
#endif
}

rail_hal_status_t rail_hal_transmit_immediate(const uint8_t *frame, size_t len)
{
    if (!g_initialized) {
        return RAIL_HAL_ERR_RADIO_DISABLED;
    }
    if (frame == NULL || len < 3u) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    if (len > RAIL_HAL_MAX_PSDU_LEN) {
        return RAIL_HAL_ERR_FRAME_TOO_LONG;
    }

#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    uint64_t now = rail_hal_now_us_locked();
    rail_hal_check_rx_watchdog_locked(now);
    RAIL_RadioState_t rstate = RAIL_GetRadioState(g_rail_handle);
    /* Found on real ZBT-2 hardware (2026-12-05): Defer unscheduled host TX
     * while an incoming packet is actively on air (SYNC1..EOF) so we never
     * collide with RX or block the incoming frame's 192 us Enh-Ack.
     * (Note: RAIL_RF_STATE_RX_ACTIVE means radio is in RX listening mode, NOT
     * mid-packet; g_rx_in_progress tracks actual on-air SYNC1..EOF.) */
    if (g_ack_tx_in_flight
        || g_host_tx_in_flight
        || g_rx_in_progress
        || (rstate & RAIL_RF_STATE_TX) != 0u) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_RADIO_BUSY;
    }
    if (!rail_hal_ensure_tx_power_clamped_locked()) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    rail_hal_status_t st = load_tx_fifo(frame, len);
    if (st != RAIL_HAL_OK) {
        CORE_EXIT_ATOMIC();
        return st;
    }
    RAIL_Status_t rst = RAIL_StartTx(
        g_rail_handle, g_active_channel, RAIL_TX_OPTIONS_DEFAULT, NULL);
    if (rst == RAIL_STATUS_NO_ERROR) {
        g_ack_tx_in_flight = false;
        g_host_tx_in_flight = true;
        g_host_tx_deadline_us = rail_hal_now_us_locked() + RAIL_HAL_HOST_TX_WATCHDOG_US;
        g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    }
    CORE_EXIT_ATOMIC();
    return map_rail_status(rst);
#else
    (void)frame;
    g_ack_tx_in_flight = false;
    g_host_tx_in_flight = false;
    g_rx_watchdog_abort_pending = false;
    g_tx_poll_state = RAIL_HAL_TX_COMPLETE_OK;
    return RAIL_HAL_OK;
#endif
}

static RAIL_HAL_RAMFUNC rail_hal_status_t start_scheduled_tx(
    uint64_t tx_time_us,
    const uint8_t *frame,
    size_t len,
    bool is_ack_tx)
{
    if (!g_initialized) {
        return RAIL_HAL_ERR_RADIO_DISABLED;
    }
    if (frame == NULL || len < 3u) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    if (len > RAIL_HAL_MAX_PSDU_LEN) {
        return RAIL_HAL_ERR_FRAME_TOO_LONG;
    }

#ifdef EFR32MG24_GSDK_PRESENT
    /* Found on real ZBT-2 hardware (2026-12-05):
     * 1. Keep RF synth locked in RX with RAIL_SCHEDULED_TX_DURING_RX_POSTPONE_TX
     *    (NEVER ABORT_TX, NEVER RAIL_Idle(FORCE_SHUTDOWN_CLEAR_FLAGS)).
     * 2. When a 192 us Imm-Ack / Enh-Ack fires at RX EOF while a host CSMA TX
     *    is paused in backoff (radio was just receiving, so TX_ACTIVE is false),
     *    stop the paused CSMA TX with RAIL_STOP_MODE_ACTIVE | RAIL_STOP_MODE_PENDING
     *    (NOT PENDING alone, which left unscheduled CSMA running and corrupted
     *    the TX FIFO), verify (RAIL_GetRadioState & TX) == 0 before load_tx_fifo,
     *    and mark RAIL_HAL_TX_COMPLETE_PREEMPTED so MultipanRcp cleanly requeues
     *    the host TX without emitting ChannelAccessFailure or starving peer ACKs. */
    RAIL_ScheduleTxConfig_t sched = {
        .when = (RAIL_Time_t)(tx_time_us & 0xFFFFFFFFULL),
        .mode = RAIL_TIME_ABSOLUTE,
        .txDuringRx = RAIL_SCHEDULED_TX_DURING_RX_POSTPONE_TX,
    };
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    uint64_t now = rail_hal_now_us_locked();
    if (g_ack_tx_in_flight && (now - g_ack_tx_started_us) > RAIL_HAL_ACK_TX_WATCHDOG_US) {
        g_pending_tx_aborts_to_ignore = 0u;
        if (rail_hal_stop_tx_split_locked()) {
            rail_hal_note_stopped_active_tx_locked();
        }
        g_ack_tx_in_flight = false;
    }
    bool ack_immediate_fallback = false;
    if (tx_time_us > now && (tx_time_us - now) >= 0x80000000ULL) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_TX_DEADLINE_MISSED;
    }
    if (tx_time_us <= now || (tx_time_us - now) < RAIL_HAL_MIN_SCHEDULE_LEAD_US) {
        if (is_ack_tx
            && (tx_time_us >= now
                || (now - tx_time_us) < RAIL_HAL_ACK_LATE_FALLBACK_WINDOW_US)) {
            ack_immediate_fallback = true;
        } else {
            CORE_EXIT_ATOMIC();
            return RAIL_HAL_ERR_TX_DEADLINE_MISSED;
        }
    }
    RAIL_RadioState_t rstate = RAIL_GetRadioState(g_rail_handle);
    if (is_ack_tx && g_host_tx_in_flight && !g_ack_tx_in_flight) {
        bool tx_active = (rstate & RAIL_RF_STATE_TX_ACTIVE) == RAIL_RF_STATE_TX_ACTIVE;
        if (!tx_active) {
            if (rail_hal_stop_tx_split_locked()) {
                rail_hal_note_stopped_active_tx_locked();
            }
            g_host_tx_in_flight = false;
            g_tx_poll_state = RAIL_HAL_TX_COMPLETE_PREEMPTED;
            g_diag_enh_ack_preempt_count++;
            rstate = RAIL_GetRadioState(g_rail_handle);
            if ((rstate & RAIL_RF_STATE_TX) != 0u) {
                CORE_EXIT_ATOMIC();
                return RAIL_HAL_ERR_RADIO_BUSY;
            }
        }
    }
    if (g_ack_tx_in_flight
        || g_host_tx_in_flight
        || (rstate & RAIL_RF_STATE_TX) != 0u) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_RADIO_BUSY;
    }
    if (!rail_hal_ensure_tx_power_clamped_locked()) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    rail_hal_status_t st = load_tx_fifo(frame, len);
    if (st != RAIL_HAL_OK) {
        CORE_EXIT_ATOMIC();
        return st;
    }
    RAIL_Status_t rst;
    if (ack_immediate_fallback) {
        g_diag_enh_ack_late_fallback_count++;
        rst = RAIL_StartTx(
            g_rail_handle,
            g_active_channel,
            RAIL_TX_OPTIONS_DEFAULT,
            NULL);
    } else {
        rst = RAIL_StartScheduledTx(
            g_rail_handle,
            g_active_channel,
            RAIL_TX_OPTIONS_DEFAULT,
            &sched,
            NULL);
        if (rst == RAIL_STATUS_SCHED_ERROR && is_ack_tx) {
            /* MP-13: Re-sample hardware clock before late-ACK fallback so elapsed
             * FIFO/sched latency cannot transmit an ACK past the fallback window. */
            now = rail_hal_now_us_locked();
            if (tx_time_us >= now
                || (now - tx_time_us) < RAIL_HAL_ACK_LATE_FALLBACK_WINDOW_US) {
                g_diag_enh_ack_late_fallback_count++;
                rst = RAIL_StartTx(
                    g_rail_handle,
                    g_active_channel,
                    RAIL_TX_OPTIONS_DEFAULT,
                    NULL);
            }
        }
    }
    if (rst == RAIL_STATUS_NO_ERROR) {
        if (is_ack_tx) {
            g_ack_tx_in_flight = true;
            g_ack_tx_started_us = now;
        } else {
            g_ack_tx_in_flight = false;
            g_host_tx_in_flight = true;
            g_host_tx_deadline_us = tx_time_us + RAIL_HAL_HOST_TX_WATCHDOG_US;
            g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
        }
    }
    CORE_EXIT_ATOMIC();
    if (rst == RAIL_STATUS_SCHED_ERROR) {
        return RAIL_HAL_ERR_TX_DEADLINE_MISSED;
    }
    return map_rail_status(rst);
#else
    uint64_t now = rail_hal_now_us();
    if (tx_time_us <= now
        || (tx_time_us - now) < RAIL_HAL_MIN_SCHEDULE_LEAD_US
        || (tx_time_us - now) >= 0x80000000ULL) {
        return RAIL_HAL_ERR_TX_DEADLINE_MISSED;
    }
    (void)frame;
    if (is_ack_tx) {
        g_ack_tx_in_flight = false;
    } else {
        g_ack_tx_in_flight = false;
        g_host_tx_in_flight = false;
        g_tx_poll_state = RAIL_HAL_TX_COMPLETE_OK;
    }
    return RAIL_HAL_OK;
#endif
}

RAIL_HAL_RAMFUNC rail_hal_status_t rail_hal_transmit_at(uint64_t tx_time_us, const uint8_t *frame, size_t len)
{
    return start_scheduled_tx(tx_time_us, frame, len, true);
}

rail_hal_status_t rail_hal_transmit_with_cca(
    bool has_tx_time,
    uint64_t tx_time_us,
    const uint8_t *frame,
    size_t len,
    const rail_hal_csma_t *csma)
{
    if (!g_initialized) {
        return RAIL_HAL_ERR_RADIO_DISABLED;
    }
    if (frame == NULL || len < 3u) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    if (len > RAIL_HAL_MAX_PSDU_LEN) {
        return RAIL_HAL_ERR_FRAME_TOO_LONG;
    }
    if (csma == NULL || !csma->cca_enabled) {
        return has_tx_time
            ? start_scheduled_tx(tx_time_us, frame, len, false)
            : rail_hal_transmit_immediate(frame, len);
    }

    if (has_tx_time) {
        uint64_t now = rail_hal_now_us();
        if (tx_time_us <= now
            || (tx_time_us - now) < (RAIL_HAL_MIN_SCHEDULE_LEAD_US + RAIL_HAL_CCA_DURATION_US)
            || (tx_time_us - now) >= 0x80000000ULL) {
            return RAIL_HAL_ERR_TX_DEADLINE_MISSED;
        }
    }

#ifdef EFR32MG24_GSDK_PRESENT
    RAIL_CsmaConfig_t rail_csma;
    if (has_tx_time) {
        /* Found on real ZBT-2 hardware (2026-12-05): Use SINGLE_CCA for scheduled TX
         * so CSL transmissions hit the air at exact tx_time_us instead of random
         * 0..2240 us CSMA-CA backoff. */
        RAIL_CsmaConfig_t single = RAIL_CSMA_CONFIG_SINGLE_CCA;
        rail_csma = single;
        rail_csma.ccaThreshold = g_cca_threshold_dbm;
        rail_csma.ccaDuration = RAIL_HAL_CCA_DURATION_US;
    } else {
        RAIL_CsmaConfig_t standard = RAIL_CSMA_CONFIG_802_15_4_2003_2p4_GHz_OQPSK_CSMA;
        rail_csma = standard;
        uint16_t requested_tries = (uint16_t)csma->max_backoffs + 1u;
        if (requested_tries > RAIL_MAX_LBT_TRIES) {
            requested_tries = RAIL_MAX_LBT_TRIES;
        }
        uint8_t max_be = csma->max_be;
        if (max_be > RAIL_MAX_CSMA_EXPONENT) {
            max_be = RAIL_MAX_CSMA_EXPONENT;
        }
        if (requested_tries > 1u && max_be > 6u) {
            /* Keep single-backoff upper bound <= 63*320 us = 20.16 ms on multi-try
             * CSMA so a 255*320 us (81.6 ms) backoff cannot overflow the 95 ms watchdog. */
            max_be = 6u;
        }
        uint8_t min_be = csma->min_be;
        if (min_be > max_be) {
            min_be = max_be;
        }
        if (min_be == 0u && max_be > 0u) {
            min_be = 1u;
        }
        /* Exact worst-case CSMA backoff + CCA sum clamp: keep total backoff/CCA
         * duration plus 5 ms max-length frame margin strictly within
         * RAIL_HAL_HOST_TX_WATCHDOG_US (95 ms). */
        uint64_t worst_case_us = 0ULL;
        uint16_t tries = 0u;
        for (uint16_t k = 0u; k < requested_tries; k++) {
            uint8_t be = (uint8_t)((min_be + k <= max_be) ? (min_be + k) : max_be);
            uint64_t try_us =
                ((uint64_t)((1u << be) - 1u) * 320ULL) + (uint64_t)RAIL_HAL_CCA_DURATION_US;
            if (tries > 0u && (worst_case_us + try_us + 5000ULL) > RAIL_HAL_HOST_TX_WATCHDOG_US) {
                break;
            }
            worst_case_us += try_us;
            tries++;
        }
        if (tries < 1u) {
            tries = 1u;
        }
        rail_csma.csmaMinBoExp = min_be;
        rail_csma.csmaMaxBoExp = max_be;
        rail_csma.csmaTries = (uint8_t)tries;
        rail_csma.ccaThreshold = g_cca_threshold_dbm;
    }

    RAIL_Status_t rst;
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    uint64_t now = rail_hal_now_us_locked();
    rail_hal_check_rx_watchdog_locked(now);
    RAIL_RadioState_t rstate = RAIL_GetRadioState(g_rail_handle);
    /* Found on real ZBT-2 hardware (2026-12-05): Defer unscheduled CSMA host TX
     * while an incoming packet is actively on air (SYNC1..EOF) so we never fail
     * CCA against an incoming frame or block its 192 us Enh-Ack. */
    if (g_ack_tx_in_flight
        || g_host_tx_in_flight
        || (!has_tx_time && g_rx_in_progress)
        || (rstate & RAIL_RF_STATE_TX) != 0u) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_RADIO_BUSY;
    }
    if (!rail_hal_ensure_tx_power_clamped_locked()) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    rail_hal_status_t st = load_tx_fifo(frame, len);
    if (st != RAIL_HAL_OK) {
        CORE_EXIT_ATOMIC();
        return st;
    }
    if (has_tx_time) {
        RAIL_ScheduleTxConfig_t sched = {
            .when = (RAIL_Time_t)((tx_time_us - RAIL_HAL_CCA_DURATION_US) & 0xFFFFFFFFULL),
            .mode = RAIL_TIME_ABSOLUTE,
            .txDuringRx = RAIL_SCHEDULED_TX_DURING_RX_POSTPONE_TX,
        };
        rst = RAIL_StartScheduledCcaCsmaTx(
            g_rail_handle,
            g_active_channel,
            RAIL_TX_OPTIONS_DEFAULT,
            &sched,
            &rail_csma,
            NULL);
    } else {
        rst = RAIL_StartCcaCsmaTx(
            g_rail_handle,
            g_active_channel,
            RAIL_TX_OPTIONS_DEFAULT,
            &rail_csma,
            NULL);
    }
    if (rst == RAIL_STATUS_NO_ERROR) {
        uint64_t base_us = has_tx_time ? tx_time_us : rail_hal_now_us_locked();
        g_ack_tx_in_flight = false;
        g_host_tx_in_flight = true;
        g_host_tx_deadline_us = base_us + RAIL_HAL_HOST_TX_WATCHDOG_US;
        g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    }
    CORE_EXIT_ATOMIC();

    if (has_tx_time && rst == RAIL_STATUS_SCHED_ERROR) {
        return RAIL_HAL_ERR_TX_DEADLINE_MISSED;
    }
    return map_rail_status(rst);
#else
    (void)frame;
    g_ack_tx_in_flight = false;
    g_host_tx_in_flight = false;
    g_rx_watchdog_abort_pending = false;
    g_tx_poll_state = RAIL_HAL_TX_COMPLETE_OK;
    return RAIL_HAL_OK;
#endif
}

RAIL_HAL_RAMFUNC void rail_hal_on_rx_frame_start(void)
{
    /* Hook for PTA/coexistence RHO assertion or RX LED toggle if wired. */
}

RAIL_HAL_RAMFUNC void rail_hal_on_rx_frame_end(void)
{
    /* RAIL auto-transitions back to RX per `rxTransitions.success = RAIL_RF_STATE_RX`. */
}

bool rail_hal_needs_tx_poll(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    bool rx_watchdog_due = g_rx_in_progress
        && g_rail_handle != NULL
        && ((uint32_t)(RAIL_GetTime() - (uint32_t)g_rx_start_us)
            > (uint32_t)RAIL_HAL_RX_IN_PROGRESS_WATCHDOG_US);
    return g_tx_poll_state != RAIL_HAL_TX_IN_FLIGHT
        || g_ack_tx_in_flight
        || g_host_tx_in_flight
        || rx_watchdog_due
        || g_pending_rx_channel_sync
        || g_pending_tx_power_sync
        || g_pending_rx_fifo_reset;
#else
    return g_tx_poll_state != RAIL_HAL_TX_IN_FLIGHT;
#endif
}

rail_hal_tx_poll_t rail_hal_poll_tx_complete(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    /* Lock-free fast-path: skip BASEPRI critical section when completely idle
     * (or during normal <5 ms active RX when no TX/deferred-sync work is pending). */
    if (!rail_hal_needs_tx_poll()) {
        return RAIL_HAL_TX_IN_FLIGHT;
    }

    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    uint64_t now = rail_hal_now_us_locked();
    /* Anti-wedge watchdogs (Found on real ZBT-2 hardware 2026-12-05):
     * Never let a missed/swallowed RAIL TX event stall OTBR into a 2 s radio tx timeout. */
    rail_hal_check_rx_watchdog_locked(now);
    if (g_ack_tx_in_flight && (now - g_ack_tx_started_us) > RAIL_HAL_ACK_TX_WATCHDOG_US) {
        g_pending_tx_aborts_to_ignore = 0u;
        if (rail_hal_stop_tx_split_locked()) {
            rail_hal_note_stopped_active_tx_locked();
        }
        g_ack_tx_in_flight = false;
    }
    if (g_host_tx_in_flight
        && g_tx_poll_state == RAIL_HAL_TX_IN_FLIGHT
        && now > g_host_tx_deadline_us) {
        g_pending_tx_aborts_to_ignore = 0u;
        if (rail_hal_stop_tx_split_locked()) {
            rail_hal_note_stopped_active_tx_locked();
        }
        g_host_tx_in_flight = false;
        g_tx_poll_state = RAIL_HAL_TX_COMPLETE_FAULT;
    }
    rail_hal_tx_poll_t st = g_tx_poll_state;
    if (st != RAIL_HAL_TX_IN_FLIGHT) {
        g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    }
    RAIL_RadioState_t rstate = (g_rail_handle != NULL)
        ? RAIL_GetRadioState(g_rail_handle)
        : RAIL_RF_STATE_INACTIVE;
    if (g_rail_handle != NULL
        && g_pending_rx_fifo_reset
        && !g_ack_tx_in_flight
        && !g_host_tx_in_flight
        && (rstate & RAIL_RF_STATE_TX) == 0u) {
        RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
        RAIL_ResetFifo(g_rail_handle, false, true);
        g_pending_rx_fifo_reset = false;
        bool was_rx = g_rx_in_progress;
        g_rx_in_progress = false;
        g_bcmatch_fired = false;
        g_bcmatch_stage = 0u;
        g_rx_frame_epoch++;
        if (was_rx) {
            g_rx_watchdog_abort_pending = true;
        }
        if (RAIL_StartRx(g_rail_handle, g_active_channel, NULL)
            == RAIL_STATUS_NO_ERROR) {
            g_pending_rx_channel_sync = false;
        } else {
            g_pending_rx_channel_sync = true;
        }
        rstate = RAIL_GetRadioState(g_rail_handle);
    }
    if (g_rail_handle != NULL
        && !g_ack_tx_in_flight
        && !g_host_tx_in_flight
        && !g_rx_in_progress
        && (rstate & RAIL_RF_STATE_TX) == 0u) {
        if (g_pending_tx_power_sync) {
            if (!g_has_requested_tx_power) {
                g_pending_tx_power_sync = false;
            } else {
                int8_t clamped = rail_hal_clamp_tx_power_dbm(
                    g_active_channel, g_requested_tx_power_dbm);
                if (clamped == g_active_tx_power_dbm) {
                    g_pending_tx_power_sync = false;
                } else if (RAIL_SetTxPowerDbm(
                               g_rail_handle,
                               (RAIL_TxPower_t)((int16_t)clamped * 10))
                           == RAIL_STATUS_NO_ERROR) {
                    g_active_tx_power_dbm = clamped;
                    g_pending_tx_power_sync = false;
                }
            }
        }
        if (g_pending_rx_channel_sync) {
            if (RAIL_StartRx(g_rail_handle, g_active_channel, NULL)
                == RAIL_STATUS_NO_ERROR) {
                g_pending_rx_channel_sync = false;
            }
        }
    }
    CORE_EXIT_ATOMIC();
    return st;
#else
    rail_hal_tx_poll_t st = g_tx_poll_state;
    if (st != RAIL_HAL_TX_IN_FLIGHT) {
        g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    }
    return st;
#endif
}

void rail_hal_service_calibration(bool allow_cal)
{
#ifdef EFR32MG24_GSDK_PRESENT
    if (!allow_cal
        || !g_cal_needed
        || g_rail_handle == NULL
        || g_rx_in_progress
        || g_bcmatch_fired
        || g_ack_tx_in_flight
        || g_host_tx_in_flight
        || (g_cal_retry_backoff_active
            && (int32_t)(RAIL_GetTime() - g_cal_retry_after_32) < 0)) {
        return;
    }

    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    uint64_t now = rail_hal_now_us_locked();
    RAIL_RadioState_t rstate = (g_rail_handle != NULL)
        ? RAIL_GetRadioState(g_rail_handle)
        : RAIL_RF_STATE_INACTIVE;
    /* Found on real ZBT-2 hardware (2026-12-05): Never run RAIL_Calibrate mid-RX or
     * while awaiting an ACK (allow_cal == false), and explicitly idle the radio
     * before calibrating so RAIL_Calibrate succeeds cleanly. */
    if (g_cal_retry_backoff_active && now >= g_cal_retry_after_us) {
        g_cal_retry_backoff_active = false;
    }
    bool run_cal = (g_rail_handle != NULL)
        && allow_cal
        && g_cal_needed
        && (now >= g_cal_retry_after_us)
        && !g_bcmatch_fired
        && !g_rx_in_progress
        && !g_ack_tx_in_flight
        && !g_host_tx_in_flight
        && ((rstate & RAIL_RF_STATE_TX) == 0u);
    if (run_cal) {
        /* Initiate non-blocking RAIL_Idle inside the atomic section so no new
         * RX/ACK ISR can start between checking the flags and idling the radio. */
        RAIL_Idle(g_rail_handle, RAIL_IDLE, false);
    }
    CORE_EXIT_ATOMIC();

    if (run_cal) {
        uint32_t start_us = RAIL_GetTime();
        bool cal_preempted = g_rx_in_progress || g_ack_tx_in_flight || g_host_tx_in_flight;
        bool reached_idle = !cal_preempted
            && (RAIL_GetRadioState(g_rail_handle) == RAIL_RF_STATE_IDLE);
        while (!reached_idle
               && !cal_preempted
               && (uint32_t)(RAIL_GetTime() - start_us) < RAIL_HAL_CAL_IDLE_TIMEOUT_US) {
            if (g_rx_in_progress || g_ack_tx_in_flight || g_host_tx_in_flight) {
                cal_preempted = true;
                break;
            }
            reached_idle = (RAIL_GetRadioState(g_rail_handle) == RAIL_RF_STATE_IDLE);
        }
        if (cal_preempted) {
            CORE_ENTER_ATOMIC();
            uint64_t retry_us = rail_hal_now_us_locked() + RAIL_HAL_CAL_RETRY_BACKOFF_US;
            g_cal_retry_after_us = retry_us;
            g_cal_retry_after_32 = (uint32_t)retry_us;
            g_cal_retry_backoff_active = true;
            g_pending_rx_channel_sync = true;
            if (!g_rx_in_progress
                && !g_ack_tx_in_flight
                && !g_host_tx_in_flight
                && (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) == 0u) {
                if (RAIL_StartRx(g_rail_handle, g_active_channel, NULL) == RAIL_STATUS_NO_ERROR) {
                    g_pending_rx_channel_sync = false;
                }
            }
            CORE_EXIT_ATOMIC();
        } else if (reached_idle) {
            RAIL_Status_t cal_st = RAIL_Calibrate(g_rail_handle, NULL, RAIL_CAL_ALL_PENDING);
            CORE_ENTER_ATOMIC();
            if (cal_st == RAIL_STATUS_NO_ERROR) {
                g_cal_needed = false;
                g_cal_retry_after_us = 0ULL;
                g_cal_retry_after_32 = 0u;
                g_cal_retry_backoff_active = false;
            } else {
                uint64_t retry_us = rail_hal_now_us_locked() + RAIL_HAL_CAL_RETRY_BACKOFF_US;
                g_cal_retry_after_us = retry_us;
                g_cal_retry_after_32 = (uint32_t)retry_us;
                g_cal_retry_backoff_active = true;
            }
            if (!g_rx_in_progress && !g_ack_tx_in_flight && !g_host_tx_in_flight) {
                if (RAIL_StartRx(g_rail_handle, g_active_channel, NULL) != RAIL_STATUS_NO_ERROR) {
                    g_pending_rx_channel_sync = true;
                } else {
                    g_pending_rx_channel_sync = false;
                }
            } else {
                g_pending_rx_channel_sync = true;
            }
            CORE_EXIT_ATOMIC();
        } else {
            CORE_ENTER_ATOMIC();
            uint64_t retry_us = rail_hal_now_us_locked() + RAIL_HAL_CAL_RETRY_BACKOFF_US;
            g_cal_retry_after_us = retry_us;
            g_cal_retry_after_32 = (uint32_t)retry_us;
            g_cal_retry_backoff_active = true;
            if (!g_rx_in_progress && !g_ack_tx_in_flight && !g_host_tx_in_flight) {
                RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
                if (RAIL_StartRx(g_rail_handle, g_active_channel, NULL) != RAIL_STATUS_NO_ERROR) {
                    g_pending_rx_channel_sync = true;
                } else {
                    g_pending_rx_channel_sync = false;
                }
            } else {
                g_pending_rx_channel_sync = true;
            }
            CORE_EXIT_ATOMIC();
        }
    }
#else
    (void)allow_cal;
#endif
}

rail_hal_tx_poll_t rail_hal_poll_tx_complete_ex(bool allow_cal)
{
    rail_hal_tx_poll_t st = rail_hal_poll_tx_complete();
    rail_hal_service_calibration(allow_cal);
    return st;
}

void rail_hal_service_rx_watchdog(void)
{
    if (!g_rx_watchdog_abort_pending) {
        return;
    }
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    bool pending = g_rx_watchdog_abort_pending && !g_rx_in_progress;
    g_rx_watchdog_abort_pending = false;
    if (pending && g_callbacks.on_rx_abort != NULL) {
        g_callbacks.on_rx_abort(g_callbacks.ctx);
    }
    CORE_EXIT_ATOMIC();
#else
    bool pending = g_rx_watchdog_abort_pending;
    g_rx_watchdog_abort_pending = false;
    if (pending && g_callbacks.on_rx_abort != NULL) {
        g_callbacks.on_rx_abort(g_callbacks.ctx);
    }
#endif
}

void rail_hal_get_diag_counters(rail_hal_diag_counters_t *out)
{
    if (out == NULL) {
        return;
    }
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    out->enh_ack_preempt_count = g_diag_enh_ack_preempt_count;
    out->enh_ack_late_fallback_count = g_diag_enh_ack_late_fallback_count;
    out->rx_watchdog_reset_count = g_diag_rx_watchdog_reset_count;
    out->rx_fifo_overflow_count = g_diag_rx_fifo_overflow_count;
    CORE_EXIT_ATOMIC();
#else
    out->enh_ack_preempt_count = g_diag_enh_ack_preempt_count;
    out->enh_ack_late_fallback_count = g_diag_enh_ack_late_fallback_count;
    out->rx_watchdog_reset_count = g_diag_rx_watchdog_reset_count;
    out->rx_fifo_overflow_count = g_diag_rx_fifo_overflow_count;
#endif
}

rail_hal_status_t efr32_cryptoacc_aes128_ecb_encrypt_blocks(
    const uint8_t key[16],
    uint8_t *blocks,
    size_t num_blocks)
{
    if (key == NULL || blocks == NULL || num_blocks == 0u) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }

#ifdef EFR32MG24_GSDK_PRESENT
    for (size_t i = 0u; i < num_blocks; i++) {
        uint8_t *blk = &blocks[i * 16u];
        sl_status_t st = sli_aes_crypt_ecb_radio(true, key, 128u, blk, blk);
        if (st != SL_STATUS_OK) {
            return RAIL_HAL_ERR_HARDWARE_FAULT;
        }
    }
    return RAIL_HAL_OK;
#else
    (void)key;
    (void)blocks;
    (void)num_blocks;
    return RAIL_HAL_ERR_RADIO_DISABLED;
#endif
}

RAIL_HAL_RAMFUNC int32_t efr32_radioaes_ccm_star_encrypt(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    uint32_t aad_len,
    uint8_t *payload,
    uint32_t payload_len,
    uint8_t *mic_out,
    uint8_t mic_len)
{
#if defined(EFR32MG24_GSDK_PRESENT) && !defined(RAIL_HAL_HOST_TEST)
    if (key == NULL || nonce == NULL || mic_len == 0u || mic_out == NULL) {
        return -1;
    }
    if (aad_len > 0u && aad == NULL) {
        return -1;
    }
    if (payload_len > 0u && payload == NULL) {
        return -1;
    }
    /* Found on real ZBT-2 hardware (2026-12-05): Single-shot hardware DMA RADIOAES
     * CCM* via sli_ccm_zigbee replaces per-block ECB calls inside the 152 us Enh-Ack budget. */
    sl_status_t st = sli_ccm_zigbee(
        true,
        payload,
        payload,
        (size_t)payload_len,
        key,
        nonce,
        aad,
        (size_t)aad_len,
        mic_out,
        (size_t)mic_len);
    return (st == SL_STATUS_OK) ? 0 : -1;
#else
    (void)key;
    (void)nonce;
    (void)aad;
    (void)aad_len;
    (void)payload;
    (void)payload_len;
    (void)mic_out;
    (void)mic_len;
    return -1;
#endif
}
