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

static rail_hal_rx_callbacks_t g_callbacks;
static uint8_t g_active_channel = 15u;
static int8_t g_active_tx_power_dbm = 0;
static volatile rail_hal_tx_poll_t g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
static volatile bool g_ack_tx_in_flight = false;
static volatile bool g_host_tx_in_flight = false;
static volatile bool g_initialized = false;

/* 32-bit RAIL_GetTime() -> 64-bit monotonic microsecond extension state. */
static uint32_t g_last_rail_time_32 = 0u;
static uint64_t g_time_high_32 = 0u;

#ifdef EFR32MG24_GSDK_PRESENT

static RAIL_Handle_t g_rail_handle = NULL;
static uint8_t g_tx_fifo[RAIL_HAL_TX_FIFO_BYTES] __attribute__((aligned(4)));
static uint8_t g_rx_scratch[RAIL_HAL_MAX_PSDU_LEN + 1u] __attribute__((aligned(4)));
static volatile bool g_bcmatch_fired = false;
static volatile uint64_t g_rx_start_us = 0u;
static volatile bool g_cal_needed = false;

/**
 * Extend a historical 32-bit RAIL hardware timestamp (e.g. RX packet-end time)
 * into 64-bit monotonic microseconds relative to the current `rail_hal_now_us()`
 * without mutating the monotonic wraparound state.
 */
static uint64_t extend_historical_rail_time_us(uint32_t hw_ts32)
{
    uint64_t now64 = rail_hal_now_us();
    int32_t delta = (int32_t)(hw_ts32 - (uint32_t)now64);
    return (uint64_t)((int64_t)now64 + (int64_t)delta);
}

static rail_hal_status_t map_rail_status(RAIL_Status_t st)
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
 * Write IEEE 802.15.4 PHR + PSDU into RAIL's TX FIFO.
 *
 * `RadioHal` frames include the trailing 2-byte IEEE 802.15.4 FCS-16.
 * RAIL appends hardware CRC-16-CCITT when `RAIL_TX_OPTION_NONE` is used, so we
 * strip the software FCS (writing `len - 2` payload bytes with PHR = `len`).
 * If your RAIL PHY config disables hardware CRC (`RAIL_TX_OPTION_REMOVE_CRC`),
 * write all `len` bytes verbatim instead.
 */
static rail_hal_status_t load_tx_fifo(const uint8_t *frame, size_t len)
{
    if (frame == NULL || len < 3u) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    if (len > RAIL_HAL_MAX_PSDU_LEN) {
        return RAIL_HAL_ERR_FRAME_TOO_LONG;
    }

    uint8_t phr = (uint8_t)len; /* IEEE 802.15.4 PHR = PSDU length incl. 2B FCS */
    size_t body_len = len - 2u; /* Hardware appends matching IEEE 802.15.4 FCS */

    if (RAIL_WriteTxFifo(g_rail_handle, &phr, 1u, true) != 1u) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    if (RAIL_WriteTxFifo(g_rail_handle, frame, (uint16_t)body_len, false) != body_len) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    return RAIL_HAL_OK;
}

/**
 * Primary RAIL radio interrupt callback (runs at high NVIC priority).
 */
static void rail_event_handler(RAIL_Handle_t handle, RAIL_Events_t events)
{
    /* 1. Asynchronous DMA TX completion events (handled BEFORE RX callbacks so
     *    a completed host TX is latched before an RX ISR can schedule an ACK TX,
     *    and ISR-scheduled ACK TX completions clear `g_ack_tx_in_flight` without
     *    clobbering host `g_tx_poll_state`). */
    if ((events & RAIL_EVENT_TX_PACKET_SENT) != 0u) {
        if (g_ack_tx_in_flight) {
            g_ack_tx_in_flight = false;
        } else if (g_host_tx_in_flight) {
            g_host_tx_in_flight = false;
            g_tx_poll_state = RAIL_HAL_TX_COMPLETE_OK;
        }
    } else if ((events & RAIL_EVENT_TX_CHANNEL_BUSY) != 0u) {
        if (g_ack_tx_in_flight) {
            g_ack_tx_in_flight = false;
        } else if (g_host_tx_in_flight) {
            g_host_tx_in_flight = false;
            g_tx_poll_state = RAIL_HAL_TX_COMPLETE_CHANNEL_BUSY;
        }
    } else if ((events & (RAIL_EVENT_TX_ABORTED
                          | RAIL_EVENT_TX_BLOCKED
                          | RAIL_EVENT_TX_UNDERFLOW
                          | RAIL_EVENT_TX_SCHEDULED_TX_MISSED)) != 0u) {
        if (g_ack_tx_in_flight) {
            g_ack_tx_in_flight = false;
        } else if (g_host_tx_in_flight) {
            g_host_tx_in_flight = false;
            g_tx_poll_state = RAIL_HAL_TX_COMPLETE_FAULT;
        }
    }

    /* 2. Frame start (SFD/PHR detected): latch preamble-aligned rx_start_us
     *    (SFD detection is 160 us = 10 symbols after preamble start) and arm BCMATCH. */
    if ((events & RAIL_EVENT_RX_SYNC1_DETECT) != 0u) {
        uint64_t now = rail_hal_now_us();
        g_rx_start_us = (now >= 160ULL) ? (now - 160ULL) : 0ULL;
        g_bcmatch_fired = false;
        (void)RAIL_SetRxFifoThreshold(handle, RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u);
        if (g_callbacks.on_rx_frame_start != NULL) {
            g_callbacks.on_rx_frame_start(g_callbacks.ctx);
        }
    }

    /* 3. BCMATCH pre-EOF trigger: disarm level-triggered threshold immediately
     *    to prevent ISR storm, then peek PHR + MHR prefix while payload is on air. */
    if ((events & RAIL_EVENT_RX_FIFO_ALMOST_FULL) != 0u) {
        (void)RAIL_SetRxFifoThreshold(handle, RAIL_FIFO_THRESHOLD_DISABLED);
        if (!g_bcmatch_fired) {
            g_bcmatch_fired = true;
            uint16_t avail = RAIL_GetRxFifoBytesAvailable(handle);
            if (avail >= 4u) {
                uint16_t peek_len = avail > (RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u)
                    ? (RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u)
                    : avail;
                uint16_t got = RAIL_PeekRxPacket(
                    handle,
                    RAIL_RX_PACKET_HANDLE_NEWEST,
                    g_rx_scratch,
                    peek_len,
                    0u);
                if (got >= 4u && g_callbacks.on_header_prefix != NULL) {
                    uint8_t phr_psdu_len = g_rx_scratch[0] & 0x7Fu;
                    g_callbacks.on_header_prefix(
                        g_callbacks.ctx,
                        &g_rx_scratch[1],
                        (size_t)(got - 1u),
                        g_rx_start_us,
                        phr_psdu_len);
                }
            }
        }
    }

    /* 4. Complete packet received (EOF): synchronously process the newest
     *    completed RX packet and let RAIL auto-release on ISR return. */
    if ((events & RAIL_EVENT_RX_PACKET_RECEIVED) != 0u) {
        RAIL_RxPacketInfo_t pkt_info;
        RAIL_RxPacketHandle_t pkt_handle = RAIL_GetRxPacketInfo(
            handle,
            RAIL_RX_PACKET_HANDLE_NEWEST,
            &pkt_info);

        if (pkt_handle != RAIL_RX_PACKET_HANDLE_INVALID
            && pkt_info.packetStatus == RAIL_RX_PACKET_READY_SUCCESS) {
            RAIL_RxPacketDetails_t details = {
                .timeReceived = {
                    .timePosition = RAIL_PACKET_TIME_AT_PACKET_END,
                    .totalPacketBytes = pkt_info.packetBytes,
                },
            };
            RAIL_Status_t det_st = RAIL_GetRxPacketDetailsAlt(handle, pkt_handle, &details);
            if (det_st == RAIL_STATUS_NO_ERROR) {
                details.timeReceived.totalPacketBytes = pkt_info.packetBytes;
                det_st = RAIL_GetRxTimeFrameEndAlt(handle, &details);
            }
            uint64_t rx_end_us = (det_st == RAIL_STATUS_NO_ERROR)
                ? extend_historical_rail_time_us(details.timeReceived.packetTime)
                : rail_hal_now_us();

            /* Extract PHR + PSDU (packetBytes includes 1-byte PHR).
             * Use zero-copy fast path when the packet is contiguous in RX FIFO. */
            uint16_t total = pkt_info.packetBytes;
            if (total >= 2u && total <= (RAIL_HAL_MAX_PSDU_LEN + 1u)) {
                const uint8_t *psdu_ptr;
                if (pkt_info.firstPortionBytes == total && pkt_info.firstPortionData != NULL) {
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
        g_bcmatch_fired = false;
    }

    /* 5. RX abort / frame error / FIFO overflow: cancel any pending BCMATCH ACK plan. */
    if ((events & (RAIL_EVENT_RX_PACKET_ABORTED
                   | RAIL_EVENT_RX_FRAME_ERROR
                   | RAIL_EVENT_RX_FIFO_OVERFLOW)) != 0u) {
        g_bcmatch_fired = false;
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
    g_active_tx_power_dbm = initial_tx_power_dbm;
    g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    g_ack_tx_in_flight = false;
    g_host_tx_in_flight = false;
    g_last_rail_time_32 = 0u;
    g_time_high_32 = 0u;

#ifdef EFR32MG24_GSDK_PRESENT
    g_cal_needed = false;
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

    if (RAIL_SetTxPowerDbm(g_rail_handle, (RAIL_TxPower_t)((int16_t)g_active_tx_power_dbm * 10))
        != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
    if (RAIL_StartRx(g_rail_handle, g_active_channel, NULL) != RAIL_STATUS_NO_ERROR) {
        return RAIL_HAL_ERR_HARDWARE_FAULT;
    }
#endif

    g_initialized = true;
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

uint64_t rail_hal_now_us(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    if (g_rail_handle == NULL) {
        return 0u;
    }
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    uint32_t now32 = RAIL_GetTime();
    if (now32 < g_last_rail_time_32) {
        g_time_high_32 += (1ULL << 32);
    }
    g_last_rail_time_32 = now32;
    uint64_t full = g_time_high_32 | (uint64_t)now32;
    CORE_EXIT_ATOMIC();
    return full;
#else
    return g_time_high_32;
#endif
}

void rail_hal_set_channel(uint8_t channel)
{
    if (channel < 11u || channel > 26u) {
        return;
    }
    g_active_channel = channel;
#ifdef EFR32MG24_GSDK_PRESENT
    if (g_rail_handle != NULL) {
        (void)RAIL_StartRx(g_rail_handle, g_active_channel, NULL);
    }
#endif
}

void rail_hal_set_tx_power(int8_t dbm)
{
    g_active_tx_power_dbm = dbm;
#ifdef EFR32MG24_GSDK_PRESENT
    if (g_rail_handle != NULL) {
        /* RAIL uses deci-dBm (tenths of a dBm). */
        (void)RAIL_SetTxPowerDbm(g_rail_handle, (RAIL_TxPower_t)((int16_t)dbm * 10));
    }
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
    return (rssi_qdbm / 4) < RAIL_HAL_CCA_THRESHOLD_DBM;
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
    if (g_ack_tx_in_flight
        || g_host_tx_in_flight
        || (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) != 0u) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_RADIO_BUSY;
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
        g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    }
    CORE_EXIT_ATOMIC();
    return map_rail_status(rst);
#else
    (void)frame;
    g_ack_tx_in_flight = false;
    g_host_tx_in_flight = false;
    g_tx_poll_state = RAIL_HAL_TX_COMPLETE_OK;
    return RAIL_HAL_OK;
#endif
}

static rail_hal_status_t start_scheduled_tx(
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

    uint64_t now = rail_hal_now_us();
    if (tx_time_us <= now
        || (tx_time_us - now) < RAIL_HAL_MIN_SCHEDULE_LEAD_US
        || (tx_time_us - now) >= 0x80000000ULL) {
        return RAIL_HAL_ERR_TX_DEADLINE_MISSED;
    }

#ifdef EFR32MG24_GSDK_PRESENT
    RAIL_ScheduleTxConfig_t sched = {
        .when = (RAIL_Time_t)(tx_time_us & 0xFFFFFFFFULL),
        .mode = RAIL_TIME_ABSOLUTE,
        .txDuringRx = RAIL_SCHEDULED_TX_DURING_RX_POSTPONE_TX,
    };
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    if (g_ack_tx_in_flight
        || g_host_tx_in_flight
        || (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) != 0u) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_RADIO_BUSY;
    }
    rail_hal_status_t st = load_tx_fifo(frame, len);
    if (st != RAIL_HAL_OK) {
        CORE_EXIT_ATOMIC();
        return st;
    }
    RAIL_Status_t rst = RAIL_StartScheduledTx(
        g_rail_handle,
        g_active_channel,
        RAIL_TX_OPTIONS_DEFAULT,
        &sched,
        NULL);
    if (rst == RAIL_STATUS_NO_ERROR) {
        if (is_ack_tx) {
            g_ack_tx_in_flight = true;
        } else {
            g_ack_tx_in_flight = false;
            g_host_tx_in_flight = true;
            g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
        }
    }
    CORE_EXIT_ATOMIC();
    if (rst == RAIL_STATUS_SCHED_ERROR) {
        return RAIL_HAL_ERR_TX_DEADLINE_MISSED;
    }
    return map_rail_status(rst);
#else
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

rail_hal_status_t rail_hal_transmit_at(uint64_t tx_time_us, const uint8_t *frame, size_t len)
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
    RAIL_CsmaConfig_t rail_csma = RAIL_CSMA_CONFIG_802_15_4_2003_2p4_GHz_OQPSK_CSMA;
    uint8_t max_be = csma->max_be;
    if (max_be > RAIL_MAX_CSMA_EXPONENT) {
        max_be = RAIL_MAX_CSMA_EXPONENT;
    }
    uint8_t min_be = csma->min_be;
    if (min_be > max_be) {
        min_be = max_be;
    }
    if (min_be == 0u && max_be > 0u) {
        min_be = 1u;
    }
    uint16_t tries = (uint16_t)csma->max_backoffs + 1u;
    if (tries < 1u) {
        tries = 1u;
    } else if (tries > RAIL_MAX_LBT_TRIES) {
        tries = RAIL_MAX_LBT_TRIES;
    }
    rail_csma.csmaMinBoExp = min_be;
    rail_csma.csmaMaxBoExp = max_be;
    rail_csma.csmaTries = (uint8_t)tries;
    rail_csma.ccaThreshold = RAIL_HAL_CCA_THRESHOLD_DBM;

    RAIL_Status_t rst;
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    if (g_ack_tx_in_flight
        || g_host_tx_in_flight
        || (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) != 0u) {
        CORE_EXIT_ATOMIC();
        return RAIL_HAL_ERR_RADIO_BUSY;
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
        g_ack_tx_in_flight = false;
        g_host_tx_in_flight = true;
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
    g_tx_poll_state = RAIL_HAL_TX_COMPLETE_OK;
    return RAIL_HAL_OK;
#endif
}

void rail_hal_on_rx_frame_start(void)
{
    /* Hook for PTA/coexistence RHO assertion or RX LED toggle if wired. */
}

void rail_hal_on_rx_frame_end(void)
{
    /* RAIL auto-transitions back to RX per `rxTransitions.success = RAIL_RF_STATE_RX`. */
}

rail_hal_tx_poll_t rail_hal_poll_tx_complete(void)
{
#ifdef EFR32MG24_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_ATOMIC();
    rail_hal_tx_poll_t st = g_tx_poll_state;
    if (st != RAIL_HAL_TX_IN_FLIGHT) {
        g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    }
    bool run_cal = (g_rail_handle != NULL)
        && g_cal_needed
        && !g_ack_tx_in_flight
        && !g_host_tx_in_flight
        && ((RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_TX) == 0u);
    CORE_EXIT_ATOMIC();

    if (run_cal) {
        if (RAIL_Calibrate(g_rail_handle, NULL, RAIL_CAL_ALL_PENDING)
            == RAIL_STATUS_NO_ERROR) {
            CORE_ENTER_ATOMIC();
            g_cal_needed = false;
            CORE_EXIT_ATOMIC();
            (void)RAIL_StartRx(g_rail_handle, g_active_channel, NULL);
        }
    }
    return st;
#else
    rail_hal_tx_poll_t st = g_tx_poll_state;
    if (st != RAIL_HAL_TX_IN_FLIGHT) {
        g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    }
    return st;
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
