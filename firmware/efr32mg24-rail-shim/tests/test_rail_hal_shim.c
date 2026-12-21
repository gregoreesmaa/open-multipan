/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file test_rail_hal_shim.c
 * @brief Host-compilable C99 regression test harness for `src/rail_hal_shim.c`
 *        compiled with `-DEFR32MG24_GSDK_PRESENT` against mock RAIL/CORE/DEVINFO
 *        headers (`tests/mocks/`).
 *
 * Build & run:
 *   gcc -std=c99 -Wall -Wextra -Werror -DEFR32MG24_GSDK_PRESENT \
 *       -Iinclude -Itests/mocks tests/test_rail_hal_shim.c -o test_rail_hal_shim
 *   ./test_rail_hal_shim
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "mock_gsdk.h"

/* Include the unit under test directly so we can inspect static state and
 * invoke `rail_event_handler` synchronously from tests. */
#include "../src/rail_hal_shim.c"

/* ---------------------------------------------------------------------------
 * Mock state & counters
 * --------------------------------------------------------------------------- */

int mock_atomic_depth = 0;
DEVINFO_TypeDef g_mock_devinfo = { .EUI64L = 0x55667788u, .EUI64H = 0x11223344u };

static int g_dummy_handle_storage = 42;
static RAIL_TxPowerConfig_t g_mock_pa_cfg = { .mode = 1u, .voltage = 3300u, .rampTime = 10u };

static RAIL_EventsCallback_t mock_registered_cb = NULL;
static RAIL_Time_t mock_time_us = 10000u;
static RAIL_RadioState_t mock_radio_state = RAIL_RF_STATE_RX;

static int mock_config_cal_calls = 0;
static RAIL_CalMask_t mock_config_cal_last_mask = 0u;
static RAIL_Status_t mock_config_cal_ret = RAIL_STATUS_NO_ERROR;

static int mock_calibrate_calls = 0;
static RAIL_CalValues_t *mock_calibrate_last_values = (RAIL_CalValues_t *)1;
static RAIL_CalMask_t mock_calibrate_last_force = 0xDEADBEEFu;
static RAIL_Status_t mock_calibrate_ret = RAIL_STATUS_NO_ERROR;

static RAIL_IEEE802154_Config_t mock_last_154_cfg;
static RAIL_Events_t mock_last_events_enabled = 0u;
static RAIL_Status_t mock_config_events_ret = RAIL_STATUS_NO_ERROR;
static int mock_start_rx_calls = 0;
static uint16_t mock_start_rx_last_channel = 0u;
static RAIL_Status_t mock_start_rx_ret = RAIL_STATUS_NO_ERROR;
static uint16_t mock_rx_pkt_channel = 0u; /* 0 = use g_active_channel */

static int mock_aes_ecb_radio_calls = 0;
static bool mock_aes_ecb_radio_last_encrypt = false;
static unsigned int mock_aes_ecb_radio_last_keybits = 0u;
static int mock_aes_ecb_radio_fail_on_call = 0;

static int mock_config_tx_power_calls = 0;
static const RAIL_TxPowerConfig_t *mock_config_tx_power_last_cfg = NULL;
static RAIL_Status_t mock_config_tx_power_ret = RAIL_STATUS_NO_ERROR;

static int mock_set_tx_power_dbm_calls = 0;
static RAIL_TxPower_t mock_set_tx_power_dbm_last = 0;
static RAIL_Status_t mock_set_tx_power_dbm_ret = RAIL_STATUS_NO_ERROR;
static int mock_config_rx_options_calls = 0;
static RAIL_RxOptions_t mock_last_rx_options_mask = 0u;
static RAIL_RxOptions_t mock_last_rx_options_val = 0u;
static RAIL_Status_t mock_config_rx_options_ret = RAIL_STATUS_NO_ERROR;

static int mock_config_cca_mode_calls = 0;
static RAIL_IEEE802154_CcaMode_t mock_last_cca_mode = RAIL_IEEE802154_CCA_MODE_RSSI;
static int mock_idle_calls = 0;
static RAIL_IdleMode_t mock_last_idle_mode = RAIL_IDLE;
static bool mock_last_idle_wait = false;
static int mock_idle_atomic_depth = -1;
static bool mock_idle_stuck_non_idle = false;
static uint32_t mock_get_time_auto_increment_us = 0u;
static void (*mock_on_get_time)(void) = NULL;
static int mock_get_radio_state_calls = 0;
static void (*mock_on_get_radio_state)(void) = NULL;
static int mock_stop_tx_calls = 0;
static RAIL_StopMode_t mock_last_stop_tx_mode = 0u;
static RAIL_StopMode_t mock_stop_tx_modes_seen = 0u;
static RAIL_Status_t mock_stop_tx_active_ret = RAIL_STATUS_NO_ERROR;
static bool mock_start_rx_saw_initialized = false;
static int16_t mock_rssi_qdbm = -360; /* -90 dBm in quarter-dBm */
static int mock_get_rssi_calls = 0;
static int mock_get_rssi_max_atomic_depth = 0;
static bool mock_get_rssi_last_wait = false;
static void (*mock_on_get_rssi)(void) = NULL;
static RAIL_ScheduleTxConfig_t mock_last_sched_tx_cfg;

static int mock_reset_fifo_calls = 0;
static int mock_write_tx_fifo_calls = 0;
static int mock_start_tx_calls = 0;
static RAIL_Status_t mock_start_tx_ret = RAIL_STATUS_NO_ERROR;
static int mock_start_sched_tx_calls = 0;
static RAIL_Status_t mock_start_sched_tx_ret = RAIL_STATUS_NO_ERROR;
static int mock_start_csma_tx_calls = 0;
static int mock_start_sched_csma_tx_calls = 0;
static RAIL_Status_t mock_start_sched_csma_tx_ret = RAIL_STATUS_NO_ERROR;
static RAIL_Time_t mock_last_sched_csma_when = 0u;
static RAIL_CsmaConfig_t mock_last_csma_cfg;

static int mock_set_rx_fifo_threshold_calls = 0;
static uint16_t mock_set_rx_fifo_threshold_last = 0u;

static uint16_t mock_rx_fifo_avail = 0u;
static int mock_peek_rx_packet_calls = 0;
static RAIL_RxPacketHandle_t mock_peek_rx_packet_last_handle = RAIL_RX_PACKET_HANDLE_INVALID;
static int mock_get_rx_incoming_calls = 0;
static void (*mock_on_get_rx_incoming)(void) = NULL;
static uint8_t mock_peek_buf[64];
static uint16_t mock_peek_len = 0u;
static uint16_t mock_peek_first_portion = 0u; /* 0 = contiguous */

static int mock_get_rx_packet_info_calls = 0;
static RAIL_RxPacketHandle_t mock_get_rx_packet_info_last_handle = RAIL_RX_PACKET_HANDLE_INVALID;
static int mock_get_rx_time_frame_end_calls = 0;
static uint16_t mock_get_rx_time_frame_end_last_total_bytes = 0u;
static uint32_t mock_rx_time_frame_end_offset_us = 320u;
static uint32_t mock_rx_isr_latency_us = 20u;
static RAIL_Status_t mock_rx_time_frame_end_ret = RAIL_STATUS_NO_ERROR;
static RAIL_Status_t mock_get_rx_packet_details_ret = RAIL_STATUS_NO_ERROR;
static int mock_copy_rx_packet_calls = 0;
static void (*mock_on_copy_rx_packet)(void) = NULL;
static int mock_release_rx_packet_calls = 0;
static bool mock_rx_single_released = false;

typedef struct {
    uint8_t buf[32];
    uint16_t len;
    uint16_t first_portion;
    RAIL_RxPacketStatus_t status;
    uint16_t channel;
    RAIL_RxPacketHandle_t handle;
} mock_rx_queued_pkt_t;

#define MOCK_RX_QUEUE_CAP 16u
static mock_rx_queued_pkt_t mock_rx_queue[MOCK_RX_QUEUE_CAP];
static uint8_t mock_rx_queue_head = 0u;
static uint8_t mock_rx_queue_tail = 0u;
static bool mock_rx_queue_mode = false;
static RAIL_RxPacketHandle_t mock_released_handles[MOCK_RX_QUEUE_CAP];
static int mock_released_handles_count = 0;

static uint8_t mock_rx_pkt_buf[32];
static uint16_t mock_rx_pkt_len = 0u;
static uint16_t mock_rx_pkt_first_portion = 0u; /* 0 = contiguous (equal to mock_rx_pkt_len) */
static RAIL_RxPacketStatus_t mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;

static int cb_rx_frame_start_calls = 0;
static int cb_header_prefix_calls = 0;
static uint8_t cb_header_prefix_last[64];
static size_t cb_header_prefix_last_len = 0u;
static uint8_t cb_header_prefix_last_phr = 0u;

static int cb_rx_received_calls = 0;
static uint8_t cb_rx_last_psdu[128];
static size_t cb_rx_last_len = 0u;
static uint8_t cb_rx_history_psdu[MOCK_RX_QUEUE_CAP][32];
static size_t cb_rx_history_len[MOCK_RX_QUEUE_CAP];
static int cb_rx_history_count = 0;
static uint64_t cb_rx_last_end_us = 0u;
static bool cb_rx_in_progress_inside_cb = true;
static int cb_rx_abort_calls = 0;
static int cb_rx_abort_atomic_depth = -1;

/* SIM-02: NVIC priority tracking + opt-in CSMA/PROTIMER preemption simulation.
 * Disabled by default (`mock_csma_sim_enabled = false`) so existing tests run
 * identically without behavioral changes. */
static uint32_t mock_irq_priority[MOCK_IRQ_COUNT];
static int mock_irq_set_count[MOCK_IRQ_COUNT];
static int mock_irq_set_total_calls = 0;

static bool mock_csma_sim_enabled = false;
static bool mock_csma_pending = false;
static uint64_t mock_csma_complete_us = 0ULL;
static uint32_t mock_csma_backoff_us = 1280u;
static bool mock_csma_starved_by_nvic = false;
static int mock_csma_completed_ok = 0;

static void reset_nvic_and_csma_mocks(void)
{
    /* Native EFR32MG24 RAIL NVIC hierarchy (lower value = higher preemption priority):
     * FRC_PRI_IRQn / PROTIMER_IRQn / RAC_SEQ_IRQn / SYNTH_IRQn sit at priority 1,
     * strictly above FRC_IRQn / MODEM_IRQn / RAC_RSM_IRQn / BUFC_IRQn / AGC_IRQn (priority 2).
     * Peripheral UART/LDMA IRQs start at default reset priority 0 before rail_hal_init()
     * lowers them to priority 4. */
    mock_irq_priority[FRC_PRI_IRQn] = 1u;
    mock_irq_priority[FRC_IRQn] = 2u;
    mock_irq_priority[MODEM_IRQn] = 2u;
    mock_irq_priority[RAC_SEQ_IRQn] = 1u;
    mock_irq_priority[RAC_RSM_IRQn] = 2u;
    mock_irq_priority[BUFC_IRQn] = 2u;
    mock_irq_priority[PROTIMER_IRQn] = 1u;
    mock_irq_priority[SYNTH_IRQn] = 1u;
    mock_irq_priority[AGC_IRQn] = 2u;
    mock_irq_priority[LDMA_IRQn] = 0u;
    mock_irq_priority[EUSART0_RX_IRQn] = 0u;
    mock_irq_priority[EUSART0_TX_IRQn] = 0u;

    memset(mock_irq_set_count, 0, sizeof(mock_irq_set_count));
    mock_irq_set_total_calls = 0;

    mock_csma_sim_enabled = false;
    mock_csma_pending = false;
    mock_csma_complete_us = 0ULL;
    mock_csma_backoff_us = 1280u;
    mock_csma_starved_by_nvic = false;
    mock_csma_completed_ok = 0;
}

static bool mock_nvic_rail_hierarchy_intact(void)
{
    return (mock_irq_priority[FRC_PRI_IRQn] < mock_irq_priority[FRC_IRQn])
        && (mock_irq_priority[FRC_PRI_IRQn] < mock_irq_priority[MODEM_IRQn])
        && (mock_irq_priority[PROTIMER_IRQn] < mock_irq_priority[FRC_IRQn])
        && (mock_irq_priority[PROTIMER_IRQn] < mock_irq_priority[MODEM_IRQn])
        && (mock_irq_priority[LDMA_IRQn] > mock_irq_priority[FRC_IRQn])
        && (mock_irq_priority[EUSART0_RX_IRQn] > mock_irq_priority[FRC_IRQn])
        && (mock_irq_priority[EUSART0_TX_IRQn] > mock_irq_priority[FRC_IRQn]);
}

static void mock_sim_advance_and_deliver(uint32_t delta_us, bool rx_burst_active)
{
    mock_time_us += delta_us;
    if (!mock_csma_sim_enabled || !mock_csma_pending) {
        return;
    }
    if (rx_burst_active && !mock_nvic_rail_hierarchy_intact()) {
        /* Flattened RAIL IRQs prevent PROTIMER_IRQn / FRC_PRI_IRQn from preempting
         * FRC_IRQn / MODEM_IRQn during RX bursts, starving CSMA completion. */
        mock_csma_starved_by_nvic = true;
        return;
    }
    if ((uint64_t)mock_time_us >= mock_csma_complete_us) {
        mock_csma_pending = false;
        mock_csma_completed_ok++;
        if (mock_registered_cb != NULL) {
            mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
        }
    }
}

static void reset_mocks(void)
{
    mock_atomic_depth = 0;
    mock_registered_cb = NULL;
    mock_time_us = 10000u;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;

    mock_config_cal_calls = 0;
    mock_config_cal_last_mask = 0u;
    mock_config_cal_ret = RAIL_STATUS_NO_ERROR;

    mock_calibrate_calls = 0;
    mock_calibrate_last_values = (RAIL_CalValues_t *)1;
    mock_calibrate_last_force = 0xDEADBEEFu;
    mock_calibrate_ret = RAIL_STATUS_NO_ERROR;

    memset(&mock_last_154_cfg, 0, sizeof(mock_last_154_cfg));
    mock_last_events_enabled = 0u;
    mock_config_events_ret = RAIL_STATUS_NO_ERROR;
    mock_start_rx_calls = 0;
    mock_start_rx_last_channel = 0u;
    mock_start_rx_ret = RAIL_STATUS_NO_ERROR;
    mock_rx_pkt_channel = 0u;

    mock_aes_ecb_radio_calls = 0;
    mock_aes_ecb_radio_last_encrypt = false;
    mock_aes_ecb_radio_last_keybits = 0u;
    mock_aes_ecb_radio_fail_on_call = 0;

    mock_config_tx_power_calls = 0;
    mock_config_tx_power_last_cfg = NULL;
    mock_config_tx_power_ret = RAIL_STATUS_NO_ERROR;

    mock_set_tx_power_dbm_calls = 0;
    mock_set_tx_power_dbm_last = 0;
    mock_set_tx_power_dbm_ret = RAIL_STATUS_NO_ERROR;
    mock_config_rx_options_calls = 0;
    mock_last_rx_options_mask = 0u;
    mock_last_rx_options_val = 0u;
    mock_config_rx_options_ret = RAIL_STATUS_NO_ERROR;

    mock_config_cca_mode_calls = 0;
    mock_last_cca_mode = RAIL_IEEE802154_CCA_MODE_RSSI;
    mock_idle_calls = 0;
    mock_last_idle_mode = RAIL_IDLE;
    mock_last_idle_wait = false;
    mock_idle_atomic_depth = -1;
    mock_idle_stuck_non_idle = false;
    mock_get_time_auto_increment_us = 0u;
    mock_on_get_time = NULL;
    mock_get_radio_state_calls = 0;
    mock_on_get_radio_state = NULL;
    mock_stop_tx_calls = 0;
    mock_last_stop_tx_mode = 0u;
    mock_stop_tx_modes_seen = 0u;
    mock_stop_tx_active_ret = RAIL_STATUS_NO_ERROR;
    mock_start_rx_saw_initialized = false;
    mock_rssi_qdbm = -360;
    mock_get_rssi_calls = 0;
    mock_get_rssi_max_atomic_depth = 0;
    mock_get_rssi_last_wait = false;
    mock_on_get_rssi = NULL;
    memset(&mock_last_sched_tx_cfg, 0, sizeof(mock_last_sched_tx_cfg));

    mock_reset_fifo_calls = 0;
    mock_write_tx_fifo_calls = 0;
    mock_start_tx_calls = 0;
    mock_start_tx_ret = RAIL_STATUS_NO_ERROR;
    mock_start_sched_tx_calls = 0;
    mock_start_sched_tx_ret = RAIL_STATUS_NO_ERROR;
    mock_start_csma_tx_calls = 0;
    mock_start_sched_csma_tx_calls = 0;
    mock_start_sched_csma_tx_ret = RAIL_STATUS_NO_ERROR;
    mock_last_sched_csma_when = 0u;
    memset(&mock_last_csma_cfg, 0, sizeof(mock_last_csma_cfg));

    mock_set_rx_fifo_threshold_calls = 0;
    mock_set_rx_fifo_threshold_last = 0u;

    mock_rx_fifo_avail = 0u;
    mock_peek_rx_packet_calls = 0;
    mock_peek_rx_packet_last_handle = RAIL_RX_PACKET_HANDLE_INVALID;
    mock_get_rx_incoming_calls = 0;
    mock_on_get_rx_incoming = NULL;
    memset(mock_peek_buf, 0, sizeof(mock_peek_buf));
    mock_peek_len = 0u;
    mock_peek_first_portion = 0u;

    mock_get_rx_packet_info_calls = 0;
    mock_get_rx_packet_info_last_handle = RAIL_RX_PACKET_HANDLE_INVALID;
    mock_get_rx_time_frame_end_calls = 0;
    mock_get_rx_time_frame_end_last_total_bytes = 0u;
    mock_rx_time_frame_end_offset_us = 320u;
    mock_rx_isr_latency_us = 20u;
    mock_rx_time_frame_end_ret = RAIL_STATUS_NO_ERROR;
    mock_get_rx_packet_details_ret = RAIL_STATUS_NO_ERROR;
    mock_copy_rx_packet_calls = 0;
    mock_on_copy_rx_packet = NULL;
    mock_release_rx_packet_calls = 0;
    mock_rx_single_released = false;
    memset(mock_rx_queue, 0, sizeof(mock_rx_queue));
    mock_rx_queue_head = 0u;
    mock_rx_queue_tail = 0u;
    mock_rx_queue_mode = false;
    memset(mock_released_handles, 0, sizeof(mock_released_handles));
    mock_released_handles_count = 0;

    memset(mock_rx_pkt_buf, 0, sizeof(mock_rx_pkt_buf));
    mock_rx_pkt_len = 0u;
    mock_rx_pkt_first_portion = 0u;
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;

    cb_rx_frame_start_calls = 0;
    cb_header_prefix_calls = 0;
    memset(cb_header_prefix_last, 0, sizeof(cb_header_prefix_last));
    cb_header_prefix_last_len = 0u;
    cb_header_prefix_last_phr = 0u;

    cb_rx_received_calls = 0;
    memset(cb_rx_last_psdu, 0, sizeof(cb_rx_last_psdu));
    cb_rx_last_len = 0u;
    memset(cb_rx_history_psdu, 0, sizeof(cb_rx_history_psdu));
    memset(cb_rx_history_len, 0, sizeof(cb_rx_history_len));
    cb_rx_history_count = 0;
    cb_rx_last_end_us = 0u;
    cb_rx_in_progress_inside_cb = true;
    cb_rx_abort_calls = 0;
    cb_rx_abort_atomic_depth = -1;

    reset_nvic_and_csma_mocks();
}

/* ---------------------------------------------------------------------------
 * Mock RAIL / PA / SE / NVIC implementations
 * --------------------------------------------------------------------------- */

void sl_interrupt_manager_set_irq_priority(IRQn_Type irqn, uint32_t priority)
{
    assert((int)irqn >= 0 && (int)irqn < (int)MOCK_IRQ_COUNT);
    mock_irq_priority[irqn] = priority;
    mock_irq_set_count[irqn]++;
    mock_irq_set_total_calls++;
}

RAIL_Handle_t RAIL_Init(RAIL_Config_t *railCfg, void *cb)
{
    (void)cb;
    mock_registered_cb = (railCfg != NULL) ? railCfg->eventsCallback : NULL;
    return &g_dummy_handle_storage;
}

RAIL_Status_t RAIL_ConfigCal(RAIL_Handle_t handle, RAIL_CalMask_t calEnable)
{
    (void)handle;
    mock_config_cal_calls++;
    mock_config_cal_last_mask = calEnable;
    return mock_config_cal_ret;
}

RAIL_Status_t RAIL_Calibrate(RAIL_Handle_t handle, RAIL_CalValues_t *calValues, RAIL_CalMask_t calForce)
{
    (void)handle;
    mock_calibrate_calls++;
    mock_calibrate_last_values = calValues;
    mock_calibrate_last_force = calForce;
    return mock_calibrate_ret;
}

uint16_t RAIL_SetTxFifo(RAIL_Handle_t handle, uint8_t *addr, uint16_t initLength, uint16_t size)
{
    (void)handle;
    (void)addr;
    (void)initLength;
    return size;
}

RAIL_Status_t RAIL_IEEE802154_Init(RAIL_Handle_t handle, const RAIL_IEEE802154_Config_t *config)
{
    (void)handle;
    if (config != NULL) {
        mock_last_154_cfg = *config;
    }
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_Config2p4GHzRadio(RAIL_Handle_t handle)
{
    (void)handle;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_ConfigCcaMode(RAIL_Handle_t handle, RAIL_IEEE802154_CcaMode_t ccaMode)
{
    (void)handle;
    mock_config_cca_mode_calls++;
    mock_last_cca_mode = ccaMode;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_SetPromiscuousMode(RAIL_Handle_t handle, bool enable)
{
    (void)handle;
    (void)enable;
    return RAIL_STATUS_NO_ERROR;
}

void RAIL_Idle(RAIL_Handle_t handle, RAIL_IdleMode_t mode, bool wait)
{
    (void)handle;
    mock_idle_calls++;
    mock_last_idle_mode = mode;
    mock_last_idle_wait = wait;
    mock_idle_atomic_depth = mock_atomic_depth;
    if (!mock_idle_stuck_non_idle || mode == RAIL_IDLE_ABORT) {
        mock_radio_state = RAIL_RF_STATE_IDLE;
    }
}

RAIL_Status_t RAIL_StopTx(RAIL_Handle_t handle, RAIL_StopMode_t mode)
{
    (void)handle;
    mock_stop_tx_calls++;
    mock_last_stop_tx_mode = mode;
    mock_stop_tx_modes_seen |= mode;
    if ((mode & RAIL_STOP_MODE_ACTIVE) != 0u && mock_stop_tx_active_ret != RAIL_STATUS_NO_ERROR) {
        return mock_stop_tx_active_ret;
    }
    if ((mode & RAIL_STOP_MODE_ACTIVE) != 0u && (mock_radio_state & RAIL_RF_STATE_TX) != 0u) {
        mock_radio_state = RAIL_RF_STATE_RX;
    }
    if (mock_csma_sim_enabled && (mode & (RAIL_STOP_MODE_ACTIVE | RAIL_STOP_MODE_PENDING)) != 0u) {
        mock_csma_pending = false;
    }
    return RAIL_STATUS_NO_ERROR;
}

RAIL_TxPowerConfig_t *sl_rail_util_pa_get_tx_power_config_2p4ghz(void)
{
    return &g_mock_pa_cfg;
}

RAIL_Status_t RAIL_ConfigTxPower(RAIL_Handle_t handle, const RAIL_TxPowerConfig_t *config)
{
    (void)handle;
    mock_config_tx_power_calls++;
    mock_config_tx_power_last_cfg = config;
    return mock_config_tx_power_ret;
}

RAIL_Status_t RAIL_SetTxPowerDbm(RAIL_Handle_t handle, RAIL_TxPower_t power)
{
    (void)handle;
    mock_set_tx_power_dbm_calls++;
    mock_set_tx_power_dbm_last = power;
    return mock_set_tx_power_dbm_ret;
}

RAIL_Status_t RAIL_ConfigRxOptions(RAIL_Handle_t handle, RAIL_RxOptions_t mask, RAIL_RxOptions_t options)
{
    (void)handle;
    mock_config_rx_options_calls++;
    mock_last_rx_options_mask = mask;
    mock_last_rx_options_val = options;
    return mock_config_rx_options_ret;
}

uint16_t RAIL_SetRxFifoThreshold(RAIL_Handle_t handle, uint16_t threshold)
{
    (void)handle;
    mock_set_rx_fifo_threshold_calls++;
    mock_set_rx_fifo_threshold_last = threshold;
    return threshold;
}

RAIL_Status_t RAIL_ConfigEvents(RAIL_Handle_t handle, RAIL_Events_t mask, RAIL_Events_t events)
{
    (void)handle;
    (void)mask;
    mock_last_events_enabled = events;
    return mock_config_events_ret;
}

RAIL_Status_t RAIL_StartRx(RAIL_Handle_t handle, uint16_t channel, const void *schedulerInfo)
{
    (void)handle;
    (void)schedulerInfo;
    mock_start_rx_calls++;
    mock_start_rx_last_channel = channel;
    mock_start_rx_saw_initialized = g_initialized;
    if (mock_start_rx_ret != RAIL_STATUS_NO_ERROR) {
        return mock_start_rx_ret;
    }
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Time_t RAIL_GetTime(void)
{
    if (mock_on_get_time != NULL) {
        mock_on_get_time();
    }
    RAIL_Time_t t = mock_time_us;
    if (mock_get_time_auto_increment_us > 0u) {
        mock_time_us += mock_get_time_auto_increment_us;
    }
    return t;
}

int16_t RAIL_GetRssi(RAIL_Handle_t handle, bool wait)
{
    (void)handle;
    mock_get_rssi_calls++;
    mock_get_rssi_last_wait = wait;
    if (mock_atomic_depth > mock_get_rssi_max_atomic_depth) {
        mock_get_rssi_max_atomic_depth = mock_atomic_depth;
    }
    if (mock_on_get_rssi != NULL) {
        mock_on_get_rssi();
    }
    return mock_rssi_qdbm;
}

RAIL_RadioState_t RAIL_GetRadioState(RAIL_Handle_t handle)
{
    (void)handle;
    mock_get_radio_state_calls++;
    if (mock_on_get_radio_state != NULL) {
        mock_on_get_radio_state();
    }
    return mock_radio_state;
}

void RAIL_ResetFifo(RAIL_Handle_t handle, bool txFifo, bool rxFifo)
{
    (void)handle;
    (void)txFifo;
    (void)rxFifo;
    mock_reset_fifo_calls++;
}

uint16_t RAIL_WriteTxFifo(RAIL_Handle_t handle, const uint8_t *dataPtr, uint16_t writeLength, bool reset)
{
    (void)handle;
    (void)dataPtr;
    (void)reset;
    mock_write_tx_fifo_calls++;
    return writeLength;
}

RAIL_Status_t RAIL_StartTx(RAIL_Handle_t handle, uint16_t channel, RAIL_TxOptions_t options, const void *schedulerInfo)
{
    (void)handle;
    (void)channel;
    (void)options;
    (void)schedulerInfo;
    mock_start_tx_calls++;
    return mock_start_tx_ret;
}

RAIL_Status_t RAIL_StartScheduledTx(
    RAIL_Handle_t handle,
    uint16_t channel,
    RAIL_TxOptions_t options,
    const RAIL_ScheduleTxConfig_t *config,
    const void *schedulerInfo)
{
    (void)handle;
    (void)channel;
    (void)options;
    (void)schedulerInfo;
    if (config != NULL) {
        mock_last_sched_tx_cfg = *config;
    }
    mock_start_sched_tx_calls++;
    return mock_start_sched_tx_ret;
}

RAIL_Status_t RAIL_StartCcaCsmaTx(
    RAIL_Handle_t handle,
    uint16_t channel,
    RAIL_TxOptions_t options,
    const RAIL_CsmaConfig_t *csmaConfig,
    const void *schedulerInfo)
{
    (void)handle;
    (void)channel;
    (void)options;
    (void)schedulerInfo;
    if (csmaConfig != NULL) {
        mock_last_csma_cfg = *csmaConfig;
    }
    mock_start_csma_tx_calls++;
    if (mock_csma_sim_enabled) {
        mock_csma_pending = true;
        mock_csma_complete_us = (uint64_t)mock_time_us + mock_csma_backoff_us;
        mock_csma_starved_by_nvic = false;
    }
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_StartScheduledCcaCsmaTx(
    RAIL_Handle_t handle,
    uint16_t channel,
    RAIL_TxOptions_t options,
    const RAIL_ScheduleTxConfig_t *scheduleTxConfig,
    const RAIL_CsmaConfig_t *csmaConfig,
    const void *schedulerInfo)
{
    (void)handle;
    (void)channel;
    (void)options;
    (void)schedulerInfo;
    if (scheduleTxConfig != NULL) {
        mock_last_sched_csma_when = scheduleTxConfig->when;
    }
    if (csmaConfig != NULL) {
        mock_last_csma_cfg = *csmaConfig;
    }
    mock_start_sched_csma_tx_calls++;
    return mock_start_sched_csma_tx_ret;
}

uint16_t RAIL_GetRxFifoBytesAvailable(RAIL_Handle_t handle)
{
    (void)handle;
    return mock_rx_fifo_avail;
}

uint16_t RAIL_PeekRxPacket(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    uint8_t *pDst,
    uint16_t len,
    uint16_t offset)
{
    (void)handle;
    mock_peek_rx_packet_calls++;
    mock_peek_rx_packet_last_handle = packetHandle;
    if (mock_peek_len == 0u || offset >= mock_peek_len) {
        return 0u;
    }
    uint16_t avail = (uint16_t)(mock_peek_len - offset);
    uint16_t copy_len = (len < avail) ? len : avail;
    memcpy(pDst, mock_peek_buf + offset, copy_len);
    return copy_len;
}

RAIL_Status_t RAIL_GetRxIncomingPacketInfo(RAIL_Handle_t handle, RAIL_RxPacketInfo_t *pPacketInfo)
{
    (void)handle;
    mock_get_rx_incoming_calls++;
    if (mock_peek_len == 0u || pPacketInfo == NULL) {
        return RAIL_STATUS_INVALID_STATE;
    }
    pPacketInfo->packetStatus = RAIL_RX_PACKET_RECEIVING;
    pPacketInfo->packetBytes = mock_peek_len;
    if (mock_peek_first_portion > 0u && mock_peek_first_portion < mock_peek_len) {
        pPacketInfo->firstPortionBytes = mock_peek_first_portion;
        pPacketInfo->firstPortionData = mock_peek_buf;
        pPacketInfo->lastPortionData = mock_peek_buf + mock_peek_first_portion;
    } else {
        pPacketInfo->firstPortionBytes = mock_peek_len;
        pPacketInfo->firstPortionData = mock_peek_buf;
        pPacketInfo->lastPortionData = NULL;
    }
    if (mock_on_get_rx_incoming != NULL) {
        mock_on_get_rx_incoming();
    }
    return RAIL_STATUS_NO_ERROR;
}

RAIL_RxPacketHandle_t RAIL_GetRxPacketInfo(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    RAIL_RxPacketInfo_t *pPacketInfo)
{
    (void)handle;
    mock_get_rx_packet_info_calls++;
    mock_get_rx_packet_info_last_handle = packetHandle;
    if (mock_rx_queue_mode) {
        if (mock_rx_queue_head >= mock_rx_queue_tail) {
            return RAIL_RX_PACKET_HANDLE_INVALID;
        }
        mock_rx_queued_pkt_t *q = &mock_rx_queue[mock_rx_queue_head];
        pPacketInfo->packetStatus = q->status;
        pPacketInfo->packetBytes = q->len;
        if (q->first_portion > 0u && q->first_portion < q->len) {
            pPacketInfo->firstPortionBytes = q->first_portion;
            pPacketInfo->firstPortionData = q->buf;
            pPacketInfo->lastPortionData = q->buf + q->first_portion;
        } else {
            pPacketInfo->firstPortionBytes = q->len;
            pPacketInfo->firstPortionData = q->buf;
            pPacketInfo->lastPortionData = NULL;
        }
        return q->handle;
    }
    if (mock_rx_pkt_len == 0u || mock_rx_single_released) {
        mock_rx_single_released = false;
        return RAIL_RX_PACKET_HANDLE_INVALID;
    }
    pPacketInfo->packetStatus = mock_rx_pkt_status;
    pPacketInfo->packetBytes = mock_rx_pkt_len;
    if (mock_rx_pkt_first_portion > 0u && mock_rx_pkt_first_portion < mock_rx_pkt_len) {
        pPacketInfo->firstPortionBytes = mock_rx_pkt_first_portion;
        pPacketInfo->firstPortionData = mock_rx_pkt_buf;
        pPacketInfo->lastPortionData = mock_rx_pkt_buf + mock_rx_pkt_first_portion;
    } else {
        pPacketInfo->firstPortionBytes = mock_rx_pkt_len;
        pPacketInfo->firstPortionData = mock_rx_pkt_buf;
        pPacketInfo->lastPortionData = NULL;
    }
    return (RAIL_RxPacketHandle_t)0x1234u;
}

RAIL_Status_t RAIL_GetRxPacketDetailsAlt(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    RAIL_RxPacketDetails_t *pPacketDetails)
{
    (void)handle;
    (void)packetHandle;
    if (mock_get_rx_packet_details_ret != RAIL_STATUS_NO_ERROR) {
        return mock_get_rx_packet_details_ret;
    }
    /* Simulate real RAIL_GetRxPacketDetailsAlt overwriting timeReceived with raw sync timestamp
     * (offset by both frame duration and ISR dispatch latency relative to mock_time_us). */
    pPacketDetails->timeReceived.totalPacketBytes = 0u;
    pPacketDetails->timeReceived.packetTime =
        mock_time_us - mock_rx_isr_latency_us - mock_rx_time_frame_end_offset_us;
    pPacketDetails->rssi = -55;
    pPacketDetails->lqi = 240u;
    if (mock_rx_queue_mode && mock_rx_queue_head < mock_rx_queue_tail
        && mock_rx_queue[mock_rx_queue_head].channel != 0u) {
        pPacketDetails->channel = mock_rx_queue[mock_rx_queue_head].channel;
    } else {
        pPacketDetails->channel = (mock_rx_pkt_channel != 0u)
            ? mock_rx_pkt_channel
            : (uint16_t)g_active_channel;
    }
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_GetRxTimeFrameEndAlt(
    RAIL_Handle_t handle,
    RAIL_RxPacketDetails_t *pPacketDetails)
{
    (void)handle;
    mock_get_rx_time_frame_end_calls++;
    mock_get_rx_time_frame_end_last_total_bytes = pPacketDetails->timeReceived.totalPacketBytes;
    if (mock_rx_time_frame_end_ret != RAIL_STATUS_NO_ERROR) {
        return mock_rx_time_frame_end_ret;
    }
    pPacketDetails->timeReceived.packetTime += mock_rx_time_frame_end_offset_us;
    return RAIL_STATUS_NO_ERROR;
}

void RAIL_CopyRxPacket(uint8_t *pDest, const RAIL_RxPacketInfo_t *pPacketInfo)
{
    mock_copy_rx_packet_calls++;
    uint16_t first = pPacketInfo->firstPortionBytes;
    memcpy(pDest, pPacketInfo->firstPortionData, first);
    if (first < pPacketInfo->packetBytes && pPacketInfo->lastPortionData != NULL) {
        memcpy(pDest + first, pPacketInfo->lastPortionData, pPacketInfo->packetBytes - first);
    }
    if (mock_on_copy_rx_packet != NULL) {
        mock_on_copy_rx_packet();
    }
}

RAIL_Status_t RAIL_ReleaseRxPacket(RAIL_Handle_t handle, RAIL_RxPacketHandle_t packetHandle)
{
    (void)handle;
    mock_release_rx_packet_calls++;
    if (mock_released_handles_count < (int)MOCK_RX_QUEUE_CAP) {
        mock_released_handles[mock_released_handles_count++] = packetHandle;
    }
    if (mock_rx_queue_mode) {
        assert(mock_rx_queue_head < mock_rx_queue_tail);
        assert(mock_rx_queue[mock_rx_queue_head].handle == packetHandle);
        mock_rx_queue_head++;
    } else {
        mock_rx_single_released = true;
    }
    return RAIL_STATUS_NO_ERROR;
}

sl_status_t sli_aes_crypt_ecb_radio(
    bool encrypt,
    const unsigned char *key,
    unsigned int keybits,
    const unsigned char input[16],
    volatile unsigned char output[16])
{
    mock_aes_ecb_radio_calls++;
    mock_aes_ecb_radio_last_encrypt = encrypt;
    mock_aes_ecb_radio_last_keybits = keybits;
    if (mock_aes_ecb_radio_fail_on_call > 0
        && mock_aes_ecb_radio_calls == mock_aes_ecb_radio_fail_on_call) {
        return SL_STATUS_FAIL;
    }
    for (size_t i = 0u; i < 16u; i++) {
        output[i] = (unsigned char)(input[i] ^ key[i]);
    }
    return SL_STATUS_OK;
}

/* ---------------------------------------------------------------------------
 * Test RX callbacks
 * --------------------------------------------------------------------------- */

static void on_test_header_prefix(
    void *ctx,
    const uint8_t *prefix,
    size_t prefix_len,
    uint64_t rx_start_us,
    uint8_t phr_psdu_len)
{
    (void)ctx;
    (void)rx_start_us;
    cb_header_prefix_calls++;
    cb_header_prefix_last_len = prefix_len;
    cb_header_prefix_last_phr = phr_psdu_len;
    if (prefix_len <= sizeof(cb_header_prefix_last)) {
        memcpy(cb_header_prefix_last, prefix, prefix_len);
    }
}

static void on_test_frame_received(
    void *ctx,
    const uint8_t *psdu,
    size_t psdu_len,
    uint64_t rx_end_us,
    int8_t rssi_dbm,
    uint8_t lqi)
{
    (void)ctx;
    (void)rssi_dbm;
    (void)lqi;
    cb_rx_received_calls++;
    cb_rx_last_len = psdu_len;
    cb_rx_last_end_us = rx_end_us;
    cb_rx_in_progress_inside_cb = g_rx_in_progress;
    if (psdu_len <= sizeof(cb_rx_last_psdu)) {
        memcpy(cb_rx_last_psdu, psdu, psdu_len);
    }
    if (cb_rx_history_count < (int)MOCK_RX_QUEUE_CAP && psdu_len <= sizeof(cb_rx_history_psdu[0])) {
        memcpy(cb_rx_history_psdu[cb_rx_history_count], psdu, psdu_len);
        cb_rx_history_len[cb_rx_history_count] = psdu_len;
        cb_rx_history_count++;
    }
}

static void on_test_rx_frame_start(void *ctx)
{
    (void)ctx;
    cb_rx_frame_start_calls++;
}

static void on_test_rx_abort(void *ctx)
{
    (void)ctx;
    cb_rx_abort_calls++;
    cb_rx_abort_atomic_depth = mock_atomic_depth;
}

static rail_hal_rx_callbacks_t make_test_callbacks(void)
{
    rail_hal_rx_callbacks_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_rx_frame_start = on_test_rx_frame_start;
    cbs.on_header_prefix = on_test_header_prefix;
    cbs.on_frame_received = on_test_frame_received;
    cbs.on_rx_abort = on_test_rx_abort;
    return cbs;
}

/* ---------------------------------------------------------------------------
 * Regression Tests
 * --------------------------------------------------------------------------- */

static void test_a_init_configures_pa_and_tx_power(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();

    rail_hal_status_t st = rail_hal_init(&cbs, 15u, 8);
    assert(st == RAIL_HAL_OK);
    assert(mock_config_tx_power_calls == 1);
    assert(mock_config_tx_power_last_cfg == &g_mock_pa_cfg);
    assert(mock_set_tx_power_dbm_calls == 1);
    assert(mock_set_tx_power_dbm_last == 80); /* 8 dBm = 80 deci-dBm */
    /* Found on real ZBT-2 hardware (2026-12-05): Keep default RSSI CCA mode
     * and STORE_CRC-only RX options (no FAST_RX2RX) for rock-solid CSMA/TX. */
    assert(mock_config_cca_mode_calls == 0);
    assert(mock_calibrate_calls == 1 && mock_calibrate_last_force == RAIL_CAL_ALL_PENDING);
    assert(mock_config_rx_options_calls == 1
           && mock_last_rx_options_mask == RAIL_RX_OPTION_STORE_CRC
           && mock_last_rx_options_val == RAIL_RX_OPTION_STORE_CRC);
    assert(mock_atomic_depth == 0);

    /* Failure in RAIL_ConfigTxPower must fail init. */
    reset_mocks();
    mock_config_tx_power_ret = RAIL_STATUS_INVALID_PARAMETER;
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(mock_config_tx_power_calls == 1);

    /* Failure in RAIL_SetTxPowerDbm must fail init. */
    reset_mocks();
    mock_set_tx_power_dbm_ret = RAIL_STATUS_INVALID_STATE;
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(mock_set_tx_power_dbm_calls == 1);

    /* Failure in RAIL_ConfigRxOptions (STORE_CRC) must fail init. */
    reset_mocks();
    mock_config_rx_options_ret = RAIL_STATUS_INVALID_PARAMETER;
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(mock_config_rx_options_calls == 1);

    printf("[PASS] test_a_init_configures_pa_and_tx_power\n");
}

static void test_b_rx_isr_drains_oldest_complete_and_releases_packets(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);
    assert(mock_registered_cb != NULL);

    /* Populate a 5-byte PSDU (Imm-Ack) prefixed by 1-byte PHR = 5. */
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x42u;
    mock_rx_pkt_buf[4] = 0xAAu;
    mock_rx_pkt_buf[5] = 0xBBu;
    mock_rx_pkt_len = 6u;
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);

    assert(mock_get_rx_packet_info_calls == 2); /* 1 packet + 1 INVALID terminator */
    assert(mock_get_rx_packet_info_last_handle == RAIL_RX_PACKET_HANDLE_OLDEST_COMPLETE);
    assert(mock_release_rx_packet_calls == 1);
    assert(cb_rx_received_calls == 1);
    assert(cb_rx_last_len == 5u);
    assert(cb_rx_last_psdu[0] == 0x02u && cb_rx_last_psdu[2] == 0x42u);

    /* A packet still RECEIVING or with non-SUCCESS status (e.g. ABORT_FORMAT) must be
     * ignored (not delivered to on_frame_received) and still released from the FIFO. */
    mock_rx_pkt_status = RAIL_RX_PACKET_RECEIVING;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_get_rx_packet_info_calls == 4);
    assert(mock_release_rx_packet_calls == 2);
    assert(cb_rx_received_calls == 1);

    mock_rx_pkt_status = RAIL_RX_PACKET_ABORT_FORMAT;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_get_rx_packet_info_calls == 6);
    assert(mock_release_rx_packet_calls == 3);
    assert(cb_rx_received_calls == 1);

    printf("[PASS] test_b_rx_isr_drains_oldest_complete_and_releases_packets\n");
}

static void test_c_tx_fifo_busy_guard_host_vs_ack(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    /* 1. Start an ISR ACK TX -> g_ack_tx_in_flight becomes true. */
    uint64_t now = rail_hal_now_us();
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    assert(g_host_tx_in_flight == false);
    assert(mock_reset_fifo_calls == 0); /* OPT: load_tx_fifo uses WriteTxFifo(..., reset=true) */
    int writes_after_ack = mock_write_tx_fifo_calls;

    /* Host TX (immediate, CCA, scheduled CCA) must all fail with RADIO_BUSY
     * WITHOUT touching/writing the TX FIFO. */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(rail_hal_transmit_with_cca(true, now + 500u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(mock_write_tx_fifo_calls == writes_after_ack);
    assert(mock_reset_fifo_calls == 0);
    assert(mock_atomic_depth == 0);

    /* Complete ACK TX. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);

    /* 2. Start a host TX that is actively on air (TX_ACTIVE) -> ISR ACK TX must fail with RADIO_BUSY. */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    mock_radio_state = RAIL_RF_STATE_TX_ACTIVE;
    int writes_after_host = mock_write_tx_fifo_calls;

    /* Active on-air host TX must NOT be preempted by ISR ACK TX. */
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(mock_write_tx_fifo_calls == writes_after_host);
    assert(mock_atomic_depth == 0);

    /* Complete host TX. */
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_host_tx_in_flight == false);

    /* 3. Radio hardware TX_ACTIVE bit must also reject TX without FIFO write. */
    mock_radio_state = RAIL_RF_STATE_TX_ACTIVE;
    int writes_before_hw_busy = mock_write_tx_fifo_calls;
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(mock_write_tx_fifo_calls == writes_before_hw_busy);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_c_tx_fifo_busy_guard_host_vs_ack\n");
}

static void test_d_ack_tx_completion_does_not_clobber_host_poll_state(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };

    /* Host TX starts and completes -> g_tx_poll_state latches COMPLETE_OK. */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_host_tx_in_flight == false);
    assert(g_tx_poll_state == RAIL_HAL_TX_COMPLETE_OK);

    /* Before main loop polls, an RX ISR schedules an ACK TX and it fails/aborts. */
    uint64_t now = rail_hal_now_us();
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_ack_tx_in_flight == false);

    /* Host poll state must still be RAIL_HAL_TX_COMPLETE_OK (not clobbered!). */
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);

    printf("[PASS] test_d_ack_tx_completion_does_not_clobber_host_poll_state\n");
}

static void test_e_scheduled_tx_deadline_and_wraparound_guards(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    const rail_hal_csma_t nocca = { .max_backoffs = 0u, .min_be = 0u, .max_be = 0u, .cca_enabled = false };
    uint64_t now = rail_hal_now_us();

    /* Past deadline for ACK TX beyond 320 us late-ACK grace window (512 us > 500 us) -> TX_DEADLINE_MISSED. */
    assert(rail_hal_transmit_at(now - 320u, frame, sizeof(frame)) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_at(now - 321u, frame, sizeof(frame)) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);

    /* Past/tight deadline for ACK TX within 320 us grace window -> immediate fallback (RAIL_StartTx). */
    int start_tx_before = mock_start_tx_calls;
    assert(rail_hal_transmit_at(now - 319u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(mock_start_tx_calls == start_tx_before + 1);
    assert(g_ack_tx_in_flight == true && g_host_tx_in_flight == false);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    assert(rail_hal_transmit_at(now - 1u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(mock_start_tx_calls == start_tx_before + 2);
    assert(g_ack_tx_in_flight == true && g_host_tx_in_flight == false);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    assert(rail_hal_transmit_at(now, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(mock_start_tx_calls == start_tx_before + 3);
    assert(g_ack_tx_in_flight == true && g_host_tx_in_flight == false);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    assert(rail_hal_transmit_at(now + RAIL_HAL_MIN_SCHEDULE_LEAD_US - 1u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(mock_start_tx_calls == start_tx_before + 4);
    assert(g_ack_tx_in_flight == true && g_host_tx_in_flight == false);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* Past deadline & tight lead time for non-ACK scheduled TX (both no-CCA and CCA). */
    assert(rail_hal_transmit_with_cca(true, now - 1u, frame, sizeof(frame), &nocca) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now, frame, sizeof(frame), &nocca) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now + RAIL_HAL_MIN_SCHEDULE_LEAD_US - 1u, frame, sizeof(frame), &nocca)
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now - 1u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now + 10u, frame, sizeof(frame), &csma)
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(
               true,
               now + RAIL_HAL_MIN_SCHEDULE_LEAD_US + RAIL_HAL_CCA_DURATION_US - 1u,
               frame,
               sizeof(frame),
               &csma)
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);

    /* 32-bit wraparound upper bound (>= 0x80000000ULL). */
    assert(rail_hal_transmit_at(now + 0x80000000ULL, frame, sizeof(frame))
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_at(now + 0x90000000ULL, frame, sizeof(frame))
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now + 0x80000000ULL, frame, sizeof(frame), &csma)
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);

    /* Valid 192 us Imm-Ack turnaround schedule succeeds. */
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* Valid scheduled CCA TX at exact minimum lead (30 + 128 = 158 us) subtracts 128 us CCA duration. */
    assert(RAIL_HAL_CCA_DURATION_US == 128u);
    uint64_t cca_target = now + RAIL_HAL_MIN_SCHEDULE_LEAD_US + RAIL_HAL_CCA_DURATION_US;
    assert(rail_hal_transmit_with_cca(true, cca_target, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(mock_last_sched_csma_when == (RAIL_Time_t)((cca_target - 128u) & 0xFFFFFFFFULL));
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* Valid scheduled CCA TX just below 0x80000000ULL succeeds. */
    assert(rail_hal_transmit_with_cca(true, now + 0x7FFFFFFFULL, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(mock_last_sched_csma_when == (RAIL_Time_t)((now + 0x7FFFFFFFULL - 128u) & 0xFFFFFFFFULL));
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    printf("[PASS] test_e_scheduled_tx_deadline_and_wraparound_guards\n");
}

static void test_f_factory_eui64_from_devinfo(void)
{
    g_mock_devinfo.EUI64H = 0xDEADBEEFu;
    g_mock_devinfo.EUI64L = 0x01234567u;
    assert(rail_hal_get_eui64() == 0xDEADBEEF01234567ULL);
    printf("[PASS] test_f_factory_eui64_from_devinfo\n");
}

static void test_g_p0_1_rx_fifo_threshold_disarm_and_rearm(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);
    assert(mock_set_rx_fifo_threshold_last == (RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u));

    /* Prepare a 6-byte prefix in RX FIFO for BCMATCH peek. */
    mock_rx_fifo_avail = 6u;
    mock_peek_buf[0] = 20u; /* PHR */
    mock_peek_buf[1] = 0x61u;
    mock_peek_buf[2] = 0x88u;
    mock_peek_buf[3] = 0x05u;
    mock_peek_buf[4] = 0xAAu;
    mock_peek_buf[5] = 0xBBu;
    mock_peek_len = 6u;

    /* ALMOST_FULL must immediately disarm threshold to DISABLED. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);
    assert(cb_header_prefix_calls == 1);
    assert(cb_header_prefix_last_phr == 20u);
    assert(cb_header_prefix_last_len == 5u);

    /* SYNC1_DETECT must re-arm threshold and latch preamble-aligned rx_start_us (now - 160 us). */
    mock_time_us = 10000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(mock_set_rx_fifo_threshold_last == (RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u));
    assert(g_rx_start_us == 9840ULL);

    /* Disarm again via ALMOST_FULL; PACKET_RECEIVED and ABORTED/FRAME_ERROR/FIFO_OVERFLOW
     * must NOT prematurely re-arm while unheld packet bytes still occupy the RX FIFO.
     * Re-arming happens solely on SYNC1_DETECT at the start of the next frame. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);
    mock_peek_len = 0u; /* Current packet finished; no subsequent incoming packet */
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_len = 6u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_ABORTED);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FRAME_ERROR);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_OVERFLOW);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);

    /* Next frame SYNC1_DETECT re-arms the threshold cleanly. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(RAIL_HAL_BCMATCH_THRESHOLD_BYTES == 18u);
    assert(mock_set_rx_fifo_threshold_last == 19u);

    /* 22-byte Thread SED Data Poll (PHR=22, 23 bytes total on air):
     * 19-byte FIFO threshold (1 B PHR + 18 B MHR/AuxSec) fires pre-EOF with
     * 4 bytes (128 us) still on air and delivers the full 18-byte header prefix. */
    mock_rx_fifo_avail = 19u;
    mock_peek_len = 19u;
    mock_peek_buf[0] = 22u; /* PHR = 22-byte SED Data Poll PSDU */
    for (uint8_t i = 1u; i < 19u; i++) {
        mock_peek_buf[i] = (uint8_t)(0xA0u + i);
    }
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);
    assert(cb_header_prefix_last_phr == 22u);
    assert(cb_header_prefix_last_len == 18u);
    assert(cb_header_prefix_last[0] == 0xA1u && cb_header_prefix_last[17] == 0xB2u);

    printf("[PASS] test_g_p0_1_rx_fifo_threshold_disarm_and_rearm\n");
}

static void test_h_p0_2_radio_state_bitmask_idle_rx_tx(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    uint64_t now = rail_hal_now_us();

    /* Exact Simplicity SDK states: IDLE=0x01 and RX_ACTIVE=0x03 MUST allow TX. */
    mock_radio_state = RAIL_RF_STATE_IDLE; /* 0x01 */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE; /* 0x03 */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* TX_ACTIVE=0x05 and TX=0x04 MUST reject all 3 TX paths with RADIO_BUSY. */
    mock_radio_state = RAIL_RF_STATE_TX_ACTIVE; /* 0x05 */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);

    mock_radio_state = RAIL_RF_STATE_TX; /* 0x04 */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);

    printf("[PASS] test_h_p0_2_radio_state_bitmask_idle_rx_tx\n");
}

static void test_i_p0_3_rx_time_frame_end_adjustment(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    mock_time_us = 50000u;
    mock_rx_isr_latency_us = 20u;
    mock_rx_time_frame_end_offset_us = 416u;
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x77u;
    mock_rx_pkt_buf[4] = 0xAAu;
    mock_rx_pkt_buf[5] = 0xBBu;
    mock_rx_pkt_len = 6u;

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);

    assert(mock_get_rx_time_frame_end_calls == 1);
    assert(mock_get_rx_time_frame_end_last_total_bytes == 6u);
    assert(cb_rx_received_calls == 1);
    /* GetRxPacketDetailsAlt returned (50000 - 20 - 416 = 49564), GetRxTimeFrameEndAlt
     * added +416 -> 49980 (distinct from both raw sync 49564 and now_us fallback 50000). */
    assert(cb_rx_last_end_us == 49980ULL);

    /* Error fallback: if GetRxTimeFrameEndAlt fails, shim must fall back to rail_hal_now_us(). */
    mock_rx_time_frame_end_ret = RAIL_STATUS_INVALID_STATE;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_get_rx_time_frame_end_calls == 2);
    assert(cb_rx_received_calls == 2);
    assert(cb_rx_last_end_us == 50000ULL);

    printf("[PASS] test_i_p0_3_rx_time_frame_end_adjustment\n");
}

static void test_j_p1_1_csma_clamping_and_wraparound(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };

    /* Case 1: max_backoffs=255 (uint8_t wraparound!), min_be=0/max_be=4 -> tries=15, min_be=1, max_be=4. */
    const rail_hal_csma_t c1 = { .max_backoffs = 255u, .min_be = 0u, .max_be = 4u, .cca_enabled = true };
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &c1) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaTries == RAIL_MAX_LBT_TRIES);
    assert(mock_last_csma_cfg.csmaMinBoExp == 1u);
    assert(mock_last_csma_cfg.csmaMaxBoExp == 4u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* Case 2: max_be=12 clamped to 8, min_be=10 clamped to 8, max_backoffs=0 -> tries=1. */
    const rail_hal_csma_t c2 = { .max_backoffs = 0u, .min_be = 10u, .max_be = 12u, .cca_enabled = true };
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &c2) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaTries == 1u);
    assert(mock_last_csma_cfg.csmaMaxBoExp == RAIL_MAX_CSMA_EXPONENT);
    assert(mock_last_csma_cfg.csmaMinBoExp == RAIL_MAX_CSMA_EXPONENT);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* Case 3: min_be=0, max_be=0 stays 0/0 (fixed zero backoff). */
    const rail_hal_csma_t c3 = { .max_backoffs = 3u, .min_be = 0u, .max_be = 0u, .cca_enabled = true };
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &c3) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaTries == 4u);
    assert(mock_last_csma_cfg.csmaMinBoExp == 0u);
    assert(mock_last_csma_cfg.csmaMaxBoExp == 0u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* Case 4: max_backoffs=5 with max_be=6 clamps to max_backoffs=4 (csmaTries=5)
     * so 5-try widened CSMA stays strictly inside RAIL_HAL_HOST_TX_WATCHDOG_US (95 ms). */
    const rail_hal_csma_t c4 = { .max_backoffs = 5u, .min_be = 4u, .max_be = 6u, .cca_enabled = true };
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &c4) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaTries == 5u);
    assert(mock_last_csma_cfg.csmaMinBoExp == 4u);
    assert(mock_last_csma_cfg.csmaMaxBoExp == 6u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* Case 5: max_backoffs=10 with min_be=3, max_be=5 allows 10 tries via exact sum
     * (2368 + 4928 + 8*10048 + 5000 = 92.68 ms <= 95 ms; 11 tries = 102.73 ms > 95 ms). */
    const rail_hal_csma_t c5 = { .max_backoffs = 10u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &c5) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaTries == 10u);
    assert(mock_last_csma_cfg.csmaMinBoExp == 3u);
    assert(mock_last_csma_cfg.csmaMaxBoExp == 5u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    printf("[PASS] test_j_p1_1_csma_clamping_and_wraparound\n");
}

static void test_k_p2_newest_peek_spurious_tx_and_null_short_frames(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    /* P2-1a: BCMATCH uses RAIL_GetRxIncomingPacketInfo (not RAIL_PeekRxPacket). */
    mock_rx_fifo_avail = 6u;
    mock_peek_buf[0] = 10u;
    mock_peek_buf[1] = 0x41u;
    mock_peek_buf[2] = 0x88u;
    mock_peek_buf[3] = 0x09u;
    mock_peek_len = 6u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(mock_get_rx_incoming_calls == 1);
    assert(mock_peek_rx_packet_calls == 0);

    /* P2-1b: Spurious TX completion events when neither flag is set must be ignored. */
    assert(g_ack_tx_in_flight == false && g_host_tx_in_flight == false);
    assert(g_tx_poll_state == RAIL_HAL_TX_IN_FLIGHT);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_tx_poll_state == RAIL_HAL_TX_IN_FLIGHT);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_CHANNEL_BUSY);
    assert(g_tx_poll_state == RAIL_HAL_TX_IN_FLIGHT);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_tx_poll_state == RAIL_HAL_TX_IN_FLIGHT);

    /* P2-2: NULL / short (< 3 bytes) frames rejected in all 3 TX functions. */
    const uint8_t short_frame[2] = { 0x01u, 0x02u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    uint64_t now = rail_hal_now_us();

    assert(rail_hal_transmit_immediate(NULL, 5u) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(rail_hal_transmit_immediate(short_frame, 2u) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(rail_hal_transmit_at(now + 192u, NULL, 5u) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(rail_hal_transmit_at(now + 192u, short_frame, 2u) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(rail_hal_transmit_with_cca(false, 0u, NULL, 5u, &csma) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(rail_hal_transmit_with_cca(false, 0u, short_frame, 2u, &csma) == RAIL_HAL_ERR_HARDWARE_FAULT);

    printf("[PASS] test_k_p2_newest_peek_spurious_tx_and_null_short_frames\n");
}

static void test_l_opt_zero_copy_contiguous_vs_wrapped_rx(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    /* Populate a 9-byte PHR+PSDU (PHR=8 + 8 bytes PSDU). */
    const uint8_t pkt[9] = { 8u, 0x61u, 0x88u, 0x33u, 0xCDu, 0xABu, 0x01u, 0xDEu, 0xADu };
    memcpy(mock_rx_pkt_buf, pkt, sizeof(pkt));
    mock_rx_pkt_len = sizeof(pkt);

    /* 1. Contiguous RX FIFO (firstPortionBytes == packetBytes): zero-copy, no RAIL_CopyRxPacket. */
    mock_rx_pkt_first_portion = 0u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_copy_rx_packet_calls == 0);
    assert(cb_rx_received_calls == 1);
    assert(cb_rx_last_len == 8u);
    assert(memcmp(cb_rx_last_psdu, &pkt[1], 8u) == 0);

    /* 2. Wrapped RX FIFO (firstPortionBytes = 4 < 9): falls back to RAIL_CopyRxPacket. */
    memset(cb_rx_last_psdu, 0, sizeof(cb_rx_last_psdu));
    mock_rx_pkt_first_portion = 4u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_copy_rx_packet_calls == 1);
    assert(cb_rx_received_calls == 2);
    assert(cb_rx_last_len == 8u);
    assert(memcmp(cb_rx_last_psdu, &pkt[1], 8u) == 0);

    printf("[PASS] test_l_opt_zero_copy_contiguous_vs_wrapped_rx\n");
}

static void test_m_cal_config_event_and_tx_to_rx_timing(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();

    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);
    assert(mock_config_cal_calls == 1);
    assert(mock_config_cal_last_mask == RAIL_CAL_ALL);
    assert(mock_calibrate_calls == 1); /* Boot calibration while IDLE */
    assert(mock_last_154_cfg.timings.txToRx == 182u);
    assert((mock_last_events_enabled & RAIL_EVENT_CAL_NEEDED) != 0u);
    assert(g_cal_needed == false);
    int rx_starts_after_init = mock_start_rx_calls;

    /* RAIL_EVENT_CAL_NEEDED in ISR must ONLY set g_cal_needed, NOT call RAIL_Calibrate. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    assert(g_cal_needed == true);
    assert(mock_calibrate_calls == 1);

    /* While host TX is in flight, rail_hal_poll_tx_complete() must defer calibration. */
    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 1);
    assert(g_cal_needed == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_host_tx_in_flight == false);

    /* While radio hardware state has RAIL_RF_STATE_TX bit set, defer calibration. */
    mock_radio_state = RAIL_RF_STATE_TX_ACTIVE;
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);
    assert(mock_calibrate_calls == 1);
    assert(g_cal_needed == true);

    /* While a frame is actively on air (g_rx_in_progress == true), defer calibration! */
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 1);
    assert(g_cal_needed == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_ABORTED);
    assert(g_rx_in_progress == false);

    /* While allow_cal == false (pending ACK wait), defer calibration even when idle in RX! */
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 1);
    assert(g_cal_needed == true);

    /* Fast non-blocking rail_hal_poll_tx_complete() must NEVER run calibration. */
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 1);
    assert(g_cal_needed == true);

    /* When idle in RX (RAIL_RF_STATE_RX_ACTIVE && !g_rx_in_progress) and RAIL_Calibrate
     * returns error, keep g_cal_needed=true for retry and still restore RX after RAIL_Idle(). */
    mock_calibrate_ret = RAIL_STATUS_INVALID_STATE;
    int idle_before = mock_idle_calls;
    rail_hal_service_calibration(true);
    assert(mock_idle_calls == idle_before + 1 && mock_last_idle_mode == RAIL_IDLE);
    assert(mock_calibrate_calls == 2);
    assert(g_cal_needed == true);
    assert(mock_start_rx_calls == rx_starts_after_init + 1);

    /* Immediate call within 1 s retry backoff must NOT tight-loop RAIL_Idle/RAIL_Calibrate. */
    mock_calibrate_ret = RAIL_STATUS_NO_ERROR;
    rail_hal_service_calibration(true);
    assert(mock_calibrate_calls == 2);
    assert(g_cal_needed == true);

    /* After 1,000,000 us retry backoff, RAIL_Calibrate retries, succeeds, and clears g_cal_needed. */
    mock_time_us += 1000000u;
    rail_hal_service_calibration(true);
    assert(mock_calibrate_calls == 3);
    assert(mock_calibrate_last_values == NULL);
    assert(mock_calibrate_last_force == RAIL_CAL_ALL_PENDING);
    assert(g_cal_needed == false);
    assert(mock_start_rx_calls == rx_starts_after_init + 2);

    /* Subsequent call does not re-run calibration (and hits lock-free fast-path). */
    rail_hal_service_calibration(true);
    assert(mock_calibrate_calls == 3);
    assert(mock_atomic_depth == 0);

    /* Failure in RAIL_ConfigCal must fail init. */
    reset_mocks();
    mock_config_cal_ret = RAIL_STATUS_INVALID_PARAMETER;
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(mock_config_cal_calls == 1);

    printf("[PASS] test_m_cal_config_event_and_tx_to_rx_timing\n");
}

static void test_n_radioaes_ecb_encrypt_blocks(void)
{
    reset_mocks();
    const uint8_t key[16] = {
        0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u,
        0x88u, 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu
    };
    uint8_t blocks[48];
    for (size_t i = 0u; i < sizeof(blocks); i++) {
        blocks[i] = (uint8_t)i;
    }

    assert(efr32_cryptoacc_aes128_ecb_encrypt_blocks(key, blocks, 3u) == RAIL_HAL_OK);
    assert(mock_aes_ecb_radio_calls == 3);
    assert(mock_aes_ecb_radio_last_encrypt == true);
    assert(mock_aes_ecb_radio_last_keybits == 128u);
    /* Verify in-place mock XOR transformation across all 3 blocks. */
    for (size_t b = 0u; b < 3u; b++) {
        for (size_t j = 0u; j < 16u; j++) {
            assert(blocks[b * 16u + j] == (uint8_t)((b * 16u + j) ^ key[j]));
        }
    }

    /* Mid-loop RADIOAES error must abort and return RAIL_HAL_ERR_HARDWARE_FAULT. */
    reset_mocks();
    mock_aes_ecb_radio_fail_on_call = 2;
    assert(efr32_cryptoacc_aes128_ecb_encrypt_blocks(key, blocks, 3u) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(mock_aes_ecb_radio_calls == 2);

    /* NULL / zero-block guards. */
    assert(efr32_cryptoacc_aes128_ecb_encrypt_blocks(NULL, blocks, 1u) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(efr32_cryptoacc_aes128_ecb_encrypt_blocks(key, NULL, 1u) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(efr32_cryptoacc_aes128_ecb_encrypt_blocks(key, blocks, 0u) == RAIL_HAL_ERR_HARDWARE_FAULT);

    printf("[PASS] test_n_radioaes_ecb_encrypt_blocks\n");
}

static void test_o_config_events_failure_returns_hardware_fault(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();

    mock_config_events_ret = RAIL_STATUS_INVALID_PARAMETER;
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_o_config_events_failure_returns_hardware_fault\n");
}

static void test_p_sched_error_maps_to_tx_deadline_missed(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    const rail_hal_csma_t nocca = { .max_backoffs = 0u, .min_be = 0u, .max_be = 0u, .cca_enabled = false };
    uint64_t now = rail_hal_now_us();

    /* Non-ACK RAIL_StartScheduledTx returning RAIL_STATUS_SCHED_ERROR -> TX_DEADLINE_MISSED, in-flight flags false. */
    mock_start_sched_tx_ret = RAIL_STATUS_SCHED_ERROR;
    assert(rail_hal_transmit_with_cca(true, now + 192u, frame, sizeof(frame), &nocca)
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(g_ack_tx_in_flight == false);
    assert(g_host_tx_in_flight == false);
    assert(mock_atomic_depth == 0);

    /* ACK TX RAIL_StartScheduledTx returning RAIL_STATUS_SCHED_ERROR within 300 us grace -> immediate fallback. */
    int start_tx_before = mock_start_tx_calls;
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(mock_start_tx_calls == start_tx_before + 1);
    assert(g_ack_tx_in_flight == true);
    assert(g_host_tx_in_flight == false);
    assert(mock_atomic_depth == 0);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);

    /* RAIL_StartScheduledCcaCsmaTx returning RAIL_STATUS_SCHED_ERROR -> TX_DEADLINE_MISSED, in-flight flags false. */
    mock_start_sched_csma_tx_ret = RAIL_STATUS_SCHED_ERROR;
    assert(rail_hal_transmit_with_cca(true, now + 500u, frame, sizeof(frame), &csma)
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(g_ack_tx_in_flight == false);
    assert(g_host_tx_in_flight == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_p_sched_error_maps_to_tx_deadline_missed\n");
}

static void test_q_32bit_rail_time_wraparound(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    /* Advance to just before 32-bit wraparound (0xFFFFFFF0). */
    mock_time_us = 0xFFFFFFF0u;
    uint64_t t1 = rail_hal_now_us();
    assert(t1 == 0x00000000FFFFFFF0ULL);

    /* Wrap across 2^32 boundary to 0x00000020. */
    mock_time_us = 0x00000020u;
    uint64_t t2 = rail_hal_now_us();
    assert(t2 == 0x0000000100000020ULL);
    assert(t2 - t1 == 0x30ULL);

    /* Historical timestamp from just BEFORE the wrap (0xFFFFFFF8) must extend into the previous epoch. */
    uint64_t hist_before = extend_historical_rail_time_us(0xFFFFFFF8u);
    assert(hist_before == 0x00000000FFFFFFF8ULL);
    assert(t2 - hist_before == 0x28ULL);

    /* Historical timestamp from AFTER the wrap (0x00000010) must stay in the current epoch. */
    uint64_t hist_after = extend_historical_rail_time_us(0x00000010u);
    assert(hist_after == 0x0000000100000010ULL);
    assert(t2 - hist_after == 0x10ULL);

    /* Also verify SYNC1_DETECT underflow guard when now < 160 us. */
    reset_mocks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);
    mock_time_us = 100u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_start_us == 0ULL);

    printf("[PASS] test_q_32bit_rail_time_wraparound\n");
}

static void test_r_bcmatch_incoming_wrapped_and_2stage_extended(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    /* Stage 0: Extended Dst (mode=3) + Extended Src (mode=3) + PAN compress + SecEnabled
     * FCF = 0x2000 (v2015) | 0x0040 (pan_compress) | 0x0008 (sec) | 0x0C00 (dst=3) | 0xC000 (src=3)
     *     = 0xEC49 (Data frame) -> IEEE 802.15.4-2015 Table 7-2 omits Dst PAN:
     *       needed = 2 + 1 + 8 + 8 + 6 = 25 B (threshold = 26 B, saves 2 B / 64 us). */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_bcmatch_stage == 0u);
    mock_peek_buf[0] = 45u; /* PHR = 45 B (> 25 + 2) */
    mock_peek_buf[1] = 0x49u;
    mock_peek_buf[2] = 0xECu;
    for (uint8_t i = 3u; i < 28u; i++) {
        mock_peek_buf[i] = (uint8_t)(0x30u + i);
    }
    mock_peek_len = 19u;
    mock_peek_first_portion = 7u; /* Wrapped RX FIFO! */

    /* Stage 0 fires at 19 B: must NOT fire on_header_prefix yet, must re-arm to 26 B. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(cb_header_prefix_calls == 0);
    assert(g_bcmatch_stage == 1u);
    assert(g_bcmatch_fired == false);
    assert(mock_set_rx_fifo_threshold_last == 26u);

    /* Stage 1 fires at 26 B (still wrapped): disarms threshold & delivers 25-byte prefix. */
    mock_peek_len = 26u;
    mock_peek_first_portion = 11u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(cb_header_prefix_calls == 1);
    assert(g_bcmatch_fired == true);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);
    assert(cb_header_prefix_last_phr == 45u);
    assert(cb_header_prefix_last_len == 25u);
    assert(cb_header_prefix_last[0] == 0x49u && cb_header_prefix_last[24] == (uint8_t)(0x30u + 25u));

    /* EOF resets g_bcmatch_stage back to 0. */
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_len = 6u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(g_bcmatch_stage == 0u);

    /* Also verify v2015 (Ext, Ext, pan_compress=0) keeps Dst PAN -> needed = 27 B (threshold = 28 B). */
    cb_rx_frame_start_calls = 0;
    cb_header_prefix_calls = 0;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    mock_peek_buf[0] = 45u;
    mock_peek_buf[1] = 0x09u; /* pan_compress = 0, sec = 1, Data */
    mock_peek_buf[2] = 0xECu; /* v2015, dst=3, src=3 */
    mock_peek_len = 19u;
    mock_peek_first_portion = 0u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(cb_header_prefix_calls == 0);
    assert(g_bcmatch_stage == 1u);
    assert(mock_set_rx_fifo_threshold_last == 28u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_ABORTED);
    assert(g_bcmatch_stage == 0u);

    printf("[PASS] test_r_bcmatch_incoming_wrapped_and_2stage_extended\n");
}

static void test_s_ack_abort_tx_and_csma_preemption(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    uint64_t now = rail_hal_now_us();

    /* 1. Found on real ZBT-2 hardware (2026-12-05): Defer unscheduled CSMA host TX
     *    while an incoming packet is actively on air (SYNC1..EOF) so we never fail
     *    CCA against an incoming frame or block its 192 us Enh-Ack. */
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(g_host_tx_in_flight == false);
    /* Once RX completes (or aborts), unscheduled CSMA TX proceeds normally. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_ABORTED);

    /* 1b. Start a host CSMA TX once RX finishes (radio in RAIL_RF_STATE_TX = backoff, NOT TX_ACTIVE). */
    mock_radio_state = RAIL_RF_STATE_RX;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    mock_radio_state = RAIL_RF_STATE_TX;

    /* 2. EXP-01 (a): is_ack_tx preempts paused CSMA host TX (not TX_ACTIVE) via
     *    RAIL_StopTx(ACTIVE | PENDING), marks RAIL_HAL_TX_COMPLETE_PREEMPTED,
     *    and swallows the deferred RAIL_EVENT_TX_ABORTED without clearing g_ack_tx_in_flight. */
    int idle_before = mock_idle_calls;
    int stop_before = mock_stop_tx_calls;
    mock_stop_tx_modes_seen = 0u;
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(mock_idle_calls == idle_before);
    assert(mock_stop_tx_calls == stop_before + 2);
    assert(mock_stop_tx_modes_seen == (RAIL_STOP_MODE_ACTIVE | RAIL_STOP_MODE_PENDING));
    assert(mock_last_stop_tx_mode == RAIL_STOP_MODE_PENDING);
    assert(g_host_tx_in_flight == false);
    assert(g_ack_tx_in_flight == true);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    assert(g_tx_poll_state == RAIL_HAL_TX_COMPLETE_PREEMPTED);

    /* Deferred TX_ABORTED from preempted CSMA TX must be swallowed cleanly. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_ack_tx_in_flight == true);
    assert(g_tx_poll_state == RAIL_HAL_TX_COMPLETE_PREEMPTED);

    /* ACK finishes -> poll reports RAIL_HAL_TX_COMPLETE_PREEMPTED for the host TX. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_PREEMPTED);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);

    /* 2a. EXP-01 (b): g_rx_in_progress must be cleared BEFORE on_frame_received runs. */
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x42u;
    mock_rx_pkt_buf[4] = 0xAAu;
    mock_rx_pkt_buf[5] = 0xBBu;
    mock_rx_pkt_len = 6u;
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;
    cb_rx_in_progress_inside_cb = true;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(cb_rx_in_progress_inside_cb == false);
    assert(g_rx_in_progress == false);

    /* 2b. EXP-01 (c): Late-ACK immediate fallback inside start_scheduled_tx on
     *     RAIL_STATUS_SCHED_ERROR sets g_ack_tx_in_flight = true without touching g_host_tx_in_flight. */
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_start_sched_tx_ret = RAIL_STATUS_SCHED_ERROR;
    int start_tx_before = mock_start_tx_calls;
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(mock_start_tx_calls == start_tx_before + 1);
    assert(g_ack_tx_in_flight == true);
    assert(g_host_tx_in_flight == false);
    assert(g_tx_poll_state == RAIL_HAL_TX_IN_FLIGHT);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);
    mock_start_sched_tx_ret = RAIL_STATUS_NO_ERROR;

    /* 2c. EXP-04 (d): RAIL_Calibrate executes when mock_radio_state == RAIL_RF_STATE_RX_ACTIVE
     *     and !g_rx_in_progress! */
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    assert(g_rx_in_progress == false);
    int cal_before = mock_calibrate_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    assert(g_cal_needed == true);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == cal_before);
    rail_hal_service_calibration(true);
    assert(mock_calibrate_calls == cal_before + 1);
    assert(g_cal_needed == false);

    /* 2d. ACK TX when radio is in RX (no host TX pending) keeps RF synth locked
     *     (ZERO RAIL_Idle calls!) and uses POSTPONE_TX (never ABORT_TX). */
    mock_radio_state = RAIL_RF_STATE_RX;
    idle_before = mock_idle_calls;
    assert(rail_hal_transmit_at(now + 400u, frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(mock_idle_calls == idle_before);
    assert(mock_last_sched_tx_cfg.txDuringRx == RAIL_SCHEDULED_TX_DURING_RX_POSTPONE_TX);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);

    /* 2e. Anti-wedge 95 ms host TX watchdog recovers cleanly before 110 ms RCP deadline. */
    mock_radio_state = RAIL_RF_STATE_RX;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    mock_time_us += 96000u;
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_FAULT);
    assert(g_host_tx_in_flight == false);

    /* 3. Non-ACK scheduled TX (cca_enabled = false, has_tx_time = true) still uses POSTPONE_TX. */
    now = rail_hal_now_us();
    mock_radio_state = RAIL_RF_STATE_RX;
    const rail_hal_csma_t nocca = { .max_backoffs = 0u, .min_be = 0u, .max_be = 0u, .cca_enabled = false };
    assert(rail_hal_transmit_with_cca(true, now + 500u, frame, sizeof(frame), &nocca) == RAIL_HAL_OK);
    assert(mock_last_sched_tx_cfg.txDuringRx == RAIL_SCHEDULED_TX_DURING_RX_POSTPONE_TX);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    printf("[PASS] test_s_ack_abort_tx_and_csma_preemption\n");
}

static void test_t_single_cca_scheduled_tx_rssi_and_abort_tx(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    uint64_t now = rail_hal_now_us();

    /* Custom CCA threshold propagated to SINGLE_CCA scheduled TX and rail_hal_cca_clear(). */
    rail_hal_set_cca_threshold(-68);
    mock_rssi_qdbm = -276; /* -69 dBm < -68 dBm -> clear */
    assert(rail_hal_cca_clear() == true);
    mock_rssi_qdbm = -272; /* -68 dBm == -68 dBm -> busy */
    assert(rail_hal_cca_clear() == false);

    /* Scheduled TX with CCA uses SINGLE_CCA (minBe=0, maxBe=0, tries=1, ccaDuration=128). */
    assert(rail_hal_transmit_with_cca(true, now + 500u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaMinBoExp == 0u);
    assert(mock_last_csma_cfg.csmaMaxBoExp == 0u);
    assert(mock_last_csma_cfg.csmaTries == 1u);
    assert(mock_last_csma_cfg.ccaThreshold == -68);
    assert(mock_last_csma_cfg.ccaDuration == 128u);

    /* rail_hal_abort_tx() calls split RAIL_StopTx(ACTIVE) + RAIL_StopTx(PENDING) and clears host TX state. */
    assert(g_host_tx_in_flight == true);
    rail_hal_abort_tx();
    assert(mock_stop_tx_calls == 2);
    assert(mock_stop_tx_modes_seen == (RAIL_STOP_MODE_ACTIVE | RAIL_STOP_MODE_PENDING));
    assert(g_host_tx_in_flight == false);
    assert(g_tx_poll_state == RAIL_HAL_TX_IN_FLIGHT);

    /* rail_hal_get_rssi_dbm() defaults to -95 before any valid sample and is lock-free
     * (0 RAIL_GetRssi calls); rail_hal_refresh_ambient_rssi() converts quarter-dBm in
     * thread mode and preserves the last valid reading on subsequent RAIL_RSSI_INVALID. */
    mock_rssi_qdbm = RAIL_RSSI_INVALID;
    rail_hal_refresh_ambient_rssi();
    assert(rail_hal_get_rssi_dbm() == -95);
    mock_rssi_qdbm = -324; /* -81 dBm */
    rail_hal_refresh_ambient_rssi();
    assert(rail_hal_get_rssi_dbm() == -81);
    mock_rssi_qdbm = RAIL_RSSI_INVALID;
    rail_hal_refresh_ambient_rssi();
    assert(rail_hal_get_rssi_dbm() == -81);

    printf("[PASS] test_t_single_cca_scheduled_tx_rssi_and_abort_tx\n");
}

static void test_u_radioaes_mask_warmup_and_single_tx_fifo_write(void)
{
    /* Found on real ZBT-2 hardware (2026-12-05):
     * 1. rail_hal_init() must warm up RADIOAES once in thread mode via
     *    sli_aes_crypt_ecb_radio so sli_radioaes_mask != 0 before any ISR fires.
     * 2. load_tx_fifo() must merge PHR + body into a single RAIL_WriteTxFifo call. */
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);
    assert(mock_aes_ecb_radio_calls == 1);
    assert(mock_aes_ecb_radio_last_encrypt == true);
    assert(mock_aes_ecb_radio_last_keybits == 128u);

    const uint8_t ack[5] = { 0x02u, 0x00u, 0x42u, 0x00u, 0x00u };
    int before_writes = mock_write_tx_fifo_calls;
    uint64_t now = rail_hal_now_us();
    assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(mock_write_tx_fifo_calls == before_writes + 1);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_u_radioaes_mask_warmup_and_single_tx_fifo_write\n");
}

static void test_v_nvic_flattening_starves_csma_until_65ms_watchdog_fault(void)
{
    /* SIM-02: Prove rail_hal_init() never flattens RAIL internal IRQs (FRC_PRI..AGC),
     * only sets LDMA/EUSART0=4; and fault-injecting flattened RAIL IRQs starves
     * CSMA/PROTIMER during RX bursts until the 65 ms host TX watchdog fires COMPLETE_FAULT. */
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 8) == RAIL_HAL_OK);

    /* 1. Verify rail_hal_init() never touched any RAIL internal IRQ (FRC_PRI_IRQn..AGC_IRQn). */
    for (int irq = (int)FRC_PRI_IRQn; irq <= (int)AGC_IRQn; irq++) {
        assert(mock_irq_set_count[irq] == 0);
    }
    assert(mock_irq_set_total_calls == 3);
    assert(mock_irq_set_count[LDMA_IRQn] == 1 && mock_irq_priority[LDMA_IRQn] == 4u);
    assert(mock_irq_set_count[EUSART0_RX_IRQn] == 1 && mock_irq_priority[EUSART0_RX_IRQn] == 4u);
    assert(mock_irq_set_count[EUSART0_TX_IRQn] == 1 && mock_irq_priority[EUSART0_TX_IRQn] == 4u);
    assert(mock_nvic_rail_hierarchy_intact() == true);

    /* 2. Fault-inject flattened RAIL IRQs (all set to priority 2 -> no preemption). */
    for (int irq = (int)FRC_PRI_IRQn; irq <= (int)AGC_IRQn; irq++) {
        sl_interrupt_manager_set_irq_priority((IRQn_Type)irq, 2u);
    }
    assert(mock_nvic_rail_hierarchy_intact() == false);

    mock_csma_sim_enabled = true;
    mock_csma_backoff_us = 1280u;
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x11u;
    mock_rx_pkt_buf[4] = 0xAAu;
    mock_rx_pkt_buf[5] = 0xBBu;
    mock_rx_pkt_len = 6u;

    const uint8_t frame[5] = { 0x61u, 0x88u, 0x01u, 0x11u, 0x22u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    assert(mock_csma_pending == true);

    /* Simulate 95 ms of continuous RX bursts starving CSMA/PROTIMER. */
    for (int ms = 0; ms < 95; ms++) {
        mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
        mock_sim_advance_and_deliver(500u, true);
        mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
        mock_sim_advance_and_deliver(500u, true);
        /* Even at exact 95000 us boundary (ms == 94), now == deadline (not >), still IN_FLIGHT. */
        assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);
    }
    assert(mock_csma_starved_by_nvic == true);
    assert(mock_csma_completed_ok == 0);
    assert(g_host_tx_in_flight == true);

    /* Advancing 1 us past 95000 us triggers the 95 ms host TX watchdog -> COMPLETE_FAULT. */
    mock_sim_advance_and_deliver(1u, true);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_FAULT);
    assert(g_host_tx_in_flight == false);
    assert(mock_csma_pending == false);
    assert(mock_stop_tx_calls == 2);
    assert(mock_stop_tx_modes_seen == (RAIL_STOP_MODE_ACTIVE | RAIL_STOP_MODE_PENDING));
    assert(mock_last_stop_tx_mode == RAIL_STOP_MODE_PENDING);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_v_nvic_flattening_starves_csma_until_65ms_watchdog_fault\n");
}

static void test_w_250_back_to_back_tx_rx_bursts_zero_watchdog_zero_flattening(void)
{
    /* SIM-02: 250 back-to-back CSMA TX + overlapping RX bursts + scheduled ACKs with
     * intact NVIC hierarchy -> 250/250 OK, 0 watchdog faults, 0 RAIL IRQ flattening. */
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 8) == RAIL_HAL_OK);
    assert(mock_nvic_rail_hierarchy_intact() == true);
    assert(mock_irq_set_total_calls == 3);

    mock_csma_sim_enabled = true;
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x55u;
    mock_rx_pkt_buf[4] = 0xAAu;
    mock_rx_pkt_buf[5] = 0xBBu;
    mock_rx_pkt_len = 6u;

    const uint8_t frame[5] = { 0x61u, 0x88u, 0x02u, 0x33u, 0x44u };
    const uint8_t ack[5] = { 0x02u, 0x00u, 0x55u, 0x00u, 0x00u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    int ok_count = 0;
    int watchdog_faults = 0;

    for (int i = 0; i < 250; i++) {
        /* Vary CSMA backoff across 640..3200 us while overlapping RX bursts run. */
        mock_csma_backoff_us = (uint32_t)(640u + ((uint32_t)(i % 9) * 320u));
        mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
        assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
        assert(g_host_tx_in_flight == true);

        /* Overlapping RX burst while CSMA TX is in backoff. */
        mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
        mock_sim_advance_and_deliver(320u, true);
        mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);

        /* Advance past CSMA backoff; intact NVIC allows PROTIMER/FRC_PRI preemption. */
        mock_sim_advance_and_deliver(mock_csma_backoff_us, true);
        rail_hal_tx_poll_t poll = rail_hal_poll_tx_complete();
        if (poll == RAIL_HAL_TX_COMPLETE_OK) {
            ok_count++;
        } else if (poll == RAIL_HAL_TX_COMPLETE_FAULT) {
            watchdog_faults++;
        } else {
            assert(0 && "Unexpected TX poll state during 250-burst stress loop");
        }
        assert(g_host_tx_in_flight == false);

        /* Follow with an RX frame + 192 us scheduled ACK TX. */
        mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
        mock_sim_advance_and_deliver(200u, false);
        mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
        uint64_t now = rail_hal_now_us();
        assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
        assert(g_ack_tx_in_flight == true);
        mock_sim_advance_and_deliver(220u, false);
        mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
        assert(g_ack_tx_in_flight == false);
    }

    assert(ok_count == 250);
    assert(mock_csma_completed_ok == 250);
    assert(watchdog_faults == 0);
    assert(mock_stop_tx_calls == 0);
    assert(mock_nvic_rail_hierarchy_intact() == true);
    assert(mock_irq_set_total_calls == 3);
    for (int irq = (int)FRC_PRI_IRQn; irq <= (int)AGC_IRQn; irq++) {
        assert(mock_irq_set_count[irq] == 0);
    }
    assert(g_host_tx_in_flight == false);
    assert(g_ack_tx_in_flight == false);
    assert(g_rx_in_progress == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_w_250_back_to_back_tx_rx_bursts_zero_watchdog_zero_flattening\n");
}

static void test_x_cca_rssi_rx_deferral_5ms_and_256_cycles(void)
{
    /* SIM-08: Verify default RSSI CCA mode, STORE_CRC-only (no FAST_RX2RX) across
     * channel hops, exact 5 ms g_rx_in_progress watchdog boundary (5000 vs 5001 us),
     * all 4 RX termination events, exact 65 ms host TX watchdog boundary (< 80 ms
     * ASYNC_TX_PRE_CSMA_DEADLINE_US), and 256 mixed RX/TX cycles with zero stuck flags
     * or config drift. */
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 8) == RAIL_HAL_OK);

    /* 1. Default RSSI CCA mode (never overridden) & STORE_CRC-only (no FAST_RX2RX). */
    assert(mock_config_cca_mode_calls == 0);
    assert(mock_config_rx_options_calls == 1);
    assert(mock_last_rx_options_mask == RAIL_RX_OPTION_STORE_CRC);
    assert(mock_last_rx_options_val == RAIL_RX_OPTION_STORE_CRC);
    assert((mock_last_rx_options_val & RAIL_RX_OPTION_FAST_RX2RX) == 0u);

    /* Hop across all 16 IEEE 802.15.4 channels (11..26) -> zero config drift. */
    for (uint8_t ch = 11u; ch <= 26u; ch++) {
        rail_hal_set_channel(ch);
    }
    assert(mock_config_cca_mode_calls == 0);
    assert(mock_config_rx_options_calls == 1);
    assert(mock_last_rx_options_val == RAIL_RX_OPTION_STORE_CRC);

    const uint8_t frame[5] = { 0x61u, 0x88u, 0x03u, 0x55u, 0x66u };
    const uint8_t ack[5] = { 0x02u, 0x00u, 0x03u, 0x00u, 0x00u };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x03u;
    mock_rx_pkt_buf[4] = 0xAAu;
    mock_rx_pkt_buf[5] = 0xBBu;
    mock_rx_pkt_len = 6u;

    /* 2. Exact 5 ms g_rx_in_progress watchdog boundary: 5000 us stays BUSY, 5001 us auto-clears. */
    assert(RAIL_HAL_RX_IN_PROGRESS_WATCHDOG_US == 5000ULL);

    /* 2a. Unscheduled CSMA TX boundary check. */
    mock_time_us = 20000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    assert(g_rx_start_us == 19840ULL);

    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5000ULL);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(g_rx_in_progress == true);

    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5001ULL);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_rx_in_progress == false);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);

    /* 2b. Immediate TX boundary check (5000 vs 5001 us). */
    mock_time_us = 40000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);

    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5000ULL);
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(g_rx_in_progress == true);

    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5001ULL);
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(g_rx_in_progress == false);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);

    /* 3. All 4 RX termination events clear g_rx_in_progress and unblock deferred TX. */
    const RAIL_Events_t rx_term_events[4] = {
        RAIL_EVENT_RX_PACKET_RECEIVED,
        RAIL_EVENT_RX_PACKET_ABORTED,
        RAIL_EVENT_RX_FRAME_ERROR,
        RAIL_EVENT_RX_FIFO_OVERFLOW,
    };
    for (int e = 0; e < 4; e++) {
        mock_time_us += 1000u;
        mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
        assert(g_rx_in_progress == true);
        assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);
        mock_registered_cb(g_rail_handle, rx_term_events[e]);
        assert(g_rx_in_progress == false);
        assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
        mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
        assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);
    }

    /* 4. Exact 95 ms host TX watchdog boundary (< 110 ms ASYNC_TX_PRE_CSMA_DEADLINE_US). */
    assert(RAIL_HAL_HOST_TX_WATCHDOG_US == 95000ULL);
    assert(RAIL_HAL_HOST_TX_WATCHDOG_US < 110000ULL);
    mock_time_us = 100000u;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    mock_time_us = 100000u + 95000u;
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_host_tx_in_flight == true);
    mock_time_us = 100000u + 95001u;
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_FAULT);
    assert(g_host_tx_in_flight == false);

    /* 5. 256 mixed RX/TX cycles across channels with zero stuck flags or config drift. */
    for (int i = 0; i < 256; i++) {
        rail_hal_set_channel((uint8_t)(11u + (uint8_t)(i % 16)));
        mock_time_us += 500u;
        mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;

        mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
        assert(g_rx_in_progress == true);
        /* Unscheduled TX must defer while RX is in progress. */
        assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);

        if ((i % 17) == 0) {
            /* Exercise 5 ms stuck-RX watchdog recovery mid-stream. */
            mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5001ULL);
        } else {
            mock_time_us += 250u;
            mock_registered_cb(g_rail_handle, rx_term_events[i % 4]);
            assert(g_rx_in_progress == false);
        }

        if ((i % 3) == 0) {
            assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
            assert(g_rx_in_progress == false);
            mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
            assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);
        } else if ((i % 3) == 1) {
            assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
            assert(g_rx_in_progress == false);
            mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
            assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);
        } else {
            /* Ensure g_rx_in_progress cleared if we took the watchdog path before ACK TX. */
            if (g_rx_in_progress) {
                assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
                mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
                assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);
            }
            uint64_t now = rail_hal_now_us();
            assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
            mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
            assert(g_ack_tx_in_flight == false);
        }
    }

    assert(g_rx_in_progress == false);
    assert(g_host_tx_in_flight == false);
    assert(g_ack_tx_in_flight == false);
    assert(g_bcmatch_fired == false);
    assert(g_bcmatch_stage == 0u);
    assert(mock_config_cca_mode_calls == 0);
    assert(mock_config_rx_options_calls == 1);
    assert(mock_last_rx_options_val == RAIL_RX_OPTION_STORE_CRC);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_x_cca_rssi_rx_deferral_5ms_and_256_cycles\n");
}

static void test_y_diag_counters_preempt_late_fallback_and_rx_watchdog(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 8) == RAIL_HAL_OK);

    /* NULL pointer safety + zeroed initial snapshot. */
    rail_hal_get_diag_counters(NULL);
    rail_hal_diag_counters_t diag = { 99u, 99u, 99u, 99u };
    rail_hal_get_diag_counters(&diag);
    assert(diag.enh_ack_preempt_count == 0u);
    assert(diag.enh_ack_late_fallback_count == 0u);
    assert(diag.rx_watchdog_reset_count == 0u);
    assert(diag.rx_fifo_overflow_count == 0u);

    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    const uint8_t ack[5] = { 0x02, 0x00, 0x01, 0x00, 0x00 };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    /* 1. Enh-Ack preempting a paused CSMA host TX increments enh_ack_preempt_count. */
    mock_time_us = 20000u;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    /* Radio is in RX_ACTIVE (TX_ACTIVE == false) while CSMA is paused -> preemptable. */
    assert(rail_hal_transmit_at(20000u + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_PREEMPTED);

    rail_hal_get_diag_counters(&diag);
    assert(diag.enh_ack_preempt_count == 1u);
    assert(diag.enh_ack_late_fallback_count == 0u);
    assert(diag.rx_watchdog_reset_count == 0u);

    /* 2a. Enh-Ack late immediate fallback via lead-time guard (< 30 us, within 300 us). */
    mock_time_us = 30000u;
    assert(rail_hal_transmit_at(30000u + 10u, ack, sizeof(ack)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    rail_hal_get_diag_counters(&diag);
    assert(diag.enh_ack_late_fallback_count == 1u);

    /* 2b. Enh-Ack late immediate fallback via RAIL_STATUS_SCHED_ERROR (within 300 us). */
    mock_time_us = 40000u;
    mock_start_sched_tx_ret = RAIL_STATUS_SCHED_ERROR;
    assert(rail_hal_transmit_at(40000u + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    mock_start_sched_tx_ret = RAIL_STATUS_NO_ERROR;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    rail_hal_get_diag_counters(&diag);
    assert(diag.enh_ack_late_fallback_count == 2u);

    /* 3a. Stuck-RX watchdog reset in rail_hal_transmit_immediate. */
    mock_time_us = 50000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5001ULL);
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);

    /* 3b. Stuck-RX watchdog reset in rail_hal_transmit_with_cca. */
    mock_time_us = 60000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5001ULL);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);

    /* 3c. Stuck-RX watchdog reset in rail_hal_poll_tx_complete_ex. */
    mock_time_us = 70000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    /* Set g_cal_needed so poll_tx_complete_ex enters the atomic watchdog path. */
    g_cal_needed = true;
    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5001ULL);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_rx_in_progress == false);
    g_cal_needed = false;

    rail_hal_get_diag_counters(&diag);
    assert(diag.enh_ack_preempt_count == 1u);
    assert(diag.enh_ack_late_fallback_count == 2u);
    assert(diag.rx_watchdog_reset_count == 3u);

    /* 4. Re-initializing RAIL resets all diagnostic counters cleanly. */
    assert(rail_hal_init(&cbs, 15u, 8) == RAIL_HAL_OK);
    rail_hal_get_diag_counters(&diag);
    assert(diag.enh_ack_preempt_count == 0u);
    assert(diag.enh_ack_late_fallback_count == 0u);
    assert(diag.rx_watchdog_reset_count == 0u);
    assert(diag.rx_fifo_overflow_count == 0u);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_y_diag_counters_preempt_late_fallback_and_rx_watchdog\n");
}

static void test_z_ack_fallback_320us_ignore_abort_clear_and_rx_watchdog_callback(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 8) == RAIL_HAL_OK);

    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    const uint8_t ack[5] = { 0x02, 0x00, 0x01, 0x00, 0x00 };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    /* 1. 320 us immediate ACK fallback window covers 500 us (> 492 us, up to 511 us). */
    mock_time_us = 20000u;
    assert(rail_hal_transmit_at(20000u - 308u, ack, sizeof(ack)) == RAIL_HAL_OK); /* 192 + 308 = 500 us */
    assert(g_ack_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);
    assert(rail_hal_transmit_at(20000u - 320u, ack, sizeof(ack)) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);

    /* 2. If both RAIL_StartScheduledTx and its immediate RAIL_StartTx fallback fail after
     *    preempting a paused CSMA host TX, g_pending_tx_aborts_to_ignore stays armed (1u)
     *    so the deferred TX_ABORTED from the stopped host TX is still swallowed cleanly. */
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    mock_start_sched_tx_ret = RAIL_STATUS_SCHED_ERROR;
    mock_start_tx_ret = RAIL_STATUS_INVALID_STATE;
    assert(rail_hal_transmit_at(20000u + 192u, ack, sizeof(ack)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(g_ack_tx_in_flight == false);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    assert(g_tx_poll_state == RAIL_HAL_TX_COMPLETE_PREEMPTED);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_PREEMPTED);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    mock_start_sched_tx_ret = RAIL_STATUS_NO_ERROR;
    mock_start_tx_ret = RAIL_STATUS_NO_ERROR;

    /* 3. Stuck-RX 5 ms watchdog in rail_hal_poll_tx_complete_ex(false) runs even when
     *    completely idle (g_cal_needed == false, no TX in flight) and invokes on_rx_abort
     *    OUTSIDE CORE_ENTER_ATOMIC() so Rust RX_IN_PROGRESS cannot wedge. */
    mock_time_us = 40000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    assert(g_cal_needed == false);
    assert(g_host_tx_in_flight == false);
    assert(g_ack_tx_in_flight == false);

    /* At exact 5000 us boundary: fast-path skips atomic, RX stays in progress, no abort callback. */
    int aborts_before = cb_rx_abort_calls;
    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5000ULL);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_rx_in_progress == true);
    assert(cb_rx_abort_calls == aborts_before);

    /* At 5001 us: watchdog resets g_rx_in_progress/BCMATCH and arms deferred abort (no sync callback). */
    mock_time_us = (RAIL_Time_t)(g_rx_start_us + 5001ULL);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_rx_in_progress == false);
    assert(g_bcmatch_fired == false);
    assert(g_bcmatch_stage == 0u);
    assert(g_rx_watchdog_abort_pending == true);
    assert(cb_rx_abort_calls == aborts_before);
    assert(mock_atomic_depth == 0);

    /* Servicing the deferred watchdog invokes on_rx_abort INSIDE atomic (depth == 1)
     * so a newly arriving RX ISR cannot be clobbered between flag clear and callback. */
    rail_hal_service_rx_watchdog();
    assert(g_rx_watchdog_abort_pending == false);
    assert(cb_rx_abort_calls == aborts_before + 1);
    assert(cb_rx_abort_atomic_depth == 1);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_z_ack_fallback_320us_ignore_abort_clear_and_rx_watchdog_callback\n");
}

static void test_aa_abort_tx_ack_guard_in_flight_tx_power_cache_and_hardening(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    const uint8_t ack[5] = { 0x02, 0x00, 0x01, 0x00, 0x00 };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    /* 1. rail_hal_set_tx_power() caches active power and avoids redundant RAIL calls. */
    assert(mock_set_tx_power_dbm_calls == 1);
    rail_hal_set_tx_power(10); /* already 10 dBm -> no-op */
    assert(mock_set_tx_power_dbm_calls == 1);
    rail_hal_set_tx_power(8); /* changed -> updates RAIL */
    assert(mock_set_tx_power_dbm_calls == 2);
    assert(mock_set_tx_power_dbm_last == 80);
    rail_hal_set_tx_power(8); /* cached -> no-op */
    assert(mock_set_tx_power_dbm_calls == 2);

    /* 1b. Regulatory ceiling: +20 dBm clamps to +10 dBm on Ch 15, rolls off to 0 dBm on Ch 26,
     * and restores +10 dBm when returning to Ch 15. */
    rail_hal_set_tx_power(20);
    assert(mock_set_tx_power_dbm_calls == 3);
    assert(mock_set_tx_power_dbm_last == 100);
    rail_hal_set_channel(26u);
    assert(mock_set_tx_power_dbm_calls == 4);
    assert(mock_set_tx_power_dbm_last == 0);
    rail_hal_set_channel(15u);
    assert(mock_set_tx_power_dbm_calls == 5);
    assert(mock_set_tx_power_dbm_last == 100);
    rail_hal_set_tx_power(6);
    assert(mock_set_tx_power_dbm_calls == 6);
    assert(mock_set_tx_power_dbm_last == 60);

    /* 2. rail_hal_is_host_tx_in_flight() tracks host TX lifecycle accurately. */
    assert(rail_hal_is_host_tx_in_flight() == false);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(rail_hal_is_host_tx_in_flight() == true);

    /* 3. rail_hal_abort_tx() stops active host TX and increments g_pending_tx_aborts_to_ignore. */
    int stops_before = mock_stop_tx_calls;
    rail_hal_abort_tx();
    assert(mock_stop_tx_calls == stops_before + 2);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    assert(rail_hal_is_host_tx_in_flight() == false);
    /* Deferred TX_ABORTED from aborted host TX is swallowed cleanly. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_pending_tx_aborts_to_ignore == 0u);

    /* Calling abort_tx() when idle does NOT call RAIL_StopTx. */
    stops_before = mock_stop_tx_calls;
    rail_hal_abort_tx();
    assert(mock_stop_tx_calls == stops_before);

    /* 4. rail_hal_abort_tx() MUST NOT stop RAIL when g_ack_tx_in_flight == true. */
    uint64_t now = rail_hal_now_us();
    assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    assert(rail_hal_is_host_tx_in_flight() == false);
    stops_before = mock_stop_tx_calls;
    rail_hal_abort_tx();
    assert(mock_stop_tx_calls == stops_before);
    assert(g_ack_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);

    /* 5. RAIL_EVENT_RX_FIFO_OVERFLOW defers RX FIFO reset to thread-mode poll and increments diag counter. */
    int resets_before = mock_reset_fifo_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_OVERFLOW);
    assert(mock_reset_fifo_calls == resets_before); /* Deferred out of ISR */
    assert(g_pending_rx_fifo_reset == true);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_reset_fifo_calls == resets_before + 1);
    assert(g_pending_rx_fifo_reset == false);
    rail_hal_diag_counters_t diag;
    rail_hal_get_diag_counters(&diag);
    assert(diag.rx_fifo_overflow_count == 1u);

    /* 6. RAIL_Calibrate() failure backs off for 1,000,000 us (1 s) before retrying. */
    mock_time_us = 100000u;
    mock_calibrate_ret = RAIL_STATUS_INVALID_STATE;
    int cal_before = mock_calibrate_calls;
    int idle_before = mock_idle_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    rail_hal_service_calibration(true);
    assert(mock_calibrate_calls == cal_before + 1);
    assert(mock_idle_calls == idle_before + 1);
    assert(g_cal_needed == true);

    /* Within 1 s backoff: must NOT tight-loop RAIL_Idle() / RAIL_Calibrate(). */
    mock_time_us = 100000u + 500000u;
    rail_hal_service_calibration(true);
    assert(mock_calibrate_calls == cal_before + 1);
    assert(mock_idle_calls == idle_before + 1);

    /* Past 1 s backoff with success: retries once and clears g_cal_needed. */
    mock_calibrate_ret = RAIL_STATUS_NO_ERROR;
    mock_time_us = 100000u + 1000000u;
    rail_hal_service_calibration(true);
    assert(mock_calibrate_calls == cal_before + 2);
    assert(g_cal_needed == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_aa_abort_tx_ack_guard_in_flight_tx_power_cache_and_hardening\n");
}

static void test_ab_blind_e_atomic_rx_watchdog_cal_idle_and_init_power_clamp(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();

    /* 1. Blind-E #3: rail_hal_init() clamps regulatory TX power and stores clamped g_requested_tx_power_dbm. */
    assert(rail_hal_init(&cbs, 15u, 20) == RAIL_HAL_OK);
    assert(mock_set_tx_power_dbm_last == 100); /* clamped to +10 dBm */
    assert(g_active_tx_power_dbm == 10);
    assert(g_requested_tx_power_dbm == 10);
    assert(g_has_requested_tx_power == true);
    /* Switching to Ch 26 immediately rolls off to 0 dBm even without prior rail_hal_set_tx_power(). */
    rail_hal_set_channel(26u);
    assert(mock_set_tx_power_dbm_last == 0);
    assert(g_active_tx_power_dbm == 0);
    /* Initializing directly on Ch 26 clamps immediately to 0 dBm. */
    reset_mocks();
    assert(rail_hal_init(&cbs, 26u, 10) == RAIL_HAL_OK);
    assert(mock_set_tx_power_dbm_last == 0);
    assert(g_active_tx_power_dbm == 0);
    assert(g_requested_tx_power_dbm == 10);

    /* 2. Unified atomic RX watchdog clears BCMATCH + arms deferred abort (no re-entrant callback)
     *    from both rail_hal_transmit_immediate() and rail_hal_transmit_with_cca(). */
    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    mock_time_us = 20000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    g_bcmatch_fired = true;
    g_bcmatch_stage = 2u;
    int aborts_before = cb_rx_abort_calls;
    mock_time_us = 25001u;
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(g_rx_in_progress == false);
    assert(g_bcmatch_fired == false);
    assert(g_bcmatch_stage == 0u);
    assert(g_rx_watchdog_abort_pending == true);
    assert(cb_rx_abort_calls == aborts_before);
    rail_hal_service_rx_watchdog();
    assert(g_rx_watchdog_abort_pending == false);
    assert(cb_rx_abort_calls == aborts_before + 1);
    assert(cb_rx_abort_atomic_depth == 1);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);

    mock_time_us = 40000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    g_bcmatch_fired = true;
    g_bcmatch_stage = 1u;
    aborts_before = cb_rx_abort_calls;
    mock_time_us = 45001u;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_rx_in_progress == false);
    assert(g_bcmatch_fired == false);
    assert(g_bcmatch_stage == 0u);
    assert(g_rx_watchdog_abort_pending == true);
    assert(cb_rx_abort_calls == aborts_before);
    rail_hal_service_rx_watchdog();
    assert(g_rx_watchdog_abort_pending == false);
    assert(cb_rx_abort_calls == aborts_before + 1);
    assert(cb_rx_abort_atomic_depth == 1);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);

    /* 3. Blind-E #2: run_cal invokes RAIL_Idle(handle, RAIL_IDLE, false) INSIDE CORE_ENTER_ATOMIC(),
     *    then waits for IDLE, calibrates, and restores RX. */
    int idle_before = mock_idle_calls;
    int cal_before = mock_calibrate_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    rail_hal_service_calibration(true);
    assert(mock_idle_calls == idle_before + 1);
    assert(mock_last_idle_mode == RAIL_IDLE);
    assert(mock_last_idle_wait == false);
    assert(mock_idle_atomic_depth == 1);
    assert(mock_calibrate_calls == cal_before + 1);
    assert(mock_radio_state == RAIL_RF_STATE_RX_ACTIVE);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ab_blind_e_atomic_rx_watchdog_cal_idle_and_init_power_clamp\n");
}

static void test_ac_round4_deferred_rx_watchdog_bounded_cal_idle_and_tx_abort_filter(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    const uint8_t ack[5] = { 0x02, 0x00, 0x01, 0x00, 0x00 };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    /* 1. Deferred RX watchdog: stale pending flag is cleared if a new RX_SYNC1_DETECT arrives
     *    before rail_hal_service_rx_watchdog(), preventing false abort of the new frame. */
    mock_time_us = 10000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    mock_time_us = 15001u;
    int aborts_before = cb_rx_abort_calls;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_rx_watchdog_abort_pending == true);
    assert(cb_rx_abort_calls == aborts_before);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_watchdog_abort_pending == false);
    rail_hal_service_rx_watchdog();
    assert(cb_rx_abort_calls == aborts_before);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_ABORTED);
    assert(cb_rx_abort_calls == aborts_before + 1);
    assert(g_rx_in_progress == false);

    /* 2. Bounded 2000 us RAIL_RF_STATE_IDLE wait before RAIL_Calibrate (including 32-bit wrap):
     *    when radio stays non-IDLE past 2000 us, shim issues RAIL_Idle(RAIL_IDLE_ABORT, true),
     *    backs off g_cal_retry_after_us, skips RAIL_Calibrate, and resumes RAIL_StartRx. */
    mock_time_us = 0xFFFFFC00u; /* 1024 us before 32-bit wrap */
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_idle_stuck_non_idle = true;
    mock_get_time_auto_increment_us = 500u;
    int idle_before = mock_idle_calls;
    int cal_before = mock_calibrate_calls;
    int rx_before = mock_start_rx_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    mock_idle_stuck_non_idle = false;
    mock_get_time_auto_increment_us = 0u;
    assert(mock_idle_calls == idle_before + 2);
    assert(mock_last_idle_mode == RAIL_IDLE_ABORT);
    assert(mock_last_idle_wait == true);
    assert(mock_calibrate_calls == cal_before); /* skipped! */
    assert(mock_start_rx_calls == rx_before + 1);
    assert(mock_radio_state == RAIL_RF_STATE_RX_ACTIVE);
    assert(g_cal_needed == true);
    assert(g_cal_retry_after_us > 0ULL);
    assert(mock_atomic_depth == 0);

    /* Clear calibration backoff for subsequent subtests. */
    g_cal_needed = false;
    g_cal_retry_after_us = 0ULL;
    g_cal_retry_after_32 = 0u;
    g_cal_retry_backoff_active = false;

    /* 3. g_pending_tx_aborts_to_ignore swallows ONLY pure RAIL_EVENT_TX_ABORTED; compound events
     *    (e.g. TX_ABORTED | TX_UNDERFLOW or TX_BLOCKED or TX_SCHEDULED_TX_MISSED) are NOT swallowed. */
    mock_time_us = 200000u;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    uint64_t now = rail_hal_now_us();
    assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_PREEMPTED);

    /* Compound TX_ABORTED | TX_UNDERFLOW must NOT be swallowed: clears g_ack_tx_in_flight. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED | RAIL_EVENT_TX_UNDERFLOW);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_ack_tx_in_flight == false);

    /* Same check for host TX with TX_ABORTED | TX_BLOCKED. */
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    g_pending_tx_aborts_to_ignore = 1u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED | RAIL_EVENT_TX_BLOCKED);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_host_tx_in_flight == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_FAULT);

    /* Same check for host TX with TX_ABORTED | TX_SCHEDULED_TX_MISSED. */
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    g_pending_tx_aborts_to_ignore = 1u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED | RAIL_EVENT_TX_SCHEDULED_TX_MISSED);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_host_tx_in_flight == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_FAULT);

    /* 4. cal_due fast-path gated on allow_cal && !g_rx_in_progress && !g_bcmatch_fired:
     *    when any gate is false, poll_tx_complete_ex returns on the lock-free fast path
     *    without calling RAIL_GetRadioState() or entering atomic. */
    g_cal_needed = true;
    g_cal_retry_after_us = 0ULL;

    int rstate_before = mock_get_radio_state_calls;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_get_radio_state_calls == rstate_before);

    mock_time_us = 300000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    mock_time_us = 300100u;
    rstate_before = mock_get_radio_state_calls;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_get_radio_state_calls == rstate_before);

    g_rx_in_progress = false;
    g_bcmatch_fired = true;
    rstate_before = mock_get_radio_state_calls;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_get_radio_state_calls == rstate_before);

    g_bcmatch_fired = false;
    cal_before = mock_calibrate_calls;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == cal_before + 1);
    assert(g_cal_needed == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ac_round4_deferred_rx_watchdog_bounded_cal_idle_and_tx_abort_filter\n");
}

static void test_ad_round5_rx_abort_unconsumed_tx_err_and_stale_ignore_clear(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    const uint8_t ack[5] = { 0x02, 0x00, 0x01, 0x00, 0x00 };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    const rail_hal_csma_t no_cca = { .max_backoffs = 0u, .min_be = 0u, .max_be = 0u, .cca_enabled = false };

    /* 1. [Blind5-5 #1] Outer non-success RAIL_EVENT_RX_PACKET_RECEIVED invokes on_rx_abort:
     *    (a) RAIL_RX_PACKET_HANDLE_INVALID (mock_rx_pkt_len == 0) */
    mock_rx_pkt_len = 0u;
    int rx_before = cb_rx_received_calls;
    int abort_before = cb_rx_abort_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(g_rx_in_progress == false);
    assert(cb_rx_received_calls == rx_before);
    assert(cb_rx_abort_calls == abort_before + 1);

    /*    (b) Valid handle with non-success packetStatus (RAIL_RX_PACKET_ABORT_FORMAT) */
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x01u;
    mock_rx_pkt_buf[4] = 0xAAu;
    mock_rx_pkt_buf[5] = 0xBBu;
    mock_rx_pkt_len = 6u;
    mock_rx_pkt_status = RAIL_RX_PACKET_ABORT_FORMAT;
    abort_before = cb_rx_abort_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(g_rx_in_progress == false);
    assert(cb_rx_received_calls == rx_before);
    assert(cb_rx_abort_calls == abort_before + 1);
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;

    /* 2. [Blind5-5 #2] rail_hal_has_unconsumed_tx_error() returns false for IN_FLIGHT/COMPLETE_OK
     *    and true for CHANNEL_BUSY, FAULT, and PREEMPTED until consumed by poll. */
    assert(rail_hal_has_unconsumed_tx_error() == false);

    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(rail_hal_has_unconsumed_tx_error() == false);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_has_unconsumed_tx_error() == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);
    assert(rail_hal_has_unconsumed_tx_error() == false);

    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_CHANNEL_BUSY);
    assert(rail_hal_has_unconsumed_tx_error() == true);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_CHANNEL_BUSY);
    assert(rail_hal_has_unconsumed_tx_error() == false);

    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(rail_hal_has_unconsumed_tx_error() == true);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_FAULT);
    assert(rail_hal_has_unconsumed_tx_error() == false);

    mock_time_us = 100000u;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    uint64_t now = rail_hal_now_us();
    assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(rail_hal_has_unconsumed_tx_error() == true);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_PREEMPTED);
    assert(rail_hal_has_unconsumed_tx_error() == false);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);
    assert(mock_atomic_depth == 0);

    /* 3. [Round 3 #2] Pending g_pending_tx_aborts_to_ignore counter is PRESERVED across
     *    new host TX launch so a deferred TX_ABORTED from an immediately preceding abort_tx()
     *    cannot falsely fault the newly launched TX, while TX_PACKET_SENT resets it to 0u:
     *    (a) rail_hal_transmit_immediate */
    g_pending_tx_aborts_to_ignore = 1u;
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED); /* swallowed */
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_host_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED); /* real fault */
    assert(g_host_tx_in_flight == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_FAULT);

    /*    (b) rail_hal_transmit_with_cca (unscheduled) */
    g_pending_tx_aborts_to_ignore = 1u;
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED); /* swallowed */
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_host_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED); /* real fault */
    assert(g_host_tx_in_flight == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_FAULT);

    /*    (c) start_scheduled_tx(..., is_ack_tx=false) via transmit_with_cca(has_tx_time=true, cca=false) */
    mock_time_us = 150000u;
    now = rail_hal_now_us();
    g_pending_tx_aborts_to_ignore = 1u;
    assert(rail_hal_transmit_with_cca(true, now + 500u, frame, sizeof(frame), &no_cca) == RAIL_HAL_OK);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED); /* swallowed */
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_host_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED); /* real fault */
    assert(g_host_tx_in_flight == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_FAULT);

    /*    (d) start_scheduled_tx(..., is_ack_tx=true) via rail_hal_transmit_at preserves
     *        g_pending_tx_aborts_to_ignore when preempting a paused host CSMA TX. */
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_PREEMPTED);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED); /* swallowed */
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_ack_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ad_round5_rx_abort_unconsumed_tx_err_and_stale_ignore_clear\n");
}

static void test_ae_round7_rx_watchdog_atomic_and_in_progress_guard(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* 1. [Blind7-5 #1] If g_rx_in_progress is true when rail_hal_service_rx_watchdog()
     *    runs, on_rx_abort must NOT be called (protects an active RX frame), while
     *    g_rx_watchdog_abort_pending is cleared and atomic depth returns to 0. */
    int aborts_before = cb_rx_abort_calls;
    g_rx_watchdog_abort_pending = true;
    g_rx_in_progress = true;
    rail_hal_service_rx_watchdog();
    assert(g_rx_watchdog_abort_pending == false);
    assert(g_rx_in_progress == true);
    assert(cb_rx_abort_calls == aborts_before);
    assert(mock_atomic_depth == 0);

    /* 2. When g_rx_in_progress is false, rail_hal_service_rx_watchdog() invokes
     *    on_rx_abort INSIDE CORE_ENTER_ATOMIC() (mock_atomic_depth == 1) and
     *    exits cleanly to depth 0. */
    g_rx_in_progress = false;
    g_rx_watchdog_abort_pending = true;
    cb_rx_abort_atomic_depth = -1;
    rail_hal_service_rx_watchdog();
    assert(g_rx_watchdog_abort_pending == false);
    assert(cb_rx_abort_calls == aborts_before + 1);
    assert(cb_rx_abort_atomic_depth == 1);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ae_round7_rx_watchdog_atomic_and_in_progress_guard\n");
}

static void test_af_micro_hop_channel_switch_tx_busy_pending_sync_and_stale_rx_drop(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* 1. rail_hal_is_radio_tx_busy() reflects host TX, ACK TX, and hardware TX state. */
    assert(rail_hal_is_radio_tx_busy() == false);
    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(rail_hal_is_radio_tx_busy() == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_is_radio_tx_busy() == false);

    mock_radio_state = RAIL_RF_STATE_TX_ACTIVE;
    assert(rail_hal_is_radio_tx_busy() == true);
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    assert(rail_hal_is_radio_tx_busy() == false);

    g_ack_tx_in_flight = true;
    assert(rail_hal_is_radio_tx_busy() == true);
    g_ack_tx_in_flight = false;
    assert(rail_hal_is_radio_tx_busy() == false);

    /* 2. Atomic rail_hal_set_channel() resets RX/BCMATCH/watchdog state & re-arms FIFO threshold. */
    g_rx_in_progress = true;
    g_bcmatch_fired = true;
    g_bcmatch_stage = 1u;
    g_rx_watchdog_abort_pending = true;
    int thresh_before = mock_set_rx_fifo_threshold_calls;
    rail_hal_set_channel(26u);
    assert(g_active_channel == 26u);
    assert(g_rx_in_progress == false);
    assert(g_bcmatch_fired == false);
    assert(g_bcmatch_stage == 0u);
    assert(g_rx_watchdog_abort_pending == false);
    assert(mock_set_rx_fifo_threshold_calls == thresh_before + 1);
    assert(mock_set_rx_fifo_threshold_last == RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u);
    assert(g_active_tx_power_dbm == 0); /* Ch 26 band-edge clamp */
    assert(g_pending_rx_channel_sync == false);
    assert(mock_atomic_depth == 0);

    /* 3. Deferred g_pending_rx_channel_sync when RAIL_StartRx fails (e.g. mid-TX),
     *    serviced on RAIL_EVENT_TX_PACKET_SENT with clamped TX power + RAIL_StartRx! */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_start_rx_ret = RAIL_STATUS_INVALID_STATE;
    mock_set_tx_power_dbm_ret = RAIL_STATUS_INVALID_STATE;
    rail_hal_set_channel(15u);
    assert(g_active_channel == 15u);
    assert(g_pending_rx_channel_sync == true);
    assert(g_active_tx_power_dbm == 0); /* Failed while TX active */

    mock_start_rx_ret = RAIL_STATUS_NO_ERROR;
    mock_set_tx_power_dbm_ret = RAIL_STATUS_NO_ERROR;
    int rx_calls_before = mock_start_rx_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_pending_rx_channel_sync == false);
    assert(mock_start_rx_calls == rx_calls_before + 1);
    assert(mock_start_rx_last_channel == 15u);
    assert(g_active_tx_power_dbm == 10); /* Restored for Ch 15 */
    assert(mock_atomic_depth == 0);

    /* 4. Stale pre-switch RX packet (details.channel != g_active_channel) is dropped
     *    and triggers on_rx_abort instead of on_frame_received! */
    const uint8_t pkt[9] = { 8u, 0x61u, 0x88u, 0x33u, 0xCDu, 0xABu, 0x01u, 0xDEu, 0xADu };
    memcpy(mock_rx_pkt_buf, pkt, sizeof(pkt));
    mock_rx_pkt_len = sizeof(pkt);
    mock_rx_pkt_channel = 25u; /* Stale packet from Ch 25 after switching to Ch 15 */
    int rx_before = cb_rx_received_calls;
    int abort_before = cb_rx_abort_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(cb_rx_received_calls == rx_before);
    assert(cb_rx_abort_calls == abort_before + 1);

    /* Matching channel packet delivers normally. */
    mock_rx_pkt_channel = 15u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(cb_rx_received_calls == rx_before + 1);
    assert(cb_rx_abort_calls == abort_before + 1);

    printf("[PASS] test_af_micro_hop_channel_switch_tx_busy_pending_sync_and_stale_rx_drop\n");
}

static void test_ag_round2_tx_busy_deferral_power_clamp_split_stop_and_init(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();

    /* 1. rail_hal_init() sets g_initialized = true BEFORE RAIL_StartRx(), and resets
     *    g_initialized = false if RAIL_StartRx() fails. */
    mock_start_rx_ret = RAIL_STATUS_INVALID_STATE;
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(mock_start_rx_saw_initialized == true);
    assert(g_initialized == false);

    mock_start_rx_ret = RAIL_STATUS_NO_ERROR;
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);
    assert(mock_start_rx_saw_initialized == true);
    assert(g_initialized == true);

    /* 2. rail_hal_set_channel() returns bool: true on change, false on no-op or invalid. */
    assert(rail_hal_set_channel(15u) == false);
    assert(rail_hal_set_channel(10u) == false);
    assert(rail_hal_set_channel(27u) == false);
    assert(rail_hal_set_channel(20u) == true);
    assert(g_active_channel == 20u);
    assert(rail_hal_set_channel(20u) == false);

    /* 3. rail_hal_set_channel() while TX is busy (host TX, ACK TX, or RAIL_RF_STATE_TX)
     *    does NOT call RAIL_SetTxPowerDbm or RAIL_StartRx immediately; defers both via
     *    g_pending_tx_power_sync and g_pending_rx_channel_sync. */
    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    int pwr_before = mock_set_tx_power_dbm_calls;
    int rx_before = mock_start_rx_calls;
    assert(rail_hal_set_channel(26u) == true);
    assert(mock_set_tx_power_dbm_calls == pwr_before);
    assert(mock_start_rx_calls == rx_before);
    assert(g_pending_rx_channel_sync == true);
    assert(g_pending_tx_power_sync == true);
    assert(g_active_tx_power_dbm == 10); /* Not mutated mid-TX */
    assert(mock_atomic_depth == 0);

    /* Complete host TX while RAIL_SetTxPowerDbm + RAIL_StartRx fail in ISR, so both
     * pending flags remain set for thread-mode poll_tx_complete_ex(). */
    mock_set_tx_power_dbm_ret = RAIL_STATUS_INVALID_STATE;
    mock_start_rx_ret = RAIL_STATUS_INVALID_STATE;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_host_tx_in_flight == false);
    assert(g_pending_tx_power_sync == true);
    assert(g_pending_rx_channel_sync == true);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);

    /* 4. Pre-TX Ch 26 regulatory clamp check refuses TX across all 3 TX paths when
     *    active TX power > 0 dBm on Ch 26 and RAIL_SetTxPowerDbm fails! */
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };
    uint64_t now = rail_hal_now_us();
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(rail_hal_transmit_at(now + 500u, frame, sizeof(frame)) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_HARDWARE_FAULT);
    assert(mock_atomic_depth == 0);

    /* 5. rail_hal_poll_tx_complete_ex() bypasses fast-path and services BOTH
     *    g_pending_tx_power_sync and g_pending_rx_channel_sync when idle! */
    mock_set_tx_power_dbm_ret = RAIL_STATUS_NO_ERROR;
    mock_start_rx_ret = RAIL_STATUS_NO_ERROR;
    pwr_before = mock_set_tx_power_dbm_calls;
    rx_before = mock_start_rx_calls;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_pending_tx_power_sync == false);
    assert(g_pending_rx_channel_sync == false);
    assert(g_active_tx_power_dbm == 0);
    assert(mock_set_tx_power_dbm_calls == pwr_before + 1);
    assert(mock_start_rx_calls == rx_before + 1);
    assert(mock_start_rx_last_channel == 26u);
    assert(mock_atomic_depth == 0);

    /* 6. Post-calibration RAIL_StartRx failure arms g_pending_rx_channel_sync and
     *    recovers on subsequent poll_tx_complete_ex(). */
    g_cal_needed = true;
    g_cal_retry_after_us = 0ULL;
    mock_start_rx_ret = RAIL_STATUS_INVALID_STATE;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_cal_needed == false);
    assert(g_pending_rx_channel_sync == true);
    mock_start_rx_ret = RAIL_STATUS_NO_ERROR;
    rx_before = mock_start_rx_calls;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_pending_rx_channel_sync == false);
    assert(mock_start_rx_calls == rx_before + 1);

    /* 7. rail_hal_set_tx_power() defers when TX is busy, and rail_event_handler
     *    skips redundant RAIL_SetTxPowerDbm when clamped == g_active_tx_power_dbm. */
    assert(rail_hal_set_channel(15u) == true);
    assert(g_active_tx_power_dbm == 10);
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    pwr_before = mock_set_tx_power_dbm_calls;
    rail_hal_set_tx_power(6);
    assert(mock_set_tx_power_dbm_calls == pwr_before); /* Deferred while TX busy */
    assert(g_pending_tx_power_sync == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_pending_tx_power_sync == false);
    assert(g_active_tx_power_dbm == 6);
    assert(mock_set_tx_power_dbm_calls == pwr_before + 1);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);

    /* When clamped == g_active_tx_power_dbm (e.g. Ch 15 -> Ch 20, both clamp 6 -> 6),
     * ISR post-TX channel sync MUST NOT call RAIL_SetTxPowerDbm redundantly! */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(rail_hal_set_channel(20u) == true);
    pwr_before = mock_set_tx_power_dbm_calls;
    rx_before = mock_start_rx_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(mock_set_tx_power_dbm_calls == pwr_before); /* 0 redundant Flash PA calls! */
    assert(mock_start_rx_calls == rx_before + 1);
    assert(g_pending_tx_power_sync == false);
    assert(g_pending_rx_channel_sync == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);

    /* 8. Split RAIL_StopTx(ACTIVE) + RAIL_StopTx(PENDING): when ACTIVE returns
     *    RAIL_STATUS_INVALID_STATE (only a pending scheduled TX existed),
     *    g_pending_tx_aborts_to_ignore MUST remain 0u! */
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    mock_stop_tx_active_ret = RAIL_STATUS_INVALID_STATE;
    rail_hal_abort_tx();
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_host_tx_in_flight == false);

    /* Same for ACK preempting a pending-only host TX: g_pending_tx_aborts_to_ignore stays 0u. */
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    now = rail_hal_now_us();
    const uint8_t ack[5] = { 0x02u, 0x00u, 0x77u, 0x00u, 0x00u };
    assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_PREEMPTED);
    mock_stop_tx_active_ret = RAIL_STATUS_NO_ERROR;

    /* 9. start_scheduled_tx(is_ack_tx=true) preserves g_pending_tx_aborts_to_ignore, and
     *    RAIL_EVENT_TX_PACKET_SENT clears any remaining pending abort count to 0u. */
    g_pending_tx_aborts_to_ignore = 1u;
    now = rail_hal_now_us();
    assert(rail_hal_transmit_at(now + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ag_round2_tx_busy_deferral_power_clamp_split_stop_and_init\n");
}

static int mock_cal_wait_idle_target = 0;

static void mock_trigger_rx_in_progress_during_cal_wait(void)
{
    if (mock_idle_calls >= mock_cal_wait_idle_target && mock_radio_state != RAIL_RF_STATE_IDLE) {
        g_rx_in_progress = true;
        mock_on_get_radio_state = NULL;
    }
}

static void mock_trigger_ack_tx_during_cal_wait(void)
{
    if (mock_idle_calls >= mock_cal_wait_idle_target && mock_radio_state != RAIL_RF_STATE_IDLE) {
        g_ack_tx_in_flight = true;
        mock_on_get_radio_state = NULL;
    }
}

static void test_ah_round3_tx_power_sentinel_abort_counter_deferred_fifo_and_cal_bailout(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();

    /* 1. INT8_MIN TX power is clamped to RAIL_HAL_MIN_TX_POWER_DBM (-30 dBm) and tracked
     *    via g_has_requested_tx_power (never confused with an unset sentinel), including Ch 26. */
    assert(rail_hal_init(&cbs, 15u, INT8_MIN) == RAIL_HAL_OK);
    assert(g_has_requested_tx_power == true);
    assert(g_requested_tx_power_dbm == RAIL_HAL_MIN_TX_POWER_DBM);
    assert(g_active_tx_power_dbm == RAIL_HAL_MIN_TX_POWER_DBM);
    assert(mock_set_tx_power_dbm_last == (RAIL_HAL_MIN_TX_POWER_DBM * 10));

    /* Switch to Ch 26 and back: -30 dBm stays -30 dBm (within Ch 26 0 dBm ceiling). */
    assert(rail_hal_set_channel(26u) == true);
    assert(g_active_tx_power_dbm == RAIL_HAL_MIN_TX_POWER_DBM);
    assert(rail_hal_set_channel(15u) == true);
    assert(g_active_tx_power_dbm == RAIL_HAL_MIN_TX_POWER_DBM);

    /* Raise to +10 dBm on Ch 15, switch to Ch 26 (clamps to 0 dBm), then set INT8_MIN
     * on Ch 26 (must clamp to -30 dBm, NOT be ignored as unset). */
    rail_hal_set_tx_power(10);
    assert(g_active_tx_power_dbm == 10);
    assert(rail_hal_set_channel(26u) == true);
    assert(g_active_tx_power_dbm == 0);
    rail_hal_set_tx_power(INT8_MIN);
    assert(g_has_requested_tx_power == true);
    assert(g_requested_tx_power_dbm == RAIL_HAL_MIN_TX_POWER_DBM);
    assert(g_active_tx_power_dbm == RAIL_HAL_MIN_TX_POWER_DBM);
    assert(mock_set_tx_power_dbm_last == (RAIL_HAL_MIN_TX_POWER_DBM * 10));
    assert(rail_hal_set_channel(15u) == true);
    rail_hal_set_tx_power(10);

    /* 2. g_pending_tx_aborts_to_ignore counter survives abort_tx + immediate re-TX inside
     *    a critical section (before RAIL delivers the deferred TX_ABORTED), and saturates at UINT8_MAX. */
    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    const rail_hal_csma_t csma = { .max_backoffs = 4u, .min_be = 3u, .max_be = 5u, .cca_enabled = true };

    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    rail_hal_abort_tx();
    assert(g_pending_tx_aborts_to_ignore == 1u);
    /* Immediately launch a second host TX before the deferred TX_ABORTED fires. */
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    assert(g_host_tx_in_flight == true);
    /* Deferred TX_ABORTED from the first aborted TX is swallowed without faulting the new TX! */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_host_tx_in_flight == true);
    assert(g_tx_poll_state == RAIL_HAL_TX_IN_FLIGHT);
    /* New TX completes cleanly. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_host_tx_in_flight == false);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);

    /* Saturation check at UINT8_MAX: abort_tx at 255 must stay 255 (never wrap to 0). */
    g_pending_tx_aborts_to_ignore = UINT8_MAX;
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    rail_hal_abort_tx();
    assert(g_pending_tx_aborts_to_ignore == UINT8_MAX);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_pending_tx_aborts_to_ignore == (UINT8_MAX - 1u));
    g_pending_tx_aborts_to_ignore = 0u;

    /* 3. Deferred RAIL_EVENT_RX_FIFO_OVERFLOW FIFO reset:
     *    - Never calls RAIL_ResetFifo in ISR.
     *    - Waits while TX is in flight.
     *    - Services RAIL_Idle(ABORT) + RAIL_ResetFifo(false, true) + RAIL_StartRx in poll_tx_complete_ex. */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    int resets_before = mock_reset_fifo_calls;
    int idle_before = mock_idle_calls;
    int rx_before = mock_start_rx_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_OVERFLOW);
    assert(mock_reset_fifo_calls == resets_before);
    assert(g_pending_rx_fifo_reset == true);

    /* While host TX is still in flight, poll does NOT reset RX FIFO yet. */
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_reset_fifo_calls == resets_before);
    assert(g_pending_rx_fifo_reset == true);

    /* Complete host TX -> poll services deferred RX FIFO reset + restarts RX. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);
    assert(g_pending_rx_fifo_reset == false);
    assert(mock_idle_calls == idle_before + 1);
    assert(mock_last_idle_mode == RAIL_IDLE_ABORT);
    assert(mock_last_idle_wait == true);
    assert(mock_reset_fifo_calls == resets_before + 1);
    assert(mock_start_rx_calls == rx_before + 1);
    assert(g_pending_rx_channel_sync == false);
    assert(mock_atomic_depth == 0);

    /* If RAIL_StartRx fails during deferred FIFO reset, g_pending_rx_channel_sync is armed. */
    mock_start_rx_ret = RAIL_STATUS_INVALID_STATE;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_OVERFLOW);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_pending_rx_fifo_reset == false);
    assert(g_pending_rx_channel_sync == true);
    mock_start_rx_ret = RAIL_STATUS_NO_ERROR;
    rx_before = mock_start_rx_calls;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_pending_rx_channel_sync == false);
    assert(mock_start_rx_calls == rx_before + 1);

    /* 4. Calibration idle-wait loop bails out immediately when RX or ACK TX becomes active,
     *    skipping RAIL_Calibrate, RAIL_Idle(ABORT), and RAIL_StartRx, and setting retry backoff. */
    mock_time_us = 500000u;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_idle_stuck_non_idle = true;
    mock_on_get_radio_state = mock_trigger_rx_in_progress_during_cal_wait;
    int cal_before = mock_calibrate_calls;
    idle_before = mock_idle_calls;
    rx_before = mock_start_rx_calls;
    mock_cal_wait_idle_target = idle_before + 1;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_rx_in_progress == true);
    assert(mock_idle_calls == idle_before + 1); /* Only initial non-blocking RAIL_Idle, NO RAIL_IDLE_ABORT! */
    assert(mock_last_idle_mode == RAIL_IDLE);
    assert(mock_calibrate_calls == cal_before);
    assert(mock_start_rx_calls == rx_before); /* No RAIL_StartRx clobbering active RX! */
    assert(g_cal_needed == true);
    assert(g_cal_retry_after_us == 500000ULL + RAIL_HAL_CAL_RETRY_BACKOFF_US);
    assert(g_pending_rx_channel_sync == true);
    assert(mock_atomic_depth == 0);
    g_rx_in_progress = false;
    g_pending_rx_channel_sync = false;

    /* Same check when g_ack_tx_in_flight becomes true during calibration idle-wait. */
    mock_time_us = 2000000u;
    g_cal_retry_after_us = 0ULL;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_on_get_radio_state = mock_trigger_ack_tx_during_cal_wait;
    cal_before = mock_calibrate_calls;
    idle_before = mock_idle_calls;
    rx_before = mock_start_rx_calls;
    mock_cal_wait_idle_target = idle_before + 1;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_ack_tx_in_flight == true);
    assert(mock_idle_calls == idle_before + 1); /* Only initial non-blocking RAIL_Idle, NO RAIL_IDLE_ABORT! */
    assert(mock_last_idle_mode == RAIL_IDLE);
    assert(mock_calibrate_calls == cal_before);
    assert(mock_start_rx_calls == rx_before);
    assert(g_cal_needed == true);
    assert(g_cal_retry_after_us == 2000000ULL + RAIL_HAL_CAL_RETRY_BACKOFF_US);
    assert(g_pending_rx_channel_sync == true);
    assert(mock_atomic_depth == 0);
    g_ack_tx_in_flight = false;
    g_pending_rx_channel_sync = false;
    mock_idle_stuck_non_idle = false;
    mock_on_get_radio_state = NULL;

    printf("[PASS] test_ah_round3_tx_power_sentinel_abort_counter_deferred_fifo_and_cal_bailout\n");
}

static void mock_clear_rx_in_progress_on_preempt_atomic(void)
{
    if (g_rx_in_progress && mock_atomic_depth > 0) {
        g_rx_in_progress = false;
        mock_radio_state = RAIL_RF_STATE_IDLE;
        mock_on_get_time = NULL;
    }
}

static void mock_set_rx_in_progress_on_timeout_atomic(void)
{
    if (mock_idle_calls >= mock_cal_wait_idle_target && mock_atomic_depth > 0) {
        g_rx_in_progress = true;
        mock_on_get_time = NULL;
    }
}

static void test_ai_round4_cal_preempt_rx_sync_fifo_reset_abort_and_ack_watchdog_stop(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* 1a. Preempted calibration while RX is still active sets g_pending_rx_channel_sync = true
     *     and recovers RX on the next poll once RX finishes (never leaving radio deaf in IDLE). */
    mock_time_us = 100000u;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_idle_stuck_non_idle = true;
    mock_on_get_radio_state = mock_trigger_rx_in_progress_during_cal_wait;
    mock_cal_wait_idle_target = mock_idle_calls + 1;
    int rx_before = mock_start_rx_calls;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_rx_in_progress == true);
    assert(g_pending_rx_channel_sync == true);
    assert(mock_start_rx_calls == rx_before);
    assert(mock_atomic_depth == 0);

    /* Once RX finishes, next poll restarts RX and clears g_pending_rx_channel_sync. */
    g_rx_in_progress = false;
    mock_radio_state = RAIL_RF_STATE_IDLE;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_pending_rx_channel_sync == false);
    assert(mock_start_rx_calls == rx_before + 1);
    assert(mock_radio_state == RAIL_RF_STATE_RX_ACTIVE);

    /* 1b. Preempted calibration where RX finishes before entering the cal_preempted atomic
     *     block immediately calls RAIL_StartRx and clears g_pending_rx_channel_sync = false. */
    mock_time_us = 2000000u;
    g_cal_retry_after_us = 0ULL;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_idle_stuck_non_idle = true;
    mock_on_get_radio_state = mock_trigger_rx_in_progress_during_cal_wait;
    mock_on_get_time = mock_clear_rx_in_progress_on_preempt_atomic;
    mock_cal_wait_idle_target = mock_idle_calls + 1;
    rx_before = mock_start_rx_calls;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_rx_in_progress == false);
    assert(g_pending_rx_channel_sync == false);
    assert(mock_start_rx_calls == rx_before + 1);
    assert(mock_radio_state == RAIL_RF_STATE_RX_ACTIVE);
    assert(mock_atomic_depth == 0);

    /* 1c. Calibration idle-wait timeout else-branch when RX becomes active right as the
     *     timeout atomic section enters: skips RAIL_Idle(ABORT)/RAIL_StartRx and sets
     *     g_pending_rx_channel_sync = true for deferred recovery. */
    mock_time_us = 4000000u;
    g_cal_retry_after_us = 0ULL;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_idle_stuck_non_idle = true;
    mock_get_time_auto_increment_us = RAIL_HAL_CAL_IDLE_TIMEOUT_US + 100u;
    mock_on_get_radio_state = NULL;
    mock_cal_wait_idle_target = mock_idle_calls + 1;
    mock_on_get_time = mock_set_rx_in_progress_on_timeout_atomic;
    int idle_before = mock_idle_calls;
    rx_before = mock_start_rx_calls;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_rx_in_progress == true);
    assert(mock_idle_calls == idle_before + 1); /* Only initial RAIL_Idle, NO RAIL_IDLE_ABORT */
    assert(mock_start_rx_calls == rx_before);
    assert(g_pending_rx_channel_sync == true);
    assert(mock_atomic_depth == 0);
    mock_get_time_auto_increment_us = 0u;
    mock_idle_stuck_non_idle = false;
    mock_on_get_time = NULL;
    g_rx_in_progress = false;
    g_cal_needed = false;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_pending_rx_channel_sync == false);
    assert(mock_start_rx_calls == rx_before + 1);

    /* 2. Deferred g_pending_rx_fifo_reset while g_rx_in_progress == true sets
     *    g_rx_watchdog_abort_pending = true so rail_hal_service_rx_watchdog() invokes
     *    on_rx_abort (clearing Rust RX_IN_PROGRESS + BCMATCH ACK plan). */
    const uint8_t frame[12] = { 0x61, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00 };
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_OVERFLOW);
    assert(g_pending_rx_fifo_reset == true);
    /* New RX starts while host TX is still finishing. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_rx_in_progress == true);
    assert(g_rx_watchdog_abort_pending == false);
    /* Host TX finishes -> poll services deferred RX FIFO reset and flags abort pending. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    int abort_before = cb_rx_abort_calls;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);
    assert(g_pending_rx_fifo_reset == false);
    assert(g_rx_in_progress == false);
    assert(g_rx_watchdog_abort_pending == true);
    assert(cb_rx_abort_calls == abort_before); /* Deferred to service_rx_watchdog */
    rail_hal_service_rx_watchdog();
    assert(cb_rx_abort_calls == abort_before + 1);
    assert(g_rx_watchdog_abort_pending == false);
    assert(mock_atomic_depth == 0);

    /* When g_rx_in_progress == false during deferred FIFO reset, no spurious abort is flagged. */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_OVERFLOW);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    abort_before = cb_rx_abort_calls;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);
    assert(g_pending_rx_fifo_reset == false);
    assert(g_rx_watchdog_abort_pending == false);
    rail_hal_service_rx_watchdog();
    assert(cb_rx_abort_calls == abort_before);

    /* 3a. Stuck ACK TX watchdog in rail_hal_poll_tx_complete_ex stops RAIL hardware TX
     *     (ACTIVE + PENDING) and increments g_pending_tx_aborts_to_ignore for active TX. */
    mock_time_us = 6000000u;
    const uint8_t ack[5] = { 0x02u, 0x00u, 0x55u, 0x00u, 0x00u };
    assert(rail_hal_transmit_at(rail_hal_now_us() + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    mock_radio_state = RAIL_RF_STATE_TX_ACTIVE;
    mock_stop_tx_calls = 0;
    mock_stop_tx_modes_seen = 0u;
    mock_time_us += (uint32_t)RAIL_HAL_ACK_TX_WATCHDOG_US + 500u;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    assert(g_ack_tx_in_flight == false);
    assert(mock_stop_tx_calls == 2);
    assert(mock_stop_tx_modes_seen == (RAIL_STOP_MODE_ACTIVE | RAIL_STOP_MODE_PENDING));
    assert((mock_radio_state & RAIL_RF_STATE_TX) == 0u);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    /* Subsequent host TX is not faulted by the deferred TX_ABORTED from the stopped ACK. */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_host_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_COMPLETE_OK);

    /* 3b. Stuck ACK TX watchdog in start_scheduled_tx stops RAIL hardware TX (ACTIVE + PENDING)
     *     so a new scheduled ACK TX can start immediately and swallows the deferred TX_ABORTED. */
    mock_time_us = 7000000u;
    assert(rail_hal_transmit_at(rail_hal_now_us() + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(g_ack_tx_in_flight == true);
    mock_radio_state = RAIL_RF_STATE_TX_ACTIVE;
    mock_stop_tx_calls = 0;
    mock_stop_tx_modes_seen = 0u;
    mock_time_us += (uint32_t)RAIL_HAL_ACK_TX_WATCHDOG_US + 500u;
    assert(rail_hal_transmit_at(rail_hal_now_us() + 192u, ack, sizeof(ack)) == RAIL_HAL_OK);
    assert(mock_stop_tx_calls == 2);
    assert(mock_stop_tx_modes_seen == (RAIL_STOP_MODE_ACTIVE | RAIL_STOP_MODE_PENDING));
    assert(g_ack_tx_in_flight == true);
    assert(g_pending_tx_aborts_to_ignore == 1u);
    /* Deferred TX_ABORTED from the stopped stuck ACK is swallowed without clearing new ACK! */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_ABORTED);
    assert(g_pending_tx_aborts_to_ignore == 0u);
    assert(g_ack_tx_in_flight == true);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ai_round4_cal_preempt_rx_sync_fifo_reset_abort_and_ack_watchdog_stop\n");
}

static void test_aj_rx_isr_drains_back_to_back_completed_packets_in_order(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    /* 1. Two back-to-back completed RX packets queued before a single ISR firing:
     *    both must be drained in FIFO order via OLDEST_COMPLETE and released in order. */
    mock_rx_queue_mode = true;
    const uint8_t pkt1[6] = { 5u, 0x02u, 0x00u, 0x11u, 0xAAu, 0xBBu };
    const uint8_t pkt2[9] = { 8u, 0x61u, 0x88u, 0x22u, 0xCDu, 0xABu, 0x01u, 0xDEu, 0xADu };

    memcpy(mock_rx_queue[0].buf, pkt1, sizeof(pkt1));
    mock_rx_queue[0].len = sizeof(pkt1);
    mock_rx_queue[0].status = RAIL_RX_PACKET_READY_SUCCESS;
    mock_rx_queue[0].channel = 15u;
    mock_rx_queue[0].handle = (RAIL_RxPacketHandle_t)0x1001u;

    memcpy(mock_rx_queue[1].buf, pkt2, sizeof(pkt2));
    mock_rx_queue[1].len = sizeof(pkt2);
    mock_rx_queue[1].status = RAIL_RX_PACKET_READY_SUCCESS;
    mock_rx_queue[1].channel = 15u;
    mock_rx_queue[1].handle = (RAIL_RxPacketHandle_t)0x1002u;

    mock_rx_queue_head = 0u;
    mock_rx_queue_tail = 2u;

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);

    assert(mock_get_rx_packet_info_calls == 3); /* pkt1, pkt2, INVALID */
    assert(mock_get_rx_packet_info_last_handle == RAIL_RX_PACKET_HANDLE_OLDEST_COMPLETE);
    assert(mock_release_rx_packet_calls == 2);
    assert(mock_released_handles_count == 2);
    assert(mock_released_handles[0] == (RAIL_RxPacketHandle_t)0x1001u);
    assert(mock_released_handles[1] == (RAIL_RxPacketHandle_t)0x1002u);
    assert(mock_rx_queue_head == mock_rx_queue_tail);
    assert(cb_rx_received_calls == 2);
    assert(cb_rx_abort_calls == 0);
    assert(cb_rx_history_count == 2);
    assert(cb_rx_history_len[0] == 5u);
    assert(memcmp(cb_rx_history_psdu[0], &pkt1[1], 5u) == 0);
    assert(cb_rx_history_len[1] == 8u);
    assert(memcmp(cb_rx_history_psdu[1], &pkt2[1], 8u) == 0);

    /* 2. Bounded 8-packet drain per ISR: 10 queued packets drain 8 on first ISR and
     *    the remaining 2 on the next ISR, all released in exact FIFO order. */
    mock_rx_queue_head = 0u;
    mock_rx_queue_tail = 10u;
    mock_get_rx_packet_info_calls = 0;
    mock_release_rx_packet_calls = 0;
    mock_released_handles_count = 0;
    cb_rx_received_calls = 0;
    cb_rx_history_count = 0;
    for (uint8_t i = 0u; i < 10u; i++) {
        mock_rx_queue[i].buf[0] = 5u;
        mock_rx_queue[i].buf[1] = 0x02u;
        mock_rx_queue[i].buf[2] = 0x00u;
        mock_rx_queue[i].buf[3] = (uint8_t)(0x50u + i);
        mock_rx_queue[i].buf[4] = 0xAAu;
        mock_rx_queue[i].buf[5] = 0xBBu;
        mock_rx_queue[i].len = 6u;
        mock_rx_queue[i].first_portion = 0u;
        mock_rx_queue[i].status = RAIL_RX_PACKET_READY_SUCCESS;
        mock_rx_queue[i].channel = 15u;
        mock_rx_queue[i].handle = (RAIL_RxPacketHandle_t)(0x2000u + i);
    }

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_get_rx_packet_info_calls == 8);
    assert(mock_release_rx_packet_calls == 8);
    assert(cb_rx_received_calls == 8);
    assert(mock_rx_queue_head == 8u);

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_get_rx_packet_info_calls == 11); /* +2 packets + 1 INVALID */
    assert(mock_release_rx_packet_calls == 10);
    assert(cb_rx_received_calls == 10);
    assert(mock_rx_queue_head == 10u);
    assert(cb_rx_history_count == 10);
    for (int i = 0; i < 10; i++) {
        assert(mock_released_handles[i] == (RAIL_RxPacketHandle_t)(0x2000u + (uint32_t)i));
        assert(cb_rx_history_psdu[i][2] == (uint8_t)(0x50u + (uint8_t)i));
    }

    printf("[PASS] test_aj_rx_isr_drains_back_to_back_completed_packets_in_order\n");
}

static void test_ak_r1_mp2_cal_due_64bit_bcmatch_29b_and_cached_ambient_rssi(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* 1. 29 B BCMATCH non-truncation: IEEE 802.15.4-2006 (frame_ver=1), ExtDst (3) +
     *    ExtSrc (3) + DstPAN + SrcPAN (pan_compress=0) + 6 B Mode-1 AuxSec (sec=1):
     *    FCF = 0x1000 (v2006) | 0x0008 (sec) | 0x0C00 (dst=3) | 0xC000 (src=3) | 0x0001 (Data)
     *        = 0xDC09 -> needed = 2 + 1 + 10 + 10 + 6 = 29 B (threshold = 30 B).
     *    Previously capped at 27 B (max_copy 28 B), truncating the last 2 B of AuxSec. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    assert(g_bcmatch_stage == 0u);
    mock_peek_buf[0] = 60u; /* PHR = 60 B (> 29 + 2) */
    mock_peek_buf[1] = 0x09u;
    mock_peek_buf[2] = 0xDCu;
    for (uint8_t i = 3u; i < 40u; i++) {
        mock_peek_buf[i] = (uint8_t)(0x40u + i);
    }
    mock_peek_len = 19u;
    mock_peek_first_portion = 9u; /* Wrapped RX FIFO */

    /* Stage 0 re-arms to 30 B (1 B PHR + 29 B MHR+AuxSec). */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(cb_header_prefix_calls == 0);
    assert(g_bcmatch_stage == 1u);
    assert(g_bcmatch_fired == false);
    assert(mock_set_rx_fifo_threshold_last == 30u);

    /* Stage 1 fires at 30 B (wrapped): delivers all 29 B without truncation. */
    mock_peek_len = 30u;
    mock_peek_first_portion = 13u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    assert(cb_header_prefix_calls == 1);
    assert(g_bcmatch_fired == true);
    assert(cb_header_prefix_last_phr == 60u);
    assert(cb_header_prefix_last_len == 29u);
    assert(cb_header_prefix_last[0] == 0x09u);
    assert(cb_header_prefix_last[1] == 0xDCu);
    assert(cb_header_prefix_last[28] == (uint8_t)(0x40u + 29u));
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_ABORTED);
    assert(g_rx_in_progress == false);

    /* 2. Thread-mode ambient RSSI refresh + zero-Flash-call rail_hal_get_rssi_dbm(). */
    mock_get_rssi_calls = 0;
    mock_rssi_qdbm = -300; /* -75 dBm */
    /* rail_hal_get_rssi_dbm() must NEVER call RAIL_GetRssi(). */
    assert(rail_hal_get_rssi_dbm() == -95);
    assert(mock_get_rssi_calls == 0);

    /* Gated off while g_rx_in_progress is true -> 0 RAIL_GetRssi() calls. */
    g_rx_in_progress = true;
    rail_hal_refresh_ambient_rssi();
    assert(mock_get_rssi_calls == 0);
    assert(rail_hal_get_rssi_dbm() == -95);
    g_rx_in_progress = false;

    /* Gated off while g_ack_tx_in_flight is true -> 0 RAIL_GetRssi() calls. */
    g_ack_tx_in_flight = true;
    rail_hal_refresh_ambient_rssi();
    assert(mock_get_rssi_calls == 0);
    g_ack_tx_in_flight = false;

    /* Gated off while g_host_tx_in_flight is true -> 0 RAIL_GetRssi() calls. */
    g_host_tx_in_flight = true;
    rail_hal_refresh_ambient_rssi();
    assert(mock_get_rssi_calls == 0);
    g_host_tx_in_flight = false;

    /* Idle refresh updates cache; subsequent rail_hal_get_rssi_dbm() reads cache with 0 calls. */
    rail_hal_refresh_ambient_rssi();
    assert(mock_get_rssi_calls == 1);
    assert(rail_hal_get_rssi_dbm() == -75);
    assert(mock_get_rssi_calls == 1);

    /* Clamping check: out-of-range quarter-dBm clamps to [-128, 127]. */
    mock_rssi_qdbm = -600; /* -150 dBm -> clamped to -128 */
    rail_hal_refresh_ambient_rssi();
    assert(rail_hal_get_rssi_dbm() == -128);
    mock_rssi_qdbm = 600; /* +150 dBm -> clamped to 127 */
    rail_hal_refresh_ambient_rssi();
    assert(rail_hal_get_rssi_dbm() == 127);

    /* 3. cal_due 64-bit check: no 35.79-min (2^31 us) 32-bit signed wraparound bug. */
    reset_mocks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);
    mock_time_us = 100000u;
    uint64_t t0 = rail_hal_now_us();
    g_cal_needed = true;
    /* Set retry deadline 40 minutes (~2.4e9 us > 2^31 us = 2,147,483,648 us) in the future.
     * Old signed 32-bit `(int32_t)(now - retry) >= 0` wrapped negative->positive and fired early! */
    g_cal_retry_after_us = t0 + 2400000000ULL;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_calibrate_calls = 0;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 0);
    assert(g_cal_needed == true);

    /* Advance 64-bit time by 40 minutes in two 20-minute steps (valid 32-bit monotonic deltas). */
    mock_time_us += 1200000000u;
    (void)rail_hal_now_us();
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 0);

    mock_time_us += 1200000000u;
    assert(rail_hal_now_us() >= g_cal_retry_after_us);
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 1);
    assert(g_cal_needed == false);

    /* Fast-path short-circuit when g_cal_needed == false: 0 RAIL_GetRadioState calls. */
    int rstate_before = mock_get_radio_state_calls;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_get_radio_state_calls == rstate_before);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ak_r1_mp2_cal_due_64bit_bcmatch_29b_and_cached_ambient_rssi\n");
}

static int test_al_rssi_seq_idx = 0;
static const int16_t test_al_rssi_seq[4] = { -340, -240, -300, -280 }; /* peak = -240 (-60 dBm) */
static bool test_al_saw_wait_true = false;

static void test_al_on_get_rssi_peak_seq(void)
{
    if (mock_get_rssi_last_wait) {
        test_al_saw_wait_true = true;
    }
    if (test_al_rssi_seq_idx < 4) {
        mock_rssi_qdbm = test_al_rssi_seq[test_al_rssi_seq_idx++];
    }
}

static void test_al_on_get_rssi_preempt_ack(void)
{
    if (mock_get_rssi_calls == 1) {
        g_ack_tx_in_flight = true;
    }
}

static void test_al_on_get_rssi_preempt_host(void)
{
    if (mock_get_rssi_calls == 1) {
        g_host_tx_in_flight = true;
    }
}

static void test_al_on_get_rssi_preempt_channel(void)
{
    if (mock_get_rssi_calls == 1) {
        g_active_channel = 20u;
    }
}

static void test_al_r5_sample_energy_dbm_unmasked_irqs_and_early_preemption_bailout(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* 1. Multi-sample ED polling loop must run with IRQs UNMASKED (mock_atomic_depth == 0),
     *    call RAIL_GetRssi(..., false) without blocking, and return peak clamped dBm. */
    test_al_rssi_seq_idx = 0;
    test_al_saw_wait_true = false;
    mock_get_time_auto_increment_us = 128u;
    mock_on_get_rssi = test_al_on_get_rssi_peak_seq;

    int8_t peak = rail_hal_sample_energy_dbm(15u, 512u);
    assert(mock_get_rssi_calls >= 2);
    assert(mock_get_rssi_max_atomic_depth == 0);
    assert(test_al_saw_wait_true == false);
    assert(peak == -60);
    assert(mock_atomic_depth == 0);

    /* 2. Mid-loop preemption by Enh-Ack TX (g_ack_tx_in_flight) must bail out immediately. */
    reset_mocks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);
    mock_rssi_qdbm = -260; /* -65 dBm */
    mock_get_time_auto_increment_us = 128u;
    mock_on_get_rssi = test_al_on_get_rssi_preempt_ack;

    int8_t ed_ack = rail_hal_sample_energy_dbm(15u, 2000u);
    assert(mock_get_rssi_calls == 1);
    assert(mock_get_rssi_max_atomic_depth == 0);
    assert(ed_ack == -65);
    assert(mock_atomic_depth == 0);

    /* 3. Mid-loop preemption by Host TX (g_host_tx_in_flight) must bail out immediately. */
    reset_mocks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);
    mock_rssi_qdbm = -280; /* -70 dBm */
    mock_get_time_auto_increment_us = 128u;
    mock_on_get_rssi = test_al_on_get_rssi_preempt_host;

    int8_t ed_host = rail_hal_sample_energy_dbm(15u, 2000u);
    assert(mock_get_rssi_calls == 1);
    assert(mock_get_rssi_max_atomic_depth == 0);
    assert(ed_host == -70);
    assert(mock_atomic_depth == 0);

    /* 4. Mid-loop preemption by channel switch (g_active_channel != channel) must bail out immediately. */
    reset_mocks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);
    mock_rssi_qdbm = -300; /* -75 dBm */
    mock_get_time_auto_increment_us = 128u;
    mock_on_get_rssi = test_al_on_get_rssi_preempt_channel;

    int8_t ed_ch = rail_hal_sample_energy_dbm(15u, 2000u);
    assert(mock_get_rssi_calls == 1);
    assert(mock_get_rssi_max_atomic_depth == 0);
    assert(ed_ch == -75);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_al_r5_sample_energy_dbm_unmasked_irqs_and_early_preemption_bailout\n");
}

static bool test_am_nested_bcmatch_fired = false;

static void test_am_inject_nested_bcmatch(void)
{
    if (test_am_nested_bcmatch_fired) {
        return;
    }
    test_am_nested_bcmatch_fired = true;
    /* Simulate a higher-priority RAIL BCMATCH IRQ firing right after
     * RAIL_CopyRxPacket() populated g_rx_scratch during wrapped RX EOF. */
    mock_peek_buf[0] = 22u; /* PHR */
    mock_peek_buf[1] = 0x61u; /* FCF low: Data, short/short */
    mock_peek_buf[2] = 0x88u; /* FCF high */
    for (uint8_t i = 3u; i < 19u; i++) {
        mock_peek_buf[i] = 0xCCu;
    }
    mock_peek_len = 19u;
    mock_peek_first_portion = 0u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
}

static void test_am_mp03_mp06_mp07_mp08_details_err_coalesced_rx_nested_bcmatch_and_cal_backoff(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* (a) MP-07: RAIL_GetRxPacketDetailsAlt != RAIL_STATUS_NO_ERROR must reject
     *     the packet (on_rx_abort + RAIL_ReleaseRxPacket), never delivering 0 dBm / 0 LQI. */
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x55u;
    mock_rx_pkt_buf[4] = 0x11u;
    mock_rx_pkt_buf[5] = 0x22u;
    mock_rx_pkt_len = 6u;
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;
    mock_get_rx_packet_details_ret = RAIL_STATUS_INVALID_CALL;
    mock_release_rx_packet_calls = 0;
    cb_rx_received_calls = 0;
    cb_rx_abort_calls = 0;

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(cb_rx_received_calls == 0);
    assert(cb_rx_abort_calls == 1);
    assert(mock_release_rx_packet_calls == 1);
    assert(mock_atomic_depth == 0);
    mock_get_rx_packet_details_ret = RAIL_STATUS_NO_ERROR;

    /* (b1) MP-06: Same-packet coalesced RX_SYNC1_DETECT | RX_PACKET_RECEIVED
     *      (no new incoming packet in FIFO) must NOT wedge g_rx_in_progress = true. */
    mock_peek_len = 0u;
    mock_rx_single_released = false;
    cb_rx_received_calls = 0;
    cb_rx_frame_start_calls = 0;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT | RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(cb_rx_received_calls == 1);
    assert(g_rx_in_progress == false);
    assert(cb_rx_frame_start_calls == 1);
    assert(mock_atomic_depth == 0);

    /* (b2) MP-06: Back-to-back coalesced RX_SYNC1_DETECT | RX_PACKET_RECEIVED
     *      where Packet 1 completed and Packet 2 is actively receiving must restore
     *      g_rx_in_progress = true and invoke on_rx_frame_start after draining Packet 1. */
    mock_peek_buf[0] = 20u;
    mock_peek_buf[1] = 0x61u;
    mock_peek_buf[2] = 0x88u;
    mock_peek_len = 10u; /* Active incoming Packet 2 */
    mock_rx_single_released = false;
    cb_rx_received_calls = 0;
    cb_rx_frame_start_calls = 0;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT | RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(cb_rx_received_calls == 1);
    assert(g_rx_in_progress == true);
    assert(g_bcmatch_fired == false);
    assert(g_bcmatch_stage == 0u);
    assert(mock_set_rx_fifo_threshold_last == (RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u));
    assert(cb_rx_frame_start_calls == 2);
    assert(mock_atomic_depth == 0);

    /* (b3) Round 3: Back-to-back RX_PACKET_RECEIVED alone (threshold previously disarmed
     *      by Packet 1's ALMOST_FULL) with Packet 2 actively RECEIVING must re-arm BCMATCH
     *      threshold and clear g_bcmatch_fired / g_bcmatch_stage. */
    mock_set_rx_fifo_threshold_last = RAIL_FIFO_THRESHOLD_DISABLED;
    g_bcmatch_fired = true;
    g_bcmatch_stage = 1u;
    mock_rx_single_released = false;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(g_rx_in_progress == true);
    assert(g_bcmatch_fired == false);
    assert(g_bcmatch_stage == 0u);
    assert(mock_set_rx_fifo_threshold_last == (RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u));
    assert(mock_atomic_depth == 0);

    /* Packet 2 completes with no further incoming packet -> g_rx_in_progress clears. */
    mock_peek_len = 0u;
    mock_rx_single_released = false;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(cb_rx_received_calls == 3);
    assert(g_rx_in_progress == false);
    assert(mock_atomic_depth == 0);

    /* (c) MP-03: Nested RAIL IRQ re-entrancy (BCMATCH preempting wrapped RX EOF)
     *     must not corrupt g_rx_scratch because BCMATCH uses a stack-local buffer. */
    mock_rx_pkt_buf[0] = 10u; /* PHR */
    for (uint8_t i = 1u; i < 11u; i++) {
        mock_rx_pkt_buf[i] = 0xAAu;
    }
    mock_rx_pkt_len = 11u;
    mock_rx_pkt_first_portion = 5u; /* Force wrapped RX FIFO -> RAIL_CopyRxPacket(g_rx_scratch) */
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;
    mock_rx_single_released = false;
    cb_rx_received_calls = 0;
    cb_header_prefix_calls = 0;
    test_am_nested_bcmatch_fired = false;
    mock_on_copy_rx_packet = test_am_inject_nested_bcmatch;

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    mock_on_copy_rx_packet = NULL;
    assert(test_am_nested_bcmatch_fired == true);
    assert(cb_header_prefix_calls == 1);
    assert(cb_header_prefix_last_len == 18u);
    assert(cb_header_prefix_last[0] == 0x61u);
    assert(cb_header_prefix_last[2] == 0xCCu);
    assert(cb_rx_received_calls == 1);
    assert(cb_rx_last_len == 10u);
    for (size_t i = 0u; i < 10u; i++) {
        assert(cb_rx_last_psdu[i] == 0xAAu);
    }
    assert(mock_atomic_depth == 0);
    mock_peek_len = 0u;

    /* (d) MP-08: Calibration retry backoff gates lock-free fast-path cal_due using
     *     32-bit g_cal_retry_after_32 + g_cal_retry_backoff_active. */
    g_rx_in_progress = false;
    g_bcmatch_fired = false;
    mock_radio_state = RAIL_RF_STATE_RX_ACTIVE;
    mock_time_us = 200000u;
    (void)rail_hal_now_us();
    mock_calibrate_calls = 0;
    mock_calibrate_ret = RAIL_STATUS_INVALID_STATE;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 1);
    assert(g_cal_needed == true);
    assert(g_cal_retry_backoff_active == true);
    assert(g_cal_retry_after_32 == (uint32_t)g_cal_retry_after_us);

    /* During the 1 s backoff, fast-path must short-circuit with 0 RAIL_GetRadioState calls. */
    int rstate_before = mock_get_radio_state_calls;
    mock_time_us += 500000u;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_get_radio_state_calls == rstate_before);
    assert(mock_calibrate_calls == 1);

    /* Once backoff expires, calibration retries and clears backoff state on success. */
    mock_calibrate_ret = RAIL_STATUS_NO_ERROR;
    mock_time_us += 500000u;
    assert(rail_hal_poll_tx_complete_ex(true) == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_calibrate_calls == 2);
    assert(g_cal_needed == false);
    assert(g_cal_retry_backoff_active == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_am_mp03_mp06_mp07_mp08_details_err_coalesced_rx_nested_bcmatch_and_cal_backoff\n");
}

static bool test_an_preempt_injected = false;
static RAIL_Events_t test_an_preempt_event = 0u;

static void test_an_inject_preempt_on_incoming(void)
{
    if (test_an_preempt_injected) {
        return;
    }
    test_an_preempt_injected = true;
    /* Clear mock_peek_len before injecting EOF/abort so coalesced back-to-back check
     * inside RX_PACKET_RECEIVED sees no second packet. */
    mock_peek_len = 0u;
    mock_registered_cb(g_rail_handle, test_an_preempt_event);
}

static void test_an_bcmatch_epoch_guard_suppresses_stale_preempted_callback(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* (a) Preempting RAIL_EVENT_RX_PACKET_RECEIVED during BCMATCH increments g_rx_frame_epoch
     *     and suppresses stale on_header_prefix callback. */
    mock_time_us = 50000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    uint32_t epoch_after_sync = g_rx_frame_epoch;
    assert(epoch_after_sync > 0u);

    mock_rx_pkt_buf[0] = 22u;
    mock_rx_pkt_buf[1] = 0x61u;
    mock_rx_pkt_buf[2] = 0x88u;
    for (uint8_t i = 3u; i < 23u; i++) {
        mock_rx_pkt_buf[i] = 0x55u;
    }
    mock_rx_pkt_len = 23u;
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;
    mock_rx_single_released = false;

    mock_peek_buf[0] = 22u;
    mock_peek_buf[1] = 0x61u;
    mock_peek_buf[2] = 0x88u;
    for (uint8_t i = 3u; i < 19u; i++) {
        mock_peek_buf[i] = 0x55u;
    }
    mock_peek_len = 19u;
    mock_peek_first_portion = 0u;

    cb_header_prefix_calls = 0;
    cb_rx_received_calls = 0;
    test_an_preempt_injected = false;
    test_an_preempt_event = RAIL_EVENT_RX_PACKET_RECEIVED;
    mock_on_get_rx_incoming = test_an_inject_preempt_on_incoming;

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    mock_on_get_rx_incoming = NULL;

    assert(test_an_preempt_injected == true);
    assert(g_rx_frame_epoch == epoch_after_sync + 1u);
    assert(cb_rx_received_calls == 1);
    assert(cb_header_prefix_calls == 0);
    assert(g_bcmatch_fired == false);
    assert(mock_atomic_depth == 0);

    /* (b) Preempting RAIL_EVENT_RX_PACKET_ABORTED during BCMATCH also suppresses stale callback. */
    mock_time_us = 60000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    epoch_after_sync = g_rx_frame_epoch;

    mock_peek_buf[0] = 22u;
    mock_peek_buf[1] = 0x61u;
    mock_peek_buf[2] = 0x88u;
    for (uint8_t i = 3u; i < 19u; i++) {
        mock_peek_buf[i] = 0x66u;
    }
    mock_peek_len = 19u;
    mock_peek_first_portion = 0u;

    cb_header_prefix_calls = 0;
    cb_rx_abort_calls = 0;
    test_an_preempt_injected = false;
    test_an_preempt_event = RAIL_EVENT_RX_PACKET_ABORTED;
    mock_on_get_rx_incoming = test_an_inject_preempt_on_incoming;

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    mock_on_get_rx_incoming = NULL;

    assert(test_an_preempt_injected == true);
    assert(g_rx_frame_epoch == epoch_after_sync + 1u);
    assert(cb_rx_abort_calls == 1);
    assert(cb_header_prefix_calls == 0);
    assert(g_bcmatch_fired == false);
    assert(mock_atomic_depth == 0);

    /* (c) Preempting RAIL_EVENT_RX_PACKET_ABORTED during stage-0->stage-1 extended-address
     *     re-arm must NOT mutate g_bcmatch_stage or re-arm RX FIFO threshold for the stale frame. */
    mock_time_us = 70000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    epoch_after_sync = g_rx_frame_epoch;

    /* FCF: Data (0x01), SecEn (0x08), PAN Compress (0x40), Dst=Ext(3), Ver=2015(2), Src=Ext(3) -> 0xEC49 */
    mock_peek_buf[0] = 40u; /* PHR */
    mock_peek_buf[1] = 0x49u;
    mock_peek_buf[2] = 0xECu;
    for (uint8_t i = 3u; i < 19u; i++) {
        mock_peek_buf[i] = 0x77u;
    }
    mock_peek_len = 19u;
    mock_peek_first_portion = 0u;

    cb_header_prefix_calls = 0;
    test_an_preempt_injected = false;
    test_an_preempt_event = RAIL_EVENT_RX_PACKET_ABORTED;
    mock_on_get_rx_incoming = test_an_inject_preempt_on_incoming;

    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_FIFO_ALMOST_FULL);
    mock_on_get_rx_incoming = NULL;

    assert(test_an_preempt_injected == true);
    assert(g_rx_frame_epoch == epoch_after_sync + 1u);
    assert(g_bcmatch_stage == 0u);
    assert(mock_set_rx_fifo_threshold_last == RAIL_FIFO_THRESHOLD_DISABLED);
    assert(cb_header_prefix_calls == 0);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_an_bcmatch_epoch_guard_suppresses_stale_preempted_callback\n");
}

static void test_ap_r4_sample_energy_rearms_rx_fifo_threshold_on_channel_switch(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* Disarm RX FIFO threshold as if a prior BCMATCH fired, then switch channels via ED sample. */
    mock_set_rx_fifo_threshold_last = RAIL_FIFO_THRESHOLD_DISABLED;
    int thresh_calls_before = mock_set_rx_fifo_threshold_calls;
    mock_rssi_qdbm = -82 * 4;

    int8_t ed = rail_hal_sample_energy_dbm(20u, 256u);
    assert(ed == -82);
    assert(g_active_channel == 20u);
    assert(mock_set_rx_fifo_threshold_calls == thresh_calls_before + 1);
    assert(mock_set_rx_fifo_threshold_last == (RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u));
    assert(mock_atomic_depth == 0);

    /* Also verify pending_rx_channel_sync flush re-arms the threshold even on the same channel. */
    mock_set_rx_fifo_threshold_last = RAIL_FIFO_THRESHOLD_DISABLED;
    thresh_calls_before = mock_set_rx_fifo_threshold_calls;
    g_pending_rx_channel_sync = true;
    mock_rssi_qdbm = -79 * 4;

    ed = rail_hal_sample_energy_dbm(20u, 256u);
    assert(ed == -79);
    assert(g_pending_rx_channel_sync == false);
    assert(mock_set_rx_fifo_threshold_calls == thresh_calls_before + 1);
    assert(mock_set_rx_fifo_threshold_last == (RAIL_HAL_BCMATCH_THRESHOLD_BYTES + 1u));
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ap_r4_sample_energy_rearms_rx_fifo_threshold_on_channel_switch\n");
}

static void test_aq_r4_back_to_back_rx_without_sync1_refreshes_rx_start_watchdog(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 10) == RAIL_HAL_OK);

    /* Packet 1 starts at t = 10000 us -> g_rx_start_us = 9840 us (preamble-aligned). */
    mock_time_us = 10000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    uint64_t old_start = g_rx_start_us;
    assert(old_start == 9840ULL);
    assert(g_rx_in_progress == true);

    /* 4.5 ms later, Packet 1 completes via RX_PACKET_RECEIVED WITHOUT coalesced SYNC1,
     * while Packet 2 is already actively RECEIVING in the RX FIFO. */
    mock_time_us = 14500u;
    mock_rx_pkt_buf[0] = 5u;
    mock_rx_pkt_buf[1] = 0x02u;
    mock_rx_pkt_buf[2] = 0x00u;
    mock_rx_pkt_buf[3] = 0x33u;
    mock_rx_pkt_buf[4] = 0x11u;
    mock_rx_pkt_buf[5] = 0x22u;
    mock_rx_pkt_len = 6u;
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;
    mock_rx_single_released = false;

    mock_peek_buf[0] = 20u;
    mock_peek_buf[1] = 0x61u;
    mock_peek_buf[2] = 0x88u;
    mock_peek_len = 10u; /* Packet 2 actively RAIL_RX_PACKET_RECEIVING */

    cb_rx_received_calls = 0;
    cb_rx_abort_calls = 0;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);

    assert(cb_rx_received_calls == 1);
    assert(g_rx_in_progress == true);
    assert(g_rx_start_us == 14500ULL);
    assert(g_rx_start_us > old_start);
    assert(mock_atomic_depth == 0);

    /* Advance past old_start + 5000 us (to 15340 us = old_start + 5500 us, only 840 us
     * into Packet 2): the 5 ms RX watchdog MUST NOT expire prematurely. */
    mock_time_us = (uint32_t)(old_start + 5500ULL);
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    rail_hal_service_rx_watchdog();
    assert(g_rx_in_progress == true);
    assert(g_diag_rx_watchdog_reset_count == 0u);
    assert(cb_rx_abort_calls == 0);
    assert(mock_atomic_depth == 0);

    /* Once >5000 us elapses after the refreshed g_rx_start_us (14500 + 5001 = 19501 us),
     * the RX watchdog expires normally. */
    mock_time_us = 14500u + 5001u;
    assert(rail_hal_poll_tx_complete_ex(false) == RAIL_HAL_TX_IN_FLIGHT);
    rail_hal_service_rx_watchdog();
    assert(g_rx_in_progress == false);
    assert(g_diag_rx_watchdog_reset_count == 1u);
    assert(cb_rx_abort_calls == 1);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_aq_r4_back_to_back_rx_without_sync1_refreshes_rx_start_watchdog\n");
}

static void test_ar_r1_f2_poll_tx_complete_split_from_calibration(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    /* Arm calibration and complete a host TX. */
    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_CAL_NEEDED);
    assert(g_cal_needed == true);

    /* rail_hal_poll_tx_complete() consumes TX completion without calling RAIL_Idle/RAIL_Calibrate. */
    int idle_before = mock_idle_calls;
    int cal_before = mock_calibrate_calls;
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_IN_FLIGHT);
    assert(mock_idle_calls == idle_before);
    assert(mock_calibrate_calls == cal_before);
    assert(g_cal_needed == true);

    /* rail_hal_service_calibration(false) suppresses calibration; true runs it cleanly. */
    rail_hal_service_calibration(false);
    assert(mock_calibrate_calls == cal_before);
    assert(g_cal_needed == true);

    rail_hal_service_calibration(true);
    assert(mock_idle_calls == idle_before + 1);
    assert(mock_calibrate_calls == cal_before + 1);
    assert(g_cal_needed == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_ar_r1_f2_poll_tx_complete_split_from_calibration\n");
}

static uint64_t calc_csma_worst_case_us(const RAIL_CsmaConfig_t *cfg)
{
    uint64_t total_us = 0ULL;
    for (uint8_t k = 0u; k < cfg->csmaTries; k++) {
        uint8_t be = (uint8_t)(((uint16_t)cfg->csmaMinBoExp + k <= cfg->csmaMaxBoExp)
            ? (cfg->csmaMinBoExp + k)
            : cfg->csmaMaxBoExp);
        total_us += ((uint64_t)((1u << be) - 1u) * 320ULL) + (uint64_t)RAIL_HAL_CCA_DURATION_US;
    }
    return total_us;
}

static void test_as_r2_f2_exact_csma_clamp_and_needs_tx_poll(void)
{
    reset_mocks();
    rail_hal_rx_callbacks_t cbs = make_test_callbacks();
    assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);

    const uint8_t frame[5] = { 0x02u, 0x00u, 0x01u, 0x11u, 0x22u };

    /* 1) (min_be=4, max_be=8, max_backoffs=4): max_be clamped <= 6, worst-case + 5 ms <= 95 ms. */
    const rail_hal_csma_t v1 = { .max_backoffs = 4u, .min_be = 4u, .max_be = 8u, .cca_enabled = true };
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &v1) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaTries >= 1u && mock_last_csma_cfg.csmaTries <= 5u);
    assert(mock_last_csma_cfg.csmaMaxBoExp <= 6u);
    assert(calc_csma_worst_case_us(&mock_last_csma_cfg) + 5000ULL <= RAIL_HAL_HOST_TX_WATCHDOG_US);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* 2) (min_be=5, max_be=7, max_backoffs=4): clamped to 4 tries, worst-case + 5 ms <= 95 ms. */
    const rail_hal_csma_t v2 = { .max_backoffs = 4u, .min_be = 5u, .max_be = 7u, .cca_enabled = true };
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &v2) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaTries == 4u);
    assert(mock_last_csma_cfg.csmaMinBoExp == 5u);
    assert(mock_last_csma_cfg.csmaMaxBoExp == 6u);
    assert(calc_csma_worst_case_us(&mock_last_csma_cfg) + 5000ULL <= RAIL_HAL_HOST_TX_WATCHDOG_US);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);

    /* 3) (min_be=6, max_be=6, max_backoffs=4): 5 tries would be 106.44 ms > 95 ms -> clamped to 4 tries. */
    const rail_hal_csma_t v3 = { .max_backoffs = 4u, .min_be = 6u, .max_be = 6u, .cca_enabled = true };
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &v3) == RAIL_HAL_OK);
    assert(mock_last_csma_cfg.csmaTries == 4u);
    assert(mock_last_csma_cfg.csmaMinBoExp == 6u);
    assert(mock_last_csma_cfg.csmaMaxBoExp == 6u);
    assert(calc_csma_worst_case_us(&mock_last_csma_cfg) + 5000ULL <= RAIL_HAL_HOST_TX_WATCHDOG_US);
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(rail_hal_poll_tx_complete() == RAIL_HAL_TX_COMPLETE_OK);

    /* 4) rail_hal_needs_tx_poll() lock-free fast-path checks. */
    assert(rail_hal_needs_tx_poll() == false);

    /* Active RX under 5 ms watchdog -> false; over 5 ms -> true. */
    mock_time_us = 20000u;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_SYNC1_DETECT);
    mock_time_us = 22000u;
    assert(rail_hal_needs_tx_poll() == false);
    mock_time_us = 26000u;
    assert(rail_hal_needs_tx_poll() == true);
    g_rx_in_progress = false;
    assert(rail_hal_needs_tx_poll() == false);

    /* Deferred sync / active TX / latched completion flags each return true. */
    g_pending_rx_channel_sync = true;
    assert(rail_hal_needs_tx_poll() == true);
    g_pending_rx_channel_sync = false;

    g_pending_tx_power_sync = true;
    assert(rail_hal_needs_tx_poll() == true);
    g_pending_tx_power_sync = false;

    g_pending_rx_fifo_reset = true;
    assert(rail_hal_needs_tx_poll() == true);
    g_pending_rx_fifo_reset = false;

    g_ack_tx_in_flight = true;
    assert(rail_hal_needs_tx_poll() == true);
    g_ack_tx_in_flight = false;

    g_host_tx_in_flight = true;
    assert(rail_hal_needs_tx_poll() == true);
    g_host_tx_in_flight = false;

    g_tx_poll_state = RAIL_HAL_TX_COMPLETE_OK;
    assert(rail_hal_needs_tx_poll() == true);
    g_tx_poll_state = RAIL_HAL_TX_IN_FLIGHT;
    assert(rail_hal_needs_tx_poll() == false);
    assert(mock_atomic_depth == 0);

    printf("[PASS] test_as_r2_f2_exact_csma_clamp_and_needs_tx_poll\n");
}

int main(void)
{
    test_a_init_configures_pa_and_tx_power();
    test_b_rx_isr_drains_oldest_complete_and_releases_packets();
    test_c_tx_fifo_busy_guard_host_vs_ack();
    test_d_ack_tx_completion_does_not_clobber_host_poll_state();
    test_e_scheduled_tx_deadline_and_wraparound_guards();
    test_f_factory_eui64_from_devinfo();
    test_g_p0_1_rx_fifo_threshold_disarm_and_rearm();
    test_h_p0_2_radio_state_bitmask_idle_rx_tx();
    test_i_p0_3_rx_time_frame_end_adjustment();
    test_j_p1_1_csma_clamping_and_wraparound();
    test_k_p2_newest_peek_spurious_tx_and_null_short_frames();
    test_l_opt_zero_copy_contiguous_vs_wrapped_rx();
    test_m_cal_config_event_and_tx_to_rx_timing();
    test_n_radioaes_ecb_encrypt_blocks();
    test_o_config_events_failure_returns_hardware_fault();
    test_p_sched_error_maps_to_tx_deadline_missed();
    test_q_32bit_rail_time_wraparound();
    test_r_bcmatch_incoming_wrapped_and_2stage_extended();
    test_s_ack_abort_tx_and_csma_preemption();
    test_t_single_cca_scheduled_tx_rssi_and_abort_tx();
    test_u_radioaes_mask_warmup_and_single_tx_fifo_write();
    test_v_nvic_flattening_starves_csma_until_65ms_watchdog_fault();
    test_w_250_back_to_back_tx_rx_bursts_zero_watchdog_zero_flattening();
    test_x_cca_rssi_rx_deferral_5ms_and_256_cycles();
    test_y_diag_counters_preempt_late_fallback_and_rx_watchdog();
    test_z_ack_fallback_320us_ignore_abort_clear_and_rx_watchdog_callback();
    test_aa_abort_tx_ack_guard_in_flight_tx_power_cache_and_hardening();
    test_ab_blind_e_atomic_rx_watchdog_cal_idle_and_init_power_clamp();
    test_ac_round4_deferred_rx_watchdog_bounded_cal_idle_and_tx_abort_filter();
    test_ad_round5_rx_abort_unconsumed_tx_err_and_stale_ignore_clear();
    test_ae_round7_rx_watchdog_atomic_and_in_progress_guard();
    test_af_micro_hop_channel_switch_tx_busy_pending_sync_and_stale_rx_drop();
    test_ag_round2_tx_busy_deferral_power_clamp_split_stop_and_init();
    test_ah_round3_tx_power_sentinel_abort_counter_deferred_fifo_and_cal_bailout();
    test_ai_round4_cal_preempt_rx_sync_fifo_reset_abort_and_ack_watchdog_stop();
    test_aj_rx_isr_drains_back_to_back_completed_packets_in_order();
    test_ak_r1_mp2_cal_due_64bit_bcmatch_29b_and_cached_ambient_rssi();
    test_al_r5_sample_energy_dbm_unmasked_irqs_and_early_preemption_bailout();
    test_am_mp03_mp06_mp07_mp08_details_err_coalesced_rx_nested_bcmatch_and_cal_backoff();
    test_an_bcmatch_epoch_guard_suppresses_stale_preempted_callback();
    /* Round 3: rail_hal_sample_energy_dbm flushes deferred g_pending_rx_channel_sync
     * even when requested channel == g_active_channel. */
    {
        reset_mocks();
        rail_hal_rx_callbacks_t cbs = make_test_callbacks();
        assert(rail_hal_init(&cbs, 15u, 0) == RAIL_HAL_OK);
        g_pending_rx_channel_sync = true;
        int start_rx_before = mock_start_rx_calls;
        mock_rssi_qdbm = -72 * 4;
        int8_t ed = rail_hal_sample_energy_dbm(15u, 256u);
        assert(mock_start_rx_calls == start_rx_before + 1);
        assert(g_pending_rx_channel_sync == false);
        assert(ed == -72);
        assert(mock_atomic_depth == 0);
        printf("[PASS] test_ao_r3_sample_energy_flushes_pending_rx_channel_sync\n");
    }
    test_ap_r4_sample_energy_rearms_rx_fifo_threshold_on_channel_switch();
    test_aq_r4_back_to_back_rx_without_sync1_refreshes_rx_start_watchdog();
    test_ar_r1_f2_poll_tx_complete_split_from_calibration();
    test_as_r2_f2_exact_csma_clamp_and_needs_tx_poll();
    printf("ALL 45 C99 REGRESSION TESTS PASSED\n");
    return 0;
}
