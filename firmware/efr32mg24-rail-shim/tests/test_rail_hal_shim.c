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
static RAIL_TxPowerConfig_t g_mock_pa_cfg = { .mode = 1u, .voltage = 1800u, .rampTime = 10u };

static RAIL_EventsCallback_t mock_registered_cb = NULL;
static RAIL_Time_t mock_time_us = 10000u;
static RAIL_RadioState_t mock_radio_state = RAIL_RF_STATE_RX;

static int mock_config_tx_power_calls = 0;
static const RAIL_TxPowerConfig_t *mock_config_tx_power_last_cfg = NULL;
static RAIL_Status_t mock_config_tx_power_ret = RAIL_STATUS_NO_ERROR;

static int mock_set_tx_power_dbm_calls = 0;
static RAIL_TxPower_t mock_set_tx_power_dbm_last = 0;
static RAIL_Status_t mock_set_tx_power_dbm_ret = RAIL_STATUS_NO_ERROR;

static int mock_reset_fifo_calls = 0;
static int mock_write_tx_fifo_calls = 0;
static int mock_start_tx_calls = 0;
static int mock_start_sched_tx_calls = 0;
static int mock_start_csma_tx_calls = 0;
static int mock_start_sched_csma_tx_calls = 0;

static int mock_get_rx_packet_info_calls = 0;
static RAIL_RxPacketHandle_t mock_get_rx_packet_info_last_handle = RAIL_RX_PACKET_HANDLE_INVALID;
static int mock_release_rx_packet_calls = 0;

static uint8_t mock_rx_pkt_buf[16];
static uint16_t mock_rx_pkt_len = 0u;
static RAIL_RxPacketStatus_t mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;

static int cb_rx_received_calls = 0;
static uint8_t cb_rx_last_psdu[128];
static size_t cb_rx_last_len = 0u;
static int cb_rx_abort_calls = 0;

static void reset_mocks(void)
{
    mock_atomic_depth = 0;
    mock_registered_cb = NULL;
    mock_time_us = 10000u;
    mock_radio_state = RAIL_RF_STATE_RX;

    mock_config_tx_power_calls = 0;
    mock_config_tx_power_last_cfg = NULL;
    mock_config_tx_power_ret = RAIL_STATUS_NO_ERROR;

    mock_set_tx_power_dbm_calls = 0;
    mock_set_tx_power_dbm_last = 0;
    mock_set_tx_power_dbm_ret = RAIL_STATUS_NO_ERROR;

    mock_reset_fifo_calls = 0;
    mock_write_tx_fifo_calls = 0;
    mock_start_tx_calls = 0;
    mock_start_sched_tx_calls = 0;
    mock_start_csma_tx_calls = 0;
    mock_start_sched_csma_tx_calls = 0;

    mock_get_rx_packet_info_calls = 0;
    mock_get_rx_packet_info_last_handle = RAIL_RX_PACKET_HANDLE_INVALID;
    mock_release_rx_packet_calls = 0;

    memset(mock_rx_pkt_buf, 0, sizeof(mock_rx_pkt_buf));
    mock_rx_pkt_len = 0u;
    mock_rx_pkt_status = RAIL_RX_PACKET_READY_SUCCESS;

    cb_rx_received_calls = 0;
    memset(cb_rx_last_psdu, 0, sizeof(cb_rx_last_psdu));
    cb_rx_last_len = 0u;
    cb_rx_abort_calls = 0;
}

/* ---------------------------------------------------------------------------
 * Mock RAIL / PA / SE implementations
 * --------------------------------------------------------------------------- */

RAIL_Handle_t RAIL_Init(RAIL_Config_t *railCfg, void *cb)
{
    (void)cb;
    mock_registered_cb = (railCfg != NULL) ? railCfg->eventsCallback : NULL;
    return &g_dummy_handle_storage;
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
    (void)config;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_Config2p4GHzRadio(RAIL_Handle_t handle)
{
    (void)handle;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_SetPromiscuousMode(RAIL_Handle_t handle, bool enable)
{
    (void)handle;
    (void)enable;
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
    (void)mask;
    (void)options;
    return RAIL_STATUS_NO_ERROR;
}

uint16_t RAIL_SetRxFifoThreshold(RAIL_Handle_t handle, uint16_t threshold)
{
    (void)handle;
    return threshold;
}

RAIL_Status_t RAIL_ConfigEvents(RAIL_Handle_t handle, RAIL_Events_t mask, RAIL_Events_t events)
{
    (void)handle;
    (void)mask;
    (void)events;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_StartRx(RAIL_Handle_t handle, uint16_t channel, const void *schedulerInfo)
{
    (void)handle;
    (void)channel;
    (void)schedulerInfo;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Time_t RAIL_GetTime(void)
{
    return mock_time_us;
}

int16_t RAIL_GetRssi(RAIL_Handle_t handle, bool wait)
{
    (void)handle;
    (void)wait;
    return -360; /* -90 dBm in quarter-dBm */
}

RAIL_RadioState_t RAIL_GetRadioState(RAIL_Handle_t handle)
{
    (void)handle;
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
    return RAIL_STATUS_NO_ERROR;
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
    (void)config;
    (void)schedulerInfo;
    mock_start_sched_tx_calls++;
    return RAIL_STATUS_NO_ERROR;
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
    (void)csmaConfig;
    (void)schedulerInfo;
    mock_start_csma_tx_calls++;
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
    (void)scheduleTxConfig;
    (void)csmaConfig;
    (void)schedulerInfo;
    mock_start_sched_csma_tx_calls++;
    return RAIL_STATUS_NO_ERROR;
}

uint16_t RAIL_GetRxFifoBytesAvailable(RAIL_Handle_t handle)
{
    (void)handle;
    return 0u;
}

uint16_t RAIL_PeekRxPacket(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    uint8_t *pDst,
    uint16_t len,
    uint16_t offset)
{
    (void)handle;
    (void)packetHandle;
    (void)pDst;
    (void)len;
    (void)offset;
    return 0u;
}

RAIL_RxPacketHandle_t RAIL_GetRxPacketInfo(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    RAIL_RxPacketInfo_t *pPacketInfo)
{
    (void)handle;
    mock_get_rx_packet_info_calls++;
    mock_get_rx_packet_info_last_handle = packetHandle;
    if (mock_rx_pkt_len == 0u) {
        return RAIL_RX_PACKET_HANDLE_INVALID;
    }
    pPacketInfo->packetStatus = mock_rx_pkt_status;
    pPacketInfo->packetBytes = mock_rx_pkt_len;
    pPacketInfo->firstPortionBytes = mock_rx_pkt_len;
    pPacketInfo->firstPortionData = mock_rx_pkt_buf;
    pPacketInfo->lastPortionData = NULL;
    return (RAIL_RxPacketHandle_t)0x1234u;
}

RAIL_Status_t RAIL_GetRxPacketDetailsAlt(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    RAIL_RxPacketDetails_t *pPacketDetails)
{
    (void)handle;
    (void)packetHandle;
    pPacketDetails->timeReceived.packetTime = mock_time_us;
    pPacketDetails->rssi = -55;
    pPacketDetails->lqi = 240u;
    return RAIL_STATUS_NO_ERROR;
}

void RAIL_CopyRxPacket(uint8_t *pDest, const RAIL_RxPacketInfo_t *pPacketInfo)
{
    memcpy(pDest, pPacketInfo->firstPortionData, pPacketInfo->packetBytes);
}

RAIL_Status_t RAIL_ReleaseRxPacket(RAIL_Handle_t handle, RAIL_RxPacketHandle_t packetHandle)
{
    (void)handle;
    (void)packetHandle;
    mock_release_rx_packet_calls++;
    return RAIL_STATUS_NO_ERROR;
}

sl_status_t sl_se_init_command_context(sl_se_command_context_t *cmd_ctx)
{
    (void)cmd_ctx;
    return SL_STATUS_OK;
}

sl_status_t sl_se_deinit_command_context(sl_se_command_context_t *cmd_ctx)
{
    (void)cmd_ctx;
    return SL_STATUS_OK;
}

sl_status_t sl_se_aes_crypt_ecb(
    sl_se_command_context_t *cmd_ctx,
    const sl_se_key_descriptor_t *key,
    uint32_t mode,
    size_t length,
    const unsigned char *input,
    unsigned char *output)
{
    (void)cmd_ctx;
    (void)key;
    (void)mode;
    (void)length;
    (void)input;
    (void)output;
    return SL_STATUS_OK;
}

/* ---------------------------------------------------------------------------
 * Test RX callbacks
 * --------------------------------------------------------------------------- */

static void on_test_frame_received(
    void *ctx,
    const uint8_t *psdu,
    size_t psdu_len,
    uint64_t rx_end_us,
    int8_t rssi_dbm,
    uint8_t lqi)
{
    (void)ctx;
    (void)rx_end_us;
    (void)rssi_dbm;
    (void)lqi;
    cb_rx_received_calls++;
    cb_rx_last_len = psdu_len;
    if (psdu_len <= sizeof(cb_rx_last_psdu)) {
        memcpy(cb_rx_last_psdu, psdu, psdu_len);
    }
}

static void on_test_rx_abort(void *ctx)
{
    (void)ctx;
    cb_rx_abort_calls++;
}

static rail_hal_rx_callbacks_t make_test_callbacks(void)
{
    rail_hal_rx_callbacks_t cbs;
    memset(&cbs, 0, sizeof(cbs));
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

    printf("[PASS] test_a_init_configures_pa_and_tx_power\n");
}

static void test_b_rx_isr_reads_newest_once_and_never_releases_unheld(void)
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

    assert(mock_get_rx_packet_info_calls == 1);
    assert(mock_get_rx_packet_info_last_handle == RAIL_RX_PACKET_HANDLE_NEWEST);
    assert(mock_release_rx_packet_calls == 0);
    assert(cb_rx_received_calls == 1);
    assert(cb_rx_last_len == 5u);
    assert(cb_rx_last_psdu[0] == 0x02u && cb_rx_last_psdu[2] == 0x42u);

    /* A packet still RECEIVING must be ignored without callback or release. */
    mock_rx_pkt_status = RAIL_RX_PACKET_RECEIVING;
    mock_registered_cb(g_rail_handle, RAIL_EVENT_RX_PACKET_RECEIVED);
    assert(mock_get_rx_packet_info_calls == 2);
    assert(mock_release_rx_packet_calls == 0);
    assert(cb_rx_received_calls == 1);

    printf("[PASS] test_b_rx_isr_reads_newest_once_and_never_releases_unheld\n");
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
    int resets_after_ack = mock_reset_fifo_calls;

    /* Host TX (immediate, CCA, scheduled CCA) must all fail with RADIO_BUSY
     * WITHOUT touching/resetting the TX FIFO. */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(rail_hal_transmit_with_cca(false, 0u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(rail_hal_transmit_with_cca(true, now + 500u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(mock_reset_fifo_calls == resets_after_ack);
    assert(mock_atomic_depth == 0);

    /* Complete ACK TX. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_ack_tx_in_flight == false);

    /* 2. Start a host TX -> g_host_tx_in_flight becomes true. */
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_OK);
    assert(g_host_tx_in_flight == true);
    int resets_after_host = mock_reset_fifo_calls;

    /* ISR ACK TX must fail with RADIO_BUSY WITHOUT resetting TX FIFO. */
    assert(rail_hal_transmit_at(now + 192u, frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(mock_reset_fifo_calls == resets_after_host);
    assert(mock_atomic_depth == 0);

    /* Complete host TX. */
    mock_registered_cb(g_rail_handle, RAIL_EVENT_TX_PACKET_SENT);
    assert(g_host_tx_in_flight == false);

    /* 3. Radio hardware TX_ACTIVE bit must also reject TX without FIFO reset. */
    mock_radio_state = RAIL_RF_STATE_TX_ACTIVE;
    int resets_before_hw_busy = mock_reset_fifo_calls;
    assert(rail_hal_transmit_immediate(frame, sizeof(frame)) == RAIL_HAL_ERR_RADIO_BUSY);
    assert(mock_reset_fifo_calls == resets_before_hw_busy);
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
    uint64_t now = rail_hal_now_us();

    /* Past deadline (tx_time_us < now and == now). */
    assert(rail_hal_transmit_at(now - 1u, frame, sizeof(frame)) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_at(now, frame, sizeof(frame)) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now - 1u, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now, frame, sizeof(frame), &csma) == RAIL_HAL_ERR_TX_DEADLINE_MISSED);

    /* Lead time < RAIL_HAL_MIN_SCHEDULE_LEAD_US (30 us; also < 200 us). */
    assert(rail_hal_transmit_at(now + RAIL_HAL_MIN_SCHEDULE_LEAD_US - 1u, frame, sizeof(frame))
           == RAIL_HAL_ERR_TX_DEADLINE_MISSED);
    assert(rail_hal_transmit_with_cca(true, now + 10u, frame, sizeof(frame), &csma)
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

    /* Valid scheduled CCA TX just below 0x80000000ULL succeeds. */
    assert(rail_hal_transmit_with_cca(true, now + 0x7FFFFFFFULL, frame, sizeof(frame), &csma) == RAIL_HAL_OK);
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

int main(void)
{
    test_a_init_configures_pa_and_tx_power();
    test_b_rx_isr_reads_newest_once_and_never_releases_unheld();
    test_c_tx_fifo_busy_guard_host_vs_ack();
    test_d_ack_tx_completion_does_not_clobber_host_poll_state();
    test_e_scheduled_tx_deadline_and_wraparound_guards();
    test_f_factory_eui64_from_devinfo();
    printf("ALL 6 C99 REGRESSION TESTS PASSED\n");
    return 0;
}
