/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Host C99 regression test suite for ESP32-S3 bridge & onboard Zigbee NCP
 * audit fixes (MP-14 through MP-20).
 *
 * Links directly against real production translation units
 * (`usb_uart_bridge_main.c`, `zigbee_ncp_task.c`, `bridge_ctrl_fsm.c`,
 * `cmd_mode_parser.c`, `spinel_iid_mux.c`) using thin ESP-IDF/FreeRTOS mocks.
 *
 * Build & run on host:
 *   cc -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
 *      -DESP32S3_HOST_TEST \
 *      -DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE \
 *      -DCONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP \
 *      -Itests/mocks -Imain \
 *      main/spinel_iid_mux.c main/cmd_mode_parser.c main/bridge_ctrl_fsm.c \
 *      main/usb_uart_bridge_main.c main/zigbee_ncp_task.c \
 *      tests/test_esp32s3_audit_regressions.c \
 *      -o /tmp/test_esp32s3_audit_regressions
 *   /tmp/test_esp32s3_audit_regressions
 */

#include "mock_esp_idf.h"
#include "bridge_ctrl_fsm.h"
#include "cmd_mode_parser.h"
#include "spinel_iid_mux.h"
#include "zigbee_ncp_ffi.h"
#include "zigbee_ncp_task.h"

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * Host test seams exported by usb_uart_bridge_main.c and zigbee_ncp_task.c
 * under -DESP32S3_HOST_TEST
 * --------------------------------------------------------------------------- */
extern void tud_umount_cb(void);
extern void ncp_bridge_notify_uart_tx(void);
extern void esp32s3_hw_aes128_ccm_star_crypt(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *buf,
    size_t buf_len,
    uint8_t mic_len,
    bool encrypt,
    uint8_t *mic_out);

extern void bridge_test_reset_state(
    RingbufHandle_t usb_tx_rb0,
    RingbufHandle_t usb_tx_rb1,
    RingbufHandle_t uart_tx_rb0,
    RingbufHandle_t uart_tx_rb1,
    QueueHandle_t ctrl_q,
    TaskHandle_t usb_tx_h0,
    TaskHandle_t usb_tx_h1,
    TaskHandle_t usb_rx_h,
    TaskHandle_t uart_tx_h);
extern const bridge_ctrl_fsm_t *bridge_test_get_fsm(void);
extern bool bridge_test_get_in_boot(void);
extern bool bridge_test_get_cmd_mode(void);
extern void bridge_test_set_in_boot(bool in_boot);
extern void bridge_test_line_coding_cb(int itf, uint32_t bit_rate, uint8_t stop_bits, uint8_t parity, uint8_t data_bits);
extern void bridge_test_line_state_cb(int itf, bool dtr, bool rts);
extern void bridge_test_handle_cmd_mode_rx(const uint8_t *rx_buf, size_t rx_size);
extern void bridge_test_enter_mg24_bootloader(void);
extern void bridge_test_reboot_mg24(void);
extern void bridge_test_ota_maybe_confirm(void);
extern bool bridge_test_ota_is_confirmed(void);
extern void bridge_test_ncp_usb_tx(const uint8_t *data, size_t len);
extern void bridge_test_ncp_uart_tx(const uint8_t *hdlc_frame, size_t len);
extern bool bridge_test_uart_tx_drain_once(size_t *thread_byte_budget);
extern void bridge_test_uart_tx_enqueue_frame(uint8_t port_iid, const uint8_t *data, size_t len);
extern void bridge_test_set_pending_reset_stack(uint8_t port_iid, bool pending);
extern void bridge_test_set_pending_host_reset(uint8_t port_iid, uint16_t packed);
extern void bridge_test_set_pending_soft_reset_hdr(uint8_t port_iid, uint8_t hdr);
extern uint32_t bridge_test_get_usb_tx_drops(uint8_t port_iid);
extern void bridge_test_set_health_counters(uint32_t usb0, uint32_t usb1, uint32_t uart_tx, uint32_t uart_rx_ovf);
extern void bridge_test_set_shutting_down(bool shutting_down);
extern int bridge_test_ctrl_action_code_mg24_bootloader(void);
extern int bridge_test_ctrl_action_code_mg24_reboot(void);
extern size_t bridge_test_ctrl_action_msg_size(void);

extern int32_t ncp_test_nv_read(
    void *ctx,
    uint8_t sys_id,
    uint16_t item_id,
    uint16_t sub_id,
    uint8_t *out_buf,
    size_t out_cap);
extern void ncp_test_set_ready(bool ready);
extern void ncp_test_set_nvs_health(uint32_t writes, uint32_t max_us);
extern bool ncp_test_get_mg24_in_boot(void);

/* ---------------------------------------------------------------------------
 * Minimal test harness
 * --------------------------------------------------------------------------- */
static int g_tests_run = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, #cond); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U(a, b) do { \
    size_t _a = (size_t)(a); \
    size_t _b = (size_t)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (%zu) != %s (%zu)\n", \
                __func__, __LINE__, #a, _a, #b, _b); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_I(a, b) do { \
    int64_t _a = (int64_t)(a); \
    int64_t _b = (int64_t)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (%lld) != %s (%lld)\n", \
                __func__, __LINE__, #a, (long long)_a, #b, (long long)_b); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = g_tests_failed; \
    g_tests_run++; \
    fn(); \
    if (g_tests_failed == _before) { \
        printf("PASS: %s\n", #fn); \
    } \
} while (0)

/* ---------------------------------------------------------------------------
 * Mock FreeRTOS NOSPLIT RingBuffer
 * --------------------------------------------------------------------------- */
#define MOCK_RB_MAX_ITEMS 32U
#define MOCK_RB_MAX_ITEM_SIZE 2560U

typedef struct {
    size_t cap_bytes;
    size_t used_bytes;
    RingbufferType_t type;
    size_t head;
    size_t tail;
    size_t count;
    size_t item_lens[MOCK_RB_MAX_ITEMS];
    uint8_t items[MOCK_RB_MAX_ITEMS][MOCK_RB_MAX_ITEM_SIZE];
    bool checked_out;
    size_t checked_out_idx;
} mock_ringbuf_t;

static void mock_rb_init(mock_ringbuf_t *rb, size_t cap_bytes, RingbufferType_t type)
{
    memset(rb, 0, sizeof(*rb));
    rb->cap_bytes = cap_bytes;
    rb->type = type;
}

RingbufHandle_t xRingbufferCreate(size_t buf_size, RingbufferType_t type)
{
    mock_ringbuf_t *rb = (mock_ringbuf_t *)calloc(1U, sizeof(mock_ringbuf_t));
    if (rb != NULL) {
        mock_rb_init(rb, buf_size, type);
    }
    return (RingbufHandle_t)rb;
}

BaseType_t xRingbufferSend(RingbufHandle_t handle, const void *item, size_t item_size, TickType_t ticks)
{
    (void)ticks;
    mock_ringbuf_t *rb = (mock_ringbuf_t *)handle;
    if ((rb == NULL) || (item == NULL) || (item_size == 0U) || (item_size > MOCK_RB_MAX_ITEM_SIZE)) {
        return pdFALSE;
    }
    if ((rb->count >= MOCK_RB_MAX_ITEMS) || ((rb->used_bytes + item_size) > rb->cap_bytes)) {
        return pdFALSE;
    }
    memcpy(rb->items[rb->tail], item, item_size);
    rb->item_lens[rb->tail] = item_size;
    rb->tail = (rb->tail + 1U) % MOCK_RB_MAX_ITEMS;
    rb->count++;
    rb->used_bytes += item_size;
    return pdTRUE;
}

void *xRingbufferReceive(RingbufHandle_t handle, size_t *item_size, TickType_t ticks)
{
    (void)ticks;
    mock_ringbuf_t *rb = (mock_ringbuf_t *)handle;
    if ((rb == NULL) || (item_size == NULL) || (rb->count == 0U) || rb->checked_out) {
        if (item_size != NULL) {
            *item_size = 0U;
        }
        return NULL;
    }
    rb->checked_out = true;
    rb->checked_out_idx = rb->head;
    *item_size = rb->item_lens[rb->head];
    return (void *)rb->items[rb->head];
}

void *xRingbufferReceiveUpTo(RingbufHandle_t handle, size_t *item_size, TickType_t ticks, size_t max_size)
{
    (void)max_size;
    return xRingbufferReceive(handle, item_size, ticks);
}

void vRingbufferReturnItem(RingbufHandle_t handle, void *item)
{
    mock_ringbuf_t *rb = (mock_ringbuf_t *)handle;
    if ((rb == NULL) || (item == NULL) || !rb->checked_out) {
        return;
    }
    size_t idx = rb->checked_out_idx;
    rb->used_bytes -= rb->item_lens[idx];
    rb->item_lens[idx] = 0U;
    rb->head = (rb->head + 1U) % MOCK_RB_MAX_ITEMS;
    rb->count--;
    rb->checked_out = false;
}

size_t xRingbufferGetCurFreeSize(RingbufHandle_t handle)
{
    mock_ringbuf_t *rb = (mock_ringbuf_t *)handle;
    if (rb == NULL) {
        return 0U;
    }
    return rb->cap_bytes - rb->used_bytes;
}

/* ---------------------------------------------------------------------------
 * Mock FreeRTOS Queue (for s_ctrl_action_queue)
 * --------------------------------------------------------------------------- */
#define MOCK_Q_MAX_ITEMS 16U
#define MOCK_Q_MAX_ITEM_SIZE 64U

typedef struct {
    size_t item_size;
    size_t head;
    size_t tail;
    size_t count;
    uint8_t items[MOCK_Q_MAX_ITEMS][MOCK_Q_MAX_ITEM_SIZE];
} mock_queue_t;

static void mock_queue_init(mock_queue_t *q, size_t item_size)
{
    memset(q, 0, sizeof(*q));
    q->item_size = item_size;
}

QueueHandle_t xQueueCreate(UBaseType_t length, UBaseType_t item_size)
{
    (void)length;
    mock_queue_t *q = (mock_queue_t *)calloc(1U, sizeof(mock_queue_t));
    if (q != NULL) {
        mock_queue_init(q, item_size);
    }
    return (QueueHandle_t)q;
}

BaseType_t xQueueSend(QueueHandle_t handle, const void *item, TickType_t ticks)
{
    (void)ticks;
    mock_queue_t *q = (mock_queue_t *)handle;
    if ((q == NULL) || (item == NULL) || (q->count >= MOCK_Q_MAX_ITEMS) || (q->item_size > MOCK_Q_MAX_ITEM_SIZE)) {
        return pdFALSE;
    }
    memcpy(q->items[q->tail], item, q->item_size);
    q->tail = (q->tail + 1U) % MOCK_Q_MAX_ITEMS;
    q->count++;
    return pdTRUE;
}

BaseType_t xQueueReceive(QueueHandle_t handle, void *buf, TickType_t ticks)
{
    (void)ticks;
    mock_queue_t *q = (mock_queue_t *)handle;
    if ((q == NULL) || (buf == NULL) || (q->count == 0U)) {
        return pdFALSE;
    }
    memcpy(buf, q->items[q->head], q->item_size);
    q->head = (q->head + 1U) % MOCK_Q_MAX_ITEMS;
    q->count--;
    return pdTRUE;
}

BaseType_t xQueueReset(QueueHandle_t handle)
{
    mock_queue_t *q = (mock_queue_t *)handle;
    if (q != NULL) {
        q->head = 0U;
        q->tail = 0U;
        q->count = 0U;
    }
    return pdPASS;
}

/* ---------------------------------------------------------------------------
 * Mock ESP-IDF / TinyUSB / UART / OTA / NVS / AES state & stubs
 * --------------------------------------------------------------------------- */
static int g_dummy_usb_tx0_task = 1;
static int g_dummy_usb_tx1_task = 2;
static int g_dummy_usb_rx_task = 3;
static int g_dummy_uart_tx_task = 4;

static uint32_t g_mock_notify_usb_tx0 = 0U;
static uint32_t g_mock_notify_usb_tx1 = 0U;
static uint32_t g_mock_notify_usb_rx = 0U;
static uint32_t g_mock_notify_uart_tx = 0U;

static int64_t g_mock_time_us = 1000000LL;
static bool g_mock_tud_mounted = false;
static uint32_t g_mock_ota_confirm_calls = 0U;
static esp_err_t g_mock_ota_confirm_ret = ESP_OK;

static uint8_t g_mock_uart_tx_buf[4096];
static size_t g_mock_uart_tx_len = 0U;
static uint32_t g_mock_uart_tx_writes = 0U;

static esp_err_t g_mock_nvs_forced_err = ESP_OK;
static bool g_mock_nvs_has_blob = false;
static char g_mock_nvs_key[32];
static uint8_t g_mock_nvs_blob[1024];
static size_t g_mock_nvs_blob_len = 0U;

static uint32_t g_mock_aes_acquire_calls = 0U;
static uint32_t g_mock_aes_release_calls = 0U;
static uint32_t g_mock_aes_setkey_calls = 0U;
static uint32_t g_mock_aes_transform_calls = 0U;
static uint8_t g_mock_aes_key[16];

static void mock_reset_all_globals(void)
{
    g_mock_notify_usb_tx0 = 0U;
    g_mock_notify_usb_tx1 = 0U;
    g_mock_notify_usb_rx = 0U;
    g_mock_notify_uart_tx = 0U;
    g_mock_time_us = 1000000LL;
    g_mock_tud_mounted = false;
    g_mock_ota_confirm_calls = 0U;
    g_mock_ota_confirm_ret = ESP_OK;
    g_mock_uart_tx_len = 0U;
    g_mock_uart_tx_writes = 0U;
    memset(g_mock_uart_tx_buf, 0, sizeof(g_mock_uart_tx_buf));
    g_mock_nvs_forced_err = ESP_OK;
    g_mock_nvs_has_blob = false;
    g_mock_nvs_key[0] = '\0';
    g_mock_nvs_blob_len = 0U;
    g_mock_aes_acquire_calls = 0U;
    g_mock_aes_release_calls = 0U;
    g_mock_aes_setkey_calls = 0U;
    g_mock_aes_transform_calls = 0U;
    memset(g_mock_aes_key, 0, sizeof(g_mock_aes_key));
}

const char *esp_err_to_name(esp_err_t code)
{
    switch (code) {
        case ESP_OK: return "ESP_OK";
        case ESP_ERR_NVS_NOT_FOUND: return "ESP_ERR_NVS_NOT_FOUND";
        case ESP_ERR_NVS_INVALID_LENGTH: return "ESP_ERR_NVS_INVALID_LENGTH";
        default: return "ESP_ERR_MOCK";
    }
}

SemaphoreHandle_t xSemaphoreCreateMutex(void) { return (SemaphoreHandle_t)&g_dummy_usb_rx_task; }
BaseType_t xSemaphoreTake(SemaphoreHandle_t sem, TickType_t ticks) { (void)sem; (void)ticks; return pdTRUE; }
BaseType_t xSemaphoreGive(SemaphoreHandle_t sem) { (void)sem; return pdTRUE; }

BaseType_t xTaskNotifyGive(TaskHandle_t task)
{
    if (task == (TaskHandle_t)&g_dummy_usb_tx0_task) {
        g_mock_notify_usb_tx0++;
    } else if (task == (TaskHandle_t)&g_dummy_usb_tx1_task) {
        g_mock_notify_usb_tx1++;
    } else if (task == (TaskHandle_t)&g_dummy_usb_rx_task) {
        g_mock_notify_usb_rx++;
    } else if (task == (TaskHandle_t)&g_dummy_uart_tx_task) {
        g_mock_notify_uart_tx++;
    }
    return pdPASS;
}

BaseType_t xTaskNotify(TaskHandle_t task, uint32_t value, eNotifyAction action)
{
    (void)value;
    (void)action;
    return xTaskNotifyGive(task);
}

BaseType_t xTaskNotifyWait(uint32_t clear_entry, uint32_t clear_exit, uint32_t *notify_val, TickType_t ticks)
{
    (void)clear_entry; (void)clear_exit; (void)ticks;
    if (notify_val != NULL) { *notify_val = 0U; }
    return pdFALSE;
}

uint32_t ulTaskNotifyTake(BaseType_t clear_on_exit, TickType_t ticks)
{
    (void)clear_on_exit; (void)ticks;
    return 0U;
}

TickType_t xTaskGetTickCount(void) { return (TickType_t)(g_mock_time_us / 1000LL); }
TaskHandle_t xTaskGetCurrentTaskHandle(void) { return (TaskHandle_t)&g_dummy_usb_rx_task; }
UBaseType_t uxTaskGetStackHighWaterMark(TaskHandle_t task) { (void)task; return 2048U; }
BaseType_t xTaskCreatePinnedToCore(
    TaskFunction_t fn, const char *name, uint32_t stack, void *param,
    UBaseType_t prio, TaskHandle_t *created, BaseType_t core)
{
    (void)fn; (void)name; (void)stack; (void)param; (void)prio; (void)core;
    if (created != NULL) { *created = (TaskHandle_t)&g_dummy_usb_rx_task; }
    return pdPASS;
}
void vTaskDelay(TickType_t ticks) { (void)ticks; }

esp_err_t gpio_set_level(int gpio_num, uint32_t level) { (void)gpio_num; (void)level; return ESP_OK; }
esp_err_t gpio_config(const gpio_config_t *cfg) { (void)cfg; return ESP_OK; }

esp_err_t uart_driver_install(int port, int rx_sz, int tx_sz, int q_sz, QueueHandle_t *q, int intr_flags)
{
    (void)port; (void)rx_sz; (void)tx_sz; (void)q_sz; (void)intr_flags;
    if (q != NULL) { *q = NULL; }
    return ESP_OK;
}
esp_err_t uart_param_config(int port, const uart_config_t *cfg) { (void)port; (void)cfg; return ESP_OK; }
esp_err_t uart_set_rx_full_threshold(int port, int threshold) { (void)port; (void)threshold; return ESP_OK; }
esp_err_t uart_set_rx_timeout(int port, uint8_t tout) { (void)port; (void)tout; return ESP_OK; }
esp_err_t uart_set_pin(int port, int tx, int rx, int rts, int cts)
{
    (void)port; (void)tx; (void)rx; (void)rts; (void)cts;
    return ESP_OK;
}
esp_err_t uart_wait_tx_done(int port, TickType_t ticks) { (void)port; (void)ticks; return ESP_OK; }
esp_err_t uart_set_baudrate(int port, uint32_t baud) { (void)port; (void)baud; return ESP_OK; }
esp_err_t uart_set_stop_bits(int port, int stop_bits) { (void)port; (void)stop_bits; return ESP_OK; }
esp_err_t uart_set_parity(int port, int parity) { (void)port; (void)parity; return ESP_OK; }
esp_err_t uart_set_word_length(int port, int data_bits) { (void)port; (void)data_bits; return ESP_OK; }
esp_err_t uart_flush_input(int port) { (void)port; return ESP_OK; }
int uart_read_bytes(int port, void *buf, uint32_t len, TickType_t ticks)
{
    (void)port; (void)buf; (void)len; (void)ticks;
    return 0;
}
int uart_write_bytes(int port, const void *src, size_t size)
{
    (void)port;
    g_mock_uart_tx_writes++;
    if ((src != NULL) && (size > 0U) && ((g_mock_uart_tx_len + size) <= sizeof(g_mock_uart_tx_buf))) {
        memcpy(g_mock_uart_tx_buf + g_mock_uart_tx_len, src, size);
        g_mock_uart_tx_len += size;
    }
    return (int)size;
}

const esp_app_desc_t *esp_app_get_description(void)
{
    static const esp_app_desc_t desc = { .version = "test-1.0.0" };
    return &desc;
}

int esp_log_level_get(const char *tag) { (void)tag; return ESP_LOG_INFO; }
esp_err_t esp_efuse_mac_get_default(uint8_t *mac)
{
    if (mac != NULL) {
        mac[0] = 0xAAU; mac[1] = 0xBBU; mac[2] = 0xCCU;
        mac[3] = 0xDDU; mac[4] = 0xEEU; mac[5] = 0xFFU;
    }
    return ESP_OK;
}
esp_err_t esp_ota_mark_app_valid_cancel_rollback(void)
{
    g_mock_ota_confirm_calls++;
    return g_mock_ota_confirm_ret;
}
void esp_restart(void) {}
uint32_t esp_get_minimum_free_heap_size(void) { return 65536U; }
int esp_reset_reason(void) { return 1; }
esp_err_t esp_task_wdt_add(TaskHandle_t handle) { (void)handle; return ESP_OK; }
esp_err_t esp_task_wdt_reset(void) { return ESP_OK; }
int64_t esp_timer_get_time(void) { return g_mock_time_us; }

esp_err_t tinyusb_driver_install(const tinyusb_config_t *cfg) { (void)cfg; return ESP_OK; }
esp_err_t tinyusb_driver_uninstall(void) { return ESP_OK; }
esp_err_t tusb_cdc_acm_init(const tinyusb_config_cdcacm_t *cfg) { (void)cfg; return ESP_OK; }
size_t tinyusb_cdcacm_write_queue(tinyusb_cdcacm_itf_t itf, const uint8_t *in_buf, size_t in_size)
{
    (void)itf; (void)in_buf;
    return in_size;
}
bool tud_mounted(void) { return g_mock_tud_mounted; }
uint32_t tud_cdc_n_available(uint8_t itf) { (void)itf; return 0U; }
uint32_t tud_cdc_n_read(uint8_t itf, void *buf, uint32_t bufsize) { (void)itf; (void)buf; (void)bufsize; return 0U; }
bool tud_cdc_n_ready(uint8_t itf) { (void)itf; return g_mock_tud_mounted; }
bool tud_cdc_n_write_clear(uint8_t itf) { (void)itf; return true; }
uint32_t tud_cdc_n_write_available(uint8_t itf) { (void)itf; return 2048U; }
uint32_t tud_cdc_n_write_flush(uint8_t itf) { (void)itf; return 0U; }

void esp_aes_acquire_hardware(void) { g_mock_aes_acquire_calls++; }
void esp_aes_release_hardware(void) { g_mock_aes_release_calls++; }
uint8_t aes_hal_setkey(const uint8_t *key, uint8_t key_bytes, int mode)
{
    (void)mode;
    g_mock_aes_setkey_calls++;
    if ((key != NULL) && (key_bytes == 16U)) {
        memcpy(g_mock_aes_key, key, 16U);
    }
    return 0U;
}
/* Compact reference FIPS-197 AES-128-ECB block encrypt (test-only) */
static const uint8_t k_aes_sbox[256] = {
    0x63U, 0x7CU, 0x77U, 0x7BU, 0xF2U, 0x6BU, 0x6FU, 0xC5U, 0x30U, 0x01U, 0x67U, 0x2BU, 0xFEU, 0xD7U, 0xABU, 0x76U,
    0xCAU, 0x82U, 0xC9U, 0x7DU, 0xFAU, 0x59U, 0x47U, 0xF0U, 0xADU, 0xD4U, 0xA2U, 0xAFU, 0x9CU, 0xA4U, 0x72U, 0xC0U,
    0xB7U, 0xFDU, 0x93U, 0x26U, 0x36U, 0x3FU, 0xF7U, 0xCCU, 0x34U, 0xA5U, 0xE5U, 0xF1U, 0x71U, 0xD8U, 0x31U, 0x15U,
    0x04U, 0xC7U, 0x23U, 0xC3U, 0x18U, 0x96U, 0x05U, 0x9AU, 0x07U, 0x12U, 0x80U, 0xE2U, 0xEBU, 0x27U, 0xB2U, 0x75U,
    0x09U, 0x83U, 0x2CU, 0x1AU, 0x1BU, 0x6EU, 0x5AU, 0xA0U, 0x52U, 0x3BU, 0xD6U, 0xB3U, 0x29U, 0xE3U, 0x2FU, 0x84U,
    0x53U, 0xD1U, 0x00U, 0xEDU, 0x20U, 0xFCU, 0xB1U, 0x5BU, 0x6AU, 0xCBU, 0xBEU, 0x39U, 0x4AU, 0x4CU, 0x58U, 0xCFU,
    0xD0U, 0xEFU, 0xAAU, 0xFBU, 0x43U, 0x4DU, 0x33U, 0x85U, 0x45U, 0xF9U, 0x02U, 0x7FU, 0x50U, 0x3CU, 0x9FU, 0xA8U,
    0x51U, 0xA3U, 0x40U, 0x8FU, 0x92U, 0x9DU, 0x38U, 0xF5U, 0xBCU, 0xB6U, 0xDAU, 0x21U, 0x10U, 0xFFU, 0xF3U, 0xD2U,
    0xCDU, 0x0CU, 0x13U, 0xECU, 0x5FU, 0x97U, 0x44U, 0x17U, 0xC4U, 0xA7U, 0x7EU, 0x3DU, 0x64U, 0x5DU, 0x19U, 0x73U,
    0x60U, 0x81U, 0x4FU, 0xDCU, 0x22U, 0x2AU, 0x90U, 0x88U, 0x46U, 0xEEU, 0xB8U, 0x14U, 0xDEU, 0x5EU, 0x0BU, 0xDBU,
    0xE0U, 0x32U, 0x3AU, 0x0AU, 0x49U, 0x06U, 0x24U, 0x5CU, 0xC2U, 0xD3U, 0xACU, 0x62U, 0x91U, 0x95U, 0xE4U, 0x79U,
    0xE7U, 0xC8U, 0x37U, 0x6DU, 0x8DU, 0xD5U, 0x4EU, 0xA9U, 0x6CU, 0x56U, 0xF4U, 0xEAU, 0x65U, 0x7AU, 0xAEU, 0x08U,
    0xBAU, 0x78U, 0x25U, 0x2EU, 0x1CU, 0xA6U, 0xB4U, 0xC6U, 0xE8U, 0xDDU, 0x74U, 0x1FU, 0x4BU, 0xBDU, 0x8BU, 0x8AU,
    0x70U, 0x3EU, 0xB5U, 0x66U, 0x48U, 0x03U, 0xF6U, 0x0EU, 0x61U, 0x35U, 0x57U, 0xB9U, 0x86U, 0xC1U, 0x1DU, 0x9EU,
    0xE1U, 0xF8U, 0x98U, 0x11U, 0x69U, 0xD9U, 0x8EU, 0x94U, 0x9BU, 0x1EU, 0x87U, 0xE9U, 0xCEU, 0x55U, 0x28U, 0xDFU,
    0x8CU, 0xA1U, 0x89U, 0x0DU, 0xBFU, 0xE6U, 0x42U, 0x68U, 0x41U, 0x99U, 0x2DU, 0x0FU, 0xB0U, 0x54U, 0xBBU, 0x16U
};

static const uint8_t k_aes_rcon[10] = {
    0x01U, 0x02U, 0x04U, 0x08U, 0x10U, 0x20U, 0x40U, 0x80U, 0x1BU, 0x36U
};

static uint8_t aes_xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ (((x & 0x80U) != 0U) ? 0x1BU : 0x00U));
}

void aes_hal_transform_block(const void *input_block, void *output_block)
{
    g_mock_aes_transform_calls++;
    const uint8_t *in = (const uint8_t *)input_block;
    uint8_t *out = (uint8_t *)output_block;

    uint8_t rk[176];
    memcpy(rk, g_mock_aes_key, 16U);
    for (size_t i = 4U; i < 44U; i++) {
        uint8_t t0 = rk[(i - 1U) * 4U + 0U];
        uint8_t t1 = rk[(i - 1U) * 4U + 1U];
        uint8_t t2 = rk[(i - 1U) * 4U + 2U];
        uint8_t t3 = rk[(i - 1U) * 4U + 3U];
        if ((i % 4U) == 0U) {
            uint8_t tmp = t0;
            t0 = (uint8_t)(k_aes_sbox[t1] ^ k_aes_rcon[(i / 4U) - 1U]);
            t1 = k_aes_sbox[t2];
            t2 = k_aes_sbox[t3];
            t3 = k_aes_sbox[tmp];
        }
        rk[i * 4U + 0U] = (uint8_t)(rk[(i - 4U) * 4U + 0U] ^ t0);
        rk[i * 4U + 1U] = (uint8_t)(rk[(i - 4U) * 4U + 1U] ^ t1);
        rk[i * 4U + 2U] = (uint8_t)(rk[(i - 4U) * 4U + 2U] ^ t2);
        rk[i * 4U + 3U] = (uint8_t)(rk[(i - 4U) * 4U + 3U] ^ t3);
    }

    uint8_t s[16];
    for (size_t i = 0U; i < 16U; i++) {
        s[i] = (uint8_t)(in[i] ^ rk[i]);
    }

    for (size_t round = 1U; round <= 10U; round++) {
        uint8_t t[16];
        for (size_t i = 0U; i < 16U; i++) {
            t[i] = k_aes_sbox[s[i]];
        }
        /* ShiftRows */
        s[0]  = t[0];  s[1]  = t[5];  s[2]  = t[10]; s[3]  = t[15];
        s[4]  = t[4];  s[5]  = t[9];  s[6]  = t[14]; s[7]  = t[3];
        s[8]  = t[8];  s[9]  = t[13]; s[10] = t[2];  s[11] = t[7];
        s[12] = t[12]; s[13] = t[1];  s[14] = t[6];  s[15] = t[11];

        if (round < 10U) {
            for (size_t c = 0U; c < 4U; c++) {
                uint8_t a0 = s[4U * c + 0U];
                uint8_t a1 = s[4U * c + 1U];
                uint8_t a2 = s[4U * c + 2U];
                uint8_t a3 = s[4U * c + 3U];
                uint8_t xr = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                s[4U * c + 0U] = (uint8_t)(a0 ^ xr ^ aes_xtime((uint8_t)(a0 ^ a1)));
                s[4U * c + 1U] = (uint8_t)(a1 ^ xr ^ aes_xtime((uint8_t)(a1 ^ a2)));
                s[4U * c + 2U] = (uint8_t)(a2 ^ xr ^ aes_xtime((uint8_t)(a2 ^ a3)));
                s[4U * c + 3U] = (uint8_t)(a3 ^ xr ^ aes_xtime((uint8_t)(a3 ^ a0)));
            }
        }

        for (size_t i = 0U; i < 16U; i++) {
            s[i] ^= rk[round * 16U + i];
        }
    }

    memcpy(out, s, 16U);
}

void bootloader_random_enable(void) {}
void bootloader_random_disable(void) {}
void esp_fill_random(void *buf, size_t len) { if (buf != NULL) { memset(buf, 0x3CU, len); } }

esp_err_t nvs_flash_init(void) { return ESP_OK; }
esp_err_t nvs_flash_erase(void) { return ESP_OK; }
esp_err_t nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out_handle)
{
    (void)ns; (void)mode;
    if (out_handle != NULL) { *out_handle = 1U; }
    return ESP_OK;
}
esp_err_t nvs_get_blob(nvs_handle_t handle, const char *key, void *out_value, size_t *length)
{
    (void)handle;
    if (g_mock_nvs_forced_err != ESP_OK) {
        return g_mock_nvs_forced_err;
    }
    if (!g_mock_nvs_has_blob || (key == NULL) || (strcmp(key, g_mock_nvs_key) != 0)) {
        return ESP_ERR_NVS_NOT_FOUND;
    }
    if (length == NULL) {
        return ESP_FAIL;
    }
    if (out_value == NULL) {
        *length = g_mock_nvs_blob_len;
        return ESP_OK;
    }
    if (*length < g_mock_nvs_blob_len) {
        *length = g_mock_nvs_blob_len;
        return ESP_ERR_NVS_INVALID_LENGTH;
    }
    memcpy(out_value, g_mock_nvs_blob, g_mock_nvs_blob_len);
    *length = g_mock_nvs_blob_len;
    return ESP_OK;
}
esp_err_t nvs_set_blob(nvs_handle_t handle, const char *key, const void *value, size_t length)
{
    (void)handle; (void)key; (void)value; (void)length;
    return ESP_OK;
}
esp_err_t nvs_erase_key(nvs_handle_t handle, const char *key) { (void)handle; (void)key; return ESP_OK; }
esp_err_t nvs_commit(nvs_handle_t handle) { (void)handle; return ESP_OK; }

/* Rust FFI stubs required to link zigbee_ncp_task.c */
ZigbeeNcpHandle *zigbee_ncp_create(
    uint64_t coordinator_ieee, const uint8_t tclk_seed_32[32], zigbee_ncp_nv_vtable_t nv,
    zigbee_ncp_tx_fn znp_tx_cb, void *znp_tx_ctx, zigbee_ncp_tx_fn spinel_tx_cb, void *spinel_tx_ctx)
{
    (void)coordinator_ieee; (void)tclk_seed_32; (void)nv;
    (void)znp_tx_cb; (void)znp_tx_ctx; (void)spinel_tx_cb; (void)spinel_tx_ctx;
    return NULL;
}
void zigbee_ncp_destroy(ZigbeeNcpHandle *handle) { (void)handle; }
void zigbee_ncp_feed_znp_bytes(ZigbeeNcpHandle *handle, const uint8_t *data, size_t len, uint64_t now_us)
{
    (void)handle; (void)data; (void)len; (void)now_us;
}
void zigbee_ncp_feed_spinel_frame(ZigbeeNcpHandle *handle, const uint8_t *frame, size_t len, uint64_t now_us)
{
    (void)handle; (void)frame; (void)len; (void)now_us;
}
void zigbee_ncp_tick(ZigbeeNcpHandle *handle, uint64_t now_us) { (void)handle; (void)now_us; }
void zigbee_ncp_on_host_disconnect(ZigbeeNcpHandle *handle) { (void)handle; }
void zigbee_ncp_set_ot_stream_raw_meta(ZigbeeNcpHandle *handle, bool enabled) { (void)handle; (void)enabled; }
void zigbee_ncp_set_znp_tx_batching(ZigbeeNcpHandle *handle, bool enabled) { (void)handle; (void)enabled; }

/* ---------------------------------------------------------------------------
 * Shared fixture helper
 * --------------------------------------------------------------------------- */
static mock_ringbuf_t g_usb_tx_rb[2];
static mock_ringbuf_t g_uart_tx_rb[2];
static mock_queue_t g_ctrl_q;

static void fixture_reset(size_t usb_tx_cap, size_t uart_tx_cap)
{
    mock_reset_all_globals();
    mock_rb_init(&g_usb_tx_rb[0], usb_tx_cap, RINGBUF_TYPE_NOSPLIT);
    mock_rb_init(&g_usb_tx_rb[1], usb_tx_cap, RINGBUF_TYPE_NOSPLIT);
    mock_rb_init(&g_uart_tx_rb[0], uart_tx_cap, RINGBUF_TYPE_NOSPLIT);
    mock_rb_init(&g_uart_tx_rb[1], uart_tx_cap, RINGBUF_TYPE_NOSPLIT);
    mock_queue_init(&g_ctrl_q, bridge_test_ctrl_action_msg_size());

    bridge_test_reset_state(
        (RingbufHandle_t)&g_usb_tx_rb[0],
        (RingbufHandle_t)&g_usb_tx_rb[1],
        (RingbufHandle_t)&g_uart_tx_rb[0],
        (RingbufHandle_t)&g_uart_tx_rb[1],
        (QueueHandle_t)&g_ctrl_q,
        (TaskHandle_t)&g_dummy_usb_tx0_task,
        (TaskHandle_t)&g_dummy_usb_tx1_task,
        (TaskHandle_t)&g_dummy_usb_rx_task,
        (TaskHandle_t)&g_dummy_uart_tx_task
    );
    ncp_test_set_ready(false);
    ncp_test_set_nvs_health(0U, 0U);
    zigbee_ncp_set_mg24_bootloader(false);
}

/* ---------------------------------------------------------------------------
 * MP-16 / MP-17: Magic baudrate 150->300->1200, 's' stats command,
 * EXIT_BOOT_TO_MULTIPAN after tud_umount_cb / aborted flash, and s_in_boot parity
 * --------------------------------------------------------------------------- */
static void test_mp16_mp17_magic_baud_and_stats_command(void)
{
    fixture_reset(4096U, 4096U);

    /* Sequence 150 -> 300 -> 1200 on CDC 0 enters command mode */
    bridge_test_line_coding_cb(0, 150U, 0U, 0U, 8U);
    ASSERT_TRUE(!bridge_test_get_cmd_mode());
    ASSERT_TRUE(!bridge_test_get_fsm()->cmd_mode_enabled);

    g_mock_time_us += 100000LL;
    bridge_test_line_coding_cb(0, 300U, 0U, 0U, 8U);
    ASSERT_TRUE(!bridge_test_get_cmd_mode());
    ASSERT_TRUE(!bridge_test_get_fsm()->cmd_mode_enabled);

    g_mock_time_us += 100000LL;
    bridge_test_line_coding_cb(0, 1200U, 0U, 0U, 8U);
    ASSERT_TRUE(bridge_test_get_cmd_mode());
    ASSERT_TRUE(bridge_test_get_fsm()->cmd_mode_enabled);

    /* Prompt "cmd> " enqueued on CDC 0 */
    size_t prompt_len = 0U;
    uint8_t *prompt = (uint8_t *)xRingbufferReceive(&g_usb_tx_rb[0], &prompt_len, 0);
    ASSERT_TRUE(prompt != NULL);
    ASSERT_EQ_U(prompt_len, 5U);
    ASSERT_TRUE(memcmp(prompt, "cmd> ", 5U) == 0);
    vRingbufferReturnItem(&g_usb_tx_rb[0], prompt);

    /* Populate health counters and invoke 's' stats command */
    bridge_test_set_health_counters(1U, 2U, 3U, 4U);
    ncp_test_set_nvs_health(42U, 1337U);
    const uint8_t cmd_s[] = {'s'};
    bridge_test_handle_cmd_mode_rx(cmd_s, sizeof(cmd_s));

    /* 's' MUST NOT exit command mode */
    ASSERT_TRUE(bridge_test_get_cmd_mode());
    ASSERT_TRUE(bridge_test_get_fsm()->cmd_mode_enabled);

    size_t stats_len = 0U;
    uint8_t *stats = (uint8_t *)xRingbufferReceive(&g_usb_tx_rb[0], &stats_len, 0);
    ASSERT_TRUE(stats != NULL);
    const char *expected =
        "usb_tx_drops=1,2 uart_tx_drops=3 uart_rx_ovf=4 "
        "nvs_writes=42 nvs_max_write_us=1337 min_free_heap=65536 reset_reason=1"
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        " variant=ncp\r\n";
#else
        " variant=passthrough\r\n";
#endif
    ASSERT_EQ_U(stats_len, strlen(expected));
    ASSERT_TRUE(memcmp(stats, expected, stats_len) == 0);
    vRingbufferReturnItem(&g_usb_tx_rb[0], stats);

    /* 'x' cleanly exits command mode with atomic/FSM parity */
    const uint8_t cmd_x[] = {'x'};
    bridge_test_handle_cmd_mode_rx(cmd_x, sizeof(cmd_x));
    ASSERT_TRUE(!bridge_test_get_cmd_mode());
    ASSERT_TRUE(!bridge_test_get_fsm()->cmd_mode_enabled);
}

static void test_mp16_mp17_boot_exit_after_umount_and_s_in_boot_parity(void)
{
    fixture_reset(4096U, 4096U);

    /* Enter command mode and issue 'bz' -> MG24 bootloader */
    bridge_test_line_coding_cb(0, 150U, 0U, 0U, 8U);
    bridge_test_line_coding_cb(0, 300U, 0U, 0U, 8U);
    bridge_test_line_coding_cb(0, 1200U, 0U, 0U, 8U);
    ASSERT_TRUE(bridge_test_get_cmd_mode());

    const uint8_t cmd_bz[] = {'b', 'z'};
    bridge_test_handle_cmd_mode_rx(cmd_bz, sizeof(cmd_bz));

    /* Verify immediate s_in_boot == fsm.in_boot parity and cmd_mode cleared */
    ASSERT_TRUE(bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());
    ASSERT_TRUE(!bridge_test_get_fsm()->cmd_mode_enabled);
    ASSERT_TRUE(!bridge_test_get_cmd_mode());
    ASSERT_TRUE(ncp_test_get_mg24_in_boot());

    /* Verify CTRL_ACTION_MG24_BOOTLOADER queued */
    int action = 0;
    uint8_t msg_buf[MOCK_Q_MAX_ITEM_SIZE];
    ASSERT_TRUE(bridge_test_ctrl_action_msg_size() <= sizeof(msg_buf));
    ASSERT_EQ_I(xQueueReceive(&g_ctrl_q, msg_buf, 0), pdTRUE);
    memcpy(&action, msg_buf, sizeof(action));
    ASSERT_EQ_I(action, bridge_test_ctrl_action_code_mg24_bootloader());

    /* Simulate aborted flash / USB cable unplug via tud_umount_cb() */
    tud_umount_cb();
    /* in_boot remains true until host reopens at 460800 (parity preserved) */
    ASSERT_TRUE(bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());
    /* No Spinel RESET_STACK frames enqueued on UART during bootloader umount */
    ASSERT_EQ_U(g_uart_tx_rb[0].count, 0U);
    ASSERT_EQ_U(g_uart_tx_rb[1].count, 0U);

    /* Host reconnects and reopens CDC 0 at 460800 -> EXIT_BOOT_TO_MULTIPAN.
     * s_in_boot MUST remain true until reboot_mg24() runs on bootloader_reset_task
     * (asserting MG24_RESET = 0, restoring default baud, and flushing UART TX/RX). */
    bridge_test_line_coding_cb(0, 460800U, 0U, 0U, 8U);
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());
    ASSERT_TRUE(ncp_test_get_mg24_in_boot());

    /* Verify CTRL_ACTION_MG24_REBOOT queued to bring MG24 back out of bootloader */
    ASSERT_EQ_I(xQueueReceive(&g_ctrl_q, msg_buf, 0), pdTRUE);
    memcpy(&action, msg_buf, sizeof(action));
    ASSERT_EQ_I(action, bridge_test_ctrl_action_code_mg24_reboot());

    /* Once reboot_mg24() completes, s_in_boot and NCP boot flag clear cleanly */
    bridge_test_reboot_mg24();
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(!bridge_test_get_in_boot());
    ASSERT_TRUE(!ncp_test_get_mg24_in_boot());

    /* Verify CMD_MODE_EVENT_MG24_REBOOT ('rz') also keeps s_in_boot = true until reboot_mg24() */
    bridge_test_enter_mg24_bootloader();
    ASSERT_TRUE(bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());
    ASSERT_TRUE(ncp_test_get_mg24_in_boot());
    bridge_test_line_coding_cb(0, 150U, 0U, 0U, 8U);
    bridge_test_line_coding_cb(0, 300U, 0U, 0U, 8U);
    bridge_test_line_coding_cb(0, 1200U, 0U, 0U, 8U);
    ASSERT_TRUE(bridge_test_get_cmd_mode());
    const uint8_t cmd_rz[] = {'r', 'z'};
    bridge_test_handle_cmd_mode_rx(cmd_rz, sizeof(cmd_rz));
    ASSERT_TRUE(!bridge_test_get_cmd_mode());
    ASSERT_TRUE(bridge_test_get_in_boot());
    ASSERT_TRUE(ncp_test_get_mg24_in_boot());

    bridge_test_reboot_mg24();
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(!bridge_test_get_in_boot());
    ASSERT_TRUE(!ncp_test_get_mg24_in_boot());
}

static void test_r2_mg24_reboot_pending_guard_and_queue_full_rollback(void)
{
    fixture_reset(4096U, 4096U);

    uint8_t msg_buf[MOCK_Q_MAX_ITEM_SIZE];
    ASSERT_TRUE(bridge_test_ctrl_action_msg_size() <= sizeof(msg_buf));

    /* 1) Enter bootloader, trigger EXIT_BOOT_TO_MULTIPAN at 460800, then fire a duplicate
     *    460800 line_coding_cb AND tud_umount_cb() BEFORE reboot_mg24() runs:
     *    s_in_boot MUST stay true until reboot_mg24() completes. */
    bridge_test_enter_mg24_bootloader();
    ASSERT_TRUE(bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());

    bridge_test_line_coding_cb(0, 460800U, 0U, 0U, 8U);
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());

    /* Duplicate line_coding_cb and tud_umount_cb while MG24 reboot is still pending */
    bridge_test_line_coding_cb(0, 460800U, 0U, 0U, 8U);
    ASSERT_TRUE(bridge_test_get_in_boot());
    tud_umount_cb();
    ASSERT_TRUE(bridge_test_get_in_boot());

    /* Once reboot_mg24() finishes, s_in_boot clears cleanly */
    bridge_test_reboot_mg24();
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(!bridge_test_get_in_boot());

    /* 2) Queue-full rollback: if s_ctrl_action_queue is full when EXIT_BOOT_TO_MULTIPAN
     *    tries to post CTRL_ACTION_MG24_REBOOT, s_ctrl_fsm.in_boot must be restored to
     *    true so a subsequent retry succeeds cleanly once the queue drains. */
    xQueueReset(&g_ctrl_q);
    bridge_test_enter_mg24_bootloader();
    ASSERT_TRUE(bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());

    /* Fill g_ctrl_q to capacity */
    memset(msg_buf, 0, sizeof(msg_buf));
    for (size_t i = 0U; i < MOCK_Q_MAX_ITEMS; i++) {
        ASSERT_EQ_I(xQueueSend(&g_ctrl_q, msg_buf, 0), pdTRUE);
    }

    bridge_test_line_coding_cb(0, 460800U, 0U, 0U, 8U);
    ASSERT_TRUE(bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());

    /* Drain queue and retry: EXIT_BOOT_TO_MULTIPAN now queues CTRL_ACTION_MG24_REBOOT */
    xQueueReset(&g_ctrl_q);
    bridge_test_line_coding_cb(0, 460800U, 0U, 0U, 8U);
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(bridge_test_get_in_boot());

    int action = 0;
    ASSERT_EQ_I(xQueueReceive(&g_ctrl_q, msg_buf, 0), pdTRUE);
    memcpy(&action, msg_buf, sizeof(action));
    ASSERT_EQ_I(action, bridge_test_ctrl_action_code_mg24_reboot());

    bridge_test_reboot_mg24();
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(!bridge_test_get_in_boot());
}

static void test_r3_mg24_bootloader_queue_full_rollback(void)
{
    fixture_reset(4096U, 4096U);

    uint8_t msg_buf[MOCK_Q_MAX_ITEM_SIZE];
    ASSERT_TRUE(bridge_test_ctrl_action_msg_size() <= sizeof(msg_buf));

    /* Enter command mode via 150 -> 300 -> 1200 */
    bridge_test_line_coding_cb(0, 150U, 0U, 0U, 8U);
    bridge_test_line_coding_cb(0, 300U, 0U, 0U, 8U);
    bridge_test_line_coding_cb(0, 1200U, 0U, 0U, 8U);
    ASSERT_TRUE(bridge_test_get_cmd_mode());
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(!bridge_test_get_in_boot());
    ASSERT_TRUE(!ncp_test_get_mg24_in_boot());

    /* Fill g_ctrl_q to capacity so post_ctrl_action(CTRL_ACTION_MG24_BOOTLOADER) fails */
    memset(msg_buf, 0, sizeof(msg_buf));
    for (size_t i = 0U; i < MOCK_Q_MAX_ITEMS; i++) {
        ASSERT_EQ_I(xQueueSend(&g_ctrl_q, msg_buf, 0), pdTRUE);
    }

    const uint8_t cmd_bz[] = {'b', 'z'};
    bridge_test_handle_cmd_mode_rx(cmd_bz, sizeof(cmd_bz));

    /* in_boot and NCP boot flag MUST roll back to false */
    ASSERT_TRUE(!bridge_test_get_cmd_mode());
    ASSERT_TRUE(!bridge_test_get_fsm()->in_boot);
    ASSERT_TRUE(!bridge_test_get_in_boot());
    ASSERT_TRUE(!ncp_test_get_mg24_in_boot());
}

/* ---------------------------------------------------------------------------
 * MP-14: NOSPLIT atomic ZNP frame push/pop contract (zero partial drops)
 * --------------------------------------------------------------------------- */
static void test_mp14_nosplit_atomic_znp_frame_push_pop(void)
{
    /* Tight 100-byte NOSPLIT ringbuf on CDC 1 */
    fixture_reset(100U, 4096U);

    uint8_t frame1[40];
    uint8_t frame2[45];
    uint8_t frame3[30];
    for (size_t i = 0U; i < sizeof(frame1); i++) { frame1[i] = (uint8_t)(0x10U + i); }
    for (size_t i = 0U; i < sizeof(frame2); i++) { frame2[i] = (uint8_t)(0x50U + i); }
    for (size_t i = 0U; i < sizeof(frame3); i++) { frame3[i] = (uint8_t)(0x90U + i); }
    /* Valid ZNP SOF markers */
    frame1[0] = 0xFEU;
    frame2[0] = 0xFEU;
    frame3[0] = 0xFEU;

    /* First two frames fit (40 + 45 = 85 <= 100, 15 B remaining) */
    bridge_test_ncp_usb_tx(frame1, sizeof(frame1));
    bridge_test_ncp_usb_tx(frame2, sizeof(frame2));
    ASSERT_EQ_U(bridge_test_get_usb_tx_drops(1U), 0U);
    ASSERT_EQ_U(xRingbufferGetCurFreeSize(&g_usb_tx_rb[1]), 15U);

    /* Third 30-byte frame does NOT fit in 15 B free: must drop atomically with 0 partial bytes */
    bridge_test_ncp_usb_tx(frame3, sizeof(frame3));
    ASSERT_EQ_U(bridge_test_get_usb_tx_drops(1U), 1U);
    ASSERT_EQ_U(xRingbufferGetCurFreeSize(&g_usb_tx_rb[1]), 15U);
    ASSERT_EQ_U(g_usb_tx_rb[1].count, 2U);

    /* Pop frame 1 intact */
    size_t sz = 0U;
    uint8_t *out = (uint8_t *)xRingbufferReceive(&g_usb_tx_rb[1], &sz, 0);
    ASSERT_TRUE(out != NULL);
    ASSERT_EQ_U(sz, sizeof(frame1));
    ASSERT_TRUE(memcmp(out, frame1, sizeof(frame1)) == 0);
    vRingbufferReturnItem(&g_usb_tx_rb[1], out);

    /* Pop frame 2 intact */
    out = (uint8_t *)xRingbufferReceive(&g_usb_tx_rb[1], &sz, 0);
    ASSERT_TRUE(out != NULL);
    ASSERT_EQ_U(sz, sizeof(frame2));
    ASSERT_TRUE(memcmp(out, frame2, sizeof(frame2)) == 0);
    vRingbufferReturnItem(&g_usb_tx_rb[1], out);

    /* Ringbuf is completely empty: zero 1-byte or 15-byte truncated debris */
    ASSERT_TRUE(xRingbufferReceive(&g_usb_tx_rb[1], &sz, 0) == NULL);
    ASSERT_EQ_U(xRingbufferGetCurFreeSize(&g_usb_tx_rb[1]), 100U);

    /* Shutting down or 0-length push is a clean no-op */
    bridge_test_ncp_usb_tx(frame3, 0U);
    bridge_test_set_shutting_down(true);
    bridge_test_ncp_usb_tx(frame3, sizeof(frame3));
    ASSERT_EQ_U(g_usb_tx_rb[1].count, 0U);
    ASSERT_EQ_U(bridge_test_get_usb_tx_drops(1U), 1U);
}

static void test_ncp_usb_tx_znp_frame_boundary_chunking_and_abort(void)
{
    /* Build 10 valid ZNP MT frames of 250 bytes each (total 2500 B > 2048 B CDC TX BUFSIZE):
     * frame_len = 5 + payload_len (245) = 250 B.
     * Packing into <= 2048 B chunks MUST split strictly at frame boundary:
     *   chunk 1 = 8 frames = 2000 B (NOT 2048 B mid-frame!)
     *   chunk 2 = 2 frames =  500 B
     */
    static uint8_t batch[2500];
    for (size_t f = 0U; f < 10U; f++) {
        uint8_t *p = &batch[f * 250U];
        p[0] = 0xFEU;   /* SOF */
        p[1] = 245U;    /* payload length */
        p[2] = 0x44U;   /* CMD0 */
        p[3] = (uint8_t)f; /* CMD1 (frame index) */
        for (size_t j = 0U; j < 245U; j++) {
            p[4U + j] = (uint8_t)((f * 13U + j) & 0xFFU);
        }
        p[249] = (uint8_t)(0xA0U + f); /* FCS placeholder */
    }

    fixture_reset(4096U, 4096U);
    bridge_test_ncp_usb_tx(batch, sizeof(batch));
    ASSERT_EQ_U(bridge_test_get_usb_tx_drops(1U), 0U);
    ASSERT_EQ_U(g_usb_tx_rb[1].count, 2U);

    size_t sz = 0U;
    uint8_t *c1 = (uint8_t *)xRingbufferReceive(&g_usb_tx_rb[1], &sz, 0);
    ASSERT_TRUE(c1 != NULL);
    ASSERT_EQ_U(sz, 2000U);
    ASSERT_EQ_U(c1[0], 0xFEU);
    ASSERT_EQ_U(c1[3], 0U);
    ASSERT_EQ_U(c1[1750], 0xFEU);
    ASSERT_EQ_U(c1[1753], 7U);
    ASSERT_TRUE(memcmp(c1, batch, 2000U) == 0);
    vRingbufferReturnItem(&g_usb_tx_rb[1], c1);

    uint8_t *c2 = (uint8_t *)xRingbufferReceive(&g_usb_tx_rb[1], &sz, 0);
    ASSERT_TRUE(c2 != NULL);
    ASSERT_EQ_U(sz, 500U);
    ASSERT_EQ_U(c2[0], 0xFEU);
    ASSERT_EQ_U(c2[3], 8U);
    ASSERT_EQ_U(c2[250], 0xFEU);
    ASSERT_EQ_U(c2[253], 9U);
    ASSERT_TRUE(memcmp(c2, batch + 2000U, 500U) == 0);
    vRingbufferReturnItem(&g_usb_tx_rb[1], c2);
    ASSERT_TRUE(xRingbufferReceive(&g_usb_tx_rb[1], &sz, 0) == NULL);

    /* Push failure on chunk 1 MUST abort immediately (never push chunk 2 out of order) */
    fixture_reset(1500U, 4096U);
    bridge_test_ncp_usb_tx(batch, sizeof(batch));
    ASSERT_EQ_U(bridge_test_get_usb_tx_drops(1U), 1U);
    ASSERT_EQ_U(g_usb_tx_rb[1].count, 0U);
}

/* ---------------------------------------------------------------------------
 * MP-15: OTA confirmation gate requires BOTH tud_mounted() AND zigbee_ncp_is_ready()
 * --------------------------------------------------------------------------- */
static void test_mp15_ota_confirm_gate(void)
{
    fixture_reset(4096U, 4096U);

    /* 1) Neither USB mounted nor NCP ready -> MUST NOT confirm */
    g_mock_tud_mounted = false;
    ncp_test_set_ready(false);
    bridge_test_ota_maybe_confirm();
    ASSERT_EQ_U(g_mock_ota_confirm_calls, 0U);
    ASSERT_TRUE(!bridge_test_ota_is_confirmed());

    /* 2) USB mounted, NCP NOT ready -> MUST NOT confirm */
    g_mock_tud_mounted = true;
    ncp_test_set_ready(false);
    bridge_test_ota_maybe_confirm();
    ASSERT_EQ_U(g_mock_ota_confirm_calls, 0U);
    ASSERT_TRUE(!bridge_test_ota_is_confirmed());

    /* 3) USB NOT mounted, NCP ready -> MUST NOT confirm */
    g_mock_tud_mounted = false;
    ncp_test_set_ready(true);
    bridge_test_ota_maybe_confirm();
    ASSERT_EQ_U(g_mock_ota_confirm_calls, 0U);
    ASSERT_TRUE(!bridge_test_ota_is_confirmed());

    /* 4) BOTH USB mounted AND NCP ready -> confirms exactly once */
    g_mock_tud_mounted = true;
    ncp_test_set_ready(true);
    bridge_test_ota_maybe_confirm();
    ASSERT_EQ_U(g_mock_ota_confirm_calls, 1U);
    ASSERT_TRUE(bridge_test_ota_is_confirmed());

    /* 5) Subsequent calls are idempotent */
    bridge_test_ota_maybe_confirm();
    ASSERT_EQ_U(g_mock_ota_confirm_calls, 1U);
}

/* ---------------------------------------------------------------------------
 * MP-18: uart_tx IID 1 gating when s_in_boot == true (IID 0 XMODEM allowed)
 * --------------------------------------------------------------------------- */
static void test_mp18_uart_tx_iid1_gated_during_boot(void)
{
    fixture_reset(4096U, 4096U);

    /* Pre-queue an IID 1 Zigbee Spinel frame BEFORE entering boot */
    const uint8_t zb_stale[] = {0x7EU, 0x91U, 0x02U, 0x01U, 0xAAU, 0xBBU, 0x7EU};
    bridge_test_uart_tx_enqueue_frame(SPINEL_MUX_IID_ZIGBEE, zb_stale, sizeof(zb_stale));
    ASSERT_EQ_U(g_uart_tx_rb[SPINEL_MUX_IID_ZIGBEE].count, 1U);

    /* Enter MG24 bootloader mode */
    bridge_test_set_in_boot(true);
    g_mock_notify_uart_tx = 0U;

    /* ncp_bridge_uart_tx and ncp_bridge_notify_uart_tx MUST drop/suppress while in_boot */
    const uint8_t zb_new[] = {0x7EU, 0x92U, 0x02U, 0x02U, 0xCCU, 0xDDU, 0x7EU};
    bridge_test_ncp_uart_tx(zb_new, sizeof(zb_new));
    ncp_bridge_notify_uart_tx();
    ASSERT_EQ_U(g_uart_tx_rb[SPINEL_MUX_IID_ZIGBEE].count, 1U); /* zb_new dropped */
    ASSERT_EQ_U(g_mock_notify_uart_tx, 0U);

    /* Also arm express reset mailboxes on IID 1: MUST be suppressed while in_boot */
    bridge_test_set_pending_reset_stack(SPINEL_MUX_IID_ZIGBEE, true);
    bridge_test_set_pending_host_reset(SPINEL_MUX_IID_ZIGBEE, 0x9102U);
    bridge_test_set_pending_soft_reset_hdr(SPINEL_MUX_IID_ZIGBEE, 0x93U);

    /* Queue IID 0 raw XMODEM-CRC pass-through chunk */
    const uint8_t xmodem_pkt[] = {0x01U, 0x01U, 0xFEU, 0x41U, 0x42U, 0x43U, 0x12U, 0x34U};
    bridge_test_uart_tx_enqueue_frame(SPINEL_MUX_IID_THREAD, xmodem_pkt, sizeof(xmodem_pkt));

    /* Drain uart_tx: IID 1 must be completely flushed (0 bytes on UART), IID 0 XMODEM passes through */
    size_t budget = 256U;
    uint32_t iters = 0U;
    while (bridge_test_uart_tx_drain_once(&budget)) {
        iters++;
        ASSERT_TRUE(iters < 32U);
    }

    ASSERT_EQ_U(g_uart_tx_rb[SPINEL_MUX_IID_ZIGBEE].count, 0U);
    ASSERT_EQ_U(g_uart_tx_rb[SPINEL_MUX_IID_THREAD].count, 0U);
    ASSERT_EQ_U(g_mock_uart_tx_writes, 1U);
    ASSERT_EQ_U(g_mock_uart_tx_len, sizeof(xmodem_pkt));
    ASSERT_TRUE(memcmp(g_mock_uart_tx_buf, xmodem_pkt, sizeof(xmodem_pkt)) == 0);

    /* Exit boot: IID 1 frames now enqueue, notify, and drain cleanly to UART */
    bridge_test_set_in_boot(false);
    g_mock_uart_tx_len = 0U;
    g_mock_uart_tx_writes = 0U;
    g_mock_notify_uart_tx = 0U;

    bridge_test_ncp_uart_tx(zb_new, sizeof(zb_new));
    ncp_bridge_notify_uart_tx();
    ASSERT_EQ_U(g_mock_notify_uart_tx, 1U);
    ASSERT_EQ_U(g_uart_tx_rb[SPINEL_MUX_IID_ZIGBEE].count, 1U);

    while (bridge_test_uart_tx_drain_once(&budget)) {
        /* drain */
    }
    ASSERT_EQ_U(g_mock_uart_tx_writes, 1U);
    ASSERT_EQ_U(g_mock_uart_tx_len, sizeof(zb_new));
    ASSERT_TRUE(memcmp(g_mock_uart_tx_buf, zb_new, sizeof(zb_new)) == 0);
}

/* ---------------------------------------------------------------------------
 * MP-20a: ncp_nv_read returns -2 on ESP_ERR_NVS_INVALID_LENGTH (never truncates)
 * --------------------------------------------------------------------------- */
static void test_mp20_ncp_nv_read_invalid_length_returns_minus2(void)
{
    fixture_reset(4096U, 4096U);

    nvs_handle_t nvs = 1U;
    /* Key format for (sys_id=0x01, item_id=0x0042, sub_id=0x0007) -> "01_0042_0007" */
    strcpy(g_mock_nvs_key, "01_0042_0007");
    g_mock_nvs_has_blob = true;
    g_mock_nvs_blob_len = 64U; /* <= 512 B (previously silently truncated via s_ncp_scratch!) */
    for (size_t i = 0U; i < g_mock_nvs_blob_len; i++) {
        g_mock_nvs_blob[i] = (uint8_t)(0x20U + i);
    }

    /* 1) Buffer too small (32 < 64) -> MUST return -2 and leave caller buffer untouched */
    uint8_t small_buf[32];
    memset(small_buf, 0xA5, sizeof(small_buf));
    int32_t rc = ncp_test_nv_read(&nvs, 0x01U, 0x0042U, 0x0007U, small_buf, sizeof(small_buf));
    ASSERT_EQ_I(rc, -2);
    for (size_t i = 0U; i < sizeof(small_buf); i++) {
        ASSERT_EQ_U(small_buf[i], 0xA5U);
    }

    /* 2) Zero-capacity buffer -> MUST return -2 */
    rc = ncp_test_nv_read(&nvs, 0x01U, 0x0042U, 0x0007U, small_buf, 0U);
    ASSERT_EQ_I(rc, -2);

    /* 3) Exact-capacity buffer (64 == 64) -> returns 64 with exact data */
    uint8_t full_buf[64];
    memset(full_buf, 0, sizeof(full_buf));
    rc = ncp_test_nv_read(&nvs, 0x01U, 0x0042U, 0x0007U, full_buf, sizeof(full_buf));
    ASSERT_EQ_I(rc, 64);
    ASSERT_TRUE(memcmp(full_buf, g_mock_nvs_blob, 64U) == 0);

    /* 4) Missing key -> returns -1 */
    rc = ncp_test_nv_read(&nvs, 0x01U, 0x9999U, 0x0000U, full_buf, sizeof(full_buf));
    ASSERT_EQ_I(rc, -1);

    /* 5) NULL ctx -> returns -1 */
    rc = ncp_test_nv_read(NULL, 0x01U, 0x0042U, 0x0007U, full_buf, sizeof(full_buf));
    ASSERT_EQ_I(rc, -1);

    /* 6) Unexpected NVS error -> returns -2 */
    g_mock_nvs_forced_err = ESP_ERR_NVS_INVALID_HANDLE;
    rc = ncp_test_nv_read(&nvs, 0x01U, 0x0042U, 0x0007U, full_buf, sizeof(full_buf));
    ASSERT_EQ_I(rc, -2);
}

/* ---------------------------------------------------------------------------
 * MP-20b: esp32s3_hw_aes128_ccm_star_crypt input validation + round-trip
 * --------------------------------------------------------------------------- */
static void test_mp20_hw_aes_ccm_star_validation_and_roundtrip(void)
{
    fixture_reset(4096U, 4096U);

    const uint8_t key[16] = {
        0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU
    };
    const uint8_t nonce[13] = {
        0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U,
        0x17U, 0x18U, 0x19U, 0x1AU, 0x1BU, 0x1CU
    };
    const uint8_t aad[11] = {0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U, 0xA6U, 0xA7U, 0xA8U, 0xA9U, 0xAAU, 0xABU};
    uint8_t buf[23];
    uint8_t mic[16];
    memset(buf, 0x5AU, sizeof(buf));
    memset(mic, 0xE7U, sizeof(mic));

    /* All invalid calls must reject early with 0 AES HW acquisitions */
    esp32s3_hw_aes128_ccm_star_crypt(NULL, nonce, aad, sizeof(aad), buf, sizeof(buf), 4U, true, mic);
    esp32s3_hw_aes128_ccm_star_crypt(key, NULL, aad, sizeof(aad), buf, sizeof(buf), 4U, true, mic);
    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, NULL, 4U, buf, sizeof(buf), 4U, true, mic);
    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), NULL, 16U, 4U, true, mic);
    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, 0x10000U, 4U, true, mic);
    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, sizeof(buf), 18U, true, mic);
    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, sizeof(buf), 2U, true, mic);
    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, sizeof(buf), 4U, true, NULL);
    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, 0U, 0U, true, mic);

    /* Every odd mic_len in 1..15 must be rejected */
    for (uint8_t odd_mic = 1U; odd_mic <= 15U; odd_mic = (uint8_t)(odd_mic + 2U)) {
        esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, sizeof(buf), odd_mic, true, mic);
    }

    ASSERT_EQ_U(g_mock_aes_acquire_calls, 0U);
    ASSERT_EQ_U(g_mock_aes_release_calls, 0U);
    ASSERT_EQ_U(g_mock_aes_transform_calls, 0U);
    for (size_t i = 0U; i < sizeof(buf); i++) { ASSERT_EQ_U(buf[i], 0x5AU); }
    for (size_t i = 0U; i < sizeof(mic); i++) { ASSERT_EQ_U(mic[i], 0xE7U); }

    /* Valid encrypt + decrypt round-trip */
    const uint8_t plaintext[23] = {
        0x01U, 0x23U, 0x45U, 0x67U, 0x89U, 0xABU, 0xCDU, 0xEFU,
        0x10U, 0x20U, 0x30U, 0x40U, 0x50U, 0x60U, 0x70U, 0x80U,
        0x90U, 0xA0U, 0xB0U, 0xC0U, 0xD0U, 0xE0U, 0xF0U
    };
    uint8_t work[23];
    uint8_t enc_mic[4] = {0};
    uint8_t dec_mic[4] = {0};
    memcpy(work, plaintext, sizeof(plaintext));

    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), work, sizeof(work), 4U, true, enc_mic);
    ASSERT_EQ_U(g_mock_aes_acquire_calls, 1U);
    ASSERT_EQ_U(g_mock_aes_release_calls, 1U);
    ASSERT_TRUE(memcmp(work, plaintext, sizeof(plaintext)) != 0);

    esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), work, sizeof(work), 4U, false, dec_mic);
    ASSERT_EQ_U(g_mock_aes_acquire_calls, 2U);
    ASSERT_EQ_U(g_mock_aes_release_calls, 2U);
    ASSERT_TRUE(memcmp(work, plaintext, sizeof(plaintext)) == 0);
    ASSERT_TRUE(memcmp(enc_mic, dec_mic, sizeof(enc_mic)) == 0);
}

/* ---------------------------------------------------------------------------
 * R1-F2: RFC 3610 & IEEE 802.15.4-2006 Annex C AES-128-CCM* Known-Answer Tests
 * --------------------------------------------------------------------------- */
static void test_r1_hw_aes_ccm_star_rfc3610_and_802154_annex_c_kat(void)
{
    fixture_reset(4096U, 4096U);

    const uint8_t rfc_key[16] = {
        0xC0U, 0xC1U, 0xC2U, 0xC3U, 0xC4U, 0xC5U, 0xC6U, 0xC7U,
        0xC8U, 0xC9U, 0xCAU, 0xCBU, 0xCCU, 0xCDU, 0xCEU, 0xCFU
    };

    /* 1) RFC 3610 Section 8 Packet Vector #1 (M=8, L=2, 13B nonce, 8B AAD, 23B payload) */
    const uint8_t rfc_nonce[13] = {
        0x00U, 0x00U, 0x00U, 0x03U, 0x02U, 0x01U, 0x00U,
        0xA0U, 0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U
    };
    const uint8_t rfc_aad[8] = {
        0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U
    };
    const uint8_t rfc_pt[23] = {
        0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU,
        0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1AU, 0x1BU, 0x1CU, 0x1DU, 0x1EU
    };
    const uint8_t rfc_expected_ct[23] = {
        0x58U, 0x8CU, 0x97U, 0x9AU, 0x61U, 0xC6U, 0x63U, 0xD2U,
        0xF0U, 0x66U, 0xD0U, 0xC2U, 0xC0U, 0xF9U, 0x89U, 0x80U,
        0x6DU, 0x5FU, 0x6BU, 0x61U, 0xDAU, 0xC3U, 0x84U
    };
    const uint8_t rfc_expected_mic8[8] = {
        0x17U, 0xE8U, 0xD1U, 0x2CU, 0xFDU, 0xF9U, 0x26U, 0xE0U
    };

    uint8_t work[23];
    uint8_t mic8[8] = {0};
    memcpy(work, rfc_pt, sizeof(rfc_pt));
    esp32s3_hw_aes128_ccm_star_crypt(
        rfc_key, rfc_nonce, rfc_aad, sizeof(rfc_aad), work, sizeof(work), 8U, true, mic8
    );
    ASSERT_TRUE(memcmp(work, rfc_expected_ct, sizeof(rfc_expected_ct)) == 0);
    ASSERT_TRUE(memcmp(mic8, rfc_expected_mic8, sizeof(rfc_expected_mic8)) == 0);

    uint8_t dec_mic8[8] = {0};
    esp32s3_hw_aes128_ccm_star_crypt(
        rfc_key, rfc_nonce, rfc_aad, sizeof(rfc_aad), work, sizeof(work), 8U, false, dec_mic8
    );
    ASSERT_TRUE(memcmp(work, rfc_pt, sizeof(rfc_pt)) == 0);
    ASSERT_TRUE(memcmp(dec_mic8, rfc_expected_mic8, sizeof(rfc_expected_mic8)) == 0);

    /* 2) 4-byte MIC (M=4, L=2, Zigbee/Thread standard MIC-32) on RFC 3610 #1 inputs */
    const uint8_t expected_mic4[4] = {0x50U, 0x19U, 0x8BU, 0xBCU};
    uint8_t mic4[4] = {0};
    memcpy(work, rfc_pt, sizeof(rfc_pt));
    esp32s3_hw_aes128_ccm_star_crypt(
        rfc_key, rfc_nonce, rfc_aad, sizeof(rfc_aad), work, sizeof(work), 4U, true, mic4
    );
    ASSERT_TRUE(memcmp(work, rfc_expected_ct, sizeof(rfc_expected_ct)) == 0);
    ASSERT_TRUE(memcmp(mic4, expected_mic4, sizeof(expected_mic4)) == 0);

    uint8_t dec_mic4[4] = {0};
    esp32s3_hw_aes128_ccm_star_crypt(
        rfc_key, rfc_nonce, rfc_aad, sizeof(rfc_aad), work, sizeof(work), 4U, false, dec_mic4
    );
    ASSERT_TRUE(memcmp(work, rfc_pt, sizeof(rfc_pt)) == 0);
    ASSERT_TRUE(memcmp(dec_mic4, expected_mic4, sizeof(expected_mic4)) == 0);

    /* 3) IEEE 802.15.4-2006 Annex C.2.1 (MAC Beacon, AAD-only / empty payload, M=8) */
    const uint8_t c21_nonce[13] = {
        0xACU, 0xDEU, 0x48U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x05U, 0x02U
    };
    const uint8_t c21_aad[26] = {
        0x08U, 0xD0U, 0x84U, 0x21U, 0x43U, 0x01U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x48U, 0xDEU, 0xACU, 0x02U, 0x05U, 0x00U,
        0x00U, 0x00U, 0x55U, 0xCFU, 0x00U, 0x00U, 0x51U, 0x52U,
        0x53U, 0x54U
    };
    const uint8_t c21_expected_mic[8] = {
        0x22U, 0x3BU, 0xC1U, 0xECU, 0x84U, 0x1AU, 0xB5U, 0x53U
    };
    memset(mic8, 0, sizeof(mic8));
    esp32s3_hw_aes128_ccm_star_crypt(
        rfc_key, c21_nonce, c21_aad, sizeof(c21_aad), NULL, 0U, 8U, true, mic8
    );
    ASSERT_TRUE(memcmp(mic8, c21_expected_mic, sizeof(c21_expected_mic)) == 0);

    /* 4) IEEE 802.15.4-2006 Annex C.2.3 (MAC Command, Enc+Auth M=8, 1-byte payload) */
    const uint8_t c23_nonce[13] = {
        0xACU, 0xDEU, 0x48U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x05U, 0x06U
    };
    const uint8_t c23_aad[27] = {
        0x2BU, 0xDCU, 0xA4U, 0xDEU, 0x43U, 0x02U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x48U, 0xDEU, 0xACU, 0x01U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x48U, 0xDEU, 0xACU, 0x06U, 0x05U, 0x00U,
        0x00U, 0x00U, 0x01U
    };
    uint8_t c23_buf[1] = {0xCEU};
    const uint8_t c23_expected_mic[8] = {
        0x75U, 0xADU, 0x97U, 0x76U, 0x8BU, 0x68U, 0x40U, 0x1EU
    };
    memset(mic8, 0, sizeof(mic8));
    esp32s3_hw_aes128_ccm_star_crypt(
        rfc_key, c23_nonce, c23_aad, sizeof(c23_aad), c23_buf, sizeof(c23_buf), 8U, true, mic8
    );
    ASSERT_EQ_U(c23_buf[0], 0xD8U);
    ASSERT_TRUE(memcmp(mic8, c23_expected_mic, sizeof(c23_expected_mic)) == 0);
}

/* ---------------------------------------------------------------------------
 * R1-F2: Magic baud-knock ignores OS-default open bauds (9600/115200) while
 * operational baudrate (460800) aborts partial sequence
 * --------------------------------------------------------------------------- */
static void test_r1_magic_baud_ignores_os_default_open_bauds(void)
{
    fixture_reset(4096U, 4096U);

    /* 150 -> 9600 -> 300 -> 9600 -> 1200 enters command mode cleanly */
    bridge_test_line_coding_cb(0, 150U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 1U);
    g_mock_time_us += 50000LL;
    bridge_test_line_coding_cb(0, 9600U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 1U);
    g_mock_time_us += 50000LL;
    bridge_test_line_coding_cb(0, 300U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 2U);
    g_mock_time_us += 50000LL;
    bridge_test_line_coding_cb(0, 9600U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 2U);
    g_mock_time_us += 50000LL;
    bridge_test_line_coding_cb(0, 1200U, 0U, 0U, 8U);
    ASSERT_TRUE(bridge_test_get_cmd_mode());
    ASSERT_TRUE(bridge_test_get_fsm()->cmd_mode_enabled);

    /* Exit command mode and verify 150 -> 115200 -> 300 -> 115200 -> 1200 also works */
    fixture_reset(4096U, 4096U);
    bridge_test_line_coding_cb(0, 150U, 0U, 0U, 8U);
    bridge_test_line_coding_cb(0, 115200U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 1U);
    bridge_test_line_coding_cb(0, 300U, 0U, 0U, 8U);
    bridge_test_line_coding_cb(0, 115200U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 2U);
    bridge_test_line_coding_cb(0, 1200U, 0U, 0U, 8U);
    ASSERT_TRUE(bridge_test_get_cmd_mode());

    /* Operational baudrate (460800) aborts partial sequence: 150 -> 460800 -> 300 -> 1200 */
    fixture_reset(4096U, 4096U);
    bridge_test_line_coding_cb(0, 150U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 1U);
    bridge_test_line_coding_cb(0, 460800U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 0U);
    bridge_test_line_coding_cb(0, 300U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 0U);
    bridge_test_line_coding_cb(0, 1200U, 0U, 0U, 8U);
    ASSERT_TRUE(!bridge_test_get_cmd_mode());

    /* R2-F2: In MG24 bootloader mode (in_boot = true):
     * - magic_stage == 0 + 115200 queues UART coding change on g_ctrl_q normally
     * - 150 -> 115200 -> 300 -> 115200 -> 1200 enters command mode without queueing UART coding */
    fixture_reset(4096U, 4096U);
    bridge_test_enter_mg24_bootloader();
    ASSERT_TRUE(bridge_test_get_fsm()->in_boot);
    xQueueReset(&g_ctrl_q);

    bridge_test_line_coding_cb(0, 115200U, 0U, 0U, 8U);
    ASSERT_EQ_U(g_ctrl_q.count, 1U);
    ASSERT_TRUE(!bridge_test_get_cmd_mode());

    xQueueReset(&g_ctrl_q);
    bridge_test_line_coding_cb(0, 150U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 1U);
    bridge_test_line_coding_cb(0, 115200U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 1U);
    bridge_test_line_coding_cb(0, 300U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 2U);
    bridge_test_line_coding_cb(0, 115200U, 0U, 0U, 8U);
    ASSERT_EQ_U(bridge_test_get_fsm()->magic_stage, 2U);
    bridge_test_line_coding_cb(0, 1200U, 0U, 0U, 8U);
    ASSERT_EQ_U(g_ctrl_q.count, 0U);
    ASSERT_TRUE(bridge_test_get_cmd_mode());
    ASSERT_TRUE(bridge_test_get_fsm()->cmd_mode_enabled);
}

/* ---------------------------------------------------------------------------
 * R4: atomic_exchange_explicit on _Atomic uint8_t preserves non-boolean byte values
 * --------------------------------------------------------------------------- */
static void test_r4_atomic_exchange_uint8_preserves_full_byte_value(void)
{
    _Atomic uint8_t mailbox = 0x93U;
    uint64_t old_val = atomic_exchange_explicit(&mailbox, 0x00U, memory_order_acq_rel);
    ASSERT_EQ_U(old_val, 0x93U);
    ASSERT_TRUE(old_val != 1U);
    ASSERT_EQ_U(atomic_load_explicit(&mailbox, memory_order_acquire), 0x00U);

    old_val = atomic_exchange_explicit(&mailbox, 0xA5U, memory_order_acq_rel);
    ASSERT_EQ_U(old_val, 0x00U);
    ASSERT_EQ_U(atomic_load_explicit(&mailbox, memory_order_acquire), 0xA5U);

    old_val = atomic_exchange_explicit(&mailbox, 0x00U, memory_order_acq_rel);
    ASSERT_EQ_U(old_val, 0xA5U);
    ASSERT_EQ_U(atomic_load_explicit(&mailbox, memory_order_acquire), 0x00U);
}

int main(void)
{
    RUN_TEST(test_mp16_mp17_magic_baud_and_stats_command);
    RUN_TEST(test_mp16_mp17_boot_exit_after_umount_and_s_in_boot_parity);
    RUN_TEST(test_r2_mg24_reboot_pending_guard_and_queue_full_rollback);
    RUN_TEST(test_r3_mg24_bootloader_queue_full_rollback);
    RUN_TEST(test_mp14_nosplit_atomic_znp_frame_push_pop);
    RUN_TEST(test_ncp_usb_tx_znp_frame_boundary_chunking_and_abort);
    RUN_TEST(test_mp15_ota_confirm_gate);
    RUN_TEST(test_mp18_uart_tx_iid1_gated_during_boot);
    RUN_TEST(test_mp20_ncp_nv_read_invalid_length_returns_minus2);
    RUN_TEST(test_mp20_hw_aes_ccm_star_validation_and_roundtrip);
    RUN_TEST(test_r1_hw_aes_ccm_star_rfc3610_and_802154_annex_c_kat);
    RUN_TEST(test_r1_magic_baud_ignores_os_default_open_bauds);
    RUN_TEST(test_r4_atomic_exchange_uint8_preserves_full_byte_value);

    printf("\nESP32-S3 audit regression suite: %d run, %d failed\n", g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
