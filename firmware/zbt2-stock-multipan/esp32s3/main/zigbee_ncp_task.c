/*
 * FreeRTOS task and ESP-IDF NVS / Spinel / CDC-1 glue for the onboard
 * Rust Zigbee 3.0 ZNP NCP (`libzigbee_ncp.a`).
 *
 * Compiled only when CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP is enabled.
 */

#include "zigbee_ncp_task.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/ringbuf.h"
#include "freertos/task.h"

#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "spinel_iid_mux.h"
#include "zigbee_ncp_ffi.h"

static const char *TAG = "ZIGBEE_NCP";

#define ZIGBEE_NCP_TASK_STACK_SIZE          (12U * 1024U)
#define ZIGBEE_NCP_TASK_PRIORITY            4
#define ZIGBEE_NCP_TASK_CORE                0

#define ZIGBEE_NCP_TICK_PERIOD_MS           50U
#define ZIGBEE_NCP_TICK_PERIOD_US           50000ULL

#define ZIGBEE_NCP_ZNP_RX_RINGBUF_SIZE      4096U
#define ZIGBEE_NCP_SPINEL_RX_RINGBUF_SIZE   8192U
#define ZIGBEE_NCP_ZNP_RX_CHUNK_SIZE        256U

#define ZIGBEE_NCP_NVS_NAMESPACE            "znp_nv"
#define ZIGBEE_NCP_NVS_TCLK_KEY             "tclk_seed"
#define ZIGBEE_NCP_NVS_KEY_CAP              16U

static RingbufHandle_t s_znp_rx_ringbuf = NULL;
static RingbufHandle_t s_ncp_spinel_rx_ringbuf = NULL;
static TaskHandle_t s_ncp_task_handle = NULL;
static _Atomic bool s_host_disconnect_pending = false;

static zigbee_ncp_usb_tx_fn s_usb_tx_fn = NULL;
static zigbee_ncp_uart_tx_fn s_uart_tx_fn = NULL;
static nvs_handle_t s_nvs_handle = 0;

static void format_nv_key(char key[ZIGBEE_NCP_NVS_KEY_CAP],
                          uint8_t sys_id,
                          uint16_t item_id,
                          uint16_t sub_id)
{
    /* 12 hex/underscore chars + NUL = 13 bytes (fits ESP-IDF's 15-char NVS key limit) */
    (void)snprintf(key, ZIGBEE_NCP_NVS_KEY_CAP, "%02x_%04x_%04x",
                   (unsigned)sys_id, (unsigned)item_id, (unsigned)sub_id);
}

static int32_t ncp_nv_read(void *ctx,
                           uint8_t sys_id,
                           uint16_t item_id,
                           uint16_t sub_id,
                           uint8_t *out_buf,
                           size_t out_cap)
{
    nvs_handle_t nvs = *(const nvs_handle_t *)ctx;
    char key[ZIGBEE_NCP_NVS_KEY_CAP];
    format_nv_key(key, sys_id, item_id, sub_id);

    size_t len = (out_buf != NULL) ? out_cap : 0U;
    esp_err_t err = nvs_get_blob(nvs, key, out_buf, &len);
    if (err == ESP_OK) {
        return (int32_t)len;
    }
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return -1;
    }
    ESP_LOGW(TAG, "NVS read %s failed: %s", key, esp_err_to_name(err));
    return -2;
}

static int32_t ncp_nv_write(void *ctx,
                            uint8_t sys_id,
                            uint16_t item_id,
                            uint16_t sub_id,
                            const uint8_t *data,
                            size_t len)
{
    nvs_handle_t nvs = *(const nvs_handle_t *)ctx;
    char key[ZIGBEE_NCP_NVS_KEY_CAP];
    format_nv_key(key, sys_id, item_id, sub_id);

    esp_err_t err = nvs_set_blob(nvs, key, data, len);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "NVS set %s (%u B) failed: %s", key, (unsigned)len, esp_err_to_name(err));
        return -1;
    }
    err = nvs_commit(nvs);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "NVS commit %s failed: %s", key, esp_err_to_name(err));
        return -1;
    }
    return 0;
}

static int32_t ncp_nv_delete(void *ctx,
                             uint8_t sys_id,
                             uint16_t item_id,
                             uint16_t sub_id)
{
    nvs_handle_t nvs = *(const nvs_handle_t *)ctx;
    char key[ZIGBEE_NCP_NVS_KEY_CAP];
    format_nv_key(key, sys_id, item_id, sub_id);

    esp_err_t err = nvs_erase_key(nvs, key);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return 0;
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "NVS erase %s failed: %s", key, esp_err_to_name(err));
        return -1;
    }
    err = nvs_commit(nvs);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "NVS commit after erase %s failed: %s", key, esp_err_to_name(err));
        return -1;
    }
    return 0;
}

static void ncp_znp_tx_cb(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    if ((s_usb_tx_fn != NULL) && (data != NULL) && (len > 0U)) {
        s_usb_tx_fn(data, len);
    }
}

static void ncp_spinel_tx_cb(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    if ((s_uart_tx_fn == NULL) || (data == NULL) || (len == 0U)) {
        return;
    }

    /* Accessed exclusively from the single zigbee_ncp task context */
    static uint8_t stamped[SPINEL_HDLC_MAX_FRAME];
    static uint8_t encoded[SPINEL_HDLC_MAX_ENCODED];

    size_t stamped_len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, data, len, stamped, sizeof(stamped)
    );
    if (stamped_len == 0U) {
        ESP_LOGW(TAG, "Dropped invalid outbound Spinel frame (%u B)", (unsigned)len);
        return;
    }

    size_t enc_len = spinel_hdlc_encode(stamped, stamped_len, encoded, sizeof(encoded));
    if (enc_len == 0U) {
        ESP_LOGW(TAG, "Failed to HDLC-encode outbound Spinel frame (%u B)", (unsigned)stamped_len);
        return;
    }

    s_uart_tx_fn(encoded, enc_len);
}

static uint64_t derive_coordinator_ieee(void)
{
    uint8_t mac[8] = {0};
    ESP_ERROR_CHECK(esp_efuse_mac_get_default(mac));

    /* Standard EUI-64 expansion from 48-bit factory MAC: insert 0xFF:0xFE */
    return ((uint64_t)mac[0] << 56) |
           ((uint64_t)mac[1] << 48) |
           ((uint64_t)mac[2] << 40) |
           (0xFFULL << 32) |
           (0xFEULL << 24) |
           ((uint64_t)mac[3] << 16) |
           ((uint64_t)mac[4] << 8) |
           ((uint64_t)mac[5]);
}

static esp_err_t load_or_create_tclk_seed(nvs_handle_t nvs, uint8_t seed_out[32])
{
    size_t seed_len = 32U;
    esp_err_t err = nvs_get_blob(nvs, ZIGBEE_NCP_NVS_TCLK_KEY, seed_out, &seed_len);
    if ((err == ESP_OK) && (seed_len == 32U)) {
        return ESP_OK;
    }

    esp_fill_random(seed_out, 32U);
    err = nvs_set_blob(nvs, ZIGBEE_NCP_NVS_TCLK_KEY, seed_out, 32U);
    if (err != ESP_OK) {
        return err;
    }
    return nvs_commit(nvs);
}

static void zigbee_ncp_task(void *arg)
{
    (void)arg;

    uint64_t coordinator_ieee = derive_coordinator_ieee();
    uint8_t tclk_seed[32];
    ESP_ERROR_CHECK(load_or_create_tclk_seed(s_nvs_handle, tclk_seed));

    zigbee_ncp_nv_vtable_t nv = {
        .ctx = &s_nvs_handle,
        .read = ncp_nv_read,
        .write = ncp_nv_write,
        .del = ncp_nv_delete,
    };

    ZigbeeNcpHandle *handle = zigbee_ncp_create(
        coordinator_ieee,
        tclk_seed,
        nv,
        ncp_znp_tx_cb,
        NULL,
        ncp_spinel_tx_cb,
        NULL
    );
    if (handle == NULL) {
        ESP_LOGE(TAG, "zigbee_ncp_create() returned NULL; stopping zigbee_ncp task");
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "Onboard Zigbee 3.0 ZNP NCP started (IEEE=0x%016" PRIx64 ")", coordinator_ieee);

    uint64_t last_tick_us = (uint64_t)esp_timer_get_time();

    while (1) {
        (void)ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(ZIGBEE_NCP_TICK_PERIOD_MS));

        if (atomic_exchange_explicit(&s_host_disconnect_pending, false, memory_order_acq_rel)) {
            zigbee_ncp_on_host_disconnect(handle);
        }

        /* 1) Drain decoded Spinel IID 1 frames from MG24 */
        while (1) {
            size_t frame_len = 0U;
            uint8_t *frame = (uint8_t *)xRingbufferReceive(s_ncp_spinel_rx_ringbuf, &frame_len, 0);
            if (frame == NULL) {
                break;
            }
            if (frame_len > 0U) {
                zigbee_ncp_feed_spinel_frame(
                    handle, frame, frame_len, (uint64_t)esp_timer_get_time()
                );
            }
            vRingbufferReturnItem(s_ncp_spinel_rx_ringbuf, (void *)frame);
        }

        /* 2) Drain raw ZNP bytes from Host CDC 1 */
        while (1) {
            size_t rx_len = 0U;
            uint8_t *chunk = (uint8_t *)xRingbufferReceiveUpTo(
                s_znp_rx_ringbuf, &rx_len, 0, ZIGBEE_NCP_ZNP_RX_CHUNK_SIZE
            );
            if (chunk == NULL) {
                break;
            }
            if (rx_len > 0U) {
                zigbee_ncp_feed_znp_bytes(
                    handle, chunk, rx_len, (uint64_t)esp_timer_get_time()
                );
            }
            vRingbufferReturnItem(s_znp_rx_ringbuf, (void *)chunk);
        }

        /* 3) Periodic 50 ms state-machine tick */
        uint64_t now_us = (uint64_t)esp_timer_get_time();
        if ((now_us - last_tick_us) >= ZIGBEE_NCP_TICK_PERIOD_US) {
            zigbee_ncp_tick(handle, now_us);
            last_tick_us = now_us;
        }
    }
}

esp_err_t zigbee_ncp_task_start(zigbee_ncp_usb_tx_fn usb_tx_fn,
                                zigbee_ncp_uart_tx_fn uart_tx_fn)
{
    s_usb_tx_fn = usb_tx_fn;
    s_uart_tx_fn = uart_tx_fn;

    esp_err_t err = nvs_flash_init();
    if ((err == ESP_ERR_NVS_NO_FREE_PAGES) || (err == ESP_ERR_NVS_NEW_VERSION_FOUND)) {
        ESP_LOGW(TAG, "Erasing NVS flash partition (%s)", esp_err_to_name(err));
        err = nvs_flash_erase();
        if (err != ESP_OK) {
            return err;
        }
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        return err;
    }

    err = nvs_open(ZIGBEE_NCP_NVS_NAMESPACE, NVS_READWRITE, &s_nvs_handle);
    if (err != ESP_OK) {
        return err;
    }

    s_znp_rx_ringbuf = xRingbufferCreate(ZIGBEE_NCP_ZNP_RX_RINGBUF_SIZE, RINGBUF_TYPE_BYTEBUF);
    if (s_znp_rx_ringbuf == NULL) {
        return ESP_ERR_NO_MEM;
    }

    s_ncp_spinel_rx_ringbuf = xRingbufferCreate(
        ZIGBEE_NCP_SPINEL_RX_RINGBUF_SIZE, RINGBUF_TYPE_NOSPLIT
    );
    if (s_ncp_spinel_rx_ringbuf == NULL) {
        return ESP_ERR_NO_MEM;
    }

    BaseType_t ok = xTaskCreatePinnedToCore(
        zigbee_ncp_task,
        "zigbee_ncp",
        ZIGBEE_NCP_TASK_STACK_SIZE,
        NULL,
        ZIGBEE_NCP_TASK_PRIORITY,
        &s_ncp_task_handle,
        ZIGBEE_NCP_TASK_CORE
    );
    if (ok != pdPASS) {
        return ESP_ERR_NO_MEM;
    }

    return ESP_OK;
}

void zigbee_ncp_enqueue_znp_rx(const uint8_t *data, size_t len)
{
    if ((s_znp_rx_ringbuf == NULL) || (data == NULL) || (len == 0U)) {
        return;
    }
    if (xRingbufferSend(s_znp_rx_ringbuf, data, len, 0) != pdTRUE) {
        ESP_LOGW(TAG, "ZNP RX ringbuf full, dropped %u bytes", (unsigned)len);
        return;
    }
    if (s_ncp_task_handle != NULL) {
        xTaskNotifyGive(s_ncp_task_handle);
    }
}

void zigbee_ncp_enqueue_spinel_rx(const uint8_t *frame, size_t len)
{
    if ((s_ncp_spinel_rx_ringbuf == NULL) || (frame == NULL) || (len == 0U)) {
        return;
    }
    if (xRingbufferSend(s_ncp_spinel_rx_ringbuf, frame, len, 0) != pdTRUE) {
        ESP_LOGW(TAG, "NCP Spinel RX ringbuf full, dropped %u-byte frame", (unsigned)len);
        return;
    }
    if (s_ncp_task_handle != NULL) {
        xTaskNotifyGive(s_ncp_task_handle);
    }
}

void zigbee_ncp_notify_host_disconnect(void)
{
    atomic_store_explicit(&s_host_disconnect_pending, true, memory_order_release);
    if (s_ncp_task_handle != NULL) {
        xTaskNotifyGive(s_ncp_task_handle);
    }
}
