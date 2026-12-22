/* SPDX-License-Identifier: MIT OR Apache-2.0 */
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
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/ringbuf.h"
#include "freertos/task.h"

#include "aes/esp_aes.h"
#include "bootloader_random.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "hal/aes_hal.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "spinel_iid_mux.h"
#define ZIGBEE_NCP_ESP32S3_HW_AES
#include "zigbee_ncp_ffi.h"

static const char *TAG = "ZIGBEE_NCP";

#define ZIGBEE_NCP_TASK_STACK_SIZE          (16U * 1024U)
#define ZIGBEE_NCP_TASK_PRIORITY            4
#define ZIGBEE_NCP_TASK_CORE                0

#define ZIGBEE_NCP_TICK_PERIOD_MS           20U
#define ZIGBEE_NCP_TICK_PERIOD_US           ((uint64_t)ZIGBEE_NCP_TICK_PERIOD_MS * 1000ULL)
#define ZIGBEE_NCP_MIN_WAKEUP_MS            1U
#define ZIGBEE_NCP_MIN_WAKEUP_US            ((uint64_t)ZIGBEE_NCP_MIN_WAKEUP_MS * 1000ULL)
#define ZIGBEE_NCP_NVS_IDLE_GATE_US         (3000000ULL)
#define ZIGBEE_NCP_NVS_MAX_DIRTY_AGE_US     (300000000ULL)
#define ZIGBEE_NCP_MAX_DRAIN_PER_ITER       16U
#define ZIGBEE_NCP_MAX_NO_YIELD_US          (100000ULL)
#define ZIGBEE_NCP_LOG_RATE_LIMIT_US        (1000LL * 1000LL)

/* Internal Zigbee NCP hot frame-counter NV key (NV_SYS_ID_INTERNAL=0xFE, NV_ITEM_HOST_FC=0x0003, sub=0) */
#define ZIGBEE_NCP_NV_SYS_INTERNAL          0xFEU
#define ZIGBEE_NCP_NV_ITEM_HOST_FC          0x0003U
#define ZIGBEE_NCP_NV_SUB_HOST_FC           0x0000U

#ifdef ESP_PLATFORM
#define ZIGBEE_NCP_IRAM_ATTR IRAM_ATTR
#else
#define ZIGBEE_NCP_IRAM_ATTR
#endif

#define ZIGBEE_NCP_ZNP_RX_RINGBUF_SIZE      4096U
#define ZIGBEE_NCP_SPINEL_RX_RINGBUF_SIZE   16384U
#define ZIGBEE_NCP_ZNP_RX_CHUNK_SIZE        512U

#define ZIGBEE_NCP_NVS_NAMESPACE            "znp_nv"
#define ZIGBEE_NCP_NVS_TCLK_KEY             "tclk_seed"
#define ZIGBEE_NCP_NVS_KEY_CAP              16U

typedef struct {
    _Atomic int64_t last_log_us;
    _Atomic uint32_t suppressed;
} ncp_log_rate_limit_t;

static ncp_log_rate_limit_t s_rl_znp_rx_drop = {-ZIGBEE_NCP_LOG_RATE_LIMIT_US, 0U};
static ncp_log_rate_limit_t s_rl_spinel_rx_drop = {-ZIGBEE_NCP_LOG_RATE_LIMIT_US, 0U};

static RingbufHandle_t s_znp_rx_ringbuf = NULL;
static RingbufHandle_t s_ncp_spinel_rx_ringbuf = NULL;
static _Atomic TaskHandle_t s_ncp_task_handle = NULL;
static _Atomic bool s_host_disconnect_pending = false;
static _Atomic bool s_mg24_in_boot = false;
static _Atomic bool s_ncp_ready = false;

extern uint64_t zigbee_ncp_next_wakeup_us(ZigbeeNcpHandle *handle, uint64_t now_us) __attribute__((weak));

extern void ncp_bridge_notify_usb_tx(void);
extern void ncp_bridge_notify_uart_tx(void);
extern void ncp_bridge_maybe_resume_usb_rx(void);

static zigbee_ncp_usb_tx_fn s_usb_tx_fn = NULL;
static zigbee_ncp_uart_tx_fn s_uart_tx_fn = NULL;
static nvs_handle_t s_nvs_handle = 0;
static bool s_nvs_was_erased = false;

/* Accessed exclusively from the single zigbee_ncp task context */
static bool s_nvs_dirty = false;
static uint64_t s_nvs_dirty_since_us = 0ULL;
static uint64_t s_last_activity_us = 0ULL;
static bool s_need_usb_notify = false;
static bool s_need_uart_notify = false;
/* Deferred RAM write-back cache for hot NV_ITEM_HOST_FC (flushed on 3s idle gate / disconnect) */
static bool s_fc_deferred_valid = false;
static bool s_fc_deferred_dirty = false;
static size_t s_fc_deferred_len = 0U;
static uint8_t s_fc_deferred_buf[16];
static _Atomic uint32_t s_health_nvs_writes = 0U;
static _Atomic uint32_t s_health_nvs_max_write_us = 0U;
/* Shared 512 B scratch between ncp_nv_write (NVS compare) and ncp_spinel_tx_cb (IID stamp) */
static uint8_t s_ncp_scratch[SPINEL_HDLC_MAX_FRAME];

void zigbee_ncp_get_nvs_health(uint32_t *nvs_writes, uint32_t *nvs_max_write_us);
size_t zigbee_ncp_znp_rx_free_space(void);
size_t zigbee_ncp_znp_rx_capacity(void);

size_t zigbee_ncp_znp_rx_free_space(void)
{
    if (s_znp_rx_ringbuf == NULL) {
        return ZIGBEE_NCP_ZNP_RX_RINGBUF_SIZE;
    }
    return xRingbufferGetCurFreeSize(s_znp_rx_ringbuf);
}

size_t zigbee_ncp_znp_rx_capacity(void)
{
    return ZIGBEE_NCP_ZNP_RX_RINGBUF_SIZE;
}

void zigbee_ncp_get_nvs_health(uint32_t *nvs_writes, uint32_t *nvs_max_write_us)
{
    if (nvs_writes != NULL) {
        *nvs_writes = atomic_load_explicit(&s_health_nvs_writes, memory_order_relaxed);
    }
    if (nvs_max_write_us != NULL) {
        *nvs_max_write_us = atomic_load_explicit(&s_health_nvs_max_write_us, memory_order_relaxed);
    }
}

static void ncp_record_nvs_write_timing(int64_t start_us, bool succeeded)
{
    int64_t elapsed_us = esp_timer_get_time() - start_us;
    if (elapsed_us < 0) {
        elapsed_us = 0;
    }
    uint32_t dur_us = (elapsed_us > (int64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)elapsed_us;
    uint32_t prev_max = atomic_load_explicit(&s_health_nvs_max_write_us, memory_order_relaxed);
    while ((dur_us > prev_max) &&
           !atomic_compare_exchange_weak_explicit(
               &s_health_nvs_max_write_us, &prev_max, dur_us,
               memory_order_relaxed, memory_order_relaxed)) {
    }
    if (succeeded) {
        atomic_fetch_add_explicit(&s_health_nvs_writes, 1U, memory_order_relaxed);
    }
}

/*
 * ESP32-S3 hardware AES-128 accelerator glue for Rust `zigbee-ncp`.
 * Uses the direct AES HAL (CPU/typical mode) so multi-block batches and full
 * CCM* frames acquire the hardware lock, enable clocks, and load the 128-bit
 * key only once instead of per-block DMA setup/teardown.
 */
static void secure_zero(void *ptr, size_t len);

void esp32s3_hw_aes128_ecb_encrypt(const uint8_t key[16],
                                   const uint8_t input[16],
                                   uint8_t output[16])
{
    static const uint8_t k_zero_key[AES_128_KEY_BYTES] = {0};
    if ((key == NULL) || (input == NULL) || (output == NULL)) {
        return;
    }
    esp_aes_acquire_hardware();
    (void)aes_hal_setkey(key, AES_128_KEY_BYTES, ESP_AES_ENCRYPT);
    aes_hal_transform_block(input, output);
    (void)aes_hal_setkey(k_zero_key, AES_128_KEY_BYTES, ESP_AES_ENCRYPT);
    esp_aes_release_hardware();
}

void esp32s3_hw_aes128_ecb_encrypt_blocks(const uint8_t key[16],
                                          const uint8_t *in_blocks,
                                          uint8_t *out_blocks,
                                          size_t num_blocks)
{
    static const uint8_t k_zero_key[AES_128_KEY_BYTES] = {0};
    if ((key == NULL) || (in_blocks == NULL) || (out_blocks == NULL) || (num_blocks == 0U)) {
        return;
    }
    esp_aes_acquire_hardware();
    (void)aes_hal_setkey(key, AES_128_KEY_BYTES, ESP_AES_ENCRYPT);
    for (size_t i = 0U; i < num_blocks; i++) {
        aes_hal_transform_block(in_blocks + (i * 16U), out_blocks + (i * 16U));
    }
    (void)aes_hal_setkey(k_zero_key, AES_128_KEY_BYTES, ESP_AES_ENCRYPT);
    esp_aes_release_hardware();
}

static ZIGBEE_NCP_IRAM_ATTR void ccm_star_cbc_mac(const uint8_t nonce[13],
                                                  const uint8_t *aad,
                                                  size_t aad_len,
                                                  const uint8_t *plaintext,
                                                  size_t plaintext_len,
                                                  uint8_t mic_len,
                                                  uint8_t x_out[16])
{
    uint8_t b0[16];
    uint8_t m_prime = (mic_len >= 2U) ? (uint8_t)(((mic_len - 2U) >> 1) << 3) : 0U;
    b0[0] = (uint8_t)(((aad_len > 0U) ? 0x40U : 0x00U) | m_prime | 0x01U);
    memcpy(&b0[1], nonce, 13U);
    b0[14] = (uint8_t)((plaintext_len >> 8) & 0xFFU);
    b0[15] = (uint8_t)(plaintext_len & 0xFFU);

    aes_hal_transform_block(b0, x_out);

    if (aad_len > 0U) {
        uint8_t la[6];
        size_t la_len = 0U;
        if (aad_len < 0xFF00U) {
            la[0] = (uint8_t)((aad_len >> 8) & 0xFFU);
            la[1] = (uint8_t)(aad_len & 0xFFU);
            la_len = 2U;
        } else {
            la[0] = 0xFFU;
            la[1] = 0xFEU;
            la[2] = (uint8_t)((aad_len >> 24) & 0xFFU);
            la[3] = (uint8_t)((aad_len >> 16) & 0xFFU);
            la[4] = (uint8_t)((aad_len >> 8) & 0xFFU);
            la[5] = (uint8_t)(aad_len & 0xFFU);
            la_len = 6U;
        }

        size_t pos = 0U;
        for (size_t i = 0U; i < la_len; i++) {
            x_out[pos++] ^= la[i];
        }
        for (size_t i = 0U; i < aad_len; i++) {
            x_out[pos++] ^= aad[i];
            if (pos == 16U) {
                aes_hal_transform_block(x_out, x_out);
                pos = 0U;
            }
        }
        if (pos > 0U) {
            aes_hal_transform_block(x_out, x_out);
        }
        secure_zero(la, sizeof(la));
    }

    if (plaintext_len > 0U) {
        for (size_t off = 0U; off < plaintext_len; off += 16U) {
            size_t chunk = ((plaintext_len - off) < 16U) ? (plaintext_len - off) : 16U;
            for (size_t i = 0U; i < chunk; i++) {
                x_out[i] ^= plaintext[off + i];
            }
            aes_hal_transform_block(x_out, x_out);
        }
    }

    secure_zero(b0, sizeof(b0));
}

ZIGBEE_NCP_IRAM_ATTR void esp32s3_hw_aes128_ccm_star_crypt(const uint8_t key[16],
                                      const uint8_t nonce[13],
                                      const uint8_t *aad,
                                      size_t aad_len,
                                      uint8_t *buf,
                                      size_t buf_len,
                                      uint8_t mic_len,
                                      bool encrypt,
                                      uint8_t *mic_out)
{
    if ((key == NULL) || (nonce == NULL) ||
        ((aad_len > 0U) && (aad == NULL)) ||
        ((buf_len > 0U) && (buf == NULL)) ||
        (buf_len > 0xFFFFU) ||
        (mic_len > 16U) || ((mic_len & 1U) != 0U) || (mic_len == 2U) ||
        ((mic_len > 0U) && (mic_out == NULL))) {
        return;
    }
    if ((mic_len == 0U) && (buf_len == 0U)) {
        return;
    }

    uint8_t x[16] = {0};
    uint8_t ctr[16];
    uint8_t s0[16] = {0};
    uint8_t ks[16] = {0};

    ctr[0] = 0x01U; /* L' = L - 1 = 1 */
    memcpy(&ctr[1], nonce, 13U);

    esp_aes_acquire_hardware();
    (void)aes_hal_setkey(key, AES_128_KEY_BYTES, ESP_AES_ENCRYPT);

    if (encrypt && (mic_len > 0U)) {
        ccm_star_cbc_mac(nonce, aad, aad_len, buf, buf_len, mic_len, x);
    }

    if (buf_len > 0U) {
        uint16_t counter = 1U;
        for (size_t off = 0U; off < buf_len; off += 16U) {
            ctr[14] = (uint8_t)(counter >> 8);
            ctr[15] = (uint8_t)(counter & 0xFFU);
            aes_hal_transform_block(ctr, ks);
            size_t chunk = ((buf_len - off) < 16U) ? (buf_len - off) : 16U;
            for (size_t i = 0U; i < chunk; i++) {
                buf[off + i] ^= ks[i];
            }
            counter++;
        }
    }

    if (!encrypt && (mic_len > 0U)) {
        ccm_star_cbc_mac(nonce, aad, aad_len, buf, buf_len, mic_len, x);
    }

    if (mic_len > 0U) {
        ctr[14] = 0x00U;
        ctr[15] = 0x00U;
        aes_hal_transform_block(ctr, s0);
        for (uint8_t i = 0U; i < mic_len; i++) {
            mic_out[i] = (uint8_t)(x[i] ^ s0[i]);
        }
    }

    static const uint8_t k_zero_key[AES_128_KEY_BYTES] = {0};
    (void)aes_hal_setkey(k_zero_key, AES_128_KEY_BYTES, ESP_AES_ENCRYPT);
    esp_aes_release_hardware();

    secure_zero(x, sizeof(x));
    secure_zero(ctr, sizeof(ctr));
    secure_zero(s0, sizeof(s0));
    secure_zero(ks, sizeof(ks));
}

static inline void ncp_flush_tx_notifications(void)
{
    if (s_need_usb_notify) {
        s_need_usb_notify = false;
        ncp_bridge_notify_usb_tx();
    }
    if (s_need_uart_notify) {
        s_need_uart_notify = false;
        ncp_bridge_notify_uart_tx();
    }
}

static bool ncp_log_rate_limit_allow(ncp_log_rate_limit_t *rl, uint32_t *suppressed_out)
{
    int64_t now = esp_timer_get_time();
    int64_t prev = atomic_load_explicit(&rl->last_log_us, memory_order_relaxed);
    if ((now - prev) < ZIGBEE_NCP_LOG_RATE_LIMIT_US) {
        atomic_fetch_add_explicit(&rl->suppressed, 1U, memory_order_relaxed);
        return false;
    }
    if (!atomic_compare_exchange_strong_explicit(
            &rl->last_log_us, &prev, now, memory_order_acq_rel, memory_order_relaxed)) {
        atomic_fetch_add_explicit(&rl->suppressed, 1U, memory_order_relaxed);
        return false;
    }
    *suppressed_out = atomic_exchange_explicit(&rl->suppressed, 0U, memory_order_relaxed);
    return true;
}

static void format_nv_key(char key[ZIGBEE_NCP_NVS_KEY_CAP],
                          uint8_t sys_id,
                          uint16_t item_id,
                          uint16_t sub_id)
{
    /* 12 hex/underscore chars + NUL = 13 bytes (fits ESP-IDF's 15-char NVS key limit) */
    static const char k_hex[] = "0123456789abcdef";
    key[0]  = k_hex[(sys_id >> 4) & 0x0FU];
    key[1]  = k_hex[sys_id & 0x0FU];
    key[2]  = '_';
    key[3]  = k_hex[(item_id >> 12) & 0x0FU];
    key[4]  = k_hex[(item_id >> 8) & 0x0FU];
    key[5]  = k_hex[(item_id >> 4) & 0x0FU];
    key[6]  = k_hex[item_id & 0x0FU];
    key[7]  = '_';
    key[8]  = k_hex[(sub_id >> 12) & 0x0FU];
    key[9]  = k_hex[(sub_id >> 8) & 0x0FU];
    key[10] = k_hex[(sub_id >> 4) & 0x0FU];
    key[11] = k_hex[sub_id & 0x0FU];
    key[12] = '\0';
}

static ZIGBEE_NCP_IRAM_ATTR void secure_zero(void *ptr, size_t len)
{
    uint8_t *b = (uint8_t *)ptr;
    while ((len > 0U) && ((((uintptr_t)b) & 3U) != 0U)) {
        *(volatile uint8_t *)b = 0U;
        b++;
        len--;
    }
    volatile uint32_t *w = (volatile uint32_t *)b;
    while (len >= 4U) {
        *w++ = 0U;
        len -= 4U;
    }
    volatile uint8_t *tail = (volatile uint8_t *)w;
    while (len-- > 0U) {
        *tail++ = 0U;
    }
}

static inline bool is_host_fc_key(uint8_t sys_id, uint16_t item_id, uint16_t sub_id)
{
    return (sys_id == ZIGBEE_NCP_NV_SYS_INTERNAL) &&
           (item_id == ZIGBEE_NCP_NV_ITEM_HOST_FC) &&
           (sub_id == ZIGBEE_NCP_NV_SUB_HOST_FC);
}

static esp_err_t ncp_flush_deferred_fc(nvs_handle_t nvs)
{
    if (!s_fc_deferred_dirty || !s_fc_deferred_valid) {
        return ESP_OK;
    }
    char key[ZIGBEE_NCP_NVS_KEY_CAP];
    format_nv_key(key, ZIGBEE_NCP_NV_SYS_INTERNAL, ZIGBEE_NCP_NV_ITEM_HOST_FC, ZIGBEE_NCP_NV_SUB_HOST_FC);
    int64_t nvs_t0_us = esp_timer_get_time();
    esp_err_t err = nvs_set_blob(nvs, key, s_fc_deferred_buf, s_fc_deferred_len);
    ncp_record_nvs_write_timing(nvs_t0_us, err == ESP_OK);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Deferred NVS FC flush %s (%u B) failed: %s",
                 key, (unsigned)s_fc_deferred_len, esp_err_to_name(err));
        return err;
    }
    s_fc_deferred_dirty = false;
    return ESP_OK;
}

static int32_t ncp_nv_read(void *ctx,
                           uint8_t sys_id,
                           uint16_t item_id,
                           uint16_t sub_id,
                           uint8_t *out_buf,
                           size_t out_cap)
{
    if (ctx == NULL) {
        return -1;
    }
    if (s_fc_deferred_valid && is_host_fc_key(sys_id, item_id, sub_id)) {
        if (out_buf == NULL) {
            return (int32_t)s_fc_deferred_len;
        }
        if (s_fc_deferred_len > out_cap) {
            return -2;
        }
        if (s_fc_deferred_len > 0U) {
            memcpy(out_buf, s_fc_deferred_buf, s_fc_deferred_len);
        }
        return (int32_t)s_fc_deferred_len;
    }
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
    if (err == ESP_ERR_NVS_INVALID_LENGTH) {
        ESP_LOGW(TAG, "NVS read %s buffer too small (cap=%u)", key, (unsigned)out_cap);
        return -2;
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
    if (ctx == NULL) {
        return -1;
    }
    if ((len > 0U) && (data == NULL)) {
        return -1;
    }
    /* Defer hot NV_ITEM_HOST_FC writes in RAM so nvs_set_blob() never triggers a
     * 20-80 ms dual-core SPI flash erase freeze mid-burst; flushed in 3 s idle gate / disconnect. */
    if (is_host_fc_key(sys_id, item_id, sub_id) && (len <= sizeof(s_fc_deferred_buf))) {
        if (len > 0U) {
            memcpy(s_fc_deferred_buf, data, len);
        }
        s_fc_deferred_len = len;
        s_fc_deferred_valid = true;
        s_fc_deferred_dirty = true;
        if (!s_nvs_dirty) {
            s_nvs_dirty_since_us = (uint64_t)esp_timer_get_time();
            s_nvs_dirty = true;
        }
        return 0;
    }

    nvs_handle_t nvs = *(const nvs_handle_t *)ctx;
    char key[ZIGBEE_NCP_NVS_KEY_CAP];
    format_nv_key(key, sys_id, item_id, sub_id);

    int64_t nvs_t0_us = esp_timer_get_time();
    esp_err_t err = nvs_set_blob(nvs, key, data, len);
    ncp_record_nvs_write_timing(nvs_t0_us, err == ESP_OK);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "NVS set %s (%u B) failed: %s", key, (unsigned)len, esp_err_to_name(err));
        return -1;
    }
    if (!s_nvs_dirty) {
        s_nvs_dirty_since_us = (uint64_t)esp_timer_get_time();
        s_nvs_dirty = true;
    }
    return 0;
}

static int32_t ncp_nv_delete(void *ctx,
                             uint8_t sys_id,
                             uint16_t item_id,
                             uint16_t sub_id)
{
    if (ctx == NULL) {
        return -1;
    }
    if (is_host_fc_key(sys_id, item_id, sub_id)) {
        s_fc_deferred_valid = false;
        s_fc_deferred_dirty = false;
        s_fc_deferred_len = 0U;
    }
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
    if (!s_nvs_dirty) {
        s_nvs_dirty_since_us = (uint64_t)esp_timer_get_time();
        s_nvs_dirty = true;
    }
    return 1;
}

static int32_t ncp_nv_len(void *ctx,
                          uint8_t sys_id,
                          uint16_t item_id,
                          uint16_t sub_id)
{
    if (ctx == NULL) {
        return -1;
    }
    if (s_fc_deferred_valid && is_host_fc_key(sys_id, item_id, sub_id)) {
        return (int32_t)s_fc_deferred_len;
    }
    nvs_handle_t nvs = *(const nvs_handle_t *)ctx;
    char key[ZIGBEE_NCP_NVS_KEY_CAP];
    format_nv_key(key, sys_id, item_id, sub_id);

    size_t len = 0U;
    esp_err_t err = nvs_get_blob(nvs, key, NULL, &len);
    if (err == ESP_OK) {
        return (int32_t)len;
    }
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return -1;
    }
    ESP_LOGW(TAG, "NVS len %s failed: %s", key, esp_err_to_name(err));
    return -2;
}

static void ncp_znp_tx_cb(const uint8_t *data, size_t len, void *ctx)
{
    (void)ctx;
    if ((s_usb_tx_fn != NULL) && (data != NULL) && (len > 0U)) {
        s_usb_tx_fn(data, len);
        s_need_usb_notify = true;
        s_last_activity_us = (uint64_t)esp_timer_get_time();
    }
}

static void ncp_spinel_tx_cb(const uint8_t *data, size_t len, void *ctx)
{
    (void)ctx;
    if ((s_uart_tx_fn == NULL) || (data == NULL) || (len == 0U)) {
        return;
    }

    /* Accessed exclusively from the single zigbee_ncp task context */
    static uint8_t encoded[SPINEL_HDLC_MAX_ENCODED];

    const uint8_t *tx_payload = NULL;
    size_t tx_len = 0U;

    /* Fast-path: bypass s_ncp_scratch copy when frame is already valid IID 1
     * with a single-byte non-RESET Spinel command (CMD_RESET, multi-byte commands
     * like SoftResetIid, or non-IID1 frames still go through spinel_mux_host_to_rcp). */
    const uint8_t expected_hdr_prefix =
        (uint8_t)(SPINEL_HEADER_FLG_VALID |
                  (SPINEL_MUX_IID_ZIGBEE << SPINEL_HEADER_IID_SHIFT));
    if ((len >= 2U) &&
        (len <= SPINEL_HDLC_MAX_FRAME) &&
        ((data[0] & (SPINEL_HEADER_FLG_MASK | SPINEL_HEADER_IID_MASK)) == expected_hdr_prefix) &&
        ((data[1] & 0x80U) == 0U) &&
        (data[1] != SPINEL_CMD_RESET)) {
        tx_payload = data;
        tx_len = len;
    } else {
        tx_len = spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_ZIGBEE, data, len, s_ncp_scratch, sizeof(s_ncp_scratch)
        );
        if (tx_len == 0U) {
            ESP_LOGW(TAG, "Dropped invalid outbound Spinel frame (%u B)", (unsigned)len);
            return;
        }
        tx_payload = s_ncp_scratch;
    }

    size_t enc_len = spinel_hdlc_encode(tx_payload, tx_len, encoded, sizeof(encoded));
    if (tx_payload == s_ncp_scratch) {
        secure_zero(s_ncp_scratch, tx_len);
    }
    if (enc_len == 0U) {
        secure_zero(encoded, sizeof(encoded));
        ESP_LOGW(TAG, "Failed to HDLC-encode outbound Spinel frame (%u B)", (unsigned)tx_len);
        return;
    }

    s_uart_tx_fn(encoded, enc_len);
    s_need_uart_notify = true;
    s_last_activity_us = (uint64_t)esp_timer_get_time();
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
    if (err == ESP_OK) {
        return (seed_len == 32U) ? ESP_OK : ESP_ERR_NVS_INVALID_LENGTH;
    }
    if (err != ESP_ERR_NVS_NOT_FOUND) {
        return err;
    }

    bootloader_random_enable();
    esp_fill_random(seed_out, 32U);
    bootloader_random_disable();
    int64_t nvs_t0_us = esp_timer_get_time();
    err = nvs_set_blob(nvs, ZIGBEE_NCP_NVS_TCLK_KEY, seed_out, 32U);
    ncp_record_nvs_write_timing(nvs_t0_us, err == ESP_OK);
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
    esp_err_t seed_err = load_or_create_tclk_seed(s_nvs_handle, tclk_seed);
    if (seed_err != ESP_OK) {
        ESP_LOGE(TAG, "load_or_create_tclk_seed() failed (%s); disabling Zigbee NCP task",
                 esp_err_to_name(seed_err));
        secure_zero(tclk_seed, sizeof(tclk_seed));
        atomic_store_explicit(&s_ncp_task_handle, NULL, memory_order_release);
        atomic_store_explicit(&s_ncp_ready, false, memory_order_release);
        for (;;) {
            vTaskDelay(pdMS_TO_TICKS(1000));
        }
    }

    zigbee_ncp_nv_vtable_t nv = {
        .ctx = &s_nvs_handle,
        .get = ncp_nv_read,
        .set = ncp_nv_write,
        .del = ncp_nv_delete,
        .len = ncp_nv_len,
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
    secure_zero(tclk_seed, sizeof(tclk_seed));
    if (handle == NULL) {
        ESP_LOGE(TAG, "zigbee_ncp_create() returned NULL; restarting for OTA rollback/recovery");
        atomic_store_explicit(&s_ncp_task_handle, NULL, memory_order_release);
        atomic_store_explicit(&s_ncp_ready, false, memory_order_release);
        vTaskDelay(pdMS_TO_TICKS(100));
        esp_restart();
    }
    atomic_store_explicit(&s_ncp_task_handle, xTaskGetCurrentTaskHandle(), memory_order_release);

    zigbee_ncp_set_ot_stream_raw_meta(handle, true);
    zigbee_ncp_set_znp_tx_batching(handle, true);
    ncp_flush_tx_notifications();

    esp_err_t wdt_err = esp_task_wdt_add(NULL);
    if (wdt_err != ESP_OK) {
        ESP_LOGW(TAG, "esp_task_wdt_add() failed: %s", esp_err_to_name(wdt_err));
    }
    atomic_store_explicit(&s_ncp_ready, true, memory_order_release);

    ESP_LOGI(TAG, "Onboard Zigbee 3.0 ZNP NCP started (IEEE=0x%016" PRIx64 ", core=%d, stack_hwm=%u B)",
             coordinator_ieee,
             (int)ZIGBEE_NCP_TASK_CORE,
             (unsigned)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t)));
    if (s_nvs_was_erased) {
        ESP_LOGE(TAG, "DIAGNOSTIC: NVS partition was erased during boot; Zigbee NV state is clean");
    }

    uint64_t init_us = (uint64_t)esp_timer_get_time();
    uint64_t next_due_us = init_us + ZIGBEE_NCP_TICK_PERIOD_US;
    uint64_t last_yield_us = init_us;
    s_last_activity_us = init_us;

    while (1) {
        (void)esp_task_wdt_reset();

        if (atomic_exchange_explicit(&s_host_disconnect_pending, false, memory_order_acq_rel)) {
            /* Drain already-buffered ZNP bytes (one bounded pass) before resetting
             * the decoder so a clean disconnect (`SYS.ResetReq(Soft)` immediately
             * followed by DTR 1->0) still runs its NVS snapshot + FC flush. */
            uint64_t disc_now_us = (uint64_t)esp_timer_get_time();
            uint32_t disc_chunks = 0U;
            size_t disc_bytes = 0U;
            while ((disc_chunks < ZIGBEE_NCP_MAX_DRAIN_PER_ITER) &&
                   (disc_bytes < ZIGBEE_NCP_ZNP_RX_RINGBUF_SIZE)) {
                size_t rx_len = 0U;
                size_t max_chunk = ZIGBEE_NCP_ZNP_RX_RINGBUF_SIZE - disc_bytes;
                if (max_chunk > ZIGBEE_NCP_ZNP_RX_CHUNK_SIZE) {
                    max_chunk = ZIGBEE_NCP_ZNP_RX_CHUNK_SIZE;
                }
                uint8_t *chunk = (uint8_t *)xRingbufferReceiveUpTo(
                    s_znp_rx_ringbuf, &rx_len, 0, max_chunk
                );
                if (chunk == NULL) {
                    break;
                }
                if (rx_len > 0U) {
                    zigbee_ncp_feed_znp_bytes(handle, chunk, rx_len, disc_now_us);
                    disc_bytes += rx_len;
                }
                vRingbufferReturnItem(s_znp_rx_ringbuf, (void *)chunk);
                disc_chunks++;
            }
            if (disc_chunks > 0U) {
                ncp_bridge_maybe_resume_usb_rx();
            }
            zigbee_ncp_on_host_disconnect(handle);
            ncp_flush_tx_notifications();
            if (s_nvs_dirty || s_fc_deferred_dirty) {
                esp_err_t fc_err = ncp_flush_deferred_fc(s_nvs_handle);
                esp_err_t commit_err = (fc_err == ESP_OK) ? nvs_commit(s_nvs_handle) : fc_err;
                if (commit_err == ESP_OK) {
                    s_nvs_dirty = false;
                    s_nvs_dirty_since_us = 0ULL;
                } else {
                    ESP_LOGW(TAG, "Disconnect NVS commit failed: %s", esp_err_to_name(commit_err));
                }
            }
        }

        bool more_pending = false;
        uint64_t now_us = (uint64_t)esp_timer_get_time();

        /* 1) Drain up to 16 decoded Spinel IID 1 frames from MG24 */
        uint32_t spinel_drained = 0U;
        while (spinel_drained < ZIGBEE_NCP_MAX_DRAIN_PER_ITER) {
            size_t frame_len = 0U;
            uint8_t *frame = (uint8_t *)xRingbufferReceive(s_ncp_spinel_rx_ringbuf, &frame_len, 0);
            if (frame == NULL) {
                break;
            }
            if (frame_len > 0U) {
                zigbee_ncp_feed_spinel_frame(handle, frame, frame_len, now_us);
            }
            vRingbufferReturnItem(s_ncp_spinel_rx_ringbuf, (void *)frame);
            spinel_drained++;
        }
        if (spinel_drained > 0U) {
            s_last_activity_us = now_us;
        }
        if (spinel_drained == ZIGBEE_NCP_MAX_DRAIN_PER_ITER) {
            more_pending = true;
        }

        /* 2) Drain up to 16 raw ZNP chunks from Host CDC 1 */
        uint32_t znp_drained = 0U;
        while (znp_drained < ZIGBEE_NCP_MAX_DRAIN_PER_ITER) {
            size_t rx_len = 0U;
            uint8_t *chunk = (uint8_t *)xRingbufferReceiveUpTo(
                s_znp_rx_ringbuf, &rx_len, 0, ZIGBEE_NCP_ZNP_RX_CHUNK_SIZE
            );
            if (chunk == NULL) {
                break;
            }
            if (rx_len > 0U) {
                zigbee_ncp_feed_znp_bytes(handle, chunk, rx_len, now_us);
            }
            vRingbufferReturnItem(s_znp_rx_ringbuf, (void *)chunk);
            znp_drained++;
        }
        if (znp_drained > 0U) {
            s_last_activity_us = now_us;
            ncp_bridge_maybe_resume_usb_rx();
        }
        if (znp_drained == ZIGBEE_NCP_MAX_DRAIN_PER_ITER) {
            more_pending = true;
        }

        /* Batch-wake USB TX (CDC 1) and UART TX once for all frames drained above */
        ncp_flush_tx_notifications();

        /* 3) Dynamic / periodic state-machine tick + idle-gated coalesced NVS commit */
        now_us = (uint64_t)esp_timer_get_time();
        bool mg24_in_boot = atomic_load_explicit(&s_mg24_in_boot, memory_order_acquire);
        if (!mg24_in_boot && (zigbee_ncp_next_wakeup_us != NULL)) {
            uint64_t ts = zigbee_ncp_next_wakeup_us(handle, now_us);
            if (ts > 0ULL) {
                uint64_t dyn_due_us = (ts < next_due_us) ? ts : next_due_us;
                next_due_us = dyn_due_us;
            }
        }
        if (now_us >= next_due_us) {
            if (!mg24_in_boot) {
                zigbee_ncp_tick(handle, now_us);
                ncp_flush_tx_notifications();
            }
            if (s_nvs_dirty || s_fc_deferred_dirty) {
                bool idle_enough = (now_us >= s_last_activity_us) &&
                    ((now_us - s_last_activity_us) >= ZIGBEE_NCP_NVS_IDLE_GATE_US);
                bool dirty_capped = (now_us >= s_nvs_dirty_since_us) &&
                    ((now_us - s_nvs_dirty_since_us) >= ZIGBEE_NCP_NVS_MAX_DIRTY_AGE_US);
                if (idle_enough || dirty_capped) {
                    esp_err_t fc_err = ncp_flush_deferred_fc(s_nvs_handle);
                    esp_err_t commit_err = (fc_err == ESP_OK) ? nvs_commit(s_nvs_handle) : fc_err;
                    if (commit_err == ESP_OK) {
                        s_nvs_dirty = false;
                        s_nvs_dirty_since_us = 0ULL;
                    } else {
                        ESP_LOGW(TAG, "Coalesced NVS commit failed: %s", esp_err_to_name(commit_err));
                    }
                }
            }
            uint64_t next_wait_us = ZIGBEE_NCP_TICK_PERIOD_US;
            if (!mg24_in_boot && (zigbee_ncp_next_wakeup_us != NULL)) {
                uint64_t ts = zigbee_ncp_next_wakeup_us(handle, now_us);
                if (ts > 0ULL) {
                    uint64_t remain_us = (ts > now_us) ? (ts - now_us) : 0ULL;
                    if (remain_us > ZIGBEE_NCP_TICK_PERIOD_US) {
                        remain_us = ZIGBEE_NCP_TICK_PERIOD_US;
                    }
                    if (remain_us < ZIGBEE_NCP_MIN_WAKEUP_US) {
                        next_wait_us = ZIGBEE_NCP_MIN_WAKEUP_US;
                    } else {
                        next_wait_us = remain_us;
                    }
                }
            }
            next_due_us = now_us + next_wait_us;
        }

        /* Under sustained bursts, loop immediately without artificial 1-tick sleeps;
         * enforce only the 100 ms ZIGBEE_NCP_MAX_NO_YIELD_US ceiling so IDLE0 can feed TWDT. */
        if (more_pending) {
            uint64_t burst_us = (uint64_t)esp_timer_get_time();
            if ((burst_us - last_yield_us) >= ZIGBEE_NCP_MAX_NO_YIELD_US) {
                vTaskDelay(1);
                last_yield_us = (uint64_t)esp_timer_get_time();
            }
            continue;
        }

        if (now_us < next_due_us) {
            uint64_t remain_us = next_due_us - now_us;
            uint64_t wait_ms = (remain_us + 999ULL) / 1000ULL;
            if (wait_ms < ZIGBEE_NCP_MIN_WAKEUP_MS) {
                wait_ms = ZIGBEE_NCP_MIN_WAKEUP_MS;
            } else if (wait_ms > ZIGBEE_NCP_TICK_PERIOD_MS) {
                wait_ms = ZIGBEE_NCP_TICK_PERIOD_MS;
            }
            TickType_t wait_ticks = pdMS_TO_TICKS((uint32_t)wait_ms);
            if (wait_ticks == 0) {
                wait_ticks = 1;
            }
            uint32_t notified = ulTaskNotifyTake(pdTRUE, wait_ticks);
            if (notified == 0U) {
                last_yield_us = (uint64_t)esp_timer_get_time();
            } else {
                uint64_t after_us = (uint64_t)esp_timer_get_time();
                if ((after_us - last_yield_us) >= ZIGBEE_NCP_MAX_NO_YIELD_US) {
                    vTaskDelay(1);
                    last_yield_us = (uint64_t)esp_timer_get_time();
                }
            }
        }
    }
}

esp_err_t zigbee_ncp_task_start(zigbee_ncp_usb_tx_fn usb_tx_fn,
                                zigbee_ncp_uart_tx_fn uart_tx_fn)
{
    s_usb_tx_fn = usb_tx_fn;
    s_uart_tx_fn = uart_tx_fn;

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES) {
        ESP_LOGE(TAG,
                 "CRITICAL: NVS partition has no free pages (%s) -- erasing NVS flash! "
                 "Stored Zigbee network state/keys will be reset.",
                 esp_err_to_name(err));
        s_nvs_was_erased = true;
        err = nvs_flash_erase();
        if (err != ESP_OK) {
            return err;
        }
        err = nvs_flash_init();
    } else if (err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGE(TAG,
                 "CRITICAL: NVS partition version mismatch (%s) -- refusing to auto-erase "
                 "NVS flash to preserve Zigbee network state/keys.",
                 esp_err_to_name(err));
        return err;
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
        NULL,
        ZIGBEE_NCP_TASK_CORE
    );
    if (ok != pdPASS) {
        atomic_store_explicit(&s_ncp_task_handle, NULL, memory_order_release);
        return ESP_ERR_NO_MEM;
    }

    return ESP_OK;
}

void zigbee_ncp_notify_rx(void)
{
    TaskHandle_t task = atomic_load_explicit(&s_ncp_task_handle, memory_order_acquire);
    if (task != NULL) {
        xTaskNotifyGive(task);
    }
}

bool zigbee_ncp_push_znp_rx(const uint8_t *data, size_t len)
{
    if ((s_znp_rx_ringbuf == NULL) || (data == NULL) || (len == 0U)) {
        return false;
    }
    if (xRingbufferSend(s_znp_rx_ringbuf, data, len, 0) != pdTRUE) {
        uint32_t suppressed = 0U;
        if (ncp_log_rate_limit_allow(&s_rl_znp_rx_drop, &suppressed)) {
            ESP_LOGW(TAG, "ZNP RX ringbuf full, dropped %u bytes (suppressed %" PRIu32 ")",
                     (unsigned)len, suppressed);
        }
        return false;
    }
    return true;
}

void zigbee_ncp_enqueue_znp_rx(const uint8_t *data, size_t len)
{
    if (zigbee_ncp_push_znp_rx(data, len)) {
        zigbee_ncp_notify_rx();
    }
}

bool zigbee_ncp_push_spinel_rx(const uint8_t *frame, size_t len)
{
    if ((s_ncp_spinel_rx_ringbuf == NULL) || (frame == NULL) || (len == 0U)) {
        return false;
    }
    if (xRingbufferSend(s_ncp_spinel_rx_ringbuf, frame, len, 0) != pdTRUE) {
        uint32_t suppressed = 0U;
        if (ncp_log_rate_limit_allow(&s_rl_spinel_rx_drop, &suppressed)) {
            ESP_LOGW(TAG, "NCP Spinel RX ringbuf full, dropped %u-byte frame (suppressed %" PRIu32 ")",
                     (unsigned)len, suppressed);
        }
        return false;
    }
    return true;
}

void zigbee_ncp_enqueue_spinel_rx(const uint8_t *frame, size_t len)
{
    if (zigbee_ncp_push_spinel_rx(frame, len)) {
        zigbee_ncp_notify_rx();
    }
}

void zigbee_ncp_notify_host_disconnect(void)
{
    atomic_store_explicit(&s_host_disconnect_pending, true, memory_order_release);
    TaskHandle_t task = atomic_load_explicit(&s_ncp_task_handle, memory_order_acquire);
    if (task != NULL) {
        xTaskNotifyGive(task);
    }
}

void zigbee_ncp_set_mg24_bootloader(bool in_boot)
{
    atomic_store_explicit(&s_mg24_in_boot, in_boot, memory_order_release);
}

bool zigbee_ncp_is_ready(void)
{
    return atomic_load_explicit(&s_ncp_ready, memory_order_acquire);
}

#ifdef ESP32S3_HOST_TEST
/* Host-only test seams (never compiled into ESP-IDF firmware) */
int32_t ncp_test_nv_read(
    void *ctx,
    uint8_t sys_id,
    uint16_t item_id,
    uint16_t sub_id,
    uint8_t *out_buf,
    size_t out_cap);
void ncp_test_set_ready(bool ready);
void ncp_test_set_nvs_health(uint32_t writes, uint32_t max_us);
bool ncp_test_get_mg24_in_boot(void);

int32_t ncp_test_nv_read(
    void *ctx,
    uint8_t sys_id,
    uint16_t item_id,
    uint16_t sub_id,
    uint8_t *out_buf,
    size_t out_cap)
{
    return ncp_nv_read(ctx, sys_id, item_id, sub_id, out_buf, out_cap);
}

void ncp_test_set_ready(bool ready)
{
    atomic_store_explicit(&s_ncp_ready, ready, memory_order_release);
}

void ncp_test_set_nvs_health(uint32_t writes, uint32_t max_us)
{
    atomic_store_explicit(&s_health_nvs_writes, writes, memory_order_relaxed);
    atomic_store_explicit(&s_health_nvs_max_write_us, max_us, memory_order_relaxed);
}

bool ncp_test_get_mg24_in_boot(void)
{
    return atomic_load_explicit(&s_mg24_in_boot, memory_order_acquire);
}
#endif /* ESP32S3_HOST_TEST */
