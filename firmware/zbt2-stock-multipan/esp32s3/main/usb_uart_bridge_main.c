/*
 * SPDX-FileCopyrightText: 2022-2023 Espressif Systems (Shanghai) CO LTD
 * SPDX-FileCopyrightText: 2024-2025 Nabu Casa, Inc.
 * SPDX-FileCopyrightText: 2026 Open-MultiPAN Contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * NOTICE OF MODIFICATION (Apache-2.0 Section 4(b)):
 * This file is derived from Espressif Systems' ESP-IDF USB-UART bridge example
 * and Nabu Casa, Inc.'s `NabuCasa/zwave-esp-bridge` (`puddly/zbt2-final`).
 * Modified in 2026 by Open-MultiPAN Contributors to add Dual-CDC Spinel
 * Multi-IID HDLC-Lite multiplexing, optional onboard Zigbee 3.0 NCP task
 * integration, and extended `150 -> 300 -> 1200` recovery command mode.
 *
 * Nabu Casa ZBT-2 Dual-CDC Spinel Multi-IID Bridge for ESP32-S3.
 *
 * Preserves 100% of ZBT-2 hardware configuration:
 *   - UART_NUM_1: TXD = GPIO14, RXD = GPIO13, default 460800 8N1
 *   - MG24_RESET = GPIO4 (open-drain output, init 1)
 *   - MG24_BTL   = GPIO10 (output with pull-up, init 1)
 *   - Unbrickable 150 -> 300 -> 1200 magic baudrate command mode on CDC 0
 *     ('i' = version info, 's' = bridge health stats,
 *      't' = MG24 telemetry query, 'c' = MG24 home-channel query,
 *      'be' = ESP32-S3 ROM USB Download Bootloader,
 *      'bz' = MG24 XMODEM Gecko Bootloader @ 115200, 're'/'rz' = reboot, 'x' = exit)
 *
 * Adds Dual-CDC Spinel Multi-IID HDLC-Lite multiplexing:
 *   - TINYUSB_CDC_ACM_0 -> Thread (Spinel IID 0, DTR falling edge injects IID 0 RESET_STACK)
 *   - TINYUSB_CDC_ACM_1 -> Zigbee (Spinel IID 1, CMD_RESET normalized to RESET_STACK,
 *                          DTR falling edge injects IID 1 RESET_STACK)
 */

#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/param.h>

#include "freertos/FreeRTOS.h"
#include "freertos/ringbuf.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
#include "esp_ota_ops.h"
#endif
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "rom/ets_sys.h"
#include "soc/rtc_cntl_reg.h"

#include "tinyusb.h"
#include "tusb.h"
#include "tusb_cdc_acm.h"

#include "bridge_ctrl_fsm.h"
#include "cmd_mode_parser.h"
#include "spinel_iid_mux.h"
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
#include "zigbee_ncp_task.h"
#endif

static const char *TAG = "ZBT2_MPAN";

#define BOARD_UART_PORT             UART_NUM_1
#define BOARD_UART_TXD_PIN          CONFIG_BOARD_UART_TXD_PIN
#define BOARD_UART_RXD_PIN          CONFIG_BOARD_UART_RXD_PIN
#define BOARD_MG24_RESET_PIN        CONFIG_BOARD_MG24_RESET_PIN
#define BOARD_MG24_BTL_PIN          CONFIG_BOARD_MG24_BTL_PIN
#define BOARD_UART_DEFAULT_BAUD     CONFIG_BOARD_UART_DEFAULT_BAUD_RATE
#define BOARD_UART_BOOTLOADER_BAUD  CONFIG_BOARD_UART_BOOTLOADER_BAUD_RATE

/* Guarantee >= 8192 B UART RX buffer (~177 ms at 460.8 kbps) for NVS flash-erase stalls */
#if CONFIG_UART_RX_BUF_SIZE < 8192
#define UART_RX_BUF_SIZE            8192
#else
#define UART_RX_BUF_SIZE            CONFIG_UART_RX_BUF_SIZE
#endif
#define UART_TX_BUF_SIZE            CONFIG_UART_TX_BUF_SIZE
#define UART_QUEUE_SIZE             32

#define USB_RX_BUF_SIZE             CONFIG_USB_RX_BUF_SIZE
#define USB_TX_BUF_SIZE             CONFIG_USB_TX_BUF_SIZE

/* Atomic frame ringbuffers per port (hold multiple max-size HDLC frames) */
#define USB_TX_FRAME_RINGBUF_SIZE   8192
#define UART_TX_FRAME_RINGBUF_SIZE  8192
#define UART_TX_THREAD_BYTE_BUDGET  128U
#define BOOT_RAW_CHUNK_SIZE         512
#define RX_SCRATCH_BUF_SIZE         512
#define USB_RX_BACKPRESSURE_POLL_MS 50U
#define USB_RX_IDLE_POLL_MS         200U
#define LOG_RATE_LIMIT_US           (1000LL * 1000LL)
#define BRIDGE_HEALTH_POLL_MS       60000U
#define BRIDGE_OTA_CONFIRM_POLL_MS  500U
#define BRIDGE_HEALTH_LOG_INTERVAL_US (600LL * 1000LL * 1000LL)

typedef struct {
    _Atomic int64_t last_log_us;
    _Atomic uint32_t suppressed;
} log_rate_limit_t;

static log_rate_limit_t s_rl_usb_tx_rb[SPINEL_MUX_NUM_PORTS] = {
    {-LOG_RATE_LIMIT_US, 0U},
    {-LOG_RATE_LIMIT_US, 0U},
};
static log_rate_limit_t s_rl_uart_tx_rb[SPINEL_MUX_NUM_PORTS] = {
    {-LOG_RATE_LIMIT_US, 0U},
    {-LOG_RATE_LIMIT_US, 0U},
};
static log_rate_limit_t s_rl_uart_ovf = {-LOG_RATE_LIMIT_US, 0U};
static log_rate_limit_t s_rl_uart_frame_err = {-LOG_RATE_LIMIT_US, 0U};

static bool log_rate_limit_allow(log_rate_limit_t *rl, uint32_t *suppressed_out)
{
    int64_t now = esp_timer_get_time();
    int64_t prev = atomic_load_explicit(&rl->last_log_us, memory_order_relaxed);
    if ((now - prev) < LOG_RATE_LIMIT_US) {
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

#define CFG_BAUD_RATE(b) (b)
#define CFG_STOP_BITS(s) (((s)==2)?UART_STOP_BITS_2:(((s)==1)?UART_STOP_BITS_1_5:UART_STOP_BITS_1))
#define CFG_PARITY(p) (((p)==2)?UART_PARITY_EVEN:(((p)==1)?UART_PARITY_ODD:UART_PARITY_DISABLE))
#define CFG_DATA_BITS(b) (((b)==5)?UART_DATA_5_BITS:(((b)==6)?UART_DATA_6_BITS:(((b)==7)?UART_DATA_7_BITS:UART_DATA_8_BITS)))

#define STR_STOP_BITS(s) (((s)==2)?"UART_STOP_BITS_2":(((s)==1)?"UART_STOP_BITS_1_5":"UART_STOP_BITS_1"))
#define STR_PARITY(p) (((p)==2)?"UART_PARITY_EVEN":(((p)==1)?"UART_PARITY_ODD":"UART_PARITY_DISABLE"))
#define STR_DATA_BITS(b) (((b)==5)?"UART_DATA_5_BITS":(((b)==6)?"UART_DATA_6_BITS":(((b)==7)?"UART_DATA_7_BITS":"UART_DATA_8_BITS")))

static uint32_t s_baud_rate_active = BOARD_UART_DEFAULT_BAUD;
static uint8_t s_stop_bits_active = 0;
static uint8_t s_parity_active = 0;
static uint8_t s_data_bits_active = 8;

static _Atomic bool s_cmd_mode_enabled = false;
static _Atomic bool s_in_boot = false;
static _Atomic bool s_reset_uart_decoder = false;
static _Atomic bool s_reset_cdc_decoder[SPINEL_MUX_NUM_PORTS] = {false, false};
static _Atomic bool s_reset_cmd_parser = false;
static _Atomic bool s_cdc_rx_paused[SPINEL_MUX_NUM_PORTS] = {false, false};
static _Atomic bool s_shutting_down = false;
static _Atomic bool s_pending_reset_stack[SPINEL_MUX_NUM_PORTS] = {false, false};
static _Atomic bool s_uart_tx_flush_req[SPINEL_MUX_NUM_PORTS] = {false, false};
static _Atomic uint8_t s_pending_soft_reset_hdr[SPINEL_MUX_NUM_PORTS] = {0U, 0U};
static _Atomic uint16_t s_pending_host_reset[SPINEL_MUX_NUM_PORTS] = {0U, 0U};
static _Atomic bool s_usb_tx_flush_req[SPINEL_MUX_NUM_PORTS] = {false, false};

/* Lightweight monotonic bridge health counters */
static _Atomic uint32_t s_health_usb_tx_drops[SPINEL_MUX_NUM_PORTS] = {0U, 0U};
static _Atomic uint32_t s_health_uart_tx_drops = 0U;
static _Atomic uint32_t s_health_uart_rx_ovf = 0U;
static _Atomic uint32_t s_health_uart_frame_err = 0U;

/* Vendor Spinel diagnostic probe constants (zero heap allocation) */
#define SPINEL_HEADER_TID_MASK                    ((uint8_t)0x0FU)
#define SPINEL_CMD_PROP_VALUE_GET                 ((uint8_t)0x02U)
#define SPINEL_CMD_PROP_VALUE_IS                  ((uint8_t)0x06U)
#define SPINEL_PROP_LAST_STATUS                   ((uint32_t)0x00U)
#define SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY     ((uint32_t)0x3F00U)
#define SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL  ((uint32_t)0x3F01U)
#define SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY_V2  ((uint32_t)0x3F02U)

#define MG24_TELEM_V1_LEN                         ((size_t)96U)
#define MG24_TELEM_V2_LEN                         ((size_t)116U)
#define MG24_HOME_CHAN_LEN                        ((size_t)4U)
#define MG24_PROBE_BUF_CAP                        ((size_t)128U)
#define MG24_PROBE_TIMEOUT_US                     (250LL * 1000LL)
#define MG24_PROBE_POLL_MS                        (2U)
#define MG24_PROBE_MAX_POLLS                      (250U)

typedef enum {
    MG24_PROBE_STATE_IDLE = 0,
    MG24_PROBE_STATE_WAITING = 1,
    MG24_PROBE_STATE_READY_VALUE = 2,
    MG24_PROBE_STATE_READY_UNSUPPORTED = 3,
} mg24_probe_state_t;

typedef enum {
    MG24_PROBE_RES_TIMEOUT = 0,
    MG24_PROBE_RES_VALUE = 1,
    MG24_PROBE_RES_UNSUPPORTED = 2,
} mg24_probe_result_t;

typedef struct {
    _Atomic uint8_t state;
    uint8_t tid;
    uint8_t next_tid;
    uint32_t prop;
    size_t rx_len;
    uint8_t rx_buf[MG24_PROBE_BUF_CAP];
} mg24_probe_ctx_t;

typedef struct {
    uint8_t version;
    uint64_t rx_frames;
    uint64_t tx_frames;
    uint64_t fcs_drops;
    uint64_t cca_fail_count;
    uint64_t tx_aborted_count;
    uint64_t acks_dropped;
    uint32_t rx_fifo_overflow;
    uint32_t eusart_rxof;
    uint8_t active_ch;
    uint8_t req_thread;
    uint8_t req_zigbee;
    uint8_t ch_flags;
} mg24_telem_summary_t;

typedef struct {
    uint8_t active_ch;
    uint8_t req_thread;
    uint8_t req_zigbee;
    uint8_t flags;
} mg24_home_channel_t;

static mg24_probe_ctx_t s_mg24_probe = {
    .state = MG24_PROBE_STATE_IDLE,
    .tid = 0x0FU,
    .next_tid = 0x0FU,
    .prop = 0U,
    .rx_len = 0U,
};
static portMUX_TYPE s_probe_mux = portMUX_INITIALIZER_UNLOCKED;

#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
extern void zigbee_ncp_get_nvs_health(uint32_t *nvs_writes, uint32_t *nvs_max_write_us);
extern size_t zigbee_ncp_znp_rx_free_space(void);
extern size_t zigbee_ncp_znp_rx_capacity(void);
#endif

typedef enum {
    CTRL_ACTION_NONE = 0,
    CTRL_ACTION_ESP_BOOTLOADER,
    CTRL_ACTION_ESP_REBOOT,
    CTRL_ACTION_MG24_BOOTLOADER,
    CTRL_ACTION_MG24_REBOOT,
    CTRL_ACTION_APPLY_UART_CODING,
} ctrl_action_t;

typedef struct {
    ctrl_action_t action;
    uint32_t baud;
    uint8_t stop_bits;
    uint8_t parity;
    uint8_t data_bits;
} ctrl_action_msg_t;

static RingbufHandle_t s_usb_tx_ringbuf[SPINEL_MUX_NUM_PORTS] = {NULL, NULL};
static RingbufHandle_t s_uart_tx_ringbuf[SPINEL_MUX_NUM_PORTS] = {NULL, NULL};
static QueueHandle_t s_ctrl_action_queue = NULL;
static SemaphoreHandle_t s_uart_cfg_mutex = NULL;
static TaskHandle_t s_usb_tx_handle[SPINEL_MUX_NUM_PORTS] = {NULL, NULL};
static TaskHandle_t s_usb_rx_handle = NULL;
static TaskHandle_t s_uart_tx_handle = NULL;
static portMUX_TYPE s_ctrl_fsm_mux = portMUX_INITIALIZER_UNLOCKED;

/* Per-CDC streaming HDLC decoders and command-mode parser (usb_rx_task context only) */
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
/* CDC 1 carries raw ZNP to the onboard NCP, so only CDC 0 needs an HDLC decoder (saves 544 B .bss). */
static spinel_hdlc_decoder_t s_cdc_decoders[1];
#else
static spinel_hdlc_decoder_t s_cdc_decoders[SPINEL_MUX_NUM_PORTS];
#endif
static bridge_ctrl_fsm_t s_ctrl_fsm;
static bool s_mg24_reboot_pending = false;
static cmd_mode_parser_t s_cmd_parser;

static bool board_mg24_reset_gpio_init(void)
{
    /*
     * Make sure both pins are inactive (high) before configuring them as outputs.
     * Otherwise, this will reset the MG24.
     */
    gpio_set_level(BOARD_MG24_RESET_PIN, 1);
    gpio_set_level(BOARD_MG24_BTL_PIN, 1);

    /*
     * The BOOT line is active low, and not used otherwise.
     * Set it as an output with a pull-up resistor, so it is in a defined state when not in use.
     */
    gpio_config_t io_conf = {0};
    io_conf.intr_type = GPIO_INTR_DISABLE;
    io_conf.mode = GPIO_MODE_OUTPUT;
    io_conf.pin_bit_mask = (1ULL << BOARD_MG24_BTL_PIN);
    io_conf.pull_down_en = GPIO_PULLDOWN_DISABLE;
    io_conf.pull_up_en = GPIO_PULLUP_ENABLE;
    esp_err_t ret = gpio_config(&io_conf);
    if (ret != ESP_OK) {
        return false;
    }

    /*
     * The RESET line has an external pull-up resistor and we should not actively
     * drive it high so the debugger can drive it while we don't.
     * Configure it as an open-drain output.
     */
    io_conf = (gpio_config_t) {0};
    io_conf.intr_type = GPIO_INTR_DISABLE;
    io_conf.mode = GPIO_MODE_OUTPUT_OD;
    io_conf.pin_bit_mask = (1ULL << BOARD_MG24_RESET_PIN);
    io_conf.pull_down_en = GPIO_PULLDOWN_DISABLE;
    io_conf.pull_up_en = GPIO_PULLUP_DISABLE;
    ret = gpio_config(&io_conf);
    if (ret != ESP_OK) {
        return false;
    }

    return true;
}

static bool usb_tx_ringbuf_push(uint8_t port_iid, const uint8_t *data, size_t len)
{
    if (atomic_load_explicit(&s_shutting_down, memory_order_acquire) ||
        (port_iid >= SPINEL_MUX_NUM_PORTS) || (len == 0U)) {
        return false;
    }
    BaseType_t res = xRingbufferSend(s_usb_tx_ringbuf[port_iid], data, len, 0);
    if (res == pdTRUE) {
        return true;
    }
    atomic_fetch_add_explicit(&s_health_usb_tx_drops[port_iid], 1U, memory_order_relaxed);
    uint32_t suppressed = 0U;
    if (log_rate_limit_allow(&s_rl_usb_tx_rb[port_iid], &suppressed)) {
        ESP_LOGW(TAG, "CDC%u TX ringbuf full, dropped %u bytes (suppressed %" PRIu32 ")",
                 (unsigned)port_iid, (unsigned)len, suppressed);
    }
    return false;
}

static void usb_tx_enqueue(uint8_t port_iid, const uint8_t *data, size_t len)
{
    if (atomic_load_explicit(&s_shutting_down, memory_order_acquire) ||
        (port_iid >= SPINEL_MUX_NUM_PORTS) || (len == 0U)) {
        return;
    }
    (void)usb_tx_ringbuf_push(port_iid, data, len);
    if (s_usb_tx_handle[port_iid] != NULL) {
        xTaskNotifyGive(s_usb_tx_handle[port_iid]);
    }
}

static bool uart_tx_ringbuf_push(uint8_t port_iid, const uint8_t *data, size_t len)
{
    if ((port_iid >= SPINEL_MUX_NUM_PORTS) || (len == 0U)) {
        return false;
    }
    BaseType_t res = xRingbufferSend(s_uart_tx_ringbuf[port_iid], data, len, 0);
    if (res == pdTRUE) {
        return true;
    }
    atomic_fetch_add_explicit(&s_health_uart_tx_drops, 1U, memory_order_relaxed);
    uint32_t suppressed = 0U;
    if (log_rate_limit_allow(&s_rl_uart_tx_rb[port_iid], &suppressed)) {
        ESP_LOGW(TAG, "UART TX ringbuf[%u] full, dropped %u bytes (suppressed %" PRIu32 ")",
                 (unsigned)port_iid, (unsigned)len, suppressed);
    }
    return false;
}

static void uart_tx_enqueue_frame(uint8_t port_iid, const uint8_t *data, size_t len)
{
    if (uart_tx_ringbuf_push(port_iid, data, len)) {
        if (s_uart_tx_handle != NULL) {
            xTaskNotifyGive(s_uart_tx_handle);
        }
    }
}

static void uart_tx_request_reset_stack(uint8_t port_iid)
{
    if (port_iid >= SPINEL_MUX_NUM_PORTS) {
        return;
    }
    /* Enqueue RESET_STACK in-band when space is available so an async flush
     * never deletes valid post-reset frames queued immediately after. Fall
     * back to flush + express mailbox only when the ringbuf is full. */
    uint8_t reset_hdlc[16];
    size_t enc_len = spinel_mux_build_reset_stack(port_iid, reset_hdlc, sizeof(reset_hdlc));
    if ((enc_len > 0U) &&
        (xRingbufferSend(s_uart_tx_ringbuf[port_iid], reset_hdlc, enc_len, 0) == pdTRUE)) {
        if (s_uart_tx_handle != NULL) {
            xTaskNotifyGive(s_uart_tx_handle);
        }
        return;
    }
    atomic_store_explicit(&s_uart_tx_flush_req[port_iid], true, memory_order_release);
    atomic_store_explicit(&s_pending_reset_stack[port_iid], true, memory_order_release);
    if (s_uart_tx_handle != NULL) {
        xTaskNotifyGive(s_uart_tx_handle);
    }
}

static void bridge_wdt_register_current_task(const char *task_name)
{
    esp_err_t wdt_err = esp_task_wdt_add(NULL);
    if (wdt_err != ESP_OK) {
        ESP_LOGW(TAG, "esp_task_wdt_add(%s) failed: %s", task_name, esp_err_to_name(wdt_err));
    }
}

static inline void ctrl_fsm_sync_atomics_locked(void)
{
    atomic_store_explicit(&s_cmd_mode_enabled, s_ctrl_fsm.cmd_mode_enabled, memory_order_release);
    atomic_store_explicit(&s_in_boot, s_ctrl_fsm.in_boot || s_mg24_reboot_pending, memory_order_release);
}

static bool post_ctrl_action(ctrl_action_t action)
{
    if (s_ctrl_action_queue == NULL) {
        return false;
    }
    ctrl_action_msg_t msg = {
        .action = action,
        .baud = 0U,
        .stop_bits = 0U,
        .parity = 0U,
        .data_bits = 0U,
    };
    if (xQueueSend(s_ctrl_action_queue, &msg, 0) != pdTRUE) {
        ESP_LOGW(TAG, "Control action queue full, dropped action %d", (int)action);
        return false;
    }
    return true;
}

static void post_ctrl_uart_coding(uint32_t baud, uint8_t stop_bits, uint8_t parity, uint8_t data_bits)
{
    if (s_ctrl_action_queue != NULL) {
        ctrl_action_msg_t msg = {
            .action = CTRL_ACTION_APPLY_UART_CODING,
            .baud = baud,
            .stop_bits = stop_bits,
            .parity = parity,
            .data_bits = data_bits,
        };
        if (xQueueSend(s_ctrl_action_queue, &msg, 0) != pdTRUE) {
            ESP_LOGW(TAG, "Control action queue full, dropped UART coding %" PRIu32, baud);
        }
    }
}

static void set_uart_line_coding(uint32_t baud, uint8_t stop_bits, uint8_t parity, uint8_t data_bits)
{
    if (s_uart_cfg_mutex != NULL) {
        xSemaphoreTake(s_uart_cfg_mutex, portMAX_DELAY);
    }

    bool changing = (s_baud_rate_active != baud) ||
                    (s_stop_bits_active != stop_bits) ||
                    (s_parity_active != parity) ||
                    (s_data_bits_active != data_bits);
    if (changing) {
        uart_wait_tx_done(BOARD_UART_PORT, pdMS_TO_TICKS(100));
    }

    if (s_baud_rate_active != baud) {
        if (uart_set_baudrate(BOARD_UART_PORT, CFG_BAUD_RATE(baud)) == ESP_OK) {
            s_baud_rate_active = baud;
            ESP_LOGI(TAG, "UART baudrate set to %" PRIu32, baud);
        }
    }

    if (s_stop_bits_active != stop_bits) {
        if (uart_set_stop_bits(BOARD_UART_PORT, CFG_STOP_BITS(stop_bits)) == ESP_OK) {
            s_stop_bits_active = stop_bits;
            ESP_LOGI(TAG, "UART stop_bits set to %s", STR_STOP_BITS(stop_bits));
        }
    }

    if (s_parity_active != parity) {
        if (uart_set_parity(BOARD_UART_PORT, CFG_PARITY(parity)) == ESP_OK) {
            s_parity_active = parity;
            ESP_LOGI(TAG, "UART parity set to %s", STR_PARITY(parity));
        }
    }

    if (s_data_bits_active != data_bits) {
        if (uart_set_word_length(BOARD_UART_PORT, CFG_DATA_BITS(data_bits)) == ESP_OK) {
            s_data_bits_active = data_bits;
            ESP_LOGI(TAG, "UART data_bits set to %s", STR_DATA_BITS(data_bits));
        }
    }

    if (s_uart_cfg_mutex != NULL) {
        xSemaphoreGive(s_uart_cfg_mutex);
    }
}

static void usb_rx_downstream_space(uint8_t itf, size_t *free_out, size_t *cap_out)
{
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    if (itf == TINYUSB_CDC_ACM_1) {
        *free_out = zigbee_ncp_znp_rx_free_space();
        *cap_out = zigbee_ncp_znp_rx_capacity();
        return;
    }
#endif
    *free_out = xRingbufferGetCurFreeSize(s_uart_tx_ringbuf[itf]);
    *cap_out = (size_t)UART_TX_FRAME_RINGBUF_SIZE;
}

static bool usb_rx_should_pause(uint8_t itf)
{
    /* CRITICAL SAFETY BYPASS: never backpressure CDC 0 in command mode or MG24 bootloader
     * so 150->300->1200 / 'be' / 'bz' recovery remains 100% unbrickable. */
    if (itf == TINYUSB_CDC_ACM_0) {
        if (atomic_load_explicit(&s_cmd_mode_enabled, memory_order_acquire) ||
            atomic_load_explicit(&s_in_boot, memory_order_acquire)) {
            atomic_store_explicit(&s_cdc_rx_paused[itf], false, memory_order_release);
            return false;
        }
    } else if (atomic_load_explicit(&s_in_boot, memory_order_acquire)) {
        atomic_store_explicit(&s_cdc_rx_paused[itf], false, memory_order_release);
        return false;
    }

    size_t free_bytes = 0U;
    size_t cap_bytes = 0U;
    usb_rx_downstream_space(itf, &free_bytes, &cap_bytes);
    if (free_bytes < (cap_bytes / 4U)) {
        atomic_store_explicit(&s_cdc_rx_paused[itf], true, memory_order_seq_cst);
        /* Re-check after publishing pause flag so a concurrent consumer drain cannot be missed */
        usb_rx_downstream_space(itf, &free_bytes, &cap_bytes);
        if (free_bytes >= (cap_bytes / 2U)) {
            atomic_store_explicit(&s_cdc_rx_paused[itf], false, memory_order_release);
            return false;
        }
        return true;
    }
    if (atomic_load_explicit(&s_cdc_rx_paused[itf], memory_order_relaxed)) {
        if (free_bytes < (cap_bytes / 2U)) {
            return true;
        }
        atomic_store_explicit(&s_cdc_rx_paused[itf], false, memory_order_release);
    }
    return false;
}

static void usb_rx_maybe_resume_port(uint8_t itf)
{
    if (itf >= SPINEL_MUX_NUM_PORTS) {
        return;
    }
    if (!atomic_load_explicit(&s_cdc_rx_paused[itf], memory_order_seq_cst)) {
        return;
    }
    size_t free_bytes = 0U;
    size_t cap_bytes = 0U;
    usb_rx_downstream_space(itf, &free_bytes, &cap_bytes);
    if (free_bytes >= (cap_bytes / 2U)) {
        if (atomic_exchange_explicit(&s_cdc_rx_paused[itf], false, memory_order_acq_rel)) {
            if (!atomic_load_explicit(&s_shutting_down, memory_order_acquire) &&
                (s_usb_rx_handle != NULL)) {
                (void)xTaskNotify(s_usb_rx_handle, (1U << (uint32_t)itf), eSetBits);
            }
        }
    }
}

static void notify_mg24_in_boot_changed(bool in_boot)
{
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    zigbee_ncp_set_mg24_bootloader(in_boot);
#endif
    if (in_boot) {
        atomic_store_explicit(&s_cdc_rx_paused[TINYUSB_CDC_ACM_0], false, memory_order_release);
        if (!atomic_load_explicit(&s_shutting_down, memory_order_acquire) &&
            (s_usb_rx_handle != NULL)) {
            (void)xTaskNotify(s_usb_rx_handle, (1U << TINYUSB_CDC_ACM_0), eSetBits);
        }
    }
}

static void enter_mg24_bootloader(void)
{
    ESP_LOGW(TAG, "Invoking MG24 Gecko Bootloader (115200 8N1, raw pass-through)");
    portENTER_CRITICAL(&s_ctrl_fsm_mux);
    s_ctrl_fsm.in_boot = true;
    s_mg24_reboot_pending = false;
    ctrl_fsm_sync_atomics_locked();
    portEXIT_CRITICAL(&s_ctrl_fsm_mux);
    notify_mg24_in_boot_changed(true);

    gpio_set_level(BOARD_MG24_BTL_PIN, 1);
    gpio_set_level(BOARD_MG24_RESET_PIN, 0);
    for (uint8_t iid = 0U; iid < SPINEL_MUX_NUM_PORTS; iid++) {
        atomic_store_explicit(&s_uart_tx_flush_req[iid], true, memory_order_release);
    }
    if (s_uart_tx_handle != NULL) {
        xTaskNotifyGive(s_uart_tx_handle);
    }
    /* Wait for uart_tx_task to drain flush requests and for UART TX FIFO to empty
     * before switching baud to 115200 and releasing MG24_RESET = 1. */
    vTaskDelay(pdMS_TO_TICKS(5));
    (void)uart_wait_tx_done(BOARD_UART_PORT, pdMS_TO_TICKS(100));

    set_uart_line_coding(BOARD_UART_BOOTLOADER_BAUD, 0U, 0U, 8U);
    uart_flush_input(BOARD_UART_PORT);
    vTaskDelay(pdMS_TO_TICKS(15));
    gpio_set_level(BOARD_MG24_BTL_PIN, 0);
    gpio_set_level(BOARD_MG24_RESET_PIN, 1);
    vTaskDelay(pdMS_TO_TICKS(100));
    gpio_set_level(BOARD_MG24_BTL_PIN, 1);
}

static void reboot_mg24(void)
{
    /* Found on real ZBT-2 hardware (2026-12-05): assert MG24_RESET=0 BEFORE
     * switching baud and flushing UART TX/RX buffers so no garbled bytes from
     * the previous baud rate can leak into the RX FIFO or HDLC decoder. */
    ESP_LOGW(TAG, "Rebooting MG24 (restoring %u 8N1 MultiPAN mode)", (unsigned)BOARD_UART_DEFAULT_BAUD);
    gpio_set_level(BOARD_MG24_RESET_PIN, 0);

    set_uart_line_coding(BOARD_UART_DEFAULT_BAUD, 0U, 0U, 8U);
    for (uint8_t iid = 0U; iid < SPINEL_MUX_NUM_PORTS; iid++) {
        atomic_store_explicit(&s_uart_tx_flush_req[iid], true, memory_order_release);
    }
    if (s_uart_tx_handle != NULL) {
        xTaskNotifyGive(s_uart_tx_handle);
    }
    uart_flush_input(BOARD_UART_PORT);
    atomic_store_explicit(&s_reset_uart_decoder, true, memory_order_release);
    portENTER_CRITICAL(&s_ctrl_fsm_mux);
    s_ctrl_fsm.in_boot = false;
    s_mg24_reboot_pending = false;
    ctrl_fsm_sync_atomics_locked();
    portEXIT_CRITICAL(&s_ctrl_fsm_mux);
    notify_mg24_in_boot_changed(false);

    vTaskDelay(pdMS_TO_TICKS(15));
    gpio_set_level(BOARD_MG24_RESET_PIN, 1);
}

/* TinyUSB device callbacks */
void tud_mount_cb(void)
{
    ESP_LOGI(TAG, "USB Mounted");
}

void tud_umount_cb(void)
{
    portENTER_CRITICAL(&s_ctrl_fsm_mux);
    uint32_t act = bridge_ctrl_on_umount(&s_ctrl_fsm);
    ctrl_fsm_sync_atomics_locked();
    portEXIT_CRITICAL(&s_ctrl_fsm_mux);
    if ((act & BRIDGE_ACT_CLEAR_USB_TX) != 0U) {
        for (uint8_t p = 0U; p < SPINEL_MUX_NUM_PORTS; p++) {
            atomic_store_explicit(&s_usb_tx_flush_req[p], true, memory_order_release);
            if (s_usb_tx_handle[p] != NULL) {
                xTaskNotifyGive(s_usb_tx_handle[p]);
            }
        }
    }
    if ((act & BRIDGE_ACT_RESET_CDC0_DECODER) != 0U) {
        atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_THREAD], true, memory_order_release);
    }
#ifndef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    if ((act & BRIDGE_ACT_RESET_CDC1_DECODER) != 0U) {
        atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_ZIGBEE], true, memory_order_release);
    }
#endif
    if ((act & BRIDGE_ACT_RESET_CMD_PARSER) != 0U) {
        atomic_store_explicit(&s_reset_cmd_parser, true, memory_order_release);
    }
    if ((act & BRIDGE_ACT_SEND_THREAD_RESET_STACK) != 0U) {
        uart_tx_request_reset_stack(SPINEL_MUX_IID_THREAD);
    }
    if ((act & BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK) != 0U) {
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        zigbee_ncp_notify_host_disconnect();
#else
        uart_tx_request_reset_stack(SPINEL_MUX_IID_ZIGBEE);
#endif
    }
    ESP_LOGI(TAG, "USB Unmounted");
}

void tud_suspend_cb(bool remote_wakeup_en)
{
    (void)remote_wakeup_en;
    ESP_LOGI(TAG, "USB Suspend");
}

void tud_resume_cb(void)
{
    ESP_LOGI(TAG, "USB Resume");
}

void tud_cdc_tx_complete_cb(const uint8_t itf)
{
    ESP_LOGD(TAG, "USB CDC%u TX completed", (unsigned)itf);
    if (!atomic_load_explicit(&s_shutting_down, memory_order_acquire) &&
        (itf < SPINEL_MUX_NUM_PORTS) && (s_usb_tx_handle[itf] != NULL)) {
        xTaskNotifyGive(s_usb_tx_handle[itf]);
    }
}

static uint32_t read_u32_le(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p)
{
    return ((uint64_t)read_u32_le(p)) |
           ((uint64_t)read_u32_le(p + 4U) << 32);
}

static uint16_t read_u16_le(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

static size_t spinel_encode_uint21(uint32_t val, uint8_t *out, size_t out_cap)
{
    if ((out == NULL) || (val > 0x1FFFFFU)) {
        return 0U;
    }
    if (val < 0x80U) {
        if (out_cap < 1U) {
            return 0U;
        }
        out[0] = (uint8_t)val;
        return 1U;
    }
    if (val < 0x4000U) {
        if (out_cap < 2U) {
            return 0U;
        }
        out[0] = (uint8_t)((val & 0x7FU) | 0x80U);
        out[1] = (uint8_t)((val >> 7) & 0x7FU);
        return 2U;
    }
    if (out_cap < 3U) {
        return 0U;
    }
    out[0] = (uint8_t)((val & 0x7FU) | 0x80U);
    out[1] = (uint8_t)(((val >> 7) & 0x7FU) | 0x80U);
    out[2] = (uint8_t)((val >> 14) & 0x7FU);
    return 3U;
}

static size_t spinel_decode_uint21(const uint8_t *buf, size_t len, uint32_t *out_val)
{
    if ((buf == NULL) || (out_val == NULL) || (len == 0U)) {
        return 0U;
    }
    uint8_t b0 = buf[0];
    uint32_t val = (uint32_t)(b0 & 0x7FU);
    if ((b0 & 0x80U) == 0U) {
        *out_val = val;
        return 1U;
    }
    if (len < 2U) {
        return 0U;
    }
    uint8_t b1 = buf[1];
    val |= ((uint32_t)(b1 & 0x7FU)) << 7;
    if ((b1 & 0x80U) == 0U) {
        if (b1 == 0U) {
            return 0U;
        }
        *out_val = val;
        return 2U;
    }
    if (len < 3U) {
        return 0U;
    }
    uint8_t b2 = buf[2];
    if (((b2 & 0x80U) != 0U) || (b2 == 0U)) {
        return 0U;
    }
    val |= ((uint32_t)(b2 & 0x7FU)) << 14;
    *out_val = val;
    return 3U;
}

static size_t mg24_probe_encode_get(uint8_t tid, uint32_t prop, uint8_t *out_hdlc, size_t out_cap)
{
    uint8_t payload[5];
    payload[0] = (uint8_t)(SPINEL_HEADER_FLG_VALID | (tid & SPINEL_HEADER_TID_MASK));
    payload[1] = SPINEL_CMD_PROP_VALUE_GET;
    size_t prop_len = spinel_encode_uint21(prop, payload + 2U, sizeof(payload) - 2U);
    if (prop_len == 0U) {
        return 0U;
    }
    return spinel_hdlc_encode(payload, 2U + prop_len, out_hdlc, out_cap);
}

static bool mg24_decode_telem_v1(const uint8_t *buf, size_t len, mg24_telem_summary_t *out)
{
    if ((buf == NULL) || (out == NULL) || (len < MG24_TELEM_V1_LEN)) {
        return false;
    }
    if (buf[0] != 1U) {
        return false;
    }
    uint16_t declared_len = read_u16_le(buf + 2U);
    if ((declared_len < MG24_TELEM_V1_LEN) || (len < (size_t)declared_len)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->version = 1U;
    out->rx_frames = read_u64_le(buf + 4U);
    out->tx_frames = read_u64_le(buf + 12U);
    out->acks_dropped = read_u64_le(buf + 36U);
    out->fcs_drops = read_u64_le(buf + 60U);
    out->rx_fifo_overflow = read_u32_le(buf + 88U);
    out->eusart_rxof = read_u32_le(buf + 92U);
    return true;
}

static bool mg24_decode_telem_v2(const uint8_t *buf, size_t len, mg24_telem_summary_t *out)
{
    if ((buf == NULL) || (out == NULL) || (len < MG24_TELEM_V2_LEN)) {
        return false;
    }
    if (buf[0] != 2U) {
        return false;
    }
    uint16_t declared_len = read_u16_le(buf + 2U);
    if ((declared_len < MG24_TELEM_V2_LEN) || (len < (size_t)declared_len)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->version = 2U;
    out->rx_frames = read_u64_le(buf + 4U);
    out->tx_frames = read_u64_le(buf + 12U);
    out->acks_dropped = read_u64_le(buf + 36U);
    out->fcs_drops = read_u64_le(buf + 60U);
    out->cca_fail_count = read_u64_le(buf + 76U);
    out->tx_aborted_count = read_u64_le(buf + 84U);
    out->rx_fifo_overflow = read_u32_le(buf + 104U);
    out->eusart_rxof = read_u32_le(buf + 108U);
    out->active_ch = buf[112];
    out->req_thread = buf[113];
    out->req_zigbee = buf[114];
    out->ch_flags = buf[115];
    return true;
}

static bool mg24_decode_home_channel(const uint8_t *buf, size_t len, mg24_home_channel_t *out)
{
    if ((buf == NULL) || (out == NULL) || (len < MG24_HOME_CHAN_LEN)) {
        return false;
    }
    out->active_ch = buf[0];
    out->req_thread = buf[1];
    out->req_zigbee = buf[2];
    out->flags = buf[3];
    return true;
}

static void mg24_probe_try_intercept(const uint8_t *frame, size_t len)
{
    if (atomic_load_explicit(&s_mg24_probe.state, memory_order_acquire) != MG24_PROBE_STATE_WAITING) {
        return;
    }
    if ((frame == NULL) || (len < 3U) ||
        ((frame[0] & SPINEL_HEADER_FLG_MASK) != SPINEL_HEADER_FLG_VALID) ||
        (frame[1] != SPINEL_CMD_PROP_VALUE_IS)) {
        return;
    }

    uint8_t tid = (uint8_t)(frame[0] & SPINEL_HEADER_TID_MASK);
    uint32_t prop = 0U;
    size_t prop_len = spinel_decode_uint21(frame + 2U, len - 2U, &prop);
    if (prop_len == 0U) {
        return;
    }
    const uint8_t *val_ptr = frame + 2U + prop_len;
    size_t val_len = len - 2U - prop_len;

    portENTER_CRITICAL(&s_probe_mux);
    if ((atomic_load_explicit(&s_mg24_probe.state, memory_order_relaxed) == MG24_PROBE_STATE_WAITING) &&
        (tid == s_mg24_probe.tid)) {
        if (prop == s_mg24_probe.prop) {
            if (val_len <= sizeof(s_mg24_probe.rx_buf)) {
                if (val_len > 0U) {
                    memcpy(s_mg24_probe.rx_buf, val_ptr, val_len);
                }
                s_mg24_probe.rx_len = val_len;
                atomic_store_explicit(&s_mg24_probe.state, MG24_PROBE_STATE_READY_VALUE, memory_order_release);
            } else {
                atomic_store_explicit(&s_mg24_probe.state, MG24_PROBE_STATE_READY_UNSUPPORTED, memory_order_release);
            }
        } else if (prop == SPINEL_PROP_LAST_STATUS) {
            uint32_t status = 0U;
            size_t st_len = spinel_decode_uint21(val_ptr, val_len, &status);
            if ((st_len > 0U) && (status != 0U)) {
                atomic_store_explicit(&s_mg24_probe.state, MG24_PROBE_STATE_READY_UNSUPPORTED, memory_order_release);
            }
        }
    }
    portEXIT_CRITICAL(&s_probe_mux);
}

static mg24_probe_result_t mg24_spinel_probe(uint32_t prop, uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    if ((out_buf == NULL) || (out_len == NULL)) {
        return MG24_PROBE_RES_TIMEOUT;
    }
    *out_len = 0U;

    if (atomic_load_explicit(&s_in_boot, memory_order_acquire) ||
        atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
        return MG24_PROBE_RES_TIMEOUT;
    }

    uint8_t tid = 0x0FU;
    portENTER_CRITICAL(&s_probe_mux);
    tid = s_mg24_probe.next_tid;
    if ((tid == 0U) || (tid > 0x0FU)) {
        tid = 0x0FU;
    }
    s_mg24_probe.next_tid = (tid <= 1U) ? 0x0FU : (uint8_t)(tid - 1U);
    s_mg24_probe.tid = tid;
    s_mg24_probe.prop = prop;
    s_mg24_probe.rx_len = 0U;
    atomic_store_explicit(&s_mg24_probe.state, MG24_PROBE_STATE_WAITING, memory_order_release);
    portEXIT_CRITICAL(&s_probe_mux);

    uint8_t hdlc[16];
    size_t enc_len = mg24_probe_encode_get(tid, prop, hdlc, sizeof(hdlc));
    if ((enc_len == 0U) || !uart_tx_ringbuf_push(SPINEL_MUX_IID_THREAD, hdlc, enc_len)) {
        portENTER_CRITICAL(&s_probe_mux);
        atomic_store_explicit(&s_mg24_probe.state, MG24_PROBE_STATE_IDLE, memory_order_release);
        portEXIT_CRITICAL(&s_probe_mux);
        return MG24_PROBE_RES_TIMEOUT;
    }
    if (s_uart_tx_handle != NULL) {
        xTaskNotifyGive(s_uart_tx_handle);
    }

    int64_t start_us = esp_timer_get_time();
    uint32_t polls = 0U;
    while (!atomic_load_explicit(&s_shutting_down, memory_order_acquire) &&
           !atomic_load_explicit(&s_in_boot, memory_order_acquire) &&
           atomic_load_explicit(&s_cmd_mode_enabled, memory_order_acquire)) {
        uint8_t st = atomic_load_explicit(&s_mg24_probe.state, memory_order_acquire);
        if (st != MG24_PROBE_STATE_WAITING) {
            break;
        }
        if (((esp_timer_get_time() - start_us) >= MG24_PROBE_TIMEOUT_US) ||
            (polls >= MG24_PROBE_MAX_POLLS)) {
            break;
        }
        (void)esp_task_wdt_reset();
        vTaskDelay(pdMS_TO_TICKS(MG24_PROBE_POLL_MS));
        polls++;
    }

    mg24_probe_result_t res = MG24_PROBE_RES_TIMEOUT;
    portENTER_CRITICAL(&s_probe_mux);
    uint8_t final_st = atomic_load_explicit(&s_mg24_probe.state, memory_order_relaxed);
    if (final_st == MG24_PROBE_STATE_READY_VALUE) {
        if (s_mg24_probe.rx_len <= out_cap) {
            if (s_mg24_probe.rx_len > 0U) {
                memcpy(out_buf, s_mg24_probe.rx_buf, s_mg24_probe.rx_len);
            }
            *out_len = s_mg24_probe.rx_len;
            res = MG24_PROBE_RES_VALUE;
        } else {
            res = MG24_PROBE_RES_TIMEOUT;
        }
    } else if (final_st == MG24_PROBE_STATE_READY_UNSUPPORTED) {
        res = MG24_PROBE_RES_UNSUPPORTED;
    }
    atomic_store_explicit(&s_mg24_probe.state, MG24_PROBE_STATE_IDLE, memory_order_release);
    portEXIT_CRITICAL(&s_probe_mux);
    return res;
}

static void handle_cmd_mode_rx(const uint8_t *rx_buf, size_t rx_size)
{
    for (size_t i = 0U; i < rx_size; i++) {
        cmd_mode_event_t ev = cmd_mode_parser_feed(&s_cmd_parser, rx_buf[i]);
        switch (ev) {
            case CMD_MODE_EVENT_NONE:
                continue;
            case CMD_MODE_EVENT_INFO: {
                const esp_app_desc_t *app_desc = esp_app_get_description();
                char info_buf[96];
                int len = snprintf(info_buf, sizeof(info_buf), "USB2UART bridge\r\nversion %s\r\n", app_desc->version);
                if (len > 0) {
                    size_t out_len = ((size_t)len < sizeof(info_buf)) ? (size_t)len : (sizeof(info_buf) - 1U);
                    usb_tx_enqueue(TINYUSB_CDC_ACM_0, (const uint8_t *)info_buf, out_len);
                }
                /* Do not exit command mode on 'i' */
                continue;
            }
            case CMD_MODE_EVENT_STATS: {
                uint32_t usb_drops0 = atomic_load_explicit(&s_health_usb_tx_drops[0], memory_order_relaxed);
                uint32_t usb_drops1 = atomic_load_explicit(&s_health_usb_tx_drops[1], memory_order_relaxed);
                uint32_t uart_tx_drops = atomic_load_explicit(&s_health_uart_tx_drops, memory_order_relaxed);
                uint32_t uart_rx_ovf = atomic_load_explicit(&s_health_uart_rx_ovf, memory_order_relaxed);
                uint32_t uart_frame_err = atomic_load_explicit(&s_health_uart_frame_err, memory_order_relaxed);
                uint32_t nvs_writes = 0U;
                uint32_t nvs_max_write_us = 0U;
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
                zigbee_ncp_get_nvs_health(&nvs_writes, &nvs_max_write_us);
#endif
                uint32_t min_free_heap = esp_get_minimum_free_heap_size();
                int reset_reason = (int)esp_reset_reason();
                char stats_buf[288];
                int len = snprintf(
                    stats_buf, sizeof(stats_buf),
                    "usb_tx_drops=%" PRIu32 ",%" PRIu32
                    " uart_tx_drops=%" PRIu32
                    " uart_rx_ovf=%" PRIu32
                    " uart_frame_err=%" PRIu32
                    " nvs_writes=%" PRIu32
                    " nvs_max_write_us=%" PRIu32
                    " min_free_heap=%" PRIu32
                    " reset_reason=%d"
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
                    " variant=ncp\r\n",
#else
                    " variant=passthrough\r\n",
#endif
                    usb_drops0, usb_drops1, uart_tx_drops, uart_rx_ovf, uart_frame_err,
                    nvs_writes, nvs_max_write_us, min_free_heap, reset_reason
                );
                if (len > 0) {
                    size_t out_len = ((size_t)len < sizeof(stats_buf)) ? (size_t)len : (sizeof(stats_buf) - 1U);
                    usb_tx_enqueue(TINYUSB_CDC_ACM_0, (const uint8_t *)stats_buf, out_len);
                }
                /* Do not exit command mode on 's' */
                continue;
            }
            case CMD_MODE_EVENT_MG24_TELEM: {
                uint8_t payload[MG24_PROBE_BUF_CAP];
                size_t payload_len = 0U;
                mg24_telem_summary_t t;
                bool ok = false;

                mg24_probe_result_t res = mg24_spinel_probe(
                    SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY_V2, payload, sizeof(payload), &payload_len
                );
                if (res == MG24_PROBE_RES_VALUE) {
                    ok = mg24_decode_telem_v2(payload, payload_len, &t);
                } else if (res == MG24_PROBE_RES_UNSUPPORTED) {
                    res = mg24_spinel_probe(
                        SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY, payload, sizeof(payload), &payload_len
                    );
                    if (res == MG24_PROBE_RES_VALUE) {
                        ok = mg24_decode_telem_v1(payload, payload_len, &t);
                    }
                }

                if (ok) {
                    char out_buf[320];
                    int len = snprintf(
                        out_buf, sizeof(out_buf),
                        "mg24_ver=%u"
                        " rx_frames=%" PRIu64
                        " tx_frames=%" PRIu64
                        " fcs_drops=%" PRIu64
                        " cca_fail=%" PRIu64
                        " tx_aborted=%" PRIu64
                        " acks_dropped=%" PRIu64
                        " eusart_rxof=%" PRIu32
                        " rx_fifo_ovf=%" PRIu32
                        " active_ch=%u"
                        " req_ch=%u,%u\r\n",
                        (unsigned)t.version,
                        t.rx_frames,
                        t.tx_frames,
                        t.fcs_drops,
                        t.cca_fail_count,
                        t.tx_aborted_count,
                        t.acks_dropped,
                        t.eusart_rxof,
                        t.rx_fifo_overflow,
                        (unsigned)t.active_ch,
                        (unsigned)t.req_thread,
                        (unsigned)t.req_zigbee
                    );
                    if (len > 0) {
                        size_t out_len = ((size_t)len < sizeof(out_buf)) ? (size_t)len : (sizeof(out_buf) - 1U);
                        usb_tx_enqueue(TINYUSB_CDC_ACM_0, (const uint8_t *)out_buf, out_len);
                    }
                } else {
                    const char *msg = "mg24_telem=timeout\r\n";
                    usb_tx_enqueue(TINYUSB_CDC_ACM_0, (const uint8_t *)msg, strlen(msg));
                }
                /* Do not exit command mode on 't' */
                continue;
            }
            case CMD_MODE_EVENT_CHAN_QUERY: {
                uint8_t payload[MG24_PROBE_BUF_CAP];
                size_t payload_len = 0U;
                mg24_home_channel_t ch;
                bool ok = false;

                mg24_probe_result_t res = mg24_spinel_probe(
                    SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL, payload, sizeof(payload), &payload_len
                );
                if (res == MG24_PROBE_RES_VALUE) {
                    ok = mg24_decode_home_channel(payload, payload_len, &ch);
                }

                if (ok) {
                    char out_buf[96];
                    int len = snprintf(
                        out_buf, sizeof(out_buf),
                        "active_ch=%u req_thread=%u req_zigbee=%u flags=%u\r\n",
                        (unsigned)ch.active_ch,
                        (unsigned)ch.req_thread,
                        (unsigned)ch.req_zigbee,
                        (unsigned)ch.flags
                    );
                    if (len > 0) {
                        size_t out_len = ((size_t)len < sizeof(out_buf)) ? (size_t)len : (sizeof(out_buf) - 1U);
                        usb_tx_enqueue(TINYUSB_CDC_ACM_0, (const uint8_t *)out_buf, out_len);
                    }
                } else {
                    const char *msg = "chan_query=timeout\r\n";
                    usb_tx_enqueue(TINYUSB_CDC_ACM_0, (const uint8_t *)msg, strlen(msg));
                }
                /* Do not exit command mode on 'c' */
                continue;
            }
            case CMD_MODE_EVENT_ESP_BOOTLOADER:
                ESP_LOGW(TAG, "Invoking ESP32-S3 ROM USB Download Bootloader");
                post_ctrl_action(CTRL_ACTION_ESP_BOOTLOADER);
                break;
            case CMD_MODE_EVENT_MG24_BOOTLOADER: {
                portENTER_CRITICAL(&s_ctrl_fsm_mux);
                bool was_in_boot = s_ctrl_fsm.in_boot;
                uint32_t act = bridge_ctrl_enter_boot(&s_ctrl_fsm);
                ctrl_fsm_sync_atomics_locked();
                portEXIT_CRITICAL(&s_ctrl_fsm_mux);
                if ((act & BRIDGE_ACT_RESET_CMD_PARSER) != 0U) {
                    cmd_mode_parser_init(&s_cmd_parser);
                }
                notify_mg24_in_boot_changed(true);
                if (!post_ctrl_action(CTRL_ACTION_MG24_BOOTLOADER)) {
                    portENTER_CRITICAL(&s_ctrl_fsm_mux);
                    s_ctrl_fsm.in_boot = was_in_boot;
                    ctrl_fsm_sync_atomics_locked();
                    portEXIT_CRITICAL(&s_ctrl_fsm_mux);
                    notify_mg24_in_boot_changed(was_in_boot);
                }
                ESP_LOGW(TAG, "Exited command mode");
                return;
            }
            case CMD_MODE_EVENT_ESP_REBOOT:
                ESP_LOGW(TAG, "Scheduling ESP32-S3 reboot");
                post_ctrl_action(CTRL_ACTION_ESP_REBOOT);
                break;
            case CMD_MODE_EVENT_MG24_REBOOT: {
                /* Reset CDC decoders in usb_rx_task context before deferring GPIO reset.
                 * Keep s_in_boot = true (via s_mg24_reboot_pending) until reboot_mg24() on
                 * bootloader_reset_task has asserted MG24_RESET = 0, restored default baud,
                 * and flushed UART TX/RX. */
                portENTER_CRITICAL(&s_ctrl_fsm_mux);
                bool was_in_boot = s_ctrl_fsm.in_boot;
                uint32_t act = bridge_ctrl_exit_boot(&s_ctrl_fsm);
                s_mg24_reboot_pending = true;
                ctrl_fsm_sync_atomics_locked();
                portEXIT_CRITICAL(&s_ctrl_fsm_mux);
                if ((act & BRIDGE_ACT_RESET_CDC0_DECODER) != 0U) {
                    atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_THREAD], false, memory_order_release);
                    spinel_hdlc_decoder_init(&s_cdc_decoders[SPINEL_MUX_IID_THREAD]);
                }
#ifndef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
                if ((act & BRIDGE_ACT_RESET_CDC1_DECODER) != 0U) {
                    atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_ZIGBEE], false, memory_order_release);
                    spinel_hdlc_decoder_init(&s_cdc_decoders[SPINEL_MUX_IID_ZIGBEE]);
                }
#endif
                if ((act & BRIDGE_ACT_RESET_CMD_PARSER) != 0U) {
                    cmd_mode_parser_init(&s_cmd_parser);
                }
                if (!post_ctrl_action(CTRL_ACTION_MG24_REBOOT)) {
                    portENTER_CRITICAL(&s_ctrl_fsm_mux);
                    s_ctrl_fsm.in_boot = was_in_boot;
                    s_mg24_reboot_pending = false;
                    ctrl_fsm_sync_atomics_locked();
                    portEXIT_CRITICAL(&s_ctrl_fsm_mux);
                }
                ESP_LOGW(TAG, "Exited command mode");
                return;
            }
            case CMD_MODE_EVENT_EXIT:
                /* Exit command mode without doing anything */
                break;
            case CMD_MODE_EVENT_UNKNOWN:
                ESP_LOGW(TAG, "Unknown command");
                break;
        }

        if (cmd_mode_event_exits(ev)) {
            portENTER_CRITICAL(&s_ctrl_fsm_mux);
            uint32_t act = bridge_ctrl_exit_cmd_mode(&s_ctrl_fsm);
            ctrl_fsm_sync_atomics_locked();
            portEXIT_CRITICAL(&s_ctrl_fsm_mux);
            if ((act & BRIDGE_ACT_RESET_CMD_PARSER) != 0U) {
                cmd_mode_parser_init(&s_cmd_parser);
            }
            ESP_LOGW(TAG, "Exited command mode");
            return;
        }
    }
}

typedef struct {
    uint8_t port_iid;
    uint8_t *encoded_frame;
    size_t encoded_cap;
} cdc_rx_frame_ctx_t;

static IRAM_ATTR void on_cdc_rx_frame(uint8_t *frame, size_t len, void *ctx)
{
    cdc_rx_frame_ctx_t *c = (cdc_rx_frame_ctx_t *)ctx;
    size_t stamped_len = spinel_mux_host_to_rcp(
        c->port_iid, frame, len, frame, SPINEL_HDLC_MAX_FRAME
    );
    if (stamped_len > 0U) {
        size_t enc_len = spinel_hdlc_encode(
            frame, stamped_len, c->encoded_frame, c->encoded_cap
        );
        if (enc_len > 0U) {
            /* Enqueue host CMD_RESET (0x01) in-band when space is available so
             * an async flush never drops valid post-reset frames pipelined right
             * after; fall back to the express mailbox only when the ringbuf is full. */
            if ((stamped_len >= 2U) && (stamped_len <= 3U) && (frame[1] == SPINEL_CMD_RESET)) {
                if (xRingbufferSend(s_uart_tx_ringbuf[c->port_iid], c->encoded_frame, enc_len, 0) == pdTRUE) {
                    if (s_uart_tx_handle != NULL) {
                        xTaskNotifyGive(s_uart_tx_handle);
                    }
                } else {
                    uint16_t packed = (uint16_t)(((uint16_t)frame[0] << 8) |
                        ((stamped_len >= 3U) ? (uint16_t)frame[2] : 0xFFU));
                    atomic_store_explicit(&s_pending_host_reset[c->port_iid], packed, memory_order_release);
                    if (s_uart_tx_handle != NULL) {
                        xTaskNotifyGive(s_uart_tx_handle);
                    }
                }
                return;
            }
            /* Enqueue host SoftResetIid (0x3C00) in-band when space is available
             * so an async flush never deletes valid post-reset frames queued
             * right after; fall back to flush + express mailbox only when full. */
            if ((stamped_len == 4U) &&
                (frame[1] == SPINEL_CMD_SOFT_RESET_IID_B0) &&
                (frame[2] == SPINEL_CMD_SOFT_RESET_IID_B1)) {
                if (xRingbufferSend(s_uart_tx_ringbuf[c->port_iid], c->encoded_frame, enc_len, 0) == pdTRUE) {
                    if (s_uart_tx_handle != NULL) {
                        xTaskNotifyGive(s_uart_tx_handle);
                    }
                } else {
                    atomic_store_explicit(&s_uart_tx_flush_req[c->port_iid], true, memory_order_release);
                    atomic_store_explicit(&s_pending_soft_reset_hdr[c->port_iid], frame[0], memory_order_release);
                    if (s_uart_tx_handle != NULL) {
                        xTaskNotifyGive(s_uart_tx_handle);
                    }
                }
                return;
            }
            uart_tx_enqueue_frame(c->port_iid, c->encoded_frame, enc_len);
        }
    }
}

static inline void usb_rx_apply_decoder_reset(uint8_t itf)
{
    if (atomic_exchange_explicit(&s_reset_cdc_decoder[itf], false, memory_order_acq_rel)) {
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        if (itf == SPINEL_MUX_IID_THREAD) {
            spinel_hdlc_decoder_init(&s_cdc_decoders[SPINEL_MUX_IID_THREAD]);
        }
#else
        spinel_hdlc_decoder_init(&s_cdc_decoders[itf]);
#endif
    }
}

static void usb_rx_drain_port(uint8_t itf,
                              uint8_t *rx_buf,
                              size_t rx_buf_cap,
                              uint8_t *encoded_frame,
                              size_t encoded_cap)
{
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    bool ncp_znp_pushed = false;
#endif

    while (!atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
        if (usb_rx_should_pause(itf)) {
            break;
        }
        if (tud_cdc_n_available(itf) == 0U) {
            break;
        }

        uint32_t rx_size = tud_cdc_n_read(itf, rx_buf, (uint32_t)rx_buf_cap);
        if (rx_size == 0U) {
            break;
        }

        ESP_LOGD(TAG, "CDC%u RX (%" PRIu32 " bytes)", (unsigned)itf, rx_size);
        ESP_LOG_BUFFER_HEXDUMP(TAG, rx_buf, (size_t)rx_size, ESP_LOG_VERBOSE);

        /* CDC 0 owns command mode and MG24 Gecko Bootloader raw pass-through */
        if (itf == TINYUSB_CDC_ACM_0) {
            if (atomic_load_explicit(&s_cmd_mode_enabled, memory_order_acquire)) {
                if (atomic_exchange_explicit(&s_reset_cmd_parser, false, memory_order_acq_rel)) {
                    cmd_mode_parser_init(&s_cmd_parser);
                }
                handle_cmd_mode_rx(rx_buf, (size_t)rx_size);
                if (!atomic_load_explicit(&s_cmd_mode_enabled, memory_order_acquire)) {
                    break;
                }
                continue;
            }
            if (atomic_load_explicit(&s_in_boot, memory_order_acquire)) {
                /* Raw XMODEM-CRC pass-through to MG24 bootloader */
                size_t offset = 0U;
                while (offset < (size_t)rx_size) {
                    size_t chunk = MIN((size_t)rx_size - offset, (size_t)BOOT_RAW_CHUNK_SIZE);
                    uart_tx_enqueue_frame(SPINEL_MUX_IID_THREAD, rx_buf + offset, chunk);
                    offset += chunk;
                }
                continue;
            }
        } else if (atomic_load_explicit(&s_in_boot, memory_order_acquire)) {
            /* Drop CDC 1 (Zigbee) bytes while MG24 is in Gecko Bootloader */
            continue;
        }
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        if (itf == TINYUSB_CDC_ACM_1) {
            /* Onboard Zigbee 3.0 ZNP NCP: batch-push raw ZNP bytes from Host CDC 1 */
            if (zigbee_ncp_push_znp_rx(rx_buf, (size_t)rx_size)) {
                ncp_znp_pushed = true;
            }
            continue;
        }
#endif

        /* Normal MultiPAN mode: apply any pending decoder reset right before feeding HDLC */
        usb_rx_apply_decoder_reset(itf);
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        spinel_hdlc_decoder_t *dec = &s_cdc_decoders[0];
#else
        spinel_hdlc_decoder_t *dec = &s_cdc_decoders[itf];
#endif
        cdc_rx_frame_ctx_t frame_ctx = {
            .port_iid = itf,
            .encoded_frame = encoded_frame,
            .encoded_cap = encoded_cap,
        };
        spinel_hdlc_decoder_feed_buf(dec, rx_buf, (size_t)rx_size, on_cdc_rx_frame, &frame_ctx);
    }

    /* Clear any reset requested while port was idle (0 bytes available) */
    usb_rx_apply_decoder_reset(itf);

#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    if (ncp_znp_pushed) {
        zigbee_ncp_notify_rx();
    }
#endif
}

static void usb_rx_task(void *arg)
{
    (void)arg;
    static uint8_t rx_buf[RX_SCRATCH_BUF_SIZE];
    static uint8_t encoded_frame[SPINEL_HDLC_MAX_ENCODED];

    bridge_wdt_register_current_task("usb_rx");

    while (1) {
        (void)esp_task_wdt_reset();
        if (atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }

        bool any_paused =
            atomic_load_explicit(&s_cdc_rx_paused[TINYUSB_CDC_ACM_0], memory_order_acquire) ||
            atomic_load_explicit(&s_cdc_rx_paused[TINYUSB_CDC_ACM_1], memory_order_acquire);
        TickType_t wait_ticks = any_paused
            ? pdMS_TO_TICKS(USB_RX_BACKPRESSURE_POLL_MS)
            : pdMS_TO_TICKS(USB_RX_IDLE_POLL_MS);

        uint32_t notify_bits = 0U;
        (void)xTaskNotifyWait(0U, UINT32_MAX, &notify_bits, wait_ticks);

        if (atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
            continue;
        }

        for (uint8_t itf = 0U; itf < SPINEL_MUX_NUM_PORTS; itf++) {
            bool port_notified = (notify_bits & (1U << (uint32_t)itf)) != 0U;
            bool port_paused = atomic_load_explicit(&s_cdc_rx_paused[itf], memory_order_acquire);
            bool port_reset = atomic_load_explicit(&s_reset_cdc_decoder[itf], memory_order_acquire);
            if (port_notified || port_paused || port_reset || (tud_cdc_n_available(itf) > 0U)) {
                usb_rx_drain_port(itf, rx_buf, sizeof(rx_buf), encoded_frame, sizeof(encoded_frame));
            }
        }
    }
}

static void tinyusb_cdc_rx_callback(int itf, cdcacm_event_t *event)
{
    (void)event;

    if (atomic_load_explicit(&s_shutting_down, memory_order_acquire) ||
        (itf < 0) || (itf >= (int)SPINEL_MUX_NUM_PORTS)) {
        return;
    }

    if (s_usb_rx_handle != NULL) {
        (void)xTaskNotify(s_usb_rx_handle, (1U << (uint32_t)itf), eSetBits);
    }
}

static void tinyusb_cdc_line_state_changed_callback(int itf, cdcacm_event_t *event)
{
    if (atomic_load_explicit(&s_shutting_down, memory_order_acquire) ||
        (event == NULL) ||
        (itf < 0) || (itf >= (int)SPINEL_MUX_NUM_PORTS)) {
        return;
    }

    bool dtr = event->line_state_changed_data.dtr != 0;
    bool rts = event->line_state_changed_data.rts != 0;
    ESP_LOGD(TAG, "CDC%d line state: dtr=%d rts=%d", itf, dtr ? 1 : 0, rts ? 1 : 0);

    portENTER_CRITICAL(&s_ctrl_fsm_mux);
    uint32_t act = bridge_ctrl_on_line_state_at(
        &s_ctrl_fsm, (uint8_t)itf, dtr, (uint64_t)esp_timer_get_time()
    );
    portEXIT_CRITICAL(&s_ctrl_fsm_mux);
    if ((act & BRIDGE_ACT_CLEAR_USB_TX) != 0U) {
        /* Defer ringbuf drain + tud_cdc_n_write_clear to owning usb_tx_task (avoids dual-core TinyUSB FIFO race) */
        atomic_store_explicit(&s_usb_tx_flush_req[itf], true, memory_order_release);
        if (s_usb_tx_handle[itf] != NULL) {
            xTaskNotifyGive(s_usb_tx_handle[itf]);
        }
    }
    if ((act & BRIDGE_ACT_RESET_CDC0_DECODER) != 0U) {
        atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_THREAD], true, memory_order_release);
    }
#ifndef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    if ((act & BRIDGE_ACT_RESET_CDC1_DECODER) != 0U) {
        atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_ZIGBEE], true, memory_order_release);
    }
#endif
    if ((act & BRIDGE_ACT_SEND_THREAD_RESET_STACK) != 0U) {
        ESP_LOGI(TAG, "CDC0 DTR fell: scheduling IID 0 CMD_RESET(RESET_STACK)");
        uart_tx_request_reset_stack(SPINEL_MUX_IID_THREAD);
    }
    if ((act & BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK) != 0U) {
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        ESP_LOGI(TAG, "CDC1 DTR fell: notifying onboard Zigbee NCP of host disconnect");
        zigbee_ncp_notify_host_disconnect();
#else
        ESP_LOGI(TAG, "CDC1 DTR fell: scheduling IID 1 CMD_RESET(RESET_STACK)");
        uart_tx_request_reset_stack(SPINEL_MUX_IID_ZIGBEE);
#endif
    }
}

static void tinyusb_cdc_line_coding_changed_callback(int itf, cdcacm_event_t *event)
{
    if (atomic_load_explicit(&s_shutting_down, memory_order_acquire) ||
        (event == NULL) || (event->line_coding_changed_data.p_line_coding == NULL) ||
        (itf < 0) || (itf >= (int)SPINEL_MUX_NUM_PORTS)) {
        return;
    }

    uint32_t bit_rate = event->line_coding_changed_data.p_line_coding->bit_rate;
    uint8_t stop_bits = event->line_coding_changed_data.p_line_coding->stop_bits;
    uint8_t parity = event->line_coding_changed_data.p_line_coding->parity;
    uint8_t data_bits = event->line_coding_changed_data.p_line_coding->data_bits;
    ESP_LOGV(TAG, "CDC%d line coding: bit_rate=%" PRIu32 " stop_bits=%u parity=%u data_bits=%u",
             itf, bit_rate, stop_bits, parity, data_bits);

    portENTER_CRITICAL(&s_ctrl_fsm_mux);
    uint32_t act = bridge_ctrl_on_line_coding(
        &s_ctrl_fsm, (uint8_t)itf, bit_rate, (uint64_t)esp_timer_get_time()
    );
    if ((act & BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN) != 0U) {
        /* Keep s_in_boot = true (via s_mg24_reboot_pending) until reboot_mg24() on
         * bootloader_reset_task has asserted MG24_RESET = 0, restored default baud,
         * and flushed UART TX/RX. */
        s_mg24_reboot_pending = true;
    }
    ctrl_fsm_sync_atomics_locked();
    portEXIT_CRITICAL(&s_ctrl_fsm_mux);

    if ((act & BRIDGE_ACT_ENTER_CMD_MODE) != 0U) {
        ESP_LOGW(TAG, "Enabling command mode");
        if ((act & BRIDGE_ACT_RESET_CMD_PARSER) != 0U) {
            atomic_store_explicit(&s_reset_cmd_parser, true, memory_order_release);
        }
        atomic_store_explicit(&s_cdc_rx_paused[TINYUSB_CDC_ACM_0], false, memory_order_release);
        if (s_usb_rx_handle != NULL) {
            (void)xTaskNotify(s_usb_rx_handle, (1U << TINYUSB_CDC_ACM_0), eSetBits);
        }

        /* Send 'cmd> ' prompt on CDC 0 so host tools detect command mode */
        const char *cmd_prompt = "cmd> ";
        usb_tx_enqueue(TINYUSB_CDC_ACM_0, (const uint8_t *)cmd_prompt, strlen(cmd_prompt));
        return;
    }

    if ((act & BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN) != 0U) {
        ESP_LOGW(TAG, "CDC0 set to %" PRIu32 " baud in bootloader mode: scheduling MG24 reboot to MultiPAN mode",
                 bit_rate);
        if ((act & BRIDGE_ACT_RESET_CDC0_DECODER) != 0U) {
            atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_THREAD], true, memory_order_release);
        }
#ifndef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        if ((act & BRIDGE_ACT_RESET_CDC1_DECODER) != 0U) {
            atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_ZIGBEE], true, memory_order_release);
        }
#endif
        if ((act & BRIDGE_ACT_RESET_CMD_PARSER) != 0U) {
            atomic_store_explicit(&s_reset_cmd_parser, true, memory_order_release);
        }
        for (uint8_t iid = 0U; iid < SPINEL_MUX_NUM_PORTS; iid++) {
            atomic_store_explicit(&s_usb_tx_flush_req[iid], true, memory_order_release);
            if (s_usb_tx_handle[iid] != NULL) {
                xTaskNotifyGive(s_usb_tx_handle[iid]);
            }
        }
        /* Defer GPIO MG24 reboot + UART baud restore + flushes to Core 0 so tusb_task never blocks
         * and MG24 is never stranded in Gecko Bootloader. */
        if (!post_ctrl_action(CTRL_ACTION_MG24_REBOOT)) {
            portENTER_CRITICAL(&s_ctrl_fsm_mux);
            s_ctrl_fsm.in_boot = true;
            s_mg24_reboot_pending = false;
            ctrl_fsm_sync_atomics_locked();
            portEXIT_CRITICAL(&s_ctrl_fsm_mux);
        }
        return;
    }

    if ((act & BRIDGE_ACT_RESET_CMD_PARSER) != 0U) {
        ESP_LOGW(TAG, "CDC0 set to %" PRIu32 " baud in command mode: auto-exiting command mode",
                 bit_rate);
        atomic_store_explicit(&s_reset_cmd_parser, true, memory_order_release);
        if ((act & BRIDGE_ACT_RESET_CDC0_DECODER) != 0U) {
            atomic_store_explicit(&s_reset_cdc_decoder[SPINEL_MUX_IID_THREAD], true, memory_order_release);
        }
        return;
    }

    if ((act & BRIDGE_ACT_APPLY_UART_CODING) != 0U) {
        /* Defer UART coding change to Core 0 so tusb_task never blocks on s_uart_cfg_mutex / uart_wait_tx_done */
        post_ctrl_uart_coding(bit_rate, stop_bits, parity, data_bits);
    }
}

static inline bool usb_cdc_host_ready(tinyusb_cdcacm_itf_t itf)
{
    /* Found on real ZBT-2 hardware (2026-12-05): gate USB TX on tud_cdc_n_ready()
     * (not DTR/connected) and suppress CDC 1 only during MG24 bootloader. Avoid
     * stack-struct construction and unnecessary memw barriers on CDC 0 hot path. */
    if ((itf == TINYUSB_CDC_ACM_1) &&
        atomic_load_explicit(&s_in_boot, memory_order_relaxed)) {
        return false;
    }
    return tud_cdc_n_ready((uint8_t)itf);
}

static bool usb_tx_handle_flush_req(tinyusb_cdcacm_itf_t itf)
{
    if (atomic_exchange_explicit(&s_usb_tx_flush_req[itf], false, memory_order_acq_rel)) {
        while (1) {
            size_t stale_size = 0U;
            uint8_t *stale = (uint8_t *)xRingbufferReceive(
                s_usb_tx_ringbuf[itf], &stale_size, 0
            );
            if (stale == NULL) {
                break;
            }
            vRingbufferReturnItem(s_usb_tx_ringbuf[itf], (void *)stale);
        }
        (void)tud_cdc_n_write_clear((uint8_t)itf);
        return true;
    }
    return false;
}

static void usb_tx_task(void *arg)
{
    tinyusb_cdcacm_itf_t itf = (tinyusb_cdcacm_itf_t)(intptr_t)arg;
    bool tx_stalled = false;

    bridge_wdt_register_current_task((itf == TINYUSB_CDC_ACM_0) ? "usb_tx0" : "usb_tx1");

    while (1) {
        (void)esp_task_wdt_reset();
        if (atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }

        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(100));

        bool queued_any = false;
        while (!atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
            (void)esp_task_wdt_reset();
            if (usb_tx_handle_flush_req(itf)) {
                queued_any = false;
                tx_stalled = false;
            }

            size_t tx_data_size = 0U;
            uint8_t *data = (uint8_t *)xRingbufferReceive(
                s_usb_tx_ringbuf[itf], &tx_data_size, 0
            );
            if ((data == NULL) || (tx_data_size == 0U)) {
                if (data != NULL) {
                    vRingbufferReturnItem(s_usb_tx_ringbuf[itf], (void *)data);
                }
                break;
            }

            if (!usb_cdc_host_ready(itf)) {
                /* Skip write_queue/write_flush cleanly while host port is not ready */
                tx_stalled = false;
                vRingbufferReturnItem(s_usb_tx_ringbuf[itf], (void *)data);
                continue;
            }

            /* Never truncate an HDLC frame mid-stream: require full FIFO space before writing */
            if (tud_cdc_n_write_available((uint8_t)itf) < tx_data_size) {
                queued_any = false;

                if (tx_stalled) {
                    /* Host IN endpoint already timed out: flush once and fast-drop (0 ms stall)
                     * until a host reader drains the FIFO and write_available recovers. */
                    atomic_fetch_add_explicit(&s_health_usb_tx_drops[itf], 1U, memory_order_relaxed);
                    (void)tud_cdc_n_write_flush((uint8_t)itf);
                    vRingbufferReturnItem(s_usb_tx_ringbuf[itf], (void *)data);
                    continue;
                }

                const TickType_t start_ticks = xTaskGetTickCount();
                const TickType_t timeout_ticks = pdMS_TO_TICKS(250);
                bool can_write = false;
                bool aborted = false;
                while (!atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
                    if (atomic_load_explicit(&s_usb_tx_flush_req[itf], memory_order_acquire) ||
                        !usb_cdc_host_ready(itf)) {
                        aborted = true;
                        break;
                    }
                    if (tud_cdc_n_write_available((uint8_t)itf) >= tx_data_size) {
                        can_write = true;
                        break;
                    }
                    TickType_t elapsed = xTaskGetTickCount() - start_ticks;
                    if (elapsed >= timeout_ticks) {
                        break;
                    }
                    (void)tud_cdc_n_write_flush((uint8_t)itf);
                    ulTaskNotifyTake(pdTRUE, timeout_ticks - elapsed);
                }
                if (!can_write) {
                    if (!aborted) {
                        tx_stalled = true;
                    }
                    atomic_fetch_add_explicit(&s_health_usb_tx_drops[itf], 1U, memory_order_relaxed);
                    ESP_LOGW(TAG, "CDC%d TX FIFO full/disconnected, dropped whole %u-byte frame",
                             (int)itf, (unsigned)tx_data_size);
                    vRingbufferReturnItem(s_usb_tx_ringbuf[itf], (void *)data);
                    continue;
                }
            } else {
                tx_stalled = false;
            }

            ESP_LOGD(TAG, "CDC%d TX: %u bytes", (int)itf, (unsigned)tx_data_size);
            ESP_LOG_BUFFER_HEXDUMP(TAG, data, tx_data_size, ESP_LOG_VERBOSE);

            size_t queued = tinyusb_cdcacm_write_queue(itf, data, tx_data_size);
            if (queued != tx_data_size) {
                ESP_LOGW(TAG, "CDC%d TX short write (%u/%u)",
                         (int)itf, (unsigned)queued, (unsigned)tx_data_size);
            }
            /* Batch-drain: defer tud_cdc_n_write_flush() until ringbuf is empty or FIFO fills */
            queued_any = true;
            vRingbufferReturnItem(s_usb_tx_ringbuf[itf], (void *)data);
        }

        if (queued_any && !atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
            (void)tud_cdc_n_write_flush((uint8_t)itf);
        }
    }
}

typedef struct {
    uint8_t *encoded_frame;
    size_t encoded_cap;
    uint8_t notify_mask;
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    bool notify_ncp;
#endif
} uart_rx_frame_ctx_t;

static IRAM_ATTR void on_uart_rx_frame(uint8_t *frame, size_t len, void *ctx)
{
    uart_rx_frame_ctx_t *c = (uart_rx_frame_ctx_t *)ctx;
    uint8_t port_iid = 0U;
    size_t stripped_len = spinel_mux_rcp_to_host(
        frame, len, &port_iid, frame, SPINEL_HDLC_MAX_FRAME
    );
    if (stripped_len > 0U) {
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        if (port_iid == SPINEL_MUX_IID_ZIGBEE) {
            /* Route decoded IID 1 Spinel frame directly to onboard Zigbee NCP:
             * restore IID 1 header bits so ZigbeeHost::handle_spinel_rx sees Iid::Zigbee. */
            frame[0] |= (uint8_t)(SPINEL_MUX_IID_ZIGBEE << SPINEL_HEADER_IID_SHIFT);
            if (zigbee_ncp_push_spinel_rx(frame, stripped_len)) {
                c->notify_ncp = true;
            }
            return;
        }
#endif
        /* Keep CDC 0 output clean while host is in command mode */
        if ((port_iid == TINYUSB_CDC_ACM_0) &&
            atomic_load_explicit(&s_cmd_mode_enabled, memory_order_acquire)) {
            mg24_probe_try_intercept(frame, stripped_len);
            return;
        }
        size_t enc_len = spinel_hdlc_encode(
            frame, stripped_len, c->encoded_frame, c->encoded_cap
        );
        if (enc_len > 0U) {
            (void)usb_tx_ringbuf_push(port_iid, c->encoded_frame, enc_len);
            c->notify_mask |= (uint8_t)(1U << port_iid);
        }
    }
}

static void uart_rx_task(void *arg)
{
    QueueHandle_t uart_queue = (QueueHandle_t)arg;

    static uint8_t rx_buf[RX_SCRATCH_BUF_SIZE];
    static spinel_hdlc_decoder_t uart_decoder;
    static uint8_t encoded_frame[SPINEL_HDLC_MAX_ENCODED];

    spinel_hdlc_decoder_init(&uart_decoder);
    uart_event_t event;

    bridge_wdt_register_current_task("uart_rx");

    while (1) {
        (void)esp_task_wdt_reset();
        if (atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }

        if (!xQueueReceive(uart_queue, (void *)&event, pdMS_TO_TICKS(100))) {
            continue;
        }

        if (atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
            continue;
        }

        switch (event.type) {
            case UART_DATA: {
                uart_rx_frame_ctx_t frame_ctx = {
                    .encoded_frame = encoded_frame,
                    .encoded_cap = sizeof(encoded_frame),
                    .notify_mask = 0U,
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
                    .notify_ncp = false,
#endif
                };

                while (!atomic_load_explicit(&s_shutting_down, memory_order_acquire)) {
                    int rx_data_size = uart_read_bytes(
                        BOARD_UART_PORT, rx_buf, sizeof(rx_buf), 0
                    );
                    if (rx_data_size <= 0) {
                        break;
                    }

                    if (atomic_load_explicit(&s_in_boot, memory_order_acquire)) {
                        /* Raw pass-through to CDC 0 during MG24 Gecko Bootloader (suppressed in command mode) */
                        if (!atomic_load_explicit(&s_cmd_mode_enabled, memory_order_acquire)) {
                            usb_tx_enqueue(TINYUSB_CDC_ACM_0, rx_buf, (size_t)rx_data_size);
                        }
                        continue;
                    }

                    if (atomic_exchange_explicit(&s_reset_uart_decoder, false, memory_order_acquire)) {
                        spinel_hdlc_decoder_init(&uart_decoder);
                    }

                    spinel_hdlc_decoder_feed_buf(
                        &uart_decoder, rx_buf, (size_t)rx_data_size, on_uart_rx_frame, &frame_ctx
                    );
                }

                for (uint8_t p = 0U; p < SPINEL_MUX_NUM_PORTS; p++) {
                    if (((frame_ctx.notify_mask & (1U << p)) != 0U) && (s_usb_tx_handle[p] != NULL)) {
                        xTaskNotifyGive(s_usb_tx_handle[p]);
                    }
                }
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
                if (frame_ctx.notify_ncp) {
                    zigbee_ncp_notify_rx();
                }
#endif
                break;
            }

            case UART_FIFO_OVF:
            case UART_BUFFER_FULL: {
                atomic_fetch_add_explicit(&s_health_uart_rx_ovf, 1U, memory_order_relaxed);
                uint32_t suppressed = 0U;
                if (log_rate_limit_allow(&s_rl_uart_ovf, &suppressed)) {
                    ESP_LOGW(TAG, "UART RX overflow (event=%d), flushing (suppressed %" PRIu32 ")",
                             event.type, suppressed);
                }
                uart_flush_input(BOARD_UART_PORT);
                xQueueReset(uart_queue);
                spinel_hdlc_decoder_init(&uart_decoder);
                break;
            }

            case UART_FRAME_ERR: {
                atomic_fetch_add_explicit(&s_health_uart_frame_err, 1U, memory_order_relaxed);
                uint32_t suppressed = 0U;
                if (log_rate_limit_allow(&s_rl_uart_frame_err, &suppressed)) {
                    ESP_LOGW(TAG, "UART RX frame error (suppressed %" PRIu32 ")", suppressed);
                }
                break;
            }

            default:
                ESP_LOGD(TAG, "UART event type: %d", event.type);
                break;
        }
    }
}

static void uart_tx_write_bytes(const uint8_t *data, size_t len)
{
    int xfer_size = uart_write_bytes(BOARD_UART_PORT, data, len);
    if (xfer_size != (int)len) {
        ESP_LOGW(TAG, "UART write short (%d/%u)", xfer_size, (unsigned)len);
    }
}

static void uart_tx_flush_ringbuf(uint8_t port_iid)
{
    while (1) {
        size_t stale_size = 0U;
        uint8_t *stale = (uint8_t *)xRingbufferReceive(s_uart_tx_ringbuf[port_iid], &stale_size, 0);
        if (stale == NULL) {
            break;
        }
        vRingbufferReturnItem(s_uart_tx_ringbuf[port_iid], (void *)stale);
    }
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    if (port_iid == SPINEL_MUX_IID_THREAD) {
        usb_rx_maybe_resume_port(TINYUSB_CDC_ACM_0);
    }
#else
    usb_rx_maybe_resume_port(port_iid);
#endif
}

static size_t uart_tx_drain_one_port(uint8_t port_iid)
{
    size_t item_size = 0U;
    uint8_t *item = (uint8_t *)xRingbufferReceive(s_uart_tx_ringbuf[port_iid], &item_size, 0);
    if (item == NULL) {
        return 0U;
    }

    uart_tx_write_bytes(item, item_size);
    vRingbufferReturnItem(s_uart_tx_ringbuf[port_iid], (void *)item);
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    if (port_iid == SPINEL_MUX_IID_THREAD) {
        usb_rx_maybe_resume_port(TINYUSB_CDC_ACM_0);
    }
#else
    usb_rx_maybe_resume_port(port_iid);
#endif
    return item_size;
}

static bool uart_tx_drain_once(size_t *thread_byte_budget)
{
    bool in_boot = atomic_load_explicit(&s_in_boot, memory_order_acquire);

    /* 1) Flush stale queued frames and drain express atomic reset mailboxes first */
    bool sent_express = false;
    for (uint8_t iid = 0U; iid < SPINEL_MUX_NUM_PORTS; iid++) {
        if (atomic_exchange_explicit(&s_uart_tx_flush_req[iid], false, memory_order_acq_rel)) {
            uart_tx_flush_ringbuf(iid);
        }
        if (atomic_exchange_explicit(&s_pending_reset_stack[iid], false, memory_order_acq_rel)) {
            uart_tx_flush_ringbuf(iid);
            if (!in_boot) {
                uint8_t reset_hdlc[16];
                size_t enc_len = spinel_mux_build_reset_stack(iid, reset_hdlc, sizeof(reset_hdlc));
                if (enc_len > 0U) {
                    uart_tx_write_bytes(reset_hdlc, enc_len);
                }
                sent_express = true;
            }
        }
        uint16_t host_rst = atomic_exchange_explicit(
            &s_pending_host_reset[iid], 0U, memory_order_acq_rel
        );
        if (host_rst != 0U) {
            uart_tx_flush_ringbuf(iid);
            if (!in_boot) {
                uint8_t hdr = (uint8_t)(host_rst >> 8);
                uint8_t reason = (uint8_t)(host_rst & 0xFFU);
                uint8_t payload[3] = {hdr, SPINEL_CMD_RESET, reason};
                size_t plen = (reason == 0xFFU) ? 2U : 3U;
                uint8_t rst_hdlc[16];
                size_t enc_len = spinel_hdlc_encode(
                    payload, plen, rst_hdlc, sizeof(rst_hdlc)
                );
                if (enc_len > 0U) {
                    uart_tx_write_bytes(rst_hdlc, enc_len);
                }
                sent_express = true;
            }
        }
        uint8_t soft_hdr = atomic_exchange_explicit(
            &s_pending_soft_reset_hdr[iid], 0U, memory_order_acq_rel
        );
        if (soft_hdr != 0U) {
            uart_tx_flush_ringbuf(iid);
            if (!in_boot) {
                uint8_t payload[4] = {
                    soft_hdr,
                    SPINEL_CMD_SOFT_RESET_IID_B0,
                    SPINEL_CMD_SOFT_RESET_IID_B1,
                    iid,
                };
                uint8_t soft_hdlc[16];
                size_t enc_len = spinel_hdlc_encode(
                    payload, sizeof(payload), soft_hdlc, sizeof(soft_hdlc)
                );
                if (enc_len > 0U) {
                    uart_tx_write_bytes(soft_hdlc, enc_len);
                }
                sent_express = true;
            }
        }
    }
    if (sent_express) {
        return true;
    }

    if (in_boot) {
        /* Drop any Zigbee IID 1 frames while MG24 is in Gecko Bootloader;
         * IID 0 carries raw XMODEM-CRC pass-through bytes from CDC 0. */
        uart_tx_flush_ringbuf(SPINEL_MUX_IID_ZIGBEE);
        if (uart_tx_drain_one_port(SPINEL_MUX_IID_THREAD) > 0U) {
            return true;
        }
        return false;
    }

    /* 2) Byte-weighted deficit scheduling (256 B Thread budget per Zigbee turn) */
    if (*thread_byte_budget > 0U) {
        size_t sent = uart_tx_drain_one_port(SPINEL_MUX_IID_THREAD);
        if (sent > 0U) {
            *thread_byte_budget = (sent >= *thread_byte_budget) ? 0U : (*thread_byte_budget - sent);
            return true;
        }
        *thread_byte_budget = UART_TX_THREAD_BYTE_BUDGET;
        if (uart_tx_drain_one_port(SPINEL_MUX_IID_ZIGBEE) > 0U) {
            return true;
        }
    } else {
        *thread_byte_budget = UART_TX_THREAD_BYTE_BUDGET;
        if (uart_tx_drain_one_port(SPINEL_MUX_IID_ZIGBEE) > 0U) {
            return true;
        }
        size_t sent = uart_tx_drain_one_port(SPINEL_MUX_IID_THREAD);
        if (sent > 0U) {
            *thread_byte_budget = (sent >= *thread_byte_budget) ? 0U : (*thread_byte_budget - sent);
            return true;
        }
    }

    return false;
}

static void uart_tx_task(void *arg)
{
    (void)arg;
    size_t thread_byte_budget = UART_TX_THREAD_BYTE_BUDGET;

    bridge_wdt_register_current_task("uart_tx");

    while (1) {
        (void)esp_task_wdt_reset();
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(100));

        while (1) {
            (void)esp_task_wdt_reset();
            if (!uart_tx_drain_once(&thread_byte_budget)) {
                break;
            }
        }
    }
}

static void bridge_health_maybe_log(void)
{
    static int64_t s_last_health_log_us = 0;
    static uint32_t s_last_logged_err_sum = 0U;

    int64_t now_us = esp_timer_get_time();
    uint32_t usb_drops0 = atomic_load_explicit(&s_health_usb_tx_drops[0], memory_order_relaxed);
    uint32_t usb_drops1 = atomic_load_explicit(&s_health_usb_tx_drops[1], memory_order_relaxed);
    uint32_t uart_tx_drops = atomic_load_explicit(&s_health_uart_tx_drops, memory_order_relaxed);
    uint32_t uart_rx_ovf = atomic_load_explicit(&s_health_uart_rx_ovf, memory_order_relaxed);
    uint32_t uart_frame_err = atomic_load_explicit(&s_health_uart_frame_err, memory_order_relaxed);
    uint32_t err_sum = usb_drops0 + usb_drops1 + uart_tx_drops + uart_rx_ovf + uart_frame_err;

    bool periodic_due = (now_us - s_last_health_log_us) >= BRIDGE_HEALTH_LOG_INTERVAL_US;
    bool new_errors = (err_sum != 0U) && (err_sum != s_last_logged_err_sum);
    if (!periodic_due && !new_errors) {
        return;
    }

    uint32_t nvs_writes = 0U;
    uint32_t nvs_max_write_us = 0U;
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    zigbee_ncp_get_nvs_health(&nvs_writes, &nvs_max_write_us);
#endif

    ESP_LOGI(TAG,
             "Bridge health: usb_tx_drops=[%" PRIu32 ",%" PRIu32 "] "
             "uart_tx_drops=%" PRIu32 " uart_rx_ovf=%" PRIu32 " "
             "uart_frame_err=%" PRIu32 " "
             "nvs_writes=%" PRIu32 " nvs_max_write_us=%" PRIu32,
             usb_drops0, usb_drops1, uart_tx_drops, uart_rx_ovf, uart_frame_err,
             nvs_writes, nvs_max_write_us);

    s_last_health_log_us = now_us;
    s_last_logged_err_sum = err_sum;
}

#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
static bool s_ota_confirmed = false;

static void bridge_ota_maybe_confirm(void)
{
    if (s_ota_confirmed) {
        return;
    }
    bool ready = tud_mounted();
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    ready = ready && zigbee_ncp_is_ready();
#endif
    if (!ready) {
        return;
    }
    esp_err_t ota_err = esp_ota_mark_app_valid_cancel_rollback();
    if (ota_err == ESP_OK) {
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        const char *ncp_suffix = ", Zigbee NCP ready";
#else
        const char *ncp_suffix = "";
#endif
        ESP_LOGI(TAG, "OTA image confirmed valid (USB mounted%s)", ncp_suffix);
        s_ota_confirmed = true;
    } else {
        ESP_LOGW(TAG, "esp_ota_mark_app_valid_cancel_rollback failed: %s (will retry)",
                 esp_err_to_name(ota_err));
#ifndef ESP32S3_HOST_TEST
        const esp_partition_t *running = esp_ota_get_running_partition();
        esp_ota_img_states_t ota_state = ESP_OTA_IMG_UNDEFINED;
        if ((running != NULL) &&
            (esp_ota_get_state_partition(running, &ota_state) == ESP_OK) &&
            (ota_state != ESP_OTA_IMG_PENDING_VERIFY)) {
            s_ota_confirmed = true;
        }
#endif
    }
}
#endif

static void bootloader_reset_task(void *arg)
{
    (void)arg;
    ctrl_action_msg_t msg = {0};

    while (1) {
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
        bridge_ota_maybe_confirm();
        TickType_t poll_ms = s_ota_confirmed ? BRIDGE_HEALTH_POLL_MS : BRIDGE_OTA_CONFIRM_POLL_MS;
#else
        TickType_t poll_ms = BRIDGE_HEALTH_POLL_MS;
#endif
        if (xQueueReceive(s_ctrl_action_queue, &msg, pdMS_TO_TICKS(poll_ms)) != pdTRUE) {
            bridge_health_maybe_log();
            continue;
        }

        switch (msg.action) {
            case CTRL_ACTION_ESP_BOOTLOADER:
                atomic_store_explicit(&s_shutting_down, true, memory_order_release);
                /* Wait for active usb_tx loops to exit cleanly and USB ACK to finish */
                vTaskDelay(pdMS_TO_TICKS(50));

                ESP_LOGW(TAG, "Uninstalling TinyUSB driver");
                tinyusb_driver_uninstall();

                vTaskDelay(pdMS_TO_TICKS(150));

                ESP_LOGW(TAG, "Triggering ESP32-S3 ROM USB Download Bootloader");
                REG_WRITE(RTC_CNTL_OPTION1_REG, RTC_CNTL_FORCE_DOWNLOAD_BOOT);
                esp_restart();
                break;

            case CTRL_ACTION_ESP_REBOOT:
                atomic_store_explicit(&s_shutting_down, true, memory_order_release);
                vTaskDelay(pdMS_TO_TICKS(100));
                ESP_LOGW(TAG, "Rebooting ESP32-S3");
                esp_restart();
                break;

            case CTRL_ACTION_MG24_BOOTLOADER:
                enter_mg24_bootloader();
                break;

            case CTRL_ACTION_MG24_REBOOT:
                reboot_mg24();
                break;

            case CTRL_ACTION_APPLY_UART_CODING:
                set_uart_line_coding(msg.baud, msg.stop_bits, msg.parity, msg.data_bits);
                break;

            default:
                break;
        }
    }
}

#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
void ncp_bridge_notify_usb_tx(void);
void ncp_bridge_notify_uart_tx(void);
void ncp_bridge_maybe_resume_usb_rx(void);

static void ncp_bridge_usb_tx(const uint8_t *data, size_t len)
{
    if (atomic_load_explicit(&s_shutting_down, memory_order_acquire) || (len == 0U)) {
        return;
    }
    /* Push each ZNP frame/batch atomically into RINGBUF_TYPE_NOSPLIT so backpressure
     * drops cleanly at frame boundaries without mid-frame corruption. */
    const size_t max_chunk = (size_t)CONFIG_TINYUSB_CDC_TX_BUFSIZE;
    if (len <= max_chunk) {
        (void)usb_tx_ringbuf_push(TINYUSB_CDC_ACM_1, data, len);
        return;
    }
    size_t offset = 0U;
    while (offset < len) {
        size_t batch_end = offset;
        while (batch_end < len) {
            /* ZNP MT frame: SOF (0xFE) + LEN (1 B) + CMD0 (1 B) + CMD1 (1 B) + PAYLOAD (LEN B) + FCS (1 B) */
            if ((data[batch_end] != 0xFEU) || ((len - batch_end) < 5U)) {
                break;
            }
            size_t frame_len = 5U + (size_t)data[batch_end + 1U];
            if ((len - batch_end) < frame_len) {
                break;
            }
            if ((batch_end > offset) && (((batch_end - offset) + frame_len) > max_chunk)) {
                break;
            }
            if (frame_len > max_chunk) {
                break;
            }
            batch_end += frame_len;
        }
        size_t chunk = (batch_end > offset)
            ? (batch_end - offset)
            : MIN(len - offset, max_chunk);
        if (!usb_tx_ringbuf_push(TINYUSB_CDC_ACM_1, data + offset, chunk)) {
            break;
        }
        offset += chunk;
    }
}

void ncp_bridge_notify_usb_tx(void)
{
    if (!atomic_load_explicit(&s_shutting_down, memory_order_acquire) &&
        (s_usb_tx_handle[TINYUSB_CDC_ACM_1] != NULL)) {
        xTaskNotifyGive(s_usb_tx_handle[TINYUSB_CDC_ACM_1]);
    }
}

static void ncp_bridge_uart_tx(const uint8_t *hdlc_frame, size_t len)
{
    if (atomic_load_explicit(&s_in_boot, memory_order_acquire)) {
        return;
    }
    (void)uart_tx_ringbuf_push(SPINEL_MUX_IID_ZIGBEE, hdlc_frame, len);
}

void ncp_bridge_notify_uart_tx(void)
{
    if (!atomic_load_explicit(&s_in_boot, memory_order_acquire) &&
        (s_uart_tx_handle != NULL)) {
        xTaskNotifyGive(s_uart_tx_handle);
    }
}

void ncp_bridge_maybe_resume_usb_rx(void)
{
    usb_rx_maybe_resume_port(TINYUSB_CDC_ACM_1);
}
#endif

void app_main(void)
{
    spinel_hdlc_decoder_init(&s_cdc_decoders[SPINEL_MUX_IID_THREAD]);
#ifndef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    spinel_hdlc_decoder_init(&s_cdc_decoders[SPINEL_MUX_IID_ZIGBEE]);
#endif
    bridge_ctrl_init(&s_ctrl_fsm, BOARD_UART_DEFAULT_BAUD);
    s_mg24_reboot_pending = false;
    ctrl_fsm_sync_atomics_locked();
    cmd_mode_parser_init(&s_cmd_parser);

    uart_config_t uart_config = {
        .baud_rate = CFG_BAUD_RATE(s_baud_rate_active),
        .data_bits = CFG_DATA_BITS(s_data_bits_active),
        .parity = CFG_PARITY(s_parity_active),
        .stop_bits = CFG_STOP_BITS(s_stop_bits_active),
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_APB,
    };

    QueueHandle_t uart_queue = NULL;
    ESP_ERROR_CHECK(uart_driver_install(
        BOARD_UART_PORT, UART_RX_BUF_SIZE, UART_TX_BUF_SIZE, UART_QUEUE_SIZE, &uart_queue,
        ESP_INTR_FLAG_IRAM
    ));
    ESP_ERROR_CHECK(uart_param_config(BOARD_UART_PORT, &uart_config));
    ESP_ERROR_CHECK(uart_set_rx_full_threshold(BOARD_UART_PORT, 16));
    ESP_ERROR_CHECK(uart_set_rx_timeout(BOARD_UART_PORT, 1));
    ESP_ERROR_CHECK(uart_set_pin(
        BOARD_UART_PORT, BOARD_UART_TXD_PIN, BOARD_UART_RXD_PIN, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE
    ));
    ESP_LOGI(TAG, "init UART%d: %" PRIu32 " %s %s %s",
             BOARD_UART_PORT, s_baud_rate_active,
             STR_DATA_BITS(s_data_bits_active), STR_PARITY(s_parity_active), STR_STOP_BITS(s_stop_bits_active));

    board_mg24_reset_gpio_init();

    s_ctrl_action_queue = xQueueCreate(8, sizeof(ctrl_action_msg_t));
    assert(s_ctrl_action_queue != NULL);

    s_uart_cfg_mutex = xSemaphoreCreateMutex();
    assert(s_uart_cfg_mutex != NULL);

    for (uint8_t i = 0U; i < SPINEL_MUX_NUM_PORTS; i++) {
        s_usb_tx_ringbuf[i] = xRingbufferCreate(USB_TX_FRAME_RINGBUF_SIZE, RINGBUF_TYPE_NOSPLIT);
        assert(s_usb_tx_ringbuf[i] != NULL);

        s_uart_tx_ringbuf[i] = xRingbufferCreate(UART_TX_FRAME_RINGBUF_SIZE, RINGBUF_TYPE_NOSPLIT);
        assert(s_uart_tx_ringbuf[i] != NULL);
    }

    size_t stack_size = 4096;
    if (esp_log_level_get(TAG) >= ESP_LOG_DEBUG) {
        stack_size = 8192;
    }

    /* Core 1: USB RX/TX tasks (co-located with TinyUSB); Core 0: UART RX/TX & control.
     * Create worker tasks BEFORE tinyusb_driver_install(), zigbee_ncp_task_start(),
     * and tusb_cdc_acm_init() so s_usb_rx_handle, s_usb_tx_handle[], and s_uart_tx_handle
     * are published before any producer or CDC callback can notify them. */
    if (xTaskCreatePinnedToCore(
            usb_rx_task, "usb_rx", stack_size, NULL, 5, &s_usb_rx_handle, 1
        ) != pdPASS) {
        ESP_LOGE(TAG, "Failed to create usb_rx task; restarting");
        esp_restart();
    }
    if (xTaskCreatePinnedToCore(
            usb_tx_task, "usb_tx0", stack_size, (void *)(intptr_t)TINYUSB_CDC_ACM_0,
            5, &s_usb_tx_handle[0], 1
        ) != pdPASS) {
        ESP_LOGE(TAG, "Failed to create usb_tx0 task; restarting");
        esp_restart();
    }
    if (xTaskCreatePinnedToCore(
            usb_tx_task, "usb_tx1", stack_size, (void *)(intptr_t)TINYUSB_CDC_ACM_1,
            5, &s_usb_tx_handle[1], 1
        ) != pdPASS) {
        ESP_LOGE(TAG, "Failed to create usb_tx1 task; restarting");
        esp_restart();
    }
    if (xTaskCreatePinnedToCore(
            uart_tx_task, "uart_tx", stack_size, NULL, 5, &s_uart_tx_handle, 0
        ) != pdPASS) {
        ESP_LOGE(TAG, "Failed to create uart_tx task; restarting");
        esp_restart();
    }
    if (xTaskCreatePinnedToCore(
            bootloader_reset_task, "bootloader_reset", 4096, NULL, 2, NULL, 0
        ) != pdPASS) {
        ESP_LOGE(TAG, "Failed to create bootloader_reset task; restarting");
        esp_restart();
    }

    /* Determine MAC address and use it as USB serial number (static so pointers stay valid after app_main returns) */
    uint8_t mac[8] = {0};
    esp_err_t mac_err = esp_efuse_mac_get_default(mac);
    if (mac_err != ESP_OK) {
        ESP_LOGW(TAG, "esp_efuse_mac_get_default() failed (%s); using zeroed USB serial",
                 esp_err_to_name(mac_err));
    }
    static char serial_str[13];
    snprintf(serial_str, sizeof(serial_str), "%02X%02X%02X%02X%02X%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    static const char lang_id[] = {0x09, 0x04};
    static const char *string_descriptor[] = {
        lang_id,                                 /* 0: English (0x0409) */
        /* 1: Manufacturer */
        #ifdef ADAPTER_USB_MANUFACTURER_OVERRIDE
            ADAPTER_USB_MANUFACTURER_OVERRIDE,
        #else
            CONFIG_TINYUSB_DESC_MANUFACTURER_STRING,
        #endif
        /* 2: Product */
        #ifdef ADAPTER_USB_PRODUCT_OVERRIDE
            ADAPTER_USB_PRODUCT_OVERRIDE,
        #else
            CONFIG_TINYUSB_DESC_PRODUCT_STRING,
        #endif
        serial_str,                              /* 3: Serial number */
        #if CONFIG_TINYUSB_CDC_ENABLED
            /* 4: CDC Interface */
            #ifdef ADAPTER_USB_CDC_STRING_OVERRIDE
                ADAPTER_USB_CDC_STRING_OVERRIDE,
            #else
                CONFIG_TINYUSB_DESC_CDC_STRING,
            #endif
        #else
            "",
        #endif
        #if CONFIG_TINYUSB_MSC_ENABLED
            CONFIG_TINYUSB_DESC_MSC_STRING,      /* 5: MSC Interface */
        #else
            "",
        #endif
        NULL
    };

    tinyusb_config_t tusb_cfg = {
        .device_descriptor = NULL,
        .string_descriptor = string_descriptor,
        .string_descriptor_count = 6,
        .external_phy = false
    };
    ESP_ERROR_CHECK(tinyusb_driver_install(&tusb_cfg));

#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    /* Start onboard Zigbee NCP before tusb_cdc_acm_init() so RX ringbuffers
     * and task handle exist before any TinyUSB CDC callbacks can fire. */
    ESP_ERROR_CHECK(zigbee_ncp_task_start(ncp_bridge_usb_tx, ncp_bridge_uart_tx));
#endif

    /* Initialize both CDC-ACM ports (CDC 0 = Thread IID 0, CDC 1 = Zigbee IID 1) */
    for (int port = 0; port < (int)SPINEL_MUX_NUM_PORTS; port++) {
        tinyusb_config_cdcacm_t acm_cfg = {
            .usb_dev = TINYUSB_USBDEV_0,
            .cdc_port = (tinyusb_cdcacm_itf_t)port,
            .rx_unread_buf_sz = USB_RX_BUF_SIZE,
            .callback_rx = &tinyusb_cdc_rx_callback,
            .callback_rx_wanted_char = NULL,
            .callback_line_state_changed = &tinyusb_cdc_line_state_changed_callback,
            .callback_line_coding_changed = &tinyusb_cdc_line_coding_changed_callback
        };
        ESP_ERROR_CHECK(tusb_cdc_acm_init(&acm_cfg));
    }

    uart_flush_input(BOARD_UART_PORT);
    if (xTaskCreatePinnedToCore(
            uart_rx_task, "uart_rx", stack_size, (void *)uart_queue, 6, NULL, 0
        ) != pdPASS) {
        ESP_LOGE(TAG, "Failed to create uart_rx task; restarting");
        esp_restart();
    }

#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    ESP_LOGI(TAG, "ZBT-2 Dual-CDC MultiPAN bridge initialized (CDC0=Thread IID0, CDC1=Onboard Zigbee ZNP NCP -> IID1)");
#else
    ESP_LOGI(TAG, "ZBT-2 Dual-CDC MultiPAN bridge initialized (CDC0=Thread IID0, CDC1=Zigbee IID1)");
#endif
}

#ifdef ESP32S3_HOST_TEST
/* Host-only test seams (never compiled into ESP-IDF firmware) */
void bridge_test_reset_state(
    RingbufHandle_t usb_tx_rb0,
    RingbufHandle_t usb_tx_rb1,
    RingbufHandle_t uart_tx_rb0,
    RingbufHandle_t uart_tx_rb1,
    QueueHandle_t ctrl_q,
    TaskHandle_t usb_tx_h0,
    TaskHandle_t usb_tx_h1,
    TaskHandle_t usb_rx_h,
    TaskHandle_t uart_tx_h);
const bridge_ctrl_fsm_t *bridge_test_get_fsm(void);
bool bridge_test_get_in_boot(void);
bool bridge_test_get_cmd_mode(void);
void bridge_test_set_in_boot(bool in_boot);
void bridge_test_line_coding_cb(int itf, uint32_t bit_rate, uint8_t stop_bits, uint8_t parity, uint8_t data_bits);
void bridge_test_line_state_cb(int itf, bool dtr, bool rts);
void bridge_test_handle_cmd_mode_rx(const uint8_t *rx_buf, size_t rx_size);
void bridge_test_enter_mg24_bootloader(void);
void bridge_test_reboot_mg24(void);
void bridge_test_ota_maybe_confirm(void);
bool bridge_test_ota_is_confirmed(void);
void bridge_test_ncp_usb_tx(const uint8_t *data, size_t len);
void bridge_test_ncp_uart_tx(const uint8_t *hdlc_frame, size_t len);
bool bridge_test_uart_tx_drain_once(size_t *thread_byte_budget);
void bridge_test_uart_tx_enqueue_frame(uint8_t port_iid, const uint8_t *data, size_t len);
void bridge_test_set_pending_reset_stack(uint8_t port_iid, bool pending);
void bridge_test_set_pending_host_reset(uint8_t port_iid, uint16_t packed);
void bridge_test_set_pending_soft_reset_hdr(uint8_t port_iid, uint8_t hdr);
uint32_t bridge_test_get_usb_tx_drops(uint8_t port_iid);
void bridge_test_set_health_counters(uint32_t usb0, uint32_t usb1, uint32_t uart_tx, uint32_t uart_rx_ovf);
void bridge_test_set_uart_frame_err(uint32_t uart_frame_err);
void bridge_test_on_uart_rx_frame(uint8_t *frame, size_t len);
void bridge_test_set_shutting_down(bool shutting_down);
int bridge_test_ctrl_action_code_mg24_bootloader(void);
int bridge_test_ctrl_action_code_mg24_reboot(void);
size_t bridge_test_ctrl_action_msg_size(void);

void bridge_test_reset_state(
    RingbufHandle_t usb_tx_rb0,
    RingbufHandle_t usb_tx_rb1,
    RingbufHandle_t uart_tx_rb0,
    RingbufHandle_t uart_tx_rb1,
    QueueHandle_t ctrl_q,
    TaskHandle_t usb_tx_h0,
    TaskHandle_t usb_tx_h1,
    TaskHandle_t usb_rx_h,
    TaskHandle_t uart_tx_h)
{
    s_baud_rate_active = BOARD_UART_DEFAULT_BAUD;
    s_stop_bits_active = 0U;
    s_parity_active = 0U;
    s_data_bits_active = 8U;

    bridge_ctrl_init(&s_ctrl_fsm, BOARD_UART_DEFAULT_BAUD);
    s_mg24_reboot_pending = false;
    cmd_mode_parser_init(&s_cmd_parser);
    spinel_hdlc_decoder_init(&s_cdc_decoders[0]);
#ifndef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    spinel_hdlc_decoder_init(&s_cdc_decoders[1]);
#endif
    ctrl_fsm_sync_atomics_locked();
    atomic_store_explicit(&s_reset_uart_decoder, false, memory_order_release);
    atomic_store_explicit(&s_reset_cmd_parser, false, memory_order_release);
    atomic_store_explicit(&s_shutting_down, false, memory_order_release);
    for (uint8_t i = 0U; i < SPINEL_MUX_NUM_PORTS; i++) {
        atomic_store_explicit(&s_reset_cdc_decoder[i], false, memory_order_release);
        atomic_store_explicit(&s_cdc_rx_paused[i], false, memory_order_release);
        atomic_store_explicit(&s_pending_reset_stack[i], false, memory_order_release);
        atomic_store_explicit(&s_uart_tx_flush_req[i], false, memory_order_release);
        atomic_store_explicit(&s_pending_soft_reset_hdr[i], 0U, memory_order_release);
        atomic_store_explicit(&s_pending_host_reset[i], 0U, memory_order_release);
        atomic_store_explicit(&s_usb_tx_flush_req[i], false, memory_order_release);
        atomic_store_explicit(&s_health_usb_tx_drops[i], 0U, memory_order_relaxed);
    }
    atomic_store_explicit(&s_health_uart_tx_drops, 0U, memory_order_relaxed);
    atomic_store_explicit(&s_health_uart_rx_ovf, 0U, memory_order_relaxed);
    atomic_store_explicit(&s_health_uart_frame_err, 0U, memory_order_relaxed);
    s_mg24_probe.tid = 0x0FU;
    s_mg24_probe.next_tid = 0x0FU;
    s_mg24_probe.prop = 0U;
    s_mg24_probe.rx_len = 0U;
    atomic_store_explicit(&s_mg24_probe.state, MG24_PROBE_STATE_IDLE, memory_order_release);

    s_usb_tx_ringbuf[0] = usb_tx_rb0;
    s_usb_tx_ringbuf[1] = usb_tx_rb1;
    s_uart_tx_ringbuf[0] = uart_tx_rb0;
    s_uart_tx_ringbuf[1] = uart_tx_rb1;
    s_ctrl_action_queue = ctrl_q;
    s_uart_cfg_mutex = NULL;
    s_usb_tx_handle[0] = usb_tx_h0;
    s_usb_tx_handle[1] = usb_tx_h1;
    s_usb_rx_handle = usb_rx_h;
    s_uart_tx_handle = uart_tx_h;
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    s_ota_confirmed = false;
#endif
}

const bridge_ctrl_fsm_t *bridge_test_get_fsm(void) { return &s_ctrl_fsm; }
bool bridge_test_get_in_boot(void) { return atomic_load_explicit(&s_in_boot, memory_order_acquire); }
bool bridge_test_get_cmd_mode(void) { return atomic_load_explicit(&s_cmd_mode_enabled, memory_order_acquire); }

void bridge_test_set_in_boot(bool in_boot)
{
    s_ctrl_fsm.in_boot = in_boot;
    ctrl_fsm_sync_atomics_locked();
}

void bridge_test_line_coding_cb(int itf, uint32_t bit_rate, uint8_t stop_bits, uint8_t parity, uint8_t data_bits)
{
    cdc_line_coding_t coding = {
        .bit_rate = bit_rate,
        .stop_bits = stop_bits,
        .parity = parity,
        .data_bits = data_bits,
    };
    cdcacm_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.line_coding_changed_data.p_line_coding = &coding;
    tinyusb_cdc_line_coding_changed_callback(itf, &ev);
}

void bridge_test_line_state_cb(int itf, bool dtr, bool rts)
{
    cdcacm_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.line_state_changed_data.dtr = dtr ? 1 : 0;
    ev.line_state_changed_data.rts = rts ? 1 : 0;
    tinyusb_cdc_line_state_changed_callback(itf, &ev);
}

void bridge_test_handle_cmd_mode_rx(const uint8_t *rx_buf, size_t rx_size)
{
    handle_cmd_mode_rx(rx_buf, rx_size);
}

void bridge_test_enter_mg24_bootloader(void) { enter_mg24_bootloader(); }
void bridge_test_reboot_mg24(void) { reboot_mg24(); }

void bridge_test_ota_maybe_confirm(void)
{
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    bridge_ota_maybe_confirm();
#endif
}

bool bridge_test_ota_is_confirmed(void)
{
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    return s_ota_confirmed;
#else
    return false;
#endif
}

void bridge_test_ncp_usb_tx(const uint8_t *data, size_t len)
{
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    ncp_bridge_usb_tx(data, len);
#else
    (void)data; (void)len;
#endif
}

void bridge_test_ncp_uart_tx(const uint8_t *hdlc_frame, size_t len)
{
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
    ncp_bridge_uart_tx(hdlc_frame, len);
#else
    (void)hdlc_frame; (void)len;
#endif
}

bool bridge_test_uart_tx_drain_once(size_t *thread_byte_budget)
{
    return uart_tx_drain_once(thread_byte_budget);
}

void bridge_test_uart_tx_enqueue_frame(uint8_t port_iid, const uint8_t *data, size_t len)
{
    uart_tx_enqueue_frame(port_iid, data, len);
}

void bridge_test_set_pending_reset_stack(uint8_t port_iid, bool pending)
{
    if (port_iid < SPINEL_MUX_NUM_PORTS) {
        atomic_store_explicit(&s_pending_reset_stack[port_iid], pending, memory_order_release);
    }
}

void bridge_test_set_pending_host_reset(uint8_t port_iid, uint16_t packed)
{
    if (port_iid < SPINEL_MUX_NUM_PORTS) {
        atomic_store_explicit(&s_pending_host_reset[port_iid], packed, memory_order_release);
    }
}

void bridge_test_set_pending_soft_reset_hdr(uint8_t port_iid, uint8_t hdr)
{
    if (port_iid < SPINEL_MUX_NUM_PORTS) {
        atomic_store_explicit(&s_pending_soft_reset_hdr[port_iid], hdr, memory_order_release);
    }
}

uint32_t bridge_test_get_usb_tx_drops(uint8_t port_iid)
{
    if (port_iid >= SPINEL_MUX_NUM_PORTS) {
        return 0U;
    }
    return atomic_load_explicit(&s_health_usb_tx_drops[port_iid], memory_order_relaxed);
}

void bridge_test_set_health_counters(uint32_t usb0, uint32_t usb1, uint32_t uart_tx, uint32_t uart_rx_ovf)
{
    atomic_store_explicit(&s_health_usb_tx_drops[0], usb0, memory_order_relaxed);
    atomic_store_explicit(&s_health_usb_tx_drops[1], usb1, memory_order_relaxed);
    atomic_store_explicit(&s_health_uart_tx_drops, uart_tx, memory_order_relaxed);
    atomic_store_explicit(&s_health_uart_rx_ovf, uart_rx_ovf, memory_order_relaxed);
}

void bridge_test_set_uart_frame_err(uint32_t uart_frame_err)
{
    atomic_store_explicit(&s_health_uart_frame_err, uart_frame_err, memory_order_relaxed);
}

void bridge_test_on_uart_rx_frame(uint8_t *frame, size_t len)
{
    static uint8_t enc_buf[SPINEL_HDLC_MAX_ENCODED];
    uart_rx_frame_ctx_t ctx = {
        .encoded_frame = enc_buf,
        .encoded_cap = sizeof(enc_buf),
        .notify_mask = 0U,
#ifdef CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP
        .notify_ncp = false,
#endif
    };
    on_uart_rx_frame(frame, len, &ctx);
}

void bridge_test_set_shutting_down(bool shutting_down)
{
    atomic_store_explicit(&s_shutting_down, shutting_down, memory_order_release);
}

int bridge_test_ctrl_action_code_mg24_bootloader(void) { return (int)CTRL_ACTION_MG24_BOOTLOADER; }
int bridge_test_ctrl_action_code_mg24_reboot(void) { return (int)CTRL_ACTION_MG24_REBOOT; }
size_t bridge_test_ctrl_action_msg_size(void) { return sizeof(ctrl_action_msg_t); }
#endif /* ESP32S3_HOST_TEST */
