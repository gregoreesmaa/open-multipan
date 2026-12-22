/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Thin host-test mock declarations for ESP-IDF v5.4.1 / FreeRTOS / TinyUSB.
 * Strict ISO C99 (-Wall -Wextra -Werror -Wpedantic).
 */

#ifndef ESP32S3_MOCK_ESP_IDF_H
#define ESP32S3_MOCK_ESP_IDF_H

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Default Kconfig values matching ZBT-2 sdkconfig.defaults + sdkconfig.ncp.defaults */
#ifndef CONFIG_BOARD_UART_TXD_PIN
#define CONFIG_BOARD_UART_TXD_PIN               14
#endif
#ifndef CONFIG_BOARD_UART_RXD_PIN
#define CONFIG_BOARD_UART_RXD_PIN               13
#endif
#ifndef CONFIG_BOARD_MG24_RESET_PIN
#define CONFIG_BOARD_MG24_RESET_PIN             4
#endif
#ifndef CONFIG_BOARD_MG24_BTL_PIN
#define CONFIG_BOARD_MG24_BTL_PIN               10
#endif
#ifndef CONFIG_BOARD_UART_DEFAULT_BAUD_RATE
#define CONFIG_BOARD_UART_DEFAULT_BAUD_RATE     460800
#endif
#ifndef CONFIG_BOARD_UART_BOOTLOADER_BAUD_RATE
#define CONFIG_BOARD_UART_BOOTLOADER_BAUD_RATE  115200
#endif
#ifndef CONFIG_UART_RX_BUF_SIZE
#define CONFIG_UART_RX_BUF_SIZE                 8192
#endif
#ifndef CONFIG_UART_TX_BUF_SIZE
#define CONFIG_UART_TX_BUF_SIZE                 4096
#endif
#ifndef CONFIG_USB_RX_BUF_SIZE
#define CONFIG_USB_RX_BUF_SIZE                  2048
#endif
#ifndef CONFIG_USB_TX_BUF_SIZE
#define CONFIG_USB_TX_BUF_SIZE                  2048
#endif
#ifndef CONFIG_TINYUSB_CDC_TX_BUFSIZE
#define CONFIG_TINYUSB_CDC_TX_BUFSIZE           2048
#endif
#ifndef CONFIG_TINYUSB_CDC_ENABLED
#define CONFIG_TINYUSB_CDC_ENABLED              1
#endif
#ifndef CONFIG_TINYUSB_MSC_ENABLED
#define CONFIG_TINYUSB_MSC_ENABLED              0
#endif
#ifndef CONFIG_TINYUSB_DESC_MANUFACTURER_STRING
#define CONFIG_TINYUSB_DESC_MANUFACTURER_STRING "Open-MultiPAN"
#endif
#ifndef CONFIG_TINYUSB_DESC_PRODUCT_STRING
#define CONFIG_TINYUSB_DESC_PRODUCT_STRING      "ZBT-2 Open-MultiPAN"
#endif
#ifndef CONFIG_TINYUSB_DESC_CDC_STRING
#define CONFIG_TINYUSB_DESC_CDC_STRING          "Open-MultiPAN ZBT-2"
#endif

/* esp_attr.h */
#ifndef IRAM_ATTR
#define IRAM_ATTR
#endif
#ifndef DRAM_ATTR
#define DRAM_ATTR
#endif

/* esp_err.h */
typedef int esp_err_t;
#define ESP_OK                          0
#define ESP_FAIL                        (-1)
#define ESP_ERR_NO_MEM                  0x101
#define ESP_ERR_NVS_NOT_FOUND           0x1102
#define ESP_ERR_NVS_INVALID_HANDLE      0x1105
#define ESP_ERR_NVS_INVALID_LENGTH      0x1106
#define ESP_ERR_NVS_NO_FREE_PAGES       0x110D
#define ESP_ERR_NVS_NEW_VERSION_FOUND   0x1110

const char *esp_err_to_name(esp_err_t code);
#define ESP_ERROR_CHECK(x) do { esp_err_t _rc = (x); (void)_rc; } while (0)

/* FreeRTOS */
typedef int BaseType_t;
typedef unsigned int UBaseType_t;
typedef uint32_t TickType_t;
typedef uint8_t StackType_t;
typedef void *TaskHandle_t;
typedef void *QueueHandle_t;
typedef void *SemaphoreHandle_t;
typedef void *RingbufHandle_t;
typedef void (*TaskFunction_t)(void *);

#define pdFALSE         0
#define pdTRUE          1
#define pdPASS          1
#define portMAX_DELAY   ((TickType_t)0xFFFFFFFFUL)
#define pdMS_TO_TICKS(ms) ((TickType_t)(ms))

typedef int portMUX_TYPE;
#define portMUX_INITIALIZER_UNLOCKED 0
#define portENTER_CRITICAL(mux) do { (void)(mux); } while (0)
#define portEXIT_CRITICAL(mux)  do { (void)(mux); } while (0)

typedef enum {
    eSetBits = 1
} eNotifyAction;

typedef enum {
    RINGBUF_TYPE_NOSPLIT = 0,
    RINGBUF_TYPE_ALLOWSPLIT = 1,
    RINGBUF_TYPE_BYTEBUF = 2
} RingbufferType_t;

RingbufHandle_t xRingbufferCreate(size_t buf_size, RingbufferType_t type);
BaseType_t xRingbufferSend(RingbufHandle_t rb, const void *item, size_t item_size, TickType_t ticks);
void *xRingbufferReceive(RingbufHandle_t rb, size_t *item_size, TickType_t ticks);
void *xRingbufferReceiveUpTo(RingbufHandle_t rb, size_t *item_size, TickType_t ticks, size_t max_size);
void vRingbufferReturnItem(RingbufHandle_t rb, void *item);
size_t xRingbufferGetCurFreeSize(RingbufHandle_t rb);

QueueHandle_t xQueueCreate(UBaseType_t length, UBaseType_t item_size);
BaseType_t xQueueSend(QueueHandle_t q, const void *item, TickType_t ticks);
BaseType_t xQueueReceive(QueueHandle_t q, void *buf, TickType_t ticks);
BaseType_t xQueueReset(QueueHandle_t q);

SemaphoreHandle_t xSemaphoreCreateMutex(void);
BaseType_t xSemaphoreTake(SemaphoreHandle_t sem, TickType_t ticks);
BaseType_t xSemaphoreGive(SemaphoreHandle_t sem);

BaseType_t xTaskNotifyGive(TaskHandle_t task);
BaseType_t xTaskNotify(TaskHandle_t task, uint32_t value, eNotifyAction action);
BaseType_t xTaskNotifyWait(uint32_t clear_entry, uint32_t clear_exit, uint32_t *notify_val, TickType_t ticks);
uint32_t ulTaskNotifyTake(BaseType_t clear_on_exit, TickType_t ticks);
TickType_t xTaskGetTickCount(void);
TaskHandle_t xTaskGetCurrentTaskHandle(void);
UBaseType_t uxTaskGetStackHighWaterMark(TaskHandle_t task);
BaseType_t xTaskCreatePinnedToCore(
    TaskFunction_t fn, const char *name, uint32_t stack, void *param,
    UBaseType_t prio, TaskHandle_t *created, BaseType_t core);
void vTaskDelay(TickType_t ticks);

/* driver/gpio.h */
#define GPIO_INTR_DISABLE   0
#define GPIO_MODE_OUTPUT    2
#define GPIO_MODE_OUTPUT_OD 6
#define GPIO_PULLDOWN_DISABLE 0
#define GPIO_PULLUP_DISABLE   0
#define GPIO_PULLUP_ENABLE    1

typedef struct {
    uint64_t pin_bit_mask;
    int mode;
    int pull_up_en;
    int pull_down_en;
    int intr_type;
} gpio_config_t;

esp_err_t gpio_set_level(int gpio_num, uint32_t level);
esp_err_t gpio_config(const gpio_config_t *cfg);

/* driver/uart.h */
#define UART_NUM_1               1
#define UART_STOP_BITS_1         1
#define UART_STOP_BITS_1_5       2
#define UART_STOP_BITS_2         3
#define UART_PARITY_DISABLE      0
#define UART_PARITY_EVEN         2
#define UART_PARITY_ODD          3
#define UART_DATA_5_BITS         0
#define UART_DATA_6_BITS         1
#define UART_DATA_7_BITS         2
#define UART_DATA_8_BITS         3
#define UART_HW_FLOWCTRL_DISABLE 0
#define UART_SCLK_APB            0
#define UART_PIN_NO_CHANGE       (-1)
#define ESP_INTR_FLAG_IRAM       (1 << 10)

typedef struct {
    int baud_rate;
    int data_bits;
    int parity;
    int stop_bits;
    int flow_ctrl;
    int source_clk;
} uart_config_t;

typedef enum {
    UART_DATA = 0,
    UART_FIFO_OVF = 1,
    UART_BUFFER_FULL = 2,
    UART_FRAME_ERR = 3
} uart_event_type_t;

typedef struct {
    uart_event_type_t type;
    size_t size;
} uart_event_t;

esp_err_t uart_driver_install(int port, int rx_sz, int tx_sz, int q_sz, QueueHandle_t *q, int intr_flags);
esp_err_t uart_param_config(int port, const uart_config_t *cfg);
esp_err_t uart_set_rx_full_threshold(int port, int threshold);
esp_err_t uart_set_rx_timeout(int port, uint8_t tout);
esp_err_t uart_set_pin(int port, int tx, int rx, int rts, int cts);
esp_err_t uart_wait_tx_done(int port, TickType_t ticks);
esp_err_t uart_set_baudrate(int port, uint32_t baud);
esp_err_t uart_set_stop_bits(int port, int stop_bits);
esp_err_t uart_set_parity(int port, int parity);
esp_err_t uart_set_word_length(int port, int data_bits);
esp_err_t uart_flush_input(int port);
int uart_read_bytes(int port, void *buf, uint32_t len, TickType_t ticks);
int uart_write_bytes(int port, const void *src, size_t size);

/* esp_app_desc.h */
typedef struct {
    const char *version;
} esp_app_desc_t;
const esp_app_desc_t *esp_app_get_description(void);

/* esp_log.h */
#define ESP_LOG_NONE    0
#define ESP_LOG_ERROR   1
#define ESP_LOG_WARN    2
#define ESP_LOG_INFO    3
#define ESP_LOG_DEBUG   4
#define ESP_LOG_VERBOSE 5

#define ESP_LOGE(tag, ...) do { (void)(tag); if (0) { (void)printf(__VA_ARGS__); } } while (0)
#define ESP_LOGW(tag, ...) do { (void)(tag); if (0) { (void)printf(__VA_ARGS__); } } while (0)
#define ESP_LOGI(tag, ...) do { (void)(tag); if (0) { (void)printf(__VA_ARGS__); } } while (0)
#define ESP_LOGD(tag, ...) do { (void)(tag); if (0) { (void)printf(__VA_ARGS__); } } while (0)
#define ESP_LOGV(tag, ...) do { (void)(tag); if (0) { (void)printf(__VA_ARGS__); } } while (0)
#define ESP_LOG_BUFFER_HEXDUMP(tag, buf, len, lvl) \
    do { (void)(tag); (void)(buf); (void)(len); (void)(lvl); } while (0)
int esp_log_level_get(const char *tag);

/* esp_mac.h, esp_ota_ops.h, esp_system.h, esp_task_wdt.h, esp_timer.h */
esp_err_t esp_efuse_mac_get_default(uint8_t *mac);
esp_err_t esp_ota_mark_app_valid_cancel_rollback(void);
void esp_restart(void);
uint32_t esp_get_minimum_free_heap_size(void);
int esp_reset_reason(void);
esp_err_t esp_task_wdt_add(TaskHandle_t handle);
esp_err_t esp_task_wdt_reset(void);
int64_t esp_timer_get_time(void);

/* soc/rtc_cntl_reg.h */
#define RTC_CNTL_OPTION1_REG        0x6000812CU
#define RTC_CNTL_FORCE_DOWNLOAD_BOOT 0x00000001U
#define REG_WRITE(reg, val) do { (void)(reg); (void)(val); } while (0)

/* TinyUSB */
#define TINYUSB_USBDEV_0 0

typedef enum {
    TINYUSB_CDC_ACM_0 = 0,
    TINYUSB_CDC_ACM_1 = 1
} tinyusb_cdcacm_itf_t;

typedef struct {
    uint32_t bit_rate;
    uint8_t stop_bits;
    uint8_t parity;
    uint8_t data_bits;
} cdc_line_coding_t;

typedef struct {
    struct {
        int dtr;
        int rts;
    } line_state_changed_data;
    struct {
        cdc_line_coding_t *p_line_coding;
    } line_coding_changed_data;
} cdcacm_event_t;

typedef void (*tusb_cdcacm_callback_t)(int itf, cdcacm_event_t *event);

typedef struct {
    const void *device_descriptor;
    const char **string_descriptor;
    int string_descriptor_count;
    bool external_phy;
} tinyusb_config_t;

typedef struct {
    int usb_dev;
    tinyusb_cdcacm_itf_t cdc_port;
    size_t rx_unread_buf_sz;
    tusb_cdcacm_callback_t callback_rx;
    tusb_cdcacm_callback_t callback_rx_wanted_char;
    tusb_cdcacm_callback_t callback_line_state_changed;
    tusb_cdcacm_callback_t callback_line_coding_changed;
} tinyusb_config_cdcacm_t;

esp_err_t tinyusb_driver_install(const tinyusb_config_t *cfg);
esp_err_t tinyusb_driver_uninstall(void);
esp_err_t tusb_cdc_acm_init(const tinyusb_config_cdcacm_t *cfg);
size_t tinyusb_cdcacm_write_queue(tinyusb_cdcacm_itf_t itf, const uint8_t *in_buf, size_t in_size);
bool tud_mounted(void);
uint32_t tud_cdc_n_available(uint8_t itf);
uint32_t tud_cdc_n_read(uint8_t itf, void *buf, uint32_t bufsize);
bool tud_cdc_n_ready(uint8_t itf);
bool tud_cdc_n_write_clear(uint8_t itf);
uint32_t tud_cdc_n_write_available(uint8_t itf);
uint32_t tud_cdc_n_write_flush(uint8_t itf);

/* AES HAL */
#define AES_128_KEY_BYTES 16U
#define ESP_AES_ENCRYPT   1
void esp_aes_acquire_hardware(void);
void esp_aes_release_hardware(void);
uint8_t aes_hal_setkey(const uint8_t *key, uint8_t key_bytes, int mode);
void aes_hal_transform_block(const void *input_block, void *output_block);

/* Random & NVS */
void bootloader_random_enable(void);
void bootloader_random_disable(void);
void esp_fill_random(void *buf, size_t len);

typedef uint32_t nvs_handle_t;
typedef enum {
    NVS_READONLY = 0,
    NVS_READWRITE = 1
} nvs_open_mode_t;

esp_err_t nvs_flash_init(void);
esp_err_t nvs_flash_erase(void);
esp_err_t nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out_handle);
esp_err_t nvs_get_blob(nvs_handle_t handle, const char *key, void *out_value, size_t *length);
esp_err_t nvs_set_blob(nvs_handle_t handle, const char *key, const void *value, size_t length);
esp_err_t nvs_erase_key(nvs_handle_t handle, const char *key);
esp_err_t nvs_commit(nvs_handle_t handle);

#endif /* ESP32S3_MOCK_ESP_IDF_H */
