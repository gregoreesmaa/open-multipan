/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * FreeRTOS task wrapper for the onboard Rust Zigbee 3.0 ZNP NCP.
 *
 * Compiled only when CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP is enabled.
 */

#ifndef ZIGBEE_NCP_TASK_H
#define ZIGBEE_NCP_TASK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Outbound transport callbacks provided by usb_uart_bridge_main.c */
typedef void (*zigbee_ncp_usb_tx_fn)(const uint8_t *data, size_t len);
typedef void (*zigbee_ncp_uart_tx_fn)(const uint8_t *hdlc_frame, size_t len);

/*
 * Initialize NVS ("znp_nv"), allocate RX ringbuffers, derive coordinator IEEE
 * address and persistent TCLK seed, and spawn the `zigbee_ncp` FreeRTOS task
 * (Core 0, priority 4, 16 KB stack).
 */
esp_err_t zigbee_ncp_task_start(
    zigbee_ncp_usb_tx_fn usb_tx_fn,
    zigbee_ncp_uart_tx_fn uart_tx_fn
);

/* Enqueue raw ZNP bytes received from Host CDC 1 (push-only + explicit notify for batching). */
bool zigbee_ncp_push_znp_rx(const uint8_t *data, size_t len);
void zigbee_ncp_enqueue_znp_rx(const uint8_t *data, size_t len);

/* Enqueue a decoded Spinel frame from MG24 IID 1 (with IID 1 header bits preserved). */
bool zigbee_ncp_push_spinel_rx(const uint8_t *frame, size_t len);
void zigbee_ncp_enqueue_spinel_rx(const uint8_t *frame, size_t len);

/* Wake the zigbee_ncp task once after batch-pushing ZNP or Spinel RX items. */
void zigbee_ncp_notify_rx(void);

/* Notify the onboard NCP that Host CDC 1 disconnected (DTR fell / USB unmount). */
void zigbee_ncp_notify_host_disconnect(void);

/* Gate periodic zigbee_ncp_tick() while the MG24 is in Gecko Bootloader mode. */
void zigbee_ncp_set_mg24_bootloader(bool in_boot);

/* Return true once zigbee_ncp_create() succeeded and the NCP task is ready. */
bool zigbee_ncp_is_ready(void);

#ifdef __cplusplus
}
#endif

#endif /* ZIGBEE_NCP_TASK_H */
