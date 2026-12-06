/*
 * C ABI header for the onboard Rust `zigbee-ncp` static library (`libzigbee_ncp.a`).
 *
 * Exposes a 6-function FFI bridging Z-Stack 3.x.0 ZNP (on Host CDC 1) and
 * Spinel IID 1 (to the MG24 Multi-IID RCP) with ESP-IDF NVS persistence.
 */

#ifndef ZIGBEE_NCP_FFI_H
#define ZIGBEE_NCP_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ZigbeeNcpHandle ZigbeeNcpHandle;

/*
 * NV storage callbacks.
 *
 * - read:   returns number of bytes read (>= 0) on success, -1 if not found,
 *           or < -1 on I/O / buffer error.
 * - write:  returns 0 on success, < 0 on error.
 * - del:    returns 0 on success (including if already absent), < 0 on error.
 */
typedef int32_t (*zigbee_ncp_nv_read_fn)(
    void *ctx,
    uint8_t sys_id,
    uint16_t item_id,
    uint16_t sub_id,
    uint8_t *out_buf,
    size_t out_cap
);

typedef int32_t (*zigbee_ncp_nv_write_fn)(
    void *ctx,
    uint8_t sys_id,
    uint16_t item_id,
    uint16_t sub_id,
    const uint8_t *data,
    size_t len
);

typedef int32_t (*zigbee_ncp_nv_delete_fn)(
    void *ctx,
    uint8_t sys_id,
    uint16_t item_id,
    uint16_t sub_id
);

typedef struct {
    void *ctx;
    zigbee_ncp_nv_read_fn read;
    zigbee_ncp_nv_write_fn write;
    zigbee_ncp_nv_delete_fn del;
} zigbee_ncp_nv_vtable_t;

typedef void (*zigbee_ncp_tx_fn)(void *ctx, const uint8_t *data, size_t len);

ZigbeeNcpHandle *zigbee_ncp_create(
    uint64_t coordinator_ieee,
    const uint8_t tclk_seed_32[32],
    zigbee_ncp_nv_vtable_t nv,
    zigbee_ncp_tx_fn znp_tx_cb,
    void *znp_tx_ctx,
    zigbee_ncp_tx_fn spinel_tx_cb,
    void *spinel_tx_ctx
);

void zigbee_ncp_destroy(ZigbeeNcpHandle *handle);

void zigbee_ncp_feed_znp_bytes(
    ZigbeeNcpHandle *handle,
    const uint8_t *data,
    size_t len,
    uint64_t now_us
);

void zigbee_ncp_feed_spinel_frame(
    ZigbeeNcpHandle *handle,
    const uint8_t *frame,
    size_t len,
    uint64_t now_us
);

void zigbee_ncp_tick(ZigbeeNcpHandle *handle, uint64_t now_us);

void zigbee_ncp_on_host_disconnect(ZigbeeNcpHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* ZIGBEE_NCP_FFI_H */
