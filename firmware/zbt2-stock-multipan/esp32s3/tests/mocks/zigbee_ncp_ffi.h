/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef ZIGBEE_NCP_FFI_H
#define ZIGBEE_NCP_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Hermetic host-test mock header matching the exact C ABI declarations of
 * `zigbee-host/crates/zigbee-ncp/include/zigbee_ncp_ffi.h` (and
 * `prebuilt/include/zigbee_ncp_ffi.h`).
 */
typedef struct ZigbeeNcpHandle ZigbeeNcpHandle;

typedef void (*zigbee_ncp_tx_fn)(const uint8_t *data, size_t len, void *ctx);

typedef struct zigbee_ncp_nv_vtable {
    void *ctx;

    int32_t (*get)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id,
        uint8_t *out_buf,
        size_t buf_cap);

    int32_t (*set)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id,
        const uint8_t *data,
        size_t len);

    int32_t (*del)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id);

    int32_t (*len)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id);
} zigbee_ncp_nv_vtable_t;

ZigbeeNcpHandle *zigbee_ncp_create(
    uint64_t coordinator_ieee,
    const uint8_t tclk_seed_32[32],
    zigbee_ncp_nv_vtable_t nv,
    zigbee_ncp_tx_fn znp_tx_cb,
    void *znp_tx_ctx,
    zigbee_ncp_tx_fn spinel_tx_cb,
    void *spinel_tx_ctx);

void zigbee_ncp_destroy(ZigbeeNcpHandle *handle);

void zigbee_ncp_feed_znp_bytes(
    ZigbeeNcpHandle *handle,
    const uint8_t *data,
    size_t len,
    uint64_t now_us);

void zigbee_ncp_feed_spinel_frame(
    ZigbeeNcpHandle *handle,
    const uint8_t *frame,
    size_t len,
    uint64_t now_us);

void zigbee_ncp_tick(ZigbeeNcpHandle *handle, uint64_t now_us);

void zigbee_ncp_on_host_disconnect(ZigbeeNcpHandle *handle);

void zigbee_ncp_set_ot_stream_raw_meta(ZigbeeNcpHandle *handle, bool enabled);

void zigbee_ncp_set_znp_tx_batching(ZigbeeNcpHandle *handle, bool enabled);

#ifdef ZIGBEE_NCP_ESP32S3_HW_AES
extern void esp32s3_hw_aes128_ecb_encrypt(
    const uint8_t key[16],
    const uint8_t input[16],
    uint8_t output[16]);

extern void esp32s3_hw_aes128_ecb_encrypt_blocks(
    const uint8_t key[16],
    const uint8_t *in_blocks,
    uint8_t *out_blocks,
    size_t num_blocks);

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
#endif /* ZIGBEE_NCP_ESP32S3_HW_AES */

#ifdef __cplusplus
}
#endif

#endif /* ZIGBEE_NCP_FFI_H */
