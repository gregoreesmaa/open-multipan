/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Spinel Multi-IID HDLC-Lite Multiplexer (strict C99, zero heap allocation).
 *
 * Multiplexes two independent host Spinel streams (CDC 0 = Thread IID 0,
 * CDC 1 = Zigbee IID 1) over a single MG24 Multi-IID RCP UART link.
 *
 * Each host daemon (e.g. otbr-agent on CDC 0, zigbee-herdsman zoh on CDC 1)
 * communicates using standard IID 0 Spinel frames. This mux stamps the port's
 * IID on host->RCP frames, isolates Zigbee resets to RESET_STACK, and strips
 * IID bits back to 0 on RCP->host frames after routing by IID.
 */

#ifndef SPINEL_IID_MUX_H
#define SPINEL_IID_MUX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* HDLC-Lite framing constants (RFC 1662 / OpenThread Spinel) */
#define SPINEL_HDLC_FLAG           ((uint8_t)0x7EU)
#define SPINEL_HDLC_ESCAPE         ((uint8_t)0x7DU)
#define SPINEL_HDLC_XON            ((uint8_t)0x11U)
#define SPINEL_HDLC_XOFF           ((uint8_t)0x13U)
#define SPINEL_HDLC_SPECIAL        ((uint8_t)0xF8U)
#define SPINEL_HDLC_ESCAPE_XOR     ((uint8_t)0x20U)

/* CRC-16/CCITT (FCS-16, reversed polynomial 0x8408) */
#define SPINEL_HDLC_CRC_INIT       ((uint16_t)0xFFFFU)
#define SPINEL_HDLC_CRC_GOOD       ((uint16_t)0xF0B8U)
#define SPINEL_HDLC_FCS_SIZE       ((size_t)2U)

/* Maximum decoded Spinel payload size (excluding 2-byte FCS) */
#define SPINEL_HDLC_MAX_FRAME      ((size_t)512U)

/* Worst-case HDLC encoded size: 2 flags + 2 * (MAX_FRAME + 2 FCS bytes) */
#define SPINEL_HDLC_MAX_ENCODED    ((size_t)(2U + 2U * (SPINEL_HDLC_MAX_FRAME + SPINEL_HDLC_FCS_SIZE)))

/* Spinel header and command constants */
#define SPINEL_HEADER_FLG_MASK     ((uint8_t)0xC0U)
#define SPINEL_HEADER_FLG_VALID    ((uint8_t)0x80U)
#define SPINEL_HEADER_IID_MASK     ((uint8_t)0x30U)
#define SPINEL_HEADER_IID_SHIFT    (4U)
#define SPINEL_HEADER_CLEAR_IID    ((uint8_t)0xCFU)

#define SPINEL_CMD_RESET           ((uint8_t)0x01U)
#define SPINEL_RESET_PLATFORM      ((uint8_t)0x01U)
#define SPINEL_RESET_STACK         ((uint8_t)0x02U)
#define SPINEL_RESET_BOOTLOADER    ((uint8_t)0x03U)

/* Vendor SoftResetIid command (packed uint21 0x3C00 -> LEB128 0x80 0x78) */
#define SPINEL_CMD_SOFT_RESET_IID    ((uint32_t)0x3C00U)
#define SPINEL_CMD_SOFT_RESET_IID_B0 ((uint8_t)0x80U)
#define SPINEL_CMD_SOFT_RESET_IID_B1 ((uint8_t)0x78U)

/* Supported CDC ports / Spinel IIDs */
#define SPINEL_MUX_IID_THREAD      ((uint8_t)0U)
#define SPINEL_MUX_IID_ZIGBEE      ((uint8_t)1U)
#define SPINEL_MUX_NUM_PORTS       ((uint8_t)2U)

typedef enum {
    SPINEL_HDLC_STATE_DATA = 0,
    SPINEL_HDLC_STATE_ESCAPE = 1,
    SPINEL_HDLC_STATE_OVERFLOW = 2,
    SPINEL_HDLC_STATE_ABORTED = 3
} spinel_hdlc_state_t;

typedef enum {
    SPINEL_HDLC_RESULT_INCOMPLETE = 0,
    SPINEL_HDLC_RESULT_FRAME_OK = 1,
    SPINEL_HDLC_RESULT_ABORT = 2,
    SPINEL_HDLC_RESULT_FCS_ERROR = 3,
    SPINEL_HDLC_RESULT_OVERFLOW = 4
} spinel_hdlc_result_t;

typedef struct {
    uint8_t buf[SPINEL_HDLC_MAX_FRAME + SPINEL_HDLC_FCS_SIZE];
    size_t len;
    uint16_t fcs;
    spinel_hdlc_state_t state;
    uint32_t frame_count;
    uint32_t abort_count;
    uint32_t fcs_error_count;
    uint32_t overflow_count;
} spinel_hdlc_decoder_t;

/* Compute CRC-16/CCITT (FCS-16) update for one byte. */
uint16_t spinel_hdlc_crc16_update(uint16_t crc, uint8_t byte);

/* Initialize or reset a streaming HDLC-Lite decoder. */
void spinel_hdlc_decoder_init(spinel_hdlc_decoder_t *dec);

/*
 * Feed one byte into the streaming HDLC-Lite decoder.
 *
 * When SPINEL_HDLC_RESULT_FRAME_OK is returned, the validated payload (without
 * the 2-byte FCS) has been copied to out_frame[0..(*out_len - 1)].
 */
spinel_hdlc_result_t spinel_hdlc_decoder_feed(
    spinel_hdlc_decoder_t *dec,
    uint8_t byte,
    uint8_t *out_frame,
    size_t out_cap,
    size_t *out_len
);

/*
 * Callback invoked by spinel_hdlc_decoder_feed_buf() for each valid decoded
 * HDLC-Lite frame. `frame` points directly into `dec->buf` (capacity
 * SPINEL_HDLC_MAX_FRAME + SPINEL_HDLC_FCS_SIZE == 514 bytes), so in-place
 * transforms such as spinel_mux_host_to_rcp() (including 2->3 byte Zigbee
 * CMD_RESET expansion) and spinel_mux_rcp_to_host() are safe.
 * The decoder's frame state is already reset before `on_frame` is invoked.
 */
typedef void (*spinel_hdlc_frame_cb_t)(uint8_t *frame, size_t len, void *ctx);

/*
 * Feed a buffer of bytes into the streaming HDLC-Lite decoder in a single
 * tight loop, invoking `on_frame` zero-copy with `dec->buf` for each valid
 * decoded payload (without the 2-byte FCS).
 */
void spinel_hdlc_decoder_feed_buf(
    spinel_hdlc_decoder_t *dec,
    const uint8_t *data,
    size_t data_len,
    spinel_hdlc_frame_cb_t on_frame,
    void *ctx
);

/*
 * Encode a Spinel payload into an RFC 1662 HDLC-Lite frame:
 *   0x7E + escaped(payload) + escaped(fcs_lo) + escaped(fcs_hi) + 0x7E
 *
 * Returns encoded length (> 0) on success, or 0 on invalid arguments / insufficient out_cap.
 */
size_t spinel_hdlc_encode(
    const uint8_t *payload,
    size_t len,
    uint8_t *out,
    size_t out_cap
);

/*
 * Rewrite a host->RCP Spinel frame for the given port_iid (0 or 1):
 * - Validates Spinel header flag: (in_frame[0] & 0xC0) == 0x80.
 * - Stamps port_iid into bits 5..4 of byte 0.
 * - If port_iid == 1 (Zigbee) and command == CMD_RESET (0x01), rewrites the
 *   reset type to RESET_STACK (0x02) (expanding 2-byte bare CMD_RESET to 3 bytes)
 *   so Zigbee can never trigger a chip-wide hardware reset of Thread.
 * - If command == SPINEL_CMD_SOFT_RESET_IID (0x3C00) on either port, canonicalizes
 *   to 4-byte [stamped_hdr, 0x80, 0x78, port_iid] so neither stack can soft-reset
 *   its sibling IID.
 *
 * Returns output payload length (> 0) on success, or 0 if dropped/invalid.
 */
size_t spinel_mux_host_to_rcp(
    uint8_t port_iid,
    const uint8_t *in_frame,
    size_t in_len,
    uint8_t *out_frame,
    size_t out_cap
);

/*
 * Demultiplex an RCP->host Spinel frame:
 * - Validates Spinel header flag: (in_frame[0] & 0xC0) == 0x80.
 * - Extracts IID = (in_frame[0] >> 4) & 0x03; drops unknown IIDs (2 or 3).
 * - Writes extracted IID to *out_port_iid and strips IID bits back to 0 in
 *   out_frame[0] so each stock host daemon sees its own IID 0 stream.
 *
 * Returns output payload length (> 0) on success, or 0 if dropped/invalid.
 */
size_t spinel_mux_rcp_to_host(
    const uint8_t *in_frame,
    size_t in_len,
    uint8_t *out_port_iid,
    uint8_t *out_frame,
    size_t out_cap
);

/*
 * Build an HDLC-encoded Spinel CMD_RESET(RESET_STACK) frame stamped with
 * port_iid (0 or 1), suitable for injection on CDC 1 DTR falling edge when the
 * Zigbee host disconnects/crashes without affecting Thread.
 *
 * Returns encoded HDLC length (> 0) on success, or 0 on error.
 */
size_t spinel_mux_build_reset_stack(
    uint8_t port_iid,
    uint8_t *out_hdlc,
    size_t out_cap
);

#ifdef __cplusplus
}
#endif

#endif /* SPINEL_IID_MUX_H */
