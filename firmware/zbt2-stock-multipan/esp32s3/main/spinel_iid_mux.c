/*
 * Spinel Multi-IID HDLC-Lite Multiplexer implementation (strict C99, zero malloc).
 */

#include "spinel_iid_mux.h"

#include <string.h>

static bool hdlc_needs_escape(uint8_t b)
{
    return (b == SPINEL_HDLC_FLAG) ||
           (b == SPINEL_HDLC_ESCAPE) ||
           (b == SPINEL_HDLC_XON) ||
           (b == SPINEL_HDLC_XOFF) ||
           (b == SPINEL_HDLC_SPECIAL);
}

static bool hdlc_append_escaped(uint8_t *out, size_t out_cap, size_t *pos, uint8_t b)
{
    if (hdlc_needs_escape(b)) {
        if (*pos + 2U > out_cap) {
            return false;
        }
        out[(*pos)++] = SPINEL_HDLC_ESCAPE;
        out[(*pos)++] = (uint8_t)(b ^ SPINEL_HDLC_ESCAPE_XOR);
    } else {
        if (*pos + 1U > out_cap) {
            return false;
        }
        out[(*pos)++] = b;
    }
    return true;
}

uint16_t spinel_hdlc_crc16_update(uint16_t crc, uint8_t byte)
{
    crc ^= (uint16_t)byte;
    for (int i = 0; i < 8; i++) {
        if ((crc & 0x0001U) != 0U) {
            crc = (uint16_t)((crc >> 1) ^ 0x8408U);
        } else {
            crc >>= 1;
        }
    }
    return crc;
}

void spinel_hdlc_decoder_init(spinel_hdlc_decoder_t *dec)
{
    if (dec == NULL) {
        return;
    }
    dec->len = 0U;
    dec->fcs = SPINEL_HDLC_CRC_INIT;
    dec->state = SPINEL_HDLC_STATE_DATA;
    dec->frame_count = 0U;
    dec->abort_count = 0U;
    dec->fcs_error_count = 0U;
    dec->overflow_count = 0U;
}

static void decoder_reset_frame(spinel_hdlc_decoder_t *dec)
{
    dec->len = 0U;
    dec->fcs = SPINEL_HDLC_CRC_INIT;
    dec->state = SPINEL_HDLC_STATE_DATA;
}

spinel_hdlc_result_t spinel_hdlc_decoder_feed(
    spinel_hdlc_decoder_t *dec,
    uint8_t byte,
    uint8_t *out_frame,
    size_t out_cap,
    size_t *out_len)
{
    if (dec == NULL) {
        return SPINEL_HDLC_RESULT_INCOMPLETE;
    }

    if (byte == SPINEL_HDLC_FLAG) {
        if (dec->state == SPINEL_HDLC_STATE_ESCAPE) {
            /* RFC 1662 0x7D 0x7E abort sequence */
            dec->abort_count++;
            decoder_reset_frame(dec);
            return SPINEL_HDLC_RESULT_ABORT;
        }

        if (dec->state == SPINEL_HDLC_STATE_OVERFLOW) {
            dec->overflow_count++;
            decoder_reset_frame(dec);
            return SPINEL_HDLC_RESULT_OVERFLOW;
        }

        if (dec->len == 0U) {
            /* Leading or back-to-back flag byte */
            decoder_reset_frame(dec);
            return SPINEL_HDLC_RESULT_INCOMPLETE;
        }

        if ((dec->len <= SPINEL_HDLC_FCS_SIZE) || (dec->fcs != SPINEL_HDLC_CRC_GOOD)) {
            dec->fcs_error_count++;
            decoder_reset_frame(dec);
            return SPINEL_HDLC_RESULT_FCS_ERROR;
        }

        size_t payload_len = dec->len - SPINEL_HDLC_FCS_SIZE;
        if ((out_frame == NULL) || (out_len == NULL) || (payload_len > out_cap)) {
            dec->overflow_count++;
            decoder_reset_frame(dec);
            return SPINEL_HDLC_RESULT_OVERFLOW;
        }

        memcpy(out_frame, dec->buf, payload_len);
        *out_len = payload_len;
        dec->frame_count++;
        decoder_reset_frame(dec);
        return SPINEL_HDLC_RESULT_FRAME_OK;
    }

    if (dec->state == SPINEL_HDLC_STATE_OVERFLOW) {
        return SPINEL_HDLC_RESULT_INCOMPLETE;
    }

    if (byte == SPINEL_HDLC_ESCAPE) {
        if (dec->state == SPINEL_HDLC_STATE_ESCAPE) {
            /* Malformed double-escape: discard until next flag */
            dec->abort_count++;
            dec->len = 0U;
            dec->fcs = SPINEL_HDLC_CRC_INIT;
            dec->state = SPINEL_HDLC_STATE_OVERFLOW;
            return SPINEL_HDLC_RESULT_ABORT;
        }
        dec->state = SPINEL_HDLC_STATE_ESCAPE;
        return SPINEL_HDLC_RESULT_INCOMPLETE;
    }

    if (dec->state == SPINEL_HDLC_STATE_ESCAPE) {
        byte = (uint8_t)(byte ^ SPINEL_HDLC_ESCAPE_XOR);
        dec->state = SPINEL_HDLC_STATE_DATA;
    }

    if (dec->len >= sizeof(dec->buf)) {
        dec->len = 0U;
        dec->fcs = SPINEL_HDLC_CRC_INIT;
        dec->state = SPINEL_HDLC_STATE_OVERFLOW;
        return SPINEL_HDLC_RESULT_INCOMPLETE;
    }

    dec->buf[dec->len++] = byte;
    dec->fcs = spinel_hdlc_crc16_update(dec->fcs, byte);
    return SPINEL_HDLC_RESULT_INCOMPLETE;
}

size_t spinel_hdlc_encode(
    const uint8_t *payload,
    size_t len,
    uint8_t *out,
    size_t out_cap)
{
    if ((payload == NULL) || (out == NULL) || (len == 0U) || (len > SPINEL_HDLC_MAX_FRAME)) {
        return 0U;
    }

    size_t pos = 0U;
    if (pos + 1U > out_cap) {
        return 0U;
    }
    out[pos++] = SPINEL_HDLC_FLAG;

    uint16_t fcs = SPINEL_HDLC_CRC_INIT;
    for (size_t i = 0U; i < len; i++) {
        uint8_t b = payload[i];
        fcs = spinel_hdlc_crc16_update(fcs, b);
        if (!hdlc_append_escaped(out, out_cap, &pos, b)) {
            return 0U;
        }
    }

    fcs = (uint16_t)(fcs ^ 0xFFFFU);
    uint8_t fcs_lo = (uint8_t)(fcs & 0xFFU);
    uint8_t fcs_hi = (uint8_t)((fcs >> 8) & 0xFFU);

    if (!hdlc_append_escaped(out, out_cap, &pos, fcs_lo)) {
        return 0U;
    }
    if (!hdlc_append_escaped(out, out_cap, &pos, fcs_hi)) {
        return 0U;
    }

    if (pos + 1U > out_cap) {
        return 0U;
    }
    out[pos++] = SPINEL_HDLC_FLAG;
    return pos;
}

/*
 * Decode a Spinel packed unsigned integer (uint21, 1-3 bytes LEB128).
 * Rejects truncated (>len), >3-byte, and non-canonical overlong encodings
 * (matching ieee802154-core). Returns number of bytes consumed (1-3), or 0 on error.
 */
static size_t spinel_decode_packed_uint21(const uint8_t *buf, size_t len, uint32_t *out_val)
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
        /* Reject non-canonical overlong 2-byte encoding (val < 0x80) */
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
    if ((b2 & 0x80U) != 0U) {
        /* Reject >3-byte varints (exceeds uint21) */
        return 0U;
    }
    /* Reject non-canonical overlong 3-byte encoding (val < 0x4000) */
    if (b2 == 0U) {
        return 0U;
    }
    val |= ((uint32_t)(b2 & 0x7FU)) << 14;
    *out_val = val;
    return 3U;
}

size_t spinel_mux_host_to_rcp(
    uint8_t port_iid,
    const uint8_t *in_frame,
    size_t in_len,
    uint8_t *out_frame,
    size_t out_cap)
{
    if ((port_iid >= SPINEL_MUX_NUM_PORTS) ||
        (in_frame == NULL) ||
        (out_frame == NULL) ||
        (in_len < 2U) ||
        (in_len > SPINEL_HDLC_MAX_FRAME)) {
        return 0U;
    }

    /* Validate Spinel header flag bits 7..6 == 0b10 */
    if ((in_frame[0] & SPINEL_HEADER_FLG_MASK) != SPINEL_HEADER_FLG_VALID) {
        return 0U;
    }

    /* Decode packed uint21 command ID; reject truncated, >3-byte, or overlong varints */
    uint32_t cmd = 0U;
    size_t cmd_len = spinel_decode_packed_uint21(in_frame + 1U, in_len - 1U, &cmd);
    if (cmd_len == 0U) {
        return 0U;
    }

    uint8_t stamped_hdr = (uint8_t)((in_frame[0] & SPINEL_HEADER_CLEAR_IID) |
                                    ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT));

    /*
     * Isolate Zigbee from Thread: Zigbee CMD_RESET must never trigger a
     * chip-wide hardware/platform/bootloader reset. Canonicalize to exact
     * 3-byte [hdr_with_iid1, SPINEL_CMD_RESET, SPINEL_RESET_STACK].
     */
    if ((port_iid == SPINEL_MUX_IID_ZIGBEE) && (cmd == (uint32_t)SPINEL_CMD_RESET)) {
        if (out_cap < 3U) {
            return 0U;
        }
        out_frame[0] = stamped_hdr;
        out_frame[1] = SPINEL_CMD_RESET;
        out_frame[2] = SPINEL_RESET_STACK;
        return 3U;
    }

    if (in_len > out_cap) {
        return 0U;
    }

    if (out_frame != in_frame) {
        memcpy(out_frame, in_frame, in_len);
    }

    /* Stamp port_iid into bits 5..4 of Spinel header byte 0 */
    out_frame[0] = stamped_hdr;
    return in_len;
}

size_t spinel_mux_rcp_to_host(
    const uint8_t *in_frame,
    size_t in_len,
    uint8_t *out_port_iid,
    uint8_t *out_frame,
    size_t out_cap)
{
    if ((in_frame == NULL) ||
        (out_port_iid == NULL) ||
        (out_frame == NULL) ||
        (in_len < 2U) ||
        (in_len > SPINEL_HDLC_MAX_FRAME) ||
        (in_len > out_cap)) {
        return 0U;
    }

    /* Validate Spinel header flag bits 7..6 == 0b10 */
    if ((in_frame[0] & SPINEL_HEADER_FLG_MASK) != SPINEL_HEADER_FLG_VALID) {
        return 0U;
    }

    uint8_t iid = (uint8_t)((in_frame[0] >> SPINEL_HEADER_IID_SHIFT) & 0x03U);
    if (iid >= SPINEL_MUX_NUM_PORTS) {
        /* Drop unknown IIDs (2 or 3) */
        return 0U;
    }

    if (out_frame != in_frame) {
        memcpy(out_frame, in_frame, in_len);
    }

    /* Strip IID bits back to 0 so each host daemon sees IID 0 */
    out_frame[0] = (uint8_t)(in_frame[0] & SPINEL_HEADER_CLEAR_IID);
    *out_port_iid = iid;
    return in_len;
}

size_t spinel_mux_build_reset_stack(
    uint8_t port_iid,
    uint8_t *out_hdlc,
    size_t out_cap)
{
    if ((port_iid >= SPINEL_MUX_NUM_PORTS) || (out_hdlc == NULL)) {
        return 0U;
    }

    uint8_t payload[3];
    payload[0] = (uint8_t)(SPINEL_HEADER_FLG_VALID |
                           ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT));
    payload[1] = SPINEL_CMD_RESET;
    payload[2] = SPINEL_RESET_STACK;

    return spinel_hdlc_encode(payload, sizeof(payload), out_hdlc, out_cap);
}
