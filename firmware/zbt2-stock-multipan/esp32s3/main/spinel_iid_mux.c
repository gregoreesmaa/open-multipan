/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Spinel Multi-IID HDLC-Lite Multiplexer implementation (strict C99, zero malloc).
 */

#include "spinel_iid_mux.h"

#include <string.h>

#ifdef ESP_PLATFORM
#include "esp_attr.h"
#define SPINEL_DRAM_ATTR DRAM_ATTR
/* Keep hot HDLC decode/encode/CRC functions (~1.2 KB) in IRAM */
#define SPINEL_IRAM_ATTR IRAM_ATTR
#else
#define SPINEL_DRAM_ATTR
#define SPINEL_IRAM_ATTR
#endif

#if defined(__GNUC__) || defined(__clang__)
#define SPINEL_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define SPINEL_UNLIKELY(x) (x)
#endif

/* 32-byte DRAM escape bitmap for 0x11, 0x13, 0x7D, 0x7E, 0xF8 */
static const SPINEL_DRAM_ATTR uint8_t k_hdlc_escape_bitmap[32] = {
    [0x11U >> 3] = (uint8_t)((1U << (0x11U & 7U)) | (1U << (0x13U & 7U))),
    [0x7DU >> 3] = (uint8_t)((1U << (0x7DU & 7U)) | (1U << (0x7EU & 7U))),
    [0xF8U >> 3] = (uint8_t)(1U << (0xF8U & 7U)),
};

static inline bool hdlc_needs_escape(uint8_t b)
{
    return (k_hdlc_escape_bitmap[b >> 3] & (uint8_t)(1U << (b & 7U))) != 0U;
}

static SPINEL_IRAM_ATTR bool hdlc_append_escaped(uint8_t *out, size_t out_cap, size_t *pos, uint8_t b)
{
    if (SPINEL_UNLIKELY(hdlc_needs_escape(b))) {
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

static const SPINEL_DRAM_ATTR uint16_t k_crc16_lut[256] = {
    0x0000U, 0x1189U, 0x2312U, 0x329BU, 0x4624U, 0x57ADU, 0x6536U, 0x74BFU,
    0x8C48U, 0x9DC1U, 0xAF5AU, 0xBED3U, 0xCA6CU, 0xDBE5U, 0xE97EU, 0xF8F7U,
    0x1081U, 0x0108U, 0x3393U, 0x221AU, 0x56A5U, 0x472CU, 0x75B7U, 0x643EU,
    0x9CC9U, 0x8D40U, 0xBFDBU, 0xAE52U, 0xDAEDU, 0xCB64U, 0xF9FFU, 0xE876U,
    0x2102U, 0x308BU, 0x0210U, 0x1399U, 0x6726U, 0x76AFU, 0x4434U, 0x55BDU,
    0xAD4AU, 0xBCC3U, 0x8E58U, 0x9FD1U, 0xEB6EU, 0xFAE7U, 0xC87CU, 0xD9F5U,
    0x3183U, 0x200AU, 0x1291U, 0x0318U, 0x77A7U, 0x662EU, 0x54B5U, 0x453CU,
    0xBDCBU, 0xAC42U, 0x9ED9U, 0x8F50U, 0xFBEFU, 0xEA66U, 0xD8FDU, 0xC974U,
    0x4204U, 0x538DU, 0x6116U, 0x709FU, 0x0420U, 0x15A9U, 0x2732U, 0x36BBU,
    0xCE4CU, 0xDFC5U, 0xED5EU, 0xFCD7U, 0x8868U, 0x99E1U, 0xAB7AU, 0xBAF3U,
    0x5285U, 0x430CU, 0x7197U, 0x601EU, 0x14A1U, 0x0528U, 0x37B3U, 0x263AU,
    0xDECDU, 0xCF44U, 0xFDDFU, 0xEC56U, 0x98E9U, 0x8960U, 0xBBFBU, 0xAA72U,
    0x6306U, 0x728FU, 0x4014U, 0x519DU, 0x2522U, 0x34ABU, 0x0630U, 0x17B9U,
    0xEF4EU, 0xFEC7U, 0xCC5CU, 0xDDD5U, 0xA96AU, 0xB8E3U, 0x8A78U, 0x9BF1U,
    0x7387U, 0x620EU, 0x5095U, 0x411CU, 0x35A3U, 0x242AU, 0x16B1U, 0x0738U,
    0xFFCFU, 0xEE46U, 0xDCDDU, 0xCD54U, 0xB9EBU, 0xA862U, 0x9AF9U, 0x8B70U,
    0x8408U, 0x9581U, 0xA71AU, 0xB693U, 0xC22CU, 0xD3A5U, 0xE13EU, 0xF0B7U,
    0x0840U, 0x19C9U, 0x2B52U, 0x3ADBU, 0x4E64U, 0x5FEDU, 0x6D76U, 0x7CFFU,
    0x9489U, 0x8500U, 0xB79BU, 0xA612U, 0xD2ADU, 0xC324U, 0xF1BFU, 0xE036U,
    0x18C1U, 0x0948U, 0x3BD3U, 0x2A5AU, 0x5EE5U, 0x4F6CU, 0x7DF7U, 0x6C7EU,
    0xA50AU, 0xB483U, 0x8618U, 0x9791U, 0xE32EU, 0xF2A7U, 0xC03CU, 0xD1B5U,
    0x2942U, 0x38CBU, 0x0A50U, 0x1BD9U, 0x6F66U, 0x7EEFU, 0x4C74U, 0x5DFDU,
    0xB58BU, 0xA402U, 0x9699U, 0x8710U, 0xF3AFU, 0xE226U, 0xD0BDU, 0xC134U,
    0x39C3U, 0x284AU, 0x1AD1U, 0x0B58U, 0x7FE7U, 0x6E6EU, 0x5CF5U, 0x4D7CU,
    0xC60CU, 0xD785U, 0xE51EU, 0xF497U, 0x8028U, 0x91A1U, 0xA33AU, 0xB2B3U,
    0x4A44U, 0x5BCDU, 0x6956U, 0x78DFU, 0x0C60U, 0x1DE9U, 0x2F72U, 0x3EFBU,
    0xD68DU, 0xC704U, 0xF59FU, 0xE416U, 0x90A9U, 0x8120U, 0xB3BBU, 0xA232U,
    0x5AC5U, 0x4B4CU, 0x79D7U, 0x685EU, 0x1CE1U, 0x0D68U, 0x3FF3U, 0x2E7AU,
    0xE70EU, 0xF687U, 0xC41CU, 0xD595U, 0xA12AU, 0xB0A3U, 0x8238U, 0x93B1U,
    0x6B46U, 0x7ACFU, 0x4854U, 0x59DDU, 0x2D62U, 0x3CEBU, 0x0E70U, 0x1FF9U,
    0xF78FU, 0xE606U, 0xD49DU, 0xC514U, 0xB1ABU, 0xA022U, 0x92B9U, 0x8330U,
    0x7BC7U, 0x6A4EU, 0x58D5U, 0x495CU, 0x3DE3U, 0x2C6AU, 0x1EF1U, 0x0F78U
};

SPINEL_IRAM_ATTR uint16_t spinel_hdlc_crc16_update(uint16_t crc, uint8_t byte)
{
    return (uint16_t)((crc >> 8) ^ k_crc16_lut[(crc ^ byte) & 0xFFU]);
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

static SPINEL_IRAM_ATTR void decoder_reset_frame(spinel_hdlc_decoder_t *dec)
{
    dec->len = 0U;
    dec->fcs = SPINEL_HDLC_CRC_INIT;
    dec->state = SPINEL_HDLC_STATE_DATA;
}

SPINEL_IRAM_ATTR spinel_hdlc_result_t spinel_hdlc_decoder_feed(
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

        if (dec->state == SPINEL_HDLC_STATE_ABORTED) {
            decoder_reset_frame(dec);
            return SPINEL_HDLC_RESULT_INCOMPLETE;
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

    if ((dec->state == SPINEL_HDLC_STATE_OVERFLOW) ||
        (dec->state == SPINEL_HDLC_STATE_ABORTED)) {
        return SPINEL_HDLC_RESULT_INCOMPLETE;
    }

    if (byte == SPINEL_HDLC_ESCAPE) {
        if (dec->state == SPINEL_HDLC_STATE_ESCAPE) {
            /* Malformed double-escape: discard until next flag without inflating overflow_count */
            dec->abort_count++;
            dec->len = 0U;
            dec->fcs = SPINEL_HDLC_CRC_INIT;
            dec->state = SPINEL_HDLC_STATE_ABORTED;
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

SPINEL_IRAM_ATTR void spinel_hdlc_decoder_feed_buf(
    spinel_hdlc_decoder_t *dec,
    const uint8_t *data,
    size_t data_len,
    spinel_hdlc_frame_cb_t on_frame,
    void *ctx)
{
    if ((dec == NULL) || (data == NULL) || (data_len == 0U)) {
        return;
    }

    uint8_t *buf = dec->buf;
    const size_t buf_cap = sizeof(dec->buf);
    size_t len = dec->len;
    uint16_t fcs = dec->fcs;
    spinel_hdlc_state_t state = dec->state;
    size_t i = 0U;

    while (i < data_len) {
        if (state == SPINEL_HDLC_STATE_DATA) {
            /* Fast inner DATA loop: 1-branch check for 0x7D (ESCAPE) or 0x7E (FLAG) */
            while (i < data_len) {
                uint8_t byte = data[i++];
                if (SPINEL_UNLIKELY((uint8_t)(byte - SPINEL_HDLC_ESCAPE) <= 1U)) {
                    if (byte == SPINEL_HDLC_FLAG) {
                        if (len > 0U) {
                            if ((len <= SPINEL_HDLC_FCS_SIZE) || (fcs != SPINEL_HDLC_CRC_GOOD)) {
                                dec->fcs_error_count++;
                            } else {
                                size_t payload_len = len - SPINEL_HDLC_FCS_SIZE;
                                dec->frame_count++;
                                len = 0U;
                                fcs = SPINEL_HDLC_CRC_INIT;
                                state = SPINEL_HDLC_STATE_DATA;
                                dec->len = 0U;
                                dec->fcs = SPINEL_HDLC_CRC_INIT;
                                dec->state = SPINEL_HDLC_STATE_DATA;
                                if (on_frame != NULL) {
                                    on_frame(buf, payload_len, ctx);
                                }
                                continue;
                            }
                        }
                        len = 0U;
                        fcs = SPINEL_HDLC_CRC_INIT;
                        continue;
                    }
                    /* byte == SPINEL_HDLC_ESCAPE */
                    state = SPINEL_HDLC_STATE_ESCAPE;
                    break;
                }

                if (SPINEL_UNLIKELY(len >= buf_cap)) {
                    len = 0U;
                    fcs = SPINEL_HDLC_CRC_INIT;
                    state = SPINEL_HDLC_STATE_OVERFLOW;
                    break;
                }

                buf[len++] = byte;
                fcs = (uint16_t)((fcs >> 8) ^ k_crc16_lut[(fcs ^ byte) & 0xFFU]);
            }
            continue;
        }

        if (state == SPINEL_HDLC_STATE_ESCAPE) {
            uint8_t byte = data[i++];
            if (byte == SPINEL_HDLC_FLAG) {
                /* RFC 1662 0x7D 0x7E abort sequence */
                dec->abort_count++;
                len = 0U;
                fcs = SPINEL_HDLC_CRC_INIT;
                state = SPINEL_HDLC_STATE_DATA;
            } else if (byte == SPINEL_HDLC_ESCAPE) {
                /* Malformed double-escape: discard until next flag without inflating overflow_count */
                dec->abort_count++;
                len = 0U;
                fcs = SPINEL_HDLC_CRC_INIT;
                state = SPINEL_HDLC_STATE_ABORTED;
            } else {
                byte = (uint8_t)(byte ^ SPINEL_HDLC_ESCAPE_XOR);
                if (SPINEL_UNLIKELY(len >= buf_cap)) {
                    len = 0U;
                    fcs = SPINEL_HDLC_CRC_INIT;
                    state = SPINEL_HDLC_STATE_OVERFLOW;
                } else {
                    buf[len++] = byte;
                    fcs = (uint16_t)((fcs >> 8) ^ k_crc16_lut[(fcs ^ byte) & 0xFFU]);
                    state = SPINEL_HDLC_STATE_DATA;
                }
            }
            continue;
        }

        /* SPINEL_HDLC_STATE_OVERFLOW or SPINEL_HDLC_STATE_ABORTED: fast-skip to next 0x7E */
        const uint8_t *flag = (const uint8_t *)memchr(data + i, SPINEL_HDLC_FLAG, data_len - i);
        if (flag == NULL) {
            i = data_len;
            break;
        }
        if (state == SPINEL_HDLC_STATE_OVERFLOW) {
            dec->overflow_count++;
        }
        i = (size_t)(flag - data) + 1U;
        len = 0U;
        fcs = SPINEL_HDLC_CRC_INIT;
        state = SPINEL_HDLC_STATE_DATA;
    }

    dec->len = len;
    dec->fcs = fcs;
    dec->state = state;
}

SPINEL_IRAM_ATTR size_t spinel_hdlc_encode(
    const uint8_t *payload,
    size_t len,
    uint8_t *out,
    size_t out_cap)
{
    if ((payload == NULL) || (out == NULL) || (len == 0U) || (len > SPINEL_HDLC_MAX_FRAME)) {
        return 0U;
    }

    /* Unchecked fast-path when output buffer can hold worst-case 2x escaped frame + flags + FCS */
    if (out_cap >= (2U + 2U * (len + SPINEL_HDLC_FCS_SIZE))) {
        uint8_t *p = out;
        *p++ = SPINEL_HDLC_FLAG;

        uint16_t fcs = SPINEL_HDLC_CRC_INIT;
        for (size_t i = 0U; i < len; i++) {
            uint8_t b = payload[i];
            fcs = (uint16_t)((fcs >> 8) ^ k_crc16_lut[(fcs ^ b) & 0xFFU]);
            if (SPINEL_UNLIKELY(hdlc_needs_escape(b))) {
                *p++ = SPINEL_HDLC_ESCAPE;
                *p++ = (uint8_t)(b ^ SPINEL_HDLC_ESCAPE_XOR);
            } else {
                *p++ = b;
            }
        }

        fcs = (uint16_t)(fcs ^ 0xFFFFU);
        uint8_t fcs_lo = (uint8_t)(fcs & 0xFFU);
        uint8_t fcs_hi = (uint8_t)((fcs >> 8) & 0xFFU);

        if (SPINEL_UNLIKELY(hdlc_needs_escape(fcs_lo))) {
            *p++ = SPINEL_HDLC_ESCAPE;
            *p++ = (uint8_t)(fcs_lo ^ SPINEL_HDLC_ESCAPE_XOR);
        } else {
            *p++ = fcs_lo;
        }
        if (SPINEL_UNLIKELY(hdlc_needs_escape(fcs_hi))) {
            *p++ = SPINEL_HDLC_ESCAPE;
            *p++ = (uint8_t)(fcs_hi ^ SPINEL_HDLC_ESCAPE_XOR);
        } else {
            *p++ = fcs_hi;
        }

        *p++ = SPINEL_HDLC_FLAG;
        return (size_t)(p - out);
    }

    size_t pos = 0U;
    if (pos + 1U > out_cap) {
        return 0U;
    }
    out[pos++] = SPINEL_HDLC_FLAG;

    uint16_t fcs = SPINEL_HDLC_CRC_INIT;
    for (size_t i = 0U; i < len; i++) {
        uint8_t b = payload[i];
        fcs = (uint16_t)((fcs >> 8) ^ k_crc16_lut[(fcs ^ b) & 0xFFU]);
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
static SPINEL_IRAM_ATTR size_t spinel_decode_packed_uint21(const uint8_t *buf, size_t len, uint32_t *out_val)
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

SPINEL_IRAM_ATTR size_t spinel_mux_host_to_rcp(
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

    /*
     * Isolate both ports on vendor SoftResetIid (0x3C00): canonicalize to exact
     * 4-byte [stamped_hdr, 0x80, 0x78, port_iid] so neither host can soft-reset
     * its sibling IID (or pass empty/trailing payload bytes).
     */
    if (cmd == SPINEL_CMD_SOFT_RESET_IID) {
        if (out_cap < 4U) {
            return 0U;
        }
        out_frame[0] = stamped_hdr;
        out_frame[1] = SPINEL_CMD_SOFT_RESET_IID_B0;
        out_frame[2] = SPINEL_CMD_SOFT_RESET_IID_B1;
        out_frame[3] = port_iid;
        return 4U;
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

SPINEL_IRAM_ATTR size_t spinel_mux_rcp_to_host(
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
