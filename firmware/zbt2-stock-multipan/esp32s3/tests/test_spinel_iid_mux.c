/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Comprehensive C99 unit test suite for spinel_iid_mux, cmd_mode_parser, and bridge_ctrl_fsm.
 *
 * Build & run on host:
 *   cc -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 -I../main \
 *      test_spinel_iid_mux.c ../main/spinel_iid_mux.c \
 *      ../main/cmd_mode_parser.c ../main/bridge_ctrl_fsm.c \
 *      -o test_spinel_iid_mux
 *   ./test_spinel_iid_mux
 */

#include "bridge_ctrl_fsm.h"
#include "cmd_mode_parser.h"
#include "spinel_iid_mux.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, #cond); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U(a, b) do { \
    size_t _a = (size_t)(a); \
    size_t _b = (size_t)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (%zu) != %s (%zu)\n", \
                __func__, __LINE__, #a, _a, #b, _b); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = g_tests_failed; \
    g_tests_run++; \
    fn(); \
    if (g_tests_failed == _before) { \
        printf("PASS: %s\n", #fn); \
    } \
} while (0)

static void test_hdlc_roundtrip_all_special_bytes(void)
{
    /* Payload containing all 5 escaped bytes: 0x7E, 0x7D, 0x11, 0x13, 0xF8 */
    const uint8_t payload[] = {
        0x81, 0x02, 0x7E, 0x7D, 0x11, 0x13, 0xF8, 0x00, 0xFF, 0x5E, 0x5D
    };
    uint8_t encoded[SPINEL_HDLC_MAX_ENCODED];
    size_t enc_len = spinel_hdlc_encode(payload, sizeof(payload), encoded, sizeof(encoded));
    ASSERT_TRUE(enc_len > sizeof(payload) + 4U);
    ASSERT_EQ_U(encoded[0], SPINEL_HDLC_FLAG);
    ASSERT_EQ_U(encoded[enc_len - 1U], SPINEL_HDLC_FLAG);

    /* Ensure no unescaped special bytes appear inside the frame body */
    for (size_t i = 1U; i < enc_len - 1U; i++) {
        uint8_t b = encoded[i];
        ASSERT_TRUE(b != SPINEL_HDLC_FLAG);
        ASSERT_TRUE(b != SPINEL_HDLC_XON);
        ASSERT_TRUE(b != SPINEL_HDLC_XOFF);
        ASSERT_TRUE(b != SPINEL_HDLC_SPECIAL);
    }

    /* Decode byte-by-byte */
    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);

    uint8_t decoded[SPINEL_HDLC_MAX_FRAME];
    size_t dec_len = 0U;
    int got_frame = 0;

    for (size_t i = 0U; i < enc_len; i++) {
        spinel_hdlc_result_t r = spinel_hdlc_decoder_feed(
            &dec, encoded[i], decoded, sizeof(decoded), &dec_len
        );
        if (r == SPINEL_HDLC_RESULT_FRAME_OK) {
            got_frame++;
        } else {
            ASSERT_EQ_U(r, SPINEL_HDLC_RESULT_INCOMPLETE);
        }
    }

    ASSERT_EQ_U(got_frame, 1U);
    ASSERT_EQ_U(dec.frame_count, 1U);
    ASSERT_EQ_U(dec_len, sizeof(payload));
    ASSERT_TRUE(memcmp(decoded, payload, sizeof(payload)) == 0);
}

static void test_hdlc_abort_recovery(void)
{
    /* Partial frame aborted with RFC 1662 0x7D 0x7E, immediately followed by a valid frame */
    const uint8_t valid_payload[] = {0x82, 0x06, 0x00, 0xAA, 0x55};
    uint8_t valid_hdlc[64];
    size_t valid_len = spinel_hdlc_encode(valid_payload, sizeof(valid_payload), valid_hdlc, sizeof(valid_hdlc));
    ASSERT_TRUE(valid_len > 0U);

    uint8_t stream[128];
    size_t pos = 0U;
    stream[pos++] = SPINEL_HDLC_FLAG;
    stream[pos++] = 0x81;
    stream[pos++] = 0x02;
    stream[pos++] = 0xDE;
    stream[pos++] = SPINEL_HDLC_ESCAPE; /* 0x7D */
    stream[pos++] = SPINEL_HDLC_FLAG;   /* 0x7E -> abort! */
    /* Immediately start next frame without an extra leading flag (0x7E also synchronizes) */
    memcpy(stream + pos, valid_hdlc + 1U, valid_len - 1U);
    pos += (valid_len - 1U);

    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);

    uint8_t out[SPINEL_HDLC_MAX_FRAME];
    size_t out_len = 0U;
    int aborts = 0;
    int frames = 0;

    for (size_t i = 0U; i < pos; i++) {
        spinel_hdlc_result_t r = spinel_hdlc_decoder_feed(&dec, stream[i], out, sizeof(out), &out_len);
        if (r == SPINEL_HDLC_RESULT_ABORT) {
            aborts++;
        } else if (r == SPINEL_HDLC_RESULT_FRAME_OK) {
            frames++;
        }
    }

    ASSERT_EQ_U(aborts, 1U);
    ASSERT_EQ_U(dec.abort_count, 1U);
    ASSERT_EQ_U(frames, 1U);
    ASSERT_EQ_U(dec.frame_count, 1U);
    ASSERT_EQ_U(out_len, sizeof(valid_payload));
    ASSERT_TRUE(memcmp(out, valid_payload, sizeof(valid_payload)) == 0);
}

static void test_hdlc_fcs_error_and_overflow(void)
{
    const uint8_t payload[] = {0x81, 0x02, 0x03, 0x04};
    uint8_t encoded[64];
    size_t enc_len = spinel_hdlc_encode(payload, sizeof(payload), encoded, sizeof(encoded));
    ASSERT_TRUE(enc_len > 4U);

    /* Corrupt one payload byte */
    encoded[2] ^= 0x01U;

    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);
    uint8_t out[SPINEL_HDLC_MAX_FRAME];
    size_t out_len = 0U;
    int fcs_errs = 0;

    for (size_t i = 0U; i < enc_len; i++) {
        spinel_hdlc_result_t r = spinel_hdlc_decoder_feed(&dec, encoded[i], out, sizeof(out), &out_len);
        if (r == SPINEL_HDLC_RESULT_FCS_ERROR) {
            fcs_errs++;
        }
    }
    ASSERT_EQ_U(fcs_errs, 1U);
    ASSERT_EQ_U(dec.fcs_error_count, 1U);

    /* Overflow test: feed > MAX_FRAME + 2 bytes followed by 0x7E */
    int overflows = 0;
    spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_FLAG, out, sizeof(out), &out_len);
    for (size_t i = 0U; i < SPINEL_HDLC_MAX_FRAME + 10U; i++) {
        spinel_hdlc_decoder_feed(&dec, 0x42U, out, sizeof(out), &out_len);
    }
    spinel_hdlc_result_t r = spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_FLAG, out, sizeof(out), &out_len);
    if (r == SPINEL_HDLC_RESULT_OVERFLOW) {
        overflows++;
    }
    ASSERT_EQ_U(overflows, 1U);
    ASSERT_EQ_U(dec.overflow_count, 1U);
}

static void test_host_to_rcp_iid_stamping(void)
{
    /* Thread (IID 0): header 0x85 (FLG=10, IID=00, TID=5), CMD_PROP_VALUE_GET (0x02) */
    const uint8_t thread_in[] = {0x85, 0x02, 0x01};
    uint8_t out[32];
    size_t out_len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_THREAD, thread_in, sizeof(thread_in), out, sizeof(out)
    );
    ASSERT_EQ_U(out_len, sizeof(thread_in));
    ASSERT_EQ_U(out[0], 0x85U); /* IID 0, TID 5 preserved */
    ASSERT_EQ_U(out[1], 0x02U);
    ASSERT_EQ_U(out[2], 0x01U);

    /* Zigbee (IID 1): header 0x8A (FLG=10, IID=00, TID=A) -> stamped to 0x9A (IID=01, TID=A) */
    const uint8_t zigbee_in[] = {0x8A, 0x02, 0x02, 0x33};
    out_len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, zigbee_in, sizeof(zigbee_in), out, sizeof(out)
    );
    ASSERT_EQ_U(out_len, sizeof(zigbee_in));
    ASSERT_EQ_U(out[0], 0x9AU); /* (0x8A & 0xCF) | (1 << 4) = 0x9A */
    ASSERT_EQ_U(out[1], 0x02U);
    ASSERT_EQ_U(out[2], 0x02U);
    ASSERT_EQ_U(out[3], 0x33U);

    /* Even if host sent non-zero IID bits (e.g. 0xB3), port_iid overwrites bits 5..4 */
    const uint8_t dirty_in[] = {0xB3, 0x02, 0x00};
    out_len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_THREAD, dirty_in, sizeof(dirty_in), out, sizeof(out)
    );
    ASSERT_EQ_U(out_len, sizeof(dirty_in));
    ASSERT_EQ_U(out[0], 0x83U);

    /* Invalid Spinel header flag bits (must be 0b10xxxxxx) -> dropped (0) */
    const uint8_t bad_flag[] = {0x41, 0x02, 0x00};
    ASSERT_EQ_U(spinel_mux_host_to_rcp(0, bad_flag, sizeof(bad_flag), out, sizeof(out)), 0U);
    const uint8_t bad_flag2[] = {0xC1, 0x02, 0x00};
    ASSERT_EQ_U(spinel_mux_host_to_rcp(1, bad_flag2, sizeof(bad_flag2), out, sizeof(out)), 0U);

    /* Out-of-range port_iid -> dropped (0) */
    ASSERT_EQ_U(spinel_mux_host_to_rcp(2, thread_in, sizeof(thread_in), out, sizeof(out)), 0U);
}

static void test_zigbee_cmd_reset_normalization(void)
{
    uint8_t out[16];

    /* 1) Zigbee sends CMD_RESET(RESET_PLATFORM = 0x01) -> rewritten to RESET_STACK (0x02) */
    const uint8_t zb_reset_plat[] = {0x81, SPINEL_CMD_RESET, SPINEL_RESET_PLATFORM};
    size_t len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, zb_reset_plat, sizeof(zb_reset_plat), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 3U);
    ASSERT_EQ_U(out[0], 0x91U); /* IID 1 stamped, TID 1 preserved */
    ASSERT_EQ_U(out[1], SPINEL_CMD_RESET);
    ASSERT_EQ_U(out[2], SPINEL_RESET_STACK);

    /* 2) Zigbee sends CMD_RESET(RESET_BOOTLOADER = 0x03) -> rewritten to RESET_STACK (0x02) */
    const uint8_t zb_reset_btl[] = {0x80, SPINEL_CMD_RESET, SPINEL_RESET_BOOTLOADER};
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, zb_reset_btl, sizeof(zb_reset_btl), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 3U);
    ASSERT_EQ_U(out[0], 0x90U);
    ASSERT_EQ_U(out[1], SPINEL_CMD_RESET);
    ASSERT_EQ_U(out[2], SPINEL_RESET_STACK);

    /* 3) Zigbee sends bare 2-byte CMD_RESET (no reason byte) -> expanded to 3 bytes with RESET_STACK */
    const uint8_t zb_reset_bare[] = {0x84, SPINEL_CMD_RESET};
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, zb_reset_bare, sizeof(zb_reset_bare), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 3U);
    ASSERT_EQ_U(out[0], 0x94U);
    ASSERT_EQ_U(out[1], SPINEL_CMD_RESET);
    ASSERT_EQ_U(out[2], SPINEL_RESET_STACK);

    /* 4) Thread (IID 0) CMD_RESET(RESET_PLATFORM) is NOT rewritten */
    const uint8_t th_reset_plat[] = {0x81, SPINEL_CMD_RESET, SPINEL_RESET_PLATFORM};
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_THREAD, th_reset_plat, sizeof(th_reset_plat), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 3U);
    ASSERT_EQ_U(out[0], 0x81U);
    ASSERT_EQ_U(out[1], SPINEL_CMD_RESET);
    ASSERT_EQ_U(out[2], SPINEL_RESET_PLATFORM);
}

static void test_packed_uint21_cmd_validation_and_overlong_reset_isolation(void)
{
    uint8_t out[16];

    /* 1) Overlong 2-byte CMD_RESET [0x80, 0x81, 0x00, 0x01] on CDC 1 MUST be rejected */
    const uint8_t overlong_2b_reset[] = {0x80, 0x81, 0x00, SPINEL_RESET_PLATFORM};
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_ZIGBEE, overlong_2b_reset, sizeof(overlong_2b_reset), out, sizeof(out)
        ),
        0U
    );

    /* 2) Overlong 3-byte CMD_RESET [0x80, 0x81, 0x80, 0x00, 0x01] on CDC 1 MUST be rejected */
    const uint8_t overlong_3b_reset[] = {0x80, 0x81, 0x80, 0x00, SPINEL_RESET_PLATFORM};
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_ZIGBEE, overlong_3b_reset, sizeof(overlong_3b_reset), out, sizeof(out)
        ),
        0U
    );

    /* 3) Non-canonical overlong varints are rejected for all commands and ports (matches ieee802154-core) */
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_THREAD, overlong_2b_reset, sizeof(overlong_2b_reset), out, sizeof(out)
        ),
        0U
    );
    const uint8_t overlong_prop_get[] = {0x82, 0x82, 0x00, 0x01};
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_THREAD, overlong_prop_get, sizeof(overlong_prop_get), out, sizeof(out)
        ),
        0U
    );

    /* 4) Truncated varints (1-byte and 2-byte with continuation bit set) -> rejected */
    const uint8_t trunc_1b[] = {0x80, 0x81};
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(SPINEL_MUX_IID_ZIGBEE, trunc_1b, sizeof(trunc_1b), out, sizeof(out)),
        0U
    );
    const uint8_t trunc_2b[] = {0x80, 0x81, 0x80};
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(SPINEL_MUX_IID_ZIGBEE, trunc_2b, sizeof(trunc_2b), out, sizeof(out)),
        0U
    );

    /* 5) >3-byte varint (4-byte LEB128 exceeds uint21) -> rejected */
    const uint8_t too_long_4b[] = {0x80, 0x81, 0x80, 0x80, 0x01};
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_ZIGBEE, too_long_4b, sizeof(too_long_4b), out, sizeof(out)
        ),
        0U
    );

    /* 6) Valid canonical 2-byte (cmd=0x80) and 3-byte (cmd=0x4000) packed uint21 commands pass */
    const uint8_t valid_2b[] = {0x83, 0x80, 0x01, 0xAA};
    size_t len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, valid_2b, sizeof(valid_2b), out, sizeof(out)
    );
    ASSERT_EQ_U(len, sizeof(valid_2b));
    ASSERT_EQ_U(out[0], 0x93U);
    ASSERT_EQ_U(out[1], 0x80U);
    ASSERT_EQ_U(out[2], 0x01U);
    ASSERT_EQ_U(out[3], 0xAAU);

    const uint8_t valid_3b[] = {0x84, 0x80, 0x80, 0x01, 0xBB};
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_THREAD, valid_3b, sizeof(valid_3b), out, sizeof(out)
    );
    ASSERT_EQ_U(len, sizeof(valid_3b));
    ASSERT_EQ_U(out[0], 0x84U);
    ASSERT_EQ_U(out[1], 0x80U);
    ASSERT_EQ_U(out[2], 0x80U);
    ASSERT_EQ_U(out[3], 0x01U);
    ASSERT_EQ_U(out[4], 0xBBU);
}

static void test_soft_reset_iid_canonicalization(void)
{
    uint8_t out[16];

    /* 1) CDC 0 (Thread) sending SoftResetIid targeting sibling IID 1 -> canonicalized to IID 0 */
    const uint8_t cdc0_sibling[] = {
        0x85U, SPINEL_CMD_SOFT_RESET_IID_B0, SPINEL_CMD_SOFT_RESET_IID_B1, SPINEL_MUX_IID_ZIGBEE
    };
    size_t len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_THREAD, cdc0_sibling, sizeof(cdc0_sibling), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(out[0], 0x85U); /* IID 0, TID 5 preserved */
    ASSERT_EQ_U(out[1], SPINEL_CMD_SOFT_RESET_IID_B0);
    ASSERT_EQ_U(out[2], SPINEL_CMD_SOFT_RESET_IID_B1);
    ASSERT_EQ_U(out[3], SPINEL_MUX_IID_THREAD);

    /* 2) CDC 1 (Zigbee) sending SoftResetIid targeting sibling IID 0 -> canonicalized to IID 1 */
    const uint8_t cdc1_sibling[] = {
        0x8AU, SPINEL_CMD_SOFT_RESET_IID_B0, SPINEL_CMD_SOFT_RESET_IID_B1, SPINEL_MUX_IID_THREAD
    };
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, cdc1_sibling, sizeof(cdc1_sibling), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(out[0], 0x9AU); /* IID 1 stamped, TID A preserved */
    ASSERT_EQ_U(out[1], SPINEL_CMD_SOFT_RESET_IID_B0);
    ASSERT_EQ_U(out[2], SPINEL_CMD_SOFT_RESET_IID_B1);
    ASSERT_EQ_U(out[3], SPINEL_MUX_IID_ZIGBEE);

    /* 3) Empty payload (3-byte frame) on both CDC 0 and CDC 1 -> expanded to 4 bytes with port_iid */
    const uint8_t cdc0_empty[] = {
        0x81U, SPINEL_CMD_SOFT_RESET_IID_B0, SPINEL_CMD_SOFT_RESET_IID_B1
    };
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_THREAD, cdc0_empty, sizeof(cdc0_empty), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(out[0], 0x81U);
    ASSERT_EQ_U(out[1], SPINEL_CMD_SOFT_RESET_IID_B0);
    ASSERT_EQ_U(out[2], SPINEL_CMD_SOFT_RESET_IID_B1);
    ASSERT_EQ_U(out[3], SPINEL_MUX_IID_THREAD);

    const uint8_t cdc1_empty[] = {
        0x82U, SPINEL_CMD_SOFT_RESET_IID_B0, SPINEL_CMD_SOFT_RESET_IID_B1
    };
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, cdc1_empty, sizeof(cdc1_empty), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(out[0], 0x92U);
    ASSERT_EQ_U(out[1], SPINEL_CMD_SOFT_RESET_IID_B0);
    ASSERT_EQ_U(out[2], SPINEL_CMD_SOFT_RESET_IID_B1);
    ASSERT_EQ_U(out[3], SPINEL_MUX_IID_ZIGBEE);

    /* 4) Trailing bytes on both CDC 0 and CDC 1 -> truncated/canonicalized to exact 4 bytes */
    const uint8_t cdc0_trailing[] = {
        0x83U, SPINEL_CMD_SOFT_RESET_IID_B0, SPINEL_CMD_SOFT_RESET_IID_B1,
        SPINEL_MUX_IID_ZIGBEE, 0xDEU, 0xADU
    };
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_THREAD, cdc0_trailing, sizeof(cdc0_trailing), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(out[0], 0x83U);
    ASSERT_EQ_U(out[1], SPINEL_CMD_SOFT_RESET_IID_B0);
    ASSERT_EQ_U(out[2], SPINEL_CMD_SOFT_RESET_IID_B1);
    ASSERT_EQ_U(out[3], SPINEL_MUX_IID_THREAD);

    const uint8_t cdc1_trailing[] = {
        0x84U, SPINEL_CMD_SOFT_RESET_IID_B0, SPINEL_CMD_SOFT_RESET_IID_B1,
        SPINEL_MUX_IID_THREAD, 0xBEU, 0xEFU
    };
    len = spinel_mux_host_to_rcp(
        SPINEL_MUX_IID_ZIGBEE, cdc1_trailing, sizeof(cdc1_trailing), out, sizeof(out)
    );
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(out[0], 0x94U);
    ASSERT_EQ_U(out[1], SPINEL_CMD_SOFT_RESET_IID_B0);
    ASSERT_EQ_U(out[2], SPINEL_CMD_SOFT_RESET_IID_B1);
    ASSERT_EQ_U(out[3], SPINEL_MUX_IID_ZIGBEE);

    /* 5) Insufficient out_cap (< 4U) -> returns 0U on both CDC 0 and CDC 1 */
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_THREAD, cdc0_sibling, sizeof(cdc0_sibling), out, 3U
        ),
        0U
    );
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_ZIGBEE, cdc1_empty, sizeof(cdc1_empty), out, 3U
        ),
        0U
    );
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_ZIGBEE, cdc1_trailing, sizeof(cdc1_trailing), out, 0U
        ),
        0U
    );

    /* 6) In-place expansion from 3-byte empty payload to 4 bytes succeeds when out_cap >= 4U */
    uint8_t inplace[4] = {0x87U, SPINEL_CMD_SOFT_RESET_IID_B0, SPINEL_CMD_SOFT_RESET_IID_B1, 0xFFU};
    len = spinel_mux_host_to_rcp(SPINEL_MUX_IID_ZIGBEE, inplace, 3U, inplace, sizeof(inplace));
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(inplace[0], 0x97U);
    ASSERT_EQ_U(inplace[1], SPINEL_CMD_SOFT_RESET_IID_B0);
    ASSERT_EQ_U(inplace[2], SPINEL_CMD_SOFT_RESET_IID_B1);
    ASSERT_EQ_U(inplace[3], SPINEL_MUX_IID_ZIGBEE);
}

static void test_rcp_to_host_demux_and_stripping(void)
{
    uint8_t port_iid = 0xFFU;
    uint8_t out[32];

    /* IID 0 frame -> routed to port 0, header 0x87 stays 0x87 */
    const uint8_t rcp_iid0[] = {0x87, 0x06, 0x00, 0x70};
    size_t len = spinel_mux_rcp_to_host(rcp_iid0, sizeof(rcp_iid0), &port_iid, out, sizeof(out));
    ASSERT_EQ_U(len, sizeof(rcp_iid0));
    ASSERT_EQ_U(port_iid, SPINEL_MUX_IID_THREAD);
    ASSERT_EQ_U(out[0], 0x87U);
    ASSERT_TRUE(memcmp(out + 1, rcp_iid0 + 1, sizeof(rcp_iid0) - 1U) == 0);

    /* IID 1 frame -> routed to port 1, header 0x9C stripped to 0x8C (TID=C preserved) */
    const uint8_t rcp_iid1[] = {0x9C, 0x06, 0x02, 0x11, 0x22};
    len = spinel_mux_rcp_to_host(rcp_iid1, sizeof(rcp_iid1), &port_iid, out, sizeof(out));
    ASSERT_EQ_U(len, sizeof(rcp_iid1));
    ASSERT_EQ_U(port_iid, SPINEL_MUX_IID_ZIGBEE);
    ASSERT_EQ_U(out[0], 0x8CU);
    ASSERT_TRUE(memcmp(out + 1, rcp_iid1 + 1, sizeof(rcp_iid1) - 1U) == 0);

    /* Unknown IID 2 (0xA1) and IID 3 (0xB1) -> dropped (returns 0) */
    const uint8_t rcp_iid2[] = {0xA1, 0x06, 0x00};
    ASSERT_EQ_U(spinel_mux_rcp_to_host(rcp_iid2, sizeof(rcp_iid2), &port_iid, out, sizeof(out)), 0U);

    const uint8_t rcp_iid3[] = {0xB1, 0x06, 0x00};
    ASSERT_EQ_U(spinel_mux_rcp_to_host(rcp_iid3, sizeof(rcp_iid3), &port_iid, out, sizeof(out)), 0U);
}

static void test_dtr_reset_stack_builder(void)
{
    uint8_t hdlc[32];
    size_t enc_len = spinel_mux_build_reset_stack(SPINEL_MUX_IID_ZIGBEE, hdlc, sizeof(hdlc));
    ASSERT_TRUE(enc_len > 0U);
    ASSERT_EQ_U(hdlc[0], SPINEL_HDLC_FLAG);
    ASSERT_EQ_U(hdlc[enc_len - 1U], SPINEL_HDLC_FLAG);

    /* Feed through HDLC decoder and verify payload is [0x90, 0x01, 0x02] */
    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);
    uint8_t decoded[32];
    size_t dec_len = 0U;
    spinel_hdlc_result_t last = SPINEL_HDLC_RESULT_INCOMPLETE;

    for (size_t i = 0U; i < enc_len; i++) {
        last = spinel_hdlc_decoder_feed(&dec, hdlc[i], decoded, sizeof(decoded), &dec_len);
    }

    ASSERT_EQ_U(last, SPINEL_HDLC_RESULT_FRAME_OK);
    ASSERT_EQ_U(dec_len, 3U);
    ASSERT_EQ_U(decoded[0], 0x90U); /* FLG=10, IID=01, TID=0 */
    ASSERT_EQ_U(decoded[1], SPINEL_CMD_RESET);
    ASSERT_EQ_U(decoded[2], SPINEL_RESET_STACK);

    /* Thread (IID 0) RESET_STACK produces [0x80, 0x01, 0x02] */
    enc_len = spinel_mux_build_reset_stack(SPINEL_MUX_IID_THREAD, hdlc, sizeof(hdlc));
    ASSERT_TRUE(enc_len > 0U);
    spinel_hdlc_decoder_init(&dec);
    last = SPINEL_HDLC_RESULT_INCOMPLETE;
    for (size_t i = 0U; i < enc_len; i++) {
        last = spinel_hdlc_decoder_feed(&dec, hdlc[i], decoded, sizeof(decoded), &dec_len);
    }
    ASSERT_EQ_U(last, SPINEL_HDLC_RESULT_FRAME_OK);
    ASSERT_EQ_U(dec_len, 3U);
    ASSERT_EQ_U(decoded[0], 0x80U); /* FLG=10, IID=00, TID=0 */
    ASSERT_EQ_U(decoded[1], SPINEL_CMD_RESET);
    ASSERT_EQ_U(decoded[2], SPINEL_RESET_STACK);

    /* Invalid IID returns 0 */
    ASSERT_EQ_U(spinel_mux_build_reset_stack(2U, hdlc, sizeof(hdlc)), 0U);
}

/* Deterministic xorshift32 PRNG for reproducible chaos simulation */
static uint32_t sim_rng_next(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static uint8_t special_byte_bit(uint8_t b)
{
    switch (b) {
        case SPINEL_HDLC_FLAG:    return 0x01U;
        case SPINEL_HDLC_ESCAPE:  return 0x02U;
        case SPINEL_HDLC_XON:     return 0x04U;
        case SPINEL_HDLC_XOFF:    return 0x08U;
        case SPINEL_HDLC_SPECIAL: return 0x10U;
        default:                  return 0x00U;
    }
}

static uint8_t track_fcs_specials(const uint8_t *payload, size_t len)
{
    uint16_t fcs = SPINEL_HDLC_CRC_INIT;
    for (size_t i = 0U; i < len; i++) {
        fcs = spinel_hdlc_crc16_update(fcs, payload[i]);
    }
    fcs = (uint16_t)(fcs ^ 0xFFFFU);
    uint8_t lo = (uint8_t)(fcs & 0xFFU);
    uint8_t hi = (uint8_t)((fcs >> 8) & 0xFFU);
    return (uint8_t)(special_byte_bit(lo) | special_byte_bit(hi));
}

typedef struct {
    spinel_hdlc_decoder_t dec_cdc[SPINEL_MUX_NUM_PORTS];
    spinel_hdlc_decoder_t dec_rcp_rx;
    spinel_hdlc_decoder_t dec_uart_rx;
    spinel_hdlc_decoder_t dec_host_rx[SPINEL_MUX_NUM_PORTS];

    uint8_t expected_rcp[SPINEL_MUX_NUM_PORTS][SPINEL_HDLC_MAX_FRAME];
    size_t expected_rcp_len[SPINEL_MUX_NUM_PORTS];
    int expected_rcp_valid[SPINEL_MUX_NUM_PORTS];

    uint8_t expected_host[SPINEL_MUX_NUM_PORTS][SPINEL_HDLC_MAX_FRAME];
    size_t expected_host_len[SPINEL_MUX_NUM_PORTS];
    int expected_host_valid[SPINEL_MUX_NUM_PORTS];

    uint32_t thread_h2r_ok;
    uint32_t thread_r2h_ok;
    uint32_t zigbee_h2r_ok;
    uint32_t zigbee_r2h_ok;
    uint32_t zigbee_reset_seen;
    uint32_t zigbee_reset_leaked;
    uint32_t thread_reset_preserved;
    uint32_t dtr_reset_decoded_ok;
    uint32_t uart_corruptions_injected;
    uint32_t uart_corruptions_caught;
    uint32_t uart_corruptions_leaked;
    uint32_t usb_fs_packets_sent;
    uint32_t usb_fs_packets_recv;
    uint8_t payload_special_mask;
    uint8_t fcs_special_mask;
    int sim_error;
} dual_stack_sim_t;

static dual_stack_sim_t g_sim;

static void sim_feed_rcp_to_host_wire(
    dual_stack_sim_t *sim,
    const uint8_t *uart_bytes,
    size_t uart_len,
    int expect_corrupt)
{
    uint8_t rcp_decoded[SPINEL_HDLC_MAX_FRAME];
    size_t rcp_dec_len = 0U;
    int caught_err = 0;

    for (size_t i = 0U; i < uart_len; i++) {
        spinel_hdlc_result_t r = spinel_hdlc_decoder_feed(
            &sim->dec_uart_rx, uart_bytes[i], rcp_decoded, sizeof(rcp_decoded), &rcp_dec_len
        );

        if (r == SPINEL_HDLC_RESULT_INCOMPLETE) {
            continue;
        }
        if (r != SPINEL_HDLC_RESULT_FRAME_OK) {
            caught_err = 1;
            continue;
        }

        /* Valid HDLC frame decoded from RCP UART */
        if (expect_corrupt) {
            sim->uart_corruptions_leaked++;
            sim->sim_error = 1;
            continue;
        }

        uint8_t out_port = 0xFFU;
        uint8_t host_payload[SPINEL_HDLC_MAX_FRAME];
        size_t host_len = spinel_mux_rcp_to_host(
            rcp_decoded, rcp_dec_len, &out_port, host_payload, sizeof(host_payload)
        );
        if ((host_len == 0U) || (out_port >= SPINEL_MUX_NUM_PORTS)) {
            sim->sim_error = 1;
            continue;
        }

        /* Re-encode for USB CDC TX to host */
        uint8_t usb_tx_hdlc[SPINEL_HDLC_MAX_ENCODED];
        size_t usb_tx_len = spinel_hdlc_encode(
            host_payload, host_len, usb_tx_hdlc, sizeof(usb_tx_hdlc)
        );
        if (usb_tx_len == 0U) {
            sim->sim_error = 1;
            continue;
        }

        /* Slice USB TX into <= 64-byte USB Full-Speed packets */
        for (size_t off = 0U; off < usb_tx_len; off += 64U) {
            size_t chunk = (usb_tx_len - off > 64U) ? 64U : (usb_tx_len - off);
            sim->usb_fs_packets_recv++;
            for (size_t j = 0U; j < chunk; j++) {
                uint8_t host_rx[SPINEL_HDLC_MAX_FRAME];
                size_t host_rx_len = 0U;
                spinel_hdlc_result_t hr = spinel_hdlc_decoder_feed(
                    &sim->dec_host_rx[out_port],
                    usb_tx_hdlc[off + j],
                    host_rx,
                    sizeof(host_rx),
                    &host_rx_len
                );
                if (hr == SPINEL_HDLC_RESULT_FRAME_OK) {
                    if (!sim->expected_host_valid[out_port] ||
                        (host_rx_len != sim->expected_host_len[out_port]) ||
                        ((host_rx[0] & SPINEL_HEADER_IID_MASK) != 0U) ||
                        (memcmp(host_rx, sim->expected_host[out_port], host_rx_len) != 0)) {
                        sim->sim_error = 1;
                    } else {
                        sim->expected_host_valid[out_port] = 0;
                        if (out_port == SPINEL_MUX_IID_THREAD) {
                            sim->thread_r2h_ok++;
                        } else {
                            sim->zigbee_r2h_ok++;
                        }
                    }
                } else if (hr != SPINEL_HDLC_RESULT_INCOMPLETE) {
                    sim->sim_error = 1;
                }
            }
        }
    }

    if (expect_corrupt && caught_err) {
        sim->uart_corruptions_caught++;
    }
}

static void sim_feed_host_to_rcp_usb_chunk(
    dual_stack_sim_t *sim,
    uint8_t port_iid,
    const uint8_t *chunk,
    size_t chunk_len,
    int is_garbage)
{
    sim->usb_fs_packets_sent++;
    uint8_t cdc_decoded[SPINEL_HDLC_MAX_FRAME];
    size_t cdc_dec_len = 0U;

    for (size_t i = 0U; i < chunk_len; i++) {
        spinel_hdlc_result_t r = spinel_hdlc_decoder_feed(
            &sim->dec_cdc[port_iid], chunk[i], cdc_decoded, sizeof(cdc_decoded), &cdc_dec_len
        );
        if (r == SPINEL_HDLC_RESULT_INCOMPLETE) {
            continue;
        }
        if (r != SPINEL_HDLC_RESULT_FRAME_OK) {
            if (!is_garbage) {
                sim->sim_error = 1;
            }
            continue;
        }

        if (is_garbage) {
            /* ModemManager AT probes or truncated bytes must never form a valid frame */
            sim->sim_error = 1;
            continue;
        }

        /* Bridge stamps IID and normalizes Zigbee CMD_RESET */
        uint8_t muxed[SPINEL_HDLC_MAX_FRAME];
        size_t muxed_len = spinel_mux_host_to_rcp(
            port_iid, cdc_decoded, cdc_dec_len, muxed, sizeof(muxed)
        );
        if (muxed_len == 0U) {
            sim->sim_error = 1;
            continue;
        }

        sim->fcs_special_mask |= track_fcs_specials(muxed, muxed_len);

        uint8_t uart_tx_hdlc[SPINEL_HDLC_MAX_ENCODED];
        size_t uart_tx_len = spinel_hdlc_encode(
            muxed, muxed_len, uart_tx_hdlc, sizeof(uart_tx_hdlc)
        );
        if (uart_tx_len == 0U) {
            sim->sim_error = 1;
            continue;
        }

        /* Simulated MG24 RCP receives UART TX stream */
        for (size_t u = 0U; u < uart_tx_len; u++) {
            uint8_t rcp_in[SPINEL_HDLC_MAX_FRAME];
            size_t rcp_in_len = 0U;
            spinel_hdlc_result_t rr = spinel_hdlc_decoder_feed(
                &sim->dec_rcp_rx, uart_tx_hdlc[u], rcp_in, sizeof(rcp_in), &rcp_in_len
            );
            if (rr == SPINEL_HDLC_RESULT_INCOMPLETE) {
                continue;
            }
            if (rr != SPINEL_HDLC_RESULT_FRAME_OK) {
                sim->sim_error = 1;
                continue;
            }

            uint8_t rx_iid = (uint8_t)((rcp_in[0] >> SPINEL_HEADER_IID_SHIFT) & 0x03U);
            if (rx_iid != port_iid) {
                sim->sim_error = 1;
                continue;
            }

            /* Check Zigbee CMD_RESET normalization invariant */
            if ((rx_iid == SPINEL_MUX_IID_ZIGBEE) && (rcp_in_len >= 2U) &&
                (rcp_in[1] == SPINEL_CMD_RESET)) {
                sim->zigbee_reset_seen++;
                if ((rcp_in_len != 3U) || (rcp_in[2] != SPINEL_RESET_STACK)) {
                    sim->zigbee_reset_leaked++;
                    sim->sim_error = 1;
                }
            }
            if ((rx_iid == SPINEL_MUX_IID_THREAD) && (rcp_in_len >= 3U) &&
                (rcp_in[1] == SPINEL_CMD_RESET) && (rcp_in[2] == SPINEL_RESET_PLATFORM)) {
                sim->thread_reset_preserved++;
            }

            /* Verify byte-for-byte match against expected RCP frame */
            if (!sim->expected_rcp_valid[port_iid] ||
                (rcp_in_len != sim->expected_rcp_len[port_iid]) ||
                (memcmp(rcp_in, sim->expected_rcp[port_iid], rcp_in_len) != 0)) {
                sim->sim_error = 1;
                continue;
            }
            sim->expected_rcp_valid[port_iid] = 0;

            if (port_iid == SPINEL_MUX_IID_THREAD) {
                sim->thread_h2r_ok++;
            } else {
                sim->zigbee_h2r_ok++;
            }

            /* Build MG24 RCP response (keeps IID + TID, echoes transformed payload) */
            uint8_t rsp_rcp[SPINEL_HDLC_MAX_FRAME];
            size_t rsp_len = (rcp_in_len >= 12U) ? rcp_in_len : 12U;
            rsp_rcp[0] = rcp_in[0]; /* FLG=10, IID=port_iid, same TID */
            rsp_rcp[1] = 0x06U;     /* CMD_PROP_VALUE_IS */
            for (size_t k = 2U; k < rcp_in_len; k++) {
                rsp_rcp[k] = (uint8_t)(rcp_in[k] ^ 0xA5U);
            }
            for (size_t k = rcp_in_len; k < rsp_len; k++) {
                rsp_rcp[k] = (uint8_t)(k * 17U + port_iid);
            }
            /* Embed all 5 HDLC special bytes in response too */
            rsp_rcp[rsp_len - 5U] = SPINEL_HDLC_FLAG;
            rsp_rcp[rsp_len - 4U] = SPINEL_HDLC_ESCAPE;
            rsp_rcp[rsp_len - 3U] = SPINEL_HDLC_XON;
            rsp_rcp[rsp_len - 2U] = SPINEL_HDLC_XOFF;
            rsp_rcp[rsp_len - 1U] = SPINEL_HDLC_SPECIAL;

            /* Record expected host-side demuxed frame (IID stripped to 0) */
            memcpy(sim->expected_host[port_iid], rsp_rcp, rsp_len);
            sim->expected_host[port_iid][0] = (uint8_t)(rsp_rcp[0] & SPINEL_HEADER_CLEAR_IID);
            sim->expected_host_len[port_iid] = rsp_len;
            sim->expected_host_valid[port_iid] = 1;

            sim->fcs_special_mask |= track_fcs_specials(rsp_rcp, rsp_len);

            uint8_t uart_rx_hdlc[SPINEL_HDLC_MAX_ENCODED];
            size_t uart_rx_len = spinel_hdlc_encode(
                rsp_rcp, rsp_len, uart_rx_hdlc, sizeof(uart_rx_hdlc)
            );
            if (uart_rx_len == 0U) {
                sim->sim_error = 1;
                continue;
            }

            sim_feed_rcp_to_host_wire(sim, uart_rx_hdlc, uart_rx_len, 0);
        }
    }
}

static size_t sim_build_host_frame(
    uint8_t port_iid,
    uint32_t seq,
    uint32_t *rng,
    uint8_t *host_payload,
    uint8_t *expected_rcp,
    size_t *expected_rcp_len,
    uint8_t *payload_special_mask)
{
    uint8_t tid = (uint8_t)((seq + (uint32_t)port_iid * 7U) & 0x0FU);
    uint8_t hdr = (uint8_t)(SPINEL_HEADER_FLG_VALID | tid);
    size_t len = 0U;

    if ((port_iid == SPINEL_MUX_IID_ZIGBEE) && ((seq % 50U) == 0U)) {
        /* 100 Zigbee CMD_RESET frames covering PLATFORM, BOOTLOADER, and bare 2-byte */
        host_payload[0] = hdr;
        host_payload[1] = SPINEL_CMD_RESET;
        uint32_t kind = (seq / 50U) % 3U;
        if (kind == 0U) {
            host_payload[2] = SPINEL_RESET_PLATFORM;
            len = 3U;
        } else if (kind == 1U) {
            host_payload[2] = SPINEL_RESET_BOOTLOADER;
            len = 3U;
        } else {
            len = 2U; /* bare CMD_RESET */
        }

        expected_rcp[0] = (uint8_t)((hdr & SPINEL_HEADER_CLEAR_IID) |
                                    ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT));
        expected_rcp[1] = SPINEL_CMD_RESET;
        expected_rcp[2] = SPINEL_RESET_STACK;
        *expected_rcp_len = 3U;
        return len;
    }

    if ((port_iid == SPINEL_MUX_IID_THREAD) && ((seq % 500U) == 0U)) {
        /* Thread CMD_RESET(RESET_PLATFORM) must pass through untouched */
        host_payload[0] = hdr;
        host_payload[1] = SPINEL_CMD_RESET;
        host_payload[2] = SPINEL_RESET_PLATFORM;
        len = 3U;

        memcpy(expected_rcp, host_payload, len);
        *expected_rcp_len = len;
        return len;
    }

    /* Realistic Spinel frames (16..200 bytes, occasionally up to 300 bytes -> multi-packet USB FS) */
    uint32_t r = sim_rng_next(rng);
    len = ((seq % 40U) == 0U) ? (220U + (size_t)(r % 81U)) : (16U + (size_t)(r % 165U));

    host_payload[0] = hdr;
    host_payload[1] = (uint8_t)(0x02U + (seq % 4U)); /* PROP_VALUE_GET/SET/INSERT/REMOVE */
    host_payload[2] = port_iid;
    host_payload[3] = (uint8_t)(seq & 0xFFU);
    host_payload[4] = (uint8_t)((seq >> 8) & 0xFFU);
    host_payload[5] = (uint8_t)((seq >> 16) & 0xFFU);

    for (size_t i = 6U; i < len; i++) {
        host_payload[i] = (uint8_t)(sim_rng_next(rng) & 0xFFU);
    }

    /* Guarantee all 5 HDLC special bytes appear in payload */
    host_payload[6]  = SPINEL_HDLC_FLAG;
    host_payload[7]  = SPINEL_HDLC_ESCAPE;
    host_payload[8]  = SPINEL_HDLC_XON;
    host_payload[9]  = SPINEL_HDLC_XOFF;
    host_payload[10] = SPINEL_HDLC_SPECIAL;

    for (size_t i = 0U; i < len; i++) {
        *payload_special_mask |= special_byte_bit(host_payload[i]);
    }

    memcpy(expected_rcp, host_payload, len);
    expected_rcp[0] = (uint8_t)((hdr & SPINEL_HEADER_CLEAR_IID) |
                                ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT));
    *expected_rcp_len = len;
    return len;
}

static void test_10k_dual_stack_chaos_simulation(void)
{
    memset(&g_sim, 0, sizeof(g_sim));
    spinel_hdlc_decoder_init(&g_sim.dec_cdc[SPINEL_MUX_IID_THREAD]);
    spinel_hdlc_decoder_init(&g_sim.dec_cdc[SPINEL_MUX_IID_ZIGBEE]);
    spinel_hdlc_decoder_init(&g_sim.dec_rcp_rx);
    spinel_hdlc_decoder_init(&g_sim.dec_uart_rx);
    spinel_hdlc_decoder_init(&g_sim.dec_host_rx[SPINEL_MUX_IID_THREAD]);
    spinel_hdlc_decoder_init(&g_sim.dec_host_rx[SPINEL_MUX_IID_ZIGBEE]);

    uint32_t rng = 0x20261204U;
    const uint32_t frames_per_stack = 5000U;

    for (uint32_t seq = 0U; seq < frames_per_stack; seq++) {
        /* 1) Build one Thread (CDC 0) and one Zigbee (CDC 1) Spinel frame */
        uint8_t th_payload[SPINEL_HDLC_MAX_FRAME];
        uint8_t zb_payload[SPINEL_HDLC_MAX_FRAME];
        size_t th_len = sim_build_host_frame(
            SPINEL_MUX_IID_THREAD, seq, &rng,
            th_payload,
            g_sim.expected_rcp[SPINEL_MUX_IID_THREAD],
            &g_sim.expected_rcp_len[SPINEL_MUX_IID_THREAD],
            &g_sim.payload_special_mask
        );
        g_sim.expected_rcp_valid[SPINEL_MUX_IID_THREAD] = 1;

        size_t zb_len = sim_build_host_frame(
            SPINEL_MUX_IID_ZIGBEE, seq, &rng,
            zb_payload,
            g_sim.expected_rcp[SPINEL_MUX_IID_ZIGBEE],
            &g_sim.expected_rcp_len[SPINEL_MUX_IID_ZIGBEE],
            &g_sim.payload_special_mask
        );
        g_sim.expected_rcp_valid[SPINEL_MUX_IID_ZIGBEE] = 1;

        g_sim.fcs_special_mask |= track_fcs_specials(th_payload, th_len);
        g_sim.fcs_special_mask |= track_fcs_specials(zb_payload, zb_len);

        uint8_t th_hdlc[SPINEL_HDLC_MAX_ENCODED];
        uint8_t zb_hdlc[SPINEL_HDLC_MAX_ENCODED];
        size_t th_hdlc_len = spinel_hdlc_encode(th_payload, th_len, th_hdlc, sizeof(th_hdlc));
        size_t zb_hdlc_len = spinel_hdlc_encode(zb_payload, zb_len, zb_hdlc, sizeof(zb_hdlc));
        ASSERT_TRUE(th_hdlc_len > 0U);
        ASSERT_TRUE(zb_hdlc_len > 0U);

        /* Interleave 64-byte USB Full-Speed packets across CDC 0 and CDC 1 */
        size_t th_off = 0U;
        size_t zb_off = 0U;
        while ((th_off < th_hdlc_len) || (zb_off < zb_hdlc_len)) {
            if (th_off < th_hdlc_len) {
                size_t chunk = (th_hdlc_len - th_off > 64U) ? 64U : (th_hdlc_len - th_off);
                sim_feed_host_to_rcp_usb_chunk(&g_sim, SPINEL_MUX_IID_THREAD, th_hdlc + th_off, chunk, 0);
                th_off += chunk;
            }
            if (zb_off < zb_hdlc_len) {
                size_t chunk = (zb_hdlc_len - zb_off > 64U) ? 64U : (zb_hdlc_len - zb_off);
                sim_feed_host_to_rcp_usb_chunk(&g_sim, SPINEL_MUX_IID_ZIGBEE, zb_hdlc + zb_off, chunk, 0);
                zb_off += chunk;
            }
        }

        /* 2) Inject 25 Zigbee host crashes (every 200 rounds) */
        if ((seq % 200U) == 100U) {
            /* Mid-frame truncation ending right on 0x7D escape byte */
            const uint8_t truncated_escape[] = {
                SPINEL_HDLC_FLAG, 0x85U, 0x02U, 0x10U, 0x20U, SPINEL_HDLC_ESCAPE
            };
            sim_feed_host_to_rcp_usb_chunk(
                &g_sim, SPINEL_MUX_IID_ZIGBEE, truncated_escape, sizeof(truncated_escape), 1
            );
            ASSERT_EQ_U(g_sim.dec_cdc[SPINEL_MUX_IID_ZIGBEE].state, SPINEL_HDLC_STATE_ESCAPE);

            /* ModemManager AT/ATI probe garbage arriving on CDC 1 */
            const uint8_t mm_probe[] = "AT\r\nATI\r\nAT+CGMM\r\n";
            sim_feed_host_to_rcp_usb_chunk(
                &g_sim, SPINEL_MUX_IID_ZIGBEE, mm_probe, sizeof(mm_probe) - 1U, 1
            );

            /* CDC 1 DTR falling edge: reset CDC 1 decoder and inject RESET_STACK on IID 1 */
            spinel_hdlc_decoder_init(&g_sim.dec_cdc[SPINEL_MUX_IID_ZIGBEE]);

            uint8_t reset_hdlc[32];
            size_t reset_len = spinel_mux_build_reset_stack(
                SPINEL_MUX_IID_ZIGBEE, reset_hdlc, sizeof(reset_hdlc)
            );
            ASSERT_TRUE(reset_len > 0U);

            /* Feed DTR RESET_STACK into the live MG24 RCP decoder */
            uint8_t rcp_rst[SPINEL_HDLC_MAX_FRAME];
            size_t rcp_rst_len = 0U;
            spinel_hdlc_result_t last_r = SPINEL_HDLC_RESULT_INCOMPLETE;
            for (size_t k = 0U; k < reset_len; k++) {
                last_r = spinel_hdlc_decoder_feed(
                    &g_sim.dec_rcp_rx, reset_hdlc[k], rcp_rst, sizeof(rcp_rst), &rcp_rst_len
                );
            }
            ASSERT_EQ_U(last_r, SPINEL_HDLC_RESULT_FRAME_OK);
            ASSERT_EQ_U(rcp_rst_len, 3U);
            ASSERT_EQ_U(rcp_rst[0], 0x90U); /* FLG=10, IID=01, TID=0 */
            ASSERT_EQ_U(rcp_rst[1], SPINEL_CMD_RESET);
            ASSERT_EQ_U(rcp_rst[2], SPINEL_RESET_STACK);
            g_sim.dtr_reset_decoded_ok++;
        }

        /* 3) Inject 50 single-bit UART corruptions on the radio->bridge stream (every 100 rounds) */
        if ((seq % 100U) == 50U) {
            uint8_t bad_iid = (uint8_t)((seq / 100U) & 1U);
            uint8_t bad_payload[24];
            bad_payload[0] = (uint8_t)(SPINEL_HEADER_FLG_VALID |
                                       ((bad_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT) |
                                       (seq & 0x0FU));
            bad_payload[1] = 0x06U;
            for (size_t b = 2U; b < sizeof(bad_payload); b++) {
                bad_payload[b] = (uint8_t)(sim_rng_next(&rng) & 0xFFU);
            }

            uint8_t bad_hdlc[SPINEL_HDLC_MAX_ENCODED];
            size_t bad_len = spinel_hdlc_encode(
                bad_payload, sizeof(bad_payload), bad_hdlc, sizeof(bad_hdlc)
            );
            ASSERT_TRUE(bad_len > 6U);

            /* Flip exactly one bit strictly inside the HDLC body/FCS */
            size_t flip_pos = 1U + (size_t)(sim_rng_next(&rng) % (uint32_t)(bad_len - 2U));
            uint8_t flip_mask = (uint8_t)(1U << (sim_rng_next(&rng) % 8U));
            bad_hdlc[flip_pos] ^= flip_mask;

            g_sim.uart_corruptions_injected++;
            sim_feed_rcp_to_host_wire(&g_sim, bad_hdlc, bad_len, 1);
        }

        ASSERT_EQ_U(g_sim.sim_error, 0U);
    }

    /* Final assertions */
    ASSERT_EQ_U(g_sim.sim_error, 0U);
    ASSERT_EQ_U(g_sim.thread_h2r_ok, 5000U);
    ASSERT_EQ_U(g_sim.thread_r2h_ok, 5000U);
    ASSERT_EQ_U(g_sim.zigbee_h2r_ok, 5000U);
    ASSERT_EQ_U(g_sim.zigbee_r2h_ok, 5000U);
    ASSERT_EQ_U(g_sim.zigbee_reset_seen, 100U);
    ASSERT_EQ_U(g_sim.zigbee_reset_leaked, 0U);
    ASSERT_EQ_U(g_sim.thread_reset_preserved, 10U);
    ASSERT_EQ_U(g_sim.dtr_reset_decoded_ok, 25U);
    ASSERT_EQ_U(g_sim.uart_corruptions_injected, 50U);
    ASSERT_EQ_U(g_sim.uart_corruptions_caught, 50U);
    ASSERT_EQ_U(g_sim.uart_corruptions_leaked, 0U);
    ASSERT_EQ_U(g_sim.payload_special_mask, 0x1FU);
    ASSERT_EQ_U(g_sim.fcs_special_mask, 0x1FU);

    printf("  [10k-sim] Thread H2R=%u/5000 R2H=%u/5000 | Zigbee H2R=%u/5000 R2H=%u/5000\n",
           g_sim.thread_h2r_ok, g_sim.thread_r2h_ok,
           g_sim.zigbee_h2r_ok, g_sim.zigbee_r2h_ok);
    printf("  [10k-sim] Zigbee CMD_RESET normalized=%u leaked=%u | Thread RESET_PLATFORM preserved=%u\n",
           g_sim.zigbee_reset_seen, g_sim.zigbee_reset_leaked, g_sim.thread_reset_preserved);
    printf("  [10k-sim] DTR RESET_STACK decoded=%u/25 | UART bit-flips caught=%u/50 leaked=%u\n",
           g_sim.dtr_reset_decoded_ok, g_sim.uart_corruptions_caught, g_sim.uart_corruptions_leaked);
    printf("  [10k-sim] USB FS 64B pkts TX=%u RX=%u | special_mask payload=0x%02X fcs=0x%02X\n",
           g_sim.usb_fs_packets_sent, g_sim.usb_fs_packets_recv,
           g_sim.payload_special_mask, g_sim.fcs_special_mask);
}

static uint16_t ref_crc16_bitwise(uint16_t crc, uint8_t byte)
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

static void test_crc16_lut_matches_bitwise_reference(void)
{
    const uint16_t seeds[] = {0xFFFFU, 0x0000U, 0x1234U, 0xA55AU, 0xF0B8U};
    for (size_t s = 0U; s < (sizeof(seeds) / sizeof(seeds[0])); s++) {
        for (unsigned b = 0U; b < 256U; b++) {
            uint16_t expected = ref_crc16_bitwise(seeds[s], (uint8_t)b);
            uint16_t actual = spinel_hdlc_crc16_update(seeds[s], (uint8_t)b);
            ASSERT_EQ_U(actual, expected);
        }
    }
}

static void test_hdlc_double_escape_abort_counter_separation(void)
{
    const uint8_t valid_payload[] = {0x83, 0x06, 0x01, 0xBE, 0xEF};
    uint8_t valid_hdlc[64];
    size_t valid_len = spinel_hdlc_encode(valid_payload, sizeof(valid_payload), valid_hdlc, sizeof(valid_hdlc));
    ASSERT_TRUE(valid_len > 0U);

    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);
    uint8_t out[SPINEL_HDLC_MAX_FRAME];
    size_t out_len = 0U;

    /* Leading flag + partial data + double escape 0x7D 0x7D + garbage + 0x7E */
    ASSERT_EQ_U(spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_FLAG, out, sizeof(out), &out_len), SPINEL_HDLC_RESULT_INCOMPLETE);
    ASSERT_EQ_U(spinel_hdlc_decoder_feed(&dec, 0x81U, out, sizeof(out), &out_len), SPINEL_HDLC_RESULT_INCOMPLETE);
    ASSERT_EQ_U(spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_ESCAPE, out, sizeof(out), &out_len), SPINEL_HDLC_RESULT_INCOMPLETE);
    ASSERT_EQ_U(spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_ESCAPE, out, sizeof(out), &out_len), SPINEL_HDLC_RESULT_ABORT);
    ASSERT_EQ_U(dec.state, SPINEL_HDLC_STATE_ABORTED);
    ASSERT_EQ_U(dec.abort_count, 1U);
    ASSERT_EQ_U(dec.overflow_count, 0U);

    /* Bytes before next 0x7E are silently ignored (even another 0x7D) */
    const uint8_t trailing_garbage[] = {0x41U, 0x42U, SPINEL_HDLC_ESCAPE, 0x43U};
    for (size_t i = 0U; i < sizeof(trailing_garbage); i++) {
        ASSERT_EQ_U(
            spinel_hdlc_decoder_feed(&dec, trailing_garbage[i], out, sizeof(out), &out_len),
            SPINEL_HDLC_RESULT_INCOMPLETE
        );
    }

    /* Closing 0x7E resets frame and returns INCOMPLETE without incrementing overflow_count */
    ASSERT_EQ_U(
        spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_FLAG, out, sizeof(out), &out_len),
        SPINEL_HDLC_RESULT_INCOMPLETE
    );
    ASSERT_EQ_U(dec.state, SPINEL_HDLC_STATE_DATA);
    ASSERT_EQ_U(dec.abort_count, 1U);
    ASSERT_EQ_U(dec.overflow_count, 0U);

    /* Immediately followed by a valid frame (skipping leading flag since previous 0x7E synchronized) */
    spinel_hdlc_result_t last = SPINEL_HDLC_RESULT_INCOMPLETE;
    for (size_t i = 1U; i < valid_len; i++) {
        last = spinel_hdlc_decoder_feed(&dec, valid_hdlc[i], out, sizeof(out), &out_len);
    }
    ASSERT_EQ_U(last, SPINEL_HDLC_RESULT_FRAME_OK);
    ASSERT_EQ_U(dec.frame_count, 1U);
    ASSERT_EQ_U(dec.abort_count, 1U);
    ASSERT_EQ_U(dec.overflow_count, 0U);
    ASSERT_EQ_U(out_len, sizeof(valid_payload));
    ASSERT_TRUE(memcmp(out, valid_payload, sizeof(valid_payload)) == 0);
}

static void test_hdlc_exact_512_roundtrip_and_513_rejection(void)
{
    uint8_t payload[SPINEL_HDLC_MAX_FRAME + 1U];
    payload[0] = 0x85U;
    payload[1] = 0x02U;
    for (size_t i = 2U; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i & 0xFFU);
    }
    /* Ensure special bytes appear in exact-512 payload */
    payload[10] = SPINEL_HDLC_FLAG;
    payload[11] = SPINEL_HDLC_ESCAPE;
    payload[12] = SPINEL_HDLC_XON;
    payload[13] = SPINEL_HDLC_XOFF;
    payload[14] = SPINEL_HDLC_SPECIAL;

    /* Exact 512-byte encode + decode roundtrip */
    uint8_t encoded[SPINEL_HDLC_MAX_ENCODED];
    size_t enc_len = spinel_hdlc_encode(payload, SPINEL_HDLC_MAX_FRAME, encoded, sizeof(encoded));
    ASSERT_TRUE(enc_len > SPINEL_HDLC_MAX_FRAME + 4U);
    ASSERT_TRUE(enc_len <= SPINEL_HDLC_MAX_ENCODED);

    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);
    uint8_t decoded[SPINEL_HDLC_MAX_FRAME];
    size_t dec_len = 0U;
    spinel_hdlc_result_t last = SPINEL_HDLC_RESULT_INCOMPLETE;
    for (size_t i = 0U; i < enc_len; i++) {
        last = spinel_hdlc_decoder_feed(&dec, encoded[i], decoded, sizeof(decoded), &dec_len);
    }
    ASSERT_EQ_U(last, SPINEL_HDLC_RESULT_FRAME_OK);
    ASSERT_EQ_U(dec_len, SPINEL_HDLC_MAX_FRAME);
    ASSERT_TRUE(memcmp(decoded, payload, SPINEL_HDLC_MAX_FRAME) == 0);

    /* 513-byte rejection across encode, host_to_rcp, rcp_to_host */
    ASSERT_EQ_U(spinel_hdlc_encode(payload, SPINEL_HDLC_MAX_FRAME + 1U, encoded, sizeof(encoded)), 0U);
    uint8_t mux_out[SPINEL_HDLC_MAX_FRAME + 1U];
    uint8_t port_iid = 0U;
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(SPINEL_MUX_IID_THREAD, payload, SPINEL_HDLC_MAX_FRAME + 1U, mux_out, sizeof(mux_out)),
        0U
    );
    ASSERT_EQ_U(
        spinel_mux_rcp_to_host(payload, SPINEL_HDLC_MAX_FRAME + 1U, &port_iid, mux_out, sizeof(mux_out)),
        0U
    );

    /* 513-byte payload + 2-byte FCS (= 515 bytes) fed to HDLC decoder triggers OVERFLOW */
    spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_FLAG, decoded, sizeof(decoded), &dec_len);
    for (size_t i = 0U; i < SPINEL_HDLC_MAX_FRAME + SPINEL_HDLC_FCS_SIZE + 1U; i++) {
        ASSERT_EQ_U(
            spinel_hdlc_decoder_feed(&dec, 0x33U, decoded, sizeof(decoded), &dec_len),
            SPINEL_HDLC_RESULT_INCOMPLETE
        );
    }
    ASSERT_EQ_U(
        spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_FLAG, decoded, sizeof(decoded), &dec_len),
        SPINEL_HDLC_RESULT_OVERFLOW
    );
    ASSERT_EQ_U(dec.overflow_count, 1U);
}

static void test_insufficient_out_cap_across_all_apis(void)
{
    /* 1) spinel_hdlc_encode: every cap < enc_len returns 0 */
    const uint8_t payload[] = {0x81, 0x02, SPINEL_HDLC_FLAG, SPINEL_HDLC_ESCAPE, 0x55};
    uint8_t full_enc[64];
    size_t full_len = spinel_hdlc_encode(payload, sizeof(payload), full_enc, sizeof(full_enc));
    ASSERT_TRUE(full_len > 0U);

    uint8_t small_enc[64];
    for (size_t cap = 0U; cap < full_len; cap++) {
        ASSERT_EQ_U(spinel_hdlc_encode(payload, sizeof(payload), small_enc, cap), 0U);
    }
    ASSERT_EQ_U(spinel_hdlc_encode(payload, sizeof(payload), small_enc, full_len), full_len);

    /* 2) spinel_hdlc_decoder_feed: out_cap < payload_len -> OVERFLOW */
    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);
    uint8_t small_dec[4];
    size_t dec_len = 0U;
    spinel_hdlc_result_t last = SPINEL_HDLC_RESULT_INCOMPLETE;
    for (size_t i = 0U; i < full_len; i++) {
        last = spinel_hdlc_decoder_feed(&dec, full_enc[i], small_dec, sizeof(small_dec), &dec_len);
    }
    ASSERT_EQ_U(last, SPINEL_HDLC_RESULT_OVERFLOW);
    ASSERT_EQ_U(dec.overflow_count, 1U);

    /* 3) spinel_mux_host_to_rcp: insufficient out_cap (normal and Zigbee bare reset expansion) */
    uint8_t out[8];
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(SPINEL_MUX_IID_THREAD, payload, sizeof(payload), out, sizeof(payload) - 1U),
        0U
    );
    const uint8_t zb_bare_reset[] = {0x81, SPINEL_CMD_RESET};
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(SPINEL_MUX_IID_ZIGBEE, zb_bare_reset, sizeof(zb_bare_reset), out, 2U),
        0U
    );
    ASSERT_EQ_U(
        spinel_mux_host_to_rcp(SPINEL_MUX_IID_ZIGBEE, zb_bare_reset, sizeof(zb_bare_reset), out, 3U),
        3U
    );

    /* 4) spinel_mux_rcp_to_host: insufficient out_cap */
    uint8_t port_iid = 0xFFU;
    ASSERT_EQ_U(
        spinel_mux_rcp_to_host(payload, sizeof(payload), &port_iid, out, sizeof(payload) - 1U),
        0U
    );

    /* 5) spinel_mux_build_reset_stack: every cap < reset_len returns 0 */
    uint8_t rst[32];
    size_t rst_len = spinel_mux_build_reset_stack(SPINEL_MUX_IID_ZIGBEE, rst, sizeof(rst));
    ASSERT_TRUE(rst_len > 0U);
    for (size_t cap = 0U; cap < rst_len; cap++) {
        ASSERT_EQ_U(spinel_mux_build_reset_stack(SPINEL_MUX_IID_ZIGBEE, rst, cap), 0U);
    }
}

static void test_in_place_short_frame_and_null_args(void)
{
    /* 1) In-place spinel_mux_host_to_rcp (Thread, Zigbee normal, Zigbee bare reset 2->3) */
    uint8_t buf[16] = {0x85, 0x02, 0xAA, 0xBB};
    size_t len = spinel_mux_host_to_rcp(SPINEL_MUX_IID_ZIGBEE, buf, 4U, buf, sizeof(buf));
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(buf[0], 0x95U);
    ASSERT_EQ_U(buf[1], 0x02U);
    ASSERT_EQ_U(buf[2], 0xAAU);
    ASSERT_EQ_U(buf[3], 0xBBU);

    buf[0] = 0x86U;
    buf[1] = SPINEL_CMD_RESET;
    len = spinel_mux_host_to_rcp(SPINEL_MUX_IID_ZIGBEE, buf, 2U, buf, sizeof(buf));
    ASSERT_EQ_U(len, 3U);
    ASSERT_EQ_U(buf[0], 0x96U);
    ASSERT_EQ_U(buf[1], SPINEL_CMD_RESET);
    ASSERT_EQ_U(buf[2], SPINEL_RESET_STACK);

    /* 2) In-place spinel_mux_rcp_to_host */
    uint8_t port_iid = 0xFFU;
    uint8_t rcp_buf[16] = {0x9DU, 0x06U, 0x11U, 0x22U};
    len = spinel_mux_rcp_to_host(rcp_buf, 4U, &port_iid, rcp_buf, sizeof(rcp_buf));
    ASSERT_EQ_U(len, 4U);
    ASSERT_EQ_U(port_iid, SPINEL_MUX_IID_ZIGBEE);
    ASSERT_EQ_U(rcp_buf[0], 0x8DU);
    ASSERT_EQ_U(rcp_buf[1], 0x06U);
    ASSERT_EQ_U(rcp_buf[2], 0x11U);
    ASSERT_EQ_U(rcp_buf[3], 0x22U);

    /* 3) Short frames (len 0 and 1) rejected */
    uint8_t short_in[2] = {0x81, 0x02};
    uint8_t out[16];
    ASSERT_EQ_U(spinel_mux_host_to_rcp(0U, short_in, 0U, out, sizeof(out)), 0U);
    ASSERT_EQ_U(spinel_mux_host_to_rcp(0U, short_in, 1U, out, sizeof(out)), 0U);
    ASSERT_EQ_U(spinel_mux_rcp_to_host(short_in, 0U, &port_iid, out, sizeof(out)), 0U);
    ASSERT_EQ_U(spinel_mux_rcp_to_host(short_in, 1U, &port_iid, out, sizeof(out)), 0U);

    /* Short HDLC frame (<= 2 bytes between flags) -> FCS_ERROR */
    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);
    size_t dec_len = 0U;
    spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_FLAG, out, sizeof(out), &dec_len);
    spinel_hdlc_decoder_feed(&dec, 0x81U, out, sizeof(out), &dec_len);
    spinel_hdlc_decoder_feed(&dec, 0x02U, out, sizeof(out), &dec_len);
    ASSERT_EQ_U(
        spinel_hdlc_decoder_feed(&dec, SPINEL_HDLC_FLAG, out, sizeof(out), &dec_len),
        SPINEL_HDLC_RESULT_FCS_ERROR
    );
    ASSERT_EQ_U(dec.fcs_error_count, 1U);

    /* 4) NULL / 0 argument checks across all APIs */
    spinel_hdlc_decoder_init(NULL);
    ASSERT_EQ_U(spinel_hdlc_decoder_feed(NULL, 0x7EU, out, sizeof(out), &dec_len), SPINEL_HDLC_RESULT_INCOMPLETE);

    /* Valid frame with NULL out_frame or NULL out_len -> OVERFLOW */
    uint8_t enc[32];
    size_t enc_len = spinel_hdlc_encode(short_in, 2U, enc, sizeof(enc));
    ASSERT_TRUE(enc_len > 0U);
    spinel_hdlc_decoder_init(&dec);
    spinel_hdlc_result_t r = SPINEL_HDLC_RESULT_INCOMPLETE;
    for (size_t i = 0U; i < enc_len; i++) {
        r = spinel_hdlc_decoder_feed(&dec, enc[i], NULL, sizeof(out), &dec_len);
    }
    ASSERT_EQ_U(r, SPINEL_HDLC_RESULT_OVERFLOW);

    spinel_hdlc_decoder_init(&dec);
    for (size_t i = 0U; i < enc_len; i++) {
        r = spinel_hdlc_decoder_feed(&dec, enc[i], out, sizeof(out), NULL);
    }
    ASSERT_EQ_U(r, SPINEL_HDLC_RESULT_OVERFLOW);

    ASSERT_EQ_U(spinel_hdlc_encode(NULL, 2U, enc, sizeof(enc)), 0U);
    ASSERT_EQ_U(spinel_hdlc_encode(short_in, 0U, enc, sizeof(enc)), 0U);
    ASSERT_EQ_U(spinel_hdlc_encode(short_in, 2U, NULL, sizeof(enc)), 0U);

    ASSERT_EQ_U(spinel_mux_host_to_rcp(0U, NULL, 2U, out, sizeof(out)), 0U);
    ASSERT_EQ_U(spinel_mux_host_to_rcp(0U, short_in, 2U, NULL, sizeof(out)), 0U);

    ASSERT_EQ_U(spinel_mux_rcp_to_host(NULL, 2U, &port_iid, out, sizeof(out)), 0U);
    ASSERT_EQ_U(spinel_mux_rcp_to_host(short_in, 2U, NULL, out, sizeof(out)), 0U);
    ASSERT_EQ_U(spinel_mux_rcp_to_host(short_in, 2U, &port_iid, NULL, sizeof(out)), 0U);

    ASSERT_EQ_U(spinel_mux_build_reset_stack(0U, NULL, sizeof(enc)), 0U);
}

typedef struct {
    uint8_t frames[8][SPINEL_HDLC_MAX_FRAME];
    size_t lens[8];
    size_t count;
    int rewrite_zigbee_in_place;
    int bad_state_seen;
    spinel_hdlc_decoder_t *dec;
} feed_buf_capture_t;

static void feed_buf_capture_cb(uint8_t *frame, size_t len, void *ctx)
{
    feed_buf_capture_t *cap = (feed_buf_capture_t *)ctx;
    if ((cap->dec != NULL) &&
        ((cap->dec->len != 0U) || (cap->dec->state != SPINEL_HDLC_STATE_DATA))) {
        cap->bad_state_seen = 1;
    }

    size_t out_len = len;
    if (cap->rewrite_zigbee_in_place) {
        out_len = spinel_mux_host_to_rcp(
            SPINEL_MUX_IID_ZIGBEE, frame, len, frame, SPINEL_HDLC_MAX_FRAME
        );
    }

    if (cap->count < 8U) {
        if (out_len <= SPINEL_HDLC_MAX_FRAME) {
            memcpy(cap->frames[cap->count], frame, out_len);
        }
        cap->lens[cap->count] = out_len;
        cap->count++;
    }
}

static void test_hdlc_feed_buf_chunked_zero_copy(void)
{
    /* 1) Multi-frame single chunk (including shared single 0x7E delimiter & all 5 special bytes) */
    const uint8_t p1[] = {0x81, 0x02, SPINEL_HDLC_FLAG, SPINEL_HDLC_ESCAPE, SPINEL_HDLC_XON};
    const uint8_t p2[] = {0x82, 0x06, SPINEL_HDLC_XOFF, SPINEL_HDLC_SPECIAL, 0xAA, 0x55};
    const uint8_t p3[] = {0x83, 0x03, 0x01};
    uint8_t e1[64], e2[64], e3[64];
    size_t l1 = spinel_hdlc_encode(p1, sizeof(p1), e1, sizeof(e1));
    size_t l2 = spinel_hdlc_encode(p2, sizeof(p2), e2, sizeof(e2));
    size_t l3 = spinel_hdlc_encode(p3, sizeof(p3), e3, sizeof(e3));
    ASSERT_TRUE((l1 > 0U) && (l2 > 0U) && (l3 > 0U));

    uint8_t stream[256];
    size_t pos = 0U;
    memcpy(stream + pos, e1, l1);
    pos += l1;
    /* Back-to-back flags between e1 and e2 */
    memcpy(stream + pos, e2, l2);
    pos += l2;
    /* Shared single 0x7E delimiter between e2 and e3 (skip e3 leading flag) */
    memcpy(stream + pos, e3 + 1U, l3 - 1U);
    pos += (l3 - 1U);

    spinel_hdlc_decoder_t dec;
    spinel_hdlc_decoder_init(&dec);
    feed_buf_capture_t cap;
    memset(&cap, 0, sizeof(cap));
    cap.dec = &dec;

    spinel_hdlc_decoder_feed_buf(&dec, stream, pos, feed_buf_capture_cb, &cap);
    ASSERT_EQ_U(cap.bad_state_seen, 0U);
    ASSERT_EQ_U(cap.count, 3U);
    ASSERT_EQ_U(dec.frame_count, 3U);
    ASSERT_EQ_U(cap.lens[0], sizeof(p1));
    ASSERT_TRUE(memcmp(cap.frames[0], p1, sizeof(p1)) == 0);
    ASSERT_EQ_U(cap.lens[1], sizeof(p2));
    ASSERT_TRUE(memcmp(cap.frames[1], p2, sizeof(p2)) == 0);
    ASSERT_EQ_U(cap.lens[2], sizeof(p3));
    ASSERT_TRUE(memcmp(cap.frames[2], p3, sizeof(p3)) == 0);

    /* 2) Split frames across odd chunk sizes (1, 2, 3 bytes - splits escape sequences & FCS) */
    spinel_hdlc_decoder_init(&dec);
    memset(&cap, 0, sizeof(cap));
    cap.dec = &dec;
    size_t off = 0U;
    size_t step = 1U;
    while (off < pos) {
        size_t chunk = ((pos - off) < step) ? (pos - off) : step;
        spinel_hdlc_decoder_feed_buf(&dec, stream + off, chunk, feed_buf_capture_cb, &cap);
        off += chunk;
        step = (step % 3U) + 1U;
    }
    ASSERT_EQ_U(cap.bad_state_seen, 0U);
    ASSERT_EQ_U(cap.count, 3U);
    ASSERT_EQ_U(dec.frame_count, 3U);
    ASSERT_TRUE(memcmp(cap.frames[0], p1, sizeof(p1)) == 0);
    ASSERT_TRUE(memcmp(cap.frames[1], p2, sizeof(p2)) == 0);
    ASSERT_TRUE(memcmp(cap.frames[2], p3, sizeof(p3)) == 0);

    /* 3) Double-escape abort + RFC 1662 abort + FCS error + recovery in a single chunk */
    spinel_hdlc_decoder_init(&dec);
    memset(&cap, 0, sizeof(cap));
    cap.dec = &dec;
    pos = 0U;
    /* Double-escape 0x7D 0x7D + trailing garbage + 0x7E */
    stream[pos++] = SPINEL_HDLC_FLAG;
    stream[pos++] = 0x81U;
    stream[pos++] = SPINEL_HDLC_ESCAPE;
    stream[pos++] = SPINEL_HDLC_ESCAPE;
    stream[pos++] = 0x41U;
    stream[pos++] = SPINEL_HDLC_ESCAPE;
    stream[pos++] = 0x42U;
    stream[pos++] = SPINEL_HDLC_FLAG;
    /* RFC 1662 abort 0x7D 0x7E */
    stream[pos++] = 0x82U;
    stream[pos++] = SPINEL_HDLC_ESCAPE;
    stream[pos++] = SPINEL_HDLC_FLAG;
    /* Short / bad FCS frame */
    stream[pos++] = 0x81U;
    stream[pos++] = 0x02U;
    stream[pos++] = SPINEL_HDLC_FLAG;
    /* Immediately followed by valid frame p1 (reusing previous 0x7E) */
    memcpy(stream + pos, e1 + 1U, l1 - 1U);
    pos += (l1 - 1U);

    spinel_hdlc_decoder_feed_buf(&dec, stream, pos, feed_buf_capture_cb, &cap);
    ASSERT_EQ_U(cap.count, 1U);
    ASSERT_EQ_U(dec.frame_count, 1U);
    ASSERT_EQ_U(dec.abort_count, 2U);
    ASSERT_EQ_U(dec.fcs_error_count, 1U);
    ASSERT_EQ_U(dec.overflow_count, 0U);
    ASSERT_EQ_U(cap.lens[0], sizeof(p1));
    ASSERT_TRUE(memcmp(cap.frames[0], p1, sizeof(p1)) == 0);

    /* 4) Overflow (> 514 bytes) + recovery in a single chunk */
    spinel_hdlc_decoder_init(&dec);
    memset(&cap, 0, sizeof(cap));
    cap.dec = &dec;
    uint8_t ovf_stream[SPINEL_HDLC_MAX_FRAME + 128U];
    size_t opos = 0U;
    ovf_stream[opos++] = SPINEL_HDLC_FLAG;
    for (size_t i = 0U; i < SPINEL_HDLC_MAX_FRAME + SPINEL_HDLC_FCS_SIZE + 5U; i++) {
        ovf_stream[opos++] = 0x5AU;
    }
    ovf_stream[opos++] = SPINEL_HDLC_FLAG;
    /* Immediately followed by valid frame p2 */
    memcpy(ovf_stream + opos, e2 + 1U, l2 - 1U);
    opos += (l2 - 1U);

    spinel_hdlc_decoder_feed_buf(&dec, ovf_stream, opos, feed_buf_capture_cb, &cap);
    ASSERT_EQ_U(dec.overflow_count, 1U);
    ASSERT_EQ_U(dec.frame_count, 1U);
    ASSERT_EQ_U(cap.count, 1U);
    ASSERT_EQ_U(cap.lens[0], sizeof(p2));
    ASSERT_TRUE(memcmp(cap.frames[0], p2, sizeof(p2)) == 0);

    /* 5) In-place 2->3 byte Zigbee CMD_RESET expansion inside callback + next frame intact */
    const uint8_t zb_bare_reset[] = {0x84, SPINEL_CMD_RESET};
    const uint8_t zb_follow[] = {0x85, 0x02, 0x01, 0xCC};
    uint8_t ez1[32], ez2[32];
    size_t lz1 = spinel_hdlc_encode(zb_bare_reset, sizeof(zb_bare_reset), ez1, sizeof(ez1));
    size_t lz2 = spinel_hdlc_encode(zb_follow, sizeof(zb_follow), ez2, sizeof(ez2));
    ASSERT_TRUE((lz1 > 0U) && (lz2 > 0U));

    pos = 0U;
    memcpy(stream + pos, ez1, lz1);
    pos += lz1;
    memcpy(stream + pos, ez2 + 1U, lz2 - 1U);
    pos += (lz2 - 1U);

    spinel_hdlc_decoder_init(&dec);
    memset(&cap, 0, sizeof(cap));
    cap.dec = &dec;
    cap.rewrite_zigbee_in_place = 1;

    spinel_hdlc_decoder_feed_buf(&dec, stream, pos, feed_buf_capture_cb, &cap);
    ASSERT_EQ_U(cap.bad_state_seen, 0U);
    ASSERT_EQ_U(cap.count, 2U);
    ASSERT_EQ_U(dec.frame_count, 2U);
    /* First frame expanded in-place from 2 -> 3 bytes with IID 1 + RESET_STACK */
    ASSERT_EQ_U(cap.lens[0], 3U);
    ASSERT_EQ_U(cap.frames[0][0], 0x94U);
    ASSERT_EQ_U(cap.frames[0][1], SPINEL_CMD_RESET);
    ASSERT_EQ_U(cap.frames[0][2], SPINEL_RESET_STACK);
    /* Second frame unaffected and stamped with IID 1 */
    ASSERT_EQ_U(cap.lens[1], sizeof(zb_follow));
    ASSERT_EQ_U(cap.frames[1][0], 0x95U);
    ASSERT_EQ_U(cap.frames[1][1], 0x02U);
    ASSERT_EQ_U(cap.frames[1][2], 0x01U);
    ASSERT_EQ_U(cap.frames[1][3], 0xCCU);

    /* 6) NULL / zero-length argument safety */
    spinel_hdlc_decoder_feed_buf(NULL, stream, pos, feed_buf_capture_cb, &cap);
    spinel_hdlc_decoder_feed_buf(&dec, NULL, pos, feed_buf_capture_cb, &cap);
    spinel_hdlc_decoder_feed_buf(&dec, stream, 0U, feed_buf_capture_cb, &cap);
    spinel_hdlc_decoder_feed_buf(&dec, e1, l1, NULL, NULL);
    ASSERT_EQ_U(dec.frame_count, 3U);
}

static void test_cmd_mode_parser(void)
{
    cmd_mode_parser_t p;

    /* NULL safety */
    cmd_mode_parser_init(NULL);
    ASSERT_EQ_U(cmd_mode_parser_feed(NULL, (uint8_t)'i'), CMD_MODE_EVENT_NONE);

    /* 'i' / 'I' with CR/LF stays in command mode, followed by 'x' which exits */
    cmd_mode_parser_init(&p);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'\r'), CMD_MODE_EVENT_NONE);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'\n'), CMD_MODE_EVENT_NONE);
    cmd_mode_event_t ev = cmd_mode_parser_feed(&p, (uint8_t)'i');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_INFO);
    ASSERT_TRUE(!cmd_mode_event_exits(ev));
    ev = cmd_mode_parser_feed(&p, (uint8_t)'I');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_INFO);
    ASSERT_TRUE(!cmd_mode_event_exits(ev));
    /* 's' / 'S' (read-only health stats) also stays in command mode */
    ev = cmd_mode_parser_feed(&p, (uint8_t)'s');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_STATS);
    ASSERT_TRUE(!cmd_mode_event_exits(ev));
    ev = cmd_mode_parser_feed(&p, (uint8_t)'S');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_STATS);
    ASSERT_TRUE(!cmd_mode_event_exits(ev));
    ev = cmd_mode_parser_feed(&p, (uint8_t)'t');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_MG24_TELEM);
    ASSERT_TRUE(!cmd_mode_event_exits(ev));
    ev = cmd_mode_parser_feed(&p, (uint8_t)'T');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_MG24_TELEM);
    ASSERT_TRUE(!cmd_mode_event_exits(ev));
    ev = cmd_mode_parser_feed(&p, (uint8_t)'c');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_CHAN_QUERY);
    ASSERT_TRUE(!cmd_mode_event_exits(ev));
    ev = cmd_mode_parser_feed(&p, (uint8_t)'C');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_CHAN_QUERY);
    ASSERT_TRUE(!cmd_mode_event_exits(ev));
    ev = cmd_mode_parser_feed(&p, (uint8_t)'x');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_EXIT);
    ASSERT_TRUE(cmd_mode_event_exits(ev));

    /* Split 1-byte reads with intervening CR/LF for be, bz, re, rz (case-insensitive) */
    cmd_mode_parser_init(&p);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'b'), CMD_MODE_EVENT_NONE);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'\r'), CMD_MODE_EVENT_NONE);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'\n'), CMD_MODE_EVENT_NONE);
    ev = cmd_mode_parser_feed(&p, (uint8_t)'E');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_ESP_BOOTLOADER);
    ASSERT_TRUE(cmd_mode_event_exits(ev));
    ASSERT_EQ_U(p.pending, 0U);

    cmd_mode_parser_init(&p);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'B'), CMD_MODE_EVENT_NONE);
    ev = cmd_mode_parser_feed(&p, (uint8_t)'z');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_MG24_BOOTLOADER);
    ASSERT_TRUE(cmd_mode_event_exits(ev));

    cmd_mode_parser_init(&p);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'r'), CMD_MODE_EVENT_NONE);
    ev = cmd_mode_parser_feed(&p, (uint8_t)'e');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_ESP_REBOOT);
    ASSERT_TRUE(cmd_mode_event_exits(ev));

    cmd_mode_parser_init(&p);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'R'), CMD_MODE_EVENT_NONE);
    ev = cmd_mode_parser_feed(&p, (uint8_t)'Z');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_MG24_REBOOT);
    ASSERT_TRUE(cmd_mode_event_exits(ev));

    /* Unknown 1-byte and 2-byte commands exit and clear pending */
    cmd_mode_parser_init(&p);
    ev = cmd_mode_parser_feed(&p, (uint8_t)'q');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_UNKNOWN);
    ASSERT_TRUE(cmd_mode_event_exits(ev));

    cmd_mode_parser_init(&p);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'b'), CMD_MODE_EVENT_NONE);
    ev = cmd_mode_parser_feed(&p, (uint8_t)'x');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_UNKNOWN);
    ASSERT_TRUE(cmd_mode_event_exits(ev));
    ASSERT_EQ_U(p.pending, 0U);

    cmd_mode_parser_init(&p);
    ASSERT_EQ_U(cmd_mode_parser_feed(&p, (uint8_t)'r'), CMD_MODE_EVENT_NONE);
    ev = cmd_mode_parser_feed(&p, (uint8_t)'q');
    ASSERT_EQ_U(ev, CMD_MODE_EVENT_UNKNOWN);
    ASSERT_TRUE(cmd_mode_event_exits(ev));
    ASSERT_EQ_U(p.pending, 0U);
}

static void test_bridge_ctrl_magic_baud_and_timeout(void)
{
    bridge_ctrl_fsm_t fsm;
    bridge_ctrl_init(&fsm, BRIDGE_CTRL_DEFAULT_BAUD);

    /* NULL and out-of-range interface safety */
    bridge_ctrl_init(NULL, 460800U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(NULL, 0U, 150U, 1000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 1U, 150U, 1000ULL), BRIDGE_ACT_NONE);

    /* 1) Magic 150 -> 300 -> 1200 within 5s triggers command mode */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 1000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);

    /* Duplicate magic baudrate (e.g. OS repeating 150 / 300) does not break sequence */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 1000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);

    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 2000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);

    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 3000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);

    /* Exact 5.0s boundary (6000000 - 1000000 == 5000000) still succeeds */
    uint32_t act = bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 6000000ULL);
    ASSERT_EQ_U(act, BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER);
    ASSERT_TRUE(fsm.cmd_mode_enabled);
    ASSERT_EQ_U(fsm.magic_stage, 0U);

    /* Exit command mode */
    ASSERT_EQ_U(bridge_ctrl_exit_cmd_mode(&fsm), BRIDGE_ACT_RESET_CMD_PARSER);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);

    /* 2) >5s timeout resets stage so late 1200 does NOT trigger */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 10000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 11000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);

    /* 5s + 1us later: times out and resets stage to 0 */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 15000001ULL), BRIDGE_ACT_NONE);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);
    ASSERT_EQ_U(fsm.magic_stage, 0U);

    /* Fresh 150 immediately after timeout starts a new sequence cleanly */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 15000002ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 16000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 17000000ULL),
        BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER
    );
    ASSERT_TRUE(fsm.cmd_mode_enabled);
}

static void test_bridge_ctrl_intervening_baud_resets_magic_stage(void)
{
    bridge_ctrl_fsm_t fsm;
    bridge_ctrl_init(&fsm, BRIDGE_CTRL_DEFAULT_BAUD);

    /* 1) Intervening operational/unexpected baud after stage 1 (150) resets magic_stage to 0 */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 1000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 460800U, 1200000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 0U);
    ASSERT_EQ_U(fsm.magic_start_us, 0ULL);

    /* Following 300 -> 1200 must NOT enter command mode / arm bootloader */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 1400000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 0U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 1600000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 0U);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);

    /* 2) Intervening unexpected baud after stage 2 (150 -> 300) resets magic_stage to 0 */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 2000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 2200000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 57600U, 2400000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 0U);
    ASSERT_EQ_U(fsm.magic_start_us, 0ULL);

    /* Subsequent 1200 must NOT enter command mode */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 2600000ULL), BRIDGE_ACT_NONE);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);
    ASSERT_EQ_U(fsm.magic_stage, 0U);

    /* 3) Intervening OS-default open bauds (9600/115200) in normal mode are ignored cleanly */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 3000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 9600U, 3050000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 3100000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 115200U, 3150000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 3200000ULL),
        BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER
    );
    ASSERT_TRUE(fsm.cmd_mode_enabled);
    ASSERT_EQ_U(fsm.magic_stage, 0U);

    /* 4) In bootloader mode:
     *    - magic_stage == 0 + 115200 still applies UART coding normally
     *    - 150 -> 115200 -> 300 -> 115200 -> 1200 ignores OS-default open bauds and enters cmd mode
     *    - non-magic, non-OS-default baud (57600) during magic_stage > 0 aborts AND applies UART coding */
    bridge_ctrl_enter_boot(&fsm);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_coding(&fsm, 0U, 115200U, 3900000ULL),
        BRIDGE_ACT_APPLY_UART_CODING
    );
    ASSERT_EQ_U(fsm.magic_stage, 0U);
    ASSERT_TRUE(fsm.in_boot);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);

    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 4000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 115200U, 4050000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 4100000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 115200U, 4150000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 4200000ULL),
        BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER
    );
    ASSERT_TRUE(fsm.cmd_mode_enabled);
    ASSERT_TRUE(fsm.in_boot);
    ASSERT_EQ_U(fsm.magic_stage, 0U);

    bridge_ctrl_enter_boot(&fsm);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 4500000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_coding(&fsm, 0U, 57600U, 4600000ULL),
        BRIDGE_ACT_APPLY_UART_CODING
    );
    ASSERT_EQ_U(fsm.magic_stage, 0U);
    ASSERT_TRUE(fsm.in_boot);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);
}

static void test_bridge_ctrl_boot_auto_exit(void)
{
    bridge_ctrl_fsm_t fsm;
    bridge_ctrl_init(&fsm, 0U); /* 0 falls back to BRIDGE_CTRL_DEFAULT_BAUD (460800) */
    ASSERT_EQ_U(fsm.default_baud, 460800U);

    /* Normal mode: 115200 and 460800 are ignored (UART stays locked at 460800) */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 115200U, 1000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 460800U, 2000ULL), BRIDGE_ACT_NONE);

    /* Enter MG24 bootloader ('bz') */
    uint32_t act = bridge_ctrl_enter_boot(&fsm);
    ASSERT_EQ_U(act, BRIDGE_ACT_RESET_CMD_PARSER);
    ASSERT_TRUE(fsm.in_boot);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);

    /* 115200 in boot mode applies UART line coding and stays in_boot */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 115200U, 3000ULL), BRIDGE_ACT_APPLY_UART_CODING);
    ASSERT_TRUE(fsm.in_boot);

    /* CDC 1 line coding in boot mode is ignored */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 1U, 460800U, 4000ULL), BRIDGE_ACT_NONE);
    ASSERT_TRUE(fsm.in_boot);

    /* CDC 0 set to 460800 in boot mode auto-exits to MultiPAN and resets all decoders */
    act = bridge_ctrl_on_line_coding(&fsm, 0U, 460800U, 5000ULL);
    ASSERT_EQ_U(
        act,
        BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN |
        BRIDGE_ACT_RESET_CDC0_DECODER |
        BRIDGE_ACT_RESET_CDC1_DECODER |
        BRIDGE_ACT_RESET_UART_DECODER
    );
    ASSERT_TRUE(!fsm.in_boot);

    /* Explicit exit_boot ('rz') also clears in_boot and resets decoders + cmd parser */
    bridge_ctrl_enter_boot(&fsm);
    ASSERT_TRUE(fsm.in_boot);
    act = bridge_ctrl_exit_boot(&fsm);
    ASSERT_EQ_U(
        act,
        BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN |
        BRIDGE_ACT_RESET_CDC0_DECODER |
        BRIDGE_ACT_RESET_CDC1_DECODER |
        BRIDGE_ACT_RESET_UART_DECODER |
        BRIDGE_ACT_RESET_CMD_PARSER
    );
    ASSERT_TRUE(!fsm.in_boot);
}

static void test_bridge_ctrl_dtr_and_umount(void)
{
    bridge_ctrl_fsm_t fsm;
    bridge_ctrl_init(&fsm, BRIDGE_CTRL_DEFAULT_BAUD);

    /* NULL and out-of-range checks */
    ASSERT_EQ_U(bridge_ctrl_on_line_state(NULL, 0U, false), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 2U, false), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_umount(NULL), BRIDGE_ACT_NONE);

    /* 1) Normal mode: DTR 0->1 does nothing; DTR 1->0 clears TX + resets decoder + sends RESET_STACK on both ports */
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 0U, true), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_state(&fsm, 0U, false),
        BRIDGE_ACT_CLEAR_USB_TX | BRIDGE_ACT_RESET_CDC0_DECODER | BRIDGE_ACT_SEND_THREAD_RESET_STACK
    );
    /* Repeated DTR=0 does not re-fire */
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 0U, false), BRIDGE_ACT_NONE);

    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 1U, true), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_state(&fsm, 1U, false),
        BRIDGE_ACT_CLEAR_USB_TX | BRIDGE_ACT_RESET_CDC1_DECODER | BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK
    );

    /* 2) Command mode: CDC 0 DTR 1->0 MUST suppress CLEAR_USB_TX AND SEND_THREAD_RESET_STACK so "cmd> " is never wiped! */
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 0U, true), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 1U, true), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 100ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 200ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 300ULL),
        BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER
    );
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 0U, false), BRIDGE_ACT_NONE);
    /* Meanwhile CDC 1 is still in normal MultiPAN mode (in_boot == false) */
    ASSERT_EQ_U(
        bridge_ctrl_on_line_state(&fsm, 1U, false),
        BRIDGE_ACT_CLEAR_USB_TX | BRIDGE_ACT_RESET_CDC1_DECODER | BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK
    );

    /* 3) Bootloader mode: CDC 0 DTR 1->0 MUST suppress CLEAR_USB_TX AND SEND_THREAD_RESET_STACK so Gecko banner is never wiped;
     *    CDC 1 DTR 1->0 clears stale TX but does NOT inject RESET_STACK while MG24 is in bootloader. */
    bridge_ctrl_enter_boot(&fsm);
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 0U, true), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 0U, false), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 1U, true), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 1U, false), BRIDGE_ACT_CLEAR_USB_TX);
    bridge_ctrl_exit_boot(&fsm);

    /* 4) on_umount clears prev_dtr[0..1], cmd_mode_enabled, magic_stage, and signals decoder + parser reset */
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 0U, true), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 1U, true), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 1000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 2000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 3000ULL),
        BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER
    );
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 4000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);

    uint32_t act = bridge_ctrl_on_umount(&fsm);
    ASSERT_EQ_U(
        act,
        BRIDGE_ACT_CLEAR_USB_TX |
        BRIDGE_ACT_RESET_CDC0_DECODER |
        BRIDGE_ACT_RESET_CDC1_DECODER |
        BRIDGE_ACT_RESET_CMD_PARSER |
        BRIDGE_ACT_SEND_THREAD_RESET_STACK |
        BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK
    );
    ASSERT_TRUE(!fsm.cdc_prev_dtr[0]);
    ASSERT_TRUE(!fsm.cdc_prev_dtr[1]);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);
    ASSERT_EQ_U(fsm.magic_stage, 0U);

    /* Post-remount DTR=0 MUST NOT fire spurious DTR-fall or Zigbee RESET_STACK */
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 0U, false), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state(&fsm, 1U, false), BRIDGE_ACT_NONE);

    /* 5) Timestamped DTR debounce: < 250 ms DTR 1->0 pulse is ignored; >= 250 ms fires disconnect */
    ASSERT_EQ_U(bridge_ctrl_on_line_state_at(&fsm, 0U, true, 1000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state_at(&fsm, 0U, false, 1249999ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state_at(&fsm, 0U, true, 2000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_state_at(&fsm, 0U, false, 2250000ULL),
        BRIDGE_ACT_CLEAR_USB_TX | BRIDGE_ACT_RESET_CDC0_DECODER | BRIDGE_ACT_SEND_THREAD_RESET_STACK
    );
    ASSERT_EQ_U(bridge_ctrl_on_line_state_at(&fsm, 1U, true, 3000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state_at(&fsm, 1U, false, 3100000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_state_at(&fsm, 1U, true, 4000000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_state_at(&fsm, 1U, false, 4250000ULL),
        BRIDGE_ACT_CLEAR_USB_TX | BRIDGE_ACT_RESET_CDC1_DECODER | BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK
    );
}

static void test_bridge_ctrl_host_ready(void)
{
    bridge_ctrl_fsm_t fsm;
    bridge_ctrl_init(&fsm, BRIDGE_CTRL_DEFAULT_BAUD);

    /* NULL and out-of-range safety */
    ASSERT_TRUE(!bridge_ctrl_host_ready(NULL, 0U, true, true));
    ASSERT_TRUE(!bridge_ctrl_host_ready(&fsm, 2U, true, true));

    /* Found on real ZBT-2 hardware (2026-12-05): HA OTBR 3.5.0 serialx/aiospinel
     * clears DTR=0 (`ModemPins[!dtr !rts]`) before sending Spinel CMD_RESET.
     * Regression test: normal mode MUST gate on `ready` (not `connected`/DTR=1). */
    ASSERT_TRUE(bridge_ctrl_host_ready(&fsm, 0U, false, true));
    ASSERT_TRUE(!bridge_ctrl_host_ready(&fsm, 0U, true, false));
    ASSERT_TRUE(bridge_ctrl_host_ready(&fsm, 1U, false, true));
    ASSERT_TRUE(!bridge_ctrl_host_ready(&fsm, 1U, true, false));

    /* Command mode: both CDC 0 and CDC 1 gate on `ready` */
    bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 100ULL);
    bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 200ULL);
    bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 300ULL);
    ASSERT_TRUE(bridge_ctrl_host_ready(&fsm, 0U, false, true));
    ASSERT_TRUE(!bridge_ctrl_host_ready(&fsm, 0U, true, false));
    ASSERT_TRUE(bridge_ctrl_host_ready(&fsm, 1U, false, true));
    ASSERT_TRUE(!bridge_ctrl_host_ready(&fsm, 1U, true, false));

    /* Bootloader mode: CDC 0 gates on `ready`, CDC 1 is suppressed (`false`) */
    bridge_ctrl_enter_boot(&fsm);
    ASSERT_TRUE(bridge_ctrl_host_ready(&fsm, 0U, false, true));
    ASSERT_TRUE(!bridge_ctrl_host_ready(&fsm, 0U, true, false));
    ASSERT_TRUE(!bridge_ctrl_host_ready(&fsm, 1U, true, true));
    ASSERT_TRUE(!bridge_ctrl_host_ready(&fsm, 1U, false, true));
}

static void test_bridge_ctrl_2m_boot_exit_cmd_auto_exit_and_umount(void)
{
    bridge_ctrl_fsm_t fsm;
    bridge_ctrl_init(&fsm, 2000000U);
    ASSERT_EQ_U(fsm.default_baud, 2000000U);

    /* 1) Found on real ZBT-2 hardware (2026-12-05): host flashers reopen CDC 0 at
     *    460800 after MG24 bootloader even when internal PCB UART is 2000000. */
    bridge_ctrl_enter_boot(&fsm);
    ASSERT_TRUE(fsm.in_boot);
    uint32_t act = bridge_ctrl_on_line_coding(&fsm, 0U, 460800U, 1000ULL);
    ASSERT_EQ_U(
        act,
        BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN |
        BRIDGE_ACT_RESET_CDC0_DECODER |
        BRIDGE_ACT_RESET_CDC1_DECODER |
        BRIDGE_ACT_RESET_UART_DECODER
    );
    ASSERT_TRUE(!fsm.in_boot);

    /* Also exits in_boot on fsm->default_baud (2000000) */
    bridge_ctrl_enter_boot(&fsm);
    ASSERT_TRUE(fsm.in_boot);
    act = bridge_ctrl_on_line_coding(&fsm, 0U, 2000000U, 2000ULL);
    ASSERT_EQ_U(
        act,
        BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN |
        BRIDGE_ACT_RESET_CDC0_DECODER |
        BRIDGE_ACT_RESET_CDC1_DECODER |
        BRIDGE_ACT_RESET_UART_DECODER
    );
    ASSERT_TRUE(!fsm.in_boot);

    /* 2) Duplicate magic bauds (150 -> 150 -> 300 -> 300 -> 1200) trigger cleanly */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 10000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 20000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 30000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 40000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 2U);
    act = bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 50000ULL);
    ASSERT_EQ_U(act, BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER);
    ASSERT_TRUE(fsm.cmd_mode_enabled);

    /* 3) Stuck cmd_mode_enabled auto-exits when host sets 460800 (or 2000000) */
    act = bridge_ctrl_on_line_coding(&fsm, 0U, 460800U, 60000ULL);
    ASSERT_EQ_U(act, BRIDGE_ACT_RESET_CMD_PARSER | BRIDGE_ACT_RESET_CDC0_DECODER);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);
    ASSERT_EQ_U(fsm.magic_stage, 0U);

    /* Re-enter cmd_mode and auto-exit on 2000000 */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 70000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 300U, 80000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(
        bridge_ctrl_on_line_coding(&fsm, 0U, 1200U, 90000ULL),
        BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER
    );
    ASSERT_TRUE(fsm.cmd_mode_enabled);
    act = bridge_ctrl_on_line_coding(&fsm, 0U, 2000000U, 100000ULL);
    ASSERT_EQ_U(act, BRIDGE_ACT_RESET_CMD_PARSER | BRIDGE_ACT_RESET_CDC0_DECODER);
    ASSERT_TRUE(!fsm.cmd_mode_enabled);

    /* Mid-magic 460800 resets partial magic_stage */
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 150U, 110000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 1U);
    ASSERT_EQ_U(bridge_ctrl_on_line_coding(&fsm, 0U, 460800U, 120000ULL), BRIDGE_ACT_NONE);
    ASSERT_EQ_U(fsm.magic_stage, 0U);

    /* 4) bridge_ctrl_on_umount(): normal mode flushes USB TX + resets both IIDs;
     *    in_boot mode flushes USB TX WITHOUT injecting RESET_STACK. */
    act = bridge_ctrl_on_umount(&fsm);
    ASSERT_EQ_U(
        act,
        BRIDGE_ACT_CLEAR_USB_TX |
        BRIDGE_ACT_RESET_CDC0_DECODER |
        BRIDGE_ACT_RESET_CDC1_DECODER |
        BRIDGE_ACT_RESET_CMD_PARSER |
        BRIDGE_ACT_SEND_THREAD_RESET_STACK |
        BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK
    );

    bridge_ctrl_enter_boot(&fsm);
    act = bridge_ctrl_on_umount(&fsm);
    ASSERT_EQ_U(
        act,
        BRIDGE_ACT_CLEAR_USB_TX |
        BRIDGE_ACT_RESET_CDC0_DECODER |
        BRIDGE_ACT_RESET_CDC1_DECODER |
        BRIDGE_ACT_RESET_CMD_PARSER
    );
    ASSERT_TRUE(fsm.in_boot);
}

/* =========================================================================
 * Deterministic UART FIFO overrun & single-byte drop regression tests
 * ========================================================================= */

#define UART_SIM_BYTE_TIME_2MBPS_NS    (5000ULL)
#define UART_SIM_BYTE_TIME_460K8_NS    (21701ULL)
#define UART_SIM_MG24_RX_FIFO_CAP      (16U)
#define UART_SIM_ESP32_RX_FIFO_CAP     (128U)
#define UART_SIM_MG24_RTS_HIGH_WATER   (12U)
#define UART_SIM_ESP32_RTS_HIGH_WATER  (96U)
#define UART_SIM_RAIL_PREEMPT_MIN_NS   (100000ULL)
#define UART_SIM_RAIL_PREEMPT_MAX_NS   (150000ULL)
#define UART_SIM_RADIO_TX_TIMEOUT_NS   (5000000000ULL)

#define UART_SIM_CMD_PROP_VALUE_SET    ((uint8_t)0x03U)
#define UART_SIM_CMD_PROP_VALUE_IS     ((uint8_t)0x06U)
#define UART_SIM_PROP_LAST_STATUS      ((uint8_t)0x00U)
#define UART_SIM_PROP_STREAM_RAW       ((uint8_t)0x71U)
#define UART_SIM_STATUS_OK             ((uint8_t)0x00U)
#define UART_SIM_STATUS_PARSE_ERROR    ((uint8_t)0x02U)

typedef enum {
    UART_SIM_FLOW_CTRL_NONE = 0,
    UART_SIM_FLOW_CTRL_RTS_CTS = 1
} uart_sim_flow_ctrl_t;

typedef struct {
    uint64_t now_ns;
    uint32_t rng_state;
    uint64_t byte_time_ns;
    uart_sim_flow_ctrl_t flow_ctrl;
    uint8_t mg24_fifo[UART_SIM_MG24_RX_FIFO_CAP];
    size_t mg24_fifo_len;
    uint8_t esp32_fifo[UART_SIM_ESP32_RX_FIFO_CAP];
    size_t esp32_fifo_len;
    uint64_t mg24_preempt_until_ns;
    uint64_t next_rail_preempt_ns;
    uint32_t mg24_rx_overruns;
    uint32_t esp32_rx_overruns;
    uint32_t rts_stalls;
} uart_sim_uart_link_t;

static uint64_t uart_sim_rng_range(uint32_t *state, uint64_t lo, uint64_t hi)
{
    uint64_t span = hi - lo + 1ULL;
    return lo + ((uint64_t)sim_rng_next(state) % span);
}

static void uart_sim_uart_init(
    uart_sim_uart_link_t *link,
    uint32_t seed,
    uint64_t byte_time_ns,
    uart_sim_flow_ctrl_t flow_ctrl)
{
    memset(link, 0, sizeof(*link));
    link->rng_state = (seed != 0U) ? seed : 0x6D2B79F5U;
    link->byte_time_ns = byte_time_ns;
    link->flow_ctrl = flow_ctrl;
    link->next_rail_preempt_ns = uart_sim_rng_range(&link->rng_state, 25000ULL, 75000ULL);
}

static size_t uart_sim_uart_transmit_h2r(
    uart_sim_uart_link_t *link,
    const uint8_t *wire,
    size_t wire_len,
    uint8_t *delivered,
    size_t delivered_cap)
{
    size_t out_len = 0U;

    for (size_t i = 0U; i < wire_len; i++) {
        if ((link->flow_ctrl == UART_SIM_FLOW_CTRL_RTS_CTS) &&
            (link->mg24_fifo_len >= UART_SIM_MG24_RTS_HIGH_WATER)) {
            if (link->now_ns < link->mg24_preempt_until_ns) {
                link->now_ns = link->mg24_preempt_until_ns;
            }
            link->rts_stalls++;
            for (size_t k = 0U; k < link->mg24_fifo_len; k++) {
                if (out_len < delivered_cap) {
                    delivered[out_len++] = link->mg24_fifo[k];
                }
            }
            link->mg24_fifo_len = 0U;
        }

        link->now_ns += link->byte_time_ns;

        if ((link->now_ns >= link->next_rail_preempt_ns) &&
            (link->now_ns >= link->mg24_preempt_until_ns)) {
            uint64_t dur = uart_sim_rng_range(
                &link->rng_state, UART_SIM_RAIL_PREEMPT_MIN_NS, UART_SIM_RAIL_PREEMPT_MAX_NS
            );
            link->mg24_preempt_until_ns = link->now_ns + dur;
            uint64_t gap = uart_sim_rng_range(&link->rng_state, 40000ULL, 120000ULL);
            link->next_rail_preempt_ns = link->mg24_preempt_until_ns + gap;
        }

        if (link->mg24_fifo_len < UART_SIM_MG24_RX_FIFO_CAP) {
            link->mg24_fifo[link->mg24_fifo_len++] = wire[i];
        } else {
            link->mg24_rx_overruns++;
        }

        if (link->now_ns >= link->mg24_preempt_until_ns) {
            for (size_t k = 0U; k < link->mg24_fifo_len; k++) {
                if (out_len < delivered_cap) {
                    delivered[out_len++] = link->mg24_fifo[k];
                }
            }
            link->mg24_fifo_len = 0U;
        }
    }

    if (link->now_ns < link->mg24_preempt_until_ns) {
        link->now_ns = link->mg24_preempt_until_ns;
    }
    for (size_t k = 0U; k < link->mg24_fifo_len; k++) {
        if (out_len < delivered_cap) {
            delivered[out_len++] = link->mg24_fifo[k];
        }
    }
    link->mg24_fifo_len = 0U;
    return out_len;
}

static size_t uart_sim_uart_transmit_r2h(
    uart_sim_uart_link_t *link,
    const uint8_t *wire,
    size_t wire_len,
    uint8_t *delivered,
    size_t delivered_cap)
{
    size_t out_len = 0U;
    uint64_t esp_dur = uart_sim_rng_range(&link->rng_state, 30000ULL, 80000ULL);
    uint64_t esp_start = link->now_ns + (link->byte_time_ns * 4ULL);
    uint64_t esp_end = esp_start + esp_dur;

    for (size_t i = 0U; i < wire_len; i++) {
        if ((link->flow_ctrl == UART_SIM_FLOW_CTRL_RTS_CTS) &&
            (link->esp32_fifo_len >= UART_SIM_ESP32_RTS_HIGH_WATER)) {
            if (link->now_ns < esp_end) {
                link->now_ns = esp_end;
            }
            link->rts_stalls++;
            for (size_t k = 0U; k < link->esp32_fifo_len; k++) {
                if (out_len < delivered_cap) {
                    delivered[out_len++] = link->esp32_fifo[k];
                }
            }
            link->esp32_fifo_len = 0U;
        }

        link->now_ns += link->byte_time_ns;

        if (link->esp32_fifo_len < UART_SIM_ESP32_RX_FIFO_CAP) {
            link->esp32_fifo[link->esp32_fifo_len++] = wire[i];
        } else {
            link->esp32_rx_overruns++;
        }

        if ((link->now_ns < esp_start) || (link->now_ns >= esp_end)) {
            for (size_t k = 0U; k < link->esp32_fifo_len; k++) {
                if (out_len < delivered_cap) {
                    delivered[out_len++] = link->esp32_fifo[k];
                }
            }
            link->esp32_fifo_len = 0U;
        }
    }

    for (size_t k = 0U; k < link->esp32_fifo_len; k++) {
        if (out_len < delivered_cap) {
            delivered[out_len++] = link->esp32_fifo[k];
        }
    }
    link->esp32_fifo_len = 0U;
    return out_len;
}

static size_t uart_sim_build_stream_raw(
    uint8_t iid,
    uint8_t tid,
    uint32_t seq,
    size_t psdu_len,
    uint8_t *out,
    size_t out_cap)
{
    static const uint8_t specials[5] = {
        SPINEL_HDLC_FLAG, SPINEL_HDLC_ESCAPE, SPINEL_HDLC_XON, SPINEL_HDLC_XOFF, SPINEL_HDLC_SPECIAL
    };
    if ((psdu_len < 8U) || (5U + psdu_len > out_cap)) {
        return 0U;
    }

    out[0] = (uint8_t)(SPINEL_HEADER_FLG_VALID | ((iid & 0x03U) << SPINEL_HEADER_IID_SHIFT) | (tid & 0x0FU));
    out[1] = UART_SIM_CMD_PROP_VALUE_SET;
    out[2] = UART_SIM_PROP_STREAM_RAW;
    out[3] = (uint8_t)(psdu_len & 0xFFU);
    out[4] = (uint8_t)((psdu_len >> 8) & 0xFFU);
    out[5] = (uint8_t)(seq & 0xFFU);
    out[6] = (uint8_t)((seq >> 8) & 0xFFU);
    out[7] = (uint8_t)((seq >> 16) & 0xFFU);
    out[8] = (uint8_t)((seq >> 24) & 0xFFU);

    uint32_t st = seq * 2654435761U + ((uint32_t)iid << 24) + (uint32_t)tid;
    for (size_t i = 4U; i < psdu_len; i++) {
        st = st * 1664525U + 1013904223U;
        uint8_t b = (uint8_t)((st >> 24) & 0xFFU);
        out[5U + i] = ((i & 7U) == 0U) ? specials[b % 5U] : b;
    }
    return 5U + psdu_len;
}

static int uart_sim_parse_mg24_stream_raw(
    const uint8_t *frame,
    size_t len,
    uint8_t *out_iid,
    uint8_t *out_tid)
{
    if (len < 5U) {
        return 0;
    }
    if ((frame[0] & SPINEL_HEADER_FLG_MASK) != SPINEL_HEADER_FLG_VALID) {
        return 0;
    }
    if ((frame[1] != UART_SIM_CMD_PROP_VALUE_SET) || (frame[2] != UART_SIM_PROP_STREAM_RAW)) {
        return 0;
    }
    size_t declared = (size_t)frame[3] | ((size_t)frame[4] << 8);
    if ((len - 5U) != declared) {
        return 0;
    }
    *out_iid = (uint8_t)((frame[0] >> SPINEL_HEADER_IID_SHIFT) & 0x03U);
    *out_tid = (uint8_t)(frame[0] & 0x0FU);
    return 1;
}

typedef struct {
    uint32_t completed;
    uint32_t mg24_rx_overruns;
    uint32_t esp32_rx_overruns;
    uint32_t mg24_fcs_errors;
    uint32_t bridge_uart_fcs_errors;
    uint32_t radio_tx_timeouts;
    uint32_t rts_stalls;
} uart_sim_burst_result_t;

static uart_sim_burst_result_t uart_sim_run_light_burst(
    uint64_t byte_time_ns,
    uart_sim_flow_ctrl_t flow_ctrl,
    uint32_t exchanges)
{
    uart_sim_uart_link_t link;
    uart_sim_uart_init(&link, 0x51A00505U, byte_time_ns, flow_ctrl);

    spinel_hdlc_decoder_t dec_cdc[SPINEL_MUX_NUM_PORTS];
    spinel_hdlc_decoder_t dec_mg24;
    spinel_hdlc_decoder_t dec_uart_rx;
    spinel_hdlc_decoder_t dec_host[SPINEL_MUX_NUM_PORTS];
    spinel_hdlc_decoder_init(&dec_cdc[0]);
    spinel_hdlc_decoder_init(&dec_cdc[1]);
    spinel_hdlc_decoder_init(&dec_mg24);
    spinel_hdlc_decoder_init(&dec_uart_rx);
    spinel_hdlc_decoder_init(&dec_host[0]);
    spinel_hdlc_decoder_init(&dec_host[1]);

    uart_sim_burst_result_t res;
    memset(&res, 0, sizeof(res));

    uint8_t host_payload[256];
    uint8_t host_wire[SPINEL_HDLC_MAX_ENCODED];
    uint8_t cdc_dec[SPINEL_HDLC_MAX_FRAME];
    uint8_t muxed[SPINEL_HDLC_MAX_FRAME];
    uint8_t uart_tx_wire[SPINEL_HDLC_MAX_ENCODED];
    uint8_t mg24_rx_wire[SPINEL_HDLC_MAX_ENCODED];
    uint8_t mg24_frame[SPINEL_HDLC_MAX_FRAME];
    uint8_t rsp_wire[64];
    uint8_t esp32_rx_wire[64];
    uint8_t uart_dec[SPINEL_HDLC_MAX_FRAME];
    uint8_t host_demux[SPINEL_HDLC_MAX_FRAME];
    uint8_t host_rx_wire[64];
    uint8_t host_final[SPINEL_HDLC_MAX_FRAME];

    for (uint32_t seq = 0U; seq < exchanges; seq++) {
        uint8_t port_iid = (uint8_t)(seq & 1U);
        uint8_t tid = (uint8_t)((seq % 15U) + 1U);
        size_t psdu_len = 48U + ((size_t)(seq * 7U) % 48U);

        size_t plen = uart_sim_build_stream_raw(0U, tid, seq, psdu_len, host_payload, sizeof(host_payload));
        size_t wlen = spinel_hdlc_encode(host_payload, plen, host_wire, sizeof(host_wire));

        /* Host CDC -> bridge decoder -> IID stamping -> UART HDLC encode */
        size_t cdc_len = 0U;
        int cdc_ok = 0;
        for (size_t i = 0U; i < wlen; i++) {
            if (spinel_hdlc_decoder_feed(
                    &dec_cdc[port_iid], host_wire[i], cdc_dec, sizeof(cdc_dec), &cdc_len
                ) == SPINEL_HDLC_RESULT_FRAME_OK) {
                cdc_ok = 1;
            }
        }
        if (!cdc_ok) {
            continue;
        }

        size_t mlen = spinel_mux_host_to_rcp(port_iid, cdc_dec, cdc_len, muxed, sizeof(muxed));
        size_t ulen = spinel_hdlc_encode(muxed, mlen, uart_tx_wire, sizeof(uart_tx_wire));

        uint64_t tx_start_ns = link.now_ns;
        size_t dlen = uart_sim_uart_transmit_h2r(
            &link, uart_tx_wire, ulen, mg24_rx_wire, sizeof(mg24_rx_wire)
        );

        /* MG24 RX HDLC decode */
        int mg24_ok = 0;
        uint8_t rsp_payload[4];
        for (size_t i = 0U; i < dlen; i++) {
            size_t flen = 0U;
            spinel_hdlc_result_t r = spinel_hdlc_decoder_feed(
                &dec_mg24, mg24_rx_wire[i], mg24_frame, sizeof(mg24_frame), &flen
            );
            if (r == SPINEL_HDLC_RESULT_FRAME_OK) {
                uint8_t rx_iid = 0xFFU;
                uint8_t rx_tid = 0U;
                uint8_t status = uart_sim_parse_mg24_stream_raw(mg24_frame, flen, &rx_iid, &rx_tid)
                    ? UART_SIM_STATUS_OK
                    : UART_SIM_STATUS_PARSE_ERROR;
                if ((status == UART_SIM_STATUS_OK) && (rx_iid == port_iid) && (rx_tid == tid)) {
                    rsp_payload[0] = (uint8_t)(
                        SPINEL_HEADER_FLG_VALID |
                        ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT) |
                        (tid & 0x0FU)
                    );
                    rsp_payload[1] = UART_SIM_CMD_PROP_VALUE_IS;
                    rsp_payload[2] = UART_SIM_PROP_LAST_STATUS;
                    rsp_payload[3] = UART_SIM_STATUS_OK;
                    mg24_ok = 1;
                }
            }
        }

        int ack_ok = 0;
        if (mg24_ok) {
            size_t rlen = spinel_hdlc_encode(rsp_payload, sizeof(rsp_payload), rsp_wire, sizeof(rsp_wire));
            size_t elen = uart_sim_uart_transmit_r2h(
                &link, rsp_wire, rlen, esp32_rx_wire, sizeof(esp32_rx_wire)
            );
            for (size_t i = 0U; i < elen; i++) {
                size_t udec_len = 0U;
                if (spinel_hdlc_decoder_feed(
                        &dec_uart_rx, esp32_rx_wire[i], uart_dec, sizeof(uart_dec), &udec_len
                    ) == SPINEL_HDLC_RESULT_FRAME_OK) {
                    uint8_t out_port = 0xFFU;
                    size_t hlen = spinel_mux_rcp_to_host(
                        uart_dec, udec_len, &out_port, host_demux, sizeof(host_demux)
                    );
                    if ((hlen == 4U) && (out_port == port_iid)) {
                        size_t hwlen = spinel_hdlc_encode(
                            host_demux, hlen, host_rx_wire, sizeof(host_rx_wire)
                        );
                        for (size_t j = 0U; j < hwlen; j++) {
                            size_t fin_len = 0U;
                            if (spinel_hdlc_decoder_feed(
                                    &dec_host[out_port],
                                    host_rx_wire[j],
                                    host_final,
                                    sizeof(host_final),
                                    &fin_len
                                ) == SPINEL_HDLC_RESULT_FRAME_OK) {
                                if ((fin_len == 4U) &&
                                    ((host_final[0] & SPINEL_HEADER_IID_MASK) == 0U) &&
                                    ((host_final[0] & 0x0FU) == tid) &&
                                    (host_final[1] == UART_SIM_CMD_PROP_VALUE_IS) &&
                                    (host_final[2] == UART_SIM_PROP_LAST_STATUS) &&
                                    (host_final[3] == UART_SIM_STATUS_OK)) {
                                    ack_ok = 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (ack_ok) {
            res.completed++;
        } else {
            uint64_t elapsed = link.now_ns - tx_start_ns;
            if (elapsed < UART_SIM_RADIO_TX_TIMEOUT_NS) {
                link.now_ns += (UART_SIM_RADIO_TX_TIMEOUT_NS - elapsed);
            }
            res.radio_tx_timeouts++;
        }
    }

    res.mg24_rx_overruns = link.mg24_rx_overruns;
    res.esp32_rx_overruns = link.esp32_rx_overruns;
    res.mg24_fcs_errors = dec_mg24.fcs_error_count;
    res.bridge_uart_fcs_errors = dec_uart_rx.fcs_error_count;
    res.rts_stalls = link.rts_stalls;
    return res;
}

static void test_uart_light_burst_2mbps_vs_460k8_fifo_overrun_and_resync(void)
{
    const uint32_t exchanges = 256U;

    /* 1) 2 Mbps + FLOW_CTRL_NONE: deterministic MG24 16B RX FIFO overruns + 5 s TX timeouts */
    uart_sim_burst_result_t r_2m = uart_sim_run_light_burst(
        UART_SIM_BYTE_TIME_2MBPS_NS, UART_SIM_FLOW_CTRL_NONE, exchanges
    );
    ASSERT_TRUE(r_2m.mg24_rx_overruns > 0U);
    ASSERT_TRUE(r_2m.mg24_fcs_errors > 0U);
    ASSERT_TRUE(r_2m.radio_tx_timeouts > 0U);
    ASSERT_TRUE(r_2m.completed < exchanges);

    /* 2) 460.8 kbps + FLOW_CTRL_NONE: <= 7 bytes per 150 us RAIL window -> 0 overruns, 256/256 */
    uart_sim_burst_result_t r_460k8 = uart_sim_run_light_burst(
        UART_SIM_BYTE_TIME_460K8_NS, UART_SIM_FLOW_CTRL_NONE, exchanges
    );
    ASSERT_EQ_U(r_460k8.mg24_rx_overruns, 0U);
    ASSERT_EQ_U(r_460k8.esp32_rx_overruns, 0U);
    ASSERT_EQ_U(r_460k8.mg24_fcs_errors, 0U);
    ASSERT_EQ_U(r_460k8.bridge_uart_fcs_errors, 0U);
    ASSERT_EQ_U(r_460k8.radio_tx_timeouts, 0U);
    ASSERT_EQ_U(r_460k8.completed, exchanges);

    /* 3) 2 Mbps + RTS/CTS: hardware flow control stalls TX during RAIL windows -> 0 overruns */
    uart_sim_burst_result_t r_2m_rts = uart_sim_run_light_burst(
        UART_SIM_BYTE_TIME_2MBPS_NS, UART_SIM_FLOW_CTRL_RTS_CTS, exchanges
    );
    ASSERT_TRUE(r_2m_rts.rts_stalls > 0U);
    ASSERT_EQ_U(r_2m_rts.mg24_rx_overruns, 0U);
    ASSERT_EQ_U(r_2m_rts.esp32_rx_overruns, 0U);
    ASSERT_EQ_U(r_2m_rts.mg24_fcs_errors, 0U);
    ASSERT_EQ_U(r_2m_rts.bridge_uart_fcs_errors, 0U);
    ASSERT_EQ_U(r_2m_rts.radio_tx_timeouts, 0U);
    ASSERT_EQ_U(r_2m_rts.completed, exchanges);
}

static void test_single_byte_drop_last_status_timeout_and_parse_error(void)
{
    spinel_hdlc_decoder_t dec_mg24;
    spinel_hdlc_decoder_t dec_uart_rx;
    spinel_hdlc_decoder_init(&dec_mg24);
    spinel_hdlc_decoder_init(&dec_uart_rx);

    uint32_t expected_mg24_fcs = 0U;
    uint32_t expected_uart_fcs = 0U;
    uint32_t radio_tx_timeouts = 0U;
    uint32_t parse_errors = 0U;
    uint64_t clock_ns = 0ULL;

    uint8_t payload[128];
    uint8_t muxed[128];
    uint8_t wire[SPINEL_HDLC_MAX_ENCODED];
    uint8_t decoded[SPINEL_HDLC_MAX_FRAME];
    uint8_t host_out[SPINEL_HDLC_MAX_FRAME];

    for (uint8_t port_iid = 0U; port_iid < SPINEL_MUX_NUM_PORTS; port_iid++) {
        uint32_t base_seq = ((uint32_t)port_iid + 1U) * 100U;

        /* Case 1: Drop 1 byte in H->R PROP_STREAM_RAW -> MG24 FCS error + 5 s timeout */
        size_t plen = uart_sim_build_stream_raw(0U, 1U, base_seq + 1U, 40U, payload, sizeof(payload));
        size_t mlen = spinel_mux_host_to_rcp(port_iid, payload, plen, muxed, sizeof(muxed));
        size_t wlen = spinel_hdlc_encode(muxed, mlen, wire, sizeof(wire));
        ASSERT_TRUE(wlen > 10U);

        /* Drop middle byte */
        size_t drop_idx = wlen / 2U;
        memmove(wire + drop_idx, wire + drop_idx + 1U, wlen - drop_idx - 1U);
        wlen -= 1U;

        int got_frame = 0;
        for (size_t i = 0U; i < wlen; i++) {
            size_t flen = 0U;
            spinel_hdlc_result_t r = spinel_hdlc_decoder_feed(
                &dec_mg24, wire[i], decoded, sizeof(decoded), &flen
            );
            if (r == SPINEL_HDLC_RESULT_FRAME_OK) {
                got_frame = 1;
            }
        }
        ASSERT_EQ_U(got_frame, 0U);
        expected_mg24_fcs++;
        ASSERT_EQ_U(dec_mg24.fcs_error_count, expected_mg24_fcs);
        clock_ns += UART_SIM_RADIO_TX_TIMEOUT_NS;
        radio_tx_timeouts++;

        /* Case 2: Drop 1 byte in R->H PROP_LAST_STATUS -> exact +1 bridge UART FCS error + 5 s timeout */
        uint8_t last_status[4] = {
            (uint8_t)(SPINEL_HEADER_FLG_VALID | ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT) | 2U),
            UART_SIM_CMD_PROP_VALUE_IS,
            UART_SIM_PROP_LAST_STATUS,
            UART_SIM_STATUS_OK
        };
        wlen = spinel_hdlc_encode(last_status, sizeof(last_status), wire, sizeof(wire));
        ASSERT_TRUE(wlen >= 8U);
        memmove(wire + 2U, wire + 3U, wlen - 3U);
        wlen -= 1U;

        got_frame = 0;
        for (size_t i = 0U; i < wlen; i++) {
            size_t flen = 0U;
            if (spinel_hdlc_decoder_feed(
                    &dec_uart_rx, wire[i], decoded, sizeof(decoded), &flen
                ) == SPINEL_HDLC_RESULT_FRAME_OK) {
                got_frame = 1;
            }
        }
        ASSERT_EQ_U(got_frame, 0U);
        expected_uart_fcs++;
        ASSERT_EQ_U(dec_uart_rx.fcs_error_count, expected_uart_fcs);
        clock_ns += UART_SIM_RADIO_TX_TIMEOUT_NS;
        radio_tx_timeouts++;

        /* Case 3: Drop inter-frame 0x7E between two R->H frames -> exact +1 UART FCS error + 5 s timeout */
        uint8_t rsp_a[4] = {
            (uint8_t)(SPINEL_HEADER_FLG_VALID | ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT) | 3U),
            UART_SIM_CMD_PROP_VALUE_IS,
            UART_SIM_PROP_LAST_STATUS,
            UART_SIM_STATUS_OK
        };
        uint8_t rsp_b[4] = {
            (uint8_t)(SPINEL_HEADER_FLG_VALID | ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT) | 4U),
            UART_SIM_CMD_PROP_VALUE_IS,
            UART_SIM_PROP_LAST_STATUS,
            UART_SIM_STATUS_OK
        };
        uint8_t wire_a[32];
        uint8_t wire_b[32];
        size_t len_a = spinel_hdlc_encode(rsp_a, sizeof(rsp_a), wire_a, sizeof(wire_a));
        size_t len_b = spinel_hdlc_encode(rsp_b, sizeof(rsp_b), wire_b, sizeof(wire_b));
        uint8_t merged[64];
        memcpy(merged, wire_a, len_a - 1U);
        memcpy(merged + (len_a - 1U), wire_b + 1U, len_b - 1U);
        size_t merged_len = (len_a - 1U) + (len_b - 1U);

        got_frame = 0;
        for (size_t i = 0U; i < merged_len; i++) {
            size_t flen = 0U;
            if (spinel_hdlc_decoder_feed(
                    &dec_uart_rx, merged[i], decoded, sizeof(decoded), &flen
                ) == SPINEL_HDLC_RESULT_FRAME_OK) {
                got_frame = 1;
            }
        }
        ASSERT_EQ_U(got_frame, 0U);
        expected_uart_fcs++;
        ASSERT_EQ_U(dec_uart_rx.fcs_error_count, expected_uart_fcs);
        clock_ns += UART_SIM_RADIO_TX_TIMEOUT_NS;
        radio_tx_timeouts++;

        /* Case 4: Truncated PROP_STREAM_RAW (1 byte short of declared PSDU length) -> Parse error */
        plen = uart_sim_build_stream_raw(0U, 5U, base_seq + 5U, 36U, payload, sizeof(payload));
        mlen = spinel_mux_host_to_rcp(port_iid, payload, plen - 1U, muxed, sizeof(muxed));
        wlen = spinel_hdlc_encode(muxed, mlen, wire, sizeof(wire));

        got_frame = 0;
        size_t flen = 0U;
        for (size_t i = 0U; i < wlen; i++) {
            if (spinel_hdlc_decoder_feed(
                    &dec_mg24, wire[i], decoded, sizeof(decoded), &flen
                ) == SPINEL_HDLC_RESULT_FRAME_OK) {
                got_frame = 1;
            }
        }
        ASSERT_EQ_U(got_frame, 1U);
        uint8_t rx_iid = 0xFFU;
        uint8_t rx_tid = 0U;
        ASSERT_EQ_U(uart_sim_parse_mg24_stream_raw(decoded, flen, &rx_iid, &rx_tid), 0U);
        parse_errors++;

        /* MG24 replies PROP_LAST_STATUS(STATUS_PARSE_ERROR) -> bridge demuxes & strips IID to 0 */
        uint8_t parse_rsp[4] = {
            (uint8_t)(SPINEL_HEADER_FLG_VALID | ((port_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT) | 5U),
            UART_SIM_CMD_PROP_VALUE_IS,
            UART_SIM_PROP_LAST_STATUS,
            UART_SIM_STATUS_PARSE_ERROR
        };
        wlen = spinel_hdlc_encode(parse_rsp, sizeof(parse_rsp), wire, sizeof(wire));
        got_frame = 0;
        for (size_t i = 0U; i < wlen; i++) {
            if (spinel_hdlc_decoder_feed(
                    &dec_uart_rx, wire[i], decoded, sizeof(decoded), &flen
                ) == SPINEL_HDLC_RESULT_FRAME_OK) {
                got_frame = 1;
            }
        }
        ASSERT_EQ_U(got_frame, 1U);
        uint8_t out_port = 0xFFU;
        size_t hlen = spinel_mux_rcp_to_host(decoded, flen, &out_port, host_out, sizeof(host_out));
        ASSERT_EQ_U(hlen, 4U);
        ASSERT_EQ_U(out_port, port_iid);
        ASSERT_EQ_U(host_out[0] & SPINEL_HEADER_IID_MASK, 0U);
        ASSERT_EQ_U(host_out[3], UART_SIM_STATUS_PARSE_ERROR);

        /* Clean next-frame resync verification on this port */
        plen = uart_sim_build_stream_raw(0U, 6U, base_seq + 6U, 32U, payload, sizeof(payload));
        mlen = spinel_mux_host_to_rcp(port_iid, payload, plen, muxed, sizeof(muxed));
        wlen = spinel_hdlc_encode(muxed, mlen, wire, sizeof(wire));
        got_frame = 0;
        for (size_t i = 0U; i < wlen; i++) {
            if (spinel_hdlc_decoder_feed(
                    &dec_mg24, wire[i], decoded, sizeof(decoded), &flen
                ) == SPINEL_HDLC_RESULT_FRAME_OK) {
                got_frame = 1;
            }
        }
        ASSERT_EQ_U(got_frame, 1U);
        ASSERT_EQ_U(uart_sim_parse_mg24_stream_raw(decoded, flen, &rx_iid, &rx_tid), 1U);
        ASSERT_EQ_U(rx_iid, port_iid);
        ASSERT_EQ_U(rx_tid, 6U);
    }

    ASSERT_EQ_U(dec_mg24.fcs_error_count, 2U);
    ASSERT_EQ_U(dec_uart_rx.fcs_error_count, 4U);
    ASSERT_EQ_U(radio_tx_timeouts, 6U);
    ASSERT_EQ_U(parse_errors, 2U);
    ASSERT_TRUE(clock_ns == (uint64_t)radio_tx_timeouts * UART_SIM_RADIO_TX_TIMEOUT_NS);
}

int main(void)
{
    RUN_TEST(test_crc16_lut_matches_bitwise_reference);
    RUN_TEST(test_hdlc_roundtrip_all_special_bytes);
    RUN_TEST(test_hdlc_abort_recovery);
    RUN_TEST(test_hdlc_double_escape_abort_counter_separation);
    RUN_TEST(test_hdlc_fcs_error_and_overflow);
    RUN_TEST(test_hdlc_exact_512_roundtrip_and_513_rejection);
    RUN_TEST(test_hdlc_feed_buf_chunked_zero_copy);
    RUN_TEST(test_insufficient_out_cap_across_all_apis);
    RUN_TEST(test_in_place_short_frame_and_null_args);
    RUN_TEST(test_host_to_rcp_iid_stamping);
    RUN_TEST(test_zigbee_cmd_reset_normalization);
    RUN_TEST(test_packed_uint21_cmd_validation_and_overlong_reset_isolation);
    RUN_TEST(test_soft_reset_iid_canonicalization);
    RUN_TEST(test_rcp_to_host_demux_and_stripping);
    RUN_TEST(test_dtr_reset_stack_builder);
    RUN_TEST(test_cmd_mode_parser);
    RUN_TEST(test_bridge_ctrl_magic_baud_and_timeout);
    RUN_TEST(test_bridge_ctrl_intervening_baud_resets_magic_stage);
    RUN_TEST(test_bridge_ctrl_boot_auto_exit);
    RUN_TEST(test_bridge_ctrl_dtr_and_umount);
    RUN_TEST(test_bridge_ctrl_host_ready);
    RUN_TEST(test_bridge_ctrl_2m_boot_exit_cmd_auto_exit_and_umount);
    RUN_TEST(test_10k_dual_stack_chaos_simulation);
    RUN_TEST(test_uart_light_burst_2mbps_vs_460k8_fifo_overrun_and_resync);
    RUN_TEST(test_single_byte_drop_last_status_timeout_and_parse_error);

    printf("\nSummary: %d/%d tests passed\n", g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
