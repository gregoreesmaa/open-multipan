/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Offline Hardware-Confidence Verification #3:
 * Real 460800 bps 8N1 2-Wire UART Saturation Stress Test (strict C99).
 *
 * Models an exact microsecond-paced 460800 bps 8N1 2-wire UART
 * (10 bit-times/byte = 46,080 B/s = 21.701388... us/byte) with NO hardware
 * RTS/CTS flow control, linking the real ESP32-S3 Spinel Multi-IID HDLC-Lite
 * multiplexer (main/spinel_iid_mux.c).
 *
 * Exact rational clock:
 *   1 us   = 144 ticks  (1 s = 144,000,000 ticks)
 *   1 byte = 3125 ticks (3125 / 144 = 21.701388888... us; 46080 * 3125 = 144e6)
 *
 * Build & run:
 *   cc -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 -I../main \
 *      test_uart_460800_saturation.c ../main/spinel_iid_mux.c \
 *      -o test_uart_460800_saturation
 *   ./test_uart_460800_saturation
 */

#include "spinel_iid_mux.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Exact 460800 bps 8N1 UART timing constants
 * ========================================================================= */
#define UART_BAUD_RATE          (UINT64_C(460800))
#define UART_BITS_PER_BYTE      (UINT64_C(10)) /* 1 start + 8 data + 1 stop (8N1) */
#define UART_BYTES_PER_SEC      (UART_BAUD_RATE / UART_BITS_PER_BYTE) /* 46080 */

/* 1 us = 144 ticks -> 1 byte = 3125 ticks (zero floating-point drift) */
#define TICKS_PER_US            (UINT64_C(144))
#define BYTE_PERIOD_TICKS       (UINT64_C(3125))
#define US_TO_TICKS(us)         ((uint64_t)(us) * TICKS_PER_US)

/* Hardware RX ring sizes matching real ZBT-2 firmware */
#define MG24_LDMA_RX_RING_SIZE  ((size_t)512U)  /* SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE */
#define ESP32_UART_RX_RING_SIZE ((size_t)2048U) /* ESP32-S3 CONFIG_UART_RX_BUF_SIZE (Kconfig.projbuild) */

/* Static TX wire FIFO capacity per direction */
#define WIRE_TX_FIFO_CAP        ((size_t)65536U)

/* Spinel test command / property constants */
#define SPINEL_CMD_PROP_VALUE_SET ((uint8_t)0x03U)
#define SPINEL_CMD_PROP_VALUE_IS  ((uint8_t)0x06U)
#define SPINEL_PROP_STREAM_RAW    ((uint8_t)0x71U) /* 113 */

/* =========================================================================
 * Minimal C99 test harness
 * ========================================================================= */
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

/* =========================================================================
 * Circular UART RX Ring Buffer (no RTS/CTS: drops incoming byte on full)
 * ========================================================================= */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t head;
    size_t tail;
    size_t count;
    size_t peak_count;
    uint64_t total_pushed;
    uint64_t total_popped;
    uint64_t dropped_bytes;
} uart_ring_t;

static void uart_ring_init(uart_ring_t *r, uint8_t *storage, size_t cap)
{
    r->buf = storage;
    r->cap = cap;
    r->head = 0U;
    r->tail = 0U;
    r->count = 0U;
    r->peak_count = 0U;
    r->total_pushed = 0ULL;
    r->total_popped = 0ULL;
    r->dropped_bytes = 0ULL;
}

static bool uart_ring_push(uart_ring_t *r, uint8_t b)
{
    if (r->count >= r->cap) {
        r->dropped_bytes++;
        return false;
    }
    r->buf[r->head] = b;
    r->head = (r->head + 1U) % r->cap;
    r->count++;
    r->total_pushed++;
    if (r->count > r->peak_count) {
        r->peak_count = r->count;
    }
    return true;
}

/* Drain all available bytes into spinel_hdlc_decoder_feed_buf in <= 2 contiguous chunks */
static size_t uart_ring_drain_to_hdlc(
    uart_ring_t *r,
    spinel_hdlc_decoder_t *dec,
    spinel_hdlc_frame_cb_t cb,
    void *ctx)
{
    size_t drained = 0U;
    while (r->count > 0U) {
        size_t contig = r->cap - r->tail;
        if (contig > r->count) {
            contig = r->count;
        }
        spinel_hdlc_decoder_feed_buf(dec, &r->buf[r->tail], contig, cb, ctx);
        r->tail = (r->tail + contig) % r->cap;
        r->count -= contig;
        r->total_popped += (uint64_t)contig;
        drained += contig;
    }
    return drained;
}

/* =========================================================================
 * Wire TX FIFO (holds HDLC-encoded bytes waiting to shift out at 460800 bps)
 * ========================================================================= */
typedef struct {
    uint8_t buf[WIRE_TX_FIFO_CAP];
    size_t head;
    size_t tail;
    size_t count;
    size_t peak_count;
    uint64_t total_enqueued;
    uint64_t total_sent;
    uint64_t overflow_drops;
} wire_tx_fifo_t;

static void wire_tx_fifo_init(wire_tx_fifo_t *q)
{
    q->head = 0U;
    q->tail = 0U;
    q->count = 0U;
    q->peak_count = 0U;
    q->total_enqueued = 0ULL;
    q->total_sent = 0ULL;
    q->overflow_drops = 0ULL;
}

static bool wire_tx_fifo_push_buf(wire_tx_fifo_t *q, const uint8_t *data, size_t len)
{
    if (q->count + len > WIRE_TX_FIFO_CAP) {
        q->overflow_drops += (uint64_t)len;
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        q->buf[q->head] = data[i];
        q->head = (q->head + 1U) % WIRE_TX_FIFO_CAP;
    }
    q->count += len;
    q->total_enqueued += (uint64_t)len;
    if (q->count > q->peak_count) {
        q->peak_count = q->count;
    }
    return true;
}

static bool wire_tx_fifo_pop(wire_tx_fifo_t *q, uint8_t *out)
{
    if (q->count == 0U) {
        return false;
    }
    *out = q->buf[q->tail];
    q->tail = (q->tail + 1U) % WIRE_TX_FIFO_CAP;
    q->count--;
    q->total_sent++;
    return true;
}

/* =========================================================================
 * Deterministic Spinel frame generator & validator
 *
 * Payload layout (length >= 8):
 *   [0] = Spinel header: 0x80 | (iid << 4) | tid (tid in 1..15)
 *   [1] = Spinel command (CMD_PROP_VALUE_SET for host->RCP, CMD_PROP_VALUE_IS for RCP->host)
 *   [2] = Spinel property (PROP_STREAM_RAW = 0x71)
 *   [3] = Stack tag: 0xA0 for Thread (IID 0), 0xB1 for Zigbee (IID 1)
 *   [4] = Sequence number high byte
 *   [5] = Sequence number low byte
 *   [6] = Expected payload length high byte
 *   [7] = Expected payload length low byte
 *   [8..len-1] = Deterministic pseudo-random body including HDLC special bytes
 *                (0x7E, 0x7D, 0x11, 0x13, 0xF8) to stress escaping & FCS-16.
 * ========================================================================= */
#define STACK_TAG_THREAD ((uint8_t)0xA0U)
#define STACK_TAG_ZIGBEE ((uint8_t)0xB1U)

static size_t build_spinel_test_frame(
    uint8_t *out,
    size_t out_cap,
    uint8_t header_iid,
    uint8_t cmd,
    uint8_t stack_tag,
    uint16_t seq,
    size_t payload_len)
{
    static const uint8_t k_specials[5] = {
        SPINEL_HDLC_FLAG,
        SPINEL_HDLC_ESCAPE,
        SPINEL_HDLC_XON,
        SPINEL_HDLC_XOFF,
        SPINEL_HDLC_SPECIAL
    };

    if (payload_len < 8U || payload_len > out_cap || payload_len > SPINEL_HDLC_MAX_FRAME) {
        return 0U;
    }

    uint8_t tid = (uint8_t)((seq % 15U) + 1U);
    out[0] = (uint8_t)(SPINEL_HEADER_FLG_VALID |
                       ((header_iid & 0x03U) << SPINEL_HEADER_IID_SHIFT) |
                       (tid & 0x0FU));
    out[1] = cmd;
    out[2] = SPINEL_PROP_STREAM_RAW;
    out[3] = stack_tag;
    out[4] = (uint8_t)((seq >> 8) & 0xFFU);
    out[5] = (uint8_t)(seq & 0xFFU);
    out[6] = (uint8_t)((payload_len >> 8) & 0xFFU);
    out[7] = (uint8_t)(payload_len & 0xFFU);

    for (size_t i = 8U; i < payload_len; i++) {
        if ((i % 19U) == 0U) {
            out[i] = k_specials[(i + (size_t)seq) % 5U];
        } else {
            out[i] = (uint8_t)(((i * 37U) ^ ((size_t)seq * 13U) ^ (size_t)stack_tag) & 0xFFU);
        }
    }

    return payload_len;
}

static bool verify_spinel_payload_body(const uint8_t *frame, size_t len, uint8_t expected_tag, uint16_t *out_seq)
{
    static const uint8_t k_specials[5] = {
        SPINEL_HDLC_FLAG,
        SPINEL_HDLC_ESCAPE,
        SPINEL_HDLC_XON,
        SPINEL_HDLC_XOFF,
        SPINEL_HDLC_SPECIAL
    };

    if (len < 8U) {
        return false;
    }
    if (frame[2] != SPINEL_PROP_STREAM_RAW) {
        return false;
    }
    if (frame[3] != expected_tag) {
        return false;
    }
    uint16_t seq = (uint16_t)(((uint16_t)frame[4] << 8) | (uint16_t)frame[5]);
    size_t declared_len = ((size_t)frame[6] << 8) | (size_t)frame[7];
    if (declared_len != len) {
        return false;
    }
    for (size_t i = 8U; i < len; i++) {
        uint8_t expected = ((i % 19U) == 0U)
            ? k_specials[(i + (size_t)seq) % 5U]
            : (uint8_t)(((i * 37U) ^ ((size_t)seq * 13U) ^ (size_t)expected_tag) & 0xFFU);
        if (frame[i] != expected) {
            return false;
        }
    }
    if (out_seq != NULL) {
        *out_seq = seq;
    }
    return true;
}

/* =========================================================================
 * Receiver verification contexts
 * ========================================================================= */
typedef struct {
    uint32_t thread_frames;
    uint32_t zigbee_frames;
    uint32_t iid_leak_errors;
    uint32_t payload_errors;
    uint32_t seq_order_errors;
    uint16_t next_thread_seq;
    uint16_t next_zigbee_seq;
    bool check_strict_seq;
} mg24_rx_stats_t;

static void on_mg24_rx_frame(uint8_t *frame, size_t len, void *ctx)
{
    mg24_rx_stats_t *st = (mg24_rx_stats_t *)ctx;
    if (len < 8U || (frame[0] & SPINEL_HEADER_FLG_MASK) != SPINEL_HEADER_FLG_VALID) {
        st->payload_errors++;
        return;
    }

    uint8_t iid = (uint8_t)((frame[0] & SPINEL_HEADER_IID_MASK) >> SPINEL_HEADER_IID_SHIFT);
    uint16_t seq = 0U;

    if (iid == SPINEL_MUX_IID_THREAD) {
        if (!verify_spinel_payload_body(frame, len, STACK_TAG_THREAD, &seq)) {
            if (frame[3] == STACK_TAG_ZIGBEE) {
                st->iid_leak_errors++;
            } else {
                st->payload_errors++;
            }
            return;
        }
        if (st->check_strict_seq && seq != st->next_thread_seq) {
            st->seq_order_errors++;
        }
        st->next_thread_seq = (uint16_t)(seq + 1U);
        st->thread_frames++;
    } else if (iid == SPINEL_MUX_IID_ZIGBEE) {
        if (!verify_spinel_payload_body(frame, len, STACK_TAG_ZIGBEE, &seq)) {
            if (frame[3] == STACK_TAG_THREAD) {
                st->iid_leak_errors++;
            } else {
                st->payload_errors++;
            }
            return;
        }
        if (st->check_strict_seq && seq != st->next_zigbee_seq) {
            st->seq_order_errors++;
        }
        st->next_zigbee_seq = (uint16_t)(seq + 1U);
        st->zigbee_frames++;
    } else {
        st->iid_leak_errors++;
    }
}

typedef struct {
    uint32_t cdc0_thread_frames;
    uint32_t cdc1_zigbee_frames;
    uint32_t demux_drop_errors;
    uint32_t iid_leak_errors;
    uint32_t payload_errors;
    uint32_t seq_order_errors;
    uint16_t next_thread_seq;
    uint16_t next_zigbee_seq;
} esp32_rx_stats_t;

static void on_esp32_rx_frame(uint8_t *frame, size_t len, void *ctx)
{
    esp32_rx_stats_t *st = (esp32_rx_stats_t *)ctx;
    uint8_t out_port_iid = 0xFFU;
    uint8_t demuxed[SPINEL_HDLC_MAX_FRAME];

    size_t out_len = spinel_mux_rcp_to_host(frame, len, &out_port_iid, demuxed, sizeof(demuxed));
    if (out_len == 0U) {
        st->demux_drop_errors++;
        return;
    }

    /* Stock host daemons must NEVER see non-zero IID bits after demux */
    if ((demuxed[0] & SPINEL_HEADER_IID_MASK) != 0U) {
        st->iid_leak_errors++;
        return;
    }

    uint16_t seq = 0U;
    if (out_port_iid == SPINEL_MUX_IID_THREAD) {
        if (!verify_spinel_payload_body(demuxed, out_len, STACK_TAG_THREAD, &seq)) {
            if (out_len >= 4U && demuxed[3] == STACK_TAG_ZIGBEE) {
                st->iid_leak_errors++;
            } else {
                st->payload_errors++;
            }
            return;
        }
        if (seq != st->next_thread_seq) {
            st->seq_order_errors++;
        }
        st->next_thread_seq = (uint16_t)(seq + 1U);
        st->cdc0_thread_frames++;
    } else if (out_port_iid == SPINEL_MUX_IID_ZIGBEE) {
        if (!verify_spinel_payload_body(demuxed, out_len, STACK_TAG_ZIGBEE, &seq)) {
            if (out_len >= 4U && demuxed[3] == STACK_TAG_THREAD) {
                st->iid_leak_errors++;
            } else {
                st->payload_errors++;
            }
            return;
        }
        if (seq != st->next_zigbee_seq) {
            st->seq_order_errors++;
        }
        st->next_zigbee_seq = (uint16_t)(seq + 1U);
        st->cdc1_zigbee_frames++;
    } else {
        st->iid_leak_errors++;
    }
}

/* =========================================================================
 * Full-Duplex 460800 bps 2-Wire UART Link Simulator
 * ========================================================================= */
typedef struct {
    /* Host -> MG24 direction */
    wire_tx_fifo_t h2m_tx;
    uint8_t mg24_ring_storage[MG24_LDMA_RX_RING_SIZE];
    uart_ring_t mg24_rx_ring;
    spinel_hdlc_decoder_t mg24_dec;
    mg24_rx_stats_t mg24_stats;
    bool h2m_wire_busy;
    uint64_t h2m_next_arrival_tick;
    uint8_t h2m_inflight_byte;
    uint64_t h2m_wire_busy_ticks;

    /* MG24 -> Host direction */
    wire_tx_fifo_t m2h_tx;
    uint8_t esp32_ring_storage[ESP32_UART_RX_RING_SIZE];
    uart_ring_t esp32_rx_ring;
    spinel_hdlc_decoder_t esp32_dec;
    esp32_rx_stats_t esp32_stats;
    bool m2h_wire_busy;
    uint64_t m2h_next_arrival_tick;
    uint8_t m2h_inflight_byte;
    uint64_t m2h_wire_busy_ticks;

    /* Timing & drain schedules */
    uint64_t now_ticks;
    uint64_t mg24_drain_interval_ticks;
    uint64_t mg24_next_drain_tick;
    uint64_t esp32_drain_interval_ticks;
    uint64_t esp32_next_drain_tick;

    /* Optional MG24 RAIL_Calibrate drain stall window [start, end) */
    bool stall_enabled;
    uint64_t stall_start_ticks;
    uint64_t stall_end_ticks;
} uart_link_sim_t;

static uart_link_sim_t g_sim;

static void sim_init(
    uart_link_sim_t *s,
    uint64_t mg24_drain_us,
    uint64_t esp32_drain_us,
    bool check_strict_seq)
{
    memset(s, 0, sizeof(*s));
    wire_tx_fifo_init(&s->h2m_tx);
    uart_ring_init(&s->mg24_rx_ring, s->mg24_ring_storage, MG24_LDMA_RX_RING_SIZE);
    spinel_hdlc_decoder_init(&s->mg24_dec);
    s->mg24_stats.check_strict_seq = check_strict_seq;

    wire_tx_fifo_init(&s->m2h_tx);
    uart_ring_init(&s->esp32_rx_ring, s->esp32_ring_storage, ESP32_UART_RX_RING_SIZE);
    spinel_hdlc_decoder_init(&s->esp32_dec);

    s->now_ticks = 0ULL;
    s->mg24_drain_interval_ticks = US_TO_TICKS(mg24_drain_us);
    s->mg24_next_drain_tick = s->mg24_drain_interval_ticks;
    s->esp32_drain_interval_ticks = US_TO_TICKS(esp32_drain_us);
    s->esp32_next_drain_tick = s->esp32_drain_interval_ticks;
}

static void sim_set_mg24_stall(uart_link_sim_t *s, uint64_t start_us, uint64_t duration_us)
{
    s->stall_enabled = true;
    s->stall_start_ticks = US_TO_TICKS(start_us);
    s->stall_end_ticks = US_TO_TICKS(start_us + duration_us);
}

static void sim_kick_wires(uart_link_sim_t *s)
{
    if (!s->h2m_wire_busy && wire_tx_fifo_pop(&s->h2m_tx, &s->h2m_inflight_byte)) {
        s->h2m_wire_busy = true;
        s->h2m_next_arrival_tick = s->now_ticks + BYTE_PERIOD_TICKS;
    }
    if (!s->m2h_wire_busy && wire_tx_fifo_pop(&s->m2h_tx, &s->m2h_inflight_byte)) {
        s->m2h_wire_busy = true;
        s->m2h_next_arrival_tick = s->now_ticks + BYTE_PERIOD_TICKS;
    }
}

/* Host -> MG24: run real spinel_mux_host_to_rcp() + spinel_hdlc_encode() */
static bool sim_host_send_frame(
    uart_link_sim_t *s,
    uint8_t port_iid,
    uint16_t seq,
    size_t payload_len)
{
    uint8_t raw[SPINEL_HDLC_MAX_FRAME];
    uint8_t muxed[SPINEL_HDLC_MAX_FRAME];
    uint8_t hdlc[SPINEL_HDLC_MAX_ENCODED];

    uint8_t tag = (port_iid == SPINEL_MUX_IID_THREAD) ? STACK_TAG_THREAD : STACK_TAG_ZIGBEE;
    /* Host daemons always emit IID 0; spinel_mux_host_to_rcp stamps port_iid */
    size_t raw_len = build_spinel_test_frame(
        raw, sizeof(raw), 0U, SPINEL_CMD_PROP_VALUE_SET, tag, seq, payload_len);
    if (raw_len == 0U) {
        return false;
    }

    size_t mux_len = spinel_mux_host_to_rcp(port_iid, raw, raw_len, muxed, sizeof(muxed));
    if (mux_len == 0U) {
        return false;
    }

    size_t enc_len = spinel_hdlc_encode(muxed, mux_len, hdlc, sizeof(hdlc));
    if (enc_len == 0U) {
        return false;
    }

    bool ok = wire_tx_fifo_push_buf(&s->h2m_tx, hdlc, enc_len);
    sim_kick_wires(s);
    return ok;
}

/* MG24 -> Host: RCP encodes IID-stamped frame via spinel_hdlc_encode() */
static bool sim_mg24_send_frame(
    uart_link_sim_t *s,
    uint8_t rcp_iid,
    uint16_t seq,
    size_t payload_len)
{
    uint8_t raw[SPINEL_HDLC_MAX_FRAME];
    uint8_t hdlc[SPINEL_HDLC_MAX_ENCODED];

    uint8_t tag = (rcp_iid == SPINEL_MUX_IID_THREAD) ? STACK_TAG_THREAD : STACK_TAG_ZIGBEE;
    size_t raw_len = build_spinel_test_frame(
        raw, sizeof(raw), rcp_iid, SPINEL_CMD_PROP_VALUE_IS, tag, seq, payload_len);
    if (raw_len == 0U) {
        return false;
    }

    size_t enc_len = spinel_hdlc_encode(raw, raw_len, hdlc, sizeof(hdlc));
    if (enc_len == 0U) {
        return false;
    }

    bool ok = wire_tx_fifo_push_buf(&s->m2h_tx, hdlc, enc_len);
    sim_kick_wires(s);
    return ok;
}

/* Advance discrete-event simulation until target_ticks */
static void sim_advance_to(uart_link_sim_t *s, uint64_t target_ticks)
{
    sim_kick_wires(s);

    while (s->now_ticks < target_ticks) {
        uint64_t next_tick = target_ticks;

        if (s->h2m_wire_busy && s->h2m_next_arrival_tick < next_tick) {
            next_tick = s->h2m_next_arrival_tick;
        }
        if (s->m2h_wire_busy && s->m2h_next_arrival_tick < next_tick) {
            next_tick = s->m2h_next_arrival_tick;
        }
        if (s->mg24_next_drain_tick < next_tick) {
            next_tick = s->mg24_next_drain_tick;
        }
        if (s->esp32_next_drain_tick < next_tick) {
            next_tick = s->esp32_next_drain_tick;
        }

        s->now_ticks = next_tick;

        /* 1. Deliver arriving wire bytes into RX rings first */
        if (s->h2m_wire_busy && s->now_ticks == s->h2m_next_arrival_tick) {
            (void)uart_ring_push(&s->mg24_rx_ring, s->h2m_inflight_byte);
            s->h2m_wire_busy_ticks += BYTE_PERIOD_TICKS;
            if (wire_tx_fifo_pop(&s->h2m_tx, &s->h2m_inflight_byte)) {
                s->h2m_next_arrival_tick = s->now_ticks + BYTE_PERIOD_TICKS;
            } else {
                s->h2m_wire_busy = false;
            }
        }

        if (s->m2h_wire_busy && s->now_ticks == s->m2h_next_arrival_tick) {
            (void)uart_ring_push(&s->esp32_rx_ring, s->m2h_inflight_byte);
            s->m2h_wire_busy_ticks += BYTE_PERIOD_TICKS;
            if (wire_tx_fifo_pop(&s->m2h_tx, &s->m2h_inflight_byte)) {
                s->m2h_next_arrival_tick = s->now_ticks + BYTE_PERIOD_TICKS;
            } else {
                s->m2h_wire_busy = false;
            }
        }

        /* 2. MG24 periodic LDMA RX ring drain (with synchronous RAIL_Calibrate stall) */
        if (s->now_ticks == s->mg24_next_drain_tick) {
            (void)uart_ring_drain_to_hdlc(
                &s->mg24_rx_ring, &s->mg24_dec, on_mg24_rx_frame, &s->mg24_stats);
            if (s->stall_enabled && s->now_ticks == s->stall_start_ticks) {
                /* Superloop enters blocking RAIL_Calibrate immediately after draining */
                s->mg24_next_drain_tick = s->stall_end_ticks;
                s->stall_enabled = false;
            } else {
                s->mg24_next_drain_tick += s->mg24_drain_interval_ticks;
            }
        }

        /* 3. ESP32-S3 uart_rx (prio 5) ring drain */
        if (s->now_ticks == s->esp32_next_drain_tick) {
            (void)uart_ring_drain_to_hdlc(
                &s->esp32_rx_ring, &s->esp32_dec, on_esp32_rx_frame, &s->esp32_stats);
            s->esp32_next_drain_tick += s->esp32_drain_interval_ticks;
        }
    }
}

/* Drain all remaining queued TX bytes and flush both RX rings */
static void sim_run_until_idle(uart_link_sim_t *s)
{
    sim_kick_wires(s);
    while (s->h2m_wire_busy || s->m2h_wire_busy ||
           s->h2m_tx.count > 0U || s->m2h_tx.count > 0U ||
           s->mg24_rx_ring.count > 0U || s->esp32_rx_ring.count > 0U) {
        uint64_t step = s->now_ticks + US_TO_TICKS(1000ULL);
        sim_advance_to(s, step);
    }
}

static double pct(size_t num, size_t den)
{
    return (den == 0U) ? 0.0 : (100.0 * (double)num / (double)den);
}

/* =========================================================================
 * Scenario A:
 * 20-bulb raw Zigbee unicast storm + simultaneous 10-frame Thread multicast
 * (normal 500 us MG24 drain, plus tick-interval characterization at 250/1000 us)
 * ========================================================================= */
static size_t g_scenario_a_mg24_peak = 0U;
static size_t g_scenario_a_tx_peak = 0U;
static double g_scenario_a_wire_ms = 0.0;

static void test_scenario_a_raw_unicast_storm_plus_thread_mcast(void)
{
    /* Realistic 802.15.4 Spinel payloads: Zigbee ZCL unicast ~104 B, Thread MPL mcast ~128 B */
    const uint32_t k_zigbee_unicasts = 20U;
    const uint32_t k_thread_mcasts = 10U;

    sim_init(&g_sim, 500ULL, 1000ULL, true);

    /* Interleave 20 Zigbee unicasts and 10 Thread multicasts arriving simultaneously at t=0 */
    uint16_t zb_seq = 0U;
    uint16_t th_seq = 0U;
    for (uint32_t i = 0U; i < k_zigbee_unicasts; i++) {
        ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_ZIGBEE, zb_seq++, 104U));
        if ((i % 2U) == 0U && th_seq < k_thread_mcasts) {
            ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_THREAD, th_seq++, 128U));
        }
    }
    ASSERT_EQ_U(zb_seq, k_zigbee_unicasts);
    ASSERT_EQ_U(th_seq, k_thread_mcasts);

    sim_run_until_idle(&g_sim);

    g_scenario_a_mg24_peak = g_sim.mg24_rx_ring.peak_count;
    g_scenario_a_tx_peak = g_sim.h2m_tx.peak_count;
    g_scenario_a_wire_ms = (double)g_sim.h2m_wire_busy_ticks / ((double)TICKS_PER_US * 1000.0);

    printf("  [Scenario A | 500 us drain] 20 ZB unicast + 10 Thread mcast:\n"
           "    wire_bytes=%" PRIu64 " wire_busy=%.2f ms tx_backlog_peak=%zu B\n"
           "    mg24_512B_ring_peak=%zu/%zu B (%.2f%%) dropped=%" PRIu64 " fcs_err=%u\n",
           g_sim.h2m_tx.total_sent,
           g_scenario_a_wire_ms,
           g_scenario_a_tx_peak,
           g_scenario_a_mg24_peak, MG24_LDMA_RX_RING_SIZE,
           pct(g_scenario_a_mg24_peak, MG24_LDMA_RX_RING_SIZE),
           g_sim.mg24_rx_ring.dropped_bytes,
           g_sim.mg24_dec.fcs_error_count);

    ASSERT_EQ_U(g_sim.h2m_tx.overflow_drops, 0U);
    ASSERT_EQ_U(g_sim.mg24_rx_ring.dropped_bytes, 0U);
    ASSERT_EQ_U(g_sim.mg24_dec.fcs_error_count, 0U);
    ASSERT_EQ_U(g_sim.mg24_dec.abort_count, 0U);
    ASSERT_EQ_U(g_sim.mg24_dec.overflow_count, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.zigbee_frames, k_zigbee_unicasts);
    ASSERT_EQ_U(g_sim.mg24_stats.thread_frames, k_thread_mcasts);
    ASSERT_EQ_U(g_sim.mg24_stats.iid_leak_errors, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.payload_errors, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.seq_order_errors, 0U);

    /* Also characterize 250 us and 1000 us realistic MG24 drain tick intervals */
    static const uint64_t k_ticks[2] = {250ULL, 1000ULL};
    for (size_t t = 0U; t < 2U; t++) {
        sim_init(&g_sim, k_ticks[t], 1000ULL, true);
        zb_seq = 0U;
        th_seq = 0U;
        for (uint32_t i = 0U; i < k_zigbee_unicasts; i++) {
            ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_ZIGBEE, zb_seq++, 104U));
            if ((i % 2U) == 0U && th_seq < k_thread_mcasts) {
                ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_THREAD, th_seq++, 128U));
            }
        }
        sim_run_until_idle(&g_sim);
        printf("  [Scenario A | %" PRIu64 " us drain] mg24_512B_ring_peak=%zu/%zu B (%.2f%%) dropped=%" PRIu64 " fcs_err=%u\n",
               k_ticks[t],
               g_sim.mg24_rx_ring.peak_count, MG24_LDMA_RX_RING_SIZE,
               pct(g_sim.mg24_rx_ring.peak_count, MG24_LDMA_RX_RING_SIZE),
               g_sim.mg24_rx_ring.dropped_bytes,
               g_sim.mg24_dec.fcs_error_count);
        ASSERT_EQ_U(g_sim.mg24_rx_ring.dropped_bytes, 0U);
        ASSERT_EQ_U(g_sim.mg24_dec.fcs_error_count, 0U);
        ASSERT_EQ_U(g_sim.mg24_stats.zigbee_frames, k_zigbee_unicasts);
        ASSERT_EQ_U(g_sim.mg24_stats.thread_frames, k_thread_mcasts);
    }
}

/* =========================================================================
 * Scenario B:
 * StormShaper 1-groupcast + 2 verification frames + 10-frame Thread multicast
 * Compare peak ring utilization, TX backlog, and wire occupancy vs Scenario A.
 * ========================================================================= */
static void test_scenario_b_stormshaper_groupcast_plus_thread_mcast(void)
{
    const uint32_t k_zigbee_frames = 3U; /* 1 groupcast + 2 read-attr verification probes */
    const uint32_t k_thread_mcasts = 10U;

    sim_init(&g_sim, 500ULL, 1000ULL, true);

    /* StormShaper collapses 20 unicasts -> 1 groupcast (96 B) + 10 Thread mcasts (128 B) */
    uint16_t zb_seq = 0U;
    uint16_t th_seq = 0U;
    ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_ZIGBEE, zb_seq++, 96U));
    for (uint32_t i = 0U; i < k_thread_mcasts; i++) {
        ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_THREAD, th_seq++, 128U));
    }

    /* Verification probes issued 50 ms later (post-groupcast settle) */
    sim_advance_to(&g_sim, US_TO_TICKS(50000ULL));
    ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_ZIGBEE, zb_seq++, 56U));
    ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_ZIGBEE, zb_seq++, 56U));

    sim_run_until_idle(&g_sim);

    size_t b_mg24_peak = g_sim.mg24_rx_ring.peak_count;
    size_t b_tx_peak = g_sim.h2m_tx.peak_count;
    double b_wire_ms = (double)g_sim.h2m_wire_busy_ticks / ((double)TICKS_PER_US * 1000.0);

    printf("  [Scenario B | 500 us drain] StormShaper (1 groupcast + 2 verify) + 10 Thread mcast:\n"
           "    wire_bytes=%" PRIu64 " wire_busy=%.2f ms (vs A: %.2f ms, %.1f%% reduction)\n"
           "    tx_backlog_peak=%zu B (vs A: %zu B, %.1f%% reduction)\n"
           "    mg24_512B_ring_peak=%zu/%zu B (%.2f%%, vs A: %.2f%%) dropped=%" PRIu64 " fcs_err=%u\n",
           g_sim.h2m_tx.total_sent,
           b_wire_ms, g_scenario_a_wire_ms,
           100.0 * (1.0 - (b_wire_ms / g_scenario_a_wire_ms)),
           b_tx_peak, g_scenario_a_tx_peak,
           100.0 * (1.0 - ((double)b_tx_peak / (double)g_scenario_a_tx_peak)),
           b_mg24_peak, MG24_LDMA_RX_RING_SIZE,
           pct(b_mg24_peak, MG24_LDMA_RX_RING_SIZE),
           pct(g_scenario_a_mg24_peak, MG24_LDMA_RX_RING_SIZE),
           g_sim.mg24_rx_ring.dropped_bytes,
           g_sim.mg24_dec.fcs_error_count);

    ASSERT_EQ_U(g_sim.mg24_rx_ring.dropped_bytes, 0U);
    ASSERT_EQ_U(g_sim.mg24_dec.fcs_error_count, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.zigbee_frames, k_zigbee_frames);
    ASSERT_EQ_U(g_sim.mg24_stats.thread_frames, k_thread_mcasts);
    ASSERT_EQ_U(g_sim.mg24_stats.iid_leak_errors, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.payload_errors, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.seq_order_errors, 0U);

    /* StormShaper must strictly reduce wire saturation & TX backlog and never exceed ring peak */
    ASSERT_TRUE(b_mg24_peak <= g_scenario_a_mg24_peak);
    ASSERT_TRUE(b_tx_peak * 2U < g_scenario_a_tx_peak);
    ASSERT_TRUE(b_wire_ms * 2.0 < g_scenario_a_wire_ms);
}

/* =========================================================================
 * Scenario C:
 * 2 ms & 5 ms RAIL_Calibrate drain stall during continuous full-wire 460800 bps
 * dual-stack flood -> assert 0 dropped bytes (512 B ring holds up to 11.11 ms)
 * and verify exact overflow boundary at > 11.2 ms.
 * ========================================================================= */
static void run_stall_case(
    uint64_t stall_duration_us,
    bool expect_overflow,
    size_t *out_peak,
    uint64_t *out_dropped)
{
    /* Continuous full-wire flood: 40 frames (~5200 B = ~113 ms continuous wire traffic) */
    const uint32_t k_pairs = 20U; /* 20 Thread + 20 Zigbee = 40 frames */

    /* Use 500 us normal drain tick; inject stall starting at t = 10000 us (mid-flood) */
    sim_init(&g_sim, 500ULL, 1000ULL, !expect_overflow);
    sim_set_mg24_stall(&g_sim, 10000ULL, stall_duration_us);

    for (uint32_t i = 0U; i < k_pairs; i++) {
        ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_THREAD, (uint16_t)i, 120U));
        ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_ZIGBEE, (uint16_t)i, 120U));
    }

    sim_run_until_idle(&g_sim);

    *out_peak = g_sim.mg24_rx_ring.peak_count;
    *out_dropped = g_sim.mg24_rx_ring.dropped_bytes;

    printf("  [Scenario C | stall=%5" PRIu64 " us] mg24_512B_ring_peak=%3zu/%zu B (%6.2f%%) "
           "dropped=%3" PRIu64 " fcs_err=%u decoded=%u/%u\n",
           stall_duration_us,
           *out_peak, MG24_LDMA_RX_RING_SIZE,
           pct(*out_peak, MG24_LDMA_RX_RING_SIZE),
           *out_dropped,
           g_sim.mg24_dec.fcs_error_count,
           g_sim.mg24_stats.thread_frames + g_sim.mg24_stats.zigbee_frames,
           k_pairs * 2U);

    if (!expect_overflow) {
        ASSERT_EQ_U(g_sim.mg24_rx_ring.dropped_bytes, 0U);
        ASSERT_EQ_U(g_sim.mg24_dec.fcs_error_count, 0U);
        ASSERT_EQ_U(g_sim.mg24_stats.thread_frames, k_pairs);
        ASSERT_EQ_U(g_sim.mg24_stats.zigbee_frames, k_pairs);
        ASSERT_EQ_U(g_sim.mg24_stats.iid_leak_errors, 0U);
        ASSERT_EQ_U(g_sim.mg24_stats.payload_errors, 0U);
        ASSERT_EQ_U(g_sim.mg24_stats.seq_order_errors, 0U);
    } else {
        ASSERT_TRUE(g_sim.mg24_rx_ring.dropped_bytes > 0ULL);
        ASSERT_EQ_U(g_sim.mg24_rx_ring.peak_count, MG24_LDMA_RX_RING_SIZE);
        /* Verify HDLC resynchronizes after overflow and continues decoding trailing frames */
        ASSERT_TRUE((g_sim.mg24_stats.thread_frames + g_sim.mg24_stats.zigbee_frames) >= 35U);
    }
}

static void test_scenario_c_rail_calibrate_stall_and_overflow_boundary(void)
{
    size_t peak_2ms = 0U, peak_5ms = 0U, peak_11ms = 0U, peak_11_2ms = 0U;
    uint64_t drop_2ms = 0ULL, drop_5ms = 0ULL, drop_11ms = 0ULL, drop_11_2ms = 0ULL;

    /* 2 ms & 5 ms RAIL_Calibrate stalls: must survive with 0 dropped bytes */
    run_stall_case(2000ULL, false, &peak_2ms, &drop_2ms);
    if (g_tests_failed > 0) {
        return;
    }
    run_stall_case(5000ULL, false, &peak_5ms, &drop_5ms);
    if (g_tests_failed > 0) {
        return;
    }

    /* Near-limit 11.0 ms stall (theoretical max capacity = 512 / 46080 = 11.111 ms) */
    run_stall_case(11000ULL, false, &peak_11ms, &drop_11ms);
    if (g_tests_failed > 0) {
        return;
    }

    /* Exact overflow boundary at 11.2 ms (> 11.111 ms): must drop bytes */
    run_stall_case(11200ULL, true, &peak_11_2ms, &drop_11_2ms);
    if (g_tests_failed > 0) {
        return;
    }

    /* Verify monotonic utilization and exact theoretical headroom */
    ASSERT_TRUE(peak_2ms >= 90U && peak_2ms <= 95U);
    ASSERT_TRUE(peak_5ms >= 229U && peak_5ms <= 233U);
    ASSERT_TRUE(peak_11ms >= 505U && peak_11ms <= 512U);
    ASSERT_EQ_U(peak_11_2ms, MG24_LDMA_RX_RING_SIZE);
    ASSERT_TRUE(drop_11_2ms >= 3ULL && drop_11_2ms <= 6ULL);
}

/* =========================================================================
 * Scenario D:
 * 200-frame bidirectional sustained dual-stack burst (100 Thread + 100 Zigbee
 * in Host->MG24 AND 100 Thread + 100 Zigbee simultaneous in MG24->Host)
 * -> assert 100% frame delivery, 0 IID leaks, 0 CRC errors.
 * ========================================================================= */
static void test_scenario_d_200frame_bidirectional_dual_stack_burst(void)
{
    const uint32_t k_per_stack = 100U; /* 100 Thread + 100 Zigbee = 200 per direction */

    /* MG24 drains every 500 us; ESP32-S3 uart_rx (prio 5) drains every 1000 us */
    sim_init(&g_sim, 500ULL, 1000ULL, true);

    /* Burst 200 frames Host->MG24 and 200 frames MG24->Host simultaneously */
    for (uint32_t i = 0U; i < k_per_stack; i++) {
        size_t th_len = 80U + (size_t)((i * 7U) % 56U);  /* 80..135 B */
        size_t zb_len = 64U + (size_t)((i * 11U) % 56U); /* 64..119 B */

        ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_THREAD, (uint16_t)i, th_len));
        ASSERT_TRUE(sim_host_send_frame(&g_sim, SPINEL_MUX_IID_ZIGBEE, (uint16_t)i, zb_len));

        ASSERT_TRUE(sim_mg24_send_frame(&g_sim, SPINEL_MUX_IID_THREAD, (uint16_t)i, th_len));
        ASSERT_TRUE(sim_mg24_send_frame(&g_sim, SPINEL_MUX_IID_ZIGBEE, (uint16_t)i, zb_len));
    }

    sim_run_until_idle(&g_sim);

    double h2m_ms = (double)g_sim.h2m_wire_busy_ticks / ((double)TICKS_PER_US * 1000.0);
    double m2h_ms = (double)g_sim.m2h_wire_busy_ticks / ((double)TICKS_PER_US * 1000.0);

    printf("  [Scenario D | 200-frame bidirectional sustained burst (100 Th + 100 ZB each way)]:\n"
           "    Host->MG24: bytes=%" PRIu64 " wire=%.2f ms mg24_512B_peak=%zu/%zu B (%.2f%%) "
           "dropped=%" PRIu64 " fcs_err=%u frames=%u+%u\n"
           "    MG24->Host: bytes=%" PRIu64 " wire=%.2f ms esp32_2048B_peak=%zu/%zu B (%.2f%%) "
           "dropped=%" PRIu64 " fcs_err=%u frames=%u+%u\n",
           g_sim.h2m_tx.total_sent, h2m_ms,
           g_sim.mg24_rx_ring.peak_count, MG24_LDMA_RX_RING_SIZE,
           pct(g_sim.mg24_rx_ring.peak_count, MG24_LDMA_RX_RING_SIZE),
           g_sim.mg24_rx_ring.dropped_bytes,
           g_sim.mg24_dec.fcs_error_count,
           g_sim.mg24_stats.thread_frames, g_sim.mg24_stats.zigbee_frames,
           g_sim.m2h_tx.total_sent, m2h_ms,
           g_sim.esp32_rx_ring.peak_count, ESP32_UART_RX_RING_SIZE,
           pct(g_sim.esp32_rx_ring.peak_count, ESP32_UART_RX_RING_SIZE),
           g_sim.esp32_rx_ring.dropped_bytes,
           g_sim.esp32_dec.fcs_error_count,
           g_sim.esp32_stats.cdc0_thread_frames, g_sim.esp32_stats.cdc1_zigbee_frames);

    /* Host -> MG24 assertions */
    ASSERT_EQ_U(g_sim.h2m_tx.overflow_drops, 0U);
    ASSERT_EQ_U(g_sim.mg24_rx_ring.dropped_bytes, 0U);
    ASSERT_EQ_U(g_sim.mg24_dec.fcs_error_count, 0U);
    ASSERT_EQ_U(g_sim.mg24_dec.abort_count, 0U);
    ASSERT_EQ_U(g_sim.mg24_dec.overflow_count, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.thread_frames, k_per_stack);
    ASSERT_EQ_U(g_sim.mg24_stats.zigbee_frames, k_per_stack);
    ASSERT_EQ_U(g_sim.mg24_stats.iid_leak_errors, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.payload_errors, 0U);
    ASSERT_EQ_U(g_sim.mg24_stats.seq_order_errors, 0U);

    /* MG24 -> Host assertions */
    ASSERT_EQ_U(g_sim.m2h_tx.overflow_drops, 0U);
    ASSERT_EQ_U(g_sim.esp32_rx_ring.dropped_bytes, 0U);
    ASSERT_EQ_U(g_sim.esp32_dec.fcs_error_count, 0U);
    ASSERT_EQ_U(g_sim.esp32_dec.abort_count, 0U);
    ASSERT_EQ_U(g_sim.esp32_dec.overflow_count, 0U);
    ASSERT_EQ_U(g_sim.esp32_stats.cdc0_thread_frames, k_per_stack);
    ASSERT_EQ_U(g_sim.esp32_stats.cdc1_zigbee_frames, k_per_stack);
    ASSERT_EQ_U(g_sim.esp32_stats.demux_drop_errors, 0U);
    ASSERT_EQ_U(g_sim.esp32_stats.iid_leak_errors, 0U);
    ASSERT_EQ_U(g_sim.esp32_stats.payload_errors, 0U);
    ASSERT_EQ_U(g_sim.esp32_stats.seq_order_errors, 0U);
}

int main(void)
{
    printf("=== 460800 bps 8N1 2-Wire UART Saturation Stress Test ===\n");
    printf("Wire rate: %" PRIu64 " B/s (%.3f us/byte), MG24 LDMA RX ring: %zu B (%.2f ms capacity), "
           "ESP32-S3 RX ring: %zu B (%.2f ms capacity)\n",
           UART_BYTES_PER_SEC,
           (double)BYTE_PERIOD_TICKS / (double)TICKS_PER_US,
           MG24_LDMA_RX_RING_SIZE,
           1000.0 * (double)MG24_LDMA_RX_RING_SIZE / (double)UART_BYTES_PER_SEC,
           ESP32_UART_RX_RING_SIZE,
           1000.0 * (double)ESP32_UART_RX_RING_SIZE / (double)UART_BYTES_PER_SEC);

    RUN_TEST(test_scenario_a_raw_unicast_storm_plus_thread_mcast);
    RUN_TEST(test_scenario_b_stormshaper_groupcast_plus_thread_mcast);
    RUN_TEST(test_scenario_c_rail_calibrate_stall_and_overflow_boundary);
    RUN_TEST(test_scenario_d_200frame_bidirectional_dual_stack_burst);

    printf("\nSummary: %d/%d tests passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
