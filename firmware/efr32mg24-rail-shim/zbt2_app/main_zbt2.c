/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file main_zbt2.c
 * @brief Minimal bare-metal entry point for the open-multipan ZBT-2 RCP
 *        (EFR32MG24A420F1536IM40, Simplicity SDK sl_main bare-metal loop).
 *
 * Bridges EUSART0 (PA08 TX, PA07 RX, PA05 CTS, PA00 RTS @ 460800 bps) to the
 * pure-Rust `libefr32mg24_rail_shim.a` staticlib (`open_multipan_rcp_*`).
 *
 * RX buffering is driven in hardware by Simplicity SDK `sl_iostream_eusart`
 * using a 2,048-byte LDMA ring (`rx_buffer_vcom[SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE]`,
 * `SL_DMA_SIGNAL_EUSART0_RXFL`, `LDMA_CH_CTRL_DONEIEN` disabled during active
 * streaming, `LDMA_IRQn` at priority 4 below RAIL) providing 44.4 ms of RX
 * headroom at 460,800 bps. Hardware `EUSART_IF_RXOF` is polled and counted
 * monotonically in `g_eusart_rxof_count` for overflow observability.
 *
 * TX draining uses bounded-wait writes to EUSART0->TXDATA when TXFL is set so
 * a stalled CTS line can never deadlock the main loop or starve RAIL/RX ticks.
 */

#include <stddef.h>
#include <stdint.h>

#include "em_device.h"
#include "rail.h"
#include "sl_device_dma.h"
#include "sl_dma_manager.h"
#include "sl_hal_ldma.h"
#include "sl_iostream.h"
#include "sl_iostream_handles.h"
#include "sl_iostream_uart.h"
#include "sl_iostream_eusart_vcom_config.h"

#include "rail_hal_shim.h"

extern void rail_hal_refresh_ambient_rssi(void);
extern bool open_multipan_rcp_peek_uart_tx_chunk(const uint8_t **ptr_out, size_t *len_out);
extern void open_multipan_rcp_consume_uart_tx_chunk(size_t n);

#define ZBT2_UART_RX_CHUNK_BYTES    256u
#define ZBT2_UART_RX_MAX_PER_TICK   512u
#define ZBT2_UART_TX_CHUNK_BYTES    256u
#define ZBT2_WDOG_FEED_INTERVAL_US  250000u

/* Spinel LAST_STATUS reset cause values (OpenThread Spinel specification). */
#define ZBT2_SPINEL_STATUS_RESET_POWER_ON  112u
#define ZBT2_SPINEL_STATUS_RESET_EXTERNAL  113u
#define ZBT2_SPINEL_STATUS_RESET_SOFTWARE  114u
#define ZBT2_SPINEL_STATUS_RESET_FAULT     115u
#define ZBT2_SPINEL_STATUS_RESET_WATCHDOG  120u

static uint8_t g_rx_buf[ZBT2_UART_RX_CHUNK_BYTES];
static uint8_t g_tx_pending[ZBT2_UART_TX_CHUNK_BYTES];
static size_t g_tx_pending_pos = 0u;
static size_t g_tx_pending_len = 0u;
static bool g_tx_ldma_ready = false;
static uint8_t g_tx_ldma_channel = 0u;
static size_t g_tx_ldma_active_len = 0u;
static sl_hal_ldma_descriptor_t g_tx_ldma_desc;
static uint32_t g_last_wdog_feed_us = 0u;
static volatile uint32_t g_eusart_rxof_count = 0u;

uint32_t zbt2_get_eusart_rxof_count(void)
{
    return g_eusart_rxof_count;
}

static inline void zbt2_check_eusart_rxof(void)
{
    EUSART_TypeDef *eusart = SL_IOSTREAM_EUSART_VCOM_PERIPHERAL;
    if ((eusart->IF & EUSART_IF_RXOF) != 0u) {
        g_eusart_rxof_count++;
        eusart->IF_CLR = EUSART_IF_RXOF;
    }
}

/**
 * Drain pending HDLC-Lite TX bytes into EUSART0 with bounded wait so a
 * deasserted CTS signal never blocks the RCP tick or UART RX path.
 */
static void zbt2_drain_uart_tx_bounded(void)
{
    EUSART_TypeDef *eusart = SL_IOSTREAM_EUSART_VCOM_PERIPHERAL;

    if (g_tx_pending_pos >= g_tx_pending_len) {
        if ((eusart->STATUS & EUSART_STATUS_TXFL) == 0u) {
            /* TX FIFO full (or CTS deasserted): skip Rust ring poll until FIFO has space. */
            return;
        }
        g_tx_pending_pos = 0u;
        g_tx_pending_len = open_multipan_rcp_poll_uart_tx(
            g_tx_pending, sizeof(g_tx_pending));
    }

    while (g_tx_pending_pos < g_tx_pending_len) {
        if ((eusart->STATUS & EUSART_STATUS_TXFL) == 0u) {
            /* TX FIFO full (or CTS deasserted): yield to main loop. */
            return;
        }
        eusart->TXDATA = (uint32_t)g_tx_pending[g_tx_pending_pos++];
    }
}

/**
 * Zero-copy polled single-descriptor M2P LDMA drain from Rust `UART_TX_RING`
 * directly into `EUSART0->TXDATA` (`done_ifs = 0`, zero LDMA TX IRQs, zero
 * `g_tx_pending[]` copy). Falls back cleanly to `zbt2_drain_uart_tx_bounded()`
 * only if LDMA channel allocation failed in `app_init()`.
 */
static void zbt2_drain_uart_tx_dma(void)
{
    if (!g_tx_ldma_ready) {
        zbt2_drain_uart_tx_bounded();
        return;
    }

    if (g_tx_ldma_active_len > 0u) {
        if (!sl_hal_ldma_transfer_is_done(LDMA0, g_tx_ldma_channel)) {
            return;
        }
        size_t completed = g_tx_ldma_active_len;
        g_tx_ldma_active_len = 0u;
        open_multipan_rcp_consume_uart_tx_chunk(completed);
    }

    const uint8_t *chunk_ptr = NULL;
    size_t chunk_len = 0u;
    if (!open_multipan_rcp_peek_uart_tx_chunk(&chunk_ptr, &chunk_len)
        || chunk_ptr == NULL
        || chunk_len == 0u) {
        return;
    }

    if (chunk_len > (size_t)SL_HAL_LDMA_DESCRIPTOR_MAX_XFER_SIZE) {
        chunk_len = (size_t)SL_HAL_LDMA_DESCRIPTOR_MAX_XFER_SIZE;
    }

    EUSART_TypeDef *eusart = SL_IOSTREAM_EUSART_VCOM_PERIPHERAL;
    const sl_hal_ldma_transfer_init_t xfer_cfg =
        SL_HAL_LDMA_TRANSFER_CFG_PERIPHERAL(*SL_DMA_SIGNAL_EUSART0_TXFL);
    g_tx_ldma_desc = (sl_hal_ldma_descriptor_t)SL_HAL_LDMA_DESCRIPTOR_SINGLE_M2P(
        SL_HAL_LDMA_CTRL_SIZE_BYTE,
        (uint32_t)(uintptr_t)chunk_ptr,
        (uint32_t)(uintptr_t)&eusart->TXDATA,
        (uint32_t)chunk_len);
    g_tx_ldma_desc.xfer.done_ifs = 0u;

    g_tx_ldma_active_len = chunk_len;
    sl_hal_ldma_init_transfer(LDMA0, g_tx_ldma_channel, &xfer_cfg, &g_tx_ldma_desc);
    sl_hal_ldma_start_transfer(LDMA0, g_tx_ldma_channel);
}

static void zbt2_wdog_init(void)
{
    /* Enable WDOG0 bus clock and select always-on 1 kHz ULFRCO clock source. */
    CMU->CLKEN0_SET = CMU_CLKEN0_WDOG0;
    CMU->WDOG0CLKCTRL = CMU_WDOG0CLKCTRL_CLKSEL_ULFRCO;

    /* Skip reconfiguration if the watchdog is already locked. */
    if ((WDOG0->STATUS & _WDOG_STATUS_LOCK_MASK) == WDOG_STATUS_LOCK_LOCKED) {
        return;
    }
    if ((WDOG0->EN & WDOG_EN_EN) != 0u) {
        while (WDOG0->SYNCBUSY != 0u) {
        }
        WDOG0->EN_CLR = WDOG_EN_EN;
        while ((WDOG0->EN & WDOG_EN_DISABLING) != 0u) {
        }
    }

    /* ~2.05 s timeout (wdogPeriod_2k = 2049 cycles on 1 kHz ULFRCO), reset enabled
     * (WDOGRSTDIS=0), software clear (CLRSRC=0), run in EM1, pause on debugger halt. */
    WDOG0->CFG = WDOG_CFG_PERSEL_SEL8 | WDOG_CFG_EM1RUN_ENABLE;
    WDOG0->EN_SET = WDOG_EN_EN;
}

static void zbt2_wdog_feed(void)
{
    uint32_t now = RAIL_GetTime();
    if ((uint32_t)(now - g_last_wdog_feed_us) < ZBT2_WDOG_FEED_INTERVAL_US) {
        return;
    }
    /* Keep the 32->64-bit RAIL time extender and cached ambient RSSI fresh every
     * ~250 ms in thread mode so a 71-minute 32-bit wraparound is never missed and
     * RX EOF ISRs never invoke Flash RAIL_GetRssi(). */
    (void)rail_hal_now_us();
    rail_hal_refresh_ambient_rssi();
    /* Guard SYNCBUSY_CMD: issuing WDOG_CMD_CLEAR while a previous clear is still
     * synchronizing into the 1 kHz ULFRCO domain causes a BusFault on EFR32MG24. */
    if ((WDOG0->EN & WDOG_EN_EN) != 0u
        && (WDOG0->SYNCBUSY & WDOG_SYNCBUSY_CMD) == 0u) {
        WDOG0->CMD = WDOG_CMD_CLEAR;
        g_last_wdog_feed_us = now;
    }
}

static uint8_t zbt2_read_and_clear_reset_cause(void)
{
    uint32_t rst = EMU->RSTCAUSE;
    EMU->CMD = EMU_CMD_RSTCAUSECLR;

    if ((rst & (EMU_RSTCAUSE_WDOG0 | EMU_RSTCAUSE_WDOG1)) != 0u) {
        return ZBT2_SPINEL_STATUS_RESET_WATCHDOG;
    }
    if ((rst & EMU_RSTCAUSE_LOCKUP) != 0u) {
        return ZBT2_SPINEL_STATUS_RESET_FAULT;
    }
    if ((rst & EMU_RSTCAUSE_SYSREQ) != 0u) {
        return ZBT2_SPINEL_STATUS_RESET_SOFTWARE;
    }
    if ((rst & EMU_RSTCAUSE_PIN) != 0u) {
        return ZBT2_SPINEL_STATUS_RESET_EXTERNAL;
    }
    return ZBT2_SPINEL_STATUS_RESET_POWER_ON;
}

void app_init(void)
{
    /* In bare-metal Simplicity SDK builds, sl_iostream_read() on EUSART0 VCOM
     * is unconditionally non-blocking (returns SL_STATUS_EMPTY when idle). */
    sl_iostream_uart_set_auto_cr_lf(sl_iostream_uart_vcom_handle, false);

    /* Capture and clear hardware reset cause for proactive dual-IID Spinel LAST_STATUS. */
    uint8_t reset_status = zbt2_read_and_clear_reset_cause();

    /* Initialize Rust MultipanRcp<Efr32RailHal>, HDLC decoder, TX rings, and RAIL. */
    open_multipan_rcp_init_with_reset_cause(reset_status);

    /* Allocate a dedicated LDMA channel for zero-copy polled M2P EUSART0 TX
     * (`done_ifs = 0`, zero LDMA TX IRQs). Falls back to polled TXDATA writes
     * if channel allocation fails. */
    g_tx_ldma_ready = false;
    g_tx_ldma_active_len = 0u;
    if (sl_dma_manager_allocate_channel(NULL, &g_tx_ldma_channel) == SL_STATUS_OK) {
        sl_hal_ldma_disable_interrupts(LDMA0, 1UL << g_tx_ldma_channel);
        g_tx_ldma_ready = true;
    }

    /* Arm hardware WDOG0 (~2 s timeout on ULFRCO) after radio/UART init. */
    zbt2_wdog_init();
    g_last_wdog_feed_us = RAIL_GetTime();
}

void app_process_action(void)
{
    /* 0. Rate-limited hardware WDOG0 feed (every 250 ms via RAIL_GetTime()). */
    zbt2_wdog_feed();

    /* 1. Track any hardware EUSART0 RX FIFO overflow and drain up to 512 B/tick
     *    from the 2,048-byte LDMA-backed sl_iostream_eusart VCOM RX ring. */
    zbt2_check_eusart_rxof();
    size_t total_rx = 0u;
    while (total_rx < ZBT2_UART_RX_MAX_PER_TICK) {
        size_t bytes_read = 0u;
        if (sl_iostream_read(sl_iostream_vcom_handle, g_rx_buf, sizeof(g_rx_buf), &bytes_read)
                != SL_STATUS_OK
            || bytes_read == 0u) {
            break;
        }
        open_multipan_rcp_feed_uart_bytes(g_rx_buf, bytes_read);
        total_rx += bytes_read;
        if (bytes_read < sizeof(g_rx_buf)) {
            break;
        }
    }

    /* 2. Advance Multi-PAN TX arbiter and poll async RAIL TX completion. */
    open_multipan_rcp_tick();

    /* 3. Zero-copy polled M2P LDMA drain (or bounded-wait fallback) to EUSART0. */
    zbt2_drain_uart_tx_dma();
}
