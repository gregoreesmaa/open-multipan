/**
 * @file main_zbt2.c
 * @brief Minimal bare-metal entry point for the open-multipan ZBT-2 RCP
 *        (EFR32MG24A420F1536IM40, Simplicity SDK sl_main bare-metal loop).
 *
 * Bridges EUSART0 (PA08 TX, PA07 RX, PA05 CTS, PA00 RTS @ 460800 bps) to the
 * pure-Rust `libefr32mg24_rail_shim.a` staticlib (`open_multipan_rcp_*`).
 *
 * TX draining uses bounded-wait writes to EUSART0->TXDATA when TXFL is set so
 * a stalled CTS line can never deadlock the main loop or starve RAIL/RX ticks.
 */

#include <stddef.h>
#include <stdint.h>

#include "em_device.h"
#include "sl_iostream.h"
#include "sl_iostream_handles.h"
#include "sl_iostream_uart.h"
#include "sl_iostream_eusart_vcom_config.h"

#include "rail_hal_shim.h"

#define ZBT2_UART_RX_CHUNK_BYTES 64u
#define ZBT2_UART_TX_CHUNK_BYTES 64u

static uint8_t g_tx_pending[ZBT2_UART_TX_CHUNK_BYTES];
static size_t g_tx_pending_pos = 0u;
static size_t g_tx_pending_len = 0u;

/**
 * Drain pending HDLC-Lite TX bytes into EUSART0 with bounded wait so a
 * deasserted CTS signal never blocks the RCP tick or UART RX path.
 */
static void zbt2_drain_uart_tx_bounded(void)
{
    EUSART_TypeDef *eusart = SL_IOSTREAM_EUSART_VCOM_PERIPHERAL;

    if (g_tx_pending_pos >= g_tx_pending_len) {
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
    /* Guard SYNCBUSY_CMD: issuing WDOG_CMD_CLEAR while a previous clear is still
     * synchronizing into the 1 kHz ULFRCO domain causes a BusFault on EFR32MG24. */
    if ((WDOG0->EN & WDOG_EN_EN) != 0u
        && (WDOG0->SYNCBUSY & WDOG_SYNCBUSY_CMD) == 0u) {
        WDOG0->CMD = WDOG_CMD_CLEAR;
    }
}

void app_init(void)
{
    /* In bare-metal Simplicity SDK builds, sl_iostream_read() on EUSART0 VCOM
     * is unconditionally non-blocking (returns SL_STATUS_EMPTY when idle). */
    sl_iostream_uart_set_auto_cr_lf(sl_iostream_uart_vcom_handle, false);

    /* Initialize Rust MultipanRcp<Efr32RailHal>, HDLC decoder, TX ring, and RAIL. */
    open_multipan_rcp_init();

    /* Arm hardware WDOG0 (~2 s timeout on ULFRCO) after radio/UART init. */
    zbt2_wdog_init();
}

void app_process_action(void)
{
    uint8_t rx_buf[ZBT2_UART_RX_CHUNK_BYTES];
    size_t bytes_read = 0u;

    /* 0. Feed hardware WDOG0 on every main-loop iteration. */
    zbt2_wdog_feed();

    /* 1. Non-blocking EUSART0 RX -> Rust HDLC/Spinel decoder. */
    if (sl_iostream_read(sl_iostream_vcom_handle, rx_buf, sizeof(rx_buf), &bytes_read)
            == SL_STATUS_OK
        && bytes_read > 0u) {
        open_multipan_rcp_feed_uart_bytes(rx_buf, bytes_read);
    }

    /* 2. Advance Multi-PAN TX arbiter and poll async RAIL TX completion. */
    open_multipan_rcp_tick();

    /* 3. Bounded-wait drain of HDLC-encoded TX frames to EUSART0. */
    zbt2_drain_uart_tx_bounded();
}
