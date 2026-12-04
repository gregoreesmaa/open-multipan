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
#define ZBT2_UART_TX_SPIN_LIMIT  64u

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
        uint32_t spins = 0u;
        while ((eusart->STATUS & EUSART_STATUS_TXFL) == 0u) {
            if (++spins >= ZBT2_UART_TX_SPIN_LIMIT) {
                /* TX FIFO full (or CTS deasserted): yield to main loop. */
                return;
            }
        }
        eusart->TXDATA = (uint32_t)g_tx_pending[g_tx_pending_pos++];
    }
}

void app_init(void)
{
    /* In bare-metal Simplicity SDK builds, sl_iostream_read() on EUSART0 VCOM
     * is unconditionally non-blocking (returns SL_STATUS_EMPTY when idle). */
    sl_iostream_uart_set_auto_cr_lf(sl_iostream_uart_vcom_handle, false);

    /* Initialize Rust MultipanRcp<Efr32RailHal>, HDLC decoder, TX ring, and RAIL. */
    open_multipan_rcp_init();
}

void app_process_action(void)
{
    uint8_t rx_buf[ZBT2_UART_RX_CHUNK_BYTES];
    size_t bytes_read = 0u;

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
