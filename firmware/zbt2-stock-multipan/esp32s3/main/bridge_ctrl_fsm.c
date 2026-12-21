/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * ZBT-2 Dual-CDC Control-Plane State Machine implementation (strict C99, zero malloc).
 */

#include "bridge_ctrl_fsm.h"

#include <stddef.h>

static const uint32_t k_magic_bauds[3] = {150U, 300U, 1200U};

void bridge_ctrl_init(bridge_ctrl_fsm_t *fsm, uint32_t default_baud)
{
    if (fsm == NULL) {
        return;
    }
    fsm->cmd_mode_enabled = false;
    fsm->in_boot = false;
    fsm->cdc_prev_dtr[0] = false;
    fsm->cdc_prev_dtr[1] = false;
    fsm->cdc_dtr_has_ts[0] = false;
    fsm->cdc_dtr_has_ts[1] = false;
    fsm->cdc_dtr_high_since_us[0] = 0ULL;
    fsm->cdc_dtr_high_since_us[1] = 0ULL;
    fsm->magic_stage = 0U;
    fsm->magic_start_us = 0ULL;
    fsm->default_baud = (default_baud != 0U) ? default_baud : BRIDGE_CTRL_DEFAULT_BAUD;
}

uint32_t bridge_ctrl_on_line_coding(
    bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    uint32_t baud,
    uint64_t now_us)
{
    if ((fsm == NULL) || (itf != 0U)) {
        return BRIDGE_ACT_NONE;
    }

    if ((fsm->magic_stage > 0U) &&
        ((now_us - fsm->magic_start_us) > BRIDGE_CTRL_MAGIC_TIMEOUT_US)) {
        fsm->magic_stage = 0U;
    }

    if (baud == k_magic_bauds[fsm->magic_stage]) {
        if (fsm->magic_stage == 0U) {
            fsm->magic_start_us = now_us;
        }
        fsm->magic_stage++;

        if (fsm->magic_stage == (uint8_t)(sizeof(k_magic_bauds) / sizeof(k_magic_bauds[0]))) {
            fsm->magic_stage = 0U;
            fsm->cmd_mode_enabled = true;
            return BRIDGE_ACT_ENTER_CMD_MODE | BRIDGE_ACT_RESET_CMD_PARSER;
        }
        /* Do not forward 150/300 baud to MG24 UART while sequencing magic trigger */
        return BRIDGE_ACT_NONE;
    }

    if (fsm->magic_stage > 0U) {
        if (baud == k_magic_bauds[0]) {
            /* Duplicate/restarted 150 baud: refresh sequence cleanly */
            fsm->magic_stage = 1U;
            fsm->magic_start_us = now_us;
            return BRIDGE_ACT_NONE;
        }
        if (baud == k_magic_bauds[fsm->magic_stage - 1U]) {
            /* Duplicate of current magic stage (e.g. OS repeating 300 baud): ignore cleanly */
            return BRIDGE_ACT_NONE;
        }
        if ((baud == 9600U) || (baud == 115200U)) {
            /* Ignore intervening OS-default CDC-ACM open baudrates (9600/115200)
             * while sequencing 150 -> 300 -> 1200 (even in MG24 bootloader mode);
             * normal magic_stage == 0 opens in boot mode still apply UART coding,
             * and operational/other baudrates or the 5 s timeout still abort cleanly. */
            return BRIDGE_ACT_NONE;
        }
        /* Intervening non-magic baudrate aborts any partial magic sequence so it
         * cannot accidentally arm command mode / bootloader entry later. */
        fsm->magic_stage = 0U;
        fsm->magic_start_us = 0ULL;
    }

    /* Found on real ZBT-2 hardware (2026-12-05): host flashers and OTBR reopen
     * CDC 0 at 460800 even when the internal PCB UART runs at 2000000. Accept
     * either BRIDGE_CTRL_DEFAULT_BAUD (460800) or fsm->default_baud to exit
     * MG24 bootloader mode or recover from a stuck command mode. */
    if ((baud == BRIDGE_CTRL_DEFAULT_BAUD) || (baud == fsm->default_baud)) {
        fsm->magic_stage = 0U;
        fsm->magic_start_us = 0ULL;

        if (fsm->in_boot) {
            uint32_t act = BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN |
                           BRIDGE_ACT_RESET_CDC0_DECODER |
                           BRIDGE_ACT_RESET_CDC1_DECODER |
                           BRIDGE_ACT_RESET_UART_DECODER;
            fsm->in_boot = false;
            if (fsm->cmd_mode_enabled) {
                fsm->cmd_mode_enabled = false;
                act |= BRIDGE_ACT_RESET_CMD_PARSER;
            }
            return act;
        }

        if (fsm->cmd_mode_enabled) {
            fsm->cmd_mode_enabled = false;
            return BRIDGE_ACT_RESET_CMD_PARSER | BRIDGE_ACT_RESET_CDC0_DECODER;
        }

        return BRIDGE_ACT_NONE;
    }

    if (!fsm->in_boot) {
        return BRIDGE_ACT_NONE;
    }

    return BRIDGE_ACT_APPLY_UART_CODING;
}

static uint32_t bridge_ctrl_on_line_state_impl(
    bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    bool dtr,
    bool has_ts,
    uint64_t now_us)
{
    if ((fsm == NULL) || (itf >= BRIDGE_CTRL_NUM_PORTS)) {
        return BRIDGE_ACT_NONE;
    }

    uint32_t act = BRIDGE_ACT_NONE;

    if (!fsm->cdc_prev_dtr[itf] && dtr) {
        fsm->cdc_dtr_has_ts[itf] = has_ts;
        fsm->cdc_dtr_high_since_us[itf] = has_ts ? now_us : 0ULL;
    } else if (fsm->cdc_prev_dtr[itf] && !dtr) {
        bool debounced_glitch = has_ts &&
                                fsm->cdc_dtr_has_ts[itf] &&
                                ((now_us - fsm->cdc_dtr_high_since_us[itf]) < BRIDGE_CTRL_DTR_DEBOUNCE_US);
        fsm->cdc_dtr_has_ts[itf] = false;
        fsm->cdc_dtr_high_since_us[itf] = 0ULL;

        if (!debounced_glitch) {
            bool suppress_cdc0_tx_clear = (itf == 0U) && (fsm->cmd_mode_enabled || fsm->in_boot);
            if (!suppress_cdc0_tx_clear) {
                act |= BRIDGE_ACT_CLEAR_USB_TX;
            }

            if (!fsm->in_boot) {
                if (itf == 0U) {
                    if (!fsm->cmd_mode_enabled) {
                        act |= BRIDGE_ACT_RESET_CDC0_DECODER | BRIDGE_ACT_SEND_THREAD_RESET_STACK;
                    }
                } else {
                    act |= BRIDGE_ACT_RESET_CDC1_DECODER | BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK;
                }
            }
        }
    }

    fsm->cdc_prev_dtr[itf] = dtr;
    return act;
}

uint32_t bridge_ctrl_on_line_state(
    bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    bool dtr)
{
    return bridge_ctrl_on_line_state_impl(fsm, itf, dtr, false, 0ULL);
}

uint32_t bridge_ctrl_on_line_state_at(
    bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    bool dtr,
    uint64_t now_us)
{
    return bridge_ctrl_on_line_state_impl(fsm, itf, dtr, true, now_us);
}

uint32_t bridge_ctrl_on_umount(bridge_ctrl_fsm_t *fsm)
{
    if (fsm == NULL) {
        return BRIDGE_ACT_NONE;
    }

    fsm->cdc_prev_dtr[0] = false;
    fsm->cdc_prev_dtr[1] = false;
    fsm->cdc_dtr_has_ts[0] = false;
    fsm->cdc_dtr_has_ts[1] = false;
    fsm->cdc_dtr_high_since_us[0] = 0ULL;
    fsm->cdc_dtr_high_since_us[1] = 0ULL;
    fsm->cmd_mode_enabled = false;
    fsm->magic_stage = 0U;
    fsm->magic_start_us = 0ULL;

    /* Found on real ZBT-2 hardware (2026-12-05): USB replugs leave stale frames
     * in USB TX buffers and stale MG24 IID state; flush USB TX and reset both
     * IIDs (when not in MG24 bootloader) so host stacks reconnect cleanly. */
    uint32_t act = BRIDGE_ACT_CLEAR_USB_TX |
                   BRIDGE_ACT_RESET_CDC0_DECODER |
                   BRIDGE_ACT_RESET_CDC1_DECODER |
                   BRIDGE_ACT_RESET_CMD_PARSER;
    if (!fsm->in_boot) {
        act |= BRIDGE_ACT_SEND_THREAD_RESET_STACK |
               BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK;
    }
    return act;
}

bool bridge_ctrl_host_ready(
    const bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    bool connected,
    bool ready)
{
    (void)connected;
    if ((fsm == NULL) || (itf >= BRIDGE_CTRL_NUM_PORTS)) {
        return false;
    }

    /* Found on real ZBT-2 hardware (2026-12-05): HA OTBR 3.5.0's startup
     * settings-migration script (`serialx` + `aiospinel`) explicitly clears
     * DTR/RTS (`ModemPins[!dtr !rts]`, TIOCMBIC 0x06) before sending Spinel
     * CMD_RESET. Gating USB TX on `tud_cdc_n_connected()` (`DTR == 1`) caused
     * the bridge to drop the Spinel reply and stall OTBR boot. Gate USB TX on
     * `tud_cdc_n_ready()` (USB mounted & interface active), while suppressing
     * CDC 1 during MG24 bootloader passthrough. */
    if ((itf == 1U) && fsm->in_boot) {
        return false;
    }

    return ready;
}

uint32_t bridge_ctrl_enter_boot(bridge_ctrl_fsm_t *fsm)
{
    if (fsm == NULL) {
        return BRIDGE_ACT_NONE;
    }

    fsm->in_boot = true;
    fsm->cmd_mode_enabled = false;
    fsm->magic_stage = 0U;
    fsm->magic_start_us = 0ULL;

    return BRIDGE_ACT_RESET_CMD_PARSER;
}

uint32_t bridge_ctrl_exit_boot(bridge_ctrl_fsm_t *fsm)
{
    if (fsm == NULL) {
        return BRIDGE_ACT_NONE;
    }

    fsm->in_boot = false;
    fsm->cmd_mode_enabled = false;
    fsm->magic_stage = 0U;
    fsm->magic_start_us = 0ULL;

    return BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN |
           BRIDGE_ACT_RESET_CDC0_DECODER |
           BRIDGE_ACT_RESET_CDC1_DECODER |
           BRIDGE_ACT_RESET_UART_DECODER |
           BRIDGE_ACT_RESET_CMD_PARSER;
}

uint32_t bridge_ctrl_exit_cmd_mode(bridge_ctrl_fsm_t *fsm)
{
    if (fsm == NULL) {
        return BRIDGE_ACT_NONE;
    }

    fsm->cmd_mode_enabled = false;
    return BRIDGE_ACT_RESET_CMD_PARSER;
}
