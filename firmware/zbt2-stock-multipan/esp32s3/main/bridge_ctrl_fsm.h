/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * ZBT-2 Dual-CDC Control-Plane State Machine (strict C99, zero heap allocation).
 *
 * Pure state machine encapsulating:
 *   - Magic command-mode baudrate trigger (150 -> 300 -> 1200 within 5s on CDC 0)
 *   - MG24 Gecko Bootloader raw pass-through mode (`in_boot`) and 460800 auto-exit
 *   - Per-port DTR edge tracking (`cdc_prev_dtr[2]`), suppressing USB TX FIFO
 *     clears on CDC 0 while in command/bootloader mode so "cmd> " and Gecko
 *     Bootloader banners are never wiped
 *   - USB unmount cleanup (`bridge_ctrl_on_umount`)
 *   - Host readiness gating (`bridge_ctrl_host_ready`)
 */

#ifndef BRIDGE_CTRL_FSM_H
#define BRIDGE_CTRL_FSM_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BRIDGE_CTRL_NUM_PORTS           ((uint8_t)2U)
#define BRIDGE_CTRL_DEFAULT_BAUD        ((uint32_t)460800U)
#define BRIDGE_CTRL_MAGIC_TIMEOUT_US    ((uint64_t)5000000ULL)
#define BRIDGE_CTRL_DTR_DEBOUNCE_US     ((uint64_t)250000ULL)

/* Action bitmask flags returned by control-plane transition functions */
#define BRIDGE_ACT_NONE                     ((uint32_t)0U)
#define BRIDGE_ACT_ENTER_CMD_MODE           ((uint32_t)(1U << 0))
#define BRIDGE_ACT_CLEAR_USB_TX             ((uint32_t)(1U << 1))
#define BRIDGE_ACT_RESET_CDC0_DECODER       ((uint32_t)(1U << 2))
#define BRIDGE_ACT_RESET_CDC1_DECODER       ((uint32_t)(1U << 3))
#define BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK  ((uint32_t)(1U << 4))
#define BRIDGE_ACT_INJECT_ZIGBEE_RESET      BRIDGE_ACT_SEND_ZIGBEE_RESET_STACK
#define BRIDGE_ACT_APPLY_UART_CODING        ((uint32_t)(1U << 5))
#define BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN    ((uint32_t)(1U << 6))
#define BRIDGE_ACT_RESET_CMD_PARSER         ((uint32_t)(1U << 7))
#define BRIDGE_ACT_RESET_UART_DECODER       ((uint32_t)(1U << 8))
#define BRIDGE_ACT_SEND_THREAD_RESET_STACK  ((uint32_t)(1U << 9))

typedef struct {
    bool cmd_mode_enabled;
    bool in_boot;
    bool cdc_prev_dtr[BRIDGE_CTRL_NUM_PORTS];
    bool cdc_dtr_has_ts[BRIDGE_CTRL_NUM_PORTS];
    uint64_t cdc_dtr_high_since_us[BRIDGE_CTRL_NUM_PORTS];
    uint8_t magic_stage;
    uint64_t magic_start_us;
    uint32_t default_baud;
} bridge_ctrl_fsm_t;

/* Initialize or reset the control-plane state machine. */
void bridge_ctrl_init(bridge_ctrl_fsm_t *fsm, uint32_t default_baud);

/*
 * Handle a USB CDC line-coding change event on `itf` at timestamp `now_us`.
 * Returns a bitmask of BRIDGE_ACT_* actions for the caller to execute.
 */
uint32_t bridge_ctrl_on_line_coding(
    bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    uint32_t baud,
    uint64_t now_us
);

/*
 * Handle a USB CDC line-state change event (`dtr`) on `itf` without debounce
 * timestamp (treats any 1->0 falling edge as a disconnect).
 * Returns a bitmask of BRIDGE_ACT_* actions for the caller to execute.
 */
uint32_t bridge_ctrl_on_line_state(
    bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    bool dtr
);

/*
 * Handle a USB CDC line-state change event (`dtr`) on `itf` at timestamp `now_us`.
 * Debounces transient DTR 1->0 pulses: only treats a falling edge as a host
 * disconnect if DTR was held high for >= BRIDGE_CTRL_DTR_DEBOUNCE_US (250 ms).
 */
uint32_t bridge_ctrl_on_line_state_at(
    bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    bool dtr,
    uint64_t now_us
);

/*
 * Handle USB device unmount (`tud_umount_cb`).
 * Clears `cdc_prev_dtr[0..1]`, `cmd_mode_enabled`, and magic baudrate stage,
 * signals USB TX clear + CDC decoder/command-parser reset, and (when `!in_boot`)
 * requests Thread + Zigbee RESET_STACK to reset MG24 IID state across replugs.
 */
uint32_t bridge_ctrl_on_umount(bridge_ctrl_fsm_t *fsm);

/*
 * Return whether the host is ready to accept outbound USB TX bytes on `itf`.
 * Gates on `ready` (`tud_cdc_n_ready()`, NOT `connected`/DTR) because host
 * stacks such as HA OTBR 3.5.0 serialx/aiospinel clear DTR=0 before Spinel
 * CMD_RESET. Suppresses CDC 1 (`false`) while MG24 is in bootloader mode.
 */
bool bridge_ctrl_host_ready(
    const bridge_ctrl_fsm_t *fsm,
    uint8_t itf,
    bool connected,
    bool ready
);

/* Transition into MG24 Gecko Bootloader raw pass-through mode (e.g. 'bz'). */
uint32_t bridge_ctrl_enter_boot(bridge_ctrl_fsm_t *fsm);

/* Transition out of MG24 Gecko Bootloader back to MultiPAN mode (e.g. 'rz'). */
uint32_t bridge_ctrl_exit_boot(bridge_ctrl_fsm_t *fsm);

/* Exit interactive command mode without altering `in_boot`. */
uint32_t bridge_ctrl_exit_cmd_mode(bridge_ctrl_fsm_t *fsm);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_CTRL_FSM_H */
