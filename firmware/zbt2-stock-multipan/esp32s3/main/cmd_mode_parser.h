/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * ZBT-2 Command-Mode Parser (strict C99, zero heap allocation).
 *
 * Parses single-byte and two-byte interactive commands received on CDC 0
 * after the 150 -> 300 -> 1200 magic baudrate sequence:
 *   'i'      -> version info (stays in command mode)
 *   's'      -> bridge health stats (stays in command mode)
 *   't'      -> MG24 telemetry query (stays in command mode)
 *   'c'      -> MG24 home-channel query (stays in command mode)
 *   'be'     -> ESP32-S3 ROM USB Download Bootloader (exits command mode)
 *   'bz'     -> MG24 XMODEM Gecko Bootloader (exits command mode)
 *   're'     -> ESP32-S3 reboot (exits command mode)
 *   'rz'     -> MG24 reboot (exits command mode)
 *   'x'      -> exit command mode
 *   '\r','\n'-> ignored
 */

#ifndef CMD_MODE_PARSER_H
#define CMD_MODE_PARSER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    CMD_MODE_EVENT_NONE = 0,
    CMD_MODE_EVENT_INFO,
    CMD_MODE_EVENT_STATS,
    CMD_MODE_EVENT_MG24_TELEM,
    CMD_MODE_EVENT_CHAN_QUERY,
    CMD_MODE_EVENT_ESP_BOOTLOADER,
    CMD_MODE_EVENT_MG24_BOOTLOADER,
    CMD_MODE_EVENT_ESP_REBOOT,
    CMD_MODE_EVENT_MG24_REBOOT,
    CMD_MODE_EVENT_EXIT,
    CMD_MODE_EVENT_UNKNOWN
} cmd_mode_event_t;

typedef struct {
    uint8_t pending;
} cmd_mode_parser_t;

void cmd_mode_parser_init(cmd_mode_parser_t *parser);
cmd_mode_event_t cmd_mode_parser_feed(cmd_mode_parser_t *parser, uint8_t ch);
bool cmd_mode_event_exits(cmd_mode_event_t ev);

#ifdef __cplusplus
}
#endif

#endif /* CMD_MODE_PARSER_H */
