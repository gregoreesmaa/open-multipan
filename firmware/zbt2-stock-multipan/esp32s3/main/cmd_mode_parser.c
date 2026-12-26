/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * ZBT-2 Command-Mode Parser implementation (strict C99, zero heap allocation).
 */

#include "cmd_mode_parser.h"

#include <stddef.h>

void cmd_mode_parser_init(cmd_mode_parser_t *parser)
{
    if (parser == NULL) {
        return;
    }
    parser->pending = 0U;
}

cmd_mode_event_t cmd_mode_parser_feed(cmd_mode_parser_t *parser, uint8_t ch)
{
    if (parser == NULL) {
        return CMD_MODE_EVENT_NONE;
    }

    if ((ch == (uint8_t)'\r') || (ch == (uint8_t)'\n')) {
        return CMD_MODE_EVENT_NONE;
    }

    if (parser->pending != 0U) {
        uint8_t first = parser->pending;
        parser->pending = 0U;

        if ((first == (uint8_t)'B') || (first == (uint8_t)'b')) {
            if ((ch == (uint8_t)'e') || (ch == (uint8_t)'E')) {
                return CMD_MODE_EVENT_ESP_BOOTLOADER;
            }
            if ((ch == (uint8_t)'z') || (ch == (uint8_t)'Z')) {
                return CMD_MODE_EVENT_MG24_BOOTLOADER;
            }
            return CMD_MODE_EVENT_UNKNOWN;
        }

        if ((first == (uint8_t)'R') || (first == (uint8_t)'r')) {
            if ((ch == (uint8_t)'e') || (ch == (uint8_t)'E')) {
                return CMD_MODE_EVENT_ESP_REBOOT;
            }
            if ((ch == (uint8_t)'z') || (ch == (uint8_t)'Z')) {
                return CMD_MODE_EVENT_MG24_REBOOT;
            }
            return CMD_MODE_EVENT_UNKNOWN;
        }

        return CMD_MODE_EVENT_UNKNOWN;
    }

    switch (ch) {
        case (uint8_t)'I':
        case (uint8_t)'i':
            return CMD_MODE_EVENT_INFO;

        case (uint8_t)'S':
        case (uint8_t)'s':
            return CMD_MODE_EVENT_STATS;

        case (uint8_t)'T':
        case (uint8_t)'t':
            return CMD_MODE_EVENT_MG24_TELEM;

        case (uint8_t)'C':
        case (uint8_t)'c':
            return CMD_MODE_EVENT_CHAN_QUERY;

        case (uint8_t)'B':
        case (uint8_t)'b':
        case (uint8_t)'R':
        case (uint8_t)'r':
            parser->pending = ch;
            return CMD_MODE_EVENT_NONE;

        case (uint8_t)'X':
        case (uint8_t)'x':
            return CMD_MODE_EVENT_EXIT;

        default:
            return CMD_MODE_EVENT_UNKNOWN;
    }
}

bool cmd_mode_event_exits(cmd_mode_event_t ev)
{
    return (ev != CMD_MODE_EVENT_NONE) &&
           (ev != CMD_MODE_EVENT_INFO) &&
           (ev != CMD_MODE_EVENT_STATS) &&
           (ev != CMD_MODE_EVENT_MG24_TELEM) &&
           (ev != CMD_MODE_EVENT_CHAN_QUERY);
}
