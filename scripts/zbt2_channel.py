#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Cross-platform ZBT-2 Multi-PAN home-channel inspection, migration guide, and override CLI.

Works on Linux (/dev/ttyACM*, /dev/serial/by-id/*-if00), macOS (/dev/cu.usbmodem*),
and Windows (COMx). Always target the ZBT-2's CDC-ACM 0 interface (``if00``).

Subcommands:
  - ``status`` : Enter ESP32-S3 command mode (150 -> 300 -> 1200), query ``c``,
                 exit with ``x``, and print home-channel consensus state.
  - ``guide``  : Print a step-by-step zero-downtime migration guide for moving
                 BOTH Thread (IID 0) and Zigbee (IID 1) to channel 11..26.
  - ``force``  : Send a raw HDLC-Lite + Spinel ``PROP_VALUE_SET(0x3F01, [ch])``
                 frame over CDC 0 (460800 baud) to force/schedule a coordinated
                 home-channel switch on the next idle radio boundary.

Run ``python3 scripts/zbt2_channel.py --self-test`` to verify HDLC-Lite framing,
PPP FCS-16, Spinel ``uint21`` coding of ``0x3F01``, command-mode parsing, and
migration guide output without hardware or ``pyserial``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple

# Command-mode constants (CDC 0 / if00)
MAGIC_BAUDS: Tuple[int, int, int] = (150, 300, 1200)
DEFAULT_DATA_BAUD: int = 460800
DEFAULT_STEP_DELAY_S: float = 0.08
DEFAULT_READ_TIMEOUT_S: float = 0.6
DEFAULT_FORCE_TIMEOUT_S: float = 1.5

# IEEE 802.15.4 2.4 GHz channel range
MIN_CHANNEL: int = 11
MAX_CHANNEL: int = 26

# HDLC-Lite framing constants (RFC 1662 / OpenThread Spinel / spinel_iid_mux.h)
HDLC_FLAG: int = 0x7E
HDLC_ESCAPE: int = 0x7D
HDLC_ESCAPE_XOR: int = 0x20
HDLC_ESCAPE_BYTES = frozenset({0x11, 0x13, 0x7D, 0x7E, 0xF8})
HDLC_CRC_INIT: int = 0xFFFF
HDLC_CRC_GOOD: int = 0xF0B8
HDLC_CRC_POLY: int = 0x8408  # Reversed CRC-16/CCITT (PPP FCS-16)
HDLC_FCS_SIZE: int = 2

# Spinel constants (matches ieee802154-core & multipan-rcp)
SPINEL_HEADER_FLG_MASK: int = 0xC0
SPINEL_HEADER_FLG_VALID: int = 0x80
SPINEL_HEADER_TID_MASK: int = 0x0F
SPINEL_CMD_PROP_VALUE_GET: int = 0x02
SPINEL_CMD_PROP_VALUE_SET: int = 0x03
SPINEL_CMD_PROP_VALUE_IS: int = 0x06
SPINEL_PROP_LAST_STATUS: int = 0x00
SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL: int = 0x3F01

# Home-channel status flags (byte 3 of 0x3F01 response)
FLAG_IID0_ACTIVE: int = 0x01  # Thread (IID 0)
FLAG_IID1_ACTIVE: int = 0x02  # Zigbee (IID 1)
FLAG_PENDING_SWITCH: int = 0x04

DEFAULT_FORCE_TID: int = 0x0E  # Avoids 0x0F used by ESP32-S3 internal probes

SPINEL_STATUS_NAMES: Dict[int, str] = {
    0: "OK",
    1: "FAILURE",
    2: "UNIMPLEMENTED",
    3: "INVALID_ARGUMENT",
    4: "INVALID_STATE",
    11: "NOMEM",
    13: "PROP_NOT_FOUND",
}

_KV_RE = re.compile(r"([a-zA-Z0-9_]+)=([a-zA-Z0-9,_-]+)")


class SerialLike(Protocol):
    """Minimal subset of ``serial.Serial`` used by this helper (and mocks)."""

    baudrate: int
    timeout: Optional[float]

    def write(self, data: bytes) -> int: ...
    def flush(self) -> None: ...
    def read(self, size: int = 1) -> bytes: ...
    def reset_input_buffer(self) -> None: ...
    def close(self) -> None: ...


SerialFactory = Callable[[str, int, float], SerialLike]


def _default_serial_factory(port: str, baudrate: int, timeout: float) -> SerialLike:
    try:
        import serial  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "pyserial is required to talk to a real ZBT-2 serial port.\n"
            "Install it with:\n"
            "  pip install pyserial\n"
            "(Tip: you can run --self-test and guide without pyserial or hardware.)"
        ) from exc

    return serial.Serial(
        port=port,
        baudrate=baudrate,
        timeout=timeout,
        write_timeout=timeout,
        rtscts=False,
        dsrdtr=False,
    )


def _sleep_noop(_seconds: float) -> None:
    pass


def _validate_channel(channel: int) -> int:
    if not (MIN_CHANNEL <= channel <= MAX_CHANNEL):
        raise ValueError(f"Channel must be in {MIN_CHANNEL}..{MAX_CHANNEL}, got {channel}.")
    return channel


# ---------------------------------------------------------------------------
# HDLC-Lite + PPP FCS-16 + Spinel uint21 codec
# ---------------------------------------------------------------------------


def _build_crc16_table() -> Tuple[int, ...]:
    table: List[int] = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ HDLC_CRC_POLY
            else:
                crc >>= 1
        table.append(crc & 0xFFFF)
    return tuple(table)


_CRC16_LUT: Tuple[int, ...] = _build_crc16_table()


def hdlc_crc16_update(crc: int, byte: int) -> int:
    """Update PPP FCS-16 (CRC-16/CCITT, reversed poly 0x8408) with one byte."""
    return ((crc >> 8) ^ _CRC16_LUT[(crc ^ byte) & 0xFF]) & 0xFFFF


def hdlc_encode(payload: bytes) -> bytes:
    """Wrap a Spinel payload in an HDLC-Lite frame with PPP FCS-16 and escaping."""
    if not payload:
        raise ValueError("HDLC payload must not be empty.")
    out = bytearray([HDLC_FLAG])
    fcs = HDLC_CRC_INIT

    for b in payload:
        fcs = hdlc_crc16_update(fcs, b)
        if b in HDLC_ESCAPE_BYTES:
            out.append(HDLC_ESCAPE)
            out.append(b ^ HDLC_ESCAPE_XOR)
        else:
            out.append(b)

    fcs ^= 0xFFFF
    for b in (fcs & 0xFF, (fcs >> 8) & 0xFF):
        if b in HDLC_ESCAPE_BYTES:
            out.append(HDLC_ESCAPE)
            out.append(b ^ HDLC_ESCAPE_XOR)
        else:
            out.append(b)

    out.append(HDLC_FLAG)
    return bytes(out)


class HdlcDecoder:
    """Streaming HDLC-Lite frame decoder validating PPP FCS-16."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._fcs = HDLC_CRC_INIT
        self._escape = False
        self._aborted = False
        self.fcs_errors = 0

    def _reset(self) -> None:
        self._buf.clear()
        self._fcs = HDLC_CRC_INIT
        self._escape = False
        self._aborted = False

    def feed(self, data: bytes) -> List[bytes]:
        """Feed raw bytes and return any complete, FCS-valid frame payloads."""
        frames: List[bytes] = []
        for b in data:
            if b == HDLC_FLAG:
                # RFC 1662 abort sequence (0x7D 0x7E) resets without emitting or counting FCS errors.
                if self._escape or self._aborted or len(self._buf) == 0:
                    self._reset()
                    continue
                if len(self._buf) <= HDLC_FCS_SIZE or self._fcs != HDLC_CRC_GOOD:
                    self.fcs_errors += 1
                    self._reset()
                    continue
                frames.append(bytes(self._buf[:-HDLC_FCS_SIZE]))
                self._reset()
                continue

            if self._aborted:
                continue

            if b == HDLC_ESCAPE:
                if self._escape:
                    self._reset()
                    self._aborted = True
                else:
                    self._escape = True
                continue

            if self._escape:
                b ^= HDLC_ESCAPE_XOR
                self._escape = False

            self._buf.append(b)
            self._fcs = hdlc_crc16_update(self._fcs, b)
        return frames


def spinel_encode_uint21(val: int) -> bytes:
    """Encode an unsigned 21-bit integer using Spinel packed uint21 (LEB128)."""
    if not (0 <= val <= 0x1FFFFF):
        raise ValueError(f"uint21 value out of range: {val}")
    if val < 0x80:
        return bytes((val,))
    if val < 0x4000:
        return bytes(((val & 0x7F) | 0x80, (val >> 7) & 0x7F))
    return bytes(
        (
            (val & 0x7F) | 0x80,
            ((val >> 7) & 0x7F) | 0x80,
            (val >> 14) & 0x7F,
        )
    )


def spinel_decode_uint21(buf: bytes, offset: int = 0) -> Tuple[int, int]:
    """Decode a Spinel packed uint21 from ``buf[offset:]`` -> ``(value, bytes_consumed)``."""
    remaining = len(buf) - offset
    if remaining <= 0:
        raise ValueError("Truncated uint21.")
    b0 = buf[offset]
    val = b0 & 0x7F
    if (b0 & 0x80) == 0:
        return val, 1
    if remaining < 2:
        raise ValueError("Truncated 2-byte uint21.")
    b1 = buf[offset + 1]
    val |= (b1 & 0x7F) << 7
    if (b1 & 0x80) == 0:
        if b1 == 0:
            raise ValueError("Non-canonical 2-byte uint21.")
        return val, 2
    if remaining < 3:
        raise ValueError("Truncated 3-byte uint21.")
    b2 = buf[offset + 2]
    if (b2 & 0x80) != 0 or b2 == 0:
        raise ValueError("Invalid or non-canonical 3-byte uint21.")
    val |= (b2 & 0x7F) << 14
    return val, 3


def encode_home_channel_set_frame(channel: int, tid: int = DEFAULT_FORCE_TID) -> bytes:
    """Build an HDLC-Lite Spinel ``PROP_VALUE_SET(0x3F01, [ch])`` frame."""
    _validate_channel(channel)
    if not (1 <= tid <= 15):
        raise ValueError(f"Spinel TID must be in 1..15, got {tid}.")
    header = SPINEL_HEADER_FLG_VALID | (tid & SPINEL_HEADER_TID_MASK)
    payload = (
        bytes((header, SPINEL_CMD_PROP_VALUE_SET))
        + spinel_encode_uint21(SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL)
        + bytes((channel,))
    )
    return hdlc_encode(payload)


def encode_home_channel_is_frame(
    active_ch: int,
    req_thread: int,
    req_zigbee: int,
    flags: int,
    tid: int = DEFAULT_FORCE_TID,
) -> bytes:
    """Build an HDLC-Lite Spinel ``PROP_VALUE_IS(0x3F01, [4 bytes])`` frame (used in tests)."""
    header = SPINEL_HEADER_FLG_VALID | (tid & SPINEL_HEADER_TID_MASK)
    payload = (
        bytes((header, SPINEL_CMD_PROP_VALUE_IS))
        + spinel_encode_uint21(SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL)
        + bytes((active_ch & 0xFF, req_thread & 0xFF, req_zigbee & 0xFF, flags & 0xFF))
    )
    return hdlc_encode(payload)


def decode_channel_state_bytes(data: bytes) -> Dict[str, Any]:
    """Decode the 4-byte ``[active_ch, req_thread, req_zigbee, flags]`` tuple."""
    if len(data) != 4:
        raise ValueError(f"Expected 4-byte home-channel payload, got {len(data)} bytes.")
    active_ch, req_thread, req_zigbee, flags = data
    thread_active = bool(flags & FLAG_IID0_ACTIVE)
    zigbee_active = bool(flags & FLAG_IID1_ACTIVE)
    pending_switch = bool(flags & FLAG_PENDING_SWITCH)
    return {
        "active_ch": active_ch,
        "req_thread": req_thread,
        "req_zigbee": req_zigbee,
        "flags": flags,
        "thread_active": thread_active,
        "zigbee_active": zigbee_active,
        "sibling_active": thread_active and zigbee_active,
        "pending_switch": pending_switch,
    }


def decode_spinel_reply(frame: bytes, expected_tid: int) -> Optional[Dict[str, Any]]:
    """Decode a Spinel reply matching ``expected_tid`` for ``0x3F01`` or ``LAST_STATUS``."""
    if len(frame) < 3:
        return None
    header = frame[0]
    if (header & SPINEL_HEADER_FLG_MASK) != SPINEL_HEADER_FLG_VALID:
        return None
    if (header & SPINEL_HEADER_TID_MASK) != (expected_tid & SPINEL_HEADER_TID_MASK):
        return None
    cmd = frame[1]
    if cmd != SPINEL_CMD_PROP_VALUE_IS:
        return None
    try:
        prop, prop_len = spinel_decode_uint21(frame, 2)
    except ValueError:
        return None
    value = frame[2 + prop_len :]
    if prop == SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL:
        if len(value) != 4:
            return {"kind": "error", "error": f"Unexpected 0x3F01 payload length {len(value)}"}
        return {"kind": "channel", "channel": decode_channel_state_bytes(value)}
    if prop == SPINEL_PROP_LAST_STATUS and value:
        try:
            code, _ = spinel_decode_uint21(value, 0)
        except ValueError:
            code = value[0]
        return {
            "kind": "last_status",
            "status_code": code,
            "status_name": SPINEL_STATUS_NAMES.get(code, f"UNKNOWN({code})"),
        }
    return None


# ---------------------------------------------------------------------------
# Command-mode status query ('c' -> 'x')
# ---------------------------------------------------------------------------


def enter_command_mode(
    port: str,
    *,
    step_delay_s: float = DEFAULT_STEP_DELAY_S,
    read_timeout_s: float = DEFAULT_READ_TIMEOUT_S,
    serial_factory: SerialFactory = _default_serial_factory,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> SerialLike:
    """Execute the 150 -> 300 -> 1200 baud sequence on CDC 0 and return the open port."""
    ser = serial_factory(port, MAGIC_BAUDS[0], read_timeout_s)
    try:
        sleep_fn(step_delay_s)
        for baud in MAGIC_BAUDS[1:]:
            ser.baudrate = baud
            sleep_fn(step_delay_s)
        ser.reset_input_buffer()
        return ser
    except Exception:
        try:
            ser.close()
        except Exception:
            pass
        raise


def _read_available(ser: SerialLike, max_bytes: int = 1024, rounds: int = 3) -> bytes:
    chunks: List[bytes] = []
    remaining = max_bytes
    for _ in range(rounds):
        if remaining <= 0:
            break
        data = ser.read(remaining)
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
        if b"\n" in data:
            continue
    return b"".join(chunks)


def parse_channel_query(raw_text: str) -> Dict[str, Any]:
    """Parse ``c`` output from ESP32-S3 command mode into a structured status dict."""
    parsed: Dict[str, Any] = {}
    for key, val in _KV_RE.findall(raw_text):
        try:
            parsed[key] = int(val)
        except ValueError:
            parsed[key] = val

    if parsed.get("chan_query") == "timeout":
        return {"status": "timeout", "raw": raw_text.strip()}

    required = ("active_ch", "req_thread", "req_zigbee", "flags")
    if not all(isinstance(parsed.get(k), int) for k in required):
        return {"status": "empty_response", "raw": raw_text.strip()}

    flags = int(parsed["flags"])
    thread_active = bool(flags & FLAG_IID0_ACTIVE)
    zigbee_active = bool(flags & FLAG_IID1_ACTIVE)
    pending_switch = bool(flags & FLAG_PENDING_SWITCH)
    return {
        "status": "ok",
        "active_ch": int(parsed["active_ch"]),
        "req_thread": int(parsed["req_thread"]),
        "req_zigbee": int(parsed["req_zigbee"]),
        "flags": flags,
        "thread_active": thread_active,
        "zigbee_active": zigbee_active,
        "sibling_active": thread_active and zigbee_active,
        "pending_switch": pending_switch,
    }


def explain_channel_consensus(state: Dict[str, Any]) -> str:
    """Return a plain-English explanation of whether one protocol is waiting for the other."""
    active_ch = state["active_ch"]
    req_t = state["req_thread"]
    req_z = state["req_zigbee"]
    t_act = state["thread_active"]
    z_act = state["zigbee_active"]
    pending = state["pending_switch"]

    if pending:
        return (
            f"Switch to requested channel is pending and will apply cleanly on the next idle radio boundary "
            f"(currently Ch {active_ch})."
        )

    if t_act and z_act:
        if req_t and req_z and req_t != req_z:
            if req_t == active_ch:
                return (
                    f"Zigbee requested Ch {req_z}; waiting for Thread (currently Ch {req_t}) to agree. "
                    f"Radio stays on Ch {active_ch}."
                )
            if req_z == active_ch:
                return (
                    f"Thread requested Ch {req_t}; waiting for Zigbee (currently Ch {req_z}) to agree. "
                    f"Radio stays on Ch {active_ch}."
                )
            return (
                f"Divergent requests (Thread -> Ch {req_t}, Zigbee -> Ch {req_z}); "
                f"waiting for both stacks to agree while holding Ch {active_ch}."
            )
        if req_t and req_t != active_ch and not req_z:
            return (
                f"Thread requested Ch {req_t}; waiting for Zigbee to request Ch {req_t} "
                f"(two-party consensus holds Ch {active_ch})."
            )
        if req_z and req_z != active_ch and not req_t:
            return (
                f"Zigbee requested Ch {req_z}; waiting for Thread to request Ch {req_z} "
                f"(two-party consensus holds Ch {active_ch})."
            )
        return f"Aligned: both Thread and Zigbee share active home Ch {active_ch}."

    if t_act:
        return f"Single-stack mode (Thread active on Ch {active_ch}; Zigbee inactive)."
    if z_act:
        return f"Single-stack mode (Zigbee active on Ch {active_ch}; Thread inactive)."
    return f"Neither stack is currently marked active (radio home Ch {active_ch})."


def query_status(
    port: str,
    *,
    step_delay_s: float = DEFAULT_STEP_DELAY_S,
    read_timeout_s: float = DEFAULT_READ_TIMEOUT_S,
    serial_factory: SerialFactory = _default_serial_factory,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Query MG24 home-channel state via command mode ``c`` followed by ``x``."""
    ser = enter_command_mode(
        port,
        step_delay_s=step_delay_s,
        read_timeout_s=read_timeout_s,
        serial_factory=serial_factory,
        sleep_fn=sleep_fn,
    )
    try:
        ser.write(b"c")
        ser.flush()
        sleep_fn(step_delay_s)
        raw = _read_available(ser).decode("utf-8", errors="replace").strip()

        ser.write(b"x")
        ser.flush()
        sleep_fn(step_delay_s)
    finally:
        try:
            ser.close()
        except Exception:
            pass

    parsed = parse_channel_query(raw)
    result: Dict[str, Any] = {
        "action": "status",
        "port": port,
        "command": "c,x",
        "raw": raw,
        **parsed,
    }
    if parsed.get("status") == "ok":
        result["consensus_note"] = explain_channel_consensus(parsed)
    return result


def format_status(result: Dict[str, Any]) -> str:
    """Format a ``status`` result as human-readable text."""
    port = result["port"]
    status = result["status"]
    if status == "timeout":
        return f"ERROR: Channel query timed out on {port} (chan_query=timeout)."
    if status != "ok":
        return (
            f"ERROR: No valid channel status received on {port} "
            "(older ESP32-S3 firmware may not support 'c')."
        )
    req_t = result["req_thread"]
    req_z = result["req_zigbee"]
    lines = [
        f"ZBT-2 Home Channel Status ({port}):",
        f"  active_ch     : {result['active_ch']} ({2405 + 5 * (result['active_ch'] - 11)} MHz)",
        f"  req_thread    : {req_t if req_t else 'none (0)'}  [active={result['thread_active']}]",
        f"  req_zigbee    : {req_z if req_z else 'none (0)'}  [active={result['zigbee_active']}]",
        f"  sibling_active: {result['sibling_active']}",
        f"  pending_switch: {result['pending_switch']}  (flags=0x{result['flags']:02X})",
        f"  consensus     : {result['consensus_note']}",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Zero-downtime migration guide
# ---------------------------------------------------------------------------


def build_migration_guide(channel: int) -> str:
    """Build a step-by-step migration guide for moving BOTH Thread and Zigbee to ``channel``."""
    _validate_channel(channel)
    freq_mhz = 2405 + 5 * (channel - 11)
    lines: List[str] = [
        f"ZBT-2 Multi-PAN Zero-Downtime Channel Migration Guide -> Channel {channel} ({freq_mhz} MHz)",
        "=" * 78,
        "",
        "Works for ANY IEEE 802.15.4 channel 11..=26 (e.g., Ch 12, 15, 20, 25).",
        "Live migration moves physical devices over-the-air (Thread Pending Operational",
        "Dataset + Zigbee Mgmt_NWK_Update_req) — not just a config variable change.",
        "",
        "How two-party consensus protects your mesh:",
        "  When both Thread (IID 0) and Zigbee (IID 1) are active, the MG24 keeps the",
        "  radio on the current shared home channel until BOTH stacks request the same",
        "  new channel. Moving them with coordinated timing avoids an uncoordinated",
        "  split-channel outage; bounded micro-hopping keeps links alive during handoff.",
        "",
    ]

    if channel == 25:
        lines.extend(
            [
                "NOTE — Channel 25 (Apple HomePod Mini / Thread alignment):",
                "  - Channel 25 sits above the main lobe of 2.4 GHz Wi-Fi channel 11, making",
                "    it a strong low-interference choice for dense urban 2.4 GHz environments.",
                "  - Apple HomePod Mini Thread networks commonly operate on Channel 25.",
                "    Unify onto Apple's Thread fabric rather than running two separate Thread",
                "    fabrics on Ch 25 (adopt Apple's credentials via the iOS HA Companion App:",
                "    Settings -> Companion App -> Debugging -> Thread -> Send Credentials to",
                "    Home Assistant -> Settings -> Devices & Services -> Thread -> Make",
                "    Preferred Network). WARNING: existing HA-commissioned Thread devices do",
                "    NOT migrate automatically — they must be factory-reset and re-commissioned",
                "    onto the unified Apple fabric.",
                "",
            ]
        )
    elif channel == 26:
        lines.extend(
            [
                "WARNING — Channel 26 FCC TX Power Cap (0 dBm):",
                "  - EFR32MG24 firmware clamps TX power on Channel 26 to 0 dBm",
                "    (RAIL_HAL_CH26_MAX_TX_POWER_DBM = 0) to comply with FCC band-edge limits",
                "    near 2480 MHz.",
                "  - Expect noticeably shorter range and lower link margin than Channels 11-25.",
                "    Unless you specifically need Ch 26, prefer Channel 25 instead.",
                "",
            ]
        )
    elif channel in (11, 15, 20):
        lines.extend(
            [
                f"INFO — Channel {channel} Wi-Fi coexistence:",
                f"  - Channel {channel} is a classic 802.15.4 sweet spot between non-overlapping",
                "    20 MHz 2.4 GHz Wi-Fi channels (1, 6, 11). Still verify live energy with",
                "    'ot-ctl scan energy' before migrating.",
                "",
            ]
        )
    else:
        lines.extend(
            [
                f"INFO — Channel {channel} (any channel 11..=26 supported):",
                f"  - Open-MultiPAN is channel-agnostic across 11..=26; Ch {channel} ({freq_mhz} MHz)",
                "    works as long as both Thread and Zigbee share it. Verify live energy with",
                "    'ot-ctl scan energy' before migrating.",
                "",
            ]
        )

    lines.extend(
        [
            "Step-by-step migration:",
            "  0. Back up first: take a full Home Assistant backup plus Zigbee backup",
            "     (ZHA download or Z2M coordinator_backup.json + database.db) and Thread",
            "     dataset (thread.datasets / 'ot-ctl dataset active -x') before moving.",
            "",
            "  1. Inspect current home-channel status (stop OTBR briefly first — closing",
            "     -if00 after >= 250 ms drops DTR and triggers Thread RESET_STACK; restart",
            "     OTBR before Step 2):",
            "       python3 scripts/zbt2_channel.py status --port <IF00_PORT>",
            "",
            "  2. Check 2.4 GHz noise floor before committing:",
            "       docker exec app_core_openthread_border_router ot-ctl scan energy",
            f"     Confirm Channel {channel} has low background RSSI compared to neighbors.",
            "",
            "  WARNING — External Apple / Google Thread Border Routers:",
            "     If an Apple HomePod / Apple TV or Google Nest Hub shares your Thread mesh,",
            "     do NOT commit a Pending Dataset below to change their channel — they may",
            "     override it or split your mesh. Adopt their channel in HA Thread settings",
            "     (WARNING: existing HA-commissioned Thread devices must be factory-reset",
            "     and re-commissioned onto the Apple/Google fabric!) and jump straight to",
            "     Step 5 to move Zigbee onto that channel instead.",
            "",
            f"  3. Migrate Thread (IID 0) to Channel {channel} first (HA-owned Thread only):",
            "     First check the current Active Timestamp (and any prior pending timestamp):",
            "       docker exec app_core_openthread_border_router ot-ctl dataset active",
            "     Use a Pending Operational Dataset with a 5-minute delay (300000 ms; use",
            "     60000 ms = 1 min only for small, quiet meshes with no sleepy devices) so",
            "     all Thread routers and end devices move together (set <NEW_TS> strictly",
            "     higher than the current Active Timestamp and any prior pendingtimestamp):",
            "       docker exec app_core_openthread_border_router ot-ctl dataset init active",
            f"       docker exec app_core_openthread_border_router ot-ctl dataset channel {channel}",
            "       docker exec app_core_openthread_border_router ot-ctl dataset activetimestamp <NEW_TS>",
            "       docker exec app_core_openthread_border_router ot-ctl dataset pendingtimestamp <NEW_TS>",
            "       docker exec app_core_openthread_border_router ot-ctl dataset delay 300000",
            "       docker exec app_core_openthread_border_router ot-ctl dataset commit pending",
            "",
            "     Coordinated timing (T = delay - 10 s):",
            "       Trigger Step 5 at T = delay - 10 s (e.g., T = 4:50 for delay 300000,",
            "       or T = 0:50 for delay 60000; for Zigbee2MQTT start earlier at T = 4:30",
            "       to 4:35 because Z2M startup takes 15-30 s). Zigbee's Mgmt_NWK_Update_req",
            "       takes ~9 s, so both converge within ~1 s without stranding routers.",
            "",
            "  4. Monitor the countdown safely (DO NOT stop OTBR or run zbt2_channel.py",
            "     status mid-countdown — closing -if00 after >= 250 ms drops DTR and",
            "     triggers Thread RESET_STACK, aborting the pending dataset!):",
            "       docker exec app_core_openthread_border_router ot-ctl dataset pending",
            f"     Expected: Pending Dataset shows Channel {channel} counting down to 0.",
            "     The MG24 intentionally stays on <old_ch> until Zigbee agrees.",
            "",
            f"  5. Migrate Zigbee (IID 1) to Channel {channel} at T = delay - 10 s:",
            "     Zigbee broadcasts Mgmt_NWK_Update_req (9 s broadcast delay) so routers",
            "     and end devices follow over-the-air:",
            "     - Home Assistant ZHA: Settings -> Devices & Services -> Zigbee Home",
            f"       Automation -> Configure -> Network information -> pencil icon next to",
            f"       Channel -> {channel} (pick the exact number, NOT Smart; if YAML",
            "       channel:/channels: is pinned, update it and do a full HA restart).",
            "     - Zigbee2MQTT 2.x: Settings -> Settings -> Advanced -> Zigbee channel",
            f"       -> {channel} -> Save, then restart Zigbee2MQTT (note: Z2M startup",
            "       often takes 15-30 s; data path is /addon_configs/45df7312_zigbee2mqtt/).",
            "       TRAP WARNING: Back up database.db and coordinator_backup.json first,",
            "       and NEVER edit advanced.channel on the same boot as a restore (Z2M sees",
            "       a channel mismatch and wipes database.db).",
            "     - Sticky battery-sensor recovery (Aqara/Xiaomi, IKEA RODRET/buttons,",
            "       Tuya): Sleepy sensors can miss the 9 s broadcast and often stay",
            "       online/green in HA for hours before flipping unavailable. Short-press",
            "       the wake/pair button (do NOT long-press!), briefly pull and reinsert",
            "       the battery, or re-pair in place (Permit join + pairing mode, e.g.",
            "       RODRET 4x press / Aqara ~5 s hold) WITHOUT deleting the entity (note:",
            "       re-pairing IKEA buttons can clear direct Zigbee bindings).",
            "",
            "  6. Verify consensus completed cleanly (stop OTBR briefly first — closing",
            "     -if00 after >= 250 ms drops DTR and triggers Thread RESET_STACK; restart",
            "     OTBR afterward):",
            "       python3 scripts/zbt2_channel.py status --port <IF00_PORT>",
            f"     Expected post-stop: active_ch={channel}, req_zigbee={channel},",
            "     pending_switch=False (and req_thread=0 / flags=0x02 if stopping OTBR",
            "     dropped DTR; flags=0x03 only if OTBR closed without a DTR drop).",
            "",
            "  7. Verify mesh health (keep OTBR stopped while opening -if00 — closing",
            "     -if00 after >= 250 ms drops DTR and triggers Thread RESET_STACK; restart",
            "     OTBR afterward):",
            "       python3 scripts/zbt2_enter_bootloader.py --port <IF00_PORT> --mode telem",
            "     Check fcs_drops, cca_fail, tx_aborted, and acks_dropped remain flat.",
            "",
            "Emergency override (bypass two-party consensus — use with extreme caution):",
            "  WARNING: 'force' sends NO over-the-air announcement (Mgmt_NWK_Update_req or",
            "  Thread Pending Dataset) and IMMEDIATELY disconnects all devices still on the",
            "  old channel unless both meshes already moved! Only if one stack is offline",
            "  or wedged, stop host daemons holding CDC 0 (if00) and run:",
            f"    python3 scripts/zbt2_channel.py force --port <IF00_PORT> {channel}",
            "",
            "Full reference: docs/CHANNEL_ALIGNMENT.md",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Direct Spinel override: PROP_VALUE_SET(0x3F01, [ch]) over CDC 0
# ---------------------------------------------------------------------------


def force_home_channel(
    port: str,
    channel: int,
    *,
    tid: int = DEFAULT_FORCE_TID,
    baudrate: int = DEFAULT_DATA_BAUD,
    timeout_s: float = DEFAULT_FORCE_TIMEOUT_S,
    serial_factory: SerialFactory = _default_serial_factory,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> Dict[str, Any]:
    """Send Spinel ``PROP_VALUE_SET(0x3F01, [ch])`` over CDC 0 and parse the reply."""
    _validate_channel(channel)
    tx_frame = encode_home_channel_set_frame(channel, tid=tid)
    read_timeout = min(0.2, max(0.05, timeout_s / 5.0))
    ser = serial_factory(port, baudrate, read_timeout)
    try:
        ser.reset_input_buffer()
        ser.write(tx_frame)
        ser.flush()

        decoder = HdlcDecoder()
        deadline = monotonic_fn() + timeout_s
        while monotonic_fn() <= deadline:
            chunk = ser.read(256)
            if not chunk:
                continue
            for frame in decoder.feed(chunk):
                reply = decode_spinel_reply(frame, expected_tid=tid)
                if reply is None:
                    continue
                if reply["kind"] == "channel":
                    return {
                        "action": "force",
                        "port": port,
                        "target_ch": channel,
                        "tid": tid,
                        "status": "ok",
                        "channel": reply["channel"],
                        "consensus_note": explain_channel_consensus(reply["channel"]),
                    }
                if reply["kind"] == "last_status":
                    code = reply["status_code"]
                    name = reply["status_name"]
                    hint = (
                        " (MG24 firmware may not support vendor property 0x3F01)."
                        if code in (2, 13)
                        else ""
                    )
                    return {
                        "action": "force",
                        "port": port,
                        "target_ch": channel,
                        "tid": tid,
                        "status": "spinel_error",
                        "status_code": code,
                        "status_name": name,
                        "error": f"MG24 rejected SET(0x3F01, [{channel}]) with {name} ({code}){hint}",
                    }
                return {
                    "action": "force",
                    "port": port,
                    "target_ch": channel,
                    "tid": tid,
                    "status": "error",
                    "error": reply["error"],
                }

        return {
            "action": "force",
            "port": port,
            "target_ch": channel,
            "tid": tid,
            "status": "timeout",
            "error": (
                f"Timed out after {timeout_s:.2f}s waiting for PropValueIs(0x3F01) on {port} "
                f"(fcs_errors={decoder.fcs_errors})."
            ),
        }
    finally:
        try:
            ser.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Hardware-free self-test
# ---------------------------------------------------------------------------


class _MockStatusSerial:
    def __init__(self, port: str, baudrate: int, timeout: float, reply: bytes) -> None:
        self.port = port
        self._baudrate = baudrate
        self.timeout: Optional[float] = timeout
        self.baud_history: List[int] = [baudrate]
        self.writes: List[bytes] = []
        self.closed = False
        self.cmd_mode_active = False
        self._magic_idx = 1 if baudrate == MAGIC_BAUDS[0] else 0
        self._reply = reply
        self._rx_queue: List[bytes] = []

    @property
    def baudrate(self) -> int:
        return self._baudrate

    @baudrate.setter
    def baudrate(self, value: int) -> None:
        self._baudrate = value
        self.baud_history.append(value)
        if value == MAGIC_BAUDS[self._magic_idx]:
            self._magic_idx += 1
            if self._magic_idx == len(MAGIC_BAUDS):
                self.cmd_mode_active = True
                self._magic_idx = 0
        else:
            self._magic_idx = 1 if value == MAGIC_BAUDS[0] else 0

    def reset_input_buffer(self) -> None:
        self._rx_queue.clear()

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        if self.cmd_mode_active and data == b"c" and self._reply:
            self._rx_queue.append(self._reply)
        elif self.cmd_mode_active and data == b"x":
            self.cmd_mode_active = False
        return len(data)

    def flush(self) -> None:
        pass

    def read(self, size: int = 1) -> bytes:
        if not self._rx_queue:
            return b""
        chunk = self._rx_queue.pop(0)
        if len(chunk) > size:
            self._rx_queue.insert(0, chunk[size:])
            return chunk[:size]
        return chunk

    def close(self) -> None:
        self.closed = True


class _MockSpinelSerial:
    def __init__(self, port: str, baudrate: int, timeout: float, reply_frames: bytes) -> None:
        self.port = port
        self.baudrate = baudrate
        self.timeout: Optional[float] = timeout
        self.writes: List[bytes] = []
        self._rx = bytearray(reply_frames)
        self.closed = False

    def reset_input_buffer(self) -> None:
        pass

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data)

    def flush(self) -> None:
        pass

    def read(self, size: int = 1) -> bytes:
        if not self._rx:
            return b""
        out = bytes(self._rx[:size])
        del self._rx[:size]
        return out

    def close(self) -> None:
        self.closed = True


def run_self_test() -> int:
    """Verify HDLC-Lite, FCS-16, Spinel uint21(0x3F01), 'c' parser, guides, and force path."""
    # 1. uint21 encoding/decoding including 0x3F01 (high byte 0x7E exercises HDLC escaping!)
    for val in (0, 0x7F, 0x80, 0x3C00, 0x3F01, 0x3FFF, 0x4000, 0x1FFFFF):
        enc = spinel_encode_uint21(val)
        dec, n = spinel_decode_uint21(enc)
        assert dec == val and n == len(enc), f"uint21 roundtrip failed for {val:#x}: {enc.hex()}"
    assert spinel_encode_uint21(0x3F01) == bytes((0x81, 0x7E)), "0x3F01 must encode to 81 7E"

    # Non-canonical uint21 must be rejected
    for bad in (b"", b"\x80", b"\x80\x00", b"\x80\x80\x00"):
        try:
            spinel_decode_uint21(bad)
            raise AssertionError(f"Expected ValueError for non-canonical uint21 {bad.hex()}")
        except ValueError:
            pass

    # 2. HDLC-Lite + PPP FCS-16 escaping roundtrip (including all reserved bytes)
    tricky = bytes((0x8E, 0x03, 0x81, 0x7E, 0x11, 0x13, 0x7D, 0xF8, 0x19))
    framed = hdlc_encode(tricky)
    assert framed[0] == HDLC_FLAG and framed[-1] == HDLC_FLAG
    assert HDLC_FLAG not in framed[1:-1], "Unescaped 0x7E found inside HDLC frame!"
    dec_hdlc = HdlcDecoder()
    # Feed byte-by-byte with a leading flag and a corrupted frame before the good one
    bad_frame = bytearray(framed)
    bad_frame[3] ^= 0x01
    stream = bytes((HDLC_FLAG,)) + bytes(bad_frame) + framed
    frames: List[bytes] = []
    for i in range(len(stream)):
        frames.extend(dec_hdlc.feed(stream[i : i + 1]))
    assert frames == [tricky], f"Unexpected decoded frames: {frames}"
    assert dec_hdlc.fcs_errors == 1, f"Expected 1 FCS error, got {dec_hdlc.fcs_errors}"

    # 2b. RFC 1662 abort (0x7D 0x7E) resets without emitting or incrementing fcs_errors
    dec_abort = HdlcDecoder()
    abort_stream = bytes((HDLC_FLAG, 0x8E, 0x03, HDLC_ESCAPE, HDLC_FLAG)) + framed
    abort_frames = dec_abort.feed(abort_stream)
    assert abort_frames == [tricky], f"Unexpected frames after RFC 1662 abort: {abort_frames}"
    assert dec_abort.fcs_errors == 0, f"RFC 1662 abort must not increment fcs_errors: {dec_abort.fcs_errors}"

    # 3. Verify SET(0x3F01, [25]) wire encoding escapes 0x7E -> 0x7D 0x5E
    set_frame = encode_home_channel_set_frame(25, tid=DEFAULT_FORCE_TID)
    assert b"\x7d\x5e" in set_frame, "Expected escaped 0x7E (7D 5E) for 0x3F01"
    raw_set = HdlcDecoder().feed(set_frame)
    assert raw_set == [bytes((0x80 | DEFAULT_FORCE_TID, SPINEL_CMD_PROP_VALUE_SET, 0x81, 0x7E, 25))]

    # 4. Command-mode 'c' parser & consensus explanations
    parsed_wait = parse_channel_query("active_ch=15 req_thread=25 req_zigbee=15 flags=3\r\n")
    assert parsed_wait["status"] == "ok"
    assert parsed_wait["sibling_active"] is True and parsed_wait["pending_switch"] is False
    note_wait = explain_channel_consensus(parsed_wait)
    assert "waiting for Zigbee" in note_wait and "Ch 25" in note_wait

    parsed_pending = parse_channel_query("active_ch=15 req_thread=25 req_zigbee=25 flags=7\r\n")
    assert parsed_pending["pending_switch"] is True
    assert "pending" in explain_channel_consensus(parsed_pending).lower()

    parsed_to = parse_channel_query("chan_query=timeout\r\n")
    assert parsed_to["status"] == "timeout"

    parsed_empty = parse_channel_query("")
    assert parsed_empty["status"] == "empty_response"

    # 5. End-to-end query_status via mock serial
    mock_status_list: List[_MockStatusSerial] = []

    def status_factory(port: str, baudrate: int, timeout: float) -> SerialLike:
        m = _MockStatusSerial(
            port,
            baudrate,
            timeout,
            b"active_ch=15 req_thread=15 req_zigbee=25 flags=3\r\n",
        )
        mock_status_list.append(m)
        return m

    st = query_status(
        "MOCK_IF00", step_delay_s=0.0, serial_factory=status_factory, sleep_fn=_sleep_noop
    )
    assert mock_status_list[0].baud_history == [150, 300, 1200]
    assert mock_status_list[0].writes == [b"c", b"x"]
    assert mock_status_list[0].closed and not mock_status_list[0].cmd_mode_active
    assert st["status"] == "ok" and "waiting for Thread" in st["consensus_note"]
    assert "sibling_active: True" in format_status(st)

    # 6. End-to-end force_home_channel ignoring unrelated async frame first
    noise_frame = hdlc_encode(bytes((0x81, SPINEL_CMD_PROP_VALUE_IS, 0x71, 0xAA, 0xBB)))
    reply_frame = encode_home_channel_is_frame(25, 25, 25, 0b011, tid=DEFAULT_FORCE_TID)
    mock_spinel_list: List[_MockSpinelSerial] = []

    def spinel_factory(port: str, baudrate: int, timeout: float) -> SerialLike:
        m = _MockSpinelSerial(port, baudrate, timeout, noise_frame + reply_frame)
        mock_spinel_list.append(m)
        return m

    ticks = iter([0.0, 0.01, 0.02, 0.03, 0.04])
    res_force = force_home_channel(
        "MOCK_IF00",
        25,
        serial_factory=spinel_factory,
        monotonic_fn=lambda: next(ticks, 10.0),
    )
    assert mock_spinel_list[0].baudrate == DEFAULT_DATA_BAUD
    assert mock_spinel_list[0].writes == [set_frame]
    assert mock_spinel_list[0].closed
    assert res_force["status"] == "ok"
    assert res_force["channel"]["active_ch"] == 25
    assert res_force["channel"]["sibling_active"] is True
    assert res_force["channel"]["pending_switch"] is False

    # 7. Migration error reply (LAST_STATUS PROP_NOT_FOUND = 13)
    err_reply = hdlc_encode(
        bytes((0x80 | DEFAULT_FORCE_TID, SPINEL_CMD_PROP_VALUE_IS, SPINEL_PROP_LAST_STATUS, 13))
    )
    ticks_err = iter([0.0, 0.01, 0.02])
    res_err = force_home_channel(
        "MOCK_IF00",
        25,
        serial_factory=lambda p, b, t: _MockSpinelSerial(p, b, t, err_reply),
        monotonic_fn=lambda: next(ticks_err, 10.0),
    )
    assert res_err["status"] == "spinel_error" and res_err["status_code"] == 13
    assert "PROP_NOT_FOUND" in res_err["error"]

    # 8. Migration guides for Ch 20, Ch 25 (HomePod Mini), and Ch 26 (FCC 0 dBm cap)
    g20 = build_migration_guide(20)
    assert "2450 MHz" in g20 and "ot-ctl dataset channel 20" in g20
    assert "11..=26" in g20 and "Mgmt_NWK_Update_req" in g20
    assert "T = delay - 10 s" in g20 and "ot-ctl dataset delay 300000" in g20
    assert "60000 ms" in g20 and "docs/CHANNEL_ALIGNMENT.md" in g20

    g25 = build_migration_guide(25)
    assert "HomePod Mini" in g25 and "two-party consensus" in g25
    assert "2475 MHz" in g25 and "docker exec app_core_openthread_border_router ot-ctl dataset channel 25" in g25
    assert "ot-ctl dataset activetimestamp <NEW_TS>" in g25
    assert "ot-ctl dataset pendingtimestamp <NEW_TS>" in g25
    assert "ot-ctl dataset pending" in g25 and "DO NOT stop OTBR or run zbt2_channel.py" in g25
    assert "NO over-the-air announcement" in g25
    assert "Apple HomePod" in g25 and "Google Nest" in g25
    assert "factory-reset and re-commissioned" in g25
    assert "Zigbee2MQTT" in g25 and "advanced.channel" in g25 and "15-30 s" in g25
    assert "Aqara/Xiaomi" in g25 and "RODRET" in g25 and "Tuya" in g25
    assert "stay\n       online/green in HA for hours" in g25
    assert "req_thread=0 / flags=0x02" in g25
    assert g25.count("RESET_STACK") >= 4

    g12 = build_migration_guide(12)
    assert "2410 MHz" in g12 and "channel-agnostic across 11..=26" in g12

    g26 = build_migration_guide(26)
    assert "0 dBm" in g26 and "FCC" in g26 and "RAIL_HAL_CH26_MAX_TX_POWER_DBM" in g26
    assert "2480 MHz" in g26

    # Invalid channel check
    try:
        build_migration_guide(10)
        raise AssertionError("Expected ValueError for channel 10")
    except ValueError:
        pass

    print(
        "SELF-TEST PASS: HDLC-Lite + PPP FCS-16 + Spinel uint21(0x3F01), "
        "'c' parser, status, force (OK & LAST_STATUS), and guide 25/26 verified."
    )
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _channel_arg(text: str) -> int:
    try:
        val = int(text, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid channel {text!r}; expected integer 11..26.") from exc
    if not (MIN_CHANNEL <= val <= MAX_CHANNEL):
        raise argparse.ArgumentTypeError(f"Channel must be in {MIN_CHANNEL}..{MAX_CHANNEL}, got {val}.")
    return val


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "ZBT-2 Multi-PAN home-channel status, zero-downtime migration guide, "
            "and Spinel 0x3F01 override helper."
        ),
        epilog=(
            "Examples:\n"
            "  python3 scripts/zbt2_channel.py status --port /dev/open-multipan-thread\n"
            "  python3 scripts/zbt2_channel.py guide 25\n"
            "  python3 scripts/zbt2_channel.py force --port /dev/open-multipan-thread 25\n"
            "  python3 scripts/zbt2_channel.py --self-test"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in protocol and CLI self-tests without hardware.",
    )
    sub = parser.add_subparsers(dest="command")

    p_status = sub.add_parser(
        "status",
        help=(
            "Query home-channel consensus state via command mode ('c' then 'x'). "
            "Requires briefly stopping OTBR first: closing -if00 after >= 250 ms drops DTR "
            "and triggers Thread RESET_STACK."
        ),
    )
    p_status.add_argument("--port", required=True, help="ZBT-2 CDC 0 (if00) serial port.")
    p_status.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_status.add_argument(
        "--step-delay",
        type=float,
        default=DEFAULT_STEP_DELAY_S,
        help=f"Delay in seconds between baudrate steps (default: {DEFAULT_STEP_DELAY_S}).",
    )
    p_status.add_argument(
        "--read-timeout",
        type=float,
        default=DEFAULT_READ_TIMEOUT_S,
        help=f"Serial read timeout in seconds (default: {DEFAULT_READ_TIMEOUT_S}).",
    )

    p_guide = sub.add_parser(
        "guide",
        help="Print a zero-downtime step-by-step migration guide for channel 11..26.",
    )
    p_guide.add_argument("channel", type=_channel_arg, help="Target IEEE 802.15.4 channel (11..26).")

    p_force = sub.add_parser(
        "force",
        help="Send Spinel PROP_VALUE_SET(0x3F01, [ch]) over CDC 0 to bypass consensus.",
    )
    p_force.add_argument("--port", required=True, help="ZBT-2 CDC 0 (if00) serial port.")
    p_force.add_argument("channel", type=_channel_arg, help="Target IEEE 802.15.4 channel (11..26).")
    p_force.add_argument(
        "--yes",
        action="store_true",
        help="Skip interactive safety confirmation prompt.",
    )
    p_force.add_argument(
        "--baud",
        type=int,
        default=DEFAULT_DATA_BAUD,
        help=f"Data-mode baudrate on CDC 0 (default: {DEFAULT_DATA_BAUD}).",
    )
    p_force.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_FORCE_TIMEOUT_S,
        help=f"Timeout in seconds waiting for PropValueIs(0x3F01) (default: {DEFAULT_FORCE_TIMEOUT_S}).",
    )
    p_force.add_argument("--json", action="store_true", help="Output structured JSON.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.command is None:
        parser.error("A subcommand (status, guide, force) or --self-test is required.")

    if args.command == "guide":
        print(build_migration_guide(args.channel))
        return 0

    if args.command == "status":
        if args.step_delay < 0 or args.read_timeout < 0:
            parser.error("--step-delay and --read-timeout must be >= 0.")
        try:
            result = query_status(
                args.port,
                step_delay_s=args.step_delay,
                read_timeout_s=args.read_timeout,
            )
        except Exception as exc:
            print(f"ERROR: Failed to query status on {args.port}: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["status"] == "ok" else 1
        print(format_status(result), file=sys.stdout if result["status"] == "ok" else sys.stderr)
        return 0 if result["status"] == "ok" else 1

    if args.command == "force":
        if args.timeout <= 0:
            parser.error("--timeout must be > 0.")
        if not args.yes:
            warning = (
                f"WARNING: Forcing home channel to Ch {args.channel} on {args.port} bypasses "
                "two-party consensus\n"
                "and moves BOTH Thread (IID 0) and Zigbee (IID 1) on the next idle boundary.\n"
                "It sends NO over-the-air announcement (Mgmt_NWK_Update_req or Thread Pending\n"
                "Dataset) and will IMMEDIATELY disconnect all devices still on the old channel\n"
                "unless both meshes already moved!\n"
                "Ensure OTBR/other host daemons are stopped before proceeding."
            )
            if args.channel == 26:
                warning += "\nNOTE: Channel 26 TX power is capped at 0 dBm (FCC band edge)."
            print(warning, file=sys.stderr)
            try:
                reply = input(f"Proceed with PROP_VALUE_SET(0x3F01, [{args.channel}])? [y/N]: ")
            except EOFError:
                print("Aborted (non-interactive stdin; pass --yes to confirm).", file=sys.stderr)
                return 1
            if reply.strip().lower() not in ("y", "yes"):
                print("Aborted.", file=sys.stderr)
                return 1

        try:
            result = force_home_channel(
                args.port,
                args.channel,
                baudrate=args.baud,
                timeout_s=args.timeout,
            )
        except Exception as exc:
            print(f"ERROR: Failed to force channel on {args.port}: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["status"] == "ok" else 1

        if result["status"] == "ok":
            ch = result["channel"]
            print(f"OK: Sent PROP_VALUE_SET(0x3F01, [{args.channel}]) on {args.port}")
            print(f"  active_ch     : {ch['active_ch']}")
            print(f"  req_thread    : {ch['req_thread']}  [active={ch['thread_active']}]")
            print(f"  req_zigbee    : {ch['req_zigbee']}  [active={ch['zigbee_active']}]")
            print(f"  sibling_active: {ch['sibling_active']}")
            print(f"  pending_switch: {ch['pending_switch']}  (flags=0x{ch['flags']:02X})")
            print(f"  consensus     : {result['consensus_note']}")
            return 0

        print(f"ERROR: {result['error']}", file=sys.stderr)
        return 1

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
