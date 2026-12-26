#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Cross-platform helper for ZBT-2 ESP32-S3 command mode (150 -> 300 -> 1200 baud).

Works on Linux (/dev/ttyACM*, /dev/serial/by-id/*-if00), macOS (/dev/cu.usbmodem*),
and Windows (COMx). Always target the ZBT-2's CDC-ACM 0 interface (``if00``).

Modes:
  - ``mg24``  : Send ``bz`` to enter EFR32MG24 Gecko Bootloader passthrough
                (ready for XMODEM-CRC ``.gbl`` upload at 115200 baud).
  - ``esp32`` : Send ``be`` to reboot ESP32-S3 into USB-OTG ROM Download Mode
                (``303a:0009``; flash with ``esptool --after watchdog-reset``).
  - ``stats``   : Query firmware info (``i``) and live bridge telemetry (``s``),
                print human-readable text or ``--json``, and send ``x`` to
                cleanly exit command mode back to MultiPAN operation.
  - ``telem``   : Query live MG24 radio telemetry (``t``), print human-readable
                text or ``--json``, and send ``x`` to exit command mode.
  - ``channel`` : Query live MG24 home-channel consensus state (``c``), print
                human-readable text or ``--json``, and send ``x`` to exit.

Run ``python3 scripts/zbt2_enter_bootloader.py --self-test`` to verify the
protocol sequence and parser without hardware or ``pyserial`` installed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple

MAGIC_BAUDS: Tuple[int, int, int] = (150, 300, 1200)
DEFAULT_STEP_DELAY_S: float = 0.08
DEFAULT_READ_TIMEOUT_S: float = 0.6

_STATS_KV_RE = re.compile(r"([a-zA-Z0-9_]+)=([a-zA-Z0-9,_-]+)")
_VERSION_RE = re.compile(r"version\s+([^\r\n]+)", re.IGNORECASE)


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
            "(Tip: you can run --self-test without pyserial or hardware.)"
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
    """Drain response bytes from the serial port without hanging indefinitely."""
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
            # Give one brief extra read in case multi-line output is still arriving
            continue
    return b"".join(chunks)


def parse_bridge_telemetry(raw_text: str) -> Dict[str, Any]:
    """Parse ``i`` (info) and ``s`` (stats) output from ESP32-S3 command mode."""
    parsed: Dict[str, Any] = {}

    ver_match = _VERSION_RE.search(raw_text)
    if ver_match:
        parsed["version"] = ver_match.group(1).strip()

    for key, val in _STATS_KV_RE.findall(raw_text):
        if key == "usb_tx_drops" and "," in val:
            parts = val.split(",", 1)
            try:
                parsed["usb_tx_drops_if00"] = int(parts[0])
                parsed["usb_tx_drops_if02"] = int(parts[1])
            except ValueError:
                parsed[key] = val
        else:
            try:
                parsed[key] = int(val)
            except ValueError:
                parsed[key] = val

    return parsed


def parse_mg24_telemetry(raw_text: str) -> Dict[str, Any]:
    """Parse ``t`` (MG24 Spinel telemetry) output from ESP32-S3 command mode."""
    parsed: Dict[str, Any] = {}
    for key, val in _STATS_KV_RE.findall(raw_text):
        if key == "req_ch" and "," in val:
            parts = val.split(",", 1)
            try:
                parsed["req_thread"] = int(parts[0])
                parsed["req_zigbee"] = int(parts[1])
            except ValueError:
                parsed[key] = val
        else:
            try:
                parsed[key] = int(val)
            except ValueError:
                parsed[key] = val
    return parsed


def parse_home_channel(raw_text: str) -> Dict[str, Any]:
    """Parse ``c`` (MG24 home-channel state) output from ESP32-S3 command mode."""
    parsed: Dict[str, Any] = {}
    for key, val in _STATS_KV_RE.findall(raw_text):
        try:
            parsed[key] = int(val)
        except ValueError:
            parsed[key] = val

    flags = parsed.get("flags")
    if isinstance(flags, int):
        parsed["iid0_active"] = bool(flags & 0x01)
        parsed["iid1_active"] = bool(flags & 0x02)
        parsed["pending_switch"] = bool(flags & 0x04)
    return parsed


def run_command_mode(
    port: str,
    mode: str,
    *,
    step_delay_s: float = DEFAULT_STEP_DELAY_S,
    read_timeout_s: float = DEFAULT_READ_TIMEOUT_S,
    serial_factory: SerialFactory = _default_serial_factory,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Run one ZBT-2 command-mode operation (``mg24``, ``esp32``, ``stats``, ``telem``, or ``channel``)."""
    ser = enter_command_mode(
        port,
        step_delay_s=step_delay_s,
        read_timeout_s=read_timeout_s,
        serial_factory=serial_factory,
        sleep_fn=sleep_fn,
    )
    try:
        if mode == "mg24":
            ser.write(b"bz")
            ser.flush()
            sleep_fn(step_delay_s)
            return {
                "mode": "mg24",
                "port": port,
                "command": "bz",
                "status": "ok",
                "next_step": (
                    "EFR32MG24 Gecko Bootloader passthrough active on this port "
                    "(115200 8N1, XMODEM-CRC .gbl upload).\n"
                    "  Flash MG24: universal-silabs-flasher --device <PORT> "
                    "--probe-methods bootloader:115200 flash --firmware open_multipan_zbt2.gbl\n"
                    "Reopen at 460800 baud or power-cycle to return to MultiPAN mode."
                ),
            }

        if mode == "esp32":
            ser.write(b"be")
            ser.flush()
            sleep_fn(step_delay_s)
            return {
                "mode": "esp32",
                "port": port,
                "command": "be",
                "status": "ok",
                "next_step": (
                    "ESP32-S3 rebooting into USB-OTG ROM Download Mode (303a:0009).\n"
                    "  First-time install (0x0):\n"
                    "    esptool --chip esp32s3 --port <PORT> --after watchdog-reset "
                    "write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m "
                    "0x0 zbt2_multipan_bridge_ncp_merged.bin\n"
                    "  In-place NCP upgrade (preserves NVS):\n"
                    "    esptool --chip esp32s3 --port <PORT> --after watchdog-reset "
                    "write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m "
                    "0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin "
                    "0x30000 zbt2_multipan_bridge_ncp.bin"
                ),
            }

        if mode == "stats":
            ser.write(b"i")
            ser.flush()
            sleep_fn(step_delay_s)
            info_raw = _read_available(ser).decode("utf-8", errors="replace")

            ser.write(b"s")
            ser.flush()
            sleep_fn(step_delay_s)
            stats_raw = _read_available(ser).decode("utf-8", errors="replace")

            # Cleanly exit command mode so CDC 0 returns to normal MultiPAN operation
            ser.write(b"x")
            ser.flush()
            sleep_fn(step_delay_s)

            combined = (info_raw + "\n" + stats_raw).strip()
            telemetry = parse_bridge_telemetry(combined)
            return {
                "mode": "stats",
                "port": port,
                "command": "i,s,x",
                "status": "ok" if telemetry else "empty_response",
                "raw": combined,
                "telemetry": telemetry,
            }

        if mode == "telem":
            ser.write(b"t")
            ser.flush()
            sleep_fn(step_delay_s)
            telem_raw = _read_available(ser).decode("utf-8", errors="replace").strip()

            # Cleanly exit command mode so CDC 0 returns to normal MultiPAN operation
            ser.write(b"x")
            ser.flush()
            sleep_fn(step_delay_s)

            telemetry = parse_mg24_telemetry(telem_raw)
            if telemetry.get("mg24_telem") == "timeout":
                status = "timeout"
            elif "mg24_ver" in telemetry:
                status = "ok"
            elif telemetry:
                status = "invalid_response"
            else:
                status = "empty_response"
            return {
                "mode": "telem",
                "port": port,
                "command": "t,x",
                "status": status,
                "raw": telem_raw,
                "telemetry": telemetry,
            }

        if mode == "channel":
            ser.write(b"c")
            ser.flush()
            sleep_fn(step_delay_s)
            chan_raw = _read_available(ser).decode("utf-8", errors="replace").strip()

            # Cleanly exit command mode so CDC 0 returns to normal MultiPAN operation
            ser.write(b"x")
            ser.flush()
            sleep_fn(step_delay_s)

            channel = parse_home_channel(chan_raw)
            if channel.get("chan_query") == "timeout":
                status = "timeout"
            elif all(
                k in channel for k in ("active_ch", "req_thread", "req_zigbee", "flags")
            ):
                status = "ok"
            elif channel:
                status = "invalid_response"
            else:
                status = "empty_response"
            return {
                "mode": "channel",
                "port": port,
                "command": "c,x",
                "status": status,
                "raw": chan_raw,
                "channel": channel,
            }

        raise ValueError(f"Unsupported mode: {mode!r}")
    finally:
        try:
            ser.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Hardware-free self-test using a mock serial port
# ---------------------------------------------------------------------------


class _MockZbt2Serial:
    """Simulates the ZBT-2 ESP32-S3 CDC 0 command-mode FSM for --self-test."""

    def __init__(
        self,
        port: str,
        baudrate: int,
        timeout: float,
        responses: Optional[Dict[bytes, bytes]] = None,
    ) -> None:
        self.port = port
        self._baudrate = baudrate
        self.timeout: Optional[float] = timeout
        self.baud_history: List[int] = [baudrate]
        self.writes: List[bytes] = []
        self.closed: bool = False
        self.cmd_mode_active: bool = False
        self._magic_idx: int = 1 if baudrate == MAGIC_BAUDS[0] else 0
        self._rx_queue: List[bytes] = []
        self._responses: Dict[bytes, bytes] = (
            dict(responses)
            if responses is not None
            else {
                b"i": b"USB2UART bridge\r\nversion 0.1.0-open-multipan\r\n",
                b"s": (
                    b"usb_tx_drops=0,0 uart_tx_drops=0 uart_rx_ovf=0 uart_frame_err=3 "
                    b"nvs_writes=42 nvs_max_write_us=1850 min_free_heap=148224 reset_reason=1 variant=ncp\r\n"
                ),
                b"t": (
                    b"mg24_ver=2 rx_frames=12345 tx_frames=6789 fcs_drops=2 cca_fail=11 "
                    b"tx_aborted=1 acks_dropped=0 eusart_rxof=0 rx_fifo_ovf=0 "
                    b"active_ch=15 req_ch=15,25\r\n"
                ),
                b"c": b"active_ch=15 req_thread=15 req_zigbee=25 flags=3\r\n",
            }
        )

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
        if not self.cmd_mode_active:
            return len(data)

        if data in self._responses:
            payload = self._responses[data]
            if payload:
                self._rx_queue.append(payload)
        elif data in (b"bz", b"be", b"x"):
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


def run_self_test() -> int:
    """Verify 150->300->1200 sequence, mg24/esp32/stats modes, and parser."""
    created_mocks: List[_MockZbt2Serial] = []

    def mock_factory(port: str, baudrate: int, timeout: float) -> SerialLike:
        mock = _MockZbt2Serial(port, baudrate, timeout)
        created_mocks.append(mock)
        return mock

    # 1. Test mg24 mode (bz)
    res_mg24 = run_command_mode(
        "MOCK_IF00",
        "mg24",
        step_delay_s=0.0,
        serial_factory=mock_factory,
        sleep_fn=_sleep_noop,
    )
    m_mg24 = created_mocks[-1]
    assert m_mg24.baud_history == [150, 300, 1200], f"Unexpected bauds: {m_mg24.baud_history}"
    assert m_mg24.writes == [b"bz"], f"Unexpected writes: {m_mg24.writes}"
    assert m_mg24.closed and not m_mg24.cmd_mode_active
    assert res_mg24["status"] == "ok"
    assert (
        "universal-silabs-flasher --device <PORT> --probe-methods bootloader:115200 flash --firmware open_multipan_zbt2.gbl"
        in res_mg24["next_step"]
    )

    # 2. Test esp32 mode (be)
    res_esp32 = run_command_mode(
        "MOCK_IF00",
        "esp32",
        step_delay_s=0.0,
        serial_factory=mock_factory,
        sleep_fn=_sleep_noop,
    )
    m_esp32 = created_mocks[-1]
    assert m_esp32.baud_history == [150, 300, 1200], f"Unexpected bauds: {m_esp32.baud_history}"
    assert m_esp32.writes == [b"be"], f"Unexpected writes: {m_esp32.writes}"
    assert m_esp32.closed and not m_esp32.cmd_mode_active
    assert res_esp32["status"] == "ok"
    assert (
        "0x0 zbt2_multipan_bridge_ncp_merged.bin" in res_esp32["next_step"]
        and "0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin 0x30000 zbt2_multipan_bridge_ncp.bin"
        in res_esp32["next_step"]
    )

    # 3. Test stats mode (i -> s -> x) and telemetry parsing
    res_stats = run_command_mode(
        "MOCK_IF00",
        "stats",
        step_delay_s=0.0,
        serial_factory=mock_factory,
        sleep_fn=_sleep_noop,
    )
    m_stats = created_mocks[-1]
    assert m_stats.baud_history == [150, 300, 1200], f"Unexpected bauds: {m_stats.baud_history}"
    assert m_stats.writes == [b"i", b"s", b"x"], f"Unexpected writes: {m_stats.writes}"
    assert m_stats.closed and not m_stats.cmd_mode_active
    telem = res_stats["telemetry"]
    assert telem["version"] == "0.1.0-open-multipan", f"Bad version: {telem}"
    assert telem["usb_tx_drops_if00"] == 0 and telem["usb_tx_drops_if02"] == 0
    assert telem["uart_tx_drops"] == 0 and telem["uart_rx_ovf"] == 0
    assert telem["uart_frame_err"] == 3, f"Bad uart_frame_err: {telem}"
    assert telem["nvs_writes"] == 42 and telem["nvs_max_write_us"] == 1850
    assert telem["min_free_heap"] == 148224 and telem["reset_reason"] == 1
    assert telem["variant"] == "ncp", f"Bad variant: {telem}"

    # 4. Test telem mode (t -> x) and v2 MG24 telemetry parsing
    res_telem = run_command_mode(
        "MOCK_IF00",
        "telem",
        step_delay_s=0.0,
        serial_factory=mock_factory,
        sleep_fn=_sleep_noop,
    )
    m_telem = created_mocks[-1]
    assert m_telem.baud_history == [150, 300, 1200], f"Unexpected bauds: {m_telem.baud_history}"
    assert m_telem.writes == [b"t", b"x"], f"Unexpected writes: {m_telem.writes}"
    assert m_telem.closed and not m_telem.cmd_mode_active
    assert res_telem["status"] == "ok", f"Bad telem status: {res_telem}"
    mt = res_telem["telemetry"]
    assert mt["mg24_ver"] == 2 and mt["rx_frames"] == 12345 and mt["tx_frames"] == 6789
    assert mt["fcs_drops"] == 2 and mt["cca_fail"] == 11 and mt["tx_aborted"] == 1
    assert mt["acks_dropped"] == 0 and mt["eusart_rxof"] == 0 and mt["rx_fifo_ovf"] == 0
    assert mt["active_ch"] == 15 and mt["req_thread"] == 15 and mt["req_zigbee"] == 25

    # 5. Test channel mode (c -> x) and flag decoding
    res_chan = run_command_mode(
        "MOCK_IF00",
        "channel",
        step_delay_s=0.0,
        serial_factory=mock_factory,
        sleep_fn=_sleep_noop,
    )
    m_chan = created_mocks[-1]
    assert m_chan.baud_history == [150, 300, 1200], f"Unexpected bauds: {m_chan.baud_history}"
    assert m_chan.writes == [b"c", b"x"], f"Unexpected writes: {m_chan.writes}"
    assert m_chan.closed and not m_chan.cmd_mode_active
    assert res_chan["status"] == "ok", f"Bad channel status: {res_chan}"
    ch = res_chan["channel"]
    assert ch["active_ch"] == 15 and ch["req_thread"] == 15 and ch["req_zigbee"] == 25
    assert ch["flags"] == 3 and ch["iid0_active"] is True and ch["iid1_active"] is True
    assert ch["pending_switch"] is False

    # 6. Test timeout and empty/legacy firmware responses for telem and channel
    def timeout_factory(port: str, baudrate: int, timeout: float) -> SerialLike:
        return _MockZbt2Serial(
            port,
            baudrate,
            timeout,
            responses={b"t": b"mg24_telem=timeout\r\n", b"c": b"chan_query=timeout\r\n"},
        )

    def legacy_factory(port: str, baudrate: int, timeout: float) -> SerialLike:
        return _MockZbt2Serial(port, baudrate, timeout, responses={b"t": b"", b"c": b""})

    t_to = run_command_mode(
        "MOCK_IF00", "telem", step_delay_s=0.0, serial_factory=timeout_factory, sleep_fn=_sleep_noop
    )
    assert t_to["status"] == "timeout" and t_to["telemetry"]["mg24_telem"] == "timeout"

    c_to = run_command_mode(
        "MOCK_IF00", "channel", step_delay_s=0.0, serial_factory=timeout_factory, sleep_fn=_sleep_noop
    )
    assert c_to["status"] == "timeout" and c_to["channel"]["chan_query"] == "timeout"

    t_leg = run_command_mode(
        "MOCK_IF00", "telem", step_delay_s=0.0, serial_factory=legacy_factory, sleep_fn=_sleep_noop
    )
    assert t_leg["status"] == "empty_response" and t_leg["telemetry"] == {}

    c_leg = run_command_mode(
        "MOCK_IF00", "channel", step_delay_s=0.0, serial_factory=legacy_factory, sleep_fn=_sleep_noop
    )
    assert c_leg["status"] == "empty_response" and c_leg["channel"] == {}

    # 6b. Test partial/missing required keys return invalid_response (status != "ok")
    def partial_factory(port: str, baudrate: int, timeout: float) -> SerialLike:
        return _MockZbt2Serial(
            port,
            baudrate,
            timeout,
            responses={
                b"t": b"rx_frames=12 tx_frames=34\r\n",
                b"c": b"active_ch=15 req_thread=15\r\n",
            },
        )

    t_part = run_command_mode(
        "MOCK_IF00", "telem", step_delay_s=0.0, serial_factory=partial_factory, sleep_fn=_sleep_noop
    )
    assert t_part["status"] == "invalid_response", f"Expected invalid_response, got {t_part}"

    c_part = run_command_mode(
        "MOCK_IF00", "channel", step_delay_s=0.0, serial_factory=partial_factory, sleep_fn=_sleep_noop
    )
    assert c_part["status"] == "invalid_response", f"Expected invalid_response, got {c_part}"

    # 6c. Test --json CLI returns exit code 1 when status != "ok"
    import io
    from contextlib import redirect_stdout
    from unittest.mock import patch

    with patch(f"{__name__}.run_command_mode", return_value=t_part), redirect_stdout(io.StringIO()):
        rc_telem_bad = main(["--port", "MOCK_IF00", "--mode", "telem", "--json"])
    assert rc_telem_bad == 1, f"Expected exit 1 for non-ok JSON telem, got {rc_telem_bad}"

    with patch(f"{__name__}.run_command_mode", return_value=c_part), redirect_stdout(io.StringIO()):
        rc_chan_bad = main(["--port", "MOCK_IF00", "--mode", "channel", "--json"])
    assert rc_chan_bad == 1, f"Expected exit 1 for non-ok JSON channel, got {rc_chan_bad}"

    with patch(f"{__name__}.run_command_mode", return_value=res_chan), redirect_stdout(io.StringIO()):
        rc_chan_ok = main(["--port", "MOCK_IF00", "--mode", "channel", "--json"])
    assert rc_chan_ok == 0, f"Expected exit 0 for ok JSON channel, got {rc_chan_ok}"

    # 7. Test formatting helpers and pending_switch bit (flags=7)
    ch_pending = parse_home_channel("active_ch=15 req_thread=25 req_zigbee=25 flags=7\r\n")
    assert ch_pending["iid0_active"] and ch_pending["iid1_active"] and ch_pending["pending_switch"]
    stats_text = format_human_result(res_stats)
    assert "uart_frame_err: 3" in stats_text
    telem_text = format_human_result(res_telem)
    assert "MG24 Radio Telemetry (MOCK_IF00):" in telem_text and "cca_fail: 11" in telem_text
    chan_text = format_human_result(res_chan)
    assert "MG24 Home Channel State (MOCK_IF00):" in chan_text and "pending_switch: False" in chan_text
    assert json.loads(json.dumps(res_telem))["telemetry"]["req_zigbee"] == 25
    assert json.loads(json.dumps(res_chan))["channel"]["active_ch"] == 15

    # 8. Test legacy 's' output without uart_frame_err parses cleanly
    legacy_stats = parse_bridge_telemetry(
        "version 0.1.0\r\nusb_tx_drops=1,2 uart_tx_drops=0 uart_rx_ovf=0 variant=ncp\r\n"
    )
    assert legacy_stats["usb_tx_drops_if00"] == 1 and "uart_frame_err" not in legacy_stats

    print(
        "SELF-TEST PASS: 5/5 modes verified "
        "(mg24=bz, esp32=be, stats=i/s/x, telem=t/x, channel=c/x + timeout/legacy + formatting)."
    )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Cross-platform helper for ZBT-2 ESP32-S3 command mode "
            "(150 -> 300 -> 1200 baud sequence on CDC 0 / if00)."
        ),
        epilog=(
            "Examples:\n"
            "  Linux : python3 scripts/zbt2_enter_bootloader.py --port /dev/open-multipan-thread --mode stats\n"
            "  macOS : python3 scripts/zbt2_enter_bootloader.py --port /dev/cu.usbmodem1101 --mode esp32\n"
            "  Win   : python scripts/zbt2_enter_bootloader.py --port COM4 --mode mg24\n"
            "  Test  : python3 scripts/zbt2_enter_bootloader.py --self-test"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--port",
        help="ZBT-2 CDC 0 (if00) serial port (e.g. /dev/ttyACM0, /dev/cu.usbmodem*, COM4).",
    )
    parser.add_argument(
        "--mode",
        choices=("mg24", "esp32", "stats", "telem", "channel"),
        help=(
            "Action: mg24 (Gecko Bootloader 'bz'), esp32 (ROM Download 'be'), "
            "stats ('i'+'s'+'x'), telem ('t'+'x'), or channel ('c'+'x')."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON (useful with stats, telem, and channel).",
    )
    parser.add_argument(
        "--step-delay",
        type=float,
        default=DEFAULT_STEP_DELAY_S,
        help=f"Delay in seconds between baudrate steps (default: {DEFAULT_STEP_DELAY_S}).",
    )
    parser.add_argument(
        "--read-timeout",
        type=float,
        default=DEFAULT_READ_TIMEOUT_S,
        help=f"Serial read timeout in seconds (default: {DEFAULT_READ_TIMEOUT_S}).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in mock-serial verification without hardware.",
    )
    return parser


def format_human_result(result: Dict[str, Any]) -> str:
    """Format a command-mode result dict as human-readable text."""
    mode = result["mode"]
    port = result["port"]
    if mode == "stats":
        lines = [f"ZBT-2 Bridge Telemetry ({port}):"]
        for k, v in result.get("telemetry", {}).items():
            lines.append(f"  {k}: {v}")
        return "\n".join(lines)
    if mode == "telem":
        lines = [f"MG24 Radio Telemetry ({port}):"]
        for k, v in result.get("telemetry", {}).items():
            lines.append(f"  {k}: {v}")
        return "\n".join(lines)
    if mode == "channel":
        lines = [f"MG24 Home Channel State ({port}):"]
        for k, v in result.get("channel", {}).items():
            lines.append(f"  {k}: {v}")
        return "\n".join(lines)
    return f"OK [{mode}] sent '{result['command']}' on {port}\n{result['next_step']}"


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.port or not args.mode:
        parser.error("--port and --mode are required (unless --self-test is specified).")
    if args.step_delay < 0:
        parser.error("--step-delay must be >= 0.")
    if args.read_timeout < 0:
        parser.error("--read-timeout must be >= 0.")

    try:
        result = run_command_mode(
            args.port,
            args.mode,
            step_delay_s=args.step_delay,
            read_timeout_s=args.read_timeout,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"ERROR: Failed to communicate with {args.port}: {exc}", file=sys.stderr)
        print(
            "Hints:\n"
            "  - Target ZBT-2 CDC 0 (if00): /dev/open-multipan-thread, /dev/serial/by-id/*-if00, /dev/cu.usbmodem*, or COMx.\n"
            "  - Stop OTBR, ZHA, Zigbee2MQTT, or any serial monitor currently holding the port.\n"
            "  - On Linux, check 'dialout'/'uucp' group membership and install udev/70-open-multipan-zbt2.rules.\n"
            "  - If the ZBT-2 is already in ESP32-S3 ROM Download Mode (303a:0009), flash directly with esptool.",
            file=sys.stderr,
        )
        return 1

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        if args.mode in ("stats", "telem", "channel") and result.get("status") != "ok":
            return 1
        return 0
    elif args.mode in ("stats", "telem", "channel"):
        status = result.get("status")
        if status == "ok":
            print(format_human_result(result))
        elif status == "timeout":
            print(
                f"WARNING: MG24 query timed out on {args.port} ({args.mode}).",
                file=sys.stderr,
            )
            if result.get("raw"):
                print(result["raw"])
            return 1
        else:
            hint = (
                " (older ESP32-S3 firmware may not support this command)."
                if args.mode in ("telem", "channel")
                else "."
            )
            print(
                f"WARNING: No {args.mode} response received on {args.port}{hint}",
                file=sys.stderr,
            )
            if result.get("raw"):
                print(result["raw"])
            return 1
    else:
        print(format_human_result(result))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
