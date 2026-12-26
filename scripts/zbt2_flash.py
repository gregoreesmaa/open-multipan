#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""One-command CLI installer, NVS-safe upgrader, status probe, and reverter for Connect ZBT-2.

Zero extra dependencies required for ``--self-test`` or ``--dry-run`` (Python 3 stdlib only).
Hardware flashing uses ``pyserial``, ``universal-silabs-flasher``, and ``esptool`` (v4 or v5),
detected automatically with actionable install instructions if missing.

Subcommands:
  status   Auto-detect ZBT-2 (stock, Open-MultiPAN, or 303a:0009 download mode),
           probe command-mode telemetry (150->300->1200 + i/s/t/c/x), and print exact
           Home Assistant OS ``/dev/serial/by-id/...-if00`` & ``-if02`` paths.
  install  Two-phase first-time install (MG24 .gbl first, then ESP32-S3 0x0 merged .bin).
           Verifies SHA-256 against ``SHA256SUMS.txt`` fail-closed before touching serial.
           Refuses to overwrite an already-running Open-MultiPAN stick unless
           ``--force-wipe-nvs`` is passed.
  upgrade  NVS-safe dual-chip upgrade for existing Open-MultiPAN NCP sticks.
           Structurally incapable of writing below ``0x29000`` (preserves Zigbee NVS
           at ``0x9000`` by flashing only ``0x29000`` otadata + ``0x30000`` app).
  revert   Guided revert to stock Nabu Casa firmware: optional MG24 ``.gbl`` flash,
           reboot ESP32-S3 into ``303a:0009`` download mode, and flash ``--esp32-bin``
           at ``0x0`` or direct the user to ``NabuCasa/zwave-esp-bridge/releases``.

Run ``python3 scripts/zbt2_flash.py --self-test`` to run the full hardware-free test suite.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import hmac
import http.client
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Optional,
    Protocol,
    Sequence,
    Tuple,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

GITHUB_REPO = "gregoreesmaa/open-multipan"
GITHUB_API_LATEST_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_DOWNLOAD_BASE_URL = f"https://github.com/{GITHUB_REPO}/releases/download"
NABU_CASA_MG24_RELEASES_URL = "https://github.com/NabuCasa/silabs-firmware-builder/releases"
NABU_CASA_ESP32_RELEASES_URL = "https://github.com/NabuCasa/zwave-esp-bridge/releases"

ZBT2_VID = 0x303A
ZBT2_PID_APP = 0x831A
ZBT2_PID_DOWNLOAD = 0x0009

MAGIC_BAUDS: Tuple[int, int, int] = (150, 300, 1200)
DEFAULT_STEP_DELAY_S = 0.08
DEFAULT_READ_TIMEOUT_S = 0.6
DEFAULT_DOWNLOAD_POLL_TIMEOUT_S = 10.0
DEFAULT_DOWNLOAD_POLL_INTERVAL_S = 0.25

MG24_GBL_FILENAME = "open_multipan_zbt2.gbl"
ESP32_NCP_MERGED_FILENAME = "zbt2_multipan_bridge_ncp_merged.bin"
ESP32_NCP_OTADATA_FILENAME = "zbt2_multipan_bridge_ncp_ota_data_initial.bin"
ESP32_NCP_APP_FILENAME = "zbt2_multipan_bridge_ncp.bin"
ESP32_PASSTHROUGH_MERGED_FILENAME = "zbt2_multipan_bridge_merged.bin"
SHA256SUMS_FILENAME = "SHA256SUMS.txt"

OFFSET_FACTORY = "0x0"
OFFSET_OTADATA = "0x29000"
OFFSET_NCP_APP = "0x30000"
MIN_NVS_SAFE_OFFSET = 0x29000

_STATS_KV_RE = re.compile(r"([a-zA-Z0-9_]+)=([a-zA-Z0-9,_-]+)")
_VERSION_RE = re.compile(r"version\s+([^\r\n]+)", re.IGNORECASE)
_SHA256_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+[* ]?(.+?)\s*$")
_ESPTOOL_VER_RE = re.compile(r"esptool(?:\.py)?\s+v?(\d+)(?:\.(\d+))?", re.IGNORECASE)
_ESPTOOL_MAC_RE = re.compile(r"\bMAC:\s*([0-9a-fA-F]{2}(?:[:\-][0-9a-fA-F]{2}){5})\b")
_LOCATION_IF_RE = re.compile(r":\d+\.(\d+)\b")
_MI_IF_RE = re.compile(r"(?:^|[^A-Za-z0-9])MI_([0-9A-Fa-f]{2})(?:$|[^A-Za-z0-9])")
_BYID_IF_RE = re.compile(r"-if([0-9A-Fa-f]{2})$")
_RELEASE_TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

MAX_FIRMWARE_DOWNLOAD_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_TEXT_DOWNLOAD_BYTES = 256 * 1024  # 256 KiB


class Zbt2Error(RuntimeError):
    """Actionable user-facing error for ZBT-2 flashing and detection."""


# ---------------------------------------------------------------------------
# Protocols & Data Models
# ---------------------------------------------------------------------------


class SerialLike(Protocol):
    """Minimal subset of ``serial.Serial`` used by this CLI (and mocks)."""

    baudrate: int
    timeout: Optional[float]

    def write(self, data: bytes) -> int: ...
    def flush(self) -> None: ...
    def read(self, size: int = 1) -> bytes: ...
    def reset_input_buffer(self) -> None: ...
    def close(self) -> None: ...


SerialFactory = Callable[[str, int, float], SerialLike]
PortLister = Callable[[], List["PortInfo"]]
CommandRunner = Callable[[Sequence[str], bool], Tuple[int, str]]
Downloader = Callable[[str, pathlib.Path], None]
LatestTagResolver = Callable[[], str]


@dataclasses.dataclass(frozen=True)
class PortInfo:
    """Normalized serial port metadata across Linux, macOS, and Windows."""

    device: str
    vid: Optional[int] = None
    pid: Optional[int] = None
    serial_number: Optional[str] = None
    manufacturer: Optional[str] = None
    product: Optional[str] = None
    description: Optional[str] = None
    interface: Optional[str] = None
    location: Optional[str] = None
    hwid: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class Zbt2Device:
    """Logical Connect ZBT-2 device grouped by serial number."""

    serial_number: Optional[str]
    mode: str  # "stock" | "open-multipan" | "download" | "unknown"
    if00_port: Optional[str]
    if02_port: Optional[str]
    download_port: Optional[str]
    ports: Tuple[PortInfo, ...]


@dataclasses.dataclass
class ToolEnv:
    """Dependency injection container for hardware operations and --self-test."""

    list_ports: PortLister
    serial_factory: SerialFactory
    run_cmd: CommandRunner
    sleep: Callable[[float], None] = time.sleep
    monotonic: Callable[[], float] = time.monotonic
    find_esptool: Callable[[], Tuple[List[str], int]] = lambda: detect_esptool()
    find_usf: Callable[[], List[str]] = lambda: detect_universal_silabs_flasher()
    download_file: Downloader = lambda url, dst: _default_download_file(url, dst)
    resolve_latest_tag: LatestTagResolver = lambda: _default_resolve_latest_tag()


# ---------------------------------------------------------------------------
# Formatting & Path Helpers
# ---------------------------------------------------------------------------


def normalize_serial_or_mac(raw: Optional[str]) -> Optional[str]:
    """Normalize a ZBT-2 MAC address or USB serial to 12-char uppercase hex when possible."""
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    hex_only = re.sub(r"[:\-\s]", "", cleaned)
    if re.fullmatch(r"[0-9a-fA-F]{12}", hex_only):
        return hex_only.upper()
    return re.sub(r"\s+", "_", cleaned)


def format_haos_by_id_paths(serial_or_mac: Optional[str]) -> Tuple[str, str]:
    """Return exact Home Assistant OS ``/dev/serial/by-id/...`` paths for if00 & if02."""
    norm = normalize_serial_or_mac(serial_or_mac) or "<YOUR_SERIAL>"
    base = f"/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_{norm}"
    return (f"{base}-if00", f"{base}-if02")


def extract_mac_from_esptool_output(output: str) -> Optional[str]:
    """Extract normalized 12-char uppercase MAC from esptool stdout/stderr if present."""
    m = _ESPTOOL_MAC_RE.search(output)
    if not m:
        return None
    return normalize_serial_or_mac(m.group(1))


def format_install_hint(*packages: str) -> str:
    """Return a friendly, PEP-668-aware pip install hint."""
    pkg_str = " ".join(packages)
    return (
        f"Install the required flashing tool(s) with:\n"
        f"  pip install {pkg_str}\n"
        f"On Debian/Ubuntu/Homebrew (PEP 668 externally-managed-environment):\n"
        f"  python3 -m venv ~/.venvs/zbt2 && source ~/.venvs/zbt2/bin/activate && pip install {pkg_str}"
    )


# ---------------------------------------------------------------------------
# Serial Port Detection & Multi-Dongle Safety
# ---------------------------------------------------------------------------


def extract_interface_number(port: PortInfo) -> Optional[int]:
    """Extract USB CDC interface index (0 for if00, 2 for if02) across OSes."""
    if port.location:
        m = _LOCATION_IF_RE.search(port.location)
        if m:
            return int(m.group(1))
    if port.hwid:
        m = _MI_IF_RE.search(port.hwid)
        if m:
            return int(m.group(1), 16)
        m_loc = _LOCATION_IF_RE.search(port.hwid)
        if m_loc:
            return int(m_loc.group(1))
    m_dev = _BYID_IF_RE.search(port.device)
    if m_dev:
        return int(m_dev.group(1), 16)
    return None


def _looks_like_open_multipan(port: PortInfo) -> bool:
    haystack = " ".join(
        filter(None, [port.manufacturer, port.product, port.description, port.interface, port.hwid, port.device])
    ).lower()
    return "open-multipan" in haystack or "open_multipan" in haystack


def _default_list_ports() -> List[PortInfo]:
    try:
        from serial.tools import list_ports  # type: ignore[import-not-found]
    except ImportError as exc:
        raise Zbt2Error(
            "pyserial is required to auto-detect and communicate with ZBT-2 serial ports.\n"
            + format_install_hint("pyserial", "universal-silabs-flasher", "esptool")
        ) from exc

    result: List[PortInfo] = []
    for p in list_ports.comports():
        result.append(
            PortInfo(
                device=p.device,
                vid=getattr(p, "vid", None),
                pid=getattr(p, "pid", None),
                serial_number=getattr(p, "serial_number", None),
                manufacturer=getattr(p, "manufacturer", None),
                product=getattr(p, "product", None),
                description=getattr(p, "description", None),
                interface=getattr(p, "interface", None),
                location=getattr(p, "location", None),
                hwid=getattr(p, "hwid", None),
            )
        )
    return result


def _fallback_device_group_key(port: PortInfo) -> str:
    """Fallback grouping key when serial_number is absent on a composite USB stick."""
    if port.location:
        loc = port.location.strip()
        if loc:
            loc_prefix = loc.split(":", 1)[0].strip()
            if loc_prefix:
                return f"__loc__:{loc_prefix}"
    if port.hwid:
        m_loc = re.search(r"LOCATION=([^\s:]+)", port.hwid, re.IGNORECASE)
        if m_loc:
            return f"__loc__:{m_loc.group(1)}"
        m_win = re.search(
            r"(USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4})&MI_[0-9A-F]{2}\\([^&]+&[^&]+&[^&]+)",
            port.hwid,
            re.IGNORECASE,
        )
        if m_win:
            return f"__win__:{m_win.group(1).upper()}\\{m_win.group(2).upper()}"
    return f"__device__:{port.device}"


def discover_zbt2_devices(ports: Sequence[PortInfo]) -> List[Zbt2Device]:
    """Group detected ZBT-2 serial ports into logical Zbt2Device instances."""
    zbt2_ports = [
        p
        for p in ports
        if p.vid == ZBT2_VID and p.pid in (ZBT2_PID_APP, ZBT2_PID_DOWNLOAD)
    ]
    if not zbt2_ports:
        return []

    grouped: Dict[str, List[PortInfo]] = {}
    for p in zbt2_ports:
        norm_sn = normalize_serial_or_mac(p.serial_number)
        key = norm_sn if norm_sn else _fallback_device_group_key(p)
        grouped.setdefault(key, []).append(p)

    devices: List[Zbt2Device] = []
    for key in sorted(grouped.keys()):
        group = sorted(grouped[key], key=lambda item: item.device)
        sn = None if key.startswith("__") else key

        download_ports = [p for p in group if p.pid == ZBT2_PID_DOWNLOAD]
        app_ports = [p for p in group if p.pid == ZBT2_PID_APP]

        if download_ports and not app_ports:
            devices.append(
                Zbt2Device(
                    serial_number=sn,
                    mode="download",
                    if00_port=None,
                    if02_port=None,
                    download_port=download_ports[0].device,
                    ports=tuple(group),
                )
            )
            continue

        if00_port: Optional[str] = None
        if02_port: Optional[str] = None
        unclassified: List[PortInfo] = []

        for p in app_ports:
            if_num = extract_interface_number(p)
            if if_num == 0:
                if00_port = p.device
            elif if_num == 2:
                if02_port = p.device
            else:
                unclassified.append(p)

        # Fallback assignment when OS omits interface numbers (e.g., some macOS/stock configs)
        if if00_port is None and unclassified:
            if00_port = unclassified.pop(0).device
        if if02_port is None and unclassified:
            if02_port = unclassified.pop(0).device

        is_omp = (
            any(_looks_like_open_multipan(p) for p in app_ports)
            or (if00_port is not None and if02_port is not None)
        )
        mode = "open-multipan" if is_omp else "stock"

        devices.append(
            Zbt2Device(
                serial_number=sn,
                mode=mode,
                if00_port=if00_port,
                if02_port=if02_port,
                download_port=download_ports[0].device if download_ports else None,
                ports=tuple(group),
            )
        )

    return devices


def select_target_device(
    ports: Sequence[PortInfo],
    explicit_port: Optional[str] = None,
    *,
    allow_download_mode: bool = False,
) -> Zbt2Device:
    """Select a single ZBT-2 device, enforcing multi-dongle safety and if00 targeting."""
    devices = discover_zbt2_devices(ports)

    if explicit_port:
        resolved = os.path.realpath(explicit_port) if os.path.exists(explicit_port) else explicit_port
        for dev in devices:
            for p in dev.ports:
                p_real = os.path.realpath(p.device) if os.path.exists(p.device) else p.device
                if p.device == explicit_port or p_real == resolved:
                    if dev.if02_port and (p.device == dev.if02_port or p_real == dev.if02_port):
                        raise Zbt2Error(
                            f"Port {explicit_port} is ZBT-2 interface if02 (Zigbee), not if00 (Thread/command mode).\n"
                            f"Use the if00 port instead: {dev.if00_port}"
                        )
                    if dev.mode == "download" and not allow_download_mode:
                        raise Zbt2Error(
                            f"Port {explicit_port} is in ESP32-S3 ROM Download Mode (303a:0009).\n"
                            "Unplug and replug the stick (or pass --esp32-only to recover ESP32-S3 directly)."
                        )
                    return dev
        # Explicit port not in pyserial list (e.g., custom symlink or non-USB path): accept as-is.
        if _BYID_IF_RE.search(explicit_port):
            if_num = int(_BYID_IF_RE.search(explicit_port).group(1), 16)  # type: ignore[union-attr]
            if if_num == 2:
                raise Zbt2Error(
                    f"Port {explicit_port} ends in -if02 (Zigbee). Always target -if00 for bootloader/command mode."
                )
        return Zbt2Device(
            serial_number=None,
            mode="unknown",
            if00_port=explicit_port,
            if02_port=None,
            download_port=explicit_port if allow_download_mode else None,
            ports=(PortInfo(device=explicit_port),),
        )

    if not devices:
        raise Zbt2Error(
            "No Connect ZBT-2 detected (looking for USB VID:PID 303a:831a or 303a:0009).\n"
            "Hints:\n"
            "  - Connect your ZBT-2 via USB and stop OTBR, Zigbee2MQTT, and ZHA.\n"
            "  - On Linux, check 'dialout'/'uucp' group membership, ensure ModemManager is not claiming the port, and check udev/70-open-multipan-zbt2.rules.\n"
            "  - Or pass --port <PORT> explicitly."
        )

    if len(devices) > 1:
        lines = [
            f"Multiple Connect ZBT-2 devices detected ({len(devices)} distinct serial numbers); refusing to guess:"
        ]
        for dev in devices:
            sn_label = dev.serial_number or "unknown-serial"
            port_label = dev.if00_port or dev.download_port or "unknown-port"
            lines.append(f"  - serial={sn_label} mode={dev.mode} port={port_label}")
        lines.append("Pass --port <IF00_PORT> to select the exact ZBT-2 you want to target.")
        raise Zbt2Error("\n".join(lines))

    dev = devices[0]
    if dev.mode == "download" and not allow_download_mode:
        raise Zbt2Error(
            f"ZBT-2 is currently in ESP32-S3 ROM Download Mode (303a:0009 on {dev.download_port}).\n"
            "Unplug and replug the stick (or pass --esp32-only to finish flashing ESP32-S3) before running MG24/command-mode steps."
        )
    return dev


# ---------------------------------------------------------------------------
# Serial Command Mode (150 -> 300 -> 1200 baud)
# ---------------------------------------------------------------------------


def _default_serial_factory(port: str, baudrate: int, timeout: float) -> SerialLike:
    try:
        import serial  # type: ignore[import-not-found]
    except ImportError as exc:
        raise Zbt2Error(
            "pyserial is required to communicate with a ZBT-2 serial port.\n"
            + format_install_hint("pyserial", "universal-silabs-flasher", "esptool")
        ) from exc

    return serial.Serial(
        port=port,
        baudrate=baudrate,
        timeout=timeout,
        write_timeout=timeout,
        rtscts=False,
        dsrdtr=False,
    )


def _serial_port_error(port: str, action: str, exc: OSError) -> Zbt2Error:
    return Zbt2Error(
        f"Failed to {action} serial port {port}: {exc}\n"
        "Hints:\n"
        "  - Stop OTBR, ZHA, Zigbee2MQTT, or any serial monitor holding the port open.\n"
        "  - On Linux, check 'dialout'/'uucp' group membership, ensure ModemManager is not claiming the port, and check udev/70-open-multipan-zbt2.rules."
    )


def enter_command_mode(
    port: str,
    *,
    step_delay_s: float = DEFAULT_STEP_DELAY_S,
    read_timeout_s: float = DEFAULT_READ_TIMEOUT_S,
    serial_factory: SerialFactory = _default_serial_factory,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> SerialLike:
    """Execute the 150 -> 300 -> 1200 baud knock on CDC 0 (if00) and return the open port."""
    try:
        ser = serial_factory(port, MAGIC_BAUDS[0], read_timeout_s)
    except OSError as exc:
        raise _serial_port_error(port, "open", exc) from exc
    try:
        sleep_fn(step_delay_s)
        for baud in MAGIC_BAUDS[1:]:
            ser.baudrate = baud
            sleep_fn(step_delay_s)
        ser.reset_input_buffer()
        return ser
    except OSError as exc:
        try:
            ser.close()
        except Exception:
            pass
        raise _serial_port_error(port, "configure", exc) from exc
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
    return b"".join(chunks)


def parse_bridge_telemetry(raw_text: str) -> Dict[str, Any]:
    """Parse ``i`` (info), ``s`` (stats), ``t`` (MG24 telem), and ``c`` (home channel) output."""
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
        elif key == "req_ch" and "," in val:
            parts = val.split(",", 1)
            try:
                parsed["req_ch_thread"] = int(parts[0])
                parsed["req_ch_zigbee"] = int(parts[1])
            except ValueError:
                parsed[key] = val
        else:
            try:
                parsed[key] = int(val)
            except ValueError:
                parsed[key] = val
    return parsed


def _looks_like_omp_telemetry(telem: Dict[str, Any]) -> bool:
    ver = str(telem.get("version", ""))
    return "open-multipan" in ver.lower() or any(
        k in telem
        for k in (
            "uart_tx_drops",
            "uart_frame_err",
            "nvs_writes",
            "min_free_heap",
            "usb_tx_drops_if00",
            "variant",
        )
    )


def probe_bridge_status(
    port: str,
    env: ToolEnv,
    *,
    step_delay_s: float = DEFAULT_STEP_DELAY_S,
    read_timeout_s: float = DEFAULT_READ_TIMEOUT_S,
) -> Dict[str, Any]:
    """Run 150->300->1200 + ``i`` + ``s`` (+ ``t`` + ``c`` on Open-MultiPAN) + ``x`` on if00."""
    ser = enter_command_mode(
        port,
        step_delay_s=step_delay_s,
        read_timeout_s=read_timeout_s,
        serial_factory=env.serial_factory,
        sleep_fn=env.sleep,
    )
    try:
        ser.write(b"i")
        ser.flush()
        env.sleep(step_delay_s)
        info_raw = _read_available(ser).decode("utf-8", errors="replace")

        ser.write(b"s")
        ser.flush()
        env.sleep(step_delay_s)
        stats_raw = _read_available(ser).decode("utf-8", errors="replace")

        sections = [info_raw, stats_raw]
        base_telem = parse_bridge_telemetry((info_raw + "\n" + stats_raw).strip())

        if _looks_like_omp_telemetry(base_telem):
            # Older Open-MultiPAN firmware ignores 't'/'c' and returns empty bytes; stay compatible.
            ser.write(b"t")
            ser.flush()
            env.sleep(step_delay_s)
            telem_raw = _read_available(ser).decode("utf-8", errors="replace")
            if telem_raw:
                sections.append(telem_raw)

            ser.write(b"c")
            ser.flush()
            env.sleep(step_delay_s)
            chan_raw = _read_available(ser).decode("utf-8", errors="replace")
            if chan_raw:
                sections.append(chan_raw)

        ser.write(b"x")
        ser.flush()
        env.sleep(step_delay_s)

        combined = "\n".join(s for s in sections if s).strip()
        return {
            "raw": combined,
            "telemetry": parse_bridge_telemetry(combined),
        }
    finally:
        try:
            ser.close()
        except Exception:
            pass


def send_bootloader_command(
    port: str,
    cmd: bytes,
    env: ToolEnv,
    *,
    step_delay_s: float = DEFAULT_STEP_DELAY_S,
) -> None:
    """Send ``b'bz'`` (MG24 Gecko Bootloader) or ``b'be'`` (ESP32-S3 ROM Download Mode)."""
    if cmd not in (b"bz", b"be"):
        raise ValueError(f"Unsupported bootloader command: {cmd!r}")
    ser = enter_command_mode(
        port,
        step_delay_s=step_delay_s,
        serial_factory=env.serial_factory,
        sleep_fn=env.sleep,
    )
    try:
        ser.write(cmd)
        ser.flush()
        env.sleep(step_delay_s)
    except OSError as exc:
        raise _serial_port_error(port, "write bootloader command to", exc) from exc
    finally:
        try:
            ser.close()
        except Exception:
            pass


def wait_for_download_port(
    env: ToolEnv,
    *,
    existing_download_ports: Sequence[str] = (),
    timeout_s: float = DEFAULT_DOWNLOAD_POLL_TIMEOUT_S,
    poll_interval_s: float = DEFAULT_DOWNLOAD_POLL_INTERVAL_S,
) -> str:
    """Poll up to ``timeout_s`` seconds for an ESP32-S3 ROM Download Mode (303a:0009) port."""
    deadline = env.monotonic() + timeout_s
    existing = set(existing_download_ports)
    while True:
        ports = env.list_ports()
        dl_ports = [
            p.device
            for p in ports
            if p.vid == ZBT2_VID and p.pid == ZBT2_PID_DOWNLOAD
        ]
        new_dl = [d for d in dl_ports if d not in existing]
        if len(new_dl) == 1:
            return new_dl[0]
        if len(new_dl) > 1:
            raise Zbt2Error(
                f"Multiple new ESP32-S3 download-mode (303a:0009) ports appeared: {new_dl}. "
                "Disconnect other ESP32-S3 devices and retry."
            )
        if not existing and len(dl_ports) == 1:
            return dl_ports[0]

        if env.monotonic() >= deadline:
            raise Zbt2Error(
                f"Timed out after {timeout_s:.1f}s waiting for ESP32-S3 ROM Download Mode (303a:0009) to enumerate.\n"
                "Hints:\n"
                "  - Ensure nothing (OTBR, ZHA, Zigbee2MQTT, serial monitor) holds the port open.\n"
                "  - On Linux, verify udev/70-open-multipan-zbt2.rules includes 303a:0009 and check 'dmesg'.\n"
                "  - On Windows, check Device Manager for a new USB Serial Device (COMx)."
            )
        env.sleep(poll_interval_s)


# ---------------------------------------------------------------------------
# External Flashing Tool Detection (esptool v4 vs v5, universal-silabs-flasher)
# ---------------------------------------------------------------------------


def parse_esptool_major_version(version_output: str) -> int:
    """Parse major version integer from ``esptool version`` output (defaults to 4 if legacy)."""
    m = _ESPTOOL_VER_RE.search(version_output)
    if not m:
        raise Zbt2Error(f"Could not parse esptool version from output: {version_output!r}")
    return int(m.group(1))


def detect_esptool(
    *,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    find_spec_fn: Callable[[str], Any] = importlib.util.find_spec,
    run_cmd: Optional[CommandRunner] = None,
) -> Tuple[List[str], int]:
    """Locate ``esptool`` / ``esptool.py`` and return ``(base_argv, major_version)``."""
    base_cmd: Optional[List[str]] = None
    for candidate in ("esptool", "esptool.py"):
        found = which_fn(candidate)
        if found:
            base_cmd = [found]
            break
    if base_cmd is None and find_spec_fn("esptool") is not None:
        base_cmd = [sys.executable, "-m", "esptool"]

    if base_cmd is None:
        raise Zbt2Error(
            "esptool was not found in PATH or the current Python environment.\n"
            + format_install_hint("esptool", "universal-silabs-flasher", "pyserial")
        )

    runner = run_cmd or _default_run_cmd
    rc, out = runner([*base_cmd, "version"], True)
    if rc != 0:
        raise Zbt2Error(f"Failed to query esptool version ({' '.join(base_cmd)} version): {out.strip()}")
    major = parse_esptool_major_version(out)
    return (base_cmd, major)


def build_esptool_flash_cmd(
    base_cmd: Sequence[str],
    major_version: int,
    port: str,
    segments: Sequence[Tuple[str, pathlib.Path]],
) -> List[str]:
    """Build an ``esptool`` v5+ (hyphens) or v4.x (underscores) write-flash argv."""
    if not segments:
        raise ValueError("segments must not be empty")

    if major_version >= 5:
        cmd = [
            *base_cmd,
            "--chip",
            "esp32s3",
            "--port",
            port,
            "--before",
            "default-reset",
            "--after",
            "watchdog-reset",
            "write-flash",
            "--flash-mode",
            "dio",
            "--flash-size",
            "8MB",
            "--flash-freq",
            "80m",
        ]
    else:
        cmd = [
            *base_cmd,
            "--chip",
            "esp32s3",
            "--port",
            port,
            "--before",
            "default_reset",
            "--after",
            "watchdog_reset",
            "write_flash",
            "--flash_mode",
            "dio",
            "--flash_size",
            "8MB",
            "--flash_freq",
            "80m",
        ]

    for offset, path in segments:
        cmd.extend([offset, str(path)])
    return cmd


def detect_universal_silabs_flasher(
    *,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    find_spec_fn: Callable[[str], Any] = importlib.util.find_spec,
) -> List[str]:
    """Locate ``universal-silabs-flasher`` executable or Python module."""
    found = which_fn("universal-silabs-flasher")
    if found:
        return [found]
    if find_spec_fn("universal_silabs_flasher") is not None:
        return [sys.executable, "-m", "universal_silabs_flasher"]
    raise Zbt2Error(
        "universal-silabs-flasher was not found in PATH or the current Python environment.\n"
        + format_install_hint("universal-silabs-flasher", "esptool", "pyserial")
    )


def build_mg24_flash_cmd(
    usf_cmd: Sequence[str],
    port: str,
    gbl_path: pathlib.Path,
) -> List[str]:
    """Build the ``universal-silabs-flasher`` command for MG24 Gecko Bootloader flashing."""
    return [
        *usf_cmd,
        "--device",
        port,
        "--probe-methods",
        "bootloader:115200",
        "flash",
        "--firmware",
        str(gbl_path),
    ]


def _default_run_cmd(argv: Sequence[str], capture: bool = False) -> Tuple[int, str]:
    """Run an external command, streaming output live when capture=False while still collecting it."""
    if capture:
        proc = subprocess.run(
            list(argv),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        return (proc.returncode, proc.stdout or "")

    proc = subprocess.Popen(
        list(argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    lines: List[str] = []
    assert proc.stdout is not None
    for line in proc.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        lines.append(line)
    rc = proc.wait()
    return (rc, "".join(lines))


# ---------------------------------------------------------------------------
# Release Download & Fail-Closed SHA-256 Verification
# ---------------------------------------------------------------------------


def parse_sha256sums(text: str) -> Dict[str, str]:
    """Parse ``SHA256SUMS.txt`` into ``{filename: lowercase_hex_digest}``."""
    sums: Dict[str, str] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SHA256_LINE_RE.match(line)
        if not m:
            raise Zbt2Error(f"Malformed line {line_no} in {SHA256SUMS_FILENAME}: {raw_line!r}")
        digest = m.group(1).lower()
        name = pathlib.PurePosixPath(m.group(2).replace("\\", "/")).name
        sums[name] = digest
    if not sums:
        raise Zbt2Error(f"{SHA256SUMS_FILENAME} contains no checksum entries.")
    return sums


def compute_file_sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_firmware_bundle(
    firmware_dir: pathlib.Path,
    required_files: Sequence[str],
) -> Dict[str, pathlib.Path]:
    """Fail-closed SHA-256 verification of all required firmware files against SHA256SUMS.txt."""
    sums_path = firmware_dir / SHA256SUMS_FILENAME
    if not sums_path.is_file():
        raise Zbt2Error(
            f"Missing {SHA256SUMS_FILENAME} in {firmware_dir}.\n"
            "Refusing to flash unverified firmware (fail-closed SHA-256 check)."
        )

    expected_map = parse_sha256sums(sums_path.read_text(encoding="utf-8"))
    verified: Dict[str, pathlib.Path] = {}

    for filename in required_files:
        if filename not in expected_map:
            raise Zbt2Error(
                f"SHA-256 check failed: {filename!r} is missing from {sums_path}."
            )
        file_path = firmware_dir / filename
        if not file_path.is_file():
            raise Zbt2Error(f"Required firmware file not found: {file_path}")
        if file_path.stat().st_size == 0:
            raise Zbt2Error(f"Required firmware file is empty: {file_path}")

        actual = compute_file_sha256(file_path)
        expected = expected_map[filename]
        if not hmac.compare_digest(actual, expected):
            raise Zbt2Error(
                f"SHA-256 mismatch for {filename}!\n"
                f"  expected: {expected}\n"
                f"  actual  : {actual}\n"
                "Refusing to touch the ZBT-2 serial port."
            )
        verified[filename] = file_path

    return verified


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject any HTTP redirect whose target scheme is not https://."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme.lower() != "https":
            raise Zbt2Error(f"Refusing non-HTTPS redirect to {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _https_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_HttpsOnlyRedirectHandler())


def validate_release_tag(tag: str) -> str:
    """Validate a release tag against a strict allowlist (prevents path traversal)."""
    cleaned = tag.strip()
    if not cleaned or ".." in cleaned or not _RELEASE_TAG_RE.fullmatch(cleaned):
        raise Zbt2Error(
            f"Invalid release tag {tag!r}: must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}} "
            "without path separators or '..'."
        )
    return cleaned


def resolve_cache_dir(tag: str, cache_root: Optional[pathlib.Path] = None) -> pathlib.Path:
    """Resolve and verify that the per-tag cache directory stays strictly inside cache_root."""
    safe_tag = validate_release_tag(tag)
    root = (cache_root if cache_root is not None else (pathlib.Path.home() / ".cache" / "open-multipan")).resolve()
    candidate = (root / safe_tag).resolve()
    if not candidate.is_relative_to(root) or candidate == root:
        raise Zbt2Error(f"Refusing release tag {tag!r}: resolved path escapes cache root {root}")
    return candidate


def _copy_stream_with_limit(src: Any, dst: Any, max_bytes: int, label: str) -> int:
    """Copy bytes from src to dst while enforcing a hard max_bytes ceiling."""
    total = 0
    while True:
        chunk = src.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise Zbt2Error(
                f"Download of {label} exceeded maximum allowed size ({max_bytes} bytes)."
            )
        dst.write(chunk)
    return total


def _default_resolve_latest_tag() -> str:
    parsed_url = urllib.parse.urlparse(GITHUB_API_LATEST_URL)
    if parsed_url.scheme.lower() != "https":
        raise Zbt2Error(f"Refusing non-HTTPS URL: {GITHUB_API_LATEST_URL!r}")
    req = urllib.request.Request(
        GITHUB_API_LATEST_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "open-multipan-zbt2-flash/1.0",
        },
    )
    opener = _https_opener()
    try:
        with opener.open(req, timeout=20) as resp:
            buf = io.BytesIO()
            _copy_stream_with_limit(resp, buf, MAX_TEXT_DOWNLOAD_BYTES, GITHUB_API_LATEST_URL)
            payload = json.loads(buf.getvalue().decode("utf-8"))
    except Zbt2Error:
        raise
    except (urllib.error.URLError, http.client.HTTPException, OSError, json.JSONDecodeError) as exc:
        raise Zbt2Error(
            f"Failed to query latest Open-MultiPAN release from {GITHUB_API_LATEST_URL}: {exc}\n"
            "Tip: pass --version v0.1.0 or --firmware-dir <local_dir>."
        ) from exc

    tag = payload.get("tag_name")
    if not isinstance(tag, str) or not tag.strip():
        raise Zbt2Error(f"GitHub latest release response did not include a valid tag_name: {payload!r}")
    return validate_release_tag(tag)


def _default_download_file(
    url: str,
    dest: pathlib.Path,
    *,
    max_bytes: Optional[int] = None,
) -> None:
    parsed_url = urllib.parse.urlparse(url)
    if parsed_url.scheme.lower() != "https":
        raise Zbt2Error(f"Refusing non-HTTPS download URL: {url!r}")
    limit = max_bytes
    if limit is None:
        if dest.suffix.lower() in (".txt", ".json", ".md"):
            limit = MAX_TEXT_DOWNLOAD_BYTES
        else:
            limit = MAX_FIRMWARE_DOWNLOAD_BYTES

    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "open-multipan-zbt2-flash/1.0"},
    )
    opener = _https_opener()
    tmp_path: Optional[pathlib.Path] = None
    moved = False
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest.parent,
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = pathlib.Path(tmp_file.name)
            with opener.open(req, timeout=60) as resp:
                _copy_stream_with_limit(resp, tmp_file, limit, url)
        tmp_path.replace(dest)
        moved = True
    except Zbt2Error:
        raise
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        raise Zbt2Error(f"Failed to download {url}: {exc}") from exc
    finally:
        if not moved and tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def prepare_firmware_files(
    *,
    version: str,
    firmware_dir: Optional[pathlib.Path],
    required_files: Sequence[str],
    env: ToolEnv,
    dry_run: bool,
) -> Tuple[str, Dict[str, pathlib.Path]]:
    """Fetch (if needed) and SHA-256-verify all required firmware files before touching serial."""
    if firmware_dir is not None:
        fw_dir = firmware_dir.expanduser().resolve()
        if not fw_dir.is_dir():
            raise Zbt2Error(f"--firmware-dir does not exist or is not a directory: {fw_dir}")
        verified = verify_firmware_bundle(fw_dir, required_files)
        return (f"local:{fw_dir}", verified)

    if dry_run:
        tag = validate_release_tag(version) if version != "latest" else "<latest-release>"
        placeholder_dir = pathlib.Path(f"<cache>/{tag}")
        planned = {name: placeholder_dir / name for name in required_files}
        return (tag, planned)

    raw_tag = env.resolve_latest_tag() if version == "latest" else version
    tag = validate_release_tag(raw_tag)
    cache_dir = resolve_cache_dir(tag)
    cache_dir.mkdir(parents=True, exist_ok=True)

    # Always refresh SHA256SUMS.txt so integrity checks are authoritative
    sums_url = f"{GITHUB_DOWNLOAD_BASE_URL}/{tag}/{SHA256SUMS_FILENAME}"
    sums_path = cache_dir / SHA256SUMS_FILENAME
    print(f"Downloading {sums_url} ...")
    env.download_file(sums_url, sums_path)
    expected_map = parse_sha256sums(sums_path.read_text(encoding="utf-8"))

    for filename in required_files:
        dst = cache_dir / filename
        need_download = True
        if dst.is_file() and filename in expected_map:
            if hmac.compare_digest(compute_file_sha256(dst), expected_map[filename]):
                need_download = False
        if need_download:
            url = f"{GITHUB_DOWNLOAD_BASE_URL}/{tag}/{filename}"
            print(f"Downloading {url} ...")
            env.download_file(url, dst)

    verified = verify_firmware_bundle(cache_dir, required_files)
    return (tag, verified)


# ---------------------------------------------------------------------------
# User Confirmation & Post-Flash Summary
# ---------------------------------------------------------------------------


def confirm_action(prompt: str, *, assume_yes: bool, dry_run: bool) -> None:
    if dry_run or assume_yes:
        return
    if not sys.stdin.isatty():
        raise Zbt2Error("Non-interactive session detected; re-run with --yes to proceed.")
    reply = input(f"{prompt} [y/N]: ").strip().lower()
    if reply not in ("y", "yes"):
        raise Zbt2Error("Aborted by user.")


def print_haos_next_steps(
    serial_or_mac: Optional[str],
    *,
    variant: str = "ncp",
    is_upgrade: bool = False,
) -> None:
    if00_path, if02_path = format_haos_by_id_paths(serial_or_mac)
    print("\n=== Home Assistant OS USB Port Paths ===")
    print(f"  Thread (OTBR / if00) : {if00_path}")
    print(f"  Zigbee (ZHA/Z2M/if02): {if02_path}")
    print("  Note: The ZBT-2 LED stays off on Open-MultiPAN; that is normal.")

    if is_upgrade:
        print("\n=== Next Steps (Upgrade Complete) ===")
        print("  1. Reconnect the ZBT-2 to Home Assistant (USB 2.0 port + 1-2 m extension cable).")
        print("  2. Start OpenThread Border Router (OTBR).")
        print("  3. Re-enable ZHA (or start Zigbee2MQTT) - your paired Zigbee devices are preserved.")
        return

    print("\n=== Next Steps (Home Assistant Setup) ===")
    print("  1. Plug ZBT-2 into Home Assistant via a black USB 2.0 port + 1-2 m USB 2.0 extension cable.")
    print("  2. OpenThread Border Router (OTBR) configuration:")
    print(f"       device: {if00_path}")
    print('       baudrate: "460800"')
    print("       flow_control: false")
    print("       autoflash_firmware: false")
    print("     (Decline any Home Assistant ZBT-2 firmware auto-update prompt so OTBR does not overwrite Open-MultiPAN.)")
    if variant == "ncp":
        print("  3. Zigbee (ZHA recommended - ignore ZBT-2 auto-discovery popup, which picks if00):")
        print("       Settings -> Devices & services -> + Add Integration -> Zigbee Home Automation -> Enter Manually")
        print(f"       Serial device path: {if02_path}")
        print("       Radio Type: ZNP | Speed: 460800 | Flow control: None")
        print("     (Or Zigbee2MQTT: port=<if02>, adapter: zstack, baudrate: 460800, rtscts: false)")
    else:
        print("  3. Zigbee2MQTT (Spinel passthrough / adapter: zoh - configure in configuration.yaml):")
        print(f"       port: {if02_path}")
        print("       adapter: zoh | baudrate: 460800 | rtscts: false")
    print(
        "  4. See docs/QUICKSTART_HOME_ASSISTANT.md (Steps 4-6) for ZHA configuration.yaml "
        "(skip_bootloader: false, channel pinning), migration, and the 2-minute check."
    )


# ---------------------------------------------------------------------------
# Subcommand Implementations
# ---------------------------------------------------------------------------


def cmd_status(args: argparse.Namespace, env: ToolEnv) -> int:
    dev = _select_device_for_cmd(args, env, allow_download_mode=True, dry_run_default_mode="unknown")

    probe: Optional[Dict[str, Any]] = None
    effective_mode = dev.mode
    if dev.mode != "download" and dev.if00_port and not args.dry_run:
        try:
            probe = probe_bridge_status(dev.if00_port, env)
            telem = probe.get("telemetry", {})
            ver = str(telem.get("version", ""))
            if "open-multipan" in ver.lower() or "variant" in telem:
                effective_mode = "open-multipan"
        except Exception as exc:
            probe = {"error": str(exc), "telemetry": {}}

    telemetry = probe.get("telemetry", {}) if probe else {}
    raw_variant = str(telemetry.get("variant", "")).strip().lower()
    variant: Optional[str] = raw_variant or None

    if00_by_id, if02_by_id = format_haos_by_id_paths(dev.serial_number)
    report: Dict[str, Any] = {
        "mode": effective_mode,
        "serial_number": dev.serial_number,
        "if00_port": dev.if00_port,
        "if02_port": dev.if02_port,
        "download_port": dev.download_port,
        "haos_by_id_if00": if00_by_id,
        "haos_by_id_if02": if02_by_id,
        "telemetry": telemetry,
    }
    if variant:
        report["variant"] = variant
    if probe and "error" in probe:
        report["probe_error"] = probe["error"]

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    print("Connect ZBT-2 Status:")
    print(f"  Mode          : {effective_mode}")
    if variant:
        variant_label = "onboard NCP (ncp)" if variant == "ncp" else variant
        print(f"  Variant       : {variant_label}")
    print(f"  Serial / MAC  : {dev.serial_number or 'unknown'}")
    if dev.if00_port:
        print(f"  if00 (Thread) : {dev.if00_port}")
    if dev.if02_port:
        print(f"  if02 (Zigbee) : {dev.if02_port}")
    if dev.download_port:
        print(f"  Download port : {dev.download_port} (303a:0009)")

    if args.dry_run:
        print("  [dry-run] Skipped 150->300->1200 + i/s/t/c/x serial telemetry probe.")
    elif probe and probe.get("telemetry"):
        telem = probe["telemetry"]
        print("  Bridge Telemetry:")
        for k, v in telem.items():
            print(f"    {k}: {v}")
        if "mg24_ver" in telem:
            ver_num = telem["mg24_ver"]
            fcs = telem.get("fcs_drops", "n/a")
            cca = telem.get("cca_fail", "n/a") if ver_num == 2 else "n/a (V1)"
            aborted = telem.get("tx_aborted", "n/a") if ver_num == 2 else "n/a (V1)"
            eusart = telem.get("eusart_rxof", "n/a")
            fifo = telem.get("rx_fifo_ovf", "n/a")
            print(
                f"  MG24 Summary  : V{ver_num} fcs_drops={fcs} cca_fail={cca} "
                f"tx_aborted={aborted} eusart_rxof={eusart} rx_fifo_ovf={fifo}"
            )
        elif telem.get("mg24_telem") == "timeout":
            print("  MG24 Summary  : timeout")

        active_ch = telem.get("active_ch")
        req_t = telem.get("req_thread", telem.get("req_ch_thread"))
        req_z = telem.get("req_zigbee", telem.get("req_ch_zigbee"))
        if telem.get("chan_query") == "timeout":
            print("  Home Channel  : timeout")
        elif active_ch is not None or req_t is not None or req_z is not None:
            if (
                isinstance(req_t, int)
                and isinstance(req_z, int)
                and req_t > 0
                and req_z > 0
            ):
                consensus = "aligned" if req_t == req_z else "mismatch"
            elif isinstance(active_ch, int) and active_ch > 0:
                consensus = "single-stack"
            else:
                consensus = "unknown"
            print(
                f"  Home Channel  : active={active_ch} req_thread={req_t} "
                f"req_zigbee={req_z} ({consensus})"
            )
    elif probe and probe.get("error"):
        print(f"  Bridge Probe  : unavailable ({probe['error']})")

    paths_header = (
        "  HAOS /dev/serial/by-id/ Paths (after Open-MultiPAN install):"
        if effective_mode == "stock"
        else "  HAOS /dev/serial/by-id/ Paths:"
    )
    print(paths_header)
    print(f"    Thread (if00): {if00_by_id}")
    print(f"    Zigbee (if02): {if02_by_id}")
    return 0


def _select_device_for_cmd(
    args: argparse.Namespace,
    env: ToolEnv,
    *,
    allow_download_mode: bool,
    dry_run_default_mode: str,
) -> Zbt2Device:
    """Select target ZBT-2, preserving -if02 and multi-dongle errors even under --dry-run."""
    if not args.dry_run:
        ports = env.list_ports()
        return select_target_device(ports, args.port, allow_download_mode=allow_download_mode)

    try:
        ports = env.list_ports()
    except Zbt2Error:
        ports = []

    if not args.port and not discover_zbt2_devices(ports):
        return Zbt2Device(None, dry_run_default_mode, "<AUTO_DETECTED_IF00>", None, None, ())

    return select_target_device(ports, args.port, allow_download_mode=allow_download_mode)


def cmd_install(args: argparse.Namespace, env: ToolEnv) -> int:
    esp32_filename = (
        ESP32_NCP_MERGED_FILENAME
        if args.variant == "ncp"
        else ESP32_PASSTHROUGH_MERGED_FILENAME
    )
    esp32_only = bool(getattr(args, "esp32_only", False))
    required_files = [esp32_filename] if esp32_only else [MG24_GBL_FILENAME, esp32_filename]

    # 0. Locate external CLI tools BEFORE downloading firmware (fail fast if missing)
    if args.dry_run:
        try:
            usf_cmd = env.find_usf() if not esp32_only else []
        except Zbt2Error:
            usf_cmd = ["universal-silabs-flasher"]
        try:
            esptool_cmd, esptool_major = env.find_esptool()
        except Zbt2Error:
            esptool_cmd, esptool_major = (["esptool"], 5)
    else:
        usf_cmd = env.find_usf() if not esp32_only else []
        esptool_cmd, esptool_major = env.find_esptool()

    # 1. Fail-closed SHA-256 verification BEFORE touching serial!
    fw_label, files = prepare_firmware_files(
        version=args.version,
        firmware_dir=pathlib.Path(args.firmware_dir) if args.firmware_dir else None,
        required_files=required_files,
        env=env,
        dry_run=args.dry_run,
    )

    # 2. Detect ZBT-2 & enforce multi-dongle safety
    allow_dl = esp32_only
    dev = _select_device_for_cmd(
        args, env, allow_download_mode=allow_dl, dry_run_default_mode="stock"
    )

    in_download = dev.mode == "download"
    if00_port = dev.if00_port
    if not in_download:
        assert if00_port is not None

    # 3. NVS-wipe interlock: refuse to flash 0x0 merged image onto an already-running Open-MultiPAN stick
    is_open_multipan = dev.mode == "open-multipan"
    if not is_open_multipan and not in_download and not args.dry_run:
        assert if00_port is not None
        probe_verified = False
        probe_err: Optional[str] = None
        try:
            probe = probe_bridge_status(if00_port, env)
            telem = probe.get("telemetry", {})
            ver = str(telem.get("version", ""))
            has_omp_stats = any(
                k in telem
                for k in (
                    "uart_tx_drops",
                    "uart_frame_err",
                    "nvs_writes",
                    "min_free_heap",
                    "usb_tx_drops_if00",
                    "variant",
                )
            )
            if "open-multipan" in ver.lower() or has_omp_stats:
                is_open_multipan = True
                probe_verified = True
            elif telem:
                probe_verified = True
        except Exception as exc:
            probe_err = str(exc)

        if dev.mode == "unknown" and not probe_verified and not args.force_wipe_nvs:
            detail = f" ({probe_err})" if probe_err else " (empty telemetry response)"
            raise Zbt2Error(
                f"Could not verify firmware identity on {if00_port}{detail}.\n"
                "Refusing to flash 0x0 (_merged.bin) onto an unverified port because it could wipe "
                "paired Zigbee devices (NVS at 0x9000) on an Open-MultiPAN stick.\n"
                "  - Ensure OTBR/ZHA/Zigbee2MQTT are stopped and you targeted the if00 port.\n"
                "  - Or pass --force-wipe-nvs to override and flash 0x0 anyway."
            )

    if is_open_multipan and not args.force_wipe_nvs:
        raise Zbt2Error(
            "Refusing to flash 0x0 (_merged.bin) onto an already-running Open-MultiPAN ZBT-2!\n"
            "Writing at 0x0 overwrites 0x9000 and WIPES your paired Zigbee devices (NVS).\n"
            "  - To upgrade safely while preserving Zigbee devices, run:\n"
            "      python3 scripts/zbt2_flash.py upgrade\n"
            "  - To intentionally wipe NVS and perform a clean factory reinstall, re-run with:\n"
            "      --force-wipe-nvs"
        )

    esp32_segments = [(OFFSET_FACTORY, files[esp32_filename])]
    planned_dl_port = dev.download_port if in_download and dev.download_port else "<303a:0009_PORT>"
    planned_esp_cmd = build_esptool_flash_cmd(
        esptool_cmd, esptool_major, planned_dl_port, esp32_segments
    )

    if args.dry_run:
        print(f"[dry-run] Open-MultiPAN Install ({fw_label}, variant={args.variant}, esp32_only={esp32_only})")
        print(f"  1. Verify SHA-256 against {SHA256SUMS_FILENAME} for: {', '.join(required_files)}")
        step = 2
        if not esp32_only:
            assert if00_port is not None
            mg24_cmd = build_mg24_flash_cmd(usf_cmd, if00_port, files[MG24_GBL_FILENAME])
            print(f"  {step}. Send 150->300->1200 + 'bz' on {if00_port}")
            step += 1
            print(f"  {step}. Run MG24 flash : {' '.join(mg24_cmd)}")
            step += 1
        if not in_download:
            print(f"  {step}. Send 150->300->1200 + 'be' on {if00_port}")
            step += 1
            print(f"  {step}. Poll up to 10.0s for ESP32-S3 ROM Download Mode (303a:0009)")
            step += 1
        print(f"  {step}. Run ESP32 flash: {' '.join(planned_esp_cmd)}")
        print_haos_next_steps(dev.serial_number, variant=args.variant, is_upgrade=False)
        return 0

    target_label = dev.download_port if in_download else if00_port
    confirm_action(
        f"Install Open-MultiPAN ({fw_label}, variant={args.variant}) onto ZBT-2 on {target_label}?",
        assume_yes=args.yes,
        dry_run=args.dry_run,
    )

    # Phase 1: MG24 Gecko Bootloader + .gbl flash
    if not esp32_only:
        assert if00_port is not None
        mg24_cmd = build_mg24_flash_cmd(usf_cmd, if00_port, files[MG24_GBL_FILENAME])
        print(f"[Phase 1/2] Entering EFR32MG24 Gecko Bootloader on {if00_port} (150->300->1200 + 'bz') ...")
        send_bootloader_command(if00_port, b"bz", env)
        print(f"[Phase 1/2] Flashing MG24 firmware ({MG24_GBL_FILENAME}) ...")
        rc, out = env.run_cmd(mg24_cmd, False)
        if rc != 0:
            raise Zbt2Error(f"MG24 flash failed with exit code {rc}.\n{out.strip()}")

    # Phase 2: ESP32-S3 ROM Download Mode + 0x0 merged flash
    phase_prefix = "[ESP32-S3]" if esp32_only else "[Phase 2/2]"
    if in_download and dev.download_port:
        dl_port = dev.download_port
        print(f"{phase_prefix} ZBT-2 already in ROM Download Mode (303a:0009 on {dl_port}). Flashing {esp32_filename} at 0x0 ...")
    else:
        assert if00_port is not None
        existing_dl = [
            p.device
            for p in env.list_ports()
            if p.vid == ZBT2_VID and p.pid == ZBT2_PID_DOWNLOAD
        ]
        print(f"{phase_prefix} Rebooting ESP32-S3 into ROM Download Mode on {if00_port} (150->300->1200 + 'be') ...")
        send_bootloader_command(if00_port, b"be", env)
        print(f"{phase_prefix} Waiting up to 10s for ESP32-S3 ROM Download Mode (303a:0009) ...")
        dl_port = wait_for_download_port(env, existing_download_ports=existing_dl)
        print(f"{phase_prefix} Detected 303a:0009 on {dl_port}. Flashing {esp32_filename} at 0x0 ...")
    esp_cmd = build_esptool_flash_cmd(esptool_cmd, esptool_major, dl_port, esp32_segments)
    rc, esp_out = env.run_cmd(esp_cmd, False)
    if rc != 0:
        raise Zbt2Error(f"ESP32-S3 flash failed with exit code {rc}.\n{esp_out.strip()}")

    serial_for_paths = dev.serial_number or extract_mac_from_esptool_output(esp_out)
    print_haos_next_steps(serial_for_paths, variant=args.variant, is_upgrade=False)
    return 0


def _assert_nvs_safe_segments(segments: Sequence[Tuple[str, pathlib.Path]]) -> None:
    """Structural guardrail: upgrade must NEVER write below 0x29000 (NVS lives at 0x9000)."""
    for offset_str, path in segments:
        offset_val = int(offset_str, 16)
        if offset_val < MIN_NVS_SAFE_OFFSET:
            raise Zbt2Error(
                f"INTERNAL SAFETY BLOCK: upgrade refused to write {path.name} at {offset_str} "
                f"(< 0x{MIN_NVS_SAFE_OFFSET:X}, which could overwrite NVS at 0x9000)."
            )


def cmd_upgrade(args: argparse.Namespace, env: ToolEnv) -> int:
    if args.variant != "ncp":
        raise Zbt2Error(
            "The 'upgrade' subcommand only supports NVS-safe onboard NCP upgrades "
            "(0x29000 otadata + 0x30000 app) and refuses '--variant passthrough'.\n"
            "Switching between passthrough (adapter: zoh) and onboard NCP (adapter: zstack / ZHA ZNP) "
            "changes the ESP32-S3 partition table and requires:\n"
            "  python3 scripts/zbt2_flash.py install --force-wipe-nvs"
        )

    required_files = [ESP32_NCP_OTADATA_FILENAME, ESP32_NCP_APP_FILENAME]
    if not args.esp32_only:
        required_files.insert(0, MG24_GBL_FILENAME)

    # 0. Locate external CLI tools BEFORE downloading firmware (fail fast if missing)
    if args.dry_run:
        try:
            usf_cmd = env.find_usf() if not args.esp32_only else []
        except Zbt2Error:
            usf_cmd = ["universal-silabs-flasher"]
        try:
            esptool_cmd, esptool_major = env.find_esptool()
        except Zbt2Error:
            esptool_cmd, esptool_major = (["esptool"], 5)
    else:
        usf_cmd = env.find_usf() if not args.esp32_only else []
        esptool_cmd, esptool_major = env.find_esptool()

    # 1. Fail-closed SHA-256 verification BEFORE touching serial!
    fw_label, files = prepare_firmware_files(
        version=args.version,
        firmware_dir=pathlib.Path(args.firmware_dir) if args.firmware_dir else None,
        required_files=required_files,
        env=env,
        dry_run=args.dry_run,
    )

    # Build strictly NVS-safe ESP32-S3 segments (0x29000 + 0x30000 only)
    esp32_segments: List[Tuple[str, pathlib.Path]] = [
        (OFFSET_OTADATA, files[ESP32_NCP_OTADATA_FILENAME]),
        (OFFSET_NCP_APP, files[ESP32_NCP_APP_FILENAME]),
    ]
    _assert_nvs_safe_segments(esp32_segments)

    # 2. Detect ZBT-2 (allow 303a:0009 download mode directly when --esp32-only is set)
    allow_dl = bool(args.esp32_only)
    dev = _select_device_for_cmd(
        args, env, allow_download_mode=allow_dl, dry_run_default_mode="open-multipan"
    )

    in_download = dev.mode == "download"
    if00_port = dev.if00_port

    # Stock & passthrough interlock: upgrade writes 0x29000 + 0x30000 and requires the 8 MB dual-OTA NCP partition table
    if dev.mode == "stock":
        raise Zbt2Error(
            "Refusing to run 'upgrade' (0x29000 + 0x30000) on a Stock Connect ZBT-2.\n"
            "Stock firmware does not have the 8 MB Open-MultiPAN dual-OTA partition table yet.\n"
            "Run first-time install instead:\n"
            "  python3 scripts/zbt2_flash.py install"
        )

    if not args.dry_run and not in_download:
        assert if00_port is not None
        try:
            probe = probe_bridge_status(if00_port, env)
        except Exception as exc:
            raise Zbt2Error(
                f"Failed to probe ZBT-2 firmware on {if00_port}: {exc}\n"
                "Refusing to run 'upgrade' (0x29000 + 0x30000) without positively confirming "
                "Open-MultiPAN onboard NCP firmware (ensure OTBR/ZHA/Zigbee2MQTT are stopped and target if00)."
            ) from exc

        telem = probe.get("telemetry", {})
        if not telem:
            raise Zbt2Error(
                f"No command-mode telemetry received from {if00_port}.\n"
                "Refusing to run 'upgrade' (0x29000 + 0x30000) without positively confirming "
                "Open-MultiPAN onboard NCP firmware (ensure you targeted if00, not if02)."
            )

        ver = str(telem.get("version", ""))
        variant_val = str(telem.get("variant", "")).lower()
        has_omp_stats = any(
            k in telem
            for k in (
                "uart_tx_drops",
                "uart_frame_err",
                "nvs_writes",
                "min_free_heap",
                "usb_tx_drops_if00",
                "variant",
            )
        )
        if variant_val == "passthrough":
            raise Zbt2Error(
                "Refusing to run 'upgrade' (0x29000 + 0x30000) on an Open-MultiPAN passthrough stick.\n"
                "Switching from passthrough (adapter: zoh) to onboard NCP (adapter: zstack / ZHA ZNP) "
                "requires a full 0x0 install:\n"
                "  python3 scripts/zbt2_flash.py install --force-wipe-nvs"
            )
        if "open-multipan" not in ver.lower() and not has_omp_stats:
            ver_label = f" ({ver})" if ver else ""
            raise Zbt2Error(
                f"Refusing to run 'upgrade' (0x29000 + 0x30000) on Stock ZBT-2 firmware{ver_label}.\n"
                "Run first-time install instead:\n"
                "  python3 scripts/zbt2_flash.py install"
            )

    if not in_download:
        assert if00_port is not None

    planned_dl_port = dev.download_port if in_download and dev.download_port else "<303a:0009_PORT>"
    planned_esp_cmd = build_esptool_flash_cmd(
        esptool_cmd, esptool_major, planned_dl_port, esp32_segments
    )

    if args.dry_run:
        print(f"[dry-run] Open-MultiPAN NVS-Safe Upgrade ({fw_label}, esp32_only={args.esp32_only})")
        print(f"  1. Verify SHA-256 against {SHA256SUMS_FILENAME} for: {', '.join(required_files)}")
        step = 2
        if not args.esp32_only:
            assert if00_port is not None
            mg24_cmd = build_mg24_flash_cmd(usf_cmd, if00_port, files[MG24_GBL_FILENAME])
            print(f"  {step}. Send 150->300->1200 + 'bz' on {if00_port}")
            step += 1
            print(f"  {step}. Run MG24 flash : {' '.join(mg24_cmd)}")
            step += 1
        if not in_download:
            print(f"  {step}. Send 150->300->1200 + 'be' on {if00_port}")
            step += 1
            print(f"  {step}. Poll up to 10.0s for ESP32-S3 ROM Download Mode (303a:0009)")
            step += 1
        print(f"  {step}. Run NVS-safe ESP32 flash (0x29000 + 0x30000): {' '.join(planned_esp_cmd)}")
        print_haos_next_steps(dev.serial_number, variant="ncp", is_upgrade=True)
        return 0

    target_label = dev.download_port if in_download else if00_port
    confirm_action(
        f"Run NVS-safe upgrade ({fw_label}) on ZBT-2 ({target_label})? (Zigbee NVS at 0x9000 will be preserved)",
        assume_yes=args.yes,
        dry_run=args.dry_run,
    )

    if not args.esp32_only:
        assert if00_port is not None
        mg24_cmd = build_mg24_flash_cmd(usf_cmd, if00_port, files[MG24_GBL_FILENAME])
        print(f"[Phase 1/2] Entering EFR32MG24 Gecko Bootloader on {if00_port} (150->300->1200 + 'bz') ...")
        send_bootloader_command(if00_port, b"bz", env)
        print(f"[Phase 1/2] Flashing MG24 firmware ({MG24_GBL_FILENAME}) ...")
        rc, out = env.run_cmd(mg24_cmd, False)
        if rc != 0:
            raise Zbt2Error(f"MG24 flash failed with exit code {rc}.\n{out.strip()}")

    phase_prefix = "[ESP32-S3]" if args.esp32_only else "[Phase 2/2]"
    if in_download and dev.download_port:
        dl_port = dev.download_port
        print(f"{phase_prefix} ZBT-2 already in ROM Download Mode (303a:0009 on {dl_port}). Flashing NVS-safe otadata (0x29000) + app (0x30000) ...")
    else:
        assert if00_port is not None
        existing_dl = [
            p.device
            for p in env.list_ports()
            if p.vid == ZBT2_VID and p.pid == ZBT2_PID_DOWNLOAD
        ]
        print(f"{phase_prefix} Rebooting ESP32-S3 into ROM Download Mode on {if00_port} (150->300->1200 + 'be') ...")
        send_bootloader_command(if00_port, b"be", env)
        print(f"{phase_prefix} Waiting up to 10s for ESP32-S3 ROM Download Mode (303a:0009) ...")
        dl_port = wait_for_download_port(env, existing_download_ports=existing_dl)
        print(f"{phase_prefix} Detected 303a:0009 on {dl_port}. Flashing NVS-safe otadata (0x29000) + app (0x30000) ...")
    esp_cmd = build_esptool_flash_cmd(esptool_cmd, esptool_major, dl_port, esp32_segments)
    rc, esp_out = env.run_cmd(esp_cmd, False)
    if rc != 0:
        raise Zbt2Error(f"ESP32-S3 NVS-safe upgrade failed with exit code {rc}.\n{esp_out.strip()}")

    serial_for_paths = dev.serial_number or extract_mac_from_esptool_output(esp_out)
    print_haos_next_steps(serial_for_paths, variant="ncp", is_upgrade=True)
    return 0


def cmd_revert(args: argparse.Namespace, env: ToolEnv) -> int:
    mg24_gbl: Optional[pathlib.Path] = None
    esp32_bin: Optional[pathlib.Path] = None

    if args.mg24_gbl:
        mg24_gbl = pathlib.Path(args.mg24_gbl).expanduser().resolve()
        if not mg24_gbl.is_file():
            raise Zbt2Error(f"--mg24-gbl file not found: {mg24_gbl}")
    if args.esp32_bin:
        esp32_bin = pathlib.Path(args.esp32_bin).expanduser().resolve()
        if not esp32_bin.is_file():
            raise Zbt2Error(f"--esp32-bin file not found: {esp32_bin}")

    allow_dl = mg24_gbl is None
    dev = _select_device_for_cmd(
        args, env, allow_download_mode=allow_dl, dry_run_default_mode="open-multipan"
    )

    usf_cmd: List[str] = []
    if mg24_gbl is not None:
        if args.dry_run:
            try:
                usf_cmd = env.find_usf()
            except Zbt2Error:
                usf_cmd = ["universal-silabs-flasher"]
        else:
            usf_cmd = env.find_usf()

    esptool_cmd: List[str] = []
    esptool_major = 5
    if esp32_bin is not None:
        if args.dry_run:
            try:
                esptool_cmd, esptool_major = env.find_esptool()
            except Zbt2Error:
                esptool_cmd, esptool_major = (["esptool"], 5)
        else:
            esptool_cmd, esptool_major = env.find_esptool()

    if args.dry_run:
        print("[dry-run] Connect ZBT-2 Revert to Stock")
        step = 1
        if mg24_gbl is not None:
            mg24_cmd = build_mg24_flash_cmd(usf_cmd, dev.if00_port or "<IF00>", mg24_gbl)
            print(f"  {step}. Send 150->300->1200 + 'bz' on {dev.if00_port}")
            step += 1
            print(f"  {step}. Run MG24 flash: {' '.join(mg24_cmd)}")
            step += 1
        if dev.mode != "download":
            print(f"  {step}. Send 150->300->1200 + 'be' on {dev.if00_port}")
            step += 1
            print(f"  {step}. Poll up to 10.0s for ESP32-S3 ROM Download Mode (303a:0009)")
            step += 1
        if esp32_bin is not None:
            esp_cmd = build_esptool_flash_cmd(
                esptool_cmd, esptool_major, "<303a:0009_PORT>", [(OFFSET_FACTORY, esp32_bin)]
            )
            print(f"  {step}. Run ESP32 stock flash at 0x0: {' '.join(esp_cmd)}")
        else:
            print(f"  {step}. Download official stock ESP32-S3 image from {NABU_CASA_ESP32_RELEASES_URL}")
            print("     and flash with: python3 scripts/zbt2_flash.py revert --esp32-bin <STOCK_BIN>")
        return 0

    confirm_action(
        f"Revert ZBT-2 ({dev.if00_port or dev.download_port}) to stock Nabu Casa firmware?",
        assume_yes=args.yes,
        dry_run=args.dry_run,
    )

    if mg24_gbl is not None:
        assert dev.if00_port is not None
        print(f"[Revert 1/2] Entering EFR32MG24 Gecko Bootloader on {dev.if00_port} (150->300->1200 + 'bz') ...")
        send_bootloader_command(dev.if00_port, b"bz", env)
        mg24_cmd = build_mg24_flash_cmd(usf_cmd, dev.if00_port, mg24_gbl)
        print(f"[Revert 1/2] Flashing stock MG24 firmware ({mg24_gbl.name}) ...")
        rc, out = env.run_cmd(mg24_cmd, False)
        if rc != 0:
            raise Zbt2Error(f"Stock MG24 flash failed with exit code {rc}.\n{out.strip()}")

    if dev.mode == "download" and dev.download_port:
        dl_port = dev.download_port
    else:
        assert dev.if00_port is not None
        existing_dl = [
            p.device
            for p in env.list_ports()
            if p.vid == ZBT2_VID and p.pid == ZBT2_PID_DOWNLOAD
        ]
        print(f"[Revert] Rebooting ESP32-S3 into ROM Download Mode on {dev.if00_port} (150->300->1200 + 'be') ...")
        send_bootloader_command(dev.if00_port, b"be", env)
        print("[Revert] Waiting up to 10s for ESP32-S3 ROM Download Mode (303a:0009) ...")
        dl_port = wait_for_download_port(env, existing_download_ports=existing_dl)

    if esp32_bin is not None:
        print(f"[Revert] Flashing stock ESP32-S3 image ({esp32_bin.name}) at 0x0 on {dl_port} ...")
        esp_cmd = build_esptool_flash_cmd(
            esptool_cmd, esptool_major, dl_port, [(OFFSET_FACTORY, esp32_bin)]
        )
        rc, out = env.run_cmd(esp_cmd, False)
        if rc != 0:
            raise Zbt2Error(f"Stock ESP32-S3 flash failed with exit code {rc}.\n{out.strip()}")
        print("\nRevert complete! Point OTBR/ZHA/Zigbee2MQTT back to /dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*.")
    else:
        print(f"\nZBT-2 is now in ESP32-S3 ROM Download Mode (303a:0009 on {dl_port}).")
        print("Unplug and replug anytime to exit download mode without changes.")
        print("Download the official stock ESP32-S3 merged binary from:")
        print(f"  {NABU_CASA_ESP32_RELEASES_URL}")
        print(f"(Official MG24 .gbl images: {NABU_CASA_MG24_RELEASES_URL})")
        print("Then flash it with:")
        print("  python3 scripts/zbt2_flash.py revert --esp32-bin <zbt2-esp-bridge.*.factory.bin>")
        print("Or see docs/REVERT_TO_STOCK.md for manual esptool commands.")
    return 0


# ---------------------------------------------------------------------------
# Hardware-Free Self-Test (--self-test)
# ---------------------------------------------------------------------------


class _MockZbt2Serial:
    """In-memory mock of the ZBT-2 ESP32-S3 CDC 0 command-mode FSM."""

    def __init__(
        self,
        port: str,
        baudrate: int,
        timeout: float,
        *,
        version: str = "0.1.0-open-multipan",
        variant: Optional[str] = "ncp",
        uart_frame_err: int = 0,
        telem_mode: str = "v2",  # "v2" | "v1" | "timeout" | "unsupported"
        chan_mode: str = "ok",  # "ok" | "mismatch" | "timeout" | "unsupported"
        on_command: Optional[Callable[[bytes], None]] = None,
    ) -> None:
        self.port = port
        self._baudrate = baudrate
        self.timeout: Optional[float] = timeout
        self.baud_history: List[int] = [baudrate]
        self.writes: List[bytes] = []
        self.closed = False
        self.cmd_mode_active = False
        self._magic_idx = 1 if baudrate == MAGIC_BAUDS[0] else 0
        self._rx_queue: List[bytes] = []
        self._version = version
        self._variant = variant
        self._uart_frame_err = uart_frame_err
        self._telem_mode = telem_mode
        self._chan_mode = chan_mode
        self._on_command = on_command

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
        if self.cmd_mode_active:
            if data == b"i":
                self._rx_queue.append(f"USB2UART bridge\r\nversion {self._version}\r\n".encode("utf-8"))
            elif data == b"s":
                if "open-multipan" in self._version.lower():
                    variant_kv = f" variant={self._variant}" if self._variant else ""
                    self._rx_queue.append(
                        (
                            "usb_tx_drops=0,0 uart_tx_drops=0 uart_rx_ovf=0 "
                            f"uart_frame_err={self._uart_frame_err} "
                            "nvs_writes=12 nvs_max_write_us=420 "
                            f"min_free_heap=150000 reset_reason=1{variant_kv}\r\n"
                        ).encode("utf-8")
                    )
            elif data == b"t":
                if "open-multipan" in self._version.lower():
                    if self._telem_mode == "v2":
                        self._rx_queue.append(
                            (
                                "mg24_ver=2 rx_frames=1200 tx_frames=800 fcs_drops=3 "
                                "cca_fail=4 tx_aborted=1 acks_dropped=0 "
                                "eusart_rxof=0 rx_fifo_ovf=0 active_ch=15 req_ch=15,15\r\n"
                            ).encode("utf-8")
                        )
                    elif self._telem_mode == "v1":
                        self._rx_queue.append(
                            (
                                "mg24_ver=1 rx_frames=500 tx_frames=300 fcs_drops=2 "
                                "cca_fail=0 tx_aborted=0 acks_dropped=0 "
                                "eusart_rxof=1 rx_fifo_ovf=0 active_ch=0 req_ch=0,0\r\n"
                            ).encode("utf-8")
                        )
                    elif self._telem_mode == "timeout":
                        self._rx_queue.append(b"mg24_telem=timeout\r\n")
                    # "unsupported" returns no bytes (older firmware behavior)
            elif data == b"c":
                if "open-multipan" in self._version.lower():
                    if self._chan_mode == "ok":
                        self._rx_queue.append(
                            b"active_ch=15 req_thread=15 req_zigbee=15 flags=3\r\n"
                        )
                    elif self._chan_mode == "mismatch":
                        self._rx_queue.append(
                            b"active_ch=15 req_thread=15 req_zigbee=20 flags=1\r\n"
                        )
                    elif self._chan_mode == "timeout":
                        self._rx_queue.append(b"chan_query=timeout\r\n")
                    # "unsupported" returns no bytes (older firmware behavior)
            elif data in (b"bz", b"be", b"x"):
                self.cmd_mode_active = False
            if self._on_command:
                self._on_command(data)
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


def _write_test_bundle(root: pathlib.Path) -> None:
    payloads = {
        MG24_GBL_FILENAME: b"MOCK-MG24-GBL-PAYLOAD",
        ESP32_NCP_MERGED_FILENAME: b"MOCK-ESP32-NCP-MERGED-PAYLOAD",
        ESP32_NCP_OTADATA_FILENAME: b"MOCK-ESP32-NCP-OTADATA-PAYLOAD",
        ESP32_NCP_APP_FILENAME: b"MOCK-ESP32-NCP-APP-PAYLOAD",
        ESP32_PASSTHROUGH_MERGED_FILENAME: b"MOCK-ESP32-PASSTHROUGH-MERGED-PAYLOAD",
    }
    lines: List[str] = []
    for name, data in payloads.items():
        (root / name).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        lines.append(f"{digest}  {name}")
    (root / SHA256SUMS_FILENAME).write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_self_test() -> int:
    """Comprehensive hardware-free & zero-pip-dependency verification."""
    checks_passed = 0

    # 1. MAC / Serial -> /dev/serial/by-id/ formatting
    p0, p2 = format_haos_by_id_paths("aa:bb:cc:dd:ee:ff")
    assert p0 == "/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_AABBCCDDEEFF-if00", p0
    assert p2 == "/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_AABBCCDDEEFF-if02", p2
    assert format_haos_by_id_paths("01-23-45-67-89-ab")[0].endswith("_0123456789AB-if00")
    assert extract_mac_from_esptool_output("Chip is ESP32-S3\nMAC: 10:20:30:aa:bb:cc\n") == "102030AABBCC"
    checks_passed += 1

    # 2. esptool v4 vs v5 command generation & version parsing
    assert parse_esptool_major_version("esptool.py v4.8.1\n") == 4
    assert parse_esptool_major_version("esptool v5.0.0\n") == 5
    segs = [(OFFSET_OTADATA, pathlib.Path("ota.bin")), (OFFSET_NCP_APP, pathlib.Path("app.bin"))]
    cmd_v5 = build_esptool_flash_cmd(["esptool"], 5, "/dev/ttyACM0", segs)
    assert cmd_v5 == [
        "esptool", "--chip", "esp32s3", "--port", "/dev/ttyACM0",
        "--before", "default-reset", "--after", "watchdog-reset",
        "write-flash", "--flash-mode", "dio", "--flash-size", "8MB", "--flash-freq", "80m",
        "0x29000", "ota.bin", "0x30000", "app.bin",
    ], cmd_v5
    cmd_v4 = build_esptool_flash_cmd(["esptool.py"], 4, "COM9", segs)
    assert cmd_v4 == [
        "esptool.py", "--chip", "esp32s3", "--port", "COM9",
        "--before", "default_reset", "--after", "watchdog_reset",
        "write_flash", "--flash_mode", "dio", "--flash_size", "8MB", "--flash_freq", "80m",
        "0x29000", "ota.bin", "0x30000", "app.bin",
    ], cmd_v4

    # 2b. universal-silabs-flasher >= 1.3.0 requires plural --probe-methods (NEVER legacy --probe-method)
    mg24_cmd = build_mg24_flash_cmd(["universal-silabs-flasher"], "/dev/ttyACM0", pathlib.Path("fw.gbl"))
    assert mg24_cmd == [
        "universal-silabs-flasher",
        "--device", "/dev/ttyACM0",
        "--probe-methods", "bootloader:115200",
        "flash", "--firmware", "fw.gbl",
    ], mg24_cmd
    assert "--probe-method" not in mg24_cmd, f"Legacy singular --probe-method must never be emitted: {mg24_cmd}"
    checks_passed += 1

    # 3. Port selection: Linux (:1.0 / :1.2), Windows (MI_00 / MI_02), and by-id (-if00 / -if02)
    linux_ports = [
        PortInfo("/dev/ttyACM1", ZBT2_VID, ZBT2_PID_APP, "aabbccddeeff", "Open-MultiPAN", "ZBT-2", location="1-2:1.2"),
        PortInfo("/dev/ttyACM0", ZBT2_VID, ZBT2_PID_APP, "aabbccddeeff", "Open-MultiPAN", "ZBT-2", location="1-2:1.0"),
    ]
    dev_linux = select_target_device(linux_ports)
    assert dev_linux.mode == "open-multipan"
    assert dev_linux.if00_port == "/dev/ttyACM0" and dev_linux.if02_port == "/dev/ttyACM1"
    assert dev_linux.serial_number == "AABBCCDDEEFF"

    win_ports = [
        PortInfo("COM6", ZBT2_VID, ZBT2_PID_APP, "112233445566", "Open-MultiPAN", hwid="USB VID:PID=303A:831A&MI_02\\1"),
        PortInfo("COM5", ZBT2_VID, ZBT2_PID_APP, "112233445566", "Open-MultiPAN", hwid="USB VID:PID=303A:831A&MI_00\\1"),
    ]
    dev_win = select_target_device(win_ports)
    assert dev_win.mode == "open-multipan"
    assert dev_win.if00_port == "COM5" and dev_win.if02_port == "COM6"

    # Explicit if02 port must be rejected
    try:
        select_target_device(win_ports, explicit_port="COM6")
        raise AssertionError("Expected if02 port to be rejected")
    except Zbt2Error as exc:
        assert "if02" in str(exc) and "COM5" in str(exc)

    # Explicit download-mode port (303a:0009) must be rejected when allow_download_mode=False
    dl_only_ports = [
        PortInfo("/dev/ttyACM9", ZBT2_VID, ZBT2_PID_DOWNLOAD, "AABBCCDDEEFF", location="1-2:1.0")
    ]
    try:
        select_target_device(dl_only_ports, explicit_port="/dev/ttyACM9", allow_download_mode=False)
        raise AssertionError("Expected explicit download-mode port to be rejected when allow_download_mode=False")
    except Zbt2Error as exc:
        assert "303a:0009" in str(exc)
    dev_dl_explicit = select_target_device(dl_only_ports, explicit_port="/dev/ttyACM9", allow_download_mode=True)
    assert dev_dl_explicit.mode == "download" and dev_dl_explicit.download_port == "/dev/ttyACM9"
    checks_passed += 1

    # 4. Multi-dongle refusal
    dual_dongle_ports = [
        PortInfo("/dev/ttyACM0", ZBT2_VID, ZBT2_PID_APP, "111111111111", "Nabu Casa", location="1-1:1.0"),
        PortInfo("/dev/ttyACM1", ZBT2_VID, ZBT2_PID_APP, "222222222222", "Nabu Casa", location="1-2:1.0"),
    ]
    try:
        select_target_device(dual_dongle_ports)
        raise AssertionError("Expected multi-dongle refusal")
    except Zbt2Error as exc:
        assert "Multiple Connect ZBT-2 devices" in str(exc) and "--port" in str(exc)
    picked = select_target_device(dual_dongle_ports, explicit_port="/dev/ttyACM1")
    assert picked.serial_number == "222222222222" and picked.if00_port == "/dev/ttyACM1"
    checks_passed += 1

    # 5. SHA-256 verification (valid, tampered fail-closed, missing entry fail-closed)
    with tempfile.TemporaryDirectory(prefix="zbt2_flash_selftest_") as td:
        fw_dir = pathlib.Path(td)
        _write_test_bundle(fw_dir)
        verified = verify_firmware_bundle(fw_dir, [MG24_GBL_FILENAME, ESP32_NCP_MERGED_FILENAME])
        assert verified[MG24_GBL_FILENAME].is_file()

        # Tamper with file -> must fail closed
        (fw_dir / MG24_GBL_FILENAME).write_bytes(b"TAMPERED-BYTES")
        try:
            verify_firmware_bundle(fw_dir, [MG24_GBL_FILENAME])
            raise AssertionError("Expected SHA-256 mismatch failure")
        except Zbt2Error as exc:
            assert "SHA-256 mismatch" in str(exc)

        # Restore clean bundle for end-to-end subcommand tests
        _write_test_bundle(fw_dir)
        checks_passed += 1

        # 6. NVS-wipe interlock: install refuses Open-MultiPAN without --force-wipe-nvs
        serial_opens: List[str] = []
        ran_cmds: List[List[str]] = []
        in_download_mode = {"active": False}

        def omp_ports() -> List[PortInfo]:
            if in_download_mode["active"]:
                return [PortInfo("/dev/ttyACM9", ZBT2_VID, ZBT2_PID_DOWNLOAD, "AABBCCDDEEFF", location="1-2:1.0")]
            return list(linux_ports)

        def make_env(
            version: str = "0.1.0-open-multipan",
            ports_fn: Optional[PortLister] = None,
            variant: Optional[str] = "ncp",
            uart_frame_err: int = 0,
            telem_mode: str = "v2",
            chan_mode: str = "ok",
        ) -> ToolEnv:
            clock = {"t": 0.0}

            def _ser_factory(port: str, baud: int, timeout: float) -> SerialLike:
                serial_opens.append(port)

                def _on_cmd(cmd: bytes) -> None:
                    if cmd == b"be":
                        in_download_mode["active"] = True

                return _MockZbt2Serial(
                    port,
                    baud,
                    timeout,
                    version=version,
                    variant=variant,
                    uart_frame_err=uart_frame_err,
                    telem_mode=telem_mode,
                    chan_mode=chan_mode,
                    on_command=_on_cmd,
                )

            def _runner(argv: Sequence[str], capture: bool) -> Tuple[int, str]:
                ran_cmds.append(list(argv))
                return (0, "MAC: aa:bb:cc:dd:ee:ff\n")

            def _sleep(sec: float) -> None:
                clock["t"] += sec

            return ToolEnv(
                list_ports=ports_fn or omp_ports,
                serial_factory=_ser_factory,
                run_cmd=_runner,
                sleep=_sleep,
                monotonic=lambda: clock["t"],
                find_esptool=lambda: (["esptool"], 5),
                find_usf=lambda: ["universal-silabs-flasher"],
            )

        parser = build_arg_parser()
        env_omp = make_env()

        # 6a. install on Open-MultiPAN WITHOUT --force-wipe-nvs -> must refuse before flashing!
        args_blocked = parser.parse_args(["install", "--firmware-dir", str(fw_dir), "--yes"])
        try:
            cmd_install(args_blocked, env_omp)
            raise AssertionError("Expected install to refuse Open-MultiPAN without --force-wipe-nvs")
        except Zbt2Error as exc:
            assert "upgrade" in str(exc) and "--force-wipe-nvs" in str(exc)
        assert not ran_cmds, f"No flash command should have run: {ran_cmds}"

        # 6b. install on Open-MultiPAN WITH --force-wipe-nvs -> succeeds (MG24 + 0x0 merged)
        in_download_mode["active"] = False
        ran_cmds.clear()
        args_forced = parser.parse_args(["install", "--firmware-dir", str(fw_dir), "--force-wipe-nvs", "--yes"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert cmd_install(args_forced, env_omp) == 0
        assert "/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_AABBCCDDEEFF-if00" in buf.getvalue()
        assert "/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_AABBCCDDEEFF-if02" in buf.getvalue()
        assert len(ran_cmds) == 2, ran_cmds
        assert "--probe-methods" in ran_cmds[0] and "bootloader:115200" in ran_cmds[0]
        assert "0x0" in ran_cmds[1] and ran_cmds[1][-1].endswith(ESP32_NCP_MERGED_FILENAME)

        # 6c. install --variant passthrough on Stock ZBT-2 -> flashes bridge_merged.bin at 0x0
        stock_ports_list = [
            PortInfo("/dev/ttyACM0", ZBT2_VID, ZBT2_PID_APP, "AABBCCDDEEFF", "Nabu Casa", "ZBT-2", location="1-2:1.0")
        ]
        in_download_mode["active"] = False
        ran_cmds.clear()
        env_stock = make_env(
            version="0.9.0-stock",
            ports_fn=lambda: (
                [PortInfo("/dev/ttyACM9", ZBT2_VID, ZBT2_PID_DOWNLOAD, "AABBCCDDEEFF")]
                if in_download_mode["active"]
                else stock_ports_list
            ),
        )
        args_pt = parser.parse_args(
            ["install", "--firmware-dir", str(fw_dir), "--variant", "passthrough", "--yes"]
        )
        with contextlib.redirect_stdout(io.StringIO()):
            assert cmd_install(args_pt, env_stock) == 0
        assert "0x0" in ran_cmds[1] and ran_cmds[1][-1].endswith(ESP32_PASSTHROUGH_MERGED_FILENAME)
        checks_passed += 1

        # 7. upgrade: refuses --variant passthrough; strictly writes 0x29000 + 0x30000
        args_up_pt = parser.parse_args(
            ["upgrade", "--firmware-dir", str(fw_dir), "--variant", "passthrough", "--yes"]
        )
        try:
            cmd_upgrade(args_up_pt, env_omp)
            raise AssertionError("Expected upgrade to refuse --variant passthrough")
        except Zbt2Error as exc:
            assert "passthrough" in str(exc) and "--force-wipe-nvs" in str(exc)

        in_download_mode["active"] = False
        ran_cmds.clear()
        args_up = parser.parse_args(["upgrade", "--firmware-dir", str(fw_dir), "--yes"])
        with contextlib.redirect_stdout(io.StringIO()):
            assert cmd_upgrade(args_up, env_omp) == 0
        assert len(ran_cmds) == 2, ran_cmds
        esp_up_cmd = ran_cmds[1]
        assert "0x0" not in esp_up_cmd
        assert OFFSET_OTADATA in esp_up_cmd and OFFSET_NCP_APP in esp_up_cmd
        assert any(tok.endswith(ESP32_NCP_OTADATA_FILENAME) for tok in esp_up_cmd)
        assert any(tok.endswith(ESP32_NCP_APP_FILENAME) for tok in esp_up_cmd)

        # 7b. upgrade --esp32-only skips MG24 flash
        in_download_mode["active"] = False
        ran_cmds.clear()
        args_up_esp = parser.parse_args(["upgrade", "--firmware-dir", str(fw_dir), "--esp32-only", "--yes"])
        with contextlib.redirect_stdout(io.StringIO()):
            assert cmd_upgrade(args_up_esp, env_omp) == 0
        assert len(ran_cmds) == 1 and OFFSET_OTADATA in ran_cmds[0] and OFFSET_NCP_APP in ran_cmds[0]

        # 7c. upgrade refuses Stock ZBT-2 and Passthrough Open-MultiPAN sticks
        in_download_mode["active"] = False
        ran_cmds.clear()
        args_up_stock = parser.parse_args(["upgrade", "--firmware-dir", str(fw_dir), "--yes"])
        try:
            cmd_upgrade(args_up_stock, env_stock)
            raise AssertionError("Expected upgrade to refuse Stock ZBT-2")
        except Zbt2Error as exc:
            assert "Stock" in str(exc) and "install" in str(exc)
        assert not ran_cmds

        env_pt = make_env(version="0.1.0-open-multipan", variant="passthrough")
        try:
            cmd_upgrade(args_up_stock, env_pt)
            raise AssertionError("Expected upgrade to refuse passthrough Open-MultiPAN stick")
        except Zbt2Error as exc:
            assert "passthrough" in str(exc) and "--force-wipe-nvs" in str(exc)
        assert not ran_cmds

        # 7d. upgrade --esp32-only and install --esp32-only accept download mode (303a:0009) directly
        env_dl = make_env(ports_fn=lambda: list(dl_only_ports))
        serial_opens.clear()
        ran_cmds.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            assert cmd_upgrade(args_up_esp, env_dl) == 0
        assert not serial_opens, f"Direct download-mode upgrade must not open serial: {serial_opens}"
        assert len(ran_cmds) == 1 and "/dev/ttyACM9" in ran_cmds[0]
        assert OFFSET_OTADATA in ran_cmds[0] and OFFSET_NCP_APP in ran_cmds[0]

        serial_opens.clear()
        ran_cmds.clear()
        args_inst_esp = parser.parse_args(["install", "--firmware-dir", str(fw_dir), "--esp32-only", "--yes"])
        with contextlib.redirect_stdout(io.StringIO()):
            assert cmd_install(args_inst_esp, env_dl) == 0
        assert not serial_opens, f"Direct download-mode install must not open serial: {serial_opens}"
        assert len(ran_cmds) == 1 and "/dev/ttyACM9" in ran_cmds[0]
        assert OFFSET_FACTORY in ran_cmds[0] and ran_cmds[0][-1].endswith(ESP32_NCP_MERGED_FILENAME)
        checks_passed += 1

        # 8. status & revert subcommands
        in_download_mode["active"] = False
        args_st = parser.parse_args(["status", "--json"])
        st_buf = io.StringIO()
        with contextlib.redirect_stdout(st_buf):
            assert cmd_status(args_st, env_omp) == 0
        st_json = json.loads(st_buf.getvalue())
        assert st_json["mode"] == "open-multipan"
        assert st_json["variant"] == "ncp"
        assert st_json["haos_by_id_if00"].endswith("_AABBCCDDEEFF-if00")
        assert st_json["telemetry"]["version"] == "0.1.0-open-multipan"

        # Human status output: variant line + stock paths header
        st_human_buf = io.StringIO()
        with contextlib.redirect_stdout(st_human_buf):
            assert cmd_status(parser.parse_args(["status"]), env_omp) == 0
        assert "Variant       : onboard NCP (ncp)" in st_human_buf.getvalue()
        assert "HAOS /dev/serial/by-id/ Paths:\n" in st_human_buf.getvalue()

        st_pt_buf = io.StringIO()
        with contextlib.redirect_stdout(st_pt_buf):
            assert cmd_status(parser.parse_args(["status"]), env_pt) == 0
        assert "Variant       : passthrough" in st_pt_buf.getvalue()

        st_stock_buf = io.StringIO()
        with contextlib.redirect_stdout(st_stock_buf):
            assert cmd_status(parser.parse_args(["status"]), env_stock) == 0
        assert "HAOS /dev/serial/by-id/ Paths (after Open-MultiPAN install):" in st_stock_buf.getvalue()
        assert "LED stays off" in buf.getvalue()

        in_download_mode["active"] = False
        ran_cmds.clear()
        args_rev_web = parser.parse_args(["revert", "--yes"])
        rev_buf = io.StringIO()
        with contextlib.redirect_stdout(rev_buf):
            assert cmd_revert(args_rev_web, env_omp) == 0
        assert in_download_mode["active"] and not ran_cmds
        assert NABU_CASA_ESP32_RELEASES_URL in rev_buf.getvalue()

        in_download_mode["active"] = False
        ran_cmds.clear()
        stock_esp = fw_dir / "zbt2_stock_esp32s3_merged.bin"
        stock_esp.write_bytes(b"MOCK-STOCK-ESP32")
        args_rev_bin = parser.parse_args(
            ["revert", "--mg24-gbl", str(fw_dir / MG24_GBL_FILENAME), "--esp32-bin", str(stock_esp), "--yes"]
        )
        with contextlib.redirect_stdout(io.StringIO()):
            assert cmd_revert(args_rev_bin, env_omp) == 0
        assert len(ran_cmds) == 2 and "0x0" in ran_cmds[1]
        checks_passed += 1

        # 9. Security hardening: path-traversal tag rejection, HTTPS-only redirects, size-cap enforcement
        for bad_tag in ("../../evil", "/tmp/evil", ".hidden", "v1\\evil", "v1/../../etc", "a..b", ""):
            try:
                validate_release_tag(bad_tag)
                raise AssertionError(f"Expected bad tag {bad_tag!r} to be rejected")
            except Zbt2Error:
                pass
            try:
                resolve_cache_dir(bad_tag, cache_root=fw_dir)
                raise AssertionError(f"Expected resolve_cache_dir({bad_tag!r}) to fail")
            except Zbt2Error:
                pass
        good_dir = resolve_cache_dir("v0.2.4-rc1", cache_root=fw_dir)
        assert good_dir.is_relative_to(fw_dir.resolve()) and good_dir.name == "v0.2.4-rc1"

        redir = _HttpsOnlyRedirectHandler()
        dummy_req = urllib.request.Request("https://github.com/gregoreesmaa/open-multipan/releases/latest")
        for bad_url in ("http://evil.example/fw.bin", "file:///etc/passwd", "ftp://example.com/fw.bin"):
            try:
                redir.redirect_request(dummy_req, io.BytesIO(b""), 302, "Found", {}, bad_url)
                raise AssertionError(f"Expected non-HTTPS redirect {bad_url!r} to be rejected")
            except Zbt2Error as exc:
                assert "non-HTTPS redirect" in str(exc)
        ok_req = redir.redirect_request(
            dummy_req, io.BytesIO(b""), 302, "Found", {}, "https://objects.githubusercontent.com/fw.bin"
        )
        assert ok_req is not None and ok_req.full_url == "https://objects.githubusercontent.com/fw.bin"

        cap_out = io.BytesIO()
        assert _copy_stream_with_limit(io.BytesIO(b"A" * 16), cap_out, 16, "exact") == 16
        assert cap_out.getvalue() == b"A" * 16
        try:
            _copy_stream_with_limit(io.BytesIO(b"B" * 17), io.BytesIO(), 16, "oversized")
            raise AssertionError("Expected oversized stream to be rejected")
        except Zbt2Error as exc:
            assert "exceeded maximum allowed size" in str(exc)
        checks_passed += 1

        # 10. Fail-closed unknown-probe interlock (install & upgrade) and --dry-run -if02/multi-dongle propagation
        class _SilentSerial(_MockZbt2Serial):
            def write(self, data: bytes) -> int:
                self.writes.append(data)
                if data in (b"bz", b"be", b"x"):
                    self.cmd_mode_active = False
                if self._on_command:
                    self._on_command(data)
                return len(data)

        def _make_unresponsive_env(raise_on_open: bool = False) -> ToolEnv:
            clock = {"t": 0.0}

            def _ser(port: str, baud: int, timeout: float) -> SerialLike:
                if raise_on_open:
                    raise OSError("Device busy")
                return _SilentSerial(port, baud, timeout)

            return ToolEnv(
                list_ports=lambda: [],
                serial_factory=_ser,
                run_cmd=lambda argv, capture: (ran_cmds.append(list(argv)) or (0, "MAC: aa:bb:cc:dd:ee:ff\n")),
                sleep=lambda sec: clock.__setitem__("t", clock["t"] + sec),
                monotonic=lambda: clock["t"],
                find_esptool=lambda: (["esptool"], 5),
                find_usf=lambda: ["universal-silabs-flasher"],
            )

        for err_mode in (False, True):
            env_unknown = _make_unresponsive_env(raise_on_open=err_mode)
            ran_cmds.clear()
            args_unk_inst = parser.parse_args(
                ["install", "--port", "/dev/custom_zbt2", "--firmware-dir", str(fw_dir), "--yes"]
            )
            try:
                cmd_install(args_unk_inst, env_unknown)
                raise AssertionError("Expected install to fail closed on unverified unknown port")
            except Zbt2Error as exc:
                assert "--force-wipe-nvs" in str(exc)
            assert not ran_cmds

            args_unk_up = parser.parse_args(
                ["upgrade", "--port", "/dev/custom_zbt2", "--firmware-dir", str(fw_dir), "--yes"]
            )
            try:
                cmd_upgrade(args_unk_up, env_unknown)
                raise AssertionError("Expected upgrade to fail closed when probe fails or returns empty")
            except Zbt2Error as exc:
                assert "upgrade" in str(exc)
            assert not ran_cmds

        # --dry-run must still reject explicit -if02 and multi-dongle ambiguity (including status)
        env_empty = make_env(ports_fn=lambda: [])
        for subcmd in ("status", "install", "upgrade", "revert"):
            args_dry_if02 = parser.parse_args(
                [subcmd, "--dry-run", "--port", "/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_AABBCCDDEEFF-if02"]
            )
            try:
                if subcmd == "status":
                    cmd_status(args_dry_if02, env_empty)
                elif subcmd == "install":
                    cmd_install(args_dry_if02, env_empty)
                elif subcmd == "upgrade":
                    cmd_upgrade(args_dry_if02, env_empty)
                else:
                    cmd_revert(args_dry_if02, env_empty)
                raise AssertionError(f"Expected {subcmd} --dry-run to reject -if02")
            except Zbt2Error as exc:
                assert "if02" in str(exc)

        # status --dry-run works stdlib-only (even when list_ports raises Zbt2Error due to missing pyserial)
        def _missing_pyserial() -> List[PortInfo]:
            raise Zbt2Error("pyserial is required to auto-detect ZBT-2 serial ports.")

        env_no_pyserial = make_env(ports_fn=_missing_pyserial)
        dry_st_buf = io.StringIO()
        with contextlib.redirect_stdout(dry_st_buf):
            assert cmd_status(parser.parse_args(["status", "--dry-run", "--json"]), env_no_pyserial) == 0
        dry_st_json = json.loads(dry_st_buf.getvalue())
        assert dry_st_json["mode"] == "unknown" and dry_st_json["if00_port"] == "<AUTO_DETECTED_IF00>"

        # OSError during serial open or bootloader command write must surface as actionable Zbt2Error
        try:
            enter_command_mode(
                "/dev/ttyACM0",
                serial_factory=lambda p, b, t: (_ for _ in ()).throw(PermissionError("Permission denied")),
                sleep_fn=lambda _s: None,
            )
            raise AssertionError("Expected enter_command_mode to wrap PermissionError as Zbt2Error")
        except Zbt2Error as exc:
            msg = str(exc)
            assert "/dev/ttyACM0" in msg and "OTBR" in msg and "dialout" in msg and "70-open-multipan-zbt2.rules" in msg

        class _WriteFailSerial(_MockZbt2Serial):
            def write(self, data: bytes) -> int:
                raise OSError("I/O write error")

        env_write_fail = ToolEnv(
            list_ports=lambda: [],
            serial_factory=lambda p, b, t: _WriteFailSerial(p, b, t),
            run_cmd=lambda argv, capture: (0, ""),
            sleep=lambda _s: None,
            monotonic=lambda: 0.0,
        )
        try:
            send_bootloader_command("/dev/ttyACM0", b"bz", env_write_fail)
            raise AssertionError("Expected send_bootloader_command to wrap write OSError as Zbt2Error")
        except Zbt2Error as exc:
            msg = str(exc)
            assert "/dev/ttyACM0" in msg and "OTBR" in msg and "dialout" in msg and "70-open-multipan-zbt2.rules" in msg

        env_multi = make_env(ports_fn=lambda: list(dual_dongle_ports))
        try:
            cmd_install(parser.parse_args(["install", "--dry-run"]), env_multi)
            raise AssertionError("Expected install --dry-run to propagate multi-dongle error")
        except Zbt2Error as exc:
            assert "Multiple Connect ZBT-2 devices" in str(exc)
        checks_passed += 1

        # 11. 's'/'t'/'c' telemetry parsing, V2/V1/timeout/legacy fallback, channel consensus
        raw_sample = (
            "USB2UART bridge\r\nversion 0.2.5-open-multipan\r\n"
            "usb_tx_drops=1,2 uart_tx_drops=3 uart_rx_ovf=4 uart_frame_err=5 "
            "nvs_writes=10 nvs_max_write_us=700 min_free_heap=140000 reset_reason=1 variant=ncp\r\n"
            "mg24_ver=2 rx_frames=1000 tx_frames=500 fcs_drops=7 cca_fail=11 tx_aborted=2 "
            "acks_dropped=3 eusart_rxof=4 rx_fifo_ovf=5 active_ch=15 req_ch=15,20\r\n"
            "active_ch=15 req_thread=15 req_zigbee=20 flags=1\r\n"
        )
        parsed = parse_bridge_telemetry(raw_sample)
        assert parsed["usb_tx_drops_if00"] == 1 and parsed["usb_tx_drops_if02"] == 2
        assert parsed["uart_frame_err"] == 5 and parsed["nvs_max_write_us"] == 700
        assert parsed["mg24_ver"] == 2 and parsed["fcs_drops"] == 7
        assert parsed["cca_fail"] == 11 and parsed["tx_aborted"] == 2
        assert parsed["eusart_rxof"] == 4 and parsed["rx_fifo_ovf"] == 5
        assert parsed["req_ch_thread"] == 15 and parsed["req_ch_zigbee"] == 20
        assert parsed["req_thread"] == 15 and parsed["req_zigbee"] == 20 and parsed["flags"] == 1

        # 11a. status --json & human output with V2 telemetry + uart_frame_err
        in_download_mode["active"] = False
        env_v2 = make_env(uart_frame_err=2, telem_mode="v2", chan_mode="ok")
        v2_json_buf = io.StringIO()
        with contextlib.redirect_stdout(v2_json_buf):
            assert cmd_status(parser.parse_args(["status", "--json"]), env_v2) == 0
        v2_t = json.loads(v2_json_buf.getvalue())["telemetry"]
        assert v2_t["uart_frame_err"] == 2 and v2_t["mg24_ver"] == 2
        assert v2_t["fcs_drops"] == 3 and v2_t["cca_fail"] == 4 and v2_t["tx_aborted"] == 1
        assert v2_t["active_ch"] == 15 and v2_t["req_thread"] == 15 and v2_t["req_zigbee"] == 15

        v2_human_buf = io.StringIO()
        with contextlib.redirect_stdout(v2_human_buf):
            assert cmd_status(parser.parse_args(["status"]), env_v2) == 0
        v2_human = v2_human_buf.getvalue()
        assert "MG24 Summary  : V2 fcs_drops=3 cca_fail=4 tx_aborted=1" in v2_human
        assert "Home Channel  : active=15 req_thread=15 req_zigbee=15 (aligned)" in v2_human

        # 11b. V1 telemetry labels cca_fail/tx_aborted as n/a (V1)
        env_v1 = make_env(telem_mode="v1", chan_mode="mismatch")
        v1_human_buf = io.StringIO()
        with contextlib.redirect_stdout(v1_human_buf):
            assert cmd_status(parser.parse_args(["status"]), env_v1) == 0
        v1_human = v1_human_buf.getvalue()
        assert "MG24 Summary  : V1 fcs_drops=2 cca_fail=n/a (V1) tx_aborted=n/a (V1)" in v1_human
        assert "Home Channel  : active=15 req_thread=15 req_zigbee=20 (mismatch)" in v1_human

        # 11c. 't'/'c' timeout responses handled gracefully
        env_to = make_env(telem_mode="timeout", chan_mode="timeout")
        to_human_buf = io.StringIO()
        with contextlib.redirect_stdout(to_human_buf):
            assert cmd_status(parser.parse_args(["status"]), env_to) == 0
        to_human = to_human_buf.getvalue()
        assert "MG24 Summary  : timeout" in to_human
        assert "Home Channel  : timeout" in to_human

        # 11d. Older firmware that ignores 't'/'c' (empty reply) still succeeds cleanly
        env_old = make_env(telem_mode="unsupported", chan_mode="unsupported")
        old_json_buf = io.StringIO()
        with contextlib.redirect_stdout(old_json_buf):
            assert cmd_status(parser.parse_args(["status", "--json"]), env_old) == 0
        old_json = json.loads(old_json_buf.getvalue())
        assert old_json["mode"] == "open-multipan"
        assert old_json["telemetry"]["version"] == "0.1.0-open-multipan"
        assert "mg24_ver" not in old_json["telemetry"]
        assert "active_ch" not in old_json["telemetry"]
        checks_passed += 1

    print(
        f"SELF-TEST PASS: {checks_passed}/11 suites verified "
        "(by-id formatting, esptool v4/v5, if00/if02 selection, multi-dongle refusal, "
        "fail-closed SHA-256, NVS-wipe interlock, NVS-safe 0x29000+0x30000 upgrade, status/revert, "
        "tag/redirect/size-cap hardening, unknown-probe & dry-run guards, "
        "s/t/c MG24 telemetry & legacy fallback)."
    )
    return 0


# ---------------------------------------------------------------------------
# CLI Argument Parser & Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zbt2_flash.py",
        description=(
            "One-command CLI installer, NVS-safe upgrader, status probe, and stock reverter "
            "for Home Assistant Connect ZBT-2 running Open-MultiPAN."
        ),
        epilog=(
            "Examples:\n"
            "  python3 scripts/zbt2_flash.py status\n"
            "  python3 scripts/zbt2_flash.py install --dry-run\n"
            "  python3 scripts/zbt2_flash.py install\n"
            "  python3 scripts/zbt2_flash.py upgrade\n"
            "  python3 scripts/zbt2_flash.py revert\n"
            "  python3 scripts/zbt2_flash.py --self-test"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run comprehensive hardware-free self-test without pyserial/esptool/hardware.",
    )

    subparsers = parser.add_subparsers(dest="command")

    # status
    p_status = subparsers.add_parser("status", help="Detect ZBT-2, probe telemetry, and print HAOS port paths.")
    p_status.add_argument("--port", help="Explicit ZBT-2 if00 serial port (required if >1 ZBT-2 attached).")
    p_status.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_status.add_argument("--dry-run", action="store_true", help="Skip serial command-mode probing.")

    # install
    p_install = subparsers.add_parser("install", help="Two-phase first-time Open-MultiPAN install (MG24 + ESP32-S3).")
    p_install.add_argument("--version", default="latest", help="Release tag (e.g. v0.1.0) or 'latest' (default).")
    p_install.add_argument("--firmware-dir", help="Local directory containing firmware assets + SHA256SUMS.txt.")
    p_install.add_argument(
        "--variant",
        choices=("ncp", "passthrough"),
        default="ncp",
        help="ESP32-S3 firmware variant: 'ncp' (default, ZHA/Z2M zstack) or 'passthrough' (Z2M zoh).",
    )
    p_install.add_argument(
        "--force-wipe-nvs",
        action="store_true",
        help="Allow flashing 0x0 (_merged.bin) onto an already-running Open-MultiPAN stick (WIPES Zigbee NVS).",
    )
    p_install.add_argument(
        "--esp32-only",
        action="store_true",
        help="Skip MG24 .gbl flash and install only the ESP32-S3 image (also allows direct 303a:0009 recovery).",
    )
    p_install.add_argument("--port", help="Explicit ZBT-2 if00 serial port (required if >1 ZBT-2 attached).")
    p_install.add_argument("--dry-run", action="store_true", help="Print planned steps without touching serial.")
    p_install.add_argument("--yes", "-y", action="store_true", help="Non-interactive mode (skip confirmation).")

    # upgrade
    p_upgrade = subparsers.add_parser(
        "upgrade",
        help="NVS-safe upgrade (MG24 .gbl + ESP32-S3 0x29000 otadata & 0x30000 app; preserves NVS at 0x9000).",
    )
    p_upgrade.add_argument("--version", default="latest", help="Release tag (e.g. v0.1.0) or 'latest' (default).")
    p_upgrade.add_argument("--firmware-dir", help="Local directory containing firmware assets + SHA256SUMS.txt.")
    p_upgrade.add_argument(
        "--variant",
        choices=("ncp", "passthrough"),
        default="ncp",
        help="Only 'ncp' is supported for NVS-safe upgrade ('passthrough' is refused with guidance).",
    )
    p_upgrade.add_argument(
        "--esp32-only",
        action="store_true",
        help="Skip MG24 .gbl flash and upgrade only the ESP32-S3 onboard NCP (0x29000 + 0x30000).",
    )
    p_upgrade.add_argument("--port", help="Explicit ZBT-2 if00 serial port (required if >1 ZBT-2 attached).")
    p_upgrade.add_argument("--dry-run", action="store_true", help="Print planned steps without touching serial.")
    p_upgrade.add_argument("--yes", "-y", action="store_true", help="Non-interactive mode (skip confirmation).")

    # revert
    p_revert = subparsers.add_parser(
        "revert",
        help="Guided revert back to official Nabu Casa ZBT-2 firmware.",
        description=(
            "Guided revert back to official Nabu Casa ZBT-2 firmware. Optionally flashes a stock MG24 .gbl, "
            "reboots ESP32-S3 into ROM Download Mode (303a:0009), and flashes --esp32-bin at 0x0 or prints "
            "download links for the official stock binaries."
        ),
    )
    p_revert.add_argument("--mg24-gbl", help="Optional path to official Nabu Casa MG24 .gbl firmware to flash first.")
    p_revert.add_argument("--esp32-bin", help="Optional path to stock ESP32-S3 merged .bin to flash at 0x0.")
    p_revert.add_argument("--port", help="Explicit ZBT-2 if00 serial port (required if >1 ZBT-2 attached).")
    p_revert.add_argument("--dry-run", action="store_true", help="Print planned steps without touching serial.")
    p_revert.add_argument("--yes", "-y", action="store_true", help="Non-interactive mode (skip confirmation).")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.command:
        parser.print_help()
        return 2

    env = ToolEnv(
        list_ports=_default_list_ports,
        serial_factory=_default_serial_factory,
        run_cmd=_default_run_cmd,
    )

    try:
        if args.command == "status":
            return cmd_status(args, env)
        if args.command == "install":
            return cmd_install(args, env)
        if args.command == "upgrade":
            return cmd_upgrade(args, env)
        if args.command == "revert":
            return cmd_revert(args, env)
        parser.error(f"Unknown command: {args.command}")
    except Zbt2Error as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
