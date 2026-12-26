#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline hardware-confidence E2E test: real universal-silabs-flasher + real ZBT-2 C FSM/mux.

Compiles the real ESP32-S3 C sources:
  - firmware/zbt2-stock-multipan/esp32s3/main/bridge_ctrl_fsm.c
  - firmware/zbt2-stock-multipan/esp32s3/main/cmd_mode_parser.c
  - firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c
into /tmp/libzbt2_bridge.so and wires them into a custom serialx URI transport
(zbt2sim://cdc0, zbt2sim://cdc1) that accurately models TinyUSB Dual-CDC
line-coding, Linux cdc_acm DTR=1/DTR=0 transitions, Gecko Bootloader v2.04.00,
and a Multi-IID Spinel RCP.

Runs the unmodified upstream universal_silabs_flasher.flasher.Zbt2Flasher
against this bridge to prove:
  (a) 150->300->1200 magic baudrate + 'bz' enters Gecko Bootloader without
      DTR-fall wiping "cmd> " or "BL > ".
  (b) Real universal-silabs-flasher Zbt2Flasher enters & detects Gecko
      Bootloader v2.04.00, launches firmware via '2', and probes Spinel at 460800.
  (c) Sending '2' (run) and re-opening at 460800 auto-exits in_boot back to
      MultiPAN mode and completes clean Spinel HDLC round-trips (CMD_NOOP and
      PROP_VALUE_GET(ProtocolVersion)) on both CDC 0 (IID 0) and CDC 1 (IID 1).
"""

from __future__ import annotations

import asyncio
import ctypes
import logging
import pathlib
import subprocess
import sys
import time
from typing import Any

import serialx
from serialx import BaseSerial, BaseSerialTransport, ModemPins, PinState
from universal_silabs_flasher.common import Version, connect_protocol
from universal_silabs_flasher.const import ApplicationType
from universal_silabs_flasher.flasher import Zbt2Flasher
from universal_silabs_flasher.gecko_bootloader import GeckoBootloaderProtocol

logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(name)s: %(message)s",
)
LOGGER = logging.getLogger("zbt2_flasher_e2e")

# ---------------------------------------------------------------------------
# C constants (matching bridge_ctrl_fsm.h, cmd_mode_parser.h, spinel_iid_mux.h)
# ---------------------------------------------------------------------------
BRIDGE_CTRL_DEFAULT_BAUD = 460800

BRIDGE_ACT_NONE = 0
BRIDGE_ACT_ENTER_CMD_MODE = 1 << 0
BRIDGE_ACT_CLEAR_USB_TX = 1 << 1
BRIDGE_ACT_RESET_CDC0_DECODER = 1 << 2
BRIDGE_ACT_RESET_CDC1_DECODER = 1 << 3
BRIDGE_ACT_INJECT_ZIGBEE_RESET = 1 << 4
BRIDGE_ACT_APPLY_UART_CODING = 1 << 5
BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN = 1 << 6
BRIDGE_ACT_RESET_CMD_PARSER = 1 << 7
BRIDGE_ACT_RESET_UART_DECODER = 1 << 8
BRIDGE_ACT_SEND_THREAD_RESET_STACK = 1 << 9

CMD_MODE_EVENT_NONE = 0
CMD_MODE_EVENT_INFO = 1
CMD_MODE_EVENT_STATS = 2
CMD_MODE_EVENT_MG24_TELEM = 3
CMD_MODE_EVENT_CHAN_QUERY = 4
CMD_MODE_EVENT_ESP_BOOTLOADER = 5
CMD_MODE_EVENT_MG24_BOOTLOADER = 6
CMD_MODE_EVENT_ESP_REBOOT = 7
CMD_MODE_EVENT_MG24_REBOOT = 8
CMD_MODE_EVENT_EXIT = 9
CMD_MODE_EVENT_UNKNOWN = 10

SPINEL_HDLC_MAX_FRAME = 512
SPINEL_HDLC_FCS_SIZE = 2
SPINEL_HDLC_MAX_ENCODED = 2 + 2 * (SPINEL_HDLC_MAX_FRAME + SPINEL_HDLC_FCS_SIZE)

SPINEL_HDLC_RESULT_INCOMPLETE = 0
SPINEL_HDLC_RESULT_FRAME_OK = 1

SPINEL_CMD_NOOP = 0x00
SPINEL_CMD_RESET = 0x01
SPINEL_CMD_PROP_VALUE_GET = 0x02
SPINEL_CMD_PROP_VALUE_IS = 0x06

SPINEL_PROP_LAST_STATUS = 0x00
SPINEL_PROP_PROTOCOL_VERSION = 0x01
SPINEL_PROP_NCP_VERSION = 0x02

SPINEL_STATUS_OK = 0
SPINEL_STATUS_PROP_NOT_FOUND = 7
SPINEL_STATUS_RESET_POWER_ON = 114

GECKO_BANNER = (
    b"\r\nGecko Bootloader v2.04.00\r\n"
    b"1. upload gbl\r\n"
    b"2. run\r\n"
    b"3. ebl info\r\n"
    b"BL > "
)


# ---------------------------------------------------------------------------
# ctypes bindings for real ESP32-S3 C sources
# ---------------------------------------------------------------------------
class BridgeCtrlFsm(ctypes.Structure):
    _fields_ = [
        ("cmd_mode_enabled", ctypes.c_bool),
        ("in_boot", ctypes.c_bool),
        ("cdc_prev_dtr", ctypes.c_bool * 2),
        ("cdc_dtr_has_ts", ctypes.c_bool * 2),
        ("cdc_dtr_high_since_us", ctypes.c_uint64 * 2),
        ("magic_stage", ctypes.c_uint8),
        ("magic_start_us", ctypes.c_uint64),
        ("default_baud", ctypes.c_uint32),
    ]


class CmdModeParser(ctypes.Structure):
    _fields_ = [
        ("pending", ctypes.c_uint8),
    ]


class SpinelHdlcDecoder(ctypes.Structure):
    _fields_ = [
        ("buf", ctypes.c_uint8 * (SPINEL_HDLC_MAX_FRAME + SPINEL_HDLC_FCS_SIZE)),
        ("len", ctypes.c_size_t),
        ("fcs", ctypes.c_uint16),
        ("state", ctypes.c_int),
        ("frame_count", ctypes.c_uint32),
        ("abort_count", ctypes.c_uint32),
        ("fcs_error_count", ctypes.c_uint32),
        ("overflow_count", ctypes.c_uint32),
    ]


def compile_and_load_bridge_lib(repo_root: pathlib.Path) -> ctypes.CDLL:
    main_dir = repo_root / "firmware" / "zbt2-stock-multipan" / "esp32s3" / "main"
    sources = [
        main_dir / "bridge_ctrl_fsm.c",
        main_dir / "cmd_mode_parser.c",
        main_dir / "spinel_iid_mux.c",
    ]
    for src in sources:
        if not src.is_file():
            raise FileNotFoundError(f"Missing C source: {src}")

    so_path = pathlib.Path("/tmp/libzbt2_bridge.so")
    cmd = [
        "gcc",
        "-std=c99",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-O2",
        "-shared",
        "-fPIC",
        f"-I{main_dir}",
        *[str(s) for s in sources],
        "-o",
        str(so_path),
    ]
    LOGGER.info("Compiling real ZBT-2 C sources: %s", " ".join(cmd))
    subprocess.run(cmd, check=True)

    lib = ctypes.CDLL(str(so_path))

    # bridge_ctrl_fsm.h
    lib.bridge_ctrl_init.argtypes = [ctypes.POINTER(BridgeCtrlFsm), ctypes.c_uint32]
    lib.bridge_ctrl_init.restype = None

    lib.bridge_ctrl_on_line_coding.argtypes = [
        ctypes.POINTER(BridgeCtrlFsm),
        ctypes.c_uint8,
        ctypes.c_uint32,
        ctypes.c_uint64,
    ]
    lib.bridge_ctrl_on_line_coding.restype = ctypes.c_uint32

    lib.bridge_ctrl_on_line_state.argtypes = [
        ctypes.POINTER(BridgeCtrlFsm),
        ctypes.c_uint8,
        ctypes.c_bool,
    ]
    lib.bridge_ctrl_on_line_state.restype = ctypes.c_uint32

    lib.bridge_ctrl_host_ready.argtypes = [
        ctypes.POINTER(BridgeCtrlFsm),
        ctypes.c_uint8,
        ctypes.c_bool,
        ctypes.c_bool,
    ]
    lib.bridge_ctrl_host_ready.restype = ctypes.c_bool

    lib.bridge_ctrl_enter_boot.argtypes = [ctypes.POINTER(BridgeCtrlFsm)]
    lib.bridge_ctrl_enter_boot.restype = ctypes.c_uint32

    lib.bridge_ctrl_exit_boot.argtypes = [ctypes.POINTER(BridgeCtrlFsm)]
    lib.bridge_ctrl_exit_boot.restype = ctypes.c_uint32

    lib.bridge_ctrl_exit_cmd_mode.argtypes = [ctypes.POINTER(BridgeCtrlFsm)]
    lib.bridge_ctrl_exit_cmd_mode.restype = ctypes.c_uint32

    # cmd_mode_parser.h
    lib.cmd_mode_parser_init.argtypes = [ctypes.POINTER(CmdModeParser)]
    lib.cmd_mode_parser_init.restype = None

    lib.cmd_mode_parser_feed.argtypes = [
        ctypes.POINTER(CmdModeParser),
        ctypes.c_uint8,
    ]
    lib.cmd_mode_parser_feed.restype = ctypes.c_int

    lib.cmd_mode_event_exits.argtypes = [ctypes.c_int]
    lib.cmd_mode_event_exits.restype = ctypes.c_bool

    # spinel_iid_mux.h
    lib.spinel_hdlc_decoder_init.argtypes = [ctypes.POINTER(SpinelHdlcDecoder)]
    lib.spinel_hdlc_decoder_init.restype = None

    lib.spinel_hdlc_decoder_feed.argtypes = [
        ctypes.POINTER(SpinelHdlcDecoder),
        ctypes.c_uint8,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.spinel_hdlc_decoder_feed.restype = ctypes.c_int

    lib.spinel_hdlc_encode.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
    ]
    lib.spinel_hdlc_encode.restype = ctypes.c_size_t

    lib.spinel_mux_host_to_rcp.argtypes = [
        ctypes.c_uint8,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
    ]
    lib.spinel_mux_host_to_rcp.restype = ctypes.c_size_t

    lib.spinel_mux_rcp_to_host.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
    ]
    lib.spinel_mux_rcp_to_host.restype = ctypes.c_size_t

    lib.spinel_mux_build_reset_stack.argtypes = [
        ctypes.c_uint8,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
    ]
    lib.spinel_mux_build_reset_stack.restype = ctypes.c_size_t

    return lib


# ---------------------------------------------------------------------------
# Spinel packed-uint helpers (for simulated Multi-IID MG24 RCP)
# ---------------------------------------------------------------------------
def decode_packed_uint(data: bytes, offset: int = 0) -> tuple[int, int]:
    val = 0
    shift = 0
    while offset < len(data):
        b = data[offset]
        offset += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, offset
        shift += 7
    raise ValueError("Truncated Spinel packed uint")


def encode_packed_uint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


# ---------------------------------------------------------------------------
# Simulated ZBT-2 Hardware (Real C ESP32-S3 Bridge + Simulated MG24)
# ---------------------------------------------------------------------------
class Zbt2SimulatedHardware:
    def __init__(self, lib: ctypes.CDLL) -> None:
        self.lib = lib
        self.fsm = BridgeCtrlFsm()
        self.cmd_parser = CmdModeParser()
        self.cdc_decoders = [SpinelHdlcDecoder(), SpinelHdlcDecoder()]
        self.uart_decoder = SpinelHdlcDecoder()
        self.mg24_decoder = SpinelHdlcDecoder()

        self.uart_baud: int = BRIDGE_CTRL_DEFAULT_BAUD
        self.mg24_in_bootloader: bool = False
        self.dtr: list[bool] = [False, False]
        self.rts: list[bool] = [False, False]
        self.usb_ready: list[bool] = [True, True]
        self.usb_tx_buf: list[bytearray] = [bytearray(), bytearray()]
        self.active_transports: list[Zbt2SimTransport | None] = [None, None]
        self.last_line_coding_act: list[int] = [0, 0]
        self.last_line_state_act: list[int] = [0, 0]
        self.rcp_rx_iids: list[int] = []

        self.reset_all()

    def reset_all(self) -> None:
        self.lib.bridge_ctrl_init(ctypes.byref(self.fsm), BRIDGE_CTRL_DEFAULT_BAUD)
        self.lib.cmd_mode_parser_init(ctypes.byref(self.cmd_parser))
        for dec in self.cdc_decoders:
            self.lib.spinel_hdlc_decoder_init(ctypes.byref(dec))
        self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.uart_decoder))
        self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.mg24_decoder))
        self.uart_baud = BRIDGE_CTRL_DEFAULT_BAUD
        self.mg24_in_bootloader = False
        self.dtr = [False, False]
        self.rts = [False, False]
        self.usb_ready = [True, True]
        self.usb_tx_buf = [bytearray(), bytearray()]
        self.last_line_coding_act = [0, 0]
        self.last_line_state_act = [0, 0]
        self.rcp_rx_iids.clear()

    def _now_us(self) -> int:
        return time.monotonic_ns() // 1000

    def _hdlc_encode(self, payload: bytes) -> bytes:
        in_arr = (ctypes.c_uint8 * len(payload))(*payload)
        out_arr = (ctypes.c_uint8 * SPINEL_HDLC_MAX_ENCODED)()
        n = self.lib.spinel_hdlc_encode(
            in_arr, len(payload), out_arr, SPINEL_HDLC_MAX_ENCODED
        )
        assert n > 0, "spinel_hdlc_encode failed"
        return bytes(out_arr[:n])

    def _hdlc_feed_bytes(
        self, dec: SpinelHdlcDecoder, data: bytes
    ) -> list[bytes]:
        frames: list[bytes] = []
        out_arr = (ctypes.c_uint8 * SPINEL_HDLC_MAX_FRAME)()
        out_len = ctypes.c_size_t(0)
        for b in data:
            res = self.lib.spinel_hdlc_decoder_feed(
                ctypes.byref(dec),
                b,
                out_arr,
                SPINEL_HDLC_MAX_FRAME,
                ctypes.byref(out_len),
            )
            if res == SPINEL_HDLC_RESULT_FRAME_OK:
                frames.append(bytes(out_arr[: out_len.value]))
        return frames

    def _usb_tx_enqueue(self, itf: int, data: bytes) -> None:
        if not data:
            return
        self.usb_tx_buf[itf].extend(data)
        self._flush_usb_tx(itf)

    def _flush_usb_tx(self, itf: int) -> None:
        transport = self.active_transports[itf]
        if transport is None or transport.is_closing():
            return
        if not self.usb_tx_buf[itf]:
            return
        ready = self.lib.bridge_ctrl_host_ready(
            ctypes.byref(self.fsm),
            itf,
            self.dtr[itf],
            self.usb_ready[itf],
        )
        if not ready:
            return
        payload = bytes(self.usb_tx_buf[itf])
        self.usb_tx_buf[itf].clear()
        transport.deliver_rx(payload)

    def on_line_state(self, itf: int, dtr: bool, rts: bool | None = None) -> int:
        self.dtr[itf] = dtr
        if rts is not None:
            self.rts[itf] = rts

        act = self.lib.bridge_ctrl_on_line_state(ctypes.byref(self.fsm), itf, dtr)
        self.last_line_state_act[itf] = act

        if act & BRIDGE_ACT_CLEAR_USB_TX:
            self.usb_tx_buf[itf].clear()
        if act & BRIDGE_ACT_RESET_CDC0_DECODER:
            self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.cdc_decoders[0]))
        if act & BRIDGE_ACT_RESET_CDC1_DECODER:
            self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.cdc_decoders[1]))
        if act & BRIDGE_ACT_INJECT_ZIGBEE_RESET:
            out_arr = (ctypes.c_uint8 * 16)()
            n = self.lib.spinel_mux_build_reset_stack(1, out_arr, 16)
            if n > 0:
                self._uart_tx_to_mg24(bytes(out_arr[:n]))

        self._flush_usb_tx(itf)
        return act

    def on_line_coding(self, itf: int, baudrate: int) -> int:
        act = self.lib.bridge_ctrl_on_line_coding(
            ctypes.byref(self.fsm), itf, baudrate, self._now_us()
        )
        self.last_line_coding_act[itf] = act

        if act & BRIDGE_ACT_ENTER_CMD_MODE:
            if act & BRIDGE_ACT_RESET_CMD_PARSER:
                self.lib.cmd_mode_parser_init(ctypes.byref(self.cmd_parser))
            self._usb_tx_enqueue(0, b"cmd> ")
            return act

        if act & BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN:
            if act & BRIDGE_ACT_RESET_CDC0_DECODER:
                self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.cdc_decoders[0]))
            if act & BRIDGE_ACT_RESET_CDC1_DECODER:
                self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.cdc_decoders[1]))
            if act & BRIDGE_ACT_RESET_UART_DECODER:
                self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.uart_decoder))
            self.uart_baud = BRIDGE_CTRL_DEFAULT_BAUD
            return act

        if act & BRIDGE_ACT_APPLY_UART_CODING:
            self.uart_baud = baudrate

        return act

    def on_usb_rx(self, itf: int, data: bytes) -> None:
        if itf == 0:
            if self.fsm.cmd_mode_enabled:
                self._handle_cmd_mode_rx(data)
                return
            if self.fsm.in_boot:
                self._uart_tx_to_mg24(data)
                return
        elif self.fsm.in_boot:
            # Drop CDC 1 traffic while MG24 is in Gecko Bootloader
            return

        # Normal MultiPAN mode: HDLC decode -> stamp port IID -> HDLC encode -> UART TX
        frames = self._hdlc_feed_bytes(self.cdc_decoders[itf], data)
        for frame in frames:
            in_arr = (ctypes.c_uint8 * len(frame))(*frame)
            out_arr = (ctypes.c_uint8 * SPINEL_HDLC_MAX_FRAME)()
            stamped_len = self.lib.spinel_mux_host_to_rcp(
                itf, in_arr, len(frame), out_arr, SPINEL_HDLC_MAX_FRAME
            )
            if stamped_len > 0:
                encoded = self._hdlc_encode(bytes(out_arr[:stamped_len]))
                self._uart_tx_to_mg24(encoded)

    def _handle_cmd_mode_rx(self, data: bytes) -> None:
        for b in data:
            ev = self.lib.cmd_mode_parser_feed(ctypes.byref(self.cmd_parser), b)
            if ev == CMD_MODE_EVENT_NONE:
                continue
            if ev == CMD_MODE_EVENT_INFO:
                self._usb_tx_enqueue(0, b"USB2UART bridge\r\nversion 2.0.0-e2e\r\n")
                continue
            if ev == CMD_MODE_EVENT_MG24_BOOTLOADER:
                act = self.lib.bridge_ctrl_enter_boot(ctypes.byref(self.fsm))
                if act & BRIDGE_ACT_RESET_CMD_PARSER:
                    self.lib.cmd_mode_parser_init(ctypes.byref(self.cmd_parser))
                self.uart_baud = 115200
                self.mg24_in_bootloader = True
                # MG24 resets into Gecko Bootloader and emits banner at 115200
                self._uart_rx_from_mg24(GECKO_BANNER)
                return
            if ev == CMD_MODE_EVENT_MG24_REBOOT:
                act = self.lib.bridge_ctrl_exit_boot(ctypes.byref(self.fsm))
                if act & BRIDGE_ACT_RESET_CDC0_DECODER:
                    self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.cdc_decoders[0]))
                if act & BRIDGE_ACT_RESET_CDC1_DECODER:
                    self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.cdc_decoders[1]))
                if act & BRIDGE_ACT_RESET_UART_DECODER:
                    self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.uart_decoder))
                if act & BRIDGE_ACT_RESET_CMD_PARSER:
                    self.lib.cmd_mode_parser_init(ctypes.byref(self.cmd_parser))
                self.uart_baud = BRIDGE_CTRL_DEFAULT_BAUD
                self.mg24_in_bootloader = False
                return
            if self.lib.cmd_mode_event_exits(ev):
                act = self.lib.bridge_ctrl_exit_cmd_mode(ctypes.byref(self.fsm))
                if act & BRIDGE_ACT_RESET_CMD_PARSER:
                    self.lib.cmd_mode_parser_init(ctypes.byref(self.cmd_parser))
                return

    # --- Simulated MG24 side ---
    def _uart_tx_to_mg24(self, data: bytes) -> None:
        if self.mg24_in_bootloader:
            if self.uart_baud != 115200:
                return
            for b in data:
                if b == ord("3"):
                    self._uart_rx_from_mg24(GECKO_BANNER)
                elif b == ord("2"):
                    # Boot into MultiPAN application (460800 baud)
                    self.mg24_in_bootloader = False
                    self.lib.spinel_hdlc_decoder_init(ctypes.byref(self.mg24_decoder))
                    LOGGER.info("Simulated MG24: '2' received -> booted MultiPAN RCP")
            return

        # MG24 MultiPAN RCP expects 460800 baud
        if self.uart_baud != BRIDGE_CTRL_DEFAULT_BAUD:
            return

        frames = self._hdlc_feed_bytes(self.mg24_decoder, data)
        for frame in frames:
            self._handle_mg24_spinel_frame(frame)

    def _handle_mg24_spinel_frame(self, frame: bytes) -> None:
        if len(frame) < 2:
            return
        hdr = frame[0]
        if (hdr & 0xC0) != 0x80:
            return
        iid = (hdr >> 4) & 0x03
        tid = hdr & 0x0F
        self.rcp_rx_iids.append(iid)

        cmd_id, off = decode_packed_uint(frame, 1)
        rsp_hdr = 0x80 | (iid << 4) | tid

        if cmd_id == SPINEL_CMD_NOOP:
            rsp = bytes([rsp_hdr, SPINEL_CMD_PROP_VALUE_IS, SPINEL_PROP_LAST_STATUS, SPINEL_STATUS_OK])
            self._uart_rx_from_mg24(self._hdlc_encode(rsp))
            return

        if cmd_id == SPINEL_CMD_RESET:
            # Reset response uses TID=0 with STATUS_RESET_POWER_ON
            reset_hdr = 0x80 | (iid << 4)
            rsp = bytes([
                reset_hdr,
                SPINEL_CMD_PROP_VALUE_IS,
                SPINEL_PROP_LAST_STATUS,
                SPINEL_STATUS_RESET_POWER_ON,
            ])
            self._uart_rx_from_mg24(self._hdlc_encode(rsp))
            return

        if cmd_id == SPINEL_CMD_PROP_VALUE_GET:
            prop_id, _ = decode_packed_uint(frame, off)
            if prop_id == SPINEL_PROP_PROTOCOL_VERSION:
                rsp = (
                    bytes([rsp_hdr, SPINEL_CMD_PROP_VALUE_IS])
                    + encode_packed_uint(SPINEL_PROP_PROTOCOL_VERSION)
                    + encode_packed_uint(4)
                    + encode_packed_uint(3)
                )
            elif prop_id == SPINEL_PROP_NCP_VERSION:
                ver = b"SL-OPENTHREAD/2.4.4.0_OpenMultiPAN; EFR32MG24; Dec 5 2026 00:00:00\x00"
                rsp = (
                    bytes([rsp_hdr, SPINEL_CMD_PROP_VALUE_IS])
                    + encode_packed_uint(SPINEL_PROP_NCP_VERSION)
                    + ver
                )
            else:
                rsp = (
                    bytes([rsp_hdr, SPINEL_CMD_PROP_VALUE_IS])
                    + encode_packed_uint(SPINEL_PROP_LAST_STATUS)
                    + encode_packed_uint(SPINEL_STATUS_PROP_NOT_FOUND)
                )
            self._uart_rx_from_mg24(self._hdlc_encode(rsp))

    def _uart_rx_from_mg24(self, data: bytes) -> None:
        if self.fsm.in_boot:
            # Raw pass-through to CDC 0
            self._usb_tx_enqueue(0, data)
            return

        # Normal MultiPAN mode: HDLC decode -> demux by IID & strip IID -> HDLC encode -> CDC
        frames = self._hdlc_feed_bytes(self.uart_decoder, data)
        for frame in frames:
            in_arr = (ctypes.c_uint8 * len(frame))(*frame)
            out_iid = ctypes.c_uint8(0)
            out_arr = (ctypes.c_uint8 * SPINEL_HDLC_MAX_FRAME)()
            out_len = self.lib.spinel_mux_rcp_to_host(
                in_arr,
                len(frame),
                ctypes.byref(out_iid),
                out_arr,
                SPINEL_HDLC_MAX_FRAME,
            )
            if out_len > 0:
                encoded = self._hdlc_encode(bytes(out_arr[:out_len]))
                self._usb_tx_enqueue(out_iid.value, encoded)


# ---------------------------------------------------------------------------
# serialx URI backend (zbt2sim://cdc0, zbt2sim://cdc1)
# ---------------------------------------------------------------------------
SIM_HW: Zbt2SimulatedHardware | None = None


class _DummySyncSerial(BaseSerial):
    def _open(self) -> None:
        pass

    def _close(self) -> None:
        pass

    def _read(self, size: int) -> bytes:
        return b""

    def _write(self, data: bytes) -> int:
        return len(data)

    def _flush(self) -> None:
        pass

    def _reset_input_buffer(self) -> None:
        pass

    def _reset_output_buffer(self) -> None:
        pass

    def _in_waiting(self) -> int:
        return 0

    def _out_waiting(self) -> int:
        return 0

    def _get_modem_pins(self) -> ModemPins:
        return ModemPins()

    def _set_modem_pins(self, modem_pins: ModemPins) -> None:
        pass

    def _reconfigure_port(self, update: Any) -> None:
        pass


class Zbt2SimTransport(BaseSerialTransport):
    def __init__(
        self, loop: asyncio.AbstractEventLoop, protocol: asyncio.Protocol
    ) -> None:
        super().__init__(loop, protocol)
        self._itf: int = 0
        self._baudrate: int = BRIDGE_CTRL_DEFAULT_BAUD

    async def _connect(self, *, path: str | None, **kwargs: Any) -> None:
        assert SIM_HW is not None
        assert path is not None
        if path.endswith("cdc0"):
            self._itf = 0
        elif path.endswith("cdc1"):
            self._itf = 1
        else:
            raise ValueError(f"Unknown zbt2sim path: {path!r}")

        self._baudrate = int(kwargs.get("baudrate", 115200))
        SIM_HW.active_transports[self._itf] = self

        # Protocol must be notified before buffered/immediate RX data arrives
        self._call_protocol_connection_made()

        # Model Linux cdc_acm open sequence:
        #   1) Kernel asserts DTR=1 on open
        #   2) Host sends SET_LINE_CODING(baudrate)
        SIM_HW.on_line_state(self._itf, dtr=True, rts=True)
        SIM_HW.on_line_coding(self._itf, self._baudrate)

    def deliver_rx(self, data: bytes) -> None:
        if not self._closing and data:
            self._loop.call_soon(self._protocol.data_received, data)

    def write(self, data: bytes | bytearray | memoryview) -> None:
        assert SIM_HW is not None
        if self._closing:
            return
        SIM_HW.on_usb_rx(self._itf, bytes(data))

    def get_write_buffer_size(self) -> int:
        return 0

    def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._mark_user_closed()
        assert SIM_HW is not None
        if SIM_HW.active_transports[self._itf] is self:
            SIM_HW.active_transports[self._itf] = None
        # Model Linux cdc_acm close: DTR falls 1 -> 0
        SIM_HW.on_line_state(self._itf, dtr=False, rts=False)
        self._loop.call_soon(self._call_protocol_connection_lost, None)

    def abort(self) -> None:
        self.close()

    async def _get_modem_pins(self) -> ModemPins:
        assert SIM_HW is not None
        return ModemPins(
            dtr=PinState.HIGH if SIM_HW.dtr[self._itf] else PinState.LOW,
            rts=PinState.HIGH if SIM_HW.rts[self._itf] else PinState.LOW,
        )

    async def _set_modem_pins(self, modem_pins: ModemPins) -> None:
        assert SIM_HW is not None
        dtr = SIM_HW.dtr[self._itf]
        rts = SIM_HW.rts[self._itf]
        if modem_pins.dtr in (PinState.HIGH, PinState.LOW):
            dtr = modem_pins.dtr == PinState.HIGH
        if modem_pins.rts in (PinState.HIGH, PinState.LOW):
            rts = modem_pins.rts == PinState.HIGH
        SIM_HW.on_line_state(self._itf, dtr=dtr, rts=rts)

    async def _flush(self) -> None:
        await asyncio.sleep(0)

    async def _reconfigure_port(self, update: Any) -> None:
        assert SIM_HW is not None
        if update.baudrate is not None:
            self._baudrate = int(update.baudrate)
            SIM_HW.on_line_coding(self._itf, self._baudrate)


# ---------------------------------------------------------------------------
# Simple Spinel raw-HDLC protocol for Test C dual-CDC round-trip verification
# ---------------------------------------------------------------------------
class RawCaptureProtocol(asyncio.Protocol):
    def __init__(self) -> None:
        self.transport: asyncio.Transport | None = None
        self.buf = bytearray()
        self.rx_event = asyncio.Event()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def data_received(self, data: bytes) -> None:
        self.buf.extend(data)
        self.rx_event.set()

    def connection_lost(self, exc: BaseException | None) -> None:
        self.transport = None

    async def wait_for_bytes(self, predicate: Any, timeout: float = 2.0) -> bytes:
        deadline = time.monotonic() + timeout
        while True:
            if predicate(self.buf):
                return bytes(self.buf)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for bytes; got {bytes(self.buf)!r}")
            self.rx_event.clear()
            await asyncio.wait_for(self.rx_event.wait(), timeout=remaining)


# ---------------------------------------------------------------------------
# E2E Test Cases
# ---------------------------------------------------------------------------
async def test_a_magic_baudrate_dtr_fall_protection(hw: Zbt2SimulatedHardware) -> None:
    LOGGER.info("=== Test A: Magic baudrate (150->300->1200) + DTR-fall protection + 'bz' ===")
    hw.reset_all()
    loop = asyncio.get_running_loop()

    # Step 1 & 2: 150 -> 300 baud (with realistic Linux cdc_acm open/close DTR=1->0)
    for baud in (150, 300):
        t, _ = await serialx.create_serial_connection(
            loop, RawCaptureProtocol, url="zbt2sim://cdc0", baudrate=baud
        )
        t.close()
        await t.wait_closed()
        assert not hw.fsm.cmd_mode_enabled, f"cmd_mode_enabled unexpectedly True at {baud}"
        assert not hw.fsm.in_boot

    # Step 3: 1200 baud enters command mode and enqueues "cmd> "
    t, proto = await serialx.create_serial_connection(
        loop, RawCaptureProtocol, url="zbt2sim://cdc0", baudrate=1200
    )
    assert hw.fsm.cmd_mode_enabled, "Expected cmd_mode_enabled == True after 150->300->1200"

    # Simulate Linux cdc_acm ioctl dropping DTR=0 immediately after open!
    await t.set_modem_pins(dtr=False)
    assert (hw.last_line_state_act[0] & BRIDGE_ACT_CLEAR_USB_TX) == 0, (
        "DTR falling edge MUST NOT clear CDC 0 USB TX buffer in command mode"
    )
    assert hw.lib.bridge_ctrl_host_ready(ctypes.byref(hw.fsm), 0, False, True), (
        "bridge_ctrl_host_ready must remain True on CDC 0 in command mode when DTR=0"
    )

    got = await proto.wait_for_bytes(lambda b: b"cmd> " in b)
    assert b"cmd> " in got, f"Expected 'cmd> ' prompt, got {got!r}"
    LOGGER.info("PASS: 'cmd> ' preserved & delivered despite DTR=1->0 (%r)", got)

    # Send lowercase 'bz' to enter MG24 Gecko Bootloader
    proto.buf.clear()
    t.write(b"bz")
    assert hw.fsm.in_boot, "Expected in_boot == True after 'bz'"
    assert not hw.fsm.cmd_mode_enabled, "Expected cmd_mode_enabled == False after 'bz'"

    # Simulate another DTR=1 -> DTR=0 pulse while in_boot == True
    await t.set_modem_pins(dtr=True)
    await t.set_modem_pins(dtr=False)
    assert (hw.last_line_state_act[0] & BRIDGE_ACT_CLEAR_USB_TX) == 0, (
        "DTR falling edge MUST NOT clear CDC 0 USB TX buffer in bootloader mode"
    )
    assert hw.lib.bridge_ctrl_host_ready(ctypes.byref(hw.fsm), 0, False, True), (
        "bridge_ctrl_host_ready must remain True on CDC 0 in_boot when DTR=0"
    )

    banner = await proto.wait_for_bytes(lambda b: b"BL > " in b)
    assert b"Gecko Bootloader v2.04.00" in banner and b"BL > " in banner
    LOGGER.info("PASS: Gecko Bootloader banner preserved & delivered despite DTR=1->0")

    t.close()
    await t.wait_closed()


async def test_b_real_universal_silabs_flasher_zbt2(hw: Zbt2SimulatedHardware) -> None:
    LOGGER.info("=== Test B: Real upstream universal_silabs_flasher.Zbt2Flasher E2E ===")
    hw.reset_all()

    flasher = Zbt2Flasher(device="zbt2sim://cdc0")
    # Speed up the fixed post-launch sleep slightly only? NO – keep real upstream defaults!
    probe = await flasher.trigger_bootloader_reset(run_firmware=False)
    assert probe is not None, "Zbt2Flasher.trigger_bootloader_reset returned None"
    assert hw.fsm.in_boot, "Expected C FSM in_boot == True after Zbt2Flasher entry"
    assert probe.baudrate == 115200, f"Unexpected bootloader baudrate: {probe.baudrate}"
    assert probe.version == Version("2.04.00"), (
        f"Expected Gecko Bootloader v2.04.00, got {probe.version!r}"
    )
    LOGGER.info(
        "PASS: Real Zbt2Flasher entered & probed Gecko Bootloader v%s @ %d baud",
        probe.version,
        probe.baudrate,
    )

    # Now run full upstream probe_app_type():
    #   1. Enters bootloader via ZBT-2 magic baudrate + 'BZ' + 57600 settle
    #   2. Probes Gecko Bootloader v2.04.00 at 115200
    #   3. Sends '2' (run) to boot MultiPAN app
    #   4. Probes EZSP (times out quickly? Let's restrict probe_methods to
    #      GECKO_BOOTLOADER + SPINEL so we don't wait for EZSP timeout on MultiPAN)
    flasher2 = Zbt2Flasher(
        device="zbt2sim://cdc0",
        probe_methods=(
            (ApplicationType.GECKO_BOOTLOADER, 115200),
            (ApplicationType.SPINEL, 460800),
        ),
    )
    await flasher2.probe_app_type()
    assert not hw.fsm.in_boot, "Expected C FSM in_boot == False after 460800 Spinel probe"
    assert flasher2.bootloader_baudrate == 115200
    assert flasher2.app_type == ApplicationType.SPINEL, (
        f"Expected ApplicationType.SPINEL, got {flasher2.app_type!r}"
    )
    assert flasher2.app_baudrate == 460800
    assert flasher2.app_version is not None
    assert "SL-OPENTHREAD/2.4.4.0_OpenMultiPAN" in flasher2.app_version.orig_version
    LOGGER.info(
        "PASS: Real Zbt2Flasher.probe_app_type() detected %s (%s) @ %d baud after '2' run",
        flasher2.app_type.value,
        flasher2.app_version,
        flasher2.app_baudrate,
    )


async def test_c_run_exit_and_dual_cdc_spinel_roundtrip(
    hw: Zbt2SimulatedHardware,
) -> None:
    LOGGER.info("=== Test C: '2' (run) -> 460800 auto-exit -> Dual-CDC Spinel HDLC round-trip ===")
    hw.reset_all()
    loop = asyncio.get_running_loop()

    # Enter Gecko Bootloader via magic baudrate + 'bz'
    for baud in (150, 300):
        t, _ = await serialx.create_serial_connection(
            loop, RawCaptureProtocol, url="zbt2sim://cdc0", baudrate=baud
        )
        t.close()
        await t.wait_closed()

    t, _ = await serialx.create_serial_connection(
        loop, RawCaptureProtocol, url="zbt2sim://cdc0", baudrate=1200
    )
    t.write(b"bz")
    t.close()
    await t.wait_closed()
    assert hw.fsm.in_boot, "Expected in_boot == True"

    # Use real GeckoBootloaderProtocol to probe and send '2' (run_firmware)
    async with connect_protocol(
        "zbt2sim://cdc0", 115200, GeckoBootloaderProtocol
    ) as gecko:
        ver = await gecko.probe()
        assert ver == Version("2.04.00"), f"Unexpected bootloader version: {ver!r}"
        await gecko.run_firmware()

    assert not hw.mg24_in_bootloader, "Simulated MG24 should have booted MultiPAN app"
    assert hw.fsm.in_boot, "C FSM should remain in_boot until host re-opens at 460800"

    # Re-open CDC 0 at 460800 -> must auto-exit in_boot back to MultiPAN mode
    t0, p0 = await serialx.create_serial_connection(
        loop, RawCaptureProtocol, url="zbt2sim://cdc0", baudrate=460800
    )
    assert not hw.fsm.in_boot, "C FSM must auto-exit in_boot when CDC 0 opens at 460800"
    assert (hw.last_line_coding_act[0] & BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN) != 0, (
        "Expected BRIDGE_ACT_EXIT_BOOT_TO_MULTIPAN action flag"
    )

    # Open CDC 1 at 460800 (Zigbee IID 1)
    t1, p1 = await serialx.create_serial_connection(
        loop, RawCaptureProtocol, url="zbt2sim://cdc1", baudrate=460800
    )

    hw.rcp_rx_iids.clear()

    # Helper to send a Spinel frame on a CDC port and decode the HDLC response
    async def spinel_roundtrip(
        transport: BaseSerialTransport,
        proto: RawCaptureProtocol,
        payload: bytes,
    ) -> bytes:
        proto.buf.clear()
        encoded = hw._hdlc_encode(payload)
        transport.write(encoded)
        raw = await proto.wait_for_bytes(lambda b: b.count(0x7E) >= 2)
        dec = SpinelHdlcDecoder()
        hw.lib.spinel_hdlc_decoder_init(ctypes.byref(dec))
        frames = hw._hdlc_feed_bytes(dec, raw)
        assert len(frames) == 1, f"Expected 1 decoded Spinel frame, got {len(frames)}"
        return frames[0]

    # 1) CDC 0 (Thread IID 0): CMD_NOOP (TID=1) and PROP_VALUE_GET(ProtocolVersion) (TID=2)
    noop_rsp_0 = await spinel_roundtrip(t0, p0, bytes([0x81, SPINEL_CMD_NOOP]))
    assert noop_rsp_0 == bytes([0x81, SPINEL_CMD_PROP_VALUE_IS, SPINEL_PROP_LAST_STATUS, SPINEL_STATUS_OK]), (
        f"CDC 0 CMD_NOOP mismatch: {noop_rsp_0.hex()}"
    )
    assert len(p1.buf) == 0, "CDC 0 response leaked onto CDC 1"

    pv_rsp_0 = await spinel_roundtrip(
        t0, p0, bytes([0x82, SPINEL_CMD_PROP_VALUE_GET, SPINEL_PROP_PROTOCOL_VERSION])
    )
    assert pv_rsp_0 == bytes([0x82, SPINEL_CMD_PROP_VALUE_IS, SPINEL_PROP_PROTOCOL_VERSION, 4, 3]), (
        f"CDC 0 ProtocolVersion mismatch: {pv_rsp_0.hex()}"
    )
    assert len(p1.buf) == 0, "CDC 0 response leaked onto CDC 1"

    # 2) CDC 1 (Zigbee IID 1): CMD_NOOP (TID=3) and PROP_VALUE_GET(ProtocolVersion) (TID=4)
    noop_rsp_1 = await spinel_roundtrip(t1, p1, bytes([0x83, SPINEL_CMD_NOOP]))
    assert noop_rsp_1 == bytes([0x83, SPINEL_CMD_PROP_VALUE_IS, SPINEL_PROP_LAST_STATUS, SPINEL_STATUS_OK]), (
        f"CDC 1 CMD_NOOP mismatch: {noop_rsp_1.hex()}"
    )
    assert (noop_rsp_1[0] & 0x30) == 0, "CDC 1 response IID was not stripped back to 0"

    pv_rsp_1 = await spinel_roundtrip(
        t1, p1, bytes([0x84, SPINEL_CMD_PROP_VALUE_GET, SPINEL_PROP_PROTOCOL_VERSION])
    )
    assert pv_rsp_1 == bytes([0x84, SPINEL_CMD_PROP_VALUE_IS, SPINEL_PROP_PROTOCOL_VERSION, 4, 3]), (
        f"CDC 1 ProtocolVersion mismatch: {pv_rsp_1.hex()}"
    )

    # Verify RCP actually saw IID 0 for CDC 0 frames and IID 1 for CDC 1 frames
    assert hw.rcp_rx_iids == [0, 0, 1, 1], (
        f"Expected RCP to receive IIDs [0, 0, 1, 1], got {hw.rcp_rx_iids}"
    )

    LOGGER.info(
        "PASS: Auto-exited in_boot at 460800 and completed Spinel HDLC round-trips on CDC 0 (IID 0) & CDC 1 (IID 1)"
    )

    t0.close()
    t1.close()
    await t0.wait_closed()
    await t1.wait_closed()


async def async_main() -> None:
    global SIM_HW
    repo_root = pathlib.Path("/workspace")
    lib = compile_and_load_bridge_lib(repo_root)
    SIM_HW = Zbt2SimulatedHardware(lib)

    unregister = serialx.register_uri_handler(
        scheme="zbt2sim://",
        unique_scheme="zbt2sim://",
        sync_cls=_DummySyncSerial,
        async_transport_cls=Zbt2SimTransport,
    )
    try:
        await test_a_magic_baudrate_dtr_fall_protection(SIM_HW)
        await test_b_real_universal_silabs_flasher_zbt2(SIM_HW)
        await test_c_run_exit_and_dual_cdc_spinel_roundtrip(SIM_HW)
    finally:
        unregister()

    LOGGER.info("ALL UNIVERSAL-SILABS-FLASHER BOOTLOADER & ROLLBACK E2E CHECKS PASSED")


if __name__ == "__main__":
    try:
        asyncio.run(async_main())
    except Exception:
        LOGGER.exception("universal-silabs-flasher E2E FAILED")
        sys.exit(1)
