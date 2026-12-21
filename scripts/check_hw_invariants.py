#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""EXP-05 & OSS/ZBT-2 Hardware Regression Gate for open-multipan.

Single source of truth invoked by both scripts/run_all_tests.sh and
.github/workflows/ci.yml. Enforces:
  1. Strict LF (zero CR) hygiene across scripts, workflows, udev rules, YAML/SLCP, Python tools.
  2. SLCP & VCOM header hardware configuration and Simplicity SDK version sync.
  3. Cross-file UART baudrate equality (SLCP, VCOM header, ESP32 Kconfig, bridge_ctrl_fsm.h).
  4. Hardware FIFO physics invariant: baud <= 460800 OR (MG24 CTS_RTS AND ESP32 CTS_RTS).
  5. udev rule invariants (including 303a:0009 ROM download mode and 303a:831a ZBT-2).
  6. Static ban on RAIL_IEEE802154_CCA_MODE_SIGNAL_AND_RSSI, RAIL_RX_OPTION_FAST_RX2RX,
     and sl_interrupt_manager_set_irq_priority on RAIL internal IRQs.
  7. TX watchdog ordering invariant: RAIL_HAL_HOST_TX_WATCHDOG_US < ASYNC_TX_PRE_CSMA_DEADLINE_US.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
from typing import Optional, Sequence

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

LF_HYGIENE_GLOBS = [
    "docker/*.sh",
    "docker/*.py",
    "scripts/*.sh",
    "scripts/*.py",
    ".github/workflows/*.yml",
    "udev/*.rules",
    "firmware/efr32mg24-rail-shim/zbt2_app/*.sh",
    "firmware/efr32mg24-rail-shim/zbt2_app/*.slcp",
    "firmware/zbt2-stock-multipan/efr32mg24/build_mg24_gbl.sh",
    "firmware/zbt2-stock-multipan/efr32mg24/*.yaml",
]

C_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)

RAIL_INTERNAL_IRQS = (
    "FRC_PRI|FRC|MODEM|RAC_SEQ|RAC_RSM|BUFC|PROTIMER|SYNTH|AGC"
)
BANNED_RAIL_IRQ_PRIORITY_RE = re.compile(
    rf"\bsl_interrupt_manager_set_irq_priority\s*\(\s*"
    rf"(?:{RAIL_INTERNAL_IRQS})(?:_IRQn)?\b"
)


def strip_c_comments(source: str) -> str:
    return C_COMMENT_RE.sub(" ", source)


def check_lf_hygiene() -> None:
    bad = [
        str(p.relative_to(REPO_ROOT))
        for g in LF_HYGIENE_GLOBS
        for p in sorted(REPO_ROOT.glob(g))
        if b"\r" in p.read_bytes()
    ]
    if bad:
        raise SystemExit(f"ERROR: CR bytes found in: {bad}")


def parse_slcp_cfg(slcp_text: str, name: str) -> str:
    pat = rf"-\s+name:\s*{re.escape(name)}\s*\n\s+value:\s*([^\s#]+)"
    m = re.search(pat, slcp_text)
    if not m:
        raise SystemExit(f"SLCP regression: missing configuration entry {name}")
    return m.group(1)


def parse_c_define(header_text: str, macro: str) -> str:
    pat = rf"#define\s+{re.escape(macro)}\s+([^\s/*]+)"
    m = re.search(pat, header_text)
    if not m:
        raise SystemExit(f"VCOM header regression: missing #define {macro}")
    return m.group(1)


def check_slcp_vcom_and_uart_physics() -> None:
    slcp_path = REPO_ROOT / "firmware/efr32mg24-rail-shim/zbt2_app/open_multipan_zbt2.slcp"
    build_gbl_path = REPO_ROOT / "firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh"
    vcom_h_path = REPO_ROOT / "firmware/efr32mg24-rail-shim/zbt2_app/config/sl_iostream_eusart_vcom_config.h"
    kconfig_path = REPO_ROOT / "firmware/zbt2-stock-multipan/esp32s3/main/Kconfig.projbuild"
    fsm_h_path = REPO_ROOT / "firmware/zbt2-stock-multipan/esp32s3/main/bridge_ctrl_fsm.h"
    esp32_main_path = REPO_ROOT / "firmware/zbt2-stock-multipan/esp32s3/main/usb_uart_bridge_main.c"

    slcp_text = slcp_path.read_text(encoding="utf-8")
    build_gbl_text = build_gbl_path.read_text(encoding="utf-8")
    vcom_h_text = vcom_h_path.read_text(encoding="utf-8")
    kconfig_text = kconfig_path.read_text(encoding="utf-8")
    fsm_h_text = fsm_h_path.read_text(encoding="utf-8")
    esp32_main_text = strip_c_comments(esp32_main_path.read_text(encoding="utf-8"))

    def require_cfg(name: str, expected: str) -> None:
        pat = rf"-\s+name:\s*{re.escape(name)}\s*\n\s+value:\s*{re.escape(expected)}(?=\s|$)"
        if not re.search(pat, slcp_text):
            raise SystemExit(f"SLCP regression: expected {name} == {expected}")

    require_cfg("SL_RAIL_UTIL_PA_VOLTAGE_MV", '"3300"')
    require_cfg("SL_STACK_SIZE", '"8192"')
    require_cfg("SL_HEAP_SIZE", '"0"')
    require_cfg("SL_CLOCK_MANAGER_HFXO_FREQ", '"39000000"')
    require_cfg("SL_CLOCK_MANAGER_HFXO_CTUNE", '"108"')
    require_cfg("SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE", '"2048"')
    require_cfg("CORE_ATOMIC_BASE_PRIORITY_LEVEL", '"1"')
    require_cfg("SL_IOSTREAM_EUSART_VCOM_CONVERT_BY_DEFAULT_LF_TO_CRLF", '"0"')

    for comp in ("device_init_emu", "sli_protocol_crypto"):
        if not re.search(rf"-\s+id:\s*{re.escape(comp)}\b", slcp_text):
            raise SystemExit(f"SLCP regression: missing component {comp}")
    for forbidden in ("se_manager", "nvm3"):
        if re.search(rf"-\s+id:\s*.*{re.escape(forbidden)}", slcp_text):
            raise SystemExit(f"SLCP regression: forbidden component matching {forbidden}")

    sdk_m = re.search(r"sdk:\s*\n(?:[ \t]+.*\n)*?[ \t]+version:\s*([0-9.]+)", slcp_text)
    gbl_m = re.search(r"simplicity_sdk_([0-9.]+)", build_gbl_text)
    if not sdk_m or not gbl_m or sdk_m.group(1) != gbl_m.group(1):
        raise SystemExit(
            f"SDK version mismatch between SLCP ({sdk_m and sdk_m.group(1)}) "
            f"and build_gbl.sh ({gbl_m and gbl_m.group(1)})"
        )

    for macro, val in [
        ("SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE", "2048"),
        ("SL_IOSTREAM_EUSART_VCOM_CONVERT_BY_DEFAULT_LF_TO_CRLF", "0"),
        ("SL_IOSTREAM_EUSART_VCOM_TX_PORT", "SL_GPIO_PORT_A"),
        ("SL_IOSTREAM_EUSART_VCOM_TX_PIN", "8"),
        ("SL_IOSTREAM_EUSART_VCOM_RX_PORT", "SL_GPIO_PORT_A"),
        ("SL_IOSTREAM_EUSART_VCOM_RX_PIN", "7"),
        ("SL_IOSTREAM_EUSART_VCOM_CTS_PORT", "SL_GPIO_PORT_A"),
        ("SL_IOSTREAM_EUSART_VCOM_CTS_PIN", "5"),
        ("SL_IOSTREAM_EUSART_VCOM_RTS_PORT", "SL_GPIO_PORT_A"),
        ("SL_IOSTREAM_EUSART_VCOM_RTS_PIN", "0"),
    ]:
        if not re.search(rf"#define\s+{re.escape(macro)}\s+{re.escape(val)}\b", vcom_h_text):
            raise SystemExit(f"VCOM header regression: expected #define {macro} {val}")

    # Cross-check UART baudrate equality across all 4 sources
    slcp_baud_raw = parse_slcp_cfg(slcp_text, "SL_IOSTREAM_EUSART_VCOM_BAUDRATE").strip('"')
    vcom_baud_raw = parse_c_define(vcom_h_text, "SL_IOSTREAM_EUSART_VCOM_BAUDRATE")

    kconfig_m = re.search(
        r"config\s+BOARD_UART_DEFAULT_BAUD_RATE\b(?:[^\n]*\n){1,5}?[ \t]+default\s+([0-9]+)\b",
        kconfig_text,
    )
    if not kconfig_m:
        raise SystemExit("Kconfig regression: missing BOARD_UART_DEFAULT_BAUD_RATE default")

    baud_sources: dict[str, int] = {
        "open_multipan_zbt2.slcp": int(slcp_baud_raw),
        "sl_iostream_eusart_vcom_config.h": int(vcom_baud_raw),
        "Kconfig.projbuild": int(kconfig_m.group(1)),
    }

    fsm_baud_m = re.search(
        r"#define\s+BRIDGE_CTRL_DEFAULT_BAUD\s+\(?\s*(?:\(uint32_t\))?\s*([0-9]+)[uUlL]*\s*\)?",
        fsm_h_text,
    )
    if fsm_baud_m:
        baud_sources["bridge_ctrl_fsm.h"] = int(fsm_baud_m.group(1))

    unique_bauds = set(baud_sources.values())
    if len(unique_bauds) != 1:
        raise SystemExit(f"UART baudrate mismatch across firmware files: {baud_sources}")
    baud = next(iter(unique_bauds))

    # Cross-check MG24 + ESP32 UART flow control and enforce hardware FIFO physics invariant
    slcp_flow = parse_slcp_cfg(slcp_text, "SL_IOSTREAM_EUSART_VCOM_FLOW_CONTROL_TYPE")
    vcom_flow = parse_c_define(vcom_h_text, "SL_IOSTREAM_EUSART_VCOM_FLOW_CONTROL_TYPE")
    if slcp_flow != vcom_flow:
        raise SystemExit(
            f"MG24 flow_ctrl mismatch: SLCP={slcp_flow} vs VCOM header={vcom_flow}"
        )

    esp32_flow_m = re.search(r"\.flow_ctrl\s*=\s*(UART_HW_FLOWCTRL_[A-Z0-9_]+)\b", esp32_main_text)
    if not esp32_flow_m:
        raise SystemExit("ESP32 regression: could not find .flow_ctrl = UART_HW_FLOWCTRL_* in usb_uart_bridge_main.c")
    esp32_flow = esp32_flow_m.group(1)

    mg24_cts_rts = slcp_flow == "SL_IOSTREAM_EUSART_UART_FLOW_CTRL_CTS_RTS"
    esp32_cts_rts = esp32_flow == "UART_HW_FLOWCTRL_CTS_RTS"

    if not (baud <= 460800 or (mg24_cts_rts and esp32_cts_rts)):
        raise SystemExit(
            f"Hardware FIFO physics violation: baud={baud} > 460800 requires BOTH "
            f"MG24 CTS_RTS (got {slcp_flow}) AND ESP32 CTS_RTS (got {esp32_flow})"
        )


def check_udev_rules() -> None:
    udev_text = (REPO_ROOT / "udev/70-open-multipan-zbt2.rules").read_text(encoding="utf-8")
    for required_tok in (
        'ACTION=="remove", GOTO="open_multipan_end"',
        'LABEL="open_multipan_end"',
        'ACTION=="add|change|move|bind"',
        'ENV{ID_MM_DEVICE_IGNORE}="1"',
        'ENV{ID_MM_PORT_IGNORE}="1"',
    ):
        if required_tok not in udev_text:
            raise SystemExit(f"udev regression: missing {required_tok!r}")

    joined_rules: list[str] = []
    buf = ""
    for raw_line in udev_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += " " + stripped[:-1].strip()
        else:
            joined_rules.append((buf + " " + stripped).strip())
            buf = ""
    if buf:
        joined_rules.append(buf.strip())

    for rule in joined_rules:
        if "ATTRS{idVendor}" in rule and "ATTRS{bInterfaceNumber}" in rule:
            raise SystemExit(
                f"udev regression: forbidden combined ATTRS{{idVendor}} + ATTRS{{bInterfaceNumber}} in rule: {rule}"
            )
        if 'SUBSYSTEM=="usb"' in rule:
            if 'ACTION=="add|change|move|bind"' not in rule:
                raise SystemExit(
                    f'udev regression: SUBSYSTEM=="usb" rule missing ACTION=="add|change|move|bind": {rule}'
                )
            if 'ENV{ID_MM_DEVICE_IGNORE}="1"' not in rule:
                raise SystemExit(
                    f'udev regression: SUBSYSTEM=="usb" rule missing ENV{{ID_MM_DEVICE_IGNORE}}="1": {rule}'
                )
        if 'SUBSYSTEM=="tty"' in rule:
            if 'ENV{ID_MM_PORT_IGNORE}="1"' not in rule:
                raise SystemExit(
                    f'udev regression: SUBSYSTEM=="tty" rule missing ENV{{ID_MM_PORT_IGNORE}}="1": {rule}'
                )

    # Includes 303a:0009 (ESP32-S3 USB-OTG ROM Download Mode, found on real ZBT-2 hardware 2026-12-05)
    for vid, pid in [
        ("303a", "831a"),
        ("303a", "4001"),
        ("303a", "8001"),
        ("303a", "1001"),
        ("303a", "0009"),
        ("10c4", "ea60"),
    ]:
        if not any(
            (f'ATTR{{idVendor}}=="{vid}"' in r or f'ATTRS{{idVendor}}=="{vid}"' in r)
            and (f'ATTR{{idProduct}}=="{pid}"' in r or f'ATTRS{{idProduct}}=="{pid}"' in r)
            for r in joined_rules
        ):
            raise SystemExit(f"udev regression: missing VID:PID rule for {vid}:{pid}")


def check_rail_static_bans() -> None:
    c_files = sorted(
        list((REPO_ROOT / "firmware/efr32mg24-rail-shim/src").glob("*.c"))
        + list((REPO_ROOT / "firmware/efr32mg24-rail-shim/zbt2_app").glob("*.c"))
    )
    if not c_files:
        raise SystemExit("Static ban check failed: no MG24 C source files found")

    banned_tokens = (
        "RAIL_IEEE802154_CCA_MODE_SIGNAL_AND_RSSI",
        "RAIL_RX_OPTION_FAST_RX2RX",
    )

    for path in c_files:
        rel = path.relative_to(REPO_ROOT)
        code = strip_c_comments(path.read_text(encoding="utf-8"))
        for tok in banned_tokens:
            if re.search(rf"\b{re.escape(tok)}\b", code):
                raise SystemExit(f"Static ban violation: {tok} found in {rel}")
        irq_m = BANNED_RAIL_IRQ_PRIORITY_RE.search(code)
        if irq_m:
            raise SystemExit(
                f"Static ban violation: RAIL internal IRQ priority override ({irq_m.group(0)}) in {rel}"
            )


def check_tx_watchdog_vs_deadline() -> None:
    shim_c = (REPO_ROOT / "firmware/efr32mg24-rail-shim/src/rail_hal_shim.c").read_text(encoding="utf-8")
    rcp_rs = (REPO_ROOT / "crates/multipan-rcp/src/rcp.rs").read_text(encoding="utf-8")

    wd_m = re.search(
        r"#define\s+RAIL_HAL_HOST_TX_WATCHDOG_US\s+\(?\s*([0-9_]+)(?:U|UL|ULL)?\s*\)?",
        shim_c,
    )
    if not wd_m:
        raise SystemExit("Could not parse RAIL_HAL_HOST_TX_WATCHDOG_US in rail_hal_shim.c")
    watchdog_us = int(wd_m.group(1).replace("_", ""))

    dl_m = re.search(
        r"\bconst\s+ASYNC_TX_PRE_CSMA_DEADLINE_US\s*:\s*u64\s*=\s*([0-9_]+)\s*;",
        rcp_rs,
    )
    if not dl_m:
        raise SystemExit("Could not parse ASYNC_TX_PRE_CSMA_DEADLINE_US in crates/multipan-rcp/src/rcp.rs")
    deadline_us = int(dl_m.group(1).replace("_", ""))

    if not (0 < watchdog_us < deadline_us):
        raise SystemExit(
            f"TX watchdog invariant violation: RAIL_HAL_HOST_TX_WATCHDOG_US ({watchdog_us}) "
            f"must be > 0 and < ASYNC_TX_PRE_CSMA_DEADLINE_US ({deadline_us})"
        )


def build_arg_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        description=(
            "Enforce open-multipan ZBT-2 hardware, UART physics, udev, "
            "RAIL static-ban, and LF-hygiene regression invariants."
        ),
        epilog=(
            "Checks performed:\n"
            "  1. Strict LF (zero CR) hygiene across scripts, workflows, udev, and SLCP/YAML\n"
            "  2. SLCP & VCOM header hardware config + Simplicity SDK version sync\n"
            "  3. Cross-file UART baudrate equality (SLCP, VCOM, ESP32 Kconfig, bridge_ctrl_fsm.h)\n"
            "  4. Hardware FIFO physics: baud <= 460800 OR (MG24 CTS_RTS AND ESP32 CTS_RTS)\n"
            "  5. udev rule invariants (303a:831a ZBT-2, 303a:0009 ROM download mode, etc.)\n"
            "  6. Static bans on unsafe RAIL CCA/RX2RX/IRQ-priority overrides\n"
            "  7. TX watchdog ordering: RAIL_HAL_HOST_TX_WATCHDOG_US < ASYNC_TX_PRE_CSMA_DEADLINE_US\n\n"
            "Exit codes: 0 = PASS, 1 = invariant violation, 2 = CLI usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    build_arg_parser().parse_args(argv)
    check_lf_hygiene()
    check_slcp_vcom_and_uart_physics()
    check_udev_rules()
    check_rail_static_bans()
    check_tx_watchdog_vs_deadline()
    print(
        "PASS: EXP-05 & OSS/ZBT-2 Hardware Regression Gate "
        "(LF hygiene, SLCP/VCOM/UART physics, udev, RAIL static bans, TX watchdog < deadline)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
