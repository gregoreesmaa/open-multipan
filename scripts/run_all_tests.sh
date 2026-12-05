#!/usr/bin/env bash
# Unified 5-tier test runner for open-multipan.
#
# Usage:
#   bash scripts/run_all_tests.sh            # Fast local verification (Tiers 1 + 3, plus Tier 2 if cc present)
#   bash scripts/run_all_tests.sh --fast     # Same as default
#   bash scripts/run_all_tests.sh --firmware # Include Tier 4 real hardware builds (EFR32MG24 .gbl + ESP32-S3 .bin)
#   bash scripts/run_all_tests.sh --docker   # Include Tier 5 9-suite live Docker E2E
#   bash scripts/run_all_tests.sh --all      # Run all 5 tiers end-to-end

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DOCKER_REPO_ROOT="${REPO_ROOT}"
if command -v cygpath >/dev/null 2>&1; then
    DOCKER_REPO_ROOT="$(cygpath -w "${REPO_ROOT}")"
fi
cd "${REPO_ROOT}"

RUN_TIER2_C99=1
RUN_TIER4_FIRMWARE=0
RUN_TIER5_DOCKER=0

for arg in "$@"; do
    case "$arg" in
        --fast) ;;
        --firmware) RUN_TIER4_FIRMWARE=1 ;;
        --docker) RUN_TIER5_DOCKER=1 ;;
        --all)
            RUN_TIER4_FIRMWARE=1
            RUN_TIER5_DOCKER=1
            ;;
        -h|--help)
            sed -n '2,9p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

declare -a NAMES=()
declare -a RESULTS=()
declare -a DURATIONS=()
OVERALL_RC=0

run_gate() {
    local label="$1"
    shift
    local start_ts=$SECONDS
    echo "================================================================"
    echo "[GATE] ${label}"
    echo "================================================================"
    local rc=0
    set +e
    ( set -euo pipefail; "$@" )
    rc=$?
    set -e
    if [[ "$rc" -ne 0 ]]; then
        OVERALL_RC=1
    fi
    local elapsed=$((SECONDS - start_ts))
    NAMES+=("$label")
    DURATIONS+=("${elapsed}s")
    if [[ "$rc" -eq 0 ]]; then
        RESULTS+=("PASS")
    else
        RESULTS+=("FAIL (exit ${rc})")
    fi
}

tier1_rust() {
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
    cargo check -p ieee802154-core -p esp32s3-bridge -p multipan-rcp --no-default-features
    cargo test --workspace
    cargo test --workspace --all-features
    cargo test -p ieee802154-core --features small-crc
    cargo run --release -p virtual-rf-sim
}

tier2_c99_host() {
    local cc_bin="${CC:-cc}"
    if ! command -v "${cc_bin}" >/dev/null 2>&1; then
        echo "No host C compiler (${cc_bin}) found; running Tier 2 inside espressif/idf:v5.4.1..."
        MSYS_NO_PATHCONV=1 docker run --rm -v "${DOCKER_REPO_ROOT}:/workspace" espressif/idf:v5.4.1 bash -euo pipefail -c '
            cc -std=c99 -Wall -Wextra -Werror -Wpedantic -Wstrict-prototypes -Wmissing-prototypes \
                -I/workspace/firmware/efr32mg24-rail-shim/include \
                -c /workspace/firmware/efr32mg24-rail-shim/src/rail_hal_shim.c -o /tmp/rail_hal_shim.o
            test "$(nm -g --defined-only /tmp/rail_hal_shim.o | grep -c " T ")" -eq 18
            cc -std=c99 -Wall -Wextra -Werror -DEFR32MG24_GSDK_PRESENT \
                -I/workspace/firmware/efr32mg24-rail-shim/include \
                -I/workspace/firmware/efr32mg24-rail-shim/tests/mocks \
                /workspace/firmware/efr32mg24-rail-shim/tests/test_rail_hal_shim.c -o /tmp/test_rail_hal_shim
            /tmp/test_rail_hal_shim
            cc -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
                -I/workspace/firmware/zbt2-stock-multipan/esp32s3/main \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/cmd_mode_parser.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/bridge_ctrl_fsm.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/tests/test_spinel_iid_mux.c -o /tmp/test_spinel_iid_mux
            /tmp/test_spinel_iid_mux
            cc -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
                -I/workspace/firmware/zbt2-stock-multipan/esp32s3/main \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/tests/test_uart_460800_saturation.c -o /tmp/test_uart_460800_saturation
            /tmp/test_uart_460800_saturation
        '
        return
    fi

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' RETURN

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -Wpedantic -Wstrict-prototypes -Wmissing-prototypes \
        -Ifirmware/efr32mg24-rail-shim/include \
        -c firmware/efr32mg24-rail-shim/src/rail_hal_shim.c -o "${tmp_dir}/rail_hal_shim.o"
    test "$(nm -g --defined-only "${tmp_dir}/rail_hal_shim.o" | grep -c ' T ')" -eq 18

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -DEFR32MG24_GSDK_PRESENT \
        -Ifirmware/efr32mg24-rail-shim/include \
        -Ifirmware/efr32mg24-rail-shim/tests/mocks \
        firmware/efr32mg24-rail-shim/tests/test_rail_hal_shim.c -o "${tmp_dir}/test_rail_hal_shim"
    "${tmp_dir}/test_rail_hal_shim"

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
        -Ifirmware/zbt2-stock-multipan/esp32s3/main \
        firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c \
        firmware/zbt2-stock-multipan/esp32s3/main/cmd_mode_parser.c \
        firmware/zbt2-stock-multipan/esp32s3/main/bridge_ctrl_fsm.c \
        firmware/zbt2-stock-multipan/esp32s3/tests/test_spinel_iid_mux.c -o "${tmp_dir}/test_spinel_iid_mux"
    "${tmp_dir}/test_spinel_iid_mux"

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
        -Ifirmware/zbt2-stock-multipan/esp32s3/main \
        firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c \
        firmware/zbt2-stock-multipan/esp32s3/tests/test_uart_460800_saturation.c -o "${tmp_dir}/test_uart_460800_saturation"
    "${tmp_dir}/test_uart_460800_saturation"
}

tier3_tooling() {
    local py_bin="python"
    if python3 -c 'import sys' >/dev/null 2>&1; then
        py_bin="python3"
    fi
    node --test extensions/z2m-storm-shaper/storm_shaper.test.mjs
    "${py_bin}" scripts/zbt2_canary_check.py --self-test
    "${py_bin}" scripts/analyze_mg24_elf.py --self-test
    bash scripts/verify_backups.sh --self-test
    for f in docker/*.sh scripts/*.sh firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh firmware/zbt2-stock-multipan/efr32mg24/build_mg24_gbl.sh; do
        bash -n "$f"
    done
    "${py_bin}" -c '
import pathlib, re, sys

# 1. LF / zero-CR hygiene across scripts, workflows, udev rules, YAML/SLCP, and Python tools
globs = [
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
bad = [str(p) for g in globs for p in pathlib.Path(".").glob(g) if b"\r" in p.read_bytes()]
if bad:
    print("ERROR: CR bytes found in:", bad, file=sys.stderr)
    sys.exit(1)

# 2. OSS & ZBT-2 Hardware Regression Gate: SLCP + VCOM config + build_gbl.sh
slcp_text = pathlib.Path("firmware/efr32mg24-rail-shim/zbt2_app/open_multipan_zbt2.slcp").read_text(encoding="utf-8")
build_gbl_text = pathlib.Path("firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh").read_text(encoding="utf-8")
vcom_h_text = pathlib.Path("firmware/efr32mg24-rail-shim/zbt2_app/config/sl_iostream_eusart_vcom_config.h").read_text(encoding="utf-8")

def require_cfg(name, expected):
    pat = rf"-\s+name:\s*{re.escape(name)}\s*\n\s+value:\s*{re.escape(expected)}(?=\s|$)"
    if not re.search(pat, slcp_text):
        raise SystemExit(f"SLCP regression: expected {name} == {expected}")

require_cfg("SL_RAIL_UTIL_PA_VOLTAGE_MV", "\"3300\"")
require_cfg("SL_STACK_SIZE", "\"8192\"")
require_cfg("SL_HEAP_SIZE", "\"0\"")
require_cfg("SL_CLOCK_MANAGER_HFXO_FREQ", "\"39000000\"")
require_cfg("SL_CLOCK_MANAGER_HFXO_CTUNE", "\"108\"")
require_cfg("SL_IOSTREAM_EUSART_VCOM_BAUDRATE", "\"2000000\"")
require_cfg("SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE", "\"2048\"")
require_cfg("CORE_ATOMIC_BASE_PRIORITY_LEVEL", "\"1\"")
require_cfg("SL_IOSTREAM_EUSART_VCOM_FLOW_CONTROL_TYPE", "SL_IOSTREAM_EUSART_UART_FLOW_CTRL_NONE")
require_cfg("SL_IOSTREAM_EUSART_VCOM_CONVERT_BY_DEFAULT_LF_TO_CRLF", "\"0\"")

for comp in ("device_init_emu", "sli_protocol_crypto"):
    if not re.search(rf"-\s+id:\s*{re.escape(comp)}\b", slcp_text):
        raise SystemExit(f"SLCP regression: missing component {comp}")
for forbidden in ("se_manager", "nvm3"):
    if re.search(rf"-\s+id:\s*.*{re.escape(forbidden)}", slcp_text):
        raise SystemExit(f"SLCP regression: forbidden component matching {forbidden}")

sdk_m = re.search(r"sdk:\s*\n(?:[ \t]+.*\n)*?[ \t]+version:\s*([0-9.]+)", slcp_text)
gbl_m = re.search(r"simplicity_sdk_([0-9.]+)", build_gbl_text)
if not sdk_m or not gbl_m or sdk_m.group(1) != gbl_m.group(1):
    raise SystemExit(f"SDK version mismatch between SLCP ({sdk_m and sdk_m.group(1)}) and build_gbl.sh ({gbl_m and gbl_m.group(1)})")

for macro, val in [
    ("SL_IOSTREAM_EUSART_VCOM_BAUDRATE", "2000000"),
    ("SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE", "2048"),
    ("SL_IOSTREAM_EUSART_VCOM_FLOW_CONTROL_TYPE", "SL_IOSTREAM_EUSART_UART_FLOW_CTRL_NONE"),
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

# 3. OSS & ZBT-2 Hardware Regression Gate: udev/70-open-multipan-zbt2.rules
udev_text = pathlib.Path("udev/70-open-multipan-zbt2.rules").read_text(encoding="utf-8")
for required_tok in (
    "ACTION==\"remove\", GOTO=\"open_multipan_end\"",
    "LABEL=\"open_multipan_end\"",
    "ACTION==\"add|change|move|bind\"",
    "ENV{ID_MM_DEVICE_IGNORE}=\"1\"",
    "ENV{ID_MM_PORT_IGNORE}=\"1\"",
):
    if required_tok not in udev_text:
        raise SystemExit(f"udev regression: missing {required_tok!r}")

# Join backslash-continued udev rules to validate VID:PID pairs and forbid ATTRS{idVendor}+ATTRS{bInterfaceNumber}
joined_rules = []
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
        raise SystemExit(f"udev regression: forbidden combined ATTRS{{idVendor}} + ATTRS{{bInterfaceNumber}} in rule: {rule}")
    if "SUBSYSTEM==\"usb\"" in rule:
        if "ACTION==\"add|change|move|bind\"" not in rule:
            raise SystemExit(f"udev regression: SUBSYSTEM==\"usb\" rule missing ACTION==\"add|change|move|bind\": {rule}")
        if "ENV{ID_MM_DEVICE_IGNORE}=\"1\"" not in rule:
            raise SystemExit(f"udev regression: SUBSYSTEM==\"usb\" rule missing ENV{{ID_MM_DEVICE_IGNORE}}=\"1\": {rule}")
    if "SUBSYSTEM==\"tty\"" in rule:
        if "ENV{ID_MM_PORT_IGNORE}=\"1\"" not in rule:
            raise SystemExit(f"udev regression: SUBSYSTEM==\"tty\" rule missing ENV{{ID_MM_PORT_IGNORE}}=\"1\": {rule}")

# Includes 303a:0009 (ESP32-S3 USB-OTG ROM Download Mode, found on real ZBT-2 hardware 2026-12-05)
for vid, pid in [("303a", "831a"), ("303a", "4001"), ("303a", "8001"), ("303a", "1001"), ("303a", "0009"), ("10c4", "ea60")]:
    if not any(
        (f"ATTR{{idVendor}}==\"{vid}\"" in r or f"ATTRS{{idVendor}}==\"{vid}\"" in r)
        and (f"ATTR{{idProduct}}==\"{pid}\"" in r or f"ATTRS{{idProduct}}==\"{pid}\"" in r)
        for r in joined_rules
    ):
        raise SystemExit(f"udev regression: missing VID:PID rule for {vid}:{pid}")
print("PASS: OSS & ZBT-2 Hardware Regression Gate (SLCP, VCOM config, udev, LF hygiene)")
'
}

tier4_firmware() {
    cargo build --manifest-path firmware/efr32mg24-rail-shim/Cargo.toml --release --target thumbv8m.main-none-eabihf
    MSYS_NO_PATHCONV=1 docker run --rm --entrypoint bash -v "${DOCKER_REPO_ROOT}:/workspace" -w /workspace \
        ghcr.io/nabucasa/silabs-firmware-builder:latest -euo pipefail -c '
            bash firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh
            NM=/opt/toolchains/gcc-arm-none-eabi/bin/arm-none-eabi-nm
            ELF=firmware/efr32mg24-rail-shim/zbt2_app/dist/open_multipan_zbt2.elf
            GBL=firmware/efr32mg24-rail-shim/zbt2_app/dist/open_multipan_zbt2.gbl
            test -s "${GBL}"
            test -s "${ELF}"
            NM_OUT=$("${NM}" "${ELF}")
            test -z "$(printf "%s\n" "${NM_OUT}" | grep -F "__rust_alloc" || true)"
            test -z "$(printf "%s\n" "${NM_OUT}" | grep -E " [TtDdBbRrWw] .*nvm3_" || true)"
            test -z "$(printf "%s\n" "${NM_OUT}" | grep -F "fixslice" || true)"
            test -z "$(printf "%s\n" "${NM_OUT}" | grep -E " [TtDdBbRrWw] .*sl_se_aes_crypt_ecb" || true)"
            for s in RAIL_ConfigTxPower RAIL_GetRxTimeFrameEndAlt RAIL_ConfigCal RAIL_Calibrate efr32_cryptoacc_aes128_ecb_encrypt_blocks sli_aes_crypt_ecb_radio sl_device_init_emu; do
                printf "%s\n" "${NM_OUT}" | grep -E " [TtWw] ${s}$" >/dev/null
            done
            /opt/venv/bin/python3 scripts/analyze_mg24_elf.py "${ELF}"
        '
    MSYS_NO_PATHCONV=1 docker run --rm -v "${DOCKER_REPO_ROOT}:/workspace" -w /workspace/firmware/zbt2-stock-multipan/esp32s3 \
        espressif/idf:v5.4.1 bash -euo pipefail -c '
            idf.py set-target esp32s3 && idf.py build
            test -s build/zbt2_multipan_bridge.bin
        '
}

tier5_docker_e2e() {
    bash docker/run_all_e2e.sh
}

run_gate "Tier 1: Rust Workspace, no_std, small-crc & Sim" tier1_rust
if [[ "${RUN_TIER2_C99}" -eq 1 ]]; then
    run_gate "Tier 2: C99 RAIL (21) + ESP32 (22) + UART460k (4) + ABI (18)" tier2_c99_host
fi
run_gate "Tier 3: Z2M (30), Canary (29), Backups (11), ELF/OSS Gate" tier3_tooling
if [[ "${RUN_TIER4_FIRMWARE}" -eq 1 ]]; then
    run_gate "Tier 4: Real Hardware .gbl + ESP32-S3 .bin + ELF Gates" tier4_firmware
fi
if [[ "${RUN_TIER5_DOCKER}" -eq 1 ]]; then
    run_gate "Tier 5: 9-Suite Live Docker E2E + Flasher + Join-BR" tier5_docker_e2e
fi

echo ""
echo "================================================================"
echo "           Open-MultiPAN Unified Test Summary"
echo "================================================================"
printf "%-54s %-16s %s\n" "Tier" "Result" "Duration"
printf "%-54s %-16s %s\n" "------------------------------------------------------" "----------------" "--------"
for i in "${!NAMES[@]}"; do
    printf "%-54s %-16s %s\n" "${NAMES[$i]}" "${RESULTS[$i]}" "${DURATIONS[$i]}"
done
echo "================================================================"
exit "${OVERALL_RC}"
