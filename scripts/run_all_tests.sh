#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Unified 5-tier test runner for open-multipan.
#
# Usage:
#   bash scripts/run_all_tests.sh            # Fast local verification (Tiers 1–3: Rust, C99 harnesses, tooling & web)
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

usage() {
    cat <<'EOF'
Usage: bash scripts/run_all_tests.sh [OPTIONS]

Unified 5-tier test runner for open-multipan.

Options:
  --fast       Fast local verification (Tiers 1-3; default)
  --firmware   Include Tier 4 real hardware builds (EFR32MG24 .gbl + ESP32-S3 .bin)
  --docker     Include Tier 5 9-suite live Docker E2E
  --all        Run all 5 tiers end-to-end
  -h, --help   Show this help message and exit

Exit codes:
  0  All selected test tiers passed
  1  One or more test tiers failed
  2  Invalid CLI usage
EOF
}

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
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            usage >&2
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
    if ! command -v cargo >/dev/null 2>&1; then
        echo "ERROR: 'cargo' not found on PATH. Install Rust via https://rustup.rs and retry." >&2
        return 1
    fi
    cargo fmt --all -- --check
    cargo fmt --manifest-path firmware/efr32mg24-rail-shim/Cargo.toml -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --manifest-path firmware/efr32mg24-rail-shim/Cargo.toml --tests -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
    cargo check -p esp32s3-bridge -p multipan-rcp --no-default-features
    cargo test --workspace
    cargo test --workspace --all-features
    cargo test --manifest-path firmware/efr32mg24-rail-shim/Cargo.toml
    cargo run --release -p virtual-rf-sim
}

tier2_c99_host() {
    local cc_bin="${CC:-cc}"
    if ! command -v "${cc_bin}" >/dev/null 2>&1; then
        if ! command -v docker >/dev/null 2>&1; then
            echo "ERROR: Neither host C compiler '${cc_bin}' nor 'docker' was found on PATH. Install gcc/clang or Docker and retry." >&2
            return 1
        fi
        echo "No host C compiler (${cc_bin}) found; running Tier 2 inside espressif/idf:v5.4.1..."
        MSYS_NO_PATHCONV=1 docker run --rm -v "${DOCKER_REPO_ROOT}:/workspace" espressif/idf:v5.4.1 bash -euo pipefail -c '
            cc -std=c99 -Wall -Wextra -Werror -Wpedantic -Wstrict-prototypes -Wmissing-prototypes \
                -I/workspace/firmware/efr32mg24-rail-shim/include \
                -c /workspace/firmware/efr32mg24-rail-shim/src/rail_hal_shim.c -o /tmp/rail_hal_shim.o
            test "$(nm -g --defined-only /tmp/rail_hal_shim.o | grep -c " T ")" -eq 27
            cc -std=c99 -Wall -Wextra -Werror -DEFR32MG24_GSDK_PRESENT -DRAIL_HAL_HOST_TEST \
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
            cc -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
                -DESP32S3_HOST_TEST \
                -DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE \
                -DCONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP \
                -I/workspace/firmware/zbt2-stock-multipan/esp32s3/tests/mocks \
                -I/workspace/firmware/zbt2-stock-multipan/esp32s3/main \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/cmd_mode_parser.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/bridge_ctrl_fsm.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/usb_uart_bridge_main.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/tests/test_esp32s3_regressions.c \
                -o /tmp/test_esp32s3_regressions
            /tmp/test_esp32s3_regressions
        '
        return
    fi

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -Wpedantic -Wstrict-prototypes -Wmissing-prototypes \
        -Ifirmware/efr32mg24-rail-shim/include \
        -c firmware/efr32mg24-rail-shim/src/rail_hal_shim.c -o "${tmp_dir}/rail_hal_shim.o"
    test "$(nm -g --defined-only "${tmp_dir}/rail_hal_shim.o" | grep -c ' T ')" -eq 27

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -DEFR32MG24_GSDK_PRESENT -DRAIL_HAL_HOST_TEST \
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

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
        -DESP32S3_HOST_TEST \
        -DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE \
        -DCONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP \
        -Ifirmware/zbt2-stock-multipan/esp32s3/tests/mocks \
        -Ifirmware/zbt2-stock-multipan/esp32s3/main \
        firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c \
        firmware/zbt2-stock-multipan/esp32s3/main/cmd_mode_parser.c \
        firmware/zbt2-stock-multipan/esp32s3/main/bridge_ctrl_fsm.c \
        firmware/zbt2-stock-multipan/esp32s3/main/usb_uart_bridge_main.c \
        firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c \
        firmware/zbt2-stock-multipan/esp32s3/tests/test_esp32s3_regressions.c \
        -o "${tmp_dir}/test_esp32s3_regressions"
    "${tmp_dir}/test_esp32s3_regressions"
}

tier3_tooling() {
    local py_bin="python"
    if python3 -c 'import sys' >/dev/null 2>&1; then
        py_bin="python3"
    fi
    "${py_bin}" scripts/zbt2_canary_check.py --self-test
    "${py_bin}" scripts/zbt2_enter_bootloader.py --self-test
    "${py_bin}" scripts/zbt2_flash.py --self-test
    "${py_bin}" scripts/analyze_mg24_elf.py --self-test
    if ! command -v node >/dev/null 2>&1; then
        echo "ERROR: 'node' not found on PATH. Install Node.js (>= 20) to run Web Flasher tests and retry." >&2
        return 1
    fi
    node --test web/tests/*.test.mjs
    bash scripts/verify_backups.sh --self-test
    for f in docker/*.sh scripts/*.sh firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh firmware/zbt2-stock-multipan/efr32mg24/build_mg24_gbl.sh; do
        bash -n "$f"
    done
    "${py_bin}" scripts/check_hw_invariants.py
    "${py_bin}" scripts/check_licenses.py
}

tier4_firmware() {
    if ! command -v cargo >/dev/null 2>&1; then
        echo "ERROR: 'cargo' not found on PATH. Install Rust via https://rustup.rs and retry." >&2
        return 1
    fi
    if ! command -v docker >/dev/null 2>&1; then
        echo "ERROR: 'docker' not found on PATH. Install Docker to run Tier 4 firmware builds." >&2
        return 1
    fi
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
            # SW_AES_CACHE intentionally links cached fixslice AES-128 in thread mode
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
    if ! command -v docker >/dev/null 2>&1; then
        echo "ERROR: 'docker' not found on PATH. Install Docker to run Tier 5 E2E tests." >&2
        return 1
    fi
    bash docker/run_all_e2e.sh
}

run_gate "Tier 1: Rust Workspace, no_std, crc-small-table & Sim" tier1_rust
if [[ "${RUN_TIER2_C99}" -eq 1 ]]; then
    run_gate "Tier 2: C99 RAIL + ESP32 + Audit (13) + UART460k + ABI" tier2_c99_host
fi
run_gate "Tier 3: Canary, Bootloader, Backups, ELF & HW Gate" tier3_tooling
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
