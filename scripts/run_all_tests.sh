#!/usr/bin/env bash
# Unified 5-tier test runner for open-multipan.
#
# Usage:
#   bash scripts/run_all_tests.sh            # Fast local verification (Tiers 1 + 3, plus Tier 2 if cc present)
#   bash scripts/run_all_tests.sh --fast     # Same as default
#   bash scripts/run_all_tests.sh --firmware # Include Tier 4 real hardware builds (EFR32MG24 .gbl + ESP32-S3 .bin)
#   bash scripts/run_all_tests.sh --docker   # Include Tier 5 7-suite live Docker E2E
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
            test "$(nm -g --defined-only /tmp/rail_hal_shim.o | grep -c " T ")" -eq 13
            cc -std=c99 -Wall -Wextra -Werror -DEFR32MG24_GSDK_PRESENT \
                -I/workspace/firmware/efr32mg24-rail-shim/include \
                -I/workspace/firmware/efr32mg24-rail-shim/tests/mocks \
                /workspace/firmware/efr32mg24-rail-shim/tests/test_rail_hal_shim.c -o /tmp/test_rail_hal_shim
            /tmp/test_rail_hal_shim
            cc -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
                -I/workspace/firmware/zbt2-stock-multipan/esp32s3/main \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/main/cmd_mode_parser.c \
                /workspace/firmware/zbt2-stock-multipan/esp32s3/tests/test_spinel_iid_mux.c -o /tmp/test_spinel_iid_mux
            /tmp/test_spinel_iid_mux
        '
        return
    fi

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -Wpedantic -Wstrict-prototypes -Wmissing-prototypes \
        -Ifirmware/efr32mg24-rail-shim/include \
        -c firmware/efr32mg24-rail-shim/src/rail_hal_shim.c -o /tmp/rail_hal_shim.o
    test "$(nm -g --defined-only /tmp/rail_hal_shim.o | grep -c ' T ')" -eq 13

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -DEFR32MG24_GSDK_PRESENT \
        -Ifirmware/efr32mg24-rail-shim/include \
        -Ifirmware/efr32mg24-rail-shim/tests/mocks \
        firmware/efr32mg24-rail-shim/tests/test_rail_hal_shim.c -o /tmp/test_rail_hal_shim
    /tmp/test_rail_hal_shim

    "${cc_bin}" -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
        -Ifirmware/zbt2-stock-multipan/esp32s3/main \
        firmware/zbt2-stock-multipan/esp32s3/main/spinel_iid_mux.c \
        firmware/zbt2-stock-multipan/esp32s3/main/cmd_mode_parser.c \
        firmware/zbt2-stock-multipan/esp32s3/tests/test_spinel_iid_mux.c -o /tmp/test_spinel_iid_mux
    /tmp/test_spinel_iid_mux
}

tier3_tooling() {
    local py_bin="python"
    if python3 -c 'import sys' >/dev/null 2>&1; then
        py_bin="python3"
    fi
    node --test extensions/z2m-storm-shaper/storm_shaper.test.mjs
    "${py_bin}" scripts/zbt2_canary_check.py --self-test
    bash scripts/verify_backups.sh --self-test
    for f in docker/*.sh scripts/*.sh firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh; do
        bash -n "$f"
    done
    "${py_bin}" -c '
import pathlib, sys
globs = ["docker/*.sh", "scripts/*.sh", ".github/workflows/*.yml", "udev/*.rules", "firmware/efr32mg24-rail-shim/zbt2_app/*.sh", "firmware/efr32mg24-rail-shim/zbt2_app/*.slcp"]
bad = [str(p) for g in globs for p in pathlib.Path(".").glob(g) if b"\r" in p.read_bytes()]
if bad:
    print("ERROR: CR bytes found in:", bad, file=sys.stderr)
    sys.exit(1)
'
}

tier4_firmware() {
    cargo build --manifest-path firmware/efr32mg24-rail-shim/Cargo.toml --release --target thumbv8m.main-none-eabihf
    MSYS_NO_PATHCONV=1 docker run --rm --entrypoint bash -v "${DOCKER_REPO_ROOT}:/workspace" -w /workspace \
        ghcr.io/nabucasa/silabs-firmware-builder:latest -euo pipefail -c '
            bash firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh
            NM=/opt/toolchains/gcc-arm-none-eabi/bin/arm-none-eabi-nm
            ELF=firmware/efr32mg24-rail-shim/zbt2_app/dist/open_multipan_zbt2.elf
            NM_OUT=$("${NM}" "${ELF}")
            test -z "$(printf "%s\n" "${NM_OUT}" | grep -F "__rust_alloc" || true)"
            test -z "$(printf "%s\n" "${NM_OUT}" | grep -E " [TtDdBbRrWw] .*nvm3_" || true)"
            test -z "$(printf "%s\n" "${NM_OUT}" | grep -F "fixslice" || true)"
            for s in RAIL_ConfigTxPower RAIL_GetRxTimeFrameEndAlt RAIL_ConfigCal RAIL_Calibrate efr32_cryptoacc_aes128_ecb_encrypt_blocks sli_aes_crypt_ecb_radio; do
                printf "%s\n" "${NM_OUT}" | grep -E " [TtWw] ${s}$" >/dev/null
            done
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
    run_gate "Tier 2: C99 RAIL Shim (14) + ESP32-S3 Mux (16) + ABI" tier2_c99_host
fi
run_gate "Tier 3: Z2M JS (21), Canary Py (21), Backups (6), Hygiene" tier3_tooling
if [[ "${RUN_TIER4_FIRMWARE}" -eq 1 ]]; then
    run_gate "Tier 4: Real Hardware .gbl + ESP32-S3 .bin + ELF Gates" tier4_firmware
fi
if [[ "${RUN_TIER5_DOCKER}" -eq 1 ]]; then
    run_gate "Tier 5: 7-Suite Live Docker E2E + Wireshark Oracle" tier5_docker_e2e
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
