#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

# Build open_multipan_zbt2 ELF + .gbl for EFR32MG24A420F1536IM40 inside
# ghcr.io/nabucasa/silabs-firmware-builder:latest.

export PATH="/opt/silabs/bin:/opt/toolchains/gcc-arm-none-eabi/bin:${PATH}"
export STUDIO_ADAPTER_PACK_PATH="/opt/silabs/python:/opt/silabs/zap"
export ARM_GCC_DIR="/opt/toolchains/gcc-arm-none-eabi"
export POST_BUILD_EXE="/bin/true"
export NINJA_EXE_PATH="/usr/bin/ninja"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHIM_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SDK_DIR="${SDK_DIR:-/opt/silabs/sdks/simplicity_sdk_2026.6.1}"
BUILD_DIR="${SCRIPT_DIR}/build"
DIST_DIR="${SCRIPT_DIR}/dist"
RUST_LIB="${SHIM_DIR}/target/thumbv8m.main-none-eabihf/release/libefr32mg24_rail_shim.a"

if [[ ! -f "${RUST_LIB}" ]]; then
    echo "ERROR: Missing Rust staticlib: ${RUST_LIB}" >&2
    exit 1
fi

rm -rf "${BUILD_DIR}" "${DIST_DIR}"
mkdir -p "${BUILD_DIR}" "${DIST_DIR}"

echo "=== [1/4] slc generate (cmake) for EFR32MG24A420F1536IM40 ==="
slc signature trust --sdk-package-path "${SDK_DIR}" >/dev/null 2>&1 || true
slc generate \
    -p "${SCRIPT_DIR}/open_multipan_zbt2.slcp" \
    -d "${BUILD_DIR}" \
    --with EFR32MG24A420F1536IM40 \
    --sdk-package-path "${SDK_DIR}" \
    --toolchain toolchain_gcc \
    --output-type cmake \
    --force

echo "=== [2/4] Compile & link with arm-none-eabi-gcc + libefr32mg24_rail_shim.a ==="
cat > "${BUILD_DIR}/cmake_gcc/open_multipan_zbt2_project.cmake" <<EOF
# Optimize hot RAIL ISR shim path at -O3.
set_source_files_properties("../../../src/rail_hal_shim.c" PROPERTIES
    COMPILE_OPTIONS "-O3"
)
# Link the pure-Rust no_std Multi-PAN RCP staticlib with --gc-sections.
target_link_libraries(open_multipan_zbt2 PRIVATE
    "${RUST_LIB}"
)
target_link_options(open_multipan_zbt2 PRIVATE
    -Wl,--gc-sections
)
EOF

cmake \
    -S "${BUILD_DIR}/cmake_gcc" \
    -B "${BUILD_DIR}/out" \
    -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="${BUILD_DIR}/cmake_gcc/toolchain.cmake"

cmake --build "${BUILD_DIR}/out" -j"$(nproc)"

ELF_PATH="$(find "${BUILD_DIR}/out" -maxdepth 2 -name 'open_multipan_zbt2.out' -o -name 'open_multipan_zbt2.elf' | head -n 1)"
if [[ -z "${ELF_PATH}" || ! -f "${ELF_PATH}" ]]; then
    echo "ERROR: Linked ELF/OUT not found under ${BUILD_DIR}/out" >&2
    find "${BUILD_DIR}/out" -maxdepth 2 -ls >&2
    exit 1
fi

cp "${ELF_PATH}" "${DIST_DIR}/open_multipan_zbt2.elf"

echo "=== [2.5/4] Post-link ELF & generated config verification gates ==="
NM_OUT="$(arm-none-eabi-nm -n "${DIST_DIR}/open_multipan_zbt2.elf")"
for sym in sli_aes_crypt_ecb_radio sl_device_init_emu sl_device_init_dcdc RAIL_ConfigCal RAIL_Calibrate; do
    if ! grep -qE "[[:space:]]${sym}$" <<< "${NM_OUT}"; then
        echo "ERROR: Required ELF symbol missing: ${sym}" >&2
        exit 1
    fi
done
for bad_sym in nvm3_ sl_se_aes_crypt_ecb; do
    if grep -qE "[[:space:]]${bad_sym}" <<< "${NM_OUT}"; then
        echo "ERROR: Forbidden ELF symbol present: ${bad_sym}" >&2
        grep -E "[[:space:]]${bad_sym}" <<< "${NM_OUT}" | head -n 10 >&2
        exit 1
    fi
done
if ! grep -rnE 'SL_RAIL_UTIL_PA_VOLTAGE_MV.*3300' "${BUILD_DIR}/config" >/dev/null 2>&1; then
    echo "ERROR: Generated config missing SL_RAIL_UTIL_PA_VOLTAGE_MV.*3300" >&2
    exit 1
fi
if ! grep -rnE 'SL_IOSTREAM_EUSART_UART_FLOW_CTRL_NONE' "${BUILD_DIR}/config" >/dev/null 2>&1; then
    echo "ERROR: Generated config missing SL_IOSTREAM_EUSART_UART_FLOW_CTRL_NONE" >&2
    exit 1
fi
echo "ELF & config verification gates: OK"

echo "=== [3/4] arm-none-eabi-size ==="
arm-none-eabi-size -A "${DIST_DIR}/open_multipan_zbt2.elf"
arm-none-eabi-size "${DIST_DIR}/open_multipan_zbt2.elf"

echo "=== [4/4] Package & verify open_multipan_zbt2.gbl ==="
GBL_PATH="${DIST_DIR}/open_multipan_zbt2.gbl"
if command -v commander >/dev/null 2>&1; then
    commander gbl create "${GBL_PATH}" --app "${DIST_DIR}/open_multipan_zbt2.elf"
    commander gbl parse "${GBL_PATH}"
else
    /opt/venv/bin/python3 - "${DIST_DIR}/open_multipan_zbt2.elf" "${GBL_PATH}" <<'PYEOF'
import sys
from pathlib import Path
from pygbl import build_application_gbl3, parse_firmware_image

elf_path = Path(sys.argv[1])
gbl_path = Path(sys.argv[2])

with elf_path.open("rb") as f:
    gbl = build_application_gbl3(f)

gbl_bytes = gbl.serialize()
gbl_path.write_bytes(gbl_bytes)

parsed = parse_firmware_image(gbl_bytes, validate=True)
print(f"GBL written: {gbl_path} ({len(gbl_bytes)} bytes)")
print(f"GBL CRC32 validated: OK ({type(parsed).__name__})")
for idx, tag in enumerate(parsed.tags):
    if hasattr(tag, "address") and hasattr(tag, "data"):
        print(f"  tag[{idx}] {type(tag).__name__}: addr=0x{tag.address:08X} len={len(tag.data)} bytes")
    else:
        print(f"  tag[{idx}] {type(tag).__name__}: {tag}")
PYEOF
fi
