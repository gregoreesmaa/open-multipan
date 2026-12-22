#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Fetch and SHA-256 verify the prebuilt ESP32-S3 Zigbee 3.0 NCP static library
# and FFI header from the pinned gregoreesmaa/open-znp GitHub Release.
#
# Provenance & from-source rebuild:
#   Built from gregoreesmaa/open-znp at the pinned tag/commit below via
#   `cargo build --release -p zigbee-ncp --target xtensa-esp32s3-none-elf --features ffi,aes-hw-esp32s3`.
#   The extracted archive includes `prebuilt/VERSION` containing two lines:
#   `<tag>\n<40-char-sha>` matching `ZIGBEE_HOST_VERSION` and the pinned commit.
#
# Exits 0 on success (or --help), 1 on download/verification failure, 2 on usage error.

set -euo pipefail

ZIGBEE_HOST_REPO="https://github.com/gregoreesmaa/open-znp"
# Pinned commit: 3f36746a00bc6938be987186d8c8af780344b9fe
ZIGBEE_HOST_VERSION="v0.2.5"
ZIGBEE_NCP_ARCHIVE="zigbee-ncp-esp32s3-${ZIGBEE_HOST_VERSION}.tar.gz"
ZIGBEE_NCP_URL="${ZIGBEE_HOST_REPO}/releases/download/${ZIGBEE_HOST_VERSION}/${ZIGBEE_NCP_ARCHIVE}"
ZIGBEE_NCP_SHA256="d3aa3aba224c4575b1f2e828eec49e64c26687039445bea04dd9d9e594e86544"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEFAULT_DEST_DIR="${REPO_ROOT}/firmware/zbt2-stock-multipan/esp32s3/prebuilt"

usage() {
    cat <<EOF
Usage: fetch_zigbee_ncp.sh [DEST_DIR]
       fetch_zigbee_ncp.sh --help

Download and SHA-256 verify the prebuilt ESP32-S3 Zigbee 3.0 NCP static library
(libzigbee_ncp.a + zigbee_ncp_ffi.h) for open-multipan from:
  ${ZIGBEE_NCP_URL}

Arguments:
  DEST_DIR   Destination directory (default: ${DEFAULT_DEST_DIR})

Options:
  -h, --help Show this help message and exit.

Exit codes:
  0  Archive downloaded, verified, and extracted
  1  Missing dependency (curl/tar/sha256), download error, or SHA-256 mismatch
  2  Invalid CLI usage
EOF
}

if (( $# > 0 )); then
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "ERROR: Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
fi
if (( $# > 1 )); then
    echo "ERROR: Too many arguments (expected at most 1 DEST_DIR)." >&2
    usage >&2
    exit 2
fi

DEST_DIR="${1:-${DEFAULT_DEST_DIR}}"

for cmd in curl tar; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "ERROR: Required tool '${cmd}' is not installed or not on PATH. Install '${cmd}' and retry." >&2
        exit 1
    fi
done

compute_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file}" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file}" | awk '{print $1}'
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${file}"
    elif command -v python >/dev/null 2>&1; then
        python -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${file}"
    else
        echo "ERROR: No SHA-256 tool found (checked sha256sum, shasum, python3, python)." >&2
        exit 1
    fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

TARBALL="${TMP_DIR}/${ZIGBEE_NCP_ARCHIVE}"
echo "Downloading ${ZIGBEE_NCP_URL} ..."
if ! curl --proto '=https' --tlsv1.2 -fsSL -o "${TARBALL}" "${ZIGBEE_NCP_URL}"; then
    echo "ERROR: Failed to download ${ZIGBEE_NCP_URL}. Check internet connectivity and retry." >&2
    exit 1
fi

ACTUAL_SHA256="$(compute_sha256 "${TARBALL}")"
if [[ "${ACTUAL_SHA256}" != "${ZIGBEE_NCP_SHA256}" ]]; then
    echo "ERROR: SHA-256 mismatch for ${ZIGBEE_NCP_ARCHIVE}" >&2
    echo "  expected: ${ZIGBEE_NCP_SHA256}" >&2
    echo "  actual:   ${ACTUAL_SHA256}" >&2
    exit 1
fi
echo "Verified SHA-256: ${ACTUAL_SHA256}"

mkdir -p "${DEST_DIR}"
rm -rf "${DEST_DIR}/libzigbee_ncp.a" "${DEST_DIR}/include" "${DEST_DIR}/VERSION"
tar -xzf "${TARBALL}" -C "${DEST_DIR}"

for req in "libzigbee_ncp.a" "include/zigbee_ncp_ffi.h" "VERSION"; do
    if [[ ! -s "${DEST_DIR}/${req}" ]]; then
        echo "ERROR: Expected file missing from archive: ${DEST_DIR}/${req}" >&2
        exit 1
    fi
done

echo "Installed zigbee-ncp ${ZIGBEE_HOST_VERSION} into ${DEST_DIR}"
