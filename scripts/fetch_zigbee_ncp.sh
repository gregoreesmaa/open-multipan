#!/usr/bin/env bash
# Fetch and SHA-256 verify the prebuilt ESP32-S3 Zigbee 3.0 NCP static library
# and FFI header from the pinned gregoreesmaa/zigbee-host GitHub Release.

set -euo pipefail

ZIGBEE_HOST_REPO="https://github.com/gregoreesmaa/zigbee-host"
# NOTE: Bump ZIGBEE_HOST_VERSION (and ZIGBEE_NCP_SHA256) past v0.1.1 once the next
# zigbee-host release (including zigbee_ncp_set_znp_tx_batching & HW AES-CCM*) is tagged.
ZIGBEE_HOST_VERSION="v0.1.1"
ZIGBEE_NCP_ARCHIVE="zigbee-ncp-esp32s3-${ZIGBEE_HOST_VERSION}.tar.gz"
ZIGBEE_NCP_URL="${ZIGBEE_HOST_REPO}/releases/download/${ZIGBEE_HOST_VERSION}/${ZIGBEE_NCP_ARCHIVE}"
ZIGBEE_NCP_SHA256="158f0d05922f4b8e66b6ce7fba09cb4df13926d1e5eed648c3007a75ecb591fe"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEST_DIR="${1:-${REPO_ROOT}/firmware/zbt2-stock-multipan/esp32s3/prebuilt}"

compute_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file}" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file}" | awk '{print $1}'
    else
        echo "ERROR: neither sha256sum nor shasum is installed" >&2
        exit 1
    fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

TARBALL="${TMP_DIR}/${ZIGBEE_NCP_ARCHIVE}"
echo "Downloading ${ZIGBEE_NCP_URL} ..."
curl -fsSL -o "${TARBALL}" "${ZIGBEE_NCP_URL}"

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
