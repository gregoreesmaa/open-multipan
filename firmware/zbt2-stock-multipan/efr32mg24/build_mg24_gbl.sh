#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build a flashable EFR32MG24 OpenThread MultiPAN RCP .gbl image for
# Home Assistant Connect ZBT-2 using ghcr.io/nabucasa/silabs-firmware-builder.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST_NAME="zbt2_openthread_rcp_multipan.yaml"
MANIFEST_SRC="${SCRIPT_DIR}/${MANIFEST_NAME}"

BUILDER_REPO="${BUILDER_REPO:-https://github.com/NabuCasa/silabs-firmware-builder.git}"
BUILDER_REF="${BUILDER_REF:-main}"
BUILDER_IMAGE="${BUILDER_IMAGE:-ghcr.io/nabucasa/silabs-firmware-builder:latest}"
BUILDER_DIR="${BUILDER_DIR:-${SCRIPT_DIR}/.silabs-firmware-builder}"
OUT_DIR="${OUT_DIR:-${SCRIPT_DIR}/dist}"
CLEAN_BUILD=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Build the ZBT-2 EFR32MG24 OpenThread MultiPAN RCP .gbl firmware image via
ghcr.io/nabucasa/silabs-firmware-builder.

Options:
  --out-dir DIR       Output directory for built .gbl (default: ${OUT_DIR})
  --builder-dir DIR   Local clone of silabs-firmware-builder (default: ${BUILDER_DIR})
  --builder-ref REF   Git branch/tag/commit of silabs-firmware-builder (default: ${BUILDER_REF})
  --image IMAGE       Docker image (default: ${BUILDER_IMAGE})
  --clean             Remove cached builder clone and artifacts before building
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --builder-dir)
            BUILDER_DIR="$2"
            shift 2
            ;;
        --builder-ref)
            BUILDER_REF="$2"
            shift 2
            ;;
        --image)
            BUILDER_IMAGE="$2"
            shift 2
            ;;
        --clean)
            CLEAN_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

for cmd in git docker; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "error: required command not found: ${cmd}" >&2
        exit 1
    fi
done

if [[ ! -f "${MANIFEST_SRC}" ]]; then
    echo "error: manifest not found: ${MANIFEST_SRC}" >&2
    exit 1
fi

if [[ "${CLEAN_BUILD}" -eq 1 ]]; then
    echo "Cleaning ${BUILDER_DIR}..."
    rm -rf "${BUILDER_DIR}"
fi

if [[ ! -d "${BUILDER_DIR}/.git" ]]; then
    echo "Cloning ${BUILDER_REPO} (${BUILDER_REF}) -> ${BUILDER_DIR}..."
    git clone --depth 1 --branch "${BUILDER_REF}" "${BUILDER_REPO}" "${BUILDER_DIR}"
else
    echo "Reusing existing silabs-firmware-builder clone at ${BUILDER_DIR}"
fi

MANIFEST_REL="manifests/nabucasa/zbt2/${MANIFEST_NAME}"
cp "${MANIFEST_SRC}" "${BUILDER_DIR}/${MANIFEST_REL}"

mkdir -p "${BUILDER_DIR}/artifacts" "${OUT_DIR}"
rm -f "${BUILDER_DIR}/artifacts"/zbt2_openthread_rcp_multipan_*.gbl

echo "Running ${BUILDER_IMAGE} for ${MANIFEST_REL}..."
docker run --rm \
    -v "${BUILDER_DIR}:/repo" \
    "${BUILDER_IMAGE}" \
    --manifest "${MANIFEST_REL}" \
    --output gbl \
    --output-dir artifacts

shopt -s nullglob
GBLS=("${BUILDER_DIR}/artifacts"/zbt2_openthread_rcp_multipan_*.gbl)
shopt -u nullglob

if [[ "${#GBLS[@]}" -eq 0 ]]; then
    echo "error: no .gbl produced in ${BUILDER_DIR}/artifacts" >&2
    exit 1
fi

for gbl in "${GBLS[@]}"; do
    dest="${OUT_DIR}/$(basename "${gbl}")"
    cp "${gbl}" "${dest}"
    echo "Built: ${dest}"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${dest}"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${dest}"
    fi
    ls -lh "${dest}"
done
