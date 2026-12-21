#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

HOST_REPO="$(mpan_docker_path "$(mpan_repo_root)")"

if [[ "${REBUILD_IMAGE:-0}" == "1" ]] || ! docker image inspect "$FLASHER_IMAGE" >/dev/null 2>&1; then
    mpan_log "Building ${FLASHER_IMAGE} from docker/Dockerfile.flasher-test..."
    docker build \
        -t "$FLASHER_IMAGE" \
        -f "${HOST_REPO}/docker/Dockerfile.flasher-test" \
        "$HOST_REPO"
fi

mpan_log "Running real universal-silabs-flasher Bootloader & Rollback E2E..."
docker run --rm \
    -v "${HOST_REPO}:/workspace:ro" \
    "$FLASHER_IMAGE" \
    python3 /workspace/docker/test_universal_silabs_flasher.py

mpan_log "PASS: universal-silabs-flasher Bootloader & Rollback E2E succeeded."
