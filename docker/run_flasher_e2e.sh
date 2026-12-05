#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

REPO_ROOT="$(mpan_repo_root)"
FLASHER_IMAGE="${FLASHER_IMAGE:-open-multipan-flasher-test}"

if [[ "${REBUILD_IMAGE:-0}" == "1" ]] || ! docker image inspect "$FLASHER_IMAGE" >/dev/null 2>&1; then
    mpan_log "Building ${FLASHER_IMAGE} from docker/Dockerfile.flasher-test..."
    docker build \
        -t "$FLASHER_IMAGE" \
        -f "${REPO_ROOT}/docker/Dockerfile.flasher-test" \
        "$REPO_ROOT"
fi

HOST_REPO="$(mpan_docker_path "$REPO_ROOT")"
mpan_log "Running real universal-silabs-flasher Bootloader & Rollback E2E..."
docker run --rm \
    -v "${HOST_REPO}:/workspace:ro" \
    "$FLASHER_IMAGE" \
    python3 /workspace/docker/test_universal_silabs_flasher.py

mpan_log "PASS: universal-silabs-flasher Bootloader & Rollback E2E succeeded."
