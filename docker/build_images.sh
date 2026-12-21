#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

REPO_ROOT="$(mpan_docker_path "$(mpan_repo_root)")"

if [[ "${SKIP_BUILD:-0}" == "1" ]]; then
    mpan_log "SKIP_BUILD=1 set; skipping Docker image builds."
    exit 0
fi

if [[ "${INCLUDE_ZHA:-0}" == "1" ]]; then
    mpan_log "Building ${OTBR_IMAGE}, ${ZOH_IMAGE}, ${ORACLE_IMAGE}, ${FLASHER_IMAGE}, and ${ZHA_IMAGE} in parallel..."
else
    mpan_log "Building ${OTBR_IMAGE}, ${ZOH_IMAGE}, ${ORACLE_IMAGE}, and ${FLASHER_IMAGE} in parallel..."
fi

(
    mpan_log "Building ${OTBR_IMAGE} from docker/Dockerfile.otbr-test..."
    docker build -f "${REPO_ROOT}/docker/Dockerfile.otbr-test" -t "${OTBR_IMAGE}" "${REPO_ROOT}"
) &
pid_otbr=$!

(
    mpan_log "Building ${ZOH_IMAGE} from docker/Dockerfile.zoh-client..."
    docker build -f "${REPO_ROOT}/docker/Dockerfile.zoh-client" -t "${ZOH_IMAGE}" "${REPO_ROOT}"
) &
pid_zoh=$!

(
    mpan_log "Building ${ORACLE_IMAGE} from docker/Dockerfile.wireshark-oracle..."
    docker build -f "${REPO_ROOT}/docker/Dockerfile.wireshark-oracle" -t "${ORACLE_IMAGE}" "${REPO_ROOT}"
) &
pid_oracle=$!

(
    mpan_log "Building ${FLASHER_IMAGE} from docker/Dockerfile.flasher-test..."
    docker build -f "${REPO_ROOT}/docker/Dockerfile.flasher-test" -t "${FLASHER_IMAGE}" "${REPO_ROOT}"
) &
pid_flasher=$!

pid_zha=""
if [[ "${INCLUDE_ZHA:-0}" == "1" ]]; then
    (
        mpan_log "Building ${ZHA_IMAGE} from docker/Dockerfile.zha-client..."
        docker build -f "${REPO_ROOT}/docker/Dockerfile.zha-client" -t "${ZHA_IMAGE}" "${REPO_ROOT}"
    ) &
    pid_zha=$!
fi

rc=0
wait "$pid_otbr" || rc=$?
wait "$pid_zoh" || rc=$?
wait "$pid_oracle" || rc=$?
wait "$pid_flasher" || rc=$?
if [[ -n "$pid_zha" ]]; then
    wait "$pid_zha" || rc=$?
fi
if [[ "$rc" -ne 0 ]]; then
    mpan_die "One or more Docker image builds failed (exit=${rc})"
fi

mpan_log "PASS: Built all Open-MultiPAN E2E Docker images."
