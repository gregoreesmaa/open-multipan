#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

NET="mpan-zha-dual-host-net"
OTBR_CONT="mpan-zha-otbr-leader"
OTBR_ALIAS="otbr-leader"
ZHA_CONT="mpan-zha-client"
ZHA_MISMATCH_CONT="mpan-zha-mismatch"
FAILED=1

cleanup() {
    if [[ "$FAILED" -ne 0 ]]; then
        mpan_dump_container_logs "$OTBR_CONT"
        mpan_dump_container_logs "$ZHA_CONT"
        mpan_dump_container_logs "$ZHA_MISMATCH_CONT"
    fi
    mpan_cleanup_containers "$ZHA_CONT" "$ZHA_MISMATCH_CONT" "$OTBR_CONT"
    mpan_remove_network "$NET"
}
trap cleanup EXIT

assert_leader_ch15() {
    local state ch
    state="$(mpan_otctl "$OTBR_CONT" state | sed -n '1p' | tr -d '[:space:]')"
    ch="$(mpan_otctl "$OTBR_CONT" channel | sed -n '1p' | tr -d '[:space:]')"
    if [[ "$state" != "leader" || "$ch" != "15" ]]; then
        mpan_die "Expected ${OTBR_CONT} state=leader channel=15, got state=${state} channel=${ch}"
    fi
}

start_zha() {
    local name="$1"
    local channel="$2"
    mpan_cleanup_containers "$name"
    docker run -d \
        --name "$name" \
        --network "$NET" \
        -e "ZHA_SERIAL_PATH=socket://${OTBR_ALIAS}:19999" \
        -e "ZHA_CHANNEL=${channel}" \
        "$ZHA_IMAGE" >/dev/null
}

mpan_log "=== ZHA / zigpy-ziggurat Dual-Host Docker E2E (OTBR + ZHA) ==="
mpan_ensure_network "$NET"

mpan_start_otbr "$OTBR_CONT" "$NET" "--node-id 1 --zigbee-tcp 0.0.0.0:19999" --network-alias "$OTBR_ALIAS"

mpan_log "Forming Thread network on channel 15 in ${OTBR_CONT} (${OTBR_ALIAS})..."
mpan_otctl "$OTBR_CONT" dataset init new >/dev/null
mpan_otctl "$OTBR_CONT" dataset channel 15 >/dev/null
mpan_otctl "$OTBR_CONT" dataset commit active >/dev/null
mpan_otctl "$OTBR_CONT" ifconfig up >/dev/null
mpan_otctl "$OTBR_CONT" thread start >/dev/null
mpan_wait_ot_state "$OTBR_CONT" "leader" 25 || mpan_die "${OTBR_CONT} failed to become leader"
assert_leader_ch15

# Step 1: Channel mismatch rejection (ZHA_CHANNEL=20 vs Thread ch 15).
mpan_log "Step 1: Starting ZHA with mismatched ZHA_CHANNEL=20 (expect rejection)..."
start_zha "$ZHA_MISMATCH_CONT" 20
MISMATCH_DEADLINE=$((SECONDS + 30))
MISMATCH_DONE=0
while (( SECONDS < MISMATCH_DEADLINE )); do
    STATUS="$(docker inspect -f '{{.State.Status}}' "$ZHA_MISMATCH_CONT" 2>/dev/null || echo 'exited')"
    if [[ "$STATUS" == "exited" ]]; then
        MISMATCH_DONE=1
        break
    fi
    if docker logs "$ZHA_MISMATCH_CONT" 2>&1 | grep -F "ZHA_READY" >/dev/null; then
        mpan_die "ZHA unexpectedly reached ZHA_READY on mismatched channel 20!"
    fi
    sleep 0.5
done
if [[ "$MISMATCH_DONE" -ne 1 ]]; then
    mpan_die "ZHA mismatch container did not exit within 30s"
fi
MISMATCH_EXIT="$(docker inspect -f '{{.State.ExitCode}}' "$ZHA_MISMATCH_CONT")"
if [[ "$MISMATCH_EXIT" -eq 0 ]]; then
    mpan_die "Expected non-zero exit code for mismatched ZHA channel 20, got 0"
fi
if docker logs "$ZHA_MISMATCH_CONT" 2>&1 | grep -F "ZHA_READY" >/dev/null; then
    mpan_die "ZHA logged ZHA_READY despite channel mismatch"
fi
if ! docker logs "$ZHA_MISMATCH_CONT" 2>&1 | grep -F "ZHA_ERROR" >/dev/null; then
    mpan_die "Expected ZHA_ERROR in channel-20 mismatch logs"
fi
mpan_log "Step 1 OK: ZHA rejected channel 20 (exit=${MISMATCH_EXIT}); verifying ${OTBR_ALIAS} leader intact..."
assert_leader_ch15
mpan_cleanup_containers "$ZHA_MISMATCH_CONT"

# Step 2: Matching channel 15 attach.
mpan_log "Step 2: Starting ZHA on matching channel 15..."
start_zha "$ZHA_CONT" 15
mpan_wait_log "$ZHA_CONT" "ZHA_READY" 30 || mpan_die "ZHA failed to reach ZHA_READY on channel 15"
assert_leader_ch15
mpan_log "Step 2 OK: ZHA attached on channel 15 (ZHA_READY) and ${OTBR_ALIAS} remains leader."

# Step 3: 3x SIGKILL + restart survival.
for cycle in 1 2 3; do
    mpan_log "Step 3.${cycle}: SIGKILL ${ZHA_CONT} and restart..."
    docker kill -s SIGKILL "$ZHA_CONT" >/dev/null 2>&1 || true
    mpan_cleanup_containers "$ZHA_CONT"
    sleep 1
    assert_leader_ch15

    start_zha "$ZHA_CONT" 15
    mpan_wait_log "$ZHA_CONT" "ZHA_READY" 30 || mpan_die "ZHA failed to recover on SIGKILL cycle ${cycle}"
    assert_leader_ch15
    mpan_log "Step 3.${cycle} OK: ZHA re-attached (ZHA_READY) and ${OTBR_ALIAS} remained leader."
done

FAILED=0
mpan_log "PASS: ZHA / zigpy-ziggurat Dual-Host Docker E2E succeeded (Ch 20 rejection, Ch 15 ZHA_READY, 3x SIGKILL recovery)."
