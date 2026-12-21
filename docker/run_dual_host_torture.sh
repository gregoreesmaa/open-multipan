#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

NET="mpan-dual-host-net"
OTBR_CONT="mpan-dual-otbr-leader"
ZOH_CONT="mpan-dual-zoh-client"
ZOH_MISMATCH_CONT="mpan-dual-zoh-mismatch"
ROGUE_CONT="mpan-dual-rogue-tcp"
FAILED=1

cleanup() {
    if [[ "$FAILED" -ne 0 ]]; then
        mpan_dump_container_logs "$OTBR_CONT"
        mpan_dump_container_logs "$ZOH_CONT"
        mpan_dump_container_logs "$ZOH_MISMATCH_CONT"
    fi
    mpan_cleanup_containers "$ZOH_CONT" "$ZOH_MISMATCH_CONT" "$ROGUE_CONT" "$OTBR_CONT"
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

start_zoh() {
    local name="$1"
    local channel="$2"
    mpan_cleanup_containers "$name"
    docker run -d \
        --name "$name" \
        --network "$NET" \
        -e "ZOH_SERIAL_PATH=tcp://${OTBR_CONT}:19999" \
        -e "ZOH_CHANNEL=${channel}" \
        "$ZOH_IMAGE" >/dev/null
}

mpan_log "=== Dual-Host Torture E2E (OTBR + live zigbee-herdsman ZoH) ==="
mpan_ensure_network "$NET"

mpan_start_otbr "$OTBR_CONT" "$NET" "--node-id 1 --zigbee-tcp 0.0.0.0:19999"

mpan_log "Forming Thread network on channel 15 in ${OTBR_CONT}..."
mpan_otctl "$OTBR_CONT" dataset init new >/dev/null
mpan_otctl "$OTBR_CONT" dataset channel 15 >/dev/null
mpan_otctl "$OTBR_CONT" dataset commit active >/dev/null
mpan_otctl "$OTBR_CONT" ifconfig up >/dev/null
mpan_otctl "$OTBR_CONT" thread start >/dev/null
mpan_wait_ot_state "$OTBR_CONT" "leader" 25 || mpan_die "${OTBR_CONT} failed to become leader"
assert_leader_ch15

# Step 1: Channel mismatch rejection (ZOH_CHANNEL=20 vs Thread ch 15).
mpan_log "Step 1: Starting ZoH with mismatched ZOH_CHANNEL=20 (expect rejection)..."
start_zoh "$ZOH_MISMATCH_CONT" 20
MISMATCH_DEADLINE=$((SECONDS + 30))
MISMATCH_DONE=0
while (( SECONDS < MISMATCH_DEADLINE )); do
    STATUS="$(docker inspect -f '{{.State.Status}}' "$ZOH_MISMATCH_CONT" 2>/dev/null || echo 'exited')"
    if [[ "$STATUS" == "exited" ]]; then
        MISMATCH_DONE=1
        break
    fi
    if docker logs "$ZOH_MISMATCH_CONT" 2>&1 | grep -F "ZOH_READY" >/dev/null; then
        mpan_die "ZoH unexpectedly reached ZOH_READY on mismatched channel 20!"
    fi
    sleep 0.5
done
if [[ "$MISMATCH_DONE" -ne 1 ]]; then
    mpan_die "ZoH mismatch container did not exit within 30s"
fi
MISMATCH_EXIT="$(docker inspect -f '{{.State.ExitCode}}' "$ZOH_MISMATCH_CONT")"
if [[ "$MISMATCH_EXIT" -eq 0 ]]; then
    mpan_die "Expected non-zero exit code for mismatched ZoH channel 20, got 0"
fi
if docker logs "$ZOH_MISMATCH_CONT" 2>&1 | grep -F "ZOH_READY" >/dev/null; then
    mpan_die "ZoH logged ZOH_READY despite channel mismatch"
fi
if ! docker logs "$ZOH_MISMATCH_CONT" 2>&1 | grep -F "ZOH_ERROR" >/dev/null; then
    mpan_die "Expected ZOH_ERROR in channel-20 mismatch logs"
fi
mpan_log "Step 1 OK: ZoH rejected channel 20 (exit=${MISMATCH_EXIT}); verifying OTBR leader intact..."
assert_leader_ch15
mpan_cleanup_containers "$ZOH_MISMATCH_CONT"

# Step 2: Matching channel 15 attach.
mpan_log "Step 2: Starting ZoH on matching channel 15..."
start_zoh "$ZOH_CONT" 15
mpan_wait_log "$ZOH_CONT" "ZOH_READY" 30 || mpan_die "ZoH failed to reach ZOH_READY on channel 15"
assert_leader_ch15
mpan_log "Step 2 OK: ZoH attached on channel 15 and OTBR remains leader."

# Step 3: 3x SIGKILL + restart survival.
for cycle in 1 2 3; do
    mpan_log "Step 3.${cycle}: SIGKILL ${ZOH_CONT} and restart..."
    docker kill -s SIGKILL "$ZOH_CONT" >/dev/null 2>&1 || true
    mpan_cleanup_containers "$ZOH_CONT"
    sleep 1
    assert_leader_ch15

    start_zoh "$ZOH_CONT" 15
    mpan_wait_log "$ZOH_CONT" "ZOH_READY" 30 || mpan_die "ZoH failed to recover on SIGKILL cycle ${cycle}"
    assert_leader_ch15
    mpan_log "Step 3.${cycle} OK: ZoH re-attached (ZOH_READY) and OTBR remained leader."
done

# Step 4: Rogue TCP half-close on port 19999 + final ZoH reconnect.
mpan_log "Step 4: Disconnecting ZoH, injecting rogue TCP half-close on port 19999, then reconnecting..."
docker kill -s SIGKILL "$ZOH_CONT" >/dev/null 2>&1 || true
mpan_cleanup_containers "$ZOH_CONT"
sleep 0.5

docker run --rm \
    --name "$ROGUE_CONT" \
    --network "$NET" \
    --entrypoint node \
    "$ZOH_IMAGE" \
    -e "const net = require('net'); const s = net.connect(19999, '${OTBR_CONT}', () => { s.write(Buffer.from([0x7e, 0xde, 0xad, 0xbe, 0xef])); s.end(); }); s.on('error', () => {}); setTimeout(() => process.exit(0), 600);"

sleep 1
assert_leader_ch15

start_zoh "$ZOH_CONT" 15
mpan_wait_log "$ZOH_CONT" "ZOH_READY" 30 || mpan_die "ZoH failed to reconnect after rogue TCP half-close"
assert_leader_ch15

FAILED=0
mpan_log "PASS: Dual-Host Torture E2E succeeded (channel mismatch guard, 3x SIGKILL recovery, rogue TCP half-close)."
