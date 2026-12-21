#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Live Docker E2E: PHY-faulted Thread 1.4 Leader + SED + live zigbee-herdsman (ZoH)
# Verifies +-40 ppm crystal drift + 15% ACK-only drop + u32::MAX wraparound simultaneously.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

NET="mpan-phy-fault-net"
LEADER_CONT="mpan-pf-otbr-leader"
SED_CONT="mpan-pf-otbr-sed"
ZOH_CONT="mpan-pf-zoh-client"

FAILED=1
cleanup() {
    if [[ "$FAILED" -ne 0 ]]; then
        mpan_dump_container_logs "$LEADER_CONT"
        mpan_dump_container_logs "$SED_CONT"
        mpan_dump_container_logs "$ZOH_CONT"
    fi
    mpan_cleanup_containers "$ZOH_CONT" "$SED_CONT" "$LEADER_CONT"
    mpan_remove_network "$NET"
}
trap cleanup EXIT

mpan_log "=== PHY-Faulted Thread 1.4 + SED + ZoH E2E (+-40ppm drift, 15% ACK drop, u32 wrap) ==="
mpan_ensure_network "$NET"

# u32::MAX - 10_000_000 = 4284967295 -> crosses u32 wraparound at t+10s during active SED join/pings.
mpan_start_otbr "$LEADER_CONT" "$NET" \
    "--node-id 1 --rf-hub-listen 0.0.0.0:19998 --zigbee-tcp 0.0.0.0:19999 --sim-time-offset-us 4284967295 --rf-clock-drift-ppm 40 --rf-ack-drop-pct 15"
LEADER_START_S=$SECONDS
mpan_start_otbr "$SED_CONT" "$NET" \
    "--node-id 2 --rf-hub-connect ${LEADER_CONT}:19998 --rf-clock-drift-ppm -40 --rf-ack-drop-pct 15"

mpan_otctl "$LEADER_CONT" dataset init new >/dev/null
mpan_otctl "$LEADER_CONT" dataset channel 15 >/dev/null
mpan_otctl "$LEADER_CONT" dataset commit active >/dev/null
mpan_otctl "$LEADER_CONT" ifconfig up >/dev/null
mpan_otctl "$LEADER_CONT" thread start >/dev/null
mpan_wait_ot_state "$LEADER_CONT" "leader" 25 || mpan_die "Leader did not reach leader state under PHY faults"

DS="$(mpan_otctl "$LEADER_CONT" dataset active -x | sed -n '1p' | tr -d '[:space:]')"
mpan_otctl "$SED_CONT" dataset set active "$DS" >/dev/null
mpan_otctl "$SED_CONT" mode - >/dev/null
mpan_otctl "$SED_CONT" pollperiod 500 >/dev/null
mpan_otctl "$SED_CONT" ifconfig up >/dev/null
mpan_otctl "$SED_CONT" thread start >/dev/null
mpan_wait_ot_state "$SED_CONT" "child" 25 || mpan_die "SED did not attach under PHY faults"

mpan_cleanup_containers "$ZOH_CONT"
docker run -d \
    --name "$ZOH_CONT" \
    --network "$NET" \
    -e "ZOH_SERIAL_PATH=tcp://${LEADER_CONT}:19999" \
    -e "ZOH_CHANNEL=15" \
    "$ZOH_IMAGE" >/dev/null
mpan_wait_log "$ZOH_CONT" "ZOH_READY" 25 || mpan_die "ZoH did not reach ZOH_READY under PHY faults"

SED_IP="$(mpan_get_ot_mleid "$SED_CONT")"
ELAPSED=$((SECONDS - LEADER_START_S))
if (( ELAPSED < 12 )); then
    REMAIN=$((12 - ELAPSED))
    mpan_log "Waiting ${REMAIN}s (elapsed=${ELAPSED}s < 12s) to ensure post-wraparound u32::MAX ping..."
    sleep "$REMAIN"
fi
mpan_ping_assert "$LEADER_CONT" "$SED_IP" 10 16 0.5

FAILED=0
mpan_log "PASS: PHY-faulted mesh (+-40ppm drift, 15% ACK-only drop, u32 wraparound) passed 10/10 pings."
