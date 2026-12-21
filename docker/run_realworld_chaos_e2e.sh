#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

NET="mpan-rw-chaos-net"
LEADER_CONT="mpan-rw-otbr-leader"
SED1_CONT="mpan-rw-otbr-sed-1"
SED2_CONT="mpan-rw-otbr-sed-2"
FTD_CONT="mpan-rw-otbr-ftd"
ZOH_CONT="mpan-rw-zoh-client"
FAILED=1

cleanup() {
    if [[ "$FAILED" -ne 0 ]]; then
        mpan_dump_container_logs "$LEADER_CONT"
        mpan_dump_container_logs "$SED1_CONT"
        mpan_dump_container_logs "$SED2_CONT"
        mpan_dump_container_logs "$FTD_CONT"
        mpan_dump_container_logs "$ZOH_CONT"
    fi
    mpan_cleanup_containers "$ZOH_CONT" "$SED1_CONT" "$SED2_CONT" "$FTD_CONT" "$LEADER_CONT"
    mpan_remove_network "$NET"
}
trap cleanup EXIT

start_fresh_zoh() {
    mpan_cleanup_containers "$ZOH_CONT"
    docker run -d \
        --name "$ZOH_CONT" \
        --network "$NET" \
        -e "ZOH_SERIAL_PATH=tcp://${LEADER_CONT}:19999" \
        -e "ZOH_CHANNEL=15" \
        "$ZOH_IMAGE" >/dev/null
    mpan_wait_log "$ZOH_CONT" "ZOH_READY" 30 || mpan_die "${ZOH_CONT} failed to reach ZOH_READY"
}

wait_zoh_ready_count() {
    local container="$1"
    local expected_count="$2"
    local timeout_s="${3:-30}"
    local deadline=$((SECONDS + timeout_s))
    local count=0
    while (( SECONDS < deadline )); do
        count="$(docker logs "$container" 2>&1 | grep -Ec 'ZOH_READY' || true)"
        count="${count//[$'\r\n ']/}"
        count="${count:-0}"
        if [[ "$count" -ge "$expected_count" ]]; then
            return 0
        fi
        sleep 0.5
    done
    mpan_log "Timed out waiting ${timeout_s}s for ${container} ZOH_READY count >= ${expected_count} (last=${count})"
    return 1
}

mpan_log "=== 5-Container Real-World Chaos E2E (RW-18/20, RW-07, RW-50, RW-36) ==="
mpan_ensure_network "$NET"

mpan_start_otbr "$LEADER_CONT" "$NET" \
    "--node-id 1 --rf-hub-listen 0.0.0.0:19998 --zigbee-tcp 0.0.0.0:19999"

mpan_start_otbr "$SED1_CONT" "$NET" \
    "--node-id 2 --rf-hub-connect ${LEADER_CONT}:19998"

mpan_start_otbr "$SED2_CONT" "$NET" \
    "--node-id 3 --rf-hub-connect ${LEADER_CONT}:19998"

mpan_start_otbr "$FTD_CONT" "$NET" \
    "--node-id 4 --rf-hub-connect ${LEADER_CONT}:19998"

# ------------------------------------------------------------------------------
# Scenario 1 (RW-18/20): Multi-SED Fan-Out under Live ZoH
# ------------------------------------------------------------------------------
mpan_log "Scenario 1 (RW-18/20): Forming Ch 15 Thread 1.4 mesh + 2 SEDs + FTD + live ZoH..."
mpan_otctl "$LEADER_CONT" dataset init new >/dev/null
mpan_otctl "$LEADER_CONT" dataset channel 15 >/dev/null
mpan_otctl "$LEADER_CONT" dataset commit active >/dev/null
mpan_otctl "$LEADER_CONT" ifconfig up >/dev/null
mpan_otctl "$LEADER_CONT" thread start >/dev/null
mpan_wait_ot_state "$LEADER_CONT" "leader" 25 || mpan_die "${LEADER_CONT} failed to become leader"

DATASET_HEX="$(mpan_otctl "$LEADER_CONT" dataset active -x | sed -n '1p' | tr -d '[:space:]')"
[[ -n "$DATASET_HEX" ]] || mpan_die "Failed to read active dataset hex from ${LEADER_CONT}"

mpan_log "Joining ${SED1_CONT} as Sleepy End Device (mode -, pollperiod 500)..."
mpan_otctl "$SED1_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$SED1_CONT" mode - >/dev/null
mpan_otctl "$SED1_CONT" pollperiod 500 >/dev/null
mpan_otctl "$SED1_CONT" ifconfig up >/dev/null
mpan_otctl "$SED1_CONT" thread start >/dev/null
mpan_wait_ot_state "$SED1_CONT" "child" 30 || mpan_die "${SED1_CONT} failed to attach as child"

mpan_log "Joining ${SED2_CONT} as Sleepy End Device (mode -, pollperiod 500)..."
mpan_otctl "$SED2_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$SED2_CONT" mode - >/dev/null
mpan_otctl "$SED2_CONT" pollperiod 500 >/dev/null
mpan_otctl "$SED2_CONT" ifconfig up >/dev/null
mpan_otctl "$SED2_CONT" thread start >/dev/null
mpan_wait_ot_state "$SED2_CONT" "child" 30 || mpan_die "${SED2_CONT} failed to attach as child"

mpan_log "Joining ${FTD_CONT} as Full Thread Device (mode rdn)..."
mpan_otctl "$FTD_CONT" routerselectionjitter 1 >/dev/null
mpan_otctl "$FTD_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$FTD_CONT" mode rdn >/dev/null
mpan_otctl "$FTD_CONT" ifconfig up >/dev/null
mpan_otctl "$FTD_CONT" thread start >/dev/null
mpan_wait_ot_state "$FTD_CONT" "router|child" 30 || mpan_die "${FTD_CONT} failed to join mesh"

mpan_log "Starting live zigbee-herdsman ZoH client against ${LEADER_CONT}:19999..."
start_fresh_zoh

SED1_IP="$(mpan_get_ot_mleid "$SED1_CONT")"
SED2_IP="$(mpan_get_ot_mleid "$SED2_CONT")"
FTD_IP="$(mpan_get_ot_mleid "$FTD_CONT")"
[[ -n "$SED1_IP" && -n "$SED2_IP" && -n "$FTD_IP" ]] || mpan_die "Failed to resolve MLEIDs (SED1='${SED1_IP}', SED2='${SED2_IP}', FTD='${FTD_IP}')"
mpan_log "Mesh addresses: SED1=${SED1_IP} SED2=${SED2_IP} FTD=${FTD_IP}"

mpan_ping_assert "$LEADER_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED2_IP" 3 16 0.5
mpan_ping_assert "$FTD_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$FTD_CONT" "$SED2_IP" 3 16 0.5
mpan_log "PASS Scenario 1 (RW-18/20): Multi-SED fan-out under live ZoH succeeded."

# ------------------------------------------------------------------------------
# Scenario 2 (RW-07): Rolling HAOS Update (Graceful ZoH SIGTERM restart)
# ------------------------------------------------------------------------------
mpan_log "Scenario 2 (RW-07): Graceful SIGTERM stop of ${ZOH_CONT} while Thread stays live..."
READY_BEFORE="$(docker logs "$ZOH_CONT" 2>&1 | grep -Ec 'ZOH_READY' || true)"
READY_BEFORE="${READY_BEFORE//[$'\r\n ']/}"
READY_BEFORE="${READY_BEFORE:-0}"

docker stop -t 5 "$ZOH_CONT" >/dev/null

mpan_wait_ot_state "$SED1_CONT" "child" 10 || mpan_die "${SED1_CONT} left child state after ZoH stop"
mpan_wait_ot_state "$SED2_CONT" "child" 10 || mpan_die "${SED2_CONT} left child state after ZoH stop"
mpan_ping_assert "$LEADER_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED2_IP" 3 16 0.5

mpan_log "Restarting ${ZOH_CONT} in-place (preserving Zigbee state) and waiting for ZOH_READY..."
docker start "$ZOH_CONT" >/dev/null
wait_zoh_ready_count "$ZOH_CONT" $((READY_BEFORE + 1)) 30 || mpan_die "${ZOH_CONT} failed to reach ZOH_READY after graceful restart"

mpan_ping_assert "$LEADER_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED2_IP" 3 16 0.5
mpan_log "PASS Scenario 2 (RW-07): Rolling HAOS ZoH SIGTERM restart preserved Thread mesh."

# ------------------------------------------------------------------------------
# Scenario 3 (RW-50): Nuclear Zigbee PAN Recommission
# ------------------------------------------------------------------------------
mpan_log "Scenario 3 (RW-50): Removing ${ZOH_CONT} (wiping /tmp/zoh.db & backup) and starting fresh ZoH..."
mpan_cleanup_containers "$ZOH_CONT"
start_fresh_zoh

mpan_wait_ot_state "$LEADER_CONT" "leader" 10 || mpan_die "${LEADER_CONT} lost leader state during ZoH recommission"
mpan_wait_ot_state "$SED1_CONT" "child" 10 || mpan_die "${SED1_CONT} left child state during ZoH recommission"
mpan_wait_ot_state "$SED2_CONT" "child" 10 || mpan_die "${SED2_CONT} left child state during ZoH recommission"
mpan_ping_assert "$LEADER_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED2_IP" 3 16 0.5
mpan_log "PASS Scenario 3 (RW-50): Nuclear Zigbee PAN recommission left Thread mesh untouched."

# ------------------------------------------------------------------------------
# Scenario 4 (RW-36): Double Thread keysequence Rotation (0 -> 1 -> 2)
# ------------------------------------------------------------------------------
mpan_log "Scenario 4 (RW-36): Double Thread keysequence rotation across Leader + FTD + 2 SEDs..."
CUR_KEYSEQ="$(mpan_otctl "$LEADER_CONT" keysequence counter | sed -n '1p' | tr -d '[:space:]')"
KEYSEQ_1=$((CUR_KEYSEQ + 1))
KEYSEQ_2=$((CUR_KEYSEQ + 2))

mpan_log "Rotating Thread keysequence counter: ${CUR_KEYSEQ} -> ${KEYSEQ_1}"
mpan_otctl "$LEADER_CONT" keysequence counter "$KEYSEQ_1" >/dev/null
sleep 3
mpan_ping_assert "$LEADER_CONT" "$FTD_IP" 2 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED2_IP" 3 16 0.5

mpan_log "Rotating Thread keysequence counter: ${KEYSEQ_1} -> ${KEYSEQ_2}"
mpan_otctl "$LEADER_CONT" keysequence counter "$KEYSEQ_2" >/dev/null
sleep 3
mpan_ping_assert "$LEADER_CONT" "$FTD_IP" 2 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED2_IP" 3 16 0.5
mpan_ping_assert "$FTD_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$FTD_CONT" "$SED2_IP" 3 16 0.5
mpan_log "PASS Scenario 4 (RW-36): Double keysequence rotation (${CUR_KEYSEQ} -> ${KEYSEQ_1} -> ${KEYSEQ_2}) succeeded."

FAILED=0
mpan_log "PASS: 5-container Real-World Chaos E2E passed all 4 scenarios (RW-18/20, RW-07, RW-50, RW-36)."
