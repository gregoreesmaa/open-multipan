#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

NET="mpan-jbr-net"
EXISTING_CONT="mpan-jbr-existing"
SED_CONT="mpan-jbr-sed"
ZBT2_CONT="mpan-jbr-zbt2"
ZOH_CONT="mpan-jbr-zoh"
FAILED=1

cleanup() {
    if [[ "$FAILED" -ne 0 ]]; then
        mpan_dump_container_logs "$EXISTING_CONT"
        mpan_dump_container_logs "$SED_CONT"
        mpan_dump_container_logs "$ZBT2_CONT"
        mpan_dump_container_logs "$ZOH_CONT"
    fi
    mpan_cleanup_containers "$ZOH_CONT" "$ZBT2_CONT" "$SED_CONT" "$EXISTING_CONT"
    mpan_remove_network "$NET"
}
trap cleanup EXIT

start_zoh() {
    mpan_cleanup_containers "$ZOH_CONT"
    mpan_log "Starting live zigbee-herdsman (${ZOH_CONT}) against ${ZBT2_CONT}:19999 on channel 15..."
    docker run -d \
        --name "$ZOH_CONT" \
        --network "$NET" \
        -e "ZOH_SERIAL_PATH=tcp://${ZBT2_CONT}:19999" \
        -e "ZOH_CHANNEL=15" \
        "$ZOH_IMAGE" >/dev/null
}

mpan_log "=== Join-Existing-Border-Router Docker E2E (HomePod Mini Thread 1.4 + CSL SED + Concurrent ZoH) ==="
mpan_ensure_network "$NET"

# 1. Start existing Border Router (simulating already-running HomePod Mini on Ch 15) + pre-existing CSL SED.
mpan_start_otbr "$EXISTING_CONT" "$NET" \
    "--node-id 1 --rf-hub-listen 0.0.0.0:19998"

mpan_start_otbr "$SED_CONT" "$NET" \
    "--node-id 2 --rf-hub-connect ${EXISTING_CONT}:19998"

mpan_log "Forming existing Thread 1.4 network on channel 15 in ${EXISTING_CONT}..."
mpan_otctl "$EXISTING_CONT" routerselectionjitter 1 >/dev/null
mpan_otctl "$EXISTING_CONT" dataset init new >/dev/null
mpan_otctl "$EXISTING_CONT" dataset channel 15 >/dev/null
mpan_otctl "$EXISTING_CONT" dataset commit active >/dev/null
mpan_otctl "$EXISTING_CONT" ifconfig up >/dev/null
mpan_otctl "$EXISTING_CONT" thread start >/dev/null
mpan_wait_ot_state "$EXISTING_CONT" "leader" 25 || mpan_die "${EXISTING_CONT} failed to become leader"

DATASET_HEX="$(mpan_otctl "$EXISTING_CONT" dataset active -x | sed -n '1p' | tr -d '[:space:]')"
[[ -n "$DATASET_HEX" ]] || mpan_die "Failed to read active dataset hex from ${EXISTING_CONT}"
EXISTING_PARTITION="$(mpan_otctl "$EXISTING_CONT" partitionid | sed -n '1p' | tr -d '[:space:]')"
EXISTING_PANID="$(mpan_otctl "$EXISTING_CONT" panid | sed -n '1p' | tr -d '[:space:]')"
EXISTING_RLOC16="$(mpan_otctl "$EXISTING_CONT" rloc16 | sed -n '1p' | tr -d '[:space:]')"
mpan_log "${EXISTING_CONT} leader ready: partition=${EXISTING_PARTITION} panid=${EXISTING_PANID} rloc16=${EXISTING_RLOC16}"

mpan_log "Joining pre-existing CSL SED (${SED_CONT}) to ${EXISTING_CONT}..."
mpan_otctl "$SED_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$SED_CONT" mode - >/dev/null
mpan_otctl "$SED_CONT" pollperiod 500 >/dev/null
# Configure CSL period/channel if supported by this OpenThread build.
if mpan_otctl "$SED_CONT" csl channel 15 >/dev/null 2>&1 && mpan_otctl "$SED_CONT" csl period 500000 >/dev/null 2>&1; then
    mpan_log "${SED_CONT}: CSL enabled (channel=15, period=500000us)"
else
    mpan_log "${SED_CONT}: CSL CLI unsupported/skipped; continuing as standard SED (pollperiod=500ms)"
fi
mpan_otctl "$SED_CONT" ifconfig up >/dev/null
mpan_otctl "$SED_CONT" thread start >/dev/null
mpan_wait_ot_state "$SED_CONT" "child" 30 || mpan_die "${SED_CONT} failed to attach as child"

EXISTING_IP="$(mpan_get_ot_mleid "$EXISTING_CONT")"
SED_IP="$(mpan_get_ot_mleid "$SED_CONT")"
[[ -n "$EXISTING_IP" && -n "$SED_IP" ]] || mpan_die "Failed to resolve pre-join MLEIDs (EXISTING='${EXISTING_IP}', SED='${SED_IP}')"
mpan_log "Pre-join baseline ping: ${EXISTING_CONT} -> ${SED_CONT} (${SED_IP})..."
mpan_ping_assert "$EXISTING_CONT" "$SED_IP" 5 16 0.5

# 2. Boot MultiPAN ZBT-2 node AFTER existing BR+SED mesh is live, and start live ZoH simultaneously.
mpan_start_otbr "$ZBT2_CONT" "$NET" \
    "--node-id 3 --rf-hub-connect ${EXISTING_CONT}:19998 --zigbee-tcp 0.0.0.0:19999"

mpan_log "Configuring ${ZBT2_CONT} with existing active dataset and starting Thread + ZoH concurrently..."
mpan_otctl "$ZBT2_CONT" routerselectionjitter 1 >/dev/null
mpan_otctl "$ZBT2_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$ZBT2_CONT" mode rdn >/dev/null
mpan_otctl "$ZBT2_CONT" ifconfig up >/dev/null
mpan_otctl "$ZBT2_CONT" thread start >/dev/null

# Launch Zigbee-Herdsman on the same Channel 15 while Thread is actively joining!
start_zoh

# 3. Verify Thread join + shared partition/RLOC network.
mpan_wait_ot_state "$ZBT2_CONT" "router|child" 30 || mpan_die "${ZBT2_CONT} failed to join existing mesh as child or router"
mpan_wait_log "$ZOH_CONT" "ZOH_READY" 30 || mpan_die "${ZOH_CONT} failed to reach ZOH_READY"

ZBT2_STATE="$(mpan_otctl "$ZBT2_CONT" state | sed -n '1p' | tr -d '[:space:]')"
ZBT2_PARTITION="$(mpan_otctl "$ZBT2_CONT" partitionid | sed -n '1p' | tr -d '[:space:]')"
ZBT2_PANID="$(mpan_otctl "$ZBT2_CONT" panid | sed -n '1p' | tr -d '[:space:]')"
ZBT2_RLOC16="$(mpan_otctl "$ZBT2_CONT" rloc16 | sed -n '1p' | tr -d '[:space:]')"
ZBT2_CH="$(mpan_otctl "$ZBT2_CONT" channel | sed -n '1p' | tr -d '[:space:]')"
ZBT2_IP="$(mpan_get_ot_mleid "$ZBT2_CONT")"
[[ -n "$ZBT2_IP" ]] || mpan_die "Failed to resolve ${ZBT2_CONT} MLEID"

mpan_log "${ZBT2_CONT} joined: state=${ZBT2_STATE} ch=${ZBT2_CH} panid=${ZBT2_PANID} partition=${ZBT2_PARTITION} rloc16=${ZBT2_RLOC16} mleid=${ZBT2_IP}"

if [[ "$ZBT2_PARTITION" != "$EXISTING_PARTITION" ]]; then
    mpan_die "Partition mismatch: ${ZBT2_CONT} partition=${ZBT2_PARTITION} != ${EXISTING_CONT} partition=${EXISTING_PARTITION}"
fi
if [[ "$ZBT2_PANID" != "$EXISTING_PANID" ]]; then
    mpan_die "PAN ID mismatch: ${ZBT2_CONT} panid=${ZBT2_PANID} != ${EXISTING_CONT} panid=${EXISTING_PANID}"
fi
if [[ "$ZBT2_CH" != "15" ]]; then
    mpan_die "Channel mismatch: ${ZBT2_CONT} channel=${ZBT2_CH} != 15"
fi
if [[ -z "$ZBT2_RLOC16" || "$ZBT2_RLOC16" == "fffe" || "$ZBT2_RLOC16" == "$EXISTING_RLOC16" ]]; then
    mpan_die "Invalid RLOC16 on ${ZBT2_CONT}: '${ZBT2_RLOC16}' (existing='${EXISTING_RLOC16}')"
fi

# 4. Verify bidirectional IPv6 pings (0% loss) while ZoH is live.
mpan_log "Ping 1/3: ${ZBT2_CONT} -> ${EXISTING_CONT} (${EXISTING_IP})..."
mpan_ping_assert "$ZBT2_CONT" "$EXISTING_IP" 5 16 0.5

mpan_log "Ping 2/3: ${ZBT2_CONT} -> ${SED_CONT} (${SED_IP})..."
mpan_ping_assert "$ZBT2_CONT" "$SED_IP" 5 16 0.5

mpan_log "Ping 3/3: ${EXISTING_CONT} -> ${ZBT2_CONT} (${ZBT2_IP})..."
mpan_ping_assert "$EXISTING_CONT" "$ZBT2_IP" 5 16 0.5

# 5. Verify ZoH status & zero errors after concurrent Thread pings.
ZOH_LINE="$(docker logs "$ZOH_CONT" 2>&1 | grep -E 'ZOH_READY' | tail -n 1 || true)"
ZOH_ERR_COUNT="$(docker logs "$ZOH_CONT" 2>&1 | grep -Ec 'ZOH_ERROR' || true)"
ZOH_ERR_COUNT="${ZOH_ERR_COUNT//[$'\r\n ']/}"
ZOH_ERR_COUNT="${ZOH_ERR_COUNT:-0}"
ZOH_RUNNING="$(docker inspect -f '{{.State.Running}}' "$ZOH_CONT" 2>/dev/null | tr -d '\r[:space:]' || true)"
mpan_log "ZoH status: running=${ZOH_RUNNING} errors=${ZOH_ERR_COUNT} ready_line='${ZOH_LINE}'"
if [[ "$ZOH_RUNNING" != "true" || "$ZOH_ERR_COUNT" -ne 0 || -z "$ZOH_LINE" ]]; then
    mpan_die "ZoH client unhealthy (running=${ZOH_RUNNING}, errors=${ZOH_ERR_COUNT})"
fi

# 6. Inspect /tmp/otbr.log inside mpan-jbr-zbt2 for OT_ERROR_PARSE / RADIO_SPINEL fatal errors and report Spinel warnings.
mpan_log "Inspecting ${ZBT2_CONT}:/tmp/otbr.log for Spinel errors and warnings..."
OTBR_LOG_LINES="$(docker exec "$ZBT2_CONT" wc -l /tmp/otbr.log 2>/dev/null | awk '{print $1}' | tr -d '\r[:space:]' || true)"
OTBR_LOG_LINES="${OTBR_LOG_LINES:-0}"
if [[ "$OTBR_LOG_LINES" -le 0 ]]; then
    mpan_die "${ZBT2_CONT}:/tmp/otbr.log is missing or empty"
fi

PARSE_ERRS="$(docker exec "$ZBT2_CONT" grep -Ec 'OT_ERROR_PARSE' /tmp/otbr.log 2>/dev/null || true)"
PARSE_ERRS="${PARSE_ERRS//[$'\r\n ']/}"
PARSE_ERRS="${PARSE_ERRS:-0}"

RADIO_SPINEL_FATALS="$(docker exec "$ZBT2_CONT" grep -Eic 'RADIO_SPINEL.*(CRIT|FATAL|FAIL|ERROR|ABORT|ASSERT)|\[C(RIT)?\].*Spinel|Assertion failed|DieNow' /tmp/otbr.log 2>/dev/null || true)"
RADIO_SPINEL_FATALS="${RADIO_SPINEL_FATALS//[$'\r\n ']/}"
RADIO_SPINEL_FATALS="${RADIO_SPINEL_FATALS:-0}"

SPINEL_WARN_LINES="$(docker exec "$ZBT2_CONT" grep -Ei '(\[W\]|\[C\]|\[WARN\]|\[CRIT\]|WARN|CRIT).*Spinel|Spinel.*(WARN|CRIT|error|fail|timeout|reset)|RADIO_SPINEL' /tmp/otbr.log 2>/dev/null || true)"
SPINEL_WARN_COUNT=0
if [[ -n "$SPINEL_WARN_LINES" ]]; then
    SPINEL_WARN_COUNT="$(printf '%s\n' "$SPINEL_WARN_LINES" | wc -l | tr -d '[:space:]')"
fi

mpan_log "Spinel log audit (${ZBT2_CONT}:/tmp/otbr.log, ${OTBR_LOG_LINES} lines): OT_ERROR_PARSE=${PARSE_ERRS}, RADIO_SPINEL_FATALS=${RADIO_SPINEL_FATALS}, spinel_warn_lines=${SPINEL_WARN_COUNT}"
if [[ "$SPINEL_WARN_COUNT" -gt 0 ]]; then
    mpan_log "--- Spinel log observations in ${ZBT2_CONT}:/tmp/otbr.log (first 30 lines) ---"
    printf '%s\n' "$SPINEL_WARN_LINES" | head -n 30
    mpan_log "--- end Spinel log observations ---"
fi

if [[ "$PARSE_ERRS" -ne 0 ]]; then
    docker exec "$ZBT2_CONT" grep -En 'OT_ERROR_PARSE' /tmp/otbr.log >&2 || true
    mpan_die "Found ${PARSE_ERRS} OT_ERROR_PARSE entries in ${ZBT2_CONT}:/tmp/otbr.log"
fi
if [[ "$RADIO_SPINEL_FATALS" -ne 0 ]]; then
    docker exec "$ZBT2_CONT" grep -Ein 'RADIO_SPINEL.*(CRIT|FATAL|FAIL|ERROR|ABORT|ASSERT)|\[C(RIT)?\].*Spinel|Assertion failed|DieNow' /tmp/otbr.log >&2 || true
    mpan_die "Found ${RADIO_SPINEL_FATALS} RADIO_SPINEL fatal/error entries in ${ZBT2_CONT}:/tmp/otbr.log"
fi

FAILED=0
mpan_log "PASS: Join-Existing-BR E2E succeeded (state=${ZBT2_STATE}, partition=${ZBT2_PARTITION}, 3x 5/5 pings, ZoH live, 0 Spinel fatal/parse errors)!"
