#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

NET="mpan-mesh-sed-net"
LEADER_CONT="mpan-mesh-otbr-leader"
SED_CONT="mpan-mesh-otbr-sed"
FTD_CONT="mpan-mesh-otbr-ftd"
ZOH_CONT="mpan-mesh-zoh-client"
FAILED=1

PCAP_TMP_DIR="$(mktemp -d)"
PCAP_HOST_PATH="${PCAP_TMP_DIR}/live_mesh.pcap"

cleanup() {
    if [[ "$FAILED" -ne 0 ]]; then
        mpan_dump_container_logs "$LEADER_CONT"
        mpan_dump_container_logs "$SED_CONT"
        mpan_dump_container_logs "$FTD_CONT"
        mpan_dump_container_logs "$ZOH_CONT"
    fi
    if [[ -n "${E2E_ARTIFACTS_DIR:-}" && -f "$PCAP_HOST_PATH" ]]; then
        mkdir -p "$E2E_ARTIFACTS_DIR"
        cp "$PCAP_HOST_PATH" "${E2E_ARTIFACTS_DIR}/live_mesh.pcap" || true
    fi
    mpan_cleanup_containers "$ZOH_CONT" "$SED_CONT" "$FTD_CONT" "$LEADER_CONT"
    mpan_remove_network "$NET"
    rm -rf "$PCAP_TMP_DIR"
}
trap cleanup EXIT

start_zoh() {
    mpan_cleanup_containers "$ZOH_CONT"
    docker run -d \
        --name "$ZOH_CONT" \
        --network "$NET" \
        -e "ZOH_SERIAL_PATH=tcp://${LEADER_CONT}:19999" \
        -e "ZOH_CHANNEL=15" \
        "$ZOH_IMAGE" >/dev/null
    mpan_wait_log "$ZOH_CONT" "ZOH_READY" 30 || mpan_die "${ZOH_CONT} failed to reach ZOH_READY"
}

get_ipv6_rx_success() {
    local container="$1"
    mpan_otctl "$container" counters ipv6 | awk '/RxSuccess:/{print $2}' | head -n 1 | tr -d '[:space:]'
}

mpan_log "=== 4-Container Real-Home Mesh + SED + ZoH + Live PCAP E2E ==="
mpan_ensure_network "$NET"

mpan_start_otbr "$LEADER_CONT" "$NET" \
    "--node-id 1 --rf-hub-listen 0.0.0.0:19998 --zigbee-tcp 0.0.0.0:19999 --pcap /data/live_mesh.pcap" \
    -v "$(mpan_docker_path "$PCAP_TMP_DIR"):/data"

mpan_start_otbr "$SED_CONT" "$NET" \
    "--node-id 2 --rf-hub-connect ${LEADER_CONT}:19998"

mpan_start_otbr "$FTD_CONT" "$NET" \
    "--node-id 3 --rf-hub-connect ${LEADER_CONT}:19998"

mpan_log "Forming Thread 1.4 network on channel 15 in ${LEADER_CONT}..."
mpan_otctl "$LEADER_CONT" dataset init new >/dev/null
mpan_otctl "$LEADER_CONT" dataset channel 15 >/dev/null
mpan_otctl "$LEADER_CONT" dataset commit active >/dev/null
mpan_otctl "$LEADER_CONT" ifconfig up >/dev/null
mpan_otctl "$LEADER_CONT" thread start >/dev/null
mpan_wait_ot_state "$LEADER_CONT" "leader" 25 || mpan_die "${LEADER_CONT} failed to become leader"

DATASET_HEX="$(mpan_otctl "$LEADER_CONT" dataset active -x | head -n 1 | tr -d '[:space:]')"
[[ -n "$DATASET_HEX" ]] || mpan_die "Failed to read active dataset hex from ${LEADER_CONT}"

mpan_log "Joining ${SED_CONT} as Sleepy End Device (mode -, pollperiod 500)..."
mpan_otctl "$SED_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$SED_CONT" mode - >/dev/null
mpan_otctl "$SED_CONT" pollperiod 500 >/dev/null
mpan_otctl "$SED_CONT" ifconfig up >/dev/null
mpan_otctl "$SED_CONT" thread start >/dev/null
mpan_wait_ot_state "$SED_CONT" "child" 30 || mpan_die "${SED_CONT} failed to attach as child"

mpan_log "Joining ${FTD_CONT} as Full Thread Device (mode rdn)..."
mpan_otctl "$FTD_CONT" routerselectionjitter 1 >/dev/null
mpan_otctl "$FTD_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$FTD_CONT" mode rdn >/dev/null
mpan_otctl "$FTD_CONT" ifconfig up >/dev/null
mpan_otctl "$FTD_CONT" thread start >/dev/null
mpan_wait_ot_state "$FTD_CONT" "router|child" 30 || mpan_die "${FTD_CONT} failed to join mesh"

mpan_log "Starting live zigbee-herdsman ZoH client against ${LEADER_CONT}:19999..."
start_zoh

SED_IP="$(mpan_get_ot_mleid "$SED_CONT")"
FTD_IP="$(mpan_get_ot_mleid "$FTD_CONT")"
[[ -n "$SED_IP" && -n "$FTD_IP" ]] || mpan_die "Failed to resolve MLEIDs (SED='${SED_IP}', FTD='${FTD_IP}')"
mpan_log "Mesh addresses: SED=${SED_IP} FTD=${FTD_IP}"

# Test A: Leader -> SED IPv6 ping (5 packets, 100% delivery).
mpan_log "Test A: Leader -> SED IPv6 ping (5 packets, 100% delivery)..."
mpan_ping_assert "$LEADER_CONT" "$SED_IP" 5 16 0.5

# Test B: FTD -> Leader -> SED multi-hop IPv6 ping (5 packets, 100% delivery).
mpan_log "Test B: FTD -> Leader -> SED multi-hop IPv6 ping (5 packets, 100% delivery)..."
mpan_ping_assert "$FTD_CONT" "$SED_IP" 5 16 0.5

# Test C: Matter-style ff03::1 multicast ping from Leader -> responses from mesh peers.
mpan_log "Test C: Matter-style ff03::1 multicast ping from Leader..."
MCAST_OUT="$(mpan_otctl "$LEADER_CONT" ping ff03::1 16 3 0.5)"
MCAST_REPLIES="$(printf '%s\n' "$MCAST_OUT" | grep -c 'bytes from' || true)"
mpan_log "Multicast ff03::1 replies observed: ${MCAST_REPLIES}"
if [[ "$MCAST_REPLIES" -lt 2 ]]; then
    echo "$MCAST_OUT" >&2
    mpan_die "Expected >= 2 multicast replies from mesh peers, got ${MCAST_REPLIES}"
fi

# Test D: Matter-style 6LoWPAN-fragmented CoAP CON POST (5x 150-byte confirmable POSTs).
mpan_log "Test D: Matter-style 6LoWPAN-fragmented CoAP CON POST (5x 150B Leader -> FTD)..."
mpan_otctl "$FTD_CONT" coap start >/dev/null
mpan_otctl "$FTD_CONT" coap resource matter/attr >/dev/null
mpan_otctl "$FTD_CONT" coap set ok >/dev/null
mpan_otctl "$LEADER_CONT" coap start >/dev/null

PAYLOAD_150="$(printf '%0150d' 0 | tr '0' 'M')"
for i in 1 2 3 4 5; do
    mpan_otctl "$LEADER_CONT" coap post "$FTD_IP" matter/attr con "$PAYLOAD_150" >/dev/null
    sleep 0.4
done
sleep 1
FTD_COAP_REQ="$(docker exec "$FTD_CONT" grep -c 'coap request from' /tmp/otbr.log 2>/dev/null || true)"
FTD_COAP_REQ="${FTD_COAP_REQ//[$'\r\n ']/}"
FTD_COAP_REQ="${FTD_COAP_REQ:-0}"
LEADER_COAP_RSP="$(docker exec "$LEADER_CONT" grep -c 'coap response from' /tmp/otbr.log 2>/dev/null || true)"
LEADER_COAP_RSP="${LEADER_COAP_RSP//[$'\r\n ']/}"
LEADER_COAP_RSP="${LEADER_COAP_RSP:-0}"
mpan_log "CoAP CON 150B results: FTD requests=${FTD_COAP_REQ}, Leader responses=${LEADER_COAP_RSP}"
if [[ "$FTD_COAP_REQ" -lt 5 || "$LEADER_COAP_RSP" -lt 5 ]]; then
    mpan_die "Expected >= 5 CoAP CON 150B requests/responses, got req=${FTD_COAP_REQ} rsp=${LEADER_COAP_RSP}"
fi

# Test E: Live Thread keysequence rotation + continued Leader->SED and FTD->SED pings.
mpan_log "Test E: Live Thread keysequence rotation..."
CUR_KEYSEQ="$(mpan_otctl "$LEADER_CONT" keysequence counter | head -n 1 | tr -d '[:space:]')"
NEXT_KEYSEQ=$((CUR_KEYSEQ + 1))
mpan_log "Rotating Thread keysequence counter: ${CUR_KEYSEQ} -> ${NEXT_KEYSEQ}"
mpan_otctl "$LEADER_CONT" keysequence counter "$NEXT_KEYSEQ" >/dev/null
sleep 3
mpan_ping_assert "$LEADER_CONT" "$SED_IP" 3 16 0.5
mpan_ping_assert "$FTD_CONT" "$SED_IP" 3 16 0.5

# Test F: SIGKILL zoh-client -> Leader->SED ping -> restart zoh-client -> ZOH_READY -> Leader->SED ping.
mpan_log "Test F: SIGKILL ${ZOH_CONT}, verify SED ping, restart ZoH, verify SED ping..."
docker kill -s SIGKILL "$ZOH_CONT" >/dev/null 2>&1 || true
mpan_cleanup_containers "$ZOH_CONT"
mpan_ping_assert "$LEADER_CONT" "$SED_IP" 3 16 0.5

start_zoh
mpan_ping_assert "$LEADER_CONT" "$SED_IP" 3 16 0.5

# Test G: Live PCAP audit via tshark oracle.
mpan_log "Test G: Stopping containers to flush ${PCAP_HOST_PATH}, then auditing via run_tshark_oracle.sh --live-pcap..."
docker stop -t 2 "$ZOH_CONT" "$SED_CONT" "$FTD_CONT" "$LEADER_CONT" >/dev/null 2>&1 || true
bash "${SCRIPT_DIR}/run_tshark_oracle.sh" --live-pcap "$PCAP_HOST_PATH"

FAILED=0
mpan_log "PASS: 4-container Mesh + SED + ZoH + Live PCAP E2E passed all checks (A-G)."
