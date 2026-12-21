#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

NET="mpan-failover-net"
ROUTER_CONT="mpan-failover-otbr-router"
LEADER_CONT="mpan-failover-otbr-leader"
SED_CONT="mpan-failover-otbr-sed"
FAILED=1

cleanup() {
    if [[ "$FAILED" -ne 0 ]]; then
        mpan_dump_container_logs "$ROUTER_CONT"
        mpan_dump_container_logs "$LEADER_CONT"
        mpan_dump_container_logs "$SED_CONT"
    fi
    mpan_cleanup_containers "$SED_CONT" "$LEADER_CONT" "$ROUTER_CONT"
    mpan_remove_network "$NET"
}
trap cleanup EXIT

mpan_log "=== Thread Router Promotion & Leader Failover + SED Re-Attachment E2E ==="
mpan_ensure_network "$NET"

# Router hosts the RF hub so killing Leader preserves the virtual 802.15.4 RF medium.
mpan_start_otbr "$ROUTER_CONT" "$NET" \
    "--node-id 2 --rf-hub-listen 0.0.0.0:19998"

mpan_start_otbr "$LEADER_CONT" "$NET" \
    "--node-id 1 --rf-hub-connect ${ROUTER_CONT}:19998 --zigbee-chaos"

mpan_start_otbr "$SED_CONT" "$NET" \
    "--node-id 3 --rf-hub-connect ${ROUTER_CONT}:19998"

mpan_log "Configuring Leader (${LEADER_CONT}) with routerselectionjitter=1, networkidtimeout=15 on ch 15..."
mpan_otctl "$LEADER_CONT" routerselectionjitter 1 >/dev/null
mpan_otctl "$LEADER_CONT" networkidtimeout 15 >/dev/null
mpan_otctl "$LEADER_CONT" dataset init new >/dev/null
mpan_otctl "$LEADER_CONT" dataset channel 15 >/dev/null
mpan_otctl "$LEADER_CONT" dataset commit active >/dev/null
mpan_otctl "$LEADER_CONT" ifconfig up >/dev/null
mpan_otctl "$LEADER_CONT" thread start >/dev/null
mpan_wait_ot_state "$LEADER_CONT" "leader" 25 || mpan_die "${LEADER_CONT} failed to become leader"

DATASET_HEX="$(mpan_otctl "$LEADER_CONT" dataset active -x | sed -n '1p' | tr -d '[:space:]')"
[[ -n "$DATASET_HEX" ]] || mpan_die "Failed to read active dataset hex from ${LEADER_CONT}"

mpan_log "Joining Router (${ROUTER_CONT}) with routerselectionjitter=1, networkidtimeout=15..."
mpan_otctl "$ROUTER_CONT" routerselectionjitter 1 >/dev/null
mpan_otctl "$ROUTER_CONT" networkidtimeout 15 >/dev/null
mpan_otctl "$ROUTER_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$ROUTER_CONT" mode rdn >/dev/null
mpan_otctl "$ROUTER_CONT" ifconfig up >/dev/null
mpan_otctl "$ROUTER_CONT" thread start >/dev/null
mpan_wait_ot_state "$ROUTER_CONT" "router" 30 || mpan_die "${ROUTER_CONT} failed to promote to router"

mpan_log "Joining SED (${SED_CONT}) with mode -, pollperiod=500, childtimeout=10..."
mpan_otctl "$SED_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$SED_CONT" mode - >/dev/null
mpan_otctl "$SED_CONT" pollperiod 500 >/dev/null
mpan_otctl "$SED_CONT" childtimeout 10 >/dev/null
mpan_otctl "$SED_CONT" ifconfig up >/dev/null
mpan_otctl "$SED_CONT" thread start >/dev/null
mpan_wait_ot_state "$SED_CONT" "child" 30 || mpan_die "${SED_CONT} failed to attach as child"

SED_IP="$(mpan_get_ot_mleid "$SED_CONT")"
[[ -n "$SED_IP" ]] || mpan_die "Failed to resolve SED MLEID"
mpan_log "Pre-failover check: Leader -> SED (${SED_IP}) ping (3/3)..."
mpan_ping_assert "$LEADER_CONT" "$SED_IP" 3 16 0.5

mpan_log "Killing ${LEADER_CONT} to trigger Thread leader failover..."
docker kill "$LEADER_CONT" >/dev/null 2>&1 || true
mpan_cleanup_containers "$LEADER_CONT"

mpan_log "Waiting up to 35s for ${ROUTER_CONT} to become leader and ${SED_CONT} to be child..."
mpan_wait_ot_state "$ROUTER_CONT" "leader" 35 || mpan_die "${ROUTER_CONT} failed to take over as leader within 35s"
mpan_wait_ot_state "$SED_CONT" "child" 35 || mpan_die "${SED_CONT} failed to re-attach as child within 35s"

sleep 2
mpan_log "Post-failover check: New Leader (${ROUTER_CONT}) -> SED (${SED_IP}) ping (5/5)..."
mpan_ping_assert "$ROUTER_CONT" "$SED_IP" 5 16 0.5

FAILED=0
mpan_log "PASS: Thread Router promotion, Leader failover, and SED re-attachment succeeded!"
