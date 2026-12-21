#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Long-running 5-container MultiPAN soak test with u32 microsecond wraparound,
# periodic ZoH SIGKILL + restart, Thread keysequence rotation, and RSS/FD leak gates.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

REPO_ROOT="$(mpan_repo_root)"

# Configurable soak parameters:
#   SOAK_DURATION_S=120    -> fast verification (crosses u32 wrap at ~60s)
#   SOAK_DURATION_S=7200   -> 2-hour nightly soak
#   SOAK_DURATION_S=86400  -> 24-hour burn-in
SOAK_DURATION_S="${SOAK_DURATION_S:-120}"
SOAK_SAMPLE_INTERVAL_S="${SOAK_SAMPLE_INTERVAL_S:-10}"
# u32::MAX - 60_000_000 = 4234967295 -> crosses 71.5-min u32 wraparound at t+60s.
SIM_TIME_OFFSET_US="${SIM_TIME_OFFSET_US:-4234967295}"
SOAK_CSV="${SOAK_CSV:-${REPO_ROOT}/target/soak_metrics.csv}"
SOAK_MAX_RSS_GROWTH_KB="${SOAK_MAX_RSS_GROWTH_KB:-65536}"
SOAK_MAX_FD_GROWTH="${SOAK_MAX_FD_GROWTH:-32}"
ZOH_KILL_INTERVAL_TICKS="${ZOH_KILL_INTERVAL_TICKS:-4}"
KEYSEQ_ROTATE_INTERVAL_TICKS="${KEYSEQ_ROTATE_INTERVAL_TICKS:-5}"
PROBE_TIMEOUT_S="${PROBE_TIMEOUT_S:-10}"

if [[ "${1:-}" == "--duration" && -n "${2:-}" ]]; then
    SOAK_DURATION_S="$2"
    shift 2
fi

NET="mpan-soak-net"
LEADER_CONT="mpan-soak-otbr-leader"
SED1_CONT="mpan-soak-otbr-sed-1"
SED2_CONT="mpan-soak-otbr-sed-2"
FTD_CONT="mpan-soak-otbr-ftd"
ZOH_CONT="mpan-soak-zoh-client"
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

run_with_timeout() {
    local secs="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$secs" "$@"
    else
        "$@"
    fi
}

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

# Sample combined VmRSS (kB) and open FD count for otbr-agent + otbr_stdio_bridge
# inside LEADER_CONT. Prints "<rss_kb> <fd_count>".
sample_leader_proc_stats() {
    run_with_timeout "$PROBE_TIMEOUT_S" docker exec "$LEADER_CONT" bash -lc '
        rss_total=0
        fd_total=0
        for p in /proc/[0-9]*; do
            [ -r "$p/comm" ] || continue
            comm="$(cat "$p/comm" 2>/dev/null || true)"
            case "$comm" in
                otbr-agent|otbr_stdio_brid*)
                    rss="$(awk "/^VmRSS:/ {print \$2}" "$p/status" 2>/dev/null || echo 0)"
                    fds="$(ls -1 "$p/fd" 2>/dev/null | wc -l || echo 0)"
                    rss_total=$((rss_total + ${rss:-0}))
                    fd_total=$((fd_total + ${fds:-0}))
                    ;;
            esac
        done
        printf "%s %s\n" "$rss_total" "$fd_total"
    ' 2>/dev/null | tr -d '\r'
}

# Run a single ICMPv6 ping from LEADER_CONT to target and print RTT in ms (or -1 on failure).
sample_ping_rtt_ms() {
    local target="$1"
    local out rtt
    if ! out="$(run_with_timeout "$PROBE_TIMEOUT_S" docker exec "$LEADER_CONT" ot-ctl ping "$target" 16 1 0.5 2>/dev/null | tr -d '\r')"; then
        printf '%s\n' "-1"
        return 1
    fi
    if ! printf '%s\n' "$out" | grep -Eq '1 packets transmitted, 1 packets received'; then
        printf '%s\n' "-1"
        return 1
    fi
    rtt="$(printf '%s\n' "$out" | sed -nE 's/.*time=([0-9]+(\.[0-9]+)?)ms.*/\1/p' | head -n 1)"
    if [[ -z "$rtt" ]]; then
        rtt="$(printf '%s\n' "$out" | sed -nE 's/.*min\/avg\/max = [0-9.]+\/([0-9.]+)\/[0-9.]+.*/\1/p' | head -n 1)"
    fi
    printf '%s\n' "${rtt:-0}"
    return 0
}

mkdir -p "$(dirname "$SOAK_CSV")"
printf 'timestamp,leader_rss_kb,leader_fds,leader_state,sed1_rtt_ms,sed2_rtt_ms\n' >"$SOAK_CSV"

mpan_log "=== 5-Container Open-MultiPAN Soak Test ==="
mpan_log "Duration=${SOAK_DURATION_S}s Interval=${SOAK_SAMPLE_INTERVAL_S}s SimTimeOffsetUs=${SIM_TIME_OFFSET_US} CSV=${SOAK_CSV}"

mpan_ensure_network "$NET"

mpan_start_otbr "$LEADER_CONT" "$NET" \
    "--node-id 1 --rf-hub-listen 0.0.0.0:19998 --zigbee-tcp 0.0.0.0:19999 --sim-time-offset-us ${SIM_TIME_OFFSET_US}"

mpan_start_otbr "$SED1_CONT" "$NET" \
    "--node-id 2 --rf-hub-connect ${LEADER_CONT}:19998"

mpan_start_otbr "$SED2_CONT" "$NET" \
    "--node-id 3 --rf-hub-connect ${LEADER_CONT}:19998"

mpan_start_otbr "$FTD_CONT" "$NET" \
    "--node-id 4 --rf-hub-connect ${LEADER_CONT}:19998"

mpan_log "Forming Channel 15 Thread mesh (Leader + FTD + 2 SEDs) + live ZoH..."
mpan_otctl "$LEADER_CONT" dataset init new >/dev/null
mpan_otctl "$LEADER_CONT" dataset channel 15 >/dev/null
mpan_otctl "$LEADER_CONT" dataset commit active >/dev/null
mpan_otctl "$LEADER_CONT" ifconfig up >/dev/null
mpan_otctl "$LEADER_CONT" thread start >/dev/null
mpan_wait_ot_state "$LEADER_CONT" "leader" 25 || mpan_die "${LEADER_CONT} failed to become leader"

DATASET_HEX="$(mpan_otctl "$LEADER_CONT" dataset active -x | sed -n '1p' | tr -d '[:space:]')"
[[ -n "$DATASET_HEX" ]] || mpan_die "Failed to read active dataset hex from ${LEADER_CONT}"

for sed_cont in "$SED1_CONT" "$SED2_CONT"; do
    mpan_otctl "$sed_cont" dataset set active "$DATASET_HEX" >/dev/null
    mpan_otctl "$sed_cont" mode - >/dev/null
    mpan_otctl "$sed_cont" pollperiod 500 >/dev/null
    mpan_otctl "$sed_cont" ifconfig up >/dev/null
    mpan_otctl "$sed_cont" thread start >/dev/null
    mpan_wait_ot_state "$sed_cont" "child" 30 || mpan_die "${sed_cont} failed to attach as child"
done

mpan_otctl "$FTD_CONT" routerselectionjitter 1 >/dev/null
mpan_otctl "$FTD_CONT" dataset set active "$DATASET_HEX" >/dev/null
mpan_otctl "$FTD_CONT" mode rdn >/dev/null
mpan_otctl "$FTD_CONT" ifconfig up >/dev/null
mpan_otctl "$FTD_CONT" thread start >/dev/null
mpan_wait_ot_state "$FTD_CONT" "router|child" 30 || mpan_die "${FTD_CONT} failed to join mesh"

start_fresh_zoh

SED1_IP="$(mpan_get_ot_mleid "$SED1_CONT")"
SED2_IP="$(mpan_get_ot_mleid "$SED2_CONT")"
FTD_IP="$(mpan_get_ot_mleid "$FTD_CONT")"
[[ -n "$SED1_IP" && -n "$SED2_IP" && -n "$FTD_IP" ]] || \
    mpan_die "Failed to resolve MLEIDs (SED1='${SED1_IP}', SED2='${SED2_IP}', FTD='${FTD_IP}')"
mpan_log "Mesh ready: SED1=${SED1_IP} SED2=${SED2_IP} FTD=${FTD_IP}"

# Soak loop
START_EPOCH="$(date +%s)"
END_EPOCH=$((START_EPOCH + SOAK_DURATION_S))
TICK=0
DEADLOCK_EVENTS=0
ZOH_RESTARTS=0
KEYSEQ_ROTATIONS=0
BASELINE_RSS_KB=""
BASELINE_FDS=""
LAST_RSS_KB=0
LAST_FDS=0
MAX_RSS_KB=0
MAX_FDS=0

while true; do
    NOW_EPOCH="$(date +%s)"
    if (( NOW_EPOCH >= END_EPOCH )); then
        break
    fi

    TICK=$((TICK + 1))
    TS_ISO="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

    # 1. Sample leader RSS and open FDs (detects hangs via PROBE_TIMEOUT_S)
    PROC_STATS=""
    if ! PROC_STATS="$(sample_leader_proc_stats)" || [[ -z "$PROC_STATS" ]]; then
        DEADLOCK_EVENTS=$((DEADLOCK_EVENTS + 1))
        LEADER_RSS_KB=0
        LEADER_FDS=0
        mpan_log "WARN tick=${TICK}: failed to sample leader /proc stats (deadlocks=${DEADLOCK_EVENTS})"
    else
        read -r LEADER_RSS_KB LEADER_FDS <<< "$PROC_STATS"
        LEADER_RSS_KB="${LEADER_RSS_KB:-0}"
        LEADER_FDS="${LEADER_FDS:-0}"
    fi

    if [[ "$LEADER_RSS_KB" -eq 0 ]]; then
        DEADLOCK_EVENTS=$((DEADLOCK_EVENTS + 1))
        mpan_log "WARN tick=${TICK}: leader otbr-agent/bridge RSS=0 (process missing or hung)"
    fi

    # 2. Sample leader Thread state
    LEADER_STATE=""
    if ! LEADER_STATE="$(run_with_timeout "$PROBE_TIMEOUT_S" docker exec "$LEADER_CONT" ot-ctl state 2>/dev/null | sed -n '1p' | tr -d '\r[:space:]')" || [[ -z "$LEADER_STATE" ]]; then
        DEADLOCK_EVENTS=$((DEADLOCK_EVENTS + 1))
        LEADER_STATE="timeout"
        mpan_log "WARN tick=${TICK}: leader ot-ctl state timed out (deadlocks=${DEADLOCK_EVENTS})"
    fi

    # 3. Sample SED1 & SED2 ICMPv6 ping RTT
    SED1_RTT_MS="$(sample_ping_rtt_ms "$SED1_IP" || true)"
    SED2_RTT_MS="$(sample_ping_rtt_ms "$SED2_IP" || true)"
    if [[ "$SED1_RTT_MS" == "-1" || "$SED2_RTT_MS" == "-1" ]]; then
        mpan_log "WARN tick=${TICK}: ping miss (sed1=${SED1_RTT_MS}ms, sed2=${SED2_RTT_MS}ms)"
    fi

    # Record baseline on tick 2 (after initial steady-state caches settle), or tick 1 if short.
    if [[ -z "$BASELINE_RSS_KB" && "$LEADER_RSS_KB" -gt 0 ]] && (( TICK >= 2 || SOAK_DURATION_S < 30 )); then
        BASELINE_RSS_KB="$LEADER_RSS_KB"
        BASELINE_FDS="$LEADER_FDS"
    fi

    LAST_RSS_KB="$LEADER_RSS_KB"
    LAST_FDS="$LEADER_FDS"
    (( LEADER_RSS_KB > MAX_RSS_KB )) && MAX_RSS_KB="$LEADER_RSS_KB"
    (( LEADER_FDS > MAX_FDS )) && MAX_FDS="$LEADER_FDS"

    printf '%s,%s,%s,%s,%s,%s\n' \
        "$TS_ISO" "$LEADER_RSS_KB" "$LEADER_FDS" "$LEADER_STATE" "$SED1_RTT_MS" "$SED2_RTT_MS" >>"$SOAK_CSV"

    mpan_log "tick=${TICK} elapsed=$((NOW_EPOCH - START_EPOCH))s/${SOAK_DURATION_S}s rss=${LEADER_RSS_KB}kB fds=${LEADER_FDS} state=${LEADER_STATE} sed1=${SED1_RTT_MS}ms sed2=${SED2_RTT_MS}ms"

    # 4. Periodic ZoH SIGKILL + in-place restart (exercises SoftResetIid isolation)
    if (( ZOH_KILL_INTERVAL_TICKS > 0 && TICK % ZOH_KILL_INTERVAL_TICKS == 0 )); then
        READY_BEFORE="$(docker logs "$ZOH_CONT" 2>&1 | grep -Ec 'ZOH_READY' || true)"
        READY_BEFORE="${READY_BEFORE//[$'\r\n ']/}"
        READY_BEFORE="${READY_BEFORE:-0}"

        mpan_log "Chaos tick=${TICK}: SIGKILL ${ZOH_CONT} and restart..."
        docker kill -s SIGKILL "$ZOH_CONT" >/dev/null 2>&1 || true
        sleep 1
        docker start "$ZOH_CONT" >/dev/null
        wait_zoh_ready_count "$ZOH_CONT" $((READY_BEFORE + 1)) 30 || \
            mpan_die "${ZOH_CONT} failed to reach ZOH_READY after SIGKILL restart at tick=${TICK}"
        ZOH_RESTARTS=$((ZOH_RESTARTS + 1))
    fi

    # 5. Periodic Thread keysequence rotation (exercises Enh-Ack key-index rollover)
    if (( KEYSEQ_ROTATE_INTERVAL_TICKS > 0 && TICK % KEYSEQ_ROTATE_INTERVAL_TICKS == 0 )); then
        CUR_KEYSEQ="$(mpan_otctl "$LEADER_CONT" keysequence counter | sed -n '1p' | tr -d '[:space:]')"
        if [[ "$CUR_KEYSEQ" =~ ^[0-9]+$ ]]; then
            NEXT_KEYSEQ=$((CUR_KEYSEQ + 1))
            mpan_log "Chaos tick=${TICK}: rotating Thread keysequence ${CUR_KEYSEQ} -> ${NEXT_KEYSEQ}"
            mpan_otctl "$LEADER_CONT" keysequence counter "$NEXT_KEYSEQ" >/dev/null
            KEYSEQ_ROTATIONS=$((KEYSEQ_ROTATIONS + 1))
        else
            DEADLOCK_EVENTS=$((DEADLOCK_EVENTS + 1))
            mpan_log "WARN tick=${TICK}: failed to read keysequence counter ('${CUR_KEYSEQ}')"
        fi
    fi

    # Sleep remaining time until next sample slot
    AFTER_EPOCH="$(date +%s)"
    NEXT_SLOT=$((NOW_EPOCH + SOAK_SAMPLE_INTERVAL_S))
    if (( NEXT_SLOT > END_EPOCH )); then
        NEXT_SLOT="$END_EPOCH"
    fi
    SLEEP_S=$((NEXT_SLOT - AFTER_EPOCH))
    if (( SLEEP_S > 0 )); then
        sleep "$SLEEP_S"
    fi
done

# ------------------------------------------------------------------------------
# Final Exit Assertions
# ------------------------------------------------------------------------------
mpan_log "=== Verifying Soak Exit Assertions ==="

if (( DEADLOCK_EVENTS != 0 )); then
    mpan_die "Detected ${DEADLOCK_EVENTS} deadlock/hang event(s) during soak"
fi

FINAL_LEADER_STATE="$(mpan_otctl "$LEADER_CONT" state | sed -n '1p' | tr -d '[:space:]')"
[[ "$FINAL_LEADER_STATE" == "leader" ]] || \
    mpan_die "Expected ${LEADER_CONT} state=leader at exit, got '${FINAL_LEADER_STATE}'"

FINAL_SED1_STATE="$(mpan_otctl "$SED1_CONT" state | sed -n '1p' | tr -d '[:space:]')"
[[ "$FINAL_SED1_STATE" == "child" ]] || \
    mpan_die "Expected ${SED1_CONT} state=child at exit, got '${FINAL_SED1_STATE}'"

FINAL_SED2_STATE="$(mpan_otctl "$SED2_CONT" state | sed -n '1p' | tr -d '[:space:]')"
[[ "$FINAL_SED2_STATE" == "child" ]] || \
    mpan_die "Expected ${SED2_CONT} state=child at exit, got '${FINAL_SED2_STATE}'"

# Verify live end-to-end data plane after wraparound + chaos
mpan_ping_assert "$LEADER_CONT" "$SED1_IP" 3 16 0.5
mpan_ping_assert "$LEADER_CONT" "$SED2_IP" 3 16 0.5
mpan_ping_assert "$LEADER_CONT" "$FTD_IP" 2 16 0.5

# Verify bounded VmRSS and 0 FD runaway
BASELINE_RSS_KB="${BASELINE_RSS_KB:-$LAST_RSS_KB}"
BASELINE_FDS="${BASELINE_FDS:-$LAST_FDS}"
RSS_GROWTH_KB=$((LAST_RSS_KB - BASELINE_RSS_KB))
FD_GROWTH=$((LAST_FDS - BASELINE_FDS))

mpan_log "Resource summary: ticks=${TICK} zoh_sigkills=${ZOH_RESTARTS} keyseq_rotations=${KEYSEQ_ROTATIONS} rss_base=${BASELINE_RSS_KB}kB rss_final=${LAST_RSS_KB}kB rss_max=${MAX_RSS_KB}kB rss_delta=${RSS_GROWTH_KB}kB fds_base=${BASELINE_FDS} fds_final=${LAST_FDS} fds_max=${MAX_FDS} fds_delta=${FD_GROWTH}"

if (( FD_GROWTH > SOAK_MAX_FD_GROWTH )); then
    mpan_die "FD runaway detected: delta=${FD_GROWTH} exceeds limit ${SOAK_MAX_FD_GROWTH} (base=${BASELINE_FDS}, final=${LAST_FDS})"
fi

if (( RSS_GROWTH_KB > SOAK_MAX_RSS_GROWTH_KB )); then
    mpan_die "Unbounded VmRSS growth detected: delta=${RSS_GROWTH_KB}kB exceeds limit ${SOAK_MAX_RSS_GROWTH_KB}kB (base=${BASELINE_RSS_KB}kB, final=${LAST_RSS_KB}kB)"
fi

if command -v python3 >/dev/null 2>&1; then
    mpan_log "Running canary Go/No-Go evaluation (scripts/zbt2_canary_check.py)..."
    python3 "${REPO_ROOT}/scripts/zbt2_canary_check.py" "$SOAK_CSV" || \
        mpan_die "Canary Go/No-Go evaluation failed for ${SOAK_CSV}"
else
    mpan_log "WARN: python3 not found; skipping scripts/zbt2_canary_check.py evaluation."
fi

FAILED=0
mpan_log "PASS: Soak test completed cleanly (${SOAK_DURATION_S}s, 0 deadlocks, leader=leader, sed1/sed2=child, bounded RSS/FDs). Metrics: ${SOAK_CSV}"
