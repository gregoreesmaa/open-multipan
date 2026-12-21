#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

declare -a SUITE_NAMES=()
declare -a SUITE_RESULTS=()
declare -a SUITE_DURATIONS=()
OVERALL_RC=0

run_suite() {
    local label="$1"
    local script="$2"
    local start_ts=$SECONDS
    local rc=0

    mpan_log "----------------------------------------------------------------"
    mpan_log "Running suite: ${label} (${script})"
    mpan_log "----------------------------------------------------------------"

    if bash "${SCRIPT_DIR}/${script}"; then
        rc=0
    else
        rc=$?
        OVERALL_RC=1
    fi

    local elapsed=$((SECONDS - start_ts))
    SUITE_NAMES+=("$label")
    SUITE_DURATIONS+=("${elapsed}s")
    if [[ "$rc" -eq 0 ]]; then
        SUITE_RESULTS+=("PASS")
    else
        SUITE_RESULTS+=("FAIL (exit ${rc})")
    fi
    return "$rc"
}

# Build images first; abort remaining suites if image build fails.
if ! run_suite "Docker Image Build" "build_images.sh"; then
    echo ""
    echo "=== Open-MultiPAN Docker E2E Summary ==="
    printf "%-36s %-16s %s\n" "Suite" "Result" "Duration"
    printf "%-36s %-16s %s\n" "------------------------------------" "----------------" "--------"
    printf "%-36s %-16s %s\n" "${SUITE_NAMES[0]}" "${SUITE_RESULTS[0]}" "${SUITE_DURATIONS[0]}"
    exit 1
fi

run_suite "Wireshark tshark Oracle" "run_tshark_oracle.sh" || true
run_suite "Dual-Host Torture (OTBR + ZoH)" "run_dual_host_torture.sh" || true
run_suite "4-Container Mesh + SED + PCAP" "run_mesh_sed_e2e.sh" || true
run_suite "Thread Leader Failover + SED" "run_leader_failover_e2e.sh" || true
run_suite "5-Container Real-World Chaos" "run_realworld_chaos_e2e.sh" || true
run_suite "PHY-Faulted Drift + ACK Drop" "run_phy_fault_e2e.sh" || true
run_suite "Real universal-silabs-flasher" "run_flasher_e2e.sh" || true
run_suite "Join-Existing-BR (HomePod-like)" "run_join_existing_br_e2e.sh" || true
if [[ "${INCLUDE_ZHA:-0}" == "1" ]]; then
    run_suite "ZHA Dual-Host (OTBR + ZHA)" "run_zha_dual_host_e2e.sh" || true
fi

echo ""
echo "================================================================"
echo "           Open-MultiPAN Docker E2E Summary"
echo "================================================================"
printf "%-36s %-16s %s\n" "Suite" "Result" "Duration"
printf "%-36s %-16s %s\n" "------------------------------------" "----------------" "--------"
for i in "${!SUITE_NAMES[@]}"; do
    printf "%-36s %-16s %s\n" "${SUITE_NAMES[$i]}" "${SUITE_RESULTS[$i]}" "${SUITE_DURATIONS[$i]}"
done
echo "================================================================"

exit "$OVERALL_RC"
