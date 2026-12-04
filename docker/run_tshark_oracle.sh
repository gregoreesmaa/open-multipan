#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=docker/lib.sh
source "${SCRIPT_DIR}/lib.sh"

REPO_ROOT="$(mpan_repo_root)"
LIVE_PCAP=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --live-pcap)
            [[ $# -ge 2 ]] || mpan_die "--live-pcap requires a file path"
            LIVE_PCAP="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--live-pcap <path>]"
            exit 0
            ;;
        *)
            mpan_die "Unknown argument: $1"
            ;;
    esac
done

if [[ -n "$LIVE_PCAP" ]]; then
    [[ -f "$LIVE_PCAP" ]] || mpan_die "Live PCAP file not found: $LIVE_PCAP"
    ABS_PCAP="$(cd "$(dirname "$LIVE_PCAP")" && pwd)/$(basename "$LIVE_PCAP")"
    PCAP_DIR="$(dirname "$ABS_PCAP")"
    PCAP_BASE="$(basename "$ABS_PCAP")"

    mpan_log "Auditing live bridge PCAP with ${ORACLE_IMAGE}: ${ABS_PCAP}"
    docker run --rm \
        --entrypoint /bin/bash \
        -v "$(mpan_docker_path "$PCAP_DIR"):/data:ro" \
        "$ORACLE_IMAGE" \
        -lc "
set -euo pipefail
PCAP_PATH='/data/${PCAP_BASE}'
count_filter() {
    local filter=\"\$1\"
    local out
    if [[ -z \"\$filter\" ]]; then
        out=\"\$(tshark -r \"\$PCAP_PATH\" -T fields -e frame.number 2>/dev/null || true)\"
    else
        out=\"\$(tshark -r \"\$PCAP_PATH\" -Y \"\$filter\" -T fields -e frame.number 2>/dev/null || true)\"
    fi
    if [[ -z \"\$out\" ]]; then
        echo 0
    else
        printf '%s\n' \"\$out\" | wc -l | tr -d ' '
    fi
}
TOTAL_PKTS=\"\$(count_filter '')\"
MALFORMED_PKTS=\"\$(count_filter '_ws.malformed')\"
FCS_BAD_PKTS=\"\$(count_filter 'wpan.fcs_bad')\"
echo '=== Live Bridge PCAP tshark Audit ==='
echo \"PCAP:                      \$PCAP_PATH\"
echo \"Total packets:             \$TOTAL_PKTS\"
echo \"Malformed (_ws.malformed): \$MALFORMED_PKTS\"
echo \"Bad FCS (wpan.fcs_bad):    \$FCS_BAD_PKTS\"
FAIL=0
if [[ \"\$TOTAL_PKTS\" -le 20 ]]; then
    echo 'FAIL: expected total_pkts > 20' >&2
    FAIL=1
fi
if [[ \"\$MALFORMED_PKTS\" -ne 0 ]]; then
    echo \"FAIL: found \$MALFORMED_PKTS malformed packets\" >&2
    tshark -r \"\$PCAP_PATH\" -Y '_ws.malformed' >&2 || true
    FAIL=1
fi
if [[ \"\$FCS_BAD_PKTS\" -ne 0 ]]; then
    echo \"FAIL: found \$FCS_BAD_PKTS bad-FCS packets\" >&2
    FAIL=1
fi
exit \"\$FAIL\"
"
    mpan_log "PASS: Live PCAP tshark audit succeeded (${ABS_PCAP})."
    exit 0
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

ORACLE_PCAP="${TMP_DIR}/oracle.pcap"
mpan_log "Exporting deterministic oracle PCAP via virtual-rf-sim..."
(cd "$REPO_ROOT" && cargo run --release -p virtual-rf-sim -- --export-oracle-pcap "$(mpan_docker_path "$ORACLE_PCAP")")

if [[ -n "${E2E_ARTIFACTS_DIR:-}" ]]; then
    mkdir -p "$E2E_ARTIFACTS_DIR"
    cp "$ORACLE_PCAP" "${E2E_ARTIFACTS_DIR}/oracle.pcap" || true
fi

mpan_log "Running Wireshark tshark oracle container (${ORACLE_IMAGE})..."
docker run --rm \
    -v "$(mpan_docker_path "$TMP_DIR"):/data:ro" \
    "$ORACLE_IMAGE" \
    /data/oracle.pcap

mpan_log "PASS: Deterministic Wireshark tshark oracle verified."
