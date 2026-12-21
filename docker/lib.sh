#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Shared helpers for Open-MultiPAN Docker E2E test suites.

# Prevent Git Bash / MSYS2 on Windows from rewriting Linux container paths
# such as /bin/bash or /data/live_mesh.pcap when invoking docker.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL="*"

OTBR_IMAGE="${OTBR_IMAGE:-open-multipan-otbr-test}"
ZOH_IMAGE="${ZOH_IMAGE:-open-multipan-zoh-client}"
ZHA_IMAGE="${ZHA_IMAGE:-open-multipan-zha-client}"
ORACLE_IMAGE="${ORACLE_IMAGE:-open-multipan-wireshark-oracle}"
FLASHER_IMAGE="${FLASHER_IMAGE:-open-multipan-flasher-test}"

mpan_repo_root() {
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    (cd "${script_dir}/.." && pwd)
}

mpan_docker_path() {
    local p="$1"
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -m "$p"
    else
        printf '%s\n' "$p"
    fi
}

mpan_log() {
    printf '[%s] %s\n' "$(date -u '+%H:%M:%S')" "$*"
}

mpan_die() {
    printf '[%s] FAIL: %s\n' "$(date -u '+%H:%M:%S')" "$*" >&2
    exit 1
}

mpan_dump_container_logs() {
    local container="$1"
    local dest_dir="${2:-${E2E_ARTIFACTS_DIR:-}}"
    if ! docker inspect "$container" >/dev/null 2>&1; then
        return 0
    fi
    if [[ -n "$dest_dir" ]]; then
        mkdir -p "$dest_dir"
        docker logs "$container" >"${dest_dir}/${container}.docker.log" 2>&1 || true
        docker exec "$container" cat /tmp/otbr.log >"${dest_dir}/${container}.otbr.log" 2>&1 || true
    fi
    echo "=== docker logs ${container} (tail 60) ===" >&2
    docker logs --tail 60 "$container" 1>&2 || true
    if docker exec "$container" test -f /tmp/otbr.log 2>/dev/null; then
        echo "=== ${container}:/tmp/otbr.log (tail 60) ===" >&2
        docker exec "$container" tail -n 60 /tmp/otbr.log 1>&2 || true
    fi
}

mpan_cleanup_containers() {
    local name
    for name in "$@"; do
        [[ -z "$name" ]] && continue
        docker rm -f "$name" >/dev/null 2>&1 || true
    done
}

mpan_ensure_network() {
    local net="$1"
    docker network rm "$net" >/dev/null 2>&1 || true
    docker network create "$net" >/dev/null
}

mpan_remove_network() {
    local net="$1"
    docker network rm "$net" >/dev/null 2>&1 || true
}

mpan_otctl() {
    local container="$1"
    shift
    docker exec "$container" ot-ctl "$@" | tr -d '\r'
}

mpan_wait_ot_ready() {
    local container="$1"
    local timeout_s="${2:-20}"
    local deadline=$((SECONDS + timeout_s))
    local out
    while (( SECONDS < deadline )); do
        if out="$(docker exec "$container" ot-ctl state 2>/dev/null | sed -n '1p' | tr -d '\r[:space:]')"; then
            if [[ -n "$out" ]]; then
                return 0
            fi
        fi
        sleep 0.2
    done
    mpan_log "Timed out waiting ${timeout_s}s for ot-ctl readiness in ${container}"
    return 1
}

mpan_wait_ot_state() {
    local container="$1"
    local expected_state="$2"
    local timeout_s="${3:-30}"
    local deadline=$((SECONDS + timeout_s))
    local state=""
    while (( SECONDS < deadline )); do
        state="$(docker exec "$container" ot-ctl state 2>/dev/null | sed -n '1p' | tr -d '\r[:space:]' || true)"
        if [[ "$state" =~ ^(${expected_state})$ ]]; then
            mpan_log "${container} reached state=${state}"
            return 0
        fi
        sleep 0.2
    done
    mpan_log "Timed out waiting ${timeout_s}s for ${container} state=${expected_state} (last=${state:-<none>})"
    return 1
}

mpan_wait_log() {
    local container="$1"
    local pattern="$2"
    local timeout_s="${3:-30}"
    local deadline=$((SECONDS + timeout_s))
    while (( SECONDS < deadline )); do
        if docker logs "$container" 2>&1 | grep -E "$pattern" >/dev/null; then
            return 0
        fi
        sleep 0.2
    done
    mpan_log "Timed out waiting ${timeout_s}s for pattern '${pattern}' in ${container} logs"
    return 1
}

mpan_build_spinel_url() {
    local bridge_args="$1"
    local base="spinel+hdlc+forkpty:///usr/local/bin/otbr_stdio_bridge"
    local query=""
    local arg
    local -a tokens=()
    if [[ -n "$bridge_args" ]]; then
        # Split bridge_args on whitespace into forkpty-arg query parameters.
        read -r -a tokens <<< "$bridge_args"
        for arg in "${tokens[@]}"; do
            if [[ -z "$query" ]]; then
                query="forkpty-arg=${arg}"
            else
                query="${query}&forkpty-arg=${arg}"
            fi
        done
        printf '%s?%s\n' "$base" "$query"
    else
        printf '%s\n' "$base"
    fi
}

mpan_start_otbr() {
    local container="$1"
    local net="$2"
    local bridge_args="$3"
    shift 3
    local -a extra_docker_args=("$@")

    local spinel_url
    spinel_url="$(mpan_build_spinel_url "$bridge_args")"

    mpan_cleanup_containers "$container"
    mpan_log "Starting ${container} on network ${net} (bridge_args='${bridge_args}')"

    local cmd
    cmd="mkdir -p /run/dbus /var/run/dbus && rm -f /run/dbus/pid /var/run/dbus/pid && (dbus-daemon --system --fork || true) && exec otbr-agent -I wpan0 -v -d 7 '${spinel_url}' >/tmp/otbr.log 2>&1"

    docker run -d \
        --name "$container" \
        --network "$net" \
        --privileged \
        --entrypoint /bin/bash \
        ${extra_docker_args[@]+"${extra_docker_args[@]}"} \
        "$OTBR_IMAGE" \
        -lc "$cmd" >/dev/null

    mpan_wait_ot_ready "$container" 20 || {
        mpan_dump_container_logs "$container"
        mpan_die "${container} failed to become ot-ctl ready"
    }
}

mpan_get_ot_mleid() {
    local container="$1"
    mpan_otctl "$container" ipaddr mleid | sed -n '1p' | tr -d '[:space:]'
}

mpan_ping_assert() {
    local container="$1"
    local target="$2"
    local count="${3:-5}"
    local size="${4:-16}"
    local interval="${5:-0.5}"

    local out
    out="$(mpan_otctl "$container" ping "$target" "$size" "$count" "$interval")"
    mpan_log "ping ${container} -> ${target}: $(printf '%s\n' "$out" | grep -E 'packets transmitted' || echo '<no summary>')"

    if ! printf '%s\n' "$out" | grep -E "${count} packets transmitted, ${count} packets received" >/dev/null; then
        echo "$out" >&2
        mpan_die "Ping ${container} -> ${target} did not achieve ${count}/${count} delivery"
    fi
}
