#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

LOG_FILE="/tmp/otbr-agent.log"
OTBR_PID=""

dump_log_and_fail() {
    local msg="$1"
    echo "FAIL: ${msg}" >&2
    if [[ -f "${LOG_FILE}" ]]; then
        echo "=== ${LOG_FILE} ===" >&2
        cat "${LOG_FILE}" >&2
        echo "=== end ${LOG_FILE} ===" >&2
    fi
    if [[ -f "/tmp/bridge-trace.log" ]]; then
        echo "=== /tmp/bridge-trace.log (tail 80) ===" >&2
        tail -n 80 /tmp/bridge-trace.log >&2
        echo "=== end /tmp/bridge-trace.log ===" >&2
    fi
    exit 1
}

cleanup() {
    if [[ -n "${OTBR_PID}" ]] && kill -0 "${OTBR_PID}" 2>/dev/null; then
        kill "${OTBR_PID}" 2>/dev/null || true
        wait "${OTBR_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo "[otbr-test] Starting system D-Bus daemon for otbr-agent..."
mkdir -p /run/dbus /var/run/dbus
rm -f /run/dbus/pid /var/run/dbus/pid
dbus-daemon --system --fork || true

echo "[otbr-test] Launching otbr-agent against otbr_stdio_bridge (--trace --zigbee-chaos)..."
otbr-agent -I wpan0 -v -d 7 \
    "spinel+hdlc+forkpty:///usr/local/bin/otbr_stdio_bridge?forkpty-arg=--trace&forkpty-arg=--zigbee-chaos" \
    >"${LOG_FILE}" 2>&1 &
OTBR_PID=$!

echo "[otbr-test] Waiting up to 15s for ot-ctl state to respond..."
READY=0
for _ in $(seq 1 30); do
    if ! kill -0 "${OTBR_PID}" 2>/dev/null; then
        dump_log_and_fail "otbr-agent exited prematurely before ot-ctl became ready"
    fi
    if STATE_OUT="$(ot-ctl state 2>/dev/null)"; then
        STATE_CLEAN="$(echo "${STATE_OUT}" | head -n 1 | tr -d '\r[:space:]')"
        echo "[otbr-test] ot-ctl ready (initial state=${STATE_CLEAN})"
        READY=1
        break
    fi
    sleep 0.5
done

if [[ "${READY}" -ne 1 ]]; then
    dump_log_and_fail "timed out waiting 15s for ot-ctl state"
fi

echo "[otbr-test] Configuring active operational dataset on channel 15..."
ot-ctl dataset init new || dump_log_and_fail "dataset init new failed"
ot-ctl dataset channel 15 || dump_log_and_fail "dataset channel 15 failed"
ot-ctl dataset commit active || dump_log_and_fail "dataset commit active failed"
ot-ctl ifconfig up || dump_log_and_fail "ifconfig up failed"
ot-ctl thread start || dump_log_and_fail "thread start failed"

echo "[otbr-test] Waiting up to 20s for Thread node to become leader..."
LEADER=0
for _ in $(seq 1 40); do
    if ! kill -0 "${OTBR_PID}" 2>/dev/null; then
        dump_log_and_fail "otbr-agent exited while waiting for leader election"
    fi
    STATE_CLEAN="$(ot-ctl state 2>/dev/null | head -n 1 | tr -d '\r[:space:]' || true)"
    if [[ "${STATE_CLEAN}" == "leader" ]]; then
        LEADER=1
        break
    fi
    sleep 0.5
done

if [[ "${LEADER}" -ne 1 ]]; then
    dump_log_and_fail "did not reach leader state within 20s (last state=${STATE_CLEAN:-unknown})"
fi

echo "[otbr-test] Reached leader state! Inspecting Thread parameters:"
echo "--- rloc16 ---"
ot-ctl rloc16
echo "--- channel ---"
ot-ctl channel
echo "--- panid ---"
ot-ctl panid
echo "--- counters mac ---"
ot-ctl counters mac

echo "[otbr-test] Waiting 3s through Zigbee chaos crash/restart cycle..."
sleep 3

if ! kill -0 "${OTBR_PID}" 2>/dev/null; then
    dump_log_and_fail "otbr-agent died during Zigbee chaos survival window"
fi

FINAL_STATE="$(ot-ctl state 2>/dev/null | head -n 1 | tr -d '\r[:space:]' || true)"
if [[ "${FINAL_STATE}" != "leader" ]]; then
    dump_log_and_fail "Thread state degraded after Zigbee chaos cycle (state=${FINAL_STATE:-unknown})"
fi

echo "PASS: otbr-agent formed Thread leader on ch 15 and survived Zigbee IID 1 chaos/SoftResetIid!"
exit 0
