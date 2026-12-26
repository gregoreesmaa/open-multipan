#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""ZBT-2 Tier 3 Canary, Soak & OTBR Post-Update Go/No-Go Evaluator.

Stdlib-only Python 3 script that either:
  1. Parses a soak/canary CSV log (matching ``docker/run_soak.sh`` output) and
     evaluates Tier 3 Go/No-Go thresholds:
       - Thread dropouts     : == 0
       - VmRSS slope         : < 64.0 KB/hr (OLS linear regression)
       - FD delta            : <= 2 (final - initial open FDs)
       - p99 RTT             : < 150.0 ms
       - Optional OTBR/HW    : otbr_restart_count == 0, spinel_timeouts == 0,
                               mac_ack_rate_pct >= 99.0%, rx_err_fcs == 0,
                               rx_err_sec == 0, tx_err_cca_pct < 5.0%
  2. Runs a live OTBR post-update safety check (``--live-otbr``) against a local
     or SSH-accessible Docker container and evaluates:
       - OTBR container      : running & RestartCount == 0
       - Thread state        : leader or router (not detached/disabled)
       - Spinel/RCP timeouts : == 0 in OTBR container logs
       - MAC ACK rate        : >= 99.0% (TxAcked / TxAckRequested)

Exits 0 on GO, 1 on NO-GO, and 2 on CLI usage errors.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as dt
import json
import math
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Sequence, Tuple

# Default Tier 3 Go/No-Go thresholds
DEFAULT_MAX_DROPOUTS = 0
DEFAULT_MAX_RSS_SLOPE_KB_PER_HR = 64.0
DEFAULT_MAX_FD_DELTA = 2
DEFAULT_MAX_P99_RTT_MS = 150.0
DEFAULT_MIN_DURATION_S = 0.0
# Optional hardware-telemetry Go/No-Go thresholds (evaluated when columns are present)
DEFAULT_MAX_RX_ERR_FCS = 0
DEFAULT_MAX_RX_ERR_SEC = 0
DEFAULT_MAX_TX_ERR_CCA_PCT = 5.0
# OTBR post-update safety thresholds (used in --live-otbr and optional CSV columns)
DEFAULT_MAX_OTBR_RESTARTS = 0
DEFAULT_MAX_SPINEL_TIMEOUTS = 0
DEFAULT_MIN_MAC_ACK_RATE_PCT = 99.0
DEFAULT_OTBR_CONTAINER = "app_core_openthread_border_router"
DEFAULT_CMD_TIMEOUT_S = 20.0
# Bridge / MG24 split-to-dual-radios guardrail thresholds
DEFAULT_WARN_FCS_DROP_PCT = 1.0
DEFAULT_WARN_CCA_FAIL_PCT = 2.0
DEFAULT_SPLIT_CCA_FAIL_PCT = 5.0
DEFAULT_WARN_TX_ABORT_PCT = 1.0
DEFAULT_WARN_P99_LATENCY_MS = 150.0
DEFAULT_SPLIT_P99_LATENCY_MS = 250.0
DEFAULT_SPLIT_UART_OVF_COUNT = 10

_BRIDGE_KV_RE = re.compile(r"([a-zA-Z0-9_]+)=([a-zA-Z0-9,_-]+)")

HEALTHY_THREAD_STATES = frozenset({"leader", "router", "child"})
HEALTHY_OTBR_THREAD_STATES = frozenset({"leader", "router"})
HEALTHY_PING_OK_VALUES = frozenset({"1", "true", "yes", "ok", "pass", "up"})

# Flexible column aliases so the evaluator stays compatible with docker/run_soak.sh
# and any live ZBT-2 canary collectors.
TIME_COLUMNS = (
    "elapsed_s",
    "elapsed_sec",
    "elapsed_seconds",
    "time_s",
    "timestamp",
    "timestamp_utc",
    "ts",
)
RSS_COLUMNS = (
    "leader_rss_kb",
    "vm_rss_kb",
    "vmrss_kb",
    "rss_kb",
    "vm_rss",
    "vmrss",
    "rss",
    "mem_rss_kb",
    "otbr_rss_kb",
    "bridge_rss_kb",
)
FD_COLUMNS = (
    "leader_fds",
    "fd_count",
    "open_fds",
    "fds",
    "num_fds",
    "otbr_fds",
    "bridge_fds",
)
RTT_COLUMNS = (
    "rtt_ms",
    "sed1_rtt_ms",
    "sed2_rtt_ms",
    "ping_rtt_ms",
    "ping_avg_ms",
    "latency_ms",
    "p99_rtt_ms",
    "rtt_p99_ms",
)
DROPOUT_COUNT_COLUMNS = (
    "thread_dropouts",
    "dropouts",
    "thread_dropout",
    "dropout_count",
)
THREAD_STATE_COLUMNS = (
    "leader_state",
    "thread_state",
    "ot_state",
    "state",
)
PING_OK_COLUMNS = (
    "ping_ok",
    "thread_ping_ok",
)
PING_LOSS_COLUMNS = (
    "ping_loss_pct",
    "packet_loss_pct",
    "ping_loss",
)
# Optional hardware-telemetry columns (backward-compatible: skipped if absent)
RX_ERR_FCS_COLUMNS = (
    "rx_err_fcs",
    "mac_rx_err_fcs",
    "fcs_errors",
)
RX_ERR_SEC_COLUMNS = (
    "rx_err_sec",
    "mac_rx_err_sec",
    "sec_errors",
    "ccm_errors",
)
TX_ERR_CCA_PCT_COLUMNS = (
    "tx_err_cca_pct",
    "cca_fail_pct",
    "tx_cca_err_pct",
)
# Optional OTBR post-update safety columns (backward-compatible: skipped if absent)
OTBR_RESTART_COUNT_COLUMNS = (
    "otbr_restart_count",
    "restart_count",
    "container_restarts",
    "otbr_restarts",
)
SPINEL_TIMEOUT_COLUMNS = (
    "spinel_timeouts",
    "rcp_timeouts",
    "spinel_rcp_timeouts",
    "rcp_timeout_count",
    "spinel_timeout_count",
)
MAC_ACK_RATE_PCT_COLUMNS = (
    "mac_ack_rate_pct",
    "mac_tx_ack_rate_pct",
    "ack_rate_pct",
    "mac_ack_pct",
)

# Log signatures for Spinel/RCP timeouts & failures in otbr-agent logs.
# Intentionally avoids matching normal startup "RCP reset: RESET_POWER_ON".
SPINEL_RCP_TIMEOUT_RE = re.compile(
    r"(?:"
    r"wait\s+for\s+response\s+timeout"
    r"|rcp\s+timeout"
    r"|spinel[^\n]*timeout"
    r"|radiospinel[^\n]*timeout"
    r"|handlercptimeout"
    r"|recoverfromrcpfailure"
    r"|rcp\s+failure"
    r"|failed\s+to\s+communicate\s+with\s+rcp"
    r"|rcp\s+unresponsive"
    r")",
    re.IGNORECASE,
)


@dataclasses.dataclass(frozen=True)
class Thresholds:
    max_dropouts: int = DEFAULT_MAX_DROPOUTS
    max_rss_slope_kb_per_hr: float = DEFAULT_MAX_RSS_SLOPE_KB_PER_HR
    max_fd_delta: int = DEFAULT_MAX_FD_DELTA
    max_p99_rtt_ms: float = DEFAULT_MAX_P99_RTT_MS
    min_duration_s: float = DEFAULT_MIN_DURATION_S
    max_rx_err_fcs: int = DEFAULT_MAX_RX_ERR_FCS
    max_rx_err_sec: int = DEFAULT_MAX_RX_ERR_SEC
    max_tx_err_cca_pct: float = DEFAULT_MAX_TX_ERR_CCA_PCT
    max_otbr_restarts: int = DEFAULT_MAX_OTBR_RESTARTS
    max_spinel_timeouts: int = DEFAULT_MAX_SPINEL_TIMEOUTS
    min_mac_ack_rate_pct: float = DEFAULT_MIN_MAC_ACK_RATE_PCT
    warn_fcs_drop_pct: float = DEFAULT_WARN_FCS_DROP_PCT
    warn_cca_fail_pct: float = DEFAULT_WARN_CCA_FAIL_PCT
    split_cca_fail_pct: float = DEFAULT_SPLIT_CCA_FAIL_PCT
    warn_tx_abort_pct: float = DEFAULT_WARN_TX_ABORT_PCT
    warn_p99_latency_ms: float = DEFAULT_WARN_P99_LATENCY_MS
    split_p99_latency_ms: float = DEFAULT_SPLIT_P99_LATENCY_MS
    split_uart_ovf_count: int = DEFAULT_SPLIT_UART_OVF_COUNT


@dataclasses.dataclass(frozen=True)
class EvaluationResult:
    source_path: str
    sample_count: int
    duration_seconds: float
    duration_hours: float
    duration_pass: bool
    # Thread dropouts
    thread_dropouts: int
    dropout_details: List[str]
    dropouts_pass: bool
    # VmRSS
    rss_start_kb: Optional[float]
    rss_end_kb: Optional[float]
    rss_min_kb: Optional[float]
    rss_max_kb: Optional[float]
    rss_slope_kb_per_hr: Optional[float]
    rss_pass: bool
    # Open FDs
    fd_start: Optional[int]
    fd_end: Optional[int]
    fd_peak: Optional[int]
    fd_delta: Optional[int]
    fd_pass: bool
    # RTT
    rtt_count: int
    rtt_min_ms: Optional[float]
    rtt_p50_ms: Optional[float]
    rtt_p95_ms: Optional[float]
    rtt_p99_ms: Optional[float]
    rtt_max_ms: Optional[float]
    rtt_pass: bool
    # Overall
    go: bool
    reasons: List[str]
    # Optional hardware-telemetry gates (None when column absent from CSV)
    rx_err_fcs: Optional[int] = None
    rx_err_fcs_pass: bool = True
    rx_err_sec: Optional[int] = None
    rx_err_sec_pass: bool = True
    tx_err_cca_pct: Optional[float] = None
    tx_err_cca_pct_pass: bool = True
    # Optional OTBR post-update safety gates (None when column absent from CSV)
    otbr_restarts: Optional[int] = None
    otbr_restarts_pass: bool = True
    spinel_timeouts: Optional[int] = None
    spinel_timeouts_pass: bool = True
    mac_ack_rate_pct: Optional[float] = None
    mac_ack_rate_pass: bool = True


@dataclasses.dataclass(frozen=True)
class OtbrSnapshot:
    target: str
    container_running: bool
    container_status: str
    restart_count: int
    thread_state: str
    spinel_timeouts: int
    spinel_timeout_samples: List[str]
    mac_tx_ack_requested: Optional[int]
    mac_tx_acked: Optional[int]
    mac_rx_err_fcs: Optional[int] = None
    mac_rx_err_sec: Optional[int] = None
    mac_tx_err_cca: Optional[int] = None
    mac_tx_total: Optional[int] = None
    collection_errors: List[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass(frozen=True)
class OtbrCheckResult:
    snapshot: OtbrSnapshot
    container_pass: bool
    state_pass: bool
    spinel_pass: bool
    mac_ack_rate_pct: Optional[float]
    mac_ack_pass: bool
    go: bool
    reasons: List[str]


@dataclasses.dataclass(frozen=True)
class BridgeTelemetry:
    source: str
    mg24_ver: Optional[int] = None
    rx_frames: Optional[int] = None
    tx_frames: Optional[int] = None
    fcs_drops: Optional[int] = None
    cca_fail: Optional[int] = None
    tx_aborted: Optional[int] = None
    acks_dropped: Optional[int] = None
    eusart_rxof: Optional[int] = None
    rx_fifo_ovf: Optional[int] = None
    uart_tx_drops: Optional[int] = None
    uart_rx_ovf: Optional[int] = None
    uart_frame_err: Optional[int] = None
    usb_tx_drops_if00: Optional[int] = None
    usb_tx_drops_if02: Optional[int] = None
    nvs_writes: Optional[int] = None
    nvs_max_write_us: Optional[int] = None
    min_free_heap: Optional[int] = None
    reset_reason: Optional[int] = None
    variant: Optional[str] = None
    active_ch: Optional[int] = None
    req_thread: Optional[int] = None
    req_zigbee: Optional[int] = None
    flags: Optional[int] = None
    p99_rtt_ms: Optional[float] = None
    mg24_telem_timeout: bool = False
    chan_query_timeout: bool = False
    sample_count: int = 1
    parse_errors: List[str] = dataclasses.field(default_factory=list)
    notes: List[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass(frozen=True)
class BridgeGuardrailResult:
    telemetry: BridgeTelemetry
    fcs_drop_rate_pct: Optional[float]
    cca_fail_rate_pct: Optional[float]
    tx_abort_rate_pct: Optional[float]
    uart_overflow_total: int
    usb_tx_drops_total: int
    channel_mismatch: bool
    blind_spot_detected: bool
    split_verdict: str  # "OK" | "WARN" | "SPLIT_RECOMMENDED"
    go: bool
    warnings: List[str]
    split_triggers: List[str]
    reasons: List[str]


def _find_column(fieldnames: Sequence[str], candidates: Sequence[str]) -> Optional[str]:
    lower_map: Dict[str, str] = {name.strip().lower(): name for name in fieldnames}
    for cand in candidates:
        if cand in lower_map:
            return lower_map[cand]
    return None


def _find_all_columns(fieldnames: Sequence[str], candidates: Sequence[str]) -> List[str]:
    lower_map: Dict[str, str] = {name.strip().lower(): name for name in fieldnames}
    found: List[str] = []
    for cand in candidates:
        if cand in lower_map:
            found.append(lower_map[cand])
    return found


MISSING_NUMERIC_SENTINELS = frozenset({"", "na", "n/a", "nan", "none", "null", "-"})


def _parse_timestamp_seconds(raw: str) -> float:
    text = raw.strip()
    if not text:
        raise ValueError("empty timestamp")
    try:
        val = float(text)
    except ValueError:
        pass
    else:
        if not math.isfinite(val):
            raise ValueError("non-finite timestamp")
        return val
    iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    parsed = dt.datetime.fromisoformat(iso)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def _parse_optional_float(raw: Optional[str]) -> Optional[float]:
    if raw is None:
        return None
    text = raw.strip()
    if text.lower() in MISSING_NUMERIC_SENTINELS:
        return None
    try:
        val = float(text)
    except ValueError:
        return None
    if math.isnan(val) or math.isinf(val):
        return None
    return val


def _is_malformed_numeric(raw: Optional[str], parsed: Optional[object]) -> bool:
    if parsed is not None or raw is None:
        return False
    return raw.strip().lower() not in MISSING_NUMERIC_SENTINELS


def _parse_optional_int(raw: Optional[str]) -> Optional[int]:
    val = _parse_optional_float(raw)
    if val is None:
        return None
    return int(round(val))


def _ols_slope(xs: Sequence[float], ys: Sequence[float]) -> Optional[float]:
    """Ordinary least squares slope dy/dx. Returns None if fewer than 2 points or zero x-variance."""
    n = len(xs)
    if n < 2 or n != len(ys):
        return None
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    sxx = sum((x - mean_x) ** 2 for x in xs)
    if sxx <= 0.0:
        return None
    sxy = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    return sxy / sxx


def _percentile(values: Sequence[float], pct: float) -> Optional[float]:
    """Linear-interpolated percentile (matches numpy.percentile default)."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return ordered[lo]
    frac = rank - lo
    return ordered[lo] + frac * (ordered[hi] - ordered[lo])


def evaluate_csv(csv_path: pathlib.Path, thresholds: Thresholds = Thresholds()) -> EvaluationResult:
    """Parse a soak/canary CSV and evaluate all Tier 3 Go/No-Go criteria."""
    reasons: List[str] = []

    if not csv_path.is_file():
        return EvaluationResult(
            source_path=str(csv_path),
            sample_count=0,
            duration_seconds=0.0,
            duration_hours=0.0,
            duration_pass=False,
            thread_dropouts=0,
            dropout_details=[],
            dropouts_pass=False,
            rss_start_kb=None,
            rss_end_kb=None,
            rss_min_kb=None,
            rss_max_kb=None,
            rss_slope_kb_per_hr=None,
            rss_pass=False,
            fd_start=None,
            fd_end=None,
            fd_peak=None,
            fd_delta=None,
            fd_pass=False,
            rtt_count=0,
            rtt_min_ms=None,
            rtt_p50_ms=None,
            rtt_p95_ms=None,
            rtt_p99_ms=None,
            rtt_max_ms=None,
            rtt_pass=False,
            go=False,
            reasons=[f"CSV file not found: {csv_path}"],
        )

    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            return EvaluationResult(
                source_path=str(csv_path),
                sample_count=0,
                duration_seconds=0.0,
                duration_hours=0.0,
                duration_pass=False,
                thread_dropouts=0,
                dropout_details=[],
                dropouts_pass=False,
                rss_start_kb=None,
                rss_end_kb=None,
                rss_min_kb=None,
                rss_max_kb=None,
                rss_slope_kb_per_hr=None,
                rss_pass=False,
                fd_start=None,
                fd_end=None,
                fd_peak=None,
                fd_delta=None,
                fd_pass=False,
                rtt_count=0,
                rtt_min_ms=None,
                rtt_p50_ms=None,
                rtt_p95_ms=None,
                rtt_p99_ms=None,
                rtt_max_ms=None,
                rtt_pass=False,
                go=False,
                reasons=["CSV file is empty or missing header row"],
            )

        time_col = _find_column(reader.fieldnames, TIME_COLUMNS)
        rss_col = _find_column(reader.fieldnames, RSS_COLUMNS)
        fd_col = _find_column(reader.fieldnames, FD_COLUMNS)
        rtt_cols = _find_all_columns(reader.fieldnames, RTT_COLUMNS)
        dropout_col = _find_column(reader.fieldnames, DROPOUT_COUNT_COLUMNS)
        state_col = _find_column(reader.fieldnames, THREAD_STATE_COLUMNS)
        ping_ok_col = _find_column(reader.fieldnames, PING_OK_COLUMNS)
        ping_loss_col = _find_column(reader.fieldnames, PING_LOSS_COLUMNS)
        rx_err_fcs_col = _find_column(reader.fieldnames, RX_ERR_FCS_COLUMNS)
        rx_err_sec_col = _find_column(reader.fieldnames, RX_ERR_SEC_COLUMNS)
        tx_err_cca_pct_col = _find_column(reader.fieldnames, TX_ERR_CCA_PCT_COLUMNS)
        otbr_restarts_col = _find_column(reader.fieldnames, OTBR_RESTART_COUNT_COLUMNS)
        spinel_timeouts_col = _find_column(reader.fieldnames, SPINEL_TIMEOUT_COLUMNS)
        mac_ack_rate_pct_col = _find_column(reader.fieldnames, MAC_ACK_RATE_PCT_COLUMNS)

        timestamps: List[float] = []
        rss_pairs: List[Tuple[float, float]] = []
        fd_values: List[int] = []
        rtt_values: List[float] = []
        explicit_dropouts: List[int] = []
        rx_err_fcs_values: List[int] = []
        rx_err_sec_values: List[int] = []
        tx_err_cca_pct_values: List[float] = []
        otbr_restarts_values: List[int] = []
        spinel_timeouts_values: List[int] = []
        mac_ack_rate_pct_values: List[float] = []
        unhealthy_state_rows = 0
        ping_fail_rows = 0
        negative_rtt_failures = 0
        sample_count = 0

        for row_idx, row in enumerate(reader, start=2):
            surplus = row.pop(None, None)
            has_named_value = any(
                (v or "").strip() for v in row.values() if isinstance(v, str)
            )
            has_surplus_value = bool(
                surplus and any((item or "").strip() for item in surplus)
            )
            if not has_named_value and not has_surplus_value:
                continue
            sample_count += 1
            if surplus is not None:
                reasons.append(
                    f"Row {row_idx}: {len(surplus)} surplus CSV column(s) beyond header ({surplus!r})"
                )
            missing_cols = [k for k, v in row.items() if v is None]
            if missing_cols:
                reasons.append(
                    f"Row {row_idx}: truncated CSV row missing {len(missing_cols)} column(s) ({', '.join(missing_cols)})"
                )

            ts_val: Optional[float] = None
            if time_col is not None:
                try:
                    ts_val = _parse_timestamp_seconds(row.get(time_col, "") or "")
                    timestamps.append(ts_val)
                except ValueError:
                    reasons.append(f"Row {row_idx}: unparseable timestamp {row.get(time_col)!r}")

            if rss_col is not None:
                rss_raw = row.get(rss_col)
                rss_val = _parse_optional_float(rss_raw)
                if _is_malformed_numeric(rss_raw, rss_val):
                    reasons.append(f"Row {row_idx}: malformed numeric value {rss_raw!r} in `{rss_col}`")
                elif rss_val is not None and ts_val is not None:
                    rss_pairs.append((ts_val, rss_val))

            if fd_col is not None:
                fd_raw = row.get(fd_col)
                fd_val = _parse_optional_int(fd_raw)
                if _is_malformed_numeric(fd_raw, fd_val):
                    reasons.append(f"Row {row_idx}: malformed numeric value {fd_raw!r} in `{fd_col}`")
                elif fd_val is not None:
                    fd_values.append(fd_val)

            for rtt_col in rtt_cols:
                rtt_raw = row.get(rtt_col)
                rtt_val = _parse_optional_float(rtt_raw)
                if _is_malformed_numeric(rtt_raw, rtt_val):
                    reasons.append(f"Row {row_idx}: malformed numeric value {rtt_raw!r} in `{rtt_col}`")
                elif rtt_val is not None:
                    if rtt_val < 0.0:
                        negative_rtt_failures += 1
                    else:
                        rtt_values.append(rtt_val)

            if dropout_col is not None:
                d_raw = row.get(dropout_col)
                d_val = _parse_optional_int(d_raw)
                if _is_malformed_numeric(d_raw, d_val):
                    reasons.append(f"Row {row_idx}: malformed numeric value {d_raw!r} in `{dropout_col}`")
                elif d_val is not None:
                    if d_val < 0:
                        reasons.append(f"Row {row_idx}: negative dropout count {d_val} in `{dropout_col}`")
                    else:
                        explicit_dropouts.append(d_val)

            if state_col is not None:
                state_raw = (row.get(state_col) or "").strip().lower()
                if state_raw not in HEALTHY_THREAD_STATES:
                    unhealthy_state_rows += 1

            row_ping_failed = False
            if ping_ok_col is not None:
                ok_raw = (row.get(ping_ok_col) or "").strip().lower()
                if ok_raw not in HEALTHY_PING_OK_VALUES:
                    row_ping_failed = True

            if ping_loss_col is not None:
                loss_raw = row.get(ping_loss_col)
                loss_val = _parse_optional_float(loss_raw)
                if _is_malformed_numeric(loss_raw, loss_val):
                    reasons.append(f"Row {row_idx}: malformed numeric value {loss_raw!r} in `{ping_loss_col}`")
                elif loss_val is not None and loss_val > 0.0:
                    row_ping_failed = True

            if row_ping_failed:
                ping_fail_rows += 1

            if rx_err_fcs_col is not None:
                fcs_raw = row.get(rx_err_fcs_col)
                fcs_val = _parse_optional_int(fcs_raw)
                if _is_malformed_numeric(fcs_raw, fcs_val):
                    reasons.append(
                        f"Row {row_idx}: malformed numeric value {fcs_raw!r} in `{rx_err_fcs_col}`"
                    )
                elif fcs_val is not None:
                    if fcs_val < 0:
                        reasons.append(
                            f"Row {row_idx}: negative FCS error count {fcs_val} in `{rx_err_fcs_col}`"
                        )
                    else:
                        rx_err_fcs_values.append(fcs_val)

            if rx_err_sec_col is not None:
                sec_raw = row.get(rx_err_sec_col)
                sec_val = _parse_optional_int(sec_raw)
                if _is_malformed_numeric(sec_raw, sec_val):
                    reasons.append(
                        f"Row {row_idx}: malformed numeric value {sec_raw!r} in `{rx_err_sec_col}`"
                    )
                elif sec_val is not None:
                    if sec_val < 0:
                        reasons.append(
                            f"Row {row_idx}: negative security error count {sec_val} in `{rx_err_sec_col}`"
                        )
                    else:
                        rx_err_sec_values.append(sec_val)

            if tx_err_cca_pct_col is not None:
                cca_raw = row.get(tx_err_cca_pct_col)
                cca_val = _parse_optional_float(cca_raw)
                if _is_malformed_numeric(cca_raw, cca_val):
                    reasons.append(
                        f"Row {row_idx}: malformed numeric value {cca_raw!r} in `{tx_err_cca_pct_col}`"
                    )
                elif cca_val is not None:
                    if cca_val < 0.0 or cca_val > 100.0:
                        reasons.append(
                            f"Row {row_idx}: out-of-range CCA error percentage {cca_val} in `{tx_err_cca_pct_col}`"
                        )
                    else:
                        tx_err_cca_pct_values.append(cca_val)

            if otbr_restarts_col is not None:
                rst_raw = row.get(otbr_restarts_col)
                rst_val = _parse_optional_int(rst_raw)
                if _is_malformed_numeric(rst_raw, rst_val):
                    reasons.append(
                        f"Row {row_idx}: malformed numeric value {rst_raw!r} in `{otbr_restarts_col}`"
                    )
                elif rst_val is not None:
                    if rst_val < 0:
                        reasons.append(
                            f"Row {row_idx}: negative OTBR restart count {rst_val} in `{otbr_restarts_col}`"
                        )
                    else:
                        otbr_restarts_values.append(rst_val)

            if spinel_timeouts_col is not None:
                sp_raw = row.get(spinel_timeouts_col)
                sp_val = _parse_optional_int(sp_raw)
                if _is_malformed_numeric(sp_raw, sp_val):
                    reasons.append(
                        f"Row {row_idx}: malformed numeric value {sp_raw!r} in `{spinel_timeouts_col}`"
                    )
                elif sp_val is not None:
                    if sp_val < 0:
                        reasons.append(
                            f"Row {row_idx}: negative Spinel/RCP timeout count {sp_val} in `{spinel_timeouts_col}`"
                        )
                    else:
                        spinel_timeouts_values.append(sp_val)

            if mac_ack_rate_pct_col is not None:
                ack_raw = row.get(mac_ack_rate_pct_col)
                ack_val = _parse_optional_float(ack_raw)
                if _is_malformed_numeric(ack_raw, ack_val):
                    reasons.append(
                        f"Row {row_idx}: malformed numeric value {ack_raw!r} in `{mac_ack_rate_pct_col}`"
                    )
                elif ack_val is not None:
                    if ack_val < 0.0 or ack_val > 100.0:
                        reasons.append(
                            f"Row {row_idx}: out-of-range MAC ACK rate percentage {ack_val} in `{mac_ack_rate_pct_col}`"
                        )
                    else:
                        mac_ack_rate_pct_values.append(ack_val)

    if sample_count < 2:
        reasons.append(f"Insufficient samples ({sample_count}; at least 2 required)")

    if time_col is None:
        reasons.append(f"Missing timestamp column (expected one of {', '.join(TIME_COLUMNS)})")

    duration_seconds = (max(timestamps) - min(timestamps)) if len(timestamps) >= 2 else 0.0
    duration_hours = duration_seconds / 3600.0
    if len(timestamps) >= 2 and duration_seconds <= 0.0:
        reasons.append("Zero or non-increasing duration across timestamps")
    if len(timestamps) >= 2 and any(
        timestamps[i] > timestamps[i + 1] for i in range(len(timestamps) - 1)
    ):
        reasons.append("Non-monotonic/decreasing timestamps detected")
    duration_pass = duration_seconds > 0.0 and (
        thresholds.min_duration_s <= 0.0 or duration_seconds >= thresholds.min_duration_s
    )
    if thresholds.min_duration_s > 0.0 and duration_seconds < thresholds.min_duration_s:
        reasons.append(
            f"Duration {duration_seconds:.1f} s < minimum required {thresholds.min_duration_s:.1f} s"
        )

    # 1. Thread dropouts
    dropout_details: List[str] = []
    explicit_count = 0
    if explicit_dropouts:
        is_monotonic = all(
            explicit_dropouts[i] <= explicit_dropouts[i + 1]
            for i in range(len(explicit_dropouts) - 1)
        )
        if is_monotonic:
            explicit_count = explicit_dropouts[-1]
        else:
            explicit_count = sum(v for v in explicit_dropouts if v > 0)
        dropout_details.append(f"column `{dropout_col}`={explicit_count}")
    if state_col is not None:
        dropout_details.append(f"unhealthy `{state_col}` rows={unhealthy_state_rows}")
    if ping_ok_col is not None or ping_loss_col is not None:
        dropout_details.append(f"failed ping rows={ping_fail_rows}")
    if negative_rtt_failures > 0:
        dropout_details.append(f"negative RTT ping failures={negative_rtt_failures}")

    if not dropout_details:
        thread_dropouts = 0
        dropouts_pass = False
        reasons.append(
            "Missing Thread health/dropout column (expected thread_dropouts, thread_state, ping_ok, or ping_loss_pct)"
        )
    else:
        thread_dropouts = max(explicit_count, unhealthy_state_rows, ping_fail_rows + negative_rtt_failures)
        dropouts_pass = thread_dropouts <= thresholds.max_dropouts
        if not dropouts_pass:
            reasons.append(
                f"Thread dropouts {thread_dropouts} > {thresholds.max_dropouts} ({', '.join(dropout_details)})"
            )

    # 2. VmRSS slope (KB/hr)
    rss_start: Optional[float] = None
    rss_end: Optional[float] = None
    rss_min: Optional[float] = None
    rss_max: Optional[float] = None
    rss_slope: Optional[float] = None
    if len(rss_pairs) >= 2:
        t0 = rss_pairs[0][0]
        xs_hours = [(t - t0) / 3600.0 for t, _ in rss_pairs]
        ys_kb = [r for _, r in rss_pairs]
        rss_start = ys_kb[0]
        rss_end = ys_kb[-1]
        rss_min = min(ys_kb)
        rss_max = max(ys_kb)
        rss_slope = _ols_slope(xs_hours, ys_kb)
    if rss_slope is None:
        rss_pass = False
        reasons.append("Unable to compute VmRSS slope (missing column or < 2 timed samples)")
    else:
        rss_pass = rss_slope < thresholds.max_rss_slope_kb_per_hr
        if not rss_pass:
            reasons.append(
                f"VmRSS slope {rss_slope:.2f} KB/hr >= {thresholds.max_rss_slope_kb_per_hr:.2f} KB/hr"
            )

    # 3. FD delta
    fd_start: Optional[int] = None
    fd_end: Optional[int] = None
    fd_peak: Optional[int] = None
    fd_delta: Optional[int] = None
    if len(fd_values) >= 2:
        fd_start = fd_values[0]
        fd_end = fd_values[-1]
        fd_peak = max(fd_values)
        fd_delta = fd_end - fd_start
    if fd_delta is None:
        fd_pass = False
        reasons.append("Unable to compute FD delta (missing column or < 2 samples)")
    else:
        fd_pass = fd_delta <= thresholds.max_fd_delta
        if not fd_pass:
            reasons.append(f"FD delta {fd_delta:+d} > +{thresholds.max_fd_delta}")

    # 4. p99 RTT (ms)
    rtt_min = min(rtt_values) if rtt_values else None
    rtt_p50 = _percentile(rtt_values, 50.0)
    rtt_p95 = _percentile(rtt_values, 95.0)
    all_p99_cols = bool(rtt_cols) and all("p99" in col.lower() for col in rtt_cols)
    rtt_p99 = (
        max(rtt_values)
        if (all_p99_cols and rtt_values)
        else _percentile(rtt_values, 99.0)
    )
    rtt_max = max(rtt_values) if rtt_values else None
    if rtt_p99 is None:
        rtt_pass = False
        reasons.append("Unable to compute p99 RTT (missing column or no valid RTT samples)")
    else:
        rtt_pass = rtt_p99 < thresholds.max_p99_rtt_ms
        if not rtt_pass:
            reasons.append(f"p99 RTT {rtt_p99:.2f} ms >= {thresholds.max_p99_rtt_ms:.2f} ms")

    # 5. Optional hardware-telemetry gates (evaluated only when columns are present)
    rx_err_fcs: Optional[int] = None
    rx_err_fcs_pass = True
    if rx_err_fcs_col is not None and rx_err_fcs_values:
        is_mono_fcs = all(
            rx_err_fcs_values[i] <= rx_err_fcs_values[i + 1]
            for i in range(len(rx_err_fcs_values) - 1)
        )
        rx_err_fcs = rx_err_fcs_values[-1] if is_mono_fcs else sum(rx_err_fcs_values)
        rx_err_fcs_pass = rx_err_fcs <= thresholds.max_rx_err_fcs
        if not rx_err_fcs_pass:
            reasons.append(
                f"Hardware RX FCS errors {rx_err_fcs} > {thresholds.max_rx_err_fcs} (`{rx_err_fcs_col}`)"
            )

    rx_err_sec: Optional[int] = None
    rx_err_sec_pass = True
    if rx_err_sec_col is not None and rx_err_sec_values:
        is_mono_sec = all(
            rx_err_sec_values[i] <= rx_err_sec_values[i + 1]
            for i in range(len(rx_err_sec_values) - 1)
        )
        rx_err_sec = rx_err_sec_values[-1] if is_mono_sec else sum(rx_err_sec_values)
        rx_err_sec_pass = rx_err_sec <= thresholds.max_rx_err_sec
        if not rx_err_sec_pass:
            reasons.append(
                f"Hardware RX security errors {rx_err_sec} > {thresholds.max_rx_err_sec} (`{rx_err_sec_col}`)"
            )

    tx_err_cca_pct: Optional[float] = None
    tx_err_cca_pct_pass = True
    if tx_err_cca_pct_col is not None and tx_err_cca_pct_values:
        tx_err_cca_pct = max(tx_err_cca_pct_values)
        tx_err_cca_pct_pass = tx_err_cca_pct < thresholds.max_tx_err_cca_pct
        if not tx_err_cca_pct_pass:
            reasons.append(
                f"Hardware TX CCA error rate {tx_err_cca_pct:.2f}% >= {thresholds.max_tx_err_cca_pct:.2f}% (`{tx_err_cca_pct_col}`)"
            )

    # 6. Optional OTBR post-update safety gates (evaluated when columns are present)
    otbr_restarts: Optional[int] = None
    otbr_restarts_pass = True
    if otbr_restarts_col is not None and otbr_restarts_values:
        is_mono_rst = all(
            otbr_restarts_values[i] <= otbr_restarts_values[i + 1]
            for i in range(len(otbr_restarts_values) - 1)
        )
        otbr_restarts = otbr_restarts_values[-1] if is_mono_rst else sum(otbr_restarts_values)
        otbr_restarts_pass = otbr_restarts <= thresholds.max_otbr_restarts
        if not otbr_restarts_pass:
            reasons.append(
                f"OTBR container restarts {otbr_restarts} > {thresholds.max_otbr_restarts} (`{otbr_restarts_col}`)"
            )

    spinel_timeouts: Optional[int] = None
    spinel_timeouts_pass = True
    if spinel_timeouts_col is not None and spinel_timeouts_values:
        is_mono_sp = all(
            spinel_timeouts_values[i] <= spinel_timeouts_values[i + 1]
            for i in range(len(spinel_timeouts_values) - 1)
        )
        spinel_timeouts = spinel_timeouts_values[-1] if is_mono_sp else sum(spinel_timeouts_values)
        spinel_timeouts_pass = spinel_timeouts <= thresholds.max_spinel_timeouts
        if not spinel_timeouts_pass:
            reasons.append(
                f"Spinel/RCP timeouts {spinel_timeouts} > {thresholds.max_spinel_timeouts} (`{spinel_timeouts_col}`)"
            )

    mac_ack_rate_pct: Optional[float] = None
    mac_ack_rate_pass = True
    if mac_ack_rate_pct_col is not None and mac_ack_rate_pct_values:
        mac_ack_rate_pct = min(mac_ack_rate_pct_values)
        mac_ack_rate_pass = mac_ack_rate_pct >= thresholds.min_mac_ack_rate_pct
        if not mac_ack_rate_pass:
            reasons.append(
                f"MAC ACK rate {mac_ack_rate_pct:.2f}% < {thresholds.min_mac_ack_rate_pct:.2f}% (`{mac_ack_rate_pct_col}`)"
            )

    go = (
        sample_count >= 2
        and duration_pass
        and dropouts_pass
        and rss_pass
        and fd_pass
        and rtt_pass
        and rx_err_fcs_pass
        and rx_err_sec_pass
        and tx_err_cca_pct_pass
        and otbr_restarts_pass
        and spinel_timeouts_pass
        and mac_ack_rate_pass
        and not reasons
    )

    return EvaluationResult(
        source_path=str(csv_path),
        sample_count=sample_count,
        duration_seconds=duration_seconds,
        duration_hours=duration_hours,
        duration_pass=duration_pass,
        thread_dropouts=thread_dropouts,
        dropout_details=dropout_details,
        dropouts_pass=dropouts_pass,
        rss_start_kb=rss_start,
        rss_end_kb=rss_end,
        rss_min_kb=rss_min,
        rss_max_kb=rss_max,
        rss_slope_kb_per_hr=rss_slope,
        rss_pass=rss_pass,
        fd_start=fd_start,
        fd_end=fd_end,
        fd_peak=fd_peak,
        fd_delta=fd_delta,
        fd_pass=fd_pass,
        rtt_count=len(rtt_values),
        rtt_min_ms=rtt_min,
        rtt_p50_ms=rtt_p50,
        rtt_p95_ms=rtt_p95,
        rtt_p99_ms=rtt_p99,
        rtt_max_ms=rtt_max,
        rtt_pass=rtt_pass,
        go=go,
        reasons=reasons,
        rx_err_fcs=rx_err_fcs,
        rx_err_fcs_pass=rx_err_fcs_pass,
        rx_err_sec=rx_err_sec,
        rx_err_sec_pass=rx_err_sec_pass,
        tx_err_cca_pct=tx_err_cca_pct,
        tx_err_cca_pct_pass=tx_err_cca_pct_pass,
        otbr_restarts=otbr_restarts,
        otbr_restarts_pass=otbr_restarts_pass,
        spinel_timeouts=spinel_timeouts,
        spinel_timeouts_pass=spinel_timeouts_pass,
        mac_ack_rate_pct=mac_ack_rate_pct,
        mac_ack_rate_pass=mac_ack_rate_pass,
    )


def format_markdown_report(result: EvaluationResult, thresholds: Thresholds = Thresholds()) -> str:
    """Render a clear GitHub-Flavored Markdown Go/No-Go report."""
    verdict = "GO" if result.go else "NO-GO"
    badge = "PASS" if result.go else "FAIL"

    def _status(ok: bool) -> str:
        return "PASS" if ok else "FAIL"

    rss_str = (
        f"{result.rss_slope_kb_per_hr:.2f} KB/hr"
        if result.rss_slope_kb_per_hr is not None
        else "N/A"
    )
    fd_str = f"{result.fd_delta:+d}" if result.fd_delta is not None else "N/A"
    rtt_str = f"{result.rtt_p99_ms:.2f} ms" if result.rtt_p99_ms is not None else "N/A"

    lines = [
        f"# ZBT-2 Tier 3 Canary Report: {verdict} ({badge})",
        "",
        f"- **Input CSV:** `{result.source_path}`",
        f"- **Samples:** `{result.sample_count}`",
        f"- **Duration:** `{result.duration_hours:.3f} hr` (`{result.duration_seconds:.1f} s`)",
        "",
        "## Go/No-Go Thresholds",
        "",
        "| Gate | Observed | Threshold | Status |",
        "| --- | --- | --- | --- |",
        f"| Thread dropouts | `{result.thread_dropouts}` | `<= {thresholds.max_dropouts}` | **{_status(result.dropouts_pass)}** |",
        f"| VmRSS slope | `{rss_str}` | `< {thresholds.max_rss_slope_kb_per_hr:.1f} KB/hr` | **{_status(result.rss_pass)}** |",
        f"| Open FD delta | `{fd_str}` | `<= {thresholds.max_fd_delta}` | **{_status(result.fd_pass)}** |",
        f"| p99 RTT | `{rtt_str}` | `< {thresholds.max_p99_rtt_ms:.1f} ms` | **{_status(result.rtt_pass)}** |",
    ]
    if thresholds.min_duration_s > 0.0:
        lines.append(
            f"| Min duration | `{result.duration_seconds:.1f} s` | `>= {thresholds.min_duration_s:.1f} s` | **{_status(result.duration_pass)}** |"
        )
    if result.rx_err_fcs is not None:
        lines.append(
            f"| HW RX FCS errors | `{result.rx_err_fcs}` | `<= {thresholds.max_rx_err_fcs}` | **{_status(result.rx_err_fcs_pass)}** |"
        )
    if result.rx_err_sec is not None:
        lines.append(
            f"| HW RX security errors | `{result.rx_err_sec}` | `<= {thresholds.max_rx_err_sec}` | **{_status(result.rx_err_sec_pass)}** |"
        )
    if result.tx_err_cca_pct is not None:
        lines.append(
            f"| HW TX CCA error % | `{result.tx_err_cca_pct:.2f}%` | `< {thresholds.max_tx_err_cca_pct:.1f}%` | **{_status(result.tx_err_cca_pct_pass)}** |"
        )
    if result.otbr_restarts is not None:
        lines.append(
            f"| OTBR container restarts | `{result.otbr_restarts}` | `<= {thresholds.max_otbr_restarts}` | **{_status(result.otbr_restarts_pass)}** |"
        )
    if result.spinel_timeouts is not None:
        lines.append(
            f"| Spinel/RCP timeouts | `{result.spinel_timeouts}` | `<= {thresholds.max_spinel_timeouts}` | **{_status(result.spinel_timeouts_pass)}** |"
        )
    if result.mac_ack_rate_pct is not None:
        lines.append(
            f"| MAC ACK rate | `{result.mac_ack_rate_pct:.2f}%` | `>= {thresholds.min_mac_ack_rate_pct:.1f}%` | **{_status(result.mac_ack_rate_pass)}** |"
        )
    lines.extend([
        "",
        "## Telemetry Summary",
        "",
    ])

    if result.dropout_details:
        lines.append(f"- **Thread health:** {', '.join(result.dropout_details)}")
    if result.rss_start_kb is not None:
        lines.append(
            f"- **VmRSS (KB):** start={result.rss_start_kb:.1f}, end={result.rss_end_kb:.1f}, "
            f"min={result.rss_min_kb:.1f}, max={result.rss_max_kb:.1f}"
        )
    if result.fd_start is not None:
        lines.append(
            f"- **Open FDs:** start={result.fd_start}, end={result.fd_end}, "
            f"peak={result.fd_peak}, delta={result.fd_delta:+d}"
        )
    if result.rtt_p99_ms is not None:
        lines.append(
            f"- **RTT (ms, n={result.rtt_count}):** min={result.rtt_min_ms:.2f}, "
            f"p50={result.rtt_p50_ms:.2f}, p95={result.rtt_p95_ms:.2f}, "
            f"p99={result.rtt_p99_ms:.2f}, max={result.rtt_max_ms:.2f}"
        )

    if result.reasons:
        lines.extend(["", "## Blocking Reasons", ""])
        for reason in result.reasons:
            lines.append(f"- {reason}")

    lines.append("")
    return "\n".join(lines)


def _write_csv(path: pathlib.Path, header: Sequence[str], rows: Sequence[Sequence[object]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


def parse_ot_mac_counters(raw: str) -> Dict[str, int]:
    """Parse ``ot-ctl counters mac`` output into a mapping of counter name -> int."""
    counters: Dict[str, int] = {}
    for line in raw.splitlines():
        match = re.match(r"^\s*([A-Za-z0-9_]+)\s*:\s*(-?\d+)\s*$", line)
        if match:
            counters[match.group(1)] = int(match.group(2))
    return counters


def count_spinel_rcp_timeouts(log_text: str, max_samples: int = 5) -> Tuple[int, List[str]]:
    """Count Spinel/RCP timeout & failure lines in ``otbr-agent`` logs."""
    count = 0
    samples: List[str] = []
    for raw_line in log_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if SPINEL_RCP_TIMEOUT_RE.search(line):
            count += 1
            if len(samples) < max_samples:
                samples.append(line)
    return count, samples


def evaluate_otbr_snapshot(
    snapshot: OtbrSnapshot,
    thresholds: Thresholds = Thresholds(),
    allow_child: bool = False,
) -> OtbrCheckResult:
    """Evaluate a live OTBR post-update snapshot against Go/No-Go safety gates."""
    reasons: List[str] = list(snapshot.collection_errors)

    # 1. OTBR container health (running and RestartCount == 0)
    container_pass = (
        snapshot.container_running
        and snapshot.container_status.strip().lower() == "running"
        and snapshot.restart_count <= thresholds.max_otbr_restarts
    )
    if not snapshot.container_running or snapshot.container_status.strip().lower() != "running":
        reasons.append(
            f"OTBR container not running (running={snapshot.container_running}, status={snapshot.container_status!r})"
        )
    if snapshot.restart_count > thresholds.max_otbr_restarts:
        reasons.append(
            f"OTBR container RestartCount {snapshot.restart_count} > {thresholds.max_otbr_restarts}"
        )

    # 2. Thread state (router/leader by default; never detached/disabled)
    allowed_states = HEALTHY_THREAD_STATES if allow_child else HEALTHY_OTBR_THREAD_STATES
    state_norm = snapshot.thread_state.strip().lower()
    state_pass = state_norm in allowed_states
    if not state_pass:
        expected = "/".join(sorted(allowed_states))
        reasons.append(
            f"Thread state {snapshot.thread_state!r} is unhealthy (expected {expected})"
        )

    # 3. Spinel/RCP timeout count == 0
    spinel_pass = snapshot.spinel_timeouts <= thresholds.max_spinel_timeouts
    if not spinel_pass:
        reasons.append(
            f"Spinel/RCP timeout count {snapshot.spinel_timeouts} > {thresholds.max_spinel_timeouts}"
        )

    # 4. MAC ACK rate >= 99.0%
    mac_ack_rate_pct: Optional[float] = None
    mac_ack_pass = False
    req = snapshot.mac_tx_ack_requested
    acked = snapshot.mac_tx_acked
    if req is None or acked is None:
        reasons.append("Missing MAC counters (TxAckRequested / TxAcked)")
    elif req <= 0:
        reasons.append(f"No ACK-requested MAC frames observed (TxAckRequested={req})")
    elif acked < 0 or acked > req:
        reasons.append(f"Invalid MAC ACK counters (TxAcked={acked}, TxAckRequested={req})")
    else:
        mac_ack_rate_pct = (100.0 * acked) / req
        mac_ack_pass = mac_ack_rate_pct >= thresholds.min_mac_ack_rate_pct
        if not mac_ack_pass:
            reasons.append(
                f"MAC ACK rate {mac_ack_rate_pct:.2f}% ({acked}/{req}) < {thresholds.min_mac_ack_rate_pct:.2f}%"
            )

    go = container_pass and state_pass and spinel_pass and mac_ack_pass and not reasons
    return OtbrCheckResult(
        snapshot=snapshot,
        container_pass=container_pass,
        state_pass=state_pass,
        spinel_pass=spinel_pass,
        mac_ack_rate_pct=mac_ack_rate_pct,
        mac_ack_pass=mac_ack_pass,
        go=go,
        reasons=reasons,
    )


SAFE_DOCKER_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
SAFE_LOG_SINCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:+-]*$")


def _validate_docker_arg(name: str, value: str) -> None:
    if not SAFE_DOCKER_ARG_RE.fullmatch(value):
        raise ValueError(
            f"invalid {name} {value!r}: must match {SAFE_DOCKER_ARG_RE.pattern}"
        )


def _validate_log_since(value: str) -> None:
    if not SAFE_LOG_SINCE_RE.fullmatch(value):
        raise ValueError(
            f"invalid --log-since {value!r}: must match {SAFE_LOG_SINCE_RE.pattern}"
        )


def _validate_ssh_target(ssh_target: str) -> None:
    if (
        not ssh_target
        or ssh_target.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ssh_target)
    ):
        raise ValueError(
            f"invalid --ssh target {ssh_target!r}: must be non-empty, must not start with '-', and must not contain whitespace or control characters"
        )


def _run_docker_cmd(
    docker_args: Sequence[str],
    ssh_target: Optional[str],
    use_sudo: bool,
    timeout_s: float,
) -> Tuple[int, str, str]:
    prefix = ["sudo", "docker"] if use_sudo else ["docker"]
    full_docker_cmd = prefix + list(docker_args)
    if ssh_target is not None:
        _validate_ssh_target(ssh_target)
        remote_cmd = " ".join(shlex.quote(tok) for tok in full_docker_cmd)
        argv = ["ssh", "--", ssh_target, remote_cmd]
    else:
        argv = full_docker_cmd
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout_s:.1f}s: {' '.join(argv)}"
    except FileNotFoundError:
        return 127, "", f"'{argv[0]}' not found on PATH - install {argv[0]} and retry"
    except OSError as exc:
        return 127, "", f"failed to execute {' '.join(argv)}: {exc}"


def collect_live_otbr_snapshot(
    container: str = DEFAULT_OTBR_CONTAINER,
    ssh_target: Optional[str] = None,
    use_sudo: bool = False,
    log_since: Optional[str] = None,
    timeout_s: float = DEFAULT_CMD_TIMEOUT_S,
) -> OtbrSnapshot:
    """Query a live OTBR Docker container (locally or over SSH) for post-update health."""
    _validate_docker_arg("--otbr-container", container)
    if log_since is not None:
        _validate_log_since(log_since)
    if ssh_target is not None:
        _validate_ssh_target(ssh_target)
    target = f"{ssh_target}:{container}" if ssh_target else f"local:{container}"
    errors: List[str] = []

    container_running = False
    container_status = "unknown"
    restart_count = -1

    rc, out, err = _run_docker_cmd(["inspect", container], ssh_target, use_sudo, timeout_s)
    if rc != 0:
        errors.append(f"docker inspect {container} failed (rc={rc}): {err.strip() or out.strip()}")
    else:
        try:
            payload = json.loads(out)
            if isinstance(payload, list) and payload:
                info = payload[0]
                state_obj = info.get("State") or {}
                container_running = bool(state_obj.get("Running", False))
                container_status = str(state_obj.get("Status", "unknown"))
                restart_count = int(info.get("RestartCount", 0))
            else:
                errors.append(f"docker inspect {container} returned empty JSON payload")
        except (ValueError, TypeError, KeyError) as exc:
            errors.append(f"failed to parse docker inspect JSON: {exc}")

    thread_state = "unknown"
    rc_st, out_st, err_st = _run_docker_cmd(
        ["exec", container, "ot-ctl", "state"], ssh_target, use_sudo, timeout_s
    )
    if rc_st != 0:
        errors.append(f"ot-ctl state failed (rc={rc_st}): {err_st.strip() or out_st.strip()}")
    else:
        first_line = next((ln.strip() for ln in out_st.splitlines() if ln.strip()), "")
        thread_state = first_line or "unknown"

    mac_tx_ack_requested: Optional[int] = None
    mac_tx_acked: Optional[int] = None
    mac_rx_err_fcs: Optional[int] = None
    mac_rx_err_sec: Optional[int] = None
    mac_tx_err_cca: Optional[int] = None
    mac_tx_total: Optional[int] = None
    rc_mac, out_mac, err_mac = _run_docker_cmd(
        ["exec", container, "ot-ctl", "counters", "mac"], ssh_target, use_sudo, timeout_s
    )
    if rc_mac != 0:
        errors.append(
            f"ot-ctl counters mac failed (rc={rc_mac}): {err_mac.strip() or out_mac.strip()}"
        )
    else:
        counters = parse_ot_mac_counters(out_mac)
        mac_tx_ack_requested = counters.get("TxAckRequested")
        mac_tx_acked = counters.get("TxAcked")
        mac_rx_err_fcs = counters.get("RxErrFcs")
        mac_rx_err_sec = counters.get("RxErrSec")
        mac_tx_err_cca = counters.get("TxErrCca")
        mac_tx_total = counters.get("TxTotal")

    log_args = ["logs"]
    if log_since:
        log_args.extend(["--since", log_since])
    log_args.append(container)
    spinel_timeouts = 0
    spinel_samples: List[str] = []
    rc_log, out_log, err_log = _run_docker_cmd(log_args, ssh_target, use_sudo, timeout_s)
    if rc_log != 0:
        errors.append(f"docker logs {container} failed (rc={rc_log}): {err_log.strip() or out_log.strip()}")
    else:
        combined_logs = out_log + ("\n" + err_log if err_log else "")
        spinel_timeouts, spinel_samples = count_spinel_rcp_timeouts(combined_logs)

    return OtbrSnapshot(
        target=target,
        container_running=container_running,
        container_status=container_status,
        restart_count=restart_count if restart_count >= 0 else 0,
        thread_state=thread_state,
        spinel_timeouts=spinel_timeouts,
        spinel_timeout_samples=spinel_samples,
        mac_tx_ack_requested=mac_tx_ack_requested,
        mac_tx_acked=mac_tx_acked,
        mac_rx_err_fcs=mac_rx_err_fcs,
        mac_rx_err_sec=mac_rx_err_sec,
        mac_tx_err_cca=mac_tx_err_cca,
        mac_tx_total=mac_tx_total,
        collection_errors=errors,
    )


def format_otbr_markdown_report(
    result: OtbrCheckResult,
    thresholds: Thresholds = Thresholds(),
    allow_child: bool = False,
) -> str:
    """Render a crisp GitHub-Flavored Markdown PASS/FAIL report for live OTBR checks."""
    verdict = "GO" if result.go else "NO-GO"
    badge = "PASS" if result.go else "FAIL"
    snap = result.snapshot

    def _status(ok: bool) -> str:
        return "PASS" if ok else "FAIL"

    expected_states = "leader/router/child" if allow_child else "leader/router"
    ack_str = (
        f"{result.mac_ack_rate_pct:.2f}% ({snap.mac_tx_acked}/{snap.mac_tx_ack_requested})"
        if result.mac_ack_rate_pct is not None
        else "N/A"
    )
    container_obs = f"{snap.container_status}, RestartCount={snap.restart_count}"

    lines = [
        f"# ZBT-2 OTBR Post-Update Canary Report: {verdict} ({badge})",
        "",
        f"- **Target:** `{snap.target}`",
        "",
        "## OTBR Post-Update Safety Gates",
        "",
        "| Gate | Observed | Threshold | Status |",
        "| --- | --- | --- | --- |",
        f"| OTBR container health | `{container_obs}` | `running, RestartCount <= {thresholds.max_otbr_restarts}` | **{_status(result.container_pass)}** |",
        f"| Thread state | `{snap.thread_state}` | `{expected_states}` | **{_status(result.state_pass)}** |",
        f"| Spinel/RCP timeouts | `{snap.spinel_timeouts}` | `<= {thresholds.max_spinel_timeouts}` | **{_status(result.spinel_pass)}** |",
        f"| MAC ACK rate | `{ack_str}` | `>= {thresholds.min_mac_ack_rate_pct:.1f}%` | **{_status(result.mac_ack_pass)}** |",
        "",
        "## Telemetry Summary",
        "",
    ]

    if snap.mac_tx_total is not None:
        cca_part = (
            f", TxErrCca={snap.mac_tx_err_cca}" if snap.mac_tx_err_cca is not None else ""
        )
        fcs_part = (
            f", RxErrFcs={snap.mac_rx_err_fcs}" if snap.mac_rx_err_fcs is not None else ""
        )
        sec_part = (
            f", RxErrSec={snap.mac_rx_err_sec}" if snap.mac_rx_err_sec is not None else ""
        )
        lines.append(f"- **MAC counters:** TxTotal={snap.mac_tx_total}{cca_part}{fcs_part}{sec_part}")

    if snap.spinel_timeout_samples:
        lines.append("- **Sample Spinel/RCP timeout log lines:**")
        for sample in snap.spinel_timeout_samples:
            lines.append(f"  - `{sample}`")

    if result.reasons:
        lines.extend(["", "## Blocking Reasons", ""])
        for reason in result.reasons:
            lines.append(f"- {reason}")

    lines.append("")
    return "\n".join(lines)


_BRIDGE_COUNTER_KEYS = (
    "rx_frames",
    "tx_frames",
    "fcs_drops",
    "cca_fail",
    "tx_aborted",
    "acks_dropped",
    "eusart_rxof",
    "rx_fifo_ovf",
    "uart_tx_drops",
    "uart_rx_ovf",
    "uart_frame_err",
    "usb_tx_drops_if00",
    "usb_tx_drops_if02",
    "nvs_writes",
)


def _normalize_bridge_dict(raw: Dict[str, object], parse_errors: List[str]) -> Dict[str, object]:
    """Flatten a single JSON telemetry dict (handles zbt2_flash status --json nesting)."""
    nested = raw.get("telemetry")
    if isinstance(nested, dict):
        merged: Dict[str, object] = dict(nested)
        for key in ("variant", "p99_rtt_ms", "rtt_p99_ms"):
            if key not in merged and key in raw:
                merged[key] = raw[key]
        src = merged
    else:
        src = dict(raw)

    out: Dict[str, object] = {}
    for k, v in src.items():
        if v is None:
            continue
        if k == "usb_tx_drops" and isinstance(v, str) and "," in v:
            parts = v.split(",", 1)
            try:
                out["usb_tx_drops_if00"] = int(parts[0].strip())
                out["usb_tx_drops_if02"] = int(parts[1].strip())
            except ValueError:
                parse_errors.append(f"malformed usb_tx_drops value: {v!r}")
        elif k == "req_ch" and isinstance(v, str) and "," in v:
            parts = v.split(",", 1)
            try:
                out.setdefault("req_thread", int(parts[0].strip()))
                out.setdefault("req_zigbee", int(parts[1].strip()))
            except ValueError:
                parse_errors.append(f"malformed req_ch value: {v!r}")
        elif k == "req_ch_thread":
            out.setdefault("req_thread", v)
        elif k == "req_ch_zigbee":
            out.setdefault("req_zigbee", v)
        elif k == "rtt_p99_ms":
            out.setdefault("p99_rtt_ms", v)
        else:
            out[k] = v
    return out


def _coerce_nonneg_int(
    data: Dict[str, object], key: str, parse_errors: List[str]
) -> Optional[int]:
    if key not in data or data[key] is None:
        return None
    raw = data[key]
    if isinstance(raw, bool):
        parse_errors.append(f"invalid integer for `{key}`: {raw!r}")
        return None
    try:
        val = int(raw) if isinstance(raw, (int, str)) else int(float(raw))  # type: ignore[arg-type]
    except (ValueError, TypeError):
        parse_errors.append(f"malformed integer for `{key}`: {raw!r}")
        return None
    if val < 0:
        parse_errors.append(f"negative value for `{key}`: {val}")
        return None
    return val


def _coerce_nonneg_float(
    data: Dict[str, object], key: str, parse_errors: List[str]
) -> Optional[float]:
    if key not in data or data[key] is None:
        return None
    raw = data[key]
    if isinstance(raw, bool):
        parse_errors.append(f"invalid float for `{key}`: {raw!r}")
        return None
    try:
        val = float(raw)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        parse_errors.append(f"malformed float for `{key}`: {raw!r}")
        return None
    if not math.isfinite(val) or val < 0.0:
        parse_errors.append(f"invalid non-negative float for `{key}`: {raw!r}")
        return None
    return val


def _build_bridge_telemetry_from_dicts(
    dicts: Sequence[Dict[str, object]], source: str
) -> BridgeTelemetry:
    parse_errors: List[str] = []
    notes: List[str] = []
    if not dicts:
        return BridgeTelemetry(source=source, sample_count=0, parse_errors=["empty bridge telemetry input"])

    normed = [_normalize_bridge_dict(d, parse_errors) for d in dicts]
    sample_count = len(normed)
    last = normed[-1]

    counters: Dict[str, Optional[int]] = {}
    if sample_count == 1:
        for key in _BRIDGE_COUNTER_KEYS:
            counters[key] = _coerce_nonneg_int(last, key, parse_errors)
    else:
        first = normed[0]
        for key in _BRIDGE_COUNTER_KEYS:
            v_start = _coerce_nonneg_int(first, key, parse_errors)
            v_end = _coerce_nonneg_int(last, key, parse_errors)
            if v_end is None:
                counters[key] = None
            elif v_start is None:
                counters[key] = v_end
            elif v_end >= v_start:
                counters[key] = v_end - v_start
            else:
                counters[key] = v_end
                notes.append(
                    f"counter `{key}` reset between samples ({v_start} -> {v_end}); using latest value"
                )

    p99_candidates: List[float] = []
    for item in normed:
        p99_val = _coerce_nonneg_float(item, "p99_rtt_ms", parse_errors)
        if p99_val is not None:
            p99_candidates.append(p99_val)

    nvs_max_candidates: List[int] = []
    min_heap_candidates: List[int] = []
    for item in normed:
        nm = _coerce_nonneg_int(item, "nvs_max_write_us", parse_errors)
        if nm is not None:
            nvs_max_candidates.append(nm)
        mh = _coerce_nonneg_int(item, "min_free_heap", parse_errors)
        if mh is not None:
            min_heap_candidates.append(mh)

    variant_raw = last.get("variant")
    variant = str(variant_raw).strip() if variant_raw is not None else None
    mg24_telem_timeout = str(last.get("mg24_telem", "")).strip().lower() == "timeout"
    chan_query_timeout = str(last.get("chan_query", "")).strip().lower() == "timeout"

    return BridgeTelemetry(
        source=source,
        mg24_ver=_coerce_nonneg_int(last, "mg24_ver", parse_errors),
        rx_frames=counters.get("rx_frames"),
        tx_frames=counters.get("tx_frames"),
        fcs_drops=counters.get("fcs_drops"),
        cca_fail=counters.get("cca_fail"),
        tx_aborted=counters.get("tx_aborted"),
        acks_dropped=counters.get("acks_dropped"),
        eusart_rxof=counters.get("eusart_rxof"),
        rx_fifo_ovf=counters.get("rx_fifo_ovf"),
        uart_tx_drops=counters.get("uart_tx_drops"),
        uart_rx_ovf=counters.get("uart_rx_ovf"),
        uart_frame_err=counters.get("uart_frame_err"),
        usb_tx_drops_if00=counters.get("usb_tx_drops_if00"),
        usb_tx_drops_if02=counters.get("usb_tx_drops_if02"),
        nvs_writes=counters.get("nvs_writes"),
        nvs_max_write_us=max(nvs_max_candidates) if nvs_max_candidates else None,
        min_free_heap=min(min_heap_candidates) if min_heap_candidates else None,
        reset_reason=_coerce_nonneg_int(last, "reset_reason", parse_errors),
        variant=variant,
        active_ch=_coerce_nonneg_int(last, "active_ch", parse_errors),
        req_thread=_coerce_nonneg_int(last, "req_thread", parse_errors),
        req_zigbee=_coerce_nonneg_int(last, "req_zigbee", parse_errors),
        flags=_coerce_nonneg_int(last, "flags", parse_errors),
        p99_rtt_ms=max(p99_candidates) if p99_candidates else None,
        mg24_telem_timeout=mg24_telem_timeout,
        chan_query_timeout=chan_query_timeout,
        sample_count=sample_count,
        parse_errors=parse_errors,
        notes=notes,
    )


def parse_bridge_telem_input(text: str, source: str = "<stdin>") -> BridgeTelemetry:
    """Parse bridge/MG24 telemetry from JSON (flat, zbt2_flash status, or list) or key=value lines."""
    stripped = text.strip()
    if not stripped:
        return BridgeTelemetry(source=source, sample_count=0, parse_errors=["bridge telemetry input is empty"])

    if stripped[0] in "{[":
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return BridgeTelemetry(
                source=source,
                sample_count=0,
                parse_errors=[f"failed to parse bridge telemetry JSON: {exc}"],
            )
        if isinstance(payload, dict):
            return _build_bridge_telemetry_from_dicts([payload], source=source)
        if isinstance(payload, list):
            if not payload or not all(isinstance(item, dict) for item in payload):
                return BridgeTelemetry(
                    source=source,
                    sample_count=0,
                    parse_errors=["bridge telemetry JSON array must contain non-empty snapshot objects"],
                )
            return _build_bridge_telemetry_from_dicts(payload, source=source)
        return BridgeTelemetry(
            source=source,
            sample_count=0,
            parse_errors=["bridge telemetry JSON must be an object or array of objects"],
        )

    # Raw 's' / 't' / 'c' key=value lines
    parsed_kv: Dict[str, object] = {}
    for key, val in _BRIDGE_KV_RE.findall(stripped):
        parsed_kv[key] = val
    if not parsed_kv:
        return BridgeTelemetry(
            source=source,
            sample_count=0,
            parse_errors=["no JSON object or key=value telemetry tokens found"],
        )
    return _build_bridge_telemetry_from_dicts([parsed_kv], source=source)


def evaluate_bridge_telemetry(
    telemetry: BridgeTelemetry,
    thresholds: Thresholds = Thresholds(),
    *,
    p99_rtt_ms: Optional[float] = None,
    ot_rx_err_fcs: Optional[int] = None,
) -> BridgeGuardrailResult:
    """Evaluate bridge/MG24 telemetry and emit an OK / WARN / SPLIT_RECOMMENDED verdict."""
    warnings: List[str] = []
    split_triggers: List[str] = []
    reasons: List[str] = list(telemetry.parse_errors)

    effective_p99 = p99_rtt_ms if p99_rtt_ms is not None else telemetry.p99_rtt_ms
    if effective_p99 is not None and (not math.isfinite(effective_p99) or effective_p99 < 0.0):
        reasons.append(f"invalid p99 latency override: {effective_p99!r}")
        effective_p99 = None

    # 1. True MG24 FCS drop rate (closes ot-ctl RxErrFcs: 0 blind spot)
    fcs_drop_rate_pct: Optional[float] = None
    if (
        telemetry.fcs_drops is not None
        and telemetry.rx_frames is not None
        and telemetry.rx_frames > 0
    ):
        fcs_drop_rate_pct = (100.0 * telemetry.fcs_drops) / telemetry.rx_frames
        if fcs_drop_rate_pct >= thresholds.warn_fcs_drop_pct:
            warnings.append(
                f"MG24 FCS drop rate {fcs_drop_rate_pct:.2f}% "
                f"({telemetry.fcs_drops}/{telemetry.rx_frames}) >= {thresholds.warn_fcs_drop_pct:.1f}%"
            )

    blind_spot_detected = (
        ot_rx_err_fcs is not None
        and ot_rx_err_fcs == 0
        and telemetry.fcs_drops is not None
        and telemetry.fcs_drops > 0
    )
    notes = list(telemetry.notes)
    if blind_spot_detected:
        notes.append(
            f"ot-ctl RxErrFcs blind spot closed: OTBR reported 0 FCS errors while MG24 counted {telemetry.fcs_drops} "
            f"({fcs_drop_rate_pct:.2f}%)" if fcs_drop_rate_pct is not None else
            f"ot-ctl RxErrFcs blind spot closed: OTBR reported 0 FCS errors while MG24 counted {telemetry.fcs_drops}"
        )

    # 2. True MG24 CCA fail rate & TX abort rate (only valid on MG24 telemetry V2+)
    cca_fail_rate_pct: Optional[float] = None
    tx_abort_rate_pct: Optional[float] = None
    v1_only = telemetry.mg24_ver == 1
    if not v1_only:
        if (
            telemetry.cca_fail is not None
            and telemetry.tx_frames is not None
            and telemetry.tx_frames > 0
        ):
            cca_fail_rate_pct = (100.0 * telemetry.cca_fail) / telemetry.tx_frames
            if cca_fail_rate_pct >= thresholds.split_cca_fail_pct:
                split_triggers.append(
                    f"Sustained MG24 CCA fail rate {cca_fail_rate_pct:.2f}% "
                    f"({telemetry.cca_fail}/{telemetry.tx_frames}) >= {thresholds.split_cca_fail_pct:.1f}%"
                )
            elif cca_fail_rate_pct >= thresholds.warn_cca_fail_pct:
                warnings.append(
                    f"Elevated MG24 CCA fail rate {cca_fail_rate_pct:.2f}% "
                    f"({telemetry.cca_fail}/{telemetry.tx_frames}) >= {thresholds.warn_cca_fail_pct:.1f}%"
                )

        if (
            telemetry.tx_aborted is not None
            and telemetry.tx_frames is not None
            and telemetry.tx_frames > 0
        ):
            tx_abort_rate_pct = (100.0 * telemetry.tx_aborted) / telemetry.tx_frames
            if tx_abort_rate_pct >= thresholds.warn_tx_abort_pct:
                warnings.append(
                    f"MG24 TX abort rate {tx_abort_rate_pct:.2f}% "
                    f"({telemetry.tx_aborted}/{telemetry.tx_frames}) >= {thresholds.warn_tx_abort_pct:.1f}%"
                )

    # 3. p99 latency split trigger
    if effective_p99 is not None:
        if effective_p99 > thresholds.split_p99_latency_ms:
            split_triggers.append(
                f"p99 latency {effective_p99:.2f} ms > {thresholds.split_p99_latency_ms:.1f} ms"
            )
        elif effective_p99 > thresholds.warn_p99_latency_ms:
            warnings.append(
                f"Elevated p99 latency {effective_p99:.2f} ms > {thresholds.warn_p99_latency_ms:.1f} ms"
            )

    # 4. UART / FIFO / USB backpressure health
    eusart_rxof = telemetry.eusart_rxof or 0
    rx_fifo_ovf = telemetry.rx_fifo_ovf or 0
    uart_rx_ovf = telemetry.uart_rx_ovf or 0
    uart_frame_err = telemetry.uart_frame_err or 0
    uart_tx_drops = telemetry.uart_tx_drops or 0
    usb_tx_drops_total = (telemetry.usb_tx_drops_if00 or 0) + (telemetry.usb_tx_drops_if02 or 0)
    uart_overflow_total = eusart_rxof + rx_fifo_ovf + uart_rx_ovf

    if uart_overflow_total >= thresholds.split_uart_ovf_count:
        split_triggers.append(
            f"Persistent UART/FIFO overflows {uart_overflow_total} "
            f"(eusart_rxof={eusart_rxof}, rx_fifo_ovf={rx_fifo_ovf}, uart_rx_ovf={uart_rx_ovf}) "
            f">= {thresholds.split_uart_ovf_count}"
        )
    elif uart_overflow_total > 0:
        warnings.append(
            f"Transient UART/FIFO overflows {uart_overflow_total} "
            f"(eusart_rxof={eusart_rxof}, rx_fifo_ovf={rx_fifo_ovf}, uart_rx_ovf={uart_rx_ovf})"
        )

    if uart_frame_err > 0:
        warnings.append(f"UART RX frame errors detected: uart_frame_err={uart_frame_err}")
    if uart_tx_drops > 0:
        warnings.append(f"UART TX drops detected: uart_tx_drops={uart_tx_drops}")
    if usb_tx_drops_total > 0:
        warnings.append(
            f"USB TX drops detected: total={usb_tx_drops_total} "
            f"(if00={telemetry.usb_tx_drops_if00 or 0}, if02={telemetry.usb_tx_drops_if02 or 0})"
        )
    if (telemetry.acks_dropped or 0) > 0:
        warnings.append(f"MG24 ACKs dropped: acks_dropped={telemetry.acks_dropped}")

    # 5. Home-channel consensus & probe timeouts
    channel_mismatch = (
        telemetry.req_thread is not None
        and telemetry.req_zigbee is not None
        and telemetry.req_thread > 0
        and telemetry.req_zigbee > 0
        and telemetry.req_thread != telemetry.req_zigbee
    )
    if channel_mismatch:
        warnings.append(
            f"Home channel mismatch: req_thread={telemetry.req_thread}, "
            f"req_zigbee={telemetry.req_zigbee}, active_ch={telemetry.active_ch}"
        )
    if telemetry.mg24_telem_timeout:
        warnings.append("MG24 telemetry query timed out (mg24_telem=timeout)")
    if telemetry.chan_query_timeout:
        warnings.append("Home channel query timed out (chan_query=timeout)")

    reasons.extend(split_triggers)

    if telemetry.parse_errors:
        split_verdict = "ERROR"
    elif split_triggers:
        split_verdict = "SPLIT_RECOMMENDED"
    elif warnings:
        split_verdict = "WARN"
    else:
        split_verdict = "OK"

    go = split_verdict not in ("SPLIT_RECOMMENDED", "ERROR") and not telemetry.parse_errors
    if effective_p99 != telemetry.p99_rtt_ms or notes != telemetry.notes:
        telemetry = dataclasses.replace(telemetry, p99_rtt_ms=effective_p99, notes=notes)

    return BridgeGuardrailResult(
        telemetry=telemetry,
        fcs_drop_rate_pct=fcs_drop_rate_pct,
        cca_fail_rate_pct=cca_fail_rate_pct,
        tx_abort_rate_pct=tx_abort_rate_pct,
        uart_overflow_total=uart_overflow_total,
        usb_tx_drops_total=usb_tx_drops_total,
        channel_mismatch=channel_mismatch,
        blind_spot_detected=blind_spot_detected,
        split_verdict=split_verdict,
        go=go,
        warnings=warnings,
        split_triggers=split_triggers,
        reasons=reasons,
    )


def format_bridge_markdown_section(
    result: BridgeGuardrailResult,
    thresholds: Thresholds = Thresholds(),
) -> str:
    """Render the Bridge/MG24 Telemetry & Split-to-Dual-Radios Guardrail Markdown section."""
    t = result.telemetry
    fcs_str = (
        f"{result.fcs_drop_rate_pct:.2f}% ({t.fcs_drops}/{t.rx_frames})"
        if result.fcs_drop_rate_pct is not None
        else "N/A"
    )
    if t.mg24_ver == 1:
        cca_str = "N/A (MG24 V1)"
        abort_str = "N/A (MG24 V1)"
    else:
        cca_str = (
            f"{result.cca_fail_rate_pct:.2f}% ({t.cca_fail}/{t.tx_frames})"
            if result.cca_fail_rate_pct is not None
            else "N/A"
        )
        abort_str = (
            f"{result.tx_abort_rate_pct:.2f}% ({t.tx_aborted}/{t.tx_frames})"
            if result.tx_abort_rate_pct is not None
            else "N/A"
        )
    p99_str = f"{t.p99_rtt_ms:.2f} ms" if t.p99_rtt_ms is not None else "N/A"
    ovf_str = (
        f"{result.uart_overflow_total} "
        f"(eusart={t.eusart_rxof if t.eusart_rxof is not None else 'n/a'}, "
        f"fifo={t.rx_fifo_ovf if t.rx_fifo_ovf is not None else 'n/a'}, "
        f"uart_rx={t.uart_rx_ovf if t.uart_rx_ovf is not None else 'n/a'})"
    )
    frame_err_str = str(t.uart_frame_err) if t.uart_frame_err is not None else "N/A"
    usb_drop_str = (
        f"{result.usb_tx_drops_total} "
        f"(if00={t.usb_tx_drops_if00 if t.usb_tx_drops_if00 is not None else 'n/a'}, "
        f"if02={t.usb_tx_drops_if02 if t.usb_tx_drops_if02 is not None else 'n/a'})"
    )

    lines = [
        "## Bridge & MG24 Telemetry Guardrail",
        "",
        f"- **Source:** `{t.source}` (samples={t.sample_count}, mg24_ver={t.mg24_ver if t.mg24_ver is not None else 'n/a'})",
        f"- **Split-to-Dual-Radios Verdict:** **{result.split_verdict}**",
        "",
        "| Metric | Observed | Guardrail |",
        "| --- | --- | --- |",
        f"| MG24 FCS drop rate | `{fcs_str}` | WARN `>= {thresholds.warn_fcs_drop_pct:.1f}%` (closes `RxErrFcs: 0` blind spot) |",
        f"| MG24 CCA fail rate | `{cca_str}` | WARN `>= {thresholds.warn_cca_fail_pct:.1f}%`, SPLIT `>= {thresholds.split_cca_fail_pct:.1f}%` |",
        f"| MG24 TX abort rate | `{abort_str}` | WARN `>= {thresholds.warn_tx_abort_pct:.1f}%` |",
        f"| p99 latency | `{p99_str}` | WARN `> {thresholds.warn_p99_latency_ms:.1f} ms`, SPLIT `> {thresholds.split_p99_latency_ms:.1f} ms` |",
        f"| UART/FIFO overflows | `{ovf_str}` | WARN `> 0`, SPLIT `>= {thresholds.split_uart_ovf_count}` |",
        f"| UART RX frame errors | `{frame_err_str}` | WARN `> 0` |",
        f"| USB TX drops | `{usb_drop_str}` | WARN `> 0` |",
    ]
    if t.active_ch is not None or t.req_thread is not None or t.req_zigbee is not None:
        ch_state = "mismatch" if result.channel_mismatch else "aligned"
        lines.append(
            f"| Home channel | `active={t.active_ch}, req_thread={t.req_thread}, req_zigbee={t.req_zigbee}` | `{ch_state}` |"
        )
    if t.notes:
        lines.extend(["", "### Notes", ""])
        for note in t.notes:
            lines.append(f"- {note}")
    if result.warnings:
        lines.extend(["", "### Warnings", ""])
        for w in result.warnings:
            lines.append(f"- {w}")
    if result.split_triggers:
        lines.extend(["", "### Split-to-Dual-Radios Triggers", ""])
        for trig in result.split_triggers:
            lines.append(f"- {trig}")
    if t.parse_errors:
        lines.extend(["", "### Parse Errors", ""])
        for err in t.parse_errors:
            lines.append(f"- {err}")
    lines.append("")
    return "\n".join(lines)


def format_bridge_markdown_report(
    result: BridgeGuardrailResult,
    thresholds: Thresholds = Thresholds(),
) -> str:
    """Render a standalone Markdown report for --bridge-telem evaluations."""
    header = (
        f"# ZBT-2 Bridge/MG24 Guardrail Report: {result.split_verdict}\n\n"
    )
    return header + format_bridge_markdown_section(result, thresholds)


def _read_bridge_telem_source(spec: str) -> BridgeTelemetry:
    if spec == "-":
        return parse_bridge_telem_input(sys.stdin.read(), source="<stdin>")
    path = pathlib.Path(spec)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return BridgeTelemetry(
            source=spec,
            sample_count=0,
            parse_errors=[f"failed to read bridge telemetry file {spec}: {exc}"],
        )
    return parse_bridge_telem_input(text, source=spec)


def run_self_test() -> int:
    """Exercise GO, NO-GO, boundary, and malformed-input cases offline."""
    failures: List[str] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        if condition:
            print(f"[PASS] {name}")
        else:
            msg = f"[FAIL] {name}" + (f": {detail}" if detail else "")
            print(msg, file=sys.stderr)
            failures.append(msg)

    with tempfile.TemporaryDirectory(prefix="zbt2_canary_selftest_") as tmp:
        root = pathlib.Path(tmp)
        header = [
            "timestamp_utc",
            "elapsed_s",
            "thread_state",
            "thread_dropouts",
            "vm_rss_kb",
            "fd_count",
            "ping_ok",
            "rtt_ms",
        ]

        # 1. Clean 2-hour GO soak (slope ~12 KB/hr, FD delta +1, p99 RTT ~42 ms, 0 dropouts)
        go_csv = root / "soak_go.csv"
        rows = []
        base = dt.datetime(2026, 12, 4, 0, 0, 0, tzinfo=dt.timezone.utc)
        for i in range(25):
            ts = (base + dt.timedelta(minutes=5 * i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            rss = 18400 + i  # +12 KB/hr
            fds = 24 + (1 if i >= 20 else 0)
            rtt = 18.0 + (i % 6) * 4.5
            rows.append([ts, i * 300, "leader", 0, rss, fds, 1, f"{rtt:.2f}"])
        _write_csv(go_csv, header, rows)
        res = evaluate_csv(go_csv)
        report = format_markdown_report(res)
        check("clean_go_verdict", res.go is True, f"reasons={res.reasons}")
        check("clean_go_report_contains_GO", "Canary Report: GO (PASS)" in report)

        # 2. NO-GO on Thread dropout (unhealthy state)
        drop_csv = root / "soak_dropout.csv"
        drop_rows = [list(r) for r in rows]
        drop_rows[10][2] = "detached"
        _write_csv(drop_csv, header, drop_rows)
        res_drop = evaluate_csv(drop_csv)
        check("nogo_thread_dropout", res_drop.go is False and not res_drop.dropouts_pass)

        # 3. NO-GO on VmRSS leak (+120 KB/hr >= 64 KB/hr)
        rss_csv = root / "soak_rss_leak.csv"
        rss_rows = [list(r) for r in rows]
        for idx, r in enumerate(rss_rows):
            r[4] = 18400 + idx * 10  # +10 KB per 5 min = +120 KB/hr
        _write_csv(rss_csv, header, rss_rows)
        res_rss = evaluate_csv(rss_csv)
        check(
            "nogo_rss_leak",
            res_rss.go is False
            and not res_rss.rss_pass
            and res_rss.rss_slope_kb_per_hr is not None
            and abs(res_rss.rss_slope_kb_per_hr - 120.0) < 0.01,
            f"slope={res_rss.rss_slope_kb_per_hr}",
        )

        # 4. NO-GO on FD leak (+4 > 2)
        fd_csv = root / "soak_fd_leak.csv"
        fd_rows = [list(r) for r in rows]
        fd_rows[-1][5] = 28
        _write_csv(fd_csv, header, fd_rows)
        res_fd = evaluate_csv(fd_csv)
        check(
            "nogo_fd_leak",
            res_fd.go is False and not res_fd.fd_pass and res_fd.fd_delta == 4,
            f"fd_delta={res_fd.fd_delta}",
        )

        # 5. NO-GO on p99 RTT spike (210 ms >= 150 ms)
        rtt_csv = root / "soak_rtt_spike.csv"
        rtt_rows = [list(r) for r in rows]
        rtt_rows[-1][7] = "210.0"
        _write_csv(rtt_csv, header, rtt_rows)
        res_rtt = evaluate_csv(rtt_csv)
        check(
            "nogo_p99_rtt_spike",
            res_rtt.go is False and not res_rtt.rtt_pass and (res_rtt.rtt_p99_ms or 0) >= 150.0,
            f"p99={res_rtt.rtt_p99_ms}",
        )

        # 6. Boundary check: exact FD delta == 2 passes; exact slope == 64.0 fails
        bound_csv = root / "soak_boundary.csv"
        _write_csv(
            bound_csv,
            ["timestamp", "thread_dropouts", "vmrss_kb", "fds", "ping_rtt_ms"],
            [
                ["2026-12-04T00:00:00Z", 0, 10000.0, 10, 40.0],
                ["2026-12-04T01:00:00Z", 0, 10064.0, 12, 149.9],
            ],
        )
        res_bound = evaluate_csv(bound_csv)
        check(
            "boundary_fd2_pass_and_slope64_fail",
            res_bound.fd_pass is True
            and res_bound.rtt_pass is True
            and res_bound.rss_pass is False
            and res_bound.go is False,
            f"rss_slope={res_bound.rss_slope_kb_per_hr}, fd_delta={res_bound.fd_delta}",
        )

        # 7. Empty / single-row CSV -> NO-GO
        short_csv = root / "soak_short.csv"
        _write_csv(short_csv, header, [rows[0]])
        res_short = evaluate_csv(short_csv)
        check("nogo_single_sample", res_short.go is False)

        # 8. run_soak.sh dual-SED schema: -1 in sed1_rtt_ms or sed2_rtt_ms -> NO-GO (thread_dropouts > 0)
        soak_header = [
            "timestamp",
            "leader_rss_kb",
            "leader_fds",
            "leader_state",
            "sed1_rtt_ms",
            "sed2_rtt_ms",
        ]
        soak_rows = [
            [
                (base + dt.timedelta(minutes=5 * i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                18400 + i,
                24,
                "leader",
                "15.0",
                "18.0",
            ]
            for i in range(10)
        ]

        neg_sed1_csv = root / "soak_neg_sed1.csv"
        neg_sed1_rows = [list(r) for r in soak_rows]
        neg_sed1_rows[4][4] = "-1"
        _write_csv(neg_sed1_csv, soak_header, neg_sed1_rows)
        res_neg_sed1 = evaluate_csv(neg_sed1_csv)
        check(
            "nogo_negative_rtt_sed1",
            res_neg_sed1.go is False
            and not res_neg_sed1.dropouts_pass
            and res_neg_sed1.thread_dropouts == 1
            and (res_neg_sed1.rtt_min_ms or -1.0) >= 0.0,
            f"dropouts={res_neg_sed1.thread_dropouts}, rtt_min={res_neg_sed1.rtt_min_ms}",
        )

        neg_sed2_csv = root / "soak_neg_sed2.csv"
        neg_sed2_rows = [list(r) for r in soak_rows]
        neg_sed2_rows[6][5] = "-1"
        _write_csv(neg_sed2_csv, soak_header, neg_sed2_rows)
        res_neg_sed2 = evaluate_csv(neg_sed2_csv)
        check(
            "nogo_negative_rtt_sed2",
            res_neg_sed2.go is False
            and not res_neg_sed2.dropouts_pass
            and res_neg_sed2.thread_dropouts == 1
            and (res_neg_sed2.rtt_min_ms or -1.0) >= 0.0,
            f"dropouts={res_neg_sed2.thread_dropouts}, rtt_min={res_neg_sed2.rtt_min_ms}",
        )

        # 9. 100% failed pings (-1 everywhere) must NEVER produce GO
        all_fail_csv = root / "soak_all_ping_fail.csv"
        all_fail_rows = [[r[0], r[1], r[2], r[3], "-1", "-1"] for r in soak_rows]
        _write_csv(all_fail_csv, soak_header, all_fail_rows)
        res_all_fail = evaluate_csv(all_fail_csv)
        check(
            "nogo_all_pings_failed",
            res_all_fail.go is False
            and not res_all_fail.dropouts_pass
            and res_all_fail.thread_dropouts == 20
            and res_all_fail.rtt_count == 0
            and not res_all_fail.rtt_pass,
            f"dropouts={res_all_fail.thread_dropouts}, rtt_count={res_all_fail.rtt_count}",
        )

        # 10. Spike in sed2_rtt_ms while sed1_rtt_ms stays fast -> caught & NO-GO
        sed2_spike_csv = root / "soak_sed2_spike.csv"
        sed2_spike_rows = [list(r) for r in soak_rows]
        sed2_spike_rows[-1][5] = "240.0"
        _write_csv(sed2_spike_csv, soak_header, sed2_spike_rows)
        res_sed2_spike = evaluate_csv(sed2_spike_csv)
        check(
            "nogo_sed2_rtt_spike_when_sed1_fast",
            res_sed2_spike.go is False
            and not res_sed2_spike.rtt_pass
            and res_sed2_spike.rtt_count == 20
            and (res_sed2_spike.rtt_p99_ms or 0.0) >= 150.0,
            f"p99={res_sed2_spike.rtt_p99_ms}, count={res_sed2_spike.rtt_count}",
        )

        # 11. Malformed numeric cell handled gracefully without traceback -> NO-GO
        malformed_csv = root / "soak_malformed_cell.csv"
        malformed_rows = [list(r) for r in soak_rows]
        malformed_rows[3][4] = "not_a_float"
        _write_csv(malformed_csv, soak_header, malformed_rows)
        res_malformed = evaluate_csv(malformed_csv)
        check(
            "nogo_malformed_numeric_cell_no_crash",
            res_malformed.go is False and any("malformed numeric value" in r for r in res_malformed.reasons),
            f"reasons={res_malformed.reasons}",
        )

        # 12. Surplus CSV columns (DictReader key=None -> list[str]) -> NO-GO without AttributeError
        surplus_csv = root / "soak_surplus_cols.csv"
        surplus_rows = [list(r) for r in soak_rows]
        surplus_rows[2] = list(surplus_rows[2]) + ["extra_col_1", "extra_col_2"]
        _write_csv(surplus_csv, soak_header, surplus_rows)
        res_surplus = evaluate_csv(surplus_csv)
        check(
            "nogo_surplus_csv_columns_no_crash",
            res_surplus.go is False and any("surplus CSV column" in r for r in res_surplus.reasons),
            f"reasons={res_surplus.reasons}",
        )

        # 13. Non-finite timestamps (nan / inf / -inf) -> NO-GO
        for label, bad_ts in (("nan", "nan"), ("inf", "inf"), ("neg_inf", "-inf")):
            nonfinite_csv = root / f"soak_ts_{label}.csv"
            nonfinite_rows = [list(r) for r in soak_rows]
            nonfinite_rows[1][0] = bad_ts
            _write_csv(nonfinite_csv, soak_header, nonfinite_rows)
            res_nf = evaluate_csv(nonfinite_csv)
            check(
                f"nogo_nonfinite_timestamp_{label}",
                res_nf.go is False and any("unparseable timestamp" in r for r in res_nf.reasons),
                f"reasons={res_nf.reasons}",
            )

        # 14. Unknown / empty ping_ok value -> NO-GO via allowlist
        ping_unknown_csv = root / "soak_ping_unknown.csv"
        ping_unknown_rows = [list(r) for r in rows]
        ping_unknown_rows[5][6] = "timeout"
        _write_csv(ping_unknown_csv, header, ping_unknown_rows)
        res_ping_unknown = evaluate_csv(ping_unknown_csv)
        check(
            "nogo_ping_ok_unknown_value",
            res_ping_unknown.go is False
            and not res_ping_unknown.dropouts_pass
            and res_ping_unknown.thread_dropouts == 1,
            f"dropouts={res_ping_unknown.thread_dropouts}, reasons={res_ping_unknown.reasons}",
        )

        # 15. Truncated CSV row (fewer columns than header) -> NO-GO
        trunc_csv = root / "soak_truncated_row.csv"
        trunc_rows = [list(r) for r in soak_rows]
        trunc_rows[3] = trunc_rows[3][:-2]
        _write_csv(trunc_csv, soak_header, trunc_rows)
        res_trunc = evaluate_csv(trunc_csv)
        check(
            "nogo_truncated_csv_row",
            res_trunc.go is False and any("truncated CSV row" in r for r in res_trunc.reasons),
            f"reasons={res_trunc.reasons}",
        )

        # 16. Non-monotonic / decreasing timestamps -> NO-GO
        nonmono_csv = root / "soak_nonmonotonic_ts.csv"
        nonmono_rows = [list(r) for r in soak_rows]
        nonmono_rows[4][0], nonmono_rows[5][0] = nonmono_rows[5][0], nonmono_rows[4][0]
        _write_csv(nonmono_csv, soak_header, nonmono_rows)
        res_nonmono = evaluate_csv(nonmono_csv)
        check(
            "nogo_nonmonotonic_timestamps",
            res_nonmono.go is False and any("Non-monotonic" in r for r in res_nonmono.reasons),
            f"reasons={res_nonmono.reasons}",
        )

        # 17. Negative thread_dropouts -> NO-GO
        neg_drop_csv = root / "soak_negative_dropouts.csv"
        neg_drop_rows = [list(r) for r in rows]
        neg_drop_rows[2][3] = -1
        _write_csv(neg_drop_csv, header, neg_drop_rows)
        res_neg_drop = evaluate_csv(neg_drop_csv)
        check(
            "nogo_negative_thread_dropouts",
            res_neg_drop.go is False and any("negative dropout count" in r for r in res_neg_drop.reasons),
            f"reasons={res_neg_drop.reasons}",
        )

        # 18. UTF-8 BOM CSV header -> parsed cleanly and passes GO
        bom_csv = root / "soak_utf8_bom.csv"
        bom_bytes = b"\xef\xbb\xbf" + go_csv.read_bytes()
        bom_csv.write_bytes(bom_bytes)
        res_bom = evaluate_csv(bom_csv)
        check(
            "go_utf8_bom_csv",
            res_bom.go is True and res_bom.sample_count == len(rows),
            f"reasons={res_bom.reasons}",
        )

        # 19. Combined ping_ok=0 + ping_loss_pct=100 on the same row counts as 1 failed ping row
        combo_header = header + ["ping_loss_pct"]
        combo_rows = [list(r) + ["0.0"] for r in rows]
        combo_rows[4][6] = 0
        combo_rows[4][8] = "100.0"
        combo_csv = root / "soak_combo_ping_fail.csv"
        _write_csv(combo_csv, combo_header, combo_rows)
        res_combo = evaluate_csv(combo_csv)
        check(
            "combined_ping_ok_and_loss_single_row_count",
            res_combo.go is False
            and not res_combo.dropouts_pass
            and res_combo.thread_dropouts == 1
            and any("failed ping rows=1" in d for d in res_combo.dropout_details),
            f"dropouts={res_combo.thread_dropouts}, details={res_combo.dropout_details}",
        )

        # 20. CLI -o/--output writes LF-only report file without errors (Python 3.8/3.9 compatible)
        out_md = root / "nested" / "canary_report.md"
        rc_out = main([str(go_csv), "-o", str(out_md)])
        out_bytes = out_md.read_bytes() if out_md.exists() else b""
        check(
            "cli_output_flag_writes_lf_report",
            rc_out == 0
            and out_md.exists()
            and b"\r" not in out_bytes
            and b"Canary Report: GO (PASS)" in out_bytes,
            f"rc={rc_out}, exists={out_md.exists()}",
        )

        # 21. --min-duration-s gate: exact boundary passes, shorter run fails NO-GO
        res_min_ok = evaluate_csv(go_csv, Thresholds(min_duration_s=7200.0))
        res_min_fail = evaluate_csv(go_csv, Thresholds(min_duration_s=7201.0))
        rc_min_ok = main([str(go_csv), "--min-duration-s", "7200"])
        rc_min_fail = main([str(go_csv), "--min-duration-s", "7201"])
        check(
            "min_duration_s_boundary_pass_and_short_nogo",
            res_min_ok.go is True
            and res_min_ok.duration_pass is True
            and rc_min_ok == 0
            and res_min_fail.go is False
            and res_min_fail.duration_pass is False
            and any("minimum required" in r for r in res_min_fail.reasons)
            and rc_min_fail == 1,
            f"ok_go={res_min_ok.go}, fail_go={res_min_fail.go}, rc_ok={rc_min_ok}, rc_fail={rc_min_fail}",
        )

        # 22. Optional hardware-telemetry columns: all healthy -> GO
        hw_header = header + ["rx_err_fcs", "rx_err_sec", "tx_err_cca_pct"]
        hw_rows = [list(r) + [0, 0, "1.8"] for r in rows]
        hw_ok_csv = root / "soak_hw_ok.csv"
        _write_csv(hw_ok_csv, hw_header, hw_rows)
        res_hw_ok = evaluate_csv(hw_ok_csv)
        hw_report = format_markdown_report(res_hw_ok)
        check(
            "go_optional_hw_telemetry_all_pass",
            res_hw_ok.go is True
            and res_hw_ok.rx_err_fcs == 0
            and res_hw_ok.rx_err_fcs_pass is True
            and res_hw_ok.rx_err_sec == 0
            and res_hw_ok.rx_err_sec_pass is True
            and res_hw_ok.tx_err_cca_pct == 1.8
            and res_hw_ok.tx_err_cca_pct_pass is True
            and "HW RX FCS errors" in hw_report
            and "HW TX CCA error %" in hw_report,
            f"go={res_hw_ok.go}, reasons={res_hw_ok.reasons}",
        )

        # 23. Optional hardware-telemetry gate: rx_err_fcs > 0 -> NO-GO
        hw_fcs_csv = root / "soak_hw_fcs.csv"
        hw_fcs_rows = [list(r) for r in hw_rows]
        hw_fcs_rows[-1][8] = 1
        _write_csv(hw_fcs_csv, hw_header, hw_fcs_rows)
        res_hw_fcs = evaluate_csv(hw_fcs_csv)
        check(
            "nogo_hw_rx_err_fcs_nonzero",
            res_hw_fcs.go is False
            and res_hw_fcs.rx_err_fcs == 1
            and res_hw_fcs.rx_err_fcs_pass is False,
            f"rx_err_fcs={res_hw_fcs.rx_err_fcs}, reasons={res_hw_fcs.reasons}",
        )

        # 24. Optional hardware-telemetry gate: rx_err_sec > 0 -> NO-GO
        hw_sec_csv = root / "soak_hw_sec.csv"
        hw_sec_rows = [list(r) for r in hw_rows]
        hw_sec_rows[-1][9] = 2
        _write_csv(hw_sec_csv, hw_header, hw_sec_rows)
        res_hw_sec = evaluate_csv(hw_sec_csv)
        check(
            "nogo_hw_rx_err_sec_nonzero",
            res_hw_sec.go is False
            and res_hw_sec.rx_err_sec == 2
            and res_hw_sec.rx_err_sec_pass is False,
            f"rx_err_sec={res_hw_sec.rx_err_sec}, reasons={res_hw_sec.reasons}",
        )

        # 25. Optional hardware-telemetry gate: tx_err_cca_pct >= 5.0 (exact boundary) -> NO-GO
        hw_cca_csv = root / "soak_hw_cca.csv"
        hw_cca_rows = [list(r) for r in hw_rows]
        hw_cca_rows[-1][10] = "5.0"
        _write_csv(hw_cca_csv, hw_header, hw_cca_rows)
        res_hw_cca = evaluate_csv(hw_cca_csv)
        check(
            "nogo_hw_tx_err_cca_pct_boundary_5",
            res_hw_cca.go is False
            and res_hw_cca.tx_err_cca_pct == 5.0
            and res_hw_cca.tx_err_cca_pct_pass is False,
            f"tx_err_cca_pct={res_hw_cca.tx_err_cca_pct}, reasons={res_hw_cca.reasons}",
        )

        # 26. Optional CSV OTBR post-update safety gates: all healthy (exact 99.0% boundary) -> GO
        otbr_csv_header = header + ["otbr_restart_count", "spinel_timeouts", "mac_ack_rate_pct"]
        otbr_csv_rows = [list(r) + [0, 0, "99.0"] for r in rows]
        otbr_ok_csv = root / "soak_otbr_ok.csv"
        _write_csv(otbr_ok_csv, otbr_csv_header, otbr_csv_rows)
        res_otbr_ok = evaluate_csv(otbr_ok_csv)
        otbr_csv_report = format_markdown_report(res_otbr_ok)
        check(
            "go_optional_otbr_csv_gates_boundary_99",
            res_otbr_ok.go is True
            and res_otbr_ok.otbr_restarts == 0
            and res_otbr_ok.otbr_restarts_pass is True
            and res_otbr_ok.spinel_timeouts == 0
            and res_otbr_ok.spinel_timeouts_pass is True
            and res_otbr_ok.mac_ack_rate_pct == 99.0
            and res_otbr_ok.mac_ack_rate_pass is True
            and "OTBR container restarts" in otbr_csv_report
            and "Spinel/RCP timeouts" in otbr_csv_report
            and "MAC ACK rate" in otbr_csv_report,
            f"go={res_otbr_ok.go}, reasons={res_otbr_ok.reasons}",
        )

        # 27. Optional CSV OTBR gates: RestartCount > 0, Spinel timeout > 0, MAC ACK < 99% -> NO-GO
        otbr_bad_csv = root / "soak_otbr_bad.csv"
        otbr_bad_rows = [list(r) for r in otbr_csv_rows]
        otbr_bad_rows[-1][8] = 1
        otbr_bad_rows[-1][9] = 2
        otbr_bad_rows[-1][10] = "98.9"
        _write_csv(otbr_bad_csv, otbr_csv_header, otbr_bad_rows)
        res_otbr_bad = evaluate_csv(otbr_bad_csv)
        check(
            "nogo_optional_otbr_csv_gates_fail",
            res_otbr_bad.go is False
            and res_otbr_bad.otbr_restarts_pass is False
            and res_otbr_bad.spinel_timeouts_pass is False
            and res_otbr_bad.mac_ack_rate_pass is False,
            f"reasons={res_otbr_bad.reasons}",
        )

        # 28. Live OTBR parsers: ot-ctl counters mac & Spinel/RCP timeout log scanner
        sample_mac_out = (
            "TxTotal: 1200\n"
            "    TxUnicast: 1000\n"
            "    TxBroadcast: 200\n"
            "    TxAckRequested: 1000\n"
            "    TxAcked: 995\n"
            "    TxErrCca: 3\n"
            "RxErrFcs: 0\n"
            "RxErrSec: 0\n"
            "Done\n"
        )
        parsed_mac = parse_ot_mac_counters(sample_mac_out)
        check(
            "live_otbr_parse_mac_counters",
            parsed_mac.get("TxAckRequested") == 1000
            and parsed_mac.get("TxAcked") == 995
            and parsed_mac.get("TxTotal") == 1200,
            f"parsed={parsed_mac}",
        )

        benign_logs = (
            "[INFO]-RCP-----: RCP reset: RESET_POWER_ON\n"
            "[NOTE]-MLE-----: Role detached -> leader\n"
        )
        benign_cnt, _ = count_spinel_rcp_timeouts(benign_logs)
        bad_logs = (
            "[INFO]-RCP-----: RCP reset: RESET_POWER_ON\n"
            "[WARN]-RCP-----: Wait for response timeout\n"
            "[CRIT]-RCP-----: RecoverFromRcpFailure() attempting recovery\n"
        )
        bad_cnt, bad_samples = count_spinel_rcp_timeouts(bad_logs)
        check(
            "live_otbr_spinel_timeout_scanner",
            benign_cnt == 0 and bad_cnt == 2 and len(bad_samples) == 2,
            f"benign={benign_cnt}, bad={bad_cnt}",
        )

        # 29. Live OTBR snapshot evaluation: healthy router/leader -> GO
        healthy_snap = OtbrSnapshot(
            target="local:app_core_openthread_border_router",
            container_running=True,
            container_status="running",
            restart_count=0,
            thread_state="router",
            spinel_timeouts=0,
            spinel_timeout_samples=[],
            mac_tx_ack_requested=1000,
            mac_tx_acked=990,
            mac_rx_err_fcs=0,
            mac_rx_err_sec=0,
            mac_tx_err_cca=2,
            mac_tx_total=1200,
        )
        res_live_ok = evaluate_otbr_snapshot(healthy_snap)
        live_report = format_otbr_markdown_report(res_live_ok)
        check(
            "live_otbr_healthy_router_go",
            res_live_ok.go is True
            and res_live_ok.container_pass is True
            and res_live_ok.state_pass is True
            and res_live_ok.spinel_pass is True
            and res_live_ok.mac_ack_pass is True
            and "OTBR Post-Update Canary Report: GO (PASS)" in live_report,
            f"reasons={res_live_ok.reasons}",
        )

        # 30. Live OTBR snapshot evaluation: RestartCount=1, detached, Spinel timeout, low ACK -> NO-GO
        unhealthy_snap = OtbrSnapshot(
            target="local:app_core_openthread_border_router",
            container_running=True,
            container_status="running",
            restart_count=1,
            thread_state="detached",
            spinel_timeouts=1,
            spinel_timeout_samples=["[WARN]-RCP-----: Wait for response timeout"],
            mac_tx_ack_requested=1000,
            mac_tx_acked=989,
        )
        res_live_fail = evaluate_otbr_snapshot(unhealthy_snap)
        fail_report = format_otbr_markdown_report(res_live_fail)
        check(
            "live_otbr_unhealthy_all_gates_nogo",
            res_live_fail.go is False
            and res_live_fail.container_pass is False
            and res_live_fail.state_pass is False
            and res_live_fail.spinel_pass is False
            and res_live_fail.mac_ack_pass is False
            and "OTBR Post-Update Canary Report: NO-GO (FAIL)" in fail_report,
            f"reasons={res_live_fail.reasons}",
        )

        # 31. Live OTBR snapshot evaluation: child rejected by default, allowed with allow_child=True
        child_snap = dataclasses.replace(healthy_snap, thread_state="child")
        res_child_strict = evaluate_otbr_snapshot(child_snap, allow_child=False)
        res_child_allowed = evaluate_otbr_snapshot(child_snap, allow_child=True)
        check(
            "live_otbr_child_state_policy",
            res_child_strict.go is False
            and res_child_strict.state_pass is False
            and res_child_allowed.go is True
            and res_child_allowed.state_pass is True,
            f"strict={res_child_strict.reasons}, allowed={res_child_allowed.reasons}",
        )

        # 32. Live OTBR snapshot evaluation: TxAckRequested == 0 fails (idle/dead radio guard)
        zero_tx_snap = dataclasses.replace(healthy_snap, mac_tx_ack_requested=0, mac_tx_acked=0)
        res_zero_tx = evaluate_otbr_snapshot(zero_tx_snap)
        check(
            "live_otbr_zero_ack_requested_nogo",
            res_zero_tx.go is False and res_zero_tx.mac_ack_pass is False,
            f"reasons={res_zero_tx.reasons}",
        )

        # 33. CLI argument injection guards: reject leading-dash --otbr-container, --log-since, --ssh
        def _raises_value_error(fn, *fn_args) -> bool:
            try:
                fn(*fn_args)
            except ValueError:
                return True
            return False

        check(
            "reject_leading_dash_otbr_container",
            _raises_value_error(_validate_docker_arg, "--otbr-container", "--privileged")
            and _raises_value_error(_validate_docker_arg, "--otbr-container", "-f"),
            "leading-dash container name was not rejected",
        )
        check(
            "reject_leading_dash_log_since",
            _raises_value_error(_validate_log_since, "--follow")
            and _raises_value_error(_validate_log_since, "-t")
            and not _raises_value_error(_validate_log_since, "2026-12-20T09:00:00+02:00")
            and _raises_value_error(_validate_docker_arg, "--otbr-container", "otbr+bad"),
            "--log-since validation failed for leading-dash or positive UTC offset",
        )
        check(
            "reject_leading_dash_and_malformed_ssh_target",
            _raises_value_error(_validate_ssh_target, "-oProxyCommand=id")
            and _raises_value_error(_validate_ssh_target, "")
            and _raises_value_error(_validate_ssh_target, "user@host extra")
            and _raises_value_error(_validate_ssh_target, "user@host\nid"),
            "leading-dash or malformed --ssh target was not rejected",
        )

        # 34. Bridge/MG24 guardrail: OK verdict (zbt2_flash status --json shape, V2)
        br_ok_json = json.dumps(
            {
                "mode": "open-multipan",
                "variant": "ncp",
                "telemetry": {
                    "mg24_ver": 2,
                    "rx_frames": 2000,
                    "tx_frames": 1000,
                    "fcs_drops": 2,
                    "cca_fail": 5,
                    "tx_aborted": 1,
                    "acks_dropped": 0,
                    "eusart_rxof": 0,
                    "rx_fifo_ovf": 0,
                    "uart_tx_drops": 0,
                    "uart_rx_ovf": 0,
                    "uart_frame_err": 0,
                    "usb_tx_drops_if00": 0,
                    "usb_tx_drops_if02": 0,
                    "active_ch": 15,
                    "req_thread": 15,
                    "req_zigbee": 15,
                },
            }
        )
        br_ok_res = evaluate_bridge_telemetry(
            parse_bridge_telem_input(br_ok_json, source="ok.json"),
            p99_rtt_ms=42.0,
            ot_rx_err_fcs=0,
        )
        br_ok_md = format_bridge_markdown_report(br_ok_res)
        check(
            "bridge_guardrail_ok",
            br_ok_res.split_verdict == "OK"
            and br_ok_res.go is True
            and br_ok_res.fcs_drop_rate_pct == 0.1
            and br_ok_res.cca_fail_rate_pct == 0.5
            and br_ok_res.tx_abort_rate_pct == 0.1
            and br_ok_res.blind_spot_detected is True
            and any("blind spot closed" in n for n in br_ok_res.telemetry.notes)
            and "Guardrail Report: OK\n\n## Bridge" in br_ok_md,
            f"verdict={br_ok_res.split_verdict}, warnings={br_ok_res.warnings}, reasons={br_ok_res.reasons}",
        )

        # 35. Bridge/MG24 guardrail: WARN (elevated CCA, transient overflow, frame err, blind spot, mismatch)
        br_warn_raw = (
            "usb_tx_drops=1,0 uart_tx_drops=0 uart_rx_ovf=0 uart_frame_err=3 variant=ncp\r\n"
            "mg24_ver=2 rx_frames=1000 tx_frames=1000 fcs_drops=15 cca_fail=32 "
            "tx_aborted=2 acks_dropped=0 eusart_rxof=2 rx_fifo_ovf=0 active_ch=15 req_ch=15,20\r\n"
        )
        br_warn_res = evaluate_bridge_telemetry(
            parse_bridge_telem_input(br_warn_raw, source="warn.txt"),
            p99_rtt_ms=250.0,  # exact boundary -> WARN (split is strictly > 250.0)
            ot_rx_err_fcs=0,
        )
        check(
            "bridge_guardrail_warn_raw_and_blind_spot",
            br_warn_res.split_verdict == "WARN"
            and br_warn_res.go is True
            and br_warn_res.blind_spot_detected is True
            and br_warn_res.channel_mismatch is True
            and br_warn_res.fcs_drop_rate_pct == 1.5
            and br_warn_res.cca_fail_rate_pct == 3.2
            and br_warn_res.uart_overflow_total == 2
            and br_warn_res.usb_tx_drops_total == 1,
            f"verdict={br_warn_res.split_verdict}, warnings={br_warn_res.warnings}",
        )

        # 36. Bridge/MG24 guardrail: V1 does not fabricate cca_fail/tx_aborted rates
        br_v1_raw = (
            "mg24_ver=1 rx_frames=1000 tx_frames=500 fcs_drops=0 cca_fail=0 tx_aborted=0 "
            "acks_dropped=0 eusart_rxof=0 rx_fifo_ovf=0 active_ch=0 req_ch=0,0\r\n"
        )
        br_v1_res = evaluate_bridge_telemetry(parse_bridge_telem_input(br_v1_raw, source="v1.txt"))
        check(
            "bridge_guardrail_v1_na_cca_abort",
            br_v1_res.split_verdict == "OK"
            and br_v1_res.cca_fail_rate_pct is None
            and br_v1_res.tx_abort_rate_pct is None
            and "N/A (MG24 V1)" in format_bridge_markdown_section(br_v1_res),
            f"cca={br_v1_res.cca_fail_rate_pct}, abort={br_v1_res.tx_abort_rate_pct}",
        )

        # 37. Bridge/MG24 guardrail: SPLIT_RECOMMENDED triggers (CCA >= 5%, p99 > 250ms, persistent ovf >= 10)
        br_split_cca = evaluate_bridge_telemetry(
            parse_bridge_telem_input(
                json.dumps(
                    {"mg24_ver": 2, "rx_frames": 1000, "tx_frames": 1000, "fcs_drops": 0, "cca_fail": 50, "tx_aborted": 0}
                )
            )
        )
        check(
            "bridge_guardrail_split_cca_5pct",
            br_split_cca.split_verdict == "SPLIT_RECOMMENDED"
            and br_split_cca.go is False
            and br_split_cca.cca_fail_rate_pct == 5.0,
            f"verdict={br_split_cca.split_verdict}, triggers={br_split_cca.split_triggers}",
        )

        br_split_p99 = evaluate_bridge_telemetry(
            parse_bridge_telem_input(br_ok_json),
            p99_rtt_ms=250.1,
        )
        check(
            "bridge_guardrail_split_p99_gt_250",
            br_split_p99.split_verdict == "SPLIT_RECOMMENDED" and br_split_p99.go is False,
            f"verdict={br_split_p99.split_verdict}, triggers={br_split_p99.split_triggers}",
        )

        br_split_ovf = evaluate_bridge_telemetry(
            parse_bridge_telem_input(
                json.dumps(
                    {
                        "mg24_ver": 2,
                        "rx_frames": 1000,
                        "tx_frames": 1000,
                        "fcs_drops": 0,
                        "cca_fail": 0,
                        "tx_aborted": 0,
                        "eusart_rxof": 4,
                        "rx_fifo_ovf": 4,
                        "uart_rx_ovf": 2,
                    }
                )
            )
        )
        check(
            "bridge_guardrail_split_persistent_uart_ovf",
            br_split_ovf.split_verdict == "SPLIT_RECOMMENDED"
            and br_split_ovf.go is False
            and br_split_ovf.uart_overflow_total == 10,
            f"verdict={br_split_ovf.split_verdict}, ovf={br_split_ovf.uart_overflow_total}",
        )

        # 38. Bridge/MG24 guardrail: multi-sample JSON delta (sustained window) & counter reset fallback
        br_delta_json = json.dumps(
            [
                {"mg24_ver": 2, "rx_frames": 1000, "tx_frames": 1000, "fcs_drops": 10, "cca_fail": 10, "eusart_rxof": 0},
                {"mg24_ver": 2, "rx_frames": 2000, "tx_frames": 1200, "fcs_drops": 12, "cca_fail": 22, "eusart_rxof": 0},
            ]
        )
        # Delta: tx=200, cca=12 -> 6.0% -> SPLIT_RECOMMENDED
        br_delta_res = evaluate_bridge_telemetry(parse_bridge_telem_input(br_delta_json, source="delta.json"))
        check(
            "bridge_guardrail_multisample_delta_split",
            br_delta_res.split_verdict == "SPLIT_RECOMMENDED"
            and br_delta_res.telemetry.tx_frames == 200
            and br_delta_res.telemetry.cca_fail == 12
            and br_delta_res.cca_fail_rate_pct is not None
            and abs(br_delta_res.cca_fail_rate_pct - 6.0) < 0.001,
            f"verdict={br_delta_res.split_verdict}, cca={br_delta_res.cca_fail_rate_pct}",
        )

        # 39. Bridge/MG24 guardrail: timeout & CLI standalone + combined CSV integration
        br_to_res = evaluate_bridge_telemetry(
            parse_bridge_telem_input("mg24_telem=timeout\r\nchan_query=timeout\r\n")
        )
        check(
            "bridge_guardrail_timeout_warn_no_crash",
            br_to_res.split_verdict == "WARN" and br_to_res.go is True,
            f"verdict={br_to_res.split_verdict}, warnings={br_to_res.warnings}",
        )

        ok_file = root / "bridge_ok.json"
        ok_file.write_text(br_ok_json, encoding="utf-8")
        split_file = root / "bridge_split.json"
        split_file.write_text(br_delta_json, encoding="utf-8")
        rc_br_ok = main(["--bridge-telem", str(ok_file)])
        rc_br_split = main(["--bridge-telem", str(split_file)])
        rc_combo = main([str(go_csv), "--bridge-telem", str(ok_file)])
        rc_missing = main(["--bridge-telem", str(root / "does_not_exist.json")])
        err_res = evaluate_bridge_telemetry(_read_bridge_telem_source(str(root / "does_not_exist.json")))
        check(
            "bridge_guardrail_cli_exit_codes",
            rc_br_ok == 0
            and rc_br_split == 1
            and rc_combo == 0
            and rc_missing == 1
            and err_res.split_verdict == "ERROR"
            and err_res.go is False,
            f"rc_ok={rc_br_ok}, rc_split={rc_br_split}, rc_combo={rc_combo}, rc_missing={rc_missing}, err_verdict={err_res.split_verdict}",
        )

    if failures:
        print(f"\nSelf-test FAILED ({len(failures)} failure(s)).", file=sys.stderr)
        return 1
    print("\nAll zbt2_canary_check.py self-tests PASSED.")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate ZBT-2 Tier 3 soak/canary CSV logs or run a live OTBR "
            "post-update safety check (--live-otbr) against Go/No-Go thresholds."
        ),
        epilog=(
            "Examples:\n"
            "  CSV soak : python3 scripts/zbt2_canary_check.py soak.csv --min-duration-s 7200\n"
            "  Local    : python3 scripts/zbt2_canary_check.py --live-otbr --log-since 1h\n"
            "  HA SSH   : python3 scripts/zbt2_canary_check.py --live-otbr --ssh user@homeassistant.local --use-sudo --log-since 1h\n"
            "  Self-test: python3 scripts/zbt2_canary_check.py --self-test\n\n"
            "Exit codes: 0 = GO (PASS), 1 = NO-GO (FAIL), 2 = CLI usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "csv_file",
        nargs="?",
        type=pathlib.Path,
        help="Path to the soak/canary CSV log (matching docker/run_soak.sh format).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=pathlib.Path,
        default=None,
        help="Optional path to write the Markdown report in addition to stdout.",
    )
    parser.add_argument(
        "--max-dropouts",
        type=int,
        default=DEFAULT_MAX_DROPOUTS,
        help=f"Maximum allowed Thread dropouts (default: {DEFAULT_MAX_DROPOUTS}).",
    )
    parser.add_argument(
        "--max-rss-slope",
        type=float,
        default=DEFAULT_MAX_RSS_SLOPE_KB_PER_HR,
        help=f"Strict upper bound for VmRSS slope in KB/hr (default: {DEFAULT_MAX_RSS_SLOPE_KB_PER_HR}).",
    )
    parser.add_argument(
        "--max-fd-delta",
        type=int,
        default=DEFAULT_MAX_FD_DELTA,
        help=f"Maximum allowed open FD delta (default: {DEFAULT_MAX_FD_DELTA}).",
    )
    parser.add_argument(
        "--max-p99-rtt",
        type=float,
        default=DEFAULT_MAX_P99_RTT_MS,
        help=f"Strict upper bound for p99 RTT in ms (default: {DEFAULT_MAX_P99_RTT_MS}).",
    )
    parser.add_argument(
        "--min-duration-s",
        type=float,
        default=DEFAULT_MIN_DURATION_S,
        help=(
            f"Minimum required soak duration in seconds (default: {DEFAULT_MIN_DURATION_S:g}; "
            "0 disables the minimum-duration gate)."
        ),
    )
    parser.add_argument(
        "--max-rx-err-fcs",
        type=int,
        default=DEFAULT_MAX_RX_ERR_FCS,
        help=f"Maximum allowed hardware RX FCS errors when column present (default: {DEFAULT_MAX_RX_ERR_FCS}).",
    )
    parser.add_argument(
        "--max-rx-err-sec",
        type=int,
        default=DEFAULT_MAX_RX_ERR_SEC,
        help=f"Maximum allowed hardware RX security errors when column present (default: {DEFAULT_MAX_RX_ERR_SEC}).",
    )
    parser.add_argument(
        "--max-tx-err-cca-pct",
        type=float,
        default=DEFAULT_MAX_TX_ERR_CCA_PCT,
        help=f"Strict upper bound for hardware TX CCA error %% when column present (default: {DEFAULT_MAX_TX_ERR_CCA_PCT}).",
    )
    parser.add_argument(
        "--max-otbr-restarts",
        type=int,
        default=DEFAULT_MAX_OTBR_RESTARTS,
        help=f"Maximum allowed OTBR container restarts (default: {DEFAULT_MAX_OTBR_RESTARTS}).",
    )
    parser.add_argument(
        "--max-spinel-timeouts",
        type=int,
        default=DEFAULT_MAX_SPINEL_TIMEOUTS,
        help=f"Maximum allowed Spinel/RCP timeout events (default: {DEFAULT_MAX_SPINEL_TIMEOUTS}).",
    )
    parser.add_argument(
        "--min-mac-ack-rate",
        type=float,
        default=DEFAULT_MIN_MAC_ACK_RATE_PCT,
        help=f"Minimum required MAC ACK rate %% (default: {DEFAULT_MIN_MAC_ACK_RATE_PCT}).",
    )
    parser.add_argument(
        "--live-otbr",
        action="store_true",
        help="Run live OTBR post-update safety check against a Docker container instead of parsing a CSV.",
    )
    parser.add_argument(
        "--otbr-container",
        default=DEFAULT_OTBR_CONTAINER,
        help=f"OTBR Docker container name for --live-otbr (default: {DEFAULT_OTBR_CONTAINER}).",
    )
    parser.add_argument(
        "--ssh",
        dest="ssh_target",
        default=None,
        help="Optional SSH target (e.g. user@homeassistant.local) for --live-otbr.",
    )
    parser.add_argument(
        "--use-sudo",
        action="store_true",
        help="Prefix docker commands with sudo in --live-otbr mode (e.g. for HA SSH add-on).",
    )
    parser.add_argument(
        "--log-since",
        default=None,
        help="Optional `docker logs --since` duration/timestamp in --live-otbr mode (e.g. 1h).",
    )
    parser.add_argument(
        "--cmd-timeout",
        type=float,
        default=DEFAULT_CMD_TIMEOUT_S,
        help=f"Per-command timeout in seconds for --live-otbr (default: {DEFAULT_CMD_TIMEOUT_S}).",
    )
    parser.add_argument(
        "--allow-child",
        action="store_true",
        help="Allow Thread `child` state in --live-otbr mode (default requires `leader` or `router`).",
    )
    parser.add_argument(
        "--bridge-telem",
        default=None,
        help="Path to bridge/MG24 telemetry JSON (or raw 's'/'t'/'c' key=value lines), or '-' for stdin.",
    )
    parser.add_argument(
        "--p99-rtt-ms",
        type=float,
        default=None,
        help="Optional observed p99 RTT in ms for --bridge-telem guardrail evaluation (defaults to CSV p99 if provided).",
    )
    parser.add_argument(
        "--split-cca-fail-pct",
        type=float,
        default=DEFAULT_SPLIT_CCA_FAIL_PCT,
        help=f"Sustained MG24 CCA fail %% triggering SPLIT_RECOMMENDED (default: {DEFAULT_SPLIT_CCA_FAIL_PCT}).",
    )
    parser.add_argument(
        "--split-p99-latency-ms",
        type=float,
        default=DEFAULT_SPLIT_P99_LATENCY_MS,
        help=f"p99 latency ms triggering SPLIT_RECOMMENDED (default: {DEFAULT_SPLIT_P99_LATENCY_MS}).",
    )
    parser.add_argument(
        "--split-uart-ovf",
        type=int,
        default=DEFAULT_SPLIT_UART_OVF_COUNT,
        help=f"Persistent UART/FIFO overflow count triggering SPLIT_RECOMMENDED (default: {DEFAULT_SPLIT_UART_OVF_COUNT}).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in self-tests against synthetic GO/NO-GO CSV logs, OTBR snapshots, and bridge telemetry and exit.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.min_duration_s < 0:
        parser.error("--min-duration-s must be >= 0")

    thresholds = Thresholds(
        max_dropouts=args.max_dropouts,
        max_rss_slope_kb_per_hr=args.max_rss_slope,
        max_fd_delta=args.max_fd_delta,
        max_p99_rtt_ms=args.max_p99_rtt,
        min_duration_s=args.min_duration_s,
        max_rx_err_fcs=args.max_rx_err_fcs,
        max_rx_err_sec=args.max_rx_err_sec,
        max_tx_err_cca_pct=args.max_tx_err_cca_pct,
        max_otbr_restarts=args.max_otbr_restarts,
        max_spinel_timeouts=args.max_spinel_timeouts,
        min_mac_ack_rate_pct=args.min_mac_ack_rate,
        split_cca_fail_pct=args.split_cca_fail_pct,
        split_p99_latency_ms=args.split_p99_latency_ms,
        split_uart_ovf_count=args.split_uart_ovf,
    )

    if args.live_otbr:
        try:
            _validate_docker_arg("--otbr-container", args.otbr_container)
            if args.log_since is not None:
                _validate_log_since(args.log_since)
            if args.ssh_target is not None:
                _validate_ssh_target(args.ssh_target)
        except ValueError as exc:
            parser.error(str(exc))
        snapshot = collect_live_otbr_snapshot(
            container=args.otbr_container,
            ssh_target=args.ssh_target,
            use_sudo=args.use_sudo,
            log_since=args.log_since,
            timeout_s=args.cmd_timeout,
        )
        live_result = evaluate_otbr_snapshot(
            snapshot, thresholds=thresholds, allow_child=args.allow_child
        )
        report = format_otbr_markdown_report(
            live_result, thresholds=thresholds, allow_child=args.allow_child
        )
        overall_go = live_result.go
        if args.bridge_telem is not None:
            br_telem = _read_bridge_telem_source(args.bridge_telem)
            br_result = evaluate_bridge_telemetry(
                br_telem,
                thresholds=thresholds,
                p99_rtt_ms=args.p99_rtt_ms,
                ot_rx_err_fcs=snapshot.mac_rx_err_fcs,
            )
            report += "\n" + format_bridge_markdown_section(br_result, thresholds=thresholds)
            overall_go = overall_go and br_result.go
        sys.stdout.write(report)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(report)
        return 0 if overall_go else 1

    if args.csv_file is None:
        if args.bridge_telem is None:
            parser.error(
                "csv_file is required unless --self-test, --live-otbr, or --bridge-telem is specified"
            )
        br_telem = _read_bridge_telem_source(args.bridge_telem)
        br_result = evaluate_bridge_telemetry(
            br_telem,
            thresholds=thresholds,
            p99_rtt_ms=args.p99_rtt_ms,
        )
        report = format_bridge_markdown_report(br_result, thresholds=thresholds)
        sys.stdout.write(report)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(report)
        return 0 if br_result.go else 1

    result = evaluate_csv(args.csv_file, thresholds)
    report = format_markdown_report(result, thresholds)
    overall_go = result.go
    if args.bridge_telem is not None:
        br_telem = _read_bridge_telem_source(args.bridge_telem)
        br_result = evaluate_bridge_telemetry(
            br_telem,
            thresholds=thresholds,
            p99_rtt_ms=(args.p99_rtt_ms if args.p99_rtt_ms is not None else result.rtt_p99_ms),
            ot_rx_err_fcs=result.rx_err_fcs,
        )
        report += "\n" + format_bridge_markdown_section(br_result, thresholds=thresholds)
        overall_go = overall_go and br_result.go
    sys.stdout.write(report)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(report)

    return 0 if overall_go else 1


if __name__ == "__main__":
    sys.exit(main())
