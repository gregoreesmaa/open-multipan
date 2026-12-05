#!/usr/bin/env python3
"""ZBT-2 Tier 3 Canary & Soak Go/No-Go Evaluator.

Stdlib-only Python 3 script that parses a soak/canary CSV log (matching
``docker/run_soak.sh`` output) and evaluates the Tier 3 Go/No-Go thresholds:

  - Thread dropouts : == 0
  - VmRSS slope     : < 64.0 KB/hr (OLS linear regression)
  - FD delta        : <= 2 (final - initial open FDs)
  - p99 RTT         : < 150.0 ms

Exits 0 on GO, 1 on NO-GO, and 2 on CLI usage errors.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as dt
import math
import pathlib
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

HEALTHY_THREAD_STATES = frozenset({"leader", "router", "child"})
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

        timestamps: List[float] = []
        rss_pairs: List[Tuple[float, float]] = []
        fd_values: List[int] = []
        rtt_values: List[float] = []
        explicit_dropouts: List[int] = []
        rx_err_fcs_values: List[int] = []
        rx_err_sec_values: List[int] = []
        tx_err_cca_pct_values: List[float] = []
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

    if failures:
        print(f"\nSelf-test FAILED ({len(failures)} failure(s)).", file=sys.stderr)
        return 1
    print("\nAll zbt2_canary_check.py self-tests PASSED.")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate a ZBT-2 Tier 3 soak/canary CSV against Go/No-Go thresholds."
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
        "--self-test",
        action="store_true",
        help="Run built-in self-tests against synthetic GO/NO-GO CSV logs and exit.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.csv_file is None:
        parser.error("csv_file is required unless --self-test is specified")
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
    )
    result = evaluate_csv(args.csv_file, thresholds)
    report = format_markdown_report(result, thresholds)
    sys.stdout.write(report)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(report)

    return 0 if result.go else 1


if __name__ == "__main__":
    sys.exit(main())
