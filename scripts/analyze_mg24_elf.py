#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exact Cortex-M33 ISR Stack-Depth, Cycle-Count, and Memory-Budget Analyzer.

Analyzes an ARM Cortex-M33 ELF binary (e.g., EFR32MG24 open-multipan ZBT-2 RCP)
using GNU binutils (`arm-none-eabi-objdump`, `arm-none-eabi-nm`,
`arm-none-eabi-size`) to compute:

  1. Per-function Thumb-2 stack frame size and worst-case call-graph stack depth
     for key ISR, radio-callback, RCP main-loop, and RADIOAES functions.
  2. Exact instruction counts and conservative cycle / microsecond estimates at
     78 MHz (1.35 CPI + 120 cycles/block for RADIOAES hardware ECB).
  3. Exact Flash (`.text` + `.rodata`, total `text + data`) and static RAM
     (`.data` + `.bss`) utilization from `arm-none-eabi-size`.
  4. Hard fail-loud budget gates (non-zero exit on any violation):
       - Worst-case ISR call-graph stack depth < 3072 B
       - Combined bare-metal preemption stack  < 6144 B (max_thread + max_isr + 32 B HW exc out of 8192 B SL_STACK_SIZE)
       - Static RAM (.data + .bss)             < 65536 B (of 256 KiB SRAM)
       - Total Flash (text + data)             < 196608 B (of 1536 KiB Flash)

Python 3.8+ compatible, standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Constants & default budgets
# ---------------------------------------------------------------------------

CPU_FREQ_MHZ = 78.0
DEFAULT_CPI = 1.35
RADIOAES_CYCLES_PER_BLOCK = 120.0
# IEEE 802.15.4 Thread Enh-ACK AES-CCM* (MIC-32, ~15-25 B frame):
# B_0 (1) + AAD (1-2) + CTR S_0 (1) + payload (0-1) = 4 AES-128-ECB blocks.
ENH_ACK_AES_BLOCKS = 4

# Cortex-M33 basic hardware exception stacking frame (R0-R3, R12, LR, PC, xPSR).
CORTEX_M33_HW_EXC_FRAME_BYTES = 32
SL_STACK_SIZE_BYTES = 8192

DEFAULT_MAX_ISR_STACK_BYTES = 3072
DEFAULT_MAX_COMBINED_STACK_BYTES = 6144
DEFAULT_MAX_RAM_BYTES = 65536
DEFAULT_MAX_FLASH_BYTES = 196608

THREAD_STACK_FUNCTIONS = (
    "app_process_action",
    "open_multipan_rcp_tick",
    "open_multipan_rcp_feed_uart_bytes",
)

DOCKER_TOOLCHAIN_BIN = "/opt/toolchains/gcc-arm-none-eabi/bin"

TARGET_STACK_FUNCTIONS = (
    "rail_event_handler",
    "open_multipan_on_header_prefix",
    "open_multipan_on_frame_received",
    "open_multipan_rcp_tick",
    "open_multipan_rcp_feed_uart_bytes",
    "efr32_cryptoacc_aes128_ecb_encrypt_blocks",
    "sli_aes_crypt_ecb_radio",
)

# Indirect callback edges invoked via `blx rN` function-pointer table in
# `rail_event_handler` (registered by `open_multipan_rcp_init` -> `rail_hal_init`).
KNOWN_INDIRECT_CALLBACKS: Dict[str, Tuple[str, ...]] = {
    "rail_event_handler": (
        "open_multipan_on_header_prefix",
        "open_multipan_on_frame_received",
        "open_multipan_on_rx_abort",
    ),
}

# Actual AES/CCM* crypto functions (excluding generic `MultipanRcp<..., Efr32CryptoAccAes>`
# methods whose Rust mangled type parameters happen to contain `Efr32CryptoAccAes`).
CRYPTO_PATH_KEYWORDS = (
    "ccm_star",
    "aes_ccm",
    "efr32_cryptoacc_aes128",
    "sli_aes_",
    "sli_radioaes_",
    "mbedtls_",
    "sl_se_",
)

# Fallback ACK-building helpers skipped on the `on_frame_received` fast path
# (when `on_header_prefix` already pre-built the `PendingAckPlan`).
SLOW_PATH_ONLY_KEYWORDS = CRYPTO_PATH_KEYWORDS + (
    "build_ack_plan",
    "build_enh_ack",
    "parse_header_prefix",
    "match_unicast_pan",
)

# Opaque Silabs SDK blobs (`sli_rail_*` binary radio driver, one-time SE/mbedTLS
# init, panic cold paths) excluded from tight per-invocation timing sums
# (still included in worst-case stack-depth call graph!).
OPAQUE_SDK_PREFIXES = (
    "sli_rail_",
    "sl_se_",
    "sli_se_",
    "mbedtls_",
)
COLD_PANIC_KEYWORDS = (
    "panicking",
    "unwrap_failed",
    "slice_index_fail",
)

# ---------------------------------------------------------------------------
# Regexes for objdump / size / nm parsing
# ---------------------------------------------------------------------------

FUNC_HEADER_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
INSN_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{4}(?:\s+[0-9a-fA-F]{4})?)\s+(\S+)(?:\s+(.*))?$"
)
DATA_DIRECTIVE_RE = re.compile(r"^\.(?:word|short|byte|hword|long|quad|ascii|asciz)$")
BRANCH_TARGET_RE = re.compile(r"<([^>+]+)(?:\+0x[0-9a-fA-F]+)?>")
BRANCH_TARGET_EXACT_RE = re.compile(r"<([^>+]+)>")
IMM_RE = re.compile(r"#(-?(?:0x[0-9a-fA-F]+|\d+))")
REGLIST_RE = re.compile(r"\{([^}]+)\}")
PREINDEX_SP_RE = re.compile(r"\[\s*sp\s*,\s*#(-?(?:0x[0-9a-fA-F]+|\d+))\s*\]!")

# Call mnemonics (direct calls that preserve caller's stack frame)
CALL_MNEMONICS = frozenset(("bl", "bl.w", "blx"))
# Unconditional branch mnemonics that may represent tail calls to another function
TAIL_BRANCH_MNEMONICS = frozenset(("b", "b.n", "b.w"))


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class FunctionInfo:
    name: str
    start_addr: int
    instruction_count: int = 0
    frame_bytes: int = 0
    sp_ops: List[Tuple[str, int]] = field(default_factory=list)
    callees: Set[str] = field(default_factory=set)
    tail_callees: Set[str] = field(default_factory=set)
    has_indirect_call: bool = False
    has_dynamic_sp: bool = False


@dataclass
class SizeReport:
    sections: Dict[str, Tuple[int, int]]  # name -> (size, addr)
    text_bytes: int
    rodata_bytes: int
    data_bytes: int
    bss_bytes: int
    stack_bytes: int
    heap_bytes: int
    berkeley_text: int
    berkeley_data: int
    berkeley_bss: int

    @property
    def text_plus_rodata(self) -> int:
        return self.text_bytes + self.rodata_bytes

    @property
    def static_ram_bytes(self) -> int:
        return self.data_bytes + self.bss_bytes

    @property
    def total_flash_bytes(self) -> int:
        return self.berkeley_text + self.berkeley_data


# ---------------------------------------------------------------------------
# Thumb-2 parsing helpers
# ---------------------------------------------------------------------------


def _strip_comment(operands: str) -> str:
    """Strip objdump trailing `@ ...` or `; ...` comments."""
    for sep in ("@", ";"):
        idx = operands.find(sep)
        if idx != -1:
            operands = operands[:idx]
    return operands.strip()


def _parse_int(token: str) -> int:
    token = token.strip()
    if token.startswith("-0x") or token.startswith("-0X"):
        return -int(token[3:], 16)
    if token.startswith("0x") or token.startswith("0X"):
        return int(token[2:], 16)
    return int(token, 10)


def _count_reglist_bytes(reglist_text: str, is_vfp: bool = False) -> int:
    """Return total byte size pushed/popped by a Thumb-2 register list."""
    total = 0
    for raw_item in reglist_text.split(","):
        item = raw_item.strip().lower()
        if not item:
            continue
        if "-" in item:
            lo_str, hi_str = [p.strip() for p in item.split("-", 1)]
            lo_m = re.match(r"^([rsd])(\d+)$", lo_str)
            hi_m = re.match(r"^([rsd])(\d+)$", hi_str)
            if lo_m and hi_m and lo_m.group(1) == hi_m.group(1):
                prefix = lo_m.group(1)
                count = int(hi_m.group(2)) - int(lo_m.group(2)) + 1
                width = 8 if prefix == "d" else 4
                total += max(0, count) * width
                continue
        if is_vfp and item.startswith("d"):
            total += 8
        else:
            total += 4
    return total


def parse_sp_delta(mnemonic: str, operands: str) -> Tuple[int, bool]:
    """Return `(stack_alloc_bytes, is_dynamic)` for a Thumb-2 instruction.

    Positive return value = stack grows (allocates bytes, SP decreases).
    Negative return value = stack shrinks (deallocates bytes, SP increases).
    Zero = does not modify SP.
    """
    op = mnemonic.lower()
    args = _strip_comment(operands).lower()

    # push / push.w {r4, ..., lr}
    if op in ("push", "push.w"):
        m = REGLIST_RE.search(args)
        if m:
            return _count_reglist_bytes(m.group(1), is_vfp=False), False
        return 0, False

    # pop / pop.w {r4, ..., pc}
    if op in ("pop", "pop.w"):
        m = REGLIST_RE.search(args)
        if m:
            return -_count_reglist_bytes(m.group(1), is_vfp=False), False
        return 0, False

    # stmdb / stmfd sp!, {reglist}
    if op in ("stmdb", "stmdb.w", "stmfd", "stmfd.w"):
        if args.startswith("sp!"):
            m = REGLIST_RE.search(args)
            if m:
                return _count_reglist_bytes(m.group(1), is_vfp=False), False
        return 0, False

    # ldmia / ldmfd / ldm sp!, {reglist}
    if op in ("ldmia", "ldmia.w", "ldmfd", "ldmfd.w", "ldm", "ldm.w"):
        if args.startswith("sp!"):
            m = REGLIST_RE.search(args)
            if m:
                return -_count_reglist_bytes(m.group(1), is_vfp=False), False
        return 0, False

    # vpush / vpush.64 / vpush.32 {d8-d15} or {s16-s31}
    if op.startswith("vpush"):
        m = REGLIST_RE.search(args)
        if m:
            return _count_reglist_bytes(m.group(1), is_vfp=True), False
        return 0, False

    # vpop / vpop.64 / vpop.32
    if op.startswith("vpop"):
        m = REGLIST_RE.search(args)
        if m:
            return -_count_reglist_bytes(m.group(1), is_vfp=True), False
        return 0, False

    # sub / sub.w / subw / subs / subs.w sp, [sp,] #imm
    if op in ("sub", "sub.w", "subw", "subs", "subs.w"):
        parts = [p.strip() for p in args.split(",")]
        if parts and parts[0] == "sp":
            m = IMM_RE.search(parts[-1])
            if m:
                return _parse_int(m.group(1)), False
            # Dynamic SP subtraction: e.g. `sub sp, sp, r3`
            return 0, True
        return 0, False

    # add / add.w / addw / adds / adds.w sp, [sp,] #imm
    if op in ("add", "add.w", "addw", "adds", "adds.w"):
        parts = [p.strip() for p in args.split(",")]
        if parts and parts[0] == "sp":
            m = IMM_RE.search(parts[-1])
            if m:
                return -_parse_int(m.group(1)), False
        return 0, False

    # Pre-indexed store to SP: `str r4, [sp, #-4]!` or `strd r4, r5, [sp, #-8]!`
    if op.startswith("str") and "sp" in args and "!" in args:
        m = PREINDEX_SP_RE.search(args)
        if m:
            offset = _parse_int(m.group(1))
            if offset < 0:
                return -offset, False
        return 0, False

    # Post-indexed load from SP: `ldr r4, [sp], #4`
    if op.startswith("ldr") and "[sp]," in args.replace(" ", ""):
        m = IMM_RE.search(args)
        if m:
            offset = _parse_int(m.group(1))
            if offset > 0:
                return -offset, False
        return 0, False

    return 0, False


def parse_disassembly(disasm_text: str) -> Dict[str, FunctionInfo]:
    """Parse `arm-none-eabi-objdump -d` output into a map of FunctionInfo."""
    functions: Dict[str, FunctionInfo] = {}
    current: Optional[FunctionInfo] = None
    running_sp = 0
    peak_sp = 0

    def _finish_current() -> None:
        nonlocal current, running_sp, peak_sp
        if current is not None:
            current.frame_bytes = peak_sp

    for line in disasm_text.splitlines():
        hdr = FUNC_HEADER_RE.match(line)
        if hdr:
            _finish_current()
            addr = int(hdr.group(1), 16)
            name = hdr.group(2)
            current = FunctionInfo(name=name, start_addr=addr)
            functions[name] = current
            running_sp = 0
            peak_sp = 0
            continue

        if current is None:
            continue

        m = INSN_LINE_RE.match(line)
        if not m:
            continue

        mnemonic = m.group(3)
        operands = m.group(4) or ""

        # Skip inline literal pool directives (.word, .short, .byte, ...)
        if DATA_DIRECTIVE_RE.match(mnemonic.lower()):
            continue

        current.instruction_count += 1

        # Track SP frame depth
        delta, is_dynamic = parse_sp_delta(mnemonic, operands)
        if is_dynamic:
            current.has_dynamic_sp = True
        if delta != 0:
            current.sp_ops.append((f"{mnemonic} {_strip_comment(operands)}".strip(), delta))
            running_sp = max(0, running_sp + delta)
            if running_sp > peak_sp:
                peak_sp = running_sp

        # Track direct & indirect calls
        op_l = mnemonic.lower()
        if op_l in CALL_MNEMONICS:
            t = BRANCH_TARGET_RE.search(operands)
            if t:
                target_name = t.group(1)
                if target_name != current.name:
                    current.callees.add(target_name)
            elif op_l == "blx":
                current.has_indirect_call = True
        elif op_l in TAIL_BRANCH_MNEMONICS:
            # Tail call to another function (exact symbol, no +0x offset)
            t = BRANCH_TARGET_EXACT_RE.search(operands)
            if t:
                target_name = t.group(1)
                if target_name != current.name:
                    current.tail_callees.add(target_name)

    _finish_current()
    return functions


def inject_known_indirect_callbacks(
    functions: Dict[str, FunctionInfo],
    callback_map: Optional[Dict[str, Tuple[str, ...]]] = None,
) -> Dict[str, List[str]]:
    """Wire known runtime-registered indirect callbacks into the call graph."""
    cmap = KNOWN_INDIRECT_CALLBACKS if callback_map is None else callback_map
    injected: Dict[str, List[str]] = {}
    for caller, targets in cmap.items():
        fn = functions.get(caller)
        if fn is None or not fn.has_indirect_call:
            continue
        added: List[str] = []
        for tgt in targets:
            if tgt in functions and tgt not in fn.callees:
                fn.callees.add(tgt)
                added.append(tgt)
        if added:
            injected[caller] = added
    return injected


# ---------------------------------------------------------------------------
# Call-graph stack depth & cycle analysis
# ---------------------------------------------------------------------------


def compute_max_stack_depth(
    root: str,
    functions: Dict[str, FunctionInfo],
) -> Tuple[int, List[str], List[str]]:
    """Compute worst-case call-graph stack depth from `root`.

    Returns `(max_bytes, worst_chain, warnings)`.
    Handles cycles safely via DFS active-stack tracking.
    For `bl` calls, adds `caller.frame_bytes + callee_depth`.
    For tail calls (`b`/`b.w` to another symbol), conservatively uses
    `max(caller.frame_bytes, callee_depth)` unless caller has no epilogue
    (in which case `caller.frame_bytes + callee_depth`).
    """
    memo: Dict[str, Tuple[int, List[str]]] = {}
    warnings: List[str] = []

    def _dfs(name: str, visiting: Set[str]) -> Tuple[int, List[str]]:
        if name in memo:
            return memo[name]
        fn = functions.get(name)
        if fn is None:
            return 0, [f"{name}(external)"]
        if fn.has_dynamic_sp:
            warnings.append(f"dynamic SP modification detected in {name}")

        best_total = fn.frame_bytes
        best_chain = [f"{name}({fn.frame_bytes}B)"]

        visiting.add(name)

        for callee in sorted(fn.callees):
            if callee in visiting:
                warnings.append(f"cycle detected: {name} -> {callee}")
                continue
            c_depth, c_chain = _dfs(callee, visiting)
            total = fn.frame_bytes + c_depth
            if total > best_total:
                best_total = total
                best_chain = [f"{name}({fn.frame_bytes}B)"] + c_chain

        # For tail-calls (e.g. `b.w` after pop, or outlined helper calls):
        # if the function popped before tail-calling, its frame is freed;
        # if it did NOT pop (no negative sp_op), conservatively add frame_bytes.
        has_epilogue = any(delta < 0 for _, delta in fn.sp_ops)
        for callee in sorted(fn.tail_callees):
            if callee in visiting:
                warnings.append(f"cycle detected: {name} -> {callee}")
                continue
            c_depth, c_chain = _dfs(callee, visiting)
            total = c_depth if has_epilogue else (fn.frame_bytes + c_depth)
            if total > best_total:
                best_total = total
                tag = f"{name}({fn.frame_bytes}B,tail)" if has_epilogue else f"{name}({fn.frame_bytes}B)"
                best_chain = [tag] + c_chain

        visiting.remove(name)
        memo[name] = (best_total, best_chain)
        return best_total, best_chain

    if root not in functions:
        return 0, [], [f"symbol not found: {root}"]
    depth, chain = _dfs(root, set())
    return depth, chain, warnings


def _is_crypto_path_symbol(name: str) -> bool:
    low = name.lower()
    return any(k in low for k in CRYPTO_PATH_KEYWORDS)


def _is_slow_path_only_symbol(name: str) -> bool:
    low = name.lower()
    return any(k in low for k in SLOW_PATH_ONLY_KEYWORDS)


def _is_opaque_sdk_or_cold(name: str) -> bool:
    low = name.lower()
    if any(low.startswith(p) for p in OPAQUE_SDK_PREFIXES):
        return True
    return any(k in low for k in COLD_PANIC_KEYWORDS)


def collect_reachable_instructions(
    root: str,
    functions: Dict[str, FunctionInfo],
    exclude_slow_path: bool = False,
    exclude_opaque_sdk: bool = True,
) -> Tuple[int, int, List[str]]:
    """Return `(self_insns, reachable_total_insns, reachable_names)` for `root`.

    Uses a bounded static reachability sum (each unique reachable function
    counted once) as an upper-bound proxy for single-invocation execution.
    """
    fn = functions.get(root)
    if fn is None:
        return 0, 0, []

    visited: Set[str] = set()
    order: List[str] = []

    def _walk(name: str) -> None:
        if name in visited or name not in functions:
            return
        if name != root:
            if exclude_slow_path and _is_slow_path_only_symbol(name):
                return
            if exclude_opaque_sdk and _is_opaque_sdk_or_cold(name):
                return
        visited.add(name)
        order.append(name)
        cur = functions[name]
        for callee in sorted(cur.callees | cur.tail_callees):
            _walk(callee)

    _walk(root)
    total = sum(functions[n].instruction_count for n in order)
    return fn.instruction_count, total, order


def estimate_cycles_and_us(
    instruction_count: int,
    aes_blocks: int = 0,
    cpi: float = DEFAULT_CPI,
    freq_mhz: float = CPU_FREQ_MHZ,
) -> Tuple[float, float]:
    """Return `(estimated_cycles, estimated_us)` at `freq_mhz`."""
    cycles = instruction_count * cpi + aes_blocks * RADIOAES_CYCLES_PER_BLOCK
    us = cycles / freq_mhz
    return cycles, us


# ---------------------------------------------------------------------------
# `arm-none-eabi-size` parsing
# ---------------------------------------------------------------------------


def parse_size_outputs(sysv_text: str, berkeley_text: str) -> SizeReport:
    """Parse both `arm-none-eabi-size -A` (SysV) and `arm-none-eabi-size` (Berkeley)."""
    sections: Dict[str, Tuple[int, int]] = {}
    for line in sysv_text.splitlines():
        m = re.match(r"^(\S+)\s+(\d+)\s+(\d+)\s*$", line.strip())
        if m:
            sec_name = m.group(1)
            sec_size = int(m.group(2))
            sec_addr = int(m.group(3))
            if sec_name != "Total":
                sections[sec_name] = (sec_size, sec_addr)

    b_text = b_data = b_bss = 0
    for line in berkeley_text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+[0-9a-fA-F]+\s+", line)
        if m:
            b_text = int(m.group(1))
            b_data = int(m.group(2))
            b_bss = int(m.group(3))
            break

    text_bytes = sections.get(".text", (0, 0))[0]
    rodata_bytes = sections.get(".rodata", (0, 0))[0]
    data_bytes = sections.get(".data", (0, 0))[0]
    bss_bytes = sections.get(".bss", (0, 0))[0]
    stack_bytes = sections.get(".stack", (0, 0))[0]
    heap_bytes = sections.get(".memory_manager_heap", (0, 0))[0]

    # Fallback if Berkeley output was empty
    if b_text == 0 and text_bytes > 0:
        b_text = (
            text_bytes
            + rodata_bytes
            + sections.get(".vectors", (0, 0))[0]
            + sections.get(".ARM.exidx", (0, 0))[0]
        )
    if b_data == 0 and data_bytes > 0:
        b_data = data_bytes + sections.get(".copy.table", (0, 0))[0]
    if b_bss == 0 and bss_bytes > 0:
        b_bss = bss_bytes + stack_bytes + heap_bytes

    return SizeReport(
        sections=sections,
        text_bytes=text_bytes,
        rodata_bytes=rodata_bytes,
        data_bytes=data_bytes,
        bss_bytes=bss_bytes,
        stack_bytes=stack_bytes,
        heap_bytes=heap_bytes,
        berkeley_text=b_text,
        berkeley_data=b_data,
        berkeley_bss=b_bss,
    )


# ---------------------------------------------------------------------------
# Tool discovery & execution
# ---------------------------------------------------------------------------


def resolve_tool(explicit: Optional[str], default_name: str) -> str:
    if explicit:
        return explicit
    found = shutil.which(default_name)
    if found:
        return found
    candidate = os.path.join(DOCKER_TOOLCHAIN_BIN, default_name)
    if os.path.isfile(candidate):
        return candidate
    raise FileNotFoundError(
        f"Could not locate '{default_name}' on PATH or in {DOCKER_TOOLCHAIN_BIN}. "
        f"Install gcc-arm-none-eabi, pass --{default_name.split('-')[-1]} explicitly, "
        f"or run inside ghcr.io/nabucasa/silabs-firmware-builder:latest."
    )


def run_tool(cmd: Sequence[str]) -> str:
    proc = subprocess.run(
        list(cmd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n{proc.stderr}"
        )
    return proc.stdout


# ---------------------------------------------------------------------------
# Analysis orchestration & budget gates
# ---------------------------------------------------------------------------


def analyze_elf(
    elf_path: str,
    objdump_bin: str,
    size_bin: str,
    nm_bin: str,
    max_isr_stack: int = DEFAULT_MAX_ISR_STACK_BYTES,
    max_combined_stack: int = DEFAULT_MAX_COMBINED_STACK_BYTES,
    max_ram: int = DEFAULT_MAX_RAM_BYTES,
    max_flash: int = DEFAULT_MAX_FLASH_BYTES,
) -> Tuple[Dict[str, object], bool]:
    if not os.path.isfile(elf_path):
        raise FileNotFoundError(f"ELF file not found: {elf_path}")

    disasm_text = run_tool([objdump_bin, "-d", elf_path])
    size_sysv = run_tool([size_bin, "-A", elf_path])
    size_berkeley = run_tool([size_bin, elf_path])
    nm_text = run_tool([nm_bin, "-S", elf_path])

    functions = parse_disassembly(disasm_text)
    injected_callbacks = inject_known_indirect_callbacks(functions)
    sizes = parse_size_outputs(size_sysv, size_berkeley)

    # Parse symbol sizes from `nm -S` for cross-reference
    nm_sizes: Dict[str, int] = {}
    for line in nm_text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and len(parts[1]) == 8:
            try:
                nm_sizes[parts[3]] = int(parts[1], 16)
            except ValueError:
                pass

    # 1. Per-function stack frame & worst-case call-graph depth
    stack_results: Dict[str, Dict[str, object]] = {}
    for fn_name in TARGET_STACK_FUNCTIONS:
        fn = functions.get(fn_name)
        depth, chain, warns = compute_max_stack_depth(fn_name, functions)
        stack_results[fn_name] = {
            "present": fn is not None,
            "frame_bytes": fn.frame_bytes if fn else None,
            "max_callgraph_bytes": depth if fn else None,
            "worst_chain": chain,
            "instruction_count": fn.instruction_count if fn else None,
            "nm_size_bytes": nm_sizes.get(fn_name),
            "warnings": warns,
        }

    # 2. Cycle & microsecond estimates at 78 MHz
    timing_results: Dict[str, Dict[str, object]] = {}

    # 2a. open_multipan_on_header_prefix (includes header parse + ACK plan + CCM* pre-build)
    hp_self, hp_reach, hp_fns = collect_reachable_instructions(
        "open_multipan_on_header_prefix",
        functions,
        exclude_slow_path=False,
        exclude_opaque_sdk=True,
    )
    hp_self_cyc, hp_self_us = estimate_cycles_and_us(hp_self)
    hp_reach_noaes_cyc, hp_reach_noaes_us = estimate_cycles_and_us(hp_reach, aes_blocks=0)
    hp_reach_ccm_cyc, hp_reach_ccm_us = estimate_cycles_and_us(
        hp_reach, aes_blocks=ENH_ACK_AES_BLOCKS
    )
    timing_results["open_multipan_on_header_prefix"] = {
        "self_insns": hp_self,
        "self_cycles": round(hp_self_cyc, 1),
        "self_us": round(hp_self_us, 2),
        "reachable_insns": hp_reach,
        "reachable_cycles_imm_ack": round(hp_reach_noaes_cyc, 1),
        "reachable_us_imm_ack": round(hp_reach_noaes_us, 2),
        "reachable_cycles_enh_ack_ccm": round(hp_reach_ccm_cyc, 1),
        "reachable_us_enh_ack_ccm": round(hp_reach_ccm_us, 2),
        "reachable_funcs": len(hp_fns),
    }

    # 2b. open_multipan_on_frame_received (fast path = pre-built plan hit; slow path = fallback CCM*)
    fr_self, fr_fast_reach, fr_fast_fns = collect_reachable_instructions(
        "open_multipan_on_frame_received",
        functions,
        exclude_slow_path=True,
        exclude_opaque_sdk=True,
    )
    _, fr_slow_reach, fr_slow_fns = collect_reachable_instructions(
        "open_multipan_on_frame_received",
        functions,
        exclude_slow_path=False,
        exclude_opaque_sdk=True,
    )
    fr_fast_self_cyc, fr_fast_self_us = estimate_cycles_and_us(fr_self, aes_blocks=0)
    fr_fast_reach_cyc, fr_fast_reach_us = estimate_cycles_and_us(fr_fast_reach, aes_blocks=0)
    fr_slow_reach_cyc, fr_slow_reach_us = estimate_cycles_and_us(
        fr_slow_reach, aes_blocks=ENH_ACK_AES_BLOCKS
    )
    timing_results["open_multipan_on_frame_received_fast_path"] = {
        "self_insns": fr_self,
        "self_cycles": round(fr_fast_self_cyc, 1),
        "self_us": round(fr_fast_self_us, 2),
        "reachable_insns": fr_fast_reach,
        "reachable_cycles": round(fr_fast_reach_cyc, 1),
        "reachable_us": round(fr_fast_reach_us, 2),
        "aes_blocks": 0,
        "reachable_funcs": len(fr_fast_fns),
    }
    timing_results["open_multipan_on_frame_received_slow_path_ccm"] = {
        "self_insns": fr_self,
        "reachable_insns": fr_slow_reach,
        "aes_blocks": ENH_ACK_AES_BLOCKS,
        "radioaes_cycles": int(ENH_ACK_AES_BLOCKS * RADIOAES_CYCLES_PER_BLOCK),
        "reachable_cycles": round(fr_slow_reach_cyc, 1),
        "reachable_us": round(fr_slow_reach_us, 2),
        "reachable_funcs": len(fr_slow_fns),
    }

    # 2c. rail_event_handler (self + with callbacks, excluding opaque sli_rail_* blobs)
    reh_self, reh_reach, reh_fns = collect_reachable_instructions(
        "rail_event_handler",
        functions,
        exclude_slow_path=False,
        exclude_opaque_sdk=True,
    )
    reh_self_cyc, reh_self_us = estimate_cycles_and_us(reh_self)
    reh_reach_cyc, reh_reach_us = estimate_cycles_and_us(
        reh_reach, aes_blocks=ENH_ACK_AES_BLOCKS
    )
    timing_results["rail_event_handler"] = {
        "self_insns": reh_self,
        "self_cycles": round(reh_self_cyc, 1),
        "self_us": round(reh_self_us, 2),
        "reachable_insns_with_callbacks": reh_reach,
        "reachable_cycles_with_ccm": round(reh_reach_cyc, 1),
        "reachable_us_with_ccm": round(reh_reach_us, 2),
        "reachable_funcs": len(reh_fns),
    }

    # 3. Budget gates
    isr_callgraph_bytes = int(stack_results["rail_event_handler"]["max_callgraph_bytes"] or 0)
    isr_total_with_hw_exc = isr_callgraph_bytes + CORTEX_M33_HW_EXC_FRAME_BYTES

    thread_candidates: Dict[str, int] = {}
    for fn_name in THREAD_STACK_FUNCTIONS:
        if fn_name in stack_results and stack_results[fn_name]["present"]:
            thread_candidates[fn_name] = int(stack_results[fn_name]["max_callgraph_bytes"] or 0)
        elif fn_name in functions:
            d, _, _ = compute_max_stack_depth(fn_name, functions)
            thread_candidates[fn_name] = d
    max_thread_stack_bytes = max(thread_candidates.values()) if thread_candidates else 0
    combined_stack_bytes = (
        max_thread_stack_bytes + isr_callgraph_bytes + CORTEX_M33_HW_EXC_FRAME_BYTES
    )

    gates = [
        {
            "name": "ISR worst-case stack depth (rail_event_handler -> Rust callbacks + 32B HW exc)",
            "measured": isr_total_with_hw_exc,
            "callgraph_only": isr_callgraph_bytes,
            "limit": max_isr_stack,
            "sl_stack_size": SL_STACK_SIZE_BYTES,
            "headroom_in_sl_stack": SL_STACK_SIZE_BYTES - isr_total_with_hw_exc,
            "passed": (
                stack_results["rail_event_handler"]["present"]
                and isr_total_with_hw_exc < max_isr_stack
            ),
        },
        {
            "name": "Combined bare-metal preemption stack (max_thread + max_isr + 32B HW exc)",
            "measured": combined_stack_bytes,
            "max_thread_stack": max_thread_stack_bytes,
            "max_isr_stack": isr_callgraph_bytes,
            "limit": max_combined_stack,
            "sl_stack_size": SL_STACK_SIZE_BYTES,
            "headroom_in_sl_stack": SL_STACK_SIZE_BYTES - combined_stack_bytes,
            "passed": (
                stack_results["rail_event_handler"]["present"]
                and bool(thread_candidates)
                and combined_stack_bytes < max_combined_stack
            ),
        },
        {
            "name": "Static RAM (.data + .bss)",
            "measured": sizes.static_ram_bytes,
            "limit": max_ram,
            "passed": sizes.static_ram_bytes < max_ram,
        },
        {
            "name": "Total Flash (text + data)",
            "measured": sizes.total_flash_bytes,
            "limit": max_flash,
            "passed": sizes.total_flash_bytes < max_flash,
        },
    ]

    all_passed = all(bool(g["passed"]) for g in gates)

    report: Dict[str, object] = {
        "elf": elf_path,
        "total_functions_parsed": len(functions),
        "injected_indirect_callbacks": injected_callbacks,
        "assumptions": {
            "cpu_freq_mhz": CPU_FREQ_MHZ,
            "cpi": DEFAULT_CPI,
            "radioaes_cycles_per_block": RADIOAES_CYCLES_PER_BLOCK,
            "enh_ack_aes_blocks": ENH_ACK_AES_BLOCKS,
            "cortex_m33_hw_exc_frame_bytes": CORTEX_M33_HW_EXC_FRAME_BYTES,
        },
        "stack_analysis": stack_results,
        "timing_analysis": timing_results,
        "memory": {
            "text_bytes": sizes.text_bytes,
            "rodata_bytes": sizes.rodata_bytes,
            "text_plus_rodata_bytes": sizes.text_plus_rodata,
            "data_bytes": sizes.data_bytes,
            "bss_bytes": sizes.bss_bytes,
            "static_ram_bytes": sizes.static_ram_bytes,
            "stack_section_bytes": sizes.stack_bytes,
            "memory_manager_heap_bytes": sizes.heap_bytes,
            "berkeley_text_bytes": sizes.berkeley_text,
            "berkeley_data_bytes": sizes.berkeley_data,
            "berkeley_bss_bytes": sizes.berkeley_bss,
            "total_flash_bytes": sizes.total_flash_bytes,
        },
        "gates": gates,
        "all_gates_passed": all_passed,
    }
    return report, all_passed


def print_human_report(report: Dict[str, object]) -> None:
    print("=" * 78)
    print(f"Cortex-M33 ELF Analysis: {report['elf']}")
    print(f"Parsed functions: {report['total_functions_parsed']}")
    injected = report["injected_indirect_callbacks"]
    if injected:
        for caller, tgts in injected.items():
            print(f"Indirect ISR callbacks wired: {caller} -> {', '.join(tgts)}")
    print("=" * 78)

    print("\n[1] Per-Function Stack Frame & Worst-Case Call-Graph Depth")
    print(f"{'Function':<44} {'Frame':>7} {'MaxCG':>7} {'Insns':>6}")
    print("-" * 78)
    stack_analysis = report["stack_analysis"]
    for fn_name, info in stack_analysis.items():
        if not info["present"]:
            print(f"{fn_name:<44} {'MISSING':>7} {'-':>7} {'-':>6}")
            continue
        print(
            f"{fn_name:<44} {info['frame_bytes']:>6}B "
            f"{info['max_callgraph_bytes']:>6}B {info['instruction_count']:>6}"
        )
        chain_str = " -> ".join(info["worst_chain"])
        print(f"    chain: {chain_str}")
        for w in info["warnings"]:
            print(f"    WARN:  {w}")

    print("\n[2] Exact Instruction Count & Estimated Cycles / us @ 78 MHz (1.35 CPI)")
    print("-" * 78)
    timing = report["timing_analysis"]
    hp = timing["open_multipan_on_header_prefix"]
    print(
        f"open_multipan_on_header_prefix:\n"
        f"    self:          {hp['self_insns']:>4} insns  ~{hp['self_cycles']:>7.1f} cyc  ~{hp['self_us']:>6.2f} us\n"
        f"    app (Imm-ACK): {hp['reachable_insns']:>4} insns  ~{hp['reachable_cycles_imm_ack']:>7.1f} cyc  ~{hp['reachable_us_imm_ack']:>6.2f} us ({hp['reachable_funcs']} funcs)\n"
        f"    app (Enh-ACK): {hp['reachable_insns']:>4} insns  ~{hp['reachable_cycles_enh_ack_ccm']:>7.1f} cyc  ~{hp['reachable_us_enh_ack_ccm']:>6.2f} us (+4 RADIOAES blks)"
    )
    fr_f = timing["open_multipan_on_frame_received_fast_path"]
    print(
        f"open_multipan_on_frame_received (fast path, no AES):\n"
        f"    self:      {fr_f['self_insns']:>4} insns  ~{fr_f['self_cycles']:>7.1f} cyc  ~{fr_f['self_us']:>6.2f} us\n"
        f"    reachable: {fr_f['reachable_insns']:>4} insns  ~{fr_f['reachable_cycles']:>7.1f} cyc  ~{fr_f['reachable_us']:>6.2f} us ({fr_f['reachable_funcs']} funcs)"
    )
    fr_s = timing["open_multipan_on_frame_received_slow_path_ccm"]
    print(
        f"open_multipan_on_frame_received (slow path, CCM* +{fr_s['aes_blocks']} RADIOAES blks = +{fr_s['radioaes_cycles']} cyc):\n"
        f"    reachable: {fr_s['reachable_insns']:>4} insns  ~{fr_s['reachable_cycles']:>7.1f} cyc  ~{fr_s['reachable_us']:>6.2f} us ({fr_s['reachable_funcs']} funcs)"
    )
    reh = timing["rail_event_handler"]
    print(
        f"rail_event_handler:\n"
        f"    self:      {reh['self_insns']:>4} insns  ~{reh['self_cycles']:>7.1f} cyc  ~{reh['self_us']:>6.2f} us\n"
        f"    w/ cb+CCM: {reh['reachable_insns_with_callbacks']:>4} insns  ~{reh['reachable_cycles_with_ccm']:>7.1f} cyc  ~{reh['reachable_us_with_ccm']:>6.2f} us ({reh['reachable_funcs']} funcs)"
    )

    mem = report["memory"]
    print("\n[3] Flash & RAM Utilization (arm-none-eabi-size)")
    print("-" * 78)
    print(f"  .text + .rodata (Flash):  {mem['text_plus_rodata_bytes']:>8} B  (.text={mem['text_bytes']}, .rodata={mem['rodata_bytes']})")
    print(f"  Total Flash (text+data):  {mem['total_flash_bytes']:>8} B  ({mem['total_flash_bytes'] / 1024.0:.2f} KiB / 1536 KiB)")
    print(f"  Static RAM (.data+.bss):  {mem['static_ram_bytes']:>8} B  ({mem['static_ram_bytes'] / 1024.0:.2f} KiB / 256 KiB; .data={mem['data_bytes']}, .bss={mem['bss_bytes']})")
    print(f"  .stack (SL_STACK_SIZE):   {mem['stack_section_bytes']:>8} B")
    print(f"  .memory_manager_heap:     {mem['memory_manager_heap_bytes']:>8} B  (remaining SRAM pool)")

    print("\n[4] Budget Gates")
    print("-" * 78)
    for g in report["gates"]:
        status = "PASS" if g["passed"] else "FAIL"
        extra = ""
        if "max_thread_stack" in g:
            extra = (
                f" [thread={g['max_thread_stack']}B + isr={g['max_isr_stack']}B + 32B HW exc; "
                f"headroom={g['headroom_in_sl_stack']}B in {g['sl_stack_size']}B SL_STACK_SIZE]"
            )
        elif "headroom_in_sl_stack" in g:
            extra = (
                f" [callgraph={g['callgraph_only']}B + 32B HW exc; "
                f"headroom={g['headroom_in_sl_stack']}B in {g['sl_stack_size']}B SL_STACK_SIZE]"
            )
        print(f"  [{status}] {g['name']}: {g['measured']} B < {g['limit']} B{extra}")
    print("=" * 78)


# ---------------------------------------------------------------------------
# Self-test suite (synthetic Thumb-2 disassembly fixtures)
# ---------------------------------------------------------------------------


SYNTHETIC_DISASM = """
synthetic.elf:     file format elf32-littlearm

Disassembly of section .text:

08001000 <rail_event_handler>:
 8001000:	e92d 47f0 	stmdb	sp!, {r4, r5, r6, r7, r8, r9, sl, lr}
 8001004:	b090      	sub	sp, #64	@ 0x40
 8001006:	4798      	blx	r3
 8001008:	b010      	add	sp, #64	@ 0x40
 800100a:	e8bd 87f0 	ldmia.w	sp!, {r4, r5, r6, r7, r8, r9, sl, pc}
 800100e:	20001000 	.word	0x20001000

08001100 <open_multipan_on_header_prefix>:
 8001100:	2900      	cmp	r1, #0
 8001102:	d006      	beq.n	8001112 <open_multipan_on_header_prefix+0x12>
 8001104:	b5f0      	push	{r4, r5, r6, r7, lr}
 8001106:	e92d 0f00 	stmdb	sp!, {r8, r9, sl, fp}
 8001108:	b0a7      	sub	sp, #156	@ 0x9c
 800110a:	f000 f810 	bl	8001200 <leaf_vfp_helper>
 800110e:	b027      	add	sp, #156	@ 0x9c
 8001110:	e8bd 0f00 	ldmia.w	sp!, {r8, r9, sl, fp}
 8001112:	bdf0      	pop	{r4, r5, r6, r7, pc}

08001200 <leaf_vfp_helper>:
 8001200:	ed2d 8b04 	vpush	{d8-d9}
 8001204:	f5ad 7d80 	sub.w	sp, sp, #256	@ 0x100
 8001208:	f50d 7d80 	add.w	sp, sp, #256	@ 0x100
 800120c:	ecbd 8b04 	vpop	{d8-d9}
 8001210:	4770      	bx	lr

08001300 <open_multipan_on_frame_received>:
 8001300:	b5f0      	push	{r4, r5, r6, r7, lr}
 8001302:	f2ad 4d14 	subw	sp, sp, #1044	@ 0x414
 8001306:	f000 f820 	bl	8001400 <efr32_cryptoacc_aes128_ecb_encrypt_blocks>
 800130a:	f20d 4d14 	addw	sp, sp, #1044	@ 0x414
 800130e:	bdf0      	pop	{r4, r5, r6, r7, pc}

08001400 <efr32_cryptoacc_aes128_ecb_encrypt_blocks>:
 8001400:	b5f7      	push	{r0, r1, r2, r4, r5, r6, r7, lr}
 8001402:	f000 f810 	bl	8001500 <sli_aes_crypt_ecb_radio>
 8001406:	b003      	add	sp, #12
 8001408:	bdf0      	pop	{r4, r5, r6, r7, pc}

08001500 <sli_aes_crypt_ecb_radio>:
 8001500:	b530      	push	{r4, r5, lr}
 8001502:	b093      	sub	sp, #76	@ 0x4c
 8001504:	b013      	add	sp, #76	@ 0x4c
 8001506:	bd30      	pop	{r4, r5, pc}

08001600 <tail_caller>:
 8001600:	b510      	push	{r4, lr}
 8001602:	bd10      	pop	{r4, lr}
 8001604:	f7ff bfa0 	b.w	8001500 <sli_aes_crypt_ecb_radio>

08001700 <cyclic_a>:
 8001700:	b510      	push	{r4, lr}
 8001702:	f000 f805 	bl	8001710 <cyclic_b>
 8001706:	bd10      	pop	{r4, pc}

08001710 <cyclic_b>:
 8001710:	b500      	push	{lr}
 8001712:	f7ff fff5 	bl	8001700 <cyclic_a>
 8001716:	bd00      	pop	{pc}
"""

SYNTHETIC_SIZE_SYSV = """
synthetic.elf  :
section                        size        addr
.vectors                        368   134242304
.stack                         8192   536870920
.bss                          17644   536875016
.text                        102220   134242672
.rodata                         512   134344892
.data                           192   536892660
.memory_manager_heap         240204   536892852
Total                        365236
"""

SYNTHETIC_SIZE_BERKELEY = """
   text	   data	    bss	    dec	    hex	filename
 103100	    204	 261944	 365248	  592c0	synthetic.elf
"""


def run_self_test() -> int:
    funcs = parse_disassembly(SYNTHETIC_DISASM)

    # 1. Per-function frame sizes (covering push, stmdb, sub, sub.w, subw, vpush, shrink-wrap)
    assert funcs["rail_event_handler"].frame_bytes == 32 + 64, funcs["rail_event_handler"]
    assert funcs["rail_event_handler"].instruction_count == 5  # .word excluded
    assert funcs["rail_event_handler"].has_indirect_call is True

    assert funcs["open_multipan_on_header_prefix"].frame_bytes == 20 + 16 + 156
    assert funcs["leaf_vfp_helper"].frame_bytes == 16 + 256  # d8-d9 (16B) + sub.w #256
    assert funcs["open_multipan_on_frame_received"].frame_bytes == 20 + 1044
    assert funcs["efr32_cryptoacc_aes128_ecb_encrypt_blocks"].frame_bytes == 32
    assert funcs["sli_aes_crypt_ecb_radio"].frame_bytes == 12 + 76

    # 2. Direct call-graph depth (before indirect callback injection)
    d_hp, chain_hp, w_hp = compute_max_stack_depth("open_multipan_on_header_prefix", funcs)
    assert d_hp == (20 + 16 + 156) + (16 + 256), (d_hp, chain_hp)
    assert not w_hp

    d_fr, chain_fr, w_fr = compute_max_stack_depth("open_multipan_on_frame_received", funcs)
    assert d_fr == (20 + 1044) + 32 + (12 + 76), (d_fr, chain_fr)
    assert not w_fr

    # 3. Indirect callback injection for rail_event_handler
    injected = inject_known_indirect_callbacks(funcs)
    assert "rail_event_handler" in injected
    d_reh, chain_reh, w_reh = compute_max_stack_depth("rail_event_handler", funcs)
    assert d_reh == (32 + 64) + d_fr, (d_reh, chain_reh)
    assert not w_reh

    # 4. Tail-call handling (after pop -> does not double-charge caller frame)
    d_tc, _, _ = compute_max_stack_depth("tail_caller", funcs)
    assert d_tc == 88, d_tc

    # 5. Cycle detection (must not infinite-loop, must emit warning)
    d_cyc, _, w_cyc = compute_max_stack_depth("cyclic_a", funcs)
    assert d_cyc == 8 + 4, d_cyc
    assert any("cycle detected" in w for w in w_cyc), w_cyc

    # 6. Fast-path vs slow-path instruction & cycle estimation
    _, fast_insns, _ = collect_reachable_instructions(
        "open_multipan_on_frame_received", funcs, exclude_slow_path=True
    )
    _, slow_insns, _ = collect_reachable_instructions(
        "open_multipan_on_frame_received", funcs, exclude_slow_path=False
    )
    assert fast_insns == 5, fast_insns
    assert slow_insns == 5 + 4 + 4, slow_insns
    cyc_slow, us_slow = estimate_cycles_and_us(slow_insns, aes_blocks=4)
    assert abs(cyc_slow - (13 * 1.35 + 4 * 120.0)) < 1e-6
    assert abs(us_slow - cyc_slow / 78.0) < 1e-6
    # Verify generic Rust type-param `Efr32CryptoAccAes` is NOT misclassified as crypto-only
    assert not _is_crypto_path_symbol(
        "_RNvMsg_12multipan_rcp11MultipanRcp17Efr32CryptoAccAes36build_rx_stream_raw_packet"
    )
    assert _is_crypto_path_symbol("efr32_cryptoacc_aes128_ecb_encrypt_blocks")

    # 7. `arm-none-eabi-size` parsing & combined preemption stack gate constants
    sz = parse_size_outputs(SYNTHETIC_SIZE_SYSV, SYNTHETIC_SIZE_BERKELEY)
    assert sz.text_plus_rodata == 102220 + 512
    assert sz.static_ram_bytes == 192 + 17644
    assert sz.total_flash_bytes == 103100 + 204
    assert sz.stack_bytes == 8192
    assert sz.heap_bytes == 240204
    assert SL_STACK_SIZE_BYTES == 8192
    assert DEFAULT_MAX_COMBINED_STACK_BYTES == 6144
    assert (1024 + d_reh + CORTEX_M33_HW_EXC_FRAME_BYTES) < DEFAULT_MAX_COMBINED_STACK_BYTES

    print("SELF-TEST PASSED (7/7 assertions verified on synthetic Thumb-2 fixtures)")
    return 0


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact Cortex-M33 ISR stack-depth, cycle-count, and Flash/RAM budget analyzer.",
        epilog=(
            "Examples:\n"
            "  Analyze ELF : python3 scripts/analyze_mg24_elf.py firmware/efr32mg24-rail-shim/zbt2_app/dist/open_multipan_zbt2.elf\n"
            "  JSON output : python3 scripts/analyze_mg24_elf.py open_multipan_zbt2.elf --json\n"
            "  Self-test   : python3 scripts/analyze_mg24_elf.py --self-test\n\n"
            "Requires arm-none-eabi-{objdump,nm,size} for ELF analysis (not needed for --self-test).\n"
            "Exit codes: 0 = all budget gates PASS, 1 = gate FAIL or tool/file error, 2 = CLI usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "elf",
        nargs="?",
        help="Path to ARM Cortex-M33 ELF file.",
    )
    parser.add_argument("--objdump", default=None, help="Path to arm-none-eabi-objdump.")
    parser.add_argument("--nm", default=None, help="Path to arm-none-eabi-nm.")
    parser.add_argument("--size", default=None, help="Path to arm-none-eabi-size.")
    parser.add_argument(
        "--max-isr-stack",
        type=int,
        default=DEFAULT_MAX_ISR_STACK_BYTES,
        help=f"Max allowed ISR stack depth in bytes (default: {DEFAULT_MAX_ISR_STACK_BYTES}).",
    )
    parser.add_argument(
        "--max-combined-stack",
        type=int,
        default=DEFAULT_MAX_COMBINED_STACK_BYTES,
        help=(
            "Max allowed combined bare-metal preemption stack (max_thread + max_isr + 32B) "
            f"in bytes (default: {DEFAULT_MAX_COMBINED_STACK_BYTES})."
        ),
    )
    parser.add_argument(
        "--max-ram",
        type=int,
        default=DEFAULT_MAX_RAM_BYTES,
        help=f"Max allowed static RAM (.data+.bss) in bytes (default: {DEFAULT_MAX_RAM_BYTES}).",
    )
    parser.add_argument(
        "--max-flash",
        type=int,
        default=DEFAULT_MAX_FLASH_BYTES,
        help=f"Max allowed total Flash (text+data) in bytes (default: {DEFAULT_MAX_FLASH_BYTES}).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout.")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in unit tests on synthetic Thumb-2 disassembly fixtures.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.elf:
        parser.error("the following arguments are required: elf (or pass --self-test)")

    try:
        objdump_bin = resolve_tool(args.objdump, "arm-none-eabi-objdump")
        size_bin = resolve_tool(args.size, "arm-none-eabi-size")
        nm_bin = resolve_tool(args.nm, "arm-none-eabi-nm")

        report, all_passed = analyze_elf(
            elf_path=args.elf,
            objdump_bin=objdump_bin,
            size_bin=size_bin,
            nm_bin=nm_bin,
            max_isr_stack=args.max_isr_stack,
            max_combined_stack=args.max_combined_stack,
            max_ram=args.max_ram,
            max_flash=args.max_flash,
        )
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report)

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
