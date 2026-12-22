#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""CI License & Legal Artifact Gate for open-multipan.

Verifies:
  1. Required root legal artifacts exist (LICENSE-MIT, LICENSE-APACHE, NOTICE,
     THIRD_PARTY_LICENSES.md, deny.toml).
  2. Every crate in the dependency graph of both Cargo manifests:
       - Cargo.toml (root workspace)
       - firmware/efr32mg24-rail-shim/Cargo.toml
     has a non-empty SPDX license expression satisfied by the permissive
     allowlist in deny.toml (MIT, Apache-2.0, BSD-3-Clause, Unicode-3.0).
  3. No copyleft (GPL/LGPL/AGPL/MPL) or proprietary/unknown crate licenses
     appear anywhere in the resolved Cargo dependency graphs.
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
from typing import Iterable

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

MANIFESTS = (
    REPO_ROOT / "Cargo.toml",
    REPO_ROOT / "firmware/efr32mg24-rail-shim/Cargo.toml",
)

REQUIRED_LEGAL_FILES = (
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "NOTICE",
    "THIRD_PARTY_LICENSES.md",
    "deny.toml",
)

ALLOWED_LICENSES = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "Unicode-3.0",
    }
)


def parse_spdx_expression_allowed(expr: str, allowed: frozenset[str]) -> bool:
    """Evaluate a standard SPDX license expression (AND, OR, parentheses, /).

    Returns True iff the expression can be satisfied using only licenses in
    `allowed`. Note: Cargo historically allows `/` as a synonym for `OR`.
    """
    normalized = expr.replace("/", " OR ")
    tokens = re.findall(r"\(|\)|\bAND\b|\bOR\b|[A-Za-z0-9.+-]+", normalized)
    if not tokens:
        return False

    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f"Unexpected end of SPDX expression: {expr!r}")
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError(f"Unclosed '(' in SPDX expression: {expr!r}")
            pos += 1
            return val
        if tok in ("AND", "OR", ")"):
            raise ValueError(f"Unexpected token {tok!r} in SPDX expression: {expr!r}")
        pos += 1
        return tok in allowed

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f"Trailing tokens in SPDX expression: {expr!r}")
    return result


def check_required_files() -> list[str]:
    errors: list[str] = []
    for rel in REQUIRED_LEGAL_FILES:
        path = REPO_ROOT / rel
        if not path.is_file() or path.stat().st_size == 0:
            errors.append(f"Missing or empty required legal file: {rel}")
    return errors


def check_manifest_licenses(manifest: pathlib.Path) -> tuple[int, list[str]]:
    rel = manifest.relative_to(REPO_ROOT)
    cmd = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--all-features",
        "--locked",
        "--manifest-path",
        str(manifest),
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return 0, [f"cargo metadata failed for {rel}: {proc.stderr.strip()}"]

    data = json.loads(proc.stdout)
    packages = data.get("packages", [])
    errors: list[str] = []
    seen = 0

    for pkg in packages:
        seen += 1
        name = pkg.get("name", "<unknown>")
        version = pkg.get("version", "<unknown>")
        lic = (pkg.get("license") or "").strip()
        if not lic:
            errors.append(f"[{rel}] {name} {version}: missing `license` field")
            continue
        try:
            ok = parse_spdx_expression_allowed(lic, ALLOWED_LICENSES)
        except ValueError as exc:
            errors.append(f"[{rel}] {name} {version}: invalid SPDX license {lic!r} ({exc})")
            continue
        if not ok:
            errors.append(
                f"[{rel}] {name} {version}: disallowed license {lic!r} "
                f"(allowed: {', '.join(sorted(ALLOWED_LICENSES))})"
            )

    return seen, errors


def check_all(manifests: Iterable[pathlib.Path] = MANIFESTS) -> int:
    errors = check_required_files()
    total_packages = 0
    for manifest in manifests:
        count, manifest_errors = check_manifest_licenses(manifest)
        total_packages += count
        errors.extend(manifest_errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"PASS: License & legal artifact gate "
        f"({len(REQUIRED_LEGAL_FILES)} legal files, "
        f"{total_packages} resolved package entries across {len(MANIFESTS)} manifests)"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if "--self-test" in args:
        assert parse_spdx_expression_allowed("MIT OR Apache-2.0", ALLOWED_LICENSES)
        assert parse_spdx_expression_allowed("MIT / Apache-2.0", ALLOWED_LICENSES)
        assert parse_spdx_expression_allowed("BSD-3-Clause", ALLOWED_LICENSES)
        assert parse_spdx_expression_allowed("(MIT OR Apache-2.0) AND Unicode-3.0", ALLOWED_LICENSES)
        assert not parse_spdx_expression_allowed("GPL-3.0-only", ALLOWED_LICENSES)
        assert not parse_spdx_expression_allowed("MIT AND GPL-2.0-only", ALLOWED_LICENSES)
        assert parse_spdx_expression_allowed("GPL-3.0-only OR MIT", ALLOWED_LICENSES)
        print("PASS: check_licenses.py self-test")
        return 0
    return check_all()


if __name__ == "__main__":
    sys.exit(main())
