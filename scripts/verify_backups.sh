#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Offline pre-flash backup validator for ZBT-2 / Open-MultiPAN Tier 3 canary deployments.
#
# Verifies that a backup directory contains:
#   1. Non-empty, valid-hex `thread_dataset.hex` (OpenThread Active Operational Dataset TLV)
#   2. Valid, non-empty JSON object `coordinator_backup.json` (Zigbee coordinator backup)
#   3. Stock `.gbl` firmware image(s) verified against a SHA-256 manifest
#
# Exits 0 if all checks pass (safe to flash), 1 if any check fails, 2 on usage errors.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: verify_backups.sh <backup_dir>
       verify_backups.sh --self-test

Offline pre-flash backup validator. Checks:
  1. thread_dataset.hex      (non-empty, valid even-length hex TLV, >= 16 bytes)
  2. coordinator_backup.json (non-empty, valid JSON object)
  3. Stock .gbl firmware     (at least one non-empty .gbl + verified SHA-256 manifest)

Manifest filenames recognized (in order):
  SHA256SUMS.txt, SHA256SUMS, sha256sums.txt, firmware.sha256, *.sha256, *.sha256sum

Exit codes:
  0  All backup checks passed (safe to flash)
  1  One or more backup checks failed (DO NOT FLASH)
  2  Invalid CLI usage
EOF
}

FAILURES=0

pass() {
    printf '[PASS] %s\n' "$*"
}

fail() {
    printf '[FAIL] %s\n' "$*" >&2
    FAILURES=$((FAILURES + 1))
}

find_python() {
    local cand
    for cand in python3 python; do
        if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import json' >/dev/null 2>&1; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

compute_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        if sha256sum -b /dev/null >/dev/null 2>&1; then
            sha256sum -b < "$file" | awk '{print tolower($1)}'
        else
            sha256sum < "$file" | awk '{print tolower($1)}'
        fi
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 < "$file" | awk '{print tolower($1)}'
    else
        local py
        py="$(find_python)" || return 1
        "$py" -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())' < "$file"
    fi
}

validate_thread_dataset() {
    local dir="$1"
    local path="${dir}/thread_dataset.hex"

    if [[ ! -f "$path" ]]; then
        fail "thread_dataset.hex is missing in ${dir}"
        return
    fi
    if [[ ! -s "$path" ]]; then
        fail "thread_dataset.hex is empty"
        return
    fi

    local hex
    hex="$(tr -d ' \t\r\n' < "$path")"
    local len="${#hex}"
    if (( len < 32 )); then
        fail "thread_dataset.hex is too short (${len} hex chars; expected >= 32)"
        return
    fi
    if (( len % 2 != 0 )); then
        fail "thread_dataset.hex has odd hex length (${len})"
        return
    fi
    if [[ ! "$hex" =~ ^[0-9a-fA-F]+$ ]]; then
        fail "thread_dataset.hex contains non-hexadecimal characters"
        return
    fi

    pass "thread_dataset.hex valid (${len} hex chars / $((len / 2)) bytes)"
}

validate_coordinator_backup() {
    local dir="$1"
    local path="${dir}/coordinator_backup.json"

    if [[ ! -f "$path" ]]; then
        fail "coordinator_backup.json is missing in ${dir}"
        return
    fi
    if [[ ! -s "$path" ]]; then
        fail "coordinator_backup.json is empty"
        return
    fi

    local py=""
    if py="$(find_python 2>/dev/null)"; then
        if "$py" -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict) or len(data) == 0:
    sys.exit(2)
' < "$path" 2>/dev/null; then
            pass "coordinator_backup.json is a valid non-empty JSON object"
        else
            fail "coordinator_backup.json is not a valid non-empty JSON object"
        fi
    elif command -v jq >/dev/null 2>&1; then
        if jq -e 'type == "object" and length > 0' "$path" >/dev/null 2>&1; then
            pass "coordinator_backup.json is a valid non-empty JSON object"
        else
            fail "coordinator_backup.json is not a valid non-empty JSON object"
        fi
    else
        fail "Cannot validate coordinator_backup.json (neither python3/python nor jq found)"
    fi
}

find_manifest() {
    local dir="$1"
    local candidate
    for candidate in "${dir}/SHA256SUMS.txt" "${dir}/SHA256SUMS" "${dir}/sha256sums.txt" "${dir}/firmware.sha256"; do
        if [[ -f "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done

    local match
    shopt -s nullglob
    for match in "${dir}"/*.sha256 "${dir}"/*.sha256sum; do
        if [[ -f "$match" ]]; then
            shopt -u nullglob
            printf '%s\n' "$match"
            return 0
        fi
    done
    shopt -u nullglob
    return 1
}

validate_gbl_manifest() {
    local dir="$1"
    local -a gbl_files=()
    local f

    shopt -s nullglob
    for f in "${dir}"/*.gbl; do
        [[ -f "$f" ]] && gbl_files+=("$f")
    done
    shopt -u nullglob

    if (( ${#gbl_files[@]} == 0 )); then
        fail "No stock .gbl firmware file found in ${dir}"
        return
    fi

    local manifest
    if ! manifest="$(find_manifest "$dir")"; then
        fail "No SHA-256 manifest found in ${dir} (expected SHA256SUMS.txt, SHA256SUMS, sha256sums.txt, firmware.sha256, *.sha256, or *.sha256sum)"
        return
    fi
    if [[ ! -s "$manifest" ]]; then
        fail "SHA-256 manifest is empty: ${manifest}"
        return
    fi

    local verified=0
    local gbl base expected actual line hash fname
    for gbl in "${gbl_files[@]}"; do
        base="$(basename "$gbl")"
        if [[ ! -s "$gbl" ]]; then
            fail "Firmware file is empty: ${base}"
            continue
        fi

        expected=""
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line%$'\r'}"
            [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
            # Standard sha256sum format: "<64-hex>  [*]<filename>"
            if [[ "$line" =~ ^([0-9a-fA-F]{64})[[:space:]]+\*?(.+)$ ]]; then
                hash="$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')"
                fname="$(basename "${BASH_REMATCH[2]}")"
                if [[ "$fname" == "$base" ]]; then
                    expected="$hash"
                    break
                fi
            fi
        done < "$manifest"

        if [[ -z "$expected" ]]; then
            fail "Firmware ${base} is not listed in SHA-256 manifest $(basename "$manifest")"
            continue
        fi

        if ! actual="$(compute_sha256 "$gbl")"; then
            fail "Failed to compute SHA-256 for ${base}"
            continue
        fi
        if [[ "$actual" != "$expected" ]]; then
            fail "SHA-256 mismatch for ${base} (expected ${expected}, got ${actual})"
            continue
        fi

        pass "Stock firmware ${base} SHA-256 verified (${actual:0:12}...)"
        verified=$((verified + 1))
    done

    if (( verified == 0 )); then
        fail "Zero .gbl firmware images passed SHA-256 verification"
    fi
}

verify_dir() {
    local dir="$1"
    FAILURES=0

    if [[ ! -d "$dir" ]]; then
        fail "Backup directory does not exist: ${dir}"
        printf '\nPRE-FLASH BACKUP VERIFICATION: FAIL (DO NOT FLASH)\n' >&2
        return 1
    fi

    printf 'Validating pre-flash backups in: %s\n' "$dir"
    validate_thread_dataset "$dir"
    validate_coordinator_backup "$dir"
    validate_gbl_manifest "$dir"

    if (( FAILURES == 0 )); then
        printf '\nPRE-FLASH BACKUP VERIFICATION: PASS (safe to proceed with flash)\n'
        return 0
    else
        printf '\nPRE-FLASH BACKUP VERIFICATION: FAIL (%d check(s) failed - DO NOT FLASH)\n' "$FAILURES" >&2
        return 1
    fi
}

run_self_test() {
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN

    local good="${tmp}/good"
    mkdir -p "$good"
    printf '%s\n' "0e080000000000010000000300000f35060004001fffe002081111111122222222" > "${good}/thread_dataset.hex"
    printf '%s\n' '{"version": 1, "coordinator_ieee": "00:12:4b:00:01:02:03:04"}' > "${good}/coordinator_backup.json"
    printf 'mock-stock-gbl-image-bytes' > "${good}/zbt2_stock.gbl"
    local digest
    digest="$(compute_sha256 "${good}/zbt2_stock.gbl")"
    printf '%s  %s\n' "$digest" "zbt2_stock.gbl" > "${good}/SHA256SUMS"

    if ! verify_dir "$good" >/dev/null 2>&1; then
        printf '[FAIL] self-test: valid backup dir rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: valid backup dir accepted\n'

    # Corrupt SHA-256 -> must fail
    local bad_sha="${tmp}/bad_sha"
    cp -r "$good" "$bad_sha"
    printf 'tampered' >> "${bad_sha}/zbt2_stock.gbl"
    if verify_dir "$bad_sha" >/dev/null 2>&1; then
        printf '[FAIL] self-test: tampered .gbl was not rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: tampered .gbl rejected\n'

    # Invalid JSON -> must fail
    local bad_json="${tmp}/bad_json"
    cp -r "$good" "$bad_json"
    printf '{not valid json' > "${bad_json}/coordinator_backup.json"
    if verify_dir "$bad_json" >/dev/null 2>&1; then
        printf '[FAIL] self-test: invalid JSON was not rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: invalid JSON rejected\n'

    # Empty thread dataset -> must fail
    local bad_hex="${tmp}/bad_hex"
    cp -r "$good" "$bad_hex"
    : > "${bad_hex}/thread_dataset.hex"
    if verify_dir "$bad_hex" >/dev/null 2>&1; then
        printf '[FAIL] self-test: empty thread_dataset.hex was not rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: empty thread_dataset.hex rejected\n'

    # Uppercase SHA-256 hex digest in manifest -> must pass (Bash 3.2 compatible)
    local upper_sha="${tmp}/upper_sha"
    cp -r "$good" "$upper_sha"
    local upper_digest
    upper_digest="$(printf '%s' "$digest" | tr '[:lower:]' '[:upper:]')"
    printf '%s  %s\n' "$upper_digest" "zbt2_stock.gbl" > "${upper_sha}/SHA256SUMS"
    if ! verify_dir "$upper_sha" >/dev/null 2>&1; then
        printf '[FAIL] self-test: uppercase SHA-256 digest was rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: uppercase SHA-256 digest accepted\n'

    # Guard against Bash 4+-only case-modification parameter expansion (macOS ships Bash 3.2)
    local self_path="${BASH_SOURCE[0]}"
    if grep -nE '\$\{[^}]*(,,|\^\^)\}' "$self_path" >/dev/null 2>&1; then
        printf '[FAIL] self-test: Bash 4+-only case-modification expansion found in %s\n' "$self_path" >&2
        return 1
    fi
    printf '[PASS] self-test: no Bash 4+-only case-modification parameter expansion found\n'

    # CRLF SHA256SUMS -> must pass
    local crlf_sha="${tmp}/crlf_sha"
    cp -r "$good" "$crlf_sha"
    printf '%s  %s\r\n' "$digest" "zbt2_stock.gbl" > "${crlf_sha}/SHA256SUMS"
    if ! verify_dir "$crlf_sha" >/dev/null 2>&1; then
        printf '[FAIL] self-test: CRLF SHA256SUMS was rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: CRLF SHA256SUMS accepted\n'

    # Binary-mode *filename marker -> must pass
    local bin_marker="${tmp}/bin_marker"
    cp -r "$good" "$bin_marker"
    printf '%s *%s\n' "$digest" "zbt2_stock.gbl" > "${bin_marker}/SHA256SUMS"
    if ! verify_dir "$bin_marker" >/dev/null 2>&1; then
        printf '[FAIL] self-test: *filename binary marker was rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: *filename binary marker accepted\n'

    # *.sha256 fallback manifest -> must pass
    local fallback_manifest="${tmp}/fallback_manifest"
    cp -r "$good" "$fallback_manifest"
    rm -f "${fallback_manifest}/SHA256SUMS"
    printf '%s  %s\n' "$digest" "zbt2_stock.gbl" > "${fallback_manifest}/zbt2_stock.gbl.sha256"
    if ! verify_dir "$fallback_manifest" >/dev/null 2>&1; then
        printf '[FAIL] self-test: *.sha256 fallback manifest was rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: *.sha256 fallback manifest accepted\n'

    # Empty JSON object {} -> must fail
    local empty_json="${tmp}/empty_json"
    cp -r "$good" "$empty_json"
    printf '{}\n' > "${empty_json}/coordinator_backup.json"
    if verify_dir "$empty_json" >/dev/null 2>&1; then
        printf '[FAIL] self-test: empty JSON {} was not rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: empty JSON {} rejected\n'

    # Invalid hex in thread_dataset.hex -> must fail
    local invalid_hex="${tmp}/invalid_hex"
    cp -r "$good" "$invalid_hex"
    printf '%s\n' "0e080000000000010000000300000f35ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ" > "${invalid_hex}/thread_dataset.hex"
    if verify_dir "$invalid_hex" >/dev/null 2>&1; then
        printf '[FAIL] self-test: invalid hex thread_dataset.hex was not rejected\n' >&2
        return 1
    fi
    printf '[PASS] self-test: invalid hex thread_dataset.hex rejected\n'

    printf '\nAll verify_backups.sh self-tests PASSED.\n'
    return 0
}

main() {
    if (( $# == 0 )); then
        usage >&2
        exit 2
    fi

    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --self-test)
            run_self_test
            exit $?
            ;;
        -*)
            printf 'Unknown option: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac

    verify_dir "$1"
}

main "$@"
