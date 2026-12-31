#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
#
# Runs every unit test file (tests/test_*.py) and sums them up. These need no
# root and no VM; test_thothnas.py (a running instance) and
# test_writecache_tool.py (root, the write cache on) are left out.
#
#   tests/run-unit.sh            all of them
#   tests/run-unit.sh nfs proxy  only test_nfs.py and test_proxy.py
#   tests/run-unit.sh -v         each test's name as it runs

set -u
cd "$(dirname "$0")/.."

verbose=()
picked=()
for a in "$@"; do
    case $a in
        -v) verbose=(-v) ;;
        *) picked+=("tests/test_${a#test_}") ; picked[-1]=${picked[-1]%.py}.py ;;
    esac
done

if [ ${#picked[@]} -eq 0 ]; then
    for f in tests/test_*.py; do
        case $f in
            tests/test_thothnas.py|tests/test_writecache_tool.py) ;;
            *) picked+=("$f") ;;
        esac
    done
fi

# Every test's temporary files go in one folder, removed at the end even when a
# test is killed. 711: run as root, some tests work as another user inside it.
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tn-run-unit-XXXXXX") || exit 1
trap 'rm -rf -- "$scratch"' EXIT
chmod 711 "$scratch"
export TMPDIR=$scratch

total=0 failed=() start=$SECONDS
for f in "${picked[@]}"; do
    out=$(python3 "$f" "${verbose[@]}" 2>&1)
    rc=$?
    ran=$(grep -oE '^Ran [0-9]+ tests?' <<<"$out" | grep -oE '[0-9]+' || echo 0)
    total=$((total + ran))
    if [ $rc -eq 0 ]; then
        printf '  ok    %-34s %4s tests%s\n' "$(basename "$f")" "$ran" \
            "$(grep -oE 'skipped=[0-9]+' <<<"$out" | sed 's/^/, /')"
        [ ${#verbose[@]} -gt 0 ] && grep -E ' \.\.\. ' <<<"$out"
    else
        printf '  FAIL  %-34s %4s tests\n' "$(basename "$f")" "$ran"
        failed+=("$f")
        # The failures themselves, without the passing tests' logging
        sed -n '/^\(FAIL\|ERROR\):/,$p' <<<"$out" | sed 's/^/        /'
        grep -q '^\(FAIL\|ERROR\):' <<<"$out" || tail -20 <<<"$out" | sed 's/^/        /'
    fi
done

echo
echo "$total tests in ${#picked[@]} files, $((SECONDS - start))s"
if [ ${#failed[@]} -gt 0 ]; then
    echo "FAILED: ${failed[*]}"
    exit 1
fi
echo "all passed"
