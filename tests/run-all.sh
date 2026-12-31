#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
#
# Every test ThothNAS has, in four stages, cheapest first. A stage that fails
# stops the ones after it (--keep-going runs them anyway).
#
#   code   Python files compile, shell scripts parse (bash -n), JavaScript
#          parses (node --check, when node is there), then every unit test
#          (tests/run-unit.sh). No root, no VM, about a minute.
#   local  The end-to-end tests' read tier against the ThothNAS running on
#          this machine: every page and API read, nothing changed. Skipped
#          when ThothNAS isn't running here. Signs in as root through
#          /etc/thothnas.secret (asks for sudo when not root), or with
#          THOTHNAS_USER and THOTHNAS_PASSWORD.
#   security tests/security/run.sh: secrets in the git history, Bandit,
#          Semgrep, ShellCheck, ansible-lint, CVEs in the Debian packages
#          ThothNAS depends on and in static/vendor, each in a throwaway
#          container. Fails only on findings not in tests/security/
#          baseline.json. Needs Docker and the network (skipped without
#          Docker), no root, a few minutes.
#   vm     tests/vm/run.sh: builds the .deb, installs it on a throwaway VM and
#          runs everything there, installing every feature (about an hour;
#          --features auto with -k is quicker). Needs KVM here, or --remote.
#
# Usage: tests/run-all.sh [STAGE...] [--no-vm] [--no-security] [--remote [USER@]HOST] [--keep-going]
#                         [-k SECTION]... [vm/run.sh options] [-- test options]
#
#   tests/run-all.sh                        every stage
#   tests/run-all.sh --no-vm                code, local and security only
#   tests/run-all.sh security               only the security scans
#   tests/run-all.sh code                   only the code checks
#   tests/run-all.sh --remote me@fastbox    the VM runs on another machine
#   tests/run-all.sh -k samba -k nfs -- --features auto
#                                           only those sections, locally and
#                                           in the VM, installing what they need
#
# vm/run.sh's own options (--os, --keep, --mem, --tcg...) go to it; what comes
# after -- goes to the test script in the VM (--features auto, -x, -v...).
# THOTHNAS_URL overrides the local address, which is otherwise read from
# /etc/thothnas.conf.

set -u
cd "$(dirname "$0")/.."

# In braces so bash reads the whole script before running it: a run takes an
# hour, and an edit or a git pull meanwhile would otherwise change what it runs
{

stages=() remote="" keep_going=0 sections=() vm_args=() test_args=()
while [ $# -gt 0 ]; do
    case $1 in
        code|security|local|vm) stages+=("$1") ;;
        --no-vm) no_vm=1 ;;
        --no-security) no_security=1 ;;
        --remote) remote=${2:?--remote needs a host}; shift ;;
        --keep-going) keep_going=1 ;;
        -k) sections+=("${2:?-k needs a section}"); shift ;;
        # vm/run.sh's own options
        --keep|--reprepare|--upgrade|--ubuntu|--dietpi|--reinstall-test|--backports-kernel|--tcg|--local) vm_args+=("$1") ;;
        --os|--arch|--mem|--cpus|--disks|--disk-size|--deb) vm_args+=("$1" "${2:?$1 needs a value}"); shift ;;
        --) shift; test_args=("$@"); break ;;
        -h|--help) sed -n '5,42p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
    shift
done
[ ${#stages[@]} -eq 0 ] && stages=(code local security vm)
[ -n "${no_vm:-}" ] && stages=("${stages[@]/#vm}")
[ -n "${no_security:-}" ] && stages=("${stages[@]/#security}")

declare -A result
bold() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

# --- code ---

stage_code() {
    local bad=0 f
    echo "Compiling Python files..."
    while IFS= read -r -d '' f; do
        python3 -m py_compile "$f" 2>&1 | sed 's/^/  /' | grep . && bad=1
    done < <(find . -name '*.py' -not -path './dist/*' -not -path './tests/vm/.artifacts/*' -not -path './tests/container/.artifacts/*' -not -path '*/.git/*' -print0)
    # bin/ holds Python and shell scripts side by side
    echo "Checking shell scripts..."
    for f in bin/tn-* packaging/*.sh packaging/repo/*.sh packaging/iso/*.sh packaging/debian/postinst packaging/debian/prerm \
             packaging/debian/postrm build-deb.sh build-iso.sh tests/*.sh tests/vm/*.sh tests/hw/*.sh tests/container/*.sh tests/security/*.sh; do
        [ -f "$f" ] || continue
        case $(head -c 100 "$f" | head -n 1) in
            *python*) python3 -m py_compile "$f" 2>&1 | sed 's/^/  /' | grep . && bad=1 ;;
            *sh*) bash -n "$f" 2>&1 | sed 's/^/  /' | grep . && bad=1 ;;
        esac
    done
    if command -v node >/dev/null; then
        echo "Checking JavaScript..."
        for f in static/js/*.js; do
            node --check "$f" 2>&1 | sed 's/^/  /' | grep . && bad=1
        done
    else
        echo "node isn't installed: JavaScript not checked"
    fi
    [ $bad -eq 0 ] || { echo "the files above don't compile"; return 1; }
    tests/run-unit.sh
}

# --- security ---

# Its exit code 3 (no Docker) is the same "skipped" as here
stage_security() {
    tests/security/run.sh
}

# --- local ---

local_url() {
    [ -n "${THOTHNAS_URL:-}" ] && { echo "$THOTHNAS_URL"; return; }
    python3 - <<'EOF'
import configparser
c = configparser.ConfigParser()
c.read("/etc/thothnas.conf")
s = c["server"] if c.has_section("server") else {}
print(f"{'https' if s.get('ssl_cert') else 'http'}://localhost:{s.get('port', '5000')}")
EOF
}

stage_local() {
    if ! systemctl is-active --quiet thothnas 2>/dev/null; then
        echo "ThothNAS isn't running on this machine: skipped"
        return 3
    fi
    local url args
    url=$(local_url)
    args=(tests/test_thothnas.py --url "$url" --tier read --insecure --source "$PWD")
    for s in "${sections[@]}"; do args+=(-k "$s"); done
    echo "Read-only tests against $url"
    if [ -n "${THOTHNAS_PASSWORD:-}" ] || [ "$(id -u)" -eq 0 ]; then
        python3 "${args[@]}"
    else
        echo "(sudo, to sign in through /etc/thothnas.secret; or set THOTHNAS_USER and THOTHNAS_PASSWORD)"
        sudo python3 "${args[@]}"
    fi
}

# --- vm ---

stage_vm() {
    local args=()
    [ -n "$remote" ] && args+=(--remote "$remote")
    if [ -z "$remote" ] && [ -z "${THOTHNAS_VM_REMOTE:-}" ] && [ ! -w /dev/kvm ] && [ "$(id -u)" -ne 0 ]; then
        echo "no access to /dev/kvm here: use --remote HOST, or add yourself to the kvm group"
        return 1
    fi
    args+=("${vm_args[@]}")
    # The VM is thrown away, so its tests go up to the disposable tier unless asked otherwise
    local a tests=("${test_args[@]}")
    [[ " ${tests[*]} " == *" --tier "* ]] || tests=(--tier disposable "${tests[@]}")
    for a in "${sections[@]}"; do tests+=(-k "$a"); done
    [ ${#tests[@]} -gt 0 ] && args+=(-- "${tests[@]}")
    echo "tests/vm/run.sh ${args[*]}"
    tests/vm/run.sh "${args[@]}"
}

start=$SECONDS failed=0
for st in "${stages[@]}"; do
    [ -n "$st" ] || continue
    if [ $failed -eq 1 ] && [ $keep_going -eq 0 ]; then
        result[$st]="not run"
        continue
    fi
    bold "$st"
    t=$SECONDS
    "stage_$st"
    rc=$?
    case $rc in
        0) result[$st]="passed ($((SECONDS - t))s)" ;;
        3) result[$st]="skipped" ;;
        *) result[$st]="FAILED ($((SECONDS - t))s)"; failed=1 ;;
    esac
done

bold "summary ($((SECONDS - start))s)"
for st in "${stages[@]}"; do
    [ -n "$st" ] && printf '  %-9s %s\n' "$st" "${result[$st]}"
done
exit $failed
}
