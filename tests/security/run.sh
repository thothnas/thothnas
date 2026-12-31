#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Security scans of this checkout, each in a throwaway Docker container with
# the checkout mounted read-only:
#
#   gitleaks      secrets anywhere in the git history (shown redacted)
#   bandit        Python's risky calls (shell=True, weak hashes, pickle, ...)
#   semgrep       Flask, Jinja, JavaScript and OWASP rule packs
#   ShellCheck    the shell scripts (bin/tn-*, packaging, tests), warnings up
#   ansible-lint  the playbooks, "safety" profile, style rules left out
#   trivy         HIGH and CRITICAL CVEs in the Debian packages ThothNAS
#                 adds to Debian 13's base system, in an image rebuilt each
#                 day (those in the base system are counted, not listed)
#   vendorjs      the libraries in static/vendor, looked up in OSV
#
# Findings in tests/security/baseline.json were looked at and accepted; the
# scan fails only on new ones. Everything found, with each tool's raw output
# and log, is kept in tests/security/.artifacts/<time>/ (the last five runs).
#
# Needs Docker (the docker group will do), no root, and the network: images,
# Trivy's database, Semgrep's rules and OSV are fetched when it runs.
#
# Usage: tests/security/run.sh [--update-baseline] [--reprepare] [--only TOOL[,TOOL]]
#   --update-baseline  accept everything found now (review the report first)
#   --reprepare        build the scanner image again
#   --only TOOLS       run only these scanners (the others count as not run)
#
# Exits 0 with nothing new, 1 with new findings, 2 when a scanner didn't
# run, 3 when Docker isn't there (tests/run-all.sh shows that as skipped).

set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
ART="${HERE}/.artifacts"
# Bump when the Dockerfile changes so cached images are rebuilt
PREP_VERSION=2
SCANNER="thothnas-sec:${PREP_VERSION}"
TRIVY_CACHE=thothnas-sec-trivy-cache
KEEP_RUNS=5
UPDATE=0 REPREPARE=0 ONLY=""

die() { echo "ERROR: $*" >&2; exit 2; }
log() { echo "==> $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --update-baseline) UPDATE=1 ;;
    --reprepare) REPREPARE=1 ;;
    --only) ONLY=",${2:?--only needs a list of tools},"; shift ;;
    -h|--help) sed -n '5,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

if ! command -v docker >/dev/null || ! docker info >/dev/null 2>&1; then
  echo "Docker isn't installed or this user can't use it (add yourself to the docker group): skipped"
  exit 3
fi
command -v python3 >/dev/null || die "python3 is needed for the report"

STAMP=$(date +%Y%m%d-%H%M%S)
OUT="${ART}/${STAMP}"
mkdir -p "${OUT}"
ls -1d "${ART}"/2* 2>/dev/null | head -n -"${KEEP_RUNS}" | xargs -r rm -rf

# --- images -----------------------------------------------------------------

if [ "${REPREPARE}" -eq 1 ] || ! docker image inspect "${SCANNER}" >/dev/null 2>&1; then
  log "building the scanner image ${SCANNER} (once; log: ${OUT}/build-scanner.log)"
  docker build --pull -t "${SCANNER}" --label thothnas-sec=1 -f "${HERE}/Dockerfile" "${HERE}" \
    > "${OUT}/build-scanner.log" 2>&1 \
    || { tail -n 30 "${OUT}/build-scanner.log"; die "building the scanner image failed"; }
fi

# Today's Debian with ThothNAS's dependencies, read from the package's control file
DEPENDS=$(sed -n 's/^Depends: //p' "${REPO}/packaging/debian/control" | tr -d ',')
PKGS="thothnas-sec-pkgs:$(date +%Y%m%d)-$(printf '%s' "${DEPENDS}${PREP_VERSION}" | sha256sum | cut -c1-8)"
want() { [ -z "${ONLY}" ] || [[ "${ONLY}" == *",$1,"* ]]; }
if want trivy && ! docker image inspect "${PKGS}" >/dev/null 2>&1; then
  log "building today's package image ${PKGS} (log: ${OUT}/build-packages.log)"
  # Not --pull: that would look for the local scanner image on Docker Hub
  docker pull -q debian:trixie > "${OUT}/build-packages.log" 2>&1
  docker build -t "${PKGS}" --label thothnas-sec=1 \
    --build-arg SCANNER="${SCANNER}" --build-arg DEPENDS="${DEPENDS}" \
    -f "${HERE}/Dockerfile.packages" "${HERE}" >> "${OUT}/build-packages.log" 2>&1 \
    || { tail -n 30 "${OUT}/build-packages.log"; die "building the package image failed"; }
fi
# Older images are no longer used
docker image ls --filter label=thothnas-sec=1 --format '{{.Repository}}:{{.Tag}}' \
  | grep -vx -e "${SCANNER}" -e "${PKGS}" | xargs -r docker image rm >/dev/null 2>&1 || true

# --- scans ------------------------------------------------------------------

# As this user, so git trusts the checkout and the results are ours
scan() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "${REPO}:/src:ro" -v "${OUT}:/out" -w /src "${SCANNER}" "$@"
}

run_tool() {
  local tool=$1; shift
  want "${tool}" || return 0
  local t=$SECONDS
  printf '  %-13s' "${tool}"
  "$@" > "${OUT}/${tool}.log" 2>&1
  local rc=$?
  if [ -s "${OUT}/${tool}.json" ]; then
    echo "done ($((SECONDS - t))s)"
  else
    echo "FAILED (exit ${rc}; log: ${OUT}/${tool}.log)"
    rm -f "${OUT}/${tool}.json"
  fi
}

# The same scripts the code stage of tests/run-all.sh checks, shell ones only
shell_scripts() {
  local f
  for f in bin/tn-* packaging/*.sh packaging/repo/*.sh packaging/iso/*.sh packaging/debian/postinst \
           packaging/debian/prerm packaging/debian/postrm build-deb.sh build-iso.sh tests/*.sh \
           tests/vm/*.sh tests/hw/*.sh tests/container/*.sh tests/security/*.sh; do
    [ -f "$f" ] || continue
    case $(head -c 100 "$f" | head -n 1) in
      *python*) ;;
      *sh*) echo "$f" ;;
    esac
  done
}
python_bins() {
  local f
  for f in bin/tn-*; do
    [ -f "$f" ] && case $(head -n 1 "$f") in *python*) echo "$f" ;; esac
  done
}

cd "${REPO}" || exit 2
mapfile -t SH_FILES < <(shell_scripts)
mapfile -t PY_BINS < <(python_bins)

log "scanning (results: ${OUT})"

run_tool gitleaks scan gitleaks git --config /src/tests/security/gitleaks.toml --log-opts=--all \
  --redact --no-banner --exit-code 0 \
  --report-format json --report-path /out/gitleaks.json /src

# Every call here passes an argument list, so "subprocess imported" (B404)
# and "subprocess without a shell" (B603, B607) would flag nearly every
# module; shell=True (B602) and the rest are still checked. assert (B101) and
# except-pass (B110, B112) are style, not security.
run_tool bandit scan bandit -q -r . "${PY_BINS[@]}" -x ./tests,./dist,./.git \
  -s B101,B110,B112,B404,B603,B607 -f json -o /out/bandit.json

# Files git ignores (dist, .artifacts) are skipped by semgrep itself
run_tool semgrep scan semgrep scan --metrics=off --disable-version-check --quiet \
  --config p/python --config p/flask --config p/owasp-top-ten --config p/javascript \
  --config p/secrets --exclude tests --exclude static/vendor \
  --json -o /out/semgrep.json .

run_tool shellcheck scan sh -c 'shellcheck -f json1 -S warning -e SC2034,SC2155,SC1090,SC3043 "$@" > /out/shellcheck.json; [ -s /out/shellcheck.json ]' \
  sh "${SH_FILES[@]}"

# ansible-lint writes a cache next to the playbooks, so it works on a copy.
# Task names and YAML layout are style, so those rules are left out.
run_tool ansible-lint scan sh -c 'mkdir -p /tmp/w && cp -r ansible /tmp/w/ && cd /tmp/w &&
  ansible-lint --offline --nocolor -q --profile safety --enable-list no-log-password --skip-list name,yaml \
    -f codeclimate ansible > /out/ansible-lint.json; [ -s /out/ansible-lint.json ]'

run_tool trivy docker run --rm -v "${TRIVY_CACHE}:/root/.cache/trivy" -v "${OUT}:/out" "${PKGS}" \
  sh -c "trivy rootfs --quiet --scanners vuln --pkg-types os --severity HIGH,CRITICAL \
           --skip-dirs /proc --skip-dirs /sys --skip-dirs /out --format json -o /out/trivy.json / \
         && cp /base-packages.txt /out/ && chown $(id -u):$(id -g) /out/trivy.json /out/base-packages.txt"

run_tool vendorjs scan python3 -I /src/tests/security/vendorjs.py /src /out/vendorjs.json

# --- report -----------------------------------------------------------------

echo
args=("${OUT}" "${REPO}")
[ "${UPDATE}" -eq 1 ] && args+=(--update-baseline)
[ -n "${ONLY}" ] && args+=(--only "${ONLY}")
python3 -I "${HERE}/report.py" "${args[@]}"
rc=$?
echo
echo "Report: ${OUT}/report.txt (everything found: ${OUT}/findings.json)"
exit $rc
