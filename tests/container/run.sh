#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Run the ThothNAS end-to-end tests in a throwaway Docker container of another
# architecture, armhf by default: for checking a 32-bit system without a
# board. It shares this machine's kernel, so it tests the package, Python, apt
# and the feature installs, but not disks, kernel modules or anything a
# container may not do (the features that need the host are refused there).
#
#   1. Builds the .deb from this checkout.
#   2. Builds (once, then cached) an image from Debian's with systemd, the
#      package's dependencies and a "tester" user (sudo, password login).
#   3. Starts a throwaway container of it with systemd running, installs the
#      .deb and runs tests/test_thothnas.py from this machine over HTTP.
#
# The container has Docker's own network, so its services can't clash with
# this machine's; only the web UI is published, on 127.0.0.1. It isn't
# privileged and sees none of this machine's disks.
#
# An arm64 host runs armhf natively (its kernel needs CONFIG_COMPAT, which
# Debian's and Armbian's have); systemd then starts with the linux32
# personality, so uname says armv8l as a 32-bit kernel would (armv7l on a real
# ARMv7 board). Other hosts need qemu-user's binfmt handlers (apt install
# qemu-user-binfmt), which are slow.
#
# Needs: Docker (root or the docker group), dpkg-dev, python3-requests.
#
# Usage: tests/container/run.sh [--arch ARCH] [--suite SUITE] [--keep]
#                               [--reprepare] [--no-linux32] [--deb FILE]
#                               [-- test args...]
#   --arch A      Debian architecture of the container (default: armhf)
#   --suite S     Debian release (default: trixie)
#   --keep        leave the container running after the tests (Ctrl-C stops it)
#   --reprepare   build the image again from a fresh Debian image
#   --no-linux32  keep the host's uname (aarch64), as on a 32-bit system
#                 booted with a 64-bit kernel (Raspberry Pi OS 32-bit on a Pi 4)
#   --deb FILE    test this package instead of building one
#   Test args go to test_thothnas.py (default: --tier disposable). Examples:
#     tests/container/run.sh -- --tier read
#     tests/container/run.sh -- --tier disposable -k samba -k nfs --features auto
#     tests/container/run.sh --keep -- --tier read
#   More in tests/container/README.md.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
ART="$(realpath -m "${THOTHNAS_CT_ARTIFACTS:-${HERE}/.artifacts}")"
# Bump when the image recipe changes so cached images are rebuilt
PREP_VERSION=1
TESTER=tester
TESTER_PW=thothtest
KEEP_RUNS=5
ARCH=armhf
SUITE=trixie
KEEP=0
REPREPARE=0
LINUX32=1
DEB_IN=""
TEST_ARGS=(--tier disposable)

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "==> $*"; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH="${2:?--arch needs a value}"; shift ;;
    --suite) SUITE="${2:?--suite needs a value}"; shift ;;
    --keep) KEEP=1 ;;
    --reprepare) REPREPARE=1 ;;
    --no-linux32) LINUX32=0 ;;
    --deb) DEB_IN="$(realpath "${2:?--deb needs a file}")"; shift ;;
    --) shift; [ $# -gt 0 ] && TEST_ARGS=("$@"); break ;;
    -h|--help) sed -n '5,43p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done
[[ "${SUITE}" =~ ^[a-z]+$ ]] || die "--suite is a Debian release name such as trixie"
case "${ARCH}" in
  armhf) PLATFORM=linux/arm/v7 ;;
  armel) PLATFORM=linux/arm/v5 ;;
  arm64) PLATFORM=linux/arm64 ;;
  amd64) PLATFORM=linux/amd64 ;;
  i386) PLATFORM=linux/386 ;;
  riscv64) PLATFORM=linux/riscv64 ;;
  *) die "--arch is armhf, armel, arm64, amd64, i386 or riscv64" ;;
esac

for c in docker dpkg-parsechangelog curl; do
  command -v "$c" >/dev/null || die "$c is missing"
done
docker info >/dev/null 2>&1 || die "can't use Docker: run as root, or join the docker group (sg docker -c '$0 ...' until you log in again)"
python3 -c 'import requests' 2>/dev/null || die "python3-requests is missing"

HOST_ARCH="$(dpkg --print-architecture)"
# Prefix for what runs in the container, so it all sees the same uname
PERS=()
if [ "${ARCH}" != "${HOST_ARCH}" ]; then
  if [ "${HOST_ARCH}/${ARCH}" = arm64/armhf ] || [ "${HOST_ARCH}/${ARCH}" = amd64/i386 ]; then
    [ "${LINUX32}" -eq 1 ] && PERS=(setarch linux32)
  else
    ls /proc/sys/fs/binfmt_misc/ 2>/dev/null | grep -q "^qemu-" \
      || die "this machine can't run ${ARCH} programs: apt install qemu-user-binfmt"
  fi
fi

RUNS="${ART}/runs"
mkdir -p "${RUNS}"
WORK="${RUNS}/$(date +%Y%m%d-%H%M%S)"
mkdir -p "${WORK}"
ls -1d "${RUNS}"/*/ | head -n "-${KEEP_RUNS}" | xargs -r rm -rf
NAME="thothnas-ct-$$"
log "run folder: ${WORK}"

# --- build the package ------------------------------------------------------
if [ -n "${DEB_IN}" ]; then
  [ -f "${DEB_IN}" ] || die "no such package: ${DEB_IN}"
  cp "${DEB_IN}" "${WORK}/thothnas.deb"
else
  log "building the .deb"
  VERSION="0.0.0~cttest$(date +%s)"
  "${REPO}/build-deb.sh" --no-repo "${VERSION}" >/dev/null
  mv "${REPO}/dist/thothnas_${VERSION}_all.deb" "${WORK}/thothnas.deb"
fi

# --- prepared image ---------------------------------------------------------
DEPENDS="$(sed -n 's/^Depends: //p' "${REPO}/packaging/debian/control" | tr -d ' ' | tr ',' ' ')"
PREP_KEY="$(printf '%s|%s|%s|%s' "${PREP_VERSION}" "${DEPENDS}" "${ARCH}" "${SUITE}" | sha256sum | cut -c1-12)"
IMAGE="thothnas-ct:${ARCH}-${SUITE}-${PREP_KEY}"

if [ "${REPREPARE}" -eq 1 ] || ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
  log "building image ${IMAGE} (one-off, takes a while; log: ${WORK}/prepare.log)"
  build=(--platform "${PLATFORM}" -t "${IMAGE}" --label thothnas-ct=1)
  [ "${REPREPARE}" -eq 1 ] && build+=(--pull --no-cache)
  # Docker's Debian images leave out documentation and man pages; a real
  # system has them, so they come back here
  docker build "${build[@]}" - > "${WORK}/prepare.log" 2>&1 <<EOF || { tail -n 30 "${WORK}/prepare.log"; die "building the image failed"; }
FROM debian:${SUITE}
ENV DEBIAN_FRONTEND=noninteractive
RUN rm -f /etc/dpkg/dpkg.cfg.d/docker /etc/apt/apt.conf.d/docker-* \\
 && apt-get update -q \\
 && apt-get install -y -q systemd systemd-sysv dbus passwd login adduser libpam-modules sudo \\
      iproute2 procps curl openssh-client ${DEPENDS} \\
 && apt-get clean \\
 && groupadd --system thothnas \\
 && useradd -m -s /bin/bash -G sudo,thothnas ${TESTER} \\
 && echo '${TESTER}:${TESTER_PW}' | chpasswd \\
 && echo '${TESTER} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/${TESTER} && chmod 0440 /etc/sudoers.d/${TESTER} \\
 && echo thothnas-test > /etc/hostname
STOPSIGNAL SIGRTMIN+3
EOF
  # Older images of this architecture are no longer used
  docker image ls --filter label=thothnas-ct=1 --format '{{.Repository}}:{{.Tag}}' \
    | grep "^thothnas-ct:${ARCH}-" | grep -vx "${IMAGE}" | xargs -r docker image rm >/dev/null 2>&1 || true
fi

# --- throwaway container ----------------------------------------------------
cleanup() {
  set +e
  docker logs "${NAME}" > "${WORK}/console.log" 2>&1
  docker rm -f "${NAME}" >/dev/null 2>&1
}
trap cleanup EXIT
trap 'exit 130' INT TERM

WEB_PORT="$(free_port)"
log "starting the container (${ARCH}, Debian ${SUITE})"
# systemd as PID 1: its own cgroup namespace and /run, and SYS_ADMIN to mount
# what it needs; NET_ADMIN for the firewall, in the container's network only.
# Docker mounts the cgroup tree read-only, which systemd can't start with, so
# it's remounted first (--privileged would also hand over every host device).
docker run -d -t --name "${NAME}" --platform "${PLATFORM}" --hostname thothnas-test \
  --cgroupns=private --cap-add SYS_ADMIN --cap-add NET_ADMIN \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
  -p "127.0.0.1:${WEB_PORT}:5000" "${IMAGE}" \
  sh -c "mount -o remount,rw /sys/fs/cgroup && exec ${PERS[*]} /sbin/init" >/dev/null

# Runs a command as root in the container (docker exec doesn't inherit PID
# 1's personality, so it's set again)
ct() { docker exec -e LC_ALL=C.UTF-8 "${NAME}" "${PERS[@]}" "$@"; }

state=""
for _ in $(seq 150); do
  [ "$(docker inspect -f '{{.State.Running}}' "${NAME}" 2>/dev/null)" = true ] \
    || { docker logs "${NAME}" 2>&1 | tail -n 30; die "the container stopped while starting"; }
  state="$(ct systemctl is-system-running 2>/dev/null || true)"
  case "${state}" in running|degraded) break ;; esac
  sleep 2
done
case "${state}" in
  running) ;;
  degraded) log "container is up, with failed units: $(ct systemctl --failed --plain --no-legend | awk '{print $1}' | xargs)" ;;
  *) docker logs "${NAME}" 2>&1 | tail -n 30; die "systemd didn't finish starting (state: ${state:-unknown})" ;;
esac
log "container: $(ct sh -c '. /etc/os-release; echo "${PRETTY_NAME}"'), $(ct dpkg --print-architecture), uname -m $(ct uname -m)"

log "installing the package (log: ${WORK}/install.log)"
docker cp -q "${WORK}/thothnas.deb" "${NAME}:/var/tmp/thothnas.deb"
ct sh -c 'apt-get update -q && DEBIAN_FRONTEND=noninteractive THOTHNAS_NO_DEFAULT_FEATURES=1 apt-get install -y -q /var/tmp/thothnas.deb' \
  > "${WORK}/install.log" 2>&1 || { tail -n 30 "${WORK}/install.log"; die "package install failed"; }

URL="http://127.0.0.1:${WEB_PORT}"
start=${SECONDS}
until curl -fs -o /dev/null "${URL}/login"; do
  [ $((SECONDS - start)) -lt 300 ] || { ct journalctl -u thothnas -n 40 --no-pager || true; die "web UI did not come up"; }
  sleep 2
done
log "web UI up after $((SECONDS - start))s"

log "running tests: ${TEST_ARGS[*]}"
rc=0
THOTHNAS_DISPOSABLE=1 THOTHNAS_PASSWORD="${TESTER_PW}" python3 "${REPO}/tests/test_thothnas.py" \
  --url "${URL}" --user "${TESTER}" --source "${REPO}" "${TEST_ARGS[@]}" || rc=$?

ct journalctl -u thothnas --no-pager > "${WORK}/thothnas.journal" 2>&1 || true
[ "${rc}" -eq 0 ] || echo "==> server log saved to ${WORK}/thothnas.journal"

if [ "${KEEP}" -eq 1 ]; then
  echo "==> container left running: web ${URL} (${TESTER} / ${TESTER_PW})"
  echo "    a shell in it: docker exec -it ${NAME} bash"
  echo "    press Ctrl-C to stop it"
  while [ "$(docker inspect -f '{{.State.Running}}' "${NAME}" 2>/dev/null)" = true ]; do sleep 5; done
fi
exit "${rc}"
