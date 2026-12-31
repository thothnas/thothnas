#!/bin/bash
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License version 3 as published by
# the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY; see the
# LICENSE file or <https://www.gnu.org/licenses/gpl-3.0.html> for details.
#
# Tests packaging/install.sh on a plain cloud image of Debian 13 or Ubuntu
# 26.04: nothing preinstalled but a sudo user, as a new user's machine would
# be. The script installs the real package from the apt repository on the web,
# so the VM needs internet access. Never touches the host.
#
# Usage: sudo tests/vm/test-install-script.sh [--os debian-13|ubuntu-26.04]
#                                             [--published] [--keep]
#   --os         the release to try (default: debian-13)
#   --published  run the copy on the web server (curl ... | sudo bash) instead
#                of this checkout's packaging/install.sh
#   --keep       leave the VM running at the end (Ctrl-C stops it)
#
# Needs: qemu-system-x86_64 or qemu-system-aarch64 (+ qemu-efi-aarch64),
# qemu-img, ssh, curl, and cloud-localds, genisoimage or xorriso. The cloud
# image and SSH key are cached in tests/vm/.artifacts, shared with run.sh.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
ART="$(realpath -m "${THOTHNAS_VM_ARTIFACTS:-${HERE}/.artifacts}")"
REPO_URL="https://thothnas.org"
TESTER=tester
TESTER_PW=thothtest
OS=debian-13
PUBLISHED=0
KEEP=0
QEMU_PID=""

usage() { awk 'NR < 10 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "==> $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --os) OS="${2:-}"; shift ;;
    --published) PUBLISHED=1 ;;
    --keep) KEEP=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

case "$(uname -m)" in
  x86_64) ARCH=amd64 QEMU=qemu-system-x86_64 TTY=/dev/ttyS0 MACHINE=() ;;
  aarch64) ARCH=arm64 QEMU=qemu-system-aarch64 TTY=/dev/ttyAMA0 MACHINE=(-machine virt,gic-version=max) ;;
  *) die "unsupported host $(uname -m)" ;;
esac
case "${OS}" in
  debian-13) IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-${ARCH}.qcow2" ;;
  ubuntu-26.04) IMAGE_URL="https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-${ARCH}.img" ;;
  *) die "--os is debian-13 or ubuntu-26.04" ;;
esac

for c in "${QEMU}" qemu-img ssh ssh-keygen scp curl python3; do
  command -v "$c" >/dev/null || die "$c not installed"
done
{ [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || die "no access to /dev/kvm (run with sudo)"
if [ "${ARCH}" = arm64 ]; then
  for f in /usr/share/qemu-efi-aarch64/QEMU_EFI.fd /usr/share/AAVMF/AAVMF_CODE.fd ""; do
    [ -z "$f" ] || [ -f "$f" ] && break
  done
  [ -n "$f" ] || die "no arm64 UEFI firmware (apt install qemu-efi-aarch64)"
  MACHINE+=(-bios "$f")
fi
# A KVM vCPU must stay on one kind of core (as in run.sh): big cores only
CPUS=2
PIN=()
if [ "${ARCH}" = arm64 ]; then
  big="$(for c in /sys/devices/system/cpu/cpu[0-9]*; do
           [ -r "$c/cpu_capacity" ] && echo "$(cat "$c/cpu_capacity") ${c##*cpu}"
         done | sort -n | awk '{cap[NR]=$1; id[NR]=$2} END {for (i=1;i<=NR;i++) if (cap[i]==cap[NR]) printf "%s%s", (n++?",":""), id[i]}')"
  if [ -n "${big}" ] && [ "$(echo "${big}" | tr ',' '\n' | wc -l)" -lt "$(nproc --all)" ]; then
    command -v taskset >/dev/null || die "taskset not installed (util-linux)"
    nbig="$(echo "${big}" | tr ',' '\n' | wc -l)"
    [ "${CPUS}" -le "${nbig}" ] || CPUS="${nbig}"
    PIN=(taskset -c "${big}")
  fi
fi

make_seed() { # <dir with user-data + meta-data> <out.iso>
  if command -v cloud-localds >/dev/null; then cloud-localds "$2" "$1/user-data" "$1/meta-data"
  elif command -v genisoimage >/dev/null; then genisoimage -output "$2" -volid cidata -joliet -rock "$1/user-data" "$1/meta-data" >/dev/null 2>&1
  elif command -v xorriso >/dev/null; then xorriso -as mkisofs -output "$2" -volid cidata -joliet -rock "$1/user-data" "$1/meta-data" >/dev/null 2>&1
  else die "need cloud-localds, genisoimage or xorriso to build the cloud-init seed"; fi
}
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

mkdir -p "${ART}"
WORK="$(mktemp -d "${ART}/install-test.XXXXXX")"
chmod 755 "${WORK}"
SERIAL="${WORK}/serial.log"
cleanup() {
  local rc=$?
  [ -z "${QEMU_PID}" ] || kill "${QEMU_PID}" 2>/dev/null || true
  rm -f "${WORK}"/*.qcow2
  if [ "${rc}" -eq 0 ]; then rm -rf "${WORK}"; else echo "==> logs kept in ${WORK}"; fi
}
trap cleanup EXIT

BASE="${ART}/$(basename "${IMAGE_URL}")"
if [ ! -f "${BASE}" ]; then
  log "downloading ${IMAGE_URL}"
  curl -fSL -o "${BASE}.part" "${IMAGE_URL}"
  mv "${BASE}.part" "${BASE}"
fi
KEY="${ART}/id_ed25519"
[ -f "${KEY}" ] || ssh-keygen -q -t ed25519 -N '' -C thothnas-vm-test -f "${KEY}"
[ -z "${SUDO_USER:-}" ] || chown "${SUDO_USER}:" "${KEY}" "${KEY}.pub"
SSH_OPTS=(-i "${KEY}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)

# A sudo user and nothing else; SLIRP's DNS fails when the host uses the
# 127.0.0.53 stub, so the guest asks public resolvers (as in run.sh)
cat > "${WORK}/meta-data" <<EOF
instance-id: thothnas-install-test-$(date +%s)
local-hostname: thothnas-install-test
EOF
cat > "${WORK}/user-data" <<EOF
#cloud-config
bootcmd:
  - [sh, -c, 'systemctl disable --now systemd-resolved 2>/dev/null; rm -f /etc/resolv.conf; printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/resolv.conf']
users:
  - name: ${TESTER}
    groups: [sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: false
    plain_text_passwd: ${TESTER_PW}
    ssh_authorized_keys: ["$(cat "${KEY}.pub")"]
EOF
make_seed "${WORK}" "${WORK}/seed.iso"
qemu-img create -q -f qcow2 -F qcow2 -b "${BASE}" "${WORK}/disk.qcow2" 20G

SSH_PORT="$(free_port)"; WEB_PORT="$(free_port)"
log "booting a plain ${OS} VM"
"${PIN[@]}" "${QEMU}" "${MACHINE[@]}" -enable-kvm -cpu host -m 2048 -smp "${CPUS}" \
  -display none -monitor none -serial "file:${SERIAL}" \
  -drive "file=${WORK}/disk.qcow2,if=virtio,format=qcow2" \
  -drive "file=${WORK}/seed.iso,if=virtio,format=raw,readonly=on" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${WEB_PORT}-:5000" \
  -device virtio-net-pci,netdev=net0,romfile= &
QEMU_PID=$!

vm() { LC_ALL=C.UTF-8 ssh "${SSH_OPTS[@]}" -p "${SSH_PORT}" "${TESTER}@127.0.0.1" "$@"; }
deadline=$(( $(date +%s) + 600 ))
until vm true 2>/dev/null; do
  kill -0 "${QEMU_PID}" 2>/dev/null || die "VM exited early; serial log: ${SERIAL}"
  [ "$(date +%s)" -lt "${deadline}" ] || die "VM not reachable over SSH; serial log: ${SERIAL}"
  sleep 5
done
vm 'cloud-init status --wait' >/dev/null 2>&1 || true
log "VM: $(vm '. /etc/os-release; echo "${PRETTY_NAME}"') ($(vm 'dpkg --print-architecture'))"
vm '! getent group thothnas && ! dpkg -s thothnas' >/dev/null 2>&1 || die "the image isn't plain: thothnas is already there"
scp "${SSH_OPTS[@]}" -P "${SSH_PORT}" -q "${REPO}/packaging/install.sh" "${TESTER}@127.0.0.1:/tmp/install.sh"

FAILED=0
pass() { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILED=$((FAILED + 1)); }
check() { # <description> <command run in the VM>
  if vm "$2" >> "${WORK}/checks.log" 2>&1; then pass "$1"; else fail "$1 (see ${WORK}/checks.log)"; fi
}

# --- refused before changing anything ---------------------------------------
log "what it refuses"
out="$(vm 'bash /tmp/install.sh' 2>&1)" && fail "runs without root" \
  || { grep -q "run it as root" <<< "${out}" && pass "refuses to run without root" || fail "without root: ${out}"; }
out="$(vm 'sudo bash /tmp/install.sh --suite nightly' 2>&1)" && fail "accepts --suite nightly" \
  || { grep -q "testing or stable" <<< "${out}" && pass "refuses an unknown suite" || fail "--suite nightly: ${out}"; }
check "nothing was changed by those" '[ ! -e /etc/apt/sources.list.d/thothnas.sources ] && ! dpkg -s thothnas'

# --- the install, as users run it -------------------------------------------
if [ "${PUBLISHED}" -eq 1 ]; then
  log "installing: curl -fsSL ${REPO_URL}/install.sh | sudo bash (log: ${WORK}/install.log)"
  cmd="curl -fsSL ${REPO_URL}/install.sh | sudo bash"
else
  log "installing: cat install.sh | sudo bash (log: ${WORK}/install.log)"
  cmd="cat /tmp/install.sh | sudo bash"
fi
# Piped, as for users, and without a terminal: any question would hang or fail it
if vm "${cmd}" < /dev/null > "${WORK}/install.log" 2>&1; then
  pass "install finished"
else
  tail -n 30 "${WORK}/install.log"; fail "install failed"
fi
grep -q "${TESTER} can now log in" "${WORK}/install.log" && pass "says the sudo user can log in" || fail "no word about the sudo user"
grep -q "Done. Open http://[0-9.]*:5000" "${WORK}/install.log" && pass "prints the web address" || fail "no web address printed"
grep -qi "conffile\|configuration file '/etc" "${WORK}/install.log" && fail "dpkg asked about a configuration file" || pass "no configuration file question"

check "thothnas is installed" 'dpkg-query -W -f="\${Status}" thothnas | grep -q "install ok installed"'
check "it came from the repository" 'apt-cache policy thothnas | grep -q "thothnas.org"'
check "the installed version is the newest there" '[ "$(apt-cache policy thothnas | awk "/Installed:/ {print \$2}")" = "$(apt-cache policy thothnas | awk "/Candidate:/ {print \$2}")" ]'
check "${TESTER} is in the thothnas group" "id -nG ${TESTER} | tr ' ' '\n' | grep -qx thothnas"
check "thothnas.service is running" 'systemctl is-active -q thothnas'
check "no leftover .dpkg-dist/.dpkg-old files" '! ls /etc/apt/sources.list.d/ | grep -q "\.dpkg-\|\.ucf-"'
check "apt update is clean (no duplicate or unsigned sources)" '! sudo apt-get update 2>&1 | grep -E "^(W|E):"'
check "the key is in place" '[ -s /usr/share/keyrings/thothnas-archive-keyring.gpg ]'
if [ "${PUBLISHED}" -eq 0 ]; then
  # The package owns the sources file as a conffile; the script's copy must match it
  scp "${SSH_OPTS[@]}" -P "${SSH_PORT}" -q "${REPO}/packaging/thothnas.sources" "${TESTER}@127.0.0.1:/tmp/thothnas.sources"
  check "the sources file is the package's own" 'cmp /etc/apt/sources.list.d/thothnas.sources /tmp/thothnas.sources'
fi

# --- the web UI, through the forwarded port -----------------------------------
URL="http://127.0.0.1:${WEB_PORT}"
for _ in $(seq 30); do curl -fs -o /dev/null "${URL}/login" && break; sleep 2; done
if curl -fs "${URL}/login" | grep -qi "password"; then pass "the login page answers"; else fail "no login page at ${URL}/login"; fi
JAR="${WORK}/cookies"
curl -fs -c "${JAR}" -b "${JAR}" -o /dev/null --data-urlencode "username=${TESTER}" \
  --data-urlencode "password=${TESTER_PW}" "${URL}/login" || true
if curl -fs -b "${JAR}" "${URL}/api/auth/status" | grep -q '"authenticated": *true'; then
  pass "${TESTER} can log in"
else
  fail "${TESTER} can't log in"
fi

# --- again ------------------------------------------------------------------
log "running it again"
if vm 'sudo bash /tmp/install.sh' < /dev/null > "${WORK}/install2.log" 2>&1; then pass "a second run works"; else tail -n 20 "${WORK}/install2.log"; fail "a second run failed"; fi
check "still running after the second run" 'systemctl is-active -q thothnas'

# As from 'su -': no SUDO_USER, so it only says how to add someone
if vm 'sudo env -u SUDO_USER bash /tmp/install.sh' < /dev/null > "${WORK}/install3.log" 2>&1 \
   && grep -q "usermod -aG thothnas" "${WORK}/install3.log"; then
  pass "run as root without sudo, it says how to add an administrator"
else
  fail "run as root without sudo (see ${WORK}/install3.log)"
fi

echo
if [ "${FAILED}" -eq 0 ]; then log "all checks passed"; else log "${FAILED} check(s) failed"; fi
if [ "${KEEP}" -eq 1 ]; then
  echo "VM left running: ssh -i ${KEY} -p ${SSH_PORT} ${TESTER}@127.0.0.1 (password ${TESTER_PW}); web UI ${URL}"
  echo "Ctrl-C stops it."
  wait "${QEMU_PID}" || true
fi
[ "${FAILED}" -eq 0 ]
