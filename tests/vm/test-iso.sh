#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Test a ThothNAS install ISO (./build-iso.sh) by installing from it in a
# throwaway amd64 VM, as a user would from a USB stick, then checking the new
# system and running tests/test_thothnas.py against it.
#
#   1. Makes a copy of the ISO with the questions it leaves to the user
#      answered: language, account (tester / thothtest), the disk (the VM's
#      first), plus the test's SSH key. The ThothNAS boot entry, the answer
#      file and late.sh are the ISO's own; only answers are added.
#   2. Boots that copy from a USB stick (or --media cd) in a VM with a blank
#      system disk and a spare disk with a marker on it, through its boot
#      menu's default entry, and waits for the install to finish.
#   3. Boots the installed system without the stick and checks: the firmware
#      it booted in, thothnas from the ISO installed during setup, tester an
#      administrator, the service and web login, the first-boot unit gone,
#      apt clean, the spare disk untouched. Then runs test_thothnas.py
#      (default: --tier read).
#
# The VM gets internet through QEMU's user-mode NAT (the installers download
# packages); only SSH and the web UI are forwarded, to 127.0.0.1. Nothing on
# this host changes but tests/vm/.artifacts. Takes 15-30 minutes with KVM; on a
# host that isn't amd64 the VM is emulated (very slow), so use --remote.
#
# --remote [USER@]HOST (or THOTHNAS_VM_REMOTE) runs it on another machine over
# SSH: the checkout and the ISO are copied there (to ~/thothnas-vmtest,
# THOTHNAS_VM_REMOTE_DIR; the ISO is kept, so a second run with the same ISO
# copies nothing), the VM's ports are forwarded here and the logs copied back
# to .artifacts/remote-HOST-iso-run.*. It runs with sudo there when that user
# can't use /dev/kvm.
#
# Usage: tests/vm/test-iso.sh --iso FILE [--firmware uefi|bios|secureboot]
#                             [--media usb|cd] [--keep] [--tcg] [--mem MB]
#                             [--cpus N] [--remote [USER@]HOST | --local]
#                             [-- test args...]
#   --iso FILE    the ISO to test (from ./build-iso.sh)
#   --firmware F  uefi (the default), bios (legacy boot), or secureboot (UEFI
#                 with Secure Boot on and Microsoft's keys, as on most PCs)
#   --media M     usb (the default: the ISO as a USB stick) or cd
#   --keep        leave the installed VM running at the end (Ctrl-C stops it)
#                 and keep its disks
#   --tcg         software emulation instead of KVM
#   --mem MB      memory (default 4096; Ubuntu's installer needs 4096)
#   --cpus N      vCPUs (default 2)
#   --remote H    run on [USER@]H (see above); --local undoes THOTHNAS_VM_REMOTE
#   Test args go to test_thothnas.py (default: --tier read). Examples:
#     ./build-iso.sh --os ubuntu-26.04
#     sudo tests/vm/test-iso.sh --iso dist/thothnas-1.0.0-ubuntu-26.04.1-amd64.iso
#     tests/vm/test-iso.sh --remote me@fastbox --iso dist/thothnas-1.0.0-debian-13.7.0-amd64.iso --firmware bios
#     sudo tests/vm/test-iso.sh --iso X.iso -- --tier crud -k users
# Needs: qemu-system-x86_64, qemu-img, ovmf (UEFI), xorriso, ssh, curl,
# openssl, python3-requests. Logs of a failed run stay in .artifacts/iso-run.*.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
ART="$(realpath -m "${THOTHNAS_VM_ARTIFACTS:-${HERE}/.artifacts}")"
TESTER=tester
TESTER_PW=thothtest
KEEP_RUNS=5
ISO=""
FIRMWARE=uefi
MEDIA=usb
KEEP=0
STAY=0
MEM=4096
CPUS=2
ACCEL=(-enable-kvm -cpu host)
SLOW=1
TEST_ARGS=()
QEMU_PID=""
REMOTE="${THOTHNAS_VM_REMOTE:-}"
FWD=()          # what a remote test-iso.sh gets: all but --remote/--local/--iso
MARKER="THOTHNAS-ISO-TEST-SPARE-DISK"

usage() { awk 'NR < 4 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "==> $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --remote|--local|--iso) ;;
    --firmware|--media|--mem|--cpus) FWD+=("$1" "${2:-}") ;;
    --) FWD+=("$@") ;;
    *) FWD+=("$1") ;;
  esac
  case "$1" in
    --iso) ISO="$(realpath "${2:-}")"; shift ;;
    --firmware) FIRMWARE="${2:-}"; shift ;;
    --media) MEDIA="${2:-}"; shift ;;
    --keep) KEEP=1; STAY=1 ;;
    --tcg) ACCEL=(-accel tcg -cpu max); SLOW=6 ;;
    --mem) MEM="$2"; shift ;;
    --cpus) CPUS="$2"; shift ;;
    --remote) REMOTE="$2"; shift ;;
    --local) REMOTE="" ;;
    -h|--help) usage; exit 0 ;;
    --) shift; TEST_ARGS=("$@"); break ;;
    *) echo "unknown arg: $1 (test arguments go after --)" >&2; exit 2 ;;
  esac
  shift
done
[ ${#TEST_ARGS[@]} -eq 0 ] && TEST_ARGS=(--tier read)
[ -n "${ISO}" ] || { usage >&2; exit 2; }
[ -f "${ISO}" ] || die "no such ISO: ${ISO}"
case "${FIRMWARE}" in uefi|bios|secureboot) ;; *) die "--firmware is uefi, bios or secureboot" ;; esac
case "${MEDIA}" in usb|cd) ;; *) die "--media is usb or cd" ;; esac

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# --- run on another machine ---------------------------------------------------
# As run.sh's: everything below happens there; this side copies the checkout
# and the ISO, forwards the VM's ports and fetches the logs
run_remote() {
  local host="$1" dir="${THOTHNAS_VM_REMOTE_DIR:-thothnas-vmtest}"
  local tag="remote-${host//[^A-Za-z0-9._-]/_}"
  [ -z "${SUDO_USER:-}" ] || die "--remote doesn't need sudo on this side; run it as yourself, so ssh uses your keys"
  for c in ssh rsync python3; do command -v "$c" >/dev/null || die "$c not installed"; done
  mkdir -p "${ART}"
  local tmp
  tmp="$(mktemp -d)"
  local ssh_cm=(-o ControlMaster=auto -o "ControlPath=${tmp}/cm" -o ControlPersist=60)
  trap "$(printf '%q ' ssh "${ssh_cm[@]}" -O exit "${host}") 2>/dev/null; rm -rf $(printf '%q' "${tmp}")" EXIT

  log "checking ${host}"
  local info
  info="$(ssh "${ssh_cm[@]}" "${host}" '[ -r /dev/kvm ] && [ -w /dev/kvm ] && echo kvm || echo nokvm; command -v rsync >/dev/null && echo rsync || echo norsync; uname -m')" \
    || die "can't reach ${host} over SSH"
  case "${info}" in *norsync*) die "rsync is not installed on ${host}" ;; esac
  case "${info}" in *x86_64*) ;; *) log "${host} isn't amd64: the VM will be emulated, very slowly" ;; esac
  local sudo=()
  case "${info}" in nokvm*) [ "${host%%@*}" = root ] || sudo=(sudo) ;; esac

  log "copying the checkout to ${host}:${dir}"
  ssh "${ssh_cm[@]}" "${host}" "mkdir -p $(printf '%q' "${dir}")/src $(printf '%q' "${dir}")/iso"
  rsync -a --delete -e "ssh ${ssh_cm[*]}" \
    --exclude=/.git/ --exclude=/dist/ --exclude=/.claude/ --exclude=__pycache__ \
    --exclude=/tests/vm/.artifacts/ --exclude=/tests/hw/.artifacts/ \
    "${REPO}/" "${host}:${dir}/src/"
  log "copying ${ISO##*/} (only what changed)"
  rsync -t --partial --info=progress2 -e "ssh ${ssh_cm[*]}" "${ISO}" "${host}:${dir}/iso/"

  local ssh_port web_port
  ssh_port="$(free_port)"; web_port="$(free_port)"
  local envs=(THOTHNAS_VM_ARTIFACTS="${dir}/artifacts" THOTHNAS_VM_PORTS="${ssh_port},${web_port}" PYTHONDONTWRITEBYTECODE=1)
  local cmd
  cmd="cd && $(printf '%q ' "${sudo[@]}" env "${envs[@]}" "${dir}/src/tests/vm/test-iso.sh" --iso "${dir}/iso/${ISO##*/}" "${FWD[@]}")"
  log "running on ${host}$([ ${#sudo[@]} -eq 0 ] || echo ' with sudo'); the VM's web UI and SSH ports are forwarded here"
  local rc=0
  ssh -t "${ssh_cm[@]}" -o ExitOnForwardFailure=no \
    -L "${ssh_port}:127.0.0.1:${ssh_port}" -L "${web_port}:127.0.0.1:${web_port}" \
    "${host}" "${cmd}" || rc=$?

  local run
  run="$(ssh "${ssh_cm[@]}" "${host}" "cd && cat $(printf '%q' "${dir}/artifacts/last-iso-run") 2>/dev/null" || true)"
  if [ -n "${run}" ] && ssh "${ssh_cm[@]}" "${host}" "test -d $(printf '%q' "${run}")"; then
    local here="${ART}/${tag}-${run##*/}"
    if rsync -a -e "ssh ${ssh_cm[*]}" --exclude='*.qcow2' --exclude='*.img' --exclude='*.iso' --exclude='*.fd' \
         --exclude=qemu.pid "${host}:${run}/" "${here}/"; then
      log "logs copied to ${here}"
    fi
  fi
  exit "${rc}"
}
[ -z "${REMOTE}" ] || run_remote "${REMOTE}"

# --- this machine ---------------------------------------------------------------
[ "$(uname -m)" = x86_64 ] || { ACCEL=(-accel tcg -cpu max); SLOW=6; log "this host isn't amd64: emulating the VM, very slowly (--remote runs it elsewhere)"; }
for c in qemu-system-x86_64 qemu-img xorriso ssh ssh-keygen scp curl python3 openssl; do
  command -v "$c" >/dev/null || die "$c not installed"
done
python3 -c 'import requests' 2>/dev/null || die "python3-requests not installed"
[ "${ACCEL[0]}" != -enable-kvm ] || { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } \
  || die "no access to /dev/kvm (run as root or: sudo usermod -aG kvm $USER, then log in again)"

# Firmware: OVMF's code and a copy of its variables per run (the installer
# writes its boot entry there); SeaBIOS, QEMU's own, for bios
MACHINE=(-machine q35)
OVMF_CODE=""; OVMF_VARS=""
pick() { local f; for f in "$@"; do [ -f "$f" ] && { echo "$f"; return 0; }; done; return 1; }
case "${FIRMWARE}" in
  uefi)
    OVMF_CODE="$(pick /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd /usr/share/edk2/ovmf/OVMF_CODE.fd)" \
      || die "no UEFI firmware (apt install ovmf)"
    OVMF_VARS="$(pick "${OVMF_CODE/CODE/VARS}" /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/OVMF_VARS.fd)" \
      || die "no UEFI variables file next to ${OVMF_CODE}" ;;
  secureboot)
    OVMF_CODE="$(pick /usr/share/OVMF/OVMF_CODE_4M.secboot.fd /usr/share/OVMF/OVMF_CODE.secboot.fd /usr/share/edk2/ovmf/OVMF_CODE.secboot.fd)" \
      || die "no Secure Boot UEFI firmware (apt install ovmf)"
    OVMF_VARS="$(pick /usr/share/OVMF/OVMF_VARS_4M.ms.fd /usr/share/OVMF/OVMF_VARS.ms.fd /usr/share/edk2/ovmf/OVMF_VARS.secboot.fd)" \
      || die "no UEFI variables with Microsoft's keys (apt install ovmf)"
    MACHINE=(-machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on) ;;
esac

# --- what's on the ISO ------------------------------------------------------------
TOP="$(xorriso -indev "${ISO}" -ls / 2>/dev/null)"
grep -qx "'thothnas'" <<< "${TOP}" || die "${ISO##*/} isn't a ThothNAS ISO (no /thothnas; build one with ./build-iso.sh)"
if grep -qx "'install.amd'" <<< "${TOP}"; then DISTRO=debian
elif grep -qx "'casper'" <<< "${TOP}"; then DISTRO=ubuntu
else die "${ISO##*/}: neither Debian's nor Ubuntu's installer"; fi

mkdir -p "${ART}"
# Earlier runs: the disks of any whose VM isn't running, and all but the newest few
for old in "${ART}"/iso-run.*/; do
  [ -d "${old}" ] || continue
  pid="$(cat "${old}qemu.pid" 2>/dev/null || true)"
  if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then continue; fi
  rm -f "${old}"*.qcow2 "${old}"*.img "${old}"*.iso "${old}"*.fd
done
{ ls -1dt "${ART}"/iso-run.*/ 2>/dev/null || true; } | tail -n +$((KEEP_RUNS + 1)) | while read -r old; do
  pid="$(cat "${old}qemu.pid" 2>/dev/null || true)"
  { [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; } || rm -rf "${old}"
done
free_gb=$(( $(df -Pk "${ART}" | awk 'NR==2 {print $4}') / 1024 / 1024 ))
[ "${free_gb}" -ge 15 ] || die "only ${free_gb} GB free in ${ART}; a run needs about 15 GB"

WORK="$(mktemp -d "${ART}/iso-run.XXXXXX")"
chmod 755 "${WORK}"
echo "${WORK}" > "${ART}/last-iso-run"
SERIAL="${WORK}/install-serial.log"
# QEMU's monitor, for screenshots; a socket's path must be short (108 bytes)
MONITOR="$(mktemp -u /tmp/tn-iso-monitor.XXXXXX)"
cleanup() {
  local rc=$?
  rm -f "${MONITOR}"
  [ -z "${QEMU_PID}" ] || kill "${QEMU_PID}" 2>/dev/null || true
  if [ "${KEEP}" -eq 1 ]; then
    echo "==> run files kept in ${WORK}"
  elif [ "${STAY}" -eq 1 ] || [ "${rc}" -ne 0 ]; then
    rm -f "${WORK}"/*.qcow2 "${WORK}"/*.img "${WORK}"/*.iso "${WORK}"/*.fd "${WORK}/qemu.pid"
    echo "==> logs kept in ${WORK}"
  else
    rm -rf "${WORK}"
  fi
}
trap cleanup EXIT

KEY="${ART}/id_ed25519"
[ -f "${KEY}" ] || ssh-keygen -q -t ed25519 -N '' -C thothnas-vm-test -f "${KEY}"
[ -z "${SUDO_USER:-}" ] || chown "${SUDO_USER}:" "${KEY}" "${KEY}.pub"
SSH_OPTS=(-i "${KEY}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes)
PUBKEY="$(cat "${KEY}.pub")"

T="${WORK}/iso"
mkdir -p "${T}"
xorriso -osirrox on -indev "${ISO}" -extract /thothnas/VERSION "${T}/VERSION" -extract /boot/grub/grub.cfg "${T}/grub.cfg" >/dev/null 2>&1 \
  || die "couldn't read ${ISO##*/}"
VERSION="$(cat "${T}/VERSION")"
log "testing ${ISO##*/}: thothnas ${VERSION} on ${DISTRO}, ${FIRMWARE} firmware, from ${MEDIA}"

# SLIRP forwards DNS to this host's resolver, which fails when that is a
# 127.0.0.x stub (systemd-resolved): then the VM gets a fixed address and
# public resolvers instead of DHCP's (as run.sh's guests do)
STATIC=0
grep -qE '^nameserver[[:space:]]+127\.' /etc/resolv.conf 2>/dev/null && STATIC=1

# --- the test copy: the user's answers added ------------------------------------
# Each sed must hit the ISO's ThothNAS entry, or the ISO isn't what we think
patch_cfg() { # <file> <sed script> <text that must then be there>
  sed -i "$2" "$1"
  grep -qF -- "$3" "$1" || die "${ISO##*/}: no ThothNAS boot entry in ${1##*/}"
}
chmod u+w "${T}"/*
CONSOLE="console=tty0 console=ttyS0,115200n8"
# late.sh runs local.sh at the end of setup, with its helpers: passwordless
# sudo for the checks, and on Debian (where the account exists by then) the
# SSH key; Ubuntu's installer adds that itself
cat > "${T}/local.sh" <<EOF
echo '${TESTER} ALL=(ALL) NOPASSWD:ALL' > /target/etc/sudoers.d/thothnas-iso-test
chmod 440 /target/etc/sudoers.d/thothnas-iso-test
if [ -d /target/home/${TESTER} ]; then
  mkdir -p /target/home/${TESTER}/.ssh
  echo '${PUBKEY}' > /target/home/${TESTER}/.ssh/authorized_keys
  out sh -c 'chown -R ${TESTER}: /home/${TESTER}/.ssh && chmod 700 /home/${TESTER}/.ssh && chmod 600 /home/${TESTER}/.ssh/authorized_keys'
fi
# What late.sh did, for install-serial.log
{ echo "=== thothnas-iso.log ==="; cat /target/var/log/thothnas-iso.log; echo "=== end ==="; } > /dev/ttyS0 2>/dev/null || true
EOF
MAP=(-map "${T}/grub.cfg" /boot/grub/grub.cfg -map "${T}/local.sh" /thothnas/local.sh)
if [ "${DISTRO}" = debian ]; then
  xorriso -osirrox on -indev "${ISO}" -extract /thothnas/preseed.cfg "${T}/preseed.cfg" >/dev/null 2>&1 || die "no /thothnas/preseed.cfg on the ISO"
  chmod u+w "${T}/preseed.cfg"
  # Later answers win, so these override the ISO's own where they overlap
  cat >> "${T}/preseed.cfg" <<EOF

# --- added by tests/vm/test-iso.sh: what the user answers ---
d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i time/zone string UTC
d-i passwd/user-fullname string Tester
d-i passwd/username string ${TESTER}
d-i passwd/user-password password ${TESTER_PW}
d-i passwd/user-password-again password ${TESTER_PW}
d-i user-setup/allow-password-weak boolean true
d-i partman-auto/disk string /dev/vda
d-i partman-auto/method string regular
d-i partman-auto/choose_recipe select atomic
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
d-i partman-efi/non_efi_system boolean true
d-i grub-installer/only_debian boolean true
d-i grub-installer/with_other_os boolean true
d-i grub-installer/choose_bootdev select /dev/vda
d-i grub-installer/bootdev string /dev/vda
d-i finish-install/reboot_in_progress note
d-i debian-installer/exit/poweroff boolean true
EOF
  if [ "${STATIC}" -eq 1 ]; then
    cat >> "${T}/preseed.cfg" <<'EOF'
d-i netcfg/disable_autoconfig boolean true
d-i netcfg/get_ipaddress string 10.0.2.15
d-i netcfg/get_netmask string 255.255.255.0
d-i netcfg/get_gateway string 10.0.2.2
d-i netcfg/get_nameservers string 1.1.1.1
d-i netcfg/confirm_static boolean true
EOF
  fi
  # Unattended, on the serial console with the text installer; what follows
  # --- the installer gives the installed system too, so its boot shows in
  # serial.log
  ARGS="auto=true priority=critical console=ttyS0,115200n8"
  patch_cfg "${T}/grub.cfg" "/^menuentry .*ThothNAS/,/^}/{ s|preseed.cfg |preseed.cfg ${ARGS} |; s|--- quiet|--- ${CONSOLE}|; s|/gtk/initrd.gz|/initrd.gz| }; s/^set timeout=.*/set timeout=1/" "${ARGS}"
  MAP+=(-map "${T}/preseed.cfg" /thothnas/preseed.cfg)
  if grep -qx "'isolinux'" <<< "${TOP}"; then
    xorriso -osirrox on -indev "${ISO}" -extract /isolinux/menu.cfg "${T}/menu.cfg" -extract /isolinux/isolinux.cfg "${T}/isolinux.cfg" >/dev/null 2>&1
    chmod u+w "${T}/menu.cfg" "${T}/isolinux.cfg"
    patch_cfg "${T}/menu.cfg" "/thothnas\/preseed.cfg/{ s|preseed.cfg |preseed.cfg ${ARGS} |; s|--- quiet|--- ${CONSOLE}|; s|/gtk/initrd.gz|/initrd.gz| }" "${ARGS}"
    sed -i 's/^timeout .*/timeout 10/' "${T}/isolinux.cfg"
    MAP+=(-map "${T}/menu.cfg" /isolinux/menu.cfg -map "${T}/isolinux.cfg" /isolinux/isolinux.cfg)
  fi
else
  xorriso -osirrox on -indev "${ISO}" -extract /autoinstall.yaml "${T}/autoinstall.yaml" >/dev/null 2>&1 || die "no /autoinstall.yaml on the ISO"
  chmod u+w "${T}/autoinstall.yaml"
  HASH="$(openssl passwd -6 "${TESTER_PW}")"
  # The ISO's answers but for the ones the user gives, which are filled in;
  # its late-commands stay
  grep -vE '^  (interactive-sections|identity|ssh|storage|shutdown|network):' "${T}/autoinstall.yaml" > "${T}/a.yaml"
  cat >> "${T}/a.yaml" <<EOF
  identity: {hostname: thothnas, realname: Tester, username: ${TESTER}, password: '${HASH}'}
  ssh: {install-server: true, allow-pw: true, authorized-keys: ['${PUBKEY}']}
  storage: {layout: {name: lvm, match: {serial: tn-system}}}
  shutdown: poweroff
EOF
  if [ "${STATIC}" -eq 1 ]; then
    cat >> "${T}/a.yaml" <<'EOF'
  network: {version: 2, ethernets: {nic: {match: {name: "en*"}, addresses: [10.0.2.15/24], routes: [{to: default, via: 10.0.2.2}], nameservers: {addresses: [1.1.1.1, 8.8.8.8]}}}}
EOF
  fi
  mv "${T}/a.yaml" "${T}/autoinstall.yaml"
  # Serial console; fsck.mode=skip skips the 3 GB media check
  ARGS="console=ttyS0,115200n8 fsck.mode=skip"
  patch_cfg "${T}/grub.cfg" "/^menuentry .*ThothNAS/,/^}/{ s|autoinstall ---.*|autoinstall ${ARGS} --- ${CONSOLE}| }; s/^set timeout=.*/set timeout=1/" "${ARGS}"
  MAP+=(-map "${T}/autoinstall.yaml" /autoinstall.yaml)
fi
xorriso -indev "${ISO}" -outdev "${WORK}/test.iso" -boot_image any replay "${MAP[@]}" > "${WORK}/xorriso.log" 2>&1 \
  || { tail -n 20 "${WORK}/xorriso.log"; die "couldn't write the test copy of the ISO"; }

# --- the VM ------------------------------------------------------------------------
qemu-img create -q -f qcow2 "${WORK}/system.qcow2" 20G
# The spare disk: a marker at its start and end, where an installer that took
# it would write its partition tables
truncate -s 1G "${WORK}/spare.img"
printf '%s' "${MARKER}" | dd of="${WORK}/spare.img" conv=notrunc status=none
printf '%s' "${MARKER}" | dd of="${WORK}/spare.img" conv=notrunc bs=1 seek=$(( 1024 * 1024 * 1024 - ${#MARKER} )) status=none
[ -z "${OVMF_VARS}" ] || cp "${OVMF_VARS}" "${WORK}/vars.fd"

if [ -n "${THOTHNAS_VM_PORTS:-}" ]; then
  SSH_PORT="${THOTHNAS_VM_PORTS%,*}"; WEB_PORT="${THOTHNAS_VM_PORTS#*,}"
else
  SSH_PORT="$(free_port)"; WEB_PORT="$(free_port)"
fi

# boot_vm <serial log> <-netdev options> [extra qemu args...]: the network
# card, the system disk (booted from once there's no stick) and the spare. Each at a fixed PCI slot: Debian names network
# interfaces by slot (enp0s3), and the install's USB controller must not move
# the card, or the installed system's network config names another one
boot_vm() {
  local serial="$1" net="$2"; shift 2
  local fw=()
  [ -z "${OVMF_CODE}" ] || fw=(-drive "if=pflash,format=raw,unit=0,readonly=on,file=${OVMF_CODE}"
                              -drive "if=pflash,format=raw,unit=1,file=${WORK}/vars.fd")
  # SeaBIOS's own log (the disks it found, the boot order): install-seabios.log
  [ -n "${OVMF_CODE}" ] || fw=(-chardev "file,id=seabios,path=${serial%serial.log}seabios.log"
                              -device isa-debugcon,iobase=0x402,chardev=seabios)
  qemu-system-x86_64 "${MACHINE[@]}" "${ACCEL[@]}" -m "${MEM}" -smp "${CPUS}" "${fw[@]}" \
    -display none -monitor "unix:${MONITOR},server=on,wait=off" -serial "file:${serial}" \
    -netdev "${net}" -device virtio-net-pci,netdev=net0,romfile=,addr=0x3 \
    -drive "file=${WORK}/system.qcow2,if=none,id=sys,format=qcow2" -device virtio-blk-pci,drive=sys,serial=tn-system,bootindex=1,addr=0x4 \
    -drive "file=${WORK}/spare.img,if=none,id=spare,format=raw" -device virtio-blk-pci,drive=spare,serial=tn-spare,addr=0x5 \
    "$@" &
  QEMU_PID=$!
  echo "${QEMU_PID}" > "${WORK}/qemu.pid"
}

# screenshot <name>: the VM's screen as <name>.png in the run folder, through
# QEMU's monitor. The boot menus and firmware draw only there, not on the
# serial console
screenshot() {
  python3 - "${MONITOR}" "${WORK}/screen.ppm" "${WORK}/$1.png" <<'EOF' 2>/dev/null || true
import os, socket, struct, sys, time, zlib
sock, ppm, png = sys.argv[1:]
try:
    os.unlink(ppm)
except FileNotFoundError:
    pass
s = socket.socket(socket.AF_UNIX)
s.connect(sock)
s.settimeout(5)
time.sleep(0.3)
s.recv(65536)
s.sendall(("screendump %s\n" % ppm).encode())
for _ in range(50):
    time.sleep(0.2)
    if os.path.exists(ppm) and os.path.getsize(ppm) > 15:
        break
time.sleep(0.5)
s.close()
data = open(ppm, "rb").read()
# P6: magic, width, height, maxval, one whitespace, then RGB bytes
fields, i = [], 0
while len(fields) < 4:
    while data[i:i + 1].isspace():
        i += 1
    j = i
    while not data[j:j + 1].isspace():
        j += 1
    fields.append(data[i:j]); i = j
w, h = int(fields[1]), int(fields[2])
raw = data[i + 1:i + 1 + w * h * 3]
rows = b"".join(b"\0" + raw[y * w * 3:(y + 1) * w * 3] for y in range(h))
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
with open(png, "wb") as f:
    f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
os.unlink(ppm)
EOF
}

# The stick (or CD) boots first, as a user sets it to: SeaBIOS boots only the
# first hard disk in the boot order, and a USB stick counts as one. The
# installed system's boot has no stick, so then the system disk is first
if [ "${MEDIA}" = usb ]; then
  STICK=(-device qemu-xhci,addr=0x6 -drive "file=${WORK}/test.iso,if=none,id=stick,format=raw,readonly=on" -device usb-storage,drive=stick,bootindex=0)
else
  STICK=(-drive "file=${WORK}/test.iso,if=none,id=cd,media=cdrom,readonly=on" -device ide-cd,drive=cd,bootindex=0)
fi

log "installing (${MEM}MB, ${CPUS} vCPU; serial log: ${SERIAL})"
start=$(date +%s)
# -no-reboot: the installer's reboot or power-off ends QEMU
boot_vm "${SERIAL}" user,id=net0 -no-reboot "${STICK[@]}"
deadline=$(( start + 3600 * SLOW ))
next=$(( start + 300 ))
while kill -0 "${QEMU_PID}" 2>/dev/null; do
  now=$(date +%s)
  if [ "${now}" -ge "${deadline}" ]; then
    screenshot install-screen
    kill "${QEMU_PID}"; QEMU_PID=""
    tail -c 3000 "${SERIAL}" | tr -d '\r' | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' | tail -n 25
    die "the install didn't finish in $(( 60 * SLOW )) minutes; serial log: ${SERIAL}, screen: ${WORK}/install-screen.png"
  fi
  if [ "${now}" -ge "${next}" ]; then
    screenshot install-screen
    log "still installing ($(( (now - start) / 60 )) minutes; screen: ${WORK}/install-screen.png)"; next=$(( now + 300 ))
  fi
  sleep 5
done
qrc=0; wait "${QEMU_PID}" 2>/dev/null || qrc=$?
QEMU_PID=""
# A power-off or reboot by the guest ends QEMU with 0
[ "${qrc}" -eq 0 ] || die "QEMU failed (exit ${qrc}); serial log: ${SERIAL}"
log "install finished in $(( ($(date +%s) - start) / 60 )) minutes"

# --- the installed system ---------------------------------------------------------
log "starting the installed system (without the ${MEDIA})"
SERIAL="${WORK}/serial.log"
boot_vm "${SERIAL}" "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${WEB_PORT}-:5000"

vm() { LC_ALL=C.UTF-8 ssh "${SSH_OPTS[@]}" -p "${SSH_PORT}" "${TESTER}@127.0.0.1" "$@"; }
deadline=$(( $(date +%s) + 600 * SLOW ))
until err="$(vm true 2>&1)"; do
  kill -0 "${QEMU_PID}" 2>/dev/null || die "the installed system didn't start; serial log: ${SERIAL}"
  if [ "$(date +%s)" -ge "${deadline}" ]; then
    echo "--- the installed system's console (${SERIAL}):"
    tr -d '\r' < "${SERIAL}" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' | tail -n 30
    echo "--- ssh said: ${err}"
    screenshot screen
    die "no SSH on the installed system; the install's log: ${WORK}/install-serial.log, screen: ${WORK}/screen.png"
  fi
  sleep 5
done
log "VM: $(vm '. /etc/os-release; echo "${PRETTY_NAME}"'), kernel $(vm uname -r)"

FAILED=0
pass() { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILED=$((FAILED + 1)); }
check() { # <description> <command run in the VM>
  if vm "$2" >> "${WORK}/checks.log" 2>&1; then pass "$1"; else fail "$1 (see ${WORK}/checks.log)"; fi
}

# Wait for the first-boot unit (on Ubuntu it makes the account an
# administrator once cloud-init has made it)
for _ in $(seq $(( 60 * SLOW ))); do
  vm '[ ! -e /etc/systemd/system/thothnas-iso-firstboot.service ]' 2>/dev/null && break
  sleep 5
done

case "${FIRMWARE}" in
  bios) check "booted the legacy (BIOS) way" '[ ! -d /sys/firmware/efi ]' ;;
  uefi) check "booted with UEFI" '[ -d /sys/firmware/efi ]' ;;
  secureboot) check "booted with Secure Boot on" \
    '[ "$(od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | awk "{ print \$NF }")" = 1 ]' ;;
esac
[ "${DISTRO}" != debian ] || [ "${FIRMWARE}" = bios ] \
  || check "GRUB is also at the fallback path EFI/BOOT/BOOTX64.EFI" 'sudo test -e /boot/efi/EFI/BOOT/BOOTX64.EFI'
check "thothnas ${VERSION} (the ISO's) is installed" "[ \"\$(dpkg-query -W -f='\${Status} \${Version}' thothnas)\" = 'install ok installed ${VERSION}' ]"
check "it was installed during setup, not at first boot" 'grep -q "ThothNAS installed during setup" /var/log/thothnas-iso.log'
check "the first-boot unit finished and removed itself" '[ ! -e /etc/systemd/system/thothnas-iso-firstboot.service ] && [ ! -d /var/lib/thothnas-iso ]'
check "${TESTER} is an administrator (thothnas group)" "id -nG ${TESTER} | tr ' ' '\n' | grep -qx thothnas"
check "thothnas.service is running" 'systemctl is-active -q thothnas'
check "the host name is thothnas" '[ "$(hostname)" = thothnas ]'
check "the SSH server is installed" 'dpkg-query -W -f="\${Status}" openssh-server | grep -q "install ok installed"'
check "no apt sources point at the install media" '! grep -rqsE "^[^#]*cdrom:|file:/cdrom" /etc/apt/sources.list /etc/apt/sources.list.d/'
check "the ThothNAS log of the install is there" 'grep -q "administrator: '"${TESTER}"'" /var/log/thothnas-iso.log'
# The spare disk, read here: the markers are still at both ends
if [ "$(head -c ${#MARKER} "${WORK}/spare.img")" = "${MARKER}" ] \
   && [ "$(tail -c ${#MARKER} "${WORK}/spare.img")" = "${MARKER}" ]; then
  pass "the spare disk was left alone"
else
  fail "the installer wrote to the spare disk"
fi

URL="http://127.0.0.1:${WEB_PORT}"
for _ in $(seq 60); do curl -fs -o /dev/null "${URL}/login" && break; sleep 2; done
JAR="${WORK}/cookies"
curl -fs -c "${JAR}" -b "${JAR}" -o /dev/null --data-urlencode "username=${TESTER}" \
  --data-urlencode "password=${TESTER_PW}" "${URL}/login" || true
if curl -fs -b "${JAR}" "${URL}/api/auth/status" | grep -q '"authenticated": *true'; then
  pass "${TESTER} can log in to the web UI"
else
  fail "${TESTER} can't log in to the web UI at ${URL}"
fi

# A first install adds the default features (SSH, Samba) once it's up; the
# tests wait for that, as it runs apt
for _ in $(seq $(( 180 * SLOW ))); do
  vm '[ ! -e /var/lib/thothnas/default-features-pending ]' 2>/dev/null && break
  sleep 5
done
check "the default features were installed" '[ ! -e /var/lib/thothnas/default-features-pending ]'
# apt-daily or ThothNAS's update check can be running apt on a fresh boot: try
# again (for up to 5 minutes) while apt finds its lock taken. Not by waiting
# for apt's processes: unattended-upgrades keeps one running for good.
check "apt update is clean" 'for i in $(seq 30); do
    out="$(sudo apt-get update 2>&1)"
    printf "%s\n" "${out}" | grep -q "Could not get lock" || break
    sleep 10
  done
  printf "%s\n" "${out}" | grep -E "^(W|E):" && exit 1 || exit 0'

rc=0
if [ "${FAILED}" -eq 0 ]; then
  log "all checks passed; running tests: ${TEST_ARGS[*]}"
  THOTHNAS_PASSWORD="${TESTER_PW}" python3 "${REPO}/tests/test_thothnas.py" \
    --url "${URL}" --user "${TESTER}" --source "${REPO}" "${TEST_ARGS[@]}" || rc=$?
else
  log "${FAILED} check(s) failed"
  rc=1
fi

if [ "${rc}" -ne 0 ]; then
  vm 'sudo journalctl -u thothnas --no-pager' > "${WORK}/thothnas.journal" 2>&1 || true
  vm 'sudo cat /var/log/thothnas-iso.log; sudo journalctl -u thothnas-iso-firstboot --no-pager' > "${WORK}/thothnas-iso.log" 2>&1 || true
  vm 'sudo tar -C /var/log -cz installer' > "${WORK}/installer-logs.tar.gz" 2>/dev/null || true
  echo "==> the VM's logs saved in ${WORK}"
  STAY=1
fi
if [ "${STAY}" -eq 1 ] && kill -0 "${QEMU_PID}" 2>/dev/null; then
  echo "==> VM left running: web ${URL} (${TESTER} / ${TESTER_PW})"
  echo "    ssh ${SSH_OPTS[*]} -p ${SSH_PORT} ${TESTER}@127.0.0.1"
  echo "    press Ctrl-C to stop it"
  wait "${QEMU_PID}" || true
fi
exit "${rc}"
