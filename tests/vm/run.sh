#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Run the ThothNAS end-to-end tests against a fresh, throwaway Debian 13 VM
# (or another release with --os, such as Ubuntu 26.04 LTS or DietPi).
#
#   1. Builds the .deb from this checkout.
#   2. Prepares (once, then cached) a cloud image with the package's
#      dependencies and a "tester" user (password login + SSH key, sudo).
#      DietPi has no cloud-init: its first-boot settings (/boot/dietpi.txt)
#      and a script for the rest are written into its image with debugfs.
#   3. Boots a disposable overlay of that image with blank spare disks
#      (serials tn-disk1..N, i.e. /dev/disk/by-id/virtio-tn-disk1), installs
#      the .deb over SSH and runs tests/test_thothnas.py from the host.
#
# Nothing touches this host beyond files under tests/vm/.artifacts. The VM uses
# user-mode NAT; only SSH and the web UI are forwarded, to 127.0.0.1.
# A run's VM disks grow to many GB, so they are deleted when it ends, also
# after a failure (the VM then stays up for a look until Ctrl-C, and only its
# logs are kept). Only --keep keeps the disks. Each start also clears the disks
# of runs that were killed, keeps the logs of the last KEEP_RUNS runs, and
# refuses to start with less than THOTHNAS_VM_MIN_FREE_GB (default 25) free.
#
# The VM has the host's architecture (amd64 or arm64); --arch picks the other,
# emulated with TCG. On big.LITTLE hosts (RK3588...) QEMU is pinned to the
# big cores, as a KVM guest breaks when its vCPUs move between core types.
#
# Needs: qemu-system-x86_64 or qemu-system-aarch64 (+ qemu-efi-aarch64), qemu-img, KVM access (root or the 'kvm' group;
# --tcg works without it, very slowly), xorriso/genisoimage/cloud-localds, ssh,
# dpkg-deb, python3-requests; for DietPi, debugfs (e2fsprogs) and sfdisk.
# swtpm gives the VM a software TPM 2.0 (the TPM2 unlocking tests); without
# it the VM has none and those tests are skipped.
# THOTHNAS_VM_ARTIFACTS moves the cache folder.
#
# --remote [USER@]HOST (or THOTHNAS_VM_REMOTE) runs all of this on another
# machine over SSH: the .deb is built here, the checkout copied to
# ~/thothnas-vmtest there (THOTHNAS_VM_REMOTE_DIR), and run.sh run there, with
# sudo when that user can't use /dev/kvm. The VM's web UI and SSH ports are
# forwarded here, and the run's logs copied back to .artifacts/remote-HOST-run.*.
# This side needs ssh and rsync; the remote needs rsync plus what's listed above
# except dpkg-deb.
#
# Usage: tests/vm/run.sh [--keep] [--reprepare] [--upgrade] [--os OS | --ubuntu | --dietpi] [--reinstall-test]
#                        [--backports-kernel] [--tcg] [--arch amd64|arm64]
#                        [--mem MB] [--cpus N] [--disks N] [--disk-size SIZE]
#                        [--no-tpm] [--remote [USER@]HOST | --local] [--deb FILE]
#                        [-- test args...]
#   --keep       leave the VM running after the tests (Ctrl-C to stop it) and
#                keep its disks in the run folder
#   --reprepare  download the cloud image again and rebuild the prepared image
#   --upgrade    bring the VM up to date (apt-get dist-upgrade) before installing
#                the package, rebooting into a new kernel if there is one
#   --os OS      the release to test on, cached separately: debian-13 (the
#                default), debian-14, debian-sid, ubuntu-26.04, ubuntu-26.10...,
#                by number or by name (debian-forky, ubuntu-resolute). Debian 13
#                and Ubuntu 26.04 are the oldest allowed. ThothNAS supports
#                released Debian versions and Ubuntu LTS; others are for trying
#                out, from daily images while not yet released. dietpi is DietPi
#                on Debian 13 (dietpi-14 or dietpi-forky: on Debian 14)
#   --ubuntu     the same as --os ubuntu-26.04
#   --dietpi     the same as --os dietpi
#   --reinstall-test
#                configuration backup test: set up RAID, a user, shares and a
#                script, back up, then restore on a fresh system disk with the
#                same spare disks and check it all came back (test args ignored)
#   --backports-kernel
#                boot the newest kernel from the release's backports (such as
#                trixie-backports) instead of the stock one (bcachefs needs 6.16
#                or newer); Debian only, cached separately
#   --tcg        software emulation instead of KVM (for checking the harness)
#   --no-tpm     no software TPM (swtpm) in the VM, as on most real NAS boxes
#   --arch A     amd64 or arm64 (default: the host's); another than the
#                host's is emulated, very slowly
#   --remote H   run on [USER@]H instead (see above); --local undoes
#                THOTHNAS_VM_REMOTE
#   --deb FILE   test this package instead of building one
#   Test args go to test_thothnas.py (default: --tier disposable). Examples:
#     tests/vm/run.sh
#     tests/vm/run.sh -- --tier disposable -k nfs -v   # installs every feature, then only nfs tests
#     tests/vm/run.sh -- --tier disposable -k nfs --features auto   # only the features those tests need
#     tests/vm/run.sh --keep -- --tier read
#     tests/vm/run.sh --ubuntu                         # everything, on Ubuntu
#     tests/vm/run.sh --os debian-sid -- --tier disposable -k samba --features auto
#     tests/vm/run.sh --os dietpi -- --tier disposable -k samba --features auto
#   Every option, more examples and debugging a failure: tests/vm/README.md

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
ART="$(realpath -m "${THOTHNAS_VM_ARTIFACTS:-${HERE}/.artifacts}")"
# Bump when the prepare step changes so cached images are rebuilt (the
# second when only DietPi's changes)
PREP_VERSION=1
DIETPI_PREP_VERSION=2
TESTER=tester
TESTER_PW=thothtest
KEEP=0          # --keep: keep the VM disks too
STAY=0          # leave the VM up after the tests (set by --keep or a failure)
KEEP_RUNS=5
MIN_FREE_GB="${THOTHNAS_VM_MIN_FREE_GB:-25}"
REPREPARE=0
UPGRADE=0
BACKPORTS_KERNEL=0
OS_SPEC=debian-13
REINSTALL=0
MEM=8192       # bcachefs builds its Rust kernel module in the VM; --mem goes lower
CPUS=2
DISKS=8         # the ZFS raidz and 8-disk bcachefs tests need 8
DISK_SIZE=8G
ACCEL=(-enable-kvm -cpu host)
SLOW=1          # timeout multiplier
TEST_ARGS=()
QEMU_PID=""
TPM=1
SWTPM_PID=""
case "$(uname -m)" in
  x86_64) HOST_ARCH=amd64 ;; aarch64) HOST_ARCH=arm64 ;; *) HOST_ARCH="" ;;
esac
ARCH="${HOST_ARCH}"

REMOTE="${THOTHNAS_VM_REMOTE:-}"
DEB_IN=""
FWD=()          # the arguments a remote run.sh gets: all but --remote/--local/--deb

usage() { awk 'NR < 4 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --remote|--deb|--local) ;;
    --mem|--cpus|--disks|--disk-size|--arch|--os) FWD+=("$1" "${2:-}") ;;
    --) FWD+=("$@") ;;
    *) FWD+=("$1") ;;
  esac
  case "$1" in
    --remote) REMOTE="$2"; shift ;;
    --local) REMOTE="" ;;
    --deb) DEB_IN="$(realpath "$2")"; shift ;;
    --keep) KEEP=1; STAY=1 ;;
    --reprepare) REPREPARE=1 ;;
    --upgrade) UPGRADE=1 ;;
    --backports-kernel) BACKPORTS_KERNEL=1 ;;
    --ubuntu) OS_SPEC=ubuntu-26.04 ;;
    --dietpi) OS_SPEC=dietpi ;;
    --os) OS_SPEC="${2:-}"; shift ;;
    --reinstall-test) REINSTALL=1 ;;
    --mem) MEM="$2"; shift ;;
    --cpus) CPUS="$2"; shift ;;
    --disks) DISKS="$2"; shift ;;
    --disk-size) DISK_SIZE="$2"; shift ;;
    --tcg) ACCEL=(-accel tcg -cpu max); SLOW=6 ;;
    --no-tpm) TPM=0 ;;
    --arch) ARCH="$2"; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; TEST_ARGS=("$@"); break ;;
    *) echo "unknown arg: $1 (test arguments go after --)" >&2; exit 2 ;;
  esac
  shift
done
[ ${#TEST_ARGS[@]} -eq 0 ] && TEST_ARGS=(--tier disposable)

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "==> $*"; }

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# --- run on another machine ---------------------------------------------------
# Everything below then happens there; this side only builds the package,
# forwards the VM's ports and fetches the logs.
run_remote() {
  local host="$1" dir="${THOTHNAS_VM_REMOTE_DIR:-thothnas-vmtest}"
  local tag="remote-${host//[^A-Za-z0-9._-]/_}"
  # Root here would mean root's SSH keys, and nothing here needs it
  [ -z "${SUDO_USER:-}" ] || die "--remote doesn't need sudo on this side; run it as yourself, so ssh uses your keys"
  for c in ssh rsync python3; do command -v "$c" >/dev/null || die "$c not installed"; done
  mkdir -p "${ART}"
  # One SSH connection for all the steps (one password prompt, if any); its
  # socket path must stay short, so not under ART
  local tmp
  tmp="$(mktemp -d)"
  local ssh_cm=(-o ControlMaster=auto -o "ControlPath=${tmp}/cm" -o ControlPersist=60)
  trap "$(printf '%q ' ssh "${ssh_cm[@]}" -O exit "${host}") 2>/dev/null; rm -rf $(printf '%q' "${tmp}")" EXIT

  log "checking ${host}"
  local info
  info="$(ssh "${ssh_cm[@]}" "${host}" '[ -r /dev/kvm ] && [ -w /dev/kvm ] && echo kvm || echo nokvm; command -v rsync >/dev/null && echo rsync || echo norsync')" \
    || die "can't reach ${host} over SSH"
  case "${info}" in *norsync*) die "rsync is not installed on ${host}" ;; esac
  local sudo=()
  case "${info}" in nokvm*) [ "${host%%@*}" = root ] || sudo=(sudo) ;; esac

  local deb="${DEB_IN}"
  if [ -z "${deb}" ]; then
    log "building the .deb"
    local version
    version="0.0.0~vmtest$(date +%s)"
    "${REPO}/build-deb.sh" --no-repo "${version}" >/dev/null
    deb="${tmp}/thothnas.deb"
    mv "${REPO}/dist/thothnas_${version}_all.deb" "${deb}"
  fi

  log "copying the checkout to ${host}:${dir}"
  ssh "${ssh_cm[@]}" "${host}" "mkdir -p $(printf '%q' "${dir}")/src"
  rsync -a --delete -e "ssh ${ssh_cm[*]}" \
    --exclude=/.git/ --exclude=/dist/ --exclude=/.claude/ --exclude=__pycache__ \
    --exclude=/tests/vm/.artifacts/ --exclude=/tests/hw/.artifacts/ \
    "${REPO}/" "${host}:${dir}/src/"
  rsync -a -e "ssh ${ssh_cm[*]}" "${deb}" "${host}:${dir}/thothnas.deb"

  # The same port numbers on both ends, so the addresses run.sh prints there
  # work here too
  local ssh_port web_port
  ssh_port="$(free_port)"; web_port="$(free_port)"
  local envs=(THOTHNAS_VM_ARTIFACTS="${dir}/artifacts" THOTHNAS_VM_PORTS="${ssh_port},${web_port}" PYTHONDONTWRITEBYTECODE=1)
  [ -z "${THOTHNAS_VM_MIN_FREE_GB:-}" ] || envs+=(THOTHNAS_VM_MIN_FREE_GB="${THOTHNAS_VM_MIN_FREE_GB}")
  # Paths are relative to the remote home, which sudo keeps as the working folder
  local cmd
  cmd="cd && $(printf '%q ' "${sudo[@]}" env "${envs[@]}" "${dir}/src/tests/vm/run.sh" --deb "${dir}/thothnas.deb" "${FWD[@]}")"
  log "running on ${host}$([ ${#sudo[@]} -eq 0 ] || echo ' with sudo'); the VM's web UI and SSH ports are forwarded here"
  local rc=0
  ssh -t "${ssh_cm[@]}" -o ExitOnForwardFailure=no \
    -L "${ssh_port}:127.0.0.1:${ssh_port}" -L "${web_port}:127.0.0.1:${web_port}" \
    "${host}" "${cmd}" || rc=$?

  # The run folder outlives the run only when something is worth keeping
  local run
  run="$(ssh "${ssh_cm[@]}" "${host}" "cd && cat $(printf '%q' "${dir}/artifacts/last-run") 2>/dev/null" || true)"
  if [ -n "${run}" ] && ssh "${ssh_cm[@]}" "${host}" "test -d $(printf '%q' "${run}")"; then
    local here="${ART}/${tag}-${run##*/}"
    if rsync -a -e "ssh ${ssh_cm[*]}" --exclude='*.qcow2' --exclude='*.deb' --exclude=qemu.pid \
         "${host}:${run}/" "${here}/"; then
      log "logs copied to ${here}"
    fi
  fi
  exit "${rc}"
}
# --- which release ------------------------------------------------------------
# Releases this script knows by number and name; distro-info-data, when
# installed, adds the ones announced since. The old ones are here to be refused.
KNOWN_OS="debian 10 buster
debian 11 bullseye
debian 12 bookworm
debian 13 trixie
debian 14 forky
debian 15 duke
ubuntu 22.04 jammy
ubuntu 24.04 noble
ubuntu 24.10 oracular
ubuntu 25.04 plucky
ubuntu 25.10 questing
ubuntu 26.04 resolute
ubuntu 26.10 stonking"

# os_lookup <debian|ubuntu> <number|name>: prints "number name"
os_lookup() {
  local hit f="/usr/share/distro-info/$1.csv"
  hit="$(awk -v d="$1" -v k="$2" '$1 == d && ($2 == k || $3 == k) { print $2, $3; exit }' <<<"${KNOWN_OS}")"
  if [ -z "${hit}" ] && [ -r "${f}" ]; then
    hit="$(awk -F, -v k="$2" 'NR > 1 && $1 != "" { v = $1; sub(/ LTS$/, "", v); if (v == k || $3 == k) { print v, $3; exit } }' "${f}")"
  fi
  [ -n "${hit}" ] && echo "${hit}"
}

# Sets OS_ID, OS_VER (empty for sid or a release this script doesn't know),
# OS_CODE, OS_NAME and OS_SUPPORTED (1 for a release ThothNAS supports, as far
# as can be told before the download)
resolve_os() {
  local spec="$1" rel hit
  OS_ID="${spec%%-*}"; rel="${spec#*-}"
  [ "${rel}" != "${spec}" ] || rel=""
  case "${OS_ID}" in
    debian) rel="${rel:-13}"; [ "${rel}" != unstable ] || rel=sid ;;
    ubuntu) rel="${rel:-26.04}" ;;
    # DietPi's images are named after the Debian release under them
    dietpi) rel="${rel:-13}"
            case "${rel}" in sid|unstable) echo "--os ${spec}: DietPi has no image for Debian unstable" >&2; exit 2 ;; esac ;;
    *) echo "--os is debian-<number or name>, ubuntu-<number or name> or dietpi[-<Debian number or name>], such as debian-13, ubuntu-26.04 or dietpi" >&2; exit 2 ;;
  esac
  [[ "${rel}" =~ ^[a-z0-9.]+$ ]] || { echo "--os ${spec}: not a release number or name" >&2; exit 2; }
  OS_VER=""; OS_CODE="${rel}"
  local family="${OS_ID}"
  [ "${family}" != dietpi ] || family=debian
  if [ "${rel}" != sid ]; then
    if hit="$(os_lookup "${family}" "${rel}")"; then
      OS_VER="${hit% *}"; OS_CODE="${hit#* }"
    elif [[ "${rel}" =~ ^[0-9.]+$ ]]; then
      echo "--os ${spec}: don't know that release's name; give it by name (--os ${OS_ID}-<name>), or install distro-info-data" >&2; exit 2
    elif [ "${family}" = debian ]; then
      # Debian's image names hold the number
      echo "--os ${spec}: don't know that release's number; give it by number, or install a newer distro-info-data" >&2; exit 2
    fi
  fi
  OS_SUPPORTED=0
  case "${OS_ID}" in
    debian)
      [ -z "${OS_VER}" ] || [ "${OS_VER}" -ge 13 ] || { echo "--os ${spec}: Debian 13 is the oldest ThothNAS runs on" >&2; exit 2; }
      OS_NAME="Debian ${OS_VER:-${OS_CODE}}"
      # Released ones are those with a release image, see os_image
      ;;
    dietpi)
      [ "${OS_VER}" -ge 13 ] || { echo "--os ${spec}: DietPi on Debian 13 is the oldest ThothNAS runs on" >&2; exit 2; }
      OS_NAME="DietPi on Debian ${OS_VER}"
      ;;
    ubuntu)
      if [ -n "${OS_VER}" ]; then
        [ "$(( 10#${OS_VER%%.*} * 100 + 10#${OS_VER#*.} ))" -ge 2604 ] || { echo "--os ${spec}: Ubuntu 26.04 is the oldest ThothNAS runs on" >&2; exit 2; }
        # LTS: the April release of even years
        [ "${OS_VER#*.}" != 04 ] || [ $(( 10#${OS_VER%%.*} % 2 )) -ne 0 ] || OS_SUPPORTED=1
      fi
      OS_NAME="Ubuntu ${OS_VER:-${OS_CODE}}$([ "${OS_SUPPORTED}" -eq 0 ] || echo ' LTS')"
      ;;
  esac
}
resolve_os "${OS_SPEC}"

# os_image: sets IMAGE_URL. A Debian release has a release image once it is out,
# and daily ones before (sid only has daily ones); Ubuntu's current image is the
# daily one for a release not yet out. A cached download is used as is, except
# with --reprepare.
os_image() {
  local urls=() u
  case "${OS_ID}" in
    debian)
      local base="https://cloud.debian.org/images/cloud/${OS_CODE}"
      [ -z "${OS_VER}" ] || urls+=("${base}/latest/debian-${OS_VER}-generic-${ARCH}.qcow2")
      urls+=("${base}/daily/latest/debian-${OS_VER:-${OS_CODE}}-generic-${ARCH}-daily.qcow2") ;;
    ubuntu)
      urls+=("https://cloud-images.ubuntu.com/${OS_CODE}/current/${OS_CODE}-server-cloudimg-${ARCH}.img") ;;
    dietpi)
      # Generic VM images: BIOS on amd64, UEFI on arm64
      local name="DietPi_VM-x86_64-${OS_CODE^}.qcow2"
      [ "${ARCH}" != arm64 ] || name="DietPi_VM-UEFI-ARMv8-${OS_CODE^}.qcow2"
      urls+=("https://dietpi.com/downloads/images/${name}")
      # Supported on a released Debian, one with a release cloud image
      if curl -fsIL -o /dev/null "https://cloud.debian.org/images/cloud/${OS_CODE}/latest/debian-${OS_VER}-generic-${ARCH}.qcow2" 2>/dev/null; then
        OS_SUPPORTED=1
      fi ;;
  esac
  IMAGE_URL=""
  # In order, so a release image replaces the daily one once it is out
  for u in "${urls[@]}"; do
    if { [ "${REPREPARE}" -eq 0 ] && [ -f "${ART}/$(basename "${u}")" ]; } || curl -fsIL -o /dev/null "${u}" 2>/dev/null \
       || wget -q --spider "${u}" 2>/dev/null; then
      IMAGE_URL="${u}"; break
    fi
  done
  [ -n "${IMAGE_URL}" ] || die "no ${OS_NAME} image for ${ARCH} at ${urls[*]}"
  if [ "${OS_ID}" = debian ] && [ "${IMAGE_URL}" = "${urls[0]}" ] && [ -n "${OS_VER}" ]; then
    OS_SUPPORTED=1
  fi
}

if [ "${BACKPORTS_KERNEL}" -eq 1 ] && { [ "${OS_ID}" != debian ] || [ "${OS_CODE}" = sid ]; }; then
  echo "--backports-kernel is for released Debian versions; ${OS_NAME} has no backports" >&2; exit 2
fi

[ -z "${REMOTE}" ] || run_remote "${REMOTE}"
case "${ARCH}" in
  amd64|arm64) ;;
  "") echo "unsupported host $(uname -m); pick the VM's with --arch amd64|arm64" >&2; exit 2 ;;
  *) echo "--arch is amd64 or arm64" >&2; exit 2 ;;
esac
# KVM only runs guests of the host's own architecture
if [ "${ARCH}" != "${HOST_ARCH}" ] && [ "${ACCEL[0]}" = -enable-kvm ]; then
  ACCEL=(-accel tcg -cpu max); SLOW=6
fi
# arm64 boots the virt machine through UEFI, and its console is the PL011
if [ "${ARCH}" = arm64 ]; then
  QEMU=qemu-system-aarch64
  TTY=/dev/ttyAMA0
  MACHINE=(-machine virt,gic-version=max)
else
  QEMU=qemu-system-x86_64
  TTY=/dev/ttyS0
  MACHINE=()
fi

needs=("${QEMU}" qemu-img ssh ssh-keygen scp python3)
[ -n "${DEB_IN}" ] || needs+=(dpkg-deb)
if [ "${OS_ID}" = dietpi ]; then
  # Both live in sbin, which a user's PATH may leave out
  PATH="${PATH}:/usr/sbin:/sbin"
  needs+=(debugfs sfdisk)
fi
for c in "${needs[@]}"; do
  command -v "$c" >/dev/null || die "$c not installed"
done
python3 -c 'import requests' 2>/dev/null || die "python3-requests not installed"
[ "${ACCEL[0]}" != -enable-kvm ] || { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || die "no access to /dev/kvm (run as root or: sudo usermod -aG kvm $USER, then log in again)"
if [ "${ARCH}" = arm64 ]; then
  for f in /usr/share/qemu-efi-aarch64/QEMU_EFI.fd /usr/share/AAVMF/AAVMF_CODE.fd ""; do
    [ -z "$f" ] || [ -f "$f" ] && break
  done
  [ -n "$f" ] || die "no arm64 UEFI firmware (apt install qemu-efi-aarch64)"
  MACHINE+=(-bios "$f")
fi

# A KVM vCPU must stay on one kind of core, so on big.LITTLE hosts QEMU runs
# on the fastest cores only (highest cpu_capacity), and gets no more vCPUs
PIN=()
if [ "${ACCEL[0]}" = -enable-kvm ] && [ "${ARCH}" = arm64 ]; then
  big="$(for c in /sys/devices/system/cpu/cpu[0-9]*; do
           [ -r "$c/cpu_capacity" ] && echo "$(cat "$c/cpu_capacity") ${c##*cpu}"
         done | sort -n | awk '{cap[NR]=$1; id[NR]=$2} END {for (i=1;i<=NR;i++) if (cap[i]==cap[NR]) printf "%s%s", (n++?",":""), id[i]}')"
  if [ -n "${big}" ] && [ "$(echo "${big}" | tr ',' '\n' | wc -l)" -lt "$(nproc --all)" ]; then
    command -v taskset >/dev/null || die "taskset not installed (util-linux)"
    nbig="$(echo "${big}" | tr ',' '\n' | wc -l)"
    if [ "${CPUS}" -gt "${nbig}" ]; then
      echo "==> big.LITTLE host: only ${nbig} vCPUs (the big cores)"; CPUS="${nbig}"
    fi
    PIN=(taskset -c "${big}")
  fi
fi

make_seed() { # <dir with user-data + meta-data> <out.iso>
  if command -v cloud-localds >/dev/null; then cloud-localds "$2" "$1/user-data" "$1/meta-data"
  elif command -v genisoimage >/dev/null; then genisoimage -output "$2" -volid cidata -joliet -rock "$1/user-data" "$1/meta-data" >/dev/null 2>&1
  elif command -v xorriso >/dev/null; then xorriso -as mkisofs -output "$2" -volid cidata -joliet -rock "$1/user-data" "$1/meta-data" >/dev/null 2>&1
  else die "need cloud-localds, genisoimage or xorriso to build the cloud-init seed"; fi
}

mkdir -p "${ART}"

# Earlier runs: drop the disks of any whose VM isn't running any more (killed
# runs never got to clean up), and all but the newest KEEP_RUNS folders
for old in "${ART}"/run.*/; do
  [ -d "${old}" ] || continue
  pid="$(cat "${old}qemu.pid" 2>/dev/null || true)"
  if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then continue; fi
  rm -f "${old}"*.qcow2 "${old}"*.deb
done
# (ls fails when there are none, which pipefail would turn into a silent exit)
{ ls -1dt "${ART}"/run.*/ 2>/dev/null || true; } | tail -n +$((KEEP_RUNS + 1)) | while read -r old; do
  pid="$(cat "${old}qemu.pid" 2>/dev/null || true)"
  { [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; } || rm -rf "${old}"
done
free_gb=$(( $(df -Pk "${ART}" | awk 'NR==2 {print $4}') / 1024 / 1024 ))
[ "${free_gb}" -ge "${MIN_FREE_GB}" ] || die "only ${free_gb} GB free in ${ART}; a full run needs about ${MIN_FREE_GB} GB (THOTHNAS_VM_MIN_FREE_GB changes the limit)"

WORK="$(mktemp -d "${ART}/run.XXXXXX")"
# mktemp makes it 700; 755 lets you read the logs without sudo
chmod 755 "${WORK}"
# For --remote, which copies this run's logs back
echo "${WORK}" > "${ART}/last-run"
SERIAL="${WORK}/serial.log"

# A failed run keeps its logs: die() points at the serial log
cleanup() {
  local rc=$?
  [ -n "${QEMU_PID}" ] && kill "${QEMU_PID}" 2>/dev/null || true
  [ -n "${SWTPM_PID}" ] && kill "${SWTPM_PID}" 2>/dev/null || true
  if [ "${KEEP}" -eq 1 ]; then
    echo "==> run files kept in ${WORK}"
  elif [ "${STAY}" -eq 1 ] || [ "${rc}" -ne 0 ]; then
    rm -f "${WORK}"/*.qcow2 "${WORK}"/*.deb "${WORK}/qemu.pid"
    echo "==> logs kept in ${WORK}"
  else
    rm -rf "${WORK}"
  fi
}
trap cleanup EXIT

# --- base image and SSH key (both cached) ---------------------------------
os_image
if [ "${OS_SUPPORTED}" -eq 1 ]; then
  log "testing on ${OS_NAME}"
else
  log "testing on ${OS_NAME}, which ThothNAS doesn't support (only released Debian versions, also under DietPi, and Ubuntu LTS)"
fi
BASE="${ART}/$(basename "${IMAGE_URL}")"
if [ "${REPREPARE}" -eq 1 ] || [ ! -f "${BASE}" ]; then
  log "downloading ${IMAGE_URL}"
  wget -q --show-progress -O "${BASE}.part" "${IMAGE_URL}" || curl -fSL -o "${BASE}.part" "${IMAGE_URL}"
  # Prepared images are overlays on the image, so the ones on the old one go
  # with it (a VM still running on one keeps it open)
  for p in "${ART}"/prepared-*.qcow2; do
    [ -f "${p}" ] || continue
    backing="$(qemu-img info -U --output=json "${p}" 2>/dev/null \
      | python3 -c 'import json, sys; print(json.load(sys.stdin).get("backing-filename", ""))' 2>/dev/null || true)"
    [ "${backing}" != "${BASE}" ] || rm -f "${p}"
  done
  mv "${BASE}.part" "${BASE}"
fi
KEY="${ART}/id_ed25519"
[ -f "${KEY}" ] || ssh-keygen -q -t ed25519 -N '' -C thothnas-vm-test -f "${KEY}"
# Owned by whoever ran sudo, so they (and Claude, as that user) can ssh in to
# a VM left running; still 0600, which ssh as root accepts for a key it doesn't own
[ -n "${SUDO_USER:-}" ] && chown "${SUDO_USER}:" "${KEY}" "${KEY}.pub"
SSH_OPTS=(-i "${KEY}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)

# --- build the package ------------------------------------------------------
if [ -n "${DEB_IN}" ]; then
  [ -f "${DEB_IN}" ] || die "no such package: ${DEB_IN}"
  cp "${DEB_IN}" "${WORK}/thothnas.deb"
else
  log "building the .deb"
  VERSION="0.0.0~vmtest$(date +%s)"
  "${REPO}/build-deb.sh" --no-repo "${VERSION}" >/dev/null
  mv "${REPO}/dist/thothnas_${VERSION}_all.deb" "${WORK}/thothnas.deb"
fi
DEB="${WORK}/thothnas.deb"

# Runtime dependencies, from the control file, are baked into the prepared image
DEPENDS="$(sed -n 's/^Depends: //p' "${REPO}/packaging/debian/control" | tr -d ' ' | tr ',' ' ')"

# --- prepared image ---------------------------------------------------------
# The image's size and time, as a new download needs a new prepared image
prep_version="${PREP_VERSION}"
[ "${OS_ID}" = dietpi ] && prep_version+="-${DIETPI_PREP_VERSION}"
PREP_KEY="$(printf '%s|%s|%s|%s|%s|%s' "${prep_version}" "${DEPENDS}" "$(cat "${KEY}.pub")" "${IMAGE_URL}" "${BACKPORTS_KERNEL}" "$(stat -c '%s %Y' "${BASE}")" | sha256sum | cut -c1-12)"
PREPARED="${ART}/prepared-${PREP_KEY}.qcow2"

# A second NIC on an isolated network, for the Network tests to set up
# without touching the one the tests talk over (test_thothnas.py SPARE_NIC_MAC)
SPARE_NIC_MAC="52:54:00:7e:57:01"

# boot_vm <disk> <seed iso|""> [extra qemu args...]; forwards SSH and the web UI
boot_vm() {
  local disk="$1" seed="$2"; shift 2
  # bootindex, or the BIOS tries a blank spare disk first and gives up
  local drives=(-drive "file=${disk},if=none,id=root,format=qcow2" -device virtio-blk-pci,drive=root,bootindex=0)
  [ -n "${seed}" ] && drives+=(-drive "file=${seed},if=virtio,format=raw,readonly=on")
  # --remote picks the ports, so that its forwards match
  if [ -n "${THOTHNAS_VM_PORTS:-}" ]; then
    SSH_PORT="${THOTHNAS_VM_PORTS%,*}"; WEB_PORT="${THOTHNAS_VM_PORTS#*,}"
  else
    SSH_PORT="$(free_port)"; WEB_PORT="$(free_port)"
  fi
  # romfile=: the VM never boots from the network, so no iPXE ROM (ipxe-qemu) is needed
  "${PIN[@]}" "${QEMU}" "${MACHINE[@]}" "${ACCEL[@]}" -m "${MEM}" -smp "${CPUS}" \
    -display none -monitor none -serial "file:${SERIAL}" \
    "${drives[@]}" "$@" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${WEB_PORT}-:5000" \
    -device virtio-net-pci,netdev=net0,romfile= \
    -netdev user,id=net1,restrict=on -device "virtio-net-pci,netdev=net1,mac=${SPARE_NIC_MAC},romfile=" &
  QEMU_PID=$!
  echo "${QEMU_PID}" > "${WORK}/qemu.pid"
}

# ssh passes on the locale (SendEnv LC_*), and the VM may not have it, as when
# --remote brings this side's along; C.UTF-8 is always there
vm_ssh() { LC_ALL=C.UTF-8 ssh "${SSH_OPTS[@]}" -p "${SSH_PORT}" "${TESTER}@127.0.0.1" "$@"; }

wait_ssh() { # <timeout seconds>
  local deadline=$(( $(date +%s) + $1 ))
  until vm_ssh true 2>/dev/null; do
    kill -0 "${QEMU_PID}" 2>/dev/null || die "VM exited early; serial log: ${SERIAL}"
    [ "$(date +%s)" -lt "${deadline}" ] || { tail -n 30 "${SERIAL}" | tr -d '\r'; die "VM not reachable over SSH after $1s"; }
    sleep 5
  done
}

# prepare_dietpi: DietPi sets itself up on its first boot from /boot/dietpi.txt,
# then runs /boot/Automation_Custom_Script.sh. Both are written into a copy of
# the image's root filesystem with debugfs, which needs no root, and the
# blocks that changed go into an overlay on the download.
prepare_dietpi() {
  local raw="${WORK}/dietpi.raw" fs="${WORK}/dietpi-root.ext4" start size kv k v
  qemu-img convert -O raw "${BASE}" "${raw}"
  # The root filesystem is the biggest partition (the other one, if any, is EFI's)
  read -r start size < <(sfdisk -J "${raw}" 2>/dev/null | python3 -c '
import json, sys
p = max(json.load(sys.stdin)["partitiontable"]["partitions"], key=lambda p: p["size"])
print(p["start"] * 512, p["size"] * 512)') || true
  [ -n "${size:-}" ] || die "no partitions in ${BASE}"
  dd if="${raw}" of="${fs}" bs=4M iflag=skip_bytes,count_bytes skip="${start}" count="${size}" status=none
  rm -f "${raw}"
  cp --sparse=always "${fs}" "${fs}.orig"
  debugfs -R "dump /boot/dietpi.txt ${WORK}/dietpi.txt" "${fs}" >/dev/null 2>&1 || true
  [ -s "${WORK}/dietpi.txt" ] || die "no /boot/dietpi.txt in ${BASE}"
  # A fixed address on QEMU's network, and public DNS servers: QEMU's own
  # forwarder fails on a host using systemd-resolved's stub. DietPi's
  # connection check pings QEMU's gateway, which answers by itself. OpenSSH,
  # not Dropbear, as on the cloud images, so the SSH tests run.
  for kv in AUTO_SETUP_AUTOMATED=1 "AUTO_SETUP_GLOBAL_PASSWORD=${TESTER_PW}" \
            AUTO_SETUP_NET_HOSTNAME=thothnas-test AUTO_SETUP_NET_USESTATIC=1 \
            AUTO_SETUP_NET_STATIC_IP=10.0.2.15/24 AUTO_SETUP_NET_STATIC_GATEWAY=10.0.2.2 \
            "AUTO_SETUP_NET_STATIC_DNS=1.1.1.1 8.8.8.8" CONFIG_CHECK_CONNECTION_IP=10.0.2.2 \
            AUTO_SETUP_SSH_SERVER_INDEX=-2 SURVEY_OPTED_IN=0; do
    k="${kv%%=*}"; v="${kv#*=}"
    if grep -q "^${k}=" "${WORK}/dietpi.txt"; then
      sed -i "s|^${k}=.*|${k}=${v}|" "${WORK}/dietpi.txt"
    else
      echo "${k}=${v}" >> "${WORK}/dietpi.txt"
    fi
  done
  # What cloud-init does for the other images. It powers off either way;
  # without PREP_DONE on the console the prepare counts as failed.
  cat > "${WORK}/custom.sh" <<EOF
#!/bin/bash
exec > >(tee -a ${TTY}) 2>&1
trap 'systemd-run --on-active=30 systemctl poweroff' EXIT
set -e
getent group thothnas > /dev/null || groupadd thothnas
id ${TESTER} > /dev/null 2>&1 || useradd -m -s /bin/bash -G thothnas,sudo ${TESTER}
echo '${TESTER}:${TESTER_PW}' | chpasswd
echo '${TESTER} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/${TESTER}
chmod 440 /etc/sudoers.d/${TESTER}
install -d -m 700 -o ${TESTER} -g ${TESTER} /home/${TESTER}/.ssh
echo '$(cat "${KEY}.pub")' > /home/${TESTER}/.ssh/authorized_keys
chown ${TESTER}: /home/${TESTER}/.ssh/authorized_keys
chmod 600 /home/${TESTER}/.ssh/authorized_keys
DEBIAN_FRONTEND=noninteractive apt-get install -y ${DEPENDS}
apt-get clean
# Back to DHCP, DietPi's default and what the network tests expect: the fixed
# address was only for this first boot. DNS stays on the public servers.
/boot/dietpi/dietpi-network apply eth0 --dhcp --no-restart
grep -q '^iface eth0 inet dhcp' /etc/network/interfaces.d/eth0.conf
echo 'supersede domain-name-servers 1.1.1.1, 8.8.8.8;' >> /etc/dhcp/dhclient.conf
echo PREP_DONE
EOF
  # debugfs writes into its own current folder, and gives a file the owner
  # it has on this side
  cat > "${WORK}/debugfs.cmd" <<EOF
cd /boot
rm dietpi.txt
write dietpi.txt dietpi.txt
sif dietpi.txt uid 0
sif dietpi.txt gid 0
sif dietpi.txt mode 0100644
write custom.sh Automation_Custom_Script.sh
sif Automation_Custom_Script.sh uid 0
sif Automation_Custom_Script.sh gid 0
sif Automation_Custom_Script.sh mode 0100755
EOF
  (cd "${WORK}" && debugfs -w -f debugfs.cmd "${fs##*/}") >/dev/null 2>&1 || true
  debugfs -R "cat /boot/Automation_Custom_Script.sh" "${fs}" 2>/dev/null | grep -q PREP_DONE \
    || die "couldn't write DietPi's first-boot settings into its image"
  # DietPi grows its root partition to fill the disk on the first boot
  qemu-img create -q -f qcow2 -F qcow2 -b "${BASE}" "${WORK}/prep.qcow2" 20G
  # The 64 KiB chunks debugfs changed, each written where it belongs
  mkdir -p "${WORK}/chunks"
  python3 - "${fs}.orig" "${fs}" "${start}" "${WORK}/chunks" > "${WORK}/qemu-io.cmd" <<'EOF'
import os, sys
old, new, start, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
n = 65536
with open(old, "rb") as a, open(new, "rb") as b:
    off = 0
    while True:
        x, y = a.read(n), b.read(n)
        if not y:
            break
        if x != y:
            p = os.path.join(out, str(off))
            with open(p, "wb") as f:
                f.write(y)
            print(f"write -s {p} {start + off} {len(y)}")
        off += len(y)
EOF
  [ -s "${WORK}/qemu-io.cmd" ] || die "debugfs changed nothing in DietPi's image"
  local cmds=()
  while read -r line; do cmds+=(-c "${line}"); done < "${WORK}/qemu-io.cmd"
  qemu-io -f qcow2 "${cmds[@]}" "${WORK}/prep.qcow2" >/dev/null || die "couldn't write DietPi's first-boot settings into its image"
  rm -rf "${fs}" "${fs}.orig" "${WORK}/chunks" "${WORK}/qemu-io.cmd" "${WORK}/dietpi.txt" "${WORK}/custom.sh" "${WORK}/debugfs.cmd"
}

if [ "${REPREPARE}" -eq 1 ] || [ ! -f "${PREPARED}" ]; then
  log "preparing image ${PREPARED##*/} (one-off, takes a few minutes)"
  if [ "${OS_ID}" = dietpi ]; then
    prepare_dietpi
    boot_vm "${WORK}/prep.qcow2" ""
  else
  qemu-img create -q -f qcow2 -F qcow2 -b "${BASE}" "${WORK}/prep.qcow2" 20G
  cat > "${WORK}/meta-data" <<EOF
instance-id: thothnas-test-${PREP_KEY}
local-hostname: thothnas-test
EOF
  # The newest kernel is GRUB's default, so the test VM boots it
  KERNEL_CMD=""
  if [ "${BACKPORTS_KERNEL}" -eq 1 ]; then
    KERNEL_CMD="  - [sh, -c, 'DEBIAN_FRONTEND=noninteractive apt-get install -y -t ${OS_CODE}-backports linux-image-${ARCH} linux-headers-${ARCH} && echo KERNEL_OK > ${TTY}']
"
  fi
  # SLIRP forwards DNS to the host resolver, which fails when that is the
  # 127.0.0.53 stub, so the guest queries public resolvers directly.
  cat > "${WORK}/user-data" <<EOF
#cloud-config
bootcmd:
  - [sh, -c, 'systemctl disable --now systemd-resolved 2>/dev/null; rm -f /etc/resolv.conf; printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/resolv.conf']
groups: [thothnas]
users:
  - name: ${TESTER}
    groups: [thothnas, sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: false
    plain_text_passwd: ${TESTER_PW}
    ssh_authorized_keys: ["$(cat "${KEY}.pub")"]
package_update: true
packages: [openssh-server, ${DEPENDS// /, }]
runcmd:
${KERNEL_CMD}  - [sh, -c, 'apt-get clean; echo PREP_DONE > ${TTY}']
power_state: {mode: poweroff, timeout: 30, condition: true}
EOF
  make_seed "${WORK}" "${WORK}/seed.iso"
  boot_vm "${WORK}/prep.qcow2" "${WORK}/seed.iso"
  fi
  deadline=$(( $(date +%s) + 1800 * SLOW ))
  while kill -0 "${QEMU_PID}" 2>/dev/null; do
    [ "$(date +%s)" -lt "${deadline}" ] || { kill "${QEMU_PID}"; die "prepare timed out; serial log: ${SERIAL}"; }
    sleep 5
  done
  QEMU_PID=""
  grep -aq PREP_DONE "${SERIAL}" || { tail -n 40 "${SERIAL}" | tr -d '\r'; die "prepare failed; serial log: ${SERIAL}"; }
  [ "${BACKPORTS_KERNEL}" -eq 0 ] || grep -aq KERNEL_OK "${SERIAL}" || die "installing the backports kernel failed; serial log: ${SERIAL}"
  mv "${WORK}/prep.qcow2" "${PREPARED}"
fi

# --- test run -----------------------------------------------------------------
log "booting a throwaway VM (${MEM}MB, ${CPUS} vCPU, ${DISKS}x${DISK_SIZE} spare disks)"
extra=()
for i in $(seq 1 "${DISKS}"); do
  qemu-img create -q -f qcow2 "${WORK}/spare${i}.qcow2" "${DISK_SIZE}"
  extra+=(-drive "file=${WORK}/spare${i}.qcow2,if=none,id=spare${i},format=qcow2"
          -device "virtio-blk-pci,drive=spare${i},serial=tn-disk${i}")
done

# A fresh VM catches up on its missed apt-daily runs at boot, and
# unattended-upgrades can hold apt's lock for a while: wait for it (up to 10
# minutes) instead of failing at once
APT_WAIT="-o DPkg::Lock::Timeout=600"

# --upgrade: everything up to date, and a reboot when that brought a newer
# kernel (or Ubuntu asks for one), so the tests run on what a user would have
upgrade_vm() {
  log "upgrading the VM's packages (log: ${WORK}/upgrade.log)"
  vm_ssh "sudo apt-get update -q ${APT_WAIT} && sudo DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y -q ${APT_WAIT} -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold" \
    >> "${WORK}/upgrade.log" 2>&1 || { tail -n 30 "${WORK}/upgrade.log"; die "upgrade failed"; }
  if vm_ssh '[ -e /run/reboot-required ] || [ "$(ls /boot/vmlinuz-* | sed "s|^/boot/vmlinuz-||" | sort -V | tail -n 1)" != "$(uname -r)" ]'; then
    log "rebooting into the new kernel"
    vm_ssh 'sudo systemctl reboot' >/dev/null 2>&1 || true
    # Until SSH goes down, so the wait below isn't answered by the old system
    for _ in $(seq 60); do vm_ssh true 2>/dev/null || break; sleep 2; done
    wait_ssh $(( 300 * SLOW ))
  fi
}

# A software TPM 2.0 for the test VM (swtpm), so Clevis's TPM2 pin can be
# tested; QEMU's arguments for it go to tpm_args. Without swtpm, or if it
# doesn't start (an AppArmor profile, say), the VM has no TPM and the tests
# that need one are skipped. The same TPM serves a --reinstall-test's second
# boot, like the chip of a machine whose system disk was replaced.
tpm_args=()
start_tpm() {
  tpm_args=()
  [ "${TPM}" -eq 1 ] || return 0
  if ! command -v swtpm >/dev/null; then
    log "swtpm not installed: the VM has no TPM, so the TPM2 tests are skipped"
    return 0
  fi
  local dir="${WORK}/tpm"
  if [ -z "${SWTPM_PID}" ] || ! kill -0 "${SWTPM_PID}" 2>/dev/null; then
    mkdir -p "${dir}"
    rm -f "${dir}/sock"
    swtpm socket --tpm2 --tpmstate "dir=${dir}" --ctrl "type=unixio,path=${dir}/sock" \
      --log "file=${dir}/swtpm.log" > /dev/null 2>&1 &
    SWTPM_PID=$!
    for _ in $(seq 50); do [ -S "${dir}/sock" ] && break; sleep 0.1; done
    if [ ! -S "${dir}/sock" ]; then
      kill "${SWTPM_PID}" 2>/dev/null || true
      SWTPM_PID=""
      log "swtpm did not start (log: ${dir}/swtpm.log): the VM has no TPM, so the TPM2 tests are skipped"
      return 0
    fi
    log "the VM has a software TPM 2.0 (swtpm; --no-tpm leaves it out)"
  fi
  local dev=tpm-tis
  [ "${ARCH}" = arm64 ] && dev=tpm-tis-device
  tpm_args=(-chardev "socket,id=chrtpm,path=${dir}/sock" -tpmdev "emulator,id=tpm0,chardev=chrtpm"
            -device "${dev},tpmdev=tpm0")
}

# A fresh system disk from the prepared image, booted with the spare disks;
# then the package is installed and the web UI waited for
start_server() {
  rm -f "${WORK}/disk.qcow2"
  qemu-img create -q -f qcow2 -F qcow2 -b "${PREPARED}" "${WORK}/disk.qcow2"
  start_tpm
  boot_vm "${WORK}/disk.qcow2" "" "${extra[@]}" "${tpm_args[@]}"
  wait_ssh $(( 300 * SLOW ))
  [ "${UPGRADE}" -eq 0 ] || upgrade_vm
  # DietPi's os-release is Debian's; its version is in a file of its own
  log "VM: $(vm_ssh '. /etc/os-release; if [ -r /boot/dietpi/.version ]; then . /boot/dietpi/.version; echo "DietPi ${G_DIETPI_VERSION_CORE}.${G_DIETPI_VERSION_SUB} (${PRETTY_NAME})"; else echo "${PRETTY_NAME}"; fi'), kernel $(vm_ssh uname -r)"

  log "installing the package"
  scp "${SSH_OPTS[@]}" -P "${SSH_PORT}" -q "${DEB}" "${TESTER}@127.0.0.1:/tmp/thothnas.deb"
  vm_ssh "sudo DEBIAN_FRONTEND=noninteractive THOTHNAS_NO_DEFAULT_FEATURES=1 apt-get install -y -q ${APT_WAIT} /tmp/thothnas.deb" > "${WORK}/install.log" 2>&1 \
    || { tail -n 30 "${WORK}/install.log"; die "package install failed"; }

  URL="http://127.0.0.1:${WEB_PORT}"
  for _ in $(seq 60); do
    curl -fs -o /dev/null "${URL}/login" && break
    sleep 2
  done
  curl -fs -o /dev/null "${URL}/login" || { vm_ssh 'sudo journalctl -u thothnas -n 40 --no-pager' || true; die "web UI did not come up"; }
}

run_tests() {
  log "running tests: $*"
  THOTHNAS_DISPOSABLE=1 THOTHNAS_PASSWORD="${TESTER_PW}" python3 "${REPO}/tests/test_thothnas.py" \
    --url "${URL}" --user "${TESTER}" --source "${REPO}" "$@" || rc=$?
}

rc=0
start_server
if [ "${REINSTALL}" -eq 1 ]; then
  # Set up and back up on this system, then replace its disk with a fresh
  # install and restore there: only the spare disks carry over
  run_tests --tier disposable --features mdadm,samba,nfs -k reinstall --no-uninstall --no-coverage \
    --reinstall setup --reinstall-dir "${WORK}/reinstall"
  if [ "${rc}" -eq 0 ]; then
    log "powering off, and starting again from a fresh system disk with the same spare disks"
    vm_ssh 'sudo systemctl poweroff' >/dev/null 2>&1 || true
    for _ in $(seq 60); do kill -0 "${QEMU_PID}" 2>/dev/null || break; sleep 2; done
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
    start_server
    run_tests --tier disposable --features none -k reinstall --no-uninstall --no-coverage \
      --reinstall check --reinstall-dir "${WORK}/reinstall"
  fi
else
  run_tests "${TEST_ARGS[@]}"
fi

if [ "${rc}" -ne 0 ]; then
  vm_ssh 'sudo journalctl -u thothnas --no-pager' > "${WORK}/thothnas.journal" 2>&1 || true
  echo "==> server log saved to ${WORK}/thothnas.journal"
  STAY=1
fi

if [ "${STAY}" -eq 1 ] && kill -0 "${QEMU_PID}" 2>/dev/null; then
  echo "==> VM left running: web ${URL} (${TESTER} / ${TESTER_PW})"
  echo "    ssh ${SSH_OPTS[*]} -p ${SSH_PORT} ${TESTER}@127.0.0.1"
  echo "    press Ctrl-C to stop it"
  wait "${QEMU_PID}" || true
fi
exit "${rc}"
