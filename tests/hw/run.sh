#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Run the ThothNAS end-to-end tests on a real machine kept for testing (say,
# a Helios64 with a few spare disks), from a checkout on that machine. It
# covers what a VM can't: real SMART data, real disk and sensor drivers, a
# second network port, another CPU architecture.
#
#   1. Builds the .deb from this checkout and installs it here (over any
#      earlier test install).
#   2. Logs in as the "thothtest" user (made once, no password: the tests log
#      in with the token secret root can read).
#   3. Runs tests/test_thothnas.py against this machine with the disposable
#      tier, giving it the spare disks named in CONF and nothing else.
#
# The disposable tier changes this system: it installs and removes features,
# wipes the spare disks, adds users, shares and services. Only run it on a
# machine kept for testing. The disks it may wipe are listed in CONF, by their
# /dev/disk/by-id names, so a disk that moves to another /dev/sdX stays the
# same disk; the system disk and anything mounted are refused.
#
# Needs: root, Debian 13+ or Ubuntu 26.04+, dpkg-deb, python3-requests.
#
# Usage: sudo tests/hw/run.sh --init        list the disks and write CONF to edit
#        sudo tests/hw/run.sh [--pull] [--yes] [--no-install] [-- test args...]
#   --init        write CONF with every disk listed but commented out; edit it
#                 to choose the spare disks (and, optionally, a spare network port)
#   --pull        git pull this checkout first (as the user who ran sudo)
#   --yes         don't wait 10 seconds before wiping the spare disks
#   --no-install  test the ThothNAS that's installed now
#   Test args go to test_thothnas.py (default: --tier disposable). Examples:
#     sudo tests/hw/run.sh                                    # everything
#     sudo tests/hw/run.sh -- --tier disposable -k hardware,notifications --features auto
#     sudo tests/hw/run.sh -- --tier disposable -k mdadm --features auto -x
#   Logs of each run are kept in tests/hw/.artifacts (the last KEEP_RUNS).
#   More in tests/hw/README.md.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
CONF="${THOTHNAS_HW_CONF:-/etc/thothnas-hwtest.conf}"
ART="${HERE}/.artifacts"
TESTER=thothtest
KEEP_RUNS=10
INIT=0 PULL=0 YES=0 INSTALL=1
TEST_ARGS=()

usage() { sed -n '4,38p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "error: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --init) INIT=1 ;;
    --pull) PULL=1 ;;
    --yes) YES=1 ;;
    --no-install) INSTALL=0 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; TEST_ARGS=("$@"); break ;;
    *) echo "unknown arg: $1 (test arguments go after --)" >&2; exit 2 ;;
  esac
  shift
done
[ ${#TEST_ARGS[@]} -gt 0 ] || TEST_ARGS=(--tier disposable)
[ "$(id -u)" = 0 ] || die "run it as root: sudo $0"

# The whole disk under each mounted filesystem and swap: never a spare
system_disks() {
  { findmnt -rno SOURCE; swapon --noheadings --raw --show=NAME 2>/dev/null; } \
    | grep '^/dev/' | while read -r dev; do
        # -s walks down from a partition, RAID, LVM or LUKS device to its disks
        lsblk -nsrpo NAME,TYPE "$dev" 2>/dev/null | awk '$2 == "disk" {print $1}'
      done | sort -u
}

# The whole disk a device is on (itself, for a disk)
disk_of() {
  local parent
  parent="$(lsblk -ndpo PKNAME "$1" 2>/dev/null)"
  echo "${parent:-$1}"
}

# Never true for an empty name, or with no spares (printf would print an empty line)
is_spare() { [ -n "$1" ] && [ ${#SPARES[@]} -gt 0 ] && printf '%s\n' "${SPARES[@]}" | grep -qx "$1"; }

# Each whole disk's preferred by-id name (ata-, nvme-, usb-, scsi-; not wwn-)
by_id() {
  local dev="$1" link
  for link in /dev/disk/by-id/*; do
    case "$(basename "$link")" in wwn-*|*-part*|nvme-eui.*|dm-*|md-*|lvm-*) continue ;; esac
    [ "$(readlink -f "$link")" = "$dev" ] && { basename "$link"; return; }
  done
}

if [ "${INIT}" = 1 ]; then
  [ -e "${CONF}" ] && die "${CONF} already exists; edit it, or remove it to start again"
  sys="$(system_disks)"
  {
    echo "# Spare disks for tests/hw/run.sh. The tests WIPE every disk listed in DISKS."
    echo "# Uncomment the lines of the disks to use (by-id names, one per line)."
    echo "DISKS=\""
    lsblk -dnpo NAME,TYPE,SIZE,MODEL,SERIAL | while read -r name type size model; do
      [ "$type" = disk ] || continue
      # mtdblock: the SPI flash that holds an ARM board's bootloader
      case "$name" in /dev/loop*|/dev/zram*|/dev/zd*|/dev/nbd*|/dev/mmcblk*boot*|/dev/sr*|/dev/mtdblock*) continue ;; esac
      id="$(by_id "$name")"
      if grep -qx "$name" <<<"$sys"; then
        echo "#   (system disk, never: $name $size $model)"
      elif [ -z "$id" ]; then
        echo "#   (no by-id name, can't be used: $name $size $model)"
      else
        echo "#${id}    # $name $size $model"
      fi
    done
    echo "\""
    echo
    echo "# A network port the tests may reconfigure (bridges, bonds, VLANs, addresses)."
    echo "# Not the one you reach this machine on. Empty: those tests are skipped."
    for n in /sys/class/net/*; do
      [ -e "$n/device" ] || continue
      echo "#   $(basename "$n")  $(cat "$n/address")  $(cat "$n/operstate")"
    done
    echo "SPARE_NIC=\"\""
  } > "${CONF}"
  echo "Wrote ${CONF}. Edit it to choose the spare disks, then run: sudo $0"
  exit 0
fi

[ -r "${CONF}" ] || die "no ${CONF}: run 'sudo $0 --init' to make one"
DISKS="" SPARE_NIC=""
# shellcheck disable=SC1090
. "${CONF}"

# --- The spare disks: each must exist and be free ---
sys="$(system_disks)"
SPARES=()
# One disk per line; anything after a # is a note
IDS=()
while IFS= read -r line; do
  line="${line%%#*}"
  for id in $line; do IDS+=("$id"); done
done <<<"${DISKS}"
for id in "${IDS[@]}"; do
  [ -e "/dev/disk/by-id/${id}" ] || die "spare disk ${id} isn't here (/dev/disk/by-id/${id})"
  dev="$(readlink -f "/dev/disk/by-id/${id}")"
  [ "$(lsblk -dno TYPE "$dev")" = disk ] || die "${id} is $(lsblk -dno TYPE "$dev"), not a whole disk"
  case "$dev" in /dev/mtd*|/dev/zram*|/dev/loop*) die "${id} (${dev}) isn't a disk the tests may use" ;; esac
  grep -qx "$dev" <<<"$sys" && die "${id} (${dev}) holds the running system"
  if lsblk -nro MOUNTPOINTS "$dev" 2>/dev/null | grep -q .; then
    die "${id} (${dev}) has something mounted: $(lsblk -nro MOUNTPOINTS "$dev" | grep . | tr '\n' ' ')"
  fi
  SPARES+=("$dev")
done

# Left over from a run that was stopped: arrays, volume groups and pools on the
# spare disks only. Anything that also uses another disk is left for you.
release() {
  local md slave only pv vg pool dev
  for md in /sys/block/md*; do
    [ -d "$md/slaves" ] || continue
    only=1
    for slave in "$md"/slaves/*; do
      [ -e "$slave" ] || continue
      is_spare "$(disk_of "/dev/$(basename "$slave")")" || only=0
    done
    if [ "$only" = 1 ] && [ -n "$(ls "$md/slaves")" ]; then
      echo "    stopping /dev/$(basename "$md") (left from an earlier run)"
      mdadm --stop "/dev/$(basename "$md")" >/dev/null 2>&1 || true
    fi
  done
  if command -v pvs >/dev/null; then
    pvs --noheadings -o pv_name,vg_name 2>/dev/null | while read -r pv vg; do
      [ -n "$vg" ] && is_spare "$(disk_of "$pv")" || continue
      echo "    deactivating volume group ${vg} (left from an earlier run)"
      vgchange -an "$vg" >/dev/null 2>&1 || true
    done
  fi
  if command -v zpool >/dev/null; then
    for pool in $(zpool list -Ho name 2>/dev/null); do
      for dev in $(zpool status -LP "$pool" 2>/dev/null | awk '$1 ~ "^/dev/" {print $1}'); do
        if is_spare "$(disk_of "$dev")"; then
          echo "    exporting ZFS pool ${pool} (left from an earlier run)"
          zpool export -f "$pool" >/dev/null 2>&1 || true
          break
        fi
      done
    done
  fi
}

# None is fine: the tests that need disks are skipped, so a machine without
# spare disks (a board you also use) can still run the others
if [ ${#SPARES[@]} -gt 0 ]; then
  echo "==> spare disks the tests may WIPE:"
  for d in "${SPARES[@]}"; do
    echo "    $d  $(lsblk -dno SIZE,MODEL,SERIAL "$d" | xargs)"
  done
else
  echo "==> no spare disks in ${CONF}: tests that need disks are skipped"
fi
SPARE_MAC=""
if [ -n "${SPARE_NIC}" ]; then
  [ -e "/sys/class/net/${SPARE_NIC}/address" ] || die "spare network port ${SPARE_NIC} isn't here"
  SPARE_MAC="$(cat "/sys/class/net/${SPARE_NIC}/address")"
  echo "==> spare network port: ${SPARE_NIC} (${SPARE_MAC})"
fi
if [ "${YES}" = 0 ] && [ ${#SPARES[@]} -gt 0 ]; then
  echo "    starting in 10 seconds, Ctrl-C to stop"
  sleep 10
fi
release

# --- Build and install ---
OWNER="${SUDO_USER:-root}"
if [ "${PULL}" = 1 ]; then
  echo "==> git pull"
  sudo -u "${OWNER}" git -C "${REPO}" pull --ff-only
fi
RUN="$(date +%Y%m%d-%H%M%S)"
WORK="${ART}/${RUN}"
mkdir -p "${WORK}"
SINCE="$(date '+%Y-%m-%d %H:%M:%S')"
{
  echo "commit: $(git -C "${REPO}" rev-parse --short HEAD 2>/dev/null)$(git -C "${REPO}" diff --quiet 2>/dev/null || echo ' (with changes)')"
  . /etc/os-release; echo "system: ${PRETTY_NAME}, kernel $(uname -r), $(uname -m)"
  echo "model: $(tr -d '\0' < /proc/device-tree/model 2>/dev/null || cat /sys/class/dmi/id/product_name 2>/dev/null)"
  echo; lsblk -o NAME,SIZE,TYPE,MODEL,SERIAL,MOUNTPOINTS
} > "${WORK}/system.txt"
sed -n '1,3p' "${WORK}/system.txt" | sed 's/^/==> /'

if [ "${INSTALL}" = 1 ]; then
  echo "==> building the .deb"
  # The changelog's newest version (what build-deb.sh would use) plus
  # +hwtest<time>: each run's build sorts above the last, so apt installs it
  # rather than calling it the version already there, and the next release
  # upgrades over it
  VERSION="$(dpkg-parsechangelog -l "${REPO}/packaging/debian/changelog" -S Version)+hwtest$(date +%s)"
  "${REPO}/build-deb.sh" --no-repo "${VERSION}" >/dev/null
  DEB="${REPO}/dist/thothnas_${VERSION}_all.deb"
  [ "${OWNER}" = root ] || chown -R "${OWNER}:" "${REPO}/dist"
  echo "==> installing it"
  # Downgrades: a checkout older than what's installed
  DEBIAN_FRONTEND=noninteractive THOTHNAS_NO_DEFAULT_FEATURES=1 apt-get install -y -q --allow-downgrades "${DEB}" > "${WORK}/install.log" 2>&1 \
    || { tail -n 30 "${WORK}/install.log"; die "the package didn't install (log: ${WORK}/install.log)"; }
  rm -f "${DEB}"
fi
systemctl is-active -q thothnas || die "thothnas isn't running: journalctl -u thothnas"

# The tests' login: a user in the thothnas group without a password; the
# tests log in with an HMAC token from /etc/thothnas.secret instead
if ! id "${TESTER}" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash --comment "ThothNAS tests" "${TESTER}"
  passwd -l "${TESTER}" >/dev/null
fi
usermod -aG thothnas "${TESTER}"

URL="$(python3 - <<'EOF'
import configparser
c = configparser.ConfigParser()
c.read("/etc/thothnas.conf")
s = c["server"] if c.has_section("server") else {}
https = str(s.get("use_https", "false")).lower() in ("1", "true", "yes", "on")
print(f"{'https' if https else 'http'}://127.0.0.1:{s.get('port', '5000')}")
EOF
)"
for _ in $(seq 60); do curl -fsk -o /dev/null "${URL}/login" && break; sleep 1; done
curl -fsk -o /dev/null "${URL}/login" || die "the web UI at ${URL} didn't answer"

# --- Test ---
echo "==> running tests: ${TEST_ARGS[*]}"
SPARE_ARGS=(--spare-disks "$(IFS=,; echo "${SPARES[*]}")")
[ -n "${SPARE_MAC}" ] && SPARE_ARGS+=(--spare-nic-mac "${SPARE_MAC}")
case "${URL}" in https:*) SPARE_ARGS+=(--insecure) ;; esac
set +e
THOTHNAS_DISPOSABLE=1 python3 "${REPO}/tests/test_thothnas.py" --url "${URL}" --user "${TESTER}" \
  --source "${REPO}" "${SPARE_ARGS[@]}" "${TEST_ARGS[@]}" 2>&1 | tee "${WORK}/test.log"
rc=${PIPESTATUS[0]}
set -e

journalctl -u thothnas --since "${SINCE}" --no-pager > "${WORK}/thothnas.journal" 2>&1 || true
journalctl -k --since "${SINCE}" --no-pager > "${WORK}/kernel.log" 2>&1 || true
[ "${OWNER}" = root ] || chown -R "${OWNER}:" "${ART}"
# Keep the last KEEP_RUNS runs' logs
ls -1d "${ART}"/*/ 2>/dev/null | sort | head -n -"${KEEP_RUNS}" | xargs -r rm -rf
echo "==> logs: ${WORK}"
if grep -qiE "ata[0-9.]+: (exception|hard resetting|failed command)|I/O error" "${WORK}/kernel.log"; then
  echo "==> the kernel logged disk errors during the run (see kernel.log): a cable, power or link speed problem" \
       "can make tests fail that would pass elsewhere"
fi
exit "${rc}"
