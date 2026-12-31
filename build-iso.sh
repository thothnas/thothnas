#!/bin/bash
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Build a ThothNAS install ISO (amd64): Debian's netinst or Ubuntu Server's
# ISO with an "Install ThothNAS" boot entry (the default, after 10 seconds),
# answers for the installer, and the ThothNAS package. The installer still asks
# for the language, keyboard, account and which disk to install on; then the
# package is installed from the ISO with its dependencies from the
# distribution's mirror, so the machine needs internet access while it
# installs (without it, the new system finishes the job at first boot).
# The original boot entries stay, and the boot files are the distribution's
# own, signed ones, so Secure Boot still works.
#
# Usage: ./build-iso.sh [--os OS | --iso FILE] [--deb FILE] [--output FILE]
#   --os OS      the installer to start from: debian-13 (the default),
#                ubuntu-26.04, or a newer release. Its newest point release is
#                downloaded, checked against the published checksums and kept
#                in dist/iso-cache (THOTHNAS_ISO_CACHE)
#   --iso FILE   start from this ISO instead (a Debian amd64 netinst or DVD,
#                or an Ubuntu Server amd64 ISO)
#   --deb FILE   the package to put on it (default: build one from this
#                checkout with ./build-deb.sh, at the newest changelog version)
#   --output F   where to write it (default:
#                dist/thothnas-<version>-<release>-amd64.iso)
# Needs: xorriso, curl, and dpkg-dev (dpkg-deb, dpkg-parsechangelog).
# What it changes on the ISO, and how to test it (tests/vm/test-iso.sh):
# docs/developer/09-packaging.md, "Install ISO".

set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
CACHE="${THOTHNAS_ISO_CACHE:-${SRC}/dist/iso-cache}"
OS=debian-13
BASE=""
DEB=""
OUT=""

die() { echo "build-iso.sh: $*" >&2; exit 1; }
log() { echo "==> $*"; }
usage() { awk 'NR < 4 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --os) OS="${2:-}"; shift ;;
    --iso) BASE="$(realpath "${2:-}")"; shift ;;
    --deb) DEB="$(realpath "${2:-}")"; shift ;;
    --output) OUT="$(realpath -m "${2:-}")"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

for c in xorriso curl sha256sum md5sum dpkg-deb; do
  command -v "$c" > /dev/null || die "$c is not installed"
done

# --- the base ISO ---------------------------------------------------------------
# fetch_iso <checksum list URL> <file name regex>: the newest matching ISO,
# downloaded once into the cache and checked against the list
fetch_iso() {
  local sums="$1" re="$2" list name want
  list="$(curl -fsSL "${sums}")" || return 1
  name="$(awk '{ sub(/^\*/, "", $2); print $2 }' <<< "${list}" | grep -E "${re}" | sort -V | tail -n 1)"
  [ -n "${name}" ] || return 1
  want="$(awk -v n="${name}" '{ f = $2; sub(/^\*/, "", f) } f == n { print $1 }' <<< "${list}")"
  mkdir -p "${CACHE}"
  BASE="${CACHE}/${name}"
  if [ -f "${BASE}" ] && [ "$(sha256sum < "${BASE}" | cut -d' ' -f1)" = "${want}" ]; then
    log "using ${name} (cached)"
    return 0
  fi
  log "downloading ${name}"
  curl -fL --progress-bar -o "${BASE}.part" "${sums%/*}/${name}" || die "couldn't download ${sums%/*}/${name}"
  [ "$(sha256sum < "${BASE}.part" | cut -d' ' -f1)" = "${want}" ] \
    || { rm -f "${BASE}.part"; die "${name} doesn't match its checksum in ${sums}"; }
  mv "${BASE}.part" "${BASE}"
}

if [ -z "${BASE}" ]; then
  case "${OS}" in
    debian-[0-9]*)
      n="${OS#debian-}"
      [[ "${n}" =~ ^[0-9]+$ ]] && [ "${n}" -ge 13 ] || die "--os: ThothNAS needs Debian 13 or newer"
      re="^debian-${n}\.[0-9.]+-amd64-netinst\.iso$"
      # The newest release is in current/; older ones move to the archive
      if ! fetch_iso https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/SHA256SUMS "${re}"; then
        v="$(curl -fsSL https://cdimage.debian.org/cdimage/archive/ | grep -oE "href=\"${n}\.[0-9.]+/\"" \
             | sed 's/href="//; s|/"||' | sort -V | tail -n 1)"
        [ -n "${v}" ] || die "no Debian ${n} netinst ISO found on cdimage.debian.org"
        fetch_iso "https://cdimage.debian.org/cdimage/archive/${v}/amd64/iso-cd/SHA256SUMS" "${re}" \
          || die "no Debian ${n} netinst ISO found on cdimage.debian.org"
      fi ;;
    ubuntu-[0-9]*)
      v="${OS#ubuntu-}"
      [[ "${v}" =~ ^[0-9]{2}\.[0-9]{2}$ ]] || die "--os: ubuntu-<YY.MM>, such as ubuntu-26.04"
      dpkg --compare-versions "${v}" ge 26.04 || die "--os: ThothNAS needs Ubuntu 26.04 or newer"
      fetch_iso "https://releases.ubuntu.com/${v}/SHA256SUMS" "^ubuntu-${v//./\\.}(\.[0-9]+)?-live-server-amd64\.iso$" \
        || die "no Ubuntu ${v} server ISO found on releases.ubuntu.com"
      ;;
    *) die "--os is debian-<number> or ubuntu-<YY.MM>, such as debian-13 or ubuntu-26.04" ;;
  esac
fi
[ -f "${BASE}" ] || die "no such ISO: ${BASE}"

TOP="$(xorriso -indev "${BASE}" -ls / 2>/dev/null)"
grep -qx "'thothnas'" <<< "${TOP}" && die "${BASE##*/} is already a ThothNAS ISO; start from the distribution's own"
if grep -qx "'install.amd'" <<< "${TOP}"; then
  DISTRO=debian
elif grep -qx "'casper'" <<< "${TOP}"; then
  DISTRO=ubuntu
else
  die "${BASE##*/} is neither a Debian amd64 installer nor an Ubuntu Server ISO"
fi
xorriso -indev "${BASE}" -ls /EFI/boot 2>/dev/null | grep -qix "'bootx64.efi'" \
  || die "${BASE##*/} isn't an amd64 ISO (no EFI/boot/bootx64.efi)"

# --- the package -----------------------------------------------------------------
if [ -z "${DEB}" ]; then
  command -v dpkg-parsechangelog > /dev/null || die "dpkg-parsechangelog is missing (apt install dpkg-dev)"
  v="$(dpkg-parsechangelog -l "${SRC}/packaging/debian/changelog" -S Version)"
  log "building thothnas ${v}"
  "${SRC}/build-deb.sh" "${v}" > /dev/null
  DEB="${SRC}/dist/thothnas_${v}_all.deb"
fi
[ -f "${DEB}" ] || die "no such package: ${DEB}"
[ "$(dpkg-deb -f "${DEB}" Package)" = thothnas ] || die "${DEB##*/} isn't the thothnas package"
VERSION="$(dpkg-deb -f "${DEB}" Version)"

# debian-13.7.0-amd64-netinst.iso -> debian-13.7.0-amd64
RELEASE="$(basename "${BASE}" .iso | sed -E 's/-(netinst|live-server|DVD-[0-9]+)//')"
[ -n "${OUT}" ] || OUT="${SRC}/dist/thothnas-${VERSION}-${RELEASE}.iso"
mkdir -p "$(dirname "${OUT}")"

# --- what goes on it ------------------------------------------------------------
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT
mkdir "${STAGE}/thothnas"
cp "${DEB}" "${STAGE}/thothnas/thothnas.deb"
cp "${SRC}/packaging/iso/late.sh" "${SRC}/packaging/iso/firstboot.sh" "${STAGE}/thothnas/"
echo "${VERSION}" > "${STAGE}/thothnas/VERSION"
# Published path -> file in STAGE
MAP=(/thothnas/thothnas.deb /thothnas/late.sh /thothnas/firstboot.sh /thothnas/VERSION)

extract() { # <path on the ISO>...: into STAGE/<basename>, writable
  local args=() p
  for p in "$@"; do args+=(-extract "${p}" "${STAGE}/${p##*/}"); done
  xorriso -osirrox on -indev "${BASE}" "${args[@]}" > /dev/null 2>&1 || die "couldn't read $* from ${BASE##*/}"
  for p in "$@"; do chmod u+w "${STAGE}/${p##*/}"; done
}

# insert_before <file> <regex> <text file>: the text goes before the first match
insert_before() {
  awk -v re="$2" -v f="$3" '!done && $0 ~ re { while ((getline l < f) > 0) print l; done = 1 } { print } END { exit !done }' \
    "$1" > "$1.new" || die "no line matching '$2' in ${1##*/}"
  mv "$1.new" "$1"
}

if [ "${DISTRO}" = debian ]; then
  cp "${SRC}/packaging/iso/preseed.cfg" "${STAGE}/thothnas/"
  MAP+=(/thothnas/preseed.cfg)
  ARGS="vga=788 preseed/file=/cdrom/thothnas/preseed.cfg"

  # UEFI: GRUB. No timeout there until now; the graphical installer is the default
  extract /boot/grub/grub.cfg
  cat > "${STAGE}/entry" <<EOF
set default=0
set timeout=10
menuentry --hotkey=t 'Install ThothNAS' {
    set background_color=black
    linux    /install.amd/vmlinuz ${ARGS} --- quiet
    initrd   /install.amd/gtk/initrd.gz
}
menuentry 'Install ThothNAS (text mode)' {
    set background_color=black
    linux    /install.amd/vmlinuz ${ARGS} --- quiet
    initrd   /install.amd/initrd.gz
}
EOF
  insert_before "${STAGE}/grub.cfg" '^menuentry ' "${STAGE}/entry"
  MAP+=(/boot/grub/grub.cfg)

  # BIOS: isolinux, whose default was the graphical install, and no timeout
  if grep -qx "'isolinux'" <<< "${TOP}"; then
    extract /isolinux/isolinux.cfg /isolinux/menu.cfg /isolinux/gtk.cfg
    cat > "${STAGE}/entry" <<EOF
label thothnas
	menu label Install ^ThothNAS
	menu default
	kernel /install.amd/vmlinuz
	append ${ARGS} initrd=/install.amd/gtk/initrd.gz --- quiet
label thothnastext
	menu label Install ThothNAS (text mode)
	kernel /install.amd/vmlinuz
	append ${ARGS} initrd=/install.amd/initrd.gz --- quiet
EOF
    insert_before "${STAGE}/menu.cfg" '^include gtk\.cfg' "${STAGE}/entry"
    sed -i -e '/^[[:space:]]*menu default/d' -e 's/^default installgui/default thothnas/' "${STAGE}/gtk.cfg"
    sed -i 's/^timeout 0$/timeout 100/' "${STAGE}/isolinux.cfg"
    MAP+=(/isolinux/isolinux.cfg /isolinux/menu.cfg /isolinux/gtk.cfg)
    # The speech synthesis entry, included last, sets a 30 second timeout of
    # its own that starts it; without it, the timeout above starts ThothNAS
    if xorriso -indev "${BASE}" -ls /isolinux 2> /dev/null | grep -qx "'spkgtk.cfg'"; then
      extract /isolinux/spkgtk.cfg
      sed -i -e '/^timeout /d' -e '/^ontimeout /d' -e '/^menu autoboot /d' \
        -e '/^# timeout to speech/d' "${STAGE}/spkgtk.cfg"
      MAP+=(/isolinux/spkgtk.cfg)
    fi
  fi
else
  # The installer reads autoinstall.yaml at the ISO's root; "autoinstall" on
  # the command line skips its "use these answers?" question
  cp "${SRC}/packaging/iso/autoinstall.yaml" "${STAGE}/autoinstall.yaml"
  MAP+=(/autoinstall.yaml)
  # GRUB, for both UEFI and BIOS
  extract /boot/grub/grub.cfg
  cat > "${STAGE}/entry" <<'EOF'
set default=0
menuentry "Install ThothNAS (Ubuntu Server)" {
    set gfxpayload=keep
    linux  /casper/vmlinuz autoinstall ---
    initrd /casper/initrd
}
EOF
  insert_before "${STAGE}/grub.cfg" '^menuentry ' "${STAGE}/entry"
  sed -i 's/^set timeout=.*/set timeout=10/' "${STAGE}/grub.cfg"
  MAP+=(/boot/grub/grub.cfg)
fi

# The installers' media check reads md5sum.txt: the changed and new files' sums
if grep -qx "'md5sum.txt'" <<< "${TOP}"; then
  extract /md5sum.txt
  for p in "${MAP[@]}"; do
    f="${STAGE}/${p#/}"; [ -f "${f}" ] || f="${STAGE}/${p##*/}"
    awk -v p=".${p}" '$2 != p' "${STAGE}/md5sum.txt" > "${STAGE}/md5.new"
    echo "$(md5sum < "${f}" | cut -d' ' -f1)  .${p}" >> "${STAGE}/md5.new"
    mv "${STAGE}/md5.new" "${STAGE}/md5sum.txt"
  done
  MAP+=(/md5sum.txt)
fi

# --- write it ----------------------------------------------------------------------
# replay: the original's boot records (El Torito for BIOS and UEFI, the hybrid
# MBR/GPT for USB sticks), pointing at the same boot files
args=()
for p in "${MAP[@]}"; do
  f="${STAGE}/${p#/}"; [ -f "${f}" ] || f="${STAGE}/${p##*/}"
  args+=(-map "${f}" "${p}")
done
log "writing ${OUT##*/}"
rm -f "${OUT}" "${OUT}.sha256"
xorriso -indev "${BASE}" -outdev "${OUT}" -boot_image any replay "${args[@]}" > "${STAGE}/xorriso.log" 2>&1 \
  || { tail -n 20 "${STAGE}/xorriso.log" >&2; die "xorriso failed"; }
(cd "$(dirname "${OUT}")" && sha256sum "${OUT##*/}" > "${OUT##*/}.sha256")

log "done: ${OUT} ($(du -h "${OUT}" | cut -f1), thothnas ${VERSION} on ${RELEASE})"
echo "    Write it to a USB stick (dd, Rufus, Etcher...) or boot it in a VM."
echo "    Test it: sudo tests/vm/test-iso.sh --iso ${OUT}"
