#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Refresh the user guide's screenshots and PDF from the guide VM (started with
# docs/user-guide/tools/start-vm.sh, which must still be running). Copies the
# tools and the guide into the VM, takes the screenshots there with headless
# Chromium, compresses them, and copies back the ones the chapters use, plus
# ThothNAS-User-Guide.pdf. Run as yourself, not root.
#
# Usage: docs/user-guide/tools/update-images.sh [--demo] [--no-pdf] [shot ...]
#   --demo    fill the VM with the example setup first (demo-data.py; once per VM)
#   --no-pdf  only the screenshots
#   shot ...  only these shots (names from shots.py), such as samba dlg-user-add
# GUIDE_VM_SSH_PORT overrides the SSH port read from tests/vm/.artifacts/guide-vm.log.
# A VM started with start-vm.sh --remote is reached through the forwarded port,
# with the SSH key fetched from that machine.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
GUIDE="$(cd "${HERE}/.." && pwd)"
REPO="$(cd "${GUIDE}/../.." && pwd)"
ART="${THOTHNAS_VM_ARTIFACTS:-${REPO}/tests/vm/.artifacts}"
DEMO=0
PDF=1
SHOTS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --demo) DEMO=1 ;;
    --no-pdf) PDF=0 ;;
    -h|--help) sed -n '4,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) SHOTS+=("$1") ;;
  esac
  shift
done

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "==> $*"; }

PORT="${GUIDE_VM_SSH_PORT:-$(grep -oE -- '-p [0-9]+ tester@' "${ART}/guide-vm.log" 2>/dev/null | tail -1 | cut -d' ' -f2 || true)}"
[ -n "${PORT}" ] || die "no guide VM found: start it with sudo docs/user-guide/tools/start-vm.sh"
KEY="${ART}/id_ed25519"
if [ -f "${ART}/guide-vm.remote" ]; then
  read -r RHOST RART < "${ART}/guide-vm.remote"
  # Kept: run.sh there makes the key once, and this side may not be able to
  # log in there unattended (no agent, or a password)
  KEY="${ART}/guide-vm-remote-${RHOST//[^A-Za-z0-9._-]/_}.key"
  if [ ! -s "${KEY}" ]; then
    scp -q "${RHOST}:${RART}/id_ed25519" "${KEY}.part" && mv "${KEY}.part" "${KEY}" ||
      die "can't fetch the VM's SSH key; copy it yourself: scp ${RHOST}:${RART}/id_ed25519 ${KEY}"
  fi
  chmod 600 "${KEY}"
fi
# -F /dev/null: no ssh_config, whose "SendEnv LANG LC_*" (Debian's default) would
# pass this machine's locale to the VM, which only has C.UTF-8 and warns about it
# in every command; the VM needs nothing else from it
OPTS=(-F /dev/null -i "${KEY}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
      -o ConnectTimeout=5)
vm() { ssh "${OPTS[@]}" -p "${PORT}" tester@127.0.0.1 "$@"; }
put() { scp "${OPTS[@]}" -P "${PORT}" -q -r "$@"; }
vm true || die "can't reach the guide VM over SSH on port ${PORT}"

log "browser and tools in the VM"
vm 'test -x ~/shots/bin/python || {
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-venv pngquant fonts-noto-core >/dev/null &&
  python3 -m venv ~/shots && ~/shots/bin/pip -q install playwright markdown-it-py pymupdf pillow &&
  sudo DEBIAN_FRONTEND=noninteractive ~/shots/bin/playwright install-deps chromium >/dev/null && ~/shots/bin/playwright install chromium >/dev/null; }
  ~/shots/bin/python -c "import markdown_it" 2>/dev/null || ~/shots/bin/pip -q install markdown-it-py
  command -v pngquant >/dev/null || sudo apt-get install -y -q pngquant >/dev/null
  rm -rf ~/guide/repo ~/guide/shots && mkdir -p ~/guide/repo/docs ~/guide/repo/static/img'
put "${HERE}"/*.py "${REPO}/tests/test_thothnas.py" tester@127.0.0.1:guide/
put "${GUIDE}" tester@127.0.0.1:guide/repo/docs/
put "${REPO}/static/img/thothnas_128.png" tester@127.0.0.1:guide/repo/static/img/

if [ "${DEMO}" -eq 1 ]; then
  log "example setup"
  vm 'cd ~/guide && sudo python3 demo-data.py'
fi

log "screenshots"
vm "cd ~/guide && ~/shots/bin/python shots.py --out shots ${SHOTS[*]:-}"

# Only the images the chapters use; the other tab shots are left behind
USED="$(cd "${GUIDE}" && grep -ohE '\]\(images/[^)]+\.png\)' ./*.md | sed -E 's/.*images\/(.*)\)/\1/' | sort -u | tr '\n' ' ')"
log "compressing and copying back"
# Only the shots just taken: pngquant is lossy, so compressing the others
# again would wear them down a little more on every run
vm "cd ~/guide/shots && new=() && for f in ${USED}; do [ -f \"\$f\" ] && cp \"\$f\" ../repo/docs/user-guide/images/ && new+=(\"\$f\"); done
    cd ../repo/docs/user-guide/images && [ \${#new[@]} -eq 0 ] ||
      pngquant --force --skip-if-larger --ext .png --quality 80-95 \"\${new[@]}\" 2>/dev/null || true"
scp "${OPTS[@]}" -P "${PORT}" -q "tester@127.0.0.1:guide/repo/docs/user-guide/images/*.png" "${GUIDE}/images/"

if [ "${PDF}" -eq 1 ]; then
  log "PDF"
  vm 'cd ~/guide/repo/docs/user-guide && ~/shots/bin/python tools/build-pdf.py'
  scp "${OPTS[@]}" -P "${PORT}" -q tester@127.0.0.1:guide/repo/docs/user-guide/ThothNAS-User-Guide.pdf "${GUIDE}/"
fi

missing="$(cd "${GUIDE}" && for f in ${USED}; do [ -f "images/${f}" ] || echo "${f}"; done)"
[ -z "${missing}" ] || echo "WARNING: images the chapters use but no shot made: ${missing}" >&2
log "done: ${GUIDE}"
