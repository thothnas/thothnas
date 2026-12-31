#!/usr/bin/env bash
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Start the VM the user guide's screenshots are taken on: a throwaway Debian 13
# VM from tests/vm/run.sh with every feature installed and left installed,
# more memory for the KVM and microVM pages, and eight spare disks for RAID,
# ZFS, btrfs, SnapRAID, mergerfs and bcachefs examples. It boots the backports
# kernel, since bcachefs needs Linux 6.16 or newer. Only the login tests run, so
# it is ready in about 30 minutes (most of it installing features).
#
# The output also goes to tests/vm/.artifacts/guide-vm.log, which is where
# the ports and progress can be read from another terminal. Leave it running
# while the screenshots are taken; Ctrl-C stops the VM, and its disks are
# kept in the run folder (delete them with the folder when done).
#
# --remote [USER@]HOST (or THOTHNAS_VM_REMOTE) runs the VM on a faster machine,
# as tests/vm/run.sh does; its ports are forwarded here, and update-images.sh
# fetches the VM's SSH key from there. Run it without sudo then.
#
# Usage: sudo docs/user-guide/tools/start-vm.sh [extra run.sh options]
#        docs/user-guide/tools/start-vm.sh --remote [USER@]HOST [extra run.sh options]

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../../.." && pwd)"
ART="${THOTHNAS_VM_ARTIFACTS:-${REPO}/tests/vm/.artifacts}"
LOG="${ART}/guide-vm.log"

# Where the VM runs, the way run.sh reads it, for update-images.sh
REMOTE="${THOTHNAS_VM_REMOTE:-}"
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[i]}" in
    --remote) REMOTE="${args[i + 1]:-}" ;;
    --local) REMOTE="" ;;
    --) break ;;
  esac
done

mkdir -p "${ART}"
: > "${LOG}"
chmod 644 "${LOG}"
if [ -n "${REMOTE}" ]; then
  # The VM's key is made in run.sh's artifacts folder on that machine
  printf '%s %s\n' "${REMOTE}" "${THOTHNAS_VM_REMOTE_DIR:-thothnas-vmtest}/artifacts" > "${ART}/guide-vm.remote"
else
  rm -f "${ART}/guide-vm.remote"
fi

"${REPO}/tests/vm/run.sh" --keep --backports-kernel --mem 8192 --cpus 4 --disks 8 --disk-size 16G "$@" \
  -- --tier disposable -k auth --no-uninstall --no-coverage 2>&1 | tee -a "${LOG}"
