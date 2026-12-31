#!/bin/sh
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# thothnas-iso-firstboot.service: what the install ISO's late.sh couldn't do
# during setup. Installs the package it left in /var/lib/thothnas-iso, and
# makes the account made during setup an administrator (on Ubuntu, cloud-init
# creates it at first boot). A failure is retried by the unit every minute;
# once done, it removes itself.
set -e
D=/var/lib/thothnas-iso
LOG=/var/log/thothnas-iso.log
log() { echo "$*"; echo "$(date '+%F %T') $*" >> "${LOG}"; }

if [ -f "${D}/thothnas.deb" ]; then
  if ! dpkg-query -W -f='${Status}' thothnas 2>/dev/null | grep -q "install ok installed"; then
    log "installing ThothNAS"
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o Dpkg::Options::=--force-confold "${D}/thothnas.deb"
    log "ThothNAS installed at first boot"
  fi
  rm -f "${D}/thothnas.deb"
fi

if [ -z "$(getent group thothnas | cut -d: -f4)" ]; then
  added="$(sh "${D}/admins.sh")"
  [ -n "${added}" ] || { log "no account to make an administrator yet"; exit 1; }
  log "administrator: ${added}"
fi

systemctl disable thothnas-iso-firstboot.service 2>/dev/null || true
rm -f /etc/systemd/system/thothnas-iso-firstboot.service
rm -rf "${D}"
systemctl daemon-reload 2>/dev/null || true
log "first boot finished"
