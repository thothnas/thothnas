#!/bin/sh
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# Run by the ThothNAS install ISO at the end of the install (Debian's
# preseed/late_command, Ubuntu's late-commands), from the installer, with the
# new system mounted at /target and the ISO at /cdrom. Plain sh, as Debian's
# installer only has busybox.
#
# It installs the ThothNAS package from the ISO (its dependencies come from the
# distribution's mirror) and makes the account made during the install an
# administrator. Whatever can't be done now (no network, or Ubuntu, which
# creates the account at first boot) is left to thothnas-iso-firstboot.service
# on the new system, which retries until it's done.
# /cdrom/thothnas/local.sh, when there is one, runs at the end with the same
# helpers, for additions of your own (the ISO test adds its SSH key with it).

ISO=/cdrom/thothnas
T=/target
LOG="${T}/var/log/thothnas-iso.log"

log() { echo "thothnas: $*"; echo "$(date '+%F %T') $*" >> "${LOG}"; logger -t thothnas "$*" 2>/dev/null || true; }

# Ubuntu's installer has curtin. Debian's in-target sends output only to the
# installer's syslog and fails before running anything when it can't find the
# command, so plain chroot, with a policy-rc.d (as in-target has) so that
# packages don't start services inside the new system
if command -v curtin > /dev/null 2>&1; then
  run() { curtin in-target --target="${T}" -- "$@"; }
  out() { run "$@"; }
else
  run() {
    local rc=0 own=0
    if [ ! -e "${T}/usr/sbin/policy-rc.d" ]; then
      printf '#!/bin/sh\nexit 101\n' > "${T}/usr/sbin/policy-rc.d"
      chmod 755 "${T}/usr/sbin/policy-rc.d"
      own=1
    fi
    chroot "${T}" "$@" || rc=$?
    [ "${own}" = 0 ] || rm -f "${T}/usr/sbin/policy-rc.d"
    return "${rc}"
  }
  out() { chroot "${T}" "$@"; }
fi

mkdir -p "${T}/var/log"
installed=0
# Debian's installer still lists the install media as an apt source here
# (it comments that out later), and apt-get update fails on it
[ ! -f "${T}/etc/apt/sources.list" ] || sed -i 's/^deb cdrom:/# deb cdrom:/' "${T}/etc/apt/sources.list"
cp "${ISO}/thothnas.deb" "${T}/tmp/thothnas.deb"
# --force-confold: the package's apt sources file is a conffile, never a question
if run sh -c 'apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o Dpkg::Options::=--force-confold /tmp/thothnas.deb' >> "${LOG}" 2>&1; then
  installed=1
  log "ThothNAS installed during setup"
else
  log "couldn't install ThothNAS now (no network?); it will be installed when the new system starts"
fi

# The accounts in login.defs' range for regular users: on a fresh install,
# only the one made during setup
ADMINS='lo=$(awk "\$1 == \"UID_MIN\" { print \$2 }" /etc/login.defs); hi=$(awk "\$1 == \"UID_MAX\" { print \$2 }" /etc/login.defs)
  getent passwd | awk -F: -v lo="${lo:-1000}" -v hi="${hi:-60000}" "\$3 >= lo && \$3 <= hi { print \$1 }" | while read -r u; do
    usermod -aG thothnas "$u" && echo "$u"
  done'
added=""
[ "${installed}" = 0 ] || added="$(out sh -c "${ADMINS}" 2>> "${LOG}")"
[ -z "${added}" ] || log "administrator: ${added}"

if [ "${installed}" = 0 ] || [ -z "${added}" ]; then
  mkdir -p "${T}/var/lib/thothnas-iso"
  [ "${installed}" = 1 ] || cp "${ISO}/thothnas.deb" "${T}/var/lib/thothnas-iso/thothnas.deb"
  cp "${ISO}/firstboot.sh" "${T}/var/lib/thothnas-iso/firstboot.sh"
  printf '%s\n' "${ADMINS}" > "${T}/var/lib/thothnas-iso/admins.sh"
  cat > "${T}/etc/systemd/system/thothnas-iso-firstboot.service" <<'EOF'
# Installed by the ThothNAS install ISO: finishes what setup couldn't, then
# removes itself
[Unit]
Description=Finish installing ThothNAS
Wants=network-online.target
After=network-online.target cloud-init.service cloud-init-network.service cloud-config.service
ConditionPathExists=/var/lib/thothnas-iso/firstboot.sh
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/bin/sh /var/lib/thothnas-iso/firstboot.sh
Restart=on-failure
RestartSec=60

[Install]
WantedBy=multi-user.target
EOF
  run systemctl enable thothnas-iso-firstboot.service >> "${LOG}" 2>&1 \
    || ln -sf /etc/systemd/system/thothnas-iso-firstboot.service "${T}/etc/systemd/system/multi-user.target.wants/"
  log "left the rest to thothnas-iso-firstboot.service"
fi
rm -f "${T}/tmp/thothnas.deb"

if [ -f "${ISO}/local.sh" ]; then
  log "running local.sh"
  . "${ISO}/local.sh" >> "${LOG}" 2>&1 || log "local.sh failed"
fi
# Never fail the install: the new system finishes the job
exit 0
