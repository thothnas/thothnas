#!/bin/bash
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License version 3 as published by
# the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY; see the
# LICENSE file or <https://www.gnu.org/licenses/gpl-3.0.html> for details.
#
# Install ThothNAS from its apt repository, so later versions come through
# System > Updates. publish.sh copies this file to the repository's root:
#
#   curl -fsSL https://thothnas.org/install.sh | sudo bash
#   curl -fsSL https://thothnas.org/install.sh | sudo bash -s -- --suite stable
#
# Options:
#   --suite testing|stable   which releases to follow (default: testing)
#   --no-admin               don't add the user who ran sudo (on DietPi, the
#                            dietpi user) to the thothnas group
#

# Everything is in main() so a download cut off halfway runs nothing.
set -euo pipefail

REPO_URL="https://thothnas.org"
KEYRING=/usr/share/keyrings/thothnas-archive-keyring.gpg
SOURCES=/etc/apt/sources.list.d/thothnas.sources

die() { echo "ThothNAS install: $*" >&2; exit 1; }
say() { echo "==> $*"; }

check_system() {
  [ "$(id -u)" -eq 0 ] || die "run it as root (with sudo, or from 'su -')"
  [ -r /etc/os-release ] || die "can't tell which Linux this is (no /etc/os-release)"
  local ID="" VERSION_ID="" PRETTY_NAME=""
  # shellcheck disable=SC1091
  . /etc/os-release
  # The same rule as feature installs (ansible/features/install.yml): Debian
  # testing and unstable have no VERSION_ID and count as newer
  case "${ID}" in
    debian)
      [ -z "${VERSION_ID}" ] || [ "${VERSION_ID%%.*}" -ge 13 ] 2>/dev/null \
        || die "${PRETTY_NAME} is too old: ThothNAS needs Debian 13 or newer, or Ubuntu 26.04 or newer" ;;
    ubuntu)
      dpkg --compare-versions "${VERSION_ID}" ge 26.04 \
        || die "${PRETTY_NAME} is too old: ThothNAS needs Debian 13 or newer, or Ubuntu 26.04 or newer" ;;
    *) die "${PRETTY_NAME:-this system} isn't supported: ThothNAS needs Debian 13 or newer, or Ubuntu 26.04 or newer" ;;
  esac
  # The architectures the repository lists (publish.sh's ARCHES)
  local arch
  arch="$(dpkg --print-architecture)"
  case "${arch}" in amd64|arm64|armhf|riscv64) ;;
    *) die "${arch} isn't supported: ThothNAS runs on amd64, arm64, armhf and riscv64" ;; esac
  # DietPi is Debian underneath and its os-release says Debian
  if [ -r /boot/dietpi/.version ]; then
    local G_DIETPI_VERSION_CORE="" G_DIETPI_VERSION_SUB=""
    # shellcheck disable=SC1091
    . /boot/dietpi/.version
    PRETTY_NAME="DietPi ${G_DIETPI_VERSION_CORE}.${G_DIETPI_VERSION_SUB} (${PRETTY_NAME})"
  fi
  say "${PRETTY_NAME} (${arch})"
}

main() {
  local suite=testing admin=1
  while [ $# -gt 0 ]; do
    case "$1" in
      --suite) suite="${2:-}"; shift 2 || die "--suite needs testing or stable" ;;
      --no-admin) admin=0; shift ;;
      -h|--help) awk 'NR > 9 && !/^#/ { exit } NR > 9 { sub(/^# ?/, ""); print }' "$0"; exit 0 ;;
      *) die "unknown option $1" ;;
    esac
  done
  case "${suite}" in testing|stable) ;; *) die "--suite is testing or stable" ;; esac

  check_system
  export DEBIAN_FRONTEND=noninteractive

  if ! command -v curl > /dev/null || [ ! -e /etc/ssl/certs/ca-certificates.crt ]; then
    say "Installing curl and ca-certificates"
    apt-get update -q
    apt-get install -y -q curl ca-certificates
  fi

  say "Adding the ThothNAS repository (${suite})"
  install -d -m 755 /usr/share/keyrings
  curl -fsSL -o "${KEYRING}.new" "${REPO_URL}/thothnas-archive-keyring.gpg" \
    || die "couldn't download the repository's key from ${REPO_URL}"
  chmod 644 "${KEYRING}.new"
  mv "${KEYRING}.new" "${KEYRING}"
  # The same text as packaging/thothnas.sources, which the package installs as
  # a conffile; --force-confold below keeps this one if they ever differ
  cat > "${SOURCES}" <<EOF
# Installed by ThothNAS: where its own updates come from, so they show up in
# System > Updates. Delete this file to stop them; upgrades won't put it back.
Types: deb
URIs: ${REPO_URL}/
Suites: ${suite}
Components: main
Signed-By: ${KEYRING}
EOF

  say "Installing ThothNAS"
  apt-get update -q
  apt-get install -y -q -o Dpkg::Options::=--force-confold thothnas

  # Whoever ran sudo is most likely the one who'll run the NAS. On DietPi
  # one logs in as root, and its own account, dietpi, is the one to use.
  local who="${SUDO_USER:-}"
  if [ -z "${who}" ] && [ -r /boot/dietpi/.version ] && id dietpi > /dev/null 2>&1; then
    who=dietpi
  fi
  if [ "${admin}" = 1 ] && [ -n "${who}" ] && [ "${who}" != root ] && id "${who}" > /dev/null 2>&1; then
    usermod -aG thothnas "${who}"
    say "${who} can now log in to ThothNAS as an administrator"
  else
    echo "    To let an account log in: usermod -aG thothnas <user name>"
  fi

  # A reinstall keeps the port and HTTPS chosen in Settings > Server
  local url addr
  url="$(python3 - <<'EOF' 2>/dev/null || true
import configparser
c = configparser.ConfigParser()
c.read("/etc/thothnas.conf")
s = c["server"] if c.has_section("server") else {}
https = str(s.get("use_https", "false")).lower() in ("1", "true", "yes", "on")
print(("https" if https else "http") + " " + str(s.get("port", "5000")))
EOF
)"
  addr="$(hostname -I 2>/dev/null | awk '{ print $1 }')"
  set -- ${url:-http 5000}
  say "Done. Open $1://${addr:-<the NAS address>}:$2 in a browser"
}

main "$@"
