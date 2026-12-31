#!/bin/bash
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License version 3 as published by
# the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY; see the
# LICENSE file or <https://www.gnu.org/licenses/gpl-3.0.html> for details.
#
# Add .debs to the ThothNAS apt repository (reprepro) and, with --rsync,
# copy it to the web server, along with the install script, the user
# guide's PDF and the front page (packaging/site) from this checkout.
#
#   packaging/repo/publish.sh dist/thothnas_1.0.1~rc2_all.deb
#   packaging/repo/publish.sh --suite stable dist/thothnas_1.1.0_all.deb
#   packaging/repo/publish.sh --rsync user@host:/var/www/thothnas/ dist/thothnas_1.0.1~rc2_all.deb
#   packaging/repo/publish.sh --rsync user@host:/var/www/thothnas/   # only copy it
#   packaging/repo/publish.sh --rsync user@host:/var/www/thothnas/ --port 2222 ...
#
# Run it as the user who made the signing key (not with sudo); gpg asks for
# the key's passphrase. The key lives in a gpg home of its own,
# ~/.gnupg-thothnas ($THOTHNAS_GNUPGHOME), so nothing that signs with the
# default gpg keyring can pick it up. The repository lives in $THOTHNAS_REPO_DIR
# (default /srv/plugins/thothnas-repo), outside the checkout; --rsync and
# --port (ssh's port for rsync) can be set once as $THOTHNAS_REPO_RSYNC and
# $THOTHNAS_REPO_PORT.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
KEYRING="${SRC_DIR}/packaging/thothnas-archive-keyring.gpg"
REPO_DIR="${THOTHNAS_REPO_DIR:-/srv/plugins/thothnas-repo}"
RSYNC_DEST="${THOTHNAS_REPO_RSYNC:-}"
RSYNC_PORT="${THOTHNAS_REPO_PORT:-}"
# gpg and reprepro (through gpgme) both read GNUPGHOME
export GNUPGHOME="${THOTHNAS_GNUPGHOME:-${HOME}/.gnupg-thothnas}"
SUITE=testing
# Architecture-independent, but apt only reads the Packages files of
# architectures the Release file lists. install.sh allows the same ones.
ARCHES="amd64 arm64 armhf riscv64"

die() { echo "publish.sh: $*" >&2; exit 1; }

DEBS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --suite) SUITE="${2:?--suite needs testing or stable}"; shift 2 ;;
    --rsync) RSYNC_DEST="${2:?--rsync needs a destination}"; shift 2 ;;
    --port) RSYNC_PORT="${2:?--port needs a number}"; shift 2 ;;
    -h|--help) awk 'NR > 9 && !/^#/ { exit } NR > 9 { sub(/^# ?/, ""); print }' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) DEBS+=("$1"); shift ;;
  esac
done
case "${SUITE}" in testing|stable) ;; *) die "--suite is testing or stable" ;; esac
[ -z "${RSYNC_PORT}" ] || [[ "${RSYNC_PORT}" =~ ^[0-9]{1,5}$ ]] || die "--port is a port number"
[ ${#DEBS[@]} -gt 0 ] || [ -n "${RSYNC_DEST}" ] || die "nothing to do: give .deb files and/or --rsync"

command -v reprepro > /dev/null || die "reprepro isn't installed"
[ -f "${KEYRING}" ] || die "no ${KEYRING}; see 'Releases' in docs/developer/09-packaging.md"
[ -d "${GNUPGHOME}" ] || die "no ${GNUPGHOME}; see 'Releases' in docs/developer/09-packaging.md"

# The key the package trusts is the one that signs, so the two can't drift apart
KEY="$(gpg --show-keys --with-colons "${KEYRING}" | awk -F: '$1 == "fpr" { print $10; exit }')"
[ -n "${KEY}" ] || die "can't read a key from ${KEYRING}"
gpg --list-secret-keys "${KEY}" > /dev/null 2>&1 || die "${GNUPGHOME} doesn't have the secret key ${KEY}"

mkdir -p "${REPO_DIR}/conf"
# Rewritten every time: the settings live here, not in the repository folder
for suite in testing stable; do
  cat <<EOF
Origin: ThothNAS
Label: ThothNAS
Codename: ${suite}
Suite: ${suite}
Architectures: ${ARCHES}
Components: main
Description: ThothNAS ${suite} packages
SignWith: ${KEY}

EOF
done > "${REPO_DIR}/conf/distributions"
printf 'verbose\nbasedir %s\n' "${REPO_DIR}" > "${REPO_DIR}/conf/options"

# An architecture taken out of ARCHES: reprepro refuses to run until its
# databases are gone, and Release keeps listing it until it's exported again
if [ -d "${REPO_DIR}/db" ]; then
  vanished="$(reprepro -b "${REPO_DIR}" --delete clearvanished 2>&1)" || die "clearvanished failed: ${vanished}"
  if grep -q "Deleting vanished" <<< "${vanished}"; then
    echo "${vanished}"
    reprepro -b "${REPO_DIR}" export
  fi
fi
# reprepro leaves the Packages files of a removed architecture behind
for dir in "${REPO_DIR}"/dists/*/*/binary-*; do
  [ -d "${dir}" ] || continue
  arch="${dir##*/binary-}"
  [[ " ${ARCHES} " == *" ${arch} "* ]] || { rm -rf "${dir}"; echo "==> removed ${dir#"${REPO_DIR}/"}"; }
done

for deb in "${DEBS[@]}"; do
  [ -f "${deb}" ] || die "no such file: ${deb}"
  case "$(basename "${deb}")" in thothnas_*_all.deb|thothnas-*_all.deb) ;;
    *) die "${deb} doesn't look like a ThothNAS package" ;; esac
  # reprepro keeps one version per suite, so an older one added by mistake
  # would replace the newer one: refuse it
  name="$(dpkg-deb -f "${deb}" Package)"
  version="$(dpkg-deb -f "${deb}" Version)"
  current="$(reprepro -b "${REPO_DIR}" --list-format '${version}\n' list "${SUITE}" "${name}" 2>/dev/null | head -n 1 || true)"
  if [ -n "${current}" ] && dpkg --compare-versions "${version}" lt "${current}"; then
    die "${name} ${version} is older than ${current}, already in ${SUITE}"
  fi
  reprepro -b "${REPO_DIR}" includedeb "${SUITE}" "${deb}"
  # Its release notes where packaging/apt-changelogs.conf points apt:
  # changelogs/<component>/<first letter>/<source>/<source>_<version>_changelog
  # (apt leaves the epoch out of the version)
  notes="${REPO_DIR}/changelogs/main/${name:0:1}/${name}/${name}_${version#*:}_changelog"
  mkdir -p "$(dirname "${notes}")"
  if dpkg-deb --fsys-tarfile "${deb}" | tar -xO "./usr/share/doc/${name}/changelog.gz" 2>/dev/null | zcat > "${notes}.new" \
      && [ -s "${notes}.new" ]; then
    mv "${notes}.new" "${notes}"
  else
    rm -f "${notes}.new"
    echo "==> ${name} ${version} has no changelog; System > Updates won't show what's new in it"
  fi
  echo "==> ${name} ${version} is in ${SUITE}"
done

# The public key, sources file and install script next to the repository,
# so the install instructions never change (README's "Installing")
cp "${KEYRING}" "${REPO_DIR}/thothnas-archive-keyring.gpg"
gpg --armor --export "${KEY}" > "${REPO_DIR}/thothnas-archive-keyring.asc"
install -m 644 "${SRC_DIR}/packaging/thothnas.sources" "${REPO_DIR}/thothnas.sources"
install -m 644 "${SRC_DIR}/packaging/install.sh" "${REPO_DIR}/install.sh"
# The user guide as one file, from the checkout (rebuilt by
# docs/user-guide/tools/update-images.sh)
GUIDE_PDF="${SRC_DIR}/docs/user-guide/ThothNAS-User-Guide.pdf"
if [ -f "${GUIDE_PDF}" ]; then
  install -m 644 "${GUIDE_PDF}" "${REPO_DIR}/ThothNAS-User-Guide.pdf"
else
  echo "==> no ${GUIDE_PDF}; the web server keeps its old copy, if any"
fi
# The front page with its style, script and pictures, and the fingerprint of
# the key that signs
SITE_DIR="${SRC_DIR}/packaging/site"
for file in "${SITE_DIR}"/*; do
  [ "${file##*/}" = index.html ] || install -m 644 "${file}" "${REPO_DIR}/${file##*/}"
done
FPR="$(sed -E 's/(.{4})/\1 /g; s/ $//' <<< "${KEY}")"
sed "s/@FPR@/${FPR}/" "${SITE_DIR}/index.html" > "${REPO_DIR}/index.html.new"
grep -q "${FPR}" "${REPO_DIR}/index.html.new" || die "no @FPR@ marker in ${SITE_DIR}/index.html"
chmod 644 "${REPO_DIR}/index.html.new"
mv "${REPO_DIR}/index.html.new" "${REPO_DIR}/index.html"

if [ -n "${RSYNC_DEST}" ]; then
  # db/ and conf/ are reprepro's own; dists/, pool/, the key, the install
  # script, the guide's PDF and the front page are served
  SSH=(); [ -z "${RSYNC_PORT}" ] || SSH=(-e "ssh -p ${RSYNC_PORT}")
  rsync -rlptv "${SSH[@]}" --delete --exclude /db/ --exclude /conf/ "${REPO_DIR}/" "${RSYNC_DEST}"
  echo "==> copied to ${RSYNC_DEST}"
else
  echo "==> not copied anywhere; add --rsync <destination> (or set THOTHNAS_REPO_RSYNC)"
fi
