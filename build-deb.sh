#!/bin/bash
# Build a ThothNAS .deb package
#
# Usage: build-deb.sh [--no-repo] [version]
#   The version defaults to the newest entry in packaging/debian/changelog,
#   and a release must match it, so none goes out without its notes.
#   Release candidates are 1.0.1~rc1, ~rc2, ... (they sort above the old
#   1.0.0+testN builds and below 1.0.1); packaging/repo/publish.sh puts them
#   in the apt repository the package adds. --no-repo leaves that
#   repository out, for the VM and hardware tests. Candidate and --no-repo builds
#   may have any version and ship the newest entry under it.
# Output: dist/thothnas_<version>_all.deb
set -e

REPO=1
if [ "$1" = "--no-repo" ]; then
    REPO=0
    shift
fi
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
CHANGELOG="$SRC_DIR/packaging/debian/changelog"
command -v dpkg-parsechangelog > /dev/null || {
    echo "build-deb.sh: dpkg-parsechangelog is missing (apt install dpkg-dev)" >&2
    exit 1
}
NEWEST="$(dpkg-parsechangelog -l "$CHANGELOG" -S Version)"
VERSION="${1:-$NEWEST}"
if ! [[ "$VERSION" =~ ^[0-9][A-Za-z0-9.+~-]*$ ]]; then
    echo "build-deb.sh: '$VERSION' isn't a package version" >&2
    exit 1
fi
if [ "$REPO" = 1 ] && [ "$VERSION" != "$NEWEST" ] && [[ "$VERSION" != *+test* ]] && [[ "$VERSION" != *~rc* ]]; then
    echo "build-deb.sh: the newest entry in packaging/debian/changelog is $NEWEST;" >&2
    echo "add one for $VERSION first (see 'Changelog' in docs/developer/09-packaging.md)" >&2
    exit 1
fi
KEYRING="$SRC_DIR/packaging/thothnas-archive-keyring.gpg"
if [ "$REPO" = 1 ] && [ ! -f "$KEYRING" ]; then
    echo "build-deb.sh: no $KEYRING (see 'Releases' in docs/developer/09-packaging.md)," >&2
    echo "or build with --no-repo for a package without ThothNAS's apt repository" >&2
    exit 1
fi
BUILD_DIR="$(mktemp -d)"
STAGE="$BUILD_DIR/thothnas"
OUT_DIR="$SRC_DIR/dist"
trap 'rm -rf "$BUILD_DIR"' EXIT

echo "==> Building thothnas $VERSION"

# Application
mkdir -p "$STAGE/opt/thothnas"
cp -r "$SRC_DIR"/{app.py,auth.py,config.py,db.py,i18n.py,ansible_runner.py,tasks.py,appearance.py,features.py,prefs.py,restore.py,scheduler.py,jobrunner.py,ansible,bin,modules,static,templates,vendor} \
    "$STAGE/opt/thothnas/"
# Translations, compiled (i18n.py); not the .po sources or the tool
mkdir -p "$STAGE/opt/thothnas/translations"
if compgen -G "$SRC_DIR/translations/*/LC_MESSAGES/*.po" > /dev/null; then
    command -v msgfmt > /dev/null || {
        echo "build-deb.sh: msgfmt is missing (apt install gettext)" >&2
        exit 1
    }
    python3 "$SRC_DIR/translations/tool.py" compile "$STAGE/opt/thothnas/translations"
fi
# The user guide, shown in the web UI (modules/guide.py); not its build tools
mkdir -p "$STAGE/opt/thothnas/docs/user-guide"
cp -r "$SRC_DIR"/docs/user-guide/{*.md,images} "$STAGE/opt/thothnas/docs/user-guide/"
find "$STAGE" -name __pycache__ -type d -prune -exec rm -rf {} +

# First aid on root's PATH, for when the web interface can't be reached
mkdir -p "$STAGE/usr/sbin"
ln -s /opt/thothnas/bin/tn-firstaid "$STAGE/usr/sbin/tn-firstaid"

# systemd unit
install -Dm644 "$SRC_DIR/thothnas.service" "$STAGE/usr/lib/systemd/system/thothnas.service"
install -Dm644 "$SRC_DIR/thothnas-share.service" "$STAGE/usr/lib/systemd/system/thothnas-share.service"

# apt-get waits for the package lock instead of failing while
# unattended-upgrades runs
install -Dm644 "$SRC_DIR/packaging/apt-lock-timeout.conf" "$STAGE/etc/apt/apt.conf.d/90thothnas-lock-timeout"

# Notes when apt-get update last ran, so System > Updates can list what's
# waiting without checking again
install -Dm644 "$SRC_DIR/packaging/apt-update-stamp.conf" "$STAGE/etc/apt/apt.conf.d/90thothnas-update-stamp"

# apt autoremove keeps what features installed as Recommends
install -Dm644 "$SRC_DIR/packaging/apt-recommends.conf" "$STAGE/etc/apt/apt.conf.d/98thothnas-recommends"

# needrestart doesn't restart ThothNAS from inside its own package installs
install -Dm644 "$SRC_DIR/packaging/needrestart.conf" "$STAGE/etc/needrestart/conf.d/thothnas.conf"

# A copy of the repository's key with the code, also in --no-repo builds: one
# replacing a build with the repository takes the key away but leaves the
# sources file, and the server puts the key back from here
# (repair_own_key in modules/aptrepos.py)
[ -f "$KEYRING" ] && install -Dm644 "$KEYRING" "$STAGE/opt/thothnas/thothnas-archive-keyring.gpg"

# ThothNAS's own apt repository, so its updates show up in System > Updates
if [ "$REPO" = 1 ]; then
    install -Dm644 "$KEYRING" "$STAGE/usr/share/keyrings/thothnas-archive-keyring.gpg"
    install -Dm644 "$SRC_DIR/packaging/thothnas.sources" "$STAGE/etc/apt/sources.list.d/thothnas.sources"
    # Where apt finds its release notes, for System > Updates
    install -Dm644 "$SRC_DIR/packaging/apt-changelogs.conf" "$STAGE/etc/apt/apt.conf.d/90thothnas-changelogs"
fi

# License
install -Dm644 "$SRC_DIR/packaging/debian/copyright" "$STAGE/usr/share/doc/thothnas/copyright"

# Changelog, where apt-listchanges and zless look. A test build carries the
# newest entry under its own version, so the two agree.
sed "1s/^thothnas ([^)]*)/thothnas ($VERSION)/" "$CHANGELOG" \
    | gzip -9n > "$STAGE/usr/share/doc/thothnas/changelog.gz"

# Control files
mkdir -p "$STAGE/DEBIAN"
sed "s/@VERSION@/$VERSION/" "$SRC_DIR/packaging/debian/control" > "$STAGE/DEBIAN/control"
echo "Installed-Size: $(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)" >> "$STAGE/DEBIAN/control"
if [ "$REPO" = 1 ]; then
    # A conffile, so removing or editing it sticks across upgrades
    echo /etc/apt/sources.list.d/thothnas.sources > "$STAGE/DEBIAN/conffiles"
fi
for script in postinst prerm postrm; do
    install -m755 "$SRC_DIR/packaging/debian/$script" "$STAGE/DEBIAN/$script"
done

# Normalize permissions
find "$STAGE" -path "$STAGE/DEBIAN" -prune -o -type d -exec chmod 755 {} +
find "$STAGE" -path "$STAGE/DEBIAN" -prune -o -type f -exec chmod 644 {} +
chmod 755 "$STAGE/opt/thothnas/app.py" "$STAGE/opt/thothnas/jobrunner.py" "$STAGE"/opt/thothnas/bin/*

mkdir -p "$OUT_DIR"
# xz -9 over the default -6: a little smaller, still only 65 MiB of memory to unpack
dpkg-deb --root-owner-group -Zxz -z9 --build "$STAGE" "$OUT_DIR/thothnas_${VERSION}_all.deb"
echo "==> Built $OUT_DIR/thothnas_${VERSION}_all.deb"

# Older builds pile up; anything newer than this one is kept
for old in "$OUT_DIR"/thothnas_*_all.deb; do
    [ -f "$old" ] || continue
    v="${old##*/thothnas_}"
    v="${v%_all.deb}"
    if dpkg --compare-versions "$v" lt "$VERSION"; then
        rm -f "$old"
        echo "==> Removed $old"
    fi
done
