# 9. Packaging

ThothNAS ships as one architecture-independent `.deb`:

```sh
./build-deb.sh                   # the newest version in packaging/debian/changelog
./build-deb.sh 1.2.3             # builds dist/thothnas_1.2.3_all.deb
./build-deb.sh --no-repo 1.2.3   # the same without ThothNAS's apt repository (tests)
```

Each build removes the `.deb`s in `dist/` older than the version it built.

## What goes in

`build-deb.sh` stages:

| From | To |
|---|---|
| A fixed list of top-level files and directories (`app.py`, ..., `modules`, `static`, `templates`, `bin`, `ansible`, `vendor`) | `/opt/thothnas/` |
| `docs/user-guide/*.md` and `images/` (not `tools/` or the PDF) | `/opt/thothnas/docs/user-guide/` |
| `thothnas.service`, `thothnas-share.service` | `/usr/lib/systemd/system/` |
| `packaging/apt-lock-timeout.conf` | `/etc/apt/apt.conf.d/`, so apt waits for the lock while unattended-upgrades runs |
| `packaging/apt-update-stamp.conf` | `/etc/apt/apt.conf.d/90thothnas-update-stamp`, which touches `/var/lib/thothnas/apt-update-stamp` after every successful `apt-get update`, so System › Updates knows how fresh the package lists are |
| `packaging/needrestart.conf` | `/etc/needrestart/conf.d/`, so needrestart doesn't restart ThothNAS from inside its own installs |
| `packaging/debian/changelog` and `copyright` | `/usr/share/doc/thothnas/` (the changelog gzipped) |
| A link to `bin/tn-firstaid` | `/usr/sbin/tn-firstaid` |
| `packaging/thothnas.sources` (a conffile) and `packaging/thothnas-archive-keyring.gpg` | `/etc/apt/sources.list.d/` and `/usr/share/keyrings/`, ThothNAS's own apt repository (not with `--no-repo`) |
| `packaging/apt-changelogs.conf` | `/etc/apt/apt.conf.d/90thothnas-changelogs`, where apt finds the release notes in that repository (not with `--no-repo`) |

New files inside the listed directories ship by themselves. A new top-level
file or directory needs adding to the `cp` line, or it works from a checkout
and is missing once installed. The developer handbook, the tests and the
guide's tools stay out of the package.

## Dependencies

`packaging/debian/control` lists only what the base install needs: Python
and its Flask, PAM, psutil, YAML, cryptography and Markdown packages,
`ansible-core`, cron and a few tools. Everything a section needs beyond that
is a `Feature`, installed on demand, never a dependency of the package.

`ansible-core` alone, not `ansible`: playbooks use only its built-in modules.

## Installing and upgrading

`postinst` creates the `thothnas` group (its members are administrators) and the
`thothnas-share` user (the share links server runs as it, without
privileges), runs `init_db()` and `sync_cron()`, then enables and restarts
the service. Schema changes therefore happen on upgrade, and `init_db()`
must work on every older database: new tables with `CREATE TABLE IF NOT
EXISTS`, new columns with `_add_column`.

Removing something that older versions installed belongs in `postinst` too
(see the WebDAV clean-up there), so an upgrade leaves no orphaned service.

An upgrade from System › Updates runs apt inside `thothnas.service`, so
restarting the service there would kill apt halfway. `postinst` sees that
from its cgroup and leaves the restart to a transient unit
(`thothnas-upgrade-restart`) that waits for apt's lock to be released.

## Releases

The package adds ThothNAS's apt repository
(`https://thothnas.org/`, suite `testing`), so new versions show up
in System › Updates. Release candidates are numbered `1.0.1~rc1`, `~rc2`, ...:
apt sorts them above the earlier test builds (`1.0.0+test1` to `+test56`) and
below `1.0.1`, the release they lead to. A `~` sorts before everything, even
the end of the version, which is why `1.0.0~rc1` (or `1.0.0+rc1`, since `r`
comes before `t`) would sort below the test builds and never be offered.

The repository is built here with reprepro by `packaging/repo/publish.sh`, in
`/srv/plugins/thothnas-repo` (`THOTHNAS_REPO_DIR`), and copied to the web
server with rsync. It's signed with a key of its own, whose public half is
`packaging/thothnas-archive-keyring.gpg`; `publish.sh` signs with that same
key, so the two can't drift apart. The key is kept in a gpg home of its own,
`~/.gnupg-thothnas` (`THOTHNAS_GNUPGHOME`), not the default `~/.gnupg`, so
other packages signed on this machine can't pick it up by mistake, and
`publish.sh` can't see any other key. Once, to make the key:

```sh
install -d -m 700 ~/.gnupg-thothnas
GNUPGHOME=~/.gnupg-thothnas gpg --quick-gen-key "ThothNAS archive <aaron@thothnas.org>" ed25519 sign 5y
GNUPGHOME=~/.gnupg-thothnas gpg --export > packaging/thothnas-archive-keyring.gpg
```

Back up `~/.gnupg-thothnas`: without it no new release can be signed, and
installed systems trust only this key.

Then each release: add its entry to the changelog (below), then

```sh
./build-deb.sh 1.0.1~rc2
packaging/repo/publish.sh --rsync <user@host:/path/thothnas/> [--port <ssh port>] dist/thothnas_1.0.1~rc2_all.deb
```

`THOTHNAS_REPO_RSYNC` and `THOTHNAS_REPO_PORT` save typing the destination
and port each time.

`publish.sh` refuses a version older than the one already in the suite
(reprepro keeps one per suite), and doesn't copy reprepro's `db/` and `conf/`.
It also puts the public key, `thothnas.sources` and `packaging/install.sh` at
the repository's root, which is what the install instructions point to
(`curl -fsSL https://thothnas.org/install.sh | sudo bash`), so they
stay the same from release to release. `install.sh` writes the same text as
`thothnas.sources` and installs with `--force-confold`, so the package's
conffile never stops the install with a question. A change to the repository's
address or to `thothnas.sources` belongs in `install.sh` too.
The user guide's PDF (`docs/user-guide/ThothNAS-User-Guide.pdf`) goes there
too, as `https://thothnas.org/ThothNAS-User-Guide.pdf`, so a
`publish.sh --rsync` after rebuilding it (`docs/user-guide/tools/update-images.sh`)
puts the new one on the web; no `.deb` is needed for that. It is not in the
package: the guide's PDF button links to that address.
The front page, `packaging/site/index.html`, goes there too as `index.html`,
with the rest of `packaging/site` (style, script, pictures) beside it, and
`publish.sh` puts the signing key's fingerprint in its `@FPR@` marker. It reads the newest version and its release
notes from the repository itself, so it needs no edit for a release.
`--suite stable` is there for when stable releases begin; moving installed
systems to it means changing `Suites:` in `thothnas.sources`.

## Install ISO

`./build-iso.sh` makes an amd64 install ISO from Debian's netinst
(`--os debian-13`, the default) or Ubuntu Server's ISO (`--os ubuntu-26.04`).
It downloads the newest point release, checks it against the published
`SHA256SUMS` (over HTTPS; the signature isn't checked), and caches it in
`dist/iso-cache`. `--iso FILE` starts from an ISO you already have instead.
The package is built from the checkout at the newest changelog version, or
given with `--deb`. The result is
`dist/thothnas-<version>-<release>-amd64.iso`. ISOs are only built locally;
`publish.sh` doesn't copy them anywhere.

The ISO is the distribution's own with a few files added or changed, and
`xorriso -boot_image any replay` writes it back with the original boot
records. The signed shim, GRUB and kernel are left alone (GRUB's
`grub.cfg` isn't signed), so it still boots with Secure Boot and from a USB
stick. What changes:

- `/thothnas/`: `thothnas.deb`, `VERSION`, `late.sh` and `firstboot.sh`,
  plus `preseed.cfg` on Debian.
- On Ubuntu, `/autoinstall.yaml` (`packaging/iso/autoinstall.yaml`), the
  place the installer looks for its answers.
- The boot menus get an "Install ThothNAS" entry, the default after 10
  seconds: GRUB's `boot/grub/grub.cfg` (UEFI, and BIOS on Ubuntu), and on
  Debian isolinux's `menu.cfg` (BIOS). The original entries stay, but
  isolinux's speech synthesis entry (`spkgtk.cfg`) loses its own 30 second
  timeout, which would otherwise start it instead.
- `md5sum.txt` gets the new files' checksums, for the installers' media
  check.

The answers (`packaging/iso/preseed.cfg`, `autoinstall.yaml`) leave the
language, keyboard, account and, above all, the disk to the user, as a NAS
has data disks that a wrong guess would wipe. Debian's installer creates no
root password, so the account gets sudo. At the end of setup, `late.sh` runs
from the installer with the new system at `/target`:

1. It installs `thothnas.deb` there, with its dependencies from the
   distribution's mirror.
2. It adds the accounts in `login.defs`' range (on a fresh system, the one
   made during setup) to `thothnas`.

Whatever it can't do then is left to `thothnas-iso-firstboot.service`, which
retries every minute and removes itself when done. That covers no network
during setup, and Ubuntu, where cloud-init only creates the account at first
boot. Both scripts log to `/var/log/thothnas-iso.log`. `late.sh` never
fails the install. When the ISO has a `/thothnas/local.sh`, `late.sh` runs it
last with the same helpers (`run`, `out`); the ISO test uses it.

`tests/vm/test-iso.sh --iso FILE` installs from the ISO in a VM and checks
the result (see `tests/vm/README.md`, "The ISO test"). A change to the
answers, the boot entries or `late.sh` needs a run of it on both Debian and
Ubuntu. The test finds the ThothNAS boot entries by their "ThothNAS" menu
title and the `preseed.cfg` / `autoinstall` arguments, and it replaces
top-level settings in `autoinstall.yaml` line by line, so keep each of those
on one line.

## Changelog

`packaging/debian/changelog` holds the release notes, newest first, in
Debian's format. They're written for a home NAS owner, like the user guide:
what changed for them, not commit subjects. The package ships it as
`/usr/share/doc/thothnas/changelog.gz`, so `apt-listchanges` shows the new
entries before an upgrade and `zless` reads it on the NAS.

A new release starts with an entry at the top (`dch -v 1.0.1` from
`devscripts` writes the header and the signature line, or copy the last
one and change the version and date; `date -R` gives the date):

```
thothnas (1.0.1) stable; urgency=medium

  * Notifications can go to Matrix.
  * Fixed: the dashboard graphs were blank after a restart.

 -- Aaron Murray <aaron@thothnas.org>  Fri, 06 Nov 2026 15:00:00 +0000
```

The entries must be indented two spaces and the signature line one, with two
spaces between the address and the date; `dpkg-parsechangelog -l
packaging/debian/changelog` complains when one isn't.

### What's new, before an upgrade

System › Updates shows the notes of a pending update (a **What's new**
button on each package, and a card above the list for ThothNAS itself). It
asks `apt-get changelog <package>=<version>` and keeps the entries newer than
the installed version (`changes_since` in `modules/updates.py`). apt knows
where Debian's and Ubuntu's notes are; for ThothNAS's,
`packaging/apt-changelogs.conf` points the repository's origin (`ThothNAS`)
at `changelogs/` in it, and `publish.sh` copies each package's changelog
there as `changelogs/main/t/thothnas/thothnas_<version>_changelog`. So
`apt-get changelog thothnas` works on a NAS too.

### Versions

`build-deb.sh` with no version builds the newest entry's version, and
refuses a release whose version isn't that entry's, so none ships without
its notes. Candidate (`~rcN`), old test (`+testN`) and `--no-repo` builds may have any
version: they ship the newest entry relabeled with their own, which is how
the notes for the coming release reach the testers. Building needs
`dpkg-parsechangelog` (`dpkg-dev`).

## Supported releases

Debian 13 and later, and Ubuntu 26.04 and later. Feature installs refuse
older releases; there are no workarounds for them. `tests/vm/run.sh` tests
Debian 13 by default, Ubuntu 26.04 with `--ubuntu` and DietPi with
`--os dietpi`.

DietPi is Debian with its own tools and settings on top. Its
`/etc/os-release` is Debian's, so it passes the same checks; `svc.dietpi()`
tells it apart by `/boot/dietpi/.version`. What ThothNAS does about its
settings:

- DietPi turns off apt's Recommends (`/etc/apt/apt.conf.d/97dietpi`) and
  lets autoremove take them. Feature installs ask for `--install-recommends`
  or `--no-install-recommends` explicitly, and the package's
  `98thothnas-recommends` sets `APT::AutoRemove::RecommendsImportant` back,
  or the install's own clean-up step (and DietPi's autopurge) would remove
  what a feature just pulled in.
- Its default SSH server is Dropbear on port 22, so the `ssh` feature is
  unavailable while Dropbear is installed (openssh-server's install would
  fail to start sshd).
- DietPi-RAMlog mounts a 50 MB tmpfs on `/var/log` and empties it hourly; the
  write cache refuses to run over it.
- The chrony feature sets `CONFIG_NTP_MODE=0` in `/boot/dietpi.txt`, so
  DietPi stops restarting the `systemd-timesyncd` that chrony replaced.
- `install.sh` makes the `dietpi` user the administrator when run as root.

## tn-firstaid

`bin/tn-firstaid` is the console repair tool for when the web interface
can't be reached or logged in to: it shows what's wrong, makes the web
interface reachable again (every interface, port 5000, HTTP), lets a user log
in, fixes a network connection (`network`: DHCP or a fixed address, through
`network.apply_interfaces` and its rollback when ThothNAS manages the network,
moving a missing card's settings to its replacement; otherwise with `ip` until
restart, or by taking the network over), undoes a network change waiting to be kept,
turns the firewall off, unbans an address, takes away other systems' access
and repairs packages, the database and schedules. It imports the
app's own code, so when the server settings, network or login rules change,
change it too.
