# ThothNAS

A web interface for running a home NAS on plain Debian or Ubuntu. Install the
package, open the page in a browser, and set up disks, shares, backups, virtual
machines and containers without the command line.

ThothNAS works on the system you already have. It doesn't replace the OS or
take it over: it writes the usual configuration files (`/etc/fstab`,
`/etc/exports`, `smb.conf`...) and changes only the parts it marks as its own.

**Website:** [thothnas.org](https://thothnas.org) ·
**Source code:** [github.com/thothnas/thothnas](https://github.com/thothnas/thothnas)

## What it does

The base install is small. Everything else is an optional **feature** you install
from the Features page when you want it, and can uninstall again later.

| Area | What you get |
|---|---|
| **Storage** | Disks and filesystems (ext4, XFS, btrfs: format, mount, check, grow, SMART), btrfs (raid1, subvolumes, scheduled snapshots, scrub, balance, send to another disk or machine), ZFS (pools, datasets, encryption, scheduled snapshots, scrubs, replication), snapshots shown in Windows as Previous Versions, software RAID, LVM, bcachefs, MergerFS pools, SnapRAID parity, LUKS encryption with unlock at boot (key file, Tang or TPM2), and mounts of remote shares and cloud storage |
| **Sharing** | Samba (Windows, macOS and Time Machine), NFS, SFTP with each user jailed to their folders, DLNA for TVs, TFTP, an APT mirror for the other Linux machines, iSCSI, NVMe over TCP, and download links for people without a login |
| **Backup** | BorgBackup, restic (and a restic server for other machines), rsnapshot, rsync jobs to other drives and machines (and an rsync server they can copy to), Timeshift, a backup of the system disk itself, and a backup of ThothNAS's own configuration (see below) |
| **Virtualization** | KVM virtual machines and LXC containers with a VNC/SPICE console in the browser, Firecracker microVMs, and Docker Compose stacks |
| **Services** | WireGuard VPN with QR codes for phones (or the NAS connecting out to a VPN provider, with a kill switch), a firewall where you pick who can reach each service (the local network, anyone, or set addresses), fail2ban, ClamAV virus scans, a UPS that shuts the NAS down in time, network speed tests, scheduled scripts |
| **System** | A dashboard with graphs, network settings (interfaces, bridges for VMs, bonds and VLANs, applied with an automatic undo, plus host name, DNS and time), a file browser, a duplicate file finder, a clean-up that shows what fills a filesystem and removes what isn't needed, temperatures, every service with its logs, a page that collects errors, updates (with a clean-up of packages nothing needs and of the system journal), users and groups, and a terminal |
| **Notifications** | By email, ntfy, Gotify, Telegram, Discord, Slack, Pushover or webhook, each kind right away, in a daily or weekly summary, or off: failing disks (SMART), RAID, ZFS and btrfs problems, filesystems filling up, hot sensors, power cuts, failed services, jobs and backups, updates and banned addresses |

## Requirements

- **Debian 13** (trixie) or newer, or **Ubuntu 26.04** or newer. It's tested on
  amd64. Older releases aren't supported: installing a feature on one is refused.
  **DietPi** on Debian 13 or newer works too (see the user guide's
  [Installing on DietPi](docs/user-guide/01-getting-started.md#installing-on-dietpi)).
- A system disk, plus whatever data disks you want to manage.
- bcachefs is available on Debian only.

### Hardware

ThothNAS itself is light: a small web server, a database file and a once-a-minute
sampler for the dashboard graphs. What you turn on decides what the machine needs.

| | Minimum | Recommended |
|---|---|---|
| CPU | any 64-bit x86 (amd64) | 2 or more cores |
| Memory | 1 GB | 2 GB for file sharing and backups, 4 GB with ZFS, antivirus or a few containers, 8 GB or more with virtual machines |
| System disk | 8 GB | 16–32 GB, preferably an SSD, separate from the data disks |

Some features need more:

- **Antivirus (ClamAV)** keeps its virus signatures in memory: about 1–1.5 GB
  while it runs.
- **ZFS** wants 2 GB of memory or more, and uses spare memory as a cache. On
  Debian its module is built when you install it, which takes a few minutes.
- **Virtual machines, LXC containers and microVMs** need CPU virtualization
  (Intel VT-x or AMD-V) turned on in the BIOS, plus memory and disk for each
  guest.
- **Docker Compose** needs whatever its containers need. Images can get large,
  so put Docker's data on a data disk (Compose › Settings).
- **SnapRAID** needs a parity disk at least as large as the largest data disk.
- **Samba, NFS, rsync and the other sharing services** need little; the CPU only
  matters at 10 Gb/s or with Samba encryption.

64-bit ARM (arm64) machines may work but aren't tested, and the Proxmox kernel
option is for amd64 only.

32-bit ARM (armhf) boards, such as the Helios4, ODROID-HC1/XU4 and Raspberry Pi 2,
are for file sharing and backups: virtual machines, ZFS, bcachefs and Docker aren't
offered on them. Changes are lightly tested on a Raspberry Pi 2.

64-bit RISC-V (riscv64) boards work too2. Docker comes from the distribution there
and many app images aren't built for RISC-V yet. Virtual machines need a processor
with the H (hypervisor) extension, which most current boards lack.  Changes are
lightly tested on a VisionFive 2.

## Installing

ThothNAS comes from its own apt repository, so later versions show up in
System › Updates. On the NAS, as the account you'll run it with:

```sh
curl -fsSL https://thothnas.org/install.sh | sudo bash
```

The script checks the release, adds the repository and its signing key,
installs the `thothnas` package and adds you to the `thothnas` group. Only
members of that group can log in (any normal account with a password works;
root can't log in). `--no-admin` leaves the group alone; `--suite stable`
follows stable releases instead of test builds (pass options as
`sudo bash -s -- --no-admin`). Without `sudo`, run it from `su -` and add
yourself to the group afterwards: `usermod -aG thothnas yourname`.

To do the same by hand:

```sh
sudo curl -fsSLo /usr/share/keyrings/thothnas-archive-keyring.gpg \
  https://thothnas.org/thothnas-archive-keyring.gpg
sudo curl -fsSLo /etc/apt/sources.list.d/thothnas.sources \
  https://thothnas.org/thothnas.sources
sudo apt update
sudo apt install thothnas
sudo usermod -aG thothnas yourname
```

To install a package built from this repository instead:

```sh
./build-deb.sh 1.0.0
sudo apt install ./dist/thothnas_1.0.0_all.deb
```

Then open `http://<the NAS's address>:5000` (the NAS's console shows the
address above its login prompt) and log in with that account's
password. Settings › Server changes the port, turns on HTTPS with your own
certificate, and picks which group may log in. If a change there locks you out,
it's undone by itself after two minutes.

To see what it's doing: `journalctl -u thothnas -f`.

### When you can't get in

`sudo tn-firstaid` on the NAS's console or over SSH shows what's wrong and
fixes the usual causes: the web interface on an interface or port you can't
reach, nobody allowed to log in, an address fail2ban blocked, a network
without an address, half-finished package installs or a damaged database.
`sudo tn-firstaid status` only reports; `tn-firstaid --help` lists the rest.

### Uninstalling

`sudo apt remove thothnas` stops the interface and keeps its settings.

- **Keep running:** shares, mounts and services, as they were configured.
- **Stop:** ThothNAS's scheduled jobs (backups, scrubs, scripts) and share links.
- **Removes the settings too:** `sudo apt purge thothnas` also deletes the
  settings and the `thothnas` group.
- **Features you installed** are separate packages named
  `thothnas-feature-<name>`, and stay until you remove them.

## User guide

[docs/user-guide](docs/user-guide/README.md) walks through every page, with
screenshots, for a home NAS owner who doesn't know Linux. It's also a PDF:
[ThothNAS-User-Guide.pdf](https://thothnas.org/ThothNAS-User-Guide.pdf).

## Configuration backup

Settings › Configuration backup saves ThothNAS's whole setup in one small
encrypted file:

- the shares, mounts, schedules and jobs;
- users and groups with their passwords;
- which features are installed;
- key files and VM definitions.

It doesn't hold any data. Make one by hand, or on a schedule to a folder on a
data disk.

If the system disk dies, install the OS and ThothNAS on a new one, keep the data
disks connected, and upload the file. ThothNAS then:

- reinstalls the features;
- creates the users again;
- brings RAID, LVM, ZFS and encrypted disks back up and mounts them;
- rewrites every share and service as it was.

It shows what it will do before it starts. The details are in
[docs/developer/06-config-backup.md](docs/developer/06-config-backup.md).

## Development

ThothNAS is Flask with SQLite, Ansible playbooks for package and service changes,
and plain JavaScript with no build step. It runs as root from `/opt/thothnas`.

- [AGENTS.md](AGENTS.md): the layout, conventions and testing, in short.
- [docs/developer/](docs/developer/README.md): the developer handbook: how
  ThothNAS is built, adding a section step by step, the page, testing and
  packaging.
- [docs/user-guide/](docs/user-guide/README.md): the user guide, also shown in
  the web interface (User Guide in the sidebar, and the help button on every page).

There are four kinds of test:

- `tests/run-unit.sh` runs the unit tests, without root or a VM.
  `tests/run-unit.sh nfs proxy` runs only those sections.
- `tests/test_thothnas.py` tests a running instance over HTTP, in tiers from
  read-only to real system changes.
- `sudo tests/vm/run.sh` builds the package and runs the whole suite on a
  throwaway Debian VM with spare disks, never touching the host. It needs KVM.
  - `--ubuntu` tests on Ubuntu 26.04 instead.
  - `-- --tier disposable -k samba --features auto` runs one section and installs
    only what its tests need.
  - `--reinstall-test` backs up a setup, replaces the system disk and restores it.
  - [tests/vm/README.md](tests/vm/README.md) has every option, with examples.
- `sudo tests/hw/run.sh` runs the same suite on a real machine kept for testing,
  from a checkout on that machine. It wipes only the spare disks you list and adds
  tests a VM can't do, such as SMART and sensors.
  [tests/hw/README.md](tests/hw/README.md) has the setup, with notes for the Helios64.

## How ThothNAS is written

ThothNAS was started by Aaron Murray, who has supported openmediavault and written
plugins for it for more than 15 years. Much of the code began as those plugins and was
ported here, with some help from AI. Features since then are written by people
and AI together, and AI writes most of the HTML and JavaScript under close direction.

AI is a tool here, like a linter, and the code is judged by whether it works:

- **Review:** a person reads every line AI writes before it goes in, and is
  responsible for it.
- **Automated tests:** these are written by AI. They are there to catch
  regressions, not to replace testing by hand.
- **Security:** AI is also used to look for vulnerabilities in the code, alongside
  ordinary scanners such as Semgrep, Bandit and Trivy
  ([tests/security](tests/security/README.md)). A person decides what to do about
  each finding.
- **Testing by hand:** changes are tried on several systems, real and virtual, and
  the latest code runs on the developer's own machines.
- **Translations:** these are written by AI too, so corrections from native speakers
  are welcome.

The public history starts with one large commit because it was started over when
the project moved to GitHub, after 304 local commits.

## License

GPL-3.0-only. Copyright (c) 2026-2027 Aaron Murray. See [LICENSE](LICENSE).

`vendor/nvmet` is the nvmet library from nvmetcli, under the Apache License 2.0
(see [vendor/nvmet/README](vendor/nvmet/README)).
