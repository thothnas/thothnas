# Testing on a throwaway VM: `tests/vm/run.sh`

`run.sh` tests ThothNAS the way a user gets it: it builds the `.deb` from your
checkout, installs it on a freshly booted Debian 13 (or, with `--os`, another
Debian or Ubuntu release) VM with
blank spare disks, and runs the end-to-end tests (`tests/test_thothnas.py`)
against it over HTTP. The tests may format disks, install every feature,
create users and change system files, because the VM is thrown away afterwards.

Nothing on your machine is touched except the files in `tests/vm/.artifacts/`.

For what a VM can't test (SMART, real disk and sensor drivers, a second network
port, ARM64), the same tests run on a real machine with
[`tests/hw/run.sh`](../hw/README.md).

- [Quick start](#quick-start)
- [What a run does](#what-a-run-does)
- [Requirements](#requirements)
- [Running on another machine](#running-on-another-machine)
- [Options](#options)
- [Releases](#releases)
- [Test arguments (after `--`)](#test-arguments-after---)
- [Examples](#examples)
- [Reading the output](#reading-the-output)
- [When a test fails](#when-a-test-fails)
- [The artifacts folder and disk space](#the-artifacts-folder-and-disk-space)
- [The install script test](#the-install-script-test)
- [The ISO test](#the-iso-test)
- [The reinstall test](#the-reinstall-test)
- [Writing tests that use the VM](#writing-tests-that-use-the-vm)
- [Troubleshooting](#troubleshooting)
- [Working on run.sh itself](#working-on-runsh-itself)

## Quick start

```sh
sudo tests/vm/run.sh                                                    # everything, ~50 minutes
sudo tests/vm/run.sh -- --tier disposable -k samba --features auto      # one section, a few minutes
sudo tests/vm/run.sh --ubuntu                                           # everything, on Ubuntu 26.04
sudo tests/vm/run.sh --os debian-sid                                    # everything, on Debian unstable
sudo tests/vm/run.sh --help                                             # the short version of this page
```

Everything before `--` is for `run.sh`; everything after it goes to
`test_thothnas.py`.

## What a run does

1. **Cleans up after earlier runs.** It deletes the disks of runs whose VM is no
   longer running and keeps the logs of the last 5 runs. Then it checks there is
   enough free space (see [disk space](#the-artifacts-folder-and-disk-space)).
2. **Downloads the cloud image** the first time: Debian 13 generic, or the
   release `--os` picks (see [Releases](#releases)). The image is cached.
3. **Builds the package** from your checkout as version `0.0.0~vmtest<time>`, so
   uncommitted changes are tested too.
4. **Prepares an image** once, then caches it. This is the cloud image with the
   package's dependencies installed and a `tester` user (password `thothtest`,
   member of `thothnas` and `sudo`, plus an SSH key). It is rebuilt by itself
   when any of these change:
   - the `Depends:` line in `packaging/debian/control`;
   - the image, or a new download of it (`--reprepare`);
   - `--backports-kernel`;
   - the SSH key;
   - `PREP_VERSION` in `run.sh`.

   This step takes a few minutes and prints
   `==> preparing image prepared-<hash>.qcow2 (one-off ...)`.
5. **Boots a throwaway VM:** a copy-on-write overlay of the prepared image, plus
   8 blank 8 GB spare disks with serials `tn-disk1`..`tn-disk8`, which show up as
   `/dev/disk/by-id/virtio-tn-disk1`... Only SSH and the web UI are reachable,
   both on random ports on `127.0.0.1`. The VM gets internet through QEMU's
   user-mode NAT. A second network card (MAC `52:54:00:7e:57:01`) sits on an
   isolated network of its own: the Network tests build bridges, bonds and
   VLANs on it without touching the card the tests talk over. When `swtpm` is
   installed, the VM also has a software TPM 2.0 (`/dev/tpmrm0`), its state in
   the run's folder (`tpm/`, with `swtpm.log`).
6. **With `--upgrade`, upgrades the VM** (`apt-get update` and
   `apt-get dist-upgrade`), then reboots it if that installed a newer kernel or
   Ubuntu asks for a reboot.
7. **Installs the package** over SSH, as a user would (`apt-get install ./thothnas.deb`).
8. **Runs the tests** from your machine against the VM's web UI, at
   `--tier disposable` unless you pass other test arguments.
9. **When they finish:**
   - **All passed:** the VM is stopped and the run folder deleted.
   - **Something failed:** the server's journal is saved and the VM is left
     running for you to look at, until you press Ctrl-C. Then its disks are
     deleted, but the logs stay.
   - **`--keep`:** the VM stays up whatever happened, and its disks are kept.

The exit status is the test script's: 0 when nothing failed.

## Requirements

- **KVM.** `/dev/kvm` must be readable and writable: run with `sudo`, or add
  yourself to the `kvm` group and log in again. `--tcg` works without KVM, but
  is about six times slower.
- **Tools:** `qemu-system-x86_64` (or `qemu-system-aarch64` and
  `qemu-efi-aarch64` for an arm64 VM), `qemu-img`, `ssh`, `ssh-keygen`, `scp`,
  `dpkg-deb`, `python3` with `python3-requests`, `wget` or `curl`, and one of
  `cloud-localds` (cloud-image-utils), `genisoimage` or `xorriso`.
- **swtpm** (optional) gives the VM a software TPM 2.0, so the tests of
  unlocking at boot with the TPM2 (ZFS datasets, encrypted disks) run. Without
  it the VM has no TPM, and those tests check only that TPM2 is refused.
- **Disk space:** about 25 GB free where the artifacts live (see below).
- **Memory:** the VM takes 8 GB by default, which building the bcachefs kernel
  module needs; `--mem` gives it less (or more).
- **Internet:** the VM installs packages, and some tests download Docker images,
  a microVM image and the compose example list.

Pick either `sudo` or the `kvm` group and stick to it: the files in
`.artifacts` belong to whoever made them, and a run as the other user can't
replace them. Every example here uses `sudo`.

## arm64 hosts

On an arm64 machine (an RK3588 board, say) the VM is arm64 too: the script uses
`qemu-system-aarch64`, the arm64 cloud images and the `virt` machine, which
boots through UEFI, so install `qemu-efi-aarch64` first. Its images and
prepared image are cached apart from the amd64 ones.

Chips that mix fast and slow cores (big.LITTLE, like the RK3588's A76 and A55)
can't move a KVM guest between the two kinds, so the script runs QEMU on the
fastest cores only (`taskset`) and caps `--cpus` at their number, 4 on an
RK3588. The run prints a line when it does.

Some tests behave differently on arm64. The kernel page tests skip (that page
is amd64 only), and so do the microVM tests: they need `/dev/kvm` in the VM,
which takes nested virtualization, and most arm64 chips don't have it.

## Running on another machine

`--remote [USER@]HOST` runs the VM on a faster machine while you keep working
on this one:

```sh
tests/vm/run.sh --remote user@fastbox -- --tier disposable -k nfs --features auto
```

1. The `.deb` is built here.
2. This checkout (without `.git`, `dist` or the artifacts folders) and the
   package are copied with `rsync` to `~/thothnas-vmtest` on the remote
   (`THOTHNAS_VM_REMOTE_DIR` picks another folder there).
3. `run.sh` runs there with the same options, its output in your terminal.
   It downloads the cloud image and caches the prepared image there, in
   `~/thothnas-vmtest/artifacts`. If that user can't use `/dev/kvm`, it runs
   with `sudo`, which may ask for the remote password.
4. The VM's web UI and SSH ports are forwarded here under the same numbers, so
   the `VM left running: web http://127.0.0.1:...` address works in your
   browser on this machine. The VM's SSH key stays on the remote (in
   `~/thothnas-vmtest/artifacts/id_ed25519`), so log in to the VM from there.
5. Afterwards, a failed or `--keep` run's logs are copied back to
   `tests/vm/.artifacts/remote-HOST-run.XXXXXX/` (the disks stay on the
   remote).

Ctrl-C works as it does locally: it stops the VM and the remote `run.sh`
cleans up. Set `THOTHNAS_VM_REMOTE=user@fastbox` to make every run remote;
`--local` then runs one here.

Run it as yourself, not with `sudo`, so `ssh` uses your keys. Set up key login
to the remote first (`ssh-copy-id`), or you'll type the password once per run.

**What the remote needs:** `rsync` and the [requirements](#requirements)
above, except `dpkg-deb`. A ThothNAS server with the KVM feature already has
QEMU. On Debian, the rest is usually:

```sh
sudo apt install rsync python3-requests cloud-image-utils swtpm
```

The VM has the remote's architecture. From an arm64 board to an x86 machine,
remote runs test amd64, a different system from local runs.

## Options

| Option | What it does |
|---|---|
| `--os OS` | The release to test on (default `debian-13`), such as `debian-14`, `debian-sid` or `ubuntu-26.04`. Each release's images are cached separately. See [Releases](#releases). |
| `--ubuntu` | The same as `--os ubuntu-26.04`. |
| `--dietpi` | The same as `--os dietpi`. |
| `--reinstall-test` | The configuration backup test across a reinstall. Test arguments are ignored. See [below](#the-reinstall-test). |
| `--keep` | Leave the VM running after the tests, even when they all pass, and keep its disks in the run folder. Ctrl-C stops it. |
| `--reprepare` | Download the cloud image again and rebuild the prepared image, for a newer cloud image and fresher packages. Other prepared images built on the old download (such as the `--backports-kernel` one) are deleted, and rebuilt when next used. |
| `--upgrade` | Bring the VM up to date (`apt-get update`, `apt-get dist-upgrade`) before installing the package, and reboot it into a newer kernel if that installed one. Every run, so it adds a minute or more (more on sid); the prepared image isn't changed. |
| `--backports-kernel` | Boot the newest kernel from the release's backports (`trixie-backports` on Debian 13) instead of Debian's stock one. bcachefs needs 6.16 or newer. Released Debian versions only, and cached separately. |
| `--mem MB` | VM memory (default 8192). |
| `--cpus N` | VM CPUs (default 2). |
| `--disks N` | Number of spare disks (default 8). The RAID, LVM and SnapRAID tests need 2 or 3, most ZFS tests 1 to 4. The ZFS raidz test and the 8-disk bcachefs test (failure domains, erasure coding) need 8 and are skipped with fewer. |
| `--disk-size SIZE` | Size of each spare disk, as `qemu-img` reads it (default `8G`). They are sparse, so only what's written takes space. |
| `--no-tpm` | No software TPM in the VM, even when swtpm is installed, as on most NAS boxes. |
| `--tcg` | Software emulation instead of KVM, for checking the harness on a machine without KVM. Timeouts are multiplied by 6. |
| `--arch amd64\|arm64` | The VM's architecture. The default is the host's, run with KVM; the other one is emulated (as `--tcg`). See [arm64 hosts](#arm64-hosts). |
| `--remote [USER@]HOST` | Run everything on another machine over SSH. See [Running on another machine](#running-on-another-machine). |
| `--local` | Run here even when `THOTHNAS_VM_REMOTE` is set. |
| `--deb FILE` | Test this package instead of building one from the checkout. |
| `-h`, `--help` | Short usage. |
| `-- ARGS...` | Everything after `--` goes to `test_thothnas.py`. Default: `--tier disposable`. |

| Environment variable | What it does |
|---|---|
| `THOTHNAS_VM_ARTIFACTS=DIR` | Put the cache and run folders in `DIR` instead of `tests/vm/.artifacts`, for example on a bigger disk. |
| `THOTHNAS_VM_MIN_FREE_GB=N` | Refuse to start with less than `N` GB free (default 25). Lower it for small focused runs. With `--remote`, it is passed on to the remote. |
| `THOTHNAS_VM_REMOTE=[USER@]HOST` | Like `--remote`, for every run. |
| `THOTHNAS_VM_REMOTE_DIR=DIR` | The folder on the remote, relative to its home (default `thothnas-vmtest`). |

`sudo` drops most environment variables, so pass them after `sudo`:
`sudo THOTHNAS_VM_ARTIFACTS=/data/vmtests tests/vm/run.sh`.

## Releases

`--os` takes `debian-` or `ubuntu-` and the release's number or name:
`debian-13` or `debian-trixie`, `debian-14` or `debian-forky`, `debian-sid` (or
`debian-unstable`), `ubuntu-26.04` or `ubuntu-resolute`, `ubuntu-26.10`... On its
own, `debian` is Debian 13 and `ubuntu` is Ubuntu 26.04. `dietpi` is DietPi on
Debian 13, and `dietpi-14` (or `dietpi-forky`) DietPi on Debian 14.

Debian 13 and Ubuntu 26.04 are the oldest it takes. ThothNAS supports released
Debian versions and Ubuntu LTS releases only, but newer ones can be tested
before they are: the run then says the release isn't supported.

- **Debian**: a released version's image comes from
  `cloud.debian.org/images/cloud/<name>/latest/`. Until a version is out (and
  always for sid) the daily image is used instead, from `.../<name>/daily/latest/`.
  Once the release image appears, the next run switches to it.
- **Ubuntu**: `cloud-images.ubuntu.com/<name>/current/`, which is the daily
  image for a release not out yet.
- **DietPi**: its generic VM image from `dietpi.com/downloads/images/`
  (`DietPi_VM-x86_64-<Name>.qcow2`, or `DietPi_VM-UEFI-ARMv8-<Name>.qcow2` on
  arm64). DietPi has no cloud-init, so the prepare step writes its first-boot
  settings (`/boot/dietpi.txt`: an automated setup, OpenSSH rather than
  Dropbear, a fixed address on QEMU's network) and a script that does the rest
  (`/boot/Automation_Custom_Script.sh`) into the image with `debugfs`. That
  needs `debugfs` (e2fsprogs) and `sfdisk` (fdisk), and no root. DietPi's own
  settings stay as they come, so `/var/log` is in memory (DietPi-RAMlog) and
  apt installs no Recommends, as on a real DietPi. The first boot runs
  DietPi's own setup and updates, so preparing takes longer than for the
  cloud images. If it fails, DietPi's log is
  `/var/lib/dietpi/logs/dietpi-firstrun-setup.log` in the VM.

`run.sh` knows the release names up to Debian 15 and Ubuntu 26.10. For newer
ones it reads `/usr/share/distro-info/` (the `distro-info-data` package) when
installed. A newer Ubuntu can also be given by name, as
`--os ubuntu-<name>`, without it.

```sh
# Debian testing (forky, daily image until it is released)
sudo tests/vm/run.sh --os debian-14

# Debian unstable, one section
sudo tests/vm/run.sh --os debian-sid -- --tier disposable -k samba --features auto

# Ubuntu's interim release
sudo tests/vm/run.sh --os ubuntu-26.10

# DietPi (on Debian 13)
sudo tests/vm/run.sh --os dietpi -- --tier disposable -k samba --features auto
```

## Test arguments (after `--`)

These are `test_thothnas.py`'s own options. `python3 tests/test_thothnas.py --help`
lists them all; these are the ones that matter on the VM.

| Argument | What it does |
|---|---|
| `--tier read\|crud\|system\|disposable` | The highest tier to run; each includes the ones before it. On the VM you nearly always want `disposable`, the only tier that installs features and uses the spare disks. If you give any test arguments, give `--tier disposable` too: the script's own default is `crud`. |
| `-k TEXT` | Only tests whose section, description or function name contains `TEXT` (case matters). Repeat it for more, or separate with commas: `-k nfs -k samba` or `-k nfs,samba`. |
| `--features IDS\|auto\|none` | Which features to install at the start and uninstall at the end. `auto` picks the ones the selected tests need, `none` installs nothing, `samba,nfs` names them. Without it, all 31 are installed, which takes about 25 minutes. |
| `--no-uninstall` | Leave the features installed at the end. Useful with `--keep`. |
| `-x`, `--exitfirst` | Stop at the first failure. |
| `-v`, `--verbose` | Print each request and step as it happens. |
| `--list` | List the tests (tier, section, description) and exit. |
| `--no-coverage` | Skip the route coverage report at the end (it's skipped anyway with `-k`). |

The sections, as `--list` shows them:

```
auth  pages  i18n  system  configbackup  reinstall  services  errors  tasks  db
filebrowser  scripts  borgbackup  mergerfs  snapraid  remotemount  restic
rsnapshot  sysbackup  tempmon  files  sharing  storage  clamav  luks  wireguard
nfs  filesystems  btrfs  bcachefs  zfs  users  terminal  updates  kernel  features  compose  kvm
microvm  filetools
```

A few hold more than their name suggests:
- **`sharing`:** Samba, SFTP, DLNA, TFTP, iSCSI, NVMe over TCP and share links.
- **`storage`:** RAID and LVM.
- **`system`:** the dashboard, its graphs and the UPS.

`-k` also matches descriptions and function names, so `-k Samba`, `-k iSCSI` or
`-k t_d_luks` pick single tests.

## Examples

### Everyday

```sh
# Everything on Debian 13, the run to do before committing (~50 min)
sudo tests/vm/run.sh

# The same on Ubuntu 26.04
sudo tests/vm/run.sh --ubuntu

# Just the section you changed, installing only the features it needs
sudo tests/vm/run.sh -- --tier disposable -k nfs --features auto

# Several sections at once
sudo tests/vm/run.sh -- --tier disposable -k sharing -k compose -k users --features auto

# One test, by a word from its description (see --list)
sudo tests/vm/run.sh -- --tier disposable -k iSCSI --features auto

# One test, by its function name
sudo tests/vm/run.sh -- --tier disposable -k t_d_filesystems --features auto

# See which tests exist without starting a VM
python3 tests/test_thothnas.py --list
python3 tests/test_thothnas.py --list | grep -i raid
```

### Choosing features by hand

```sh
# Install exactly these, then run only the tests that match
sudo tests/vm/run.sh -- --tier disposable -k samba --features samba

# Nothing installed: a feature section should show its install card, and its
# tests skip with "... not installed"
sudo tests/vm/run.sh -- --tier disposable -k pages --features none

# Everything installed, then only one section run: checks that a feature works
# alongside all the others
sudo tests/vm/run.sh -- --tier disposable -k kvm
```

### Looking around afterwards

```sh
# Keep the VM up after the tests, with the features still installed, and log
# in to the web UI yourself (the address is printed at the end)
sudo tests/vm/run.sh --keep -- --tier disposable -k samba --features auto --no-uninstall

# A clean VM with ThothNAS installed and nothing else, to click through by hand
sudo tests/vm/run.sh --keep -- --tier read -k auth --features none

# The same with every feature installed
sudo tests/vm/run.sh --keep -- --tier disposable -k auth --no-uninstall

# Stop at the first failure and leave the VM there
sudo tests/vm/run.sh -- --tier disposable -x

# Every request printed, for a test that fails without saying much
sudo tests/vm/run.sh -- --tier disposable -k microvm --features auto -v
```

### Other machines and kernels

```sh
# More room for the KVM and microVM tests
sudo tests/vm/run.sh --mem 12288 --cpus 4 -- --tier disposable -k kvm -k microvm --features auto

# Bigger and more spare disks
sudo tests/vm/run.sh --disks 6 --disk-size 20G -- --tier disposable -k storage --features auto

# Fewer spare disks: the tests that need more are skipped
sudo tests/vm/run.sh --disks 4 -- --tier disposable -k zfs --features auto

# bcachefs needs a newer kernel than Debian 13's own: the Bcachefs page's tests
# (3 spare disks; 8 for the failure domain and erasure coding test), and the
# filesystem test formats a spare disk with it too
sudo tests/vm/run.sh --backports-kernel -- --tier disposable -k bcachefs,filesystems --features bcachefs

# A fresh cloud image and fresh packages in the prepared image
sudo tests/vm/run.sh --reprepare

# Test on today's packages without rebuilding the prepared image
sudo tests/vm/run.sh --os debian-sid --upgrade

# Without KVM (slow; for checking run.sh itself)
sudo tests/vm/run.sh --tcg -- --tier read -k pages --features none
```

### Configuration backup

```sh
# Back up, change things, restore over the running setup
sudo tests/vm/run.sh -- --tier disposable -k configbackup --features auto

# Back up, replace the system disk with a fresh install, restore, check
sudo tests/vm/run.sh --reinstall-test
```

### Space and storage

```sh
# Keep the cache and runs on a data disk
sudo THOTHNAS_VM_ARTIFACTS=/srv/data/thothnas-vm tests/vm/run.sh

# A focused run when space is short (a full run needs ~25 GB)
sudo THOTHNAS_VM_MIN_FREE_GB=10 tests/vm/run.sh -- --tier disposable -k nfs --features auto

# What's using the space
sudo du -sh tests/vm/.artifacts/* | sort -h
```

### Rough timings on a desktop with KVM

| Run | Time |
|---|---|
| Preparing the image (first run, or after `--reprepare`) | a few minutes |
| Build, boot and install, every run | about 1 min |
| Installing all 31 features | about 25 min (ZFS alone is 8, because it builds its kernel module) |
| All the tests | about 18 min |
| Uninstalling all features | about 9 min |
| `-k nfs --features auto` | 2 to 3 min |
| `--reinstall-test` | 8 to 10 min |

## Reading the output

```
==> building the .deb
==> booting a throwaway VM (8192MB, 2 vCPU, 8x8G spare disks)
==> VM: Debian GNU/Linux 13 (trixie), kernel 6.12.113+deb13-amd64
==> installing the package
==> running tests: --tier disposable -k nfs --features auto
ThothNAS test run 1b413b against http://127.0.0.1:53675 as tester (tier: disposable, 7 tests, scratch: /tmp/thothtest-1b413b)
Installing only: nfs, remotemount

[features]
        [1/2] installing nfs... ok (27s)
  PASS disposable install every feature (or those from --features)  (40.1s)
[nfs]
  PASS read   service status, active exports, preview  (0.1s)
  FAIL disposable NFS export applied, ...  (15.3s)
       <what went wrong> [step: <the step it was on>]
  SKIP crud   ...  (0.0s)
       <why it was skipped>
```

| What you see | What it means |
|---|---|
| `==>` lines | `run.sh` itself. The `VM:` line says which OS and kernel were actually tested. |
| `ThothNAS test run 1b413b` | The run id. Everything a test creates is named `thothtest-1b413b` (or `tt<digits>` where names must be short), so leftovers are easy to find. |
| `Installing only: ...` | What `--features` chose. |
| `installing bcachefs... not installable on kernel ..., skipped` | The feature can't be installed on this system. Its tests skip; this isn't a failure. |
| `PASS`, `FAIL`, `SKIP` | The tier, the description and how long it took. A failure prints its message and `[step: ...]`, the step it was on. A skip says why. |
| `cleanup problems: ...` under a PASS | The test passed, but removing what it made didn't go as planned. Worth a look: leftovers can fail later tests. |
| `Route coverage: 480/604 routes called` | Only on runs without `-k`. It lists the routes left out on purpose, with the reason, and those no test reached. |
| `==> server log saved to .../thothnas.journal` | Something failed; the server's journal is in that file. |
| `==> VM left running: web http://127.0.0.1:41563 (tester / thothtest)` | The VM is still up. See below. |

## When a test fails

The VM stays up, and `run.sh` prints how to reach it:

```
==> VM left running: web http://127.0.0.1:41563 (tester / thothtest)
    ssh -i .../tests/vm/.artifacts/id_ed25519 -o ... -p 44217 tester@127.0.0.1
    press Ctrl-C to stop it
```

Leave that terminal alone while you look, and use another one.

- **Open the web UI** at the printed address and log in as `tester` / `thothtest`.
  Two pages help most:
  - **System › Errors** lists every error reply, crash and failed task during the
    run, with its message and details. It usually names the cause straight away.
  - **System › Services & Logs** shows the journal of any service, or of all of
    them.
- **Log in with SSH.** The key belongs to root when you ran with `sudo`, so
  start the printed `ssh` command with `sudo`. `tester` has passwordless `sudo`
  in the VM.
- **Run a command without SSH:** Scripts › Run a command in the web UI runs
  one as root.
- **Read the logs** in the run folder (also after Ctrl-C):

  ```sh
  sudo ls tests/vm/.artifacts/run.*/            # newest last with ls -t
  sudo less tests/vm/.artifacts/run.XXXXXX/thothnas.journal   # the server's journal
  sudo less tests/vm/.artifacts/run.XXXXXX/install.log        # apt output from installing the package
  sudo less tests/vm/.artifacts/run.XXXXXX/serial.log         # the VM's console: boot, cloud-init
  ```

- **Re-run just that test** once you've made a fix, with `-k` and `--features auto`.

Press Ctrl-C in the `run.sh` terminal when you're done. The VM stops, and its
disks are deleted; the logs stay.

## The artifacts folder and disk space

`tests/vm/.artifacts/` (or `$THOTHNAS_VM_ARTIFACTS`) holds:

| File | What it is |
|---|---|
| `debian-13-generic-amd64.qcow2`, `resolute-server-cloudimg-amd64.img`, ... | The downloaded cloud images, one per release (`--os`), about 0.5 to 0.8 GB each. `--reprepare` downloads one again, which matters most for the daily ones (`*-daily.qcow2`, and Ubuntu releases not out yet). |
| `prepared-<hash>.qcow2` | Prepared images, one per combination of image, dependencies and kernel, a few GB each. Old ones aren't removed by themselves; delete any that haven't changed lately. |
| `id_ed25519`, `id_ed25519.pub` | The SSH key for the `tester` user, owned by whoever ran `sudo` so they can use it without root. |
| `run.XXXXXX/` | One folder per run. |

A run folder holds:

| File | What it is |
|---|---|
| `thothnas.deb` | The package that was tested. |
| `disk.qcow2` | The VM's system disk, an overlay of the prepared image. It grows to 5 to 10 GB in a full run. |
| `spare1.qcow2` ... | The spare disks. |
| `serial.log` | The VM's console. |
| `upgrade.log` | The upgrade, with `--upgrade`. |
| `install.log` | The package install. |
| `thothnas.journal` | The server's journal, saved after a failure. |
| `reinstall/` | `--reinstall-test` only: the backup file and what the first VM recorded. |
| `qemu.pid` | Shows the run's VM is still going, so later runs leave its folder alone. |

**Clean-up rules:**
- A passing run deletes its whole folder.
- A failed run keeps only its logs once you press Ctrl-C.
- `--keep` keeps everything.
- Each new run deletes the disks of runs whose VM has stopped (from a killed
  run, say), and every folder but the newest 5.
- A run refuses to start with less than 25 GB free. A full run needs about that
  much at its peak.

To start completely afresh:

```sh
sudo rm -rf tests/vm/.artifacts
```

The next run downloads the image and prepares it again.

## The install script test

`tests/vm/test-install-script.sh` tests `packaging/install.sh`, the one-line
install from the README, on a plain cloud image: no package of ours, no
dependencies, just a user with `sudo`, as on a new user's machine. It installs
the real package from the apt repository on the web, so the VM needs internet
access, and it uses the cached cloud image and SSH key in `.artifacts`.

```sh
sudo tests/vm/test-install-script.sh                    # this checkout's install.sh, Debian 13
sudo tests/vm/test-install-script.sh --os ubuntu-26.04
sudo tests/vm/test-install-script.sh --published        # the copy publish.sh put on the server
sudo tests/vm/test-install-script.sh --keep             # leave the VM up afterwards
```

It checks that the script refuses to run without root or with an unknown
suite, and that the install, piped as users run it:

- asks no questions;
- installs the newest package from the repository;
- adds the user who ran `sudo` to `thothnas`;
- leaves `apt update` clean;
- prints the right address.

It then logs in to the web UI and runs the script twice more, once as plain
root. A failed run keeps its logs in `.artifacts/install-test.*`.

## The ISO test

`tests/vm/test-iso.sh` tests an install ISO made by `./build-iso.sh` (see
"Install ISO" in `docs/developer/09-packaging.md`). It installs from the ISO
in an amd64 VM the way a user would from a USB stick, starts the new system
without the stick, and checks it. The installers download packages, so the VM
needs internet access.

```sh
./build-iso.sh                                          # Debian 13
./build-iso.sh --os ubuntu-26.04
sudo tests/vm/test-iso.sh --iso dist/thothnas-1.0.0-debian-13.7.0-amd64.iso
sudo tests/vm/test-iso.sh --iso X.iso --firmware bios   # legacy boot
sudo tests/vm/test-iso.sh --iso X.iso --firmware secureboot --media cd
tests/vm/test-iso.sh --remote me@fastbox --iso X.iso    # on an amd64 machine
sudo tests/vm/test-iso.sh --iso X.iso --keep -- --tier crud
```

The ISO leaves some questions to the user. So that nobody has to answer
them, the test makes a copy of the ISO with these answers added:

- English and a US keyboard;
- the account `tester` / `thothtest`;
- the VM's first disk;
- the test's SSH key, and passwordless sudo for `tester`;
- `console=ttyS0`, so the install shows in the serial log.

Everything else is the ISO's own: its default boot entry, its answer file and
`late.sh`. When this machine's DNS is a local stub (systemd-resolved's
127.0.0.53), the VM can't use DHCP's DNS through QEMU's NAT, so it gets a
fixed address and public resolvers instead, as `run.sh`'s VMs do.

The VM has a blank 20 GB system disk and a 1 GB spare disk with a marker at
both ends. The test boots the copy (as a USB stick unless `--media cd`) and
waits for the installer to power off (up to an hour). It then starts the
installed system and checks:

- the firmware it booted with (UEFI, BIOS, or Secure Boot on) and, on Debian
  with UEFI, GRUB at the fallback path `EFI/BOOT/BOOTX64.EFI`;
- the ISO's version of thothnas is installed, during setup and not at first
  boot, and the first-boot unit has removed itself;
- `tester` is in `thothnas` and can log in to the web UI;
- the service is running, the host name is `thothnas`, and the SSH server is
  installed;
- the default features were installed;
- no apt source points at the install media, and `apt update` is clean;
- the markers on the spare disk are still there.

Then it runs `test_thothnas.py` (`--tier read` unless test arguments come
after `--`).

KVM can't run an amd64 VM on an arm64 host, so there the VM is emulated, which
takes hours. Use `--remote [USER@]HOST` (or `THOTHNAS_VM_REMOTE`) to run it
on an amd64 machine. The checkout and the ISO are copied to
`~/thothnas-vmtest` there. The ISO stays there, so testing the same ISO
again copies nothing. The remote needs `qemu-system-x86`, `ovmf`, `xorriso`,
`openssl`, `rsync` and `python3-requests`.

A failed run leaves the VM up for a look (Ctrl-C stops it). Its logs are kept
in `.artifacts/iso-run.*`:

- `install-serial.log`: the installer;
- `install-screen.png`: the VM's screen, taken every 5 minutes during the
  install and when it times out (the serial log stays empty until Linux
  starts, so this shows the boot menu or a firmware that found nothing to boot);
- `install-seabios.log`, `seabios.log` (`--firmware bios`): the disks SeaBIOS
  found and the order it tried them in;
- `serial.log`: the installed system, and `screen.png` when SSH can't reach it;
- `checks.log`;
- the VM's `thothnas-iso.log` and service journal;
- `installer-logs.tar.gz` (Debian's `/var/log/installer`).

## The reinstall test

`--reinstall-test` checks the main promise of the configuration backup: a
new system disk plus a backup file gives you your setup back. One run goes
through two VMs.

1. **First VM:**
   - install mdadm, Samba and NFS;
   - build a RAID 1 on two spare disks, format it, mount it through Filesystems ›
     fstab, and write a marker file on it;
   - create a user with a Samba share on the array, export it over NFS, add a
     script;
   - download a configuration backup into the run folder.
2. **Power off.** Boot again from a **fresh copy of the prepared image**, so the
   system disk is new, with the **same spare disks**.
3. **Fresh VM:** upload the backup. The test checks:
   - the preview counts it as a fresh install and finds the RAID's disks;
   - the restore runs and ThothNAS restarts;
   - the three features are installed again;
   - the array is assembled and mounted, and the marker file reads back;
   - the user has the same password hash and can log in to the Samba share and
     write to it;
   - the export and the script are back.

Test arguments are ignored with `--reinstall-test`. The two halves are the
`reinstall` section's tests, which skip in every other run.

## Writing tests that use the VM

Tests live in `tests/test_thothnas.py`; `docs/developer/08-testing.md` covers
the basics. The helpers that matter for the disposable tier:

| Helper | What it does |
|---|---|
| `@test("section", "disposable")` | Runs only with `--tier disposable`, which needs `THOTHNAS_DISPOSABLE=1`. `run.sh` sets it; nothing else should. |
| `need_feature(ctx, "samba", "nfs")` | Skips the test unless these features are installed. `--features auto` reads these calls, so the features get installed for it. |
| `SECTION_FEATURES` | For sections named differently from their feature (`compose` needs `docker`). Sections named after a feature need nothing extra. |
| `spare_disks(ctx, n)` | `n` of the VM's spare disks, wiped clean, as `/dev/vdX`. Skips when there are fewer. Never touch any other disk. |
| `ctx.sh("cmd")` | Runs a shell command as root on the server, through a Scripts entry, and returns its output. Disposable tier only. |
| `ctx.cleanup(fn, *args)` | Undo what the test made. Clean-ups run last-in first-out, even after a failure. |
| `ctx.step("...")` | Names the current step; a failure message shows it. |
| `ctx.scratch` | A scratch folder on the server (`/tmp/thothtest-<id>`), removed at the end. Shares must live under `/srv`, though. |
| `PREFIX`, `SHORT` | `thothtest-<id>` and `tt<digits>`. Use them in every name the test creates. |

Run a new test on its own first:
`sudo tests/vm/run.sh -- --tier disposable -k <its name> --features auto`.

## Troubleshooting

**`no access to /dev/kvm`**
: Run with `sudo`, or `sudo usermod -aG kvm $USER` and log in again.

**`only N GB free in ...`**
: Free some space, move the artifacts with `THOTHNAS_VM_ARTIFACTS`, or lower
  `THOTHNAS_VM_MIN_FREE_GB` for a small run. Old `prepared-*.qcow2` files are
  often the biggest leftovers.

**`VM not reachable over SSH after 300s`**
: The last 30 lines of the VM's console are printed above it, and all of it is in
  `serial.log`. A boot that hangs in GRUB or the initramfs is the usual cause.
  Try `--reprepare`.

**`prepare failed`, or it hangs at preparing**
: cloud-init couldn't install the dependencies, usually network or a mirror
  problem. The end of `serial.log` shows the apt error.

**`package install failed`**
: The last 30 lines of `install.log` are printed: usually a dependency missing
  from the image. The image is rebuilt by itself when the `Depends:` line
  changes, so this mostly means a package doesn't exist on that release.

**`web UI did not come up`**
: ThothNAS didn't start; its journal is printed. Usually an import error from
  your change.

**A feature install fails with a dpkg lock error**
: The package sets apt's lock timeout to 10 minutes, so this should be rare.
  `unattended-upgrades` runs right after boot.

**`run.sh` exits straight away with no message**
: A shell error in `run.sh`. Run it as `bash -x tests/vm/run.sh ...`.

**`wget: /root/.netrc:4: unknown token`**
: Harmless; `wget` doesn't understand a line in root's `.netrc`.

**A run was killed (closed terminal, reboot)**
: Its VM may still be running. Find it with `pgrep -af qemu-system`, then stop it
  with `sudo kill <pid>`. The next run clears its disks once it has stopped.

**Tests fail one after another after an early failure**
: Look for `cleanup problems` on an earlier test. A user, mount or service it
  left behind can trip the next ones. `-x` stops at the first failure so the
  VM shows that state.

## Working on run.sh itself

- **Never edit `run.sh` while a run is going.** Bash reads a script from the file
  as it runs, so the running copy can jump into the middle of your new lines.
  Check with `pgrep -af "tests/vm/run.sh"`. To swap a new version in during a
  run, write it elsewhere and replace the file afterwards.
- **`--help` prints lines 4 to 49 of the file** (`usage()`). Keep the header
  comment within them, or change the range.
- **When the prepare step changes,** bump `PREP_VERSION` so cached images are
  rebuilt.
- **`--tcg -- --tier read -k pages --features none`** checks the harness without
  KVM. It's slow, but it boots, installs and runs.
