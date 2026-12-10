# Testing on real hardware: `tests/hw/run.sh`

The VM tests (`tests/vm/run.sh`) can't check what only real hardware has:
disks that report SMART, real SATA and sensor drivers, a second network port,
a UPS, another CPU architecture. `tests/hw/run.sh` runs the same end-to-end
tests (`tests/test_thothnas.py`) on a machine kept for testing, from a checkout
on that machine, so there's no SSH back and forth: pull, run, read the result.

**The disposable tier changes the machine it runs on.** It installs and
removes every feature, wipes the spare disks, adds users, shares and services.
Use a machine that holds nothing you want to keep. The system disk is never
touched, and only the disks you list are wiped.

## Setting up the machine

1. Install Debian 13 (or Ubuntu 26.04 or newer) and `git`, `python3-requests`.
   ThothNAS refuses older releases.
2. Clone the repository somewhere (your home folder is fine) and install the
   package's dependencies once with a first run (below), which installs the
   `.deb` with apt.
3. List the spare disks:

   ```sh
   sudo tests/hw/run.sh --init
   sudoedit /etc/thothnas-hwtest.conf
   ```

   `--init` writes every disk into `/etc/thothnas-hwtest.conf`, commented out,
   with its size and model; the system disk is marked and can't be chosen.
   Uncomment the disks the tests may wipe. They're named by
   `/dev/disk/by-id`, so a disk that comes up as another `/dev/sdX` after a
   reboot is still the same disk. Four disks covers every test (RAID 5 and
   SnapRAID take three, RAID 1 two).

   With no disks listed, the tests that need them are skipped, so a board
   you also use can still run the rest (`-k zfs --features auto` installs and
   tests the ZFS feature, say). The SPI flash that holds an ARM board's
   bootloader (`mtdblock`) is never offered.

   Optionally set `SPARE_NIC` to a network port the tests may reconfigure
   (bridges, bonds, VLANs). It must not be the one you reach the machine on;
   leave it unplugged or on a switch of its own. Without it those tests skip.

The file lives in `/etc`, outside the checkout, so `git clean` or a fresh
clone doesn't lose it.

## Running

```sh
sudo tests/hw/run.sh                       # everything (installs every feature: an hour or more)
sudo tests/hw/run.sh --pull                # git pull first
sudo tests/hw/run.sh -- --tier disposable -k hardware,notifications --features auto
sudo tests/hw/run.sh -- --tier disposable -k mdadm --features auto -x -v
sudo tests/hw/run.sh --no-install -- --tier read    # the installed version, changing nothing
```

Everything before `--` is for `run.sh`; everything after it goes to
`test_thothnas.py` (see `tests/vm/README.md` for its options). The default is
`--tier disposable`; `-k` takes sections separated by commas, or repeated.
`python3 tests/test_thothnas.py --list -k ...` shows what a selection runs.

A run:

1. Checks each spare disk: it must exist, be a whole disk, not hold the
   running system and have nothing mounted. Then it lists them and waits 10
   seconds (`--yes` doesn't wait).
2. Stops what an interrupted earlier run left on the spare disks: RAID arrays,
   LVM volume groups and ZFS pools that use only spare disks.
3. Builds the `.deb` from the checkout and installs it with apt, over the
   last test install (`--no-install` skips this).
4. Makes the `thothtest` user once (no password; the tests log in with the
   token secret in `/etc/thothnas.secret`, which root can read).
5. Runs the tests against `127.0.0.1`, with `--spare-disks` set to the spare
   disks and `--spare-nic-mac` to the spare port.
6. Keeps the logs in `tests/hw/.artifacts/<date-time>/`: `test.log`,
   `thothnas.journal`, `kernel.log`, `install.log` and `system.txt` (commit,
   OS, kernel, board, disks). The last 10 runs are kept. If the kernel logged
   disk errors during the run it says so at the end: a failing test may then
   be a cable or power problem rather than ThothNAS.

ThothNAS stays installed afterwards, with whatever the last run left, which
is useful for looking around in the web UI.

## Hardware tests

The `hardware` section runs only on real machines with `--spare-disks`:

- **SMART:** every spare disk reports healthy SMART, smartd is watching each
  one, and a test warning from smartd arrives as a notification.
- **Sensors:** the Temperatures page finds temperature sensors with believable
  readings.

The other tests run as on the VM, but on real disks and drivers: RAID that
loses a disk and rebuilds (`-k notifications`, `-k mdadm`), ZFS, btrfs, LUKS,
SnapRAID, MergerFS, the network port tests.

## Helios64

The Kobol Helios64 is a good test box: five SATA bays, a 2.5 GbE and a 1 GbE
port (the 1 GbE one makes a good `SPARE_NIC`), real temperature sensors, and
an ARM64 CPU (RK3399), which nothing else tests.

- **System:** Kobol stopped making it and Armbian supports it as a community
  board, so check that an image for Debian 13 (trixie) is available, and
  install to the eMMC so all five bays are free for spare disks.
- **SATA link problems:** with some disks and cables the JMB585 SATA
  controller has link resets under load. They show in `kernel.log` as
  "hard resetting link". The usual fix is limiting the links to 3 Gb/s:
  `extraargs=libata.force=3.0` in `/boot/armbianEnv.txt`.
- **Its UPS** is a battery on the board, read through a GPIO and the charger,
  not a NUT-compatible UPS, so the UPS page can't use it. ThothNAS's NUT tests
  still run against NUT's dummy driver.
- **Features on ARM64:** some features may have no ARM64 packages or may
  behave differently (KVM guests, ZFS built by DKMS, which takes a long time
  on the RK3399). A failure there is what this machine is for; note whether it
  needs a fix or the feature should be marked unavailable on ARM64.
