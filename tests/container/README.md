# Tests in a container of another architecture

`tests/container/run.sh` runs the end-to-end tests (`tests/test_thothnas.py`)
in a throwaway Docker container with systemd running in it, armhf (32-bit ARM)
unless `--arch` says otherwise. It's for checking a 32-bit system without a
board to hand.

The container shares this machine's kernel. That means it tests the package,
Python on a 32-bit system, apt and installing features, but not disks, kernel
modules or the features that need the host (those are refused in a container,
as on LXC or Docker). Use a real board for those (`tests/hw/run.sh`).

Some tests fail in any container, whatever its architecture: no kernel threads
in the process list, no `/` filesystem in Files › Clean up, only a virtual
network card, no packages to clean up in a minimal system. Compare with
`--arch arm64` (or the host's) to tell those from real 32-bit failures.

## Setup

Docker (root or the docker group), `dpkg-dev` and `python3-requests`. Right
after joining the docker group, `sg docker -c 'tests/container/run.sh ...'`
works without logging in again.

An arm64 machine runs armhf programs natively when its kernel has
`CONFIG_COMPAT` (Armbian's and Debian's kernels do). Anywhere else, such as on
amd64, install `qemu-user-binfmt` as well. That works, but slowly.

## Running

```sh
tests/container/run.sh -- --tier read                 # every page and read API, about a minute
tests/container/run.sh -- --tier disposable -k samba -k nfs --features auto
tests/container/run.sh                                # everything (--tier disposable)
tests/container/run.sh --keep -- --tier read          # leave it running for a look
tests/container/run.sh --arch arm64 -- --tier read    # the same, 64-bit, to compare
```

The first run builds an image from Debian's with systemd and the package's
dependencies (`thothnas-ct:<arch>-<release>-<key>`, a few minutes). Each run
starts a throwaway container of it, installs the `.deb` built from this
checkout and runs the tests from this machine, signed in as `tester` /
`thothtest`.

| Option | |
|---|---|
| `--arch A` | the container's Debian architecture (default `armhf`) |
| `--suite S` | the Debian release (default `trixie`) |
| `--keep` | leave the container running after the tests; Ctrl-C stops it |
| `--reprepare` | build the image again from a fresh Debian image |
| `--no-linux32` | on arm64, leave `uname -m` as `aarch64`: a 32-bit system started with a 64-bit kernel, as Raspberry Pi OS 32-bit on a Pi 4 does |
| `--deb FILE` | test this package instead of building one |

On arm64, systemd and every command run in the container get the linux32
personality, so `uname -m` says `armv8l` as a 32-bit kernel on ARMv8 would
(`armv7l` on a real ARMv7 board).

## What the container may do

It isn't privileged: it gets `SYS_ADMIN` (for systemd's mounts, in its own
mount and cgroup namespaces) and `NET_ADMIN` (for the firewall, in its own
network), but none of this machine's devices, so it can't see or touch the
disks. Docker mounts the cgroup tree read-only, which systemd can't start
with, so the container remounts it first. Only the web UI is published, on
`127.0.0.1` at a free port.

## Logs and debugging

Each run has a folder in `tests/container/.artifacts/runs/` (the last 5 are
kept): `prepare.log` when the image was built, `console.log` (systemd's
output), `install.log` and `thothnas.journal`. With `--keep`,
`docker exec -it thothnas-ct-<pid> bash` opens a shell in the container (add
`setarch linux32` first for the 32-bit uname); the name is printed when the
tests end.
