# 8. Testing

Most of ThothNAS needs root, real disks and real services, so testing comes in
layers: unit tests that run anywhere, an end-to-end test of a running server,
and two places to run that test where it may change the machine: a throwaway
VM, and a real test box.

## Everything at once

```sh
tests/run-all.sh                      # code, local, vm
tests/run-all.sh --no-vm              # code and local only
tests/run-all.sh --remote me@fastbox  # the VM runs on another machine
tests/run-all.sh -k samba -- --features auto
```

Three stages, cheapest first; one that fails stops the rest (`--keep-going`
runs them anyway):

- `code`: every Python file compiles, the shell scripts parse (`bash -n`), the
  JavaScript parses (`node --check`, when node is installed), then every unit
  test (`tests/run-unit.sh`). About a minute, no root.
- `local`: the end-to-end test's `read` tier against the ThothNAS running on
  this machine, which changes nothing. It is skipped when ThothNAS isn't running.
  It signs in through `/etc/thothnas.secret` (with sudo when not root), or with
  `THOTHNAS_USER` and `THOTHNAS_PASSWORD`. `THOTHNAS_URL` overrides the address
  read from `/etc/thothnas.conf`.
- `vm`: `tests/vm/run.sh` (see below), with `--remote` and its own options
  (`--os`, `--keep`, `--mem`...); what comes after `--` goes to the test script
  in the VM (`--features auto`, `-x`). `-k` picks sections both locally and in
  the VM.

Name stages (`tests/run-all.sh code local`) to run only those.

## At a minimum

```sh
python3 -m py_compile app.py db.py scheduler.py jobrunner.py modules/example.py
```

and `node --check static/js/main.js` after changing it.

## Unit tests (no root)

| Test | Covers |
|---|---|
| `tests/test_share_server.py` | `bin/tn-share-server`, the share links server |
| `tests/test_notify.py` | Notifications, against a scratch database with a local webhook and SMTP server |
| `tests/test_dedupe.py` | The duplicate finder, on scratch files |
| `tests/test_cleanup.py` | Files › Clean up, on scratch files |
| `tests/test_packages.py` | Which packages Updates › Clean up offers to remove |
| `tests/test_firewall.py` | The firewall's rules, checked by nftables in a namespace of its own when it can |
| `tests/test_restore_steps.py` | Every section that writes system files has a restore step |
| `tests/test_systems.py` | Running one system from another, with a second server in the same process |
| `tests/test_svc.py` | The shared helpers in `modules/svc.py` and `db.py` (file writes, commands, systemd quoting, log tails, job locks, rows, settings), and that static files are fingerprinted and cached |
| `tests/test_snapshots.py` | Snapshot names, pruning, Previous Versions, the Btrfs and ZFS job routes and parsing |
| `tests/test_guide.py` | The user guide's links and pictures, help for every page, the guide's routes |
| `tests/test_firstaid.py` | `tn-firstaid network`: fixed address checks, a replaced card taking the missing one's place, one gateway only, and with the network not ThothNAS's, the address set until restart or the network taken over |
| `tests/test_twofactor.py` | Two-factor login: TOTP codes (RFC 6238), setting it up, recovery codes, a code working once, the login steps |
| `tests/test_regular_users.py` | Regular users: which accounts may sign in, `check_access`, their own tasks and share links, the folders they may open. As root also the switch to a user's permissions (`modules/asuser.py`) |
| `tests/test_dockerpull.py` | The image download bars, from a fake Docker socket and Compose's JSON progress |
| `tests/test_imageupdates.py` | Whether newer Docker images are out, against a fake registry |
| `tests/test_confighistory.py` | Config changes on a scratch `/etc`: snapshots, what a change is put down to, secrets kept out, diffs |
| `tests/test_proxy.py` | The reverse proxy's nginx configuration (`nginx -t` when nginx is there) and its login in front of a host |
| `tests/test_websecurity.py` | Other sites' requests refused, logins ended at sign-out, where the login page sends a browser on, toasts as text, the terminal's libraries, wrong-password throttling, the PAM helper, the login cookie behind an HTTPS proxy |
| `tests/test_nfs.py` | NFS clients, paths and options, ThothNAS's block of `/etc/exports` and the lines outside it, importing hand-made exports, the routes |
| `tests/test_scheduler.py` | `valid_cron`, the cron file built from every section's jobs, nothing injected through a schedule, a `jobrunner.py` handler for every kind |
| `tests/test_catchup.py` | When a cron schedule was last due, which jobs count as missed, each made up for once, waiting after a start or a resume |
| `tests/test_idlepower.py` | Turning off when nobody uses the NAS: what counts as in use, when the quiet time is over, its hours, staying on without a needed alarm |
| `tests/test_avahi.py` | Network discovery: `avahi-daemon.conf` changed in place, the announcement files, following a service's port |
| `tests/test_mergerfs.py` | MergerFS pools: what's accepted, their mount units, other programs' units left alone, the routes |
| `tests/test_wireguard.py` | WireGuard keys and config files, reading a provider's `.conf`, checking a connection, the connection routes |
| `tests/test_remotemount.py` | Remote mounts: the SMB, NFS, WebDAV and rclone units, credential files, `/etc/davfs2/secrets`, stale units removed |
| `tests/test_snapraid.py` | SnapRAID's `snapraid.conf` and the AIO script's settings (read back by bash), the default array's link, the routes |
| `tests/test_luks.py` | Encryption: `/etc/crypttab`, LUKS1 and LUKS2 dumps, passphrases kept out of command lines, the last key kept, against a fake cryptsetup |
| `tests/test_dialogs.py` | Which changes in a dialog count as unsaved, and that every `confirmDialog` is waited for (needs node) |
| `tests/test_filesystems.py` | fstab entries, ThothNAS's block of `/etc/fstab`, taking over a line, the checks before formatting or wiping a disk |
| `tests/test_netlosses.py` | What taking over the network would lose, the page asking first, a netplan file of ThothNAS's changed by hand |
| `tests/test_networkmanager.py` | The Network page on NetworkManager, against a stand-in `nmcli`: only what changed is set, passwords off command lines, changes made elsewhere, the undo |
| `tests/test_undo_pending.py` | `bin/tn-undo-pending`: a change that wasn't kept is still undone after a restart |
| `tests/test_network.py` | Host name, `/etc/hosts`, DNS and time servers, interface checks, the netplan file (`netplan generate` when it's there) |
| `tests/test_samba.py` | `smb.conf` (checked by `testparm` when it's there), users and guests, the settings and share forms, recycle bins |
| `tests/test_rsync.py` | Rsync job commands, the checks before a run, job, module and user forms, `rsyncd.conf` and its secrets |
| `tests/test_borgbackup.py` | BorgBackup's environment, the commands of a backup run, exit codes and locks, the forms, the `authorized_keys` block for clients (links never followed) |
| `tests/test_restic.py` | Restic's environment, backup and restore test runs, retention, the forms, deleting a repository's data, the REST server's drop-in |
| `tests/test_kvm.py` | The virt-install arguments for a new VM, VM names, clones, backup jobs, screenshot thumbnails |
| `tests/test_vmmigrate.py` | Moving a VM to another ThothNAS: what can't move, what the other server refuses, the definition fitted to it, whole moves to a second server in the same process (lost connection, second try, stopping) |
| `tests/test_compose.py` | A stack's files and command line, placeholders, files kept inside the stack's folder, deleting a stack's folder, the global env file, importing |
| `tests/test_microvm.py` | MicroVM names and paths the scripts agree on (the NAT bridge, in bash too), networks, VMs, disks, images, the JSON settings files |
| `tests/test_bcachefs.py` | Reading a superblock, ThothNAS's fstab lines, the format command, options, subvolumes kept inside their filesystem |
| `tests/test_aptrepos.py` | Sources and pinning files read and written back, saving with apt's check (a breaking change is put back), kept versions, repositories added here |
| `tests/test_aptmirror.py` | debmirror commands, client sources, the nginx configuration (`nginx -t` when nginx is there), the mirror form |
| `tests/test_writecache.py` | The write cache's settings, JSON and unit (the tool itself: `test_writecache_tool.py`, as root) |
| `tests/test_updates.py` | apt's updates and the ones kept back, release notes, apt's history logs, the package routes |
| `tests/test_autoupdate.py` | unattended-upgrades' apt.conf.d file (read back by `apt-config`), the timer, origin patterns |
| `tests/test_kernel.py` | GRUB entries and default, a kernel's packages, removal plans, the disks an ISO may be written to |
| `tests/test_cloudsync.py` | rclone.conf for each kind of remote, job commands and safety checks, the forms |
| `tests/test_ssh.py` | sshd settings and the Include, putting old files back, public keys, SFTP's configuration (`sshd -t` when sshd is there) and mounts |
| `tests/test_dietpi.py` | Telling DietPi apart, the write cache and SSH refusing what DietPi already runs (RAMlog, Dropbear), Recommends asked for and kept, chrony turning off DietPi's time sync, DietPi's own updates (`bin/tn-dietpi-update` against a stand-in) |
| `tests/test_mdadm.py` | RAID progress, how many disks an array can lose, creating and growing, mdadm.conf's block |
| `tests/test_lvm.py` | Volume groups, volumes, snapshots, and shrinking only together with ext4 |
| `tests/test_clamav.py` | clamd.conf and freshclam.conf, the forms, the scan command for each action |
| `tests/test_usbbackup.py` | The rsync command per kind of drive, safety checks, the udev rule, the job form |
| `tests/test_blockshares.py` | iSCSI targets and NVMe over TCP: only free disks and images exported, the configuration, who may connect |
| `tests/test_systembackups.py` | rsnapshot's tab-separated file and schedule, System backup's settings (read back by bash), Timeshift's JSON and cron files |
| `tests/test_services.py` | Service names, services that must not be stopped, the journal query, signals and priorities sent to a real process |
| `tests/test_disks.py` | Which disks count as free and which are USB, USB disks kept out of RAID, Btrfs and ZFS of several disks, disk temperature paths, iSCSI Disks: the form, CHAP logins, discovery |
| `tests/test_smallsections.py` | NUT, TFTP, anacron, MiniDLNA and cpupower: each form and the file it writes |

`tests/run-unit.sh` runs them all and sums them up; `tests/run-unit.sh nfs proxy`
runs only those files, and `-v` names each test as it runs. Each file also runs
on its own with `python3 tests/<name>.py`. `tests/test_writecache_tool.py`
tests `bin/tn-writecache` itself and needs root with the write cache on; the
VM runs it.

### Writing one

A section gets a file of its own, `tests/test_<name>.py`, covering what it
accepts and refuses, the files it writes, and its routes. Import
`tests/support.py` before any ThothNAS module; it points the database at a
scratch file:

```python
import support                       # first: the scratch database

from modules import example


class Routes(unittest.TestCase):
    def setUp(self):
        support.clear("example_jobs")
        support.installed(self)       # the feature counts as installed
        self.dir = support.scratch("example-")
        p = mock.patch.object(example, "CONF_FILE", os.path.join(self.dir, "example.conf"))
        p.start()
        self.addCleanup(p.stop)
        self.run = support.FakeRun({"systemctl": (0, "", "")})   # stands in for subprocess.run
        p = mock.patch.object(example.subprocess, "run", self.run)
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((example.example_bp, "/example")))

    def test_save(self):
        with support.InlineTasks(example) as tasks:   # tasks run before the request returns
            r = self.c.post("/example/api/jobs", json={"name": "x"})
        self.assertEqual(tasks.last.rc, 0, tasks.last.text())
```

Check what a value is refused for, not only that it is: a refusal for the
wrong reason passes too. Python's `$` also matches before a final line
break, so validation uses `fullmatch` (or `\Z`), and a test should try
`"value\n"`. Before trusting a new test, run it once against the code without
your fix and see it fail.

```sh
python3 -m py_compile app.py db.py scheduler.py jobrunner.py modules/example.py
```

## End-to-end: tests/test_thothnas.py

`tests/test_thothnas.py` tests a running instance over HTTP. Tests are grouped
in sections (`-k samba`) and tiers. A test that needs real hardware calls
`need_hardware(ctx)`; one that wipes disks gets them from `spare_disks(ctx, n)`,
never by name. Add tests for a new section there:

```python
@test("example", "crud")
def t_example_crud(ctx):
    """items: validation, create, list, delete"""
    c = ctx.c
    if c.request("GET", "/example/api/state", expect=None).status_code == 409:
        raise Skip("Example is not installed")
    c.post("/example/api/items", {"name": "bad name!"}, expect=400)
    c.ok("POST", "/example/api/items", {"name": PREFIX})
    item = need(c.get("/example/api/state")["items"], name=PREFIX)
    ctx.cleanup(c.delete, f"/example/api/items/{item['id']}")
```

- Pick the tier by what the test changes: `read` changes nothing, `crud`
  creates and removes database rows (register the cleanup with `ctx.cleanup`
  right after creating something), and `system` makes real, reversible changes
  to the machine.
- Name test objects with `PREFIX`, so leftovers are easy to spot and remove.
- Add the page URL to `PAGES` so the page-render test covers it.
- Run just your section: `python3 tests/test_thothnas.py -k example`, with
  `--user` and `THOTHNAS_PASSWORD`, or as root. Ask before running the `system`
  tier on someone's machine.

The tiers, lowest first: `read` changes nothing, `crud` (the default) creates
and removes database objects, `system` makes real but reversible system
changes (ask before running it on someone's machine), and `disposable` may do
anything: it only runs on the VM or the test box.

At the end, a route coverage report lists API routes no test called.

## On a throwaway VM: tests/vm/run.sh

Builds the `.deb`, installs it on a fresh Debian 13 VM with spare disks, and
runs `test_thothnas.py --tier disposable`: every feature installed, everything
run, every feature uninstalled. Needs KVM, never touches the host.

```sh
sudo tests/vm/run.sh                                                     # everything
sudo tests/vm/run.sh -- --tier disposable -k samba --features auto      # one section, a few minutes
sudo tests/vm/run.sh --ubuntu -- --tier disposable -k samba --features auto   # the same on Ubuntu 26.04
```

With test arguments after `--`, give `--tier disposable` too: the test
script's own default is `crud`. `--features auto` installs only what the
chosen tests need, which saves the ~25 minutes of installing every feature.

`tests/vm/README.md` has every option and how to debug a failure.

## In a container of another architecture: tests/container/run.sh

The same tests in a throwaway Docker container with systemd, armhf (32-bit
ARM) by default, for checking a 32-bit system without a board. It shares this
machine's kernel, so it covers the package, Python, apt and feature installs,
but not disks, kernel modules or features that need the host. An arm64
machine runs armhf natively; others need `qemu-user-binfmt`, which is slow.
A few tests fail in any container; `--arch arm64` shows which.

```sh
tests/container/run.sh -- --tier read
tests/container/run.sh -- --tier disposable -k samba --features auto
```

`tests/container/README.md` has the setup and every option.

## On real hardware: tests/hw/run.sh

The same tests on a machine kept for testing, run as root from a checkout on
it. It installs the `.deb` there and gives the tests only the spare disks in
`/etc/thothnas-hwtest.conf`. The `hardware` section (SMART, sensors) runs only
there. Setup is in `tests/hw/README.md`.

## Saying what was tested

If a change couldn't be tried on a real system (it needs root, disks or a
service this machine doesn't have), say so in the commit or PR.
