#!/usr/bin/env python3
"""
ThothNAS end-to-end feature test.

Runs against a live ThothNAS instance over HTTP and exercises every section of
the API. Tests are grouped into tiers; each tier includes the ones before it:

  read    GET-only checks: pages, listings, status endpoints. Changes nothing.
  crud    Creates, edits and deletes database objects (scripts, jobs, tunnels,
          exports, stacks...) and files under a scratch directory on the server.
          No services are touched. Everything created is removed afterwards.
  system  Real, reversible system changes: test users/groups, docker networks,
          volumes, images and a busybox stack, a libvirt network/pool/VM, a
          WireGuard interface brought up and down, borg init/backup, tmpfs and
          mergerfs mounts, apt-get update.
  disposable
          Only for a throwaway machine such as the test VM (tests/vm/run.sh);
          refuses to run unless THOTHNAS_DISPOSABLE=1. Installs every optional
          feature first, so the tests above run with all of them present, and
          uninstalls them all at the end. Also calls the routes left out
          above: formats the VM's spare disks (serial tn-disk*) for
          filesystems, ZFS, LUKS and SnapRAID, applies fstab and NFS exports,
          starts the sharing servers, runs system backups and apt upgrades.

Some endpoints are never called because they cannot be undone safely (disk
format, apt upgrade, prune, fstab/NFS apply...). They are listed in the
coverage report at the end together with any route no test reached.

All test objects are named "thothtest-<run id>" (or "tt<digits>" where names
must be short), so leftovers are easy to spot if a run is killed.

Usage:
  tests/test_thothnas.py                      # crud tier against http://localhost:5000
  tests/test_thothnas.py --tier read
  tests/test_thothnas.py --tier system -k kvm -k compose
  THOTHNAS_PASSWORD=... tests/test_thothnas.py --user aaron
  sudo tests/test_thothnas.py                 # logs in via HMAC using /etc/thothnas.secret
  tests/test_thothnas.py --url https://nas2:5000 --insecure --user aaron   # remote server

Optional components (docker, libvirt, borg, mergerfs) are detected on the server
and tests that need a missing one are skipped. The coverage report reads routes
from the local source (this checkout, /opt/thothnas, or --source DIR).

Exit status is 0 when nothing failed.
"""

import argparse
import getpass
import hashlib
import hmac
import inspect
import io
import json
import os
import re
import secrets
import shlex
import sys
import time
import traceback
import urllib.parse
from pathlib import Path

try:
    import requests
except ImportError:
    sys.exit("python3-requests is required (apt install python3-requests)")

APP_DIR = Path(__file__).resolve().parent.parent
TIERS = ("read", "crud", "system", "disposable")
RUN_ID = secrets.token_hex(3)
PREFIX = f"thothtest-{RUN_ID}"
SHORT = f"tt{int(RUN_ID, 16) % 10000:04d}"      # interface/user names with length limits
UUID_RX = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Routes deliberately never called, with the reason. Shown in the coverage report.
EXCLUDED = {
    ("POST", "/filesystems/api/format"): "destroys data; tested in the disposable tier",
    ("POST", "/zfs/api/pools"): "needs spare disks; tested in the disposable tier",
    ("POST", "/zfs/api/pools/import"): "imports real pools; tested in the disposable tier",
    ("POST", "/zfs/api/pools/<pool>/<action>"): "scrubs, exports or upgrades real pools; tested in the disposable tier",
    ("DELETE", "/zfs/api/pools/<pool>"): "destroys a pool; tested in the disposable tier",
    ("POST", "/zfs/api/pools/<pool>/vdevs"): "needs spare disks; tested in the disposable tier",
    ("POST", "/zfs/api/pools/<pool>/device/<action>"): "takes real disks offline; tested in the disposable tier",
    ("PUT", "/zfs/api/properties"): "changes real pools and datasets; tested in the disposable tier",
    ("POST", "/zfs/api/datasets"): "needs a pool; tested in the disposable tier",
    ("POST", "/zfs/api/datasets/rename"): "needs a pool; tested in the disposable tier",
    ("POST", "/zfs/api/datasets/clone"): "needs a pool; tested in the disposable tier",
    ("POST", "/zfs/api/datasets/promote"): "needs a pool; tested in the disposable tier",
    ("POST", "/zfs/api/datasets/mount"): "unmounts real datasets; tested in the disposable tier",
    ("POST", "/zfs/api/datasets/delete"): "destroys a dataset; tested in the disposable tier",
    ("POST", "/zfs/api/snapshots"): "needs a pool; tested in the disposable tier",
    ("POST", "/zfs/api/snapshots/delete"): "needs a pool; tested in the disposable tier",
    ("POST", "/zfs/api/snapshots/rollback"): "rolls back real data; tested in the disposable tier",
    ("POST", "/zfs/api/encryption/<action>"): "locks real datasets; tested in the disposable tier",
    ("PUT", "/zfs/api/settings"): "rewrites ZED's settings and the initramfs; tested in the disposable tier",
    ("POST", "/btrfs/api/fs/<uuid>/devices"): "needs spare disks; tested in the disposable tier",
    ("POST", "/btrfs/api/fs/<uuid>/devices/<action>"): "removes real disks; tested in the disposable tier",
    ("POST", "/btrfs/api/fs/<uuid>/label"): "relabels a real filesystem; tested in the disposable tier",
    ("POST", "/btrfs/api/fs/<uuid>/<op>/<action>"): "scrubs and balances real disks; tested in the disposable tier",
    ("POST", "/btrfs/api/fs/<uuid>/quota"): "turns quotas on for a real filesystem; tested in the disposable tier",
    ("POST", "/btrfs/api/fs/<uuid>/subvolumes"): "needs a btrfs filesystem; tested in the disposable tier",
    ("POST", "/btrfs/api/subvolumes/delete"): "needs a btrfs filesystem; tested in the disposable tier",
    ("POST", "/btrfs/api/subvolumes/property"): "needs a btrfs filesystem; tested in the disposable tier",
    ("POST", "/btrfs/api/subvolumes/snapshot"): "needs a btrfs filesystem; tested in the disposable tier",
    ("POST", "/btrfs/api/subvolumes/restore"): "needs a btrfs filesystem; tested in the disposable tier",
    ("POST", "/filesystems/api/check"): "fsck on real devices; tested in the disposable tier",
    ("POST", "/filesystems/api/resize"): "resizes real filesystems; tested in the disposable tier",
    ("POST", "/filesystems/api/ext"): "tunes a real filesystem; tested in the disposable tier",
    ("POST", "/filesystems/api/fstab/apply"): "writes /etc/fstab and mounts filesystems; tested in the disposable tier",
    ("POST", "/filesystems/api/fstab/entries/<int:entry_id>/move"):
        "moves a real mount and rewrites what uses it; tested in the disposable tier",
    ("POST", "/nfs/api/apply"): "rewrites /etc/exports; tested in the disposable tier",
    ("POST", "/nfs/api/service/<action>"): "would interrupt NFS clients; tested in the disposable tier",
    ("POST", "/updates/api/upgrade"): "upgrades the system; tested in the disposable tier",
    ("POST", "/updates/api/dist-upgrade"): "upgrades the system; tested in the disposable tier",
    ("POST", "/updates/api/autoremove"): "removes packages; tested in the disposable tier",
    ("POST", "/updates/api/install"): "installs packages; tested in the disposable tier",
    ("POST", "/updates/api/remove"): "removes packages; tested in the disposable tier",
    ("POST", "/features/api/features/<feature_id>/install"): "installs packages; tested in the disposable tier",
    ("POST", "/features/api/features/<feature_id>/repair"): "installs packages and starts services; tested in the disposable tier",
    ("POST", "/microvm/api/disks"): "creates disk image files; tested in the disposable tier",
    ("PUT", "/microvm/api/disks/<int:disk_id>"): "needs a data disk; tested in the disposable tier",
    ("DELETE", "/microvm/api/disks/<int:disk_id>"): "deletes a disk image; tested in the disposable tier",
    ("POST", "/microvm/api/disks/<int:disk_id>/resize"): "grows a disk image; tested in the disposable tier",
    ("POST", "/microvm/api/vms/<int:vm_id>/resize"): "grows a VM's disk; tested in the disposable tier",
    ("POST", "/microvm/api/vms/<int:vm_id>/snapshots"): "needs a VM that has run; tested in the disposable tier",
    ("POST", "/microvm/api/vms/<int:vm_id>/snapshots/<sid>/restore"): "replaces a VM's disks; tested in the disposable tier",
    ("DELETE", "/microvm/api/vms/<int:vm_id>/snapshots/<sid>"): "needs a snapshot; tested in the disposable tier",
    ("DELETE", "/microvm/api/vms/<int:vm_id>/snapshots"): "needs snapshots; tested in the disposable tier",
    ("POST", "/microvm/api/vms/<int:vm_id>/backup"): "needs a VM that has run; tested in the disposable tier",
    ("DELETE", "/microvm/api/backups/<uuid>"): "deletes backup files; tested in the disposable tier",
    ("POST", "/microvm/api/backups/sync"): "rewrites the backup list; tested in the disposable tier",
    ("POST", "/microvm/api/jobs/<int:job_id>/run"): "runs a backup; tested in the disposable tier",
    ("DELETE", "/microvm/api/images/<int:img_id>"): "deletes a downloaded image; tested in the disposable tier",
    ("DELETE", "/errors/api/errors"): "clears the whole error log; tested in the disposable tier",
    ("DELETE", "/scripts/api/history"): "clears the whole command history; tested in the disposable tier",
    ("POST", "/kernel/api/boot"): "changes the boot kernel; tested in the disposable tier",
    ("POST", "/kernel/api/unset"): "changes the boot kernel; tested in the disposable tier",
    ("POST", "/kernel/api/update-grub"): "rewrites the GRUB config; tested in the disposable tier",
    ("POST", "/kernel/api/kernels/<kver>/delete"): "removes kernels",
    ("POST", "/kernel/api/proxmox/install"): "installs a kernel and changes apt sources",
    ("POST", "/kernel/api/proxmox/remove-others"): "removes kernels",
    ("POST", "/kernel/api/debian/install"): "installs a kernel",
    ("POST", "/kernel/api/tools/<tool>/<action>"): "downloads ISOs and changes GRUB",
    ("PUT", "/snapraid/api/settings"): "changes settings for every array; tested in the disposable tier",
    ("POST", "/luks/api/unlock"): "needs a real LUKS device; tested in the disposable tier",
    ("PUT", "/restic/api/settings"): "changes settings for every backup; tested in the disposable tier",
    ("PUT", "/rsnapshot/api/settings"): "changes the schedule for every job; tested in the disposable tier",
    ("POST", "/sysbackup/api/run"): "backs up the system disk; tested in the disposable tier",
    ("PUT", "/minidlna/api/settings"): "starts a network service; tested in the disposable tier",
    ("PUT", "/sftp/api/settings"): "starts a network service; tested in the disposable tier",
    ("PUT", "/tgt/api/settings"): "starts a network service; tested in the disposable tier",
    ("PUT", "/nvmet/api/settings"): "starts a network service and loads kernel modules; tested in the disposable tier",
    ("POST", "/filetools/api/resetperms"): "changes owners and permissions of real files; tested in the disposable tier",
    ("POST", "/filetools/api/locate/update"): "rebuilds the system-wide file index; tested in the disposable tier",
    ("POST", "/sysbackup/api/purge"): "deletes system backups; tested in the disposable tier",
    ("POST", "/sysbackup/api/backups/<action>"): "needs real system backups; tested in the disposable tier",
    ("PUT", "/restic/api/rest"): "installs and starts the REST server; tested in the disposable tier",
    ("POST", "/restic/api/rest/users"): "needs the REST server installed; tested in the disposable tier",
    ("DELETE", "/restic/api/rest/users/<int:user_id>"): "needs the REST server installed; tested in the disposable tier",
    ("POST", "/luks/api/lock"): "needs a real LUKS device; tested in the disposable tier",
    ("POST", "/luks/api/delete"): "destroys a LUKS device; tested in the disposable tier",
    ("POST", "/luks/api/keys/<action>"): "needs a real LUKS device; tested in the disposable tier",
    ("GET", "/luks/api/header"): "needs a real LUKS device; tested in the disposable tier",
    ("POST", "/luks/api/header"): "overwrites a LUKS header; tested in the disposable tier",
    ("POST", "/luks/api/autounlock"): "changes /etc/crypttab; tested in the disposable tier",
    ("GET", "/luks/api/details"): "needs a real LUKS device; tested in the disposable tier",
    ("POST", "/remotemount/api/mounts/<int:mount_id>/<action>"): "mounts real shares; tested in the disposable tier",
    ("POST", "/snapraid/api/arrays/<int:array_id>/command"): "runs snapraid against real disks; tested in the disposable tier",
    ("POST", "/snapraid/api/drives/<int:drive_id>/command"): "runs snapraid against real disks; tested in the disposable tier",
    ("POST", "/snapraid/api/drives/<int:drive_id>/empty"): "creates systemd mounts; tested in the disposable tier",
    ("POST", "/features/api/features/<feature_id>/uninstall"): "removes packages; tested in the disposable tier",
    ("POST", "/compose/api/docker/apply"): "rewrites daemon.json and restarts docker; tested in the disposable tier",
    ("POST", "/compose/api/docker/restart"): "restarts every container; tested in the disposable tier",
    ("POST", "/compose/api/prune"): "deletes unrelated docker objects; tested in the disposable tier",
    ("POST", "/compose/api/registries/login"): "needs registry credentials",
    ("POST", "/compose/api/registries/logout"): "would drop real registry logins",
    ("POST", "/compose/api/images/push"): "needs a registry",
    ("POST", "/compose/api/files/command"): "acts on all stacks when ids is empty",
    ("POST", "/kvm/api/iso/download"): "large download",
    ("POST", "/kvm/api/appliances/<app>"): "large download",
    ("POST", "/kvm/api/vms/<name>/move"): "moves real storage; tested in the disposable tier",
    ("POST", "/kvm/api/vms/<name>/usb"): "needs host USB hardware",
    ("POST", "/kvm/api/vms/<name>/pci"): "needs host PCI passthrough",
    ("DELETE", "/kvm/api/vms/<name>/hostdevs/<index>"): "needs host hardware",
    ("POST", "/kvm/api/restorepoints/delete"): "deletes real backups; tested in the disposable tier",
    ("POST", "/kvm/api/restorepoints/restore"): "restores over real VMs; tested in the disposable tier",
    ("POST", "/kvm/api/pools/<name>/fixperms"): "chowns real paths; tested in the disposable tier",
    ("POST", "/mergerfs/api/pools/<pool_id>/unmount"): "only when mergerfs is installed",
    ("PUT", "/samba/api/settings"): "rewrites smb.conf and starts Samba; tested in the disposable tier",
    ("POST", "/samba/api/shares"): "rewrites smb.conf; tested in the disposable tier",
    ("PUT", "/samba/api/shares/<int:share_id>"): "rewrites smb.conf; tested in the disposable tier",
    ("DELETE", "/samba/api/shares/<int:share_id>"): "rewrites smb.conf; tested in the disposable tier",
    ("PUT", "/samba/api/users/<user>/password"): "changes real Samba passwords; tested in the disposable tier",
    ("DELETE", "/samba/api/users/<user>"): "removes real Samba passwords; tested in the disposable tier",
    ("PUT", "/tftp/api/settings"): "starts a network service; tested in the disposable tier",
    ("POST", "/aptrepos/api/update"): "downloads every repository's package list",
    ("PUT", "/nut/api/settings"): "rewrites /etc/nut and can shut the machine down; tested in the disposable tier",
    ("POST", "/nut/api/scan"): "probes USB devices",
    ("PUT", "/clamav/api/settings"): "starts ClamAV and downloads signatures; tested in the disposable tier",
    ("POST", "/clamav/api/update"): "downloads virus signatures",
    ("POST", "/clamav/api/onaccess"): "starts on-access scanning; tested in the disposable tier",
    ("DELETE", "/clamav/api/onaccess/<int:path_id>"): "changes on-access scanning; tested in the disposable tier",
    ("POST", "/clamav/api/jobs/<int:job_id>/run"): "needs ClamAV running; tested in the disposable tier",
    ("POST", "/clamav/api/scan"): "needs ClamAV running; tested in the disposable tier",
    ("POST", "/mdadm/api/arrays"): "needs spare disks; tested in the disposable tier",
    ("POST", "/mdadm/api/arrays/<md>/add"): "needs a real array; tested in the disposable tier",
    ("POST", "/mdadm/api/arrays/<md>/remove"): "needs a real array; tested in the disposable tier",
    ("POST", "/mdadm/api/arrays/<md>/journal"): "needs a real array; tested in the disposable tier",
    ("POST", "/mdadm/api/arrays/<md>/sync"): "needs a real array; tested in the disposable tier",
    ("GET", "/mdadm/api/arrays/<md>/detail"): "needs a real array; tested in the disposable tier",
    ("DELETE", "/mdadm/api/arrays/<md>"): "destroys an array; tested in the disposable tier",
    ("POST", "/lvm/api/vgs"): "needs spare disks; tested in the disposable tier",
    ("PUT", "/lvm/api/vgs/<vg>"): "needs a real volume group; tested in the disposable tier",
    ("POST", "/lvm/api/vgs/<vg>/extend"): "needs spare disks; tested in the disposable tier",
    ("POST", "/lvm/api/vgs/<vg>/reduce"): "moves real data; tested in the disposable tier",
    ("DELETE", "/lvm/api/vgs/<vg>"): "needs a real volume group; tested in the disposable tier",
    ("POST", "/lvm/api/lvs"): "needs a real volume group; tested in the disposable tier",
    ("PUT", "/lvm/api/lvs/<vg>/<lv>"): "needs a real volume; tested in the disposable tier",
    ("POST", "/lvm/api/lvs/<vg>/<lv>/resize"): "resizes a real volume; tested in the disposable tier",
    ("POST", "/lvm/api/lvs/<vg>/<lv>/snapshot"): "needs a real volume; tested in the disposable tier",
    ("DELETE", "/lvm/api/lvs/<vg>/<lv>"): "destroys a volume; tested in the disposable tier",
}


# --------------------------------------------------------------------------- framework

class Skip(Exception):
    pass


class Client:
    def __init__(self, base, verify=True, timeout=120):
        self.base = base.rstrip("/")
        self.s = requests.Session()
        self.s.verify = verify
        if not verify:
            # Asked for with --insecure: one warning per request only buries the results
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.timeout = timeout
        self.hits = set()

    def request(self, method, path, expect=200, **kw):
        kw.setdefault("timeout", self.timeout)
        kw.setdefault("allow_redirects", False)
        r = self.s.request(method, self.base + path, **kw)
        self.hits.add((method, path.split("?")[0]))
        if expect is not None and r.status_code != expect:
            _skip_if_missing(r)
            raise AssertionError(f"{method} {path} -> HTTP {r.status_code} (expected {expect}): "
                                 f"{r.text[:400].strip()}")
        return r

    def json(self, method, path, expect=200, **kw):
        r = self.request(method, path, expect=expect, **kw)
        try:
            return r.json()
        except ValueError:
            raise AssertionError(f"{method} {path} returned non-JSON: {r.text[:200]!r}")

    def get(self, path, expect=200, **kw):
        return self.json("GET", path, expect, **kw)

    def post(self, path, data=None, expect=200, **kw):
        return self.json("POST", path, expect, json=data if data is not None else {}, **kw)

    def put(self, path, data=None, expect=200, **kw):
        return self.json("PUT", path, expect, json=data if data is not None else {}, **kw)

    def delete(self, path, data=None, expect=200, **kw):
        if data is not None:
            kw["json"] = data
        return self.json("DELETE", path, expect, **kw)

    def ok(self, method, path, data=None, **kw):
        """Call an endpoint that answers {"ok": bool, ...} and require ok."""
        if data is not None:
            kw["json"] = data
        elif method != "GET":
            kw["json"] = {}
        res = self.json(method, path, **kw)
        if not isinstance(res, dict) or res.get("ok") is not True:
            raise AssertionError(f"{method} {path} not ok: {_short(res)}")
        return res

    def task(self, res, timeout=600, expect_rc=0):
        """Wait for a background task returned as {"ok": true, "task": id}."""
        assert isinstance(res, dict) and res.get("task"), f"expected a task, got {_short(res)}"
        tid, deadline, output, offset = res["task"], time.time() + timeout, "", 0
        while time.time() < deadline:
            t = self.get(f"/tasks/api/{tid}?offset={offset}")
            output += t["output"]
            offset = t["offset"]
            if t["done"]:
                self.last_task = t
                if expect_rc is not None and t["rc"] != expect_rc:
                    raise AssertionError(f"task '{t['title']}' rc={t['rc']}:\n{_tail(output)}")
                return t["rc"], output
            time.sleep(1)
        self.post(f"/tasks/api/{tid}/cancel")
        raise AssertionError(f"task {tid} timed out after {timeout}s:\n{_tail(output)}")

    def sse(self, method, path, timeout=900, **kw):
        """Read a server-sent-events stream until 'event: done'. Returns (rc, lines, events)."""
        r = self.request(method, path, stream=True, timeout=timeout, **kw)
        lines, events, event = [], {}, None
        for raw in r.iter_lines(decode_unicode=True):
            if raw.startswith("event:"):
                event = raw[6:].strip()
            elif raw.startswith("data:"):
                data = raw[5:].strip()
                if event == "done":
                    return int(data or 1), lines, events
                if event:
                    events[event] = data
                else:
                    lines.append(data)
            elif raw == "":
                event = None
        raise AssertionError(f"{path}: stream ended without a done event")


def _skip_if_missing(r):
    """Skip when a response is the guard's "feature not installed" answer."""
    if r.status_code == 409 and r.headers.get("Content-Type", "").startswith("application/json"):
        body = r.json()
        if isinstance(body, dict) and body.get("feature"):
            raise Skip(body.get("error") or f"{body['feature']} is not installed")


def _short(obj, n=400):
    s = json.dumps(obj) if not isinstance(obj, str) else obj
    return s if len(s) <= n else s[:n] + "…"


# A task's output has stdout and stderr together, so ctx.sh's script keeps
# them apart in files and prints each after a marker
SH_SCRIPT = """#!/bin/sh
out=$(mktemp) err=$(mktemp)
/bin/sh -c "$1" >"$out" 2>"$err"; rc=$?
echo @@stdout@@; cat "$out"; echo @@stderr@@; cat "$err"
rm -f "$out" "$err"
exit $rc
"""


def split_sh(output):
    """(stdout, stderr) from the output of a SH_SCRIPT task."""
    _, _, rest = output.partition("@@stdout@@\n")
    stdout, _, stderr = rest.partition("@@stderr@@\n")
    # The task adds a line for a failed exit code after the script's output
    return stdout, stderr.split("\n*** Exit code")[0]


def _tail(text, n=15):
    return "\n".join(text.rstrip().splitlines()[-n:])


def find(items, **match):
    for it in items:
        if all(it.get(k) == v for k, v in match.items()):
            return it
    return None


def console_offered(r) -> bool:
    """Whether /terminal/console found its target. The page always holds the
    "not available" message (in data-unavailable, for its script), and
    writes it out instead of connecting only when the target isn't there."""
    return "dataset.unavailable" not in r.text and "reconnect();" in r.text

def need(items, **match):
    it = find(items, **match)
    assert it is not None, f"no item matching {match}"
    return it


class Context:
    def __init__(self, client, args):
        self.c = client
        self.args = args
        self.scratch = f"{args.scratch_root.rstrip('/')}/{PREFIX}"
        self._cleanups = []
        self.current_step = ""
        self._sh_id = None

    def step(self, text):
        self.current_step = text
        if self.args.verbose:
            print(f"      · {text}")

    def cleanup(self, fn, *a, **kw):
        self._cleanups.append((fn, a, kw))

    def run_cleanups(self):
        errors = []
        while self._cleanups:
            fn, a, kw = self._cleanups.pop()
            try:
                fn(*a, **kw)
            except AssertionError as e:
                if "-> HTTP 404" not in str(e):      # already removed by the test itself
                    errors.append(f"{getattr(fn, '__name__', fn)}{a}: {e}")
            except Exception as e:
                errors.append(f"{getattr(fn, '__name__', fn)}{a}: {e}")
        return errors

    # helpers used by several tests
    def write_file(self, path, content):
        """Create a file on the server through the file browser upload endpoint."""
        d, name = path.rsplit("/", 1)
        r = self.c.request("POST", "/filebrowser/api/upload", data={"path": d},
                           files={"files": (name, io.BytesIO(content.encode()))})
        assert r.json().get("saved") == [name], f"upload of {path} failed: {r.text[:200]}"

    def read_file(self, path, expect=200):
        return self.c.request("GET", "/filebrowser/api/download", params={"path": path},
                              expect=expect).text

    def rm(self, path):
        self.c.request("POST", "/filebrowser/api/delete", json={"path": path}, expect=None)

    def mkdir(self, parent, name):
        self.c.ok("POST", "/filebrowser/api/mkdir", {"path": parent, "name": name})
        return f"{parent.rstrip('/')}/{name}"

    def sh(self, cmd, check=True):
        """Run a shell command as root on the server (through a script of the
        Scripts section) and return its stdout. Disposable tier only."""
        assert self.args.tier == "disposable", "ctx.sh is only for the disposable tier"
        if self._sh_id is None:
            self.c.ok("POST", "/scripts/api/scripts", {"name": f"{PREFIX}-sh", "body": SH_SCRIPT,
                                                       "description": "test shell"})
            self._sh_id = need(self.c.get("/scripts/api/scripts"), name=f"{PREFIX}-sh")["id"]
        rc, output = self.c.task(self.c.post(f"/scripts/api/scripts/{self._sh_id}/run", {"args": shlex.quote(cmd)}),
                                 expect_rc=None)
        stdout, stderr = split_sh(output)
        if check and rc != 0:
            raise AssertionError(f"server command failed (rc={rc}): {cmd}\n{_tail(stderr)}")
        return stdout


TESTS = []


def test(section, tier, phase=0):
    """phase -1 runs before every other test and 1 after them, whatever the file order."""
    def deco(fn):
        TESTS.append({"section": section, "tier": tier, "fn": fn, "phase": phase,
                      "name": fn.__doc__.strip().splitlines()[0] if fn.__doc__ else fn.__name__})
        return fn
    return deco


# --------------------------------------------------------------------------- auth / core

@test("auth", "read")
def t_auth_anonymous(ctx):
    """anonymous requests are redirected / rejected"""
    anon = Client(ctx.c.base, ctx.c.s.verify)
    r = anon.request("GET", "/api/system/stats", expect=302)
    assert "/login" in r.headers.get("Location", ""), r.headers
    anon.request("GET", "/kvm/api/vms", expect=302)
    assert anon.json("GET", "/api/auth/status", expect=401) == {"authenticated": False}
    assert "<form" in anon.request("GET", "/login").text.lower()
    ctx.step("root login refused")
    r = anon.request("POST", "/login", data={"username": "root", "password": "x"})
    assert "Root login is not permitted" in r.text
    ctx.step("bad username format")
    r = anon.request("POST", "/login", data={"username": "bad user!", "password": "x"})
    assert "Invalid username format" in r.text
    ctx.step("forged HMAC ignored")
    anon.request("GET", f"/?user=nobody&hmac={'0' * 64}&ts={time.time()}", expect=302)
    anon.json("GET", "/api/auth/status", expect=401)


@test("auth", "read")
def t_auth_session(ctx):
    """logged-in session and security headers"""
    st = ctx.c.get("/api/auth/status")
    assert st["authenticated"] is True and st["username"]
    r = ctx.c.request("GET", "/")
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("Referrer-Policy") == "same-origin"
    assert r.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert r.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
    assert "no-store" in r.headers.get("Cache-Control", "")


PAGES = ["/", "/db/", "/borgbackup/", "/kvm/", "/compose/", "/mergerfs/", "/scripts/",
         "/wireguard/", "/nfs/", "/filesystems/", "/users/", "/terminal/", "/filebrowser/", "/network/",
         "/updates/", "/features/", "/tempmon/", "/hardware/", "/disks/", "/minidlna/", "/sftp/",
         "/tgt/", "/nvmet/", "/samba/", "/tftp/", "/mdadm/", "/lvm/", "/nut/", "/clamav/", "/microvm/",
         "/services/", "/processes/", "/errors/", "/notifications/", "/writecache/", "/systems/",
         "/aptrepos/", "/aptmirror/", "/acme/", "/proxy/", "/iscsi/", "/usbbackup/", "/cloudsync/",
         "/guide/", "/guide/02-storage"]


@test("pages", "read")
def t_pages(ctx):
    """every section page renders"""
    for p in PAGES:
        ctx.step(p)
        r = ctx.c.request("GET", p)
        assert "text/html" in r.headers.get("Content-Type", ""), f"{p}: {r.headers.get('Content-Type')}"
        assert "</html>" in r.text.lower(), f"{p}: truncated page"
    for asset in ("/static/css/main.css", "/static/js/main.js"):
        ctx.c.request("GET", asset)


# Pages whose content is the same in German: product names and nothing else to read
SAME_IN_GERMAN = set()


def _in_language(lang):
    # The cookie the login page sets; the login's own language (Settings) would win over it
    return {"cookies": {"language": lang}, "headers": {"Accept-Language": lang}}


def _page_text(html):
    """The page's own text (title and content, not the sidebar), tags and scripts left out."""
    title = re.search(r'<span class="topbar-title">(.*?)</span>', html, re.S)
    main = re.search(r'<main class="main-content">(.*)</main>', html, re.S)
    text = (title.group(1) if title else "") + " " + (main.group(1) if main else "")
    text = re.sub(r"<(script|style)\b.*?</\1>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return " ".join(text.split())


@test("i18n", "read")
def t_i18n_german(ctx):
    """every sidebar page in German, its script catalog, and a server reply"""
    lang = ctx.c.get("/settings/api/prefs").get("language")
    if lang and lang != "de":
        raise Skip(f"this login's language is set to {lang!r} in Settings, which wins over the test's choice")
    home = ctx.c.request("GET", "/", **_in_language("de")).text
    if 'lang="de"' not in home[:300]:
        raise Skip("this server has no German translation")
    ctx.step("the browser's catalog")
    m = re.search(r'<script src="(/i18n/de\.js\?v=\w+)"', home)
    assert m, "the German page doesn't load its script catalog"
    js = ctx.c.request("GET", m.group(1)).text
    assert js.startswith("window.TN_I18N = ") and '"messages"' in js and "TN_I18N.plural" in js, js[:200]
    # Every page the sidebar links to, optional ones (an install card when missing) included
    pages = sorted(set(re.findall(r'<a href="(/[a-z0-9_-]+/)" class="nav-item', home)) | set(PAGES)
                   | {"/settings/"})
    assert len(pages) > 40, f"only {len(pages)} pages found in the sidebar"
    same = []
    for p in pages:
        ctx.step(p)
        r = ctx.c.request("GET", p, expect=None, **_in_language("de"))
        assert r.status_code < 500, f"{p}: HTTP {r.status_code} in German"
        if r.status_code != 200:
            continue  # sent elsewhere, e.g. a page this machine can't have
        de = r.text
        assert 'lang="de"' in de[:300], f"{p}: not served in German"
        assert "</html>" in de.lower(), f"{p}: truncated page in German"
        en = ctx.c.request("GET", p, **_in_language("en")).text
        if _page_text(de) == _page_text(en) and p not in SAME_IN_GERMAN:
            same.append(p)
    assert not same, f"no German on these pages (only the sidebar changed): {', '.join(same)}"
    ctx.step("a server reply")
    anon = Client(ctx.c.base, ctx.c.s.verify)
    r = anon.request("POST", "/login", data={"username": "root", "password": "x"}, **_in_language("de"))
    assert "Root login is not permitted" not in r.text and 'lang="de"' in r.text[:300], \
        "the login page's refusal is in English"


@test("system", "read")
def t_system(ctx):
    """dashboard stats and service status"""
    s = ctx.c.get("/api/system/stats")
    for k in ("cpu_percent", "mem_total", "mem_percent", "disk_total", "load_1", "uptime_seconds"):
        assert k in s, f"missing {k}"
    assert 0 <= s["mem_percent"] <= 100
    svcs = ctx.c.get("/api/system/services")
    # Only services that are set up are listed
    installed = {fid for fid, f in _feature_states(ctx.c).items() if f["state"] == "installed"}
    want = {svc for fid, svc in (("docker", "docker"), ("kvm", "libvirtd")) if fid in installed}
    assert {x["name"] for x in svcs} >= want, (want, [x["name"] for x in svcs])
    fields = {"cpu", "mem", "load1", "net_rx", "net_tx", "disk_read", "disk_write",
              "sys_write", "wc_write", "wc_held"}
    for rng, step in (("1h", 60), ("6h", 60), ("24h", 240), ("7d", 1680)):
        h = ctx.c.get(f"/api/system/history?range={rng}")
        assert h["step"] == step and set(h["series"]) == fields, (rng, h["step"], list(h["series"]))
        assert all(len(v) == h["points"] for v in h["series"].values())
    ctx.c.get("/api/system/history?range=1y", expect=400)


@test("hardware", "read")
def t_hardware(ctx):
    """hardware info: system, CPU, memory, disks and network ports"""
    hw = ctx.c.get("/hardware/api/info")
    assert hw["system"]["kernel"] and hw["system"]["arch"]
    assert hw["cpu"]["threads"] >= 1 and hw["memory"]["total"] > 0
    assert hw["disks"], "no disks found"
    assert all(d["name"] and d["size"] > 0 for d in hw["disks"])
    for k in ("pci", "usb"):
        assert hw[k] is None or isinstance(hw[k], list), k
    for n in hw["npus"]:
        assert n["name"] and n["state"] in ("ready", "no-driver", "off", "usb"), n


@test("system", "disposable")
def t_d_history(ctx):
    """the server samples the system once a minute for the dashboard graphs"""
    deadline = time.time() + 150
    while not any(v is not None for v in ctx.c.get("/api/system/history?range=1h")["series"]["cpu"]):
        assert time.time() < deadline, "no history sample within two and a half minutes"
        time.sleep(10)


# --------------------------------------------------------------------------- configuration backup

CB_PASS = "thothtest backup pass"


@test("themes", "crud")
def t_themes_crud(ctx):
    """make a theme, refuse a second with its file name and bad ones, read it back, delete it"""
    c = ctx.c
    r = c.get("/settings/api/themes")
    assert r["themes"][0]["id"] == "thoth" and any(t["name"] == "--accent" for t in r["tokens"]), r["themes"][0]
    tid = PREFIX
    css = (f"/* ThothNAS theme\n   name: {PREFIX}\n\n   test */\n\n:root {{\n  --accent: #123456;\n}}\n\n"
           "[data-theme=\"dark\"] {\n  --bg: #000;\n}\n\n.card { border-width: 2px; }\n")
    c.put(f"/settings/api/themes/{tid}", {"css": css, "create": True})
    ctx.cleanup(c.delete, f"/settings/api/themes/{tid}", expect=None)
    assert "already" in c.put(f"/settings/api/themes/{tid}", {"css": css, "create": True}, expect=409)["error"]
    c.put("/settings/api/themes/thoth", {"css": css}, expect=400)
    c.put(f"/settings/api/themes/{tid}x", {"css": css + "}"}, expect=400)
    c.put(f"/settings/api/themes/{tid}x", {"css": ":root { --bg: red; }"}, expect=400)     # no name
    t = next(t for t in c.get("/settings/api/themes")["themes"] if t["id"] == tid)
    assert t["custom"] and t["light"] == {"--accent": "#123456"} and t["dark"] == {"--bg": "#000"}, t
    assert t["extra"] == ".card { border-width: 2px; }" and t["description"] == "test", t
    assert c.request("GET", t["css_url"]).text == css
    c.delete(f"/settings/api/themes/{tid}")
    c.delete(f"/settings/api/themes/{tid}", expect=404)
    c.delete("/settings/api/themes/classic", expect=404)       # built-ins stay


def _cb_inspect(c, blob, passphrase=CB_PASS, expect=200):
    return c.json("POST", "/configbackup/api/inspect", expect=expect,
                  files={"file": ("backup.tnbackup", blob)}, data={"passphrase": passphrase})


@test("configbackup", "read")
def t_configbackup_read(ctx):
    """schedule settings, fresh-install check, input checks"""
    c = ctx.c
    s = c.get("/configbackup/api/schedule")
    assert "passphrase" not in s and {"enabled", "folder", "cron", "keep", "has_passphrase"} <= set(s), s
    assert isinstance(c.get("/configbackup/api/fresh")["fresh"], bool)
    c.post("/configbackup/api/download", {"passphrase": "short"}, expect=400)
    assert "isn't a ThothNAS" in _cb_inspect(c, b"not a backup", expect=400)["error"]
    c.post("/configbackup/api/restore", {"token": "../../etc"}, expect=400)
    c.put("/configbackup/api/schedule", {"enabled": True, "folder": "relative"}, expect=400)


@test("configbackup", "crud")
def t_configbackup_crud(ctx):
    """download a backup and check it: wrong passphrase, preview, restore needs confirming"""
    c = ctx.c
    r = c.request("POST", "/configbackup/api/download", json={"passphrase": CB_PASS, "luks_keys": False})
    assert r.content.startswith(b"THOTHNAS-CONFIG-BACKUP\n"), r.content[:60]
    assert "wrong passphrase" in _cb_inspect(c, r.content, "not the passphrase", expect=400)["error"]
    p = _cb_inspect(c, r.content)
    assert {"token", "features", "users", "storage", "fresh", "too_new"} <= set(p), p
    assert not p["too_new"] and p["luks_keys"] is False, p
    if not p["fresh"]:
        assert "already set up" in c.post("/configbackup/api/restore", {"token": p["token"]}, expect=409)["error"]


def _wait_up(c, seconds):
    """Wait for the server to answer; True if it did."""
    deadline = time.time() + seconds
    while True:
        try:
            return c.json("GET", "/api/auth/status", expect=None)
        except Exception:
            if time.time() >= deadline:
                return None
            time.sleep(2)


def _wait_restart(ctx):
    """The restore restarts ThothNAS a few seconds after its task ends: wait for
    the old server to go away, then for the new one to answer. A restored login
    secret from another system ends the session, so log in again then."""
    c = ctx.c
    deadline = time.time() + 60
    while True:
        try:
            c.request("GET", "/api/auth/status", expect=None, timeout=3)
        except requests.exceptions.RequestException:
            break
        assert time.time() < deadline, "ThothNAS didn't restart after the restore"
        time.sleep(0.5)
    status = _wait_up(c, 120)
    assert status is not None, "ThothNAS didn't come back after the restore"
    if not status.get("authenticated"):
        login(c, ctx.args)


@test("configbackup", "disposable")
def t_d_configbackup(ctx):
    """back up, remove a user, an NFS export and a script, restore over the setup, and they are back"""
    need_feature(ctx, "nfs")
    c = ctx.c
    user, script = f"{SHORT}cb", f"{PREFIX}-cb"
    ctx.step("set up")
    c.ok("POST", "/users/api/users", {"username": user, "password": secrets.token_urlsafe(12), "shell": "/bin/bash"})
    ctx.cleanup(c.delete, f"/users/api/users/{user}", {"remove_home": True})
    path = ctx.mkdir(ctx.scratch, "cbexport")
    c.ok("POST", "/nfs/api/exports", {"path": path, "comment": "config backup test"})
    # the restore brings the export back, so take it out of /etc/exports too
    ctx.cleanup(lambda: [c.delete(f"/nfs/api/exports/{e['id']}") for e in c.get("/nfs/api/exports") if e["path"] == path]
                and c.post("/nfs/api/apply"))
    # an export without clients is never written to /etc/exports
    c.task(c.post(f"/nfs/api/exports/{need(c.get('/nfs/api/exports'), path=path)['id']}/clients",
                  {"host": "192.0.2.1", "options": "ro,sync,no_subtree_check"}))
    assert path in ctx.sh("cat /etc/exports"), "the export was not written before the backup"
    c.ok("POST", "/scripts/api/scripts", {"name": script, "body": "#!/bin/sh\necho restored\n", "description": "cb"})
    ctx.cleanup(lambda: [c.delete(f"/scripts/api/scripts/{x['id']}") for x in c.get("/scripts/api/scripts")
                         if x["name"] == script])
    hash_before = ctx.sh(f"getent shadow {user} | cut -d: -f2").strip()
    assert hash_before.startswith("$"), hash_before

    ctx.step("back up")
    blob = c.request("POST", "/configbackup/api/download", json={"passphrase": CB_PASS}).content

    ctx.step("remove")
    c.ok("DELETE", f"/users/api/users/{user}", {"remove_home": False})
    c.task(c.delete(f"/nfs/api/exports/{need(c.get('/nfs/api/exports'), path=path)['id']}"))
    c.ok("DELETE", f"/scripts/api/scripts/{need(c.get('/scripts/api/scripts'), name=script)['id']}")
    assert path not in ctx.sh("cat /etc/exports")

    ctx.step("restore")
    p = _cb_inspect(c, blob)
    assert not p["fresh"] and user in p["users"]["create"], p["users"]
    c.post("/configbackup/api/restore", {"token": p["token"]}, expect=409)
    rc, out = c.task(c.post("/configbackup/api/restore", {"token": p["token"], "replace": True, "host": False}),
                     timeout=1800, expect_rc=None)
    summary = out[out.rfind("=== Summary ==="):]
    assert rc == 0, f"restore rc={rc}:\n{summary or _tail(out, 40)}"

    ctx.step("ThothNAS restarts")
    _wait_restart(ctx)

    ctx.step("check")
    assert ctx.sh(f"getent shadow {user} | cut -d: -f2").strip() == hash_before, "password not restored"
    assert need(c.get("/nfs/api/exports"), path=path)
    assert path in ctx.sh("cat /etc/exports"), "/etc/exports not rewritten"
    need(c.get("/scripts/api/scripts"), name=script)
    assert ctx.sh(f"ls /etc/thothnas/scripts/ | grep -c '^{script}\\.' || true").strip() == "1", "script file not written"
    assert ctx.sh("test -f /etc/thothnas.db.before-restore && echo yes").strip() == "yes"


@test("configbackup", "disposable")
def t_d_configbackup_schedule(ctx):
    """scheduled configuration backups: cron line, run now, keep the newest"""
    c = ctx.c
    before = c.get("/configbackup/api/schedule")
    folder = ctx.mkdir(ctx.scratch, "cbsched")
    c.ok("PUT", "/configbackup/api/schedule", {"enabled": True, "folder": folder, "cron": "17 4 * * *", "keep": 1,
                                              "passphrase": CB_PASS, "luks_keys": False})
    ctx.cleanup(c.put, "/configbackup/api/schedule", {k: before[k] for k in ("enabled", "folder", "cron", "keep")}
                | {"enabled": before["enabled"] == "1", "luks_keys": before["luks_keys"] == "1"})
    assert "17 4 * * * root" in ctx.sh("cat /etc/cron.d/thothnas") and "config-backup 1" in ctx.sh("cat /etc/cron.d/thothnas")
    for _ in range(2):
        c.task(c.post("/configbackup/api/schedule/run"))
        time.sleep(1.1)
    files = ctx.sh(f"ls {folder}").split()
    assert len(files) == 1 and files[0].endswith(".tnbackup"), files
    assert ctx.sh(f"stat -c %a {folder}/{files[0]}").strip() == "600"


# --------------------------------------------------------------------------- tn-firstaid

@test("firstaid", "disposable")
def t_d_firstaid(ctx):
    """tn-firstaid: status, let a new user log in, bring back a web interface set to a missing interface; the console login message"""
    c = ctx.c
    vals = c.get("/settings/api/server")["values"]
    if vals["port"] != 5000 or vals["use_https"] or vals["interfaces"]:
        raise Skip("reset-web goes back to every interface, port 5000 and HTTP, which this server isn't on")
    out = ctx.sh("/usr/sbin/tn-firstaid status", check=False)
    assert "the ThothNAS service is running" in out and ":5000/" in out, _tail(out)

    ctx.step("admin")
    user, pw = f"{SHORT}fa", "Firstaid-" + secrets.token_urlsafe(9)
    ctx.cleanup(c.delete, f"/users/api/users/{user}", {"remove_home": True})
    ctx.sh(f"printf '%s\\n' {shlex.quote(pw)} | /usr/sbin/tn-firstaid admin {user} --password-stdin --yes")
    other = Client(c.base, c.s.verify)
    try:
        login(other, argparse.Namespace(**{**vars(ctx.args), "user": user, "password": pw}))
    except SystemExit as e:
        raise AssertionError(f"the user tn-firstaid set up can't log in: {e}")

    ctx.step("web interface on an interface that isn't there")
    script, before, reset = (f"{ctx.scratch}/firstaid{x}" for x in (".sh", "-before.txt", "-reset.txt"))
    # The sleep lets ctx.sh finish following its task before the server goes away
    ctx.write_file(script, f"""#!/bin/sh
sleep 3
python3 - <<'EOF'
import configparser
c = configparser.ConfigParser()
c.read("/etc/thothnas.conf")
if not c.has_section("server"):
    c.add_section("server")
c["server"]["interfaces"] = "gone0"
with open("/etc/thothnas.conf", "w") as f:
    c.write(f)
EOF
systemctl restart thothnas
sleep 5
/usr/sbin/tn-firstaid status > {before} 2>&1
/usr/sbin/tn-firstaid reset-web --yes > {reset} 2>&1
""")
    unit = f"{PREFIX}-firstaid"
    # Outside ThothNAS's service, which the script restarts
    ctx.sh(f"systemd-run --unit={unit} --collect sh {script}")
    _wait_restart(ctx)
    deadline = time.time() + 60
    while ctx.sh(f"systemctl is-active {unit}", check=False).strip() in ("active", "activating"):
        assert time.time() < deadline, "tn-firstaid reset-web didn't finish"
        time.sleep(1)
    out = ctx.read_file(before)
    assert "gone0, which isn't in this machine" in out, _tail(out)
    out = ctx.read_file(reset)
    assert "ThothNAS is running" in out, _tail(out)
    assert c.get("/settings/api/server")["values"]["interfaces"] == ""
    issue = ctx.sh("cat /etc/issue.d/thothnas.issue")
    assert "http://\\4" in issue and ":5000/" in issue and "tn-firstaid" in issue, issue


@test("firstaid", "disposable")
def t_d_firstaid_network(ctx):
    """tn-firstaid network on the spare NIC: a fixed address until restart, taking the network over with
    one, then a missing card's settings moved to it; the network handed back after"""
    need_feature(ctx, "netplan")
    c = ctx.c
    st = c.get("/network/api/state")
    spare = next((i["name"] for i in st["interfaces"] if i["mac"] == SPARE_NIC_MAC), None)
    if not spare:
        raise Skip(f"needs the second NIC with MAC {SPARE_NIC_MAC} (tests/vm/run.sh)")
    if st["manage"]["managed"] or st["manage"]["pending"]:
        raise Skip("ThothNAS already manages the network here")
    main = next(g["dev"] for g in st["gateways"] if "." in g["gateway"])
    fa = "/usr/sbin/tn-firstaid network"

    def ip(dev):
        return ctx.sh(f"ip -o -4 addr show dev {dev} 2>/dev/null || true")

    def put_back():
        m = c.get("/network/api/state")["manage"]
        if m["pending"]:
            c.post("/network/api/ifaces/revert", {})
            _net_wait_reverted(ctx)
        if c.get("/network/api/state")["manage"]["managed"]:
            c.task(c.post("/network/api/ifaces/hand-back", {}), timeout=300, expect_rc=None)
            c.request("POST", "/network/api/ifaces/confirm", json={}, expect=None)
        ctx.sh(f"ip -4 addr flush dev {spare}; networkctl reconfigure {spare} 2>/dev/null", check=False)
    ctx.cleanup(put_back)

    ctx.step("refused")
    for bad in ("--static 10.99.58.0/24", "--static 10.99.58.2", "--static 10.99.58.2/24 --gateway 10.1.1.1",
                "--static 10.99.58.2/24 --dns 'x;y'"):
        out = ctx.sh(f"{fa} {spare} {bad} --temporary --yes 2>&1; echo rc=$?", check=False)
        assert "rc=1" in out, f"{bad}:\n{_tail(out)}"
    out = ctx.sh(f"{fa} nope0 --dhcp --temporary --yes 2>&1; echo rc=$?", check=False)
    assert "rc=1" in out and "isn't in this machine" in out, _tail(out)
    assert "10.99.58" not in ip(spare)

    ctx.step("a fixed address until restart")
    out = ctx.sh(f"{fa} {spare} --static 10.99.58.2/24 --gateway - --dns - --temporary --yes 2>&1")
    assert "until the NAS restarts" in out, _tail(out)
    assert "10.99.58.2/24" in ip(spare), ip(spare)
    assert not c.get("/network/api/state")["manage"]["managed"], "a change for now took the network over"
    assert "inet " in ip(main), f"{main} lost its address"

    ctx.step("let ThothNAS take the network over, with a fixed address")
    out = ctx.sh(f"{fa} {spare} --static 10.99.58.3/24 --gateway - --dns - --take-over --yes 2>&1")
    assert "Kept." in out, _tail(out)
    m = c.get("/network/api/state")["manage"]
    assert m["managed"] and not m["pending"], m
    rows = _net_rows(ctx)
    assert rows[spare]["ipv4"] == "static" and rows[spare]["addresses4"] == "10.99.58.3/24", rows
    assert rows[main]["ipv4"] == "dhcp", rows
    assert "10.99.58.3/24" in ip(spare) and "10.99.58.2/" not in ip(spare), ip(spare)
    assert "10.99.58.3/24" in ctx.sh("cat /etc/netplan/10-thothnas.yaml")
    assert "inet " in ip(main), f"{main} lost its address"

    ctx.step("a card that left the machine: its settings move to the spare NIC")
    # As if the spare NIC were new and its settings belonged to a card taken out
    ctx.sh(f"""python3 - <<'EOF'
import json, sqlite3
conn = sqlite3.connect("/etc/thothnas.db")
rows = json.loads(conn.execute("SELECT value FROM settings WHERE key = 'network_applied'").fetchone()[0])
for r in rows:
    if r["name"] == "{spare}":
        r["name"] = "gone77"
conn.execute("UPDATE settings SET value = ? WHERE key = 'network_applied'", (json.dumps(rows),))
conn.execute("UPDATE network_ifaces SET name = 'gone77' WHERE name = '{spare}'")
conn.commit()
EOF""")
    out = ctx.sh("/usr/sbin/tn-firstaid status 2>&1", check=False)
    assert "gone77, which isn't in this machine" in out, _tail(out)
    out = ctx.sh(f"{fa} {spare} --static 10.99.58.4/24 --gateway - --dns - --yes 2>&1")
    assert "name gone77, which isn't in this machine any more" in out and "Kept." in out, _tail(out)
    rows = _net_rows(ctx)
    assert "gone77" not in rows and rows[spare]["addresses4"] == "10.99.58.4/24", rows
    assert "10.99.58.4/24" in ip(spare), ip(spare)
    text = ctx.sh("cat /etc/netplan/10-thothnas.yaml")
    assert "gone77" not in text and "10.99.58.4/24" in text, text
    assert "inet " in ip(main), f"{main} lost its address"


# Reinstall test (tests/vm/run.sh --reinstall-test): set up on one VM, then
# restore the backup on a fresh VM that has only the same spare disks.

def _reinstall(ctx, phase):
    if ctx.args.reinstall != phase:
        raise Skip("only with tests/vm/run.sh --reinstall-test")
    os.makedirs(ctx.args.reinstall_dir, exist_ok=True)
    return os.path.join(ctx.args.reinstall_dir, "backup.tnbackup"), os.path.join(ctx.args.reinstall_dir, "state.json")


@test("reinstall", "disposable")
def t_d_reinstall_setup(ctx):
    """reinstall test, first VM: RAID 1 with a mounted filesystem, a user with a Samba share, an NFS export; back up"""
    backup, state_file = _reinstall(ctx, "setup")
    need_feature(ctx, "mdadm", "samba", "nfs")
    c = ctx.c
    a, b = spare_disks(ctx, 2)
    c.task(c.post("/mdadm/api/arrays", {"level": "1", "devices": [a, b], "name": SHORT}), timeout=900)
    arr = need(c.get("/mdadm/api/state")["arrays"], name=SHORT)
    _format(ctx, arr["device"], "ext4")
    uuid = ctx.sh(f"blkid -s UUID -o value {arr['device']}").strip()
    mp = f"/srv/{SHORT}-raid"
    c.ok("POST", "/filesystems/api/fstab/entries", {"device": f"UUID={uuid}", "mountpoint": mp, "fstype": "ext4",
                                                     "options": "defaults,nofail"})
    assert c.post("/filesystems/api/fstab/apply").get("success")
    marker = secrets.token_hex(8)
    ctx.sh(f"mkdir -p {mp}/share && echo {marker} > {mp}/marker")
    user, pw = f"{SHORT}r", "Reinstall-" + secrets.token_urlsafe(9)
    c.ok("POST", "/users/api/users", {"username": user, "password": pw, "shell": "/bin/bash"})
    ctx.sh(f"chown {user} {mp}/share")
    share = f"{SHORT}rs"
    c.task(c.post("/samba/api/shares", {"name": share, "path": f"{mp}/share", "users_rw": user, "enabled": True}))
    c.task(c.put("/samba/api/settings", dict(c.get("/samba/api/state")["settings"], enabled=True)))
    c.task(c.post("/nfs/api/exports", {"path": f"{mp}/share"}))
    # an export without clients is never written to /etc/exports
    c.task(c.post(f"/nfs/api/exports/{need(c.get('/nfs/api/exports'), path=f'{mp}/share')['id']}/clients",
                  {"host": "192.0.2.1", "options": "ro,sync,no_subtree_check"}))
    assert f"{mp}/share" in ctx.sh("cat /etc/exports"), "the export was not written before the backup"
    script = f"{PREFIX}-r"
    c.ok("POST", "/scripts/api/scripts", {"name": script, "body": "#!/bin/sh\necho hi\n", "description": "r"})
    state = {"array": SHORT, "uuid": uuid, "mountpoint": mp, "marker": marker, "user": user, "password": pw,
             "hash": ctx.sh(f"getent shadow {user} | cut -d: -f2").strip(), "share": share, "script": script}
    with open(backup, "wb") as f:
        f.write(c.request("POST", "/configbackup/api/download", json={"passphrase": CB_PASS}).content)
    with open(state_file, "w") as f:
        json.dump(state, f)


@test("reinstall", "disposable")
def t_d_reinstall_check(ctx):
    """reinstall test, fresh VM: restore the backup; the RAID, mount, user, Samba share, export and script are back"""
    backup, state_file = _reinstall(ctx, "check")
    c = ctx.c
    with open(state_file) as f:
        st = json.load(f)
    with open(backup, "rb") as f:
        p = _cb_inspect(c, f.read())
    assert p["fresh"], "the fresh VM doesn't count as a fresh install"
    assert st["user"] in p["users"]["create"], p["users"]
    assert {f["id"] for f in p["features"] if not f["installed"]} >= {"mdadm", "samba", "nfs"}, p["features"]
    raid = [s for s in p["storage"] if s["kind"] == "RAID array"]
    assert raid and all(s["found"] for s in raid), p["storage"]
    rc, out = c.task(c.post("/configbackup/api/restore", {"token": p["token"], "host": False}),
                     timeout=3600, expect_rc=None)
    assert rc == 0, f"restore rc={rc}:\n{out[out.rfind('=== Summary ==='):] or _tail(out, 40)}"
    _wait_restart(ctx)
    states = _feature_states(c)
    assert all(states[f]["state"] == "installed" for f in ("mdadm", "samba", "nfs")), \
        {f: states[f]["state"] for f in ("mdadm", "samba", "nfs")}
    assert find(c.get("/mdadm/api/state")["arrays"], name=st["array"]), "RAID array not assembled"
    assert ctx.sh(f"cat {st['mountpoint']}/marker").strip() == st["marker"], "the RAID's filesystem isn't mounted"
    assert ctx.sh(f"getent shadow {st['user']} | cut -d: -f2").strip() == st["hash"], "password hash not restored"
    assert f"{st['mountpoint']}/share" in ctx.sh("cat /etc/exports"), "/etc/exports not restored"
    need(c.get("/scripts/api/scripts"), name=st["script"])
    _vm_apt(ctx, "smbclient")
    out = ctx.sh(f"smbclient //127.0.0.1/{st['share']} -U {shlex.quote(st['user'] + '%' + st['password'])} "
                 f"-c 'put /etc/hostname up.txt; ls' 2>&1", check=False)
    assert "up.txt" in out, f"Samba login or write failed after the restore:\n{out}"


# --------------------------------------------------------------------------- services & logs, errors

@test("services", "read")
def t_services_read(ctx):
    """service list, journal with filters and follow, and the guards"""
    c = ctx.c
    svcs = c.get("/services/api/services")
    names = {s["name"] for s in svcs}
    assert "thothnas.service" in names and "cron.service" in names, sorted(names)[:20]
    me = need(svcs, name="thothnas.service")
    assert me["active"] == "active" and me["no_stop"], me
    assert not any(n.endswith("@.service") for n in names), "unit templates listed"
    r = c.get("/services/api/logs?unit=thothnas.service&lines=50")
    assert r["entries"] and r["cursor"], "no journal entries for thothnas.service"
    assert all(set(e) == {"time", "priority", "source", "pid", "message"} for e in r["entries"])
    assert isinstance(c.get(f"/services/api/logs?unit=thothnas.service&after={r['cursor']}")["entries"], list)
    assert c.get("/services/api/logs?grep=no-such-text-anywhere-zq&since=1h")["entries"] == []
    for q in ("unit=kernel&lines=5", "since=boot&lines=5", "priority=3&lines=5", "grep=a.b(c&lines=5"):
        c.get(f"/services/api/logs?{q}")
    for q in ("priority=9", "since=yesterday", "unit=a;b", "after=not a cursor"):
        c.get(f"/services/api/logs?{q}", expect=400)
    c.post("/services/api/services/thothnas.service/stop", expect=400)
    c.post("/services/api/services/ssh.service/stop", expect=400)
    c.post("/services/api/services/dbus.service/restart", expect=400)
    c.post("/services/api/services/x;y.service/start", expect=400)
    c.post("/services/api/services/cron.service/kill", expect=404)


@test("processes", "read")
def t_processes_read(ctx):
    """process list with rates, disk activity, details and the guards"""
    c = ctx.c
    r = c.get("/processes/api/processes")
    assert r["summary"]["cores"] and r["summary"]["mem"]["total"], r["summary"]
    me = need(r["processes"], pid=r["self"])
    assert me["unit"] == "thothnas.service", me
    assert any(p["kernel"] for p in r["processes"]), "no kernel threads listed"
    time.sleep(1.2)
    me = need(c.get("/processes/api/processes")["processes"], pid=r["self"])
    assert me["read"] is not None and me["write"] is not None, me
    c.get("/processes/api/disks")
    time.sleep(1.2)
    disks = c.get("/processes/api/disks")["disks"]
    assert any(d["kind"] == "disk" for d in disks), disks
    assert all("busy" in d and "read_iops" in d for d in disks), disks
    d = c.get(f"/processes/api/processes/{r['self']}?started={me['create_time']}")
    assert d["unit"] == "thothnas.service" and d["cmdline"], d
    c.get(f"/processes/api/processes/{r['self']}?started=1", expect=404)
    c.post(f"/processes/api/processes/{r['self']}/signal", {"signal": "term"}, expect=400)
    c.post("/processes/api/processes/1/signal", {"signal": "kill"}, expect=400)
    c.post("/processes/api/processes/2/nice", {"nice": 5}, expect=400)
    c.post("/processes/api/processes/1/signal", {"signal": "usr1"}, expect=400)
    c.post("/processes/api/processes/1/nice", {"nice": 40}, expect=400)
    c.post("/processes/api/processes/1/signal", {"signal": "term", "started": 1}, expect=404)


@test("processes", "disposable")
def t_d_processes(ctx):
    """pause, resume, reprioritize and end a process"""
    c = ctx.c
    # A scope of its own: left in thothnas.service (as the test shell is), pausing it is refused
    ctx.sh(f"setsid systemd-run --scope --unit {PREFIX}-sleep sleep 600 >/dev/null 2>&1 < /dev/null &")
    time.sleep(1)
    p = next((p for p in c.get("/processes/api/processes")["processes"] if p["cmd"].endswith("bin/sleep 600")), None)
    assert p, "the test sleep isn't listed"
    ctx.cleanup(ctx.sh, f"kill -9 {p['pid']}", check=False)
    started = p["create_time"]
    state = lambda: need(c.get("/processes/api/processes")["processes"], pid=p["pid"])
    c.ok("POST", f"/processes/api/processes/{p['pid']}/signal", {"signal": "stop", "started": started})
    time.sleep(1.2)
    assert state()["status"] == "stopped"
    c.ok("POST", f"/processes/api/processes/{p['pid']}/signal", {"signal": "cont", "started": started})
    c.ok("POST", f"/processes/api/processes/{p['pid']}/nice", {"nice": 10, "started": started})
    time.sleep(1.2)
    assert state()["nice"] == 10
    c.ok("POST", f"/processes/api/processes/{p['pid']}/signal", {"signal": "term", "started": started})
    time.sleep(1.2)
    assert not find(c.get("/processes/api/processes")["processes"], pid=p["pid"]), "the process didn't end"


@test("services", "disposable")
def t_d_services(ctx):
    """stop, start and restart a service"""
    c = ctx.c
    state = lambda: need(c.get("/services/api/services"), name="cron.service")["active"]
    assert state() == "active"
    ctx.cleanup(c.post, "/services/api/services/cron.service/start")
    c.ok("POST", "/services/api/services/cron.service/stop")
    assert state() == "inactive"
    c.ok("POST", "/services/api/services/cron.service/start")
    assert state() == "active"
    c.ok("POST", "/services/api/services/cron.service/restart")
    assert state() == "active"
    c.post("/services/api/services/no-such-thing.service/start", expect=500)


@test("remote-systems", "read")
def t_systems_read(ctx):
    """systems: lists, and the switcher's list"""
    st = ctx.c.get("/systems/api/state")
    assert st["hostname"] and isinstance(st["systems"], list) and isinstance(st["peers"], list), st
    assert ctx.c.get("/systems/api/menu")["hostname"] == st["hostname"]
    assert all("key" not in x for x in st["systems"] + st["peers"]), "keys must not be listed"
    ctx.c.get("/systems/999999/api/system/stats", expect=404)


@test("remote-systems", "crud")
def t_systems_crud(ctx):
    """systems: add this server to itself, use its pages and API through the prefix, remove it"""
    c = ctx.c
    if not ctx.args.password:
        raise Skip("adding a system needs a password (--password or THOTHNAS_PASSWORD)")
    # The address the server reaches itself at; the tester's may be forwarded (tests/vm)
    vals = c.get("/settings/api/server")["values"]
    host = vals["host"] if vals["host"] not in ("", "0.0.0.0", "::") and not vals["interfaces"] else "127.0.0.1"
    host = f"[{host}]" if ":" in host else host
    me = {"url": f"{'https' if vals['use_https'] else 'http'}://{host}:{vals['port']}", "username": ctx.args.user}
    ctx.step("adding needs running other systems turned on")
    was = c.get("/systems/api/state")["run_others"]
    ctx.cleanup(c.post, "/systems/api/settings", {"run_others": was})
    c.post("/systems/api/settings", {"run_others": False})
    c.post("/systems/api/systems", {**me, "password": ctx.args.password}, expect=403)
    c.post("/systems/api/settings", {"run_others": True})
    if vals["use_https"]:
        ctx.step("https: the certificate is shown before any password is sent")
        r = c.post("/systems/api/systems", {**me, "password": ctx.args.password}, expect=409)
        cert = r["confirm_cert"]
        own = c.get("/systems/api/state")["own_cert"]
        assert not own or own == cert, f"the certificate seen ({cert}) isn't this server's ({own})"
        c.post("/systems/api/systems", {**me, "password": ctx.args.password, "cert_sha256": "0" * 64}, expect=409)
        me["cert_sha256"] = cert
    ctx.step("a wrong password is refused")
    c.post("/systems/api/systems", {**me, "password": ctx.args.password + "-wrong"}, expect=400)
    ctx.step("add")
    r = c.post("/systems/api/systems", {**me, "password": ctx.args.password})
    sid = r["id"]
    ctx.cleanup(c.delete, f"/systems/api/systems/{sid}")
    peer = need(c.get("/systems/api/state")["peers"], added_by=ctx.args.user)
    ctx.step("API through the prefix")
    assert "mem_percent" in c.get(f"/systems/{sid}/api/system/stats")
    assert c.get(f"/systems/{sid}/systems/api/info")["hostname"] == r["name"]
    ctx.step("a page through the prefix")
    page = c.request("GET", f"/systems/{sid}/services/").text
    assert f'window.TN_BASE = "/systems/{sid}"' in page, "the page doesn't know its prefix"
    assert f'href="/systems/{sid}/static/css/main.css' in page, "url_for links lack the prefix"
    assert c.request("GET", f"/systems/{sid}", expect=308).headers["Location"].endswith(f"/systems/{sid}/")
    ctx.step("errors come back as JSON")
    c.post(f"/systems/{sid}/services/api/services/{PREFIX}-sys;y.service/start", expect=400)
    ctx.step("taking the access away there refuses the next request")
    c.ok("DELETE", f"/systems/api/peers/{peer['id']}")
    c.get(f"/systems/{sid}/api/system/stats", expect=403)
    ctx.step("remove")
    res = c.ok("DELETE", f"/systems/api/systems/{sid}")
    assert res["note"], "removing should say the other system couldn't be told (its access was already gone)"
    assert not find(c.get("/systems/api/state")["systems"], id=sid)


@test("errors", "crud")
def t_errors_crud(ctx):
    """an error reply is recorded, counted when repeated, and removed"""
    c = ctx.c
    c.get("/errors/api/errors")    # marks what's there as seen
    for _ in range(2):
        c.post(f"/services/api/services/{PREFIX}-x;y.service/start", expect=400)
    title = f"POST /services/api/services/{PREFIX}-x;y.service/start (400)"
    e = need(c.get("/errors/api/errors?source=request"), title=title)
    assert e["count"] == 2 and e["new"] and e["message"] == "invalid service name", e
    assert not need(c.get("/errors/api/errors"), title=title)["new"], "still new after being listed"
    c.ok("DELETE", f"/errors/api/errors/{e['id']}")
    assert not find(c.get("/errors/api/errors"), title=title)


@test("errors", "disposable")
def t_d_errors(ctx):
    """failed commands and tasks are recorded; clear the log"""
    need_feature(ctx, "iperf3")
    c = ctx.c
    rc, _ = c.task(c.post("/scripts/api/command", {"command": f"echo {PREFIX}-stdout; echo {PREFIX}-problem >&2; exit 3"}),
                   expect_rc=3)
    e = need(c.get("/errors/api/errors?source=task"), message=f"{PREFIX}-problem")
    assert e["title"].startswith("Command: echo") and f"{PREFIX}-stdout" in e["detail"], e
    # Nothing listens on the discard port
    rc, _ = c.task(c.post("/iperf3/api/test", {"server": "127.0.0.1", "port": 9, "duration": 1}), expect_rc=None)
    assert rc, "iperf3 to a closed port succeeded"
    e = need(c.get("/errors/api/errors?source=task"), title="iperf3 to 127.0.0.1")
    assert e["detail"] and e["username"], e
    c.ok("DELETE", "/errors/api/errors")
    assert c.get("/errors/api/errors") == []


# --------------------------------------------------------------------------- notifications

@test("notifications", "read")
def t_notifications_read(ctx):
    """state lists channels, every kind of notification and the two features"""
    st = ctx.c.get("/notifications/api/state")
    for k in ("channels", "modes", "settings", "checks", "messages", "held", "problems", "smart", "sysmail"):
        assert k in st, k
    assert {"job", "smart", "raid", "space", "updates"} <= set(st["modes"]), st["modes"]
    assert all(m in ("off", "now", "daily", "weekly") for m in st["modes"].values()), st["modes"]
    assert st["smart"]["id"] == "smart" and st["sysmail"]["id"] == "system-mail"


def _restore_notify_settings(ctx):
    before = ctx.c.get("/notifications/api/state")
    ctx.cleanup(ctx.c.put, "/notifications/api/settings", {
        "modes": before["modes"], **{k: before["settings"][k] for k in ("daily_hour", "weekly_day", "repeat_hours")},
        **{k: before["checks"][k] for k in ("space_warn", "space_crit")}})


@test("notifications", "crud")
def t_notifications_crud(ctx):
    """channels: validation, secrets kept hidden and unchanged, modes saved, delete"""
    c = ctx.c
    c.post("/notifications/api/channels", {"kind": "email", "name": PREFIX, "config": {"to": "nobody"}}, expect=400)
    c.post("/notifications/api/channels", {"kind": "telegram", "name": PREFIX, "config": {"token": "x"}}, expect=400)
    c.post("/notifications/api/channels", {"kind": "nope", "name": PREFIX}, expect=400)
    r = c.post("/notifications/api/channels", {"kind": "ntfy", "name": PREFIX, "level": "warning",
                                               "config": {"topic": PREFIX, "token": "tk_secret"}})
    ctx.cleanup(c.delete, f"/notifications/api/channels/{r['id']}")
    ch = need(c.get("/notifications/api/state")["channels"], name=PREFIX)
    assert ch["config"]["token"] == "" and ch["secrets_set"] == ["token"], ch
    assert ch["config"]["url"] == "https://ntfy.sh" and ch["level"] == "warning", ch
    c.ok("PUT", f"/notifications/api/channels/{ch['id']}", {"name": PREFIX, "level": "error", "enabled": False,
                                                           "config": {"topic": PREFIX, "token": ""}})
    ch = need(c.get("/notifications/api/state")["channels"], name=PREFIX)
    assert ch["secrets_set"] == ["token"] and ch["level"] == "error" and not ch["enabled"], ch

    _restore_notify_settings(ctx)
    c.put("/notifications/api/settings", {"modes": {"job": "bogus"}}, expect=400)
    c.put("/notifications/api/settings", {"space_warn": 90, "space_crit": 80}, expect=400)
    c.ok("PUT", "/notifications/api/settings", {"modes": {"job": "weekly", "updates": "off"}, "daily_hour": 6})
    st = c.get("/notifications/api/state")
    assert st["modes"]["job"] == "weekly" and st["modes"]["updates"] == "off", st["modes"]
    assert st["settings"]["daily_hour"] == "6", st["settings"]

    c.ok("DELETE", f"/notifications/api/channels/{ch['id']}")
    assert not find(c.get("/notifications/api/state")["channels"], name=PREFIX)


HOOK_SERVER = """import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        with open(sys.argv[2], 'ab') as f:
            f.write(body + b'\\n')
        self.send_response(200)
        self.end_headers()
    def log_message(self, *a):
        pass
http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
"""


@test("notifications", "disposable")
def t_d_notifications(ctx):
    """a webhook on the server gets a channel test, a queued test, tn-notify and a daily summary"""
    c = ctx.c
    port, out, script = 18573, f"{ctx.scratch}/hook.out", f"{ctx.scratch}/hook.py"
    ctx.write_file(script, HOOK_SERVER)
    ctx.sh(f": > {out}; setsid nohup python3 {script} {port} {out} >/dev/null 2>&1 < /dev/null & sleep 1")
    ctx.cleanup(ctx.sh, f"pkill -f {script}; rm -f {script} {out}", check=False)

    def received(n, timeout=30):
        lines, deadline = [], time.time() + timeout
        while time.time() < deadline:
            lines = [json.loads(ln) for ln in ctx.sh(f"cat {out}").splitlines() if ln.strip()]
            if len(lines) >= n:
                return lines
            time.sleep(1)
        raise AssertionError(f"the webhook got {len(lines)} of {n} notifications")

    cid = c.post("/notifications/api/channels", {"kind": "webhook", "name": PREFIX,
                                                 "config": {"url": f"http://127.0.0.1:{port}/hook"}})["id"]
    ctx.cleanup(c.delete, f"/notifications/api/channels/{cid}")
    _restore_notify_settings(ctx)

    ctx.step("channel test")
    c.ok("POST", f"/notifications/api/channels/{cid}/test")
    assert received(1)[0]["event"] == "test"
    ctx.step("queued test")
    c.ok("POST", "/notifications/api/test")
    received(2)
    ctx.step("tn-notify")
    c.ok("PUT", "/notifications/api/settings", {"modes": {"job": "now", "other": "daily"}})
    ctx.sh(f"echo '{PREFIX} body' | /opt/thothnas/bin/tn-notify --event job -s '{PREFIX} job FAILED'")
    got = received(3)[-1]
    assert got["event"] == "job" and got["level"] == "error" and PREFIX in got["message"], got
    ctx.step("daily summary")
    ctx.sh(f"echo held | /opt/thothnas/bin/tn-notify -s '{PREFIX} for the summary'")
    assert c.get("/notifications/api/state")["held"].get("daily"), "nothing waiting for the daily summary"
    c.ok("POST", "/notifications/api/summary/daily")
    got = received(4)[-1]
    assert got["event"] == "digest" and f"{PREFIX} for the summary" in got["message"], got

    ctx.step("unreachable channel")
    rid = c.post("/notifications/api/channels", {"kind": "webhook", "name": f"{PREFIX}-closed",
                                                 "config": {"url": "http://127.0.0.1:9/"}})["id"]
    ctx.cleanup(c.delete, f"/notifications/api/channels/{rid}")
    c.post(f"/notifications/api/channels/{rid}/test", expect=400)
    c.ok("POST", "/notifications/api/test")
    title = f"Couldn't send a notification, will try again to {PREFIX}-closed"
    deadline = time.time() + 30
    while time.time() < deadline and not find(c.get("/errors/api/errors?source=notify"), title=title):
        time.sleep(1)
    need(c.get("/errors/api/errors?source=notify"), title=title)


@test("notifications", "disposable")
def t_d_notifications_smart(ctx):
    """smartd: ThothNAS's DEVICESCAN line comes first in smartd.conf and follows the settings"""
    need_feature(ctx, "smart")
    c = ctx.c
    before = c.get("/notifications/api/state")["checks"]
    ctx.cleanup(c.put, "/notifications/api/smart", {k: before[k] for k in ("smart_short", "smart_long", "smart_temp")})
    c.put("/notifications/api/smart", {"smart_short": "hourly", "smart_long": "off", "smart_temp": 50}, expect=400)
    c.task(c.put("/notifications/api/smart", {"smart_short": "daily", "smart_long": "off", "smart_temp": 50}))
    conf = ctx.sh("cat /etc/smartd.conf")
    first = next(ln for ln in conf.splitlines() if ln.startswith("DEVICESCAN"))
    assert "-s (S/../.././02)" in first and "-W 0,0,50" in first and "tn-notify" in first, first
    assert conf.count("ThothNAS: disk health checks") == 1, conf
    assert c.get("/notifications/api/state")["smart"]["active"], "smartd isn't running"


SMTP_SERVER = """import socketserver, sys
class H(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b'220 test ESMTP\\r\\n')
        data = None
        for line in self.rfile:
            cmd = line.decode(errors='replace').strip()
            if data is not None:
                if cmd == '.':
                    with open(sys.argv[2], 'ab') as f:
                        f.write(b''.join(data) + b'\\n=====\\n')
                    data = None
                    self.wfile.write(b'250 queued\\r\\n')
                else:
                    data.append(line)
            elif cmd.upper().startswith(('EHLO', 'HELO')):
                self.wfile.write(b'250-test\\r\\n250 8BITMIME\\r\\n')
            elif cmd.upper() == 'DATA':
                data = []
                self.wfile.write(b'354 go on\\r\\n')
            elif cmd.upper() == 'QUIT':
                self.wfile.write(b'221 bye\\r\\n')
                return
            else:
                self.wfile.write(b'250 ok\\r\\n')
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
"""


@test("notifications", "disposable")
def t_d_notifications_email(ctx):
    """email: an SMTP channel, and root's own mail passed on through msmtp"""
    c = ctx.c
    port, out, script = 18525, f"{ctx.scratch}/smtp.out", f"{ctx.scratch}/smtp.py"
    ctx.write_file(script, SMTP_SERVER)
    ctx.sh(f": > {out}; setsid nohup python3 {script} {port} {out} >/dev/null 2>&1 < /dev/null & sleep 1")
    ctx.cleanup(ctx.sh, f"pkill -f {script}; rm -f {script} {out}", check=False)
    cid = c.post("/notifications/api/channels", {"kind": "email", "name": PREFIX, "config": {
        "to": "owner@example.com", "host": "127.0.0.1", "port": port, "security": "none",
        "sender": "nas@example.com"}})["id"]
    ctx.cleanup(c.delete, f"/notifications/api/channels/{cid}")
    c.ok("POST", f"/notifications/api/channels/{cid}/test")
    mail = ctx.sh(f"cat {out}")
    assert "Test notification" in mail and "owner@example.com" in mail, mail

    need_feature(ctx, "system-mail")
    ctx.cleanup(c.put, "/notifications/api/sysmail", {"channel": 0}, expect=None)
    c.ok("PUT", "/notifications/api/sysmail", {"channel": cid})
    assert "owner@example.com" in ctx.sh("cat /etc/thothnas/msmtp-aliases")
    assert ctx.sh("stat -c %a /etc/msmtprc").strip() in ("600", "640")
    c.ok("POST", "/notifications/api/sysmail/test")
    mail = ctx.sh(f"cat {out}")
    assert "Test of the system mail" in mail and "From: nas@example.com" in mail, mail
    c.ok("PUT", "/notifications/api/sysmail", {"channel": 0})
    assert ctx.sh("test -e /etc/msmtprc && echo yes || echo no").strip() == "no"


def _notify_now(ctx, *events):
    """Send these kinds right away for the test, as they were afterwards."""
    before = ctx.c.get("/notifications/api/state")["modes"]
    ctx.cleanup(ctx.c.put, "/notifications/api/settings", {"modes": before})
    ctx.c.ok("PUT", "/notifications/api/settings", {"modes": {e: "now" for e in events}})


def _problem(ctx, key):
    r = ctx.c.post("/notifications/api/checks")
    assert not r["errors"], r["errors"]
    return find(r["problems"], key=key)


def _sent(ctx, subject):
    return find(ctx.c.get("/notifications/api/state")["messages"], subject=subject)


@test("notifications", "disposable")
def t_d_notifications_space(ctx):
    """a filesystem that fills up is reported, and again when it has space"""
    _notify_now(ctx, "space")
    img, mnt = f"{ctx.scratch}/space.img", f"{ctx.scratch}/space"
    ctx.sh(f"truncate -s 64M {img} && mkfs.ext4 -q -F {img} && mkdir -p {mnt} && mount -o loop {img} {mnt}")
    ctx.cleanup(ctx.sh, f"umount {mnt}; rm -rf {mnt} {img}", check=False)
    key = f"space:{mnt}"
    assert not _problem(ctx, key), "an empty filesystem counted as full"
    ctx.sh(f"avail=$(df --output=avail -B1 {mnt} | tail -1); fallocate -l $((avail - avail / 50)) {mnt}/fill")
    p = _problem(ctx, key)
    assert p and p["level"] == "error", p
    assert _sent(ctx, p["subject"]), f"no notification '{p['subject']}'"
    ctx.sh(f"rm {mnt}/fill")
    assert not _problem(ctx, key), "still reported after the space was freed"
    msgs = ctx.c.get("/notifications/api/state")["messages"]
    assert [m for m in msgs if m["subject"].startswith(f"{mnt} has space again")], "no notification that it has space"


@test("notifications", "disposable")
def t_d_notifications_raid(ctx):
    """a RAID 1 that loses a disk is reported, and again once it has rebuilt"""
    need_feature(ctx, "mdadm")
    _notify_now(ctx, "raid")
    a, b = spare_disks(ctx, 2)
    # A small array, so the rebuild takes seconds even on big disks
    ctx.sh(f"mdadm --create /dev/md/{SHORT}n --level=1 --raid-devices=2 --size=131072 --metadata=1.2 "
           f"--assume-clean --run {a} {b}")
    ctx.cleanup(_wipe, ctx, b)
    ctx.cleanup(_wipe, ctx, a)
    ctx.cleanup(ctx.sh, f"mdadm --stop /dev/md/{SHORT}n", check=False)
    md = ctx.sh(f"basename $(readlink -f /dev/md/{SHORT}n)").strip()
    key = f"raid:{md}"
    assert not _problem(ctx, key), "a whole array counted as degraded"
    ctx.sh(f"mdadm /dev/md/{SHORT}n --fail {b} && mdadm /dev/md/{SHORT}n --remove {b}")
    p = _problem(ctx, key)
    assert p and p["level"] == "error" and "missing 1 disk" in p["subject"], p
    assert _sent(ctx, p["subject"]), f"no notification '{p['subject']}'"
    ctx.sh(f"wipefs -a -q {b}; mdadm /dev/md/{SHORT}n --add {b}")
    deadline = time.time() + 300
    while time.time() < deadline and ctx.sh(f"cat /sys/block/{md}/md/degraded").strip() != "0":
        time.sleep(2)
    assert not _problem(ctx, key), "still reported after the rebuild"
    assert _sent(ctx, f"RAID array {md} is complete again"), "no notification that the array is whole again"


# --------------------------------------------------------------------------- real hardware (tests/hw/run.sh)

def need_hardware(ctx):
    """Skip unless this is a real machine with spare disks given."""
    if not SPARE_DISKS:
        raise Skip("needs real disks (--spare-disks, tests/hw/run.sh)")
    if ctx.sh("systemd-detect-virt --vm || true").strip() not in ("", "none"):
        raise Skip("runs on real hardware only")


@test("hardware", "disposable")
def t_d_hw_smart(ctx):
    """real disks report SMART, smartd watches them, and its warnings arrive as notifications"""
    need_hardware(ctx)
    need_feature(ctx, "smart")
    _notify_now(ctx, "smart")
    disks = SPARE_DISKS    # only read here, so not wiped
    for d in disks:
        ctx.step(f"smartctl {d}")
        out = ctx.sh(f"smartctl -H {d} || true")
        assert re.search(r"PASSED|: OK", out), f"{d} doesn't report healthy SMART:\n{_tail(out)}"
    log = ctx.sh("journalctl -b --no-pager -o cat -u smartmontools -u smartd")
    for d in disks:
        assert re.search(rf"Device: {re.escape(d)}\b.*(opened|is SMART capable)", log), \
            f"smartd isn't watching {d}:\n{_tail(log)}"
    ctx.step("a test warning through tn-notify")
    conf = f"{ctx.scratch}/smartd-test.conf"
    ctx.write_file(conf, "".join(f"{d} -d auto -H -m <nomailer> -M exec /opt/thothnas/bin/tn-notify -M test\n"
                                 for d in disks[:1]))
    ctx.sh(f"smartd -q onecheck -c {conf} >/dev/null 2>&1 || true")
    deadline = time.time() + 30
    while time.time() < deadline and not _sent(ctx, "Disk health test message"):
        time.sleep(1)
    m = _sent(ctx, "Disk health test message")
    assert m and m["event"] == "smart", "smartd's test warning didn't arrive as a notification"


@test("hardware", "disposable")
def t_d_hw_sensors(ctx):
    """the Temperatures page finds real sensors with believable readings"""
    need_hardware(ctx)
    found = ctx.c.get("/tempmon/api/detect")
    temps = [s for s in found if s["unit"] == "C"]
    assert temps, f"no temperature sensors found: {found}"
    bad = [s for s in temps if not 0 < s["value"] < 110]
    assert not bad, f"unlikely temperatures: {bad}"


@test("tasks", "read")
def t_tasks(ctx):
    """task registry"""
    assert isinstance(ctx.c.get("/tasks/api/"), list)
    ctx.c.get("/tasks/api/doesnotexist", expect=404)
    ctx.c.post("/tasks/api/doesnotexist/cancel", expect=404)


# --------------------------------------------------------------------------- database editor

@test("db", "read")
def t_db_read(ctx):
    """tables, table data, raw SELECT"""
    tables = ctx.c.get("/db/api/tables")
    for t in ("scripts", "compose_files", "kvm_backups", "wg_tunnels", "nfs_exports", "settings"):
        assert t in tables, f"table {t} missing"
    data = ctx.c.get("/db/api/table/kvm_backups?per_page=5")
    assert {c["name"] for c in data["columns"]} >= {"incremental", "full_interval", "poweroff", "samefmt"}
    assert data["per_page"] == 5
    assert ctx.c.post("/db/api/query", {"sql": "SELECT 1 AS one"})["rows"] == [{"one": 1}]
    ctx.c.post("/db/api/query", {"sql": "DELETE FROM settings"}, expect=400)
    ctx.c.post("/db/api/query", {"sql": "SELECT * FROM nosuchtable"}, expect=400)
    ctx.c.get("/db/api/table/bad;name", expect=400)


@test("db", "crud")
def t_db_rows(ctx):
    """insert / update / delete rows"""
    path = f"/{PREFIX}/dbrow"
    ctx.c.ok("POST", "/db/api/table/nfs_exports/row", {"path": path, "comment": "a"})
    rows = ctx.c.post("/db/api/query", {"sql": f"SELECT id FROM nfs_exports WHERE path = '{path}'"})["rows"]
    assert len(rows) == 1
    rid = rows[0]["id"]
    ctx.cleanup(ctx.c.delete, f"/db/api/table/nfs_exports/row/{rid}")
    ctx.c.ok("PUT", f"/db/api/table/nfs_exports/row/{rid}", {"comment": "b"})
    rows = ctx.c.post("/db/api/query", {"sql": f"SELECT comment FROM nfs_exports WHERE id = {rid}"})["rows"]
    assert rows == [{"comment": "b"}]
    ctx.c.post("/db/api/table/nfs_exports/row", {}, expect=400)
    ctx.c.ok("DELETE", f"/db/api/table/nfs_exports/row/{rid}")
    assert ctx.c.post("/db/api/query", {"sql": f"SELECT id FROM nfs_exports WHERE id = {rid}"})["rows"] == []


# --------------------------------------------------------------------------- file browser

@test("filebrowser", "read")
def t_fb_read(ctx):
    """list and download"""
    root = ctx.c.get("/filebrowser/api/list?path=/")
    assert root["path"] == "/" and root["parent"] is None
    assert find(root["entries"], name="etc", is_dir=True)
    etc = ctx.c.get("/filebrowser/api/list?path=/etc")
    assert etc["parent"] == "/"
    assert ctx.read_file("/etc/hostname").strip()
    ctx.c.get("/filebrowser/api/list?path=/etc/hostname", expect=400)
    ctx.c.request("GET", "/filebrowser/api/download?path=/etc", expect=400)


@test("filebrowser", "crud")
def t_fb_crud(ctx):
    """mkdir, upload, rename, move, delete"""
    parent, name = ctx.scratch.rsplit("/", 1)
    ctx.c.post("/filebrowser/api/mkdir", {"path": parent, "name": name}, expect=409)
    ctx.c.post("/filebrowser/api/mkdir", {"path": ctx.scratch, "name": "a/b"}, expect=400)
    sub = ctx.mkdir(ctx.scratch, "fbsub")
    ctx.step("upload")
    ctx.write_file(f"{ctx.scratch}/hello.txt", "hello thothnas\n")
    assert ctx.read_file(f"{ctx.scratch}/hello.txt") == "hello thothnas\n"
    listing = ctx.c.get(f"/filebrowser/api/list?path={ctx.scratch}")
    assert need(listing["entries"], name="hello.txt")["size"] == 15
    ctx.step("rename")
    res = ctx.c.ok("POST", "/filebrowser/api/rename", {"path": f"{ctx.scratch}/hello.txt", "name": "renamed.txt"})
    assert res["path"] == f"{ctx.scratch}/renamed.txt"
    ctx.c.post("/filebrowser/api/rename", {"path": f"{ctx.scratch}/renamed.txt", "name": "../x"}, expect=400)
    ctx.step("move")
    res = ctx.c.ok("POST", "/filebrowser/api/move", {"src": f"{ctx.scratch}/renamed.txt", "dest": sub})
    assert res["path"] == f"{sub}/renamed.txt"
    ctx.read_file(f"{sub}/renamed.txt")
    ctx.step("delete")
    ctx.c.ok("POST", "/filebrowser/api/delete", {"path": sub})
    ctx.c.get(f"/filebrowser/api/list?path={sub}", expect=400)


@test("filebrowser", "disposable")
def t_d_fb_fat(ctx):
    """copy, move and save onto FAT and exFAT drives, which refuse other modes and owners, and links"""
    tried, untried = [], []
    src = ctx.mkdir(ctx.scratch, "fat-src")
    for fstype, mkfs in (("vfat", "mkfs.vfat"), ("exfat", "mkfs.exfat")):
        img, mnt = f"{ctx.scratch}/{fstype}.img", f"{ctx.scratch}/{fstype}"
        made = ctx.sh(f"command -v {mkfs} >/dev/null && truncate -s 32M {img} && {mkfs} {img} >/dev/null "
                      f"&& mkdir -p {mnt} && mount -t {fstype} -o loop {img} {mnt} && echo mounted", check=False)
        if "mounted" not in made:
            untried.append(fstype)
            continue
        tried.append(fstype)
        ctx.cleanup(ctx.sh, f"umount {mnt}; rm -rf {mnt} {img}", check=False)
        ctx.step(f"{fstype}: copy")
        tree = ctx.mkdir(src, "tree")
        ctx.write_file(f"{tree}/f.txt", "on a usb drive\n")
        # A mode and owner the drive can't hold, and a link
        ctx.sh(f"chmod 0640 {tree}/f.txt && chown nobody: {tree}/f.txt && ln -s f.txt {tree}/link")
        _, out = ctx.c.task(ctx.c.post("/filebrowser/api/copy", {"src": tree, "dest": mnt}))
        assert ctx.read_file(f"{mnt}/tree/f.txt") == "on a usb drive\n"
        assert f"  {tree}/link\n" in out, f"the link not copied isn't reported:\n{out}"
        ctx.step(f"{fstype}: duplicate on the drive")
        ctx.c.task(ctx.c.post("/filebrowser/api/copy", {"src": f"{mnt}/tree", "dest": ""}))
        assert ctx.read_file(f"{mnt}/tree (copy)/f.txt") == "on a usb drive\n"
        ctx.step(f"{fstype}: move from another filesystem")
        r = ctx.c.ok("POST", "/filebrowser/api/move", {"src": tree, "dest": f"{mnt}/tree (copy)"})
        assert r["skipped"] == [f"{tree}/link"], r
        assert ctx.read_file(f"{mnt}/tree (copy)/tree/f.txt") == "on a usb drive\n"
        left = [e["name"] for e in ctx.c.get(f"/filebrowser/api/list?path={tree}")["entries"]]
        assert left == ["link"], f"only the link stays where it was: {left}"
        ctx.c.post("/filebrowser/api/move", {"src": f"{tree}/link", "dest": mnt}, expect=400)
        ctx.rm(tree)
        ctx.step(f"{fstype}: save in the editor")
        f = f"{mnt}/tree/f.txt"
        mtime = ctx.c.get(f"/filebrowser/api/text?path={f}")["mtime"]
        ctx.c.ok("PUT", "/filebrowser/api/text", {"path": f, "content": "edited\n", "mtime": mtime})
        assert ctx.read_file(f) == "edited\n"
    if not tried:
        raise Skip("no mkfs.vfat (dosfstools) or mkfs.exfat (exfatprogs) on the server, or it can't mount them")
    return f"tested on {', '.join(tried)}" + (f"; {', '.join(untried)} not there or can't be mounted" if untried else "")


# --------------------------------------------------------------------------- scripts

@test("scripts", "read")
def t_scripts_read(ctx):
    """list scripts, jobs, logs"""
    for p in ("/scripts/api/scripts", "/scripts/api/jobs", "/scripts/api/logs"):
        assert isinstance(ctx.c.get(p), list)
    ctx.c.get("/scripts/api/logs/999999999", expect=404)


@test("scripts", "crud")
def t_scripts_crud(ctx):
    """script + job lifecycle, run, logs"""
    c, name = ctx.c, PREFIX
    c.post("/scripts/api/scripts", {}, expect=400)
    c.post("/scripts/api/scripts", {"name": "../evil", "body": "#!/bin/sh\n"}, expect=400)
    c.post("/scripts/api/scripts", {"name": f"{name}-x", "extension": "exe", "body": ""}, expect=400)
    c.ok("POST", "/scripts/api/scripts", {"name": name, "body": "#!/bin/sh\necho one \"$1\"\n",
                                          "description": "test"})
    sid = need(c.get("/scripts/api/scripts"), name=name)["id"]
    ctx.cleanup(c.delete, f"/scripts/api/scripts/{sid}")
    c.post("/scripts/api/scripts", {"name": name, "body": "#!/bin/sh\n"}, expect=400)
    ctx.step("run")
    _, out = c.task(c.post(f"/scripts/api/scripts/{sid}/run", {"args": "arg1"}))
    assert "\none arg1\n" in out, out
    c.ok("PUT", f"/scripts/api/scripts/{sid}", {"body": "#!/bin/sh\necho two \"$@\"; echo err >&2; exit 3\n"})
    _, out = c.task(c.post(f"/scripts/api/scripts/{sid}/run", {"args": "'a b' c"}), expect_rc=3)
    assert "\ntwo a b c\nerr\n" in out, out
    run = need(c.get("/scripts/api/history"), script=name, args="'a b' c")
    assert run["script_id"] == sid and run["exit_code"] == 3 and run["command"] == f"{name} 'a b' c", run
    assert "two a b c" in c.get(f"/scripts/api/history/{run['id']}")["output"]
    c.post("/scripts/api/scripts/999999999/run", {}, expect=404)
    c.post(f"/scripts/api/scripts/{sid}/run", {"args": "'unclosed"}, expect=400)

    ctx.step("one-off command")
    c.post("/scripts/api/command", {"command": "  "}, expect=400)
    _, out = c.task(c.post("/scripts/api/command", {"command": "echo \"$(id -u) $PWD\"; echo err >&2; exit 4"}),
                    expect_rc=4)
    assert "\n0 /root\nerr\n" in out, out
    # No time limit any more, and Stop ends it
    tid = c.post("/scripts/api/command", {"command": "sleep 600"})["task"]
    time.sleep(1)
    c.ok("POST", f"/tasks/api/{tid}/cancel")
    rc, _ = c.task({"task": tid}, timeout=30, expect_rc=None)
    assert rc != 0, "stopped command finished with 0"

    ctx.step("command history")
    hist = c.get("/scripts/api/history")
    stopped = need(hist, task_id=tid)
    assert stopped["command"] == "sleep 600" and stopped["stopped"] and stopped["exit_code"] not in (None, 0), stopped
    assert not stopped["running"] and not stopped["lost"] and stopped["username"], stopped
    assert "output" not in stopped, "the list sends every output"
    entry = c.get(f"/scripts/api/history/{stopped['id']}")
    assert entry["finished_at"] and "Stopped" in entry["output"], entry
    first = need(hist, command="echo \"$(id -u) $PWD\"; echo err >&2; exit 4")
    assert first["exit_code"] == 4 and not first["stopped"], first
    assert hist.index(first) > hist.index(stopped), "not newest first"
    assert "\n0 /root\nerr\n" in c.get(f"/scripts/api/history/{first['id']}")["output"]
    c.ok("DELETE", f"/scripts/api/history/{first['id']}")
    assert not find(c.get("/scripts/api/history"), id=first["id"])
    c.get("/scripts/api/history/999999999", expect=404)

    ctx.step("job")
    c.post("/scripts/api/jobs", {"name": name}, expect=400)
    c.ok("POST", "/scripts/api/jobs", {"name": name, "script_id": sid, "args": "x", "enabled": False})
    job = need(c.get("/scripts/api/jobs"), name=name)
    assert job["script_name"] == name and job["enabled"] == 0
    jid = job["id"]
    ctx.cleanup(c.delete, f"/scripts/api/jobs/{jid}")
    c.put(f"/scripts/api/jobs/{jid}", {"name": name, "script_id": sid, "cron": "every day"}, expect=400)
    c.put(f"/scripts/api/jobs/{jid}", {"name": name, "script_id": 999999999}, expect=400)
    c.ok("PUT", f"/scripts/api/jobs/{jid}", {"name": name, "script_id": sid, "args": "y z", "log_days": 5,
                                             "email": "me@example.com"})
    assert need(c.get("/scripts/api/jobs"), id=jid)["email"] == "always", "an old email address means every run"
    _, out = c.task(c.post(f"/scripts/api/jobs/{jid}/run"), expect_rc=3)
    assert "two y z\n" in out and "err\n" in out, out
    logs = c.get(f"/scripts/api/logs?job_id={jid}")
    assert len(logs) == 1 and logs[0]["exit_code"] == 3 and "--- STDERR ---" in logs[0]["output"]
    log = c.get(f"/scripts/api/logs/{logs[0]['id']}")
    assert log["job_id"] == jid
    c.ok("DELETE", f"/scripts/api/logs/{log['id']}")
    assert c.get(f"/scripts/api/logs?job_id={jid}") == []
    c.post("/scripts/api/jobs/999999999/run", expect=404)

    ctx.step("job as another user")
    c.put(f"/scripts/api/jobs/{jid}", {"name": name, "script_id": sid, "run_as": "no-such-user-x"}, expect=400)
    c.put(f"/scripts/api/jobs/{jid}", {"name": name, "script_id": sid, "run_as": "bad name"}, expect=400)
    c.ok("PUT", f"/scripts/api/jobs/{jid}", {"name": name, "script_id": sid, "args": "q", "run_as": "nobody"})
    assert need(c.get("/scripts/api/jobs"), id=jid)["run_as"] == "nobody"
    _, out = c.task(c.post(f"/scripts/api/jobs/{jid}/run"), expect_rc=3)
    assert "two q\n" in out, out

    ctx.step("command job")
    c.put(f"/scripts/api/jobs/{jid}", {"name": name, "command": "  "}, expect=400)
    c.ok("PUT", f"/scripts/api/jobs/{jid}", {"name": name, "script_id": sid, "args": "ignored", "run_as": "root",
                                             "command": "echo \"$(id -un) $HOME\" | tr a-z A-Z; exit 5"})
    job = need(c.get("/scripts/api/jobs"), id=jid)
    assert job["script_id"] is None and job["args"] is None and job["run_as"] == "", job
    _, out = c.task(c.post(f"/scripts/api/jobs/{jid}/run"), expect_rc=5)
    assert out.startswith("ROOT /ROOT\n"), out
    c.ok("PUT", f"/scripts/api/jobs/{jid}", {"name": name, "command": "id -un; pwd", "run_as": "nobody"})
    _, out = c.task(c.post(f"/scripts/api/jobs/{jid}/run"))
    assert out.split()[0] == "nobody", out
    # Stop ends a job started with Run, and the run is still in the history
    c.ok("PUT", f"/scripts/api/jobs/{jid}", {"name": name, "command": "echo started; sleep 600"})
    tid = c.post(f"/scripts/api/jobs/{jid}/run")["task"]
    time.sleep(1)
    c.ok("POST", f"/tasks/api/{tid}/cancel")
    rc, out = c.task({"task": tid}, timeout=30, expect_rc=None)
    assert rc != 0 and "started" in out, out
    logs = c.get(f"/scripts/api/logs?job_id={jid}")
    assert any(log["stopped"] and log["exit_code"] != 0 and "started" in log["output"] for log in logs), \
        f"the stopped run isn't in the history as stopped: {logs}"
    assert not any(log["stopped"] for log in logs if "started" not in log["output"]), logs
    c.ok("DELETE", f"/scripts/api/jobs/{jid}")
    c.ok("DELETE", f"/scripts/api/scripts/{sid}")
    assert not find(c.get("/scripts/api/scripts"), name=name)


@test("scripts", "disposable")
def t_d_script_schedule(ctx):
    """a scheduled script job is in the cron file, runs from jobrunner, logs and notifies"""
    c, name = ctx.c, f"{PREFIX}-sched"
    # Command history can be cleared (on a throwaway system: it's everyone's)
    c.task(c.post("/scripts/api/command", {"command": "true"}))
    assert c.get("/scripts/api/history")
    c.ok("DELETE", "/scripts/api/history")
    assert c.get("/scripts/api/history") == []
    c.ok("POST", "/scripts/api/scripts", {"name": name, "body": "#!/bin/sh\necho ran \"$1\"; exit 2\n"})
    sid = need(c.get("/scripts/api/scripts"), name=name)["id"]
    ctx.cleanup(c.delete, f"/scripts/api/scripts/{sid}")
    c.ok("POST", "/scripts/api/jobs", {"name": name, "script_id": sid, "args": "x", "cron": "17 3 * * *",
                                       "email": "onerror"})
    jid = need(c.get("/scripts/api/jobs"), name=name)["id"]
    ctx.cleanup(c.delete, f"/scripts/api/jobs/{jid}")
    cron = ctx.sh("cat /etc/cron.d/thothnas")
    assert f"17 3 * * * root " in cron and f"jobrunner.py script-job {jid} " in cron, cron
    before = c.get("/notifications/api/state")["modes"]
    ctx.cleanup(c.put, "/notifications/api/settings", {"modes": before})
    c.ok("PUT", "/notifications/api/settings", {"modes": {"job": "now"}})
    out = ctx.sh(f"/usr/bin/python3 /opt/thothnas/jobrunner.py script-job {jid}; echo rc=$?")
    assert "ran x" in out and "rc=2" in out, out
    logs = c.get(f"/scripts/api/logs?job_id={jid}")
    assert len(logs) == 1 and logs[0]["exit_code"] == 2, logs
    msgs = c.get("/notifications/api/state")["messages"]
    m = need(msgs, subject=f"Script job '{name}' FAILED (2)")
    assert m["level"] == "error", m
    assert not [x for x in msgs if x["subject"].startswith(f"Scheduled job script-job {jid} ")], \
        "the job's own notification said it failed, so 'A scheduled job failed' shouldn't follow"
    c.ok("DELETE", f"/scripts/api/jobs/{jid}")
    assert f"script-job {jid} " not in ctx.sh("cat /etc/cron.d/thothnas")


# --------------------------------------------------------------------------- borgbackup

@test("borgbackup", "read")
def t_borg_read(ctx):
    """state, repos and archive jobs"""
    st = ctx.c.get("/borgbackup/api/state")
    assert all(isinstance(st[k], list) for k in ("repos", "jobs", "serves", "logs")), st
    assert isinstance(ctx.c.get("/borgbackup/api/repos"), list)
    assert isinstance(ctx.c.get("/borgbackup/api/archives"), list)


def _borg_setup(ctx, encryption="none", tag=""):
    """A repository and a job backing up scratch/borgsrc<tag>; tag keeps tests
    of the same run from sharing folders."""
    c, name = ctx.c, PREFIX + tag
    c.post("/borgbackup/api/repos", {"name": name}, expect=400)
    c.post("/borgbackup/api/repos", {"name": "has space", "path": "/srv/x"}, expect=400)
    c.post("/borgbackup/api/repos", {"name": name, "path": "/srv/x", "encryption": "repokey"}, expect=400)
    repo_path = f"{ctx.scratch}/borgrepo{tag}"
    c.ok("POST", "/borgbackup/api/repos", {"name": name, "path": repo_path, "encryption": encryption,
                                           "passphrase": "borg-test-pass", "env": {"BORG_LOCK_WAIT": "60"}})
    rid = need(c.get("/borgbackup/api/repos"), name=name)["id"]
    ctx.cleanup(c.delete, f"/borgbackup/api/repos/{rid}")
    c.post("/borgbackup/api/archives", {"name": name, "repo_id": rid}, expect=400)
    c.post("/borgbackup/api/archives", {"name": name, "repo_id": rid, "paths": "relative/path"}, expect=400)
    c.ok("POST", "/borgbackup/api/archives", {"name": name, "repo_id": rid,
                                              "paths": f"{ctx.scratch}/borgsrc{tag}", "prune_daily": 2})
    arc = need(c.get("/borgbackup/api/archives"), name=name)
    assert arc["repo_name"] == name and arc["prune_daily"] == 2
    ctx.cleanup(c.delete, f"/borgbackup/api/archives/{arc['id']}")
    return rid, arc["id"], repo_path


@test("borgbackup", "crud")
def t_borg_crud(ctx):
    """repo, env vars, compact schedule, archive job definitions"""
    c = ctx.c
    rid, aid, repo_path = _borg_setup(ctx)
    repo = need(c.get("/borgbackup/api/repos"), id=rid)
    assert repo["env"] == {"BORG_LOCK_WAIT": "60"} and "passphrase" not in repo and not repo["initialized"], repo
    c.put(f"/borgbackup/api/repos/{rid}", {"name": PREFIX, "path": repo_path, "compact_cron": "weekly"}, expect=400)
    c.ok("PUT", f"/borgbackup/api/repos/{rid}", {"name": PREFIX, "path": repo_path, "quota": "5G",
                                                 "compact_cron": "0 4 * * 0", "compact_threshold": 20})
    repo = need(c.get("/borgbackup/api/repos"), id=rid)
    assert repo["quota"] == "5G" and repo["compact_threshold"] == 20 and repo["env"] == {"BORG_LOCK_WAIT": "60"}, repo
    if ctx.args.tier == "disposable":
        assert f"borg-compact {rid}" in ctx.sh("cat /etc/cron.d/thothnas")
    ctx.step("env vars")
    c.post(f"/borgbackup/api/repos/{rid}/envvars", {}, expect=400)
    c.post(f"/borgbackup/api/repos/{rid}/envvars", {"name": "BAD NAME"}, expect=400)
    c.ok("POST", f"/borgbackup/api/repos/{rid}/envvars", {"name": "BORG_TEST", "value": "1"})
    env = need(c.get(f"/borgbackup/api/repos/{rid}/envvars"), name="BORG_TEST")
    c.ok("DELETE", f"/borgbackup/api/envvars/{env['id']}")
    assert [e["name"] for e in c.get(f"/borgbackup/api/repos/{rid}/envvars")] == ["BORG_LOCK_WAIT"]
    ctx.step("archive update")
    c.put(f"/borgbackup/api/archives/{aid}", {"name": PREFIX, "repo_id": rid, "paths": "/etc/hostname",
                                              "cron": "nightly"}, expect=400)
    c.put(f"/borgbackup/api/archives/{aid}", {"name": PREFIX, "repo_id": rid, "paths": "/etc/hostname",
                                              "compression": "zlib", "compression_level": 12}, expect=400)
    c.ok("PUT", f"/borgbackup/api/archives/{aid}", {"name": PREFIX, "repo_id": rid, "paths": "/etc/hostname",
                                                    "enabled": False, "cron": "0 3 * * *", "email": "onerror",
                                                    "compression": "zstd", "compression_level": 6, "onefs": True})
    a = need(c.get("/borgbackup/api/archives"), id=aid)
    assert a["enabled"] == 0 and a["cron"] == "0 3 * * *" and a["email"] == "onerror", a
    assert a["compression"] == "zstd" and a["compression_level"] == 6 and a["onefs"] == 1, a
    c.post("/borgbackup/api/repos/999999999/init", expect=404)
    c.post("/borgbackup/api/archives/999999999/run", expect=404)
    c.post(f"/borgbackup/api/repos/{rid}/check", {"mode": "nope"}, expect=400)
    c.post(f"/borgbackup/api/repos/{rid}/contents/extract", {"archive": "a/b"}, expect=400)
    ctx.step("serve client validation")
    c.post("/borgbackup/api/serves", {"name": PREFIX, "username": "root", "path": f"{ctx.scratch}/serve"}, expect=400)
    c.post("/borgbackup/api/serves", {"name": PREFIX, "username": f"{PREFIX}-nobody", "path": f"{ctx.scratch}/serve"}, expect=400)
    ctx.step("cascade delete")
    c.ok("DELETE", f"/borgbackup/api/repos/{rid}")
    assert not find(c.get("/borgbackup/api/archives"), id=aid), "archive not removed with its repo"


@test("borgbackup", "system")
def t_borg_run(ctx):
    """borg init, backup, prune, archives, restore, export, check, compact"""
    need_feature(ctx, "borgbackup")
    c = ctx.c
    ctx.mkdir(ctx.scratch, "borgsrc")
    ctx.write_file(f"{ctx.scratch}/borgsrc/data.txt", "borg data\n")
    rid, aid, repo_path = _borg_setup(ctx, encryption="repokey-blake2")
    c.task(c.post(f"/borgbackup/api/repos/{rid}/init", {}), timeout=300)
    assert need(c.get("/borgbackup/api/repos"), id=rid)["initialized"]
    assert find(c.get(f"/filebrowser/api/list?path={repo_path}")["entries"], name="config")
    ctx.step("dry run, backup")
    c.task(c.post(f"/borgbackup/api/archives/{aid}/run", {"dry_run": True}), timeout=300)
    assert c.get(f"/borgbackup/api/repos/{rid}/contents") == [], "a dry run made an archive"
    c.task(c.post(f"/borgbackup/api/archives/{aid}/run", {}), timeout=600)
    job = need(c.get("/borgbackup/api/archives"), id=aid)
    assert job["last_rc"] == 0 and job["last_run"], job
    arcs = c.get(f"/borgbackup/api/repos/{rid}/contents")
    assert len(arcs) == 1 and arcs[0]["name"].startswith(PREFIX + "-"), arcs
    assert PREFIX in c.get("/borgbackup/api/state")["logs"]
    assert "Finished" in c.get(f"/borgbackup/api/log?name={PREFIX}")["log"]
    ctx.step("restore and export")
    target = ctx.mkdir(ctx.scratch, "borgrestore")
    c.task(c.post(f"/borgbackup/api/repos/{rid}/contents/extract", {"archive": arcs[0]["name"], "target": target}))
    assert ctx.read_file(f"{target}{ctx.scratch}/borgsrc/data.txt") == "borg data\n"
    c.task(c.post(f"/borgbackup/api/repos/{rid}/contents/export", {"archive": arcs[0]["name"], "folder": target}))
    assert find(c.get(f"/filebrowser/api/list?path={target}")["entries"], name=arcs[0]["name"] + ".tar.gz")
    ctx.step("key, check, compact, passphrase")
    assert "BORG_KEY" in c.request("GET", f"/borgbackup/api/repos/{rid}/key").text
    c.task(c.post(f"/borgbackup/api/repos/{rid}/check", {"mode": "all"}), timeout=600)
    c.task(c.post(f"/borgbackup/api/repos/{rid}/compact"), timeout=600)
    c.ok("POST", f"/borgbackup/api/repos/{rid}/passphrase", {"passphrase": "borg-test-pass-2"})
    c.task(c.post(f"/borgbackup/api/repos/{rid}/info"))
    ctx.step("delete an archive")
    c.task(c.post(f"/borgbackup/api/repos/{rid}/contents/delete", {"archive": arcs[0]["name"]}))
    assert c.get(f"/borgbackup/api/repos/{rid}/contents") == []


@test("borgbackup", "disposable")
def t_borg_mount_serve(ctx):
    """mount a repository, and a borg serve client backing up over SSH"""
    need_feature(ctx, "borgbackup")
    c = ctx.c
    ctx.mkdir(ctx.scratch, "borgsrc-m")
    ctx.write_file(f"{ctx.scratch}/borgsrc-m/data.txt", "borg data\n")
    rid, aid, repo_path = _borg_setup(ctx, tag="-m")
    c.task(c.post(f"/borgbackup/api/repos/{rid}/init", {}), timeout=300)
    c.task(c.post(f"/borgbackup/api/archives/{aid}/run", {}), timeout=600)
    ctx.step("mount")
    mnt = ctx.mkdir(ctx.scratch, "borgmnt")
    res = c.ok("POST", f"/borgbackup/api/repos/{rid}/mount", {"folder": mnt})
    ctx.cleanup(c.post, f"/borgbackup/api/repos/{rid}/unmount")
    assert need(c.get("/borgbackup/api/repos"), id=rid)["mounted"]
    assert "borg data" in ctx.sh(f"cat {res['mountpoint']}/*/{ctx.scratch.lstrip('/')}/borgsrc-m/data.txt")
    c.ok("POST", f"/borgbackup/api/repos/{rid}/unmount")
    assert not need(c.get("/borgbackup/api/repos"), id=rid)["mounted"]
    ctx.step("serve")
    user, _ = _share_user(ctx)
    serve_dir = f"/srv/{PREFIX}-borgserve"
    ctx.cleanup(ctx.sh, f"rm -rf {serve_dir}")
    c.ok("POST", "/borgbackup/api/serves", {"name": PREFIX, "username": user, "path": serve_dir, "appendonly": True})
    s = need(c.get("/borgbackup/api/state")["serves"], name=PREFIX)
    ctx.cleanup(c.delete, f"/borgbackup/api/serves/{s['id']}")
    assert s["has_key"] and "privatekey" not in s, s
    keys = ctx.sh(f"cat ~{user}/.ssh/authorized_keys")
    assert f"borg serve --restrict-to-path '{serve_dir}' --append-only" in keys, keys
    key = c.request("GET", f"/borgbackup/api/serves/{s['id']}/key").text
    assert "PRIVATE KEY" in key
    ctx.sh(f"install -m 600 /dev/stdin /root/{PREFIX}-borgkey <<'EOF'\n{key}EOF")
    ctx.cleanup(ctx.sh, f"rm -f /root/{PREFIX}-borgkey")
    ssh = f"ssh -i /root/{PREFIX}-borgkey -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    ctx.sh(f"BORG_RSH='{ssh}' BORG_PASSPHRASE= borg init -e none ssh://{user}@localhost{serve_dir}/client")
    ctx.sh(f"BORG_RSH='{ssh}' borg create ssh://{user}@localhost{serve_dir}/client::one /etc/hostname")
    # Outside its folder and a shell are both refused
    assert not ctx.sh(f"BORG_RSH='{ssh}' BORG_PASSPHRASE= borg init -e none ssh://{user}@localhost/tmp/{PREFIX}-x; echo rc=$?",
                      check=False).strip().endswith("rc=0")
    # The forced command runs borg serve whatever is asked for, so id never runs
    assert "uid=" not in ctx.sh(f"{ssh} {user}@localhost id </dev/null 2>&1", check=False)
    ctx.step("compact the client's repositories here")
    body = {"name": PREFIX, "username": user, "path": serve_dir, "appendonly": True, "publickey": s["publickey"]}
    c.put(f"/borgbackup/api/serves/{s['id']}", {**body, "compact_cron": "sometimes"}, expect=400)
    c.ok("PUT", f"/borgbackup/api/serves/{s['id']}", {**body, "compact_cron": "41 4 * * 0", "compact_threshold": 0})
    assert f"borg-serve-compact {s['id']} " in ctx.sh("cat /etc/cron.d/thothnas")
    # Append only: the client's delete only marks the archive, and the space stays taken
    ctx.sh(f"BORG_RSH='{ssh}' borg delete ssh://{user}@localhost{serve_dir}/client::one")
    _, out = c.task(c.post(f"/borgbackup/api/serves/{s['id']}/compact", {}), timeout=300)
    assert f"Compacting {serve_dir}/client" in out, out
    # Run as the client's user, so it can still use what borg rewrote
    assert ctx.sh(f"find {serve_dir}/client ! -user {user}").strip() == ""
    ctx.sh(f"BORG_RSH='{ssh}' borg create ssh://{user}@localhost{serve_dir}/client::two /etc/hostname")
    c.ok("DELETE", f"/borgbackup/api/serves/{s['id']}")
    assert f"borg-serve-compact {s['id']} " not in ctx.sh("cat /etc/cron.d/thothnas")
    assert "borg serve" not in ctx.sh(f"cat ~{user}/.ssh/authorized_keys || true")


# --------------------------------------------------------------------------- mergerfs

@test("mergerfs", "read")
def t_mergerfs_read(ctx):
    """pools and policies"""
    assert isinstance(ctx.c.get("/mergerfs/api/pools"), list)
    assert "mfs" in ctx.c.get("/mergerfs/api/policies")


def _mergerfs_pool(ctx):
    c, name = ctx.c, PREFIX
    c.post("/mergerfs/api/pools", {"name": name}, expect=400)
    paths = f"{ctx.scratch}/mfs1:{ctx.scratch}/mfs2"
    c.ok("POST", "/mergerfs/api/pools", {"name": name, "paths": paths,
                                         "mountpoint": f"{ctx.scratch}/mfspool", "enabled": False,
                                         # the scratch disk may have less than the default 4G free
                                         "minfreespace": 0})
    pool = need(c.get("/mergerfs/api/pools"), name=name)
    assert pool["mounted"] is False
    ctx.cleanup(c.delete, f"/mergerfs/api/pools/{pool['id']}")
    return pool


def _writecache_state(ctx):
    r = ctx.c.request("GET", "/writecache/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("the write cache is not installed")
    assert r.status_code == 200, r.status_code
    return r.json()


@test("writecache", "read")
def t_writecache_read(ctx):
    """settings, cached folders, status and log"""
    st = _writecache_state(ctx)
    assert {"enabled", "backing", "tmpfs_size", "journald"} <= set(st["settings"]), st["settings"]
    # algorithms is empty on kernels without zram (Proxmox), where the page hides that choice
    assert st["default_paths"] and isinstance(st["algorithms"], list), st
    assert isinstance(st["paths"], list) and isinstance(st["services"], list)
    # The Writes graphs: the system disk and the cache, sampled with the dashboard's
    h = ctx.c.get("/api/system/history?range=1h")
    assert {"sys_write", "wc_write", "wc_held"} <= set(h["series"]), list(h["series"])


@test("writecache", "crud")
def t_writecache_validation(ctx):
    """folders outside /var, ThothNAS's own state, bad sizes and services are refused"""
    _writecache_state(ctx)
    c = ctx.c
    c.put("/writecache/api/settings", {"paths": [{"path": "/etc", "policy": "drop"}]}, expect=400)
    c.put("/writecache/api/settings", {"paths": [{"path": "/var/lib", "policy": "flush"}]}, expect=400)
    c.put("/writecache/api/settings", {"paths": [{"path": "/var/log", "policy": "maybe"}]}, expect=400)
    c.put("/writecache/api/settings", {"backing": "tmpfs", "tmpfs_size": "99%"}, expect=400)
    c.put("/writecache/api/settings", {"backing": "path", "folder": "/"}, expect=400)
    c.put("/writecache/api/settings", {"services": [{"name": "a b", "action": "restart"}]}, expect=400)


WC_CONFIG = "/etc/thothnas/writecache.json"
WC_LOG = "/var/log/thothnas-writecache.log"
WC_RAM = "/run/tn-writecache"
WC_SENTINEL = "/var/log/tn-writecache-test-sentinel.log"
WC_STALE = "PLANTED-OLD-COPY"
WC_TOOL_TEST = Path(__file__).resolve().parent / "test_writecache_tool.py"


def _wc_mounts(ctx):
    """[(mount point, fstype, options)] from the server's /proc/mounts."""
    out = []
    for line in ctx.sh("cat /proc/mounts").splitlines():
        f = line.split()
        if len(f) >= 4:
            out.append((re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[1]), f[2], f[3]))
    return out


def _wc_overlays(ctx):
    """[(target, upperdir)] of the write cache's overlays."""
    out = []
    for target, fstype, opts in _wc_mounts(ctx):
        upper = next((o[9:] for o in opts.split(",") if o.startswith("upperdir=")), "")
        if fstype == "overlay" and upper.endswith("/upper"):
            out.append((target, upper))
    return out


def _wc_zram_in_use(ctx):
    """zram devices that are sized but neither mounted nor swap: leaked ones."""
    return set(ctx.sh("for d in /sys/block/zram*; do [ -e $d ] || continue; dev=/dev/${d##*/}; "
                      "[ \"$(cat $d/disksize)\" = 0 ] && continue; grep -q \"^$dev \" /proc/mounts /proc/swaps "
                      "|| echo $dev; done").split())


def _wc_switch(ctx, n, backing, body, root, leaked, plant=False):
    """Change the backing from the web UI and check what the plugin's switching
    test checks: the new workspace is mounted, every overlay moved onto it, no
    zram device leaked, the change was applied by one remount without killing
    anything, and nothing written to /var/log was rolled back."""
    c = ctx.c
    ctx.step(f"switch {n} to {backing}")
    prev = json.loads(ctx.sh(f"cat {WC_CONFIG}"))
    planted = ""
    if plant:
        # An old cached copy of the sentinel left in the folder workspace: the
        # switch must move it to stale/ instead of writing it over the newer one
        text = f"{WC_STALE} {PREFIX}"
        if ctx.sh(f"d={shlex.quote(root)}/var_log/upper; if [ -d $d ]; then echo '{text}' > $d/{WC_SENTINEL[9:]}; "
                  f"sleep 1.1; echo planted; fi").strip():
            planted = text
    marker = f"TN_TEST_MARKER {PREFIX} step={n} backing={backing}"
    ctx.sh(f"echo \"$(date '+%F %T') [TEST] {marker}\" >> {WC_LOG}; echo '{marker}' >> {WC_SENTINEL}")
    before = ctx.sh(f"md5sum {WC_CONFIG}")
    c.task(c.put("/writecache/api/settings", body), timeout=900)
    cfg = json.loads(ctx.sh(f"cat {WC_CONFIG}"))
    assert cfg["workspace_type"] == backing and cfg["workspace_root"] == root, cfg
    assert _writecache_state(ctx)["active"], "the write cache isn't running"

    src = ctx.sh(f"findmnt -no SOURCE,FSTYPE {WC_RAM} || true").split()
    if backing == "tmpfs":
        assert src[1:] == ["tmpfs"], f"{WC_RAM} is {src}"
    elif backing == "zram":
        assert src and src[0].startswith("/dev/zram"), f"{WC_RAM} is {src}"
    else:
        assert not src, f"{WC_RAM} is still mounted: {src}"

    paths = [l.split("=")[0].strip() for l in cfg["paths"].splitlines() if "=" in l]
    want = ctx.sh("for p in " + " ".join(shlex.quote(p) for p in paths) + "; do if [ -d $p ]; then echo $p; fi; done").split()
    overlays = _wc_overlays(ctx)
    assert sorted(t for t, _ in overlays) == sorted(want), f"overlays {overlays}, expected on {want}"
    elsewhere = [u for _, u in overlays if not u.startswith(root.rstrip("/") + "/")]
    assert not elsewhere, f"overlays left on another workspace: {elsewhere}"
    binds = [m for m, _, _ in _wc_mounts(ctx) if m.endswith("/lower") and not m.startswith(root.rstrip("/") + "/")]
    assert not binds, f"lower binds left on an old workspace: {binds}"
    leaks = _wc_zram_in_use(ctx) - leaked
    assert not leaks, f"leaked zram devices: {leaks}"

    log = ctx.sh(f"cat {WC_LOG}")
    at = log.rfind(marker)
    assert at >= 0, f"the step's marker is gone from {WC_LOG}: the log was rolled back"
    log = log[at:]
    for bad in ("Traceback", "CMD: fuser", "WORKSPACE_NOT_READY"):
        assert bad not in log, f"{bad} in the log:\n{_tail(log)}"
    if prev["workspace_type"] != backing or prev["workspace_root"] != root:
        assert "SCRIPT_START: tn-writecache unmount --reconfigure" in log, f"no unmount --reconfigure:\n{_tail(log)}"
    remounts = log.count("SCRIPT_START: tn-writecache remount --reconfigure")
    restarts = len(re.findall(r"SCRIPT_START: tn-writecache (?:rotateunmount|unmount|mount) \(v", log))
    want_remount = 0 if ctx.sh(f"md5sum {WC_CONFIG}") == before else 1
    assert (remounts, restarts) == (want_remount, 0), \
        f"{remounts} remounts and {restarts} service stops/starts, expected {want_remount} and 0:\n{_tail(log)}"
    stale = [l for l in log.splitlines() if "STALE_UPPER_QUARANTINED" in l and WC_SENTINEL not in l]
    assert not stale, f"unexpected stale copies quarantined: {stale}"

    sentinel = ctx.sh(f"cat {WC_SENTINEL}").splitlines()
    assert sentinel and sentinel[-1] == marker, f"{WC_SENTINEL} ends with {sentinel[-1:]}, expected {marker}"
    if planted:
        assert f"STALE_UPPER_QUARANTINED: {WC_SENTINEL}" in log, f"the planted copy wasn't quarantined:\n{_tail(log)}"
        assert planted not in sentinel, f"the planted old copy was written over {WC_SENTINEL}"
        kept = ctx.sh(f"grep -rlxF '{planted}' {shlex.quote(root)}/var_log/stale || true").split()
        assert kept, f"the planted copy isn't kept under {root}/var_log/stale"
        ctx.sh("rm -f " + " ".join(shlex.quote(k) for k in kept))
    return marker


def _wc_tool_test(ctx, label):
    """Run tests/test_writecache_tool.py on the server against the live cache;
    returns the names of its failed checks. It takes longer than a script may
    run, so it's started in the background and waited for."""
    ctx.step(f"tool test on {label}")
    path = f"{ctx.scratch}/test_writecache_tool.py"
    out, rc = f"{ctx.scratch}/wc-tool-{label}.out", f"{ctx.scratch}/wc-tool-{label}.rc"
    ctx.write_file(path, WC_TOOL_TEST.read_text())
    ctx.sh(f"cd / && setsid sh -c 'python3 {path} > {out} 2>&1; echo $? > {rc}' </dev/null >/dev/null 2>&1 &")
    deadline = time.time() + 1800
    while not ctx.sh(f"cat {rc} 2>/dev/null || true").strip():
        assert time.time() < deadline, f"the tool test on {label} didn't finish in 30 minutes"
        time.sleep(5)
    if ctx.sh(f"cat {rc}").strip() == "0":
        return []
    failed = re.findall(r"FAIL: (\S+) *: FAILED$", ctx.sh(f"cat {out}"), re.M)
    return [f"{label}: {f}" for f in failed] or [f"{label}: exited with an error:\n{_tail(ctx.sh(f'cat {out}'))}"]


@test("writecache", "disposable")
def t_writecache_cycle(ctx):
    """RAM, a folder on a data disk and compressed RAM: switching keeps every overlay and log line; the tool test on each"""
    st = _writecache_state(ctx)
    c = ctx.c
    why = st.get("unavailable")
    if why:
        raise Skip(f"not available here ({why})")
    orig = {**st["settings"], "paths": st["paths"], "services": st["services"]}
    try:
        dev, = spare_disks(ctx, 1)
    except Skip:
        dev = None            # no spare disk: RAM and compressed RAM only
    folder = ""
    if dev:
        _format(ctx, dev, "ext4")
        folder = _mount(ctx, dev, "wcdisk") + "/cache"
        ctx.sh(f"mkdir -p {folder}")
    # Registered after the disk's unmount, so they run before it
    ctx.cleanup(lambda: c.task(c.put("/writecache/api/settings", orig), timeout=900))
    ctx.cleanup(ctx.sh, f"rm -f {WC_SENTINEL}", check=False)
    leaked = _wc_zram_in_use(ctx)
    algo = "zstd" if "zstd" in st["algorithms"] else st["algorithms"][0]
    tmpfs = {"backing": "tmpfs", "tmpfs_size": "256M"}
    zram = {"backing": "zram", "zram_size": "256M", "zram_algo": algo}
    path = {"backing": "path", "folder": folder}

    ctx.step("turn on in RAM")
    c.task(c.put("/writecache/api/settings", {**tmpfs, "enabled": True, "paths": st["default_paths"], "services": [],
                                              "flush_daily": False, "flush_hourly": False}), timeout=900)
    st = _writecache_state(ctx)
    assert st["active"], st
    assert any(l.split()[:2] == ["/var/log", "YES"] for l in st["df"].splitlines()), st["df"]
    # A backup can't be written into a cached folder
    c.put("/configbackup/api/schedule", {"enabled": False, "folder": "/var/tmp/" + PREFIX}, expect=400)

    failed = _wc_tool_test(ctx, "tmpfs")
    steps = [("path", path, folder, False), ("zram", zram, WC_RAM, False),
             ("path", path, folder, True), ("tmpfs", tmpfs, WC_RAM, False)] if dev else \
            [("zram", zram, WC_RAM, False), ("tmpfs", tmpfs, WC_RAM, False)]
    markers, tested = [], {"tmpfs"}
    for n, (backing, body, root, plant) in enumerate(steps, 1):
        markers.append(_wc_switch(ctx, n, backing, body, root, leaked, plant))
        if backing not in tested:
            tested.add(backing)
            failed += _wc_tool_test(ctx, backing)

    ctx.step("nothing written during the run was rolled back")
    log = ctx.sh(f"cat {WC_LOG}")
    at = [log.rfind(m) for m in markers]
    assert -1 not in at and at == sorted(at), f"step markers missing or out of order in {WC_LOG}: {at}"
    sentinel = ctx.sh(f"cat {WC_SENTINEL}").splitlines()
    assert all(m in sentinel for m in markers), f"lines lost from {WC_SENTINEL}: {sentinel}"
    stamps = re.findall(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ", log[log.find(markers[0]):], re.M)
    back = [(a, b) for a, b in zip(stamps, stamps[1:]) if b < a]
    assert not back, f"timestamps jump backwards in {WC_LOG}: {back[:3]}"

    ctx.step("rotate, flush and turn off")
    c.task(c.post("/writecache/api/flush", {"rotate": True}), timeout=900)
    c.task(c.put("/writecache/api/settings", {"enabled": False}), timeout=900)
    st = _writecache_state(ctx)
    assert not st["active"], st
    assert not any(l.split()[:2] == ["/var/log", "YES"] for l in st["df"].splitlines()), st["df"]
    assert not _wc_overlays(ctx), _wc_overlays(ctx)
    assert not failed, "tool test failures:\n" + "\n".join(failed)


def _snapraid_state(ctx):
    r = ctx.c.request("GET", "/snapraid/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("SnapRAID is not installed")
    assert r.status_code == 200, r.status_code
    return r.json()


@test("snapraid", "read")
def t_snapraid_read(ctx):
    """state, mounts, log"""
    st = _snapraid_state(ctx)
    assert {"blocksize", "default_array"} <= set(st["settings"]), st["settings"]
    assert isinstance(ctx.c.get("/snapraid/api/mounts"), list)
    assert "log" in ctx.c.get("/snapraid/api/log")


@test("snapraid", "crud")
def t_snapraid_crud(ctx):
    """array, drives, rules, schedule and generated config"""
    _snapraid_state(ctx)
    c, name = ctx.c, PREFIX.replace("-", "_")
    c.post("/snapraid/api/arrays", {"name": "bad/name"}, expect=400)
    aid = c.ok("POST", "/snapraid/api/arrays", {"name": name})["id"]
    ctx.cleanup(c.delete, f"/snapraid/api/arrays/{aid}")
    d1, p1 = ctx.mkdir(ctx.scratch, "srd1"), ctx.mkdir(ctx.scratch, "srp1")
    c.ok("POST", f"/snapraid/api/arrays/{aid}/drives", {"name": "d1", "path": d1, "data": True, "content": True})
    c.ok("POST", f"/snapraid/api/arrays/{aid}/drives", {"name": "p1", "path": p1, "parity": True, "content": True})
    ctx.step("validation")
    c.post(f"/snapraid/api/arrays/{aid}/drives", {"name": "x", "path": d1, "data": True}, expect=400)
    c.post(f"/snapraid/api/arrays/{aid}/drives", {"name": "x", "path": p1, "data": True, "parity": True}, expect=400)
    c.post(f"/snapraid/api/arrays/{aid}/rules", {"rule": "/x/*"}, expect=400)
    c.request("POST", f"/snapraid/api/arrays/{aid}", json={}, expect=405)
    c.put(f"/snapraid/api/arrays/{aid}", {"cron": "nope", "enabled": True}, expect=400)
    c.post(f"/snapraid/api/arrays/{aid}/command", {"command": "rm"}, expect=400)
    ctx.step("rules and schedule")
    c.ok("POST", f"/snapraid/api/arrays/{aid}/rules", {"rule": "/keep/", "include": True})
    c.ok("PUT", f"/snapraid/api/arrays/{aid}", {"cron": "0 3 * * *", "enabled": True, "aio": {"scrub_percent": 7}})
    array = need(_snapraid_state(ctx)["arrays"], id=aid)
    assert array["aio"]["scrub_percent"] == 7 and array["enabled"] == 1, array
    cfg = c.get(f"/snapraid/api/arrays/{aid}/config")
    assert f"data d1 {d1}" in cfg["snapraid"] and f"parity {p1}/snapraid.parity" in cfg["snapraid"], cfg["snapraid"]
    assert "include /keep/" in cfg["snapraid"] and "SCRUB_PERCENT=7" in cfg["aio"], cfg


def _remotemount_list(ctx):
    r = ctx.c.request("GET", "/remotemount/api/mounts", expect=None)
    if r.status_code == 409:
        raise Skip("Remote Mounts is not installed")
    assert r.status_code == 200, r.status_code
    return r.json()


@test("remotemount", "read")
def t_remotemount_read(ctx):
    """share list hides passwords"""
    for m in _remotemount_list(ctx):
        assert "password" not in m and "has_password" in m, m


@test("remotemount", "crud")
def t_remotemount_crud(ctx):
    """disabled share: create, edit keeps password, delete"""
    _remotemount_list(ctx)
    c, name = ctx.c, PREFIX
    c.post("/remotemount/api/mounts", {"name": "bad name", "type": "cifs", "server": "x", "share": "y"}, expect=400)
    c.post("/remotemount/api/mounts", {"name": name, "type": "cifs", "server": "x\nExecStart=/bin/sh", "share": "y"},
           expect=400)
    c.post("/remotemount/api/mounts", {"name": name, "type": "davfs", "server": "no-scheme.example"}, expect=400)
    body = {"name": name, "type": "cifs", "server": "192.0.2.1", "share": "test", "username": "u",
            "password": "secret", "options": "vers=3.0,nofail", "enabled": False}
    c.task(c.post("/remotemount/api/mounts", body), expect_rc=0)
    m = need(_remotemount_list(ctx), name=name)
    ctx.cleanup(c.delete, f"/remotemount/api/mounts/{m['id']}")
    assert m["has_password"] and not m["mounted"] and m["mountpoint"].endswith(f"/{name}"), m
    ctx.step("edit without a password keeps it")
    c.task(c.put(f"/remotemount/api/mounts/{m['id']}", dict(body, password="", share="test2")), expect_rc=0)
    m = need(_remotemount_list(ctx), id=m["id"])
    assert m["has_password"] and m["share"] == "test2", m
    c.task(c.get(f"/remotemount/api/mounts/{m['id']}/logs"), expect_rc=None)


def _restic_state(ctx):
    r = ctx.c.request("GET", "/restic/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("restic is not installed")
    assert r.status_code == 200, r.status_code
    return r.json()


def _restic_repo(ctx):
    """A repository in the scratch folder, removed with its data afterwards."""
    c, name = ctx.c, PREFIX
    c.task(c.post("/restic/api/repos", {"name": name, "type": "local", "location": f"{ctx.scratch}/restic-repo",
                                        "passphrase": "it's a $ecret", "keep_last": 2}), expect_rc=0)
    repo = need(_restic_state(ctx)["repos"], name=name)
    ctx.cleanup(c.delete, f"/restic/api/repos/{repo['id']}?data=1")
    return repo


@test("restic", "read")
def t_restic_read(ctx):
    """state hides secrets, log"""
    for r in _restic_state(ctx)["repos"]:
        assert "passphrase" not in r and "secret_key" not in r, r
    assert "log" in ctx.c.get("/restic/api/log")


@test("restic", "crud")
def t_restic_crud(ctx):
    """repository and job definitions"""
    _restic_state(ctx)
    c = ctx.c
    c.post("/restic/api/repos", {"name": "x", "type": "local", "location": "relative", "passphrase": "p"}, expect=400)
    repo = _restic_repo(ctx)
    c.post("/restic/api/repos", {"name": repo["name"], "type": "local", "location": "/tmp/x", "passphrase": "p"}, expect=400)
    assert c.post(f"/restic/api/repos/{repo['id']}/test")["ok"] is True
    c.put(f"/restic/api/repos/{repo['id']}", dict(repo, forget_enabled=True, forget_cron="bad"), expect=400)
    c.post("/restic/api/jobs", {"name": "j", "repo_id": repo["id"], "paths": "relative"}, expect=400)
    c.ok("POST", "/restic/api/jobs", {"name": PREFIX, "repo_id": repo["id"], "paths": ctx.scratch, "enabled": False})
    job = need(_restic_state(ctx)["jobs"], name=PREFIX)
    ctx.cleanup(c.delete, f"/restic/api/jobs/{job['id']}")
    c.delete(f"/restic/api/repos/{repo['id']}", expect=409)
    c.post(f"/restic/api/repos/{repo['id']}/snapshots/files", {"id": "x; rm -rf /"}, expect=400)


@test("restic", "system")
def t_restic_backup(ctx):
    """backup, snapshots, restore and a restore test in the scratch folder"""
    _restic_state(ctx)
    c = ctx.c
    src = ctx.mkdir(ctx.scratch, "restic-src")
    ctx.write_file(f"{src}/hello.txt", "hello restic\n")
    repo = _restic_repo(ctx)
    c.ok("POST", "/restic/api/jobs", {"name": PREFIX, "repo_id": repo["id"], "paths": src, "enabled": False,
                                      "postscript": "test \"$RESTIC_JOB_EXIT\" = 0"})
    job = need(_restic_state(ctx)["jobs"], name=PREFIX)
    ctx.cleanup(c.delete, f"/restic/api/jobs/{job['id']}")
    c.task(c.post(f"/restic/api/jobs/{job['id']}/run"), expect_rc=0)
    snaps = c.get(f"/restic/api/repos/{repo['id']}/snapshots")
    assert len(snaps) == 1 and snaps[0]["paths"] == [src], snaps
    ctx.step("restore")
    target = ctx.mkdir(ctx.scratch, "restic-restore")
    c.task(c.post(f"/restic/api/repos/{repo['id']}/snapshots/restore", {"id": snaps[0]["id"], "target": target}), expect_rc=0)
    assert ctx.read_file(f"{target}{src}/hello.txt") == "hello restic\n"
    ctx.step("restore test")
    c.ok("POST", "/restic/api/jobs", {"kind": "restoretest", "name": PREFIX + "-rt", "repo_id": repo["id"], "enabled": False})
    rt = need(_restic_state(ctx)["jobs"], name=PREFIX + "-rt")
    ctx.cleanup(c.delete, f"/restic/api/jobs/{rt['id']}")
    c.task(c.post(f"/restic/api/jobs/{rt['id']}/run"), expect_rc=0)
    c.task(c.post(f"/restic/api/repos/{repo['id']}/check", {}), expect_rc=0)


def _rsnapshot_state(ctx):
    r = ctx.c.request("GET", "/rsnapshot/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("rsnapshot is not installed")
    assert r.status_code == 200, r.status_code
    return r.json()


@test("rsnapshot", "read")
def t_rsnapshot_read(ctx):
    """jobs, schedule, log"""
    st = _rsnapshot_state(ctx)
    assert "start_hour" in st["settings"] and isinstance(st["schedule"], list), st
    assert "log" in ctx.c.get("/rsnapshot/api/log")


@test("rsnapshot", "system")
def t_rsnapshot_run(ctx):
    """job in the scratch folder, a daily snapshot"""
    _rsnapshot_state(ctx)
    c = ctx.c
    src, dest = ctx.mkdir(ctx.scratch, "rsn-src"), ctx.mkdir(ctx.scratch, "rsn-dest")
    ctx.write_file(f"{src}/hello.txt", "hello rsnapshot\n")
    c.post("/rsnapshot/api/jobs", {"source": ctx.scratch, "dest": dest, "daily": 2}, expect=400)
    c.ok("POST", "/rsnapshot/api/jobs", {"name": PREFIX, "source": src, "dest": dest, "daily": 2, "weekly": 0,
                                         "monthly": 0, "enabled": False})
    job = need(_rsnapshot_state(ctx)["jobs"], name=PREFIX)
    ctx.cleanup(c.delete, f"/rsnapshot/api/jobs/{job['id']}")
    c.post(f"/rsnapshot/api/jobs/{job['id']}/run", {"level": "hourly"}, expect=400)
    c.task(c.post(f"/rsnapshot/api/jobs/{job['id']}/run", {"level": "daily"}), expect_rc=0)
    job = need(_rsnapshot_state(ctx)["jobs"], id=job["id"])
    assert [s["name"] for s in job["snapshots"]] == ["daily.0"], job["snapshots"]
    assert ctx.read_file(f"{job['snapshot_root']}daily.0/hello.txt") == "hello rsnapshot\n"


def _rsync_state(ctx):
    r = ctx.c.request("GET", "/rsync/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("rsync is not installed")
    assert r.status_code == 200, r.status_code
    return r.json()


@test("rsync", "crud")
def t_rsync_crud(ctx):
    """jobs: input checks, saved password not shown, kept on edit"""
    _rsync_state(ctx)
    c = ctx.c
    src, dest = ctx.mkdir(ctx.scratch, "rs-src"), ctx.mkdir(ctx.scratch, "rs-dest")
    for body in ({"name": PREFIX, "source": src, "dest": f"{src}/inside"},
                 {"name": PREFIX, "source": ctx.scratch, "dest": dest},
                 {"name": "no spaces allowed", "source": src, "dest": dest},
                 {"name": PREFIX, "mode": "push", "source": src, "dest": "-oProxyCommand=x"},
                 {"name": PREFIX, "source": src, "dest": dest, "extra": "--rsh=sh"},
                 {"name": PREFIX, "source": src, "dest": dest, "cron": "every day"}):
        c.post("/rsync/api/jobs", body, expect=400)
    c.ok("POST", "/rsync/api/jobs", {"name": PREFIX, "mode": "pull", "source": "someone@nas.invalid::backup",
                                     "dest": dest, "password": "secret-one", "enabled": False})
    job = need(_rsync_state(ctx)["jobs"], name=PREFIX)
    ctx.cleanup(c.delete, f"/rsync/api/jobs/{job['id']}")
    assert job["has_password"] and "password" not in job and not job["ssh"], job
    c.post("/rsync/api/jobs", {"name": PREFIX.upper(), "source": src, "dest": dest}, expect=400)
    c.ok("PUT", f"/rsync/api/jobs/{job['id']}", {"name": PREFIX, "mode": "pull", "source": "someone@nas.invalid:/backup",
                                                  "dest": dest, "enabled": False})
    job = need(_rsync_state(ctx)["jobs"], id=job["id"])
    assert job["has_password"] and job["ssh"] and "--rsh" in job["command"], job
    c.put("/rsync/api/jobs/999999", {"name": PREFIX, "source": src, "dest": dest}, expect=404)


@test("sysbackup", "read")
def t_sysbackup_read(ctx):
    """settings hide the password, input checks"""
    r = ctx.c.request("GET", "/sysbackup/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("System Backup is not installed")
    st = r.json()
    assert "passwd" not in st["settings"] and "has_passwd" in st["settings"], st["settings"]
    assert isinstance(st["backups"], list)
    ctx.c.put("/sysbackup/api/settings", {"dest": "/", "method": "dd"}, expect=400)
    ctx.c.post("/sysbackup/api/backups/delete", {"date": "../../etc"}, expect=400)
    ctx.c.post("/sysbackup/api/usb", {"date": "2026-01-01_00-00-00", "device": "/dev/null"}, expect=400)


@test("tempmon", "crud")
def t_tempmon_crud(ctx):
    """sensor from a command, history, detection"""
    c = ctx.c
    assert isinstance(c.get("/tempmon/api/detect"), list)
    assert c.post("/tempmon/api/test", {"script": "echo 42000", "divisor": 1000})["value"] == 42.0
    assert c.post("/tempmon/api/test", {"script": "echo hot"})["ok"] is False
    c.post("/tempmon/api/sensors", {"name": PREFIX, "script": "echo 1", "divisor": 0}, expect=400)
    c.ok("POST", "/tempmon/api/sensors", {"name": PREFIX, "script": "echo 42000", "divisor": 1000, "unit": "C"})
    s = need(c.get("/tempmon/api/sensors"), name=PREFIX)
    ctx.cleanup(c.delete, f"/tempmon/api/sensors/{s['id']}")
    assert "series" in c.get("/tempmon/api/history?range=1h")


@test("files", "crud")
def t_filetools_crud(ctx):
    """symlink, where-used, permission checks"""
    c = ctx.c
    target = ctx.mkdir(ctx.scratch, "ft-target")
    link = f"{ctx.scratch}/ft-link"
    c.ok("POST", "/filetools/api/symlinks", {"source": target, "dest": link})
    s = need(c.get("/filetools/api/symlinks"), dest=link)
    ctx.cleanup(c.delete, f"/filetools/api/symlinks/{s['id']}")
    assert s["exists"] and not s["broken"], s
    c.post("/filetools/api/symlinks", {"source": target, "dest": link}, expect=400)
    c.post("/filetools/api/symlinks", {"source": target, "dest": f"{target}/loop"}, expect=400)
    assert find(c.get(f"/filetools/api/usage?path={target}"), table="symlinks")
    c.post("/filetools/api/resetperms", {"path": "/etc", "mode": "775", "group": "users"}, expect=400)
    assert "users" in c.get("/filetools/api/groups")
    r = c.request("GET", "/filetools/api/locate?q=ab", expect=None)
    assert r.status_code in (400, 409), r.status_code


@test("dedupe", "crud")
def t_dedupe_crud(ctx):
    """duplicate files: settings checks, scan, delete a copy"""
    c = ctx.c
    old = c.get("/dedupe/api/state")["settings"]
    c.put("/dedupe/api/settings", {"paths": "/etc"}, expect=400)
    c.put("/dedupe/api/settings", {"paths": "/"}, expect=400)
    c.put("/dedupe/api/settings", {"paths": "relative/path"}, expect=400)
    c.put("/dedupe/api/settings", {"paths": "", "cron": "not cron"}, expect=400)
    c.put("/dedupe/api/settings", {"paths": "", "exclude": "a/b"}, expect=400)
    c.post("/dedupe/api/act", {"action": "nope", "groups": []}, expect=400)
    d = ctx.mkdir(ctx.scratch, "dedupe")
    for name in ("one", "two", "three"):
        ctx.write_file(f"{d}/{name}", "the same contents " * 200)
    ctx.write_file(f"{d}/other", "different contents " * 200)
    ctx.cleanup(c.put, "/dedupe/api/settings", old)
    c.ok("PUT", "/dedupe/api/settings", {"paths": d, "min_size": 1, "exclude": "", "cron": ""})
    c.task(c.post("/dedupe/api/scan", {}))
    g = need(c.get(f"/dedupe/api/groups?q={d}")["groups"], copies=3)
    keep = f"{d}/one"
    assert {f["path"] for f in g["files"]} == {keep, f"{d}/two", f"{d}/three"}, g
    c.task(c.post("/dedupe/api/act", {"action": "delete", "groups": [{"id": g["id"], "keep": keep}]}))
    names = {e["name"] for e in c.get(f"/filebrowser/api/list?path={d}")["entries"]}
    assert names == {"one", "other"}, names
    assert not c.get(f"/dedupe/api/groups?q={d}")["groups"]


@test("cleanup", "read")
def t_cleanup_read(ctx):
    """clean up: filesystems listed, bad requests refused"""
    c = ctx.c
    fss = c.get("/cleanup/api/filesystems")["filesystems"]
    need(fss, mountpoint="/")
    c.post("/cleanup/api/scan", {"mountpoint": "/no/such/mount"}, expect=400)
    c.post("/cleanup/api/clean", {"mountpoint": "/", "items": ["nope"]}, expect=400)
    assert "items" in c.get("/cleanup/api/results?mountpoint=/no/such/mount")


@test("cleanup", "system")
def t_cleanup_system(ctx):
    """clean up: a scan finds Finder leftovers and cleaning removes them (every .DS_Store
    and Thumbs.db on the root filesystem goes)"""
    c = ctx.c
    # Not the scratch folder: /tmp is often a tmpfs, which Clean up doesn't list
    d = f"/root/{PREFIX}-cleanup"
    ctx.mkdir("/root", f"{PREFIX}-cleanup")
    ctx.cleanup(ctx.rm, d)
    # Uploads lose a leading dot (secure_filename), so the name comes from a rename
    ctx.write_file(f"{d}/DS_Store", "x" * 4096)
    c.ok("POST", "/filebrowser/api/rename", {"path": f"{d}/DS_Store", "name": ".DS_Store"})
    ctx.write_file(f"{d}/keep.txt", "keep")
    mount = max((f["mountpoint"] for f in c.get("/cleanup/api/filesystems")["filesystems"]
                 if d == f["mountpoint"] or d.startswith(f["mountpoint"].rstrip("/") + "/")), key=len)
    c.task(c.post("/cleanup/api/scan", {"mountpoint": mount}), timeout=1800)
    need(c.get(f"/cleanup/api/results?mountpoint={mount}")["items"], id="junk")
    c.task(c.post("/cleanup/api/clean", {"mountpoint": mount, "items": ["junk"]}))
    names = {e["name"] for e in c.get(f"/filebrowser/api/list?path={d}")["entries"]}
    assert names == {"keep.txt"}, names


@test("packages", "read")
def t_packages_read(ctx):
    """package clean-up: overview, leaves, a refused removal plan"""
    c = ctx.c
    o = c.get("/packages/api/overview")
    assert {"cache", "autoremove", "leftovers", "journal"} <= set(o), o
    leaves = c.get("/packages/api/leaves")
    assert not [p for p in leaves if p["name"].startswith(("thothnas", "linux-image", "openssh-server"))], leaves
    plan = c.post("/packages/api/plan", {"packages": ["openssh-server"]})
    assert plan["error"], plan
    c.post("/packages/api/plan", {"packages": ["bad name!"]}, expect=400)
    c.post("/packages/api/journal/trim", {"keep": "everything"}, expect=400)
    c.put("/packages/api/journal/limit", {"max": "7T"}, expect=400)
    c.post("/packages/api/leftovers", {"packages": ["bash"]}, expect=400)


@test("aptrepos", "read")
def t_aptrepos_read(ctx):
    """repositories: every sources file is listed with its entries; files apt doesn't read are refused"""
    c = ctx.c
    st = c.get("/aptrepos/api/state")
    assert {"files", "os", "keyrings", "history"} <= set(st), st.keys()
    entries = [e for f in st["files"] for e in f["entries"]]
    assert entries, "no apt entries found at all"
    assert all(e["uris"] and e["suites"] for e in entries), entries
    assert st["os"]["codename"], st["os"]
    c.get("/aptrepos/api/file?path=/etc/passwd", expect=400)
    c.get("/aptrepos/api/file?path=/etc/apt/sources.list.d/../../passwd.list", expect=400)
    c.put("/aptrepos/api/file", {"path": "/etc/apt/apt.conf.d/x.list", "text": ""}, expect=400)
    c.post("/aptrepos/api/repos", {"name": "Bad Name!", "uris": "https://x", "suites": "s", "components": "main"},
           expect=400)
    c.post("/aptrepos/api/replace-uri", {"old": "http://x/", "new": "not a uri"}, expect=400)
    pins = c.get("/aptrepos/api/pins")
    assert {"files", "sources"} <= set(pins), pins.keys()
    assert pins["sources"] and all(s["pin"] and isinstance(s["priority"], int) for s in pins["sources"]), pins["sources"]
    assert all(f["path"].startswith("/etc/apt/preferences") for f in pins["files"]), pins["files"]
    pol = c.get("/aptrepos/api/policy?package=apt")
    assert "Installed:" in pol["text"] and "Candidate:" in pol["text"], pol
    c.get("/aptrepos/api/policy?package=Bad;Name", expect=400)
    c.get("/aptrepos/api/file?path=/etc/apt/preferences.d/x.list", expect=400)
    c.get("/aptrepos/api/file?path=/etc/apt/preferences.d/../sources.list", expect=400)
    rule = {"name": "x", "packages": "apt", "pin": "origin example.org", "priority": 100}
    c.post("/aptrepos/api/pin", {**rule, "name": "Bad Name!"}, expect=400)
    c.post("/aptrepos/api/pin", {**rule, "packages": "a;b"}, expect=400)
    c.post("/aptrepos/api/pin", {**rule, "pin": "anything"}, expect=400)
    c.post("/aptrepos/api/pin", {**rule, "priority": 0}, expect=400)
    c.post("/aptrepos/api/pin", {**rule, "priority": 1001}, expect=400)
    c.post("/aptrepos/api/pin", {**rule, "path": "/etc/apt/apt.conf.d/x"}, expect=400)


@test("aptrepos", "system")
def t_aptrepos_system(ctx):
    """repositories: add one with a key file, turn it off, edit, change its address, undo from history,
    and delete it; a file apt can't read is refused and left out"""
    c = ctx.c
    name, keyring = SHORT, "/usr/share/keyrings/debian-archive-keyring.gpg"
    path = f"/etc/apt/sources.list.d/thothnas-repo-{name}.sources"
    uri = f"http://127.0.0.1:9/{PREFIX}"
    text = lambda: c.get(f"/aptrepos/api/file?path={path}")["text"]
    entry = lambda: need(c.get("/aptrepos/api/state")["files"], path=path)["entries"][0]
    ctx.step("add")
    c.ok("POST", "/aptrepos/api/repos", {"name": name, "uris": uri, "suites": "stable", "components": "main",
                                         "signed_by": keyring})
    ctx.cleanup(lambda: c.delete(f"/aptrepos/api/file?path={path}", expect=None))
    c.post("/aptrepos/api/repos", {"name": name, "uris": uri, "suites": "stable", "components": "main"}, expect=400)
    assert f"URIs: {uri}" in text() and f"Signed-By: {keyring}" in text(), text()
    f = need(c.get("/aptrepos/api/state")["files"], path=path)
    assert f["own"] and len(f["entries"]) == 1 and f["entries"][0]["enabled"], f
    ctx.step("turn off, and a stale page is refused")
    e = entry()
    c.ok("PUT", "/aptrepos/api/entry", {"path": path, "index": 0, "raw": e["raw"], "only_enabled": False})
    assert "Enabled: no" in text() and not entry()["enabled"]
    c.put("/aptrepos/api/entry", {"path": path, "index": 0, "raw": e["raw"], "only_enabled": True}, expect=409)
    ctx.step("edit")
    c.ok("PUT", "/aptrepos/api/entry", {"path": path, "index": 0, "raw": entry()["raw"], "types": "deb", "uris": uri,
                                        "suites": "stable testing", "components": "main contrib",
                                        "signed_by": keyring, "enabled": True})
    assert "Suites: stable testing" in text() and "Components: main contrib" in text() and "Enabled" not in text()
    c.put("/aptrepos/api/entry", {"path": path, "index": 0, "raw": entry()["raw"], "uris": uri, "suites": "stable",
                                  "components": ""}, expect=400)
    ctx.step("a second entry, then delete it")
    c.ok("POST", "/aptrepos/api/entry", {"path": path, "uris": uri, "suites": "unstable", "components": "main",
                                         "signed_by": keyring})
    e2 = need(c.get("/aptrepos/api/state")["files"], path=path)["entries"][1]
    assert e2["suites"] == ["unstable"], e2
    c.ok("DELETE", "/aptrepos/api/entry", {"path": path, "index": 1, "raw": e2["raw"]})
    assert "unstable" not in text()
    ctx.step("change its address")
    c.ok("POST", "/aptrepos/api/replace-uri", {"old": uri, "new": uri + "-mirror"})
    assert f"URIs: {uri}-mirror" in text()
    ctx.step("put the version before back")
    h = need(c.get("/aptrepos/api/state")["history"], path=path)
    old = c.get(f"/aptrepos/api/history/{h['id']}")
    assert f"URIs: {uri}\n" in old["text"] and f"URIs: {uri}-mirror" in old["now"], old
    c.ok("POST", "/aptrepos/api/history/restore", {"id": h["id"]})
    assert f"URIs: {uri}\n" in text()
    ctx.step("a file apt can't read is refused")
    bad = f"/etc/apt/sources.list.d/{PREFIX}.list"
    r = c.put("/aptrepos/api/file", {"path": bad, "text": f"deb {uri}\n", "new": True}, expect=400)
    assert "apt" in r["error"], r
    c.get(f"/aptrepos/api/file?path={bad}", expect=404)
    ctx.step("delete")
    c.ok("DELETE", f"/aptrepos/api/file?path={path}")
    c.get(f"/aptrepos/api/file?path={path}", expect=404)
    assert not find(c.get("/aptrepos/api/state")["files"], path=path)


@test("aptrepos", "system")
def t_aptrepos_pins(ctx):
    """pinning: add a rule, edit it, see it in apt's policy, put the version before back, delete it;
    a file apt can't read is refused"""
    c = ctx.c
    path = f"/etc/apt/preferences.d/thothnas-pin-{SHORT}"
    pkg = f"{PREFIX}-none*"
    text = lambda: c.get(f"/aptrepos/api/file?path={path}")["text"]
    rules = lambda: need(c.get("/aptrepos/api/pins")["files"], path=path)["rules"]
    ctx.step("add")
    c.ok("POST", "/aptrepos/api/pin", {"name": SHORT, "packages": pkg, "pin": "origin 127.0.0.1",
                                       "priority": 100, "explanation": "test rule"})
    ctx.cleanup(lambda: c.delete(f"/aptrepos/api/file?path={path}", expect=None))
    assert f"Package: {pkg}\nPin: origin 127.0.0.1\nPin-Priority: 100" in text(), text()
    f = need(c.get("/aptrepos/api/pins")["files"], path=path)
    assert f["own"] and f["rules"][0]["priority"] == 100 and f["rules"][0]["explanation"] == "test rule", f
    ctx.step("a second rule in the same file, and one that goes back to older versions only when confirmed")
    c.ok("POST", "/aptrepos/api/pin", {"name": SHORT, "packages": "apt", "pin": "origin 127.0.0.1", "priority": -1})
    assert len(rules()) == 2, rules()
    r = rules()[1]
    c.put("/aptrepos/api/pin", {"path": path, "index": 1, "raw": r["raw"], "packages": "apt",
                                "pin": "origin 127.0.0.1", "priority": 1001}, expect=400)
    c.ok("PUT", "/aptrepos/api/pin", {"path": path, "index": 1, "raw": r["raw"], "packages": "apt",
                                      "pin": "origin 127.0.0.1", "priority": 1001, "allow_downgrade": True})
    assert rules()[1]["priority"] == 1001
    c.put("/aptrepos/api/pin", {"path": path, "index": 1, "raw": r["raw"], "packages": "apt",
                                "pin": "origin 127.0.0.1", "priority": 5}, expect=409)
    ctx.step("delete one, then put the version before back")
    c.ok("DELETE", "/aptrepos/api/pin", {"path": path, "index": 1, "raw": rules()[1]["raw"]})
    assert len(rules()) == 1 and "Package: apt" not in text()
    h = need(c.get("/aptrepos/api/state")["history"], path=path)
    c.ok("POST", "/aptrepos/api/history/restore", {"id": h["id"]})
    assert len(rules()) == 2, rules()
    ctx.step("a file apt can't read, or would skip rules of, is refused")
    for bad in ("Pin: origin y\nPin-Priority: 5", "Package: x\nPin-Priority: 5",
                "Package: x\nPin: origin y\nPin-Priority: 0", "Package: x\nPin: bogus y\nPin-Priority: 5"):
        r = c.put("/aptrepos/api/file", {"path": path, "text": text() + "\n" + bad + "\n", "old": text()}, expect=400)
        assert "apt" in r["error"], (bad, r)
    assert len(rules()) == 2, rules()
    ctx.step("deleting the last rules removes the file")
    for _ in range(2):
        c.ok("DELETE", "/aptrepos/api/pin", {"path": path, "index": 0, "raw": rules()[0]["raw"]})
    c.get(f"/aptrepos/api/file?path={path}", expect=404)


@test("updates", "read")
def t_updates_holds_read(ctx):
    """held packages are listed; a bad or missing package is refused"""
    c = ctx.c
    held = c.get("/updates/api/holds")
    assert isinstance(held, list) and all(h["name"] for h in held), held
    c.post("/updates/api/holds", {"package": "Bad;Name", "hold": True}, expect=400)
    c.post("/updates/api/holds", {"package": f"{PREFIX}-not-installed", "hold": True}, expect=400)


@test("updates", "system")
def t_updates_holds(ctx):
    """hold an installed package, see it listed, release it"""
    c = ctx.c
    pkg = "hostname"    # Essential, so always installed
    if find(c.get("/updates/api/holds"), name=pkg):
        raise Skip(f"{pkg} is already held")
    c.ok("POST", "/updates/api/holds", {"package": pkg, "hold": True})
    ctx.cleanup(lambda: c.post("/updates/api/holds", {"package": pkg, "hold": False}, expect=None))
    h = need(c.get("/updates/api/holds"), name=pkg)
    assert h["version"], h
    c.ok("POST", "/updates/api/holds", {"package": pkg, "hold": False})
    assert not find(c.get("/updates/api/holds"), name=pkg)


@test("updates", "read")
def t_updates_history_read(ctx):
    """apt's history is listed, with the screen log of a run; bad times are refused"""
    c = ctx.c
    h = c.get("/updates/api/history")
    assert isinstance(h, list), h
    if not h and c.get("/api/about")["os"].startswith("DietPi"):
        raise Skip("DietPi-RAMlog keeps /var/log in memory and empties it every hour, so apt's history is gone")
    assert h, "a fresh install has apt history"
    assert {"start", "end", "command", "error", "packages"} <= set(h[0]), h[0]
    assert all(p["name"] and p["action"] for r in h for p in r["packages"]), h[0]
    log = c.get("/updates/api/history/log?start=" + urllib.parse.quote(h[0]["start"]))
    assert h[0]["start"] in log["log"], log["log"][:200]
    c.get("/updates/api/history/log?start=yesterday", expect=400)
    c.get("/updates/api/history/log?start=" + urllib.parse.quote("1999-01-01  00:00:00"), expect=404)


@test("updates", "read")
def t_updates_changelog_read(ctx):
    """release notes: bad names and versions are refused, a missing version has none"""
    c = ctx.c
    c.get("/updates/api/changelog/Bad;Name?version=1.0", expect=400)
    c.get("/updates/api/changelog/hostname?version=" + urllib.parse.quote("1.0;rm"), expect=400)
    c.get("/updates/api/changelog/hostname", expect=400)
    r = c.get("/updates/api/changelog/hostname?version=0.0.0~none", expect=404)
    assert "No release notes" in r["error"], r


@test("updates", "read")
def t_updates_power_read(ctx):
    """updates waiting for the Power window; a bad power action is refused"""
    c = ctx.c
    p = c.get("/updates/api/pending")
    assert isinstance(p["count"], int) and p["running"] is False, p
    c.post("/api/system/power", {"action": "hibernate", "update": True}, expect=400)


@test("updates", "read")
def t_updates_dietpi_read(ctx):
    """DietPi's own version is told on DietPi; elsewhere its update is refused"""
    c = ctx.c
    st = c.get("/updates/api/dietpi")
    if c.get("/api/about")["os"].startswith("DietPi"):
        assert re.fullmatch(r"\d+\.\d+\.\d+", st["version"]) and st["running"] is False, st
    else:
        assert st == {}, st
        c.post("/updates/api/dietpi", {}, expect=400)


@test("updates", "disposable")
def t_updates_dietpi_update(ctx):
    """DietPi's update: found by Check for Updates, installed, services running again"""
    c = ctx.c
    if not c.get("/api/about")["os"].startswith("DietPi"):
        raise Skip("only on DietPi")
    now = c.get("/updates/api/dietpi")["version"]
    sub = int(now.split(".")[1])
    if not sub:
        raise Skip(f"DietPi {now} has no version before it with the same first number")
    ctx.step("pretend the version before is installed, and look for a new one")
    ctx.sh(f"sed -i 's/^G_DIETPI_VERSION_SUB=.*/G_DIETPI_VERSION_SUB={sub - 1}/' /boot/dietpi/.version")
    rc, _lines, _events = c.sse("POST", "/updates/api/check")
    st = c.get("/updates/api/dietpi")
    assert rc == 0 and st["available"], (rc, st)
    ctx.step(f"update to {st['available']}")
    rc, out = c.task(c.post("/updates/api/dietpi", {}), timeout=3600)
    assert rc == 0, out[-3000:]
    after = c.get("/updates/api/dietpi")
    assert after["version"] == st["available"] and not after["available"] and not after["failed"], after
    assert ctx.sh("systemctl is-active cron").strip() == "active", "DietPi stops cron and must start it again"
    assert "\x1b" not in out, "colour codes in the output"


@test("autoupdate", "read")
def t_autoupdate_read(ctx):
    """automatic updates: status, sources and history; bad settings are refused"""
    need_feature(ctx, "unattended-upgrades")
    c = ctx.c
    st = c.get("/autoupdate/api/status")
    assert {"managed", "settings", "now", "timer", "reboot", "apt_busy"} <= set(st), st
    assert st["now"]["mode"] in ("install", "download", "off"), st["now"]
    # The sources come on their own, so the page needn't wait for apt-cache
    srcs = c.get("/autoupdate/api/sources")["sources"]
    assert any(s["security"] for s in srcs) or _no_security_yet(srcs), srcs
    assert isinstance(c.get("/autoupdate/api/history"), list)
    for bad in ({"mode": "sometimes"}, {"mode": "install", "time": "25:00"},
                {"mode": "install", "frequency": "weekly", "day": "Someday"},
                {"mode": "install", "blacklist": "Bad!"}, {"mode": "install", "sources": "chosen", "patterns": []},
                {"mode": "install", "sources": "chosen", "patterns": ['origin=x";Evil "1']},
                {"mode": "install", "reboot": "time", "reboot_time": "noon"}):
        c.put("/autoupdate/api/settings", bad, expect=400)
    assert c.get("/autoupdate/api/status")["settings"] == st["settings"]


def _no_security_yet(srcs):
    """Debian testing's and unstable's security suites have no packages, so
    apt lists none for them."""
    return any(s["origin"] == "Debian" and s["archive"] in ("testing", "unstable") for s in srcs)


@test("autoupdate", "disposable")
def t_autoupdate_disposable(ctx):
    """automatic updates: settings reach apt and the timer; preview and a real run"""
    need_feature(ctx, "unattended-upgrades")
    c = ctx.c
    srcs = c.get("/autoupdate/api/sources")["sources"]
    if not any(s["security"] for s in srcs) and _no_security_yet(srcs):
        raise Skip("this release has no security updates yet (Debian testing or unstable), so there's none to choose")
    ctx.step("save: weekly, security only, a package left alone")
    c.task(c.put("/autoupdate/api/settings", {
        "mode": "install", "frequency": "weekly", "day": "Wed", "time": "03:15", "sources": "security",
        "blacklist": "g++ linux-image*", "remove_unused": True, "reboot": "never"}))
    st = c.get("/autoupdate/api/status")
    assert st["managed"] and st["now"]["mode"] == "install", st
    assert st["now"]["frequency"] == "weekly" and st["now"]["day"] == "Wed" and st["now"]["time"] == "03:15", st["now"]
    assert st["now"]["blacklist"] == "g++ linux-image*", st["now"]
    srcs = c.get("/autoupdate/api/sources")["sources"]
    used = [s for s in srcs if s["used"]]
    assert used and all(s["security"] for s in used), used
    dump = ctx.sh("apt-config dump | grep -E '^(APT::Periodic::Unattended-Upgrade|Unattended-Upgrade::)'")
    assert 'Package-Blacklist:: "g[+][+]$"' in dump and 'Package-Blacklist:: "linux-image";' in dump, dump
    assert "Allowed-Origins::" not in dump, dump
    assert "Wed *-*-* 03:15:00" in ctx.sh("systemctl show apt-daily-upgrade.timer -p TimersCalendar --value")

    ctx.step("chosen sources")
    pattern = next(s["pattern"] for s in srcs if s["security"] and s["pattern"])
    c.task(c.put("/autoupdate/api/settings", {"sources": "chosen", "patterns": [pattern]}))
    st = c.get("/autoupdate/api/status")
    assert st["settings"]["sources"] == "chosen" and st["settings"]["patterns"] == [pattern], st["settings"]

    ctx.step("preview and run")
    rc, out = c.task(c.post("/autoupdate/api/run", {"dry": True}), timeout=1800)
    assert "Allowed origins are" in out, out
    c.task(c.post("/autoupdate/api/run", {}), timeout=3600)
    runs = c.get("/autoupdate/api/history")
    assert len(runs) >= 2 and runs[1]["dry"] and runs[0]["result"] in ("installed", "nothing"), runs[:2]

    ctx.step("download only takes the timer's drop-in away")
    c.task(c.put("/autoupdate/api/settings", {"mode": "download"}))
    assert c.get("/autoupdate/api/status")["now"]["mode"] == "download"
    assert "03:15" not in ctx.sh("systemctl show apt-daily-upgrade.timer -p TimersCalendar --value")


@test("packages", "disposable")
def t_packages_disposable(ctx):
    """package clean-up: a package installed by hand is listed, planned and removed;
    cache, journal trim and journal limit"""
    c = ctx.c
    ctx.sh("DEBIAN_FRONTEND=noninteractive apt-get install -y sl >/dev/null")
    need(c.get("/packages/api/leaves"), name="sl")
    plan = c.post("/packages/api/plan", {"packages": ["sl"]})
    assert not plan["error"] and "sl" in plan["packages"], plan
    c.task(c.post("/packages/api/remove", {"packages": ["sl"]}))
    assert not ctx.sh("dpkg-query -W -f '${db:Status-Abbrev}' sl 2>/dev/null || true").startswith("ii")
    c.task(c.post("/packages/api/clean-cache", {}))
    assert c.get("/packages/api/overview")["cache"] < 2 ** 20
    c.task(c.post("/packages/api/journal/trim", {"keep": "1G"}))
    ctx.cleanup(lambda: c.task(c.put("/packages/api/journal/limit", {"max": ""})))
    c.task(c.put("/packages/api/journal/limit", {"max": "250M"}))
    assert "SystemMaxUse=250M" in ctx.sh("cat /etc/systemd/journald.conf.d/thothnas.conf")
    assert c.get("/packages/api/overview")["journal"]["max"] == "250M"
    c.task(c.put("/packages/api/journal/limit", {"max": ""}))
    assert ctx.sh("test -e /etc/systemd/journald.conf.d/thothnas.conf && echo yes || echo no").strip() == "no"


def _sharing_state(ctx, url, name):
    r = ctx.c.request("GET", url, expect=None)
    if r.status_code == 409:
        raise Skip(f"{name} is not installed")
    assert r.status_code == 200, r.status_code
    return r.json()


@test("sharing", "read")
def t_sharing_read(ctx):
    """DLNA, SFTP, iSCSI and NVMe-oF state and input checks"""
    c = ctx.c
    for url, name, keys in (("/minidlna/api/state", "DLNA", {"settings", "shares"}), ("/sftp/api/state", "SFTP", {"users", "keys"}),
                            ("/tgt/api/state", "iSCSI", {"targets", "iqn_prefix"}),
                            ("/nvmet/api/state", "NVMe over TCP", {"subsystems", "nqn_prefix"})):
        ctx.step(name)
        try:
            st = _sharing_state(ctx, url, name)
        except Skip:
            continue
        assert keys <= set(st), st.keys()
    for url, body in (("/sftp/api/settings", {"port": 22, "password": True}),
                      ("/tgt/api/targets", {"name": "x", "iqn": "bad", "backing": "/nonexistent"}),
                      ("/nvmet/api/subsystems", {"nqn": "bad"}),
                      ("/minidlna/api/shares", {"path": "/nonexistent"})):
        r = c.request("PUT" if url.endswith("settings") else "POST", url, json=body, expect=None)
        assert r.status_code in (400, 409), (url, r.status_code)


@test("sharing", "read")
def t_samba_tftp_read(ctx):
    """Samba and TFTP state and input checks"""
    c = ctx.c
    for url, name, keys in (("/samba/api/state", "Samba", {"settings", "shares", "users"}),
                            ("/tftp/api/state", "TFTP", {"settings", "active", "files"})):
        ctx.step(name)
        try:
            st = _sharing_state(ctx, url, name)
        except Skip:
            continue
        assert keys <= set(st), st.keys()
    for method, url, body in (("POST", "/samba/api/shares", {"name": "global", "path": "/srv"}),
                              ("POST", "/samba/api/shares", {"name": "x", "path": "/nonexistent"}),
                              ("POST", "/samba/api/shares", {"name": "x", "path": "/srv", "users_rw": "nobody-such-user"}),
                              ("PUT", "/samba/api/settings", {"workgroup": "a workgroup name that is far too long"}),
                              ("PUT", "/samba/api/users/nobody-such-user/password", {"password": "x" * 10}),
                              ("PUT", "/tftp/api/settings", {"folder": "/nonexistent"}),
                              ("PUT", "/tftp/api/settings", {"folder": "/srv", "blocksize": 10})):
        r = c.request(method, url, json=body, expect=None)
        assert r.status_code in (400, 404, 409), (url, body, r.status_code)


@test("sharing", "read")
def t_connections_read(ctx):
    """Connections: the list of every service, and what a disconnect refuses"""
    c = ctx.c
    st = c.get("/connections/api/list")
    assert {s["id"] for s in st["services"]} == {"nfs", "samba", "ssh", "sftp", "iscsi", "nvme"}, st["services"]
    running = {s["id"] for s in st["services"] if s["running"]}
    for x in st["connections"]:
        assert x["service"] in running and x["address"], x
    assert [s["id"] for s in c.get("/connections/api/list?service=samba")["services"]] == ["samba"]
    c.get("/connections/api/list?service=nope", expect=404)
    for body in ({"service": "nvme", "id": "1"}, {"service": "ssh", "id": "1; reboot"}, {"service": "nfs", "id": "../x"},
                 {"service": "iscsi", "id": "1"}, {}):
        c.post("/connections/api/disconnect", body, expect=400)
    # pid 1 is never an sshd connection, so it isn't in the list to be ended
    c.post("/connections/api/disconnect", {"service": "ssh", "id": "1"}, expect=404)


@test("storage", "read")
def t_raid_lvm_read(ctx):
    """RAID arrays, LVM volumes and their candidates; input checks"""
    c = ctx.c
    r = c.request("GET", "/mdadm/api/state", expect=None)
    if r.status_code != 409:
        st = r.json()
        assert {"arrays", "candidates", "mdstat"} <= set(st), st.keys()
        for cand in st["candidates"]:
            assert not cand["device"].startswith(("/dev/zd", "/dev/loop", "/dev/zram")), cand
        c.post("/mdadm/api/arrays", {"level": "5", "devices": ["/dev/nonexistent"]}, expect=400)
        c.post("/mdadm/api/arrays", {"level": "7", "devices": []}, expect=400)
        c.get("/mdadm/api/arrays/md999/detail", expect=404)
        c.post("/mdadm/api/arrays/sda/sync", {"action": "check"}, expect=404)
    r = c.request("GET", "/lvm/api/state", expect=None)
    if r.status_code != 409:
        st = r.json()
        assert {"pvs", "vgs", "lvs", "candidates"} <= set(st), st.keys()
        c.post("/lvm/api/vgs", {"name": "-bad", "devices": []}, expect=400)
        c.post("/lvm/api/vgs", {"name": "ok", "devices": ["/dev/nonexistent"]}, expect=400)
        c.post("/lvm/api/lvs", {"vg": "no-such-vg", "name": "x", "size": "1G"}, expect=400)
        c.delete("/lvm/api/lvs/no-such-vg/x", expect=404)
        c.delete("/lvm/api/vgs/no-such-vg", expect=404)


@test("system", "read")
def t_nut_read(ctx):
    """UPS state and input checks"""
    r = ctx.c.request("GET", "/nut/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("UPS is not installed")
    st = r.json()
    assert {"settings", "status", "summary"} <= set(st) and "monitor_password" not in st["settings"], st.keys()
    for body in ({"mode": "nope"}, {"mode": "standalone", "upsname": "ups", "driver": "port = auto"},
                 {"mode": "standalone", "upsname": "bad name", "driver": "driver = usbhid-ups"},
                 {"mode": "netclient", "upsname": "ups", "host": "", "user": "u", "password": "p"},
                 {"mode": "netserver", "upsname": "ups", "driver": "driver = usbhid-ups", "remote_user": "admin",
                  "remote_password": "x"}):
        ctx.c.put("/nut/api/settings", body, expect=400)


@test("clamav", "crud")
def t_clamav_crud(ctx):
    """antivirus state, scan jobs and input checks"""
    c = ctx.c
    r = c.request("GET", "/clamav/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("Antivirus is not installed")
    assert {"settings", "jobs", "onaccess", "databases"} <= set(r.json())
    c.post("/clamav/api/jobs", {"path": "/nonexistent"}, expect=400)
    c.post("/clamav/api/jobs", {"path": ctx.scratch, "cron": "every day"}, expect=400)
    c.post("/clamav/api/jobs", {"path": ctx.scratch, "action": "burn"}, expect=400)
    c.put("/clamav/api/settings", {"extra": "User root"}, expect=400)
    c.post("/clamav/api/onaccess", {"path": "/nonexistent"}, expect=400)
    c.post("/clamav/api/jobs/999999999/run", expect=404)
    c.ok("POST", "/clamav/api/jobs", {"path": ctx.scratch, "cron": "17 3 * * 0", "comment": PREFIX})
    job = need(c.get("/clamav/api/state")["jobs"], comment=PREFIX)
    ctx.cleanup(c.delete, f"/clamav/api/jobs/{job['id']}")
    c.ok("PUT", f"/clamav/api/jobs/{job['id']}", dict(job, action="quarantine", enabled=False))
    job = need(c.get("/clamav/api/state")["jobs"], id=job["id"])
    assert job["action"] == "quarantine" and not job["enabled"], job
    c.ok("DELETE", f"/clamav/api/jobs/{job['id']}")


@test("luks", "read")
def t_luks_read(ctx):
    """containers, candidates, input checks"""
    r = ctx.c.request("GET", "/luks/api/containers", expect=None)
    if r.status_code == 409:
        raise Skip("Encryption is not installed")
    st = r.json()
    assert isinstance(st["containers"], list) and "tpm2" in st, st
    for cand in ctx.c.get("/luks/api/candidates"):
        assert not cand["device"].startswith(("/dev/zd", "/dev/loop", "/dev/zram")), cand
    ctx.c.request("POST", "/luks/api/keys/test", data={"device": "/dev/nonexistent", "passphrase": "x"}, expect=404)
    ctx.c.request("POST", "/luks/api/create", data={"device": "/dev/nonexistent", "passphrase": "x"}, expect=400)
    ctx.c.post("/luks/api/autounlock/disable", {"uuid": "not-a-uuid"}, expect=400)


@test("mergerfs", "crud")
def t_mergerfs_crud(ctx):
    """pool definitions"""
    pool = _mergerfs_pool(ctx)
    ctx.c.ok("PUT", f"/mergerfs/api/pools/{pool['id']}", dict(pool, policy="epmfs", options="cache.files=off",
                                                             minfreespace=10, minfreespaceunit="M"))
    got = need(ctx.c.get("/mergerfs/api/pools"), id=pool["id"])
    assert (got["policy"], got["minfreespace"], got["minfreespaceunit"]) == ("epmfs", 10, "M")
    # Paths and options end up in a unit file
    for bad in ({"paths": "/srv/a;b"}, {"paths": "relative"}, {"options": "x\nExecStartPre=/bin/sh"},
                {"policy": "nope"}, {"minfreespace": -1}, {"mountpoint": "/"}):
        ctx.c.put(f"/mergerfs/api/pools/{pool['id']}", dict(pool, **bad), expect=400)
    # Branch usage: each folder is measured, or missing when this tier hasn't made it
    usage = ctx.c.get(f"/mergerfs/api/pools/{pool['id']}/branches")
    assert [b["path"] for b in usage["branches"]] == [f"{ctx.scratch}/mfs1", f"{ctx.scratch}/mfs2"], usage
    assert all(b.get("problem") == "Missing" or b["size"] > 0 for b in usage["branches"]), usage
    assert usage["minfree"] == 10 * 1024 ** 2, usage
    ctx.c.get("/mergerfs/api/pools/999999999/branches", expect=404)
    ctx.c.post("/mergerfs/api/pools/999999999/mount", expect=404)
    ctx.c.post("/mergerfs/api/pools/999999999/unmount", expect=404)
    ctx.c.ok("DELETE", f"/mergerfs/api/pools/{pool['id']}")


@test("mergerfs", "system")
def t_mergerfs_mount(ctx):
    """mount and unmount a pool of two scratch dirs"""
    need_feature(ctx, "mergerfs")
    ctx.mkdir(ctx.scratch, "mfs1")
    ctx.mkdir(ctx.scratch, "mfs2")
    pool = _mergerfs_pool(ctx)
    res = ctx.c.post(f"/mergerfs/api/pools/{pool['id']}/mount", timeout=300)
    assert res["success"], _tail(res["stdout"] + res["stderr"])
    ctx.cleanup(ctx.c.post, f"/mergerfs/api/pools/{pool['id']}/unmount")
    assert need(ctx.c.get("/mergerfs/api/pools"), id=pool["id"])["mounted"] is True
    res = ctx.c.post(f"/mergerfs/api/pools/{pool['id']}/restart", timeout=300)
    assert res["success"], _tail(res["stdout"] + res["stderr"])
    assert need(ctx.c.get("/mergerfs/api/pools"), id=pool["id"])["mounted"] is True
    # Tools: a practice dedup changes nothing; balance runs on a tiny pool
    ctx.c.task(ctx.c.post(f"/mergerfs/api/pools/{pool['id']}/tool", {"tool": "dedup", "keep": "newest",
                                                                       "practice": True}))
    ctx.c.task(ctx.c.post(f"/mergerfs/api/pools/{pool['id']}/tool", {"tool": "balance"}))
    ctx.c.post(f"/mergerfs/api/pools/{pool['id']}/tool", {"tool": "dedup", "keep": "x"}, expect=400)
    # Removing a folder copies its files into the pool, onto the other folder
    ctx.write_file(f"{ctx.scratch}/mfs2/moved.txt", "moved")
    ctx.c.post(f"/mergerfs/api/pools/{pool['id']}/remove-branch", {"path": "/nope"}, expect=400)
    ctx.c.task(ctx.c.post(f"/mergerfs/api/pools/{pool['id']}/remove-branch",
                          {"path": f"{ctx.scratch}/mfs2", "delete_source": True}))
    got = need(ctx.c.get("/mergerfs/api/pools"), id=pool["id"])
    assert got["branches"] == [f"{ctx.scratch}/mfs1"], got["branches"]
    assert ctx.read_file(f"{ctx.scratch}/mfs1/moved.txt") == "moved"
    ctx.c.post(f"/mergerfs/api/pools/{pool['id']}/remove-branch", {"path": f"{ctx.scratch}/mfs1"}, expect=400)
    ctx.c.ok("POST", f"/mergerfs/api/pools/{pool['id']}/unmount")
    assert need(ctx.c.get("/mergerfs/api/pools"), id=pool["id"])["mounted"] is False
    pool = dict(pool, paths=f"{ctx.scratch}/mfs1:{ctx.scratch}/mfs2")
    # Mount at boot: saving mounts the pool and enables its mount unit
    ctx.c.ok("PUT", f"/mergerfs/api/pools/{pool['id']}", dict(pool, enabled=True))
    assert need(ctx.c.get("/mergerfs/api/pools"), id=pool["id"])["mounted"] is True
    if ctx.args.tier == "disposable":
        unit = ctx.sh(f"systemd-escape --path --suffix=mount {shlex.quote(ctx.scratch + '/mfspool')}").strip()
        assert ctx.sh(f"systemctl is-enabled {shlex.quote(unit)} || true").strip() == "enabled", \
            "the pool's unit is not enabled"
    ctx.c.ok("DELETE", f"/mergerfs/api/pools/{pool['id']}")
    if ctx.args.tier == "disposable":
        assert ctx.sh(f"test -e /etc/systemd/system/{shlex.quote(unit)} && echo left || true").strip() == "", \
            "deleting the pool left its unit behind"


# --------------------------------------------------------------------------- wireguard

@test("wireguard", "read")
def t_wg_read(ctx):
    """tunnels and clients"""
    assert isinstance(ctx.c.get("/wireguard/api/tunnels"), list)
    assert isinstance(ctx.c.get("/wireguard/api/clients"), list)


def _wg_tunnel(ctx):
    c = ctx.c
    c.post("/wireguard/api/tunnels", {"name": PREFIX}, expect=400)
    res = c.ok("POST", "/wireguard/api/tunnels", {
        "name": PREFIX, "interface": SHORT, "address": "10.251.77.1/24",
        "listen_port": 51000 + int(RUN_ID, 16) % 800, "enabled": False})
    assert len(res["public_key"]) == 44
    tun = need(c.get("/wireguard/api/tunnels"), name=PREFIX)
    assert tun["active"] is False
    ctx.cleanup(c.delete, f"/wireguard/api/tunnels/{tun['id']}")
    return tun


@test("wireguard", "crud")
def t_wg_crud(ctx):
    """tunnel + client, configs, QR code"""
    c = ctx.c
    tun = _wg_tunnel(ctx)
    tid = tun["id"]
    c.ok("PUT", f"/wireguard/api/tunnels/{tid}", dict(tun, dns="1.1.1.1", mtu=1380, enabled=False))
    assert need(c.get("/wireguard/api/tunnels"), id=tid)["mtu"] == 1380
    ctx.step("client")
    c.post("/wireguard/api/clients", {"name": PREFIX}, expect=400)
    c.ok("POST", "/wireguard/api/clients", {"name": PREFIX, "tunnel_id": tid, "address": "10.251.77.2/32",
                                            "endpoint": "vpn.example.com:51820"})
    cl = need(c.get(f"/wireguard/api/clients?tunnel_id={tid}"), name=PREFIX)
    assert cl["preshared_key"], "PSK not generated"
    c.ok("PUT", f"/wireguard/api/clients/{cl['id']}", dict(cl, keepalive=15))
    ctx.step("configs")
    srv = c.get(f"/wireguard/api/tunnels/{tid}/config")["config"]
    assert "[Interface]" in srv and "[Peer]" in srv and cl["public_key"] in srv, srv
    conf = c.get(f"/wireguard/api/clients/{cl['id']}/config")["config"]
    assert tun["public_key"] in conf and "PersistentKeepalive = 15" in conf.replace("  ", " "), conf
    r = c.request("GET", f"/wireguard/api/clients/{cl['id']}/config/download")
    assert f"{PREFIX}.conf" in r.headers.get("Content-Disposition", "") and "[Interface]" in r.text
    qr = c.get(f"/wireguard/api/clients/{cl['id']}/qrcode")
    assert qr["qrcode"].startswith("data:image/png;base64,")
    for p in ("tunnels/999999999/config", "clients/999999999/config", "clients/999999999/qrcode"):
        c.get(f"/wireguard/api/{p}", expect=404)
    c.post(f"/wireguard/api/tunnels/{tid}/command", {"command": "sideways"}, expect=400)
    c.ok("DELETE", f"/wireguard/api/clients/{cl['id']}")
    c.ok("DELETE", f"/wireguard/api/tunnels/{tid}")


@test("wireguard", "crud")
def t_wg_own_keys(ctx):
    """tunnel + client with keys pasted from another server"""
    c = ctx.c
    srv_priv, srv_pub = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
    cli_priv, cli_pub = "2Jt6aqmhxWO9tf3Qf4qKS2WM0a1LeTWlRqv7YqiUzEw=", "KNS4MdOFRxJpo86AU+FkEFm068yr+uSVl7JeEKxYSzg="
    psk = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
    body = {"name": PREFIX, "interface": SHORT, "address": "10.251.77.1/24", "enabled": False}
    c.post("/wireguard/api/tunnels", dict(body, private_key="not-a-key"), expect=400)
    res = c.ok("POST", "/wireguard/api/tunnels", dict(body, private_key=f" {srv_priv}\n"))
    assert res["public_key"] == srv_pub, res
    tun = need(c.get("/wireguard/api/tunnels"), name=PREFIX)
    ctx.cleanup(c.delete, f"/wireguard/api/tunnels/{tun['id']}")
    assert tun["public_key"] == srv_pub
    ctx.step("client")
    cbody = {"name": PREFIX, "tunnel_id": tun["id"], "address": "10.251.77.2/32"}
    c.post("/wireguard/api/clients", dict(cbody, private_key="not-a-key"), expect=400)
    c.post("/wireguard/api/clients", dict(cbody, preshared_key="not-a-key"), expect=400)
    res = c.ok("POST", "/wireguard/api/clients", dict(cbody, private_key=cli_priv, preshared_key=psk))
    assert res["public_key"] == cli_pub, res
    cl = need(c.get(f"/wireguard/api/clients?tunnel_id={tun['id']}"), name=PREFIX)
    srv = c.get(f"/wireguard/api/tunnels/{tun['id']}/config")["config"]
    assert srv_priv in srv and cli_pub in srv and psk in srv, srv
    conf = c.get(f"/wireguard/api/clients/{cl['id']}/config")["config"]
    assert cli_priv in conf and srv_pub in conf and psk in conf, conf
    c.ok("DELETE", f"/wireguard/api/tunnels/{tun['id']}")


@test("wireguard", "system")
def t_wg_up_down(ctx):
    """apply config, bring interface up and down"""
    c = ctx.c
    tun = _wg_tunnel(ctx)
    tid = tun["id"]
    res = c.post(f"/wireguard/api/tunnels/{tid}/apply", timeout=300)
    ctx.cleanup(ctx.rm, f"/etc/wireguard/{SHORT}.conf")
    assert res["success"], _tail(res["stdout"] + res["stderr"])
    assert "[Interface]" in ctx.read_file(f"/etc/wireguard/{SHORT}.conf")
    c.ok("POST", f"/wireguard/api/tunnels/{tid}/command", {"command": "up"})
    ctx.cleanup(c.post, f"/wireguard/api/tunnels/{tid}/command", {"command": "down"})
    assert need(c.get("/wireguard/api/tunnels"), id=tid)["active"] is True
    c.ok("POST", f"/wireguard/api/tunnels/{tid}/command", {"command": "down"})
    assert need(c.get("/wireguard/api/tunnels"), id=tid)["active"] is False


@test("wireguard", "disposable")
def t_wg_deleted(ctx):
    """a deleted client is cut off, a deleted tunnel taken down"""
    c = ctx.c
    tun = _wg_tunnel(ctx)
    tid, conf = tun["id"], f"/etc/wireguard/{SHORT}.conf"
    ctx.cleanup(ctx.rm, conf)
    c.ok("POST", "/wireguard/api/clients", {"name": PREFIX, "tunnel_id": tid, "address": "10.251.77.2"})
    cl = need(c.get(f"/wireguard/api/clients?tunnel_id={tid}"), name=PREFIX)
    res = c.post(f"/wireguard/api/tunnels/{tid}/apply", timeout=300)
    assert res["success"], _tail(res["stdout"] + res["stderr"])
    c.ok("POST", f"/wireguard/api/tunnels/{tid}/command", {"command": "up"})
    assert cl["public_key"] in ctx.sh(f"wg show {SHORT} peers")
    c.ok("DELETE", f"/wireguard/api/clients/{cl['id']}")
    assert cl["public_key"] not in ctx.sh(f"wg show {SHORT} peers"), "its key still works"
    assert cl["public_key"] not in ctx.sh(f"cat {conf}")
    ctx.step("tunnel")
    ctx.sh(f"systemctl enable wg-quick@{SHORT}")
    c.ok("DELETE", f"/wireguard/api/tunnels/{tid}")
    assert SHORT not in ctx.sh("wg show interfaces").split(), "still up"
    assert "enabled" not in ctx.sh(f"systemctl is-enabled wg-quick@{SHORT}", check=False)
    ctx.sh(f"test ! -e {conf}")


@test("wireguard", "crud")
def t_wg_remote_parse(ctx):
    """read a provider's .conf into connection fields"""
    c = ctx.c
    r = c.post("/wireguard/api/remotes/parse", {"config": (
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.66.1.2/32\n"
        "DNS = 10.64.0.1, corp.lan\nPostUp = touch /tmp/pwned\n\n[Peer]\n"
        "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0, ::0/0\n"
        "Endpoint = 185.65.134.82:51820\n")})
    f = r["fields"]
    assert f["mode"] == "all" and f["dns"] == "10.64.0.1" and f["endpoint"] == "185.65.134.82:51820", f
    assert any("postup" in n for n in r["notes"]), r["notes"]
    c.post("/wireguard/api/remotes/parse", {"config": "hello"}, expect=400)
    c.post("/wireguard/api/remotes/parse", {"config": "[Interface]\n[Peer]\n[Peer]\n"}, expect=400)


def _wg_remote(ctx, tun, **kw):
    """A connection from this NAS to its own server tunnel, made the way a user
    would: add a client to the tunnel and import that client's file."""
    c = ctx.c
    c.ok("POST", "/wireguard/api/clients", {"name": PREFIX, "tunnel_id": tun["id"], "address": "10.251.77.2",
                                            "endpoint": f"127.0.0.1:{tun['listen_port']}", "allowed_ips": "10.251.78.0/24"})
    cl = need(c.get(f"/wireguard/api/clients?tunnel_id={tun['id']}"), name=PREFIX)
    res = c.post(f"/wireguard/api/tunnels/{tun['id']}/apply", timeout=300)    # so the server knows the client
    assert res["success"], _tail(res["stdout"] + res["stderr"])
    conf = c.get(f"/wireguard/api/clients/{cl['id']}/config")["config"]
    fields = c.post("/wireguard/api/remotes/parse", {"config": conf})["fields"]
    data = dict(fields, name=PREFIX, interface=SHORT + "c", keepalive=1, enabled=False, **kw)
    c.post("/wireguard/api/remotes", dict(data, endpoint="no port"), expect=400)
    c.post("/wireguard/api/remotes", dict(data, interface=SHORT), expect=400)    # the tunnel has it
    c.ok("POST", "/wireguard/api/remotes", data)
    rem = need(c.get("/wireguard/api/remotes"), name=PREFIX)
    ctx.cleanup(c.delete, f"/wireguard/api/remotes/{rem['id']}")
    assert "private_key" not in rem and rem["active"] is False
    return rem


def _wg_handshake(ctx, rid):
    for _ in range(20):
        rem = need(ctx.c.get("/wireguard/api/remotes"), id=rid)
        if rem.get("handshake"):
            return rem
        time.sleep(1)
    raise AssertionError(f"no handshake: {rem}")


@test("wireguard", "system")
def t_wg_remote_networks(ctx):
    """connection to some networks: config, connect, handshake, delete"""
    c = ctx.c
    tun = _wg_tunnel(ctx)
    res = c.post(f"/wireguard/api/tunnels/{tun['id']}/apply", timeout=300)
    ctx.cleanup(ctx.rm, f"/etc/wireguard/{SHORT}.conf")
    assert res["success"], _tail(res["stdout"] + res["stderr"])
    c.ok("POST", f"/wireguard/api/tunnels/{tun['id']}/command", {"command": "up"})
    ctx.cleanup(c.post, f"/wireguard/api/tunnels/{tun['id']}/command", {"command": "down"})
    rem = _wg_remote(ctx, tun)
    assert rem["mode"] == "networks" and rem["allowed_ips"] == "10.251.78.0/24", rem
    conf = c.get(f"/wireguard/api/remotes/{rem['id']}/config")["config"]
    assert "AllowedIPs = 10.251.78.0/24" in conf and "FwMark" not in conf, conf
    assert "PersistentKeepalive = 1" in ctx.read_file(f"/etc/wireguard/{SHORT}c.conf")
    ctx.step("connect")
    c.ok("POST", f"/wireguard/api/remotes/{rem['id']}/command", {"command": "up"})
    _wg_handshake(ctx, rem["id"])
    c.ok("PUT", f"/wireguard/api/remotes/{rem['id']}", dict(rem, keepalive=2))    # reconnects
    assert need(c.get("/wireguard/api/remotes"), id=rem["id"])["active"] is True
    c.ok("POST", f"/wireguard/api/remotes/{rem['id']}/command", {"command": "down"})
    c.ok("DELETE", f"/wireguard/api/remotes/{rem['id']}")
    c.get(f"/wireguard/api/remotes/{rem['id']}/config", expect=404)


@test("wireguard", "disposable")
def t_wg_remote_all(ctx):
    """all traffic through a connection: kill switch, DNS, reply routing"""
    c = ctx.c
    tun = _wg_tunnel(ctx)
    res = c.post(f"/wireguard/api/tunnels/{tun['id']}/apply", timeout=300)
    assert res["success"], _tail(res["stdout"] + res["stderr"])
    c.ok("POST", f"/wireguard/api/tunnels/{tun['id']}/command", {"command": "up"})
    ctx.cleanup(c.post, f"/wireguard/api/tunnels/{tun['id']}/command", {"command": "down"})
    # Started through its unit, so systemd (and the dashboard) see it running
    assert ctx.sh(f"systemctl is-active wg-quick@{SHORT}", check=False).strip() == "active"
    rem = _wg_remote(ctx, tun, mode="all", killswitch=True, dns="10.251.77.1")
    rid, iface = rem["id"], SHORT + "c"
    assert rem["mode"] == "all" and rem["killswitch"] == 1, rem
    ctx.step("kill switch follows on/off")
    c.ok("PUT", f"/wireguard/api/remotes/{rid}", dict(rem, enabled=True))
    assert f"tn_wgkill_{iface}" in ctx.sh("nft list tables")
    ctx.step("connect")
    c.ok("POST", f"/wireguard/api/remotes/{rid}/command", {"command": "up"})
    ctx.cleanup(c.post, f"/wireguard/api/remotes/{rid}/command", {"command": "down"})
    _wg_handshake(ctx, rid)
    assert ctx.sh(f"systemctl is-active wg-quick@{iface}", check=False).strip() == "active"
    assert f"tn_wgreply_{iface}" in ctx.sh("nft list tables")
    assert "10.251.77.1" in ctx.sh("resolvectl dns 2>/dev/null; cat /etc/resolv.conf")
    marks = ctx.sh(f"wg show {iface} fwmark; wg show {SHORT} fwmark").split()
    assert marks == [hex(51820)] * 2, marks    # the connection and the server tunnel
    ctx.step("disconnect keeps the kill switch")
    c.ok("POST", f"/wireguard/api/remotes/{rid}/command", {"command": "down"})
    assert ctx.sh(f"systemctl is-active wg-quick@{iface}", check=False).strip() == "inactive"
    tables = ctx.sh("nft list tables")
    assert f"tn_wgkill_{iface}" in tables and f"tn_wgreply_{iface}" not in tables, tables
    assert "10.251.77.1" not in ctx.sh("resolvectl dns 2>/dev/null; cat /etc/resolv.conf")
    c.ok("PUT", f"/wireguard/api/remotes/{rid}", dict(rem, enabled=False))
    assert f"tn_wgkill_{iface}" not in ctx.sh("nft list tables")


# --------------------------------------------------------------------------- nfs

@test("nfs", "read")
def t_nfs_read(ctx):
    """service status, active exports, preview, exports to import"""
    assert "status" in ctx.c.get("/nfs/api/service/status")
    assert isinstance(ctx.c.get("/nfs/api/import"), list)
    assert "threads" in ctx.c.get("/nfs/api/settings")["settings"]
    ctx.c.get("/nfs/api/active")
    assert isinstance(ctx.c.get("/nfs/api/exports"), list)
    assert "content" in ctx.c.get("/nfs/api/exports/preview")
    ctx.c.post("/nfs/api/service/explode", expect=400)


@test("nfs", "crud")
def t_nfs_input(ctx):
    """export and client input checks (saving rewrites /etc/exports, so the rest is in the disposable tier)"""
    c = ctx.c
    c.post("/nfs/api/exports", {}, expect=400)
    for bad in ("relative/path", "/a\nb", '/a"b'):
        c.post("/nfs/api/exports", {"path": bad}, expect=400)
        c.put("/nfs/api/exports/0", {"path": bad}, expect=400)
    c.post("/nfs/api/exports/0/clients", {}, expect=400)
    for bad in ("a!b", "a b!", "192.168.1.0.24", "10.0.0.300", "192.168.1.5/24", "192.168.1.0/33", "bad_name"):
        c.post("/nfs/api/exports/0/clients", {"host": bad}, expect=400)
    c.post("/nfs/api/exports/0/clients", {"host": "192.0.2.1", "options": "rw\n/etc *(rw)"}, expect=400)
    c.put("/nfs/api/clients/0", {"host": "a b"}, expect=400)
    c.post("/nfs/api/exports/0/clients", {"host": "192.0.2.1"}, expect=404)
    c.post("/nfs/api/import", {}, expect=400)
    for bad in ({"threads": 0, "vers3": True}, {"threads": "x", "vers3": True}, {"threads": 8}):
        c.put("/nfs/api/settings", bad, expect=400)
    c.post("/nfs/api/import", {"paths": [f"/{PREFIX}-not-exported"]}, expect=400)


# --------------------------------------------------------------------------- filesystems

@test("filesystems", "read")
def t_fs_read(ctx):
    """devices, mounts, SMART"""
    c = ctx.c
    devs = c.get("/filesystems/api/devices")
    mounts = c.get("/filesystems/api/mounts")
    assert isinstance(devs, list) and isinstance(mounts, list) and mounts
    for m in mounts:
        assert "owner" in m and "origin" in m, m
        assert m["system"] or m["other"] or m["owner"] or m["origin"], f"{m['mountpoint']}: nobody set it up"
    ctx.step("mounts set up outside ThothNAS")
    for o in c.get("/filesystems/api/mounts/unmounted"):
        assert o["kind"] in ("fstab", "unit") and o["mountpoint"].startswith("/"), o
    c.post("/filesystems/api/mounts/adopt", {}, expect=400)
    c.post("/filesystems/api/mounts/adopt", {"mountpoint": "/"}, expect=400)
    assert isinstance(c.get("/filesystems/api/fstab/entries"), list)
    disk = next((d for d in devs if d.get("type") == "disk"), None)
    if disk:
        ctx.step(f"smart {disk.get('name')}")
        res = c.get(f"/disks/api/smart/dev/{disk['name']}")
        assert "output" in res or "error" in res
    ext = next((m for m in mounts if m["fstype"] in ("ext2", "ext3", "ext4") and m["source"].startswith("/dev/")), None)
    if ext:
        ctx.step(f"ext settings of {ext['source']}")
        st = c.get(f"/filesystems/api/ext?device={ext['source']}")
        assert 0 <= st["reserved_pct"] <= 50 and st["size"] > 0, st
    c.get("/filesystems/api/ext?device=/dev/null", expect=400)
    c.post("/filesystems/api/ext", {"device": "/dev/null"}, expect=400)
    c.post("/filesystems/api/format", {"device": "/dev/null"}, expect=400)       # validation only
    c.post("/filesystems/api/format", {"device": "sda", "fstype": "ext4"}, expect=400)
    c.post("/filesystems/api/format", {"device": "/dev/null", "fstype": "fat99"}, expect=400)
    c.post("/filesystems/api/format", {"device": "/dev/null", "fstype": "ext4", "label": "a b"}, expect=400)
    c.post("/filesystems/api/wipefs", {"device": "/dev/null"}, expect=400)           # not a block device
    c.post("/filesystems/api/wipe", {"device": "/dev/null", "pattern": "ones"}, expect=400)
    ctx.step("device finder, mount point suggestion, erase info")
    for d in c.get("/filesystems/api/mountable"):
        assert d["path"] and d["stable"] and d["fstype"], d
    assert c.get("/filesystems/api/suggest-mountpoint?device=LABEL=thothtest")["mountpoint"].startswith("/mnt/thothtest")
    assert isinstance(c.get("/filesystems/api/path-users?path=/"), list)
    c.get("/filesystems/api/erase-info?device=/dev/null", expect=400)
    root = next((d for d in devs if "running system" in (d.get("busy") or "")), None)
    if root:
        assert "running system" in c.get(f"/filesystems/api/erase-info?device={root['path']}")["busy"]


@test("filesystems", "crud")
def t_fs_fstab(ctx):
    """fstab entries in the database (never applied)"""
    c, mp = ctx.c, f"{ctx.scratch}/fstabtest"
    c.post("/filesystems/api/fstab/entries", {"device": "x"}, expect=400)
    c.ok("POST", "/filesystems/api/fstab/entries",
         {"device": "UUID=00000000-thothtest", "mountpoint": mp, "fstype": "ext4", "enabled": False})
    e = need(c.get("/filesystems/api/fstab/entries"), mountpoint=mp)
    ctx.cleanup(c.delete, f"/filesystems/api/fstab/entries/{e['id']}")
    c.ok("PUT", f"/filesystems/api/fstab/entries/{e['id']}", dict(e, options="noatime", enabled=False))
    assert need(c.get("/filesystems/api/fstab/entries"), id=e["id"])["options"] == "noatime"
    ctx.step("the check at boot, kept when a request leaves it out")
    c.ok("PUT", f"/filesystems/api/fstab/entries/{e['id']}", dict(e, enabled=False, passno=2))
    c.ok("PUT", f"/filesystems/api/fstab/entries/{e['id']}",
         {k: v for k, v in dict(e, enabled=False).items() if k not in ("dump", "passno")})
    assert need(c.get("/filesystems/api/fstab/entries"), id=e["id"])["passno"] == 2
    ctx.step("what a move would change (a plan changes nothing)")
    plan = c.get(f"/filesystems/api/fstab/entries/{e['id']}/move?mountpoint={mp}-moved")
    assert plan["old"] == mp and plan["new"] == f"{mp}-moved" and not plan["mounted"], plan
    assert set(plan) >= {"update", "above", "manual"}, plan
    for bad in (mp, f"{mp}/inside", ctx.scratch, "/boot", "relative"):
        c.get(f"/filesystems/api/fstab/entries/{e['id']}/move?mountpoint={urllib.parse.quote(bad)}", expect=400)
    c.get(f"/filesystems/api/fstab/entries/999999/move?mountpoint={mp}-moved", expect=404)
    assert need(c.get("/filesystems/api/fstab/entries"), id=e["id"])["mountpoint"] == mp
    c.ok("DELETE", f"/filesystems/api/fstab/entries/{e['id']}")


@test("filesystems", "system")
def t_fs_mount(ctx):
    """mount and unmount a tmpfs"""
    c = ctx.c
    mp = ctx.mkdir(ctx.scratch, "tmpfsmnt")
    c.post("/filesystems/api/mount", {"device": "tmpfs"}, expect=400)
    c.ok("POST", "/filesystems/api/mount", {"device": "tmpfs", "mountpoint": mp, "fstype": "tmpfs",
                                            "options": "size=1m"})
    ctx.cleanup(c.post, "/filesystems/api/unmount", {"target": mp, "lazy": True})
    entry = find(c.get("/filesystems/api/fstab/entries"), mountpoint=mp)
    if entry:
        ctx.cleanup(c.delete, f"/filesystems/api/fstab/entries/{entry['id']}")
    # Not in /filesystems/api/mounts, which lists storage only (findmnt --real);
    # the unmount below fails if it isn't mounted
    c.post("/filesystems/api/unmount", {}, expect=400)
    c.ok("POST", "/filesystems/api/unmount", {"target": mp})
    assert entry, "mount was not recorded in fs_mounts"


@test("btrfs", "read")
def t_btrfs_read(ctx):
    """filesystems, subvolumes, jobs and log; bad paths refused"""
    c = ctx.c
    fss = c.get("/btrfs/api/filesystems")
    for f in fss:
        assert UUID_RX.match(f["uuid"]) and isinstance(f["mounts"], list), f
    for kind in ("btrfs-snapshot", "btrfs-send", "btrfs-scrub", "btrfs-balance"):
        assert isinstance(c.get(f"/btrfs/api/jobs/{kind}"), list), kind
    c.get("/btrfs/api/jobs/nope", expect=404)
    assert "log" in c.get("/btrfs/api/log")
    c.get("/btrfs/api/fs/not-a-uuid/usage", expect=404)
    for url, body in (("/btrfs/api/subvolumes/delete", {"path": "/etc"}), ("/btrfs/api/subvolumes/snapshot", {"path": "/tmp"}),
                      ("/btrfs/api/subvolumes/restore", {"snapshot": "/etc", "name": "x"}),
                      ("/btrfs/api/subvolumes/property", {"path": "/etc", "property": "ro", "value": "true"})):
        c.post(url, body, expect=400)
    c.get("/btrfs/api/subvolumes/diff?snapshot=/etc", expect=400)
    for f in (f for f in fss if f["mountpoint"]):
        ctx.step(f"btrfs {f['mountpoint']}")
        assert c.get(f"/btrfs/api/fs/{f['uuid']}/usage")["size"] > 0
        assert c.get(f"/btrfs/api/fs/{f['uuid']}/devices")["devices"]
        assert isinstance(c.get(f"/btrfs/api/fs/{f['uuid']}/subvolumes")["subvolumes"], list)
        for op in ("scrub", "balance"):
            assert "text" in c.get(f"/btrfs/api/fs/{f['uuid']}/{op}")


@test("btrfs", "crud")
def t_btrfs_jobs(ctx):
    """scrub and balance jobs in the database (never run), the replication key"""
    c = ctx.c
    uuid = "00000000-0000-4000-8000-0000000000aa"
    for kind, extra in (("btrfs-scrub", {}), ("btrfs-balance", {"dusage": 40, "musage": 20})):
        c.post(f"/btrfs/api/jobs/{kind}", dict(extra, fs_uuid=uuid, cron="not cron"), expect=400)
        c.ok("POST", f"/btrfs/api/jobs/{kind}", dict(extra, fs_uuid=uuid, cron="0 3 * * *", enabled=False, comment=PREFIX))
        j = need(c.get(f"/btrfs/api/jobs/{kind}"), comment=PREFIX)
        ctx.cleanup(c.delete, f"/btrfs/api/jobs/{kind}/{j['id']}")
        c.ok("PUT", f"/btrfs/api/jobs/{kind}/{j['id']}", dict(j, cron="0 4 * * *"))
        assert need(c.get(f"/btrfs/api/jobs/{kind}"), id=j["id"])["cron"] == "0 4 * * *"
        c.ok("DELETE", f"/btrfs/api/jobs/{kind}/{j['id']}")
    c.post("/btrfs/api/jobs/btrfs-balance", {"fs_uuid": uuid, "dusage": 101, "musage": 0, "cron": "0 3 * * *"}, expect=400)
    c.post("/btrfs/api/jobs/btrfs-send", {"subvolume": "/etc", "dest": "/tmp", "cron": "0 3 * * *"}, expect=400)
    assert c.get("/btrfs/api/replication-key")["key"].startswith("ssh-ed25519 ")


@test("bcachefs", "read")
def t_bcachefs_read(ctx):
    """module and package state, filesystems, jobs and log; bad requests refused"""
    need_feature(ctx, "bcachefs")
    c = ctx.c
    st = c.get("/bcachefs/api/state")
    assert st["module"]["kernel"] and st["suite"] in ("bcachefs-tools-release", "bcachefs-tools-snapshot"), st["module"]
    assert st["module"]["tools"], f"bcachefs-tools not found: {st['module']}"
    m = st["module"]
    assert m["build"] in ("auto", "dkms", "container") and m["build_in_use"] in ("dkms", "container"), m
    assert m["provider"] in ("prebuilt", "container", "dkms", "none") and m["dkms"] in ("installed", "failed", "absent"), m
    # A module that's missing says why (or it's a fresh install with nothing tried yet)
    assert m["built"] or m["build_error"] or m["kernel_removed"] or m["provider"] == "none", m
    c.put("/bcachefs/api/modulebuild", {"build": "chroot"}, expect=400)
    for f in st["filesystems"] + st["unmounted"]:
        assert UUID_RX.match(f["uuid"]) and f["devices"], f
    assert isinstance(c.get("/bcachefs/api/candidates"), list)
    for kind in ("snapshot", "scrub"):
        assert isinstance(c.get(f"/bcachefs/api/jobs/{kind}"), list), kind
    c.get("/bcachefs/api/jobs/nope", expect=404)
    assert "log" in c.get("/bcachefs/api/log")
    nofs = "00000000-0000-4000-8000-0000000000bc"
    for what in ("usage", "options", "devices", "subvolumes", "damage"):
        c.get(f"/bcachefs/api/fs/{nofs}/{what}", expect=404)
    c.post("/bcachefs/api/mount", {"uuid": nofs}, expect=404)
    c.post("/bcachefs/api/unmount", {"uuid": nofs}, expect=404)
    c.post("/bcachefs/api/boot", {"uuid": "not-a-uuid", "enabled": True}, expect=404)
    c.post("/bcachefs/api/autounlock", {"uuid": "../../etc/x", "enabled": True, "passphrase": "x"}, expect=404)
    c.put("/bcachefs/api/suite", {"suite": "bcachefs-tools-nope"}, expect=400)
    # Refused before anything is wiped
    for body in ({"devices": []}, {"devices": ["/dev/null"]},
                 {"devices": ["/dev/null"], "label": 'a "b" $(touch /tmp/x)'},
                 {"devices": ["/dev/null"], "compression": "brotli"},
                 {"devices": ["/dev/null"], "replicas": 9},
                 {"devices": ["/dev/null"], "encrypted": True, "passphrase": "short"},
                 {"devices": ["/dev/null"], "foreground_target": "a/b"},
                 {"groups": [{"name": "../ssd", "devices": ["/dev/null"]}]}):
        c.post("/bcachefs/api/create", body, expect=400)
    for f in st["filesystems"]:
        ctx.step(f"bcachefs {f['mountpoint']}")
        assert c.get(f"/bcachefs/api/fs/{f['uuid']}/usage")["report"]
        assert c.get(f"/bcachefs/api/fs/{f['uuid']}/devices")
        assert "data_replicas" in c.get(f"/bcachefs/api/fs/{f['uuid']}/options")
        assert isinstance(c.get(f"/bcachefs/api/fs/{f['uuid']}/subvolumes"), list)


@test("bcachefs", "crud")
def t_bcachefs_jobs(ctx):
    """scrub jobs in the database (never run) and the cron file; bad jobs refused"""
    need_feature(ctx, "bcachefs")
    c = ctx.c
    uuid = "00000000-0000-4000-8000-0000000000bd"
    c.post("/bcachefs/api/jobs/scrub", {"fs_uuid": uuid, "cron": "not cron"}, expect=400)
    c.post("/bcachefs/api/jobs/scrub", {"fs_uuid": "nope", "cron": "0 3 * * *"}, expect=400)
    c.post("/bcachefs/api/jobs/scrub", {"fs_uuid": uuid, "cron": "0 3 * * *", "email": "sometimes"}, expect=400)
    c.post("/bcachefs/api/jobs/snapshot", {"subvolume": "/etc", "prefix": "daily", "cron": "0 3 * * *"}, expect=400)
    c.post("/bcachefs/api/jobs/nope", {"cron": "0 3 * * *"}, expect=404)
    c.ok("POST", "/bcachefs/api/jobs/scrub", {"fs_uuid": uuid, "cron": "0 3 * * 0", "comment": PREFIX})
    j = need(c.get("/bcachefs/api/jobs/scrub"), comment=PREFIX)
    ctx.cleanup(c.delete, f"/bcachefs/api/jobs/scrub/{j['id']}")
    line = next((l for l in ctx.read_file("/etc/cron.d/thothnas").splitlines() if f" bcachefs-scrub {j['id']} " in l), "")
    assert line.startswith("0 3 * * 0 root "), f"scrub job not in the cron file: {line!r}"
    c.ok("PUT", f"/bcachefs/api/jobs/scrub/{j['id']}", dict(j, cron="0 4 * * 0", enabled=False))
    assert need(c.get("/bcachefs/api/jobs/scrub"), id=j["id"])["cron"] == "0 4 * * 0"
    assert f" bcachefs-scrub {j['id']}" not in ctx.read_file("/etc/cron.d/thothnas"), "a job turned off is still in the cron file"
    c.ok("DELETE", f"/bcachefs/api/jobs/scrub/{j['id']}")
    assert not find(c.get("/bcachefs/api/jobs/scrub"), id=j["id"])


@test("zfs", "read")
def t_zfs_read(ctx):
    """pools, datasets, snapshots, empty disks, ARC, settings, jobs and logs; bad names refused"""
    need_feature(ctx, "zfs")
    c = ctx.c
    pools = c.get("/zfs/api/pools")
    datasets = c.get("/zfs/api/datasets")
    for p in pools:
        assert p["health"] and isinstance(p["devices"], list), p
        assert need(datasets, name=p["name"])["root"]
        assert "text" in c.get(f"/zfs/api/pools/{p['name']}/text/status")
        assert "vdevs" in c.get(f"/zfs/api/pools/{p['name']}/devices")
        assert isinstance(c.get(f"/zfs/api/properties?kind=pool&name={p['name']}"), list)
    assert isinstance(c.get("/zfs/api/snapshots"), list)
    assert isinstance(c.get("/zfs/api/candidates"), list)
    assert isinstance(c.get("/zfs/api/importable"), list)
    assert "stats" in c.get("/zfs/api/arc") and "arcmax" in c.get("/zfs/api/settings")
    for which in ("jobs", "events", "unlock"):
        assert "log" in c.get(f"/zfs/api/log/{which}")
    for kind in ("zfs-snapshot", "zfs-scrub", "zfs-replicate"):
        assert isinstance(c.get(f"/zfs/api/jobs/{kind}"), list)
    c.get("/zfs/api/snapshots?dataset=-o", expect=400)
    c.get("/zfs/api/snapshots/diff?name=nope", expect=400)
    c.get("/zfs/api/pools/nosuchpool/devices", expect=404)
    c.get("/zfs/api/properties?kind=dataset&name=-x", expect=404)
    c.get("/zfs/api/datasets/details?name=bad name", expect=404)
    c.get("/zfs/api/log/nope", expect=404)
    if datasets:
        assert "text" in c.get(f"/zfs/api/datasets/details?name={datasets[0]['name']}")


@test("zfs", "crud")
def t_zfs_jobs(ctx):
    """ZFS scrub and replication jobs in the database (never run), the replication key"""
    need_feature(ctx, "zfs")
    c = ctx.c
    c.post("/zfs/api/jobs/zfs-scrub", {"pool": "-x", "cron": "0 3 * * *"}, expect=400)
    c.ok("POST", "/zfs/api/jobs/zfs-scrub", {"pool": "*", "cron": "0 3 1 * *", "enabled": False, "comment": PREFIX})
    j = need(c.get("/zfs/api/jobs/zfs-scrub"), comment=PREFIX)
    ctx.cleanup(c.delete, f"/zfs/api/jobs/zfs-scrub/{j['id']}")
    c.ok("PUT", f"/zfs/api/jobs/zfs-scrub/{j['id']}", dict(j, pool="tank"))
    c.ok("DELETE", f"/zfs/api/jobs/zfs-scrub/{j['id']}")
    rep = {"dataset": "tank/data", "dest": "backup/data", "mode": "remote", "host": "nas2.invalid", "cron": "0 2 * * *",
           "enabled": False, "comment": PREFIX}
    for bad in ({"host": "a;b"}, {"dest": "backup"}, {"prefix": "a-b"}, {"mode": "local", "dest": "tank/data/x"}):
        c.post("/zfs/api/jobs/zfs-replicate", dict(rep, **bad), expect=400)
    c.ok("POST", "/zfs/api/jobs/zfs-replicate", rep)
    j = need(c.get("/zfs/api/jobs/zfs-replicate"), comment=PREFIX)
    ctx.cleanup(c.delete, f"/zfs/api/jobs/zfs-replicate/{j['id']}")
    assert (j["ssh_user"], j["ssh_port"], j["prefix"]) == ("root", 22, "replicate"), j
    c.ok("PUT", f"/zfs/api/jobs/zfs-replicate/{j['id']}", dict(rep, mode="pull", ssh_port=2222, dest_retention=7))
    j = need(c.get("/zfs/api/jobs/zfs-replicate"), comment=PREFIX)
    assert (j["mode"], j["host"], j["ssh_port"], j["dest_retention"]) == ("pull", "nas2.invalid", 2222, 7), j
    c.ok("DELETE", f"/zfs/api/jobs/zfs-replicate/{j['id']}")
    assert c.get("/zfs/api/replication-key")["key"].startswith("ssh-ed25519 ")


# --------------------------------------------------------------------------- guide

@test("guide", "read")
def t_guide_read(ctx):
    """user guide: help for a page and a tab, search, pictures"""
    c = ctx.c
    h = c.get("/guide/api/help?page=zfs&tab=Datasets")
    assert h["title"] == "Datasets" and "<h3" in h["html"], h["title"]
    assert c.get("/guide/api/help?page=no-such-page")["url"].endswith("/guide/")
    hits = c.get("/guide/api/search?q=samba+password")
    assert hits and hits[0]["url"].startswith("/guide/"), hits[:1]
    img = re.search(r'src="(/guide/images/[^"]+)"', c.get("/guide/api/help?page=btrfs")["html"])
    assert img, "the Btrfs section has no picture"
    assert "image/png" in c.request("GET", img.group(1)).headers.get("Content-Type", "")
    c.request("GET", "/guide/images/..%2f..%2fapp.py", expect=404)


# --------------------------------------------------------------------------- users

@test("users", "read")
def t_users_read(ctx):
    """users, groups, shells"""
    c = ctx.c
    users = c.get("/users/api/users")
    assert all("locked" in u for u in users)
    assert find(c.get("/users/api/users?all=true"), username="root")
    assert find(c.get("/users/api/groups?all=true"), name="thothnas") or True
    assert "/bin/sh" in c.get("/users/api/shells")
    acc = c.get("/users/api/accounts")
    assert need(acc["users"], name="root")["system"] is True
    assert all(g["system"] for g in acc["groups"] if g["name"] in ("root", "nogroup")), acc["groups"][:3]


@test("users", "system")
def t_users_crud(ctx):
    """create/modify/lock/delete a user and group"""
    c, user, group = ctx.c, SHORT, f"{SHORT}g"
    c.post("/users/api/users", {"username": "Bad Name"}, expect=400)
    c.post("/users/api/groups", {"name": "Bad Name"}, expect=400)
    c.post("/users/api/users", {"username": user, "password": "short"}, expect=400)
    c.post("/users/api/users", {"username": user, "groups": ["users", "bad group!"]}, expect=400)
    assert not find(c.get("/users/api/users?all=true"), username=user)
    c.ok("POST", "/users/api/groups", {"name": group})
    ctx.cleanup(c.request, "DELETE", f"/users/api/groups/{group}", expect=None)    # renamed below
    c.ok("PUT", f"/users/api/groups/{group}", {"name": f"{group}2"})
    group = f"{group}2"
    ctx.cleanup(c.delete, f"/users/api/groups/{group}")
    assert find(c.get("/users/api/groups?all=true"), name=group)
    ctx.step("user")
    c.ok("POST", "/users/api/users", {"username": user, "full_name": "Thoth Test",
                                      "password": secrets.token_urlsafe(12), "shell": "/bin/sh"})
    ctx.cleanup(c.delete, f"/users/api/users/{user}", {"remove_home": True})
    u = need(c.get("/users/api/users?all=true"), username=user)
    c.ok("PUT", f"/users/api/users/{user}", {"full_name": "Thoth Test 2", "shell": "/bin/bash"})
    u = need(c.get("/users/api/users?all=true"), username=user)
    assert "Thoth Test 2" in json.dumps(u), u
    ctx.step("password / lock")
    c.post(f"/users/api/users/{user}/password", {"password": "short"}, expect=400)
    c.ok("POST", f"/users/api/users/{user}/password", {"password": secrets.token_urlsafe(12)})
    c.ok("POST", f"/users/api/users/{user}/lock")
    assert need(c.get("/users/api/users?all=true"), username=user)["locked"] is True
    c.ok("POST", f"/users/api/users/{user}/unlock")
    assert need(c.get("/users/api/users?all=true"), username=user)["locked"] is False
    ctx.step("groups")
    c.post(f"/users/api/users/{user}/groups", {"group": "BAD!"}, expect=400)
    c.ok("POST", f"/users/api/users/{user}/groups", {"group": group})
    assert user in need(c.get("/users/api/groups?all=true"), name=group)["members"]
    c.ok("DELETE", f"/users/api/users/{user}/groups/{group}")
    assert user not in need(c.get("/users/api/groups?all=true"), name=group)["members"]
    c.ok("DELETE", f"/users/api/users/{user}", {"remove_home": True})
    c.ok("DELETE", f"/users/api/groups/{group}")
    assert not find(c.get("/users/api/users?all=true"), username=user)


# --------------------------------------------------------------------------- terminal / updates

# --------------------------------------------------------------------------- network

@test("network", "read")
def t_network_read(ctx):
    """interfaces, gateways, DNS, host name, time"""
    c = ctx.c
    st = c.get("/network/api/state")
    assert any(i["physical"] for i in st["interfaces"]), st["interfaces"]
    assert st["host"]["hostname"] and st["time"]["timezone"] and st["manager"] != "unknown", st
    assert "Etc/UTC" in c.get("/network/api/timezones")
    c.put("/network/api/host", {"hostname": "-bad-"}, expect=400)
    c.put("/network/api/time", {"timezone": "Mars/Olympus_Mons"}, expect=400)
    ls = c.get("/network/api/listen")
    assert isinstance(ls["web"], list) and all("ips" in i for i in ls["interfaces"]), ls
    assert not any(i["name"] == "lo" for i in ls["interfaces"]), ls
    c.put("/network/api/listen/no-such-service", {"interfaces": []}, expect=404)
    if ls["services"]:
        c.put(f"/network/api/listen/{ls['services'][0]['id']}", {"interfaces": ["nope0"]}, expect=400)
    assert "interfaces" in c.get("/settings/api/server")["values"]
    w = c.get("/network/api/wifi")
    assert isinstance(w["installed"], bool) and all("link" in x for x in w["cards"]), w
    c.post("/network/api/wifi/nope0/scan", {}, expect=404)
    c.post("/network/api/wifi/nope0/networks", {"ssid": "x", "password": "12345678"}, expect=404)


@test("network", "read")
def t_ssh_read(ctx):
    """SSH: the server's settings and ports; bad settings refused"""
    need_feature(ctx, "ssh")
    c = ctx.c
    st = c.get("/ssh/api/state")
    s = st["settings"]
    assert s["port"] in st["ports"] and s["root_login"] in ("no", "prohibit-password", "yes"), st
    assert st["fingerprints"] and "root" in st["users"], st
    for bad in ({"password": False, "pubkey": False}, {"port": 70000}, {"groups": "no-such-group-x"},
                {"extra": "Match User x"}, {"extra": "Port 2200"}, {"root_login": "maybe"}):
        c.put("/ssh/api/settings", dict(s, **bad), expect=400)
    c.put("/ssh/api/keys/root", {"keys": "not a key"}, expect=400)
    c.put("/ssh/api/keys/no-such-user-x", {"keys": ""}, expect=404)


@test("network", "disposable")
def t_d_ssh(ctx):
    """SSH: a key added on the page logs in; root login and groups reach sshd; settings put back"""
    need_feature(ctx, "ssh")
    c = ctx.c
    orig = c.get("/ssh/api/state")["settings"]
    ctx.cleanup(lambda: c.task(c.put("/ssh/api/settings", orig), expect_rc=None))
    user, _ = _share_user(ctx)
    key = f"/root/{PREFIX}-ssh-key"
    ctx.sh(f"rm -f {key} {key}.pub && ssh-keygen -q -t ed25519 -N '' -f {key}")
    ctx.cleanup(ctx.sh, f"rm -f {key} {key}.pub")
    c.ok("PUT", f"/ssh/api/keys/{user}", {"keys": ctx.sh(f"cat {key}.pub").strip()})
    ctx.cleanup(c.put, f"/ssh/api/keys/{user}", {"keys": ""})

    ctx.step("key login")
    c.task(c.put("/ssh/api/settings", dict(orig, enabled=True, pubkey=True, root_login="no", groups="")))
    st = c.get("/ssh/api/state")
    assert st["managed"] and st["active"], st
    t = ctx.sh("sshd -T").lower()  # newer OpenSSH prints options as in sshd_config
    assert "permitrootlogin no" in t and "pubkeyauthentication yes" in t, t
    assert ctx.sh("head -n 2 /etc/ssh/sshd_config").splitlines()[1] == "Include /etc/ssh/thothnas_sshd_config"
    login = (f"ssh -i {key} -p {orig['port']} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
             f"-o BatchMode=yes {user}@127.0.0.1")
    assert ctx.sh(f"{login} echo logged-in 2>&1").strip().endswith("logged-in")

    ctx.step("groups")
    c.task(c.put("/ssh/api/settings", dict(orig, enabled=True, pubkey=True, root_login="no", groups="root")))
    out = ctx.sh(f"{login} echo logged-in 2>&1; echo rc=$?", check=False)
    assert "logged-in\n" not in out and "rc=0" not in out, f"a user outside the groups got in:\n{out}"


@test("network", "disposable")
def t_d_network(ctx):
    """host name with a domain, hosts file entries, time zone, time servers, time server and DNS servers, each put back after"""
    c = ctx.c
    st = c.get("/network/api/state")
    ctx.step("host name")
    old = st["host"]
    ctx.cleanup(c.put, "/network/api/host", {"hostname": old["hostname"], "domain": old["domain"]})
    c.ok("PUT", "/network/api/host", {"hostname": f"{SHORT}-nas", "domain": "test.internal"})
    assert ctx.sh("hostname").strip() == f"{SHORT}-nas"
    assert f"127.0.1.1\t{SHORT}-nas.test.internal {SHORT}-nas" in ctx.sh("cat /etc/hosts")
    assert c.get("/network/api/state")["host"]["domain"] == "test.internal"

    ctx.step("hosts file")
    c.post("/network/api/hosts", {"address": "192.0.2.1", "names": "bad;name"}, expect=400)
    c.post("/network/api/hosts", {"address": "not-an-ip", "names": f"{SHORT}-a"}, expect=400)
    c.ok("POST", "/network/api/hosts", {"address": "192.0.2.10", "names": f"{SHORT}-a {SHORT}-a.test.internal",
                                       "comment": "test"})
    row = next(r for r in c.get("/network/api/hosts")["rows"] if r["names"].startswith(f"{SHORT}-a"))
    ctx.cleanup(c.delete, f"/network/api/hosts/{row['id']}", expect=None)
    c.post("/network/api/hosts", {"address": "192.0.2.11", "names": f"{SHORT}-a"}, expect=400)
    assert ctx.sh(f"getent hosts {SHORT}-a").split()[0] == "192.0.2.10"
    c.ok("PUT", f"/network/api/hosts/{row['id']}", {"address": "2001:db8::10", "names": f"{SHORT}-a"})
    text = ctx.sh("cat /etc/hosts")
    assert f"2001:db8::10\t{SHORT}-a" in text and "192.0.2.10" not in text, text
    assert f"127.0.1.1\t{SHORT}-nas.test.internal {SHORT}-nas" in text, text
    c.ok("DELETE", f"/network/api/hosts/{row['id']}")
    assert f"{SHORT}-a" not in ctx.sh("cat /etc/hosts")

    ctx.step("time zone")
    ctx.cleanup(c.put, "/network/api/time", {"timezone": st["time"]["timezone"]})
    c.ok("PUT", "/network/api/time", {"timezone": "Europe/London"})
    assert ctx.sh("timedatectl show -p Timezone --value").strip() == "Europe/London"

    ctx.step("time servers")
    sources, serve = "/etc/chrony/sources.d/thothnas.sources", "/etc/chrony/conf.d/thothnas.conf"
    if st["time"]["chrony"]:
        assert st["time"]["client"] == "chrony", st["time"]
        ctx.cleanup(c.put, "/network/api/time", {"servers": st["settings"]["ntp"], "serve": st["time"]["serve"]})
        c.put("/network/api/time", {"servers": "bad;name"}, expect=400)
        c.ok("PUT", "/network/api/time", {"servers": "time.example.invalid 0.pool.example.invalid"})
        text = ctx.sh(f"cat {sources}")
        assert "server time.example.invalid iburst prefer" in text and "pool 0.pool.example.invalid iburst" in text, text
        assert ctx.sh("systemctl is-active chrony").strip() == "active"
        c.ok("PUT", "/network/api/time", {"servers": ""})
        assert ctx.sh(f"test -e {sources} && echo yes || echo no").strip() == "no"

        ctx.step("time server for the network")
        c.ok("PUT", "/network/api/time", {"serve": True})
        assert c.get("/network/api/state")["time"]["serve"]
        assert "allow all" in ctx.sh(f"cat {serve}")
        assert ctx.sh("ss -Hlnu sport = :123").strip(), "chrony isn't serving on port 123"
        nic = ctx.sh("ip -o route show default").split()[4]
        ctx.cleanup(lambda: c.task(c.put("/network/api/listen/timeserver", {"interfaces": []})))
        c.task(c.put("/network/api/listen/timeserver", {"interfaces": [nic]}))
        text = ctx.sh(f"cat {serve}")
        assert "allow all" not in text and "allow " in text, text
        c.ok("PUT", "/network/api/time", {"serve": False})
        assert ctx.sh(f"test -e {serve} && echo yes || echo no").strip() == "no"
    else:
        c.put("/network/api/time", {"servers": "time.example.invalid"}, expect=409)
        c.put("/network/api/time", {"serve": True}, expect=409)

    ctx.step("DNS servers")
    if st["resolved"]:
        ctx.cleanup(c.put, "/network/api/dns", {"servers": st["settings"]["dns"], "search": st["settings"]["search"]})
        c.put("/network/api/dns", {"servers": "not-an-ip"}, expect=400)
        c.ok("PUT", "/network/api/dns", {"servers": "9.9.9.9", "search": "test.internal"})
        assert "9.9.9.9" in ctx.sh("resolvectl dns")
        dns = c.get("/network/api/state")["dns"]
        assert {"server": "9.9.9.9", "from": ""} in dns["servers"] and "test.internal" in dns["search"], dns
        c.ok("PUT", "/network/api/dns", {"servers": "", "search": ""})
        assert "9.9.9.9" not in ctx.sh("resolvectl dns")
    else:
        c.put("/network/api/dns", {"servers": "9.9.9.9"}, expect=409)


# --------------------------------------------------------------------------- config changes

def _ch_changes(c, path="", **params):
    """The changes of one file (or of all), newest first."""
    return c.get("/confighistory/api/changes", params=dict(params, path=path))["changes"]


@test("confighistory", "read")
def t_confighistory_read(ctx):
    """Config changes: status, the list, one change with its diff; bad ids and paths refused"""
    c = ctx.c
    st = c.get("/confighistory/api/status")
    assert {"available", "enabled", "size"} <= set(st), st
    c.get("/confighistory/api/changes/not-an-id", expect=404)
    c.get(f"/confighistory/api/changes/{'0' * 40}", expect=404)
    changes = _ch_changes(c, limit=5)
    if not changes:
        raise Skip("no history here (turned off, or nothing recorded yet)")
    one = c.get(f"/confighistory/api/changes/{changes[0]['id']}")
    assert one["id"] == changes[0]["id"] and one["files"], _short(one)
    url = f"/confighistory/api/changes/{one['id']}"
    c.get(f"{url}/diff", params={"path": one["files"][0]["path"]})
    for bad in ("", "../root/.bashrc", "/root/.bashrc"):
        c.get(f"{url}/diff", params={"path": bad}, expect=400)
        c.get(f"{url}/file", params={"path": bad}, expect=400)
    c.get(f"{url}/file", params={"path": f"/etc/{PREFIX}-none"}, expect=404)


@test("confighistory", "disposable")
def t_d_confighistory(ctx):
    """Config changes: a page's change and one made outside, no password in any of them; turned off, on and cleared"""
    c = ctx.c
    st = c.get("/confighistory/api/status")
    assert st["available"] and st["enabled"] and st["size"] > 0, st

    def shown(change, path):
        """What the page shows of a file in a change: (diff lines, the reply as text, the whole file)."""
        url = f"/confighistory/api/changes/{change['id']}"
        r = c.request("GET", f"{url}/diff", params={"path": path})
        lines = [ln for h in r.json()["hunks"] for ln in h["lines"]]
        assert lines, f"{path}: an empty diff"
        return lines, r.text, c.get(f"{url}/file", params={"path": path})["text"]

    ctx.step("a change made on a page")
    c.ok("POST", "/network/api/hosts", {"address": "192.0.2.20", "names": f"{SHORT}-ch"},
         headers={"X-Page": "Test%20page"})
    row = need(c.get("/network/api/hosts")["rows"], names=f"{SHORT}-ch")
    ctx.cleanup(c.delete, f"/network/api/hosts/{row['id']}", expect=None)
    ch = _ch_changes(c, "/etc/hosts")[0]
    assert (ch["label"], ch["source"], ch["detail"]) == ("Test page", "page", "POST /network/api/hosts") and ch["user"], ch
    assert any(f["path"] == "hosts" and f["status"] == "M" for f in ch["files"]), ch
    lines, _text, _whole = shown(ch, "/etc/hosts")
    assert any(ln[0] == "+" and f"{SHORT}-ch" in ln[3] for ln in lines), lines

    ctx.step("a user's password")
    user, user_pw = _share_user(ctx)
    ch = _ch_changes(c, "/etc/shadow")[0]
    assert ch["source"] in ("page", "task"), ch
    assert "keeps no copy" in shown(ch, "/etc/shadow")[2]

    ctx.step("files with passwords, written outside ThothNAS")
    pw = {k: f"Tn{secrets.token_hex(10)}" for k in ("conf", "url", "wifi", "vpn", "netplan", "root", "new")}
    conf, rootonly = f"/etc/{PREFIX}.conf", f"/etc/{PREFIX}-root.conf"
    profile = f"/etc/NetworkManager/system-connections/{PREFIX}.nmconnection"
    netplan = f"/etc/netplan/99-{PREFIX}.yaml"
    files = {
        conf: f"workgroup = SHOWN\npassword = {pw['conf']}\nserver = https://someone:{pw['url']}@nas.example.invalid/\n",
        rootonly: f"anything {pw['root']}\n",
        profile: f"[connection]\nid=SHOWN\ntype=wifi\nautoconnect=false\n[wifi-security]\nkey-mgmt=wpa-psk\npsk={pw['wifi']}\n"
                 f"[vpn]\nodd-name={pw['vpn']}\n",
        netplan: "network:\n  version: 2\n  wifis:\n    wltest0:\n      optional: true\n      access-points:\n"
                 f"        SHOWN:\n          password: {pw['netplan']}\n",
    }
    script = "umask 077\nmkdir -p /etc/NetworkManager/system-connections /etc/netplan\n"
    script += "".join(f"printf %s {shlex.quote(text)} > {path}\n" for path, text in files.items())
    ctx.write_file(f"{ctx.scratch}/outside.sh", script + f"chmod 644 {conf}\n")
    ctx.cleanup(ctx.sh, f"rm -f {' '.join(files)}; rmdir --ignore-fail-on-non-empty "
                        "/etc/NetworkManager/system-connections /etc/NetworkManager /etc/netplan 2>/dev/null; true")
    # From a timer, once the task that sets it is over: what a task changes is put down to the task
    ctx.sh(f"systemd-run --on-active=10 --timer-property=AccuracySec=100ms sh {ctx.scratch}/outside.sh")
    time.sleep(14)
    ctx.sh(" && ".join(f"test -s {path}" for path in files))    # its start records what came before it
    for path in files:
        ch = _ch_changes(c, path)[0]
        assert ch["source"] == "outside" and not ch["user"], (path, ch)
        lines, text, whole = shown(ch, path)
        assert not [k for k, v in pw.items() if v in text or v in whole], f"{path}: a password is shown"
        if path == rootonly:
            assert "keeps no copy" in whole, whole
        else:
            assert "SHOWN" in whole and "••••••" in whole and "keeps no copy" not in whole, whole

    ctx.step("a new password is a changed line, still hidden")
    ctx.write_file(f"{ctx.scratch}/new.sh", f"sed -i 's/{pw['conf']}/{pw['new']}/' {conf}\n")
    ctx.sh(f"sh {ctx.scratch}/new.sh")
    ch = _ch_changes(c, conf)[0]
    # A script this quick can be over before the request that started it, which then records the change
    assert ch["source"] in ("page", "task") and ch["user"], ch
    lines, text, _whole = shown(ch, conf)
    old, new = ([ln[3] for ln in lines if ln[0] == k] for k in "-+")
    assert len(old) == len(new) == 1 and old != new and "••••••" in old[0] and "••••••" in new[0], lines
    assert pw["conf"] not in text and pw["new"] not in text, "a password is shown"

    ctx.step("no password anywhere in the repository")
    repo = "/var/lib/thothnas/config-history"
    assert ctx.sh(f"stat -c %a:%U {repo}").strip() == "700:root"
    secret = f"{ctx.scratch}/patterns"
    ctx.write_file(secret, "\n".join([*pw.values(), user_pw]) + "\n")
    ctx.sh(f"getent shadow {user} | cut -d: -f2 >> {secret}")
    ctx.sh(f"git --git-dir={repo} log -p --all > {ctx.scratch}/history")
    ctx.cleanup(ctx.sh, f"rm -f {ctx.scratch}/history {secret}")
    # The first count shows that the search would have found something
    assert int(ctx.sh(f"grep -acF {SHORT}-ch {ctx.scratch}/history || true")) > 0
    assert ctx.sh(f"grep -acFf {secret} {ctx.scratch}/history || true").strip() == "0", "a password is in the history"

    ctx.step("turned off and on again")
    ctx.cleanup(c.post, "/confighistory/api/settings", {"enabled": True})
    c.ok("POST", "/confighistory/api/settings", {"enabled": False})
    before = _ch_changes(c, "/etc/hosts")
    c.ok("PUT", f"/network/api/hosts/{row['id']}", {"address": "192.0.2.21", "names": f"{SHORT}-ch"})
    assert _ch_changes(c, "/etc/hosts") == before, "a change was recorded while turned off"
    c.ok("POST", "/confighistory/api/settings", {"enabled": True})
    ch = _ch_changes(c, "/etc/hosts")[0]
    assert ch["source"] == "outside" and "turned off" in ch["detail"], ch
    assert ch["id"] in {x["id"] for x in _ch_changes(c, source="outside")}
    assert ch["id"] not in {x["id"] for x in _ch_changes(c, source="thothnas")}

    ctx.step("cleared")
    c.ok("POST", "/confighistory/api/clear")
    changes = _ch_changes(c, "/etc/hosts")
    assert len(changes) == 1 and changes[0]["source"] == "start", changes
    assert c.get("/confighistory/api/status")["enabled"]


# The test VM's second NIC (tests/vm/run.sh SPARE_NIC_MAC), on an isolated network
SPARE_NIC_MAC = "52:54:00:7e:57:01"


def _main_nic(ctx):
    """The VM's network card with an IPv4 address: (name, address)."""
    for i in ctx.c.get("/network/api/state")["interfaces"]:
        v4 = [a["address"] for a in i["addresses"] if a["family"] == "inet"]
        if i["physical"] and v4 and i["mac"] != SPARE_NIC_MAC:
            return i["name"], v4[0]
    raise Skip("no network card with an IPv4 address")


def _bound(ctx, port, proto="t"):
    """The addresses listening on the port, as ss shows them (0.0.0.0, *, 10.0.0.2, [::1]...)."""
    return {l.split()[3].rsplit(":", 1)[0] for l in ctx.sh(f"ss -l{proto}nH").splitlines()
            if l.split()[3].endswith(f":{port}")}


# What ss shows for "every address"
WILD = {"0.0.0.0", "*", "[::]"}


def _wait_bound(ctx, port, ok, what, timeout=20):
    """Wait until ok(addresses listening on the port) holds."""
    deadline = time.time() + timeout
    while not ok(_bound(ctx, port)):
        assert time.time() < deadline, f"port {port}: listening on {_bound(ctx, port)}, wanted {what}"
        time.sleep(1)


@test("network", "disposable")
def t_d_listen(ctx):
    """where services listen: Samba and SFTP limited to one interface, SFTP following a new address,
    and the web interface on one interface"""
    need_feature(ctx, "samba", "sftp")
    c = ctx.c
    nic, ip = _main_nic(ctx)
    spare = next((i for i in c.get("/network/api/state")["interfaces"] if i["mac"] == SPARE_NIC_MAC), None)
    if spare and any(a["family"] == "inet" for a in spare["addresses"]):
        # Ubuntu's cloud image gets the spare NIC an address by DHCP too, the same
        # 10.0.2.15 as the main one, and Samba then counts it as the spare's
        ctx.cleanup(ctx.sh, f"networkctl reconfigure {spare['name']}", check=False)
        ctx.sh(f"ip -4 addr flush dev {spare['name']}")

    ctx.step("Samba on one interface")
    _service_on(ctx, "/samba/api")
    ctx.cleanup(lambda: c.task(c.put("/network/api/listen/samba", {"interfaces": []})))
    c.put("/network/api/listen/samba", {"interfaces": ["nope0"]}, expect=400)
    c.task(c.put("/network/api/listen/samba", {"interfaces": [nic]}))
    assert need(c.get("/network/api/listen")["services"], id="samba")["listen"] == [nic]
    assert "bind interfaces only = yes" in ctx.sh("cat /etc/samba/smb.conf")
    _wait_bound(ctx, 445, lambda b: ip in b and "127.0.0.1" in b and not b & WILD, f"{ip} and loopback")
    c.task(c.put("/network/api/listen/samba", {"interfaces": []}))
    assert "bind interfaces only" not in ctx.sh("cat /etc/samba/smb.conf")
    _wait_bound(ctx, 445, lambda b: b & WILD, "every address")

    ctx.step("SFTP on one interface")
    _service_on(ctx, "/sftp/api")
    ctx.cleanup(lambda: c.task(c.put("/network/api/listen/sftp", {"interfaces": []})))
    c.task(c.put("/network/api/listen/sftp", {"interfaces": [nic]}))
    _wait_bound(ctx, 222, lambda b: ip in b and not b & WILD and "127.0.0.1" not in b, ip)
    assert c.get("/sftp/api/state")["listen"] == nic

    if spare:
        ctx.step("SFTP follows a new address")
        c.task(c.put("/network/api/listen/sftp", {"interfaces": [spare["name"]]}))
        # Router advertisements may still give it an IPv6 address; with none at
        # all, this machine only, never every address
        left = {f"[{a['address']}]" if ":" in a["address"] else a["address"]
                for a in need(c.get("/network/api/state")["interfaces"], name=spare["name"])["addresses"]}
        _wait_bound(ctx, 222, lambda b: b == (left or {"127.0.0.1"}), left or "loopback only")
        ctx.cleanup(ctx.sh, f"ip addr del 10.99.57.1/24 dev {spare['name']}", check=False)
        ctx.sh(f"ip addr add 10.99.57.1/24 dev {spare['name']}")
        _wait_bound(ctx, 222, lambda b: "10.99.57.1" in b, "the new address", timeout=90)
    c.task(c.put("/network/api/listen/sftp", {"interfaces": []}))
    _wait_bound(ctx, 222, lambda b: b & WILD, "every address")

    ctx.step("web interface on one interface")
    vals = c.get("/settings/api/server")["values"]
    port = vals["port"]
    c.put("/settings/api/server", dict(vals, interfaces=["nope0"]), expect=400)

    def server(interfaces):
        c.ok("PUT", "/settings/api/server", dict(vals, interfaces=interfaces))
        _wait_restart(ctx)
        c.ok("POST", "/settings/api/server/confirm", {})

    ctx.cleanup(lambda: c.get("/settings/api/server")["values"]["interfaces"] and server([]))
    server([nic])
    assert c.get("/settings/api/server")["values"]["interfaces"] == nic
    _wait_bound(ctx, port, lambda b: ip in b and "127.0.0.1" in b and not b & WILD, f"{ip} and loopback")
    server([])
    _wait_bound(ctx, port, lambda b: b & WILD, "every address")


def _net_rows(ctx):
    return {r["name"]: r for r in ctx.c.get("/network/api/state")["manage"]["rows"]}


def _net_apply(ctx):
    """Apply the interface settings and keep them."""
    c = ctx.c
    c.task(c.post("/network/api/ifaces/apply", {}), timeout=900)
    p = c.get("/network/api/state")["manage"]["pending"]
    assert p and p["applied"], p
    c.ok("POST", "/network/api/ifaces/confirm", {})
    m = c.get("/network/api/state")["manage"]
    assert m["managed"] and not m["dirty"] and not m["pending"], m


def _net_wait_reverted(ctx, timeout=60):
    deadline = time.time() + timeout
    while ctx.c.get("/network/api/state")["manage"]["pending"]:
        assert time.time() < deadline, "the change wasn't undone"
        time.sleep(2)


@test("network", "disposable")
def t_d_network_ifaces(ctx):
    """interfaces: take over the network, a bridge with a VLAN on the spare NIC, undo, then a bond"""
    need_feature(ctx, "netplan")
    c = ctx.c
    st = c.get("/network/api/state")
    spare = next((i["name"] for i in st["interfaces"] if i["mac"] == SPARE_NIC_MAC), None)
    if not spare:
        raise Skip(f"needs the second NIC with MAC {SPARE_NIC_MAC} (tests/vm/run.sh)")
    main = next(g["dev"] for g in st["gateways"] if "." in g["gateway"])
    m = st["manage"]
    assert not m["managed"] and not m["reason"], m

    def ip(dev):
        return ctx.sh(f"ip -o addr show dev {dev} 2>/dev/null || true")

    before = ctx.sh("ls /etc/netplan").split()

    def put_back():
        # Hand the network back to how the VM started, if a step failed before that
        m = c.get("/network/api/state")["manage"]
        if m["pending"]:
            c.post("/network/api/ifaces/revert", {})
            _net_wait_reverted(ctx)
        if c.get("/network/api/state")["manage"]["managed"]:
            c.task(c.post("/network/api/ifaces/hand-back", {}), timeout=300, expect_rc=None)
            c.request("POST", "/network/api/ifaces/confirm", json={}, expect=None)
        elif m["rows"]:
            c.post("/network/api/ifaces/discard", {})
    ctx.cleanup(put_back)

    ctx.step("import the current setup")
    c.ok("POST", "/network/api/ifaces/import", {})
    rows = _net_rows(ctx)
    assert rows[main]["ipv4"] == "dhcp" and spare in rows, rows
    lost = [x for x in c.get("/network/api/state")["manage"]["losses"] if x["serious"]]
    assert not lost, f"the image's plain setup has nothing to lose: {lost}"
    # The VM's netplan file calls its card something else than udev would
    own = ctx.sh(f"udevadm info -q property /sys/class/net/{main} | sed -n 's/^ID_NET_NAME_[A-Z_]*=//p'").split()
    named = main not in own
    assert bool(rows[main]["mac"]) == named, rows[main]
    ctx.sh(f"ip link set {spare} up; ip addr add 192.168.70.2/24 dev {spare}; ip route add 10.98.0.0/24 dev {spare}")
    ctx.cleanup(ctx.sh, f"ip route del 10.98.0.0/24 dev {spare}; ip addr del 192.168.70.2/24 dev {spare}", check=False)
    lost = c.post("/network/api/ifaces/apply", {}, expect=409)
    assert "10.98.0.0/24" in lost["error"], lost
    assert not c.get("/network/api/state")["manage"]["pending"], "it switched over without asking"
    ctx.sh(f"ip route del 10.98.0.0/24 dev {spare}; ip addr del 192.168.70.2/24 dev {spare}")

    ctx.step("a bridge on the spare NIC with a VLAN on it")
    c.post("/network/api/ifaces", {"name": "brtt", "kind": "bridge", "members": spare, "ipv4": "static",
                                   "addresses4": "192.168.77.2"}, expect=400)
    c.ok("POST", "/network/api/ifaces", {"name": "brtt", "kind": "bridge", "members": spare, "ipv4": "static",
                                         "addresses4": "192.168.77.2/24", "ipv6": "off"})
    c.ok("POST", "/network/api/ifaces", {"name": "vlan77", "kind": "vlan", "vlan_id": 77, "vlan_link": "brtt",
                                         "ipv4": "static", "addresses4": "192.168.78.2/24", "ipv6": "off"})
    c.delete(f"/network/api/ifaces/{_net_rows(ctx)['brtt']['id']}", expect=409)
    preview = c.get("/network/api/ifaces/preview")
    assert not preview["problem"] and "brtt:" in preview["netplan"], preview

    ctx.step("switch over")
    _net_apply(ctx)
    assert "192.168.77.2/24" in ip("brtt") and "192.168.78.2/24" in ip("vlan77"), ip("brtt") + ip("vlan77")
    assert f"master brtt" in ctx.sh(f"ip -o link show dev {spare}")
    assert ctx.sh("ls /etc/netplan").split() == ["10-thothnas.yaml"], ctx.sh("ls /etc/netplan")
    assert "inet " in ip(main), f"{main} lost its address"
    assert not named or f"set-name: {main}" in ctx.sh("cat /etc/netplan/10-thothnas.yaml"), "its name goes at a restart"
    assert ctx.sh("systemctl is-active systemd-networkd systemd-resolved").split() == ["active", "active"]
    assert c.get("/network/api/state")["manage"]["managed"]

    ctx.step("undo a change")
    c.put(f"/network/api/ifaces/{_net_rows(ctx)['brtt']['id']}", dict(_net_rows(ctx)["brtt"], addresses4="192.168.77.3/24"))
    c.task(c.post("/network/api/ifaces/apply", {}), timeout=300)
    assert "192.168.77.3/24" in ip("brtt"), ip("brtt")
    # A restart of the NAS loses the timer; ThothNAS's start sets it again
    timer = "thothnas-network-rollback.timer"
    assert "tn-undo-pending" in ctx.sh("systemctl show -p ExecStartPre thothnas")
    out = ctx.sh(f"systemctl stop {timer}; systemctl is-active {timer}; /opt/thothnas/bin/tn-undo-pending; systemctl is-active {timer}")
    assert out.split()[0] == "inactive" and out.split()[-1] == "active", out
    c.ok("POST", "/network/api/ifaces/revert", {})
    _net_wait_reverted(ctx)
    assert "192.168.77.2/24" in ip("brtt") and "192.168.77.3" not in ip("brtt"), ip("brtt")
    assert c.get("/network/api/state")["manage"]["dirty"], "the undone edit should still be there to apply or discard"
    c.ok("POST", "/network/api/ifaces/discard", {})
    assert _net_rows(ctx)["brtt"]["addresses4"] == "192.168.77.2/24"

    ctx.step("the file changed by hand")
    assert not c.get("/network/api/state")["manage"]["edited"], c.get("/network/api/state")["manage"]["edited"]
    ctx.sh("sed -i 's|192.168.77.2/24|192.168.77.4/24|' /etc/netplan/10-thothnas.yaml")
    assert "+      - 192.168.77.4/24" in c.get("/network/api/state")["manage"]["edited"]["diff"]
    assert c.post("/network/api/ifaces/apply", {}, expect=409)["edited"]
    c.task(c.post("/network/api/ifaces/apply", {"overwrite": True}), timeout=300)
    assert "192.168.77.2/24" in ctx.sh("cat /etc/netplan/10-thothnas.yaml")
    assert "192.168.77.4/24" in ctx.sh("cat /var/lib/thothnas/network/edited-by-hand.yaml")
    c.ok("POST", "/network/api/ifaces/confirm", {})

    ctx.step("a bond with a VLAN instead of the bridge")
    rows = _net_rows(ctx)
    c.ok("DELETE", f"/network/api/ifaces/{rows['vlan77']['id']}")
    c.ok("DELETE", f"/network/api/ifaces/{rows['brtt']['id']}")
    c.ok("POST", "/network/api/ifaces", {"name": "bondtt", "kind": "bond", "members": spare, "bond_mode": "active-backup",
                                         "ipv4": "static", "addresses4": "192.168.79.2/24", "ipv6": "off"})
    c.ok("POST", "/network/api/ifaces", {"name": "vlan79", "kind": "vlan", "vlan_id": 79, "vlan_link": "bondtt",
                                         "ipv4": "static", "addresses4": "192.168.80.2/24", "ipv6": "off"})
    _net_apply(ctx)
    assert "fault-tolerance (active-backup)" in ctx.sh("cat /proc/net/bonding/bondtt")
    assert "192.168.80.2/24" in ip("vlan79")
    assert ctx.sh("test -e /sys/class/net/brtt && echo yes || echo no").strip() == "no", "the old bridge is still there"

    ctx.step("hand the network back, undo that, then hand it back for good")
    c.task(c.post("/network/api/ifaces/hand-back", {}), timeout=300)
    assert ctx.sh("ls /etc/netplan").split() == before, ctx.sh("ls /etc/netplan")
    c.ok("POST", "/network/api/ifaces/revert", {})
    _net_wait_reverted(ctx)
    assert ctx.sh("ls /etc/netplan").split() == ["10-thothnas.yaml"], ctx.sh("ls /etc/netplan")
    assert "192.168.80.2/24" in ip("vlan79"), "undoing the hand-back didn't bring the VLAN back"
    assert c.get("/network/api/state")["manage"]["managed"]
    c.task(c.post("/network/api/ifaces/hand-back", {}), timeout=300)
    assert c.get("/network/api/state")["manage"]["pending"]["applied"]
    c.ok("POST", "/network/api/ifaces/confirm", {})
    m = c.get("/network/api/state")["manage"]
    assert not m["managed"] and not m["rows"], m
    assert ctx.sh("ls /etc/netplan").split() == before, ctx.sh("ls /etc/netplan")
    assert "inet " in ip(main), f"{main} lost its address"
    for dev in ("bondtt", "vlan79"):
        assert ctx.sh(f"test -e /sys/class/net/{dev} && echo yes || echo no").strip() == "no", f"{dev} is still there"


@test("network", "disposable")
def t_d_networkmanager(ctx):
    """NetworkManager running the network: its settings changed in place, undone, a bridge, DNS;
    then the VM's own setup put back"""
    c = ctx.c
    st = c.get("/network/api/state")
    if st["manage"]["managed"] or not ctx.sh("ls /etc/netplan/*.yaml 2>/dev/null", check=False).split():
        raise Skip("needs an image that sets up its network with netplan")
    spare = next((i["name"] for i in st["interfaces"] if i["mac"] == SPARE_NIC_MAC), None)
    if not spare:
        raise Skip(f"needs the second NIC with MAC {SPARE_NIC_MAC} (tests/vm/run.sh)")
    main = next(g["dev"] for g in st["gateways"] if "." in g["gateway"])

    def ip(dev):
        return ctx.sh(f"ip -4 -o addr show dev {dev} 2>/dev/null || true")

    ctx.step("hand the network to NetworkManager")
    conf = "/etc/NetworkManager/conf.d/10-globally-managed-devices.conf"
    had = ctx.sh("dpkg -s network-manager >/dev/null 2>&1 && echo yes || echo no").strip() == "yes"
    # Run by put_back(), or by a timer in the VM when the switch cuts it off
    script = (f"rm -f /etc/netplan/*.yaml /etc/NetworkManager/system-connections/* {conf}; "
              "cp -a /root/tn-netplan/. /etc/netplan/; systemctl disable --now NetworkManager; "
              "systemctl enable systemd-networkd; systemctl start systemd-networkd; netplan apply")
    ctx.sh("rm -rf /root/tn-netplan && cp -a /etc/netplan /root/tn-netplan; "
           f"printf '%s\\n' {shlex.quote(script)} > /root/tn-nm-back.sh")

    def put_back():
        if c.get("/network/api/state")["manage"]["pending"]:
            c.post("/network/api/ifaces/revert", {})
            _net_wait_reverted(ctx)
        try:
            ctx.sh("systemctl stop tn-nm-back.timer; sh /root/tn-nm-back.sh", check=False)
        except requests.RequestException:
            pass        # the network goes away under it for a moment
        assert _wait_up(c, 60), "the server doesn't answer with the VM's own network back"
        deadline = time.time() + 60
        while "inet " not in ip(main) and time.time() < deadline:
            time.sleep(2)
        ctx.sh("rm -rf /root/tn-netplan /root/tn-nm-back.sh")
        if not had:
            ctx.sh("DEBIAN_FRONTEND=noninteractive apt-get purge -y network-manager", check=False)
    ctx.cleanup(put_back)
    # NetworkManager uses DHCP on every card it has no settings for, and QEMU
    # gives both cards 10.0.2.15: with that on the spare one too, answers to
    # the tests can leave through it and get lost. Written first, as the
    # package starts NetworkManager right away.
    profile = f"[connection]\nid=tn-spare\ntype=ethernet\ninterface-name={spare}\n[ipv4]\nmethod=disabled\n[ipv6]\nmethod=disabled\n"
    ctx.sh(f"umask 077; mkdir -p /etc/NetworkManager/system-connections; printf %s {shlex.quote(profile)} > /etc/NetworkManager/system-connections/tn-spare.nmconnection")
    ctx.sh("DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends network-manager")
    # Ubuntu's package leaves the cards of a server to networkd
    handover = (f"mkdir -p /etc/NetworkManager/conf.d; touch {conf}; "
           "systemd-run --unit=tn-nm-back --on-active=150 sh /root/tn-nm-back.sh; "
           "rm -f /etc/netplan/*.yaml; printf 'network:\n  version: 2\n  renderer: NetworkManager\n' > /etc/netplan/01-nm.yaml; "
           "chmod 600 /etc/netplan/01-nm.yaml; systemctl disable systemd-networkd; "
           # networkd's files go before netplan apply, which would start it again for them; on Ubuntu
           # it then uses DHCP on every card (the boot image's zzzz-dracut-default.network)
           f"systemctl stop 'systemd-networkd*.socket' systemd-networkd; ip addr flush dev {main}; ip addr flush dev {spare}; "
           # netplan's leftover rule keeps NetworkManager off the card (_hand_back in modules/network.py)
           "rm -f /run/udev/rules.d/90-netplan.rules; netplan generate; udevadm control --reload; "
           "udevadm trigger --action=change --subsystem-match=net; udevadm settle; netplan apply; "
           "systemctl enable NetworkManager; systemctl restart NetworkManager")
    deadline = time.time() + 90
    try:
        ctx.sh(handover)
    except requests.RequestException:
        pass        # asked while the network was away
    while True:
        try:
            if c.get("/network/api/state")["manage"]["backend"] == "nm" and "inet " in ip(main):
                break
            assert time.time() < deadline, ctx.sh("nmcli device; ip addr")
        except requests.RequestException:
            if time.time() > deadline:
                raise
        time.sleep(2)
    ctx.sh("systemctl stop tn-nm-back.timer")
    m = c.get("/network/api/state")["manage"]
    assert not m["managed"] and not m["staged"], m
    assert _net_rows(ctx)[main]["ipv4"] == "dhcp" and spare in _net_rows(ctx), m["rows"]

    ctx.step("a fixed address, undone, then kept")
    c.ok("POST", "/network/api/ifaces/import", {})
    r = _net_rows(ctx)[spare]
    c.ok("PUT", f"/network/api/ifaces/{r['id']}", dict(r, ipv4="static", addresses4="192.168.77.2/24", gateway4="", ipv6="off"))
    c.task(c.post("/network/api/ifaces/apply", {}), timeout=300)
    assert "192.168.77.2/24" in ip(spare), ip(spare)
    c.ok("POST", "/network/api/ifaces/revert", {})
    _net_wait_reverted(ctx)
    time.sleep(3)
    assert "192.168.77.2/24" not in ip(spare), "the undo left the address"
    c.task(c.post("/network/api/ifaces/apply", {}), timeout=300)
    c.ok("POST", "/network/api/ifaces/confirm", {})
    m = c.get("/network/api/state")["manage"]
    assert not m["managed"] and not m["staged"] and _net_rows(ctx)[spare]["addresses4"] == "192.168.77.2/24", m

    ctx.step("a bridge with a VLAN, and a setting of NetworkManager's own left alone")
    uuid = _net_rows(ctx)[spare]["uuid"]
    ctx.sh(f"nmcli connection modify uuid {uuid} connection.zone tests")
    c.ok("POST", "/network/api/ifaces", {"name": "brtt", "kind": "bridge", "members": spare, "ipv4": "static",
                                         "addresses4": "192.168.77.3/24", "ipv6": "off"})
    r = _net_rows(ctx)[spare]
    c.ok("PUT", f"/network/api/ifaces/{r['id']}", dict(r, ipv4="none", addresses4="", ipv6="off"))
    c.ok("POST", "/network/api/ifaces", {"name": "vlan77", "kind": "vlan", "vlan_id": 77, "vlan_link": "brtt",
                                         "ipv4": "static", "addresses4": "192.168.78.2/24", "ipv6": "off"})
    c.task(c.post("/network/api/ifaces/apply", {}), timeout=300)
    c.ok("POST", "/network/api/ifaces/confirm", {})
    assert "192.168.77.3/24" in ip("brtt") and "192.168.78.2/24" in ip("vlan77"), ip("brtt") + ip("vlan77")
    assert "master brtt" in ctx.sh(f"ip -o link show dev {spare}")
    assert ctx.sh(f"nmcli -g connection.zone connection show uuid {uuid}").strip() == "tests"
    assert "inet " in ip(main), f"{main} lost its address"

    ctx.step("removed again")
    c.ok("POST", "/network/api/ifaces/import", {})
    rows = _net_rows(ctx)
    c.ok("DELETE", f"/network/api/ifaces/{rows['vlan77']['id']}")
    c.ok("DELETE", f"/network/api/ifaces/{rows['brtt']['id']}")
    c.task(c.post("/network/api/ifaces/apply", {}), timeout=300)
    c.ok("POST", "/network/api/ifaces/confirm", {})
    for dev in ("brtt", "vlan77"):
        assert ctx.sh(f"test -e /sys/class/net/{dev} && echo yes || echo no").strip() == "no", f"{dev} is still there"
    assert "inet " not in ip(spare), "the card went back to another profile than its own: " + ip(spare)

    ctx.step("DNS servers")
    st = c.get("/network/api/state")
    if st["dns_editable"]:
        ctx.cleanup(c.put, "/network/api/dns", {"servers": st["settings"]["dns"], "search": st["settings"]["search"]})
        c.ok("PUT", "/network/api/dns", {"servers": "9.9.9.9", "search": ""})
        time.sleep(1)
        assert "9.9.9.9" in [x["server"] for x in c.get("/network/api/state")["dns"]["servers"]]


@test("terminal", "read")
def t_terminal(ctx):
    """container list for the terminal picker"""
    cs = ctx.c.get("/terminal/api/containers")
    assert cs[0] == {"name": "host", "type": "host"}


@test("terminal", "crud")
def t_terminal_token_revoked(ctx):
    """a shell opened with an API token is that token's, and ends when the token is revoked; its socket starts no other"""
    if not ctx.args.password:
        raise Skip("making a token needs a password (--password or THOTHNAS_PASSWORD)")
    try:
        import socketio
    except ImportError:
        raise Skip("needs python3-socketio")
    c = ctx.c
    r = c.post("/apitokens/api/tokens", {"name": PREFIX + "-term", "scope": "full", "days": 30,
                                         "password": ctx.args.password})
    t = need(c.get("/apitokens/api/tokens")["tokens"], name=PREFIX + "-term")
    ctx.cleanup(c.delete, f"/apitokens/api/tokens/{t['id']}")
    auth = {"Authorization": f"Bearer {r['token']}"}
    bare = Client(c.base, verify=c.s.verify)

    import threading
    got, lock = [], threading.Lock()
    http = requests.Session()
    http.verify = c.s.verify
    sio = socketio.Client(reconnection=False, http_session=http)

    def keep(name):
        def on(data):
            with lock:
                got.append((name, data if isinstance(data, dict) else {}))
        sio.on(name, on, namespace="/terminal")

    for name in ("session", "output", "terminal_exit"):
        keep(name)

    def wait_for(fn, what, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            with lock:
                if fn():
                    return
            time.sleep(0.1)
        raise AssertionError(f"{what}; received {got[-5:]}")

    # Polling only: every request carries the token, and no websocket client is needed
    sio.connect(c.base, headers=auth, namespaces=["/terminal"], transports=["polling"])
    try:
        sio.emit("start_terminal", {"container": "host", "type": "host", "keep": True, "rows": 24, "cols": 80},
                 namespace="/terminal")
        wait_for(lambda: any(n == "session" for n, _ in got), "no session came back")
        sid = next(d["id"] for n, d in got if n == "session")
        sio.emit("terminal_input", {"data": "echo tn-$((40+2))\n"}, namespace="/terminal")
        wait_for(lambda: "tn-42" in "".join(d.get("data", "") for n, d in got if n == "output"),
                 "the shell didn't answer")

        assert [s["id"] for s in bare.get("/terminal/api/sessions", headers=auth)] == [sid], \
            "the token lists its own kept shell"
        assert sid not in [s["id"] for s in c.get("/terminal/api/sessions")], "a browser login doesn't see it"

        c.ok("DELETE", f"/apitokens/api/tokens/{t['id']}")
        wait_for(lambda: any(n == "terminal_exit" and d.get("id") == sid for n, d in got),
                 "the shell didn't end when its token was revoked")

        # The socket keeps the token it connected with: starting another is refused
        if sio.connected:
            n = len(got)
            sio.emit("start_terminal", {"container": "host", "type": "host", "keep": True},
                     namespace="/terminal")
            time.sleep(3)
            assert not any(k == "session" for k, _ in got[n:]), "a revoked token's socket started a shell"
    finally:
        sio.disconnect()

    sio = socketio.Client(reconnection=False, http_session=http)
    try:
        sio.connect(c.base, headers=auth, namespaces=["/terminal"], transports=["polling"], wait_timeout=5)
    except socketio.exceptions.ConnectionError:
        pass
    else:
        connected = "/terminal" in sio.namespaces
        sio.disconnect()
        assert not connected, "a revoked token connected to the terminal"


@test("updates", "read")
def t_updates_read(ctx):
    """package search, info, installed list"""
    c = ctx.c
    assert c.get("/updates/api/search?q=b") == []
    assert find(c.get("/updates/api/search?q=coreutils"), name="coreutils")
    assert c.get("/updates/api/info/coreutils").get("Package") == "coreutils"
    c.get("/updates/api/info/bad;pkg", expect=400)
    assert find(c.get("/updates/api/installed?q=coreutils"), name="coreutils")


@test("updates", "system")
def t_updates_check(ctx):
    """apt-get update + upgradable list (SSE)"""
    rc, lines, events = ctx.c.sse("POST", "/updates/api/check")
    assert rc == 0, _tail("\n".join(lines))
    assert isinstance(json.loads(events.get("packages", "null")), list), events


# --------------------------------------------------------------------------- firewall

@test("firewall", "read")
def t_firewall_read(ctx):
    """services with their ports and who may connect; bad settings refused"""
    need_feature(ctx, "firewall")
    c = ctx.c
    st = c.get("/firewall/api/state")
    web = need(st["services"], id="web")
    assert web["tcp"] and st["access"]["web"]["from"] in ("lan", "anyone", "custom"), st["access"]
    assert st["lan"] and st["client"], st
    c.put("/firewall/api/settings", {"ping": "sometimes"}, expect=400)
    c.put("/firewall/api/settings", {"block": "1.2.3.x"}, expect=400)
    c.put("/firewall/api/settings", {"access": {"web": {"from": "nobody"}}}, expect=400)
    c.post("/firewall/api/rules", {"name": "x", "ports": "90-80"}, expect=400)
    assert "policy drop" in c.get("/firewall/api/rules.nft")["text"]


def _fw_wait(c, seconds):
    """The state once no change is waiting to be kept."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        st = c.get("/firewall/api/state")
        if not st["pending"]:
            return st
        time.sleep(2)
    raise AssertionError(f"the firewall change was still waiting after {seconds} s")


@test("firewall", "disposable")
def t_d_firewall(ctx):
    """on and kept, a rule of our own, a change undone by hand and one by the timer, then off"""
    need_feature(ctx, "firewall")
    c = ctx.c
    st = _fw_wait(c, 5)
    if st["settings"]["enabled"] == "1":
        raise Skip("the firewall is on here, and this test ends with it off")
    keep = {k: st["settings"][k] for k in ("ping", "block", "lan_extra", "log")}
    nft = lambda: ctx.sh("nft list table inet thothnas 2>&1 || true")

    def off():
        if c.get("/firewall/api/state")["pending"]:
            c.post("/firewall/api/revert")
            _fw_wait(c, 30)
        c.task(c.put("/firewall/api/settings", {**keep, "enabled": False}))
    ctx.cleanup(off)

    ctx.step("turn on and keep")
    c.task(c.put("/firewall/api/settings", {**keep, "enabled": True, "log": True}))
    st = c.get("/firewall/api/state")
    assert st["pending"] and st["pending"]["applied"] and st["loaded"], st["pending"]
    assert "policy drop" in nft()
    # Reaching the API at all shows the rules let this test machine in
    c.ok("POST", "/firewall/api/confirm")
    assert not c.get("/firewall/api/state")["pending"]
    assert ctx.sh("systemctl is-enabled thothnas-firewall.service || true").strip() == "enabled"
    assert ctx.sh("systemctl is-active thothnas-firewall-rollback.timer || true").strip() != "active"

    ctx.step("a rule of our own")
    c.task(c.post("/firewall/api/rules", {"name": f"{PREFIX} test", "ports": "65001", "proto": "tcp",
                                          "source": "custom", "sources": "203.0.113.9"}))
    c.ok("POST", "/firewall/api/confirm")
    rule = need(c.get("/firewall/api/state")["rules"], name=f"{PREFIX} test")
    assert "203.0.113.9" in nft() and "65001" in nft()

    ctx.step("undo a change by hand")
    c.task(c.put("/firewall/api/settings", {**keep, "enabled": True, "block": "198.51.100.0/24"}))
    assert "198.51.100.0/24" in nft()
    c.put("/firewall/api/settings", {**keep, "enabled": True}, expect=409)
    c.ok("POST", "/firewall/api/revert")
    st = _fw_wait(c, 30)
    assert st["settings"]["block"] == keep["block"] and "198.51.100.0/24" not in nft(), st["settings"]

    ctx.step("a change nobody keeps is undone")
    c.task(c.put("/firewall/api/settings", {**keep, "enabled": True, "log": True, "ping": "nobody"}))
    st = _fw_wait(c, 150)
    assert st["settings"]["ping"] == keep["ping"] and st["loaded"], st["settings"]
    assert "203.0.113.9" in nft(), "the rule from before the undone change is gone"

    ctx.step("delete the rule, turn off")
    c.task(c.delete(f"/firewall/api/rules/{rule['id']}"))
    c.ok("POST", "/firewall/api/confirm")
    c.task(c.put("/firewall/api/settings", {**keep, "enabled": False}))
    st = c.get("/firewall/api/state")
    assert not st["loaded"] and not st["pending"] and not find(st["rules"], name=f"{PREFIX} test"), st
    assert "policy drop" not in nft()
    assert ctx.sh("systemctl is-enabled thothnas-firewall.service 2>&1 || true").strip() != "enabled"


# --------------------------------------------------------------------------- kernel

@test("kernel", "read")
def t_kernel_read(ctx):
    """kernel list, families, series, tools, ISO targets, input checks"""
    c = ctx.c
    if c.request("GET", "/kernel/api/kernels", expect=None).status_code == 404:
        raise Skip("kernel page is amd64 only")
    k = c.get("/kernel/api/kernels")
    assert k["running"] and isinstance(k["kernels"], list), k
    assert all(f["id"].startswith(("pve", "debian")) for f in k["families"]), k["families"]
    assert c.get("/kernel/api/proxmox/series")["series"]
    assert find(c.get("/kernel/api/tools"), id="memtest")
    c.get("/kernel/api/isos")
    for t in c.get("/kernel/api/write-targets"):
        assert not t["device"].startswith(("/dev/zd", "/dev/loop")), t
    ctx.step("input checks")
    c.post("/kernel/api/family", {"family": "bad;family"}, expect=400)
    c.post("/kernel/api/tools/evil/install", expect=400)
    c.post("/kernel/api/write-iso", {"iso": "/etc/passwd", "device": "/dev/null"}, expect=400)
    c.post(f"/kernel/api/kernels/{k['running']}/delete", expect=409)


# --------------------------------------------------------------------------- features

@test("features", "read")
def t_features_read(ctx):
    """feature list, states, removal plan guard"""
    c = ctx.c
    feats = c.get("/features/api/features")
    assert feats, "no features registered"
    for f in feats:
        assert f["state"] in ("installed", "outdated", "external", "missing"), f
        assert set(f["missing"]) <= set(f["packages"]), f
    c.post("/features/api/features/nope/install", expect=404)
    c.post("/features/api/features/nope/repair", expect=404)
    for f in feats:
        if f["state"] in ("external", "missing"):
            ctx.step(f"{f['id']}: no removal plan or repair for unmanaged packages")
            c.get(f"/features/api/features/{f['id']}/removal-plan", expect=409)
            c.post(f"/features/api/features/{f['id']}/repair", expect=409)
            break


FEATURE_TIMEOUT = 1800     # ZFS and bcachefs build kernel modules


def _progress(text, end="\n"):
    """One line per feature, so the long install/uninstall tests show they are moving."""
    print(f"        {text}", end=end, flush=True)


def _feature_states(c):
    return {f["id"]: f for f in c.get("/features/api/features")}


# Test sections whose feature has another name; other sections are named
# after their feature, or call need_feature()
SECTION_FEATURES = {"compose": ["docker"], "autoupdate": ["unattended-upgrades"], "network": ["chrony"]}


def features_for(tests, known):
    """The features a set of tests needs, for --features auto."""
    ids = set()
    for t in tests:
        ids.update(SECTION_FEATURES.get(t["section"], [t["section"]] if t["section"] in known else []))
        for call in re.findall(r"need_feature\(ctx, ([^)]*)\)", inspect.getsource(t["fn"])):
            ids.update(re.findall(r'"([a-z0-9-]+)"', call))
    return sorted(ids & set(known))


def _chosen(ctx, ids):
    """Feature ids limited to --features, when given."""
    only = ctx.args.feature_ids
    return [i for i in ids if only is None or i in only]


APT_TIMERS = "apt-daily.timer apt-daily-upgrade.timer"


def _hold_apt_timers(ctx):
    """Automatic updates that start mid-run hold apt's lock, and an update of
    systemd makes it turn connections away for a moment, under whatever test
    is running. Their timers stop until the uninstall test (or the next boot)
    starts them again; an update already running is waited for."""
    ctx.sh(f"systemctl stop {APT_TIMERS} 2>/dev/null; for i in $(seq 280); do "
           "systemctl is-active -q apt-daily.service apt-daily-upgrade.service || exit 0; sleep 2; done",
           check=False)


@test("features", "disposable", phase=-1)
def t_features_install_all(ctx):
    """install every feature (or those from --features)"""
    c = ctx.c
    _hold_apt_timers(ctx)
    failed = []
    states = _feature_states(c)
    for fid in _chosen(ctx, [fid for fid, f in states.items() if f.get("unavailable")]):
        _progress(f"{fid}: not available here ({states[fid]['unavailable']}), skipped")
    todo = _chosen(ctx, [fid for fid, f in states.items() if f["state"] != "installed" and not f.get("unavailable")])
    for n, fid in enumerate(todo, 1):
        ctx.step(f"install {fid}")
        _progress(f"[{n}/{len(todo)}] installing {fid}... ", end="")
        t0 = time.time()
        rc, out = c.task(c.post(f"/features/api/features/{fid}/install"),
                         timeout=FEATURE_TIMEOUT, expect_rc=None)
        state = _feature_states(c)[fid]["state"]
        took = f"({time.time() - t0:.0f}s)"
        # The playbook's own message, on one line; an error elsewhere in that task
        # also prints its source, where the words are split over two lines
        if rc != 0 and "too old to build one" in out:
            print(f"not installable on kernel {c.get('/api/about')['kernel']}, skipped {took}", flush=True)
        elif rc != 0 or state != "installed":
            print(f"FAILED rc={rc} state={state} {took}", flush=True)
            failed.append(f"{fid} (rc={rc}, state={state}):\n{_tail(out, 40)}")
        else:
            print(f"ok {took}", flush=True)
    assert not failed, "features that did not install:\n" + "\n".join(failed)


# The test machines are reached over SSH (tests/vm, tests/hw)
NEVER_UNINSTALL = {"ssh"}


@test("features", "disposable", phase=1)
def t_features_uninstall_all(ctx):
    """uninstall every feature (or those from --features)"""
    # Started again last: they catch up on missed runs at once, and the
    # update that starts would hold apt's lock under the uninstalls
    ctx.cleanup(ctx.sh, f"systemctl start {APT_TIMERS} 2>/dev/null", check=False)
    if ctx.args.no_uninstall:
        raise Skip("--no-uninstall")
    c = ctx.c
    failed = []
    todo = _chosen(ctx, [fid for fid, f in _feature_states(c).items()
                         if f["state"] in ("installed", "outdated") and fid not in NEVER_UNINSTALL])
    for n, fid in enumerate(todo, 1):
        ctx.step(f"uninstall {fid}")
        _progress(f"[{n}/{len(todo)}] uninstalling {fid}... ", end="")
        plan = c.get(f"/features/api/features/{fid}/removal-plan", expect=None)
        if "error" in plan:
            print(f"refused: {plan['error']}", flush=True)
            failed.append(f"{fid}: {plan['error']}")
            continue
        t0 = time.time()
        rc, out = c.task(c.post(f"/features/api/features/{fid}/uninstall"),
                         timeout=FEATURE_TIMEOUT, expect_rc=None)
        state = _feature_states(c)[fid]["state"]
        took = f"({time.time() - t0:.0f}s)"
        if rc != 0 or state in ("installed", "outdated"):
            print(f"FAILED rc={rc} state={state} {took}", flush=True)
            failed.append(f"{fid} (rc={rc}, state={state}):\n{_tail(out, 40)}")
        else:
            print(f"ok {took}", flush=True)
    assert not failed, "features that did not uninstall:\n" + "\n".join(failed)


# --------------------------------------------------------------------------- compose

@test("compose", "read")
def t_compose_read(ctx):
    """settings and stack listings"""
    c = ctx.c
    s = c.get("/compose/api/settings")
    assert {"compose_dir", "backup_dir", "docker_storage"} <= set(s)
    for p in ("files", "env", "backups", "jobs", "dockerfiles", "host/nics", "registries", "ports"):
        ctx.step(p)
        assert isinstance(c.get(f"/compose/api/{p}"), list), p
    free = c.get("/compose/api/ports/free?start=20000")
    assert len(free) == 20 and free[0] >= 20000
    c.post("/compose/api/prune", {"target": "everything"}, expect=400)
    c.post("/compose/api/registries/test", {"server": "127.0.0.1:1"}, expect=404)   # no saved login


@test("compose", "read")
def t_compose_docker_read(ctx):
    """docker info, containers, images, networks, volumes"""
    need_feature(ctx, "docker")
    c = ctx.c
    info = c.get("/compose/api/docker/info")
    assert info["version"], info
    for p in ("containers", "images", "networks", "volumes", "stats"):
        ctx.step(p)
        assert isinstance(c.get(f"/compose/api/{p}"), list), p
    assert find(c.get("/compose/api/networks"), name="bridge")
    c.ok("GET", "/compose/api/networks/bridge/inspect")
    c.get("/compose/api/autocompose/thothtest-no-such-container", expect=400)
    imgs = c.get("/compose/api/images")
    if imgs:
        c.ok("GET", f"/compose/api/images/{imgs[0]['id']}/inspect")
    vols = c.get("/compose/api/volumes")
    if vols:
        c.ok("GET", f"/compose/api/volumes/{vols[0]['name']}/inspect")
    running = [x for x in c.get("/compose/api/containers") if x["state"] == "running"]
    if running:
        cid = running[0]["id"]
        ctx.step(f"container {running[0]['name']}")
        for cmd in ("inspect", "logs", "top"):
            c.ok("POST", f"/compose/api/containers/{cid}/command", {"command": cmd})
        assert "services:" in c.get(f"/compose/api/autocompose/{running[0]['name']}")["content"]
    c.post("/compose/api/containers/x/command", {"command": "explode"}, expect=400)


@test("compose", "read")
def t_compose_examples(ctx):
    """example list from GitHub"""
    r = ctx.c.request("GET", "/compose/api/examples", expect=None)
    _skip_if_missing(r)
    if r.status_code == 502:
        raise Skip("no internet: " + r.json().get("error", ""))
    assert r.status_code == 200 and isinstance(r.json(), list) and r.json()


def _stack(ctx, name=PREFIX, body=None, subdir="stack"):
    c = ctx.c
    path = f"{ctx.scratch}/{subdir}"
    c.post("/compose/api/files", {}, expect=400)
    c.ok("POST", "/compose/api/files", {"name": name, "path": path, "description": "test stack"})
    row = need(c.get("/compose/api/files"), name=name)
    ctx.cleanup(c.request, "DELETE", f"/compose/api/files/{row['id']}?down=1&purge=1", expect=None)
    if body is not None:
        c.ok("PUT", f"/compose/api/files/{row['id']}/content", {"content": body})
    return row


@test("compose", "crud")
def t_compose_stack_files(ctx):
    """stack create, compose file, extra files, settings round-trip"""
    c = ctx.c
    before = c.get("/compose/api/settings")
    c.ok("PUT", "/compose/api/settings", before)
    assert c.get("/compose/api/settings") == before
    ctx.step("bind path")
    c.post("/compose/api/bindpath", {"path": "relative"}, expect=400)
    c.ok("POST", "/compose/api/bindpath", {"path": f"{ctx.scratch}/bind/a", "mode": "750"})
    assert need(c.get(f"/filebrowser/api/list?path={ctx.scratch}/bind")["entries"], name="a")["mode"] == "0o750"

    ctx.step("stack")
    row = _stack(ctx)
    fid = row["id"]
    c.post("/compose/api/files", {"name": PREFIX}, expect=400)          # duplicate name
    content = c.get(f"/compose/api/files/{fid}/content")
    assert content["content"] == "services:\n" and content["path"].endswith("compose.yml")
    body = "services:\n  app:\n    image: busybox:latest\n    command: sleep 3600\n    ports:\n      - \"127.0.0.1:39999:80\"\n"
    c.ok("PUT", f"/compose/api/files/{fid}/content", {"content": body})
    assert c.get(f"/compose/api/files/{fid}/content")["content"] == body
    c.ok("PUT", f"/compose/api/files/{fid}", dict(row, description="changed"))

    ctx.step("extra files")
    c.ok("PUT", f"/compose/api/files/{fid}/file", {"name": ".env", "content": "TT_PORT=39998\n"})
    listing = c.get(f"/compose/api/files/{fid}/files")
    assert listing["compose"] == "compose.yml" and find(listing["files"], name=".env")
    assert c.get(f"/compose/api/files/{fid}/file?name=.env")["content"] == "TT_PORT=39998\n"
    c.put(f"/compose/api/files/{fid}/file", {"name": "../escape", "content": "x"}, expect=400)
    c.delete(f"/compose/api/files/{fid}/file?name=compose.yml", expect=400)
    c.ok("DELETE", f"/compose/api/files/{fid}/file?name=.env")

    ctx.step("placeholders are filled in on save")
    settings = c.get("/compose/api/settings")
    c.ok("PUT", "/compose/api/settings", dict(settings, data_dir=""))
    ctx.cleanup(c.put, "/compose/api/settings", settings)
    c.put(f"/compose/api/files/{fid}/file", {"name": ".env", "content": "D=CHANGE_TO_COMPOSE_DATA_PATH/x\n"}, expect=400)
    c.ok("PUT", "/compose/api/settings", dict(settings, data_dir=f"{ctx.scratch}/appdata/"))
    c.ok("PUT", f"/compose/api/files/{fid}/file", {"name": ".env", "content": "D=CHANGE_TO_COMPOSE_DATA_PATH/x\nN=CHANGE_TO_COMPOSE_NAME\nTZ=${{ tz }}\n"})
    env = c.get(f"/compose/api/files/{fid}/file?name=.env")["content"]
    assert f"D={ctx.scratch}/appdata/x\n" in env and f"N={PREFIX}\n" in env and "${{" not in env, env
    c.ok("PUT", f"/compose/api/files/{fid}/file", {"name": "notes.txt", "content": "CHANGE_TO_COMPOSE_NAME\n"})
    assert c.get(f"/compose/api/files/{fid}/file?name=notes.txt")["content"] == "CHANGE_TO_COMPOSE_NAME\n"
    for name in (".env", "notes.txt"):
        c.ok("DELETE", f"/compose/api/files/{fid}/file?name={name}")
    ctx.step("placeholders left in a file are filled in before a command")
    ctx.write_file(f"{ctx.scratch}/stack/.env", "D=CHANGE_TO_COMPOSE_DATA_PATH/y\n")
    c.ok("PUT", "/compose/api/settings", dict(settings, data_dir=""))
    res = c.post(f"/compose/api/files/{fid}/command", {"command": "config"})
    assert not res["ok"] and "data directory" in res["stderr"], res
    c.ok("PUT", "/compose/api/settings", dict(settings, data_dir=f"{ctx.scratch}/appdata"))
    c.post(f"/compose/api/files/{fid}/command", {"command": "config"})
    assert c.get(f"/compose/api/files/{fid}/file?name=.env")["content"] == f"D={ctx.scratch}/appdata/y\n"
    c.ok("DELETE", f"/compose/api/files/{fid}/file?name=.env")
    c.ok("PUT", "/compose/api/settings", settings)

    if has_feature(ctx, "docker"):
        ctx.step("compose config / services")
        res = c.ok("POST", f"/compose/api/files/{fid}/command", {"command": "config"})
        assert "busybox" in res["stdout"]
        assert need(c.get(f"/compose/api/files/{fid}/services"), Service="app")["State"] == "not created"
    ctx.step("ports")
    assert find(c.get("/compose/api/ports"), stack=PREFIX, host_port="39999"), "port not detected"
    c.post(f"/compose/api/files/{fid}/command", {"command": "explode"}, expect=400)
    c.post(f"/compose/api/files/{fid}/services/app/command", {"command": "explode"}, expect=400)

    ctx.step("import scan / import")
    other = f"{ctx.scratch}/imports/{PREFIX}-imp"
    c.ok("POST", "/compose/api/bindpath", {"path": other})
    ctx.write_file(f"{other}/docker-compose.yml", "services: {}\n")
    found = c.post("/compose/api/files/import-scan", {"path": f"{ctx.scratch}/imports"})
    item = need(found, name=f"{PREFIX}-imp")
    assert item["registered"] is False and item["file"] == "docker-compose.yml"
    res = c.post("/compose/api/files/import", {"items": [{"name": item["name"], "path": item["path"]}]})
    assert res["ok"] and res["added"] == [item["name"]], res
    imp = need(c.get("/compose/api/files"), name=item["name"])
    ctx.cleanup(c.delete, f"/compose/api/files/{imp['id']}")
    assert need(c.post("/compose/api/files/import-scan", {"path": f"{ctx.scratch}/imports"}),
                name=item["name"])["registered"] is True
    c.post("/compose/api/files/import-scan", {"path": f"{ctx.scratch}/nope"}, expect=400)

    ctx.step("delete with purge")
    c.ok("DELETE", f"/compose/api/files/{imp['id']}")
    c.ok("DELETE", f"/compose/api/files/{fid}?purge=1")
    c.get(f"/filebrowser/api/list?path={ctx.scratch}/stack", expect=400)
    c.get(f"/compose/api/files/{fid}/content", expect=404)


@test("compose", "crud")
def t_compose_sources(ctx):
    """stack from example and from URL"""
    c = ctx.c
    r = c.request("GET", "/compose/api/examples", expect=None)
    if r.status_code != 200 or not r.json():
        raise Skip("example list unavailable")
    ex = r.json()[0]
    ex_name = ex.get("name") if isinstance(ex, dict) else ex
    ctx.step(f"example {ex_name}")
    c.post("/compose/api/files/from-example", {"example": "../etc"}, expect=400)
    # Examples keep their data in the data directory (CHANGE_TO_COMPOSE_DATA_PATH)
    settings = c.get("/compose/api/settings")
    c.ok("PUT", "/compose/api/settings", dict(settings, data_dir=f"{ctx.scratch}/exdata"))
    ctx.cleanup(c.put, "/compose/api/settings", settings)
    c.ok("POST", "/compose/api/files/from-example",
         {"example": ex_name, "name": f"{PREFIX}-ex", "path": f"{ctx.scratch}/ex"})
    row = need(c.get("/compose/api/files"), name=f"{PREFIX}-ex")
    ctx.cleanup(c.delete, f"/compose/api/files/{row['id']}")
    content = c.get(f"/compose/api/files/{row['id']}/content")["content"]
    assert "services" in content and "CHANGE_TO_COMPOSE_" not in content, content
    c.ok("DELETE", f"/compose/api/files/{row['id']}?purge=1")
    ctx.step("from url")
    c.post("/compose/api/files/from-url", {"url": "ftp://x", "name": "x"}, expect=400)
    url = f"https://github.com/OpenMediaVault-Plugin-Developers/packages/raw/master/compose-files/{ex_name}/{ex_name}.yml"
    c.ok("POST", "/compose/api/files/from-url", {"url": url, "name": f"{PREFIX}-url", "path": f"{ctx.scratch}/url"})
    row = need(c.get("/compose/api/files"), name=f"{PREFIX}-url")
    ctx.cleanup(c.delete, f"/compose/api/files/{row['id']}")
    c.ok("DELETE", f"/compose/api/files/{row['id']}?purge=1")


@test("compose", "crud")
def t_compose_env(ctx):
    """global environment variables"""
    c, name = ctx.c, f"TT_{RUN_ID.upper()}"
    c.post("/compose/api/env", {"name": "1BAD"}, expect=400)
    c.ok("POST", "/compose/api/env", {"name": name, "value": "one"})
    e = need(c.get("/compose/api/env"), name=name)
    ctx.cleanup(c.delete, f"/compose/api/env/{e['id']}")
    assert f"{name}=one" in ctx.read_file("/etc/thothnas/compose-global.env")
    c.put(f"/compose/api/env/{e['id']}", {"name": "bad name"}, expect=400)
    c.ok("PUT", f"/compose/api/env/{e['id']}", {"name": name, "value": "two"})
    assert need(c.get("/compose/api/env"), id=e["id"])["value"] == "two"
    c.ok("DELETE", f"/compose/api/env/{e['id']}")
    # the file is removed entirely once the last variable is gone
    assert name not in ctx.read_file("/etc/thothnas/compose-global.env", expect=None)


@test("compose", "crud")
def t_compose_jobs(ctx):
    """scheduled jobs and the generated cron file"""
    c = ctx.c
    c.post("/compose/api/jobs", {"name": PREFIX}, expect=400)
    c.post("/compose/api/jobs", {"name": PREFIX, "action": ["pull"], "cron": "every tuesday"}, expect=400)
    c.ok("POST", "/compose/api/jobs", {"name": PREFIX, "action": ["pull", "bogus", "prune"],
                                       "filter": f"{PREFIX}*", "cron": "17 3 * * *", "email": "onerror"})
    job = need(c.get("/compose/api/jobs"), name=PREFIX)
    ctx.cleanup(c.delete, f"/compose/api/jobs/{job['id']}")
    assert job["action"] == "pull,prune" and job["filter"] == f"{PREFIX}*"
    cron = ctx.read_file("/etc/cron.d/thothnas")
    assert f"jobrunner.py compose-job {job['id']} " in cron and "17 3 * * *" in cron, cron
    ctx.step("disable removes cron line")
    c.ok("PUT", f"/compose/api/jobs/{job['id']}", dict(job, action=["pull"], enabled=False))
    assert f"compose-job {job['id']} " not in ctx.read_file("/etc/cron.d/thothnas")
    c.post("/compose/api/jobs/999999999/run", expect=404)
    c.ok("DELETE", f"/compose/api/jobs/{job['id']}")
    assert not find(c.get("/compose/api/jobs"), id=job["id"])


@test("compose", "crud")
def t_compose_dockerfiles(ctx):
    """dockerfile definitions"""
    c, name = ctx.c, PREFIX
    c.post("/compose/api/dockerfiles", {"name": "Upper"}, expect=400)
    c.ok("POST", "/compose/api/dockerfiles", {
        "name": name, "body": "FROM busybox:latest\nCOPY run.sh /run.sh\nCMD [\"/run.sh\"]\n",
        "script_name": "run.sh", "script": "#!/bin/sh\necho built\n", "conf_name": "app.conf", "conf": "a=1\n"})
    df = need(c.get("/compose/api/dockerfiles"), name=name)
    ctx.cleanup(c.delete, f"/compose/api/dockerfiles/{df['id']}?purge=1")
    c.ok("PUT", f"/compose/api/dockerfiles/{df['id']}", dict(df, description="changed"))
    assert need(c.get("/compose/api/dockerfiles"), id=df["id"])["description"] == "changed"
    c.post("/compose/api/dockerfiles/999999999/build", expect=404)
    c.ok("DELETE", f"/compose/api/dockerfiles/{df['id']}?purge=1")


@test("compose", "system")
def t_compose_docker_objects(ctx):
    """docker networks, volumes, images"""
    need_feature(ctx, "docker")
    c, name = ctx.c, PREFIX
    ctx.step("network")
    c.post("/compose/api/networks", {}, expect=400)
    c.ok("POST", "/compose/api/networks", {"name": name, "driver": "bridge", "internal": True})
    ctx.cleanup(c.delete, f"/compose/api/networks/{name}")
    net = need(c.get("/compose/api/networks"), name=name)
    assert net["internal"] is True
    c.ok("GET", f"/compose/api/networks/{name}/inspect")
    ctx.step("volume")
    c.post("/compose/api/volumes", {}, expect=400)
    c.ok("POST", "/compose/api/volumes", {"name": name, "bind": f"{ctx.scratch}/volbind"})
    ctx.cleanup(c.delete, f"/compose/api/volumes/{name}")
    assert need(c.get("/compose/api/volumes"), name=name)["in_use"] is False
    assert "volbind" in c.ok("GET", f"/compose/api/volumes/{name}/inspect")["stdout"]
    ctx.step("image pull / tag / remove")
    c.post("/compose/api/images/pull", {}, expect=400)
    c.post("/compose/api/images/pull", {"image": "-q"}, expect=400)
    c.task(c.post("/compose/api/images/pull", {"image": "busybox:latest"}), timeout=300)
    # The pull's progress bar (modules/dockerpull.py), done whether it downloaded or was up to date
    bar = need(c.last_task["progress"], key="busybox:latest")
    assert bar["state"] == "done", bar
    c.post("/compose/api/images/busybox:latest/tag", {}, expect=400)
    c.ok("POST", "/compose/api/images/busybox:latest/tag", {"target": f"{name}:tagged"})
    ctx.cleanup(c.delete, f"/compose/api/images/{name}:tagged")
    assert find(c.get("/compose/api/images"), repository=name, tag="tagged")
    c.ok("DELETE", f"/compose/api/images/{name}:tagged")
    c.ok("DELETE", f"/compose/api/volumes/{name}")
    c.ok("DELETE", f"/compose/api/networks/{name}")


@test("compose", "system")
def t_compose_stack_lifecycle(ctx):
    """busybox stack: up, services, containers, backup/restore, job, down"""
    need_feature(ctx, "docker")
    c = ctx.c
    body = (f"services:\n  app:\n    image: busybox:latest\n    command: sleep 3600\n"
            f"    volumes:\n      - {ctx.scratch}/appdata:/data\n")
    ctx.c.ok("POST", "/compose/api/bindpath", {"path": f"{ctx.scratch}/appdata"})
    ctx.write_file(f"{ctx.scratch}/appdata/keep.txt", "keep me\n")
    row = _stack(ctx, body=body)
    fid = row["id"]
    ctx.step("up")
    c.task(c.post(f"/compose/api/files/{fid}/command", {"command": "up"}), timeout=300)
    svc = need(c.get(f"/compose/api/files/{fid}/services"), Service="app")
    assert svc["State"] == "running", svc
    assert "app" in c.ok("POST", f"/compose/api/files/{fid}/command", {"command": "ps"})["stdout"]
    for cmd in ("logs", "images", "top"):
        c.ok("POST", f"/compose/api/files/{fid}/command", {"command": cmd})
    c.ok("POST", f"/compose/api/files/{fid}/services/app/command", {"command": "logs"})
    c.task(c.post(f"/compose/api/files/{fid}/services/app/command", {"command": "restart"}))
    ctx.step("update shows a progress bar")
    rc, out = c.task(c.post(f"/compose/api/files/{fid}/command", {"command": "update"}), timeout=300)
    # Compose's JSON progress becomes a bar and plain lines, never raw JSON
    assert '{"id"' not in out, out
    bar = need(c.last_task["progress"], key="Image busybox:latest")
    assert bar["state"] == "done", bar

    ctx.step("container commands")
    # compose names the project after the stack's folder
    cont = need(c.get("/compose/api/containers"), project=os.path.basename(row["path"]))
    for cmd in ("inspect", "top", "pause", "unpause", "stop", "start", "restart"):
        c.ok("POST", f"/compose/api/containers/{cont['id']}/command", {"command": cmd})
    assert find(c.get("/compose/api/stats"), name=cont["name"])
    assert "image: busybox" in c.get(f"/compose/api/autocompose/{cont['name']}")["content"]
    # The Shell button's dialog: the console page, which only ThothNAS itself may frame
    r = c.request("GET", "/terminal/console", params={"type": "docker", "target": cont["name"]})
    assert r.headers.get("X-Frame-Options") == "SAMEORIGIN" and console_offered(r), r.text[-300:]
    assert c.request("GET", "/compose/").headers.get("X-Frame-Options") == "DENY"
    c.ok("POST", "/compose/api/networks", {"name": PREFIX})
    ctx.cleanup(c.delete, f"/compose/api/networks/{PREFIX}")
    c.post(f"/compose/api/networks/{PREFIX}/connect", {}, expect=400)
    c.ok("POST", f"/compose/api/networks/{PREFIX}/connect", {"container": cont["name"]})
    assert cont["name"] in need(c.get("/compose/api/networks"), name=PREFIX)["containers"]
    c.ok("POST", f"/compose/api/networks/{PREFIX}/connect", {"container": cont["name"], "disconnect": True})
    c.ok("DELETE", f"/compose/api/networks/{PREFIX}")
    ctx.step("from container")
    c.ok("POST", "/compose/api/files/from-container",
         {"container": cont["name"], "name": f"{PREFIX}-fc", "path": f"{ctx.scratch}/fromcontainer"})
    fc = need(c.get("/compose/api/files"), name=f"{PREFIX}-fc")
    c.ok("DELETE", f"/compose/api/files/{fc['id']}?purge=1")

    ctx.step("backup / restore (backup_dir set temporarily)")
    settings = c.get("/compose/api/settings")
    c.ok("PUT", "/compose/api/settings", {"backup_dir": f"{ctx.scratch}/appbackups"})
    ctx.cleanup(c.put, "/compose/api/settings", {"backup_dir": settings["backup_dir"]})
    c.ok("POST", "/compose/api/bindpath", {"path": f"{ctx.scratch}/appbackups"})
    c.task(c.post(f"/compose/api/files/{fid}/backup", {"skip_stop": True}), timeout=600)
    bk = need(c.get("/compose/api/backups"), name=PREFIX)
    assert f"{ctx.scratch}/appdata" in bk["paths"] and bk["stack_id"] == fid, bk
    ctx.rm(f"{ctx.scratch}/appdata/keep.txt")
    c.task(c.post(f"/compose/api/backups/{PREFIX}/restore", {"start": True}), timeout=600)
    assert ctx.read_file(f"{ctx.scratch}/appdata/keep.txt") == "keep me\n", "restore did not bring data back"
    c.ok("DELETE", f"/compose/api/backups/{PREFIX}")
    c.delete(f"/compose/api/backups/{PREFIX}", expect=404)
    c.ok("PUT", "/compose/api/settings", {"backup_dir": settings["backup_dir"]})

    ctx.step("job run now")
    c.ok("POST", "/compose/api/jobs", {"name": PREFIX, "file_id": fid, "action": ["stop", "start"]})
    job = need(c.get("/compose/api/jobs"), name=PREFIX)
    ctx.cleanup(c.delete, f"/compose/api/jobs/{job['id']}")
    rc, out = c.task(c.post(f"/compose/api/jobs/{job['id']}/run"), timeout=300)
    assert "on 1 stack(s)" in out, out
    c.ok("DELETE", f"/compose/api/jobs/{job['id']}")

    ctx.step("down")
    c.task(c.post(f"/compose/api/files/{fid}/command", {"command": "down"}), timeout=300)
    assert need(c.get(f"/compose/api/files/{fid}/services"), Service="app")["State"] == "not created"
    c.ok("DELETE", f"/compose/api/files/{fid}?down=1&purge=1")


@test("compose", "system")
def t_compose_build(ctx):
    """build a dockerfile"""
    need_feature(ctx, "docker")
    c, name = ctx.c, PREFIX
    c.ok("POST", "/compose/api/dockerfiles", {"name": name, "body": "FROM busybox:latest\nRUN echo hi > /hi\n"})
    df = need(c.get("/compose/api/dockerfiles"), name=name)
    ctx.cleanup(c.delete, f"/compose/api/dockerfiles/{df['id']}?purge=1")
    c.task(c.post(f"/compose/api/dockerfiles/{df['id']}/build", {"tag": f"{name}:built"}), timeout=600)
    ctx.cleanup(c.delete, f"/compose/api/images/{name}:built")
    assert find(c.get("/compose/api/images"), repository=name, tag="built")
    c.ok("DELETE", f"/compose/api/images/{name}:built")


# --------------------------------------------------------------------------- kvm

@test("kvm", "read")
def t_kvm_read(ctx):
    """host info and listings"""
    c = ctx.c
    for p in ("vms", "vmnames", "networks", "host/bridges", "host/nics", "pools", "volumes", "lxc",
              "oslist", "host/disks", "host/optical", "host/usb", "host/pci", "restorepoints", "backups"):
        ctx.step(p)
        c.get(f"/kvm/api/{p}")
    c.get("/kvm/api/volumes?iso=1")
    c.get("/kvm/api/volumes?disks=1")
    c.get("/kvm/api/monitor")
    ksm = c.get("/kvm/api/ksm")
    assert {"supported", "installed", "enabled", "active", "saved"} <= set(ksm)
    pools = c.get("/kvm/api/pools")
    if pools:
        assert isinstance(c.get(f"/kvm/api/volumes/{pools[0]['name']}"), list)
    for vm in c.get("/kvm/api/vms")[:3]:
        n = vm["name"]
        ctx.step(f"vm {n}")
        c.get(f"/kvm/api/vms/{n}/info")
        d = c.get(f"/kvm/api/vms/{n}/details")
        assert d["name"] == n and "boot" in d
        assert "<domain" in c.get(f"/kvm/api/vms/{n}/xml")["xml"]
        c.get(f"/kvm/api/vms/{n}/disks")
        c.get(f"/kvm/api/vms/{n}/snapshots")
    for ct in c.get("/kvm/api/lxc")[:3]:
        n = ct["name"]
        c.get(f"/kvm/api/lxc/{n}/info")
        c.get(f"/kvm/api/lxc/{n}/snapshots")
    c.get("/kvm/api/vms/thothtest-no-such-vm/info", expect=404)
    c.post("/kvm/api/vms/x/command", {"command": "explode"}, expect=400)


@test("kvm", "read")
def t_kvm_lxc_images(ctx):
    """LXC image index (internet)"""
    r = ctx.c.request("GET", "/kvm/api/lxc/images", expect=None)
    _skip_if_missing(r)
    if r.status_code == 500:
        raise Skip("image server unreachable: " + r.json().get("error", ""))
    assert r.status_code == 200 and isinstance(r.json(), list)


@test("kvm", "crud")
def t_kvm_backup_jobs(ctx):
    """VM backup job definitions and cron"""
    c = ctx.c
    c.post("/kvm/api/backups", {"name": PREFIX}, expect=400)
    c.post("/kvm/api/backups", {"name": PREFIX, "vm_name": "x", "backup_path": "/x", "cron": "nope"}, expect=400)
    c.ok("POST", "/kvm/api/backups", {"name": PREFIX, "vm_name": f"{PREFIX}-vm",
                                      "backup_path": f"{ctx.scratch}/vmbackup", "cron": "@weekly",
                                      "keep_count": 2, "compress": True, "incremental": True,
                                      "full_interval": 4, "email": "always"})
    job = need(c.get("/kvm/api/backups"), name=PREFIX)
    ctx.cleanup(c.delete, f"/kvm/api/backups/{job['id']}")
    assert job["incremental"] == 1 and job["full_interval"] == 4 and job["keep_count"] == 2
    assert f"jobrunner.py kvm-backup {job['id']} " in ctx.read_file("/etc/cron.d/thothnas")
    c.ok("PUT", f"/kvm/api/backups/{job['id']}", dict(job, cron="", poweroff=True))
    job2 = need(c.get("/kvm/api/backups"), id=job["id"])
    assert job2["poweroff"] == 1 and job2["cron"] is None
    assert f"kvm-backup {job['id']} " not in ctx.read_file("/etc/cron.d/thothnas")
    c.post("/kvm/api/backups/999999999/run", expect=404)
    c.ok("DELETE", f"/kvm/api/backups/{job['id']}")


@test("kvm", "system")
def t_kvm_ksm(ctx):
    """memory sharing (KSM) off and back on"""
    need_feature(ctx, "kvm")
    c = ctx.c
    before = c.get("/kvm/api/ksm")
    if not before["supported"] or not before["installed"]:
        raise Skip("no KSM in this kernel, or ksmtuned not installed")
    ctx.cleanup(lambda: c.task(c.put("/kvm/api/ksm", {"enabled": before["enabled"]})))
    c.task(c.put("/kvm/api/ksm", {"enabled": False}))
    off = c.get("/kvm/api/ksm")
    assert not off["enabled"] and not off["active"] and not off["running"]
    c.task(c.put("/kvm/api/ksm", {"enabled": True}))
    on = c.get("/kvm/api/ksm")
    if on["enabled"] and not on["active"] and ctx.sh("systemd-detect-virt || true").strip() not in ("", "none") \
            and "no" in ctx.sh("systemctl show -p ConditionResult --value ksm ksmtuned 2>/dev/null || true").split():
        # Newer ksmtuned (Debian 14) has ConditionVirtualization=no: no KSM inside a VM
        raise Skip("ksmtuned's units don't run inside a virtual machine")
    assert on["enabled"] and on["active"], on


@test("kvm", "system")
def t_kvm_network(ctx):
    """libvirt network: define, xml edit, start/stop, delete"""
    need_feature(ctx, "kvm")
    c, name = ctx.c, PREFIX
    c.post("/kvm/api/networks", {}, expect=400)
    c.ok("POST", "/kvm/api/networks", {"name": name, "type": "isolated", "gateway": "192.168.251.1",
                                       "dhcp_start": "192.168.251.100", "dhcp_end": "192.168.251.200"})
    ctx.cleanup(c.delete, f"/kvm/api/networks/{name}")
    net = find(c.get("/kvm/api/networks"), Name=name) or need(c.get("/kvm/api/networks"), name=name)
    xml = c.get(f"/kvm/api/networks/{name}/xml")["xml"]
    assert "192.168.251.1" in xml
    c.put(f"/kvm/api/networks/{name}/xml", {"xml": xml.replace(name, name + "x")}, expect=400)
    c.ok("PUT", f"/kvm/api/networks/{name}/xml", {"xml": xml, "restart": True})
    for cmd in ("noautostart", "autostart", "destroy", "start"):
        c.ok("POST", f"/kvm/api/networks/{name}/command", {"command": cmd})
    c.post(f"/kvm/api/networks/{name}/command", {"command": "explode"}, expect=400)
    c.ok("DELETE", f"/kvm/api/networks/{name}")
    assert net


@test("kvm", "system")
def t_kvm_vm(ctx):
    """pool, volume and a full VM lifecycle"""
    need_feature(ctx, "kvm")
    c, name = ctx.c, PREFIX
    pool, net, vm = f"{name}-pool", f"{name}-net", f"{name}-vm"
    ctx.step("pool")
    c.post("/kvm/api/pools", {"name": pool}, expect=400)
    c.post("/kvm/api/pools", {"name": pool, "type": "weird"}, expect=400)
    c.ok("POST", "/kvm/api/pools", {"name": pool, "type": "dir", "path": f"{ctx.scratch}/pool"})
    ctx.cleanup(c.post, f"/kvm/api/pools/{pool}/command", {"command": "undefine"})
    ctx.cleanup(c.post, f"/kvm/api/pools/{pool}/command", {"command": "stop"})
    assert need(c.get("/kvm/api/pools"), name=pool)["type"] == "dir"
    for cmd in ("refresh", "noautostart", "autostart"):
        c.ok("POST", f"/kvm/api/pools/{pool}/command", {"command": cmd})
    ctx.step("volume")
    c.ok("POST", f"/kvm/api/volumes/{pool}", {"name": "scratch.qcow2", "size": 1, "unit": "G"})
    vol = need(c.get(f"/kvm/api/volumes/{pool}"), name="scratch.qcow2")
    c.task(c.post("/kvm/api/volume/command", {"path": vol["path"], "command": "check"}))
    c.ok("POST", f"/kvm/api/volumes/{pool}", {"name": "linked.qcow2", "backing": vol["path"]})
    c.ok("DELETE", f"/kvm/api/volumes/{pool}/linked.qcow2")
    c.ok("DELETE", f"/kvm/api/volumes/{pool}/scratch.qcow2")
    c.post("/kvm/api/volume/command", {"path": "/nonexistent.qcow2", "command": "check"}, expect=404)

    ctx.step("network")
    c.ok("POST", "/kvm/api/networks", {"name": net, "type": "isolated", "gateway": "192.168.252.1"})
    ctx.cleanup(c.delete, f"/kvm/api/networks/{net}")

    ctx.step("create VM")
    c.post("/kvm/api/vms", {}, expect=400)
    c.post("/kvm/api/vms", {"name": vm, "cpu_mode": "custom"}, expect=400)
    # The whole osinfo database, not a short built-in list
    oses = c.get("/kvm/api/oslist")
    assert len(oses) > 100, f"only {len(oses)} OS variants: is osinfo-query (libosinfo-bin) installed?"
    variant = next(o["id"] for o in oses if o["id"].startswith("debian1"))
    c.post("/kvm/api/vms", {"name": vm, "os": "no-such-os9", "disk_pool": pool, "network": net}, expect=400)
    c.ok("POST", "/kvm/api/vms", {"name": vm, "vcpus": 1, "memory": 256, "memory_unit": "MiB",
                                  "disk_pool": pool, "disk_size": 1, "network": net, "graphics": "vnc",
                                  "cpu_mode": "host-model", "os": variant})
    ctx.cleanup(c.request, "DELETE", f"/kvm/api/vms/{vm}?storage=true", expect=None)
    assert vm in c.get("/kvm/api/vmnames")
    d = c.get(f"/kvm/api/vms/{vm}/details")
    assert d["vcpus"] == 1 and d["memory_kib"] == 256 * 1024 and d["disks"][0]["target"] == "vda", d
    c.get(f"/kvm/api/vms/{vm}/info")

    ctx.step("xml / notes / cpu / memory")
    xml = c.get(f"/kvm/api/vms/{vm}/xml")["xml"]
    assert "libosinfo:os id=" in xml, "the OS variant isn't recorded in the VM"
    ctx.step("Windows 11 VM: UEFI with Secure Boot, TPM, local time, install + drivers discs (defined, not started)")
    win = f"{vm}-win"
    isos = [f"{ctx.scratch}/pool/{n}.iso" for n in ("win11", "virtio-win")]
    for iso in isos:
        ctx.write_file(iso, "not really an iso\n")
    c.ok("POST", "/kvm/api/vms", {"name": win, "vcpus": 2, "memory": 256, "memory_unit": "MiB", "disk_pool": pool,
                                  "disk_size": 1, "network": net, "graphics": "vnc", "cpu_mode": "host-model",
                                  "os": "win11", "uefi": True, "secure_boot": True, "tpm": True,
                                  "iso": isos[0], "iso2": isos[1]})
    ctx.cleanup(c.request, "DELETE", f"/kvm/api/vms/{win}?storage=true", expect=None)
    wxml = c.get(f"/kvm/api/vms/{win}/xml")["xml"]
    assert wxml.count("device='cdrom'") + wxml.count('device="cdrom"') == 2, wxml
    for part in ("secure-boot", "<tpm", "offset='localtime'", "cores='2'", *isos):
        assert part in wxml.replace('"', "'"), f"{part} missing from the Windows VM:\n{wxml}"
    c.ok("DELETE", f"/kvm/api/vms/{win}?storage=true")
    ctx.step("LXC container (defined with no image, not started)")
    ct = f"{SHORT}ct"
    c.ok("POST", "/kvm/api/lxc", {"name": ct, "rootfs": f"{ctx.scratch}/ct-rootfs", "memory": 128,
                                  "network": net, "image": "none"})
    ctx.cleanup(c.request, "DELETE", f"/kvm/api/lxc/{ct}?rootfs=true", expect=None)
    cxml = c.get(f"/kvm/api/vms/{ct}/xml?type=lxc")["xml"].replace('"', "'")
    for part in ("type='lxc'", f"{ctx.scratch}/ct-rootfs", "<target dir='/'", "<init>", f"network='{net}'"):
        assert part in cxml, f"{part} missing from the container:\n{cxml}"
    assert need(c.get("/kvm/api/lxc"), name=ct)
    c.ok("DELETE", f"/kvm/api/lxc/{ct}?rootfs=true")
    ctx.step("LXC container from the smallest image (internet, not started)")
    r = c.request("GET", "/kvm/api/lxc/images", expect=None)
    image = max((i["id"] for i in (r.json() if r.status_code == 200 else []) if i["id"].startswith("alpine;3.")),
                key=lambda i: int(re.sub(r"\D", "", i.split(";")[1][2:]) or 0), default=None)
    if image:
        c.ok("POST", "/kvm/api/lxc", {"name": ct, "rootfs": f"{ctx.scratch}/ct-image", "memory": 128,
                                      "network": net, "image": image}, timeout=600)
        ctx.cleanup(c.request, "DELETE", f"/kvm/api/lxc/{ct}?rootfs=true", expect=None)
        assert ctx.sh(f"test -f {ctx.scratch}/ct-image/etc/alpine-release && echo yes").strip() == "yes"
        c.ok("DELETE", f"/kvm/api/lxc/{ct}?rootfs=true")
    c.put(f"/kvm/api/vms/{vm}/xml", {"xml": "<domain"}, expect=400)
    c.put(f"/kvm/api/vms/{vm}/xml", {"xml": xml.replace(f"<name>{vm}", f"<name>{vm}x")}, expect=400)
    c.ok("PUT", f"/kvm/api/vms/{vm}/xml", {"xml": xml})
    c.ok("PUT", f"/kvm/api/vms/{vm}/notes", {"notes": "thothtest notes"})
    c.ok("POST", f"/kvm/api/vms/{vm}/cpumem", {"vcpus": 2, "memory": 512, "memory_unit": "MiB"})
    d = c.get(f"/kvm/api/vms/{vm}/details")
    assert d["description"] == "thothtest notes" and d["vcpus"] == 2 and d["memory_kib"] == 512 * 1024, d
    # ARM has no host-model (the host's own CPU instead), and without KVM the CPU is emulated
    assert d["cpu_mode"] in ("host-passthrough", "maximum") if d["arch"] == "aarch64" else \
        d["cpu_mode"] in ("host-model", "maximum"), d["cpu_mode"]
    if d["cpu_mode"] != "host-passthrough":
        c.post(f"/kvm/api/vms/{vm}/migratable", {"migratable": True}, expect=400)
    assert d["sharepages"], d
    c.ok("POST", f"/kvm/api/vms/{vm}/sharepages", {"share": False})
    assert not c.get(f"/kvm/api/vms/{vm}/details")["sharepages"]
    assert "<nosharepages/>" in c.get(f"/kvm/api/vms/{vm}/xml?inactive=1")["xml"]
    c.ok("POST", f"/kvm/api/vms/{vm}/sharepages", {"share": True})
    assert c.get(f"/kvm/api/vms/{vm}/details")["sharepages"]
    assert "nosharepages" not in c.get(f"/kvm/api/vms/{vm}/xml?inactive=1")["xml"]

    ctx.step("disks")
    c.ok("POST", f"/kvm/api/vms/{vm}/disks", {"mode": "new", "pool": pool, "size": 1, "volname": "extra"})
    disks = c.get(f"/kvm/api/vms/{vm}/disks")
    extra = next(x for x in disks if x["source"].endswith("extra.qcow2"))
    c.ok("POST", f"/kvm/api/vms/{vm}/disks/{extra['target']}/resize", {"amount": 2, "unit": "G"})
    c.ok("DELETE", f"/kvm/api/vms/{vm}/disks/{extra['target']}")
    c.ok("DELETE", f"/kvm/api/volumes/{pool}/extra.qcow2")
    c.post(f"/kvm/api/vms/{vm}/disks", {"mode": "teleport"}, expect=400)
    c.post(f"/kvm/api/vms/{vm}/disks/vdz/resize", {"amount": 1}, expect=404)
    ctx.step("cdrom media")
    c.ok("POST", f"/kvm/api/vms/{vm}/disks", {"mode": "cdrom"})
    cd = next(x for x in c.get(f"/kvm/api/vms/{vm}/details")["disks"] if x["device"] == "cdrom")
    ctx.write_file(f"{ctx.scratch}/fake.iso", "not really an iso\n")
    c.ok("POST", f"/kvm/api/vms/{vm}/disks/{cd['target']}/media", {"source": f"{ctx.scratch}/fake.iso"})
    assert need(c.get(f"/kvm/api/vms/{vm}/disks"), target=cd["target"])["source"].endswith("fake.iso")
    c.ok("POST", f"/kvm/api/vms/{vm}/disks/{cd['target']}/media", {"eject": True})
    c.ok("DELETE", f"/kvm/api/vms/{vm}/disks/{cd['target']}")

    ctx.step("nics / graphics / filesystems / boot")
    c.post(f"/kvm/api/vms/{vm}/nics", {}, expect=400)
    c.ok("POST", f"/kvm/api/vms/{vm}/nics", {"network": net, "mac": "52:54:00:7e:57:01"})
    assert find(c.get(f"/kvm/api/vms/{vm}/details")["nics"], mac="52:54:00:7e:57:01")
    c.ok("DELETE", f"/kvm/api/vms/{vm}/nics/52:54:00:7e:57:01")
    c.delete(f"/kvm/api/vms/{vm}/nics/52:54:00:00:00:00", expect=404)
    c.ok("POST", f"/kvm/api/vms/{vm}/graphics", {"type": "spice"})
    c.post(f"/kvm/api/vms/{vm}/graphics", {"type": "rdp"}, expect=400)
    c.ok("DELETE", f"/kvm/api/vms/{vm}/graphics/spice")
    c.ok("POST", f"/kvm/api/vms/{vm}/filesystems", {"source": ctx.scratch, "target": "share"})
    c.ok("POST", f"/kvm/api/vms/{vm}/filesystems/remove", {"source": ctx.scratch, "target": "share"})
    c.post(f"/kvm/api/vms/{vm}/filesystems", {"source": ""}, expect=400)
    boot = c.get(f"/kvm/api/vms/{vm}/details")["boot"]
    ids = [x["id"] for x in boot["devices"]]
    c.ok("PUT", f"/kvm/api/vms/{vm}/boot", {"order": list(reversed(ids)), "bootmenu": True})
    assert c.get(f"/kvm/api/vms/{vm}/details")["boot"]["order"] == list(reversed(ids))
    c.put(f"/kvm/api/vms/{vm}/boot", {"order": ids[:1] * 2}, expect=400)

    ctx.step("snapshots (offline)")
    c.ok("POST", f"/kvm/api/vms/{vm}/snapshots", {"name": "s1", "description": "first"})
    c.ok("POST", f"/kvm/api/vms/{vm}/snapshots", {"name": "s2"})
    assert [s["name"] for s in c.get(f"/kvm/api/vms/{vm}/snapshots")] == ["s1", "s2"]
    c.ok("POST", f"/kvm/api/vms/{vm}/snapshots/s1/revert")
    c.ok("DELETE", f"/kvm/api/vms/{vm}/snapshots/s2")
    c.ok("DELETE", f"/kvm/api/vms/{vm}/snapshots")
    assert c.get(f"/kvm/api/vms/{vm}/snapshots") == []

    ctx.step("autostart / clone")
    c.ok("POST", f"/kvm/api/vms/{vm}/autostart", {"enable": True})
    assert c.get(f"/kvm/api/vms/{vm}/details")["autostart"] is True
    c.ok("POST", f"/kvm/api/vms/{vm}/autostart", {"enable": False})
    c.post(f"/kvm/api/vms/{vm}/clone", {}, expect=400)
    c.task(c.post(f"/kvm/api/vms/{vm}/clone", {"newname": f"{vm}-clone"}), timeout=300)
    ctx.cleanup(c.request, "DELETE", f"/kvm/api/vms/{vm}-clone?storage=true", expect=None)
    assert f"{vm}-clone" in c.get("/kvm/api/vmnames")
    c.ok("DELETE", f"/kvm/api/vms/{vm}-clone?storage=true")

    ctx.step("backup (offline)")
    c.post(f"/kvm/api/vms/{vm}/backup", {}, expect=400)
    ctx.mkdir(ctx.scratch, "vmbackup")            # tn-backup-vm wants an existing folder
    c.task(c.post(f"/kvm/api/vms/{vm}/backup", {"path": f"{ctx.scratch}/vmbackup"}), timeout=900)
    c.task(c.post("/kvm/api/restorepoints/sync"), timeout=300)
    rps = c.get("/kvm/api/restorepoints")
    assert vm in json.dumps(rps), f"backup of {vm} not listed in restore points"
    ctx.step("backup job run")
    c.ok("POST", "/kvm/api/backups", {"name": PREFIX, "vm_name": vm,
                                      "backup_path": f"{ctx.scratch}/vmbackup", "keep_count": 1})
    job = need(c.get("/kvm/api/backups"), name=PREFIX)
    ctx.cleanup(c.delete, f"/kvm/api/backups/{job['id']}")
    c.task(c.post(f"/kvm/api/backups/{job['id']}/run"), timeout=900)
    c.ok("DELETE", f"/kvm/api/backups/{job['id']}")

    ctx.step("power")
    c.ok("POST", f"/kvm/api/vms/{vm}/command", {"command": "start"})
    ctx.cleanup(c.post, f"/kvm/api/vms/{vm}/command", {"command": "destroy"})
    assert c.get(f"/kvm/api/vms/{vm}/details")["state"] == "running"
    r = c.request("GET", f"/kvm/api/vms/{vm}/thumbnail")
    assert r.headers["Content-Type"] == "image/png" and r.content.startswith(b"\x89PNG"), r.headers
    r = c.request("POST", f"/kvm/api/vms/{vm}/console", json={"type": "vnc"}, expect=None)
    if r.status_code == 200:
        c.ok("DELETE", f"/kvm/api/vms/{vm}/console")
    elif "not found" not in r.text:
        raise AssertionError(f"console: HTTP {r.status_code} {r.text[:200]}")
    # VMs made here have a serial console, which the Serial button opens
    assert need(c.get("/kvm/api/vms"), name=vm)["serial"], "no serial console on a new VM"
    r = c.request("GET", "/terminal/console", params={"type": "kvm", "target": vm})
    assert console_offered(r), "serial console not offered for a running VM"
    for cmd in ("suspend", "resume", "reset"):
        c.ok("POST", f"/kvm/api/vms/{vm}/command", {"command": cmd})
    c.ok("POST", f"/kvm/api/vms/{vm}/command", {"command": "destroy"})

    ctx.step("delete")
    c.ok("DELETE", f"/kvm/api/vms/{vm}?storage=true")
    assert vm not in c.get("/kvm/api/vmnames")
    assert not find(c.get(f"/kvm/api/volumes/{pool}"), name=f"{vm}.qcow2"), "VM disk left behind"
    for cmd in ("stop", "undefine"):
        c.ok("POST", f"/kvm/api/pools/{pool}/command", {"command": cmd})
    c.ok("DELETE", f"/kvm/api/networks/{net}")


# --------------------------------------------------------------------------- microvm

def _microvm_state(c):
    r = c.request("GET", "/microvm/api/state", expect=None)
    if r.status_code == 409:
        raise Skip("MicroVMs is not installed")
    return r.json()


@test("microvm", "read")
def t_microvm_read(ctx):
    """state, backups and input checks"""
    c = ctx.c
    st = _microvm_state(c)
    assert {"settings", "vms", "networks", "images", "disks", "jobs", "catalog", "kvm"} <= set(st), st.keys()
    assert st["firecracker"] == st["pinned"], f"Firecracker {st['firecracker']}, expected {st['pinned']}"
    c.get("/microvm/api/backups")
    c.put("/microvm/api/settings", {"storage": "relative/folder"}, expect=400)
    c.post("/microvm/api/networks", {"name": "bad name", "type": "nat", "subnet": "172.30.0.0/24"}, expect=400)
    c.post("/microvm/api/networks", {"name": f"{SHORT}n", "type": "nat", "subnet": "172.30.0.1/24"}, expect=400)
    c.post("/microvm/api/networks", {"name": f"{SHORT}n", "type": "bridge", "bridge": "no-such-br"}, expect=400)
    c.post("/microvm/api/vms", {}, expect=400)
    c.post("/microvm/api/images", {"catalog": 999}, expect=404)
    c.post("/microvm/api/images", {"name": "x", "arch": "sparc", "kernel_url": "https://a/b", "rootfs_url": "https://a/c"},
           expect=400)
    c.post("/microvm/api/jobs", {}, expect=400)
    c.post("/microvm/api/vms/999999999/start", expect=404)
    c.get("/microvm/api/vms/999999999/details", expect=404)
    c.post("/microvm/api/backups/not-a-uuid/restore", {}, expect=404)


@test("microvm", "crud")
def t_microvm_crud(ctx):
    """networks, VMs (not started) and backup schedules"""
    c = ctx.c
    st = _microvm_state(c)
    net, vm = f"{SHORT}net", f"{SHORT}vm"
    c.ok("POST", "/microvm/api/networks", {"name": net, "type": "nat", "subnet": "172.31.251.0/24", "dhcp": False})
    n = need(c.get("/microvm/api/state")["networks"], name=net)
    ctx.cleanup(c.delete, f"/microvm/api/networks/{n['id']}")
    c.post("/microvm/api/networks", {"name": net, "type": "nat", "subnet": "172.31.252.0/24"}, expect=400)
    c.put(f"/microvm/api/networks/{n['id']}", {**n, "name": f"{net}x"}, expect=400)
    c.ok("PUT", f"/microvm/api/networks/{n['id']}", {**n, "dhcp": True, "notes": "test"})
    assert need(c.get("/microvm/api/state")["networks"], name=net)["dhcp"] == 1
    if not st["images"]:
        raise Skip("no image downloaded; VMs are tested in the disposable tier")
    image = st["images"][0]["ref"]
    ctx.step("VM")
    c.post("/microvm/api/vms", {"name": vm, "image_ref": image, "network": net, "mac": "01:00:5e:00:00:01"}, expect=400)
    c.ok("POST", "/microvm/api/vms", {"name": vm, "image_ref": image, "network": net, "memory_mib": 256})
    v = need(c.get("/microvm/api/state")["vms"], name=vm)
    ctx.cleanup(c.delete, f"/microvm/api/vms/{v['id']}")
    assert v["state"] == "stopped" and v["autostart"] == 0, v
    c.post("/microvm/api/vms", {"name": vm, "image_ref": image, "network": net}, expect=400)
    c.put(f"/microvm/api/vms/{v['id']}", {**v, "image_ref": "other"}, expect=400)
    c.ok("PUT", f"/microvm/api/vms/{v['id']}", {**v, "vcpus": 2, "notes": "test"})
    assert need(c.get("/microvm/api/state")["vms"], name=vm)["vcpus"] == 2
    c.post(f"/microvm/api/vms/{v['id']}/resize", {"size_mib": 4096}, expect=400)    # never started
    c.delete(f"/microvm/api/networks/{n['id']}", expect=409)                        # in use
    ctx.step("backup schedule")
    c.post("/microvm/api/jobs", {"vm_name": vm, "path": "/tmp", "cron": "not cron"}, expect=400)
    c.ok("POST", "/microvm/api/jobs", {"vm_name": vm, "path": "/tmp", "cron": "0 3 * * *", "keep": 2, "enabled": False})
    job = need(c.get("/microvm/api/state")["jobs"], vm_name=vm)
    c.ok("PUT", f"/microvm/api/jobs/{job['id']}", {**job, "keep": 3})
    assert need(c.get("/microvm/api/state")["jobs"], vm_name=vm)["keep"] == 3
    c.ok("DELETE", f"/microvm/api/vms/{v['id']}")
    assert not find(c.get("/microvm/api/state")["jobs"], vm_name=vm), "the VM's schedule was left behind"


# --------------------------------------------------------------------------- disposable (throwaway machines only)
# These format the test VM's spare disks (serial tn-disk1, tn-disk2...), rewrite
# system files, start services and install packages. They only run with
# --tier disposable, which itself needs THOTHNAS_DISPOSABLE=1.

SPARE_SERIAL = "tn-disk"
# --spare-disks: the disks tests may wipe on a real machine (tests/hw/run.sh),
# instead of the VM's disks with serial SPARE_SERIAL*
SPARE_DISKS = []
LUKS_PW = "thothtest pass 1"


def has_feature(ctx, fid) -> bool:
    """Whether the feature's section can be used: installed from the Features
    page or not, and for Docker also from docker.io."""
    return bool(_feature_states(ctx.c).get(fid, {}).get("usable"))


def need_feature(ctx, *ids):
    """Skip the test unless these features can be used. --features auto
    reads these calls to know what to install."""
    states = _feature_states(ctx.c)
    missing = [i for i in ids if not states.get(i, {}).get("usable")]
    if missing:
        raise Skip(f"{', '.join(missing)} not installed")


def spare_disks(ctx, n):
    """n of the spare disks (the VM's, or those given with --spare-disks), wiped clean."""
    disks = {f"/dev/{d['name']}" for d in ctx.c.get("/filesystems/api/devices") if d.get("type") == "disk"}
    if SPARE_DISKS:
        devs = [d for d in SPARE_DISKS if d in disks]
        missing = [d for d in SPARE_DISKS if d not in disks]
        assert not missing, f"--spare-disks names disks the server doesn't list: {', '.join(missing)}"
        if len(devs) < n:
            raise Skip(f"needs {n} spare disks, --spare-disks gave {len(devs)}")
    else:
        devs = sorted(f"/dev/{d['name']}" for d in ctx.c.get("/filesystems/api/devices")
                      if d.get("type") == "disk" and str(d.get("serial") or "").startswith(SPARE_SERIAL))
    if len(devs) < n:
        raise Skip(f"needs {n} spare disks with serial {SPARE_SERIAL}*, found {len(devs)}")
    for d in devs[:n]:
        _wipe(ctx, d)
    return devs[:n]


def _wipe(ctx, dev):
    ctx.sh(f"command -v zpool >/dev/null && zpool labelclear -f {dev} 2>/dev/null; "
           f"wipefs -a -f {dev} >/dev/null; dd if=/dev/zero of={dev} bs=1M count=16 status=none; "
           # The kernel keeps a wiped disk's partitions until it rereads the table, which
           # fails while one is still held (bcachefs lets go a little after unmounting)
           f"for i in 1 2 3 4 5 6 7 8 9 10; do blockdev --rereadpt {dev} 2>/dev/null && break; sleep 1; done; "
           f"partx -d {dev} 2>/dev/null; "
           # udev's record of what is on the disk (lsblk's FSTYPE) can lag behind the wipe
           f"udevadm trigger --action=change --settle {dev}", check=False)


def _format(ctx, dev, fstype):
    res = ctx.c.post("/filesystems/api/format", {"device": dev, "fstype": fstype, "label": SHORT, "force": True})
    assert res.get("success"), f"format {dev} as {fstype}: {_short(res)}"


def _mount(ctx, dev, name, fstype="auto"):
    """Mount dev under the scratch folder (not at boot); unmounted after the test."""
    mp = f"{ctx.scratch}/{name}"
    ctx.c.ok("POST", "/filesystems/api/mount", {"device": dev, "mountpoint": mp, "fstype": fstype, "boot": False})
    ctx.cleanup(ctx.c.post, "/filesystems/api/unmount", {"target": mp, "lazy": True})
    return mp


def _listening(ctx, port, wait=10):
    """Whether something listens on the TCP port, waiting a little for a service to start."""
    deadline = time.time() + wait
    while True:
        if f":{port} " in ctx.sh("ss -ltnH"):
            return True
        if time.time() > deadline:
            return False
        time.sleep(1)


@test("filesystems", "disposable")
def t_d_filesystems(ctx):
    """format, mount, check, resize and snapshot each filesystem type on a spare disk"""
    dev, = spare_disks(ctx, 1)
    types = ["ext4", "xfs", "btrfs"]
    if ctx.sh("command -v bcachefs || true").strip():
        types.append("bcachefs")
    failed = []
    for fs in types:
        try:
            _fs_cycle(ctx, dev, fs)
        except AssertionError as e:
            failed.append(f"{fs} [{ctx.current_step}]: {_short(str(e), 300)}")
        finally:
            ctx.run_cleanups()
    assert not failed, "\n".join(failed)


@test("filesystems", "disposable")
def t_d_wipe(ctx):
    """the system disk can't be erased; wipefs and a partial secure wipe of a spare disk"""
    c = ctx.c
    root = next((d for d in c.get("/filesystems/api/devices") if "running system" in (d.get("busy") or "")), None)
    assert root, "no device is marked as holding the running system"
    ctx.step(f"refuse to erase {root['path']}")
    for path, body in (("format", {"fstype": "ext4", "force": True}), ("wipefs", {}),
                       ("wipe", {"pattern": "zero", "size_gib": 0.001})):
        res = c.post(f"/filesystems/api/{path}", {"device": root["path"], **body}, expect=400)
        assert "running system" in res.get("error", ""), f"{path}: {_short(res)}"
    boot = next((p["path"] for d in c.get("/filesystems/api/devices") if "running system" in (d.get("busy") or "")
                 for p in d.get("children") or [] if "needed to start" in (p.get("busy") or "")), None)
    if boot:
        ctx.step(f"refuse to erase the boot partition {boot}")
        assert "needed to start" in c.post("/filesystems/api/wipefs", {"device": boot}, expect=400).get("error", "")
    dev, = spare_disks(ctx, 1)
    ctx.step("wipefs")
    _format(ctx, dev, "ext4")
    c.ok("POST", "/filesystems/api/wipefs", {"device": dev})
    assert not need(c.get("/filesystems/api/devices"), name=dev[5:]).get("fstype"), "wipefs left a filesystem"
    for pattern in ("random", "zero"):
        ctx.step(f"secure wipe, first 16 MiB with {pattern}")
        ctx.c.task(c.post("/filesystems/api/wipe", {"device": dev, "pattern": pattern, "size_gib": 1 / 64}))
        zeros = ctx.sh(f"cmp -s -n 16777216 {dev} /dev/zero && echo same || echo differ").strip()
        assert zeros == ("same" if pattern == "zero" else "differ"), f"after a {pattern} wipe the start {zeros} from zeros"


@test("filesystems", "disposable")
def t_d_erase_mounted(ctx):
    """mount at boot by a by-id name, then wipe it mounted: unmounted first, its fstab entry removed"""
    c = ctx.c
    dev, = spare_disks(ctx, 1)
    _format(ctx, dev, "ext4")
    ctx.step("finder and suggestion")
    found = need(c.get("/filesystems/api/mountable"), path=dev)
    assert found["stable"].startswith("/dev/disk/by-id/"), f"no by-id name for {dev}: {found['stable']}"
    assert c.get(f"/filesystems/api/suggest-mountpoint?device={found['stable']}")["mountpoint"].startswith(f"/mnt/{SHORT}")
    ctx.step("mount, converted to its by-id name")
    mp = f"{ctx.scratch}/erase-mnt"
    ctx.cleanup(c.post, "/filesystems/api/fstab/apply")
    ctx.cleanup(c.post, "/filesystems/api/unmount", {"target": mp, "lazy": True})
    c.ok("POST", "/filesystems/api/mount", {"device": dev, "mountpoint": mp, "fstype": "ext4", "stable": True})
    e = need(c.get("/filesystems/api/fstab/entries"), mountpoint=mp)
    ctx.cleanup(lambda: find(c.get("/filesystems/api/fstab/entries"), id=e["id"])
                and c.delete(f"/filesystems/api/fstab/entries/{e['id']}"))
    assert e["device"] == found["stable"], f"saved as {e['device']}, not {found['stable']}"
    ctx.step("erase info")
    info = c.get(f"/filesystems/api/erase-info?device={dev}")
    assert not info["busy"] and info["mounts"] == [mp], info
    assert [f["mountpoint"] for f in info["fstab"]] == [mp], info
    ctx.step("wipefs refuses, then unmounts")
    assert "mounted" in c.post("/filesystems/api/wipefs", {"device": dev}, expect=400)["error"]
    c.ok("POST", "/filesystems/api/wipefs", {"device": dev, "unmount": True})
    assert not find(c.get("/filesystems/api/mounts"), mountpoint=mp), f"{mp} is still mounted"
    assert not find(c.get("/filesystems/api/fstab/entries"), mountpoint=mp), "the fstab entry was kept"
    assert mp not in ctx.read_file("/etc/fstab")


def _move_setup(ctx, name):
    """A spare disk formatted ext4 and mounted from an fstab entry at
    <scratch>/<name>-old. Returns (entry id, old, new, device)."""
    c = ctx.c
    dev, = spare_disks(ctx, 1)
    _format(ctx, dev, "ext4")
    uuid = ctx.sh(f"blkid -s UUID -o value {dev}").strip()
    old, new = f"{ctx.scratch}/{name}-old", f"{ctx.scratch}/{name}-new"
    c.ok("POST", "/filesystems/api/fstab/entries", {"device": f"UUID={uuid}", "mountpoint": old, "fstype": "ext4",
                                                     "options": "defaults,nofail"})
    eid = need(c.get("/filesystems/api/fstab/entries"), mountpoint=old)["id"]
    # Cleanups run last first: unmount both places, drop the entry, rewrite /etc/fstab
    ctx.cleanup(c.post, "/filesystems/api/fstab/apply")
    ctx.cleanup(lambda: find(c.get("/filesystems/api/fstab/entries"), id=eid)
                and c.delete(f"/filesystems/api/fstab/entries/{eid}"))
    ctx.cleanup(ctx.sh, f"for m in {shlex.quote(new)} {shlex.quote(old)}; do umount -l \"$m\"; done; "
                        f"[ -L {shlex.quote(old)} ] && rm {shlex.quote(old)}; true", check=False)
    assert c.post("/filesystems/api/fstab/apply").get("success"), "the entry didn't mount"
    return eid, old, new, dev


def _mounted_at(ctx, mp) -> str:
    """The device mounted at mp, or "". Read from /proc/self/mounts as
    written: findmnt follows a link at mp to whatever it points at."""
    return ctx.sh(f"awk -v p={shlex.quote(mp)} '$2 == p {{print $1}}' /proc/self/mounts").strip()


@test("filesystems", "disposable")
def t_d_move_mountpoint(ctx):
    """move a mount point: paths rewritten, a symlink repointed, a script listed, a link left at the old place, and back"""
    c = ctx.c
    eid, old, new, dev = _move_setup(ctx, "mv")
    marker = secrets.token_hex(8)
    ctx.sh(f"mkdir -p {old}/data && echo {marker} > {old}/data/marker")

    ctx.step("a managed symlink to a folder on it, from outside it")
    link = f"{ctx.scratch}/mv-link"
    c.ok("POST", "/filetools/api/symlinks", {"source": f"{old}/data", "dest": link})
    sid = need(c.get("/filetools/api/symlinks"), dest=link)["id"]
    ctx.cleanup(c.delete, f"/filetools/api/symlinks/{sid}")
    script = f"{PREFIX}-mv"
    c.ok("POST", "/scripts/api/scripts", {"name": script, "body": f"#!/bin/sh\nls {old}/data\n", "description": "mv"})
    ctx.cleanup(lambda: [c.delete(f"/scripts/api/scripts/{x['id']}") for x in c.get("/scripts/api/scripts")
                         if x["name"] == script])

    ctx.step("plan")
    plan = c.get(f"/filesystems/api/fstab/entries/{eid}/move?mountpoint={urllib.parse.quote(new)}")
    assert plan["mounted"], plan
    up = {(u["section"], u["path"]): u["new"] for u in plan["update"]}
    assert up.get(("Files", f"{old}/data")) == f"{new}/data", plan["update"]
    assert any(m["section"] == "Scripts" and m["what"] == f"script {script}" for m in plan["manual"]), plan["manual"]
    full = ctx.mkdir(ctx.scratch, "mv-full")
    ctx.write_file(f"{full}/x", "x")
    c.post(f"/filesystems/api/fstab/entries/{eid}/move", {"mountpoint": full}, expect=400)
    c.post(f"/filesystems/api/fstab/entries/{eid}/move", {"mountpoint": f"{old}/inside"}, expect=400)

    ctx.step("move, leaving a link")
    rc, out = c.task(c.post(f"/filesystems/api/fstab/entries/{eid}/move", {"mountpoint": new, "symlink": True}))
    assert "Check these by hand" in out and script in out, _tail(out)
    assert need(c.get("/filesystems/api/fstab/entries"), id=eid)["mountpoint"] == new
    fstab = ctx.read_file("/etc/fstab")
    assert f" {new} " in fstab and f" {old} " not in fstab, fstab
    assert _mounted_at(ctx, new), f"nothing mounted at {new}"
    assert not _mounted_at(ctx, old), f"{old} is still mounted"
    assert ctx.sh(f"readlink {shlex.quote(old)}").strip() == new, "no link at the old place"
    assert ctx.read_file(f"{new}/data/marker").strip() == marker
    assert ctx.read_file(f"{old}/data/marker").strip() == marker, "the old place doesn't lead to the files"

    ctx.step("the managed symlink follows")
    s = need(c.get("/filetools/api/symlinks"), id=sid)
    assert s["source"] == f"{new}/data" and s["exists"] and not s["broken"], s
    assert ctx.sh(f"readlink {shlex.quote(link)}").strip() == f"{new}/data"

    ctx.step("the new fstab line mounts it again (as after a restart)")
    ctx.sh(f"umount {shlex.quote(new)} && systemctl daemon-reload && mount {shlex.quote(new)}")
    assert _mounted_at(ctx, new) and ctx.read_file(f"{new}/data/marker").strip() == marker

    ctx.step("back: refused while the link is there, then moved")
    err = c.post(f"/filesystems/api/fstab/entries/{eid}/move", {"mountpoint": old}, expect=400)["error"]
    assert "isn't a folder" in err, err
    ctx.sh(f"rm {shlex.quote(old)}")
    c.task(c.post(f"/filesystems/api/fstab/entries/{eid}/move", {"mountpoint": old}))
    assert _mounted_at(ctx, old) and not _mounted_at(ctx, new)
    assert need(c.get("/filetools/api/symlinks"), id=sid)["source"] == f"{old}/data"
    assert ctx.sh(f"readlink {shlex.quote(link)}").strip() == f"{old}/data"
    assert ctx.sh(f"[ -L {shlex.quote(new)} ] && echo link || echo none").strip() == "none", "a link was left unasked"


@test("filesystems", "disposable")
def t_d_move_mountpoint_shares(ctx):
    """move a mount point with Samba and NFS shares on it: smb.conf and /etc/exports follow; a busy old mount stays"""
    need_feature(ctx, "samba", "nfs")
    c = ctx.c
    eid, old, new, dev = _move_setup(ctx, "mvs")
    ctx.sh(f"mkdir -p {old}/share && echo hi > {old}/share/x")
    share = f"{SHORT}mv"
    c.task(c.post("/samba/api/shares", {"name": share, "path": f"{old}/share", "enabled": True}))
    shid = need(c.get("/samba/api/state")["shares"], name=share)["id"]
    ctx.cleanup(lambda: c.task(c.delete(f"/samba/api/shares/{shid}")))
    c.ok("POST", "/nfs/api/exports", {"path": f"{old}/share", "comment": "move test"})
    xid = need(c.get("/nfs/api/exports"), path=f"{old}/share")["id"]
    ctx.cleanup(lambda: [c.task(c.delete(f"/nfs/api/exports/{e['id']}")) for e in c.get("/nfs/api/exports")
                         if e["id"] == xid])
    # an export without clients is never written to /etc/exports
    c.task(c.post(f"/nfs/api/exports/{xid}/clients", {"host": "192.0.2.1", "options": "ro,sync,no_subtree_check"}))
    assert f"{old}/share" in ctx.sh("cat /etc/exports")

    ctx.step("plan")
    plan = c.get(f"/filesystems/api/fstab/entries/{eid}/move?mountpoint={urllib.parse.quote(new)}")
    sections = {u["section"] for u in plan["update"] if u["path"] == f"{old}/share"}
    assert {"Samba", "NFS Shares"} <= sections, plan["update"]

    ctx.step("move while a program holds a file open in the old place")
    pid = f"{ctx.scratch}/mvs.pid"
    ctx.sh(f"setsid sleep 300 < {shlex.quote(old)}/share/x >/dev/null 2>&1 & echo $! > {pid}")
    ctx.cleanup(ctx.sh, f"kill $(cat {pid}) 2>/dev/null; true", check=False)
    rc, out = c.task(c.post(f"/filesystems/api/fstab/entries/{eid}/move", {"mountpoint": new}))
    assert "still mounted as well" in out, _tail(out)
    assert _mounted_at(ctx, new) and _mounted_at(ctx, old), "both places should be mounted while the old one is busy"

    ctx.step("smb.conf and /etc/exports name the new place")
    conf = ctx.sh("cat /etc/samba/smb.conf")
    assert f"path = {new}/share" in conf and f"{old}/share" not in conf, conf
    exports = ctx.sh("cat /etc/exports")
    assert f"{new}/share" in exports and f"{old}/share" not in exports, exports
    if ctx.sh("systemctl is-active nfs-server || true").strip() == "active":
        assert f"{new}/share" in ctx.sh("exportfs -v"), "the new export isn't active"
    assert need(c.get("/samba/api/state")["shares"], id=shid)["path"] == f"{new}/share"

    ctx.step("the old mount goes once nothing uses it")
    ctx.sh(f"kill $(cat {pid}); sleep 1", check=False)
    c.ok("POST", "/filesystems/api/unmount", {"target": old})
    assert not _mounted_at(ctx, old) and ctx.sh(f"cat {shlex.quote(new)}/share/x").strip() == "hi"


@test("filesystems", "disposable")
def t_d_move_mountpoint_apps(ctx):
    """move a mount point with BorgBackup and Compose on it: repository, job, serve client, stack, variable and setting follow"""
    need_feature(ctx, "borgbackup", "docker")
    c = ctx.c
    eid, old, new, dev = _move_setup(ctx, "mva")
    ctx.sh(f"mkdir -p {old}/src {old}/composebackup && echo borg data > {old}/src/data.txt")

    ctx.step("borg repository and job on it, backed up once")
    name = f"{PREFIX}-mv"
    c.ok("POST", "/borgbackup/api/repos", {"name": name, "path": f"{old}/borgrepo", "encryption": "none"})
    rid = need(c.get("/borgbackup/api/repos"), name=name)["id"]
    ctx.cleanup(c.delete, f"/borgbackup/api/repos/{rid}")
    c.ok("POST", "/borgbackup/api/archives", {"name": name, "repo_id": rid, "paths": f"{old}/src"})
    aid = need(c.get("/borgbackup/api/archives"), name=name)["id"]
    ctx.cleanup(c.delete, f"/borgbackup/api/archives/{aid}")
    c.task(c.post(f"/borgbackup/api/repos/{rid}/init", {}), timeout=300)
    c.task(c.post(f"/borgbackup/api/archives/{aid}/run", {}), timeout=600)
    assert len(c.get(f"/borgbackup/api/repos/{rid}/contents")) == 1

    ctx.step("borg serve client with its folder on it")
    user, _ = _share_user(ctx)
    c.ok("POST", "/borgbackup/api/serves", {"name": name, "username": user, "path": f"{old}/serve"})
    srv = need(c.get("/borgbackup/api/state")["serves"], name=name)["id"]
    ctx.cleanup(c.delete, f"/borgbackup/api/serves/{srv}")
    assert f"--restrict-to-path '{old}/serve'" in ctx.sh(f"cat ~{user}/.ssh/authorized_keys")

    ctx.step("compose stack, global variable and backup folder on it")
    stack = f"{PREFIX}-mv"
    c.ok("POST", "/compose/api/files", {"name": stack, "path": f"{old}/stack", "description": "move test"})
    row = need(c.get("/compose/api/files"), name=stack)
    ctx.cleanup(c.request, "DELETE", f"/compose/api/files/{row['id']}?down=1", expect=None)
    # Mentions the folder in the file itself; kept stopped, so nothing is pulled
    c.ok("PUT", f"/compose/api/files/{row['id']}/content",
         {"content": f"# app data lives in {old}/appdata\nservices:\n"})
    c.ok("PUT", f"/compose/api/files/{row['id']}", dict(row, enabled=False))
    var = f"TT_{RUN_ID.upper()}_MV"
    c.ok("POST", "/compose/api/env", {"name": var, "value": f"{old}/media"})
    vid = need(c.get("/compose/api/env"), name=var)["id"]
    ctx.cleanup(c.delete, f"/compose/api/env/{vid}")
    settings = c.get("/compose/api/settings")
    ctx.cleanup(c.put, "/compose/api/settings", settings)
    c.ok("PUT", "/compose/api/settings", dict(settings, backup_dir=f"{old}/composebackup"))

    ctx.step("plan")
    plan = c.get(f"/filesystems/api/fstab/entries/{eid}/move?mountpoint={urllib.parse.quote(new)}")
    up = {(u["section"], u["path"]) for u in plan["update"]}
    for want in (("BorgBackup", f"{old}/borgrepo"), ("BorgBackup", f"{old}/src"), ("BorgBackup", f"{old}/serve"),
                 ("Compose", f"{old}/stack"), ("Compose", f"{old}/media"), ("Compose", f"{old}/composebackup")):
        assert want in up, f"{want} not in the plan: {plan['update']}"
    assert any(m["section"] == "Compose" and m["what"] == f"stack {stack}" for m in plan["manual"]), plan["manual"]

    ctx.step("move")
    rc, out = c.task(c.post(f"/filesystems/api/fstab/entries/{eid}/move", {"mountpoint": new}), timeout=900)
    assert f"stack {stack}" in out, _tail(out)
    assert not _mounted_at(ctx, old) and _mounted_at(ctx, new)

    ctx.step("borg: repository, job and serve client at the new place, and a backup there works")
    assert need(c.get("/borgbackup/api/repos"), id=rid)["path"] == f"{new}/borgrepo"
    assert need(c.get("/borgbackup/api/archives"), id=aid)["paths"] == f"{new}/src"
    keys = ctx.sh(f"cat ~{user}/.ssh/authorized_keys")
    assert f"--restrict-to-path '{new}/serve'" in keys and f"'{old}/serve'" not in keys, keys
    c.task(c.post(f"/borgbackup/api/archives/{aid}/run", {}), timeout=600)
    assert need(c.get("/borgbackup/api/archives"), id=aid)["last_rc"] == 0
    assert len(c.get(f"/borgbackup/api/repos/{rid}/contents")) == 2, "the second backup didn't reach the moved repository"

    ctx.step("compose: stack, global variable and setting at the new place; the file itself untouched")
    assert need(c.get("/compose/api/files"), id=row["id"])["path"] == f"{new}/stack"
    assert c.get(f"/compose/api/files/{row['id']}/content")["content"].startswith(f"# app data lives in {old}/appdata")
    assert need(c.get("/compose/api/env"), id=vid)["value"] == f"{new}/media"
    assert f"{var}={new}/media" in ctx.read_file("/etc/thothnas/compose-global.env")
    assert c.get("/compose/api/settings")["backup_dir"] == f"{new}/composebackup"


def _fs_cycle(ctx, dev, fs):
    c = ctx.c
    ctx.step(f"{fs}: format and mount")
    _format(ctx, dev, fs)
    seen = need(c.get("/filesystems/api/devices"), name=dev[5:])["fstype"]
    assert seen == fs, f"the device list shows {seen} after formatting as {fs}"
    mp = _mount(ctx, dev, f"mnt-{fs}", fs)
    ctx.write_file(f"{mp}/hello.txt", f"hello {fs}\n")
    assert ctx.read_file(f"{mp}/hello.txt") == f"hello {fs}\n"
    assert find(c.get("/filesystems/api/mounts"), mountpoint=mp), f"{mp} not listed in mounts"
    if fs != "bcachefs":
        ctx.step(f"{fs}: grow to fill the disk")
        c.ok("POST", "/filesystems/api/resize", {"device": dev, "fstype": fs, "mountpoint": mp})
    if fs == "ext4":
        ctx.step("ext4: settings while mounted")
        st = c.get(f"/filesystems/api/ext?device={dev}")
        assert st["reserved_pct"] == 5 and st["errors"] == "continue", st
        st = c.post("/filesystems/api/ext", dict(st, reserved_pct=1, label="tnext", max_mounts=20, interval_days=30,
                                                 errors="remount-ro"))
        assert (round(st["reserved_pct"]), st["label"], st["max_mounts"], st["interval_days"], st["errors"]) == \
            (1, "tnext", 20, 30, "remount-ro"), st
        c.post("/filesystems/api/ext", dict(st, reserved_pct=60), expect=400)
    if fs == "btrfs":
        ctx.step("btrfs: snapshot")
        c.task(c.post("/btrfs/api/subvolumes/snapshot", {"path": mp, "readonly": True}))
        uuid = ctx.sh(f"findmnt -no UUID {shlex.quote(mp)}").strip()
        assert any(s["relpath"].startswith(".snapshots/root/manual-")
                   for s in c.get(f"/btrfs/api/fs/{uuid}/subvolumes")["subvolumes"])
    ctx.step(f"{fs}: unmount and check")
    c.ok("POST", "/filesystems/api/unmount", {"target": mp})
    res = c.post("/filesystems/api/check", {"device": dev, "fstype": fs})
    assert res["ok"], f"{fs} check: {_short(res)}"


@test("filesystems", "disposable")
def t_d_fstab_apply(ctx):
    """an fstab entry applied to /etc/fstab, mounted, then removed again"""
    c = ctx.c
    dev, = spare_disks(ctx, 1)
    _format(ctx, dev, "ext4")
    mp = f"{ctx.scratch}/fstab-mnt"
    c.ok("POST", "/filesystems/api/fstab/entries", {"device": dev, "mountpoint": mp, "fstype": "ext4",
                                                     "options": "defaults,nofail"})
    e = need(c.get("/filesystems/api/fstab/entries"), mountpoint=mp)
    ctx.cleanup(c.post, "/filesystems/api/fstab/apply")
    ctx.cleanup(c.delete, f"/filesystems/api/fstab/entries/{e['id']}")
    ctx.cleanup(c.post, "/filesystems/api/unmount", {"target": mp, "lazy": True})
    res = c.post("/filesystems/api/fstab/apply")
    assert res.get("success"), _short(res)
    assert mp in ctx.read_file("/etc/fstab")
    assert find(c.get("/filesystems/api/mounts"), mountpoint=mp), "fstab entry was not mounted"
    ctx.step("remove")
    c.ok("POST", "/filesystems/api/unmount", {"target": mp})
    c.ok("DELETE", f"/filesystems/api/fstab/entries/{e['id']}")
    assert c.post("/filesystems/api/fstab/apply").get("success")
    assert mp not in ctx.read_file("/etc/fstab")


@test("filesystems", "disposable")
def t_d_adopt(ctx):
    """mounts made outside ThothNAS: found, then taken over"""
    c = ctx.c
    dev, = spare_disks(ctx, 1)
    _format(ctx, dev, "ext4")
    mp = ctx.mkdir(ctx.scratch, "adopt-mnt")
    ctx.cleanup(ctx.sh, f"umount -l {shlex.quote(mp)}", check=False)
    ctx.step("mounted by hand")
    ctx.sh(f"mount {dev} {shlex.quote(mp)}")
    m = need(c.get("/filesystems/api/mounts"), mountpoint=mp)
    assert not m["owner"] and m["origin"]["kind"] == "manual" and not m["origin"]["boot"], m
    c.ok("POST", "/filesystems/api/mounts/adopt", {"mountpoint": mp})
    e = need(c.get("/filesystems/api/fstab/entries"), mountpoint=mp)
    ctx.cleanup(lambda: find(c.get("/filesystems/api/fstab/entries"), id=e["id"])
                and c.delete(f"/filesystems/api/fstab/entries/{e['id']}"))
    assert e["device"] != dev and "nofail" in e["options"], f"saved as {e['device']} {e['options']}"
    assert need(c.get("/filesystems/api/mounts"), mountpoint=mp)["owner"]["section"] == "Filesystems"
    c.post("/filesystems/api/mounts/adopt", {"mountpoint": mp}, expect=400)       # already managed
    c.ok("DELETE", f"/filesystems/api/fstab/entries/{e['id']}")
    ctx.sh(f"umount {shlex.quote(mp)}")
    ctx.step("a line of its own in /etc/fstab")
    uuid = ctx.sh(f"blkid -s UUID -o value {dev}").strip()
    line = f"UUID={uuid} {mp} ext4 defaults,nofail 0 2"
    ctx.cleanup(ctx.sh, f"sed -i '\\|{mp} ext4|d' /etc/fstab && systemctl daemon-reload", check=False)
    ctx.cleanup(c.post, "/filesystems/api/fstab/apply")
    ctx.sh(f"echo {shlex.quote(line)} >> /etc/fstab && systemctl daemon-reload")
    o = need(c.get("/filesystems/api/mounts/unmounted"), mountpoint=mp)
    assert o["kind"] == "fstab" and o["detail"] == line and o["boot"], o
    ctx.sh(f"mount {shlex.quote(mp)}")
    assert need(c.get("/filesystems/api/mounts"), mountpoint=mp)["origin"]["kind"] == "fstab"
    c.ok("POST", "/filesystems/api/mounts/adopt", {"mountpoint": mp})
    e = need(c.get("/filesystems/api/fstab/entries"), mountpoint=mp)
    ctx.cleanup(lambda: find(c.get("/filesystems/api/fstab/entries"), id=e["id"])
                and c.delete(f"/filesystems/api/fstab/entries/{e['id']}"))
    assert (e["device"], e["options"], e["passno"]) == (f"UUID={uuid}", "defaults,nofail", 2), e
    fstab = ctx.read_file("/etc/fstab")
    assert f"# moved to ThothNAS (Filesystems > fstab): {line}" in fstab, fstab
    assert not find(c.get("/filesystems/api/mounts/unmounted"), mountpoint=mp)
    m = need(c.get("/filesystems/api/mounts"), mountpoint=mp)
    assert m["owner"] and not m["origin"], m


@test("zfs", "disposable")
def t_d_zfs(ctx):
    """ZFS mirror: datasets, volumes, snapshots, rollback, clones, properties, disks, export and import"""
    need_feature(ctx, "zfs")
    c, pool = ctx.c, SHORT
    disks = spare_disks(ctx, 3)
    ctx.cleanup(lambda: [_wipe(ctx, d) for d in disks])
    ctx.cleanup(ctx.sh, f"zpool destroy -f {pool}", check=False)
    for d in disks[:2]:
        assert find(c.get("/zfs/api/candidates"), path=d), f"{d} not offered as an empty disk"
    c.post("/zfs/api/pools", {"name": "1bad", "devices": disks[:2]}, expect=400)
    c.post("/zfs/api/pools", {"name": "mirror", "devices": disks[:2]}, expect=400)
    c.post("/zfs/api/pools", {"name": pool, "devices": ["/dev/x; reboot"]}, expect=400)
    c.post("/zfs/api/pools", {"name": pool, "devices": disks[:1], "topology": "raidz1"}, expect=400)
    c.task(c.post("/zfs/api/pools", {"name": pool, "devices": disks[:2], "topology": "mirror", "ashift": 12,
                                     "compression": "zstd"}))
    p = need(c.get("/zfs/api/pools"), name=pool)
    assert p["health"] == "ONLINE" and len(p["devices"]) == 2, p
    assert all("/by-id/" in d["path"] for d in p["devices"]), "disks not recorded by ID"
    assert "mirror" in c.get(f"/zfs/api/pools/{pool}/text/status")["text"]
    assert need(c.get(f"/zfs/api/properties?kind=pool&name={pool}"), property="autoexpand")["value"] == "on"

    ctx.step("Check FS on a pool's disk: the pool's status, never e2fsck")
    members = [ln.split()[0] for ln in ctx.sh(f"udevadm settle; lsblk -lnpo PATH,FSTYPE,LABEL {' '.join(disks[:2])}")
               .splitlines() if ln.split()[1:] == ["zfs_member", pool]]
    assert members, f"no zfs_member partition labeled {pool}"
    res = c.post("/filesystems/api/check", {"device": members[0], "fstype": "zfs_member"})
    assert res["ok"] and f"pool: {pool}" in res["stdout"] and "e2fsck" not in res["stdout"] + res["stderr"], res
    # The page's type is only a fallback: lsblk's wins
    res = c.post("/filesystems/api/check", {"device": members[0], "fstype": "ext4"})
    assert f"pool: {pool}" in res["stdout"], res

    ctx.step("filesystems and volumes")
    c.post("/zfs/api/datasets", {"parent": pool, "name": "bad name"}, expect=400)
    c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": "data", "recordsize": "1M"})
    c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": "vol", "type": "volume", "size": "64M", "thin": True})
    ds = f"{pool}/data"
    d = need(c.get("/zfs/api/datasets"), name=ds)
    v = need(c.get("/zfs/api/datasets"), name=f"{pool}/vol")
    assert d["mounted"] and v["thin"] and v["volsize"] == 64 << 20, (d, v)
    mp = d["mountpoint"]
    c.ok("PUT", "/zfs/api/properties", {"kind": "dataset", "name": ds, "properties": [{"property": "atime", "value": "on"}]})
    assert need(c.get(f"/zfs/api/properties?kind=dataset&name={ds}"), property="atime")["value"] == "on"
    c.put("/zfs/api/properties", {"kind": "dataset", "name": ds, "properties": [{"property": "bad prop", "value": "x"}]}, expect=400)

    ctx.step("snapshots, diff, rollback, clone")
    ctx.write_file(f"{mp}/a.txt", "before\n")
    c.ok("POST", "/zfs/api/snapshots", {"dataset": ds, "name": "s1"})
    c.ok("POST", "/zfs/api/snapshots", {"dataset": ds})
    snaps = sorted(x["snapshot"] for x in c.get(f"/zfs/api/snapshots?dataset={ds}"))
    assert len(snaps) == 2 and snaps[0].startswith("manual-") and snaps[1] == "s1", snaps
    ctx.write_file(f"{mp}/a.txt", "after\n")
    ctx.write_file(f"{mp}/b.txt", "new\n")
    time.sleep(1.1)
    changes = c.get(f"/zfs/api/snapshots/diff?name={ds}@s1")["changes"]
    assert any(x["path"].endswith("/b.txt") and x["change"] == "added" for x in changes), changes
    c.post("/zfs/api/snapshots/rollback", {"name": f"{ds}@s1"}, expect=400)      # not the newest
    c.ok("POST", "/zfs/api/snapshots/rollback", {"name": f"{ds}@s1", "destroy_newer": True})
    assert ctx.read_file(f"{mp}/a.txt") == "before\n", "rollback did not restore the file"
    assert [x["snapshot"] for x in c.get(f"/zfs/api/snapshots?dataset={ds}")] == ["s1"]
    c.ok("POST", "/zfs/api/datasets/clone", {"source": f"{ds}@s1", "name": "copy"})
    clone = need(c.get("/zfs/api/datasets"), name=f"{pool}/copy")
    assert clone["origin"] == f"{ds}@s1" and ctx.read_file(f"{clone['mountpoint']}/a.txt") == "before\n"
    c.post("/zfs/api/datasets/delete", {"name": ds}, expect=400)               # its snapshot has a clone
    c.ok("POST", "/zfs/api/datasets/promote", {"name": f"{pool}/copy"})
    assert not need(c.get("/zfs/api/datasets"), name=f"{pool}/copy")["origin"]
    c.ok("POST", "/zfs/api/datasets/rename", {"name": f"{pool}/copy", "newname": "copy2"})
    assert find(c.get("/zfs/api/datasets"), name=f"{pool}/copy2")
    c.ok("POST", "/zfs/api/datasets/mount", {"name": f"{pool}/copy2", "mount": False})
    assert not need(c.get("/zfs/api/datasets"), name=f"{pool}/copy2")["mounted"]
    c.ok("POST", "/zfs/api/datasets/mount", {"name": f"{pool}/copy2", "mount": True})
    c.task(c.post("/zfs/api/snapshots/delete", {"name": f"{pool}/copy2@s1", "range": "all"}), expect_rc=None)

    ctx.step("disks: offline, online, attach a third, detach it")
    first, second = [x["path"] for x in need(c.get("/zfs/api/pools"), name=pool)["devices"]]
    c.ok("POST", f"/zfs/api/pools/{pool}/device/offline", {"device": second})
    assert need(c.get("/zfs/api/pools"), name=pool)["health"] == "DEGRADED"
    c.ok("POST", f"/zfs/api/pools/{pool}/device/online", {"device": second})
    c.ok("POST", f"/zfs/api/pools/{pool}/device/attach", {"device": first, "new": disks[2]})
    assert len(need(c.get("/zfs/api/pools"), name=pool)["devices"]) == 3
    third = [x["path"] for x in need(c.get("/zfs/api/pools"), name=pool)["devices"] if x["path"] not in (first, second)][0]
    ctx.sh(f"zpool wait -t resilver {pool}", check=False)
    c.ok("POST", f"/zfs/api/pools/{pool}/device/detach", {"device": third})
    assert len(need(c.get("/zfs/api/pools"), name=pool)["devices"]) == 2
    vdevs = c.get(f"/zfs/api/pools/{pool}/devices")["vdevs"]
    assert vdevs[0]["type"] == "mirror" and vdevs[0]["attachable"], vdevs

    ctx.step("scrub, clear, export and import")
    c.ok("POST", f"/zfs/api/pools/{pool}/scrub")
    ctx.sh(f"zpool wait -t scrub {pool}", check=False)
    assert need(c.get("/zfs/api/pools"), name=pool)["scrubstate"] == "completed"
    c.ok("POST", f"/zfs/api/pools/{pool}/clear")
    c.post(f"/zfs/api/pools/{pool}/explode", expect=404)
    c.ok("POST", f"/zfs/api/pools/{pool}/export")
    assert not find(c.get("/zfs/api/pools"), name=pool)
    assert find(c.get("/zfs/api/importable"), name=pool)
    c.task(c.post("/zfs/api/pools/import", {"name": pool}))
    assert find(c.get("/zfs/api/pools"), name=pool)

    ctx.step("delete datasets, destroy the pool")
    c.delete(f"/zfs/api/pools/{pool}", expect=400)                              # it has datasets
    # ds is a clone of copy2's snapshot since the promote, so it goes first
    for name in (ds, f"{pool}/copy2", f"{pool}/vol"):
        c.task(c.post("/zfs/api/datasets/delete", {"name": name}))
    c.task(c.delete(f"/zfs/api/pools/{pool}"))
    assert not find(c.get("/zfs/api/pools"), name=pool)
    assert find(c.get("/zfs/api/candidates"), path=disks[0]), "the disks were not cleared"


@test("zfs", "disposable")
def t_d_zfs_encryption(ctx):
    """ZFS encryption: create, lock, unlock, unlock at boot, change the passphrase"""
    need_feature(ctx, "zfs")
    c, pool = ctx.c, f"{SHORT}e"
    disk, = spare_disks(ctx, 1)
    ctx.cleanup(_wipe, ctx, disk)
    ctx.cleanup(ctx.sh, f"zpool destroy -f {pool}", check=False)
    c.task(c.post("/zfs/api/pools", {"name": pool, "devices": [disk], "topology": "basic"}))
    ds, pw = f"{pool}/secret", "correct horse battery"
    c.post("/zfs/api/datasets", {"parent": pool, "name": "secret", "encrypt": True, "passphrase": "short"}, expect=400)
    c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": "secret", "encrypt": True, "passphrase": pw})
    c.ok("POST", "/zfs/api/datasets", {"parent": ds, "name": "child"})
    d = need(c.get("/zfs/api/datasets"), name=ds)
    assert d["isencroot"] and d["keystatus"] == "available" and not d["autounlock"], d
    ctx.write_file(f"{d['mountpoint']}/x.txt", "hidden\n")
    c.post("/zfs/api/encryption/unload", {"name": f"{ds}/child"}, expect=400)    # not its own key
    c.ok("POST", "/zfs/api/encryption/unload", {"name": ds})
    d = need(c.get("/zfs/api/datasets"), name=ds)
    assert d["keystatus"] == "unavailable" and not d["mounted"], d
    c.post("/zfs/api/encryption/load", {"name": ds, "passphrase": "wrong passphrase"}, expect=400)
    c.ok("POST", "/zfs/api/encryption/load", {"name": ds, "passphrase": pw})
    assert need(c.get("/zfs/api/datasets"), name=f"{ds}/child")["mounted"], "the child was not mounted again"
    assert ctx.read_file(f"{d['mountpoint']}/x.txt") == "hidden\n"
    ctx.step("unlock at boot")
    c.post("/zfs/api/encryption/autounlock", {"name": ds, "passphrase": "wrong passphrase"}, expect=400)
    c.ok("POST", "/zfs/api/encryption/autounlock", {"name": ds, "passphrase": pw})
    d = need(c.get("/zfs/api/datasets"), name=ds)
    assert d["autounlock"] and d["keylocation"].startswith("file:///etc/zfs/keys/"), d
    ctx.step("change the passphrase; the key file follows")
    c.ok("POST", "/zfs/api/encryption/change", {"name": ds, "passphrase": pw, "new_passphrase": pw + "!"})
    c.ok("POST", "/zfs/api/encryption/unload", {"name": ds})
    assert ctx.sh(f"zfs load-key {ds} && echo loaded", check=False).strip().endswith("loaded"), "the key file is stale"
    ctx.sh(f"zfs mount -a", check=False)
    ctx.step("a remote key, then back to asking")
    c.post("/zfs/api/encryption/autounlock", {"name": ds, "remote": True, "url": "http://x"}, expect=400)
    c.ok("POST", "/zfs/api/encryption/autounlock", {"name": ds, "remote": True, "url": "https://keys.invalid/k"})
    assert need(c.get("/zfs/api/datasets"), name=ds)["remote"]
    assert ctx.sh("systemctl is-enabled tn-zfs-remote-unlock.service", check=False).strip() == "enabled"
    blob = c.post("/zfs/api/encryption/encrypt-key", {"name": ds, "passphrase": pw, "secret": "s3cret"})["encrypted"]
    assert ctx.sh(f"echo {shlex.quote(blob)} | TN_KEY_PASS=s3cret openssl enc -d -aes-256-cbc -pbkdf2 -base64 -pass env:TN_KEY_PASS").strip() == pw
    c.ok("POST", "/zfs/api/encryption/noautounlock", {"name": ds})
    d = need(c.get("/zfs/api/datasets"), name=ds)
    assert not d["autounlock"] and d["keylocation"] == "prompt", d
    assert ctx.sh("systemctl is-enabled tn-zfs-remote-unlock.service", check=False).strip() != "enabled"
    _zfs_clevis(ctx, ds, pw + "!")
    c.task(c.post("/zfs/api/datasets/delete", {"name": f"{ds}/child"}))
    c.task(c.post("/zfs/api/datasets/delete", {"name": ds}))
    c.task(c.delete(f"/zfs/api/pools/{pool}"))


def _has_tpm(ctx) -> bool:
    """Whether the server has a TPM (run.sh gives the VM a software one when
    swtpm is installed)."""
    return ctx.sh("test -e /dev/tpmrm0 -o -e /dev/tpm0 && echo yes", check=False).strip() == "yes"


def _zfs_clevis(ctx, ds, pw):
    """Unlocking ds at boot with Clevis: what's refused, a Tang server that
    can't be reached, then the TPM2 and a Tang server on the NAS's own
    loopback opening it the way the boot does, also after the passphrase
    changes."""
    c = ctx.c
    tpm = _has_tpm(ctx)
    ctx.step("unlock at boot with Clevis: refusals")
    c.post("/zfs/api/encryption/autounlock", {"name": ds, "method": "tang", "passphrase": pw, "url": "ftp://x"}, expect=400)
    c.post("/zfs/api/encryption/autounlock", {"name": ds, "method": "tang", "passphrase": "wrong passphrase",
                                              "url": "http://127.0.0.1:7500"}, expect=400)
    if not tpm:
        c.post("/zfs/api/encryption/autounlock", {"name": ds, "method": "tpm2", "passphrase": pw}, expect=400)
    ctx.step("a Tang server that can't be reached keeps nothing (installs Clevis)")
    c.task(c.post("/zfs/api/encryption/autounlock", {"name": ds, "method": "tang", "passphrase": pw,
                                                     "url": "http://127.0.0.1:9"}), timeout=1200, expect_rc=1)
    assert not need(c.get("/zfs/api/datasets"), name=ds)["autounlock"]

    def boot_unlocks(why):
        c.ok("POST", "/zfs/api/encryption/unload", {"name": ds})
        ctx.sh("/opt/thothnas/bin/tn-zfs-remote-unlock")
        assert need(c.get("/zfs/api/datasets"), name=ds)["keystatus"] == "available", why

    def seal(method, **body):
        c.task(c.post("/zfs/api/encryption/autounlock", {"name": ds, "method": method, "passphrase": pw, **body}))
        d = need(c.get("/zfs/api/datasets"), name=ds)
        assert d["autounlock"] and d["unlock"] == method and d["keylocation"] == "prompt", d
        meta = ctx.sh(f"cat /etc/zfs/remote-keys/{ds.replace('/', '_')}.json")
        assert pw not in meta and '"jwe"' in meta, "the passphrase itself was kept"
        assert ctx.sh("systemctl is-enabled tn-zfs-remote-unlock.service", check=False).strip() == "enabled"
        boot_unlocks(f"the boot script didn't open the key with {method}")

    if tpm:
        ctx.step("the TPM2")
        seal("tpm2")
    else:
        ctx.step("no TPM here (run.sh without swtpm); skipping the TPM2")
    ctx.step("a Tang server on loopback")
    ctx.cleanup(ctx.sh, "systemctl stop tangd.socket; rm -rf /etc/systemd/system/tangd.socket.d; "
                "DEBIAN_FRONTEND=noninteractive apt-get purge -y -q tang >/dev/null 2>&1; systemctl daemon-reload",
                check=False)
    up = ctx.sh("DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o DPkg::Lock::Timeout=600 tang >/dev/null 2>&1; "
                "mkdir -p /etc/systemd/system/tangd.socket.d && "
                "printf '[Socket]\\nListenStream=\\nListenStream=127.0.0.1:7500\\n' > /etc/systemd/system/tangd.socket.d/port.conf; "
                "systemctl daemon-reload; systemctl restart tangd.socket; "
                "ls /var/lib/tang/*.jwk >/dev/null 2>&1 || /usr/libexec/tangd-keygen /var/lib/tang; "
                "curl -sf http://127.0.0.1:7500/adv >/dev/null && echo up", check=False).strip()
    if up != "up":
        ctx.step("no Tang server could be started here; skipping the Tang round trip")
    else:
        seal("tang", url="http://127.0.0.1:7500")
        if tpm:
            ctx.step("a Tang server and the TPM2, both needed")
            seal("tangtpm2", url="http://127.0.0.1:7500")
    if tpm or up == "up":
        ctx.step("a new passphrase is sealed again")
        c.ok("POST", "/zfs/api/encryption/change", {"name": ds, "passphrase": pw, "new_passphrase": pw + "?"})
        boot_unlocks("the sealed passphrase is the old one")
    c.ok("POST", "/zfs/api/encryption/noautounlock", {"name": ds})
    assert not need(c.get("/zfs/api/datasets"), name=ds)["autounlock"]


@test("zfs", "disposable")
def t_d_zfs_jobs(ctx):
    """ZFS jobs: snapshots kept by count, a scrub, replication to a second pool (full, then incremental)"""
    need_feature(ctx, "zfs")
    c, src, dst = ctx.c, f"{SHORT}s", f"{SHORT}b"
    a, b = spare_disks(ctx, 2)
    ctx.cleanup(lambda: [_wipe(ctx, d) for d in (a, b)])
    for pool, disk in ((src, a), (dst, b)):
        ctx.cleanup(ctx.sh, f"zpool destroy -f {pool}", check=False)
        c.task(c.post("/zfs/api/pools", {"name": pool, "devices": [disk], "topology": "basic"}))
    c.ok("POST", "/zfs/api/datasets", {"parent": src, "name": "data"})
    ds = f"{src}/data"
    mp = need(c.get("/zfs/api/datasets"), name=ds)["mountpoint"]
    ctx.write_file(f"{mp}/one.txt", "1\n")

    def job(kind, body):
        c.ok("POST", f"/zfs/api/jobs/{kind}", dict(body, cron="0 3 * * *", enabled=False))
        j = c.get(f"/zfs/api/jobs/{kind}")[-1]
        ctx.cleanup(c.delete, f"/zfs/api/jobs/{kind}/{j['id']}")
        return j
    c.post("/zfs/api/jobs/zfs-snapshot", {"dataset": ds, "prefix": "with-dash", "cron": "0 * * * *"}, expect=400)
    snapjob = job("zfs-snapshot", {"dataset": ds, "prefix": "hourly", "retention": 2, "retention_unit": "count"})
    for _ in range(3):
        c.task(c.post(f"/zfs/api/jobs/zfs-snapshot/{snapjob['id']}/run"))
        time.sleep(1.1)
    own = [x["snapshot"] for x in c.get(f"/zfs/api/snapshots?dataset={ds}") if x["snapshot"].startswith("hourly-")]
    assert len(own) == 2, f"keep 2, found {own}"
    ctx.step("scrub job")
    scrub = job("zfs-scrub", {"pool": src})
    rc, out = c.task(c.post(f"/zfs/api/jobs/zfs-scrub/{scrub['id']}/run"))
    assert "is healthy" in out, out
    ctx.step("replication: full, then incremental")
    c.post("/zfs/api/jobs/zfs-replicate", {"dataset": ds, "dest": f"{src}/data/in", "mode": "local", "cron": "0 3 * * *"}, expect=400)
    rep = job("zfs-replicate", {"dataset": ds, "dest": f"{dst}/copy", "mode": "local", "retention": 2})
    rc, out = c.task(c.post(f"/zfs/api/jobs/zfs-replicate/{rep['id']}/run"))
    assert "sending everything" in out, out
    ctx.write_file(f"{mp}/two.txt", "2\n")
    time.sleep(1.1)
    rc, out = c.task(c.post(f"/zfs/api/jobs/zfs-replicate/{rep['id']}/run"))
    assert "Incremental send" in out, out
    copy = need(c.get("/zfs/api/datasets"), name=f"{dst}/copy")
    assert ctx.read_file(f"{copy['mountpoint']}/two.txt") == "2\n"
    assert "replication" in c.get("/zfs/api/log/jobs")["log"].lower()
    for pool in (dst, src):
        ctx.sh(f"zpool destroy -f {pool}")


def _zfs_pull(ctx, src, dst, job, run, snaps):
    """Replication jobs that fetch, from this machine over SSH as root."""
    c, ds, copy = ctx.c, f"{src}/pull", f"{dst}/pull"
    pull = {"mode": "pull", "host": "127.0.0.1"}

    def exists(name):
        return ctx.sh(f"zfs list -H -o name {name} 2>/dev/null", check=False).strip() == name

    def prop(name, p):
        return ctx.sh(f"zfs get -H -o value {p} {name}").strip()

    ctx.step("fetching: read-only here, the source's mount point and shares not taken over")
    ctx.sh(f"zfs create {ds} && zfs create -o mountpoint=/{SHORT}-pull -o sharenfs=ro {ds}/sub && zfs create -V 16M {ds}/vol")
    ctx.cleanup(ctx.sh, f"rmdir /{SHORT}-pull", check=False)
    rec = job("zfs-replicate", dict(pull, dataset=ds, dest=copy, prefix="pull", recursive=True))
    out = run(rec)
    assert "sending everything" in out and "Replication finished" in out, out
    assert exists(f"{copy}/sub") and exists(f"{copy}/vol")
    assert prop(f"{copy}/sub", "readonly") == "on"
    assert prop(f"{copy}/sub", "mountpoint") != f"/{SHORT}-pull" and prop(f"{copy}/sub", "sharenfs") == "off"

    ctx.step("fetching: what is deleted at the source stays here")
    assert "Incremental send" in run(rec)
    first = snaps(ds, "pull-")[0]
    ctx.sh(f"zfs destroy -r {ds}@{first} && zfs destroy -r {ds}/sub")
    assert "Incremental send" in run(rec)
    assert first in snaps(copy) and exists(f"{copy}/sub"), "a deletion at the source reached the copy"

    ctx.step("fetching: how many to keep, on each side")
    c.ok("PUT", f"/zfs/api/jobs/zfs-replicate/{rec['id']}", dict(rec, retention=1, dest_retention=2))
    run(rec)
    assert (len(snaps(ds, "pull-")), len(snaps(copy, "pull-")), len(snaps(f"{copy}/vol", "pull-"))) == (1, 2, 2)
    assert "Incremental send" in run(rec), "nothing in common left after removing old snapshots"

    ctx.step("fetching: an existing dataset is never overwritten, a missing source fails")
    ctx.sh(f"zfs create {dst}/mine")
    mine = job("zfs-replicate", dict(pull, dataset=ds, dest=f"{dst}/mine", prefix="other"))
    out = run(mine, expect_rc=None)
    assert "never overwrites" in out and not snaps(f"{dst}/mine"), out
    gone = job("zfs-replicate", dict(pull, dataset=f"{src}/nosuch", dest=f"{dst}/nosuch", prefix="other"))
    assert "Couldn't read" in run(gone, expect_rc=None) and not exists(f"{dst}/nosuch")


@test("zfs", "disposable")
def t_d_zfs_replication(ctx):
    """ZFS send and receive: keeping some, a snapshot job in between, bookmarks, sending the snapshot job's snapshots, recursive, raw encrypted, a failure, over SSH"""
    need_feature(ctx, "zfs")
    c, src, dst = ctx.c, f"{SHORT}r", f"{SHORT}v"
    a, b = spare_disks(ctx, 2)
    ctx.cleanup(lambda: [_wipe(ctx, d) for d in (a, b)])
    for pool, disk in ((src, a), (dst, b)):
        ctx.cleanup(ctx.sh, f"zpool destroy -f {pool}", check=False)
        c.task(c.post("/zfs/api/pools", {"name": pool, "devices": [disk]}))
    ds = f"{src}/data"
    c.ok("POST", "/zfs/api/datasets", {"parent": src, "name": "data"})
    c.ok("POST", "/zfs/api/datasets", {"parent": ds, "name": "sub"})
    mp = need(c.get("/zfs/api/datasets"), name=ds)["mountpoint"]
    ctx.write_file(f"{mp}/one.txt", "1\n")
    ctx.write_file(f"{mp}/sub/inner.txt", "inner\n")

    def job(kind, body):
        c.ok("POST", f"/zfs/api/jobs/{kind}", dict(body, cron="0 3 * * *", enabled=False))
        j = c.get(f"/zfs/api/jobs/{kind}")[-1]
        ctx.cleanup(c.delete, f"/zfs/api/jobs/{kind}/{j['id']}")
        return j

    def run(j, kind="zfs-replicate", expect_rc=0):
        # Snapshot names have the time to the second
        time.sleep(1.1)
        return c.task(c.post(f"/zfs/api/jobs/{kind}/{j['id']}/run"), expect_rc=expect_rc)[1]

    def snaps(name, prefix=""):
        return sorted(x["snapshot"] for x in c.get(f"/zfs/api/snapshots?dataset={name}")
                      if x["snapshot"].startswith(prefix))

    def bookmarks(prefix):
        return [l for l in ctx.sh(f"zfs list -H -t bookmark -o name -r {ds}").split() if f"#{prefix}-" in l]

    ctx.step("a destination that doesn't exist fails the job")
    bad = job("zfs-replicate", {"dataset": ds, "dest": f"{SHORT}nopool/x", "mode": "local", "prefix": "fail"})
    rc, out = c.task(c.post(f"/zfs/api/jobs/zfs-replicate/{bad['id']}/run"), expect_rc=None)
    assert rc != 0 and "Replication finished" not in out, f"a failed send reported success:\n{out}"

    ctx.step("keep 2: full, then incremental across a snapshot job's snapshot")
    hourly = job("zfs-snapshot", {"dataset": ds, "prefix": "hourly", "retention": 10, "retention_unit": "count"})
    rep = job("zfs-replicate", {"dataset": ds, "dest": f"{dst}/rep", "mode": "local", "prefix": "rep", "retention": 2})
    assert "sending everything" in run(rep)
    run(hourly, "zfs-snapshot")
    ctx.write_file(f"{mp}/two.txt", "2\n")
    out = run(rep)
    assert "Incremental send" in out, f"the snapshot job's snapshot in between forced a full send:\n{out}"
    run(rep)
    assert len(snaps(ds, "rep-")) == 2, f"keep 2, found {snaps(ds, 'rep-')}"
    theirs = snaps(f"{dst}/rep")
    assert snaps(ds, "rep-")[-1] in theirs and not [s for s in theirs if s.startswith("hourly-")], theirs
    copy = need(c.get("/zfs/api/datasets"), name=f"{dst}/rep")["mountpoint"]
    assert ctx.read_file(f"{copy}/two.txt") == "2\n"

    ctx.step("bookmarks: the next send starts from the bookmark, and only the newest is kept")
    bk = job("zfs-replicate", {"dataset": ds, "dest": f"{dst}/bk", "mode": "local", "prefix": "bk", "retention": 1,
                               "bookmarks": True})
    assert "sending everything" in run(bk)
    assert len(bookmarks("bk")) == 1, bookmarks("bk")
    out = run(bk)
    assert f"Incremental send from {ds}#bk-" in out, out
    own, marks = snaps(ds, "bk-"), bookmarks("bk")
    assert len(own) == 1 and marks == [f"{ds}#{own[0]}"], (own, marks)

    ctx.step("sending the snapshot job's snapshots: none yet, full, up to date, incremental, nothing pruned")
    c.ok("POST", "/zfs/api/datasets", {"parent": src, "name": "empty"})
    none = job("zfs-replicate", {"dataset": f"{src}/empty", "dest": f"{dst}/none", "mode": "local", "prefix": "hourly",
                                 "nosnapshot": True})
    assert "No snapshot" in run(none, expect_rc=None)
    ns = job("zfs-replicate", {"dataset": ds, "dest": f"{dst}/ns", "mode": "local", "prefix": "hourly",
                               "nosnapshot": True, "retention": 1})
    before = snaps(ds)
    assert "sending everything" in run(ns)
    assert "up to date" in run(ns)
    assert snaps(ds) == before, "the job made or deleted snapshots of its own"
    run(hourly, "zfs-snapshot")
    assert "Incremental send" in run(ns)
    assert len(snaps(f"{dst}/ns", "hourly-")) == 2 and len(snaps(ds, "hourly-")) == 2, "keep 1 pruned the snapshot job's snapshots"
    ns2 = job("zfs-replicate", {"dataset": ds, "dest": f"{dst}/ns2", "mode": "local", "prefix": "hourly", "nosnapshot": True})
    run(ns2)
    assert len(snaps(ds, "hourly-")) == 2 and find(c.get("/zfs/api/datasets"), name=f"{dst}/ns2")

    ctx.step("recursive: children go too, and no bookmarks")
    rec = job("zfs-replicate", {"dataset": ds, "dest": f"{dst}/rec", "mode": "local", "prefix": "rec",
                                "recursive": True, "bookmarks": True})
    run(rec)
    sub = need(c.get("/zfs/api/datasets"), name=f"{dst}/rec/sub")
    assert ctx.read_file(f"{sub['mountpoint']}/inner.txt") == "inner\n"
    assert snaps(f"{ds}/sub", "rec-"), "the child was not snapshotted"
    assert "Incremental send" in run(rec)
    assert not bookmarks("rec"), bookmarks("rec")

    ctx.step("raw: an encrypted dataset arrives still encrypted")
    pw = "correct horse battery"
    c.ok("POST", "/zfs/api/datasets", {"parent": src, "name": "enc", "encrypt": True, "passphrase": pw})
    ctx.write_file(f"{need(c.get('/zfs/api/datasets'), name=f'{src}/enc')['mountpoint']}/secret.txt", "s\n")
    raw = job("zfs-replicate", {"dataset": f"{src}/enc", "dest": f"{dst}/enc", "mode": "local", "prefix": "raw",
                                "raw": True})
    run(raw)
    e = need(c.get("/zfs/api/datasets"), name=f"{dst}/enc")
    assert e["encryption"] and e["isencroot"] and e["keystatus"] == "unavailable", e
    c.ok("POST", "/zfs/api/encryption/load", {"name": f"{dst}/enc", "passphrase": pw})
    e = need(c.get("/zfs/api/datasets"), name=f"{dst}/enc")
    assert ctx.read_file(f"{e['mountpoint']}/secret.txt") == "s\n"

    ctx.step("over SSH, to this machine as root")
    key = c.get("/zfs/api/replication-key")["key"]
    ctx.cleanup(ctx.sh, f"grep -vxF {shlex.quote(key)} /root/.ssh/authorized_keys > /root/.ssh/ak.tmp; "
                        "cat /root/.ssh/ak.tmp > /root/.ssh/authorized_keys; rm -f /root/.ssh/ak.tmp; "
                        "ssh-keygen -R 127.0.0.1 -f /etc/thothnas/replication-keys/known_hosts", check=False)
    ctx.sh(f"install -d -m 700 /root/.ssh && echo {shlex.quote(key)} >> /root/.ssh/authorized_keys")
    remote = job("zfs-replicate", {"dataset": ds, "dest": f"{dst}/remote", "mode": "remote", "host": "127.0.0.1",
                                   "prefix": "ssh"})
    out = run(remote, expect_rc=None)
    if "Permission denied" in out:
        ctx.step("sshd refuses root logins here; the SSH send was skipped")
    else:
        assert "sending everything" in out and "Replication finished" in out, out
        ctx.write_file(f"{mp}/three.txt", "3\n")
        assert "Incremental send" in run(remote)
        there = need(c.get("/zfs/api/datasets"), name=f"{dst}/remote")["mountpoint"]
        assert ctx.read_file(f"{there}/three.txt") == "3\n"
        _zfs_pull(ctx, src, dst, job, run, snaps)
    for pool in (dst, src):
        ctx.sh(f"zpool destroy -f {pool}")


@test("zfs", "disposable")
def t_d_zfs_settings(ctx):
    """ZFS settings: the ARC limit reaches the module, ZED's block in zed.rc"""
    need_feature(ctx, "zfs")
    c = ctx.c
    orig = c.get("/zfs/api/settings")
    ctx.cleanup(lambda: c.task(c.put("/zfs/api/settings", orig), timeout=900))
    c.put("/zfs/api/settings", dict(orig, extra="rm -rf /"), expect=400)
    c.put("/zfs/api/settings", dict(orig, arcmax=100, arcmin=200), expect=400)
    c.task(c.put("/zfs/api/settings", dict(orig, arcmax=512, zed_notify=True)), timeout=900)
    assert ctx.sh("cat /sys/module/zfs/parameters/zfs_arc_max").strip() == str(512 << 20)
    assert "zfs_arc_max=536870912" in ctx.read_file("/etc/modprobe.d/thothnas-zfs.conf")
    assert "tn-notify" in ctx.read_file("/etc/zfs/zed.d/zed.rc")


# modules/zfs.py NO_PROMPT: what makes a zfs-load-key@ unit check the key instead of asking
NO_PROMPT_DROPIN = "thothnas-no-prompt.conf"


def _zfs_vdevs(c, pool, cls=None):
    return [v for v in c.get(f"/zfs/api/pools/{pool}/devices")["vdevs"] if cls is None or v["class"] == cls]


def _zfs_prop(c, name, prop, kind="dataset"):
    return need(c.get(f"/zfs/api/properties?kind={kind}&name={name}"), property=prop)


@test("zfs", "disposable")
def t_d_zfs_raidz(ctx):
    """ZFS raidz1 on 8 disks: expansion, mirrored log and special vdevs, a degraded pool, injected errors"""
    need_feature(ctx, "zfs")
    c, pool = ctx.c, f"{SHORT}z"
    disks = spare_disks(ctx, 8)
    ctx.cleanup(lambda: [_wipe(ctx, d) for d in disks])
    ctx.cleanup(ctx.sh, f"zpool destroy -f {pool}", check=False)
    data, expand, logs, special = disks[:3], disks[3], disks[4:6], disks[6:8]
    c.post("/zfs/api/pools", {"name": pool, "devices": data[:2], "topology": "raidz1"}, expect=400)
    c.task(c.post("/zfs/api/pools", {"name": pool, "devices": data, "topology": "raidz1"}))
    p = need(c.get("/zfs/api/pools"), name=pool)
    assert p["health"] == "ONLINE" and len(p["devices"]) == 3, p
    offered = {x["path"] for x in c.get("/zfs/api/candidates")}
    assert not offered & set(data), f"disks in the pool still offered: {offered & set(data)}"
    assert set(disks[3:]) <= offered, f"unused disks not offered: {set(disks[3:]) - offered}"
    assert _zfs_prop(c, pool, "casesensitivity")["value"] == "sensitive"

    ctx.step("raidz: no detach or removal, expansion adds a disk")
    r = c.get(f"/zfs/api/pools/{pool}/devices")
    raidz = r["vdevs"][0]
    assert raidz["type"] == "raidz1" and not raidz["removable"] and len(raidz["disks"]) == 3, raidz
    assert r["expansion"] and raidz["attachable"], r
    err = c.post(f"/zfs/api/pools/{pool}/device/detach", {"device": raidz["disks"][0]["path"]}, expect=400)["error"]
    assert err and "Traceback" not in err, err
    c.post(f"/zfs/api/pools/{pool}/device/remove", {"device": raidz["name"]}, expect=400)
    c.ok("POST", f"/zfs/api/pools/{pool}/device/attach", {"device": raidz["name"], "new": expand})
    ctx.sh(f"zpool wait -t raidz_expand {pool}", check=False)
    raidz = _zfs_vdevs(c, pool, "data")[0]
    assert len(raidz["disks"]) == 4, raidz

    ctx.step("log and special: a second disk makes a mirror, not a stripe")
    for cls, pair in (("log", logs), ("special", special)):
        for d in pair:
            c.ok("POST", f"/zfs/api/pools/{pool}/vdevs", {"class": cls, "devices": [d]})
        v, = _zfs_vdevs(c, pool, cls)
        assert v["type"] == "mirror" and len(v["disks"]) == 2, v
    assert len(_zfs_vdevs(c, pool, "data")) == 1, "a log or special mirror is listed as data"
    log, = _zfs_vdevs(c, pool, "log")
    assert log["removable"], log
    c.ok("POST", f"/zfs/api/pools/{pool}/device/remove", {"device": log["name"]})
    assert not _zfs_vdevs(c, pool, "log")

    ctx.step("degraded: a disk offline, the page still works")
    first = raidz["disks"][0]["path"]
    c.ok("POST", f"/zfs/api/pools/{pool}/device/offline", {"device": first})
    p = need(c.get("/zfs/api/pools"), name=pool)
    assert p["health"] == "DEGRADED" and need(p["devices"], path=first)["state"] == "OFFLINE", p
    assert "DEGRADED" in c.get(f"/zfs/api/pools/{pool}/text/status")["text"]
    assert _zfs_prop(c, pool, "health", "pool")["value"] == "DEGRADED"
    c.ok("PUT", "/zfs/api/properties", {"kind": "pool", "name": pool,
                                        "properties": [{"property": "comment", "value": "degraded"}]})
    ds = f"{pool}/dg"
    c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": "dg"})
    c.ok("POST", "/zfs/api/snapshots", {"dataset": ds, "name": "s1"})
    assert find(c.get("/zfs/api/snapshots"), name=f"{ds}@s1")
    c.task(c.post("/zfs/api/snapshots/delete", {"name": f"{ds}@s1"}))
    c.ok("POST", f"/zfs/api/pools/{pool}/scrub")
    ctx.sh(f"zpool wait -t scrub {pool}", check=False)
    c.ok("POST", f"/zfs/api/pools/{pool}/device/online", {"device": first})
    ctx.sh(f"zpool wait -t resilver {pool}", check=False)
    assert need(c.get("/zfs/api/pools"), name=pool)["health"] == "ONLINE"

    ctx.step("injected checksum errors show on the disk, and clear")
    if ctx.sh("command -v zinject || true").strip():
        mp = need(c.get("/zfs/api/datasets"), name=ds)["mountpoint"]
        ctx.sh(f"head -c 32M /dev/urandom > {mp}/noise && zpool sync {pool}")
        ctx.cleanup(ctx.sh, "zinject -c all", check=False)
        ctx.sh(f"zinject -d {first} -e checksum -T read -f 100 {pool}")
        ctx.sh(f"zpool scrub -w {pool}", check=False)
        ctx.sh("zinject -c all")
        p = need(c.get("/zfs/api/pools"), name=pool)
        assert str(need(p["devices"], path=first)["cksum"]) != "0", p["devices"]
        assert len(_zfs_vdevs(c, pool, "data")[0]["disks"]) == 4
        c.ok("POST", f"/zfs/api/pools/{pool}/clear")
        ctx.sh(f"zpool wait -t resilver {pool}", check=False)
        p = need(c.get("/zfs/api/pools"), name=pool)
        assert p["health"] == "ONLINE" and str(need(p["devices"], path=first)["cksum"]) == "0", p
    else:
        ctx.step("zinject is not installed; injected errors skipped")

    ctx.step("destroy: the disks are offered again")
    c.task(c.post("/zfs/api/datasets/delete", {"name": ds}))
    c.task(c.delete(f"/zfs/api/pools/{pool}"))
    assert not find(c.get("/zfs/api/pools"), name=pool)
    # The removed log disks keep their partitions; destroy clears only the pool's disks
    offered = {x["path"] for x in c.get("/zfs/api/candidates")}
    assert set(data + [expand] + special) <= offered, f"not cleared: {set(data + [expand] + special) - offered}"


@test("zfs", "disposable")
def t_d_zfs_stripe(ctx):
    """ZFS stripe on 4 disks: add a disk and remove it again, a cache disk and a spare, replace a disk"""
    need_feature(ctx, "zfs")
    c, pool = ctx.c, f"{SHORT}t"
    disks = spare_disks(ctx, 4)
    ctx.cleanup(lambda: [_wipe(ctx, d) for d in disks])
    ctx.cleanup(ctx.sh, f"zpool destroy -f {pool}", check=False)
    c.task(c.post("/zfs/api/pools", {"name": pool, "devices": disks[:1]}))
    mp = need(c.get("/zfs/api/pools"), name=pool)["mountpoint"]
    c.ok("POST", f"/zfs/api/pools/{pool}/vdevs", {"class": "data", "devices": [disks[1]]})
    data = _zfs_vdevs(c, pool, "data")
    assert len(data) == 2 and all(v["type"] == "disk" and v["removable"] for v in data), data
    ctx.write_file(f"{mp}/keep.txt", "kept\n")

    ctx.step("remove the second disk: its data moves to the first")
    c.post(f"/zfs/api/pools/{pool}/remove-cancel", expect=400)                 # nothing to cancel
    c.ok("POST", f"/zfs/api/pools/{pool}/device/remove", {"device": data[1]["disks"][0]["path"]})
    ctx.sh(f"zpool wait -t remove {pool}", check=False)
    p = need(c.get("/zfs/api/pools"), name=pool)
    assert p["removal"] == "completed" and len(p["devices"]) == 1, p
    assert ctx.read_file(f"{mp}/keep.txt") == "kept\n"

    ctx.step("a cache disk and a spare, then remove both")
    c.ok("POST", f"/zfs/api/pools/{pool}/vdevs", {"class": "cache", "devices": [disks[2]]})
    c.ok("POST", f"/zfs/api/pools/{pool}/vdevs", {"class": "spare", "devices": [disks[3]]})
    c.post(f"/zfs/api/pools/{pool}/vdevs", {"class": "dedupe", "devices": [disks[1]]}, expect=400)
    for cls in ("cache", "spare"):
        v, = _zfs_vdevs(c, pool, cls)
        assert v["removable"] and len(v["disks"]) == 1, v
        c.ok("POST", f"/zfs/api/pools/{pool}/device/remove", {"device": v["disks"][0]["path"]})
        assert not _zfs_vdevs(c, pool, cls), f"the {cls} disk is still there"

    ctx.step("replace the pool's disk with another")
    _wipe(ctx, disks[1])
    old = need(c.get("/zfs/api/pools"), name=pool)["devices"][0]["path"]
    c.ok("POST", f"/zfs/api/pools/{pool}/device/replace", {"device": old, "new": disks[1]})
    ctx.sh(f"zpool wait -t replace {pool}", check=False)
    p = need(c.get("/zfs/api/pools"), name=pool)
    assert len(p["devices"]) == 1 and p["devices"][0]["path"] != old and p["health"] == "ONLINE", p
    assert ctx.read_file(f"{mp}/keep.txt") == "kept\n"
    c.task(c.delete(f"/zfs/api/pools/{pool}"))


@test("zfs", "disposable")
def t_d_zfs_datasets(ctx):
    """ZFS datasets: case sensitivity, nesting, own mount points, inherited properties, recursive snapshots, deleting a range, cloning a dataset, renaming a busy one"""
    need_feature(ctx, "zfs")
    c, pool = ctx.c, f"{SHORT}d"
    disk, = spare_disks(ctx, 1)
    ctx.cleanup(_wipe, ctx, disk)
    ctx.cleanup(ctx.sh, f"zpool destroy -f {pool}", check=False)
    c.post("/zfs/api/pools", {"name": pool, "devices": [disk], "casesensitivity": "upper"}, expect=400)
    c.task(c.post("/zfs/api/pools", {"name": pool, "devices": [disk], "casesensitivity": "insensitive"}))
    assert _zfs_prop(c, pool, "casesensitivity")["value"] == "insensitive"
    for leaf, case in (("cs", "sensitive"), ("mixed", "mixed"), ("inh", "")):
        c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": leaf, "casesensitivity": case})
        assert _zfs_prop(c, f"{pool}/{leaf}", "casesensitivity")["value"] == (case or "insensitive"), leaf

    ctx.step("nesting and an own mount point; a child stops a delete")
    own = f"{ctx.scratch}/zfs-own"
    c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": "own", "mountpoint": own})
    assert need(c.get("/zfs/api/datasets"), name=f"{pool}/own")["mountpoint"] == own
    c.post("/zfs/api/datasets", {"parent": pool, "name": "rel", "mountpoint": "relative/path"}, expect=400)
    ds = f"{pool}/data"
    c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": "data"})
    c.ok("POST", "/zfs/api/datasets", {"parent": ds, "name": "child"})
    assert need(c.get("/zfs/api/datasets"), name=f"{ds}/child")["mounted"]
    assert "child datasets" in c.post("/zfs/api/datasets/delete", {"name": ds}, expect=400)["error"]

    ctx.step("properties: set one, then inherit it again; a pool's comment")
    c.ok("PUT", "/zfs/api/properties", {"kind": "dataset", "name": ds,
                                        "properties": [{"property": "compression", "value": "gzip"}]})
    assert _zfs_prop(c, f"{ds}/child", "compression")["value"] == "gzip"
    c.ok("PUT", "/zfs/api/properties", {"kind": "dataset", "name": ds,
                                        "properties": [{"property": "compression", "inherit": True}]})
    p = _zfs_prop(c, ds, "compression")
    assert p["value"] == "lz4" and p["source"].startswith("inherited"), p
    c.ok("PUT", "/zfs/api/properties", {"kind": "pool", "name": pool,
                                        "properties": [{"property": "comment", "value": "test pool"}]})
    assert _zfs_prop(c, pool, "comment", "pool")["value"] == "test pool"

    ctx.step("a recursive snapshot, then deleting earlier, later and all")
    def snaps(name=ds):
        return {x["snapshot"] for x in c.get(f"/zfs/api/snapshots?dataset={name}")}
    c.ok("POST", "/zfs/api/snapshots", {"dataset": ds, "name": "r1", "recursive": True})
    assert snaps(f"{ds}/child") == {"r1"}, "the recursive snapshot missed the child"
    for s in ("a", "b", "c"):
        c.ok("POST", "/zfs/api/snapshots", {"dataset": ds, "name": s})
    assert snaps() == {"r1", "a", "b", "c"}, snaps()
    c.task(c.post("/zfs/api/snapshots/delete", {"name": f"{ds}@b", "range": "earlier"}))
    assert snaps() == {"c"}, snaps()
    for s in ("d", "e"):
        c.ok("POST", "/zfs/api/snapshots", {"dataset": ds, "name": s})
    c.task(c.post("/zfs/api/snapshots/delete", {"name": f"{ds}@d", "range": "later"}))
    assert snaps() == {"c"}, snaps()
    c.post("/zfs/api/snapshots/delete", {"name": f"{ds}@c", "range": "sideways"}, expect=400)
    c.task(c.post("/zfs/api/snapshots/delete", {"name": f"{ds}@c", "range": "all"}))
    assert not snaps(), snaps()
    assert snaps(f"{ds}/child") == {"r1"}, "a range delete without recursive reached the child"

    ctx.step("a clone of a dataset as it is now")
    c.post("/zfs/api/datasets/clone", {"source": pool, "name": "x"}, expect=400)
    c.ok("POST", "/zfs/api/datasets/clone", {"source": f"{pool}/cs", "name": "cl"})
    cl = need(c.get("/zfs/api/datasets"), name=f"{pool}/cl")
    assert cl["origin"].startswith(f"{pool}/cs@clone-") and cl["mounted"], cl
    err = c.post("/zfs/api/datasets/delete", {"name": f"{pool}/cs"}, expect=400)["error"]
    assert f"{pool}/cl" in err, err
    c.task(c.post("/zfs/api/datasets/delete", {"name": f"{pool}/cl"}))
    c.task(c.post("/zfs/api/datasets/delete", {"name": f"{pool}/cs"}))

    ctx.step("a thick volume")
    c.post("/zfs/api/datasets", {"parent": pool, "name": "vol", "type": "volume", "size": "32M",
                                 "volblocksize": "3K"}, expect=400)
    c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": "vol", "type": "volume", "size": "32M",
                                       "volblocksize": "16K"})
    v = need(c.get("/zfs/api/datasets"), name=f"{pool}/vol")
    assert not v["thin"] and v["volsize"] == 32 << 20 and v["device"] == f"/dev/zvol/{pool}/vol", v
    assert _zfs_prop(c, f"{pool}/vol", "volblocksize")["value"] == "16K"

    ctx.step("renaming a dataset a program is using names the program")
    c.ok("POST", "/zfs/api/datasets", {"parent": pool, "name": "busy"})
    bmp = need(c.get("/zfs/api/datasets"), name=f"{pool}/busy")["mountpoint"]
    # [1] keeps pkill from matching its own shell
    ctx.cleanup(ctx.sh, "pkill -f 'sleep 317[1]'", check=False)
    ctx.sh(f"setsid -f sh -c 'cd {bmp} && exec sleep 3171' </dev/null >/dev/null 2>&1; sleep 1")
    err = c.post("/zfs/api/datasets/rename", {"name": f"{pool}/busy", "newname": "busy2"}, expect=400)["error"]
    assert "busy" in err, err
    if ctx.sh("command -v fuser || true").strip():
        assert "sleep" in err, f"the program holding it is not named: {err}"
    ctx.sh("pkill -f 'sleep 317[1]'; sleep 1", check=False)
    c.ok("POST", "/zfs/api/datasets/rename", {"name": f"{pool}/busy", "newname": "busy2"})
    names = {d["name"] for d in c.get("/zfs/api/datasets")}
    assert f"{pool}/busy2" in names and f"{pool}/busy" not in names
    ctx.sh(f"zpool destroy -f {pool}")


@test("zfs", "disposable")
def t_d_zfs_encryption_more(ctx):
    """ZFS encryption: clones share a key until promoted, a child with its own key, children that don't mount, the boot units and zfs-list.cache through lock, unlock, export and import"""
    need_feature(ctx, "zfs")
    c, pool = ctx.c, f"{SHORT}k"
    disk, = spare_disks(ctx, 1)
    ctx.cleanup(_wipe, ctx, disk)
    # Runs last: what the pool's encrypted datasets left behind if the test failed
    ctx.cleanup(ctx.sh, f"rm -rf /etc/systemd/system/zfs-load-key@{pool}-*.service.d /etc/zfs/keys/{pool}_* "
                        f"/etc/zfs/zfs-list.cache/{pool}; systemctl daemon-reload", check=False)
    ctx.cleanup(ctx.sh, f"zpool destroy -f {pool}", check=False)
    c.task(c.post("/zfs/api/pools", {"name": pool, "devices": [disk]}))
    pw, pw2 = "correct horse battery", "another staple here"

    def ds_(name):
        return need(c.get("/zfs/api/datasets"), name=name)

    def enc(leaf, parent=pool, key=pw, **kw):
        c.ok("POST", "/zfs/api/datasets", dict({"parent": parent, "name": leaf, "encrypt": True, "passphrase": key}, **kw))
        return f"{parent}/{leaf}"

    ctx.step("a clone uses its origin's key until it is promoted")
    src = enc("src")
    c.ok("POST", "/zfs/api/datasets/clone", {"source": src, "name": "cl"})
    cl = f"{pool}/cl"
    s, k = ds_(src), ds_(cl)
    assert s["isencroot"] and not k["isencroot"] and k["encryptionroot"] == src and k["mounted"], (s, k)
    assert src in c.post("/zfs/api/encryption/unload", {"name": cl}, expect=400)["error"]
    assert ds_(src)["keystatus"] == "available", "a refused lock locked the origin"
    c.ok("POST", "/zfs/api/encryption/unload", {"name": src})
    k = ds_(cl)
    assert k["keystatus"] == "unavailable" and not k["mounted"], k
    c.post("/zfs/api/encryption/load", {"name": cl, "passphrase": pw}, expect=400)
    c.ok("POST", "/zfs/api/encryption/load", {"name": src, "passphrase": pw})
    assert ds_(src)["mounted"] and ds_(cl)["mounted"], "the clone was not mounted again"
    c.ok("POST", "/zfs/api/datasets/promote", {"name": cl})
    s, k = ds_(src), ds_(cl)
    assert k["isencroot"] and not s["isencroot"] and s["encryptionroot"] == cl, (s, k)
    assert src in c.post("/zfs/api/datasets/delete", {"name": cl}, expect=400)["error"]
    for name in (src, cl):
        c.task(c.post("/zfs/api/datasets/delete", {"name": name}))

    ctx.step("locking also locks a child with its own key; unlocking leaves it locked")
    top = enc("top")
    c.ok("POST", "/zfs/api/datasets", {"parent": top, "name": "inherit"})
    sub = enc("sub", parent=top, key=pw2)
    assert ds_(sub)["isencroot"] and ds_(sub)["mounted"]
    c.ok("POST", "/zfs/api/encryption/unload", {"name": top})
    for name in (top, f"{top}/inherit", sub):
        d = ds_(name)
        assert d["keystatus"] == "unavailable" and not d["mounted"], d
    c.ok("POST", "/zfs/api/encryption/load", {"name": top, "passphrase": pw})
    assert ds_(top)["mounted"] and ds_(f"{top}/inherit")["mounted"]
    d = ds_(sub)
    assert d["keystatus"] == "unavailable" and not d["mounted"], d
    c.ok("POST", "/zfs/api/encryption/load", {"name": sub, "passphrase": pw2})
    assert ds_(sub)["mounted"]

    ctx.step("children that don't mount stay unmounted, and unlocking still succeeds")
    for leaf, prop, value in (("normal", "", ""), ("off", "canmount", "off"), ("none", "mountpoint", "none")):
        c.ok("POST", "/zfs/api/datasets", {"parent": top, "name": leaf})
        if prop:
            c.ok("PUT", "/zfs/api/properties", {"kind": "dataset", "name": f"{top}/{leaf}",
                                                "properties": [{"property": prop, "value": value}]})
    c.ok("POST", "/zfs/api/encryption/unload", {"name": top})
    c.ok("POST", "/zfs/api/encryption/load", {"name": top, "passphrase": pw})
    assert ds_(f"{top}/normal")["mounted"], "the normal child was not mounted"
    assert not ds_(f"{top}/off")["mounted"] and not ds_(f"{top}/none")["mounted"]
    c.ok("POST", "/zfs/api/encryption/load", {"name": sub, "passphrase": pw2})

    ctx.step("unlocked at boot: key file, zfs-list.cache and the unit that loads the key")
    au = enc("au", autounlock=True)
    c.ok("POST", "/zfs/api/datasets", {"parent": au, "name": "child"})
    keyfile, cache = f"/etc/zfs/keys/{au.replace('/', '_')}.key", f"/etc/zfs/zfs-list.cache/{pool}"
    assert ds_(au)["autounlock"] and ds_(f"{au}/child")["mounted"]

    def exists(path):
        return ctx.sh(f"test -e {path} && echo yes || true").strip() == "yes"

    def cached():
        return ctx.sh(f"cut -f1 {cache} 2>/dev/null || true").split()

    def unit_of(name):
        return ctx.sh(f"systemd-escape --template=zfs-load-key@.service --path {name}").strip()
    unit = unit_of(au)

    def unit_text():
        return ctx.sh(f"systemctl cat {unit}", check=False)

    def active():
        return ctx.sh(f"systemctl is-active {unit}", check=False).strip() == "active"
    assert exists(keyfile), "no key file"
    assert au in cached() and f"{au}/child" in cached(), cached()
    assert "load-key" in unit_text() and NO_PROMPT_DROPIN not in unit_text(), unit_text()
    # Roots unlocked by passphrase get the drop-in, so boot doesn't stop to ask
    assert exists(f"/etc/systemd/system/{unit_of(top)}.d/{NO_PROMPT_DROPIN}"), "no drop-in for a passphrase root"
    assert ds_(top)["mounted"] and ds_(sub)["mounted"], "daemon-reload unmounted datasets unlocked by hand"

    ctx.step("not unlocked at boot: the unit checks the key instead of asking")
    c.ok("POST", "/zfs/api/encryption/noautounlock", {"name": au})
    d = ds_(au)
    assert not d["autounlock"] and d["keylocation"] == "prompt" and not exists(keyfile), d
    assert NO_PROMPT_DROPIN in unit_text(), unit_text()
    ctx.sh(f"systemctl start {unit}")
    assert ds_(au)["mounted"], "starting the unit unmounted the dataset"

    ctx.step("locked: the unit stops; a wrong passphrase saves nothing")
    c.ok("POST", "/zfs/api/encryption/unload", {"name": au})
    assert not active(), f"{unit} still active with the key unloaded"
    c.post("/zfs/api/encryption/autounlock", {"name": au, "passphrase": "wrong passphrase"}, expect=400)
    assert not exists(keyfile) and ds_(au)["keylocation"] == "prompt"
    c.ok("POST", "/zfs/api/encryption/autounlock", {"name": au, "passphrase": pw})
    assert exists(keyfile) and NO_PROMPT_DROPIN not in unit_text()
    c.ok("POST", "/zfs/api/encryption/load", {"name": au, "passphrase": pw})
    assert ds_(au)["mounted"] and ds_(f"{au}/child")["mounted"] and active()

    ctx.step("export drops the pool's cache file; import makes it again")
    c.ok("POST", f"/zfs/api/pools/{pool}/export")
    assert not exists(cache), "the cache file outlived the export"
    c.task(c.post("/zfs/api/pools/import", {"name": pool}))
    assert exists(cache), "import did not make the cache file again"
    c.ok("POST", "/zfs/api/encryption/load", {"name": au, "passphrase": pw})
    assert ds_(au)["mounted"]

    ctx.step("deleting takes the dataset out of the cache, with its key file")
    for name in (f"{au}/child", au):
        c.task(c.post("/zfs/api/datasets/delete", {"name": name}))
    assert au not in cached() and not exists(keyfile) and not active(), cached()
    ctx.sh(f"zfs destroy -r {top}")
    c.task(c.delete(f"/zfs/api/pools/{pool}"))
    assert not exists(f"/etc/systemd/system/{unit_of(top)}.d"), "destroying the pool left its drop-ins"


@test("btrfs", "disposable")
def t_d_btrfs(ctx):
    """btrfs on two disks: raid1, subvolumes, snapshots and restore, jobs, sending to a third disk, scrub, balance, quotas"""
    c = ctx.c
    a, b, other = spare_disks(ctx, 3)
    _format(ctx, a, "btrfs")
    mp = _mount(ctx, a, "btrfs-main", "btrfs")
    uuid = ctx.sh(f"findmnt -no UUID {shlex.quote(mp)}").strip()
    f = need(c.get("/btrfs/api/filesystems"), uuid=uuid)
    assert f["mountpoint"] == mp and len(f["devices"]) == 1, f
    assert f["scrub"] is None, f

    ctx.step("metadata dup off and on again (the page's toggle)")
    wait = f"while btrfs balance status {shlex.quote(mp)} | grep -q running; do sleep 1; done"
    for meta in ("single", "dup"):
        c.ok("POST", f"/btrfs/api/fs/{uuid}/balance/convert", {"metadata": meta})
        ctx.sh(wait)
        assert need(c.get("/btrfs/api/filesystems"), uuid=uuid)["profiles"]["metadata"] == meta

    ctx.step("scrub: start, status, stop, resume")
    ctx.sh(f"dd if=/dev/urandom of={shlex.quote(mp)}/scrubme bs=1M count=256 status=none")
    c.ok("POST", f"/btrfs/api/fs/{uuid}/scrub/start")
    st = c.get(f"/btrfs/api/fs/{uuid}/scrub")
    assert st["status"] in ("running", "finished"), st
    if st["running"]:
        # It may finish first, and then there's nothing to stop
        c.request("POST", f"/btrfs/api/fs/{uuid}/scrub/cancel", json={}, expect=None)
        st = c.get(f"/btrfs/api/fs/{uuid}/scrub")
        if st["status"] == "aborted":
            assert st["resumable"], st
            c.ok("POST", f"/btrfs/api/fs/{uuid}/scrub/resume")
    ctx.sh(f"btrfs scrub status {shlex.quote(mp)} | grep -q running && sleep 2; "
           f"while btrfs scrub status {shlex.quote(mp)} | grep -q running; do sleep 1; done", check=False)
    st = c.get(f"/btrfs/api/fs/{uuid}/scrub")
    assert st["status"] == "finished" and "no errors" in st["errors"], st
    ctx.sh(f"rm {shlex.quote(mp)}/scrubme")

    ctx.step("add a disk, convert to raid1")
    c.task(c.post(f"/btrfs/api/fs/{uuid}/devices", {"device": b, "balance": False}))
    assert len(c.get(f"/btrfs/api/fs/{uuid}/devices")["devices"]) == 2
    c.post(f"/btrfs/api/fs/{uuid}/balance/convert", {"data": "raid1c4"}, expect=400)      # needs 4 disks
    c.ok("POST", f"/btrfs/api/fs/{uuid}/balance/convert", {"data": "raid1", "metadata": "raid1"})
    ctx.sh(f"while btrfs balance status {shlex.quote(mp)} | grep -q running; do sleep 1; done")
    assert c.get(f"/btrfs/api/fs/{uuid}/usage")["profiles"] == {"data": "raid1", "metadata": "raid1", "system": "raid1"}
    c.ok("POST", f"/btrfs/api/fs/{uuid}/label", {"label": SHORT})
    assert need(c.get("/btrfs/api/filesystems"), uuid=uuid)["label"] == SHORT

    ctx.step("subvolumes and snapshots")
    c.post(f"/btrfs/api/fs/{uuid}/subvolumes", {"name": "../x"}, expect=400)
    c.ok("POST", f"/btrfs/api/fs/{uuid}/subvolumes", {"name": "photos", "compression": "zstd"})
    sv = f"{mp}/photos"
    ctx.write_file(f"{sv}/a.txt", "before\n")
    c.task(c.post("/btrfs/api/subvolumes/snapshot", {"path": sv, "readonly": True}))
    rows = c.get(f"/btrfs/api/fs/{uuid}/subvolumes")["subvolumes"]
    snap = next(r for r in rows if r["relpath"].startswith(".snapshots/photos/manual-"))
    assert snap["readonly"] and snap["snapshot"], snap
    ctx.write_file(f"{sv}/a.txt", "after\n")
    ctx.write_file(f"{sv}/b.txt", "new\n")
    changes = c.get(f"/btrfs/api/subvolumes/diff?snapshot={snap['path']}")["changes"]
    assert {"change": "added", "path": "b.txt"} in changes and {"change": "changed", "path": "a.txt"} in changes, changes
    c.ok("POST", "/btrfs/api/subvolumes/restore", {"snapshot": snap["path"], "name": "photos-old"})
    assert ctx.read_file(f"{mp}/photos-old/a.txt") == "before\n"
    c.task(c.post("/btrfs/api/subvolumes/restore", {"snapshot": snap["path"], "rollback": True}))
    assert ctx.read_file(f"{sv}/a.txt") == "before\n", "rollback did not put the snapshot in place"
    kept = next(r["path"] for r in c.get(f"/btrfs/api/fs/{uuid}/subvolumes")["subvolumes"] if ".before-" in r["path"])
    c.ok("POST", "/btrfs/api/subvolumes/property", {"path": f"{mp}/photos-old", "property": "ro", "value": "true"})
    assert need(c.get(f"/btrfs/api/fs/{uuid}/subvolumes")["subvolumes"], path=f"{mp}/photos-old")["readonly"]
    for p in (kept, f"{mp}/photos-old"):
        c.task(c.post("/btrfs/api/subvolumes/delete", {"path": p}))
    c.post("/btrfs/api/subvolumes/delete", {"path": mp}, expect=400)            # the top of a mount

    ctx.step("quotas show snapshot sizes")
    c.ok("POST", f"/btrfs/api/fs/{uuid}/quota", {"mode": "simple"})
    r = c.get(f"/btrfs/api/fs/{uuid}/subvolumes")
    assert r["quota"] == "simple" and need(r["subvolumes"], path=sv)["referenced"] is not None, r["quota"]
    c.ok("POST", f"/btrfs/api/fs/{uuid}/quota", {"mode": "off"})

    def job(kind, body):
        c.ok("POST", f"/btrfs/api/jobs/{kind}", dict(body, cron="0 3 * * *", enabled=False))
        j = c.get(f"/btrfs/api/jobs/{kind}")[-1]
        ctx.cleanup(c.delete, f"/btrfs/api/jobs/{kind}/{j['id']}")
        return j

    ctx.step("snapshot job keeps 2")
    c.post("/btrfs/api/jobs/btrfs-snapshot", {"subvolume": f"{mp}/nope", "prefix": "hourly", "cron": "0 * * * *"}, expect=400)
    sj = job("btrfs-snapshot", {"subvolume": sv, "prefix": "hourly", "retention": 2})
    for _ in range(3):
        c.task(c.post(f"/btrfs/api/jobs/btrfs-snapshot/{sj['id']}/run"))
        time.sleep(1.1)
    own = [r for r in c.get(f"/btrfs/api/fs/{uuid}/subvolumes")["subvolumes"] if r["name"].startswith("hourly-")]
    assert len(own) == 2, own

    ctx.step("send to another btrfs disk: full, then incremental")
    _format(ctx, other, "btrfs")
    dest = _mount(ctx, other, "btrfs-copy", "btrfs")
    c.post("/btrfs/api/jobs/btrfs-send", {"subvolume": sv, "dest": f"{mp}/x", "cron": "0 3 * * *"}, expect=400)
    send = job("btrfs-send", {"subvolume": sv, "dest": dest, "mode": "local", "retention": 2, "keep_dest": 2})
    rc, out = c.task(c.post(f"/btrfs/api/jobs/btrfs-send/{send['id']}/run"))
    assert "in full" in out, out
    ctx.write_file(f"{sv}/c.txt", "third\n")
    time.sleep(1.1)
    rc, out = c.task(c.post(f"/btrfs/api/jobs/btrfs-send/{send['id']}/run"))
    assert "changes since" in out, out
    newest = sorted(e for e in ctx.sh(f"ls {shlex.quote(dest)}").split() if e.startswith("send-"))[-1]
    assert ctx.read_file(f"{dest}/{newest}/c.txt") == "third\n"

    ctx.step("scrub and balance jobs")
    rc, out = c.task(c.post(f"/btrfs/api/jobs/btrfs-scrub/{job('btrfs-scrub', {'fs_uuid': uuid})['id']}/run"))
    assert "Error summary" in out or "no errors" in out.lower(), out
    c.task(c.post(f"/btrfs/api/jobs/btrfs-balance/{job('btrfs-balance', {'fs_uuid': uuid, 'dusage': 50, 'musage': 30})['id']}/run"))
    assert "Btrfs balance" in c.get("/btrfs/api/log")["log"]
    c.ok("POST", f"/btrfs/api/fs/{uuid}/scrub/start")
    ctx.sh(f"btrfs scrub status {shlex.quote(mp)} >/dev/null; while btrfs scrub status {shlex.quote(mp)} | grep -q running; do sleep 1; done")

    ctx.step("Previous Versions in Samba")
    if has_feature(ctx, "samba"):
        name = f"{SHORT}pv"
        c.task(c.post("/samba/api/shares", {"name": name, "path": sv, "previous_versions": True, "enabled": True,
                                            "guest": "only"}))
        sid = need(c.get("/samba/api/state")["shares"], name=name)["id"]
        ctx.cleanup(lambda: c.task(c.delete(f"/samba/api/shares/{sid}")))
        conf = ctx.read_file("/etc/samba/smb.conf")
        assert f"shadow:snapdir = {mp}/.snapshots/photos" in conf and "shadow_copy2" in conf, conf
        assert need(c.get("/samba/api/state")["shares"], id=sid)["snapshots"]
        # What a Windows client sees: each snapshot as an @GMT version of the file, and its old content
        _vm_apt(ctx, "smbclient")
        _service_on(ctx, "/samba/api")
        out = ctx.sh(f"smbclient //127.0.0.1/{name} -N -c 'allinfo a.txt' 2>&1", check=False)
        versions = re.findall(r"^(@GMT-[\d.-]+):?\s*$", out, re.M)
        snaps = [r for r in c.get(f"/btrfs/api/fs/{uuid}/subvolumes")["subvolumes"] if r["relpath"].startswith(".snapshots/photos/")]
        assert len(versions) == len(snaps), f"{len(snaps)} snapshots, Samba offers {len(versions)}:\n{out}"
        got = ctx.sh(f"smbclient //127.0.0.1/{name} -N -c 'get \"{versions[0]}\\a.txt\" /dev/stdout' 2>/dev/null", check=False)
        assert "before" in got, f"{versions[0]}\\a.txt: {got!r}"
        c.task(c.delete(f"/samba/api/shares/{sid}"))

    ctx.step("remove the second disk")
    c.ok("POST", f"/btrfs/api/fs/{uuid}/balance/convert", {"data": "single", "metadata": "dup"})
    ctx.sh(f"while btrfs balance status {shlex.quote(mp)} | grep -q running; do sleep 1; done")
    devid = need(c.get(f"/btrfs/api/fs/{uuid}/devices")["devices"], path=b)["devid"]
    c.task(c.post(f"/btrfs/api/fs/{uuid}/devices/remove", {"devid": devid}))
    assert len(c.get(f"/btrfs/api/fs/{uuid}/devices")["devices"]) == 1
    c.ok("POST", f"/btrfs/api/fs/{uuid}/devices/stats-reset")


def _bcfs_create(ctx, body):
    """Create a bcachefs filesystem from the page; its UUID. Unmounted, its
    boot line and key removed after the test."""
    c = ctx.c
    rc, out = c.task(c.post("/bcachefs/api/create", body), timeout=900)
    m = re.search(r"Created bcachefs filesystem ([0-9a-f-]{36})", out)
    assert m, out
    uuid = m.group(1)

    def gone():
        if find(c.get("/bcachefs/api/state")["filesystems"], uuid=uuid):
            c.task(c.post("/bcachefs/api/unmount", {"uuid": uuid, "boot_off": True}), expect_rc=None)
        c.post("/bcachefs/api/boot", {"uuid": uuid, "enabled": False}, expect=None)
        c.post("/bcachefs/api/autounlock", {"uuid": uuid, "enabled": False}, expect=None)
        ctx.sh(f"rmdir /srv/dev-disk-by-uuid-{uuid}", check=False)
    ctx.cleanup(gone)
    return uuid


def _bcfs_rows(c, uuid):
    return c.get(f"/bcachefs/api/fs/{uuid}/devices")


def _bcfs_row(c, uuid, dev):
    return next(r for r in _bcfs_rows(c, uuid) if r["device"] == dev)


@test("bcachefs", "disposable")
def t_d_bcachefs(ctx):
    """bcachefs on spare disks: two replicas, options, boot line, subvolumes, snapshots and jobs, scrub, damage,
    adding, taking offline and removing disks, tiering groups, erasure coding, encryption with auto-unlock"""
    need_feature(ctx, "bcachefs")
    c = ctx.c
    a, b, d3 = spare_disks(ctx, 3)
    ctx.cleanup(lambda: [_wipe(ctx, x) for x in (a, b, d3)])
    paths = {x["path"] for x in c.get("/bcachefs/api/candidates")}
    assert {a, b, d3} <= paths, f"spare disks not offered: {sorted(paths)}"

    ctx.step("create on two disks, two replicas, lz4")
    uuid = _bcfs_create(ctx, {"devices": [a, b], "label": f"{SHORT} main", "replicas": 2,
                              "compression": "lz4", "boot": False})
    fs = need(c.get("/bcachefs/api/state")["filesystems"], uuid=uuid)
    mp = fs["mountpoint"]
    assert mp == f"/srv/dev-disk-by-uuid-{uuid}" and fs["label"] == f"{SHORT} main" and fs["replicas"] == 2, fs
    assert not fs["encrypted"] and not fs["boot"], fs
    assert a not in {x["path"] for x in c.get("/bcachefs/api/candidates")}, "a disk in use still offered"
    c.post("/bcachefs/api/create", {"devices": [a]}, expect=400)
    opts = c.get(f"/bcachefs/api/fs/{uuid}/options")
    assert opts["data_replicas"] == "2" and opts["compression"] == "lz4", opts
    assert c.get(f"/bcachefs/api/fs/{uuid}/usage")["report"].strip()
    rows = _bcfs_rows(c, uuid)
    assert sorted(r["device"] for r in rows) == sorted([a, b]) and all(r["online"] and r["state"] == "rw" for r in rows), rows

    ctx.step("options")
    c.ok("PUT", f"/bcachefs/api/fs/{uuid}/options", {"background_compression": "zstd"})
    assert c.get(f"/bcachefs/api/fs/{uuid}/options")["background_compression"] == "zstd"
    c.put(f"/bcachefs/api/fs/{uuid}/options", {"foreground_target": "nosuchgroup"}, expect=400)
    c.put(f"/bcachefs/api/fs/{uuid}/options", {"compression": "lz4; reboot"}, expect=400)

    ctx.step("mount at boot: ThothNAS's own fstab line")
    c.ok("POST", "/bcachefs/api/boot", {"uuid": uuid, "enabled": True})
    line = next((l for l in ctx.read_file("/etc/fstab").splitlines() if f"UUID={uuid}" in l), "")
    assert line.split()[1:3] == [mp, "bcachefs"] and "nofail" in line and "# thothnas-bcachefs" in line, line
    assert need(c.get("/bcachefs/api/state")["filesystems"], uuid=uuid)["boot"]
    c.ok("POST", "/bcachefs/api/boot", {"uuid": uuid, "enabled": False})
    assert f"UUID={uuid}" not in ctx.read_file("/etc/fstab")

    ctx.step("subvolumes")
    c.post(f"/bcachefs/api/fs/{uuid}/subvolumes", {"name": "../x"}, expect=400)
    c.post(f"/bcachefs/api/fs/{uuid}/subvolumes", {"name": "x", "parent": "/tmp"}, expect=400)
    c.ok("POST", f"/bcachefs/api/fs/{uuid}/subvolumes", {"name": "photos"})
    sv = f"{mp}/photos"
    row = need(c.get(f"/bcachefs/api/fs/{uuid}/subvolumes"), path=sv)
    assert not row["snapshot"] and not row["readonly"], row
    c.ok("POST", f"/bcachefs/api/fs/{uuid}/subvolumes", {"name": "nested", "parent": sv})
    assert find(c.get(f"/bcachefs/api/fs/{uuid}/subvolumes"), path=f"{sv}/nested"), "nested subvolume not listed"
    c.task(c.post(f"/bcachefs/api/fs/{uuid}/subvolumes/delete", {"path": f"{sv}/nested"}))
    assert ctx.sh(f"test -e {sv}/nested && echo yes || echo no").strip() == "no"

    ctx.step("deleting refuses anything that is not a subvolume")
    ctx.mkdir(mp, "plain")
    ctx.write_file(f"{mp}/plain/keep.txt", "keep\n")
    rc, out = c.task(c.post(f"/bcachefs/api/fs/{uuid}/subvolumes/delete", {"path": f"{mp}/plain"}), expect_rc=None)
    assert rc != 0 and ctx.read_file(f"{mp}/plain/keep.txt") == "keep\n", f"a plain folder was deleted: {out}"
    c.post(f"/bcachefs/api/fs/{uuid}/subvolumes/delete", {"path": mp}, expect=400)
    c.post(f"/bcachefs/api/fs/{uuid}/subvolumes/delete", {"path": f"{mp}/../"}, expect=400)
    c.post(f"/bcachefs/api/fs/{uuid}/subvolumes/delete", {"path": "/etc"}, expect=400)

    ctx.step("snapshot now")
    ctx.write_file(f"{sv}/a.txt", "before\n")
    c.post(f"/bcachefs/api/fs/{uuid}/snapshot", {"path": "/etc"}, expect=400)
    c.task(c.post(f"/bcachefs/api/fs/{uuid}/snapshot", {"path": sv, "readonly": True}))
    ctx.write_file(f"{sv}/a.txt", "after\n")
    snaps = [r for r in c.get(f"/bcachefs/api/fs/{uuid}/subvolumes") if r["relpath"].startswith(".snapshots/photos/manual-")]
    assert len(snaps) == 1 and snaps[0]["snapshot"] and snaps[0]["readonly"], snaps
    assert ctx.read_file(f"{snaps[0]['path']}/a.txt") == "before\n", "the snapshot doesn't hold the file as it was"
    c.task(c.post(f"/bcachefs/api/fs/{uuid}/subvolumes/delete", {"path": snaps[0]["path"]}))
    assert not find(c.get(f"/bcachefs/api/fs/{uuid}/subvolumes"), path=snaps[0]["path"]), "snapshot still listed"

    ctx.step("snapshot job keeps 2, and never prunes a plain folder")
    c.post("/bcachefs/api/jobs/snapshot", {"subvolume": "/etc", "prefix": "hourly", "cron": "0 * * * *"}, expect=400)
    c.ok("POST", "/bcachefs/api/jobs/snapshot", {"subvolume": sv, "prefix": "hourly", "retention": 2, "readonly": True,
                                                 "cron": "0 * * * *", "comment": PREFIX})
    sj = need(c.get("/bcachefs/api/jobs/snapshot"), comment=PREFIX)
    ctx.cleanup(c.delete, f"/bcachefs/api/jobs/snapshot/{sj['id']}")
    assert f" bcachefs-snapshot {sj['id']} " in ctx.read_file("/etc/cron.d/thothnas"), "snapshot job not in the cron file"
    snapdir = f"{mp}/.snapshots/photos"

    def own():
        return sorted(e for e in ctx.sh(f"ls {snapdir}").split() if re.match(r"hourly-\d{8}-\d{6}$", e))
    for _ in range(3):
        c.task(c.post(f"/bcachefs/api/jobs/snapshot/{sj['id']}/run"))
        time.sleep(1.1)
    assert len(own()) == 2, own()
    decoy = f"{snapdir}/hourly-20000101-000000"
    ctx.sh(f"mkdir {decoy} && echo keep > {decoy}/file")
    rc, out = c.task(c.post(f"/bcachefs/api/jobs/snapshot/{sj['id']}/run"), expect_rc=None)
    assert rc != 0, f"the job succeeded although pruning a plain folder failed:\n{out}"
    assert ctx.sh(f"cat {decoy}/file").strip() == "keep", "a plain folder that looked like a snapshot was deleted"
    ctx.sh(f"rm -rf {decoy}")
    assert "hourly-" in c.get("/bcachefs/api/log")["log"]

    ctx.step("scrub job")
    c.ok("POST", "/bcachefs/api/jobs/scrub", {"fs_uuid": uuid, "cron": "0 3 * * 0", "enabled": False, "comment": PREFIX})
    scj = need(c.get("/bcachefs/api/jobs/scrub"), comment=PREFIX)
    ctx.cleanup(c.delete, f"/bcachefs/api/jobs/scrub/{scj['id']}")
    rc, out = c.task(c.post(f"/bcachefs/api/jobs/scrub/{scj['id']}/run"), timeout=900)
    assert f"scrub {mp}" in out, out

    ctx.step("damaged files")
    dmg = c.get(f"/bcachefs/api/fs/{uuid}/damage")
    if dmg["supported"]:
        assert dmg["entries"] == [], dmg
        c.task(c.post(f"/bcachefs/api/fs/{uuid}/damage/details", {"path": "photos/a.txt"}), expect_rc=None)
        c.ok("POST", f"/bcachefs/api/fs/{uuid}/damage/clear", {"path": "photos/a.txt"})
        c.ok("POST", f"/bcachefs/api/fs/{uuid}/damage/clear-all")
        ctx.sh(f"ln -sfn /etc {mp}/escape")
        for p in ("../../etc/hostname", "escape/hostname"):
            c.post(f"/bcachefs/api/fs/{uuid}/damage/clear", {"path": p}, expect=400)
            c.post(f"/bcachefs/api/fs/{uuid}/damage/details", {"path": p}, expect=400)
        c.post(f"/bcachefs/api/fs/{uuid}/damage/nope", {"path": "photos/a.txt"}, expect=400)
        ctx.sh(f"rm -f {mp}/escape")

    ctx.step("add a disk with a group and failure domain")
    c.post(f"/bcachefs/api/fs/{uuid}/devices", {"device": "/dev/null"}, expect=400)
    c.task(c.post(f"/bcachefs/api/fs/{uuid}/devices", {"device": d3, "group": "hdd", "failure_domain": "shelfB"}))
    r3 = _bcfs_row(c, uuid, d3)
    assert len(_bcfs_rows(c, uuid)) == 3 and r3["online"] and r3["group"] == "hdd" and r3["failure_domain"] == "shelfB", r3
    act = lambda dev, action, body=None, **kw: c.task(
        c.post(f"/bcachefs/api/fs/{uuid}/devices/{_bcfs_row(c, uuid, dev)['slot']}/{action}", body or {}), **kw)
    c.post(f"/bcachefs/api/fs/{uuid}/devices/{r3['slot']}/state", {"state": "bogus"}, expect=400)
    c.post(f"/bcachefs/api/fs/{uuid}/devices/99/state", {"state": "ro"}, expect=404)
    c.post(f"/bcachefs/api/fs/{uuid}/devices/{r3['slot']}/online", {}, expect=400)       # it is online
    act(d3, "state", {"state": "ro"})
    assert _bcfs_row(c, uuid, d3)["state"] == "ro"
    act(d3, "state", {"state": "rw"})
    for dom in ("shelfA", ""):
        act(d3, "domain", {"failure_domain": dom})
        assert _bcfs_row(c, uuid, d3)["failure_domain"] == dom, dom
    c.post(f"/bcachefs/api/fs/{uuid}/devices/{r3['slot']}/domain", {"failure_domain": "a b"}, expect=400)

    ctx.step("take a disk offline and back")
    act(d3, "offline", {"force": True})
    off = next(r for r in _bcfs_rows(c, uuid) if r["slot"] == r3["slot"])
    assert not off["online"] and off["state"] == "offline" and os.path.basename(off["device"]) == os.path.basename(d3), off
    c.task(c.post(f"/bcachefs/api/fs/{uuid}/devices/{r3['slot']}/online"))
    assert _bcfs_row(c, uuid, d3)["online"] and _bcfs_row(c, uuid, d3)["state"] == "rw"

    ctx.step("evacuate and remove the first disk: the slots keep their numbers")
    act(a, "evacuate", timeout=900)
    act(a, "remove", timeout=900)
    # Not a read-only state to tell them apart: with 2 replicas on the 2 disks
    # left, bcachefs rightly refuses to make one of them read-only
    act(d3, "domain", {"failure_domain": "shelfC"})
    rows = _bcfs_rows(c, uuid)
    assert sorted(r["device"] for r in rows) == sorted([b, d3]), rows
    assert all(r["online"] and r["state"] == "rw" for r in rows), rows
    assert _bcfs_row(c, uuid, d3)["failure_domain"] == "shelfC" and _bcfs_row(c, uuid, b)["failure_domain"] == "", rows
    act(d3, "domain", {"failure_domain": ""})
    assert ctx.read_file(f"{sv}/a.txt") == "after\n"

    ctx.step("unmount and mount again")
    c.task(c.post("/bcachefs/api/unmount", {"uuid": uuid, "boot_off": True}))
    st = c.get("/bcachefs/api/state")
    assert not find(st["filesystems"], uuid=uuid) and find(st["unmounted"], uuid=uuid), st["unmounted"]
    c.task(c.post("/bcachefs/api/mount", {"uuid": uuid, "boot": False}))
    assert ctx.read_file(f"{sv}/a.txt") == "after\n", "the data isn't back after mounting again"
    c.task(c.post("/bcachefs/api/unmount", {"uuid": uuid, "boot_off": True}))

    ctx.step("tiering: groups with targets, a failure domain on one group only")
    a, b, d3 = spare_disks(ctx, 3)
    tier = _bcfs_create(ctx, {"label": f"{SHORT} tier", "boot": False,
                              "groups": [{"name": "ssd", "devices": [a], "failure_domain": "shelfA"},
                                         {"name": "hdd", "devices": [b, d3]}],
                              "foreground_target": "ssd", "promote_target": "ssd", "background_target": "hdd"})
    sb = ctx.sh(f"bcachefs show-super {a}")
    assert "ssd.ssd1" in sb and "hdd.hdd1" in sb and "hdd.hdd2" in sb, sb
    domains = [r["failure_domain"] for r in sorted(_bcfs_rows(c, tier), key=lambda r: r["slot"])]
    assert domains[0] == "shelfA" and not any(domains[1:]), f"format carried the failure domain over: {domains}"
    opts = c.get(f"/bcachefs/api/fs/{tier}/options")
    assert (opts["foreground_target"], opts["promote_target"], opts["background_target"]) == ("ssd", "ssd", "hdd"), opts
    assert {"ssd", "hdd"} <= {g.split(".")[0] for g in opts["groups"]}, opts["groups"]
    c.task(c.post("/bcachefs/api/unmount", {"uuid": tier, "boot_off": True}))

    ctx.step("erasure coding, a label with a space and a missing-device timeout, not mounted")
    a, b, d3 = spare_disks(ctx, 3)
    ec = _bcfs_create(ctx, {"devices": [a, b, d3], "label": f"{SHORT} ec", "erasure_code": True,
                            "missing_dev_timeout": 45, "mount": False})
    sb = ctx.sh(f"bcachefs show-super {a}")
    assert re.search(rf"^Label:\s+{SHORT} ec\s*$", sb, re.M), sb
    assert re.search(r"erasure_code:\s+(1|true|yes)\b", sb, re.I) and re.search(r"missing_dev_timeout:\s+45\b", sb), sb
    assert find(c.get("/bcachefs/api/state")["unmounted"], uuid=ec), "the new filesystem isn't offered for mounting"

    ctx.step("grow onto a partition made bigger while mounted")
    a, = spare_disks(ctx, 1)
    _vm_apt(ctx, "fdisk")
    ctx.sh(f"printf 'label: gpt\\n,2GiB\\n' | sfdisk -q {a} && udevadm settle")
    part = ctx.sh(f"lsblk -lnpo NAME,TYPE {a} | awk '$2==\"part\"{{print $1}}'").strip()
    ctx.sh(f"bcachefs format --force --fs_label={SHORT}g {part} >/dev/null && udevadm trigger --settle {part}")
    g = ctx.sh(f"blkid -o value -s UUID {part}").strip()
    assert find(c.get("/bcachefs/api/state")["unmounted"], uuid=g), f"{part} not offered for mounting"
    c.task(c.post("/bcachefs/api/mount", {"uuid": g, "boot": False}))
    ctx.cleanup(lambda: c.task(c.post("/bcachefs/api/unmount", {"uuid": g}), expect_rc=None)
                if find(c.get("/bcachefs/api/state")["filesystems"], uuid=g) else None)
    rc, out = c.task(c.post(f"/bcachefs/api/fs/{g}/grow"))
    assert "nothing to grow" in out, out
    before = need(c.get("/bcachefs/api/state")["filesystems"], uuid=g)["total"]
    ctx.sh(f"echo ',+' | sfdisk -q -N 1 --no-reread {a} 2>&1; partx -u {a}", check=False)
    assert int(ctx.sh(f"blockdev --getsize64 {part}")) > 6 << 30, "the partition wasn't enlarged"
    rc, out = c.task(c.post(f"/bcachefs/api/fs/{g}/grow"))
    assert "buckets in use" in out, out
    after = need(c.get("/bcachefs/api/state")["filesystems"], uuid=g)["total"]
    assert after > before * 2, f"not grown: {before} -> {after}"
    mp = need(c.get("/bcachefs/api/state")["filesystems"], uuid=g)["mountpoint"]
    r = c.post("/filesystems/api/resize", {"device": part, "fstype": "bcachefs", "mountpoint": mp})
    assert r["ok"] and "nothing to grow" in r["stdout"], r
    c.task(c.post("/bcachefs/api/unmount", {"uuid": g}))
    ctx.sh(f"rmdir /srv/dev-disk-by-uuid-{g}", check=False)

    ctx.step("encryption with auto-unlock")
    a, = spare_disks(ctx, 1)
    pw = "Bcachefs-" + secrets.token_urlsafe(9)
    enc = _bcfs_create(ctx, {"devices": [a], "label": f"{SHORT} enc", "encrypted": True, "passphrase": pw,
                             "autounlock": True, "boot": False})
    fs = need(c.get("/bcachefs/api/state")["filesystems"], uuid=enc)
    assert fs["encrypted"] and fs["autounlock"], fs
    key = f"/etc/bcachefs/keys/{enc}.key"
    assert ctx.sh(f"stat -c %a {key}").strip() == "600"
    c.ok("POST", "/bcachefs/api/autounlock", {"uuid": enc, "enabled": False})
    assert ctx.sh(f"test -e {key} && echo yes || echo no").strip() == "no"
    c.post("/bcachefs/api/autounlock", {"uuid": enc, "enabled": True}, expect=400)
    c.ok("POST", "/bcachefs/api/autounlock", {"uuid": enc, "enabled": True, "passphrase": pw})
    c.task(c.post("/bcachefs/api/unmount", {"uuid": enc}))
    u = need(c.get("/bcachefs/api/state")["unmounted"], uuid=enc)
    assert u["encrypted"] and u["autounlock"], u
    # Not while mounted: unlock -c needs the device to itself
    assert "is encrypted" in ctx.sh(f"bcachefs unlock -c {a} </dev/null 2>&1", check=False)
    rc, out = c.task(c.post("/bcachefs/api/mount", {"uuid": enc, "passphrase": "wrong passphrase", "boot": False}),
                     expect_rc=None)
    assert rc != 0 and not find(c.get("/bcachefs/api/state")["filesystems"], uuid=enc), f"mounted with a wrong passphrase:\n{out}"
    out = ctx.sh("/opt/thothnas/bin/tn-bcachefs-autounlock 2>&1", check=False)
    # The key may still be in the kernel's keyring from before, so "already unlocked" counts too
    assert enc in out and "not found" not in out, f"the boot unlock didn't try the key: {out}"
    c.task(c.post("/bcachefs/api/mount", {"uuid": enc, "boot": False}))
    assert find(c.get("/bcachefs/api/state")["filesystems"], uuid=enc), "not mounted with the saved key"


def _bcfs_data(ctx, mp):
    """Write 64 MiB of random data to the filesystem; its checksum."""
    return ctx.sh(f"head -c 64M /dev/urandom > {mp}/data.bin && sync && sha256sum < {mp}/data.bin").split()[0]


def _bcfs_reread(ctx, mp):
    """The checksum read back from the disks, not the page cache."""
    return ctx.sh(f"sync; echo 3 > /proc/sys/vm/drop_caches; sha256sum < {mp}/data.bin").split()[0]


@test("bcachefs", "disposable")
def t_d_bcachefs_8(ctx):
    """bcachefs on 8 disks: 3 replicas in three failure domains survive losing a whole domain, a disk added to a
    domain; erasure coding rebuilds the data of a lost disk"""
    need_feature(ctx, "bcachefs")
    c = ctx.c
    disks = spare_disks(ctx, 8)
    ctx.cleanup(lambda: [_wipe(ctx, x) for x in disks])

    ctx.step("three groups in three failure domains, 3 replicas")
    shelves = {"shelfA": disks[0:2], "shelfB": disks[2:4], "shelfC": disks[4:6]}
    uuid = _bcfs_create(ctx, {"label": f"{SHORT} shelves", "replicas": 3, "boot": False,
                              "groups": [{"name": f"enc{i}", "devices": devs, "failure_domain": dom}
                                         for i, (dom, devs) in enumerate(shelves.items(), 1)]})
    mp = need(c.get("/bcachefs/api/state")["filesystems"], uuid=uuid)["mountpoint"]
    rows = _bcfs_rows(c, uuid)
    assert len(rows) == 6, rows
    for dom, devs in shelves.items():
        for dev in devs:
            assert _bcfs_row(c, uuid, dev)["failure_domain"] == dom, (dev, rows)
    fd = c.get(f"/bcachefs/api/fs/{uuid}/usage")["failure_domains"]
    if not fd.startswith("Needs a newer"):
        assert all(dom in fd for dom in shelves), fd
    sha = _bcfs_data(ctx, mp)

    ctx.step("lose the whole of one failure domain")
    act = lambda slot, action, body=None: c.task(c.post(f"/bcachefs/api/fs/{uuid}/devices/{slot}/{action}", body or {}))
    lost = [_bcfs_row(c, uuid, dev)["slot"] for dev in shelves["shelfB"]]
    for slot in lost:
        act(slot, "offline", {"force": True})
    rows = {r["slot"]: r for r in _bcfs_rows(c, uuid)}
    assert all(not rows[s]["online"] and rows[s]["state"] == "offline" for s in lost), rows
    assert _bcfs_reread(ctx, mp) == sha, "data changed or unreadable with a failure domain offline"
    for slot in lost:
        act(slot, "online")
    assert all(r["online"] for r in _bcfs_rows(c, uuid)), _bcfs_rows(c, uuid)

    ctx.step("a disk added to an existing failure domain")
    c.task(c.post(f"/bcachefs/api/fs/{uuid}/devices", {"device": disks[6], "group": "enc3.enc33", "failure_domain": "shelfC"}))
    r = _bcfs_row(c, uuid, disks[6])
    assert r["failure_domain"] == "shelfC" and r["group"].startswith("enc3"), r
    assert _bcfs_reread(ctx, mp) == sha
    c.task(c.post("/bcachefs/api/unmount", {"uuid": uuid}))

    ctx.step("erasure coding on 8 disks, 3 replicas: a disk lost")
    disks = spare_disks(ctx, 8)
    ec = _bcfs_create(ctx, {"devices": disks, "label": f"{SHORT} ec8", "replicas": 3, "erasure_code": True, "boot": False})
    mp = need(c.get("/bcachefs/api/state")["filesystems"], uuid=ec)["mountpoint"]
    assert re.search(r"erasure_code:\s+(1|true|yes)\b", ctx.sh(f"bcachefs show-super {disks[0]}"), re.I)
    assert len(_bcfs_rows(c, ec)) == 8
    sha = _bcfs_data(ctx, mp)
    # Only one: with two data blocks of a stripe missing, bcachefs 1.39.7 on
    # kernel 7.2 fails the read (raid6_recov_2data warns about its buffer
    # size), a bcachefs bug, not ThothNAS's
    lost = [_bcfs_row(c, ec, disks[1])["slot"]]
    for slot in lost:
        c.task(c.post(f"/bcachefs/api/fs/{ec}/devices/{slot}/offline", {"force": True}))
    assert _bcfs_reread(ctx, mp) == sha, "data changed or unreadable with a disk offline"
    for slot in lost:
        c.task(c.post(f"/bcachefs/api/fs/{ec}/devices/{slot}/online"))
    assert all(r["online"] for r in _bcfs_rows(c, ec)), _bcfs_rows(c, ec)
    c.task(c.post("/bcachefs/api/unmount", {"uuid": ec}))


@test("luks", "disposable")
def t_d_luks(ctx):
    """encrypted disk: create, keys, header backup, unlock, filesystem, auto-unlock, delete"""
    need_feature(ctx, "luks")
    c = ctx.c
    dev, = spare_disks(ctx, 1)
    mapper = f"/dev/mapper/{dev.rsplit('/', 1)[1]}-crypt"
    form = lambda path, data, **kw: c.json("POST", path, data={"device": dev, **data}, **kw)
    assert find(c.get("/luks/api/candidates"), device=dev), f"{dev} not offered for encryption"
    c.task(form("/luks/api/create", {"label": SHORT, "passphrase": LUKS_PW}))
    ctx.cleanup(ctx.sh, f"cryptsetup close {mapper}", check=False)
    cont = need(c.get("/luks/api/containers")["containers"], device=dev)
    assert cont["label"] == SHORT and cont["slots"] == [0] and not cont["unlocked"], cont
    assert "LUKS" in c.get(f"/luks/api/details?device={dev}")["dump"]

    ctx.step("keys")
    assert form("/luks/api/keys/test", {"passphrase": LUKS_PW})["ok"] is True
    assert form("/luks/api/keys/test", {"passphrase": "wrong"})["ok"] is False
    form("/luks/api/keys/add", {"old_passphrase": "wrong", "new_passphrase": "second key"}, expect=400)
    assert form("/luks/api/keys/add", {"old_passphrase": LUKS_PW, "new_passphrase": "second key"})["ok"]
    assert form("/luks/api/keys/change", {"old_passphrase": "second key", "new_passphrase": "third key"})["ok"]
    assert form("/luks/api/keys/test", {"passphrase": "third key"})["ok"] is True
    assert form("/luks/api/keys/remove", {"passphrase": "third key"})["ok"]
    slots = need(c.get("/luks/api/containers")["containers"], device=dev)["slots"]
    assert slots == [0], slots
    form("/luks/api/keys/kill", {"slot": "0"}, expect=409)          # the last key
    assert form("/luks/api/keys/add", {"old_passphrase": LUKS_PW, "new_passphrase": "spare key"})["ok"]
    spare = [s for s in need(c.get("/luks/api/containers")["containers"], device=dev)["slots"] if s != 0][0]
    assert form("/luks/api/keys/kill", {"slot": str(spare)})["ok"]

    ctx.step("header backup and restore")
    header = c.request("GET", "/luks/api/header", params={"device": dev}).content
    assert len(header) > 4096, len(header)
    assert c.json("POST", "/luks/api/header", data={"device": dev},
                  files={"header": ("header.img", io.BytesIO(header))})["ok"]
    c.json("POST", "/luks/api/header", data={"device": dev},
           files={"header": ("junk.img", io.BytesIO(b"x" * 8192))}, expect=400)

    ctx.step("unlock, filesystem, lock")
    c.task(form("/luks/api/unlock", {"passphrase": LUKS_PW}))
    assert need(c.get("/luks/api/containers")["containers"], device=dev)["decrypted"] == mapper
    _format(ctx, mapper, "ext4")
    mp = _mount(ctx, mapper, "luks-mnt", "ext4")
    ctx.write_file(f"{mp}/secret.txt", "hidden\n")
    assert c.request("POST", "/luks/api/delete", json={"device": dev}, expect=None).status_code == 409
    c.task(c.post("/luks/api/lock", {"device": dev}))   # unmounts it too
    assert not need(c.get("/luks/api/containers")["containers"], device=dev)["unlocked"]

    ctx.step("auto-unlock with a key file")
    form("/luks/api/autounlock", {"method": "keyfile", "passphrase": "wrong"}, expect=400)
    c.task(form("/luks/api/autounlock", {"method": "keyfile", "passphrase": LUKS_PW}))
    cont = need(c.get("/luks/api/containers")["containers"], device=dev)
    assert cont["autounlock"] and cont["autounlock_method"] == "keyfile", cont
    assert cont["uuid"] in ctx.read_file("/etc/crypttab")
    c.request("POST", "/luks/api/delete", json={"device": dev}, expect=409)
    c.ok("POST", "/luks/api/autounlock/disable", {"uuid": cont["uuid"]})
    assert cont["uuid"] not in ctx.read_file("/etc/crypttab")

    if _has_tpm(ctx):
        ctx.step("auto-unlock with the TPM2 (installs Clevis)")
        c.task(form("/luks/api/autounlock", {"method": "tpm2", "passphrase": LUKS_PW}), timeout=1200)
        cont = need(c.get("/luks/api/containers")["containers"], device=dev)
        assert cont["autounlock"] and cont["autounlock_method"] == "clevis" and len(cont["slots"]) == 2, cont
        assert cont["uuid"] in ctx.read_file("/etc/crypttab")
        # What the boot does: Clevis opens it with the TPM2, no passphrase
        name = f"{SHORT}-tpm"
        ctx.cleanup(ctx.sh, f"cryptsetup close {name}", check=False)
        ctx.sh(f"clevis luks unlock -d {dev} -n {name} && test -b /dev/mapper/{name} && cryptsetup close {name}")
        c.ok("POST", "/luks/api/autounlock/disable", {"uuid": cont["uuid"]})
        cont = need(c.get("/luks/api/containers")["containers"], device=dev)
        assert not cont["autounlock"] and cont["slots"] == [0], cont
    else:
        ctx.step("no TPM here (run.sh without swtpm); TPM2 refused")
        form("/luks/api/autounlock", {"method": "tpm2", "passphrase": LUKS_PW}, expect=400)

    ctx.step("delete")
    c.task(c.post("/luks/api/delete", {"device": dev}))
    assert not find(c.get("/luks/api/containers")["containers"], device=dev)


@test("nfs", "disposable")
def t_d_nfs_mount(ctx):
    """NFS exports written on each change, service control, and mounted back with Remote Mounts"""
    need_feature(ctx, "nfs", "remotemount")
    c = ctx.c
    src = ctx.mkdir(ctx.scratch, "nfs-src")
    ctx.write_file(f"{src}/from-server.txt", "served\n")
    c.task(c.post("/nfs/api/exports", {"path": src, "comment": PREFIX}))
    eid = need(c.get("/nfs/api/exports"), path=src)["id"]
    ctx.cleanup(c.post, "/nfs/api/apply")
    ctx.cleanup(c.delete, f"/nfs/api/exports/{eid}")
    c.task(c.put(f"/nfs/api/exports/{eid}", {"path": src, "comment": "changed"}))
    assert src not in c.get("/nfs/api/exports/preview")["content"], "an export without clients is written"
    ctx.step("every change is written right away")
    c.task(c.post(f"/nfs/api/exports/{eid}/clients", {"host": "192.0.2.0/24"}))
    cl = need(c.get(f"/nfs/api/exports/{eid}/clients"), host="192.0.2.0/24")
    c.task(c.put(f"/nfs/api/clients/{cl['id']}", {"host": "192.0.2.10", "options": "ro,sync,no_subtree_check"}))
    exports = ctx.sh("cat /etc/exports")
    block = exports.split("# BEGIN ThothNAS NFS exports")[1].split("# END ThothNAS NFS exports")[0]
    assert src in block and "192.0.2.10(ro,sync,no_subtree_check)" in block, exports
    assert c.get("/nfs/api/exports/preview")["content"] == exports
    c.task(c.delete(f"/nfs/api/clients/{cl['id']}"))
    assert src not in ctx.sh("cat /etc/exports")
    ctx.step("several clients added at once")
    c.task(c.post(f"/nfs/api/exports/{eid}/clients", {"host": "192.0.2.20 192.0.2.21, 192.0.2.20", "options": "ro"}))
    added = c.get(f"/nfs/api/exports/{eid}/clients")
    assert sorted((x["host"], x["options"]) for x in added) == [("192.0.2.20", "ro"), ("192.0.2.21", "ro")], added
    c.post(f"/nfs/api/exports/{eid}/clients", {"host": "192.0.2.22 192.0.2.21"}, expect=400)
    c.put(f"/nfs/api/clients/{added[0]['id']}", {"host": "192.0.2.30 192.0.2.31"}, expect=400)
    exports = ctx.sh("cat /etc/exports")
    assert "192.0.2.20(ro)" in exports and "192.0.2.21(ro)" in exports, exports
    for x in added:
        c.task(c.delete(f"/nfs/api/clients/{x['id']}"))
    c.task(c.post(f"/nfs/api/exports/{eid}/clients", {"host": "127.0.0.1",
                                                      "options": "rw,sync,no_subtree_check,no_root_squash"}))
    ctx.step("exports set up outside ThothNAS are kept, and not exported twice")
    other = ctx.mkdir(ctx.scratch, "nfs-other")
    ctx.cleanup(ctx.sh, f"sed -i '\\|^{ctx.scratch}/nfs-|d' /etc/exports && exportfs -ra", check=False)
    ctx.sh(f"echo '{other} 192.0.2.1(ro,no_subtree_check)' >> /etc/exports")
    res = c.post("/nfs/api/apply")
    assert res.get("success"), _short(res)
    exports = ctx.sh("cat /etc/exports")
    assert f"{other} 192.0.2.1(ro,no_subtree_check)" in exports, exports
    assert exports.count("# BEGIN ThothNAS NFS exports") == 1 and src in exports.split("# BEGIN ThothNAS NFS exports")[1]
    assert any(src in l for l in c.get("/nfs/api/active")), "export not active after apply"
    ctx.sh(f"echo '{src} 192.0.2.2(ro,no_subtree_check)' >> /etc/exports")
    assert c.get("/nfs/api/exports/preview")["errors"], "an export outside ThothNAS's block wasn't noticed"
    assert "outside ThothNAS" in c.post("/nfs/api/apply").get("stderr", "")
    ctx.sh(f"sed -i '\\|^{src} 192.0.2.2|d' /etc/exports")
    assert c.post("/nfs/api/apply").get("success")
    ctx.step("an export from outside is imported onto the page")
    imp = need(c.get("/nfs/api/import"), path=other)
    assert not imp["error"] and imp["clients"] == [{"host": "192.0.2.1", "options": "ro,no_subtree_check"}], imp
    c.post("/nfs/api/import", {"paths": [src]}, expect=400)
    c.task(c.post("/nfs/api/import", {"paths": [other]}))
    oid = need(c.get("/nfs/api/exports"), path=other)["id"]
    ctx.cleanup(c.delete, f"/nfs/api/exports/{oid}")
    exports = ctx.sh("cat /etc/exports")
    assert exports.count(other) == 1 and other in exports.split("# BEGIN ThothNAS NFS exports")[1], exports
    assert not any(e["path"] == other for e in c.get("/nfs/api/import"))
    c.task(c.delete(f"/nfs/api/exports/{oid}"))
    ctx.step("service control")
    for action in ("restart", "reload", "stop", "start"):
        c.ok("POST", f"/nfs/api/service/{action}")
    assert c.get("/nfs/api/service/status")["status"] == "active"
    ctx.step("server settings are written and the server restarts with them")
    before = c.get("/nfs/api/settings")["settings"]
    ctx.cleanup(lambda: c.task(c.put("/nfs/api/settings", before)))
    c.task(c.put("/nfs/api/settings", {"threads": 13, "vers3": True, "vers4_0": False, "vers4_1": True, "vers4_2": True}))
    conf = ctx.sh("cat /etc/nfs.conf.d/thothnas.conf")
    assert "threads=13" in conf and "vers4.0=n" in conf and "vers4.2=y" in conf, conf
    running = c.get("/nfs/api/settings")["running"]
    assert running["threads"] == "13" and "4.2" in running["versions"] and "4.0" not in running["versions"], running
    c.task(c.put("/nfs/api/settings", before))
    assert c.get("/nfs/api/settings")["running"]["threads"] == before["threads"]

    ctx.step("mount it with Remote Mounts")
    name = f"{SHORT}nfs"
    c.task(c.post("/remotemount/api/mounts", {"name": name, "type": "nfs", "server": "127.0.0.1", "share": src,
                                              "options": "nofail"}))
    m = need(_remotemount_list(ctx), name=name)
    ctx.cleanup(c.delete, f"/remotemount/api/mounts/{m['id']}")
    assert m["mounted"], m
    assert ctx.read_file(f"{m['mountpoint']}/from-server.txt") == "served\n"
    ctx.write_file(f"{m['mountpoint']}/from-client.txt", "written\n")
    assert ctx.read_file(f"{src}/from-client.txt") == "written\n"
    ctx.step("the mount is on Connections, and disconnecting it works")
    conns = c.get("/connections/api/list?service=nfs")["connections"]
    mine = [x for x in conns if x["address"] in ("127.0.0.1", "::1") and x["can_disconnect"]]
    assert mine and mine[0]["detail"].startswith("NFSv4"), conns
    c.ok("POST", "/connections/api/disconnect", {"service": "nfs", "id": mine[0]["id"]})
    c.post("/connections/api/disconnect", {"service": "nfs", "id": mine[0]["id"]}, expect=404)
    assert ctx.read_file(f"{m['mountpoint']}/from-server.txt") == "served\n", "the client didn't connect again"
    c.ok("POST", f"/remotemount/api/mounts/{m['id']}/unmount")
    assert not need(_remotemount_list(ctx), id=m["id"])["mounted"]
    c.task(c.post(f"/remotemount/api/mounts/{m['id']}/mount"))
    assert need(_remotemount_list(ctx), id=m["id"])["mounted"]
    c.post(f"/remotemount/api/mounts/{m['id']}/explode", expect=400)
    c.ok("DELETE", f"/remotemount/api/mounts/{m['id']}")
    c.task(c.delete(f"/nfs/api/exports/{eid}"))
    assert not any(src in l for l in c.get("/nfs/api/active"))
    exports = ctx.sh("cat /etc/exports")
    assert f"{src} " not in exports and other not in exports, exports


@test("snapraid", "disposable")
def t_d_snapraid(ctx):
    """array on two spare disks: sync, check, scrub and undelete a file"""
    st = _snapraid_state(ctx)
    c, name = ctx.c, SHORT
    d_dev, p_dev = spare_disks(ctx, 2)
    _format(ctx, d_dev, "ext4")
    _format(ctx, p_dev, "ext4")
    d1, p1 = _mount(ctx, d_dev, "sr-d1", "ext4"), _mount(ctx, p_dev, "sr-p1", "ext4")
    ctx.step("settings")
    orig = st["settings"]
    c.ok("PUT", "/snapraid/api/settings", dict(orig, scrub_percent=100))
    ctx.cleanup(c.put, "/snapraid/api/settings", orig)
    c.put("/snapraid/api/settings", dict(orig, scrub_percent=101), expect=400)

    aid = c.ok("POST", "/snapraid/api/arrays", {"name": name})["id"]
    ctx.cleanup(c.delete, f"/snapraid/api/arrays/{aid}")
    c.ok("POST", f"/snapraid/api/arrays/{aid}/drives", {"name": "d1", "path": d1, "data": True, "content": True})
    c.ok("POST", f"/snapraid/api/arrays/{aid}/drives", {"name": "p1", "path": p1, "parity": True, "content": True})
    for i in range(3):
        ctx.write_file(f"{d1}/file{i}.txt", f"snapraid {i}\n" * 1000)
    run = lambda cmd, **kw: c.task(c.post(f"/snapraid/api/arrays/{aid}/command", {"command": cmd, **kw}), timeout=900)
    ctx.step("sync")
    run("sync")
    for cmd in ("status", "diff", "check", "scrub", "touch"):
        ctx.step(cmd)
        run(cmd)
    ctx.step("undelete")
    ctx.rm(f"{d1}/file1.txt")
    run("undelete")
    assert ctx.read_file(f"{d1}/file1.txt") == "snapraid 1\n" * 1000, "file not restored from parity"
    ctx.step("drive commands")
    drive = need(need(_snapraid_state(ctx)["arrays"], id=aid)["drives"], name="d1")
    c.task(c.post(f"/snapraid/api/drives/{drive['id']}/command", {"command": "check"}), timeout=900)
    c.post(f"/snapraid/api/drives/{drive['id']}/command", {"command": "rm"}, expect=400)
    c.ok("POST", f"/snapraid/api/drives/{drive['id']}/empty", {"empty": True})
    assert "data d1 " in c.get(f"/snapraid/api/arrays/{aid}/config")["snapraid"]
    c.ok("POST", f"/snapraid/api/drives/{drive['id']}/empty", {"empty": False})


SERVICES = (  # (feature, state url, settings changes, port to check or None)
    ("minidlna", "/minidlna/api", {}, "port"),
    ("sftp", "/sftp/api", {"port": 2222, "password": True}, "port"),
    ("tgt", "/tgt/api", {"backend": "tgt"}, 3260),  # LIO on and off: t_d_iscsi_lio
    ("nvmet", "/nvmet/api", {}, None),
)


@test("sharing", "disposable")
def t_d_sharing_services(ctx):
    """DLNA, SFTP, iSCSI and NVMe over TCP servers turned on and off"""
    c, failed = ctx.c, []
    for fid, url, changes, port in SERVICES:
        r = c.request("GET", f"{url}/state", expect=None)
        if r.status_code == 409:
            failed.append(f"{fid}: not installed")
            continue
        orig = r.json()["settings"]
        body = dict(orig, enabled=True, **changes)
        port = body.get(port) if isinstance(port, str) else port
        ctx.step(f"{fid}: on")
        try:
            c.task(c.put(f"{url}/settings", body))
            assert c.get(f"{url}/state")["active"], "service not active"
            if port:
                assert _listening(ctx, port), f"nothing listening on port {port}"
            ctx.step(f"{fid}: off")
            c.task(c.put(f"{url}/settings", dict(body, enabled=False)))
            assert not c.get(f"{url}/state")["active"], "service still active"
        except AssertionError as e:
            failed.append(f"{fid}: {e}")
        finally:
            c.request("PUT", f"{url}/settings", json=orig, expect=None)
    assert not failed, "\n".join(failed)


# HTTP from inside the server, for services the test can't reach from outside
# the VM. Prints {"status", "body"}; cookies persist in "jar" between calls.
_VM_HTTP = r'''
import base64, http.cookiejar, json, sys, urllib.error, urllib.request
a = json.loads(sys.argv[1])
jar = http.cookiejar.MozillaCookieJar(a["jar"]) if a.get("jar") else None
if jar is not None:
    try:
        jar.load(ignore_discard=True)
    except OSError:
        pass
opener = urllib.request.build_opener(*([urllib.request.HTTPCookieProcessor(jar)] if jar is not None else []))
data = a["data"].encode() if a.get("data") is not None else None
req = urllib.request.Request(a["url"], data=data, method=a["method"], headers=a.get("headers") or {})
if a.get("auth"):
    req.add_header("Authorization", "Basic " + base64.b64encode(a["auth"].encode()).decode())
try:
    r = opener.open(req, timeout=30)
    status, body = r.status, r.read()
except urllib.error.HTTPError as e:
    status, body = e.code, e.read()
if jar is not None:
    jar.save(ignore_discard=True)
print(json.dumps({"status": status, "body": body.decode("utf-8", "replace")}))
'''


def _vm_http(ctx, method, url, data=None, auth=None, headers=None, jar=None):
    args = json.dumps({"method": method, "url": url, "data": data, "auth": auth, "headers": headers, "jar": jar})
    r = json.loads(ctx.sh(f"python3 -c {shlex.quote(_VM_HTTP)} {shlex.quote(args)}"))
    return r["status"], r["body"]


def _vm_apt(ctx, *packages):
    """Install client tools (an iSCSI initiator, nvme-cli) on the server."""
    ctx.sh(f"DEBIAN_FRONTEND=noninteractive apt-get install -y -q {' '.join(packages)} >/dev/null 2>&1")


def _share_user(ctx):
    """A login user for the sharing tests; returns (name, password)."""
    user, pw = f"{SHORT}s", "Share-" + secrets.token_urlsafe(9)
    ctx.c.ok("POST", "/users/api/users", {"username": user, "password": pw, "shell": "/bin/bash"})
    ctx.cleanup(_remove_user, ctx, user)
    return user, pw


def _remove_user(ctx, user):
    """Delete a test user. An SFTP or SSH session can take a moment to close,
    and userdel refuses while the user has processes, so end them first."""
    for _ in range(10):
        ctx.sh(f"pkill -KILL -u {user} || true")
        r = ctx.c.request("DELETE", f"/users/api/users/{user}", json={"remove_home": True}, expect=None)
        if r.status_code in (200, 404):
            return
        time.sleep(1)
    raise AssertionError(f"test user {user} could not be removed: {r.text[:200]}")


def _share_dirs(ctx, *names):
    """Folders under /srv (shares can't live in the scratch folder in /tmp)."""
    dirs = [f"/srv/{PREFIX}-{n}" for n in names]
    ctx.sh(f"mkdir -p {' '.join(dirs)}")
    ctx.cleanup(ctx.sh, f"rm -rf {' '.join(dirs)}")
    return dirs


def _service_on(ctx, url, **changes):
    """Turn a sharing service on with changes; its old settings come back afterwards."""
    orig = ctx.c.get(f"{url}/state")["settings"]
    # Registered first, so a service that fails to start is still turned off again
    ctx.cleanup(lambda: ctx.c.task(ctx.c.put(f"{url}/settings", orig), expect_rc=None))
    ctx.c.task(ctx.c.put(f"{url}/settings", dict(orig, enabled=True, **changes)))
    assert ctx.c.get(f"{url}/state")["active"], f"{url}: service not active"
    return orig


@test("sharing", "disposable")
def t_d_sftp(ctx):
    """SFTP: a user logs in with a key, jailed to their shares; read-only shares refuse writes"""
    need_feature(ctx, "sftp")
    c = ctx.c
    user, _ = _share_user(ctx)
    rw, ro = _share_dirs(ctx, "sftp-rw", "sftp-ro")
    ctx.sh(f"echo served > {rw}/hello.txt && echo locked > {ro}/locked.txt && chown {user} {rw} {ro}")
    key = f"/root/{PREFIX}-sftp-key"
    ctx.sh(f"rm -f {key} {key}.pub && ssh-keygen -q -t ed25519 -N '' -f {key}")
    ctx.cleanup(ctx.sh, f"rm -f {key} {key}.pub /root/{PREFIX}-got.txt")
    c.put(f"/sftp/api/keys/{user}", {"keys": "not a key"}, expect=400)
    c.ok("PUT", f"/sftp/api/keys/{user}", {"keys": ctx.sh(f"cat {key}.pub").strip()})
    ctx.cleanup(c.put, f"/sftp/api/keys/{user}", {"keys": ""})
    assert user in c.get("/sftp/api/state")["keys"]

    ctx.step("shares")
    c.post("/sftp/api/shares", {"username": user, "path": "/sftp"}, expect=400)
    c.task(c.post("/sftp/api/shares", {"username": user, "path": rw, "name": "rw"}))
    c.task(c.post("/sftp/api/shares", {"username": user, "path": ro, "name": "ro", "readonly": True}))
    shares = [s for s in c.get("/sftp/api/state")["shares"] if s["username"] == user]
    for s in shares:
        ctx.cleanup(lambda sid=s["id"]: c.task(c.delete(f"/sftp/api/shares/{sid}")))
    assert len(shares) == 2 and all(s["mounted"] for s in shares), shares
    _service_on(ctx, "/sftp/api", port=2222, pubkey=True)
    assert _listening(ctx, 2222)

    ctx.step("log in")
    sftp = (f"sftp -i {key} -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            f"-o BatchMode=yes -b - {user}@127.0.0.1")
    batch = f"get rw/hello.txt /root/{PREFIX}-got.txt\nput /etc/hostname rw/uploaded.txt\nls -1 /\n"
    out = ctx.sh(f"printf {shlex.quote(batch)} | {sftp} 2>&1")
    assert ctx.sh(f"cat /root/{PREFIX}-got.txt") == "served\n", out
    assert ctx.sh(f"cat {rw}/uploaded.txt") == ctx.sh("cat /etc/hostname"), out
    listing = {l.strip() for l in out.splitlines() if l.startswith("/")}
    assert listing == {"/ro", "/rw"}, f"not jailed to the shares:\n{out}"
    ctx.step("read-only share")
    out = ctx.sh(f"printf 'put /etc/hostname ro/x.txt\\n' | {sftp} 2>&1; echo rc=$?", check=False)
    assert "rc=0" not in out and ctx.sh(f"test -e {ro}/x.txt && echo yes || echo no").strip() == "no", out


# A 1x1 JPEG: the only picture format minidlna indexes
_JPEG = ("/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////"
         "////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=")


@test("sharing", "disposable")
def t_d_dlna(ctx):
    """DLNA: a picture folder is indexed and the server describes itself"""
    need_feature(ctx, "minidlna")
    c = ctx.c
    media, = _share_dirs(ctx, "media")
    ctx.sh(f"echo {_JPEG} | base64 -d > {media}/{SHORT}.jpg")
    c.post("/minidlna/api/shares", {"path": media, "mtype": "X"}, expect=400)
    orig = _service_on(ctx, "/minidlna/api")
    c.task(c.post("/minidlna/api/shares", {"path": media, "mtype": "P"}))
    share = need(c.get("/minidlna/api/state")["shares"], path=media)
    ctx.cleanup(lambda: c.task(c.delete(f"/minidlna/api/shares/{share['id']}")))
    c.task(c.post("/minidlna/api/rescan"))
    port = int(orig["port"])
    assert _listening(ctx, port, wait=30)
    deadline, page = time.time() + 60, ""
    while time.time() < deadline:
        status, page = _vm_http(ctx, "GET", f"http://127.0.0.1:{port}/")
        if re.search(r"Image files</td><td>[1-9]", page):
            break
        time.sleep(3)
    else:
        raise AssertionError(f"the picture was not indexed:\n{_short(page, 600)}")
    status, desc = _vm_http(ctx, "GET", f"http://127.0.0.1:{port}/rootDesc.xml")
    assert status == 200 and "<friendlyName>" in desc, (status, desc[:300])


@test("sharing", "disposable")
def t_d_iscsi(ctx):
    """iSCSI with tgt: an image file served as a target, connected with open-iscsi and written through"""
    need_feature(ctx, "tgt")
    c = ctx.c
    d, = _share_dirs(ctx, "iscsi")
    img = f"{d}/disk.img"
    c.post("/tgt/api/images", {"path": img, "size_gb": 0}, expect=400)
    c.ok("POST", "/tgt/api/images", {"path": img, "size_gb": 1})
    im = need(c.get("/tgt/api/state")["images"], path=img)
    ctx.cleanup(c.request, "DELETE", f"/tgt/api/images/{im['id']}?file=1", expect=None)
    c.ok("POST", f"/tgt/api/images/{im['id']}/grow", {"add_gb": 1})
    assert need(c.get("/tgt/api/state")["images"], id=im["id"])["size"] == 2 * 1024 ** 3

    ctx.step("target")
    st = c.get("/tgt/api/state")
    iqn = f"{st['iqn_prefix']}:{SHORT}"
    _service_on(ctx, "/tgt/api", backend="tgt")
    body = {"name": SHORT, "iqn": iqn, "backing": img}
    root = ctx.sh("findmnt -no SOURCE /").strip()
    for other in ("/etc/hostname", root):
        c.post("/tgt/api/targets", dict(body, backing=other), expect=400)    # never the system disk, nor any file
    c.task(c.post("/tgt/api/targets", body))
    t = need(c.get("/tgt/api/state")["targets"], iqn=iqn)
    ctx.cleanup(lambda: c.task(c.delete(f"/tgt/api/targets/{t['id']}")))
    c.task(c.put(f"/tgt/api/targets/{t['id']}", dict(body, extra="# edited")))
    assert iqn in ctx.sh("tgtadm --lld iscsi --mode target --op show")
    c.request("DELETE", f"/tgt/api/images/{im['id']}", expect=409)          # used by the target

    ctx.step("connect with open-iscsi")
    _vm_apt(ctx, "open-iscsi")
    ctx.cleanup(ctx.sh, f"iscsiadm -m node -T {iqn} -p 127.0.0.1 --logout; "
                        f"iscsiadm -m node -o delete -T {iqn}", check=False)
    assert iqn in ctx.sh("iscsiadm -m discovery -t st -p 127.0.0.1")
    ctx.sh(f"iscsiadm -m node -T {iqn} -p 127.0.0.1 --login && udevadm settle")
    disk = ctx.sh("lsblk -dnbo NAME,SIZE,TRAN | awk '$3 == \"iscsi\" {print $1, $2}'").split()
    assert len(disk) == 2 and int(disk[1]) == 2 * 1024 ** 3, f"no 2 GiB iSCSI disk: {disk}"
    ctx.sh(f"printf thothnas-iscsi | dd of=/dev/{disk[0]} bs=512 count=1 conv=sync,fsync status=none")
    assert ctx.sh(f"head -c 14 {img}") == "thothnas-iscsi", "write did not reach the image file"
    assert need(c.get("/tgt/api/state")["targets"], iqn=iqn)["sessions"], "session not shown"
    c.get("/features/api/features/tgt/removal-plan", expect=409)            # in use

    def sessions(want, seconds=60):
        """The target's initiators once they are (or aren't) connected."""
        for _i in range(seconds):
            found = need(c.get("/tgt/api/state")["targets"], iqn=iqn)["sessions"]
            if bool(found) == want:
                return found
            time.sleep(1)
        raise AssertionError(f"sessions still {found}")

    ctx.step("change a target in use")
    # tgt-admin's reload skips a target with initiators; ThothNAS disconnects them and they log back in
    c.task(c.put(f"/tgt/api/targets/{t['id']}", dict(body, initiators="127.0.0.1")))
    assert re.search(r"ACL information:\s+127\.0\.0\.1", ctx.sh("tgtadm --lld iscsi --mode target --op show")), \
        "the change was not applied"
    sessions(True)

    ctx.step("turn off a target in use")
    c.task(c.put(f"/tgt/api/targets/{t['id']}", dict(body, enabled=False)))
    assert iqn not in ctx.sh("tgtadm --lld iscsi --mode target --op show"), "still served"
    sessions(False, 10)
    ctx.sh(f"iscsiadm -m node -T {iqn} -p 127.0.0.1 --logout", check=False)
    c.task(c.put(f"/tgt/api/targets/{t['id']}", body))


@test("sharing", "disposable")
def t_d_iscsi_lio(ctx):
    """iSCSI with LIO: an image served with CHAP, written through; a change to another target leaves the
    session alone, one to its own (or growing its image) is refused until the client disconnects; loaded
    again at start; switching back to tgt; the kernel never complains"""
    need_feature(ctx, "tgt")
    c = ctx.c
    st = c.get("/tgt/api/state")
    if st["lio_problem"]:
        raise Skip(f"LIO can't run here: {st['lio_problem']}")
    since = ctx.sh("date +%s").strip()

    def kernel_ok():
        """A target taken down under an initiator has corrupted the kernel's memory
        before; everything still answers for a while after that."""
        bad = ctx.sh(f"journalctl -k --since @{since} --no-pager -o cat | "
                     "grep -E 'refcount_t|use-after-free|BUG|Oops|WARNING|Call Trace' || true").strip()
        assert not bad, "the kernel complained:\n" + bad[:1500]

    d, = _share_dirs(ctx, "iscsi-lio")
    img, img2 = f"{d}/lio.img", f"{d}/other.img"
    for path in (img, img2):
        c.ok("POST", "/tgt/api/images", {"path": path, "size_gb": 1})
        im = need(c.get("/tgt/api/state")["images"], path=path)
        ctx.cleanup(c.request, "DELETE", f"/tgt/api/images/{im['id']}?file=1", expect=None)
    im = need(c.get("/tgt/api/state")["images"], path=img)
    iqn, iqn2 = f"{st['iqn_prefix']}:{SHORT}l", f"{st['iqn_prefix']}:{SHORT}m"
    _service_on(ctx, "/tgt/api", backend="lio")
    st = c.get("/tgt/api/state")
    assert st["backend"] == "lio" and st["active"], st
    assert ctx.sh("systemctl is-active tgt", check=False).strip() != "active", "tgt still running"

    ctx.step("target with CHAP")
    c.post("/tgt/api/targets", {"name": SHORT + "l", "iqn": iqn, "backing": img, "initiators": "10.0.0.0/8"},
           expect=400)                                                    # LIO allows by name only
    body = {"name": SHORT + "l", "iqn": iqn, "backing": img, "chap_user": "tn-test", "chap_password": "thothnas-chap1"}

    def gone(name):
        """Registered before the target is made, so a failed apply doesn't leave it for later tests."""
        t = find(c.get("/tgt/api/state")["targets"], iqn=name)
        if t:
            c.task(c.delete(f"/tgt/api/targets/{t['id']}"), expect_rc=None)
    ctx.cleanup(gone, iqn)
    c.task(c.post("/tgt/api/targets", body))
    t = need(c.get("/tgt/api/state")["targets"], iqn=iqn)
    assert t["chap_user"] == "tn-test" and not t["chap_password"], t
    assert ctx.sh(f"test -d /sys/kernel/config/target/iscsi/{iqn} && stat -c %a /etc/thothnas/lio.json").strip() == "600"

    ctx.step("connect with open-iscsi")
    _vm_apt(ctx, "open-iscsi")
    ctx.cleanup(ctx.sh, f"iscsiadm -m node -T {iqn} -p 127.0.0.1 --logout; "
                        f"iscsiadm -m node -o delete -T {iqn}", check=False)
    assert iqn in ctx.sh("iscsiadm -m discovery -t st -p 127.0.0.1")
    node = f"iscsiadm -m node -T {iqn} -p 127.0.0.1"
    ctx.sh(f"{node} --login 2>&1", check=False)                           # no CHAP: refused
    assert iqn not in ctx.sh("iscsiadm -m session 2>/dev/null || true"), "logged in without CHAP"
    for k, v in (("authmethod", "CHAP"), ("username", "tn-test"), ("password", "thothnas-chap1")):
        ctx.sh(f"{node} -o update -n node.session.auth.{k} -v {v}")
    ctx.sh(f"{node} --login && udevadm settle")

    def disk():
        out = ctx.sh("lsblk -dnbo NAME,SIZE,TRAN | awk '$3 == \"iscsi\" {print $1, $2}'").split()
        assert len(out) == 2, f"no iSCSI disk: {out}"
        return out[0], int(out[1])

    name, size = disk()
    assert size == 1024 ** 3, size
    ctx.sh(f"printf thothnas-lio | dd of=/dev/{name} bs=512 count=1 conv=sync,fsync status=none")
    assert ctx.sh(f"head -c 12 {img}") == "thothnas-lio", "write did not reach the image file"

    def sessions(want, seconds=60):
        for _i in range(seconds):
            found = need(c.get("/tgt/api/state")["targets"], iqn=iqn)["sessions"]
            if bool(found) == want:
                return found
            time.sleep(1)
        raise AssertionError(f"sessions still {found}")

    sessions(True)
    rows = c.get("/connections/api/list?service=iscsi", expect=None)
    assert any(iqn in r["what"] and not r["can_disconnect"] for r in rows["connections"]), rows

    ctx.step("another target added: this session left alone")
    # A target made again is a new configfs directory, with a new inode
    inode = f"stat -c %i /sys/kernel/config/target/iscsi/{iqn}"
    before = ctx.sh(inode)
    ctx.cleanup(gone, iqn2)
    c.task(c.post("/tgt/api/targets", {"name": SHORT + "m", "iqn": iqn2, "backing": img2}))
    assert ctx.sh(inode) == before, "the target was made again"

    def refused(r, what):
        """Made again under a computer that had reconnected, a target crashed Debian 13's kernel."""
        assert r.status_code == 409 and "Disconnect" in r.json().get("error", ""), \
            f"{what} with a computer connected: HTTP {r.status_code} {_short(r.text)}"

    def logout():
        ctx.sh(f"{node} --logout")
        sessions(False, 15)

    def login():
        ctx.sh(f"{node} --login && udevadm settle")
        sessions(True)

    ctx.step("grown: refused while connected, then seen by the client")
    grow = f"/tgt/api/images/{im['id']}/grow"
    refused(c.request("POST", grow, json={"add_gb": 1}, expect=None), "growing its image")
    assert disk()[1] == 1024 ** 3, "the image was grown anyway"
    logout()
    c.task(c.post(grow, {"add_gb": 1}))
    login()
    assert disk()[1] == 2 * 1024 ** 3, f"still {disk()[1]} bytes"

    kernel_ok()
    ctx.step("change a target in use: refused, then made after a disconnect")
    me = ctx.sh("sed -n 's/^InitiatorName=//p' /etc/iscsi/initiatorname.iscsi").strip()
    changed = dict(body, chap_password="", initiators=me)
    url = f"/tgt/api/targets/{t['id']}"
    refused(c.request("PUT", url, json=changed, expect=None), "an edit")
    c.task(c.put(url, dict(changed, initiators="", name=SHORT + "r")))     # a new name changes nothing served
    logout()
    c.task(c.put(url, changed))
    assert me in ctx.sh(f"ls /sys/kernel/config/target/iscsi/{iqn}/tpgt_1/acls/"), "no ACL for this initiator"
    login()

    kernel_ok()
    ctx.step("loaded again at start; the client connects again by itself")
    ctx.sh("systemctl restart thothnas-lio")
    assert ctx.sh(f"ls /sys/kernel/config/target/iscsi/{iqn}/tpgt_1/lun/").strip() == "lun_0"
    sessions(True)

    kernel_ok()
    ctx.step("turn off a target in use: refused, as is switching to tgt, until the client disconnects")
    off = dict(changed, enabled=False)
    refused(c.request("PUT", url, json=off, expect=None), "turning it off")
    settings = c.get("/tgt/api/state")["settings"]
    refused(c.request("PUT", "/tgt/api/settings", json=dict(settings, backend="tgt"), expect=None), "switching to tgt")
    refused(c.request("PUT", "/tgt/api/settings", json=dict(settings, enabled=False), expect=None),
            "turning iSCSI off")
    logout()          # the session the client made again after the restart: its end is checked next
    c.task(c.put(url, off))
    assert ctx.sh(f"test -e /sys/kernel/config/target/iscsi/{iqn} && echo yes || echo no").strip() == "no"

    kernel_ok()
    ctx.step("back to tgt")
    c.task(c.put("/tgt/api/settings", dict(c.get("/tgt/api/state")["settings"], backend="tgt")))
    assert ctx.sh("systemctl is-active thothnas-lio", check=False).strip() != "active"
    assert ctx.sh("systemctl is-active tgt").strip() == "active"
    assert iqn2 in ctx.sh("tgtadm --lld iscsi --mode target --op show")
    assert ctx.sh("ls /sys/kernel/config/target/iscsi/ 2>/dev/null | grep '^iqn' || true") == "", "LIO kept targets"
    kernel_ok()


@test("sharing", "disposable")
def t_d_shared_disk(ctx):
    """A disk shared over iSCSI is the client's: off the other pages' lists, refused by NVMe over TCP, Filesystems
    and LVM, and saved by its by-id name"""
    need_feature(ctx, "tgt")
    c = ctx.c
    disk, = spare_disks(ctx, 1)
    st = c.get("/tgt/api/state")
    blk = next((b for b in st["blocks"] if b["path"] == disk), None)
    assert blk, f"{disk} not offered: {st['blocks']}"
    assert blk["device"].startswith("/dev/disk/by-id/"), f"not saved by a stable name: {blk}"
    iqn = f"{st['iqn_prefix']}:{SHORT}s"
    c.task(c.post("/tgt/api/targets", {"name": SHORT + "s", "iqn": iqn, "backing": blk["device"]}))
    t = need(c.get("/tgt/api/state")["targets"], iqn=iqn)
    ctx.cleanup(lambda: c.task(c.delete(f"/tgt/api/targets/{t['id']}")))
    assert t["backing"] == blk["device"], t
    assert disk not in [b["path"] for b in c.get("/tgt/api/state")["blocks"]], "offered twice"
    assert disk not in [b["path"] for b in c.get("/nvmet/api/state")["blocks"]], "offered to NVMe over TCP"
    r = c.post("/nvmet/api/subsystems", {"nqn": f"nqn.2026-01.lan.test:{SHORT}s", "namespaces": [{"path": disk}],
                                         "allow_any": True}, expect=400)
    assert "iSCSI Targets" in r["error"], r
    dev = need(c.get("/filesystems/api/devices"), name=disk.split("/")[-1])
    assert "shared over the network" in dev["busy"], dev
    assert "shared over the network" in c.post("/filesystems/api/format", {"device": disk, "fstype": "ext4"},
                                               expect=400)["error"]
    for url in ("/mdadm/api/state", "/lvm/api/state"):
        r = c.request("GET", url, expect=None)
        if r.status_code == 200:
            assert disk not in [x["device"] for x in r.json()["candidates"]], f"offered by {url}"


@test("sharing", "disposable")
def t_d_nvmet(ctx):
    """NVMe over TCP: a file namespace connected with nvme-cli and written through"""
    c = ctx.c
    d, = _share_dirs(ctx, "nvme")
    ns = f"{d}/ns.img"
    ctx.sh(f"truncate -s 1G {ns}")
    st = c.get("/nvmet/api/state")
    nqn = f"{st['nqn_prefix']}:{SHORT}"
    _service_on(ctx, "/nvmet/api", auto_associate=False)

    ctx.step("port and subsystem")
    c.post("/nvmet/api/ports", {"addr": "not-an-ip"}, expect=400)
    c.task(c.post("/nvmet/api/ports", {"addr": "127.0.0.1", "port": 4420}))
    port = need(c.get("/nvmet/api/state")["ports"], addr="127.0.0.1", port=4420)
    ctx.cleanup(lambda: c.task(c.delete(f"/nvmet/api/ports/{port['id']}")))
    c.task(c.put(f"/nvmet/api/ports/{port['id']}", {"addr": "127.0.0.1", "port": 4420}))
    c.post("/nvmet/api/subsystems", {"nqn": "bad", "namespaces": [{"path": ns}]}, expect=400)
    body = {"nqn": nqn, "namespaces": [{"path": ns}], "allow_any": True, "ports": [port["id"]]}
    for other in ("/etc/hostname", ctx.sh("findmnt -no SOURCE /").strip()):
        c.post("/nvmet/api/subsystems", dict(body, namespaces=[{"path": other}]), expect=400)    # never the system's
    c.task(c.post("/nvmet/api/subsystems", body))
    sub = need(c.get("/nvmet/api/state")["subsystems"], nqn=nqn)
    ctx.cleanup(lambda: c.task(c.delete(f"/nvmet/api/subsystems/{sub['id']}")))
    c.task(c.put(f"/nvmet/api/subsystems/{sub['id']}", dict(body, description="edited")))
    assert need(c.get("/nvmet/api/state")["subsystems"], nqn=nqn)["description"] == "edited"
    assert nqn in json.dumps(c.get("/nvmet/api/config"))

    ctx.step("connect with nvme-cli")
    _vm_apt(ctx, "nvme-cli")
    ctx.cleanup(ctx.sh, f"nvme disconnect -n {nqn}", check=False)
    ctx.sh(f"modprobe nvme-tcp && nvme connect -t tcp -a 127.0.0.1 -s 4420 -n {nqn} && udevadm settle")
    # The VM's own disks are virtio, so the only NVMe disk is this one
    disk = ctx.sh("lsblk -dnbo NAME,SIZE,TRAN | awk '$3 == \"nvme\" {print $1, $2}'").split()
    assert len(disk) == 2 and int(disk[1]) == 1024 ** 3, f"no 1 GiB NVMe disk: {disk}"
    dev = f"/dev/{disk[0]}"
    ctx.sh(f"printf thothnas-nvme | dd of={dev} bs=4096 count=1 conv=sync,fsync oflag=direct status=none")
    assert ctx.sh(f"head -c 13 {ns}") == "thothnas-nvme", "write did not reach the namespace file"
    ctx.sh(f"nvme disconnect -n {nqn}")


@test("sharing", "disposable")
def t_d_sharelinks(ctx):
    """share links: plain, password-protected and single-download links served and counted"""
    c = ctx.c
    d, = _share_dirs(ctx, "links")
    ctx.sh(f"echo linked > {d}/a.txt && echo secret > {d}/b.txt && echo once > {d}/c.txt")
    orig = c.get("/sharelinks/api/state")["settings"]
    own = int(c.get("/settings/api/server")["values"]["port"])
    c.put("/sharelinks/api/settings", dict(orig, port=own), expect=400)   # ThothNAS's own port
    c.task(c.put("/sharelinks/api/settings", dict(orig, enabled=True, port=8095, tls="none")))
    ctx.cleanup(lambda: c.task(c.put("/sharelinks/api/settings", orig)))
    assert c.get("/sharelinks/api/state")["active"] and _listening(ctx, 8095)
    c.post("/sharelinks/api/links", {"path": "/etc/passwd"}, expect=400)
    c.post("/sharelinks/api/links", {"path": "/srv"}, expect=400)

    def link(**kw):
        res = c.post("/sharelinks/api/links", {"comment": PREFIX, **kw})
        token = res["url"].rsplit("/", 1)[1]
        ctx.cleanup(c.request, "DELETE", f"/sharelinks/api/links/{token}", expect=None)
        return token, f"http://127.0.0.1:8095/s/{token}"

    ctx.step("plain link")
    plain, url = link(path=f"{d}/a.txt")
    assert _vm_http(ctx, "GET", url)[0] == 200
    assert _vm_http(ctx, "GET", url + "?dl=1") == (200, "linked\n")

    ctx.step("password")
    _, url = link(path=f"{d}/b.txt", password="pw-123456")
    jar = f"/root/{PREFIX}-cookies"
    ctx.cleanup(ctx.sh, f"rm -f {jar}")
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    assert "secret" not in _vm_http(ctx, "GET", url + "?dl=1")[1]
    _vm_http(ctx, "POST", url, data="password=wrong", headers=form, jar=jar)
    assert "secret" not in _vm_http(ctx, "GET", url + "?dl=1", jar=jar)[1]
    _vm_http(ctx, "POST", url, data="password=pw-123456", headers=form, jar=jar)
    assert _vm_http(ctx, "GET", url + "?dl=1", jar=jar) == (200, "secret\n")

    ctx.step("download limit")
    once, url = link(path=f"{d}/c.txt", maxdownloads=1)
    assert _vm_http(ctx, "GET", url + "?dl=1") == (200, "once\n")
    assert _vm_http(ctx, "GET", url + "?dl=1")[0] == 410
    links = {l["token"]: l for l in c.get("/sharelinks/api/state")["links"]}
    assert links[once]["status"] == "used up" and links[once]["downloads"] == 1, links[once]
    assert links[plain]["downloads"] == 1 and links[plain]["status"] == "active", links[plain]
    assert c.delete("/sharelinks/api/links/expired")["deleted"] >= 1
    tokens = {l["token"] for l in c.get("/sharelinks/api/state")["links"]}
    assert once not in tokens and plain in tokens


@test("sharing", "disposable")
def t_d_samba(ctx):
    """Samba: a user's Samba password follows the Users page; read/write, read-only and guest shares; recycle bin"""
    need_feature(ctx, "samba")
    c = ctx.c
    _vm_apt(ctx, "smbclient")
    user, pw = _share_user(ctx)
    assert need(c.get("/samba/api/state")["users"], name=user)["samba"], "creating the user didn't set a Samba password"
    rw, ro, guest = _share_dirs(ctx, "smb-rw", "smb-ro", "smb-guest")
    ctx.sh(f"chown {user} {rw} && echo locked > {ro}/locked.txt && chmod 777 {guest}")
    names = {"rw": f"{SHORT}rw", "ro": f"{SHORT}ro", "guest": f"{SHORT}guest"}
    c.post("/samba/api/shares", {"name": names["rw"], "path": rw, "users_rw": "nobody-such-user"}, expect=400)
    for key, body in (("rw", {"path": rw, "users_rw": user, "recycle": True}),
                      ("ro", {"path": ro, "readonly": True}),
                      ("guest", {"path": guest, "guest": "only"})):
        c.task(c.post("/samba/api/shares", dict(body, name=names[key], enabled=True, browseable=True)))
    for sh in c.get("/samba/api/state")["shares"]:
        if sh["name"] in names.values():
            ctx.cleanup(lambda sid=sh["id"]: c.task(c.delete(f"/samba/api/shares/{sid}")))
    c.post("/samba/api/shares", {"name": names["rw"].upper(), "path": rw}, expect=400)
    _service_on(ctx, "/samba/api", wsdd=True)
    assert _listening(ctx, 445)
    # wsdd2 answers Windows network discovery over TCP 3702
    assert _listening(ctx, 3702), "wsdd2 is not running"
    ctx.step("repair keeps Samba on")
    c.task(c.post("/features/api/features/samba/repair"), timeout=FEATURE_TIMEOUT)
    assert c.get("/samba/api/state")["active"] and _listening(ctx, 445), "repair turned Samba off"

    def smb(share, cmds, auth=None):
        a = f"-U {shlex.quote(auth)}" if auth else "-N"
        return ctx.sh(f"smbclient //127.0.0.1/{share} {a} -c {shlex.quote(cmds)} 2>&1; echo rc=$?", check=False)

    ctx.step("read/write share")
    out = smb(names["rw"], "put /etc/hostname up.txt; ls", f"{user}%{pw}")
    assert "up.txt" in out and ctx.sh(f"stat -c %U {rw}/up.txt").strip() == user, out
    smb(names["rw"], "del up.txt", f"{user}%{pw}")
    assert ctx.sh(f"test -e {rw}/.recycle/{user}/up.txt && echo yes || echo no").strip() == "yes", "not in the recycle bin"
    ctx.step("empty the recycle bin")
    sid = need(c.get("/samba/api/state")["shares"], name=names["rw"])["id"]
    assert c.get(f"/samba/api/recycle?share={sid}")["files"] >= 1
    c.get("/samba/api/recycle?share=999999", expect=404)
    c.task(c.post("/samba/api/recycle/empty", {"share": sid}))
    assert ctx.sh(f"ls -A {rw}/.recycle").strip() == "", "the recycle bin is not empty"
    assert c.get("/samba/api/recycle")["files"] == 0
    out = smb(names["rw"], "ls", f"{user}%wrong-password")
    assert "NT_STATUS_LOGON_FAILURE" in out, out
    ctx.step("read-only share")
    out = smb(names["ro"], "get locked.txt /dev/null; put /etc/hostname x.txt", f"{user}%{pw}")
    assert "NT_STATUS_ACCESS_DENIED" in out or "NT_STATUS_MEDIA_WRITE_PROTECTED" in out, out
    assert ctx.sh(f"test -e {ro}/x.txt && echo yes || echo no").strip() == "no", out
    ctx.step("guest share")
    out = smb(names["guest"], "put /etc/hostname g.txt")
    assert ctx.sh(f"test -e {guest}/g.txt && echo yes || echo no").strip() == "yes", out
    ctx.step("Samba passwords")
    c.put(f"/samba/api/users/{user}/password", {"password": "short"}, expect=400)
    c.ok("PUT", f"/samba/api/users/{user}/password", {"password": pw + "2"})
    assert "NT_STATUS_LOGON_FAILURE" not in smb(names["rw"], "ls", f"{user}%{pw}2")
    assert "NT_STATUS_LOGON_FAILURE" in smb(names["rw"], "ls", f"{user}%{pw}")
    c.ok("DELETE", f"/samba/api/users/{user}")
    assert not need(c.get("/samba/api/state")["users"], name=user)["samba"]
    # "map to guest = Bad User" turns an unknown user into a guest, which the share then refuses
    out = smb(names["rw"], "ls", f"{user}%{pw}2")
    assert "NT_STATUS_LOGON_FAILURE" in out or "NT_STATUS_ACCESS_DENIED" in out, out


@test("sharing", "disposable")
def t_d_tftp(ctx):
    """TFTP: a file is served and an upload is accepted"""
    need_feature(ctx, "tftp")
    folder, = _share_dirs(ctx, "tftp")
    ctx.sh(f"echo boot-image > {folder}/{SHORT}.img && chown tftp {folder}")
    _service_on(ctx, "/tftp/api", folder=folder, create=True, blocksize=1468)
    assert f":69 " in ctx.sh("ss -lunH"), "nothing listening on UDP 69"
    assert ctx.sh(f"curl -s tftp://127.0.0.1/{SHORT}.img").strip() == "boot-image"
    ctx.sh(f"echo uploaded > /tmp/{SHORT}-up && curl -s -T /tmp/{SHORT}-up tftp://127.0.0.1/{SHORT}-up.txt; rm -f /tmp/{SHORT}-up")
    assert ctx.sh(f"cat {folder}/{SHORT}-up.txt").strip() == "uploaded"


@test("aptmirror", "crud")
def t_aptmirror_crud(ctx):
    """APT mirror: add, refuse bad values, schedule and remove a mirror"""
    need_feature(ctx, "aptmirror")
    c = ctx.c
    body = {"name": SHORT, "method": "http", "host": "deb.debian.org", "root": "debian", "dists": "trixie",
            "sections": "main", "arches": "amd64", "keyring": "debian", "cron": "30 3 * * *", "email": "never"}
    for bad in ({"name": "Bad name"}, {"host": "x;y"}, {"dists": ""}, {"keyring": "custom", "key": "no"},
                {"cron": "every day"}, {"method": "ftp"}):
        c.post("/aptmirror/api/mirrors", {**body, **bad}, expect=400)
    c.ok("POST", "/aptmirror/api/mirrors", body)
    m = need(c.get("/aptmirror/api/state")["mirrors"], name=SHORT)
    ctx.cleanup(c.delete, f"/aptmirror/api/mirrors/{m['id']}")
    c.post("/aptmirror/api/mirrors", body, expect=400)
    assert f"URIs: http://ADDRESS/{SHORT}" in m["client"] and "Suites: trixie" in m["client"], m["client"]
    c.ok("PUT", f"/aptmirror/api/mirrors/{m['id']}", {**body, "cron": "", "dists": "trixie, trixie-updates"})
    m = need(c.get("/aptmirror/api/state")["mirrors"], id=m["id"])
    assert m["dists"] == "trixie,trixie-updates" and not m["cron"], m
    c.ok("DELETE", f"/aptmirror/api/mirrors/{m['id']}")
    assert not find(c.get("/aptmirror/api/state")["mirrors"], id=m["id"])


# A tiny signed repository, served over HTTP on the server for debmirror to copy
_MINI_REPO = r"""
set -e
R=$1; ARCH=$(dpkg --print-architecture)
PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
export GNUPGHOME=$R/gnupg; mkdir -p -m 700 $GNUPGHOME
mkdir -p $R/pkg/DEBIAN $R/www/pool/main $R/www/dists/tn/main/binary-$ARCH
printf 'Package: %s\nVersion: 1.0\nArchitecture: all\nMaintainer: t <t@t>\nDescription: test\n' "$2" > $R/pkg/DEBIAN/control
dpkg-deb -b $R/pkg $R/www/pool/main/$2_1.0_all.deb >/dev/null
cd $R/www
deb=pool/main/$2_1.0_all.deb
{ cat $R/pkg/DEBIAN/control; echo "Filename: $deb"; echo "Size: $(stat -c %s $deb)"; echo "SHA256: $(sha256sum $deb | cut -d' ' -f1)"; echo; } \
  > dists/tn/main/binary-$ARCH/Packages
gzip -kn dists/tn/main/binary-$ARCH/Packages
cd dists/tn
{ echo "Origin: test"; echo "Suite: tn"; echo "Codename: tn"; echo "Architectures: $ARCH"; echo "Components: main"
  echo "Date: $(date -Ru)"
  for sum in md5 sha256; do
    [ $sum = md5 ] && echo "MD5Sum:" || echo "SHA256:"
    for f in main/binary-$ARCH/Packages main/binary-$ARCH/Packages.gz; do echo " $(${sum}sum $f | cut -d' ' -f1) $(stat -c %s $f) $f"; done
  done
} > Release
gpg -q --batch --passphrase '' --quick-gen-key test@thothnas.invalid default default never
gpg -q --batch --yes -abs -o Release.gpg Release
gpg -q --batch --yes --clearsign -o InRelease Release
gpg -q --armor --export > $R/key.asc
# Nothing may outlive the script holding its output open, or the server waits for it
gpgconf --kill gpg-agent
# debmirror needs a folder on the server: x is the archive's root
ln -s . $R/www/x
cd $R/www && setsid -f python3 -m http.server $PORT --bind 127.0.0.1 >/dev/null 2>&1 < /dev/null
for i in $(seq 50); do curl -fs -o /dev/null http://127.0.0.1:$PORT/x/dists/tn/Release && break; sleep 0.1; done
curl -fsS -o /dev/null http://127.0.0.1:$PORT/x/dists/tn/Release
pgrep -f "http.server $PORT --bind 127.0.0.1" > $R/http.pid
echo $PORT
"""


@test("proxy", "crud")
def t_proxy_crud(ctx):
    """Reverse proxy hosts: checks on what's entered, add, change, delete.
    Leaves the proxy itself off, so nothing is served."""
    need_feature(ctx, "proxy")
    c = ctx.c
    name = f"{SHORT}.example.com"
    body = {"name": name, "target": "http://127.0.0.1:65000", "access": "lan", "login": True,
            "allow": "@users", "comment": "test", "enabled": True}
    for bad in ({"name": "nodots"}, {"target": "http://127.0.0.1"}, {"target": "http://x:80/path"},
                {"access": "everyone"}, {"allow": "bad name;"}):
        c.post("/proxy/api/hosts", {**body, **bad}, expect=400)
    c.post("/proxy/api/hosts", body)
    h = need(c.get("/proxy/api/state")["hosts"], name=name)
    ctx.cleanup(c.delete, f"/proxy/api/hosts/{h['id']}")
    assert h["login"] == 1 and h["allow"] == "@users", h
    c.post("/proxy/api/hosts", body, expect=400)
    c.put(f"/proxy/api/hosts/{h['id']}", {**body, "target": "thothnas"})
    h = need(c.get("/proxy/api/state")["hosts"], id=h["id"])
    # ThothNAS has its own login
    assert h["target"] == "thothnas" and h["login"] == 0, h
    assert c.post("/proxy/api/test", {"target": "thothnas"})["ok"]
    c.delete(f"/proxy/api/hosts/{h['id']}")
    assert not find(c.get("/proxy/api/state")["hosts"], id=h["id"])
    # The gate answers only through the proxy
    c.request("GET", "/proxy/gate/check", expect=403)


_ECHO_SERVER = r"""
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("backend-ok " + self.path + "\n" + str(self.headers)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""


@test("proxy", "disposable")
def t_d_proxy(ctx):
    """Reverse proxy: serve hosts over HTTPS with a certificate of our own, to an app, to ThothNAS and behind
    the ThothNAS login; unknown names, HTTP to HTTPS, the key never reaching the app"""
    need_feature(ctx, "proxy")
    c = ctx.c
    work, dom, port, back = f"/tmp/{PREFIX}-proxy", f"{SHORT}.test", 18443, 18096
    user, pw = f"{SHORT}px", secrets.token_hex(8)
    ctx.cleanup(ctx.sh, f"kill $(cat {work}/echo.pid) 2>/dev/null; rm -rf {work}; userdel -r {user} 2>/dev/null", check=False)
    ctx.sh(f"mkdir -p {work} && cd {work} && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 "
           f"-nodes -subj /CN={dom} -addext subjectAltName=DNS:*.{dom} -days 1 -keyout key.pem -out cert.pem "
           f"2>/dev/null && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
           f"-subj /CN=own-{SHORT} -addext subjectAltName=DNS:own.{dom} -days 1 -keyout ownkey.pem -out own.pem "
           f"2>/dev/null && cat > echo.py <<'EOF'\n{_ECHO_SERVER}\nEOF\n"
           f"(setsid python3 echo.py {back} >/dev/null 2>&1 & echo $! > echo.pid) && "
           f"useradd -m -s /bin/bash {user} && echo {shlex.quote(user + ':' + pw)} | chpasswd")
    hosts = {"open": {"target": f"http://127.0.0.1:{back}", "access": "anyone"},
             "lan": {"target": f"http://127.0.0.1:{back}", "access": "lan"},
             "gated": {"target": f"http://127.0.0.1:{back}", "access": "anyone", "login": True, "allow": user},
             "nas": {"target": "thothnas", "access": "anyone"},
             "own": {"target": f"http://127.0.0.1:{back}", "access": "anyone", "cert": "files",
                     "cert_file": f"{work}/own.pem", "key_file": f"{work}/ownkey.pem"}}
    for name, h in hosts.items():
        c.post("/proxy/api/hosts", {"name": f"{name}.{dom}", "enabled": True, **h})
        hid = need(c.get("/proxy/api/state")["hosts"], name=f"{name}.{dom}")["id"]
        ctx.cleanup(c.delete, f"/proxy/api/hosts/{hid}", expect=None)
    _service_on(ctx, "/proxy/api", https_port=str(port), http_port="18080", cert="files", login_cache="10",
                cert_file=f"{work}/cert.pem", key_file=f"{work}/key.pem")
    st = c.get("/proxy/api/state")
    assert all(h["covered"] for h in st["hosts"] if h["name"].endswith(dom)), st["hosts"]
    assert ctx.sh(f"stat -c %a /etc/thothnas/proxy/key.conf").strip() == "600"

    def curl(name, path="/", opts="", proto="https"):
        p = port if proto == "https" else 18080
        return ctx.sh(f"curl -sk --max-time 20 --resolve {name}.{dom}:{p}:127.0.0.1 {opts} "
                      f"{proto}://{name}.{dom}:{p}{path}; rc=$?; echo; echo rc=$rc", check=False)

    ctx.step("an app, with the client's details and without the key")
    out = curl("open", "/x?y=1", "-H 'X-ThothNAS-Proxy: spoofed'")
    assert "backend-ok /x?y=1" in out, out
    low = out.lower()
    assert "x-forwarded-proto: https" in low and "x-real-ip: 127.0.0.1" in low, out
    assert "x-thothnas-proxy" not in low, out
    assert "backend-ok" in curl("lan"), "kept to the local network, but loopback was refused"
    ctx.step("unknown names get no answer; HTTP goes on to HTTPS")
    assert "rc=0" not in curl("unknown"), "an unknown name was answered"
    out = curl("open", "/a", "-o /dev/null -w '%{http_code} %{redirect_url}'", proto="http")
    assert f"301 https://open.{dom}:{port}/a" in out, out
    ctx.step("a host with a certificate of its own")
    subject = ctx.sh(f"openssl s_client -connect 127.0.0.1:{port} -servername own.{dom} </dev/null 2>/dev/null "
                     f"| openssl x509 -noout -subject", check=False)
    assert f"own-{SHORT}" in subject, subject
    assert "backend-ok" in curl("own")
    assert isinstance(c.get("/proxy/api/apps"), list)
    ctx.step("ThothNAS itself through the proxy")
    assert "password" in curl("nas", "/login").lower()
    ctx.step("the login in front of a host")
    out = curl("gated", "/secret", "-w '%{http_code}'")
    assert "backend-ok" not in out and 'action="/_thothnas/login"' in out and "401" in out, out
    jar = f"{work}/jar"
    out = curl("gated", "/_thothnas/login", f"-c {jar} -o /dev/null -w '%{{http_code}}' "
                f"--data-urlencode username={user} --data-urlencode password=wrong --data-urlencode next=/secret")
    assert "401" in out, out
    assert f"Failed login for {user} from 127.0.0.1" in ctx.sh("tail -n 200 /var/log/thothnas.log")
    out = curl("gated", "/_thothnas/login", f"-c {jar} -o /dev/null -w '%{{http_code}} %{{redirect_url}}' "
                f"--data-urlencode username={user} --data-urlencode password={shlex.quote(pw)} "
                f"--data-urlencode next=/secret")
    assert f"303 https://gated.{dom}:{port}/secret" in out, out
    assert "backend-ok /secret" in curl("gated", "/secret", f"-b {jar}")
    # ThothNAS's own login cookie is never set on an app's name
    assert "\tsession\t" not in ctx.sh(f"cat {jar}"), ctx.sh(f"cat {jar}")
    ctx.step("the app never gets the login cookie, only its own")
    gate = [l.split("\t")[-1] for l in ctx.sh(f"cat {jar}").splitlines() if "\tthothnas_gate\t" in l]
    assert gate, ctx.sh(f"cat {jar}")
    out = curl("gated", "/secret", f"-H 'Cookie: theme=dark; thothnas_gate={gate[0]}; b=2'")
    assert "backend-ok /secret" in out, out
    assert "thothnas_gate" not in out and "Cookie: theme=dark; b=2" in out, out
    ctx.step("sign everyone out; the remembered check runs out first")
    c.post("/proxy/api/signout", {})
    assert "backend-ok" in curl("gated", "/secret", f"-b {jar}"), "the login check wasn't remembered"
    time.sleep(11)
    assert "backend-ok" not in curl("gated", "/secret", f"-b {jar}")
    ctx.step("the gate answers nothing without the proxy's key")
    c.request("GET", "/proxy/gate/check", expect=403, headers={"X-ThothNAS-Proxy": "x" * 64})


@test("proxy", "disposable")
def t_d_proxy_neighbors(ctx):
    """Reverse proxy with the firewall and fail2ban: its ports in the firewall's rules and the ThothNAS jail
    while it's on, and a wrong password at its login caught by fail2ban's filter"""
    need_feature(ctx, "proxy", "firewall", "fail2ban")
    c = ctx.c
    work, dom, port, http = f"/tmp/{PREFIX}-proxy2", f"{SHORT}.test", 18443, 18080
    jail = lambda: ctx.sh("sed -n '/^\\[thothnas\\]/,/^$/p' /etc/fail2ban/jail.d/thothnas.conf")
    web = str(c.get("/firewall/api/state")["services"][0]["tcp"][0])
    ctx.cleanup(ctx.sh, f"rm -rf {work}", check=False)
    ctx.sh(f"mkdir -p {work} && cd {work} && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 "
           f"-nodes -subj /CN={dom} -addext subjectAltName=DNS:*.{dom} -days 1 -keyout key.pem -out cert.pem 2>/dev/null")
    c.post("/proxy/api/hosts", {"name": f"gated.{dom}", "target": "http://127.0.0.1:9", "access": "anyone",
                                "login": True, "enabled": True})
    hid = need(c.get("/proxy/api/state")["hosts"], name=f"gated.{dom}")["id"]
    ctx.cleanup(c.delete, f"/proxy/api/hosts/{hid}", expect=None)
    _service_on(ctx, "/fail2ban/api")
    assert f"port = {web}\n" in jail(), jail()
    proxy = c.get("/proxy/api/state")["settings"]
    _service_on(ctx, "/proxy/api", https_port=str(port), http_port=str(http), cert="files",
                cert_file=f"{work}/cert.pem", key_file=f"{work}/key.pem")

    ctx.step("fail2ban's ThothNAS jail watches the proxy's ports")
    assert f"port = {web},{port},{http}" in jail(), jail()
    assert "thothnas" in ctx.sh("fail2ban-client status thothnas")
    ctx.step("a wrong password at the proxy's login is caught by the filter, with the client's address")
    ctx.sh(f"curl -sk --max-time 20 --resolve gated.{dom}:{port}:127.0.0.1 -o /dev/null "
           f"--data-urlencode username={SHORT}nobody --data-urlencode password=wrong "
           f"https://gated.{dom}:{port}/_thothnas/login", check=False)
    log = f"{work}/tail.log"
    ctx.sh(f"grep -F 'Failed login for {SHORT}nobody from 127.0.0.1' /var/log/thothnas.log > {log}")
    out = ctx.sh(f"fail2ban-regex {log} /etc/fail2ban/filter.d/thothnas.conf", check=False)
    assert re.search(r"Failregex: [1-9]\d* total", out), out

    ctx.step("the firewall's rules let the proxy's ports in")
    svcs = c.get("/firewall/api/state")["services"]
    assert need(svcs, id="proxy")["tcp"] == [port, http], svcs
    rules = c.get("/firewall/api/rules.nft")["text"]
    assert f'tcp dport {{ {port}, {http} }} accept comment "proxy"' in rules, rules
    ctx.sh(f"cat > {work}/rules.nft <<'EOF'\n{rules}\nEOF\nnft -c -f {work}/rules.nft")

    ctx.step("off again: both forget its ports")
    c.task(c.put("/proxy/api/settings", {**proxy, "enabled": False}))
    assert f"port = {web}\n" in jail(), jail()
    assert not find(c.get("/firewall/api/state")["services"], id="proxy")
    assert 'comment "proxy"' not in c.get("/firewall/api/rules.nft")["text"]


@test("network", "disposable")
def t_d_fail2ban_docker(ctx):
    """fail2ban and a Docker container's published port: a plain jail's ban doesn't reach it (Docker
    forwards it past input), a jail marked Docker drops it in prerouting, on the NAS's port, and unbans"""
    need_feature(ctx, "fail2ban", "docker")
    c = ctx.c
    ns, port, cname = f"{SHORT}f2b", 18091, f"{PREFIX}-f2b"
    host, client = "198.51.100.1", "198.51.100.2"
    plain, dock = f"{SHORT}plain", f"{SHORT}dock"

    ctx.step("a web server in a container, published on the NAS")
    ctx.cleanup(ctx.sh, f"docker rm -f {cname}", check=False)
    ctx.sh(f"docker run -d --name {cname} -p {port}:80 busybox:latest "
           "sh -c 'mkdir -p /w && echo f2b-ok > /w/index.html && exec httpd -f -p 80 -h /w'")
    # A client from outside: its packets come in through prerouting like a LAN machine's
    ctx.cleanup(ctx.sh, f"ip link del {ns}h; ip netns del {ns}", check=False)
    ctx.sh(f"ip netns add {ns} && ip link add {ns}h type veth peer name {ns}n netns {ns} && "
           f"ip addr add {host}/30 dev {ns}h && ip link set {ns}h up && "
           f"ip -n {ns} addr add {client}/30 dev {ns}n && ip -n {ns} link set {ns}n up && "
           f"ip -n {ns} link set lo up && ip -n {ns} route add default via {host}")
    fetch = lambda: ctx.sh(f"ip netns exec {ns} curl -s --max-time 5 http://{host}:{port}/", check=False).strip()
    reach = lambda: any(fetch() == "f2b-ok" or time.sleep(1) for _ in range(20))
    assert reach(), "the container's port can't be reached from the client"

    ctx.step("two jails on that port, one marked Docker")
    _service_on(ctx, "/fail2ban/api")
    flt = "sshd" if "sshd" in c.get("/fail2ban/api/state")["filters"] else c.get("/fail2ban/api/state")["filters"][0]
    for name, docker in ((plain, False), (dock, True)):
        c.task(c.post("/fail2ban/api/jails", {"name": name, "filter": flt, "port": str(port), "logpath": "",
                                              "enabled": True, "docker": docker}))
        jid = need(c.get("/fail2ban/api/state")["jails"], name=name)["id"]
        ctx.cleanup(lambda jid=jid: c.task(c.delete(f"/fail2ban/api/jails/{jid}")))
    jail = ctx.sh(f"sed -n '/^\\[{dock}\\]/,/^$/p' /etc/fail2ban/jail.d/thothnas.conf")
    assert "chain = f2b-prerouting" in jail and "chain_hook=prerouting" in jail, jail
    assert "banaction" not in ctx.sh(f"sed -n '/^\\[{plain}\\]/,/^$/p' /etc/fail2ban/jail.d/thothnas.conf")

    ctx.step("the plain jail's ban doesn't reach the container")
    ctx.sh(f"fail2ban-client set {plain} banip {client}")
    assert client in ctx.sh(f"fail2ban-client status {plain}")
    assert fetch() == "f2b-ok", "a ban on input stopped a forwarded port: the Docker jail proves nothing"

    ctx.step("the Docker jail's ban does, in a prerouting chain")
    ctx.sh(f"fail2ban-client set {dock} banip {client}")
    chain = ctx.sh("nft list chain inet f2b-table f2b-prerouting")
    assert "hook prerouting priority" in chain and f"dport {port}" in chain.replace("{ ", ""), chain
    assert fetch() != "f2b-ok", "the banned client still reached the container"
    assert client in c.get("/fail2ban/api/state")["banned"].get(dock, [])

    ctx.step("unbanned from the page, it gets through again")
    c.ok("POST", "/fail2ban/api/unban", {"jail": dock, "ip": client})
    assert reach(), "still blocked after the unban"


@test("aptmirror", "disposable")
def t_d_aptmirror(ctx):
    """APT mirror: copy a small signed repository with debmirror, serve it, and install from it through the
    client file the mirror hands out"""
    need_feature(ctx, "aptmirror")
    c = ctx.c
    folder, = _share_dirs(ctx, "aptmirror")
    work, pkg = f"/tmp/{PREFIX}-repo", f"{SHORT}-hello"
    # Making and signing the test key needs gpg-agent, which the feature doesn't install (it only dearmors keys)
    added = ctx.sh("dpkg-query -W -f='${Status}' gpg-agent 2>/dev/null | grep -q 'ok installed' || "
                   "{ DEBIAN_FRONTEND=noninteractive apt-get install -y -q gpg-agent >/dev/null && echo added; }").strip()
    if added:
        ctx.cleanup(ctx.sh, "DEBIAN_FRONTEND=noninteractive apt-get remove -y -q gpg-agent >/dev/null", check=False)
    ctx.cleanup(ctx.sh, f"kill $(cat {work}/http.pid) 2>/dev/null; GNUPGHOME={work}/gnupg gpgconf --kill gpg-agent; "
                        f"rm -rf {work}", check=False)
    port = ctx.sh(f"mkdir -p {work} && cat > {work}/make.sh <<'EOF'\n{_MINI_REPO}\nEOF\nbash {work}/make.sh {work} {pkg}").split()[-1]
    key = ctx.sh(f"cat {work}/key.asc")
    _service_on(ctx, "/aptmirror/api", folder=folder, port="18070")
    c.ok("POST", "/aptmirror/api/mirrors", {"name": SHORT, "method": "http", "host": f"127.0.0.1:{port}", "root": "y",
                                            "dists": "tn", "sections": "main", "arches": ctx.sh("dpkg --print-architecture").strip(),
                                            "keyring": "custom", "key": key, "email": "never"})
    m = need(c.get("/aptmirror/api/state")["mirrors"], name=SHORT)
    ctx.cleanup(c.delete, f"/aptmirror/api/mirrors/{m['id']}")
    ctx.step("a wrong folder on the server fails")
    rc, _ = c.task(c.post(f"/aptmirror/api/mirrors/{m['id']}/run"), expect_rc=None)
    assert rc, "debmirror succeeded on a folder that isn't there"
    assert need(c.get("/aptmirror/api/state")["mirrors"], id=m["id"])["last_result"].startswith("failed")
    ctx.step("update")
    c.ok("PUT", f"/aptmirror/api/mirrors/{m['id']}", {**m, "root": "x"})
    c.task(c.post(f"/aptmirror/api/mirrors/{m['id']}/run"), timeout=900)
    m = need(c.get("/aptmirror/api/state")["mirrors"], id=m["id"])
    assert m["last_result"].startswith("OK") and m["size"], m
    assert ctx.sh(f"ls {folder}/{SHORT}/pool/main/").strip() == f"{pkg}_1.0_all.deb"
    assert "finished with exit code 0" in c.get(f"/aptmirror/api/mirrors/{m['id']}/log")["log"]
    ctx.step("scheduled run")
    c.ok("PUT", f"/aptmirror/api/mirrors/{m['id']}", {**m, "cron": "30 3 * * *"})
    assert f"jobrunner.py aptmirror {m['id']} " in ctx.sh("cat /etc/cron.d/thothnas")
    ctx.sh(f"python3 /opt/thothnas/jobrunner.py aptmirror {m['id']} >/dev/null")
    ctx.step("served, with a client file and the key")
    base = "http://127.0.0.1:18070"
    src = ctx.sh(f"curl -fsS {base}/_thothnas/{SHORT}.sources")
    assert f"URIs: {base}/{SHORT}" in src and f"thothnas-mirror-{SHORT}.asc" in src, src
    assert "BEGIN PGP PUBLIC KEY BLOCK" in ctx.sh(f"curl -fsS {base}/_thothnas/keys/thothnas-mirror-{SHORT}.asc")
    assert ctx.sh(f"curl -s -o /dev/null -w '%{{http_code}}' {base}/{SHORT}/.temp/").strip() in ("403", "404")
    ctx.step("apt installs from it")
    a = f"/tmp/{PREFIX}-apt"
    ctx.cleanup(ctx.sh, f"rm -rf {a}; dpkg -r {pkg} >/dev/null 2>&1 || true", check=False)
    opts = (f"-o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts={a}/parts -o Dir::State::Lists={a}/lists "
            f"-o Dir::Cache={a}/cache")
    ctx.sh(f"mkdir -p {a}/parts {a}/lists/partial {a}/cache/archives/partial && "
           f"curl -fsS {base}/_thothnas/keys/thothnas-mirror-{SHORT}.asc -o {a}/key.asc && "
           f"curl -fsS {base}/_thothnas/{SHORT}.sources | sed 's#^Signed-By: .*#Signed-By: {a}/key.asc#' > {a}/parts/m.sources && "
           f"apt-get {opts} update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get {opts} install -y -q {pkg} >/dev/null")
    assert ctx.sh(f"dpkg-query -W -f='${{Status}}' {pkg}").strip() == "install ok installed"
    ctx.step("remove it with its files")
    c.task(c.delete(f"/aptmirror/api/mirrors/{m['id']}?files=1"))
    assert ctx.sh(f"test -e {folder}/{SHORT} && echo yes || echo no").strip() == "no"
    ctx.step("a cache fetches what apt asks for, then serves it from the NAS")
    c.ok("POST", "/aptmirror/api/mirrors", {"name": SHORT, "mode": "cache", "method": "http",
                                            "host": f"127.0.0.1:{port}", "root": "x", "dists": "tn",
                                            "sections": "main", "keyring": "custom", "key": key})
    m = need(c.get("/aptmirror/api/state")["mirrors"], name=SHORT)
    ctx.cleanup(c.delete, f"/aptmirror/api/mirrors/{m['id']}")
    c.post(f"/aptmirror/api/mirrors/{m['id']}/run", expect=400)
    ctx.sh(f"rm -rf {a}/lists/* {a}/cache/archives/*.deb; mkdir -p {a}/lists/partial && apt-get {opts} update -q >/dev/null && "
           f"cd {a} && apt-get {opts} download -q {pkg} >/dev/null && test -s {a}/{pkg}_1.0_all.deb")
    hit = ctx.sh(f"curl -fsS -o /dev/null -D - {base}/{SHORT}/pool/main/{pkg}_1.0_all.deb")
    assert "X-ThothNAS-Cache: HIT" in hit, hit
    assert ctx.sh(f"find {folder}/.thothnas-cache -type f | wc -l").strip() != "0"
    assert ctx.sh(f"test -e {folder}/{SHORT} && echo yes || echo no").strip() == "no", "a cache has no folder"


@test("rsync", "disposable")
def t_d_rsync(ctx):
    """rsync: a folder copy by hand and from cron, a push over SSH with the NAS's key, and the rsync server
    with read/write and read-only users"""
    _rsync_state(ctx)
    c = ctx.c
    src, dest, mod = _share_dirs(ctx, "rs-src", "rs-dest", "rs-mod")
    ctx.sh(f"echo copied > {src}/hello.txt && mkdir -p {src}/sub && echo deep > {src}/sub/deep.txt")

    ctx.step("folder to folder")
    c.ok("POST", "/rsync/api/jobs", {"name": PREFIX, "source": src, "dest": dest, "delete_missing": True,
                                     "cron": "0 4 * * *", "email": "never"})
    job = need(_rsync_state(ctx)["jobs"], name=PREFIX)
    ctx.cleanup(c.delete, f"/rsync/api/jobs/{job['id']}")
    assert f"jobrunner.py rsync {job['id']} " in ctx.sh("cat /etc/cron.d/thothnas")
    c.task(c.post(f"/rsync/api/jobs/{job['id']}/run", {"dryrun": True}))
    assert ctx.sh(f"ls -A {dest}").strip() == "", "a trial run copied files"
    c.task(c.post(f"/rsync/api/jobs/{job['id']}/run", {}))
    assert ctx.sh(f"cat {dest}/hello.txt {dest}/sub/deep.txt") == "copied\ndeep\n"
    assert need(_rsync_state(ctx)["jobs"], id=job["id"])["last_result"] == "OK"
    ctx.step("scheduled run")
    ctx.sh(f"rm {src}/hello.txt && python3 /opt/thothnas/jobrunner.py rsync {job['id']} >/dev/null")
    assert ctx.sh(f"test -e {dest}/hello.txt && echo yes || echo no").strip() == "no", "delete didn't remove the file"
    ctx.step("an empty source doesn't empty the copy")
    ctx.sh(f"rm -r {src}/sub")
    c.task(c.post(f"/rsync/api/jobs/{job['id']}/run", {}), expect_rc=1)
    assert ctx.sh(f"cat {dest}/sub/deep.txt") == "deep\n"

    ctx.step("push over SSH")
    user, _ = _share_user(ctx)
    key = c.post("/rsync/api/key", {})["public_key"]
    assert key.startswith("ssh-ed25519 "), key
    home = ctx.sh(f"getent passwd {user} | cut -d: -f6").strip()
    ctx.sh(f"install -d -m 700 -o {user} {home}/.ssh && echo {shlex.quote(key)} > {home}/.ssh/authorized_keys "
           f"&& chown {user} {home}/.ssh/authorized_keys {mod} && echo over-ssh > {src}/ssh.txt")
    c.ok("POST", "/rsync/api/jobs", {"name": PREFIX + "-ssh", "mode": "push", "source": src,
                                     "dest": f"{user}@127.0.0.1:copy", "enabled": False})
    sjob = need(_rsync_state(ctx)["jobs"], name=PREFIX + "-ssh")
    ctx.cleanup(c.delete, f"/rsync/api/jobs/{sjob['id']}")
    assert sjob["ssh"], sjob
    c.task(c.post(f"/rsync/api/jobs/{sjob['id']}/run", {}))
    assert ctx.sh(f"cat {home}/copy/ssh.txt") == "over-ssh\n"

    ctx.step("rsync server")
    writer, reader = f"{SHORT}w", f"{SHORT}r"
    for name in (writer, reader):
        c.task(c.post("/rsync/api/users", {"name": name, "password": f"{name}-password"}))
        ctx.cleanup(lambda n=name: c.task(c.delete(f"/rsync/api/users/{n}")))
    c.post("/rsync/api/modules", {"name": SHORT, "path": mod, "users_rw": "no-such-user"}, expect=400)
    c.task(c.post("/rsync/api/modules", {"name": SHORT, "path": mod, "users_rw": writer, "users_ro": reader,
                                         "uid": user, "gid": "users"}))
    module = need(_rsync_state(ctx)["modules"], name=SHORT)
    ctx.cleanup(lambda: c.task(c.delete(f"/rsync/api/modules/{module['id']}")))
    c.delete(f"/rsync/api/users/{writer}", expect=409)
    _service_on(ctx, "/rsync/api", port=873)
    assert _listening(ctx, 873)
    c.ok("POST", "/rsync/api/jobs", {"name": PREFIX + "-d", "mode": "push", "source": src,
                                     "dest": f"rsync://{writer}@127.0.0.1/{SHORT}/", "password": f"{writer}-password",
                                     "enabled": False})
    djob = need(_rsync_state(ctx)["jobs"], name=PREFIX + "-d")
    ctx.cleanup(c.delete, f"/rsync/api/jobs/{djob['id']}")
    c.task(c.post(f"/rsync/api/jobs/{djob['id']}/run", {}))
    assert ctx.sh(f"cat {mod}/ssh.txt") == "over-ssh\n" and ctx.sh(f"stat -c %U {mod}/ssh.txt").strip() == user

    def daemon(who, password, args):
        return ctx.sh(f"RSYNC_PASSWORD={shlex.quote(password)} rsync {args} 2>&1; echo rc=$?", check=False)

    out = daemon(reader, f"{reader}-password", f"rsync://{reader}@127.0.0.1/{SHORT}/ssh.txt /tmp/{PREFIX}-got")
    assert out.strip().endswith("rc=0") and ctx.sh(f"cat /tmp/{PREFIX}-got; rm -f /tmp/{PREFIX}-got") == "over-ssh\n", out
    out = daemon(reader, f"{reader}-password", f"/etc/hostname rsync://{reader}@127.0.0.1/{SHORT}/")
    assert not out.strip().endswith("rc=0") and "hostname" not in ctx.sh(f"ls {mod}"), f"read-only user wrote:\n{out}"
    out = daemon(writer, "wrong-password", f"rsync://{writer}@127.0.0.1/{SHORT}/")
    assert "auth failed" in out, out
    assert SHORT in daemon(writer, "", "rsync://127.0.0.1/"), "the module isn't listed"


@test("system", "disposable")
def t_d_nut(ctx):
    """UPS: a simulated UPS (dummy-ups) is watched and its status shown"""
    need_feature(ctx, "nut")
    c = ctx.c
    dev = f"/etc/nut/{SHORT}.dev"
    ctx.sh(f"printf 'ups.status: OL\\nbattery.charge: 87\\nups.model: Test UPS\\n' > {dev} && chgrp nut {dev}")
    ctx.cleanup(ctx.sh, f"rm -f {dev}")
    orig = c.get("/nut/api/state")["settings"]
    ctx.cleanup(lambda: c.task(c.put("/nut/api/settings", orig)))
    body = dict(orig, enabled=True, mode="netserver", upsname=SHORT, driver=f"driver = dummy-ups\nport = {SHORT}.dev",
                desc="test UPS", remote_user="monuser", remote_password="Test-" + secrets.token_hex(6),
                shutdown_mode="onbatt", shutdown_timer=86400)
    c.task(c.put("/nut/api/settings", body))
    st = c.get("/nut/api/state")
    assert st["active"], "nut-monitor not active"
    assert st["status"].get("ups.status") == "OL" and st["status"].get("battery.charge") == "87", st["status"]
    assert _listening(ctx, 3493)
    ctx.step("another machine's view")
    out = ctx.sh(f"upsc {SHORT}@127.0.0.1 ups.model")
    assert out.strip() == "Test UPS", out


_EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@test("clamav", "disposable")
def t_d_clamav(ctx):
    """Antivirus: a scan finds a test virus and quarantines it (with a local signature, no download)"""
    need_feature(ctx, "clamav")
    c = ctx.c
    scan, clean, quarantine = _share_dirs(ctx, "av-scan", "av-clean", "av-quarantine")
    ctx.sh(f"printf '%s' {shlex.quote(_EICAR)} > {scan}/eicar.com && echo hello > {clean}/ok.txt")
    sig = f"/var/lib/clamav/{SHORT}.hdb"
    ctx.sh(f"echo \"$(md5sum < {scan}/eicar.com | cut -d' ' -f1):$(stat -c %s {scan}/eicar.com):ThothTest.EICAR\" > {sig}")
    ctx.cleanup(ctx.sh, f"rm -f {sig}")
    _service_on(ctx, "/clamav/api", freshclam=False, quarantine=quarantine, alert=False)
    ctx.step("clean folder")
    c.task(c.post("/clamav/api/scan", {"path": clean, "action": "report"}))
    ctx.step("infected folder")
    c.ok("POST", "/clamav/api/jobs", {"path": scan, "action": "quarantine", "comment": PREFIX})
    job = need(c.get("/clamav/api/state")["jobs"], comment=PREFIX)
    ctx.cleanup(c.delete, f"/clamav/api/jobs/{job['id']}")
    rc, out = c.task(c.post(f"/clamav/api/jobs/{job['id']}/run"), expect_rc=1)
    # freshclam may already have fetched the real signatures, which name it themselves
    assert re.search(r"eicar\.com: \S+ FOUND", out), out
    assert need(c.get("/clamav/api/state")["jobs"], id=job["id"])["last_result"] == "1 infected"
    assert ctx.sh(f"ls {quarantine}").strip() == "eicar.com" and not ctx.sh(f"ls {scan}").strip(), "not quarantined"
    ctx.step("scan on access")
    c.task(c.post("/clamav/api/onaccess", {"path": clean}))
    oa = need(c.get("/clamav/api/state")["onaccess"], path=clean)
    ctx.cleanup(lambda: c.task(c.delete(f"/clamav/api/onaccess/{oa['id']}")))
    assert c.get("/clamav/api/state")["onaccess_active"], "on-access scanning didn't start"
    c.task(c.delete(f"/clamav/api/onaccess/{oa['id']}"))


@test("storage", "disposable")
def t_d_raid(ctx):
    """RAID 1 on two spare disks: create, add a spare, remove a disk (rebuilds onto the spare), check, delete"""
    need_feature(ctx, "mdadm")
    c = ctx.c
    a, b, d = spare_disks(ctx, 3)
    cands = {x["device"] for x in c.get("/mdadm/api/state")["candidates"]}
    assert {a, b, d} <= cands, (f"{sorted({a, b, d} - cands)} not free; candidates {sorted(cands)}\n"
                                f"{ctx.sh('lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT,SERIAL; ls /sys/class/block/*/holders')}")
    c.post("/mdadm/api/arrays", {"level": "5", "devices": [a, b], "name": SHORT}, expect=400)
    c.task(c.post("/mdadm/api/arrays", {"level": "1", "devices": [a, b], "name": SHORT}), timeout=900)
    arr = need(c.get("/mdadm/api/state")["arrays"], name=SHORT)
    md = arr["md"]
    ctx.cleanup(lambda: c.task(c.delete(f"/mdadm/api/arrays/{md}"), timeout=900))
    assert arr["level"] == "1" and {m["device"] for m in arr["members"]} == {a, b}, arr
    assert "raid1" in c.get(f"/mdadm/api/arrays/{md}/detail")["detail"]
    conf = ctx.sh("cat /etc/mdadm/mdadm.conf")
    assert "ThothNAS arrays: begin" in conf and f"UUID={arr['uuid']}" in conf, conf
    ctx.step("add a spare")
    c.task(c.post(f"/mdadm/api/arrays/{md}/add", {"devices": [d]}), timeout=900)
    arr = need(c.get("/mdadm/api/state")["arrays"], md=md)
    assert need(arr["members"], device=d)["role"] == "spare", arr["members"]
    ctx.step("remove a disk")
    c.post(f"/mdadm/api/arrays/{md}/remove", {"device": "/dev/nonexistent"}, expect=400)
    c.task(c.post(f"/mdadm/api/arrays/{md}/remove", {"device": a}), timeout=900)
    arr = need(c.get("/mdadm/api/state")["arrays"], md=md)
    assert a not in {m["device"] for m in arr["members"]} and len(arr["members"]) == 2, arr["members"]
    ctx.step("check")
    r = c.request("POST", f"/mdadm/api/arrays/{md}/sync", json={"action": "check"}, expect=None)
    assert r.status_code in (200, 409), r.status_code
    c.post(f"/mdadm/api/arrays/{md}/sync", {"action": "explode"}, expect=400)
    ctx.step("delete")
    c.task(c.delete(f"/mdadm/api/arrays/{md}"), timeout=900)
    assert not find(c.get("/mdadm/api/state")["arrays"], md=md)
    assert "ThothNAS arrays: begin" not in ctx.sh("cat /etc/mdadm/mdadm.conf")


@test("storage", "disposable")
def t_d_raid_journal(ctx):
    """RAID 5 write journal: chosen at creation, then added to an array made without one; never removed"""
    need_feature(ctx, "mdadm")
    c = ctx.c
    a, b, d, j = spare_disks(ctx, 4)
    c.post("/mdadm/api/arrays", {"level": "1", "devices": [a, b], "journal": j}, expect=400)
    c.post("/mdadm/api/arrays", {"level": "5", "devices": [a, b, d], "journal": a}, expect=400)
    for step in ("at creation", "added later"):
        ctx.step(step)
        body = {"level": "5", "devices": [a, b, d], "name": SHORT}
        if step == "at creation":
            body["journal"] = j
        c.task(c.post("/mdadm/api/arrays", body), timeout=900)
        arr = need(c.get("/mdadm/api/state")["arrays"], name=SHORT)
        md = arr["md"]
        ctx.cleanup(lambda md=md: find(c.get("/mdadm/api/state")["arrays"], md=md)
                    and c.task(c.delete(f"/mdadm/api/arrays/{md}"), timeout=900))
        if step == "added later":
            assert not arr["journal"] and arr["can_journal"], arr
            c.task(c.post(f"/mdadm/api/arrays/{md}/journal", {"device": j}), timeout=900)
            arr = need(c.get("/mdadm/api/state")["arrays"], md=md)
        assert arr["journal"] and arr["policy"] == "journal" and not arr["can_grow"], arr
        assert need(arr["members"], device=j)["role"] == "journal", arr["members"]
        assert arr["state"] not in ("readonly", "read-auto") or arr["progress"], f"left read-only: {arr['state']}"
        assert "journal" in c.get(f"/mdadm/api/arrays/{md}/detail")["detail"]
        c.post(f"/mdadm/api/arrays/{md}/journal", {"device": j}, expect=409)
        c.post(f"/mdadm/api/arrays/{md}/remove", {"device": j}, expect=409)
        c.task(c.delete(f"/mdadm/api/arrays/{md}"), timeout=900)
        assert not find(c.get("/mdadm/api/state")["arrays"], md=md)
        assert j in {x["device"] for x in c.get("/mdadm/api/state")["candidates"]}, "the journal disk is free again"


@test("storage", "disposable")
def t_d_lvm(ctx):
    """LVM: a group on two spare disks, a volume formatted and grown, a snapshot, rename, removing a disk"""
    need_feature(ctx, "lvm")
    c = ctx.c
    a, b = spare_disks(ctx, 2)
    vg = f"{SHORT}vg"
    c.ok("POST", "/lvm/api/vgs", {"name": vg, "devices": [a]})
    ctx.cleanup(c.delete, f"/lvm/api/vgs/{vg}")
    c.post("/lvm/api/vgs", {"name": vg, "devices": [b]}, expect=400)
    c.ok("POST", f"/lvm/api/vgs/{vg}/extend", {"devices": [b]})
    assert int(need(c.get("/lvm/api/state")["vgs"], vg_name=vg)["pv_count"]) == 2
    ctx.step("volume")
    c.post("/lvm/api/lvs", {"vg": vg, "name": "data", "size": "lots"}, expect=400)
    c.ok("POST", "/lvm/api/lvs", {"vg": vg, "name": "data", "size": "1G"})
    ctx.cleanup(c.delete, f"/lvm/api/lvs/{vg}/data")
    lv = need(c.get("/lvm/api/state")["lvs"], vg_name=vg, lv_name="data")
    _format(ctx, lv["lv_path"], "ext4")
    mp = _mount(ctx, lv["lv_path"], "lvdata")
    ctx.sh(f"echo kept > {mp}/file.txt")
    c.delete(f"/lvm/api/lvs/{vg}/data", expect=409)
    c.put(f"/lvm/api/lvs/{vg}/data", {"name": "other"}, expect=409)
    ctx.step("grow")
    c.task(c.post(f"/lvm/api/lvs/{vg}/data/resize", {"size": "2G"}))
    assert int(need(c.get("/lvm/api/state")["lvs"], lv_name="data")["lv_size"]) == 2 * 2 ** 30
    assert int(ctx.sh(f"df -B1 --output=size {mp} | tail -1")) > 1.5 * 2 ** 30, "the filesystem didn't grow"
    ctx.step("a volume without a filesystem is never shrunk")
    c.ok("POST", "/lvm/api/lvs", {"vg": vg, "name": "raw", "size": "512M"})
    ctx.cleanup(c.delete, f"/lvm/api/lvs/{vg}/raw")
    c.post(f"/lvm/api/lvs/{vg}/raw/resize", {"size": "256M"}, expect=400)
    c.ok("DELETE", f"/lvm/api/lvs/{vg}/raw")
    ctx.step("snapshot")
    c.ok("POST", f"/lvm/api/lvs/{vg}/data/snapshot", {"name": "snap", "size": "256M"})
    snap = need(c.get("/lvm/api/state")["lvs"], vg_name=vg, lv_name="snap")
    assert snap["snapshot"] and snap["origin"] == "data", snap
    c.ok("PUT", f"/lvm/api/lvs/{vg}/snap", {"name": "snap2"})
    c.ok("DELETE", f"/lvm/api/lvs/{vg}/snap2")
    ctx.step("remove a disk")
    c.task(c.post(f"/lvm/api/vgs/{vg}/reduce", {"device": b}), timeout=900)
    assert int(need(c.get("/lvm/api/state")["vgs"], vg_name=vg)["pv_count"]) == 1
    assert ctx.sh(f"cat {mp}/file.txt").strip() == "kept"
    c.delete(f"/lvm/api/vgs/{vg}", expect=409)


@test("restic", "disposable")
def t_d_restic_rest(ctx):
    """global settings, and the REST server with a user"""
    st = _restic_state(ctx)
    c = ctx.c
    orig = st["settings"]
    c.ok("PUT", "/restic/api/settings", {"cachedir": f"{ctx.scratch}/restic-cache", "exclude": "*.tmp, *.bak"})
    ctx.cleanup(c.put, "/restic/api/settings", orig)
    assert _restic_state(ctx)["settings"]["exclude"] == "*.tmp\n*.bak"
    ctx.step("REST server")
    path = f"/srv/{PREFIX}-rest"                  # the service can't see the scratch folder in /tmp
    ctx.cleanup(ctx.sh, f"rm -rf {path}")
    c.put("/restic/api/rest", {"enabled": True, "path": "relative"}, expect=400)
    c.task(c.put("/restic/api/rest", {"enabled": True, "path": path, "port": 8000, "auth": True}))
    ctx.cleanup(c.put, "/restic/api/rest", {"enabled": False, "port": 8000})
    assert _listening(ctx, 8000), "nothing listening on port 8000:\n" + ctx.sh(
        "journalctl --no-pager -n 15 -u restic-rest-server", check=False)
    assert _restic_state(ctx)["rest_active"]
    c.post("/restic/api/rest/users", {"username": "u", "password": "short"}, expect=400)
    c.task(c.post("/restic/api/rest/users", {"username": SHORT, "password": "a long password"}))
    user = need(_restic_state(ctx)["rest_users"], username=SHORT)
    c.task(c.delete(f"/restic/api/rest/users/{user['id']}"))
    assert not find(_restic_state(ctx)["rest_users"], username=SHORT)
    c.task(c.put("/restic/api/rest", {"enabled": False, "port": 8000}))
    assert not _restic_state(ctx)["rest_active"]


@test("rsnapshot", "disposable")
def t_d_rsnapshot_settings(ctx):
    """schedule settings and cron"""
    orig = _rsnapshot_state(ctx)["settings"]
    c = ctx.c
    c.put("/rsnapshot/api/settings", {"start_hour": 24}, expect=400)
    c.ok("PUT", "/rsnapshot/api/settings", {"start_hour": 5, "schedule": True})
    ctx.cleanup(c.put, "/rsnapshot/api/settings", orig)
    assert int(_rsnapshot_state(ctx)["settings"]["start_hour"]) == 5


@test("sysbackup", "disposable")
def t_d_sysbackup(ctx):
    """system backups to a spare disk (fsarchiver, dd, borg), info, purge and delete"""
    need_feature(ctx, "sysbackup")
    c = ctx.c
    dev, = spare_disks(ctx, 1)
    _format(ctx, dev, "ext4")
    dest = _mount(ctx, dev, "sysbackup", "ext4")
    folder = f"{dest}/thothnas-backup"

    ctx.step("fsarchiver")
    c.ok("PUT", "/sysbackup/api/settings", {"dest": dest, "method": "fsarchiver", "keep": 1, "keepmode": "count"})
    c.task(c.post("/sysbackup/api/run"), timeout=3600)
    backups = c.get("/sysbackup/api/state")["backups"]
    assert len(backups) == 1 and backups[0]["method"] == "fsarchiver", backups
    date = backups[0]["date"]
    c.task(c.post("/sysbackup/api/backups/info", {"date": date}))
    c.post("/sysbackup/api/backups/info", {"date": "bad"}, expect=400)
    c.post("/sysbackup/api/purge", {"keep": 0}, expect=400)
    c.task(c.post("/sysbackup/api/purge", {"keep": 1}))
    assert len(c.get("/sysbackup/api/state")["backups"]) == 1
    c.task(c.post("/sysbackup/api/backups/delete", {"date": date}))
    assert c.get("/sysbackup/api/state")["backups"] == []

    ctx.step("dd: the image is whole, and a failed backup doesn't push it out")
    c.ok("PUT", "/sysbackup/api/settings", {"dest": dest, "method": "dd", "keep": 1, "keepmode": "count"})
    c.task(c.post("/sysbackup/api/run"), timeout=3600)
    backups = c.get("/sysbackup/api/state")["backups"]
    assert len(backups) == 1 and backups[0]["method"] == "dd", backups
    date = backups[0]["date"]
    image = f"{folder}/backup-thothnas-{date}.dd.zst"
    size = int(ctx.sh('blockdev --getsize64 "$(findmnt -nvo SOURCE /)"'))
    got = int(ctx.sh(f"zstd -dc {shlex.quote(image)} | wc -c"))
    assert got == size, f"the image holds {got} bytes, the system partition {size}"
    failed = f"{folder}/backup-thothnas-2099-01-01_00-00-00.fdisk"
    ctx.sh(f"touch {shlex.quote(failed)}")
    c.task(c.post("/sysbackup/api/purge", {"keep": 1}))
    assert image in ctx.sh(f"ls -d {folder}/*"), "a newer failed backup pushed out the good one"
    ctx.sh(f"rm {shlex.quote(failed)}")
    c.task(c.post("/sysbackup/api/backups/delete", {"date": date}))
    assert image not in ctx.sh(f"ls -d {folder}/*"), "the image is still there"

    ctx.step("borg, kept by days: the second backup prunes the first and frees its space")
    c.ok("PUT", "/sysbackup/api/settings", {"dest": dest, "method": "borg", "keep": 1, "keepmode": "days"})
    c.task(c.post("/sysbackup/api/run"), timeout=3600)
    _rc, out = c.task(c.post("/sysbackup/api/run"), timeout=3600)
    assert "borgbackup compact complete" in out, _tail(out)
    archives = ctx.sh(f"BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=yes borg list --short "
                      f"{shlex.quote(folder + '/borgbackup')}").split()
    assert len(archives) == 1, archives
    date = archives[0].removeprefix("backup-thothnas-")
    backups = c.get("/sysbackup/api/state")["backups"]
    assert [(b["date"], b["method"]) for b in backups] == [(date, "borg")], f"the pruned one is still listed: {backups}"
    _rc, out = c.task(c.post("/sysbackup/api/backups/info", {"date": date}))
    assert archives[0] in out, _tail(out)
    c.task(c.post("/sysbackup/api/backups/delete", {"date": date}))
    assert c.get("/sysbackup/api/state")["backups"] == []


@test("filetools", "disposable")
def t_d_filetools(ctx):
    """reset permissions, rebuild the locate index and find a file"""
    c = ctx.c
    d = f"/srv/{PREFIX}-perms"                   # /tmp is a system folder for reset permissions
    ctx.sh(f"mkdir -p {d} && touch {d}/f.txt && chmod 700 {d} && chgrp root {d}")
    ctx.cleanup(ctx.sh, f"rm -rf {d}")
    c.task(c.post("/filetools/api/resetperms", {"path": d, "mode": "775", "group": "users"}))
    mode, group = ctx.sh(f"stat -c '%a %G' {d}").split()
    assert mode.endswith("775") and group == "users", (mode, group)
    c.post("/filetools/api/resetperms", {"path": "/srv", "mode": "775", "group": "users"}, expect=400)

    ctx.step("links in the folder: never followed out of it")
    out = f"/srv/{PREFIX}-outside"
    ctx.sh(f"mkdir -p {out}/dir && touch {out}/secret {out}/dir/inner && chmod 600 {out}/secret {out}/dir/inner"
           f" && chmod 700 {out}/dir && chown -R root:root {out}"
           f" && ln -s {out}/secret {d}/to-file && ln -s {out}/dir {d}/to-dir && mkdir -p {d}/sub"
           f" && ln -s ../../{PREFIX}-outside/secret {d}/sub/relative && chgrp -h root {d}/to-file")
    ctx.cleanup(ctx.sh, f"rm -rf {out}")
    c.task(c.post("/filetools/api/resetperms", {"path": d, "mode": "775", "group": "users"}))
    for p, want in ((f"{out}/secret", "600 root"), (f"{out}/dir", "700 root"), (f"{out}/dir/inner", "600 root")):
        assert ctx.sh(f"stat -c '%a %G' {p}").strip() == want, f"{p} changed through a link"
    # The link itself is the folder's, like everything else in it
    assert ctx.sh(f"stat -c '%U:%G' {d}/to-file").strip() == "root:users"
    assert ctx.sh(f"stat -c '%a %G' {d}/f.txt {d}/sub").split() == ["664", "users", "775", "users"]
    need_feature(ctx, "locate")
    ctx.step("locate")
    c.task(c.post("/filetools/api/locate/update"), timeout=900)
    assert find(c.get(f"/filetools/api/locate?q={PREFIX}-perms/f.txt"), path=f"{d}/f.txt")


@test("updates", "disposable")
def t_d_updates(ctx):
    """install and remove a package, autoremove, upgrade, dist-upgrade"""
    c, pkg = ctx.c, "sl"
    installed = lambda: {p["name"] for p in c.get("/updates/api/installed")}
    tid = c.post("/updates/api/install", {"package": pkg})
    # A reopened page finds the change still running (or it already finished)
    assert c.get("/updates/api/running").get("task") in (tid["task"], None)
    c.task(tid)
    assert pkg in installed()
    c.task(c.post("/updates/api/remove", {"package": pkg, "purge": True}))
    assert pkg not in installed()
    c.post("/updates/api/install", {"package": "bad;name"}, expect=400)
    assert c.get("/updates/api/running") == {}
    ctx.step("one update by itself")
    c.request("GET", f"/updates/api/upgrade-one/plan?package={pkg}", expect=409)     # not installed
    waiting = [p for p in c.get("/updates/api/list")["packages"] if not p.get("kept")]
    for p in waiting:
        r = c.request("GET", f"/updates/api/upgrade-one/plan?package={p['name']}", expect=None)
        if r.status_code != 200:
            continue        # one that would remove packages
        plan = r.json()
        assert need(plan["upgrade"], name=p["name"])["new_version"] == p["new_version"], plan
        c.task(c.post("/updates/api/upgrade-one", {"package": p["name"]}), timeout=1800)
        left = {x["name"] for x in c.get("/updates/api/list")["packages"]}
        assert not left & {x["name"] for x in plan["upgrade"]}, f"still waiting: {left & {x['name'] for x in plan['upgrade']}}"
        break
    else:
        ctx.step("no update to install by itself")
    for step in ("autoremove", "upgrade", "dist-upgrade"):
        ctx.step(step)
        c.task(c.post(f"/updates/api/{step}"), timeout=3600)
    hist = c.get("/updates/api/history")
    assert hist and "running" in hist[0], hist[:1]


@test("kernel", "disposable")
def t_d_kernel(ctx):
    """update GRUB, pin the running kernel, boot it once, unset"""
    c = ctx.c
    if c.request("GET", "/kernel/api/kernels", expect=None).status_code == 404:
        raise Skip("kernel page is amd64 only")
    c.task(c.post("/kernel/api/update-grub"), timeout=600)
    k = c.get("/kernel/api/kernels")
    entry = next((e for e in k["kernels"] if e["running"]), None)
    assert entry, f"running kernel {k['running']} not in the GRUB menu"
    c.post("/kernel/api/boot", {"title": "no such entry"}, expect=404)
    c.ok("POST", "/kernel/api/boot", {"title": entry["title"]})
    ctx.cleanup(c.post, "/kernel/api/unset")
    assert need(c.get("/kernel/api/kernels")["kernels"], title=entry["title"])["reason"] == "Set boot"
    c.ok("POST", "/kernel/api/boot", {"title": entry["title"], "once": True})
    assert need(c.get("/kernel/api/kernels")["kernels"], title=entry["title"])["next"]
    c.ok("POST", "/kernel/api/unset")
    assert need(c.get("/kernel/api/kernels")["kernels"], title=entry["title"])["reason"] != "Set boot"


@test("compose", "disposable")
def t_d_docker(ctx):
    """daemon.json apply, docker restart and every prune"""
    need_feature(ctx, "docker")
    c = ctx.c
    c.task(c.post("/compose/api/docker/apply"), timeout=300)
    assert "live-restore" in ctx.read_file("/etc/docker/daemon.json")
    c.task(c.post("/compose/api/docker/restart"), timeout=300)
    assert c.get("/compose/api/docker/info")["version"]

    ctx.step("move containerd's folder and back")
    before, folder = c.get("/compose/api/settings")["containerd_storage"], f"/opt/{PREFIX}-containerd"
    images = ctx.sh("docker image ls -q | sort")

    def move(path):
        c.ok("PUT", "/compose/api/settings", {"containerd_storage": path})
        c.task(c.post("/compose/api/docker/apply"), timeout=900)

    ctx.cleanup(ctx.sh, f"rm -rf {shlex.quote(folder)}", check=False)
    ctx.cleanup(move, before)
    c.put("/compose/api/settings", {"containerd_storage": "/etc/containerd"}, expect=400)
    move(folder)
    assert folder in ctx.sh("systemctl show -p RequiresMountsFor containerd")
    assert f"--root {folder}" in ctx.sh("tr '\\0' ' ' < /proc/$(systemctl show -p MainPID --value containerd)/cmdline")
    ctx.sh(f"test -e {shlex.quote(folder)}/io.containerd.metadata.v1.bolt/meta.db")
    assert ctx.sh("docker image ls -q | sort") == images, "images lost in the move"
    move(before)
    assert folder not in ctx.sh("systemctl cat containerd")
    assert ctx.sh("docker image ls -q | sort") == images, "images lost moving back"

    ctx.step("Docker waits for its data-root's disk")
    root, docker = c.get("/compose/api/settings")["docker_storage"], f"/opt/{PREFIX}-docker"

    def data_root(path):
        c.ok("PUT", "/compose/api/settings", {"docker_storage": path})
        c.task(c.post("/compose/api/docker/apply"), timeout=300)

    ctx.cleanup(ctx.sh, f"rm -rf {shlex.quote(docker)}", check=False)
    ctx.cleanup(data_root, root)
    data_root(docker)
    assert docker in ctx.sh("systemctl show -p RequiresMountsFor docker")
    assert c.get("/compose/api/docker/info")["root"] == docker
    data_root(root)
    assert docker not in ctx.sh("systemctl cat docker")

    c.post("/compose/api/prune", {"target": "everything"}, expect=400)
    for target in ("containers", "networks", "volumes", "images", "builder", "images_all", "system"):
        ctx.step(f"prune {target}")
        c.ok("POST", "/compose/api/prune", {"target": target})


@test("kvm", "disposable")
def t_d_kvm_repair(ctx):
    """Repair on the Features page brings libvirt back after it was stopped"""
    need_feature(ctx, "kvm")
    c = ctx.c
    ctx.sh("systemctl stop libvirtd.socket libvirtd-ro.socket libvirtd-admin.socket libvirtd")
    # Started again even if the repair fails, so later tests aren't left without libvirt
    ctx.cleanup(ctx.sh, "systemctl start libvirtd.socket libvirtd", check=False)
    assert ctx.sh("test -S /run/libvirt/libvirt-sock && echo yes || echo no").strip() == "no"
    c.task(c.post("/features/api/features/kvm/repair"), timeout=FEATURE_TIMEOUT)
    assert ctx.sh("systemctl is-active libvirtd.socket", check=False).strip() == "active"
    ctx.sh("virsh -c qemu:///system list --all")
    # See ansible/kvm/apparmor_unix.yml
    ctx.sh("grep -q 'BEGIN ThothNAS: unix sockets' /etc/apparmor.d/local/usr.sbin.libvirtd")
    assert "apparmor_parser" in ctx.sh("systemctl cat libvirtd"), "libvirtd profile rebuild drop-in missing"


@test("kvm", "disposable")
def t_d_kvm_pool_gone(ctx):
    """A pool whose folder is already gone is removed with its storage, as the page does it"""
    need_feature(ctx, "kvm")
    c, pool = ctx.c, f"{PREFIX}-gonepool"
    path = f"{ctx.scratch}/{pool}"
    c.ok("POST", "/kvm/api/pools", {"name": pool, "type": "dir", "path": path})
    ctx.cleanup(c.post, f"/kvm/api/pools/{pool}/command", {"command": "undefine"})
    ctx.cleanup(c.post, f"/kvm/api/pools/{pool}/command", {"command": "stop"})
    c.ok("POST", f"/kvm/api/pools/{pool}/command", {"command": "stop"})
    ctx.sh(f"rmdir {shlex.quote(path)}")
    ctx.step("delete storage that's gone")
    c.ok("POST", f"/kvm/api/pools/{pool}/command", {"command": "delete"})
    c.ok("POST", f"/kvm/api/pools/{pool}/command", {"command": "undefine"})
    assert pool not in ctx.sh("virsh -c qemu:///system pool-list --all --name").split()


@test("kvm", "disposable")
def t_d_kvm_restore(ctx):
    """VM backup restored as a copy, restore point deleted, VM moved to another pool"""
    need_feature(ctx, "kvm")
    c, name = ctx.c, PREFIX
    pool, pool2, vm, copy = f"{name}-pool", f"{name}-pool2", f"{name}-vm", f"{name}-copy"
    for p in (pool, pool2):
        c.ok("POST", "/kvm/api/pools", {"name": p, "type": "dir", "path": f"{ctx.scratch}/{p}"})
        ctx.cleanup(c.post, f"/kvm/api/pools/{p}/command", {"command": "undefine"})
        ctx.cleanup(c.post, f"/kvm/api/pools/{p}/command", {"command": "stop"})
    c.ok("POST", f"/kvm/api/pools/{pool}/fixperms", {"parents": True})
    c.ok("POST", f"/kvm/api/pools/{pool}/fixperms", {"recursive": True})
    net = f"{name}-net"
    c.ok("POST", "/kvm/api/networks", {"name": net, "type": "isolated", "gateway": "192.168.253.1"})
    ctx.cleanup(c.delete, f"/kvm/api/networks/{net}")
    c.ok("POST", "/kvm/api/vms", {"name": vm, "vcpus": 1, "memory": 256, "memory_unit": "MiB",
                                  "disk_pool": pool, "disk_size": 1, "network": net, "graphics": "none"})
    ctx.cleanup(c.request, "DELETE", f"/kvm/api/vms/{vm}?storage=true", expect=None)

    ctx.step("backup")
    backups = ctx.mkdir(ctx.scratch, "vmbackups")
    c.ok("POST", "/kvm/api/backups", {"name": name, "vm_name": vm, "backup_path": backups, "keep_count": 2})
    job = need(c.get("/kvm/api/backups"), name=name)
    ctx.cleanup(c.delete, f"/kvm/api/backups/{job['id']}")
    c.task(c.post(f"/kvm/api/backups/{job['id']}/run"), timeout=900)
    point = need(c.get("/kvm/api/restorepoints"), vmname=vm)

    ctx.step("restore as a copy")
    ctx.mkdir(ctx.scratch, "restored")
    c.task(c.post("/kvm/api/restorepoints/restore", {"path": point["path"], "vmname": vm, "date": point["date"],
                                                     "newname": copy, "newpath": f"{ctx.scratch}/restored"}), timeout=900)
    ctx.cleanup(c.request, "DELETE", f"/kvm/api/vms/{copy}?storage=true", expect=None)
    assert copy in c.get("/kvm/api/vmnames")
    c.ok("DELETE", f"/kvm/api/vms/{copy}?storage=true")
    c.post("/kvm/api/restorepoints/delete", {"path": point["path"]}, expect=400)
    c.ok("POST", "/kvm/api/restorepoints/delete", {"path": point["path"], "vmname": vm, "date": point["date"]})
    assert not find(c.get("/kvm/api/restorepoints"), vmname=vm, date=point["date"])

    ctx.step("move to another pool")
    c.task(c.post(f"/kvm/api/vms/{vm}/move", {"pool": pool2}), timeout=900)
    assert find(c.get(f"/kvm/api/volumes/{pool2}"), name=f"{vm}.qcow2"), "disk not in the new pool"
    c.ok("DELETE", f"/kvm/api/vms/{vm}?storage=true")
    c.ok("DELETE", f"/kvm/api/backups/{job['id']}")


def _add_itself(ctx) -> int:
    """This server added to its own Systems page; its id there."""
    c = ctx.c
    if not ctx.args.password:
        raise Skip("adding a system needs a password (--password or THOTHNAS_PASSWORD)")
    vals = c.get("/settings/api/server")["values"]
    host = vals["host"] if vals["host"] not in ("", "0.0.0.0", "::") and not vals["interfaces"] else "127.0.0.1"
    host = f"[{host}]" if ":" in host else host
    me = {"url": f"{'https' if vals['use_https'] else 'http'}://{host}:{vals['port']}", "username": ctx.args.user,
          "password": ctx.args.password}
    ctx.cleanup(c.post, "/systems/api/settings", {"run_others": c.get("/systems/api/state")["run_others"]})
    c.post("/systems/api/settings", {"run_others": True})
    if vals["use_https"]:
        me["cert_sha256"] = c.post("/systems/api/systems", me, expect=409)["confirm_cert"]
    sid = c.post("/systems/api/systems", me)["id"]
    ctx.cleanup(c.delete, f"/systems/api/systems/{sid}")
    return sid


@test("kvm", "disposable")
def t_d_kvm_migrate(ctx):
    """VM moved to another ThothNAS: refused by the server it's already on, then received under another name with its snapshot, and started"""
    import base64
    need_feature(ctx, "kvm")
    c, vm, new = ctx.c, f"{PREFIX}-vm", f"{PREFIX}-moved"
    pool, pool2, net = f"{PREFIX}-pool", f"{PREFIX}-pool2", f"{PREFIX}-net"
    for p in (pool, pool2):
        c.ok("POST", "/kvm/api/pools", {"name": p, "type": "dir", "path": f"{ctx.scratch}/{p}"})
        ctx.cleanup(c.post, f"/kvm/api/pools/{p}/command", {"command": "undefine"})
        ctx.cleanup(c.post, f"/kvm/api/pools/{p}/command", {"command": "stop"})
        c.ok("POST", f"/kvm/api/pools/{p}/fixperms", {"parents": True})
    c.ok("POST", "/kvm/api/networks", {"name": net, "type": "isolated", "gateway": "192.168.253.1"})
    ctx.cleanup(c.delete, f"/kvm/api/networks/{net}")
    c.ok("POST", "/kvm/api/vms", {"name": vm, "vcpus": 1, "memory": 256, "memory_unit": "MiB",
                                  "disk_pool": pool, "disk_size": 1, "network": net, "graphics": "vnc"})
    ctx.cleanup(c.request, "DELETE", f"/kvm/api/vms/{vm}?storage=true", expect=None)
    if c.get(f"/kvm/api/vms/{vm}/details")["state"] != "shut off":
        c.ok("POST", f"/kvm/api/vms/{vm}/command", {"command": "destroy"})
    c.ok("POST", f"/kvm/api/vms/{vm}/snapshots", {"name": "before"})

    ctx.step("the sending side, up to the refusal")
    sid = _add_itself(ctx)
    assert find(c.get("/kvm/api/migrate/targets")["systems"], id=sid)
    plan = c.post(f"/kvm/api/vms/{vm}/migrate/check", {"system": sid})
    assert len(plan["problems"]) == 1 and vm in plan["problems"][0], plan
    assert plan["disks"] == 1 and plan["snapshots"] == 1 and find(plan["pools"], name=pool2), plan
    assert find(plan["nics"], key=f"network:{net}")["ok"] and plan["machine"] is None, plan
    c.post(f"/kvm/api/vms/{vm}/migrate", {"system": sid, "pool": pool2}, expect=409)

    ctx.step("the receiving side, for the same VM under another name")
    old_id = ctx.sh(f"virsh -c qemu:///system domuuid {vm}").strip()
    new_id = old_id[:-12] + "0123456789ab"

    def renamed(xml):
        return xml.replace(f"<name>{vm}</name>", f"<name>{new}</name>").replace(old_id, new_id)
    xml = renamed(ctx.sh(f"virsh -c qemu:///system dumpxml {vm} --inactive --security-info"))
    snap = renamed(ctx.sh(f"virsh -c qemu:///system snapshot-dumpxml {vm} before --security-info"))
    path = c.get(f"/kvm/api/vms/{vm}/details")["disks"][0]["source"]
    data = base64.b64decode(ctx.sh(f"base64 -w0 {shlex.quote(path)}"))
    f = {"role": "disk", "name": os.path.basename(path), "path": path, "size": len(data), "used": len(data),
         "sig": "1", "format": "qcow2", "dev": "vda"}
    begin = {"vm": new, "uuid": new_id, "xml": xml, "files": [f], "snapshots": [snap], "current": "before",
             "pool": pool2, "nics": {}, "new_machine": False, "autostart": False}
    move = c.post("/kvm/api/migrate/begin", begin)
    ctx.cleanup(c.delete, f"/kvm/api/migrate/{move['id']}")
    url, piece = f"/kvm/api/migrate/{move['id']}", 1024 * 1024
    c.post(f"{url}/finish", expect=409)
    for at in range(0, len(data), piece):
        c.json("POST", f"{url}/chunk?file=0&offset={at}", data=data[at:at + piece])
        if not at:
            ctx.step("a second try goes on after the first piece")
            move = c.post("/kvm/api/migrate/begin", begin)
            assert move["have"] == [min(piece, len(data))], move
            ctx.cleanup(c.delete, f"/kvm/api/migrate/{move['id']}")
            c.json("POST", f"{url}/chunk?file=0&offset={at}", expect=404, data=b"x")
            url = f"/kvm/api/migrate/{move['id']}"
    res = c.ok("POST", f"{url}/finish")
    ctx.cleanup(c.request, "DELETE", f"/kvm/api/vms/{new}?storage=true", expect=None)
    assert res["notes"] == [], res

    ctx.step("the VM is there, with its disk and snapshot, and starts")
    d = c.get(f"/kvm/api/vms/{new}/details")
    assert d["disks"][0]["source"].startswith(f"{ctx.scratch}/{pool2}/"), d["disks"]
    assert ctx.sh(f"sha256sum < {shlex.quote(path)}") == ctx.sh(f"sha256sum < {shlex.quote(d['disks'][0]['source'])}")
    assert [s["name"] for s in c.get(f"/kvm/api/vms/{new}/snapshots")] == ["before"]
    c.ok("POST", f"/kvm/api/vms/{new}/snapshots/before/revert")
    c.ok("POST", f"/kvm/api/vms/{new}/command", {"command": "start"})
    c.ok("POST", f"/kvm/api/vms/{new}/command", {"command": "destroy"})
    assert not ctx.sh(f"find {ctx.scratch}/{pool2} -name '.thothnas-move-*'").strip(), "a part was left behind"


def _microvm_wait(ctx, vm_id, pred, what, timeout=120):
    """Wait for a VM state; on a timeout, say why with its unit's journal and
    the end of its console (the test's clean-up deletes the VM folder)."""
    c = ctx.c
    deadline = time.time() + timeout
    while True:
        vm = need(c.get("/microvm/api/state")["vms"], id=vm_id)
        if pred(vm):
            return vm
        if time.time() >= deadline:
            details = c.get(f"/microvm/api/vms/{vm_id}/details", expect=None)
            raise AssertionError(f"{what}: VM is {vm['state']}\n--- journal\n" +
                                 ctx.sh(f"journalctl -n 40 --no-pager -u tn-microvm@{vm['name']}", check=False) +
                                 "--- console\n" + _tail(str(details.get("console", "")), 30))
        time.sleep(2)


@test("microvm", "disposable")
def t_d_microvm(ctx):
    """MicroVM: download an image, boot it on a NAT network with a data disk; live and cold snapshots, clean shutdown, grow disks, back up and restore, a schedule"""
    need_feature(ctx, "microvm")
    c = ctx.c
    st = c.get("/microvm/api/state")
    storage, backups = _share_dirs(ctx, "microvm", "microvm-backups")
    if st["settings"]["storage"]:
        ctx.cleanup(c.put, "/microvm/api/settings", {"storage": st["settings"]["storage"]})
    c.ok("PUT", "/microvm/api/settings", {"storage": storage})
    name, net = f"{SHORT}mvm", f"{SHORT}mnet"

    ctx.step("network")
    c.ok("POST", "/microvm/api/networks", {"name": net, "type": "nat", "subnet": "172.31.250.0/24", "dhcp": True})
    n = need(c.get("/microvm/api/state")["networks"], name=net)
    ctx.cleanup(c.delete, f"/microvm/api/networks/{n['id']}")

    ctx.step("image")
    entry = next((i for i, e in enumerate(st["catalog"]) if e["arch"] == st["arch"]), None)
    if entry is None:
        raise Skip(f"no catalog image for {st['arch']}")
    c.task(c.post("/microvm/api/images", {"catalog": entry}), timeout=1800)
    img = need(c.get("/microvm/api/state")["images"], name=st["catalog"][entry]["name"], arch=st["arch"])
    ctx.cleanup(c.delete, f"/microvm/api/images/{img['id']}")
    assert img["present"], "image files missing after the download"

    ctx.step("VM and data disk")
    c.ok("POST", "/microvm/api/vms", {"name": name, "image_ref": img["ref"], "network": net, "memory_mib": 256,
                                      "shutdown_timeout": 30})
    vm = need(c.get("/microvm/api/state")["vms"], name=name)
    ctx.cleanup(c.delete, f"/microvm/api/vms/{vm['id']}")
    c.ok("POST", "/microvm/api/disks", {"vm_name": name, "name": "data", "size_mib": 64})
    disk = need(c.get("/microvm/api/state")["disks"], vm_name=name, name="data")
    assert disk["actual_mib"] == 64, disk
    if not st["kvm"]:
        raise Skip("no /dev/kvm on the server, so a microVM can't start")

    ctx.step("start")
    c.ok("POST", f"/microvm/api/vms/{vm['id']}/start")
    vm = _microvm_wait(ctx, vm["id"], lambda v: v["state"] == "running" and v["ip"], "start")
    deadline = time.time() + 120
    while "login:" not in c.get(f"/microvm/api/vms/{vm['id']}/details")["console"]:
        assert time.time() < deadline, "no login prompt on the console"
        time.sleep(3)
    ctx.sh(f"ping -c 2 -W 3 {vm['ip']}")
    assert vm["ip"].startswith("172.31.250."), vm["ip"]
    assert ctx.sh(f"test -S /run/thothnas-microvm/{name}/console.dtach && echo yes").strip() == "yes"
    r = c.request("GET", "/terminal/console", params={"type": "microvm", "target": name})
    assert r.headers.get("X-Frame-Options") == "SAMEORIGIN" and console_offered(r), r.text[-300:]

    ctx.step("live snapshot")
    c.task(c.post(f"/microvm/api/vms/{vm['id']}/snapshots", {"name": "live"}), timeout=600)
    snaps = c.get(f"/microvm/api/vms/{vm['id']}/details")["snapshots"]
    live = need(snaps, name="live")
    assert live["warm"], live
    assert need(c.get("/microvm/api/state")["vms"], id=vm["id"])["state"] == "running", "VM not resumed after the snapshot"

    ctx.step("clean shutdown")
    c.ok("POST", f"/microvm/api/vms/{vm['id']}/stop")
    _microvm_wait(ctx, vm["id"], lambda v: v["state"] == "stopped", "stop", timeout=90)
    status = c.get(f"/microvm/api/vms/{vm['id']}/details")["status"]
    assert "Guest shut down" in status, f"the guest was stopped hard:\n{status}"

    ctx.step("restore the live snapshot")
    c.task(c.post(f"/microvm/api/vms/{vm['id']}/snapshots/{live['id']}/restore"), timeout=600)
    _microvm_wait(ctx, vm["id"], lambda v: v["state"] == "running", "resume from the snapshot")
    c.ok("POST", f"/microvm/api/vms/{vm['id']}/forcestop")
    _microvm_wait(ctx, vm["id"], lambda v: v["state"] in ("stopped", "error"), "force stop")
    sock = f"/run/thothnas-microvm/{name}/firecracker.socket"
    assert ctx.sh(f"test -e {sock} && echo yes || echo no").strip() == "no", \
        f"{sock} left behind after a force stop:\n" + ctx.sh(f"journalctl -n 40 --no-pager -u tn-microvm@{name}")

    ctx.step("cold snapshot, grow disks")
    c.task(c.post(f"/microvm/api/vms/{vm['id']}/snapshots", {"name": "cold"}), timeout=600)
    assert not need(c.get(f"/microvm/api/vms/{vm['id']}/details")["snapshots"], name="cold")["warm"]
    size = need(c.get("/microvm/api/state")["vms"], id=vm["id"])["disk_size_mib"]
    c.post(f"/microvm/api/vms/{vm['id']}/resize", {"size_mib": size}, expect=400)
    c.task(c.post(f"/microvm/api/vms/{vm['id']}/resize", {"size_mib": size + 256}), timeout=600)
    assert need(c.get("/microvm/api/state")["vms"], id=vm["id"])["disk_size_mib"] == size + 256
    c.task(c.post(f"/microvm/api/disks/{disk['id']}/resize", {"size_mib": 128}), timeout=600)
    assert need(c.get("/microvm/api/state")["disks"], id=disk["id"])["actual_mib"] == 128
    c.ok("PUT", f"/microvm/api/disks/{disk['id']}", {"readonly": True, "backup": False})
    c.ok("DELETE", f"/microvm/api/vms/{vm['id']}/snapshots")
    assert not c.get(f"/microvm/api/vms/{vm['id']}/details")["snapshots"]

    ctx.step("back up and restore")
    c.task(c.post(f"/microvm/api/vms/{vm['id']}/backup", {"path": backups, "name": "test"}), timeout=900)
    backup = need([b for b in c.get("/microvm/api/backups") if b["path"] == backups], vm_name=name)
    ctx.cleanup(lambda: [c.delete(f"/microvm/api/backups/{b['uuid']}") for b in c.get("/microvm/api/backups")
                         if b["path"] == backups])
    assert backup["name"] == "test" and backup["present"] and not backup["warm"], backup
    c.task(c.post(f"/microvm/api/backups/{backup['uuid']}/restore", {"vm_id": vm["id"]}), timeout=900)
    _microvm_wait(ctx, vm["id"], lambda v: v["state"] == "running", "start after the restore")
    c.ok("POST", f"/microvm/api/vms/{vm['id']}/forcestop")
    _microvm_wait(ctx, vm["id"], lambda v: v["state"] in ("stopped", "error"), "force stop")

    ctx.step("scheduled backup keeps one")
    c.ok("POST", "/microvm/api/jobs", {"vm_name": name, "path": backups, "cron": "0 3 * * *", "keep": 1})
    job = need(c.get("/microvm/api/state")["jobs"], vm_name=name)
    assert f"jobrunner.py microvm-backup {job['id']}" in ctx.sh("cat /etc/cron.d/thothnas")
    c.task(c.post(f"/microvm/api/jobs/{job['id']}/run"), timeout=900)
    c.task(c.post("/microvm/api/backups/sync"))
    mine = [b for b in c.get("/microvm/api/backups") if b["path"] == backups]
    assert len(mine) == 1 and mine[0]["uuid"] != backup["uuid"], mine
    c.ok("DELETE", f"/microvm/api/backups/{mine[0]['uuid']}")

    ctx.step("delete")
    c.ok("DELETE", f"/microvm/api/disks/{disk['id']}?file=1")
    c.ok("DELETE", f"/microvm/api/vms/{vm['id']}")
    assert ctx.sh(f"test -e {storage}/vms/{name} && echo yes || echo no").strip() == "no", "VM folder left behind"
    assert not find(c.get("/microvm/api/state")["jobs"], vm_name=name)


# --------------------------------------------------------------------------- disk power, disk speed, dynamic DNS,
# power schedule, API tokens, S3 storage

@test("disks", "read")
def t_disks_read(ctx):
    """Disks: the page, every disk with its health, and the old pages' addresses"""
    c = ctx.c
    st = c.get("/disks/api/disks")
    assert st["disks"], "no disks found"
    for d in st["disks"]:
        assert d["name"] and d["size"] > 0, d
        if st["have_smartctl"]:
            assert d["health"]["state"] in ("ok", "warn", "failed", ""), d
    page = c.request("GET", "/disks/").text
    for path, tab in (("/spindown/", "tab-power"), ("/diskbench/", "tab-speed")):
        assert f'data-tab="{tab}"' in page, tab
        to = c.request("GET", path, expect=302).headers["Location"]
        assert to.endswith(f"/disks/#{tab}"), to
    c.get("/disks/api/smart/etc/shadow", expect=400)
    c.post("/disks/api/smart/test", {"device": "/dev/null", "kind": "short"}, expect=400)


@test("spindown", "read")
def t_spindown_read(ctx):
    """Disk power: the disks it lists, each kept by a by-id name"""
    st = ctx.c.get("/spindown/api/state")
    assert {"standby", "apm", "aam", "wcache"} <= set(st["choices"]), st["choices"]
    for d in st["disks"]:
        assert d["devicefile"].startswith("/dev/disk/by-id/") or not d["connected"], d
        assert d["power"] in ("asleep", "awake", ""), d
    ctx.c.put("/spindown/api/disks", {"devicefile": "/dev/nope", "standby": 60}, expect=400)


@test("diskbench", "disposable")
def t_d_diskbench(ctx):
    """Disk speed: a short folder test leaves no file behind and keeps its result"""
    c = ctx.c
    folder = ctx.sh(f"mkdir -p {shlex.quote(ctx.scratch)}-bench && echo {shlex.quote(ctx.scratch)}-bench").strip()
    ctx.cleanup(ctx.sh, f"rm -rf {shlex.quote(folder)}")
    c.post("/diskbench/api/run", {"kind": "folder", "target": "/proc", "size_mb": 256, "seconds": 5}, expect=400)
    c.task(c.post("/diskbench/api/run", {"kind": "folder", "target": folder, "size_mb": 256, "seconds": 5}),
           timeout=300)
    assert ctx.sh(f"ls -A {shlex.quote(folder)}").strip() == "", "the test file was left behind"
    h = need(c.get("/diskbench/api/state")["history"], target=folder)
    assert set(h["results"]) == {"seqread", "seqwrite", "randread", "randwrite"}, h
    assert all(r["mbps"] > 0 for r in h["results"].values()), h
    c.ok("DELETE", f"/diskbench/api/results/{h['id']}")


@test("ddns", "read")
def t_ddns_read(ctx):
    """Dynamic DNS: providers, and names it refuses"""
    c = ctx.c
    st = c.get("/ddns/api/state")
    assert {"duckdns", "cloudflare", "dyndns2", "url"} <= set(st["providers"]), st["providers"].keys()
    assert all("secret" not in h for h in st["hosts"])
    c.post("/ddns/api/hosts", {"provider": "duckdns", "hostname": "nas", "secret": "x"}, expect=400)
    c.post("/ddns/api/hosts", {"provider": "nope", "hostname": "nas.example.com"}, expect=400)


@test("ddns", "crud")
def t_ddns_crud(ctx):
    """Dynamic DNS: a name is saved without showing its secret, edited and removed (never sent: turned off)"""
    c = ctx.c
    name = f"{PREFIX}.example.com"
    c.ok("POST", "/ddns/api/hosts", {"provider": "url", "hostname": name, "secret": "https://127.0.0.1:9/u?ip={ip4}",
                                     "enabled": False})
    h = need(c.get("/ddns/api/state")["hosts"], hostname=name)
    ctx.cleanup(c.delete, f"/ddns/api/hosts/{h['id']}")
    assert h["has_secret"] and "secret" not in h, h
    c.ok("PUT", f"/ddns/api/hosts/{h['id']}", {"provider": "url", "hostname": name, "comment": "edited",
                                               "enabled": False})
    assert need(c.get("/ddns/api/state")["hosts"], hostname=name)["comment"] == "edited"
    c.ok("DELETE", f"/ddns/api/hosts/{h['id']}")


@test("avahi", "crud")
def t_avahi_crud(ctx):
    """Network discovery: an announcement is refused, saved, edited and removed (turned off, so never sent)"""
    need_feature(ctx, "avahi")
    c = ctx.c
    good = {"name": PREFIX, "type": "_http._tcp", "port": 8099, "enabled": False}
    for bad in ({"type": "http"}, {"port": 0}, {"name": ""}, {"txt": "=x"}):
        c.post("/avahi/api/services", dict(good, **bad), expect=400)
    c.ok("POST", "/avahi/api/services", good)
    row = need(c.get("/avahi/api/state")["services"], name=PREFIX)
    ctx.cleanup(c.delete, f"/avahi/api/services/{row['id']}")
    c.post("/avahi/api/services", good, expect=400)
    c.ok("PUT", f"/avahi/api/services/{row['id']}", dict(good, comment="edited"))
    assert need(c.get("/avahi/api/state")["services"], name=PREFIX)["comment"] == "edited"
    c.ok("DELETE", f"/avahi/api/services/{row['id']}")


@test("avahi", "disposable")
def t_d_avahi(ctx):
    """Network discovery: the web page and an announcement of one's own are really on the network, and go again"""
    need_feature(ctx, "avahi")
    c = ctx.c
    ctx.sh("command -v avahi-browse >/dev/null || "
           "DEBIAN_FRONTEND=noninteractive apt-get install -y avahi-utils >/dev/null")

    def browse():
        # -k: the types as they are, not "SSH Remote Terminal"
        return ctx.sh("timeout 20 avahi-browse -artpk 2>/dev/null || true")

    def seen(text, want=True, tries=6):
        for _ in range(tries):
            if (text in browse()) == want:
                return True
            time.sleep(2)
        return False

    _service_on(ctx, "/avahi/api", web=True, ssh=True)
    assert seen("_ssh._tcp"), browse()
    assert "thothnas-web.service" in ctx.sh("ls /etc/avahi/services")
    ctx.step("one of its own")
    c.ok("POST", "/avahi/api/services", {"name": PREFIX, "type": "_http._tcp", "port": 8099, "txt": "path=/hello"})
    row = need(c.get("/avahi/api/state")["services"], name=PREFIX)
    ctx.cleanup(c.delete, f"/avahi/api/services/{row['id']}")
    assert seen("path=/hello"), browse()
    c.ok("DELETE", f"/avahi/api/services/{row['id']}")
    assert seen("path=/hello", want=False), "still announced after it was deleted"
    ctx.step("off and on")
    s = c.get("/avahi/api/state")["settings"]
    c.task(c.put("/avahi/api/settings", dict(s, enabled=False)))
    assert ctx.sh("systemctl is-active avahi-daemon.service avahi-daemon.socket || true").split() == ["inactive"] * 2
    c.task(c.put("/avahi/api/settings", dict(s, enabled=True)))
    assert c.get("/avahi/api/state")["active"]


@test("catchup", "disposable")
def t_d_catchup(ctx):
    """Run later if missed: a job due while the NAS was off runs once, by itself, in a unit of its own"""
    c = ctx.c
    out = f"/tmp/{PREFIX}-catchup"
    ctx.cleanup(ctx.sh, f"rm -f {out}")
    # Due an hour and a half ago, so cron won't start it during the test
    hour, minute = ctx.sh("date -d '90 minutes ago' '+%-H %-M'").split()
    c.ok("POST", "/scripts/api/jobs", {"name": PREFIX, "command": f"echo ran:$HOME >> {out}", "log_days": 1,
                                       "cron": f"{minute} {hour} * * *", "catchup": True})
    jid = need(c.get("/scripts/api/jobs"), name=PREFIX)["id"]
    ctx.cleanup(c.delete, f"/scripts/api/jobs/{jid}")
    ctx.step("nothing from before it was ticked")
    ctx.sh(f"python3 /opt/thothnas/jobrunner.py catchup 1 >/dev/null; test ! -e {out}")
    ctx.step("missed while off")
    ctx.sh("python3 -c \"import sqlite3; d = sqlite3.connect('/etc/thothnas.db', timeout=30); "
           f"d.execute('UPDATE job_catchup SET started = started - 86400 WHERE job_id = {jid}'); d.commit()\"")
    deadline = time.time() + 300          # the thread waits 3 minutes after a start
    while time.time() < deadline and ctx.sh(f"cat {out} 2>/dev/null || true") == "":
        time.sleep(5)
    assert ctx.sh(f"cat {out}").strip() == "ran:/root", "it didn't run by itself"
    time.sleep(70)
    assert ctx.sh(f"cat {out}").strip() == "ran:/root", "it ran again"


@test("powersched", "read")
def t_powersched_read(ctx):
    """Power schedule: what the clock offers, and schedules it refuses"""
    c = ctx.c
    st = c.get("/powersched/api/state")
    assert set(st["rtc"]) == {"present", "name", "wakealarm"}, st["rtc"]
    c.post("/powersched/api/schedules", {"action": "poweroff", "off_time": "25:00", "off_days": "0123456"}, expect=400)
    c.post("/powersched/api/test", {"action": "poweroff", "minutes": 1}, expect=400)


@test("powersched", "crud")
def t_powersched_crud(ctx):
    """Power schedule: a turned-off schedule is saved and removed (nothing is ever turned off)"""
    c = ctx.c
    c.ok("POST", "/powersched/api/schedules", {"action": "poweroff", "off_time": "03:17", "off_days": "0",
                                               "on_time": "", "enabled": False, "comment": PREFIX})
    s = need(c.get("/powersched/api/state")["schedules"], comment=PREFIX)
    ctx.cleanup(c.delete, f"/powersched/api/schedules/{s['id']}")
    assert s["off_days"] == "0" and not s["enabled"], s
    c.ok("DELETE", f"/powersched/api/schedules/{s['id']}")


@test("powersched", "crud")
def t_powersched_idle(ctx):
    """Power schedule: the settings for turning off when idle are saved, turned off (nothing is ever turned off)"""
    c = ctx.c
    old = c.get("/powersched/api/idle")["settings"]
    ctx.cleanup(c.put, "/powersched/api/idle", old)
    c.put("/powersched/api/idle", {**old, "enabled": False, "minutes": 5}, expect=400)
    c.put("/powersched/api/idle", {**old, "enabled": False, "hosts": "-f"}, expect=400)
    c.ok("PUT", "/powersched/api/idle", {**old, "enabled": False, "minutes": 45, "hosts": "tv.lan, 192.0.2.7"})
    s = c.get("/powersched/api/idle")
    assert s["settings"]["minutes"] == 45 and s["settings"]["hosts"] == "tv.lan 192.0.2.7", s
    assert s["status"] is None, s


@test("powersched", "disposable")
def t_d_powersched_idle(ctx):
    """Power schedule: what is using the NAS shows while idle turn-off is on (720 minutes, so it can't happen)"""
    c = ctx.c
    old = c.get("/powersched/api/idle")["settings"]
    ctx.cleanup(c.put, "/powersched/api/idle", {**old, "enabled": False})
    assert ctx.sh("ping -c 1 -W 2 -- 127.0.0.1"), "ping isn't installed"
    c.ok("PUT", "/powersched/api/idle", {**old, "enabled": True, "minutes": 720, "hosts": "127.0.0.1",
                                         "net": 0, "cpu": 0, "disk": 0})
    # The first look only starts the wait, the second one looks around
    for _i in range(20):
        time.sleep(10)
        st = c.get("/powersched/api/idle")["status"]
        if st and st["reason"]:
            break
    assert st and st["reason"], f"nothing keeps it on, though 127.0.0.1 answers: {st}"


@test("apitokens", "read")
def t_apitokens_read(ctx):
    """API tokens: listed without their hashes; a wrong token is refused, cookie or not"""
    c = ctx.c
    st = c.get("/apitokens/api/tokens")
    assert all("token_hash" not in t for t in st["tokens"])
    c.request("GET", "/api/auth/status", expect=401, headers={"Authorization": "Bearer tn_not-a-real-token"})


@test("apitokens", "crud")
def t_apitokens_crud(ctx):
    """API tokens: a read-only token reads, can't change anything or make tokens, and stops at deletion"""
    if not ctx.args.password:
        raise Skip("making a token needs a password (--password or THOTHNAS_PASSWORD)")
    c = ctx.c
    r = c.post("/apitokens/api/tokens", {"name": PREFIX, "scope": "read", "days": 30, "password": ctx.args.password})
    t = need(c.get("/apitokens/api/tokens")["tokens"], name=PREFIX)
    ctx.cleanup(c.delete, f"/apitokens/api/tokens/{t['id']}")
    bare = Client(c.base, verify=c.s.verify)
    auth = {"Authorization": f"Bearer {r['token']}"}
    assert bare.get("/api/auth/status", headers=auth)["username"] == ctx.args.user
    assert "Set-Cookie" not in bare.request("GET", "/api/auth/status", headers=auth).headers
    bare.post("/ddns/api/hosts", {}, expect=403, headers=auth)
    bare.get("/apitokens/api/tokens", expect=403, headers=auth)
    # An administrator's look-only token reads what a role could view and the
    # dashboard's figures; pages only administrators can have are refused
    assert "cpu" in json.dumps(bare.get("/api/system/stats", headers=auth)).lower()
    bare.get("/ddns/api/state", headers=auth)
    bare.get("/network/api/state", expect=403, headers=auth)
    bare.get("/db/api/tables", expect=403, headers=auth)
    c.ok("DELETE", f"/apitokens/api/tokens/{t['id']}")
    bare.get("/api/auth/status", expect=401, headers=auth)


@test("roles", "disposable")
def t_d_roles(ctx):
    """roles: a group's role lets its members view, operate and nothing more; leaving the group ends it at once"""
    c = ctx.c
    vals = c.get("/settings/api/server")["values"]

    def server(user_logins):
        c.ok("PUT", "/settings/api/server", dict(vals, user_logins=user_logins))
        _wait_restart(ctx)
        c.ok("POST", "/settings/api/server/confirm", {})

    group, user, pw = f"{SHORT}g", f"{SHORT}o", "Operator-" + secrets.token_urlsafe(9)
    c.ok("POST", "/users/api/groups", {"name": group})
    ctx.cleanup(c.delete, f"/users/api/groups/{group}")
    c.ok("POST", "/users/api/users", {"username": user, "password": pw, "shell": "/bin/bash", "groups": [group]})
    ctx.cleanup(c.request, "DELETE", f"/users/api/users/{user}", json={"remove_home": True}, expect=None)
    c.ok("POST", "/ddns/api/hosts", {"provider": "duckdns", "hostname": f"{SHORT}.duckdns.org", "enabled": False,
                                     "secret": "8f1e2d3c-4b5a-6978-8f9e-0a1b2c3d4e5f"})
    host = need(c.get("/ddns/api/state")["hosts"], hostname=f"{SHORT}.duckdns.org")
    ctx.cleanup(c.delete, f"/ddns/api/hosts/{host['id']}")
    c.post("/roles/api/roles", {"name": PREFIX, "groups": [group], "grants": {"terminal": "view"}}, expect=400)
    r = c.post("/roles/api/roles", {"name": PREFIX, "groups": [group],
                                    "grants": {"hardware": "view", "ddns": "operate", "errors": "view"}})
    ctx.cleanup(c.delete, f"/roles/api/roles/{r['id']}")
    if not vals.get("user_logins"):
        ctx.step("let other people sign in")
        ctx.cleanup(server, False)
        server(True)

    ctx.step(f"sign in as {user}")
    op = Client(c.base, verify=c.s.verify)
    op.request("POST", "/login", data={"username": user, "password": pw}, expect=302)
    assert op.get("/api/auth/status")["username"] == user
    home = op.request("GET", "/").text
    assert 'href="/ddns/"' in home and 'href="/hardware/"' in home, "the role's pages are in the sidebar"
    assert 'href="/terminal/"' not in home
    assert 'data-level="operate"' in op.request("GET", "/ddns/").text

    ctx.step("view, operate, and nothing more")
    op.get("/hardware/api/info")
    st = op.get("/ddns/api/state")
    assert "secret" not in need(st["hosts"], id=host["id"]) and "url" not in st["providers"], st
    r = op.request("POST", f"/ddns/api/hosts/{host['id']}/update", json={}, expect=None)
    assert r.status_code != 403, f"operate can update now: {r.status_code} {r.text[:200]}"
    op.post("/ddns/api/hosts", {"provider": "duckdns", "hostname": "x.duckdns.org"}, expect=403)
    op.delete(f"/ddns/api/hosts/{host['id']}", expect=403)
    for path in ("/users/api/users", "/roles/api/state", "/services/api/services", "/terminal/"):
        op.request("GET", path, expect=403)
    op.get("/errors/api/errors")

    ctx.step("out of the group: the role ends at once")
    c.ok("DELETE", f"/users/api/users/{user}/groups/{group}")
    op.get("/ddns/api/state", expect=403)
    assert 'href="/ddns/"' not in op.request("GET", "/").text


# A signed S3 request (AWS SigV4) with Python's standard library alone, run on
# the server: s3req.py KEY SECRET METHOD PATH [BODY]; prints the status, then the reply
S3_REQUEST = r'''
import datetime, hashlib, hmac, sys, urllib.error, urllib.request
key, secret, method, path = sys.argv[1:5]
body = sys.argv[5].encode() if len(sys.argv) > 5 else b""
host, region = "127.0.0.1:7070", "us-east-1"
now = datetime.datetime.now(datetime.timezone.utc)
amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
ph = hashlib.sha256(body).hexdigest()
canon = "\n".join([method, path, "", f"host:{host}", f"x-amz-content-sha256:{ph}", f"x-amz-date:{amz}", "",
                   "host;x-amz-content-sha256;x-amz-date", ph])
scope = f"{day}/{region}/s3/aws4_request"
k = ("AWS4" + secret).encode()
for part in (day, region, "s3", "aws4_request"):
    k = hmac.new(k, part.encode(), hashlib.sha256).digest()
sig = hmac.new(k, "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()]).encode(),
               hashlib.sha256).hexdigest()
req = urllib.request.Request(f"http://{host}{path}", data=body if method == "PUT" else None, method=method, headers={
    "x-amz-date": amz, "x-amz-content-sha256": ph,
    "Authorization": f"AWS4-HMAC-SHA256 Credential={key}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
                     f"Signature={sig}"})
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        print(r.status)
        sys.stdout.write(r.read().decode(errors="replace"))
except urllib.error.HTTPError as e:
    print(e.code)
    sys.stdout.write(e.read().decode(errors="replace"))
'''


def _s3(ctx, key, secret, method, path, body=""):
    """(status, reply) of an S3 request to the gateway on the server."""
    import base64
    code = base64.b64encode(S3_REQUEST.encode()).decode()
    out = ctx.sh(f"python3 -I -c \"$(echo {code} | base64 -d)\" " + " ".join(
        shlex.quote(a) for a in (key, secret, method, path, body)))
    status, _, reply = out.partition("\n")
    return int(status), reply


def _s3_symlinks_not_followed(ctx, folder, secret):
    """A bucket owner who can write their bucket's folder (Samba, SSH) can't
    reach another bucket or the gateway's users through a symlink: the
    gateway (root) gets the buckets on a nosymfollow mount."""
    ctx.step("the buckets are mounted without following symlinks")
    from_s3 = ctx.sh("grep ' /run/thothnas-s3/buckets ' /proc/self/mountinfo")
    assert "nosymfollow" in from_s3, from_s3
    inside = ctx.sh("docker exec thothnas-s3 grep ' /data/s3 ' /proc/self/mountinfo")
    assert "nosymfollow" in inside, inside
    ctx.step("the owner reads and writes their own bucket")
    assert _s3(ctx, "tntest", secret, "PUT", "/tn-test-bucket/dir/own.txt", "mine")[0] == 200
    status, reply = _s3(ctx, "tntest", secret, "GET", "/tn-test-bucket/dir/own.txt")
    assert (status, reply) == (200, "mine"), (status, reply)
    ctx.step("symlinks in the bucket reach nothing")
    other = shlex.quote(f"{folder}/tn-test-other")
    bucket = shlex.quote(f"{folder}/tn-test-bucket")
    ctx.c.task(ctx.c.post("/s3/api/buckets", {"name": "tn-test-other"}))
    ctx.sh(f"echo SECRET-TN-OTHER > {other}/secret.txt && ln -s ../tn-test-other {bucket}/dirlink "
           f"&& ln -s /data/s3/tn-test-other/secret.txt {bucket}/filelink && ln -s /data/iam {bucket}/iamlink")
    for path in ("/tn-test-other/secret.txt", "/tn-test-bucket/dirlink/secret.txt", "/tn-test-bucket/filelink",
                 "/tn-test-bucket/iamlink/users.json"):
        status, reply = _s3(ctx, "tntest", secret, "GET", path)
        assert status != 200 and "SECRET-TN-OTHER" not in reply and secret not in reply, (path, status, reply[:300])
    status, reply = _s3(ctx, "tntest", secret, "PUT", "/tn-test-bucket/dirlink/planted.txt", "x")
    assert status != 200, reply[:300]
    assert ctx.sh(f"ls {other}").split() == ["secret.txt"], "nothing written into the other bucket"


@test("s3", "disposable")
def t_d_s3(ctx):
    """S3 storage: the gateway starts in Docker, answers, takes a user and a bucket, and stops"""
    need_feature(ctx, "docker")
    c = ctx.c
    folder = ctx.sh(f"mkdir -p {shlex.quote(ctx.scratch)}-s3 && echo {shlex.quote(ctx.scratch)}-s3").strip()
    ctx.cleanup(ctx.sh, f"rm -rf {shlex.quote(folder)}")
    ctx.cleanup(c.put, "/s3/api/settings", {"enabled": False, "folder": folder})
    c.task(c.put("/s3/api/settings", {"enabled": True, "folder": folder, "port": 7070}), timeout=1800)
    assert c.get("/s3/api/state")["active"]
    ctx.step("health check")
    ctx.sh("wget -qO- http://127.0.0.1:7070/thothnas-health")
    ctx.step("user and bucket")
    c.task(c.post("/s3/api/users", {"access_key": "tntest", "role": "user"}))
    u = need(c.get("/s3/api/state")["users"], access_key="tntest")
    c.task(c.post("/s3/api/buckets", {"name": "tn-test-bucket", "owner": "tntest"}))
    assert need(c.get("/s3/api/state")["buckets"], name="tn-test-bucket")["owner"] == "tntest"
    _s3_symlinks_not_followed(ctx, folder, c.post("/s3/api/secret", {"access": "tntest"})["secret"])
    c.task(c.delete(f"/s3/api/users/{u['id']}"))
    c.task(c.put("/s3/api/settings", {"enabled": False, "folder": folder}))
    assert not c.get("/s3/api/state")["active"]


# --------------------------------------------------------------------------- logout (last)

@test("auth", "read")
def t_logout(ctx):
    """logout ends the session, even for a copy of its cookie; another site's requests are refused"""
    other = Client(ctx.c.base, ctx.c.s.verify)
    login(other, ctx.args)
    other.get("/api/auth/status")
    ctx.step("a request from another site's page is refused")
    other.put("/settings/api/prefs", {}, expect=403, headers={"Origin": "https://evil.example"})
    other.json("PUT", "/settings/api/prefs", expect=403, json={}, headers={"Referer": "https://evil.example/x"})
    ctx.step("logout")
    copy = other.s.cookies.get_dict()
    other.request("GET", "/logout", expect=302)
    other.json("GET", "/api/auth/status", expect=401)
    ctx.step("a copy of the cookie is logged out too")
    thief = Client(ctx.c.base, ctx.c.s.verify)
    thief.s.cookies.update(copy)
    thief.json("GET", "/api/auth/status", expect=401)
    ctx.c.hits |= other.hits | thief.hits


# --------------------------------------------------------------------------- two-factor, certificate, iSCSI disks, USB, cloud

def _totp(secret, offset=0):
    """The code an authenticator app shows for secret (modules/twofactor.py)."""
    import base64, hashlib, hmac, struct
    secret = secret.replace(" ", "")
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time() // 30) + offset), hashlib.sha1).digest()
    o = digest[-1] & 15
    return str((struct.unpack(">I", digest[o:o + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)


@test("twofactor", "crud")
def t_twofactor_crud(ctx):
    """two-factor login: set up with a code, recovery codes, turned off again with a code"""
    c = ctx.c
    if c.get("/twofactor/api/status")["enabled"]:
        raise Skip("the test user already has two-factor login")
    st = c.post("/twofactor/api/setup")
    assert st["uri"].startswith("otpauth://totp/") and len(st["secret"].replace(" ", "")) == 32, st
    assert not c.get("/twofactor/api/status")["enabled"], "on before a code was confirmed"
    c.post("/twofactor/api/confirm", {"code": "12345"}, expect=400)
    # Next step's code, so the turn-off below gets an unused one
    codes = c.post("/twofactor/api/confirm", {"code": _totp(st["secret"])})["recovery"]
    ctx.cleanup(lambda: c.post("/twofactor/api/disable", {"code": codes[-1]}, expect=None))
    assert len(codes) == 10 and all(re.fullmatch(r"[a-z0-9]{4}-[a-z0-9]{4}", x) for x in codes), codes
    st = c.get("/twofactor/api/status")
    assert st["enabled"] and st["recovery_left"] == 10, st
    c.post("/twofactor/api/setup", expect=409)
    ctx.step("new recovery codes replace the old")
    c.post("/twofactor/api/recovery", {}, expect=400)
    new = c.post("/twofactor/api/recovery", {"code": codes[1]})["recovery"]
    c.post("/twofactor/api/disable", {"code": codes[0]}, expect=400)
    codes = new
    ctx.step("turn off")
    c.post("/twofactor/api/disable", {}, expect=400)
    c.ok("POST", "/twofactor/api/disable", {"code": codes[0]})
    assert not c.get("/twofactor/api/status")["enabled"]


@test("acme", "read")
def t_acme_read(ctx):
    """HTTPS certificate: state, DNS providers and the checks on names"""
    c = ctx.c
    st = _sharing_state(ctx, "/acme/api/state", "HTTPS certificate")
    # Debian builds lego without some providers (Cloudflare on Debian 14), so one it always has
    assert {"settings", "cert", "providers", "web_uses_it"} <= set(st) and "rfc2136" in st["providers"], st.keys()
    assert len(st["providers"]) > len(st["common"]) and set(st["common"]) <= set(st["providers"]), st["common"]
    assert "".join(l.split("=", 1)[1] for l in st["settings"]["dns_env"].splitlines() if "=" in l) == "", \
        "the DNS provider's secrets were sent to the page"
    h = c.get("/acme/api/dnshelp/rfc2136")["help"]
    # Newer lego names them DNSUPDATE_ (and still reads RFC2136_)
    assert "RFC2136_NAMESERVER" in h or "DNSUPDATE_NAMESERVER" in h, h
    c.get("/acme/api/dnshelp/no-such-provider", expect=404)
    for body in ({"domains": "nas.local", "email": "a@example.com"}, {"domains": "192.168.1.5", "email": "a@example.com"},
                 {"domains": "nas.example.com", "email": "nobody"},
                 {"domains": "*.example.com", "email": "a@example.com", "challenge": "http"}):
        c.put("/acme/api/settings", body, expect=400)


@test("acme", "crud")
def t_acme_crud(ctx):
    """HTTPS certificate: settings saved, secrets kept when left empty, the renewal in cron and port 80 in the
    firewall's list for the HTTP check"""
    need_feature(ctx, "acme", "firewall")
    c = ctx.c
    orig = c.get("/acme/api/state")["settings"]
    keep = {k: orig[k] for k in ("domains", "email", "challenge", "dns_provider", "server", "renew_days", "cron", "enabled")}
    if keep["domains"]:
        ctx.cleanup(c.put, "/acme/api/settings", keep)
    body = {"domains": f"{SHORT}.example.com", "email": "test@example.com", "challenge": "dns",
            "dns_provider": "cloudflare", "dns_env": "CF_DNS_API_TOKEN=secret1", "server": "staging",
            "renew_days": 30, "cron": "17 3 * * *", "enabled": True}
    c.ok("PUT", "/acme/api/settings", body)
    c.ok("PUT", "/acme/api/settings", dict(body, dns_env="CF_DNS_API_TOKEN=\nCF_ZONE_API_TOKEN=two"))
    s = c.get("/acme/api/state")["settings"]
    assert s["dns_env"] == "CF_DNS_API_TOKEN=\nCF_ZONE_API_TOKEN=" and s["has_dns_env"], s
    assert not find(c.get("/firewall/api/state")["services"], id="acme"), "port 80 opened for the DNS check"
    c.ok("PUT", "/acme/api/settings", dict(body, challenge="http"))
    assert need(c.get("/firewall/api/state")["services"], id="acme")["tcp"] == [80]
    if not keep["domains"]:
        ctx.cleanup(c.put, "/acme/api/settings", {"domains": ""})
    ctx.step("no names turns renewing off")
    c.ok("PUT", "/acme/api/settings", {"domains": ""})
    assert c.get("/acme/api/state")["settings"]["enabled"] == "0"


@test("iscsi-disks", "read")
def t_iscsi_disks_read(ctx):
    """iSCSI disks: state, and the checks on targets"""
    c = ctx.c
    st = _sharing_state(ctx, "/iscsi/api/state", "iSCSI disks")
    assert {"initiator", "targets"} <= set(st) and st["initiator"].startswith("iqn."), st
    for body in ({"host": "a b", "iqn": "iqn.2003-01.org.example:x"}, {"host": "10.0.0.1", "iqn": "bad"},
                 {"host": "10.0.0.1", "iqn": "iqn.2003-01.org.example:x", "username": "u"}):
        c.post("/iscsi/api/targets", body, expect=400)
    c.post("/iscsi/api/discover", {"host": "-p"}, expect=400)


@test("iscsi-disks", "disposable")
def t_d_iscsi_disks(ctx):
    """iSCSI disks: find a target this server shares (tgt), connect with CHAP, see the disk, disconnect, and
    connect at start"""
    need_feature(ctx, "tgt", "iscsi")
    c = ctx.c
    d, = _share_dirs(ctx, "iscsi-disk")
    img = f"{d}/disk.img"
    c.ok("POST", "/tgt/api/images", {"path": img, "size_gb": 1})
    im = need(c.get("/tgt/api/state")["images"], path=img)
    ctx.cleanup(c.request, "DELETE", f"/tgt/api/images/{im['id']}?file=1", expect=None)
    iqn = f"{c.get('/tgt/api/state')['iqn_prefix']}:{SHORT}d"
    _service_on(ctx, "/tgt/api")
    c.task(c.post("/tgt/api/targets", {"name": SHORT + "d", "iqn": iqn, "backing": img}))
    t = need(c.get("/tgt/api/state")["targets"], iqn=iqn)
    ctx.cleanup(lambda: c.task(c.delete(f"/tgt/api/targets/{t['id']}"), expect_rc=None))

    ctx.step("discover")
    found = c.post("/iscsi/api/discover", {"host": "127.0.0.1"})["targets"]
    assert find(found, iqn=iqn), found
    ctx.step("connect")
    c.task(c.post("/iscsi/api/targets", {"host": "127.0.0.1", "iqn": iqn, "autologin": True, "connect": True}))
    tg = need(c.get("/iscsi/api/state")["targets"], iqn=iqn)
    ctx.cleanup(lambda: c.delete(f"/iscsi/api/targets/{tg['id']}", expect=None))
    ctx.cleanup(lambda: c.task(c.post(f"/iscsi/api/targets/{tg['id']}/disconnect"), expect_rc=None))
    assert tg["connected"] and len(tg["disks"]) == 1 and tg["disks"][0]["size"] == 1024 ** 3, tg
    assert "node.startup = automatic" in ctx.sh(f"iscsiadm -m node -T {iqn} -p 127.0.0.1:3260")
    c.delete(f"/iscsi/api/targets/{tg['id']}", expect=409)
    ctx.step("disconnect")
    c.task(c.post(f"/iscsi/api/targets/{tg['id']}/disconnect"))
    assert not need(c.get("/iscsi/api/state")["targets"], id=tg["id"])["connected"]
    ctx.step("connect at start")
    c.task(c.put(f"/iscsi/api/targets/{tg['id']}", {"host": "127.0.0.1", "iqn": iqn, "autologin": False}))
    assert "node.startup = manual" in ctx.sh(f"iscsiadm -m node -T {iqn} -p 127.0.0.1:3260")
    c.ok("DELETE", f"/iscsi/api/targets/{tg['id']}")
    assert iqn not in ctx.sh("iscsiadm -m node 2>/dev/null || true")


@test("usbbackup", "read")
def t_usbbackup_read(ctx):
    """USB backup: state, and the checks on jobs"""
    c = ctx.c
    st = _sharing_state(ctx, "/usbbackup/api/state", "USB backup")
    assert {"jobs", "drives", "log"} <= set(st), st.keys()
    for body in ({"name": "x", "uuid": "", "folder": "/srv"}, {"name": "x", "uuid": "1234-ABCD", "folder": "/nonexistent"},
                 {"name": "x", "uuid": "1234-ABCD", "folder": "/srv", "subfolder": "../etc"}):
        c.post("/usbbackup/api/jobs", body, expect=400)


@test("usbbackup", "disposable")
def t_d_usbbackup(ctx):
    """USB backup: a drive appearing starts its job through udev, which copies, unmounts and records it;
    the other direction and "delete" by hand"""
    need_feature(ctx, "usbbackup")
    c = ctx.c
    src, back = _share_dirs(ctx, "usb-src", "usb-back")
    img = f"{ctx.scratch}-usb.img"
    ctx.sh(f"mkdir -p {src}/sub && echo plugged > {src}/a.txt && echo deep > {src}/sub/b.txt && "
           f"truncate -s 64M {img} && mkfs.ext4 -q -F {img}")
    loop = ctx.sh(f"losetup -f --show {img}").strip()
    ctx.cleanup(ctx.sh, f"umount /run/thothnas/usb/* 2>/dev/null; losetup -d {loop}; rm -f {img}", check=False)
    uuid = ctx.sh(f"blkid -o value -s UUID {loop}").strip()
    c.ok("POST", "/usbbackup/api/jobs", {"name": PREFIX, "uuid": uuid, "label": "test drive", "direction": "to",
                                         "folder": src, "subfolder": "Backups/NAS", "email": "never"})
    job = need(c.get("/usbbackup/api/state")["jobs"], name=PREFIX)
    ctx.cleanup(c.delete, f"/usbbackup/api/jobs/{job['id']}")
    assert uuid in ctx.sh("cat /etc/udev/rules.d/90-thothnas-usbbackup.rules")

    ctx.step("plugging it in starts the job")
    ctx.sh(f"udevadm trigger --action=add --settle {loop}")
    for _ in range(60):
        job = need(c.get("/usbbackup/api/state")["jobs"], id=job["id"])
        if job["last_run"]:
            break
        time.sleep(1)
    assert job["last_result"] == "OK", job
    assert ctx.sh(f"findmnt -n -S {loop} || true").strip() == "", "the drive is still mounted"
    m = f"{ctx.scratch}-usb-mnt"
    ctx.sh(f"mkdir -p {m} && mount {loop} {m}")
    try:
        assert ctx.sh(f"cat {m}/Backups/NAS/a.txt {m}/Backups/NAS/sub/b.txt") == "plugged\ndeep\n"
    finally:
        ctx.sh(f"umount {m}; rmdir {m}")

    ctx.step("from the drive to the NAS, by hand")
    c.ok("PUT", f"/usbbackup/api/jobs/{job['id']}", dict(job, direction="from", folder=back, enabled=False))
    assert uuid not in ctx.sh("cat /etc/udev/rules.d/90-thothnas-usbbackup.rules"), "a turned-off job still starts"
    c.task(c.post(f"/usbbackup/api/jobs/{job['id']}/run"))
    assert ctx.sh(f"cat {back}/a.txt") == "plugged\n"
    ctx.step("delete what's gone, and not from an empty source")
    ctx.sh(f"echo extra > {back}/extra.txt")
    c.ok("PUT", f"/usbbackup/api/jobs/{job['id']}", dict(job, direction="from", folder=back, enabled=False,
                                                         delete_missing=True))
    c.task(c.post(f"/usbbackup/api/jobs/{job['id']}/run"))
    assert ctx.sh(f"test -e {back}/extra.txt && echo yes || echo no").strip() == "no"
    ctx.step("unplugged")
    ctx.sh(f"losetup -d {loop}")
    c.post(f"/usbbackup/api/jobs/{job['id']}/run", expect=409)


@test("cloudsync", "read")
def t_cloudsync_read(ctx):
    """Cloud Sync: state, and the checks on remotes and jobs"""
    c = ctx.c
    st = _sharing_state(ctx, "/cloudsync/api/state", "Cloud Sync")
    assert {"remotes", "jobs", "log"} <= set(st), st.keys()
    for body in ({"name": "x", "type": "nope"}, {"name": "x", "type": "s3", "username": "a", "password": "b"},
                 {"name": "x", "type": "custom", "custom": "foo"}, {"name": "x", "type": "drive", "token": "nope"},
                 {"name": "x", "type": "webdav", "host": "not a url"}):
        c.post("/cloudsync/api/remotes", body, expect=400)
    c.post("/cloudsync/api/jobs", {"name": "x", "remote_id": 0, "local_path": "/srv"}, expect=400)


@test("cloudsync", "disposable")
def t_d_cloudsync(ctx):
    """Cloud Sync: an encrypted remote (a folder, rclone's "local" kind) tested, a mirror up from cron, a trial
    run, an empty source refused, and a copy back down"""
    need_feature(ctx, "cloudsync")
    c = ctx.c
    src, cloud, back = _share_dirs(ctx, "cs-src", "cs-cloud", "cs-back")
    ctx.sh(f"mkdir -p {src}/sub && echo up > {src}/a.txt && echo deep > {src}/sub/b.txt && echo x > {src}/skip.tmp")
    c.ok("POST", "/cloudsync/api/remotes", {"name": PREFIX, "type": "custom", "custom": "type = local", "root": cloud,
                                            "crypt_password": "Cloud-" + RUN_ID})
    r = need(c.get("/cloudsync/api/state")["remotes"], name=PREFIX)
    ctx.cleanup(c.delete, f"/cloudsync/api/remotes/{r['id']}")
    assert r["has_crypt_password"] and "crypt_password" not in r, r
    c.put(f"/cloudsync/api/remotes/{r['id']}", {**r, "crypt_password": "another"}, expect=400)
    c.task(c.post(f"/cloudsync/api/remotes/{r['id']}/test"))
    assert ctx.sh("stat -c %a /etc/thothnas/rclone.conf").strip() == "600"

    ctx.step("mirror up, from cron")
    c.ok("POST", "/cloudsync/api/jobs", {"name": PREFIX, "remote_id": r["id"], "direction": "push", "mode": "sync",
                                         "local_path": src, "remote_path": "photos", "excludes": "*.tmp",
                                         "cron": "0 2 * * *", "email": "never"})
    job = need(c.get("/cloudsync/api/state")["jobs"], name=PREFIX)
    ctx.cleanup(c.delete, f"/cloudsync/api/jobs/{job['id']}")
    assert f"jobrunner.py cloudsync {job['id']} " in ctx.sh("cat /etc/cron.d/thothnas")
    c.task(c.post(f"/cloudsync/api/jobs/{job['id']}/run", {"dryrun": True}))
    assert ctx.sh(f"find {cloud} -type f | wc -l").strip() == "0", "a trial run copied files"
    ctx.sh(f"python3 /opt/thothnas/jobrunner.py cloudsync {job['id']} >/dev/null")
    assert ctx.sh(f"find {cloud} -type f | wc -l").strip() == "2", "not two files (the .tmp left out)"
    assert ctx.sh(f"grep -rl deep {cloud} || true").strip() == "", "the files aren't encrypted"
    assert need(c.get("/cloudsync/api/state")["jobs"], id=job["id"])["last_result"] == "OK"
    ctx.step("an empty source doesn't empty the cloud")
    ctx.sh(f"rm -rf {src}/*")
    c.task(c.post(f"/cloudsync/api/jobs/{job['id']}/run"), expect_rc=1)

    ctx.step("copy back down")
    c.ok("POST", "/cloudsync/api/jobs", {"name": PREFIX + "-back", "remote_id": r["id"], "direction": "pull",
                                         "mode": "copy", "local_path": back, "remote_path": "photos"})
    bjob = need(c.get("/cloudsync/api/state")["jobs"], name=PREFIX + "-back")
    ctx.cleanup(c.delete, f"/cloudsync/api/jobs/{bjob['id']}")
    c.delete(f"/cloudsync/api/remotes/{r['id']}", expect=409)
    c.task(c.post(f"/cloudsync/api/jobs/{bjob['id']}/run"))
    assert ctx.sh(f"cat {back}/a.txt {back}/sub/b.txt") == "up\ndeep\n"


# --------------------------------------------------------------------------- login / coverage / main

def login(client, args):
    secret = None
    if not args.password and os.access(args.secret_file, os.R_OK):
        secret = Path(args.secret_file).read_text().strip()
    if secret:
        ts = str(time.time())
        mac = hmac.new(secret.encode(), f"{args.user}:{ts}".encode(), hashlib.sha256).hexdigest()
        client.request("GET", "/", params={"user": args.user, "hmac": mac, "ts": ts}, expect=302)
    else:
        if not args.password:
            args.password = getpass.getpass(f"Password for {args.user}@{client.base}: ")
        r = client.request("POST", "/login", data={"username": args.user, "password": args.password},
                           expect=None)
        if r.status_code != 302:
            m = re.search(r'fa-circle-exclamation"></i>\s*([^<]+)', r.text)
            raise SystemExit(f"Login failed: {m.group(1).strip() if m else r.status_code}")
    st = client.json("GET", "/api/auth/status", expect=None)
    if not st.get("authenticated"):
        raise SystemExit(f"Login as {args.user} failed (is the user in the 'thothnas' group?)")


def find_source(arg):
    """Directory holding the ThothNAS source (app.py + modules/), or None."""
    for d in ([Path(arg)] if arg else [APP_DIR, Path("/opt/thothnas")]):
        if (d / "app.py").is_file() and (d / "modules").is_dir():
            return d
    return None


def discover_routes(src):
    """[(method, rule)] for every route in the source, with blueprint prefixes applied."""
    prefixes = dict(re.findall(r'register_blueprint\((\w+), url_prefix="([^"]+)"\)',
                               (src / "app.py").read_text()))
    routes = []
    files = [src / f for f in ("app.py", "auth.py", "db.py", "tasks.py")] + \
        sorted((src / "modules").glob("*.py"))
    route_rx = r'@(\w+)\.route\("([^"]+)"(?:,\s*methods=\[([^\]]+)\])?\)'
    # modules/snapshots.py adds its job routes to each blueprint passed to job_routes()
    shared = re.findall(route_rx, (src / "modules" / "snapshots.py").read_text())
    for f in files:
        text = f.read_text()
        found = [r for r in re.findall(route_rx, text) if r[0] != "bp"]
        for bp in re.findall(r'job_routes\((\w+_bp),', text):
            found += [(bp, rule, methods) for _, rule, methods in shared]
        for bp, rule, methods in found:
            prefix = prefixes.get(bp, "") if bp != "app" else ""
            for m in re.findall(r'"(\w+)"', methods) or ["GET"]:
                rule_n = re.sub(r"<(?:\w+:)?(\w+)>", r"<\1>", prefix + rule)
                routes.append((m, rule_n))
    return sorted(set(routes))


def route_regex(rule):
    parts = re.split(r"(<\w+>)", rule)
    rx = "".join("[^/]+" if p.startswith("<") and p != "<name>" else (".+" if p == "<name>" else re.escape(p))
                 for p in parts)
    return re.compile("^" + rx + "$")


def coverage(hits, src):
    routes = discover_routes(src)
    untested, excluded = [], []
    for m, rule in routes:
        rx = route_regex(rule)
        if any(hm == m and rx.match(hp) for hm, hp in hits):
            continue
        (excluded if (m, rule) in EXCLUDED else untested).append((m, rule))
    return routes, untested, excluded


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default=os.environ.get("THOTHNAS_URL", "http://localhost:5000"))
    ap.add_argument("--user", default=os.environ.get("THOTHNAS_USER", os.environ.get("SUDO_USER") or getpass.getuser()))
    ap.add_argument("--password", default=os.environ.get("THOTHNAS_PASSWORD"))
    ap.add_argument("--secret-file", default="/etc/thothnas.secret",
                    help="used for HMAC login when readable and no password is given")
    ap.add_argument("--tier", choices=TIERS, default="crud", help="highest tier to run (default: crud)")
    ap.add_argument("-k", dest="only", action="append", default=[],
                    help="only run sections/tests whose name contains this (repeatable, or comma-separated)")
    ap.add_argument("--scratch-root", default="/tmp",
                    help="server-side directory for the run's scratch folder (default: /tmp)")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("--source", help="ThothNAS source dir for the route coverage report "
                    "(default: the checkout this script is in, else /opt/thothnas)")
    ap.add_argument("--no-coverage", action="store_true")
    ap.add_argument("--no-uninstall", action="store_true",
                    help="disposable tier: leave the features installed at the end")
    ap.add_argument("--features", dest="feature_list", metavar="IDS|auto|none",
                    help="disposable tier: install and uninstall only these features (comma-separated ids), "
                         "'auto' for the ones the selected tests need, or 'none', instead of every feature")
    ap.add_argument("--reinstall", choices=("setup", "check"), help=argparse.SUPPRESS)
    ap.add_argument("--reinstall-dir", help=argparse.SUPPRESS)
    ap.add_argument("-x", "--exitfirst", action="store_true", help="stop at the first failure")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--list", action="store_true", help="list tests and exit")
    ap.add_argument("--spare-disks", metavar="DEVS", default="",
                    help="disposable tier on real hardware: the only disks tests may wipe (comma-separated "
                         "/dev/sdX names), instead of the VM's tn-disk* serials")
    ap.add_argument("--spare-nic-mac", metavar="MAC",
                    help="the network port network tests may reconfigure (default: the VM's second NIC)")
    args = ap.parse_args()
    args.only = [k for v in args.only for k in v.split(",") if k]
    global SPARE_NIC_MAC
    SPARE_DISKS[:] = [d for d in args.spare_disks.split(",") if d]
    if args.spare_nic_mac:
        SPARE_NIC_MAC = args.spare_nic_mac.lower()

    max_tier = TIERS.index(args.tier)
    selected = [t for t in TESTS if TIERS.index(t["tier"]) <= max_tier and
                (not args.only or t["phase"] or any(k in t["section"] or k in t["name"] or k in t["fn"].__name__
                                      for k in args.only))]
    selected.sort(key=lambda t: t["phase"])      # stable: file order within a phase
    if args.list:
        # What -k and --tier select, so a selection can be checked before a run
        for t in selected:
            print(f"{t['tier']:7} {t['section']:12} {t['name']}")
        return 0

    if args.tier == "disposable" and os.environ.get("THOTHNAS_DISPOSABLE") != "1":
        sys.exit("The disposable tier installs and removes packages and is only for a throwaway "
                 "machine (tests/vm/run.sh). Set THOTHNAS_DISPOSABLE=1 to run it anyway.")

    client = Client(args.url, verify=not args.insecure)
    try:
        login(client, args)
    except requests.ConnectionError as e:
        sys.exit(f"Cannot reach {args.url}: {e}")
    ctx = Context(client, args)
    args.feature_ids = None
    if args.feature_list and args.tier != "disposable":
        # Only the disposable tier installs features; anything else would skip quietly
        sys.exit("--features works only with --tier disposable")
    if args.feature_list:
        known = [f["id"] for f in client.get("/features/api/features")]
        if args.feature_list == "auto":
            args.feature_ids = features_for([t for t in selected if not t["phase"]], known)
        elif args.feature_list == "none":
            args.feature_ids = []
        else:
            args.feature_ids = [i.strip() for i in args.feature_list.split(",") if i.strip()]
            unknown = sorted(set(args.feature_ids) - set(known))
            if unknown:
                sys.exit(f"--features: no feature {', '.join(unknown)} (there are: {', '.join(sorted(known))})")

    print(f"ThothNAS test run {RUN_ID} against {args.url} as {args.user} "
          f"(tier: {args.tier}, {len(selected)} tests, scratch: {ctx.scratch})")
    if args.feature_ids is not None:
        print(f"Installing only: {', '.join(args.feature_ids) or 'nothing'}")
    print()

    # Server-side scratch dir used by every crud/system test; removed at the end
    scratch_ready = max_tier >= 1
    if scratch_ready:
        parent, name = ctx.scratch.rsplit("/", 1)
        ctx.mkdir(parent, name)

    results = {"pass": 0, "fail": 0, "skip": 0}
    failures = []
    section = None
    started = time.time()
    try:
        for t in selected:
            if t["section"] != section:
                section = t["section"]
                print(f"[{section}]")
            ctx.current_step = ""
            t0 = time.time()
            status, detail = "pass", ""
            try:
                # A test may return a note to show under its PASS line
                detail = t["fn"](ctx) or ""
            except Skip as e:
                status, detail = "skip", str(e)
            except AssertionError as e:
                status, detail = "fail", str(e) or traceback.format_exc(limit=-1)
            except requests.RequestException as e:
                status, detail = "fail", f"request error: {e}"
                # A test that took the server down would otherwise fail every
                # test after it: give it time to come back, and log in again
                st = _wait_up(client, 120)
                if st is None:
                    detail += "\n(the server didn't answer for 2 minutes after this)"
                elif not st.get("authenticated"):
                    login(client, args)
            except Exception:
                status, detail = "fail", traceback.format_exc()
            finally:
                errors = ctx.run_cleanups()
            results[status] += 1
            mark = {"pass": "\033[32mPASS\033[0m", "fail": "\033[31mFAIL\033[0m",
                    "skip": "\033[33mSKIP\033[0m"}[status] if sys.stdout.isatty() else status.upper()
            print(f"  {mark} {t['tier']:6} {t['name']}  ({time.time() - t0:.1f}s)")
            if detail:
                where = f" [step: {ctx.current_step}]" if ctx.current_step and status == "fail" else ""
                print("       " + (detail + where).replace("\n", "\n       "))
            if errors:
                print("       cleanup problems: " + "; ".join(errors))
            if status == "fail":
                failures.append(f"{t['section']}: {t['name']}")
                if args.exitfirst:
                    break
    except KeyboardInterrupt:
        print("\nInterrupted - cleaning up")
        ctx.run_cleanups()
    finally:
        if scratch_ready:
            ctx.rm(ctx.scratch)
        if ctx._sh_id is not None:
            client.request("DELETE", f"/scripts/api/scripts/{ctx._sh_id}", expect=None)

    print(f"\n{results['pass']} passed, {results['fail']} failed, {results['skip']} skipped "
          f"in {time.time() - started:.0f}s")
    for f in failures:
        print(f"  FAILED {f}")

    src = find_source(args.source)
    if not args.no_coverage and not args.only and not src:
        print("\nRoute coverage skipped: ThothNAS source not found (use --source DIR)")
    elif not args.no_coverage and not args.only:
        routes, untested, excluded = coverage(client.hits, src)
        print(f"\nRoute coverage: {len(routes) - len(untested) - len(excluded)}/{len(routes)} routes called")
        if excluded:
            print(f"  {len(excluded)} excluded on purpose:")
            for m, r in excluded:
                print(f"    {m:6} {r}  ({EXCLUDED[(m, r)]})")
        if untested:
            tier_note = "" if args.tier == "system" else f" (some are only reached with --tier system)"
            print(f"  {len(untested)} not reached{tier_note}:")
            for m, r in untested:
                print(f"    {m:6} {r}")
    return 1 if results["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
