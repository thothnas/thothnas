#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for what the snapshot sections share (modules/snapshots.py):
names and pruning, Samba's Previous Versions, the job routes, and how the
ZFS and Btrfs sections read their tools' output. Runs without root against
a throwaway database and scratch folders:

    python3 tests/test_snapshots.py
"""

import atexit
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-snapshots-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from flask import Flask, session  # noqa: E402

from modules import bcachefs, btrfs, snapshots as snap, zfs  # noqa: E402

snap.sync_cron = lambda: True


def names(prefix, *days_ago, now=None):
    now = now or datetime.now()
    return [snap.snap_name(prefix, now - timedelta(days=d)) for d in days_ago]


class Names(unittest.TestCase):
    def test_stamp(self):
        n = snap.snap_name("auto", datetime(2026, 10, 30, 12, 0, 5))
        self.assertEqual(n, "auto-20261030-120005")
        self.assertEqual(snap.stamp_of(n, "auto"), "20261030-120005")
        self.assertEqual(snap.stamp_of(n, "aut"), "")
        self.assertEqual(snap.stamp_of("auto-2026", "auto"), "")

    def test_prefix_has_no_dash(self):
        # Samba reads the time after the first dash
        self.assertTrue(snap.PREFIX_RE.match("hourly.v2"))
        self.assertFalse(snap.PREFIX_RE.match("my-auto"))
        self.assertFalse(snap.PREFIX_RE.match("-x"))


class Prune(unittest.TestCase):
    def test_count_keeps_newest_and_ignores_others(self):
        own = names("auto", 5, 4, 3, 2, 1)
        other = names("manual", 10) + ["handmade"]
        old = snap.to_prune(own + other, "auto", 2, "count")
        self.assertEqual(old, own[:3])

    def test_age(self):
        now = datetime.now()
        own = names("auto", 20, 9, 1, now=now)
        self.assertEqual(snap.to_prune(own, "auto", 1, "weeks", now=now), own[:2])
        self.assertEqual(snap.to_prune(own, "auto", 30, "days", now=now), [])

    def test_free_space_floor(self):
        own = names("auto", 4, 3, 2, 1)
        deleted, free = [], [5, 8, 20]

        def delete(n):
            deleted.append(n)
            return 0
        rc = snap.prune(own, "auto", 10, "count", 10, lambda: free.pop(0), delete, lambda t: None)
        self.assertEqual(rc, 0)
        self.assertEqual(deleted, own[:2])

    def test_floor_keeps_the_newest(self):
        own = names("auto", 2, 1)
        deleted = []
        snap.prune(own, "auto", 10, "count", 50, lambda: 1, lambda n: deleted.append(n) or 0, lambda t: None)
        self.assertEqual(deleted, own[:1])

    def test_failed_delete(self):
        self.assertEqual(snap.prune(names("auto", 3, 2, 1), "auto", 1, "count", 0, lambda: 99, lambda n: 1,
                                    lambda t: None), 1)


class PreviousVersions(unittest.TestCase):
    def setUp(self):
        self.mnt = tempfile.mkdtemp(dir=TMP)
        os.makedirs(os.path.join(self.mnt, "photos", "2026"))

    def mounts(self, fstype):
        return mock.patch.object(snap, "_mounts", return_value=[("/dev/sdz", self.mnt, fstype)])

    def test_nothing_snapshotted(self):
        with self.mounts("btrfs"):
            self.assertIsNone(snap.samba_previous_versions(os.path.join(self.mnt, "photos")))
        with self.mounts("ext4"):
            self.assertIsNone(snap.samba_previous_versions(self.mnt))

    def test_subvolume_snapshots_cover_folders_inside(self):
        snapdir = os.path.join(self.mnt, ".snapshots", "photos")
        os.makedirs(snapdir)
        with self.mounts("btrfs"):
            obj, lines = snap.samba_previous_versions(os.path.join(self.mnt, "photos", "2026"))
        self.assertEqual(obj, "shadow_copy2")
        self.assertIn(f"shadow:mountpoint = {self.mnt}/photos", lines)
        self.assertIn(f"shadow:snapdir = {snapdir}", lines)
        self.assertIn("shadow:format = -%Y%m%d-%H%M%S", lines)
        # Samba reads it as a basic regex: no +
        self.assertIn("shadow:snapprefix = ^[A-Za-z0-9_.][A-Za-z0-9_.]*$", lines)
        self.assertNotIn("hide files = /.snapshots/", lines)

    def test_top_of_filesystem_hides_snapshot_folder(self):
        os.makedirs(os.path.join(self.mnt, ".snapshots", "root"))
        with self.mounts("bcachefs"):
            obj, lines = snap.samba_previous_versions(self.mnt)
        self.assertIn("hide files = /.snapshots/", lines)

    def test_zfs(self):
        with self.mounts("zfs"):
            obj, lines = snap.samba_previous_versions(os.path.join(self.mnt, "photos"))
        self.assertIn(f"shadow:snapdir = {self.mnt}/.zfs/snapshot", lines)


class JobRoutes(unittest.TestCase):
    def setUp(self):
        app = Flask(__name__)
        app.secret_key = "test"
        app.register_blueprint(btrfs.btrfs_bp, url_prefix="/btrfs")
        app.register_blueprint(zfs.zfs_bp, url_prefix="/zfs")
        self.c = app.test_client()
        with self.c.session_transaction() as s:
            s["username"] = "root"

    def test_balance_job_round_trip(self):
        body = {"fs_uuid": "11111111-2222-3333-4444-555555555555", "dusage": 40, "musage": 20, "cron": "0 4 * * 0",
                "email": "onerror", "comment": "weekly"}
        self.assertEqual(self.c.post("/btrfs/api/jobs/btrfs-balance", json=body).status_code, 200)
        jobs = self.c.get("/btrfs/api/jobs/btrfs-balance").get_json()
        j = jobs[-1]
        self.assertEqual((j["dusage"], j["musage"], j["comment"]), (40, 20, "weekly"))
        self.assertEqual(self.c.put(f"/btrfs/api/jobs/btrfs-balance/{j['id']}", json=dict(body, dusage=101)).status_code, 400)
        self.assertEqual(self.c.put("/btrfs/api/jobs/btrfs-balance/99999", json=body).status_code, 404)
        self.assertEqual(self.c.delete(f"/btrfs/api/jobs/btrfs-balance/{j['id']}").status_code, 200)
        self.assertEqual(self.c.get("/btrfs/api/jobs/nope").status_code, 404)

    def test_cron_jobs_only_forgive_a_missing_table(self):
        """Any other database error must stop sync_cron() from writing a file without these jobs."""
        for mod, jobs in ((snap, lambda: snap.cron_jobs(btrfs.KINDS)), (bcachefs, bcachefs.cron_jobs)):
            with mock.patch.object(mod, "get_db", side_effect=sqlite3.OperationalError("no such table: x")):
                self.assertEqual(jobs(), [])
            with mock.patch.object(mod, "get_db", side_effect=sqlite3.OperationalError("database is locked")), \
                    self.assertRaises(sqlite3.OperationalError):
                jobs()

    def test_validation(self):
        bad = [("/btrfs/api/jobs/btrfs-scrub", {"fs_uuid": "x", "cron": "0 3 * * *"}),
               ("/btrfs/api/jobs/btrfs-scrub", {"fs_uuid": "11111111-2222-3333-4444-555555555555", "cron": "rm -rf"}),
               ("/btrfs/api/jobs/btrfs-snapshot", {"subvolume": "/etc", "prefix": "auto", "cron": "0 * * * *"})]
        for url, body in bad:
            self.assertEqual(self.c.post(url, json=body).status_code, 400, body)

    def test_zfs_replication_values(self):
        ok = {"dataset": "tank/data", "dest": "backup/data", "cron": "0 2 * * *", "mode": "remote", "host": "nas2",
              "ssh_user": "root", "ssh_port": 22}
        self.assertEqual(zfs._replication_values(ok)["host"], "nas2")
        for change in ({"dest": "backup"}, {"dest": "tank/data/x", "mode": "local"}, {"host": "a b"},
                       {"prefix": "with-dash"}, {"dataset": "-o/x"}, {"mode": "ftp"}):
            with self.assertRaises(ValueError, msg=change):
                zfs._replication_values(dict(ok, **change))

    def test_zfs_pull_values(self):
        ok = {"dataset": "tank/data", "dest": "backup/data", "cron": "0 2 * * *", "mode": "pull", "host": "nas2",
              "ssh_user": "bk", "ssh_port": 2222, "dest_retention": 7}
        v = zfs._replication_values(ok)
        self.assertEqual((v["host"], v["ssh_user"], v["ssh_port"], v["dest_retention"]), ("nas2", "bk", 2222, 7))
        self.assertEqual(zfs._replication_values(dict(ok, dest="tank/data"))["dest"], "tank/data", "another machine's name")
        self.assertEqual(zfs._replication_values(dict(ok, mode="remote"))["dest_retention"], 0)
        for change in ({"host": ""}, {"dest": "backup"}, {"dataset": "tank/a;b"}, {"dest_retention": -1},
                       {"dest_retention": 1001}, {"dest_retention": "x"}):
            with self.assertRaises(ValueError, msg=change):
                zfs._replication_values(dict(ok, **change))

    def test_zfs_pull_job_is_not_the_local_datasets(self):
        """A fetched dataset's name is the other machine's: deleting or renaming
        one called the same here leaves the job alone; its copy is followed."""
        base = {"dataset": "same/data", "cron": "0 2 * * *", "host": "nas2"}
        for change in ({"mode": "pull", "dest": "backup/pulled"}, {"mode": "remote", "dest": "backup/pushed"}):
            self.assertEqual(self.c.post("/zfs/api/jobs/zfs-replicate", json=dict(base, **change)).status_code, 200)

        def jobs():
            return {j["mode"]: (j["dataset"], j["dest"]) for j in self.c.get("/zfs/api/jobs/zfs-replicate").get_json()}
        zfs._rename_jobs("same/data", "same/new")
        self.assertEqual(jobs(), {"pull": ("same/data", "backup/pulled"), "remote": ("same/new", "backup/pushed")})
        zfs._rename_jobs("backup", "vault")
        self.assertEqual(jobs(), {"pull": ("same/data", "vault/pulled"), "remote": ("same/new", "backup/pushed")})
        with mock.patch("scheduler.sync_cron"):
            zfs._forget_jobs("same", whole_pool=True)
        self.assertEqual(list(jobs()), ["pull"])

    def test_zfs_online_reopens_a_faulted_disk(self):
        """In an expanded raidz, zpool online leaves the disk UNAVAIL (OpenZFS
        2.4); the pool is reopened, without restarting a scrub."""
        p = mock.patch("features.is_installed", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        disk = "/dev/disk/by-id/ata-WD-1"
        calls = []

        def run(*cmd, **kw):
            calls.append(list(cmd))
            if cmd[1] == "online":
                return 0, f"warning: device '{disk}' onlined, but remains in faulted state\n", ""
            if cmd[1] == "status":
                return 0, f"  tank  DEGRADED\n    raidz1-0  DEGRADED\n      {disk}-part1  ONLINE  0 0 0\n", ""
            return 0, "", ""
        with mock.patch.object(zfs, "_pool_or_404", return_value=True), mock.patch.object(zfs, "_run", side_effect=run):
            r = self.c.post("/zfs/api/pools/tank/device/online", json={"device": disk + "-part1"})
        self.assertEqual(r.get_json(), {"ok": True, "output": ""})
        self.assertEqual(calls[:2], [["zpool", "online", "tank", disk], ["zpool", "reopen", "-n", "tank"]])

        def still_faulted(*cmd, **kw):
            if cmd[1] == "online":
                return 0, "warning: device onlined, but remains in faulted state\n", ""
            return 0, f"      {disk}-part1  UNAVAIL  0 0 0\n", ""
        with mock.patch.object(zfs, "_pool_or_404", return_value=True), \
                mock.patch.object(zfs, "_run", side_effect=still_faulted):
            r = self.c.post("/zfs/api/pools/tank/device/online", json={"device": disk + "-part1"})
        self.assertIn("remains in faulted state", r.get_json()["output"], "a disk really gone is still reported")


class ZfsPull(unittest.TestCase):
    """A replication job that fetches: what runs over SSH, what runs here."""
    OLD, MID, NEW = "auto-20261224-030000", "auto-20261225-030000", "auto-20261226-030000"

    def run_job(self, theirs, ours, reachable=True, destroy_rc=0, **change):
        """(rc, output, [(where, command)]) with theirs and ours the snapshots
        on each side; ours None: no destination yet."""
        job = dict({"dataset": "tank/data", "dest": "backup/data", "prefix": "auto", "mode": "pull", "host": "nas2",
                    "ssh_user": "bk", "ssh_port": 22, "recursive": 0, "raw": 0, "nosnapshot": 1, "bookmarks": 0,
                    "retention": 0, "dest_retention": 0, "email": "never", "comment": ""}, **change)
        calls, out = [], []

        def side(cmd):
            return ("there", list(cmd[1:])) if cmd[0] == "SSH" else ("here", list(cmd))

        def run(*cmd, **kw):
            where, cmd = side(cmd)
            calls.append((where, cmd))
            if where == "there" and not reachable:
                return 255, "", "Connection refused\n"
            names, ds = (theirs, "tank/data") if where == "there" else (ours, "backup/data")
            if cmd[1] != "list":
                return 0, "", ""
            if names is None:
                return 1, "", "dataset does not exist\n"
            if "@" in cmd[-1]:
                return (0 if cmd[-1].split("@")[1] in names else 1), "", ""
            if "bookmark" in cmd:
                return 0, "", ""
            return 0, "".join(f"{ds}@{n}\n" for n in names) if "snapshot" in cmd else ds + "\n", ""

        def pipe(left, right, write):
            calls.append(("pipe", side(left), side(right)))
            return 0

        def stream(cmd, write):
            calls.append(side(cmd))
            return destroy_rc
        with mock.patch.object(zfs, "_run", side_effect=run), mock.patch.object(snap, "pipe", side_effect=pipe), \
                mock.patch.object(snap, "stream", side_effect=stream), \
                mock.patch.object(snap, "ssh_cmd", side_effect=lambda job, *c: ["SSH", *c]), \
                mock.patch.object(zfs, "LOG_FILE", os.path.join(TMP, "zfs.log")):
            rc = zfs.run_replication_job(job, out.append)
        return rc, "".join(out), calls

    @staticmethod
    def piped(calls):
        return [c[1:] for c in calls if c[0] == "pipe"]

    def test_first_run(self):
        rc, out, calls = self.run_job([self.OLD, self.NEW], None)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.piped(calls), [(("there", ["zfs", "send", f"tank/data@{self.NEW}"]),
                                              ("here", ["zfs", "receive", "-o", "readonly=on", "backup/data"]))])

    def test_incremental_recursive_never_forces(self):
        rc, out, calls = self.run_job([self.OLD, self.MID, self.NEW], [self.OLD, self.MID], recursive=1, raw=1)
        self.assertEqual(rc, 0, out)
        (send, receive), = self.piped(calls)
        self.assertEqual(send, ("there", ["zfs", "send", "-w", "-R", "-i", f"tank/data@{self.MID}", f"tank/data@{self.NEW}"]))
        self.assertEqual(receive[0], "here")
        self.assertNotIn("-F", receive[1])
        for prop in ("mountpoint", "sharenfs", "sharesmb"):
            self.assertEqual(receive[1][receive[1].index(prop) - 1], "-x")

    def test_existing_unrelated_destination_is_left_alone(self):
        rc, out, calls = self.run_job([self.NEW], [])
        self.assertEqual((rc, self.piped(calls)), (1, []))
        self.assertIn("never overwrites", out)

    def test_unreachable(self):
        rc, out, calls = self.run_job([self.NEW], None, reachable=False, nosnapshot=0)
        self.assertEqual((rc, len(calls)), (255, 1))
        self.assertIn("Couldn't read tank/data on nas2", out)

    def test_own_snapshot_is_made_and_pruned_there(self):
        rc, out, calls = self.run_job([self.OLD, self.MID], [self.OLD, self.MID], nosnapshot=0, retention=1)
        self.assertEqual(rc, 0, out)
        self.assertEqual([w for w, *c in calls if c[0][1:2] == ["snapshot"]], ["there"])
        self.assertEqual([c for c in calls if c[0] != "pipe" and c[1][1] == "destroy"],
                         [("there", ["zfs", "destroy", f"tank/data@{self.OLD}"])])

    def test_keep_here(self):
        """Pruned in the order they arrived, only this prefix, also when up to date."""
        ours = [self.MID, "other-20261224-030000", self.OLD, self.NEW, "by-hand"]
        rc, out, calls = self.run_job([self.NEW], ours, dest_retention=2)
        self.assertEqual((rc, self.piped(calls)), (0, []), out)
        self.assertEqual([c for c in calls if c[1][1] == "destroy"], [("here", ["zfs", "destroy", f"backup/data@{self.MID}"])])
        rc, out, calls = self.run_job([self.NEW], ours, dest_retention=1, destroy_rc=1)
        self.assertEqual(rc, 1)
        self.assertIn("couldn't be removed", out)
        self.assertFalse([c for c in self.run_job([self.NEW], ours)[2] if c[1][1] == "destroy"], "0 keeps all")

    def test_push_still_forces_there(self):
        with mock.patch.object(zfs, "_own_snapshots", return_value=[self.NEW]):
            rc, out, calls = self.run_job([], None, mode="remote", dest_retention=1)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.piped(calls), [(("here", ["zfs", "send", f"tank/data@{self.NEW}"]),
                                              ("there", ["zfs", "receive", "-F", "backup/data"]))])


class Parsing(unittest.TestCase):
    STATUS = {"name": "tank", "state": "DEGRADED", "error_count": "0",
              "vdevs": {"tank": {"name": "tank", "vdev_type": "root", "vdevs": {
                  "mirror-0": {"name": "mirror-0", "vdev_type": "mirror", "state": "DEGRADED", "vdevs": {
                      "sda": {"name": "sda", "path": "/dev/sda1", "state": "ONLINE", "read_errors": "0",
                              "write_errors": "0", "checksum_errors": "0"},
                      "sdb": {"name": "sdb", "path": "/dev/sdb1", "state": "FAULTED", "read_errors": "3",
                              "write_errors": "0", "checksum_errors": "1"}}},
                  "raidz2-1": {"name": "raidz2-1", "vdev_type": "raidz", "state": "ONLINE", "vdevs": {}}}}},
              "logs": {"sdc": {"name": "sdc", "path": "/dev/sdc1", "state": "ONLINE"}},
              "scan_stats": {"function": "SCRUB", "state": "SCANNING", "start_time": "Fri Oct 30", "scrub_pause": "-"}}

    def test_vdevs(self):
        secs = zfs._sections("tank", self.STATUS)
        self.assertEqual([(c, zfs._vdev_type(v)) for c, v in secs], [("data", "mirror"), ("data", "raidz2"), ("log", "disk")])
        leaves = zfs._leaves(secs[0][1])
        self.assertEqual([(x["path"], x["group"], x["state"]) for x in leaves],
                         [("/dev/sda1", "mirror-0", "ONLINE"), ("/dev/sdb1", "mirror-0", "FAULTED")])

    def test_scan(self):
        self.assertEqual(zfs._scan(self.STATUS)["scrubstate"], "running")
        self.assertEqual(zfs._scan({})["scrubstate"], "none")

    def test_btrfs_scrub_status(self):
        running = ("UUID:             0f6c1f2e-0000-4000-8000-000000000000\nScrub started:    Wed Dec 16 10:00:00 2026\n"
                   "Status:           running\nDuration:         0:01:02\nTime left:        0:10:31\n"
                   "Total to scrub:   100.00GiB\nBytes scrubbed:   12.50GiB  (12.50%)\nRate:             200.00MiB/s\n"
                   "Error summary:    no errors found\n")
        self.assertEqual(btrfs._scrub_state(running), {"status": "running", "percent": 12.5, "time_left": "0:10:31",
                                                       "errors": "no errors found", "resumable": False})
        stopped = btrfs._scrub_state(running.replace("running", "aborted"))
        self.assertTrue(stopped["resumable"], "a canceled scrub can carry on")
        self.assertTrue(btrfs._scrub_state(running.replace("running", "interrupted"))["resumable"])
        self.assertFalse(btrfs._scrub_state(running.replace("running", "finished"))["resumable"])
        self.assertEqual(btrfs._scrub_state("UUID: x\n\tno stats available\n")["status"], "", "never scrubbed")
        self.assertIsNone(btrfs._scrub_state("")["percent"])

    def test_btrfs_snapshot_origin(self):
        self.assertEqual(btrfs._origin("/mnt/d/.snapshots/photos/auto-20261030-120000"), "/mnt/d/photos")
        self.assertEqual(btrfs._origin("/mnt/d/.snapshots/root/auto-20261030-120000"), "/mnt/d")
        self.assertEqual(btrfs._origin("/.snapshots/root/auto-20261030-120000"), "/")
        self.assertEqual(btrfs._origin("/mnt/d/photos"), "")

    def test_btrfs_diff(self):
        old, new = tempfile.mkdtemp(dir=TMP), tempfile.mkdtemp(dir=TMP)
        for root, files in ((old, {"a.txt": "before", "gone.txt": "x", "d/same.txt": "s"}),
                            (new, {"a.txt": "after!", "b.txt": "new", "d/same.txt": "s", ".snapshots/x": "y"})):
            for rel, text in files.items():
                os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
                with open(os.path.join(root, rel), "w") as f:
                    f.write(text)
        os.utime(os.path.join(new, "d/same.txt"), ns=(os.stat(os.path.join(old, "d/same.txt")).st_mtime_ns,) * 2)
        rows = btrfs.tree_diff(old, new)
        self.assertCountEqual(rows, [{"change": "added", "path": "b.txt"}, {"change": "removed", "path": "gone.txt"},
                                     {"change": "changed", "path": "a.txt"}])

    def test_btrfs_reach(self):
        f = {"mounts": [{"target": "/srv/data", "fsroot": "/@data"}, {"target": "/mnt/top", "fsroot": "/"}]}
        self.assertEqual(btrfs._abs(f, "@data/photos"), "/srv/data/photos")
        self.assertEqual(btrfs._abs({"mounts": f["mounts"][:1]}, "@other"), "")
        self.assertEqual(btrfs._abs(f, "@other"), "/mnt/top/@other")


if __name__ == "__main__":
    unittest.main()
