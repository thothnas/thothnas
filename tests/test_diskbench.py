#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Storage › Disk speed (modules/diskbench.py): the fio
command lines (a disk is only ever read), reading fio's results, where a test
may run, and that a folder test removes its file. fio is faked. Runs without
root:

    python3 tests/test_diskbench.py
"""

import json
import os
import unittest
from unittest import mock

import support

from modules import diskbench


def fio_json(rw, mbps=500, iops=1000, lat_ms=0.5):
    side = {"bw_bytes": mbps * 1e6, "iops": iops, "clat_ns": {"mean": lat_ms * 1e6}}
    empty = {"bw_bytes": 0, "iops": 0}
    return json.dumps({"jobs": [{"read": empty if "write" in rw else side,
                                 "write": side if "write" in rw else empty}]}, indent=1)


class FreeLock:
    acquired = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Commands(unittest.TestCase):
    def test_fio_cmd(self):
        cmd = diskbench.fio_cmd("/srv/a:b/.t", "randread", "4k", 32, 15, size_mb=1024)
        self.assertIn("--filename=/srv/a\\:b/.t", cmd, "a colon would split the name into two files")
        self.assertIn("--size=1024M", cmd)
        self.assertNotIn("--readonly", cmd)
        self.assertIn("--readonly", diskbench.fio_cmd("/dev/sda", "read", "1M", 8, 5, readonly=True))

    def test_parse(self):
        out = "fio: some warning\n" + fio_json("randwrite", mbps=12.34, iops=3000, lat_ms=0.25)
        self.assertEqual(diskbench.parse(out, "randwrite"), {"mbps": 12.3, "iops": 3000, "latency_ms": 0.25})
        for bad in ("", "no json here", "{broken"):
            with self.assertRaises(ValueError):
                diskbench.parse(bad, "read")

    def test_check_folder(self):
        d = support.scratch("bench-")
        self.assertEqual(diskbench.check_folder(d, 1), "")
        self.assertIn("exists", diskbench.check_folder(d + "/nope", 1))
        self.assertIn("exists", diskbench.check_folder("relative", 1))
        self.assertIn("system folder", diskbench.check_folder("/proc", 1))
        self.assertIn("free space", diskbench.check_folder(d, 1 << 40))


class Routes(unittest.TestCase):
    def setUp(self):
        support.clear("diskbench_results")
        support.installed(self)
        self.dir = support.scratch("bench-")
        self.disk = {"path": "/dev/sdb", "size": 4e12, "model": "WDC", "rotational": True, "usb": False}
        p = mock.patch.object(diskbench, "disks", lambda: [self.disk])
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(diskbench.svc, "JobLock", lambda name: FreeLock())
        p.start()
        self.addCleanup(p.stop)
        self.cmds = []

        def fake_run(task, cmd, lines=None, **kw):
            self.cmds.append(cmd)
            name = next(a for a in cmd if a.startswith("--filename=")).split("=", 1)[1]
            if "--readonly" not in cmd and name.startswith("/"):
                open(name, "w").close()          # fio lays out the test file
            rw = next(a for a in cmd if a.startswith("--rw=")).split("=", 1)[1]
            for line in fio_json(rw).splitlines(True):
                lines(line)
            return 0
        p = mock.patch.object(diskbench, "run_command", fake_run)
        p.start()
        self.addCleanup(p.stop)
        self.admin = True
        p = mock.patch.object(diskbench, "is_admin", lambda: self.admin)
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((diskbench.diskbench_bp, "/diskbench")))

    def run_test(self, body):
        with support.InlineTasks(diskbench) as t:
            r = self.c.post("/diskbench/api/run", json=body)
        return r, t

    def test_folder_test(self):
        r, t = self.run_test({"kind": "folder", "target": self.dir, "size_mb": 256, "seconds": 5})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(t.last.rc, 0, t.last.text())
        self.assertEqual(len(self.cmds), 4)
        self.assertEqual(os.listdir(self.dir), [], "the test file and its folder are removed")
        name = next(a for a in self.cmds[0] if a.startswith("--filename=")).split("=", 1)[1]
        self.assertRegex(name, r"^/proc/self/fd/\d+/speedtest\.tmp$", "reached through the pinned folder")
        h = self.c.get("/diskbench/api/state").get_json()["history"]
        self.assertEqual(h[0]["target"], self.dir)
        self.assertEqual(sorted(h[0]["results"]), ["randread", "randwrite", "seqread", "seqwrite"])
        self.assertEqual(h[0]["results"]["seqread"]["mbps"], 500.0)

    def test_disk_test_only_reads(self):
        r, t = self.run_test({"kind": "disk", "target": "/dev/sdb", "seconds": 5})
        self.assertEqual(t.last.rc, 0, t.last.text())
        self.assertEqual(len(self.cmds), 2)
        for cmd in self.cmds:
            self.assertIn("--readonly", cmd)
            self.assertFalse(any(a.startswith("--rw=") and "write" in a for a in cmd))
        h = self.c.get("/diskbench/api/state").get_json()["history"][0]
        self.assertEqual(sorted(h["results"]), ["randread", "seqread"])
        self.assertEqual(h["description"], "WDC · 4000 GB")

    def test_failed_run_saves_nothing(self):
        with mock.patch.object(diskbench, "run_command", lambda task, cmd, lines=None, **kw: 1):
            _, t = self.run_test({"kind": "folder", "target": self.dir, "size_mb": 256, "seconds": 5})
        self.assertEqual(t.last.rc, 1)
        self.assertEqual(self.c.get("/diskbench/api/state").get_json()["history"], [])

    def test_refused(self):
        for body, why in (({"kind": "disk", "target": "/dev/sda"}, "from the list"),
                          ({"kind": "folder", "target": "/sys"}, "system folder"),
                          ({"kind": "folder", "target": self.dir, "size_mb": 7}, "from the lists"),
                          ({"kind": "folder", "target": self.dir, "seconds": "x"}, "numbers"),
                          ({"kind": "network"}, "folder or a disk")):
            with self.subTest(body):
                r, _ = self.run_test(body)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        self.assertEqual(self.cmds, [])

    def test_planted_symlink_is_not_followed(self):
        """Someone who can write the folder can't make fio write elsewhere."""
        victim = os.path.join(support.scratch("victim-"), "shadow")
        with open(victim, "w") as f:
            f.write("keep")
        os.symlink(victim, os.path.join(self.dir, ".thothnas-speedtest.tmp"))
        _, t = self.run_test({"kind": "folder", "target": self.dir, "size_mb": 256, "seconds": 5})
        self.assertEqual(t.last.rc, 0, t.last.text())
        with open(victim) as f:
            self.assertEqual(f.read(), "keep")
        self.assertEqual(os.listdir(self.dir), [".thothnas-speedtest.tmp"], "only what was there before is left")

    def test_roles_test_data_folders_only(self):
        self.admin = False
        r, _ = self.run_test({"kind": "folder", "target": self.dir, "size_mb": 256, "seconds": 5})
        self.assertEqual(r.status_code, 400)
        self.assertIn("/srv", r.get_json()["error"])
        r, t = self.run_test({"kind": "disk", "target": "/dev/sdb", "seconds": 5})
        self.assertEqual(t.last.rc, 0, "a disk test only reads")

    def test_folder_swapped_after_the_check(self):
        """The test checks the folder it holds open again: a symlink put in
        the checked folder's place since the request is caught."""
        roots = support.scratch("roots-")
        outside = support.scratch("outside-")
        os.symlink(outside, os.path.join(roots, "data"))   # was a real folder when the request came
        task = mock.Mock(write=lambda text: out.append(text))
        out = []
        rc = diskbench.run_test(task, "folder", os.path.join(roots, "data"), 256, 5, roots=[roots])
        self.assertEqual(rc, 1)
        self.assertIn(f"choose a folder in {roots}", "".join(out))
        self.assertEqual(os.listdir(outside), [], "nothing was made where the symlink points")
        self.assertEqual(self.cmds, [])
        # An administrator's test (any folder) follows it, as chosen
        self.assertEqual(diskbench.run_test(task, "folder", os.path.join(roots, "data"), 256, 5), 0, out)
        self.assertEqual(os.listdir(outside), [])

    def test_held_folder_error(self):
        fd = os.open(self.dir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.assertEqual(diskbench.held_folder_error(fd, 1), "")
        self.assertEqual(diskbench.held_folder_error(fd, 1, [os.path.dirname(self.dir)]), "")
        self.assertIn("choose a folder in /srv", diskbench.held_folder_error(fd, 1, ["/srv"]))
        self.assertIn("free space", diskbench.held_folder_error(fd, 1 << 40))
        proc = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, proc)
        self.assertIn("system folder", diskbench.held_folder_error(proc, 1))

    def test_delete(self):
        self.run_test({"kind": "disk", "target": "/dev/sdb", "seconds": 5})
        h = self.c.get("/diskbench/api/state").get_json()["history"]
        self.c.delete(f"/diskbench/api/results/{h[0]['id']}")
        self.assertEqual(self.c.get("/diskbench/api/state").get_json()["history"], [])


if __name__ == "__main__":
    unittest.main()
