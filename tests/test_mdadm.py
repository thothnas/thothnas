#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Storage › RAID (modules/mdadm.py): progress read from
/proc/mdstat, how many disks an array can still lose (a disk is never taken
out when that would lose the array's data), creating and growing arrays
only from free disks, ThothNAS's block of mdadm.conf (other ARRAY lines
kept), and the routes. mdadm.conf is a scratch file; mdadm, wipefs and
blkid are faked. Runs without root:

    python3 tests/test_mdadm.py
"""

import os
import unittest
from unittest import mock

import support

from modules import mdadm

MDSTAT = """Personalities : [raid1] [raid6] [raid5] [raid4]
md0 : active raid1 sdc[2] sdb[0]
      976630464 blocks super 1.2 [2/1] [U_]
      [=====>...............]  recovery = 27.4% (267611264/976630464) finish=58.2min speed=202944K/sec
      bitmap: 1/8 pages [4KB], 65536KB chunk

md1 : active raid5 sdf[3] sde[1] sdd[0]
      1953260544 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/3] [UUU]
      [>....................]  check =  0.4% (4096/976630272) finish=200.1min speed=81000K/sec

md2 : active raid0 sdh[1] sdg[0]
      1953260544 blocks super 1.2 512k chunks

unused devices: <none>
"""


def array(level="1", disks=2, degraded="0", members=None, **over):
    a = {"md": "md0", "device": "/dev/md0", "name": "data", "level": level, "raid_disks": disks, "degraded": degraded,
         "members": members or [{"device": "/dev/sdb", "role": "active"}, {"device": "/dev/sdc", "role": "active"},
                                {"device": "/dev/sdd", "role": "spare"}, {"device": "/dev/sde", "role": "faulty"}],
         "in_use": "", "can_grow": mdadm.LEVELS.get(level, ("", 0, False))[2]}
    a.update(over)
    return a


class Oneshot(unittest.TestCase):
    """Debian's daily mdmonitor-oneshot mail repeats what Notifications says:
    masked, once, and only when the unit is there."""

    def run_with(self, state):
        run = support.FakeRun({("systemctl", "is-enabled", mdadm.ONESHOT): (0, state + "\n", ""),
                               "systemctl": (0, "", "")})
        with mock.patch.object(mdadm.subprocess, "run", side_effect=run):
            mdadm.mask_oneshot()
        return [c[1:] for c in run.calls if c[1] != "is-enabled"]

    def test_masked(self):
        self.assertEqual(self.run_with("enabled"), [["disable", "--now", mdadm.ONESHOT], ["mask", mdadm.ONESHOT]])
        for state in ("masked", "not-found", ""):
            with self.subTest(state):
                self.assertEqual(self.run_with(state), [])

    def test_sync_conf_masks(self):
        with mock.patch.object(mdadm, "mask_oneshot") as m, mock.patch.object(mdadm, "CONF", "/nonexistent/x"), \
                mock.patch.object(mdadm, "_run", side_effect=OSError("stop here")):
            with self.assertRaises(OSError):
                mdadm._sync_conf(lambda s: None)
        m.assert_called_once()


class Progress(unittest.TestCase):
    def test_mdstat(self):
        self.assertEqual(mdadm._progress("md0", MDSTAT), ("recovery", 27.4, "58.2min"))
        self.assertEqual(mdadm._progress("md1", MDSTAT), ("check", 0.4, "200.1min"))
        self.assertIsNone(mdadm._progress("md2", MDSTAT))
        self.assertIsNone(mdadm._progress("md9", MDSTAT))


class Losable(unittest.TestCase):
    def test_levels(self):
        cases = [("1", 2, "0", 1), ("1", 3, "0", 2), ("1", 2, "1", 0), ("5", 3, "0", 1), ("5", 4, "1", 0),
                 ("6", 4, "0", 2), ("6", 5, "1", 1), ("6", 5, "2", 0), ("10", 4, "0", 1), ("0", 2, "0", 0),
                 ("linear", 3, "0", 0)]
        for level, disks, degraded, expect in cases:
            with self.subTest(level=level, disks=disks, degraded=degraded):
                self.assertEqual(mdadm._losable(array(level, disks, degraded)), expect)


class Routes(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        support.usb_disks(self, "sdw")
        self.arr = array()
        self.free = [{"device": d} for d in ("/dev/sdx", "/dev/sdy", "/dev/sdz", "/dev/sdw")]
        self.runs = []

        def run(*cmd, timeout=120, write=None):
            self.runs.append(list(cmd))
            return mock.Mock(returncode=0, stdout="", stderr="")
        for p in (mock.patch.object(mdadm, "_get", side_effect=lambda md: self.arr if md == "md0" else None),
                  mock.patch.object(mdadm.blockdev, "free_devices", side_effect=lambda: self.free),
                  mock.patch.object(mdadm, "_run", side_effect=run),
                  mock.patch.object(mdadm, "_sync_conf", return_value=0),
                  mock.patch.object(mdadm, "_arrays_present", return_value=["md0", "md1"])):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((mdadm.mdadm_bp, "/mdadm")))
        self.tasks = support.InlineTasks(mdadm)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def remove(self, dev):
        return self.c.post("/mdadm/api/arrays/md0/remove", json={"device": dev})

    def test_remove_from_a_healthy_mirror(self):
        self.assertEqual(self.remove("/dev/sdb").status_code, 200)
        self.assertIn(["mdadm", "/dev/md0", "--fail", "/dev/sdb"], self.runs)
        self.assertIn(["mdadm", "--zero-superblock", "/dev/sdb"], self.runs)

    def test_never_the_last_copy(self):
        for arr, why in ((array("1", 2, "1"), "already missing a disk"), (array("0"), "no second copy"),
                         (array("linear"), "no second copy"), (array("5", 3, "1"), "already missing a disk")):
            with self.subTest(arr["level"], degraded=arr["degraded"]):
                self.arr = arr
                r = self.remove("/dev/sdb")
                self.assertEqual(r.status_code, 409)
                self.assertIn(why, r.get_json()["error"])
        self.assertEqual(self.runs, [], "nothing was failed or removed")

    def test_spares_and_failed_disks_always(self):
        self.arr = array("1", 2, "1")
        self.assertEqual(self.remove("/dev/sdd").status_code, 200, "a spare holds nothing")
        self.assertEqual(self.remove("/dev/sde").status_code, 200, "a failed disk holds nothing")
        self.assertEqual(self.remove("/dev/sdq").status_code, 400)
        self.assertEqual(self.c.post("/mdadm/api/arrays/md9/remove", json={"device": "/dev/sdb"}).status_code, 404)

    def test_create(self):
        r = self.c.post("/mdadm/api/arrays", json={"level": "5", "devices": ["/dev/sdx", "/dev/sdy", "/dev/sdz"],
                                                   "name": "store"})
        self.assertEqual(r.status_code, 200)
        create = next(c for c in self.runs if "--create" in c)
        self.assertEqual(create, ["mdadm", "--create", "/dev/md2", "--level=5", "--raid-devices=3", "--metadata=1.2",
                                  "--run", "--verbose", "--name=store", "/dev/sdx", "/dev/sdy", "/dev/sdz"],
                         "the first free md number")
        cases = {
            "level": ({"level": "7", "devices": ["/dev/sdx", "/dev/sdy"]}, "RAID level"),
            "name": ({"level": "1", "devices": ["/dev/sdx", "/dev/sdy"], "name": "a b"}, "name:"),
            "few": ({"level": "6", "devices": ["/dev/sdx", "/dev/sdy", "/dev/sdz"]}, "at least 4"),
            "in use": ({"level": "1", "devices": ["/dev/sda", "/dev/sdx"]}, "in use or not a disk"),
            "twice": ({"level": "1", "devices": ["/dev/sdx", "/dev/sdx"]}, "choose the disks"),
            "none": ({"level": "1", "devices": []}, "choose the disks"),
            "not a list": ({"level": "1", "devices": "/dev/sdx"}, "choose the disks"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what):
                r = self.c.post("/mdadm/api/arrays", json=d)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_no_usb_disks(self):
        self.free[-1]["usb"] = True
        st = self.c.get("/mdadm/api/state").get_json()
        self.assertNotIn("/dev/sdw", [c["device"] for c in st["candidates"]])
        self.assertEqual(st["usb"], ["/dev/sdw"], "named, so the page can say why it's missing")
        for url, d in (("/mdadm/api/arrays", {"level": "1", "devices": ["/dev/sdx", "/dev/sdw"]}),
                       ("/mdadm/api/arrays/md0/add", {"devices": ["/dev/sdw"]})):
            with self.subTest(url):
                r = self.c.post(url, json=d)
                self.assertEqual(r.status_code, 400)
                self.assertIn("/dev/sdw is a USB disk", r.get_json()["error"])
        self.assertFalse([c for c in self.runs if "--create" in c or "--add" in c], "nothing was created or added")

    def test_grow(self):
        self.c.post("/mdadm/api/arrays/md0/add", json={"devices": ["/dev/sdx"], "grow": True})
        self.assertIn(["mdadm", "--grow", "/dev/md0", "--raid-devices=3"], self.runs)
        self.arr = array("0")
        r = self.c.post("/mdadm/api/arrays/md0/add", json={"devices": ["/dev/sdx"], "grow": True})
        self.assertEqual(r.status_code, 400)

    def test_delete(self):
        self.arr = array(in_use="/dev/md0 is mounted at /srv/data")
        self.assertEqual(self.c.delete("/mdadm/api/arrays/md0").status_code, 409)
        self.arr = array()
        with mock.patch.object(mdadm, "_run", return_value=mock.Mock(returncode=0, stdout="LVM2_member\n", stderr="")):
            r = self.c.delete("/mdadm/api/arrays/md0")
        self.assertIn("LVM", r.get_json()["error"])

    def test_sync_actions(self):
        self.assertEqual(self.c.post("/mdadm/api/arrays/md0/sync", json={"action": "rebuild"}).status_code, 400)
        written = []
        real_open = open

        def fake_open(path, *a, **kw):
            if str(path).startswith("/sys/block/"):
                m = mock.mock_open()()
                m.write.side_effect = written.append
                return m
            return real_open(path, *a, **kw)
        with mock.patch("builtins.open", fake_open):
            self.assertEqual(self.c.post("/mdadm/api/arrays/md0/sync", json={"action": "check"}).status_code, 200)
        self.assertEqual(written, ["check"])


class Conf(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(support.scratch("mdconf-"), "mdadm.conf")
        scan = ("ARRAY /dev/md0 metadata=1.2 name=nas:0 UUID=aaaa:aaaa:aaaa:aaaa\n"
                "ARRAY /dev/md1 metadata=1.2 name=nas:1 UUID=bbbb:bbbb:bbbb:bbbb\n")
        for p in (mock.patch.object(mdadm, "CONF", self.path),
                  mock.patch.object(mdadm, "_run", return_value=mock.Mock(returncode=0, stdout=scan, stderr="")),
                  mock.patch.object(mdadm.os.path, "exists", side_effect=lambda p: p == self.path),
                  # It runs systemctl: on a machine with mdadm, the real one (Oneshot tests it)
                  mock.patch.object(mdadm, "mask_oneshot")):
            p.start()
            self.addCleanup(p.stop)

    def read(self):
        with open(self.path) as f:
            return f.read()

    def test_own_block_only(self):
        with open(self.path, "w") as f:
            f.write("HOMEHOST <system>\nMAILADDR root\nARRAY /dev/md1 UUID=bbbb:bbbb:bbbb:bbbb\n")
        mdadm._sync_conf(lambda s: None)
        text = self.read()
        self.assertEqual(text, "HOMEHOST <system>\nMAILADDR root\nARRAY /dev/md1 UUID=bbbb:bbbb:bbbb:bbbb\n"
                               f"{mdadm.BEGIN}\nARRAY /dev/md0 metadata=1.2 name=nas:0 UUID=aaaa:aaaa:aaaa:aaaa\n"
                               f"{mdadm.END}\n", "md1 is listed by hand already: not twice")
        mdadm._sync_conf(lambda s: None)
        self.assertEqual(self.read(), text)

    def test_new_file(self):
        mdadm._sync_conf(lambda s: None)
        self.assertTrue(self.read().startswith("HOMEHOST <system>\nMAILADDR root\n"))
        self.assertEqual(self.read().count("ARRAY"), 2)


class Present(unittest.TestCase):
    def test_an_empty_device_is_no_array(self):
        """After a delete, opening /dev/md0 brings back an empty md0 with no disks."""
        sys = support.scratch("sysblock-")
        for path in ("md0/md/dev-vdb", "md0/md/dev-vdc", "md127/md", "md1/md/dev-sdb1", "sda"):
            os.makedirs(os.path.join(sys, path))
        with open(os.path.join(sys, "md127/md/array_state"), "w") as f:
            f.write("clear\n")
        with mock.patch.object(mdadm, "SYS_BLOCK", sys):
            self.assertEqual(mdadm._arrays_present(), ["md0", "md1"])
            self.assertIsNone(mdadm._get("md127"), "deleting it again finds nothing")


if __name__ == "__main__":
    unittest.main()
