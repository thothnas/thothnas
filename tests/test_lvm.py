#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Storage › LVM (modules/lvm.py): names and sizes, volume
groups made only from free disks, taking a disk out (its data moved off
first, never the group's last disk), volumes and snapshots, and resizing
(a volume is shrunk only together with an ext4 filesystem; anything else
would lose its end). The LVM tools are faked with a small model of one
volume group. Runs without root:

    python3 tests/test_lvm.py
"""

import json
import unittest
from unittest import mock

import support

from modules import lvm

G = 2 ** 30


class FakeLvm:
    """vgs, pvs, lvs as JSON reports from a model; every other command is
    recorded and succeeds."""

    def __init__(self):
        self.vgs = [{"vg_name": "vg0", "vg_size": str(100 * G), "vg_free": str(50 * G), "pv_count": "2",
                     "lv_count": "3", "vg_attr": "wz--n-"}]
        self.pvs = [{"pv_name": "/dev/sdb", "vg_name": "vg0", "pv_size": str(50 * G), "pv_free": "0",
                     "pv_used": str(50 * G), "pv_attr": "a--"},
                    {"pv_name": "/dev/sdc", "vg_name": "vg0", "pv_size": str(50 * G), "pv_free": str(50 * G),
                     "pv_used": "0", "pv_attr": "a--"}]
        self.lvs = [{"lv_name": "data", "vg_name": "vg0", "lv_size": str(10 * G), "lv_attr": "-wi-ao----",
                     "lv_path": "/dev/vg0/data", "origin": "", "data_percent": ""},
                    {"lv_name": "vm", "vg_name": "vg0", "lv_size": str(20 * G), "lv_attr": "-wi-a-----",
                     "lv_path": "/dev/vg0/vm", "origin": "", "data_percent": ""},
                    {"lv_name": "snap", "vg_name": "vg0", "lv_size": str(G), "lv_attr": "swi-a-s---",
                     "lv_path": "/dev/vg0/snap", "origin": "data", "data_percent": "1.0"}]
        self.fs = {"/dev/vg0/data": ("ext4", "/srv/data"), "/dev/vg0/vm": ("", ""), "/dev/vg0/snap": ("ext4", "")}
        self.calls = []

    def __call__(self, *cmd, timeout=120, write=None):
        cmd = list(cmd)
        if cmd[0] in ("vgs", "pvs", "lvs"):
            kind = cmd[0][:2]
            return mock.Mock(returncode=0, stdout=json.dumps({"report": [{kind: getattr(self, cmd[0])}]}), stderr="")
        if cmd[0] == "lsblk":
            fstype, mp = self.fs.get(cmd[-1], ("", ""))
            return mock.Mock(returncode=0, stdout=f"{fstype} {mp}".strip() + "\n", stderr="")
        self.calls.append(cmd)
        return mock.Mock(returncode=0, stdout="", stderr="")


class Base(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        self.lvm = FakeLvm()
        for p in (mock.patch.object(lvm, "_run", side_effect=self.lvm),
                  mock.patch.object(lvm.blockdev, "free_devices", return_value=[{"device": "/dev/sdd"},
                                                                                {"device": "/dev/sde"}])):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((lvm.lvm_bp, "/lvm")))
        self.tasks = support.InlineTasks(lvm)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)


class Values(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual(lvm._size_args("20g"), ["-L", "20G"])
        self.assertEqual(lvm._size_args(" 1.5 T "), ["-L", "1.5T"])
        self.assertEqual(lvm._size_args("100%free"), ["-l", "100%FREE"])
        for bad in ("", "20", "20GB", "0%FREE", "101%FREE", "-5G", "5G;x"):
            with self.subTest(bad), self.assertRaises(ValueError):
                lvm._size_args(bad)

    def test_names(self):
        self.assertEqual(lvm._name({"name": " data_1+x "}), "data_1+x")
        for bad in ("", ".", "..", "-x", "a b", "a/b", "snapshot1", "pvmove0", "x" * 64):
            with self.subTest(bad), self.assertRaises(ValueError):
                lvm._name({"name": bad})


class Groups(Base):
    def test_create_from_free_disks(self):
        r = self.c.post("/lvm/api/vgs", json={"name": "vg1", "devices": ["/dev/sdd", "/dev/sde"]})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.lvm.calls[-1], ["vgcreate", "-y", "vg1", "/dev/sdd", "/dev/sde"])
        for d, why in (({"name": "vg1", "devices": ["/dev/sda"]}, "unused disks"), ({"name": "vg1", "devices": []},
                       "unused disks"), ({"name": "vg0", "devices": ["/dev/sdd"]}, "already a volume group"),
                       ({"name": "a b", "devices": ["/dev/sdd"]}, "name:")):
            with self.subTest(d):
                self.assertIn(why, self.c.post("/lvm/api/vgs", json=d).get_json()["error"])

    def test_reduce(self):
        self.c.post("/lvm/api/vgs/vg0/reduce", json={"device": "/dev/sdb"})
        self.assertEqual([c[0] for c in self.lvm.calls], ["pvmove", "vgreduce", "pvremove"], "data moved off first")
        self.lvm.calls.clear()
        self.c.post("/lvm/api/vgs/vg0/reduce", json={"device": "/dev/sdc"})
        self.assertEqual([c[0] for c in self.lvm.calls], ["vgreduce", "pvremove"], "nothing on it to move")
        self.assertEqual(self.c.post("/lvm/api/vgs/vg0/reduce", json={"device": "/dev/sdz"}).status_code, 400)
        self.lvm.vgs[0]["pv_count"] = "1"
        self.assertIn("only disk", self.c.post("/lvm/api/vgs/vg0/reduce", json={"device": "/dev/sdb"})
                      .get_json()["error"])

    def test_delete_only_empty(self):
        self.assertEqual(self.c.delete("/lvm/api/vgs/vg0").status_code, 409)
        self.lvm.vgs[0]["lv_count"] = "0"
        self.assertEqual(self.c.delete("/lvm/api/vgs/vg0").status_code, 200)
        self.assertEqual(self.lvm.calls[-2:], [["pvremove", "-y", "/dev/sdb"], ["pvremove", "-y", "/dev/sdc"]])
        self.assertEqual(self.c.delete("/lvm/api/vgs/none").status_code, 404)

    def test_rename_needs_volumes_unmounted(self):
        self.assertEqual(self.c.put("/lvm/api/vgs/vg0", json={"name": "vg9"}).status_code, 409)


class Volumes(Base):
    def resize(self, lv, size):
        return self.c.post(f"/lvm/api/lvs/vg0/{lv}/resize", json={"size": size})

    def test_grow(self):
        self.assertEqual(self.resize("data", "20G").status_code, 200)
        self.assertEqual(self.lvm.calls[-1], ["lvresize", "-y", "-L", "20G", "-r", "vg0/data"], "-r: the filesystem too")
        self.resize("vm", "50%FREE")
        self.assertEqual(self.lvm.calls[-1], ["lvresize", "-y", "-l", "+50%FREE", "vg0/vm"], "added, not the new size")

    def test_shrink_only_with_ext4(self):
        self.assertEqual(self.resize("data", "5G").status_code, 200, "ext4 shrinks with its volume")
        self.lvm.calls.clear()
        for fs in ("", "xfs", "btrfs", "crypto_LUKS", "zfs_member"):
            with self.subTest(fs or "no filesystem"):
                self.lvm.fs["/dev/vg0/vm"] = (fs, "")
                r = self.resize("vm", "10G")
                self.assertEqual(r.status_code, 400)
                self.assertIn("would be lost", r.get_json()["error"])
        self.assertEqual(self.lvm.calls, [])
        self.assertEqual(self.resize("vm", "30G").status_code, 200, "growing is fine")

    def test_snapshots(self):
        self.assertIn("can't be resized", self.resize("snap", "2G").get_json()["error"])
        r = self.c.post("/lvm/api/lvs/vg0/snap/snapshot", json={"name": "s2", "size": "1G"})
        self.assertIn("snapshot a snapshot", r.get_json()["error"])
        self.assertEqual(self.c.post("/lvm/api/lvs/vg0/data/snapshot", json={"name": "before", "size": "2G"})
                         .status_code, 200)
        self.assertEqual(self.lvm.calls[-1], ["lvcreate", "-y", "-s", "-n", "before", "-L", "2G", "vg0/data"])

    def test_create_and_delete(self):
        self.assertEqual(self.c.post("/lvm/api/lvs", json={"vg": "vg0", "name": "new", "size": "100%FREE"})
                         .status_code, 200)
        self.assertEqual(self.lvm.calls[-1], ["lvcreate", "-y", "--wipesignatures", "y", "-n", "new", "-l",
                                              "100%FREE", "vg0"])
        self.assertIn("already has", self.c.post("/lvm/api/lvs", json={"vg": "vg0", "name": "data", "size": "1G"})
                      .get_json()["error"])
        self.assertEqual(self.c.post("/lvm/api/lvs", json={"vg": "nope", "name": "x", "size": "1G"}).status_code, 400)
        self.assertEqual(self.c.delete("/lvm/api/lvs/vg0/data").status_code, 409, "mounted")
        self.assertEqual(self.c.delete("/lvm/api/lvs/vg0/vm").status_code, 200)
        self.assertEqual(self.c.delete("/lvm/api/lvs/vg0/none").status_code, 404)
        self.assertEqual(self.c.put("/lvm/api/lvs/vg0/data", json={"name": "x"}).status_code, 409, "open")


if __name__ == "__main__":
    unittest.main()
