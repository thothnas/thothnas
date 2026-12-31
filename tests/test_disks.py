#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the shared disk helpers and the iSCSI initiator: which
disks count as free for RAID, LVM, iSCSI and NVMe and which are on USB
(modules/blockdev.py), and that USB disks stay out of RAID, Btrfs and ZFS
of several disks,
the disk paths a temperature is read from (modules/disktemp.py), and iSCSI
Disks (modules/iscsi.py): the target form, CHAP logins written with
iscsiadm, and reading a discovery. lsblk and iscsiadm are faked. Runs
without root:

    python3 tests/test_disks.py
"""

import glob
import json
import os
import re
import unittest
from unittest import mock

import support

from modules import blockdev, disktemp, iscsi

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

IQN = "iqn.2026-11.lan.nas:photos"


class FreeDevices(unittest.TestCase):
    TREE = [
        {"path": "/dev/sda", "type": "disk", "size": 500e9, "children": [
            {"path": "/dev/sda1", "type": "part", "fstype": "vfat", "mountpoint": "/boot/efi"},
            {"path": "/dev/sda2", "type": "part", "size": 100e9}]},
        {"path": "/dev/sdb", "type": "disk", "size": 2e12, "model": " WD Red "},
        {"path": "/dev/sdc", "type": "disk", "size": 2e12, "fstype": "linux_raid_member"},
        {"path": "/dev/sdd", "type": "disk", "size": 2e12, "ro": True},
        {"path": "/dev/sde", "type": "disk", "size": 2e12},
        {"path": "/dev/loop0", "type": "loop", "size": 1e9},
        {"path": "/dev/zram0", "type": "disk", "size": 1e9},
        {"path": "/dev/sr0", "type": "rom", "size": 1e9},
    ]

    def setUp(self):
        support.usb_disks(self)   # none, and not this machine's own disks

    def lsblk(self, cmd, **_kw):
        """lsblk -J as the real one: flat, without "children", unless NAME is asked for."""
        gpt = {"type": "part", "fstype": None, "mountpoint": None, "size": 8e6}
        tree = [{"path": "/dev/vda", "type": "disk", "size": 2e10, "children": [
                    {"path": "/dev/vda1", "type": "part", "size": 2e10, "fstype": "ext4", "mountpoint": "/"},
                    {**gpt, "path": "/dev/vda14", "parttype": "21686148-6449-6e6f-744e-656564454649"}]},
                {"path": "/dev/vdd", "type": "disk", "size": 2e10, "children": [
                    {"path": "/dev/vdd1", "type": "part", "size": 2e10, "fstype": "zfs_member"},
                    {**gpt, "path": "/dev/vdd9", "parttype": "6A945A3B-1DD2-11B2-99A6-080020736631"}]},
                {"path": "/dev/vde", "type": "disk", "size": 2e10}]
        if "NAME" not in cmd[cmd.index("-o") + 1].split(","):
            tree = [x for d in tree for x in ({k: v for k, v in d.items() if k != "children"}, *d.get("children", []))]
        return mock.Mock(stdout=json.dumps({"blockdevices": tree}), returncode=0)

    def test_disk_with_partitions(self):
        """The system disk and a pool's were offered: RAID, LVM, LUKS and the
        network shares would have written over them."""
        from modules import luks
        with mock.patch.object(blockdev.subprocess, "run", side_effect=self.lsblk), \
                mock.patch.object(blockdev, "exported", return_value={}), \
                support.make_app().test_request_context():
            self.assertEqual([f["device"] for f in blockdev.free_devices()], ["/dev/vde"])
            self.assertEqual([f["path"] for f in blockdev.share_candidates()], ["/dev/vde"])
            self.assertEqual([f["device"] for f in luks.candidates.__wrapped__().get_json()], ["/dev/vde"])

    def test_partitions_seen_by_sysfs_only(self):
        sysdir = os.path.join(blockdev.SYS_BLOCK, "sdb", "sdb1")
        os.makedirs(sysdir)
        open(os.path.join(sysdir, "partition"), "w").close()
        with mock.patch.object(blockdev, "_lsblk", return_value=[{"path": "/dev/sdb", "type": "disk", "size": 1e9}]):
            self.assertEqual(blockdev.free_devices(), [])
            self.assertEqual(blockdev.share_candidates(), [])

    def test_every_lsblk_tree_asks_for_name(self):
        """Without NAME, lsblk -J has no "children" (see _lsblk)."""
        calls = 0
        for path in glob.glob(os.path.join(ROOT, "modules", "*.py")):
            with open(path) as f:
                text = f.read()
            for m in re.finditer(r'"lsblk", "-J"(.*?)"-o",\s*"([^"]*)', text, re.S):
                calls += 1
                if '"-d"' not in m[1] and "children" in text:
                    with self.subTest(os.path.basename(path), columns=m[2]):
                        self.assertIn("NAME", m[2].split(","))
        self.assertGreater(calls, 5)

    def test_free(self):
        with mock.patch.object(blockdev, "_lsblk", return_value=self.TREE), \
                mock.patch.object(blockdev, "holders", side_effect=lambda p: ["md0"] if p == "/dev/sde" else []):
            free = blockdev.free_devices()
        self.assertEqual([f["device"] for f in free], ["/dev/sda2", "/dev/sdb"],
                         "not mounted, formatted, read-only, held by an array, loop, zram or a CD")
        self.assertEqual(free[1]["description"], "/dev/sdb · 2000.0 GB · WD Red")

    def test_in_use(self):
        with mock.patch.object(blockdev.subprocess, "run", return_value=mock.Mock(stdout="/srv/a\n")):
            self.assertIn("mounted at /srv/a", blockdev.in_use("/dev/sdb"))
        with mock.patch.object(blockdev.subprocess, "run", return_value=mock.Mock(stdout="")), \
                mock.patch.object(blockdev, "holders", return_value=["dm-0"]):
            self.assertIn("in use by dm-0", blockdev.in_use("/dev/sdb"))


class Usb(unittest.TestCase):
    """USB disks are found by where they sit in sysfs, partitions too."""
    def setUp(self):
        support.usb_disks(self, "sdb", "sdb1")

    def test_usb(self):
        self.assertTrue(blockdev.usb("/dev/sdb"))
        self.assertTrue(blockdev.usb("/dev/sdb1"), "a partition on a USB disk")
        for dev in ("/dev/sda", "/dev/nvme0n1", "/dev/md0", "/dev/nope", ""):
            with self.subTest(dev):
                self.assertFalse(blockdev.usb(dev))

    def test_refusal(self):
        self.assertEqual(blockdev.usb_refusal(["/dev/sda", "/dev/sdc"]), "")
        self.assertTrue(blockdev.usb_refusal(["/dev/sda", "/dev/sdb"]).startswith("/dev/sdb is a USB disk."))
        self.assertTrue(blockdev.usb_refusal(["/dev/sdb", "/dev/sdb1"]).startswith("/dev/sdb, /dev/sdb1 are USB disks."))

    def test_free_devices_say_which(self):
        with mock.patch.object(blockdev, "_lsblk", return_value=FreeDevices.TREE), \
                mock.patch.object(blockdev, "holders", return_value=[]):
            usb = {f["device"]: f["usb"] for f in blockdev.free_devices()}
        self.assertEqual((usb["/dev/sdb"], usb["/dev/sda2"]), (True, False))


class UsbInPools(unittest.TestCase):
    """A USB disk never joins other disks in Btrfs or ZFS. It can be a ZFS
    pool or Btrfs filesystem on its own (a backup disk): nothing there
    counts it as failed when it drops off for a moment."""
    def setUp(self):
        from modules import btrfs, zfs
        self.btrfs, self.zfs = btrfs, zfs
        support.installed(self)
        support.usb_disks(self, "sdu", "sdv")
        self.ran = []

        def stream(cmd, write):
            self.ran.append(cmd)
            return 0
        self.fs = {"uuid": "u", "label": "pool", "mountpoint": "/srv/pool", "devices": [{"devid": 1, "path": "/dev/sda"}]}
        self.pool = ["/dev/sda"]
        for p in (mock.patch.object(btrfs, "_route", side_effect=lambda u: (self.fs, None)),
                  mock.patch.object(btrfs, "_check_disk", return_value=""),
                  mock.patch.object(btrfs.snap, "stream", side_effect=stream),
                  mock.patch.object(zfs, "_pool_or_404", return_value=True),
                  mock.patch.object(zfs, "_check_devices", return_value=""),
                  mock.patch.object(zfs, "_pool_disks", side_effect=lambda pool: self.pool),
                  mock.patch.object(zfs, "_resolve", side_effect=lambda devs, alias: list(devs)),
                  mock.patch.object(zfs, "_run", side_effect=lambda *cmd, **kw: (self.ran.append(list(cmd)), (0, "", ""))[1])):
            p.start()
            self.addCleanup(p.stop)
        tasks = support.InlineTasks(btrfs, zfs)
        tasks.__enter__()
        self.addCleanup(tasks.__exit__)
        self.c = support.client(support.make_app((btrfs.btrfs_bp, "/btrfs"), (zfs.zfs_bp, "/zfs")))

    def refused(self, r, dev="/dev/sdu"):
        self.assertEqual(r.status_code, 400, r.get_json())
        self.assertIn(f"{dev} is a USB disk", r.get_json()["error"])

    def test_btrfs(self):
        add = lambda dev: self.c.post("/btrfs/api/fs/u/devices", json={"device": dev})
        replace = lambda dev: self.c.post("/btrfs/api/fs/u/devices/replace", json={"devid": 1, "new": dev})
        self.refused(add("/dev/sdu"))
        self.assertEqual(replace("/dev/sdu").status_code, 200, "it stays a filesystem of one disk")
        self.fs["devices"].append({"devid": 2, "path": "/dev/sdb"})
        self.refused(replace("/dev/sdu"))
        self.assertEqual(add("/dev/sdc").status_code, 200)
        self.fs["devices"] = [{"devid": 1, "path": "/dev/sdv"}]
        self.refused(add("/dev/sdc"), "/dev/sdv")
        self.assertEqual([c[:3] for c in self.ran], [["btrfs", "replace", "start"], ["btrfs", "device", "add"]])

    def test_zfs(self):
        create = lambda *devs, topo="basic": self.c.post("/zfs/api/pools", json={"name": "tank", "topology": topo,
                                                                                 "devices": list(devs)})
        self.refused(create("/dev/sda", "/dev/sdu", topo="mirror"))
        self.refused(create("/dev/sda", "/dev/sdu"), "/dev/sdu")
        self.assertEqual(create("/dev/sdu").status_code, 200, "a pool of one USB disk")
        vdev = lambda *devs, cls="data": self.c.post("/zfs/api/pools/tank/vdevs", json={"class": cls, "devices": list(devs)})
        self.refused(vdev("/dev/sdu"))
        self.refused(vdev("/dev/sdu", cls="cache"))
        self.assertEqual(vdev("/dev/sdb").status_code, 200)
        dev = lambda action, new: self.c.post(f"/zfs/api/pools/tank/device/{action}", json={"device": "/dev/sda", "new": new})
        self.refused(dev("attach", "/dev/sdu"))
        self.assertEqual(dev("replace", "/dev/sdu").status_code, 200, "the pool stays one disk")
        self.pool = ["/dev/sda", "/dev/sdb"]
        self.refused(dev("replace", "/dev/sdu"))
        self.pool = ["/dev/sdv"]
        self.refused(vdev("/dev/sdb"), "/dev/sdv")
        self.refused(dev("attach", "/dev/sdb"), "/dev/sdv")


class DiskTemp(unittest.TestCase):
    def test_only_disk_paths(self):
        with mock.patch.object(disktemp.subprocess, "run") as run:
            for dev in ("/dev/../etc/shadow", "/dev/sda\n", "/dev/sda -d sat", "sda", "-a", "", None):
                with self.subTest(dev):
                    self.assertEqual(disktemp.read(dev), {"temp": None, "asleep": False})
        run.assert_not_called()

    def test_smartctl(self):
        with mock.patch.object(disktemp.shutil, "which", return_value="/usr/sbin/smartctl"):
            for out, want in (({"temperature": {"current": 38}}, {"temp": 38, "asleep": False}),
                              ({"smartctl": {"messages": [{"string": "Device is in STANDBY mode, exit(2)"}]}},
                               {"temp": None, "asleep": True})):
                with mock.patch.object(disktemp.subprocess, "run", return_value=mock.Mock(stdout=json.dumps(out))) as r:
                    self.assertEqual(disktemp.read("/dev/sdb"), want)
                self.assertEqual(r.call_args[0][0], ["smartctl", "-n", "standby", "-A", "-j", "/dev/sdb"],
                                 "a sleeping disk is left asleep")


class Initiator(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        support.clear("iscsi_targets")
        self.c = support.client(support.make_app((iscsi.iscsi_bp, "/iscsi")))
        self.adm = []

        def adm(*args, timeout=None):
            self.adm.append(list(args))
            if args[:2] == ("-m", "session"):
                return 21, "No active sessions"
            if args[:2] == ("-m", "discovery"):
                return 0, f"192.168.1.5:3260,1 {IQN}\n[fd00::5]:3260,1 {IQN}\n10.0.0.5:3260,1 {IQN}2\n"
            return 0, ""
        for p in (mock.patch.object(iscsi, "_adm", side_effect=adm),
                  mock.patch.object(iscsi, "_disks", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        self.tasks = support.InlineTasks(iscsi)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def save(self, **over):
        return self.c.post("/iscsi/api/targets", json={"host": "192.168.1.5", "iqn": IQN, **over})

    def test_chap_login_written(self):
        self.assertEqual(self.save(username="nas", password="s3cr3t!", autologin=False).status_code, 200)
        updates = {a[a.index("-n") + 1]: a[a.index("-v") + 1] for a in self.adm if "update" in a}
        self.assertEqual(updates, {"node.startup": "manual", "node.conn[0].startup": "manual",
                                   "node.session.auth.authmethod": "CHAP", "node.session.auth.username": "nas",
                                   "node.session.auth.password": "s3cr3t!"})
        self.assertEqual(self.adm[0][:6], ["-m", "node", "-T", IQN, "-p", "192.168.1.5:3260"])
        t = self.c.get("/iscsi/api/state").get_json()["targets"][0]
        self.assertNotIn("password", t, "the password never goes back to the page")
        self.assertTrue(t["has_password"])

    def test_password_kept_when_left_empty(self):
        self.save(username="nas", password="first")
        tid = self.c.get("/iscsi/api/state").get_json()["targets"][0]["id"]
        self.c.put(f"/iscsi/api/targets/{tid}", json={"host": "192.168.1.5", "iqn": IQN, "username": "nas",
                                                       "password": ""})
        self.assertEqual(iscsi._target(tid)["password"], "first")

    def test_refused(self):
        for over, why in (({"host": "-oProxyCommand=x"}, "address or name"), ({"host": "nas 1"}, "address or name"),
                          ({"port": 70000}, "address or name"), ({"iqn": "photos"}, "looks like"),
                          ({"iqn": IQN + " -o delete"}, "looks like"),
                          ({"username": "a b", "password": "x"}, "user name"),
                          ({"username": "nas", "password": "pass word"}, "password can't"),
                          ({"username": "nas", "password": "pw\n"}, "password can't"),
                          ({"username": "nas"}, "password too"), ({"comment": "a\nb"}, "one line")):
            with self.subTest(over):
                r = self.save(**over)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        self.save()
        self.assertIn("already on the list", self.save().get_json()["error"])

    def test_discover(self):
        r = self.c.post("/iscsi/api/discover", json={"host": "192.168.1.5"})
        self.assertEqual(r.get_json()["targets"], [{"portal": "192.168.1.5:3260", "iqn": IQN},
                                                   {"portal": "10.0.0.5:3260", "iqn": IQN + "2"}], "each target once")
        self.assertEqual(self.c.post("/iscsi/api/discover", json={"host": "-x"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
