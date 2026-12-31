#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for System › Kernel (modules/kernel.py): GRUB's menu entries
and GRUB_DEFAULT, which packages belong to a kernel (only that kernel's,
never every one whose name holds the digits), what removing one would take
with it (a feature it would remove blocks it), and the disks an ISO may be
written to (never one in use). grub.cfg and /etc/default/grub are scratch
files; dpkg, apt-get and lsblk are faked. Runs without root:

    python3 tests/test_kernel.py
"""

import json
import os
import unittest
from unittest import mock

import support

from modules import kernel

GRUB_CFG = """
menuentry 'Debian GNU/Linux' --class debian $menuentry_id_option 'gnulinux-simple-abc' {
}
submenu 'Advanced options for Debian GNU/Linux' $menuentry_id_option 'gnulinux-advanced-abc' {
	menuentry 'Debian GNU/Linux, with Linux 6.12.48-amd64' $menuentry_id_option 'gnulinux-6.12.48-amd64-advanced-abc' {
	}
}
menuentry 'Debian GNU/Linux, with Linux 6.8.12-4-pve' --class debian $menuentry_id_option 'gnulinux-6.8.12-4-pve-advanced-abc' {
}
menuentry "Memory test (memtest86+x64.efi)" {
}
"""

SELECTIONS = """linux-image-6.12.48-amd64\tinstall
linux-headers-6.12.48-amd64\tinstall
linux-headers-6.12.48-common\tinstall
linux-image-6.12.43-amd64\tinstall
linux-image-amd64\tinstall
proxmox-kernel-6.8.12-4-pve-signed\tinstall
proxmox-kernel-6.8.12-40-pve-signed\tinstall
linux-image-6.12.48-amd64-dbg\tdeinstall
nano\tinstall
"""


class Grub(unittest.TestCase):
    def setUp(self):
        d = support.scratch("grub-")
        self.cfg, self.default = os.path.join(d, "grub.cfg"), os.path.join(d, "grub")
        with open(self.cfg, "w") as f:
            f.write(GRUB_CFG)
        for p in (mock.patch.object(kernel, "GRUB_CFG", self.cfg),
                  mock.patch.object(kernel, "GRUB_DEFAULT_FILE", self.default)):
            p.start()
            self.addCleanup(p.stop)

    def test_entries(self):
        e = kernel._grub_entries()
        self.assertEqual([(x["title"], x["kernel"]) for x in e], [
            ("Debian GNU/Linux", None),
            ("Debian GNU/Linux, with Linux 6.12.48-amd64", "6.12.48-amd64"),
            ("Debian GNU/Linux, with Linux 6.8.12-4-pve", "6.8.12-4-pve"),
            ("Memory test (memtest86+x64.efi)", None)])
        self.assertEqual(e[1]["entry_id"], "gnulinux-6.12.48-amd64-advanced-abc")
        self.assertIsNone(e[3]["entry_id"])

    def test_default(self):
        with open(self.default, "w") as f:
            f.write('GRUB_DEFAULT=0\nGRUB_TIMEOUT=5\n# GRUB_DEFAULT=old\nGRUB_DEFAULT="saved"\n')
        self.assertEqual(kernel._grub_default(), "saved", "the last assignment wins")
        self.assertTrue(kernel._set_grub_default("saved"), "GRUB_DEFAULT=0 becomes saved too")
        self.assertFalse(kernel._set_grub_default("saved"), "already so: not written")
        self.assertTrue(kernel._set_grub_default("2"))
        with open(self.default) as f:
            text = f.read()
        self.assertEqual(text.count("GRUB_DEFAULT=2"), 2)
        self.assertIn("GRUB_TIMEOUT=5", text)
        with open(self.default, "w") as f:
            f.write("GRUB_TIMEOUT=5")
        kernel._set_grub_default("saved")
        with open(self.default) as f:
            self.assertEqual(f.read(), "GRUB_TIMEOUT=5\nGRUB_DEFAULT=saved\n")


class Packages(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(kernel, "_run", return_value=(0, SELECTIONS, ""))
        p.start()
        self.addCleanup(p.stop)

    def test_one_kernel(self):
        self.assertEqual(kernel._kernel_packages("6.12.48-amd64"),
                         ["linux-headers-6.12.48-amd64", "linux-image-6.12.48-amd64"])
        self.assertEqual(kernel._kernel_packages("6.8.12-4-pve"), ["proxmox-kernel-6.8.12-4-pve-signed"],
                         "not 6.8.12-40-pve")

    def test_never_more_than_one(self):
        """A short or odd version must not take every kernel, or the
        metapackage that keeps the system getting new ones."""
        for kver in ("6", "6.12", "amd64", "pve", "", "-", "6.12.48", "x;y", "6.12.48-amd64\n"):
            with self.subTest(kver):
                pkgs = kernel._kernel_packages(kver)
                self.assertNotIn("linux-image-amd64", pkgs)
                self.assertLessEqual(len({p.split("-")[2] for p in pkgs if p.count("-") > 2}), 1)
        self.assertEqual(kernel._kernel_packages("6"), [])
        self.assertEqual(kernel._kernel_packages("amd64"), [])


class Removal(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(kernel, "AMD64", True), mock.patch.object(kernel.os, "uname",
                  return_value=mock.Mock(release="6.12.48-amd64"))):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((kernel.kernel_bp, "/kernel")))

    def sim(self, removes):
        out = "".join(f"Purg {p} [1]\n" for p in removes)
        return mock.patch.object(kernel, "_run", side_effect=lambda *cmd, **kw: (0, SELECTIONS, "")
                                 if cmd[0] == "dpkg" else (0, out, ""))

    def test_running_and_unknown(self):
        with self.sim([]):
            self.assertEqual(self.c.post("/kernel/api/kernels/6.12.48-amd64/delete").status_code, 409)
            self.assertEqual(self.c.post("/kernel/api/kernels/5.10.0-1-amd64/delete").status_code, 404)
            self.assertEqual(self.c.post("/kernel/api/kernels/6/delete").status_code, 404)

    def test_plan(self):
        with self.sim(["linux-image-6.12.43-amd64", "old-orphan", "thothnas-feature-zfs"]), \
                mock.patch.object(kernel, "_autoremove_set", return_value={"old-orphan"}), \
                mock.patch.object(kernel, "feature_status", return_value={"reason": ""}), \
                mock.patch.dict(kernel.FEATURES, {"zfs": mock.Mock(name="ZFS")}):
            r = self.c.get("/kernel/api/kernels/6.12.43-amd64/removal-plan").get_json()
        self.assertEqual(r["packages"], ["linux-image-6.12.43-amd64", "thothnas-feature-zfs"],
                         "what was orphaned already isn't put down to this")
        self.assertIn("zfs feature", r["error"])

    def test_plan_kernel_already_autoremovable(self):
        """An old kernel a newer one replaced in its metapackage is
        autoremovable itself: it's still what gets purged, not taken out
        with the orphans, which stay."""
        old, orphan = "proxmox-kernel-6.8.12-4-pve-signed", "proxmox-headers-6.8.12-1-pve"
        with self.sim([old, orphan]), mock.patch.object(kernel, "_autoremove_set", return_value={old, orphan}), \
                support.InlineTasks(kernel), mock.patch.object(kernel, "run_command", return_value=0) as run, \
                mock.patch.object(kernel, "_update_grub", return_value=0):
            r = self.c.get("/kernel/api/kernels/6.8.12-4-pve/removal-plan").get_json()
            self.assertEqual(r["packages"], [old])
            self.assertIsNone(r["error"])
            self.assertEqual(self.c.post("/kernel/api/kernels/6.8.12-4-pve/delete").status_code, 200)
        cmd = run.call_args.args[1]
        self.assertEqual(cmd[-2:], ["purge", old])

    def test_plan_nothing_to_remove(self):
        with self.sim([]), mock.patch.object(kernel, "_autoremove_set", return_value=set()):
            r = self.c.get("/kernel/api/kernels/6.12.43-amd64/removal-plan").get_json()
        self.assertEqual(r["packages"], [])
        self.assertTrue(r["error"], "an empty plan can't be confirmed")

    def test_family(self):
        with support.InlineTasks(kernel), mock.patch.object(kernel, "run_command", return_value=0) as run, \
                mock.patch.object(kernel, "_ensure_no_submenu", return_value=0), \
                mock.patch.object(kernel, "_update_grub", return_value=0):
            for bad in ("ubuntu", "pve-6", "debian-6.12.1", "pve;reboot"):
                self.assertEqual(self.c.post("/kernel/api/family", json={"family": bad}).status_code, 400)
            self.c.post("/kernel/api/family", json={"family": "pve-6.14"})
        self.assertEqual(run.call_args.args[1], [kernel.FAMILY_TOOL, "set", "pve-6.14"])


LSBLK = {"blockdevices": [
    {"name": "sda", "path": "/dev/sda", "type": "disk", "size": 500107862016, "model": "SSD", "tran": "sata",
     "rm": False, "hotplug": False, "children": [{"name": "sda1", "path": "/dev/sda1", "type": "part",
                                                  "mountpoint": "/", "fstype": "ext4"}]},
    {"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 32017047552, "model": "USB Stick ", "tran": "usb",
     "rm": True, "children": [{"name": "sdb1", "path": "/dev/sdb1", "type": "part", "mountpoint": "/media/usb",
                               "fstype": "vfat"}]},
    {"name": "sdc", "path": "/dev/sdc", "type": "disk", "size": 4000787030016, "tran": "sata",
     "children": [{"name": "sdc1", "path": "/dev/sdc1", "type": "part", "fstype": "zfs_member"}]},
    {"name": "sdd", "path": "/dev/sdd", "type": "disk", "size": 2000398934016, "tran": "sata"},
    {"name": "zram0", "path": "/dev/zram0", "type": "disk", "size": 1},
    {"name": "zd0", "path": "/dev/zd0", "type": "disk", "size": 1},
    {"name": "sr0", "path": "/dev/sr0", "type": "rom", "size": 1},
]}


class IsoTargets(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(kernel, "_run", return_value=(0, json.dumps(LSBLK), ""))
        p.start()
        self.addCleanup(p.stop)

    def test_only_free_whole_disks(self):
        targets = kernel._write_targets()
        self.assertEqual([t["device"] for t in targets], ["/dev/sdb", "/dev/sdd"],
                         "not the system disk, a ZFS member, zram, a zvol or a CD; USB sticks first")
        self.assertTrue(targets[0]["removable"])
        self.assertEqual(targets[0]["description"], "/dev/sdb · 32.0 GB · USB Stick (usb)")

    def test_route(self):
        with mock.patch.object(kernel, "AMD64", True), \
                mock.patch.object(kernel, "_isos", return_value=[{"path": "/boot/x.iso", "name": "x.iso"}]), \
                mock.patch.object(kernel, "start_task") as start:
            c = support.client(support.make_app((kernel.kernel_bp, "/kernel")))
            start.return_value = "t"
            self.assertEqual(c.post("/kernel/api/write-iso", json={"iso": "/etc/passwd", "device": "/dev/sdd"})
                             .status_code, 400)
            self.assertEqual(c.post("/kernel/api/write-iso", json={"iso": "/boot/x.iso", "device": "/dev/sda"})
                             .status_code, 400, "the system disk")
            self.assertEqual(c.post("/kernel/api/write-iso", json={"iso": "/boot/x.iso", "device": "/dev/sdc"})
                             .status_code, 400, "a ZFS pool's disk")
            self.assertEqual(c.post("/kernel/api/write-iso", json={"iso": "/boot/x.iso", "device": "/dev/sdd"})
                             .status_code, 200)

    def test_proxmox_series(self):
        def fake(*cmd, timeout=30):
            if cmd[:2] == ("apt-cache", "search"):
                return 0, repo, ""
            return 0, "proxmox-kernel-7.3\tii \nproxmox-kernel-7.3.1-1-pve-signed\tii \n", ""
        with mock.patch.object(kernel, "AMD64", True), mock.patch.object(kernel, "_run", side_effect=fake):
            c = support.client(support.make_app((kernel.kernel_bp, "/kernel")))
            repo = ""
            r = c.get("/kernel/api/proxmox/series").get_json()
            self.assertFalse(r["from_repo"])
            self.assertIn("7.3", r["series"], "offered before the repository is there")
            self.assertEqual(r["installed"], ["7.3"], "a series, not a kernel's own package")
            repo = ("proxmox-kernel-7.3 - Latest Proxmox Kernel 7.3\n"
                    "proxmox-kernel-6.17 - Latest Proxmox Kernel 6.17\nproxmox-kernel-7.0 - Kernel 7.0\n")
            r = c.get("/kernel/api/proxmox/series").get_json()
            self.assertEqual(r["series"], ["6.17", "7.0", "7.3"], "in version order")
            with mock.patch.object(kernel, "start_task", return_value="t") as start:
                self.assertEqual(c.post("/kernel/api/proxmox/install", json={"series": "7.3"}).status_code, 200)
                self.assertEqual(start.call_args[0][0], "Install Proxmox kernel 7.3")
                self.assertEqual(c.post("/kernel/api/proxmox/install", json={"series": "7.3; x"}).status_code, 400)

    def test_not_on_other_architectures(self):
        with mock.patch.object(kernel, "AMD64", False):
            c = support.client(support.make_app((kernel.kernel_bp, "/kernel")))
            self.assertEqual(c.get("/kernel/api/kernels").status_code, 404)


if __name__ == "__main__":
    unittest.main()
