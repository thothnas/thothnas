#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for bin/tn-kernel-headers: the headers package for Debian,
Proxmox, Armbian and Raspberry Pi kernels, Armbian's headers at exactly the
kernel's version (not a newer candidate), held kernels, and kernels with no
headers package. Also ZFS's check for Armbian's own ZFS packages, which an
install from Debian backports moves to. dpkg-query, apt-cache and apt-mark
are faked from a table of packages; /lib/modules is a scratch folder. Runs
without root:

    python3 tests/test_kernel_headers.py
"""

import importlib.machinery
import importlib.util
import json
import os
import unittest
from unittest import mock

import support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_loader = importlib.machinery.SourceFileLoader("tn_kernel_headers", os.path.join(ROOT, "bin", "tn-kernel-headers"))
_spec = importlib.util.spec_from_loader("tn_kernel_headers", _loader)
kh = importlib.util.module_from_spec(_spec)
_loader.exec_module(kh)

ARMBIAN = "6.18.44-current-rockchip64"


class FakeApt:
    """dpkg and apt for a table of packages: installed {name: version},
    offered {name: [versions, newest first]}, owners {path: package}."""

    def __init__(self, installed=None, offered=None, owners=None, held=()):
        self.installed, self.offered = installed or {}, offered or {}
        self.owners, self.held = owners or {}, held

    def __call__(self, *cmd):
        if cmd[:2] == ("dpkg-query", "-S"):
            pkg = self.owners.get(cmd[2])
            return (0, f"{pkg}: {cmd[2]}\n", "") if pkg else (1, "", f"no path found matching pattern {cmd[2]}")
        if cmd[:2] == ("dpkg-query", "-W"):
            v = self.installed.get(cmd[3])
            return (0, f"ii  {v}", "") if v else (1, "", "no packages found")
        if cmd[:2] == ("apt-cache", "policy"):
            vs = self.offered.get(cmd[2])
            if not vs and cmd[2] not in self.installed:
                return 0, "", ""
            return 0, f"{cmd[2]}:\n  Installed: {self.installed.get(cmd[2], '(none)')}\n" \
                      f"  Candidate: {vs[0] if vs else '(none)'}\n", ""
        if cmd[:2] == ("apt-cache", "madison"):
            return 0, "".join(f" {cmd[2]} | {v} | http://example/apt trixie/main arm64 Packages\n"
                              for v in self.offered.get(cmd[2], [])), ""
        if cmd[:2] == ("apt-mark", "showhold"):
            return 0, "".join(p + "\n" for p in self.held), ""
        raise AssertionError(f"unexpected command {cmd}")


def armbian(image="26.8.3", offered=("26.8.3", "26.8.1"), headers=None, held=()):
    return FakeApt(installed={"linux-image-current-rockchip64": image,
                              **({"linux-headers-current-rockchip64": headers} if headers else {})},
                   offered={"linux-headers-current-rockchip64": list(offered)},
                   owners={f"{kh.MODULES}/{ARMBIAN}/modules.order": "linux-image-current-rockchip64"},
                   held=held)


class Lookup(unittest.TestCase):
    def setUp(self):
        self.modules = support.scratch("modules-")
        p = mock.patch.object(kh, "MODULES", self.modules)
        p.start()
        self.addCleanup(p.stop)

    def find(self, apt, kernel=ARMBIAN):
        with mock.patch.object(kh, "_run", apt):
            return kh.find(kernel)

    def test_debian_named_after_the_kernel(self):
        k = "6.12.48+deb13-amd64"
        r = self.find(FakeApt(offered={f"linux-headers-{k}": ["6.12.48-1"]}), k)
        self.assertEqual((r["package"], r["version"], r["follows"], r["error"]), (f"linux-headers-{k}", "", False, ""))

    def test_proxmox(self):
        k = "6.17.2-1-pve"
        r = self.find(FakeApt(offered={f"proxmox-headers-{k}": ["6.17.2-1"]}), k)
        self.assertEqual(r["package"], f"proxmox-headers-{k}")

    def test_armbian_from_the_kernel_package(self):
        r = self.find(armbian())
        self.assertEqual(r, {"kernel": ARMBIAN, "build": False, "package": "linux-headers-current-rockchip64",
                             "version": "26.8.3", "exact": False, "follows": True, "hold": False,
                             "image": "linux-image-current-rockchip64", "error": ""})

    def test_armbian_newer_candidate_installed_at_the_kernel_version(self):
        """A newer headers candidate is for a kernel that isn't installed."""
        r = self.find(armbian(image="26.8.1"))
        self.assertEqual((r["package"], r["version"], r["exact"]),
                         ("linux-headers-current-rockchip64", "26.8.1", True))

    def test_armbian_headers_already_at_the_kernel_version(self):
        r = self.find(armbian(image="26.8.1", headers="26.8.1"))
        self.assertFalse(r["exact"])

    def test_armbian_version_no_longer_offered(self):
        r = self.find(armbian(image="25.2.3"))
        self.assertEqual(r["package"], "")
        self.assertIn("25.2.3", r["error"])
        self.assertIn("only 26.8.3, 26.8.1", r["error"])

    def test_debian_old_kernel_only_its_source_left(self):
        """Debian drops an old kernel's headers but keeps its source, which
        madison lists for the headers' name: it isn't something to install."""
        k = "6.12.115+deb13.1-amd64"
        apt = FakeApt(installed={f"linux-image-{k}": "6.12.115-2"},
                      owners={f"{kh.MODULES}/{k}/modules.order": f"linux-image-{k}"})

        def run(*cmd):
            if cmd[:2] == ("apt-cache", "madison"):
                return 0, ("     linux | 6.12.115-2 | http://security.debian.org/debian-security "
                           "trixie-security/main Sources\n"), ""
            return apt(*cmd)
        r = self.find(run, k)
        self.assertEqual(r["package"], "")
        self.assertIn("Update the kernel", r["error"])

    def test_armbian_held_kernel(self):
        self.assertTrue(self.find(armbian(held=["linux-image-current-rockchip64"]))["hold"])

    def test_owner_from_the_image_when_modules_unowned(self):
        k = "6.12.47+rpt-rpi-2712"
        apt = FakeApt(installed={"raspberrypi-kernel": "1:1.20250101-1"},
                      offered={"raspberrypi-kernel-headers": ["1:1.20250101-1"]},
                      owners={f"/boot/vmlinuz-{k}": "raspberrypi-kernel"})
        r = self.find(apt, k)
        self.assertEqual((r["package"], r["version"]), ("raspberrypi-kernel-headers", "1:1.20250101-1"))

    def test_dpkg_owner_line_forms(self):
        apt = armbian()
        apt.owners = {}
        with mock.patch.object(kh, "_run", side_effect=[
                (0, "diversion by x from: /y\n", ""),
                (0, "linux-image-current-rockchip64:arm64, other: /lib/modules/x/modules.builtin\n", "")]):
            self.assertEqual(kh.owner("x"), "linux-image-current-rockchip64")

    def test_hand_built_kernel(self):
        r = self.find(FakeApt(), "6.19.0-mine")
        self.assertEqual(r["package"], "")
        self.assertIn("by hand", r["error"])
        self.assertFalse(r["build"])

    def test_hand_built_kernel_with_headers_there(self):
        os.makedirs(os.path.join(self.modules, "6.19.0-mine", "build"))
        open(os.path.join(self.modules, "6.19.0-mine", "build", "Makefile"), "w").close()
        self.assertTrue(self.find(FakeApt(), "6.19.0-mine")["build"])

    def test_kernel_package_without_headers_package(self):
        k = "6.1.0-vendor"
        apt = FakeApt(installed={"vendor-kernel": "1.0"}, owners={f"{kh.MODULES}/{k}/modules.order": "vendor-kernel"})
        self.assertIn("no headers package", self.find(apt, k)["error"])

    def test_headers_names(self):
        self.assertEqual(kh.headers_name("linux-image-edge-sunxi64"), "linux-headers-edge-sunxi64")
        self.assertEqual(kh.headers_name("linux-image-6.8.0-1012-raspi"), "linux-headers-6.8.0-1012-raspi")
        self.assertEqual(kh.headers_name("proxmox-kernel-6.17.2-1-pve-signed"), "proxmox-headers-6.17.2-1-pve-signed")
        self.assertEqual(kh.headers_name("raspberrypi-kernel"), "raspberrypi-kernel-headers")
        self.assertEqual(kh.headers_name("something"), "")


POLICY = """Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://mirror.example/armbian trixie/trixie-utils arm64 Packages
     release o=Armbian,a=trixie,n=trixie,l=Armbian,c=trixie-utils,b=arm64
     origin mirror.example
 100 http://deb.debian.org/debian trixie-backports/contrib arm64 Packages
     release o=Debian Backports,a=stable-backports,n=trixie-backports,l=Debian Backports,c=contrib,b=arm64
     origin deb.debian.org
"""


def zfs_policy(pkg, newest, *sources):
    return (f"{pkg}:\n  Installed: 2.4.5-1~bpo13+1\n  Candidate: 2.4.5-1~bpo13+1\n  Version table:\n"
            f"     {newest} 500\n" + "".join(f"        {s}\n" for s in sources)
            + " *** 2.4.5-1~bpo13+1 990\n        100 /var/lib/dpkg/status\n")


class ArmbianZfs(unittest.TestCase):
    def setUp(self):
        from modules import zfs
        self.zfs = zfs

    def check(self, *sources, utils="2.4.6-1"):
        def capture(cmd, **kw):
            if cmd[-1] == "zfs-dkms":
                return 0, zfs_policy("zfs-dkms", "2.4.6-1", *sources), ""
            if cmd[-1] == "zfsutils-linux":
                return 0, zfs_policy("zfsutils-linux", utils), ""
            return 0, POLICY, ""
        with mock.patch.object(self.zfs.snap, "capture", side_effect=capture):
            return self.zfs._armbian_zfs()

    def test_by_origin_on_a_mirror(self):
        """Behind a backports pin, Armbian's version is not the candidate."""
        self.assertTrue(self.check("100 http://deb.debian.org/debian trixie-backports/contrib arm64 Packages",
                                   "100 /var/lib/dpkg/status",
                                   "500 http://mirror.example/armbian trixie/trixie-utils arm64 Packages"))

    def test_mismatched_versions(self):
        """Armbian's zfs-dkms 2.4.4-3 and zfsutils-linux 2.4.4-1 break each other."""
        self.assertFalse(self.check("500 http://mirror.example/armbian trixie/trixie-utils arm64 Packages",
                                    utils="2.4.5-1"))

    def test_debian_only(self):
        self.assertFalse(self.check("100 http://deb.debian.org/debian trixie-backports/contrib arm64 Packages"))
        self.assertFalse(self.check())

    def test_offered_as_an_update_from_backports(self):
        pin = os.path.join(support.scratch("pin-"), "thothnas-zfs")
        with mock.patch.object(self.zfs.snap, "capture", return_value=(0, "ii ", "")), \
                mock.patch.object(self.zfs.glob, "glob", return_value=[]), \
                mock.patch.object(self.zfs, "_armbian_zfs", return_value=True), \
                mock.patch.object(self.zfs, "BACKPORTS_PIN", pin):
            self.assertEqual(self.zfs._update_reason(), "", "no pin: not from backports")
            open(pin, "w").close()
            self.assertIn("Armbian", self.zfs._update_reason())


class Command(unittest.TestCase):
    def test_refuses_odd_kernel_names(self):
        with mock.patch("sys.stderr"):
            self.assertEqual(kh.main(["tn-kernel-headers", "6.1; rm -rf /"]), 2)
            self.assertEqual(kh.main(["tn-kernel-headers", "a", "b"]), 2)

    def test_prints_json(self):
        with mock.patch.object(kh, "find", return_value={"kernel": "k"}), \
                mock.patch("builtins.print") as out:
            self.assertEqual(kh.main(["tn-kernel-headers", "k"]), 0)
        self.assertEqual(json.loads(out.call_args[0][0]), {"kernel": "k"})


if __name__ == "__main__":
    unittest.main()
