#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for running on DietPi, which is Debian with its own settings
on top: telling it apart (its os-release is Debian's), the write cache
refusing to run over DietPi-RAMlog's /var/log, the SSH feature refusing
while Dropbear holds port 22, feature installs asking for Recommends
themselves and the package keeping autoremove off them (DietPi turns both
off), and chrony switching off DietPi's own time sync. Runs without root:

    python3 tests/test_dietpi.py
"""

import os
import shutil
import tempfile
import unittest
from unittest import mock

import support

import yaml

from modules import ssh, svc, writecache

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

VERSION = """G_DIETPI_VERSION_CORE=10
G_DIETPI_VERSION_SUB=8
G_DIETPI_VERSION_RC=2
G_GITBRANCH='master'
G_GITOWNER='MichaIng'
"""


class Scratch(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.version = os.path.join(self.dir, ".version")
        p = mock.patch.object(svc, "DIETPI_VERSION", self.version)
        p.start()
        self.addCleanup(p.stop)

    def on_dietpi(self, text=VERSION):
        with open(self.version, "w") as f:
            f.write(text)


class Detect(Scratch):
    def test_debian(self):
        self.assertEqual(svc.dietpi(), "")

    def test_dietpi(self):
        self.on_dietpi()
        self.assertEqual(svc.dietpi(), "DietPi 10.8")

    def test_unreadable_version(self):
        self.on_dietpi("garbage\n")
        self.assertEqual(svc.dietpi(), "DietPi")


class WriteCache(Scratch):
    def run_with(self, fstype, installed=()):
        def dpkg(cmd, kw):
            return (0, "install ok installed", "") if cmd[-1] in installed else (1, "", "")
        fake = support.FakeRun({"dpkg-query": dpkg, "findmnt": (0, fstype + "\n", "")})
        with mock.patch("subprocess.run", fake):
            return writecache._unavailable()

    def test_disk(self):
        self.assertEqual(self.run_with("ext4"), "")

    def test_ramlog(self):
        self.on_dietpi()
        reason = self.run_with("tmpfs")
        self.assertIn("DietPi-RAMlog", reason)
        self.assertIn("dietpi-software", reason)

    def test_tmpfs_elsewhere(self):
        self.assertIn("/etc/fstab", self.run_with("tmpfs"))

    def test_log2ram_first(self):
        self.assertIn("log2ram", self.run_with("tmpfs", installed=("log2ram",)))


class Ssh(Scratch):
    def setUp(self):
        super().setUp()
        self.unit = os.path.join(self.dir, "dropbear.service")
        p = mock.patch.object(ssh, "DROPBEAR_UNIT", self.unit)
        p.start()
        self.addCleanup(p.stop)

    def test_no_dropbear(self):
        self.assertEqual(ssh._unavailable(), "")

    def test_dropbear_on_dietpi(self):
        open(self.unit, "w").close()
        self.on_dietpi()
        reason = ssh._unavailable()
        self.assertIn("Dropbear", reason)
        self.assertIn("OpenSSH", reason)

    def test_dropbear_elsewhere(self):
        open(self.unit, "w").close()
        self.assertIn("apt remove dropbear", ssh._unavailable())

    def test_registered(self):
        self.assertIs(ssh.FEATURE.unavailable, ssh._unavailable)


class Apt(unittest.TestCase):
    def test_install_asks_for_recommends(self):
        """apt's own default can be off, so both ways are spelled out."""
        with open(os.path.join(REPO, "ansible/features/install.yml")) as f:
            text = f.read()
        self.assertIn("'--install-recommends' if install_recommends | default(true) else '--no-install-recommends'", text)

    def test_autoremove_keeps_recommends(self):
        with open(os.path.join(REPO, "packaging/apt-recommends.conf")) as f:
            self.assertIn('APT::AutoRemove::RecommendsImportant "true";', f.read())
        with open(os.path.join(REPO, "build-deb.sh")) as f:
            build = f.read()
        # After DietPi's 97dietpi, so it wins
        self.assertIn("/etc/apt/apt.conf.d/98thothnas-recommends", build)
        self.assertGreater("98thothnas-recommends", "97dietpi")


class Chrony(unittest.TestCase):
    def test_dietpi_time_sync_off(self):
        with open(os.path.join(REPO, "ansible/network/chrony.yml")) as f:
            tasks = yaml.safe_load(f)
        task = next(t for t in tasks if "lineinfile" in t)
        self.assertEqual(task["lineinfile"]["path"], "/boot/dietpi.txt")
        self.assertEqual(task["lineinfile"]["line"], "CONFIG_NTP_MODE=0")
        self.assertEqual(task["when"], "dietpi_txt.stat.exists")


if __name__ == "__main__":
    unittest.main()
