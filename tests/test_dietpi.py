#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for running on DietPi, which is Debian with its own settings
on top: telling it apart (its os-release is Debian's), the write cache
refusing to run over DietPi-RAMlog's /var/log, the SSH feature refusing
while Dropbear holds port 22, feature installs asking for Recommends
themselves and the package keeping autoremove off them (DietPi turns both
off), chrony switching off DietPi's own time sync, and DietPi's own updates:
what the Updates page shows, and bin/tn-dietpi-update against a stand-in
dietpi-update. Runs without root:

    python3 tests/test_dietpi.py
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import support

import yaml

from modules import dietpi, notifications, ssh, svc, updates, writecache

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


class Updates(Scratch):
    def setUp(self):
        super().setUp()
        self.updater = os.path.join(self.dir, "dietpi-update")
        self.flag = os.path.join(self.dir, ".update_available")
        self.stage = os.path.join(self.dir, ".install_stage")
        self.log = os.path.join(self.dir, "log")
        self.run = support.FakeRun({"systemctl": (3, "inactive\n", ""), "systemd-run": self.unit})
        self.rc = 0
        for obj, name, value in ((dietpi, "UPDATER", self.updater), (dietpi, "UPDATE_FLAG", self.flag),
                                 (dietpi, "INSTALL_STAGE", self.stage), (dietpi, "LOG", self.log),
                                 (dietpi.subprocess, "run", self.run), (updates, "apt_busy", lambda: False),
                                 (updates, "_apt_task", None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((updates.updates_bp, "/updates")))

    def unit(self, cmd, kw):
        self.write(self.log, f"\x1b[32m[  OK  ]\x1b[0m DietPi\nTN-RC {self.rc}\n")
        return 0, "", ""

    def write(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def ready(self, text=VERSION):
        self.on_dietpi(text)
        self.write(self.updater, "")
        self.write(self.stage, "2\n")

    def page(self):
        """What the page is given for its card."""
        with mock.patch.object(updates, "render_template", return_value="") as render:
            self.assertEqual(self.c.get("/updates/").status_code, 200)
        return render.call_args.kwargs["dietpi"]

    def test_not_dietpi(self):
        self.assertEqual(dietpi.state(), {})
        self.assertEqual(self.page(), {})
        self.assertEqual(self.c.post("/updates/api/dietpi").status_code, 400)
        self.assertEqual(self.run.ran("systemd-run"), [])

    def test_state(self):
        self.ready()
        st = dietpi.state()
        self.assertEqual((st["version"], st["available"], st["fixes"], st["failed"]), ("10.8.2", "", 0, False))
        for flag, new in (("10.10.0\n", "10.10.0"), ("10.8.2\n", ""), ("9.20.1\n", ""), ("<b>x</b>", "")):
            self.write(self.flag, flag)
            self.assertEqual(dietpi.state()["available"], new, flag)
        self.assertEqual(self.page()["version"], "10.8.2")

    def test_fixes(self):
        self.ready(VERSION + "G_LIVE_PATCH_STATUS[0]='applied'\nG_LIVE_PATCH_STATUS[1]='not applied'\n"
                             "G_LIVE_PATCH_STATUS[2]='not applicable'\n")
        self.assertEqual(dietpi.state()["fixes"], 1)
        self.write(self.flag, "10.9.0\n")
        self.assertEqual(dietpi.state()["fixes"], 0, "they come with the new version")

    def test_update(self):
        self.ready()
        with support.InlineTasks(updates) as tasks:
            self.assertEqual(self.c.post("/updates/api/dietpi").status_code, 200)
            self.assertEqual(tasks.last.rc, 0)
            self.assertIn("[  OK  ] DietPi\n", tasks.last.text())
            self.assertNotIn("\x1b", tasks.last.text())
            self.assertIn(f"--unit={dietpi.UNIT}", self.run.ran("systemd-run")[0],
                          "a unit of its own, so ThothNAS's restart doesn't stop it")
            self.write(self.flag, "10.9.0\n")
            self.rc = 1
            self.c.post("/updates/api/dietpi")
            self.assertEqual(tasks.last.rc, 1)
        self.assertTrue(dietpi.state()["failed"])
        os.unlink(self.flag)
        self.assertFalse(dietpi.state()["failed"], "installed since, in a shell")

    def test_refused(self):
        self.ready()
        self.write(self.stage, "1\n")
        self.assertEqual(self.c.post("/updates/api/dietpi").status_code, 400, "it would restart by itself")
        self.write(self.stage, "2\n")
        with mock.patch.object(updates, "apt_busy", lambda: True):
            self.assertEqual(self.c.post("/updates/api/dietpi").status_code, 409)
        self.run.table["systemctl"] = (0, "active\n", "")
        self.assertEqual(self.c.post("/updates/api/dietpi").status_code, 409)
        self.assertEqual(self.c.post("/updates/api/upgrade").status_code, 409, "no apt while it runs")
        self.assertEqual(self.run.ran("systemd-run"), [])

    def test_followed_after_restart(self):
        """The task is lost with ThothNAS's restart; the unit's log isn't."""
        self.ready()
        self.run.table["systemctl"] = lambda cmd, kw: (0, "active\n" if dietpi.UNIT in cmd else "inactive\n", "")
        self.write(self.log, "earlier output\nTN-RC 0\n")
        with support.InlineTasks(updates) as tasks:
            self.c.get("/updates/api/running")
        self.assertIn("earlier output", tasks.last.text())
        self.assertEqual(self.run.ran("systemd-run"), [], "followed, not started again")

    def test_stopped_without_result(self):
        self.ready()
        self.run.table["systemd-run"] = (0, "", "")
        with support.InlineTasks(updates) as tasks, mock.patch.object(updates.time, "sleep"):
            self.c.post("/updates/api/dietpi")
        self.assertEqual(tasks.last.rc, 1)

    def test_check(self):
        for out, ok in (("Got valid latest version: 10.10.2", True), ("curl: could not resolve", False)):
            self.write(self.updater, f"#!/bin/sh\nprintf '\\033[33m{out}\\033[0m\\n'\n")
            os.chmod(self.updater, 0o755)
            self.assertEqual(list(dietpi.check()), [out, ok])

    def test_overwritten_lines(self):
        self.assertEqual(dietpi.clean("[ .. ] x\r\x1b[K[ OK ] x\nnext\r\n"), "[ OK ] x\nnext\n")

    def test_notified_once(self):
        self.ready()
        self.write(self.flag, "10.10.2\n")
        self.run.table["apt"] = (0, "", "")
        with mock.patch.object(notifications.shutil, "which", return_value="/usr/bin/apt"), \
                mock.patch.object(notifications.notify, "send") as send:
            notifications.check_updates()
            notifications.check_updates()
        self.assertEqual(send.call_count, 1)
        self.assertEqual(send.call_args.args[1], "1 update available")
        self.assertIn("10.8.2 → 10.10.2", send.call_args.args[2])


class Helper(unittest.TestCase):
    """bin/tn-dietpi-update with a stand-in for DietPi's scripts."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.path = lambda *p: os.path.join(self.dir, *p)
        os.makedirs(self.path("modules", os.uname().release))
        self.script("dietpi-services", 'echo "services $1"')
        with open(self.path(".version"), "w") as f:
            f.write(VERSION)
        open(self.path("flag"), "w").close()

    def script(self, name, body):
        with open(self.path(name), "w") as f:
            f.write("#!/bin/sh\n" + body + "\n")
        os.chmod(self.path(name), 0o755)

    def go(self, body):
        self.script("dietpi-update", body)
        r = subprocess.run([os.path.join(REPO, "bin/tn-dietpi-update"), self.path("log")], timeout=20, env={
            "TN_DIETPI": self.dir, "TN_DIETPI_FLAG": self.path("flag"),
            "TN_RESTART_FLAG": self.path("restart"), "TN_MODULES": self.path("modules")})
        with open(self.path("log")) as f:
            text = f.read()
        self.assertTrue(text.endswith(f"TN-RC {r.returncode}\n"), text)
        return r.returncode, text

    def test_updated(self):
        rc, text = self.go(f'echo "mode $1 interactive $G_INTERACTIVE"; rm {self.path("flag")}')
        self.assertEqual(rc, 0)
        self.assertIn("mode 1 interactive 0", text)
        self.assertNotIn("services start", text, "DietPi started them itself")
        self.assertFalse(os.path.exists(self.path("restart")))

    def test_failed(self):
        rc, text = self.go("exit 130")
        self.assertEqual(rc, 130)
        self.assertIn("services start", text)

    def test_server_not_reached(self):
        rc, text = self.go("exit 0")
        self.assertEqual(rc, 1, "it says 0, but the update still waits")
        self.assertIn("didn't go through", text)

    def test_fixes_left(self):
        with open(self.path(".version"), "a") as f:
            f.write("G_LIVE_PATCH_STATUS[0]='not applied'\n")
        self.assertEqual(self.go(f'rm {self.path("flag")}')[0], 1)

    def test_new_kernel(self):
        self.go(f'rm {self.path("flag")}; rmdir {self.path("modules")}/*')
        self.assertTrue(os.path.exists(self.path("restart")))


if __name__ == "__main__":
    unittest.main()
