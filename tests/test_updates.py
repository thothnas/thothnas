#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for System › Updates (modules/updates.py): reading apt's list
of updates and which ones a plain upgrade keeps back, the release notes
since the installed version, apt's history logs (rotated and compressed
ones too) and terminal log, and what the package routes take. apt is faked
and the logs are scratch files. Runs without root:

    python3 tests/test_updates.py
"""

import gzip
import os
import unittest
from unittest import mock

import support

from modules import updates

UPGRADABLE = """Listing... Done
openssl/stable-security 3.5.1-1+deb13u1 amd64 [upgradable from: 3.5.1-1]
linux-image-amd64/stable 6.12.48-1 amd64 [upgradable from: 6.12.43-1]
docker.io/stable 26.1.5+dfsg1-9+b9 arm64 [upgradable from: 26.1.5+dfsg1-9+b8]
"""

SIMULATED = """Reading package lists...
The following packages have been kept back:
  linux-image-amd64
The following upgrades have been deferred due to phasing:
  docker.io
The following packages will be upgraded:
  openssl
Inst openssl [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
"""

HISTORY = """
Start-Date: 2026-11-01  03:00:01
Commandline: apt-get -y upgrade
Requested-By: anna (1000)
Upgrade: openssl:amd64 (3.5.1-1, 3.5.1-1+deb13u1), libssl3t64:amd64 (3.5.1-1, 3.5.1-1+deb13u1)
Install: linux-image-6.12.48-amd64:amd64 (6.12.48-1, automatic)
End-Date: 2026-11-01  03:00:30

Start-Date: 2026-11-02  10:00:00
Commandline: apt-get purge nano
Purge: nano:amd64 (8.4-1)
Error: Sub-process /usr/bin/dpkg returned an error code (1)
End-Date: 2026-11-02  10:00:05
"""


class Pending(unittest.TestCase):
    def test_parsed(self):
        p = updates._parse_upgradable(UPGRADABLE)
        self.assertEqual([x["name"] for x in p], ["openssl", "linux-image-amd64", "docker.io"])
        self.assertEqual(p[0], {"name": "openssl", "repo": "stable-security", "new_version": "3.5.1-1+deb13u1",
                                "arch": "amd64", "old_version": "3.5.1-1"})

    def test_kept_back(self):
        run = support.FakeRun({"apt-get": (0, SIMULATED, "")})
        with mock.patch.object(updates.subprocess, "run", run):
            p = updates._mark_kept(updates._parse_upgradable(UPGRADABLE))
        self.assertEqual({x["name"]: x.get("kept") for x in p},
                         {"openssl": None, "linux-image-amd64": "dist", "docker.io": "phasing"})
        self.assertIn("-s", run.calls[0], "only simulated")
        self.assertIn("--with-new-pkgs", run.calls[0], "kept back means what Upgrade All really skips")
        run = support.FakeRun({"apt-get": (100, "", "E: lock")})
        with mock.patch.object(updates.subprocess, "run", run):
            self.assertNotIn("kept", updates._mark_kept(updates._parse_upgradable(UPGRADABLE))[1])


class ReleaseNotes(unittest.TestCase):
    NOTES = """thothnas (1.0.3) stable; urgency=medium

  * Three.

 -- A <a@example.com>  Mon, 03 Nov 2026 10:00:00 +0000

thothnas (1.0.2+test1) stable; urgency=medium

  * Two.

thothnas (1.0.2) stable; urgency=medium

  * Installed.
"""

    def test_only_what_is_new(self):
        out = updates.changes_since(self.NOTES, "1.0.2")
        self.assertIn("Three.", out)
        self.assertIn("1.0.2+test1", out, "+test1 sorts after 1.0.2")
        self.assertNotIn("Installed.", out)
        self.assertEqual(updates.changes_since(self.NOTES, ""), self.NOTES.strip(), "nothing installed: everything")
        self.assertEqual(updates.changes_since(self.NOTES, "9.0"), "")


class History(unittest.TestCase):
    def setUp(self):
        self.dir = support.scratch("aptlog-")
        p = mock.patch.object(updates, "APT_LOG_DIR", self.dir)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(updates, "apt_busy", return_value=False)
        p.start()
        self.addCleanup(p.stop)

    def test_entries(self):
        with open(os.path.join(self.dir, "history.log"), "w") as f:
            f.write(HISTORY)
        with gzip.open(os.path.join(self.dir, "history.log.2.gz"), "wt") as f:
            f.write("Start-Date: 2026-10-01  01:00:00\nInstall: vim:amd64 (2:9.1-1)\nEnd-Date: 2026-10-01  01:00:09\n")
        with open(os.path.join(self.dir, "history.log.1"), "w") as f:
            f.write("Start-Date: 2026-10-15  01:00:00\nRemove: foo:arm64 (1.0)\nEnd-Date: 2026-10-15  01:00:01\n")
        self.assertEqual([os.path.basename(p) for p in updates._apt_logs("history.log")],
                         ["history.log", "history.log.1", "history.log.2.gz"])
        h = updates.apt_history()
        self.assertEqual([e["start"] for e in h], ["2026-11-02  10:00:00", "2026-11-01  03:00:01",
                                                   "2026-10-15  01:00:00", "2026-10-01  01:00:00"], "newest first")
        self.assertEqual(h[0]["error"], "Sub-process /usr/bin/dpkg returned an error code (1)")
        self.assertEqual(h[0]["packages"], [{"action": "purge", "name": "nano", "arch": "amd64", "old": "8.4-1",
                                             "new": "", "auto": False}])
        up = h[1]["packages"]
        self.assertEqual((up[0]["old"], up[0]["new"], h[1]["by"]), ("3.5.1-1", "3.5.1-1+deb13u1", "anna"))
        self.assertEqual((up[2]["action"], up[2]["new"], up[2]["auto"]), ("install", "6.12.48-1", True))
        self.assertEqual(h[3]["packages"][0]["new"], "2:9.1-1")
        self.assertEqual(len(updates.apt_history(limit=2)), 2)

    def test_still_running(self):
        with open(os.path.join(self.dir, "history.log"), "w") as f:
            f.write("Start-Date: 2026-11-03  09:00:00\nCommandline: apt-get install x\n")
        with mock.patch.object(updates, "apt_busy", return_value=True):
            self.assertTrue(updates.apt_history()[0]["running"])
        self.assertFalse(updates.apt_history()[0]["running"], "cut short, not running")

    def test_terminal_lines(self):
        self.assertEqual(updates._term_line("Progress: [ 10%]\rProgress: [ 90%]\r\n"), "Progress: [ 90%]")
        self.assertEqual(updates._term_line("\x1b[1;32mDone\x1b[0m\x07\n"), "Done")
        self.assertEqual(updates._term_line("\n"), "")


class Routes(unittest.TestCase):
    def setUp(self):
        self.c = support.client(support.make_app((updates.updates_bp, "/updates")))
        p = mock.patch.object(updates, "_start_apt", side_effect=lambda cmd: updates.jsonify({"ok": True}))
        self.apt = p.start()
        self.addCleanup(p.stop)

    def test_package_names(self):
        for url, body in (("/updates/api/install", {"package": "-oDir=/tmp"}), ("/updates/api/install", {"package": "a b"}),
                          ("/updates/api/remove", {"package": "x;y"}), ("/updates/api/install", {"package": ""})):
            with self.subTest(body):
                self.assertEqual(self.c.post(url, json=body).status_code, 400)
        self.apt.assert_not_called()
        self.c.post("/updates/api/remove", json={"package": "nano", "purge": True})
        self.assertEqual(self.apt.call_args.args[0], ["apt-get", "purge", "-y", "nano"])

    def test_upgrade_all(self):
        """An update needing a package not installed yet (a new dependency of
        thothnas itself, say) is installed too; removing one is Dist-Upgrade's."""
        self.c.post("/updates/api/upgrade")
        cmd = self.apt.call_args.args[0]
        self.assertEqual(cmd[:3], ["apt-get", "upgrade", "--with-new-pkgs"])
        self.assertNotIn("dist-upgrade", cmd)

    def test_one_update(self):
        dry = ("Reading package lists...\nThe following NEW packages will be installed:\n  libssl3-extra\n"
               "Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])\n"
               "Inst libssl3-extra (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])\n"
               "Inst openssl [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])\n"
               "Conf libssl3t64 (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])\n")
        run = support.FakeRun({"apt-get": (0, dry, "")})
        with mock.patch.object(updates.subprocess, "run", run):
            plan = self.c.get("/updates/api/upgrade-one/plan?package=openssl").get_json()
        self.assertEqual(run.calls[-1], ["apt-get", "install", "-s", "--only-upgrade", "--no-remove", "openssl"],
                         "a dry run of the same command")
        self.assertEqual([p["name"] for p in plan["upgrade"]], ["libssl3t64", "openssl"])
        self.assertEqual(plan["install"], [{"name": "libssl3-extra", "old_version": "", "new_version": "3.5.1-1+deb13u1"}])
        self.assertEqual(plan["upgrade"][1], {"name": "openssl", "old_version": "3.5.1-1",
                                              "new_version": "3.5.1-1+deb13u1"})

        self.c.post("/updates/api/upgrade-one", json={"package": "openssl"})
        cmd = self.apt.call_args.args[0]
        self.assertEqual(cmd[:5], ["apt-get", "install", "-y", "--only-upgrade", "--no-remove"],
                         "never a package not installed, never a removal")
        self.assertEqual(cmd[-1], "openssl")
        for bad in ("-oAPT::Get::Remove=1", "a b", "openssl;id", ""):
            self.assertEqual(self.c.post("/updates/api/upgrade-one", json={"package": bad}).status_code, 400, bad)

    def test_one_update_refused(self):
        for out, why in (("E: Packages need to be removed but remove is disabled.\n", "remove is disabled"),
                         ("", "no update")):
            with mock.patch.object(updates.subprocess, "run", support.FakeRun({"apt-get": (100 if out else 0, out, "")})):
                r = self.c.get("/updates/api/upgrade-one/plan?package=nano")
            self.assertEqual(r.status_code, 409)
            self.assertIn(why, r.get_json()["error"])

    def test_info_and_notes(self):
        run = support.FakeRun({"apt-cache": (0, "Package: vim\nVersion: 2:9.1-1\nDescription: editor\n", ""),
                               "dpkg-query": (0, "", ""), "apt-get": (1, "", "")})
        with mock.patch.object(updates.subprocess, "run", run):
            self.assertEqual(self.c.get("/updates/api/info/vim").get_json()["Version"], "2:9.1-1")
            self.assertEqual(self.c.get("/updates/api/info/vim%0A").status_code, 400)
            self.assertEqual(self.c.get("/updates/api/changelog/vim?version=1.0%0A").status_code, 400)
            self.assertEqual(self.c.get("/updates/api/changelog/vim?version=x y").status_code, 400)
            self.assertEqual(self.c.get("/updates/api/changelog/vim?version=2:9.1-2").status_code, 404)

    def test_search(self):
        run = support.FakeRun({"apt-cache": (0, "vim - Vi IMproved\nvim-tiny - small vim\n", "")})
        with mock.patch.object(updates.subprocess, "run", run):
            self.assertEqual(self.c.get("/updates/api/search?q=-oDir::Etc=/tmp").get_json(), [])
            self.assertEqual(self.c.get("/updates/api/search?q=v").get_json(), [])
            self.assertEqual(run.calls, [], "apt-cache isn't asked")
            found = self.c.get("/updates/api/search?q=vim").get_json()
        self.assertEqual(found[0], {"name": "vim", "description": "Vi IMproved"})

    def test_holds(self):
        run = support.FakeRun({"apt-mark": (0, "", ""), "dpkg-query": (0, "zfsutils-linux 2.3.2-1\n", "")})
        with mock.patch.object(updates.subprocess, "run", run), \
                mock.patch.object(updates, "_versions", side_effect=lambda n: {"zfsutils-linux": "2.3.2-1"}
                                  if "zfsutils-linux" in n else {}), \
                mock.patch.object(updates, "held", return_value=["zfsutils-linux"]):
            self.assertEqual(self.c.post("/updates/api/holds", json={"package": "zfsutils-linux"}).status_code, 200)
            self.assertIn(["apt-mark", "hold", "zfsutils-linux"], run.calls)
            self.assertIn("isn't installed", self.c.post("/updates/api/holds", json={"package": "nothere"})
                          .get_json()["error"])
            self.assertEqual(self.c.post("/updates/api/holds", json={"package": "-x"}).status_code, 400)
            self.assertEqual(self.c.post("/updates/api/holds", json={"package": "nothere", "hold": False})
                             .status_code, 200, "releasing needs no installed version")


if __name__ == "__main__":
    unittest.main()
