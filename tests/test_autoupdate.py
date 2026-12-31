#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Updates › Automatic (modules/autoupdate.py): the
apt.conf.d file for unattended-upgrades (read back by apt-config when it's
there), the timer,
origin patterns and which sources they match, blocked packages, and what
the settings form takes. Runs without root:

    python3 tests/test_autoupdate.py
"""

import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from unittest import mock

import support

from modules import autoupdate as au

SETTINGS = {**au.DEFAULTS, "mode": "install", "frequency": "daily", "day": "Sun", "time": "06:00",
            "sources": "default", "patterns": "[]", "blacklist": "", "remove_unused": "1", "reboot": "never",
            "reboot_time": "04:00", "reboot_users": "1"}


def settings(**over):
    return {**SETTINGS, **over}


def apt_reads(text):
    """apt-config's reading of a configuration file: {key: value or [values]}."""
    path = os.path.join(support.scratch("aptconf-"), "x.conf")
    with open(path, "w") as f:
        f.write(text)
    r = subprocess.run(["apt-config", "-c", path, "dump"], capture_output=True, text=True,
                       env={"PATH": os.environ["PATH"], "APT_CONFIG": "/dev/null"})
    return r


class ConfFile(unittest.TestCase):
    def test_install_security_only(self):
        with mock.patch.object(au, "_distro", return_value=("Debian", "trixie")):
            text = au.conf_text(settings(sources="security", blacklist="linux-image* zfs-dkms",
                                         reboot="time", reboot_time="03:30"))
        self.assertIn('APT::Periodic::Unattended-Upgrade "1";', text)
        self.assertIn('APT::Periodic::Download-Upgradeable-Packages "0";', text)
        self.assertIn('"origin=Debian,codename=${distro_codename}-security,label=Debian-Security";', text)
        self.assertIn('    "linux-image";\n    "zfs-dkms$";', text)
        self.assertIn('Unattended-Upgrade::Automatic-Reboot "true";', text)
        self.assertIn('Unattended-Upgrade::Automatic-Reboot-Time "03:30";', text)

    def test_default_sources_left_to_the_system(self):
        text = au.conf_text(settings(mode="download"))
        self.assertNotIn("Origins-Pattern", text)
        self.assertIn('APT::Periodic::Download-Upgradeable-Packages "1";', text)
        self.assertIn('Unattended-Upgrade::Automatic-Reboot-Time "now";', text)

    def test_blacklist_regexes(self):
        self.assertEqual(au._blacklist_regex("libc6"), "libc6$")
        self.assertEqual(au._blacklist_regex("linux-image*"), "linux-image")
        self.assertEqual(au._blacklist_regex("g++"), "g[+][+]$")
        self.assertEqual(au._blacklist_regex("python3.13*"), "python3[.]13")
        self.assertEqual(au._blocked_names(["libc6$", "linux-image", "g[+][+]$"]), "libc6 linux-image* g++")

    @unittest.skipUnless(shutil.which("apt-config"), "needs apt-config")
    def test_apt_reads_it(self):
        pats = ["origin=Debian,codename=${distro_codename},label=Debian", "origin=Docker,archive=stable"]
        text = au.conf_text(settings(sources="chosen", patterns=json.dumps(pats), blacklist="docker-ce* nano"))
        r = apt_reads(text)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('Unattended-Upgrade::Origins-Pattern:: "origin=Docker,archive=stable";', r.stdout)
        self.assertIn('Unattended-Upgrade::Package-Blacklist:: "nano$";', r.stdout)

    def test_a_pattern_with_a_line_break_never_written(self):
        """apt would read "origin=Debian<line break>" as "origin=Debian ;",
        which matches nothing: that source's updates would quietly stop."""
        text = au.conf_text(settings(sources="chosen", patterns=json.dumps(["origin=Debian\n", "origin=Docker"])))
        self.assertNotIn("origin=Debian", text)
        self.assertIn('"origin=Docker";', text)
        if shutil.which("apt-config"):
            self.assertEqual(apt_reads(text).returncode, 0)

    def test_timer(self):
        self.assertEqual(au.timer_text(settings(time="05:15")).splitlines()[-2], "OnCalendar=*-*-* 05:15:00")
        self.assertIn("OnCalendar=Sat *-*-* 05:15:00", au.timer_text(settings(frequency="weekly", day="Sat",
                                                                              time="05:15")))


class Patterns(unittest.TestCase):
    SRC = {"origin": "Debian", "codename": "trixie-security", "archive": "stable-security", "label": "Debian-Security",
           "components": ["main", "non-free-firmware"], "site": "security.debian.org"}

    def test_source_pattern(self):
        self.assertEqual(au.source_pattern(self.SRC, "trixie"),
                         "origin=Debian,codename=${distro_codename}-security,label=Debian-Security")
        self.assertEqual(au.source_pattern({**self.SRC, "codename": "", "label": ""}, "trixie"),
                         "origin=Debian,archive=stable-security")
        self.assertEqual(au.source_pattern({**self.SRC, "label": 'a"b'}, "trixie"), "", "can't go into apt.conf")

    def test_matches(self):
        d = ("Debian", "trixie")
        self.assertTrue(au.matches("origin=Debian,codename=${distro_codename}-security", self.SRC, d))
        self.assertTrue(au.matches("o=Debian,a=trixie-security", self.SRC, d), "the release name for archive too")
        self.assertTrue(au.matches("origin=Deb*,component=non-free*", self.SRC, d))
        self.assertFalse(au.matches("origin=Debian,label=Debian", self.SRC, d))
        self.assertFalse(au.matches("origin=Debian,component=contrib", self.SRC, d))
        self.assertFalse(au.matches("unknown=x", self.SRC, d))

    def test_pattern_format(self):
        for ok in ("origin=Debian", "origin=Debian,codename=${distro_codename}-updates", "site=deb.example.com",
                   "label=Ubuntu ESM,suite=*"):
            self.assertTrue(au.PATTERN_RE.fullmatch(ok), ok)
        for bad in ("Debian", "origin=a;b", 'origin="x"', "origin=x,", "color=blue", "origin=${HOME}", "origin=a\n"):
            self.assertFalse(au.PATTERN_RE.fullmatch(bad), bad)


class Form(unittest.TestCase):
    def values(self, **d):
        return au._values(d, dict(SETTINGS))

    def test_good(self):
        v, err = self.values(blacklist="linux-image*, nano nano", sources="chosen", patterns=["origin=Debian"])
        self.assertEqual(err, "")
        self.assertEqual((v["blacklist"], v["patterns"]), ("linux-image* nano", '["origin=Debian"]'))

    def test_refused(self):
        cases = {
            "mode": ({"mode": "sometimes"}, "what to do"),
            "frequency": ({"frequency": "hourly"}, "when updates run"),
            "day": ({"frequency": "weekly", "day": "Someday"}, "when updates run"),
            "time": ({"time": "6am"}, "when updates run"),
            "sources": ({"sources": "all"}, "which updates"),
            "pattern": ({"patterns": ["origin=x;y"]}, "can't be used"),
            "pattern line": ({"patterns": ["origin=x\n"]}, "can't be used"),
            "not a list": ({"patterns": "origin=x"}, "can't be used"),
            "nothing chosen": ({"sources": "chosen", "patterns": []}, "at least one package source"),
            "blocked": ({"blacklist": "Nano"}, "not a package name"),
            "reboot": ({"reboot": "later"}, "when to restart"),
            "reboot time": ({"reboot": "time", "reboot_time": "24:00"}, "when to restart"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what):
                v, err = self.values(**d)
                self.assertIsNone(v)
                self.assertIn(why, err)


class Reading(unittest.TestCase):
    def test_current(self):
        conf = {"APT::Periodic::Unattended-Upgrade": "1", "Unattended-Upgrade::Automatic-Reboot": "true",
                "Unattended-Upgrade::Automatic-Reboot-Time": "02:00",
                "Unattended-Upgrade::Package-Blacklist": ["linux-", "nano$"],
                "Unattended-Upgrade::Remove-Unused-Dependencies": "false"}
        with mock.patch.object(au, "_timer_calendar", return_value=("Mon", "05:00")):
            c = au.current(conf)
        self.assertEqual((c["mode"], c["frequency"], c["day"], c["reboot"], c["reboot_time"], c["blacklist"],
                          c["remove_unused"]), ("install", "weekly", "Mon", "time", "02:00", "linux-* nano", "0"))
        with mock.patch.object(au, "_timer_calendar", return_value=(None, "06:00")):
            self.assertEqual(au.current({"APT::Periodic::Download-Upgradeable-Packages": "1"})["mode"], "download")
            self.assertEqual(au.current({})["mode"], "off")

    def test_timer_calendar(self):
        for out, expect in (("{ OnCalendar=*-*-* 6:00:00 ; next_elapse=... }", (None, "06:00")),
                            ("{ OnCalendar=Sun *-*-* 04:30:00 ; }", ("Sun", "04:30")), ("", (None, "06:00"))):
            with self.subTest(out), mock.patch.object(au, "_run", return_value=(0, out)):
                self.assertEqual(au._timer_calendar(), expect)


POLICY = """Package files:
 500 http://deb.debian.org/debian-security trixie-security/main amd64 Packages
     release v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64
     origin deb.debian.org
"""


class Routes(unittest.TestCase):
    """The page shows at once: the status never waits for apt-cache, which
    is slow while apt is busy; the sources come on their own."""

    def setUp(self):
        support.installed(self)
        self.c = support.client(support.make_app((au.autoupdate_bp, "/autoupdate")))
        for name, value in (("CONF", os.path.join(support.scratch("au-"), "none")),
                            ("LOG", os.path.join(support.scratch("au-"), "log"))):
            p = mock.patch.object(au, name, value)
            p.start()
            self.addCleanup(p.stop)

    def run_with(self, policy):
        return support.FakeRun({"apt-cache": policy, "apt-config": (0, "", ""), "systemctl": (0, "", "")})

    def test_status_needs_no_apt_cache(self):
        fake = self.run_with(None)
        with mock.patch("subprocess.run", fake), mock.patch("modules.updates.apt_busy", return_value=True):
            r = self.c.get("/autoupdate/api/status")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(r.json["apt_busy"])
        self.assertNotIn("sources", r.json)
        self.assertFalse(fake.ran("apt-cache"))

    def test_sources(self):
        with mock.patch("subprocess.run", self.run_with((0, POLICY, ""))):
            r = self.c.get("/autoupdate/api/sources")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        [src] = r.json["sources"]
        self.assertEqual((src["label"], src["codename"]), ("Debian-Security", "trixie-security"))
        self.assertTrue(src["security"])

    def test_sources_when_apt_cache_fails(self):
        def slow(cmd, kw):
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        with mock.patch("subprocess.run", self.run_with(slow)):
            r = self.c.get("/autoupdate/api/sources")
        self.assertEqual(r.status_code, 503)
        self.assertIn("try again", r.json["error"])


class WaitForRun(unittest.TestCase):
    """Preview and Run now wait for a run already going instead of failing on
    unattended-upgrade's lock."""

    def test_locked_sees_a_real_lock(self):
        from modules import updates
        path = os.path.join(support.scratch("aulock-"), "lock")
        open(path, "w").close()
        self.assertFalse(updates.locked([path]))
        # Held by another process, as unattended-upgrade would
        holder = subprocess.Popen([sys.executable, "-c",
                                   "import fcntl,sys,time; f=open(sys.argv[1],'w'); fcntl.lockf(f, fcntl.LOCK_EX);"
                                   " print('held', flush=True); time.sleep(30)", path],
                                  stdout=subprocess.PIPE, text=True)
        self.addCleanup(holder.kill)
        self.assertEqual(holder.stdout.readline().strip(), "held")
        self.assertTrue(updates.locked([path]))
        self.assertFalse(updates.locked([path + ".missing"]))

    def task(self):
        t = mock.Mock(cancelled=False)
        t.out = []
        t.write.side_effect = t.out.append
        return t

    def test_waits_then_runs(self):
        t = self.task()
        with mock.patch("modules.updates.locked", side_effect=[True, True, False]), \
                mock.patch.object(au.time, "sleep") as sleep:
            self.assertEqual(au.wait_for_run(t), 0)
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(len(t.out), 1, t.out)
        self.assertIn("already running", t.out[0])

    def test_not_running_needs_no_wait(self):
        t = self.task()
        with mock.patch("modules.updates.locked", return_value=False):
            self.assertEqual(au.wait_for_run(t), 0)
        self.assertEqual(t.out, [])

    def test_cancelled_and_given_up(self):
        t = self.task()
        t.cancelled = True
        with mock.patch("modules.updates.locked", return_value=True):
            self.assertEqual(au.wait_for_run(t), 130)
        t = self.task()
        with mock.patch("modules.updates.locked", return_value=True), mock.patch.object(au, "WAIT", -1):
            self.assertEqual(au.wait_for_run(t), 1)
        self.assertIn("after an hour", t.out[-1])


if __name__ == "__main__":
    unittest.main()
