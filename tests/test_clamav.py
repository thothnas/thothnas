#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Antivirus (modules/clamav.py): clamd.conf and
freshclam.conf (the options ThothNAS sets kept out of the extra ones), what
the settings and scan forms take, and the clamdscan command for each action
(nothing is deleted or moved unless asked, never without a quarantine
folder). clamdscan is faked. Runs without root:

    python3 tests/test_clamav.py
"""

import os
import unittest
from unittest import mock

import support

from modules import clamav as cv


def settings(**over):
    s = dict(cv.DEFAULTS)
    s.update(over)
    return s


class Conf(unittest.TestCase):
    def test_clamd(self):
        text = cv._clamd_conf(settings(scanpdf="0", extra="MaxFileSize 200M"), [{"path": "/srv/share"}])
        self.assertIn(f"LocalSocket {cv.SOCKET}\n", text)
        self.assertIn("ScanPDF false\n", text)
        self.assertIn("ScanPE true\n", text)
        self.assertIn(f"VirusEvent {cv.BIN_DIR}/tn-clamav-virusevent\n", text)
        self.assertIn("OnAccessIncludePath /srv/share\n", text)
        self.assertIn("OnAccessPrevention false\n", text)
        self.assertTrue(text.endswith("# Extra options\nMaxFileSize 200M\n"), "extra last, so it wins")
        text = cv._clamd_conf(settings(alert="0"), [])
        self.assertNotIn("VirusEvent", text)
        self.assertNotIn("OnAccess", text)

    def test_freshclam(self):
        self.assertIn("Checks 12\n", cv._freshclam_conf(settings(checks="12")))
        with self.assertRaises(ValueError):
            cv._freshclam_conf(settings(checks="12\nDatabaseMirror evil.example"))


class FreshclamOnce(unittest.TestCase):
    """Debian 13's clamav-freshclam-once units fail every day beside the
    freshclam daemon (seen on a test VM: "Failed to lock the log file"), so
    they're masked, once."""

    def test_masked(self):
        state = {u: "enabled" for u in cv.FRESHCLAM_ONCE}
        calls = []

        def capture(cmd, **kw):
            return 0, state[cmd[-1]] + "\n", ""

        def systemctl(*args, write=None):
            calls.append(args)
            if args[0] == "mask":
                state[args[1]] = "masked"
            return 0
        with mock.patch.object(cv.svc, "capture", side_effect=capture), \
                mock.patch.object(cv.svc, "systemctl", side_effect=systemctl):
            cv._mask_once()
            for unit in cv.FRESHCLAM_ONCE:
                self.assertIn(("disable", "--now", unit), calls)
                self.assertIn(("mask", unit), calls)
            calls.clear()
            cv._mask_once()
            self.assertEqual(calls, [], "already masked: left alone")


class Forms(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        support.clear("clamav_jobs", "clamav_onaccess", "settings")
        self.folder = support.scratch("clam-")
        for p in (mock.patch.object(cv, "sync_cron"), mock.patch.object(cv, "apply", return_value=0)):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((cv.clamav_bp, "/clamav")))
        self.tasks = support.InlineTasks(cv)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def test_settings(self):
        self.assertEqual(self.c.put("/clamav/api/settings", json={"checks": 12, "quarantine": self.folder + "/",
                                                                  "extra": "MaxFileSize 200M\n# note"}).status_code, 200)
        self.assertEqual(cv._settings()["quarantine"], self.folder)
        for d, why in (({"checks": 51}, "1 to 50"), ({"checks": "x"}, "1 to 50"), ({"quarantine": "/no/such"}, "quarantine"),
                       ({"extra": "LocalSocket /tmp/evil"}, "sets"), ({"extra": "User root"}, "sets"),
                       ({"extra": "just-a-word"}, "Name value")):
            with self.subTest(d):
                r = self.c.put("/clamav/api/settings", json=d)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_jobs(self):
        self.assertEqual(self.c.post("/clamav/api/jobs", json={"path": self.folder, "cron": "0 2 * * *",
                                                               "action": "quarantine", "email": "infected"}).status_code, 200)
        for d, why in (({"path": "/no/such"}, "existing folder"), ({"path": "relative"}, "existing folder"),
                       ({"path": self.folder, "action": "shred"}, "unknown action"),
                       ({"path": self.folder, "email": "sometimes"}, "unknown action"),
                       ({"path": self.folder, "cron": "nightly"}, "cron")):
            with self.subTest(d):
                self.assertIn(why, self.c.post("/clamav/api/jobs", json=d).get_json()["error"])
        self.assertEqual(self.c.post("/clamav/api/jobs/999/run").status_code, 404)

    def test_on_access(self):
        self.assertEqual(self.c.post("/clamav/api/onaccess", json={"path": self.folder}).status_code, 200)
        self.assertIn("already", self.c.post("/clamav/api/onaccess", json={"path": self.folder + "/"}).get_json()["error"])
        self.assertEqual(self.c.post("/clamav/api/onaccess", json={"path": "/no/such"}).status_code, 400)


class Scans(unittest.TestCase):
    def setUp(self):
        support.clear("settings")
        self.folder = support.scratch("scan-")
        self.quarantine = support.scratch("quarantine-")
        self.sock = os.path.join(support.scratch("sock-"), "clamd.ctl")
        open(self.sock, "w").close()
        self.cmds = []

        def popen(cmd, **kw):
            self.cmds.append(cmd)
            return mock.Mock(stdout=iter(["/srv/x: Eicar FOUND\n", "Infected files: 1\n"]), wait=lambda: 1)
        for p in (mock.patch.object(cv, "SOCKET", self.sock), mock.patch.object(cv.subprocess, "Popen", side_effect=popen),
                  mock.patch.object(cv, "attach"), mock.patch.object(cv, "detach"),
                  mock.patch("builtins.open", side_effect=self.open_lock)):
            p.start()
            self.addCleanup(p.stop)
        self.out = []

    _real_open = open

    def open_lock(self, path, *a, **kw):
        if str(path).startswith("/run/thothnas-clamav-"):
            path = os.path.join(support.TMP, os.path.basename(path))
        return Scans._real_open(path, *a, **kw)

    def scan(self, action):
        return cv.run_scan({"id": 1, "path": self.folder, "action": action, "email": ""}, self.out.append)

    def test_actions(self):
        self.scan("report")
        self.assertEqual(self.cmds[-1], ["clamdscan", "--fdpass", "--stdout", "--infected", self.folder])
        self.scan("delete")
        self.assertIn("--remove", self.cmds[-1])
        cv.svc.save_settings(cv.PREFIX, {"quarantine": self.quarantine})
        self.scan("quarantine")
        self.assertIn(f"--move={self.quarantine}", self.cmds[-1])

    def test_no_quarantine_folder_moves_nothing(self):
        cv.svc.save_settings(cv.PREFIX, {"quarantine": ""})
        self.assertEqual(self.scan("quarantine"), 2)
        self.assertEqual(self.cmds, [])
        self.assertIn("quarantine folder first", "".join(self.out))

    def test_not_running_or_missing(self):
        os.remove(self.sock)
        self.assertEqual(self.scan("report"), 2)
        open(self.sock, "w").close()
        self.assertEqual(cv.run_scan({"id": 2, "path": "/no/such/disk", "action": "report", "email": ""},
                                     self.out.append), 2)
        self.assertEqual(self.cmds, [])


if __name__ == "__main__":
    unittest.main()
