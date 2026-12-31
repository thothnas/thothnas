#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Services & Logs (modules/services.py) and Processes
(modules/processes.py): which service names are taken (never one systemctl
would read as an option), the services that must not be stopped, the
journal query built from the page's filters, and signals and priorities
sent to a real process here (never to systemd, the kernel's own threads,
ThothNAS itself, or a process that has ended and whose number was reused).
systemctl and journalctl are faked. Runs without root:

    python3 tests/test_services.py
"""

import os
import subprocess
import sys
import time
import unittest
from unittest import mock

import psutil
import support

from modules import processes, services


class ServiceNames(unittest.TestCase):
    def test_taken(self):
        for unit in ("ssh.service", "smbd.service", "getty@tty1.service", "systemd-fsck@dev-sda1.service",
                     "user@1000.service", "a_b:c.service", "wg-quick@wg0.service"):
            self.assertTrue(services.UNIT_RE.fullmatch(unit), unit)

    def test_refused(self):
        for unit in ("-H.service", "--now.service", "-.service", "ssh", "ssh.socket", "a b.service", "ssh.service\n",
                     "../x.service", "a;b.service", ""):
            self.assertFalse(services.UNIT_RE.fullmatch(unit), unit)


class ServiceRoutes(unittest.TestCase):
    def setUp(self):
        self.run = support.FakeRun({"systemctl": (0, "", ""), "journalctl": (0, "", "")})
        p = mock.patch.object(services.subprocess, "run", self.run)
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((services.services_bp, "/services")))

    def test_actions(self):
        self.assertEqual(self.c.post("/services/api/services/smbd.service/restart").status_code, 200)
        self.assertEqual(self.run.calls[-1], ["systemctl", "restart", "smbd.service"])
        self.assertEqual(self.c.post("/services/api/services/smbd.service/mask").status_code, 404)
        for unit in ("-Hevil.service", "smbd.service%0A"):
            self.assertEqual(self.c.post(f"/services/api/services/{unit}/stop").status_code, 400)
        self.assertEqual(len(self.run.calls), 1)

    def test_never_stopped(self):
        for unit in ("thothnas.service", "ssh.service"):
            with self.subTest(unit):
                r = self.c.post(f"/services/api/services/{unit}/stop")
                self.assertEqual(r.status_code, 400)
                self.assertIn("can't be stopped", r.get_json()["error"])
        self.assertIn("can't be restarted", self.c.post("/services/api/services/dbus.service/restart").get_json()["error"])
        r = self.c.post("/services/api/services/thothnas.service/restart")
        self.assertTrue(r.get_json()["self"])
        self.assertEqual(self.run.calls[-1], ["systemctl", "--no-block", "restart", "thothnas.service"],
                         "the reply goes out before ThothNAS restarts")

    def test_journal_query(self):
        self.c.get("/services/api/logs?unit=smbd&priority=3&grep=a.b*c&since=boot&lines=99999")
        cmd = self.run.calls[-1]
        self.assertEqual(cmd[cmd.index("-u") + 1], "smbd")
        self.assertEqual(cmd[cmd.index("-p") + 1], "3")
        self.assertEqual(cmd[cmd.index("-g") + 1], "a\\.b\\*c", "plain text, not a pattern")
        self.assertIn("-b", cmd)
        self.assertEqual(cmd[cmd.index("-n") + 1], str(services.MAX_LINES))
        self.c.get("/services/api/logs?unit=kernel")
        self.assertIn("-k", self.run.calls[-1])
        for q, why in (("unit=-x", "service name"), ("priority=8", "priority"), ("priority=12", "priority"),
                       ("grep=" + "x" * 201, "too long"), ("after=a;b%20c", "cursor"), ("since=forever", "time range")):
            with self.subTest(q):
                r = self.c.get(f"/services/api/logs?{q}")
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])


class Processes(unittest.TestCase):
    def setUp(self):
        self.child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.addCleanup(self.child.wait)
        self.addCleanup(lambda: self.child.poll() is None and self.child.kill())
        self.started = psutil.Process(self.child.pid).create_time()
        self.c = support.client(support.make_app((processes.processes_bp, "/processes")))

    def post(self, what, **d):
        return self.c.post(f"/processes/api/processes/{self.child.pid}/{what}", json={"started": self.started, **d})

    def status(self):
        for _ in range(50):
            s = psutil.Process(self.child.pid).status()
            if s != psutil.STATUS_RUNNING:
                return s
            time.sleep(0.02)
        return s

    def test_pause_continue_end(self):
        self.assertEqual(self.post("signal", signal="stop").status_code, 200)
        self.assertEqual(self.status(), psutil.STATUS_STOPPED)
        self.assertEqual(self.post("signal", signal="cont").status_code, 200)
        self.assertEqual(self.post("signal", signal="term").status_code, 200)
        self.assertEqual(self.child.wait(timeout=10), -15)
        self.assertEqual(self.post("signal", signal="term").status_code, 404, "already ended")

    def test_priority(self):
        self.assertEqual(self.post("nice", nice=10).status_code, 200)
        self.assertEqual(psutil.Process(self.child.pid).nice(), 10)
        for v in (20, -21, "low"):
            self.assertEqual(self.post("nice", nice=v).status_code, 400)

    def test_a_reused_number_is_left_alone(self):
        r = self.post("signal", signal="kill", started=self.started - 5)
        self.assertEqual(r.status_code, 404, "another process with the same number")
        self.assertIsNone(self.child.poll())
        self.assertEqual(self.post("signal", signal="explode").status_code, 400)

    def test_guards(self):
        self.assertIn("first process", processes._guard(psutil.Process(1), "term"))
        self.assertIn("ThothNAS itself", processes._guard(psutil.Process(os.getpid()), "term"))
        kthread = mock.Mock(pid=55, ppid=lambda: 2)
        self.assertIn("part of the kernel", processes._guard(kthread, "nice"))
        with mock.patch.object(processes, "_unit", return_value="ssh.service"):
            self.assertIn("lock you out", processes._guard(psutil.Process(self.child.pid), "stop"))
            self.assertEqual(processes._guard(psutil.Process(self.child.pid), "term"), "", "ending it is up to you")
        r = self.c.post("/processes/api/processes/1/signal", json={"signal": "term"})
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main()
