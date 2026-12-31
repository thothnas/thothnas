#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for System › Power schedule (modules/powersched.py): the cron
line and the next wake time from a schedule, what counts as busy, waiting
and skipping, that it never turns off without a wake alarm it needs, and what
the page accepts. Nothing is turned off: systemd and rtcwake are faked. Runs
without root:

    python3 tests/test_powersched.py
"""

import fcntl
import os
import unittest
from datetime import datetime
from unittest import mock

import support

from modules import powersched as ps

# A Wednesday
WED = datetime(2026, 11, 18, 23, 30)


def row(**kw):
    r = {"id": 0, "action": "poweroff", "off_time": "23:30", "off_days": "0123456", "on_time": "07:00",
         "on_days": "0123456", "wait_busy": 60, "enabled": 1, "comment": ""}
    r.update(kw)
    return r


class Times(unittest.TestCase):
    def test_cron_line(self):
        self.assertEqual(ps.cron_line(row()), "30 23 * * *")
        self.assertEqual(ps.cron_line(row(off_time="01:05", off_days="51234")), "5 1 * * 1,2,3,4,5")

    def test_next_wake(self):
        self.assertEqual(ps.next_wake(row(), WED), datetime(2026, 11, 19, 7, 0), "tomorrow morning")
        self.assertEqual(ps.next_wake(row(on_days="12345"), datetime(2026, 11, 20, 23, 30)),
                         datetime(2026, 11, 23, 7, 0), "Friday night: on again Monday")
        self.assertEqual(ps.next_wake(row(on_time="23:31"), WED), datetime(2026, 11, 19, 23, 31),
                         "a minute away is too soon: the next day")
        self.assertIsNone(ps.next_wake(row(on_time=""), WED))


class Busy(unittest.TestCase):
    def proc(self, pid, name, cmdline):
        return {"pid": pid, "name": name, "cmdline": cmdline}

    def test_locks(self):
        d = support.scratch("locks-")
        path = os.path.join(d, "thothnas-rsync-3.lock")
        open(path, "w").close()
        self.assertEqual(ps.busy((d,), procs=[]), "", "a lock file nobody holds")
        with open(path, "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            # flock is per open file: another open of it can't take it
            self.assertIn("rsync-3", ps.busy((d,), procs=[]))

    def test_programs(self):
        self.assertIn("Borg", ps.busy((), procs=[self.proc(10, "borg", ["borg", "create"])]))
        self.assertIn("scheduled job", ps.busy((), procs=[
            self.proc(11, "python3", ["/usr/bin/python3", "/opt/thothnas/jobrunner.py", "rsync", "4"])]))
        self.assertEqual(ps.busy((), procs=[
            self.proc(12, "python3", ["/usr/bin/python3", "/opt/thothnas/jobrunner.py", "power", "1"]),
            self.proc(13, "sh", ["/bin/sh", "-c", "python3 /opt/thothnas/jobrunner.py rsync 4"]),
            self.proc(os.getpid(), "borg", ["borg"])]), "", "itself, its shell and other power jobs don't count")

    def test_automatic_updates(self):
        """Debian's unattended-upgrade-shutdown runs all the time; only an update run counts."""
        waiting = self.proc(20, "unattended-upgr", ["/usr/bin/python3", "/usr/share/unattended-upgrades/"
                                                    "unattended-upgrade-shutdown", "--wait-for-signal"])
        self.assertEqual(ps.busy((), procs=[waiting]), "")
        running = self.proc(21, "unattended-upgr", ["/usr/bin/python3", "/usr/bin/unattended-upgrade"])
        self.assertEqual(ps.busy((), procs=[waiting, running]), "an automatic update is running")


class Run(unittest.TestCase):
    def setUp(self):
        support.clear("power_schedules", "notify_messages")
        self.out, self.cmds = [], []
        self.busy = []
        p = mock.patch.object(ps, "busy", lambda: self.busy.pop(0) if self.busy else "")
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(ps.svc, "capture", lambda cmd, **k: self.cmds.append(cmd) or (0, "", ""))
        p.start()
        self.addCleanup(p.stop)
        self.rtc = {"present": True, "name": "rtc-hym8563", "wakealarm": True}
        p = mock.patch.object(ps, "rtc_info", lambda: self.rtc)
        p.start()
        self.addCleanup(p.stop)
        self.id = ps.save_row("power_schedules", None, {k: v for k, v in row().items() if k != "id"})

    def run_it(self, **kw):
        r = {**ps.get_row("power_schedules", self.id), **kw}
        return ps.run_schedule(r, self.out.append, sleep=lambda s: None, now=WED)

    def test_sets_alarm_then_turns_off(self):
        self.assertEqual(self.run_it(), 0)
        self.assertEqual(self.cmds[0], ["rtcwake", "-m", "no", "-t", str(int(datetime(2026, 11, 19, 7).timestamp()))])
        self.assertEqual(self.cmds[1][0], "systemd-run")
        self.assertEqual(self.cmds[1][-2:], ["systemctl", "poweroff"])
        self.assertIn("on again Thu 07:00", ps.get_row("power_schedules", self.id)["last_result"])

    def test_waits_then_skips(self):
        self.busy = ["a Borg backup is running"] * 100
        self.assertEqual(self.run_it(wait_busy=2), 0)
        self.assertEqual(self.cmds, [], "nothing turned off")
        self.assertIn("Skipped: still busy after 2 minutes", ps.get_row("power_schedules", self.id)["last_result"])

    def test_waits_until_free(self):
        self.busy = ["rsync is running", "rsync is running"]
        self.assertEqual(self.run_it(), 0)
        self.assertEqual(self.cmds[-1][-1], "poweroff")

    def test_no_alarm_stays_on(self):
        self.rtc["wakealarm"] = False
        self.assertEqual(self.run_it(), 1)
        self.assertEqual(self.cmds, [])
        self.assertEqual(self.run_it(on_time=""), 0, "a schedule that only turns off doesn't need one")
        self.assertEqual(self.cmds[-1][-1], "poweroff")

    def test_alarm_failure_stays_on(self):
        with mock.patch.object(ps.svc, "capture", lambda cmd, **k: self.cmds.append(cmd) or (1, "", "no")):
            self.assertEqual(self.run_it(), 1)
        self.assertEqual([c[0] for c in self.cmds], ["rtcwake"])

    def test_suspend(self):
        self.run_it(action="suspend")
        self.assertEqual(self.cmds[-1][-2:], ["systemctl", "suspend"])


class Page(unittest.TestCase):
    def setUp(self):
        support.clear("power_schedules")
        self.rtc = {"present": True, "name": "rtc0", "wakealarm": True}
        for name, value in (("rtc_info", lambda: self.rtc), ("sync_cron", lambda: True), ("busy", lambda: "")):
            p = mock.patch.object(ps, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((ps.powersched_bp, "/powersched")))
        self.base = {k: v for k, v in row().items() if k != "id"}

    def test_save_and_cron(self):
        r = self.c.post("/powersched/api/schedules", json={**self.base, "off_days": "5123455"})
        self.assertEqual(r.status_code, 200, r.get_json())
        st = self.c.get("/powersched/api/state").get_json()
        self.assertEqual(st["schedules"][0]["off_days"], "12345")
        self.assertEqual(ps.cron_jobs(), [("30 23 * * 1,2,3,4,5", st["schedules"][0]["id"])])

    def test_refused(self):
        for body, why in (({"action": "hibernate"}, "turn off or sleep"), ({"off_time": "25:00"}, "HH:MM"),
                          ({"off_time": "23:30\n* * * * *"}, "HH:MM"), ({"off_days": ""}, "days to turn off"),
                          ({"off_days": "7"}, "days to turn off"), ({"on_time": "7am"}, "HH:MM"),
                          ({"on_days": ""}, "days to turn on"), ({"wait_busy": 9999}, "480"),
                          ({"wait_busy": "x"}, "minutes")):
            with self.subTest(body):
                r = self.c.post("/powersched/api/schedules", json={**self.base, **body})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        self.rtc["wakealarm"] = False
        r = self.c.post("/powersched/api/schedules", json=self.base)
        self.assertIn("no wake alarm", r.get_json()["error"])
        r = self.c.post("/powersched/api/schedules", json={**self.base, "on_time": ""})
        self.assertEqual(r.status_code, 200, "turning off only is fine without one")

    def test_test_route_refused(self):
        for body in ({"action": "poweroff", "minutes": 1}, {"action": "reboot", "minutes": 5}):
            self.assertEqual(self.c.post("/powersched/api/test", json=body).status_code, 400)


if __name__ == "__main__":
    unittest.main()
