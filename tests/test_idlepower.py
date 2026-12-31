#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for turning off when nobody uses the NAS (modules/idlepower.py):
what counts as in use, when the quiet time is over, the hours it may happen
in, that it stays on without a wake alarm it needs, and what the page accepts.
Nothing is turned off: systemd, rtcwake and ping are faked. Runs without root:

    python3 tests/test_idlepower.py
"""

import json
import os
import time
import unittest
from datetime import datetime
from unittest import mock

import support

from db import get_db
from modules import idlepower as ip
from modules import powersched as ps

# A Wednesday
NOON = datetime(2026, 11, 18, 12, 0)


class Base(unittest.TestCase):
    def setUp(self):
        with get_db() as conn:
            conn.execute("DELETE FROM settings WHERE key LIKE 'idlepower%'")
        support.clear("metrics_samples", "notify_messages")
        self.patch(ip, "_last_request", 0.0)

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def sample(self, age=10, **kw):
        r = {"cpu": 1, "net_rx": 100, "net_tx": 100, "disk_read": 0, "disk_write": 0, **kw}
        with get_db() as conn:
            conn.execute(f"INSERT OR REPLACE INTO metrics_samples (ts, {', '.join(r)}) VALUES (?, {', '.join('?' * len(r))})",
                         (int(time.time()) - age, *r.values()))


class InUse(Base):
    def setUp(self):
        super().setUp()
        self.patch(ip.powersched, "busy", lambda: "")
        self.patch(ip, "_raid_work", lambda: False)
        self.sessions, self.up, self.pinged = [], set(), []
        self.patch(ip.svc, "capture", self.capture)
        self.sample()

    def capture(self, cmd, **_kw):
        if cmd[0] == "loginctl":
            return 0, json.dumps(self.sessions), ""
        self.pinged.append(cmd[-1])
        return (0 if cmd[-1] in self.up else 1), "", ""

    def reason(self, since=1.0, **kw):
        return ip.in_use({**ip.conf(), **kw}, since)

    def test_quiet(self):
        self.assertEqual(self.reason(), "")

    def test_jobs_and_tasks(self):
        with mock.patch.object(ip.powersched, "busy", lambda: "rsync is running"):
            self.assertEqual(self.reason(), "rsync is running")
        with mock.patch.object(ip.tasks, "running", lambda: [object()]):
            self.assertEqual(self.reason(), "task")
        with mock.patch.object(ip, "_raid_work", lambda: True):
            self.assertEqual(self.reason(), "raid")
        with mock.patch.object(ip.terminal, "watched", lambda: True):
            self.assertEqual(self.reason(), "terminal")

    def test_logins(self):
        me = os.getpid()
        for sess, want in (({"class": "user", "idle": False, "leader": me}, "login"),
                           ({"class": "user-early", "idle": False, "leader": me}, "login"),
                           ({"class": "user", "idle": True, "leader": me}, ""),
                           ({"class": "manager", "idle": False, "leader": me}, ""),
                           ({"class": "background", "idle": False, "leader": me}, ""),
                           ({"class": "user", "idle": False, "leader": 2 ** 30}, "")):
            with self.subTest(sess):
                self.sessions = [sess]
                self.assertEqual(self.reason(), want)

    def test_load(self):
        for kw, want in (({"net_rx": 15 * 1024, "net_tx": 6 * 1024}, "net"), ({"cpu": 20}, "cpu"),
                         ({"disk_read": 3 * 1024 ** 2, "disk_write": 2 * 1024 ** 2}, "disk")):
            with self.subTest(want):
                support.clear("metrics_samples")
                self.sample(**kw)
                self.assertEqual(self.reason(), want)
                self.assertEqual(self.reason(**{want: 0}), "", "0 leaves it out")

    def test_no_sample_stays_on(self):
        support.clear("metrics_samples")
        self.sample(age=600)
        self.assertEqual(self.reason(), "unknown")
        self.assertEqual(self.reason(net=0, cpu=0, disk=0), "")

    def test_machines(self):
        self.up = {"tv.lan"}
        self.assertEqual(self.reason(hosts="192.168.1.20 tv.lan pc.lan"), "host:tv.lan")
        self.assertEqual(self.pinged, ["192.168.1.20", "tv.lan"], "no more once one answers")

    def test_every_reason_has_text(self):
        with support.make_app((ps.powersched_bp, "/powersched")).test_request_context():
            for r in ip.REASONS:
                self.assertNotEqual(ip.reason_text(r), r)
            self.assertEqual(ip.reason_text("host:tv.lan"), "tv.lan is on")
            self.assertEqual(ip.reason_text("rsync is running"), "rsync is running")


class RaidWork(Base):
    def test_sync_action(self):
        d = support.scratch("md-")
        path = os.path.join(d, "sync_action")
        with mock.patch.object(ip.glob, "glob", lambda p: [path]):
            for action, want in (("idle", False), ("frozen", False), ("check", True), ("resync", True)):
                with open(path, "w") as f:
                    f.write(action + "\n")
                self.assertEqual(ip._raid_work(), want, action)


class Window(unittest.TestCase):
    def test_hours(self):
        at = lambda h, m=0: NOON.replace(hour=h, minute=m)
        night = {"from": "22:00", "until": "07:00"}
        self.assertTrue(ip.in_window({"from": "", "until": ""}, NOON))
        self.assertEqual([ip.in_window(night, t) for t in (at(21, 59), at(22), at(3), at(7))],
                         [False, True, True, False])
        day = {"from": "09:00", "until": "17:00"}
        self.assertEqual([ip.in_window(day, t) for t in (at(8, 59), at(9), at(17))], [False, True, False])


class Waiting(Base):
    """The watcher, with the clocks moved by hand."""

    def setUp(self):
        super().setUp()
        self.reason, self.offs = "", []
        self.patch(ip, "in_use", lambda s, since: self.reason)
        self.patch(ip, "turn_off", lambda s, now=None: self.offs.append(now))
        ip.svc.save_settings(ip.PREFIX, {"enabled": True, "minutes": 10})
        self.t = 0
        self.start = NOON.timestamp()
        self.w = ip.Watch(self.start, 0)

    def minutes(self, n, asleep=0):
        for _i in range(n):
            self.t += 60
            self.w.check(self.start + self.t + asleep, self.t)

    def test_after_the_quiet_time(self):
        self.minutes(10)
        self.assertEqual(self.offs, [])
        self.minutes(1)
        self.assertEqual(len(self.offs), 1)
        self.minutes(5)
        self.assertEqual(len(self.offs), 1, "a whole quiet time again before the next try")

    def test_use_starts_the_wait_again(self):
        self.minutes(9)
        self.reason = "net"
        self.minutes(1)
        self.reason = ""
        self.minutes(9)
        self.assertEqual(self.offs, [])
        self.minutes(1)
        self.assertEqual(len(self.offs), 1)

    def test_waking_starts_the_wait_again(self):
        self.minutes(10)
        self.minutes(1, asleep=8 * 3600)
        self.assertEqual(self.offs, [], "just woken")

    def test_off_and_on(self):
        ip.svc.save_settings(ip.PREFIX, {"enabled": False})
        self.minutes(60)
        self.assertEqual(self.offs, [])
        ip.svc.save_settings(ip.PREFIX, {"enabled": True})
        self.minutes(1)
        self.assertEqual(self.offs, [], "turned on just now: the wait starts here")

    def test_only_in_its_hours(self):
        ip.svc.save_settings(ip.PREFIX, {"from": "13:00", "until": "14:00"})
        self.minutes(59)
        self.assertEqual(self.offs, [])
        self.minutes(1)
        self.assertEqual(self.offs, [NOON.replace(hour=13)])


class TurnOff(Base):
    def setUp(self):
        super().setUp()
        self.cmds, self.rc = [], 0
        self.rtc = {"wakealarm": True}
        self.patch(ps.svc, "capture", lambda cmd, **k: self.cmds.append(cmd) or (self.rc, "", ""))
        self.patch(ps, "rtc_info", lambda: self.rtc)
        self.sent = []
        self.patch(ip.notify, "send", lambda *a, **k: self.sent.append((a, k)))

    def go(self, now=NOON, **kw):
        return ip.turn_off({**ip.conf(), **kw}, now)

    def test_turns_off(self):
        self.assertTrue(self.go())
        self.assertEqual([c[-2:] for c in self.cmds], [["systemctl", "poweroff"]])
        self.assertIn("after 30 quiet minutes", ip.conf()["last_result"])
        self.assertEqual(len(self.sent), 1)

    def test_alarm_first(self):
        self.assertTrue(self.go(on_time="07:00", action="suspend"))
        self.assertEqual(self.cmds[0], ["rtcwake", "-m", "no", "-t", str(int(datetime(2026, 11, 19, 7).timestamp()))])
        self.assertEqual(self.cmds[1][-1], "suspend")

    def test_stays_on_without_alarm(self):
        self.rtc = {"wakealarm": False}
        self.assertFalse(self.go(on_time="07:00"))
        self.assertFalse(self.go(on_time="07:00"))
        self.assertEqual(self.cmds, [])
        self.assertEqual(len(self.sent), 1, "said once, not after every quiet spell")

    def test_alarm_failure_stays_on(self):
        self.rc = 1
        self.assertFalse(self.go(on_time="07:00"))
        self.assertEqual([c[0] for c in self.cmds], ["rtcwake"])

    def test_not_just_before_turning_on(self):
        self.assertFalse(self.go(now=NOON.replace(hour=6, minute=50), on_time="07:00"))
        self.assertEqual(self.cmds, [])


class Page(Base):
    def setUp(self):
        super().setUp()
        self.rtc = {"wakealarm": True}
        self.patch(ps, "rtc_info", lambda: self.rtc)
        app = support.make_app((ps.powersched_bp, "/powersched"))
        app.before_request(ip.note_request)
        self.c = support.client(app)
        self.base = {"enabled": True, "action": "poweroff", "minutes": 30, "from": "", "until": "", "on_time": "",
                     "hosts": "", "net": 20, "cpu": 20, "disk": 5}

    def put(self, **kw):
        return self.c.put("/powersched/api/idle", json={**self.base, **kw})

    def test_off_by_default(self):
        r = self.c.get("/powersched/api/idle").get_json()
        self.assertFalse(r["settings"]["enabled"])
        self.assertIsNone(r["status"])

    def test_save(self):
        r = self.put(hosts="tv.lan, 192.168.1.20 tv.lan", **{"from": "22:00", "until": "07:00"})
        self.assertEqual(r.status_code, 200, r.get_json())
        s = ip.conf()
        self.assertTrue(s["enabled"])
        self.assertEqual((s["hosts"], s["from"], s["until"]), ("tv.lan 192.168.1.20", "22:00", "07:00"))

    def test_refused(self):
        for body, why in (({"action": "reboot"}, "turn off or sleep"), ({"minutes": 5}, "10 to 720"),
                          ({"minutes": "x"}, "10 to 720"), ({"net": -1}, "whole numbers"), ({"cpu": 101}, "whole numbers"),
                          ({"from": "22:00"}, "both times"), ({"from": "22:00", "until": "22:00"}, "both times"),
                          ({"from": "10pm", "until": "07:00"}, "HH:MM"), ({"on_time": "7:00\n"}, "HH:MM"),
                          ({"hosts": "-f"}, "not a machine"), ({"hosts": "a;reboot"}, "not a machine"),
                          ({"hosts": " ".join(f"h{i}" for i in range(11))}, "at most 10")):
            with self.subTest(body):
                r = self.put(**body)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        self.assertEqual(self.c.put("/powersched/api/idle", json=[1]).status_code, 400)
        self.rtc = {"wakealarm": False}
        self.assertIn("no wake alarm", self.put(on_time="07:00").get_json()["error"])
        self.assertFalse(ip.conf()["enabled"], "nothing was saved")

    def test_what_counts_as_using_the_pages(self):
        self.c.get("/powersched/api/idle")
        self.assertEqual(ip._last_request, 0, "an open page asking by itself doesn't")
        self.put()
        self.assertGreater(ip._last_request, 0)


if __name__ == "__main__":
    unittest.main()
