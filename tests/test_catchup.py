# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for scheduled jobs that run later when missed
(modules/catchup.py): when a cron schedule was last due, which jobs count as
missed, and that each runs once. Runs without root:

    python3 tests/test_catchup.py
"""

import unittest
from datetime import datetime
from unittest import mock

import support

import jobrunner
from modules import catchup

T = datetime(2026, 12, 25, 8, 0)          # a Friday
NOW = int(T.timestamp())
HOUR, DAY = 3600, 86400


def d(text):
    return datetime.strptime(text, "%Y-%m-%d %H:%M")


class LastDue(unittest.TestCase):
    def due(self, cron, after="2020-01-01 00:00", until="2026-12-25 08:00"):
        t = catchup.last_due(cron, d(after), d(until))
        return f"{t:%Y-%m-%d %H:%M}" if t else None

    def test_schedules(self):
        for cron, want in {
            "0 3 * * *": "2026-12-25 03:00", "0 9 * * *": "2026-12-24 09:00", "0 8 * * *": "2026-12-25 08:00",
            "*/15 * * * *": "2026-12-25 08:00", "7-50/20 * * * *": "2026-12-25 07:47",
            "0 4 * * 0": "2026-12-20 04:00", "0 4 * * 7": "2026-12-20 04:00", "0 4 * * sun": "2026-12-20 04:00",
            "0 4 * * 1-5": "2026-12-25 04:00", "0 4 * * Mon,Wed": "2026-12-23 04:00",
            "0 4 1 * *": "2026-12-01 04:00", "0 4 31 * *": "2026-10-31 04:00",
            "0 4 29 2 *": "2024-02-29 04:00", "0 4 * jan *": "2026-01-31 04:00",
            "@daily": "2026-12-25 00:00", "@weekly": "2026-12-20 00:00", "@monthly": "2026-12-01 00:00",
            "@yearly": "2026-01-01 00:00", "@hourly": "2026-12-25 08:00",
        }.items():
            with self.subTest(cron):
                self.assertEqual(self.due(cron), want)

    def test_both_days_means_either(self):
        self.assertEqual(self.due("0 4 24 * 0"), "2026-12-24 04:00")
        self.assertEqual(self.due("0 4 1 * 0"), "2026-12-20 04:00")
        self.assertEqual(self.due("0 4 */2 * 0"), "2026-12-13 04:00", "a day starting with * must match too")

    def test_only_after(self):
        self.assertIsNone(self.due("0 3 * * *", after="2026-12-25 03:00"))
        self.assertIsNone(self.due("0 3 * * *", after="2026-12-25 03:00", until="2026-12-26 02:59"))
        self.assertEqual(self.due("0 3 * * *", after="2026-12-25 02:59"), "2026-12-25 03:00")

    def test_never(self):
        for cron in ("", None, "@reboot", "0 4 30 2 *", "61 4 * * *", "0 4 * * fri-mon", "5/10 * * * *", "*/0 * * * *",
                     "x 4 * * *", "0 4 * * * *", "0 4 0 * *"):
            with self.subTest(cron):
                self.assertIsNone(self.due(cron))


class Jobs(unittest.TestCase):
    def setUp(self):
        support.clear("job_catchup", *catchup.TABLES.values())

    def job(self, cron="0 3 * * *", catch=1, enabled=1, name="a"):
        with support.db.get_db() as conn:
            return support.db.insert_row(conn, "rsync_jobs", {"name": name, "source": "/a", "dest": "/b", "cron": cron,
                                                              "catchup": catch, "enabled": enabled})

    def change(self, job_id, **v):
        with support.db.get_db() as conn:
            support.db.update_row(conn, "rsync_jobs", job_id, v)

    def keys(self, now=NOW):
        return [j[:2] for j in catchup.missed(now)]

    def test_missed(self):
        jid = self.job()
        self.job(catch=0, name="b")
        self.job(enabled=0, name="c")
        catchup.sync(NOW - DAY)
        self.assertEqual(self.keys(), [("rsync", jid)])
        catchup.note_start("rsync", jid, NOW - 5 * HOUR)
        self.assertEqual(self.keys(), [], "cron ran it at 3:00")

    def test_cron_goes_first(self):
        self.job("0 8 * * *")
        catchup.sync(NOW - HOUR)
        self.assertEqual(self.keys(NOW + 60), [])
        self.assertEqual(len(self.keys(NOW + catchup.GRACE)), 1)

    def test_nothing_from_before(self):
        """Turning it on, another schedule and turning a job on again start afresh."""
        jid = self.job()
        catchup.sync(NOW)
        self.assertEqual(self.keys(), [])
        support.clear("job_catchup")
        catchup.sync(NOW - DAY)
        self.change(jid, cron="0 5 * * *")
        catchup.sync(NOW)
        self.assertEqual(self.keys(), [])
        catchup.sync(NOW - DAY)
        self.change(jid, enabled=0)
        catchup.sync(NOW)
        self.change(jid, enabled=1)
        catchup.sync(NOW)
        self.assertEqual(self.keys(), [])

    def test_several_schedules(self):
        with support.db.get_db() as conn:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("INSERT INTO borg_archives (name, repo_id, paths, cron, enabled, catchup) "
                         "VALUES ('x', 1, '/a', '0 9 * * *; 0 6 * * *', 1, 1)")
        catchup.sync(NOW - DAY)
        self.assertEqual([(k, f"{t:%d %H:%M}") for k, _i, t in catchup.missed(NOW)], [("borg-archive", "25 06:00")])

    def test_each_runs_once(self):
        """The longest overdue first, and one that keeps being due isn't run in circles."""
        a, b = self.job("0 5 * * *"), self.job("0 3 * * *", name="b")
        ran = []
        with mock.patch.object(catchup.time, "time", return_value=NOW):
            catchup.sync(NOW - DAY)
            with mock.patch.object(catchup, "note_start"):
                self.assertEqual(catchup.run_missed(lambda s: None, run=lambda cmd: ran.append(cmd[-2:])), 0)
        self.assertEqual(ran, [["rsync", str(b)], ["rsync", str(a)]])

    def test_jobrunner(self):
        jid = self.job()
        catchup.sync(NOW - DAY)
        with mock.patch.object(jobrunner.sys, "argv", ["jobrunner.py", "rsync", str(jid)]), \
                mock.patch.object(jobrunner, "_write"), mock.patch("modules.rsync.run_scheduled", return_value=0), \
                mock.patch("modules.svc.private_log"):
            self.assertEqual(jobrunner.main(), 0)
        self.assertEqual(catchup.missed(), [], "a run from cron is noted")
        with mock.patch.object(jobrunner.sys, "argv", ["jobrunner.py", "catchup", "1"]), \
                mock.patch.object(jobrunner, "_write"), mock.patch("modules.svc.private_log"), \
                mock.patch.object(catchup, "run_missed", return_value=0) as run:
            jobrunner.main()
        run.assert_called_once()

    def test_when_it_looks(self):
        self.job()
        catchup.sync(NOW - DAY)
        with mock.patch.object(catchup, "_start_unit", return_value=True) as start, \
                mock.patch.object(catchup.svc, "active", return_value=False) as active:
            w = catchup.Watch(wall=NOW, mono=20, uptime=20)
            w.check(NOW + 60, 80)
            start.assert_not_called()                      # just started
            w.check(NOW + 240, 260)
            start.assert_called_once()
            w.check(NOW + 8 * HOUR, 320)                   # slept for hours
            start.assert_called_once()
            w.check(NOW + 8 * HOUR + 240, 560)
            self.assertEqual(start.call_count, 2)
            active.return_value = True                     # still running them
            w.check(NOW + 8 * HOUR + 300, 620)
            self.assertEqual(start.call_count, 2)
            active.return_value, start.return_value = False, False
            w.check(NOW + 8 * HOUR + 360, 680)
            w.check(NOW + 8 * HOUR + 420, 740)
            self.assertEqual(start.call_count, 3, "a failed start isn't repeated every minute")

    def test_not_in_a_backup(self):
        """Restored on another day, every job would look missed."""
        from modules import configbackup
        self.assertIn("job_catchup", configbackup.HISTORY_TABLES)


class Forms(unittest.TestCase):
    def test_every_form_has_it(self):
        import os
        for page in ("rsync", "borgbackup", "restic", "cloudsync", "scripts"):
            with open(os.path.join(support.REPO, "templates", page, "index.html")) as f:
                self.assertIn("Run later if missed", f.read(), page)

    def test_rsync_keeps_it(self):
        from modules import rsync
        support.clear("rsync_jobs")
        support.installed(self)
        c = support.client(support.make_app((rsync.rsync_bp, "/rsync")))
        src, dst = support.scratch("src-"), support.scratch("dst-")
        with mock.patch.object(rsync, "sync_cron"):
            r = c.post("/rsync/api/jobs", json={"name": "a", "source": src, "dest": dst, "cron": "0 3 * * *", "catchup": True})
            self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(rsync._jobs()[0]["catchup"], 1)

    def test_scripts_keep_it(self):
        from modules import scripts
        support.clear("script_jobs")
        c = support.client(support.make_app((scripts.scripts_bp, "/scripts")))
        with mock.patch.object(scripts, "sync_cron"):
            r = c.post("/scripts/api/jobs", json={"name": "a", "command": "true", "cron": "0 3 * * *", "catchup": True})
            self.assertEqual(r.status_code, 200, r.get_json())
            job = self._only()
            self.assertEqual((job["catchup"], job["log_days"]), (1, 30))
            c.put(f"/scripts/api/jobs/{job['id']}", json={"name": "a", "command": "true", "cron": "0 3 * * *"})
            self.assertEqual(support.db.get_row("script_jobs", job["id"])["catchup"], 0)

    def _only(self):
        with support.db.get_db() as conn:
            return dict(conn.execute("SELECT * FROM script_jobs").fetchone())


if __name__ == "__main__":
    unittest.main()
