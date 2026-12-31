#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for scheduled jobs (scheduler.py, jobrunner.py): which cron
expressions are taken, the cron file built from every section's jobs, that
nothing typed into a schedule can add a line of its own, and that
jobrunner.py has a handler for every kind of job the file names. Runs
without root against a throwaway database and a scratch cron file:

    python3 tests/test_scheduler.py
"""

import ast
import os
import re
import stat
import unittest
from unittest import mock

import support

import jobrunner
import scheduler

GOOD = "17 3 * * 1"
INJECTED = "0 4 * * *\n* * * * * root touch /tmp/INJECTED"
ENABLED = ("enabled", "check_enabled", "forget_enabled")
LINE_RE = re.compile(r"^(?P<cron>@\w+|(\S+ ){4}\S+) root \S+ \S+/jobrunner\.py (?P<kind>[a-z0-9-]+) (?P<id>\d+) "
                     r">> /var/log/thothnas-jobs\.log 2>&1$")


def cron_tables():
    """{table: [its schedule columns]}, every table that holds a schedule."""
    out = {}
    with support.db.get_db() as conn:
        for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
            cols = [c["name"] for c in conn.execute(f'PRAGMA table_info("{t}")')]
            crons = [c for c in cols if c == "cron" or c.endswith("_cron")]
            if crons:
                out[t] = crons
    return out


def add_job(table, cron, enabled=1):
    """A row with every required column filled in and cron in each schedule
    (the rows it refers to, like a Borg archive's repository, needn't exist)."""
    with support.db.get_db() as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        cols = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
        v = {c["name"]: (1 if "INT" in (c["type"] or "").upper() else f"x-{os.urandom(4).hex()}")
             for c in cols if c["notnull"] and c["dflt_value"] is None and not c["pk"]}
        v.update({c["name"]: enabled for c in cols if c["name"] in ENABLED})
        v.update({c: cron for c in cron_tables()[table]})
        return conn.execute(f'INSERT INTO "{table}" ({", ".join(v)}) VALUES ({", ".join("?" * len(v))})',
                            list(v.values())).lastrowid


def handled(kind) -> bool:
    """Whether jobrunner.main() has a branch for kind, read from its code:
    each `if` at the top of main() is tried with this kind."""
    tree = ast.parse(open(jobrunner.__file__).read())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    for node in main.body:
        if isinstance(node, ast.If) and "kind" in ast.unparse(node.test):
            if eval(compile(ast.Expression(node.test), "jobrunner", "eval"), {"kind": kind}):
                return True
    return False


class ValidCron(unittest.TestCase):
    def test_taken(self):
        for expr in ("* * * * *", "0 4 * * *", "*/15 * * * *", "0 2-5 * * 1-5", "0 0 1,15 * *", "0 3 * * mon",
                     "0 3 * jan sun", "  0 4 * * *  ", "@daily", "@reboot", "@hourly", "@weekly", "@monthly",
                     "@yearly", "@annually", "@midnight"):
            with self.subTest(expr):
                self.assertTrue(scheduler.valid_cron(expr))

    def test_refused(self):
        for expr in ("", None, "   ", "* * * *", "* * * * * *", "@sometimes", "@daily extra", "0 4 * * * root",
                     "0 4 * * ;", "0 4 * * $(id)", "0 4 * * `id`", "0 4 * * *|x", "0 4 * * *>x", "0 4 * * *&",
                     INJECTED, "@daily\n* * * * * root x", "0\t4 * * * x", "0 4 * * #",
                     # each field fine, but the schedule spread over lines (or with
                     # characters cron doesn't take as spaces) breaks the whole file
                     "*\n*\n*\n*\n*", "0 4 * *\n*", "0 4 * *\x0b1", "0 4 * *\x1c*", "0\x0c4 * * *",
                     "0\r4 * * *", "0 4 * * *\x00", "0 4 * * *", "0 4 * *\x85*"):
            with self.subTest(repr(expr)):
                self.assertFalse(scheduler.valid_cron(expr))


class CronFile(unittest.TestCase):
    def setUp(self):
        self.tables = cron_tables()
        for t in self.tables:
            support.clear(t)
        self.file = os.path.join(support.scratch("cron-"), "thothnas")
        p = mock.patch.object(scheduler, "CRON_FILE", self.file)
        p.start()
        self.addCleanup(p.stop)
        # ZFS's jobs are only scheduled with zfs installed
        p = mock.patch("modules.zfs.shutil.which", return_value="/usr/sbin/zfs")
        p.start()
        self.addCleanup(p.stop)

    def sync(self):
        self.assertTrue(scheduler.sync_cron())
        with open(self.file) as f:
            return f.read()

    def jobs(self, content):
        """[(cron, kind, id)] of the job lines; every other line is the header."""
        out = []
        for line in content.splitlines()[4:]:
            m = LINE_RE.match(line)
            self.assertTrue(m, f"not a job line: {line!r}")
            out.append((m["cron"], m["kind"], int(m["id"])))
        return out

    def test_header(self):
        content = self.sync()
        self.assertTrue(content.startswith("# Generated by ThothNAS"))
        self.assertIn("\nSHELL=/bin/sh\nPATH=", content)
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o644)
        self.assertFalse(os.path.exists(self.file + ".tmp"))

    def test_every_table_scheduled_once(self):
        ids = {t: add_job(t, GOOD) for t in self.tables}
        jobs = self.jobs(self.sync())
        mine = [(k, i) for c, k, i in jobs if c == GOOD]
        # One line per schedule column (restic's repositories have two)
        self.assertEqual(len(mine), sum(len(c) for c in self.tables.values()), jobs)
        self.assertEqual(len(set(mine)), len(mine), "a job scheduled twice")
        self.assertEqual(sorted({i for _, i in mine}), sorted(set(ids.values())))

    def test_nothing_injected(self):
        """A schedule with a line break in it can't add a line to root's cron."""
        for t in self.tables:
            add_job(t, INJECTED)
            add_job(t, "@daily\n* * * * * root touch /tmp/INJECTED")
            add_job(t, "0 4 * * * root touch /tmp/INJECTED")
            add_job(t, "*\n*\n*\n*\n*")
        content = self.sync()
        self.assertNotIn("INJECTED", content)
        for line in content.splitlines():
            self.assertFalse(line.strip() == "*", "a schedule spread over several lines")
        self.jobs(content)

    def test_disabled_and_empty_left_out(self):
        for t in self.tables:
            add_job(t, GOOD, enabled=0)
            add_job(t, "")
        jobs = [j for j in self.jobs(self.sync()) if j[0] == GOOD]
        # Borg repositories and clients have no enabled column: compacting is on whenever it has a schedule
        self.assertEqual({k for _, k, _ in jobs}, {"borg-compact", "borg-serve-compact"})

    def test_every_kind_has_a_handler(self):
        for t in self.tables:
            add_job(t, GOOD)
        settings_jobs = SettingsJobs.all_on(self)
        kinds = {k for _, k, _ in self.jobs(self.sync())}
        self.assertTrue({"config-backup", "samba-recycle", "dedupe", "acme", "system-backup", "writecache",
                         "rsnapshot"} <= kinds, kinds)
        for kind in sorted(kinds):
            with self.subTest(kind):
                self.assertTrue(handled(kind), f"jobrunner.py has no handler for {kind}")
        settings_jobs()

    def test_unwritable(self):
        with mock.patch.object(scheduler, "CRON_FILE", "/nonexistent/dir/thothnas"), \
                self.assertLogs("scheduler", "ERROR"):
            self.assertFalse(scheduler.sync_cron())


class SettingsJobs(CronFile):
    """Jobs set on a section's settings rather than kept in a table."""

    @staticmethod
    def all_on(test, **over):
        """Turn every settings-based job on; returns a function that turns them off again."""
        from modules import acme, configbackup, dedupe, samba, sysbackup, writecache
        unit = os.path.join(support.scratch("wc-"), "unit")
        open(unit, "w").close()
        values = {
            configbackup: {"enabled": "1", "folder": "/srv/backups", "passphrase": "x", "cron": "5 1 * * *"},
            samba: {"enabled": "1", "recycle_maxage": "30"},
            dedupe: {"cron": "0 2 * * 0", "paths": "/srv/data"},
            acme: {"enabled": "1", "domains": "nas.example.com", "cron": "0 3 * * *"},
            sysbackup: {"enabled": "1", "dest": "/srv/sys", "cron": "0 1 * * 0"},
            writecache: {"enabled": "1", "daily_time": "03:30", "flush_daily": "1", "flush_hourly": "1"},
        }
        for m, v in over.items():
            values[{"configbackup": configbackup, "samba": samba, "dedupe": dedupe, "acme": acme,
                    "sysbackup": sysbackup, "writecache": writecache}[m]].update(v)
        patches = [mock.patch.object(m, "_settings", return_value=v) for m, v in values.items()]
        patches += [mock.patch.object(dedupe, "_paths", side_effect=lambda s: s["paths"].split()),
                    mock.patch.object(acme, "is_installed", return_value=True),
                    mock.patch.object(writecache, "UNIT_FILE", unit)]
        for p in patches:
            p.start()

        def stop():
            for p in patches:
                p.stop()
        return stop

    def entries(self, **over):
        stop = self.all_on(self, **over)
        try:
            return self.jobs(self.sync())
        finally:
            stop()

    def test_on(self):
        jobs = {k: c for c, k, _ in self.entries()}
        self.assertEqual(jobs["config-backup"], "5 1 * * *")
        self.assertEqual(jobs["samba-recycle"], "30 4 * * *")
        self.assertEqual(jobs["dedupe"], "0 2 * * 0")
        self.assertEqual(jobs["acme"], "0 3 * * *")
        self.assertEqual(jobs["system-backup"], "0 1 * * 0")

    def test_off(self):
        cases = {
            "config-backup": {"configbackup": {"passphrase": ""}},
            "samba-recycle": {"samba": {"recycle_maxage": "0"}},
            "dedupe": {"dedupe": {"paths": ""}},
            "acme": {"acme": {"domains": ""}},
            "system-backup": {"sysbackup": {"dest": ""}},
        }
        for kind, over in cases.items():
            with self.subTest(kind):
                self.assertNotIn(kind, {k for _, k, _ in self.entries(**over)})
        for kind, module in (("config-backup", "configbackup"), ("dedupe", "dedupe"), ("acme", "acme"),
                             ("system-backup", "sysbackup")):
            with self.subTest(kind, cron="bad"):
                self.assertNotIn(kind, {k for _, k, _ in self.entries(**{module: {"cron": INJECTED}})})

    def test_write_cache_flushes(self):
        """The hourly flush skips the daily flush's hour: two at once would trip over the lock."""
        wc = [c for c, k, _ in self.entries() if k == "writecache"]
        self.assertEqual(wc[0], "30 3 * * *")
        hours = wc[1].split()[1].split(",")
        self.assertEqual(len(hours), 23)
        self.assertNotIn("3", hours)
        wc = [c for c, k, _ in self.entries(writecache={"flush_daily": "0"}) if k == "writecache"]
        self.assertEqual(len(wc), 1)
        self.assertEqual(len(wc[0].split()[1].split(",")), 24)
        self.assertEqual([k for _, k, _ in self.entries(writecache={"enabled": "0"}) if k == "writecache"], [])


class JobRunner(unittest.TestCase):
    def run_main(self, *argv):
        with mock.patch.object(jobrunner.sys, "argv", ["jobrunner.py", *argv]), \
                mock.patch.object(jobrunner, "_write"), mock.patch("builtins.print"):
            return jobrunner.main()

    def test_bad_arguments(self):
        for argv in ((), ("rsync",), ("rsync", "x"), ("rsync", "1", "2"), ("rsync", "-1")):
            with self.subTest(argv):
                self.assertEqual(self.run_main(*argv), 2)

    def test_unknown_kind(self):
        self.assertEqual(self.run_main("no-such-kind", "1"), 2)
        self.assertFalse(handled("no-such-kind"))

    def test_dispatch(self):
        """Each kind reaches its module's function with the job's id."""
        from modules import borgbackup, btrfs, rsync, zfs
        cases = [("rsync", rsync, "run_scheduled", (7,)), ("btrfs-scrub", btrfs, "run_scheduled", ("btrfs-scrub", 7)),
                 ("zfs-snapshot", zfs, "run_scheduled", ("zfs-snapshot", 7)),
                 ("borg-compact", borgbackup, "run_scheduled", ("borg-compact", 7)),
                 ("borg-serve-compact", borgbackup, "run_scheduled", ("borg-serve-compact", 7))]
        for kind, module, fn, args in cases:
            with self.subTest(kind), mock.patch.object(module, fn, return_value=3) as run:
                self.assertEqual(self.run_main(kind, "7"), 3)
                self.assertEqual(run.call_args.args[:len(args)], args)


if __name__ == "__main__":
    unittest.main()
