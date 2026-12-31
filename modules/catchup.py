#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Runs scheduled jobs that were missed while the NAS was off or asleep, for
the jobs that ask for it ("Run later if missed", their catchup column). cron
only runs what is due while it's running.

jobrunner.py notes when each of these jobs was last started (job_catchup). A
thread in the server looks once a minute for a scheduled time since then that
passed without a start, and hands the missed jobs to a unit of their own
(jobrunner.py catchup 1), one after another, so a restart of ThothNAS doesn't
end them. A job missed several times runs once."""

import logging
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta

from db import get_db
from modules import svc
from scheduler import APP_DIR, JOB_LOG, valid_cron

logger = logging.getLogger(__name__)

# jobrunner.py's kind -> the table with the job's enabled, cron and catchup
TABLES = {"rsync": "rsync_jobs", "borg-archive": "borg_archives", "restic-job": "restic_jobs",
          "cloudsync": "cloudsync_jobs", "script-job": "script_jobs"}
UNIT = "thothnas-catchup"
CHECK_EVERY = 60
GRACE = 300              # cron gets this long to start a job itself
SETTLE = 180             # after a start or a resume, for disks and the network
RETRY = 3600             # when the unit couldn't be started
_started = False

# --- Cron schedules ---

KEYWORDS = {"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0",
            "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *"}
MONTHS = {n: i for i, n in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
DAYS = {n: i for i, n in enumerate("sun mon tue wed thu fri sat".split())}
FIELDS = ((0, 59, {}), (0, 23, {}), (1, 31, {}), (1, 12, MONTHS), (0, 7, DAYS))
PART_RE = re.compile(r"(\*|(\w+)(?:-(\w+))?)(?:/(\d+))?")


def _field(text, low, high, names) -> set:
    def number(s):
        n = names[s.lower()] if s.lower() in names else int(s)
        if not low <= n <= high:
            raise ValueError(s)
        return n

    out = set()
    for part in text.split(","):
        m = PART_RE.fullmatch(part)
        if not m or (m[4] and (int(m[4]) == 0 or (m[2] and not m[3]))):
            raise ValueError(part)
        first = low if m[1] == "*" else number(m[2])
        last = high if m[1] == "*" else number(m[3]) if m[3] else first
        if last < first:
            raise ValueError(part)
        out.update(range(first, last + 1, int(m[4] or 1)))
    return out


def last_due(cron, after, until):
    """The latest time the cron expression is due in (after, until], or None
    (also for @reboot, and for a schedule cron wouldn't take)."""
    cron = (cron or "").strip()
    if not valid_cron(cron) or cron == "@reboot":
        return None
    parts = KEYWORDS.get(cron, cron).split()
    try:
        minutes, hours, dom, months, dow = (_field(p, *f) for p, f in zip(parts, FIELDS))
    except ValueError:
        return None
    if 7 in dow:
        dow.add(0)
    # As cron does: with both days given, either one will do
    either = not parts[2].startswith("*") and not parts[4].startswith("*")
    day = until.replace(hour=0, minute=0, second=0, microsecond=0)
    while day + timedelta(days=1) > after:
        in_dom, in_dow = day.day in dom, (day.weekday() + 1) % 7 in dow
        if day.month in months and ((in_dom or in_dow) if either else (in_dom and in_dow)):
            for h in sorted(hours, reverse=True):
                for m in sorted(minutes, reverse=True):
                    t = day.replace(hour=h, minute=m)
                    if t <= after:
                        return None
                    if t <= until:
                        return t
        day -= timedelta(days=1)
    return None


# --- What was missed ---

def _wanted() -> dict:
    """{(kind, id): schedule} of the enabled jobs that catch up."""
    out = {}
    with get_db() as conn:
        for kind, table in TABLES.items():
            for r in conn.execute(f"SELECT id, cron FROM {table} WHERE enabled = 1 AND catchup = 1 "
                                  "AND COALESCE(cron, '') != ''"):
                out[(kind, r["id"])] = r["cron"]
    return out


def sync(now=None):
    """Start watching jobs that were just set to catch up, or got another
    schedule, from now on, so nothing from before counts as missed."""
    now = int(now or time.time())
    wanted = _wanted()
    with get_db() as conn:
        have = {(r["kind"], r["job_id"]): r["schedule"] for r in conn.execute("SELECT * FROM job_catchup")}
        for key in have.keys() - wanted.keys():
            conn.execute("DELETE FROM job_catchup WHERE kind = ? AND job_id = ?", key)
        for key, schedule in wanted.items():
            if have.get(key) != schedule:
                conn.execute("INSERT OR REPLACE INTO job_catchup (kind, job_id, schedule, started) VALUES (?, ?, ?, ?)",
                             (*key, schedule, now))


def note_start(kind, job_id, now=None):
    """jobrunner.py is starting this job: what was due until now is done."""
    with get_db() as conn:
        conn.execute("UPDATE job_catchup SET started = ? WHERE kind = ? AND job_id = ?",
                     (int(now or time.time()), kind, job_id))


def missed(now=None) -> list:
    """[(kind, id, when it was due)], the longest overdue first."""
    # Compared as local time, which is what cron goes by, so a change to or
    # from summer time doesn't make a job that ran look missed
    until = datetime.fromtimestamp((now or time.time()) - GRACE)
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM job_catchup").fetchall()
    out = []
    for r in rows:
        after = datetime.fromtimestamp(r["started"])
        # Borg's jobs can have several schedules, separated by ";"
        due = [t for c in r["schedule"].split(";") if (t := last_due(c, after, until))]
        if due:
            out.append((r["kind"], r["job_id"], max(due)))
    return sorted(out, key=lambda j: j[2])


# --- Running them ---

def run_missed(write, run=subprocess.run) -> int:
    """jobrunner.py catchup: each missed job once, one after another. Each
    reports its own failure, as when cron runs it."""
    done = set()
    while True:
        # Looked up again each time: cron may have run one meanwhile, or
        # someone changed or deleted it
        sync()
        job = next((j for j in missed() if j[:2] not in done), None)
        if not job:
            return 0
        kind, job_id, due = job
        done.add((kind, job_id))
        write(f"Missed at {due:%Y-%m-%d %H:%M}, running now: {kind} {job_id}\n")
        # Here too, so a job that can't even start isn't tried every minute
        note_start(kind, job_id)
        run([sys.executable, os.path.join(APP_DIR, "jobrunner.py"), kind, str(job_id)])


def _start_unit() -> bool:
    log = svc.private_log(JOB_LOG)
    # HOME as cron sets it: borg, restic and ssh keep their files there
    rc, out, err = svc.capture(["systemd-run", "--quiet", "--collect", f"--unit={UNIT}",
                                "--description=ThothNAS jobs missed while the NAS was off",
                                f"--property=StandardOutput=append:{log}", f"--property=StandardError=append:{log}",
                                "--setenv=HOME=/root", "--setenv=LOGNAME=root", "--setenv=SHELL=/bin/sh",
                                sys.executable, os.path.join(APP_DIR, "jobrunner.py"), "catchup", "1"])
    if rc:
        logger.warning("couldn't start the missed jobs: %s", (out + err).strip())
    return rc == 0


class Watch:
    """When to look: not until the NAS has settled after a start or a resume,
    which shows as the wall clock getting ahead of the monotonic one (that
    stands still while asleep)."""

    def __init__(self, wall=None, mono=None, uptime=None):
        self.wall = time.time() if wall is None else wall
        self.mono = time.monotonic() if mono is None else mono
        up = time.clock_gettime(time.CLOCK_BOOTTIME) if uptime is None else uptime
        self.hold = self.mono + max(0, SETTLE - up)

    def check(self, wall=None, mono=None):
        wall = time.time() if wall is None else wall
        mono = time.monotonic() if mono is None else mono
        if (wall - self.wall) - (mono - self.mono) > CHECK_EVERY:
            self.hold = max(self.hold, mono + SETTLE)
        self.wall, self.mono = wall, mono
        if mono < self.hold:
            return
        sync(wall)
        if missed(wall) and not svc.active(UNIT) and not _start_unit():
            self.hold = mono + RETRY


def _run():
    watch = Watch()
    while True:
        time.sleep(CHECK_EVERY)
        try:
            watch.check()
        except Exception:
            logger.exception("looking for missed jobs failed")


def start():
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_run, name="catchup", daemon=True).start()
