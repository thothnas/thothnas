#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""System › Power schedule: turns the NAS off (or puts it to sleep) at set
times, and on again with the wake alarm of its hardware clock (rtcwake).
Turning off runs from cron (jobrunner.py power <id>); the alarm is set just
before, for the next "on" time. Not every board's clock can switch it on
from off, so the page offers a short test.

Before turning off it waits, up to the schedule's limit, while the NAS is
busy: a ThothNAS job holding its lock, a backup or sync program, or a package
install. Still busy then, it skips that night rather than cut a job off.

Turning off when nobody uses the NAS is modules/idlepower.py, on the same page."""

import fcntl
import glob
import os
import re
import subprocess
import time
from datetime import datetime, timedelta

import psutil
from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db, get_row, save_row
from modules import notify, svc
from i18n import N_, gettext as _, ngettext
from scheduler import sync_cron
from tasks import start_task, task_response

powersched_bp = Blueprint("powersched", __name__)

ACTIONS = {"poweroff": N_("Turn off"), "suspend": N_("Sleep (suspend)")}
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
DAYS_RE = re.compile(r"^[0-6]{1,7}$")
RTC = "/sys/class/rtc/rtc0"
# Where ThothNAS jobs keep their locks (svc.JobLock)
LOCK_DIRS = ("/run/lock", "/run")
# Programs that mean a backup, sync or install is running
BUSY_PROGRAMS = {"borg": "a Borg backup", "restic": "a restic backup", "rsync": "rsync", "rclone": "rclone",
                 "snapraid": "SnapRAID", "rsnapshot": "rsnapshot", "apt": "a package install",
                 "apt-get": "a package install", "dpkg": "a package install", "unattended-upgr": "an automatic update",
                 "dietpi-update": "a DietPi update",
                 "timeshift": "Timeshift", "zfs": "a ZFS send", "btrfs": "a btrfs send or scrub"}
BUSY_CHECK = 60          # seconds between checks while waiting


def rtc_info() -> dict:
    """What the hardware clock offers: a wake alarm (wakealarm in sysfs)."""
    name = ""
    try:
        with open(os.path.join(RTC, "name")) as f:
            name = f.read().strip()
    except OSError:
        pass
    return {"present": os.path.isdir(RTC), "name": name, "wakealarm": os.path.exists(os.path.join(RTC, "wakealarm"))}


def cron_dow(dt) -> str:
    """cron's day of the week (0 = Sunday) of a datetime."""
    return str((dt.weekday() + 1) % 7)


def next_wake(row, now=None):
    """The next "on" time after now (at least 2 minutes away), or None."""
    if not row["on_time"]:
        return None
    now = now or datetime.now()
    h, m = map(int, row["on_time"].split(":"))
    for k in range(8):
        cand = (now + timedelta(days=k)).replace(hour=h, minute=m, second=0, microsecond=0)
        if cand > now + timedelta(minutes=2) and cron_dow(cand) in row["on_days"]:
            return cand
    return None


def cron_line(row) -> str:
    h, m = row["off_time"].split(":")
    days = sorted(set(row["off_days"]))
    return f"{int(m)} {int(h)} * * {'*' if len(days) == 7 else ','.join(days)}"


def cron_jobs():
    """[(cron, id)] of the enabled schedules, for scheduler.sync_cron()."""
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM power_schedules WHERE enabled = 1")]
    return [(cron_line(r), r["id"]) for r in rows if TIME_RE.match(r["off_time"] or "") and DAYS_RE.match(r["off_days"] or "")]


def _locked(path) -> bool:
    try:
        with open(path) as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(f, fcntl.LOCK_UN)
    except OSError:
        pass
    return False


def busy(lock_dirs=LOCK_DIRS, procs=None) -> str:
    """What keeps the NAS busy now, or ""."""
    for path in sorted(p for d in lock_dirs for p in glob.glob(os.path.join(d, "thothnas-*.lock"))):
        if _locked(path):
            return f"a ThothNAS job is running ({os.path.basename(path)[9:-5]})"
    me = os.getpid()
    for p in procs if procs is not None else psutil.process_iter(["pid", "name", "cmdline"]):
        info = p.info if hasattr(p, "info") else p
        if info["pid"] == me:
            continue
        cmd = info.get("cmdline") or []
        if any(c.endswith("jobrunner.py") for c in cmd[:2]) and "power" not in cmd:
            return f"a scheduled job is running ({' '.join(cmd[2:3])})"
        # unattended-upgrade-shutdown waits all the time for the system to stop
        # (its name is cut to the same 15 characters as an update run's)
        if info.get("name") == "unattended-upgr" and any("unattended-upgrade-shutdown" in a for a in cmd):
            continue
        if info.get("name") in BUSY_PROGRAMS:
            return f"{BUSY_PROGRAMS[info['name']]} is running"
    return ""


def set_alarm(when, write) -> bool:
    """Set the clock's wake alarm (rtcwake reads /etc/adjtime for UTC or local)."""
    rc, out, err = svc.capture(["rtcwake", "-m", "no", "-t", str(int(when.timestamp()))])
    write((out + err).strip() + "\n")
    return rc == 0


def arm(when, write) -> str:
    """Set the wake alarm, or say why the NAS has to stay on."""
    if not rtc_info()["wakealarm"]:
        return "This machine's clock has no wake alarm, so it couldn't turn on again; it stays on"
    if not set_alarm(when, write):
        return "The wake alarm couldn't be set, so it stays on"
    write(f"Wake alarm set for {when:%a %Y-%m-%d %H:%M}\n")
    return ""


def _record(row_id, result):
    if row_id:
        svc.record_result("power_schedules", row_id, result)


def power_action(action, write) -> int:
    """Hand over to systemd a few seconds later, so the caller can finish."""
    rc, out, err = svc.capture(["systemd-run", "--on-active=5", "--unit", f"thothnas-power-{int(time.time())}",
                                "systemctl", action])
    if rc:
        write(f"systemctl {action} couldn't be started: {(out + err).strip()}\n")
    return rc


def run_schedule(row, write, sleep=time.sleep, now=None) -> int:
    """Wait while busy, set the wake alarm, turn off or sleep."""
    label = f"Power schedule ({ACTIONS[row['action']].lower()} at {row['off_time']})"
    waited = 0
    reason = busy()
    while reason and waited < row["wait_busy"] * 60:
        if waited == 0:
            write(f"Waiting: {reason}\n")
        sleep(BUSY_CHECK)
        waited += BUSY_CHECK
        reason = busy()
    if reason:
        msg = f"Skipped: still busy after {row['wait_busy']} minutes ({reason})"
        write(msg + "\n")
        _record(row["id"], msg)
        notify.send("power", f"{label} skipped", f"{msg}. The NAS stays on.", level="warning")
        return 0
    wake = next_wake(row, now)
    if wake:
        msg = arm(wake, write)
        if msg:
            write(msg + "\n")
            _record(row["id"], msg)
            notify.send("power", f"{label} failed", msg, level="error")
            return 1
    done = f"{ACTIONS[row['action']]} at {datetime.now():%H:%M}" + (f", on again {wake:%a %H:%M}" if wake else "")
    _record(row["id"], done)
    notify.send("power", f"{label}: {done}", "The power schedule turned the NAS " +
                ("off" if row["action"] == "poweroff" else "to sleep") + (f" after waiting {waited // 60} minutes "
                "for it to be free" if waited else "") + ".", level="info")
    return power_action(row["action"], write)


def run_scheduled(row_id, write) -> int:
    row = get_row("power_schedules", row_id)
    if not row or not row["enabled"]:
        write(f"power schedule {row_id} not found or turned off\n")
        return 0
    return run_schedule(row, write)


def _values(d) -> dict:
    v = {"action": str(d.get("action") or "poweroff"), "off_time": str(d.get("off_time") or "").strip(),
         "off_days": "".join(sorted(set(str(d.get("off_days") or "")))),
         "on_time": str(d.get("on_time") or "").strip(),
         "on_days": "".join(sorted(set(str(d.get("on_days") or "")))),
         "enabled": 1 if d.get("enabled", True) else 0, "comment": str(d.get("comment") or "").strip()}
    try:
        v["wait_busy"] = int(d.get("wait_busy", 60))
    except (TypeError, ValueError):
        raise ValueError(_("the waiting time is a number of minutes"))
    if v["action"] not in ACTIONS:
        raise ValueError(_("choose turn off or sleep"))
    if not TIME_RE.match(v["off_time"]):
        raise ValueError(_("enter the time to turn off as HH:MM, such as 23:30"))
    if not DAYS_RE.match(v["off_days"]):
        raise ValueError(_("choose the days to turn off on"))
    if v["on_time"]:
        if not TIME_RE.match(v["on_time"]):
            raise ValueError(_("enter the time to turn on as HH:MM, such as 07:00"))
        if not DAYS_RE.match(v["on_days"]):
            raise ValueError(_("choose the days to turn on on"))
    else:
        v["on_days"] = ""
    if not 0 <= v["wait_busy"] <= 480:
        raise ValueError(_("wait at most 480 minutes for a busy NAS"))
    if "\n" in v["comment"]:
        raise ValueError(_("the comment is one line"))
    return v


# --- Routes ---

@powersched_bp.route("/")
@login_required
def index():
    return render_template("powersched/index.html")


@powersched_bp.route("/api/state")
@login_required
def state():
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM power_schedules ORDER BY off_time")]
    for r in rows:
        w = next_wake(r) if r["enabled"] else None
        r["next_wake"] = f"{w:%a %Y-%m-%d %H:%M}" if w else ""
    return jsonify({"schedules": rows, "rtc": rtc_info(), "actions": {k: _(v) for k, v in ACTIONS.items()}, "busy": busy()})


@powersched_bp.route("/api/schedules", methods=["POST"])
@powersched_bp.route("/api/schedules/<int:row_id>", methods=["PUT"])
@login_required
def save_schedule(row_id=None):
    try:
        v = _values(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if v["on_time"] and not rtc_info()["wakealarm"]:
        return jsonify({"error": _("this machine's clock has no wake alarm, so it can't turn itself on; leave "
                                   "the time to turn on empty, or use sleep and wake it another way")}), 400
    if save_row("power_schedules", row_id, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    sync_cron()
    return jsonify({"ok": True})


@powersched_bp.route("/api/schedules/<int:row_id>", methods=["DELETE"])
@login_required
def delete_schedule(row_id):
    with get_db() as conn:
        conn.execute("DELETE FROM power_schedules WHERE id = ?", (row_id,))
    sync_cron()
    return jsonify({"ok": True})


@powersched_bp.route("/api/test", methods=["POST"])
@login_required
def test():
    """Off (or asleep) now and on again in a few minutes: whether this board's
    clock can really switch it on is only known by trying."""
    d = request.get_json(silent=True) or {}
    action = d.get("action")
    try:
        minutes = int(d.get("minutes") or 5)
    except (TypeError, ValueError):
        minutes = 0
    if action not in ACTIONS or not 3 <= minutes <= 60:
        return jsonify({"error": _("choose turn off or sleep, and 3 to 60 minutes")}), 400
    if not rtc_info()["wakealarm"]:
        return jsonify({"error": _("this machine's clock has no wake alarm")}), 400

    def run(task):
        wake = datetime.now() + timedelta(minutes=minutes)
        if not set_alarm(wake, task.write):
            task.write("The wake alarm couldn't be set; nothing else was done\n")
            return 1
        task.write(f"Wake alarm set for {wake:%H:%M}. {ACTIONS[action]} in 5 seconds...\n")
        return power_action(action, task.write)
    return task_response(start_task("Power schedule test", run))
