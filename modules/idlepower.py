#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""System › Power schedule, "When nobody uses it": turns the NAS off (or puts
it to sleep) after it has been quiet for a while. A thread in the server looks
once a minute. Anything in use starts the wait again: jobs, tasks, logins, a
RAID check, ThothNAS's own pages, traffic, a busy processor or disks, and
machines the user listed that answer a ping. What can't be told counts as in
use, so a doubt leaves the NAS on.

Traffic, processor and disks come from the dashboard's samples (metrics.py),
which are averages over a whole minute."""

import glob
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta

from flask import jsonify, request, session

import tasks
from auth import login_required
from db import get_db
from i18n import N_, gettext as _
from modules import notify, powersched, svc, terminal
from modules.powersched import ACTIONS, TIME_RE, powersched_bp

logger = logging.getLogger(__name__)

PREFIX = "idlepower_"
DEFAULTS = {"enabled": "0", "action": "poweroff", "minutes": "30", "from": "", "until": "", "on_time": "",
            "hosts": "", "net": "20", "cpu": "20", "disk": "5", "last_result": "", "last_run": ""}
MIN_MINUTES, MAX_MINUTES = 10, 720
MAX_HOSTS = 10
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$")
CHECK_EVERY = 60
SAMPLE_AGE = 180         # an older sample says nothing about now
SOON = 15 * 60           # not worth turning off for, when it turns on again this soon
# What keeps the NAS on, shown on the page
REASONS = {
    "task": N_("a task is running in ThothNAS"),
    "raid": N_("a RAID array is being checked or rebuilt"),
    "login": N_("someone is logged in over SSH or at the console"),
    "terminal": N_("a terminal is open in ThothNAS"),
    "web": N_("someone is using ThothNAS's pages"),
    "unknown": N_("not measured yet"),
    "net": N_("there is network traffic"),
    "cpu": N_("the processor is busy"),
    "disk": N_("the disks are busy"),
}
_started = False
_last_request = 0.0


def conf() -> dict:
    s = svc.settings(PREFIX, DEFAULTS)
    for k in ("minutes", "net", "cpu", "disk"):
        s[k] = int(s[k])
    s["enabled"] = s["enabled"] == "1"
    return s


def note_request():
    """before_request: opening a page or changing something counts as use, but
    not what an open page asks by itself, or it would keep the NAS on."""
    global _last_request
    if (session.get("username") and not request.path.startswith(("/socket.io", "/static/"))
            and (request.method not in ("GET", "HEAD") or "/api/" not in request.path)):
        _last_request = time.monotonic()


# --- What counts as in use ---

def _raid_work() -> bool:
    for path in glob.glob("/sys/block/md*/md/sync_action"):
        try:
            with open(path) as f:
                if f.read().strip() not in ("idle", "frozen"):
                    return True
        except OSError:
            pass
    return False


def _logged_in() -> bool:
    """Sessions of people, as logind has them. One at a terminal counts as idle
    after half an hour without a key; one whose program is gone is a leftover."""
    rc, out, _err = svc.capture(["loginctl", "list-sessions", "-j"], timeout=15)
    if rc:
        return False
    try:
        rows = json.loads(out or "[]")
    except ValueError:
        return False
    return any(str(r.get("class", "")).startswith("user") and not r.get("idle")
               and os.path.exists(f"/proc/{r.get('leader')}") for r in rows)


def _sample():
    with get_db() as conn:
        return conn.execute("SELECT * FROM metrics_samples WHERE ts > ? ORDER BY ts DESC LIMIT 1",
                            (int(time.time()) - SAMPLE_AGE,)).fetchone()


def _load(s) -> str:
    if not (s["net"] or s["cpu"] or s["disk"]):
        return ""
    r = _sample()
    if not r:
        return "unknown"
    if s["net"] and (r["net_rx"] or 0) + (r["net_tx"] or 0) >= s["net"] * 1024:
        return "net"
    if s["cpu"] and (r["cpu"] or 0) >= s["cpu"]:
        return "cpu"
    if s["disk"] and (r["disk_read"] or 0) + (r["disk_write"] or 0) >= s["disk"] * 1024 ** 2:
        return "disk"
    return ""


def _answers(host) -> bool:
    return svc.capture(["ping", "-c", "1", "-W", "2", "--", host], timeout=10)[0] == 0


def in_use(s, since) -> str:
    """What keeps the NAS on now: a key of REASONS, "host:<name>", or text of
    powersched.busy(). since: when it was last looked (monotonic)."""
    reason = powersched.busy()
    if reason:
        return reason
    if tasks.running():
        return "task"
    if _raid_work():
        return "raid"
    if _logged_in():
        return "login"
    if terminal.watched():
        return "terminal"
    if _last_request >= since:
        return "web"
    # The pings last: they wait for machines that are off
    return _load(s) or next((f"host:{h}" for h in s["hosts"].split() if _answers(h)), "")


def reason_text(reason) -> str:
    if reason.startswith("host:"):
        return _("%(host)s is on", host=reason[5:])
    return _(REASONS[reason]) if reason in REASONS else reason


def in_window(s, now) -> bool:
    if not (s["from"] and s["until"]):
        return True
    t = f"{now:%H:%M}"
    if s["from"] <= s["until"]:
        return s["from"] <= t < s["until"]
    return t >= s["from"] or t < s["until"]


# --- Turning off ---

def _finish(result, level, was):
    svc.save_settings(PREFIX, {"last_result": result, "last_run": f"{datetime.now():%Y-%m-%d %H:%M:%S}"})
    # A failure comes back after every quiet spell: say it once
    if result != was:
        notify.send("power", f"Turning off when idle: {result}", f"{result}.", level=level)


def turn_off(s, now=None) -> bool:
    """Set the wake alarm when one is wanted, then turn off or sleep."""
    now = now or datetime.now()
    log = lambda text: logger.info("idle: %s", text.strip())
    wake = powersched.next_wake({"on_time": s["on_time"], "on_days": "0123456"}, now)
    if wake and wake - now < timedelta(seconds=SOON):
        return False
    if wake:
        problem = powersched.arm(wake, log)
        if problem:
            _finish(problem, "error", s["last_result"])
            return False
    if powersched.power_action(s["action"], log):
        _finish(f"{ACTIONS[s['action']]} couldn't be started", "error", s["last_result"])
        return False
    _finish(f"{ACTIONS[s['action']]} at {now:%H:%M} after {s['minutes']} quiet minutes" +
            (f", on again {wake:%a %H:%M}" if wake else ""), "info", None)
    return True


class Watch:
    def __init__(self, wall=None, mono=None):
        self.wall = time.time() if wall is None else wall
        self.mono = time.monotonic() if mono is None else mono
        self.quiet_since = self.mono
        self.reason = ""
        self.on = False

    def check(self, wall=None, mono=None):
        wall = time.time() if wall is None else wall
        mono = time.monotonic() if mono is None else mono
        last = self.mono
        # Asleep meanwhile (only the wall clock went on): start over, or it
        # would go back to sleep as soon as it's woken
        slept = (wall - self.wall) - (mono - last) > CHECK_EVERY
        self.wall, self.mono = wall, mono
        s = conf()
        if slept or not s["enabled"] or not self.on:
            self.on, self.quiet_since, self.reason = s["enabled"], mono, ""
            return
        self.reason = in_use(s, last)
        if self.reason:
            self.quiet_since = mono
        elif mono - self.quiet_since >= s["minutes"] * 60 and in_window(s, datetime.fromtimestamp(wall)):
            self.quiet_since = mono
            turn_off(s, datetime.fromtimestamp(wall))

    def status(self) -> dict:
        return {"reason": reason_text(self.reason), "quiet": int((self.mono - self.quiet_since) // 60)}


_watch = None


def _run():
    while True:
        time.sleep(CHECK_EVERY)
        try:
            _watch.check()
        except Exception:
            # Not knowing counts as in use
            _watch.quiet_since = _watch.mono
            logger.exception("looking whether the NAS is in use failed")


def start():
    global _started, _watch
    if not _started:
        _started = True
        _watch = Watch()
        threading.Thread(target=_run, name="idlepower", daemon=True).start()


# --- Routes, on the Power schedule page ---

def _values(d) -> dict:
    v = {k: str(d.get(k) or "").strip() for k in ("from", "until", "on_time")}
    v["enabled"] = bool(d.get("enabled"))
    v["action"] = str(d.get("action") or "poweroff")
    if v["action"] not in ACTIONS:
        raise ValueError(_("choose turn off or sleep"))
    for k, low, high in (("minutes", MIN_MINUTES, MAX_MINUTES), ("net", 0, 1000000), ("cpu", 0, 100),
                         ("disk", 0, 100000)):
        try:
            v[k] = int(d.get(k, DEFAULTS[k]))
        except (TypeError, ValueError):
            v[k] = -1
        if not low <= v[k] <= high:
            raise ValueError(_("enter %(low)s to %(high)s quiet minutes", low=low, high=high) if k == "minutes"
                             else _("the limits are whole numbers; 0 leaves one out"))
    if any(v[k] and not TIME_RE.match(v[k]) for k in ("from", "until", "on_time")):
        raise ValueError(_("enter times as HH:MM, such as 22:00"))
    if bool(v["from"]) != bool(v["until"]) or (v["from"] and v["from"] == v["until"]):
        raise ValueError(_("enter both times, or leave both empty for the whole day"))
    hosts = list(dict.fromkeys(re.split(r"[\s,]+", str(d.get("hosts") or "").strip())))
    hosts = [h for h in hosts if h]
    bad = next((h for h in hosts if not HOST_RE.match(h)), None)
    if bad:
        raise ValueError(_("%(host)s is not a machine's name or address", host=bad[:80]))
    if len(hosts) > MAX_HOSTS:
        raise ValueError(_("list at most %(n)s machines", n=MAX_HOSTS))
    v["hosts"] = " ".join(hosts)
    if v["on_time"] and not powersched.rtc_info()["wakealarm"]:
        raise ValueError(_("this machine's clock has no wake alarm, so it can't turn itself on; leave "
                           "the time to turn on empty, or use sleep and wake it another way"))
    return v


@powersched_bp.route("/api/idle")
@login_required
def get_idle():
    s = conf()
    status = _watch.status() if _watch and _watch.on and s["enabled"] else None
    return jsonify({"settings": s, "status": status})


@powersched_bp.route("/api/idle", methods=["PUT"])
@login_required
def put_idle():
    d = request.get_json(silent=True)
    try:
        if not isinstance(d, dict):
            raise ValueError(_("Send a JSON object"))
        v = _values(d)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    svc.save_settings(PREFIX, v)
    return jsonify({"ok": True})
