#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Services & Logs: every systemd service with start/stop/restart, and the
system journal with filters and a follow mode. Following polls with the
cursor of the last entry shown, so it needs no socket connection."""

import json
import logging
import re
import subprocess
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_setting, set_setting
from i18n import gettext as _

logger = logging.getLogger(__name__)

services_bp = Blueprint("services", __name__)

# Not starting with -, which systemctl would read as an option
UNIT_RE = re.compile(r"^[A-Za-z0-9@_:][A-Za-z0-9@._:\\-]*\.service$")
CURSOR_RE = re.compile(r"^[A-Za-z0-9=;_-]{1,512}$")
ACTIONS = ("start", "stop", "restart")
SELF = "thothnas.service"
# Stopping these would cut off the way in (the web UI, SSH, the network)
# or leave the system unable to run anything; they can only be restarted.
NO_STOP = {SELF, "ssh.service", "sshd.service", "networking.service", "NetworkManager.service",
           "systemd-networkd.service", "systemd-resolved.service", "systemd-journald.service",
           "systemd-logind.service", "dbus.service", "dbus-broker.service", "polkit.service"}
# Restarting the message bus takes down logind and others with it
NO_RESTART = {"dbus.service", "dbus-broker.service"}
SINCE = {"10m": "10 min ago", "1h": "1 hour ago", "24h": "24 hours ago", "7d": "7 days ago"}
MAX_LINES = 5000
FIELDS = "MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_PID,_SYSTEMD_UNIT"
# The services the dashboard shows, space-separated; unset means the
# automatic list (auto_units)
DASHBOARD_KEY = "dashboard_services"
MAX_DASHBOARD = 50


def _systemctl_json(*args):
    r = subprocess.run(["systemctl", *args, "--output=json", "--no-pager"], capture_output=True, text=True)
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []


def _guard(unit, action):
    if action == "stop" and unit in NO_STOP:
        return _("%(unit)s can't be stopped from here: it's needed to reach or run this system. Restart it instead.",
                 unit=unit)
    if action == "restart" and unit in NO_RESTART:
        return _("%(unit)s can't be restarted from here; restarting it takes many other services down with it.",
                 unit=unit)
    return ""


def _unit_name(u) -> str:
    return u if "." in u else u + ".service"


def auto_units() -> list:
    """What ThothNAS runs here: the services of installed features and of
    the network services they offer."""
    from features import FEATURES, is_installed
    from modules import svc
    units = []
    for f in FEATURES.values():
        if not (f.services or f.daemons) or not is_installed(f.id):
            continue
        try:
            units += f.daemons() if callable(f.daemons) else f.daemons
        except Exception as e:
            # One broken feature shouldn't empty the card
            logger.warning("Couldn't list the services of %s: %s", f.id, e)
        units += [u for u in f.services if not u.endswith((".socket", ".path", ".timer"))]
    for listener in svc.LISTENERS.values():
        if not listener["feature"] or is_installed(listener["feature"]):
            units += listener["units"]
    return list(dict.fromkeys(_unit_name(u) for u in units if UNIT_RE.fullmatch(_unit_name(u))))


def chosen_units():
    """The services picked for the dashboard, or None for the automatic list."""
    value = get_setting(DASHBOARD_KEY)
    if not value:
        return None
    return [u for u in value.split() if UNIT_RE.fullmatch(u)]


def _states(units, props="Id,LoadState,ActiveState,SubState,UnitFileState,TriggeredBy") -> list:
    """systemctl show for many units in one call, in their order."""
    if not units:
        return []
    r = subprocess.run(["systemctl", "show", "--no-pager", "-p", props, "--", *units],
                       capture_output=True, text=True, timeout=30)
    out = []
    for block in r.stdout.strip().split("\n\n"):
        out.append(dict(line.split("=", 1) for line in block.splitlines() if "=" in line))
    # Not one block per unit would mean the output can't be matched up
    return out if len(out) == len(units) else [{} for _x in units]


def dashboard_services() -> list:
    chosen = chosen_units()
    units = auto_units() if chosen is None else chosen
    states = _states(units)
    # A service started by its socket (libvirtd, say) is stopped until it's
    # needed, which is fine as long as the socket is listening
    triggers = sorted({t for st in states if st.get("ActiveState") == "inactive"
                       for t in st.get("TriggeredBy", "").split()})
    listening = {t for t, st in zip(triggers, _states(triggers, "ActiveState")) if st.get("ActiveState") == "active"}
    out, seen = [], set()
    for unit, st in zip(units, states):
        if st.get("LoadState") != "loaded":
            continue
        name = st.get("Id") or unit
        active = st.get("ActiveState", "inactive")
        # Automatically, a service turned off (stopped and not started at
        # boot) is left out; one picked by hand is always shown
        if chosen is None and active == "inactive" and not st.get("UnitFileState", "").startswith("enabled"):
            continue
        if name in seen:
            continue
        seen.add(name)
        if active == "inactive" and listening & set(st.get("TriggeredBy", "").split()):
            active = "on-demand"
        out.append({"name": name.removesuffix(".service"), "unit": name, "state": active,
                    "sub": st.get("SubState", ""), "active": active in ("active", "on-demand")})
    return out


@services_bp.route("/api/dashboard")
@login_required
def get_dashboard():
    chosen = chosen_units()
    if chosen is None:
        # What the card shows now, so pinning one more starts from that
        chosen = [s["unit"] for s in dashboard_services()]
        return jsonify({"auto": True, "units": chosen})
    return jsonify({"auto": False, "units": chosen})


@services_bp.route("/api/dashboard", methods=["PUT"])
@login_required
def set_dashboard():
    """units: the services to show, or null to go back to the automatic list."""
    units = (request.get_json(silent=True) or {}).get("units")
    if units is None:
        set_setting(DASHBOARD_KEY, None)
        return jsonify({"ok": True})
    if not isinstance(units, list) or not all(isinstance(u, str) and UNIT_RE.fullmatch(u) for u in units):
        return jsonify({"error": _("units must be a list of service names")}), 400
    if len(units) > MAX_DASHBOARD:
        return jsonify({"error": _("the dashboard can show up to %(max)s services", max=MAX_DASHBOARD)}), 400
    # An empty list is a choice too (show none), so it isn't stored as empty
    set_setting(DASHBOARD_KEY, " ".join(dict.fromkeys(units)) or "-")
    return jsonify({"ok": True})


@services_bp.route("/")
@login_required
def index():
    return render_template("services/index.html")


@services_bp.route("/api/services")
@login_required
def list_services():
    """Loaded services merged with installed unit files, so services that
    are disabled and not running are listed too. Templates (foo@.service)
    only show through their running instances."""
    units = {u["unit"]: u for u in _systemctl_json("list-units", "--type=service", "--all")}
    files = {f["unit_file"]: f["state"] for f in _systemctl_json("list-unit-files", "--type=service")}
    out = []
    for name in sorted(set(units) | {f for f in files if not f.endswith("@.service")}):
        u = units.get(name, {})
        if u.get("load") == "not-found" and name not in files:
            continue
        out.append({
            "name": name,
            "description": u.get("description", ""),
            "active": u.get("active", "inactive"),
            "sub": u.get("sub", "dead"),
            # Instances take their template's state
            "startup": files.get(name) or files.get(re.sub(r"@.*\.service$", "@.service", name), ""),
            "no_stop": name in NO_STOP,
            "no_restart": name in NO_RESTART,
        })
    return jsonify(out)


@services_bp.route("/api/services/<unit>/<action>", methods=["POST"])
@login_required
def service_action(unit, action):
    if not UNIT_RE.fullmatch(unit):
        return jsonify({"error": _("invalid service name")}), 400
    if action not in ACTIONS:
        return jsonify({"error": _("unknown action")}), 404
    err = _guard(unit, action)
    if err:
        return jsonify({"error": err}), 400
    if unit == SELF:
        # Restarting ThothNAS ends this request's process, so the restart is
        # only queued and the reply goes out first
        subprocess.run(["systemctl", "--no-block", action, unit], capture_output=True, text=True)
        return jsonify({"ok": True, "self": True})
    r = subprocess.run(["systemctl", action, unit], capture_output=True, text=True, timeout=120)
    if r.returncode:
        j = subprocess.run(["journalctl", "--no-pager", "-n", "15", "-u", unit], capture_output=True, text=True)
        return jsonify({"error": (r.stderr.strip() or _("%(action)s failed", action=action)) + "\n\n" + j.stdout.strip()}), 500
    return jsonify({"ok": True})


def _message(entry) -> str:
    msg = entry.get("MESSAGE", "")
    # Binary or non-UTF-8 messages come as a list of byte values
    if isinstance(msg, list):
        msg = bytes(b for b in msg if isinstance(b, int) and 0 <= b < 256).decode("utf-8", "replace")
    return msg or ""


@services_bp.route("/api/logs")
@login_required
def logs():
    """Journal entries, oldest first. With `after` (the cursor of the last
    entry the page has), only newer ones."""
    a = request.args
    cmd = ["journalctl", "--no-pager", "-q", "-o", "json", f"--output-fields={FIELDS}"]
    unit = a.get("unit", "").strip()
    if unit == "kernel":
        cmd.append("-k")
    elif unit:
        if not UNIT_RE.fullmatch(unit if unit.endswith(".service") else unit + ".service"):
            return jsonify({"error": _("invalid service name")}), 400
        cmd += ["-u", unit]
    prio = a.get("priority", "")
    if prio:
        if prio not in "01234567" or len(prio) != 1:
            return jsonify({"error": _("invalid priority")}), 400
        cmd += ["-p", prio]
    grep = a.get("grep", "").strip()
    if grep:
        if len(grep) > 200:
            return jsonify({"error": _("search text is too long")}), 400
        # Plain text, not a pattern: journalctl -g takes PCRE
        cmd += ["-g", re.escape(grep), "--case-sensitive=false"]
    after = a.get("after", "")
    if after:
        if not CURSOR_RE.fullmatch(after):
            return jsonify({"error": _("invalid cursor")}), 400
        cmd.append(f"--after-cursor={after}")
    else:
        since = a.get("since", "")
        if since == "boot":
            cmd.append("-b")
        elif since in SINCE:
            cmd.append(f"--since={SINCE[since]}")
        elif since:
            return jsonify({"error": _("invalid time range")}), 400
        lines = a.get("lines", 500, type=int)
        cmd += ["-n", str(max(1, min(lines or 500, MAX_LINES)))]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return jsonify({"error": _("reading the journal took too long; narrow the filters")}), 504
    # A search that matches nothing exits 1 without a message; that's just
    # an empty result
    if r.returncode and r.stderr.strip():
        return jsonify({"error": r.stderr.strip()}), 500
    entries, cursor = [], after or None
    for line in r.stdout.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        cursor = e.get("__CURSOR", cursor)
        try:
            ts = datetime.fromtimestamp(int(e["__REALTIME_TIMESTAMP"]) / 1e6).isoformat(sep=" ", timespec="seconds")
        except (KeyError, ValueError):
            ts = ""
        entries.append({
            "time": ts,
            "priority": int(e.get("PRIORITY", 6)) if str(e.get("PRIORITY", "6")).isdigit() else 6,
            "source": e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or e.get("_SYSTEMD_UNIT") or "",
            "pid": e.get("_PID", ""),
            "message": _message(e),
        })
    return jsonify({"entries": entries, "cursor": cursor})
