#!/usr/bin/env python3
"""anacron tasks, shown as a tab on the Scripts page: commands that run every
N days (or monthly/yearly) and catch up after the machine was off.

ThothNAS owns only its marked block of /etc/anacrontab; Debian's own
cron.daily/weekly/monthly lines stay as they are.
"""

import os
import re

from flask import Blueprint, jsonify, request

from auth import login_required
from db import get_db, save_row
from features import BIN_DIR, Feature, register, requires_feature
from i18n import N_, gettext as _
from restore import register_apply
from tasks import run_command, start_task, task_response

anacron_bp = Blueprint("anacron", __name__)

ANACRONTAB = "/etc/anacrontab"
BEGIN = "# BEGIN ThothNAS tasks"
END = "# END ThothNAS tasks"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
PERIOD_RE = re.compile(r"^([1-9][0-9]{0,3}|@monthly|@yearly)$")

FEATURE = register(Feature(
    id="anacron", name="anacron", section=N_("System"), icon="fa fa-calendar-check",
    description=N_("Tasks that run every few days and catch up when the machine was switched off."),
    packages=["anacron"],
    install_recommends=False,
    lives_on=N_("Scripts › Anacron"),
))


def _tasks():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM anacron_tasks ORDER BY name")]


def write_anacrontab():
    try:
        with open(ANACRONTAB) as f:
            content = f.read()
    except OSError:
        content = "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
    content = re.sub(rf"\n?{re.escape(BEGIN)}.*?{re.escape(END)}\n?", "\n", content, flags=re.S).rstrip("\n") + "\n"
    lines = []
    for t in _tasks():
        if not t["enabled"]:
            continue
        cmd = t["command"]
        if t["email"]:
            subject = f"anacron - {t['name']}" + (f" :: {t['comment']}" if t["comment"] else "")
            cmd = f"( {cmd} ) 2>&1 | {BIN_DIR}/tn-notify --event job -E -s '{subject.replace(chr(39), '')}'"
        else:
            cmd = f"( {cmd} ) >/dev/null 2>&1"
        lines.append(f"{t['period']}\t{int(t['delay'])}\tthothnas.{t['name']}\t{cmd}")
    if lines:
        content += f"{BEGIN}\n" + "\n".join(lines) + f"\n{END}\n"
    with open(ANACRONTAB + ".tmp", "w") as f:
        f.write(content)
    os.replace(ANACRONTAB + ".tmp", ANACRONTAB)


@anacron_bp.route("/api/tasks")
@login_required
@requires_feature("anacron")
def list_tasks():
    return jsonify(_tasks())


def _values(d):
    v = {"name": str(d.get("name", "")).strip(), "period": str(d.get("period", "")).strip(),
         "command": str(d.get("command", "")).strip(), "comment": str(d.get("comment", "")).strip(),
         "email": 1 if d.get("email") else 0, "enabled": 1 if d.get("enabled", True) else 0}
    try:
        v["delay"] = int(d.get("delay") or 0)
    except (TypeError, ValueError):
        raise ValueError(_("the delay is a number of minutes"))
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: letters, numbers, dot, dash and underscore"))
    if not PERIOD_RE.match(v["period"]):
        raise ValueError(_("the period is a number of days, @monthly or @yearly"))
    if not v["command"] or re.search(r"[\r\n]", v["command"]) or re.search(r"[\r\n]", v["comment"]):
        raise ValueError(_("the command (and comment) must be one line"))
    if not 0 <= v["delay"] <= 1440:
        raise ValueError(_("the delay is 0 to 1440 minutes"))
    return v


@anacron_bp.route("/api/tasks", methods=["POST"])
@anacron_bp.route("/api/tasks/<int:task_id>", methods=["PUT"])
@login_required
@requires_feature("anacron")
def save_task(task_id=None):
    try:
        v = _values(request.get_json(silent=True) or {})
        if save_row("anacron_tasks", task_id or None, v) is None:
            return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        if "UNIQUE" in str(e):
            return jsonify({"error": _("that name is already used")}), 400
        raise
    write_anacrontab()
    return jsonify({"ok": True})


@anacron_bp.route("/api/tasks/<int:task_id>", methods=["DELETE"])
@login_required
@requires_feature("anacron")
def delete_task(task_id):
    with get_db() as conn:
        conn.execute("DELETE FROM anacron_tasks WHERE id = ?", (task_id,))
    write_anacrontab()
    return jsonify({"ok": True})


@anacron_bp.route("/api/tasks/<int:task_id>/run", methods=["POST"])
@login_required
@requires_feature("anacron")
def run_task(task_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM anacron_tasks WHERE id = ?", (task_id,)).fetchone()
    if not row:
        return jsonify({"error": _("no such task")}), 404
    return task_response(start_task(f"anacron: {row['name']}", lambda task: run_command(task, ["/bin/sh", "-c", row["command"]])))

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    write_anacrontab()
    return 0


register_apply("anacron", restore_apply, "services", feature='anacron')
