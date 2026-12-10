#!/usr/bin/env python3
"""iperf3: a network speed-test server other machines can test against, and
speed tests from here against other servers, run by hand or on a schedule.
Results are kept in LOG_FILE and the last one per test in the database."""

import json
import re
import subprocess
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required, operate
from db import get_db, save_row
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from restore import register_apply
from modules import notify, svc
from scheduler import sync_cron, valid_cron
from tasks import start_task, task_response

iperf3_bp = Blueprint("iperf3", __name__)

SERVICE = "iperf3"
LOG_FILE = "/var/log/thothnas-iperf3.log"
PREFIX = "iperf3_"
DEFAULTS = {"enabled": "0"}
HOST_RE = re.compile(r"^[A-Za-z0-9.:\[\]-]+$")


def _in_use() -> str:
    return _("the iperf3 server is running; turn it off first") if svc.active(SERVICE) else ""


FEATURE = register(Feature(
    id="iperf3", name="iperf3", section=N_("Network"), icon="fa fa-gauge-high",
    description=N_("Measure network speed: a test server for other machines, and tests from here to other servers."),
    packages=["iperf3"],
    daemons=[SERVICE],
    install_recommends=False,
    off_after_install=SERVICE,
    in_use=_in_use,
))
guard_blueprint(iperf3_bp, "iperf3")


def _jobs():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM iperf3_jobs ORDER BY server")]


def _summary(data) -> str:
    end = data.get("end", {})
    sent, recv = end.get("sum_sent", {}), end.get("sum_received", {})
    mbit = lambda d: f"{d.get('bits_per_second', 0) / 1e6:.0f} Mbit/s"
    out = f"sent {mbit(sent)}, received {mbit(recv)}"
    if sent.get("retransmits") is not None:
        out += f", {sent['retransmits']} retransmits"
    return out


def run_test(job, write) -> int:
    """One test; JSON output parsed into a summary for the log and database."""
    cmd = ["iperf3", "-c", job["server"], "-p", str(job["port"]), "-t", str(job["duration"]), "--json"]
    if job["reverse"]:
        cmd.append("-R")
    write(f"$ {' '.join(cmd)}\n")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=job["duration"] + 60)
    except subprocess.TimeoutExpired:
        write("The test timed out\n")
        return 1
    try:
        data = json.loads(r.stdout)
    except ValueError:
        data = {}
    result = data.get("error") or (_summary(data) if data else (r.stderr.strip() or "no result"))
    rc = 1 if (r.returncode or data.get("error")) else 0
    stamp = f"{datetime.now():%Y-%m-%d %H:%M:%S}"
    line = f"[{stamp}] {job['server']}:{job['port']}{' (reverse)' if job['reverse'] else ''} - {result}"
    write(line + "\n")
    try:
        with open(svc.private_log(LOG_FILE), "a") as f:
            f.write(line + "\n")
    except OSError:
        pass
    if job.get("id"):
        with get_db() as conn:
            conn.execute("UPDATE iperf3_jobs SET last_result = ?, last_run = ? WHERE id = ?", (result, stamp, job["id"]))
    if job.get("email") and job.get("id"):
        notify.send("job", f"iperf3 test to {job['server']}", line + "\n", level="error" if rc else "info")
    return rc


def run_scheduled(job_id, write) -> int:
    with get_db() as conn:
        row = conn.execute("SELECT * FROM iperf3_jobs WHERE id = ?", (job_id,)).fetchone()
    if not row:
        write(f"iperf3 test {job_id} not found\n")
        return 1
    return run_test(dict(row), write)


# --- Routes ---

@iperf3_bp.route("/")
@login_required
def index():
    return render_template("iperf3/index.html")


@iperf3_bp.route("/api/state")
@login_required
def state():
    r = svc.tail(LOG_FILE, 100)
    return jsonify({"settings": svc.settings(PREFIX, DEFAULTS), "active": svc.active(SERVICE), "jobs": _jobs(),
                    "log": r, "interfaces": svc.interfaces()})


@iperf3_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    enabled = svc.flag((request.get_json(silent=True) or {}).get("enabled"))
    svc.save_settings(PREFIX, {"enabled": enabled})
    return task_response(start_task("iperf3 server", lambda task: svc.apply(SERVICE, enabled, task.write)))


def _values(d):
    v = {"server": str(d.get("server", "")).strip(), "reverse": 1 if d.get("reverse") else 0,
         "cron": str(d.get("cron", "")).strip(), "enabled": 1 if d.get("enabled", True) else 0,
         "email": 1 if d.get("email") else 0, "comment": str(d.get("comment", "")).strip()}
    try:
        v["port"] = int(d.get("port") or 5201)
        v["duration"] = int(d.get("duration") or 10)
    except (TypeError, ValueError):
        raise ValueError(_("port and duration are numbers"))
    if not HOST_RE.match(v["server"]):
        raise ValueError(_("enter the server's host name or address"))
    if not 1 <= v["port"] <= 65535 or not 1 <= v["duration"] <= 300:
        raise ValueError(_("port 1 to 65535, duration 1 to 300 seconds"))
    if v["cron"] and not valid_cron(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression"))
    return v


@iperf3_bp.route("/api/jobs", methods=["POST"])
@iperf3_bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
@login_required
def save_job(job_id=None):
    try:
        v = _values(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("iperf3_jobs", job_id or None, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    sync_cron()
    return jsonify({"ok": True})


@iperf3_bp.route("/api/jobs/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM iperf3_jobs WHERE id = ?", (job_id,))
    sync_cron()
    return jsonify({"ok": True})


@iperf3_bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
@login_required
@operate
def run_job(job_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM iperf3_jobs WHERE id = ?", (job_id,)).fetchone()
    if not row:
        return jsonify({"error": _("no such test")}), 404
    return task_response(start_task(f"iperf3 to {row['server']}", lambda task: run_test(dict(row), task.write)))


@iperf3_bp.route("/api/test", methods=["POST"])
@login_required
def quick_test():
    """A one-off test that isn't saved."""
    try:
        v = _values(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return task_response(start_task(f"iperf3 to {v['server']}", lambda task: run_test(v, task.write)))

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return svc.apply(SERVICE, svc.settings(PREFIX, DEFAULTS)["enabled"] == "1", write)


register_apply("iperf3", restore_apply, "services", feature='iperf3')
