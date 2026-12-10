#!/usr/bin/env python3
"""Temperatures: sensors read by a small script each (it prints one number,
divided by the sensor's divisor), sampled every minute by a thread in the
server into the database and kept for KEEP_DAYS, with charts and a dashboard
card. A thread rather than cron: a job every minute fills the system log with
a line per run and starts Python each time. While ThothNAS isn't running
nothing is sampled, and the charts show a gap.
"""

import glob
import logging
import os
import subprocess
import threading
import time

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db, insert_row, update_row
from modules import disktemp, roles
from i18n import N_, gettext as _, ngettext

logger = logging.getLogger(__name__)
tempmon_bp = Blueprint("tempmon", __name__)

KEEP_DAYS = 30
UNITS = ("C", "F", "RPM", "V", "mV", "%")
RANGES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
MAX_POINTS = 360
HWMON_DIR = "/sys/class/hwmon"
BIN_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
# hwmon chips that are a disk's own sensor: offered as that disk instead
DISK_CHIPS = ("drivetemp", "nvme")
THERMAL_DIR = "/sys/class/thermal"
STEP = 60

_started = False


def _read(script, divisor):
    """Run a sensor script; returns (value, error)."""
    try:
        r = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        return None, "timed out"
    out = (r.stdout.strip().split() or [""])[0]
    try:
        return round(float(out) / (float(divisor) or 1), 3), None
    except ValueError:
        return None, (r.stderr.strip() or f"printed {out!r}, not a number")[:200]


def sample():
    """One reading per sensor, and drop old readings once an hour."""
    now = int(time.time())
    with get_db() as conn:
        sensors = conn.execute("SELECT id, script, divisor FROM tempmon_sensors").fetchall()
        rows = []
        for s in sensors:
            value, _x = _read(s["script"], s["divisor"])
            if value is not None:
                rows.append((s["id"], now, value))
        conn.executemany("INSERT INTO tempmon_readings (sensor_id, ts, value) VALUES (?, ?, ?)", rows)
        if now % 3600 < 60:
            conn.execute("DELETE FROM tempmon_readings WHERE ts < ?", (now - KEEP_DAYS * 86400,))
    return 0


def _run():
    while True:
        time.sleep(STEP - time.time() % STEP)   # on the minute, so readings line up
        try:
            sample()
        except Exception as e:
            logger.warning(f"temperature sample failed: {e}")


def start_sampler():
    """Its own thread, so a slow sensor script doesn't hold up the dashboard metrics."""
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_run, name="tempmon", daemon=True).start()


def latest() -> list:
    """Each sensor with its most recent reading (for the dashboard too)."""
    with get_db() as conn:
        rows = conn.execute("""
            SELECT s.*, r.value, r.ts FROM tempmon_sensors s
            LEFT JOIN tempmon_readings r ON r.sensor_id = s.id
              AND r.ts = (SELECT MAX(ts) FROM tempmon_readings WHERE sensor_id = s.id)
            ORDER BY COALESCE(s.grp, ''), s.name""").fetchall()
    return [dict(r) for r in rows]


def _detect() -> list:
    """Sensors the kernel exposes: hwmon temperatures, fans and voltages, and thermal zones."""
    found = []
    for hw in sorted(glob.glob(os.path.join(HWMON_DIR, "hwmon*"))):
        try:
            with open(os.path.join(hw, "name")) as f:
                chip = f.read().strip()
        except OSError:
            chip = os.path.basename(hw)
        if chip in DISK_CHIPS:
            continue
        for path in sorted(glob.glob(os.path.join(hw, "*_input"))):
            kind = os.path.basename(path).split("_")[0]          # temp1, fan2, in0
            label_file = path.replace("_input", "_label")
            label = ""
            if os.path.exists(label_file):
                with open(label_file) as f:
                    label = f.read().strip()
            if kind.startswith("temp"):
                unit, divisor = "C", 1000
            elif kind.startswith("fan"):
                unit, divisor = "RPM", 1
            elif kind.startswith("in"):
                unit, divisor = "V", 1000
            else:
                continue
            value, err = _read(f"cat {path}", divisor)
            if err:
                continue
            found.append({"name": f"{chip} {label or kind}", "script": f"cat {path}", "divisor": divisor,
                          "unit": unit, "group": chip, "value": value})
    for zone in sorted(glob.glob(os.path.join(THERMAL_DIR, "thermal_zone*"))):
        try:
            with open(os.path.join(zone, "type")) as f:
                ztype = f.read().strip()
        except OSError:
            continue
        path = os.path.join(zone, "temp")
        value, err = _read(f"cat {path}", 1000)
        if not err:
            found.append({"name": f"{ztype} ({os.path.basename(zone)})", "script": f"cat {path}", "divisor": 1000,
                          "unit": "C", "group": "thermal", "value": value})
    return found + _detect_disks()


def _detect_disks() -> list:
    """Each disk that reports a temperature, read through tn-disktemp by its
    by-id name. A sleeping disk is offered too, with no reading."""
    found = []
    for sys_dev in sorted(glob.glob("/sys/block/*/device")):
        name = sys_dev.split("/")[3]
        if name.startswith(("sr", "loop", "zram", "nbd")):
            continue
        dev = disktemp.by_id(name)
        r = disktemp.read(dev)
        if r["temp"] is None and not r["asleep"]:
            continue
        try:
            with open(os.path.join(sys_dev, "model")) as f:
                model = f.read().strip()
        except OSError:
            model = ""
        found.append({"name": f"{model} ({name})" if model else f"Disk {name}",
                      "script": f"{os.path.join(BIN_DIR, 'tn-disktemp')} {dev}", "divisor": 1,
                      "unit": "C", "group": "Disks", "value": r["temp"], "asleep": r["asleep"]})
    return found


# --- Routes ---

@tempmon_bp.route("/")
@login_required
def index():
    return render_template("tempmon/index.html", units=UNITS)


@tempmon_bp.route("/api/sensors")
@login_required
def sensors():
    # A sensor's command can hold a password (curl to a device's API, say)
    return jsonify(roles.hide(latest(), "script"))


@tempmon_bp.route("/api/detect")
@login_required
def detect():
    with get_db() as conn:
        have = {r["script"] for r in conn.execute("SELECT script FROM tempmon_sensors")}
    return jsonify([d for d in _detect() if d["script"] not in have])


def _values(d) -> dict:
    v = {"name": str(d.get("name", "")).strip(), "script": str(d.get("script", "")).strip(),
         "unit": d.get("unit", "C"), "grp": str(d.get("group", "")).strip(),
         "widget": 1 if d.get("widget", True) else 0, "chart": 1 if d.get("chart", True) else 0}
    try:
        raw = d.get("divisor")
        v["divisor"] = 1.0 if raw in (None, "") else float(raw)
    except (TypeError, ValueError):
        raise ValueError(_("the divisor must be a number"))
    if not v["name"] or not v["script"]:
        raise ValueError(_("enter a name and the command that reads the sensor"))
    if v["unit"] not in UNITS:
        raise ValueError(_("unknown unit"))
    if v["divisor"] == 0:
        raise ValueError(_("the divisor can't be 0"))
    try:
        raw = d.get("alert_above")
        v["alert_above"] = None if raw in (None, "") else float(raw)
    except (TypeError, ValueError):
        raise ValueError(_("the notification limit must be a number"))
    return v


@tempmon_bp.route("/api/test", methods=["POST"])
@login_required
def test():
    d = request.get_json(silent=True) or {}
    value, err = _read(str(d.get("script", "")), d.get("divisor") or 1)
    return jsonify({"ok": err is None, "value": value, "error": err})


@tempmon_bp.route("/api/sensors", methods=["POST"])
@tempmon_bp.route("/api/sensors/<int:sensor_id>", methods=["PUT"])
@login_required
def save_sensor(sensor_id=None):
    items = request.get_json(silent=True)
    items = items if isinstance(items, list) else [items or {}]
    try:
        values = [_values(d) for d in items]
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        for v in values:
            if sensor_id:
                update_row(conn, "tempmon_sensors", sensor_id, v)
            else:
                insert_row(conn, "tempmon_sensors", v)
    return jsonify({"ok": True})


@tempmon_bp.route("/api/sensors/<int:sensor_id>", methods=["DELETE"])
@login_required
def delete_sensor(sensor_id):
    with get_db() as conn:
        conn.execute("DELETE FROM tempmon_sensors WHERE id = ?", (sensor_id,))
    return jsonify({"ok": True})


@tempmon_bp.route("/api/history")
@login_required
def history():
    """Readings for the chart, averaged into at most MAX_POINTS buckets per sensor."""
    span = RANGES.get(request.args.get("range", "24h"), 86400)
    now = int(time.time())
    bucket = max(60, span // MAX_POINTS)
    with get_db() as conn:
        rows = conn.execute("""
            SELECT sensor_id, (ts / ?) * ? AS t, AVG(value) AS v, MIN(value) AS lo, MAX(value) AS hi
            FROM tempmon_readings WHERE ts >= ? GROUP BY sensor_id, t ORDER BY sensor_id, t""",
                            (bucket, bucket, now - span)).fetchall()
    out = {}
    for r in rows:
        out.setdefault(str(r["sensor_id"]), []).append([r["t"], round(r["v"], 2), r["lo"], r["hi"]])
    return jsonify({"from": now - span, "to": now, "bucket": bucket, "series": out})
