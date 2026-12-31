#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Storage › Disks: every disk with its health, temperature and connection,
its SMART report and self-tests. The page's Power and Speed tabs belong to
modules/spindown.py and modules/diskbench.py, which stay features and role
sections of their own; their old addresses lead to the tabs."""

import json
import os
import re
import shutil
import stat
from concurrent.futures import ThreadPoolExecutor

from flask import Blueprint, jsonify, render_template, request, session

from auth import _forbidden, for_users, is_admin, login_required
from features import FEATURES, feature_status, is_installed, unavailable_reason
from i18n import gettext as _
from modules import hardware, roles, svc

disks_bp = Blueprint("disks", __name__)

# The page's tabs that are sections of their own: section -> tab
TABS = {"spindown": "tab-power", "diskbench": "tab-speed"}
# ATA attributes that count sectors the disk couldn't read or had to replace
BAD_SECTORS = (5, 197, 198)
SCSI_TEST_RUNNING = 0xf

# {serial or name: health}: a sleeping disk isn't woken to be asked, so the
# page shows what it said last
_last_health = {}


def _run(*args, timeout=30) -> dict:
    rc, out, err = svc.capture(args, timeout=timeout)
    return {"stdout": out.strip(), "stderr": err.strip(), "rc": rc}


# --- Health ---

def parse_health(data) -> dict:
    """What smartctl's JSON says about a disk: state "ok", "warn", "failed" or
    "" (it has no SMART), the bad sectors, and an NVMe drive's wear in percent."""
    passed = (data.get("smart_status") or {}).get("passed")
    bad = 0
    for a in (data.get("ata_smart_attributes") or {}).get("table") or []:
        if a.get("id") in BAD_SECTORS:
            # Some disks pack more into the raw value; its text starts with the count
            m = re.match(r"\d+", str((a.get("raw") or {}).get("string", "")))
            bad = max(bad, int(m.group()) if m else 0)
    bad = max(bad, data.get("scsi_grown_defect_list") or 0)
    wear = (data.get("nvme_smart_health_information_log") or {}).get("percentage_used")
    if passed is False:
        state = "failed"
    elif bad or (wear or 0) >= 90:
        state = "warn"
    else:
        state = "ok" if passed else ""
    return {"state": state, "bad_sectors": bad, "wear": wear}


def _health(disk) -> dict:
    key = disk["serial"] or disk["name"]
    r = _run("smartctl", "-n", "standby", "-H", "-A", "-j", f"/dev/{disk['name']}", timeout=15)
    try:
        data = json.loads(r["stdout"])
    except ValueError:
        data = {}
    messages = " ".join(m.get("string", "") for m in (data.get("smartctl") or {}).get("messages", []))
    if not data or re.search(r"STANDBY|SLEEP", messages):
        return _last_health.get(key) or {"state": "", "bad_sectors": 0, "wear": None}
    _last_health[key] = parse_health(data)
    return _last_health[key]


def overview() -> list:
    found = hardware.disks()
    if found and shutil.which("smartctl"):
        # A disk behind a slow USB bridge shouldn't hold up the others
        with ThreadPoolExecutor(8) as pool:
            for d, h in zip(found, pool.map(_health, found)):
                d["health"] = h
    return found


# --- SMART report ---

def _smart_info(device: str) -> dict:
    if not shutil.which("smartctl"):
        # Not a dependency: it comes with a feature (Ubuntu's minimal image has none)
        return {"error": "Reading SMART needs smartmontools, which comes with \"Disk health monitoring\". "
                         "It also warns you when a disk starts to fail.", "feature": "smart"}
    r = _run("smartctl", "-H", "-i", "-A", "-l", "selftest", device, timeout=15)
    # No "ok": smartctl's exit code is a set of flags, set for a device with no
    # SMART (flash chips, many USB bridges) too, and the text says it all.
    # Disk trouble is reported by smartd (Notifications), not by viewing it.
    return {"output": r["stdout"] + "\n" + r["stderr"], "selftest": _selftest_status(device)}


def _selftest_status(device: str) -> dict:
    """The self-test running now, if any, and how long a long one takes:
    smartctl's text puts these far apart, its JSON names them."""
    r = _run("smartctl", "-j", "-c", "-l", "selftest", device, timeout=15)
    try:
        data = json.loads(r["stdout"])
    except ValueError:
        return {}
    out = {}
    ata = (data.get("ata_smart_data") or {})
    status = (ata.get("self_test") or {}).get("status") or {}
    if status.get("remaining_percent") is not None:
        out["running"] = True
        out["remaining"] = status["remaining_percent"]
    minutes = ((ata.get("self_test") or {}).get("polling_minutes") or {}).get("extended")
    nvme = data.get("nvme_self_test_log") or {}
    if nvme.get("current_self_test_operation", {}).get("value"):
        out["running"] = True
        done = nvme.get("current_self_test_completion_percent")
        if done is not None:
            out["remaining"] = 100 - done
    scsi = data.get("scsi_self_test_0") or {}
    if (scsi.get("result") or {}).get("value") == SCSI_TEST_RUNNING:
        out["running"] = True
    if minutes:
        out["long_minutes"] = minutes
    last = _last_selftest(data)
    if last:
        out["last"] = last
    return out


def _last_selftest(data: dict) -> dict:
    """The newest entry of the disk's self-test log (ATA, NVMe or SCSI), which
    the text report puts at its very end."""
    ata = (((data.get("ata_smart_self_test_log") or {}).get("standard") or {}).get("table") or [])
    if ata:
        t = ata[0]
        return {"type": (t.get("type") or {}).get("string", ""), "result": (t.get("status") or {}).get("string", ""),
                "passed": (t.get("status") or {}).get("passed"), "hours": t.get("lifetime_hours")}
    nvme = (data.get("nvme_self_test_log") or {}).get("table") or []
    if nvme:
        t = nvme[0]
        res = t.get("self_test_result") or {}
        return {"type": (t.get("self_test_code") or {}).get("string", ""), "result": res.get("string", ""),
                "passed": res.get("value") == 0 if "value" in res else None, "hours": t.get("power_on_hours")}
    scsi = data.get("scsi_self_test_0") or {}
    if (scsi.get("result") or {}).get("value") == SCSI_TEST_RUNNING:
        # The active test occupies the first slot; show the previous result.
        scsi = data.get("scsi_self_test_1") or {}
    if scsi.get("code"):
        res = scsi.get("result") or {}
        return {"type": scsi["code"].get("string", ""), "result": res.get("string", ""),
                "passed": res.get("value") == 0 if "value" in res else None,
                "hours": (scsi.get("power_on_time") or {}).get("hours")}
    return {}


# --- Routes ---

def _levels() -> dict:
    """{section: what the person may do on its tab}, only those they may see."""
    if is_admin():
        return dict.fromkeys(("disks", *TABS), "manage")
    found = {s: roles.level(session["username"], s) for s in ("disks", *TABS)}
    return {s: lvl for s, lvl in found.items() if lvl}


def _missing(feature_id):
    """What the install card needs, or None when the feature is installed."""
    if is_installed(feature_id):
        return None
    feature = FEATURES[feature_id]
    return {"feature": feature, "status": feature_status(feature, refresh=True),
            "unavailable": unavailable_reason(feature)}


@disks_bp.route("/")
@login_required
def index():
    # A role on Disk power or Disk speed alone opens the page with only that tab
    levels = _levels()
    if not levels:
        return _forbidden()
    return render_template("disks/index.html", levels=levels,
                           missing={s: _missing(s) for s in TABS if s in levels})


for_users(index)


@disks_bp.route("/api/disks")
@login_required
def list_disks():
    return jsonify({"disks": overview(), "have_smartctl": bool(shutil.which("smartctl"))})


@disks_bp.route("/api/smart/<path:device>")
@login_required
def smart_info(device):
    if not device.startswith("/"):
        device = "/" + device
    if not smart_device(device):
        return jsonify({"error": _("choose a disk")}), 400
    return jsonify(_smart_info(device))


SMART_TESTS = {"short": "short", "long": "long", "stop": None}


@disks_bp.route("/api/smart/test", methods=["POST"])
@login_required
def smart_test():
    """Start a self-test by hand, besides smartd's schedule, or stop one. The
    disk runs it itself while staying in use; the result lands in its log."""
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        return jsonify({"error": _("Send a JSON object")}), 400
    device, kind = d.get("device"), d.get("kind")
    if not isinstance(kind, str) or kind not in SMART_TESTS:
        return jsonify({"error": _("choose a short or long test")}), 400
    if not smart_device(device):
        return jsonify({"error": _("choose a disk")}), 400
    if not shutil.which("smartctl"):
        return jsonify({"error": _("Install Disk health monitoring first")}), 400
    args = ["-X"] if kind == "stop" else ["-t", SMART_TESTS[kind]]
    r = _run("smartctl", *args, device, timeout=30)
    # Bits 0-2 of the exit code mean the command didn't reach the disk or it refused
    if r["rc"] & 7:
        return jsonify({"error": (r["stdout"] + "\n" + r["stderr"]).strip()
                        or _("The disk refused the test")}), 500
    return jsonify({"ok": True, "output": r["stdout"]})


def smart_device(path) -> bool:
    """Whether path is a disk smartctl may be pointed at: a block device in
    /dev, or an NVMe or SCSI generic controller (character devices), never
    any other file root can open (someone with a role can view this)."""
    if not isinstance(path, str) or not path:
        return False
    try:
        real = os.path.realpath(path)
        mode = os.stat(real).st_mode
    except (OSError, ValueError):
        return False
    if not real.startswith("/dev/"):
        return False
    return stat.S_ISBLK(mode) or (stat.S_ISCHR(mode) and bool(re.fullmatch(r"/dev/(nvme\d+|sg\d+)", real)))
