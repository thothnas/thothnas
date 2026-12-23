#!/usr/bin/env python3
"""Timeshift system snapshots, on a tab of the System Backup page: frequent,
quick rollback points for the system (rsync to another filesystem, or btrfs
snapshots when / is on btrfs), next to System Backup's full disk images.

ThothNAS writes /etc/timeshift/timeshift.json (keeping the fields timeshift
manages itself) and timeshift's own cron files, which timeshift otherwise
only writes after its first run.
"""

import json
import os
import re
import subprocess

from flask import Blueprint, jsonify, request

from auth import login_required
from db import get_settings, set_setting
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from restore import register_apply
from tasks import run_command, start_task, task_response

timeshift_bp = Blueprint("timeshift", __name__)

CONF = "/etc/timeshift/timeshift.json"
CRON_HOURLY = "/etc/cron.d/timeshift-hourly"
CRON_BOOT = "/etc/cron.d/timeshift-boot"
PREFIX = "timeshift_"
LEVELS = ("monthly", "weekly", "daily", "hourly", "boot")
DEFAULTS = {"device": "", "btrfs": "0", "btrfs_home": "0", "monthly": "0", "weekly": "0", "daily": "5",
            "hourly": "0", "boot": "0", "exclude": "/srv/**\n/home/**\n/root/**", "stop_emails": "1"}
FILESYSTEMS = ("ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "jfs")
NAME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")
LIST_RE = re.compile(r"^(\d+)\s+>\s+(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})\s+([OBHDWM](?:\s*[OBHDWM])*)(?:\s{2,}(.*))?$")
TAGS = {"O": "on demand", "B": "boot", "H": "hourly", "D": "daily", "W": "weekly", "M": "monthly"}


def _in_use() -> str:
    r = subprocess.run(["pgrep", "-x", "timeshift"], capture_output=True, text=True)
    return _("timeshift is running; wait for it to finish") if r.stdout.strip() else ""


FEATURE = register(Feature(
    id="timeshift", name="Timeshift", section=N_("Backup"), icon="fa fa-clock-rotate-left",
    host_only=N_("a system disk of its own; back up the container from the host instead"),
    description=N_("Frequent system snapshots to roll the system back after a bad update or change."),
    packages=["timeshift"],
    install_recommends=False,
    in_use=_in_use,
    lives_on=N_("System Backup › Snapshots"),
))
guard_blueprint(timeshift_bp, "timeshift")


def _settings() -> dict:
    s = dict(DEFAULTS)
    s.update({k: v for k, v in get_settings(PREFIX).items() if k in DEFAULTS and v is not None})
    return s


def _root():
    r = subprocess.run(["findmnt", "-n", "-o", "UUID,FSTYPE", "/"], capture_output=True, text=True)
    parts = r.stdout.split()
    return (parts + ["", ""])[:2]


def _devices():
    r = subprocess.run(["lsblk", "-J", "-o", "NAME,PATH,UUID,FSTYPE,LABEL,SIZE,MOUNTPOINT"], capture_output=True, text=True)
    out, seen = [], set()

    def walk(nodes):
        for n in nodes:
            if n.get("fstype") in FILESYSTEMS and n.get("uuid") and n["uuid"] not in seen:
                seen.add(n["uuid"])
                desc = " ".join(x for x in (n["path"], n.get("label") or "", n.get("size") or "",
                                            f"({n['fstype']})", n.get("mountpoint") or "") if x)
                out.append({"uuid": n["uuid"], "description": desc})
            walk(n.get("children") or [])
    try:
        walk(json.loads(r.stdout).get("blockdevices", []))
    except ValueError:
        pass
    return out


def write_config(s):
    try:
        with open(CONF) as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        cfg = {}
    root_uuid, root_fs = _root()
    btrfs = s["btrfs"] == "1" and root_fs == "btrfs"
    b = lambda v: "true" if v else "false"
    cfg.update({
        # btrfs snapshots always live on the root filesystem
        "backup_device_uuid": root_uuid if btrfs else s["device"],
        "parent_device_uuid": "", "do_first_run": "false", "btrfs_mode": b(btrfs),
        "include_btrfs_home_for_backup": b(btrfs and s["btrfs_home"] == "1"),
        "include_btrfs_home_for_restore": b(btrfs and s["btrfs_home"] == "1"),
        "stop_cron_emails": b(s["stop_emails"] == "1"), "date_format": "%Y-%m-%d %H:%M:%S",
        "exclude": [l.strip() for l in s["exclude"].splitlines() if l.strip()],
    })
    cfg.setdefault("exclude-apps", [])
    cfg.setdefault("snapshot_size", "0")
    cfg.setdefault("snapshot_count", "0")
    for lvl in LEVELS:
        cfg[f"schedule_{lvl}"] = b(int(s[lvl]) > 0)
        cfg[f"count_{lvl}"] = str(int(s[lvl]))
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    with open(CONF + ".tmp", "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(CONF + ".tmp", CONF)
    # The same cron entries timeshift writes for itself
    mail = "" if s["stop_emails"] != "1" else " > /dev/null 2>&1"
    _cron(CRON_HOURLY, any(int(s[l]) > 0 for l in LEVELS if l != "boot"),
          f"0 * * * * root timeshift --check --scripted{mail}")
    _cron(CRON_BOOT, int(s["boot"]) > 0, f"@reboot root sleep 10m && timeshift --create --scripted --tags B{mail}")


def _cron(path, wanted, line):
    if wanted:
        with open(path, "w") as f:
            f.write("SHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n" + line + "\n")
    elif os.path.exists(path):
        os.remove(path)


def _configured(s) -> bool:
    return bool(s["device"]) or (s["btrfs"] == "1" and _root()[1] == "btrfs")


# --- Routes ---

@timeshift_bp.route("/api/state")
@login_required
def state():
    s = _settings()
    snaps, error = [], ""
    if _configured(s) and os.path.exists(CONF):
        r = subprocess.run(["timeshift", "--list", "--scripted"], capture_output=True, text=True, timeout=120)
        for line in r.stdout.splitlines():
            m = LIST_RE.match(line.strip())
            if m:
                snaps.append({"name": m.group(2), "tags": [TAGS[t] for t in m.group(3).split()],
                              "comment": (m.group(4) or "").strip()})
        if r.returncode and not snaps and "No snapshots" not in r.stdout:
            error = (r.stderr or r.stdout).strip().splitlines()[-1:] or ["timeshift failed"]
            error = error[0]
    return jsonify({"settings": s, "devices": _devices(), "root_fs": _root()[1], "snapshots": snaps, "error": error,
                    "configured": _configured(s)})


@timeshift_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    v = {"device": str(d.get("device", "")).strip(), "btrfs": "1" if d.get("btrfs") else "0",
         "btrfs_home": "1" if d.get("btrfs_home") else "0", "stop_emails": "1" if d.get("stop_emails") else "0",
         "exclude": str(d.get("exclude", "")).replace("\r", "")}
    try:
        for lvl in LEVELS:
            v[lvl] = str(int(d.get(lvl) or 0))
            if not 0 <= int(v[lvl]) <= 100:
                raise ValueError
    except (TypeError, ValueError):
        return jsonify({"error": _("keep 0 to 100 snapshots of each kind")}), 400
    if v["btrfs"] == "1" and _root()[1] != "btrfs":
        return jsonify({"error": _("btrfs snapshots need the system on btrfs; use rsync to another drive")}), 400
    if v["btrfs"] == "0" and v["device"] not in {x["uuid"] for x in _devices()}:
        return jsonify({"error": _("choose the drive to keep snapshots on")}), 400
    if any(not l.strip().startswith(("/", "+", "-")) for l in v["exclude"].splitlines() if l.strip()):
        return jsonify({"error": _("exclusions are absolute paths or patterns, one per line")}), 400
    for k, val in v.items():
        set_setting(PREFIX + k, val)
    write_config({**_settings(), **v})
    return jsonify({"ok": True})


@timeshift_bp.route("/api/create", methods=["POST"])
@login_required
def create():
    comment = str((request.get_json(silent=True) or {}).get("comment", "")).strip() or "made in ThothNAS"
    if re.search(r"[\r\n]", comment):
        return jsonify({"error": _("the comment must be one line")}), 400
    return task_response(start_task("Timeshift snapshot", lambda task: run_command(
        task, ["timeshift", "--create", "--comments", comment, "--scripted"])))


@timeshift_bp.route("/api/snapshots/<name>/<action>", methods=["POST"])
@login_required
def snapshot_action(name, action):
    if not NAME_RE.match(name) or action not in ("delete", "restore"):
        return jsonify({"error": _("unknown snapshot or action")}), 400
    if action == "delete":
        cmd = ["timeshift", "--delete", "--snapshot", name, "--scripted"]
    else:
        # Restores system files over the running system; timeshift then reboots
        cmd = ["timeshift", "--restore", "--snapshot", name, "--yes", "--scripted"]
    return task_response(start_task(f"Timeshift {action} {name}", lambda task: run_command(task, cmd)))

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    write_config(_settings())
    return 0


register_apply("timeshift", restore_apply, "backup", feature='timeshift')
