#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Storage › Disks › Power: when each hard disk goes to sleep, and its power,
noise and write-cache settings. bin/tn-spindown (thothnas-spindown.service)
gives the disks their settings and puts disks that ignore their own sleep
timer to sleep itself, without ever waking one. Settings are kept by the
disk's /dev/disk/by-id name, which stays the same whatever port it's on."""

import json
import os
import subprocess
import sys

from flask import Blueprint, jsonify, redirect, request, url_for

from auth import login_required
from db import get_db, get_row
from features import BIN_DIR, Feature, guard_blueprint, is_installed, register
from i18n import N_, gettext as _
from restore import register_apply
from modules import svc
from tasks import start_task, task_response

spindown_bp = Blueprint("spindown", __name__)

SERVICE = "thothnas-spindown"
UNIT = f"/etc/systemd/system/{SERVICE}.service"
CONFIG = "/etc/thothnas/spindown.json"
STATUS = "/run/thothnas-spindown/status.json"
BY_ID = "/dev/disk/by-id"

# The ATA standby timer values offered: 1-240 are 5-second steps, 241-251
# half hours (see standby_seconds in bin/tn-spindown)
STANDBY = [(0, N_("Never")), (60, N_("5 minutes")), (120, N_("10 minutes")), (180, N_("15 minutes")), (240, N_("20 minutes")),
           (241, N_("30 minutes")), (242, N_("1 hour")), (243, N_("1½ hours")), (244, N_("2 hours")), (246, N_("3 hours")),
           (248, N_("4 hours")), (250, N_("5 hours")), (251, N_("5½ hours"))]
APM = [(0, N_("Leave as the disk has it")), (1, N_("1 · least power, may sleep")), (64, N_("64 · low power, may sleep")),
       (127, N_("127 · balanced, may sleep")), (128, N_("128 · low power, never sleeps by itself")),
       (192, N_("192 · balanced, never sleeps by itself")), (254, N_("254 · fastest, most power")), (255, N_("Off"))]
AAM = [(0, N_("Leave as the disk has it")), (128, N_("Quiet (slower seeks)")), (254, N_("Fast (louder seeks)"))]
WCACHE = [("", N_("Leave as the disk has it")), ("on", N_("On")), ("off", N_("Off"))]

# Not hard disks, or drives that look after their own power (NVMe has APST)
SKIP = ("zram", "loop", "mmcblk", "nbd", "sr", "zd", "nvme", "md", "dm-", "ram", "rbd", "bcache")
# Which /dev/disk/by-id name to keep a disk by, best first
ID_PREFIXES = ("ata-", "scsi-SATA_", "usb-", "scsi-", "wwn-")


def _in_use() -> str:
    with get_db() as conn:
        n = conn.execute("SELECT COUNT(*) FROM spindown_disks").fetchone()[0]
    return f"{n} disk(s) have power settings; remove them in Storage › Disks › Power first" if n else ""


FEATURE = register(Feature(
    id="spindown", name=N_("Disk power"), section=N_("Storage"), icon="fa fa-moon",
    description=N_("Let hard disks sleep when they aren't used, and set their power and noise levels."),
    packages=["smartmontools"],
    install_recommends=False,
    lives_on=N_("Storage › Disks"),
    host_only=N_("the disks themselves"),
    in_use=_in_use,
))
guard_blueprint(spindown_bp, "spindown", api_only=True)


def _rows() -> list:
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM spindown_disks ORDER BY devicefile")]


def _by_id() -> dict:
    """Kernel name (sda) -> the /dev/disk/by-id path to keep it by."""
    best = {}
    try:
        names = os.listdir(BY_ID)
    except OSError:
        return {}
    for n in names:
        if "-part" in n:
            continue
        rank = next((i for i, p in enumerate(ID_PREFIXES) if n.startswith(p)), None)
        if rank is None:
            continue
        kname = os.path.basename(os.path.realpath(os.path.join(BY_ID, n)))
        if kname not in best or (rank, n) < best[kname][0]:
            best[kname] = ((rank, n), os.path.join(BY_ID, n))
    return {k: v[1] for k, v in best.items()}


def disks() -> list:
    """The hard disks and SSDs connected now that take these settings."""
    rc, out, _x = svc.capture(["lsblk", "-J", "-b", "-d", "-o", "NAME,PATH,TYPE,SIZE,MODEL,SERIAL,ROTA,TRAN"])
    try:
        found = json.loads(out).get("blockdevices", []) if rc == 0 else []
    except ValueError:
        found = []
    ids = _by_id()
    result = []
    for d in found:
        name = d.get("name") or ""
        if d.get("type") != "disk" or name.startswith(SKIP) or name not in ids:
            continue
        result.append({"name": name, "path": d.get("path") or f"/dev/{name}", "devicefile": ids[name],
                       "size": int(d.get("size") or 0), "model": (d.get("model") or "").strip(),
                       "serial": (d.get("serial") or "").strip(),
                       "rotational": str(d.get("rota")) in ("1", "True", "true"),
                       "usb": d.get("tran") == "usb"})
    return sorted(result, key=lambda d: d["name"])


def power_state(path) -> str:
    """"asleep" or "awake", asked without waking the disk; "" when it can't say."""
    rc, out, _x = svc.capture(["smartctl", "-n", "standby", "-i", path], timeout=20)
    if rc == 2 or "STANDBY" in out or "SLEEP" in out:
        return "asleep"
    if "ACTIVE" in out or "IDLE" in out:
        return "awake"
    return ""


def _daemon_status() -> dict:
    try:
        with open(STATUS) as f:
            return {d["devicefile"]: d for d in json.load(f).get("disks", [])}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def config_text(rows) -> str:
    keep = ("devicefile", "standby", "apm", "aam", "wcache")
    return json.dumps({"disks": [{k: r[k] for k in keep} for r in rows]}, indent=2) + "\n"


def unit_text() -> str:
    return f"""# Generated by ThothNAS - do not edit, changes will be overwritten
[Unit]
Description=ThothNAS disk power settings and spin-down
After=local-fs.target

[Service]
ExecStart={sys.executable} {os.path.join(BIN_DIR, "tn-spindown")} run
ExecReload=/bin/kill -HUP $MAINPID
RuntimeDirectory={SERVICE}
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
"""


def apply(write) -> int:
    """Write the settings and the unit; start, reload or stop the service.
    A reload gives only the disks whose settings changed their new ones."""
    rows = _rows() if is_installed("spindown") else []
    svc.write_file(CONFIG, config_text(rows), makedirs=True)
    unit_changed = svc.write_file(UNIT, unit_text())
    rc = 0
    if unit_changed:
        rc |= svc.systemctl("daemon-reload", write=write)
    if not rows:
        if svc.active(SERVICE) or os.path.exists(f"/etc/systemd/system/multi-user.target.wants/{SERVICE}.service"):
            write("No disk has power settings; stopping the spin-down service\n")
            rc |= svc.systemctl("disable", "--now", SERVICE, write=write)
        return rc
    if svc.active(SERVICE) and not unit_changed:
        write("Giving the changed disks their settings\n")
        return rc | svc.systemctl("reload", SERVICE, write=write)
    write("Starting the spin-down service; every disk gets its settings\n")
    rc |= svc.systemctl("enable", SERVICE, write=write)
    return rc | svc.systemctl("restart", SERVICE, write=write)


def _values(d) -> dict:
    def pick(key, choices, cast=int):
        try:
            v = cast(d.get(key) or choices[0][0])
        except (TypeError, ValueError):
            v = None
        if v not in [c[0] for c in choices]:
            raise ValueError(key_names[key])
        return v

    key_names = {"standby": _("choose a sleep time from the list"), "apm": _("choose a power level from the list"),
                 "aam": _("choose a noise level from the list"), "wcache": _("choose a write cache setting from the list")}
    return {"standby": pick("standby", STANDBY), "apm": pick("apm", APM), "aam": pick("aam", AAM),
            "wcache": pick("wcache", WCACHE, cast=str)}


# --- Routes ---

@spindown_bp.route("/")
@login_required
def index():
    """The page is a tab of Storage › Disks now; old links still work."""
    return redirect(url_for("disks.index") + "#tab-power")


@spindown_bp.route("/api/state")
@login_required
def state():
    rows = {r["devicefile"]: r for r in _rows()}
    live = _daemon_status()
    out, seen = [], set()
    for d in disks():
        seen.add(d["devicefile"])
        out.append({**d, "settings": rows.get(d["devicefile"]), "status": live.get(d["devicefile"]),
                    "power": power_state(d["path"]), "connected": True})
    # Disks with settings that aren't connected now: keep them listed, so their
    # settings can still be removed
    for devicefile, r in rows.items():
        if devicefile not in seen:
            out.append({"name": "", "path": "", "devicefile": devicefile, "model": os.path.basename(devicefile),
                        "size": 0, "rotational": True, "usb": False, "settings": r, "status": None,
                        "power": "", "connected": False})
    return jsonify({"disks": out, "active": svc.active(SERVICE),
                    "choices": {k: [(v, _(t)) for v, t in choices] for k, choices in
                                (("standby", STANDBY), ("apm", APM), ("aam", AAM), ("wcache", WCACHE))},
                    "log": svc.capture(["journalctl", "-u", SERVICE, "-n", "60", "--no-pager", "-o", "short-iso"],
                                       timeout=20)[1]})


@spindown_bp.route("/api/disks", methods=["PUT"])
@login_required
def save_disk():
    d = request.get_json(silent=True) or {}
    devicefile = str(d.get("devicefile") or "")
    known = {x["devicefile"] for x in disks()} | {r["devicefile"] for r in _rows()}
    if devicefile not in known:
        return jsonify({"error": _("that disk isn't connected; reload the page")}), 400
    try:
        v = _values(d)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        conn.execute("INSERT INTO spindown_disks (devicefile, standby, apm, aam, wcache) VALUES (?, ?, ?, ?, ?) "
                     "ON CONFLICT(devicefile) DO UPDATE SET standby = excluded.standby, apm = excluded.apm, "
                     "aam = excluded.aam, wcache = excluded.wcache",
                     (devicefile, v["standby"], v["apm"], v["aam"], v["wcache"]))
    return task_response(start_task("Disk power settings", lambda task: apply(task.write)))


@spindown_bp.route("/api/disks/<int:row_id>", methods=["DELETE"])
@login_required
def reset_disk(row_id):
    with get_db() as conn:
        conn.execute("DELETE FROM spindown_disks WHERE id = ?", (row_id,))
    return task_response(start_task("Disk power settings", lambda task: apply(task.write)))


@spindown_bp.route("/api/sleep", methods=["POST"])
@login_required
def sleep_now():
    devicefile = str((request.get_json(silent=True) or {}).get("devicefile") or "")
    match = next((x for x in disks() if x["devicefile"] == devicefile), None)
    if not match:
        return jsonify({"error": _("that disk isn't connected; reload the page")}), 400
    subprocess.run(["sync"], timeout=120)
    rc, out, err = svc.capture(["smartctl", "-n", "standby", "-s", "standby,now", match["path"]])
    if rc == 2:
        return jsonify({"ok": True, "message": _("The disk was already asleep")})
    if "STANDBY mode" not in out:
        lines = [l for l in (out + err).strip().splitlines() if l]
        return jsonify({"error": _("the disk didn't go to sleep: %(reason)s", reason=lines[-1] if lines else _("exit code %(rc)s", rc=rc))}), 500
    return jsonify({"ok": True, "message": _("The disk is asleep")})


register_apply("spindown", lambda write: apply(write), "storage", feature="spindown")
