#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""iSCSI disks: use disks that another machine shares over iSCSI (another
NAS, a SAN) as if they were in this one. The iSCSI Targets page is the other
side, sharing this machine's disks.

open-iscsi keeps a record per target under /etc/iscsi/nodes; the database
holds the targets added here (with their CHAP login), so a configuration
restore makes the records again and logs in. A target set to connect at
start is logged in by open-iscsi.service at boot, before remote filesystems
are mounted; a filesystem on it needs _netdev in /etc/fstab, which the
Filesystems page adds by itself for disks it sees are on iSCSI.
"""

import glob
import os
import re
import subprocess

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db, update_row
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _, ngettext
from restore import register_apply
from modules import svc
from tasks import start_task, task_response

iscsi_bp = Blueprint("iscsi", __name__)

INITIATOR_FILE = "/etc/iscsi/initiatorname.iscsi"
IQN_RE = re.compile(r"^(iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(:[^\s,]+)?|eui\.[0-9A-Fa-f]{16}|naa\.[0-9A-Fa-f]{16,32})$")
HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})|\[[0-9A-Fa-f:.]+\])$")
CHAP_RE = re.compile(r"^[\x21-\x7e]{1,255}$")
TIMEOUT = 30


def _in_use() -> str:
    s = _sessions()
    return ngettext("connected to %(num)s target; disconnect first", "connected to %(num)s targets; disconnect first", len(s)) if s else ""


FEATURE = register(Feature(
    id="iscsi", name=N_("iSCSI Disks"), section=N_("Storage"), icon="fa fa-plug",
    description=N_("Use disks another machine shares over iSCSI as if they were in this one."),
    packages=["open-iscsi"],
    install_recommends=False,
    services=["iscsid.socket", "open-iscsi.service"],
    host_only=N_("the kernel's iSCSI support"),
    in_use=_in_use,
))
guard_blueprint(iscsi_bp, "iscsi")


def _adm(*args, timeout=TIMEOUT):
    try:
        r = subprocess.run(["iscsiadm", *args], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 1, f"iscsiadm took longer than {timeout} seconds (is the other machine reachable?)"
    except OSError as e:
        return 1, str(e)
    return r.returncode, (r.stdout + r.stderr).strip()


def portal(host, port) -> str:
    return f"{host}:{int(port)}"


def initiator_name() -> str:
    try:
        with open(INITIATOR_FILE) as f:
            for line in f:
                if line.startswith("InitiatorName="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def _sessions() -> list:
    """[{portal, iqn}] for each target logged in to now."""
    rc, out = _adm("-m", "session")
    if rc:
        return []      # "No active sessions" is an error to iscsiadm
    found = []
    for line in out.splitlines():
        m = re.match(r"^\S+:\s+\[\d+\]\s+(\S+?),\d+\s+(\S+)", line)
        if m:
            found.append({"portal": m.group(1), "iqn": m.group(2)})
    return found


def _disks(iqn) -> list:
    """[{lun, device, size, model}] for a logged-in target's disks."""
    out = []
    for link in sorted(glob.glob(f"/dev/disk/by-path/ip-*-iscsi-{glob.escape(iqn)}-lun-*")):
        if "-part" in link[link.rindex("-lun-"):]:
            continue
        dev = os.path.realpath(link)
        r = subprocess.run(["lsblk", "-dnbo", "SIZE,MODEL", dev], capture_output=True, text=True)
        size, _x, model = r.stdout.strip().partition(" ")
        out.append({"lun": link.rsplit("-lun-", 1)[1], "device": dev,
                    "size": int(size) if size.isdigit() else 0, "model": model.strip()})
    return out


def _targets() -> list:
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM iscsi_targets ORDER BY host, iqn")]
    live = _sessions()
    for t in rows:
        t["has_password"] = bool(t.pop("password"))
        t["connected"] = any(s["iqn"] == t["iqn"] for s in live)
        t["disks"] = _disks(t["iqn"]) if t["connected"] else []
    return rows


def _target(target_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM iscsi_targets WHERE id = ?", (target_id,)).fetchone()
    return dict(row) if row else None


def _node_args(t) -> list:
    return ["-m", "node", "-T", t["iqn"], "-p", portal(t["host"], t["port"])]


def _write_node(t, write) -> int:
    """Make (or update) open-iscsi's record for a target, with its login and
    whether it connects at start."""
    args = _node_args(t)
    rc, out = _adm(*args)
    if rc:
        rc, out = _adm(*args, "-o", "new")
        if rc:
            write(out + "\n")
            return rc
    updates = [("node.startup", "automatic" if t["autologin"] else "manual"),
               ("node.conn[0].startup", "automatic" if t["autologin"] else "manual")]
    if t["username"]:
        updates += [("node.session.auth.authmethod", "CHAP"), ("node.session.auth.username", t["username"]),
                    ("node.session.auth.password", t["password"] or "")]
    else:
        updates += [("node.session.auth.authmethod", "None")]
    for name, value in updates:
        rc, out = _adm(*args, "-o", "update", "-n", name, "-v", value)
        if rc:
            write(f"Setting {name}: {out}\n")
            return rc
    return 0


def connect(t, write) -> int:
    rc = _write_node(t, write)
    if rc:
        return rc
    if any(s["iqn"] == t["iqn"] for s in _sessions()):
        write(f"Already connected to {t['iqn']}\n")
        return 0
    write(f"Connecting to {t['iqn']} at {portal(t['host'], t['port'])}\n")
    rc, out = _adm(*_node_args(t), "--login", timeout=90)
    write(out + "\n")
    if rc:
        if "authorization failure" in out.lower():
            write("The target refused the login: check the CHAP user and password, and that the target lets this "
                  f"machine in ({initiator_name()}).\n")
        return rc
    # udev makes the /dev/disk/by-path links a moment after the login
    subprocess.run(["udevadm", "settle", "--timeout=10"], capture_output=True)
    for d in _disks(t["iqn"]):
        write(f"LUN {d['lun']}: {d['device']} {d['model']}\n")
    return 0


def disconnect(t, write) -> int:
    busy = [d["device"] for d in _disks(t["iqn"]) if _mounted_from(d["device"])]
    if busy:
        write(f"{', '.join(busy)} {'is' if len(busy) == 1 else 'are'} mounted; unmount first "
              "(Storage › Filesystems)\n")
        return 1
    rc, out = _adm(*_node_args(t), "--logout", timeout=60)
    write(out + "\n")
    return 0 if rc == 0 or "No matching sessions" in out else rc


def _mounted_from(dev) -> list:
    r = subprocess.run(["lsblk", "-nlo", "MOUNTPOINTS", dev], capture_output=True, text=True)
    return [m for m in r.stdout.split() if m]


# --- Routes ---

@iscsi_bp.route("/")
@login_required
def index():
    return render_template("iscsi/index.html")


@iscsi_bp.route("/api/state")
@login_required
def state():
    return jsonify({"initiator": initiator_name(), "targets": _targets(), "service": svc.active("iscsid")})


@iscsi_bp.route("/api/discover", methods=["POST"])
@login_required
def discover():
    """Ask a machine which targets it shares (SendTargets)."""
    d = request.get_json(silent=True) or {}
    host = str(d.get("host", "")).strip()
    try:
        port = int(d.get("port") or 3260)
    except (TypeError, ValueError):
        return jsonify({"error": _("the port is a number")}), 400
    if not HOST_RE.match(host) or not 1 <= port <= 65535:
        return jsonify({"error": _("enter the other machine's address or name, and port (usually 3260)")}), 400
    rc, out = _adm("-m", "discovery", "-t", "sendtargets", "-p", portal(host, port))
    if rc:
        return jsonify({"error": _("%(host)s didn't answer with its targets: %(reason)s", host=host, reason=out)}), 502
    found = []
    for line in out.splitlines():
        m = re.match(r"^(\S+),\d+\s+(\S+)$", line.strip())
        if m and m.group(2) not in [f["iqn"] for f in found]:
            found.append({"portal": m.group(1), "iqn": m.group(2)})
    return jsonify({"targets": found})


def _values(d, target_id=None) -> dict:
    v = {"host": str(d.get("host", "")).strip(), "iqn": str(d.get("iqn", "")).strip(),
         "username": str(d.get("username", "")).strip(), "comment": str(d.get("comment", "")).strip(),
         "autologin": 1 if svc.flag(d.get("autologin", True)) else 0}
    try:
        v["port"] = int(d.get("port") or 3260)
    except (TypeError, ValueError):
        raise ValueError(_("the port is a number"))
    if not HOST_RE.match(v["host"]) or not 1 <= v["port"] <= 65535:
        raise ValueError(_("enter the other machine's address or name, and port (usually 3260)"))
    if not IQN_RE.match(v["iqn"]):
        raise ValueError(_("the target's name looks like iqn.2003-01.org.example:disk1"))
    if v["username"] and not CHAP_RE.fullmatch(v["username"]):
        raise ValueError(_("the CHAP user name can't have spaces"))
    if "\n" in v["comment"]:
        raise ValueError(_("the comment is one line"))
    if "password" in d and (d.get("password") or not target_id):
        v["password"] = str(d.get("password") or "")
    if v.get("password") and not CHAP_RE.fullmatch(v["password"]):
        raise ValueError(_("the CHAP password can't have spaces"))
    if v["username"] and not v.get("password") and not target_id:
        raise ValueError(_("enter the CHAP password too"))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM iscsi_targets WHERE iqn = ? AND host = ? AND id != ?",
                        (v["iqn"], v["host"], target_id or 0)).fetchone():
            raise ValueError(_("that target is already on the list"))
    return v


@iscsi_bp.route("/api/targets", methods=["POST"])
@iscsi_bp.route("/api/targets/<int:target_id>", methods=["PUT"])
@login_required
def save_target(target_id=None):
    old = _target(target_id) if target_id else None
    if target_id and not old:
        return jsonify({"error": _("no such target")}), 404
    try:
        v = _values(request.get_json(silent=True) or {}, target_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if old and (old["iqn"], old["host"], old["port"]) != (v["iqn"], v["host"], v["port"]):
        if any(s["iqn"] == old["iqn"] for s in _sessions()):
            return jsonify({"error": _("disconnect before changing where the target is")}), 409
        _adm(*_node_args(old), "-o", "delete")
    with get_db() as conn:
        if target_id:
            update_row(conn, "iscsi_targets", target_id, v)
        else:
            target_id = conn.execute(f"INSERT INTO iscsi_targets ({', '.join(v)}) VALUES "
                                     f"({', '.join('?' for _x in v)})", list(v.values())).lastrowid
    t = _target(target_id)
    connect_now = svc.flag((request.get_json(silent=True) or {}).get("connect"))
    return task_response(start_task(f"iSCSI {t['iqn']}",
                                    lambda task: connect(t, task.write) if connect_now else _write_node(t, task.write)))


@iscsi_bp.route("/api/targets/<int:target_id>/<action>", methods=["POST"])
@login_required
def target_action(target_id, action):
    t = _target(target_id)
    if not t:
        return jsonify({"error": _("no such target")}), 404
    if action == "connect":
        return task_response(start_task(f"Connect {t['iqn']}", lambda task: connect(t, task.write)))
    if action == "disconnect":
        return task_response(start_task(f"Disconnect {t['iqn']}", lambda task: disconnect(t, task.write)))
    return jsonify({"error": _("unknown action")}), 400


@iscsi_bp.route("/api/targets/<int:target_id>", methods=["DELETE"])
@login_required
def delete_target(target_id):
    t = _target(target_id)
    if not t:
        return jsonify({"error": _("no such target")}), 404
    if any(s["iqn"] == t["iqn"] for s in _sessions()):
        return jsonify({"error": _("disconnect first")}), 409
    _adm(*_node_args(t), "-o", "delete")
    with get_db() as conn:
        conn.execute("DELETE FROM iscsi_targets WHERE id = ?", (target_id,))
    return jsonify({"ok": True})


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    """open-iscsi's records again, and connect the targets that connect at start."""
    rc = 0
    with get_db() as conn:
        targets = [dict(r) for r in conn.execute("SELECT * FROM iscsi_targets")]
    for t in targets:
        rc = (connect(t, write) if t["autologin"] else _write_node(t, write)) or rc
    return rc


# Storage, so filesystems on these disks are there when the mounts are restored
register_apply("iscsi", restore_apply, "storage", feature="iscsi")
