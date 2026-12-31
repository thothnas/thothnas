#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""LVM: pool disks into volume groups and carve them into logical volumes
that can be resized, renamed and snapshotted. New volumes show up on the
Filesystems page to be formatted."""

import json
import os
import re
import subprocess

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from modules import blockdev
from tasks import start_task, task_response

lvm_bp = Blueprint("lvm", __name__)

NAME_RE = re.compile(r"^[A-Za-z0-9+_.][A-Za-z0-9+_.-]{0,62}$")
SIZE_RE = re.compile(r"^\d+(\.\d+)?[MGT]$", re.I)
PCT_RE = re.compile(r"^([1-9][0-9]?|100)%FREE$", re.I)
# Children of lvm processes inherit Flask's sockets; without this every
# command warns about each one
ENV = {**os.environ, "LVM_SUPPRESS_FD_WARNINGS": "1", "LC_ALL": "C"}


def _run(*cmd, timeout=120, write=None):
    r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout, env=ENV,
                       stdin=subprocess.DEVNULL)
    if write:
        write(f"$ {' '.join(cmd)}\n{r.stdout}{r.stderr}")
    return r


def _report(cmd, kind, fields) -> list:
    r = _run(cmd, "--reportformat", "json", "--units", "b", "--nosuffix", "-o", ",".join(fields))
    try:
        return json.loads(r.stdout)["report"][0][kind]
    except (ValueError, KeyError, IndexError):
        return []


def _vgs() -> list:
    return _report("vgs", "vg", ["vg_name", "vg_size", "vg_free", "pv_count", "lv_count", "vg_attr"])


def _in_use() -> str:
    names = [v["vg_name"] for v in _vgs()] if os.path.exists("/usr/sbin/vgs") else []
    return _("volume groups exist (%(names)s); without LVM they won't start at boot", names=', '.join(names)) if names else ""


FEATURE = register(Feature(
    id="lvm", name="LVM", section=N_("Storage"), icon="fa fa-layer-group",
    host_only=N_("the disks themselves, which belong to the host"),
    description=N_("Pool disks into volume groups and split them into volumes you can grow, shrink and snapshot."),
    packages=["lvm2"],
    install_recommends=False,
    in_use=_in_use,
))
guard_blueprint(lvm_bp, "lvm")


def _fs(path):
    r = _run("lsblk", "-n", "-o", "FSTYPE,MOUNTPOINT", path)
    parts = (r.stdout.splitlines() or [""])[0].split(None, 1)
    return (parts[0] if parts else ""), (parts[1].strip() if len(parts) > 1 else "")


def _state() -> dict:
    pvs = _report("pvs", "pv", ["pv_name", "vg_name", "pv_size", "pv_free", "pv_used", "pv_attr"])
    lvs = _report("lvs", "lv", ["lv_name", "vg_name", "lv_size", "lv_attr", "lv_path", "origin",
                                "data_percent"])
    for lv in lvs:
        lv["fstype"], lv["mountpoint"] = _fs(lv["lv_path"]) if lv.get("lv_path") else ("", "")
        attr = lv.get("lv_attr", "")
        lv["active"] = len(attr) > 4 and attr[4] == "a"
        lv["open"] = len(attr) > 5 and attr[5] == "o"
        lv["snapshot"] = attr[:1] in ("s", "S")
    return {"pvs": pvs, "vgs": _vgs(), "lvs": lvs,
            "candidates": blockdev.free_devices(tuple(t for t in blockdev.USABLE_TYPES if t != "lvm"))}


def _vg(name):
    return next((v for v in _vgs() if v["vg_name"] == name), None)


def _lv(vg, name):
    return next((l for l in _state()["lvs"] if l["vg_name"] == vg and l["lv_name"] == name), None)


def _size_args(size):
    """lvcreate/lvresize arguments for "20G" or "50%FREE"."""
    size = str(size or "").strip().replace(" ", "")
    if SIZE_RE.match(size):
        return ["-L", size.upper()]
    if PCT_RE.match(size):
        return ["-l", size.upper()]
    raise ValueError(_("size: a number with M, G or T (such as 20G), or a share of the free space (such as 100%FREE)"))


def _name(d, key="name"):
    name = str(d.get(key, "")).strip()
    if not NAME_RE.match(name) or name in (".", "..") or name.startswith(("snapshot", "pvmove")):
        raise ValueError(_("name: letters, numbers, dots, dashes, underscores and plus signs"))
    return name


def _devices(d):
    devs = d.get("devices") or []
    free = {c["device"] for c in _state()["candidates"]}
    if not isinstance(devs, list) or not devs or any(x not in free for x in devs):
        raise ValueError(_("choose unused disks or partitions"))
    return devs


def _result(r, ok_status=200):
    if r.returncode:
        return jsonify({"error": (r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip()
                        else "the command failed"}), 400
    return jsonify({"ok": True}), ok_status


# --- Routes ---

@lvm_bp.route("/")
@login_required
def index():
    return render_template("lvm/index.html")


@lvm_bp.route("/api/state")
@login_required
def state():
    return jsonify(_state())


# Volume groups

@lvm_bp.route("/api/vgs", methods=["POST"])
@login_required
def create_vg():
    d = request.get_json(silent=True) or {}
    try:
        name, devs = _name(d), _devices(d)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if _vg(name):
        return jsonify({"error": _("there is already a volume group named %(name)s", name=name)}), 400
    for dev in devs:
        _run("wipefs", "-a", dev)
    return _result(_run("vgcreate", "-y", name, *devs))


@lvm_bp.route("/api/vgs/<vg>", methods=["PUT"])
@login_required
def rename_vg(vg):
    if not _vg(vg):
        return jsonify({"error": _("no such volume group")}), 404
    try:
        name = _name(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if any(l["vg_name"] == vg and l["open"] for l in _state()["lvs"]):
        return jsonify({"error": _("unmount its volumes first")}), 409
    return _result(_run("vgrename", vg, name))


@lvm_bp.route("/api/vgs/<vg>/extend", methods=["POST"])
@login_required
def extend_vg(vg):
    if not _vg(vg):
        return jsonify({"error": _("no such volume group")}), 404
    try:
        devs = _devices(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    for dev in devs:
        _run("wipefs", "-a", dev)
    return _result(_run("vgextend", "-y", vg, *devs))


@lvm_bp.route("/api/vgs/<vg>/reduce", methods=["POST"])
@login_required
def reduce_vg(vg):
    """Take a disk out of the group, moving its data to the others first."""
    if not _vg(vg):
        return jsonify({"error": _("no such volume group")}), 404
    dev = str((request.get_json(silent=True) or {}).get("device", ""))
    pv = next((p for p in _state()["pvs"] if p["pv_name"] == dev and p["vg_name"] == vg), None)
    if not pv:
        return jsonify({"error": _("that disk is not in the volume group")}), 400
    if int(_vg(vg)["pv_count"]) < 2:
        return jsonify({"error": _("this is the group's only disk; delete the group instead")}), 400

    def job(task):
        if int(pv["pv_used"] or 0):
            task.write("Moving data off the disk, this can take a long time...\n")
            r = _run("pvmove", "-i", "10", dev, timeout=7 * 86400, write=task.write)
            if r.returncode:
                return r.returncode
        r = _run("vgreduce", vg, dev, write=task.write)
        if r.returncode == 0:
            _run("pvremove", "-y", dev, write=task.write)
        return r.returncode
    return task_response(start_task(f"Remove {dev} from {vg}", job))


@lvm_bp.route("/api/vgs/<vg>", methods=["DELETE"])
@login_required
def delete_vg(vg):
    """Only an empty group; its disks are freed again."""
    group = _vg(vg)
    if not group:
        return jsonify({"error": _("no such volume group")}), 404
    if int(group["lv_count"]):
        return jsonify({"error": _("delete its volumes first")}), 409
    devs = [p["pv_name"] for p in _state()["pvs"] if p["vg_name"] == vg]
    r = _run("vgremove", "-y", vg)
    if r.returncode == 0:
        for dev in devs:
            _run("pvremove", "-y", dev)
    return _result(r)


# Logical volumes

@lvm_bp.route("/api/lvs", methods=["POST"])
@login_required
def create_lv():
    d = request.get_json(silent=True) or {}
    vg = str(d.get("vg", ""))
    if not _vg(vg):
        return jsonify({"error": _("choose a volume group")}), 400
    try:
        name, size = _name(d), _size_args(d.get("size"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if _lv(vg, name):
        return jsonify({"error": _("%(group)s already has a volume named %(name)s", group=vg, name=name)}), 400
    return _result(_run("lvcreate", "-y", "--wipesignatures", "y", "-n", name, *size, vg))


@lvm_bp.route("/api/lvs/<vg>/<lv>", methods=["PUT"])
@login_required
def rename_lv(vg, lv):
    vol = _lv(vg, lv)
    if not vol:
        return jsonify({"error": _("no such volume")}), 404
    try:
        name = _name(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if vol["open"]:
        return jsonify({"error": _("unmount the volume first")}), 409
    return _result(_run("lvrename", vg, lv, name))


@lvm_bp.route("/api/lvs/<vg>/<lv>/resize", methods=["POST"])
@login_required
def resize_lv(vg, lv):
    """Grow or shrink a volume and the filesystem on it."""
    vol = _lv(vg, lv)
    if not vol:
        return jsonify({"error": _("no such volume")}), 404
    size = str((request.get_json(silent=True) or {}).get("size", "")).strip().replace(" ", "")
    try:
        args = _size_args(size)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if args[0] == "-l":
        # A share of the free space is added to the volume, not its new size
        args = ["-l", "+" + args[1]]
    if vol["snapshot"]:
        return jsonify({"error": _("snapshots can't be resized here")}), 400
    if args[0] == "-L":
        units = {"M": 2 ** 20, "G": 2 ** 30, "T": 2 ** 40}
        # lvresize -r shrinks ext2/3/4 with the volume; anything else (XFS, a
        # VM's disk, a LUKS container, data with no filesystem) would lose its end
        if float(size[:-1]) * units[size[-1].upper()] < int(vol["lv_size"]) \
                and vol["fstype"] not in ("ext2", "ext3", "ext4"):
            return jsonify({"error": _("%(fstype)s filesystems can't be shrunk: the data at their end would be lost",
                                       fstype=vol["fstype"]) if vol["fstype"] else
                            _("a volume without a filesystem (such as a VM's disk) can't be shrunk: "
                              "the data at its end would be lost")}), 400
    cmd = ["lvresize", "-y", *args]
    if vol["fstype"]:
        cmd.append("-r")
    cmd.append(f"{vg}/{lv}")
    return task_response(start_task(f"Resize {vg}/{lv}", lambda task: _run(*cmd, timeout=86400, write=task.write).returncode))


@lvm_bp.route("/api/lvs/<vg>/<lv>/snapshot", methods=["POST"])
@login_required
def snapshot_lv(vg, lv):
    """A point-in-time copy; size is how much change it can hold."""
    vol = _lv(vg, lv)
    if not vol:
        return jsonify({"error": _("no such volume")}), 404
    if vol["snapshot"]:
        return jsonify({"error": _("can't snapshot a snapshot")}), 400
    d = request.get_json(silent=True) or {}
    try:
        name, size = _name(d), _size_args(d.get("size"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return _result(_run("lvcreate", "-y", "-s", "-n", name, *size, f"{vg}/{lv}"))


@lvm_bp.route("/api/lvs/<vg>/<lv>", methods=["DELETE"])
@login_required
def delete_lv(vg, lv):
    vol = _lv(vg, lv)
    if not vol:
        return jsonify({"error": _("no such volume")}), 404
    if vol["open"] or vol["mountpoint"]:
        return jsonify({"error": _("the volume is in use; unmount it first")}), 409
    shared = blockdev.exported_by(f"/dev/{vg}/{lv}")
    if shared:
        return jsonify({"error": shared}), 409
    return _result(_run("lvremove", "-y", f"{vg}/{lv}"))
