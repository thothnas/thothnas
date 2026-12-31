#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Storage › Btrfs: filesystems and their disks, scrub and balance, quotas,
subvolumes and snapshots, and jobs that snapshot, scrub, balance and send
snapshots to another disk or machine.

btrfs keeps its own state; nothing here is stored but the jobs. A
filesystem is known by its UUID and used through wherever it's mounted
(Filesystems mounts it). Snapshots go in <mount>/.snapshots/<subvolume>/,
named <prefix>-YYYYmmdd-HHMMSS (modules/snapshots.py), the same layout as
bcachefs, so Samba can show them as Previous Versions.
"""

import json
import os
import re
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import admin_required, login_required
from features import is_installed
from i18n import gettext as _
from tasks import start_task, task_response
from modules import blockdev, snapshots as snap, svc

btrfs_bp = Blueprint("btrfs", __name__)


@btrfs_bp.app_context_processor
def _sidebar():
    """The sidebar shows Btrfs by default only when there is a btrfs
    filesystem to look after."""
    def btrfs_in_use():
        try:
            with open("/proc/self/mounts") as f:
                return any(line.split()[2:3] == ["btrfs"] for line in f)
        except OSError:
            return True
    return {"btrfs_in_use": btrfs_in_use}

LOG_FILE = "/var/log/thothnas-btrfs.log"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@+-]{0,127}$")
DEV_RE = re.compile(r"^/dev/[A-Za-z0-9_./:+-]+$")
PROFILES = ("single", "dup", "raid0", "raid1", "raid1c3", "raid1c4", "raid10", "raid5", "raid6")
COMPRESSION = ("", "zstd", "lzo", "zlib", "none")


def _run(*cmd, timeout=60):
    return snap.capture(list(cmd), timeout=timeout)


def _bad(msg, code=400):
    return jsonify({"error": msg}), code


def _body():
    return request.get_json(silent=True) or {}


def _int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# --- Finding filesystems ---

def _findmnt() -> list:
    rc, out, _x = _run("findmnt", "-J", "-l", "-t", "btrfs", "-o", "SOURCE,TARGET,FSROOT,UUID,LABEL")
    try:
        return json.loads(out).get("filesystems", []) if rc == 0 else []
    except ValueError:
        return []


def filesystems() -> list:
    """Every btrfs filesystem, mounted or not, by UUID. mountpoint is where
    the most of it can be reached: the top (subvolid 5) if it's mounted,
    else the shortest subvolume path."""
    by_uuid = {}
    for m in _findmnt():
        u = m.get("uuid")
        if not u:
            continue
        f = by_uuid.setdefault(u, {"uuid": u, "label": m.get("label") or "", "mounts": [], "devices": []})
        # findmnt shows the subvolume as SOURCE[/path]
        f["mounts"].append({"target": m["target"], "fsroot": m.get("fsroot") or "/"})
    rc, out, _x = _run("btrfs", "filesystem", "show", "--raw")
    cur = None
    for line in out.splitlines():
        m = re.match(r"^Label:\s+(?:'(.*)'|none)\s+uuid:\s+(\S+)", line)
        if m:
            cur = by_uuid.setdefault(m.group(2), {"uuid": m.group(2), "label": m.group(1) or "", "mounts": [], "devices": []})
            # The superblock's label; findmnt's can be stale after a relabel
            cur["label"] = m.group(1) or cur["label"]
            continue
        m = re.match(r"^\s+devid\s+(\d+)\s+size\s+(\d+)\s+used\s+(\d+)\s+path\s+(.+)$", line)
        if m and cur is not None:
            cur["devices"].append({"devid": int(m.group(1)), "size": int(m.group(2)), "used": int(m.group(3)),
                                   "path": m.group(4).strip()})
        elif cur is not None and "missing" in line.lower() and "devices missing" in line.lower():
            cur["missing"] = True
    rows = []
    for f in by_uuid.values():
        mounts = sorted(f["mounts"], key=lambda x: (x["fsroot"] != "/", len(x["fsroot"]), len(x["target"])))
        f["mounts"] = mounts
        f["mountpoint"] = mounts[0]["target"] if mounts else ""
        f["fsroot"] = mounts[0]["fsroot"] if mounts else ""
        f["system"] = any(x["target"] in ("/", "/boot", "/home", "/var") for x in mounts)
        f.setdefault("missing", False)
        rows.append(f)
    return sorted(rows, key=lambda f: (not f["mountpoint"], f["mountpoint"] or f["label"]))


def get_fs(uuid):
    if not UUID_RE.match(uuid or ""):
        raise LookupError("no such btrfs filesystem")
    f = next((f for f in filesystems() if f["uuid"] == uuid), None)
    if not f:
        raise LookupError("no such btrfs filesystem")
    return f


def mounted_fs(uuid):
    f = get_fs(uuid)
    if not f["mountpoint"]:
        raise LookupError("that filesystem isn't mounted; mount it on the Filesystems page")
    return f


def fs_of(path):
    """The mounted btrfs filesystem holding path, or None."""
    m = snap.mount_of(path)
    if not m or m[2] != "btrfs":
        return None
    real = os.path.realpath(path)
    return next((f for f in filesystems() if any(svc.inside(real, x["target"]) for x in f["mounts"])), None)


def is_subvolume(path) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    # Every subvolume's top directory is inode 256
    m = snap.mount_of(path)
    return st.st_ino == 256 and bool(m) and m[2] == "btrfs"


def _route(f):
    """Decorator-free helper: (fs, None) or (None, error reply)."""
    try:
        return mounted_fs(f), None
    except LookupError as e:
        return None, _bad(str(e), 404)


# --- Usage and devices ---

def usage(f) -> dict:
    rc, out, err = _run("btrfs", "filesystem", "usage", "-b", f["mountpoint"], timeout=60)
    def num(label):
        m = re.search(rf"^\s*{label}:\s+(\d+)", out, re.M)
        return int(m.group(1)) if m else 0
    profiles = {}
    # After a conversion, empty chunks of the old layout can still be listed
    for kind, profile, size in re.findall(r"^(Data|Metadata|System),(\S+):\s+Size:(\d+)", out, re.M):
        if int(size) or kind.lower() not in profiles:
            profiles[kind.lower()] = profile.lower()
    ratio = re.search(r"Data ratio:\s+([\d.]+)", out)
    return {"size": num("Device size"), "allocated": num("Device allocated"), "used": num("Used"),
            "free": num(r"Free \(estimated\)"), "unallocated": num("Device unallocated"),
            "data_ratio": float(ratio.group(1)) if ratio else 1.0, "profiles": profiles, "text": (out or err).rstrip()}


def device_stats(f) -> dict:
    rc, out, _x = _run("btrfs", "device", "stats", f["mountpoint"])
    stats = {}
    for dev, key, val in re.findall(r"^\[(.+?)\]\.(\w+)\s+(\d+)$", out, re.M):
        stats.setdefault(dev, {})[key] = int(val)
    return stats


def _quota(f) -> str:
    """'off', 'full' or 'simple'."""
    d = f"/sys/fs/btrfs/{f['uuid']}/qgroups"
    if not os.path.isdir(d):
        return "off"
    try:
        with open(os.path.join(d, "mode")) as fh:
            return "simple" if fh.read().strip() == "squota" else "full"
    except OSError:
        return "full"


def _qgroups(f) -> dict:
    """{subvolume id: (referenced, exclusive)} while quotas are on."""
    rc, out, _x = _run("btrfs", "qgroup", "show", "--raw", f["mountpoint"], timeout=120)
    sizes = {}
    for qid, rfer, excl in re.findall(r"^0/(\d+)\s+(\d+)\s+(\d+)", out, re.M):
        sizes[int(qid)] = (int(rfer), int(excl))
    return sizes


@btrfs_bp.route("/")
@login_required
def index():
    return render_template("btrfs/index.html", profiles=PROFILES, compression=COMPRESSION[1:])


@btrfs_bp.route("/api/filesystems")
@login_required
def api_filesystems():
    rows = filesystems()
    for f in rows:
        if f["mountpoint"]:
            u = usage(f)
            f.update({k: u[k] for k in ("size", "used", "free", "profiles", "data_ratio")})
            errs = device_stats(f)
            f["errors"] = sum(sum(v.values()) for v in errs.values())
            sc = _scrub_state(_run("btrfs", "scrub", "status", f["mountpoint"])[1])
            f["scrub"] = {"percent": sc["percent"]} if sc["status"] == "running" else None
    return jsonify(rows)


@btrfs_bp.route("/api/fs/<uuid>/usage")
@login_required
def api_usage(uuid):
    f, err = _route(uuid)
    return err or jsonify(usage(f))


@btrfs_bp.route("/api/fs/<uuid>/devices")
@login_required
def api_devices(uuid):
    f, err = _route(uuid)
    if err:
        return err
    stats = device_stats(f)
    devs = []
    for d in f["devices"]:
        s = stats.get(d["path"]) or next((v for k, v in stats.items() if os.path.realpath(k) == os.path.realpath(d["path"])), {})
        devs.append({**d, "stats": s, "errors": sum(s.values())})
    return jsonify({"devices": devs, "quota": _quota(f), "usage": usage(f)})


def _check_disk(dev) -> str:
    if not DEV_RE.match(dev or ""):
        return _("choose a disk")
    from modules.filesystems import _lsblk
    for d in _lsblk(dev):
        if d.get("busy") or d.get("children") or d.get("mountpoint"):
            return _("%(disk)s is in use: %(reason)s", disk=dev, reason=d.get('busy') or _('it has partitions or is mounted'))
    if not os.path.exists(dev):
        return _("%(disk)s doesn't exist", disk=dev)
    return ""


def _usb_refusal(f, dev, adding) -> str:
    """USB disks stay out of a filesystem of several disks. Adding one to a
    filesystem on a USB disk, or a USB disk to any, makes such a filesystem;
    a replaced disk only matters when there are others."""
    if adding:
        return blockdev.usb_refusal([dev]) or blockdev.usb_refusal([x["path"] for x in f["devices"]])
    return blockdev.usb_refusal([dev]) if len(f["devices"]) > 1 else ""


@btrfs_bp.route("/api/fs/<uuid>/devices", methods=["POST"])
@login_required
def add_device(uuid):
    f, err = _route(uuid)
    if err:
        return err
    d = _body()
    dev = str(d.get("device", ""))
    e = _check_disk(dev) or _usb_refusal(f, dev, adding=True)
    if e:
        return _bad(e)
    mp = f["mountpoint"]

    def run(task):
        rc = snap.stream(["btrfs", "device", "add", "-f", dev, mp], task.write)
        if rc or not d.get("balance"):
            return rc
        task.write("Spreading the data over every disk (balance); this can take hours\n")
        return snap.stream(["btrfs", "balance", "start", "--full-balance", mp], task.write)
    return task_response(start_task(f"Add {dev} to {f['label'] or mp}", run))


@btrfs_bp.route("/api/fs/<uuid>/devices/<action>", methods=["POST"])
@login_required
def device_action(uuid, action):
    f, err = _route(uuid)
    if err:
        return err
    d = _body()
    mp = f["mountpoint"]
    devid = _int(d.get("devid"), -1)
    if action == "stats-reset":
        return _done(_run("btrfs", "device", "stats", "-z", mp))
    if not any(x["devid"] == devid for x in f["devices"]) and not (action == "remove" and d.get("missing")):
        return _bad(_("no such disk in this filesystem"))
    if action == "remove":
        if len(f["devices"]) < 2:
            return _bad(_("a filesystem's only disk can't be removed"))
        what = "missing" if d.get("missing") else str(devid)
        return task_response(start_task(f"Remove disk {what} from {mp}", lambda task: snap.stream(
            ["btrfs", "device", "remove", what, mp], task.write)))
    if action == "replace":
        new = str(d.get("new", ""))
        e = _check_disk(new) or _usb_refusal(f, new, adding=False)
        if e:
            return _bad(e)
        return task_response(start_task(f"Replace disk {devid} of {mp}", lambda task: snap.stream(
            ["btrfs", "replace", "start", "-B", "-f", str(devid), new, mp], task.write)))
    return _bad(_("unknown action"), 404)


def _done(res):
    rc, out, err = res
    if rc:
        return _bad((err or out).strip() or _("failed (%(rc)s)", rc=rc))
    return jsonify({"ok": True, "output": out})


@btrfs_bp.route("/api/fs/<uuid>/label", methods=["POST"])
@login_required
def set_label(uuid):
    f, err = _route(uuid)
    if err:
        return err
    label = str(_body().get("label", "")).strip()
    if len(label) > 255 or not re.match(r"^[A-Za-z0-9 _.-]*$", label):
        return _bad(_("label: letters, numbers, spaces, dots, dashes and underscores"))
    return _done(_run("btrfs", "filesystem", "label", f["mountpoint"], label))


@btrfs_bp.route("/api/fs/<uuid>/<op>")
@login_required
def op_status(uuid, op):
    if op not in ("scrub", "balance"):
        return _bad(_("unknown"), 404)
    f, err = _route(uuid)
    if err:
        return err
    rc, out, e = _run("btrfs", op, "status", f["mountpoint"])
    text = (out or e).strip()
    r = {"text": text, "running": "running" in text.lower() or "is paused" in text.lower()}
    if op == "scrub":
        r.update(_scrub_state(text))
    return jsonify(r)


def _scrub_state(text) -> dict:
    """What btrfs scrub status says: running, finished, aborted (canceled)
    or interrupted (by a reboot), which resume carries on from, and how far."""
    m = re.search(r"^Status:\s*(\S+)", text, re.M)
    status = m.group(1).lower() if m else ""
    pct = re.search(r"^Bytes scrubbed:.*\(([\d.]+)%\)", text, re.M)
    left = re.search(r"^Time left:\s*(\S+)", text, re.M)
    errors = re.search(r"^Error summary:\s*(.+)$", text, re.M)
    return {"status": status, "percent": float(pct.group(1)) if pct else None,
            "time_left": left.group(1) if left else "", "errors": errors.group(1).strip() if errors else "",
            "resumable": status in ("aborted", "interrupted")}


@btrfs_bp.route("/api/fs/<uuid>/<op>/<action>", methods=["POST"])
@login_required
def op_action(uuid, op, action):
    """Scrubs and balances run in the background: the status says how far
    they are."""
    f, err = _route(uuid)
    if err:
        return err
    mp, d = f["mountpoint"], _body()
    if op == "scrub" and action in ("start", "cancel", "resume"):
        return _done(_run("btrfs", "scrub", action, mp))
    if op == "balance" and action in ("pause", "resume", "cancel"):
        return _done(_run("btrfs", "balance", action, mp, timeout=600))
    if op == "balance" and action == "start":
        dus, mus = _int(d.get("dusage"), -1), _int(d.get("musage"), -1)
        if not (0 <= dus <= 100 and 0 <= mus <= 100):
            return _bad(_("usage filters: 0 to 100 percent"))
        return _done(_run("btrfs", "balance", "start", "--bg", f"-dusage={dus}", f"-musage={mus}", mp))
    if op == "balance" and action == "convert":
        data, meta = str(d.get("data", "")), str(d.get("metadata", ""))
        if (data and data not in PROFILES) or (meta and meta not in PROFILES) or not (data or meta):
            return _bad(_("choose how data and metadata are kept"))
        need = {"raid1": 2, "raid1c3": 3, "raid1c4": 4, "raid10": 2, "raid5": 2, "raid6": 3, "raid0": 2}
        n = len(f["devices"])
        for p in (data, meta):
            if p and n < need.get(p, 1):
                return _bad(_("%(profile)s needs at least %(need)s disks; this filesystem has %(n)s", profile=p, need=need[p], n=n))
        args = ([f"-dconvert={data}"] if data else []) + ([f"-mconvert={meta}"] if meta else [])
        return _done(_run("btrfs", "balance", "start", "--bg", "-f", *args, mp))
    return _bad(_("unknown action"), 404)


@btrfs_bp.route("/api/fs/<uuid>/quota", methods=["POST"])
@login_required
def set_quota(uuid):
    """Quotas show how much space each subvolume and snapshot holds by
    itself. Full quotas slow a filesystem with many snapshots; simple
    quotas (kernel 6.7+) cost much less."""
    f, err = _route(uuid)
    if err:
        return err
    mode = str(_body().get("mode", ""))
    if mode == "off":
        return _done(_run("btrfs", "quota", "disable", f["mountpoint"], timeout=600))
    if mode not in ("full", "simple"):
        return _bad(_("unknown quota mode"))
    cur = _quota(f)
    if cur != "off" and cur != mode:
        _run("btrfs", "quota", "disable", f["mountpoint"], timeout=600)
    return _done(_run("btrfs", "quota", "enable", *(["--simple"] if mode == "simple" else []), f["mountpoint"],
                      timeout=600))


# --- Subvolumes ---

def _abs(f, toppath):
    """Where a subvolume (path from the top of the filesystem) is reached
    through the mounts, or "" when no mount reaches it."""
    p = "/" + toppath.strip("/")
    for m in f["mounts"]:
        root = m["fsroot"].rstrip("/") or ""
        if p == (root or "/") or p.startswith(root + "/"):
            rest = p[len(root):].lstrip("/")
            return os.path.join(m["target"], rest) if rest else m["target"]
    return ""


def subvolumes(f) -> list:
    mp = f["mountpoint"]
    rc, out, _x = _run("btrfs", "subvolume", "list", "-puqR", mp, timeout=120)
    rc2, ro, _x = _run("btrfs", "subvolume", "list", "-r", mp, timeout=120)
    readonly = {int(x) for x in re.findall(r"^ID (\d+)", ro, re.M)}
    sizes = _qgroups(f) if _quota(f) != "off" else {}
    rows = []
    for line in out.splitlines():
        sid = re.search(r"^ID (\d+)", line)
        path = re.search(r" path (.*)$", line)
        if not sid or not path:
            continue
        sid = int(sid.group(1))
        puuid = re.search(r"parent_uuid (\S+)", line)
        ruuid = re.search(r"received_uuid (\S+)", line)
        top = path.group(1).removeprefix("<FS_TREE>/")
        a = _abs(f, top)
        name = os.path.basename(top)
        rel = os.path.relpath(a, mp) if a and svc.inside(a, mp) else ""
        in_snapdir = f"/{snap.SNAPDIR}/" in f"/{rel}/" or rel.startswith(snap.SNAPDIR + "/")
        rows.append({"id": sid, "toppath": top, "path": a, "relpath": rel, "name": name,
                     "readonly": sid in readonly,
                     "snapshot": bool(puuid and puuid.group(1) != "-") or in_snapdir,
                     "received": bool(ruuid and ruuid.group(1) != "-"),
                     "ours": in_snapdir and bool(re.search(r"-\d{8}-\d{6}$", name)),
                     "referenced": sizes.get(sid, (None, None))[0], "exclusive": sizes.get(sid, (None, None))[1]})
    return rows


@btrfs_bp.route("/api/fs/<uuid>/subvolumes")
@login_required
def api_subvolumes(uuid):
    f, err = _route(uuid)
    if err:
        return err
    return jsonify({"mountpoint": f["mountpoint"], "subvolumes": subvolumes(f), "quota": _quota(f)})


@btrfs_bp.route("/api/fs/<uuid>/subvolumes", methods=["POST"])
@login_required
def create_subvolume(uuid):
    f, err = _route(uuid)
    if err:
        return err
    d = _body()
    parent = os.path.realpath(str(d.get("parent") or f["mountpoint"]))
    name = str(d.get("name", "")).strip()
    if not NAME_RE.match(name) or fs_of(parent) is None or fs_of(parent)["uuid"] != uuid or not os.path.isdir(parent):
        return _bad(_("choose a folder on this filesystem and a name (letters, numbers, dot, dash, underscore)"))
    if os.path.lexists(os.path.join(parent, name)):
        return _bad(_("%(path)s already exists", path=os.path.join(parent, name)))
    rc, out, e = _run("btrfs", "subvolume", "create", os.path.join(parent, name))
    if rc:
        return _bad((e or out).strip())
    comp = str(d.get("compression", ""))
    if comp in COMPRESSION[1:]:
        _run("btrfs", "property", "set", os.path.join(parent, name), "compression", comp)
    return jsonify({"ok": True})


def _subvolume_arg(d, key="path"):
    path = os.path.normpath(str(d.get(key, "")))
    if not path.startswith("/") or not is_subvolume(path):
        raise ValueError(_("not a btrfs subvolume"))
    return path


def _users(path) -> list:
    return [u for u in svc.path_users([path]) if u["section"] != "Btrfs"]


@btrfs_bp.route("/api/subvolumes/delete", methods=["POST"])
@login_required
def delete_subvolume():
    """btrfs itself refuses a path that isn't a subvolume, so this never
    deletes ordinary folders. Never the top of a mount."""
    try:
        path = _subvolume_arg(_body())
    except ValueError as e:
        return _bad(str(e))
    if any(m[1] == path for m in snap._mounts()):
        return _bad(_("it's mounted there; unmount it first on the Filesystems page"))
    users = _users(path)
    if users:
        return _bad(_("in use: %(users)s", users="; ".join(f"{u['section']}: {u['what']}" for u in users[:5])))

    def run(task):
        rc = snap.stream(["btrfs", "subvolume", "delete", path], task.write)
        if rc == 0:
            _forget_jobs(path)
        return rc
    return task_response(start_task(f"Delete {path}", run))


@btrfs_bp.route("/api/subvolumes/property", methods=["POST"])
@login_required
def set_property():
    d = _body()
    try:
        path = _subvolume_arg(d)
    except ValueError as e:
        return _bad(str(e))
    prop, value = str(d.get("property", "")), str(d.get("value", ""))
    if prop == "ro" and value in ("true", "false"):
        # A received snapshot made writable can't be the base of the next send
        return _done(_run("btrfs", "property", "set", "-f", "-ts", path, "ro", value))
    if prop == "compression" and value in COMPRESSION:
        return _done(_run("btrfs", "property", "set", path, "compression", value or "none"))
    return _bad(_("unknown property"))


def take_snapshot(source, prefix, readonly, write):
    """Snapshot the subvolume source into <mount>/.snapshots/<rel>/<prefix>-<time>.
    Returns (rc, snapshot folder)."""
    real = os.path.realpath(source)
    m = snap.mount_of(real)
    if not m or m[2] != "btrfs":
        write(f"No mounted btrfs filesystem holds {source}\n")
        return 1, ""
    mnt = m[1]
    rel = os.path.relpath(real, mnt)
    snapdir = os.path.join(mnt, snap.SNAPDIR, "root" if rel == "." else rel)
    new = not os.path.isdir(snapdir)
    os.makedirs(snapdir, exist_ok=True)
    snap.flush_write_cache(real, write)
    dest = os.path.join(snapdir, snap.snap_name(prefix))
    rc = snap.stream(["btrfs", "subvolume", "snapshot"] + (["-r"] if readonly else []) + [real, dest], write)
    if new and rc == 0:
        snap.snapdir_created(write)
    return rc, snapdir


def _timeshift_owns(path) -> str:
    """Timeshift (System Backup › Snapshots) already snapshots the system's
    own subvolumes when it's in btrfs mode."""
    if not is_installed("timeshift"):
        return ""
    s = svc.settings("timeshift_", {"btrfs": "0", "btrfs_home": "0"})
    real = os.path.realpath(path)
    if s["btrfs"] == "1" and (real == "/" or (s["btrfs_home"] == "1" and real == "/home")):
        return _("Timeshift already snapshots %(path)s (System Backup › Snapshots)", path=real)
    return ""


@btrfs_bp.route("/api/subvolumes/snapshot", methods=["POST"])
@login_required
def snapshot_now():
    d = _body()
    try:
        path = _subvolume_arg(d)
    except ValueError as e:
        return _bad(str(e))
    name = str(d.get("prefix", "") or "manual")
    if not snap.PREFIX_RE.match(name):
        return _bad(_(snap.PREFIX_HELP))
    return task_response(start_task(f"Snapshot {path}", lambda task: take_snapshot(
        path, name, svc.flag(d.get("readonly", True)), task.write)[0]))


def _origin(snapshot) -> str:
    """The subvolume a snapshot in .snapshots/<rel>/ was taken of, or ""."""
    m = re.match(rf"^(.*)/{re.escape(snap.SNAPDIR)}/(.+)/[^/]+$", snapshot)
    if not m:
        return ""
    mnt, rel = m.group(1) or "/", m.group(2)
    return mnt if rel == "root" else os.path.join(mnt, rel)


@btrfs_bp.route("/api/subvolumes/restore", methods=["POST"])
@login_required
def restore():
    """A writable copy of a snapshot as a new subvolume, next to the one it
    was taken of; or with rollback, put in place of it, keeping the current
    one as <name>.before-<time>."""
    d = _body()
    try:
        source = _subvolume_arg(d, "snapshot")
    except ValueError as e:
        return _bad(str(e))
    original = _origin(source)
    if not original:
        return _bad(_("not a snapshot ThothNAS made"))
    if d.get("rollback"):
        if any(x[1] == original for x in snap._mounts()):
            return _bad(_("the top of a mounted filesystem can't be swapped; restore to a new subvolume and copy back"))
        if not is_subvolume(original):
            return _bad(_("%(path)s is gone; restore to a new subvolume instead", path=original))
        users = _users(original)
        if users and not d.get("force"):
            return _bad(_("in use, stop these first: %(users)s", users="; ".join(f"{u['section']}: {u['what']}" for u in users[:5])))
        kept = f"{original}.before-{datetime.now().strftime(snap.STAMP)}"

        def run(task):
            task.write(f"Keeping the current {original} as {kept}\n")
            try:
                os.rename(original, kept)
            except OSError as e:
                task.write(f"{e}\n")
                return 1
            rc = snap.stream(["btrfs", "subvolume", "snapshot", source, original], task.write)
            if rc:
                os.rename(kept, original)
                task.write("Put the current one back\n")
            else:
                task.write(f"Done. Delete {kept} once you're sure.\n")
            return rc
        return task_response(start_task(f"Roll back {original}", run))
    name = str(d.get("name", "")).strip()
    if not NAME_RE.match(name):
        return _bad(_("name: letters, numbers, dot, dash, underscore"))
    target = os.path.join(os.path.dirname(original), name)
    if os.path.lexists(target):
        return _bad(_("%(path)s already exists", path=target))
    return _done(_run("btrfs", "subvolume", "snapshot", source, target, timeout=120))


@btrfs_bp.route("/api/subvolumes/diff")
@login_required
def diff():
    """What changed since a snapshot: the snapshot and the subvolume now,
    compared file by file (type, size, time changed)."""
    try:
        source = _subvolume_arg({"path": request.args.get("snapshot", "")})
    except ValueError as e:
        return _bad(str(e))
    original = _origin(source)
    if not original:
        return _bad(_("not a snapshot ThothNAS made"))
    rows = tree_diff(source, original)
    return jsonify({"changes": rows[:LIMIT], "truncated": len(rows) > LIMIT, "against": original})


LIMIT = 5000


def _scan(root) -> dict:
    """{relative path: (kind, size, mtime, link)} of root's own subvolume:
    subvolumes inside it (another st_dev) and .snapshots are left out, as a
    snapshot leaves them out."""
    out = {}
    try:
        dev = os.lstat(root).st_dev
    except OSError:
        return out
    stack = [""]
    while stack and len(out) < LIMIT * 20:
        rel = stack.pop()
        try:
            entries = list(os.scandir(os.path.join(root, rel) if rel else root))
        except OSError:
            continue
        for e in entries:
            r = f"{rel}/{e.name}" if rel else e.name
            if r == snap.SNAPDIR:
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if e.is_symlink():
                out[r] = ("link", 0, 0, os.readlink(e.path))
            elif e.is_dir(follow_symlinks=False):
                out[r] = ("dir", 0, 0, "")
                if st.st_dev == dev:
                    stack.append(r)
            else:
                out[r] = ("file", st.st_size, st.st_mtime_ns, "")
    return out


def tree_diff(old, new) -> list:
    before, now = _scan(old), _scan(new)
    rows = [{"change": "added", "path": p} for p in sorted(now.keys() - before.keys())]
    rows += [{"change": "removed", "path": p} for p in sorted(before.keys() - now.keys())]
    rows += [{"change": "changed", "path": p} for p in sorted(before.keys() & now.keys())
             if before[p] != now[p] and before[p][0] != "dir"]
    return rows


# --- Scheduled jobs: snapshots, scrubs, balances, sending ---

def _forget_jobs(path):
    from db import get_db
    from scheduler import sync_cron
    with get_db() as conn:
        for table in ("btrfs_snapshot_jobs", "btrfs_send_jobs"):
            conn.execute(f"DELETE FROM {table} WHERE subvolume = ?", (path,))
    sync_cron()


def _own(snapdir, prefix) -> list:
    try:
        return sorted(e for e in os.listdir(snapdir) if snap.stamp_of(e, prefix))
    except OSError:
        return []


def run_snapshot_job(job, write) -> int:
    def work(w):
        if not is_subvolume(job["subvolume"]):
            w(f"{job['subvolume']} is not a mounted btrfs subvolume\n")
            return 1
        rc, snapdir = take_snapshot(job["subvolume"], job["prefix"], bool(job["readonly"]), w)
        if rc:
            return rc

        def delete(name):
            # Never removes anything that isn't a subvolume: btrfs refuses
            return snap.stream(["btrfs", "subvolume", "delete", os.path.join(snapdir, name)], w)
        rc = snap.prune(_own(snapdir, job["prefix"]), job["prefix"], job["retention"], job["retention_unit"],
                        job["min_free"], lambda: snap.fs_free_pct(job["subvolume"]), delete, w)
        w(f"Done: {len(_own(snapdir, job['prefix']))} snapshot(s) named {job['prefix']}-* in {snapdir}\n")
        return rc
    return snap.job_output(f"Btrfs snapshot of {job['subvolume']}", job, work, write, LOG_FILE)


def _job_fs(job, w):
    try:
        return mounted_fs(job["fs_uuid"])
    except LookupError as e:
        w(f"{e}\n")
        return None


def run_scrub_job(job, write) -> int:
    def work(w):
        f = _job_fs(job, w)
        if not f:
            return 1
        # -B waits, so the job's result says what the scrub found
        rc = snap.stream(["btrfs", "scrub", "start", "-B", "-d", f["mountpoint"]], w)
        snap.stream(["btrfs", "device", "stats", "--check", f["mountpoint"]], w)
        return rc
    return snap.job_output(f"Btrfs scrub of {job['fs_uuid']}", job, work, write, LOG_FILE)


def run_balance_job(job, write) -> int:
    """A filtered balance hands back space held by nearly empty chunks, so a
    filesystem doesn't report full while it has room."""
    def work(w):
        f = _job_fs(job, w)
        if not f:
            return 1
        return snap.stream(["btrfs", "balance", "start", f"-dusage={job['dusage']}", f"-musage={job['musage']}",
                            f["mountpoint"]], w)
    return snap.job_output(f"Btrfs balance of {job['fs_uuid']}", job, work, write, LOG_FILE)


def run_send_job(job, write) -> int:
    """Snapshot the subvolume (read-only) and send it to a folder on another
    btrfs filesystem, here or over SSH: from the newest snapshot both sides
    have, or in full the first time."""
    def work(w):
        src = job["subvolume"]
        if not is_subvolume(src):
            w(f"{src} is not a mounted btrfs subvolume\n")
            return 1
        remote = job["mode"] == "remote"
        dest = job["dest"].rstrip("/")

        def on_dest(*cmd):
            return snap.ssh_cmd(job, *cmd) if remote else list(cmd)
        real = os.path.realpath(src)
        mnt = snap.mount_of(real)[1]
        rel = os.path.relpath(real, mnt)
        snapdir = os.path.join(mnt, snap.SNAPDIR, "root" if rel == "." else rel)
        if job["nosnapshot"]:
            own = _own(snapdir, job["prefix"])
            if not own:
                w(f"No snapshot named {job['prefix']}-* in {snapdir}; the prefix must match the snapshot job's\n")
                return 1
            name = own[-1]
        else:
            rc, snapdir = take_snapshot(src, job["prefix"], True, w)
            if rc:
                return rc
            name = _own(snapdir, job["prefix"])[-1]
        rc, out, _x = _run(*on_dest("ls", "-1", dest), timeout=120)
        if rc:
            w(f"Can't read {dest} on the destination: {out.strip()}\n")
            return 1
        theirs = set(out.split())
        if name in theirs:
            w(f"{dest} already has {name}: up to date\n")
            return 0
        parent = next((s for s in reversed(_own(snapdir, job["prefix"])) if s != name and s in theirs), None)
        send = ["btrfs", "send"] + (["-p", os.path.join(snapdir, parent)] if parent else []) + [os.path.join(snapdir, name)]
        w(f"Sending {name}" + (f" (changes since {parent})" if parent else " in full") + "\n")
        rc = snap.pipe(send, on_dest("btrfs", "receive", dest), w)
        if rc:
            return rc
        # The newest is in common now; older ones go as the job keeps them
        if int(job["retention"]) and not job["nosnapshot"]:
            for s in snap.to_prune(_own(snapdir, job["prefix"]), job["prefix"], job["retention"], "count"):
                snap.stream(["btrfs", "subvolume", "delete", os.path.join(snapdir, s)], w)
        if int(job["keep_dest"]):
            rc, out, _x = _run(*on_dest("ls", "-1", dest), timeout=120)
            for s in snap.to_prune(out.split(), job["prefix"], int(job["keep_dest"]), "count"):
                snap.stream(on_dest("btrfs", "subvolume", "delete", f"{dest}/{s}"), w)
        w("Sent\n")
        return 0
    where = f"{job['ssh_user']}@{job['host']}:{job['dest']}" if job["mode"] == "remote" else job["dest"]
    return snap.job_output(f"Btrfs send {job['subvolume']} -> {where}", job, work, write, LOG_FILE)


def _subvolume_value(d):
    path = os.path.normpath(str(d.get("subvolume", "")))
    if not path.startswith("/") or not is_subvolume(path):
        raise ValueError(_("choose a subvolume on a mounted btrfs filesystem"))
    if f"/{snap.SNAPDIR}/" in path + "/":
        raise ValueError(_("choose a subvolume, not a snapshot"))
    owned = _timeshift_owns(path)
    if owned:
        raise ValueError(owned)
    return path


def _snapshot_values(d):
    v = snap.common_values(d)
    v.update(snap.retention_values(d))
    v.update({"subvolume": _subvolume_value(d), "readonly": 1 if svc.flag(d.get("readonly", True)) else 0})
    return v


def _fs_values(d):
    v = snap.common_values(d)
    v["fs_uuid"] = str(d.get("fs_uuid", ""))
    if not UUID_RE.match(v["fs_uuid"]):
        raise ValueError(_("choose a filesystem"))
    return v


def _balance_values(d):
    v = _fs_values(d)
    v["dusage"], v["musage"] = _int(d.get("dusage"), -1), _int(d.get("musage"), -1)
    if not (0 <= v["dusage"] <= 100 and 0 <= v["musage"] <= 100):
        raise ValueError(_("usage filters: 0 to 100 percent"))
    return v


def _send_values(d):
    v = snap.common_values(d)
    v.update({"subvolume": _subvolume_value(d), "dest": os.path.normpath(str(d.get("dest", "")).strip()),
              "prefix": str(d.get("prefix", "") or "send").strip(), "mode": str(d.get("mode", "local")),
              "nosnapshot": 1 if svc.flag(d.get("nosnapshot")) else 0})
    try:
        v["retention"], v["keep_dest"] = int(d.get("retention") or 0), int(d.get("keep_dest") or 0)
    except (TypeError, ValueError):
        raise ValueError(_("keep: a number"))
    if not snap.PREFIX_RE.match(v["prefix"]):
        raise ValueError(_(snap.PREFIX_HELP))
    if not (0 <= v["retention"] <= 1000 and 0 <= v["keep_dest"] <= 1000):
        raise ValueError(_("keep 0 (all) to 1000"))
    if not v["dest"].startswith("/") or "\n" in v["dest"] or v["dest"] == "/":
        raise ValueError(_("destination: a folder on a btrfs filesystem"))
    if v["mode"] == "remote":
        v.update(snap.ssh_values(d))
    elif v["mode"] == "local":
        v.update({"host": "", "ssh_user": "root", "ssh_port": 22})
        f = fs_of(v["dest"])
        if not f or not os.path.isdir(v["dest"]):
            raise ValueError(_("the destination must be a folder on a mounted btrfs filesystem"))
        if f["uuid"] == (fs_of(v["subvolume"]) or {}).get("uuid"):
            raise ValueError(_("send to another filesystem; snapshots on the same one are the snapshot job's work"))
        err = svc.backup_dest_error(v["dest"])
        if err:
            raise ValueError(err)
    else:
        raise ValueError(_("unknown destination kind"))
    return v


KINDS = [snap.Kind("btrfs-snapshot", "btrfs_snapshot_jobs", _snapshot_values, run_snapshot_job, "snapshot job"),
         snap.Kind("btrfs-scrub", "btrfs_scrub_jobs", _fs_values, run_scrub_job, "scrub job"),
         snap.Kind("btrfs-balance", "btrfs_balance_jobs", _balance_values, run_balance_job, "balance job"),
         snap.Kind("btrfs-send", "btrfs_send_jobs", _send_values, run_send_job, "send job")]
snap.job_routes(btrfs_bp, KINDS, "Btrfs")


def cron_jobs() -> list:
    return snap.cron_jobs(KINDS)


def run_scheduled(kind, job_id, write) -> int:
    return snap.run_scheduled(KINDS, kind, job_id, write)


@btrfs_bp.route("/api/log")
@login_required
def log():
    return jsonify({"log": svc.tail(LOG_FILE, 400), "file": LOG_FILE})


@btrfs_bp.route("/api/replication-key")
@login_required
@admin_required
def replication_key():
    try:
        return jsonify({"key": snap.public_key()})
    except Exception as e:
        return _bad(_("couldn't make the key: %(reason)s", reason=e), 500)


# Folders this section uses (svc.path_users)
svc.register_paths("Btrfs", "/btrfs/", svc.paths_query(
    "SELECT 'snapshot job', subvolume FROM btrfs_snapshot_jobs UNION ALL "
    "SELECT 'send job', subvolume FROM btrfs_send_jobs UNION ALL "
    "SELECT 'send job destination', dest FROM btrfs_send_jobs WHERE mode = 'local'"))
svc.register_backup_dests("Btrfs", "/btrfs/", svc.paths_query(
    "SELECT 'send job', dest FROM btrfs_send_jobs WHERE mode = 'local'"))
