#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Software RAID (mdadm): create arrays from whole disks or partitions, add
and remove disks, grow, check and delete them. RAID 5 and 6 can have a write
journal: a fast disk every write goes to first, which closes the write hole.

Arrays are listed in a marked block of /etc/mdadm/mdadm.conf (arrays the
user listed there by hand are left alone), and the initramfs is updated
after every change so they assemble under the same names at boot.
"""

import glob
import os
import re
import subprocess
import time

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from restore import register_apply
from modules import blockdev
from tasks import start_task, task_response

mdadm_bp = Blueprint("mdadm", __name__)

CONF = "/etc/mdadm/mdadm.conf"
BEGIN = "# ThothNAS arrays: begin (generated, do not edit between these lines)"
END = "# ThothNAS arrays: end"
MD_RE = re.compile(r"^md[0-9]+$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
# level: (label, minimum devices, can grow by adding devices)
LEVELS = {"1": (N_("RAID 1 (mirror)"), 2, True), "5": (N_("RAID 5 (one disk of parity)"), 3, True),
          "6": (N_("RAID 6 (two disks of parity)"), 4, True), "10": (N_("RAID 10 (striped mirrors)"), 4, True),
          "0": (N_("RAID 0 (stripe, no redundancy)"), 2, False), "linear": (N_("Linear (one after another)"), 2, False)}


# Levels that can have a write journal (raid5-cache); only 5 and 6 are offered
JOURNAL_LEVELS = ("4", "5", "6")

SYS_BLOCK = "/sys/block"


def _is_array(md) -> bool:
    """An md device with disks in it. Opening /dev/mdN brings back an empty
    one after its array stopped (udev, mdadm --detail --scan), so a deleted
    array would otherwise still be listed."""
    return bool(glob.glob(f"{SYS_BLOCK}/{md}/md/dev-*"))


def _arrays_present() -> list:
    return sorted(md for md in (os.path.basename(p) for p in glob.glob(f"{SYS_BLOCK}/md*"))
                  if MD_RE.match(md) and _is_array(md))


def _in_use() -> str:
    arrays = _arrays_present()
    return _("RAID arrays exist (%(arrays)s); without mdadm they won't start at boot", arrays=', '.join(arrays)) if arrays else ""


FEATURE = register(Feature(
    id="mdadm", name=N_("Software RAID"), section=N_("Storage"), icon="fa fa-clone",
    host_only=N_("the disks themselves, which belong to the host"),
    description=N_("Combine disks into RAID arrays (mdadm) that keep working when a disk fails."),
    packages=["mdadm"],
    daemons=["mdmonitor"],
    # mdadm recommends a mail server
    install_recommends=False,
    in_use=_in_use,
))
guard_blueprint(mdadm_bp, "mdadm")


def _run(*cmd, timeout=120, write=None):
    r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    if write:
        write(f"$ {' '.join(cmd)}\n{r.stdout}{r.stderr}")
    return r


def _sysfs(md, name, default=""):
    try:
        with open(f"{SYS_BLOCK}/{md}/md/{name}") as f:
            return f.read().strip()
    except OSError:
        return default


def _mdstat() -> str:
    try:
        with open("/proc/mdstat") as f:
            return f.read()
    except OSError:
        return ""


def _progress(md, mdstat):
    """(action, percent, finish) of a running resync, recovery, reshape or check."""
    # Each array's block runs from "mdN :" to the next blank line
    block = re.search(rf"^{md} :.*?(?=^\s*$|^md\d+ :|\Z)", mdstat, re.M | re.S)
    m = block and re.search(r"(resync|recovery|reshape|check|repair)\s*=\s*([\d.]+)%(?:.*?finish=(\S+))?",
                            block.group(0))
    return (m.group(1), float(m.group(2)), m.group(3) or "") if m else None


def _array(md, mdstat) -> dict:
    r = _run("mdadm", "--detail", "--export", f"/dev/{md}")
    info = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
    members = []
    for d in sorted(glob.glob(f"{SYS_BLOCK}/{md}/md/dev-*")):
        dev = "/dev/" + os.path.basename(d)[4:]
        try:
            state = open(f"{d}/state").read().strip()
            slot = open(f"{d}/slot").read().strip()
        except OSError:
            state, slot = "", ""
        journal = slot == "journal" or "journal" in state.split(",")
        role = ("faulty" if "faulty" in state else "journal" if journal else
                "spare" if slot == "none" else "active")
        members.append({"device": dev, "state": state, "role": role, "slot": slot, "journal": journal})
    try:
        size = int(open(f"{SYS_BLOCK}/{md}/size").read()) * 512
    except (OSError, ValueError):
        size = 0
    level = _sysfs(md, "level").replace("raid", "")
    degraded = _sysfs(md, "degraded", "0")
    prog = _progress(md, mdstat)
    name = info.get("MD_DEVNAME") or info.get("MD_NAME", "").split(":")[-1]
    state = _sysfs(md, "array_state")
    policy = _sysfs(md, "consistency_policy")
    # An array made with a journal keeps the "journal" policy when the disk
    # fails, and stays read-only until another is added
    has_journal = any(m["journal"] and m["role"] != "faulty" for m in members)
    journal_missing = policy == "journal" and not has_journal
    health = ("rebuilding" if prog and prog[0] in ("recovery", "reshape") else
              "degraded" if degraded not in ("", "0") or journal_missing else
              "inactive" if state in ("inactive", "clear", "") else "clean")
    return {"md": md, "device": f"/dev/{md}", "name": name, "level": level, "size": size,
            "raid_disks": int(_sysfs(md, "raid_disks", "0") or 0), "state": state, "health": health,
            "policy": policy, "journal": has_journal, "journal_missing": journal_missing,
            "can_journal": level in JOURNAL_LEVELS and not has_journal,
            "degraded": degraded, "uuid": info.get("MD_UUID", ""), "metadata": info.get("MD_METADATA", ""),
            "members": members, "sync_action": _sysfs(md, "sync_action"),
            "progress": {"action": prog[0], "percent": prog[1], "finish": prog[2]} if prog else None,
            "mismatches": _sysfs(md, "mismatch_cnt"), "in_use": blockdev.in_use(f"/dev/{md}"),
            # mdadm refuses to reshape an array with a journal
            "can_grow": LEVELS.get(level, ("", 0, False))[2] and policy != "journal"}


def _arrays() -> list:
    mdstat = _mdstat()
    return [_array(md, mdstat) for md in _arrays_present()]


def _get(md):
    if not MD_RE.match(md or "") or not _is_array(md):
        return None
    return _array(md, _mdstat())


ONESHOT = "mdmonitor-oneshot.timer"


def mask_oneshot():
    """Debian's daily mdmonitor-oneshot mails root about a degraded array,
    which Notifications already does (its RAID check, and mdmonitor at once):
    a third message a day about the same disk. The weekly mdcheck stays."""
    try:
        state = subprocess.run(["systemctl", "is-enabled", ONESHOT], capture_output=True, text=True,
                               timeout=15).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return
    if state and state not in ("masked", "not-found"):
        for args in (["disable", "--now", ONESHOT], ["mask", ONESHOT]):
            subprocess.run(["systemctl", *args], capture_output=True, timeout=30)


def _sync_conf(write) -> int:
    """Rewrite the marked ARRAY block from the arrays running now, then
    rebuild the initramfs so they assemble at boot."""
    mask_oneshot()
    try:
        lines = open(CONF).read().splitlines()
    except FileNotFoundError:
        lines = ["HOMEHOST <system>", "MAILADDR root"]
    if BEGIN in lines and END in lines[lines.index(BEGIN):]:
        b = lines.index(BEGIN)
        e = lines.index(END, b)
        before, after = lines[:b], lines[e + 1:]
    else:
        before, after = lines, []
    theirs = " ".join(l for l in before + after if l.strip().startswith("ARRAY"))
    scan = _run("mdadm", "--detail", "--scan").stdout.splitlines()
    ours = [l for l in scan if l.startswith("ARRAY") and
            not any(f"UUID={u}" in theirs for u in re.findall(r"UUID=(\S+)", l))]
    text = "\n".join(before + ([BEGIN, *ours, END] if ours else []) + after) + "\n"
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    with open(CONF + ".tmp", "w") as f:
        f.write(text)
    os.replace(CONF + ".tmp", CONF)
    write(f"Updated {CONF}\n")
    if os.path.exists("/usr/sbin/update-initramfs"):
        write("Updating the initramfs, this can take a minute...\n")
        r = _run("update-initramfs", "-u", timeout=900)
        if r.returncode:
            write(r.stdout + r.stderr)
            return r.returncode
    return 0


def _devices(d, allowed=None):
    devs = d.get("devices") or []
    if not isinstance(devs, list) or not devs or len(set(devs)) != len(devs):
        raise ValueError(_("choose the disks"))
    free = {c["device"] for c in blockdev.free_devices()} if allowed is None else allowed
    bad = [x for x in devs if x not in free]
    if bad:
        raise ValueError(_("%(disks)s is in use or not a disk", disks=', '.join(map(str, bad))))
    err = blockdev.usb_refusal(devs)
    if err:
        raise ValueError(err)
    return devs


def _journal_device(d, devs=(), allowed=None):
    """The free disk chosen as a write journal, or "" for none."""
    dev = d.get("journal") or ""
    if not dev:
        return ""
    if not isinstance(dev, str) or dev in devs:
        raise ValueError(_("the journal must be a disk of its own, not one of the array's"))
    return _devices({"devices": [dev]}, allowed)[0]


def _losable(arr) -> int:
    """How many more active disks the array can lose and keep its data:
    RAID 0 and linear none, RAID 5 and 10 one (10 can lose more, but only
    from different mirrors), RAID 6 two, a mirror all but one, less the
    disks it's already missing."""
    level, disks = arr["level"], arr["raid_disks"]
    can = {"1": disks - 1, "5": 1, "6": 2, "10": 1}.get(level, 0)
    try:
        missing = int(arr["degraded"] or 0)
    except ValueError:
        missing = 0
    return can - missing


def _finish(write, rc) -> int:
    if rc:
        return rc
    return _sync_conf(write)


# --- Routes ---

@mdadm_bp.route("/")
@login_required
def index():
    return render_template("mdadm/index.html", levels={k: v[0] for k, v in LEVELS.items()},
                           minimum={k: v[1] for k, v in LEVELS.items()})


@mdadm_bp.route("/api/state")
@login_required
def state():
    free = blockdev.free_devices()
    return jsonify({"arrays": _arrays(), "candidates": [c for c in free if not c.get("usb")],
                    "usb": [c["device"] for c in free if c.get("usb")], "mdstat": _mdstat()})


@mdadm_bp.route("/api/arrays/<md>/detail")
@login_required
def detail(md):
    if not _get(md):
        return jsonify({"error": _("no such array")}), 404
    r = _run("mdadm", "--detail", f"/dev/{md}")
    return jsonify({"detail": r.stdout + r.stderr})


@mdadm_bp.route("/api/arrays", methods=["POST"])
@login_required
def create():
    d = request.get_json(silent=True) or {}
    level, name = str(d.get("level", "")), str(d.get("name", "")).strip()
    if level not in LEVELS:
        return jsonify({"error": _("choose a RAID level")}), 400
    if name and not NAME_RE.match(name):
        return jsonify({"error": _("name: up to 32 letters, numbers, dots, dashes and underscores")}), 400
    try:
        devs = _devices(d)
        journal = _journal_device(d, devs)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if journal and level not in JOURNAL_LEVELS:
        return jsonify({"error": _("only RAID 5 and RAID 6 can have a write journal")}), 400
    if len(devs) < LEVELS[level][1]:
        return jsonify({"error": _("%(level)s needs at least %(n)s disks", level=_(LEVELS[level][0]), n=LEVELS[level][1])}), 400
    present = set(_arrays_present())
    md = next(f"md{n}" for n in range(1000) if f"md{n}" not in present)

    def job(task):
        for dev in devs + ([journal] if journal else []):
            _run("wipefs", "-a", dev, write=task.write)
        cmd = ["mdadm", "--create", f"/dev/{md}", f"--level={level}", f"--raid-devices={len(devs)}",
               "--metadata=1.2", "--run", "--verbose"]
        if name:
            cmd.append(f"--name={name}")
        if journal:
            # A journal and a write-intent bitmap can't be used together
            cmd += ["--write-journal", journal, "--bitmap=none"]
        r = _run(*cmd, *devs, timeout=300, write=task.write)
        if r.returncode == 0:
            task.write(f"\n/dev/{md} is ready to use while it syncs. Format it on the Filesystems page.\n")
        return _finish(task.write, r.returncode)
    return task_response(start_task(f"Create RAID {name or md}", job))


@mdadm_bp.route("/api/arrays/<md>/add", methods=["POST"])
@login_required
def add(md):
    """Add disks: as spares (or to rebuild a degraded array), or with grow
    to make the array bigger."""
    arr = _get(md)
    if not arr:
        return jsonify({"error": _("no such array")}), 404
    d = request.get_json(silent=True) or {}
    try:
        devs = _devices(d)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    grow = bool(d.get("grow"))
    if grow and not arr["can_grow"]:
        return jsonify({"error": _("this kind of array can't grow")}), 400

    def job(task):
        for dev in devs:
            _run("wipefs", "-a", dev, write=task.write)
        r = _run("mdadm", f"/dev/{md}", "--add", *devs, write=task.write)
        if r.returncode == 0 and grow:
            r = _run("mdadm", "--grow", f"/dev/{md}", f"--raid-devices={arr['raid_disks'] + len(devs)}",
                     timeout=300, write=task.write)
            if r.returncode == 0:
                task.write("\nThe array is reshaping. When it finishes, grow the filesystem on it "
                           "on the Filesystems page.\n")
        return _finish(task.write, r.returncode)
    return task_response(start_task(f"Add disks to {md}", job))


@mdadm_bp.route("/api/arrays/<md>/journal", methods=["POST"])
@login_required
def add_journal(md):
    """Give a RAID 5/6 array a write journal, or a new one after its journal
    disk failed. mdadm adds one only while the array is read-only, so nothing
    may be using it, and a write-intent bitmap goes (they can't be combined)."""
    arr = _get(md)
    if not arr:
        return jsonify({"error": _("no such array")}), 404
    if arr["level"] not in JOURNAL_LEVELS:
        return jsonify({"error": _("only RAID 5 and RAID 6 can have a write journal")}), 400
    if arr["journal"]:
        return jsonify({"error": _("this array has a write journal already")}), 409
    if arr["in_use"]:
        return jsonify({"error": _("%(use)s. A journal can only be added while nothing uses the array: "
                                   "unmount it first", use=arr["in_use"])}), 409
    try:
        d = request.get_json(silent=True) or {}
        dev = _journal_device({"journal": d.get("device")}, [m["device"] for m in arr["members"]])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if not dev:
        return jsonify({"error": _("choose the journal disk")}), 400

    def job(task):
        if arr.get("policy") == "bitmap":
            r = _run("mdadm", "--grow", f"/dev/{md}", "--bitmap=none", write=task.write)
            if r.returncode:
                return r.returncode
        _run("wipefs", "-a", dev, write=task.write)
        r = _run("mdadm", "--readonly", f"/dev/{md}", write=task.write)
        if r.returncode == 0:
            r = _run("mdadm", f"/dev/{md}", "--add-journal", dev, write=task.write)
        # Writable again whatever happened (an array missing its journal
        # stays read-only until one is added)
        _run("mdadm", "--readwrite", f"/dev/{md}", write=task.write)
        return _finish(task.write, r.returncode)
    return task_response(start_task(f"Add a write journal to {md}", job))


@mdadm_bp.route("/api/arrays/<md>/remove", methods=["POST"])
@login_required
def remove(md):
    """Take one disk out: marked as failed, removed, and its RAID label wiped."""
    arr = _get(md)
    if not arr:
        return jsonify({"error": _("no such array")}), 404
    dev = str((request.get_json(silent=True) or {}).get("device", ""))
    member = next((m for m in arr["members"] if m["device"] == dev), None)
    if not member:
        return jsonify({"error": _("that disk is not in the array")}), 400
    if member["role"] == "journal":
        return jsonify({"error": _("an array can't do without its write journal: taking it out makes the "
                                   "array read-only. If the journal disk fails, remove it then and add "
                                   "another.")}), 409
    # A spare or a failed disk holds nothing the array needs
    if member["role"] == "active" and _losable(arr) < 1:
        why = (_("it has no second copy of anything") if arr["level"] in ("0", "linear")
               else _("it is already missing a disk") if arr["degraded"] not in ("", "0")
               else _("it has no disk to spare"))
        return jsonify({"error": _("taking %(disk)s out would lose the array's data: %(reason)s. "
                                   "Add a disk and let it rebuild first.", disk=dev, reason=why)}), 409

    def job(task):
        _run("mdadm", f"/dev/{md}", "--fail", dev, write=task.write)
        # The kernel refuses (busy) until the array has stopped using the failed
        # disk, which takes a moment while it is syncing
        for _x in range(30):
            r = _run("mdadm", f"/dev/{md}", "--remove", dev)
            if r.returncode == 0 or "busy" not in r.stderr:
                break
            time.sleep(1)
        task.write(f"$ mdadm /dev/{md} --remove {dev}\n{r.stdout}{r.stderr}")
        if r.returncode == 0:
            _run("mdadm", "--zero-superblock", dev, write=task.write)
        return _finish(task.write, r.returncode)
    return task_response(start_task(f"Remove {dev} from {md}", job))


@mdadm_bp.route("/api/arrays/<md>/sync", methods=["POST"])
@login_required
def sync(md):
    """check reads every disk and counts mismatches; repair fixes them."""
    if not _get(md):
        return jsonify({"error": _("no such array")}), 404
    action = str((request.get_json(silent=True) or {}).get("action", ""))
    if action not in ("check", "repair", "idle"):
        return jsonify({"error": _("unknown action")}), 400
    try:
        with open(f"/sys/block/{md}/md/sync_action", "w") as f:
            f.write(action)
    except OSError as e:
        return jsonify({"error": _("the array is busy: %(reason)s", reason=e.strerror)}), 409
    return jsonify({"ok": True})


@mdadm_bp.route("/api/arrays/<md>", methods=["DELETE"])
@login_required
def delete(md):
    arr = _get(md)
    if not arr:
        return jsonify({"error": _("no such array")}), 404
    if arr["in_use"]:
        return jsonify({"error": _("%(use)s; unmount it first", use=arr['in_use'])}), 409
    fstype = _run("blkid", "-o", "value", "-s", "TYPE", f"/dev/{md}").stdout.strip()
    if fstype == "LVM2_member":
        return jsonify({"error": _("%(device)s is an LVM physical volume; remove it on the LVM page first", device=f"/dev/{md}")}), 409
    members = [m["device"] for m in arr["members"]]

    def job(task):
        r = _run("mdadm", "--stop", f"/dev/{md}", write=task.write)
        if r.returncode:
            return r.returncode
        for dev in members:
            _run("mdadm", "--zero-superblock", dev, write=task.write)
            _run("wipefs", "-a", dev, write=task.write)
        return _finish(task.write, 0)
    return task_response(start_task(f"Delete {md}", job))

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return _sync_conf(write)


register_apply("mdadm", restore_apply, "storage", feature='mdadm')
