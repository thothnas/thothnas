#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""USB Backup: plug in a known USB drive and a folder is copied to it (or
from it), then the drive is unmounted, ready to unplug, and the owner is told.

Drives are known by their filesystem's UUID. A udev rule per job (RULES)
starts thothnas-usbbackup@<job id>.service when that filesystem appears; the
service runs jobrunner.py usb-backup <id>, which mounts the drive under
MOUNT_BASE (or uses it where it's mounted already), runs rsync and unmounts
it again. Jobs on the same drive take turns (a lock per drive).
"""

import fcntl
import json
import os
import re
import subprocess
import sys
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required, operate
from db import get_db, save_row
from features import Feature, guard_blueprint, is_installed, register
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from modules import notify, svc
from scheduler import APP_DIR, JOB_LOG
from tasks import run_command, start_task, task_response

usbbackup_bp = Blueprint("usbbackup", __name__)

RULES = "/etc/udev/rules.d/90-thothnas-usbbackup.rules"
UNIT = "/etc/systemd/system/thothnas-usbbackup@.service"
MOUNT_BASE = "/run/thothnas/usb"
LOG_FILE = "/var/log/thothnas-usbbackup.log"
LOCK_DIR = "/run"
UUID_RE = re.compile(r"^[A-Za-z0-9-]{4,64}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")
SUBFOLDER_RE = re.compile(r"^[^\0\n]{0,200}$")
DIRECTIONS = {"to": "From the NAS to the drive", "from": "From the drive to the NAS"}
EMAIL = ("never", "onerror", "always")
# Filesystems without Linux owners and permissions; FAT keeps times to 2 seconds
FOREIGN_FS = ("vfat", "exfat", "ntfs", "ntfs3")


def _in_use() -> str:
    r = subprocess.run(["systemctl", "list-units", "--state=active", "--no-legend", "thothnas-usbbackup@*"],
                       capture_output=True, text=True)
    return _("a USB backup is running; wait for it to finish") if r.stdout.strip() else ""


FEATURE = register(Feature(
    id="usbbackup", name=N_("USB Backup"), section=N_("Backup"), icon="fa-brands fa-usb",
    description=N_("Plug in a USB drive and a folder is copied to it by itself, then it's ready to unplug."),
    packages=["rsync"],
    install_recommends=False,
    host_only=N_("the USB ports"),
    in_use=_in_use,
))
guard_blueprint(usbbackup_bp, "usbbackup")


def _write(path, text, mode=0o644) -> bool:
    return svc.write_file(path, text, mode)


# --- Drives ---

def usb_drives() -> list:
    """[{uuid, label, fstype, size, model, device, mountpoints}] for each
    filesystem on a USB disk plugged in now."""
    # Without NAME lsblk gives no "children", and only the disk itself has a TRAN
    r = subprocess.run(["lsblk", "-J", "-b", "-o", "NAME,PATH,UUID,LABEL,FSTYPE,SIZE,TRAN,MODEL,VENDOR,MOUNTPOINTS"],
                       capture_output=True, text=True)
    try:
        disks = json.loads(r.stdout or "{}").get("blockdevices", [])
    except ValueError:
        return []
    out = []

    def walk(dev, disk):
        if dev.get("uuid") and dev.get("fstype") and dev["fstype"] not in ("swap", "crypto_LUKS", "LVM2_member",
                                                                             "linux_raid_member", "zfs_member"):
            out.append({"uuid": dev["uuid"], "label": dev.get("label") or "", "fstype": dev["fstype"],
                        "size": dev.get("size") or 0, "device": dev["path"],
                        "model": " ".join(filter(None, [(disk.get("vendor") or "").strip(),
                                                        (disk.get("model") or "").strip()])),
                        "mountpoints": [m for m in dev.get("mountpoints") or [] if m]})
        for c in dev.get("children") or []:
            walk(c, disk)

    for d in disks:
        if d.get("tran") == "usb":
            walk(d, d)
    return out


def _device(uuid) -> str:
    r = subprocess.run(["blkid", "-U", uuid], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


def _fstype(dev) -> str:
    r = subprocess.run(["blkid", "-o", "value", "-s", "TYPE", dev], capture_output=True, text=True)
    return r.stdout.strip()


def _mountpoint(dev) -> str:
    r = subprocess.run(["findmnt", "-n", "-o", "TARGET", "-S", dev], capture_output=True, text=True)
    return (r.stdout.splitlines() or [""])[0].strip()


# --- Jobs ---

def _jobs():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM usbbackup_jobs ORDER BY name COLLATE NOCASE")]


def _job(job_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM usbbackup_jobs WHERE id = ?", (job_id,)).fetchone()
    return dict(row) if row else None


def _log(write):
    try:
        f = open(svc.private_log(LOG_FILE), "a")
    except OSError:
        return write, lambda: None

    def both(text):
        write(text)
        f.write(text)
        f.flush()
    return both, f.close


def command(job, fstype, mnt) -> list:
    on_drive = os.path.join(mnt, job["subfolder"].strip("/")) if job["subfolder"].strip("/") else mnt
    src, dst = (job["folder"], on_drive) if job["direction"] == "to" else (on_drive, job["folder"])
    # Owners and permissions only where both sides keep them
    keep = ["--recursive", "--times", "--modify-window=2"] if fstype in FOREIGN_FS else ["--archive", "--hard-links"]
    # Windows, macOS and Linux desktops keep these on a drive's top folder:
    # not copied from it, and left alone on it by --delete
    cmd = ["rsync", "--human-readable", "--stats", *keep, "--exclude=.snapshots/",
           "--exclude=/System Volume Information/", "--exclude=/$RECYCLE.BIN/", "--exclude=/.Trash-*/",
           "--exclude=/.Spotlight-V100/", "--exclude=/.fseventsd/", "--exclude=/lost+found/"]
    if job["delete_missing"]:
        cmd.append("--delete")
    return cmd + ["--", src.rstrip("/") + "/", dst.rstrip("/") + "/"]


def run_job(job, write) -> int:
    write, close = _log(write)
    lock = open(os.path.join(LOCK_DIR, f"thothnas-usbbackup-{job['uuid']}.lock"), "w")
    try:
        write(f"--- {datetime.now():%Y-%m-%d %H:%M:%S} {job['name']}\n")
        # Jobs on the same drive take turns
        fcntl.flock(lock, fcntl.LOCK_EX)
        dev = _device(job["uuid"])
        if not dev:
            write("The drive isn't plugged in.\n")
            return 1
        fstype, mnt = _fstype(dev), _mountpoint(dev)
        ours = not mnt
        if ours:
            mnt = os.path.join(MOUNT_BASE, job["uuid"])
            os.makedirs(mnt, exist_ok=True)
            cmd = ["mount", "-o", "noatime"] + (["-t", "ntfs3"] if fstype == "ntfs" else []) + [dev, mnt]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode:
                write(f"Couldn't mount {dev} ({fstype}): {r.stderr.strip()}\n")
                return 1
            svc.note_mount("USB Backup", "/usbbackup/", mnt)
        write(f"{dev} ({fstype}) is at {mnt}\n")
        try:
            rc = _copy(job, fstype, mnt, write)
        finally:
            subprocess.run(["sync"])
            if ours and job["eject"]:
                r = subprocess.run(["umount", mnt], capture_output=True, text=True)
                if r.returncode:
                    write(f"Couldn't unmount {mnt}: {r.stderr.strip()}\nDon't unplug the drive yet.\n")
                    rc = rc or 1
                else:
                    svc.note_mount("USB Backup", "/usbbackup/", mnt, on=False)
                    os.rmdir(mnt)
                    write("The drive is unmounted; it's safe to unplug.\n")
        svc.record_result("usbbackup_jobs", job["id"], rc)
        return rc
    finally:
        lock.close()
        close()


def _copy(job, fstype, mnt, write) -> int:
    on_drive = os.path.join(mnt, job["subfolder"].strip("/"))
    if job["direction"] == "to":
        if not os.path.isdir(job["folder"]):
            write(f"The folder {job['folder']} is not there (is its disk mounted?)\n")
            return 1
        os.makedirs(on_drive, exist_ok=True)
        source = job["folder"]
    else:
        if not os.path.isdir(on_drive):
            write(f"The drive has no folder {job['subfolder'] or '/'}\n")
            return 1
        if not os.path.isdir(job["folder"]):
            write(f"The folder {job['folder']} is not there (is its disk mounted?)\n")
            return 1
        source = on_drive
    if job["delete_missing"] and not os.listdir(source):
        write(f"{source} is empty. With \"delete\" on, that would empty the copy, so nothing was done.\n")
        return 1
    return run_command(WriteTask(write), command(job, fstype, mnt))


def run_plugged(job_id, write) -> int:
    """From udev, through thothnas-usbbackup@<id>.service (jobrunner.py usb-backup <id>)."""
    job = _job(job_id)
    # A rule left behind after the feature was uninstalled starts nothing
    if not job or not job["enabled"] or not is_installed("usbbackup"):
        write(f"USB backup {job_id} not found or turned off\n")
        return 0
    out = []

    def tee(text):
        out.append(text)
        write(text)

    rc = run_job(job, tee)
    if job["email"] == "always" or (job["email"] == "onerror" and rc):
        status = "done, the drive can be unplugged" if rc == 0 and job["eject"] else "OK" if rc == 0 else f"FAILED ({rc})"
        notify.send("job", f"USB backup '{job['name']}' {status}", "".join(out)[-100000:],
                    level="error" if rc else "info")
    return rc


def apply(write) -> int:
    """The udev rule for each enabled job, and the service it starts."""
    jobs = [j for j in _jobs() if j["enabled"]] if is_installed("usbbackup") else []
    _write(UNIT, f"""# Generated by ThothNAS - do not edit, changes will be overwritten
[Unit]
Description=ThothNAS USB backup %i

[Service]
Type=oneshot
ExecStart={sys.executable} {APP_DIR}/jobrunner.py usb-backup %i
StandardOutput=append:{JOB_LOG}
StandardError=append:{JOB_LOG}
TimeoutStartSec=infinity
""")
    lines = ["# Generated by ThothNAS - do not edit, changes will be overwritten",
             "# USB Backup: start a job when its drive is plugged in"]
    lines += [f'ACTION=="add", SUBSYSTEM=="block", ENV{{ID_FS_UUID}}=="{j["uuid"]}", '
              f'RUN+="/usr/bin/systemctl --no-block start thothnas-usbbackup@{int(j["id"])}.service"' for j in jobs]
    _write(RULES, "\n".join(lines) + "\n")
    rc = 0
    for cmd in (["systemctl", "daemon-reload"], ["udevadm", "control", "--reload"]):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            write(f"{' '.join(cmd)}: {r.stderr.strip()}\n")
            rc = r.returncode
    return rc


def _values(d, job_id=None) -> dict:
    v = {k: str(d.get(k, "") or "").strip() for k in ("name", "uuid", "label", "direction", "folder", "subfolder",
                                                       "comment")}
    v["email"] = str(d.get("email") or "always")
    for k, default in (("enabled", True), ("eject", True), ("delete_missing", False)):
        v[k] = 1 if svc.flag(d.get(k, default)) else 0
    v["folder"] = v["folder"].rstrip("/") or "/"
    v["subfolder"] = v["subfolder"].strip("/")
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: up to 64 letters, numbers, spaces, dots, dashes and underscores"))
    if not UUID_RE.match(v["uuid"]):
        raise ValueError(_("choose the drive (plug it in to see it in the list)"))
    if v["direction"] not in DIRECTIONS or v["email"] not in EMAIL:
        raise ValueError(_("unknown direction or notification choice"))
    if v["folder"] == "/" or not v["folder"].startswith("/") or "\n" in v["folder"] or not os.path.isdir(v["folder"]):
        raise ValueError(_("choose an existing folder on the NAS"))
    if v["folder"].startswith(MOUNT_BASE):
        raise ValueError(_("choose a folder on the NAS, not on the drive"))
    if v["direction"] == "from" and svc.backup_dest_error(v["folder"]):
        raise ValueError(svc.backup_dest_error(v["folder"]))
    if not SUBFOLDER_RE.match(v["subfolder"]) or ".." in v["subfolder"].split("/"):
        raise ValueError(_("the folder on the drive is a path inside it, such as Backups/NAS"))
    if "\n" in v["comment"] or "\n" in v["label"]:
        raise ValueError(_("the comment is one line"))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM usbbackup_jobs WHERE name = ? COLLATE NOCASE AND id != ?",
                        (v["name"], job_id or 0)).fetchone():
            raise ValueError(_("there is already a job named %(name)s", name=v['name']))
    return v


# --- Routes ---

@usbbackup_bp.route("/")
@login_required
def index():
    return render_template("usbbackup/index.html", directions=DIRECTIONS)


@usbbackup_bp.route("/api/state")
@login_required
def state():
    drives = usb_drives()
    present = {d["uuid"] for d in drives}
    jobs = _jobs()
    for j in jobs:
        j["plugged"] = j["uuid"] in present
    r = svc.tail(LOG_FILE, 200)
    return jsonify({"jobs": jobs, "drives": drives, "log": r})


@usbbackup_bp.route("/api/jobs", methods=["POST"])
@usbbackup_bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
@login_required
def save_job(job_id=None):
    if job_id and not _job(job_id):
        return jsonify({"error": _("no such job")}), 404
    try:
        v = _values(request.get_json(silent=True) or {}, job_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("usbbackup_jobs", job_id or None, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    errors = []
    apply(errors.append)
    if errors:
        return jsonify({"error": "saved, but the drive won't start it yet: " + " ".join(errors)}), 500
    return jsonify({"ok": True})


@usbbackup_bp.route("/api/jobs/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM usbbackup_jobs WHERE id = ?", (job_id,))
    apply(lambda _t: None)
    return jsonify({"ok": True})


@usbbackup_bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
@login_required
@operate
def run_now(job_id):
    job = _job(job_id)
    if not job:
        return jsonify({"error": _("no such job")}), 404
    if not _device(job["uuid"]):
        return jsonify({"error": _("plug the drive in first")}), 409
    return task_response(start_task(f"USB backup: {job['name']}", lambda task: run_job(job, task.write)))


@usbbackup_bp.route("/api/unmount", methods=["POST"])
@login_required
def unmount():
    """Unmount a drive this page mounted and kept (eject off), to unplug it."""
    uuid = str((request.get_json(silent=True) or {}).get("uuid", ""))
    if not UUID_RE.match(uuid):
        return jsonify({"error": _("no such drive")}), 400
    mnt = os.path.join(MOUNT_BASE, uuid)
    if not svc.mounted(mnt):
        return jsonify({"error": _("this page didn't mount that drive; unmount it on Storage › Filesystems")}), 409
    subprocess.run(["sync"])
    r = subprocess.run(["umount", mnt], capture_output=True, text=True)
    if r.returncode:
        return jsonify({"error": _("couldn't unmount it: %(reason)s", reason=r.stderr.strip())}), 409
    svc.note_mount("USB Backup", "/usbbackup/", mnt, on=False)
    os.rmdir(mnt)
    return jsonify({"ok": True})


# --- Configuration restore (restore.py) ---

register_apply("usbbackup", apply, "backup", feature="usbbackup")

# Folders this section uses (svc.path_users), and those it writes backups to
svc.register_paths("usbbackup", "/usbbackup/", svc.paths_query("SELECT 'USB backup ' || name, folder FROM usbbackup_jobs"))
svc.register_backup_dests("usbbackup", "/usbbackup/", svc.paths_query(
    "SELECT 'USB backup ' || name, folder FROM usbbackup_jobs WHERE direction = 'from'"))
