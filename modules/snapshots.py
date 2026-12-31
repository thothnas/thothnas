#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""What the snapshot sections (Btrfs, ZFS, bcachefs) share: snapshot names,
which ones to prune, scheduled jobs and their routes, the SSH key used to
send snapshots to other machines, and Samba's "Previous Versions".

Every snapshot ThothNAS makes is named <prefix>-YYYYmmdd-HHMMSS in local
time. Btrfs and bcachefs keep them in <mount>/.snapshots/<subvolume>/, ZFS in
<mountpoint>/.zfs/snapshot/. One naming for all three lets Samba show any of
them to Windows as earlier versions of a file, and lets pruning tell a job's
own snapshots from everything else.
"""

import json
import os
import re
import shlex
import sqlite3
import subprocess
from datetime import datetime, timedelta

from flask import jsonify, request

from auth import login_required, operate
from db import get_db, insert_row
from i18n import N_, gettext as _
from scheduler import sync_cron, valid_cron
from tasks import attach, detach, start_task, task_response
from modules import notify, svc

SNAPDIR = ".snapshots"
STAMP = "%Y%m%d-%H%M%S"
# No dash: Samba finds the time after the first one (shadow:delimiter)
PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.]{0,39}$")
PREFIX_HELP = N_("prefix: up to 40 letters, numbers, dots and underscores (no dashes)")
UNITS = ("count", "days", "weeks", "months", "years")
EMAIL = ("never", "onerror", "always")
HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})|\[[0-9A-Fa-f:.]+\]|[0-9A-Fa-f:.]+)$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$")
KEY_DIR = "/etc/thothnas/replication-keys"
KEY = os.path.join(KEY_DIR, "id_ed25519")
KNOWN_HOSTS = os.path.join(KEY_DIR, "known_hosts")
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


# --- Names and pruning ---

def snap_name(prefix, when=None) -> str:
    return f"{prefix}-{(when or datetime.now()).strftime(STAMP)}"


def stamp_of(name, prefix) -> str:
    """The time part of a snapshot this prefix made, or ""."""
    m = re.match(rf"^{re.escape(prefix)}-(\d{{8}}-\d{{6}})$", name)
    return m.group(1) if m else ""


def to_prune(names, prefix, retention, unit, now=None) -> list:
    """The snapshots (names) of this prefix that retention no longer keeps,
    oldest first. Names of other prefixes are never in it."""
    own = sorted((n for n in names if stamp_of(n, prefix)), key=lambda n: stamp_of(n, prefix))
    n = int(retention)
    if unit == "count":
        return own[:max(len(own) - n, 0)]
    days = {"days": 1, "weeks": 7, "months": 30, "years": 365}[unit] * n
    cutoff = ((now or datetime.now()) - timedelta(days=days)).strftime(STAMP)
    return [s for s in own if stamp_of(s, prefix) < cutoff]


def prune(names, prefix, retention, unit, min_free, free_pct, delete, write) -> int:
    """Delete what retention no longer keeps, then, while the filesystem has
    less than min_free percent free, the oldest of the rest but the newest.
    delete(name) returns an exit code; free_pct() the free space now.
    Returns 1 if a deletion failed."""
    failed = 0
    old = to_prune(names, prefix, retention, unit)
    for s in old:
        failed |= delete(s) != 0
    left = sorted((n for n in names if stamp_of(n, prefix) and n not in old), key=lambda n: stamp_of(n, prefix))
    while min_free and len(left) > 1:
        free = free_pct()
        if free is None or free >= min_free:
            break
        s = left.pop(0)
        write(f"Only {free:.0f}% free (keeping at least {min_free}%): removing the oldest snapshot\n")
        if delete(s) != 0:
            return 1
    return 1 if failed else 0


def fs_free_pct(path):
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    return st.f_bavail * 100 / st.f_blocks if st.f_blocks else None


# --- Running commands in jobs and tasks ---

def stream(cmd, write, env=None) -> int:
    write(f"$ {' '.join(shlex.quote(c) for c in cmd)}\n")
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, stdin=subprocess.DEVNULL,
                             env=env or ENV, start_new_session=True)
    except OSError as e:
        write(f"{e}\n")
        return 127
    attach(p)
    for line in p.stdout:
        write(line)
    rc = p.wait()
    detach(p)
    return rc


def pipe(left, right, write, env=None) -> int:
    """left | right (send | receive), both outputs' errors to write. Returns
    the first failing exit code."""
    write(f"$ {' '.join(shlex.quote(c) for c in left)} | {' '.join(shlex.quote(c) for c in right)}\n")
    try:
        a = subprocess.Popen(left, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                             env=env or ENV, start_new_session=True)
        b = subprocess.Popen(right, stdin=a.stdout, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=env or ENV, start_new_session=True)
    except OSError as e:
        write(f"{e}\n")
        return 127
    a.stdout.close()
    attach(a)
    attach(b)
    for line in b.stdout:
        write(line.decode(errors="replace"))
    rb = b.wait()
    err = a.stderr.read().decode(errors="replace")
    ra = a.wait()
    detach(a)
    detach(b)
    if err.strip():
        write(err if err.endswith("\n") else err + "\n")
    return ra or rb


def capture(cmd, timeout=60, env=None):
    """(rc, stdout, stderr), never raising."""
    return svc.capture(cmd, timeout=timeout, env=env or ENV)


def job_output(title, job, func, write, log_file) -> int:
    """Run func(write) for a scheduled job, keeping its output in log_file and
    notifying as the job's email setting says."""
    lines = []

    def both(text):
        lines.append(text)
        write(text)
    both(f"{datetime.now().isoformat(timespec='seconds')}: {title}\n")
    rc = func(both)
    text = "".join(lines)
    try:
        with open(svc.private_log(log_file), "a") as f:
            f.write(text)
    except OSError:
        pass
    if job.get("email") == "always" or (job.get("email") == "onerror" and rc != 0):
        subject = title + (f" - {job['comment']}" if job.get("comment") else "") + (" (failed)" if rc else "")
        notify.send("job", subject, text, level="error" if rc else "info")
    return rc


def flush_write_cache(path, write):
    """A snapshot of a folder the write cache keeps in memory would miss what
    hasn't reached the disk yet, so flush it first."""
    s = svc.settings("writecache_", {"enabled": "0", "paths": "[]"})
    if s["enabled"] != "1":
        return
    try:
        folders = [e.get("path", "") for e in json.loads(s["paths"] or "[]") if isinstance(e, dict)]
    except ValueError:
        return
    if any(f and (svc.inside(f, path) or svc.inside(path, f)) for f in folders):
        from modules.writecache import TOOL
        write("The write cache keeps a folder in here in memory; writing it to disk first\n")
        stream([TOOL, "flush"], write)


def snapdir_created(write):
    """A folder got its first snapshot folder; Samba may want to show it."""
    try:
        from modules import samba
        samba.refresh_previous_versions(write)
    except Exception as e:  # never fail the snapshot over it
        write(f"Couldn't update Samba's Previous Versions: {e}\n")


# --- Scheduled jobs ---
# A section describes each kind of job it schedules:
#   Kind(name="zfs-snapshot", table="zfs_snapshot_jobs", values=fn(d) -> dict, run=fn(job, write) -> rc)
# values() checks what the page sent and raises ValueError with a message for it.

class Kind:
    def __init__(self, name, table, values, run, title):
        self.name, self.table, self.values, self.run, self.title = name, table, values, run, title


def common_values(d, cron_default="") -> dict:
    v = {"cron": str(d.get("cron", cron_default)).strip(), "enabled": 1 if svc.flag(d.get("enabled", True)) else 0,
         "email": str(d.get("email", "never")), "comment": " ".join(str(d.get("comment", "")).split())[:200]}
    if not valid_cron(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression"))
    if v["email"] not in EMAIL:
        raise ValueError(_("unknown notify choice"))
    return v


def retention_values(d, minimum=1) -> dict:
    v = {"prefix": str(d.get("prefix", "")).strip(), "retention_unit": str(d.get("retention_unit", "count"))}
    try:
        v["retention"] = int(d.get("retention") if d.get("retention") not in (None, "") else 7)
        v["min_free"] = int(d.get("min_free") or 0)
    except (TypeError, ValueError):
        raise ValueError(_("keep: a number"))
    if not PREFIX_RE.match(v["prefix"]):
        raise ValueError(_(PREFIX_HELP))
    if v["retention_unit"] not in UNITS or not minimum <= v["retention"] <= 1000:
        raise ValueError(_("keep %(minimum)s to 1000", minimum=minimum))
    if not 0 <= v["min_free"] <= 90:
        raise ValueError(_("free space to keep: 0 to 90 percent"))
    return v


def ssh_values(d) -> dict:
    v = {"host": str(d.get("host", "")).strip(), "ssh_user": str(d.get("ssh_user", "") or "root").strip()}
    try:
        v["ssh_port"] = int(d.get("ssh_port") or 22)
    except (TypeError, ValueError):
        raise ValueError(_("SSH port: a number"))
    if not HOST_RE.match(v["host"]) or not USER_RE.match(v["ssh_user"]) or not 1 <= v["ssh_port"] <= 65535:
        raise ValueError(_("another machine: a host name or address, a user and a port"))
    return v


def job_routes(bp, kinds, section):
    """/api/jobs/<kind> list, add, edit, delete and run for each Kind."""
    by_name = {k.name: k for k in kinds}

    def kind_or_404(kind):
        return by_name.get(kind)

    @bp.route("/api/jobs/<kind>")
    @login_required
    def list_jobs(kind):
        k = kind_or_404(kind)
        if not k:
            return jsonify({"error": _("unknown job kind")}), 404
        with get_db() as conn:
            return jsonify([dict(r) for r in conn.execute(f"SELECT * FROM {k.table} ORDER BY id")])

    @bp.route("/api/jobs/<kind>", methods=["POST"])
    @bp.route("/api/jobs/<kind>/<int:job_id>", methods=["PUT"])
    @login_required
    def save_job(kind, job_id=None):
        k = kind_or_404(kind)
        if not k:
            return jsonify({"error": _("unknown job kind")}), 404
        try:
            v = k.values(request.get_json(silent=True) or {})
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        with get_db() as conn:
            if job_id:
                cur = conn.execute(f"UPDATE {k.table} SET {', '.join(c + ' = ?' for c in v)} WHERE id = ?",
                                   [*v.values(), job_id])
                if not cur.rowcount:
                    return jsonify({"error": _("no such job")}), 404
            else:
                insert_row(conn, k.table, v)
        sync_cron()
        return jsonify({"ok": True})

    @bp.route("/api/jobs/<kind>/<int:job_id>", methods=["DELETE"])
    @login_required
    def delete_job(kind, job_id):
        k = kind_or_404(kind)
        if not k:
            return jsonify({"error": _("unknown job kind")}), 404
        with get_db() as conn:
            conn.execute(f"DELETE FROM {k.table} WHERE id = ?", (job_id,))
        sync_cron()
        return jsonify({"ok": True})

    @bp.route("/api/jobs/<kind>/<int:job_id>/run", methods=["POST"])
    @login_required
    @operate
    def run_job(kind, job_id):
        k = kind_or_404(kind)
        if not k:
            return jsonify({"error": _("unknown job kind")}), 404
        if not get_job(k, job_id):
            return jsonify({"error": _("no such job")}), 404
        return task_response(start_task(f"{section} {k.title}", lambda task: run_scheduled(kinds, k.name, job_id, task.write)))


def get_job(kind, job_id):
    with get_db() as conn:
        row = conn.execute(f"SELECT * FROM {kind.table} WHERE id = ?", (job_id,)).fetchone()
    return dict(row) if row else None


def run_scheduled(kinds, name, job_id, write) -> int:
    k = next((k for k in kinds if k.name == name), None)
    job = get_job(k, job_id) if k else None
    if not job:
        write(f"{name} job {job_id} not found\n")
        return 1
    return k.run(job, write)


def cron_jobs(kinds) -> list:
    """(cron, kind, id) of the enabled jobs, for scheduler.sync_cron()."""
    out = []
    try:
        with get_db() as conn:
            for k in kinds:
                for r in conn.execute(f"SELECT id, cron FROM {k.table} WHERE enabled = 1"):
                    if valid_cron(r["cron"]):
                        out.append((r["cron"], k.name, r["id"]))
    except sqlite3.OperationalError as e:
        # The tables may not exist yet. Anything else goes on to sync_cron(),
        # which keeps the old cron file instead of writing one without these jobs.
        if "no such table" not in str(e):
            raise
    return out


# --- Sending snapshots to another machine ---

def public_key() -> str:
    """This NAS's replication key (made the first time it's needed)."""
    if not os.path.exists(KEY):
        os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"thothnas-replication@{os.uname().nodename}",
                        "-f", KEY], check=True, capture_output=True)
    with open(KEY + ".pub") as f:
        return f.read().strip()


def ssh_cmd(job, *remote) -> list:
    """ssh running remote (a list, quoted for the remote shell) as the job's user."""
    public_key()
    return ["ssh", "-i", KEY, "-p", str(int(job["ssh_port"] or 22)), "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
            f"{job['ssh_user'] or 'root'}@{job['host']}", "--", " ".join(shlex.quote(a) for a in remote)]


# --- Samba "Previous Versions" ---

def _mounts() -> list:
    out = []
    try:
        with open("/proc/self/mounts") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3:
                    out.append((p[0], p[1].replace("\\040", " "), p[2]))
    except OSError:
        pass
    return out


def mount_of(path):
    """(source, mount point, fstype) of the filesystem holding path."""
    real = os.path.realpath(path)
    best = None
    for src, mp, fstype in _mounts():
        if svc.inside(real, mp) and (best is None or len(mp) >= len(best[1])):
            best = (src, mp, fstype)
    return best


def snapshot_dir(path):
    """(base, snapdir) holding snapshots that cover path, or None. base is the
    folder that was snapshotted; path's files are under snapdir/<name>/<path
    relative to base>."""
    m = mount_of(path)
    if not m:
        return None
    src, mp, fstype = m
    real = os.path.realpath(path)
    if fstype == "zfs":
        return (mp, os.path.join(mp, ".zfs", "snapshot"))
    if fstype not in ("btrfs", "bcachefs"):
        return None
    cur = real
    while True:
        rel = os.path.relpath(cur, mp)
        d = os.path.join(mp, SNAPDIR, "root" if rel == "." else rel)
        if os.path.isdir(d):
            return (cur, d)
        if cur == mp or cur == "/":
            return None
        cur = os.path.dirname(cur)


def samba_previous_versions(path):
    """(vfs object, smb.conf lines) that show the snapshots of path as
    Previous Versions in Windows, or None when nothing snapshots it."""
    found = snapshot_dir(path)
    if not found:
        return None
    base, snapdir = found
    lines = [f"shadow:mountpoint = {base}", f"shadow:snapdir = {snapdir}",
             # A basic POSIX regex, where + is a plain character
             "shadow:snapprefix = ^[A-Za-z0-9_.][A-Za-z0-9_.]*$", "shadow:delimiter = -", f"shadow:format = -{STAMP}",
             "shadow:localtime = yes", "shadow:sort = desc"]
    if os.path.realpath(path) == base:
        lines.append(f"hide files = /{SNAPDIR}/")
    return ("shadow_copy2", lines)
