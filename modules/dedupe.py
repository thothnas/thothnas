#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Files › Duplicates: find files with the same contents in chosen folders, by hand
or on a schedule, and free the space by deleting copies, hard-linking them,
or (on btrfs and XFS) letting them share their data on disk.

The scan is plain Python: files are grouped by size, then by a hash of
their start, then by a hash of the whole file. Before any copy is touched,
it is compared byte for byte with the file that is kept (for shared data,
the kernel does the comparing), so a file that changed since the scan is
left alone.
"""

import errno
import fcntl
import filecmp
import fnmatch
import hashlib
import os
import re
import secrets
import stat
import struct
import time
from datetime import datetime

from flask import Blueprint, jsonify, request

from auth import login_required
from db import get_db
from i18n import gettext as _
from modules import notify, svc
from scheduler import sync_cron, valid_cron
from tasks import start_task, task_response

dedupe_bp = Blueprint("dedupe", __name__)

PREFIX = "dedupe_"
DEFAULTS = {"paths": "", "exclude": ".snapshots .zfs .recycle lost+found", "min_size": "1048576",
            "cron": "", "notify": "0", "last_scan": "", "last_summary": ""}
LOCK_FILE = "/run/thothnas-dedupe.lock"
# Never scanned: the system's own files, where removing a "copy" breaks packages
SYSTEM_DIRS = ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/proc",
               "/run", "/sbin", "/snap", "/sys", "/usr", "/var")
ACTIONS = ("delete", "hardlink", "reflink")
HEAD = 64 * 1024
CHUNK = 1024 * 1024
EXCLUDE_RE = re.compile(r"^[^/\x00]{1,128}$")
# ioctls from linux/fs.h and linux/fiemap.h
FIDEDUPERANGE = 0xC0189436
FS_IOC_FIEMAP = 0xC020660B
FIEMAP_EXTENT_SHARED = 0x2000
DEDUPE_STEP = 16 * 1024 * 1024    # btrfs does at most this much per call


def _settings():
    return svc.settings(PREFIX, DEFAULTS)


def _paths(s=None):
    return [p for p in (s or _settings())["paths"].split("\n") if p.strip()]


def _protected(path) -> str:
    real = os.path.realpath(path)
    if real == "/":
        return _("choose folders inside / rather than the whole system")
    for d in SYSTEM_DIRS:
        if real == d or real.startswith(d + "/"):
            return f"{real} holds system files; removing copies there could break the system"
    return ""


def cron_entry():
    s = _settings()
    return (s["cron"], 1) if s["cron"] and valid_cron(s["cron"]) and _paths(s) else None


def _lock():
    """One scan or clean-up at a time, also across the server and cron;
    closing the file lets go."""
    f = open(LOCK_FILE, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        raise RuntimeError("a duplicate scan or clean-up is already running")
    return f


def _busy() -> bool:
    try:
        _lock().close()
        return False
    except (RuntimeError, OSError):
        return True


# --- Scanning ---

def _hash(path, limit=None):
    h = hashlib.blake2b(digest_size=16)
    with open(path, "rb") as f:
        left = limit
        while left is None or left > 0:
            block = f.read(CHUNK if left is None else min(CHUNK, left))
            if not block:
                break
            h.update(block)
            if left is not None:
                left -= len(block)
    return h.hexdigest()


def _first_extent(path):
    """Where the file's data starts on disk if that data is shared with
    another file (btrfs and XFS reflinks), else None. Copies already sharing
    their data are no duplicates any more."""
    req = struct.pack("=QQIIII", 0, 0xFFFFFFFFFFFFFFFF, 0, 0, 1, 0) + bytes(56)
    try:
        with open(path, "rb") as f:
            res = fcntl.ioctl(f, FS_IOC_FIEMAP, req)
    except OSError:
        return None
    if struct.unpack_from("=I", res, 20)[0] < 1:
        return None
    _, physical, _, _, _, flags = struct.unpack_from("=QQQQQI", res, 32)
    return physical if flags & FIEMAP_EXTENT_SHARED and physical else None


def _walk(roots, exclude, min_size, write, stop):
    """{size: [(path, mtime, dev, ino)]}, one path per inode."""
    by_size, seen, count, skipped = {}, set(), 0, 0
    for root in roots:
        write(f"Looking through {root}\n")

        def onerror(e):
            nonlocal skipped
            skipped += 1
            write(f"  can't read {e.filename}: {e.strerror}\n")

        for d, dirs, files in os.walk(root, onerror=onerror):
            if stop():
                return None
            dirs[:] = [x for x in dirs if not any(fnmatch.fnmatch(x, p) for p in exclude)
                       and not _protected(os.path.join(d, x))]
            for name in files:
                p = os.path.join(d, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    skipped += 1
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_size < max(min_size, 1):
                    continue
                if (st.st_dev, st.st_ino) in seen:
                    continue
                seen.add((st.st_dev, st.st_ino))
                by_size.setdefault(st.st_size, []).append((p, st.st_mtime, st.st_dev, st.st_ino))
                count += 1
                if count % 20000 == 0:
                    write(f"  {count} files so far\n")
    write(f"{count} files to compare" + (f", {skipped} could not be read" if skipped else "") + "\n")
    return by_size


def _split(files, key, write):
    out = {}
    for f in files:
        try:
            out.setdefault(key(f[0]), []).append(f)
        except OSError as e:
            write(f"  can't read {f[0]}: {e.strerror}\n")
    return [g for g in out.values() if len(g) > 1]


def scan(write, stop=lambda: False) -> int:
    s = _settings()
    roots = _paths(s)
    if not roots:
        write("Choose the folders to look through first\n")
        return 1
    for r in roots:
        why = _protected(r)
        if why or not os.path.isdir(r):
            write(f"Not scanning {r}: {why or 'the folder does not exist'}\n")
            return 1
    try:
        lock = _lock()
    except RuntimeError as e:
        write(f"{e}\n")
        return 1
    try:
        started = time.time()
        by_size = _walk(roots, s["exclude"].split(), int(s["min_size"]), write, stop)
        if by_size is None:
            write("Stopped\n")
            return 1
        candidates = [(size, g) for size, g in by_size.items() if len(g) > 1]
        write(f"Comparing {sum(len(g) for _, g in candidates)} files that have the same size as another\n")
        groups = []
        for i, (size, same_size) in enumerate(candidates):
            if stop():
                write("Stopped\n")
                return 1
            for same_head in _split(same_size, lambda p: _hash(p, HEAD), write):
                for g in (_split(same_head, _hash, write) if size > HEAD else [same_head]):
                    # Copies already sharing their data on disk count once
                    shared, kept = set(), []
                    for f in g:
                        ext = _first_extent(f[0])
                        if ext is None or (f[2], ext) not in shared:
                            kept.append(f)
                        if ext is not None:
                            shared.add((f[2], ext))
                    if len(kept) > 1:
                        groups.append((size, kept))
            if (i + 1) % 1000 == 0:
                write(f"  {i + 1} of {len(candidates)} sizes compared\n")
        _store(groups)
        copies = sum(len(g) - 1 for _, g in groups)
        freed = sum(size * (len(g) - 1) for size, g in groups)
        summary = f"{len(groups)} sets of identical files, {copies} extra copies, {_fmt(freed)} could be freed"
        svc.save_settings(PREFIX, {"last_scan": f"{datetime.now():%Y-%m-%d %H:%M}", "last_summary": summary})
        write(f"{summary} (took {time.time() - started:.0f} s)\n")
        return 0
    finally:
        lock.close()


def _store(groups):
    with get_db() as conn:
        conn.execute("DELETE FROM dedupe_files")
        conn.execute("DELETE FROM dedupe_groups")
        for size, g in groups:
            gid = conn.execute("INSERT INTO dedupe_groups (size, copies) VALUES (?, ?)", (size, len(g))).lastrowid
            conn.executemany("INSERT INTO dedupe_files (group_id, path, mtime) VALUES (?, ?, ?)",
                             [(gid, p, mtime) for p, mtime, _, _ in g])


def _fmt(n) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def run_scheduled(_job_id, write) -> int:
    rc = scan(write)
    s = _settings()
    if s["notify"] == "1":
        notify.send("job", "Duplicate files: " + ("scan failed" if rc else s["last_summary"]),
                    "Look at the results on the Files page, Duplicates tab.\n" if not rc else "",
                    level="error" if rc else "info")
    return rc


# --- Freeing the space ---

def _dedupe_range(src, dest, size):
    """Let dest share src's data on disk. The kernel checks that the two are
    the same and refuses (DIFFERS) if not."""
    with open(src, "rb") as s, open(dest, "rb+") as d:
        offset = 0
        while offset < size:
            length = min(DEDUPE_STEP, size - offset)
            req = bytearray(struct.pack("=QQHHI", offset, length, 1, 0, 0)
                            + struct.pack("=qQQiI", d.fileno(), offset, 0, 0, 0))
            fcntl.ioctl(s, FIDEDUPERANGE, req)
            done, status = struct.unpack_from("=Qi", req, 24 + 16)
            if status < 0:
                raise OSError(-status, os.strerror(-status))
            if status == 1:
                raise ValueError("its contents have changed since the scan")
            if done == 0:
                raise OSError(errno.EIO, "nothing was shared")
            offset += done


def _free(action, keep, other):
    """Deal with one copy; returns a message on failure, "" when done."""
    try:
        ks, os_ = os.lstat(keep), os.lstat(other)
    except OSError as e:
        return f"{e.filename} is gone"
    if not (stat.S_ISREG(ks.st_mode) and stat.S_ISREG(os_.st_mode)) or ks.st_size != os_.st_size:
        return "it has changed since the scan"
    if (ks.st_dev, ks.st_ino) == (os_.st_dev, os_.st_ino):
        return ""
    if action != "delete" and ks.st_dev != os_.st_dev:
        return f"it is on another filesystem than {keep}"
    if action == "hardlink" and (ks.st_uid, ks.st_gid, stat.S_IMODE(ks.st_mode)) != \
            (os_.st_uid, os_.st_gid, stat.S_IMODE(os_.st_mode)):
        # One file under both names: its owner could then change the other
        # name's contents, and the other owner lose their own file
        return f"it has another owner, group or permissions than {keep}"
    try:
        if action == "reflink":
            _dedupe_range(keep, other, ks.st_size)
            return ""
        if not filecmp.cmp(keep, other, shallow=False):
            return "its contents have changed since the scan"
        if action == "delete":
            os.unlink(other)
        else:
            tmp = os.path.join(os.path.dirname(other), f".tn-dedupe-{secrets.token_hex(4)}")
            os.link(keep, tmp)
            try:
                os.replace(tmp, other)
            except OSError:
                os.unlink(tmp)
                raise
    except ValueError as e:
        return str(e)
    except OSError as e:
        if action == "reflink" and e.errno in (errno.EOPNOTSUPP, errno.ENOTTY, errno.EINVAL, errno.EXDEV):
            return "this filesystem can't share data between files (that needs btrfs, or XFS with reflink)"
        return e.strerror or str(e)
    return ""


def act(action, picks, write) -> int:
    """picks: [(group id, path to keep)]; every other file of those groups
    is deleted, hard-linked to the kept one, or made to share its data."""
    try:
        lock = _lock()
    except RuntimeError as e:
        write(f"{e}\n")
        return 1
    failed = done = freed = 0
    try:
        for gid, keep in picks:
            with get_db() as conn:
                g = conn.execute("SELECT * FROM dedupe_groups WHERE id = ?", (gid,)).fetchone()
                paths = [r["path"] for r in conn.execute("SELECT path FROM dedupe_files WHERE group_id = ?", (gid,))]
            if not g or keep not in paths:
                write("Skipping a set that is no longer in the results\n")
                continue
            handled = []
            for other in paths:
                if other == keep:
                    continue
                why = _free(action, keep, other)
                if why:
                    failed += 1
                    write(f"  {other}: not changed, {why}\n")
                else:
                    done += 1
                    freed += g["size"]
                    handled.append(other)
                    write(f"  {other}\n")
            with get_db() as conn:
                conn.executemany("DELETE FROM dedupe_files WHERE group_id = ? AND path = ?",
                                 [(gid, p) for p in handled])
                left = conn.execute("SELECT COUNT(*) FROM dedupe_files WHERE group_id = ?", (gid,)).fetchone()[0]
                if left < 2:
                    conn.execute("DELETE FROM dedupe_files WHERE group_id = ?", (gid,))
                    conn.execute("DELETE FROM dedupe_groups WHERE id = ?", (gid,))
                else:
                    conn.execute("UPDATE dedupe_groups SET copies = ? WHERE id = ?", (left, gid))
        verb = {"delete": "deleted", "hardlink": "hard-linked", "reflink": "now sharing their data"}[action]
        write(f"{done} copies {verb}, {_fmt(freed)} freed" + (f"; {failed} left as they were" if failed else "") + "\n")
        return 1 if failed else 0
    finally:
        lock.close()


# --- Routes ---

@dedupe_bp.route("/api/state")
@login_required
def state():
    with get_db() as conn:
        groups, files, freeable = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(copies), 0), COALESCE(SUM(size * (copies - 1)), 0) FROM dedupe_groups"
        ).fetchone()
    return jsonify({"settings": _settings(), "busy": _busy(),
                    "results": {"groups": groups, "files": files, "freeable": freeable}})


@dedupe_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    paths = []
    for line in str(d.get("paths", "")).splitlines():
        p = os.path.normpath(line.strip()) if line.strip().startswith("/") else ""
        if not line.strip():
            continue
        if not p or not os.path.isdir(p):
            return jsonify({"error": _("%(path)s is not an existing folder (write it from /)", path=line.strip())}), 400
        why = _protected(p)
        if why:
            return jsonify({"error": why}), 400
        if p not in paths:
            paths.append(p)
    exclude = str(d.get("exclude", "")).split()
    if not all(EXCLUDE_RE.match(x) for x in exclude):
        return jsonify({"error": _("skip folders by name only, without slashes")}), 400
    try:
        min_size = int(d.get("min_size", 1))
    except (TypeError, ValueError):
        return jsonify({"error": _("the smallest size is a number of bytes")}), 400
    cron = str(d.get("cron", "")).strip()
    if cron and not valid_cron(cron):
        return jsonify({"error": _("the schedule is not a valid cron expression")}), 400
    svc.save_settings(PREFIX, {"paths": "\n".join(paths), "exclude": " ".join(exclude),
                               "min_size": str(max(1, min_size)), "cron": cron, "notify": svc.flag(d.get("notify"))})
    sync_cron()
    return jsonify({"ok": True})


@dedupe_bp.route("/api/groups")
@login_required
def groups():
    """Results, biggest savings first, a page at a time; q filters by path."""
    q = request.args.get("q", "").strip()
    try:
        offset, limit = max(0, int(request.args.get("offset", 0))), min(500, max(1, int(request.args.get("limit", 100))))
    except ValueError:
        return jsonify({"error": _("offset and limit are numbers")}), 400
    where, args = "", []
    if q:
        where = "WHERE id IN (SELECT group_id FROM dedupe_files WHERE instr(lower(path), lower(?)) > 0)"
        args.append(q)
    with get_db() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM dedupe_groups {where}", args).fetchone()[0]
        rows = [dict(r) for r in conn.execute(
            f"SELECT * FROM dedupe_groups {where} ORDER BY size * (copies - 1) DESC, id LIMIT ? OFFSET ?",
            [*args, limit, offset])]
        for g in rows:
            g["files"] = [dict(r) for r in conn.execute(
                "SELECT path, mtime FROM dedupe_files WHERE group_id = ? ORDER BY path", (g["id"],))]
    return jsonify({"total": total, "groups": rows})


@dedupe_bp.route("/api/scan", methods=["POST"])
@login_required
def start_scan():
    if not _paths():
        return jsonify({"error": _("choose the folders to look through first")}), 400
    if _busy():
        return jsonify({"error": _("a duplicate scan or clean-up is already running")}), 409
    return task_response(start_task("Look for duplicate files", lambda task: scan(task.write, lambda: task.cancelled)))


@dedupe_bp.route("/api/act", methods=["POST"])
@login_required
def start_act():
    d = request.get_json(silent=True) or {}
    action = d.get("action")
    if action not in ACTIONS:
        return jsonify({"error": _("choose what to do with the copies")}), 400
    try:
        picks = [(int(p["id"]), str(p["keep"])) for p in d.get("groups") or []]
    except (TypeError, ValueError, KeyError):
        return jsonify({"error": _("choose the file to keep in each set")}), 400
    if not picks:
        return jsonify({"error": _("select at least one set of files")}), 400
    if _busy():
        return jsonify({"error": _("a duplicate scan or clean-up is already running")}), 409
    title = {"delete": "Delete duplicate copies", "hardlink": "Hard-link duplicate copies",
             "reflink": "Share data between duplicate copies"}[action]
    return task_response(start_task(title, lambda task: act(action, picks, task.write)))


@dedupe_bp.route("/api/results", methods=["DELETE"])
@login_required
def clear_results():
    with get_db() as conn:
        conn.execute("DELETE FROM dedupe_files")
        conn.execute("DELETE FROM dedupe_groups")
    svc.save_settings(PREFIX, {"last_summary": ""})
    return jsonify({"ok": True})


# Folders this section uses (svc.path_users)
svc.register_paths("Files › Duplicates", "/filebrowser/",
                   svc.paths_query("SELECT 'duplicate scan', value FROM settings WHERE key = 'dedupe_paths'", split="\n"))
