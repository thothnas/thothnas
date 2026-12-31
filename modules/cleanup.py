#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Files › Clean up: look at what fills one filesystem and offer to remove what
isn't needed: recycle bins, Finder and Explorer leftovers, space kept for
root, and, when the system's folders are on it, package caches, old logs,
crash dumps and Docker images nobody uses.

A scan only measures, and its findings are kept per filesystem. A clean-up
checks again before it removes anything, so only what still matches the
rule (a rotated log, a file in a recycle bin) goes.
"""

import fcntl
import heapq
import json
import os
import re
import shutil
import stat
import subprocess
import time
from datetime import datetime

from flask import Blueprint, jsonify, request

from auth import login_required
from db import get_db
from i18n import gettext as _
from modules import packages
from modules.dedupe import _protected
from modules.filesystems import _OTHER_DIRS, _OTHER_FS, SYSTEM_MOUNTS
from tasks import run_command, start_task, task_response

cleanup_bp = Blueprint("cleanup", __name__)

LOCK_FILE = "/run/thothnas-cleanup.lock"
ENV = {**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive",
       "PATH": os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/sbin:/sbin"}
TRASH_RE = re.compile(r"^(\.recycle|\.Trash|\.Trash-\d+|\.Trashes|\$RECYCLE\.BIN)$")
# Made by macOS Finder and Windows Explorer and made again when needed. "._"
# files are not on the list: with macOS support on, Samba keeps resource forks in them.
JUNK = {".DS_Store", "Thumbs.db", "ehthumbs.db", "ehthumbs_vista.db"}
SKIP_DIRS = {".snapshots", ".zfs", "lost+found"}
COMPRESSED_RE = re.compile(r"\.(gz|xz|bz2|zst)$")
NUMBERED_RE = re.compile(r"\.(\d{1,3}|old)$")
OLD_TMP = 10 * 86400
JOURNAL_KEEP = 100 * 1024 * 1024
LARGEST = 50
LARGE_MIN = 10 * 1024 * 1024
MIN_ITEM = 1024 * 1024        # findings smaller than this aren't worth a line
EXT_FS = ("ext2", "ext3", "ext4")


def _lock():
    f = open(LOCK_FILE, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        raise RuntimeError("a clean-up scan or clean-up is already running")
    return f


def _busy() -> bool:
    try:
        _lock().close()
        return False
    except (RuntimeError, OSError):
        return True


def _filesystems() -> list:
    """Writable storage filesystems, once each (bind mounts share the st_dev)."""
    try:
        r = subprocess.run(["findmnt", "--real", "-J", "-l", "-b", "-o",
                            "SOURCE,FSTYPE,OPTIONS,SIZE,USED,AVAIL,TARGET"],
                           capture_output=True, text=True, timeout=15)
        entries = json.loads(r.stdout).get("filesystems", []) if r.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    rows, seen = [], set()
    for e in entries:
        t = e.get("target") or ""
        if (e.get("fstype") in _OTHER_FS or (t + "/").startswith(_OTHER_DIRS)
                or "ro" in (e.get("options") or "").split(",")):
            continue
        try:
            dev = os.stat(t).st_dev
        except OSError:
            continue
        if dev in seen:
            continue
        seen.add(dev)
        rows.append({"mountpoint": t, "source": e.get("source") or "", "fstype": e.get("fstype") or "",
                     "size": e.get("size") or 0, "used": e.get("used") or 0, "avail": e.get("avail") or 0,
                     "dev": dev})
    return rows


def _fs(mountpoint):
    return next((f for f in _filesystems() if f["mountpoint"] == mountpoint), None)


def _used(st) -> int:
    """Space a file gives back when removed: none while another name links to it."""
    return st.st_blocks * 512 if st.st_nlink <= 1 else 0


def _on(path, dev) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return st.st_dev == dev and not stat.S_ISLNK(st.st_mode)


def _files(roots, dev, match=None, stop=lambda: False):
    """(path, stat) of the regular files under roots on this filesystem."""
    for root in roots:
        if not _on(root, dev):
            continue
        for d, dirs, files in os.walk(root):
            if stop():
                return
            dirs[:] = [x for x in dirs if _on(os.path.join(d, x), dev)]
            for name in files:
                p = os.path.join(d, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_dev == dev and (match is None or match(p, st)):
                    yield p, st


def _item(id, title, about, size, count=0, examples=(), action="", **extra):
    return {"id": id, "title": title, "about": about, "size": size, "count": count,
            "examples": list(examples), "action": action, **extra}


# --- Rules for the system's own folders, used when they are on this filesystem ---

def _rotated(p, _st):
    if p.startswith("/var/log/journal/"):
        return False
    name = os.path.basename(p)
    if COMPRESSED_RE.search(name):
        return True
    # syslog.1 or kern.log.old, but not Samba's log.192.168.1.5: the log it was rotated from is still there
    m = NUMBERED_RE.search(name)
    return bool(m) and os.path.exists(os.path.join(os.path.dirname(p), name[:m.start()]))


def _old_tmp(p, st):
    return "/systemd-private-" not in p and time.time() - max(st.st_mtime, st.st_atime, st.st_ctime) > OLD_TMP


def _cache_roots():
    homes = ["/root"]
    try:
        homes += [e.path for e in os.scandir("/home") if e.is_dir(follow_symlinks=False)]
    except OSError:
        pass
    return [os.path.join(h, ".cache") for h in homes]


FILE_RULES = {
    "logs": ("Old log files",
             "Logs that were rotated out of use: the compressed and numbered copies in /var/log. "
             "The logs being written now stay.",
             lambda: ["/var/log"], _rotated),
    "crash": ("Crash reports and core dumps",
              "Left behind when a program crashed. They're only useful for finding out why.",
              lambda: ["/var/crash", "/var/lib/systemd/coredump"], None),
    "tmp": ("Old temporary files",
            "Files in /tmp and /var/tmp that nothing has touched for 10 days.",
            lambda: ["/tmp", "/var/tmp"], _old_tmp),
    "caches": ("Program caches in home folders",
               "The .cache folders of root and every user. Programs fill them again as they need to, "
               "a little slower the first time.",
               _cache_roots, None),
}


def _find_files(rule, dev, stop):
    title, about, roots, match = FILE_RULES[rule]
    size = count = 0
    examples = []
    for p, st in _files(roots(), dev, match, stop):
        size += _used(st)
        count += 1
        if len(examples) < 5:
            examples.append(p)
    if size >= MIN_ITEM:
        return _item(rule, title, about, size, count, examples, f"Delete these {count} files")


def _clean_files(rule, item, dev, task):
    _, _, roots, match = FILE_RULES[rule]
    failed = done = 0
    for p, _st in _files(roots(), dev, match, lambda: task.cancelled):
        try:
            os.unlink(p)
            done += 1
        except OSError as e:
            failed += 1
            task.write(f"  {p}: {e.strerror}\n")
    task.write(f"  {done} files deleted\n")
    return 1 if failed else 0


def _find_apt(dev, _stop):
    if not _on("/var/cache/apt/archives", dev):
        return None
    size = packages.cache_size()
    if size >= MIN_ITEM:
        return _item("apt", "Downloaded packages",
                     "Copies of the packages installed by updates and features. They're downloaded again "
                     "if they're ever needed.", size, action="Empty the package cache")


def _clean_apt(_item, _dev, task):
    return packages.clean_cache(task)


def _find_autoremove(dev, _stop):
    if not _on("/usr", dev):
        return None
    try:
        info = packages.autoremove_info()
    except (RuntimeError, OSError):
        return None
    names = [p["name"] for p in info["packages"]]
    if names:
        return _item("autoremove", "Packages nothing needs any more",
                     "Installed once for something that is gone now, such as an older kernel or a removed "
                     "program. Updates › Clean up has more ways to slim the system down.",
                     info["size"], len(names), names[:10], f"Remove these {len(names)} packages")


def _clean_autoremove(_item, _dev, task):
    return packages.autoremove(task)


def _find_journal(dev, _stop):
    if not _on("/var/log/journal", dev):
        return None
    size = packages.journal_size()
    if size - JOURNAL_KEEP >= 50 * 1024 * 1024:
        return _item("journal", "Old system log entries",
                     "The system journal (what Services & Logs shows). Cleaning keeps the newest 100 MB of it; "
                     "Updates › Clean up can also limit its size for good.",
                     size - JOURNAL_KEEP, action="Keep only the newest 100 MB")


def _clean_journal(_item, _dev, task):
    return packages.trim_journal(task, "100M")


def _docker_bytes(text) -> int:
    """'1.234GB (12%)' from docker system df, in decimal units like docker's own."""
    m = re.match(r"\s*([\d.]+)\s*([kMGTP]?B)", text or "")
    if not m:
        return 0
    return int(float(m.group(1)) * 1000 ** "BkMGTP".index(m.group(2)[0]))


def _find_docker(dev, _stop):
    if not shutil.which("docker"):
        return None
    try:
        r = subprocess.run(["docker", "info", "--format", "{{.DockerRootDir}}"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0 or not _on(r.stdout.strip(), dev):
            return None
        r = subprocess.run(["docker", "system", "df", "--format", "{{json .}}"],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    size, parts = 0, []
    for line in r.stdout.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("Type") in ("Images", "Build Cache"):
            n = _docker_bytes(row.get("Reclaimable"))
            size += n
            if n:
                parts.append(f"{row['Type'].lower()}: {row.get('Reclaimable')}")
    if size >= MIN_ITEM:
        return _item("docker", "Docker images no container uses",
                     "Images no container uses, running or stopped, and the build cache. A stack that "
                     "needs one again downloads it when it starts.", size, examples=parts,
                     action="Remove unused images and the build cache")


def _clean_docker(_item, _dev, task):
    rc = run_command(task, ["docker", "image", "prune", "-af"], env=ENV)
    return run_command(task, ["docker", "builder", "prune", "-af"], env=ENV) or rc


def _unit(pid) -> str:
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            last = f.read().strip().rsplit("/", 1)[-1]
    except OSError:
        return ""
    return last if last.endswith(".service") else ""


def _find_open(dev, _stop):
    """Deleted files a program still has open: their space only comes back
    when it closes them, which is why df can say full when du doesn't."""
    seen, size, holders = set(), 0, {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fd in fds:
            p = f"/proc/{pid}/fd/{fd}"
            try:
                if not os.readlink(p).endswith(" (deleted)"):
                    continue
                st = os.stat(p)
            except OSError:
                continue
            if st.st_dev != dev or not stat.S_ISREG(st.st_mode) or st.st_nlink:
                continue
            if (st.st_dev, st.st_ino) not in seen:
                seen.add((st.st_dev, st.st_ino))
                size += st.st_blocks * 512
            try:
                with open(f"/proc/{pid}/comm") as f:
                    comm = f.read().strip()
            except OSError:
                comm = pid
            holders.setdefault(_unit(pid) or comm, set()).add(comm)
    if size < MIN_ITEM:
        return None
    units = sorted(u for u in holders if u.endswith(".service") and u != "thothnas.service")
    others = sorted(u for u in holders if u not in units)
    about = "Files that were deleted while a program still had them open, often a log. The space comes back when the program closes them."
    if others:
        about += f" Restart or stop {', '.join(others)} yourself to free the rest."
    return _item("open", "Deleted files still in use", about, size, len(seen),
                 [f"{u} ({', '.join(sorted(holders[u]))})" for u in sorted(holders)],
                 f"Restart {', '.join(units)} (anyone using them is disconnected for a moment)" if units else "",
                 units=units)


def _clean_open(item, _dev, task):
    units = [u for u in item.get("units", []) if re.match(r"^[\w@.:-]+\.service$", u) and u != "thothnas.service"]
    return run_command(task, ["systemctl", "restart", *units], env=ENV) if units else 0


SYSTEM_CHECKS = [_find_apt, _find_autoremove, _find_journal, _find_docker,
                 *[(lambda rule: lambda dev, stop: _find_files(rule, dev, stop))(r) for r in FILE_RULES]]


# --- Rules for every filesystem ---

def _reserved(fs):
    """ext filesystems keep 5% for root by default: useful on the system disk, wasted on a data disk."""
    if fs["fstype"] not in EXT_FS or os.path.realpath(fs["mountpoint"]) in SYSTEM_MOUNTS:
        return None
    if not fs["source"].startswith("/dev/"):
        return None
    v = os.statvfs(fs["mountpoint"])
    size = (v.f_bfree - v.f_bavail) * v.f_frsize
    if size >= 64 * MIN_ITEM:
        return _item("reserved", "Space kept for root",
                     f"{fs['fstype']} keeps part of every filesystem for root so the system can still work when "
                     "it's full. This one holds data, not the system, so that space can go to the files instead.",
                     size, action="Give the space to the files", device=fs["source"])


def _clean_reserved(item, _dev, task):
    device = item.get("device", "")
    try:
        disk = re.match(r"^/dev/[\w/.:-]+$", device) and stat.S_ISBLK(os.stat(device).st_mode)
    except OSError:
        disk = False
    if not disk:
        task.write(f"{device} is not a disk\n")
        return 1
    return run_command(task, ["tune2fs", "-m", "0", device], env=ENV)


def _walk(mount, dev, write, stop):
    """Recycle bins, Finder and Explorer leftovers and the largest files, in one
    pass over the filesystem; system folders are left to the rules above."""
    bins, junk, largest = [], [], []
    junk_size, count = 0, 0
    write(f"Looking through {mount}\n")
    for d, dirs, files in os.walk(mount):
        if stop():
            return None
        keep = []
        for x in dirs:
            p = os.path.join(d, x)
            if x in SKIP_DIRS or not _on(p, dev) or _protected(p):
                continue
            if TRASH_RE.match(x):
                size = n = 0
                for _p, st in _files([p], dev):
                    size += _used(st)
                    n += 1
                if n:
                    bins.append({"path": p, "size": size, "count": n})
                continue
            keep.append(x)
        dirs[:] = keep
        for name in files:
            p = os.path.join(d, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_dev != dev:
                continue
            count += 1
            if count % 100000 == 0:
                write(f"  {count} files so far\n")
            if name in JUNK:
                junk.append(p)
                junk_size += _used(st)
            elif st.st_size >= LARGE_MIN:
                entry = (st.st_size, p, st.st_mtime, st.st_nlink)
                (heapq.heappush if len(largest) < LARGEST else heapq.heappushpop)(largest, entry)
    write(f"{count} files looked at\n")
    items = []
    total = sum(b["size"] for b in bins)
    if bins and total:
        items.append(_item("trash", "Recycle bins",
                           "Deleted files kept in recycle bins: .recycle from shares, .Trash from desktops, "
                           "$RECYCLE.BIN from Windows. Emptying them removes those files for good.",
                           total, sum(b["count"] for b in bins),
                           [f"{b['path']} ({b['count']} files)" for b in sorted(bins, key=lambda b: -b["size"])[:10]],
                           f"Empty these {len(bins)} recycle bins", paths=[b["path"] for b in bins]))
    if junk:
        items.append(_item("junk", "Finder and Explorer leftovers",
                           "Folder view settings (.DS_Store) and thumbnail caches (Thumbs.db) that Macs and "
                           "Windows PCs leave in shared folders. They make them again when needed.",
                           junk_size, len(junk), junk[:5], f"Delete these {len(junk)} files", paths=junk))
    big = [{"path": p, "size": s, "mtime": m, "links": n} for s, p, m, n in sorted(largest, reverse=True)]
    return items, big


def _clean_trash(item, dev, task):
    failed = 0
    for b in item.get("paths", []):
        if not TRASH_RE.match(os.path.basename(b)) or not _on(b, dev) or not os.path.isdir(b):
            continue
        for e in os.scandir(b):
            try:
                if e.is_dir(follow_symlinks=False):
                    shutil.rmtree(e.path)
                else:
                    os.unlink(e.path)
            except OSError as err:
                failed += 1
                task.write(f"  {e.path}: {err.strerror}\n")
        task.write(f"  emptied {b}\n")
    return 1 if failed else 0


def _clean_junk(item, dev, task):
    failed = done = 0
    for p in item.get("paths", []):
        if task.cancelled:
            return 1
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if os.path.basename(p) not in JUNK or not stat.S_ISREG(st.st_mode) or st.st_dev != dev:
            continue
        try:
            os.unlink(p)
            done += 1
        except OSError as e:
            failed += 1
            task.write(f"  {p}: {e.strerror}\n")
    task.write(f"  {done} files deleted\n")
    return 1 if failed else 0


CLEANERS = {"apt": _clean_apt, "autoremove": _clean_autoremove, "journal": _clean_journal,
            "docker": _clean_docker, "open": _clean_open, "reserved": _clean_reserved,
            "trash": _clean_trash, "junk": _clean_junk,
            **{r: (lambda rule: lambda item, dev, task: _clean_files(rule, item, dev, task))(r) for r in FILE_RULES}}


# --- Scan and clean ---

def _load(mountpoint):
    with get_db() as conn:
        row = conn.execute("SELECT data FROM cleanup_scans WHERE mountpoint = ?", (mountpoint,)).fetchone()
    return json.loads(row["data"]) if row else None


def _save(mountpoint, data):
    with get_db() as conn:
        conn.execute("INSERT OR REPLACE INTO cleanup_scans (mountpoint, data) VALUES (?, ?)",
                     (mountpoint, json.dumps(data)))


def _fmt(n) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def scan(fs, task) -> int:
    try:
        lock = _lock()
    except RuntimeError as e:
        task.write(f"{e}\n")
        return 1
    try:
        dev, stop = fs["dev"], lambda: task.cancelled
        items = [i for i in (check(dev, stop) for check in SYSTEM_CHECKS) if i]
        items += filter(None, [_reserved(fs), _find_open(dev, stop)])
        found = _walk(fs["mountpoint"], dev, task.write, stop)
        if found is None or task.cancelled:
            task.write("Stopped\n")
            return 1
        items += found[0]
        items.sort(key=lambda i: -i["size"])
        freeable = sum(i["size"] for i in items if i["action"])
        _save(fs["mountpoint"], {"scanned": f"{datetime.now():%Y-%m-%d %H:%M}", "items": items,
                                 "largest": found[1], "freeable": freeable})
        for i in items:
            task.write(f"  {i['title']}: {_fmt(i['size'])}\n")
        task.write(f"About {_fmt(freeable)} could be freed\n")
        return 0
    finally:
        lock.close()


def clean(fs, ids, task) -> int:
    try:
        lock = _lock()
    except RuntimeError as e:
        task.write(f"{e}\n")
        return 1
    try:
        data = _load(fs["mountpoint"]) or {"items": []}
        before = shutil.disk_usage(fs["mountpoint"]).free
        failed, done = 0, set()
        for i in data["items"]:
            if i["id"] not in ids or not i["action"]:
                continue
            if task.cancelled:
                task.write("Stopped\n")
                failed += 1
                break
            task.write(f"{i['title']}\n")
            if CLEANERS[i["id"]](i, fs["dev"], task):
                failed += 1
            else:
                done.add(i["id"])
        data["items"] = [i for i in data["items"] if i["id"] not in done]
        data["freeable"] = sum(i["size"] for i in data["items"] if i["action"])
        _save(fs["mountpoint"], data)
        freed = shutil.disk_usage(fs["mountpoint"]).free - before
        task.write(f"{_fmt(max(freed, 0))} freed on {fs['mountpoint']}"
                   + ("; some things could not be cleaned, see above" if failed else "") + "\n")
        return 1 if failed else 0
    finally:
        lock.close()


# --- Routes ---

@cleanup_bp.route("/api/filesystems")
@login_required
def filesystems():
    with get_db() as conn:
        scans = {r[0]: r for r in conn.execute("SELECT mountpoint, json_extract(data, '$.scanned'), "
                                               "json_extract(data, '$.freeable') FROM cleanup_scans")}
    rows = []
    for f in _filesystems():
        s = scans.get(f["mountpoint"])
        rows.append({**{k: v for k, v in f.items() if k != "dev"},
                     "scanned": s[1] if s else "", "freeable": s[2] if s else 0})
    return jsonify({"filesystems": rows, "busy": _busy()})


@cleanup_bp.route("/api/results")
@login_required
def results():
    data = _load(request.args.get("mountpoint", ""))
    if not data:
        return jsonify({"scanned": "", "items": [], "largest": []})
    for i in data["items"]:
        i.pop("paths", None)
    data["largest"] = [f for f in data["largest"] if os.path.isfile(f["path"])]
    return jsonify(data)


def _requested_fs():
    d = request.get_json(silent=True) or {}
    fs = _fs(str(d.get("mountpoint", "")))
    if not fs:
        return None, d, (jsonify({"error": _("choose a mounted filesystem")}), 400)
    if _busy():
        return None, d, (jsonify({"error": _("a clean-up scan or clean-up is already running")}), 409)
    return fs, d, None


@cleanup_bp.route("/api/scan", methods=["POST"])
@login_required
def start_scan():
    fs, _d, err = _requested_fs()
    if err:
        return err
    return task_response(start_task(f"Look for things to clean on {fs['mountpoint']}", lambda task: scan(fs, task)))


@cleanup_bp.route("/api/clean", methods=["POST"])
@login_required
def start_clean():
    fs, d, err = _requested_fs()
    if err:
        return err
    ids = [str(x) for x in d.get("items") or [] if str(x) in CLEANERS]
    if not ids:
        return jsonify({"error": _("select at least one thing to clean")}), 400
    return task_response(start_task(f"Clean up {fs['mountpoint']}", lambda task: clean(fs, ids, task)))
