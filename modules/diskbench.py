#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Storage › Disks › Speed: measures how fast a folder's filesystem or a whole
disk reads and writes, with fio. A folder test writes a scratch file there
and removes it afterwards; a disk test only reads, so it's safe on a disk in
use. Results are kept so disks, filesystems and settings can be compared."""

import json
import os
import re
import secrets
from datetime import datetime

from flask import Blueprint, jsonify, redirect, request, url_for

from auth import is_admin, login_required
from db import get_db
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from modules import svc
from tasks import run_command, start_task, task_response

diskbench_bp = Blueprint("diskbench", __name__)

# A folder test works in a new folder of its own, root's and closed to
# everyone else, reached through a descriptor (/proc/self/fd/N): a file name
# in a folder others can write could be a symlink planted to make fio
# overwrite something as root, and renaming the folder can't redirect it
WORK_PREFIX = ".thothnas-speedtest-"
TEST_FILE = "speedtest.tmp"
SIZES = (256, 1024, 4096)          # MB of the scratch file
DURATIONS = (5, 15, 30)            # seconds per pattern
# key, label, fio rw, block size, queue depth; CrystalDiskMark-like
PATTERNS = [
    ("seqwrite", N_("Sequential write"), "write", "1M", 8),
    ("seqread", N_("Sequential read"), "read", "1M", 8),
    ("randwrite", N_("Random write 4K"), "randwrite", "4k", 32),
    ("randread", N_("Random read 4K"), "randread", "4k", 32),
]
SKIP = ("zram", "loop", "ram", "sr", "nbd", "zd")
FORBIDDEN = ("/proc", "/sys", "/dev", "/run")


FEATURE = register(Feature(
    id="diskbench", name=N_("Disk speed"), section=N_("Storage"), icon="fa fa-gauge-high",
    description=N_("Measure how fast disks and folders read and write."),
    packages=["fio"],
    install_recommends=False,
    lives_on=N_("Storage › Disks"),
))
guard_blueprint(diskbench_bp, "diskbench", api_only=True)


def disks() -> list:
    """Whole disks a read-only test can run on."""
    rc, out, _x = svc.capture(["lsblk", "-J", "-b", "-d", "-o", "NAME,PATH,TYPE,SIZE,MODEL,ROTA,TRAN"])
    try:
        found = json.loads(out).get("blockdevices", []) if rc == 0 else []
    except ValueError:
        found = []
    return [{"path": d["path"], "size": int(d.get("size") or 0), "model": (d.get("model") or "").strip(),
             "rotational": str(d.get("rota")) in ("1", "True", "true"), "usb": d.get("tran") == "usb"}
            for d in found if d.get("type") == "disk" and d.get("path")
            and not (d.get("name") or "").startswith(SKIP) and int(d.get("size") or 0) > 0]


def fio_name(path) -> str:
    """fio splits --filename at colons (several files); escape them."""
    return path.replace("\\", "\\\\").replace(":", "\\:")


def fio_cmd(target, rw, bs, depth, seconds, size_mb=0, direct=True, readonly=False) -> list:
    cmd = ["fio", "--name=speedtest", f"--filename={fio_name(target)}", f"--rw={rw}", f"--bs={bs}",
           f"--iodepth={depth}", "--ioengine=libaio", f"--direct={1 if direct else 0}", f"--runtime={seconds}",
           "--time_based", "--ramp_time=2", "--group_reporting", "--output-format=json"]
    if size_mb:
        cmd.append(f"--size={size_mb}M")
    if readonly:
        cmd.append("--readonly")
    return cmd


def parse(out, rw) -> dict:
    """{mbps, iops, latency_ms} from fio's JSON, which may follow warnings."""
    start = out.find("{")
    if start < 0:
        raise ValueError(_("fio gave no result"))
    try:
        job = json.loads(out[start:])["jobs"][0]
    except (ValueError, KeyError, IndexError):
        raise ValueError(_("fio's result couldn't be read"))
    side = job["write" if "write" in rw else "read"]
    lat = (side.get("clat_ns") or side.get("lat_ns") or {}).get("mean") or 0
    return {"mbps": round(side.get("bw_bytes", 0) / 1e6, 1), "iops": round(side.get("iops", 0)),
            "latency_ms": round(lat / 1e6, 3)}


def direct_io_works(dir_fd) -> bool:
    """Whether the filesystem takes O_DIRECT (ZFS before 2.3 doesn't); without
    it, results include the page cache. Tried in the test's own folder."""
    try:
        fd = os.open("probe", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_DIRECT", 0), 0o600,
                     dir_fd=dir_fd)
        os.close(fd)
        return True
    except OSError:
        return False
    finally:
        try:
            os.unlink("probe", dir_fd=dir_fd)
        except OSError:
            pass


def check_folder(path, size_mb) -> str:
    """Why a folder test can't run there, or ""."""
    if not path.startswith("/") or "\n" in path or not os.path.isdir(path):
        return _("choose a folder that exists")
    real = os.path.realpath(path)
    if any(svc.inside(real, f) for f in FORBIDDEN):
        return _("choose a folder on a disk, not a system folder")
    try:
        st = os.statvfs(real)
    except OSError as e:
        return _("can't read the free space there: %(reason)s", reason=e)
    if st.f_bavail * st.f_frsize < size_mb * 1.1 * 1048576:
        return _("there isn't %(size)s MB of free space there for the test file", size=size_mb)
    return ""


def held_folder_error(fd, size_mb, roots=None) -> str:
    """check_folder again, on the folder the test holds open: between the
    request and the test, someone who can write its parent could have put a
    symlink to another place in its stead. roots: the folders allowed (a
    role's data folders), None for any."""
    try:
        real = os.readlink(f"/proc/self/fd/{fd}")
        st = os.fstatvfs(fd)
    except OSError as e:
        return _("can't read the folder: %(reason)s", reason=e.strerror or e)
    if any(svc.inside(real, f) for f in FORBIDDEN):
        return _("choose a folder on a disk, not a system folder")
    if roots is not None and not any(svc.inside(real, r) for r in roots):
        return _("choose a folder in %(folders)s", folders=', '.join(roots))
    if st.f_bavail * st.f_frsize < size_mb * 1.1 * 1048576:
        return _("there isn't %(size)s MB of free space there for the test file", size=size_mb)
    return ""


def run_test(task, kind, target, size_mb, seconds, description="", roots=None) -> int:
    """Each pattern in turn; the result is saved when all of them ran."""
    with svc.JobLock("diskbench") as lock:
        if not lock.acquired:
            task.write("Another speed test is running; wait for it to finish\n")
            return 1
        folder = kind == "folder"
        tfd, work, dfd, test_file, direct = None, None, None, target, True
        if folder:
            try:
                tfd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
                why = held_folder_error(tfd, size_mb, roots)
                if why:
                    task.write(f"Can't test {target}: {why}\n")
                    os.close(tfd)
                    return 1
                work = WORK_PREFIX + secrets.token_hex(6)
                os.mkdir(work, 0o700, dir_fd=tfd)
                dfd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=tfd)
            except OSError as e:
                task.write(f"Couldn't make the test's folder in {target}: {e.strerror or e}\n")
                if tfd is not None:
                    if work:
                        try:
                            os.rmdir(work, dir_fd=tfd)
                        except OSError:
                            pass
                    os.close(tfd)
                return 1
            test_file = f"/proc/self/fd/{dfd}/{TEST_FILE}"
            direct = direct_io_works(dfd)
        if not direct:
            task.write("This filesystem doesn't take direct I/O, so the results include the memory cache "
                       "and are higher than the disks alone.\n")
        cached = svc.write_cached(target) if folder else ""
        if cached:
            task.write(f"{cached} is kept in memory by the write cache: writes measure memory, not the disk.\n")
        results, rc = {}, 0
        patterns = [p for p in PATTERNS if folder or "write" not in p[2]]
        try:
            for i, (key, label, rw, bs, depth) in enumerate(patterns):
                task.set_progress("speed", label=label, current=i, total=len(patterns))
                task.write(f"\n{label} ({bs} blocks, queue depth {depth}, {seconds} s)\n")
                out = []
                rc = run_command(task, fio_cmd(test_file, rw, bs, depth, seconds, size_mb if folder else 0,
                                               direct, readonly=not folder),
                                 lines=lambda line: out.append(line) and None, timeout=seconds + 600,
                                 pass_fds=(dfd,) if folder else ())
                if rc:
                    task.write("".join(l for l in out if not l.lstrip().startswith(("{", "}", '"')))[-2000:])
                    task.write(f"fio failed (exit code {rc})\n")
                    break
                try:
                    results[key] = parse("".join(out), rw)
                except ValueError as e:
                    task.write(f"{e}\n")
                    rc = 1
                    break
                r = results[key]
                task.write(f"  {r['mbps']} MB/s, {r['iops']} IOPS, {r['latency_ms']} ms per request\n")
        finally:
            if folder:
                try:
                    os.unlink(TEST_FILE, dir_fd=dfd)
                except OSError:
                    pass
                os.close(dfd)
                try:
                    os.rmdir(work, dir_fd=tfd)
                except OSError:
                    pass
                os.close(tfd)
        task.set_progress("speed", current=len(results), total=len(patterns), state="failed" if rc else "done")
        if rc:
            return rc
        with get_db() as conn:
            conn.execute("INSERT INTO diskbench_results (created, target, kind, description, size_mb, seconds, "
                         "cached, results) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         (f"{datetime.now():%Y-%m-%d %H:%M:%S}", target, kind, description,
                          size_mb if folder else None, seconds, 1 if (not direct or cached) else 0,
                          json.dumps(results)))
        return 0


def _history() -> list:
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM diskbench_results ORDER BY id DESC LIMIT 200")]
    for r in rows:
        try:
            r["results"] = json.loads(r["results"] or "{}")
        except ValueError:
            r["results"] = {}
    return rows


# --- Routes ---

@diskbench_bp.route("/")
@login_required
def index():
    """The page is a tab of Storage › Disks now; old links still work."""
    return redirect(url_for("disks.index") + "#tab-speed")


@diskbench_bp.route("/api/state")
@login_required
def state():
    return jsonify({"disks": disks(), "history": _history(), "sizes": SIZES, "durations": DURATIONS,
                    "patterns": [{"key": p[0], "label": _(p[1])} for p in PATTERNS]})


@diskbench_bp.route("/api/run", methods=["POST"])
@login_required
def run():
    d = request.get_json(silent=True) or {}
    kind = d.get("kind")
    roots = None
    try:
        size_mb, seconds = int(d.get("size_mb") or 1024), int(d.get("seconds") or 15)
    except (TypeError, ValueError):
        return jsonify({"error": _("size and duration are numbers")}), 400
    if size_mb not in SIZES or seconds not in DURATIONS:
        return jsonify({"error": _("choose the size and duration from the lists")}), 400
    if kind == "folder":
        target = os.path.normpath(str(d.get("target") or ""))
        why = check_folder(target, size_mb)
        if why:
            return jsonify({"error": why}), 400
        if not is_admin():
            # A role (modules/roles.py) tests the data folders only (checked
            # again by the test on the folder it holds)
            from modules.filebrowser import USER_ROOTS
            roots = list(USER_ROOTS)
            if not any(svc.inside(os.path.realpath(target), r) for r in roots):
                return jsonify({"error": _("choose a folder in %(folders)s", folders=', '.join(roots))}), 400
        description = ""
    elif kind == "disk":
        target = str(d.get("target") or "")
        match = next((x for x in disks() if x["path"] == target), None)
        if not match:
            return jsonify({"error": _("choose a disk from the list")}), 400
        description = " · ".join(filter(None, [match["model"], f"{match['size'] / 1e9:.0f} GB"]))
    else:
        return jsonify({"error": _("choose a folder or a disk to test")}), 400
    if not re.match(r"^/[^\x00-\x1f]*$", target):
        return jsonify({"error": _("that path can't be tested")}), 400
    return task_response(start_task(f"Speed test of {target}",
                                    lambda task: run_test(task, kind, target, size_mb, seconds, description,
                                                                         roots)))


@diskbench_bp.route("/api/results/<int:result_id>", methods=["DELETE"])
@login_required
def delete_result(result_id):
    with get_db() as conn:
        conn.execute("DELETE FROM diskbench_results WHERE id = ?", (result_id,))
    return jsonify({"ok": True})
