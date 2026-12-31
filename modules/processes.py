#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Processes: a live view like top, with each process's disk reads and
writes, and disk activity (operations per second, throughput, wait time and
how busy each disk is), with ending, pausing and priority changes.

Rates come from the change in the kernel's counters since the previous
sample. Samples are shared by every open page and taken at most once per
MIN_STEP seconds, so two pages polling at once don't shorten the interval
to nothing."""

import os
import signal
import socket
import threading
import time

import psutil
from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from i18n import gettext as _
from modules.services import NO_STOP

processes_bp = Blueprint("processes", __name__)

MIN_STEP = 1.0
# A sample older than this is only a new baseline: a rate averaged over minutes
# of nobody watching would show nothing useful
MAX_STEP = 30.0
SIGNALS = {"term": signal.SIGTERM, "kill": signal.SIGKILL, "stop": signal.SIGSTOP, "cont": signal.SIGCONT}
ATTRS = ["pid", "ppid", "name", "username", "status", "cpu_percent", "memory_info", "num_threads",
         "nice", "create_time", "cmdline"]
# psutil leaves io_counters out on kernels built without per-task I/O
# accounting (no /proc/<pid>/io), and as_dict refuses an attribute it lacks
if hasattr(psutil.Process, "io_counters"):
    ATTRS.append("io_counters")
CMD_MAX = 500

_lock = threading.Lock()
_procs = {"t": 0.0, "io": {}, "data": None}
_disks = {"t": 0.0, "io": {}, "data": None}
_cpu = {"times": None}


def _unit(pid) -> str:
    """The systemd unit a process runs in, from its cgroup path."""
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            path = f.read().split("::", 1)[-1].strip()
    except OSError:
        return ""
    for part in reversed(path.split("/")):
        if part.endswith((".service", ".scope")):
            return part
    return ""


def _kernel_thread(p) -> bool:
    return p["pid"] == 2 or p["ppid"] == 2


def _busy(a, b, field="busy"):
    """Percent of the time between two cpu_times samples spent busy (or in
    I/O wait)."""
    total = sum(b) - sum(a)
    if total <= 0:
        return 0.0
    wait = getattr(b, "iowait", 0) - getattr(a, "iowait", 0)
    part = wait if field == "iowait" else total - (b.idle - a.idle) - wait
    return round(max(0.0, min(100.0, 100 * part / total)), 1)


def _summary():
    """CPU per core since the previous sample. Our own delta, since psutil's
    interval-less cpu_percent keeps its state per thread and every request
    runs in a new one."""
    now = psutil.cpu_times(percpu=True)
    prev, _cpu["times"] = _cpu["times"], now
    if not prev or len(prev) != len(now):
        prev = now
    mem, swap = psutil.virtual_memory(), psutil.swap_memory()
    return {
        "cores": [_busy(a, b) for a, b in zip(prev, now)],
        "iowait": round(sum(_busy(a, b, "iowait") for a, b in zip(prev, now)) / len(now), 1),
        "load": os.getloadavg(), "uptime": int(time.time() - psutil.boot_time()),
        "mem": {"total": mem.total, "used": mem.used, "available": mem.available,
                "cache": getattr(mem, "buffers", 0) + getattr(mem, "cached", 0)},
        "swap": {"total": swap.total, "used": swap.used},
    }


def _sample_processes():
    now = time.monotonic()
    elapsed = now - _procs["t"]
    total_mem = psutil.virtual_memory().total
    io_prev, io_now, out = _procs["io"], {}, []
    for proc in psutil.process_iter(ATTRS, ad_value=None):
        p = proc.info
        key = (p["pid"], p["create_time"])
        io = p.pop("io_counters", None)
        read = write = None
        if io is not None:
            io_now[key] = (io.read_bytes, io.write_bytes)
            if key in io_prev and elapsed <= MAX_STEP:
                read = max(0, io.read_bytes - io_prev[key][0]) / elapsed
                write = max(0, io.write_bytes - io_prev[key][1]) / elapsed
        mi = p.pop("memory_info")
        cmd = " ".join(p.pop("cmdline") or [])
        p.update({
            "rss": mi.rss if mi else 0,
            "mem_percent": round(100 * mi.rss / total_mem, 1) if mi else 0.0,
            "cpu_percent": round(p["cpu_percent"] or 0.0, 1),
            "cmd": cmd[:CMD_MAX], "kernel": _kernel_thread(p),
            "unit": "" if _kernel_thread(p) else _unit(p["pid"]),
            "read": read, "write": write, "user": p.pop("username") or "",
        })
        out.append(p)
    _procs.update(t=now, io=io_now)
    return {"summary": _summary(), "processes": out}


def _dm_name(dev) -> str:
    try:
        with open(f"/sys/block/{dev}/dm/name") as f:
            return f.read().strip()
    except OSError:
        return ""


def _read(path) -> str:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def _disk_kind(dev) -> str:
    if os.path.exists(f"/sys/block/{dev}/device"):
        return "disk"
    if dev.startswith("md"):
        return "raid"
    if dev.startswith("dm-"):
        return "volume"
    if dev.startswith("zd"):
        return "zvol"
    return ""


def _sample_disks():
    """Whole block devices: disks, plus RAID arrays, LVM/encrypted volumes and
    ZFS volumes for the page to show if asked. Loop, RAM and CD devices are
    left out."""
    now = time.monotonic()
    elapsed = now - _disks["t"]
    counters = psutil.disk_io_counters(perdisk=True, nowrap=True) or {}
    prev, out = _disks["io"], []
    for dev in sorted(os.listdir("/sys/block")):
        kind = _disk_kind(dev)
        io = counters.get(dev)
        if not kind or io is None:
            continue
        p = prev.get(dev) if elapsed <= MAX_STEP else None
        d = lambda f: max(0, getattr(io, f, 0) - getattr(p, f, 0))
        row = {"name": dev, "kind": kind, "label": _dm_name(dev) if kind == "volume" else "",
               "model": _read(f"/sys/block/{dev}/device/model"),
               "size": int(_read(f"/sys/block/{dev}/size") or 0) * 512,
               "rotational": _read(f"/sys/block/{dev}/queue/rotational") == "1"}
        if p:
            ops_r, ops_w = d("read_count"), d("write_count")
            row.update({
                "read_iops": ops_r / elapsed, "write_iops": ops_w / elapsed,
                "read_bps": d("read_bytes") / elapsed, "write_bps": d("write_bytes") / elapsed,
                # Average time an operation took, queueing included
                "read_ms": d("read_time") / ops_r if ops_r else 0.0,
                "write_ms": d("write_time") / ops_w if ops_w else 0.0,
                "busy": min(100.0, 100 * d("busy_time") / 1000 / elapsed),
            })
        out.append(row)
    _disks.update(t=now, io=counters)
    return out


def _cached(state, sample):
    with _lock:
        if state["data"] is None or time.monotonic() - state["t"] >= MIN_STEP:
            state["data"] = sample()
        return state["data"]


# --- Routes ---

@processes_bp.route("/")
@login_required
def index():
    return render_template("processes/index.html")


@processes_bp.route("/api/processes")
@login_required
def list_processes():
    return jsonify({**_cached(_procs, _sample_processes), "self": os.getpid()})


@processes_bp.route("/api/disks")
@login_required
def list_disks():
    return jsonify({"disks": _cached(_disks, _sample_disks)})


def _process(pid, started):
    """The process, if it's still the one the page showed: a PID can be
    reused by a new process once the old one ends."""
    try:
        proc = psutil.Process(pid)
        if started is not None and abs(proc.create_time() - float(started)) > 0.01:
            raise psutil.NoSuchProcess(pid)
        return proc
    except (psutil.NoSuchProcess, TypeError, ValueError):
        return None


def _guard(proc, action):
    if proc.pid == 1:
        return _("This is the system's first process (systemd); ending it would stop the whole system.")
    if proc.pid == 2 or proc.ppid() == 2:
        return _("This is part of the kernel and can't be ended or changed.")
    if proc.pid == os.getpid():
        return _("This is ThothNAS itself. Restart it on the Services & Logs page instead.")
    if action == "stop" and _unit(proc.pid) in NO_STOP:
        return _("This process belongs to %(unit)s, which is needed to reach or run this system; pausing it could "
                 "lock you out.", unit=_unit(proc.pid))
    return ""


@processes_bp.route("/api/processes/<int:pid>")
@login_required
def process_detail(pid):
    proc = _process(pid, request.args.get("started"))
    if not proc:
        return jsonify({"error": _("that process has ended")}), 404
    out = {"pid": pid}
    with proc.oneshot():
        for key, fn in (("exe", proc.exe), ("cwd", proc.cwd), ("cmdline", proc.cmdline), ("user", proc.username),
                        ("status", proc.status), ("started", proc.create_time), ("nice", proc.nice),
                        ("threads", proc.num_threads), ("fds", proc.num_fds), ("ppid", proc.ppid)):
            try:
                out[key] = fn()
            except (psutil.AccessDenied, psutil.ZombieProcess, psutil.NoSuchProcess):
                out[key] = None
        try:
            io = proc.io_counters()
            out["io"] = {"read": io.read_bytes, "write": io.write_bytes}
        except (psutil.AccessDenied, psutil.ZombieProcess, psutil.NoSuchProcess, AttributeError):
            out["io"] = None
    try:
        out["parent"] = psutil.Process(out["ppid"]).name() if out.get("ppid") else ""
    except psutil.Error:
        out["parent"] = ""
    try:
        out["children"] = len(proc.children())
        conns = proc.net_connections(kind="inet")
        out["listening"] = sorted({f"{c.laddr.port}/{'tcp' if c.type == socket.SOCK_STREAM else 'udp'}" for c in conns
                                   if c.laddr and (c.status == psutil.CONN_LISTEN or c.type == socket.SOCK_DGRAM)})
    except psutil.Error:
        out["children"], out["listening"] = 0, []
    out["unit"] = _unit(pid)
    return jsonify(out)


@processes_bp.route("/api/processes/<int:pid>/signal", methods=["POST"])
@login_required
def send_signal(pid):
    d = request.get_json(silent=True) or {}
    action = d.get("signal")
    if action not in SIGNALS:
        return jsonify({"error": _("unknown action")}), 400
    proc = _process(pid, d.get("started"))
    if not proc:
        return jsonify({"error": _("that process has already ended")}), 404
    err = _guard(proc, action)
    if err:
        return jsonify({"error": err}), 400
    try:
        proc.send_signal(SIGNALS[action])
    except psutil.NoSuchProcess:
        return jsonify({"error": _("that process has already ended")}), 404
    except psutil.Error as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"ok": True})


@processes_bp.route("/api/processes/<int:pid>/nice", methods=["POST"])
@login_required
def set_nice(pid):
    d = request.get_json(silent=True) or {}
    try:
        value = int(d.get("nice"))
    except (TypeError, ValueError):
        return jsonify({"error": _("priority is a number from -20 to 19")}), 400
    if not -20 <= value <= 19:
        return jsonify({"error": _("priority is a number from -20 to 19")}), 400
    proc = _process(pid, d.get("started"))
    if not proc:
        return jsonify({"error": _("that process has already ended")}), 404
    err = _guard(proc, "nice")
    if err:
        return jsonify({"error": err}), 400
    try:
        proc.nice(value)
    except psutil.NoSuchProcess:
        return jsonify({"error": _("that process has already ended")}), 404
    except psutil.Error as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"ok": True})
