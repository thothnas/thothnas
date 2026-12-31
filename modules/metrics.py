#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""System history for the dashboard graphs. A thread in the server takes a
sample every STEP seconds into metrics_samples and keeps KEEP_DAYS of them;
/api/system/history averages them into at most MAX_POINTS buckets for a range.
Rates (network, disk) are averages over the whole step, from the change in
the kernel's counters. While ThothNAS isn't running nothing is sampled, and
the graphs show a gap.
The Write cache page graphs what reaches the system disk next to what the
cache takes in; the system disk is sampled even while the cache is off, so the
graph shows the difference it makes."""

import logging
import os
import threading
import time

import psutil
from flask import Blueprint, jsonify, request

from auth import login_required
from db import get_db

logger = logging.getLogger(__name__)
metrics_bp = Blueprint("metrics", __name__)

STEP = 60
KEEP_DAYS = 8
MAX_POINTS = 360
RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400}
FIELDS = ("cpu", "mem", "load1", "net_rx", "net_tx", "disk_read", "disk_write", "sys_write", "wc_write", "wc_held")
# Folders whose disks count as the system disk: the cache holds folders in /var
SYSTEM_PATHS = ("/", "/var")

_started = False


def _physical_nics():
    """Interfaces backed by a device, so bridges, VM taps and container
    veths don't count the same traffic twice."""
    return {n for n in psutil.net_io_counters(pernic=True) if os.path.exists(f"/sys/class/net/{n}/device")}


def _physical_disks():
    """Whole disks only: partitions, device-mapper and md devices would count
    the same reads and writes again."""
    return {d for d in os.listdir("/sys/block") if os.path.exists(f"/sys/block/{d}/device")}


def _whole_disks(sysdir):
    """The whole disks under a block device's /sys directory: a partition's
    disk, and the disks below device-mapper (LUKS, LVM) and md devices."""
    if os.path.exists(os.path.join(sysdir, "partition")):
        return {os.path.basename(os.path.dirname(sysdir))}
    slaves = os.path.join(sysdir, "slaves")
    names = os.listdir(slaves) if os.path.isdir(slaves) else []
    if not names:
        return {os.path.basename(sysdir)}
    return set().union(*(_whole_disks(os.path.realpath(os.path.join(slaves, n))) for n in names))


def _system_disks():
    """The disks holding SYSTEM_PATHS. A btrfs subvolume has a device number
    of its own, so the mount's device is used; ZFS has none and gives nothing."""
    parts = psutil.disk_partitions(all=True)
    out = set()
    for path in SYSTEM_PATHS:
        mount = max((p for p in parts if path == p.mountpoint or path.startswith(p.mountpoint.rstrip("/") + "/")),
                    key=lambda p: len(p.mountpoint), default=None)
        if not mount or not mount.device.startswith("/dev/"):
            continue
        try:
            rdev = os.stat(mount.device).st_rdev
        except OSError:
            continue
        sysdir = os.path.realpath(f"/sys/dev/block/{os.major(rdev)}:{os.minor(rdev)}")
        if os.path.isdir(sysdir):
            out |= _whole_disks(sysdir)
    return out


def _write_cache():
    try:
        from modules import writecache
        return writecache.sample()
    except Exception as e:   # not installed, or a workspace in the middle of a change
        logger.debug(f"write cache sample failed: {e}")
        return None


def _counters():
    nics, disks, system = _physical_nics(), _physical_disks(), _system_disks()
    net = psutil.net_io_counters(pernic=True)
    io = psutil.disk_io_counters(perdisk=True) or {}
    return (time.monotonic(),
            sum(net[n].bytes_recv for n in nics if n in net), sum(net[n].bytes_sent for n in nics if n in net),
            sum(io[d].read_bytes for d in disks if d in io), sum(io[d].write_bytes for d in disks if d in io),
            sum(io[d].write_bytes for d in system if d in io) if system & set(io) else None,
            _write_cache())


def _sample(prev):
    now = _counters()
    dt = max(now[0] - prev[0], 1e-6)
    # Counters can go backwards when a device goes away; that's not traffic
    rate = lambda i: max(0.0, (now[i] - prev[i]) / dt)
    row = {
        "cpu": psutil.cpu_percent(interval=None),
        "mem": psutil.virtual_memory().percent,
        "load1": os.getloadavg()[0],
        "net_rx": rate(1), "net_tx": rate(2), "disk_read": rate(3), "disk_write": rate(4),
        "sys_write": rate(5) if now[5] is not None and prev[5] is not None else None,
        "wc_write": None, "wc_held": None,
    }
    wc, was = now[6], prev[6]
    if wc:
        row["wc_held"] = wc["held"]
        if was and wc["written"] is not None and was["written"] is not None:
            row["wc_write"] = max(0.0, (wc["written"] - was["written"]) / dt)
        elif was:
            # Nothing counts writes to RAM or a folder: what the cache grew by
            # is the least that was written (a flush empties it again)
            row["wc_write"] = max(0.0, (wc["held"] - was["held"]) / dt)
    return now, row


def _store(row):
    with get_db() as conn:
        conn.execute(f"INSERT OR REPLACE INTO metrics_samples (ts, {', '.join(FIELDS)}) "
                     f"VALUES (?, {', '.join('?' * len(FIELDS))})",
                     (int(time.time()), *(row[f] for f in FIELDS)))


def _prune():
    with get_db() as conn:
        conn.execute("DELETE FROM metrics_samples WHERE ts < ?", (int(time.time()) - KEEP_DAYS * 86400,))


def _run():
    psutil.cpu_percent(interval=None)   # the first call only sets the baseline
    prev, last_prune = _counters(), 0
    while True:
        time.sleep(STEP - time.time() % STEP)   # on the minute, so samples line up
        try:
            prev, row = _sample(prev)
            _store(row)
            if time.time() - last_prune > 3600:
                _prune()
                last_prune = time.time()
        except Exception as e:
            logger.warning(f"metrics sample failed: {e}")


def start_sampler():
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_run, name="metrics", daemon=True).start()


def history(span, now=None):
    """Bucket averages over the last `span` seconds. A bucket without samples
    is None, so the graph breaks there instead of drawing across the gap."""
    now = int(now or time.time())
    # Whole sampling steps per bucket, about MAX_POINTS buckets
    step = STEP * max(1, -(-span // (MAX_POINTS * STEP)))
    start = now - span
    first = start - start % step
    with get_db() as conn:
        rows = conn.execute(
            f"SELECT (ts - ?) / ? AS b, {', '.join(f'AVG({f})' for f in FIELDS)} "
            f"FROM metrics_samples WHERE ts >= ? AND ts <= ? GROUP BY b",
            (first, step, first, now)).fetchall()
    n = (now - first) // step + 1
    series = {f: [None] * n for f in FIELDS}
    for r in rows:
        b = r[0]
        if 0 <= b < n:
            for i, f in enumerate(FIELDS):
                series[f][b] = None if r[i + 1] is None else round(r[i + 1], 3)
    return {"start": first, "step": step, "points": n, "series": series}


@metrics_bp.route("/history")
@login_required
def api_history():
    span = RANGES.get(request.args.get("range", "1h"))
    if not span:
        return jsonify({"error": "range is one of " + ", ".join(RANGES)}), 400
    out = history(span)
    out["cpus"] = psutil.cpu_count() or 1
    return jsonify(out)
