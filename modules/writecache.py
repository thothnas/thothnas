#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Write cache: busy system folders (logs, apt's caches...) kept in memory
and written to disk now and then, so an SD card, USB stick or small SSD
holding the system wears out more slowly.

bin/tn-writecache does the work: it mounts an overlay over each folder, its
changes going to RAM (tmpfs or compressed zram) or a folder on a data disk,
and on a flush writes the changes of 'flush' folders back and drops the rest.
tn-writecache.service mounts them at boot and flushes at shutdown; flushes
on a schedule run through cron. This module writes its settings to
/etc/thothnas/writecache.json, the unit and the journald drop-in.

Backups never go into a cached folder: see svc.backup_dest_error().
"""

import json
import os
import re
import shutil
import subprocess

import psutil
from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from features import BIN_DIR, Feature, guard_blueprint, register
from i18n import N_, gettext as _
from modules import notify, svc
from restore import register_apply
from scheduler import sync_cron
from tasks import run_command, start_task, task_response

writecache_bp = Blueprint("writecache", __name__)

SERVICE = "tn-writecache.service"
UNIT_FILE = f"/etc/systemd/system/{SERVICE}"
TOOL = os.path.join(BIN_DIR, "tn-writecache")
CONFIG = "/etc/thothnas/writecache.json"
LOG_FILE = "/var/log/thothnas-writecache.log"
JOURNALD_CONF = "/etc/systemd/journald.conf.d/50-thothnas-writecache.conf"
RAM_ROOT = "/run/tn-writecache"
# systemd's mount unit for the RAM workspace (systemd-escape --path): ordered
# before the service, so at shutdown it's unmounted only after the last flush
RAM_DROPIN = "/etc/systemd/system/run-tn\\x2dwritecache.mount.d/10-before-setup.conf"

PREFIX = "writecache_"
DEFAULT_PATHS = [
    {"path": "/var/log", "policy": "flush"},
    {"path": "/var/tmp", "policy": "drop"},
    {"path": "/var/cache/apt/archives", "policy": "drop"},
    {"path": "/var/lib/apt/lists", "policy": "drop"},
    {"path": "/var/lib/dpkg/updates", "policy": "flush"},
    {"path": "/var/cache/samba", "policy": "drop"},
]
DEFAULTS = {"enabled": "0", "backing": "tmpfs", "tmpfs_size": "25%", "zram_size": "512M", "zram_algo": "zstd",
            "folder": "", "journald": "auto", "flush_on_boot": "0", "flush_on_shutdown": "1",
            "rotate_on_shutdown": "1", "flush_hourly": "0", "flush_daily": "0", "daily_time": "03:45",
            "rotate_on_daily": "1", "paths": json.dumps(DEFAULT_PATHS), "services": "[]"}
BACKINGS = ("tmpfs", "zram", "path")
JOURNALD = ("auto", "volatile", "persistent")
POLICIES = ("flush", "drop")
ACTIONS = ("reload", "restart", "stopstart", "reloaddaily", "restartdaily", "stopdailystart")
TMPFS_SIZE_RE = re.compile(r"^([1-9]\d{0,5}[MG]|([1-9]|[1-8]\d|90)%)$")
ZRAM_SIZE_RE = re.compile(r"^[1-9]\d{0,5}[MG]$")
ALGO_RE = re.compile(r"^[a-z0-9-]{1,16}$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
PATH_RE = re.compile(r"^/var/[A-Za-z0-9._@+/-]+$")
OWNER_RE = re.compile(r"^([a-z_][a-z0-9_.-]*)?(:[a-z_][a-z0-9_.-]*)?$")
MODE_RE = re.compile(r"^0?[0-7]{3,4}$")
UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,128}$")
# ThothNAS's own state and dpkg's database: never cached, nor anything holding them
PROTECTED = ("/var/lib/thothnas", "/var/lib/thothnas-share", "/var/lib/thothnas-microvm",
             "/var/spool/thothnas-notify", "/var/lib/dpkg")
# dpkg's journal of the running transaction, cached by default
DPKG_UPDATES = "/var/lib/dpkg/updates"
# Can't hold an overlay's upper and work directories
BAD_FS = ("vfat", "exfat", "ntfs", "ntfs3", "nfs", "nfs4", "cifs", "smb3", "overlay", "tmpfs", "squashfs")
# apply() returns this when the old cache couldn't be taken down, so nothing changed
KEPT = 2


def _installed(pkg) -> bool:
    r = subprocess.run(["dpkg-query", "-W", "-f=${Status}", pkg], capture_output=True, text=True)
    return r.returncode == 0 and "install ok installed" in r.stdout


def _unavailable() -> str:
    other = next((p for p in ("log2ram", "folder2ram") if _installed(p)), "")
    if other:
        return _("%(name)s is installed and does the same job; remove it first", name=other)
    # DietPi-RAMlog: a tmpfs from fstab, cleared every hour
    r = subprocess.run(["findmnt", "-n", "-o", "FSTYPE", "/var/log"], capture_output=True, text=True)
    if r.stdout.strip() == "tmpfs":
        if svc.dietpi():
            return _("DietPi-RAMlog already keeps /var/log in memory; to use the write cache instead, "
                     "set Log System to None or Full in dietpi-software, then restart the NAS")
        return _("/var/log is already kept in memory (a tmpfs); take it out of /etc/fstab first")
    return ""


def _in_use() -> str:
    return _("the write cache is on; turn it off first") if svc.active(SERVICE) else ""


FEATURE = register(Feature(
    id="writecache", name=N_("Write cache"), section=N_("System"), icon="fa fa-memory",
    description=N_("Keep logs and other busy system folders in memory and write them to disk now and then, "
                   "so an SD card, USB stick or small SSD holding the system lasts longer."),
    packages=["rsync", "psmisc"],
    daemons=[SERVICE],
    install_recommends=False,
    host_only=N_("to mount over the system's own folders"),
    in_use=_in_use,
    unavailable=_unavailable,
))
guard_blueprint(writecache_bp, "writecache")


def _settings():
    return svc.settings(PREFIX, DEFAULTS)


def _list(s, key):
    try:
        v = json.loads(s[key] or "[]")
    except ValueError:
        return []
    return [e for e in v if isinstance(e, dict)] if isinstance(v, list) else []


def _run(*cmd, timeout=60):
    try:
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 1, "", str(e))


_algos = None


def algorithms() -> list:
    """zram compression algorithms this kernel offers, asked once. Empty when
    the kernel has no zram module (Proxmox's kernel, for one)."""
    global _algos
    if _algos is None and os.path.exists(TOOL):
        r = _run(TOOL, "algos")
        algos = [a for a in r.stdout.split() if ALGO_RE.match(a)]
        if r.returncode == 0:   # keep asking after a failure, it may have been passing
            _algos = algos
        return algos
    return _algos or []


# --- Files written ---

def build_config(s) -> dict:
    """The JSON tn-writecache reads."""
    backing = s["backing"]
    paths = [f"{e['path']} = {e['policy']}"
             + (f" owner={e['owner']}" if e.get("owner") else "") + (f" mode={e['mode']}" if e.get("mode") else "")
             for e in _list(s, "paths")]
    services = [f"{e['name']} = {e['action']}" for e in _list(s, "services")]
    return {
        "enable": s["enabled"] == "1",
        "workspace_type": backing,
        "workspace_root": s["folder"] if backing == "path" else RAM_ROOT,
        "tmpfs_size": s["tmpfs_size"] if backing == "tmpfs" else "0%",
        "zram_size": s["zram_size"],
        "zram_algo": s["zram_algo"],
        "journald_storage": s["journald"],
        "flush_on_boot": backing == "path" and s["flush_on_boot"] == "1",
        "flush_on_shutdown": s["flush_on_shutdown"] == "1",
        "flush_hourly": s["flush_hourly"] == "1",
        "flush_daily": s["flush_daily"] == "1",
        "paths": "\n".join(paths) + "\n",
        "services": "\n".join(services) + ("\n" if services else ""),
    }


def unit_text(s) -> str:
    ram = s["backing"] != "path"
    after = "systemd-remount-fs.service local-fs-pre.target" + (" tmp.mount" if ram else "")
    before = ("local-fs.target systemd-journald.service postfix@-.service"
              + (" systemd-tmpfiles-setup.service" if ram else ""))
    stop = "rotateunmount" if s["rotate_on_shutdown"] == "1" else "unmount"
    return f"""# Written by ThothNAS
[Unit]
Description=ThothNAS write cache (system folders kept in memory)
DefaultDependencies=no
After={after}
Before={before}
RequiresMountsFor={'/var' if ram else s['folder']}
Conflicts=shutdown.target umount.target
Before=shutdown.target umount.target final.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={TOOL} mount
ExecStop={TOOL} {stop}
TimeoutStartSec=180
TimeoutStopSec=300
KillMode=mixed
SendSIGKILL=no

[Install]
WantedBy=local-fs.target
"""


RAM_DROPIN_TEXT = f"""# Written by ThothNAS
[Unit]
DefaultDependencies=no
Before={SERVICE}
"""


def _write_file(path, text) -> bool:
    """Write text if it differs; returns whether it changed."""
    try:
        with open(path) as f:
            if f.read() == text:
                return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)
    return True


def _remove(path) -> bool:
    try:
        os.remove(path)
    except FileNotFoundError:
        return False
    try:
        os.rmdir(os.path.dirname(path))
    except OSError:
        pass
    return True


def _read_config() -> dict:
    try:
        with open(CONFIG) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _tool(write, *args) -> int:
    write(f"$ tn-writecache {' '.join(args)}\n")
    r = _run(TOOL, *args, timeout=900)
    if r.stdout.strip() or r.stderr.strip():
        write((r.stdout + r.stderr).rstrip() + "\n")
    return r.returncode


def apply(write) -> int:
    s = _settings()
    on = s["enabled"] == "1"
    old = _read_config()
    cfg = build_config(s)
    running = svc.active(SERVICE)
    moved = (old.get("workspace_type"), old.get("workspace_root")) != (cfg["workspace_type"], cfg["workspace_root"])
    if running and (not on or moved):
        # Taken down with the old settings, writing back what's pending; it
        # never kills a program to do it, and refuses rather than lose data
        write("Writing the cached changes to disk and removing the overlays...\n")
        if _tool(write, "unmount", "--reconfigure"):
            write("\nThe write cache couldn't be taken down without losing changes that are still in memory, "
                  "so it was left as it was. The log below the settings says what was busy.\n")
            return KEPT
    changed = _write_file(CONFIG, json.dumps(cfg, indent=2) + "\n")
    rc = 0

    journald = on and s["journald"] != "auto"
    if (_write_file(JOURNALD_CONF, f"# Written by ThothNAS\n[Journal]\nStorage={s['journald']}\n")
            if journald else _remove(JOURNALD_CONF)):
        write("Telling the system journal where to keep its logs\n")
        _run("systemctl", "try-reload-or-restart", "systemd-journald")

    if not on:
        if os.path.exists(UNIT_FILE):
            _run("systemctl", "disable", "--now", SERVICE)
            _remove(UNIT_FILE)
            _remove(RAM_DROPIN)
            _run("systemctl", "daemon-reload")
            write("The write cache is off; the folders are written to disk directly again.\n")
        sync_cron()
        return 0

    units = _write_file(UNIT_FILE, unit_text(s))
    units |= (_write_file(RAM_DROPIN, RAM_DROPIN_TEXT) if s["backing"] != "path" else _remove(RAM_DROPIN))
    if units:
        _run("systemctl", "daemon-reload")
    _run("systemctl", "enable", SERVICE)
    if not running:
        write("Starting the write cache\n")
        r = _run("systemctl", "start", SERVICE, timeout=300)
        if r.returncode:
            write((r.stderr or r.stdout).rstrip() + "\n")
            rc = 1
    elif changed:
        # Same stop/start handling of the listed services as a flush
        rc = _tool(write, "remount", "--reconfigure")
    sync_cron()
    if not rc:
        write("Done.\n")
    return rc


# --- Checking what's saved ---

def _protected(path) -> str:
    if path == DPKG_UPDATES:
        return ""
    return next((p for p in PROTECTED if svc.inside(p, path) or svc.inside(path, p)), "")


def _path_values(d) -> list:
    out, seen = [], set()
    for e in d if isinstance(d, list) else []:
        e = e if isinstance(e, dict) else {}
        path = os.path.normpath(str(e.get("path", "")).strip()) if str(e.get("path", "")).strip() else ""
        v = {"path": path, "policy": str(e.get("policy", "")),
             "owner": str(e.get("owner", "") or "").strip(), "mode": str(e.get("mode", "") or "").strip()}
        if not path:
            continue
        if not PATH_RE.match(path) or ".." in path.split("/"):
            raise ValueError(_("%(path)s: only folders inside /var can be cached", path=path))
        if _protected(path):
            raise ValueError(_("%(path)s: %(folder)s holds data that must always be on disk, so it can't be cached",
                               path=path, folder=_protected(path)))
        if v["policy"] not in POLICIES:
            raise ValueError(_("%(path)s: choose whether its changes are kept or thrown away", path=path))
        if v["owner"] and (not OWNER_RE.match(v["owner"]) or v["owner"] == ":"):
            raise ValueError(_("%(path)s: the owner looks like user, user:group or :group", path=path))
        if v["mode"] and not MODE_RE.match(v["mode"]):
            raise ValueError(_("%(path)s: permissions are octal, such as 0755", path=path))
        if path in seen:
            raise ValueError(_("%(path)s is listed twice", path=path))
        seen.add(path)
        out.append({k: x for k, x in v.items() if x or k in ("path", "policy")})
    return out


def _service_values(d) -> list:
    out, seen = [], set()
    for e in d if isinstance(d, list) else []:
        e = e if isinstance(e, dict) else {}
        name = str(e.get("name", "")).strip()
        if not name:
            continue
        if not UNIT_RE.match(name):
            raise ValueError(_("%(name)s: not a service name", name=name))
        if e.get("action") not in ACTIONS:
            raise ValueError(_("%(name)s: choose what happens to it at a flush", name=name))
        if name not in seen:
            seen.add(name)
            out.append({"name": name, "action": e["action"]})
    return out


def _check_folder(folder, paths) -> str:
    if not folder.startswith("/") or not os.path.isdir(folder):
        return _("choose an existing folder on a data disk for the cache")
    # It goes into the service's RequiresMountsFor=, a space-separated list
    if re.search(r"[\s%\\\"']", folder):
        return _("the cache folder's path can't hold spaces, quotes, % or \\")
    r = _run("findmnt", "-n", "-o", "TARGET,FSTYPE", "-T", folder)
    target, _x, fstype = r.stdout.strip().partition(" ")
    fstype = fstype.strip()
    if target == "/":
        return _("that folder is on the system disk, so caching there saves it no writes; choose one on a data disk")
    if fstype in BAD_FS or fstype.startswith("fuse"):
        return (_("the cache can't be kept on %(fstype)s; choose a folder on an ext4, XFS or btrfs disk", fstype=fstype) if fstype
                else _("the cache can't be kept on that filesystem; choose a folder on an ext4, XFS or btrfs disk"))
    if any(svc.inside(folder, p) for p in paths):
        return _("the cache's own folder can't be inside a cached folder")
    return ""


def _values(d, current) -> dict:
    v = {k: str(current[k] if d.get(k) is None else d[k]).strip()
         for k in ("backing", "tmpfs_size", "zram_size", "zram_algo", "folder", "journald", "daily_time")}
    for k in ("enabled", "flush_on_boot", "flush_on_shutdown", "rotate_on_shutdown", "flush_hourly",
              "flush_daily", "rotate_on_daily"):
        v[k] = "1" if svc.flag(d.get(k, current[k] == "1")) else "0"
    paths = _path_values(d.get("paths", _list(current, "paths")))
    services = _service_values(d.get("services", _list(current, "services")))
    v["tmpfs_size"] = v["tmpfs_size"].upper()
    v["zram_size"] = v["zram_size"].upper()
    if v["backing"] not in BACKINGS:
        raise ValueError(_("choose where the cache is kept"))
    # Its packages may be there for another feature (rsync), so the Features
    # page's refusal alone doesn't keep it off
    if v["enabled"] == "1" and current["enabled"] != "1":
        err = _unavailable()
        if err:
            raise ValueError(_("the write cache can't be used here: %(reason)s", reason=err))
    if v["journald"] not in JOURNALD:
        raise ValueError(_("unknown setting for the system journal"))
    if v["backing"] == "tmpfs" and not TMPFS_SIZE_RE.match(v["tmpfs_size"]):
        raise ValueError(_("the memory size is like 512M, 2G or 25% (up to 90%) of the RAM"))
    if v["backing"] == "zram":
        if not algorithms():
            raise ValueError(_("this system's kernel has no compressed memory (zram); keep the changes in memory instead"))
        if not ZRAM_SIZE_RE.match(v["zram_size"]):
            raise ValueError(_("the compressed memory size is like 256M, 512M or 1G"))
        if not ALGO_RE.match(v["zram_algo"]) or v["zram_algo"] not in algorithms():
            raise ValueError(_("choose a compression this kernel offers"))
    if not TIME_RE.match(v["daily_time"]):
        raise ValueError(_("the daily flush time is like 03:45"))
    folders = [p["path"] for p in paths]
    if v["backing"] == "path":
        v["folder"] = os.path.normpath(v["folder"]) if v["folder"] else ""
        err = _check_folder(v["folder"], folders)
        if err:
            raise ValueError(err)
    if v["enabled"] == "1" and not paths:
        raise ValueError(_("add at least one folder to cache"))
    for p in folders:
        dest = next((b for b in svc.backup_dests() if svc.inside(b["path"], p)), None)
        if dest:
            raise ValueError(_("%(path)s holds the %(what)s of %(section)s (%(dest)s); backups must go straight to disk, "
                               "so it can't be cached. Move the backups elsewhere first",
                               path=p, what=dest['what'], section=dest['section'], dest=dest['path']))
    v["paths"] = json.dumps(paths)
    v["services"] = json.dumps(services)
    return v


# --- Schedules (scheduler.sync_cron, jobrunner.py writecache <1 hourly|2 daily>) ---

HOURLY, DAILY = 1, 2


def cron_jobs():
    s = _settings()
    if s["enabled"] != "1" or not os.path.exists(UNIT_FILE):
        return []
    jobs = []
    hh, mm = (int(x) for x in s["daily_time"].split(":"))
    daily = s["flush_daily"] == "1"
    if daily:
        jobs.append((f"{mm} {hh} * * *", DAILY))
    if s["flush_hourly"] == "1":
        # Not in the daily flush's hour: two flushes at once would trip over the lock
        hours = ",".join(str(h) for h in range(24) if not (daily and h == hh))
        jobs.append((f"0 {hours} * * *", HOURLY))
    return jobs


def flush_cmd(rotate=False, daily=False) -> list:
    return [TOOL, "rotateflush" if rotate else "flush", "--restart"] + (["--daily"] if daily else [])


def run_scheduled(job_id, write) -> int:
    s = _settings()
    if s["enabled"] != "1" or not svc.active(SERVICE):
        write("The write cache is off\n")
        return 0
    daily = job_id == DAILY
    cmd = flush_cmd(rotate=daily and s["rotate_on_daily"] == "1", daily=daily)
    write(f"$ {' '.join(cmd)}\n")
    r = _run(*cmd, timeout=3600)
    write(r.stdout + r.stderr)
    return r.returncode


# --- A cache in RAM that's filling up (the "space" notification) ---

def check():
    s = _settings()
    full = None
    if s["enabled"] == "1" and s["backing"] != "path" and svc.mounted(RAM_ROOT):
        u = shutil.disk_usage(RAM_ROOT)
        pct = u.used * 100 / u.total if u.total else 0
        if pct >= 90:
            full = ("warning", f"The write cache is {pct:.0f}% full",
                    f"{u.used / 1e6:.0f} MB of {u.total / 1e6:.0f} MB in memory is used by changes not yet written "
                    "to disk. Once it's full, programs can't write to the cached folders. Flush it on System › "
                    "Write cache, flush it more often, or give it more memory.")
    notify.alert("writecache:full", "space", full, "The write cache has room again")


notify.register_check("writecache", check, 600)


# --- What the cache takes in, for the graphs (modules/metrics.py) ---

def _zram_written(dev) -> int:
    """Bytes written to a zram device: field 7 of its stat is sectors written."""
    with open(f"/sys/block/{os.path.basename(dev)}/stat") as f:
        return int(f.read().split()[6]) * 512


def _uppers_size(root) -> int:
    """Disk space the pending changes take in a folder workspace."""
    total = 0
    for name in os.listdir(root):
        for d, _x, files in os.walk(os.path.join(root, name, "upper")):
            for f in files:
                try:
                    total += os.lstat(os.path.join(d, f)).st_blocks * 512
                except OSError:
                    pass
    return total


def sample():
    """None while the cache is off, else {"held": bytes of changes not yet
    written to disk, "written": bytes ever written to the zram device, or None
    in RAM or a folder, where nothing counts writes}."""
    s = _settings()
    if s["enabled"] != "1" or not svc.active(SERVICE):
        return None
    if s["backing"] == "path":
        return {"held": _uppers_size(s["folder"]), "written": None}
    if not svc.mounted(RAM_ROOT):
        return None
    dev = next((p.device for p in psutil.disk_partitions(all=True) if p.mountpoint == RAM_ROOT), "")
    return {"held": shutil.disk_usage(RAM_ROOT).used,
            "written": _zram_written(dev) if dev.startswith("/dev/zram") else None}


# --- Routes ---

@writecache_bp.route("/")
@login_required
def index():
    return render_template("writecache/index.html")


@writecache_bp.route("/api/state")
@login_required
def state():
    s = _settings()
    df = _run(TOOL, "df").stdout if os.path.exists(TOOL) else ""
    log = svc.tail(LOG_FILE, 200)
    active = svc.active(SERVICE)
    return jsonify({"settings": {k: v for k, v in s.items() if k not in ("paths", "services")},
                    "paths": _list(s, "paths"), "services": _list(s, "services"),
                    "default_paths": DEFAULT_PATHS, "active": active,
                    # Why it can't be turned on (the Features page stops saying
                    # once its packages are there, as they can be for rsync)
                    "unavailable": "" if active or s["enabled"] == "1" else _unavailable(),
                    "algorithms": algorithms(), "df": df, "log": log,
                    "ram": psutil.virtual_memory().total})


@writecache_bp.route("/api/settings", methods=["PUT"])
@login_required
def save():
    current = _settings()
    try:
        v = _values(request.get_json(silent=True) or {}, current)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    def run(task):
        svc.save_settings(PREFIX, v)
        rc = apply(task.write)
        if rc == KEPT:
            svc.save_settings(PREFIX, {k: current[k] for k in v})
        return rc

    return task_response(start_task("Save the write cache settings", run))


@writecache_bp.route("/api/flush", methods=["POST"])
@login_required
def flush():
    if not svc.active(SERVICE):
        return jsonify({"error": _("the write cache is off")}), 409
    rotate = svc.flag((request.get_json(silent=True) or {}).get("rotate"))
    title = "Rotate the journal and flush the write cache" if rotate else "Flush the write cache"
    return task_response(start_task(title, lambda task: run_command(task, flush_cmd(rotate))))


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return apply(write)


register_apply("writecache", restore_apply, "services", feature="writecache")
