#!/usr/bin/env python3
"""MergerFS pools, each mounted by a systemd .mount unit so it comes back
after a reboot.

A pool's unit is named after its mount point (systemd requires that) and is
marked by UNIT_MARK in its Description; only marked units are ever replaced
or removed. "Mount at boot" (the enabled column) enables the unit; Mount,
Unmount and Restart start and stop it.

Besides that: removing a branch while moving its files onto the others,
and mergerfs-tools' balance and dedup (vendor/mergerfs-tools).
"""

import glob
import json
import logging
import os
import re
import sqlite3
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, wait

from flask import Blueprint, render_template, request, jsonify

from auth import login_required
from db import get_db
from features import Feature, guard_blueprint, is_installed, register
from i18n import N_, gettext as _
from restore import register_apply
from tasks import run_command, start_task, task_response
from modules import svc

logger = logging.getLogger(__name__)
mergerfs_bp = Blueprint("mergerfs", __name__)

UNIT_DIR = "/etc/systemd/system"
UNIT_MARK = "ThothNAS MergerFS pool"
TOOLS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor", "mergerfs-tools")
DEFAULT_OPTIONS = "defaults,cache.files=off"
NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
# Paths end up in a unit file and in mergerfs's option string: no control
# characters, quotes, backslashes, separators or shell characters
PATH_RE = re.compile(r"/[^\x00-\x1f\x7f\\\"'`$;|&<>:,]*")
OPTION_RE = re.compile(r"[A-Za-z0-9_.+-]+(=[A-Za-z0-9_.:/+@-]*)?")
# Options mergerfs ignores now (allow_other is on by default as root), and
# the ones the form sets itself
DROPPED_OPTIONS = re.compile(r"(nonempty|use_ino|allow_other|category\.create=.*|fsname=.*)")
POLICIES = {
    "all": N_("All"), "epall": N_("Existing path - all"), "epff": N_("Existing path - first found"),
    "eplfs": N_("Existing path - least free space"), "eplus": N_("Existing path - least used space"),
    "epmfs": N_("Existing path - most free space"),
    "eppfrd": N_("Existing path - percentage free random distribution"),
    "eprand": N_("Existing path - random"), "ff": N_("First found"), "lfs": N_("Least free space"),
    "lup": N_("Least used percentage"), "lus": N_("Least used space"), "mfs": N_("Most free space"),
    "msplfs": N_("Most shared path - least free space"), "msplus": N_("Most shared path - least used space"),
    "mspmfs": N_("Most shared path - most free space"),
    "msppfrd": N_("Most shared path - percentage free random distribution"),
    "newest": N_("Newest file"), "pfrd": N_("Percentage free random distribution"), "rand": N_("Random"),
}
UNITS = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}
DEDUP_KEEP = ("oldest", "newest", "smallest", "largest", "mostfreespace")
# Files the tools must never move or remove: quota and SnapRAID files
TOOL_EXCLUDES = ["aquota.group", "aquota.user", "snapraid.content", "snapraid.parity",
                 "snapraid.*-parity"]


def _mergerfs_in_use() -> str:
    try:
        r = subprocess.run(["findmnt", "-n", "-t", "fuse.mergerfs", "-o", "TARGET"],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    mounts = r.stdout.split()
    return _("pools are mounted (%(pools)s); unmount them first", pools=', '.join(mounts)) if mounts else ""


FEATURE = register(Feature(
    id="mergerfs", name="MergerFS", section=N_("Storage"), icon="fa fa-layer-group",
    needs_device="/dev/fuse",
    description=N_("Pool several disks into one mount point."),
    packages=["mergerfs", "rsync"],
    in_use=_mergerfs_in_use,
    post_uninstall="mergerfs/cleanup.yml",
))
guard_blueprint(mergerfs_bp, "mergerfs")


def _get_mounted_pools():
    """Get currently mounted mergerfs filesystems."""
    try:
        result = subprocess.run(
            ["findmnt", "--type", "fuse.mergerfs", "-J"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            return json.loads(result.stdout).get("filesystems", [])
    except Exception:
        pass
    return []


def _pool_state(mountpoint: str, mounted: set) -> str:
    """'mounted', 'unmounted', or 'dead': still in the mount table but its
    mergerfs process is gone, so every access fails (ENOTCONN)."""
    if mountpoint not in mounted:
        return "unmounted"
    try:
        os.stat(mountpoint)
    except OSError:
        return "dead"
    return "mounted"


def _state(pool) -> str:
    return _pool_state(pool["mountpoint"], {m["target"] for m in _get_mounted_pools()})


def _users(pool) -> list:
    """What else uses the pool's folder (shares, backups...)."""
    return [u for u in svc.path_users([pool["mountpoint"]]) if u["section"] != "MergerFS"]


def _with_state(rows) -> list:
    mounted = {m["target"] for m in _get_mounted_pools()}
    pools = []
    for r in rows:
        d = dict(r)
        d["state"] = _pool_state(r["mountpoint"], mounted)
        d["mounted"] = d["state"] == "mounted"
        d["branches"] = _branches(d["paths"])
        d["users"] = [f"{u['section']}: {u['what']}" for u in _users(d)]
        pools.append(d)
    return pools


# --- Validation ---

def _branches(paths: str) -> list:
    return [p for p in (paths or "").split(":") if p.strip()]


def _split_paths(text: str) -> list:
    """Branches typed one per line, or separated by ':' or ','."""
    out = []
    for p in re.split(r"[\n\r:,]", text or ""):
        p = p.strip()
        if p and p not in out:
            out.append(p)
    return out


def _check(v: dict) -> str:
    """Why these pool settings can't be used, or ""."""
    if not NAME_RE.fullmatch(v["name"] or ""):
        return _("the name may only use letters, digits, '.', '_' and '-', and can't start with '.' or '-'")
    mp = v["mountpoint"] or ""
    if not PATH_RE.fullmatch(mp) or os.path.normpath(mp) != mp or mp == "/":
        return _("the mount point must be a full folder path such as /srv/mergerfs/media")
    branches = _branches(v["paths"])
    if not branches:
        return _("add at least one folder to the pool")
    for b in branches:
        if not PATH_RE.fullmatch(b) or b == "/":
            return f"{b} can't be used: folders must be full paths without quotes, $, \\, ;, |, &, < or >"
        if os.path.normpath(b) == mp:
            return _("the mount point can't also be one of the pool's folders")
    if v["policy"] not in POLICIES:
        return _("unknown create policy %(policy)s", policy=v['policy'])
    if not isinstance(v.get("minfreespace"), int) or not 0 <= v["minfreespace"] <= 99999:
        return _("the minimum free space must be a whole number from 0 to 99999")
    if v.get("minfreespaceunit") not in UNITS:
        return _("the minimum free space unit must be K, M or G")
    for o in (v["options"] or "").split(","):
        if o.strip() and not OPTION_RE.fullmatch(o.strip()):
            return _("option %(option)s isn't valid", option=o.strip())
    return ""


def _values(d: dict) -> dict:
    try:
        minfree = int(d.get("minfreespace", 4))
    except (TypeError, ValueError):
        minfree = -1
    options = [o.strip() for o in (d.get("options") if d.get("options") is not None else DEFAULT_OPTIONS).split(",")]
    v = {
        "name": (d.get("name") or "").strip(),
        "paths": ":".join(_split_paths(d.get("paths"))),
        "mountpoint": (d.get("mountpoint") or "").strip().rstrip("/") or "/",
        "policy": d.get("policy") or "pfrd",
        "minfreespace": minfree,
        "minfreespaceunit": d.get("minfreespaceunit") or "G",
        "options": ",".join(o for o in options if o and not DROPPED_OPTIONS.fullmatch(o)),
        "enabled": 1 if d.get("enabled", True) else 0,
    }
    err = _check(v)
    if err:
        raise ValueError(err)
    return v


# --- Units ---

def _unit_name(pool) -> str:
    r = subprocess.run(["systemd-escape", "--path", "--suffix=mount", pool["mountpoint"]],
                       capture_output=True, text=True, timeout=10)
    return r.stdout.strip()


def _sd(s) -> str:
    """Escape % for systemd specifiers."""
    return str(s).replace("%", "%%")


def _requires(pool) -> list:
    """Folders the pool waits for at boot: each branch, and for a glob such
    as /srv/disk* the folders it matches now, since mergerfs expands it
    once, at mount time."""
    out = []
    for b in _branches(pool["paths"]):
        if glob.has_magic(b):
            found = sorted(p for p in glob.glob(b) if os.path.basename(p) != "lost+found")
            plain = b[:re.search(r"[*?\[]", b).start()]
            found.append(plain.rstrip("/") or "/" if plain.endswith("/") else os.path.dirname(plain))
        else:
            found = [b]
        out += [f for f in found if f not in out]
    return out


def _unit_text(pool) -> str:
    # The branches go in What=: mergerfs adds the source to the branches
    # given with branches=, so a name there would become a stray branch.
    # fsname is what findmnt and df show as the source.
    options = [f"category.create={pool['policy']}",
               f"minfreespace={pool['minfreespace']}{pool['minfreespaceunit']}",
               f"fsname={pool['name']}"] + [o for o in (pool["options"] or "").split(",") if o]
    requires = " ".join(f'"{_sd(p)}"' for p in _requires(pool))
    # WantedBy multi-user.target, not local-fs.target: a pool whose disk is
    # missing must not stop the system from booting
    return f"""[Unit]
Description={UNIT_MARK} {pool['name']}
After=zfs-mount.service
RequiresMountsFor={requires}

[Mount]
What={_sd(pool['paths'])}
Where={_sd(pool['mountpoint'])}
Type=fuse.mergerfs
Options={_sd(','.join(options))}
TimeoutSec=60

[Install]
WantedBy=multi-user.target
"""


def _our_units() -> set:
    units = set()
    for path in glob.glob(os.path.join(UNIT_DIR, "*.mount")):
        try:
            with open(path) as f:
                head = f.read(400)
        except OSError:
            continue
        if re.search(rf"^Description={re.escape(UNIT_MARK)} ", head, re.M):
            units.add(os.path.basename(path))
    return units


def _foreign_unit(pool) -> bool:
    """True when another program already has a unit for this mount point."""
    unit = _unit_name(pool)
    return os.path.exists(os.path.join(UNIT_DIR, unit)) and unit not in _our_units()


def _systemctl(*args, timeout=60):
    try:
        return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 1, "", f"systemctl {args[0]} timed out")


def _write(path, text) -> bool:
    return svc.write_file(path, text, 0o644)


def apply_units() -> set:
    """Write a unit for every pool, remove the units of deleted pools, and
    enable or disable each for boot. Starts nothing; returns the units whose
    file changed."""
    with get_db() as conn:
        pools = [dict(r) for r in conn.execute("SELECT * FROM mergerfs_pools ORDER BY name")]
    ours, wanted = _our_units(), {}
    for p in pools:
        err = _check(p)
        unit = _unit_name(p) if not err else ""
        if not err and unit in wanted:
            err = "another pool has the same mount point"
        if not err and unit not in ours and os.path.exists(os.path.join(UNIT_DIR, unit)):
            err = f"{unit} already exists and isn't ThothNAS's"
        if err:
            logger.error("MergerFS pool %s left out: %s", p["name"], err)
            continue
        wanted[unit] = (p, _unit_text(p))
    reload = False
    for unit in ours - set(wanted):
        _systemctl("disable", "--now", unit)
        os.remove(os.path.join(UNIT_DIR, unit))
        reload = True
    changed = set()
    for unit, (_x, text) in wanted.items():
        path = os.path.join(UNIT_DIR, unit)
        try:
            with open(path) as f:
                same = f.read() == text
        except OSError:
            same = False
        if not same:
            _write(path, text)
            changed.add(unit)
    if changed or reload:
        _systemctl("daemon-reload")
    for unit, (p, _x) in wanted.items():
        _systemctl("enable" if p["enabled"] else "disable", unit)
    return changed


def _journal(unit) -> str:
    return subprocess.run(["journalctl", "--no-pager", "-o", "cat", "-n", "20", "-u", unit],
                          capture_output=True, text=True, timeout=30).stdout


def _start(pool) -> dict:
    """Mount a pool through its unit: {"success", "stdout", "stderr"}."""
    unit, out = _unit_name(pool), []
    # A dead FUSE mount is still in the mount table, so systemd thinks the
    # unit is active; detach it first
    if _state(pool) == "dead":
        subprocess.run(["umount", "-l", pool["mountpoint"]], capture_output=True, timeout=30)
        _systemctl("reset-failed", unit)
        out.append("Detached the pool that had stopped responding.")
    os.makedirs(pool["mountpoint"], exist_ok=True)
    r = _systemctl("start", unit, timeout=120)
    ok = r.returncode == 0 and _state(pool) == "mounted"
    err = r.stderr
    if ok:
        out.append(f"Mounted {pool['name']} at {pool['mountpoint']}.")
    else:
        err = (err + "\n" + _journal(unit)).strip()
    return {"success": ok, "stdout": "\n".join(out), "stderr": err}


def _restart(pool) -> dict:
    """Remount a pool so it picks up new settings or branches."""
    if _state(pool) != "mounted":
        return _start(pool)
    unit = _unit_name(pool)
    r = _systemctl("restart", unit, timeout=120)
    for _x in range(15):
        if _state(pool) == "mounted":
            break
        time.sleep(1)
    if r.returncode == 0 and _state(pool) == "mounted":
        return {"success": True, "stdout": f"Restarted {pool['name']}.", "stderr": ""}
    if _state(pool) == "mounted":
        why = "it is in use, so it couldn't be unmounted"
    else:
        why = "it didn't mount again"
    return {"success": False, "stdout": "",
            "stderr": f"Restarting {pool['name']} failed: {why}.\n{r.stderr}\n{_journal(unit)}".strip()}


def _stop(pool) -> str:
    """Unmount a pool; returns why it couldn't, or ""."""
    state = _state(pool)
    if state == "dead":
        r = subprocess.run(["umount", "-l", pool["mountpoint"]], capture_output=True, text=True, timeout=30)
        _systemctl("reset-failed", _unit_name(pool))
        return r.stderr.strip() if r.returncode else ""
    if state == "unmounted":
        return ""
    r = _systemctl("stop", _unit_name(pool))
    if _state(pool) == "unmounted":
        return ""
    return (r.stderr.strip() or "the pool is still mounted") + " (is something still using it?)"


def sync_units():
    """At startup, so pools saved before they had units (or while the
    feature was uninstalled) get them; a no-op without pools."""
    try:
        with get_db() as conn:
            if not conn.execute("SELECT 1 FROM mergerfs_pools").fetchone():
                return
        if is_installed("mergerfs"):
            apply_units()
    except Exception as e:
        logger.error("Writing the MergerFS mount units failed: %s", e)


# --- Routes ---

@mergerfs_bp.route("/")
@login_required
def index():
    with get_db() as conn:
        pools = conn.execute("SELECT * FROM mergerfs_pools ORDER BY name").fetchall()
    return render_template("mergerfs/index.html", pools=_with_state(pools), policies=POLICIES,
                           default_options=DEFAULT_OPTIONS)


@mergerfs_bp.route("/api/pools")
@login_required
def list_pools():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM mergerfs_pools ORDER BY name").fetchall()
    return jsonify(_with_state(rows))


def _get(pool_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM mergerfs_pools WHERE id = ?", (pool_id,)).fetchone()
    return dict(row) if row else None


def _save(pool_id=None):
    d = request.get_json(silent=True) or {}
    if not all(d.get(k) for k in ("name", "paths", "mountpoint")):
        return jsonify({"error": _("name, paths, and mountpoint are required")}), 400
    try:
        v = _values(d)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    existing = _get(pool_id) if pool_id is not None else None
    if pool_id is not None and not existing:
        return jsonify({"error": _("Pool not found")}), 404
    with get_db() as conn:
        clash = conn.execute("SELECT name FROM mergerfs_pools WHERE mountpoint = ? AND id IS NOT ?",
                             (v["mountpoint"], pool_id)).fetchone()
    if clash:
        return jsonify({"error": _("pool %(name)s already uses that mount point", name=clash['name'])}), 400
    moved = existing and existing["mountpoint"] != v["mountpoint"]
    if (not existing or moved) and _foreign_unit(v):
        return jsonify({"error": _("%(path)s already has a mount unit that isn't ThothNAS's", path=v['mountpoint'])}), 400
    was_mounted = bool(existing) and _state(existing) != "unmounted"
    # A new mount point is a new unit: take the pool off the old one first
    if moved and was_mounted:
        err = _stop(existing)
        if err:
            return jsonify({"error": _("Couldn't unmount %(path)s: %(reason)s", path=existing['mountpoint'], reason=err)}), 409
    cols = list(v)
    try:
        with get_db() as conn:
            if existing:
                conn.execute(f"UPDATE mergerfs_pools SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                             [v[c] for c in cols] + [pool_id])
            else:
                pool_id = conn.execute(f"INSERT INTO mergerfs_pools ({', '.join(cols)}) VALUES "
                                       f"({', '.join('?' for _x in cols)})", [v[c] for c in cols]).lastrowid
    except sqlite3.IntegrityError:
        return jsonify({"error": _("that name is already used")}), 400
    changed = apply_units()
    pool, warning = _get(pool_id), ""
    if moved:
        try:
            os.rmdir(existing["mountpoint"])
        except OSError:
            pass
    if _state(pool) == "mounted" and _unit_name(pool) in changed:
        # New settings need a remount, which fails while files are open
        res = _restart(pool)
        if not res["success"]:
            res = _start(pool)
            warning = "The pool is in use, so the new settings apply the next time it is restarted." \
                if res["success"] else f"Remounting failed: {res['stderr']}"
    elif pool["enabled"] or was_mounted:
        res = _start(pool)
        if not res["success"]:
            warning = _("Saved, but mounting failed: %(reason)s", reason=res["stderr"])
    return jsonify({"ok": True, "warning": warning})


@mergerfs_bp.route("/api/pools", methods=["POST"])
@login_required
def create_pool():
    return _save()


@mergerfs_bp.route("/api/pools/<int:pool_id>", methods=["PUT"])
@login_required
def update_pool(pool_id):
    return _save(pool_id)


@mergerfs_bp.route("/api/pools/<int:pool_id>", methods=["DELETE"])
@login_required
def delete_pool(pool_id):
    pool = _get(pool_id)
    if not pool:
        return jsonify({"error": _("Pool not found")}), 404
    users = _users(pool)
    if users:
        return jsonify({"error": "The pool is still used by " +
                        "; ".join(f"{u['section']} ({u['what']})" for u in users) +
                        ". Remove those first."}), 409
    err = _stop(pool)
    if err:
        return jsonify({"error": _("Couldn't unmount the pool: %(reason)s", reason=err)}), 409
    with get_db() as conn:
        conn.execute("DELETE FROM mergerfs_pools WHERE id = ?", (pool_id,))
    apply_units()
    return jsonify({"ok": True})


@mergerfs_bp.route("/api/pools/<int:pool_id>/mount", methods=["POST"])
@login_required
def mount_pool(pool_id):
    pool = _get(pool_id)
    if not pool:
        return jsonify({"error": _("Pool not found")}), 404
    err = _check(pool)
    if err:
        return jsonify({"error": _("Edit the pool first: %(reason)s", reason=err)}), 400
    apply_units()
    return jsonify(_start(pool))


@mergerfs_bp.route("/api/pools/<int:pool_id>/restart", methods=["POST"])
@login_required
def restart_pool(pool_id):
    pool = _get(pool_id)
    if not pool:
        return jsonify({"error": _("Pool not found")}), 404
    err = _check(pool)
    if err:
        return jsonify({"error": _("Edit the pool first: %(reason)s", reason=err)}), 400
    apply_units()
    return jsonify(_restart(pool))


@mergerfs_bp.route("/api/pools/<int:pool_id>/unmount", methods=["POST"])
@login_required
def unmount_pool(pool_id):
    pool = _get(pool_id)
    if not pool:
        return jsonify({"error": _("Pool not found")}), 404
    err = _stop(pool)
    return jsonify({"ok": not err, "stderr": err})


@mergerfs_bp.route("/api/policies")
@login_required
def list_policies():
    return jsonify(list(POLICIES))


# --- Remove a branch, moving its files onto the others ---

def _free_space(branches, minfree) -> int:
    """Free space on the branches' filesystems, each counted once, less the
    pool's minimum free space on each."""
    free = {}
    for pattern in branches:
        for b in glob.glob(pattern) if glob.has_magic(pattern) else [pattern]:
            try:
                dev, st = os.stat(b).st_dev, os.statvfs(b)
            except OSError:
                continue
            if os.path.isdir(b) and dev not in free:
                free[dev] = max(0, st.f_bavail * st.f_frsize - minfree)
    return sum(free.values())


# --- Branch usage ---

STAT_TIMEOUT = 5


def _stat_branch(path):
    st = os.stat(path)
    return st, (os.statvfs(path) if os.path.isdir(path) else None)


def _mount_sources() -> dict:
    """Device number -> (source, fstype) of every mount, to name each branch's disk."""
    try:
        r = subprocess.run(["findmnt", "-J", "-l", "-o", "MAJ:MIN,SOURCE,FSTYPE"],
                           capture_output=True, text=True, timeout=10)
        mounts = json.loads(r.stdout).get("filesystems", []) if r.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {}
    out = {}
    for m in mounts:
        try:
            major, minor = (int(x) for x in m["maj:min"].split(":"))
        except (KeyError, ValueError):
            continue
        out.setdefault(os.makedev(major, minor), (m.get("source") or "", m.get("fstype") or ""))
    return out


def _branch_usage(pool) -> dict:
    """How full each branch's filesystem is. Each stat runs in a thread of its
    own with a time limit, so a dead network or USB disk can't hang the page
    (its thread is left behind)."""
    paths = []
    for pattern in _branches(pool["paths"]):
        matches = sorted(glob.glob(pattern)) if glob.has_magic(pattern) else [pattern]
        listed = {p for _x, p in paths}
        paths += [(pattern, p) for p in matches if p not in listed] or ([] if matches else [(pattern, None)])
    executor = ThreadPoolExecutor(max_workers=max(1, min(16, len(paths))))
    futures = {p: executor.submit(_stat_branch, p) for _x, p in paths if p}
    executor.shutdown(wait=False)
    done, _x = wait(futures.values(), timeout=STAT_TIMEOUT)
    try:
        root_dev = os.stat("/").st_dev
    except OSError:
        root_dev = None
    sources = _mount_sources()

    seen = {}   # st_dev -> first branch on that filesystem
    branches, total = [], {"size": 0, "used": 0, "free": 0}
    for pattern, path in paths:
        b = {"path": path or pattern, "pattern": pattern if path and pattern != path else None}
        f = futures.get(path)
        if not path:
            b["problem"] = _("No folder matches this pattern")
        elif f not in done:
            b["problem"] = _("Not responding")
        elif f.exception():
            b["problem"] = _("Missing") if isinstance(f.exception(), FileNotFoundError) else str(f.exception())
        else:
            st, vfs = f.result()
            if vfs is None:
                b["problem"] = _("Not a folder")
            else:
                b["size"] = vfs.f_blocks * vfs.f_frsize
                b["used"] = (vfs.f_blocks - vfs.f_bfree) * vfs.f_frsize
                b["free"] = vfs.f_bavail * vfs.f_frsize
                b["source"], b["fstype"] = sources.get(st.st_dev, ("", ""))
                # The usual mergerfs mistake: the disk isn't mounted, so its
                # folder is just a folder on the system disk filling that up
                b["system_disk"] = st.st_dev == root_dev
                if st.st_dev in seen:
                    b["same_as"] = seen[st.st_dev]
                else:
                    seen[st.st_dev] = b["path"]
                    for k in total:
                        total[k] += b[k]
        branches.append(b)
    minfree = pool["minfreespace"] * UNITS.get(pool["minfreespaceunit"], UNITS["G"])
    return {"branches": branches, "total": total, "minfree": minfree}


@mergerfs_bp.route("/api/pools/<int:pool_id>/branches")
@login_required
def pool_branches(pool_id):
    pool = _get(pool_id)
    if not pool:
        return jsonify({"error": _("Pool not found")}), 404
    return jsonify(_branch_usage(pool))


def _set_branches(pool, value) -> bool:
    """Change the live mount's branches through mergerfs's control file."""
    try:
        os.setxattr(os.path.join(pool["mountpoint"], ".mergerfs"), "user.mergerfs.branches", value.encode())
        return True
    except OSError:
        return False


def _set_paths(pool_id, paths):
    with get_db() as conn:
        conn.execute("UPDATE mergerfs_pools SET paths = ? WHERE id = ?", (paths, pool_id))
    apply_units()


def _remove_branch_job(task, pool, path, delete_source) -> int:
    remaining = [b for b in _branches(pool["paths"]) if b != path]
    task.write(f"Checking that the files on {path} fit on the other folders...\n")
    du = subprocess.run(["du", "-sb", path], capture_output=True, text=True)
    used = int(du.stdout.split()[0]) if du.stdout.split() else 0
    free = _free_space(remaining, pool["minfreespace"] * UNITS.get(pool["minfreespaceunit"], UNITS["G"]))
    if used > free:
        task.write(f"Not enough free space: the files need {used} bytes and the other folders have {free}.\n")
        return 1
    dropped = restarted = False
    try:
        task.write(f"Removing {path} from the pool...\n")
        _set_paths(pool["id"], ":".join(remaining))
        if _set_branches(pool, f"-{path}"):
            dropped = True
            task.write("Removed it from the mounted pool without unmounting.\n")
        else:
            task.write("Restarting the pool to remove it...\n")
            restarted = True
            res = _restart(_get(pool["id"]))
            if not res["success"]:
                raise RuntimeError(res["stderr"])
        task.write(f"Copying the files from {path} into the pool...\n")
        cmd = ["rsync", "-aHAX", "--info=progress2", "-v"]
        if delete_source:
            cmd.append("--remove-source-files")
        cmd += [f"--exclude={x}" for x in TOOL_EXCLUDES]
        cmd += [path.rstrip("/") + "/", pool["mountpoint"].rstrip("/") + "/"]
        rc = run_command(task, cmd)
        if rc != 0:
            raise RuntimeError(f"rsync failed (exit {rc})")
    except Exception as e:
        task.write(f"\n{e}\nPutting {path} back into the pool...\n")
        try:
            _set_paths(pool["id"], pool["paths"])
            if restarted or (dropped and not _set_branches(pool, f"+>{path}")):
                res = _restart(_get(pool["id"]))
                if not res["success"]:
                    raise RuntimeError(res["stderr"])
            task.write(f"{path} is back in the pool.\n")
        except Exception as re_err:
            task.write(f"Putting it back failed too ({re_err}). Add {path} to the pool again by hand.\n")
        return 1
    task.write(f"Done: {path} is no longer part of {pool['name']}.\n")
    return 0


@mergerfs_bp.route("/api/pools/<int:pool_id>/remove-branch", methods=["POST"])
@login_required
def remove_branch(pool_id):
    pool = _get(pool_id)
    if not pool:
        return jsonify({"error": _("Pool not found")}), 404
    d = request.get_json(silent=True) or {}
    path = d.get("path") or ""
    branches = _branches(pool["paths"])
    if path not in branches:
        return jsonify({"error": _("%(path)s is not part of this pool", path=path)}), 400
    if len(branches) < 2:
        return jsonify({"error": _("A pool needs at least one folder; delete the pool instead")}), 400
    if glob.has_magic(path):
        return jsonify({"error": _("A pattern such as /srv/disk* can't be removed this way; edit the pool")}), 400
    if _state(pool) != "mounted":
        return jsonify({"error": _("Mount the pool first: the files are copied into it")}), 409
    return task_response(start_task(f"Remove {path} from {pool['name']}",
                                    lambda task: _remove_branch_job(task, pool, path, bool(d.get("delete_source")))))


# --- mergerfs-tools ---

@mergerfs_bp.route("/api/pools/<int:pool_id>/tool", methods=["POST"])
@login_required
def run_tool(pool_id):
    pool = _get(pool_id)
    if not pool:
        return jsonify({"error": _("Pool not found")}), 404
    d = request.get_json(silent=True) or {}
    tool = d.get("tool")
    if _state(pool) != "mounted":
        return jsonify({"error": _("Mount the pool first")}), 409
    if tool == "balance":
        cmd = ["python3", os.path.join(TOOLS_DIR, "mergerfs.balance")]
        for x in TOOL_EXCLUDES:
            cmd += ["--exclude", x]
        title = f"Balance {pool['name']}"
    elif tool == "dedup":
        keep = d.get("keep")
        if keep not in DEDUP_KEEP:
            return jsonify({"error": _("keep must be one of %(choices)s", choices=', '.join(DEDUP_KEEP))}), 400
        cmd = ["python3", os.path.join(TOOLS_DIR, "mergerfs.dedup")]
        for x in TOOL_EXCLUDES:
            cmd += ["--exclude", x]
        if not d.get("practice"):
            cmd.append("--execute")
        cmd += ["-vv", f"--dedup={keep}"]
        title = f"Remove duplicates from {pool['name']}" + (" (practice run)" if d.get("practice") else "")
    else:
        return jsonify({"error": _("tool must be balance or dedup")}), 400
    cmd.append(pool["mountpoint"])
    return task_response(start_task(title, lambda task: run_command(task, cmd)))


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    apply_units()
    with get_db() as conn:
        pools = [dict(r) for r in conn.execute("SELECT * FROM mergerfs_pools WHERE enabled = 1")]
    rc = 0
    for pool in pools:
        res = _start(pool)
        write(f"Pool {pool['name']}: {res['stdout'] if res['success'] else res['stderr']}\n")
        rc = rc or (0 if res["success"] else 1)
    return rc


register_apply("mergerfs", restore_apply, "mounts", feature='mergerfs')

# Folders this section uses (svc.path_users)
svc.register_paths("MergerFS", "/mergerfs/", svc.paths_query("SELECT 'pool ' || name, paths FROM mergerfs_pools", split=":"))
svc.register_mounts("MergerFS", "/mergerfs/", svc.paths_query("SELECT 'pool ' || name, mountpoint FROM mergerfs_pools"))
