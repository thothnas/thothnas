#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Storage › ZFS: pools and their disks, filesystems and volumes, snapshots,
encryption, scheduled snapshots, scrubs and replication, the ARC.

ZFS keeps its own state: pools, datasets and snapshots are read from zpool
and zfs every time, never stored. ThothNAS keeps only its jobs (database),
the ARC limits (/etc/modprobe.d/thothnas-zfs.conf), a marked block in ZED's
zed.rc so pool events reach Notifications, an event log hook for ZED, and
for encrypted datasets unlocked at boot their key files (KEYS_DIR), or where
to fetch them or their passphrase sealed by Clevis to a Tang server or the
TPM2 (REMOTE_DIR, read by bin/tn-zfs-remote-unlock), the
zfs-list.cache of their pools and a no-prompt drop-in for each
zfs-load-key@ unit of a dataset unlocked by passphrase.
"""

import glob
import json
import os
import pwd
import re
import shutil
import stat
import subprocess

from flask import Blueprint, jsonify, render_template, request

from auth import admin_required, is_admin, login_required
from db import get_db
from features import Feature, guard_blueprint, not_on_arm32, register
from i18n import N_, gettext as _
from restore import register_apply
from tasks import start_task, task_response
from modules import blockdev, roles, snapshots as snap, svc

zfs_bp = Blueprint("zfs", __name__)

BIN_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
LOG_FILE = "/var/log/thothnas-zfs.log"
EVENTS_LOG = "/var/log/thothnas-zfs-events.log"
UNLOCK_LOG = "/var/log/tn-zfs-remote-unlock.log"
KEYS_DIR = "/etc/zfs/keys"
REMOTE_DIR = "/etc/zfs/remote-keys"
CACHE_DIR = "/etc/zfs/zfs-list.cache"
MODPROBE = "/etc/modprobe.d/thothnas-zfs.conf"
BACKPORTS_PIN = "/etc/apt/preferences.d/thothnas-zfs"
ZED_RC = "/etc/zfs/zed.d/zed.rc"
ZED_HOOK = "/etc/zfs/zed.d/all-thothnas-events.sh"
ZED_BEGIN = "# BEGIN ThothNAS (Storage > ZFS)"
ZED_END = "# END ThothNAS (Storage > ZFS)"
UNLOCK_SERVICE = "tn-zfs-remote-unlock.service"
UNLOCK_UNIT = f"/etc/systemd/system/{UNLOCK_SERVICE}"
UNLOCK_DROPIN = "/etc/systemd/system/zfs-load-key@.service.d/thothnas-remote-unlock.conf"
SYSTEMD_DIR = "/etc/systemd/system"
NO_PROMPT = "thothnas-no-prompt.conf"
ARCSTATS = "/proc/spl/kstat/zfs/arcstats"
PREFIX = "zfs_"
DEFAULTS = {"arcmax": "0", "arcmin": "0", "extra": "", "zed_notify": "1"}

POOL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
POOL_RESERVED = re.compile(r"^(mirror|raidz|draid|spare|log|cache|special|dedup|c[0-9].*)", re.I)
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*(/[A-Za-z0-9][A-Za-z0-9_.:-]*)*$")
LEAF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SNAP_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9][A-Za-z0-9_.:-]*)*)@([A-Za-z0-9][A-Za-z0-9_.:-]*)$")
DEV_RE = re.compile(r"^/dev/[A-Za-z0-9_./:+-]+$")
VDEV_RE = re.compile(r"^[A-Za-z0-9_./:+-]+$")
PROP_RE = re.compile(r"^[a-z][a-z0-9_:.@-]*$")
SIZE_RE = re.compile(r"^\d+(\.\d+)?[KMGTP]?$", re.I)
TANG_URL_RE = re.compile(r"^https?://[^\s'\"]+$")
THP_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
# Unlocking at boot with Clevis: the Clevis pins each method seals the passphrase to
CLEVIS_METHODS = {"tang": ("tang",), "tpm2": ("tpm2",), "tangtpm2": ("tang", "tpm2")}
TOPOLOGIES = {"basic": 1, "mirror": 2, "raidz1": 3, "raidz2": 4, "raidz3": 5}
CLASSES = ("log", "cache", "spare", "special")
CIPHERS = ("aes-256-gcm", "aes-192-gcm", "aes-128-gcm", "aes-256-ccm", "aes-192-ccm", "aes-128-ccm")
COMPRESSION = (["lz4", "zstd", "gzip", "zle", "lzjb", "off"] + [f"zstd-{i}" for i in range(1, 20)]
               + [f"gzip-{i}" for i in range(1, 10)] + ["zstd-fast"] + [f"zstd-fast-{i}" for i in (1, 2, 3, 4, 5, 10, 50, 100, 500, 1000)])
RECORDSIZES = ("", "16K", "32K", "64K", "128K", "256K", "512K", "1M")


def _in_use() -> str:
    # Without the tools a reboot leaves imported pools unimported
    rc, out, _x = snap.capture(["zpool", "list", "-H", "-o", "name"])
    pools = out.split() if rc == 0 else []
    return _("pools are imported (%(pools)s); export them first", pools=', '.join(pools)) if pools else ""


def _armbian_zfs() -> bool:
    """Whether Armbian's repository offers a zfs-dkms that can be installed,
    by its origin (Armbian has many mirrors) and at any version (a backports
    pin can hide it)."""
    rc, out, _x = snap.capture(["apt-cache", "policy", "zfs-dkms"])
    srcs = {m.group(1) for m in re.finditer(r"^ *\d+ (\S+ \S+ \S+ Packages)$", out, re.M)} if rc == 0 else set()
    if not srcs:
        return False
    # Each source line is followed by its "release o=...," line
    rc, out, _x = snap.capture(["apt-cache", "policy"])
    lines = out.splitlines() if rc == 0 else []
    for src, release in zip(lines, lines[1:]):
        m = re.match(r"^ *-?\d+ (.*)$", src)
        if m and m.group(1) in srcs and "release o=Armbian," in release:
            return _newest("zfs-dkms") == _newest("zfsutils-linux")
    return False


def _newest(pkg: str) -> str:
    """The newest version apt knows of pkg, whatever the pins. zfs-dkms and
    zfsutils-linux of different versions break each other, as Armbian's
    have for a while (see zfs_prepare.yml)."""
    rc, out, _x = snap.capture(["apt-cache", "policy", pkg])
    m = re.search(r"^ (?:\*\*\*|   ) (\S+) -?\d+$", out, re.M) if rc == 0 else None
    return m.group(1) if m else ""


def _update_reason() -> str:
    # A DKMS install (from backports) switches to the vendor packages once a
    # kernel with its own zfs module is installed, e.g. the Proxmox kernel;
    # modules under updates/ are DKMS builds, not the kernel's own
    rc, out, _x = snap.capture(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", "zfs-dkms"])
    if not out.startswith("ii"):
        return ""
    vendor = [p for p in glob.glob("/lib/modules/*/**/zfs.ko*", recursive=True) if "/updates/" not in p]
    if not vendor:
        # The pin is there only for an install from backports (or Ubuntu)
        if os.path.exists(BACKPORTS_PIN) and _armbian_zfs():
            return "Armbian's repository has ZFS for its kernels, to be used instead"
        return ""
    # natural sort, so 10.x comes after 9.x
    kernel = max({p.split("/")[3] for p in vendor},
                 key=lambda k: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", k)])
    return _("kernel %(kernel)s includes ZFS, so zfs-dkms is no longer needed", kernel=kernel)


FEATURE = register(Feature(
    id="zfs", name="ZFS", section=N_("Storage"), icon="fa fa-database",
    host_only=N_("the host's ZFS kernel module and the disks themselves"),
    description=N_("ZFS pools, datasets, snapshots, encryption, scrubs and replication."),
    # zfs-zed is only a Recommends of zfsutils-linux, and Proxmox's zfs-zed
    # recommends a mail server
    packages=["zfsutils-linux", "zfs-zed"],
    daemons=["zfs-zed"],
    install_recommends=False,
    pre_install="filesystems/zfs_prepare.yml",
    post_install="filesystems/zfs_loaded.yml",
    post_uninstall="filesystems/zfs_cleanup.yml",
    install_note=N_("With a Proxmox or other kernel that includes ZFS, its vendor's zfsutils-linux is "
                    "used. On Armbian, ZFS comes from Armbian's repository and zfs-dkms compiles the module. "
                    "Otherwise ZFS comes from Debian backports and zfs-dkms compiles the module, "
                    "which can take several minutes; that adds contrib to your Debian apt sources and "
                    "a backports entry if they aren't there."),
    in_use=_in_use,
    update_reason=_update_reason,
    unavailable=not_on_arm32("ZFS needs a 64-bit system and more memory than these boards have"),
))
guard_blueprint(zfs_bp, "zfs")


def _run(*cmd, timeout=60, stdin=None):
    """(rc, stdout, stderr). stdin, a secret such as a passphrase, is fed in
    rather than put on the command line."""
    return svc.capture(cmd, timeout=timeout, env=snap.ENV, input=stdin)


def _ok(*cmd, timeout=60, stdin=None):
    """Run cmd; the JSON reply for a route: ok, or its error."""
    rc, out, err = _run(*cmd, timeout=timeout, stdin=stdin)
    if rc:
        return jsonify({"error": (err or out).strip() or f"{cmd[0]} failed ({rc})"}), 400
    return jsonify({"ok": True, "output": out})


def _bad(msg, code=400):
    return jsonify({"error": msg}), code


def _body():
    return request.get_json(silent=True) or {}


def _int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# --- Reading the pools ---

def _status_json(pool=None) -> dict:
    """zpool status -j: {pool name: pool object}."""
    rc, out, _x = _run("zpool", "status", "-j", *([pool] if pool else []))
    try:
        return json.loads(out).get("pools", {}) if rc == 0 else {}
    except ValueError:
        return {}


def _children(node) -> list:
    v = node.get("vdevs") or {}
    return list(v.values()) if isinstance(v, dict) else list(v)


def _sections(name, p) -> list:
    """[(class, top-level vdev)] for data and each special class."""
    out = [("data", v) for v in _children((p.get("vdevs") or {}).get(name, {}))]
    for key, cls in (("logs", "log"), ("l2cache", "cache"), ("special", "special"), ("dedup", "dedup"), ("spares", "spare")):
        sec = p.get(key) or {}
        out += [(cls, v) for v in (sec.values() if isinstance(sec, dict) else sec)]
    return out


def _vdev_type(v) -> str:
    t, n = v.get("vdev_type", ""), v.get("name", "")
    if t == "mirror":
        return "mirror"
    if t.startswith("raidz") or n.startswith("raidz"):
        return "raidz3" if "raidz3" in n else "raidz2" if "raidz2" in n else "raidz1"
    if t.startswith("draid"):
        return "draid"
    return "disk" if v.get("path") else t or "?"


def _leaves(v, group="") -> list:
    if v.get("path"):
        return [{"path": v["path"], "state": str(v.get("state", "")).upper(), "group": group,
                 "read": v.get("read_errors", "0"), "write": v.get("write_errors", "0"),
                 "cksum": v.get("checksum_errors", "0")}]
    out = []
    for c in _children(v):
        out += _leaves(c, v.get("name", group))
    return out


def _scan(p) -> dict:
    s = p.get("scan_stats") or {}
    state = str(s.get("state", "NONE")).upper()
    func = str(s.get("function", "")).lower()
    paused = s.get("scrub_pause", "-") not in ("-", None, "")
    if state == "SCANNING":
        st = "paused" if paused else "running"
        text = f"{func or 'scrub'} {'paused' if paused else 'running'} since {s.get('start_time', '?')}"
    elif state == "FINISHED":
        st, text = "completed", f"{func or 'scrub'} finished {s.get('end_time', '?')}, {s.get('errors', 0)} errors"
    elif state == "CANCELED":
        st, text = "stopped", f"{func or 'scrub'} canceled {s.get('end_time', '?')}"
    else:
        st, text = "none", "never scrubbed"
    return {"scrubstate": st, "scrubactive": st in ("running", "paused"), "lastscrub": text,
            "resilver": func == "resilver" and st == "running"}


def _removal_states() -> dict:
    """{pool: 'active'|'completed'|'canceled'} from the text status, which
    alone shows a vdev removal."""
    rc, out, _x = _run("zpool", "status")
    states, pool, line = {}, None, ""
    for raw in out.splitlines() + ["  pool: -"]:
        m = re.match(r"^\s*pool:\s*(\S+)", raw)
        if m:
            if pool and line:
                states[pool] = ("completed" if "ompleted" in line else "canceled" if "canceled" in line else "active")
            pool, line = m.group(1), ""
        elif re.match(r"^\s*remove:", raw):
            line = raw
    return states


def pools() -> list:
    if not shutil.which("zpool"):
        return []
    rc, out, _x = _run("zpool", "list", "-Hp", "-o", "name,size,alloc,free,frag,dedup,cap,health,altroot")
    status = _status_json()
    removal = _removal_states()
    mps = {}
    rc2, out2, _x = _run("zfs", "list", "-H", "-d", "0", "-o", "name,mountpoint")
    for line in out2.splitlines():
        n, _x, mp = line.partition("\t")
        mps[n] = mp
    rows = []
    for line in out.splitlines() if rc == 0 else []:
        f = line.split("\t")
        if len(f) < 8:
            continue
        name = f[0]
        p = status.get(name, {})
        devices = [d for _x, v in _sections(name, p) for d in _leaves(v)]
        rows.append({"name": name, "size": _int(f[1]), "alloc": _int(f[2]), "free": _int(f[3]),
                     "frag": f[4], "dedup": f[5], "cap": _int(f[6]), "health": f[7],
                     "errors": _int(p.get("error_count", 0)), "mountpoint": mps.get(name, ""),
                     "devices": devices, "removal": removal.get(name, "none"),
                     "status": p.get("status", ""), "action": p.get("action", ""), **_scan(p)})
    return rows


def _pool_or_404(pool):
    return pool if POOL_RE.match(pool or "") and any(p["name"] == pool for p in pools()) else None


# --- Reading the datasets ---

def _keyfile(name) -> str:
    return os.path.join(KEYS_DIR, name.replace("/", "_") + ".key")


def _remote_meta(name) -> str:
    return os.path.join(REMOTE_DIR, name.replace("/", "_") + ".json")


def _read_meta(name) -> dict:
    try:
        with open(_remote_meta(name)) as f:
            meta = json.load(f)
        return meta if isinstance(meta, dict) else {}
    except (OSError, ValueError):
        return {}


def _unlock_method(name, keyloc) -> str:
    """How name is unlocked at boot: keyfile, https, tang, tpm2, tangtpm2 or ''."""
    if os.path.exists(_remote_meta(name)):
        method = _read_meta(name).get("method", "https")
        return method if method in CLEVIS_METHODS else "https"
    return "keyfile" if keyloc.startswith("file://") and os.path.exists(_keyfile(name)) else ""


def _proc_mounted() -> set:
    return {src for src, _x, fstype in snap._mounts() if fstype == "zfs"}


def datasets() -> list:
    if not shutil.which("zfs"):
        return []
    rc, out, _x = _run("zfs", "list", "-Hp", "-t", "filesystem,volume", "-o",
                      "name,type,used,avail,refer,mountpoint,mounted,origin,volsize,refreservation,quota,"
                      "compression,compressratio,encryption,encryptionroot,keystatus,keylocation,canmount")
    if rc:
        return []
    mounted = _proc_mounted()
    users = {}
    rows = []
    for line in out.splitlines():
        f = line.split("\t")
        if len(f) < 18:
            continue
        (name, typ, used, avail, refer, mp, mtd, origin, volsize, refres, quota, comp, ratio, enc, encroot,
         keystatus, keyloc, canmount) = f[:18]
        encrypted = enc not in ("off", "-")
        method = _unlock_method(name, keyloc) if encrypted and encroot == name else ""
        rows.append({
            "name": name, "type": typ, "pool": name.split("/")[0], "root": "/" not in name,
            "used": _int(used), "avail": _int(avail), "refer": _int(refer),
            "mountpoint": mp if typ == "filesystem" and mp not in ("-", "none", "legacy") else "",
            "mounted": typ == "filesystem" and (mtd == "yes" or name in mounted),
            "canmount": canmount, "origin": "" if origin in ("-", "") else origin,
            "volsize": _int(volsize), "thin": typ == "volume" and refres in ("none", "0"),
            "quota": _int(quota), "compression": comp, "compressratio": ratio,
            "encryption": enc if encrypted else "", "encryptionroot": encroot if encrypted else "",
            "isencroot": encrypted and encroot == name, "keystatus": keystatus if encrypted else "",
            "keylocation": keyloc if encrypted else "",
            "autounlock": bool(method), "unlock": method, "remote": method == "https",
            "device": f"/dev/zvol/{name}" if typ == "volume" else "",
        })
    for r in rows:
        if r["mountpoint"]:
            if r["mountpoint"] not in users:
                users[r["mountpoint"]] = svc.path_users([r["mountpoint"]])
            r["users"] = [u for u in users[r["mountpoint"]]
                          if not any(o["mountpoint"] and o["name"] != r["name"] and o["mountpoint"] != r["mountpoint"]
                                     and svc.inside(u["path"], o["mountpoint"]) and svc.inside(o["mountpoint"], r["mountpoint"])
                                     for o in rows)]
        else:
            r["users"] = []
    return rows


def _dataset(name):
    return next((d for d in datasets() if d["name"] == name), None)


def snapshots_list(dataset=None) -> list:
    if not shutil.which("zfs"):
        return []
    cmd = ["zfs", "list", "-Hp", "-t", "snapshot", "-s", "creation", "-o", "name,used,refer,creation,clones"]
    if dataset:
        cmd += ["-d", "1", dataset]
    rc, out, _x = _run(*cmd, timeout=120)
    rows = []
    for line in out.splitlines() if rc == 0 else []:
        f = line.split("\t")
        if len(f) < 5 or "@" not in f[0]:
            continue
        ds, _x, sn = f[0].partition("@")
        rows.append({"name": f[0], "dataset": ds, "snapshot": sn, "used": _int(f[1]), "refer": _int(f[2]),
                     "creation": _int(f[3]), "clones": [c for c in f[4].split(",") if c and c != "-"]})
    return rows


def _has_children(name) -> bool:
    rc, out, _x = _run("zfs", "list", "-H", "-d", "1", "-t", "filesystem,volume", "-o", "name", name)
    return len(out.splitlines()) > 1


def _unit_instance(name) -> str:
    rc, out, _x = _run("systemd-escape", "-p", name)
    return out.strip() if rc == 0 else ""


def _systemctl(*args):
    return _run("systemctl", *args, timeout=60)


def _load_key_unit(name) -> str:
    inst = _unit_instance(name)
    return f"zfs-load-key@{inst}.service" if inst else ""


def _unmask(unit) -> bool:
    """Remove a mask (a /dev/null link) left by versions before 1.0.0+test19.
    systemd refuses every start of a masked unit, so units that need the
    dataset (nfs-server through RequiresMountsFor=) couldn't be restarted."""
    path = os.path.join(SYSTEMD_DIR, unit)
    if unit and os.path.islink(path) and os.readlink(path) == "/dev/null":
        os.unlink(path)
        return True
    return False


def _no_prompt_text(name) -> str:
    # ZFS names can't hold quotes, $, % or \, so the name is safe inside the
    # quotes (zfs-mount-generator embeds it the same way). $$ is systemd's $.
    zfs = shutil.which("zfs") or "/usr/sbin/zfs"
    return ("# Written by ThothNAS (Storage > ZFS)\n"
            f"# dataset={name}\n"
            "# The key is typed in on the ZFS page or fetched by tn-zfs-remote-unlock:\n"
            "# never ask for it at boot, only succeed once it is loaded.\n"
            "[Service]\nExecStart=\n"
            f"ExecStart=/bin/sh -euc '[ \"$$({zfs} get -H -o value keystatus \"{name}\")\" = available ]'\n")


def _set_no_prompt(roots) -> bool:
    """Give the zfs-load-key@ unit of each keylocation=prompt encryption root a
    drop-in that checks the key instead of asking for it: boot doesn't wait
    for a passphrase nobody types, and the unit can still be started once the
    key is loaded. True when anything changed (daemon-reload is the caller's)."""
    changed = False
    for name in roots:
        unit = _load_key_unit(name)
        if unit:
            changed = _write_if_changed(os.path.join(SYSTEMD_DIR, unit + ".d", NO_PROMPT), _no_prompt_text(name)) or changed
            changed = _unmask(unit) or changed
    return changed


def _remove_no_prompt(pool, keep=()) -> bool:
    """Drop-ins of pool's datasets not in keep: destroyed, renamed, unlocked
    from a key file now, or no longer an encryption root."""
    removed = False
    for path in glob.glob(os.path.join(SYSTEMD_DIR, "zfs-load-key@*.service.d", NO_PROMPT)):
        try:
            with open(path) as f:
                m = re.search(r"^# dataset=(.+)$", f.read(), re.M)
        except OSError:
            continue
        if not m or m.group(1).split("/")[0] != pool or m.group(1) in keep:
            continue
        os.unlink(path)
        try:
            os.rmdir(os.path.dirname(path))
        except OSError:
            pass
        removed = True
    return removed


def _update_list_cache(pool):
    """zfs-mount-generator reads /etc/zfs/zfs-list.cache/<pool> at boot to make
    mount units and the units that load keys from file:// key locations; keep
    it current, and the units it makes in step."""
    pool = re.split(r"[/@]", pool)[0]
    os.makedirs(CACHE_DIR, exist_ok=True)
    props = ("name,mountpoint,canmount,atime,relatime,devices,exec,readonly,setuid,nbmand,encroot,keylocation,"
             "org.openzfs.systemd:requires,org.openzfs.systemd:requires-mounts-for,org.openzfs.systemd:before,"
             "org.openzfs.systemd:after,org.openzfs.systemd:wanted-by,org.openzfs.systemd:required-by,"
             "org.openzfs.systemd:nofail,org.openzfs.systemd:ignore")
    rc, out, _x = _run("zfs", "list", "-H", "-t", "filesystem", "-o", props, "-r", pool)
    if rc:
        return
    lines = sorted(out.splitlines())
    with open(os.path.join(CACHE_DIR, pool), "w") as f:
        f.write("\n".join(lines) + "\n")
    _sync_load_key_units(pool, lines)


def _refresh_list_cache(name) -> bool:
    """After a dataset changes, for pools that have a cache file: ZED updates
    it too, but if it misses the event the dataset gets no mount unit."""
    pool = re.split(r"[/@]", name)[0]
    if not os.path.exists(os.path.join(CACHE_DIR, pool)):
        return False
    _update_list_cache(pool)
    return True


def _ensure_list_caches():
    """Pools with a dataset unlocked at boot need their cache file, also
    after an export and import."""
    for pool in {d["pool"] for d in datasets() if d["autounlock"]}:
        if not os.path.exists(os.path.join(CACHE_DIR, pool)):
            _update_list_cache(pool)


def _sync_load_key_units(pool, lines):
    """Make the units the new cache gives match what is unlocked now. The
    generated mount units BindsTo= their root's zfs-load-key@ unit, so after
    daemon-reload systemd unmounts an unlocked dataset whose unit isn't
    active; starting it does nothing when the key is loaded. Cache columns:
    0 name ... 10 encryptionroot, 11 keylocation."""
    mounted, roots, was = _proc_mounted(), {}, []
    for line in lines:
        f = line.split("\t")
        if len(f) < 12 or f[10] in ("", "-"):
            continue
        if f[10] == f[0]:
            roots[f[0]] = f[11]
        if f[0] in mounted:
            was.append(f[0])
    prompt = [n for n, loc in roots.items() if loc == "prompt"]
    _set_no_prompt(prompt)
    _remove_no_prompt(pool, prompt)
    _systemctl("daemon-reload")
    for name in roots:
        unit = _load_key_unit(name)
        rc, out, _x = _run("zfs", "get", "-H", "-o", "value", "keystatus", name)
        if not unit or out.strip() != "available" or _systemctl("is-active", unit)[1].strip() == "active":
            continue
        _systemctl("reset-failed", unit)
        _systemctl("start", unit)
    # Sorted, so parents mount before their children
    now = _proc_mounted()
    for ds in was:
        if ds not in now:
            _run("zfs", "mount", ds)


# --- Disks ---

def candidates() -> list:
    """Whole disks with nothing on them, for new pools and vdevs."""
    from modules.filesystems import _by_id_names, _lsblk
    by_id = _by_id_names()
    out = []
    for d in _lsblk():
        if d.get("type") != "disk" or d.get("children") or d.get("fstype") or d.get("busy") or d.get("ro") \
                or d.get("mountpoint") or str(d.get("name", "")).startswith(("zram", "loop", "zd")):
            continue
        path = d.get("path") or f"/dev/{d['name']}"
        out.append({"path": path, "stable": by_id.get(path, path), "size": d.get("size"),
                    "model": " ".join(filter(None, [d.get("vendor"), d.get("model")])).strip(),
                    "serial": d.get("serial") or "", "usb": blockdev.usb(path)})
    return out


def _resolve(devices, alias) -> list:
    """Device paths as the pool should record them: by-id names survive the
    kernel renaming disks, by-path names follow the port a disk is in."""
    from modules.filesystems import _by_id_names
    by_id = _by_id_names() if alias == "id" else {}
    out = []
    for d in devices:
        real = os.path.realpath(d)
        if alias == "id":
            out.append(by_id.get(real, d))
        elif alias == "path":
            link = next((l for l in sorted(glob.glob("/dev/disk/by-path/*")) if os.path.realpath(l) == real
                         and "-part" not in l), d)
            out.append(link)
        else:
            out.append(real)
    return out


def _pool_disks(pool) -> list:
    p = _status_json(pool).get(pool, {})
    return [x["path"] for _x, v in _sections(pool, p) for x in _leaves(v) if x.get("path")]


def _usb_refusal(pool, new, adding) -> str:
    """USB disks stay out of pools of several disks. Adding any disk to a pool
    makes one, so neither the new disks nor the pool's own may be USB; a
    replaced disk only matters when there are others."""
    disks = _pool_disks(pool)
    if adding:
        return blockdev.usb_refusal(new) or blockdev.usb_refusal(disks)
    return blockdev.usb_refusal(new) if len(disks) > 1 else ""


def _check_devices(devices) -> str:
    if not isinstance(devices, list) or not devices:
        return _("choose at least one disk")
    for d in devices:
        if not isinstance(d, str) or not DEV_RE.match(d):
            return _("disks: /dev/... paths")
        try:
            if not stat.S_ISBLK(os.stat(d).st_mode):
                return _("%(disk)s is not a disk", disk=d)
        except OSError:
            return _("%(disk)s doesn't exist", disk=d)
    if len({os.path.realpath(d) for d in devices}) != len(devices):
        return _("a disk is listed twice")
    return ""


# --- Routes: page and state ---

@zfs_bp.route("/")
@login_required
def index():
    return render_template("zfs/index.html", compression=COMPRESSION, recordsizes=RECORDSIZES, ciphers=CIPHERS)


@zfs_bp.route("/api/pools")
@login_required
def api_pools():
    return jsonify(pools())


@zfs_bp.route("/api/datasets")
@login_required
def api_datasets():
    # keylocation can be an https:// address with a token in it
    return jsonify(roles.hide(datasets(), "keylocation"))


@zfs_bp.route("/api/snapshots")
@login_required
def api_snapshots():
    ds = request.args.get("dataset", "")
    if ds and not NAME_RE.match(ds):
        return _bad(_("not a dataset name"))
    return jsonify(snapshots_list(ds or None))


@zfs_bp.route("/api/candidates")
@login_required
def api_candidates():
    return jsonify(candidates())


# --- Pools ---

@zfs_bp.route("/api/pools", methods=["POST"])
@login_required
def create_pool():
    d = _body()
    name, topo = str(d.get("name", "")).strip(), str(d.get("topology", "basic"))
    devices = d.get("devices") or []
    mp = str(d.get("mountpoint", "")).strip()
    ashift = _int(d.get("ashift"), 0)
    comp, case = str(d.get("compression", "lz4")), str(d.get("casesensitivity", "sensitive"))
    if not POOL_RE.match(name) or POOL_RESERVED.match(name):
        return _bad(_("pool name: a letter, then letters, numbers, _ . : - (not mirror, raidz, spare, log...)"))
    if topo not in TOPOLOGIES:
        return _bad(_("unknown layout"))
    err = _check_devices(devices)
    if err:
        return _bad(err)
    if len(devices) < TOPOLOGIES[topo]:
        return _bad(_("%(layout)s needs at least %(n)s disks", layout=topo, n=TOPOLOGIES[topo]))
    # A pool of one USB disk (a backup disk) has nothing to lose to it
    err = blockdev.usb_refusal(devices) if len(devices) > 1 else ""
    if err:
        return _bad(err)
    if mp and (not mp.startswith("/") or "\n" in mp or mp == "/"):
        return _bad(_("mount point: an absolute folder"))
    if ashift and not 9 <= ashift <= 16:
        return _bad(_("sector size (ashift): 9 to 16, or automatic"))
    if comp not in COMPRESSION or case not in ("sensitive", "insensitive", "mixed"):
        return _bad(_("unknown compression or case sensitivity"))
    cmd = ["zpool", "create"] + (["-f"] if d.get("force") else [])
    if ashift:
        cmd += ["-o", f"ashift={ashift}"]
    cmd += ["-o", "failmode=continue", "-o", "autoexpand=on", "-O", "atime=off", "-O", "acltype=posix",
            "-O", "xattr=sa", "-O", f"casesensitivity={case}", "-O", f"compression={comp}"]
    if mp:
        cmd += ["-m", mp]
    cmd += [name] + ([] if topo == "basic" else [topo]) + _resolve(devices, d.get("devalias", "id"))
    return task_response(start_task(f"Create pool {name}", lambda task: snap.stream(cmd, task.write)))


@zfs_bp.route("/api/importable")
@login_required
def importable():
    """Pools on attached disks that aren't imported."""
    rc, out, err = _run("zpool", "import", timeout=120)
    found, cur = [], None
    for line in (out + err).splitlines():
        m = re.match(r"^\s*pool:\s*(\S+)", line)
        if m:
            cur = {"name": m.group(1), "id": "", "state": "", "status": ""}
            found.append(cur)
        elif cur and (m := re.match(r"^\s*(id|state|status):\s*(.*)", line)):
            cur[m.group(1)] = m.group(2).strip()
    return jsonify(found)


@zfs_bp.route("/api/pools/import", methods=["POST"])
@login_required
def import_pool():
    d = _body()
    name = str(d.get("name", "")).strip()
    cmd = ["zpool", "import"] + (["-f"] if d.get("force") else [])
    if d.get("all"):
        cmd.append("-a")
    elif POOL_RE.match(name) or re.match(r"^\d+$", name):
        cmd.append(name)
    else:
        return _bad(_("choose a pool"))
    def run(task):
        rc = snap.stream(cmd, task.write)
        if rc == 0:
            _ensure_list_caches()
        return rc
    return task_response(start_task("Import pools", run))


POOL_ACTIONS = {
    "export": ["zpool", "export"], "clear": ["zpool", "clear"], "trim": ["zpool", "trim"],
    "upgrade": ["zpool", "upgrade"], "scrub": ["zpool", "scrub"], "scrub-stop": ["zpool", "scrub", "-s"],
    "scrub-pause": ["zpool", "scrub", "-p"], "remove-cancel": ["zpool", "remove", "-s"],
    "reguid": ["zpool", "reguid"],
}


@zfs_bp.route("/api/pools/<pool>/<action>", methods=["POST"])
@login_required
def pool_action(pool, action):
    if action not in POOL_ACTIONS:
        return _bad(_("unknown action"), 404)
    if not _pool_or_404(pool):
        return _bad(_("no such pool"), 404)
    if action == "export":
        users = svc.path_users([d["mountpoint"] for d in datasets() if d["pool"] == pool and d["mountpoint"]])
        if users and not _body().get("force"):
            return _bad("in use: " + "; ".join(f"{u['section']}: {u['what']}" for u in users[:5]))
    rc, out, err = _run(*POOL_ACTIONS[action], pool, timeout=300)
    if rc:
        return _bad((err or out).strip() or f"zpool {action} failed ({rc})")
    if action == "export" and os.path.exists(os.path.join(CACHE_DIR, pool)):
        # No mount units for a pool that isn't there; an import makes it again
        os.unlink(os.path.join(CACHE_DIR, pool))
        _systemctl("daemon-reload")
    return jsonify({"ok": True, "output": out})


TEXTS = {"status": ["zpool", "status", "-v"], "history": ["zpool", "history"], "iostat": ["zpool", "iostat", "-v"],
         "properties": ["zpool", "get", "all"]}


@zfs_bp.route("/api/pools/<pool>/text/<what>")
@login_required
def pool_text(pool, what):
    if what not in TEXTS:
        return _bad(_("unknown report"), 404)
    if not _pool_or_404(pool):
        return _bad(_("no such pool"), 404)
    rc, out, err = _run(*TEXTS[what], pool, timeout=120)
    return jsonify({"text": _no_keys((out or err).rstrip()) or "(nothing)"})


def _no_keys(text) -> str:
    """For someone who isn't an administrator, without the lines about
    encryption keys (a keylocation can be an address with a token in it;
    zpool history replays the commands that set them)."""
    if is_admin():
        return text
    return "\n".join(l for l in text.splitlines() if not re.search(r"key(location|format)?\b|load-key|change-key", l))


@zfs_bp.route("/api/pools/<pool>", methods=["DELETE"])
@login_required
def destroy_pool(pool):
    if not _pool_or_404(pool):
        return _bad(_("no such pool"), 404)
    if _has_children(pool):
        return _bad(_("%(pool)s has datasets; delete them first", pool=pool))
    mps = [d["mountpoint"] for d in datasets() if d["pool"] == pool and d["mountpoint"]]
    users = svc.path_users(mps)
    if users:
        return _bad("in use: " + "; ".join(f"{u['section']}: {u['what']}" for u in users[:5]))
    devices = [x["path"] for _x, v in _sections(pool, _status_json(pool).get(pool, {})) for x in _leaves(v)
               if x["state"] not in ("UNAVAIL", "INUSE", "SPLIT")]

    def run(task):
        rc = snap.stream(["zpool", "destroy", pool], task.write)
        if rc:
            return rc
        for dev in devices:
            snap.stream(["zpool", "labelclear", "-f", dev], task.write)
            snap.stream(["wipefs", "-a", dev], task.write)
            # A pool made on a whole disk partitioned it; clear that too, so
            # the disk shows as empty again
            whole = re.sub(r"-part\d+$", "", dev)
            if whole != dev and os.path.exists(whole):
                snap.stream(["wipefs", "-a", whole], task.write)
        try:
            os.unlink(os.path.join(CACHE_DIR, pool))
        except OSError:
            pass
        _remove_no_prompt(pool)
        _forget_jobs(pool, whole_pool=True)
        _systemctl("daemon-reload")
        return 0
    return task_response(start_task(f"Destroy pool {pool}", run))


@zfs_bp.route("/api/pools/<pool>/devices")
@login_required
def pool_devices(pool):
    """The pool's vdevs, for the disk actions: each disk, and the top-level
    vdevs that can be removed or (a raidz with expansion) grown."""
    if not _pool_or_404(pool):
        return _bad(_("no such pool"), 404)
    p = _status_json(pool).get(pool, {})
    rc, out, _x = _run("zpool", "get", "-H", "-o", "value", "feature@raidz_expansion", pool)
    expansion = out.strip() in ("enabled", "active")
    vdevs = []
    for cls, v in _sections(pool, p):
        t = _vdev_type(v)
        vdevs.append({"name": v.get("name", ""), "class": cls, "type": t, "state": str(v.get("state", "")).upper(),
                      "disks": _leaves(v, v.get("name", "")) if not v.get("path") else _leaves(v),
                      "removable": cls != "data" or not t.startswith(("raidz", "draid")),
                      "attachable": cls in ("data", "special", "log") and (t in ("mirror", "disk") or
                                                                         (t.startswith("raidz") and expansion))})
    return jsonify({"vdevs": vdevs, "expansion": expansion})


@zfs_bp.route("/api/pools/<pool>/vdevs", methods=["POST"])
@login_required
def add_vdev(pool):
    """Add disks: a data vdev of any layout (more space), or a log, cache,
    spare or special vdev. A second log or special disk is attached as a
    mirror of the first rather than striped: losing a lone special vdev
    loses the pool."""
    if not _pool_or_404(pool):
        return _bad(_("no such pool"), 404)
    d = _body()
    cls, topo, devices = str(d.get("class", "data")), str(d.get("topology", "basic")), d.get("devices") or []
    err = _check_devices(devices) or _usb_refusal(pool, devices, adding=True)
    if err:
        return _bad(err)
    devs = _resolve(devices, d.get("devalias", "id"))
    force = ["-f"] if d.get("force") else []
    if cls == "data":
        if topo not in TOPOLOGIES or len(devs) < TOPOLOGIES[topo]:
            return _bad(_("%(layout)s needs at least %(n)s disks", layout=topo, n=TOPOLOGIES.get(topo, 1)))
        cmd = ["zpool", "add"] + force + [pool] + ([] if topo == "basic" else [topo]) + devs
    elif cls in CLASSES:
        if cls in ("log", "special") and len(devs) == 1:
            p = _status_json(pool).get(pool, {})
            first = next((x["path"] for c, v in _sections(pool, p) if c == cls for x in _leaves(v)), None)
            if first:
                return _ok("zpool", "attach", pool, first, devs[0], timeout=120)
        mirror = ["mirror"] if cls in ("log", "special") and len(devs) > 1 else []
        cmd = ["zpool", "add"] + (["-f"] if cls == "special" else force) + [pool, cls] + mirror + devs
    else:
        return _bad(_("unknown kind of vdev"))
    return _ok(*cmd, timeout=120)


def _vdev_state(status, path) -> str:
    """A disk's state in `zpool status -P` output, by its path."""
    for line in status.splitlines():
        f = line.split()
        if len(f) >= 2 and f[0] == path:
            return f[1]
    return ""


@zfs_bp.route("/api/pools/<pool>/device/<action>", methods=["POST"])
@login_required
def device_action(pool, action):
    if not _pool_or_404(pool):
        return _bad(_("no such pool"), 404)
    d = _body()
    dev, new = str(d.get("device", "")), str(d.get("new", ""))
    if not VDEV_RE.match(dev) or dev.startswith("-"):
        return _bad(_("choose a disk or vdev"))
    if action in ("replace", "attach"):
        err = _check_devices([new]) or _usb_refusal(pool, [new], adding=action == "attach")
        if err:
            return _bad(err)
        new = _resolve([new], d.get("devalias", "id"))[0]
    if action == "online":
        # zpool online wants the whole disk to read its label and size
        whole = re.sub(r"-part\d+$", "", dev)
        if whole == dev:
            whole = re.sub(r"^(/dev/[a-z]+)\d+$", r"\1", dev)
        rc, out, err = _run("zpool", "online", pool, whole, timeout=120)
        if rc:
            return jsonify({"error": (err or out).strip() or f"zpool online failed ({rc})"}), 400
        if "remains in faulted state" in out + err:
            # In a raidz that was expanded, zpool online leaves the disk
            # UNAVAIL although its label is fine (OpenZFS 2.4); reopening
            # the pool brings it back. -n: a running scrub carries on.
            _run("zpool", "reopen", "-n", pool, timeout=120)
            rc, out2, _x = _run("zpool", "status", "-P", pool)
            if rc == 0 and _vdev_state(out2, dev) == "ONLINE":
                return jsonify({"ok": True, "output": ""})
        return jsonify({"ok": True, "output": out + err})
    cmds = {"offline": ["zpool", "offline", pool, dev], "detach": ["zpool", "detach", pool, dev],
            "replace": ["zpool", "replace", pool, dev, new], "attach": ["zpool", "attach", pool, dev, new],
            "remove": ["zpool", "remove", pool, dev]}
    if action not in cmds:
        return _bad(_("unknown action"), 404)
    return _ok(*cmds[action], timeout=300)


# --- Properties ---

def _props(kind, name) -> list:
    rc, out, _x = _run("zpool" if kind == "pool" else "zfs", "get", "-H", "all", name)
    rows = []
    for line in out.splitlines() if rc == 0 else []:
        f = line.split("\t")
        if len(f) >= 4:
            rows.append({"property": f[1], "value": f[2], "source": f[3], "readonly": f[3] == "-"})
    return rows


def _target(kind, name):
    if kind == "pool":
        return _pool_or_404(name)
    if kind == "snapshot":
        return name if SNAP_RE.match(name or "") else None
    return name if NAME_RE.match(name or "") else None


@zfs_bp.route("/api/properties")
@login_required
def get_props():
    kind, name = request.args.get("kind", "dataset"), request.args.get("name", "")
    if kind not in ("pool", "dataset", "snapshot") or not _target(kind, name):
        return _bad(_("no such pool or dataset"), 404)
    return jsonify(_props(kind, name))


@zfs_bp.route("/api/properties", methods=["PUT"])
@login_required
def set_props():
    d = _body()
    kind, name, changes = d.get("kind", "dataset"), str(d.get("name", "")), d.get("properties") or []
    if kind not in ("pool", "dataset", "snapshot") or not _target(kind, name):
        return _bad(_("no such pool or dataset"), 404)
    if not isinstance(changes, list):
        return _bad(_("properties: a list"))
    for c in changes:
        p, v, inherit = str(c.get("property", "")), str(c.get("value", "")), bool(c.get("inherit"))
        if not PROP_RE.match(p) or "\n" in v or len(v) > 1024:
            return _bad(_("not a property: %(name)s", name=p))
        if inherit and kind != "pool":
            cmd = ["zfs", "inherit", p, name]
        else:
            cmd = ["zpool" if kind == "pool" else "zfs", "set", f"{p}={v}", name]
        rc, out, err = _run(*cmd)
        if rc:
            return _bad(f"{p}: {(err or out).strip()}")
    if kind == "dataset" and changes:
        # mountpoint, canmount and others are in the cache
        _refresh_list_cache(name)
    return jsonify({"ok": True})


# --- Datasets ---

@zfs_bp.route("/api/datasets", methods=["POST"])
@login_required
def create_dataset():
    """A filesystem or a volume, encrypted with a passphrase when one is given."""
    d = _body()
    parent, leaf, typ = str(d.get("parent", "")), str(d.get("name", "")).strip(), d.get("type", "filesystem")
    name = f"{parent}/{leaf}"
    if not NAME_RE.match(parent) or not LEAF_RE.match(leaf) or typ not in ("filesystem", "volume"):
        return _bad(_("name: letters, numbers, _ . : - inside an existing pool or filesystem"))
    cmd = ["zfs", "create", "-p"]
    comp, rs, case = str(d.get("compression", "")), str(d.get("recordsize", "")), str(d.get("casesensitivity", ""))
    if comp and comp not in COMPRESSION or rs not in RECORDSIZES or case not in ("", "sensitive", "insensitive", "mixed"):
        return _bad(_("unknown compression, record size or case sensitivity"))
    if comp:
        cmd += ["-o", f"compression={comp}"]
    stdin = None
    passphrase = str(d.get("passphrase", ""))
    if d.get("encrypt"):
        cipher = str(d.get("cipher", "aes-256-gcm"))
        if cipher not in CIPHERS or len(passphrase) < 8 or len(passphrase) > 512 or "\n" in passphrase:
            return _bad(_("encryption needs a passphrase of 8 to 512 characters"))
        cmd += ["-o", f"encryption={cipher}", "-o", "keyformat=passphrase", "-o", "keylocation=prompt"]
        stdin = passphrase + "\n"
    if typ == "volume":
        size = str(d.get("size", "")).replace(" ", "").replace("iB", "").replace("i", "")
        if not SIZE_RE.match(size):
            return _bad(_("size: a number with K, M, G or T, such as 100G"))
        cmd += (["-s"] if d.get("thin") else []) + ["-V", size.upper()]
        if d.get("volblocksize"):
            vbs = str(d["volblocksize"])
            if vbs not in ("4K", "8K", "16K", "32K", "64K", "128K"):
                return _bad(_("unknown block size"))
            cmd += ["-o", f"volblocksize={vbs}"]
    else:
        mp = str(d.get("mountpoint", "")).strip()
        if mp and (not mp.startswith("/") or "\n" in mp or mp == "/"):
            return _bad(_("mount point: an absolute folder"))
        if mp:
            cmd += ["-o", f"mountpoint={mp}"]
        if rs:
            cmd += ["-o", f"recordsize={rs}"]
        if case:
            cmd += ["-o", f"casesensitivity={case}"]
    rc, out, err = _run(*cmd, name, timeout=120, stdin=stdin)
    if rc:
        return _bad((err or out).strip())
    if typ == "filesystem":
        # Children of an encrypted parent may not mount by themselves when
        # created from a service
        _run("zfs", "mount", name)
    if d.get("encrypt") and d.get("autounlock"):
        err = _local_autounlock(name, passphrase)
        if err:
            return _bad(_("created, but not unlocked at boot: %(reason)s", reason=err))
    else:
        _refresh_list_cache(name)
    return jsonify({"ok": True})


def _holders(mountpoint) -> str:
    """The programs keeping a filesystem busy, one per line. fuser prints
    only their PIDs on stdout (the names go to stderr, mixed with the
    mount itself), so the names come from /proc."""
    rc, out, _x = _run("fuser", "-m", mountpoint)
    lines = []
    for pid in sorted({int(m) for m in re.findall(r"\d+", out)}):
        try:
            with open(f"/proc/{pid}/comm") as f:
                name = f.read().strip()
            user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
        except (OSError, KeyError):
            continue
        lines.append(f"{name} (PID {pid}, {user})")
    return "\n".join(lines)


@zfs_bp.route("/api/datasets/rename", methods=["POST"])
@login_required
def rename_dataset():
    d = _body()
    name, leaf = str(d.get("name", "")), str(d.get("newname", "")).strip()
    if not NAME_RE.match(name) or "/" not in name or not LEAF_RE.match(leaf):
        return _bad(_("choose a filesystem or volume and a new name"))
    ds = _dataset(name)
    if not ds:
        return _bad(_("no such dataset"), 404)
    if ds["users"]:
        return _bad("in use, and those settings would point at the old folder: "
                    + "; ".join(f"{u['section']}: {u['what']}" for u in ds["users"][:5]))
    new = name.rsplit("/", 1)[0] + "/" + leaf
    rc, out, err = _run("zfs", "rename", name, new, timeout=120)
    if rc:
        msg = (err or out).strip()
        if "busy" in msg and ds["mountpoint"]:
            msg += f". Programs using {ds['mountpoint']}:\n{_holders(ds['mountpoint']) or 'none found'}"
        return _bad(msg)
    _rename_jobs(name, new)
    _refresh_list_cache(new)
    return jsonify({"ok": True})


@zfs_bp.route("/api/datasets/clone", methods=["POST"])
@login_required
def clone():
    """A writable copy, next to the original, of a snapshot or (through a
    snapshot made for it) of a dataset as it is now."""
    d = _body()
    source, leaf = str(d.get("source", "")), str(d.get("name", "")).strip()
    if not LEAF_RE.match(leaf) or not (NAME_RE.match(source) or SNAP_RE.match(source)):
        return _bad(_("choose a snapshot or dataset and a name"))
    ds = source.split("@")[0]
    if "/" not in ds and "@" not in source:
        return _bad(_("clone a filesystem or a snapshot, not a pool"))
    target = (ds.rsplit("/", 1)[0] if "/" in ds else ds) + "/" + leaf
    if "@" not in source:
        source = f"{ds}@{snap.snap_name('clone')}"
        rc, out, err = _run("zfs", "snapshot", source)
        if rc:
            return _bad((err or out).strip())
    rc, out, err = _run("zfs", "clone", "-p", source, target, timeout=120)
    if rc:
        return _bad((err or out).strip())
    _refresh_list_cache(target)
    return jsonify({"ok": True})


@zfs_bp.route("/api/datasets/promote", methods=["POST"])
@login_required
def promote():
    name = str(_body().get("name", ""))
    if not NAME_RE.match(name):
        return _bad(_("choose a clone"))
    return _ok("zfs", "promote", name, timeout=120)


@zfs_bp.route("/api/datasets/mount", methods=["POST"])
@login_required
def mount():
    d = _body()
    name = str(d.get("name", ""))
    if not NAME_RE.match(name):
        return _bad(_("choose a filesystem"))
    if d.get("mount", True):
        return _ok("zfs", "mount", name)
    ds = _dataset(name)
    if ds and ds["users"]:
        return _bad("in use: " + "; ".join(f"{u['section']}: {u['what']}" for u in ds["users"][:5]))
    return _ok("zfs", "unmount", name)


@zfs_bp.route("/api/datasets/delete", methods=["POST"])
@login_required
def delete_dataset():
    """A filesystem or volume and its snapshots. Never one with child
    datasets, or one that shares or jobs use."""
    name = str(_body().get("name", ""))
    if not NAME_RE.match(name) or "/" not in name:
        return _bad(_("choose a filesystem or volume (a pool is destroyed from its row)"))
    ds = _dataset(name)
    if not ds:
        return _bad(_("no such dataset"), 404)
    if _has_children(name):
        return _bad(_("%(name)s has child datasets; delete them first", name=name))
    if ds["users"]:
        return _bad("in use: " + "; ".join(f"{u['section']}: {u['what']}" for u in ds["users"][:5]))
    shared = ds["type"] == "volume" and blockdev.exported_by(f"/dev/zvol/{name}")
    if shared:
        return _bad(shared)
    clones = [c for s in snapshots_list(name) for c in s["clones"]]
    if clones:
        return _bad(_("its snapshots have clones (%(clones)s); delete or promote them first", clones=', '.join(clones[:5])))

    def run(task):
        rc = snap.stream(["zfs", "destroy", "-r", name], task.write)
        if rc:
            return rc
        _forget_jobs(name)
        for f in (_keyfile(name), _remote_meta(name)):
            try:
                os.unlink(f)
            except OSError:
                pass
        _manage_remote_unlock()
        unit = _load_key_unit(name)
        if unit:
            _systemctl("stop", unit)
            _unmask(unit)
        # The refresh also removes its no-prompt drop-in
        if not _refresh_list_cache(name):
            _systemctl("daemon-reload")
        return 0
    return task_response(start_task(f"Delete {name}", run))


@zfs_bp.route("/api/datasets/details")
@login_required
def details():
    name = request.args.get("name", "")
    if not (NAME_RE.match(name) or SNAP_RE.match(name)):
        return _bad(_("no such dataset"), 404)
    rc, out, err = _run("zfs", "get", "all", name)
    return jsonify({"text": _no_keys((out or err).rstrip())})


# --- Snapshots ---

@zfs_bp.route("/api/snapshots", methods=["POST"])
@login_required
def create_snapshot():
    d = _body()
    ds, name = str(d.get("dataset", "")), str(d.get("name", "")).strip() or snap.snap_name("manual")
    if not NAME_RE.match(ds) or not LEAF_RE.match(name):
        return _bad(_("choose a dataset; snapshot name: letters, numbers, _ . : -"))
    mp = (_dataset(ds) or {}).get("mountpoint")
    if mp:
        snap.flush_write_cache(mp, lambda text: None)
    return _ok("zfs", "snapshot", *(["-r"] if d.get("recursive") else []), f"{ds}@{name}", timeout=120)


@zfs_bp.route("/api/snapshots/delete", methods=["POST"])
@login_required
def delete_snapshot():
    """One snapshot, or with range: it and every earlier or later one of the
    same dataset, or all of them."""
    d = _body()
    name, rng = str(d.get("name", "")), str(d.get("range", "one"))
    m = SNAP_RE.match(name)
    if not m:
        return _bad(_("choose a snapshot"))
    ds, sn = m.groups()
    arg = {"one": name, "earlier": f"{ds}@%{sn}", "later": f"{ds}@{sn}%", "all": f"{ds}@%"}.get(rng)
    if not arg:
        return _bad(_("unknown range"))
    flags = ["-r"] if d.get("recursive") else []
    return task_response(start_task(f"Delete snapshots of {ds}", lambda task: snap.stream(["zfs", "destroy"] + flags + [arg], task.write)))


@zfs_bp.route("/api/snapshots/rollback", methods=["POST"])
@login_required
def rollback():
    """Put the dataset back as it was in the snapshot. Later snapshots are
    destroyed only when asked: ZFS can roll back to the latest one alone."""
    d = _body()
    name = str(d.get("name", ""))
    if not SNAP_RE.match(name):
        return _bad(_("choose a snapshot"))
    return _ok("zfs", "rollback", *(["-r"] if d.get("destroy_newer") else []), name, timeout=300)


@zfs_bp.route("/api/snapshots/diff")
@login_required
def diff():
    name = request.args.get("name", "")
    if not SNAP_RE.match(name):
        return _bad(_("choose a snapshot"))
    rc, out, err = _run("zfs", "diff", "-FH", name, timeout=300)
    if rc:
        return _bad((err or out).strip())
    kinds = {"+": "added", "-": "removed", "M": "changed", "R": "renamed"}
    rows = []
    for line in out.splitlines()[:5000]:
        f = line.split("\t")
        if len(f) >= 3:
            rows.append({"change": kinds.get(f[0], f[0]), "type": f[1], "path": " → ".join(f[2:])})
    return jsonify({"changes": rows, "truncated": len(out.splitlines()) > 5000})


# --- Encryption ---

def _encroot(name) -> str:
    rc, out, _x = _run("zfs", "get", "-H", "-o", "value", "encryptionroot", name)
    v = out.strip()
    return v if rc == 0 and v not in ("", "-") else name


def _check_key(name, key) -> str:
    """Whether key unlocks name, without loading it (load-key -n)."""
    rc, out, err = _run("zfs", "load-key", "-n", "-L", "prompt", _encroot(name), stdin=key + "\n")
    return "" if rc == 0 else f"that passphrase doesn't unlock {name}"


def _local_autounlock(name, key) -> str:
    err = _check_key(name, key)
    if err:
        return err
    os.makedirs(KEYS_DIR, mode=0o700, exist_ok=True)
    path = _keyfile(name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key)
    try:
        os.unlink(_remote_meta(name))
    except OSError:
        pass
    rc, out, e = _run("zfs", "set", f"keylocation=file://{path}", name)
    if rc:
        return (e or out).strip()
    _after_autounlock(name)
    return ""


def _write_meta(name, meta):
    """Where tn-zfs-remote-unlock finds name's key at boot, root's alone (it
    can hold a passphrase); the key file of another method goes."""
    try:
        os.unlink(_keyfile(name))
    except OSError:
        pass
    os.makedirs(REMOTE_DIR, mode=0o700, exist_ok=True)
    fd = os.open(_remote_meta(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(meta, f, indent=2)


def _clevis_pin(method, url="", thp="") -> tuple:
    """(pin, config) for clevis encrypt: one pin, or sss needing both."""
    pins = {}
    if "tang" in CLEVIS_METHODS[method]:
        pins["tang"] = {"url": url, **({"thp": thp} if thp else {})}
    if "tpm2" in CLEVIS_METHODS[method]:
        pins["tpm2"] = {}
    return next(iter(pins.items())) if len(pins) == 1 else ("sss", {"t": 2, "pins": pins})


def _clevis_seal(pin, config, key) -> tuple:
    """(jwe, error): key sealed by Clevis, and opened again straight away so
    a wrong Tang address or a TPM2 that won't do it shows now, not at boot."""
    # -y trusts the keys the Tang server advertises, unless a thumbprint is given
    rc, out, err = _run("clevis", "encrypt", pin, json.dumps(config), "-y", stdin=key, timeout=120)
    jwe = out.strip()
    if rc or not jwe:
        return "", (err or out).strip() or f"clevis encrypt failed ({rc})"
    rc, out, err = _run("clevis", "decrypt", stdin=jwe, timeout=120)
    if rc:
        return "", (err or out).strip() or f"clevis decrypt failed ({rc})"
    if out != key:
        return "", "what Clevis gave back isn't the passphrase"
    return jwe, ""


def _clevis_autounlock(task, name, method, key, url, thp, timeout) -> int:
    """Seal name's passphrase with Clevis for tn-zfs-remote-unlock to open
    at boot. Only the sealed form (a JWE) is kept."""
    write = task.write
    from features import is_installed, update_in_task
    if not is_installed("clevis"):
        from modules.luks import CLEVIS
        rc = update_in_task(CLEVIS, task, "Installing Clevis first")
        if rc:
            return rc
    pin, config = _clevis_pin(method, url, thp)
    write(f"$ clevis encrypt {pin} {json.dumps(config)}\n")
    jwe, err = _clevis_seal(pin, config, key)
    if err:
        write(err + "\n")
        return 1
    _write_meta(name, {"dataset": name, "method": method, "pin": pin, "config": config, "jwe": jwe,
                       "network_timeout": timeout})
    rc, out, err = _run("zfs", "set", "keylocation=prompt", name)
    if rc:
        write((err or out).strip() + "\n")
        return rc
    _after_autounlock(name)
    write(f"{name} unlocks at boot with Clevis ({pin}).\n")
    return 0


def _after_autounlock(name):
    """Update the generator's cache: a file:// key location gets a unit that
    loads the key at boot, a prompt one (remote unlock, or none) the
    no-prompt drop-in, so boot doesn't stop at a passphrase prompt."""
    _manage_remote_unlock()
    _unmask(_load_key_unit(name))
    _update_list_cache(name.split("/")[0])


def _manage_remote_unlock():
    """tn-zfs-remote-unlock runs at boot only while a dataset fetches its key."""
    remote = bool(glob.glob(os.path.join(REMOTE_DIR, "*.json")))
    if remote:
        _write_unit()
        os.makedirs(os.path.dirname(UNLOCK_DROPIN), exist_ok=True)
        with open(UNLOCK_DROPIN, "w") as f:
            f.write("# Written by ThothNAS (Storage > ZFS)\n[Unit]\n"
                    f"After={UNLOCK_SERVICE}\nWants={UNLOCK_SERVICE}\n")
        _systemctl("daemon-reload")
        _systemctl("enable", UNLOCK_SERVICE)
    else:
        changed = False
        for f in (UNLOCK_DROPIN,):
            if os.path.exists(f):
                os.unlink(f)
                changed = True
        if os.path.exists(UNLOCK_UNIT):
            _systemctl("disable", UNLOCK_SERVICE)
        if changed:
            _systemctl("daemon-reload")


def _write_unit():
    text = ("# Written by ThothNAS (Storage > ZFS)\n[Unit]\n"
            "Description=Load ZFS encryption keys from a web server, a Tang server or the TPM2\n"
            "DefaultDependencies=no\nAfter=zfs-import.target\nBefore=shutdown.target\nConflicts=shutdown.target\n"
            f"ConditionDirectoryNotEmpty={REMOTE_DIR}\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
            f"ExecStart={BIN_DIR}/tn-zfs-remote-unlock\n\n[Install]\nWantedBy=multi-user.target\n")
    try:
        with open(UNLOCK_UNIT) as f:
            if f.read() == text:
                return
    except OSError:
        pass
    with open(UNLOCK_UNIT, "w") as f:
        f.write(text)


def _share_root(name) -> list:
    """The filesystems that share name's key: its children and clones."""
    pool = name.split("/")[0]
    rc, out, _x = _run("zfs", "get", "-H", "-r", "-t", "filesystem,volume", "-o", "name,property,value",
                      "encryptionroot,mountpoint,canmount,type", pool)
    props = {}
    for line in out.splitlines():
        f = line.split("\t")
        if len(f) == 3:
            props.setdefault(f[0], {})[f[1]] = f[2]
    return sorted((ds, p) for ds, p in props.items() if p.get("encryptionroot") == name)


@zfs_bp.route("/api/encryption/<action>", methods=["POST"])
@login_required
def encryption(action):
    d = _body()
    name = str(d.get("name", ""))
    if not NAME_RE.match(name):
        return _bad(_("choose an encrypted dataset"))
    key = str(d.get("passphrase", ""))
    if "\n" in key or len(key) > 512:
        return _bad(_("not a passphrase"))
    root = _encroot(name)
    if action in ("load", "unload") and root != name:
        return _bad(_("%(name)s uses the key of %(root)s; unlock %(root)s instead", name=name, root=root) if action == "load"
                    else _("%(name)s uses the key of %(root)s; lock %(root)s instead", name=name, root=root))

    if action == "load":
        rc, out, err = _run("zfs", "load-key", name, stdin=key + "\n")
        if rc:
            return _bad((err or out).strip())
        mounted, errors = _proc_mounted(), []
        # A unit masked by an earlier version can't be started below
        rc, loc, _x = _run("zfs", "get", "-H", "-o", "value", "keylocation", name)
        if loc.strip() == "prompt" and os.path.exists(os.path.join(CACHE_DIR, name.split("/")[0])) \
                and _set_no_prompt([name]):
            _systemctl("daemon-reload")
        for ds, p in _share_root(name):
            if p.get("type") != "filesystem" or p.get("mountpoint") in ("none", "legacy", "-") or p.get("canmount") == "off":
                continue
            # A failed zfs-load-key@ unit (no passphrase at boot) makes systemd
            # unmount the dataset again the moment it's mounted
            unit = _load_key_unit(ds)
            if unit:
                _systemctl("reset-failed", unit)
                _systemctl("start", unit)
            if ds in mounted:
                continue
            rc, out, err = _run("zfs", "mount", ds)
            if ds not in _proc_mounted():
                errors.append(f"{ds}: {(err or out).strip() or 'not mounted'}")
        if errors:
            return _bad("the key is loaded, but: " + "; ".join(errors))
        return jsonify({"ok": True})

    if action == "unload":
        # unload-key -r also locks encryption roots below this one, and a
        # child still mounted there keeps the parent busy: unmount them too
        rc, out, _x = _run("zfs", "get", "-H", "-r", "-t", "filesystem", "-o", "name,value", "mountpoint", name)
        below = {f[0]: {"type": "filesystem", "mountpoint": f[1]}
                 for f in (l.split("\t") for l in out.splitlines()) if len(f) == 2}
        sharing = sorted({**dict(_share_root(name)), **below}.items())
        users =svc.path_users([p["mountpoint"] for _x, p in sharing if p.get("mountpoint", "").startswith("/")])
        if users and not d.get("force"):
            return _bad("in use: " + "; ".join(f"{u['section']}: {u['what']}" for u in users[:5]))
        for ds, p in reversed(sharing):
            if p.get("type") == "filesystem":
                _run("zfs", "unmount", "-f", ds)
        rc, out, err = _run("zfs", "unload-key", "-r", name)
        if rc:
            return _bad((err or out).strip())
        # Otherwise they stay active (RemainAfterExit) with the key gone, and
        # starting them later does nothing instead of checking the key
        rc, out, _x = _run("zfs", "get", "-H", "-r", "-t", "filesystem,volume", "-o", "name,value", "encryptionroot", name)
        units = [_load_key_unit(f[0]) for f in (l.split("\t") for l in out.splitlines()) if len(f) == 2 and f[0] == f[1]]
        if any(units):
            _systemctl("stop", *filter(None, units))
        return jsonify({"ok": True})

    if action == "change":
        new = str(d.get("new_passphrase", ""))
        if len(new) < 8 or len(new) > 512 or "\n" in new:
            return _bad(_("the new passphrase needs 8 to 512 characters"))
        if key:
            _run("zfs", "load-key", root, stdin=key + "\n")
        # From the prompt, whatever keylocation says: a file:// location would
        # be read instead of the new passphrase
        rc, out, err = _run("zfs", "change-key", "-o", "keyformat=passphrase", "-o", "keylocation=prompt", root,
                            stdin=new + "\n")
        if rc:
            return _bad((err or out).strip())
        if os.path.exists(_keyfile(root)):
            err = _local_autounlock(root, new)
            if err:
                return _bad(_("changed, but unlocking at boot failed: %(reason)s", reason=err))
        meta = _read_meta(root)
        if meta.get("method") in CLEVIS_METHODS and meta.get("pin") and isinstance(meta.get("config"), dict):
            # The sealed passphrase is the old one: seal the new one the same way
            jwe, err = _clevis_seal(meta["pin"], meta["config"], new)
            if err:
                return _bad(_("changed, but unlocking at boot failed: %(reason)s", reason=err))
            _write_meta(root, {**meta, "jwe": jwe})
        return jsonify({"ok": True})

    if action == "autounlock":
        method = str(d.get("method", ""))
        if method in CLEVIS_METHODS:
            url, thp = str(d.get("url", "")).strip(), str(d.get("thp", "")).strip()
            if "tang" in method and not TANG_URL_RE.match(url):
                return _bad(_("enter the Tang server URL, e.g. http://tang.example:7500"))
            if thp and not THP_RE.match(thp):
                return _bad(_("a thumbprint has only letters, digits, - and _"))
            if "tpm2" in method and not (os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0")):
                return _bad(_("this system has no TPM2"))
            if not key:
                return _bad(_("enter the passphrase"))
            err = _check_key(root, key)
            if err:
                return _bad(err)
            timeout = max(10, min(600, _int(d.get("timeout"), 60)))
            return task_response(start_task(
                f"Unlock {root} at boot with Clevis",
                lambda task: _clevis_autounlock(task, root, method, key, url, thp, timeout)))
        if d.get("remote"):
            url = str(d.get("url", "")).strip()
            if not re.match(r"^https://[^\s]+$", url):
                return _bad(_("the key's address must start with https://"))
            timeout = max(10, min(600, _int(d.get("timeout"), 60)))
            meta = {"dataset": root, "url": url, "insecure": bool(d.get("insecure")), "network_timeout": timeout}
            if key:
                meta["decrypt_passphrase"] = key
            _write_meta(root, meta)
            rc, out, err = _run("zfs", "set", "keylocation=prompt", root)
            if rc:
                return _bad((err or out).strip())
            _after_autounlock(root)
            return jsonify({"ok": True})
        if len(key) < 8:
            return _bad(_("enter the passphrase"))
        err = _local_autounlock(root, key)
        return _bad(err) if err else jsonify({"ok": True})

    if action == "noautounlock":
        rc, out, err = _run("zfs", "set", "keylocation=prompt", root)
        if rc:
            return _bad((err or out).strip())
        for f in (_keyfile(root), _remote_meta(root)):
            try:
                os.unlink(f)
            except OSError:
                pass
        _after_autounlock(root)
        return jsonify({"ok": True})

    if action == "encrypt-key":
        # For a key kept on a web server: encrypted with a second passphrase
        # that only this NAS knows, so the server alone can't unlock it
        secret = str(d.get("secret", ""))
        if not key or not secret:
            return _bad(_("enter the dataset passphrase and a passphrase to protect it with"))
        try:
            r = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-base64", "-pass", "env:TN_KEY_PASS"],
                               input=key.encode(), capture_output=True, timeout=30,
                               env={**snap.ENV, "TN_KEY_PASS": secret})
        except (OSError, subprocess.TimeoutExpired) as e:
            return _bad(str(e))
        if r.returncode:
            return _bad(r.stderr.decode(errors="replace").strip())
        return jsonify({"encrypted": r.stdout.decode().strip()})
    return _bad(_("unknown action"), 404)


# --- ARC and settings ---

def arc() -> dict:
    stats = {}
    try:
        with open(ARCSTATS) as f:
            for line in f:
                p = line.split()
                if len(p) == 3 and p[2].isdigit():
                    stats[p[0]] = int(p[2])
    except OSError:
        return {}
    hits, misses = stats.get("hits", 0), stats.get("misses", 0)
    return {"size": stats.get("size", 0), "c_max": stats.get("c_max", 0), "c_min": stats.get("c_min", 0),
            "target": stats.get("c", 0), "hits": hits, "misses": misses,
            "ratio": round(hits * 100 / (hits + misses), 1) if hits + misses else 0,
            "l2_size": stats.get("l2_size", 0), "l2_hits": stats.get("l2_hits", 0), "l2_misses": stats.get("l2_misses", 0)}


@zfs_bp.route("/api/arc")
@login_required
def api_arc():
    tool = shutil.which("zarcsummary") or shutil.which("arc_summary")
    text = ""
    if tool and os.path.exists(ARCSTATS):
        rc, out, err = _run(tool, timeout=30)
        text = out or err
    return jsonify({"stats": arc(), "summary": text.rstrip() or "No ARC summary tool (arc_summary) found."})


def _settings() -> dict:
    return svc.settings(PREFIX, DEFAULTS)


def _modprobe_text(s) -> str:
    lines = []
    if int(s["arcmax"]):
        lines.append(f"options zfs zfs_arc_max={int(s['arcmax']) * 1048576}")
    if int(s["arcmin"]):
        lines.append(f"options zfs zfs_arc_min={int(s['arcmin']) * 1048576}")
    if s["extra"].strip():
        lines.append(s["extra"].strip())
    return ("# Written by ThothNAS (Storage > ZFS)\n" + "\n".join(lines) + "\n") if lines else ""


def _zed_block(s) -> str:
    if s["zed_notify"] != "1":
        return ""
    # ZED mails through tn-notify, which takes mail's options
    return "\n".join([ZED_BEGIN, 'ZED_EMAIL_ADDR="root"', f'ZED_EMAIL_PROG="{BIN_DIR}/tn-notify"',
                      "ZED_EMAIL_OPTS=\"--event zfs -s '@SUBJECT@' @ADDRESS@\"", "ZED_NOTIFY_INTERVAL_SECS=3600",
                      "ZED_NOTIFY_VERBOSE=0", ZED_END]) + "\n"


def _write_if_changed(path, text, mode=0o644) -> bool:
    try:
        with open(path) as f:
            if f.read() == text:
                return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.chmod(path + ".tmp", mode)
    os.replace(path + ".tmp", path)
    return True


def _write_zed(s) -> bool:
    """ThothNAS's lines in zed.rc (a marked block; the rest is the package's)
    and the hook that logs every event for the Events tab."""
    if not os.path.isdir(os.path.dirname(ZED_RC)):
        return False
    hook = ("#!/bin/sh\n# Written by ThothNAS (Storage > ZFS): one line per ZFS event for the Events tab\n"
            'if [ "${ZEVENT_SUBCLASS}" = "history_event" ] && [ -n "${ZEVENT_HISTORY_INTERNAL_STR}" ]; then\n'
            '    CLASS="history_event: ${ZEVENT_HISTORY_INTERNAL_STR}"\nelse\n    CLASS="${ZEVENT_SUBCLASS:-unknown}"\nfi\n'
            f'umask 027\necho "$(date -Iseconds): ${{ZEVENT_POOL:--}} ${{CLASS}}" >> {EVENTS_LOG}\nexit 0\n')
    changed = _write_if_changed(ZED_HOOK, hook, 0o755)
    try:
        with open(ZED_RC) as f:
            text = f.read()
    except OSError:
        text = ""
    text = re.sub(rf"\n?{re.escape(ZED_BEGIN)}.*?{re.escape(ZED_END)}\n?", "\n", text, flags=re.S).rstrip("\n") + "\n"
    block = _zed_block(s)
    return _write_if_changed(ZED_RC, text + ("\n" + block if block else "")) or changed


def apply(write) -> int:
    """Write the ARC limits, ZED's settings and the remote unlock unit from
    the settings, and apply what can be without a restart."""
    s = _settings()
    text = _modprobe_text(s)
    if text:
        changed = _write_if_changed(MODPROBE, text)
    else:
        changed = os.path.exists(MODPROBE)
        if changed:
            os.unlink(MODPROBE)
    for key in ("arcmax", "arcmin"):
        p = f"/sys/module/zfs/parameters/zfs_{key[:3]}_{key[3:]}"
        if os.path.exists(p):
            try:
                with open(p, "w") as f:
                    f.write(str(int(s[key]) * 1048576))
            except OSError as e:
                write(f"{p}: {e}\n")
    if _write_zed(s) and shutil.which("zfs"):
        _systemctl("restart", "zfs-zed")
    _manage_remote_unlock()
    if changed and shutil.which("update-initramfs"):
        # The limits are read when the module loads, which can be in the initramfs
        return snap.stream(["update-initramfs", "-u", "-k", os.uname().release], write)
    return 0


@zfs_bp.route("/api/settings")
@login_required
def get_settings():
    return jsonify(_settings())


@zfs_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = _body()
    v = {"arcmax": str(max(0, _int(d.get("arcmax")))), "arcmin": str(max(0, _int(d.get("arcmin")))),
         "extra": "\n".join(l.strip() for l in str(d.get("extra", "")).splitlines() if l.strip()),
         "zed_notify": "1" if svc.flag(d.get("zed_notify")) else "0"}
    if int(v["arcmax"]) and int(v["arcmin"]) > int(v["arcmax"]):
        return _bad(_("the smallest ARC can't be larger than the largest"))
    if any(not re.match(r"^options zfs( [a-z0-9_]+=[A-Za-z0-9_.,:-]+)+$", l) for l in v["extra"].splitlines()):
        return _bad(_("extra options are lines such as: options zfs zfs_txg_timeout=10"))
    svc.save_settings(PREFIX, v)
    return task_response(start_task("Apply ZFS settings", lambda task: apply(task.write)))


@zfs_bp.route("/api/log/<which>")
@login_required
def log(which):
    path = {"jobs": LOG_FILE, "events": EVENTS_LOG, "unlock": UNLOCK_LOG}.get(which)
    if not path:
        return _bad(_("unknown log"), 404)
    return jsonify({"log": svc.tail(path, 400), "file": path})


@zfs_bp.route("/api/replication-key")
@login_required
@admin_required
def replication_key():
    try:
        return jsonify({"key": snap.public_key()})
    except (OSError, subprocess.CalledProcessError) as e:
        return _bad(_("couldn't make the key: %(reason)s", reason=e), 500)


# --- Scheduled jobs: snapshots, scrubs, replication ---

# The dataset of a job that fetches is another machine's, whatever its name
JOB_TABLES = (("zfs_snapshot_jobs", ""), ("zfs_replication_jobs", " AND mode != 'pull'"))


def _forget_jobs(name, whole_pool=False):
    """Jobs for a dataset that's gone (or every dataset of a pool)."""
    with get_db() as conn:
        for table, also in JOB_TABLES:
            conn.execute(f"DELETE FROM {table} WHERE (dataset = ? OR dataset LIKE ?){also}", (name, name + "/%"))
        if whole_pool:
            conn.execute("DELETE FROM zfs_scrub_jobs WHERE pool = ?", (name,))
    from scheduler import sync_cron
    sync_cron()


def _rename_jobs(old, new):
    with get_db() as conn:
        for table, also in JOB_TABLES:
            conn.execute(f"UPDATE {table} SET dataset = ? || substr(dataset, ?) WHERE (dataset = ? OR dataset LIKE ?){also}",
                         (new, len(old) + 1, old, old + "/%"))
        # Under its old name, a job that fetches would start over with a full copy
        conn.execute("UPDATE zfs_replication_jobs SET dest = ? || substr(dest, ?) "
                     "WHERE (dest = ? OR dest LIKE ?) AND mode = 'pull'", (new, len(old) + 1, old, old + "/%"))


def _own_snapshots(ds, prefix) -> list:
    return [s["snapshot"] for s in snapshots_list(ds) if snap.stamp_of(s["snapshot"], prefix)]


def _pool_free(pool):
    rc, out, _x = _run("zpool", "list", "-Hp", "-o", "cap", pool)
    return 100 - _int(out.strip(), 100) if rc == 0 else None


def run_snapshot_job(job, write) -> int:
    def work(w):
        ds = job["dataset"]
        mp = (_dataset(ds) or {}).get("mountpoint")
        if mp:
            snap.flush_write_cache(mp, w)
        r = ["-r"] if job["recursive"] else []
        rc = snap.stream(["zfs", "snapshot"] + r + [f"{ds}@{snap.snap_name(job['prefix'])}"], w)
        if rc:
            return rc
        names = _own_snapshots(ds, job["prefix"])

        def delete(sn):
            return snap.stream(["zfs", "destroy"] + r + [f"{ds}@{sn}"], w)
        rc = snap.prune(names, job["prefix"], job["retention"], job["retention_unit"], job["min_free"],
                        lambda: _pool_free(ds.split("/")[0]), delete, w)
        w(f"Done: {len(_own_snapshots(ds, job['prefix']))} snapshot(s) of {ds} named {job['prefix']}-*\n")
        return rc
    return snap.job_output(f"ZFS snapshot of {job['dataset']}", job, work, write, LOG_FILE)


def run_scrub_job(job, write) -> int:
    def work(w):
        names = [p["name"] for p in pools() if job["pool"] in ("*", p["name"])
                 and (job["pool"] != "*" or p["health"] == "ONLINE")]
        if not names:
            w(f"No pool {'is online' if job['pool'] == '*' else job['pool']}\n")
            return 0 if job["pool"] == "*" else 1
        rc = 0
        for p in names:
            # -w waits for the scrub, so the job's result says what it found
            r = snap.stream(["zpool", "scrub", "-w", p], w)
            code, out, _x = _run("zpool", "status", "-x", p)
            w(out)
            if r or "is healthy" not in out:
                rc = 2
        return rc
    return snap.job_output(f"ZFS scrub of {'every pool' if job['pool'] == '*' else job['pool']}", job, work, write, LOG_FILE)


def _prune_fetched(dest, prefix, keep, recursive, write) -> int:
    """Remove all but the newest keep snapshots a job fetched to dest. In the
    order they arrived here: names and creation times are the other machine's
    word. The newest always stays, as the next run starts from it."""
    if keep <= 0:
        return 0
    rc, out, err = _run("zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-s", "createtxg", "-d", "1", dest, timeout=120)
    if rc:
        write(err or out)
        return rc
    own = [n for n in out.splitlines() if snap.stamp_of(n.partition("@")[2], prefix)]
    failed = 0
    for n in own[:-keep]:
        failed |= snap.stream(["zfs", "destroy"] + (["-r"] if recursive else []) + [n], write) != 0
    if failed:
        write("The copy is up to date, but some old snapshots here couldn't be removed\n")
    return 1 if failed else 0


def run_replication_job(job, write) -> int:
    """Snapshot the dataset (or take its newest snapshot with the prefix)
    and send it to the destination: incrementally from the newest snapshot
    both sides have (or a bookmark of it), or in full the first time.

    The other machine is the destination (mode remote) or the source (pull).
    A pull never uses receive -F, so nothing done to the source, by mistake or
    by an intruder, rolls back or deletes anything here."""
    pull = job["mode"] == "pull"

    def work(w):
        ds, prefix, dest = job["dataset"], job["prefix"], job["dest"]

        def on_src(*cmd):
            return snap.ssh_cmd(job, *cmd) if pull else list(cmd)

        def on_dest(*cmd):
            return snap.ssh_cmd(job, *cmd) if job["mode"] == "remote" else list(cmd)

        def src_snapshots():
            if not pull:
                return _own_snapshots(ds, prefix)
            _rc, out, _err = _run(*on_src("zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-s", "creation",
                                          "-d", "1", ds), timeout=120)
            return [n for n in (l.partition("@")[2] for l in out.splitlines()) if snap.stamp_of(n, prefix)]
        recursive = bool(job["recursive"])
        keep_here = int(job.get("dest_retention") or 0) if pull else 0
        if pull:
            # Said now, not later as missing snapshots
            rc, out, err = _run(*on_src("zfs", "list", "-H", "-o", "name", ds), timeout=120)
            if rc:
                w(err or out)
                w(f"Couldn't read {ds} on {job['host']}: check that this NAS's key is allowed there and the dataset exists\n")
                return rc
        if job["nosnapshot"]:
            own = src_snapshots()
            if not own:
                w(f"No snapshot {ds}@{prefix}-* to send; the prefix must match the snapshot job's\n")
                return 1
            name = own[-1]
            rc, out, _x = _run(*on_dest("zfs", "list", "-H", "-t", "snapshot", f"{dest}@{name}"), timeout=120)
            if rc == 0:
                w(f"{dest} already has {name}: up to date\n")
                return _prune_fetched(dest, prefix, keep_here, recursive, w)
        else:
            name = snap.snap_name(prefix)
            rc, out, err = _run(*on_src("zfs", "snapshot", *(["-r"] if recursive else []), f"{ds}@{name}"))
            if rc:
                w(err or out)
                return rc
            w(f"Snapshot {ds}@{name}\n")
        new = f"{ds}@{name}"
        flags = (["-w"] if job["raw"] else []) + (["-R"] if recursive else [])
        if pull:
            # Any change here would block the next receive, so read-only. A
            # recursive stream brings the source's properties: not where to
            # mount things on this NAS, nor what to share from it
            opts = ["-o", "readonly=on"] + (["-x", "mountpoint", "-x", "sharenfs", "-x", "sharesmb"] if recursive else [])
        else:
            opts = ["-F"]
        receive = on_dest("zfs", "receive", *opts, dest)
        base = None
        if job["bookmarks"] and not recursive:
            rc, out, _x = _run(*on_src("zfs", "list", "-H", "-t", "bookmark", "-o", "name", "-r", ds), timeout=120)
            marks = [b for b in out.splitlines() if b.startswith(f"{ds}#{prefix}-")]
            if marks:
                rc, _x,_x_ = _run(*on_dest("zfs", "list", "-H", "-t", "snapshot", f"{dest}@{marks[-1].split('#', 1)[1]}"), timeout=120)
                base = marks[-1] if rc == 0 else None
        if not base:
            rc, out, _x = _run(*on_dest("zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-r", dest), timeout=120)
            theirs = {l.split("@", 1)[1] for l in out.splitlines() if l.startswith(f"{dest}@")}
            for sn in reversed(src_snapshots()):
                if sn != name and sn in theirs:
                    base = f"{ds}@{sn}"
                    break
        if base:
            w(f"Incremental send from {base}\n")
            rc = snap.pipe(on_src("zfs", "send", *flags, "-i", base, new), receive, w)
        else:
            if pull and _run("zfs", "list", "-H", "-o", "name", dest)[0] == 0:
                w(f"{dest} already exists and has no snapshot in common with {ds} on {job['host']}. A job that fetches "
                  f"never overwrites what is here: choose a new destination, or rename or delete {dest}\n")
                return 1
            w("No snapshot in common with the destination: sending everything\n")
            rc = snap.pipe(on_src("zfs", "send", *flags, new), receive, w)
        if rc:
            return rc
        if int(job["retention"]) > 0 and not job["nosnapshot"]:
            r = ["-r"] if recursive else []
            for sn in snap.to_prune(src_snapshots(), prefix, job["retention"], "count"):
                snap.stream(on_src("zfs", "destroy", *r, f"{ds}@{sn}"), w)
        if job["bookmarks"] and not recursive:
            snap.stream(on_src("zfs", "bookmark", new, f"{ds}#{name}"), w)
            rc2, out, _x = _run(*on_src("zfs", "list", "-H", "-t", "bookmark", "-o", "name", "-r", ds), timeout=120)
            for b in out.splitlines():
                if b.startswith(f"{ds}#{prefix}-") and b != f"{ds}#{name}":
                    snap.stream(on_src("zfs", "destroy", b), w)
        rc = _prune_fetched(dest, prefix, keep_here, recursive, w)
        if rc:
            return rc
        w("Replication finished\n")
        return 0
    there = f"{job['ssh_user']}@{job['host']}:"
    source = (there if pull else "") + job["dataset"]
    where = (there if job["mode"] == "remote" else "") + job["dest"]
    return snap.job_output(f"ZFS replication {source} -> {where}", job, work, write, LOG_FILE)


def _snapshot_values(d):
    v = snap.common_values(d)
    v.update(snap.retention_values(d))
    v["dataset"], v["recursive"] = str(d.get("dataset", "")), 1 if svc.flag(d.get("recursive")) else 0
    if not NAME_RE.match(v["dataset"]):
        raise ValueError(_("choose a filesystem or volume"))
    return v


def _scrub_values(d):
    v = snap.common_values(d)
    v["pool"] = str(d.get("pool", "*"))
    if v["pool"] != "*" and not POOL_RE.match(v["pool"]):
        raise ValueError(_("choose a pool"))
    return v


def _replication_values(d):
    v = snap.common_values(d)
    v.update({"dataset": str(d.get("dataset", "")).strip(), "dest": str(d.get("dest", "")).strip(),
              "prefix": str(d.get("prefix", "") or "replicate").strip(), "mode": str(d.get("mode", "local")),
              "recursive": 1 if svc.flag(d.get("recursive")) else 0, "raw": 1 if svc.flag(d.get("raw")) else 0,
              "nosnapshot": 1 if svc.flag(d.get("nosnapshot")) else 0,
              "bookmarks": 1 if svc.flag(d.get("bookmarks")) else 0})
    try:
        v["retention"] = int(d.get("retention") or 0)
        v["dest_retention"] = int(d.get("dest_retention") or 0) if v["mode"] == "pull" else 0
    except (TypeError, ValueError):
        raise ValueError(_("keep: a number"))
    if not NAME_RE.match(v["dataset"]) or not NAME_RE.match(v["dest"]) or "/" not in v["dest"]:
        raise ValueError(_("choose what to send, and a destination dataset inside a pool (pool/name)"))
    if not snap.PREFIX_RE.match(v["prefix"]):
        raise ValueError(_(snap.PREFIX_HELP))
    if not 0 <= v["retention"] <= 1000 or not 0 <= v["dest_retention"] <= 1000:
        raise ValueError(_("keep 0 (all) to 1000"))
    if v["mode"] in ("remote", "pull"):
        v.update(snap.ssh_values(d))
    elif v["mode"] == "local":
        v.update({"host": "", "ssh_user": "root", "ssh_port": 22})
        if v["dest"] == v["dataset"] or v["dest"].startswith(v["dataset"] + "/"):
            raise ValueError(_("the destination can't be inside what is sent"))
    else:
        raise ValueError(_("unknown destination kind"))
    return v


KINDS = [snap.Kind("zfs-snapshot", "zfs_snapshot_jobs", _snapshot_values, run_snapshot_job, "snapshot job"),
         snap.Kind("zfs-scrub", "zfs_scrub_jobs", _scrub_values, run_scrub_job, "scrub job"),
         snap.Kind("zfs-replicate", "zfs_replication_jobs", _replication_values, run_replication_job, "replication job")]
snap.job_routes(zfs_bp, KINDS, "ZFS")


def cron_jobs() -> list:
    # Jobs stay in the database if the feature is uninstalled, but don't run
    return snap.cron_jobs(KINDS) if shutil.which("zfs") else []


def run_scheduled(kind, job_id, write) -> int:
    return snap.run_scheduled(KINDS, kind, job_id, write)


def migrate_masks():
    """Versions before 1.0.0+test19 masked the zfs-load-key@ unit of datasets
    unlocked by passphrase; replace each mask with the no-prompt drop-in."""
    masks = [p for p in glob.glob(os.path.join(SYSTEMD_DIR, "zfs-load-key@*.service"))
             if os.path.islink(p) and os.readlink(p) == "/dev/null"]
    if not masks or not shutil.which("zfs"):
        return
    rc, out, _x = _run("zpool", "list", "-H", "-o", "name")
    pools = set(out.split()) if rc == 0 else set()
    for path in masks:
        inst = os.path.basename(path)[len("zfs-load-key@"):-len(".service")]
        rc, out, _x = _run("systemd-escape", "-u", "-p", inst)
        name = out.strip().lstrip("/")
        if rc or name.split("/")[0] not in pools:
            continue  # pool not imported: leave it alone
        rc, out, _x = _run("zfs", "get", "-H", "-o", "value", "keylocation,encryptionroot", name)
        vals = out.split()
        if rc:
            os.unlink(path)  # the dataset is gone
        elif vals == ["prompt", name]:
            _set_no_prompt([name])
    _systemctl("daemon-reload")


def restore_apply(write) -> int:
    if not shutil.which("zfs"):
        return 0
    for f in glob.glob(os.path.join(KEYS_DIR, "*.key")):
        os.chmod(f, 0o600)
    rc = apply(write)
    # The pools are imported by then; datasets whose key file came back can open
    if glob.glob(os.path.join(KEYS_DIR, "*.key")):
        snap.stream(["zfs", "load-key", "-a"], write)
        snap.stream(["zfs", "mount", "-a"], write)
        for pool in {d["pool"] for d in datasets() if d["autounlock"]}:
            _update_list_cache(pool)
    return rc


register_apply("zfs", restore_apply, "storage", feature="zfs")


def _mountpoints() -> list:
    rc, out, _x = _run("zfs", "list", "-H", "-t", "filesystem", "-o", "name,mountpoint") if shutil.which("zfs") else (1, "", "")
    return [("dataset " + n, mp) for n, _x, mp in (l.partition("\t") for l in out.splitlines()) if mp.startswith("/")]


svc.register_mounts("ZFS", "/zfs/", _mountpoints)
