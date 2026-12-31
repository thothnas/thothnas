#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Configuration backup and restore (docs/developer/06-config-backup.md).

A backup is one encrypted file: the database plus what lives only outside
it (local users, Samba passwords, key files, KVM definitions, compose stack
files...). Restoring puts those back, installs the features the backup had,
brings up the storage and then has every section rewrite its system files
from the restored database, through the steps registered in restore.py.

File layout: MAGIC, then one JSON line with the encryption parameters, then
AES-256-GCM ciphertext (the JSON line is its associated data) of a gzipped
tar holding manifest.json and the files under files/<real path>.
"""

import base64
import glob
import grp
import io
import json
import logging
import os
import pwd
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from flask import Blueprint, jsonify, request, send_file

import features
import restore
from auth import login_required
from config import load_config
from db import get_db, get_db_file, init_db
from i18n import gettext as _
from modules import svc
from modules.settings import ON_TIME
from restore import WriteTask
from scheduler import sync_cron, valid_cron
from tasks import start_task, task_response

logger = logging.getLogger(__name__)
configbackup_bp = Blueprint("configbackup", __name__)

FORMAT = 1
MAGIC = b"THOTHNAS-CONFIG-BACKUP\n"
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
CONF_FILE = "/etc/thothnas.conf"
SECRET_FILE = "/etc/thothnas.secret"
BEFORE_RESTORE = "/etc/thothnas.db.before-restore"
STAGING = "/var/lib/thothnas/restore"
STAGING_MAX_AGE = 3600
LUKS_KEYS = "/etc/luks-keys"
KEY_DIRS = ["/etc/bcachefs/keys", "/etc/thothnas/sftp-keys", "/etc/thothnas/ssh-keys", "/etc/thothnas/rsync-keys", "/etc/thothnas/themes", "/etc/thothnas/fonts",
            "/etc/thothnas/login", "/etc/thothnas/backgrounds", "/etc/zfs/keys", "/etc/zfs/remote-keys", "/etc/thothnas/replication-keys",
            "/etc/thothnas/acme"]
CRYPTTAB = "/etc/crypttab"
FSTAB = "/etc/fstab"
BCACHEFS_MARK = "# thothnas-bcachefs"
STACK_FILE_MAX = 1024 * 1024
# History, not setup: emptied in the backup's copy of the database
HISTORY_TABLES = ("error_log", "metrics_samples", "tempmon_readings", "script_logs", "command_history",
                  "notify_messages", "notify_deliveries", "notify_state", "dedupe_groups", "dedupe_files",
                  "login_sessions", "job_catchup")
# Not counted when deciding whether this system has been set up yet
NOT_SETUP_TABLES = HISTORY_TABLES + ("settings", "user_prefs", "tempmon_sensors", "borg_archives")
PREFIX = "confbackup_"
DEFAULTS = {"enabled": "0", "folder": "", "cron": "0 4 * * *", "keep": "7", "passphrase": "", "luks_keys": "1"}
UPLOAD_MAX = 200 * 1024 * 1024


def _run(*cmd, timeout=120, input=None):
    return svc.capture(cmd, timeout=timeout, input=input)


def _have(cmd) -> bool:
    return shutil.which(cmd) is not None


# --- Encryption ---

def _key(passphrase, salt, params):
    return Scrypt(salt=salt, length=32, **params).derive(passphrase.encode())


def encrypt(data: bytes, passphrase: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    header = json.dumps({"format": FORMAT, "kdf": "scrypt", **SCRYPT,
                         "salt": base64.b64encode(salt).decode(),
                         "nonce": base64.b64encode(nonce).decode()}).encode() + b"\n"
    return MAGIC + header + AESGCM(_key(passphrase, salt, SCRYPT)).encrypt(nonce, data, header)


def decrypt(blob: bytes, passphrase: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError(_("this isn't a ThothNAS configuration backup"))
    rest = blob[len(MAGIC):]
    end = rest.find(b"\n")
    try:
        head = json.loads(rest[:end])
        params = {k: int(head[k]) for k in ("n", "r", "p")}
        salt, nonce = base64.b64decode(head["salt"]), base64.b64decode(head["nonce"])
    except (ValueError, KeyError):
        raise ValueError(_("the backup file is damaged"))
    if int(head.get("format", 0)) > FORMAT:
        raise ValueError(_("this backup was made by a newer ThothNAS; update ThothNAS first"))
    try:
        return AESGCM(_key(passphrase, salt, params)).decrypt(nonce, rest[end + 1:], rest[:end + 1])
    except InvalidTag:
        raise ValueError(_("wrong passphrase, or the file is damaged"))


# --- What the system has now ---

def thothnas_version() -> str:
    rc, out, _ = _run("dpkg-query", "-W", "-f=${Version}", "thothnas")
    return out.strip() if rc == 0 and out.strip() else "unknown"


def _os_release() -> dict:
    out = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                out[k] = v.strip('"')
    except OSError:
        pass
    return {"name": out.get("PRETTY_NAME", ""), "id": out.get("ID", ""), "version": out.get("VERSION_ID", "")}


def _timezone() -> str:
    try:
        return os.path.realpath("/etc/localtime").split("/zoneinfo/", 1)[1]
    except (IndexError, OSError):
        return ""


def _shadow() -> dict:
    out = {}
    try:
        with open("/etc/shadow") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if len(p) > 1:
                    out[p[0]] = p[1]
    except OSError:
        pass
    return out


def _local(uid) -> bool:
    return 1000 <= uid < 60000


def _users_and_groups():
    """Local (non-system) users with their password hashes and group
    memberships, and local groups."""
    hashes = _shadow()
    groups = [{"name": g.gr_name, "gid": g.gr_gid} for g in grp.getgrall() if _local(g.gr_gid)]
    users = []
    for p in pwd.getpwall():
        if not _local(p.pw_uid):
            continue
        member_of = sorted(g.gr_name for g in grp.getgrall() if p.pw_name in g.gr_mem)
        users.append({"name": p.pw_name, "uid": p.pw_uid, "gid": p.pw_gid, "gecos": p.pw_gecos,
                      "home": p.pw_dir, "shell": p.pw_shell, "hash": hashes.get(p.pw_name, "!"),
                      "groups": member_of})
    return users, groups


def _blkid() -> list:
    rc, out, _ = _run("blkid", "-o", "export")
    devs, cur = [], {}
    for line in out.splitlines() + [""]:
        if not line.strip():
            if cur:
                devs.append(cur)
            cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k] = v
    return devs


def _storage() -> dict:
    """What the setup's storage is made of, by identity on disk."""
    s = {"md": [], "zfs": [], "lvm": [], "luks": [], "mounts": []}
    if _have("mdadm"):
        _, out, _ = _run("mdadm", "--detail", "--scan")
        s["md"] = sorted(set(re.findall(r"UUID=([0-9a-f:]+)", out)))
    if _have("zpool"):
        _, out, _ = _run("zpool", "list", "-H", "-o", "name,guid")
        s["zfs"] = [{"name": n, "guid": g} for n, g in (l.split("\t") for l in out.splitlines() if "\t" in l)]
    if _have("vgs"):
        _, out, _ = _run("vgs", "--noheadings", "-o", "vg_name,vg_uuid")
        s["lvm"] = [{"name": p[0], "uuid": p[1]} for p in (l.split() for l in out.splitlines()) if len(p) == 2]
    s["luks"] = sorted(d["UUID"] for d in _blkid() if d.get("TYPE") == "crypto_LUKS" and d.get("UUID"))
    try:
        with get_db() as conn:
            s["mounts"] = [{"device": r["device"], "mountpoint": r["mountpoint"]}
                           for r in conn.execute("SELECT device, mountpoint FROM fs_mounts WHERE enabled = 1")]
    except sqlite3.Error:
        pass
    return s


def _virsh(*args, uri="qemu:///system"):
    return _run("virsh", "-c", uri, *args, timeout=60)


def _kvm() -> dict:
    """libvirt definitions; the XML itself goes into the archive."""
    out = {"domains": [], "networks": [], "pools": []}
    if not _have("virsh"):
        return out
    for kind, list_cmd, dump in (("pools", "pool-list", "pool-dumpxml"), ("networks", "net-list", "net-dumpxml"),
                                 ("domains", "list", "dumpxml")):
        rc, names, _ = _virsh(list_cmd, "--all", "--name")
        if rc:
            continue
        for name in filter(None, (n.strip() for n in names.splitlines())):
            rc, xml, _ = _virsh(dump, "--inactive", *(["--security-info"] if kind == "domains" else []), name)
            if rc:
                continue
            info_cmd = {"pools": "pool-info", "networks": "net-info", "domains": "dominfo"}[kind]
            _, info, _ = _virsh(info_cmd, name)
            auto = bool(re.search(r"^Autostart:\s+(yes|enable)", info, re.M | re.I))
            entry = {"name": name, "autostart": auto, "xml": xml}
            if kind == "domains":
                entry["disks"] = re.findall(r"<source file=['\"]([^'\"]+)['\"]", xml)
            out[kind].append(entry)
    return out


def _crypttab_entries() -> list:
    """crypttab lines for devices by UUID: the LUKS section's auto-unlock."""
    try:
        with open(CRYPTTAB) as f:
            return [l for l in f.read().splitlines() if l.strip() and not l.lstrip().startswith("#")
                    and len(l.split()) > 1 and l.split()[1].startswith("UUID=")]
    except OSError:
        return []


def _bcachefs_fstab() -> list:
    try:
        with open(FSTAB) as f:
            return [l for l in f.read().splitlines() if BCACHEFS_MARK in l]
    except OSError:
        return []


def is_fresh() -> bool:
    """Nothing set up yet: no features installed through ThothNAS, and no
    rows in any table that holds setup (shares, jobs, mounts...). A feature
    whose packages came with the OS (SFTP's openssh-server) doesn't count."""
    if any(features.feature_status(f)["state"] in ("installed", "outdated") for f in features.FEATURES.values()):
        return False
    with get_db() as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                              "AND name NOT LIKE 'sqlite_%'")]
        return not any(conn.execute(f'SELECT 1 FROM "{t}" LIMIT 1').fetchone()
                       for t in tables if t not in NOT_SETUP_TABLES)


# --- Making a backup ---

def _add_file(tar, path, arcname=None):
    try:
        tar.add(path, arcname=arcname or "files" + path, recursive=False)
    except OSError as e:
        logger.warning(f"config backup: skipping {path}: {e}")


def _add_tree(tar, root):
    for dirpath, _, names in os.walk(root):
        _add_file(tar, dirpath)
        for n in names:
            _add_file(tar, os.path.join(dirpath, n))


def _add_bytes(tar, name, data: bytes, mode=0o600):
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), mode, int(time.time())
    tar.addfile(info, io.BytesIO(data))


def _db_snapshot(path):
    """A consistent copy of the live database (SQLite's backup API), with
    the history tables emptied."""
    src, dst = sqlite3.connect(get_db_file()), sqlite3.connect(path)
    try:
        src.backup(dst)
        for t in HISTORY_TABLES:
            try:
                dst.execute(f'DELETE FROM "{t}"')
            except sqlite3.Error:
                pass
        dst.commit()
        dst.execute("VACUUM")
    finally:
        src.close()
        dst.close()


def _stacks() -> list:
    """Compose stacks with the small files at the top of their folders
    (compose file, .env, overrides); their data folders are left out."""
    try:
        with get_db() as conn:
            rows = [dict(r) for r in conn.execute("SELECT name, path FROM compose_files")]
    except sqlite3.Error:
        return []
    out = []
    for r in rows:
        files, links = [], {}
        if os.path.isdir(r["path"]):
            root = os.path.realpath(r["path"])
            for e in sorted(os.scandir(r["path"]), key=lambda e: e.name):
                if e.is_symlink():
                    # Links between a stack's own files (compose.yml -> <name>.yml, .env -> <name>.env)
                    # are kept as names, since Compose reads .env only through the link.
                    target = os.path.realpath(e.path)
                    if os.path.dirname(target) == root and os.path.isfile(target):
                        links[e.name] = os.path.basename(target)
                elif e.is_file() and e.stat().st_size <= STACK_FILE_MAX:
                    files.append(e.path)
        out.append({"name": r["name"], "path": r["path"], "files": files, "links": links})
    return out


def build_backup(luks_keys=True) -> bytes:
    """The gzipped tar for a backup, not yet encrypted."""
    cfg = load_config()
    users, groups = _users_and_groups()
    kvm = _kvm()
    stacks = _stacks()
    manifest = {
        "format": FORMAT,
        "thothnas_version": thothnas_version(),
        "created": datetime.now().isoformat(timespec="seconds"),
        "hostname": socket.gethostname(),
        "timezone": _timezone(),
        "os": _os_release(),
        "features": sorted(fid for fid in features.FEATURES if features.is_installed(fid)),
        "users": users,
        "groups": groups,
        "storage": _storage(),
        "kvm": {k: [{x: v for x, v in e.items() if x != "xml"} for e in kvm[k]] for k in kvm},
        "crypttab": _crypttab_entries(),
        "bcachefs_fstab": _bcachefs_fstab(),
        "stacks": stacks,
        "luks_keys": bool(luks_keys),
        "samba_passwords": False,
    }
    buf = io.BytesIO()
    with tempfile.TemporaryDirectory() as tmp, tarfile.open(fileobj=buf, mode="w:gz") as tar:
        _db_snapshot(f"{tmp}/thothnas.db")
        _add_file(tar, f"{tmp}/thothnas.db", "thothnas.db")
        for path in (CONF_FILE, SECRET_FILE, cfg.ssl_cert, cfg.ssl_key):
            if path and os.path.isfile(path):
                _add_file(tar, path)
        for d in KEY_DIRS + ([LUKS_KEYS] if luks_keys else []):
            if os.path.isdir(d):
                _add_tree(tar, d)
        for s in stacks:
            for f in s["files"]:
                _add_file(tar, f)
        if _have("pdbedit"):
            rc, _, _ = _run("pdbedit", "-e", f"smbpasswd:{tmp}/smbpasswd")
            if rc == 0 and os.path.isfile(f"{tmp}/smbpasswd"):
                _add_file(tar, f"{tmp}/smbpasswd", "samba/smbpasswd")
                manifest["samba_passwords"] = True
        for kind, entries in kvm.items():
            for e in entries:
                _add_bytes(tar, f"kvm/{kind}/{e['name']}.xml", e["xml"].encode())
        _add_bytes(tar, "manifest.json", json.dumps(manifest, indent=1).encode())
    return buf.getvalue()


def backup_file_name() -> str:
    return f"thothnas-config-{socket.gethostname()}-{datetime.now():%Y%m%d-%H%M%S}.tnbackup"


# --- Inspecting a backup (the restore preview) ---

def _clean_staging():
    os.makedirs(STAGING, mode=0o700, exist_ok=True)
    for d in glob.glob(f"{STAGING}/*"):
        if time.time() - os.path.getmtime(d) > STAGING_MAX_AGE:
            shutil.rmtree(d, ignore_errors=True)


def _staged(token) -> str:
    if not re.fullmatch(r"[0-9a-f]{32}", token or ""):
        raise ValueError(_("no such upload; upload the backup again"))
    path = f"{STAGING}/{token}"
    if not os.path.isfile(f"{path}/manifest.json"):
        raise ValueError(_("the upload has expired; upload the backup again"))
    return path


def unpack(blob: bytes, passphrase: str) -> str:
    """Decrypt and unpack into a private staging folder; returns its token."""
    data = decrypt(blob, passphrase)
    _clean_staging()
    token = secrets.token_hex(16)
    path = f"{STAGING}/{token}"
    os.mkdir(path, 0o700)
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            # "data" refuses absolute paths, .. and links out of the folder
            tar.extractall(path, filter="data")
        with open(f"{path}/manifest.json") as f:
            json.load(f)
    except (tarfile.TarError, OSError, ValueError) as e:
        shutil.rmtree(path, ignore_errors=True)
        raise ValueError(_("the backup's contents are damaged: %(reason)s", reason=e))
    return token


def _manifest(path) -> dict:
    with open(f"{path}/manifest.json") as f:
        return json.load(f)


def _newer(theirs, ours) -> bool:
    if "unknown" in (theirs, ours):
        return False
    return subprocess.run(["dpkg", "--compare-versions", theirs, "gt", ours]).returncode == 0


def _user_plan(m) -> dict:
    plan = {"create": [], "exist": [], "clash": [], "groups_create": [], "groups_clash": []}
    for g in m["groups"]:
        try:
            have = grp.getgrnam(g["name"])
            if have.gr_gid != g["gid"]:
                plan["groups_clash"].append(_("%(name)s: has id %(here)s here, %(theirs)s in the backup",
                                               name=g["name"], here=have.gr_gid, theirs=g["gid"]))
            continue
        except KeyError:
            pass
        try:
            other = grp.getgrgid(g["gid"])
            plan["groups_clash"].append(_("%(name)s: id %(id)s belongs to %(other)s here",
                                           name=g["name"], id=g["gid"], other=other.gr_name))
        except KeyError:
            plan["groups_create"].append(g["name"])
    for u in m["users"]:
        try:
            have = pwd.getpwnam(u["name"])
            if have.pw_uid != u["uid"]:
                plan["clash"].append(_("%(name)s: has id %(here)s here, %(theirs)s in the backup",
                                        name=u["name"], here=have.pw_uid, theirs=u["uid"]))
            else:
                plan["exist"].append(u["name"])
            continue
        except KeyError:
            pass
        try:
            other = pwd.getpwuid(u["uid"])
            plan["clash"].append(_("%(name)s: id %(id)s belongs to %(other)s here",
                                    name=u["name"], id=u["uid"], other=other.pw_name))
        except KeyError:
            plan["create"].append(u["name"])
    return plan


def _storage_plan(m) -> list:
    """Each piece of storage the setup needs, found or not (yet)."""
    st, items = m["storage"], []
    blk = _blkid()
    uuids = {d.get("UUID") for d in blk} | {d.get("UUID_SUB") for d in blk}
    md_uuids = {d.get("UUID", "").replace("-", "") for d in blk if d.get("TYPE") == "linux_raid_member"}
    for u in st.get("md", []):
        items.append({"kind": _("RAID array"), "name": u, "found": u.replace(":", "") in md_uuids})
    importable = ""
    if st.get("zfs") and _have("zpool"):
        importable = _run("zpool", "import")[1] + _run("zpool", "list", "-H", "-o", "guid")[1]
    for p in st.get("zfs", []):
        items.append({"kind": _("ZFS pool"), "name": p["name"], "found": p["guid"] in importable})
    lvm = _run("vgs", "--noheadings", "-o", "vg_uuid")[1] if st.get("lvm") and _have("vgs") else ""
    for v in st.get("lvm", []):
        items.append({"kind": _("LVM volume group"), "name": v["name"], "found": v["uuid"] in lvm,
                      "note": "" if v["uuid"] in lvm else _("may be inside an encrypted or RAID device")})
    for u in st.get("luks", []):
        items.append({"kind": _("Encrypted device"), "name": u, "found": u in uuids})
    for mnt in st.get("mounts", []):
        dev = mnt["device"]
        found = dev.split("=", 1)[1] in uuids if dev.startswith("UUID=") else os.path.exists(dev)
        items.append({"kind": _("Mount"), "name": f"{mnt['mountpoint']} ({dev})", "found": found,
                      "note": "" if found else _("may be inside an encrypted, RAID or LVM device")})
    return items


def preview(token) -> dict:
    path = _staged(token)
    m = _manifest(path)
    ours = thothnas_version()
    return {
        "token": token,
        "created": m["created"], "hostname": m["hostname"], "os": m["os"]["name"],
        "thothnas_version": m["thothnas_version"], "this_version": ours,
        "too_new": _newer(m["thothnas_version"], ours),
        "fresh": is_fresh(),
        "features": [{"id": fid, "name": features.FEATURES[fid].name if fid in features.FEATURES else fid,
                      "installed": fid in features.FEATURES and features.is_installed(fid),
                      "known": fid in features.FEATURES} for fid in m["features"]],
        "users": _user_plan(m),
        "storage": _storage_plan(m),
        "vms": [d["name"] for d in m["kvm"]["domains"]],
        "stacks": [s["name"] for s in m["stacks"]],
        "luks_keys": m["luks_keys"],
        "samba_passwords": m["samba_passwords"],
        "timezone": m["timezone"], "this_hostname": socket.gethostname(),
    }


# --- Restoring ---

class _Report:
    """Collects each step's outcome for the summary at the end."""

    def __init__(self, write):
        self.write, self.rows = write, []

    def step(self, title, fn, *args):
        self.write(f"\n=== {title} ===\n")
        try:
            rc = fn(*args)
            status = "skipped" if rc == "skip" else ("ok" if not rc else "failed")
        except Exception as e:
            logger.exception(f"restore step {title}")
            self.write(f"{type(e).__name__}: {e}\n")
            status = "failed"
        self.rows.append((title, status))
        return status

    def summary(self) -> int:
        self.write("\n=== Summary ===\n")
        for title, status in self.rows:
            self.write(f"  {status:8} {title}\n")
        failed = [t for t, s in self.rows if s == "failed"]
        self.write(f"\n{len(failed)} step(s) failed; see their output above.\n" if failed
                   else "\nEverything was restored.\n")
        return 1 if failed else 0


def _copy_back(src_root, path, write):
    src = f"{src_root}/files{path}"
    if os.path.isdir(src):
        for dirpath, _, names in os.walk(src):
            rel = os.path.relpath(dirpath, f"{src_root}/files")
            os.makedirs(f"/{rel}", exist_ok=True)
            for n in names:
                shutil.copy2(os.path.join(dirpath, n), f"/{rel}/{n}")
        write(f"Restored {path}\n")
    elif os.path.isfile(src):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        shutil.copy2(src, path)
        write(f"Restored {path}\n")


def _restore_database(path, write):
    shutil.copy2(get_db_file(), BEFORE_RESTORE)
    write(f"The current database is kept as {BEFORE_RESTORE}\n")
    # Logins belong to this machine, not to the setup (the backup has none):
    # without them everyone, the one restoring too, would be signed out
    with get_db() as conn:
        logins = [tuple(r) for r in conn.execute("SELECT sid, username, created, last_seen FROM login_sessions")]
    src, dst = sqlite3.connect(f"{path}/thothnas.db"), sqlite3.connect(get_db_file())
    try:
        src.backup(dst)
    finally:
        src.close()
        dst.close()
    init_db()
    with get_db() as conn:
        conn.executemany("INSERT OR REPLACE INTO login_sessions (sid, username, created, last_seen) "
                         "VALUES (?, ?, ?, ?)", logins)
    write("Database restored.\n")
    cfg = load_config()
    for p in (CONF_FILE, SECRET_FILE, cfg.ssl_cert, cfg.ssl_key):
        if p:
            _copy_back(path, p, write)
    # The server config may name a different certificate
    cfg = load_config()
    for p in (cfg.ssl_cert, cfg.ssl_key):
        if p:
            _copy_back(path, p, write)
    return 0


def _restore_users(m, write):
    rc = 0
    for g in m["groups"]:
        try:
            grp.getgrnam(g["name"])
            continue
        except KeyError:
            pass
        r, _, err = _run("groupadd", "-g", str(g["gid"]), g["name"])
        write(f"Group {g['name']}: {'created' if r == 0 else err.strip()}\n")
        rc = rc or r
    for u in m["users"]:
        try:
            have = pwd.getpwnam(u["name"])
            if have.pw_uid != u["uid"]:
                write(f"User {u['name']}: exists here with another id ({have.pw_uid}); left alone\n")
                continue
            created = False
        except KeyError:
            try:
                pwd.getpwuid(u["uid"])
                write(f"User {u['name']}: id {u['uid']} is taken here; not created\n")
                rc = 1
                continue
            except KeyError:
                pass
            # -M: the home folder may be on a data disk that isn't mounted yet
            r, _, err = _run("useradd", "-M", "-u", str(u["uid"]), "-g", str(u["gid"]), "-d", u["home"],
                             "-s", u["shell"], "-c", u["gecos"], u["name"])
            if r:
                write(f"User {u['name']}: {err.strip()}\n")
                rc = 1
                continue
            created = True
            # On stdin: arguments show in ps. A line break would start another line
            if not re.search(r"[:\s]", u["hash"]):
                r, _, err = _run("chpasswd", "-e", input=f"{u['name']}:{u['hash']}\n")
            else:
                r, err = 1, "its password isn't valid"
            if r:
                write(f"User {u['name']}: created without its password ({err.strip()})\n")
                rc = 1
        groups = [g for g in u["groups"] if _group_exists(g)]
        if groups:
            _run("usermod", "-aG", ",".join(groups), u["name"])
        write(f"User {u['name']}: {'created' if created else 'exists'}"
              f"{', in ' + ', '.join(groups) if groups else ''}\n")
    return rc


def _group_exists(name) -> bool:
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


def _restore_features(m, write):
    rc = 0
    for fid in m["features"]:
        f = features.FEATURES.get(fid)
        if not f:
            write(f"{fid}: not part of this ThothNAS version; skipped\n")
            continue
        if features.is_installed(fid):
            write(f"{f.name}: already installed\n")
            continue
        write(f"Installing {f.name} ...\n")
        r = features.install_in_task(f, WriteTask(write))
        write(f"{f.name}: {'installed' if r == 0 else f'failed (exit {r})'}\n")
        rc = rc or r
    return rc


def _restore_files(path, m, write):
    for d in KEY_DIRS + [LUKS_KEYS]:
        _copy_back(path, d, write)
    if os.path.isdir(LUKS_KEYS):
        os.chmod(LUKS_KEYS, 0o700)
    # Stack files only where the stack folder doesn't have them already
    for s in m["stacks"]:
        for f in s["files"]:
            if not os.path.exists(f):
                _copy_back(path, f, write)
        for name, target in (s.get("links") or {}).items():
            link = os.path.join(s["path"], name)
            if "/" in name or "/" in target or os.path.lexists(link):
                continue
            if os.path.isfile(os.path.join(s["path"], target)):
                os.symlink(target, link)
                write(f"Restored link {link} -> {target}\n")
    _merge_lines(CRYPTTAB, m["crypttab"], lambda l: l.split()[1], write)
    _merge_lines(FSTAB, m["bcachefs_fstab"], lambda l: l.split()[0], write)
    return 0


def _merge_lines(path, lines, key, write):
    """Add the backup's lines whose device isn't in the file yet."""
    if not lines:
        return
    try:
        with open(path) as f:
            current = f.read().splitlines()
    except FileNotFoundError:
        current = []
    have = {key(l) for l in current if l.strip() and not l.lstrip().startswith("#") and len(l.split()) > 1}
    new = [l for l in lines if key(l) not in have]
    if new:
        with open(path + ".tmp", "w") as f:
            f.write("\n".join(current + new) + "\n")
        os.chmod(path + ".tmp", 0o644)
        os.replace(path + ".tmp", path)
        write(f"Added {len(new)} line(s) to {path}\n")


def _restore_storage(m, write):
    """Assemble, unlock, import and activate what the setup used."""
    st, rc = m["storage"], 0

    def run(*cmd):
        r, out, err = _run(*cmd, timeout=600)
        write(f"$ {' '.join(cmd)}\n{out}{err}")
        return r

    if st.get("md") and _have("mdadm"):
        run("mdadm", "--assemble", "--scan")
    if _have("vgchange"):
        run("vgchange", "-ay")
    for line in m["crypttab"]:
        name = line.split()[0]
        if os.path.exists(f"/dev/mapper/{name}"):
            continue
        _run("systemctl", "daemon-reload")
        _, unit, _ = _run("systemd-escape", name)
        if run("systemctl", "start", f"systemd-cryptsetup@{unit.strip()}.service"):
            write(f"{name} wasn't unlocked (it may need its passphrase; unlock it on the Encryption page)\n")
    if m["crypttab"] and _have("vgchange"):
        run("vgchange", "-ay")
    if st.get("zfs") and _have("zpool"):
        imported = _run("zpool", "list", "-H", "-o", "guid")[1].split()
        for p in st["zfs"]:
            if p["guid"] in imported:
                write(f"ZFS pool {p['name']} is already imported\n")
                continue
            # -f: the pool was last used by this machine's previous install
            if run("zpool", "import", "-f", p["guid"]):
                rc = 1
    if m["bcachefs_fstab"]:
        run("mount", "-a", "-t", "bcachefs")
    return rc


def _restore_samba(path, write):
    f = f"{path}/samba/smbpasswd"
    if not os.path.isfile(f):
        return "skip"
    if not _have("pdbedit"):
        write("Samba isn't installed; its passwords weren't restored\n")
        return "skip"
    # pdbedit -i silently imports nothing here (the export writes uid 0), so
    # each user gets their NT hash set directly; the password stays the same
    rc = 0
    with open(f) as fh:
        for line in fh:
            parts = line.strip().split(":")
            if len(parts) < 5 or line.startswith("#"):
                continue
            user, nt_hash, flags = parts[0], parts[3], parts[4]
            if not re.fullmatch(r"[0-9A-Fa-f]{32}", nt_hash):
                write(f"{user}: no Samba password in the backup\n")
                continue
            try:
                pwd.getpwnam(user)
            except KeyError:
                write(f"{user}: no such user here, Samba password skipped\n")
                rc = 1
                continue
            if _run("pdbedit", "-u", user)[0] != 0:
                filler = secrets.token_urlsafe(24)
                r, _, err = _run("pdbedit", "-a", "-t", "-u", user, input=f"{filler}\n{filler}\n")
                if r:
                    write(f"{user}: {err.strip()}\n")
                    rc = 1
                    continue
            r, _, err = _run("pdbedit", "-u", user, "--set-nt-hash", nt_hash)
            if r == 0 and "D" in flags:
                r, _, err = _run("pdbedit", "-u", user, "-c", "[D]")
            write(f"{user}: {'Samba password restored' if r == 0 else err.strip()}\n")
            rc = rc or r
    return rc


def _restore_kvm(path, m, write):
    if not any(m["kvm"].values()):
        return "skip"
    if not _have("virsh"):
        write("KVM isn't installed; VMs weren't restored\n")
        return 1
    rc = 0
    for kind, define, start, auto in (("pools", "pool-define", "pool-start", "pool-autostart"),
                                      ("networks", "net-define", "net-start", "net-autostart"),
                                      ("domains", "define", "start", "autostart")):
        _, have, _ = _virsh({"pools": "pool-list", "networks": "net-list", "domains": "list"}[kind], "--all", "--name")
        have = set(have.split())
        for e in m["kvm"][kind]:
            if e["name"] in have:
                write(f"{e['name']}: already defined\n")
                continue
            r, _, err = _virsh(define, f"{path}/kvm/{kind}/{e['name']}.xml")
            if r:
                write(f"{e['name']}: {err.strip()}\n")
                rc = 1
                continue
            missing = [d for d in e.get("disks", []) if not os.path.exists(d)]
            if e["autostart"]:
                _virsh(auto, e["name"])
                # What was set to start at boot starts now; the rest stay off
                if not missing:
                    _virsh(start, e["name"])
            write(f"{e['name']}: defined{', autostart' if e['autostart'] else ''}"
                  f"{'; missing disks: ' + ', '.join(missing) if missing else ''}\n")
    return rc


def _apply_sections(write):
    rc = 0
    for name, step in restore.ordered():
        if step["feature"] and not features.is_installed(step["feature"]):
            continue
        write(f"\n--- {name} ---\n")
        try:
            r = step["fn"](write)
        except Exception as e:
            logger.exception(f"restore apply {name}")
            write(f"{type(e).__name__}: {e}\n")
            r = 1
        rc = rc or r
    return rc


def _restore_lists(write):
    from modules.kvm import sync_list_cmd
    for cmd in (sync_list_cmd(), [os.path.join(features.BIN_DIR, "tn-microvm-sync-backups-list")]):
        if os.path.exists(cmd[0]):
            r, out, err = _run(*cmd, timeout=600)
            write(out + err)
    sync_cron()
    write("Scheduled jobs written.\n")
    return 0


def _restore_host(m, write):
    rc = 0
    if m["hostname"]:
        r, _, err = _run("hostnamectl", "set-hostname", m["hostname"])
        write(f"Host name {m['hostname']}: {'set' if r == 0 else err.strip()}\n")
        rc = rc or r
    if m["timezone"]:
        r, _, err = _run("timedatectl", "set-timezone", m["timezone"])
        write(f"Time zone {m['timezone']}: {'set' if r == 0 else err.strip()}\n")
        rc = rc or r
    return rc


def run_restore(token, host=True, task=None) -> int:
    path = _staged(token)
    m = _manifest(path)
    write = task.write
    rep = _Report(write)
    write(f"Restoring the configuration of {m['hostname']} from {m['created']}\n")
    try:
        rep.step("Database and server settings", _restore_database, path, write)
        rep.step("Users and groups", _restore_users, m, write)
        rep.step("Features", _restore_features, m, write)
        rep.step("Key files, themes and stack files", _restore_files, path, m, write)
        rep.step("Storage", _restore_storage, m, write)
        rep.step("Sections", _apply_sections, write)
        rep.step("Samba passwords", _restore_samba, path, write)
        rep.step("Virtual machines", _restore_kvm, path, m, write)
        rep.step("Backup lists and schedules", _restore_lists, write)
        if host:
            rep.step("Host name and time zone", _restore_host, m, write)
        rc = rep.summary()
    finally:
        shutil.rmtree(path, ignore_errors=True)
    # Its port, certificate or login secret may have changed; restart once
    # the output has reached the page
    write("\nThothNAS restarts in a few seconds; this page reloads.\n")
    _run("systemd-run", "--on-active=5", ON_TIME, "--unit", f"thothnas-restart-{int(time.time())}",
         "systemctl", "restart", "thothnas.service")
    return rc


# --- Scheduled backups ---

def _settings() -> dict:
    return svc.settings(PREFIX, DEFAULTS)


def cron_entry():
    s = _settings()
    return (s["cron"], 1) if s["enabled"] == "1" and s["folder"] and s["passphrase"] and valid_cron(s["cron"]) \
        else None


def save_to_folder(folder, passphrase, luks_keys, keep, write) -> int:
    if not os.path.isdir(folder):
        write(f"The folder {folder} doesn't exist\n")
        return 1
    name = os.path.join(folder, backup_file_name())
    with open(name + ".part", "wb") as f:
        f.write(encrypt(build_backup(luks_keys), passphrase))
    os.chmod(name + ".part", 0o600)
    os.replace(name + ".part", name)
    write(f"Saved {name}\n")
    if keep > 0:
        mine = sorted(glob.glob(os.path.join(folder, f"thothnas-config-{socket.gethostname()}-*.tnbackup")))
        for old in mine[:-keep]:
            os.remove(old)
            write(f"Removed {old}\n")
    return 0


def run_scheduled(write) -> int:
    s = _settings()
    if not (s["folder"] and s["passphrase"]):
        write("Scheduled configuration backups aren't set up\n")
        return 1
    return save_to_folder(s["folder"], s["passphrase"], s["luks_keys"] == "1", int(s["keep"] or 0), write)


# --- Routes ---

def _passphrase(d, field="passphrase") -> str:
    p = str(d.get(field) or "")
    if len(p) < 8:
        raise ValueError(_("use a passphrase of at least 8 characters"))
    return p


@configbackup_bp.route("/api/download", methods=["POST"])
@login_required
def download():
    d = request.get_json(silent=True) or {}
    try:
        passphrase = _passphrase(d)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    blob = encrypt(build_backup(bool(d.get("luks_keys", True))), passphrase)
    return send_file(io.BytesIO(blob), mimetype="application/octet-stream", as_attachment=True,
                     download_name=backup_file_name())


@configbackup_bp.route("/api/schedule")
@login_required
def get_schedule():
    s = _settings()
    s["has_passphrase"] = bool(s.pop("passphrase"))
    return jsonify(s)


@configbackup_bp.route("/api/schedule", methods=["PUT"])
@login_required
def put_schedule():
    d = request.get_json(silent=True) or {}
    v = {"enabled": svc.flag(d.get("enabled")), "folder": str(d.get("folder", "")).strip(),
         "cron": str(d.get("cron", "")).strip(), "luks_keys": svc.flag(d.get("luks_keys", True))}
    try:
        v["keep"] = str(int(d.get("keep") or 0))
        if int(v["keep"]) < 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({"error": _("keep is a number of files (0 keeps them all)")}), 400
    if v["folder"] and not os.path.isabs(v["folder"]):
        return jsonify({"error": _("choose the folder with its full path")}), 400
    if v["enabled"] and not v["folder"]:
        return jsonify({"error": _("choose a folder for the backups")}), 400
    if svc.backup_dest_error(v["folder"]):
        return jsonify({"error": svc.backup_dest_error(v["folder"])}), 400
    if v["cron"] and not valid_cron(v["cron"]):
        return jsonify({"error": _("the schedule is not a valid cron expression")}), 400
    if d.get("passphrase"):
        try:
            v["passphrase"] = _passphrase(d)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
    elif v["enabled"] and not _settings()["passphrase"]:
        return jsonify({"error": _("enter a passphrase for the scheduled backups")}), 400
    svc.save_settings(PREFIX, v)
    sync_cron()
    return jsonify({"ok": True})


@configbackup_bp.route("/api/schedule/run", methods=["POST"])
@login_required
def run_schedule_now():
    s = _settings()
    if not (s["folder"] and s["passphrase"]):
        return jsonify({"error": _("save a folder and a passphrase first")}), 400
    return task_response(start_task("Configuration backup", lambda task: run_scheduled(task.write)))


@configbackup_bp.route("/api/inspect", methods=["POST"])
@login_required
def inspect():
    """Upload a backup (multipart: file, passphrase); answers the preview
    and a token for the restore."""
    if (request.content_length or 0) > UPLOAD_MAX:
        return jsonify({"error": _("that file is far too big to be a configuration backup")}), 413
    f = request.files.get("file")
    if not f:
        return jsonify({"error": _("choose the backup file")}), 400
    try:
        token = unpack(f.read(), request.form.get("passphrase", ""))
        return jsonify(preview(token))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@configbackup_bp.route("/api/restore", methods=["POST"])
@login_required
def start_restore():
    d = request.get_json(silent=True) or {}
    try:
        p = preview(str(d.get("token", "")))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if p["too_new"]:
        return jsonify({"error": _("this backup is from ThothNAS %(theirs)s, newer than this one (%(ours)s); "
                                   "update ThothNAS first", theirs=p["thothnas_version"], ours=p["this_version"])}), 409
    if not p["fresh"] and not d.get("replace"):
        return jsonify({"error": _("this system is already set up; confirm that the backup should replace it")}), 409
    return task_response(start_task("Restore configuration",
                                    lambda task: run_restore(p["token"], bool(d.get("host", True)), task)))


@configbackup_bp.route("/api/fresh")
@login_required
def fresh():
    return jsonify({"fresh": is_fresh()})

# Folders this section uses (svc.path_users)
svc.register_paths("Settings", "/settings/", svc.paths_setting(_settings, {"folder": "configuration backups"}, PREFIX))
svc.register_backup_dests("Settings", "/settings/", svc.paths_setting(_settings, {"folder": "configuration backups"}, PREFIX))
