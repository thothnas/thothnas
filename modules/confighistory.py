#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Config changes: a history of /etc kept in a git repository, so any change
ThothNAS made can be shown as a diff, whatever wrote it (Python, a playbook,
apt, a helper script).

A snapshot is taken before and after every change an administrator makes on
a page, every background task, every scheduled job and every start of the
server. What changed in between is committed under that action's name;
anything that changed before it (apt, the terminal, another program) is
committed first as a change made outside ThothNAS, so it isn't blamed on the
action.

Secrets stay out. Snapshots are built here, not with `git add`, so each file
is looked at first: one named like a key or secret, or one only root can read
(unless READABLE knows it as plain settings), is never copied. The history
keeps a short summary in its place (checksum, size, owner) that changes when
the file does. In every file that is copied, password values (MASKS) are
replaced before it's stored by a salted fingerprint, so a new password still
shows as a changed line. The repository is a bare one readable by root only,
outside /etc.

It can be turned off (the confighistory_enabled setting); nothing is
recorded then, and turning it back on puts everything that changed meanwhile
into one change made outside ThothNAS."""

import fcntl
import grp
import hashlib
import hmac
import json
import logging
import os
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import zlib
from codecs import escape_decode
from contextlib import contextmanager
from urllib.parse import unquote

import yaml
from flask import Blueprint, g, jsonify, render_template, request, session

from auth import is_admin, login_required
from i18n import gettext as _

logger = logging.getLogger(__name__)
confighistory_bp = Blueprint("confighistory", __name__)

ROOT = "/etc"
REPO = "/var/lib/thothnas/config-history"
# Tests point ROOT and REPO at scratch folders and run without root or the
# database (USE_SETTING off)
NEED_ROOT = True
USE_SETTING = True
PREFIX = "confighistory_"
DEFAULTS = {"enabled": "1"}

# Bigger files are kept as a summary, like secrets
MAX_FILE = 1024 * 1024
MAX_DIFF_LINES = 20000
MAX_VIEW = 2 * 1024 * 1024
OUTSIDE = "Changed outside ThothNAS"

# Left out altogether: the database and secret key ThothNAS changes all the
# time, caches and lock files, the saved clock (fake-hwclock writes it every
# hour on boards with no real-time clock), other tools' repositories, pictures
# and fonts
EXCLUDE = re.compile(
    r"^(?:thothnas\.db(?:$|[-.])|ld\.so\.cache$|adjtime$|fake-hwclock\.data$|\.pwd\.lock$|\.git/|\.etckeeper$"
    r"|thothnas/(?:backgrounds|fonts)/)|\.swp$|~$|\.dpkg-tmp$")
# Kept as a summary even when anyone may read them
SECRET_NAME = re.compile(
    r"(?:^|/)(?:g?shadow-?|thothnas\.secret|ssh_host_[^/]*_key|[^/]*\.key|[^/]*privkey[^/]*|[^/]*secrets?"
    r"|[^/]*\.htpasswd|htpasswd)$")
# Only root may read these, but they hold settings, and their passwords are
# all in lines MASKS knows: VM definitions, network, UPS, iSCSI, NVMe-oF,
# sudo, WireGuard (PrivateKey, PresharedKey), msmtp (password), System Backup.
# NetworkManager's profiles and netplan's files get _mask_profile and _mask_netplan
READABLE = re.compile(
    r"^(?:libvirt/.+\.xml|netplan/[^/]+\.ya?ml|NetworkManager/system-connections/[^/]+"
    r"|nut/[^/]+\.(?:conf|users)|iscsi/.+|nvmet/config\.json"
    r"|sudoers|sudoers\.d/[^/]+|wireguard/[^/]+\.conf|msmtprc|thothnas/system-backup\.conf)$")
# Values replaced before a file is stored, as (pattern, group of the value).
# key = value lines first: the key has to end in the secret word after a
# separator, so PasswordAuthentication yes or HostKey /path are left alone.
SECRET_WORDS = (r"password|passwd|pass|passphrase|secret|token|key|privatekey|private_key|private-key|presharedkey"
                r"|preshared_key|preshared-key|psk|wpa-psk|apikey|credentials|client_secret")
MASKS = [
    (re.compile(rf"^(\s*[\"']?(?:[\w.-]*[_.-])?(?:{SECRET_WORDS})[\"']?\s*(?:=|:|\s)\s*)(\S.*)$", re.I | re.M), 2),
    # XML attributes, such as a VM console's passwd='...'
    (re.compile(r"\b(?:passwd|password|secret)\s*=\s*(['\"])(.*?)\1", re.I), 2),
    # upsmon's MONITOR ups@host 1 user PASSWORD primary
    (re.compile(r"^(\s*MONITOR\s+\S+\s+\S+\s+\S+\s+)(\S+)", re.M), 2),
    # tgt's incominguser NAME PASSWORD
    (re.compile(r"^(\s*(?:incoming|outgoing)user\s+\S+\s+)(\S+)", re.I | re.M), 2),
    # user:password@ in a URL
    (re.compile(r"\b[a-z][\w+.-]*://[^/\s:@]*:([^@\s/]+)@", re.I), 1),
]
HIDDEN = "••••••"
# What is shown of a NetworkManager profile. A VPN plugin may call its
# password anything, so here everything is hidden but what's known to be harmless.
PROFILE_SHOWN = {"connection", "ethernet", "802-3-ethernet", "wifi", "802-11-wireless", "ipv4", "ipv6", "bridge",
                 "bridge-port", "bond", "bond-port", "vlan"}
PROFILE_SHOWN_KEYS = {(s, k) for s in ("wifi-security", "802-11-wireless-security")
                      for k in ("key-mgmt", "auth-alg", "proto", "pairwise", "group", "pmf")}
SECRET_KEY = re.compile(r"passw|passphrase|secret|psk|^keys?$|private|preshared|wep-key|token|^pin$", re.I)

# A file's own history follows it to its old name when it was renamed with
# at most a small change: git's similarity of the two, in percent
RENAME_SIMILARITY = 80

SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")
SOURCES = ("page", "task", "job", "startup", "background", "outside", "overlap", "start")
# POSTs that never change system files, or that change another server
_SKIP_BLUEPRINTS = {"auth", "tasks", "errors", "guide", "confighistory"}
_SKIP_ENDPOINTS = {"systems.proxy", "kvm.migrate_check", "kvm.migrate_begin", "kvm.migrate_chunk"}

_tlock = threading.RLock()
_local = threading.local()
_active = {}
_active_lock = threading.Lock()


# --- Storage ---

def available() -> bool:
    return bool(shutil.which("git")) and (not NEED_ROOT or os.geteuid() == 0)


def enabled() -> bool:
    if not USE_SETTING:
        return True
    try:
        from modules import svc
        return svc.settings(PREFIX, DEFAULTS)["enabled"] == "1"
    except Exception:
        return True  # no database to ask (first install): keep the default


def recording_on() -> bool:
    return available() and enabled()


def _env(extra=None) -> dict:
    env = {"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "LC_ALL": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "HOME": REPO,
           "GIT_DIR": REPO, "GIT_TERMINAL_PROMPT": "0"}
    env.update(extra or {})
    return env


def _git(*args, input=None, env=None, check=True, text=True) -> subprocess.CompletedProcess:
    r = subprocess.run(["git", *args], input=input, capture_output=True, text=text, env=_env(env),
                       **({"errors": "replace"} if text else {}))
    if check and r.returncode != 0:
        raise RuntimeError(f"git {args[0]}: {(r.stderr or '').strip() if text else r.stderr.decode(errors='replace')}")
    return r


@contextmanager
def _lock():
    """One snapshot at a time, also across processes (jobrunner.py)."""
    with _tlock:
        os.makedirs(os.path.dirname(REPO), exist_ok=True)
        with open(REPO + ".lock", "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)


def _ensure():
    if os.path.exists(os.path.join(REPO, "HEAD")):
        return
    os.makedirs(REPO, mode=0o700, exist_ok=True)
    os.chmod(REPO, 0o700)
    # sha1 said outright: _write_blob writes sha1 objects itself
    _git("init", "-q", "--bare", "--object-format=sha1", REPO)
    _git("config", "core.quotePath", "false")


def _salt() -> bytes:
    """Makes a masked value's fingerprint useless for guessing the password."""
    path = os.path.join(REPO, "thothnas-mask-salt")
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        salt = os.urandom(32)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(salt)
        return salt


def _hide(value: str, salt: bytes | None) -> str:
    if value.startswith(HIDDEN):
        return value
    if salt is None:
        return HIDDEN
    ref = hmac.new(salt, value.encode("utf-8", "surrogateescape"), "sha256").hexdigest()[:8]
    return f"{HIDDEN} [{ref}]"


def mask(text: str, salt: bytes | None = None) -> str:
    """Hide password values. With salt (when storing) each keeps a short
    fingerprint, so a change of password is still a changed line; without it
    (when showing older entries) they're just hidden. Hidden values stay as
    they are."""
    for pattern, group in MASKS:
        text = pattern.sub(lambda m: m.group(0)[:m.start(group) - m.start()] + _hide(m.group(group), salt)
                           + m.group(0)[m.end(group) - m.start():], text)
    return text


def _profile_shows(section, key) -> bool:
    return (section in PROFILE_SHOWN and not SECRET_KEY.search(key)) or (section, key) in PROFILE_SHOWN_KEYS


def _mask_profile(text: str, salt: bytes) -> str:
    """A NetworkManager profile with every value hidden that isn't known to be harmless."""
    out, section = [], ""
    for line in text.splitlines():
        head = re.match(r"^\s*\[([^\]]*)\]\s*$", line)
        key, sep, value = line.partition("=")
        if head:
            section = head.group(1)
        elif line.strip() and not (sep and _profile_shows(section, key.strip())):
            line = key + sep + _hide(value, salt) if sep and value else line if sep else _hide(line, salt)
        out.append(line)
    return "\n".join(out) + "\n"


def _netplan_secrets(v, key="") -> list:
    """The passwords in a netplan file's settings, wherever they are. On
    Ubuntu NetworkManager's profiles are in there too (passthrough)."""
    if isinstance(v, dict):
        hidden = bool(SECRET_KEY.search(key))
        return [s for k, x in v.items() for s in _netplan_secrets(x, key if hidden else str(k))]
    if isinstance(v, list):
        return [s for x in v for s in _netplan_secrets(x, key)]
    section, dot, name = key.partition(".")
    secret = not _profile_shows(section, name) if dot else SECRET_KEY.search(key)
    return [str(v)] if secret and v not in (None, "") else []


def _mask_netplan(text: str, salt: bytes) -> str | None:
    """A netplan file without its passwords, or None when that can't be made
    sure of. A long password goes on over the next lines, so the lines
    indented deeper than a hidden key belong to it."""
    try:
        secrets = _netplan_secrets(yaml.safe_load(text))
    except (yaml.YAMLError, RecursionError):
        return None
    out, deeper, value = [], None, []

    def close():
        if deeper is not None:
            out[-1] += " " + _hide("\n".join(value), salt)

    for line in text.splitlines():
        indent = len(line) - len(line.lstrip())
        if deeper is not None:
            if not line.strip() or indent > deeper:
                value.append(line)
                continue
            close()
            deeper = None
        m = re.match(r"""^\s*(?:"([^"]+)"|'([^']+)'|([^\s"'#:][^:#]*?))\s*:(?=\s|$)""", line)
        key = next(k for k in m.groups() if k) if m else ""
        section, dot, name = key.partition(".")
        if m and (not _profile_shows(section, name) if dot else SECRET_KEY.search(key)):
            out.append(line[:m.end()])
            deeper, value = indent, [line[m.end():].strip()]
        else:
            out.append(line)
    close()
    masked = "\n".join(out) + "\n"
    # Comments can hold an old password, and {password: ...} on one line isn't
    # caught above: better no copy than one with a password in it
    flat = " ".join(masked.split())
    if any(" ".join(s.split()) in flat for s in secrets):
        return None
    try:
        if any(not s.startswith(HIDDEN) for s in _netplan_secrets(yaml.safe_load(masked))):
            return None
    except (yaml.YAMLError, RecursionError):
        return None
    return re.sub(r"(?m)^(\s*#).*(?:passw|psk|secret|key).*$", rf"\1 {HIDDEN}", masked, flags=re.I)


def _mask_file(rel: str, content: bytes) -> bytes | None:
    """content as the history keeps it, or None when only a summary will do."""
    text = content.decode("utf-8", "surrogateescape")
    if rel.startswith("NetworkManager/system-connections/"):
        content = _mask_profile(text, _salt()).encode("utf-8", "surrogateescape")
    elif re.match(r"^netplan/[^/]+\.ya?ml$", rel):
        masked = _mask_netplan(text, _salt())
        if masked is None:
            return None
        content = masked.encode("utf-8", "surrogateescape")
    return _mask_bytes(content)


def _mask_bytes(content: bytes) -> bytes:
    if b"\0" in content[:8192]:
        return content
    text = content.decode("utf-8", "surrogateescape")
    masked = mask(text, _salt())
    return content if masked == text else masked.encode("utf-8", "surrogateescape")


def _head():
    r = _git("rev-parse", "-q", "--verify", "HEAD^{commit}", check=False)
    return r.stdout.strip() or None


def _write_blob(content: bytes) -> str:
    """Store content as a git object without starting git for each file."""
    data = b"blob %d\0" % len(content) + content
    sha = hashlib.sha1(data).hexdigest()
    folder = os.path.join(REPO, "objects", sha[:2])
    path = os.path.join(folder, sha[2:])
    if not os.path.exists(path):
        os.makedirs(folder, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder)
        with os.fdopen(fd, "wb") as f:
            f.write(zlib.compress(data))
        os.chmod(tmp, 0o444)
        os.replace(tmp, path)
    return sha


def _owner(st) -> str:
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        user = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return f"{user}:{group}"


def _summary(path, st, why) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return (f"[ThothNAS keeps no copy of this file: {why}.\n"
            f" Only this summary is kept, so the history shows when the file changed.]\n\n"
            f"SHA-256:     {h.hexdigest()}\n"
            f"Size:        {st.st_size} bytes\n"
            f"Permissions: {stat.S_IMODE(st.st_mode):04o} {_owner(st)}\n").encode()


def _entry(path, rel, st):
    """(git mode, content) for one file, or None for what git can't hold."""
    if stat.S_ISLNK(st.st_mode):
        return "120000", os.fsencode(os.readlink(path))
    if not stat.S_ISREG(st.st_mode):
        return None
    mode = "100755" if st.st_mode & 0o111 else "100644"
    if SECRET_NAME.search(rel):
        return mode, _summary(path, st, "its name says it holds a key or password")
    if not st.st_mode & stat.S_IROTH and not READABLE.match(rel):
        return mode, _summary(path, st, "only root can read it, so it may hold passwords or keys")
    if st.st_size > MAX_FILE:
        return mode, _summary(path, st, f"it is larger than {MAX_FILE // 1024} KB")
    with open(path, "rb") as f:
        kept = _mask_file(rel, f.read())
    if kept is None:
        return mode, _summary(path, st, "its passwords can't be told apart from its settings")
    return mode, kept


def _scan(cache: dict):
    """Every file under ROOT as {rel: [mode, sha]}, reusing the stored object
    of a file whose stat hasn't changed since the last snapshot."""
    entries, new_cache = {}, {}
    for dirpath, dirnames, filenames in os.walk(ROOT):
        reld = os.path.relpath(dirpath, ROOT)
        reld = "" if reld == "." else reld + "/"
        keep = []
        for d in dirnames:
            if os.path.islink(os.path.join(dirpath, d)):
                filenames.append(d)
            elif not EXCLUDE.search(reld + d + "/"):
                keep.append(d)
        dirnames[:] = sorted(keep)
        for name in filenames:
            rel = reld + name
            if EXCLUDE.search(rel):
                continue
            path = os.path.join(dirpath, name)
            try:
                st = os.lstat(path)
                key = [st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino, st.st_mode, st.st_uid, st.st_gid]
                old = cache.get(rel)
                if old and old[0] == key:
                    entries[rel] = old[1]
                    new_cache[rel] = old
                    continue
                got = _entry(path, rel, st)
            except OSError:
                continue  # gone or unreadable mid-scan; the next snapshot sees it
            if got:
                entries[rel] = [got[0], _write_blob(got[1])]
                new_cache[rel] = [key, entries[rel]]
    return entries, new_cache


def _cache_path():
    # A new name when files are masked differently, so all are read again
    return os.path.join(REPO, "thothnas-stat-cache-2.json")


# The cache as last read or written by this process, with the file's stat
# then: it is parsed again only when another process (a job) has written it
_cache_memo = {"key": None, "data": {}}


def _cache_key(path):
    st = os.stat(path)
    return path, st.st_mtime_ns, st.st_size, st.st_ino


def _load_cache() -> dict:
    """The stat cache (read only: snapshot builds a new one)."""
    path = _cache_path()
    try:
        key = _cache_key(path)
        if key == _cache_memo["key"]:
            return _cache_memo["data"]
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    _cache_memo.update(key=key, data=data)
    return data


def _save_cache(head, files):
    data = {"head": head, "files": files}
    fd, tmp = tempfile.mkstemp(dir=REPO)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, _cache_path())
    try:
        _cache_memo.update(key=_cache_key(_cache_path()), data=data)
    except OSError:
        _cache_memo.update(key=None, data={})


def _tree(entries) -> str:
    index = os.path.join(REPO, "thothnas-index")
    try:
        os.unlink(index)
    except FileNotFoundError:
        pass
    data = b"".join(b"%s %s\t%s\0" % (m.encode(), sha.encode(), os.fsencode(rel))
                    for rel, (m, sha) in sorted(entries.items()))
    env = {"GIT_INDEX_FILE": index}
    _git("update-index", "-z", "--add", "--index-info", input=data, env=env, text=False)
    return _git("write-tree", env=env).stdout.strip()


def snapshot(label, source, user=None, detail="") -> str | None:
    """Commit whatever changed under ROOT since the last snapshot, as label.
    Returns the new commit, or None when nothing changed. Never raises:
    keeping the history must not break what it records."""
    if not recording_on():
        return None
    try:
        with _lock():
            _ensure()
            cache = _load_cache()
            head = _head()
            entries, files = _scan(cache.get("files") or {})
            if head and cache.get("head") == head and {k: v[1] for k, v in (cache.get("files") or {}).items()} == entries:
                if files != cache.get("files"):
                    _save_cache(head, files)
                return None
            tree = _tree(entries)
            if head and tree == _git("rev-parse", f"{head}^{{tree}}").stdout.strip():
                _save_cache(head, files)
                return None
            if not head:
                label, source, detail = "Starting point", "start", "Everything in /etc when the history began."
            trailers = [f"Source: {source}"] + ([f"User: {user}"] if user else [])
            msg = f"{label}\n\n" + (f"{detail}\n\n" if detail else "") + "\n".join(trailers) + "\n"
            who = user or "ThothNAS"
            env = {"GIT_AUTHOR_NAME": who, "GIT_AUTHOR_EMAIL": f"{who}@thothnas",
                   "GIT_COMMITTER_NAME": "ThothNAS", "GIT_COMMITTER_EMAIL": "thothnas@localhost"}
            commit = _git("commit-tree", tree, *(["-p", head] if head else []), input=msg, env=env).stdout.strip()
            _git("update-ref", "HEAD", commit, head or "0" * 40)
            _save_cache(commit, files)
            return commit
    except Exception as e:
        logger.warning(f"Config history: could not take a snapshot ({label}): {e}")
        return None


@contextmanager
def recording(label, source, user=None, detail=""):
    """Record what changes inside the block as label. Anything changed before
    it is committed first, as outside ThothNAS, or as made while other work
    was running when there is some. Nested blocks belong to the outer one."""
    if getattr(_local, "active", False) or not recording_on():
        yield
        return
    _local.active = True
    me = object()
    with _active_lock:
        others = list(_active.values())
    if others:
        snapshot("While running: " + "; ".join(others), "overlap")
    else:
        snapshot(OUTSIDE, "outside", detail="By apt, the terminal, another program or by hand.")
    with _active_lock:
        _active[id(me)] = label
    try:
        yield
    finally:
        with _active_lock:
            _active.pop(id(me), None)
        _local.active = False
        snapshot(label, source, user, detail)


# --- Recording the web UI's changes (hooks registered in app.py) ---

def before_request():
    if request.method in ("GET", "HEAD", "OPTIONS") or not session.get("username"):
        return
    if request.blueprint in _SKIP_BLUEPRINTS or request.endpoint in _SKIP_ENDPOINTS:
        return
    if not is_admin():
        # A change a role allowed (check_access ran first) is recorded too;
        # regular users' own things (for_users) aren't the system's
        from modules import roles
        if not roles.level(session["username"], request.blueprint):
            return
    page = unquote(request.headers.get("X-Page", "")).strip()[:80] or (request.blueprint or "ThothNAS").title()
    cm = recording(page, "page", session["username"], f"{request.method} {request.path}")
    cm.__enter__()
    g.config_history = cm


def teardown_request(exc=None):
    cm = g.pop("config_history", None)
    if cm:
        cm.__exit__(None, None, None)


# --- Reading the history ---

def _unquote_path(p: str) -> str:
    if len(p) > 1 and p[0] == p[-1] == '"':
        return escape_decode(p[1:-1].encode("utf-8", "surrogateescape"))[0].decode("utf-8", "surrogateescape")
    return p


def _parse_log(out: str, max_files=60) -> list:
    changes = []
    for rec in out.split("\x1e")[1:]:
        sha, at, author, body, rest = rec.split("\x1f", 4)
        lines = body.strip().split("\n")
        trailers = dict(ln.split(": ", 1) for ln in lines if re.match(r"^(Source|User): ", ln))
        text = [ln for ln in lines[1:] if not re.match(r"^(Source|User): ", ln)]
        status, counts = {}, {}
        renamed = {}
        for ln in rest.strip("\n").split("\n"):
            if ln.startswith(":"):
                meta, *paths = ln.split("\t")
                path = _unquote_path(paths[-1])
                status[path] = meta.split()[-1][0]
                if len(paths) == 2:  # renamed (only when following one file)
                    renamed[path] = _unquote_path(paths[0])
            elif "\t" in ln:
                a, d, path = ln.split("\t", 2)
                path = _renamed_to(path) if renamed else _unquote_path(path)
                counts[path] = (int(a) if a.isdigit() else None, int(d) if d.isdigit() else None)
        files = [{"path": p, "status": s, "add": counts.get(p, (None, None))[0], "del": counts.get(p, (None, None))[1],
                  **({"old": renamed[p]} if p in renamed else {})}
                 for p, s in status.items()]
        changes.append({
            "id": sha, "time": int(at), "label": lines[0], "detail": "\n".join(text).strip(),
            "source": trailers.get("Source", ""), "user": trailers.get("User", ""),
            "file_count": len(files), "add": sum(f["add"] or 0 for f in files),
            "del": sum(f["del"] or 0 for f in files), "files": files[:max_files],
        })
    return changes


def _renamed_to(path: str) -> str:
    """The new name in numstat's dir/{old => new} or old => new."""
    m = re.match(r"^(.*)\{(.*) => (.*)\}(.*)$", path) or re.match(r"^()(.*) => (.*)()$", path)
    return re.sub(r"/{2,}", "/", m.group(1) + m.group(3) + m.group(4)) if m else _unquote_path(path)


def _glob_escape(s: str) -> str:
    return re.sub(r"([*?\[\]\\])", r"\\\1", s)


def _pathspecs(q: str) -> list:
    q = q.strip()
    if not q:
        return []
    if q.startswith(ROOT.rstrip("/") + "/"):
        return [":(literal)" + q[len(ROOT.rstrip("/")) + 1:].rstrip("/")]
    q = _glob_escape(q.strip("/"))
    return [f":(icase,glob)**/*{q}*", f":(icase,glob)**/*{q}*/**"]


def history(skip=0, limit=50, path="", source="") -> dict:
    if not available() or not os.path.exists(os.path.join(REPO, "HEAD")) or not _head():
        return {"changes": [], "more": False}
    specs = _pathspecs(path)
    # One whole file name: follow it back through renames
    follow = len(specs) == 1 and specs[0].startswith(":(literal)")
    args = ["log", f"--skip={skip}", f"-n{limit + 1}", "--raw", "--numstat",
            "--format=%x1e%H%x1f%at%x1f%an%x1f%B%x1f"]
    args += ["--follow", f"-M{RENAME_SIMILARITY}%"] if follow else ["--no-renames"]
    if source in ("thothnas", "outside"):
        args += ["-E", "--grep=^Source: (outside|overlap)$"] + (["--invert-grep"] if source == "thothnas" else [])
    out = _git(*args, "--", *specs).stdout
    changes = _parse_log(out)
    return {"changes": changes[:limit], "more": len(changes) > limit}


def parse_diff(text: str) -> dict:
    """One file's unified diff as hunks of [kind, old line, new line, text]."""
    out = {"notes": [], "hunks": [], "binary": False, "truncated": False}
    hunk, old, new, count = None, 0, 0, 0
    for line in text.split("\n"):
        m = HUNK_RE.match(line)
        if m:
            old, new = int(m.group(1)), int(m.group(2))
            hunk = {"header": line, "section": m.group(3).strip(), "lines": []}
            out["hunks"].append(hunk)
            continue
        if hunk is None:
            if line.startswith("Binary files"):
                out["binary"] = True
            elif re.match(r"^(new file mode|deleted file mode|old mode|new mode)", line):
                out["notes"].append(line)
            continue
        if count >= MAX_DIFF_LINES:
            out["truncated"] = True
            break
        kind, body = line[:1], mask(line[1:])
        if kind == " ":
            hunk["lines"].append([" ", old, new, body])
            old, new = old + 1, new + 1
        elif kind == "-":
            hunk["lines"].append(["-", old, None, body])
            old += 1
        elif kind == "+":
            hunk["lines"].append(["+", None, new, body])
            new += 1
        elif kind == "\\":
            hunk["lines"].append(["\\", None, None, line[2:]])
        else:
            continue
        count += 1
    return out


def _rel(path: str) -> str:
    path = path or ""
    if path.startswith(ROOT.rstrip("/") + "/"):
        path = path[len(ROOT.rstrip("/")) + 1:]
    if not path or "\n" in path or "\0" in path or path.startswith("/") or ".." in path.split("/"):
        raise ValueError(_("not a file in the history"))
    return path


def file_diff(sha, rel, context=3, old=None) -> dict:
    """old: the name the file was renamed from in this change."""
    renames = [f"-M{RENAME_SIMILARITY}%"] if old else ["--no-renames"]
    out = _git("show", "--format=", "-p", "--no-color", "--no-ext-diff", "--no-textconv", *renames,
               f"-U{context}", sha, "--", *([":(literal)" + old] if old else []), ":(literal)" + rel).stdout
    return parse_diff(out)


def file_at(sha, rel) -> dict:
    r = _git("show", f"{sha}:{rel}", check=False, text=False)
    if r.returncode != 0:
        return {"error": _("This file isn't in the history at that point.")}
    data = r.stdout
    if b"\0" in data[:8192]:
        return {"binary": True, "size": len(data)}
    return {"text": mask(data[:MAX_VIEW].decode("utf-8", "replace")), "size": len(data),
            "truncated": len(data) > MAX_VIEW}


def repo_size() -> int:
    total = 0
    for dirpath, _x, files in os.walk(REPO):
        for f in files:
            try:
                total += os.lstat(os.path.join(dirpath, f)).st_size
            except OSError:
                pass
    return total


def clear():
    """Delete the history; when it's on, a new one starts from /etc as it is."""
    with _lock():
        shutil.rmtree(REPO, ignore_errors=True)
        try:
            os.unlink(REPO + ".lock")
        except FileNotFoundError:
            pass
    return snapshot("Starting point", "start")


# --- Routes ---

def _check_sha(sha):
    if not SHA_RE.match(sha or ""):
        raise ValueError(_("not a change in the history"))


@confighistory_bp.route("/")
@login_required
def index():
    return render_template("confighistory/index.html", root=ROOT, has_git=bool(shutil.which("git")))


@confighistory_bp.route("/api/changes")
@login_required
def list_changes():
    skip = max(0, request.args.get("skip", 0, type=int))
    limit = min(100, max(1, request.args.get("limit", 50, type=int)))
    try:
        return jsonify(history(skip, limit, request.args.get("path", "")[:300], request.args.get("source", "")))
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 500


@confighistory_bp.route("/api/changes/<sha>")
@login_required
def one_change(sha):
    """Every file of one change (the list has only the first ones)."""
    try:
        _check_sha(sha)
        out = _git("log", "-n1", "--no-renames", "--raw", "--numstat",
                   "--format=%x1e%H%x1f%at%x1f%an%x1f%B%x1f", sha).stdout
    except (ValueError, RuntimeError) as e:
        return jsonify({"error": str(e)}), 404
    changes = _parse_log(out, max_files=100000)
    return jsonify(changes[0]) if changes else (jsonify({"error": _("not a change in the history")}), 404)


@confighistory_bp.route("/api/changes/<sha>/diff")
@login_required
def change_diff(sha):
    try:
        _check_sha(sha)
        rel = _rel(request.args.get("path", ""))
        context = min(100000, max(0, request.args.get("context", 3, type=int)))
        old = _rel(request.args["old"]) if request.args.get("old") else None
        return jsonify(file_diff(sha, rel, context, old))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 404


@confighistory_bp.route("/api/changes/<sha>/file")
@login_required
def change_file(sha):
    try:
        _check_sha(sha)
        res = file_at(sha, _rel(request.args.get("path", "")))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return (jsonify(res), 404) if res.get("error") else jsonify(res)


@confighistory_bp.route("/api/status")
@login_required
def status():
    return jsonify({"available": available(), "enabled": enabled(),
                    "size": repo_size() if os.path.isdir(REPO) else 0})


@confighistory_bp.route("/api/settings", methods=["POST"])
@login_required
def save():
    """Turn recording on or off; off can delete what's kept as well."""
    from modules import svc
    d = request.get_json(silent=True) or {}
    on = svc.flag(d.get("enabled"))
    if on and not available():
        return jsonify({"error": _("The history needs git, which isn't installed")}), 400
    svc.save_settings(PREFIX, {"enabled": on})
    if not on and svc.flag(d.get("delete")):
        clear()
    elif on:
        # Starts the history, or puts what changed while it was off on its own
        snapshot(OUTSIDE, "outside", detail="While the history was turned off.")
    return jsonify({"ok": True})


@confighistory_bp.route("/api/clear", methods=["POST"])
@login_required
def clear_history():
    clear()
    return jsonify({"ok": True})
