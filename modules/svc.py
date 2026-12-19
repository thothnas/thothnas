#!/usr/bin/env python3
"""Helpers shared by the sharing services (DLNA, SFTP, iSCSI, NVMe-oF):
prefixed settings, turning a systemd service on or off, network interfaces,
the interfaces each service listens on (set on the Network page), the
folders each section uses and the mounts each one keeps."""

import os
import re
import socket
import ssl
import subprocess
import time

import psutil
from flask import Response

import fnmatch
import json
import logging

from db import get_db, get_settings, set_setting, set_settings
from i18n import gettext as _


def settings(prefix, defaults) -> dict:
    s = dict(defaults)
    s.update({k: v for k, v in get_settings(prefix).items() if k in defaults and v is not None})
    return s


# Mozilla's "intermediate" TLS 1.2 ciphers (forward secrecy, AEAD only); TLS 1.3's
# are all good and set apart. bin/tn-share-server keeps a copy (it imports nothing).
TLS_CIPHERS = ("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
               "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
               "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305")


def tls_context(cert, key) -> ssl.SSLContext:
    """A server context for the web UI: TLS 1.2 and up, TLS_CIPHERS, and no
    session tickets (their key is never rotated, which undoes forward secrecy)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(TLS_CIPHERS)
    ctx.options |= ssl.OP_NO_TICKET
    ctx.load_cert_chain(cert, key)
    return ctx


def mounted(path) -> bool:
    """Whether path is a mount point. Unlike os.path.ismount this sees bind
    mounts from the same filesystem, such as /srv/x on /sftp/user/x."""
    path = os.path.realpath(path)
    try:
        with open("/proc/self/mountinfo") as f:
            # Field 5 is the mount point, with spaces and the like octal-escaped
            return any(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), line.split()[4]) == path
                       for line in f)
    except OSError:
        return os.path.ismount(path)


def flag(v) -> bool:
    """A checkbox value: JSON true/false, or the "1"/"0" strings settings()
    returns, so a client can send the state it read back unchanged."""
    return v not in (None, False, 0, "", "0", "false", "False", "off")


def save_settings(prefix, values):
    set_settings({prefix + k: "1" if v is True else "0" if v is False else v for k, v in values.items()})


# --- Small helpers every section uses ---

def write_file(path, text, mode=0o644, makedirs=False, dir_mode=0o755) -> bool:
    """Write text to path atomically with mode. A file already holding text
    with that mode is left alone (no new timestamp, nothing for the config
    history to record). Returns whether it was written."""
    try:
        with open(path) as f:
            if f.read() == text and (os.stat(path).st_mode & 0o777) == mode:
                return False
    except (OSError, UnicodeDecodeError):
        pass
    if makedirs:
        os.makedirs(os.path.dirname(path), mode=dir_mode, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        os.fchmod(f.fileno(), mode)
        f.write(text)
    os.replace(tmp, path)
    return True


class TakenOver(Response):
    """The reply for a request whose connection a WebSocket took over: the
    connection is no longer the server's to write to. Werkzeug's server
    drops it quietly on ConnectionError (flask-sock does the same). A
    Response, so Flask calls it last, after its own handling."""

    def __init__(self):
        super().__init__(status=101)

    def __call__(self, environ, start_response):
        raise ConnectionError("the connection was taken over by a WebSocket")

def capture(cmd, timeout=60, env=None, input=None, errors="replace"):
    """Run cmd (a list) and return (rc, stdout, stderr), never raising: a
    missing command is 127, one that runs too long 124. input (a secret such
    as a passphrase) is fed in rather than put on the command line."""
    cmd = list(cmd)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors=errors, timeout=timeout, env=env,
                           input=input, stdin=None if input is not None else subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]} timed out"
    except OSError as e:
        return 1, "", str(e)


# systemd re-executes itself when unattended-upgrades updates it, and turns
# connections away meanwhile ("Failed to connect to system scope bus via
# local transport: Connection refused")
BUS_DOWN = re.compile(r"Failed to connect to .*bus")


def systemctl(*args, timeout=60, write=None, retries=3, wait=2) -> int:
    """systemctl args; its output goes to write when given. The return code.
    Tried again a few seconds later while systemd can't be reached."""
    for attempt in range(retries + 1):
        rc, out, err = capture(["systemctl", *args], timeout=timeout)
        if not rc or not BUS_DOWN.search(err) or attempt == retries:
            break
        time.sleep(wait)
    if write and (out or err):
        write(out + err)
    return rc


def sd_quote(s, exec_line=True) -> str:
    """One argument for a systemd setting, in double quotes, with % (a
    specifier) doubled, and $ (a variable) too on Exec lines, the only ones
    that expand it."""
    s = str(s).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return '"' + (s.replace("$", "$$") if exec_line else s) + '"'


def tail(path, lines=300, max_bytes=4 << 20) -> str:
    """The last lines of a text file ("" when there is none), read from its
    end so a large log isn't read whole."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            end = f.tell()
            pos, data = end, b""
            while pos > 0 and data.count(b"\n") <= lines and end - pos < max_bytes:
                step = min(65536, pos, max_bytes - (end - pos))
                pos -= step
                f.seek(pos)
                data = f.read(step) + data
    except OSError:
        return ""
    out = data.split(b"\n")
    # A trailing newline ends the last line rather than starting another
    keep = out[-(lines + 1):] if data.endswith(b"\n") else out[-lines:]
    if pos > 0 and len(keep) == len(out):
        keep = keep[1:]  # cut off by max_bytes: drop the partial first line
    return b"\n".join(keep).decode("utf-8", "replace")


# Sections that let users and groups in by name: forget(kind, name) takes a
# deleted account out ("user" or "group") and returns (changed, notes);
# apply(write) puts the change into effect, or is None when nothing needs it
ACCOUNT_REFS = []


def register_account_refs(forget, apply=None):
    ACCOUNT_REFS.append((forget, apply))


def forget_account(kind, name) -> tuple:
    """Take a deleted user or group out of every list that lets it in, so an
    account made later with the same name doesn't get its access. Returns
    (notes for the administrator, the applies to run)."""
    notes, applies = [], []
    for forget, apply in ACCOUNT_REFS:
        try:
            changed, said = forget(kind, name)
        except Exception as e:
            logging.getLogger(__name__).exception("forgetting %s %s", kind, name)
            notes.append(f"Couldn't check {forget.__module__}: {e}")
            continue
        notes += said
        if changed and apply:
            applies.append(apply)
    return notes, applies


LOG_GLOBS = ("/var/log/thothnas*.log", "/var/log/tn-*.log", "/var/log/snapraid.log", "/var/log/rsnapshot.log",
             "/var/log/restic/*.log")


def private_log(path) -> str:
    """path, a log only root and the adm group can read, as Debian keeps its
    own: job logs name every file copied, from folders some users can't open.
    Created before rsync, cron or systemd append to it (they keep the mode of
    a file already there), never through a symlink; returns path."""
    import grp
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NOCTTY, 0o640)
    except OSError:
        return path
    try:
        st = os.fstat(fd)
        # Only our own (root's) logs: one a service writes as itself stays as it is
        if st.st_uid == os.geteuid():
            if st.st_mode & 0o7777 != 0o640:
                os.fchmod(fd, 0o640)
            try:
                adm = grp.getgrnam("adm").gr_gid
            except KeyError:
                adm = None
            if os.geteuid() == 0 and adm is not None and st.st_gid != adm:
                os.fchown(fd, 0, adm)
    except OSError:
        pass
    finally:
        os.close(fd)
    return path


def private_logs():
    """Logs made readable by everyone before ThothNAS kept them private."""
    import glob
    for pattern in LOG_GLOBS:
        for path in glob.glob(pattern):
            if os.path.isfile(path) and not os.path.islink(path):
                private_log(path)


class JobLock:
    """An flock on /run/lock/thothnas-<name>.lock for a job. With wait false,
    .acquired says whether it was free (the job isn't already running)."""

    def __init__(self, name, wait=False, lock_dir="/run/lock"):
        import fcntl
        os.makedirs(lock_dir, exist_ok=True)
        self._f = open(os.path.join(lock_dir, f"thothnas-{name}.lock"), "w")
        try:
            fcntl.flock(self._f, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            self.acquired = True
        except BlockingIOError:
            self.acquired = False

    def close(self):
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def job_result(rc, dryrun=False) -> str:
    """The text kept as a job's last result."""
    return ("OK" if rc == 0 else f"failed (exit code {rc})") + (" (trial run)" if dryrun else "")


def record_result(table, job_id, result):
    """Keep a job's last result (text, or a return code made into one by
    job_result) and when it ran, in its columns last_result and last_run."""
    from datetime import datetime
    if not re.fullmatch(r"[a-z0-9_]+", table):
        raise ValueError(table)
    if isinstance(result, int):
        result = job_result(result)
    with get_db() as conn:
        conn.execute(f"UPDATE {table} SET last_result = ?, last_run = ? WHERE id = ?",
                     (result, f"{datetime.now():%Y-%m-%d %H:%M:%S}", job_id))


def active(service) -> bool:
    r = subprocess.run(["systemctl", "is-active", service], capture_output=True, text=True)
    return r.stdout.strip() == "active"


# DietPi is Debian underneath and says so in /etc/os-release; only its own
# files tell it apart
DIETPI_VERSION = "/boot/dietpi/.version"


def dietpi() -> str:
    """"DietPi 10.8" on DietPi, else ""."""
    try:
        with open(DIETPI_VERSION) as f:
            v = dict(line.strip().split("=", 1) for line in f if "=" in line)
    except OSError:
        return ""
    core, sub = v.get("G_DIETPI_VERSION_CORE", "").strip("'\""), v.get("G_DIETPI_VERSION_SUB", "").strip("'\"")
    return f"DietPi {core}.{sub}" if core.isdigit() and sub.isdigit() else "DietPi"


# Updates that only take effect after a restart leave a flag in /run, which a
# restart clears: Debian and Ubuntu's (naming the packages in .pkgs), Armbian's
RESTART_FLAGS = ("/run/reboot-required", "/run/.reboot_required")


def restart_needed() -> dict:
    """Whether an update waits for a restart, and the packages that asked
    for it when they say."""
    needed = any(os.path.exists(p) for p in RESTART_FLAGS)
    pkgs = []
    if needed:
        try:
            with open(RESTART_FLAGS[0] + ".pkgs") as f:
                pkgs = sorted(set(f.read().split()))
        except OSError:
            pass
    return {"needed": needed, "packages": pkgs}


def apply(service, enabled, write=None, action="restart") -> int:
    """Enable and (re)start the service, or stop and disable it."""
    def run(*args):
        return systemctl(*args, write=write)
    if not enabled:
        run("disable", "--now", service)
        if write:
            write(f"{service} stopped.\n")
        return 0
    run("enable", service)
    rc = run(action, service)
    if rc and write:
        j = subprocess.run(["journalctl", "--no-pager", "-n", "20", "-u", service], capture_output=True, text=True)
        write(j.stdout)
    elif write:
        write(f"{service} is running.\n")
    return rc


def interfaces() -> list:
    """Network interfaces with an IPv4 address, loopback excluded."""
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        ips = [a.address for a in addrs if a.family == socket.AF_INET]
        if name != "lo" and ips:
            out.append({"name": name, "ips": ips})
    return sorted(out, key=lambda i: i["name"])


# --- Listening interfaces ---

# Services whose listening interfaces the Network page sets, by id. Each
# keeps its choice as the <prefix>listen setting: interface names separated by
# spaces, or empty for all interfaces.
LISTENERS = {}
IFNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,14}$")
LOOPBACK = "127.0.0.1"
WAIT_ONLINE = "/etc/systemd/system/{}.service.d/thothnas-listen.conf"


def register_listener(id, name, feature, prefix, apply, units=(), by_address=False, single=False, note=""):
    """apply(task) rewrites the service's configuration. by_address: the
    service takes addresses rather than interface names, so it's rewritten
    when an interface's address changes (modules/listen.py). single: it can
    only listen on one address."""
    LISTENERS[id] = {"id": id, "name": name, "feature": feature, "prefix": prefix, "apply": apply,
                     "units": list(units), "by_address": by_address, "single": single, "note": note}


def listen_names(prefix) -> list:
    return [n for n in settings(prefix, {"listen": ""})["listen"].split() if IFNAME_RE.match(n)]


def addresses(names, single=False) -> list:
    """The interfaces' IPv4 then global IPv6 addresses (link-local ones
    can't be bound without naming the interface)."""
    found = psutil.net_if_addrs()
    v4 = [a.address for n in names for a in found.get(n, []) if a.family == socket.AF_INET]
    v6 = [a.address for n in names for a in found.get(n, []) if a.family == socket.AF_INET6
          and not a.address.lower().startswith("fe80") and "%" not in a.address]
    out = list(dict.fromkeys(v4 + v6))
    return out[:1] if single else out


def interface_choices(keep=()) -> list:
    """Interfaces a service can be limited to, with their addresses: all but
    loopback and containers' veth pairs (unless already chosen)."""
    try:
        names = os.listdir("/sys/class/net")
    except OSError:
        names = []
    names = [n for n in names if n in keep or (n != "lo" and not n.startswith("veth"))]
    return [{"name": n, "ips": addresses([n])} for n in sorted(names)]


def check_names(names, single=False) -> str:
    """Why these interface names can't be used, or ""."""
    if single and len(names) > 1:
        return _("this service can only listen on one interface")
    for n in names:
        if not IFNAME_RE.match(n) or not os.path.exists(f"/sys/class/net/{n}"):
            return _("there is no interface %(name)s", name=n)
    return ""


def listen_addresses(prefix, single=False, record=True):
    """The addresses a by-address service should bind: None for all, or the
    chosen interfaces' addresses. An interface without an address gives
    loopback only, so a missing address never opens the service everywhere.
    record keeps what was used, to notice when an address changes."""
    names = listen_names(prefix)
    if not names:
        out = None
    else:
        out = addresses(names, single) or [LOOPBACK]
    if record:
        set_setting(prefix + "listen_bound", " ".join(out or []))
    return out


def wait_online(unit, on) -> bool:
    """Start the unit after the network is up, so addresses it binds exist.
    Returns whether systemd needs a daemon-reload."""
    path = WAIT_ONLINE.format(unit)
    text = "# Written by ThothNAS\n[Unit]\nWants=network-online.target\nAfter=network-online.target\n"
    if on:
        try:
            with open(path) as f:
                if f.read() == text:
                    return False
        except OSError:
            pass
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return True
    if os.path.exists(path):
        os.remove(path)
        return True
    return False


# --- Folders in use ---
# Each section registers where it keeps or reads files (shares, backup
# sources and targets, VM storage, ...). Before a folder goes away, e.g. when
# its disk is unmounted or wiped, path_users() says what would stop working.
# When a mount point moves, move_paths() rewrites them all (see the
# "Moving a folder" part below).

PATH_USERS = []


def register_paths(section, url, source, apply=None):
    """source() returns [(what, path)], e.g. [("share media", "/srv/media")];
    a value with several paths is split by the caller (see paths_query).
    apply: what rewrites the section's files after its paths moved, the name
    of its restore step (restore.py) or fn(old, new, write) -> rc; by default
    the restore step named like url's first part, if there is one."""
    PATH_USERS.append((section, url, source, apply))


# SELECT <what>, <column> FROM <table> [WHERE ...], the form every paths_query uses
_PATHS_SELECT = re.compile(r"^\s*SELECT\s+(?P<what>.+),\s*(?P<col>\w+)\s+FROM\s+(?P<table>\w+)"
                           r"(?:\s+WHERE\s+(?P<where>.+?))?\s*$", re.I | re.S)


def _parse_paths_query(sql):
    """[(what, table, column, where)] for each SELECT of sql, or None when a
    part isn't a plain column of one table (then it can't be rewritten)."""
    parts = []
    for part in re.split(r"\s+UNION\s+ALL\s+", sql, flags=re.I):
        m = _PATHS_SELECT.match(part)
        if not m:
            return None
        parts.append((m["what"], m["table"], m["col"], m["where"]))
    return parts


def _split_value(value, split, json_key):
    """The paths held in one column value."""
    if json_key:
        try:
            return [n.get(json_key) or "" for n in json.loads(value or "[]") if isinstance(n, dict)]
        except ValueError:
            return []
    return (value or "").split(split) if split else [value or ""]


def _moved_value(value, split, json_key, old, new):
    """value with every path in it at or inside old moved under new, or None if none is."""
    if json_key:
        try:
            items = json.loads(value or "[]")
        except ValueError:
            return None
        changed = False
        for n in items if isinstance(items, list) else []:
            p = moved_path(n.get(json_key) or "", old, new) if isinstance(n, dict) else None
            if p is not None:
                n[json_key], changed = p, True
        return json.dumps(items) if changed else None
    parts = (value or "").split(split) if split else [value or ""]
    changed = False
    for i, part in enumerate(parts):
        p = moved_path(part.strip(), old, new)
        if p is not None:
            # Spaces around a path (e.g. after a line break) stay as they were
            parts[i], changed = part.replace(part.strip(), p, 1), True
    return (split or "").join(parts) if changed else None


def paths_query(sql, split=None, json_key=None):
    """A source for register_paths from a query selecting (what, path) rows.
    split: separator for several paths in one value ("\n" or ","); json_key:
    the value is a JSON list of objects with the path under that key.
    When every SELECT is <what>, <column> FROM <table> [WHERE ...], the
    source can also move the paths (source.rewrite, used by move_paths)."""
    def source():
        with get_db() as conn:
            rows = conn.execute(sql).fetchall()
        out = []
        for what, value in rows:
            out += [(what, p.strip()) for p in _split_value(value, split, json_key) if p and p.strip()]
        return out

    parts = _parse_paths_query(sql)
    if parts:
        def rewrite(conn, old, new):
            done = []
            for what, table, col, where in parts:
                q = f"SELECT rowid, {what}, {col} FROM {table}" + (f" WHERE {where}" if where else "")
                for rowid, label, value in conn.execute(q).fetchall():
                    moved = _moved_value(value, split, json_key, old, new)
                    if moved is None:
                        continue
                    conn.execute(f"UPDATE {table} SET {col} = ? WHERE rowid = ?", (moved, rowid))
                    olds = [p.strip() for p in _split_value(value, split, json_key)]
                    news = [p.strip() for p in _split_value(moved, split, json_key)]
                    done += [(label, a, b) for a, b in zip(olds, news) if a != b]
            return done
        source.rewrite = rewrite
    return source


def paths_setting(read, keys, prefix=None):
    """A source for register_paths from folder settings: read() returns the
    section's settings, keys is {key: what}. With the settings' prefix the
    source can also move them (source.rewrite, used by move_paths)."""
    def source():
        return [(what, read().get(key) or "") for key, what in keys.items()]

    if prefix is not None:
        def rewrite(conn, old, new):
            done, values = [], read()
            for key, what in keys.items():
                value = values.get(key) or ""
                moved = moved_path(value, old, new)
                if moved is None:
                    continue
                # A default (not stored yet) is stored as well
                conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE "
                             "SET value = excluded.value, updated_at = CURRENT_TIMESTAMP", (prefix + key, moved))
                done.append((what, value, moved))
            return done
        source.rewrite = rewrite
    return source


def path_users(folders) -> list:
    """[{section, url, what, path}] for each registered path at or inside
    one of folders (absolute paths; remote ones like host:/x never match)."""
    roots = [os.path.normpath(f) for f in folders if f and f.startswith("/")]
    out = []
    for section, url, source, _ in PATH_USERS:
        try:
            found = source()
        except Exception:  # a section's table or tool may not be there yet
            logging.getLogger(__name__).exception("Couldn't list the folders %s uses", section)
            continue
        for what, path in found:
            if not path.startswith("/"):
                continue
            p = os.path.normpath(path)
            # a pattern such as /mnt/disk* (MergerFS branches) uses every folder it matches
            if any(p == r or p.startswith(r.rstrip("/") + "/") or fnmatch.fnmatchcase(r, p) for r in roots):
                out.append({"section": section, "url": url, "what": what, "path": path})
    return out


# --- Backup destinations and the write cache ---
# A backup written into a folder the write cache keeps in memory sits in RAM
# until the next flush, or is thrown away at shutdown: never on disk when it's
# needed. Backup sections register where they write, and check new folders
# with backup_dest_error(); the write cache refuses folders holding them.

BACKUP_DESTS = []


def register_backup_dests(section, url, source, apply=None):
    """source() returns [(what, folder)], like register_paths (and is moved
    by move_paths like those)."""
    BACKUP_DESTS.append((section, url, source, apply))


def backup_dests() -> list:
    """[{section, url, what, path}] for every local backup destination."""
    out = []
    for section, url, source, _ in BACKUP_DESTS:
        try:
            found = source()
        except Exception:  # a section's table may not be there yet
            logging.getLogger(__name__).exception("Couldn't list the backup folders of %s", section)
            continue
        out += [{"section": section, "url": url, "what": what, "path": p}
                for what, p in found if p and p.startswith("/")]
    return out


def inside(path, folder) -> bool:
    p, f = os.path.normpath(path), os.path.normpath(folder)
    return p == f or p.startswith(f.rstrip("/") + "/")


# --- Moving a folder ---
# When a mount point changes (Filesystems › fstab, Move), every registered
# path at or inside it is moved with it: rows and settings are rewritten in
# one transaction, then each section that writes files from them rewrites
# those. Paths are compared folder by folder, so /srv/disk10 is never taken
# for something inside /srv/disk1. What can't be rewritten is listed instead:
# folders holding the old one, patterns that match it, and mentions in files
# people write themselves (compose files, scripts).

_GLOB = re.compile(r"[*?\[]")
MENTIONS = []


def moved_path(path, old, new):
    """path with the folder old at its start replaced by new, or None when
    path is neither old nor inside it. The rest of path is kept as written
    (a trailing slash matters to rsync)."""
    if not path or not path.startswith("/") or not old or not new:
        return None
    o, n = os.path.normpath(old), os.path.normpath(new)
    if path == o or path.startswith(o + "/"):
        return n + path[len(o):]
    p = os.path.normpath(path)
    if p == o or p.startswith(o + "/"):
        return n + p[len(o):] + ("/" if path.endswith("/") and p != "/" else "")
    return None


def _pattern_reaches(pattern, folder) -> bool:
    """Whether a shell pattern (/srv/disk*, /srv/*/media) can match folder or
    something inside it, compared part by part as the shell matches."""
    pp, fp = os.path.normpath(pattern).split("/"), os.path.normpath(folder).split("/")
    return len(pp) >= len(fp) and all(fnmatch.fnmatchcase(f, p) for f, p in zip(fp, pp))


def register_mentions(section, url, find):
    """find(folder) returns [(what, where)] for each file or text the
    section keeps that names folder or a path inside it and that isn't
    rewritten when it moves (people's own compose files, scripts)."""
    MENTIONS.append((section, url, find))


def mentions_re(folder):
    """A regex for folder as a whole path in text: not /srv/disk10 for /srv/disk1."""
    f = re.escape(os.path.normpath(folder))
    return re.compile(rf"(?<![\w./-]){f}(?![\w.-])")


def _path_sources():
    """(section, url, source, apply) of every registered path, backup destinations included."""
    return PATH_USERS + BACKUP_DESTS


def path_moves(old, new) -> dict:
    """What moving the folder old to new does to each registered path:
    update: rewritten ({section, url, what, path, new}); above: a folder
    holding old, which keeps it only when new is inside it too (still);
    manual: at or inside old but can't be rewritten here (why)."""
    o, n = os.path.normpath(old), os.path.normpath(new)
    out, seen = {"update": [], "above": [], "manual": []}, set()
    for section, url, source, _ in _path_sources():
        try:
            found = source()
        except Exception:  # a section's table or tool may not be there yet
            logging.getLogger(__name__).exception("Couldn't list the folders %s uses", section)
            continue
        for what, path in found:
            if not path or not path.startswith("/") or (section, what, path) in seen:
                continue
            seen.add((section, what, path))
            item = {"section": section, "url": url, "what": what, "path": path}
            moved = moved_path(path, o, n)
            if moved is not None:
                if getattr(source, "rewrite", None):
                    out["update"].append({**item, "new": moved})
                else:
                    out["manual"].append({**item, "why": "change it on its page"})
            elif _GLOB.search(path):
                if _pattern_reaches(path, o):
                    out["manual"].append({**item, "why": "a pattern; it no longer matches the new place"
                                          if not _pattern_reaches(path, n) else "a pattern; check it still fits"})
            elif inside(o, path):
                out["above"].append({**item, "still": inside(n, path)})
    for section, url, find in MENTIONS:
        try:
            for what, where in find(o):
                out["manual"].append({"section": section, "url": url, "what": what, "path": where,
                                      "why": f"mentions {o}; change it by hand"})
        except Exception:
            logging.getLogger(__name__).exception("Couldn't look for %s in %s", o, section)
    return out


def _apply_for(url, apply):
    if apply:
        return apply
    return url.strip("/").split("/")[0]


def move_paths(old, new) -> dict:
    """Rewrite every registered path at or inside old to new, all in one
    transaction (nothing is changed if one fails, e.g. on a UNIQUE path).
    Returns {"moved": [{section, what, path, new}], "apply": [names or
    functions to run]} for apply_moved()."""
    o, n = os.path.normpath(old), os.path.normpath(new)
    moved, applies = [], []
    with get_db() as conn:
        for section, url, source, apply in _path_sources():
            rewrite = getattr(source, "rewrite", None)
            if not rewrite:
                continue
            done = rewrite(conn, o, n)
            for what, path, to in done:
                item = {"section": section, "what": what, "path": path, "new": to}
                if item not in moved:
                    moved.append(item)
            a = _apply_for(url, apply)
            if done and a not in applies:
                applies.append(a)
    return {"moved": moved, "apply": applies}


def apply_moved(applies, old, new, write) -> int:
    """Run what rewrites each section's files after move_paths: its
    restore step (skipped when its feature isn't installed), or its own
    function. Returns the first failure's exit code, or 0."""
    import features
    import restore
    rc = 0
    named = [a for a in applies if isinstance(a, str) and a in restore.APPLY]
    for name, step in restore.ordered():
        if name not in named:
            continue
        if step["feature"] and not features.is_installed(step["feature"]):
            continue
        write(f"\n== {name}\n")
        try:
            r = step["fn"](write)
        except Exception as e:  # one section failing doesn't stop the others
            logging.getLogger(__name__).exception("Rewriting %s after a move failed", name)
            write(f"{name} failed: {e}\n")
            r = 1
        rc = rc or (r or 0)
    for fn in (a for a in applies if callable(a)):
        try:
            r = fn(old, new, write)
        except Exception as e:
            logging.getLogger(__name__).exception("Moving paths failed")
            write(f"failed: {e}\n")
            r = 1
        rc = rc or (r or 0)
    return rc


def write_cached(path) -> str:
    """The write cache folder that holds path, or "" (also while it's off)."""
    s = settings("writecache_", {"enabled": "0", "paths": "[]"})
    if s["enabled"] != "1" or not path or not path.startswith("/"):
        return ""
    try:
        folders = [e.get("path", "") for e in json.loads(s["paths"] or "[]") if isinstance(e, dict)]
    except ValueError:
        return ""
    real = os.path.realpath(path)
    return next((f for f in folders if f and (inside(path, f) or inside(real, f))), "")


def backup_dest_error(path) -> str:
    folder = write_cached(path)
    return _("%(folder)s is kept in memory by the write cache (System › Write cache), so backups there "
             "wouldn't reach the disk; choose a folder outside it", folder=folder) if folder else ""


# --- Mounts ThothNAS keeps ---
# Each section that mounts something registers the mount points it owns, so
# the Filesystems page can point out mounts set up some other way (another
# fstab line, a hand-written unit, a mount typed at the console).

MOUNT_OWNERS = []
# One-off mounts (not kept at boot); under /run, so it empties at reboot just as they do
ONE_OFF_MOUNTS = "/run/thothnas/mounts.json"


def register_mounts(section, url, source):
    """source() returns [(what, mount point)], like register_paths."""
    MOUNT_OWNERS.append((section, url, source))


def _one_off() -> dict:
    try:
        with open(ONE_OFF_MOUNTS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def note_mount(section, url, mountpoint, on=True):
    """Record (or with on=False forget) a mount made once, not kept at boot."""
    mounts = _one_off()
    mp = os.path.normpath(mountpoint)
    if on:
        mounts[mp] = [section, url]
    elif mounts.pop(mp, None) is None:
        return
    os.makedirs(os.path.dirname(ONE_OFF_MOUNTS), exist_ok=True)
    with open(ONE_OFF_MOUNTS + ".tmp", "w") as f:
        json.dump(mounts, f)
    os.replace(ONE_OFF_MOUNTS + ".tmp", ONE_OFF_MOUNTS)


def mount_owners() -> dict:
    """{mount point: {section, url, what}} for every mount a section owns."""
    out = {mp: {"section": s, "url": u, "what": "mounted once, not at boot"} for mp, (s, u) in _one_off().items()}
    for section, url, source in MOUNT_OWNERS:
        try:
            found = source()
        except Exception:  # a section's table or tool may not be there yet
            logging.getLogger(__name__).exception("Couldn't list the mounts %s owns", section)
            continue
        for what, mp in found:
            if mp and mp.startswith("/"):
                out[os.path.normpath(mp)] = {"section": section, "url": url, "what": what}
    return out
