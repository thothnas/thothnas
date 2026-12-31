#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""rsync: copy folders to another folder, or to and from other machines, by
hand or on a schedule; and an rsync server whose modules other machines copy
to and from.

Jobs reach other machines over SSH, with one key this NAS makes (KEY_DIR),
or an rsync server, with a password. The server's users are its own, not
logins: rsync keeps their passwords in plain text in SECRETS (root only).
ThothNAS writes /etc/rsyncd.conf whole; the original is kept once as
rsyncd.conf.before-thothnas.
"""

import grp
import os
import pwd
import re
import shlex
import shutil
import subprocess

from flask import Blueprint, jsonify, render_template, request

from auth import login_required, operate
from db import get_db, insert_row, update_row, save_row
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from modules import notify, roles, svc
from scheduler import sync_cron, valid_cron
from tasks import run_command, start_task, task_response

rsync_bp = Blueprint("rsync", __name__)

SERVICE = "rsync"
CONF = "/etc/rsyncd.conf"
ORIGINAL = "/etc/rsyncd.conf.before-thothnas"
SECRETS = "/etc/rsyncd.secrets"
KEY_DIR = "/etc/thothnas/rsync-keys"
KEY = os.path.join(KEY_DIR, "id_ed25519")
KNOWN_HOSTS = os.path.join(KEY_DIR, "known_hosts")
LOG_FILE = "/var/log/thothnas-rsync.log"
LOCK_DIR = "/run"
PREFIX = "rsyncd_"
DEFAULTS = {"enabled": "0", "port": "873", "extra": ""}
MODES = {"local": N_("Folder to folder"), "push": N_("To another machine"), "pull": N_("From another machine")}
EMAIL = ("never", "onerror", "always")
OPTIONS = ("archive", "delete_missing", "compress", "hardlinks", "acls", "xattrs", "partial", "dryrun")
FLAGS = {"archive": "--archive", "delete_missing": "--delete", "compress": "--compress", "hardlinks": "--hard-links",
         "acls": "--acls", "xattrs": "--xattrs", "partial": "--partial", "dryrun": "--dry-run"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$")
HOST = r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})|\[[0-9A-Fa-f:.]+\])"
# rsync's own spellings: host::module/path or rsync://host[:port]/module/path
# for an rsync server, host:path for SSH
DAEMON_RE = re.compile(rf"^(?:(?:{USER_RE.pattern[1:-1]})@)?{HOST}::[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[^\n\0]*)?$")
URL_RE = re.compile(rf"^rsync://(?:(?:{USER_RE.pattern[1:-1]})@)?{HOST}(?::\d{{1,5}})?/[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[^\n\0]*)?$")
SSH_RE = re.compile(rf"^(?:(?:{USER_RE.pattern[1:-1]})@)?{HOST}:[^\n\0]*$")
HOSTS_RE = re.compile(r"^[A-Za-z0-9.:/*, \[\]-]*$")
OPTION_RE = re.compile(r"^\s*(#.*|[A-Za-z][A-Za-z ]*=.*)?\s*$")
# Set by the server itself; changing them would break modules or the secrets
FIXED = re.compile(r"^\s*(path|secrets file|auth users|port|address|include|&)", re.I)


def _in_use() -> str:
    if svc.active(SERVICE):
        return _("the rsync server is running; turn it off first")
    r = subprocess.run(["pgrep", "-f", "^rsync .*--log-file=" + LOG_FILE], capture_output=True, text=True)
    return _("an rsync job is running; wait for it to finish") if r.stdout.strip() else ""


FEATURE = register(Feature(
    id="rsync", name="rsync", section=N_("Backup"), icon="fa fa-arrows-rotate",
    description=N_("Copy folders to another drive or machine on a schedule, and run an rsync server other machines copy to."),
    packages=["rsync", "openssh-client"],
    install_recommends=False,
    off_after_install=SERVICE,
    in_use=_in_use,
))
guard_blueprint(rsync_bp, "rsync")


def _write(path, text, mode=0o644) -> bool:
    return svc.write_file(path, text, mode)


def _names(text) -> list:
    return [n.strip() for n in re.split(r"[,\s]+", text or "") if n.strip()]


# --- Jobs ---

def _jobs():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM rsync_jobs ORDER BY name COLLATE NOCASE, id")]


def _job(job_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM rsync_jobs WHERE id = ?", (job_id,)).fetchone()
    return dict(row) if row else None


def _remote(job) -> str:
    return job["dest"] if job["mode"] == "push" else job["source"] if job["mode"] == "pull" else ""


def _over_ssh(job) -> bool:
    r = _remote(job)
    return bool(r) and not (URL_RE.match(r) or DAEMON_RE.match(r))


def command(job) -> list:
    """The rsync command line for a job (with --dry-run when the job asks)."""
    cmd = ["rsync", "--human-readable", f"--log-file={svc.private_log(LOG_FILE)}"]
    cmd += [FLAGS[o] for o in OPTIONS if job.get(o)]
    if not job.get("archive"):
        cmd.append("--recursive")
    cmd.append("--stats" if not job.get("quiet") else "--quiet")
    if job.get("verbose"):
        # Each file copied or deleted, for runs started from the page
        cmd.append("--verbose")
    if _over_ssh(job):
        # rsync splits this on spaces itself, and none of the parts has one
        cmd += ["--rsh", f"ssh -p {int(job['ssh_port'] or 22)} -i {KEY} -o BatchMode=yes "
                         f"-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile={KNOWN_HOSTS}"]
    # Btrfs and bcachefs snapshots (Storage) would be copied in full, each one
    cmd.append("--exclude=.snapshots/")
    cmd += shlex.split(job.get("extra") or "")
    # A trailing slash copies what is inside the source folder, not the folder itself
    src = job["source"] if job["mode"] == "pull" else job["source"].rstrip("/") + "/"
    return cmd + ["--", src, job["dest"]]


def _check_local(job, write) -> bool:
    """A folder on a disk that isn't mounted is missing, or empty when it is
    the mount point itself: copying from an empty source with delete on
    would empty the copy."""
    for key in ("source", "dest"):
        path = job[key]
        if (job["mode"] == "pull" and key == "source") or (job["mode"] == "push" and key == "dest"):
            continue
        if not os.path.isdir(path):
            write(f"The {'source' if key == 'source' else 'destination'} folder {path} is not there "
                  "(is its disk mounted?)\n")
            return False
    if job["mode"] != "pull" and job["delete_missing"] and not os.listdir(job["source"]):
        write(f"The source folder {job['source']} is empty. With \"delete\" on, that would empty the copy, "
              "so nothing was done.\n")
        return False
    return True


def run_job(job, write) -> int:
    lock = svc.JobLock(f"rsync-{job['id'] or 'once'}", lock_dir=LOCK_DIR)
    if not lock.acquired:
        lock.close()
        write("This job is already running.\n")
        return 1
    try:
        if not _check_local(job, write):
            rc = 1
        else:
            env = dict(os.environ)
            if job["password"] and not _over_ssh(job):
                env["RSYNC_PASSWORD"] = job["password"]
            if _over_ssh(job):
                _ensure_key()
            rc = run_command(WriteTask(write), command(job), env=env)
        if job.get("id"):
            svc.record_result("rsync_jobs", job["id"], svc.job_result(rc, job.get("dryrun")))
        return rc
    finally:
        lock.close()


def run_scheduled(job_id, write) -> int:
    job = _job(job_id)
    if not job:
        write(f"rsync job {job_id} not found\n")
        return 1
    out = []

    def tee(text):
        out.append(text)
        write(text)

    rc = run_job(job, tee)
    if job["email"] == "always" or (job["email"] == "onerror" and rc):
        status = "OK" if rc == 0 else f"FAILED ({rc})"
        notify.send("job", f"rsync job '{job['name']}' {status}", "".join(out)[-100000:],
                    level="error" if rc else "info")
    return rc


def cron_jobs() -> list:
    return [(j["cron"], j["id"]) for j in _jobs() if j["enabled"] and j["cron"] and valid_cron(j["cron"])]


def _job_values(d, job_id=None) -> dict:
    v = {k: str(d.get(k, "") or "").strip() for k in ("name", "mode", "source", "dest", "cron", "extra", "comment")}
    v["mode"] = v["mode"] or "local"
    v["email"] = str(d.get("email") or "onerror")
    v["enabled"] = 1 if svc.flag(d.get("enabled", True)) else 0
    v["catchup"] = 1 if svc.flag(d.get("catchup")) else 0
    v["quiet"] = 1 if svc.flag(d.get("quiet")) else 0
    for o in OPTIONS:
        v[o] = 1 if svc.flag(d.get(o, o == "archive")) else 0
    try:
        v["ssh_port"] = int(d.get("ssh_port") or 22)
    except (TypeError, ValueError):
        raise ValueError(_("the SSH port is a number"))
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: up to 64 letters, numbers, dots, dashes and underscores"))
    if v["mode"] not in MODES or v["email"] not in EMAIL or not 1 <= v["ssh_port"] <= 65535:
        raise ValueError(_("invalid kind of job, email choice or SSH port"))
    for key in ("source", "dest"):
        remote = (v["mode"] == "pull" and key == "source") or (v["mode"] == "push" and key == "dest")
        if remote:
            if not (DAEMON_RE.match(v[key]) or URL_RE.match(v[key]) or SSH_RE.match(v[key])):
                raise ValueError(
                    _("the source on the other machine looks like user@host:/folder (SSH), "
                      "user@host::module or rsync://host/module (an rsync server)") if key == "source" else
                    _("the destination on the other machine looks like user@host:/folder (SSH), "
                      "user@host::module or rsync://host/module (an rsync server)"))
        elif not v[key].startswith("/") or "\n" in v[key] or not os.path.isdir(v[key]):
            raise ValueError(_("the source must be an existing folder") if key == "source" else
                             _("the destination must be an existing folder"))
        elif key == "dest" and svc.backup_dest_error(v[key]):
            raise ValueError(svc.backup_dest_error(v[key]))
    if v["mode"] == "local":
        src, dst = v["source"].rstrip("/") + "/", v["dest"].rstrip("/") + "/"
        if dst.startswith(src) or src.startswith(dst):
            raise ValueError(_("source and destination can't be inside each other"))
    if v["cron"] and not valid_cron(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression"))
    try:
        extra = shlex.split(v["extra"])
    except ValueError:
        raise ValueError(_("extra options: unbalanced quotes"))
    if "\n" in v["extra"] or any(not a.startswith("-") or _sets_rsh(a) for a in extra):
        raise ValueError(_("extra options are rsync options such as --exclude='*.tmp' (not --rsh or --log-file)"))
    if "\n" in v["comment"]:
        raise ValueError(_("the comment is one line"))
    # The password is kept unless a new one is sent; it only matters for an rsync server
    if "password" in d:
        v["password"] = str(d.get("password") or "")
    elif job_id is None:
        v["password"] = ""
    if "\n" in v.get("password", ""):
        raise ValueError(_("the password is one line"))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM rsync_jobs WHERE name = ? COLLATE NOCASE AND id != ?",
                        (v["name"], job_id or 0)).fetchone():
            raise ValueError(_("there is already a job named %(name)s", name=v['name']))
    return v


# Short options that take a value: the rest of a bundle such as -fvalue is it
_SHORT_WITH_VALUE = set("fBMT@")


def _sets_rsh(arg) -> bool:
    """Whether an extra option sets the remote shell or the log file, which
    ThothNAS sets itself; -e also hides in a bundle of short options (-avze)."""
    if arg.startswith(("--log-file", "--rsh")):
        return True
    if arg.startswith("-") and not arg.startswith("--"):
        for c in arg[1:]:
            if c == "e":
                return True
            if c in _SHORT_WITH_VALUE:
                break
    return False


# --- SSH key ---

def _ensure_key() -> str:
    """The public key, made the first time it's needed."""
    if not os.path.exists(KEY):
        os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"thothnas-rsync@{os.uname().nodename}",
                        "-f", KEY], check=True, capture_output=True)
    with open(KEY + ".pub") as f:
        return f.read().strip()


# --- Server ---

def _modules():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM rsync_modules ORDER BY name COLLATE NOCASE")]


def _users():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM rsync_users ORDER BY name")]


def _conf(s, modules, addr=None) -> str:
    out = ["# Generated by ThothNAS - do not edit, changes will be overwritten",
           f"port = {int(s['port'])}", "log file = /var/log/rsyncd.log", "pid file = /run/rsyncd.pid"]
    if addr:
        out.append(f"address = {addr[0]}")
    if s["extra"].strip():
        out += ["# Extra options", s["extra"].strip()]
    for m in modules:
        if not m["enabled"]:
            continue
        rw, ro = _names(m["users_rw"]), _names(m["users_ro"])
        lines = ["", f"[{m['name']}]", f"path = {m['path']}"]
        if m["comment"]:
            lines.append(f"comment = {m['comment']}")
        lines += [f"uid = {m['uid'] or 'nobody'}", f"gid = {m['gid'] or 'nogroup'}",
                  f"read only = {'yes' if m['readonly'] else 'no'}",
                  f"write only = {'yes' if m['writeonly'] else 'no'}",
                  f"list = {'yes' if m['list'] else 'no'}",
                  "use chroot = yes", f"lock file = /run/rsyncd-{m['name']}.lock"]
        if m["maxconn"]:
            lines.append(f"max connections = {int(m['maxconn'])}")
        if m["hosts_allow"]:
            lines.append(f"hosts allow = {m['hosts_allow']}")
        if m["hosts_deny"]:
            lines.append(f"hosts deny = {m['hosts_deny']}")
        if rw or ro:
            lines += [f"auth users = {', '.join([u + ':rw' for u in rw] + [u + ':ro' for u in ro])}",
                      f"secrets file = {SECRETS}"]
        if m["extra"].strip():
            lines.append(m["extra"].strip())
        out += lines
    return "\n".join(out) + "\n"


def apply(task) -> int:
    s, write = svc.settings(PREFIX, DEFAULTS), task.write
    modules = _modules()
    missing = [m["path"] for m in modules if m["enabled"] and not os.path.isdir(m["path"])]
    if s["enabled"] == "1" and missing:
        write(f"These folders are not there (is their disk mounted?): {', '.join(missing)}\n")
        return 1
    if os.path.exists(CONF) and not os.path.exists(ORIGINAL):
        shutil.copy2(CONF, ORIGINAL)
    _write(CONF, _conf(s, modules, svc.listen_addresses(PREFIX, single=True)))
    if svc.wait_online(SERVICE, bool(svc.listen_names(PREFIX))):
        subprocess.run(["systemctl", "daemon-reload"])
    _write(SECRETS, "".join(f"{u['name']}:{u['password']}\n" for u in _users()), 0o600)
    # rsync reads the configuration for each connection, so changes to
    # modules apply without a restart; the port needs one
    return svc.apply(SERVICE, s["enabled"] == "1", write)


def _module_values(d, module_id=None) -> dict:
    v = {k: str(d.get(k, "") or "").strip() for k in ("name", "path", "comment", "uid", "gid", "users_rw", "users_ro",
                                                       "hosts_allow", "hosts_deny", "extra")}
    v["path"] = v["path"].rstrip("/") or "/"
    for k in ("enabled", "list"):
        v[k] = 1 if svc.flag(d.get(k, True)) else 0
    for k in ("readonly", "writeonly"):
        v[k] = 1 if svc.flag(d.get(k)) else 0
    try:
        v["maxconn"] = int(d.get("maxconn") or 0)
    except (TypeError, ValueError):
        raise ValueError(_("the connection limit is a number"))
    if not NAME_RE.match(v["name"]) or v["name"].lower() == "global":
        raise ValueError(_("module name: up to 64 letters, numbers, dots, dashes and underscores"))
    if v["path"] == "/" or not v["path"].startswith("/") or "\n" in v["path"] or not os.path.isdir(v["path"]):
        raise ValueError(_("choose an existing folder"))
    if "\n" in v["comment"] or not 0 <= v["maxconn"] <= 1000:
        raise ValueError(_("invalid comment or connection limit (0 to 1000)"))
    if v["readonly"] and v["writeonly"]:
        raise ValueError(_("a module can't be both read only and write only"))
    if v["uid"]:
        try:
            pwd.getpwnam(v["uid"])
        except KeyError:
            raise ValueError(_("no user named %(name)s", name=v['uid']))
    if v["gid"]:
        try:
            grp.getgrnam(v["gid"])
        except KeyError:
            raise ValueError(_("no group named %(group)s", group=v['gid']))
    known = {u["name"] for u in _users()}
    for n in _names(v["users_rw"]) + _names(v["users_ro"]):
        if n not in known:
            raise ValueError(_("no rsync server user named %(name)s; add them under Server users first", name=n))
    v["users_rw"], v["users_ro"] = ", ".join(_names(v["users_rw"])), ", ".join(_names(v["users_ro"]))
    if not HOSTS_RE.match(v["hosts_allow"]) or not HOSTS_RE.match(v["hosts_deny"]):
        raise ValueError(_("hosts: addresses, networks (192.168.1.0/24) or names, separated by commas"))
    if (not all(OPTION_RE.match(l) for l in v["extra"].splitlines())
            or any(FIXED.match(l) for l in v["extra"].splitlines())):
        raise ValueError(_("extra options are 'name = value' lines (not path, port or the user settings)"))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM rsync_modules WHERE name = ? COLLATE NOCASE AND id != ?",
                        (v["name"], module_id or 0)).fetchone():
            raise ValueError(_("there is already a module named %(name)s", name=v['name']))
    return v


# --- Routes ---

@rsync_bp.route("/")
@login_required
def index():
    return render_template("rsync/index.html", modes=MODES)


@rsync_bp.route("/api/state")
@login_required
def state():
    jobs = _jobs()
    for j in jobs:
        j["has_password"] = bool(j.pop("password"))
        j["ssh"] = _over_ssh(j)
        j["command"] = " ".join(shlex.quote(a) for a in command(j))
    public = None
    if os.path.exists(KEY + ".pub"):
        with open(KEY + ".pub") as f:
            public = f.read().strip()
    r = svc.tail(LOG_FILE, 200)
    roles.hide(jobs, "extra", "command")
    return jsonify({"jobs": jobs, "modules": roles.hide(_modules(), "extra"), "users": [u["name"] for u in _users()],
                    "settings": svc.settings(PREFIX, DEFAULTS), "active": svc.active(SERVICE),
                    "listen": " ".join(svc.listen_names(PREFIX)),
                    "public_key": public, "interfaces": svc.interfaces(), "log": r,
                    "local_users": sorted(u.pw_name for u in pwd.getpwall() if u.pw_uid >= 1000 and u.pw_uid < 60000)})


@rsync_bp.route("/api/key", methods=["POST"])
@login_required
def make_key():
    try:
        return jsonify({"public_key": _ensure_key()})
    except (OSError, subprocess.CalledProcessError) as e:
        return jsonify({"error": _("could not make the key: %(reason)s", reason=e)}), 500


@rsync_bp.route("/api/jobs", methods=["POST"])
@rsync_bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
@login_required
def save_job(job_id=None):
    if job_id and not _job(job_id):
        return jsonify({"error": _("no such job")}), 404
    try:
        v = _job_values(request.get_json(silent=True) or {}, job_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("rsync_jobs", job_id or None, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    sync_cron()
    return jsonify({"ok": True})


@rsync_bp.route("/api/jobs/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM rsync_jobs WHERE id = ?", (job_id,))
    sync_cron()
    return jsonify({"ok": True})


@rsync_bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
@login_required
@operate
def run_now(job_id):
    """Runs the job; {"dryrun": true} only shows what it would change and
    {"verbose": true} lists each file. A trial run always lists them, since
    the totals alone don't say what would change."""
    job = _job(job_id)
    if not job:
        return jsonify({"error": _("no such job")}), 404
    d = request.get_json(silent=True) or {}
    dry = svc.flag(d.get("dryrun"))
    job = dict(job, quiet=0, dryrun=job["dryrun"] or dry, verbose=dry or svc.flag(d.get("verbose")))
    return task_response(start_task(f"rsync{' (trial run)' if dry else ''}: {job['name']}",
                                    lambda task: run_job(job, task.write)))


@rsync_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    try:
        port = int(d.get("port") or 873)
    except (TypeError, ValueError):
        return jsonify({"error": _("the port is a number")}), 400
    if not 1 <= port <= 65535:
        return jsonify({"error": _("the port must be 1 to 65535")}), 400
    extra = str(d.get("extra", "")).strip()
    if not all(OPTION_RE.match(l) for l in extra.splitlines()) or any(FIXED.match(l) for l in extra.splitlines()):
        return jsonify({"error": _("extra options are 'name = value' lines (not port, address or include)")}), 400
    svc.save_settings(PREFIX, {"enabled": svc.flag(d.get("enabled")), "port": port, "extra": extra})
    return task_response(start_task("rsync server", apply))


@rsync_bp.route("/api/modules", methods=["POST"])
@rsync_bp.route("/api/modules/<int:module_id>", methods=["PUT"])
@login_required
def save_module(module_id=None):
    try:
        v = _module_values(request.get_json(silent=True) or {}, module_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        if module_id:
            if not conn.execute("SELECT 1 FROM rsync_modules WHERE id = ?", (module_id,)).fetchone():
                return jsonify({"error": _("no such module")}), 404
            update_row(conn, "rsync_modules", module_id, v)
        else:
            insert_row(conn, "rsync_modules", v)
    return task_response(start_task("rsync server", apply))


@rsync_bp.route("/api/modules/<int:module_id>", methods=["DELETE"])
@login_required
def delete_module(module_id):
    with get_db() as conn:
        conn.execute("DELETE FROM rsync_modules WHERE id = ?", (module_id,))
    return task_response(start_task("rsync server", apply))


@rsync_bp.route("/api/users", methods=["POST"])
@login_required
def save_user():
    """Adds a server user, or sets a new password for one."""
    d = request.get_json(silent=True) or {}
    name, password = str(d.get("name", "")).strip(), str(d.get("password", ""))
    if not USER_RE.match(name):
        return jsonify({"error": _("user name: letters, numbers, dots, dashes and underscores")}), 400
    if len(password) < 8 or re.search(r"[\r\n]", password):
        return jsonify({"error": _("the password needs at least 8 characters")}), 400
    with get_db() as conn:
        conn.execute("INSERT INTO rsync_users (name, password) VALUES (?, ?) "
                     "ON CONFLICT(name) DO UPDATE SET password = excluded.password", (name, password))
    return task_response(start_task("rsync server", apply))


@rsync_bp.route("/api/users/<name>", methods=["DELETE"])
@login_required
def delete_user(name):
    used = [m["name"] for m in _modules() if name in _names(m["users_rw"]) + _names(m["users_ro"])]
    if used:
        return jsonify({"error": _("%(name)s is still allowed on %(modules)s; take them off first", name=name, modules=', '.join(used))}), 409
    with get_db() as conn:
        if not conn.execute("DELETE FROM rsync_users WHERE name = ?", (name,)).rowcount:
            return jsonify({"error": _("no rsync server user named %(name)s", name=name)}), 404
    return task_response(start_task("rsync server", apply))

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return apply(WriteTask(write))


register_apply("rsync", restore_apply, "sharing", feature="rsync")
svc.register_listener("rsync", "rsync server", "rsync", PREFIX, apply, units=[SERVICE], by_address=True, single=True)

# Folders this section uses (svc.path_users)
svc.register_paths("rsync", "/rsync/", svc.paths_query("SELECT 'module ' || name, path FROM rsync_modules UNION ALL SELECT 'job ' || name, source FROM rsync_jobs UNION ALL SELECT 'job ' || name, dest FROM rsync_jobs"))
svc.register_backup_dests("rsync", "/rsync/", svc.paths_query("SELECT 'job ' || name, dest FROM rsync_jobs WHERE mode != 'push'"))
