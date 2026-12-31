#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Cloud Sync: copy folders to cloud storage (S3, Backblaze B2, Google
Drive, Dropbox, WebDAV, SFTP, FTP or anything else rclone knows) and back,
by hand or on a schedule, optionally encrypted before they leave the NAS.

Unlike restic, files stay as files at the other end, so they can be opened
there. Remotes are kept in the database and written whole to CONF, named
tn-<id> (and tn-<id>-crypt over it when encrypted). rclone may refresh an
OAuth token in CONF while it runs; the new one is copied back to the
database afterwards, so rewriting CONF never loses it.
"""

import configparser
import os
import re
import shlex
import subprocess
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required, operate
from db import get_db, save_row
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from modules import notify, roles, svc
from scheduler import sync_cron, valid_cron
from tasks import run_command, start_task, task_response

cloudsync_bp = Blueprint("cloudsync", __name__)

CONF = "/etc/thothnas/rclone.conf"
LOG_FILE = "/var/log/thothnas-cloudsync.log"
LOCK_DIR = "/run"
TYPES = {
    "s3": N_("S3 (Amazon, Wasabi, MinIO, Cloudflare R2…)"),
    "b2": "Backblaze B2",
    "drive": "Google Drive",
    "dropbox": "Dropbox",
    "webdav": N_("WebDAV (Nextcloud, ownCloud…)"),
    "sftp": "SFTP",
    "ftp": "FTP",
    "custom": N_("Other (rclone settings)"),
}
OAUTH = ("drive", "dropbox")
# rclone wants these passwords obscured in its config
OBSCURED = ("sftp", "ftp", "webdav")
DIRECTIONS = {"push": N_("From the NAS to the cloud"), "pull": N_("From the cloud to the NAS")}
MODES = {"copy": N_("Copy: add and update, never delete"), "sync": N_("Mirror: also delete what's gone from the source")}
EMAIL = ("never", "onerror", "always")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")
LINE_RE = re.compile(r"^[^\n\r\0]*$")
CUSTOM_RE = re.compile(r"^\s*([a-z][a-z0-9_]{0,63})\s*=\s*([^\n\r\0]*)$")
BWLIMIT_RE = re.compile(r"^(\d+(\.\d+)?[KMGkmg]?|\d{2}:\d{2},\S+( \d{2}:\d{2},\S+)*)?$")
FIELDS = ("name", "type", "host", "username", "region", "root", "custom", "comment")
SECRETS = ("password", "token", "crypt_password", "crypt_salt")


def _in_use() -> str:
    r = subprocess.run(["pgrep", "-f", f"^rclone --config {CONF}"], capture_output=True, text=True)
    return _("a cloud sync is running; wait for it to finish") if r.stdout.strip() else ""


FEATURE = register(Feature(
    id="cloudsync", name=N_("Cloud Sync"), section=N_("Backup"), icon="fa fa-cloud-arrow-up",
    description=N_("Copy folders to Google Drive, Dropbox, S3, Backblaze B2 and other cloud storage, and back."),
    packages=["rclone"],
    install_recommends=False,
    in_use=_in_use,
))
guard_blueprint(cloudsync_bp, "cloudsync")


def _write(path, text, mode=0o600) -> bool:
    return svc.write_file(path, text, mode, makedirs=True, dir_mode=0o700)


def _obscure(text) -> str:
    r = subprocess.run(["rclone", "obscure", "-"], input=text, capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise ValueError(_("rclone obscure failed: %(reason)s", reason=r.stderr.strip()))
    return r.stdout.strip()


# --- Remotes ---

def _remotes():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM cloudsync_remotes ORDER BY name COLLATE NOCASE")]


def _remote(remote_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM cloudsync_remotes WHERE id = ?", (remote_id,)).fetchone()
    return dict(row) if row else None


def _section(r) -> list:
    """rclone config lines for one remote (and its encryption)."""
    name = f"tn-{r['id']}"
    t = r["type"]
    lines = [f"[{name}]"]
    host, port = r["host"] or "", ""
    if t in ("sftp", "ftp") and re.match(r"^[^\[\]:]+:\d+$", host):
        host, port = host.rsplit(":", 1)
    if t == "s3":
        lines += ["type = s3", "provider = " + ("Other" if r["host"] else "AWS"), "env_auth = false",
                  f"access_key_id = {r['username'] or ''}", f"secret_access_key = {r['password'] or ''}"]
        if r["host"]:
            lines.append(f"endpoint = {r['host']}")
        if r["region"]:
            lines.append(f"region = {r['region']}")
    elif t == "b2":
        lines += ["type = b2", f"account = {r['username'] or ''}", f"key = {r['password'] or ''}"]
    elif t in ("drive", "dropbox"):
        lines += [f"type = {t}", f"token = {r['token'] or ''}"]
        if t == "drive":
            lines.append("scope = drive")
    elif t == "webdav":
        lines += ["type = webdav", f"url = {r['host']}", "vendor = other", f"user = {r['username'] or ''}"]
        if r["password"]:
            lines.append(f"pass = {_obscure(r['password'])}")
    elif t in ("sftp", "ftp"):
        lines += [f"type = {t}", f"host = {host}", f"user = {r['username'] or ''}"]
        if port:
            lines.append(f"port = {port}")
        if r["password"]:
            lines.append(f"pass = {_obscure(r['password'])}")
    else:
        lines += [l.strip() for l in (r["custom"] or "").splitlines() if l.strip()]
    if r["crypt_password"]:
        lines += ["", f"[{name}-crypt]", "type = crypt", f"remote = {name}:{r['root'] or ''}",
                  f"password = {_obscure(r['crypt_password'])}"]
        if r["crypt_salt"]:
            lines.append(f"password2 = {_obscure(r['crypt_salt'])}")
    return lines


def write_conf():
    out = ["# Generated by ThothNAS - do not edit, changes will be overwritten"]
    for r in _remotes():
        out += [""] + _section(r)
    _write(CONF, "\n".join(out) + "\n")


def _save_tokens():
    """Copy OAuth tokens rclone refreshed in CONF back to the database."""
    cfg = configparser.RawConfigParser()
    try:
        cfg.read(CONF)
    except configparser.Error:
        return
    with get_db() as conn:
        for r in conn.execute("SELECT id, token FROM cloudsync_remotes WHERE type IN ('drive', 'dropbox')").fetchall():
            new = cfg.get(f"tn-{r['id']}", "token", fallback="")
            if new and new != r["token"]:
                conn.execute("UPDATE cloudsync_remotes SET token = ? WHERE id = ?", (new, r["id"]))


def remote_path(r, path="") -> str:
    """The rclone path of a folder on a remote: through the encryption
    when it has one (whose own root is the remote's root)."""
    path = (path or "").strip("/")
    if r["crypt_password"]:
        return f"tn-{r['id']}-crypt:{path}"
    root = (r["root"] or "").strip("/")
    return f"tn-{r['id']}:{'/'.join(p for p in (root, path) if p)}"


def _remote_values(d, remote_id=None) -> dict:
    v = {k: str(d.get(k, "") or "").strip() for k in FIELDS}
    v["custom"] = str(d.get("custom", "") or "").strip()
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: up to 64 letters, numbers, spaces, dots, dashes and underscores"))
    if v["type"] not in TYPES:
        raise ValueError(_("choose the kind of storage"))
    for k in FIELDS:
        if k != "custom" and not LINE_RE.fullmatch(v[k]):
            raise ValueError(_("%(field)s is one line", field=k))
    t = v["type"]
    if t in ("webdav",) and not re.match(r"^https?://\S+$", v["host"]):
        raise ValueError(_("enter the WebDAV address, such as https://cloud.example.com/remote.php/dav/files/me/"))
    if t in ("sftp", "ftp") and not re.match(r"^[A-Za-z0-9.-]+(:\d{1,5})?$", v["host"]):
        raise ValueError(_("enter the server's name or address, with :port if it isn't the usual one"))
    if t == "s3" and v["host"] and not re.match(r"^(https?://)?[A-Za-z0-9.-]+(:\d{1,5})?(/\S*)?$", v["host"]):
        raise ValueError(_("the S3 endpoint is an address such as https://s3.eu-central-1.wasabisys.com"))
    if t in ("s3", "b2") and not v["root"]:
        raise ValueError(_("enter the bucket (and a folder in it if you like: bucket/folder)"))
    if t == "custom":
        lines = [l for l in v["custom"].splitlines() if l.strip()]
        if not lines or not all(CUSTOM_RE.match(l) for l in lines) or not any(
                CUSTOM_RE.match(l).group(1) == "type" for l in lines):
            raise ValueError("rclone settings are 'name = value' lines, starting with type = ..., as rclone config "
                             "shows them")
    for k in SECRETS:
        if k in d and (d.get(k) or not remote_id):
            v[k] = str(d.get(k) or "")
            if not LINE_RE.fullmatch(v[k]):
                raise ValueError(_("%(field)s is one line", field=k.replace('_', ' ')))
    if t in OAUTH and v.get("token") and not v["token"].startswith("{"):
        raise ValueError(_("paste the whole token rclone authorize printed, from { to }"))
    if t in OAUTH and not v.get("token") and not remote_id:
        raise ValueError(_("paste the token from rclone authorize"))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM cloudsync_remotes WHERE name = ? COLLATE NOCASE AND id != ?",
                        (v["name"], remote_id or 0)).fetchone():
            raise ValueError(_("there is already a remote named %(name)s", name=v['name']))
        if remote_id and "crypt_password" in v:
            old = conn.execute("SELECT crypt_password FROM cloudsync_remotes WHERE id = ?", (remote_id,)).fetchone()
            if old and old["crypt_password"] and v["crypt_password"] != old["crypt_password"]:
                raise ValueError("the encryption password can't be changed: what's stored already can only be read "
                                 "with the old one. Add a new remote for a new password.")
            if old and not old["crypt_password"] and v["crypt_password"]:
                raise ValueError("encryption can't be added to a remote in use: what's stored there isn't "
                                 "encrypted. Add a new remote, with encryption, for a new folder.")
    return v


# --- Jobs ---

def _jobs():
    with get_db() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT j.*, r.name AS remote_name FROM cloudsync_jobs j LEFT JOIN cloudsync_remotes r "
            "ON r.id = j.remote_id ORDER BY j.name COLLATE NOCASE")]


def _job(job_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM cloudsync_jobs WHERE id = ?", (job_id,)).fetchone()
    return dict(row) if row else None


def command(job, r, dryrun=False) -> list:
    local, cloud = job["local_path"].rstrip("/") + "/", remote_path(r, job["remote_path"])
    src, dst = (local, cloud) if job["direction"] == "push" else (cloud, local)
    cmd = ["rclone", "--config", CONF, job["mode"], src, dst, "--verbose", "--stats", "1m", "--stats-one-line",
           "--exclude", ".snapshots/**"]
    for pattern in (job["excludes"] or "").splitlines():
        if pattern.strip():
            cmd += ["--exclude", pattern.strip()]
    if job["bwlimit"]:
        cmd += ["--bwlimit", job["bwlimit"]]
    if job["extra"]:
        cmd += shlex.split(job["extra"])
    if dryrun:
        cmd.append("--dry-run")
    return cmd


def _log(write):
    try:
        f = open(svc.private_log(LOG_FILE), "a")
    except OSError:
        return write, lambda: None

    def both(text):
        write(text)
        f.write(text)
        f.flush()
    return both, f.close


def run_job(job, write, dryrun=False) -> int:
    r = _remote(job["remote_id"])
    if not r:
        write("The job's remote is gone; edit the job.\n")
        return 1
    lock = svc.JobLock(f"cloudsync-{job['id']}", lock_dir=LOCK_DIR)
    if not lock.acquired:
        lock.close()
        write("This job is already running.\n")
        return 1
    write, close = _log(write)
    try:
        write(f"--- {datetime.now():%Y-%m-%d %H:%M:%S} {job['name']}{' (trial run)' if dryrun else ''}\n")
        if not os.path.isdir(job["local_path"]):
            write(f"The folder {job['local_path']} is not there (is its disk mounted?)\n")
            rc = 1
        elif job["direction"] == "push" and job["mode"] == "sync" and not os.listdir(job["local_path"]):
            write(f"{job['local_path']} is empty. Mirroring it would empty the copy in the cloud, so nothing "
                  "was done.\n")
            rc = 1
        else:
            write_conf()
            rc = run_command(WriteTask(write), command(job, r, dryrun),
                             shown=" ".join(shlex.quote(a) for a in command(job, r, dryrun)))
            _save_tokens()
        if not dryrun:
            svc.record_result("cloudsync_jobs", job["id"], rc)
        return rc
    finally:
        close()
        lock.close()


def run_scheduled(job_id, write) -> int:
    job = _job(job_id)
    if not job:
        write(f"Cloud sync job {job_id} not found\n")
        return 1
    out = []

    def tee(text):
        out.append(text)
        write(text)

    rc = run_job(job, tee)
    if job["email"] == "always" or (job["email"] == "onerror" and rc):
        notify.send("job", f"Cloud sync '{job['name']}' {'OK' if rc == 0 else f'FAILED ({rc})'}",
                    "".join(out)[-100000:], level="error" if rc else "info")
    return rc


def cron_jobs() -> list:
    return [(j["cron"], j["id"]) for j in _jobs() if j["enabled"] and j["cron"] and valid_cron(j["cron"])]


def _job_values(d, job_id=None) -> dict:
    v = {k: str(d.get(k, "") or "").strip() for k in ("name", "local_path", "remote_path", "direction", "mode",
                                                       "bwlimit", "extra", "cron", "comment")}
    v["excludes"] = "\n".join(l.strip() for l in str(d.get("excludes", "") or "").splitlines() if l.strip())
    v["email"] = str(d.get("email") or "onerror")
    v["enabled"] = 1 if svc.flag(d.get("enabled", True)) else 0
    v["catchup"] = 1 if svc.flag(d.get("catchup")) else 0
    try:
        v["remote_id"] = int(d.get("remote_id"))
    except (TypeError, ValueError):
        raise ValueError(_("choose the remote"))
    v["local_path"] = v["local_path"].rstrip("/") or "/"
    v["remote_path"] = v["remote_path"].strip("/")
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: up to 64 letters, numbers, spaces, dots, dashes and underscores"))
    if not _remote(v["remote_id"]):
        raise ValueError(_("choose the remote"))
    if v["direction"] not in DIRECTIONS or v["mode"] not in MODES or v["email"] not in EMAIL:
        raise ValueError(_("unknown direction, kind of copy or notification choice"))
    if v["local_path"] == "/" or not v["local_path"].startswith("/") or "\n" in v["local_path"] \
            or not os.path.isdir(v["local_path"]):
        raise ValueError(_("choose an existing folder on the NAS"))
    if v["direction"] == "pull" and svc.backup_dest_error(v["local_path"]):
        raise ValueError(svc.backup_dest_error(v["local_path"]))
    if not LINE_RE.fullmatch(v["remote_path"]) or ".." in v["remote_path"].split("/"):
        raise ValueError(_("the folder in the cloud is a path such as Backups/Photos"))
    if not BWLIMIT_RE.match(v["bwlimit"]):
        raise ValueError(_("speed limit: such as 5M (5 MB/s), or a timetable like 08:00,1M 23:00,off"))
    if v["cron"] and not valid_cron(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression"))
    try:
        extra = shlex.split(v["extra"])
    except ValueError:
        raise ValueError(_("extra options: unbalanced quotes"))
    if "\n" in v["extra"] or any(not a.startswith("-") or a.startswith(("--config", "--log-file")) for a in extra):
        raise ValueError(_("extra options are rclone options such as --transfers=8 (not --config or --log-file)"))
    if "\n" in v["comment"]:
        raise ValueError(_("the comment is one line"))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM cloudsync_jobs WHERE name = ? COLLATE NOCASE AND id != ?",
                        (v["name"], job_id or 0)).fetchone():
            raise ValueError(_("there is already a job named %(name)s", name=v['name']))
    return v


# --- Routes ---

@cloudsync_bp.route("/")
@login_required
def index():
    return render_template("cloudsync/index.html", types=TYPES, directions=DIRECTIONS, modes=MODES)


@cloudsync_bp.route("/api/state")
@login_required
def state():
    remotes = _remotes()
    for r in remotes:
        for k in SECRETS:
            r["has_" + k] = bool(r.pop(k))
    jobs = _jobs()
    for j in jobs:
        r = _remote(j["remote_id"])
        j["command"] = " ".join(shlex.quote(a) for a in command(j, r)) if r else ""
    log = svc.tail(LOG_FILE, 200)
    roles.hide(remotes, "custom")
    roles.hide(jobs, "extra", "command")
    return jsonify({"remotes": remotes, "jobs": jobs, "log": log})


@cloudsync_bp.route("/api/remotes", methods=["POST"])
@cloudsync_bp.route("/api/remotes/<int:remote_id>", methods=["PUT"])
@login_required
def save_remote(remote_id=None):
    if remote_id and not _remote(remote_id):
        return jsonify({"error": _("no such remote")}), 404
    try:
        v = _remote_values(request.get_json(silent=True) or {}, remote_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("cloudsync_remotes", remote_id or None, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    try:
        write_conf()
    except (OSError, ValueError) as e:
        return jsonify({"error": _("saved, but rclone's settings couldn't be written: %(reason)s", reason=e)}), 500
    return jsonify({"ok": True})


@cloudsync_bp.route("/api/remotes/<int:remote_id>", methods=["DELETE"])
@login_required
def delete_remote(remote_id):
    with get_db() as conn:
        used = [r["name"] for r in conn.execute("SELECT name FROM cloudsync_jobs WHERE remote_id = ?", (remote_id,))]
        if used:
            return jsonify({"error": _("the jobs %(jobs)s use it; delete them first", jobs=', '.join(used))}), 409
        conn.execute("DELETE FROM cloudsync_remotes WHERE id = ?", (remote_id,))
    write_conf()
    return jsonify({"ok": True})


@cloudsync_bp.route("/api/remotes/<int:remote_id>/test", methods=["POST"])
@login_required
def test_remote(remote_id):
    """List the top folder, to see that the login works."""
    r = _remote(remote_id)
    if not r:
        return jsonify({"error": _("no such remote")}), 404

    def run(task):
        write_conf()
        rc = run_command(task, ["rclone", "--config", CONF, "lsf", "--max-depth", "1", remote_path(r)], timeout=120)
        _save_tokens()
        task.write("\nThe remote works.\n" if rc == 0 else "\nThe remote doesn't work with these settings.\n")
        return rc
    return task_response(start_task(f"Test remote {r['name']}", run))


@cloudsync_bp.route("/api/jobs", methods=["POST"])
@cloudsync_bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
@login_required
def save_job(job_id=None):
    if job_id and not _job(job_id):
        return jsonify({"error": _("no such job")}), 404
    try:
        v = _job_values(request.get_json(silent=True) or {}, job_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("cloudsync_jobs", job_id or None, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    sync_cron()
    return jsonify({"ok": True})


@cloudsync_bp.route("/api/jobs/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM cloudsync_jobs WHERE id = ?", (job_id,))
    sync_cron()
    return jsonify({"ok": True})


@cloudsync_bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
@login_required
@operate
def run_now(job_id):
    """Runs the job; {"dryrun": true} only shows what it would change."""
    job = _job(job_id)
    if not job:
        return jsonify({"error": _("no such job")}), 404
    dry = svc.flag((request.get_json(silent=True) or {}).get("dryrun"))
    return task_response(start_task(f"Cloud sync{' (trial run)' if dry else ''}: {job['name']}",
                                    lambda task: run_job(job, task.write, dryrun=dry)))


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    try:
        write_conf()
    except (OSError, ValueError) as e:
        write(f"Couldn't write {CONF}: {e}\n")
        return 1
    return 0


register_apply("cloudsync", restore_apply, "backup", feature="cloudsync")

# Folders this section uses (svc.path_users), and those it writes backups to
svc.register_paths("cloudsync", "/cloudsync/", svc.paths_query("SELECT 'cloud sync ' || name, local_path FROM cloudsync_jobs"))
svc.register_backup_dests("cloudsync", "/cloudsync/", svc.paths_query(
    "SELECT 'cloud sync ' || name, local_path FROM cloudsync_jobs WHERE direction = 'pull'"))
