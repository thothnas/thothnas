#!/usr/bin/env python3
"""restic backups: repositories, backup jobs, restore tests, snapshots, and
an optional REST server for other machines to back up to.

Every restic run (manual or from cron via jobrunner) goes through _restic():
the repository and its secrets are passed in the environment, arguments as a
list, so nothing is ever interpreted by a shell. Runs are logged to LOG_FILE.
A scheduled job skips a run while its previous one is still going, and a
repository's check and retention never run at the same time.
"""

import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required, operate
from db import get_db, get_settings, set_setting, insert_row, get_row
from features import Feature, guard_blueprint, is_installed, register, update_in_task
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from scheduler import sync_cron, valid_cron
from tasks import attach, detach, start_task, task_response
from modules import notify, roles, svc

restic_bp = Blueprint("restic", __name__)

LOG_DIR = "/var/log/restic"
LOG_FILE = os.path.join(LOG_DIR, "restic.log")
LOCK_DIR = "/run/lock"
DRYRUN_TARGET = "/var/lib/thothnas/restic-dryrun"
REST_HTPASSWD = "/etc/restic/rest-server.htpasswd"
REST_SERVICE = "restic-rest-server"
REST_DROPIN = f"/etc/systemd/system/{REST_SERVICE}.service.d/thothnas.conf"
TYPES = ("local", "s3", "b2", "sftp", "rest", "rclone")
EMAIL_MODES = ("never", "always", "onerror")
KEEPS = ("last", "daily", "weekly", "monthly", "yearly")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]*$")
# A marker file name for --exclude-if-present, optionally with restic's
# ":header" (the file must start with it, like CACHEDIR.TAG's signature)
MARKER_RE = re.compile(r"^[^/:\s][^/:]*(:[^\n]+)?$")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SNAPSHOT_RE = re.compile(r"^(latest|[0-9a-f]{8,64})$")

SETTINGS_PREFIX = "restic_"
SETTINGS_DEFAULTS = {
    "cachedir": "/var/cache/restic",
    "exclude": "",            # default exclude patterns, one per line
    "excludecaches": "0",
    "exclude_if_present": "",  # marker file names, one per line
    "rest_enabled": "0",
    "rest_path": "",
    "rest_port": "8000",
    "rest_auth": "1",
    "rest_private": "0",
    "rest_appendonly": "0",
    "rest_tls": "0",
    "rest_cert": "",
    "rest_key": "",
}


def _restic_in_use() -> str:
    r = subprocess.run(["pgrep", "-x", "restic"], capture_output=True, text=True)
    return _("restic is running; wait for it to finish") if r.stdout.strip() else ""


FEATURE = register(Feature(
    id="restic", name="restic", section=N_("Backup"), icon="fa fa-boxes-stacked",
    description=N_("Deduplicated, encrypted backups to local disks, S3, B2, SFTP, REST servers and rclone remotes."),
    packages=["restic"],
    in_use=_restic_in_use,
))
guard_blueprint(restic_bp, "restic")


def _rest_in_use() -> str:
    r = subprocess.run(["systemctl", "is-active", REST_SERVICE], capture_output=True, text=True)
    return "the REST server is running; turn it off on the restic page first" if r.stdout.strip() == "active" else ""


# Installed the first time the REST server is turned on
REST_FEATURE = register(Feature(
    id="restic-rest-server", name=N_("restic REST server"), section=N_("Backup"), icon="fa fa-server",
    lives_on=N_("restic › REST server"),
    description=N_("Lets other machines back up to this one with restic over HTTP(S)."),
    # python3-bcrypt hashes the server's user passwords
    packages=["restic-rest-server", "python3-bcrypt"],
    in_use=_rest_in_use,
))


def _bool(v):
    return v in (True, 1, "1", "true", "True", "on")


def _settings() -> dict:
    s = dict(SETTINGS_DEFAULTS)
    s.update({k: v for k, v in get_settings(SETTINGS_PREFIX).items() if k in SETTINGS_DEFAULTS and v is not None})
    return s


# --- Running restic ---

def _repo_env(repo) -> dict:
    env = {**os.environ, "LC_ALL": "C", "RESTIC_PASSWORD": repo["passphrase"]}
    cache = _settings()["cachedir"]
    if cache:
        env["RESTIC_CACHE_DIR"] = cache
    loc, t = repo["location"], repo["type"]
    # A location pasted with its prefix (sftp://host:2222//path for another
    # port) is used as it is. Not for b2 and rclone, where "b2" or "rclone"
    # can be a bucket's or remote's own name.
    if t == "local" or (t in ("sftp", "rest", "s3") and loc.startswith(t + ":")):
        env["RESTIC_REPOSITORY"] = loc
    else:
        env["RESTIC_REPOSITORY"] = f"{t}:{loc}"
    if t == "s3":
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"] = repo["access_key"] or "", repo["secret_key"] or ""
    elif t == "b2":
        env["B2_ACCOUNT_ID"], env["B2_ACCOUNT_KEY"] = repo["access_key"] or "", repo["secret_key"] or ""
    env.update(json.loads(repo["env"] or "{}"))
    return env


def _repo_opts(repo) -> list:
    opts = []
    if int(repo["connections"] or 0) > 0:
        opts += ["-o", f"{repo['type']}.connections={int(repo['connections'])}"]
    for line in (repo["options"] or "").splitlines():
        if line.strip():
            opts += ["-o", line.strip()]
    return opts


class Run:
    """Output of one run: to the caller, the log file, and kept for email."""

    def __init__(self, tag, write=None):
        self.tag, self.write_cb, self.lines = tag, write, []
        os.makedirs(LOG_DIR, mode=0o750, exist_ok=True)

    def write(self, text):
        self.lines.append(text)
        if self.write_cb:
            self.write_cb(text)
        try:
            with open(svc.private_log(LOG_FILE), "a") as f:
                for line in text.splitlines():
                    f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} [{self.tag}] {line}\n")
        except OSError:
            pass

    def text(self):
        return "".join(self.lines)


def _restic(repo, args, run, keep=None):
    """Run restic with the repository's environment and options; streams output.
    keep, a list, collects the output lines too. Returns the exit code."""
    cmd = ["restic", *args[:1], *_repo_opts(repo), *args[1:]]
    run.write(f"$ {' '.join(cmd)}\n")
    try:
        proc = subprocess.Popen(cmd, env=_repo_env(repo), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, start_new_session=True)
    except OSError as e:
        run.write(f"{e}\n")
        return 127
    attach(proc)
    for line in proc.stdout:
        run.write(line)
        if keep is not None:
            keep.append(line)
    rc = proc.wait()
    detach(proc)
    return rc


def _script(script, env, run, extra_env=None):
    proc = subprocess.Popen(["/bin/sh", "-c", script], env={**env, **(extra_env or {})},
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
                            start_new_session=True)
    attach(proc)
    for line in proc.stdout:
        run.write(line)
    rc = proc.wait()
    detach(proc)
    return rc


@contextlib.contextmanager
def _lock(name, wait=False):
    """flock on /run/lock; yields False when it's taken and wait is False."""
    os.makedirs(LOCK_DIR, exist_ok=True)
    with open(os.path.join(LOCK_DIR, f"thothnas-restic-{name}.lock"), "w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True


def _mail(subject, body):
    notify.send("job", subject, body)


def _keep_args(row) -> list:
    args = []
    for k in KEEPS:
        n = int(row[f"keep_{k}"] or 0)
        if n > 0:
            args += [f"--keep-{k}", str(n)]
    return args


def _lines(text) -> list:
    return [l.strip() for l in (text or "").replace(",", "\n").splitlines() if l.strip()]


_get = get_row


def _markers(text) -> list:
    """Marker file names, one per line (not split at commas: a header may hold one)."""
    return [l.strip() for l in (text or "").splitlines() if l.strip()]


def run_backup(job, repo, run, dry_run=False) -> int:
    """A backup, then the job's retention. A dry run only lists what would be
    backed up: no scripts, no snapshot, no retention."""
    s = _settings()
    env = _repo_env(repo)
    rc = 0
    if dry_run:
        run.write("Dry run: nothing is saved, and the scripts and retention are skipped\n")
    elif (job["prescript"] or "").strip():
        run.write("Running the pre-script\n")
        rc = _script(job["prescript"], env, run)
        if rc:
            run.write(f"ERROR: the pre-script failed ({rc}); skipping the backup\n")
    if rc == 0:
        args = ["backup", "--verbose=2" if dry_run else "--verbose", "--retry-lock", "5m"]
        if dry_run:
            args.append("--dry-run")
        for t in _lines(job["tags"]):
            args += ["--tag", t]
        # Btrfs and bcachefs snapshots (Storage) would be read again, each one
        args += ["--exclude", ".snapshots"]
        for e in _lines(job["exclude"]) + _lines(s["exclude"]):
            args += ["--exclude", e]
        if _bool(s["excludecaches"]):
            args.append("--exclude-caches")
        for m in _markers(job.get("exclude_if_present")) + _markers(s["exclude_if_present"]):
            args += ["--exclude-if-present", m]
        paths = [p for p in (job["paths"] or "").splitlines() if p.strip()]
        out = []
        rc = _restic(repo, args + paths, run, keep=out)
        m = [re.match(r"^snapshot ([0-9a-f]+) saved", l) for l in out]
        snap = next((x.group(1) for x in reversed(m) if x), None)
        if rc:
            run.write(f"ERROR: the {'dry run' if dry_run else 'backup'} failed ({rc})\n")
        if dry_run:
            return rc
        if rc == 0 and snap:
            with get_db() as conn:
                conn.execute("UPDATE restic_jobs SET last_snapshot = ? WHERE id = ?", (snap, job["id"]))
    post_rc = 0
    if (job["postscript"] or "").strip():
        # Before retention, so services the pre-script stopped come back quickly
        run.write("Running the post-script\n")
        post_rc = _script(job["postscript"], env, run, {"RESTIC_JOB_EXIT": str(rc)})
        if post_rc:
            run.write(f"ERROR: the post-script failed ({post_rc})\n")
    if rc:
        return rc
    keep = _keep_args(job)
    if keep:
        # Only this job's snapshots: other jobs may share the repository
        args = ["forget", "--prune", "--retry-lock", "5m", *keep]
        for p in (job["paths"] or "").splitlines():
            if p.strip():
                args += ["--path", p.strip()]
        with _lock(f"repo-{repo['id']}", wait=True):
            if _restic(repo, args, run):
                run.write("WARNING: applying the retention policy failed\n")
    return post_rc


def run_restoretest(job, repo, run) -> int:
    include = ["--include", job["restore_include"]] if (job["restore_include"] or "").strip() else []
    if job["restore_mode"] == "verify":
        target = os.path.join(job["restore_target"], f"thothnas-restoretest-{job['id']}")
        if os.path.exists(target):
            shutil.rmtree(target)
        os.makedirs(target)
        rc = _restic(repo, ["restore", "latest", "--retry-lock", "5m", "--verify", "--target", target, *include], run)
        if _bool(job["restore_cleanup"]):
            shutil.rmtree(target, ignore_errors=True)
            run.write(f"Removed {target}\n")
    else:
        os.makedirs(DRYRUN_TARGET, exist_ok=True)
        rc = _restic(repo, ["restore", "latest", "--retry-lock", "5m", "--dry-run", "--verbose=2",
                            "--target", DRYRUN_TARGET, *include], run)
    run.write("Restore test passed\n" if rc == 0 else f"ERROR: the restore test failed ({rc})\n")
    return rc


def run_job(job_id, write=None, dry_run=False) -> int:
    """A backup job or restore test, with its lock, log and email. A dry run
    of a backup leaves the job's last run and notifications alone."""
    job = _get("restic_jobs", job_id)
    if not job:
        if write:
            write(f"restic job {job_id} not found\n")
        return 1
    repo = _get("restic_repos", job["repo_id"])
    run = Run(f"{job['kind']}-{job_id}", write)
    with _lock(f"job-{job_id}") as got:
        if not got:
            run.write("The previous run is still going; skipping this one\n")
            return 0
        dry_run = dry_run and job["kind"] == "backup"
        run.write(f"=== {job['kind']}{' (dry run)' if dry_run else ''} '{job['name']}' started ===\n")
        rc = run_backup(job, repo, run, dry_run) if job["kind"] == "backup" else run_restoretest(job, repo, run)
        run.write(f"=== {'finished' if rc == 0 else f'failed ({rc})'} ===\n")
    if dry_run:
        return rc
    with get_db() as conn:
        conn.execute("UPDATE restic_jobs SET last_run = CURRENT_TIMESTAMP, last_rc = ? WHERE id = ?", (rc, job_id))
    if job["email"] == "always" or (job["email"] == "onerror" and rc):
        _mail(f"restic {'backup' if job['kind'] == 'backup' else 'restore test'} '{job['name']}' "
              f"{'OK' if rc == 0 else 'FAILED'}", run.text())
    return rc


def run_maintenance(kind, repo_id, write=None, dry_run=False) -> int:
    """Scheduled check or retention for a repository."""
    repo = _get("restic_repos", repo_id)
    if not repo:
        if write:
            write(f"restic repository {repo_id} not found\n")
        return 1
    run = Run(f"{kind}-{repo['name']}", write)
    if kind == "check":
        args = ["check", "--retry-lock", "5m"]
        if (repo["check_read_data"] or "").strip():
            args += ["--read-data-subset", repo["check_read_data"].strip()]
        email = repo["check_email"]
    else:
        keep = _keep_args(repo)
        if not keep:
            run.write("No retention policy: set at least one keep value\n")
            return 1
        args = ["forget", "--retry-lock", "5m", *keep]
        if repo["forget_host"]:
            args += ["--host", repo["forget_host"]]
        if repo["forget_tag"]:
            args += ["--tag", repo["forget_tag"]]
        if _bool(repo["forget_prune"]):
            args.append("--prune")
        if dry_run:
            args.append("--dry-run")
        email = repo["forget_email"]
    with _lock(f"repo-{repo_id}", wait=True):
        rc = _restic(repo, args, run)
    if not dry_run and (email == "always" or (email == "onerror" and rc)):
        _mail(f"restic {'check' if kind == 'check' else 'retention'} '{repo['name']}' {'OK' if rc == 0 else 'FAILED'}",
              run.text())
    return rc


def run_scheduled(kind, row_id, write) -> int:
    if kind == "restic-job":
        return run_job(row_id, write)
    return run_maintenance("check" if kind == "restic-check" else "forget", row_id, write)


# --- Page ---

@restic_bp.route("/")
@login_required
def index():
    return render_template("restic/index.html")


def _public_repo(r) -> dict:
    d = {k: v for k, v in r.items() if k not in ("passphrase", "secret_key")}
    d["env"] = json.loads(r["env"] or "{}")
    d["has_secret_key"] = bool(r["secret_key"])
    return d


@restic_bp.route("/api/state")
@login_required
def state():
    with get_db() as conn:
        repos = [_public_repo(dict(r)) for r in conn.execute("SELECT * FROM restic_repos ORDER BY name")]
        jobs = [dict(r) for r in conn.execute("SELECT * FROM restic_jobs ORDER BY kind, name")]
        users = [{"id": r["id"], "username": r["username"]}
                 for r in conn.execute("SELECT id, username FROM restic_rest_users ORDER BY username")]
    r = subprocess.run(["systemctl", "is-active", REST_SERVICE], capture_output=True, text=True)
    roles.hide(repos, "env", "options", "access_key")
    roles.hide(jobs, "prescript", "postscript")
    return jsonify({"repos": repos, "jobs": jobs, "settings": _settings(), "rest_users": users,
                    "rest_installed": is_installed("restic-rest-server"),
                    "rest_active": r.stdout.strip() == "active"})


@restic_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    cache = str(d.get("cachedir", "")).strip()
    if cache and not cache.startswith("/"):
        return jsonify({"error": _("the cache folder must be an absolute path")}), 400
    set_setting(SETTINGS_PREFIX + "cachedir", cache)
    set_setting(SETTINGS_PREFIX + "exclude", "\n".join(_lines(str(d.get("exclude", "")).replace(",", "\n"))))
    set_setting(SETTINGS_PREFIX + "excludecaches", "1" if _bool(d.get("excludecaches")) else "0")
    markers = _markers(str(d.get("exclude_if_present", "")))
    bad = [m for m in markers if not MARKER_RE.match(m)]
    if bad:
        return jsonify({"error": _("not a file name: %(name)s", name=bad[0])}), 400
    set_setting(SETTINGS_PREFIX + "exclude_if_present", "\n".join(markers))
    return jsonify({"ok": True})


# --- Repositories ---

def _repo_values(d, existing=None) -> dict:
    v = {
        "name": str(d.get("name", "")).strip(),
        "type": d.get("type", "local"),
        "location": str(d.get("location", "")).strip(),
        "access_key": str(d.get("access_key", "")).strip(),
        "connections": int(d.get("connections") or 0),
        "options": "\n".join(l.strip() for l in str(d.get("options", "")).splitlines() if l.strip()),
        "check_enabled": 1 if _bool(d.get("check_enabled")) else 0,
        "check_cron": str(d.get("check_cron", "")).strip(),
        "check_read_data": str(d.get("check_read_data", "")).strip(),
        "check_email": d.get("check_email", "onerror"),
        "forget_enabled": 1 if _bool(d.get("forget_enabled")) else 0,
        "forget_cron": str(d.get("forget_cron", "")).strip(),
        "forget_host": str(d.get("forget_host", "")).strip(),
        "forget_tag": str(d.get("forget_tag", "")).strip(),
        "forget_prune": 1 if _bool(d.get("forget_prune", True)) else 0,
        "forget_email": d.get("forget_email", "onerror"),
    }
    for k in KEEPS:
        v[f"keep_{k}"] = max(0, int(d.get(f"keep_{k}") or 0))
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: letters, numbers, spaces, dot, dash and underscore"))
    if v["type"] not in TYPES:
        raise ValueError(_("unknown repository type"))
    if not v["location"] or "\n" in v["location"]:
        raise ValueError(_("enter where the repository is"))
    if v["type"] == "local" and not v["location"].startswith("/"):
        raise ValueError(_("a local repository needs an absolute folder path"))
    if v["type"] == "local" and svc.backup_dest_error(v["location"]):
        raise ValueError(svc.backup_dest_error(v["location"]))
    if v["check_email"] not in EMAIL_MODES or v["forget_email"] not in EMAIL_MODES:
        raise ValueError(_("unknown email setting"))
    for on, cron, what in ((v["check_enabled"], v["check_cron"], N_("the check schedule is not a valid cron expression")),
                           (v["forget_enabled"], v["forget_cron"], N_("the retention schedule is not a valid cron expression"))):
        if on and not valid_cron(cron):
            raise ValueError(_(what))
    if v["forget_enabled"] and not any(v[f"keep_{k}"] for k in KEEPS):
        raise ValueError(_("scheduled retention needs at least one keep value"))
    if v["connections"] and any(o.startswith(f"{v['type']}.connections=") for o in v["options"].splitlines()):
        raise ValueError(_("%(type)s.connections is set twice: use the Connections field or the options", type=v['type']))
    env = d.get("env") or {}
    if not isinstance(env, dict) or any(not ENV_NAME_RE.fullmatch(str(k)) or "\n" in str(val) for k, val in env.items()):
        raise ValueError(_("environment variable names are letters, digits and _, values one line"))
    v["env"] = json.dumps({str(k): str(val) for k, val in env.items()})
    # Secrets: empty keeps the stored one
    for k in ("passphrase", "secret_key"):
        val = d.get(k) or ""
        v[k] = val if val or not existing else existing[k]
    if not v["passphrase"]:
        raise ValueError(_("enter the repository password"))
    return v


def _test_repo(repo):
    out = []
    rc = _restic(repo, ["cat", "config"], Run(f"test-{repo['name']}"), keep=out)
    return rc, "".join(out)


@restic_bp.route("/api/repos", methods=["POST"])
@login_required
def create_repo():
    d = request.get_json(silent=True) or {}
    try:
        v = _repo_values(d)
    except (TypeError, ValueError) as e:
        return jsonify({"error": str(e) if isinstance(e, ValueError) else "numbers expected"}), 400
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM restic_repos WHERE name = ?", (v["name"],)).fetchone():
            return jsonify({"error": _("that name is already used")}), 400
    init = not _bool(d.get("existing"))
    repo = {**v, "id": 0}

    def job(task):
        run = Run(f"init-{v['name']}", task.write)
        if v["type"] == "local":
            os.makedirs(v["location"], exist_ok=True)
        if init:
            rc = _restic(repo, ["init"], run)
        else:
            rc, _x = _test_repo(repo)
            run.write("Opened the existing repository\n" if rc == 0 else "Could not open the repository\n")
        if rc:
            return rc
        try:
            with get_db() as conn:
                cols = list(v)
                conn.execute(f"INSERT INTO restic_repos ({', '.join(cols)}) VALUES ({', '.join('?' for _x in cols)})",
                             [v[c] for c in cols])
        except Exception as e:
            run.write(f"{e}\n")
            return 1
        sync_cron()
        return 0
    return task_response(start_task(f"{'Create' if init else 'Add'} repository {v['name']}", job))


@restic_bp.route("/api/repos/<int:repo_id>", methods=["PUT"])
@login_required
def update_repo(repo_id):
    existing = _get("restic_repos", repo_id)
    if not existing:
        return jsonify({"error": _("no such repository")}), 404
    try:
        v = _repo_values(request.get_json(silent=True) or {}, existing)
        with get_db() as conn:
            conn.execute(f"UPDATE restic_repos SET {', '.join(c + ' = ?' for c in v)} WHERE id = ?",
                         [*v.values(), repo_id])
    except (TypeError, ValueError) as e:
        return jsonify({"error": str(e) if isinstance(e, ValueError) else "numbers expected"}), 400
    except Exception as e:
        if "UNIQUE" in str(e):
            return jsonify({"error": _("that name is already used")}), 400
        raise
    sync_cron()
    return jsonify({"ok": True})


@restic_bp.route("/api/repos/<int:repo_id>", methods=["DELETE"])
@login_required
def delete_repo(repo_id):
    repo = _get("restic_repos", repo_id)
    if not repo:
        return jsonify({"error": _("no such repository")}), 404
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM restic_jobs WHERE repo_id = ?", (repo_id,)).fetchone():
            return jsonify({"error": _("delete its backup jobs and restore tests first")}), 409
        conn.execute("DELETE FROM restic_repos WHERE id = ?", (repo_id,))
    if _bool(request.args.get("data")) and repo["type"] == "local" and os.path.isfile(os.path.join(repo["location"], "config")):
        for item in ("config", "data", "index", "keys", "locks", "snapshots"):
            path = os.path.join(repo["location"], item)
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif os.path.exists(path):
                os.remove(path)
    sync_cron()
    return jsonify({"ok": True})


def _repo_task(repo_id, title, args_list):
    repo = _get("restic_repos", repo_id)
    if not repo:
        return jsonify({"error": _("no such repository")}), 404

    def job(task):
        run = Run(f"{title.split()[0].lower()}-{repo['name']}", task.write)
        for args in args_list:
            rc = _restic(repo, args, run)
            if rc:
                return rc
        return 0
    return task_response(start_task(f"{title}: {repo['name']}", job))


@restic_bp.route("/api/repos/<int:repo_id>/<action>", methods=["POST"])
@login_required
def repo_action(repo_id, action):
    d = request.get_json(silent=True) or {}
    if action == "test":
        repo = _get("restic_repos", repo_id)
        if not repo:
            return jsonify({"error": _("no such repository")}), 404
        rc, out = _test_repo(repo)
        return jsonify({"ok": rc == 0, "message": _("The repository opens fine") if rc == 0 else out.strip()[-500:]})
    if action == "check":
        args = ["check", "--retry-lock", "5m"]
        if str(d.get("read_data", "")).strip():
            args += ["--read-data-subset", str(d["read_data"]).strip()]
        return _repo_task(repo_id, "Check", [args])
    if action == "prune":
        return _repo_task(repo_id, "Prune", [["prune", "--retry-lock", "5m"]])
    if action == "unlock":
        return _repo_task(repo_id, "Unlock", [["unlock"]])
    if action == "stats":
        return _repo_task(repo_id, "Stats", [["stats", "--retry-lock", "5m", "--mode", "raw-data"],
                                              ["stats", "--retry-lock", "5m", "--mode", "restore-size"]])
    if action == "forget-policy":
        repo = _get("restic_repos", repo_id)
        if not repo:
            return jsonify({"error": _("no such repository")}), 404
        if not _keep_args(repo):
            return jsonify({"error": _("set at least one keep value on the repository first")}), 400
        dry = _bool(d.get("dry_run"))
        return task_response(start_task(f"Retention{' (dry run)' if dry else ''}: {repo['name']}",
                                        lambda task: run_maintenance("forget", repo_id, task.write, dry_run=dry)))
    return jsonify({"error": _("unknown action")}), 400


# --- Snapshots ---

@restic_bp.route("/api/repos/<int:repo_id>/snapshots")
@login_required
def snapshots(repo_id):
    repo = _get("restic_repos", repo_id)
    if not repo:
        return jsonify({"error": _("no such repository")}), 404
    try:
        r = subprocess.run(["restic", "snapshots", "--json", "--retry-lock", "1m", *_repo_opts(repo)],
                           env=_repo_env(repo), capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return jsonify({"error": _("listing the snapshots timed out")}), 504
    if r.returncode:
        return jsonify({"error": (r.stderr or r.stdout).strip()[-800:]}), 500
    try:
        snaps = json.loads(r.stdout[r.stdout.find("["):] or "[]")
    except ValueError:
        snaps = []
    out = [{"id": s.get("id"), "short_id": (s.get("id") or "")[:8], "time": s.get("time"),
            "hostname": s.get("hostname"), "paths": s.get("paths") or [], "tags": s.get("tags") or [],
            "summary": s.get("summary")} for s in snaps]
    return jsonify(sorted(out, key=lambda s: s["time"] or "", reverse=True))


def _snapshot_ids(d) -> list:
    ids = d.get("ids") if isinstance(d.get("ids"), list) else [d.get("id", "")]
    ids = [str(i).strip() for i in ids if str(i).strip()]
    if not ids or not all(SNAPSHOT_RE.match(i) for i in ids):
        raise ValueError(_("bad snapshot ID"))
    return ids


@restic_bp.route("/api/repos/<int:repo_id>/snapshots/<action>", methods=["POST"])
@login_required
def snapshot_action(repo_id, action):
    d = request.get_json(silent=True) or {}
    try:
        ids = _snapshot_ids(d)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if action == "inspect":
        return _repo_task(repo_id, "Snapshot", [["cat", "snapshot", "--retry-lock", "5m", ids[0]],
                                                ["stats", "--retry-lock", "5m", "--mode", "restore-size", ids[0]]])
    if action == "files":
        return _repo_task(repo_id, "Files", [["ls", "--long", "--retry-lock", "5m", ids[0]]])
    if action == "diff":
        if len(ids) != 2 or "latest" in ids:
            return jsonify({"error": _("select two snapshots to compare")}), 400
        if ids[0] == ids[1]:
            return jsonify({"error": _("select two different snapshots to compare")}), 400
        repo = _get("restic_repos", repo_id)
        if not repo:
            return jsonify({"error": _("no such repository")}), 404
        return task_response(start_task(f"Compare: {repo['name']}", lambda task: _diff(repo, ids, task.write)))
    if action == "forget":
        return _repo_task(repo_id, "Forget", [["forget", "--retry-lock", "5m",
                                               *(["--prune"] if _bool(d.get("prune")) else []), *ids]])
    if action == "restore":
        dry = _bool(d.get("dry_run"))
        target = str(d.get("target", "")).strip()
        if not dry and (not target.startswith("/") or target == "/"):
            return jsonify({"error": _("choose the folder to restore into")}), 400
        if dry:
            os.makedirs(DRYRUN_TARGET, exist_ok=True)
        args = ["restore", "--retry-lock", "5m", ids[0], "--target", DRYRUN_TARGET if dry else target]
        if dry:
            args += ["--dry-run", "--verbose=2"]
        include = str(d.get("include", "")).strip()
        if include:
            args += ["--include", include]
        return _repo_task(repo_id, "Restore", [args])
    return jsonify({"error": _("unknown action")}), 400


def _when(t):
    """A snapshot's time from restic's JSON (nanoseconds, any UTC offset), or None."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", t or "")
    if not m:
        return None
    frac = (m.group(2) or ".0")[:7]
    return datetime.fromisoformat(m.group(1) + frac + m.group(3).replace("Z", "+00:00"))


def _diff(repo, ids, write) -> int:
    """restic diff, oldest first whatever order the two were picked in, so
    "+" is what the newer snapshot added."""
    run = Run(f"diff-{repo['name']}", write)
    times = {}
    try:
        r = subprocess.run(["restic", "snapshots", "--json", "--retry-lock", "5m", *_repo_opts(repo), *ids],
                           env=_repo_env(repo), capture_output=True, text=True, timeout=300)
        times = {s.get("id", ""): _when(s.get("time")) for s in json.loads(r.stdout[r.stdout.find("["):] or "[]")}
    except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError):
        pass
    t0, t1 = (next((t for full, t in times.items() if full.startswith(i)), None) for i in ids)
    if t0 and t1 and t0 > t1:
        ids = [ids[1], ids[0]]
    run.write("+ added, - removed, M changed, T type changed, U metadata changed\n")
    return _restic(repo, ["diff", "--retry-lock", "5m", *ids], run)


# --- Jobs (backups and restore tests) ---

def _job_values(d) -> dict:
    v = {
        "repo_id": int(d.get("repo_id") or 0),
        "kind": d.get("kind", "backup"),
        "name": str(d.get("name", "")).strip(),
        "paths": "\n".join(p.strip() for p in str(d.get("paths", "")).splitlines() if p.strip()),
        "tags": ",".join(_lines(d.get("tags", ""))),
        "exclude": "\n".join(p.strip() for p in str(d.get("exclude", "")).splitlines() if p.strip()),
        "exclude_if_present": "\n".join(_markers(str(d.get("exclude_if_present", "")))),
        "cron": str(d.get("cron", "")).strip(),
        "enabled": 1 if _bool(d.get("enabled", True)) else 0,
        "catchup": 1 if _bool(d.get("catchup")) else 0,
        "email": d.get("email", "never"),
        "prescript": str(d.get("prescript", "")),
        "postscript": str(d.get("postscript", "")),
        "restore_mode": d.get("restore_mode", "dryrun"),
        "restore_target": str(d.get("restore_target", "")).strip(),
        "restore_include": str(d.get("restore_include", "")).strip(),
        "restore_cleanup": 1 if _bool(d.get("restore_cleanup", True)) else 0,
    }
    for k in KEEPS:
        v[f"keep_{k}"] = max(0, int(d.get(f"keep_{k}") or 0))
    if not v["name"] or "\n" in v["name"]:
        raise ValueError(_("enter a name"))
    if v["kind"] not in ("backup", "restoretest"):
        raise ValueError(_("unknown job kind"))
    if not _get("restic_repos", v["repo_id"]):
        raise ValueError(_("choose a repository"))
    if v["kind"] == "backup":
        bad = [p for p in v["paths"].splitlines() if not p.startswith("/")]
        if not v["paths"] or bad:
            raise ValueError(_("add the folders to back up, as absolute paths"))
        bad = [m for m in v["exclude_if_present"].splitlines() if not MARKER_RE.match(m)]
        if bad:
            raise ValueError(_("not a file name: %(name)s", name=bad[0]))
    elif v["restore_mode"] not in ("dryrun", "verify"):
        raise ValueError(_("unknown restore test mode"))
    elif v["restore_mode"] == "verify" and not v["restore_target"].startswith("/"):
        raise ValueError(_("a verified restore needs a folder to restore into"))
    if v["email"] not in EMAIL_MODES:
        raise ValueError(_("unknown email setting"))
    if v["enabled"] and v["cron"] and not valid_cron(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression"))
    return v


def _save_job(job_id=None):
    try:
        v = _job_values(request.get_json(silent=True) or {})
        with get_db() as conn:
            if job_id is None:
                insert_row(conn, "restic_jobs", v)
            elif not conn.execute(f"UPDATE restic_jobs SET {', '.join(c + ' = ?' for c in v)} WHERE id = ?",
                                  [*v.values(), job_id]).rowcount:
                return jsonify({"error": _("no such job")}), 404
    except (TypeError, ValueError) as e:
        return jsonify({"error": str(e) if isinstance(e, ValueError) else "numbers expected"}), 400
    sync_cron()
    return jsonify({"ok": True})


@restic_bp.route("/api/jobs", methods=["POST"])
@login_required
def create_job():
    return _save_job()


@restic_bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
@login_required
def update_job(job_id):
    return _save_job(job_id)


@restic_bp.route("/api/jobs/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM restic_jobs WHERE id = ?", (job_id,))
    sync_cron()
    return jsonify({"ok": True})


@restic_bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
@login_required
@operate
def run_job_now(job_id):
    job = _get("restic_jobs", job_id)
    if not job:
        return jsonify({"error": _("no such job")}), 404
    dry = job["kind"] == "backup" and _bool((request.get_json(silent=True) or {}).get("dry_run"))
    what = ("backup (dry run)" if dry else "backup") if job["kind"] == "backup" else "restore test"
    return task_response(start_task(f"restic {what}: {job['name']}",
                                    lambda task: run_job(job_id, task.write, dry_run=dry)))


# --- Log ---

@restic_bp.route("/api/log")
@login_required
def log():
    return jsonify({"log": svc.tail(LOG_FILE, 500)})


# --- REST server ---

_sd_quote = svc.sd_quote


def _rest_apply(task) -> int:
    s = _settings()
    with get_db() as conn:
        users = [dict(r) for r in conn.execute("SELECT username, hash FROM restic_rest_users ORDER BY username")]
    if not _bool(s["rest_enabled"]):
        subprocess.run(["systemctl", "disable", "--now", REST_SERVICE], capture_output=True)
        task.write("REST server stopped.\n")
        return 0
    os.makedirs(os.path.dirname(REST_HTPASSWD), exist_ok=True)
    fd = os.open(REST_HTPASSWD + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("".join(f"{u['username']}:{u['hash']}\n" for u in users))
    os.replace(REST_HTPASSWD + ".tmp", REST_HTPASSWD)
    cmd = ["/usr/bin/restic-rest-server", "--path", _sd_quote(s["rest_path"]), "--listen", f'":{int(s["rest_port"])}"']
    cmd += ["--htpasswd-file", _sd_quote(REST_HTPASSWD)] if _bool(s["rest_auth"]) else ["--no-auth"]
    if _bool(s["rest_private"]):
        cmd.append("--private-repos")
    if _bool(s["rest_appendonly"]):
        cmd.append("--append-only")
    if _bool(s["rest_tls"]):
        cmd += ["--tls", "--tls-cert", _sd_quote(s["rest_cert"]), "--tls-key", _sd_quote(s["rest_key"])]
    os.makedirs(os.path.dirname(REST_DROPIN), exist_ok=True)
    with open(REST_DROPIN, "w") as f:
        f.write(f"""# Written by ThothNAS
[Service]
User=root
Group=root
PrivateUsers=false
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN
ProtectSystem=strict
ReadWritePaths={svc.sd_quote(s['rest_path'], exec_line=False)}
EnvironmentFile=
ExecCondition=
ExecStart=
ExecStart={' '.join(cmd)}
""")
    os.makedirs(s["rest_path"], exist_ok=True)
    subprocess.run(["systemctl", "daemon-reload"])
    subprocess.run(["systemctl", "enable", REST_SERVICE], capture_output=True)
    r = subprocess.run(["systemctl", "restart", REST_SERVICE], capture_output=True, text=True)
    if r.returncode:
        task.write(r.stderr)
        j = subprocess.run(["journalctl", "--no-pager", "-n", "20", "-u", REST_SERVICE], capture_output=True, text=True)
        task.write(j.stdout)
        return r.returncode
    task.write(f"REST server listening on port {s['rest_port']}, serving {s['rest_path']}\n")
    return 0


@restic_bp.route("/api/rest", methods=["PUT"])
@login_required
def put_rest():
    d = request.get_json(silent=True) or {}
    enabled = _bool(d.get("enabled"))
    path = str(d.get("path", "")).strip()
    try:
        port = int(d.get("port") or 8000)
    except (TypeError, ValueError):
        return jsonify({"error": _("the port must be a number")}), 400
    if enabled and (not path.startswith("/") or path == "/"):
        return jsonify({"error": _("choose the folder to serve")}), 400
    # They go into a systemd unit, where a line break would start a line of its own
    if any(re.search(r"[\x00-\x1f\x7f]", v) for v in (path, str(d.get("cert", "")).strip(),
                                                          str(d.get("key", "")).strip())):
        return jsonify({"error": _("folder and file names can't hold line breaks or control characters")}), 400
    if not 1 <= port <= 65535:
        return jsonify({"error": _("the port must be 1 to 65535")}), 400
    tls = _bool(d.get("tls"))
    cert, key = str(d.get("cert", "")).strip(), str(d.get("key", "")).strip()
    if enabled and tls and not (os.path.isfile(cert) and os.path.isfile(key)):
        return jsonify({"error": _("TLS needs an existing certificate and key file")}), 400
    for k, v in (("enabled", enabled), ("auth", _bool(d.get("auth", True))), ("private", _bool(d.get("private"))),
                 ("appendonly", _bool(d.get("appendonly"))), ("tls", tls)):
        set_setting(SETTINGS_PREFIX + "rest_" + k, "1" if v else "0")
    for k, v in (("path", path), ("port", port), ("cert", cert), ("key", key)):
        set_setting(SETTINGS_PREFIX + "rest_" + k, v)

    def job(task):
        if enabled and not is_installed("restic-rest-server"):
            rc = update_in_task(REST_FEATURE, task, "Installing the restic REST server first")
            if rc:
                return rc
        if not is_installed("restic-rest-server"):
            return 0
        return _rest_apply(task)
    return task_response(start_task("restic REST server", job))


@restic_bp.route("/api/rest/users", methods=["POST"])
@login_required
def add_rest_user():
    d = request.get_json(silent=True) or {}
    username, password = str(d.get("username", "")).strip(), str(d.get("password", ""))
    if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", username):
        return jsonify({"error": _("username: letters, numbers, dot, dash and underscore")}), 400
    if len(password) < 8:
        return jsonify({"error": _("use a password of at least 8 characters")}), 400
    if not is_installed("restic-rest-server"):
        return jsonify({"error": _("turn the REST server on first, which installs it")}), 409
    import bcrypt
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    with get_db() as conn:
        conn.execute("INSERT INTO restic_rest_users (username, hash) VALUES (?, ?) "
                     "ON CONFLICT(username) DO UPDATE SET hash = excluded.hash", (username, hashed))
    return task_response(start_task("restic REST server users", _rest_apply))


@restic_bp.route("/api/rest/users/<int:user_id>", methods=["DELETE"])
@login_required
def delete_rest_user(user_id):
    with get_db() as conn:
        conn.execute("DELETE FROM restic_rest_users WHERE id = ?", (user_id,))
    if is_installed("restic-rest-server"):
        return task_response(start_task("restic REST server users", _rest_apply))
    return jsonify({"ok": True})

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return _rest_apply(WriteTask(write))


register_apply("restic", restore_apply, "services", feature='restic-rest-server')

# Folders this section uses (svc.path_users)
svc.register_paths("restic", "/restic/", svc.paths_query("SELECT 'repository ' || name, location FROM restic_repos WHERE type = 'local'"))
svc.register_backup_dests("restic", "/restic/", svc.paths_query("SELECT 'repository ' || name, location FROM restic_repos WHERE type = 'local'"))
svc.register_paths("restic", "/restic/", svc.paths_query("SELECT 'backup ' || name, paths FROM restic_jobs", split="\n"))
svc.register_paths("restic", "/restic/", svc.paths_setting(_settings, {"cachedir": "cache folder"}, SETTINGS_PREFIX))
