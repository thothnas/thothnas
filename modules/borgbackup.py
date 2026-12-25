#!/usr/bin/env python3
"""BorgBackup: repositories, backup jobs, the archives inside a repository
(extract, export, mount), scheduled compacting, and serving repositories to
other machines over SSH (borg serve).

Every borg run goes through _borg(): the repository, its passphrase and its
environment variables go in the environment and the arguments in a list, so no
shell sees them. Runs that change a repository hold its lock (one per
location), so jobs sharing a repository wait for each other instead of
failing on borg's own lock. Each job logs to LOG_DIR/<job name>.log.
"""

import contextlib
import fcntl
import hashlib
import io
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request, send_file

from auth import admin_required, login_required, operate
from db import get_db, insert_row, get_row
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from modules import notify, roles, svc
from modules.asuser import creds_for, user_cmd
from modules.scripts import notify_mode
from restore import register_apply
from scheduler import sync_cron, valid_cron
from tasks import attach, current_task, detach, start_task, task_response

borgbackup_bp = Blueprint("borgbackup", __name__)

LOG_DIR = "/var/log/borgbackup"
LOCK_DIR = "/run/lock"
RUN_DIR = "/run/thothnas/borg"
# How long a run waits for another one on the same repository
LOCK_WAIT = 3600
ENCRYPTIONS = ("none", "repokey", "repokey-blake2", "keyfile", "keyfile-blake2",
               "authenticated", "authenticated-blake2")
COMPRESSIONS = ("lz4", "zstd", "zlib", "lzma", "none")
KEEPS = ("hourly", "daily", "weekly", "monthly", "yearly")
CHECKS = {"all": [], "repository": ["--repository-only"], "archives": ["--archives-only"],
          "verify": ["--verify-data"]}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
QUOTA_RE = re.compile(r"^\d+(\.\d+)?[KMGTPE]?$")
# Archive names come from borg list; borg forbids / in them
ARCHIVE_RE = re.compile(r"^[^/\n\x00]{1,255}$")
# Characters that would need quoting in the borg serve forced command
SERVE_PATH_RE = re.compile(r"^/[A-Za-z0-9 ._+@:/-]*$")
# How deep in a client's folder its repositories are looked for
SERVE_DEPTH = 3
PUBKEY_RE = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|"
                       r"sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]+( [^\n]*)?$")
SERVE_START = "# >>> ThothNAS borg serve >>>"
SERVE_END = "# <<< ThothNAS borg serve <<<"


def _borg_in_use() -> str:
    try:
        r = subprocess.run(["pgrep", "-x", "borg"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return _("a backup is running or a repository is mounted; wait for it or unmount it") if r.stdout.strip() else ""


FEATURE = register(Feature(
    id="borgbackup", name="BorgBackup", section=N_("Backup"), icon="fa fa-box-archive",
    description=N_("Deduplicating, encrypted backups to local or remote borg repositories, "
                   "and a borg server for other machines."),
    # fuse3 and pyfuse3 let a repository be mounted as folders
    packages=["borgbackup", "fuse3", "python3-pyfuse3"],
    in_use=_borg_in_use,
))
guard_blueprint(borgbackup_bp, "borgbackup")


def _bool(v):
    return v in (True, 1, "1", "true", "True", "on")


def _int(v, default=0, lo=0, hi=None):
    try:
        n = int(v if v not in (None, "") else default)
    except (TypeError, ValueError):
        raise ValueError(_("numbers expected"))
    if n < lo or (hi is not None and n > hi):
        raise ValueError(_("numbers from %(lo)s to %(hi)s expected", lo=lo, hi=hi) if hi is not None
                         else _("numbers from %(lo)s up expected", lo=lo))
    return n


def _lines(text) -> list:
    return [l.strip() for l in str(text or "").replace(",", "\n").splitlines() if l.strip()]


_get = get_row


def _err(msg, status=400):
    return jsonify({"error": msg}), status


# --- Running borg ---

def _remote(repo) -> bool:
    return bool((repo.get("remote_host") or "").strip())


def _location(repo) -> str:
    if not _remote(repo):
        return repo["path"]
    user = (repo.get("remote_user") or "").strip()
    return f"{user + '@' if user else ''}{repo['remote_host'].strip()}:{repo['path']}"


def _user_env(repo_id) -> dict:
    with get_db() as conn:
        rows = conn.execute("SELECT name, value FROM borg_env_vars WHERE repo_id = ? ORDER BY id", (repo_id,)).fetchall()
    return {r["name"]: r["value"] or "" for r in rows}


def _same_dir(a, b) -> bool:
    try:
        return os.path.samestat(os.stat(a), os.stat(b))
    except OSError:
        return False


def _relocating(repo) -> bool:
    """Whether borg is still to accept the repository's new place after a
    mount move. borg 1.4.6 and later neither ask nor remember the new place
    while the old path still leads to the same folder (as during the move,
    with both mounted, or through a symlink left at the old place), so it's
    accepted at the first run after the old path stops leading there."""
    old = repo.get("moved_from")
    return bool(old) and not _remote(repo) and not _same_dir(old, repo["path"])


def _relocated(repo):
    with get_db() as conn:
        conn.execute("UPDATE borg_repos SET moved_from = NULL WHERE id = ?", (repo["id"],))


def _env(repo, relocated=False, user_env=None) -> dict:
    # The repository's own variables first, so they can't replace the repository or passphrase
    env = {**os.environ, "LC_ALL": "C.UTF-8", **(_user_env(repo["id"]) if user_env is None else user_env)}
    env.update({
        "BORG_REPO": _location(repo),
        "BORG_PASSPHRASE": repo.get("passphrase") or "",
        "BORG_EXIT_CODES": "modern",
        # Without a terminal these would wait for a yes that never comes
        "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "yes",
        "BORG_RELOCATED_REPO_ACCESS_IS_OK": "yes" if relocated else "no",
        "BORG_CHECK_I_KNOW_WHAT_I_AM_DOING": "NO",
        "BORG_DELETE_I_KNOW_WHAT_I_AM_DOING": "NO",
    })
    if (repo.get("rsh") or "").strip():
        env["BORG_RSH"] = repo["rsh"].strip()
    return env


def _rc_class(rc) -> str:
    """borg's modern exit codes: 0 ok, 1 and 100-127 warnings, the rest errors."""
    if rc == 0:
        return "ok"
    if rc == 1 or 100 <= rc <= 127:
        return "warning"
    return "error"


class Run:
    """Output of one run: to the caller, a log file, and kept for the notification."""

    KEEP = 256 * 1024
    # A log past LOG_MAX is cut to its last LOG_KEEP bytes
    LOG_MAX, LOG_KEEP = 8 * 1024 * 1024, 2 * 1024 * 1024

    def __init__(self, log, write=None):
        self.log = os.path.join(LOG_DIR, f"{log}.log")
        self.write_cb, self.text_ = write, ""
        os.makedirs(LOG_DIR, mode=0o750, exist_ok=True)
        try:
            if os.path.getsize(self.log) > self.LOG_MAX:
                with open(self.log, "rb") as f:
                    f.seek(-self.LOG_KEEP, os.SEEK_END)
                    tail = f.read()
                with open(self.log, "wb") as f:
                    f.write(tail[tail.find(b"\n") + 1:])
        except OSError:
            pass

    def write(self, text):
        self.text_ = (self.text_ + text)[-self.KEEP:]
        if self.write_cb:
            self.write_cb(text)
        try:
            with open(self.log, "a") as f:
                for line in text.splitlines():
                    f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {line}\n")
        except OSError:
            pass

    def text(self):
        return self.text_


def _borg(repo, args, run, keep=None, cwd=None, relocated=False, extra_env=None) -> int:
    """Run borg for a repository, streaming its output."""
    cmd = ["borg", *args]
    run.write(f"$ {shlex.join(cmd)}\n")
    moving = not relocated and _relocating(repo)
    rc = _stream(cmd, {**_env(repo, relocated or moving), **(extra_env or {})}, run, keep, cwd)
    if moving and rc == 0:
        _relocated(repo)
    return rc


def _stream(cmd, env, run, keep=None, cwd=None) -> int:
    """Run cmd, passing its output to run. --progress lines (ended by a
    carriage return) are passed on at most every few seconds."""
    try:
        proc = subprocess.Popen(cmd, env=env, cwd=cwd,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    except OSError as e:
        run.write(f"{e}\n")
        return 127
    attach(proc)
    buf, last = b"", 0.0
    while True:
        chunk = proc.stdout.read1(65536)
        if not chunk:
            break
        buf += chunk
        while True:
            m = re.search(rb"[\r\n]", buf)
            if not m:
                break
            line, end, buf = buf[:m.start()], buf[m.start():m.end()], buf[m.end():]
            text = line.decode(errors="replace").rstrip()
            if end == b"\r":
                if text and time.monotonic() - last >= 3:
                    last = time.monotonic()
                    run.write(text + "\n")
                continue
            run.write(text + "\n")
            if keep is not None:
                keep.append(text)
    if buf.strip():
        run.write(buf.decode(errors="replace").rstrip() + "\n")
    rc = proc.wait()
    detach(proc)
    return rc


def _capture(repo, args, timeout=300, relocated=False):
    """(rc, output) of a short borg run."""
    moving = not relocated and _relocating(repo)
    try:
        r = subprocess.run(["borg", *args], env=_env(repo, relocated or moving), capture_output=True, text=True,
                           errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "borg did not answer in time"
    except OSError as e:
        return 127, str(e)
    if moving and r.returncode == 0:
        _relocated(repo)
    return r.returncode, r.stdout if r.returncode == 0 else (r.stderr or r.stdout)


def _script(script, repo, run, extra_env=None) -> int:
    proc = subprocess.Popen(["/bin/sh", "-c", script], env={**_env(repo), **(extra_env or {})},
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                            bufsize=1, start_new_session=True)
    attach(proc)
    for line in proc.stdout:
        run.write(line)
    rc = proc.wait()
    detach(proc)
    return rc


@contextlib.contextmanager
def _lock(name, run=None, wait=LOCK_WAIT):
    """flock on /run/lock; yields False when it's still taken after wait seconds."""
    os.makedirs(LOCK_DIR, exist_ok=True)
    with open(os.path.join(LOCK_DIR, f"thothnas-borg-{name}.lock"), "w") as f:
        deadline, told = time.monotonic() + wait, False
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                task = current_task()
                if time.monotonic() >= deadline or (task and task.cancelled):
                    yield False
                    return
                if run and not told:
                    run.write("Waiting for another borg run on this repository to finish\n")
                    told = True
                time.sleep(5)
        yield True


def _repo_lock(repo, run):
    # BORG_LOCK_WAIT among the repository's variables changes how long
    try:
        wait = _int(_user_env(repo["id"]).get("BORG_LOCK_WAIT"), LOCK_WAIT)
    except ValueError:
        wait = LOCK_WAIT
    return _lock("repo-" + hashlib.sha256(_location(repo).encode()).hexdigest()[:16], run, wait)


def _glob(name) -> str:
    """This job's archives only: <name>-<date>..., so 'home' leaves 'home-old-...' alone."""
    return name + "-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*"


def _compression(job) -> str:
    kind = job.get("compression") or "lz4"
    if kind == "none":
        return "none"
    level = int(job.get("compression_level") or 0)
    return f"auto,{kind}" + (f",{level}" if level and kind != "lz4" else "")


# --- Backup jobs and compacting (the Run button, and cron through jobrunner) ---

def _load_job(job_id):
    job = _get("borg_archives", job_id)
    repo = _get("borg_repos", job["repo_id"]) if job else None
    return job, repo


def _notify(mode, subject, run, cls):
    mode = notify_mode(mode)
    if mode == "always" or (mode == "onerror" and cls == "error"):
        notify.send("job", subject, run.text(), level={"ok": "info", "warning": "warning"}.get(cls, "error"))


def _backup(job, repo, run, dry_run, progress) -> list:
    """[(phase, rc)] of the pre-script, create, post-script, prune and compact."""
    phases = []
    if (job.get("pre_script") or "").strip():
        run.write("Running the pre-script\n")
        rc = _script(job["pre_script"], repo, run)
        if rc:
            run.write(f"ERROR: the pre-script failed ({rc}); skipping the backup\n")
            return [("pre-script", 2)]
    basedir = (job.get("basedir") or "").strip() or None
    if basedir and not os.path.isdir(basedir):
        run.write(f"ERROR: the base folder {basedir} doesn't exist\n")
        return [("backup", 2)]
    args = ["create", "--verbose", "--show-rc", "--exclude-caches", "--compression", _compression(job)]
    if dry_run:
        args += ["--dry-run", "--list"]
    else:
        args += ["--stats", "--filter", "AME"]
        if job.get("list_files"):
            args.append("--list")
    if progress and not dry_run:
        args.append("--progress")
    if job.get("onefs"):
        args.append("--one-file-system")
    if _remote(repo) and int(job.get("ratelimit") or 0) > 0:
        args += ["--upload-ratelimit", str(int(job["ratelimit"]))]
    # Btrfs and bcachefs snapshots (Storage) would be read again, each one
    args += ["--exclude", "sh:**/.snapshots"]
    for e in _lines(job.get("exclude")):
        args += ["--exclude", e]
    extra = _user_env(repo["id"]).get("BORG_EXTRA_CREATE_ARGS", "")
    try:
        args += shlex.split(extra)
    except ValueError:
        run.write("WARNING: BORG_EXTRA_CREATE_ARGS couldn't be read; ignoring it\n")
    args.append(f"::{job['name']}-{{now:%Y-%m-%d_%H-%M-%S}}")
    args += [p for p in (job.get("paths") or "").splitlines() if p.strip()]
    rc = _borg(repo, args, run, cwd=basedir)
    phases.append(("backup", rc))
    if (job.get("post_script") or "").strip():
        run.write("Running the post-script\n")
        post = _script(job["post_script"], repo, run, {"BORG_JOB_EXIT": str(rc)})
        if post:
            run.write(f"ERROR: the post-script failed ({post})\n")
            phases.append(("post-script", 2))
    if dry_run or _rc_class(rc) == "error":
        return phases
    keep = [a for k in KEEPS if int(job.get(f"prune_{k}") or 0) > 0 for a in (f"--keep-{k}", str(int(job[f"prune_{k}"])))]
    if keep:
        run.write("Pruning this job's old archives\n")
        phases.append(("prune", _borg(repo, ["prune", "--list", "--show-rc", "--glob-archives", _glob(job["name"]), *keep], run)))
    if job.get("compact"):
        run.write("Compacting the repository\n")
        phases.append(("compact", _borg(repo, ["compact", "--verbose", "--threshold",
                                               str(int(job.get("compact_threshold") or 10))], run)))
    return phases


def run_backup(job_id, write=None, dry_run=False, progress=False) -> int:
    """Create, prune and compact for one job, with its lock, log and
    notification. Warnings (files that changed while read) don't fail it."""
    job, repo = _load_job(job_id)
    if not job or not repo:
        if write:
            write(f"BorgBackup job {job_id} not found\n")
        return 1
    run = Run(job["name"], write)
    with _lock(f"job-{job_id}", wait=0) as got:
        if not got:
            run.write("The previous run of this job is still going; skipping this one\n")
            return 0
        with _repo_lock(repo, run) as locked:
            if not locked:
                run.write("ERROR: the repository stayed busy; giving up\n")
                phases = [("lock", 2)]
            else:
                run.write(f"=== {'Dry run of' if dry_run else 'Backup'} '{job['name']}' to {_location(repo)} ===\n")
                phases = _backup(job, repo, run, dry_run, progress)
    classes = [_rc_class(rc) for _x, rc in phases]
    cls = "error" if "error" in classes else "warning" if "warning" in classes else "ok"
    problems = ", ".join(f"{p} {rc}" for p, rc in phases if rc)
    run.write({"ok": "=== Finished ===\n", "warning": f"=== Finished with warnings ({problems}) ===\n",
               "error": f"=== Failed ({problems}) ===\n"}[cls])
    if dry_run:
        return 0 if cls != "error" else 2
    worst = max((rc for _x, rc in phases if _rc_class(rc) == cls), default=0)
    with get_db() as conn:
        conn.execute("UPDATE borg_archives SET last_run = CURRENT_TIMESTAMP, last_rc = ? WHERE id = ?", (worst, job_id))
    _notify(job.get("email"), f"BorgBackup '{job['name']}' "
            f"{({'ok': 'OK', 'warning': 'OK with warnings', 'error': 'FAILED'})[cls]}", run, cls)
    return worst if cls == "error" else 0


def run_compact(repo_id, write=None, scheduled=False) -> int:
    repo = _get("borg_repos", repo_id)
    if not repo:
        if write:
            write(f"BorgBackup repository {repo_id} not found\n")
        return 1
    run = Run(f"compact-{repo['name']}", write)
    with _repo_lock(repo, run) as locked:
        if not locked:
            run.write("ERROR: the repository stayed busy; giving up\n")
            rc = 2
        else:
            rc = _borg(repo, ["compact", "--verbose", "--threshold", str(int(repo.get("compact_threshold") or 10))], run)
    cls = _rc_class(rc)
    if scheduled:
        _notify(repo.get("compact_email"), f"BorgBackup compact '{repo['name']}' {'FAILED' if cls == 'error' else 'OK'}",
                run, cls)
    return rc if cls == "error" else 0


def serve_repos(path) -> list:
    """The borg repositories in a client's folder: it and the folders up to
    SERVE_DEPTH below it whose config file starts with [repository]. Links
    are never followed, so a client can't point the scan elsewhere."""
    found = []
    base = path.rstrip("/").count("/")
    for top, dirs, files in os.walk(path):
        if "config" in files:
            try:
                fd = os.open(os.path.join(top, "config"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as f:
                    head = f.read(64)
            except OSError:
                head = b""
            if head.lstrip().startswith(b"[repository]"):
                found.append(top)
                # Nothing of the client's lives inside a repository
                dirs[:] = []
                continue
        if top.rstrip("/").count("/") - base >= SERVE_DEPTH:
            dirs[:] = []
        dirs.sort()
    return found


def run_serve_compact(serve_id, write=None, scheduled=False) -> int:
    """Compact every repository in a client's folder. Pruning by an append-only
    client only marks archives as deleted; this is what frees their space. It
    runs as the client's user, so the files borg rewrites stay the client's,
    and needs no passphrase: compacting doesn't open the archives."""
    s = _get("borg_serves", serve_id)
    if not s:
        if write:
            write(f"BorgBackup client {serve_id} not found\n")
        return 1
    run = Run(f"compact-client-{s['name']}", write)
    with _lock(f"serve-{serve_id}", wait=0) as got:
        if not got:
            run.write("The previous compact of this client is still going; skipping this one\n")
            return 0
        try:
            creds, home = creds_for(s["username"]), pwd.getpwnam(s["username"]).pw_dir
        except KeyError:
            run.write(f"ERROR: the user {s['username']} no longer exists\n")
            creds = None
        rcs = []
        if creds:
            repos = serve_repos(s["path"]) if os.path.isdir(s["path"]) else []
            if not repos:
                run.write(f"No borg repositories in {s['path']} yet; nothing to compact\n")
            env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home, "LANG": "C.UTF-8",
                   "BORG_EXIT_CODES": "modern"}
            threshold = str(int(s.get("compact_threshold") or 10))
            for path in repos:
                cmd = ["borg", "--lock-wait", str(LOCK_WAIT), "compact", "--verbose", "--threshold", threshold, path]
                run.write(f"=== Compacting {path} ===\n$ {shlex.join(cmd)}\n")
                rcs.append(_stream(user_cmd(creds, cmd), env, run))
        else:
            rcs.append(2)
    classes = [_rc_class(rc) for rc in rcs]
    cls = "error" if "error" in classes else "warning" if "warning" in classes else "ok"
    if scheduled:
        _notify(s.get("compact_email"), f"BorgBackup compact of client '{s['name']}' "
                f"{'FAILED' if cls == 'error' else 'OK'}", run, cls)
    return max((rc for rc in rcs if _rc_class(rc) == "error"), default=0)


def run_scheduled(kind, row_id, write) -> int:
    """jobrunner.py: borg-archive <job id>, borg-compact <repository id> or
    borg-serve-compact <client id>."""
    if kind == "borg-compact":
        return run_compact(row_id, write, scheduled=True)
    if kind == "borg-serve-compact":
        return run_serve_compact(row_id, write, scheduled=True)
    return run_backup(row_id, write)


def _schedules(text) -> list:
    """A schedule field holds one or more cron expressions separated by ";",
    such as hourly on weekdays and once a day at weekends."""
    return [c.strip() for c in str(text or "").split(";") if c.strip()]


def _valid_schedules(text) -> bool:
    return all(valid_cron(c) for c in _schedules(text))


def cron_jobs() -> list:
    """[(cron, kind, id)] for sync_cron(), a line for each schedule."""
    with get_db() as conn:
        jobs = conn.execute("SELECT id, cron FROM borg_archives WHERE enabled = 1 AND COALESCE(cron, '') != ''").fetchall()
        compacts = conn.execute("SELECT id, compact_cron FROM borg_repos WHERE COALESCE(compact_cron, '') != ''").fetchall()
        clients = conn.execute("SELECT id, compact_cron FROM borg_serves WHERE COALESCE(compact_cron, '') != ''").fetchall()
    return ([(c, "borg-archive", r["id"]) for r in jobs for c in _schedules(r["cron"]) if valid_cron(c)] +
            [(c, "borg-compact", r["id"]) for r in compacts for c in _schedules(r["compact_cron"]) if valid_cron(c)] +
            [(c, "borg-serve-compact", r["id"]) for r in clients for c in _schedules(r["compact_cron"]) if valid_cron(c)])


# --- Page and state ---

@borgbackup_bp.route("/")
@login_required
def index():
    return render_template("borgbackup/index.html")


def _mounts() -> set:
    """Mountpoints of borg mounts (fuse 'borgfs')."""
    out = set()
    try:
        with open("/proc/mounts") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3 and p[0] == "borgfs" and p[2].startswith("fuse"):
                    out.add(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), p[1]))
    except OSError:
        pass
    return out


def _public_repo(r, mounts, counts) -> dict:
    if not r.get("initialized") and not _remote(r) and os.path.isfile(os.path.join(r["path"], "config")):
        # Made before ThothNAS kept track, or by hand
        with get_db() as conn:
            conn.execute("UPDATE borg_repos SET initialized = 1 WHERE id = ?", (r["id"],))
        r["initialized"] = 1
    d = {k: v for k, v in r.items() if k != "passphrase"}
    d["has_passphrase"] = bool(r.get("passphrase"))
    d["location"] = _location(r)
    d["remote"] = _remote(r)
    d["mounted"] = bool(r.get("mountpoint")) and r["mountpoint"] in mounts
    d["jobs"] = counts.get(r["id"], 0)
    d["env"] = _user_env(r["id"])
    return d


def _public_serve(s) -> dict:
    d = {k: v for k, v in s.items() if k != "privatekey"}
    d["has_key"] = bool(s.get("privatekey"))
    return d


def _logs() -> list:
    try:
        return sorted(f[:-4] for f in os.listdir(LOG_DIR) if f.endswith(".log"))
    except OSError:
        return []


def _state() -> dict:
    mounts = _mounts()
    with get_db() as conn:
        counts = {r["repo_id"]: r["n"] for r in conn.execute("SELECT repo_id, COUNT(*) AS n FROM borg_archives GROUP BY repo_id")}
        repos = [dict(r) for r in conn.execute("SELECT * FROM borg_repos ORDER BY name")]
        jobs = [dict(r) for r in conn.execute(
            "SELECT a.*, r.name AS repo_name FROM borg_archives a JOIN borg_repos r ON a.repo_id = r.id ORDER BY a.name")]
        serves = [_public_serve(dict(r)) for r in conn.execute("SELECT * FROM borg_serves ORDER BY name")]
    return {"repos": [_public_repo(r, mounts, counts) for r in repos], "jobs": jobs, "serves": serves, "logs": _logs(),
            "sshd": bool(shutil.which("sshd") or os.path.exists("/usr/sbin/sshd"))}


@borgbackup_bp.route("/api/state")
@login_required
def state():
    s = _state()
    roles.hide(s["jobs"], "pre_script", "post_script")
    roles.hide(s["repos"], "env")
    return jsonify(s)


# --- Repositories ---

@borgbackup_bp.route("/api/repos")
@login_required
def list_repos():
    return jsonify(roles.hide(_state()["repos"], "env"))


def _repo_values(d, existing=None) -> dict:
    v = {
        "name": str(d.get("name", "")).strip(),
        "path": str(d.get("path", "")).strip(),
        "remote_user": str(d.get("remote_user") or "").strip(),
        "remote_host": str(d.get("remote_host") or "").strip(),
        "encryption": d.get("encryption") or "none",
        "quota": str(d.get("quota") or "").strip(),
        "rsh": str(d.get("rsh") or "").strip(),
        "compact_cron": "; ".join(_schedules(d.get("compact_cron"))),
        "compact_threshold": _int(d.get("compact_threshold"), 10, 0, 99),
        "compact_email": notify_mode(d.get("compact_email")),
    }
    if not NAME_RE.match(v["name"]) and not (existing and v["name"] == existing["name"]):
        raise ValueError(_("name: letters, numbers, dot, dash and underscore, no spaces"))
    if not v["path"] or "\n" in v["path"]:
        raise ValueError(_("enter the repository's folder"))
    if v["remote_host"]:
        if not HOST_RE.match(v["remote_host"]):
            raise ValueError(_("the server name doesn't look right"))
        if v["remote_user"] and not USER_RE.match(v["remote_user"]):
            raise ValueError(_("the remote user name doesn't look right"))
    else:
        v["remote_user"] = ""
        if not v["path"].startswith("/"):
            raise ValueError(_("a repository on this NAS needs an absolute folder path"))
        if svc.backup_dest_error(v["path"]):
            raise ValueError(svc.backup_dest_error(v["path"]))
    if v["encryption"] not in ENCRYPTIONS:
        raise ValueError(_("unknown encryption"))
    if v["quota"] and not QUOTA_RE.match(v["quota"]):
        raise ValueError(_("the quota is a size such as 500G or 2T"))
    if "\n" in v["rsh"]:
        raise ValueError(_("the SSH command is one line"))
    if not _valid_schedules(v["compact_cron"]):
        raise ValueError(_("the compact schedule is not a valid cron expression (separate several with ;)"))
    # Empty keeps the stored passphrase
    v["passphrase"] = d.get("passphrase") or (existing or {}).get("passphrase") or ""
    if v["encryption"] != "none" and not v["passphrase"]:
        raise ValueError(_("an encrypted repository needs a passphrase"))
    if existing and existing.get("initialized"):
        # Set when the repository was made; changed with its own actions
        v["encryption"], v["passphrase"] = existing["encryption"], existing["passphrase"]
    return v


def _env_values(d):
    """The repository's environment variables, or None when not sent."""
    if "env" not in d:
        return None
    env = d.get("env") or {}
    if not isinstance(env, dict) or any(not ENV_NAME_RE.fullmatch(str(k)) or "\n" in str(val) for k, val in env.items()):
        raise ValueError(_("environment variable names are letters, digits and _, values one line"))
    return {str(k): str(val) for k, val in env.items()}


def _save_env(conn, repo_id, env):
    if env is None:
        return
    conn.execute("DELETE FROM borg_env_vars WHERE repo_id = ?", (repo_id,))
    conn.executemany("INSERT INTO borg_env_vars (repo_id, name, value) VALUES (?, ?, ?)",
                     [(repo_id, k, val) for k, val in env.items()])


@borgbackup_bp.route("/api/repos", methods=["POST"])
@login_required
def create_repo():
    d = request.get_json(silent=True) or {}
    try:
        v, env = _repo_values(d), _env_values(d)
    except ValueError as e:
        return _err(str(e))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM borg_repos WHERE name = ?", (v["name"],)).fetchone():
            return _err(_("that name is already used"))
        cur = conn.execute(f"INSERT INTO borg_repos ({', '.join(v)}) VALUES ({', '.join('?' for _x in v)})", list(v.values()))
        _save_env(conn, cur.lastrowid, env)
    sync_cron()
    return jsonify({"ok": True, "id": cur.lastrowid})


@borgbackup_bp.route("/api/repos/<int:repo_id>", methods=["PUT"])
@login_required
def update_repo(repo_id):
    existing = _get("borg_repos", repo_id)
    if not existing:
        return _err(_("Repo not found"), 404)
    d = request.get_json(silent=True) or {}
    try:
        v, env = _repo_values(d, existing), _env_values(d)
    except ValueError as e:
        return _err(str(e))
    new = {**existing, **v}
    if existing.get("initialized"):
        if _location(new) != _location(existing):
            # Only once the files are there: borg info at the new place proves it
            rc, out = _capture({**new, "id": repo_id}, ["info"], timeout=180, relocated=True)
            if rc:
                return _err(_("no borg repository opens at %(location)s; move its files there first. %(output)s", location=_location(new), output=out.strip()[-400:]))
            v["moved_from"] = None
        if v["quota"] != (existing.get("quota") or "") and not _remote(new):
            rc, out = _capture({**new, "id": repo_id}, ["config", new["path"], "storage_quota", v["quota"] or "0"])
            if rc:
                return _err(_("borg couldn't change the quota: %(output)s", output=out.strip()[-400:]))
    try:
        with get_db() as conn:
            conn.execute(f"UPDATE borg_repos SET {', '.join(c + ' = ?' for c in v)} WHERE id = ?", [*v.values(), repo_id])
            _save_env(conn, repo_id, env)
    except Exception as e:
        if "UNIQUE" in str(e):
            return _err(_("that name is already used"))
        raise
    sync_cron()
    return jsonify({"ok": True})


@borgbackup_bp.route("/api/repos/<int:repo_id>", methods=["DELETE"])
@login_required
def delete_repo(repo_id):
    repo = _get("borg_repos", repo_id)
    if not repo:
        return _err(_("Repo not found"), 404)
    if repo.get("mountpoint") and repo["mountpoint"] in _mounts():
        return _err(_("unmount the repository first"), 409)

    def forget():
        with get_db() as conn:
            # Its jobs and variables go with it (ON DELETE CASCADE)
            conn.execute("DELETE FROM borg_repos WHERE id = ?", (repo_id,))
        sync_cron()

    if not _bool(request.args.get("data")):
        forget()
        return jsonify({"ok": True})

    def job(task):
        run = Run(f"delete-{repo['name']}", task.write)
        st = None if _remote(repo) else os.stat(repo["path"]) if os.path.isdir(repo["path"]) else None
        with _repo_lock(repo, run) as locked:
            if not locked:
                run.write("ERROR: the repository stayed busy\n")
                return 2
            rc = _borg(repo, ["delete", "--stats"], run, extra_env={"BORG_DELETE_I_KNOW_WHAT_I_AM_DOING": "YES"})
        if rc:
            return rc
        if st and not os.path.exists(repo["path"]):
            # borg removes the folder itself; put back an empty one as it was
            os.mkdir(repo["path"], st.st_mode & 0o7777)
            os.chown(repo["path"], st.st_uid, st.st_gid)
        forget()
        run.write("Deleted the repository and its backups\n")
        return 0
    return task_response(start_task(f"Delete repository {repo['name']}", job))


@borgbackup_bp.route("/api/repos/<int:repo_id>/init", methods=["POST"])
@login_required
def init_repo(repo_id):
    """Make the repository, or with existing, check one that's already there."""
    repo = _get("borg_repos", repo_id)
    if not repo:
        return _err(_("Repo not found"), 404)
    existing = _bool((request.get_json(silent=True) or {}).get("existing"))

    def job(task):
        run = Run(f"init-{repo['name']}", task.write)
        if existing:
            rc = _borg(repo, ["list", "--short", "--consider-checkpoints"], run, relocated=True)
        else:
            args = ["init", "--encryption", repo["encryption"] or "none"]
            if not _remote(repo):
                args.append("--make-parent-dirs")
            if repo.get("quota"):
                args += ["--storage-quota", repo["quota"]]
            rc = _borg(repo, args, run)
        if rc == 0:
            with get_db() as conn:
                conn.execute("UPDATE borg_repos SET initialized = 1 WHERE id = ?", (repo_id,))
            run.write("The repository is ready\n" if not existing else "Opened the existing repository\n")
            if not existing and (repo["encryption"] or "").startswith("keyfile"):
                run.write("Its key is kept in /root/.config/borg/keys: download it from the repository's actions "
                          "and keep it safe, or the backups can't be restored without this NAS.\n")
        return rc
    return task_response(start_task(f"{'Open' if existing else 'Create'} repository {repo['name']}", job))


def _repo_task(repo, title, args, lock=False, **kw):
    def job(task):
        run = Run(f"{title.split()[0].lower()}-{repo['name']}", task.write)
        if not lock:
            return _borg(repo, args, run, **kw)
        with _repo_lock(repo, run) as locked:
            if not locked:
                run.write("ERROR: the repository stayed busy\n")
                return 2
            return _borg(repo, args, run, **kw)
    return task_response(start_task(f"{title}: {repo['name']}", job))


@borgbackup_bp.route("/api/repos/<int:repo_id>/<action>", methods=["POST"])
@login_required
def repo_action(repo_id, action):
    repo = _get("borg_repos", repo_id)
    if not repo:
        return _err(_("Repo not found"), 404)
    d = request.get_json(silent=True) or {}
    if action == "check":
        mode = d.get("mode", "all")
        if mode not in CHECKS:
            return _err(_("unknown check"))
        return _repo_task(repo, "Check", ["check", "--info", "--progress", *CHECKS[mode]], lock=True)
    if action == "compact":
        return task_response(start_task(f"Compact: {repo['name']}", lambda task: run_compact(repo_id, task.write)))
    if action == "info":
        return _repo_task(repo, "Info", ["info"])
    if action == "list":
        return _repo_task(repo, "List", ["list"])
    if action == "break-lock":
        return _repo_task(repo, "Unlock", ["break-lock"])
    if action == "passphrase":
        new = str(d.get("passphrase") or "")
        if repo["encryption"] == "none":
            return _err(_("this repository isn't encrypted"))
        if not new:
            return _err(_("enter the new passphrase"))
        rc, out = _change_passphrase(repo, new)
        if rc:
            return _err(_("borg couldn't change the passphrase: %(output)s", output=out.strip()[-400:]), 500)
        with get_db() as conn:
            conn.execute("UPDATE borg_repos SET passphrase = ? WHERE id = ?", (new, repo_id))
        return jsonify({"ok": True})
    if action == "mount":
        return _mount(repo, d)
    if action == "unmount":
        return _unmount(repo)
    return _err(_("unknown action"))


def _change_passphrase(repo, new):
    try:
        r = subprocess.run(["borg", "key", "change-passphrase"], env={**_env(repo), "BORG_NEW_PASSPHRASE": new},
                           capture_output=True, text=True, errors="replace", timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)
    return r.returncode, r.stderr or r.stdout


@borgbackup_bp.route("/api/repos/<int:repo_id>/key")
@login_required
@admin_required
def download_key(repo_id):
    """The repository key, which a restore needs if this NAS is lost (keyfile modes)."""
    repo = _get("borg_repos", repo_id)
    if not repo:
        return _err(_("Repo not found"), 404)
    if repo["encryption"] == "none":
        return _err(_("this repository has no key"))
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "key")
        rc, msg = _capture(repo, ["key", "export", _location(repo), out])
        if rc or not os.path.isfile(out):
            return _err(_("borg couldn't export the key: %(output)s", output=msg.strip()[-400:]), 500)
        with open(out, "rb") as f:
            blob = f.read()
    return send_file(io.BytesIO(blob), mimetype="application/octet-stream", as_attachment=True,
                     download_name=f"borg-key-{repo['name']}.txt")


# --- Mounting (borg mount runs in a unit of its own, so it outlives a ThothNAS restart) ---

def _mount_unit(repo_id) -> str:
    return f"thothnas-borg-mount-{repo_id}"


def _sd_env_value(v) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _mount(repo, d):
    folder = str(d.get("folder") or "").strip().rstrip("/")
    if not folder.startswith("/") or not os.path.isdir(folder):
        return _err(_("choose an existing folder to mount the repository in"))
    if repo.get("mountpoint") and repo["mountpoint"] in _mounts():
        return _err(_("it's already mounted"), 409)
    archive = str(d.get("archive") or "").strip()
    if archive and not ARCHIVE_RE.match(archive):
        return _err(_("bad archive name"))
    mountpoint = os.path.join(folder, repo["name"])
    if os.path.exists(mountpoint) and (not os.path.isdir(mountpoint) or os.listdir(mountpoint)):
        return _err(_("%(mountpoint)s already exists and isn't an empty folder", mountpoint=mountpoint))
    os.makedirs(mountpoint, 0o755, exist_ok=True)
    os.makedirs(RUN_DIR, 0o700, exist_ok=True)
    unit, base = _mount_unit(repo["id"]), os.path.join(RUN_DIR, f"mount-{repo['id']}")
    env = {k: val for k, val in _env(repo).items() if k.startswith("BORG_") or k in _user_env(repo["id"])}
    env.pop("BORG_PASSPHRASE", None)
    env["BORG_PASSCOMMAND"] = f"cat {base}.pass"
    for path, text in ((f"{base}.pass", repo.get("passphrase") or ""),
                       (f"{base}.env", "".join(f"{k}={_sd_env_value(val)}\n" for k, val in env.items()))):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
    opts = "allow_other" + (",versions" if _bool(d.get("versions")) else "")
    target = f"{_location(repo)}::{archive}" if archive else _location(repo)
    subprocess.run(["systemctl", "reset-failed", unit], capture_output=True)
    r = subprocess.run(["systemd-run", "--unit", unit, "--collect", "--description", f"ThothNAS borg mount {repo['name']}",
                        "-p", f"EnvironmentFile={base}.env", "borg", "mount", "--foreground", "-o", opts, target, mountpoint],
                       capture_output=True, text=True)
    ok = False
    if r.returncode == 0:
        for _x in range(120):
            if mountpoint in _mounts():
                ok = True
                break
            if subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode:
                break
            time.sleep(0.5)
    for ext in (".pass", ".env"):
        with contextlib.suppress(OSError):
            os.remove(base + ext)
    if not ok:
        j = subprocess.run(["journalctl", "--no-pager", "-o", "cat", "-n", "15", "-u", unit], capture_output=True, text=True)
        subprocess.run(["systemctl", "stop", unit], capture_output=True)
        with contextlib.suppress(OSError):
            os.rmdir(mountpoint)
        return _err(_("borg couldn't mount the repository: %(output)s", output=(r.stderr + j.stdout).strip()[-600:]), 500)
    with get_db() as conn:
        conn.execute("UPDATE borg_repos SET mountpoint = ? WHERE id = ?", (mountpoint, repo["id"]))
    return jsonify({"ok": True, "mountpoint": mountpoint})


def _unmount(repo):
    mp = repo.get("mountpoint")
    if mp and mp in _mounts():
        r = subprocess.run(["borg", "umount", mp], capture_output=True, text=True)
        if r.returncode and mp in _mounts():
            return _err(_("couldn't unmount %(mp)s; is something using it? %(output)s", mp=mp, output=(r.stderr or r.stdout).strip()[-300:]), 409)
    subprocess.run(["systemctl", "stop", _mount_unit(repo["id"])], capture_output=True)
    if mp:
        with contextlib.suppress(OSError):
            os.rmdir(mp)
    with get_db() as conn:
        conn.execute("UPDATE borg_repos SET mountpoint = NULL WHERE id = ?", (repo["id"],))
    return jsonify({"ok": True})


# --- The archives in a repository ---

@borgbackup_bp.route("/api/repos/<int:repo_id>/contents")
@login_required
def contents(repo_id):
    repo = _get("borg_repos", repo_id)
    if not repo:
        return _err(_("Repo not found"), 404)
    rc, out = _capture(repo, ["list", "--json", "--consider-checkpoints"], timeout=600)
    if rc:
        return _err(out.strip()[-800:] or _("borg couldn't list the repository"), 500)
    try:
        archives = json.loads(out[out.find("{"):]).get("archives", [])
    except ValueError:
        archives = []
    rows = [{"name": a.get("name") or a.get("archive"), "time": a.get("start") or a.get("time"), "id": a.get("id")}
            for a in archives]
    return jsonify(sorted(rows, key=lambda a: a["time"] or "", reverse=True))


@borgbackup_bp.route("/api/repos/<int:repo_id>/contents/<action>", methods=["POST"])
@login_required
def contents_action(repo_id, action):
    repo = _get("borg_repos", repo_id)
    if not repo:
        return _err(_("Repo not found"), 404)
    d = request.get_json(silent=True) or {}
    name = str(d.get("archive") or "")
    if not ARCHIVE_RE.match(name):
        return _err(_("choose an archive"))
    ref = f"::{name}"
    if action == "info":
        return _repo_task(repo, "Archive", ["info", ref])
    if action == "files":
        return _repo_task(repo, "Files", ["list", ref])
    if action == "delete":
        return _repo_task(repo, "Delete", ["delete", "--stats", ref], lock=True)
    if action == "extract":
        original = _bool(d.get("original"))
        target = "/" if original else str(d.get("target") or "").strip()
        if not original and (not target.startswith("/") or target == "/" or not os.path.isdir(target)):
            return _err(_("choose an existing folder to restore into, or the original location"))
        paths = [p.lstrip("/") for p in str(d.get("paths") or "").splitlines() if p.strip()]
        args = ["extract", "--progress", *(["--list"] if _bool(d.get("list")) else []),
                *(["--dry-run"] if _bool(d.get("dry_run")) else []), ref, *paths]
        return _repo_task(repo, "Restore", args, cwd=target)
    if action == "export":
        folder = str(d.get("folder") or "").strip()
        if not folder.startswith("/") or not os.path.isdir(folder):
            return _err(_("choose an existing folder for the .tar.gz file"))
        out = os.path.join(folder, re.sub(r"[^A-Za-z0-9._-]", "_", name) + ".tar.gz")
        if os.path.exists(out):
            return _err(_("%(path)s already exists", path=out))
        return _repo_task(repo, "Export", ["export-tar", "--progress", ref, out])
    return _err(_("unknown action"))


# --- Backup jobs ---

@borgbackup_bp.route("/api/archives")
@login_required
def list_archives():
    return jsonify(roles.hide(_state()["jobs"], "pre_script", "post_script"))


def _job_values(d, existing=None) -> dict:
    v = {
        "name": str(d.get("name", "")).strip(),
        "repo_id": _int(d.get("repo_id"), 0),
        "paths": "\n".join(p.strip() for p in str(d.get("paths") or "").splitlines() if p.strip()),
        "exclude": "\n".join(_lines(d.get("exclude"))),
        "compression": d.get("compression") or "lz4",
        "compression_level": _int(d.get("compression_level"), 0, 0, 22),
        "onefs": 1 if _bool(d.get("onefs")) else 0,
        "basedir": str(d.get("basedir") or "").strip(),
        "ratelimit": _int(d.get("ratelimit"), 0),
        "list_files": 1 if _bool(d.get("list_files")) else 0,
        "compact": 1 if _bool(d.get("compact")) else 0,
        "compact_threshold": _int(d.get("compact_threshold"), 10, 0, 99),
        "enabled": 1 if _bool(d.get("enabled", True)) else 0,
        "catchup": 1 if _bool(d.get("catchup")) else 0,
        "cron": "; ".join(_schedules(d.get("cron"))),
        "email": notify_mode(d.get("email")),
        "pre_script": str(d.get("pre_script") or ""),
        "post_script": str(d.get("post_script") or ""),
    }
    for k, default in zip(KEEPS, (0, 7, 4, 6, 1)):
        v[f"prune_{k}"] = _int(d.get(f"prune_{k}"), default)
    if not NAME_RE.match(v["name"]) and not (existing and v["name"] == existing["name"]):
        raise ValueError(_("name: letters, numbers, dot, dash and underscore, no spaces"))
    if not _get("borg_repos", v["repo_id"]):
        raise ValueError(_("choose a repository"))
    if not v["paths"]:
        raise ValueError(_("add the folders to back up"))
    if v["basedir"] and not v["basedir"].startswith("/"):
        raise ValueError(_("the base folder is an absolute path"))
    if not v["basedir"] and any(not p.startswith("/") for p in v["paths"].splitlines()):
        raise ValueError(_("folders to back up are absolute paths, unless a base folder is set"))
    # borg would read it as an option
    if any(p.startswith("-") for p in v["paths"].splitlines()):
        raise ValueError(_("a folder to back up can't start with -"))
    if v["compression"] not in COMPRESSIONS:
        raise ValueError(_("unknown compression"))
    if v["compression"] in ("zlib", "lzma") and v["compression_level"] > 9:
        raise ValueError(_("%(name)s levels go up to 9", name=v['compression']))
    if not _valid_schedules(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression (separate several with ;)"))
    return v


def _save_job(job_id=None):
    existing = _get("borg_archives", job_id) if job_id else None
    if job_id and not existing:
        return _err(_("Archive not found"), 404)
    try:
        v = _job_values(request.get_json(silent=True) or {}, existing)
    except ValueError as e:
        return _err(str(e))
    with get_db() as conn:
        clash = conn.execute("SELECT 1 FROM borg_archives WHERE name = ? AND repo_id = ? AND id != ?",
                             (v["name"], v["repo_id"], job_id or 0)).fetchone()
        if clash:
            return _err(_("another job on that repository has this name; their archives would mix"))
        if job_id:
            conn.execute(f"UPDATE borg_archives SET {', '.join(c + ' = ?' for c in v)} WHERE id = ?", [*v.values(), job_id])
        else:
            insert_row(conn, "borg_archives", v)
    sync_cron()
    return jsonify({"ok": True})


@borgbackup_bp.route("/api/archives", methods=["POST"])
@login_required
def create_archive():
    return _save_job()


@borgbackup_bp.route("/api/archives/<int:archive_id>", methods=["PUT"])
@login_required
def update_archive(archive_id):
    return _save_job(archive_id)


@borgbackup_bp.route("/api/archives/<int:archive_id>", methods=["DELETE"])
@login_required
def delete_archive(archive_id):
    job, repo = _load_job(archive_id)
    if not job:
        return _err(_("Archive not found"), 404)

    def forget():
        with get_db() as conn:
            conn.execute("DELETE FROM borg_archives WHERE id = ?", (archive_id,))
        sync_cron()

    if not _bool(request.args.get("data")):
        forget()
        return jsonify({"ok": True})

    def run(task):
        out = Run(job["name"], task.write)
        with _repo_lock(repo, out) as locked:
            if not locked:
                out.write("ERROR: the repository stayed busy\n")
                return 2
            rc = _borg(repo, ["delete", "--stats", "--glob-archives", _glob(job["name"])], out)
        if _rc_class(rc) != "error":
            forget()
        return rc
    return task_response(start_task(f"Delete job {job['name']} and its archives", run))


@borgbackup_bp.route("/api/archives/<int:archive_id>/run", methods=["POST"])
@login_required
@operate
def run_archive(archive_id):
    job, _x = _load_job(archive_id)
    if not job:
        return _err(_("Archive not found"), 404)
    d = request.get_json(silent=True) or {}
    dry, progress = _bool(d.get("dry_run")), _bool(d.get("progress"))
    return task_response(start_task(f"BorgBackup {job['name']}{' (dry run)' if dry else ''}",
                                    lambda task: run_backup(archive_id, task.write, dry, progress)))


@borgbackup_bp.route("/api/archives/<int:archive_id>/<any(info, list):action>", methods=["POST"])
@login_required
def job_archives(archive_id, action):
    """Info (sizes) or a list of only this job's archives."""
    job, repo = _load_job(archive_id)
    if not job or not repo:
        return _err(_("Archive not found"), 404)
    return _repo_task(repo, "Info" if action == "info" else "List",
                      [action, "--glob-archives", _glob(job["name"])])


@borgbackup_bp.route("/api/log")
@login_required
def log():
    name = request.args.get("name", "")
    if name not in _logs():
        return jsonify({"log": ""})
    return jsonify({"log": svc.tail(os.path.join(LOG_DIR, name + ".log"), 2000)})


# --- Env vars (also edited with the repository) ---

@borgbackup_bp.route("/api/repos/<int:repo_id>/envvars")
@login_required
@admin_required
def list_env_vars(repo_id):
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM borg_env_vars WHERE repo_id = ?", (repo_id,)).fetchall()
    return jsonify([dict(r) for r in rows])


@borgbackup_bp.route("/api/repos/<int:repo_id>/envvars", methods=["POST"])
@login_required
def add_env_var(repo_id):
    d = request.get_json(silent=True) or {}
    name, value = str(d.get("name") or "").strip(), str(d.get("value") or "")
    if not ENV_NAME_RE.match(name) or "\n" in value:
        return _err(_("name: letters, digits and _; the value is one line"))
    if not _get("borg_repos", repo_id):
        return _err(_("Repo not found"), 404)
    with get_db() as conn:
        conn.execute("INSERT INTO borg_env_vars (repo_id, name, value) VALUES (?, ?, ?)", (repo_id, name, value))
    return jsonify({"ok": True})


@borgbackup_bp.route("/api/envvars/<int:env_id>", methods=["DELETE"])
@login_required
def delete_env_var(env_id):
    with get_db() as conn:
        conn.execute("DELETE FROM borg_env_vars WHERE id = ?", (env_id,))
    return jsonify({"ok": True})


# --- Serve: other machines back up here over SSH ---
# Each client is a key in its login user's ~/.ssh/authorized_keys, inside a
# block marked as ThothNAS's, whose forced command only allows borg serve
# inside the client's folder. Keys outside the block are left alone.

def _serve_line(s) -> str:
    cmd = f"borg serve --restrict-to-path '{s['path']}'"
    if s.get("appendonly"):
        cmd += " --append-only"
    if s.get("quota"):
        cmd += f" --storage-quota {s['quota']}"
    return f'command="{cmd}",restrict {s["publickey"].strip()}'


def _write_keys(home, uid, gid, lines):
    """Replace ThothNAS's block in home/.ssh/authorized_keys. Opened without
    following links, so a user can't point the file somewhere else."""
    home_fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if not lines:
            try:
                ssh_fd = os.open(".ssh", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home_fd)
            except OSError:
                return
        else:
            with contextlib.suppress(FileExistsError):
                os.mkdir(".ssh", 0o700, dir_fd=home_fd)
            ssh_fd = os.open(".ssh", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home_fd)
            os.fchown(ssh_fd, uid, gid)
        try:
            try:
                fd = os.open("authorized_keys", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=ssh_fd)
                with os.fdopen(fd) as f:
                    old = f.read()
            except FileNotFoundError:
                old = ""
            text = re.sub(rf"(?ms)^{re.escape(SERVE_START)}\n.*?^{re.escape(SERVE_END)}\n?", "", old)
            if lines:
                if text and not text.endswith("\n"):
                    text += "\n"
                text += SERVE_START + "\n" + "".join(l + "\n" for l in lines) + SERVE_END + "\n"
            if text == old:
                return
            tmp = f".authorized_keys.thothnas-{os.getpid()}"
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=ssh_fd)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=ssh_fd)
            with os.fdopen(fd, "w") as f:
                os.fchown(f.fileno(), uid, gid)
                f.write(text)
            os.replace(tmp, "authorized_keys", src_dir_fd=ssh_fd, dst_dir_fd=ssh_fd)
        finally:
            os.close(ssh_fd)
    finally:
        os.close(home_fd)


def serve_apply(write=None) -> int:
    """Write every user's block from borg_serves, and remove the block of
    users who no longer have clients."""
    with get_db() as conn:
        serves = [dict(r) for r in conn.execute("SELECT * FROM borg_serves ORDER BY name")]
    by_user = {}
    for s in serves:
        by_user.setdefault(s["username"], []).append(_serve_line(s))
    rc = 0
    for pw in pwd.getpwall():
        lines = by_user.pop(pw.pw_name, [])
        if not pw.pw_dir.startswith("/") or not os.path.isdir(pw.pw_dir):
            if lines:
                rc = 1
                if write:
                    write(f"{pw.pw_name} has no home folder, so its borg clients can't log in\n")
            continue
        if not lines and not os.path.exists(os.path.join(pw.pw_dir, ".ssh", "authorized_keys")):
            continue
        try:
            _write_keys(pw.pw_dir, pw.pw_uid, pw.pw_gid, lines)
        except OSError as e:
            # Only matters where clients should log in
            if lines:
                rc = 1
                if write:
                    write(f"Couldn't update {pw.pw_dir}/.ssh/authorized_keys: {e}\n")
    for user in by_user:
        rc = 1
        if write:
            write(f"The user {user} no longer exists, so its borg clients can't log in\n")
    return rc


def _keygen(comment):
    comment = re.sub(r"[^A-Za-z0-9_.@-]", "_", comment.strip()) or "borg-serve"
    with tempfile.TemporaryDirectory() as tmp:
        key = os.path.join(tmp, "id_ed25519")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", key],
                       check=True, capture_output=True)
        with open(key) as f, open(key + ".pub") as g:
            return g.read().strip(), f.read()


def _valid_pubkey(key) -> bool:
    if not PUBKEY_RE.match(key):
        return False
    r = subprocess.run(["ssh-keygen", "-l", "-f", "/dev/stdin"], input=key + "\n", capture_output=True, text=True)
    return r.returncode == 0


def _serve_values(d, existing=None) -> dict:
    v = {
        "name": str(d.get("name", "")).strip(),
        "username": str(d.get("username", "")).strip(),
        "path": str(d.get("path", "")).strip().rstrip("/"),
        "publickey": " ".join(str(d.get("publickey") or "").split()),
        "appendonly": 1 if _bool(d.get("appendonly", True)) else 0,
        "quota": str(d.get("quota") or "").strip(),
        "compact_cron": "; ".join(_schedules(d.get("compact_cron"))),
        "compact_threshold": _int(d.get("compact_threshold"), 10, 0, 99),
        "compact_email": notify_mode(d.get("compact_email")),
    }
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: letters, numbers, dot, dash and underscore, no spaces"))
    if not _valid_schedules(v["compact_cron"]):
        raise ValueError(_("the compact schedule is not a valid cron expression (separate several with ;)"))
    try:
        pw = pwd.getpwnam(v["username"])
    except KeyError:
        raise ValueError(_("there's no user called %(name)s on this NAS", name=v['username'] or _("(empty)")))
    if pw.pw_uid == 0:
        raise ValueError(_("use a normal user, not root, so clients can only reach their own folder"))
    if not os.path.isdir(pw.pw_dir):
        raise ValueError(_("%(name)s has no home folder for its SSH keys", name=v['username']))
    if not SERVE_PATH_RE.match(v["path"]) or v["path"] in ("", "/"):
        raise ValueError(_("choose the folder this client keeps its repositories in (letters, numbers, spaces and ._+@:/-)"))
    if svc.backup_dest_error(v["path"]):
        raise ValueError(svc.backup_dest_error(v["path"]))
    if v["quota"] and not QUOTA_RE.match(v["quota"]):
        raise ValueError(_("the quota is a size such as 500G or 2T"))
    v["privatekey"] = (existing or {}).get("privatekey") or ""
    if not v["publickey"]:
        v["publickey"], v["privatekey"] = _keygen(v["name"])
    elif not _valid_pubkey(v["publickey"]):
        raise ValueError(_("that isn't an SSH public key (one line, such as ssh-ed25519 AAAA... name)"))
    elif existing and v["publickey"] != existing["publickey"]:
        # The stored private key no longer matches
        v["privatekey"] = ""
    v["_pw"] = pw
    return v


def _save_serve(serve_id=None):
    existing = _get("borg_serves", serve_id) if serve_id else None
    if serve_id and not existing:
        return _err(_("no such client"), 404)
    try:
        v = _serve_values(request.get_json(silent=True) or {}, existing)
    except ValueError as e:
        return _err(str(e))
    except subprocess.CalledProcessError:
        return _err(_("ssh-keygen couldn't make a key"), 500)
    pw = v.pop("_pw")
    with get_db() as conn:
        for col in ("name", "publickey"):
            if conn.execute(f"SELECT 1 FROM borg_serves WHERE {col} = ? AND id != ?", (v[col], serve_id or 0)).fetchone():
                return _err(_("another client has that name") if col == "name" else _("another client has that key"))
        if serve_id:
            conn.execute(f"UPDATE borg_serves SET {', '.join(c + ' = ?' for c in v)} WHERE id = ?", [*v.values(), serve_id])
        else:
            insert_row(conn, "borg_serves", v)
    if not os.path.isdir(v["path"]):
        os.makedirs(v["path"], 0o750)
        os.chown(v["path"], pw.pw_uid, pw.pw_gid)
    sync_cron()
    msgs = []
    if serve_apply(msgs.append):
        return _err(_("").join(msgs).strip(), 500)
    return jsonify({"ok": True})


@borgbackup_bp.route("/api/serves", methods=["POST"])
@login_required
def create_serve():
    return _save_serve()


@borgbackup_bp.route("/api/serves/<int:serve_id>", methods=["PUT"])
@login_required
def update_serve(serve_id):
    return _save_serve(serve_id)


@borgbackup_bp.route("/api/serves/<int:serve_id>", methods=["DELETE"])
@login_required
def delete_serve(serve_id):
    with get_db() as conn:
        conn.execute("DELETE FROM borg_serves WHERE id = ?", (serve_id,))
    sync_cron()
    msgs = []
    if serve_apply(msgs.append):
        return _err(_("").join(msgs).strip(), 500)
    return jsonify({"ok": True})


@borgbackup_bp.route("/api/serves/<int:serve_id>/compact", methods=["POST"])
@login_required
@operate
def compact_serve(serve_id):
    s = _get("borg_serves", serve_id)
    if not s:
        return _err(_("no such client"), 404)
    return task_response(start_task(f"Compact: client {s['name']}", lambda task: run_serve_compact(serve_id, task.write)))


@borgbackup_bp.route("/api/serves/<int:serve_id>/key")
@login_required
@admin_required
def download_serve_key(serve_id):
    s = _get("borg_serves", serve_id)
    if not s:
        return _err(_("no such client"), 404)
    if not s.get("privatekey"):
        return _err(_("no private key is kept for this client: its public key was pasted in, "
                      "so the private key never left the client"))
    return send_file(io.BytesIO(s["privatekey"].encode()), mimetype="application/octet-stream", as_attachment=True,
                     download_name=f"id_ed25519_{s['name']}")


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    write("Writing the borg serve keys\n")
    return serve_apply(write)


register_apply("borgbackup", restore_apply, "backup", feature="borgbackup")

def relocate_moved(old, new, write) -> int:
    """After a folder moved (svc.move_paths), accept the new place of each
    repository in it: borg remembers where a repository was and otherwise
    refuses it there, as when its path is changed by hand (update_repo)."""
    if not shutil.which("borg"):
        return 0
    with get_db() as conn:
        repos = [dict(r) for r in conn.execute("SELECT * FROM borg_repos WHERE initialized = 1")]
    rc = 0
    for repo in repos:
        if _remote(repo) or not svc.inside(repo["path"], new):
            continue
        r, out = _capture(repo, ["info"], timeout=180, relocated=True)
        if r:
            write(f"Borg repository {repo['name']} doesn't open at {repo['path']}: {out.strip()[-400:]}\n")
            rc = rc or r
            continue
        write(f"Borg repository {repo['name']} is now known at {repo['path']}\n")
        was = os.path.join(old, os.path.relpath(repo["path"], new))
        if _same_dir(was, repo["path"]):
            # Still mounted at both places: newer borg takes no notice yet
            with get_db() as conn:
                conn.execute("UPDATE borg_repos SET moved_from = ? WHERE id = ?", (was, repo["id"]))
    return rc


# Folders this section uses (svc.path_users)
svc.register_paths("BorgBackup", "/borgbackup/", svc.paths_query("SELECT 'repository ' || name, path FROM borg_repos WHERE COALESCE(remote_host, '') = ''"),
                   apply=relocate_moved)
svc.register_backup_dests("BorgBackup", "/borgbackup/", svc.paths_query("SELECT 'repository ' || name, path FROM borg_repos WHERE COALESCE(remote_host, '') = ''"),
                          apply=relocate_moved)
svc.register_paths("BorgBackup", "/borgbackup/", svc.paths_query("SELECT 'archive ' || name, paths FROM borg_archives", split="\n"))
svc.register_paths("BorgBackup", "/borgbackup/", svc.paths_query("SELECT 'serve client ' || name, path FROM borg_serves"))
svc.register_backup_dests("BorgBackup", "/borgbackup/", svc.paths_query("SELECT 'serve client ' || name, path FROM borg_serves"))
