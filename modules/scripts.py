#!/usr/bin/env python3
"""Script management module"""

import subprocess
import os
import re
import sqlite3
import tempfile
import logging
import shlex
import pwd
import signal
import threading
from datetime import datetime, timedelta
from flask import Blueprint, render_template, request, jsonify, session

from auth import login_required
from restore import register_apply
from db import get_db
from i18n import gettext as _
from modules import confighistory, notify, svc
from tasks import attach, current_task, detach, find_task, run_command, start_task, task_response
from scheduler import sync_cron, valid_cron

logger = logging.getLogger(__name__)
scripts_bp = Blueprint("scripts", __name__)

SCRIPTS_DIR = "/etc/thothnas/scripts"
# Names become file names in SCRIPTS_DIR
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
EXTENSIONS = ("sh", "py", "pl")
NOTIFY = ("", "onerror", "always")
# A scheduled run may take this long; the Run button has Stop instead
JOB_TIMEOUT = 6 * 3600
# Command history keeps this many runs, and the end of each one's output
HISTORY_KEEP = 200
HISTORY_OUTPUT = 64 * 1024


def notify_mode(v) -> str:
    """never (""), onerror or always. Older jobs kept an email address,
    which meant sending every result."""
    v = str(v or "").strip()
    return v if v in NOTIFY else "always" if "@" in v else ""


def _ensure_scripts_dir():
    """Root's alone: scripts often hold passwords or tokens, and a job run as
    another user gets a copy of its own (_run_job_process)."""
    os.makedirs(SCRIPTS_DIR, mode=0o700, exist_ok=True)
    os.chmod(SCRIPTS_DIR, 0o700)


def private_scripts():
    """At startup: older versions left the folder and its scripts readable
    by every account, and a script nobody edits or runs isn't rewritten."""
    if not os.path.isdir(SCRIPTS_DIR):
        return
    os.chmod(SCRIPTS_DIR, 0o700)
    for name in os.listdir(SCRIPTS_DIR):
        path = os.path.join(SCRIPTS_DIR, name)
        if os.path.isfile(path) and not os.path.islink(path):
            os.chmod(path, 0o700)


def _script_path(name: str, ext: str) -> str:
    return os.path.join(SCRIPTS_DIR, f"{name}.{ext}")


@scripts_bp.route("/")
@login_required
def index():
    with get_db() as conn:
        script_list = conn.execute("SELECT * FROM scripts ORDER BY name").fetchall()
        jobs = conn.execute(
            "SELECT j.*, s.name as script_name FROM script_jobs j "
            "LEFT JOIN scripts s ON j.script_id = s.id ORDER BY j.name"
        ).fetchall()
        recent_logs = conn.execute(
            "SELECT l.*, j.name as job_name FROM script_logs l "
            "JOIN script_jobs j ON l.job_id = j.id "
            "ORDER BY l.started_at DESC LIMIT 20"
        ).fetchall()
    return render_template(
        "scripts/index.html",
        scripts=[dict(s) for s in script_list],
        jobs=[dict(j) for j in jobs],
        recent_logs=[_log_row(l) for l in recent_logs],
        history_keep=HISTORY_KEEP,
        scripts_dir=SCRIPTS_DIR,
        # Scripts are files in /etc, so Config changes keeps their versions
        config_history=confighistory.recording_on(),
    )


# --- Scripts ---

@scripts_bp.route("/api/scripts")
@login_required
def list_scripts():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM scripts ORDER BY name").fetchall()
    return jsonify([dict(r) for r in rows])


def _check_name(name, ext, old=None) -> str:
    """Why the script can't have this name and extension, or "". A name saved
    before names were checked may stay as it is."""
    if old and (name, ext) == (old["name"], old["extension"]):
        return ""
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        return _("the name is letters, digits, '.', '-' and '_' (up to 64)")
    if ext not in EXTENSIONS:
        return _("the language is sh, py or pl")
    return ""


@scripts_bp.route("/api/scripts", methods=["POST"])
@login_required
def create_script():
    d = request.json or {}
    if not d.get("name"):
        return jsonify({"error": _("name required")}), 400
    error = _check_name(d["name"], d.get("extension", "sh"))
    if error:
        return jsonify({"error": error}), 400
    _ensure_scripts_dir()
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO scripts (name, extension, body, description) VALUES (?, ?, ?, ?)",
                (d["name"], d.get("extension", "sh"), d.get("body", "#!/bin/bash\n"), d.get("description"))
            )
    except sqlite3.IntegrityError:
        return jsonify({"error": _("there is already a script called %(name)s", name=d['name'])}), 400
    # Write script to filesystem
    _write_script(d["name"], d.get("extension", "sh"), d.get("body", "#!/bin/bash\n"))
    return jsonify({"ok": True})


# Import: bigger files, or more of them from one folder, aren't scripts
IMPORT_MAX_SIZE = 1024 * 1024
IMPORT_MAX_FILES = 200
SHEBANG_EXT = (("python", "py"), ("perl", "pl"), ("sh", "sh"))  # sh matches bash, dash, zsh...


def _import_ext(filename: str, body: str) -> str:
    """sh, py or pl from the file's extension, else from its #! line, or ""."""
    stem, dot, ext = filename.rpartition(".")
    if dot and stem and ext.lower() in EXTENSIONS:
        return ext.lower()
    first = body.split("\n", 1)[0]
    if first.startswith("#!"):
        for word, ext in SHEBANG_EXT:
            if word in first:
                return ext
    return ""


def _import_name(filename: str, ext: str) -> str:
    stem, dot, end = filename.rpartition(".")
    name = stem if dot and stem and end.lower() == ext else filename
    name = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-.")[:64]
    return name if NAME_RE.match(name) else ""


def _import_one(filename: str, data: bytes) -> dict:
    """Saves one file as a script: {"file", "name"} or {"file", "skipped": why}."""
    result = {"file": filename}
    if len(data) > IMPORT_MAX_SIZE:
        return {**result, "skipped": _("it is larger than 1 MB")}
    try:
        body = data.decode("utf-8")
    except UnicodeDecodeError:
        body = None
    if body is None or "\0" in body:
        return {**result, "skipped": _("it is not a text file")}
    body = body.replace("\r\n", "\n")
    ext = _import_ext(filename, body)
    if not ext:
        return {**result, "skipped": _("it is not a .sh, .py or .pl file and has no #! line for one")}
    name = _import_name(filename, ext)
    if not name:
        return {**result, "skipped": _("no script name can be made from its file name")}
    try:
        with get_db() as conn:
            conn.execute("INSERT INTO scripts (name, extension, body, description) VALUES (?, ?, ?, ?)",
                         (name, ext, body, f"Imported from {filename}"))
    except sqlite3.IntegrityError:
        return {**result, "skipped": _("there is already a script called %(name)s", name=name), "taken": True}
    _write_script(name, ext, body)
    return {**result, "name": name}


@scripts_bp.route("/api/scripts/import", methods=["POST"])
@login_required
def import_scripts():
    """Saves existing scripts: files sent from the browser ({"files": [{"name",
    "body"}]}), or a file or folder on this server ({"path"}). A folder gives
    the scripts directly in it (by extension or #! line), not its subfolders."""
    d = request.json or {}
    results = []
    if d.get("path"):
        path = os.path.realpath(str(d["path"]))
        if os.path.isdir(path):
            try:
                entries = sorted((e for e in os.scandir(path) if e.is_file() and not e.name.startswith(".")),
                                 key=lambda e: e.name)
                entries = [e for e in entries if e.stat().st_size <= IMPORT_MAX_SIZE]
            except OSError as e:
                return jsonify({"error": _("can't read %(path)s: %(strerror)s", path=path, strerror=e.strerror)}), 400
            if len(entries) > IMPORT_MAX_FILES:
                return jsonify({"error": _("%(path)s has more than %(count)s files; pick the scripts' own folder", path=path, count=IMPORT_MAX_FILES)}), 400
            for e in entries:
                try:
                    with open(e.path, "rb") as f:
                        data = f.read()
                except OSError:
                    continue
                r = _import_one(e.name, data)
                # In a folder, files that aren't scripts are passed over quietly
                if "name" in r or r.get("taken"):
                    results.append(r)
        elif os.path.isfile(path):
            try:
                if os.path.getsize(path) > IMPORT_MAX_SIZE:
                    results.append({"file": path, "skipped": _("it is larger than 1 MB")})
                else:
                    with open(path, "rb") as f:
                        results.append(_import_one(os.path.basename(path), f.read()))
            except OSError as e:
                return jsonify({"error": _("can't read %(path)s: %(strerror)s", path=path, strerror=e.strerror)}), 400
        else:
            return jsonify({"error": _("%(path)s is not a file or folder", path=path)}), 400
    else:
        files = d.get("files")
        if not isinstance(files, list) or not files:
            return jsonify({"error": _("choose the scripts to import")}), 400
        if len(files) > IMPORT_MAX_FILES:
            return jsonify({"error": _("import up to %(count)s scripts at a time", count=IMPORT_MAX_FILES)}), 400
        for f in files:
            if not isinstance(f, dict) or not isinstance(f.get("body"), str):
                return jsonify({"error": _("each file needs a name and a body")}), 400
            filename = os.path.basename(str(f.get("name") or ""))
            results.append(_import_one(filename, f["body"].encode("utf-8")))
    return jsonify({"results": results, "imported": sum(1 for r in results if "name" in r)})


@scripts_bp.route("/api/scripts/<int:script_id>", methods=["PUT"])
@login_required
def update_script(script_id):
    d = request.json or {}
    with get_db() as conn:
        old = conn.execute("SELECT * FROM scripts WHERE id = ?", (script_id,)).fetchone()
    if not old:
        return jsonify({"error": _("Not found")}), 404
    name, ext = d.get("name", old["name"]), d.get("extension", old["extension"])
    error = _check_name(name, ext, old)
    if error:
        return jsonify({"error": error}), 400
    try:
        with get_db() as conn:
            conn.execute(
                "UPDATE scripts SET name=?, extension=?, body=?, description=? WHERE id=?",
                (name, ext, d.get("body", old["body"]), d.get("description", old["description"]), script_id)
            )
    except sqlite3.IntegrityError:
        return jsonify({"error": _("there is already a script called %(name)s", name=name)}), 400
    if (name, ext) != (old["name"], old["extension"]):
        # Renamed: the file under the old name would be left behind
        try:
            os.remove(_script_path(old["name"], old["extension"]))
        except OSError:
            pass
    _write_script(name, ext, d.get("body", old["body"]))
    return jsonify({"ok": True})


@scripts_bp.route("/api/scripts/<int:script_id>", methods=["DELETE"])
@login_required
def delete_script(script_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM scripts WHERE id = ?", (script_id,)).fetchone()
        if row:
            path = _script_path(row["name"], row["extension"])
            if os.path.exists(path):
                os.remove(path)
        conn.execute("DELETE FROM scripts WHERE id = ?", (script_id,))
    # Its jobs went with it (ON DELETE CASCADE)
    sync_cron()
    return jsonify({"ok": True})


@scripts_bp.route("/api/scripts/<int:script_id>/run", methods=["POST"])
@login_required
def run_script(script_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM scripts WHERE id = ?", (script_id,)).fetchone()
    if not row:
        return jsonify({"error": _("Not found")}), 404

    args = ((request.get_json(silent=True) or {}).get("args") or "").strip()
    try:
        argv = shlex.split(args) if args else []
    except ValueError as e:
        return jsonify({"error": _("Arguments: %(reason)s", reason=e)}), 400
    path = _script_path(row["name"], row["extension"])
    _write_script(row["name"], row["extension"], row["body"])
    # A task, not the request: output shows as it comes, Stop works, and there's no time limit
    return task_response(_run_with_history(
        f"Run {row['name']}", " ".join(filter(None, [row["name"], args])),
        lambda task: run_command(task, [path, *argv]), script_id=row["id"], script=row["name"], args=args))


@scripts_bp.route("/api/command", methods=["POST"])
@login_required
def run_command_once():
    """Run a one-off command as root without saving it as a script. Running
    anything as root is what this section is for, hence bash -c."""
    command = ((request.get_json(silent=True) or {}).get("command") or "").strip()
    if not command:
        return jsonify({"error": _("command required")}), 400
    first = command.splitlines()[0]
    more = len(first) > 60 or "\n" in command
    title = f"Command: {first[:60]}" + ("…" if more else "")
    return task_response(_run_with_history(title, command, lambda task: run_command(
        task, ["/bin/bash", "-c", command], cwd="/root", shown=command)))


def _run_with_history(title, command, func, script_id=None, script=None, args=None) -> str:
    """start_task(title, func), kept in command_history: what ran (a command,
    or a script's name and arguments), who ran it, its output and exit code."""
    with get_db() as conn:
        hid = conn.execute("INSERT INTO command_history (command, username, script_id, script, args) "
                           "VALUES (?, ?, ?, ?, ?)",
                           (command, session.get("username"), script_id, script, args)).lastrowid

    def run(task):
        rc = 1
        try:
            rc = func(task)
            return rc
        finally:
            output = task.text()[-HISTORY_OUTPUT:] + ("\n*** Stopped ***\n" if task.cancelled else "")
            with get_db() as conn:
                conn.execute("UPDATE command_history SET finished_at = CURRENT_TIMESTAMP, exit_code = ?, stopped = ?, "
                             "output = ? WHERE id = ?", (rc, int(task.cancelled), output, hid))
                conn.execute("DELETE FROM command_history WHERE id <= (SELECT MAX(id) FROM command_history) - ?",
                             (HISTORY_KEEP,))

    task_id = start_task(title, run)
    with get_db() as conn:
        conn.execute("UPDATE command_history SET task_id = ? WHERE id = ?", (task_id, hid))
    return task_id


@scripts_bp.route("/api/history")
@login_required
def command_history():
    """Commands and scripts run by hand, newest first, without their output."""
    with get_db() as conn:
        rows = conn.execute("SELECT id, command, username, task_id, started_at, finished_at, exit_code, "
                            "script_id, script, args, stopped "
                            "FROM command_history ORDER BY id DESC").fetchall()
    out = []
    for r in rows:
        r = dict(r)
        task = find_task(r["task_id"]) if r["task_id"] else None
        r["running"] = r["finished_at"] is None and bool(task) and not task.done
        # Not finished and no task: ThothNAS restarted while it ran
        r["lost"] = r["finished_at"] is None and not r["running"]
        out.append(r)
    return jsonify(out)


@scripts_bp.route("/api/history/<int:hid>")
@login_required
def command_history_entry(hid):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM command_history WHERE id = ?", (hid,)).fetchone()
    if not row:
        return jsonify({"error": _("Not found")}), 404
    return jsonify(dict(row))


@scripts_bp.route("/api/history/<int:hid>", methods=["DELETE"])
@login_required
def delete_command_history(hid):
    with get_db() as conn:
        conn.execute("DELETE FROM command_history WHERE id = ?", (hid,))
    return jsonify({"ok": True})


@scripts_bp.route("/api/history", methods=["DELETE"])
@login_required
def clear_command_history():
    with get_db() as conn:
        conn.execute("DELETE FROM command_history")
    return jsonify({"ok": True})


def _write_script(name: str, ext: str, body: str):
    _ensure_scripts_dir()
    path = _script_path(name, ext)
    with open(path, "w") as f:
        f.write(body)
    os.chmod(path, 0o700)


# --- Jobs ---

@scripts_bp.route("/api/jobs")
@login_required
def list_jobs():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT j.*, s.name as script_name FROM script_jobs j "
            "LEFT JOIN scripts s ON j.script_id = s.id ORDER BY j.name"
        ).fetchall()
    return jsonify([dict(r) for r in rows])


def _job_values(d) -> tuple:
    """A job runs either a saved script (with arguments) or a command line."""
    name = str(d.get("name") or "").strip()
    command = str(d.get("command") or "").strip()
    try:
        script_id = 0 if command else int(d.get("script_id") or 0)
        log_days = int(d.get("log_days") or 30)
    except (TypeError, ValueError):
        raise ValueError(_("the script and log retention must be numbers"))
    if not name:
        raise ValueError(_("enter a name"))
    if not command and not script_id:
        raise ValueError(_("choose a script or enter a command"))
    if script_id:
        with get_db() as conn:
            if not conn.execute("SELECT 1 FROM scripts WHERE id = ?", (script_id,)).fetchone():
                raise ValueError(_("no such script"))
    run_as = str(d.get("run_as") or "").strip()
    if run_as == "root":
        run_as = ""
    if run_as:
        if not USER_RE.match(run_as):
            raise ValueError(_("that is not a valid user name"))
        try:
            pwd.getpwnam(run_as)
        except KeyError:
            raise ValueError(_("there is no user called %(name)s", name=run_as))
    cron = str(d.get("cron") or "").strip()
    if cron and not valid_cron(cron):
        raise ValueError(_("the schedule is not a valid cron expression"))
    if log_days < 1:
        raise ValueError(_("keep the log for at least a day"))
    try:
        shlex.split(d.get("args") or "")
    except ValueError:
        raise ValueError(_("the arguments have an unclosed quote"))
    return (name, script_id or None, None if command else d.get("args"), command or None, run_as,
            1 if d.get("enabled", True) else 0, cron, notify_mode(d.get("email")), log_days,
            1 if d.get("catchup") else 0)


@scripts_bp.route("/api/jobs", methods=["POST"])
@login_required
def create_job():
    try:
        v = _job_values(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        conn.execute(
            "INSERT INTO script_jobs (name, script_id, args, command, run_as, enabled, cron, email, log_days, "
            "catchup) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", v)
    sync_cron()
    return jsonify({"ok": True})


@scripts_bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
@login_required
def update_job(job_id):
    try:
        v = _job_values(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        conn.execute(
            "UPDATE script_jobs SET name=?, script_id=?, args=?, command=?, run_as=?, enabled=?, cron=?, email=?, "
            "log_days=?, catchup=? "
            "WHERE id=?", (*v, job_id))
    sync_cron()
    return jsonify({"ok": True})


@scripts_bp.route("/api/jobs/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM script_jobs WHERE id = ?", (job_id,))
    sync_cron()
    return jsonify({"ok": True})


def _load_job(job_id):
    with get_db() as conn:
        job = conn.execute(
            "SELECT j.*, s.name as script_name, s.extension, s.body "
            "FROM script_jobs j LEFT JOIN scripts s ON j.script_id = s.id WHERE j.id = ?", (job_id,)
        ).fetchone()
    return dict(job) if job else None


def _as_user(run_as: str) -> dict:
    """subprocess.run() options that run as run_as ("" = root) with the
    environment cron would give it."""
    pw = pwd.getpwnam(run_as or "root")
    env = {"HOME": pw.pw_dir, "USER": pw.pw_name, "LOGNAME": pw.pw_name, "SHELL": pw.pw_shell or "/bin/sh",
           "PATH": "/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin" if pw.pw_uid == 0
           else "/usr/local/bin:/usr/bin:/bin", "LANG": os.environ.get("LANG", "C.UTF-8")}
    opts = {"env": env, "cwd": pw.pw_dir if os.path.isdir(pw.pw_dir) else "/"}
    if pw.pw_uid != 0:
        opts.update(user=pw.pw_uid, group=pw.pw_gid, extra_groups=os.getgrouplist(pw.pw_name, pw.pw_gid))
    return opts


def _run_job_process(job, timeout, write=None) -> tuple:
    """(rc, stdout, stderr). Another user can't read SCRIPTS_DIR's copy (it is
    root's alone), so it gets a private copy of the script for the run."""
    def fail(rc, message):
        if write:
            write(message + "\n")
        return rc, "", message

    run_as = job.get("run_as") or ""
    try:
        opts = _as_user(run_as)
    except KeyError:
        return fail(1, f"There is no user called {run_as} any more")
    tmp = None
    if job.get("command"):
        cmd = ["/bin/bash", "-c", job["command"]]
    else:
        if not job.get("script_name"):
            return fail(1, "The job's script was deleted")
        _write_script(job["script_name"], job["extension"], job["body"])
        path = _script_path(job["script_name"], job["extension"])
        if run_as:
            fd, tmp = tempfile.mkstemp(prefix=f"tn-job-{job['id']}-", suffix=f".{job['extension']}")
            with os.fdopen(fd, "w") as f:
                f.write(job["body"])
            os.chown(tmp, opts["user"], opts["group"])
            os.chmod(tmp, 0o700)
            path = tmp
        args = job["args"] or ""
        cmd = [path] + shlex.split(args) if args else [path]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                text=True, errors="replace", start_new_session=True, **opts)
    except OSError as e:
        if tmp:
            os.unlink(tmp)
        return fail(126, str(e))
    # The Run button's task: Stop reaches the job, and the output shows as it comes
    attach(proc)
    stdout, stderr = [], []

    def pump(stream, into):
        for line in stream:
            into.append(line)
            if write:
                write(line)

    readers = [threading.Thread(target=pump, args=(proc.stdout, stdout), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, stderr), daemon=True)]
    for t in readers:
        t.start()
    timed_out = False
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        rc = proc.wait()
    finally:
        detach(proc)
        if tmp:
            os.unlink(tmp)
    # A child left in the background can keep the pipes open; don't wait on it for ever
    for t in readers:
        t.join(5)
    if timed_out:
        stopped = f"Stopped after {timeout // 60} minutes\n"
        if write:
            write(stopped)
        return 124, "".join(stdout), "".join(stderr) + stopped
    return rc, "".join(stdout), "".join(stderr)


def execute_job(job, timeout, write=None) -> dict:
    """Run a job: log the run, drop logs older than log_days and notify as
    the job says. The Run button and cron both come here. write gets the
    output as it comes (stdout and stderr together)."""
    started = datetime.utcnow()
    rc, stdout, stderr = _run_job_process(job, timeout, write)
    # Only the Run button's task has a Stop button; cron's runs have no task
    task = current_task()
    stopped = bool(task and task.cancelled)
    output = stdout + (("\n--- STDERR ---\n" + stderr) if stderr else "")
    with get_db() as conn:
        conn.execute(
            "INSERT INTO script_logs (job_id, started_at, finished_at, exit_code, stopped, output) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (job["id"], started, datetime.utcnow(), rc, int(stopped), output)
        )
        conn.execute("DELETE FROM script_logs WHERE job_id = ? AND started_at < datetime('now', ?)",
                     (job["id"], f"-{int(job['log_days'] or 30)} days"))
    mode = notify_mode(job["email"])
    # Someone pressing Stop isn't a failure to be told about
    if mode == "always" or (mode == "onerror" and rc and not stopped):
        result = "STOPPED" if stopped else "OK" if rc == 0 else f"FAILED ({rc})"
        notify.send("job", f"Script job '{job['name']}' {result}", output,
                    level="warning" if stopped else "error" if rc else "info")
    return {"ok": rc == 0, "rc": rc, "stdout": stdout, "stderr": stderr}


def run_scheduled(job_id, write) -> int:
    job = _load_job(job_id)
    if not job:
        write(f"Script job {job_id} not found\n")
        return 1
    res = execute_job(job, JOB_TIMEOUT)
    write(res["stdout"] + res["stderr"])
    return res["rc"]


def cron_jobs() -> list:
    """[(cron, job id)] for sync_cron()."""
    with get_db() as conn:
        rows = conn.execute("SELECT id, cron FROM script_jobs WHERE enabled = 1 AND COALESCE(cron, '') != ''").fetchall()
    return [(r["cron"], r["id"]) for r in rows if valid_cron(r["cron"])]


@scripts_bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
@login_required
def run_job(job_id):
    job = _load_job(job_id)
    if not job:
        return jsonify({"error": _("Job not found")}), 404
    # No time limit: it's a task, so Stop ends it (cron's runs keep JOB_TIMEOUT)
    return task_response(start_task(f"Job: {job['name']}",
                                    lambda task: execute_job(job, None, task.write)["rc"]))


# --- Logs ---

def _log_row(row) -> dict:
    """A run for the page: when it started, to the second, and how long it took."""
    r = dict(row)
    try:
        took = datetime.fromisoformat(str(r["finished_at"])) - datetime.fromisoformat(str(r["started_at"]))
        r["duration"] = str(timedelta(seconds=max(0, round(took.total_seconds()))))
    except ValueError:   # still running, or stopped by a restart
        r["duration"] = ""
    r["started_at"] = str(r["started_at"])[:19]
    return r


@scripts_bp.route("/api/logs")
@login_required
def list_logs():
    job_id = request.args.get("job_id", type=int)
    with get_db() as conn:
        if job_id:
            rows = conn.execute(
                "SELECT l.*, j.name as job_name FROM script_logs l "
                "JOIN script_jobs j ON l.job_id = j.id WHERE l.job_id = ? ORDER BY l.started_at DESC LIMIT 100",
                (job_id,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT l.*, j.name as job_name FROM script_logs l "
                "JOIN script_jobs j ON l.job_id = j.id ORDER BY l.started_at DESC LIMIT 100"
            ).fetchall()
    return jsonify([_log_row(r) for r in rows])


@scripts_bp.route("/api/logs/<int:log_id>")
@login_required
def get_log(log_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM script_logs WHERE id = ?", (log_id,)).fetchone()
    if not row:
        return jsonify({"error": _("Not found")}), 404
    return jsonify(dict(row))


@scripts_bp.route("/api/logs/<int:log_id>", methods=["DELETE"])
@login_required
def delete_log(log_id):
    with get_db() as conn:
        conn.execute("DELETE FROM script_logs WHERE id = ?", (log_id,))
    return jsonify({"ok": True})

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    with get_db() as conn:
        rows = conn.execute("SELECT name, extension, body FROM scripts").fetchall()
    for r in rows:
        _write_script(r["name"], r["extension"], r["body"])
    write(f"{len(rows)} scripts written to {SCRIPTS_DIR}\n")
    return 0


register_apply("scripts", restore_apply, "services", feature=None)


def _mentions(folder):
    """Scripts and scheduled runs that name folder: code isn't rewritten
    when a folder moves, only listed."""
    pattern = svc.mentions_re(folder)
    with get_db() as conn:
        scripts = conn.execute("SELECT name, body FROM scripts ORDER BY name").fetchall()
        jobs = conn.execute("SELECT name, args FROM script_jobs ORDER BY name").fetchall()
    return ([(f"script {r['name']}", "its text") for r in scripts if pattern.search(r["body"] or "")]
            + [(f"scheduled run {r['name']}", "its arguments") for r in jobs if pattern.search(r["args"] or "")])


svc.register_mentions("Scripts", "/scripts/", _mentions)
