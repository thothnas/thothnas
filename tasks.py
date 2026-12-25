#!/usr/bin/env python3
"""Background task runner for long-running commands (clone, backup, pull...)"""

import os
import uuid
import collections
import time
import signal
import logging
import threading
import subprocess
from typing import Callable, Optional

from flask import Blueprint, has_request_context, jsonify, request, session

from auth import for_users, is_admin, login_required
from modules.errors import record

logger = logging.getLogger(__name__)
# Regular users see only the tasks they started
tasks_bp = for_users(Blueprint("tasks", __name__))

# Output past these is left out from the middle, so the end (totals, the
# error, the exit code) is always there
_HEAD_OUTPUT = 1024 * 1024
_TAIL_OUTPUT = 7 * 1024 * 1024
_KEEP_SECONDS = 3600

_tasks = {}
_lock = threading.Lock()
# The task whose function is running on this thread, so helpers that start
# processes (run_command, run_playbook) can hand them to the Stop button.
_local = threading.local()


class Task:
    def __init__(self, title):
        self.id = uuid.uuid4().hex
        self.title = title
        self.head = []
        self.head_size = 0
        self.tail = collections.deque()
        self.tail_size = 0
        self.total = 0
        self.done = False
        self.rc = None
        self.started = time.time()
        self.finished = None
        self.proc = None
        self.cancelled = False
        # Progress bars shown above the output, by key (see set_progress)
        self.progress = {}
        self.username = session.get("username") if has_request_context() else None

    def write(self, text):
        if not text:
            return
        with _lock:
            self.total += len(text)
            if self.head_size < _HEAD_OUTPUT:
                part = text[:_HEAD_OUTPUT - self.head_size]
                self.head.append(part)
                self.head_size += len(part)
                text = text[len(part):]
            if text:
                self.tail.append(text)
                self.tail_size += len(text)
                while self.tail_size > _TAIL_OUTPUT:
                    extra = self.tail_size - _TAIL_OUTPUT
                    first = self.tail.popleft()
                    if len(first) > extra:
                        self.tail.appendleft(first[extra:])
                    self.tail_size -= min(len(first), extra)

    def set_progress(self, key, **fields):
        """Add or update a progress bar shown above the output. Fields: label,
        current and total (total 0 when not known yet), bytes (they count
        bytes), status and note (short texts), state (running, done, failed)."""
        with _lock:
            self.progress.setdefault(key, {"key": key}).update(fields)

    def read(self, offset=0):
        """The output from offset on, and the offset to ask for next. Offsets
        count everything written, so a reader that falls into the part left
        out gets a note in its place."""
        with _lock:
            parts = []
            if offset < self.head_size:
                parts.append("".join(self.head)[offset:])
                offset = self.head_size
            start = self.total - self.tail_size
            if offset < start:
                gap = start - offset
                size = f"{gap / 1048576:.1f} MB" if gap >= 1048576 else f"{max(1, gap // 1024)} KB"
                parts.append(f"\n[... {size} of output left out ...]\n")
                offset = start
            parts.append("".join(self.tail)[offset - start:])
            return "".join(parts), self.total

    def text(self):
        return self.read()[0]


def _cleanup():
    now = time.time()
    with _lock:
        for tid in [t.id for t in _tasks.values()
                    if t.done and t.finished and now - t.finished > _KEEP_SECONDS]:
            _tasks.pop(tid, None)


def running() -> list:
    """The tasks not finished yet, whoever started them."""
    with _lock:
        return [t for t in _tasks.values() if not t.done]


def current_task():
    return getattr(_local, "task", None)


def _stop(proc):
    """SIGTERM the process group (ansible and apt start children of their own),
    then SIGKILL whatever is still there 10 seconds later."""
    def send(sig):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:
            proc.send_signal(sig)
    send(signal.SIGTERM)
    threading.Timer(10, lambda: proc.poll() is None and send(signal.SIGKILL)).start()


def attach(proc):
    """Let the current task's Stop button reach proc. Start proc with
    start_new_session=True so its children are stopped too."""
    task = current_task()
    if task:
        task.proc = proc
        if task.cancelled:
            _stop(proc)


def detach(proc):
    task = current_task()
    if task and task.proc is proc:
        task.proc = None


def run_command(task, cmd, cwd=None, env=None, timeout=None, shown=None, lines=None, pass_fds=(), no_input=False):
    """Run cmd (list) inside a task, streaming merged stdout/stderr. Returns rc.
    shown replaces the command line printed first (bash -c is noise there).
    lines, when given, gets each output line and returns the text to show in
    its place (None for nothing), so machine output can become progress bars.
    pass_fds: file descriptors the command keeps (such as a directory it
    reaches as /proc/self/fd/N). no_input gives it an empty pipe for stdin
    instead of the server's /dev/null: some tools (bcachefs) take /dev/null
    to mean "started by init" and wait for a passphrase with no timeout."""
    if getattr(task, "cancelled", False):
        return 130
    task.write(f"$ {shown or ' '.join(cmd)}\n")
    try:
        proc = subprocess.Popen(
            cmd, cwd=cwd, env=env, text=True, bufsize=1, start_new_session=True, pass_fds=pass_fds,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.PIPE if no_input else None,
        )
        if no_input:
            proc.stdin.close()
    except FileNotFoundError:
        task.write(f"Command not found: {cmd[0]}\n")
        return 127
    except Exception as e:
        task.write(f"{e}\n")
        return 1
    task.proc = proc
    if getattr(task, "cancelled", False):
        _stop(proc)
    deadline = time.time() + timeout if timeout else None
    for line in proc.stdout:
        task.write(lines(line) if lines else line)
        if deadline and time.time() > deadline:
            _stop(proc)
            task.write("\n*** Timed out ***\n")
            break
    rc = proc.wait()
    task.proc = None
    return rc


def start_task(title: str, func: Callable[[Task], Optional[int]]) -> str:
    """Run func(task) in a background thread. func returns an exit code (0 = ok)."""
    _cleanup()
    task = Task(title)
    with _lock:
        _tasks[task.id] = task
    # The system's own work: an administrator's, a cron job's, or what a role
    # (modules/roles.py) let someone start, such as an operator's backup run. A
    # regular user's own file work runs as them and can't change /etc. Decided
    # here, while the request that started it is known
    system_work = not task.username or is_admin(task.username)
    if not system_work and has_request_context():
        from modules import roles
        system_work = bool(roles.level(task.username, request.blueprint))

    def runner():
        _local.task = task
        if system_work:
            from modules.confighistory import recording
            history = recording(task.title, "task", task.username)
        else:
            from contextlib import nullcontext
            history = nullcontext()
        try:
            with history:
                rc = func(task)
            task.rc = 0 if rc is None else rc
        except Exception as e:
            logger.exception("Task %s failed", title)
            task.write(f"\n*** ERROR: {e} ***\n")
            task.rc = 1
        if task.cancelled:
            task.rc = task.rc or 130
            task.write("\n*** Stopped ***\n")
        elif task.rc != 0:
            task.write(f"\n*** Exit code {task.rc} ***\n")
            # The last thing it printed before the exit code is usually the error.
            # A regular user's failed file work isn't the NAS's error.
            lines = [ln for ln in task.text().splitlines() if ln.strip()]
            if system_work:
                record("task", task.title, lines[-2] if len(lines) > 1 else lines[-1], "\n".join(lines),
                       username=task.username)
        task.finished = time.time()
        task.done = True

    threading.Thread(target=runner, daemon=True).start()
    return task.id


def start_command(title, cmd, cwd=None, env=None, timeout=None) -> str:
    """Shortcut: run a single command as a background task."""
    return start_task(title, lambda t: run_command(t, cmd, cwd=cwd, env=env, timeout=timeout))


def find_task(task_id) -> Optional[Task]:
    return _tasks.get(task_id)


def task_response(task_id):
    return jsonify({"ok": True, "task": task_id})


def _visible(task) -> bool:
    return task is not None and (task.username == session.get("username") or is_admin())


@tasks_bp.route("/api/<task_id>")
@login_required
def get_task(task_id):
    task = _tasks.get(task_id)
    if not _visible(task):
        return jsonify({"error": "Task not found"}), 404
    text, offset = task.read(max(0, request.args.get("offset", 0, type=int)))
    with _lock:
        progress = [dict(p) for p in task.progress.values()]
    return jsonify({
        "id": task.id,
        "title": task.title,
        "output": text,
        "offset": offset,
        "done": task.done,
        "rc": task.rc,
        "cancelled": task.cancelled,
        "progress": progress,
    })


@tasks_bp.route("/api/<task_id>/cancel", methods=["POST"])
@login_required
def cancel_task(task_id):
    task = _tasks.get(task_id)
    if not _visible(task):
        return jsonify({"error": "Task not found"}), 404
    if not task.done and not task.cancelled:
        # The flag also keeps run_command/run_playbook from starting the next step
        task.cancelled = True
        task.write("\n*** Stopping... ***\n")
        if task.proc:
            _stop(task.proc)
    return jsonify({"ok": True})


@tasks_bp.route("/api/")
@login_required
def list_tasks():
    _cleanup()
    return jsonify([
        {"id": t.id, "title": t.title, "done": t.done, "rc": t.rc, "started": t.started,
         "finished": t.finished, "cancelled": t.cancelled}
        for t in sorted(_tasks.values(), key=lambda t: t.started, reverse=True) if _visible(t)
    ])
