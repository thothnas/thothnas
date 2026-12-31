# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Shared setup for the unit tests: a throwaway database, a Flask app with a
section's blueprint, a logged-in client, and tasks run in place.

Import it before any ThothNAS module: it points the database at a scratch
file first, so nothing touches /etc/thothnas.db.

    import support                      # noqa: F401 (first)
    from modules import nfs
    app = support.make_app((nfs.nfs_bp, "/nfs"))
    with support.InlineTasks(nfs) as tasks:
        support.client(app).post("/nfs/api/exports", json={...})
        tasks.last.text()
"""

import atexit
import os
import shutil
import sys
import tempfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if REPO not in sys.path:
    sys.path.insert(0, REPO)

import db  # noqa: E402
import i18n  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-unit-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from flask import Flask  # noqa: E402

import tasks  # noqa: E402

import subprocess  # noqa: E402

# A unit test never changes the machine it runs on. One that reached the real
# systemctl (a helper not stubbed) would mask or stop this machine's units, or
# ask for a password at a terminal; it fails instead. Asking is fine.
SYSTEMCTL_READS = {"is-enabled", "is-active", "is-failed", "is-system-running", "show", "status", "cat",
                   "list-units", "list-unit-files", "list-timers", "list-dependencies", "get-default"}
_RealPopen = subprocess.Popen


class _GuardedPopen(_RealPopen):
    def __init__(self, args, *a, **kw):
        cmd = [str(x) for x in args] if isinstance(args, (list, tuple)) else str(args).split()
        if cmd and os.path.basename(cmd[0]) == "systemctl":
            verb = next((x for x in cmd[1:] if not x.startswith("-")), "")
            if verb not in SYSTEMCTL_READS:
                raise AssertionError(f"a unit test ran the real {' '.join(cmd)}: stub it")
        super().__init__(args, *a, **kw)


subprocess.Popen = _GuardedPopen


def make_app(*blueprints):
    """A Flask app with each (blueprint, url_prefix) registered."""
    app = Flask("thothnas-test", template_folder=os.path.join(REPO, "templates"),
                static_folder=os.path.join(REPO, "static"))
    app.secret_key = "test"
    i18n.init_app(app)
    for bp, prefix in blueprints:
        app.register_blueprint(bp, url_prefix=prefix)
    return app


def client(app, user="admin"):
    """A test client logged in as user (login_required only; the access
    check and session ids are app.py's and tested in test_websecurity)."""
    c = app.test_client()
    with c.session_transaction() as s:
        s["username"] = user
    return c


def token_sessions(app):
    """Hook up app.py's API token part of the session interface: a request
    with "Authorization: Bearer tn_..." gets its token's session, no cookie."""
    import auth
    from flask import request
    from flask.sessions import SecureCookieSessionInterface

    class Sessions(SecureCookieSessionInterface):
        def open_session(self, app, req):
            token = auth.token_session(req.environ, req.path)
            if token is not None:
                return self.session_class(token)
            return super().open_session(app, req)

        def save_session(self, app, sess, response):
            if auth.bearer(request.environ) is not None:
                return
            return super().save_session(app, sess, response)
    app.session_interface = Sessions()
    return app


def installed(test, value=True):
    """For the rest of test: every optional feature counts as installed (or
    none, with value=False), so guard_blueprint lets the section's routes in
    without asking dpkg."""
    import features
    p = mock.patch.object(features, "is_installed", return_value=value)
    p.start()
    test.addCleanup(p.stop)


def scratch(name=""):
    """A new empty folder for one test."""
    return tempfile.mkdtemp(prefix=name, dir=TMP)


def usb_disks(test, *names):
    """For the rest of test: a scratch /sys/class/block where the disks named
    (sdb, and its partitions sdb1...) are on a USB port and any other is on a
    SATA controller, so the USB rule (modules/blockdev.py) doesn't depend on
    the disks of the machine the tests run on."""
    from modules import blockdev
    root = scratch("sys-")
    cls = os.path.join(root, "class", "block")
    os.makedirs(cls)
    for name in names:
        disk = name.rstrip("0123456789") if not name.startswith("nvme") else name
        where = os.path.join(root, "devices", "pci0000:00", "usb2", "2-1", "2-1:1.0", "host9", "block", disk)
        os.makedirs(os.path.join(where, name) if name != disk else where, exist_ok=True)
        os.symlink(os.path.join(where, name) if name != disk else where, os.path.join(cls, name))
    p = mock.patch.object(blockdev, "SYS_BLOCK", cls)
    p.start()
    test.addCleanup(p.stop)


def clear(*tables):
    """Empty tables, whatever refers to them (foreign keys aren't checked)."""
    with db.get_db() as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        for t in tables:
            conn.execute(f'DELETE FROM "{t}"')


class InlineTasks:
    """Within the block, start_task in the given modules runs the task's
    work straight away, in this thread, so a test sees what it did as soon
    as the request returns. .ran holds the finished tasks, .last the newest."""

    def __init__(self, *modules):
        self.modules = modules
        self.ran = []
        self._patches = []

    def start(self, title, func):
        task = tasks.Task(title)
        tasks._tasks[task.id] = task
        rc = func(task)
        task.rc = 0 if rc is None else rc
        task.done = True
        self.ran.append(task)
        return task.id

    @property
    def last(self):
        return self.ran[-1]

    def __enter__(self):
        for m in self.modules:
            p = mock.patch.object(m, "start_task", self.start)
            p.start()
            self._patches.append(p)
        return self

    def __exit__(self, *exc):
        for p in self._patches:
            p.stop()
        return False


class FakeRun:
    """A stand-in for subprocess.run: answers the commands in table (first
    word or whole argument list → (returncode, stdout, stderr)) and records
    every call in .calls. An unknown command fails the test."""

    def __init__(self, table=None, default=None):
        self.table = table or {}
        self.default = default
        self.calls = []

    def __call__(self, cmd, *args, **kw):
        cmd = list(cmd)
        self.calls.append(cmd)
        answer = self.table.get(tuple(cmd), self.table.get(cmd[0], self.default))
        if answer is None:
            raise AssertionError(f"unexpected command: {cmd}")
        if callable(answer):
            answer = answer(cmd, kw)
        rc, out, err = answer
        text = kw.get("text") or kw.get("universal_newlines")
        return mock.Mock(returncode=rc, stdout=out if text else out.encode(),
                         stderr=err if text else err.encode())

    def ran(self, first):
        return [c for c in self.calls if c[0] == first]
