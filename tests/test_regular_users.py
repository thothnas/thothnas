#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for regular users, people who sign in without being in the
administrators group (auth.py): which accounts may sign in, the check that
keeps them to the pages marked for_users, their own tasks and share links,
and the folders the file browser lets them open. Runs without root against
a throwaway database:

    python3 tests/test_regular_users.py

As root it also checks modules/asuser.py, the switch to a user's file
permissions, for real (the other tests are skipped then only if they need
to be).
"""

import atexit
import json
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-regular-users-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from flask import Blueprint, Flask, jsonify  # noqa: E402
from werkzeug.exceptions import HTTPException  # noqa: E402

import auth  # noqa: E402
import tasks  # noqa: E402
from modules import asuser, filebrowser, sharelinks  # noqa: E402

ADMINS = {"alice"}


def admin_patch():
    return mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS)


def logged_in(client, user):
    with client.session_transaction() as s:
        s["username"] = user


class Accounts(unittest.TestCase):
    def pw(self, uid, shell):
        return mock.patch.object(auth.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=uid, pw_shell=shell))

    def test_account_error(self):
        with mock.patch.object(auth, "_login_defs", return_value={}):
            with self.pw(1001, "/bin/bash"):
                self.assertIsNone(auth.account_error("bob"))
            with self.pw(999, "/bin/bash"):
                self.assertEqual(auth.account_error("bob"), "a system account")
            with self.pw(65534, "/bin/bash"):
                self.assertEqual(auth.account_error("bob"), "a system account")
            for shell in ("/usr/sbin/nologin", "/bin/false", ""):
                with self.pw(1001, shell):
                    self.assertEqual(auth.account_error("bob"), "no login shell")
        with mock.patch.object(auth, "_login_defs", return_value={"UID_MIN": 500}), self.pw(600, "/bin/sh"):
            self.assertIsNone(auth.account_error("bob"))
        with mock.patch.object(auth.pwd, "getpwnam", side_effect=KeyError):
            self.assertEqual(auth.account_error("nobody-here"), "no such account")

    def test_check_login(self):
        app = Flask(__name__)
        why = {"bob": "no login shell", "carol": None}
        with app.test_request_context(), admin_patch(), \
                mock.patch.object(auth, "pam_authenticate", return_value=True), \
                mock.patch.object(auth, "account_error", side_effect=lambda u: why.get(u)) as acct, \
                mock.patch.object(auth, "get_config", return_value=SimpleNamespace(allowed_group="thothnas", user_logins=True)):
            # Administrators aren't held to the account rules
            self.assertIsNone(auth.check_login("alice", "pw"))
            acct.assert_not_called()
            self.assertEqual(auth.check_login("bob", "pw"), auth.LOGIN_FAILED)
            self.assertIsNone(auth.check_login("carol", "pw"))
            self.assertEqual(auth.check_login("root", "pw"), "Root login is not permitted.")
        with app.test_request_context(), admin_patch(), \
                mock.patch.object(auth, "pam_authenticate", return_value=True), \
                mock.patch.object(auth, "account_error", return_value=None), \
                mock.patch.object(auth, "get_config",
                                  return_value=SimpleNamespace(allowed_group="thothnas", user_logins=False)):
            # Turned off: administrators only
            self.assertIsNone(auth.check_login("alice", "pw"))
            self.assertEqual(auth.check_login("carol", "pw"), auth.LOGIN_FAILED)


def guard_app():
    app = Flask(__name__)
    app.secret_key = "test"
    admin_bp = Blueprint("adm", __name__)
    users_bp = auth.for_users(Blueprint("usr", __name__))

    @admin_bp.route("/")
    @auth.login_required
    def page():
        return "admin page"

    @admin_bp.route("/api/x", methods=["GET", "POST"])
    @auth.login_required
    def admin_api():
        return jsonify({"ok": True})

    @admin_bp.route("/api/open")
    @auth.login_required
    @auth.for_users
    def opened():
        return jsonify({"ok": True})

    @users_bp.route("/api/x")
    @auth.login_required
    def users_api():
        return jsonify({"ok": True})

    @users_bp.route("/api/settings", methods=["PUT"])
    @auth.login_required
    @auth.admin_required
    def users_admin_only():
        return jsonify({"ok": True})

    app.register_blueprint(auth.auth_bp)
    app.register_blueprint(admin_bp, url_prefix="/adm")
    app.register_blueprint(users_bp, url_prefix="/usr")
    app.before_request(auth.check_access)
    return app


class Guard(unittest.TestCase):
    def setUp(self):
        self.app = guard_app()
        for p in (admin_patch(), mock.patch.object(auth, "render_template", return_value="forbidden page"),
                  mock.patch.object(auth, "get_config", return_value=SimpleNamespace(allowed_group="thothnas", user_logins=True))):
            p.start()
            self.addCleanup(p.stop)

    def test_regular_user(self):
        c = self.app.test_client()
        logged_in(c, "bob")
        r = c.get("/adm/api/x")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.get_json()["error"], "only administrators can do this")
        self.assertEqual(c.post("/adm/api/x").status_code, 403)
        r = c.get("/adm/")
        self.assertEqual((r.status_code, r.get_data(as_text=True)), (403, "forbidden page"))
        self.assertEqual(c.get("/adm/api/open").status_code, 200)
        self.assertEqual(c.get("/usr/api/x").status_code, 200)
        self.assertEqual(c.put("/usr/api/settings").status_code, 403)

    def test_administrator(self):
        c = self.app.test_client()
        logged_in(c, "alice")
        for method, url in (("get", "/adm/"), ("get", "/adm/api/x"), ("post", "/adm/api/x"),
                            ("get", "/usr/api/x"), ("put", "/usr/api/settings")):
            self.assertEqual(getattr(c, method)(url).status_code, 200, url)

    def test_user_logins_off(self):
        """Turning user logins off signs out regular users who are signed in."""
        with mock.patch.object(auth, "get_config",
                               return_value=SimpleNamespace(allowed_group="thothnas", user_logins=False)):
            c = self.app.test_client()
            logged_in(c, "bob")
            self.assertEqual(c.get("/usr/api/x").status_code, 401)
            self.assertEqual(c.get("/usr/api/x").status_code, 302)   # signed out now: login_required
            logged_in(c, "bob")
            r = c.get("/adm/")
            self.assertEqual(r.status_code, 302)
            self.assertIn("/login", r.headers["Location"])
            a = self.app.test_client()
            logged_in(a, "alice")
            self.assertEqual(a.get("/adm/api/x").status_code, 200)

    def test_not_logged_in(self):
        # login_required answers, not the check
        self.assertEqual(self.app.test_client().get("/adm/api/x").status_code, 302)

    def test_marked_sections(self):
        import appearance  # noqa: F401
        from modules import guide, twofactor  # noqa: F401
        for name in ("filebrowser", "sharelinks", "tasks", "twofactor", "appearance", "guide"):
            self.assertIn(name, auth._USER_BLUEPRINTS)
        from modules import settings, users, terminal
        self.assertNotIn(users.users_bp.name, auth._USER_BLUEPRINTS)
        self.assertNotIn(terminal.terminal_bp.name, auth._USER_BLUEPRINTS)
        self.assertNotIn(settings.settings_bp.name, auth._USER_BLUEPRINTS)
        # The Settings page's own parts only
        self.assertTrue(settings.index._for_users)
        self.assertTrue(settings.change_password._for_users)
        self.assertFalse(hasattr(settings.put_server, "_for_users"))
        self.assertFalse(sharelinks.put_settings._for_users)


class Tasks(unittest.TestCase):
    def test_own_tasks_only(self):
        app = Flask(__name__)
        app.secret_key = "test"
        app.register_blueprint(tasks.tasks_bp, url_prefix="/tasks")
        mine, theirs = tasks.Task("mine"), tasks.Task("theirs")
        mine.username, theirs.username = "bob", "alice"
        for t in (mine, theirs):
            t.done = True
            tasks._tasks[t.id] = t
        self.addCleanup(lambda: [tasks._tasks.pop(t.id, None) for t in (mine, theirs)])
        with admin_patch(), mock.patch.object(auth, "get_config", return_value=SimpleNamespace(allowed_group="g")):
            c = app.test_client()
            logged_in(c, "bob")
            self.assertEqual([t["id"] for t in c.get("/tasks/api/").get_json()], [mine.id])
            self.assertEqual(c.get(f"/tasks/api/{theirs.id}").status_code, 404)
            self.assertEqual(c.post(f"/tasks/api/{theirs.id}/cancel").status_code, 404)
            self.assertEqual(c.get(f"/tasks/api/{mine.id}").status_code, 200)
            a = app.test_client()
            logged_in(a, "alice")
            self.assertLessEqual({mine.id, theirs.id}, {t["id"] for t in a.get("/tasks/api/").get_json()})


class ShareLinks(unittest.TestCase):
    def setUp(self):
        with db.get_db() as conn:
            conn.execute("DELETE FROM share_links")
            for token, creator in (("a" * 22, "alice"), ("b" * 22, "bob")):
                conn.execute("INSERT INTO share_links (token, path, type, creator, created, expires, password, "
                             "maxdownloads, comment) VALUES (?, '/srv/x', 'file', ?, 0, 0, '', 0, '')", (token, creator))
        self.app = Flask(__name__)
        self.app.secret_key = "test"
        self.app.register_blueprint(sharelinks.sharelinks_bp, url_prefix="/sharelinks")
        for p in (admin_patch(), mock.patch.object(sharelinks, "write_export"),
                  mock.patch.object(sharelinks.svc, "active", return_value=False),
                  mock.patch.object(auth, "get_config", return_value=SimpleNamespace(allowed_group="g"))):
            p.start()
            self.addCleanup(p.stop)

    def test_creator_creds(self):
        with mock.patch.object(sharelinks, "creds_for",
                               return_value=asuser.Creds("bob", 1001, 1001, (100, 1001))):
            self.assertIsNone(sharelinks._creator_creds("alice"))
            self.assertEqual(sharelinks._creator_creds("bob"), {"uid": 1001, "gids": [100, 1001]})
        with mock.patch.object(sharelinks, "creds_for", side_effect=KeyError):
            self.assertIs(sharelinks._creator_creds("gone"), False)

    def test_own_links_only(self):
        c = self.app.test_client()
        logged_in(c, "bob")
        st = c.get("/sharelinks/api/state").get_json()
        self.assertEqual([l["creator"] for l in st["links"]], ["bob"])
        self.assertEqual(set(st["settings"]), {"enabled"})
        self.assertEqual(c.delete(f"/sharelinks/api/links/{'a' * 22}").status_code, 404)
        self.assertEqual(c.delete(f"/sharelinks/api/links/{'b' * 22}").status_code, 200)
        a = self.app.test_client()
        logged_in(a, "alice")
        self.assertEqual([l["creator"] for l in a.get("/sharelinks/api/state").get_json()["links"]], ["alice"])


class ShareLinkExport(unittest.TestCase):
    """The export holds each creator's access as it was when written, so it's
    written again when that changes, and left alone when it hasn't."""

    def setUp(self):
        tmp = tempfile.mkdtemp(dir=TMP)
        self.export = os.path.join(tmp, "links.json")
        self.shared = os.path.join(tmp, "x")
        open(self.shared, "w").close()
        with db.get_db() as conn:
            conn.execute("DELETE FROM share_links")
            conn.execute("INSERT INTO share_links (token, path, type, creator, created, expires, password, "
                         "maxdownloads, comment) VALUES (?, ?, 'file', 'alice', 0, 0, '', 0, '')",
                         ("a" * 22, self.shared))
        sharelinks.svc.save_settings(sharelinks.PREFIX, {"enabled": "1"})
        self.admins = {"alice"}
        for p in (mock.patch.object(sharelinks, "SHARE_DIR", tmp), mock.patch.object(sharelinks, "EXPORT_FILE", self.export),
                  mock.patch.object(sharelinks, "shareable", return_value=""),
                  mock.patch.object(sharelinks, "creds_for", return_value=asuser.Creds("alice", 1000, 1000, (1000,))),
                  mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in self.admins),
                  mock.patch.object(auth, "get_config", return_value=SimpleNamespace(allowed_group="g"))):
            p.start()
            self.addCleanup(p.stop)

    def creds(self):
        with open(self.export) as f:
            return json.load(f)["links"]["a" * 22]["creds"]

    def test_demoted_creator_loses_root_view(self):
        sharelinks.write_export()
        self.assertIsNone(self.creds(), "an administrator's link reads as root")
        ino = os.stat(self.export).st_ino
        sharelinks.write_export()
        self.assertEqual(os.stat(self.export).st_ino, ino, "unchanged: not rewritten, so the server doesn't reload")
        self.admins.clear()
        sharelinks.write_export()
        self.assertEqual(self.creds(), {"uid": 1000, "gids": [1000]})

    def test_deleted_creator_link_stops_at_once(self):
        sharelinks.write_export()
        with mock.patch.object(sharelinks, "creds_for", side_effect=KeyError):
            self.admins.clear()
            notes, _ = sharelinks.svc.forget_account("user", "alice")
        with open(self.export) as f:
            self.assertEqual(json.load(f)["links"], {})
        self.assertIn("1 share link made by alice deleted.", notes)
        # An account made later with the same name doesn't bring the link back
        sharelinks.write_export()
        with open(self.export) as f:
            self.assertEqual(json.load(f)["links"], {})
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM share_links").fetchone()[0], 0)

    def test_deleted_group_keeps_links(self):
        sharelinks.svc.forget_account("group", "alice")
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM share_links").fetchone()[0], 1)

    def test_older_list_never_put_in_place_last(self):
        """The refresher and a request write at once: the one that read the
        links first mustn't finish last and bring back a deleted link."""
        reading, go = threading.Event(), threading.Event()
        real = sharelinks._export_link

        def slow(row):
            if not reading.is_set():
                reading.set()
                go.wait(5)
            return real(row)

        with mock.patch.object(sharelinks, "_export_link", side_effect=slow):
            first = threading.Thread(target=sharelinks.write_export)
            first.start()
            self.assertTrue(reading.wait(5))
            with db.get_db() as conn:
                conn.execute("DELETE FROM share_links")
            second = threading.Thread(target=sharelinks.write_export)
            second.start()
            second.join(0.3)  # unserialized, it would be done now, before the first
            go.set()
            first.join(5)
            second.join(5)
        with open(self.export) as f:
            self.assertEqual(json.load(f)["links"], {}, "the newer list is the one in place")


class Folders(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(dir=TMP)
        self.outside = tempfile.mkdtemp(dir=TMP)
        os.mkdir(os.path.join(self.root, "music"))
        os.symlink(self.outside, os.path.join(self.root, "escape"))
        self.app = Flask(__name__)
        self.app.secret_key = "test"
        for p in (mock.patch.object(filebrowser, "is_admin", return_value=False),
                  mock.patch.object(filebrowser, "user_roots", return_value=[self.root])):
            p.start()
            self.addCleanup(p.stop)

    def test_safe_path(self):
        with self.app.test_request_context():
            from flask import session
            session["username"] = "bob"
            self.assertEqual(str(filebrowser._safe_path(self.root + "/music")), self.root + "/music")
            self.assertEqual(str(filebrowser._safe_path(self.root)), self.root)
            for bad in (self.outside, self.root + "/escape", self.root + "/../", "/etc", "/root"):
                with self.assertRaises(HTTPException) as e:
                    filebrowser._safe_path(bad)
                self.assertEqual(e.exception.response.status_code, 403, bad)

    def test_home(self):
        with mock.patch.object(filebrowser.pwd, "getpwnam", return_value=SimpleNamespace(pw_dir="/home/bob")):
            self.assertEqual(filebrowser._home("bob"), "/home/bob")
        for home in ("/", "/var/lib/foo", "/root", "/etc"):
            with mock.patch.object(filebrowser.pwd, "getpwnam", return_value=SimpleNamespace(pw_dir=home)):
                self.assertIsNone(filebrowser._home("bob"), home)


class SetgroupsNumber(unittest.TestCase):
    """setgroups is the process's own syscall, whatever kernel uname names"""

    def test_numbers(self):
        for machine, bits, nr in (("x86_64", 64, 116), ("aarch64", 64, 159), ("riscv64", 64, 159),
                                  ("armv7l", 32, 206), ("armv8l", 32, 206), ("i686", 32, 206),
                                  # 32-bit systems started with a 64-bit kernel
                                  ("aarch64", 32, 206), ("x86_64", 32, 206)):
            self.assertEqual(asuser._setgroups_nr(machine, bits), nr, (machine, bits))
        self.assertIsNone(asuser._setgroups_nr("sparc64", 64))


@unittest.skipUnless(os.geteuid() == 0, "needs root")
class AsUser(unittest.TestCase):
    """The real switch: a thread with nobody's permissions next to one with root's."""

    def setUp(self):
        self.creds = asuser.creds_for("nobody")
        self.secret = tempfile.mkdtemp(dir=TMP)
        os.chmod(TMP, 0o755)
        os.chmod(self.secret, 0o700)
        self.open = tempfile.mkdtemp(dir=TMP)
        os.chmod(self.open, 0o777)

    def test_permissions(self):
        with asuser.as_user(self.creds):
            with self.assertRaises(PermissionError):
                os.listdir(self.secret)
            with self.assertRaises(PermissionError):
                os.listdir("/root")
            path = os.path.join(self.open, "new")
            open(path, "w").close()
            # Nor can it give its file away
            with self.assertRaises(PermissionError):
                os.chown(path, 0, 0)
        self.assertEqual(os.stat(path).st_uid, self.creds.uid)
        # Root again afterwards
        os.listdir(self.secret)

    def test_threads_apart(self):
        inside, done = threading.Event(), threading.Event()
        seen = {}

        def other():
            with asuser.as_user(self.creds):
                inside.set()
                done.wait(5)
                try:
                    os.listdir(self.secret)
                    seen["other"] = "listed"
                except PermissionError:
                    seen["other"] = "refused"
        t = threading.Thread(target=other)
        t.start()
        inside.wait(5)
        # This thread keeps root's permissions while the other is switched
        os.listdir(self.secret)
        done.set()
        t.join()
        self.assertEqual(seen["other"], "refused")

    def test_restored_after_error(self):
        with self.assertRaises(ZeroDivisionError):
            with asuser.as_user(self.creds):
                1 / 0
        os.listdir(self.secret)
        self.assertEqual(sorted(os.getgroups()), sorted(asuser._ROOT_GROUPS))

    def test_user_cmd(self):
        out = subprocess.run(asuser.user_cmd(self.creds, ["id", "-u"]), capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), str(self.creds.uid))
        # Started inside a switched block, a plain command would be root again
        with asuser.as_user(self.creds):
            out = subprocess.run(asuser.user_cmd(self.creds, ["ls", self.secret]), capture_output=True)
        self.assertNotEqual(out.returncode, 0)


if __name__ == "__main__":
    unittest.main()
