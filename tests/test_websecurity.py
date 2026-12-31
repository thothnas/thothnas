#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the web UI's defenses against other sites and stolen
logins (auth.py, app.py): changes asked for by another site's page refused
(CSRF), the terminal's Socket.IO only for ThothNAS's own pages, logins the
server can end (sign-out, a new password, a locked or deleted user), where
the login page may send a browser on to, and smaller fixes: the database
editor's column names, the secret file's mode and toasts shown as text.
Runs without root against a throwaway database, with passwords faked:

    python3 tests/test_websecurity.py
"""

import atexit
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-websecurity-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from flask import Flask, jsonify, session  # noqa: E402

import auth  # noqa: E402
import i18n  # noqa: E402
import config  # noqa: E402
from appearance import appearance_bp  # noqa: E402
from modules import errors, settings, systems, users  # noqa: E402

PASSWORDS = {"alice": "pw-alice", "bob": "pw-bob"}
ADMINS = {"alice"}
CONFIG = SimpleNamespace(allowed_group="thothnas", user_logins=True, session_timeout=30, hmac_validity=60,
                         login_page_title="", use_https=False)


def read(path):
    with open(os.path.join(REPO, path)) as f:
        return f.read()


def make_app():
    """The parts of app.py these tests need, hooked up as app.py does."""
    app = Flask(__name__, template_folder=os.path.join(REPO, "templates"),
                static_folder=os.path.join(REPO, "static"))
    app.secret_key = "test"
    i18n.init_app(app)
    app.register_blueprint(auth.auth_bp)
    app.register_blueprint(appearance_bp)
    app.register_blueprint(db.db_bp, url_prefix="/db")
    app.register_blueprint(settings.settings_bp, url_prefix="/settings")
    app.register_blueprint(users.users_bp, url_prefix="/users")
    app.before_request(auth.check_request_source)
    app.before_request(auth.check_url_values)
    app.before_request(auth.auto_login_via_hmac)
    app.before_request(auth.check_access)
    app.after_request(errors.record_request_error)

    @app.route("/")
    @auth.login_required
    @auth.for_users
    def dashboard():
        return jsonify({"user": session["username"]})

    @app.route("/change", methods=["GET", "POST", "PUT", "DELETE"])
    @auth.login_required
    def change():
        return jsonify({"ok": True})
    return app


class Base(unittest.TestCase):
    def setUp(self):
        with db.get_db() as conn:
            conn.execute("DELETE FROM login_sessions")
        patches = [
            mock.patch.object(auth, "check_login",
                              side_effect=lambda u, p: None if PASSWORDS.get(u) == p else "Invalid username or password."),
            mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
            mock.patch.object(auth, "get_config", return_value=CONFIG),
            mock.patch.object(auth, "get_shared_secret", return_value="s" * 64),
            mock.patch("modules.twofactor.required", return_value=False),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.app = make_app()

    def client(self, user=None, base_url="http://localhost"):
        c = self.app.test_client()
        if user:
            r = c.post("/login", data={"username": user, "password": PASSWORDS[user], "next": "/"},
                       base_url=base_url)
            self.assertEqual(r.status_code, 302, r.get_data(as_text=True))
        return c

    def sessions(self, username=None):
        with db.get_db() as conn:
            if username:
                return conn.execute("SELECT COUNT(*) FROM login_sessions WHERE username = ?",
                                    (username,)).fetchone()[0]
            return conn.execute("SELECT COUNT(*) FROM login_sessions").fetchone()[0]


class OtherSites(Base):
    """A page on another site can make the browser send a form, cookie and
    all; such a request is refused before anything else looks at it."""

    def post(self, headers=None, method="POST", base_url="http://localhost", **kw):
        c = self.client("alice", base_url)
        return c.open("/change", method=method, headers=headers or {}, base_url=base_url, **kw)

    def test_own_pages_and_scripts(self):
        self.assertEqual(self.post().status_code, 200, "no Origin or Referer: not a browser, nothing to misuse")
        self.assertEqual(self.post({"Origin": "http://localhost"}).status_code, 200)
        self.assertEqual(self.post({"Referer": "http://localhost/settings/"}).status_code, 200)
        self.assertEqual(self.post({"Origin": "https://nas.example:5000"},
                                   base_url="https://nas.example:5000").status_code, 200)

    def test_another_site(self):
        cases = {
            "another site": {"Origin": "https://evil.example"},
            "a sibling host name (same site)": {"Origin": "http://app.localhost"},
            "same host, another port": {"Origin": "http://localhost:8080"},
            "sandboxed page": {"Origin": "null"},
            "only a Referer": {"Referer": "https://evil.example/page"},
            "Origin wins over Referer": {"Origin": "https://evil.example", "Referer": "http://localhost/"},
        }
        for name, headers in cases.items():
            for method in ("POST", "PUT", "DELETE"):
                with self.subTest(name, method=method), self.assertLogs("auth", "WARNING") as logs:
                    r = self.post(headers, method=method)
                    self.assertEqual(r.status_code, 403)
                    self.assertIn("another website", r.get_json()["error"])
                    self.assertIn("Refused", logs.output[0])

    def test_form_upload(self):
        """The cross-site request that actually works in a browser: a
        multipart form, as for the file browser's upload."""
        with self.assertLogs("auth", "WARNING"):
            r = self.post({"Origin": "https://evil.example"}, data={"path": "/etc/cron.d", "files": (
                __import__("io").BytesIO(b"* * * * * root id\n"), "x")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 403)

    def test_reading_is_not_refused(self):
        r = self.post({"Origin": "https://evil.example"}, method="GET")
        self.assertEqual(r.status_code, 200)

    def test_reverse_proxy_rewriting_host(self):
        """The owner's own nginx may pass Host as 127.0.0.1:5000; it says the
        name the browser used in X-Forwarded-Host."""
        h = {"Origin": "https://nas.example", "X-Forwarded-Host": "nas.example"}
        self.assertEqual(self.post(h, base_url="http://127.0.0.1:5000").status_code, 200)
        h["X-Forwarded-Host"] = "other.example, nas.example"
        with self.assertLogs("auth", "WARNING"):
            self.assertEqual(self.post(h, base_url="http://127.0.0.1:5000").status_code, 403)

    def test_forwarded_host_only_from_a_proxy(self):
        """X-Forwarded-Host from anyone else is a name of the sender's choosing:
        it counts from loopback, ThothNAS's own proxy and [server] trusted_proxies."""
        h = {"Origin": "https://evil.example", "X-Forwarded-Host": "evil.example"}
        far = {"REMOTE_ADDR": "192.0.2.5"}
        with self.assertLogs("auth", "WARNING"):
            self.assertEqual(self.post(h, environ_base=far).status_code, 403)
        self.assertEqual(self.post(h, environ_base={**far, auth.PROXIED_KEY: True}).status_code, 200)
        self.assertEqual(self.post(h, environ_base={"REMOTE_ADDR": "::1"}).status_code, 200)
        with mock.patch.object(CONFIG, "trusted_proxies", "198.51.100.7 192.0.2.0/24", create=True):
            self.assertEqual(self.post(h, environ_base=far).status_code, 200)
        with mock.patch.object(CONFIG, "trusted_proxies", "192.0.2.6 not-an-address", create=True), \
                self.assertLogs("auth", "WARNING"):
            self.assertEqual(self.post(h, environ_base=far).status_code, 403)

    def test_nobody_signed_in_leaves_no_error(self):
        """Without a login, a refused request isn't put on the Errors page:
        anyone could fill it with paths of their choosing (once shown as
        HTML by the database editor) and push out what's really wrong."""
        with db.get_db() as conn:
            conn.execute("DELETE FROM error_log")
        c = self.app.test_client()
        with self.assertLogs("auth", "WARNING"):
            r = c.post("/%3Cimg%20src=x%20onerror=alert(1)%3E", headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)
        with self.assertLogs("auth", "WARNING"):
            self.assertEqual(self.post({"Origin": "https://evil.example"}).status_code, 403)
        with db.get_db() as conn:
            titles = [row[0] for row in conn.execute("SELECT title FROM error_log")]
        self.assertEqual(titles, ["POST /change (403)"], "a signed-in administrator's refusal is still kept")

    def test_missing_feature_is_no_error(self):
        """A section asked about before its feature is installed answers 409
        for the page to offer the install; other 409s are still kept."""
        with db.get_db() as conn:
            conn.execute("DELETE FROM error_log")
        for body in ({"error": "Timeshift is not installed.", "feature": "timeshift"}, {"error": "busy"}):
            with self.app.test_request_context("/timeshift/api/state"):
                session["username"] = "alice"
                with mock.patch.object(auth, "is_admin", return_value=True):
                    errors.record_request_error(self.app.make_response((jsonify(body), 409)))
        with db.get_db() as conn:
            messages = [row[0] for row in conn.execute("SELECT message FROM error_log")]
        self.assertEqual(messages, ["busy"])

    def test_login_form_too(self):
        """Logging someone in to the attacker's account (login CSRF)."""
        c = self.app.test_client()
        with self.assertLogs("auth", "WARNING"):
            r = c.post("/login", data={"username": "bob", "password": PASSWORDS["bob"]},
                       headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)
        with c.session_transaction() as s:
            self.assertNotIn("username", s)

    def test_app_hooks(self):
        """app.py: the check runs before every other hook, and the session
        cookie isn't sent with another site's requests."""
        src = read("app.py")
        hooks = re.findall(r"app\.before_request\((\w+)\)|@app\.before_request\s+def (\w+)", src)
        self.assertEqual([a or b for a, b in hooks][0], "check_request_source")
        self.assertRegex(src, r'SESSION_COOKIE_SAMESITE"\] = "(Lax|Strict)"')


class Terminal(unittest.TestCase):
    """The terminal is a root shell over Socket.IO: Engine.IO must refuse a
    connection opened by another site's page."""

    def test_app_takes_engineio_default(self):
        src = read("app.py")
        call = re.search(r"SocketIO\(app,[^)]*\)", src).group(0)
        self.assertNotIn("cors_allowed_origins", call, "the default is ThothNAS's own address only")

    def test_other_origins_refused(self):
        from flask_socketio import SocketIO
        app = Flask(__name__)
        SocketIO(app, async_mode="threading", manage_session=False)
        c = app.test_client()
        url = "/socket.io/?EIO=4&transport=polling"
        self.assertEqual(c.get(url, headers={"Origin": "http://localhost"}).status_code, 200)
        self.assertEqual(c.get(url, headers={"Origin": "https://evil.example"}).status_code, 400)
        self.assertEqual(c.get(url, headers={"Origin": "http://app.localhost"}).status_code, 400)

    # What the terminal's pages load, as published on npm, unchanged
    VENDORED = {
        "socket.io/socket.io.min.js": "d5d79a35039e860b32bdef4795528b05c2f788d4b2d9dacc913120e2878f7b3f",
        "xterm/xterm.js": "14903579ff54664cd72f8e8699e6961a6272c21863ec1c3b118cdc8af5d4a972",
        "xterm/xterm.css": "854a7c0fb70e8b1a083c16797ab827299fb18744f5ad34f227b48337e33293c6",
        "xterm-addon-fit/xterm-addon-fit.js": "ba3ea256ce0620a0992a197d6c9baea64823fc93d8da07a9e366ca9943c18527",
    }

    def test_libraries_served_from_thothnas(self):
        """The root shell's pages run no script from another website, and the
        copies they load are npm's, unchanged."""
        import hashlib
        for page in ("templates/terminal/index.html", "templates/terminal/console.html"):
            src = read(page)
            self.assertNotRegex(src, r'<script[^>]+src="https?://', page)
            self.assertNotIn("jsdelivr", src, page)
            for name in self.VENDORED:
                self.assertIn(f"vendor/{name}", src, page)
        copyright_file = read("packaging/debian/copyright")
        for name, digest in self.VENDORED.items():
            with self.subTest(name):
                with open(os.path.join(REPO, "static/vendor", name), "rb") as f:
                    self.assertEqual(hashlib.sha256(f.read()).hexdigest(), digest)
                folder = os.path.dirname(name)
                self.assertTrue(os.path.exists(os.path.join(REPO, "static/vendor", folder, "LICENSE")))
                self.assertIn(f"static/vendor/{folder}/*", copyright_file)

    def test_handlers_check_the_login(self):
        src = read("modules/terminal.py")
        self.assertRegex(src, r"def allowed\(\):[^@]*session_ok\(\) and is_admin\(\)")
        self.assertEqual(len(re.findall(r"if not allowed\(\):", src)), 3,
                         "connect, start_terminal and attach_terminal")


class Logins(Base):
    """A login is a signed cookie; the server keeps an id for it, so signing
    out ends it even for a copy of the cookie."""

    def cookie(self, c):
        return c.get_cookie("session").value

    def test_login_gets_an_id(self):
        c = self.client("alice")
        with c.session_transaction() as s:
            self.assertTrue(s.get("sid"))
        self.assertEqual(self.sessions("alice"), 1)
        self.assertEqual(c.get("/").get_json(), {"user": "alice"})

    def test_logout_ends_a_copied_cookie(self):
        c = self.client("alice")
        thief = self.app.test_client()
        thief.set_cookie("session", self.cookie(c))
        self.assertEqual(thief.get("/").status_code, 200)
        c.get("/logout")
        self.assertEqual(self.sessions(), 0)
        r = thief.get("/")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])

    def test_without_an_id(self):
        """A cookie from before ids, or one made up some other way."""
        c = self.app.test_client()
        with c.session_transaction() as s:
            s["username"] = "alice"
        self.assertEqual(c.get("/").status_code, 302)

    def test_id_of_another_user(self):
        c = self.client("bob")
        with c.session_transaction() as s:
            sid = s["sid"]
        c2 = self.app.test_client()
        with c2.session_transaction() as s:
            s["username"], s["sid"] = "alice", sid
        self.assertEqual(c2.get("/").status_code, 302)

    def test_signed_requests_have_no_cookie_to_check(self):
        c = self.app.test_client()
        with c.session_transaction() as s:
            s["username"] = "alice"
        r = c.get("/", environ_base={systems.ENVIRON_KEY: {"user": "alice", "peer": 1, "prefix": "/systems/1"}})
        self.assertEqual(r.status_code, 200)

    def test_hmac_login_gets_an_id(self):
        ts = time.time()
        c = self.app.test_client()
        r = c.get(f"/?user=alice&ts={ts}&hmac={auth.generate_hmac_token('alice', ts)}")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c.get("/").get_json(), {"user": "alice"})
        self.assertEqual(self.sessions("alice"), 1)

    def test_hmac_login_link_works_once(self):
        """A link copied from a log or the browser's history can't log in again."""
        ts = time.time()
        url = f"/?user=alice&ts={ts}&hmac={auth.generate_hmac_token('alice', ts)}"
        first, again = self.app.test_client(), self.app.test_client()
        first.get(url)
        again.get(url)
        self.assertEqual(first.get("/").get_json(), {"user": "alice"})
        self.assertNotEqual(again.get("/").get_json(), {"user": "alice"})

    def test_hmac_login_needs_a_real_time(self):
        """"nan" parses as a float and compares false with everything, so a
        link made with it would never expire."""
        for ts in ("nan", "inf", "-inf"):
            with self.subTest(ts):
                c = self.app.test_client()
                c.get(f"/?user=alice&ts={ts}&hmac={auth.generate_hmac_token('alice', float(ts))}")
                self.assertNotEqual(c.get("/").get_json(), {"user": "alice"})

    def test_last_seen_and_pruning(self):
        c = self.client("alice")
        old = time.time() - auth.SEEN_EVERY - 5
        with db.get_db() as conn:
            conn.execute("UPDATE login_sessions SET last_seen = ?", (old,))
        c.get("/")
        with db.get_db() as conn:
            self.assertGreater(conn.execute("SELECT last_seen FROM login_sessions").fetchone()[0], old + 5)
            # One gone long past its cookie's lifetime is cleared at the next login
            conn.execute("INSERT INTO login_sessions VALUES ('stale', 'bob', 0, 0)")
        self.client("bob")
        with db.get_db() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM login_sessions WHERE sid = 'stale'").fetchone())
        self.assertEqual(self.sessions(), 2)

    def test_logins_off_for_regular_users(self):
        """Turned off while a regular user is signed in: their login ends for good."""
        c = self.client("bob")
        CONFIG.user_logins = False
        try:
            self.assertEqual(c.get("/").status_code, 302)
        finally:
            CONFIG.user_logins = True
        self.assertEqual(self.sessions("bob"), 0)

    def test_own_password_change_ends_other_logins(self):
        here, elsewhere, bob = self.client("alice"), self.client("alice"), self.client("bob")
        with mock.patch("auth.pam_authenticate", return_value=True), \
                mock.patch.object(settings.subprocess, "run", return_value=SimpleNamespace(returncode=0, stderr="")), \
                mock.patch("modules.samba.sync_user", return_value=""):
            r = here.post("/settings/api/password", json={"current": "pw-alice", "password": "new-password-1"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(here.get("/").status_code, 200)
        self.assertEqual(elsewhere.get("/").status_code, 302)
        self.assertEqual(bob.get("/").status_code, 200)

    def test_administrator_ends_a_users_logins(self):
        admin = self.client("alice")
        ok = {"ok": True, "stdout": "", "stderr": "", "rc": 0}
        with mock.patch.object(users, "_run", return_value=ok), mock.patch("modules.samba.sync_user", return_value=""), \
                mock.patch.object(users.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)):
            for name, call in (("new password", lambda: admin.post("/users/api/users/bob/password",
                                                                   json={"password": "new-password-1"})),
                               ("locked", lambda: admin.post("/users/api/users/bob/lock", json={})),
                               ("deleted", lambda: admin.delete("/users/api/users/bob", json={}))):
                with self.subTest(name):
                    bob = self.client("bob")
                    self.assertEqual(bob.get("/").status_code, 200)
                    self.assertEqual(call().status_code, 200)
                    self.assertEqual(bob.get("/").status_code, 302)
                    self.assertEqual(admin.get("/").status_code, 200)

    def test_backups_and_restores(self):
        """A configuration backup holds no logins, and restoring one keeps
        this machine's: the one restoring stays signed in."""
        from modules import configbackup
        c = self.client("alice")
        d = tempfile.mkdtemp(dir=TMP)
        configbackup._db_snapshot(os.path.join(d, "thothnas.db"))
        import sqlite3
        conn = sqlite3.connect(os.path.join(d, "thothnas.db"))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM login_sessions").fetchone()[0], 0)
        finally:
            conn.close()
        lines = []
        with mock.patch.object(configbackup, "BEFORE_RESTORE", os.path.join(d, "before-restore")):
            self.assertEqual(configbackup._restore_database(d, lines.append), 0)
        self.assertIn("Database restored.\n", lines)
        self.assertEqual(c.get("/").status_code, 200)


class PamCheck(unittest.TestCase):
    """pam_authenticate asks bin/tn-pam-check, here one made up."""

    def helper(self, code):
        path = os.path.join(tempfile.mkdtemp(dir=TMP), "helper")
        with open(path, "w") as f:
            f.write(code)
        p = mock.patch.object(auth, "PAM_HELPER", path)
        p.start()
        self.addCleanup(p.stop)

    def test_answers(self):
        self.helper("import json, sys\nd = json.load(sys.stdin)\n"
                    "sys.exit(0 if d == {'username': 'alice', 'password': 'p\u00e4ss', 'rhost': '198.51.100.7'} "
                    "and len(sys.argv) == 1 else 'refused')\n")
        with Flask(__name__).test_request_context(environ_base={"REMOTE_ADDR": "198.51.100.7"}):
            self.assertTrue(auth.pam_authenticate("alice", "p\u00e4ss"))
            with self.assertLogs("auth", "WARNING") as logs:
                self.assertFalse(auth.pam_authenticate("alice", "secret-guess"))
        self.assertIn("refused", logs.output[0])
        self.assertNotIn("secret-guess", "".join(logs.output))

    def test_no_helper_lets_nobody_in(self):
        with mock.patch.object(auth, "PAM_HELPER", "/nonexistent"), self.assertLogs("auth", "WARNING"):
            self.assertFalse(auth.pam_authenticate("alice", "x"))
        self.helper("import time; time.sleep(30)")
        with mock.patch.object(auth, "PAM_TIMEOUT", 0.3), self.assertLogs("auth", "ERROR"):
            self.assertFalse(auth.pam_authenticate("alice", "x"))

    def test_other_threads_go_on(self):
        self.helper("import time; time.sleep(1); raise SystemExit(1)")
        with mock.patch.object(auth, "logger"):
            t = threading.Thread(target=auth.pam_authenticate, args=("alice", "x"))
            t.start()
            n = 0
            while t.is_alive():
                time.sleep(0.01)
                n += 1
            t.join()
        self.assertGreater(n, 30)

    def test_real_helper(self):
        """With a stand-in PAM module: what it's asked, and the exit code."""
        with open(auth.PAM_HELPER) as f:
            code = compile(f.read(), "tn-pam-check", "exec")

        class Pam:
            def start(self, service):
                self.items = {}

            def set_item(self, k, v):
                self.items[k] = v

            def authenticate(self):
                got = self.items["conv"](self, [("Login:", "on"), ("Password:", "off"), ("Hi", "info")], None)
                if got != [("alice", 0), ("pw-alice", 0), ("", 0)] or self.items["rhost"] != "198.51.100.7":
                    raise RuntimeError("Authentication failure")

            def acct_mgmt(self):
                pass

        fake = SimpleNamespace(pam=Pam, PAM_PROMPT_ECHO_ON="on", PAM_PROMPT_ECHO_OFF="off", PAM_USER="user",
                               PAM_RHOST="rhost", PAM_CONV="conv")
        for password, rc in (("pw-alice", 0), ("wrong", 1)):
            sent = json.dumps({"username": "alice", "password": password, "rhost": "198.51.100.7"})
            with mock.patch.dict(sys.modules, PAM=fake), mock.patch("sys.stdin", io.StringIO(sent)), \
                    mock.patch("sys.stderr", io.StringIO()):
                ns = {"__name__": "tn_pam_check"}
                exec(code, ns)
                self.assertEqual(ns["main"](), rc)


class CookieOverHttps(unittest.TestCase):
    """The login cookie is secure whenever the browser uses HTTPS."""

    def cookie(self, own_https=False, cookies="", addr="127.0.0.1", **headers):
        app = Flask(__name__)
        app.secret_key = "test"
        app.config["SESSION_COOKIE_SECURE"] = own_https
        app.session_interface = auth.LoginCookie()

        @app.route("/")
        def index():
            seen = session.get("username", "")
            session["username"] = "alice"
            return seen
        if cookies:
            headers["Cookie"] = cookies
        with mock.patch.object(auth, "get_config", return_value=CONFIG):
            r = app.test_client(use_cookies=False).get(
                "/", headers={k.replace("_", "-"): v for k, v in headers.items()},
                environ_base={"REMOTE_ADDR": addr})
        sent = r.headers["Set-Cookie"]
        return sent.split("=")[0], "Secure" in sent, r.get_data(as_text=True), sent.split(";")[0]

    def test_names_and_flags(self):
        self.assertEqual(self.cookie()[:2], ("session", False))
        self.assertEqual(self.cookie(own_https=True)[:2], ("session", True))
        self.assertEqual(self.cookie(own_https=True, X_Forwarded_Proto="https")[:2], ("session", True))
        self.assertEqual(self.cookie(X_Forwarded_Proto="https")[:2], ("session_https", True))
        self.assertEqual(self.cookie(X_Forwarded_Proto="http")[:2], ("session", False))
        self.assertEqual(self.cookie(X_Forwarded_Proto="https", addr="198.51.100.1")[:2], ("session", False),
                         "only a proxy is believed")

    def test_read_back(self):
        sent = self.cookie(X_Forwarded_Proto="https")[3]
        self.assertEqual(self.cookie(X_Forwarded_Proto="https", cookies=sent)[2], "alice")
        self.assertEqual(self.cookie(cookies=sent)[:3], ("session_https", True, "alice"),
                         "a proxy that sends the header for some paths only")


class LoginThrottle(unittest.TestCase):
    """Password guessing is slow without fail2ban (an optional feature):
    the real check_login, with PAM faked."""

    def setUp(self):
        auth._login_failures.clear()
        self.addCleanup(auth._login_failures.clear)
        with db.get_db() as conn:
            conn.execute("DELETE FROM login_sessions")
        self.pam = mock.MagicMock(side_effect=lambda u, p: PASSWORDS.get(u) == p)
        for p in (mock.patch.object(auth, "pam_authenticate", self.pam),
                  mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
                  mock.patch.object(auth, "get_config", return_value=CONFIG),
                  mock.patch.object(auth, "account_error", return_value=None),
                  mock.patch("modules.twofactor.required", return_value=False)):
            p.start()
            self.addCleanup(p.stop)
        self.app = make_app()

    def login(self, user="alice", password=None, addr="198.51.100.1"):
        c = self.app.test_client()
        r = c.post("/login", data={"username": user, "password": password or PASSWORDS[user], "next": "/"},
                   environ_base={"REMOTE_ADDR": addr})
        return r.status_code == 302, r.get_data(as_text=True)

    def fail(self, n, user="alice", addr="198.51.100.1"):
        with self.assertLogs("auth", "WARNING"):
            for _ in range(n):
                self.assertFalse(self.login(user, "wrong", addr)[0])

    def test_per_address(self):
        self.fail(auth.LOGIN_TRIES_ADDRESS)
        self.pam.reset_mock()
        with self.assertLogs("auth", "WARNING") as logs:
            ok, page = self.login()
        self.assertFalse(ok)
        self.assertIn("Too many failed sign-ins", page)
        self.assertIn("Login throttled: alice from 198.51.100.1", logs.output[0])
        # The password isn't even checked, so a right guess isn't confirmed
        self.pam.assert_not_called()
        # Another address is unaffected
        self.assertTrue(self.login(addr="198.51.100.2")[0])

    def test_success_clears_it(self):
        self.fail(auth.LOGIN_TRIES_ADDRESS - 1)
        self.assertTrue(self.login()[0])
        self.fail(auth.LOGIN_TRIES_ADDRESS - 1)
        self.assertTrue(self.login()[0])

    def test_per_user_from_many_addresses(self):
        for i in range(auth.LOGIN_TRIES_USER):
            self.fail(1, addr=f"203.0.113.{i}")
        with self.assertLogs("auth", "WARNING"):
            self.assertFalse(self.login(addr="198.51.100.9")[0])
        self.assertTrue(self.login("bob", addr="198.51.100.9")[0])

    def test_window_passes(self):
        self.fail(auth.LOGIN_TRIES_ADDRESS)
        later = time.time() + auth.LOGIN_WINDOW + 1
        with mock.patch.object(auth.time, "time", return_value=later):
            self.assertTrue(self.login()[0])

    def test_many_at_once(self):
        """Tries sent together count before any of them is answered."""
        go = threading.Event()
        self.pam.side_effect = lambda u, p: go.wait(5) and False
        with mock.patch.object(auth, "logger"):
            tries = [threading.Thread(target=self.login, args=("alice", "wrong"))
                     for _ in range(auth.LOGIN_TRIES_ADDRESS + 5)]
            for t in tries:
                t.start()
            time.sleep(0.5)
            go.set()
            for t in tries:
                t.join(5)
        self.assertEqual(self.pam.call_count, auth.LOGIN_TRIES_ADDRESS)

    def test_made_up_names_dont_fill_memory(self):
        with mock.patch.object(auth, "LOGIN_KEYS_MAX", 50), mock.patch.object(auth, "logger"):
            for i in range(9):
                auth.login_failed("alice", "198.51.100.1")
            start = time.time()
            for i in range(200):
                with mock.patch.object(auth.time, "time", return_value=start + i):
                    auth.login_failed(f"made-up-{i}", "198.51.100.1")
            self.assertLessEqual(len(auth._login_failures), 50)
            self.assertIn(("addr", "198.51.100.1"), auth._login_failures, "the guesser's address is kept")
            self.assertTrue(auth.login_throttled("anyone", "198.51.100.1"))
        old = time.time() - auth.LOGIN_WINDOW - 1
        with mock.patch.object(auth, "LOGIN_KEYS_MAX", 10):
            with mock.patch.object(auth.time, "time", return_value=old):
                for i in range(10):
                    auth.login_failed(f"old-{i}", "203.0.113.1")
            auth.login_failed("new", "203.0.113.2")
        self.assertFalse(any(k[1].startswith("old-") for k in auth._login_failures), "out of the window first")

    def test_no_password_oracle(self):
        """A right password for an account that may not sign in gets the
        same answer as a wrong one."""
        wrong_page = None
        with self.assertLogs("auth", "WARNING"):
            _, wrong_page = self.login("bob", "wrong")
            CONFIG.user_logins = False
            try:
                ok, blocked_page = self.login("bob")
            finally:
                CONFIG.user_logins = True
        self.assertFalse(ok)
        self.assertIn(auth.LOGIN_FAILED.replace("'", "&#39;"), wrong_page)
        self.assertIn(auth.LOGIN_FAILED.replace("'", "&#39;"), blocked_page)

    def test_password_change_throttled(self):
        c = self.app.test_client()
        with c.session_transaction() as s:
            s["username"] = "bob"
        with mock.patch.object(auth, "session_ok", return_value=True):
            for _ in range(auth.LOGIN_TRIES_ADDRESS):
                with self.assertLogs("auth", "WARNING"):
                    r = c.post("/settings/api/password", json={"current": "wrong", "password": "new-password-1"})
                self.assertEqual(r.status_code, 400)
            with self.assertLogs("auth", "WARNING"):
                r = c.post("/settings/api/password", json={"current": PASSWORDS["bob"], "password": "new-password-1"})
        self.assertEqual(r.status_code, 429)


class NextAfterLogin(Base):
    """The login page sends the browser on only to a path of this server."""

    def login(self, next_url, how="form"):
        c = self.app.test_client()
        if how == "form":
            r = c.post("/login", data={"username": "alice", "password": PASSWORDS["alice"], "next": next_url})
        else:
            # ?next= on the login page is what the hidden field is filled from
            page = c.get("/login", query_string={"next": next_url}).get_data(as_text=True)
            value = re.search(r'name="next" value="([^"]*)"', page)
            return value.group(1) if value else None
        return r.headers["Location"]

    def test_paths_kept(self):
        for path in ("/", "/settings/", "/files/?path=%2Fsrv"):
            self.assertEqual(self.login(path), path)

    def test_elsewhere_refused(self):
        for bad in ("https://evil.example/", "//evil.example/", "/\\evil.example/", "\\\\evil.example",
                    "javascript:alert(1)", "/ok\r\nSet-Cookie: x=1", "/ok\tx", "evil.example"):
            with self.subTest(bad):
                self.assertEqual(self.login(bad), "/")

    def test_query_string_cleaned_before_the_form(self):
        self.assertEqual(self.login("/settings/", how="page"), "/settings/")
        self.assertEqual(self.login("//evil.example/", how="page"), "/")

    def test_safe_next(self):
        self.assertEqual(auth.safe_next(None), "/")
        self.assertEqual(auth.safe_next(""), "/")
        self.assertEqual(auth.safe_next("/a/b?c=d#e"), "/a/b?c=d#e")


class DatabaseEditor(Base):
    """Column names come from the request; only the table's own reach SQL."""

    def setUp(self):
        super().setUp()
        self.c = self.client("alice")

    def test_insert_and_update(self):
        r = self.c.post("/db/api/table/systems/row", json={"name": "nas-b", "url": "https://nas-b", "peer_id": 1,
                                                          "key": "k" * 64})
        self.assertEqual(r.status_code, 200, r.get_json())
        with db.get_db() as conn:
            row_id = conn.execute("SELECT id FROM systems WHERE name = 'nas-b'").fetchone()[0]
        r = self.c.put(f"/db/api/table/systems/row/{row_id}", json={"name": "nas-c"})
        self.assertEqual(r.status_code, 200, r.get_json())
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT name FROM systems WHERE id = ?", (row_id,)).fetchone()[0], "nas-c")
            conn.execute("DELETE FROM systems")

    def test_unknown_columns_refused(self):
        evil = 'value) VALUES (1); DROP TABLE settings; --'
        for method, url in (("POST", "/db/api/table/settings/row"), ("PUT", "/db/api/table/settings/row/1")):
            with self.subTest(method):
                r = self.c.open(url, method=method, json={"key": "x", evil: "1"})
                self.assertEqual(r.status_code, 400)
                self.assertIn("no column named", r.get_json()["error"])
        with db.get_db() as conn:
            self.assertTrue(conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'settings'").fetchone())

    def test_unknown_table(self):
        r = self.c.post("/db/api/table/no_such_table/row", json={"a": 1})
        self.assertEqual(r.status_code, 400)
        self.assertIn("no table", r.get_json()["error"])

    def test_regular_users_kept_out(self):
        bob = self.client("bob")
        self.assertEqual(bob.post("/db/api/table/settings/row", json={"key": "x", "value": "1"}).status_code, 403)


class SecretFile(unittest.TestCase):
    """/etc/thothnas.secret signs every login; nobody but root may read it,
    not even for a moment while it's being made."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=TMP)
        self.path = os.path.join(self.dir, "thothnas.secret")
        p = mock.patch.object(config, "SECRET_FILE", self.path)
        p.start()
        self.addCleanup(p.stop)

    def mode(self):
        return stat.S_IMODE(os.stat(self.path).st_mode)

    def test_created_root_only(self):
        old = os.umask(0o022)
        try:
            with mock.patch.object(config.os, "fchmod", wraps=os.fchmod) as fchmod:
                secret = config._load_or_create_secret()
        finally:
            os.umask(old)
        self.assertGreaterEqual(len(secret), 32)
        self.assertEqual(self.mode(), 0o600)
        fchmod.assert_called()
        self.assertEqual(config._load_or_create_secret(), secret, "kept once made")

    def test_short_one_replaced_and_made_private(self):
        with open(self.path, "w") as f:
            f.write("short")
        os.chmod(self.path, 0o644)
        secret = config._load_or_create_secret()
        self.assertEqual(self.mode(), 0o600)
        with open(self.path) as f:
            self.assertEqual(f.read(), secret)

    def test_symlink_not_followed(self):
        target = os.path.join(self.dir, "elsewhere")
        with open(target, "w") as f:
            f.write("x")
        os.symlink(target, self.path)
        with self.assertLogs("config", "ERROR"):
            config._load_or_create_secret()
        with open(target) as f:
            self.assertEqual(f.read(), "x")


class ControlCharacters(Base):
    """A line break can't ride in on a name in the address, or on a password
    chpasswd reads as user:password lines."""

    def test_url_values(self):
        admin = self.client("alice")
        ok = {"ok": True, "stdout": "", "stderr": "", "rc": 0}
        with mock.patch.object(users, "_run", return_value=ok) as run, mock.patch("modules.samba.sync_user", return_value=""), \
                mock.patch.object(users.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)):
            for name in ("bob%0A", "bob%0D", "b%00ob", "bob%1B", "bob%7F"):
                with self.subTest(name):
                    r = admin.post(f"/users/api/users/{name}/password", json={"password": "new-password-1"})
                    self.assertEqual(r.status_code, 400)
                    self.assertIn("error", r.get_json())
            run.assert_not_called()
            self.assertEqual(admin.post("/users/api/users/bob/password", json={"password": "new-password-1"})
                             .status_code, 200)

    def test_app_hooks(self):
        self.assertRegex(read("app.py"), r"app\.before_request\(check_url_values\)")

    def test_password_line_breaks(self):
        admin = self.client("alice")
        ok = {"ok": True, "stdout": "", "stderr": "", "rc": 0}
        with mock.patch.object(users, "_run", return_value=ok) as run, mock.patch("modules.samba.sync_user", return_value=""), \
                mock.patch.object(users.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)):
            for pw in ("new-password-1\nroot:owned-root", "new-password-1\rroot:x", "new-password-1\0"):
                with self.subTest(repr(pw)):
                    r = admin.post("/users/api/users/bob/password", json={"password": pw})
                    self.assertEqual(r.status_code, 400)
                    r = admin.post("/users/api/users", json={"username": "carol", "password": pw})
                    self.assertEqual(r.status_code, 400)
            run.assert_not_called()


class SystemAccounts(Base):
    """root and the accounts services run as can't be deleted or changed from
    the Users page, nor the administrators' group, which would lock everyone out."""

    def test_refused(self):
        admin = self.client("alice")
        ok = {"ok": True, "stdout": "", "stderr": "", "rc": 0}
        uids = {"root": 0, "www-data": 33, "nobody": 65534, "bob": 1001}
        gids = {"root": 0, "users": 100, "nogroup": 65534, "family": 1001, "thothnas": 1500}
        with mock.patch.object(users, "_run", return_value=ok) as run, mock.patch("modules.samba.sync_user", return_value=""), \
                mock.patch.object(users.pwd, "getpwnam", side_effect=lambda n: mock.Mock(pw_uid=uids[n])), \
                mock.patch.object(users.grp, "getgrnam", side_effect=lambda n: mock.Mock(gr_gid=gids[n])), \
                mock.patch.object(users, "get_config", return_value=mock.Mock(allowed_group="thothnas")):
            calls = {
                "edit": lambda n: admin.put(f"/users/api/users/{n}", json={"shell": "/bin/sh"}),
                "delete": lambda n: admin.delete(f"/users/api/users/{n}", json={}),
                "password": lambda n: admin.post(f"/users/api/users/{n}/password", json={"password": "new-password-1"}),
                "lock": lambda n: admin.post(f"/users/api/users/{n}/lock", json={}),
                "unlock": lambda n: admin.post(f"/users/api/users/{n}/unlock", json={}),
            }
            for what, call in calls.items():
                for name in ("root", "www-data", "nobody"):
                    with self.subTest(what=what, user=name):
                        r = call(name)
                        self.assertEqual(r.status_code, 403)
                        self.assertIn("system account", r.get_json()["error"])
            for name in ("root", "users", "nogroup", "thothnas"):
                with self.subTest(group=name):
                    self.assertEqual(admin.delete(f"/users/api/groups/{name}", json={}).status_code, 403)
                    self.assertEqual(admin.put(f"/users/api/groups/{name}", json={"name": "x"}).status_code, 403)
            run.assert_not_called()
            # A system account may still be put in a group (a service user in a media group)
            self.assertEqual(admin.post("/users/api/users/www-data/groups", json={"group": "family"}).status_code, 200)
            for what, call in calls.items():
                with self.subTest(what=what, user="bob"):
                    self.assertEqual(call("bob").status_code, 200)
            self.assertEqual(admin.delete("/users/api/groups/family", json={}).status_code, 200)


@unittest.skipUnless(shutil.which("node"), "needs node")
class Toasts(unittest.TestCase):
    """showToast (static/js/main.js) shows its message as text: messages
    carry names (processes, files, packages) that anyone could choose."""

    def run_toast(self, msg, kind="info"):
        src = re.search(r"^function showToast\(.*?^}", read("static/js/main.js"), re.S | re.M).group(0)
        script = """
        const made = [];
        function el(tag) {
          const e = { tag, children: [], classList: { add() {} }, style: {}, _q: {}, _html: '',
            appendChild(c) { this.children.push(c); return c; }, append(...c) { this.children.push(...c); },
            remove() {}, querySelector(sel) { return this._q[sel] || (this._q[sel] = el('match')); } };
          Object.defineProperty(e, 'innerHTML', { get() { return this._html; },
                                                   set(v) { this._html = v; this._q = {}; } });
          made.push(e);
          return e;
        }
        globalThis.document = { getElementById: () => null, createElement: el, body: el('body') };
        globalThis.setTimeout = () => 0;
        globalThis.clearTimeout = () => {};
        const _ = s => s;  // main.js's translations, English
        const showErrorInPlace = () => false;  // no dialog open
        """ + src + """
        showToast(%s, %s);
        const toast = made.find(e => e.className && e.className.startsWith('toast '));
        console.log(JSON.stringify({ html: made.map(e => e._html).join(''),
                                     text: toast.querySelector('.toast-msg').textContent }));
        """ % (json.dumps(msg), json.dumps(kind))
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_message_is_text(self):
        evil = 'Priority of <img src=x onerror="alert(1)"> set'
        for kind in ("success", "error"):
            with self.subTest(kind):
                r = self.run_toast(evil, kind)
                self.assertEqual(r["text"], evil)
                self.assertNotIn("<img", r["html"])

    def test_not_escaped_twice(self):
        """Callers that escaped the message themselves would now show &amp;."""
        for path in [os.path.join(d, f) for d in ("templates", "static/js")
                     for d, _, files in os.walk(os.path.join(REPO, d)) for f in files if f.endswith((".html", ".js"))]:
            with open(path) as f:
                self.assertNotRegex(f.read(), r"showToast\(\s*esc\(", path)


if __name__ == "__main__":
    unittest.main()
