#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for running one ThothNAS from another (modules/systems.py):
signing and checking requests, adding a system, and a request passed on to
a second server in this process. Runs without root against a throwaway
database, which both "systems" share:

    python3 tests/test_systems.py
"""

import atexit
import hashlib
import io
import json
import os
import shutil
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

TMP = tempfile.mkdtemp(prefix="tn-systems-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from flask import Flask, jsonify, request, session, url_for  # noqa: E402
from flask.sessions import SecureCookieSessionInterface  # noqa: E402
import simple_websocket  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from modules import systems  # noqa: E402

CONFIG = SimpleNamespace(allowed_group="thothnas")
ALLOWED = {"alice", "bob"}


class Sessions(SecureCookieSessionInterface):
    """As app.py's: a signed request is logged in for itself alone."""
    def open_session(self, app, request):
        user = systems.signed_user(request.environ)
        if user:
            return self.session_class({"username": user})
        return super().open_session(app, request)

    def save_session(self, app, session, response):
        if not systems.signed_user(request.environ):
            super().save_session(app, session, response)


def make_app():
    app = Flask(__name__, template_folder=os.path.join(REPO, "templates"))
    app.secret_key = "test"
    app.session_interface = Sessions()
    app.register_blueprint(systems.systems_bp, url_prefix="/systems")

    @app.route("/whoami", methods=["GET", "POST"])
    def whoami():
        if not session.get("username"):
            return jsonify({"error": "not logged in"}), 401
        return jsonify({"user": session["username"], "root": request.script_root,
                        "link": url_for("whoami"), "body": request.get_data(as_text=True),
                        "cookie": request.headers.get("Cookie")})

    @app.route("/go")
    def go():
        return "", 302, {"Location": "/whoami"}

    @app.route("/echo", websocket=True)
    def echo():
        if not session.get("username"):
            return jsonify({"error": "not logged in"}), 401
        ws = simple_websocket.Server(request.environ)
        ws.send(f"{session['username']} {request.script_root}")
        try:
            while (data := ws.receive()) is not None:
                ws.send(data)
        except simple_websocket.ConnectionClosed:
            pass
        return systems.svc.TakenOver()

    app.wsgi_app = systems.SignedRequests(app.wsgi_app)
    return app


def add_peer(name="nas-a", key="k" * 64):
    with db.get_db() as conn:
        return conn.execute("INSERT INTO system_peers (name, key) VALUES (?, ?)", (name, key)).lastrowid


def signed_environ(peer_id, key, path="/whoami", method="GET", user="alice", prefix="/systems/1",
                   ts=None, nonce=None, sig=None):
    ts = str(int(time.time())) if ts is None else ts
    nonce = nonce or os.urandom(8).hex()
    via, node = "nas-a", "https://10.0.0.2"
    sig = sig or systems.sign(key, systems._fields(peer_id, ts, nonce, method, path, user, prefix, via, node))
    return {"X-TN-Sign": f"1 {peer_id} {ts} {nonce} {sig}", "X-TN-User": user, "X-TN-Prefix": prefix,
            "X-TN-Via": via, "X-TN-Node": node}


class Base(unittest.TestCase):
    def setUp(self):
        patches = [mock.patch.object(systems, "get_config", return_value=CONFIG),
                   mock.patch.object(systems, "is_user_in_group", side_effect=lambda u, g: u in ALLOWED)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with db.get_db() as conn:
            conn.execute("DELETE FROM system_peers")
            conn.execute("DELETE FROM systems")
        # Turned on: most tests run other systems (Optin checks it off)
        systems.svc.save_settings(systems.PREFIX, {"run_others": True})


class Optin(Base):
    """Running other systems from this one is off until turned on."""

    def setUp(self):
        super().setUp()
        with db.get_db() as conn:
            conn.execute("DELETE FROM settings WHERE key = 'systems_run_others'")
            conn.execute("INSERT INTO systems (name, url, peer_id, key) VALUES ('nas-b', 'http://127.0.0.1:9', 1, ?)",
                         ("k" * 64,))
            self.node = conn.execute("SELECT id FROM systems").fetchone()[0]
        self.client = make_app().test_client()
        with self.client.session_transaction() as s:
            s["username"] = "alice"
        p = mock.patch.object(systems, "own_cert_sha256", return_value=None)
        p.start()
        self.addCleanup(p.stop)

    def test_off_by_default(self):
        st = self.client.get("/systems/api/state").get_json()
        self.assertFalse(st["run_others"])
        self.assertEqual(len(st["systems"]), 1, "systems added before stay listed")
        menu = self.client.get("/systems/api/menu").get_json()
        self.assertEqual(menu["systems"], [], "the switcher offers none")
        r = self.client.get(f"/systems/{self.node}/whoami", headers={"Accept": "application/json"})
        self.assertEqual(r.status_code, 403)
        self.assertIn("turned off", r.get_json()["error"])
        r = self.client.post("/systems/api/systems", json={"url": "http://10.0.0.9:5000", "username": "alice",
                                                          "password": "x"})
        self.assertEqual(r.status_code, 403)
        with mock.patch.object(systems, "_call", side_effect=RuntimeError("down")):
            self.assertEqual(self.client.delete(f"/systems/api/systems/{self.node}").status_code, 200,
                             "removing one still works")

    def test_turning_on(self):
        self.assertEqual(self.client.post("/systems/api/settings", json={"run_others": "yes"}).status_code, 400)
        self.assertEqual(self.client.post("/systems/api/settings", json={"run_others": True}).status_code, 200)
        self.assertTrue(self.client.get("/systems/api/state").get_json()["run_others"])
        self.assertEqual(len(self.client.get("/systems/api/menu").get_json()["systems"]), 1)
        self.client.post("/systems/api/settings", json={"run_others": False})
        self.assertFalse(systems.running_others())

    def test_upgrade_keeps_systems_already_added(self):
        """A NAS that ran other systems before the setting existed keeps doing
        so; one that didn't starts with it off, and a choice made stays."""
        db.init_db()
        self.assertTrue(systems.running_others())
        systems.svc.save_settings(systems.PREFIX, {"run_others": False})
        db.init_db()
        self.assertFalse(systems.running_others(), "turned off stays off")
        with db.get_db() as conn:
            conn.execute("DELETE FROM settings WHERE key = 'systems_run_others'")
            conn.execute("DELETE FROM systems")
        db.init_db()
        self.assertFalse(systems.running_others())


class Checking(Base):
    """The system being run: which signed requests it takes."""

    def setUp(self):
        super().setUp()
        self.client = make_app().test_client()
        self.peer = add_peer()

    def get(self, **kw):
        return self.client.get(kw.get("path", "/whoami"), headers=signed_environ(self.peer, "k" * 64, **kw))

    def test_signed_request_is_logged_in_under_the_prefix(self):
        self.client.set_cookie("session", "from-the-browser")
        r = self.get()
        self.assertEqual(r.status_code, 200, r.get_json())
        d = r.get_json()
        self.assertEqual((d["user"], d["root"], d["link"]), ("alice", "/systems/1", "/systems/1/whoami"))
        self.assertIsNone(d["cookie"], "a passed-on request mustn't carry cookies")
        self.assertNotIn("Set-Cookie", r.headers)

    def test_redirects_keep_the_prefix(self):
        r = self.get(path="/go")
        self.assertEqual(r.headers["Location"], "/systems/1/whoami")

    def test_refusals(self):
        old = str(int(time.time()) - systems.WINDOW - 5)
        cases = {
            "wrong key": dict(sig="0" * 64),
            "old": dict(ts=old),
            # Signed with the right key, but would never go stale
            "nan": dict(ts="nan"),
            "inf": dict(ts="inf"),
            "not allowed": dict(user="mallory"),
            "root": dict(user="root"),
            "bad prefix": dict(prefix="/evil"),
        }
        for name, kw in cases.items():
            with self.subTest(name):
                r = self.get(**kw)
                self.assertEqual(r.status_code, 401)
                self.assertEqual(r.headers.get("X-TN-Refused"), "1")
                self.assertIn("error", r.get_json())

    def test_signature_covers_the_path(self):
        headers = signed_environ(self.peer, "k" * 64, path="/whoami")
        self.assertEqual(self.client.get("/go", headers=headers).status_code, 401)

    def test_replay_refused(self):
        headers = signed_environ(self.peer, "k" * 64)
        self.assertEqual(self.client.get("/whoami", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/whoami", headers=headers).status_code, 401)

    def test_removed_peer_refused(self):
        with db.get_db() as conn:
            conn.execute("DELETE FROM system_peers")
        self.assertEqual(self.get().status_code, 401)

    def post(self, body, signed_body=None, content_type="text/plain", signed_type=None, version="2"):
        ts, nonce, path, user, prefix = str(int(time.time())), os.urandom(8).hex(), "/whoami", "alice", "/systems/1"
        via, node = "nas-a", "https://10.0.0.2"
        digest = hashlib.sha256(body if signed_body is None else signed_body).hexdigest()
        if version == "2":
            fields = systems._fields(self.peer, ts, nonce, "POST", path, user, prefix, via, node, digest,
                                     content_type if signed_type is None else signed_type)
        else:
            fields = systems._fields(self.peer, ts, nonce, "POST", path, user, prefix, via, node)
        headers = {"X-TN-Sign": f"{version} {self.peer} {ts} {nonce} {systems.sign('k' * 64, fields)}",
                   "X-TN-User": user, "X-TN-Prefix": prefix, "X-TN-Via": via, "X-TN-Node": node}
        if version == "2":
            headers["X-TN-Body"] = digest
        r = self.client.post(path, data=body, content_type=content_type, headers=headers)
        r.get_data()
        r.close()   # as a server does once it has sent the reply: the spooled body goes then
        return r

    def test_body_signed(self):
        r = self.post(b"x" * 300000)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(len(r.get_json()["body"]), 300000)
        self.assertEqual(self.post(b"").status_code, 200)

    def test_changed_body_refused(self):
        """Someone between the systems (plain http) can't change what a POST asks for."""
        r = self.post(b'{"script": "rm -rf /"}', signed_body=b'{"script": "true"}')
        self.assertEqual(r.status_code, 401)
        self.assertIn("body", r.get_json()["error"])
        r = self.post(b"a=1", content_type="application/x-www-form-urlencoded", signed_type="text/plain")
        self.assertEqual(r.status_code, 401)

    def test_old_signatures_only_without_a_body(self):
        """Version 1 (older ThothNAS) didn't cover the body: reads only."""
        self.assertEqual(self.get().status_code, 200)
        r = self.post(b"x=1", version="1")
        self.assertEqual(r.status_code, 401)
        self.assertIn("older ThothNAS", r.get_json()["error"])

    def test_body_not_read_before_the_signature(self):
        """Without the key nobody can make this spool a body."""
        reads = []

        class Stream(io.BytesIO):
            def read(self, *a):
                reads.append(a)
                return super().read(*a)
        headers = signed_environ(self.peer, "k" * 64, method="POST", sig="0" * 64)
        headers["X-TN-Sign"] = headers["X-TN-Sign"].replace("1 ", "2 ", 1)
        headers["X-TN-Body"] = "0" * 64
        r = self.client.post("/whoami", input_stream=Stream(b"x" * 1000), content_type="text/plain",
                             headers={**headers, "Content-Length": "1000"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(reads, [])

    def test_unsigned_request_unaffected(self):
        r = self.client.get("/whoami")
        self.assertEqual(r.status_code, 401)
        self.assertNotIn("X-TN-Refused", r.headers)


class Addresses(unittest.TestCase):
    def test_check_url(self):
        ok = {"192.168.1.20:5000": "https://192.168.1.20:5000", "http://nas.local/": "http://nas.local",
              "https://[fe80::1]:5000": "https://[fe80::1]:5000"}
        for given, want in ok.items():
            self.assertEqual(systems._check_url(given), want)
        for bad in ("ftp://nas", "https://nas/path", "https://user@nas", "https://nas?x=1", "https://", "https://a b"):
            with self.subTest(bad), self.assertRaises(ValueError):
                systems._check_url(bad)


class Server:
    """B: a second app, served over HTTP in this process."""

    def __init__(self):
        self.app = make_app()
        self.srv = make_server("127.0.0.1", 0, self.app, threaded=True)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Proxy(Base):
    """The system the browser is on: adding a system and passing requests on."""

    @classmethod
    def setUpClass(cls):
        cls.b = Server()

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def setUp(self):
        super().setUp()
        self.a = make_app()
        self.client = self.a.test_client()
        with self.client.session_transaction() as s:
            s["username"] = "alice"

    def add(self, password="right"):
        def check_login(user, pw):
            return None if pw == "right" else "Invalid username or password."
        with mock.patch.object(systems, "check_login", side_effect=check_login):
            return self.client.post("/systems/api/systems", json={"url": self.b.url, "username": "alice",
                                                                 "password": password})

    def test_add_and_open(self):
        self.assertEqual(self.add("wrong").status_code, 400)
        r = self.add()
        self.assertEqual(r.status_code, 200, r.get_json())
        node = r.get_json()["id"]
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_peers").fetchone()[0], 1)

        r = self.client.get(f"/systems/{node}/whoami?x=%2Fa%20b")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        d = json.loads(r.get_data())
        self.assertEqual((d["user"], d["root"]), ("alice", f"/systems/{node}"))

        r = self.client.post(f"/systems/{node}/whoami", data=b"x" * 200000, content_type="text/plain")
        self.assertEqual(len(json.loads(r.get_data())["body"]), 200000)

        r = self.client.get(f"/systems/{node}/go")
        self.assertEqual(r.headers["Location"], f"/systems/{node}/whoami")
        self.assertNotIn("Set-Cookie", r.headers)

        # Another user is only let in if the other system allows them
        with self.client.session_transaction() as s:
            s["username"] = "carol"
        r = self.client.get(f"/systems/{node}/whoami", headers={"Accept": "application/json"})
        self.assertEqual(r.status_code, 403)
        self.assertIn("carol", r.get_json()["error"])

    def test_websocket(self):
        """A console's WebSocket goes through to the other system, signed, and
        only from this system's own pages."""
        node = self.add().get_json()["id"]
        srv = make_server("127.0.0.1", 0, self.a, threaded=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        cookie = self.a.session_interface.get_signing_serializer(self.a).dumps({"username": "alice"})
        url = f"ws://127.0.0.1:{srv.server_port}/systems/{node}/echo"

        def connect(origin):
            return simple_websocket.Client.connect(url, headers={"Origin": origin, "Cookie": f"session={cookie}"})

        with mock.patch.object(systems, "still_signed_in", return_value=True):
            # simple_websocket's Host leaves the port out, so Origin does too
            ws = connect("http://127.0.0.1")
            try:
                self.assertEqual(ws.receive(timeout=5), f"alice /systems/{node}")
                ws.send(b"\x00binary\xff" * 5000)
                self.assertEqual(ws.receive(timeout=5), b"\x00binary\xff" * 5000)
            finally:
                ws.close()
            with self.assertRaises(simple_websocket.ConnectionError):
                connect("http://evil.example")

    def test_version_kept_up_to_date(self):
        """The other system's replies carry its version: after an upgrade, the
        menu and the Systems page show the new one without asking it again."""
        node = self.add().get_json()["id"]
        old = systems._version
        self.addCleanup(setattr, systems, "_version", old)
        systems._version = "9.9.9+upgraded"
        r = self.client.get(f"/systems/{node}/whoami")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(systems.VERSION_HEADER, r.headers, "the browser doesn't need it")
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT version FROM systems WHERE id = ?", (node,)).fetchone()[0],
                             "9.9.9+upgraded")
        menu = self.client.get("/systems/api/menu").get_json()
        self.assertEqual(menu["version"], "9.9.9+upgraded", "this system's own")
        self.assertEqual(menu["systems"][0]["version"], "9.9.9+upgraded")
        unsigned = make_app().test_client().get("/whoami")
        self.assertNotIn(systems.VERSION_HEADER, unsigned.headers, "only the system running this one learns it")

    def test_remove_tells_the_other_system(self):
        from modules import terminal
        node = self.add().get_json()["id"]
        with db.get_db() as conn:
            peer = conn.execute("SELECT id FROM system_peers").fetchone()[0]
        with mock.patch.object(terminal, "end_owned") as end:
            r = self.client.delete(f"/systems/api/systems/{node}")
        self.assertEqual(r.get_json(), {"ok": True, "note": ""})
        end.assert_called_once_with(f"peer:{peer}")  # terminals opened from it end with it
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_peers").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM systems").fetchone()[0], 0)

    def test_unreachable(self):
        with db.get_db() as conn:
            node = conn.execute("INSERT INTO systems (name, url, peer_id, key) VALUES ('gone', 'http://127.0.0.1:9', 1, ?)",
                                ("k" * 64,)).lastrowid
        r = self.client.get(f"/systems/{node}/whoami", headers={"Accept": "application/json"})
        self.assertEqual(r.status_code, 502)
        self.assertIn("can't be reached", r.get_json()["error"])


class CertificateFirst(Base):
    """Adding a system over https: its certificate is shown and confirmed
    before the password is sent, and the password goes only to that one."""

    CERT = "ab" * 32

    def setUp(self):
        super().setUp()
        self.client = make_app().test_client()
        with self.client.session_transaction() as s:
            s["username"] = "alice"
        self.sent = []
        p = mock.patch.object(systems, "_connect", side_effect=self.connect)
        p.start()
        self.addCleanup(p.stop)

    def connect(self, url, pinned=None, timeout=None):
        """A server whose certificate is CERT, as _connect sees it."""
        if pinned and pinned != self.CERT:
            raise systems.CertChanged()
        test = self

        class Conn:
            def request(self, method, path, body=None, headers=None):
                test.sent.append(json.loads(body))

            def getresponse(self):
                answer = {"peer": 7, "key": "c" * 64, "name": "nas-b", "version": "1.0"}
                return SimpleNamespace(status=200, read=lambda: json.dumps(answer).encode())

            def close(self):
                pass
        return Conn(), self.CERT

    def add(self, **kw):
        return self.client.post("/systems/api/systems", json={"url": "https://10.0.0.9:5000", "username": "alice",
                                                             "password": "secret", **kw})

    def test_shown_before_the_password(self):
        r = self.add()
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.get_json()["confirm_cert"], self.CERT)
        self.assertEqual(self.sent, [], "nothing may be sent before the certificate is confirmed")
        r = self.add(cert_sha256=self.CERT.upper())
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.sent[0]["password"], "secret")
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT cert_sha256 FROM systems").fetchone()[0], self.CERT)

    def test_another_certificate_gets_nothing(self):
        """Someone in between after the user checked: the password isn't sent."""
        r = self.add(cert_sha256="cd" * 32)
        self.assertEqual(r.status_code, 409)
        self.assertIn("different certificate", r.get_json()["error"])
        self.assertEqual(self.sent, [])

    def test_not_a_fingerprint(self):
        for bad in ("xyz", "ab" * 31, "é" * 64):
            with self.subTest(bad):
                self.assertEqual(self.add(cert_sha256=bad).status_code, 400)
        self.assertEqual(self.sent, [])

    def test_plain_http_has_nothing_to_check(self):
        r = self.client.post("/systems/api/systems", json={"url": "http://10.0.0.9:5000", "username": "alice",
                                                          "password": "secret"})
        self.assertEqual(r.status_code, 200, r.get_json())


class OwnCertificate(Base):
    """What a system shows of its own certificate is what another one sees."""

    @unittest.skipUnless(__import__("shutil").which("openssl"), "needs openssl")
    def test_matches_openssl_and_skips_the_chain(self):
        import subprocess
        d = tempfile.mkdtemp(dir=TMP)
        pems = []
        for name in ("server", "ca"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-keyout", f"{d}/{name}.key", "-out", f"{d}/{name}.pem", "-days", "1",
                            "-subj", f"/CN={name}"], check=True, capture_output=True)
            with open(f"{d}/{name}.pem") as f:
                pems.append(f.read())
        with open(f"{d}/chain.pem", "w") as f:
            f.write("".join(pems))
        out = subprocess.run(["openssl", "x509", "-in", f"{d}/server.pem", "-noout", "-fingerprint", "-sha256"],
                             check=True, capture_output=True, text=True).stdout
        expected = out.split("=", 1)[1].strip().replace(":", "").lower()
        for path in (f"{d}/server.pem", f"{d}/chain.pem"):
            with self.subTest(path), mock.patch.object(systems, "get_config", return_value=SimpleNamespace(
                    use_https=True, ssl_cert=path, allowed_group="thothnas")):
                self.assertEqual(systems.own_cert_sha256(), expected)

    def test_none_without_https(self):
        for c in (SimpleNamespace(use_https=False, ssl_cert="/x"), SimpleNamespace(use_https=True, ssl_cert=None),
                  SimpleNamespace(use_https=True, ssl_cert="/no/such/file")):
            with mock.patch.object(systems, "get_config", return_value=c):
                self.assertIsNone(systems.own_cert_sha256())


class EnrollCodes(Base):
    """Being added asks for a two-factor code; wrong ones lock the user as
    at the login page, though each try comes with the password again."""

    def test_locked(self):
        from modules import twofactor
        twofactor._failures.clear()
        self.addCleanup(twofactor._failures.clear)
        secret = twofactor.new_secret()
        with db.get_db() as conn:
            conn.execute("INSERT OR REPLACE INTO twofactor_users (username, secret, enabled) VALUES ('alice', ?, 1)",
                         (secret,))

        def forget():
            with db.get_db() as conn:
                conn.execute("DELETE FROM twofactor_users")
        self.addCleanup(forget)
        client = make_app().test_client()
        enroll = lambda code: client.post("/systems/api/enroll", json={"username": "alice", "password": "right",
                                                                       "name": "nas-a", "code": code})
        with mock.patch.object(systems, "check_login", return_value=None), self.assertLogs("modules.systems"):
            for _ in range(twofactor.LOCK_TRIES):
                self.assertEqual(enroll("000000").status_code, 403)
            r = enroll(twofactor.code_at(secret, int(time.time() // twofactor.STEP)))
        self.assertEqual(r.status_code, 429)
        self.assertIn("too many", r.get_json()["error"])
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_peers").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
