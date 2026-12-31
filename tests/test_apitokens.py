#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for API tokens (auth.api_token, modules/apitokens.py): a token
logs in as its owner for that request alone (no cookie), with its owner's
rights; read-only tokens only read; wrong, expired, deleted tokens and
owners who may no longer sign in are refused; making one needs the password
and can't be done with a token; only a hash is kept. The session interface
is hooked up as app.py does it. Runs without root, with passwords faked:

    python3 tests/test_apitokens.py
"""

import os
import pwd
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import support

from flask import Blueprint, jsonify, request, session

import auth
from db import get_db
from modules import apitokens

PASSWORDS = {"alice": "pw-alice", "bob": "pw-bob"}
ADMINS = {"alice"}
CONFIG = SimpleNamespace(allowed_group="thothnas", user_logins=True, session_timeout=30, hmac_validity=60)


def make_app():
    app = support.make_app((auth.auth_bp, ""), (apitokens.apitokens_bp, "/apitokens"))
    support.token_sessions(app)
    app.before_request(auth.check_request_source)
    app.before_request(auth.check_api_token)
    app.before_request(auth.check_access)

    @app.route("/api/admin-only", methods=["GET", "POST"])
    @auth.login_required
    def admin_only():
        return jsonify({"user": session["username"]})

    @app.route("/api/key")
    @auth.login_required
    @auth.admin_required
    def key():
        return jsonify({"key": "secret"})

    # Stand-ins with the endpoints of the routes a look-only token can't reach
    for name, endpoint in (("db", "api_table_data"), ("filebrowser", "api_download"), ("systems", "proxy")):
        bp = Blueprint(name, __name__)
        bp.add_url_rule("/x", endpoint, auth.login_required(lambda: jsonify({"ok": True})))
        app.register_blueprint(bp, url_prefix=f"/{name}")

    @app.route("/api/mine", methods=["GET", "POST"])
    @auth.login_required
    @auth.for_users
    def mine():
        return jsonify({"user": session["username"]})
    return app


class Tokens(unittest.TestCase):
    def setUp(self):
        support.clear("api_tokens", "login_sessions")
        patches = [
            mock.patch.object(auth, "check_password",
                              side_effect=lambda u, p: None if PASSWORDS.get(u) == p else "wrong"),
            mock.patch.object(apitokens, "check_password",
                              side_effect=lambda u, p: None if PASSWORDS.get(u) == p else "wrong"),
            mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
            mock.patch.object(auth, "get_config", return_value=CONFIG),
            mock.patch.object(auth, "account_error", side_effect=lambda u: None if u in PASSWORDS else "no such account"),
            mock.patch.object(auth.pwd, "getpwnam", side_effect=self.getpwnam),
            mock.patch.object(apitokens.pwd, "getpwnam", side_effect=self.getpwnam),
            mock.patch.object(auth, "SHADOW", os.path.join(support.scratch("shadow-"), "shadow")),
        ]
        self.uids = {"alice": 1000, "bob": 1001}
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.app = make_app()

    def getpwnam(self, name):
        if name not in self.uids:
            raise KeyError(name)
        return mock.Mock(pw_uid=self.uids[name], pw_gid=self.uids[name])

    def shadow(self, *lines):
        with open(auth.SHADOW, "w") as f:
            f.write("".join(line + "\n" for line in lines))

    def browser(self, user):
        """A signed-in browser, with a login id as start_session gives it."""
        c = support.client(self.app, user)
        with c.session_transaction() as s:
            s["sid"] = f"sid-{user}"
        with get_db() as conn:
            conn.execute("INSERT OR REPLACE INTO login_sessions (sid, username, created, last_seen) "
                         "VALUES (?, ?, ?, ?)", (f"sid-{user}", user, time.time(), time.time()))
        return c

    def make(self, user="alice", scope="full", days=90):
        c = self.browser(user)
        r = c.post("/apitokens/api/tokens", json={"name": "script", "scope": scope, "days": days,
                                                   "password": PASSWORDS[user]})
        self.assertEqual(r.status_code, 200, r.get_json())
        return r.get_json()["token"]

    def call(self, path, token, method="GET", **kw):
        c = self.app.test_client()
        return c.open(path, method=method, headers={"Authorization": f"Bearer {token}"}, **kw)

    def test_logs_in_as_owner_for_that_request(self):
        token = self.make()
        r = self.call("/api/admin-only", token, "POST")
        self.assertEqual(r.get_json(), {"user": "alice"})
        self.assertNotIn("Set-Cookie", r.headers, "no cookie is set")
        self.assertEqual(self.app.test_client().get("/api/admin-only").status_code, 302, "the next request isn't logged in")

    def test_owners_rights(self):
        token = self.make("bob")
        self.assertEqual(self.call("/api/mine", token).get_json(), {"user": "bob"})
        self.assertEqual(self.call("/api/admin-only", token).status_code, 403, "a regular user's token stays one")

    def test_read_only(self):
        token = self.make(scope="read")
        self.assertEqual(self.call("/api/admin-only", token).status_code, 200)
        r = self.call("/api/admin-only", token, "POST")
        self.assertEqual(r.status_code, 403)
        self.assertIn("only read", r.get_json()["error"])
        with self.app.test_request_context("/socket.io/", headers={"Authorization": f"Bearer {token}"}):
            self.assertEqual(auth.token_session(request.environ, request.path), {}, "no terminal")

    def test_refused(self):
        token = self.make()
        with self.assertLogs("auth", "WARNING") as logs:
            for bad in ("tn_wrong", token + "x", "", token.upper()):
                with self.subTest(bad):
                    r = self.call("/api/admin-only", bad)
                    self.assertEqual(r.status_code, 401)
        self.assertIn("Failed login for API-token from", logs.output[0], "fail2ban counts it")

    def test_fail2ban_counts_it(self):
        """The line a wrong token writes is one fail2ban's ThothNAS filter bans for,
        with the client's address as the host (fail2ban takes the date off first)."""
        import re
        from modules import fail2ban
        regex = re.search(r"^failregex = (.*)$", fail2ban.THOTHNAS_FILTER, re.M).group(1)
        regex = regex.replace("<HOST>", r"(?P<host>\S+)")
        with self.assertLogs("auth", "WARNING") as logs:
            self.call("/api/admin-only", "tn_wrong", environ_base={"REMOTE_ADDR": "198.51.100.7"})
        rec = logs.records[0]
        m = re.match(regex, f" - {rec.name} - {rec.levelname} - {rec.getMessage()}")
        self.assertTrue(m, rec.getMessage())
        self.assertEqual(m.group("host"), "198.51.100.7")

    def test_expired_deleted_and_owner_gone(self):
        token = self.make()
        with get_db() as conn:
            conn.execute("UPDATE api_tokens SET expires = ?", (int(time.time()) - 1,))
        self.assertEqual(self.call("/api/admin-only", token).status_code, 401)
        token = self.make(days=0)
        self.assertEqual(self.call("/api/admin-only", token).status_code, 200, "never expires")
        with mock.patch.object(auth, "is_user_in_group", return_value=False), \
                mock.patch.object(auth, "account_error", return_value="no login shell"):
            self.assertEqual(self.call("/api/admin-only", token).status_code, 401, "its owner can't sign in any more")
        support.clear("api_tokens")
        self.assertEqual(self.call("/api/admin-only", token).status_code, 401)

    def test_read_only_reaches_no_secrets(self):
        """An administrator's look-only token can't read what would let it
        change things: the database, files as root (/etc/thothnas.secret),
        other systems, admin_required key exports."""
        token = self.make(scope="read")
        for path in ("/db/x", "/filebrowser/x", "/systems/x", "/api/key"):
            with self.subTest(path):
                r = self.call(path, token)
                self.assertEqual(r.status_code, 403)
                self.assertIn("look-only", r.get_json()["error"])
        self.assertEqual(self.call("/api/admin-only", token).status_code, 200, "other pages still read")
        full = self.make()
        for path in ("/db/x", "/filebrowser/x", "/systems/x", "/api/key"):
            self.assertEqual(self.call(path, full).status_code, 200, path)
        # A regular user's file work runs as them: their look-only token reads their files
        bob = self.make("bob", scope="read")
        with self.app.test_request_context("/filebrowser/x", headers={"Authorization": f"Bearer {bob}"}):
            self.assertIsNone(auth.check_api_token())

    def test_refused_endpoints_exist(self):
        """The names in READ_REFUSED_ENDPOINTS are the real routes'."""
        from modules import filebrowser, systems
        app = support.make_app((filebrowser.filebrowser_bp, "/filebrowser"), (systems.systems_bp, "/systems"))
        for endpoint in auth.READ_REFUSED_ENDPOINTS:
            self.assertIn(endpoint, app.view_functions)

    def test_locked_or_expired_owner(self):
        token = self.make()
        self.shadow("alice:$y$j9T$abc:20000:0:99999:7:::")
        self.assertEqual(self.call("/api/admin-only", token).status_code, 200)
        self.shadow("alice:!$y$j9T$abc:20000:0:99999:7:::")
        self.assertEqual(self.call("/api/admin-only", token).status_code, 401, "usermod -L stops it")
        self.shadow(f"alice:$y$j9T$abc:20000:0:99999:7::{int(time.time() // 86400) - 1}:")
        self.assertEqual(self.call("/api/admin-only", token).status_code, 401, "an expired account too")
        self.shadow("alice:$y$j9T$abc:20000:0:99999:7::99999:")
        self.assertEqual(self.call("/api/admin-only", token).status_code, 200)

    def test_new_account_with_the_same_name(self):
        token = self.make()
        with get_db() as conn:
            self.assertEqual(conn.execute("SELECT uid FROM api_tokens").fetchone()["uid"], 1000)
        self.uids["alice"] = 1005
        self.assertEqual(self.call("/api/admin-only", token).status_code, 401, "another account, another uid")
        del self.uids["alice"]
        self.assertEqual(self.call("/api/admin-only", token).status_code, 401, "no account at all")

    def test_token_from_before_uids(self):
        token = self.make()
        with get_db() as conn:
            conn.execute("UPDATE api_tokens SET uid = NULL")
        self.assertEqual(self.call("/api/admin-only", token).status_code, 200)
        with get_db() as conn:
            self.assertEqual(conn.execute("SELECT uid FROM api_tokens").fetchone()["uid"], 1000, "takes its owner's")

    def test_deleting_the_account_deletes_its_tokens(self):
        from modules import users
        self.make("alice")
        self.make("bob")
        c = support.client(support.make_app((users.users_bp, "/users")))
        with mock.patch.object(users, "_run", return_value={"ok": True, "stderr": ""}), \
                mock.patch.object(users.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)), mock.patch.object(users.samba, "sync_user", return_value=""):
            self.assertEqual(c.delete("/users/api/users/bob", json={}).status_code, 200)
        with get_db() as conn:
            self.assertEqual([r[0] for r in conn.execute("SELECT username FROM api_tokens")], ["alice"])

    def test_only_a_hash_is_kept(self):
        token = self.make()
        with get_db() as conn:
            row = dict(conn.execute("SELECT * FROM api_tokens").fetchone())
        self.assertNotIn(token, str(row))
        self.assertEqual(row["token_hash"], auth.token_hash(token))
        listed = self.browser("alice").get("/apitokens/api/tokens").get_json()
        self.assertNotIn("token_hash", listed["tokens"][0])

    def test_making_needs_password_not_a_token(self):
        c = self.browser("alice")
        for body, why in (({"password": "nope"}, "password"), ({"name": ""}, "name"), ({"scope": "root"}, "may do"),
                          ({"days": 7}, "stops working")):
            with self.subTest(body):
                r = c.post("/apitokens/api/tokens", json={"name": "n", "scope": "full", "days": 30,
                                                           "password": "pw-alice", **body})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        token = self.make()
        r = self.call("/apitokens/api/tokens", token, "POST", json={"name": "more", "scope": "full", "days": 30,
                                                                      "password": "pw-alice"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.call("/apitokens/api/tokens", token).status_code, 403, "nor list them")

    def test_delete(self):
        alice, bob = self.make("alice"), self.make("bob")
        with get_db() as conn:
            ids = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM api_tokens")}
        self.assertEqual(self.browser("bob").delete(f"/apitokens/api/tokens/{ids['alice']}").status_code,
                         404, "not someone else's")
        self.assertEqual(self.call(f"/apitokens/api/tokens/{ids['alice']}", bob, "DELETE").status_code, 404)
        from modules import terminal
        with mock.patch.object(terminal, "end_owned") as end:
            self.assertEqual(self.call(f"/apitokens/api/tokens/{ids['bob']}", bob, "DELETE").status_code, 200,
                             "a token may delete itself")
        end.assert_called_once_with(f"token:{ids['bob']}")  # and a terminal it opened ends with it
        self.assertEqual(self.browser("alice").delete(f"/apitokens/api/tokens/{ids['alice']}")
                         .status_code, 200)
        self.assertEqual(self.call("/api/admin-only", alice).status_code, 401)


if __name__ == "__main__":
    unittest.main()
