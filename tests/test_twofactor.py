#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for two-factor login (modules/twofactor.py and the login page
in auth.py): the TOTP codes, setting it up, recovery codes, a code working
only once, and the login steps. Runs without root against a throwaway
database, with the password check faked:

    python3 tests/test_twofactor.py
"""

import atexit
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-twofactor-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from flask import Flask  # noqa: E402

import auth  # noqa: E402
import i18n  # noqa: E402
from appearance import appearance_bp  # noqa: E402
from modules import twofactor  # noqa: E402

PASSWORDS = {"alice": "pw-alice", "bob": "pw-bob"}


def fake_check_login(username, password):
    return None if PASSWORDS.get(username) == password else "Invalid username or password."


def make_app():
    app = Flask(__name__, template_folder=os.path.join(REPO, "templates"),
                static_folder=os.path.join(REPO, "static"))
    app.secret_key = "test"
    i18n.init_app(app)
    app.register_blueprint(auth.auth_bp)
    app.register_blueprint(appearance_bp)
    app.register_blueprint(twofactor.twofactor_bp, url_prefix="/twofactor")

    @app.route("/")
    def dashboard():
        return "home"
    return app


def current_code(secret, offset=0):
    return twofactor.code_at(secret, int(time.time() // twofactor.STEP) + offset)


class Totp(unittest.TestCase):
    def test_rfc6238_vectors(self):
        # RFC 6238 appendix B, SHA-1 secret "12345678901234567890", last six digits
        import base64
        secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
        for t, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")):
            self.assertEqual(twofactor.code_at(secret, t // 30), code)

    def test_window(self):
        secret = twofactor.new_secret()
        now = time.time()
        step = int(now // 30)
        self.assertEqual(twofactor._matching_step(secret, twofactor.code_at(secret, step - 1), 0, now), step - 1)
        self.assertEqual(twofactor._matching_step(secret, twofactor.code_at(secret, step - 3), 0, now), 0)
        # Not again after it was used
        self.assertEqual(twofactor._matching_step(secret, twofactor.code_at(secret, step), step, now), 0)

    def test_uri(self):
        uri = twofactor.otpauth_uri("alice", "ABCD")
        self.assertTrue(uri.startswith("otpauth://totp/ThothNAS"))
        self.assertIn("secret=ABCD", uri)


class LoginBase(unittest.TestCase):
    def setUp(self):
        with db.get_db() as conn:
            conn.execute("DELETE FROM twofactor_users")
        twofactor._failures.clear()
        self.app = make_app()
        self.patch = mock.patch.object(auth, "check_login", side_effect=fake_check_login)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        # Both are administrators unless a test says otherwise
        self.admins = {"alice", "bob"}
        admin = mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in self.admins)
        admin.start()
        self.addCleanup(admin.stop)

    def login(self, client, user="alice"):
        return client.post("/login", data={"username": user, "password": PASSWORDS[user], "next": "/"})

    def enable(self, user="alice"):
        """Set it up through the routes, as the Settings page does."""
        c = self.app.test_client()
        self.login(c, user)
        r = c.post("/twofactor/api/setup", json={})
        self.assertEqual(r.status_code, 200, r.get_json())
        secret = r.get_json()["secret"].replace(" ", "")
        self.assertEqual(c.post("/twofactor/api/confirm", json={"code": "000000" if current_code(secret) != "000000"
                                                                else "111111"}).status_code, 400)
        r = c.post("/twofactor/api/confirm", json={"code": current_code(secret)})
        self.assertEqual(r.status_code, 200, r.get_json())
        codes = r.get_json()["recovery"]
        self.assertEqual(len(codes), 10)
        # The step just used for confirming is spent; later logins use the next one
        with db.get_db() as conn:
            conn.execute("UPDATE twofactor_users SET last_step = last_step - 2 WHERE username = ?", (user,))
        return secret, codes


class Login(LoginBase):
    def test_without_two_factor(self):
        c = self.app.test_client()
        r = self.login(c)
        self.assertEqual(r.status_code, 302)
        with c.session_transaction() as s:
            self.assertEqual(s.get("username"), "alice")

    def test_code_needed(self):
        secret, _ = self.enable()
        c = self.app.test_client()
        r = self.login(c)
        self.assertEqual(r.status_code, 302)
        with c.session_transaction() as s:
            self.assertNotIn("username", s)
            self.assertEqual(s.get("2fa_user"), "alice")
        page = c.get("/login").get_data(as_text=True)
        self.assertIn('name="code"', page)
        self.assertNotIn('name="password"', page)
        # A protected page isn't reachable yet
        self.assertEqual(c.get("/twofactor/api/status").status_code, 302)
        r = c.post("/login", data={"code": current_code(secret)})
        self.assertEqual(r.status_code, 302)
        with c.session_transaction() as s:
            self.assertEqual(s.get("username"), "alice")
            self.assertNotIn("2fa_user", s)

    def test_code_works_once(self):
        secret, _ = self.enable()
        code = current_code(secret)
        c1, c2 = self.app.test_client(), self.app.test_client()
        self.login(c1)
        self.login(c2)
        c1.post("/login", data={"code": code})
        with self.assertLogs("auth", "WARNING"):
            c2.post("/login", data={"code": code})
        with c2.session_transaction() as s:
            self.assertNotIn("username", s)

    def test_wrong_codes_end_the_attempt(self):
        self.enable()
        c = self.app.test_client()
        self.login(c)
        with self.assertLogs("auth", "WARNING") as logs:
            for _ in range(twofactor.ATTEMPT_TRIES):
                page = c.post("/login", data={"code": "abc"}).get_data(as_text=True)
        # fail2ban's pattern counts these
        self.assertTrue(all(re.search(r"Failed login for alice from \S+", m) for m in logs.output))
        self.assertIn("Too many wrong codes", page)
        with c.session_transaction() as s:
            self.assertNotIn("2fa_user", s)

    def test_expired(self):
        secret, _ = self.enable()
        c = self.app.test_client()
        self.login(c)
        with c.session_transaction() as s:
            s["2fa_since"] = time.time() - auth.CODE_SECONDS - 1
        page = c.post("/login", data={"code": current_code(secret)}).get_data(as_text=True)
        self.assertIn("took too long", page)

    def test_recovery_code_once(self):
        _, codes = self.enable()
        for expect in (True, False):
            c = self.app.test_client()
            self.login(c)
            c.post("/login", data={"code": codes[0].upper()})
            with c.session_transaction() as s:
                self.assertEqual(s.get("username") == "alice", expect)
        with db.get_db() as conn:
            import json
            left = json.loads(conn.execute("SELECT recovery FROM twofactor_users").fetchone()[0])
        self.assertEqual(len(left), 9)

    def test_new_recovery_codes_need_a_code(self):
        secret, codes = self.enable()
        c = self.app.test_client()
        self.login(c)
        c.post("/login", data={"code": current_code(secret)})
        for body in ({}, {"code": "000000"}):
            self.assertEqual(c.post("/twofactor/api/recovery", json=body).status_code, 400, body)
        twofactor._failures.clear()
        # A recovery code will do, for someone who lost their phone
        r = c.post("/twofactor/api/recovery", json={"code": codes[1]})
        self.assertEqual(r.status_code, 200, r.get_json())
        new = r.get_json()["recovery"]
        self.assertEqual(len(new), 10)
        self.assertEqual(twofactor.verify("alice", codes[2]), "", "the old codes stop working")
        self.assertEqual(twofactor.verify("alice", new[0]), "recovery")

    def test_not_with_a_token(self):
        secret, codes = self.enable()
        c = self.app.test_client()
        self.login(c)
        c.post("/login", data={"code": current_code(secret)})
        token = {auth.TOKEN_KEY: {"id": 1, "username": "alice", "scope": "full"}}
        for path, body in (("recovery", {"code": codes[0]}), ("disable", {"code": codes[0]}),
                           ("disable", {"username": "bob"}), ("setup", {}), ("confirm", {"code": "123456"})):
            r = c.post(f"/twofactor/api/{path}", json=body, environ_overrides=token)
            self.assertEqual(r.status_code, 403, path)
        self.assertEqual(c.get("/twofactor/api/status", environ_overrides=token).status_code, 200)
        self.assertTrue(twofactor.required("alice"))
        self.assertEqual(twofactor.verify("alice", codes[0]), "recovery", "not used up by a refused request")

    def test_turn_off(self):
        secret, _ = self.enable("alice")
        self.enable("bob")
        c = self.app.test_client()
        self.login(c)
        c.post("/login", data={"code": current_code(secret)})
        self.assertEqual(c.get("/twofactor/api/status").get_json()["others"], ["bob"])
        # Yourself only with a code
        self.assertEqual(c.post("/twofactor/api/disable", json={}).status_code, 400)
        # Someone else who lost their phone
        self.assertEqual(c.post("/twofactor/api/disable", json={"username": "bob"}).status_code, 200)
        self.assertFalse(twofactor.required("bob"))
        self.assertTrue(twofactor.required("alice"))

    def test_regular_user_only_their_own(self):
        """A regular user (not an administrator) neither sees nor turns off
        anyone else's."""
        self.enable("alice")
        self.admins = {"alice"}
        c = self.app.test_client()
        self.login(c, "bob")
        self.assertEqual(c.get("/twofactor/api/status").get_json()["others"], [])
        self.assertEqual(c.post("/twofactor/api/disable", json={"username": "alice"}).status_code, 403)
        self.assertTrue(twofactor.required("alice"))

    def test_setup_not_on_until_confirmed(self):
        c = self.app.test_client()
        self.login(c)
        c.post("/twofactor/api/setup", json={})
        self.assertFalse(twofactor.required("alice"))
        c2 = self.app.test_client()
        self.login(c2)
        with c2.session_transaction() as s:
            self.assertEqual(s.get("username"), "alice")


class Lockout(LoginBase):
    """Wrong codes are counted on the server: per login waiting for a code
    (its cookie holds only an id, and a browser can send an old copy of it
    again) and per user."""

    def test_replayed_cookie_doesnt_reset_the_count(self):
        """Sending the first cookie again every time doesn't start the count
        over, and once the tries are used up the right code doesn't help."""
        secret, _ = self.enable()
        c = self.app.test_client()
        self.login(c)
        fresh = c.get_cookie("session").value  # the code step's cookie, no wrong codes yet
        pages = []
        with self.assertLogs("auth", "WARNING"):
            for _ in range(twofactor.ATTEMPT_TRIES):
                c.set_cookie("session", fresh)
                pages.append(c.post("/login", data={"code": "000000"}).get_data(as_text=True))
        self.assertTrue(all("That code isn" in p for p in pages[:-1]))
        self.assertIn("Too many wrong codes", pages[-1])
        c.set_cookie("session", fresh)
        page = c.post("/login", data={"code": current_code(secret)}).get_data(as_text=True)
        self.assertIn("Too many wrong codes", page)
        with c.session_transaction() as s:
            self.assertNotIn("username", s)
            self.assertNotIn("2fa_user", s)

    def test_locked_across_logins(self):
        """Signing in again with the password doesn't give new tries."""
        secret, _ = self.enable()
        with self.assertLogs("auth", "WARNING"):
            for _ in range(twofactor.LOCK_TRIES):
                c = self.app.test_client()
                self.login(c)
                c.post("/login", data={"code": "000000"})
        c = self.app.test_client()
        self.login(c)
        self.assertTrue(twofactor.locked("alice"))
        self.assertIn("Too many wrong codes", c.post("/login", data={"code": current_code(secret)}).get_data(as_text=True))

    def test_recovery_codes_locked_too(self):
        _, codes = self.enable()
        twofactor._failures["alice"] = [time.time()] * twofactor.LOCK_TRIES
        with self.assertLogs("modules.twofactor", "WARNING"):
            self.assertEqual(twofactor.verify("alice", codes[0]), "")
        twofactor._failures.clear()
        self.assertEqual(twofactor.verify("alice", codes[0]), "recovery", "not used up while locked")

    def test_ages_out(self):
        secret, _ = self.enable()
        twofactor._failures["alice"] = [time.time() - twofactor.LOCK_SECONDS - 1] * twofactor.LOCK_TRIES
        self.assertFalse(twofactor.locked("alice"))
        self.assertEqual(twofactor.verify("alice", current_code(secret)), "totp")

    def test_right_code_clears_the_count(self):
        secret, _ = self.enable()
        for _ in range(twofactor.LOCK_TRIES - 1):
            twofactor.verify("alice", "000000")
        self.assertEqual(twofactor.verify("alice", current_code(secret)), "totp")
        self.assertNotIn("alice", twofactor._failures)

    def test_per_user(self):
        self.enable("alice")
        secret, _ = self.enable("bob")
        twofactor._failures["alice"] = [time.time()] * twofactor.LOCK_TRIES
        self.assertTrue(twofactor.locked("alice"))
        self.assertFalse(twofactor.locked("bob"))
        self.assertEqual(twofactor.verify("bob", current_code(secret)), "totp")

    def test_turning_off_needs_a_code_while_locked(self):
        """The Settings page's own check of a code counts and is locked too."""
        secret, _ = self.enable()
        c = self.app.test_client()
        self.login(c)
        c.post("/login", data={"code": current_code(secret)})
        twofactor._failures["alice"] = [time.time()] * twofactor.LOCK_TRIES
        with db.get_db() as conn:
            conn.execute("UPDATE twofactor_users SET last_step = 0")
        with self.assertLogs("modules.twofactor", "WARNING"):
            r = c.post("/twofactor/api/disable", json={"code": current_code(secret)})
        self.assertEqual(r.status_code, 400)
        self.assertTrue(twofactor.required("alice"))


if __name__ == "__main__":
    unittest.main()
