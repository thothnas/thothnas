#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Every section a role can be given (modules/roles.py SECTIONS), every GET
route, as someone whose role only views it: no reply holds a secret, no GET
changes the database or writes a file, and none is refused. Then every
section, as an administrator's look-only API token: it reads what a role
could view and no secret, and the sections no role may view are refused.

Secrets are markers put first in every database column that can hold one
(passwords, tokens, keys, scripts, extra options, environments) and in the
sections' settings of that kind. System commands are faked (they answer
nothing) and the network is off, so nothing on this machine is touched. A new
GET route in an open section is checked without anyone remembering to.
Runs without root:

    python3 tests/test_roles_sweep.py
"""

import importlib
import itertools
import json
import re
import sqlite3
import subprocess
import unittest
import urllib.error
from types import SimpleNamespace
from unittest import mock

import support

from flask import Blueprint

import auth
import db
from modules import roles, svc

CONFIG = SimpleNamespace(allowed_group="thothnas", user_logins=True, session_timeout=30, hmac_validity=60)
MARK = "MARK-"
# Column (or setting) names that hold something only administrators may see,
# and columns of a particular table that do (elsewhere the same name doesn't:
# mount options, a temperature reading's value, ZFS's module option lines)
SECRET_RE = re.compile(r"passw|passphrase|secret|token|private_?key|preshared|crypt_|salt$|(^|_)(pre|post)_?script$|^preexec$|"
                       r"^postexec$|^env$|^custom$|rsync_args|^hash$|^body$|last_error|access_key|hook_cmd")
SECRET_COLS = {"borg_env_vars.value", "restic_repos.options", "rsync_jobs.extra", "rsync_modules.extra",
               "cloudsync_jobs.extra", "tempmon_sensors.script", "network_ifaces.wifi"}


def secret(table, col) -> bool:
    return bool(SECRET_RE.search(col)) or f"{table}.{col}" in SECRET_COLS
# Text columns that hold JSON: the markers go inside, so the code reading them works
JSON_COLS = {"env", "config", "aio", "results"}
# Tables a GET may change: the person's own "seen" marks and preferences
MAY_CHANGE = {"user_prefs", "prefs", "login_sessions", "api_tokens"}
# Values for URL parts that pick a kind of thing
PARTS = {"kind": ["snapshot", "scrub", "replicate", "send", "balance", "zfs-snapshot", "zfs-scrub", "zfs-replicate",
                  "btrfs-snapshot", "btrfs-scrub", "btrfs-send", "btrfs-balance"],
         "what": ["status", "history", "iostat", "properties"], "which": ["zed", "jobs", "unlock"],
         "op": ["scrub", "balance"]}
QUERY = {"name": "pool/x", "dataset": "pool", "device": "/dev/sdx", "path": "/srv", "range": "24h", "uuid": "x",
         "source": ""}


def fake_run(cmd, *a, **kw):
    text = kw.get("text") or kw.get("universal_newlines") or kw.get("encoding")
    return subprocess.CompletedProcess(cmd, 0, "" if text else b"", "" if text else b"")


class FakePopen:
    def __init__(self, cmd, *a, **kw):
        self.args, self.returncode, self.pid = cmd, 0, 1
        self.stdout = iter(())
        self.stderr = None

    def communicate(self, *a, **kw):
        return "", ""

    def wait(self, *a, **kw):
        return 0

    def poll(self):
        return 0

    def kill(self):
        pass

    terminate = kill

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def open_sections(every=False) -> dict:
    """{section: (module, blueprint)} for every section a role can be given,
    or with every, for each in SECTIONS that is a module of its own."""
    out = {}
    for sid, (_, _, cap) in roles.SECTIONS.items():
        if not cap and not every:
            continue
        try:
            mod = importlib.import_module(f"modules.{sid}")
        except ModuleNotFoundError:
            if not every:
                raise
            continue  # auth, db, tasks...: not under modules/
        bp = next((v for v in vars(mod).values() if isinstance(v, Blueprint) and v.name == sid), None)
        if bp:
            out[sid] = (mod, bp)
    return out


def seed(sections):
    """A row in every table, markers in its secret columns; the sections'
    secret settings too."""
    with db.get_db() as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                             "AND name NOT LIKE 'sqlite_%'")]
        for t in tables:
            if t in ("roles", "role_grants", "role_groups", "settings") or t in MAY_CHANGE:
                continue
            cols = conn.execute(f'PRAGMA table_info("{t}")').fetchall()
            v = {}
            for c in cols:
                name, typ = c["name"], (c["type"] or "").upper()
                if c["pk"] and "INT" in typ:
                    v[name] = 1
                elif name == "aio":
                    v[name] = json.dumps({"before_hook_cmd": f"{MARK}{t}.aio", "after_hook_cmd": f"{MARK}{t}.aio"})
                elif name in JSON_COLS:
                    v[name] = json.dumps({"KEY": f"{MARK}{t}.{name}"} if secret(t, name) else {})
                elif secret(t, name):
                    v[name] = f"{MARK}{t}.{name}"
                elif "INT" in typ or "REAL" in typ:
                    v[name] = 1
                elif name.endswith("_time"):
                    v[name] = "00:30"
                elif name.endswith("_days"):
                    v[name] = "12345"
                else:
                    v[name] = f"x-{t}-{name}"
            try:
                conn.execute(f'INSERT INTO "{t}" ({", ".join(chr(34) + k + chr(34) for k in v)}) '
                             f'VALUES ({", ".join("?" * len(v))})', list(v.values()))
            except sqlite3.Error:
                pass
    for sid, (mod, _) in sections.items():
        prefix, defaults = getattr(mod, "PREFIX", None), getattr(mod, "DEFAULTS", None)
        if isinstance(prefix, str) and isinstance(defaults, dict):
            marked = {k: f"{MARK}{sid}.{k}" for k in defaults if SECRET_RE.search(k)}
            if marked:
                db.set_settings({prefix + k: val for k, val in marked.items()})


def snapshot() -> dict:
    with db.get_db() as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                             "AND name NOT LIKE 'sqlite_%'")]
        return {t: conn.execute(f'SELECT * FROM "{t}"').fetchall() and
                [tuple(r) for r in conn.execute(f'SELECT * FROM "{t}" ORDER BY rowid')]
                for t in tables if t not in MAY_CHANGE}


# Werkzeug routes a WebSocket rule (a VM's console) only for a WebSocket's handshake
UPGRADE = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
           "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Origin": "http://localhost"}


def upgrade(app, endpoint) -> dict:
    return UPGRADE if any(r.websocket for r in app.url_map.iter_rules(endpoint)) else {}


def urls(app, sid):
    """Every GET route of the section, with its URL parts filled in."""
    for rule in app.url_map.iter_rules():
        if not rule.endpoint.startswith(sid + ".") or "GET" not in rule.methods:
            continue
        names = list(rule.arguments)
        choices = []
        for n in names:
            conv = rule._converters.get(n)
            if type(conv).__name__ == "IntegerConverter":
                choices.append(["1"])
            else:
                choices.append(PARTS.get(n, ["x"]))
        for combo in itertools.product(*choices):
            path = rule.rule
            for n, val in zip(names, combo):
                path = re.sub(rf"<(?:[^:>]+:)?{n}>", val, path)
            yield rule.endpoint, path


class Sweep(unittest.TestCase):
    every = False

    def setUp(self):
        support.clear("roles", "role_grants", "role_groups")
        self.sections = open_sections(self.every)
        patches = [
            mock.patch.object(auth, "get_config", return_value=CONFIG),
            mock.patch.object(roles, "get_config", return_value=CONFIG),
            mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: False),
            mock.patch.object(roles, "user_groups", side_effect=lambda u: ["bob", "viewers"] if u == "bob" else [u]),
            mock.patch("subprocess.run", side_effect=fake_run),
            mock.patch("subprocess.Popen", FakePopen),
            mock.patch("subprocess.check_output", side_effect=lambda *a, **k: ""),
            mock.patch("subprocess.call", return_value=0),
            mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("no network in tests")),
        ]
        self.files = []
        patches.append(mock.patch.object(svc, "write_file", side_effect=lambda path, *a, **k: self.files.append(path)))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        support.installed(self)
        seed(self.sections)
        with db.get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES ('viewers')").lastrowid
            conn.execute("INSERT INTO role_groups VALUES (?, 'viewers')", (rid,))
            for sid in self.sections:
                conn.execute("INSERT INTO role_grants VALUES (?, ?, 'view')", (rid, sid))
        self.app = support.make_app(*[(bp, f"/{sid}") for sid, (_, bp) in self.sections.items()])
        self.app.before_request(auth.check_access)

    def sweep(self, only=None):
        client = support.client(self.app, "bob")
        leaks, writes, refused, crashed, checked = [], [], [], [], 0
        for sid in self.sections:
            if only and sid not in only:
                continue
            for endpoint, path in urls(self.app, sid):
                before, self.files[:] = snapshot(), []
                r = client.get(path, query_string=QUERY, headers=upgrade(self.app, endpoint))
                checked += 1
                body = r.get_data(as_text=True)
                found = sorted(set(re.findall(rf"{MARK}[\w.]+", body)))
                if found:
                    leaks.append(f"{path}: {', '.join(found)}")
                # @admin_required routes stay with administrators, roles or not
                admin_only = getattr(self.app.view_functions[endpoint], "_for_users", None) is False
                if r.status_code == 403 and not admin_only:
                    refused.append(path)
                if admin_only and r.status_code != 403:
                    refused.append(f"{path} (admin_required, but let through)")
                # Pages need app.py's template filters and hold no data (their API does)
                if r.status_code >= 500 and "/api/" in path:
                    crashed.append(f"{path} ({r.status_code})")
                after = snapshot()
                changed = [t for t in after if after[t] != before.get(t)]
                if changed or self.files:
                    writes.append(f"{path}: tables {changed} files {self.files}")
        return leaks, writes, refused, crashed, checked

    def test_every_get(self):
        leaks, writes, refused, crashed, checked = self.sweep()
        print(f"\n{checked} GETs in {len(self.sections)} sections; {len(crashed)} failed on the faked commands "
              f"(not checked further): {', '.join(crashed[:12])}{'...' if len(crashed) > 12 else ''}")
        self.assertEqual(leaks, [], "these GETs show what only administrators may see")
        self.assertEqual(writes, [], "these GETs change something")
        self.assertEqual(refused, [], "view should let these GETs through, and only these")
        self.assertGreater(checked, 60)

    def test_catches_a_leak(self):
        """The sweep itself: with roles.hide doing nothing, the secrets it hides show."""
        with mock.patch.object(roles, "hide", side_effect=lambda rows, *keys: rows):
            leaks = self.sweep(only={"borgbackup", "tempmon"})[0]
        self.assertTrue(any("borg_archives.pre_script" in l for l in leaks), leaks)
        self.assertTrue(any("borg_env_vars.value" in l for l in leaks), leaks)
        self.assertTrue(any("tempmon_sensors.script" in l for l in leaks), leaks)



TOKEN = "tn_" + "look" * 10
# Routes that refuse every token themselves (a token can't see tokens)
TOKENS_REFUSED = {"apitokens.list_tokens"}


class LookOnlyToken(Sweep):
    """An administrator's look-only token gets what a role could view:
    sections no role may view hold keys and passwords that could make
    changes (WireGuard's private keys, a UPS's password...)."""
    every = True

    def setUp(self):
        super().setUp()
        support.clear("roles", "role_grants", "role_groups", "api_tokens")
        for p in (mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u == "alice"),
                  mock.patch.object(auth, "token_owner_error", return_value=None)):
            p.start()
            self.addCleanup(p.stop)
        with db.get_db() as conn:
            conn.execute("INSERT INTO api_tokens (username, name, token_hash, scope, created) "
                         "VALUES ('alice', 'dashboard', ?, 'read', 0)", (auth.token_hash(TOKEN),))
        support.token_sessions(self.app)
        self.app.before_request(auth.check_api_token)
        # check_access was added first; check_api_token runs before it in app.py
        funcs = self.app.before_request_funcs[None]
        funcs.insert(0, funcs.pop())

    def expected(self, sid, endpoint) -> bool:
        """Whether the token may make this GET."""
        view = self.app.view_functions[endpoint]
        if sid in auth.READ_REFUSED_BLUEPRINTS or endpoint in auth.READ_REFUSED_ENDPOINTS \
                or endpoint in TOKENS_REFUSED or getattr(view, "_for_users", None) is False:
            return False
        return bool(sid in auth._USER_BLUEPRINTS or getattr(view, "_for_users", None) or roles.grantable(sid))

    def token_sweep(self, only=None):
        c = self.app.test_client()
        leaks, writes, wrong, checked = [], [], [], 0
        for sid in self.sections:
            if only and sid not in only:
                continue
            for endpoint, path in urls(self.app, sid):
                before, self.files[:] = snapshot(), []
                # As JSON, so a page refused is a 403 and not the forbidden page,
                # which needs app.py's template filters
                r = c.get(path, query_string=QUERY, content_type="application/json",
                          headers={"Authorization": f"Bearer {TOKEN}", **upgrade(self.app, endpoint)})
                checked += 1
                body = r.get_data().decode("utf-8", "replace")
                found = sorted(set(re.findall(rf"{MARK}[\w.]+", body)))
                if found:
                    leaks.append(f"{path}: {', '.join(found)}")
                if (r.status_code == 403) == self.expected(sid, endpoint):
                    wrong.append(f"{path} ({r.status_code}, {'should read' if r.status_code == 403 else 'should be refused'})")
                after = snapshot()
                changed = [t for t in after if after[t] != before.get(t)]
                if changed or self.files:
                    writes.append(f"{path}: tables {changed} files {self.files}")
        return leaks, writes, wrong, checked

    def test_every_get(self):
        leaks, writes, wrong, checked = self.token_sweep()
        self.assertEqual(leaks, [], "an administrator's look-only token reads these secrets")
        self.assertEqual(writes, [], "these GETs change something")
        self.assertEqual(wrong, [], "reads only what a role could view")
        self.assertGreater(checked, 150)

    def test_catches_a_leak(self):
        """The sweep itself: as a full administrator, WireGuard's private keys
        and Borg's scripts show."""
        with mock.patch.object(auth, "look_only_admin", return_value=False), \
                mock.patch.object(roles, "look_only_admin", return_value=False):
            leaks = self.token_sweep(only={"wireguard", "borgbackup"})[0]
        self.assertTrue(any("wg_clients.private_key" in l for l in leaks), leaks)
        self.assertTrue(any("borg_archives.pre_script" in l for l in leaks), leaks)


if __name__ == "__main__":
    unittest.main()
