#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for what happens to a deleted user or group in the lists that
let it in by name (svc.forget_account): Samba shares, reverse proxy hosts,
SSH's AllowGroups and roles. An account made later with the same name mustn't
get its access; but a Samba share or SSH left with no names would let everyone
in, so there the name stays and the administrator is told. Also the Users
page's delete routes, which run the applies in a task. Runs without root:

    python3 tests/test_deleted_accounts.py
"""

import unittest
from unittest import mock

import support

from db import get_db, get_setting, set_setting
from modules import proxy, roles, samba, ssh, svc, users


def share(name, rw="", ro=""):
    with get_db() as conn:
        conn.execute("INSERT INTO samba_shares (name, path, enabled, users_rw, users_ro) VALUES (?, '/srv/x', 1, ?, ?)",
                     (name, rw, ro))


def shares():
    with get_db() as conn:
        return {r["name"]: (r["users_rw"], r["users_ro"]) for r in conn.execute("SELECT * FROM samba_shares")}


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("samba_shares", "proxy_hosts", "roles", "role_groups", "role_grants", "settings")


class Samba(Base):
    def test_user(self):
        share("photos", rw="anna, bob", ro="@family")
        share("bob-only", rw="bob")
        share("other", rw="anna")
        changed, notes = samba._forget_account("user", "Bob")
        self.assertTrue(changed)
        s = shares()
        self.assertEqual(s["photos"], ("anna", "@family"))
        self.assertEqual(s["other"], ("anna", ""))
        # Empty would let in everyone with a Samba password: kept, and said so
        self.assertEqual(s["bob-only"], ("bob", ""))
        self.assertEqual(len(notes), 1)
        self.assertIn("bob-only", notes[0])

    def test_group(self):
        share("photos", rw="anna", ro="@family, +family, family")
        changed, _ = samba._forget_account("group", "family")
        self.assertTrue(changed)
        self.assertEqual(shares()["photos"], ("anna", "family"), "a user named family isn't the group")

    def test_nothing(self):
        share("photos", rw="anna")
        self.assertEqual(samba._forget_account("user", "bob"), (False, []))


class Proxy(Base):
    def test_allow(self):
        for name, allow in (("a.example.com", "bob, @family, anna"), ("b.example.com", "bob")):
            with get_db() as conn:
                conn.execute("INSERT INTO proxy_hosts (name, target, allow) VALUES (?, 'http://127.0.0.1:1', ?)",
                             (name, allow))
        self.assertEqual(proxy._forget_account("user", "bob"), (True, []))
        self.assertEqual(proxy._forget_account("group", "family"), (True, []))
        with get_db() as conn:
            got = {r["name"]: r["allow"] for r in conn.execute("SELECT name, allow FROM proxy_hosts")}
        # Empty is administrators only: nothing opens
        self.assertEqual(got, {"a.example.com": "anna", "b.example.com": ""})


class Ssh(Base):
    def groups(self, value):
        set_setting(ssh.MANAGED, "1")
        svc.save_settings(ssh.PREFIX, {**ssh.DEFAULTS, "groups": value})

    def test_allow_groups(self):
        self.groups("sshusers family")
        self.assertEqual(ssh._forget_account("group", "family"), (True, []))
        self.assertEqual(ssh._settings()["groups"], "sshusers")
        # The last one: none would be everyone
        changed, notes = ssh._forget_account("group", "sshusers")
        self.assertFalse(changed)
        self.assertEqual(ssh._settings()["groups"], "sshusers")
        self.assertIn("everyone could log in", notes[0])
        self.assertEqual(ssh._forget_account("user", "sshusers"), (False, []))

    def test_not_managed(self):
        set_setting(ssh.MANAGED, "0")
        self.assertEqual(ssh._forget_account("group", "family"), (False, []))
        self.assertNotEqual(get_setting(ssh.MANAGED), "1")


class Roles(Base):
    def test_group(self):
        with get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES ('ops')").lastrowid
            conn.executemany("INSERT INTO role_groups VALUES (?, ?)", [(rid, "ops"), (rid, "family")])
        self.assertEqual(roles._forget_account("group", "ops"), (True, []))
        self.assertEqual(roles._forget_account("user", "family"), (False, []))
        with get_db() as conn:
            self.assertEqual([r[0] for r in conn.execute("SELECT groupname FROM role_groups")], ["family"])


class Routes(Base):
    """Deleting on the Users page takes the account out everywhere; the
    sections whose configuration changed are applied in a task."""

    def setUp(self):
        super().setUp()
        ok = {"ok": True, "stdout": "", "stderr": "", "rc": 0}
        self.applied = []
        apply = lambda write: self.applied.append("samba") or 0
        refs = [(samba._forget_account, apply), (proxy._forget_account, None), (roles._forget_account, None)]
        for p in (mock.patch.object(users, "_run", return_value=ok), mock.patch.object(users.samba, "sync_user", return_value=""),
                  mock.patch.object(users.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)),
                  mock.patch.object(users.grp, "getgrnam", return_value=mock.Mock(gr_gid=1001)),
                  mock.patch.object(svc, "ACCOUNT_REFS", refs)):
            p.start()
            self.addCleanup(p.stop)
        self.tasks = support.InlineTasks(users)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)
        self.c = support.client(support.make_app((users.users_bp, "/users")))

    def test_user(self):
        share("photos", rw="anna, bob")
        share("bob-only", rw="bob")
        r = self.c.delete("/users/api/users/bob", json={}).get_json()
        self.assertTrue(r["ok"])
        self.assertIn("task", r)
        self.assertEqual(self.applied, ["samba"])
        self.assertEqual(len(r["notes"]), 1)
        self.assertEqual(shares()["photos"], ("anna", ""))

    def test_nothing_to_apply(self):
        r = self.c.delete("/users/api/groups/family", json={}).get_json()
        self.assertEqual((r["ok"], r["notes"]), (True, []))
        self.assertNotIn("task", r)
        self.assertEqual(self.applied, [])


if __name__ == "__main__":
    unittest.main()
