#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Sharing › S3 storage (modules/s3.py): the container's
environment and unit (host network, keys kept out of the command line, the
admin API on loopback), giving the gateway its users and bucket owners, and
what the page accepts. Docker, systemd and the gateway's admin CLI are
faked. Runs without root:

    python3 tests/test_s3.py
"""

import os
import unittest
from unittest import mock

import support

from modules import s3

S = {**s3.DEFAULTS, "enabled": "1", "folder": "/srv/disk1/s3", "access": "TNROOT", "secret": "rootsecret"}


class Files(unittest.TestCase):
    def test_env(self):
        env = s3.env_text(S)
        self.assertIn("ROOT_ACCESS_KEY=TNROOT\nROOT_SECRET_KEY=rootsecret\n", env)
        self.assertIn("VGW_PORT=:7070\n", env)
        self.assertIn("VGW_ADMIN_PORT=127.0.0.1:7071\n", env, "the admin API stays on this machine")
        self.assertIn("VGW_BACKEND_ARGS=--chuid --chgid /data/s3\n", env)
        self.assertIn("VGW_PORT=[fd00::5]:7070", s3.env_text(S, "fd00::5"))
        self.assertIn("--sidecar /data/meta /data/s3", s3.env_text(S, xattrs=False))

    def test_unit(self):
        u = s3.unit_text({**S, "folder": "/srv/my disk/s3"})
        run = next(l for l in u.splitlines() if l.startswith("ExecStart="))
        self.assertIn("--network host", run, "the firewall applies to it")
        self.assertIn(f'--mount "type=bind,src={s3.DATA_MOUNT},dst=/data/s3"', run)
        self.assertNotIn("/srv/my disk/s3,dst", run, "never the folder itself, where symlinks are followed")
        self.assertIn(f"--env-file {s3.ENV_FILE}", run)
        self.assertNotIn("rootsecret", u, "keys only in the root-only env file")
        self.assertIn('RequiresMountsFor="/srv/my disk/s3"', u)
        self.assertIn("Requires=docker.service", u)

    def test_unit_mounts_without_symlinks(self):
        """The gateway is root and follows symlinks: the buckets reach it only
        through a nosymfollow mount, made before every start (or none)."""
        lines = s3.unit_text({**S, "folder": "/srv/my disk/s3"}).splitlines()
        pre = [l for l in lines if l.startswith("ExecStartPre=")]
        bind = f'ExecStartPre={s3.MOUNT} --bind "/srv/my disk/s3" {s3.DATA_MOUNT}'
        remount = f"ExecStartPre={s3.MOUNT} -o remount,bind,nosymfollow {s3.DATA_MOUNT}"
        self.assertIn(bind, pre)
        self.assertIn(remount, pre, "not optional: a failed remount fails the start")
        self.assertLess(pre.index(bind), pre.index(remount))
        self.assertLess(lines.index(remount), next(i for i, l in enumerate(lines) if l.startswith("ExecStart=")))
        self.assertIn(f"ExecStopPost=-{s3.UMOUNT} -l {s3.DATA_MOUNT}", lines)
        self.assertIn('--bind "/srv/my %%disk/s3"', s3.unit_text({**S, "folder": "/srv/my %disk/s3"}))

    def test_xattr_probe_never_follows_a_planted_symlink(self):
        folder = support.scratch("s3-probe-")
        victim = os.path.join(support.scratch("s3-victim-"), "shadow")
        with open(victim, "w") as f:
            f.write("keep me")
        # The probe's old fixed name, and a guess at any other
        for name in (".thothnas-xattr-probe", "probe"):
            os.symlink(victim, os.path.join(folder, name))
        s3.xattrs_work(folder)
        with open(victim) as f:
            self.assertEqual(f.read(), "keep me")
        self.assertEqual(sorted(os.listdir(folder)), [".thothnas-xattr-probe", "probe"], "nothing left behind")
        self.assertFalse(s3.xattrs_work(os.path.join(folder, "missing")))

    def test_upgrade_unit(self):
        unit = os.path.join(support.scratch("s3-unit-"), "thothnas-s3.service")
        started = []
        with mock.patch.object(s3, "UNIT", unit), \
                mock.patch.object(s3.threading, "Thread", lambda **k: mock.Mock(start=lambda: started.append(k))):
            s3.upgrade_unit()
            self.assertEqual(started, [], "no unit, nothing to do")
            with open(unit, "w") as f:
                f.write(s3.unit_text(S))
            s3.upgrade_unit()
            self.assertEqual(started, [], "already the new unit")
            with open(unit, "w") as f:
                f.write("ExecStart=docker run --mount type=bind,src=/srv/disk1/s3,dst=/data/s3\n")
            s3.upgrade_unit()
            self.assertEqual(len(started), 1, "an old unit is written again")
            with open(unit, "w") as f:
                f.write(s3.unit_text(S).replace(s3.IMAGE, "versity/versitygw:v1.0.0"))
            s3.upgrade_unit()
            self.assertEqual(len(started), 2, "so is one with an older image")

    def test_parse_table(self):
        self.assertEqual(s3.parse_table("Account   Role\n-------   ----\nbackups   user\nnas2      admin\n"),
                         [["backups", "user"], ["nas2", "admin"]])
        self.assertEqual(s3.parse_table(""), [])


class Admin:
    """A fake gateway admin CLI: keeps users and bucket owners."""

    def __init__(self, users=None, buckets=None):
        self.users = dict(users or {})
        self.buckets = dict(buckets or {})
        self.calls = []

    def __call__(self, s, *args, timeout=60):
        self.calls.append(args)
        cmd, opts = args[0], dict(zip(args[1::2], args[2::2]))
        if cmd == "list-users":
            return 0, "Account  Role\n" + "".join(f"{k}  {v}\n" for k, v in self.users.items()), ""
        if cmd == "list-buckets":
            return 0, "Bucket  Owner\n" + "".join(f"{k}  {v}\n" for k, v in self.buckets.items()), ""
        if cmd == "create-user":
            self.users[opts["--access"]] = opts["--role"]
        elif cmd == "delete-user":
            self.users.pop(opts["--access"], None)
        elif cmd == "change-bucket-owner":
            self.buckets[opts["--bucket"]] = opts["--owner"]
        return 0, "", ""


class Sync(unittest.TestCase):
    def setUp(self):
        support.clear("s3_users", "s3_buckets", "settings")
        s3.svc.save_settings(s3.PREFIX, S)

    def add_user(self, key, role="user", account=""):
        with s3.get_db() as conn:
            conn.execute("INSERT INTO s3_users (access_key, secret, role, account) VALUES (?, ?, ?, ?)",
                         (key, "secret-" + key, role, account))

    def test_users_and_owners(self):
        self.add_user("backups")
        self.add_user("photos", "userplus")
        with s3.get_db() as conn:
            conn.execute("INSERT INTO s3_buckets (name, owner) VALUES ('restic', 'backups'), ('old', '')")
        gw = Admin(users={"gone": "user", "photos": "user"}, buckets={"restic": "TNROOT", "old": "photos"})
        out = []
        self.assertEqual(s3.sync(out.append, admin=gw, wait=lambda s: None), 0, out)
        self.assertEqual(gw.users, {"backups": "user", "photos": "userplus"}, "a changed role means a new user")
        self.assertEqual(gw.buckets, {"restic": "backups", "old": "TNROOT"})
        create = next(c for c in gw.calls if c[0] == "create-user" and "backups" in c)
        self.assertIn("--user-id", create)

    def test_account_uid(self):
        self.add_user("mine", account="root")
        self.add_user("nobody-here", account="no-such-account-x")
        gw = Admin()
        out = []
        self.assertEqual(s3.sync(out.append, admin=gw, wait=lambda s: None), 1)
        self.assertIn("mine", gw.users)
        self.assertNotIn("nobody-here", gw.users, "never created with root's files by mistake")

    def test_gateway_down(self):
        out = []
        self.assertEqual(s3.sync(out.append, admin=lambda s, *a, **k: (1, "", "No such container"),
                                 wait=lambda s: None), 1)
        self.assertIn("didn't answer", out[-1])

    def test_admin_keys_by_environment(self):
        with mock.patch.object(s3.svc, "capture", return_value=(0, "", "")) as cap:
            s3.admin(S, "list-users")
        cmd, env = cap.call_args.args[0], cap.call_args.kwargs["env"]
        self.assertNotIn("rootsecret", " ".join(cmd))
        self.assertEqual((env["ADMIN_SECRET_KEY"], env["ADMIN_ENDPOINT_URL"]), ("rootsecret", "http://127.0.0.1:7071"))


class Page(unittest.TestCase):
    def setUp(self):
        support.clear("s3_users", "s3_buckets", "settings")
        support.installed(self)
        self.dir = support.scratch("s3-")
        self.chowns = []
        for name, value in (("_sync_response", lambda: s3.jsonify({"ok": True})),):
            p = mock.patch.object(s3, name, value)
            p.start()
            self.addCleanup(p.stop)
        # ThothNAS runs as root; the tests don't
        p = mock.patch.object(s3.os, "chown", lambda path, uid, gid: self.chowns.append((path, uid, gid)))
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((s3.s3_bp, "/s3")))

    def test_settings_make_keys_once(self):
        with support.InlineTasks(s3), mock.patch.object(s3, "apply", return_value=0):
            r = self.c.put("/s3/api/settings", json={"enabled": True, "folder": self.dir, "port": 7070})
            self.assertEqual(r.status_code, 200, r.get_json())
            first = s3._settings()
            self.c.put("/s3/api/settings", json={"enabled": True, "folder": self.dir, "port": 9000})
        self.assertTrue(first["access"].startswith("TN"))
        self.assertEqual(s3._settings()["secret"], first["secret"], "kept when saved again")
        st = self.c.get("/s3/api/state").get_json()
        self.assertNotIn("secret", st["settings"])
        self.assertEqual(self.c.post("/s3/api/secret", json={"access": first["access"]}).get_json()["secret"],
                         first["secret"])

    def test_settings_refused(self):
        for body, why in (({"folder": "/srv/a,b"}, "commas"), ({"folder": "/etc"}, "system folder"),
                          ({"folder": self.dir + "/nope"}, "doesn't exist"), ({"port": 80}, "port"),
                          ({"folder": ""}, "buckets"), ({"region": "Mars 1"}, "region")):
            with self.subTest(body):
                r = self.c.put("/s3/api/settings", json={"enabled": True, "folder": self.dir, **body})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_users_and_buckets(self):
        s3.svc.save_settings(s3.PREFIX, {**S, "folder": self.dir})
        r = self.c.post("/s3/api/users", json={"access_key": "backups", "role": "user"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(len(self.c.post("/s3/api/secret", json={"access": "backups"}).get_json()["secret"]) > 20, True)
        for body, why in (({"access_key": "a b"}, "access key"), ({"access_key": "TNROOT"}, "main access key"),
                          ({"access_key": "x1x", "role": "god"}, "may reach"),
                          ({"access_key": "x2x", "account": "no-such-account-x"}, "no account"),
                          ({"access_key": "x3x", "secret": "short"}, "secret key"),
                          ({"access_key": "backups"}, "another user")):
            with self.subTest(body):
                r = self.c.post("/s3/api/users", json=body)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        r = self.c.post("/s3/api/buckets", json={"name": "restic", "owner": "backups"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertTrue(os.path.isdir(os.path.join(self.dir, "restic")))
        self.assertEqual(self.chowns, [(os.path.join(self.dir, "restic"), 0, 0)], "owned like its owner's uploads")
        for name in ("Restic", "a", "x..y", "../etc"):
            self.assertEqual(self.c.post("/s3/api/buckets", json={"name": name}).status_code, 400, name)
        os.mkdir(os.path.join(self.dir, "Mixed_Case"))
        st = self.c.get("/s3/api/state").get_json()
        self.assertEqual([(b["name"], b["owner"], b["valid"]) for b in st["buckets"]],
                         [("Mixed_Case", "", False), ("restic", "backups", True)])
        uid = st["users"][0]["id"]
        self.c.delete(f"/s3/api/users/{uid}")
        self.assertEqual(self.c.get("/s3/api/state").get_json()["buckets"][1]["owner"], "", "back to the main keys")


if __name__ == "__main__":
    unittest.main()
