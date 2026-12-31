#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Cloud sync (modules/cloudsync.py): the rclone.conf
written for each kind of remote (root-only, passwords obscured, encryption
on top), the paths and command of a job, the safety checks before a run (a
missing or empty folder never empties the copy in the cloud), what the
remote and job forms take, and OAuth tokens rclone refreshed copied back.
rclone is faked. Runs without root:

    python3 tests/test_cloudsync.py
"""

import configparser
import os
import stat
import unittest
from unittest import mock

import support

from modules import cloudsync as cs


def remote(**over):
    r = {"id": 4, "name": "wasabi", "type": "s3", "host": "", "username": "AK", "password": "SK", "region": "",
         "root": "bucket/nas", "custom": "", "token": "", "crypt_password": "", "crypt_salt": "", "comment": ""}
    r.update(over)
    return r


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("cloudsync_jobs", "cloudsync_remotes")
        d = support.scratch("cs-")
        self.conf = os.path.join(d, "etc", "rclone.conf")
        for p in (mock.patch.object(cs, "CONF", self.conf), mock.patch.object(cs, "LOCK_DIR", d),
                  mock.patch.object(cs, "LOG_FILE", os.path.join(d, "log")),
                  mock.patch.object(cs, "_obscure", side_effect=lambda t: f"OBSCURED({t})")):
            p.start()
            self.addCleanup(p.stop)

    def add_remote(self, **over):
        r = remote(**over)
        r.pop("id")
        with support.db.get_db() as conn:
            return conn.execute(f"INSERT INTO cloudsync_remotes ({', '.join(r)}) VALUES ({', '.join('?' * len(r))})",
                                list(r.values())).lastrowid


class Sections(Base):
    def test_s3(self):
        self.assertEqual(cs._section(remote()), ["[tn-4]", "type = s3", "provider = AWS", "env_auth = false",
                                                 "access_key_id = AK", "secret_access_key = SK"])
        lines = cs._section(remote(host="https://s3.wasabisys.com", region="eu-central-1"))
        self.assertIn("provider = Other", lines)
        self.assertIn("endpoint = https://s3.wasabisys.com", lines)
        self.assertIn("region = eu-central-1", lines)

    def test_others(self):
        self.assertEqual(cs._section(remote(type="b2", username="ID", password="KEY"))[1:],
                         ["type = b2", "account = ID", "key = KEY"])
        self.assertEqual(cs._section(remote(type="drive", token='{"a":1}'))[1:],
                         ["type = drive", 'token = {"a":1}', "scope = drive"])
        self.assertEqual(cs._section(remote(type="sftp", host="nas2:2222", username="u", password="pw"))[1:],
                         ["type = sftp", "host = nas2", "user = u", "port = 2222", "pass = OBSCURED(pw)"])
        self.assertIn("pass = OBSCURED(pw)", cs._section(remote(type="webdav", host="https://dav/x", password="pw")))
        self.assertEqual(cs._section(remote(type="custom", custom=" type = local \n\n copy_links = true"))[1:],
                         ["type = local", "copy_links = true"])

    def test_encryption_on_top(self):
        lines = cs._section(remote(crypt_password="cp", crypt_salt="cs"))
        self.assertEqual(lines[-5:], ["[tn-4-crypt]", "type = crypt", "remote = tn-4:bucket/nas",
                                      "password = OBSCURED(cp)", "password2 = OBSCURED(cs)"])
        self.assertEqual(cs.remote_path(remote(crypt_password="cp"), "/Photos/"), "tn-4-crypt:Photos")
        self.assertEqual(cs.remote_path(remote(), "/Photos/"), "tn-4:bucket/nas/Photos")
        self.assertEqual(cs.remote_path(remote(root=""), ""), "tn-4:")

    def test_file_is_root_only(self):
        self.add_remote()
        cs.write_conf()
        self.assertEqual(stat.S_IMODE(os.stat(self.conf).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.conf)).st_mode), 0o700)
        cfg = configparser.RawConfigParser()
        cfg.read(self.conf)
        self.assertEqual(len(cfg.sections()), 1, "one section, as rclone reads it")

    def test_tokens_copied_back(self):
        rid = self.add_remote(type="drive", token='{"access_token":"old"}')
        cs.write_conf()
        with open(self.conf) as f:
            text = f.read().replace('"old"', '"refreshed"')
        with open(self.conf, "w") as f:
            f.write(text)
        cs._save_tokens()
        self.assertEqual(cs._remote(rid)["token"], '{"access_token":"refreshed"}')


class RemoteForm(Base):
    def values(self, remote_id=None, **d):
        return cs._remote_values({"name": "wasabi", "type": "s3", "root": "bucket", "username": "AK",
                                  "password": "SK", **d}, remote_id)

    def test_refused(self):
        cases = {
            "name": ({"name": "-x"}, "name:"),
            "type": ({"type": "icloud"}, "kind of storage"),
            "line": ({"region": "eu\nx = y"}, "one line"),
            "secret line": ({"password": "SK\n"}, "one line"),
            "secret break": ({"password": "a\r[evil]"}, "one line"),
            "webdav": ({"type": "webdav", "host": "dav.example.com"}, "WebDAV address"),
            "sftp": ({"type": "sftp", "host": "user@nas2"}, "server's name"),
            "s3 endpoint": ({"host": "s3 example"}, "S3 endpoint"),
            "bucket": ({"root": ""}, "enter the bucket"),
            "custom": ({"type": "custom", "custom": "copy_links = true"}, "starting with type"),
            "custom section": ({"type": "custom", "custom": "type = local\n[other]"}, "name = value"),
            "token": ({"type": "drive", "token": "abc"}, "from { to }"),
            "no token": ({"type": "drive"}, "paste the token"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**d)
            self.assertIn(why, str(e.exception))

    def test_secrets_kept_and_encryption_fixed(self):
        rid = self.add_remote(crypt_password="cp")
        v = cs._remote_values({"name": "wasabi", "type": "s3", "root": "bucket", "password": ""}, rid)
        self.assertNotIn("password", v, "empty: the stored one stays")
        with self.assertRaises(ValueError) as e:
            cs._remote_values({"name": "wasabi", "type": "s3", "root": "b", "crypt_password": "new"}, rid)
        self.assertIn("can't be changed", str(e.exception))
        plain = self.add_remote(name="plain")
        with self.assertRaises(ValueError) as e:
            cs._remote_values({"name": "plain", "type": "s3", "root": "b", "crypt_password": "new"}, plain)
        self.assertIn("can't be added", str(e.exception))
        with self.assertRaises(ValueError):
            self.values(name="WASABI")


class Jobs(Base):
    def setUp(self):
        super().setUp()
        self.rid = self.add_remote()
        self.local = support.scratch("cs-local-")

    def values(self, **d):
        return cs._job_values({"name": "photos", "remote_id": self.rid, "local_path": self.local + "/",
                               "remote_path": "/Photos/", "direction": "push", "mode": "copy", **d})

    def test_command(self):
        j = {**self.values(excludes="*.tmp\n cache/** ", bwlimit="08:00,1M 23:00,off", extra="--transfers=8"), "id": 1}
        cmd = cs.command(j, cs._remote(self.rid))
        self.assertEqual(cmd[:6], ["rclone", "--config", self.conf, "copy", self.local + "/", f"tn-{self.rid}:bucket/nas/Photos"])
        self.assertEqual(cmd[cmd.index("--bwlimit") + 1], "08:00,1M 23:00,off")
        self.assertEqual([cmd[i + 1] for i, a in enumerate(cmd) if a == "--exclude"], [".snapshots/**", "*.tmp",
                                                                                       "cache/**"])
        self.assertEqual(cmd[-1], "--transfers=8")
        pull = cs.command({**j, "direction": "pull"}, cs._remote(self.rid), dryrun=True)
        self.assertEqual(pull[4:6], [f"tn-{self.rid}:bucket/nas/Photos", self.local + "/"])
        self.assertEqual(pull[-1], "--dry-run")

    def test_refused(self):
        cases = {
            "remote": ({"remote_id": 999}, "choose the remote"),
            "no remote": ({"remote_id": "x"}, "choose the remote"),
            "direction": ({"direction": "both"}, "unknown direction"),
            "mode": ({"mode": "move"}, "unknown direction"),
            "root": ({"local_path": "/"}, "existing folder"),
            "missing": ({"local_path": "/no/such"}, "existing folder"),
            "cloud path": ({"remote_path": "a/../b"}, "folder in the cloud"),
            "bwlimit": ({"bwlimit": "fast"}, "speed limit"),
            "extra": ({"extra": "--config=/etc/x"}, "rclone options"),
            "extra word": ({"extra": "rm"}, "rclone options"),
            "quotes": ({"extra": "--x='y"}, "unbalanced"),
            "cron": ({"cron": "never"}, "cron"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**d)
            self.assertIn(why, str(e.exception))

    def test_safety_checks(self):
        r = {**self.values(mode="sync"), "id": 9}
        out = []
        self.assertEqual(cs.run_job(r, out.append), 1)
        self.assertIn("would empty the copy in the cloud", "".join(out))
        out.clear()
        self.assertEqual(cs.run_job({**r, "local_path": "/no/such/disk"}, out.append), 1)
        self.assertIn("is its disk mounted", "".join(out))
        open(os.path.join(self.local, "x"), "w").close()
        with mock.patch.object(cs, "run_command", return_value=0) as run, mock.patch.object(cs, "_save_tokens"):
            self.assertEqual(cs.run_job(r, out.append), 0)
        run.assert_called_once()
        self.assertTrue(os.path.exists(self.conf), "the config is written just before rclone runs")


if __name__ == "__main__":
    unittest.main()
