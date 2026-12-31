#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Restic (modules/restic.py): restic's environment for each
kind of repository, the commands of a backup (retention only for the job's
own paths), restore tests, scheduled check and retention, what repositories,
jobs and snapshot IDs may be, deleting a repository's data (only restic's
own files), and the REST server's systemd drop-in (nothing can add a line
to it). restic and systemctl are faked; logs, locks and folders are scratch
ones. Runs without root:

    python3 tests/test_restic.py
"""

import json
import os
import unittest
from unittest import mock

import support

from modules import restic


def repo(**over):
    r = {"id": 1, "name": "main", "type": "local", "location": "/srv/restic", "passphrase": "pp", "access_key": "",
         "secret_key": "", "env": "{}", "connections": 0, "options": "", "check_read_data": "", "check_email": "never",
         "forget_email": "never", "forget_host": "", "forget_tag": "", "forget_prune": 1,
         **{f"keep_{k}": 0 for k in restic.KEEPS}}
    r.update(over)
    return r


def job(**over):
    j = {"id": 1, "name": "home", "kind": "backup", "paths": "/home\n/etc", "tags": "", "exclude": "", "prescript": "",
         "postscript": "", "email": "never", "restore_mode": "dryrun", "restore_target": "", "restore_include": "",
         "restore_cleanup": 1, **{f"keep_{k}": 0 for k in restic.KEEPS}}
    j.update(over)
    return j


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("restic_jobs", "restic_repos", "restic_rest_users", "settings")
        d = support.scratch("restic-")
        self.dir = d
        for p in (mock.patch.object(restic, "LOG_DIR", os.path.join(d, "log")),
                  mock.patch.object(restic, "LOG_FILE", os.path.join(d, "log", "restic.log")),
                  mock.patch.object(restic, "LOCK_DIR", os.path.join(d, "lock")),
                  mock.patch.object(restic, "DRYRUN_TARGET", os.path.join(d, "dryrun")),
                  mock.patch.object(restic.notify, "send")):
            p.start()
            self.addCleanup(p.stop)


class Environment(Base):
    def test_kinds(self):
        env = restic._repo_env(repo())
        self.assertEqual((env["RESTIC_REPOSITORY"], env["RESTIC_PASSWORD"], env["LC_ALL"]), ("/srv/restic", "pp", "C"))
        env = restic._repo_env(repo(type="s3", location="s3.example.com/bucket", access_key="AK", secret_key="SK"))
        self.assertEqual((env["RESTIC_REPOSITORY"], env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"]),
                         ("s3:s3.example.com/bucket", "AK", "SK"))
        env = restic._repo_env(repo(type="b2", location="bucket:/nas", access_key="ID", secret_key="KEY"))
        self.assertEqual((env["B2_ACCOUNT_ID"], env["B2_ACCOUNT_KEY"]), ("ID", "KEY"))
        self.assertEqual(restic._repo_env(repo(type="sftp", location="u@nas2:/r"))["RESTIC_REPOSITORY"],
                         "sftp:u@nas2:/r")

    def test_location_with_its_prefix(self):
        """A location typed with its prefix isn't given a second one."""
        for t, loc in (("sftp", "sftp:u@nas2:/r"), ("sftp", "sftp://u@nas2:2222//r"),
                       ("rest", "rest:http://nas2:8000/"), ("s3", "s3:https://minio.example/bucket")):
            self.assertEqual(restic._repo_env(repo(type=t, location=loc))["RESTIC_REPOSITORY"], loc)
        self.assertEqual(restic._repo_env(repo(type="rest", location="http://nas2:8000/"))["RESTIC_REPOSITORY"],
                         "rest:http://nas2:8000/")
        # A bucket or remote can be named b2 or rclone, so those always get theirs.
        self.assertEqual(restic._repo_env(repo(type="b2", location="b2:/nas"))["RESTIC_REPOSITORY"], "b2:b2:/nas")
        self.assertEqual(restic._repo_env(repo(type="rclone", location="rclone:nas"))["RESTIC_REPOSITORY"],
                         "rclone:rclone:nas")
        self.assertEqual(restic._repo_env(repo(env='{"RESTIC_COMPRESSION": "max"}'))["RESTIC_COMPRESSION"], "max")

    def test_cache_folder(self):
        restic.set_setting(restic.SETTINGS_PREFIX + "cachedir", "/srv/cache")
        self.assertEqual(restic._repo_env(repo())["RESTIC_CACHE_DIR"], "/srv/cache")

    def test_options(self):
        self.assertEqual(restic._repo_opts(repo(type="s3", connections=8, options=" s3.region=eu \n\n s3.storage-class=x")),
                         ["-o", "s3.connections=8", "-o", "s3.region=eu", "-o", "s3.storage-class=x"])
        self.assertEqual(restic._repo_opts(repo()), [])
        self.assertEqual(restic._keep_args(repo(keep_daily=7, keep_yearly=2)), ["--keep-daily", "7", "--keep-yearly",
                                                                                "2"])


class Runs(Base):
    def setUp(self):
        super().setUp()
        self.calls, self.rcs, self.scripts, self.output = [], {}, [], {}

        def fake_restic(r, args, run, keep=None):
            self.calls.append(args)
            if keep is not None:
                keep.extend(self.output.get(args[0], []))
            return self.rcs.get(args[0], 0)

        def fake_script(script, env, run, extra_env=None):
            self.scripts.append((script, extra_env))
            return self.rcs.get(script, 0)
        for p in (mock.patch.object(restic, "_restic", side_effect=fake_restic),
                  mock.patch.object(restic, "_script", side_effect=fake_script)):
            p.start()
            self.addCleanup(p.stop)
        self.run = restic.Run("test")

    def add(self, **over):
        r = repo(**over)
        r.pop("id")
        with support.db.get_db() as conn:
            rid = conn.execute(f"INSERT INTO restic_repos ({', '.join(r)}) VALUES ({', '.join('?' * len(r))})",
                               list(r.values())).lastrowid
        return rid

    def add_job(self, rid, **over):
        j = job(repo_id=rid, **over)
        j.pop("id")
        with support.db.get_db() as conn:
            return conn.execute(f"INSERT INTO restic_jobs ({', '.join(j)}) VALUES ({', '.join('?' * len(j))})",
                                list(j.values())).lastrowid

    def test_backup(self):
        rid = self.add()
        jid = self.add_job(rid)
        restic.set_setting(restic.SETTINGS_PREFIX + "exclude", "*.tmp")
        restic.set_setting(restic.SETTINGS_PREFIX + "excludecaches", "1")
        self.output["backup"] = ["processed 10 files\n", "snapshot 1a2b3c4d saved\n"]
        rc = restic.run_backup(job(id=jid, tags="nightly, nas", exclude="/home/*/.cache"), repo(id=rid), self.run)
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls[0], ["backup", "--verbose", "--retry-lock", "5m", "--tag", "nightly", "--tag", "nas",
                                         "--exclude", ".snapshots", "--exclude", "/home/*/.cache", "--exclude", "*.tmp",
                                         "--exclude-caches", "/home", "/etc"])
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT last_snapshot FROM restic_jobs").fetchone()[0], "1a2b3c4d")

    def test_exclude_if_present(self):
        restic.set_setting(restic.SETTINGS_PREFIX + "exclude_if_present", ".nobackup")
        restic.run_backup(job(exclude_if_present="CACHEDIR.TAG:Signature: 8a477f597d28d172789f06886806bc55"),
                          repo(), self.run)
        self.assertEqual(self.calls[0][-6:], ["--exclude-if-present",
                                              "CACHEDIR.TAG:Signature: 8a477f597d28d172789f06886806bc55",
                                              "--exclude-if-present", ".nobackup", "/home", "/etc"])

    def test_dry_run(self):
        rid = self.add()
        jid = self.add_job(rid, prescript="docker stop db", postscript="docker start db", keep_daily=7,
                           email="always")
        self.output["backup"] = ["snapshot 1a2b3c4d saved\n"]
        self.assertEqual(restic.run_job(jid, dry_run=True), 0)
        self.assertEqual(len(self.calls), 1, "no retention")
        self.assertEqual(self.calls[0][:5], ["backup", "--verbose=2", "--retry-lock", "5m", "--dry-run"])
        self.assertEqual(self.scripts, [], "no scripts")
        restic.notify.send.assert_not_called()
        with support.db.get_db() as conn:
            self.assertEqual(tuple(conn.execute("SELECT last_run, last_snapshot FROM restic_jobs").fetchone()),
                             (None, None))

    def test_retention_only_for_this_jobs_paths(self):
        restic.run_backup(job(keep_daily=7, keep_weekly=4), repo(), self.run)
        self.assertEqual(self.calls[1], ["forget", "--prune", "--retry-lock", "5m", "--keep-daily", "7", "--keep-weekly",
                                         "4", "--path", "/home", "--path", "/etc"])

    def test_failures(self):
        self.rcs["false"] = 5
        self.assertEqual(restic.run_backup(job(prescript="false", keep_daily=7), repo(), self.run), 5)
        self.assertEqual(self.calls, [], "no backup after a failed pre-script")
        self.rcs["backup"] = 3
        self.assertEqual(restic.run_backup(job(postscript="echo", keep_daily=7), repo(), self.run), 3)
        self.assertEqual([c[0] for c in self.calls], ["backup"], "no retention after a failed backup")
        self.assertEqual(self.scripts[-1], ("echo", {"RESTIC_JOB_EXIT": "3"}), "the post-script still runs")
        self.rcs.clear()
        self.rcs["false"] = 4
        self.assertEqual(restic.run_backup(job(postscript="false"), repo(), self.run), 4)

    def test_restore_tests(self):
        restic.run_restoretest(job(kind="restoretest", restore_include="/home/anna"), repo(), self.run)
        self.assertEqual(self.calls[0], ["restore", "latest", "--retry-lock", "5m", "--dry-run", "--verbose=2",
                                         "--target", restic.DRYRUN_TARGET, "--include", "/home/anna"])
        target = support.scratch("verify-")
        restic.run_restoretest(job(id=4, kind="restoretest", restore_mode="verify", restore_target=target), repo(),
                               self.run)
        self.assertEqual(self.calls[1][:5], ["restore", "latest", "--retry-lock", "5m", "--verify"])
        self.assertEqual(self.calls[1][-1], os.path.join(target, "thothnas-restoretest-4"))
        self.assertEqual(os.listdir(target), [], "cleaned up afterwards")

    def test_run_job(self):
        rid = self.add()
        jid = self.add_job(rid, email="onerror")
        self.rcs["backup"] = 1
        self.assertEqual(restic.run_job(jid), 1)
        self.assertIn("FAILED", restic.notify.send.call_args.args[1])
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT last_rc FROM restic_jobs").fetchone()[0], 1)
        out = []
        with restic._lock(f"job-{jid}"):
            self.assertEqual(restic.run_job(jid, out.append), 0)
        self.assertIn("still going", "".join(out))
        self.assertEqual(restic.run_job(999, out.append), 1)

    def test_maintenance(self):
        rid = self.add(check_read_data="5%", keep_daily=7, forget_host="nas", forget_tag="nightly", forget_email="always")
        restic.run_maintenance("check", rid)
        self.assertEqual(self.calls[0], ["check", "--retry-lock", "5m", "--read-data-subset", "5%"])
        restic.run_maintenance("forget", rid, dry_run=True)
        self.assertEqual(self.calls[1], ["forget", "--retry-lock", "5m", "--keep-daily", "7", "--host", "nas", "--tag",
                                         "nightly", "--prune", "--dry-run"])
        restic.notify.send.assert_not_called()
        restic.run_maintenance("forget", rid)
        restic.notify.send.assert_called_once()
        bare = self.add(name="bare")
        out = []
        self.assertEqual(restic.run_maintenance("forget", bare, out.append), 1)
        self.assertIn("No retention policy", "".join(out))


class Values(Base):
    def values(self, **over):
        return restic._repo_values({"name": "main", "location": "/srv/restic", "passphrase": "pp", **over})

    def test_repositories(self):
        v = self.values(env={"RESTIC_COMPRESSION": "max"}, options="s3.region=eu\n\n")
        self.assertEqual((v["env"], v["options"]), ('{"RESTIC_COMPRESSION": "max"}', "s3.region=eu"))
        self.assertEqual(restic._repo_values({"name": "main", "location": "/r", "passphrase": ""},
                                             existing={"passphrase": "old", "secret_key": "sk"})["passphrase"], "old")
        cases = {
            "name": (dict(name="-x"), "name:"),
            "type": (dict(type="ftp"), "unknown repository type"),
            "location": (dict(location=""), "where the repository is"),
            "location line": (dict(location="/a\nb"), "where the repository is"),
            "relative": (dict(location="srv"), "absolute folder"),
            "email": (dict(check_email="sometimes"), "email"),
            "check schedule": (dict(check_enabled=True, check_cron="weekly"), "check schedule"),
            "retention schedule": (dict(forget_enabled=True, forget_cron="x"), "retention schedule"),
            "retention without keep": (dict(forget_enabled=True, forget_cron="0 4 * * *"), "at least one keep"),
            "connections twice": (dict(type="s3", connections=4, options="s3.connections=8"), "set twice"),
            "env name": (dict(env={"A B": "1"}), "environment variable"),
            "env name line": (dict(env={"A\n": "1"}), "environment variable"),
            "env value": (dict(env={"A": "1\n2"}), "environment variable"),
            "password": (dict(passphrase=""), "repository password"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**over)
            self.assertIn(why, str(e.exception))
        with self.assertRaises(ValueError):
            self.values(connections="many")

    def test_jobs(self):
        with support.db.get_db() as conn:
            rid = conn.execute("INSERT INTO restic_repos (name, type, location, passphrase) VALUES ('r', 'local', '/r', "
                               "'p')").lastrowid
        base = {"repo_id": rid, "name": "home", "paths": " /home \n/etc"}
        self.assertEqual(restic._job_values(base)["paths"], "/home\n/etc")
        cases = {
            "name": (dict(name=""), "enter a name"),
            "kind": (dict(kind="sync"), "unknown job kind"),
            "repository": (dict(repo_id=999), "choose a repository"),
            "paths": (dict(paths=""), "absolute paths"),
            "relative": (dict(paths="home"), "absolute paths"),
            "option": (dict(paths="--password-command=id"), "absolute paths"),
            "mode": (dict(kind="restoretest", restore_mode="fast"), "restore test mode"),
            "target": (dict(kind="restoretest", restore_mode="verify", restore_target="tmp"), "folder to restore"),
            "email": (dict(email="maybe"), "email"),
            "schedule": (dict(cron="nightly"), "cron"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                restic._job_values({**base, **over})
            self.assertIn(why, str(e.exception))

    def test_snapshot_ids(self):
        self.assertEqual(restic._snapshot_ids({"id": " latest "}), ["latest"])
        self.assertEqual(restic._snapshot_ids({"ids": ["1a2b3c4d", "abcdef0123456789"]}),
                         ["1a2b3c4d", "abcdef0123456789"])
        for d in ({}, {"id": "1a2b"}, {"id": "--prune"}, {"ids": ["1a2b3c4d", "zz"]}, {"id": "LATEST"},
                  {"ids": []}):
            with self.subTest(d), self.assertRaises(ValueError):
                restic._snapshot_ids(d)


class Routes(Base):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.c = support.client(support.make_app((restic.restic_bp, "/restic")))
        for p in (mock.patch.object(restic, "sync_cron"),):
            p.start()
            self.addCleanup(p.stop)

    def add(self, location):
        with support.db.get_db() as conn:
            return conn.execute("INSERT INTO restic_repos (name, type, location, passphrase) VALUES ('r', 'local', ?, "
                                "'p')", (location,)).lastrowid

    def test_delete_data_only_restics_own(self):
        folder = support.scratch("repo-")
        for item in ("config", "data", "index", "keys", "locks", "snapshots", "my-notes.txt"):
            path = os.path.join(folder, item)
            if "." in item or item == "config":
                open(path, "w").close()
            else:
                os.mkdir(path)
        rid = self.add(folder)
        self.assertEqual(self.c.delete(f"/restic/api/repos/{rid}?data=1").status_code, 200)
        self.assertEqual(os.listdir(folder), ["my-notes.txt"])

    def test_not_a_repository_left_alone(self):
        folder = support.scratch("notrepo-")
        os.mkdir(os.path.join(folder, "data"))
        rid = self.add(folder)
        self.c.delete(f"/restic/api/repos/{rid}?data=1")
        self.assertEqual(os.listdir(folder), ["data"], "no config file: not a restic repository")

    def test_delete_with_jobs_refused(self):
        rid = self.add("/srv/r")
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO restic_jobs (repo_id, name, paths) VALUES (?, 'j', '/x')", (rid,))
        self.assertEqual(self.c.delete(f"/restic/api/repos/{rid}").status_code, 409)
        self.assertEqual(self.c.delete("/restic/api/repos/999").status_code, 404)

    def test_snapshot_routes(self):
        rid = self.add("/srv/r")
        with support.InlineTasks(restic), mock.patch.object(restic, "_restic", return_value=0) as run:
            self.assertEqual(self.c.post(f"/restic/api/repos/{rid}/snapshots/forget",
                                         json={"ids": ["1a2b3c4d"], "prune": True}).status_code, 200)
            self.assertEqual(run.call_args.args[1], ["forget", "--retry-lock", "5m", "--prune", "1a2b3c4d"])
            self.assertIn("choose the folder", self.c.post(f"/restic/api/repos/{rid}/snapshots/restore",
                                                           json={"id": "latest", "target": "/"}).get_json()["error"])
            self.c.post(f"/restic/api/repos/{rid}/snapshots/restore", json={"id": "latest", "dry_run": True})
            self.assertIn("--dry-run", run.call_args.args[1])
            self.assertEqual(self.c.post(f"/restic/api/repos/{rid}/snapshots/restore",
                                         json={"id": "-rf"}).status_code, 400)
            self.assertEqual(self.c.post(f"/restic/api/repos/{rid}/snapshots/explode", json={"id": "latest"})
                             .status_code, 400)
            self.assertEqual(self.c.post(f"/restic/api/repos/{rid}/reboot").status_code, 400)

    def test_diff_oldest_first(self):
        rid = self.add("/srv/r")
        old, new = "1a2b3c4d" * 8, "5e6f7a8b" * 8
        listing = json.dumps([{"id": new, "time": "2026-11-19T11:00:00.123456789+01:00"},
                              {"id": old, "time": "2026-11-19T09:30:00.5Z"}])
        fake = support.FakeRun({"restic": (0, listing, "")})
        with support.InlineTasks(restic), mock.patch.object(restic, "_restic", return_value=0) as run, \
                mock.patch.object(restic.subprocess, "run", fake):
            self.assertEqual(self.c.post(f"/restic/api/repos/{rid}/snapshots/diff",
                                         json={"ids": [new[:8], old]}).status_code, 200)
            self.assertEqual(run.call_args.args[1], ["diff", "--retry-lock", "5m", old, new[:8]])
            for ids in ([old], [old, old], [old, "latest"], [old, new, "1234abcd"]):
                with self.subTest(ids):
                    self.assertEqual(self.c.post(f"/restic/api/repos/{rid}/snapshots/diff",
                                                 json={"ids": ids}).status_code, 400)

    def test_markers_checked(self):
        self.assertEqual(self.c.put("/restic/api/settings", json={"exclude_if_present": "a/b"}).status_code, 400)
        self.assertEqual(self.c.put("/restic/api/settings", json={"exclude_if_present": ".nobackup\n"})
                         .status_code, 200)
        self.assertEqual(restic._settings()["exclude_if_present"], ".nobackup")


class RestServer(Base):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.dropin = os.path.join(self.dir, "dropin", "thothnas.conf")
        self.htpasswd = os.path.join(self.dir, "rest", "htpasswd")
        self.run = support.FakeRun({"systemctl": (0, "", ""), "journalctl": (0, "", "")})
        for p in (mock.patch.object(restic, "REST_DROPIN", self.dropin),
                  mock.patch.object(restic, "REST_HTPASSWD", self.htpasswd),
                  mock.patch.object(restic.subprocess, "run", self.run),
                  mock.patch.object(restic, "is_installed", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((restic.restic_bp, "/restic")))
        self.tasks = support.InlineTasks(restic)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def test_dropin(self):
        served = os.path.join(self.dir, "served 100%")
        r = self.c.put("/restic/api/rest", json={"enabled": True, "path": served, "port": 8443, "appendonly": True,
                                                 "private": True})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.tasks.last.rc, 0, self.tasks.last.text())
        with open(self.dropin) as f:
            text = f.read()
        self.assertIn(f'ExecStart=/usr/bin/restic-rest-server --path "{served.replace("%", "%%")}" --listen ":8443" '
                      f'--htpasswd-file "{self.htpasswd}" --private-repos --append-only\n', text)
        self.assertIn(f'ReadWritePaths="{served.replace("%", "%%")}"\n', text)
        self.assertEqual(oct(os.stat(self.htpasswd).st_mode & 0o777), "0o600")

    def test_nothing_added_to_the_unit(self):
        for field in ("path", "cert", "key"):
            with self.subTest(field):
                d = {"enabled": True, "path": "/srv/rest", "tls": True, "cert": "/etc/c.pem", "key": "/etc/k.pem",
                     field: f"/srv/rest\nExecStartPre=/bin/sh -c 'id > /tmp/pwned'"}
                r = self.c.put("/restic/api/rest", json=d)
                self.assertEqual(r.status_code, 400)
                self.assertIn("line breaks", r.get_json()["error"])
        self.assertFalse(os.path.exists(self.dropin))

    def test_refused(self):
        for d, why in (({"enabled": True, "path": "/"}, "folder to serve"), ({"enabled": True, "path": "srv"},
                       "folder to serve"), ({"port": "web"}, "a number"), ({"port": 70000}, "1 to 65535"),
                       ({"enabled": True, "path": "/srv/x", "tls": True, "cert": "/none", "key": "/none"},
                        "certificate and key")):
            with self.subTest(d):
                r = self.c.put("/restic/api/rest", json=d)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_turned_off(self):
        self.c.put("/restic/api/rest", json={"enabled": False})
        self.assertIn(["systemctl", "disable", "--now", restic.REST_SERVICE], self.run.calls)

    def test_users(self):
        try:
            import bcrypt  # noqa: F401
        except ImportError:
            self.skipTest("needs bcrypt")
        restic.set_setting(restic.SETTINGS_PREFIX + "rest_enabled", "1")
        restic.set_setting(restic.SETTINGS_PREFIX + "rest_path", os.path.join(self.dir, "served"))
        for d in ({"username": "a b", "password": "x" * 8}, {"username": "a:b", "password": "x" * 8},
                  {"username": "anna", "password": "short"}):
            self.assertEqual(self.c.post("/restic/api/rest/users", json=d).status_code, 400)
        self.assertEqual(self.c.post("/restic/api/rest/users", json={"username": "anna", "password": "long enough"})
                         .status_code, 200)
        with open(self.htpasswd) as f:
            line = f.read()
        self.assertTrue(line.startswith("anna:$2"), "bcrypt, as rest-server wants")
        self.assertNotIn("long enough", line)


if __name__ == "__main__":
    unittest.main()
