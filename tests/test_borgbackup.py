#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for BorgBackup (modules/borgbackup.py): borg's environment
(a repository's own variables can't replace its location or passphrase),
the commands of a backup run (create, prune, compact, scripts), exit codes,
locks, schedules, what repositories, jobs and clients may be, and the
authorized_keys block that lets other machines back up here (other keys
kept, links never followed, a client held to its own folder). borg is
faked; logs, locks and home folders are scratch ones. Runs without root:

    python3 tests/test_borgbackup.py
"""

import os
import shutil
import stat
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

import support

from modules import borgbackup as borg


def repo(**over):
    r = {"id": 1, "name": "main", "path": "/srv/borg", "remote_user": "", "remote_host": "", "passphrase": "pp",
         "encryption": "repokey", "rsh": "", "compact_threshold": 10, "compact_email": "onerror"}
    r.update(over)
    return r


def job(**over):
    j = {"id": 1, "name": "home", "repo_id": 1, "paths": "/home\n/etc", "exclude": "", "compression": "lz4",
         "compression_level": 0, "onefs": 0, "basedir": "", "ratelimit": 0, "list_files": 0, "compact": 0,
         "compact_threshold": 10, "email": "onerror", "pre_script": "", "post_script": "",
         **{f"prune_{k}": 0 for k in borg.KEEPS}}
    j.update(over)
    return j


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("borg_env_vars", "borg_archives", "borg_repos", "borg_serves")
        d = support.scratch("borg-")
        for p in (mock.patch.object(borg, "LOG_DIR", os.path.join(d, "log")),
                  mock.patch.object(borg, "LOCK_DIR", os.path.join(d, "lock")),
                  mock.patch.object(borg, "RUN_DIR", os.path.join(d, "run")),
                  mock.patch.object(borg.notify, "send")):
            p.start()
            self.addCleanup(p.stop)


class Environment(Base):
    def test_location(self):
        self.assertEqual(borg._location(repo()), "/srv/borg")
        self.assertEqual(borg._location(repo(remote_host=" nas2 ", path="backups/main")), "nas2:backups/main")
        self.assertEqual(borg._location(repo(remote_host="nas2", remote_user="anna", path="/b")), "anna@nas2:/b")

    def test_own_variables_cant_replace_the_essentials(self):
        env = borg._env(repo(rsh=" ssh -p 2222 "), user_env={"BORG_REPO": "/elsewhere", "BORG_PASSPHRASE": "x",
                                                              "BORG_RELOCATED_REPO_ACCESS_IS_OK": "yes",
                                                              "BORG_FILES_CACHE_TTL": "40"})
        self.assertEqual((env["BORG_REPO"], env["BORG_PASSPHRASE"]), ("/srv/borg", "pp"))
        self.assertEqual(env["BORG_RELOCATED_REPO_ACCESS_IS_OK"], "no")
        self.assertEqual(env["BORG_DELETE_I_KNOW_WHAT_I_AM_DOING"], "NO")
        self.assertEqual(env["BORG_FILES_CACHE_TTL"], "40", "the others are passed on")
        self.assertEqual(env["BORG_RSH"], "ssh -p 2222")
        self.assertEqual(borg._env(repo(), relocated=True, user_env={})["BORG_RELOCATED_REPO_ACCESS_IS_OK"], "yes")
        self.assertNotIn("BORG_RSH", borg._env(repo(), user_env={}))

    def test_moved_repository_accepted_once_the_old_path_is_gone(self):
        """borg 1.4.6 takes no notice of a move while the old path still leads
        to the repository (a mount move has both mounted), so ThothNAS lets the
        first run after that accept the new place, then never again."""
        d = support.scratch("borg-moved-")
        old, new = os.path.join(d, "old"), os.path.join(d, "new")
        os.makedirs(os.path.join(new, "repo"))
        os.symlink(new, old)
        with support.db.get_db() as conn:
            rid = conn.execute("INSERT INTO borg_repos (name, path, initialized) VALUES ('r', ?, 1)",
                               (os.path.join(new, "repo"),)).lastrowid
        envs = []
        run = lambda cmd, env, **kw: envs.append(env["BORG_RELOCATED_REPO_ACCESS_IS_OK"]) or SimpleNamespace(
            returncode=0, stdout="", stderr="")
        get = lambda: dict(support.db.get_row("borg_repos", rid))
        with mock.patch.object(borg.shutil, "which", return_value="/usr/bin/borg"), \
                mock.patch.object(borg.subprocess, "run", side_effect=run):
            self.assertEqual(borg.relocate_moved(old, new, lambda s: None), 0)
            self.assertEqual(get()["moved_from"], os.path.join(old, "repo"), "the old path still leads there")
            borg._capture(get(), ["info"])
            self.assertEqual(get()["moved_from"], os.path.join(old, "repo"), "kept while the old path leads there")
            os.unlink(old)
            borg._capture(get(), ["info"])
            self.assertIsNone(get()["moved_from"])
            borg._capture(get(), ["info"])
        self.assertEqual(envs, ["yes", "no", "yes", "no"])

    def test_moved_repository_kept_after_a_failed_run(self):
        with support.db.get_db() as conn:
            rid = conn.execute("INSERT INTO borg_repos (name, path, moved_from) VALUES ('r', '/srv/new', '/gone')"
                               ).lastrowid
        r = dict(support.db.get_row("borg_repos", rid))
        with mock.patch.object(borg.subprocess, "run",
                               return_value=SimpleNamespace(returncode=2, stdout="", stderr="locked")):
            borg._capture(r, ["info"])
        self.assertEqual(support.db.get_row("borg_repos", rid)["moved_from"], "/gone")

    def test_exit_codes(self):
        for rc, cls in ((0, "ok"), (1, "warning"), (100, "warning"), (127, "warning"), (2, "error"), (128, "error"),
                        (3, "error"), (99, "error")):
            self.assertEqual(borg._rc_class(rc), cls, rc)

    def test_compression_and_glob(self):
        self.assertEqual(borg._compression(job()), "auto,lz4")
        self.assertEqual(borg._compression(job(compression="lz4", compression_level=5)), "auto,lz4", "lz4 has no levels")
        self.assertEqual(borg._compression(job(compression="zstd", compression_level=10)), "auto,zstd,10")
        self.assertEqual(borg._compression(job(compression="none", compression_level=3)), "none")
        import fnmatch
        g = borg._glob("home")
        self.assertTrue(fnmatch.fnmatch("home-2026-11-14_03-00-00", g))
        self.assertFalse(fnmatch.fnmatch("home-old-2026-11-14_03-00-00", g), "another job's archives stay")

    def test_schedules(self):
        self.assertEqual(borg._schedules(" 0 * * * 1-5 ;; 0 3 * * 0,6; "), ["0 * * * 1-5", "0 3 * * 0,6"])
        self.assertTrue(borg._valid_schedules("0 * * * 1-5; @daily"))
        self.assertFalse(borg._valid_schedules("0 3 * * *; sometimes"))
        with support.db.get_db() as conn:
            rid = conn.execute("INSERT INTO borg_repos (name, path, compact_cron) VALUES ('r', '/r', '0 5 * * 0')"
                               ).lastrowid
            jid = conn.execute("INSERT INTO borg_archives (name, repo_id, paths, cron, enabled) VALUES "
                               "('j', ?, '/x', '0 * * * 1-5; 0 3 * * 0,6; bad', 1)", (rid,)).lastrowid
            conn.execute("INSERT INTO borg_archives (name, repo_id, paths, cron, enabled) VALUES "
                         "('off', ?, '/x', '0 1 * * *', 0)", (rid,))
        self.assertEqual(borg.cron_jobs(), [("0 * * * 1-5", "borg-archive", jid), ("0 3 * * 0,6", "borg-archive", jid),
                                            ("0 5 * * 0", "borg-compact", rid)])


class Backups(Base):
    def setUp(self):
        super().setUp()
        self.calls, self.rcs, self.scripts = [], {}, []

        def fake_borg(r, args, run, keep=None, cwd=None, relocated=False, extra_env=None):
            self.calls.append((args, cwd))
            return self.rcs.get(args[0], 0)

        def fake_script(script, r, run, extra_env=None):
            self.scripts.append((script, extra_env))
            return self.rcs.get(script, 0)
        for p in (mock.patch.object(borg, "_borg", side_effect=fake_borg),
                  mock.patch.object(borg, "_script", side_effect=fake_script)):
            p.start()
            self.addCleanup(p.stop)
        self.run = borg.Run("test")

    def commands(self):
        return [a[0] for a, _ in self.calls]

    def test_create(self):
        phases = borg._backup(job(exclude="*.tmp, /home/*/.cache", onefs=1, list_files=1), repo(), self.run, False,
                              False)
        self.assertEqual(phases, [("backup", 0)])
        args = self.calls[0][0]
        self.assertEqual(args[:6], ["create", "--verbose", "--show-rc", "--exclude-caches", "--compression", "auto,lz4"])
        for a in ("--stats", "--list", "--one-file-system"):
            self.assertIn(a, args)
        self.assertEqual(args[-3:], ["::home-{now:%Y-%m-%d_%H-%M-%S}", "/home", "/etc"])
        excludes = [args[i + 1] for i, a in enumerate(args) if a == "--exclude"]
        self.assertEqual(excludes, ["sh:**/.snapshots", "*.tmp", "/home/*/.cache"])
        self.assertNotIn("--upload-ratelimit", args, "only for a repository elsewhere")

    def test_extra_create_args_and_ratelimit(self):
        with support.db.get_db() as conn:
            rid = conn.execute("INSERT INTO borg_repos (name, path) VALUES ('main', 'b')").lastrowid
            conn.execute("INSERT INTO borg_env_vars (repo_id, name, value) VALUES (?, 'BORG_EXTRA_CREATE_ARGS', "
                         "'--exclude-if-present .nobackup --noatime')", (rid,))
        borg._backup(job(ratelimit=500), repo(id=rid, remote_host="nas2"), self.run, False, True)
        args = self.calls[0][0]
        self.assertIn("--progress", args)
        self.assertEqual(args[args.index("--upload-ratelimit") + 1], "500")
        self.assertIn("--exclude-if-present", args)
        self.assertLess(args.index("--noatime"), args.index("::home-{now:%Y-%m-%d_%H-%M-%S}"))

    def test_prune_and_compact(self):
        borg._backup(job(prune_daily=7, prune_monthly=6, compact=1, compact_threshold=5), repo(), self.run, False,
                     False)
        self.assertEqual(self.commands(), ["create", "prune", "compact"])
        prune = self.calls[1][0]
        self.assertEqual(prune, ["prune", "--list", "--show-rc", "--glob-archives", borg._glob("home"), "--keep-daily",
                                 "7", "--keep-monthly", "6"])
        self.assertEqual(self.calls[2][0][-1], "5")

    def test_a_failed_backup_prunes_nothing(self):
        self.rcs["create"] = 2
        phases = borg._backup(job(prune_daily=7, compact=1), repo(), self.run, False, False)
        self.assertEqual(phases, [("backup", 2)])
        self.rcs["create"] = 1  # a warning: files changed while read
        self.calls.clear()
        borg._backup(job(prune_daily=7), repo(), self.run, False, False)
        self.assertEqual(self.commands(), ["create", "prune"])

    def test_dry_run(self):
        borg._backup(job(prune_daily=7, compact=1, list_files=1), repo(), self.run, True, True)
        args = self.calls[0][0]
        self.assertIn("--dry-run", args)
        self.assertNotIn("--stats", args)
        self.assertNotIn("--progress", args)
        self.assertEqual(self.commands(), ["create"], "a dry run changes nothing")

    def test_scripts(self):
        self.rcs["false"] = 3
        self.assertEqual(borg._backup(job(pre_script="false"), repo(), self.run, False, False), [("pre-script", 2)])
        self.assertEqual(self.calls, [], "no backup after a failed pre-script")
        self.rcs["create"] = 1
        phases = borg._backup(job(post_script="false"), repo(), self.run, False, False)
        self.assertEqual(phases, [("backup", 1), ("post-script", 2)])
        self.assertEqual(self.scripts[-1][1], {"BORG_JOB_EXIT": "1"})

    def test_base_folder(self):
        base = support.scratch("base-")
        borg._backup(job(basedir=base, paths="docs\nphotos"), repo(), self.run, False, False)
        self.assertEqual(self.calls[0][1], base)
        self.assertEqual(self.calls[0][0][-2:], ["docs", "photos"])
        self.calls.clear()
        self.assertEqual(borg._backup(job(basedir="/no/such"), repo(), self.run, False, False), [("backup", 2)])
        self.assertEqual(self.calls, [])

    def add_repo_and_job(self, **over):
        with support.db.get_db() as conn:
            rid = conn.execute("INSERT INTO borg_repos (name, path, passphrase) VALUES ('main', '/srv/borg', 'pp')"
                               ).lastrowid
            jid = conn.execute("INSERT INTO borg_archives (name, repo_id, paths, email) VALUES ('home', ?, '/home', ?)",
                               (rid, over.get("email", "onerror"))).lastrowid
        return rid, jid

    def test_run_results(self):
        rid, jid = self.add_repo_and_job()
        self.rcs["create"] = 1
        self.assertEqual(borg.run_backup(jid), 0, "warnings don't fail the job")
        borg.notify.send.assert_not_called()
        self.rcs["create"] = 2
        self.assertEqual(borg.run_backup(jid), 2)
        self.assertIn("FAILED", borg.notify.send.call_args.args[1])
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT last_rc FROM borg_archives").fetchone()[0], 2)
        out = []
        self.assertEqual(borg.run_backup(999, out.append), 1)
        self.assertIn("not found", "".join(out))

    def test_overlapping_runs_skipped(self):
        rid, jid = self.add_repo_and_job()
        out = []
        with borg._lock(f"job-{jid}", wait=0):
            self.assertEqual(borg.run_backup(jid, out.append), 0)
        self.assertIn("still going", "".join(out))
        self.assertEqual(self.calls, [])

    def test_busy_repository(self):
        rid, jid = self.add_repo_and_job()
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO borg_env_vars (repo_id, name, value) VALUES (?, 'BORG_LOCK_WAIT', '0')", (rid,))
        out = []
        with borg._repo_lock(borg._get("borg_repos", rid), None):
            self.assertEqual(borg.run_backup(jid, out.append), 2)
        self.assertIn("stayed busy", "".join(out))


class Values(Base):
    def add_repo(self):
        with support.db.get_db() as conn:
            return conn.execute("INSERT INTO borg_repos (name, path) VALUES ('main', '/srv/borg')").lastrowid

    def test_repositories(self):
        v = borg._repo_values({"name": "main", "path": "/srv/borg", "encryption": "repokey", "passphrase": "pp",
                               "compact_cron": "0 5 * * 0 ; @weekly"})
        self.assertEqual(v["compact_cron"], "0 5 * * 0; @weekly")
        v = borg._repo_values({"name": "off", "path": "repos/x", "remote_host": "nas2", "remote_user": "anna"})
        self.assertEqual(v["remote_user"], "anna")
        cases = {
            "name": ({"name": "a b"}, "name:"),
            "path": ({"path": ""}, "repository's folder"),
            "path line": ({"path": "/a\nb"}, "repository's folder"),
            "relative": ({"path": "srv"}, "absolute folder"),
            "host": ({"path": "x", "remote_host": "-oProxyCommand=id"}, "server name"),
            "user": ({"path": "x", "remote_host": "nas", "remote_user": "a b"}, "remote user"),
            "encryption": ({"encryption": "rot13"}, "unknown encryption"),
            "quota": ({"quota": "lots"}, "quota"),
            "rsh": ({"rsh": "ssh\n-x"}, "one line"),
            "schedule": ({"compact_cron": "0 5 * * 0; never"}, "cron"),
            "passphrase": ({"encryption": "repokey"}, "needs a passphrase"),
            "threshold": ({"compact_threshold": 100}, "numbers"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                borg._repo_values({"name": "main", "path": "/srv/borg", **over})
            self.assertIn(why, str(e.exception))

    def test_initialized_keeps_its_key(self):
        existing = {"name": "main", "initialized": 1, "encryption": "repokey", "passphrase": "old"}
        v = borg._repo_values({"name": "main", "path": "/srv/borg", "encryption": "none", "passphrase": "new"},
                              existing)
        self.assertEqual((v["encryption"], v["passphrase"]), ("repokey", "old"))

    def test_environment_variables(self):
        self.assertIsNone(borg._env_values({}))
        self.assertEqual(borg._env_values({"env": {"BORG_X": "1"}}), {"BORG_X": "1"})
        for env in ({"BORG X": "1"}, {"1X": "1"}, {"X": "a\nb"}, {"BORG_X\n": "1"}, ["X"]):
            with self.subTest(env), self.assertRaises(ValueError):
                borg._env_values({"env": env})

    def test_jobs(self):
        rid = self.add_repo()
        base = {"name": "home", "repo_id": rid, "paths": " /home \n\n/etc "}
        v = borg._job_values(base)
        self.assertEqual((v["paths"], v["prune_daily"], v["prune_weekly"]), ("/home\n/etc", 7, 4))
        cases = {
            "name": ({"name": "my home"}, "name:"),
            "repository": ({"repo_id": 999}, "choose a repository"),
            "paths": ({"paths": "  "}, "add the folders"),
            "relative": ({"paths": "home"}, "absolute paths"),
            "option": ({"basedir": "/srv", "paths": "--rsh=sh -c id"}, "can't start with -"),
            "option between": ({"basedir": "/srv", "paths": "docs\n-x"}, "can't start with -"),
            "basedir": ({"basedir": "srv"}, "absolute path"),
            "compression": ({"compression": "brotli"}, "unknown compression"),
            "level": ({"compression": "zlib", "compression_level": 12}, "go up to 9"),
            "big level": ({"compression": "zstd", "compression_level": 23}, "numbers"),
            "prune": ({"prune_daily": -1}, "numbers"),
            "schedule": ({"cron": "0 3 * * *; x"}, "cron"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                borg._job_values({**base, **over})
            self.assertIn(why, str(e.exception))


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class Serve(Base):
    """Other machines backing up here: a forced command in authorized_keys."""

    def setUp(self):
        super().setUp()
        self.home = support.scratch("home-")
        self.uid, self.gid = os.getuid(), os.getgid()
        pub, _ = borg._keygen("laptop")
        self.pub = pub

    def keys(self):
        with open(os.path.join(self.home, ".ssh", "authorized_keys")) as f:
            return f.read()

    def test_line(self):
        line = borg._serve_line({"path": "/srv/borg/laptop", "appendonly": 1, "quota": "500G", "publickey": self.pub})
        self.assertEqual(line, f'command="borg serve --restrict-to-path \'/srv/borg/laptop\' --append-only '
                               f'--storage-quota 500G",restrict {self.pub}')

    def test_block_kept_apart(self):
        os.makedirs(os.path.join(self.home, ".ssh"), 0o700)
        with open(os.path.join(self.home, ".ssh", "authorized_keys"), "w") as f:
            f.write("ssh-ed25519 AAAAmine me@laptop")
        borg._write_keys(self.home, self.uid, self.gid, ["line one", "line two"])
        self.assertEqual(self.keys(), f"ssh-ed25519 AAAAmine me@laptop\n{borg.SERVE_START}\nline one\nline two\n"
                                      f"{borg.SERVE_END}\n")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.home, ".ssh", "authorized_keys")).st_mode), 0o600)
        borg._write_keys(self.home, self.uid, self.gid, ["line three"])
        self.assertEqual(self.keys().count(borg.SERVE_START), 1)
        borg._write_keys(self.home, self.uid, self.gid, [])
        self.assertEqual(self.keys(), "ssh-ed25519 AAAAmine me@laptop\n")
        self.assertEqual([f for f in os.listdir(os.path.join(self.home, ".ssh")) if f.startswith(".")], [])

    def test_links_not_followed(self):
        """A user could point .ssh or authorized_keys at a file root writes."""
        target = support.scratch("target-")
        os.symlink(target, os.path.join(self.home, ".ssh"))
        with self.assertRaises(OSError):
            borg._write_keys(self.home, self.uid, self.gid, ["line"])
        self.assertEqual(os.listdir(target), [])
        os.unlink(os.path.join(self.home, ".ssh"))
        os.makedirs(os.path.join(self.home, ".ssh"))
        victim = os.path.join(target, "victim")
        with open(victim, "w") as f:
            f.write("untouched")
        os.symlink(victim, os.path.join(self.home, ".ssh", "authorized_keys"))
        with self.assertRaises(OSError):
            borg._write_keys(self.home, self.uid, self.gid, ["line"])
        with open(victim) as f:
            self.assertEqual(f.read(), "untouched")

    def test_values(self):
        pw = SimpleNamespace(pw_name="anna", pw_uid=1000, pw_gid=1000, pw_dir=self.home)
        root = SimpleNamespace(pw_name="root", pw_uid=0, pw_gid=0, pw_dir="/root")
        users = {"anna": pw, "root": root}

        def getpwnam(n):
            if n not in users:
                raise KeyError(n)
            return users[n]
        with mock.patch.object(borg.pwd, "getpwnam", side_effect=getpwnam):
            v = borg._serve_values({"name": "laptop", "username": "anna", "path": "/srv/borg/laptop/",
                                    "publickey": f"  {self.pub}\n"})
            self.assertEqual((v["path"], v["publickey"], v["appendonly"]), ("/srv/borg/laptop", self.pub, 1))
            v = borg._serve_values({"name": "new", "username": "anna", "path": "/srv/borg/new"})
            self.assertTrue(v["publickey"].startswith("ssh-ed25519 "), "a key is made when none is given")
            self.assertIn("PRIVATE KEY", v["privatekey"])
            cases = {
                "name": ({"name": "a b"}, "name:"),
                "user": ({"username": "nobody-here"}, "no user called"),
                "root": ({"username": "root"}, "not root"),
                "path": ({"path": "/"}, "choose the folder"),
                "quote": ({"path": "/srv/a'b"}, "choose the folder"),
                "dollar": ({"path": "/srv/$(id)"}, "choose the folder"),
                "relative": ({"path": "srv"}, "choose the folder"),
                "quota": ({"quota": "big"}, "quota"),
                "key": ({"publickey": "not a key"}, "isn't an SSH public key"),
                "key options": ({"publickey": 'command="sh" ' + self.pub}, "isn't an SSH public key"),
            }
            for what, (over, why) in cases.items():
                with self.subTest(what), self.assertRaises(ValueError) as e:
                    borg._serve_values({"name": "laptop", "username": "anna", "path": "/srv/borg/laptop",
                                        "publickey": self.pub, **over})
                self.assertIn(why, str(e.exception))

    def test_apply_for_every_user(self):
        other = support.scratch("other-")
        os.makedirs(os.path.join(other, ".ssh"))
        with open(os.path.join(other, ".ssh", "authorized_keys"), "w") as f:
            f.write(f"{borg.SERVE_START}\nold\n{borg.SERVE_END}\n")
        users = [SimpleNamespace(pw_name="anna", pw_uid=self.uid, pw_gid=self.gid, pw_dir=self.home),
                 SimpleNamespace(pw_name="ben", pw_uid=self.uid, pw_gid=self.gid, pw_dir=other)]
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO borg_serves (name, username, path, publickey, appendonly) VALUES "
                         "('laptop', 'anna', '/srv/borg/laptop', ?, 1)", (self.pub,))
            conn.execute("INSERT INTO borg_serves (name, username, path, publickey) VALUES "
                         "('gone', 'carl', '/srv/borg/gone', 'ssh-ed25519 AAAAx')")
        out = []
        with mock.patch.object(borg.pwd, "getpwall", return_value=users):
            self.assertEqual(borg.serve_apply(out.append), 1, "carl's client can't log in")
        self.assertIn("carl no longer exists", "".join(out))
        self.assertIn("--restrict-to-path '/srv/borg/laptop' --append-only", self.keys())
        with open(os.path.join(other, ".ssh", "authorized_keys")) as f:
            self.assertEqual(f.read(), "", "ben has no clients any more: his block goes")


class ServeCompact(Base):
    """Compacting a client's repositories here, which an append-only client can't."""

    def setUp(self):
        super().setUp()
        self.dir = support.scratch("client-")

    def make_repo(self, *parts):
        d = os.path.join(self.dir, *parts)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "config"), "w") as f:
            f.write("[repository]\nversion = 1\n")
        os.makedirs(os.path.join(d, "data"), exist_ok=True)
        return d

    def add(self, **over):
        v = {"name": "laptop", "username": "anna", "path": self.dir, "publickey": "ssh-ed25519 AAAAx",
             "compact_threshold": 5, "compact_email": "onerror"}
        v.update(over)
        with support.db.get_db() as conn:
            return conn.execute(f"INSERT INTO borg_serves ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                                list(v.values())).lastrowid

    def test_finds_repositories(self):
        a = self.make_repo("a")
        b = self.make_repo("hosts", "b")
        self.make_repo("a", "data", "inner")
        self.make_repo("1", "2", "3", "too-deep")
        os.makedirs(os.path.join(self.dir, "notes"))
        with open(os.path.join(self.dir, "notes", "config"), "w") as f:
            f.write("[other]\n")
        outside = support.scratch("outside-")
        with open(os.path.join(outside, "config"), "w") as f:
            f.write("[repository]\n")
        os.symlink(outside, os.path.join(self.dir, "link"))
        os.makedirs(os.path.join(self.dir, "c"))
        os.symlink(os.path.join(outside, "config"), os.path.join(self.dir, "c", "config"))
        self.assertEqual(borg.serve_repos(self.dir), [a, b], "not inside a repository, too deep, by a link, or "
                                                             "a config file of something else")
        self.assertEqual(borg.serve_repos(self.make_repo()), [self.dir], "the folder itself can be one")

    def test_runs_as_the_client(self):
        a, b = self.make_repo("a"), self.make_repo("b")
        sid = self.add()
        calls = []
        fake = SimpleNamespace(name="anna", uid=1234, gid=1234, gids=(1234,))
        pw = SimpleNamespace(pw_dir="/home/anna")
        with mock.patch.object(borg, "creds_for", return_value=fake), \
                mock.patch.object(borg.pwd, "getpwnam", return_value=pw), \
                mock.patch.object(borg, "_stream", side_effect=lambda cmd, env, run, *a: calls.append((cmd, env)) or 0):
            self.assertEqual(borg.run_serve_compact(sid, scheduled=True), 0)
        self.assertEqual(len(calls), 2)
        cmd, env = calls[0]
        self.assertEqual(cmd[:2], ["setpriv", "--reuid=1234"])
        self.assertEqual(cmd[cmd.index("--") + 1:], ["borg", "--lock-wait", str(borg.LOCK_WAIT), "compact", "--verbose",
                                                     "--threshold", "5", a])
        self.assertEqual(calls[1][0][-1], b)
        self.assertEqual(env["HOME"], "/home/anna")
        self.assertFalse(any(k.startswith("BORG_PASS") for k in env), "no passphrase is needed or given")
        borg.notify.send.assert_not_called()

    def test_failure_notifies(self):
        self.make_repo("a")
        sid = self.add()
        fake = SimpleNamespace(name="anna", uid=1234, gid=1234, gids=())
        with mock.patch.object(borg, "creds_for", return_value=fake), \
                mock.patch.object(borg.pwd, "getpwnam", return_value=SimpleNamespace(pw_dir="/home/anna")), \
                mock.patch.object(borg, "_stream", return_value=2):
            self.assertEqual(borg.run_serve_compact(sid, scheduled=True), 2)
        self.assertIn("FAILED", borg.notify.send.call_args.args[1])

    def test_gone_user(self):
        sid = self.add(username="nobody-here-at-all")
        with mock.patch.object(borg, "_stream") as stream:
            self.assertEqual(borg.run_serve_compact(sid), 2)
        stream.assert_not_called()

    def test_schedule(self):
        sid = self.add(compact_cron="0 4 * * 0; 0 5 1 * *")
        self.assertEqual(borg.cron_jobs(), [("0 4 * * 0", "borg-serve-compact", sid),
                                            ("0 5 1 * *", "borg-serve-compact", sid)])
        with mock.patch.object(borg, "run_serve_compact", return_value=0) as run:
            borg.run_scheduled("borg-serve-compact", sid, None)
        run.assert_called_once_with(sid, None, scheduled=True)

    def test_bad_schedule_refused(self):
        with self.assertRaises(ValueError) as e:
            borg._serve_values({"name": "laptop", "username": "anna", "path": self.dir, "compact_cron": "sometimes"})
        self.assertIn("compact schedule", str(e.exception))


if __name__ == "__main__":
    unittest.main()
