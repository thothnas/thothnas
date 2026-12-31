#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Rsync (modules/rsync.py): the rsync command for a job
(local, to and from another machine, over SSH or to an rsync server), what
a job, a server module and a server user may be, the safety checks before a
run (a missing or empty source never empties the copy), one run at a time,
rsyncd.conf and its secrets file. Folders are scratch ones and rsync,
ssh-keygen and systemctl are faked. Runs without root:

    python3 tests/test_rsync.py
"""

import os
import stat
import unittest
from unittest import mock

import support

from modules import rsync


def job(**over):
    j = {"id": 7, "name": "photos", "mode": "local", "source": "/srv/a/", "dest": "/srv/b", "extra": "",
         "ssh_port": 22, "password": "", "quiet": 0, "verbose": 0, "email": "onerror", "dryrun": 0,
         **{o: 0 for o in rsync.OPTIONS}, "archive": 1}
    j.update(over)
    return j


class Commands(unittest.TestCase):
    def test_local(self):
        cmd = rsync.command(job(delete_missing=1, hardlinks=1, extra="--exclude='*.tmp' --bwlimit=5000"))
        self.assertEqual(cmd, ["rsync", "--human-readable", f"--log-file={rsync.LOG_FILE}", "--archive", "--delete",
                               "--hard-links", "--stats", "--exclude=.snapshots/", "--exclude=*.tmp", "--bwlimit=5000",
                               "--", "/srv/a/", "/srv/b"])

    def test_source_gets_one_trailing_slash(self):
        self.assertEqual(rsync.command(job(source="/srv/a"))[-2], "/srv/a/")
        self.assertEqual(rsync.command(job(source="/srv/a//"))[-2], "/srv/a/")

    def test_without_archive_still_recursive(self):
        cmd = rsync.command(job(archive=0, quiet=1, verbose=1, dryrun=1))
        for flag in ("--recursive", "--quiet", "--verbose", "--dry-run"):
            self.assertIn(flag, cmd)
        self.assertNotIn("--stats", cmd)

    def test_over_ssh(self):
        cmd = rsync.command(job(mode="push", dest="backup@nas2:/srv/copy", ssh_port=2222))
        rsh = cmd[cmd.index("--rsh") + 1]
        self.assertEqual(rsh, f"ssh -p 2222 -i {rsync.KEY} -o BatchMode=yes -o StrictHostKeyChecking=accept-new "
                              f"-o UserKnownHostsFile={rsync.KNOWN_HOSTS}")
        self.assertEqual(cmd[-3:], ["--", "/srv/a/", "backup@nas2:/srv/copy"])
        # From another machine: its source is used as it is written
        cmd = rsync.command(job(mode="pull", source="nas2:/srv/photos", dest="/srv/b"))
        self.assertEqual(cmd[-2], "nas2:/srv/photos")

    def test_rsync_server_needs_no_ssh(self):
        for remote in ("nas2::photos", "user@nas2::photos/sub", "rsync://nas2/photos", "rsync://u@[fd00::2]:873/m/x"):
            with self.subTest(remote):
                j = job(mode="push", dest=remote)
                self.assertFalse(rsync._over_ssh(j))
                self.assertNotIn("--rsh", rsync.command(j))
        self.assertTrue(rsync._over_ssh(job(mode="push", dest="nas2:/x")))
        self.assertFalse(rsync._over_ssh(job()))


class BeforeARun(unittest.TestCase):
    def setUp(self):
        self.root = support.scratch("rsync-")
        self.src, self.dst = os.path.join(self.root, "src"), os.path.join(self.root, "dst")
        os.mkdir(self.src)
        os.mkdir(self.dst)
        self.out = []

    def check(self, **over):
        return rsync._check_local(job(**{"source": self.src, "dest": self.dst, **over}), self.out.append)

    def test_missing_folders(self):
        self.assertFalse(self.check(source="/srv/not-mounted"))
        self.assertIn("is its disk mounted", "".join(self.out))
        self.assertFalse(self.check(dest="/srv/not-mounted"))
        # The other machine's side isn't checked here
        self.assertTrue(rsync._check_local(job(mode="push", source=self.src, dest="nas:/x"), self.out.append))

    def test_empty_source_with_delete(self):
        """An unmounted disk's mount point is empty; with delete on that would empty the copy."""
        self.assertFalse(self.check(delete_missing=1))
        self.assertIn("would empty the copy", "".join(self.out))
        self.assertTrue(self.check(delete_missing=0))
        open(os.path.join(self.src, "file"), "w").close()
        self.assertTrue(self.check(delete_missing=1))

    def test_run(self):
        support.clear("rsync_jobs")
        open(os.path.join(self.src, "file"), "w").close()
        with support.db.get_db() as conn:
            jid = conn.execute("INSERT INTO rsync_jobs (name, mode, source, dest) VALUES ('j', 'local', ?, ?)",
                               (self.src, self.dst)).lastrowid
        envs = []
        with mock.patch.object(rsync, "LOCK_DIR", self.root), \
                mock.patch.object(rsync, "run_command", side_effect=lambda t, cmd, env: envs.append(env) or 0):
            self.assertEqual(rsync.run_job(job(id=jid, source=self.src, dest=self.dst), self.out.append), 0)
            self.assertNotIn("RSYNC_PASSWORD", envs[-1])
            rsync.run_job(job(id=jid, mode="push", source=self.src, dest="nas2::m", password="pw"), self.out.append)
            self.assertEqual(envs[-1]["RSYNC_PASSWORD"], "pw", "an rsync server's password, never on the command line")
            with mock.patch.object(rsync, "_ensure_key"):
                rsync.run_job(job(id=jid, mode="push", source=self.src, dest="nas2:/x", password="pw"),
                              self.out.append)
            self.assertNotIn("RSYNC_PASSWORD", envs[-1], "SSH uses the key")
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT last_result FROM rsync_jobs").fetchone()[0], "OK")

    def test_one_run_at_a_time(self):
        import fcntl
        with mock.patch.object(rsync, "LOCK_DIR", self.root):
            held = open(os.path.join(self.root, "thothnas-rsync-7.lock"), "w")
            fcntl.flock(held, fcntl.LOCK_EX)
            try:
                with mock.patch.object(rsync, "run_command") as run:
                    self.assertEqual(rsync.run_job(job(source=self.src, dest=self.dst), self.out.append), 1)
                run.assert_not_called()
                self.assertIn("already running", "".join(self.out))
            finally:
                held.close()


class JobValues(unittest.TestCase):
    def setUp(self):
        support.clear("rsync_jobs")
        self.root = support.scratch("rsjobs-")
        self.a, self.b = os.path.join(self.root, "a"), os.path.join(self.root, "b")
        os.makedirs(os.path.join(self.a, "inner"))
        os.mkdir(self.b)

    def values(self, **over):
        return rsync._job_values({"name": "photos", "source": self.a, "dest": self.b, **over})

    def test_good(self):
        v = self.values(cron="0 3 * * *", extra="--exclude='*.tmp' -z --bwlimit=1000")
        self.assertEqual((v["mode"], v["email"], v["archive"], v["ssh_port"], v["password"]),
                         ("local", "onerror", 1, 22, ""))
        for mode, key, remote in (("push", "dest", "backup@nas2:/srv/copy"), ("push", "dest", "nas2::photos"),
                                  ("push", "dest", "rsync://nas2:8873/photos/sub dir"),
                                  ("pull", "source", "[fd00::2]:/srv/photos"), ("pull", "source", "nas2:")):
            with self.subTest(remote):
                self.values(mode=mode, **{key: remote})

    def test_refused(self):
        cases = {
            "name": (dict(name="my photos"), "name:"),
            "mode": (dict(mode="sync"), "invalid kind"),
            "email": (dict(email="sometimes"), "email choice"),
            "port": (dict(ssh_port="70000"), "SSH port"),
            "port word": (dict(ssh_port="ssh"), "is a number"),
            "source missing": (dict(source="/srv/none"), "existing folder"),
            "relative": (dict(dest="srv"), "existing folder"),
            "inside": (dict(dest=os.path.join("ROOT", "a", "inner")), "inside each other"),
            "around": (dict(source=os.path.join("ROOT", "a", "inner"), dest=os.path.join("ROOT", "a")),
                       "inside each other"),
            "same": (dict(dest=os.path.join("ROOT", "a") + "/"), "inside each other"),
            "remote": (dict(mode="push", dest="/srv/b"), "on the other machine"),
            "remote option": (dict(mode="push", dest="-e sh:/x"), "on the other machine"),
            "remote line": (dict(mode="push", dest="nas2:/x\ny"), "on the other machine"),
            "cron": (dict(cron="daily"), "cron"),
            "quotes": (dict(extra="--exclude='x"), "unbalanced"),
            "not an option": (dict(extra="/etc"), "rsync options"),
            "rsh": (dict(extra="--rsh=sh"), "rsync options"),
            "e": (dict(extra="-e 'sh -c id'"), "rsync options"),
            "e in a bundle": (dict(extra="-avze'sh -c id'"), "rsync options"),
            "e in a bundle, apart": (dict(extra="-ze sh"), "rsync options"),
            "log file": (dict(extra="--log-file=/etc/x"), "rsync options"),
            "comment": (dict(comment="a\nb"), "one line"),
            "password": (dict(password="a\nb"), "one line"),
        }
        for what, (over, why) in cases.items():
            over = {k: v.replace("ROOT", self.root) if isinstance(v, str) else v for k, v in over.items()}
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**over)
            self.assertIn(why, str(e.exception))

    def test_short_options_with_values_kept(self):
        """An e inside an option's value isn't -e: -f takes the rest of the bundle."""
        self.values(extra="-f'- *.tmp' -vf'exclude cache/' -T/tmp/rs")
        self.assertTrue(rsync._sets_rsh("-ve"))
        self.assertFalse(rsync._sets_rsh("-vfexclude"))
        self.assertFalse(rsync._sets_rsh("--exclude=e"))

    def test_backup_destination_in_memory(self):
        with mock.patch.object(rsync.svc, "backup_dest_error", return_value="kept in memory by the write cache"):
            with self.assertRaises(ValueError) as e:
                self.values()
        self.assertIn("write cache", str(e.exception))

    def test_name_taken_and_password_kept(self):
        v = self.values(password="pw")
        with support.db.get_db() as conn:
            jid = conn.execute(f"INSERT INTO rsync_jobs ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                               list(v.values())).lastrowid
        with self.assertRaises(ValueError):
            self.values(name="PHOTOS")
        edited = rsync._job_values({"name": "photos", "source": self.a, "dest": self.b}, jid)
        self.assertNotIn("password", edited, "not sent: the saved one stays")


class Server(unittest.TestCase):
    def setUp(self):
        support.clear("rsync_modules", "rsync_users", "settings")
        support.installed(self)
        base = support.scratch("rsyncd-")
        self.conf, self.secrets = os.path.join(base, "rsyncd.conf"), os.path.join(base, "rsyncd.secrets")
        self.folder = os.path.join(base, "share")
        os.mkdir(self.folder)
        for p in (mock.patch.object(rsync, "CONF", self.conf), mock.patch.object(rsync, "SECRETS", self.secrets),
                  mock.patch.object(rsync, "ORIGINAL", self.conf + ".orig"),
                  mock.patch.object(rsync.svc, "apply", return_value=0),
                  mock.patch.object(rsync.svc, "listen_addresses", return_value=None),
                  mock.patch.object(rsync.svc, "wait_online", return_value=False)):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((rsync.rsync_bp, "/rsync")))
        self.tasks = support.InlineTasks(rsync)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def read(self, path=None):
        with open(path or self.conf) as f:
            return f.read()

    def module(self, **d):
        return self.c.post("/rsync/api/modules", json={"name": "photos", "path": self.folder, **d})

    def test_module_and_users(self):
        self.assertEqual(self.c.post("/rsync/api/users", json={"name": "anna", "password": "long enough"})
                         .status_code, 200)
        self.c.post("/rsync/api/users", json={"name": "ben", "password": "also long:with colon"})
        r = self.module(users_rw="anna", users_ro="ben", hosts_allow="192.168.1.0/24, nas.lan", maxconn=4,
                        comment="Family photos", readonly=False, extra="dont compress = *.jpg")
        self.assertEqual(r.status_code, 200, r.get_json())
        text = self.read()
        for line in ("[photos]", f"path = {self.folder}", "comment = Family photos", "uid = nobody",
                     "gid = nogroup", "read only = no", "use chroot = yes", "max connections = 4",
                     "hosts allow = 192.168.1.0/24, nas.lan", "auth users = anna:rw, ben:ro",
                     f"secrets file = {self.secrets}", "dont compress = *.jpg"):
            self.assertIn(line + "\n", text)
        self.assertEqual(self.read(self.secrets), "anna:long enough\nben:also long:with colon\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.secrets).st_mode), 0o600)
        # A user still on a module isn't deleted
        self.assertEqual(self.c.delete("/rsync/api/users/anna").status_code, 409)
        self.assertEqual(self.c.delete("/rsync/api/users/carl").status_code, 404)

    def test_module_refused(self):
        self.module()
        cases = {
            "name": (dict(name="a b"), "module name"),
            "global": (dict(name="Global"), "module name"),
            "root": (dict(path="/"), "existing folder"),
            "missing": (dict(path="/srv/none"), "existing folder"),
            "comment": (dict(comment="a\nb"), "invalid comment"),
            "connections": (dict(maxconn=5000), "0 to 1000"),
            "both": (dict(readonly=True, writeonly=True), "both read only"),
            "uid": (dict(uid="nosuchuser"), "no user named"),
            "gid": (dict(gid="nosuchgroup"), "no group named"),
            "unknown user": (dict(users_rw="mallory"), "no rsync server user"),
            "hosts": (dict(hosts_allow="x;y"), "hosts:"),
            "hosts line": (dict(hosts_deny="x\npath = /"), "hosts:"),
            "path in extra": (dict(extra="path = /etc"), "extra options"),
            "secrets in extra": (dict(extra="Secrets File = /tmp/s"), "extra options"),
            "include": (dict(extra="&include /etc"), "extra options"),
            "section": (dict(extra="[root]"), "extra options"),
            "taken": (dict(name="PHOTOS"), "already a module"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what):
                r = self.module(**{"name": "other", **over})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_users_refused(self):
        for d, why in (({"name": "a b", "password": "x" * 8}, "user name"), ({"name": "x:y", "password": "x" * 8},
                       "user name"), ({"name": "anna", "password": "short"}, "8 characters"),
                       ({"name": "anna", "password": "long enough\nben:x"}, "8 characters")):
            with self.subTest(d):
                r = self.c.post("/rsync/api/users", json=d)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_settings(self):
        self.assertEqual(self.c.put("/rsync/api/settings", json={"enabled": True, "port": 8873,
                                                                 "extra": "motd file = /etc/motd"}).status_code, 200)
        text = self.read()
        self.assertIn("port = 8873\n", text)
        self.assertIn("# Extra options\nmotd file = /etc/motd\n", text)
        for d in ({"port": -1}, {"port": 65536}, {"port": "x"}, {"extra": "port = 22"}, {"extra": "address = 0.0.0.0"},
                  {"extra": "include = /etc/x"}, {"extra": "not an option"}):
            with self.subTest(d):
                self.assertEqual(self.c.put("/rsync/api/settings", json=d).status_code, 400)

    def test_missing_folder_stops_the_server_writing(self):
        self.module()
        os.rmdir(self.folder)
        rsync.svc.save_settings(rsync.PREFIX, {"enabled": "1"})
        out = []
        self.assertEqual(rsync.apply(mock.Mock(write=out.append)), 1)
        self.assertIn("is their disk mounted", "".join(out))

    def test_listen_address_and_disabled_modules(self):
        text = rsync._conf(dict(rsync.DEFAULTS), [{"name": "off", "enabled": 0}], ("192.168.1.5",))
        self.assertIn("address = 192.168.1.5\n", text)
        self.assertNotIn("[off]", text)

    def test_jobs_routes(self):
        support.clear("rsync_jobs")
        a, b = support.scratch("ja-"), support.scratch("jb-")
        open(os.path.join(a, "f"), "w").close()
        with mock.patch.object(rsync, "sync_cron"):
            r = self.c.post("/rsync/api/jobs", json={"name": "j", "source": a, "dest": b})
            self.assertEqual(r.status_code, 200, r.get_json())
            jid = self.c.get("/rsync/api/state").get_json()["jobs"][0]["id"]
            self.assertEqual(self.c.put(f"/rsync/api/jobs/{jid}", json={"name": "j", "source": a, "dest": a})
                             .status_code, 400)
            self.assertEqual(self.c.delete(f"/rsync/api/jobs/{jid}").status_code, 200)


if __name__ == "__main__":
    unittest.main()
