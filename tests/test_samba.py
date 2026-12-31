#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Samba (modules/samba.py): the smb.conf built from the
settings and shares (checked by Samba's own testparm when it's installed),
who may read and write a share, guests, Time Machine and the recycle bin,
the wsdd2 drop-in, what the settings and share forms take, and emptying the
recycle bins (never following a link out of one). smb.conf and the bins are
scratch files, the users are made up and systemctl is faked. Runs without
root:

    python3 tests/test_samba.py
"""

import os
import shutil
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

import support

from modules import samba

USERS = ["anna", "ben"]
GROUPS = [SimpleNamespace(gr_name="family"), SimpleNamespace(gr_name="kids")]


def settings(**over):
    s = dict(samba.DEFAULTS, enabled="1")
    s.update(over)
    return s


def share(**over):
    sh = {"id": 1, "name": "Photos", "path": "/srv/photos", "comment": "", "enabled": 1, "readonly": 0,
          "browseable": 1, "guest": "no", "users_rw": "", "users_ro": "", "recycle": 0, "timemachine": 0,
          "timemachine_size": "", "hidedot": 1, "inherit": 0, "previous_versions": 0, "extra": ""}
    sh.update(over)
    return sh


def section(conf, name):
    """{key: value} of one [section] of an smb.conf text."""
    out, inside = {}, False
    for line in conf.splitlines():
        if line.startswith("["):
            inside = line == f"[{name}]"
        elif inside and " = " in line:
            k, v = line.split(" = ", 1)
            out[k] = v
    return out


class Conf(unittest.TestCase):
    def test_global(self):
        g = section(samba._conf(settings(workgroup="HOME", description="My NAS", loglevel="2"), []), "global")
        self.assertEqual((g["workgroup"], g["server string"], g["log level"]), ("HOME", "My NAS", "2"))
        self.assertEqual(g["server min protocol"], "SMB2_02")
        self.assertEqual(g["disable netbios"], "yes")
        self.assertEqual(g["map to guest"], "Bad User")
        self.assertNotIn("interfaces", g)
        self.assertNotIn("ntlm auth", g)
        self.assertEqual(section(samba._conf(settings(), []), "global")["server string"], "ThothNAS on %h")

    def test_listen_smb1_netbios(self):
        g = section(samba._conf(settings(listen="eth0 br0", minprotocol="SMB1", netbios="1"), []), "global")
        self.assertEqual(g["interfaces"], "lo eth0 br0", "loopback too, for smbstatus")
        self.assertEqual(g["bind interfaces only"], "yes")
        self.assertEqual(g["ntlm auth"], "ntlmv1-permitted")
        self.assertEqual(g["disable netbios"], "no")

    def test_users(self):
        conf = samba._conf(settings(), [share(users_rw="anna, @family", users_ro="ben")])
        s = section(conf, "Photos")
        self.assertEqual(s["valid users"], '"anna", @"family", "ben"')
        self.assertEqual(s["write list"], '"anna", @"family"')
        self.assertEqual(s["read list"], '"ben"')
        self.assertEqual((s["guest ok"], s["guest only"]), ("no", "no"))
        # Read-only share: nobody gets the write list
        s = section(samba._conf(settings(), [share(users_rw="anna", readonly=1)]), "Photos")
        self.assertNotIn("write list", s)
        self.assertEqual(s["read only"], "yes")

    def test_guests(self):
        s = section(samba._conf(settings(), [share(guest="allow", users_rw="anna")]), "Photos")
        self.assertEqual(s["guest ok"], "yes")
        self.assertNotIn("valid users", s, "guests can't be named")
        self.assertEqual(s["write list"], '"anna"')
        s = section(samba._conf(settings(), [share(guest="only", users_rw="anna")]), "Photos")
        self.assertEqual(s["guest only"], "yes")
        self.assertNotIn("write list", s)

    def test_disabled_share_left_out(self):
        conf = samba._conf(settings(), [share(enabled=0), share(id=2, name="Music", path="/srv/music")])
        self.assertNotIn("[Photos]", conf)
        self.assertIn("[Music]", conf)

    def test_recycle_and_permissions(self):
        s = section(samba._conf(settings(), [share(recycle=1, inherit=1, comment="Holidays")]), "Photos")
        self.assertEqual(s["vfs objects"], "recycle")
        self.assertEqual(s["recycle:repository"], ".recycle/%U")
        self.assertEqual(s["inherit permissions"], "yes")
        self.assertEqual(s["comment"], "Holidays")
        self.assertNotIn("create mask", s)
        s = section(samba._conf(settings(), [share()]), "Photos")
        self.assertEqual((s["create mask"], s["directory mask"]), ("0664", "0775"))
        self.assertNotIn("vfs objects", s)

    def test_time_machine_turns_on_fruit(self):
        conf = samba._conf(settings(), [share(timemachine=1, timemachine_size="500g")])
        self.assertIn("fruit:aapl", section(conf, "global"))
        s = section(conf, "Photos")
        self.assertEqual(s["vfs objects"], "catia fruit streams_xattr")
        self.assertEqual(s["fruit:time machine"], "yes")
        self.assertEqual(s["fruit:time machine max size"], "500G")
        # Without a Mac share, fruit stays off
        self.assertNotIn("fruit", samba._conf(settings(), [share()]))
        self.assertIn("fruit:aapl", samba._conf(settings(macos="1"), []))

    def test_mac_permissions(self):
        def nfs_aces(**kw):
            return section(samba._conf(settings(**kw), []), "global").get("fruit:nfs_aces")
        self.assertEqual(nfs_aces(macos="1"), "no")
        self.assertEqual(nfs_aces(macos="1", mac_modes="1"), "yes")
        self.assertIsNone(nfs_aces(mac_modes="1"))

    def test_previous_versions(self):
        with mock.patch.object(samba.snapshots, "samba_previous_versions",
                               return_value=("shadow_copy2", ["shadow:snapdir = .snapshots"])) as pv:
            s = section(samba._conf(settings(), [share(previous_versions=1, recycle=1)]), "Photos")
        pv.assert_called_once_with("/srv/photos")
        self.assertEqual(s["vfs objects"], "shadow_copy2 recycle")
        self.assertEqual(s["shadow:snapdir"], ".snapshots")

    def test_homes_and_extra(self):
        conf = samba._conf(settings(homes="1", homes_recycle="1", extra="  server signing = mandatory "),
                           [share(extra="veto files = /.DS_Store/")])
        h = section(conf, "homes")
        self.assertEqual((h["valid users"], h["browseable"], h["vfs objects"]), ("%S", "no", "recycle"))
        self.assertIn("# Extra options\nserver signing = mandatory\n", conf)
        self.assertEqual(section(conf, "Photos")["veto files"], "/.DS_Store/")

    def test_wsdd(self):
        self.assertIn("ExecStart=/usr/sbin/wsdd2 -G HOME\n", samba._wsdd_dropin(settings(workgroup="HOME")))
        self.assertIn("-G WORKGROUP -i eth0\n", samba._wsdd_dropin(settings(listen="eth0")))
        self.assertIn("-G WORKGROUP\n", samba._wsdd_dropin(settings(listen="eth0 eth1")), "one interface or all")

    @unittest.skipUnless(shutil.which("testparm"), "needs testparm")
    def test_samba_takes_it(self):
        with mock.patch.object(samba.snapshots, "samba_previous_versions",
                               return_value=("shadow_copy2", ["shadow:snapdir = .snapshots", "shadow:format = x"])):
            conf = samba._conf(settings(homes="1", homes_recycle="1", listen="lo", netbios="1", minprotocol="SMB3",
                                        extra="server signing = auto"),
                               [share(users_rw="anna, @family", users_ro="ben", recycle=1, previous_versions=1),
                                share(id=2, name="Time Machine", path="/srv/tm", timemachine=1,
                                      timemachine_size="1T", guest="allow"),
                                share(id=3, name="Public $", path="/srv/pub", guest="only", readonly=1,
                                      extra="veto files = /x/")])
        path = os.path.join(support.scratch("smb-"), "smb.conf")
        with open(path, "w") as f:
            f.write(conf)
        r = subprocess.run(["testparm", "-s", "--suppress-prompt", path], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("Unknown parameter", r.stderr)
        self.assertNotIn("Ignoring unknown", r.stderr)


class Forms(unittest.TestCase):
    def setUp(self):
        support.clear("samba_shares", "settings")
        support.installed(self)
        self.dir = support.scratch("share-")
        for p in (mock.patch.object(samba, "_local_users", return_value=USERS),
                  mock.patch.object(samba.grp, "getgrall", return_value=GROUPS)):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((samba.samba_bp, "/samba")))
        self.tasks = support.InlineTasks(samba)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)
        p = mock.patch.object(samba, "apply", return_value=0)
        self.apply = p.start()
        self.addCleanup(p.stop)

    def share(self, **over):
        d = {"name": "Photos", "path": self.dir + "/", "users_rw": "anna  @family", "enabled": True}
        d.update(over)
        return samba._share_values(d)

    def test_share_values(self):
        v = self.share(timemachine_size="2t", browseable=False)
        self.assertEqual((v["path"], v["users_rw"], v["browseable"], v["timemachine_size"]),
                         (self.dir, "anna, @family", 0, "2t"))
        self.assertEqual(self.share()["browseable"], 1, "browseable unless said otherwise")

    def test_share_refused(self):
        cases = {
            "name": (dict(name=""), "share name"),
            "name symbol": (dict(name="a/b"), "share name"),
            "name starting with a space": (dict(name=" "), "share name"),
            "long": (dict(name="x" * 81), "share name"),
            "reserved": (dict(name="Homes"), "share name"),
            "ipc": (dict(name="IPC$"), "share name"),
            "root": (dict(path="/"), "existing folder"),
            "missing": (dict(path="/no/such"), "existing folder"),
            "relative": (dict(path="srv"), "existing folder"),
            "comment": (dict(comment="a\nb = c"), "invalid comment"),
            "guest": (dict(guest="maybe"), "guest choice"),
            "size": (dict(timemachine_size="500"), "Time Machine size"),
            "size unit": (dict(timemachine_size="5P"), "Time Machine size"),
            "user": (dict(users_ro="mallory"), "no such user or group: mallory"),
            "group": (dict(users_rw="@nobodies"), "no such user or group: @nobodies"),
            "section": (dict(extra="[global]"), "name = value"),
            "include": (dict(extra="include = /etc/x"), "name = value"),
            "include later": (dict(extra="a = b\n  include = /etc/x"), "name = value"),
            "not an option": (dict(extra="just words"), "name = value"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.share(**over)
            self.assertIn(why, str(e.exception))

    def test_share_routes(self):
        r = self.c.post("/samba/api/shares", json={"name": "Photos", "path": self.dir})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.apply.assert_called_once()
        r = self.c.post("/samba/api/shares", json={"name": "photos", "path": self.dir})
        self.assertIn("already a share", r.get_json()["error"])
        sid = samba._shares()[0]["id"]
        self.assertEqual(self.c.put(f"/samba/api/shares/{sid}", json={"name": "photos", "path": self.dir})
                         .status_code, 200, "renaming its own case is fine")
        self.assertEqual(self.c.put("/samba/api/shares/999", json={"name": "x", "path": self.dir}).status_code, 404)
        self.c.delete(f"/samba/api/shares/{sid}")
        self.assertEqual(samba._shares(), [])

    def test_settings(self):
        put = lambda **d: self.c.put("/samba/api/settings", json={"workgroup": "HOME", **d})
        self.assertEqual(put(enabled=True, recycle_maxage="30", extra="server signing = auto").status_code, 200)
        self.assertEqual(samba._settings()["recycle_maxage"], "30")
        cases = {
            "workgroup": (dict(workgroup="MY WORKGROUP"), "workgroup"),
            "long workgroup": (dict(workgroup="X" * 16), "workgroup"),
            "description": (dict(description="a\nb = c"), "description or protocol"),
            "protocol": (dict(minprotocol="SMB0"), "description or protocol"),
            "days": (dict(recycle_maxage="5000"), "recycle bin days"),
            "level": (dict(loglevel="11"), "log level"),
            "word": (dict(loglevel="loud"), "log level"),
            "section": (dict(extra="[evil]\npath = /"), "name = value"),
            "include": (dict(extra="include = /tmp/x"), "name = value"),
            "interfaces": (dict(extra="interfaces = eth0"), "Network page"),
            "bind": (dict(extra="bind interfaces only = no"), "Network page"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what):
                r = put(**d)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_passwords(self):
        run = support.FakeRun({"smbpasswd": (0, "", ""), "pdbedit": (0, "anna:1000:\n", "")})
        with mock.patch.object(samba.subprocess, "run", run):
            self.assertEqual(self.c.put("/samba/api/users/mallory/password", json={"password": "x" * 8}).status_code,
                             404)
            self.assertEqual(self.c.put("/samba/api/users/anna/password", json={"password": "short"}).status_code, 400)
            self.assertEqual(self.c.put("/samba/api/users/anna/password", json={"password": "long enough\n"})
                             .status_code, 400)
            self.assertEqual(self.c.put("/samba/api/users/anna/password", json={"password": "long enough"})
                             .status_code, 200)
            self.assertEqual(run.calls[0], ["smbpasswd", "-a", "-s", "anna"], "the password goes on stdin")
            self.assertEqual(self.c.delete("/samba/api/users/ben").status_code, 404)
            self.assertEqual(self.c.delete("/samba/api/users/anna").status_code, 200)
            self.assertIn(["smbpasswd", "-x", "anna"], run.calls)

    def test_login_password_that_samba_refuses(self):
        """The login has its new password by then, so it's a warning, not an error."""
        with mock.patch.object(samba, "is_installed", return_value=True), \
                mock.patch.object(samba.shutil, "which", return_value="/usr/bin/smbpasswd"):
            with mock.patch.object(samba.subprocess, "run", support.FakeRun({"smbpasswd": (0, "", "")})):
                self.assertEqual(samba.sync_user("anna", "long enough"), "")
            with mock.patch.object(samba.subprocess, "run", support.FakeRun({"smbpasswd": (1, "", "no database")})), \
                    self.assertLogs("modules.samba", "ERROR") as log:
                self.assertIn("no database", samba.sync_user("anna", "long enough"))
            self.assertNotIn("long enough", str(log.output))
            with mock.patch.object(samba.subprocess, "run", side_effect=OSError("gone")), \
                    self.assertLogs("modules.samba", "ERROR"):
                self.assertIn("gone", samba.sync_user("anna", "long enough"))
                self.assertEqual(samba.sync_user("anna", deleted=True), "", "only logged")


class Apply(unittest.TestCase):
    def setUp(self):
        support.clear("samba_shares", "settings")
        d = support.scratch("smbconf-")
        self.conf = os.path.join(d, "smb.conf")
        self.svc = []
        for p in (mock.patch.object(samba, "CONF", self.conf),
                  mock.patch.object(samba, "ORIGINAL", self.conf + ".before-thothnas"),
                  mock.patch.object(samba, "WSDD_DROPIN", os.path.join(d, "wsdd2.service.d", "thothnas.conf")),
                  mock.patch.object(samba.svc, "apply", side_effect=lambda *a: self.svc.append(a[:2] + a[3:]) or 0),
                  mock.patch.object(samba.svc, "active", return_value=True),
                  mock.patch.object(samba, "sync_cron")):
            p.start()
            self.addCleanup(p.stop)
        self.out = []
        self.task = mock.Mock(write=self.out.append)

    def run_with(self, testparm=(0, "", "")):
        run = support.FakeRun({"testparm": testparm, "systemctl": (0, "", "")})
        with mock.patch.object(samba.subprocess, "run", run):
            return samba.apply(self.task), run

    def test_written_and_original_kept(self):
        with open(self.conf, "w") as f:
            f.write("# Debian's own\n")
        samba.svc.save_settings(samba.PREFIX, {"enabled": "1", "wsdd": "1", "netbios": "0"})
        rc, run = self.run_with()
        self.assertEqual(rc, 0)
        with open(self.conf) as f:
            self.assertTrue(f.read().startswith("# Generated by ThothNAS"))
        with open(self.conf + ".before-thothnas") as f:
            self.assertEqual(f.read(), "# Debian's own\n")
        self.assertEqual(self.svc, [("smbd", True, "reload-or-restart"), ("nmbd", False), ("wsdd2", True)])
        self.assertIn(["systemctl", "daemon-reload"], run.calls, "the wsdd2 drop-in is new")

    def test_invalid_left_unwritten(self):
        with open(self.conf, "w") as f:
            f.write("# what was there\n")
        rc, _ = self.run_with(testparm=(1, "", "Unknown parameter encountered"))
        self.assertEqual(rc, 1)
        with open(self.conf) as f:
            self.assertEqual(f.read(), "# what was there\n")
        self.assertFalse(os.path.exists(self.conf + ".new"))
        self.assertIn("invalid", "".join(self.out))
        self.assertEqual(self.svc, [])

    def test_new_interfaces_restart(self):
        """A reload doesn't move smbd's sockets."""
        samba.svc.save_settings(samba.PREFIX, {"enabled": "1"})
        self.run_with()
        self.svc.clear()
        samba.svc.save_settings(samba.PREFIX, {"listen": "eth0"})
        self.run_with()
        self.assertEqual(self.svc[0], ("smbd", True, "restart"))


class RecycleBins(unittest.TestCase):
    def setUp(self):
        support.clear("samba_shares", "settings")
        self.root = support.scratch("bins-")
        self.share_dir = os.path.join(self.root, "share")
        self.bin = os.path.join(self.share_dir, ".recycle")
        os.makedirs(os.path.join(self.bin, "anna", "old"))
        with open(os.path.join(self.bin, "anna", "old", "a.txt"), "w") as f:
            f.write("x" * 5000)
        self.outside = os.path.join(self.root, "precious")
        os.makedirs(self.outside)
        with open(os.path.join(self.outside, "keep.txt"), "w") as f:
            f.write("keep")
        os.symlink(self.outside, os.path.join(self.bin, "link-out"))
        with support.db.get_db() as conn:
            self.sid = conn.execute("INSERT INTO samba_shares (name, path, enabled, recycle) VALUES ('s', ?, 1, 1)",
                                    (self.share_dir,)).lastrowid
            conn.execute("INSERT INTO samba_shares (name, path, enabled, recycle) VALUES ('off', '/nope', 1, 0)")

    def test_bins_and_usage(self):
        self.assertEqual(samba._bins(), [self.bin])
        self.assertEqual(samba._bins(self.sid), [self.bin])
        size, files = samba._bin_usage([self.bin])
        self.assertEqual(files, 1, "the link isn't followed")
        self.assertGreaterEqual(size, 5000)

    def test_a_linked_bin_is_skipped(self):
        shutil.rmtree(self.bin)
        os.symlink(self.outside, self.bin)
        self.assertEqual(samba._bins(), [])

    def test_empty_never_follows_links(self):
        out = []
        self.assertEqual(samba.empty_bins([self.bin], out.append), 0)
        self.assertEqual(os.listdir(self.bin), [])
        self.assertEqual(os.listdir(self.outside), ["keep.txt"])

    def test_routes(self):
        support.installed(self)
        c = support.client(support.make_app((samba.samba_bp, "/samba")))
        self.assertEqual(c.get("/samba/api/recycle").get_json()["files"], 1)
        self.assertEqual(c.get("/samba/api/recycle?share=999").status_code, 404)
        self.assertEqual(c.get("/samba/api/recycle?share=x").status_code, 404)
        with support.InlineTasks(samba):
            self.assertEqual(c.post("/samba/api/recycle/empty", json={"share": "x"}).status_code, 404)
            self.assertEqual(c.post("/samba/api/recycle/empty", json={"share": self.sid}).status_code, 200)
        self.assertEqual(os.listdir(self.bin), [])
        self.assertTrue(os.path.exists(os.path.join(self.outside, "keep.txt")))

    def test_old_files_cleanup(self):
        samba.svc.save_settings(samba.PREFIX, {"enabled": "1", "recycle_maxage": "14"})
        self.assertEqual(samba.cron_entry(), ("30 4 * * *", 1))
        run = support.FakeRun({"find": (0, "", "")})
        with mock.patch.object(samba.subprocess, "run", run):
            samba.empty_recycle(lambda s: None)
        self.assertEqual(run.calls[0], ["find", self.bin, "-mindepth", "1", "-type", "f", "-atime", "+14", "-delete"])
        samba.svc.save_settings(samba.PREFIX, {"recycle_maxage": "0"})
        self.assertIsNone(samba.cron_entry())


if __name__ == "__main__":
    unittest.main()
