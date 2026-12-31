#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for remote mounts (modules/remotemount.py): what the form
takes, the systemd units for SMB, NFS, WebDAV and rclone shares, the
credential files (root-only), ThothNAS's block of /etc/davfs2/secrets, stale
units and credentials removed while other programs' are kept, and the
routes. Units, credentials and mount points go to scratch folders and
systemctl is faked; systemd-escape is the real one. Runs without root:

    python3 tests/test_remotemount.py
"""

import os
import shutil
import stat
import unittest
from unittest import mock

import support

from modules import remotemount as rm

ESCAPE = shutil.which("systemd-escape")


def form(**over):
    d = {"name": "photos", "type": "cifs", "server": "nas2", "share": "photos", "username": "anna",
         "password": "s3cret", "options": rm.DEFAULT_OPTIONS["cifs"]}
    d.update(over)
    return d


def row(**over):
    """A share as stored, for the unit builders."""
    m = {"id": 3, "name": "photos", "type": "cifs", "rclone_type": "s3", "server": "nas2", "share": "photos",
         "nfs4": 0, "username": "anna", "password": "s3cret", "options": "", "automount": 0, "enabled": 1}
    m.update(over)
    return m


class Values(unittest.TestCase):
    def test_good(self):
        v = rm._values(form(name=" photos ", server=" nas2 "))
        self.assertEqual((v["name"], v["server"], v["enabled"], v["automount"]), ("photos", "nas2", 1, 0))
        self.assertEqual(v["password"], "s3cret")
        for over in (dict(type="nfs", share="/export/photos", nfs4=True), dict(type="davfs", share="",
                     server="https://dav.example.com/remote.php"), dict(type="rclone", rclone_type="s3", server=""),
                     dict(type="rclone", rclone_type="drive", server="gdrive")):
            with self.subTest(**over):
                rm._values(form(**over))

    def test_refused(self):
        cases = {
            "name": (dict(name=""), "name"),
            "name with a space": (dict(name="my photos"), "name"),
            "name starting with a dot": (dict(name=".x"), "name"),
            "name with a line break": (dict(name="pho\ntos"), "name"),
            "name with a slash": (dict(name="a/b"), "name"),
            "type": (dict(type="ftp"), "unknown type"),
            "rclone type": (dict(type="rclone", rclone_type="dropbox"), "unknown rclone type"),
            "no server": (dict(server=""), "enter the server"),
            "no WebDAV URL": (dict(type="davfs", server=""), "WebDAV URL"),
            "WebDAV without http": (dict(type="davfs", server="dav.example.com"), "starts with http"),
            "no share": (dict(share=""), "enter the share"),
            "no NFS share": (dict(type="nfs", share=""), "enter the share"),
        }
        for k in ("server", "share", "username", "options"):
            for bad in ("x\ny", "x\ry", "x\x00"):
                cases[f"{k} {bad!r}"] = ({k: bad}, "line breaks")
        for bad in ("x\ny", "x\r", "\x00"):
            cases[f"password {bad!r}"] = (dict(password=bad), "line breaks")
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                rm._values(form(**over))
            self.assertIn(why, str(e.exception))

    def test_password_kept_when_left_empty(self):
        v = rm._values(form(password=""), existing={"password": "old"})
        self.assertEqual(v["password"], "old")
        self.assertEqual(rm._values(form(password="new"), existing={"password": "old"})["password"], "new")

    def test_rclone_password_obscured(self):
        run = support.FakeRun({"rclone": (0, "OBSCURED\n", "")})
        with mock.patch.object(rm.subprocess, "run", run):
            v = rm._values(form(type="rclone", rclone_type="sftp", server="host:2222", password="pw"))
            self.assertEqual(v["password"], "OBSCURED")
            self.assertEqual(run.calls, [["rclone", "obscure", "-"]])
            # S3 keys are used as they are
            self.assertEqual(rm._values(form(type="rclone", rclone_type="s3", password="key"))["password"], "key")
        run = support.FakeRun({"rclone": (1, "", "bad input")})
        with mock.patch.object(rm.subprocess, "run", run), self.assertRaises(ValueError) as e:
            rm._values(form(type="rclone", rclone_type="ftp", password="pw"))
        self.assertIn("bad input", str(e.exception))

    def test_rclone_never_automounts(self):
        self.assertEqual(rm._values(form(type="rclone", automount=True))["automount"], 0)
        self.assertEqual(rm._values(form(automount=True))["automount"], 1)
        self.assertEqual(rm._values(form(enabled=False))["enabled"], 0)


class UnitTexts(unittest.TestCase):
    def test_smb(self):
        text = rm._mount_unit(row(share="/my photos/", options="vers=3.0,nofail"))
        self.assertIn(f"Description={rm.UNIT_MARK} photos\n", text)
        self.assertIn("What=//nas2/my\\040photos\n", text, "spaces in fstab style, no slashes at the ends")
        self.assertIn(f"Where={rm.MOUNT_BASE}/photos\n", text)
        self.assertIn("Type=cifs\n", text)
        self.assertIn(f"Options=vers=3.0,nofail,credentials={rm.CREDS_DIR}/.cifscredentials-3,_netdev\n", text)
        self.assertNotIn("s3cret", text, "the password is in the credentials file only")
        self.assertIn("WantedBy=remote-fs.target", text)
        self.assertIn("Options=guest,_netdev\n", rm._mount_unit(row(username="", options="")))

    def test_nfs(self):
        text = rm._mount_unit(row(type="nfs", share="/export/photos", options="rw"))
        self.assertIn("What=nas2:/export/photos\n", text)
        self.assertIn("Type=nfs\n", text)
        self.assertIn("Options=rw,_netdev\n", text)
        self.assertIn("Type=nfs4\n", rm._mount_unit(row(type="nfs", nfs4=1)))

    def test_webdav(self):
        text = rm._mount_unit(row(type="davfs", server="https://dav.example.com/my files/", username=""))
        self.assertIn("What=https://dav.example.com/my\\040files/\n", text)
        self.assertIn("Type=davfs\n", text)
        self.assertIn("Options=guest,_netdev\n", text)

    def test_percent_escaped(self):
        text = rm._mount_unit(row(share="100%", options="x=50%"))
        self.assertIn("What=//nas2/100%%\n", text)
        self.assertIn("Options=x=50%%,", text)

    def test_automount(self):
        text = rm._automount_unit(row())
        self.assertIn(f"Description={rm.UNIT_MARK} photos (automount)\n", text)
        self.assertIn(f"[Automount]\nWhere={rm.MOUNT_BASE}/photos\n", text)

    def test_rclone(self):
        text = rm._rclone_unit(row(type="rclone", rclone_type="s3", share="bucket/my dir",
                                   options="--vfs-cache-mode=writes"))
        self.assertIn(f'ExecStart=/usr/bin/rclone mount --config "{rm.CREDS_DIR}/.rclonecredentials-3" '
                      f'"thothnas3:bucket/my dir" "{rm.MOUNT_BASE}/photos" --allow-other --vfs-cache-mode=writes\n',
                      text)
        self.assertIn("Type=notify", text)
        self.assertIn(f'ExecStop=/bin/fusermount3 -uz "{rm.MOUNT_BASE}/photos"', text)
        self.assertIn("WantedBy=multi-user.target", text)
        # A Google Drive or OneDrive remote set up beforehand with rclone config
        text = rm._rclone_unit(row(type="rclone", rclone_type="drive", server="gdrive", share="Photos"))
        self.assertIn('rclone mount "gdrive:Photos" ', text)
        self.assertNotIn("--config", text)

    def test_quoting(self):
        self.assertEqual(rm._sd_quote('a "b" \\c 50%'), '"a \\"b\\" \\\\c 50%%"')
        self.assertEqual(rm._davfs_quote('a"b\\c'), '"a\\"b\\\\c"')


class RcloneConfigs(unittest.TestCase):
    def test_types(self):
        sftp = rm._rclone_config(row(type="rclone", rclone_type="sftp", server="host:2222", password="OBS"))
        self.assertEqual(sftp, "[thothnas3]\ntype = sftp\nhost = host\nport = 2222\nuser = anna\npass = OBS\n")
        ftp = rm._rclone_config(row(type="rclone", rclone_type="ftp", server="ftp.example.com"))
        self.assertNotIn("port =", ftp)
        dav = rm._rclone_config(row(type="rclone", rclone_type="webdav", server="https://dav/x"))
        self.assertIn("type = webdav\nurl = https://dav/x\nvendor = other\n", dav)
        s3 = rm._rclone_config(row(type="rclone", rclone_type="s3", server="", username="AK", password="SK"))
        self.assertEqual(s3, "[thothnas3]\ntype = s3\nprovider = AWS\naccess_key_id = AK\nsecret_access_key = SK\n")
        minio = rm._rclone_config(row(type="rclone", rclone_type="s3", server="http://minio:9000"))
        self.assertIn("provider = Other\nendpoint = http://minio:9000\n", minio)


class Davfs(unittest.TestCase):
    def setUp(self):
        d = support.scratch("davfs-")
        self.path = os.path.join(d, "secrets")
        p = mock.patch.object(rm, "DAVFS_SECRETS", self.path)
        p.start()
        self.addCleanup(p.stop)

    def read(self):
        with open(self.path) as f:
            return f.read()

    def test_block_kept_apart(self):
        with open(self.path, "w") as f:
            f.write("# davfs2 secrets\n/mnt/other user pass\n")
        mounts = [row(type="davfs", server="https://dav/a", username="u", password='p"w'),
                  row(type="davfs", server="https://dav/b", username=""), row()]
        rm._write_davfs_secrets(mounts)
        text = self.read()
        self.assertTrue(text.startswith("# davfs2 secrets\n/mnt/other user pass\n"))
        self.assertIn(f'{rm.DAVFS_BEGIN}\n"https://dav/a" "u" "p\\"w"\n{rm.DAVFS_END}\n', text)
        self.assertNotIn("dav/b", text, "a guest share needs no line")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        # Written again: replaced, not added
        rm._write_davfs_secrets(mounts)
        self.assertEqual(self.read(), text)
        rm._write_davfs_secrets([])
        self.assertEqual(self.read(), "# davfs2 secrets\n/mnt/other user pass\n")

    def test_no_davfs_installed(self):
        with mock.patch.object(rm, "DAVFS_SECRETS", "/nonexistent/davfs2/secrets"):
            rm._write_davfs_secrets([row(type="davfs", server="https://x", username="u")])


@unittest.skipUnless(ESCAPE, "needs systemd-escape")
class Apply(unittest.TestCase):
    def setUp(self):
        support.clear("remote_mounts")
        base = support.scratch("rm-")
        self.units, self.creds, self.mounts = (os.path.join(base, d) for d in ("units", "creds", "mounts"))
        for d in (self.units, self.creds):
            os.mkdir(d)
        self.calls = []

        def systemctl(*args, timeout=40):
            self.calls.append(args)
            return 0
        for p in (mock.patch.object(rm, "UNIT_DIR", self.units), mock.patch.object(rm, "CREDS_DIR", self.creds),
                  mock.patch.object(rm, "MOUNT_BASE", self.mounts),
                  mock.patch.object(rm, "DAVFS_SECRETS", os.path.join(base, "nodavfs", "secrets")),
                  mock.patch.object(rm, "_systemctl", side_effect=systemctl)):
            p.start()
            self.addCleanup(p.stop)

    def add(self, **over):
        v = rm._values(form(**over))
        with support.db.get_db() as conn:
            return conn.execute(f"INSERT INTO remote_mounts ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                                list(v.values())).lastrowid

    def name(self, share, suffix):
        """The unit's name, by the real systemd-escape."""
        import subprocess
        return subprocess.run([ESCAPE, "--path", f"--suffix={suffix}", os.path.join(self.mounts, share)],
                              capture_output=True, text=True).stdout.strip()

    def test_written(self):
        i = self.add()
        self.add(name="dav", type="davfs", server="https://dav.example.com", username="", automount=True)
        self.add(name="cloud", type="rclone", rclone_type="s3", server="", username="AK", password="SK")
        rm.apply_mounts()
        files = set(os.listdir(self.units))
        self.assertEqual(files, {self.name("photos", "mount"), self.name("dav", "mount"),
                                 self.name("dav", "automount"), self.name("cloud", "service")})
        creds = os.path.join(self.creds, f".cifscredentials-{i}")
        with open(creds) as f:
            self.assertEqual(f.read(), "username=anna\npassword=s3cret\n")
        for f in os.listdir(self.creds):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.creds, f)).st_mode), 0o600, f)
        self.assertEqual(len(os.listdir(self.creds)), 2, "SMB and rclone each have a credentials file")
        for share in ("photos", "dav", "cloud"):
            self.assertTrue(os.path.isdir(os.path.join(self.mounts, share)))
        self.assertIn(("daemon-reload",), self.calls)
        # With an automount, that is what's enabled; without, the mount itself
        self.assertIn(("enable", self.name("dav", "automount")), self.calls)
        self.assertIn(("disable", self.name("dav", "mount")), self.calls)
        self.assertIn(("enable", self.name("photos", "mount")), self.calls)
        self.assertIn(("disable", self.name("photos", "automount")), self.calls)

    def test_restart_and_disabled(self):
        a = self.add()
        self.add(name="off", enabled=False)
        rm.apply_mounts(restart_ids={a})
        self.assertIn(("restart", self.name("photos", "mount")), self.calls)
        self.assertIn(("disable", "--now", self.name("off", "mount")), self.calls)
        self.assertNotIn(("restart", self.name("off", "mount")), self.calls)

    def test_unchanged_not_reloaded(self):
        self.add()
        rm.apply_mounts()
        self.calls.clear()
        rm.apply_mounts()
        self.assertNotIn(("daemon-reload",), self.calls)

    def test_stale_removed_others_kept(self):
        i = self.add()
        gone = self.add(name="gone")
        rm.apply_mounts()
        with open(os.path.join(self.units, "srv-other.mount"), "w") as f:
            f.write("[Unit]\nDescription=someone else's\n")
        with open(os.path.join(self.creds, ".bashrc"), "w") as f:
            f.write("keep")
        with open(os.path.join(self.creds, ".cifscredentials-x"), "w") as f:
            f.write("not one of ours by name")
        with support.db.get_db() as conn:
            conn.execute("DELETE FROM remote_mounts WHERE id = ?", (gone,))
        rm.apply_mounts()
        self.assertNotIn(self.name("gone", "mount"), os.listdir(self.units))
        self.assertIn(("disable", "--now", self.name("gone", "mount")), self.calls)
        self.assertFalse(os.path.exists(os.path.join(self.creds, f".cifscredentials-{gone}")))
        for kept in (f".cifscredentials-{i}", ".bashrc", ".cifscredentials-x"):
            self.assertTrue(os.path.exists(os.path.join(self.creds, kept)), kept)
        self.assertTrue(os.path.exists(os.path.join(self.units, "srv-other.mount")))
        self.assertEqual(rm._our_units(), {self.name("photos", "mount"): "photos"})


@unittest.skipUnless(ESCAPE, "needs systemd-escape")
class Routes(Apply):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.mounted = set()
        p = mock.patch.object(rm, "_mounted_shares", side_effect=lambda: sorted(self.mounted))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(rm, "_status", side_effect=lambda m, mounted: {"mounted": rm._mount_dir(m) in mounted})
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((rm.remotemount_bp, "/remotemount")))

    def test_create_list_and_password_hidden(self):
        with support.InlineTasks(rm) as tasks, mock.patch.object(rm, "_apply_job", wraps=rm._apply_job):
            self.mounted.add(os.path.join(self.mounts, "photos"))
            r = self.c.post("/remotemount/api/mounts", json=form())
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(tasks.last.rc, 0, tasks.last.text())
        self.assertIn("Mounted:", tasks.last.text())
        listed = self.c.get("/remotemount/api/mounts").get_json()
        self.assertNotIn("password", listed[0])
        self.assertTrue(listed[0]["has_password"])
        self.assertEqual(listed[0]["mountpoint"], os.path.join(self.mounts, "photos"))

    def test_not_mounted_shows_the_log(self):
        with support.InlineTasks(rm) as tasks, mock.patch.object(rm, "run_command", return_value=0) as log:
            self.c.post("/remotemount/api/mounts", json=form())
        self.assertEqual(tasks.last.rc, 1)
        self.assertIn("Not mounted", tasks.last.text())
        self.assertEqual(log.call_args.args[1][0], "journalctl")

    def test_refused(self):
        self.assertEqual(self.c.post("/remotemount/api/mounts", json=form(type="x")).status_code, 400)
        with support.InlineTasks(rm), mock.patch.object(rm, "_apply_job", return_value=0):
            self.c.post("/remotemount/api/mounts", json=form())
            r = self.c.post("/remotemount/api/mounts", json=form())
        self.assertIn("already used", r.get_json()["error"])
        for method, url in (("PUT", "/remotemount/api/mounts/999"), ("DELETE", "/remotemount/api/mounts/999"),
                            ("POST", "/remotemount/api/mounts/999/mount"),
                            ("GET", "/remotemount/api/mounts/999/logs")):
            with self.subTest(url):
                self.assertEqual(self.c.open(url, method=method, json=form()).status_code, 404)

    def test_rename_moves_and_delete(self):
        with support.InlineTasks(rm), mock.patch.object(rm, "_apply_job", side_effect=lambda t, i: rm.apply_mounts()):
            self.c.post("/remotemount/api/mounts", json=form())
            mid = self.c.get("/remotemount/api/mounts").get_json()[0]["id"]
            r = self.c.put(f"/remotemount/api/mounts/{mid}", json=form(name="pics", password=""))
        self.assertEqual(r.status_code, 200)
        self.assertIn(("stop", self.name("photos", "mount"), self.name("photos", "mount")), self.calls)
        self.assertFalse(os.path.exists(os.path.join(self.mounts, "photos")), "the old mount point goes")
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT password FROM remote_mounts").fetchone()[0], "s3cret",
                             "an empty password keeps the old one")
        self.assertEqual(self.c.post(f"/remotemount/api/mounts/{mid}/reboot").status_code, 400)
        self.assertEqual(self.c.post(f"/remotemount/api/mounts/{mid}/unmount").status_code, 200)
        self.assertEqual(self.c.delete(f"/remotemount/api/mounts/{mid}").status_code, 200)
        self.assertEqual(os.listdir(self.units), [])
        self.assertEqual(os.listdir(self.creds), [])

    def test_busy(self):
        with support.InlineTasks(rm), mock.patch.object(rm, "_apply_job", return_value=0):
            self.c.post("/remotemount/api/mounts", json=form())
        mid = self.c.get("/remotemount/api/mounts").get_json()[0]["id"]
        self.mounted.add(os.path.join(self.mounts, "photos"))
        with mock.patch.object(rm, "_systemctl", return_value=1):
            self.assertEqual(self.c.post(f"/remotemount/api/mounts/{mid}/unmount").status_code, 409)
            self.assertEqual(self.c.delete(f"/remotemount/api/mounts/{mid}").status_code, 409)
        self.assertEqual(len(self.c.get("/remotemount/api/mounts").get_json()), 1, "not deleted")


if __name__ == "__main__":
    unittest.main()
