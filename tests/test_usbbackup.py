#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for USB Backup (modules/usbbackup.py): the rsync command for
each direction and kind of drive (owners only where both sides keep them,
the drive's own system folders left alone), the safety checks before a copy
(an empty source never empties the copy), the udev rule and service, and
what the job form takes. Folders are scratch ones; rsync, mount, udevadm
and systemctl are faked. Runs without root:

    python3 tests/test_usbbackup.py
"""

import os
import unittest
from unittest import mock

import support

from modules import usbbackup as ub


def job(**over):
    j = {"id": 3, "name": "photos", "uuid": "1234-ABCD", "direction": "to", "folder": "/srv/photos",
         "subfolder": "Backups/NAS", "delete_missing": 0, "eject": 1, "email": "always", "enabled": 1}
    j.update(over)
    return j


class Commands(unittest.TestCase):
    def test_to_a_linux_drive(self):
        cmd = ub.command(job(delete_missing=1), "ext4", "/run/usb/x")
        self.assertIn("--archive", cmd)
        self.assertIn("--hard-links", cmd)
        self.assertIn("--delete", cmd)
        self.assertEqual(cmd[-3:], ["--", "/srv/photos/", "/run/usb/x/Backups/NAS/"])

    def test_from_a_windows_drive(self):
        cmd = ub.command(job(direction="from", subfolder=""), "exfat", "/run/usb/x")
        self.assertIn("--modify-window=2", cmd, "FAT keeps times to 2 seconds")
        self.assertNotIn("--archive", cmd, "no owners or permissions on exFAT")
        self.assertNotIn("--delete", cmd)
        self.assertEqual(cmd[-2:], ["/run/usb/x/", "/srv/photos/"])
        for skip in ("--exclude=/System Volume Information/", "--exclude=/$RECYCLE.BIN/", "--exclude=/.Trash-*/"):
            self.assertIn(skip, cmd)


class Copying(unittest.TestCase):
    def setUp(self):
        self.mnt = support.scratch("usb-mnt-")
        self.folder = support.scratch("usb-src-")
        self.out = []

    def test_empty_source_with_delete(self):
        r = ub._copy(job(folder=self.folder, delete_missing=1), "ext4", self.mnt, self.out.append)
        self.assertEqual(r, 1)
        self.assertIn("would empty the copy", "".join(self.out))

    def test_missing_folders(self):
        self.assertEqual(ub._copy(job(folder="/no/such"), "ext4", self.mnt, self.out.append), 1)
        self.assertEqual(ub._copy(job(direction="from", folder=self.folder, subfolder="none"), "ext4", self.mnt,
                                  self.out.append), 1)
        self.assertIn("has no folder none", "".join(self.out))

    def test_copies(self):
        open(os.path.join(self.folder, "a.jpg"), "w").close()
        with mock.patch.object(ub, "run_command", return_value=0) as run:
            self.assertEqual(ub._copy(job(folder=self.folder), "ext4", self.mnt, self.out.append), 0)
        self.assertTrue(os.path.isdir(os.path.join(self.mnt, "Backups", "NAS")), "made on the drive")
        self.assertEqual(run.call_args.args[1][-1], os.path.join(self.mnt, "Backups/NAS") + "/")


class Rules(unittest.TestCase):
    def setUp(self):
        support.clear("usbbackup_jobs")
        d = support.scratch("usb-rules-")
        self.rules, self.unit = os.path.join(d, "rules"), os.path.join(d, "unit")
        for p in (mock.patch.object(ub, "RULES", self.rules), mock.patch.object(ub, "UNIT", self.unit),
                  mock.patch.object(ub, "is_installed", return_value=True),
                  mock.patch.object(ub.subprocess, "run", support.FakeRun({"systemctl": (0, "", ""),
                                                                          "udevadm": (0, "", "")}))):
            p.start()
            self.addCleanup(p.stop)

    def test_one_rule_per_enabled_job(self):
        with support.db.get_db() as conn:
            on = conn.execute("INSERT INTO usbbackup_jobs (name, uuid, direction, folder, enabled) "
                              "VALUES ('a', '1234-ABCD', 'to', '/srv/a', 1)").lastrowid
            conn.execute("INSERT INTO usbbackup_jobs (name, uuid, direction, folder, enabled) "
                         "VALUES ('b', '9999-0000', 'to', '/srv/b', 0)")
        self.assertEqual(ub.apply(lambda s: None), 0)
        with open(self.rules) as f:
            rules = [l for l in f if l.startswith("ACTION")]
        self.assertEqual(rules, [f'ACTION=="add", SUBSYSTEM=="block", ENV{{ID_FS_UUID}}=="1234-ABCD", '
                                 f'RUN+="/usr/bin/systemctl --no-block start thothnas-usbbackup@{on}.service"\n'])
        with open(self.unit) as f:
            self.assertIn("jobrunner.py usb-backup %i", f.read())


class Form(unittest.TestCase):
    def setUp(self):
        support.clear("usbbackup_jobs")
        self.folder = support.scratch("usb-form-")

    def values(self, **d):
        return ub._values({"name": "photos", "uuid": "1234-ABCD", "direction": "to", "folder": self.folder + "/",
                           "subfolder": "/Backups/NAS/", **d})

    def test_good(self):
        v = self.values()
        self.assertEqual((v["folder"], v["subfolder"], v["eject"], v["delete_missing"]),
                         (self.folder, "Backups/NAS", 1, 0))

    def test_refused(self):
        cases = {
            "name": ({"name": "-x"}, "name:"),
            "uuid": ({"uuid": 'x" RUN+="/bin/sh'}, "choose the drive"),
            "short uuid": ({"uuid": "abc"}, "choose the drive"),
            "direction": ({"direction": "both"}, "unknown direction"),
            "root": ({"folder": "/"}, "existing folder"),
            "missing": ({"folder": "/no/such"}, "existing folder"),
            "on the drive": ({"folder": ub.MOUNT_BASE}, "existing folder"),
            "climbing": ({"subfolder": "a/../../etc"}, "path inside it"),
            "subfolder line": ({"subfolder": "a\nb"}, "path inside it"),
            "comment": ({"comment": "a\nb"}, "one line"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**d)
            self.assertIn(why, str(e.exception))


if __name__ == "__main__":
    unittest.main()
