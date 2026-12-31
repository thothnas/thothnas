#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the duplicate finder (modules/dedupe.py) on scratch files
and a throwaway database. Runs without root:

    python3 tests/test_dedupe.py
"""

import atexit
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-dedupe-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from modules import dedupe, svc  # noqa: E402

dedupe.LOCK_FILE = os.path.join(TMP, "dedupe.lock")
dedupe.sync_cron = lambda: True


def _put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


class Dedupe(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(dir=TMP)
        self.a, self.b = os.path.join(self.root, "a"), os.path.join(self.root, "b")
        big = os.urandom(200 * 1024)
        _put(f"{self.a}/big", big)
        _put(f"{self.b}/big copy", big)
        _put(f"{self.b}/deep/big", big)
        # Same size and same start, different end
        _put(f"{self.b}/almost", big[:-1] + bytes([big[-1] ^ 1]))
        _put(f"{self.a}/small", b"hello")
        _put(f"{self.b}/small", b"hello")
        _put(f"{self.a}/empty", b"")
        _put(f"{self.b}/empty", b"")
        _put(f"{self.b}/.snapshots/big", big)
        os.link(f"{self.a}/big", f"{self.a}/big hardlink")
        svc.save_settings(dedupe.PREFIX, {"paths": f"{self.a}\n{self.b}", "min_size": "1",
                                          "exclude": ".snapshots", "notify": False})
        self.out = []

    def write(self, text):
        self.out.append(text)

    def groups(self):
        with db.get_db() as conn:
            return {g["id"]: sorted(r["path"] for r in conn.execute(
                "SELECT path FROM dedupe_files WHERE group_id = ?", (g["id"],)))
                for g in conn.execute("SELECT id FROM dedupe_groups")}

    def scan(self):
        self.assertEqual(dedupe.scan(self.write), 0, "".join(self.out))
        return self.groups()

    def big_group(self, groups):
        return next(gid for gid, paths in groups.items() if any(p.endswith("big copy") for p in paths))

    def keeper(self, groups, gid):
        """a/big or its hard link, whichever the scan listed"""
        return next(p for p in groups[gid] if p.startswith(f"{self.a}/big"))

    def test_scan(self):
        groups = self.scan()
        self.assertEqual(len(groups), 2, groups)
        big = groups[self.big_group(groups)]
        # One path per hard-linked file, nothing from skipped folders
        self.assertEqual(len(big), 3, big)
        self.assertFalse(any(".snapshots" in p for p in big))
        self.assertFalse(any(p.endswith("almost") or p.endswith("empty") for ps in groups.values() for p in ps))

    def test_min_size(self):
        svc.save_settings(dedupe.PREFIX, {"min_size": "1024"})
        self.assertEqual(len(self.scan()), 1)

    def test_delete(self):
        groups = self.scan()
        gid = self.big_group(groups)
        keep = self.keeper(groups, gid)
        self.assertEqual(dedupe.act("delete", [(gid, keep)], self.write), 0, "".join(self.out))
        self.assertTrue(os.path.exists(keep))
        self.assertFalse(os.path.exists(f"{self.b}/big copy") or os.path.exists(f"{self.b}/deep/big"))
        self.assertNotIn(gid, self.groups())

    def test_hardlink(self):
        groups = self.scan()
        gid = self.big_group(groups)
        keep = groups[gid][0]
        self.assertEqual(dedupe.act("hardlink", [(gid, keep)], self.write), 0, "".join(self.out))
        inodes = {os.stat(p).st_ino for p in groups[gid]}
        self.assertEqual(len(inodes), 1)
        self.assertFalse(any(n.startswith(".tn-dedupe-") for n in os.listdir(self.b)))
        self.assertEqual(len(self.scan()), 1)

    def test_hardlink_needs_same_owner_and_mode(self):
        """One inode under two names lets its owner change the other's file,
        so copies with other owners, groups or modes keep their own."""
        groups = self.scan()
        gid = self.big_group(groups)
        keep = groups[gid][0]
        other = next(p for p in groups[gid] if os.stat(p).st_ino != os.stat(keep).st_ino)
        os.chmod(other, 0o600)
        self.assertEqual(dedupe.act("hardlink", [(gid, keep)], self.write), 1)
        self.assertNotEqual(os.stat(other).st_ino, os.stat(keep).st_ino)
        self.assertIn("another owner, group or permissions", "".join(self.out))
        # Reflinks stay separate files, so they aren't held to it (the
        # filesystem here may not share data, which is another message)
        self.assertNotIn("owner", dedupe._free("reflink", keep, other))

    def test_changed_file_is_left_alone(self):
        groups = self.scan()
        gid = self.big_group(groups)
        changed = f"{self.b}/big copy"
        with open(changed, "r+b") as f:
            f.seek(150 * 1024)
            f.write(b"x")
        self.assertEqual(dedupe.act("delete", [(gid, self.keeper(groups, gid))], self.write), 1)
        self.assertTrue(os.path.exists(changed))
        self.assertFalse(os.path.exists(f"{self.b}/deep/big"))
        self.assertIn(gid, self.groups())

    def test_keep_must_be_in_the_set(self):
        groups = self.scan()
        gid = self.big_group(groups)
        dedupe.act("delete", [(gid, "/etc/passwd")], self.write)
        self.assertEqual(sorted(self.groups()[gid]), groups[gid])

    def test_reflink_reports_unsupported(self):
        groups = self.scan()
        gid = self.big_group(groups)
        rc = dedupe.act("reflink", [(gid, self.keeper(groups, gid))], self.write)
        out = "".join(self.out)
        if rc:      # tmpfs, ext4...: every copy is left as it was
            self.assertIn("not changed", out)
            self.assertTrue(os.path.exists(f"{self.b}/big copy"))
        else:       # btrfs or XFS: the copies now share their data and count once
            self.assertEqual(len(self.scan()), 1)

    def test_protected(self):
        for p in ("/", "/etc", "/usr/share", "/var/lib"):
            self.assertTrue(dedupe._protected(p), p)
        for p in ("/srv/data", "/home/someone", "/mnt/disk", "/tmp/x"):
            self.assertFalse(dedupe._protected(p), p)

    def test_busy(self):
        lock = dedupe._lock()
        self.assertTrue(dedupe._busy())
        self.assertEqual(dedupe.scan(self.write), 1)
        lock.close()
        self.assertFalse(dedupe._busy())


if __name__ == "__main__":
    unittest.main()
