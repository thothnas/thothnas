#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Clean up (modules/cleanup.py) on scratch files and a
throwaway database. A scratch folder stands in for a filesystem. Runs
without root:

    python3 tests/test_cleanup.py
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

TMP = tempfile.mkdtemp(prefix="tn-cleanup-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from modules import cleanup  # noqa: E402

cleanup.LOCK_FILE = os.path.join(TMP, "cleanup.lock")
cleanup.LARGE_MIN = 1024


def _put(path, size=0):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(os.urandom(size))


class Task:
    cancelled = False

    def __init__(self):
        self.out = []

    def write(self, text):
        self.out.append(text)


class Cleanup(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(dir=TMP)
        r = self.root
        _put(f"{r}/share/.recycle/alice/old.mkv", 300 * 1024)
        _put(f"{r}/share/.Trash-1000/files/x", 10 * 1024)
        _put(f"{r}/share/photos/.DS_Store", 8192)
        _put(f"{r}/share/photos/Thumbs.db", 8192)
        _put(f"{r}/share/photos/._a.jpg", 4096)       # a resource fork, not junk
        _put(f"{r}/share/photos/a.jpg", 50 * 1024)
        _put(f"{r}/share/.snapshots/1/big", 500 * 1024)
        self.fs = {"mountpoint": r, "source": "/dev/null", "fstype": "xfs", "size": 1, "used": 1, "avail": 1,
                   "dev": os.stat(r).st_dev}
        # Only the scratch folder's own rules: the host's logs and caches stay out of it
        self.checks = cleanup.SYSTEM_CHECKS
        cleanup.SYSTEM_CHECKS = []
        cleanup._find_open = lambda dev, stop: None

    def tearDown(self):
        cleanup.SYSTEM_CHECKS = self.checks
        shutil.rmtree(self.root)

    def test_scan_and_clean(self):
        task = Task()
        self.assertEqual(cleanup.scan(self.fs, task), 0, task.out)
        data = cleanup._load(self.root)
        items = {i["id"]: i for i in data["items"]}
        self.assertEqual(set(items), {"trash", "junk"})
        self.assertEqual(items["trash"]["count"], 2)
        self.assertEqual(sorted(os.path.basename(p) for p in items["junk"]["paths"]), [".DS_Store", "Thumbs.db"])
        largest = [f["path"] for f in data["largest"]]
        self.assertEqual(largest, [f"{self.root}/share/photos/a.jpg", f"{self.root}/share/photos/._a.jpg"])

        task = Task()
        self.assertEqual(cleanup.clean(self.fs, ["trash", "junk"], task), 0, task.out)
        self.assertEqual(os.listdir(f"{self.root}/share/.recycle"), [])
        self.assertEqual(sorted(os.listdir(f"{self.root}/share/photos")), ["._a.jpg", "a.jpg"])
        self.assertTrue(os.path.exists(f"{self.root}/share/.snapshots/1/big"))
        self.assertEqual(cleanup._load(self.root)["items"], [])

    def test_clean_checks_again(self):
        """A path stored by the scan that no longer matches the rule is left alone."""
        task = Task()
        cleanup.scan(self.fs, task)
        data = cleanup._load(self.root)
        junk = next(i for i in data["items"] if i["id"] == "junk")
        junk["paths"].append(f"{self.root}/share/photos/a.jpg")
        trash = next(i for i in data["items"] if i["id"] == "trash")
        trash["paths"].append(f"{self.root}/share/photos")
        cleanup._save(self.root, data)
        cleanup.clean(self.fs, ["junk", "trash"], Task())
        self.assertTrue(os.path.exists(f"{self.root}/share/photos/a.jpg"))

    def test_rotated_logs(self):
        d = os.path.join(self.root, "log")
        for name in ("syslog", "syslog.1", "syslog.2.gz", "kern.log", "kern.log.old", "log.192.168.1.5",
                     "dpkg.log", "auth.log-20261020.gz"):
            _put(f"{d}/{name}")
        rotated = sorted(n for n in os.listdir(d) if cleanup._rotated(os.path.join(d, n), None))
        self.assertEqual(rotated, ["auth.log-20261020.gz", "kern.log.old", "syslog.1", "syslog.2.gz"])

    def test_docker_sizes(self):
        self.assertEqual(cleanup._docker_bytes("1.5GB (40%)"), 1_500_000_000)
        self.assertEqual(cleanup._docker_bytes("512kB"), 512_000)
        self.assertEqual(cleanup._docker_bytes("0B"), 0)
        self.assertEqual(cleanup._docker_bytes(""), 0)


if __name__ == "__main__":
    unittest.main()
