#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Scripts (modules/scripts.py): script files are root's alone,
since they often hold passwords or tokens and other login accounts can sign
in. Files go to a scratch folder. Runs without root:

    python3 tests/test_scripts.py
"""

import os
import stat
import unittest
from unittest import mock

import support

from modules import scripts


class ScriptFiles(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.join(support.scratch("scripts"), "scripts")
        p = mock.patch.object(scripts, "SCRIPTS_DIR", self.dir)
        p.start()
        self.addCleanup(p.stop)

    def mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def test_private(self):
        scripts._write_script("backup", "sh", "#!/bin/sh\nrsync --password-file=x a b\n")
        self.assertEqual(self.mode(self.dir), 0o700)
        self.assertEqual(self.mode(os.path.join(self.dir, "backup.sh")), 0o700)

    def test_existing_folder_tightened(self):
        """Installs from before this made the folder 0755."""
        os.makedirs(self.dir, mode=0o755)
        os.chmod(self.dir, 0o755)
        scripts._write_script("x", "sh", "true\n")
        self.assertEqual(self.mode(self.dir), 0o700)

    def test_fixed_at_startup(self):
        """A script nobody edits or runs again is fixed too."""
        os.makedirs(self.dir, mode=0o755)
        os.chmod(self.dir, 0o755)
        path = os.path.join(self.dir, "old.sh")
        with open(path, "w") as f:
            f.write("true\n")
        os.chmod(path, 0o755)
        scripts.private_scripts()
        self.assertEqual(self.mode(self.dir), 0o700)
        self.assertEqual(self.mode(path), 0o700)


if __name__ == "__main__":
    unittest.main()
