#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for bin/tn-undo-pending: a network, firewall or server settings
change that wasn't kept is still undone after the NAS restarted. systemctl
and systemd-run are faked. Runs without root:

    python3 tests/test_undo_pending.py
"""

import importlib.machinery
import importlib.util
import json
import os
import time
import unittest
from unittest import mock

import support

from modules import firewall, network, settings


def load():
    loader = importlib.machinery.SourceFileLoader("tn_undo_pending", os.path.join(support.REPO, "bin", "tn-undo-pending"))
    tool = importlib.util.module_from_spec(importlib.util.spec_from_loader("tn_undo_pending", loader))
    with mock.patch("sys.dont_write_bytecode", True):
        loader.exec_module(tool)
    return tool


class UndoPending(unittest.TestCase):
    def setUp(self):
        self.tool, self.calls, self.active = load(), [], set()
        self.path = os.path.join(support.scratch("undo-"), "pending.json")

    def run_it(self, pending):
        with open(self.path, "w") as f:
            f.write(pending if isinstance(pending, str) else json.dumps(pending))
        self.calls.clear()

        def run(*cmd):
            self.calls.append(cmd)
            return mock.Mock(returncode=int(cmd[1] == "is-active" and cmd[-1] not in self.active), stdout="", stderr="")
        with mock.patch.multiple(self.tool, run=run, CHANGES=((self.path, "unit", "tn-x"), (self.path + "-none", "u2", "tn-y"))), \
                mock.patch("builtins.print"):
            self.tool.main()
        started = [c for c in self.calls if c[0] == "systemd-run"]
        for c in started:
            self.assertIn("--unit=unit", c)
            self.assertTrue(c[-1].endswith("/bin/tn-x"))
        return [int(a.split("=")[1]) for c in started for a in c if a.startswith("--on-active=")]

    def test_the_apps_own_names(self):
        """The script uses none of the app's code, so its table has to follow it."""
        self.assertEqual(self.tool.CHANGES, (
            (network.PENDING, network.ROLLBACK_UNIT, "tn-network-rollback"),
            (firewall.PENDING, firewall.ROLLBACK_UNIT, "tn-firewall-rollback"),
            ("/etc/thothnas.conf.pending", settings.ROLLBACK_UNIT, "tn-config-rollback")))
        for _path, _unit, script in self.tool.CHANGES:
            self.assertTrue(os.access(os.path.join(support.REPO, "bin", script), os.X_OK))
        with open(os.path.join(support.REPO, "thothnas.service")) as f:
            self.assertIn("ExecStartPre=-/usr/bin/python3 /opt/thothnas/bin/tn-undo-pending\n", f.read())

    def test_when(self):
        now = time.time()
        self.assertEqual(self.run_it({"deadline": now - 500, "seconds": 120}), [15], "its time ran out")
        [left] = self.run_it({"deadline": now + 80, "seconds": 120})
        self.assertTrue(75 <= left <= 80, left)
        self.assertEqual(self.run_it({"deadline": now + 9e6, "seconds": 120}), [120], "the clock is behind")
        self.assertEqual(self.run_it({"deadline": now + 9e6}), [300])
        self.assertEqual(self.run_it("{"), [15], "a file cut short")

    def test_timer_still_there(self):
        """ThothNAS restarted, not the NAS."""
        for kind in ("timer", "service"):
            self.active = {f"unit.{kind}"}
            self.assertEqual(self.run_it({"deadline": time.time() + 80, "seconds": 120}), [])


if __name__ == "__main__":
    unittest.main()
