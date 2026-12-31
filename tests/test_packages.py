#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Updates › Clean up (modules/packages.py): which packages
count as needed by nothing, which are suggested and which are never offered,
on a made-up package list. Runs without root:

    python3 tests/test_packages.py
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from modules import packages  # noqa: E402


def pkg(name, section="utils", needs="", provides="", priority="optional", essential=False, state="ii"):
    return {"name": name, "state": state, "size": 1024, "section": section, "priority": priority,
            "essential": essential, "needs": packages._names(needs), "provides": packages._names(provides),
            "summary": name}


class Packages(unittest.TestCase):
    def test_names(self):
        self.assertEqual(packages._names("libc6 (>= 2.34), python3:any, exim4 | mail-transport-agent"),
                         {"libc6", "python3", "exim4", "mail-transport-agent"})
        self.assertEqual(packages._names(""), set())

    def test_leaves(self):
        pkgs = {p["name"]: p for p in [
            pkg("app", needs="libfoo, editor"),
            pkg("libfoo"),
            pkg("vim", provides="editor"),            # needed through what it provides
            pkg("doxygen", section="devel"),
            pkg("gnome-shell", section="gnome"),
            pkg("old-tool"),                          # no source offers it
            pkg("htop"),                              # a leaf, nothing to suggest
            pkg("openssh-server", section="net"),     # never offered
            pkg("bash", priority="required", essential=True),
            pkg("gone", state="rc"),
        ]}
        manual = " ".join(pkgs) + "\n"
        runs = {("apt-mark", "showmanual"): (0, manual, ""),
                ("apt", "list", "--installed"): (0, "old-tool/now 1.0 amd64 [installed,local]\n", "")}
        packages._run = lambda *cmd, **kw: runs[cmd]
        packages.feature_packages = lambda: {}
        rows = {r["name"]: r["reason"] for r in packages.leaves(pkgs)}
        self.assertEqual(set(rows), {"app", "doxygen", "gnome-shell", "old-tool", "htop"})
        # A feature found installed outside ThothNAS has no metapackage holding its packages
        packages.feature_packages = lambda: {"htop": "Htop", "doxygen": "Docs"}
        self.assertEqual({r["name"] for r in packages.leaves(pkgs)}, {"app", "gnome-shell", "old-tool"})
        self.assertIn("building", rows["doxygen"])
        self.assertIn("Desktop", rows["gnome-shell"])
        self.assertIn("package source", rows["old-tool"])
        self.assertEqual(rows["htop"], "")

    def test_kept(self):
        for name in ("thothnas", "thothnas-feature-samba", "linux-image-amd64", "proxmox-kernel-6.8",
                     "network-manager", "openssh-server", "zfsutils-linux", "systemd-timesyncd", "python3.13",
                     "qemu-guest-agent"):
            self.assertTrue(packages._protected(pkg(name)), name)
        for name in ("htop", "python3-pip", "gnome-shell"):
            self.assertFalse(packages._protected(pkg(name)), name)


if __name__ == "__main__":
    unittest.main()
