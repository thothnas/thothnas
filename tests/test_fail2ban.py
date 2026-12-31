#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for fail2ban (modules/fail2ban.py): the jail file, and jails
for apps in Docker containers banning before Docker's port forwarding.
Runs without root:

    python3 tests/test_fail2ban.py
"""

import os
import unittest
from unittest import mock

import support

from modules import fail2ban, svc


class Jails(unittest.TestCase):
    def setUp(self):
        support.clear("settings", "fail2ban_jails")
        support.installed(self)
        self.c = support.client(support.make_app((fail2ban.fail2ban_bp, "/fail2ban")))
        self.tasks = support.InlineTasks(fail2ban)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)
        p = mock.patch.object(fail2ban, "apply", return_value=0)
        p.start()
        self.addCleanup(p.stop)
        # A filter to pick
        self.filters = support.scratch("filter.d-")
        open(os.path.join(self.filters, "nginx-http-auth.conf"), "w").close()
        p = mock.patch.object(fail2ban, "FILTER_DIR", self.filters)
        p.start()
        self.addCleanup(p.stop)

    def conf(self):
        with mock.patch.object(fail2ban, "_builtin_target", return_value=("22", "")):
            return fail2ban._jail_conf(svc.settings(fail2ban.PREFIX, fail2ban.DEFAULTS), fail2ban._jails())

    def jail(self, name):
        text = self.conf()
        return text[text.index(f"[{name}]"):].split("\n\n")[0]

    def add(self, **d):
        body = {"name": "web", "filter": "nginx-http-auth", "port": "8080", "logpath": "", "enabled": True, **d}
        return self.c.post("/fail2ban/api/jails", json=body)

    def test_plain_jail_keeps_the_default_action(self):
        self.assertEqual(self.add().status_code, 200)
        self.assertNotIn("banaction", self.jail("web"))
        self.assertNotIn("chain", self.jail("web"))

    def test_docker_jail_bans_in_prerouting(self):
        self.assertEqual(self.add(docker=True).status_code, 200)
        jail = self.jail("web")
        self.assertIn("banaction = nftables[chain_hook=prerouting, chain_priority=-150, blocktype=drop]", jail)
        self.assertIn("chain = f2b-prerouting", jail)
        self.assertIn("port = 8080", jail)
        # Turned off again
        jid = fail2ban._jails()[-1]["id"]
        body = {"name": "web", "filter": "nginx-http-auth", "port": "8080", "enabled": True, "docker": False}
        self.assertEqual(self.c.put(f"/fail2ban/api/jails/{jid}", json=body).status_code, 200)
        self.assertNotIn("banaction", self.jail("web"))

    def test_builtin_jails_ignore_it(self):
        sshd = next(j for j in fail2ban._jails() if j["name"] == "sshd")
        self.assertEqual(self.c.put(f"/fail2ban/api/jails/{sshd['id']}", json={"enabled": True, "docker": True})
                         .status_code, 200)
        self.assertEqual(next(j for j in fail2ban._jails() if j["name"] == "sshd")["docker"], 0)
        self.assertNotIn("banaction", self.jail("sshd"))


if __name__ == "__main__":
    unittest.main()
