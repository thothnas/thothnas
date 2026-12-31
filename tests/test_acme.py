#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for System › HTTPS certificate (modules/acme.py): the DNS
providers read from lego's dnshelp, in the format of old and new lego, and
only providers this lego has offered as common. lego is faked. Runs without
root:

    python3 tests/test_acme.py
"""

import unittest
from types import SimpleNamespace
from unittest import mock

import support

from modules import acme

# lego 4.9 (Debian 13)
OLD = """Credentials for DNS providers must be passed through environment variables.

To display the documentation for a DNS providers:

  $ lego dnshelp -c code

All DNS codes:
  cloudflare, duckdns, hetzner, rfc2136

More information: https://go-acme.github.io/lego/dns
"""

# lego 4.35 (Debian 14), built without Cloudflare
NEW = """Credentials for DNS providers must be passed through environment variables.

To display the documentation for a specific DNS provider, run:

  $ lego dnshelp -c code

Supported DNS providers:
  duckdns, hetzner, rfc2136

More information: https://go-acme.github.io/lego/dns
"""


def lego(out):
    return mock.patch.object(acme.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=out, stderr=""))


class Providers(unittest.TestCase):
    def test_both_formats(self):
        for out, want in ((OLD, ["cloudflare", "duckdns", "hetzner", "rfc2136"]),
                          (NEW, ["duckdns", "hetzner", "rfc2136"])):
            with lego(out):
                self.assertEqual(acme._providers(), want)

    def test_without_lego(self):
        with mock.patch.object(acme.subprocess, "run", side_effect=FileNotFoundError("lego")):
            self.assertEqual(acme._providers(), list(acme.COMMON_DNS))

    def test_common_only_what_lego_has(self):
        support.installed(self)
        app = support.make_app((acme.acme_bp, "/acme"))
        c = support.client(app)
        with lego(NEW), mock.patch.object(acme, "_cert_info", return_value=None), \
                mock.patch.object(acme, "web_uses_it", return_value=False):
            st = c.get("/acme/api/state").get_json()
        self.assertEqual(st["providers"], ["duckdns", "hetzner", "rfc2136"])
        self.assertNotIn("cloudflare", st["common"])
        self.assertEqual(st["common"], [p for p in acme.COMMON_DNS if p in ("duckdns", "hetzner", "rfc2136")])


if __name__ == "__main__":
    unittest.main()
