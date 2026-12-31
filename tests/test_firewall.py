#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the firewall's rules (modules/firewall.py) against a
throwaway database. Runs without root; with nft installed and user
namespaces allowed, the rules are also checked and loaded by nftables in a
network namespace of their own:

    python3 tests/test_firewall.py
"""

import atexit
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-firewall-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from modules import firewall, svc  # noqa: E402

# Every service installed, sshd on 22, one network of our own with a global IPv6 prefix
firewall.is_installed = lambda feature: True
firewall._ssh_ports = lambda: ["22"]
firewall._own_networks = lambda: [ipaddress.ip_network("192.168.7.0/24"), ipaddress.ip_network("2001:db8:1::/64")]
NFT = shutil.which("nft") or ("/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else "")


def settings(**v):
    svc.save_settings(firewall.PREFIX, {**firewall.DEFAULTS, "enabled": "1", **v})
    return svc.settings(firewall.PREFIX, firewall.DEFAULTS)


def nft(*args, text):
    """nft in a user and network namespace of its own; None when that can't run here."""
    if not NFT or not shutil.which("unshare"):
        return None
    r = subprocess.run(["unshare", "-rn", NFT, *args], input=text, capture_output=True, text=True)
    if "Operation not permitted" in r.stderr and "unshare" in r.stderr:
        return None
    return r


class Rules(unittest.TestCase):
    def setUp(self):
        with db.get_db() as conn:
            conn.execute("DELETE FROM firewall_rules")
            conn.execute("DELETE FROM wg_tunnels")
            conn.execute("INSERT INTO wg_tunnels (name, interface, listen_port, address) VALUES ('t', 'wg0', 51820, '10.8.0.1/24')")

    def test_defaults(self):
        s = settings()
        a = firewall._access(s, firewall.services())
        self.assertEqual(a["web"]["from"], "lan")
        self.assertEqual(a["samba"]["from"], "lan")
        self.assertEqual(a["wireguard"]["from"], "anyone")
        text = firewall.ruleset(s)
        self.assertIn("policy drop;", text)
        self.assertIn('ip saddr @lan4 tcp dport { 5000 } accept comment "web"', text)
        self.assertIn('udp dport { 51820 } accept comment "wireguard"', text)
        # Our own global IPv6 network counts as local, private ranges too
        self.assertIn("2001:db8:1::/64", text)
        self.assertIn("192.168.0.0/16", text)

    def test_web_never_nobody(self):
        s = settings(access=json.dumps({"web": {"from": "nobody"}}))
        self.assertEqual(firewall._access(s, firewall.services())["web"]["from"], "lan")

    def test_nobody_and_custom(self):
        s = settings(access=json.dumps({"nfs": {"from": "nobody"},
                                        "ssh": {"from": "custom", "sources": "203.0.113.5, 2001:db8:9::/48"}}))
        text = firewall.ruleset(s)
        self.assertNotIn('comment "nfs"', text)
        self.assertIn('ip saddr { 203.0.113.5/32 } tcp dport { 22 } accept comment "ssh"', text)
        self.assertIn('ip6 saddr { 2001:db8:9::/48 } tcp dport { 22 } accept comment "ssh"', text)

    def test_ping_stays_in_its_family(self):
        text = firewall.ruleset(settings(ping="lan"))
        self.assertIn('ip saddr @lan4 icmp type echo-request', text)
        self.assertIn('ip6 saddr @lan6 icmpv6 type echo-request', text)
        self.assertNotIn('ip saddr @lan4 icmpv6', text)
        self.assertNotIn("echo-request", firewall.ruleset(settings(ping="nobody")))

    def test_own_rules(self):
        v = firewall._rule_values({"name": "Plex", "proto": "both", "ports": "32400, 9000-9010", "source": "anyone"})
        with db.get_db() as conn:
            conn.execute(f"INSERT INTO firewall_rules ({', '.join(v)}) VALUES ({', '.join('?' for _ in v)})", list(v.values()))
        text = firewall.ruleset(settings())
        self.assertIn("tcp dport { 32400, 9000-9010 } accept", text)
        self.assertIn("udp dport { 32400, 9000-9010 } accept", text)

    def test_rule_checks(self):
        ok = {"name": "x", "proto": "tcp", "ports": "80", "source": "lan"}
        for bad in ({"ports": "0"}, {"ports": "70000"}, {"ports": "90-80"}, {"ports": "80;drop"},
                    {"name": 'a"b'}, {"name": ""}, {"proto": "icmp"}, {"source": "nobody"},
                    {"source": "custom", "sources": ""}, {"source": "custom", "sources": "not-an-ip"}):
            with self.assertRaises(ValueError, msg=bad):
                firewall._rule_values({**ok, **bad})

    def test_blocked_before_established(self):
        lines = firewall.ruleset(settings(block="198.51.100.0/24")).splitlines()
        block = next(i for i, l in enumerate(lines) if "@block4 drop" in l)
        est = next(i for i, l in enumerate(lines) if "established,related" in l)
        self.assertLess(block, est)

    def test_allowed(self):
        svcs = firewall.services()
        s = settings()
        self.assertTrue(firewall._allowed("192.168.1.10", s, svcs))
        self.assertTrue(firewall._allowed("2001:db8:1::5", s, svcs))
        self.assertTrue(firewall._allowed("127.0.0.1", s, svcs))
        self.assertFalse(firewall._allowed("8.8.8.8", s, svcs))
        s = settings(access=json.dumps({"web": {"from": "custom", "sources": "10.1.2.3"}}))
        self.assertTrue(firewall._allowed("10.1.2.3", s, svcs))
        self.assertFalse(firewall._allowed("10.1.2.4", s, svcs))

    def test_restore_db(self):
        settings(ping="anyone")
        v = firewall._rule_values({"name": "keep", "ports": "8080", "source": "lan"})
        with db.get_db() as conn:
            conn.execute(f"INSERT INTO firewall_rules ({', '.join(v)}) VALUES ({', '.join('?' for _ in v)})", list(v.values()))
        before = firewall._db_state()
        settings(ping="nobody")
        with db.get_db() as conn:
            conn.execute("DELETE FROM firewall_rules")
        firewall._restore_db(before)
        self.assertEqual(firewall._db_state(), before)

    def test_nftables_takes_it(self):
        s = settings(block="198.51.100.7 2001:db8:dead::/48", log="1", ping="anyone",
                     access=json.dumps({"ssh": {"from": "custom", "sources": "192.168.1.0/24 fd00::/8"}}))
        text = firewall.ruleset(s)
        r = nft("-c", "-f", "-", text=text)
        if r is None:
            self.skipTest("nft or user namespaces aren't available here")
        self.assertEqual(r.returncode, 0, r.stderr)
        # Loading it twice replaces the table instead of failing or adding a second copy
        r = nft("-f", "-", text=text + text)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
