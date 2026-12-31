#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for tn-firstaid's network fix (bin/tn-firstaid network): the
fixed address, gateway and DNS checks, a replaced card taking the missing
one's place (in its bridge too), a card ThothNAS doesn't set up yet, one
gateway only, and, when ThothNAS doesn't manage the network, the address set
with ip until restart or the network taken over. The machine's interfaces,
netplan's apply and the commands are faked. Runs without root:

    python3 tests/test_firstaid.py
"""

import importlib.machinery
import importlib.util
import io
import json
import os
import types
import unittest
from unittest import mock

import support

from modules import network, svc

_loader = importlib.machinery.SourceFileLoader("tn_firstaid", os.path.join(support.REPO, "bin", "tn-firstaid"))
_spec = importlib.util.spec_from_loader("tn_firstaid", _loader)
fa = importlib.util.module_from_spec(_spec)
_loader.exec_module(fa)


def nic(name, kind="Ethernet", up=True, addrs=(), master=""):
    return {"name": name, "kind": kind, "physical": kind == "Ethernet", "up": up, "master": master,
            "addresses": [{"address": a.split("/")[0], "prefix": int(a.split("/")[1]), "family": "inet",
                           "dynamic": False} for a in addrs]}


def row(name, kind="ethernet", members="", vlan_link="", vlan_id=None, ipv4="none", addresses4="", gateway4=""):
    return {"name": name, "kind": kind, "members": members, "vlan_id": vlan_id, "vlan_link": vlan_link,
            "bond_mode": "active-backup", "stp": 0, "ipv4": ipv4, "addresses4": addresses4,
            "gateway4": gateway4, "ipv6": "auto", "addresses6": "", "gateway6": "", "mtu": None, "wol": 0}


def args(**kw):
    a = dict(iface=None, dhcp=None, static=None, gateway=None, dns=None, temporary=None, take_over=None)
    a.update(kw)
    return types.SimpleNamespace(**a)


class Base(unittest.TestCase):
    nics = [nic("enp1s0", addrs=["192.168.1.5/24"])]

    def setUp(self):
        support.clear("network_ifaces", "settings")
        fa.ARGS = types.SimpleNamespace(yes=True)
        self.applied = []
        self.confirmed = []
        self.said = []
        for p in (mock.patch.object(fa, "say", side_effect=lambda text="": self.said.append(text)),
                  mock.patch("builtins.print"),
                  mock.patch.object(fa.sys, "stdin", io.StringIO()),
                  mock.patch("time.sleep"),
                  mock.patch.object(network, "interfaces", side_effect=lambda: self.nics),
                  mock.patch.object(network, "gateways", return_value=[]),
                  mock.patch.object(network, "dns_in_use", return_value={"servers": [], "search": []}),
                  mock.patch.object(network, "pending", return_value=None),
                  mock.patch.object(network, "manager", return_value="NetworkManager"),
                  mock.patch.object(network, "apply_interfaces", side_effect=self.apply),
                  mock.patch.object(network, "confirm", side_effect=lambda: self.confirmed.append(1)),
                  mock.patch.object(network, "apply_dns"),
                  mock.patch.object(svc, "addresses", return_value=["192.168.1.10"]),
                  mock.patch.object(fa, "_urls", return_value=[]),
                  mock.patch.object(fa, "_config")):
            p.start()
            self.addCleanup(p.stop)

    def apply(self, task, takeover, by):
        self.applied.append({"takeover": takeover, "by": by, "rows": {r["name"]: r for r in network._rows()}})
        return 0

    def managed(self, rows):
        svc.save_settings(network.PREFIX, {"managed": True, "applied": json.dumps(rows)})


class Static(Base):
    def static(self, **kw):
        return fa._static(args(**kw), "enp1s0", [])

    def test_good(self):
        self.assertEqual(self.static(static="192.168.1.10/24", gateway="192.168.1.1", dns="1.1.1.1, 9.9.9.9"),
                         ("192.168.1.10/24", "192.168.1.1", ["1.1.1.1", "9.9.9.9"]))
        self.assertEqual(self.static(static="192.168.1.10/255.255.255.0"), ("192.168.1.10/24", "", None),
                         "a netmask; no gateway or DNS asked for without a terminal")
        self.assertEqual(self.static(static="10.1.2.3/8", gateway="-", dns="-"), ("10.1.2.3/8", "", []))

    def test_refused(self):
        for kw in (dict(static="192.168.1.10"), dict(static="fd00::5/64"), dict(static="192.168.1.0/24"),
                   dict(static="192.168.1.255/24"), dict(static="x/24"), dict(static="192.168.1.300/24"),
                   dict(static="192.168.1.10/24", gateway="10.0.0.1"),
                   dict(static="192.168.1.10/24", gateway="192.168.1.10"),
                   dict(static="192.168.1.10/24", gateway="router"),
                   dict(static="192.168.1.10/24", dns="1.1.1.1 $(reboot)")):
            with self.subTest(**kw):
                self.assertIsNone(self.static(**kw))


class Rows(unittest.TestCase):
    rows = [row("eth0"), row("eth1"), row("bond0", "bond", "eth0 eth1"), row("br0", "bridge", "bond0"),
            row("v5", "vlan", vlan_link="eth1", vlan_id=5)]

    def copy(self):
        return [dict(r) for r in self.rows]

    def test_carrier(self):
        self.assertEqual(fa._top(self.rows), ["br0", "v5"])
        self.assertEqual(fa._carrier(self.rows, "eth0"), "br0", "the address goes where the card's traffic ends up")
        self.assertEqual(fa._carrier(self.rows, "v5"), "v5")

    def test_replace(self):
        rows = self.copy()
        fa._replace_card(rows, "eth1", "enp2s0")
        by = {r["name"]: r for r in rows}
        self.assertNotIn("eth1", by)
        self.assertEqual(by["bond0"]["members"], "eth0 enp2s0")
        self.assertEqual(by["v5"]["vlan_link"], "enp2s0")

    def test_drop(self):
        rows, gone = fa._drop(self.copy(), ["eth1"])
        self.assertEqual(gone, ["eth1", "v5"], "a VLAN on a gone card goes with it")
        self.assertEqual({r["name"]: r["members"] for r in rows}["bond0"], "eth0")
        rows, gone = fa._drop(self.copy(), ["eth0", "eth1"])
        self.assertEqual(gone, ["bond0", "eth0", "eth1", "v5"], "and a bond left without cards")
        self.assertEqual(rows, [row("br0", "bridge")])


class Managed(Base):
    def test_replaced_card(self):
        """eth0 left the machine; enp2s0 takes its place in the bridge, which gets the address."""
        self.nics = [nic("enp2s0"), nic("br0", "Bridge")]
        self.managed([row("eth0"), row("br0", "bridge", "eth0", ipv4="dhcp")])
        rc = fa.net_fix(args(iface="enp2s0", static="192.168.1.10/24", gateway="192.168.1.1", dns="1.1.1.1"))
        self.assertEqual(rc, 0)
        [a] = self.applied
        self.assertFalse(a["takeover"])
        self.assertEqual(a["by"], "tn-firstaid")
        self.assertEqual(sorted(a["rows"]), ["br0", "enp2s0"])
        br = a["rows"]["br0"]
        self.assertEqual((br["members"], br["ipv4"], br["addresses4"], br["gateway4"]),
                         ("enp2s0", "static", "192.168.1.10/24", "192.168.1.1"))
        self.assertEqual(svc.settings(network.PREFIX, network.DEFAULTS)["dns"], "1.1.1.1")
        self.assertEqual(self.confirmed, [1])
        self.assertTrue(any("isn't in this machine any more" in t for t in self.said), self.said)
        self.assertIn("enp2s0 is part of br0, so the address goes on br0.", self.said)

    def test_card_not_set_up(self):
        """A card ThothNAS doesn't know yet is added; the gateway moves to it."""
        self.nics = [nic("enp1s0"), nic("enp2s0", addrs=[])]
        self.managed([row("enp1s0", ipv4="static", addresses4="192.168.1.5/24", gateway4="192.168.1.1")])
        names = fa._show_interfaces(network._applied_rows(), True)
        self.assertEqual(names, ["enp1s0", "enp2s0"])
        self.assertEqual(fa.net_fix(args(iface="enp2s0", static="10.0.0.2/24", gateway="10.0.0.1")), 0)
        rows = self.applied[0]["rows"]
        self.assertEqual(rows["enp2s0"]["addresses4"], "10.0.0.2/24")
        self.assertEqual(rows["enp1s0"]["gateway4"], "", "only one interface has the gateway")
        self.assertEqual(rows["enp1s0"]["addresses4"], "192.168.1.5/24")
        self.assertEqual(svc.settings(network.PREFIX, network.DEFAULTS)["dns"], "", "DNS left alone")

    def test_dhcp_and_missing_dropped(self):
        self.managed([row("enp1s0", ipv4="static", addresses4="192.168.1.5/24", gateway4="192.168.1.1"),
                      row("eth9"), row("v9", "vlan", vlan_link="eth9", vlan_id=9, ipv4="dhcp")])
        self.assertEqual(fa.dhcp(args(iface="enp1s0")), 0)
        rows = self.applied[0]["rows"]
        self.assertEqual(sorted(rows), ["enp1s0"], "the missing card and its VLAN are taken out")
        self.assertEqual((rows["enp1s0"]["ipv4"], rows["enp1s0"]["addresses4"], rows["enp1s0"]["gateway4"]),
                         ("dhcp", "", ""))

    def test_refused(self):
        self.managed([row("enp1s0", ipv4="dhcp"), row("eth9")])
        self.assertEqual(fa.net_fix(args(iface="eth9", dhcp=True)), 1, "a card that isn't there")
        self.assertEqual(fa.net_fix(args(iface="docker0", dhcp=True)), 1, "not one of the connections")
        self.assertEqual(fa.net_fix(args(iface="enp1s0")), 1, "no terminal to ask DHCP or fixed")
        fa.ARGS.yes = False
        self.assertEqual(fa.net_fix(args(iface="enp1s0", dhcp=True)), 1, "not confirmed")
        self.assertEqual(self.applied, [])
        with mock.patch.object(network, "pending", return_value={"applied": True}):
            fa.ARGS.yes = True
            self.assertEqual(fa.net_fix(args(iface="enp1s0", dhcp=True)), 1, "a change waiting to be kept")
        self.assertEqual(self.applied, [])

    def test_not_kept(self):
        self.managed([row("enp1s0", ipv4="dhcp")])
        old = {"dns": "9.9.9.9"}
        svc.save_settings(network.PREFIX, old)
        answers = iter([True, False])
        with mock.patch.object(fa, "ask", side_effect=lambda q: next(answers)), \
                mock.patch.object(fa, "_undo_network", return_value=0) as undo:
            fa.net_fix(args(iface="enp1s0", static="192.168.1.10/24", dns="1.1.1.1"))
        undo.assert_called_once()
        self.assertEqual(self.confirmed, [])
        self.assertEqual(svc.settings(network.PREFIX, network.DEFAULTS)["dns"], "9.9.9.9", "DNS put back")


class NotManaged(Base):
    def setUp(self):
        super().setUp()
        self.ran = []
        for p in (mock.patch.object(network, "import_current", return_value=[
                      row("enp1s0", ipv4="static", addresses4="192.168.1.5/24")]),
                  mock.patch.object(fa, "run", side_effect=lambda *c, **k: (self.ran.append(list(c)), (0, ""))[1]),
                  mock.patch.object(fa, "show", side_effect=lambda *c, **k: (self.ran.append(list(c)), 0)[1]),
                  mock.patch.object(network, "_resolved", return_value=True),
                  mock.patch.object(network, "_ifupdown_names", return_value=[]),
                  mock.patch.object(fa.shutil, "which", side_effect=lambda c: f"/usr/bin/{c}")):
            p.start()
            self.addCleanup(p.stop)

    def test_static_for_now(self):
        rc = fa.net_fix(args(iface="enp1s0", static="192.168.1.10/24", gateway="192.168.1.1", dns="1.1.1.1"))
        self.assertEqual(rc, 0)
        self.assertEqual(self.ran, [["ip", "link", "set", "dev", "enp1s0", "up"],
                                    ["ip", "-4", "addr", "flush", "dev", "enp1s0"],
                                    ["ip", "addr", "add", "192.168.1.10/24", "dev", "enp1s0"],
                                    ["ip", "-4", "route", "replace", "default", "via", "192.168.1.1", "dev", "enp1s0"],
                                    ["resolvectl", "dns", "enp1s0", "1.1.1.1"]])
        self.assertEqual(self.applied, [], "nothing written for good")
        self.assertEqual(svc.settings(network.PREFIX, {"managed": "0"})["managed"], "0")

    def test_dhcp_for_now(self):
        """NetworkManager asked first, then a DHCP client when no address came."""
        with mock.patch.object(svc, "active", side_effect=lambda u: u == "NetworkManager"), \
                mock.patch.object(svc, "addresses", return_value=[]):
            self.assertEqual(fa.net_fix(args(iface="enp1s0", dhcp=True)), 1)
        self.assertEqual(self.ran[1:], [["nmcli", "device", "connect", "enp1s0"], ["dhclient", "-1", "-v", "enp1s0"]])

    def test_take_over(self):
        with mock.patch.object(network, "manage_reason", return_value=""):
            self.assertEqual(fa.net_fix(args(iface="enp1s0", dhcp=True, take_over=True)), 0)
        [a] = self.applied
        self.assertTrue(a["takeover"])
        self.assertEqual(a["rows"]["enp1s0"]["ipv4"], "dhcp")
        self.assertEqual(self.ran, [])

    def test_take_over_says_what_is_lost(self):
        lost = [{"name": "enp1s0", "text": "static routes to 10.9.0.0/24", "file": "", "serious": True}]
        with mock.patch.object(network, "manage_reason", return_value=""), \
                mock.patch.object(network, "losses", return_value=lost):
            self.assertEqual(fa.net_fix(args(iface="enp1s0", dhcp=True, take_over=True)), 0)
        self.assertIn("  enp1s0: static routes to 10.9.0.0/24", self.said)

    def test_networkmanager(self):
        """Its own settings are changed for good, with the same undo; nothing is taken over."""
        rows = lambda _i: [dict(row("enp1s0", ipv4="dhcp"), uuid="u1", wifi="", kept=[])]
        with mock.patch.object(network, "backend", return_value="nm"), mock.patch.object(network.nm, "rows", side_effect=rows):
            self.assertEqual(fa.net_fix(args(iface="enp1s0", static="192.168.1.10/24", gateway="192.168.1.1",
                                             dns="1.1.1.1", take_over=True)), 0)
        [a] = self.applied
        self.assertFalse(a["takeover"])
        self.assertEqual((a["rows"]["enp1s0"]["uuid"], a["rows"]["enp1s0"]["addresses4"]), ("u1", "192.168.1.10/24"))
        self.assertEqual(network._nm_base()[0]["ipv4"], "dhcp", "what the edit is compared with")
        self.assertEqual((self.ran, self.confirmed), ([], [1]))

    def test_take_over_refused(self):
        with mock.patch.object(network, "manage_reason", return_value="install Network settings first"):
            self.assertEqual(fa.net_fix(args(iface="enp1s0", dhcp=True, take_over=True)), 1)
        self.assertEqual((self.applied, self.ran), ([], []))


if __name__ == "__main__":
    unittest.main()
