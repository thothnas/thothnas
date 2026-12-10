#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Network (modules/network.py): the host name and its
127.0.1.1 line, ThothNAS's block of /etc/hosts and the lines outside it,
DNS servers and search domains, time servers, the checks on an interface
and on all of them together, and the netplan file built from them (checked
by netplan itself when it's installed). /etc/hosts and the resolved drop-in
are scratch files, the network cards are made up, and hostnamectl and
systemctl are faked. Runs without root:

    python3 tests/test_network.py
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import support
import yaml

from modules import network as net

B, E = net.HOSTS_BEGIN, net.HOSTS_END
CARDS = [{"name": "eth0", "physical": True}, {"name": "eth1", "physical": True}, {"name": "eth2", "physical": True},
         {"name": "docker0", "physical": False}]


def iface(**over):
    """An interface row with every field, as stored."""
    r = {"name": "eth0", "kind": "ethernet", "members": "", "vlan_id": None, "vlan_link": "", "bond_mode": "",
         "stp": 0, "ipv4": "dhcp", "addresses4": "", "gateway4": "", "ipv6": "auto", "addresses6": "",
         "gateway6": "", "mtu": None, "wol": 0}
    r.update(over)
    return r


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("network_hosts", "network_ifaces")
        d = support.scratch("net-")
        self.hosts = os.path.join(d, "hosts")
        self.dropin = os.path.join(d, "resolved.conf.d", "thothnas.conf")
        self.run = support.FakeRun({"hostnamectl": (0, "", ""), "systemctl": (0, "", "")})
        for p in (mock.patch.object(net, "HOSTS", self.hosts), mock.patch.object(net, "RESOLVED_DROPIN", self.dropin),
                  mock.patch.object(net.subprocess, "run", self.run),
                  mock.patch.object(net, "interfaces", return_value=CARDS),
                  mock.patch.object(net.svc, "active", return_value=False)):
            p.start()
            self.addCleanup(p.stop)

    def write(self, text):
        with open(self.hosts, "w") as f:
            f.write(text)

    def read(self):
        with open(self.hosts) as f:
            return f.read()


class HostName(Base):
    def test_line_replaced(self):
        self.write("127.0.0.1\tlocalhost\n127.0.1.1\told.example old  # set by the installer\n::1 localhost\n")
        self.assertEqual(net.set_host("nas", "home.arpa"), "")
        self.assertEqual(self.read(), "127.0.0.1\tlocalhost\n127.0.1.1\tnas.home.arpa nas\n::1 localhost\n")
        self.assertEqual(self.run.calls, [["hostnamectl", "set-hostname", "nas"]])
        self.assertEqual(net._hosts_names(), ["nas.home.arpa", "nas"])

    def test_line_added(self):
        self.write("127.0.0.1 localhost\n")
        net.set_host("nas", "")
        self.assertEqual(self.read(), "127.0.0.1 localhost\n127.0.1.1\tnas\n")

    def test_hostnamectl_fails(self):
        self.write("127.0.0.1 localhost\n")
        self.run.table["hostnamectl"] = (1, "", "Could not set hostname")
        self.assertEqual(net.set_host("nas", ""), "Could not set hostname")
        self.assertEqual(self.read(), "127.0.0.1 localhost\n", "/etc/hosts is left alone")

    def test_route(self):
        self.write("")
        c = support.client(support.make_app((net.network_bp, "/network")))
        put = lambda **d: c.put("/network/api/host", json=d)
        self.assertEqual(put(hostname=" NAS ", domain="Home.Arpa.").status_code, 200)
        self.assertIn("127.0.1.1\tnas.home.arpa nas", self.read())
        for d in ({"hostname": ""}, {"hostname": "-nas"}, {"hostname": "nas-"}, {"hostname": "n_as"},
                  {"hostname": "nas.local"}, {"hostname": "x" * 64}, {"hostname": "nas;reboot"},
                  {"hostname": "nas", "domain": "a..b"}, {"hostname": "nas", "domain": "-a.b"},
                  {"hostname": "nas", "domain": "a b"}, {"hostname": "nas", "domain": ("x" * 60 + ".") * 5}):
            with self.subTest(**d):
                self.assertEqual(put(**d).status_code, 400)


class HostsFile(Base):
    def add(self, address, names, comment=""):
        v = net.host_values({"address": address, "names": names, "comment": comment})
        self.assertIsInstance(v, dict, v)
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO network_hosts (address, names, comment) VALUES (?, ?, ?)",
                         (v["address"], v["names"], v["comment"]))

    def test_values(self):
        v = net.host_values({"address": " 192.168.1.20 ", "names": "Printer, printer.home.arpa printer",
                             "comment": "  the\nbig   one "})
        self.assertEqual(v, {"address": "192.168.1.20", "names": "printer printer.home.arpa",
                             "comment": "the big one"})
        self.assertEqual(net.host_values({"address": "fd00:0::1", "names": "x"})["address"], "fd00::1")
        self.assertEqual(net.host_values({"address": "10.0.0.1", "names": "my_pc"})["names"], "my_pc")

    def test_refused(self):
        self.add("10.0.0.5", "taken")
        cases = {
            "address": ({"address": "10.0.0.300", "names": "x"}, "an IPv4 or IPv6 address"),
            "no address": ({"names": "x"}, "an IPv4 or IPv6 address"),
            "own line": ({"address": "127.0.1.1", "names": "x"}, "names this NAS"),
            "no names": ({"address": "10.0.0.1", "names": "  "}, "one or more"),
            "many names": ({"address": "10.0.0.1", "names": " ".join(f"n{i}" for i in range(17))}, "one or more"),
            "bad name": ({"address": "10.0.0.1", "names": "a;b"}, "isn't a host name"),
            "dash": ({"address": "10.0.0.1", "names": "-a"}, "isn't a host name"),
            "empty label": ({"address": "10.0.0.1", "names": "a..b"}, "isn't a host name"),
            "long": ({"address": "10.0.0.1", "names": "a" * 64}, "isn't a host name"),
            "comment": ({"address": "10.0.0.1", "names": "x", "comment": "y" * 201}, "200 characters"),
            "taken": ({"address": "10.0.0.1", "names": "new taken"}, "taken is already in another entry"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what):
                self.assertIn(why, net.host_values(d))

    def test_block(self):
        self.write("127.0.0.1\tlocalhost\n# my own\n10.0.0.9 mine\n\n\n")
        self.add("192.168.1.20", "printer", "upstairs")
        self.add("fd00::5", "nas6")
        self.assertEqual(net.apply_hosts(), 0)
        self.assertEqual(self.read(), f"127.0.0.1\tlocalhost\n# my own\n10.0.0.9 mine\n\n{B}\n"
                                      f"192.168.1.20\tprinter\t# upstairs\nfd00::5\tnas6\n{E}\n")
        self.assertEqual(net.hosts_others(), [{"address": "127.0.0.1", "names": "localhost"},
                                              {"address": "10.0.0.9", "names": "mine"}])
        # Again: the same, no blank lines piling up
        net.apply_hosts()
        net.apply_hosts()
        self.assertEqual(self.read().count("\n\n"), 1)
        support.clear("network_hosts")
        net.apply_hosts()
        self.assertEqual(self.read(), "127.0.0.1\tlocalhost\n# my own\n10.0.0.9 mine\n")

    def test_routes(self):
        self.write("127.0.0.1 localhost\n")
        c = support.client(support.make_app((net.network_bp, "/network")))
        self.assertEqual(c.post("/network/api/hosts", json={"address": "10.0.0.2", "names": "tv"}).status_code, 200)
        rows = c.get("/network/api/hosts").get_json()["rows"]
        self.assertEqual(c.put(f"/network/api/hosts/{rows[0]['id']}",
                               json={"address": "10.0.0.3", "names": "tv"}).status_code, 200, "keeps its own names")
        self.assertIn("10.0.0.3\ttv", self.read())
        self.assertEqual(c.put("/network/api/hosts/999", json={"address": "10.0.0.3", "names": "x"}).status_code, 404)
        self.assertEqual(c.post("/network/api/hosts", json={"address": "x", "names": "y"}).status_code, 400)
        self.assertEqual(c.delete(f"/network/api/hosts/{rows[0]['id']}").status_code, 200)
        self.assertEqual(c.delete(f"/network/api/hosts/{rows[0]['id']}").status_code, 404)
        self.assertEqual(self.read(), "127.0.0.1 localhost\n")

    def test_cloud_init(self):
        d = support.scratch("cloud-")
        cfg = os.path.join(d, "cloud.cfg")
        with open(cfg, "w") as f:
            f.write("users: []\n  manage_etc_hosts: true\n")
        real_open = open

        def fake_open(path, *a, **kw):
            return real_open(cfg if path == "/etc/cloud/cloud.cfg" else path, *a, **kw)
        with mock.patch("builtins.open", fake_open), mock.patch.object(net.glob, "glob", return_value=[]):
            self.assertEqual(net.hosts_overwritten(), "cloud-init")


class Dns(Base):
    def setUp(self):
        super().setUp()
        support.clear("settings")
        p = mock.patch.object(net, "_resolved", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((net.network_bp, "/network")))

    def read_dropin(self):
        with open(self.dropin) as f:
            return f.read()

    def test_servers_and_search(self):
        r = self.c.put("/network/api/dns", json={"servers": "1.1.1.1, 2606:4700::1111", "search": "Home.Arpa. lan"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.read_dropin(), "# Written by ThothNAS\n[Resolve]\nDNS=1.1.1.1 2606:4700::1111\n"
                                        "Domains=home.arpa lan ~.\n")
        self.assertIn(["systemctl", "restart", "systemd-resolved"], self.run.calls)
        self.c.put("/network/api/dns", json={"servers": "", "search": "lan"})
        self.assertEqual(self.read_dropin(), "# Written by ThothNAS\n[Resolve]\nDomains=lan\n", "no ~. without servers")
        self.c.put("/network/api/dns", json={"servers": "", "search": ""})
        self.assertFalse(os.path.exists(self.dropin), "back to the servers from DHCP")

    def test_refused(self):
        for d in ({"servers": "dns.google"}, {"servers": "1.1.1.1\nDNS=6.6.6.6"},
                  {"servers": " ".join(f"10.0.0.{i}" for i in range(9))}, {"search": "a..b"}, {"search": "-x"},
                  {"search": "a_b"}):
            with self.subTest(d):
                self.assertEqual(self.c.put("/network/api/dns", json=d).status_code, 400)
        self.assertFalse(os.path.exists(self.dropin))

    def test_not_resolved(self):
        with mock.patch.object(net, "_resolved", return_value=False), \
                mock.patch.object(net, "manager", return_value="NetworkManager"):
            r = self.c.put("/network/api/dns", json={"servers": "1.1.1.1"})
        self.assertEqual(r.status_code, 409)
        self.assertIn("NetworkManager", r.get_json()["error"])

    def test_time_servers(self):
        with mock.patch.object(net, "time_state", return_value={"timezone": "UTC"}), \
                mock.patch.object(net, "is_installed", return_value=True), \
                mock.patch.object(net, "apply_ntp", return_value=0) as apply:
            for bad in ("pool.ntp.org;reboot", "-x", " ".join(f"s{i}" for i in range(9)), "a$b"):
                with self.subTest(bad):
                    self.assertEqual(self.c.put("/network/api/time", json={"servers": bad}).status_code, 400)
            apply.assert_not_called()
            self.assertEqual(self.c.put("/network/api/time", json={"servers": "pool.ntp.org, 192.168.1.1"})
                             .status_code, 200)
            self.assertEqual(net.svc.settings(net.PREFIX, net.DEFAULTS)["ntp"], "pool.ntp.org 192.168.1.1")
            with mock.patch.object(net, "timezones", return_value=["UTC", "Europe/Paris"]):
                self.assertIn("unknown time zone", self.c.put("/network/api/time", json={"timezone": "Mars/Base"})
                              .get_json()["error"])
        with mock.patch.object(net, "is_installed", return_value=False):
            self.assertEqual(self.c.put("/network/api/time", json={"servers": "pool.ntp.org"}).status_code, 409)


class Interfaces(Base):
    def values(self, **d):
        return net.iface_values({"name": "eth0", **d})

    def test_defaults(self):
        v = self.values()
        self.assertEqual((v["kind"], v["ipv4"], v["ipv6"], v["mtu"], v["vlan_id"]), ("ethernet", "dhcp", "auto", None,
                                                                                     None))

    def test_static(self):
        v = self.values(ipv4="static", addresses4="192.168.1.10/24, 192.168.2.10/24", gateway4="192.168.1.1",
                        ipv6="static", addresses6="fd00::10/64", gateway6="fd00::1", mtu="9000")
        self.assertEqual((v["addresses4"], v["gateway4"], v["mtu"]), ("192.168.1.10/24 192.168.2.10/24",
                                                                       "192.168.1.1", 9000))
        # Addresses and gateways only go with a fixed setting
        v = self.values(ipv4="dhcp", addresses4="10.0.0.1/8", gateway4="10.0.0.254")
        self.assertEqual((v["addresses4"], v["gateway4"]), ("", ""))

    def test_refused(self):
        cases = {
            "kind": (dict(kind="wifi"), "unknown kind"),
            "mode": (dict(ipv4="manual"), "unknown kind"),
            "name": (dict(name="0eth"), "name:"),
            "long name": (dict(name="x" * 16, kind="bridge"), "name:"),
            "not a card": (dict(name="eth9"), "isn't a network card"),
            "a card's name for a bridge": (dict(kind="bridge"), "is the name of a network card"),
            "vlan id": (dict(name="v1", kind="vlan", vlan_id="5000", vlan_link="eth0"), "1 to 4094"),
            "vlan link": (dict(name="v1", kind="vlan", vlan_id="5"), "1 to 4094"),
            "bond mode": (dict(name="bond0", kind="bond", members="eth1", bond_mode="fastest"), "unknown bond mode"),
            "bond members": (dict(name="bond0", kind="bond"), "at least one"),
            "mtu": (dict(mtu="100"), "576 to 9216"),
            "mtu word": (dict(mtu="big"), "are numbers"),
            "no address": (dict(ipv4="static"), "needs an address"),
            "no prefix": (dict(ipv4="static", addresses4="192.168.1.10"), "with a prefix"),
            "v6 in v4": (dict(ipv4="static", addresses4="fd00::1/64"), "not an IPv4 address"),
            "bad gateway": (dict(ipv4="static", addresses4="10.0.0.2/8", gateway4="fd00::1"), "gateway"),
            "no v6 address": (dict(ipv6="static"), "fixed IPv6"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**d)
            self.assertIn(why, str(e.exception))

    def test_name_taken(self):
        with support.db.get_db() as conn:
            i = conn.execute("INSERT INTO network_ifaces (name, kind) VALUES ('eth0', 'ethernet')").lastrowid
        with self.assertRaises(ValueError):
            self.values()
        net.iface_values({"name": "eth0"}, i)

    def test_together(self):
        ok = [iface(name="eth0", ipv4="none", ipv6="off"), iface(name="eth1", ipv4="none", ipv6="off"),
              iface(name="br0", kind="bridge", members="eth0 eth1")]
        self.assertEqual(net.check_all(ok), "")
        cases = {
            "member not set up": ([iface(name="br0", kind="bridge", members="eth5")], "isn't set up"),
            "in two": (ok + [iface(name="br1", kind="bridge", members="eth0")], "is in both"),
            "bond of a bridge": ([iface(name="br0", kind="bridge"), iface(name="bond0", kind="bond", members="br0")],
                                 "made of network cards"),
            "bridge in a bridge": ([iface(name="br0", kind="bridge"), iface(name="br1", kind="bridge", members="br0")],
                                   "can't contain the bridge"),
            "vlan link": ([iface(), iface(name="v5", kind="vlan", vlan_id=5, vlan_link="eth7")], "isn't set up"),
            "nothing reachable": ([iface(ipv4="none", ipv6="off")], "nothing could reach"),
            "two gateways": ([iface(gateway4="10.0.0.1"), iface(name="eth1", gateway4="10.0.0.2")],
                             "only one interface"),
            "card gone": ([iface(name="eth7")], "isn't in this machine"),
        }
        for what, (rows, why) in cases.items():
            with self.subTest(what):
                self.assertIn(why, net.check_all(rows))


class Netplan(unittest.TestCase):
    ROWS = [iface(name="eth0", ipv4="none", ipv6="off"), iface(name="eth1", ipv4="none", ipv6="off"),
            iface(name="bond0", kind="bond", members="eth0 eth1", bond_mode="802.3ad", ipv4="none", ipv6="off"),
            iface(name="br0", kind="bridge", members="bond0", stp=1, ipv4="static",
                  addresses4="192.168.1.10/24", gateway4="192.168.1.1", ipv6="static", addresses6="fd00::10/64",
                  mtu=9000),
            iface(name="vlan20", kind="vlan", vlan_id=20, vlan_link="br0", ipv4="dhcp", ipv6="auto"),
            iface(name="eth2", ipv4="dhcp", ipv6="off", wol=1)]

    def test_config(self):
        c = net.netplan_config(self.ROWS)["network"]
        self.assertEqual((c["version"], c["renderer"]), (2, "networkd"))
        self.assertEqual(c["bonds"]["bond0"]["parameters"], {"mode": "802.3ad", "mii-monitor-interval": 100,
                                                             "lacp-rate": "fast", "transmit-hash-policy": "layer3+4"})
        br = c["bridges"]["br0"]
        self.assertEqual(br["interfaces"], ["bond0"])
        self.assertEqual(br["parameters"], {"stp": True, "forward-delay": 15})
        self.assertEqual(br["addresses"], ["192.168.1.10/24", "fd00::10/64"])
        self.assertEqual(br["routes"], [{"to": "default", "via": "192.168.1.1"}])
        self.assertEqual(br["mtu"], 9000)
        self.assertNotIn("optional", br, "boot waits for the interface with the gateway")
        # Members carry no addresses of their own
        for m in ("eth0", "eth1"):
            self.assertEqual({k: c["ethernets"][m][k] for k in ("dhcp4", "dhcp6", "accept-ra", "link-local")},
                             {"dhcp4": False, "dhcp6": False, "accept-ra": False, "link-local": []})
            self.assertTrue(c["ethernets"][m]["optional"])
        self.assertEqual(c["vlans"]["vlan20"]["id"], 20)
        self.assertEqual(c["vlans"]["vlan20"]["link"], "br0")
        self.assertTrue(c["vlans"]["vlan20"]["dhcp4"])
        self.assertEqual(c["ethernets"]["eth2"]["link-local"], [], "IPv6 off")
        self.assertTrue(c["ethernets"]["eth2"]["wakeonlan"])

    def test_text_is_yaml(self):
        text = net.netplan_text(self.ROWS)
        self.assertTrue(text.startswith("# Written by ThothNAS"))
        self.assertEqual(yaml.safe_load(text), net.netplan_config(self.ROWS))

    @unittest.skipUnless(shutil.which("netplan"), "needs netplan")
    def test_netplan_takes_it(self):
        self.assertEqual(net._validate_netplan(net.netplan_text(self.ROWS)), "")
        self.assertNotEqual(net._validate_netplan("network: {version: 2, ethernets: {eth0: {mtu: x}}}\n"), "")


if __name__ == "__main__":
    unittest.main()
