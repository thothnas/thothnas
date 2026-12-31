#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Network (modules/network.py): the host name and its
127.0.1.1 line, ThothNAS's block of /etc/hosts and the lines outside it,
DNS servers and search domains, time servers, the checks on an interface
and on all of them together, and the netplan file built from them (checked
by netplan itself when it's installed); Wi-Fi networks, what a scan finds,
the Wi-Fi settings other programs left (imported when taking over), and
passwords kept out of the page. /etc/hosts and the resolved drop-in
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

REAL_RUN = subprocess.run

from modules import network as net

B, E = net.HOSTS_BEGIN, net.HOSTS_END
CARDS = [{"name": "eth0", "physical": True}, {"name": "eth1", "physical": True}, {"name": "eth2", "physical": True},
         {"name": "docker0", "physical": False}, {"name": "wlan0", "physical": True, "kind": "Wi-Fi"}]


def iface(**over):
    """An interface row with every field, as stored."""
    r = {"name": "eth0", "kind": "ethernet", "members": "", "vlan_id": None, "vlan_link": "", "bond_mode": "",
         "stp": 0, "ipv4": "dhcp", "addresses4": "", "gateway4": "", "ipv6": "auto", "addresses6": "",
         "gateway6": "", "mtu": None, "wol": 0, "wifi": ""}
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
                  mock.patch.object(net, "container", return_value=""),
                  mock.patch.object(net.nm, "running", return_value=False),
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
            "kind": (dict(kind="tunnel"), "unknown kind"),
            "wifi card as ethernet": (dict(name="wlan0"), "is a Wi-Fi card"),
            "ethernet card as wifi": (dict(kind="wifi"), "isn't a Wi-Fi card"),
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


def wifi(*networks, country=""):
    return net._wifi_json({"country": country, "networks": list(networks)})


HOME = {"ssid": "Home", "security": "psk", "password": "correct horse", "hidden": False}


class WifiValues(unittest.TestCase):
    def test_accepted(self):
        v = net.wifi_network_values
        self.assertEqual(v({"ssid": " Café 5G ", "password": 'pa"ss word', "hidden": "1"}),
                         {"ssid": " Café 5G ", "security": "psk", "password": 'pa"ss word', "hidden": True})
        self.assertEqual(v({"ssid": "x", "password": "ab" * 32})["password"], "ab" * 32, "a 64-digit hex key")
        self.assertEqual(v({"ssid": "x", "security": "sae", "password": "12345678"})["security"], "sae")
        self.assertEqual(v({"ssid": "x", "security": "none", "password": "ignored"})["password"], "")
        # Editing without typing the password again keeps it
        self.assertEqual(v({"ssid": "Home", "password": ""}, HOME)["password"], "correct horse")

    def test_refused(self):
        cases = {
            "no name": ({"ssid": "", "password": "12345678"}, "1 to 32"),
            "long name": ({"ssid": "é" * 17, "password": "12345678"}, "1 to 32"),
            "control": ({"ssid": "a\nb", "password": "12345678"}, "control characters"),
            "security": ({"ssid": "x", "security": "wep", "password": "12345678"}, "unknown kind"),
            "short": ({"ssid": "x", "password": "1234567"}, "8 to 63"),
            "long": ({"ssid": "x", "password": "x" * 64}, "8 to 63"),
            "accents": ({"ssid": "x", "password": "pässwört"}, "8 to 63"),
            "newline": ({"ssid": "x", "password": "12345678\nkey_mgmt=NONE"}, "8 to 63"),
            "hex for WPA3": ({"ssid": "x", "security": "sae", "password": "ab" * 32}, "8 to 63"),
            "no password": ({"ssid": "x"}, "8 to 63"),
            "was open": ({"ssid": "x", "password": ""}, "8 to 63"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                net.wifi_network_values(d, {"ssid": "x", "security": "none", "password": ""} if what == "was open" else None)
            self.assertIn(why, str(e.exception))


class WifiNetplan(Base):
    ROWS = [iface(name="eth0", ipv4="none", ipv6="off"),
            iface(name="wlan0", kind="wifi", country="", wifi=wifi(
                HOME, {"ssid": "Attic", "security": "sae", "password": "12345678", "hidden": True},
                {"ssid": "Cafe", "security": "none", "password": "", "hidden": False}, country="DE"))]

    def test_config(self):
        c = net.netplan_config(self.ROWS)["network"]
        w = c["wifis"]["wlan0"]
        self.assertEqual(w["regulatory-domain"], "DE")
        self.assertTrue(w["dhcp4"])
        self.assertNotIn("optional", w, "boot waits for the only connection")
        self.assertEqual(w["access-points"], {
            "Home": {"auth": {"key-management": "psk", "password": "correct horse"}},
            "Attic": {"auth": {"key-management": "sae", "password": "12345678"}, "hidden": True},
            "Cafe": {"auth": {"key-management": "none"}}})
        masked = net.netplan_text(self.ROWS, mask=True)
        self.assertNotIn("correct horse", masked)
        self.assertNotIn("12345678", masked)
        self.assertIn(net.PASSWORD_MASK, masked)

    def test_card_without_networks(self):
        rows = [iface(), iface(name="wlan0", kind="wifi")]
        self.assertNotIn("wifis", net.netplan_config(rows)["network"], "nothing to join, so not written")
        self.assertIn("nothing could reach", net.check_all([iface(ipv4="none", ipv6="off"), rows[1]]))

    def test_together(self):
        w = iface(name="wlan0", kind="wifi", wifi=wifi(HOME))
        with mock.patch.object(net, "is_installed", return_value=True):
            self.assertEqual(net.check_all([iface(), w]), "")
            self.assertEqual(net.check_all([iface(ipv4="none", ipv6="off"), w]), "", "on the network by Wi-Fi alone")
            self.assertIn("can't be in a bridge", net.check_all([iface(), w, iface(name="br0", kind="bridge",
                                                                                   members="eth0 wlan0")]))
            self.assertIn("can't run on the Wi-Fi card", net.check_all([iface(), w, iface(
                name="v5", kind="vlan", vlan_id=5, vlan_link="wlan0")]))
        with mock.patch.object(net, "is_installed", return_value=False):
            self.assertIn("install Wi-Fi", net.check_all([iface(), w]))
        with mock.patch.object(net, "interfaces", return_value=CARDS[:3]):
            self.assertIn("wlan0 isn't in this machine", net.check_all([iface(), w]))

    @unittest.skipUnless(shutil.which("netplan") or os.path.exists("/usr/sbin/netplan"), "needs netplan")
    def test_netplan_takes_it(self):
        with mock.patch.object(net.subprocess, "run", REAL_RUN), \
                mock.patch.dict(os.environ, {"PATH": os.environ.get("PATH", "") + ":/usr/sbin"}):
            self.assertEqual(net._validate_netplan(net.netplan_text(self.ROWS)), "")


SCAN = """BSS 11:22:33:44:55:66(on wlan0) -- associated
\tfreq: 5180.0
\tsignal: -48.00 dBm
\tSSID: Home
\tcapability: ESS Privacy (0x0011)
\tRSN:\t * Version: 1
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: PSK SAE
\tHT capabilities:
BSS 11:22:33:44:55:67(on wlan0)
\tfreq: 2412
\tsignal: -71.00 dBm
\tSSID: Home
\tRSN:\t * Authentication suites: PSK
BSS aa:00:00:00:00:01(on wlan0)
\tfreq: 2437
\tsignal: -80.00 dBm
\tSSID: Caf\\xc3\\xa9\\x20
\tcapability: ESS (0x0001)
BSS aa:00:00:00:00:02(on wlan0)
\tfreq: 5500
\tsignal: -60.00 dBm
\tSSID: Office
\tcapability: ESS Privacy (0x0011)
\tRSN:\t * Authentication suites: IEEE 802.1X
BSS aa:00:00:00:00:03(on wlan0)
\tsignal: -50.00 dBm
\tSSID: New
\tRSN:\t * Authentication suites: SAE
\tWPS:\t * Version: 1.0
BSS aa:00:00:00:00:04(on wlan0)
\tsignal: -55.00 dBm
\tSSID: 
\tcapability: ESS Privacy (0x0011)
BSS aa:00:00:00:00:05(on wlan0)
\tsignal: -66.00 dBm
\tSSID: Old
\tcapability: ESS Privacy (0x0011)
"""


class WifiScan(unittest.TestCase):
    def test_parse(self):
        found = {n["ssid"]: n for n in net.parse_scan(SCAN)}
        self.assertEqual(list(found), ["Home", "New", "Office", "Old", "Café "], "strongest first, hidden left out")
        self.assertEqual(found["Home"], {"ssid": "Home", "signal": -48, "freq": 5180, "security": "psk",
                                         "connected": True})
        self.assertEqual(found["New"]["security"], "sae")
        self.assertEqual(found["Office"]["security"], "enterprise")
        self.assertEqual(found["Old"]["security"], "wep")
        self.assertEqual(found["Café "]["security"], "none")

    def test_scan_retries_when_busy(self):
        run = support.FakeRun({"ip": (0, "", "")})
        answers = iter([(240, "", "command failed: Device or resource busy (-16)"), (0, SCAN, "")])
        run.table["iw"] = lambda cmd, kw: next(answers)
        with mock.patch.object(net.subprocess, "run", run), mock.patch.object(net.shutil, "which", return_value="/usr/sbin/iw"), \
                mock.patch.object(net.time, "sleep"):
            nets, err = net.wifi_scan("wlan0")
        self.assertEqual(err, "")
        self.assertEqual(nets[0]["ssid"], "Home")
        self.assertIn(["ip", "link", "set", "wlan0", "up"], run.calls)

    def test_link(self):
        out = "Connected to 11:22:33:44:55:66 (on wlan0)\n\tSSID: Home\n\tfreq: 5180.0\n\tsignal: -52 dBm\n" \
              "\ttx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n"
        run = support.FakeRun({"iw": (0, out, "")})
        with mock.patch.object(net.subprocess, "run", run), mock.patch.object(net.shutil, "which", return_value="/usr/sbin/iw"):
            self.assertEqual(net.wifi_link("wlan0"), {"ssid": "Home", "signal": -52, "freq": 5180, "bitrate": "866.7"})
            run.table["iw"] = (0, "Not connected.\n", "")
            self.assertIsNone(net.wifi_link("wlan0"))


class WifiImport(unittest.TestCase):
    def setUp(self):
        self.d = support.scratch("wifi-")

    def file(self, name, text):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_netplan(self):
        path = self.file("50-cloud-init.yaml", """network:
  version: 2
  wifis:
    wlan0:
      dhcp4: true
      regulatory-domain: GB
      access-points:
        "Home":
          password: "correct horse"
        "Attic":
          hidden: true
          auth: {key-management: sae, password: "12345678"}
        "Cafe": {}
        "Work":
          auth: {key-management: eap, identity: me, password: secret12}
""")
        country, nets = net._netplan_wifi([path])["wlan0"]
        self.assertEqual(country, "GB")
        self.assertEqual([(n["ssid"], n["security"], n["password"], n["hidden"]) for n in nets],
                         [("Home", "psk", "correct horse", False), ("Attic", "sae", "12345678", True),
                          ("Cafe", "none", "", False)], "WPA Enterprise left out")

    def test_ifupdown(self):
        conf = self.file("wpa.conf", 'ctrl_interface=DIR=/run/wpa_supplicant\ncountry=DE\nnetwork={\n\tssid="Home"\n'
                                     '\tpsk="correct horse"\n}\nnetwork={\n\tssid=P"Caf\\xc3\\xa9"\n\tkey_mgmt=NONE\n}\n'
                                     'network={\n\tssid="Old"\n\tkey_mgmt=NONE\n\twep_key0="12345"\n}\n')
        path = self.file("interfaces", f"""auto lo
iface lo inet loopback

allow-hotplug wlan0
iface wlan0 inet dhcp
\twpa-ssid "My Net"
\twpa-psk  {'ab' * 32}

iface wlan1 inet dhcp
    wpa-conf {conf}
""")
        found = net._ifupdown_wifi([path])
        self.assertEqual(found["wlan0"], [{"ssid": "My Net", "security": "psk", "password": "ab" * 32, "hidden": False}])
        self.assertEqual([(n["ssid"], n["security"]) for n in found["wlan1"]], [("Home", "psk"), ("Café", "none")])

    def test_networkmanager(self):
        path = self.file("Home.nmconnection", "[connection]\nid=Home\ntype=wifi\ninterface-name=wlan0\n\n"
                                              "[wifi]\nmode=infrastructure\nssid=Home\nhidden=true\n\n"
                                              "[wifi-security]\nkey-mgmt=wpa-psk\npsk=correct horse\n")
        wired = self.file("Wired.nmconnection", "[connection]\nid=Wired\ntype=ethernet\n")
        self.assertEqual(net._nm_wifi([path, wired]),
                         [("wlan0", {"ssid": "Home", "security": "psk", "password": "correct horse", "hidden": True})])

    def test_takeover_imports_wifi(self):
        cards = [{"name": "wlan0", "physical": True, "kind": "Wi-Fi", "addresses": [
                     {"family": "inet", "address": "192.168.1.30", "prefix": 24, "dynamic": True}],
                  "master": "", "mtu": 1500, "vlan_id": None, "link": "", "bond_mode": "", "stp": False}]
        with mock.patch.object(net, "interfaces", return_value=cards), mock.patch.object(net, "gateways", return_value=[]), \
                mock.patch.object(net, "_netplan_wifi", return_value={"wlan0": ("DE", [HOME])}), \
                mock.patch.object(net, "_ifupdown_wifi", return_value={"wlan0": [HOME]}), \
                mock.patch.object(net, "_nm_wifi", return_value=[]), \
                mock.patch.object(net, "_wpa_conf_networks", return_value=[]):
            rows = net.import_current()
        self.assertEqual([(r["name"], r["kind"], r["ipv4"]) for r in rows], [("wlan0", "wifi", "dhcp")])
        self.assertEqual(net._wifi(rows[0]), {"country": "DE", "networks": [HOME]}, "the same network once")


class WifiRoutes(Base):
    def setUp(self):
        super().setUp()
        support.clear("settings")
        self.c = support.client(support.make_app((net.network_bp, "/network")))
        for p in (mock.patch.object(net, "pending", return_value=None),
                  mock.patch.object(net, "manage_reason", return_value=""),
                  mock.patch.object(net, "is_installed", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def take_over(self):
        net.svc.save_settings(net.PREFIX, {"managed": True})
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO network_ifaces (name, kind) VALUES ('eth0', 'ethernet')")

    def row(self):
        return next(r for r in net._rows() if r["name"] == "wlan0")

    def test_not_before_setup(self):
        r = self.c.post("/network/api/wifi/wlan0/networks", json=HOME)
        self.assertEqual(r.status_code, 409, "importing the current setup comes first")
        self.assertEqual(self.c.post("/network/api/wifi/eth0/networks", json=HOME).status_code, 404)

    def test_networks(self):
        self.take_over()
        post = lambda **d: self.c.post("/network/api/wifi/wlan0/networks", json=d)
        self.assertEqual(post(**HOME).status_code, 200)
        self.assertEqual(self.row()["kind"], "wifi", "the card's row is made")
        self.assertEqual(post(**HOME).status_code, 409, "saved twice")
        self.assertEqual(post(ssid="x", password="short").status_code, 400)
        # Editing keeps the password when none is typed
        self.assertEqual(self.c.put("/network/api/wifi/wlan0/networks/0", json={"ssid": "Home2", "password": "",
                                                                                "hidden": True}).status_code, 200)
        self.assertEqual(net._wifi(self.row())["networks"],
                         [{"ssid": "Home2", "security": "psk", "password": "correct horse", "hidden": True}])
        self.assertEqual(self.c.put("/network/api/wifi/wlan0/networks/5", json=HOME).status_code, 404)
        self.assertEqual(self.c.put("/network/api/wifi/wlan0", json={"country": "de"}).status_code, 200)
        self.assertEqual(net._wifi(self.row())["country"], "DE")
        self.assertEqual(self.c.put("/network/api/wifi/wlan0", json={"country": "Germany"}).status_code, 400)
        # The interface form changes the addresses, never the networks
        row = self.row()
        self.assertEqual(self.c.put(f"/network/api/ifaces/{row['id']}", json={
            "name": "wlan0", "kind": "wifi", "ipv4": "static", "addresses4": "192.168.1.5/24",
            "wifi": "{}"}).status_code, 200)
        self.assertEqual((self.row()["ipv4"], self.row()["wifi"]), ("static", row["wifi"]))
        self.assertEqual(self.c.delete("/network/api/wifi/wlan0/networks/0").status_code, 200)
        self.assertEqual(net._wifi(self.row())["networks"], [])

    def test_passwords_kept_out(self):
        self.take_over()
        self.c.post("/network/api/wifi/wlan0/networks", json=HOME)
        preview = self.c.get("/network/api/ifaces/preview").get_data(as_text=True)
        self.assertIn("Home", preview)
        self.assertNotIn("correct horse", preview)
        with mock.patch.multiple(net, gateways=mock.DEFAULT, dns_in_use=mock.DEFAULT, manager=mock.DEFAULT,
                                 host=mock.DEFAULT, time_state=mock.DEFAULT, _resolved=mock.DEFAULT,
                                 container_name=mock.DEFAULT) as m:
            for k in m:
                m[k].return_value = ""
            m["gateways"].return_value = []
            state = self.c.get("/network/api/state")
        self.assertEqual(state.status_code, 200)
        self.assertNotIn("correct horse", state.get_data(as_text=True))
        row = next(r for r in state.get_json()["manage"]["rows"] if r["name"] == "wlan0")
        self.assertEqual(row["wifi"]["networks"], [{"ssid": "Home", "security": "psk", "hidden": False,
                                                    "has_password": True}])


if __name__ == "__main__":
    unittest.main()
