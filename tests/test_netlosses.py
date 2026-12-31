#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for modules/netlosses.py: what taking over the network would
lose, from ifupdown's, netplan's and networkd's files and the running
network, what isn't a loss, and the page asking before it switches over; and
a netplan file of ThothNAS's changed by hand, noticed before it's replaced.
Files are scratch files and ip and udevadm are faked. Runs without root:

    python3 tests/test_netlosses.py
"""

import json
import os
import unittest
from unittest import mock

import support

from modules import netlosses as lost, network as net


def row(name="eth0", kind="ethernet", **kw):
    return {"name": name, "kind": kind, "members": "", "vlan_id": None, "vlan_link": "", "bond_mode": "active-backup",
            "stp": 0, "ipv4": "dhcp", "addresses4": "", "gateway4": "", "ipv6": "auto", "addresses6": "",
            "gateway6": "", "mtu": None, "wol": 0, "wifi": "", "uuid": "", **kw}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = support.scratch("losses-")
        self.out = {}
        for p in (mock.patch.object(lost, "INTERFACES", f"{self.d}/interfaces"),
                  mock.patch.object(lost, "INTERFACES_D", f"{self.d}/interfaces.d"),
                  mock.patch.object(lost, "NETPLAN_DIR", f"{self.d}/netplan"),
                  mock.patch.object(lost, "NETWORKD_DIR", f"{self.d}/network"),
                  mock.patch.object(lost.svc, "capture", side_effect=self.capture)):
            p.start()
            self.addCleanup(p.stop)

    def capture(self, cmd, timeout=60, **kw):
        return 0, self.out.get(" ".join(cmd), ""), ""

    def write(self, name, text):
        path = f"{self.d}/{name}"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def find(self, *rows, link=lambda card: None):
        return {(x["name"], x["text"], x["serious"]) for x in lost.find(list(rows) or [row()], link)}


class Files(Base):
    def test_plain_ifupdown(self):
        self.write("interfaces", "source /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\n"
                   "allow-hotplug eth0\niface eth0 inet static\n    address 192.168.1.5/24\n    gateway 192.168.1.1\n"
                   "    dns-nameservers 1.1.1.1\n    # up nothing\niface eth0 inet6 auto\n\nauto br0\niface br0 inet dhcp\n"
                   "    bridge_ports eth0\n    bridge_stp off\n    bridge-fd 0\n")
        self.assertEqual(self.find(row(), row("br0", "bridge")), set())

    def test_ifupdown(self):
        self.write("interfaces", "iface lo inet loopback\n  up iptables-restore /etc/rules\n"
                   "iface eth0 inet static\n  address 10.0.0.2/24\n  post-up ip route add 10.9.0.0/24 \\\n   via 10.0.0.1\n"
                   "  post-up curl -u bob:hunter2 http://x\n  hwaddress ether 02:00:00:00:00:01\n  ethernet-wol g\n"
                   "iface eth0:1 inet static\n  address 10.0.0.3/24\n")
        self.write("interfaces.d/ppp", "auto dsl\niface dsl inet ppp\n  provider dsl\n")
        got = self.find()
        self.assertEqual(got, {
            ("lo", "commands run when it goes up or down (up)", True),
            ("eth0", "commands run when it goes up or down (post-up)", True),
            ("eth0", "a changed MAC address", True), ("eth0", "the option ethernet-wol", False),
            ("dsl", "the whole interface: ThothNAS doesn't set up this kind", True)})
        self.assertNotIn("hunter2", str(got), "a command may hold a password")

    def test_netplan(self):
        self.write("netplan/50.yaml", """network:
  version: 2
  renderer: networkd
  ethernets:
    eth0: {dhcp4: true, match: {macaddress: "aa"}, set-name: eth0, nameservers: {addresses: [1.1.1.1]}, wakeonlan: true}
""")
        self.assertEqual(self.find(), set())
        self.write("netplan/50.yaml", """network:
  ethernets:
    any: {match: {name: "x*"}, set-name: eth0, macaddress: "02:00:00:00:00:01", dhcp4: true, emit-lldp: true,
          routes: [{to: default, via: 10.0.0.1}, {to: 10.9.0.0/24, via: 10.0.0.1}], routing-policy: [{from: 10.0.0.2}]}
  bridges:
    br-empty: {dhcp4: false}
  tunnels:
    wg5: {mode: wireguard, key: s3cret}
""")
        got = self.find()
        self.assertEqual(got, {
            ("eth0", "a changed MAC address", True), ("eth0", "the option routing-policy", True),
            ("eth0", "the option emit-lldp", False), ("eth0", "static routes to 10.9.0.0/24", True),
            ("br-empty", "the whole interface: no network card is connected to it", True),
            ("wg5", "the whole interface: ThothNAS doesn't set up this kind", True)})
        self.assertNotIn("s3cret", str(got))
        self.write("netplan/50.yaml", "network: [\n")
        self.assertTrue(any("can't be read" in x[1] for x in self.find()))

    def test_networkd(self):
        self.write("network/05-lan.network", "[Match]\nName=en* eth*\n\n[Network]\nDHCP=yes\n")
        self.write("network/90-other.network", "[Match]\nMACAddress=aa\n[Link]\nName=eth0\n")
        self.assertEqual([(x[0], x[2]) for x in self.find()], [("eth0", True)])

    def test_name_given_by_netplan(self):
        self.write("netplan/50-cloud-init.yaml", "network:\n  ethernets:\n    a: {match: {macaddress: x}, set-name: eth0}\n")
        cmd = "udevadm info -q property /sys/class/net/eth0"
        self.out[cmd] = "ID_NET_NAME_PATH=enp1s0\nID_NET_NAME_SLOT=ens3\n"
        self.assertEqual([(x[0], x[2]) for x in self.find()], [("eth0", True)])
        self.assertIn("such as ens3", str(self.find()), "the name udev would pick")
        self.assertEqual(self.find(row(mac="aa:bb:cc:dd:ee:01")), set(), "ThothNAS's settings give it the name")
        self.out["ip -j -d link show dev eth0"] = json.dumps([{"address": "02:00:00:00:00:01", "permaddr": "AA:bb:cc:dd:ee:01"}])
        card = {"name": "eth0", "kind": "Ethernet", "physical": True, "addresses": [], "vlan_id": None, "link": "",
                "bond_mode": "", "stp": False, "mtu": 1500, "master": ""}
        with mock.patch.object(net, "interfaces", return_value=[card]), mock.patch.object(net, "gateways", return_value=[]):
            [r] = net.import_current()
        self.assertEqual(r["mac"], "aa:bb:cc:dd:ee:01", "its own address, not the one it uses now")
        c = net.netplan_config([r])["network"]["ethernets"]["eth0"]
        self.assertEqual((c["match"], c["set-name"]), ({"macaddress": "aa:bb:cc:dd:ee:01"}, "eth0"))
        self.assertNotIn("match", net.netplan_config([row()])["network"]["ethernets"]["eth0"])
        self.out[cmd] = "ID_NET_NAME_SLOT=eth0\n"
        self.assertEqual(self.find(), set(), "its own name anyway")


class Live(Base):
    def test_routes(self):
        self.out["ip -j -4 route show table main"] = json.dumps([
            {"dst": "default", "gateway": "10.0.0.1", "dev": "eth0", "protocol": "static"},
            {"dst": "default", "gateway": "10.0.0.9", "dev": "eth0", "protocol": "static"},
            {"dst": "10.0.0.0/24", "dev": "eth0", "protocol": "kernel"},
            {"dst": "10.5.0.0/24", "dev": "eth0", "protocol": "dhcp"},
            {"dst": "10.9.0.0/24", "gateway": "10.0.0.1", "dev": "eth0", "protocol": "boot"},
            {"dst": "10.7.0.0/24", "dev": "eth0", "scope": "link"},
            {"dst": "10.8.0.0/24", "dev": "wg0"}])
        r = row(ipv4="static", addresses4="10.0.0.2/24", gateway4="10.0.0.1")
        self.assertEqual(self.find(r), {("eth0", "static routes to 10.9.0.0/24, 10.7.0.0/24", True),
                                        ("eth0", "another gateway (10.0.0.9)", True)})

    def test_links(self):
        self.out["ip -j -d addr show"] = json.dumps([
            {"ifname": "eth0", "address": "02:1", "permaddr": "aa:1", "addr_info": [
                {"family": "inet", "local": "10.0.0.2", "dynamic": True}, {"family": "inet", "local": "10.0.0.3"}]},
            {"ifname": "eth1", "address": "aa:1", "permaddr": "aa:2", "master": "bond0"},
            {"ifname": "br0", "linkinfo": {"info_kind": "bridge", "info_data": {"vlan_filtering": 1}}}])
        got = self.find(row(), row("eth1"), row("br0", "bridge"))
        self.assertEqual({(n, t.split(":")[0]) for n, t, _s in got}, {
            ("eth0", "a changed MAC address"), ("eth0", "its address from DHCP"), ("br0", "VLAN filtering on the bridge")})

    def test_wifi_not_taken_along(self):
        wifi = row("wlan0", "wifi", wifi=json.dumps({"networks": [{"ssid": "Home"}]}))
        self.assertEqual(self.find(wifi, link=lambda c: {"ssid": "Home"}), set())
        [(name, text, serious)] = self.find(wifi, link=lambda c: {"ssid": "Office"})
        self.assertTrue(name == "wlan0" and "Office" in text and serious)


class Page(unittest.TestCase):
    def setUp(self):
        support.clear("settings", "network_ifaces")
        self.file = os.path.join(support.scratch("edited-"), "10-thothnas.yaml")
        self.loss = [{"name": "eth0", "text": "static routes to 10.9.0.0/24", "file": "", "serious": True}]
        self.started = []
        for p in (mock.patch.object(net, "NETPLAN_FILE", self.file), mock.patch.object(net, "pending", return_value=None),
                  mock.patch.object(net, "manage_reason", return_value=""), mock.patch.object(net, "check_all", return_value=""),
                  mock.patch.object(net.nm, "running", return_value=False),
                  mock.patch.object(net, "losses", side_effect=lambda rows: self.loss),
                  mock.patch.object(net, "start_task", side_effect=lambda *a: self.started.append(a[0]) or "t"),
                  mock.patch.object(net, "task_response", return_value={"task": "t"})):
            p.start()
            self.addCleanup(p.stop)
        net._replace_rows([row()])
        self.c = support.client(support.make_app((net.network_bp, "/network")))
        self.apply = lambda **d: self.c.post("/network/api/ifaces/apply", json=d)

    def test_losses_have_to_be_accepted(self):
        r = self.apply()
        self.assertEqual((r.status_code, r.get_json()["losses"]), (409, self.loss))
        self.assertIn("eth0: static routes to 10.9.0.0/24", r.get_json()["error"])
        self.assertEqual(self.started, [])
        self.assertEqual(self.apply(accept_losses=True).status_code, 200)
        self.loss[0]["serious"] = False
        self.assertEqual(self.apply().status_code, 200, "smaller ones are only shown")
        self.assertEqual(self.started, ["Network: taking over"] * 2)

    def manage(self, text):
        net.svc.save_settings(net.PREFIX, {"managed": True, "applied": json.dumps(net._comparable(net._rows()))})
        with open(self.file, "w") as f:
            f.write(text)

    def test_file_changed_by_hand(self):
        self.manage(net.netplan_text(net._rows()) + "# a comment\n")
        self.assertIsNone(net.edited_outside(), "a comment is no change")
        self.assertEqual(self.apply().status_code, 200)
        self.manage(net.netplan_text(net._rows()).replace("dhcp4: true", "dhcp4: false") +
                    "  wifis: {w: {access-points: {H: {password: hunter2}}}}\n")
        diff = net.edited_outside()["diff"]
        self.assertIn("+      dhcp4: false", diff)
        self.assertNotIn("hunter2", diff)
        r = self.apply()
        self.assertEqual((r.status_code, r.get_json()["edited"]), (409, True))
        self.assertEqual(self.apply(overwrite=True).status_code, 200)
        os.remove(self.file)
        self.assertTrue(net.edited_outside()["missing"])

    def test_written_by_an_older_version(self):
        """What was written counts, even when this version would write it differently."""
        config = {"network": {"version": 2}}
        self.manage("network: {version: 2}\n")
        self.assertIsNotNone(net.edited_outside())
        net.svc.save_settings(net.PREFIX, {"written": net._fingerprint(config)})
        self.assertIsNone(net.edited_outside())


if __name__ == "__main__":
    unittest.main()
