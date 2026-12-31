#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for NetworkManager on the Network page (modules/networkmanager.py):
profiles read as interface rows, an edit that sets only what changed, bridges
and Wi-Fi networks, passwords kept off command lines and out of the database,
changes made elsewhere meanwhile, and the undo. nmcli is a small stand-in that
keeps profiles in memory and answers as the real one does. Runs without root:

    python3 tests/test_networkmanager.py
"""

import importlib.machinery
import importlib.util
import json
import os
import unittest
from unittest import mock

import support

from modules import network as net, networkmanager as nm
from restore import WriteTask

CARDS = [{"name": n, "physical": True, "kind": k, "mac": f"aa:{n}", "addresses": [], "master": ""}
         for n, k in (("eth0", "Ethernet"), ("eth1", "Ethernet"), ("wlan0", "Wi-Fi"))]
U = [f"{i}{i}{i}{i}{i}{i}{i}{i}-0000-0000-0000-000000000000" for i in range(10)]
E = "802-3-ethernet"
W = "802-11-wireless"


class Nmcli:
    """The nmcli calls the module makes, on profiles in a dict."""

    def __init__(self):
        self.calls, self.stdin, self.refuse = [], [], ""
        self.devices = {"eth0": "connected", "eth1": "connected", "wlan0": "connected",
                        "docker0": "connected (externally)", "tun0": "unmanaged"}
        self.files = {U[1]: "/run/NetworkManager/system-connections/Wired connection 1.nmconnection"}
        self.active = {U[0]: "eth0", U[1]: "eth1", U[3]: "wlan0", U[5]: "docker0"}
        dhcp = {"ipv4.method": "auto", "ipv6.method": "auto"}
        wifi = {"connection.type": W, f"{W}.mode": "infrastructure", f"{W}.hidden": "no", **dhcp}
        self.profiles = {
            U[0]: {"connection.id": "LAN", "connection.type": E, "connection.interface-name": "eth0", f"{E}.mtu": "auto",
                   "ipv4.method": "manual", "ipv4.addresses": "192.168.1.5/24, 192.168.1.6/24", "ipv4.gateway": "192.168.1.1",
                   "ipv4.dns": "1.1.1.1", "ipv4.routes": "10.9.0.0/24 192.168.1.2", "ipv6.method": "ignore",
                   f"{E}.wake-on-lan": "magic"},
            U[1]: {"connection.id": "Wired connection 1", "connection.type": E, "connection.interface-name": "", **dhcp},
            U[2]: {"connection.id": "Phone", f"{W}.ssid": "Phone", f"{W}-security.key-mgmt": "wpa-psk", **wifi,
                   "ipv4.method": "manual", "ipv4.addresses": "10.0.0.2/24"},
            U[3]: {"connection.id": "Home", f"{W}.ssid": "Home", f"{W}-security.key-mgmt": "wpa-psk", **wifi},
            U[4]: {"connection.id": "Work", f"{W}.ssid": "Work", f"{W}-security.key-mgmt": "wpa-eap", **wifi},
            U[5]: {"connection.id": "docker0", "connection.type": "bridge", "connection.interface-name": "docker0"},
            U[6]: {"connection.id": "vpn", "connection.type": "vpn"}}
        self.psk = {}

    def __call__(self, cmd, timeout=60, env=None, input=None, **kw):
        if cmd[0] != "nmcli":
            return 0, "", ""
        a = [x for x in cmd[1:] if x not in ("-t", "-s")]
        self.calls.append(cmd)
        if input is not None:
            self.stdin.append(input)
        while a[0] in ("-e", "-f", "-g", "--wait"):
            a = a[2:]
        if a[0] == "device":
            return 0, "".join(f"{d}:{s}\n" for d, s in self.devices.items()), ""
        if a[1] == "show" and "--active" in a:
            key = (lambda u, d: d) if "DEVICE,STATE" in cmd else (lambda u, d: u)
            return 0, "".join(f"{key(u, d)}:activated\n" for u, d in self.active.items()), ""
        if a[1] == "show" and "uuid" not in a:
            return 0, "".join(f"{u}:{p['connection.type']}:{self.active.get(u, '')}:{self.files.get(u, f'/etc/x/{u}')}\n"
                              for u, p in self.profiles.items()), ""
        if a[1] == "show":
            uuid = a[a.index("uuid") + 1]
            if "-g" in cmd:
                return 0, self.psk.get(uuid, "") + "\n", ""
            return 0, "".join(f"{k}:{v}\n" for k, v in self.profiles[uuid].items()), ""
        if self.refuse and a[1] in ("modify", "add"):
            return 1, "", self.refuse
        if a[1] == "modify" and "remove" not in a:
            self.profiles[a[3]].update(zip(a[4::2], a[5::2]))
        elif a[1] == "add":
            uuid = U[9]
            names = {"ethernet": E, "wifi": W}
            self.profiles[uuid] = {"connection.type": names.get(a[3], a[3]), "connection.id": a[5],
                                   "connection.interface-name": a[7], **dict(zip(a[8::2], a[9::2]))}
            return 0, f"Connection '{a[5]}' ({uuid}) successfully added.\n", ""
        elif a[1] == "delete":
            del self.profiles[a[3]]
            self.active.pop(a[3], None)
        elif a[1] == "up":
            self.active[a[3]] = self.profiles[a[3]].get("connection.interface-name") or a[-1]
        elif a[1] == "edit":
            self.psk[a[3]] = input.splitlines()[0].split(" ", 2)[2]
        return 0, "", ""

    def changes(self):
        return [c[1:] for c in self.calls if c[1:3] in (["connection", "modify"], ["connection", "add"], ["connection", "delete"])]


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("settings", "network_ifaces")
        self.d = support.scratch("nm-")
        self.nmcli = Nmcli()
        self.profiles = os.path.join(self.d, "profiles")
        os.makedirs(self.profiles)
        for p in (mock.patch.object(nm.svc, "capture", self.nmcli), mock.patch.object(nm, "running", return_value=True),
                  mock.patch.object(nm, "PROFILES", self.profiles), mock.patch.object(nm, "DNS_DROPIN", f"{self.d}/dns.conf"),
                  # This machine's own netplan files stay out of it
                  mock.patch.object(net.glob, "glob", side_effect=lambda p, g=net.glob.glob: [] if p.startswith("/etc/") else g(p)),
                  mock.patch.object(nm.time, "sleep"), mock.patch.object(net, "container", return_value=""),
                  mock.patch.object(net, "interfaces", return_value=CARDS),
                  mock.patch.object(net, "gateways", return_value=[{"dev": "eth0", "gateway": "192.168.1.1"}]),
                  mock.patch.object(net, "dns_in_use", return_value={"servers": [{"server": "9.9.9.9", "from": ""}], "search": []}),
                  mock.patch.object(net, "_resolved", return_value=False), mock.patch.object(nm, "writes_dns", return_value=True),
                  mock.patch.object(net, "is_installed", return_value=True), mock.patch.object(net, "host", return_value={}),
                  mock.patch.object(net, "time_state", return_value={}), mock.patch.object(net, "container_name", return_value=""),
                  mock.patch.object(net, "STATE_DIR", self.d), mock.patch.object(net, "PENDING", f"{self.d}/pending.json"),
                  mock.patch.object(net, "BEFORE", f"{self.d}/before")):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((net.network_bp, "/network")))

    def state(self):
        r = self.c.get("/network/api/state")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def rows(self):
        return {r["name"]: r for r in self.state()["manage"]["rows"]}

    def edit(self, name, **changes):
        self.c.post("/network/api/ifaces/import", json={})
        r = self.rows()[name]
        got = self.c.put(f"/network/api/ifaces/{r['id']}", json=dict(r, **changes))
        self.assertEqual(got.status_code, 200, got.get_json())

    def apply(self, want=0):
        out = []
        self.nmcli.calls.clear()
        self.assertEqual(net.apply_interfaces(WriteTask(out.append), False, "me"), want, "".join(out))
        return "".join(out)


class Reading(Base):
    def test_rows(self):
        s = self.state()
        m, rows = s["manage"], self.rows()
        self.assertEqual((m["backend"], m["managed"], m["staged"], m["dirty"], m["reason"]), ("nm", False, False, False, ""))
        self.assertEqual((s["manager"], s["dns_editable"]), ("NetworkManager", True))
        self.assertEqual(set(rows), {"eth0", "eth1", "wlan0"}, "docker's bridge isn't NetworkManager's")
        self.assertEqual({k: rows["eth0"][k] for k in ("ipv4", "addresses4", "gateway4", "ipv6", "wol", "kept")},
                         {"ipv4": "static", "addresses4": "192.168.1.5/24 192.168.1.6/24", "gateway4": "192.168.1.1",
                          "ipv6": "off", "wol": 1, "kept": ["static routes", "DNS servers"]})
        self.assertEqual((rows["eth1"]["ipv4"], rows["eth1"]["ipv6"]), ("dhcp", "auto"))
        self.assertEqual([n["ssid"] for n in rows["wlan0"]["wifi"]["networks"]], ["Home", "Phone"], "no company logins")
        self.assertEqual(rows["wlan0"]["ipv4"], "dhcp", "the network in use counts")
        self.assertEqual(net._rows(), [], "looking changes nothing")

    def test_who_runs_the_network(self):
        self.assertEqual(net.backend(), "nm")
        # It runs, but ifupdown or networkd has the card the network goes over
        self.nmcli.devices["eth0"] = "unmanaged"
        self.assertEqual(net.backend(), "")
        self.nmcli.devices["eth0"] = "connected"
        net.svc.save_settings(net.PREFIX, {"managed": True})
        self.assertEqual(net.backend(), "netplan", "taken over before: stays that way")

    def test_members_and_vlans(self):
        p = self.nmcli.profiles
        p[U[7]] = {"connection.type": "bridge", "connection.interface-name": "br0", "bridge.stp": "yes", "ipv4.method": "auto"}
        p[U[8]] = {"connection.type": "vlan", "connection.interface-name": "vlan5", "vlan.id": "5", "vlan.parent": U[7]}
        p[U[1]].update({"connection.master": U[7], "connection.slave-type": "bridge"})
        rows = self.rows()
        self.assertEqual((rows["br0"]["members"], rows["br0"]["stp"]), ("eth1", 1))
        self.assertEqual((rows["vlan5"]["vlan_id"], rows["vlan5"]["vlan_link"]), (5, "br0"), "named, not by UUID")
        self.assertEqual((rows["eth1"]["ipv4"], rows["eth1"]["ipv6"]), ("none", "off"))


class Changing(Base):
    def test_only_what_changed(self):
        self.edit("eth0", addresses4="192.168.1.9/24")
        self.assertTrue(self.state()["manage"]["dirty"])
        shown = self.c.get("/network/api/ifaces/preview").get_json()["commands"]
        self.assertIn("ipv4.addresses 192.168.1.9/24", shown)
        self.apply()
        self.assertEqual(self.nmcli.changes(), [["connection", "modify", "uuid", U[0], "ipv4.addresses", "192.168.1.9/24"]])
        self.assertIn(["nmcli", "--wait", "0", "connection", "up", "uuid", U[0], "ifname", "eth0"], self.nmcli.calls)
        self.assertEqual(net.pending()["nm"], {"up": [U[0]]}, "only the connection that changed comes up again")
        self.assertEqual(self.c.post("/network/api/ifaces/confirm", json={}).status_code, 200)
        self.assertEqual((net._rows(), net._nm_base(), net._managed()), ([], [], False), "nothing taken over")

    def test_nothing_changed(self):
        self.assertEqual(self.c.post("/network/api/ifaces/apply", json={}).status_code, 409)
        self.edit("eth0")
        self.assertFalse(self.state()["manage"]["dirty"])
        self.assertIn("Nothing to change", self.apply(1))

    def test_made_by_networkmanager(self):
        """Only in memory until now: saved first, so the undo has it, and tied to its card."""
        with open(f"{self.profiles}/LAN.nmconnection", "w") as f:
            f.write("[connection]\n")
        self.edit("eth1", ipv4="static", addresses4="10.0.0.5/24", gateway4="")
        self.apply()
        first, second = self.nmcli.changes()
        self.assertEqual(first, ["connection", "modify", "uuid", U[1], "connection.id", "Wired connection 1"])
        self.assertEqual(second[4:], ["ipv4.addresses", "10.0.0.5/24", "ipv4.method", "manual",
                                      "connection.interface-name", "eth1"])
        self.assertEqual(os.listdir(f"{self.d}/before/nm"), ["LAN.nmconnection"])
        self.assertEqual(os.stat(f"{self.d}/before/nm").st_mode & 0o777, 0o700)

    def test_fixed_address_keeps_dns(self):
        self.nmcli.profiles[U[0]].update({"ipv4.gateway": ""})
        self.edit("eth1", ipv4="static", addresses4="10.0.0.5/24", gateway4="10.0.0.1")
        self.apply()
        self.assertEqual(self.nmcli.profiles[U[1]]["ipv4.dns"], "9.9.9.9")

    def test_bridge(self):
        self.assertEqual(self.c.post("/network/api/ifaces", json={"name": "brtest0", "kind": "bridge", "members": "eth1"})
                         .status_code, 200, "the first edit copies the settings")
        self.apply()
        _saved, add, modify = self.nmcli.changes()
        self.assertEqual(add[:8], ["connection", "add", "type", "bridge", "con-name", "brtest0", "ifname", "brtest0"])
        self.assertIn("connection.autoconnect-slaves", add)
        self.assertEqual(modify[4:8], ["connection.master", "brtest0", "connection.slave-type", "bridge"])
        self.assertEqual(net.pending()["new_devices"], ["brtest0"])
        ups = [c[-3 if "ifname" in c else -1] for c in self.nmcli.calls if "up" in c]
        self.assertEqual(ups, [U[9], U[1]], "the bridge first, then its card")

    def test_changed_elsewhere(self):
        self.edit("eth0", addresses4="192.168.1.9/24")
        self.nmcli.profiles[U[1]]["ipv4.method"] = "disabled"
        self.assertEqual(nm.conflicts(net._nm_base(), net._comparable(net._rows()), net._comparable(nm.rows(CARDS))), [],
                         "another interface doesn't matter")
        self.nmcli.profiles[U[0]]["ipv4.addresses"] = "192.168.1.77/24"
        self.assertIn("eth0 changed in NetworkManager", self.apply(1))
        self.assertEqual((self.nmcli.changes(), net.pending()), ([], None))

    def test_refused_goes_back(self):
        self.edit("eth0", addresses4="192.168.1.9/24")
        self.nmcli.refuse = "Error: no"
        with mock.patch.object(net, "_rollback_now") as back:
            self.assertIn("NetworkManager refused the change: Error: no", self.apply(1))
        back.assert_called_once()

    def test_trouble_from_before_the_edit(self):
        self.nmcli.profiles[U[1]].update({"ipv4.method": "manual", "ipv4.addresses": "10.0.0.5/24", "ipv4.gateway": "10.0.0.1"})
        self.edit("eth0", mtu=9000)
        self.assertEqual(self.state()["manage"]["problem"], "", "two gateways were there already")


class Wifi(Base):
    def test_password(self):
        r = self.c.post("/network/api/wifi/wlan0/networks", json={"ssid": "New", "password": "correct horse"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertNotIn("correct horse", self.c.get("/network/api/ifaces/preview").get_data(as_text=True))
        self.apply()
        self.assertEqual(self.nmcli.psk, {U[9]: "correct horse"})
        self.assertNotIn("correct horse", str(self.nmcli.calls), "never on a command line")
        self.assertFalse(any("up" in c or "connect" in c for c in self.nmcli.calls), "it's on another network already")
        self.assertEqual(self.c.post("/network/api/ifaces/confirm", json={}).status_code, 200)
        r = self.c.post("/network/api/wifi/wlan0/networks", json={"ssid": "N2", "password": "ends in space "})
        self.assertEqual(r.status_code, 400)

    def test_edit_keeps_password(self):
        self.c.post("/network/api/ifaces/import", json={})
        put = lambda **d: self.c.put("/network/api/wifi/wlan0/networks/0", json=d).status_code
        self.assertEqual(put(ssid="Home", security="psk", password="", hidden=True), 200)
        self.apply()
        self.assertEqual(self.nmcli.changes(), [["connection", "modify", "uuid", U[3], f"{W}.hidden", "yes"]])
        self.assertEqual(self.nmcli.stdin, [])

    def test_addresses_of_the_card(self):
        self.edit("wlan0", ipv4="static", addresses4="192.168.1.8/24")
        self.apply()
        self.assertEqual([c[3] for c in self.nmcli.changes()], [U[3]], "Phone has addresses of its own")

    def test_forget(self):
        self.c.post("/network/api/ifaces/import", json={})
        self.assertEqual(self.c.delete("/network/api/wifi/wlan0/networks/1").status_code, 200)
        self.apply()
        self.assertEqual(self.nmcli.changes(), [["connection", "delete", "uuid", U[2]]])


class BringUp(Base):
    def test_the_profile_that_was_edited(self):
        """Not another one of the card's that NetworkManager picked meanwhile."""
        base = net._comparable(nm.rows(CARDS))
        rows = [dict(r, addresses4="192.168.1.9/24") if r["name"] == "eth0" else r for r in base]
        p = nm.plan(base, rows, nm.profiles())
        self.nmcli.profiles[U[8]] = dict(self.nmcli.profiles[U[1]], **{"connection.interface-name": "eth0"})
        self.nmcli.active.pop(U[0])
        self.nmcli.active[U[8]] = "eth0"
        self.assertEqual({r["name"]: r["uuid"] for r in nm.rows(CARDS)}["eth0"], U[8])
        self.nmcli.calls.clear()
        with mock.patch.object(nm, "WAIT_SECONDS", 0):
            nm.bring_up(p, CARDS, lambda line: None)
        ups = [c[c.index("uuid") + 1] for c in self.nmcli.calls if "up" in c]
        self.assertEqual(ups, [U[0]])


class DnsAndUndo(Base):
    def test_dns(self):
        put = lambda servers, search="": self.c.put("/network/api/dns", json={"servers": servers, "search": search}).status_code
        self.assertEqual(put("1.1.1.1 fd00::1", "lan"), 200)
        with open(f"{self.d}/dns.conf") as f:
            self.assertEqual(f.read(), "# Written by ThothNAS\n[global-dns]\nsearches=lan\n\n[global-dns-domain-*]\n"
                                       "servers=1.1.1.1,fd00::1\n")
        self.assertIn(["nmcli", "general", "reload"], self.nmcli.calls)
        self.assertEqual(put(""), 200)
        self.assertFalse(os.path.exists(f"{self.d}/dns.conf"))

    def test_undo(self):
        undo = self.undo_script()
        os.makedirs(f"{self.d}/before/nm")
        for path, text in ((f"{self.d}/before/nm/LAN", "old"), (f"{self.profiles}/LAN", "new"), (f"{self.profiles}/br0", "new")):
            with open(path, "w") as f:
                f.write(text)
        with open(f"{self.d}/pending.json", "w") as f:
            json.dump({"nm": {"up": [U[7], U[0]]}, "full": False}, f)
        ran = []
        with mock.patch.multiple(undo, PENDING=f"{self.d}/pending.json", BEFORE=f"{self.d}/before", NM_PROFILES=self.profiles,
                                 LOG=f"{self.d}/log", run=lambda *c: ran.append(c) or 0), \
                mock.patch("builtins.print"):
            self.assertEqual(undo.main(), 0)
        self.assertEqual(os.listdir(self.profiles), ["LAN"])
        with open(f"{self.profiles}/LAN") as f:
            self.assertEqual(f.read(), "old")
        self.assertEqual(ran, [("nmcli", "connection", "reload")] + [("nmcli", "--wait", "0", "connection", "up", "uuid", u)
                                                                     for u in (U[7], U[0])])
        self.assertIsNone(net.pending())

    def undo_script(self):
        loader = importlib.machinery.SourceFileLoader("tn_undo", os.path.join(support.REPO, "bin", "tn-network-rollback"))
        undo = importlib.util.module_from_spec(importlib.util.spec_from_loader("tn_undo", loader))
        with mock.patch("sys.dont_write_bytecode", True):
            loader.exec_module(undo)
        return undo

    def test_cards_given_back(self):
        """netplan's rule keeping NetworkManager off networkd's cards goes before it starts again."""
        rules = f"{self.d}/90-netplan.rules"
        on, ran = ("systemctl", "enable", "--now", "NetworkManager"), []
        # networkd, its sockets and its addresses go first, or NetworkManager leaves the card alone
        stop = ("systemctl", "stop", "systemd-networkd*.socket", "systemd-networkd.service", "netplan-wpa-*.service")
        flush = ("ip", "addr", "flush", "dev", "lo")
        files = f"{self.d}/10-netplan-*.network"
        open(f"{self.d}/10-netplan-lo.network", "w").close()

        def run(*cmd, **kw):
            if cmd == on:
                self.assertFalse(os.path.exists(rules))
            ran.append(cmd)
            return 0, "", ""

        def check():
            trigger = ("udevadm", "trigger", "--action=change", "--subsystem-match=net")
            self.assertLess(ran.index(("udevadm", "control", "--reload")), ran.index(trigger))
            self.assertLess(ran.index(trigger), ran.index(on))
            self.assertFalse(os.path.exists(rules))
            # Before NetworkManager starts, which would start an enabled networkd again
            self.assertLess(ran.index(("systemctl", "disable", "systemd-networkd")), ran.index(stop))
            self.assertLess(ran.index(stop), ran.index(flush))
            self.assertLess(ran.index(flush), ran.index(("netplan", "generate")))
            self.assertLess(ran.index(("netplan", "generate")), ran.index(on))
            off = ran.index(("systemctl", "disable", "--now", "systemd-networkd"))
            self.assertEqual(ran[off - 1], stop)
        open(rules, "w").close()
        info = {"units": {"systemd-networkd": "disabled", "NetworkManager": "enabled"}, "cloud_cfg": True}
        with mock.patch.multiple(net, _run=run, NM_DENY_RULES=rules, NETWORKD_FILES=files, ORIGINAL=f"{self.d}/original",
                                 NETPLAN_FILE=f"{self.d}/10-thothnas.yaml", _netplan_devices=lambda files: set()):
            net._hand_back(mock.Mock(), info)
        check()
        ran.clear()
        open(rules, "w").close()
        undo = self.undo_script()
        with open(f"{self.d}/pending.json", "w") as f:
            json.dump({"takeover": True, **info}, f)
        os.makedirs(f"{self.d}/before", exist_ok=True)
        with mock.patch.multiple(undo, PENDING=f"{self.d}/pending.json", BEFORE=f"{self.d}/before", NM_DENY_RULES=rules,
                                 NETWORKD_FILES=files, LOG=f"{self.d}/log", run=lambda *c: run(*c)[0], restore_dir=mock.Mock(),
                                 ifupdown_active=lambda: False), \
                mock.patch.object(undo.shutil, "copy2"), mock.patch("builtins.print"), \
                mock.patch.object(undo.shutil, "which", return_value="/usr/sbin/netplan"):
            self.assertEqual(undo.main(), 0)
        check()


if __name__ == "__main__":
    unittest.main()
