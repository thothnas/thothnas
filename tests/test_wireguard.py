#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for WireGuard (modules/wireguard.py): keys, interface names
and server addresses, the server's, a client's and a connection's config
files, reading a .conf from a VPN provider (and leaving its commands out),
checking a connection, a server tunnel and a client before they're saved,
and their routes. Configs
go to a scratch folder and wg-quick/systemctl are faked; wg itself is used
when installed. Runs without root:

    python3 tests/test_wireguard.py
"""

import base64
import os
import shutil
import stat
import unittest
from unittest import mock

import support

from modules import wireguard as wg


def key():
    return base64.b64encode(os.urandom(32)).decode()


K1, K2, K3 = key(), key(), key()


class Formats(unittest.TestCase):
    def test_keys(self):
        for _ in range(50):
            self.assertRegex(key(), wg.KEY_RE)
        for bad in ("", K1[:-1], K1 + "=", K1[:-2] + "B=", "!" + K1[1:], K1.replace("=", "A"), " " + K1):
            with self.subTest(bad):
                self.assertNotRegex(bad, wg.KEY_RE)

    def test_interfaces(self):
        for ok in ("wg0", "wg-home", "a", "x" * 15, "vpn.1", "a=b+c_d"):
            self.assertRegex(ok, wg.IFACE_RE)
        for bad in ("", "x" * 16, "wg 0", "wg/0", "wg0;", "../x", "wg0\n"):
            with self.subTest(bad):
                self.assertIsNone(wg.IFACE_RE.fullmatch(bad))

    def test_endpoints(self):
        for ok in ("vpn.example.com:51820", "1.2.3.4:1", "[2001:db8::1]:51820", "host:65535"):
            self.assertRegex(ok, wg.ENDPOINT_RE)
        for bad in ("vpn.example.com", ":51820", "2001:db8::1:51820", "host:123456", "host:port", "a b:1",
                    "host:1\nPostUp = x"):
            with self.subTest(bad):
                self.assertNotRegex(bad, wg.ENDPOINT_RE)

    def test_ip_lists(self):
        self.assertEqual(wg._ip_list("10.0.0.2, fd00::2", "addr"), ["10.0.0.2", "fd00::2"])
        self.assertEqual(wg._ip_list("10.0.0.2/32 fd00::2/128", "iface"), ["10.0.0.2/32", "fd00::2/128"])
        self.assertEqual(wg._ip_list("10.1.2.3/24,,192.168.1.0/24", "net"), ["10.1.2.0/24", "192.168.1.0/24"])
        self.assertEqual(wg._ip_list("", "net"), [])
        self.assertEqual(wg._ip_list(None, "addr"), [])
        for kind, bad in (("addr", "10.0.0.300"), ("iface", "x/24"), ("net", "10.0.0.0/40"), ("addr", "a;b")):
            with self.subTest(kind=kind, bad=bad), self.assertRaises(ValueError):
                wg._ip_list(bad, kind)


class Keys(unittest.TestCase):
    def test_pasted_key_kept(self):
        with mock.patch.object(wg.subprocess, "check_output", return_value="PUB\n") as run:
            self.assertEqual(wg._key_pair(f"  {K1} "), (K1, "PUB", ""))
        self.assertEqual(run.call_args.args[0], ["wg", "pubkey"])
        self.assertEqual(run.call_args.kwargs["input"], K1)

    def test_new_pair(self):
        with mock.patch.object(wg.subprocess, "check_output", side_effect=["PRIV\n", "PUB\n"]):
            self.assertEqual(wg._key_pair(""), ("PRIV", "PUB", ""))

    def test_failures(self):
        self.assertEqual(wg._key_pair("not a key")[2], "The private key isn't a valid WireGuard key")
        with mock.patch.object(wg.subprocess, "check_output", side_effect=OSError("no wg")):
            self.assertEqual(wg._key_pair(K1)[2], "Couldn't work out the public key")
            with self.assertLogs("modules.wireguard", "ERROR"):
                self.assertEqual(wg._key_pair(None)[2], "Failed to generate keys")
            with self.assertLogs("modules.wireguard", "ERROR"):
                self.assertEqual(wg._wg_genpsk(), "")

    @unittest.skipUnless(shutil.which("wg"), "needs wg")
    def test_real_wg(self):
        priv, pub, err = wg._key_pair("")
        self.assertEqual(err, "")
        self.assertRegex(priv, wg.KEY_RE)
        self.assertRegex(pub, wg.KEY_RE)
        self.assertEqual(wg._key_pair(priv)[1], pub, "the same private key gives the same public key")
        self.assertRegex(wg._wg_genpsk(), wg.KEY_RE)


class ServerConfigs(unittest.TestCase):
    TUNNEL = {"address": "10.8.0.1/24", "listen_port": 51820, "private_key": K1, "public_key": K2,
              "dns": "1.1.1.1", "mtu": 1420, "post_up": "", "post_down": ""}

    def test_server(self):
        text = wg._build_server_config(self.TUNNEL, [
            {"name": "phone", "public_key": K3, "preshared_key": K1, "address": "10.8.0.2"},
            {"name": "laptop", "public_key": K2, "preshared_key": "", "address": "10.8.0.3"},
        ])
        self.assertTrue(text.startswith(f"[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\n"
                                        f"PrivateKey = {K1}\nFwMark = {wg.FWMARK}\nMTU = 1420\n"),
                        "the tunnel's DNS is for clients; wg-quick would set it on the NAS")
        self.assertIn(f"[Peer]\n# phone\nPublicKey = {K3}\nPresharedKey = {K1}\nAllowedIPs = 10.8.0.2/32\n", text)
        self.assertIn(f"[Peer]\n# laptop\nPublicKey = {K2}\nAllowedIPs = 10.8.0.3/32\n", text)
        self.assertNotIn("PostUp", text)
        self.assertEqual(text.count("[Peer]"), 2)

    def test_host_routes(self):
        text = wg._build_server_config(self.TUNNEL, [
            {"name": "dual", "public_key": K3, "preshared_key": "", "address": "10.8.0.4, fd08::4"}])
        self.assertIn("AllowedIPs = 10.8.0.4/32, fd08::4/128\n", text, "IPv6 clients get /128")
        self.assertEqual(wg._host_routes("10.8.0.5/24"), "10.8.0.5/32", "older rows stored with a prefix")

    def test_server_commands(self):
        text = wg._build_server_config({**self.TUNNEL, "dns": "", "mtu": None, "post_up": "iptables -A x",
                                        "post_down": "iptables -D x"}, [])
        self.assertIn("PostUp = iptables -A x\nPostDown = iptables -D x\n", text)
        self.assertNotIn("DNS", text)
        self.assertNotIn("MTU", text)

    def test_client(self):
        client = {"private_key": K3, "address": "10.8.0.2/32", "preshared_key": K1, "dns": "",
                  "endpoint": "nas.example.com:51820", "keepalive": 25}
        text = wg._build_client_config(self.TUNNEL, client)
        self.assertEqual(text, f"[Interface]\nPrivateKey = {K3}\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\n"
                               f"PublicKey = {K2}\nPresharedKey = {K1}\nEndpoint = nas.example.com:51820\n"
                               f"AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25")
        text = wg._build_client_config(self.TUNNEL, {**client, "dns": "9.9.9.9", "allowed_ips": "10.8.0.0/24",
                                                     "keepalive": 0, "preshared_key": "", "endpoint": ""})
        self.assertIn("DNS = 9.9.9.9", text, "the client's own DNS wins")
        self.assertIn("AllowedIPs = 10.8.0.0/24", text)
        for absent in ("PersistentKeepalive", "PresharedKey", "Endpoint"):
            self.assertNotIn(absent, text)


PROVIDER = f"""
# Downloaded from a VPN provider
[Interface]
PrivateKey = {K1}
Address = 10.64.0.5/32, fc00:bbbb::5/128
DNS = 10.64.0.1, vpn.example
MTU = 1380
PostUp = iptables -I OUTPUT ! -o %i -j REJECT
PreDown = rm -rf /

[Peer]
PublicKey = {K2}   # the server
PresharedKey = {K3}
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0
Endpoint = 198.51.100.7:51820
"""


class Parsing(unittest.TestCase):
    def test_provider_file(self):
        f, notes = wg._parse_conf(PROVIDER)
        self.assertEqual(f["private_key"], K1)
        self.assertEqual(f["address"], "10.64.0.5/32, fc00:bbbb::5/128")
        self.assertEqual(f["dns"], "10.64.0.1")
        self.assertEqual(f["mtu"], "1380")
        self.assertEqual((f["peer_public_key"], f["preshared_key"]), (K2, K3))
        self.assertEqual(f["endpoint"], "198.51.100.7:51820")
        # Repeated AllowedIPs lines add up; 0/0 and ::/0 mean all traffic
        self.assertEqual((f["mode"], f["allowed_ips"]), ("all", ""))
        self.assertEqual(f["keepalive"], "25")
        self.assertTrue(any("vpn.example" in n for n in notes))
        self.assertTrue(any("postup, predown" in n for n in notes), notes)
        self.assertNotIn("rm -rf", str(f), "commands from a file never reach the config")

    def test_networks_and_split_default_route(self):
        f, _ = wg._parse_conf(f"[Interface]\nPrivateKey={K1}\nAddress=10.0.0.2/32\n[Peer]\nPublicKey={K2}\n"
                              f"AllowedIPs = 10.0.0.5/24, 192.168.50.0/24\nPersistentKeepalive = 15\n")
        self.assertEqual((f["mode"], f["allowed_ips"], f["keepalive"]), ("networks", "10.0.0.0/24, 192.168.50.0/24",
                                                                           "15"))
        # Some apps write all traffic as two halves
        f, _ = wg._parse_conf(f"[Interface]\nPrivateKey={K1}\n[Peer]\nPublicKey={K2}\n"
                              f"AllowedIPs = 0.0.0.0/1, 128.0.0.0/1\n")
        self.assertEqual(f["mode"], "all")

    def test_case_and_spacing(self):
        f, _ = wg._parse_conf(f"[INTERFACE]\n  privatekey  =  {K1}  \n[ peer ]\nPUBLICKEY={K2}\n")
        self.assertEqual((f["private_key"], f["peer_public_key"]), (K1, K2))

    def test_not_wireguard(self):
        cases = {
            "": "one [Interface]",
            "[Interface]\nPrivateKey = x\n": "one [Interface]",
            "[Peer]\nPublicKey = x\n": "one [Interface]",
            "[Interface]\n[Interface]\n[Peer]\n": "one [Interface]",
            "[Interface]\n[Peer]\n[Peer]\n": "several [Peer]",
            "<html>nope</html>": "doesn't look like",
            "PrivateKey = x\n[Interface]\n[Peer]\n": "doesn't look like",
            "[Interface]\njust words\n[Peer]\n": "doesn't look like",
        }
        for text, why in cases.items():
            with self.subTest(text), self.assertRaises(ValueError) as e:
                wg._parse_conf(text)
            self.assertIn(why, str(e.exception))


class Connections(unittest.TestCase):
    """_clean_remote: a connection from the form, before it's saved."""

    def setUp(self):
        support.clear("wg_remotes", "wg_clients", "wg_tunnels")
        for p in (mock.patch.object(wg, "_local_networks", return_value=[("eth0", wg.ipaddress.ip_network(
                "192.168.1.0/24")), ("eth0", wg.ipaddress.ip_network("2001:db8:1::/64"))]),
                  mock.patch.object(wg, "_key_pair", side_effect=lambda priv: (priv or K3, "PUB", ""))):
            p.start()
            self.addCleanup(p.stop)

    def form(self, **over):
        d = {"name": "Office", "interface": "wg-office", "address": "10.0.0.2/32", "peer_public_key": K2,
             "endpoint": "vpn.example.com:51820", "allowed_ips": "10.0.0.0/24", "mode": "networks"}
        d.update(over)
        return d

    def clean(self, **over):
        return wg._clean_remote(self.form(**over))

    def test_good(self):
        r, err = self.clean(dns="10.0.0.1", mtu="1400", keepalive="", preshared_key=K1)
        self.assertIsNone(err)
        self.assertEqual(r["address"], "10.0.0.2/32")
        self.assertEqual((r["mtu"], r["keepalive"], r["dns"]), (1400, 25, "10.0.0.1"))
        self.assertEqual((r["private_key"], r["public_key"]), (K3, "PUB"))
        self.assertEqual((r["enabled"], r["killswitch"]), (1, 0))

    def test_refused(self):
        cases = {
            "name": (dict(name=""), "name"),
            "long name": (dict(name="x" * 65), "name"),
            "name with a line break": (dict(name="a\nPostUp = id"), "name"),
            "interface": (dict(interface="wg 0"), "Interface names"),
            "mode": (dict(mode="split"), "Unknown mode"),
            "address": (dict(address=""), "tunnel address"),
            "bad address": (dict(address="10.0.0.300/32"), "does not appear"),
            "address with a line": (dict(address="10.0.0.2/32\nPostUp = id"), "does not appear"),
            "dns": (dict(dns="dns.example"), "does not appear"),
            "mtu": (dict(mtu="100"), "mtu must be between"),
            "mtu text": (dict(mtu="big"), "invalid literal"),
            "keepalive": (dict(keepalive="70000"), "keepalive must be between"),
            "server key": (dict(peer_public_key=""), "server's public key"),
            "server key bad": (dict(peer_public_key="abc"), "server's public key"),
            "psk": (dict(preshared_key="abc"), "preshared key"),
            "endpoint": (dict(endpoint="vpn.example.com"), "vpn.example.com:51820"),
            "endpoint port": (dict(endpoint="vpn.example.com:0"), "vpn.example.com:51820"),
            "endpoint big port": (dict(endpoint="vpn.example.com:70000"), "vpn.example.com:51820"),
            "no networks": (dict(allowed_ips=""), "List the networks"),
            "everything as networks": (dict(allowed_ips="0.0.0.0/0"), "All internet traffic"),
            "own LAN": (dict(allowed_ips="192.168.0.0/16"), "overlaps this NAS's own network 192.168.1.0/24"),
            "own IPv6 LAN": (dict(allowed_ips="2001:db8::/32"), "overlaps"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what):
                r, err = self.clean(**over)
                self.assertIsNone(r)
                self.assertIn(why, err)

    def test_all_traffic(self):
        r, err = self.clean(mode="all", allowed_ips="ignored", killswitch=True)
        self.assertIsNone(err)
        self.assertEqual((r["allowed_ips"], r["killswitch"]), ("", 1))
        r, _ = self.clean(mode="networks", killswitch=True)
        self.assertEqual(r["killswitch"], 0, "the kill switch is for all-traffic connections only")

    def test_one_all_traffic_connection(self):
        r, _ = self.clean(mode="all")
        with support.db.get_db() as conn:
            rid = conn.execute(f"INSERT INTO wg_remotes ({', '.join(r)}) VALUES ({', '.join('?' * len(r))})",
                               tuple(r.values())).lastrowid
        _, err = self.clean(name="Second", interface="wg-two", mode="all")
        self.assertIn("already sends all internet traffic", err)
        self.assertIsNone(self.clean(name="Second", interface="wg-two", mode="all", enabled=False)[1],
                          "a second one may be saved switched off")
        self.assertIsNone(wg._clean_remote(self.form(mode="all"), rid, r)[1], "editing the same one")

    def test_interface_names_shared_with_server_tunnels(self):
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO wg_tunnels (name, interface, private_key, public_key, address) "
                         "VALUES ('srv', 'wg0', 'k', 'k', '10.8.0.1/24')")
        _, err = self.clean(interface="wg0")
        self.assertIn("already used", err)
        self.assertIn("already used", wg._check_iface("wg0", "wg_tunnels", None))
        with support.db.get_db() as conn:
            tid = conn.execute("SELECT id FROM wg_tunnels").fetchone()[0]
        self.assertIsNone(wg._check_iface("wg0", "wg_tunnels", tid), "a tunnel keeps its own name")

    def test_keys_kept_when_editing(self):
        old = {"private_key": "OLDPRIV", "public_key": "OLDPUB"}
        r, _ = wg._clean_remote(self.form(), None, old)
        self.assertEqual((r["private_key"], r["public_key"]), ("OLDPRIV", "OLDPUB"))
        r, _ = wg._clean_remote(self.form(private_key=K1), None, old)
        self.assertEqual(r["private_key"], K1, "a pasted key replaces the old one")


class ConnectionConfig(unittest.TestCase):
    BASE = {"name": "Office", "mode": "networks", "private_key": K1, "address": "10.0.0.2/32", "mtu": None,
            "dns": "", "killswitch": 0, "peer_public_key": K2, "preshared_key": "",
            "endpoint": "vpn.example.com:51820", "allowed_ips": "10.0.0.0/24", "keepalive": 25}

    def test_networks(self):
        text = wg._build_remote_config(self.BASE)
        self.assertEqual(text, f"[Interface]\nPrivateKey = {K1}\nAddress = 10.0.0.2/32\n\n[Peer]\n# Office\n"
                               f"PublicKey = {K2}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.0.0.0/24\n"
                               f"PersistentKeepalive = 25\n")

    def test_all_traffic_with_kill_switch_and_dns(self):
        text = wg._build_remote_config({**self.BASE, "mode": "all", "killswitch": 1, "dns": "10.0.0.1, fd00::1",
                                        "mtu": 1380, "preshared_key": K3, "keepalive": 0})
        h = wg.CLIENT_HELPER
        for line in (f"MTU = 1380", f"FwMark = {wg.FWMARK}", f"PreUp = {h} killswitch-on %i {wg.FWMARK}",
                     f"PostUp = {h} reply-on %i {wg.FWMARK}", f"PostDown = {h} reply-off %i",
                     f"PostUp = {h} dns-up %i 10.0.0.1 fd00::1", f"PreDown = {h} dns-down %i",
                     f"PresharedKey = {K3}", "AllowedIPs = 0.0.0.0/0, ::/0"):
            self.assertIn(line + "\n", text)
        self.assertNotIn("PersistentKeepalive", text)
        self.assertLess(text.index("killswitch-on"), text.index("reply-on"))

    def test_only_our_helper_runs(self):
        """Every command in a connection's config is ThothNAS's own helper."""
        text = wg._build_remote_config({**self.BASE, "mode": "all", "killswitch": 1, "dns": "10.0.0.1"})
        for line in text.splitlines():
            if line.split(" = ")[0] in ("PreUp", "PostUp", "PreDown", "PostDown"):
                self.assertTrue(line.split(" = ", 1)[1].startswith(wg.CLIENT_HELPER + " "), line)


class ConnectionRoutes(Connections):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.dir = support.scratch("wg-")
        self.runs = []
        self.up = set()

        def run(*cmd):
            self.runs.append(cmd)
            return 0, ""
        for p in (mock.patch.object(wg, "WG_DIR", self.dir), mock.patch.object(wg, "_run", side_effect=run),
                  mock.patch.object(wg, "_is_up", side_effect=lambda i: i in self.up),
                  mock.patch.object(wg, "_start", return_value=(0, "")),
                  mock.patch.object(wg, "_stop", return_value=(0, "")),
                  mock.patch.object(wg, "_remove_remote", return_value="")):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((wg.wireguard_bp, "/wireguard")))

    def test_create_writes_a_private_config(self):
        r = self.c.post("/wireguard/api/remotes", json=self.form())
        self.assertEqual(r.status_code, 200, r.get_json())
        path = os.path.join(self.dir, "wg-office.conf")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, "it holds the private key")
        with open(path) as f:
            self.assertIn("AllowedIPs = 10.0.0.0/24", f.read())
        self.assertIn(("systemctl", "enable", wg._unit("wg-office")), self.runs)
        listed = self.c.get("/wireguard/api/remotes").get_json()
        self.assertNotIn("private_key", listed[0], "never sent to the browser")

    def test_refused_and_missing(self):
        self.assertEqual(self.c.post("/wireguard/api/remotes", json=self.form(endpoint="x")).status_code, 400)
        self.assertEqual(self.c.put("/wireguard/api/remotes/999", json=self.form()).status_code, 404)
        self.assertEqual(self.c.delete("/wireguard/api/remotes/999").status_code, 404)
        self.assertEqual(self.c.get("/wireguard/api/remotes/999/config").status_code, 404)
        self.assertEqual(self.c.post("/wireguard/api/remotes/999/command", json={"command": "up"}).status_code, 404)

    def test_kill_switch_follows_the_setting(self):
        self.c.post("/wireguard/api/remotes", json=self.form(mode="all", killswitch=True))
        self.assertIn((wg.CLIENT_HELPER, "killswitch-on", "wg-office", str(wg.FWMARK)), self.runs)
        rid = self.c.get("/wireguard/api/remotes").get_json()[0]["id"]
        self.runs.clear()
        self.c.put(f"/wireguard/api/remotes/{rid}", json=self.form(mode="all", killswitch=False))
        self.assertIn((wg.CLIENT_HELPER, "killswitch-off", "wg-office"), self.runs)

    def test_commands(self):
        self.c.post("/wireguard/api/remotes", json=self.form(mode="all"))
        self.c.post("/wireguard/api/remotes", json=self.form(name="Two", interface="wg-two", mode="all",
                                                              enabled=False))
        ids = {r["name"]: r["id"] for r in self.c.get("/wireguard/api/remotes").get_json()}
        self.assertEqual(self.c.post(f"/wireguard/api/remotes/{ids['Office']}/command",
                                     json={"command": "reboot"}).status_code, 400)
        self.up.add("wg-office")
        r = self.c.post(f"/wireguard/api/remotes/{ids['Two']}/command", json={"command": "up"})
        self.assertEqual(r.status_code, 409, "two all-traffic tunnels would fight over the routes")
        self.up.clear()
        self.assertEqual(self.c.post(f"/wireguard/api/remotes/{ids['Two']}/command",
                                     json={"command": "up"}).status_code, 200)

    def test_parse_route(self):
        r = self.c.post("/wireguard/api/remotes/parse", json={"config": PROVIDER})
        self.assertEqual(r.get_json()["fields"]["endpoint"], "198.51.100.7:51820")
        self.assertEqual(self.c.post("/wireguard/api/remotes/parse", json={"config": "nope"}).status_code, 400)
        self.assertEqual(self.c.post("/wireguard/api/remotes/parse", json={}).status_code, 400)

    def test_status(self):
        dump = "priv\tpub\t51820\toff\npeer\tpsk\t1.2.3.4:51820\t10.0.0.0/24\t1700000000\t1234\t5678\t25\n"
        with mock.patch.object(wg, "_run", return_value=(0, dump)):
            self.assertEqual(wg._remote_status("wg0"), {"active": True, "handshake": 1700000000, "rx": 1234,
                                                        "tx": 5678})
        with mock.patch.object(wg, "_run", return_value=(1, "")):
            self.assertEqual(wg._remote_status("wg0"), {"active": False})



class ServerTunnels(unittest.TestCase):
    """_clean_tunnel and _clean_client, and the tunnel and client routes."""

    def setUp(self):
        support.clear("wg_remotes", "wg_clients", "wg_tunnels")
        support.installed(self)
        for p in (mock.patch.object(wg, "_key_pair", side_effect=lambda priv: (priv or K1, K2, "")),
                  mock.patch.object(wg, "_wg_genpsk", return_value=K3)):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((wg.wireguard_bp, "/wireguard")))

    def tunnel(self, **over):
        d = {"name": "Home", "interface": "wg0", "address": "10.8.0.1/24, fd08::1/64", "listen_port": 51820,
             "dns": "10.8.0.1", "mtu": 1420}
        d.update(over)
        return d

    def add_tunnel(self, **over):
        r = self.c.post("/wireguard/api/tunnels", json=self.tunnel(**over))
        self.assertEqual(r.status_code, 200, r.get_json())
        with support.db.get_db() as conn:
            return conn.execute("SELECT id FROM wg_tunnels ORDER BY id DESC").fetchone()["id"]

    def client(self, tid, **over):
        d = {"name": "phone", "tunnel_id": str(tid), "address": "10.8.0.2", "endpoint": "nas.example.com:51820",
             "dns": "", "allowed_ips": ""}
        d.update(over)
        return d

    def test_tunnel_good(self):
        t, err = wg._clean_tunnel(self.tunnel(listen_port=0, mtu=0, dns=" 1.1.1.1  9.9.9.9", post_up="echo hi"))
        self.assertIsNone(err)
        self.assertEqual((t["listen_port"], t["mtu"], t["dns"], t["address"]),
                         (51820, None, "1.1.1.1, 9.9.9.9", "10.8.0.1/24, fd08::1/64"),
                         "blank number fields send 0")
        self.assertEqual(t["post_up"], "echo hi")

    def test_tunnel_refused(self):
        self.add_tunnel()
        cases = {
            "name": ({"name": ""}, "name"),
            "name newline": ({"name": "x\nPostUp = id"}, "name"),
            "interface": ({"interface": "wg 1"}, "Interface names"),
            "interface taken": ({"interface": "wg0"}, "already used"),
            "no address": ({"address": ""}, "address is needed"),
            "bad address": ({"address": "10.8.0.300/24"}, "10.8.0.300"),
            "address injection": ({"address": "10.9.0.1/24\nPostUp = id"}, "does not appear"),
            "single address": ({"address": "10.9.0.1/32"}, "network size"),
            "two IPv4": ({"address": "10.9.0.1/24, 10.10.0.1/24"}, "at most one"),
            "overlap": ({"address": "10.8.0.129/25"}, "overlaps"),
            "port": ({"listen_port": 70000}, "between 1 and 65535"),
            "port word": ({"listen_port": "x"}, "is a number"),
            "port taken": ({}, "already used by the tunnel"),
            "mtu": ({"mtu": 100}, "between 1280 and 9000"),
            "dns": ({"dns": "1.1.1.1\nPostUp = id"}, "does not appear"),
            "post up newline": ({"post_up": "a\nPostDown = b"}, "one line"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what):
                d = self.tunnel(interface="wg1", address="10.9.0.1/24", listen_port=51821)
                d.update(over)
                if what == "port taken":
                    d["listen_port"] = 51820
                r = self.c.post("/wireguard/api/tunnels", json=d)
                self.assertEqual(r.status_code, 400, what)
                self.assertIn(why, r.get_json()["error"])

    def test_tunnel_update(self):
        tid = self.add_tunnel()
        self.assertEqual(self.c.put("/wireguard/api/tunnels/999", json=self.tunnel()).status_code, 404)
        self.assertEqual(self.c.put(f"/wireguard/api/tunnels/{tid}", json={"name": "x"}).status_code, 400,
                         "a partial form no longer writes empty fields")
        self.assertEqual(self.c.put(f"/wireguard/api/tunnels/{tid}", json=self.tunnel(mtu=1380)).status_code, 200,
                         "its own interface and port aren't a clash")
        self.c.post("/wireguard/api/clients", json=self.client(tid, address="10.8.0.200"))
        r = self.c.put(f"/wireguard/api/tunnels/{tid}", json=self.tunnel(address="10.8.0.1/25"))
        self.assertEqual(r.status_code, 400)
        self.assertIn("outside the tunnel's network", r.get_json()["error"])

    def on_system(self, up=("wg0",)):
        """wg0 applied and running: its files in a scratch folder, commands recorded."""
        self.dir, self.runs, self.up = support.scratch("wg-"), [], set(up)

        def run(*cmd):
            self.runs.append(cmd)
            if cmd[:2] == ("systemctl", "stop") and not self.stuck:
                self.up.clear()
            return (1, "busy") if self.stuck else (0, "")
        self.stuck = False
        for p in (mock.patch.object(wg, "WG_DIR", self.dir), mock.patch.object(wg, "_run", side_effect=run),
                  mock.patch.object(wg, "_is_up", side_effect=lambda i: i in self.up)):
            p.start()
            self.addCleanup(p.stop)

    def apply(self, tid):
        with support.db.get_db() as conn:
            t = dict(conn.execute("SELECT * FROM wg_tunnels WHERE id = ?", (tid,)).fetchone())
            cl = [dict(c) for c in conn.execute("SELECT * FROM wg_clients WHERE tunnel_id = ?", (tid,))]
        self.path = os.path.join(self.dir, f"{t['interface']}.conf")
        with open(self.path, "w") as f:
            f.write(wg._build_server_config(t, cl))

    def test_deleted_client_is_cut_off(self):
        """Without pressing Apply, and leaving what else waits for it alone."""
        self.on_system()
        tid = self.add_tunnel()
        for name, addr, k in (("lost", "10.8.0.2", K1), ("kept", "10.8.0.3", K3)):
            self.c.post("/wireguard/api/clients", json=self.client(tid, name=name, address=addr))
            with support.db.get_db() as conn:
                conn.execute("UPDATE wg_clients SET public_key = ? WHERE name = ?", (k, name))
        self.apply(tid)
        with support.db.get_db() as conn:
            conn.execute("UPDATE wg_tunnels SET mtu = 1300")
            cid = conn.execute("SELECT id FROM wg_clients WHERE name = 'lost'").fetchone()["id"]
        self.stuck = True
        self.assertEqual(self.c.delete(f"/wireguard/api/clients/{cid}").status_code, 500)
        self.assertEqual(len(self.c.get("/wireguard/api/clients").get_json()), 2, "still listed while it can connect")
        self.stuck = False
        self.assertEqual(self.c.delete(f"/wireguard/api/clients/{cid}").status_code, 200)
        self.assertIn(("wg", "set", "wg0", "peer", K1, "remove"), self.runs)
        with open(self.path) as f:
            text = f.read()
        self.assertNotIn("# lost", text)
        self.assertIn("# kept", text)
        self.assertIn("MTU = 1420", text, "other changes wait for Apply")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(self.c.delete(f"/wireguard/api/clients/{cid}").status_code, 404)

    def test_no_client_without_its_preshared_key(self):
        tid = self.add_tunnel()
        with mock.patch.object(wg, "_wg_genpsk", return_value=""):
            self.assertEqual(self.c.post("/wireguard/api/clients", json=self.client(tid)).status_code, 500)
            self.assertEqual(self.c.get("/wireguard/api/clients").get_json(), [])
            self.assertEqual(self.c.post("/wireguard/api/clients", json=self.client(tid, use_psk=False)).status_code,
                             200, "it wasn't asked for")

    def test_deleted_tunnel_is_taken_down(self):
        self.on_system()
        tid = self.add_tunnel()
        self.apply(tid)
        self.stuck = True
        r = self.c.delete(f"/wireguard/api/tunnels/{tid}")
        self.assertEqual((r.status_code, "busy" in r.get_json()["error"]), (500, True))
        self.assertTrue(os.path.exists(self.path), "wg-quick needs it to try again")
        with support.db.get_db() as conn:
            self.assertTrue(conn.execute("SELECT 1 FROM wg_tunnels").fetchone(), "still listed while it's up")
        self.stuck = False
        self.assertEqual(self.c.delete(f"/wireguard/api/tunnels/{tid}").status_code, 200)
        self.assertEqual(self.up, set())
        self.assertIn(("systemctl", "disable", wg._unit("wg0")), self.runs)
        self.assertFalse(os.path.exists(self.path), "its keys are gone")
        self.assertEqual(self.c.delete(f"/wireguard/api/tunnels/{tid}").status_code, 404)

    def test_renamed_tunnel_leaves_nothing_running(self):
        self.on_system()
        tid = self.add_tunnel()
        self.apply(tid)
        self.assertEqual(self.c.put(f"/wireguard/api/tunnels/{tid}", json=self.tunnel(mtu=1300)).status_code, 200)
        self.assertEqual(self.up, {"wg0"}, "other changes don't stop it")
        self.assertEqual(self.c.put(f"/wireguard/api/tunnels/{tid}", json=self.tunnel(interface="wg5")).status_code, 200)
        self.assertEqual(self.up, set())
        self.assertFalse(os.path.exists(self.path))

    def test_never_applied(self):
        """Nothing of it is on the system, so nothing is run."""
        self.on_system(up=())
        tid = self.add_tunnel()
        self.c.post("/wireguard/api/clients", json=self.client(tid))
        cid = self.c.get("/wireguard/api/clients").get_json()[0]["id"]
        self.assertEqual(self.c.delete(f"/wireguard/api/clients/{cid}").status_code, 200)
        self.assertEqual(self.c.delete(f"/wireguard/api/tunnels/{tid}").status_code, 200)
        self.assertEqual(self.runs, [])

    def test_client_good(self):
        tid = self.add_tunnel()
        r = self.c.post("/wireguard/api/clients", json=self.client(tid, address="10.8.0.2/32, fd08::2",
                                                                   keepalive=0))
        self.assertEqual(r.status_code, 200, r.get_json())
        c = self.c.get("/wireguard/api/clients").get_json()[0]
        self.assertEqual((c["address"], c["allowed_ips"], c["keepalive"], c["preshared_key"]),
                         ("10.8.0.2, fd08::2", "0.0.0.0/0, ::/0", 0, K3))
        self.assertEqual(wg._clean_client(self.client(tid, address="10.8.0.3/24"))[0]["address"], "10.8.0.3",
                         "the tunnel's own prefix is taken and dropped")
        config = self.c.get(f"/wireguard/api/tunnels/{tid}/config").get_json()["config"]
        self.assertIn("AllowedIPs = 10.8.0.2/32, fd08::2/128", config)

    def test_client_refused(self):
        tid = self.add_tunnel()
        self.c.post("/wireguard/api/clients", json=self.client(tid))
        cases = {
            "name": ({"name": " "}, "name"),
            "name newline": ({"name": "x\n[Peer]"}, "name"),
            "tunnel": ({"tunnel_id": "999"}, "doesn't exist"),
            "no tunnel": ({"tunnel_id": ""}, "Choose the tunnel"),
            "no address": ({"address": ""}, "address in the tunnel is needed"),
            "outside": ({"address": "10.9.0.2"}, "isn't in the tunnel's network"),
            "IPv6 outside": ({"address": "fd09::2"}, "isn't in the tunnel's network"),
            "server's own": ({"address": "10.8.0.1"}, "server's own address"),
            "network address": ({"address": "10.8.0.0"}, "can't be used"),
            "broadcast": ({"address": "10.8.0.255"}, "can't be used"),
            "a network": ({"address": "10.8.0.4/30"}, "one address"),
            "twice": ({"address": "10.8.0.5, 10.8.0.5"}, "twice"),
            "two IPv4": ({"address": "10.8.0.5, 10.8.0.6"}, "at most one"),
            "taken": ({"address": "10.8.0.2"}, "already used by the client"),
            "endpoint": ({"endpoint": "nas.example.com"}, "should look like"),
            "endpoint injection": ({"endpoint": "nas:1\nPostUp = id"}, "should look like"),
            "allowed": ({"allowed_ips": "everything"}, "does not appear"),
            "dns": ({"dns": "dns.example"}, "does not appear"),
            "keepalive": ({"keepalive": 99999}, "between 0 and 65535"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what):
                r = self.c.post("/wireguard/api/clients", json=self.client(tid, **{"name": "other", "address": "10.8.0.9",
                                                                                **over}))
                self.assertEqual(r.status_code, 400, what)
                self.assertIn(why, r.get_json()["error"])

    def test_client_update(self):
        tid = self.add_tunnel()
        self.c.post("/wireguard/api/clients", json=self.client(tid))
        self.c.post("/wireguard/api/clients", json=self.client(tid, name="laptop", address="10.8.0.3"))
        ids = {c["name"]: c["id"] for c in self.c.get("/wireguard/api/clients").get_json()}
        self.assertEqual(self.c.put("/wireguard/api/clients/999", json=self.client(tid)).status_code, 404)
        self.assertEqual(self.c.put(f"/wireguard/api/clients/{ids['phone']}", json=self.client(tid)).status_code,
                         200, "its own address isn't a clash")
        r = self.c.put(f"/wireguard/api/clients/{ids['phone']}", json=self.client(tid, address="10.8.0.3"))
        self.assertEqual(r.status_code, 400)
        other = self.add_tunnel(name="Other", interface="wg1", address="10.9.0.1/24", listen_port=51821)
        r = self.c.put(f"/wireguard/api/clients/{ids['phone']}", json=self.client(other, address="10.9.0.2"))
        self.assertEqual(r.status_code, 400, "a client stays in its tunnel")


if __name__ == "__main__":
    unittest.main()
