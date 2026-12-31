#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Network › Dynamic DNS (modules/ddns.py): what each provider
is sent, when a name is updated (only on a change, again after a week, later
after a failure, never again after a refusal until it's saved), finding the
public address, and what the page accepts and shows. The providers are
faked; nothing goes out. Runs without root:

    python3 tests/test_ddns.py
"""

import json
import unittest
import urllib.parse
from unittest import mock

import support

from modules import ddns

TOKEN = "8f1e2d3c-4b5a-6978-8f9e-0a1b2c3d4e5f"


class Web:
    """A fake for ddns._get: answers by URL prefix, records the calls."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, url, headers=None, data=None, method=None, timeout=None):
        self.calls.append({"url": url, "headers": headers or {}, "data": data, "method": method})
        for prefix, answer in self.answers.items():
            if url.startswith(prefix):
                if callable(answer):
                    answer = answer(url, data, method)
                if isinstance(answer, Exception):
                    raise answer
                return 200, answer
        raise AssertionError(f"unexpected request: {url}")

    def query(self, i=-1):
        return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.calls[i]["url"]).query))


def host(**kw):
    h = {"id": 1, "provider": "duckdns", "hostname": "mynas.duckdns.org", "username": "", "secret": TOKEN,
         "server": "", "domain": "", "ipv4": 1, "ipv6": "", "enabled": 1, "comment": "", "last_ip4": "",
         "last_ip6": "", "last_ok": 0, "fail_count": 0, "next_try": 0, "stopped": 0}
    h.update(kw)
    return h


class Providers(unittest.TestCase):
    def test_duckdns(self):
        web = Web({"https://www.duckdns.org/update": "OK"})
        self.assertEqual(ddns.send_update(host(), "203.0.113.5", "2001:db8::5", web), "OK")
        self.assertEqual(web.query(), {"domains": "mynas", "token": TOKEN, "ip": "203.0.113.5",
                                       "ipv6": "2001:db8::5"})
        with self.assertRaises(ddns.HardError):
            ddns.send_update(host(), "203.0.113.5", None, Web({"https://www.duckdns.org/": "KO"}))

    def test_dyndns2_styles(self):
        web = Web({"https://dynupdate.no-ip.com/nic/update": "good 203.0.113.5"})
        ddns.send_update(host(provider="noip", username="me", secret="pw"), "203.0.113.5", "2001:db8::5", web)
        self.assertEqual(web.query()["myip"], "203.0.113.5,2001:db8::5")
        self.assertEqual(web.calls[-1]["headers"]["Authorization"], "Basic bWU6cHc=")
        web = Web({"https://api.dynu.com/nic/update": "nochg"})
        ddns.send_update(host(provider="dynu", username="me", secret="pw"), "203.0.113.5", "2001:db8::5", web)
        self.assertEqual((web.query()["myip"], web.query()["myipv6"]), ("203.0.113.5", "2001:db8::5"))
        web = Web({"https://update.dedyn.io/": "good"})
        ddns.send_update(host(provider="desec", hostname="nas.dedyn.io", secret="t"), "203.0.113.5", None, web)
        self.assertEqual(web.calls[-1]["headers"]["Authorization"],
                         "Basic " + __import__("base64").b64encode(b"nas.dedyn.io:t").decode(), "deSEC: the name is the user")
        web = Web({"https://dyn.example.com/nic/update": "good"})
        ddns.send_update(host(provider="dyndns2", server="dyn.example.com", username="u", secret="p"),
                         "203.0.113.5", None, web)
        self.assertEqual(web.query()["hostname"], "mynas.duckdns.org")

    def test_dyndns2_answers(self):
        h = host(provider="dynu", username="me", secret="pw")
        for answer, error in (("badauth", ddns.HardError), ("nohost", ddns.HardError), ("abuse", ddns.HardError),
                              ("911", RuntimeError), ("dnserr", RuntimeError)):
            with self.subTest(answer), self.assertRaises(error):
                ddns.send_update(h, "203.0.113.5", None, Web({"https://api.dynu.com/": answer}))

    def test_cloudflare(self):
        records = {"A": [{"id": "r1", "content": "198.51.100.1"}], "AAAA": []}

        def api(url, data, method):
            path = url[len("https://api.cloudflare.com/client/v4"):]
            if path.startswith("/zones?"):
                name = dict(urllib.parse.parse_qsl(path.split("?", 1)[1]))["name"]
                return json.dumps({"success": True, "result": [{"id": "z1"}] if name == "example.com" else []})
            if "/dns_records?" in path:
                rtype = dict(urllib.parse.parse_qsl(path.split("?", 1)[1]))["type"]
                return json.dumps({"success": True, "result": records[rtype]})
            return json.dumps({"success": True, "result": {}})
        web = Web({"https://api.cloudflare.com/": api})
        h = host(provider="cloudflare", hostname="nas.home.example.com", secret="cf-token")
        out = ddns.send_update(h, "203.0.113.5", "2001:db8::5", web)
        self.assertEqual(out, "A set to 203.0.113.5, AAAA 2001:db8::5 created")
        self.assertEqual(web.calls[0]["headers"]["Authorization"], "Bearer cf-token")
        patch = next(c for c in web.calls if c["method"] == "PATCH")
        self.assertTrue(patch["url"].endswith("/zones/z1/dns_records/r1"))
        self.assertEqual(json.loads(patch["data"]), {"content": "203.0.113.5"}, "its proxy setting is kept")
        post = next(c for c in web.calls if c["method"] == "POST")
        self.assertEqual(json.loads(post["data"])["proxied"], False)

    def test_namecheap_and_url(self):
        web = Web({"https://dynamicdns.park-your-domain.com/": "<ErrCount>0</ErrCount>"})
        ddns.send_update(host(provider="namecheap", hostname="nas.example.com", domain="example.com", secret="s"),
                         "203.0.113.5", None, web)
        self.assertEqual((web.query()["host"], web.query()["domain"]), ("nas", "example.com"))
        ddns.send_update(host(provider="namecheap", hostname="example.com", domain="example.com", secret="s"),
                         "203.0.113.5", None, web)
        self.assertEqual(web.query()["host"], "@")
        web = Web({"https://u.example/": "done"})
        ddns.send_update(host(provider="url", secret="https://u.example/?a={ip4}&h={hostname}"), "203.0.113.5",
                         None, web)
        self.assertEqual(web.calls[-1]["url"], "https://u.example/?a=203.0.113.5&h=mynas.duckdns.org")


class Addresses(unittest.TestCase):
    def test_web_address(self):
        web = Web({"https://ipv4.icanhazip.com": "192.168.1.5\n", "https://api.ipify.org": "93.184.216.34"})
        self.assertEqual(ddns.web_address(4, web), "93.184.216.34", "a private answer is skipped")
        web = Web({"https://ipv6.icanhazip.com": OSError("no route"), "https://api6.ipify.org": "93.184.216.34"})
        self.assertIsNone(ddns.web_address(6, web), "an IPv4 answer to the IPv6 lookup isn't taken")

    def test_interface_ipv6(self):
        links = [{"ifname": "docker0", "addr_info": [{"local": "2a00:1450:4001::d"}]},
                 {"ifname": "eth0", "addr_info": [
                     {"local": "2a00:1450:4001::aaaa", "temporary": True},
                     {"local": "fd00::1"},
                     {"local": "2a00:1450:4001::1", "dynamic": True, "mngtmpaddr": True}]}]
        run = support.FakeRun({"ip": (0, json.dumps(links), "")})
        self.assertEqual(ddns.interface_ipv6(run), "2a00:1450:4001::1")


class Updates(unittest.TestCase):
    def setUp(self):
        support.clear("ddns_hosts", "notify_state")
        self.id = ddns.save_row("ddns_hosts", None, {k: v for k, v in host().items() if k != "id"})
        self.ok = Web({"https://www.duckdns.org/": "OK"})

    def row(self):
        return ddns.get_row("ddns_hosts", self.id)

    def test_only_on_change_and_weekly(self):
        addrs, now = {4: "203.0.113.5"}, 1_000_000
        self.assertEqual(ddns.update_host(self.row(), addrs, now=now, get=self.ok), "updated")
        self.assertEqual(self.row()["last_ip4"], "203.0.113.5")
        self.assertEqual(ddns.update_host(self.row(), addrs, now=now + 300, get=self.ok), "")
        self.assertEqual(ddns.update_host(self.row(), {4: "203.0.113.6"}, now=now + 600, get=self.ok), "updated")
        self.assertEqual(ddns.update_host(self.row(), {4: "203.0.113.6"}, now=now + 600 + ddns.REFRESH_AFTER,
                                          get=self.ok), "updated", "told again after a week")
        self.assertEqual(len(self.ok.calls), 3)

    def test_backoff_after_failure(self):
        down = Web({"https://www.duckdns.org/": OSError("timed out")})
        now = 1_000_000
        self.assertTrue(ddns.update_host(self.row(), {4: "203.0.113.5"}, now=now, get=down).startswith("failed"))
        self.assertEqual(self.row()["next_try"], now + ddns.CHECK_EVERY)
        self.assertEqual(ddns.update_host(self.row(), {4: "203.0.113.5"}, now=now + 60, get=down), "",
                         "not before its time")
        ddns.update_host(self.row(), {4: "203.0.113.5"}, now=now + ddns.CHECK_EVERY, get=down)
        self.assertEqual(self.row()["next_try"], now + 3 * ddns.CHECK_EVERY, "twice as long")
        self.assertEqual(ddns.update_host(self.row(), {4: "203.0.113.5"}, now=now + 4000, get=self.ok), "updated")
        self.assertEqual(self.row()["fail_count"], 0)

    def test_stops_after_refusal(self):
        bad = Web({"https://www.duckdns.org/": "KO"})
        self.assertTrue(ddns.update_host(self.row(), {4: "203.0.113.5"}, get=bad).startswith("stopped"))
        self.assertEqual(ddns.update_host(self.row(), {4: "203.0.113.9"}, get=bad), "", "not asked again")
        self.assertEqual(len(bad.calls), 1)
        self.assertEqual(ddns.update_host(self.row(), {4: "203.0.113.9"}, force=True, get=self.ok), "updated",
                         "Update now still asks")

    def test_no_address(self):
        self.assertEqual(ddns.update_host(self.row(), {4: None}, get=self.ok), "no address")
        self.assertEqual(self.ok.calls, [])


class Page(unittest.TestCase):
    def setUp(self):
        support.clear("ddns_hosts", "notify_state")
        p = mock.patch.object(ddns, "is_admin", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((ddns.ddns_bp, "/ddns")))

    def test_secret_kept_and_hidden(self):
        r = self.c.post("/ddns/api/hosts", json={"provider": "duckdns", "hostname": "MyNAS.duckdns.org.",
                                                  "secret": TOKEN})
        self.assertEqual(r.status_code, 200, r.get_json())
        hid = r.get_json()["id"]
        st = self.c.get("/ddns/api/state").get_json()
        self.assertNotIn("secret", st["hosts"][0])
        self.assertTrue(st["hosts"][0]["has_secret"])
        self.assertEqual(st["hosts"][0]["hostname"], "mynas.duckdns.org")
        self.assertNotIn(TOKEN, json.dumps(st))
        r = self.c.put(f"/ddns/api/hosts/{hid}", json={"provider": "duckdns", "hostname": "mynas.duckdns.org",
                                                        "comment": "home"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(ddns.get_row("ddns_hosts", hid)["secret"], TOKEN, "an empty field keeps it")

    def test_role_reenters_secret_for_another_name(self):
        """Someone with a role can't aim the stored secret (a Cloudflare token
        an administrator entered) at another name without knowing it."""
        hid = self.c.post("/ddns/api/hosts", json={"provider": "cloudflare", "hostname": "nas.example.com",
                                                    "secret": "cf-token"}).get_json()["id"]
        with mock.patch.object(ddns, "is_admin", return_value=False):
            r = self.c.put(f"/ddns/api/hosts/{hid}", json={"provider": "cloudflare", "hostname": "mail.example.com"})
            self.assertEqual(r.status_code, 400)
            self.assertIn("again", r.get_json()["error"])
            self.assertEqual(ddns.get_row("ddns_hosts", hid)["hostname"], "nas.example.com")
            r = self.c.put(f"/ddns/api/hosts/{hid}", json={"provider": "cloudflare", "hostname": "nas.example.com",
                                                            "comment": "same name"})
            self.assertEqual(r.status_code, 200, "the same name keeps it")
            r = self.c.put(f"/ddns/api/hosts/{hid}", json={"provider": "cloudflare", "hostname": "mail.example.com",
                                                            "secret": "their-own-token"})
            self.assertEqual(r.status_code, 200, "with a secret of their own")
        r = self.c.put(f"/ddns/api/hosts/{hid}", json={"provider": "cloudflare", "hostname": "www.example.com"})
        self.assertEqual(r.status_code, 200, "an administrator may")
        self.assertEqual(ddns.get_row("ddns_hosts", hid)["secret"], "their-own-token")

    def test_saving_starts_again(self):
        hid = ddns.save_row("ddns_hosts", None, {**{k: v for k, v in host().items() if k != "id"}, "stopped": 1,
                                                 "fail_count": 4})
        self.c.put(f"/ddns/api/hosts/{hid}", json={"provider": "duckdns", "hostname": "mynas.duckdns.org"})
        self.assertEqual((ddns.get_row("ddns_hosts", hid)["stopped"], ddns.get_row("ddns_hosts", hid)["fail_count"]),
                         (0, 0))

    def test_refused(self):
        base = {"provider": "dyndns2", "hostname": "nas.example.com", "server": "dyn.example.com", "username": "u",
                "secret": "p"}
        for body, why in (({"provider": "nope"}, "provider"), ({"hostname": "nas"}, "full name"),
                          ({"hostname": "nas.example.com\nx"}, "full name"), ({"server": "a b"}, "update server"),
                          ({"username": ""}, "user name"), ({"secret": "a\nb"}, "password"),
                          ({"ipv4": False}, "or both"), ({"ipv6": "router"}, "IPv6"),
                          ({"provider": "duckdns", "secret": "abc"}, "DuckDNS token"),
                          ({"provider": "url", "secret": "ftp://x"}, "https://"),
                          ({"provider": "namecheap", "domain": "other.com"}, "end of the name")):
            with self.subTest(body):
                r = self.c.post("/ddns/api/hosts", json={**base, **body})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why.lower(), r.get_json()["error"].lower())

    def test_custom_addresses_for_administrators(self):
        """Someone with a role can't make the NAS call an address they typed."""
        hid = self.c.post("/ddns/api/hosts", json={"provider": "url", "hostname": "x.example.com",
                                                    "secret": "https://h.example/{ip4}"}).get_json()["id"]
        with mock.patch.object(ddns, "is_admin", return_value=False):
            for body in ({"provider": "url", "hostname": "y.example.com", "secret": "http://127.0.0.1:2375/x"},
                         {"provider": "dyndns2", "hostname": "y.example.com", "server": "192.168.1.1",
                          "username": "u", "secret": "p"}):
                self.assertEqual(self.c.post("/ddns/api/hosts", json=body).status_code, 403)
            self.assertEqual(self.c.put(f"/ddns/api/hosts/{hid}", json={"provider": "duckdns",
                             "hostname": "x.duckdns.org", "secret": TOKEN}).status_code, 403, "nor change one")
            self.assertEqual(self.c.delete(f"/ddns/api/hosts/{hid}").status_code, 403)
            st = self.c.get("/ddns/api/state").get_json()
            self.assertNotIn("url", st["providers"])
            r = self.c.post("/ddns/api/hosts", json={"provider": "duckdns", "hostname": "z.duckdns.org", "secret": TOKEN})
            self.assertEqual(r.status_code, 200, "the named providers are fine")

    def test_update_now(self):
        hid = self.c.post("/ddns/api/hosts", json={"provider": "duckdns", "hostname": "x.duckdns.org",
                                                    "secret": TOKEN}).get_json()["id"]
        web = Web({"https://ipv4.icanhazip.com": "93.184.216.34", "https://www.duckdns.org/": "KO"})
        real = ddns.update_all
        with mock.patch.object(ddns, "update_all", lambda force_id=None: real(force_id, get=web)):
            r = self.c.post(f"/ddns/api/hosts/{hid}/update")
        self.assertEqual(r.status_code, 502)
        self.assertIn("DuckDNS refused", r.get_json()["error"])


if __name__ == "__main__":
    unittest.main()
