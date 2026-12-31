#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the reverse proxy (modules/proxy.py) against a throwaway
database: the nginx configuration it writes (checked by nginx -t when nginx
is installed), the hosts' settings, and the ThothNAS login in front of a
host, with the password check faked. Runs without root:

    python3 tests/test_proxy.py
"""

import atexit
import datetime
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-proxy-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from flask import Flask  # noqa: E402

import auth  # noqa: E402
import i18n  # noqa: E402
from modules import proxy, svc  # noqa: E402

# The gate's expected refusals would otherwise print to the terminal
logging.getLogger("auth").addHandler(logging.NullHandler())

KEY = "k" * 64
proxy._key = KEY
PASSWORDS = {"alice": "pw-alice", "carol": "pw-carol", "dave": "pw-dave"}
ADMINS = {"alice"}
GROUPS = {"family": {"carol"}}
# TN_NGINX=path/to/nginx tries an unpacked package (dpkg -x) instead of an installed one
NGINX = os.environ.get("TN_NGINX") or shutil.which("nginx") or ("/usr/sbin/nginx" if os.path.exists("/usr/sbin/nginx") else "")


def in_group(user, group):
    return user in ADMINS if group == "thothnas" else user in GROUPS.get(group, set())


def add_host(**kw):
    v = {"name": "app.example.com", "target": "http://127.0.0.1:8096", "access": "lan", "login": 0, "allow": "",
         "enabled": 1, "comment": ""}
    v.update(kw)
    with db.get_db() as conn:
        conn.execute(f"INSERT INTO proxy_hosts ({', '.join(v)}) VALUES ({', '.join('?' for _ in v)})", list(v.values()))


def clear():
    with db.get_db() as conn:
        conn.execute("DELETE FROM proxy_hosts")


class Config(unittest.TestCase):
    def setUp(self):
        clear()
        svc.save_settings(proxy.PREFIX, {"enabled": "1", "https_port": "443", "http_port": "80", "cert": "files",
                                         "cert_file": "/x/c.crt", "key_file": "/x/c.key"})
        p = mock.patch.object(proxy, "load_config", return_value=mock.Mock(
            host="0.0.0.0", interfaces="", port=5000, use_https=False, ssl_cert=None, ssl_key=None))
        p.start()
        self.addCleanup(p.stop)
        r = mock.patch.object(proxy, "_nameservers", return_value=["127.0.0.53"])
        r.start()
        self.addCleanup(r.stop)

    def text(self, addrs=None):
        return proxy.conf(proxy._settings(), addrs, proxy._hosts(enabled_only=True))

    @staticmethod
    def server(text, name):
        """The server block for name."""
        start = text.index(f"server_name {name};")
        start = text.rindex("  server {", 0, start)
        end = text.index("\n  }\n", start)
        return text[start:end]

    def test_key_only_to_thothnas(self):
        add_host(name="app.example.com", login=1)
        add_host(name="open.example.com", access="anyone")
        add_host(name="nas.example.com", target="thothnas")
        text = self.text()
        app = self.server(text, "app.example.com")
        # The app's location drops the key; the gate's locations send it
        loc = app[app.index("location / {"):app.index("location = /_thothnas/auth")]
        self.assertIn('proxy_set_header X-ThothNAS-Proxy "";', loc)
        self.assertNotIn("$thothnas_key", loc)
        self.assertIn("auth_request /_thothnas/auth;", loc)
        self.assertIn("proxy_pass http://127.0.0.1:5000/proxy/gate/check;", app)
        self.assertIn("proxy_pass http://127.0.0.1:5000/proxy/gate/;", app)
        self.assertIn("rewrite ^ /_thothnas/login? last;", app)
        self.assertEqual(app.count("$thothnas_key"), 2)
        opened = self.server(text, "open.example.com")
        self.assertNotIn("deny all;", opened)
        self.assertNotIn("auth_request", opened)
        self.assertNotIn("$thothnas_key", opened)
        nas = self.server(text, "nas.example.com")
        self.assertIn("proxy_pass http://127.0.0.1:5000;", nas)
        self.assertIn("proxy_set_header X-ThothNAS-Proxy $thothnas_key;", nas)
        self.assertNotIn("auth_request", nas)
        # The key itself is only in the root-only include
        self.assertNotIn(KEY, text)
        self.assertIn(f"include {proxy.KEY_CONF};", text)

    def test_apps_never_get_the_login_cookies(self):
        add_host(name="app.example.com", login=1)
        add_host(name="nas.example.com", target="thothnas")
        text = self.text()
        app = self.server(text, "app.example.com")
        loc = app[app.index("location / {"):app.index("location = /_thothnas/auth")]
        self.assertIn("proxy_set_header Cookie $thothnas_app_cookie;", loc)
        gate = app[app.index("location = /_thothnas/auth"):]
        self.assertNotIn("Cookie", gate, "the gate reads its cookie")
        self.assertNotIn("$thothnas_app_cookie", self.server(text, "nas.example.com"))
        self.assertIn("map $thothnas_cookie_1 $thothnas_app_cookie {", text)

        def strip(header):
            """What nginx's two map passes leave, with Python's re (the same
            for these patterns as nginx's PCRE)."""
            for _ in range(2):
                for pattern, value in proxy.COOKIE_STRIP:
                    m = re.match(pattern, header)
                    if m:
                        header = re.sub(r"\$(\d)", lambda g: m.group(int(g.group(1))) or "", value)
                        break
            return header
        cases = {"thothnas_gate=abc": "",
                 "thothnas_gate=abc; theme=dark": "theme=dark",
                 "theme=dark; thothnas_gate=abc": "theme=dark",
                 "a=1; thothnas_gate=abc; b=2": "a=1; b=2",
                 "a=1; thothnas_gate_code=x; thothnas_gate=abc; b=2": "a=1; b=2",
                 "thothnas_gate=abc;thothnas_gate_code=x": "",
                 "my_thothnas_gate=keep; b=2": "my_thothnas_gate=keep; b=2",
                 "a=1; xthothnas_gate=keep": "a=1; xthothnas_gate=keep",
                 "thothnas_gatex=keep": "thothnas_gatex=keep",
                 "a=1": "a=1", "": ""}
        for header, left in cases.items():
            with self.subTest(header):
                self.assertEqual(strip(header), left)
        for pattern, _ in proxy.COOKIE_STRIP:
            self.assertNotIn("\\", pattern, "nginx would read a backslash itself")
            self.assertNotIn("'", pattern)

    def test_gate_checks_the_host_nginx_picked(self):
        """GET https://b/ with Host: a has nginx use b's server while $http_host
        says a; the gate must be asked about b, or a login to a opens b."""
        add_host(name="app.example.com", login=1)
        add_host(name="nas.example.com", target="thothnas")
        text = self.text()
        app = self.server(text, "app.example.com")
        for loc in ("location = /_thothnas/auth {", "location /_thothnas/ {"):
            block = app[app.index(loc):app.index("    }", app.index(loc))]
            self.assertIn("proxy_set_header Host app.example.com;", block, loc)
            self.assertNotIn("$http_host", block, loc)
        # ThothNAS itself behind the proxy still sees the name it was opened at
        self.assertIn("proxy_set_header Host $http_host;", self.server(text, "nas.example.com"))

    def test_lan_only(self):
        add_host(access="lan")
        app = self.server(self.text(), "app.example.com")
        self.assertIn("allow 192.168.0.0/16;", app)
        self.assertIn("allow 127.0.0.0/8;", app)
        self.assertTrue(app.rstrip().splitlines()[-1].strip() != "" and "deny all;" in app)
        self.assertLess(app.index("allow 10.0.0.0/8;"), app.index("deny all;"))

    def test_unknown_names_and_http(self):
        add_host(name="a.example.com")
        add_host(name="b.example.com", enabled=0)
        text = self.text()
        self.assertIn("listen 443 ssl default_server;", text)
        self.assertIn("ssl_reject_handshake on;", text)
        self.assertIn(f'ssl_ciphers "{svc.TLS_CIPHERS}";', text)
        self.assertIn("ssl_session_tickets off;", text)
        self.assertIn("server_name a.example.com;", text)
        self.assertNotIn("b.example.com", text)
        self.assertIn(f"proxy_pass http://127.0.0.1:{proxy.ACME_PORT};", text)
        self.assertIn("return 301 https://$host$request_uri;", text)
        svc.save_settings(proxy.PREFIX, {"https_port": "8443"})
        self.assertIn("return 301 https://$host:8443$request_uri;", self.text())
        svc.save_settings(proxy.PREFIX, {"http_port": ""})
        text = self.text()
        self.assertNotIn("return 301", text)
        self.assertNotIn("acme-challenge", text)
        svc.save_settings(proxy.PREFIX, {"https_port": "443", "http_port": "80"})

    def test_addresses(self):
        add_host()
        text = self.text(["192.168.1.5", "2001:db8::5"])
        self.assertIn("listen 192.168.1.5:443 ssl;", text)
        self.assertIn("listen [2001:db8::5]:443 ssl;", text)
        self.assertIn("listen 192.168.1.5:443 ssl default_server;", text)
        self.assertNotIn("listen 443 ssl;", text)

    def test_names_resolved_while_running(self):
        add_host(name="a.example.com", target="http://jellyfin.lan:8096")
        add_host(name="b.example.com", target="https://192.168.1.9:8443")
        text = self.text()
        a = self.server(text, "a.example.com")
        self.assertIn('set $thothnas_upstream "http://jellyfin.lan:8096";', a)
        self.assertIn("proxy_pass $thothnas_upstream;", a)
        self.assertIn("resolver 127.0.0.53 valid=60s;", text)
        b = self.server(text, "b.example.com")
        self.assertIn("proxy_pass https://192.168.1.9:8443;", b)
        self.assertIn("proxy_ssl_server_name on;", b)

    def test_web_interface_over_https(self):
        proxy.load_config.return_value = mock.Mock(host="192.168.1.5", interfaces="", port=443, use_https=True,
                                                   ssl_cert="/c", ssl_key="/k")
        self.assertEqual(proxy._thothnas_upstream(), "https://192.168.1.5:443")
        proxy.load_config.return_value = mock.Mock(host="0.0.0.0", interfaces="eth0", port=443, use_https=True,
                                                   ssl_cert="/c", ssl_key="/k")
        self.assertEqual(proxy._thothnas_upstream(), "https://127.0.0.1:443")
        s = {**proxy._settings(), "https_port": "443"}
        self.assertIn("port 443", proxy._web_clash(s))
        self.assertEqual(proxy._web_clash({**s, "https_port": "8443"}), "")

    def test_own_certificate(self):
        add_host(name="a.example.com")
        add_host(name="b.example.com", cert="files", cert_file="/y/b.crt", key_file="/y/b.key")
        text = self.text()
        self.assertIn("ssl_certificate /x/c.crt;", self.server(text, "a.example.com"))
        self.assertIn("ssl_certificate /y/b.crt;", self.server(text, "b.example.com"))
        self.assertIn("ssl_certificate_key /y/b.key;", self.server(text, "b.example.com"))
        # A host whose files aren't there is left out, the others stay
        there = {"/x/c.crt", "/x/c.key"}
        with mock.patch.object(proxy.os.path, "isfile", side_effect=lambda p: p in there):
            out = []
            self.assertEqual([h["name"] for h in proxy._served(proxy._settings(), out.append)], ["a.example.com"])
            self.assertIn("b.example.com is left out", "".join(out))

    def test_login_cache(self):
        add_host(name="app.example.com", login=1)
        self.assertNotIn("proxy_cache", self.text())
        svc.save_settings(proxy.PREFIX, {"login_cache": "15"})
        try:
            text = self.text()
            self.assertIn("keys_zone=thothnas_auth:1m", text)
            auth = text[text.index("location = /_thothnas/auth"):]
            auth = auth[:auth.index("}")]
            self.assertIn("proxy_cache thothnas_auth;", auth)
            self.assertIn('proxy_cache_key "$host $cookie_thothnas_gate";', auth)
            self.assertIn("proxy_cache_valid 200 15s;", auth)
            self.assertIn("proxy_cache_valid any 0;", auth)
            # Only the check is kept, never the app's pages
            self.assertEqual(text.count("proxy_cache thothnas_auth;"), 1)
            clear()
            add_host(name="open.example.com")
            self.assertNotIn("proxy_cache", self.text())
        finally:
            svc.save_settings(proxy.PREFIX, {"login_cache": "0"})

    @unittest.skipUnless(NGINX, "nginx is not installed")
    def test_nginx_accepts_it(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.com")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("*.example.com")]), False)
                .sign(k, hashes.SHA256()))
        d = tempfile.mkdtemp(dir=TMP)
        os.makedirs(os.path.join(d, "tmp"))
        crt, key = os.path.join(d, "c.crt"), os.path.join(d, "c.key")
        with open(crt, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
        svc.save_settings(proxy.PREFIX, {"cert_file": crt, "key_file": key, "https_port": "18443", "http_port": "18080"})
        svc.save_settings(proxy.PREFIX, {"login_cache": "10"})
        add_host(name="app.example.com", login=1)
        add_host(name="open.example.com", access="anyone", target="http://jellyfin.lan:8096")
        add_host(name="nas.example.com", target="thothnas")
        add_host(name="own.example.com", cert="files", cert_file=crt, key_file=key)
        # The longest name there can be: nginx refused it with a small hash bucket
        add_host(name=".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 49, "example.com"]))
        text = self.text()
        svc.save_settings(proxy.PREFIX, {"login_cache": "0"})
        # Paths a user without root can write
        text = text.replace(proxy.KEY_CONF, os.path.join(d, "key.conf")).replace(proxy.STATE, d)
        text = re.sub(r"(pid|error_log) /[^\s;]+", lambda m: f"{m.group(1)} {d}/{m.group(1)}", text)
        text = text.replace("user www-data;\n", "")
        mime = os.path.join(os.path.dirname(NGINX), "../../etc/nginx/mime.types")
        if not os.path.exists("/etc/nginx/mime.types") and os.path.exists(mime):
            text = text.replace("/etc/nginx/mime.types", os.path.abspath(mime))
        with open(os.path.join(d, "key.conf"), "w") as f:
            f.write(f'map $host $thothnas_key {{ default "{KEY}"; }}\n')
        with open(os.path.join(d, "nginx.conf"), "w") as f:
            f.write(text)
        r = subprocess.run([NGINX, "-t", "-p", d, "-c", os.path.join(d, "nginx.conf")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        svc.save_settings(proxy.PREFIX, {"cert_file": "/x/c.crt", "key_file": "/x/c.key", "https_port": "443",
                                         "http_port": "80"})


class Values(unittest.TestCase):
    def setUp(self):
        clear()

    def test_good(self):
        v = proxy._values({"name": "Jellyfin.Example.com.", "target": "127.0.0.1:8096/", "login": True,
                           "allow": "carol,  @family"})
        self.assertEqual((v["name"], v["target"], v["allow"]), ("jellyfin.example.com", "http://127.0.0.1:8096",
                                                                "carol, @family"))
        v = proxy._values({"name": "nas.example.com", "target": "thothnas", "login": True})
        self.assertEqual(v["login"], 0)
        proxy._values({"name": "a.example.com", "target": "https://[2001:db8::1]:443"})

    def test_bad(self):
        add_host(name="taken.example.com")
        for bad in ({"name": "nodots"}, {"name": "a b.example.com"}, {"name": "*.example.com"},
                    {"target": "http://127.0.0.1"}, {"target": "http://x:99999"}, {"target": "ftp://x:21"},
                    {"target": "http://x:80/path"}, {"target": 'http://x";:80'}, {"target": "http://[zz]:80"},
                    {"access": "everyone"}, {"allow": "bad name;"}, {"name": "taken.example.com"}):
            with self.assertRaises(ValueError, msg=bad):
                proxy._values({"name": "ok.example.com", "target": "http://127.0.0.1:8096", **bad})

    def test_certificate(self):
        v = proxy._values({"name": "a.example.com", "target": "http://127.0.0.1:1", "cert": "acme",
                           "cert_file": "/left/over"})
        self.assertEqual((v["cert"], v["cert_file"]), ("acme", ""))
        for bad in ({"cert": "other"}, {"cert": "files", "cert_file": "/nope", "key_file": "/nope"},
                    {"cert": "files", "cert_file": __file__ + " x", "key_file": __file__}):
            with self.assertRaises(ValueError, msg=bad):
                proxy._values({"name": "a.example.com", "target": "http://127.0.0.1:1", **bad})
        v = proxy._values({"name": "a.example.com", "target": "http://127.0.0.1:1", "cert": "files",
                           "cert_file": __file__, "key_file": __file__})
        self.assertEqual(v["cert_file"], __file__)

    def test_covers(self):
        self.assertTrue(proxy.covers(["*.example.com"], "app.example.com"))
        self.assertFalse(proxy.covers(["*.example.com"], "a.b.example.com"))
        self.assertFalse(proxy.covers(["*.example.com"], "example.com"))
        self.assertTrue(proxy.covers(["App.example.com"], "app.example.com"))
        self.assertFalse(proxy.covers([], "app.example.com"))

    def test_next(self):
        for good in ("/", "/web/index.html?x=1#y"):
            self.assertEqual(proxy._next(good), good)
        for bad in ("//evil.example", "/\\evil.example", "https://evil.example/", "/_thothnas/login", "/a\r\nX: y", ""):
            self.assertEqual(proxy._next(bad), "/")


class Apps(unittest.TestCase):
    INSPECT = [
        {"Name": "/jellyfin", "Config": {"Labels": {"com.docker.compose.project": "media",
                                                   "com.docker.compose.service": "jellyfin"}},
         "NetworkSettings": {"Ports": {"8096/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8096"},
                                                    {"HostIp": "::", "HostPort": "8096"}],
                                       "1900/udp": [{"HostIp": "0.0.0.0", "HostPort": "1900"}],
                                       "7359/tcp": None}}},
        {"Name": "/nextcloud", "Config": {"Labels": None},
         "NetworkSettings": {"Ports": {"443/tcp": [{"HostIp": "192.168.1.5", "HostPort": "9443"}]}}},
        {"Name": "/hostnet", "Config": {}, "NetworkSettings": {"Ports": {}}},
    ]

    def test_published_ports(self):
        import json

        def run(cmd, **kw):
            out = "a\nb\nc\n" if cmd[1] == "ps" else json.dumps(self.INSPECT)
            return mock.Mock(returncode=0, stdout=out)
        with mock.patch.object(proxy.shutil, "which", return_value="/usr/bin/docker"), \
                mock.patch.object(proxy.subprocess, "run", side_effect=run):
            got = proxy.apps()
        self.assertEqual([(a["container"], a["target"], a["container_port"]) for a in got],
                         [("nextcloud", "https://192.168.1.5:9443", 443), ("jellyfin", "http://127.0.0.1:8096", 8096)])
        self.assertEqual((got[1]["project"], got[1]["service"]), ("media", "jellyfin"))
        with mock.patch.object(proxy.shutil, "which", return_value=None):
            self.assertEqual(proxy.apps(), [])


class Neighbors(unittest.TestCase):
    """The firewall opens the proxy's ports, and fail2ban's ThothNAS jail
    watches them, only while the proxy is on."""

    def setUp(self):
        from modules import fail2ban, firewall
        self.fw, self.f2b = firewall, fail2ban
        svc.save_settings(proxy.PREFIX, {"https_port": "8443", "http_port": "8080"})
        self.addCleanup(svc.save_settings, proxy.PREFIX, {"https_port": "443", "http_port": "80"})
        web = mock.Mock(port=5000)
        for target, name, value in ((proxy, "serving", lambda: True), (firewall, "is_installed", lambda f: True),
                                    (firewall, "load_config", lambda: web), (fail2ban, "load_config", lambda: web),
                                    (firewall, "_ssh_ports", lambda: ["22"]),
                                    (fail2ban, "is_installed", lambda f: False), (fail2ban.ssh, "ports", lambda: ["22"])):
            p = mock.patch.object(target, name, side_effect=value)
            p.start()
            self.addCleanup(p.stop)

    def service(self):
        return next((s for s in self.fw.services() if s["id"] == "proxy"), None)

    def test_firewall(self):
        s = self.service()
        self.assertEqual((s["tcp"], s["udp"], s["default"]), ([8443, 8080], [], "lan"))
        fw = svc.settings(self.fw.PREFIX, self.fw.DEFAULTS)
        text = self.fw.ruleset({**fw, "enabled": "1"})
        self.assertIn('ip saddr @lan4 tcp dport { 8443, 8080 } accept comment "proxy"', text)
        self.assertIn('ip6 saddr @lan6 tcp dport { 8443, 8080 } accept comment "proxy"', text)
        text = self.fw.ruleset({**fw, "enabled": "1", "access": '{"proxy": {"from": "anyone"}}'})
        self.assertIn('\t\ttcp dport { 8443, 8080 } accept comment "proxy"', text)
        svc.save_settings(proxy.PREFIX, {"http_port": ""})
        self.assertEqual(self.service()["tcp"], [8443])
        with mock.patch.object(proxy, "serving", return_value=False):
            self.assertIsNone(self.service())
            self.assertNotIn('comment "proxy"', self.fw.ruleset({**fw, "enabled": "1"}))

    def test_fail2ban_jail(self):
        self.assertEqual(self.f2b._builtin_target("thothnas"), ("5000,8443,8080", "/var/log/thothnas.log"))
        conf = self.f2b._jail_conf(svc.settings(self.f2b.PREFIX, self.f2b.DEFAULTS), self.f2b._jails())
        jail = conf[conf.index("[thothnas]"):].split("\n\n")[0]
        self.assertIn("port = 5000,8443,8080", jail)
        # The web interface's port isn't listed twice
        svc.save_settings(proxy.PREFIX, {"https_port": "5000"})
        self.assertEqual(self.f2b._builtin_target("thothnas")[0], "5000,8080")
        with mock.patch.object(proxy, "serving", return_value=False):
            self.assertEqual(self.f2b._builtin_target("thothnas")[0], "5000")

    def test_jail_rewritten_when_ports_change(self):
        jail = os.path.join(TMP, "jail.conf")
        s = svc.settings(self.f2b.PREFIX, self.f2b.DEFAULTS)
        with mock.patch.object(self.f2b, "JAIL_FILE", jail), mock.patch.object(proxy, "is_installed", return_value=True), \
                mock.patch.object(self.f2b, "apply", return_value=0) as apply:
            task = proxy.WriteTask(lambda text: None)
            # fail2ban never set up here: nothing to rewrite
            proxy._fail2ban(task)
            apply.assert_not_called()
            with open(jail, "w") as f:
                f.write(self.f2b._jail_conf(s, self.f2b._jails()))
            proxy._fail2ban(task)
            apply.assert_not_called()
            svc.save_settings(proxy.PREFIX, {"https_port": "9443"})
            proxy._fail2ban(task)
            apply.assert_called_once()


def make_app():
    app = Flask(__name__, template_folder=os.path.join(REPO, "templates"))
    app.secret_key = "test"
    i18n.init_app(app)
    app.register_blueprint(proxy.proxy_bp, url_prefix="/proxy")
    app.wsgi_app = proxy.ProxiedRequests(app.wsgi_app)
    return app


class Gate(unittest.TestCase):
    def setUp(self):
        clear()
        add_host(name="app.example.com", login=1)
        add_host(name="family.example.com", login=1, allow="@family")
        add_host(name="open.example.com", login=0)
        self.c = make_app().test_client()
        for target, fake in ((auth, "pam_authenticate"), (proxy, "is_user_in_group"), (auth, "is_user_in_group")):
            p = mock.patch.object(target, fake, side_effect=(lambda u, pw: PASSWORDS.get(u) == pw)
                                  if fake == "pam_authenticate" else in_group)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(auth, "get_config", return_value=mock.Mock(allowed_group="thothnas"))
        p.start()
        self.addCleanup(p.stop)
        self.tf = mock.patch("modules.twofactor.required", return_value=False)
        self.tf.start()
        self.addCleanup(self.tf.stop)
        auth._login_failures.clear()
        self.addCleanup(auth._login_failures.clear)
        # A shadow of the test's own, so the cookie's password stamp is known
        shadow_dir = tempfile.mkdtemp(prefix="tn-proxy-shadow-")
        self.addCleanup(shutil.rmtree, shadow_dir, True)
        p = mock.patch.object(auth, "SHADOW", os.path.join(shadow_dir, "shadow"))
        p.start()
        self.addCleanup(p.stop)
        self.shadow(alice="$y$j9T$salt$hash1")

    def shadow(self, **hashes):
        """Write the scratch shadow: user=hash, or user=(hash, expire day)."""
        with open(auth.SHADOW, "w") as f:
            for user, h in hashes.items():
                h, expire = h if isinstance(h, tuple) else (h, "")
                f.write(f"{user}:{h}:20000:0:99999:7::{expire}:\n")

    def req(self, method, path, host="app.example.com", key=KEY, original=None, **kw):
        headers = {"X-Real-IP": "203.0.113.9", "X-Forwarded-Proto": "https"}
        if key:
            headers["X-ThothNAS-Proxy"] = key
        if original is not None:
            headers["X-Original-URI"] = original
        return self.c.open(path, method=method, base_url=f"https://{host}", headers=headers, **kw)

    def check(self, host="app.example.com"):
        return self.req("GET", "/proxy/gate/check", host=host).status_code

    def login(self, user="alice", password=None, host="app.example.com", next_url="/"):
        return self.req("POST", "/proxy/gate/login", host=host, original="/_thothnas/login",
                        data={"username": user, "password": password or PASSWORDS.get(user, "x"), "next": next_url})

    def test_only_through_nginx(self):
        self.assertEqual(self.req("GET", "/proxy/gate/check", key=None).status_code, 403)
        self.assertEqual(self.req("GET", "/proxy/gate/check", key="wrong").status_code, 403)
        self.assertEqual(self.req("GET", "/proxy/gate/login", key=None, original="/_thothnas/login").status_code, 403)
        # A host without the login, or none at all
        self.assertEqual(self.check("open.example.com"), 403)
        self.assertEqual(self.check("other.example.com"), 403)

    def test_form_at_the_address_asked_for(self):
        self.assertEqual(self.check(), 401)
        r = self.req("GET", "/proxy/gate/login", original="/web/index.html?x=1")
        self.assertEqual(r.status_code, 401)
        body = r.get_data(as_text=True)
        self.assertIn('action="/_thothnas/login"', body)
        self.assertIn('value="/web/index.html?x=1"', body)
        # An app's own POST isn't taken for a login
        r = self.req("POST", "/proxy/gate/login", original="/api/items", data={"username": "alice"})
        self.assertEqual(r.status_code, 401)
        self.assertNotIn("<form", r.get_data(as_text=True))

    def test_sign_in(self):
        with self.assertLogs("auth", "WARNING") as logs:
            r = self.login(password="wrong")
        self.assertEqual(r.status_code, 401)
        # The real address, for fail2ban's thothnas jail
        self.assertIn("Failed login for alice from 203.0.113.9", logs.output[0])
        self.assertNotIn(proxy.COOKIE, r.headers.get("Set-Cookie", ""))
        r = self.login(next_url="/web/")
        self.assertEqual((r.status_code, r.headers["Location"]), (303, "/web/"))
        cookie = r.headers["Set-Cookie"]
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertNotIn("Domain=", cookie)
        self.assertEqual(self.check(), 200)
        # Only for the host it was given for
        cookie_value = self.c.get_cookie(proxy.COOKIE, domain="app.example.com").value
        self.c.set_cookie(proxy.COOKIE, cookie_value, domain="family.example.com")
        self.assertEqual(self.check("family.example.com"), 401)
        # Sign everyone out
        svc.save_settings(proxy.PREFIX, {"gate_key": "new"})
        self.assertEqual(self.check(), 401)

    def test_password_change_or_lock_ends_it(self):
        """The gate's cookie lasts days: a new password (here or with passwd),
        a lock or an expired account ends it, like the web interface's logins."""
        self.login()
        self.assertEqual(self.check(), 200)
        self.shadow(alice="$y$j9T$salt$hash2")
        self.assertEqual(self.check(), 401)
        self.login()
        self.assertEqual(self.check(), 200)
        self.shadow(alice="!$y$j9T$salt$hash2")
        self.assertEqual(self.check(), 401)
        self.shadow(alice="$y$j9T$salt$hash3")
        self.login()
        self.assertEqual(self.check(), 200)
        self.shadow(alice=("$y$j9T$salt$hash3", "1"))
        self.assertEqual(self.check(), 401)

    def test_cookie_without_stamp_refused(self):
        """A cookie from before the stamp (or one made without it) isn't enough."""
        old = proxy._signer().dumps({"u": "alice", "h": "app.example.com"})
        self.c.set_cookie(proxy.COOKIE, old, domain="app.example.com")
        self.assertEqual(self.check(), 401)

    def test_who_may(self):
        r = self.login("dave")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(self.check(), 401)
        self.assertEqual(self.login("carol", host="family.example.com").status_code, 303)
        self.assertEqual(self.check("family.example.com"), 200)
        self.assertEqual(self.login("carol").status_code, 401)
        # Taken out of the group: the cookie stops working
        GROUPS["family"].discard("carol")
        try:
            self.assertEqual(self.check("family.example.com"), 401)
        finally:
            GROUPS["family"].add("carol")
        self.assertEqual(self.login("root", "x").status_code, 401)

    def test_same_answer_for_wrong_password_and_not_allowed(self):
        """The form doesn't confirm a password for someone not let in."""
        with self.assertLogs("auth", "WARNING"):
            wrong = self.login("dave", "wrong")
            refused = self.login("dave")
        self.assertEqual(wrong.status_code, refused.status_code)
        message = re.compile(r"The user name or password is wrong[^<]*")
        self.assertEqual(message.search(wrong.get_data(as_text=True)).group(0),
                         message.search(refused.get_data(as_text=True)).group(0))

    def test_guessing_is_throttled(self):
        with self.assertLogs("auth", "WARNING"):
            for _ in range(auth.LOGIN_TRIES_ADDRESS):
                self.assertEqual(self.login(password="wrong").status_code, 401)
            # The right password too, until the window passes
            r = self.login()
        self.assertEqual(r.status_code, 429)
        self.assertIn("Too many failed sign-ins", r.get_data(as_text=True))
        self.assertEqual(self.check(), 401)

    def test_fail2ban_sees_failures(self):
        """The lines a wrong password or code leaves, as written to
        /var/log/thothnas.log, match fail2ban's thothnas filter with the
        client's address (not nginx's)."""
        from modules import fail2ban
        with open(os.path.join(REPO, "app.py")) as f:
            fmt = re.search(r'LOG_FORMAT = "([^"]+)"', f.read()).group(1)
        rule = re.search(r"^failregex = (.*)$", fail2ban.THOTHNAS_FILTER, re.M).group(1)
        rule = re.compile(rule.replace("<HOST>", r"(?P<host>\S+)"))
        lines = []
        handler = logging.Handler()
        handler.emit = lambda r: lines.append(logging.Formatter(fmt).format(r))
        log = logging.getLogger("auth")
        log.addHandler(handler)
        try:
            self.login(password="wrong")
            self.login("root", "x")
        finally:
            log.removeHandler(handler)
        self.assertEqual(len(lines), 2, lines)
        for line in lines:
            # fail2ban takes the date off the front first
            m = rule.search(line[line.index(" - "):])
            self.assertTrue(m, line)
            self.assertEqual(m.group("host"), "203.0.113.9")

    def test_open_redirect(self):
        r = self.login(next_url="//evil.example/")
        self.assertEqual(r.headers["Location"], "/")

    def test_two_factor(self):
        self.tf.stop()
        with mock.patch("modules.twofactor.required", return_value=True), \
                mock.patch("modules.twofactor.verify", side_effect=lambda u, c: "totp" if c == "123456" else ""):
            r = self.login()
            self.assertEqual(r.status_code, 401)
            self.assertIn('name="code"', r.get_data(as_text=True))
            self.assertEqual(self.check(), 401)
            post = lambda code: self.req("POST", "/proxy/gate/login", original="/_thothnas/login",
                                         data={"code": code, "next": "/"})
            with self.assertLogs("auth", "WARNING"):
                self.assertEqual(post("000000").status_code, 401)
            self.assertEqual(post("123456").status_code, 303)
            self.assertEqual(self.check(), 200)
            # Without the password step first
            self.c.delete_cookie(proxy.COOKIE, domain="app.example.com")
            self.c.delete_cookie(proxy.CODE_COOKIE, domain="app.example.com")
            r = post("123456")
            self.assertIn("took too long", r.get_data(as_text=True))
            self.assertEqual(self.check(), 401)
        self.tf.start()

    def test_two_factor_old_cookie_sent_again(self):
        """The wrong codes are counted on the server, not in the gate's code
        cookie: sending the first copy again every time ends the login after
        its tries, and then the right code doesn't help either."""
        from modules import twofactor
        self.tf.stop()
        self.addCleanup(self.tf.start)
        twofactor._failures.clear()
        self.addCleanup(twofactor._failures.clear)
        secret = twofactor.new_secret()
        with db.get_db() as conn:
            conn.execute("INSERT OR REPLACE INTO twofactor_users (username, secret, enabled) VALUES ('alice', ?, 1)",
                         (secret,))

        def forget():
            with db.get_db() as conn:
                conn.execute("DELETE FROM twofactor_users")
        self.addCleanup(forget)
        self.login()
        fresh = self.c.get_cookie(proxy.CODE_COOKIE, domain="app.example.com").value
        post = lambda code: self.req("POST", "/proxy/gate/login", original="/_thothnas/login",
                                     data={"code": code, "next": "/"})
        pages = []
        with self.assertLogs("auth", "WARNING"):
            for _ in range(twofactor.ATTEMPT_TRIES):
                self.c.set_cookie(proxy.CODE_COOKIE, fresh, domain="app.example.com")
                pages.append(post("000000").get_data(as_text=True))
        self.assertTrue(all("That code isn" in p for p in pages[:-1]))
        self.assertIn("Too many wrong codes", pages[-1])
        self.c.set_cookie(proxy.CODE_COOKIE, fresh, domain="app.example.com")
        right = twofactor.code_at(secret, int(time.time() // twofactor.STEP))
        r = post(right)
        self.assertEqual(r.status_code, 401)
        self.assertIn("Too many wrong codes", r.get_data(as_text=True))
        self.assertEqual(self.check(), 401)

    def test_open_redirect_variants(self):
        for bad in ("https://evil.example/", "/\\evil.example/", "/x\r\nSet-Cookie: a=b", "/_thothnas/logout"):
            with self.subTest(bad):
                self.c.delete_cookie(proxy.COOKIE, domain="app.example.com")
                self.assertEqual(self.login(next_url=bad).headers["Location"], "/")
        self.assertEqual(self.login(next_url="/web/?a=1").headers["Location"], "/web/?a=1")

    def test_logout(self):
        self.login()
        r = self.req("GET", "/proxy/gate/logout", original="/_thothnas/logout")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.check(), 401)


if __name__ == "__main__":
    unittest.main()
