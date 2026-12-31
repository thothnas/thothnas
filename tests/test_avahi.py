# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Network › Network discovery (modules/avahi.py): Avahi's
settings changed in place, the announcement files, what the form refuses, and
following a service's port. Runs without root:

    python3 tests/test_avahi.py
"""

import os
import unittest
import xml.dom.minidom
from unittest import mock

import support

from modules import avahi

CONF = """# comment at the top
[server]
#host-name=foo
use-ipv4=yes
use-ipv6=no
#allow-interfaces=eth0
ratelimit-burst=1000

[publish]
publish-hinfo=no

[reflector]
#enable-reflector=no
"""


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("avahi_services", "settings", "nfs_exports")
        support.installed(self)
        self.dir = support.scratch("avahi-")
        self.conf = os.path.join(self.dir, "avahi-daemon.conf")
        self.services = os.path.join(self.dir, "services")
        with open(self.conf, "w") as f:
            f.write(CONF)
        self.running = {"avahi-daemon", "ssh.service"}
        self.ctl = []
        for target, name, value in (
                (avahi, "CONF", self.conf), (avahi, "SERVICES_DIR", self.services),
                (avahi, "is_installed", lambda f: True),
                (avahi.svc, "active", lambda u: u in self.running),
                (avahi.svc, "systemctl", lambda *a, **kw: self.ctl.append(a) or 0),
                (avahi.svc, "apply", lambda s, on, w=None, action="restart": self.ctl.append((action, s)) or 0),
                (avahi.ssh, "ports", lambda: ["22"])):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((avahi.avahi_bp, "/avahi")))

    def files(self):
        return sorted(os.listdir(self.services)) if os.path.isdir(self.services) else []

    def text(self, name):
        with open(os.path.join(self.services, name)) as f:
            return f.read()

    def put(self, **v):
        with support.InlineTasks(avahi) as tasks:
            self.assertEqual(self.c.put("/avahi/api/settings", json=v).status_code, 200)
            self.assertEqual(tasks.last.rc, 0)


class Conf(Base):
    def test_set_in_place(self):
        t = avahi.set_option(CONF, "server", "use-ipv6", "yes")
        self.assertEqual(t, CONF.replace("use-ipv6=no", "use-ipv6=yes"))
        t = avahi.set_option(CONF, "server", "allow-interfaces", "br0,eth1")
        self.assertEqual(t, CONF.replace("#allow-interfaces=eth0", "allow-interfaces=br0,eth1"))
        self.assertEqual(avahi.get_option(t, "server", "allow-interfaces"), "br0,eth1")
        self.assertEqual(avahi.get_option(avahi.set_option(t, "server", "allow-interfaces", None),
                                          "server", "allow-interfaces"), "")

    def test_only_in_its_section(self):
        t = avahi.set_option(CONF, "publish", "use-ipv6", "yes")
        self.assertIn("[publish]\nuse-ipv6=yes\n", t)
        self.assertIn("use-ipv6=no", t)
        self.assertEqual(avahi.set_option("", "server", "a", "b").strip(), "[server]\na=b")

    def test_unsaved_shows_the_system(self):
        s = self.c.get("/avahi/api/state").get_json()
        self.assertEqual((s["settings"]["enabled"], s["settings"]["ipv6"], s["settings"]["web"]), ("1", "0", "0"))
        with open(self.conf, "w") as f:
            f.write(CONF.replace("#allow-interfaces=eth0", "allow-interfaces=br0, eth1"))
        self.assertEqual(self.c.get("/avahi/api/state").get_json()["listen"], "br0 eth1")
        self.put(enabled=True)
        with open(self.conf) as f:
            self.assertIn("\nallow-interfaces=br0, eth1\n", f.read(), "chosen by hand, kept")

    def test_restart_only_when_needed(self):
        self.put(enabled=True, ipv6=True)
        self.assertIn(("restart", "avahi-daemon"), self.ctl)
        self.ctl.clear()
        self.put(web=True)
        self.assertIn(("reload", "avahi-daemon"), self.ctl)

    def test_interfaces(self):
        avahi.svc.save_settings(avahi.PREFIX, {"listen": "br0 eth1"})
        avahi.apply(mock.Mock())
        with open(self.conf) as f:
            self.assertIn("\nallow-interfaces=br0,eth1\n", f.read())

    def test_off_stops_the_socket_too(self):
        self.put(enabled=False)
        self.assertIn(("disable", "--now", "avahi-daemon.socket", "avahi-daemon"), self.ctl)


class Announcements(Base):
    def add(self, code=200, **v):
        r = self.c.post("/avahi/api/services", json={"name": "Photos", "type": "_http._tcp", "port": 8080, **v})
        self.assertEqual(r.status_code, code, r.get_json())
        return r.get_json()

    def test_file(self):
        self.add(name='A & B <x> on %h', txt="path=/a?b=1&c\n\nflag")
        name, = self.files()
        text = self.text(name)
        doc = xml.dom.minidom.parseString(text)
        value = lambda tag: [n.firstChild.data for n in doc.getElementsByTagName(tag)]
        self.assertEqual(value("name"), ["A & B <x> on %h"])
        self.assertEqual((value("type"), value("port")), (["_http._tcp"], ["8080"]))
        self.assertEqual(value("txt-record"), ["path=/a?b=1&c", "flag"])
        self.assertIn(("reload", "avahi-daemon"), self.ctl)

    def test_file_names(self):
        self.add(name="Jürgen's Photos on %h")
        self.assertEqual(self.files(), ["thothnas-own-jurgen-s-photos-on.service"])
        row = avahi._rows()[0]
        self.c.put(f"/avahi/api/services/{row['id']}", json={"name": "../Music", "type": "_http._tcp", "port": 81})
        self.assertEqual(self.files(), ["thothnas-own-music.service"], "renamed, the old file gone")

    def test_file_names_alike(self):
        rows = [{"id": i, "name": n} for i, n in ((1, "Photos"), (2, "photos!"), (3, "Photos 2"), (4, "写真"))]
        self.assertEqual(avahi._own_files(reversed(rows)), {
            1: "thothnas-own-photos.service", 2: "thothnas-own-photos-2.service",
            3: "thothnas-own-photos-2-3.service", 4: "thothnas-own-4.service"})

    def test_old_file_names_replaced(self):
        self.put(enabled=True)
        self.add()
        os.rename(os.path.join(self.services, "thothnas-own-photos.service"),
                  os.path.join(self.services, "thothnas-own-1.service"))
        with support.InlineTasks(avahi):
            avahi._check({})
        self.assertEqual(self.files(), ["thothnas-own-photos.service"])

    def test_refused(self):
        for bad in ({"name": ""}, {"name": "a\nb"}, {"name": "é" * 32}, {"type": "http"}, {"type": "_http._sctp"},
                    {"type": "_a-name-too-long-x._tcp"}, {"type": "_http._tcp</type>"}, {"type": "_123._tcp"},
                    {"port": 0}, {"port": 70000}, {"port": "x"}, {"txt": "=novalue"}, {"txt": "k=" + "x" * 255},
                    {"comment": "a\nb"}):
            with self.subTest(bad):
                self.add(400, **bad)
        self.assertEqual(self.files(), [])

    def test_no_doubles(self):
        self.add()
        self.add(400, name="photos")
        self.add(type="_https._tcp")
        self.running.add("smbd")
        self.add(400, type="_smb._tcp")

    def test_edit_disable_delete(self):
        self.add()
        row = avahi._rows()[0]
        self.c.put(f"/avahi/api/services/{row['id']}", json={"name": "P", "type": "_http._tcp", "port": 81, "enabled": False})
        self.assertEqual(self.files(), [])
        self.assertEqual(self.c.put("/avahi/api/services/999", json={"name": "Z", "type": "_http._tcp", "port": 1}).status_code, 404)
        self.c.put(f"/avahi/api/services/{row['id']}", json={"name": "P", "type": "_http._tcp", "port": 81})
        self.assertEqual(len(self.files()), 1)
        self.c.delete(f"/avahi/api/services/{row['id']}")
        self.assertEqual(self.files(), [])

    def test_others_left_alone(self):
        os.makedirs(self.services)
        with open(os.path.join(self.services, "mine.service"), "w") as f:
            f.write("x")
        self.put(enabled=True, web=True)
        self.put(web=False)
        self.assertEqual(self.files(), ["mine.service"])
        self.assertEqual(self.c.get("/avahi/api/state").get_json()["others"], ["mine.service"])

    def test_builtin(self):
        self.running |= {"thothnas-sftp", "nfs-server"}
        with support.db.get_db() as conn:
            for p in ("/srv/a/media", "/srv/b/media"):
                conn.execute("INSERT INTO nfs_exports (path, enabled) VALUES (?, 1)", (p,))
        with mock.patch.object(avahi, "load_config", return_value=mock.Mock(use_https=True, port=5443, basepath="/nas")):
            self.put(enabled=True, web=True, ssh=True, sftp=True, nfs=True)
        self.assertEqual(self.files(), ["thothnas-nfs-2.service", "thothnas-nfs.service", "thothnas-sftp.service",
                                        "thothnas-ssh.service", "thothnas-web.service"])
        web = self.text("thothnas-web.service")
        for part in ("_https._tcp", "<port>5443<", "path=/nas/"):
            self.assertIn(part, web)
        self.assertIn(">%h: media 2<", self.text("thothnas-nfs-2.service"))

    def test_follows_the_service(self):
        self.running.add("thothnas-sftp")
        self.put(enabled=True, sftp=True)
        self.assertIn("<port>222<", self.text("thothnas-sftp.service"))
        avahi.svc.save_settings("sftp_", {"port": "2022"})
        tried = {}
        with support.InlineTasks(avahi) as tasks:
            avahi._check(tried)
            avahi._check(tried)
            self.assertEqual(len(tasks.ran), 1)
            self.assertIn("<port>2022<", self.text("thothnas-sftp.service"))
            self.running.discard("thothnas-sftp")
            avahi._check(tried)
        self.assertEqual(self.files(), [])

    def test_untouched_until_saved(self):
        with support.InlineTasks(avahi) as tasks:
            avahi._check({})
        self.assertEqual((tasks.ran, self.ctl), ([], []))


if __name__ == "__main__":
    unittest.main()
