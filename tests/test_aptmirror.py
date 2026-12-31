#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Sharing › APT Mirror (modules/aptmirror.py): the debmirror
command for a mirror, the apt sources served to clients, the nginx
configuration (strings kept inside their quotes; checked by nginx itself
when it's installed), mirrors that are caches (passed to their server by
nginx, never run by debmirror), the published keys, what the mirror and settings
forms take, renaming and deleting a mirror's folder. Folders are scratch
ones and debmirror, nginx and systemctl are faked. Runs without root:

    python3 tests/test_aptmirror.py
"""

import os
import shutil
import subprocess
import unittest
from unittest import mock

import support

from modules import aptmirror as am

KEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQINBF\n-----END PGP PUBLIC KEY BLOCK-----"


def mirror(**over):
    m = {"name": "debian", "method": "http", "host": "deb.debian.org", "root": "debian", "dists": "trixie,trixie-updates",
         "sections": "main,contrib,main/debian-installer", "arches": "amd64,arm64", "source": 0, "i18n": 0,
         "contents": 0, "keyring": "debian", "key": ""}
    m.update(over)
    return m


class Commands(unittest.TestCase):
    def test_debmirror(self):
        cmd = am.command(mirror(), "/srv/mirror/debian")
        self.assertEqual(cmd, ["debmirror", "--method=http", "--host=deb.debian.org", "--root=debian",
                               "--dist=trixie,trixie-updates", "--section=main,contrib,main/debian-installer",
                               "--arch=amd64,arm64", "--rsync-extra=none", "--diff=none", "--state-cache-days=7",
                               "--postcleanup", "--nosource", f"--keyring={am.KEYRINGS['debian']}",
                               "/srv/mirror/debian"])
        cmd = am.command(mirror(arches="", source=1, i18n=1, contents=1, keyring="none"), "/d")
        for a in ("--arch=none", "--source", "--i18n", "--getcontents", "--no-check-gpg"):
            self.assertIn(a, cmd)
        self.assertEqual(am.command(mirror(name="x", keyring="custom"), "/d")[-2],
                         f"--keyring={am.STATE}/thothnas-mirror-x.gpg")

    def test_client_sources(self):
        text = am.client_sources(mirror(source=1), base="http://nas:8070")
        self.assertEqual(text, "# APT mirror debian on a ThothNAS\nTypes: deb deb-src\nURIs: http://nas:8070/debian\n"
                               "Suites: trixie trixie-updates\nComponents: main contrib\n"
                               f"Signed-By: {am.KEYRINGS['debian']}\n",
                         "debian-installer is a part, not a component")
        text = am.client_sources(mirror(name="x", keyring="custom", key=KEY))
        self.assertIn("Signed-By: /etc/apt/keyrings/thothnas-mirror-x.asc", text)
        self.assertNotIn("Signed-By", am.client_sources(mirror(keyring="none")))


class Config(unittest.TestCase):
    def setUp(self):
        support.clear("aptmirror_mirrors")
        with support.db.get_db() as conn:
            for m in (mirror(), mirror(name="custom", keyring="custom", key=KEY)):
                conn.execute(f"INSERT INTO aptmirror_mirrors ({', '.join(m)}) VALUES ({', '.join('?' * len(m))})",
                             list(m.values()))

    def test_quoting(self):
        self.assertEqual(am._quote('a "b" \\c\nd'), '"a \\"b\\" \\\\c\\nd"')

    def test_conf(self):
        conf = am._conf({"port": "8070", "folder": "/srv/mirror"}, ["192.168.1.5", "fd00::5"])
        self.assertIn("    listen 192.168.1.5:8070;\n    listen [fd00::5]:8070;\n", conf)
        self.assertIn("    root /srv/mirror;\n", conf)
        self.assertIn("location ~ /\\. { deny all; }", conf, "debmirror's work folder isn't served")
        self.assertIn("    disable_symlinks if_not_owner;\n", conf, "nobody's symlink serves what it points to")
        self.assertIn("location = /_thothnas/debian.sources {", conf)
        self.assertIn('return 200 "# APT mirror debian on a ThothNAS\\nTypes: deb\\n', conf)
        # Every line of a client file stays inside its one quoted string
        for line in conf.splitlines():
            if "return 200" in line:
                self.assertTrue(line.rstrip().endswith('";'), line)

    def add_cache(self):
        with support.db.get_db() as conn:
            for m in (mirror(name="deb.cache", mode="cache"),
                      mirror(name="docker", mode="cache", method="https", host="download.docker.com",
                             root="linux/debian")):
                conn.execute(f"INSERT INTO aptmirror_mirrors ({', '.join(m)}) VALUES ({', '.join('?' * len(m))})",
                             list(m.values()))

    def test_no_cache_without_cache_mirrors(self):
        conf = am._conf({"port": "8070", "folder": "/srv/mirror"}, [])
        for absent in ("proxy_cache", "resolver", "proxy_pass"):
            self.assertNotIn(absent, conf)

    def test_cache(self):
        self.add_cache()
        with mock.patch.object(am, "_resolvers", return_value=["192.168.1.1", "[fd00::1]"]):
            conf = am._conf({"port": "8070", "folder": "/srv/mirror", "cache_size": "50"}, [])
        self.assertIn("  resolver 192.168.1.1 [fd00::1] valid=300s ipv6=off;\n", conf)
        self.assertIn(f"proxy_cache_path /srv/mirror/{am.CACHE_DIR} levels=1:2 keys_zone=thothnas_apt:20m "
                      "max_size=50g ", conf)
        self.assertIn("    location /deb.cache/ {\n      set $tn_up \"deb.debian.org\";\n"
                      "      rewrite ^/deb\\.cache/(.*)$ /debian/$1 break;\n      proxy_pass http://$tn_up;\n", conf,
                      "the dot in the name is literal in the pattern")
        self.assertIn("location ~ ^/deb\\.cache/dists/(?!.*/by-hash/) {", conf, "index files are kept briefly")
        self.assertIn("rewrite ^/docker/(.*)$ /linux/debian/$1 break;\n      proxy_pass https://$tn_up;", conf)
        self.assertEqual(conf.count("proxy_ssl_verify on;"), 1, "only the https mirror")
        self.assertNotIn("location /debian/", conf, "a full copy is served from its folder")
        self.assertIn("location = /_thothnas/deb.cache.sources", conf, "caches get a client file too")
        self.assertTrue(am.CACHE_DIR.startswith("."), "hidden by the deny rule for dot names")

    def test_resolvers(self):
        d = support.scratch("am-resolv-")
        with open(os.path.join(d, "resolv.conf"), "w") as f:
            f.write("# x\nnameserver 10.0.0.1\nnameserver fe80::1%eth0\nnameserver 2001:db8::53\nsearch lan\n")
        real = open
        with mock.patch("builtins.open", lambda p, *a, **k: real(os.path.join(d, "resolv.conf") if p ==
                                                                  "/etc/resolv.conf" else p, *a, **k)):
            self.assertEqual(am._resolvers(), ["10.0.0.1", "[2001:db8::53]"])
        with mock.patch("builtins.open", side_effect=OSError):
            self.assertEqual(am._resolvers(), ["127.0.0.53"])

    @unittest.skipUnless(shutil.which("nginx") or os.path.exists(am.NGINX), "needs nginx")
    def test_nginx_takes_it(self):
        self.add_cache()
        d = support.scratch("am-nginx-")
        conf = am._conf({"port": "18070", "folder": d}, []).replace("user www-data;", "").replace(
            f"/var/log/{am.UNIT}-error.log", f"{d}/error.log").replace(f"pid /run/{am.UNIT}.pid", f"pid {d}/x.pid")
        conf = conf.replace(am.STATE, d)
        for t in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
            os.makedirs(os.path.join(d, "tmp", t))
        path = os.path.join(d, "nginx.conf")
        with open(path, "w") as f:
            f.write(conf)
        r = subprocess.run([shutil.which("nginx") or am.NGINX, "-t", "-q", "-c", path, "-e", f"{d}/error.log"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_keys_published(self):
        keys = support.scratch("am-keys-")
        open(os.path.join(keys, "thothnas-mirror-gone.asc"), "w").close()
        with mock.patch.object(am, "KEYS", keys):
            am._publish_keys()
        self.assertEqual(os.listdir(keys), ["thothnas-mirror-custom.asc"])
        with open(os.path.join(keys, "thothnas-mirror-custom.asc")) as f:
            self.assertEqual(f.read(), KEY + "\n")


class Forms(unittest.TestCase):
    def setUp(self):
        support.clear("aptmirror_mirrors", "settings")
        support.installed(self)
        self.folder = support.scratch("am-folder-")
        am.svc.save_settings(am.PREFIX, {"folder": self.folder})
        for p in (mock.patch.object(am, "sync_cron"), mock.patch.object(am, "_refresh"),
                  mock.patch.object(am, "_running", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((am.aptmirror_bp, "/aptmirror")))

    def post(self, **over):
        d = {"name": "debian", "host": "deb.debian.org", "root": "/debian/", "dists": "trixie trixie-updates",
             "sections": "main, contrib", "arches": "amd64"}
        d.update(over)
        return self.c.post("/aptmirror/api/mirrors", json=d)

    def test_saved(self):
        r = self.post()
        self.assertEqual(r.status_code, 200, r.get_json())
        m = am._mirrors()[0]
        self.assertEqual((m["root"], m["dists"], m["sections"]), ("debian", "trixie,trixie-updates", "main,contrib"))

    def test_refused(self):
        self.post()
        cases = {
            "name": ({"name": "Debian Main"}, "lower-case"),
            "name folder": ({"name": "../x"}, "lower-case"),
            "method": ({"method": "ftp"}, "http, https or rsync"),
            "host": ({"host": "deb.debian.org/debian"}, "server to copy from"),
            "root": ({"root": "debian; rm"}, "folder on that server"),
            "dists": ({"dists": ""}, "at least one release"),
            "dists symbol": ({"dists": "trixie$x"}, "at least one release"),
            "sections": ({"sections": ""}, "at least one component"),
            "arches": ({"arches": "amd 64;"}, "architectures"),
            "nothing": ({"arches": "", "source": False}, "at least one architecture"),
            "keyring": ({"keyring": "mine"}, "signature"),
            "key": ({"keyring": "custom", "key": "abc"}, "paste the repository's key"),
            "email": ({"email": "maybe"}, "notification"),
            "cron": ({"cron": "daily"}, "cron"),
            "taken": ({}, "already a mirror"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what):
                r = self.post(**{"name": "other", **over}) if what != "taken" else self.post()
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_rename_moves_the_folder(self):
        self.post()
        os.makedirs(os.path.join(self.folder, "debian", "dists"))
        mid = am._mirrors()[0]["id"]
        d = {"name": "deb", "host": "deb.debian.org", "root": "debian", "dists": "trixie", "sections": "main",
             "arches": "amd64"}
        self.assertEqual(self.c.put(f"/aptmirror/api/mirrors/{mid}", json=d).status_code, 200)
        self.assertEqual(os.listdir(self.folder), ["deb"])
        os.makedirs(os.path.join(self.folder, "other"))
        r = self.c.put(f"/aptmirror/api/mirrors/{mid}", json={**d, "name": "other"})
        self.assertEqual(r.status_code, 409)

    def test_cache_needs_a_root_only_folder(self):
        # The scratch folder belongs to whoever runs the tests, not root
        r = self.post(name="cache", mode="cache", arches="", source=False)
        self.assertEqual(r.status_code, 400)
        self.assertIn("other than root", r.get_json()["error"])
        self.assertEqual(self.post(name="copy").status_code, 200, "a full copy doesn't mind")

    @mock.patch.object(am, "cache_folder_error", return_value="")
    def test_cache(self, _):
        r = self.post(name="cache", mode="cache", arches="", source=False, cron="30 3 * * *", i18n=True)
        self.assertEqual(r.status_code, 200, r.get_json())
        m = am._mirrors()[0]
        self.assertEqual((m["mode"], m["cron"], m["i18n"]), ("cache", "", 0),
                         "a cache has no schedule and needs no architectures")
        self.assertEqual(am.cron_jobs(), [])
        r = self.post(name="other", mode="cache", method="rsync")
        self.assertIn("http or https", r.get_json()["error"])
        self.assertIn("full copy or a cache", self.post(name="other", mode="proxy").get_json()["error"])
        self.assertEqual(self.c.post(f"/aptmirror/api/mirrors/{m['id']}/run").status_code, 400)
        out = []
        self.assertEqual(am.sync(m, out.append), 0)
        self.assertIn("nothing to update", out[0])
        self.assertEqual(os.listdir(self.folder), [], "debmirror never ran")

    def test_busy(self):
        self.post()
        mid = am._mirrors()[0]["id"]
        with mock.patch.object(am, "_running", return_value=["debian"]):
            self.assertEqual(self.c.delete(f"/aptmirror/api/mirrors/{mid}").status_code, 409)
            self.assertEqual(self.c.post(f"/aptmirror/api/mirrors/{mid}/run").status_code, 409)

    def test_delete_with_files(self):
        self.post()
        os.makedirs(os.path.join(self.folder, "debian", "pool"))
        mid = am._mirrors()[0]["id"]
        with support.InlineTasks(am):
            self.c.delete(f"/aptmirror/api/mirrors/{mid}?files=1")
        self.assertEqual(os.listdir(self.folder), [])

    def test_settings(self):
        with support.InlineTasks(am), mock.patch.object(am, "apply", return_value=0):
            for d, why in (({"port": "web"}, "a number"), ({"port": -1}, "1 to 65535"),
                           ({"folder": "/srv/my mirror"}, "existing folder"), ({"folder": '/srv/"x'}, "existing folder"),
                           ({"folder": "relative"}, "existing folder"), ({"enabled": True, "folder": ""}, "first"),
                           ({"cache_size": "lots"}, "number of GB"), ({"cache_size": -5}, "1 to 100000")):
                with self.subTest(d):
                    r = self.c.put("/aptmirror/api/settings", json=d)
                    self.assertEqual(r.status_code, 400)
                    self.assertIn(why, r.get_json()["error"])
            with mock.patch("config.load_config", return_value=mock.Mock(port=8070)):
                self.assertIn("web interface", self.c.put("/aptmirror/api/settings", json={"port": 8070})
                              .get_json()["error"])
            self.assertEqual(self.c.put("/aptmirror/api/settings", json={"folder": self.folder + "/", "port": 8071,
                                                                         "cache_size": "40"}).status_code, 200)
            self.assertEqual(am._settings()["cache_size"], "40")


class CacheFolder(unittest.TestCase):
    """nginx starts as root and gives the cache folder to www-data following
    symlinks: the folder holding it must be root's alone, and ThothNAS never
    follows a symlink in the cache folder's place either."""

    def stat(self, uid, mode):
        real = os.stat
        return mock.patch.object(am.os, "stat", lambda p, *a, **k: mock.Mock(st_uid=uid, st_mode=0o40000 | mode)
                                 if p == "/srv/mirror" else real(p, *a, **k))

    def test_folder_owner_and_mode(self):
        with self.stat(0, 0o755):
            self.assertEqual(am.cache_folder_error("/srv/mirror"), "")
        for uid, mode in ((0, 0o775), (0, 0o777), (0, 0o2775), (1000, 0o755)):
            with self.subTest(uid=uid, mode=oct(mode)), self.stat(uid, mode):
                self.assertIn("other than root", am.cache_folder_error("/srv/mirror"))
        self.assertIn("can't be read", am.cache_folder_error("/no/such/folder"))

    def test_planted_symlink_is_refused(self):
        folder, victim = support.scratch("am-cache-"), support.scratch("am-victim-")
        os.symlink(victim, os.path.join(folder, am.CACHE_DIR))
        chowns = []
        with mock.patch.object(am.os, "fchown", lambda *a: chowns.append(a)), \
                mock.patch.object(am.os, "chown", lambda *a, **k: chowns.append(a)):
            with self.assertRaises(OSError) as e:
                am.make_cache_dir(folder)
        self.assertIn("symlink", str(e.exception))
        self.assertEqual(chowns, [], "nothing changed hands")

    def test_made_and_given_to_www_data(self):
        folder = support.scratch("am-cache-")
        chowns = []
        www = mock.Mock(pw_uid=33, pw_gid=33)
        with mock.patch.object(am.os, "fchown", lambda fd, u, g: chowns.append((u, g))), \
                mock.patch.object(am.pwd, "getpwnam", return_value=www):
            path = am.make_cache_dir(folder)
            am.make_cache_dir(folder)
        self.assertEqual(path, os.path.join(folder, am.CACHE_DIR))
        self.assertTrue(os.path.isdir(path) and not os.path.islink(path))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o750)
        self.assertEqual(chowns, [(33, 33), (33, 33)])

    def test_apply_refuses_an_open_folder(self):
        support.clear("aptmirror_mirrors", "settings")
        folder = support.scratch("am-apply-")
        am.svc.save_settings(am.PREFIX, {"enabled": "1", "folder": folder})
        with support.db.get_db() as conn:
            m = mirror(name="deb.cache", mode="cache")
            conn.execute(f"INSERT INTO aptmirror_mirrors ({', '.join(m)}) VALUES ({', '.join('?' * len(m))})",
                         list(m.values()))
        scratch = support.scratch("am-state-")
        out = []
        with mock.patch.object(am, "CONF_DIR", scratch), mock.patch.object(am, "STATE", scratch), \
                mock.patch.object(am, "_publish_keys"), mock.patch.object(am, "_write") as write:
            self.assertEqual(am.apply(mock.Mock(write=out.append)), 1)
        self.assertIn("other than root", "".join(out))
        write.assert_not_called()
        self.assertEqual(os.listdir(folder), [], "no cache folder made")


if __name__ == "__main__":
    unittest.main()
