#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for System › Write cache's settings (modules/writecache.py):
the JSON tn-writecache reads, the systemd unit for each kind of cache, which
folders may be cached (only inside /var, never ThothNAS's own state or a
backup destination), services, sizes, the cache folder on a data disk, and
the settings route (old settings put back when the new ones can't be used).
bin/tn-writecache itself is tested as root by tests/test_writecache_tool.py.
findmnt and the tool are faked. Runs without root:

    python3 tests/test_writecache.py
"""

import json
import unittest
from unittest import mock

import support

from modules import writecache as wc


def settings(**over):
    s = dict(wc.DEFAULTS)
    s.update(over)
    return s


class Generated(unittest.TestCase):
    def test_config(self):
        paths = [{"path": "/var/log", "policy": "flush", "owner": "root:adm", "mode": "0755"},
                 {"path": "/var/tmp", "policy": "drop"}]
        c = wc.build_config(settings(enabled="1", paths=json.dumps(paths),
                                     services=json.dumps([{"name": "rsyslog", "action": "reload"}])))
        self.assertEqual(c["paths"], "/var/log = flush owner=root:adm mode=0755\n/var/tmp = drop\n")
        self.assertEqual(c["services"], "rsyslog = reload\n")
        self.assertEqual((c["enable"], c["workspace_type"], c["workspace_root"], c["tmpfs_size"]),
                         (True, "tmpfs", wc.RAM_ROOT, "25%"))
        self.assertFalse(c["flush_on_boot"], "only a cache on disk survives to be flushed at boot")
        c = wc.build_config(settings(backing="path", folder="/srv/cache", flush_on_boot="1", services="[]"))
        self.assertEqual((c["workspace_root"], c["tmpfs_size"], c["flush_on_boot"], c["services"]),
                         ("/srv/cache", "0%", True, ""))
        self.assertEqual(wc.build_config(settings(paths="not json"))["paths"], "\n")

    def test_unit(self):
        ram = wc.unit_text(settings())
        self.assertIn("RequiresMountsFor=/var\n", ram)
        self.assertIn("tmp.mount", ram)
        self.assertIn(f"ExecStop={wc.TOOL} rotateunmount\n", ram)
        self.assertIn("WantedBy=local-fs.target", ram)
        disk = wc.unit_text(settings(backing="path", folder="/srv/cache", rotate_on_shutdown="0"))
        self.assertIn("RequiresMountsFor=/srv/cache\n", disk)
        self.assertIn(f"ExecStop={wc.TOOL} unmount\n", disk)
        self.assertNotIn("tmp.mount", disk)


class Paths(unittest.TestCase):
    def test_good(self):
        out = wc._path_values([{"path": " /var/log/ ", "policy": "flush", "owner": "root:adm", "mode": "750"},
                               {"path": "/var/lib/dpkg/updates", "policy": "flush"}, {"path": "", "policy": "x"}])
        self.assertEqual(out, [{"path": "/var/log", "policy": "flush", "owner": "root:adm", "mode": "750"},
                               {"path": "/var/lib/dpkg/updates", "policy": "flush"}])
        self.assertEqual(wc._path_values("not a list"), [])

    def test_refused(self):
        cases = {
            "outside /var": ({"path": "/etc"}, "inside /var"),
            "var itself": ({"path": "/var"}, "inside /var"),
            "climbing out": ({"path": "/var/../etc"}, "inside /var"),
            "space": ({"path": "/var/my logs"}, "inside /var"),
            "our state": ({"path": "/var/lib/thothnas"}, "must always be on disk"),
            "around our state": ({"path": "/var/lib"}, "must always be on disk"),
            "dpkg": ({"path": "/var/lib/dpkg"}, "must always be on disk"),
            "policy": ({"path": "/var/log", "policy": "keep"}, "kept or thrown away"),
            "owner": ({"path": "/var/log", "owner": "Root"}, "owner looks like"),
            "colon": ({"path": "/var/log", "owner": ":"}, "owner looks like"),
            "mode": ({"path": "/var/log", "mode": "rwx"}, "octal"),
            "mode digits": ({"path": "/var/log", "mode": "0789"}, "octal"),
        }
        for what, (e, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as err:
                wc._path_values([{"policy": "flush", **e}])
            self.assertIn(why, str(err.exception))
        with self.assertRaises(ValueError):
            wc._path_values([{"path": "/var/log", "policy": "flush"}, {"path": "/var/log/", "policy": "drop"}])

    def test_services(self):
        self.assertEqual(wc._service_values([{"name": "rsyslog", "action": "reload"}, {"name": "rsyslog",
                                                                                     "action": "restart"}, {"name": ""}]),
                         [{"name": "rsyslog", "action": "reload"}], "listed once")
        for e in ({"name": "a b", "action": "reload"}, {"name": "x;y", "action": "reload"},
                  {"name": "nginx", "action": "kill"}):
            with self.subTest(e), self.assertRaises(ValueError):
                wc._service_values([e])


class Values(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(wc, "algorithms", return_value=["lzo", "zstd"]),
                  mock.patch.object(wc.svc, "backup_dests", return_value=[])):
            p.start()
            self.addCleanup(p.stop)

    def values(self, **d):
        return wc._values(d, settings())

    def test_good(self):
        v = self.values(enabled=True, tmpfs_size="2g", daily_time="04:30")
        self.assertEqual((v["enabled"], v["tmpfs_size"], v["daily_time"]), ("1", "2G", "04:30"))
        self.assertEqual(json.loads(v["paths"]), wc.DEFAULT_PATHS)
        v = self.values(backing="zram", zram_size="1g", zram_algo="zstd")
        self.assertEqual(v["zram_size"], "1G")

    def test_refused(self):
        cases = {
            "backing": ({"backing": "ssd"}, "where the cache is kept"),
            "journal": ({"journald": "off"}, "system journal"),
            "tmpfs": ({"tmpfs_size": "95%"}, "memory size"),
            "tmpfs unit": ({"tmpfs_size": "2T"}, "memory size"),
            "zram size": ({"backing": "zram", "zram_size": "0M"}, "compressed memory size"),
            "zram algorithm": ({"backing": "zram", "zram_algo": "brotli"}, "compression this kernel offers"),
            "time": ({"daily_time": "25:00"}, "daily flush time"),
            "nothing to cache": ({"enabled": True, "paths": []}, "at least one folder"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**d)
            self.assertIn(why, str(e.exception))
        with mock.patch.object(wc, "algorithms", return_value=[]), self.assertRaises(ValueError) as e:
            self.values(backing="zram")
        self.assertIn("no compressed memory", str(e.exception))

    def test_backups_never_cached(self):
        with mock.patch.object(wc.svc, "backup_dests", return_value=[
                {"path": "/var/backups/nas", "what": "backups", "section": "Rsync"}]):
            with self.assertRaises(ValueError) as e:
                self.values(paths=[{"path": "/var/backups", "policy": "flush"}])
        self.assertIn("Rsync", str(e.exception))

    def test_cache_folder(self):
        folder = support.scratch("wc-")
        mounts = {"data": f"{folder} ext4", "root": "/ ext4", "usb": f"{folder} vfat", "net": f"{folder} fuse.sshfs"}

        def findmnt(where):
            return mock.patch.object(wc, "_run", return_value=mock.Mock(stdout=mounts[where] + "\n"))
        with findmnt("data"):
            self.assertEqual(self.values(backing="path", folder=folder + "/")["folder"], folder)
        for where, why in (("root", "system disk"), ("usb", "vfat"), ("net", "fuse.sshfs")):
            with self.subTest(where), findmnt(where), self.assertRaises(ValueError) as e:
                self.values(backing="path", folder=folder)
            self.assertIn(why, str(e.exception))
        with findmnt("data"):
            for bad, why in (("/no/such", "existing folder"), ("relative", "existing folder")):
                with self.subTest(bad), self.assertRaises(ValueError) as e:
                    self.values(backing="path", folder=bad)
                self.assertIn(why, str(e.exception))
        odd = support.scratch("wc odd ")
        with findmnt("data"), self.assertRaises(ValueError) as e:
            self.values(backing="path", folder=odd)
        self.assertIn("spaces", str(e.exception), "RequiresMountsFor= is a space-separated list")


class Route(unittest.TestCase):
    def setUp(self):
        support.clear("settings")
        support.installed(self)
        for p in (mock.patch.object(wc, "algorithms", return_value=["zstd"]),
                  mock.patch.object(wc.svc, "backup_dests", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((wc.writecache_bp, "/writecache")))

    def test_saved_or_put_back(self):
        with support.InlineTasks(wc), mock.patch.object(wc, "apply", return_value=0):
            self.assertEqual(self.c.put("/writecache/api/settings", json={"tmpfs_size": "1G"}).status_code, 200)
        self.assertEqual(wc._settings()["tmpfs_size"], "1G")
        with support.InlineTasks(wc), mock.patch.object(wc, "apply", return_value=wc.KEPT):
            self.c.put("/writecache/api/settings", json={"tmpfs_size": "3G"})
        self.assertEqual(wc._settings()["tmpfs_size"], "1G", "apply kept the old setup, so the old settings stay")
        self.assertEqual(self.c.put("/writecache/api/settings", json={"backing": "x"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
