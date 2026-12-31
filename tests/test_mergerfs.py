#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for MergerFS pools (modules/mergerfs.py): which names,
folders, mount points and options are taken, the systemd mount unit written
for a pool, keeping other programs' units alone, and the page's routes. The
units go to a scratch folder and systemctl is faked; systemd-escape is the
real one. Runs without root:

    python3 tests/test_mergerfs.py
"""

import os
import shutil
import unittest
from unittest import mock

import support

from modules import mergerfs

ESCAPE = shutil.which("systemd-escape")


def values(**over):
    d = {"name": "media", "paths": "/srv/disk1\n/srv/disk2", "mountpoint": "/srv/mergerfs/media"}
    d.update(over)
    return mergerfs._values(d)


class Values(unittest.TestCase):
    def test_defaults(self):
        v = values()
        self.assertEqual(v["paths"], "/srv/disk1:/srv/disk2")
        self.assertEqual((v["policy"], v["minfreespace"], v["minfreespaceunit"]), ("pfrd", 4, "G"))
        self.assertEqual(v["options"], mergerfs.DEFAULT_OPTIONS)
        self.assertEqual(v["enabled"], 1)

    def test_paths_split_and_deduplicated(self):
        for text in ("/a\n/b", "/a:/b", "/a,/b", " /a ,\r\n/b:/a:", "/a\n\n/b\n"):
            with self.subTest(repr(text)):
                self.assertEqual(mergerfs._split_paths(text), ["/a", "/b"])
        self.assertEqual(mergerfs._split_paths(None), [])
        self.assertEqual(mergerfs._branches("/a::/b: "), ["/a", "/b"])

    def test_mount_point_tidied(self):
        self.assertEqual(values(mountpoint=" /srv/pool/ ")["mountpoint"], "/srv/pool")

    def test_options_the_form_sets_itself_dropped(self):
        v = values(options="defaults,allow_other,use_ino,nonempty,category.create=mfs,fsname=x,cache.files=off,"
                           " moveonenospc=true ,")
        self.assertEqual(v["options"], "defaults,cache.files=off,moveonenospc=true")
        self.assertEqual(values(options="")["options"], "")

    def test_refused(self):
        cases = {
            "name": [dict(name=""), dict(name=".hidden"), dict(name="-x"), dict(name="a b"), dict(name="a/b"),
                     dict(name="a;b")],
            "mount point": [dict(mountpoint="/"), dict(mountpoint="srv/pool"), dict(mountpoint="/srv/../etc"),
                            dict(mountpoint="/srv//pool"), dict(mountpoint="/srv/po$ol"), dict(mountpoint="/srv/a b'c")],
            "folders": [dict(paths=""), dict(paths="/"), dict(paths="relative"), dict(paths="/srv/a$b"),
                        dict(paths="/srv/a;b"), dict(paths='/srv/"a"'), dict(paths="/srv/a`id`"),
                        dict(paths="/srv/a|b"), dict(paths="/srv/a&b"), dict(paths="/srv/a\\b"),
                        dict(paths="/srv/a\tb"), dict(paths="/srv/mergerfs/media")],
            "policy": [dict(policy="fastest"), dict(policy="mfs;x")],
            "free space": [dict(minfreespace=-1), dict(minfreespace=100000), dict(minfreespace="lots"),
                           dict(minfreespaceunit="T"), dict(minfreespaceunit="g")],
            "options": [dict(options="a b"), dict(options="x=$(id)"), dict(options="x=a;b"), dict(options="x='y'"),
                        dict(options="=y")],
        }
        for what, overs in cases.items():
            for over in overs:
                with self.subTest(what, **{k: repr(v) for k, v in over.items()}):
                    with self.assertRaises(ValueError):
                        values(**over)

    def test_taken(self):
        for over in (dict(name="a_b.c-1"), dict(paths="/srv/disk*"), dict(paths="/srv/dísk 1/media"),
                     dict(policy="epmfs"), dict(minfreespace=0, minfreespaceunit="K"), dict(minfreespace=99999),
                     dict(options="moveonenospc=true,cache.files=partial,dropcacheonclose=true,func.getattr=newest"),
                     dict(enabled=False)):
            with self.subTest(**{k: repr(v) for k, v in over.items()}):
                values(**over)

    def test_every_policy(self):
        for p in mergerfs.POLICIES:
            values(policy=p)


class Requires(unittest.TestCase):
    def test_plain_and_glob(self):
        d = support.scratch("mfs-")
        for name in ("disk1", "disk2", "lost+found", "other"):
            os.mkdir(os.path.join(d, name))
        pool = {"paths": f"/srv/a:{d}/disk*:{d}/lost+found:/srv/a"}
        self.assertEqual(mergerfs._requires(pool), ["/srv/a", f"{d}/disk1", f"{d}/disk2", d, f"{d}/lost+found"])

    def test_glob_of_a_folder(self):
        d = support.scratch("mfs-")
        os.mkdir(os.path.join(d, "x"))
        self.assertEqual(mergerfs._requires({"paths": f"{d}/*"}), [f"{d}/x", d])
        self.assertEqual(mergerfs._requires({"paths": "/no/such/disk?"}), ["/no/such"])


@unittest.skipUnless(ESCAPE, "needs systemd-escape")
class Units(unittest.TestCase):
    def setUp(self):
        support.clear("mergerfs_pools")
        self.dir = support.scratch("units-")
        self.calls = []

        def systemctl(*args, timeout=60):
            self.calls.append(args)
            return mock.Mock(returncode=0, stdout="", stderr="")
        for p in (mock.patch.object(mergerfs, "UNIT_DIR", self.dir),
                  mock.patch.object(mergerfs, "_systemctl", side_effect=systemctl)):
            p.start()
            self.addCleanup(p.stop)

    def add(self, **over):
        v = values(**over)
        with support.db.get_db() as conn:
            return conn.execute(f"INSERT INTO mergerfs_pools ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                                list(v.values())).lastrowid

    def unit(self, name):
        with open(os.path.join(self.dir, name)) as f:
            return f.read()

    def test_unit_text(self):
        pool = values(name="media", paths="/srv/d1:/srv/100%", mountpoint="/srv/pool 50%",
                      options="cache.files=off", minfreespace=20, minfreespaceunit="M", policy="mfs")
        text = mergerfs._unit_text(pool)
        self.assertIn(f"Description={mergerfs.UNIT_MARK} media\n", text)
        self.assertIn("What=/srv/d1:/srv/100%%\n", text, "% is a systemd specifier")
        self.assertIn("Where=/srv/pool 50%%\n", text)
        self.assertIn("Type=fuse.mergerfs\n", text)
        self.assertIn("Options=category.create=mfs,minfreespace=20M,fsname=media,cache.files=off\n", text)
        self.assertIn('RequiresMountsFor="/srv/d1" "/srv/100%%"\n', text)
        # A pool whose disk is missing mustn't stop the system booting
        self.assertIn("WantedBy=multi-user.target", text)
        self.assertNotIn("local-fs.target", text)

    def test_written_enabled_and_removed(self):
        a = self.add()
        self.add(name="off", mountpoint="/srv/mergerfs/off", enabled=False)
        changed = mergerfs.apply_units()
        self.assertEqual(changed, {"srv-mergerfs-media.mount", "srv-mergerfs-off.mount"})
        self.assertIn("Where=/srv/mergerfs/media", self.unit("srv-mergerfs-media.mount"))
        self.assertEqual(oct(os.stat(os.path.join(self.dir, "srv-mergerfs-media.mount")).st_mode & 0o777), "0o644")
        self.assertIn(("daemon-reload",), self.calls)
        self.assertIn(("enable", "srv-mergerfs-media.mount"), self.calls)
        self.assertIn(("disable", "srv-mergerfs-off.mount"), self.calls)
        # Nothing changed: nothing written, no reload
        self.calls.clear()
        self.assertEqual(mergerfs.apply_units(), set())
        self.assertNotIn(("daemon-reload",), self.calls)
        # A deleted pool's unit is stopped and removed
        with support.db.get_db() as conn:
            conn.execute("DELETE FROM mergerfs_pools WHERE id = ?", (a,))
        self.calls.clear()
        mergerfs.apply_units()
        self.assertFalse(os.path.exists(os.path.join(self.dir, "srv-mergerfs-media.mount")))
        self.assertIn(("disable", "--now", "srv-mergerfs-media.mount"), self.calls)
        self.assertIn(("daemon-reload",), self.calls)

    def test_other_programs_units_left_alone(self):
        foreign = os.path.join(self.dir, "srv-mergerfs-media.mount")
        with open(foreign, "w") as f:
            f.write("[Unit]\nDescription=someone else's\n")
        other = os.path.join(self.dir, "srv-other.mount")
        with open(other, "w") as f:
            f.write("[Unit]\nDescription=not ours either\n")
        self.add()
        with self.assertLogs("modules.mergerfs", "ERROR") as logs:
            mergerfs.apply_units()
        self.assertIn("isn't ThothNAS's", logs.output[0])
        self.assertEqual(self.unit("srv-mergerfs-media.mount"), "[Unit]\nDescription=someone else's\n")
        self.assertTrue(os.path.exists(other), "a unit that isn't ours is never removed")
        self.assertEqual(mergerfs._our_units(), set())

    def test_bad_or_clashing_pool_left_out(self):
        self.add()
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO mergerfs_pools (name, paths, mountpoint, policy) VALUES "
                         "('twin', '/srv/x', '/srv/mergerfs/media', 'mfs'), ('bad', '/srv/a$b', '/srv/bad', 'mfs')")
        with self.assertLogs("modules.mergerfs", "ERROR") as logs:
            changed = mergerfs.apply_units()
        self.assertEqual(changed, {"srv-mergerfs-media.mount"})
        text = "\n".join(logs.output)
        self.assertIn("twin left out: another pool has the same mount point", text)
        self.assertIn("bad left out", text)

    def test_escaped_unit_names(self):
        self.add(name="sp", mountpoint="/srv/my pool-1")
        self.assertEqual(mergerfs.apply_units(), {"srv-my\\x20pool\\x2d1.mount"})


@unittest.skipUnless(ESCAPE, "needs systemd-escape")
class Routes(Units):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.state = {}
        for p in (mock.patch.object(mergerfs, "_state", side_effect=lambda pool: self.state.get(pool["mountpoint"],
                                                                                                "unmounted")),
                  mock.patch.object(mergerfs, "_start", return_value={"success": True, "stdout": "", "stderr": ""}),
                  mock.patch.object(mergerfs, "_get_mounted_pools", return_value=[]),
                  mock.patch.object(mergerfs.svc, "path_users", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((mergerfs.mergerfs_bp, "/mergerfs")))

    def post(self, **over):
        d = {"name": "media", "paths": "/srv/disk1\n/srv/disk2", "mountpoint": "/srv/mergerfs/media"}
        d.update(over)
        return self.c.post("/mergerfs/api/pools", json=d)

    def test_create_and_list(self):
        r = self.post()
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()["warning"], "")
        mergerfs._start.assert_called_once()
        pools = self.c.get("/mergerfs/api/pools").get_json()
        self.assertEqual(pools[0]["branches"], ["/srv/disk1", "/srv/disk2"])
        self.assertEqual(pools[0]["state"], "unmounted")
        self.assertTrue(os.path.exists(os.path.join(self.dir, "srv-mergerfs-media.mount")))

    def test_refused(self):
        self.post()
        cases = {
            "missing": ({"name": ""}, "required"),
            "bad": ({"name": "x", "mountpoint": "/srv/x", "paths": "/a;b"}, "can't be used"),
            "same mount point": ({"name": "other"}, "already uses that mount point"),
            "same name": ({"mountpoint": "/srv/elsewhere"}, "already used"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what):
                r = self.post(**over)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_foreign_unit_refused(self):
        with open(os.path.join(self.dir, "srv-taken.mount"), "w") as f:
            f.write("[Unit]\nDescription=someone else's\n")
        r = self.post(mountpoint="/srv/taken")
        self.assertEqual(r.status_code, 400)
        self.assertIn("isn't ThothNAS's", r.get_json()["error"])

    def test_start_fails(self):
        mergerfs._start.return_value = {"success": False, "stdout": "", "stderr": "fuse: device not found"}
        r = self.post()
        self.assertEqual(r.status_code, 200)
        self.assertIn("mounting failed: fuse: device not found", r.get_json()["warning"])

    def test_update_and_delete(self):
        self.post()
        pid = self.c.get("/mergerfs/api/pools").get_json()[0]["id"]
        r = self.c.put(f"/mergerfs/api/pools/{pid}", json={"name": "media", "paths": "/srv/disk3",
                                                          "mountpoint": "/srv/mergerfs/new"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertFalse(os.path.exists(os.path.join(self.dir, "srv-mergerfs-media.mount")))
        self.assertIn("What=/srv/disk3", self.unit("srv-mergerfs-new.mount"))
        self.assertEqual(self.c.put("/mergerfs/api/pools/999", json={"name": "x", "paths": "/a",
                                                                      "mountpoint": "/b"}).status_code, 404)
        # Still used by a share: not deleted
        with mock.patch.object(mergerfs.svc, "path_users", return_value=[{"section": "Samba", "what": "share media"}]):
            r = self.c.delete(f"/mergerfs/api/pools/{pid}")
        self.assertEqual(r.status_code, 409)
        self.assertIn("Samba (share media)", r.get_json()["error"])
        self.assertEqual(self.c.delete(f"/mergerfs/api/pools/{pid}").status_code, 200)
        self.assertEqual(os.listdir(self.dir), [])
        self.assertEqual(self.c.delete(f"/mergerfs/api/pools/{pid}").status_code, 404)

    def test_moving_a_mounted_pool_unmounts_it_first(self):
        self.post()
        pid = self.c.get("/mergerfs/api/pools").get_json()[0]["id"]
        self.state["/srv/mergerfs/media"] = "mounted"
        with mock.patch.object(mergerfs, "_stop", return_value="target is busy (is something still using it?)"):
            r = self.c.put(f"/mergerfs/api/pools/{pid}", json={"name": "media", "paths": "/srv/disk1",
                                                              "mountpoint": "/srv/mergerfs/new"})
        self.assertEqual(r.status_code, 409)
        self.assertIn("target is busy", r.get_json()["error"])
        self.assertEqual(self.c.get("/mergerfs/api/pools").get_json()[0]["mountpoint"], "/srv/mergerfs/media",
                         "nothing saved")


if __name__ == "__main__":
    unittest.main()
