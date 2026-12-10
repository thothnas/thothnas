#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for sharing disks over the network: iSCSI targets
(modules/tgt.py) and NVMe over TCP (modules/nvmet.py). Only a free disk or
a disk image is ever exported, never the system disk, a disk in use or one
of the system's files; the target and subsystem configuration; who may
connect; the image files. tgtadm, lsblk and nvmet's tool are faked. Runs
without root:

    python3 tests/test_blockshares.py
"""

import json
import os
import unittest
from unittest import mock

import support

from modules import nvmet, tgt

IQN = "iqn.2026-11.lan.nas:photos"
NQN = "nqn.2026-11.lan.nas:photos"
LSBLK = {"blockdevices": [
    {"path": "/dev/sda", "type": "disk", "size": 500e9, "children": [{"path": "/dev/sda1", "type": "part",
                                                                    "fstype": "ext4", "mountpoint": "/"}]},
    {"path": "/dev/sdb", "type": "disk", "size": 2000e9, "model": "WD"},
    {"path": "/dev/sdc", "type": "disk", "size": 2000e9, "fstype": "ext4"},
    {"path": "/dev/zram0", "type": "disk", "size": 1e9},
]}


class Base(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        support.clear("tgt_targets", "tgt_images", "nvmet_links", "nvmet_subsystems", "nvmet_ports", "settings")
        self.dir = support.scratch("blk-")
        self.image = os.path.join(self.dir, "disk.img")
        with open(self.image, "wb") as f:
            f.truncate(1 << 20)
        run = support.FakeRun({"lsblk": (0, json.dumps(LSBLK), ""), "tgtadm": (0, "", ""),
                               "systemctl": (3, "inactive\n", "")})
        for p in (mock.patch.object(tgt.subprocess, "run", run),
                  mock.patch.object(tgt.os.path, "exists", side_effect=lambda p: p.startswith("/dev/sd")
                                    or os.path.lexists(p))):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((tgt.tgt_bp, "/tgt"), (nvmet.nvmet_bp, "/nvmet")))
        self.tasks = support.InlineTasks(tgt, nvmet)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)
        for m in (tgt, nvmet):
            p = mock.patch.object(m, "apply", return_value=0)
            p.start()
            self.addCleanup(p.stop)


class Candidates(Base):
    def test_only_free_disks(self):
        self.assertEqual([b["device"] for b in tgt._block_candidates()], ["/dev/sdb"],
                         "not the system disk, a formatted one or zram")


class Targets(Base):
    def target(self, **over):
        return self.c.post("/tgt/api/targets", json={"name": "photos", "iqn": IQN, "backing": "/dev/sdb", **over})

    def test_saved(self):
        self.assertEqual(self.target().status_code, 200)
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO tgt_images (path) VALUES (?)", (self.image,))
        self.assertEqual(self.target(name="img", iqn=IQN + "2", backing=self.image).status_code, 200)

    def test_never_the_system_or_a_disk_in_use(self):
        for backing in ("/dev/sda", "/dev/sda1", "/dev/sdc", "/etc/shadow", "/dev/sdb,/dev/sda", self.image):
            with self.subTest(backing):
                r = self.target(backing=backing)
                self.assertEqual(r.status_code, 400)
                self.assertIn("isn't a disk image made here or a free disk", r.get_json()["error"])

    def test_its_own_disk_stays_allowed(self):
        """The client writes its own filesystem onto the disk; editing the target must still work."""
        self.target()
        tid = self.c.get("/tgt/api/state").get_json()["targets"][0]["id"]
        with mock.patch.object(tgt, "_block_candidates", return_value=[]):   # it has a filesystem now
            r = self.c.put(f"/tgt/api/targets/{tid}", json={"name": "photos", "iqn": IQN, "backing": "/dev/sdb",
                                                            "extra": "# edited"})
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertEqual(self.target(name="other", iqn=IQN + "x").status_code, 400, "but no other target")

    def test_refused(self):
        for over, why in (({"name": "Photos Disk"}, "name:"), ({"iqn": "photos"}, "IQN"), ({"backing": ""}, "at least one"),
                          ({"extra": "</target>\n<target iqn.x>"}, "not blocks"),
                          ({"initiators": "10.0.0.5 </target>"}, "not blocks")):
            with self.subTest(over):
                self.assertIn(why, self.target(**over).get_json()["error"])

    def test_conf(self):
        t = {"iqn": IQN.upper(), "backing": "/dev/sdb,/srv/a.img", "initiators": "192.168.1.0/24 iqn.2026-11.lan.pc",
             "extra": "  incominguser anna secret  \n"}
        self.assertEqual(tgt._target_conf(t).split("\n", 1)[1],
                         f"<target {IQN}>\n    backing-store /dev/sdb\n    backing-store /srv/a.img\n"
                         "    initiator-address 192.168.1.0/24\n    initiator-name iqn.2026-11.lan.pc\n"
                         "    incominguser anna secret\n</target>\n")

    def test_images(self):
        path = os.path.join(self.dir, "new.img")
        with mock.patch.object(tgt.subprocess, "run", support.FakeRun({"truncate": (0, "", "")})) as run:
            self.assertEqual(self.c.post("/tgt/api/images", json={"path": path, "size_gb": 10}).status_code, 200)
            self.assertEqual(run.calls[-1], ["truncate", "-s", "10G", path], "sparse")
        for d, why in (({"path": path + "2", "size_gb": 0}, "whole number"), ({"path": "/no/such/x.img", "size_gb": 1},
                       "existing folder"), ({"path": os.path.join(self.dir, "a b.img"), "size_gb": 1}, "without spaces"),
                       ({"path": self.image, "size_gb": 1}, "already exists")):
            with self.subTest(d):
                self.assertIn(why, self.c.post("/tgt/api/images", json=d).get_json()["error"])


class Namespaces(Base):
    def subsystem(self, sub_id=None, **over):
        body = {"nqn": NQN, "namespaces": [{"path": "/dev/sdb"}], "allow_any": True, **over}
        if sub_id:
            return self.c.put(f"/nvmet/api/subsystems/{sub_id}", json=body)
        return self.c.post("/nvmet/api/subsystems", json=body)

    def blk(self):
        """os.stat that says /dev/sd* are block devices."""
        import stat as st
        real = os.stat
        return mock.patch.object(nvmet.os, "stat", side_effect=lambda p, *a, **kw: mock.Mock(
            st_mode=st.S_IFBLK | 0o660) if str(p).startswith("/dev/sd") else real(p, *a, **kw))

    def test_free_disk_and_image(self):
        with self.blk(), mock.patch.object(nvmet.os.path, "realpath", side_effect=lambda p: p):
            self.assertEqual(self.subsystem().status_code, 200)
            self.assertEqual(self.subsystem(nqn=NQN + "2", namespaces=[{"path": self.image}]).status_code, 200)

    def test_never_the_system(self):
        with self.blk(), mock.patch.object(nvmet.os.path, "realpath", side_effect=lambda p: p):
            for path in ("/dev/sda", "/dev/sdc", "/etc/hostname", "/boot", "/no/such"):
                with self.subTest(path):
                    self.assertEqual(self.subsystem(namespaces=[{"path": path}]).status_code, 400)

    def test_a_link_to_a_system_file(self):
        link = os.path.join(self.dir, "innocent.img")
        os.symlink("/etc/hostname", link)
        self.assertIn("disk image file", self.subsystem(namespaces=[{"path": link}]).get_json()["error"])

    def test_refused(self):
        with self.blk(), mock.patch.object(nvmet.os.path, "realpath", side_effect=lambda p: p):
            for over, why in (({"nqn": "photos"}, "NQN"), ({"namespaces": []}, "at least one"),
                              ({"allow_any": False, "hosts": ""}, "host NQNs"), ({"allow_any": False, "hosts": "pc1"},
                                                                                 "not a host NQN"),
                              ({"namespaces": [{"path": "/dev/sdb", "nsid": 1}, {"path": self.image, "nsid": 1}]},
                               "unique"), ({"serial": "x" * 21}, "serial")):
                with self.subTest(over):
                    self.assertIn(why, self.subsystem(**over).get_json()["error"])

    def test_config(self):
        with self.blk(), mock.patch.object(nvmet.os.path, "realpath", side_effect=lambda p: p):
            self.subsystem(allow_any=False, hosts="nqn.2014-08.org.nvmexpress:uuid:pc1")
        self.c.post("/nvmet/api/ports", json={"addr": "", "port": 4420})
        with mock.patch.object(nvmet, "_local_ips", return_value=set()):
            cfg = nvmet.build_config()
        sub = cfg["subsystems"][0]
        self.assertEqual(sub["allowed_hosts"], ["nqn.2014-08.org.nvmexpress:uuid:pc1"])
        self.assertEqual(sub["attr"]["allow_any_host"], "0")
        self.assertEqual(sub["namespaces"][0]["nsid"], 1)
        self.assertEqual(cfg["ports"][0]["addr"]["traddr"], "0.0.0.0")
        self.assertEqual(cfg["ports"][0]["subsystems"], [NQN], "offered on every port by default")
        for d in ({"addr": "nas.local"}, {"addr": "fd00::1", "adrfam": "ipv4"}, {"port": 0.5}):
            self.assertEqual(self.c.post("/nvmet/api/ports", json=d).status_code, 400)


if __name__ == "__main__":
    unittest.main()
