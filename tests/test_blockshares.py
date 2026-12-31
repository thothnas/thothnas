#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for sharing disks over the network: iSCSI targets
(modules/tgt.py) and NVMe over TCP (modules/nvmet.py). Only a free disk or
a disk image is ever exported, never the system disk, a disk in use or one
of the system's files; the target and subsystem configuration; who may
connect; the image files. A disk shared by one is offered to neither again,
nor to the pages that format, mount or build on disks; disks are kept by
names that survive a reboot; a target turned off or changed while in use has
its initiators disconnected so tgt applies it. tgtadm, lsblk, sysfs, /dev and
nvmet's tool are faked. Runs without root:

    python3 tests/test_blockshares.py
"""

import json
import os
import unittest
from unittest import mock

import support

from modules import blockdev, nvmet, tgt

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
        self.sys = os.path.join(self.dir, "sys")
        os.makedirs(self.sys)
        for p in (mock.patch.object(tgt.subprocess, "run", run),
                  mock.patch.object(tgt.os.path, "exists", side_effect=lambda p: p.startswith("/dev/sd")
                                    or os.path.lexists(p)),
                  # The machine's own disks and their by-id names stay out of it
                  mock.patch.object(blockdev, "SYS_BLOCK", self.sys),
                  mock.patch.object(blockdev, "stable_path", side_effect=lambda p: p),
                  mock.patch.object(tgt, "is_installed", return_value=True),
                  # tgt serves them here (tests/test_lio.py has LIO)
                  mock.patch.object(tgt, "lio_problem", return_value="not in these tests"),
                  mock.patch.object(tgt, "tgt_problem", return_value="")):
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


class SharedOnce(Base):
    """A disk shared over one protocol is the client's: never shared again
    over the other, offered to a RAID, LVM or pool, formatted or mounted."""

    def share_over_iscsi(self):
        self.assertEqual(self.c.post("/tgt/api/targets", json={"name": "photos", "iqn": IQN, "backing": "/dev/sdb"})
                         .status_code, 200)

    def test_not_offered_again(self):
        self.share_over_iscsi()
        self.assertEqual(tgt._block_candidates(), [])
        self.assertEqual(self.c.get("/nvmet/api/state").get_json()["blocks"], [])
        r = self.c.post("/tgt/api/targets", json={"name": "again", "iqn": IQN + "2", "backing": "/dev/sdb"})
        self.assertEqual(r.status_code, 400, "nor by a second target")

    def test_nvme_refuses_it(self):
        self.share_over_iscsi()
        import stat as st
        real = os.stat
        with mock.patch.object(nvmet.os, "stat", side_effect=lambda p, *a, **kw: mock.Mock(st_mode=st.S_IFBLK | 0o660)
                               if str(p).startswith("/dev/sd") else real(p, *a, **kw)), \
                mock.patch.object(nvmet.os.path, "realpath", side_effect=lambda p: p):
            r = self.c.post("/nvmet/api/subsystems", json={"nqn": NQN, "namespaces": [{"path": "/dev/sdb"}],
                                                           "allow_any": True})
        self.assertEqual(r.status_code, 400)
        self.assertIn("iSCSI Targets (target photos)", r.get_json()["error"])

    def test_iscsi_refuses_an_nvme_disk(self):
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO nvmet_subsystems (nqn, namespaces, hosts, allow_any, enabled) VALUES (?, ?, '[]', 1, 1)",
                         (NQN, json.dumps([{"path": "/dev/sdb"}])))
        r = self.c.post("/tgt/api/targets", json={"name": "photos", "iqn": IQN, "backing": "/dev/sdb"})
        self.assertEqual(r.status_code, 400)

    def test_free_devices_and_in_use(self):
        """The RAID and LVM pages' list, and what RAID asks before stopping an array."""
        self.share_over_iscsi()
        with mock.patch.object(blockdev.subprocess, "run", support.FakeRun({"lsblk": (0, json.dumps(LSBLK), ""),
                                                                             "findmnt": (1, "", "")})):
            self.assertNotIn("/dev/sdb", [d["device"] for d in blockdev.free_devices()])
            self.assertIn("shared over the network by iSCSI Targets", blockdev.in_use("/dev/sdb"))

    def test_not_while_uninstalled(self):
        """Its targets stay in the database, but nothing serves them."""
        self.share_over_iscsi()
        with mock.patch.object(tgt, "is_installed", return_value=False):
            self.assertEqual(blockdev.exported(), {})

    def sysfs(self):
        """sdb with partitions sdb1 and sdb2; md0 built on sdc1."""
        dev = os.path.join(self.dir, "devices")
        for d in ("sdb/sdb1", "sdb/sdb2", "sdc/sdc1/holders/md0", "md0/slaves/sdc1"):
            os.makedirs(os.path.join(dev, d))
        for part in ("sdb/sdb1", "sdb/sdb2", "sdc/sdc1"):
            open(os.path.join(dev, part, "partition"), "w").close()
        for d in ("sdb", "sdb/sdb1", "sdb/sdb2", "sdc", "sdc/sdc1", "md0"):
            os.symlink(os.path.join(dev, d), os.path.join(self.sys, os.path.basename(d)))

    def test_what_it_is_made_of_and_into(self):
        self.sysfs()
        blockdev.register_exports("Test", "/", lambda: [("one", "/dev/md0"), ("image", "/srv/a.img")])
        self.addCleanup(blockdev.EXPORTERS.pop)
        self.assertEqual(set(blockdev.exported()), {"md0", "sdc1", "sdc"}, "the array, its partition and disk; no files")
        blockdev.EXPORTERS[-1] = ("Test", "/", lambda: [("one", "/dev/sdb")])
        self.assertEqual(set(blockdev.exported()), {"sdb", "sdb1", "sdb2"}, "the client's partitions on it")
        blockdev.EXPORTERS[-1] = ("Test", "/", lambda: [("one", "/dev/sdb1")])
        self.assertEqual(set(blockdev.exported()), {"sdb", "sdb1"}, "its disk, not the partition beside it")

    def test_filesystems_page(self):
        """Neither formatted nor wiped (busy), nor offered or mounted."""
        from modules import filesystems as fs
        self.share_over_iscsi()
        self.sysfs()   # partitions the client made since
        devices = [{"name": "sdb", "path": "/dev/sdb", "type": "disk", "children": [
            {"name": "sdb1", "path": "/dev/sdb1", "type": "part", "fstype": "ntfs"}]},
            {"name": "sdc", "path": "/dev/sdc", "type": "disk"}]
        with mock.patch.object(fs, "_run", return_value={"ok": False, "stdout": "", "stderr": ""}):
            fs._mark_busy(devices)
        self.assertIn("shared over the network", devices[0]["busy"])
        self.assertIn("shared over the network", devices[0]["children"][0]["busy"], "the client's own partition")
        self.assertEqual(devices[1]["busy"], "")
        c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        with mock.patch.object(fs, "_lsblk", return_value=devices), mock.patch.object(fs, "_by_id_names", return_value={}):
            self.assertEqual(c.get("/filesystems/api/mountable").get_json(), [])
        with mock.patch.object(fs, "_mounted_targets", return_value=set()), \
                mock.patch.object(fs, "_run", side_effect=AssertionError("mounted")):
            r = c.post("/filesystems/api/mount", json={"device": "/dev/sdb1", "mountpoint": os.path.join(self.dir, "mnt")})
        self.assertEqual(r.status_code, 409, r.get_json())
        self.assertIn("iSCSI Targets", r.get_json()["error"])


class StableNames(unittest.TestCase):
    def test_kernel_names_become_links(self):
        dev = support.scratch("dev-")
        by_id, zvol = os.path.join(dev, "disk", "by-id"), os.path.join(dev, "zvol", "tank")
        os.makedirs(by_id)
        os.makedirs(zvol)
        for n in ("sdb", "sdb1", "zd0"):
            open(os.path.join(dev, n), "w").close()
        for link, to in (("wwn-0x5000", "sdb"), ("ata-WDC_WD20_X1", "sdb"), ("ata-WDC_WD20_X1-part1", "sdb1")):
            os.symlink(os.path.join(dev, to), os.path.join(by_id, link))
        os.symlink(os.path.join(dev, "zd0"), os.path.join(zvol, "vm"))
        with mock.patch.object(blockdev, "DEV", dev), mock.patch.object(blockdev, "BY_ID", by_id):
            self.assertEqual(blockdev.stable_path(f"{dev}/sdb"), f"{by_id}/ata-WDC_WD20_X1", "the model and serial")
            self.assertEqual(blockdev.stable_path(f"{dev}/sdb1"), f"{by_id}/ata-WDC_WD20_X1-part1")
            self.assertEqual(blockdev.stable_path(f"{dev}/zd0"), f"{zvol}/vm")
            self.assertEqual(blockdev.stable_path(f"{zvol}/vm"), f"{zvol}/vm", "a link stays")
            self.assertEqual(blockdev.stable_path("/srv/a.img"), "/srv/a.img")

    def test_saved_targets_get_them(self):
        support.clear("tgt_targets")
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO tgt_targets (name, iqn, backing, enabled) VALUES ('a', ?, '/dev/sdb,/srv/a.img', 1)",
                         (IQN,))
        out = []
        with mock.patch.object(blockdev, "stable_path", side_effect=lambda p: p.replace("/dev/sdb", "/dev/disk/by-id/ata-X")):
            tgt._stable_backing(out.append)
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT backing FROM tgt_targets").fetchone()[0],
                             "/dev/disk/by-id/ata-X,/srv/a.img")
        self.assertIn("was /dev/sdb", out[0])


class Disconnect(unittest.TestCase):
    """tgt-admin --update skips targets in use, so their initiators are
    disconnected first: for good from a target turned off, for a moment from
    a changed one. Unchanged targets keep theirs."""

    def setUp(self):
        support.clear("tgt_targets", "settings")
        self.dir = support.scratch("tgt-")
        self.run = support.FakeRun({"tgt-admin": (0, "", "")})
        for p in (mock.patch.object(tgt, "CONF_DIR", self.dir),
                  mock.patch.object(tgt, "TARGETS_CONF", os.path.join(self.dir, "targets.conf")),
                  mock.patch.object(tgt.subprocess, "run", self.run),
                  mock.patch.object(tgt.svc, "active", return_value=True),
                  mock.patch.object(tgt.svc, "apply", return_value=0),
                  mock.patch.object(blockdev, "stable_path", side_effect=lambda p: p),
                  mock.patch.object(tgt, "_sessions", return_value={f"{IQN}{n}": ["10.0.0.5"] for n in (1, 2, 3)}),
                  mock.patch.object(tgt, "lio_problem", return_value="not in these tests"),
                  mock.patch.object(tgt, "tgt_problem", return_value=""),
                  mock.patch.object(tgt.lio, "apply", return_value=0)):
            p.start()
            self.addCleanup(p.stop)
        tgt.svc.save_settings(tgt.PREFIX, {"enabled": "1"})
        with support.db.get_db() as conn:
            for n in (1, 2, 3):
                conn.execute("INSERT INTO tgt_targets (id, name, iqn, backing, enabled) VALUES (?, ?, ?, ?, 1)",
                             (n, f"t{n}", f"{IQN}{n}", f"/dev/sd{'bcd'[n - 1]}"))
        tgt.apply(mock.Mock(write=lambda s: None))
        self.assertEqual(self.run.calls, [], "new targets: nobody to disconnect")

    def test_off_changed_unchanged(self):
        with support.db.get_db() as conn:
            conn.execute("UPDATE tgt_targets SET enabled = 0 WHERE id = 1")
            conn.execute("UPDATE tgt_targets SET initiators = '10.0.0.0/24' WHERE id = 2")
        tgt.apply(mock.Mock(write=lambda s: None))
        self.assertEqual(self.run.calls, [["tgt-admin", "--delete", f"{IQN}1", "--force"],
                                          ["tgt-admin", "--update", f"{IQN}2", "-c", tgt.TARGETS_CONF, "--force"]])
        self.assertFalse(os.path.exists(os.path.join(self.dir, "thothnas-1.conf")))

    def test_renamed_disk_is_no_change(self):
        """The by-id name given to a target saved with /dev/sdb is the same disk."""
        with mock.patch.object(tgt.os.path, "realpath", side_effect=lambda p: "/dev/sdb" if "ata-X" in p else p):
            with support.db.get_db() as conn:
                conn.execute("UPDATE tgt_targets SET backing = '/dev/disk/by-id/ata-X' WHERE id = 1")
            tgt.apply(mock.Mock(write=lambda s: None))
        self.assertEqual(self.run.calls, [])

    def test_deleted(self):
        with support.db.get_db() as conn:
            conn.execute("DELETE FROM tgt_targets WHERE id = 3")
        tgt.apply(mock.Mock(write=lambda s: None))
        self.assertEqual(self.run.calls, [["tgt-admin", "--delete", f"{IQN}3", "--force"]])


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
