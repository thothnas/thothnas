#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the iSCSI Targets page's choice of backend, tgt or LIO
(modules/tgt.py, modules/lio.py): the rtslib JSON written for LIO (disks and
images, who may connect, CHAP, serial numbers that stay the same), which
targets a change takes down and makes again, who is connected, which backend
auto picks, what LIO refuses (addresses, tgt's own lines), CHAP logins as
fields for both, and the conversion of installs from before the choice.
rtslib, configfs and systemctl are faked. Runs without root:

    python3 tests/test_lio.py
"""

import json
import os
import stat
import sys
import types
import unittest
from unittest import mock

import support

from modules import blockdev, lio, tgt

IQN = "iqn.2026-12.lan.nas:games"
PC = "iqn.1991-05.com.microsoft:pc1"


def target(**over):
    t = {"id": 1, "name": "games", "iqn": IQN, "backing": "/dev/disk/by-id/ata-X", "initiators": "", "extra": "",
         "enabled": 1, "chap_user": "", "chap_password": "", "mutual_user": "", "mutual_password": ""}
    t.update(over)
    return t


def blk(paths=("/dev/",)):
    """os.stat in lio that says paths under /dev are block devices."""
    real = os.stat
    return mock.patch.object(lio.os, "stat", side_effect=lambda p, *a, **kw: mock.Mock(st_mode=stat.S_IFBLK | 0o660)
                             if str(p).startswith(paths) else real(p, *a, **kw))


class Config(unittest.TestCase):
    def setUp(self):
        self.dir = support.scratch("lio-")
        self.image = os.path.join(self.dir, "games.img")
        with open(self.image, "wb") as f:
            f.truncate(1 << 30)

    def test_disks_and_images(self):
        with blk():
            cfg = lio.build_config([target(backing=f"/dev/disk/by-id/ata-X,{self.image}"),
                                    target(id=2, iqn=IQN + "2", enabled=0)])
        dev, img = cfg["storage_objects"]
        self.assertEqual((dev["plugin"], dev["name"], dev["dev"], dev["readonly"], dev["write_back"]),
                         ("block", "tn1_0", "/dev/disk/by-id/ata-X", False, False))
        self.assertEqual((img["plugin"], img["size"], img["write_back"], img["attributes"]),
                         ("fileio", 1 << 30, False, {"emulate_tpu": 1}), "write-through; UNMAP shrinks the image")
        self.assertEqual([t["wwn"] for t in cfg["targets"]], [IQN], "not the disabled one")
        luns = cfg["targets"][0]["tpgs"][0]["luns"]
        self.assertEqual(luns, [{"index": 0, "storage_object": "/backstores/block/tn1_0"},
                                {"index": 1, "storage_object": "/backstores/fileio/tn1_1"}])

    def test_serials_stay_the_same(self):
        """Windows and VMware know a disk by its serial; rtslib makes up a new one unless given."""
        with blk():
            a, b = (lio.build_config([target(backing=f"/dev/sdb,{self.image}")]) for _i in range(2))
        self.assertEqual([s["wwn"] for s in a["storage_objects"]], [s["wwn"] for s in b["storage_objects"]])
        self.assertNotEqual(*[s["wwn"] for s in a["storage_objects"]])

    def test_anyone(self):
        with blk():
            tpg = lio.build_config([target()])["targets"][0]["tpgs"][0]
        self.assertEqual(tpg["attributes"], {"authentication": 0, "generate_node_acls": 1, "cache_dynamic_acls": 0,
                                             "demo_mode_write_protect": 0})
        self.assertEqual(tpg["node_acls"], [])
        self.assertEqual(tpg["portals"][0]["port"], 3260)

    def test_anyone_with_chap(self):
        with blk():
            tpg = lio.build_config([target(chap_user="anna", chap_password="twelve-chars", mutual_user="nas",
                                           mutual_password="other-twelve")])["targets"][0]["tpgs"][0]
        self.assertEqual(tpg["attributes"]["authentication"], 1)
        self.assertEqual((tpg["chap_userid"], tpg["chap_password"], tpg["chap_mutual_userid"],
                          tpg["chap_mutual_password"]), ("anna", "twelve-chars", "nas", "other-twelve"))

    def test_named_initiators(self):
        with blk():
            tpg = lio.build_config([target(backing=f"/dev/sdb,{self.image}", initiators=f"{PC} iqn.2026-01.lan:pc2",
                                           chap_user="anna", chap_password="twelve-chars")])["targets"][0]["tpgs"][0]
        self.assertEqual(tpg["attributes"]["generate_node_acls"], 0, "only those named")
        self.assertEqual([a["node_wwn"] for a in tpg["node_acls"]], [PC, "iqn.2026-01.lan:pc2"])
        acl = tpg["node_acls"][0]
        self.assertEqual(acl["chap_userid"], "anna")
        self.assertEqual(acl["mapped_luns"], [{"index": 0, "tpg_lun": 0, "write_protect": False},
                                              {"index": 1, "tpg_lun": 1, "write_protect": False}])
        self.assertNotIn("chap_userid", tpg, "CHAP is each ACL's then")

    def test_portal(self):
        with mock.patch.object(lio.os.path, "exists", side_effect=lambda p: p != "/proc/net/if_inet6"):
            self.assertEqual(lio._portal_address(), "0.0.0.0", "IPv6 turned off")
        with mock.patch.object(lio.os.path, "exists", return_value=True):
            self.assertEqual(lio._portal_address(), "[::]", "IPv4 and IPv6, in the brackets the kernel wants")


def cfg(*targets, sos=None):
    """A config like build_config's: targets as (wwn, [so names]), sos {name: dev}."""
    sos = sos or {}
    return {"storage_objects": [{"plugin": "block", "name": n, "dev": d} for n, d in sos.items()],
            "targets": [{"fabric": "iscsi", "wwn": w, "tpgs": [{"luns": [{"index": i, "storage_object": f"/backstores/block/{n}"}
                                                                        for i, n in enumerate(names)]}]}
                        for w, names in targets]}


class Plan(unittest.TestCase):
    def test_only_what_changed(self):
        old = cfg(("a", ["a0"]), ("b", ["b0"]), ("c", ["c0"]), sos={"a0": "/dev/x", "b0": "/dev/y", "c0": "/dev/z"})
        new = cfg(("a", ["a0"]), ("b", ["b0"]), ("d", ["d0"]), sos={"a0": "/dev/x", "b0": "/dev/y2", "d0": "/dev/w"})
        p = lio.plan(old, new, {"a", "b", "c"}, {("block", n) for n in ("a0", "b0", "c0")})
        self.assertEqual(p["drop_targets"], ["b", "c"], "b's disk changed, c is gone; a keeps its initiators")
        self.assertEqual(p["drop_sos"], [("block", "b0"), ("block", "c0")])
        self.assertEqual([s["name"] for s in p["add_sos"]], ["b0", "d0"])
        self.assertEqual([t["wwn"] for t in p["add_targets"]], ["b", "d"])

    def test_what_isnt_loaded_is_made(self):
        """After a failed start, say: the old config says it's there, the kernel doesn't."""
        c = cfg(("a", ["a0"]), sos={"a0": "/dev/x"})
        p = lio.plan(c, c, set(), set())
        self.assertEqual(([s["name"] for s in p["add_sos"]], [t["wwn"] for t in p["add_targets"]]), (["a0"], ["a"]))
        self.assertEqual(lio.plan(c, c, {"a"}, {("block", "a0")}),
                         {"drop_targets": [], "drop_sos": [], "add_sos": [], "add_targets": []})

    def test_made_by_hand(self):
        """ThothNAS owns LIO: targets and disks it didn't make are taken away."""
        p = lio.plan({}, cfg(), {"iqn.other"}, {("fileio", "mine")})
        self.assertEqual((p["drop_targets"], p["drop_sos"]), (["iqn.other"], [("fileio", "mine")]))


class Reconcile(unittest.TestCase):
    """The plan carried out with rtslib (faked)."""

    def setUp(self):
        def obj(**kw):
            o = mock.Mock()
            for k, v in kw.items():   # Mock(name=...) names the mock itself
                setattr(o, k, v)
            o.fabric_module.name = "iscsi"
            return o
        self.live_t = {w: obj(wwn=w) for w in ("a", "b")}
        self.live_so = {n: obj(plugin="block", name=n) for n in ("a0", "b0")}
        root = mock.Mock(targets=list(self.live_t.values()), storage_objects=list(self.live_so.values()))
        root.restore.side_effect = lambda c: (self.__dict__.setdefault("restored", json.loads(json.dumps(c))),
                                              c.clear(), [])[2]
        fake = types.ModuleType("rtslib_fb")
        fake.RTSRoot = lambda: root
        p = mock.patch.dict(sys.modules, {"rtslib_fb": fake})
        p.start()
        self.addCleanup(p.stop)
        self.quiesce = mock.patch.object(lio, "quiesce", return_value=True).start()
        self.addCleanup(mock.patch.stopall)

    def test_still_logged_in_nothing_deleted(self):
        """Deleting a target an initiator is still logged in to can crash the kernel."""
        self.quiesce.return_value = False
        old = cfg(("a", ["a0"]), sos={"a0": "/dev/x"})
        new = cfg(("a", ["a0"]), sos={"a0": "/dev/x2"})
        with self.assertRaises(RuntimeError):
            lio.reconcile(old, new, {"a": ["10.0.0.5"]}, lambda s: None)
        self.live_t["a"].delete.assert_not_called()
        self.live_so["a0"].delete.assert_not_called()

    def test_changed_target_made_again(self):
        old = cfg(("a", ["a0"]), ("b", ["b0"]), sos={"a0": "/dev/x", "b0": "/dev/y"})
        new = cfg(("a", ["a0"]), ("b", ["b0"]), sos={"a0": "/dev/x", "b0": "/dev/y2"})
        out = []
        self.assertEqual(lio.reconcile(old, new, {"b": ["10.0.0.5"]}, out.append), 0)
        self.live_t["b"].delete.assert_called_once()
        self.live_t["a"].delete.assert_not_called()
        self.quiesce.assert_called_once_with({"b"})
        self.live_so["b0"].delete.assert_called_once()
        self.assertEqual([t["wwn"] for t in self.restored["targets"]], ["b"])
        self.assertEqual(new["targets"][1]["wwn"], "b", "restore took a copy apart, not the config")
        self.assertIn("Disconnecting 10.0.0.5 from b", "".join(out))

    def test_forgets_what_it_saw(self):
        """rtslib keeps the storage objects it saw for the life of the process; targetctl changes them."""
        root = sys.modules["rtslib_fb"].RTSRoot()
        order = []
        root.invalidate_caches.side_effect = lambda: order.append("forget")
        type(root).storage_objects = mock.PropertyMock(side_effect=lambda: order.append("read") or [])
        try:
            lio.reconcile(cfg(), cfg(), {}, lambda s: None)
        finally:
            del type(root).storage_objects
        self.assertEqual(order[:2], ["forget", "read"])


class Sessions(unittest.TestCase):
    def test_from_configfs(self):
        root = support.scratch("configfs-")
        demo = os.path.join(root, IQN, "tpgt_1")
        acl = os.path.join(root, IQN + "2", "tpgt_1", "acls", PC)
        idle = os.path.join(root, IQN + "2", "tpgt_1", "acls", "iqn.2026-01.lan:idle")
        for d in (demo, acl, idle):
            os.makedirs(d)
        # The fabric's own files sit beside the targets
        for f in ("cpus_allowed_list", "lio_version", os.path.join(IQN, "fabric_statistics")):
            open(os.path.join(root, f), "w").close()
        with open(os.path.join(demo, "dynamic_sessions"), "w") as f:
            f.write("iqn.2026-01.lan:pc2\n")
        with open(os.path.join(acl, "info"), "w") as f:
            f.write(f"InitiatorName: {PC}\nLIO Session ID: 1\n------[iSCSI Connections]------\n"
                    "CID: 0  Connection State: TARG_CONN_STATE_LOGGED_IN\n   Address 10.0.0.7 TCP  StatSN: 0x1\n")
        with open(os.path.join(idle, "info"), "w") as f:
            f.write("No active iSCSI Session for Initiator Endpoint: iqn.2026-01.lan:idle\n")
        with mock.patch.object(lio, "CONFIGFS", root):
            self.assertEqual(lio.sessions(), [{"iqn": IQN, "initiator": "iqn.2026-01.lan:pc2", "address": ""},
                                              {"iqn": IQN + "2", "initiator": PC, "address": "10.0.0.7"}])
        with mock.patch.object(lio, "CONFIGFS", os.path.join(root, "nothing")):
            self.assertEqual(lio.sessions(), [], "LIO not loaded")


class Page(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        support.clear("tgt_targets", "tgt_images", "settings")
        self.dir = support.scratch("lio-page-")
        self.sys = os.path.join(self.dir, "sys")
        os.makedirs(self.sys)
        self.problem = self.tgt_problem = ""
        run = support.FakeRun({"lsblk": (0, json.dumps({"blockdevices": [
            {"path": "/dev/sdb", "type": "disk", "size": 2e12}]}), ""), "systemctl": (3, "inactive\n", "")})
        for p in (mock.patch.object(tgt.subprocess, "run", run),
                  mock.patch.object(tgt.os.path, "exists", side_effect=lambda p: p.startswith("/dev/sd")
                                    or os.path.lexists(p)),
                  mock.patch.object(blockdev, "SYS_BLOCK", self.sys),
                  mock.patch.object(blockdev, "stable_path", side_effect=lambda p: p),
                  mock.patch.object(tgt, "is_installed", return_value=True),
                  mock.patch.object(tgt, "lio_problem", side_effect=lambda: self.problem),
                  mock.patch.object(tgt, "tgt_problem", side_effect=lambda: self.tgt_problem),
                  mock.patch.object(tgt, "apply", return_value=0)):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((tgt.tgt_bp, "/tgt")))
        self.tasks = support.InlineTasks(tgt)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def save(self, target_id=None, **over):
        body = {"name": "games", "iqn": IQN, "backing": "/dev/sdb", **over}
        if target_id:
            return self.c.put(f"/tgt/api/targets/{target_id}", json=body)
        return self.c.post("/tgt/api/targets", json=body)

    def settings(self, **over):
        return self.c.put("/tgt/api/settings", json={"enabled": True, "extra": "", "backend": "auto", **over})

    def test_tgt_first(self):
        """LIO has crashed the kernel when a target was made again under an initiator."""
        self.assertEqual(self.c.get("/tgt/api/state").get_json()["settings"]["backend"], "tgt", "the default")
        self.assertEqual(tgt.backend("auto"), "tgt")
        self.tgt_problem = "tgt isn't installed"
        self.assertEqual(tgt.backend("auto"), "lio", "only where tgt can't run")
        self.problem = "this kernel has no LIO modules"
        self.assertEqual(tgt.backend("auto"), "tgt", "neither: tgt, which says why it can't")
        self.assertEqual(tgt.backend("lio"), "lio", "chosen, it's what apply tries (and says why it can't)")

    def test_lio_where_it_cant_run(self):
        self.problem = "LIO is part of the kernel, which belongs to the host in an LXC container"
        r = self.settings(backend="lio")
        self.assertEqual(r.status_code, 400)
        self.assertIn("LXC", r.get_json()["error"])
        self.assertEqual(self.settings(backend="auto").status_code, 200, "auto takes tgt there")
        self.assertEqual(self.settings(backend="other").status_code, 400)

    def test_switching_to_lio_refuses_what_it_cant_do(self):
        self.settings(backend="tgt")
        self.assertEqual(self.save(initiators=f"192.168.1.0/24 {PC}", extra="MaxRecvDataSegmentLength 65536")
                         .status_code, 200, "tgt takes both")
        r = self.settings(backend="lio")
        self.assertEqual(r.status_code, 400)
        err = r.get_json()["error"]
        self.assertIn("extra options of target games", err)
        self.assertIn("allows 192.168.1.0/24 by address", err)
        self.assertNotIn(PC, err, "names are fine")
        self.assertIn("Firewall page", err)
        r = self.settings(backend="lio", extra="default-driver iscsi")
        self.assertIn("global options", r.get_json()["error"])
        tid = self.c.get("/tgt/api/state").get_json()["targets"][0]["id"]
        self.assertEqual(self.save(tid, initiators=PC, extra="").status_code, 200)
        self.assertEqual(self.settings(backend="lio").status_code, 200)

    def test_lio_refuses_addresses(self):
        self.settings(backend="lio")
        for over in ({"initiators": "10.0.0.5"}, {"extra": "incominguser a b"},
                     # rtslib wants two dots after the date; tgt and the kernel don't
                     {"iqn": "iqn.2026-12.nas:games"}, {"initiators": "iqn.2026-01.lan:pc2"}):
            with self.subTest(over):
                self.assertEqual(self.save(**over).status_code, 400)
        self.assertEqual(self.save(initiators=f"{PC} eui.0123456789ABCDEF").status_code, 200)

    def test_chap(self):
        for over, why in (({"chap_user": "anna", "chap_password": "short"}, "at least 12"),
                          ({"chap_user": "an na", "chap_password": "twelve-chars"}, "no spaces"),
                          ({"mutual_user": "nas", "mutual_password": "twelve-chars"}, "initiator's CHAP login too"),
                          ({"chap_user": "anna", "chap_password": "twelve-chars", "mutual_user": "nas",
                            "mutual_password": "twelve-chars"}, "must differ")):
            with self.subTest(over):
                self.assertIn(why, self.save(**over).get_json()["error"])
        self.assertEqual(self.save(chap_user="anna", chap_password="twelve-chars").status_code, 200)
        t = self.c.get("/tgt/api/state").get_json()["targets"][0]
        self.assertEqual((t["chap_user"], t["chap_password"]), ("anna", ""), "the password is never sent back")
        self.assertEqual(self.save(t["id"], chap_user="anna", chap_password="").status_code, 200)
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT chap_password FROM tgt_targets").fetchone()[0], "twelve-chars",
                             "left empty, it stays")
        self.save(t["id"], chap_user="")
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT chap_password FROM tgt_targets").fetchone()[0], "", "no user, no login")

    def test_tgt_writes_chap(self):
        conf = tgt._target_conf(target(chap_user="anna", chap_password="twelve-chars", mutual_user="nas",
                                       mutual_password="other-twelve", extra="MaxConnections 1"))
        self.assertIn("    incominguser anna twelve-chars\n    outgoinguser nas other-twelve\n    MaxConnections 1\n", conf)

    def test_grow_makes_the_target_again_on_lio(self):
        image = os.path.join(self.dir, "a.img")
        with open(image, "wb") as f:
            f.truncate(1 << 20)
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO tgt_images (path) VALUES (?)", (image,))
        self.settings(backend="lio")
        self.save(backing=image)
        im = self.c.get("/tgt/api/state").get_json()["images"][0]
        # systemctl: whether LIO runs, so computers connected to the image's target refuse it
        fake = support.FakeRun({"truncate": (0, "", ""), "systemctl": (3, "inactive\n", "")})
        with mock.patch.object(tgt.subprocess, "run", fake):
            self.assertIn("task", self.c.post(f"/tgt/api/images/{im['id']}/grow", json={"add_gb": 1}).get_json())
            self.settings(backend="tgt")
            self.assertNotIn("task", self.c.post(f"/tgt/api/images/{im['id']}/grow", json={"add_gb": 1}).get_json())


    def test_nothing_changed_under_a_connected_computer(self):
        """Making a target again under an initiator that had reconnected crashed Debian 13's kernel."""
        image = os.path.join(self.dir, "a.img")
        with open(image, "wb") as f:
            f.truncate(1 << 20)
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO tgt_images (path) VALUES (?)", (image,))
        self.settings(backend="lio")
        self.save(backing=image)
        self.save(name="other", iqn=IQN + "2")
        tid, other = (t["id"] for t in sorted(self.c.get("/tgt/api/state").get_json()["targets"],
                                              key=lambda t: t["name"]))
        im = self.c.get("/tgt/api/state").get_json()["images"][0]
        sessions = [{"iqn": IQN, "initiator": PC, "address": "10.0.0.7"}]
        truncate = support.FakeRun({"truncate": (0, "", "")})
        with mock.patch.object(tgt.svc, "active", side_effect=lambda unit: unit == lio.SERVICE), \
                mock.patch.object(tgt.lio, "sessions", return_value=sessions):
            for what, r in (("an edit", self.save(tid, backing=image, initiators=PC)),
                            ("turning it off", self.save(tid, backing=image, enabled=False)),
                            ("deleting it", self.c.delete(f"/tgt/api/targets/{tid}")),
                            ("turning iSCSI off", self.settings(backend="lio", enabled=False)),
                            ("switching to tgt", self.settings(backend="tgt"))):
                with self.subTest(what):
                    self.assertEqual(r.status_code, 409)
                    self.assertIn("10.0.0.7", r.get_json()["error"])
            with mock.patch.object(tgt.subprocess, "run", truncate):
                r = self.c.post(f"/tgt/api/images/{im['id']}/grow", json={"add_gb": 1})
            self.assertEqual(r.status_code, 409, "grown")
            self.assertEqual(truncate.calls, [], "the image was grown anyway")
            self.assertEqual(self.save(tid, backing=image, name="renamed").status_code, 200,
                             "a new name changes nothing LIO serves")
            self.assertEqual(self.save(other, iqn=IQN + "2", initiators=PC).status_code, 200, "another target")
            self.assertEqual(self.settings(backend="lio").status_code, 200, "LIO stays on")
        self.assertEqual(self.save(tid, backing=image, name="renamed", initiators=PC).status_code, 200,
                         "nobody connected")


class Quiesce(unittest.TestCase):
    """Targets taken out of use, in configfs, before they are deleted."""

    def setUp(self):
        self.root = support.scratch("lio-quiesce-")
        self.tpgs = {}
        for wwn in ("a", "b"):
            tpg = os.path.join(self.root, wwn, "tpgt_1")
            os.makedirs(os.path.join(tpg, "np", "[::]:3260"))
            os.makedirs(os.path.join(tpg, "acls"))
            for f, text in (("enable", "1"), ("dynamic_sessions", "")):
                with open(os.path.join(tpg, f), "w") as fh:
                    fh.write(text)
            self.tpgs[wwn] = tpg
        open(os.path.join(self.root, "lio_version"), "w").close()

    def read(self, wwn, f):
        with open(os.path.join(self.tpgs[wwn], f)) as fh:
            return fh.read()

    def test_portals_then_off(self):
        self.assertTrue(lio.quiesce({"a"}, root=self.root))
        self.assertEqual(os.listdir(os.path.join(self.tpgs["a"], "np")), [], "initiators could log in again")
        self.assertEqual(self.read("a", "enable"), "0")
        self.assertEqual(self.read("b", "enable"), "1", "only the targets named")

    def test_waits_for_sessions(self):
        with open(os.path.join(self.tpgs["a"], "dynamic_sessions"), "w") as fh:
            fh.write("iqn.2026-01.lan:pc\0")
        self.assertFalse(lio.quiesce(None, wait=0.3, root=self.root))
        acl = os.path.join(self.tpgs["b"], "acls", "iqn.2026-01.lan:pc2")
        os.makedirs(acl)
        with open(os.path.join(acl, "info"), "w") as fh:
            fh.write("InitiatorName: iqn.2026-01.lan:pc2\n")
        open(os.path.join(self.tpgs["a"], "dynamic_sessions"), "w").close()
        self.assertFalse(lio.quiesce({"b"}, wait=0.3, root=self.root), "a session by ACL")
        with open(os.path.join(acl, "info"), "w") as fh:
            fh.write("No active iSCSI Session for Initiator Endpoint: iqn.2026-01.lan:pc2\n")
        self.assertTrue(lio.quiesce({"b"}, wait=0.3, root=self.root))

    def test_the_stop_waits(self):
        lines = lio.UNIT.splitlines()
        stops = [l for l in lines if l.startswith("ExecStop=")]
        self.assertIn("modules/lio.py quiesce", stops[0])
        self.assertTrue(stops[0].startswith("ExecStop=-"), "a timeout must not keep targetctl from clearing")
        self.assertIn("targetctl clear", stops[1])


class IqnPrefix(unittest.TestCase):
    def test_one_LIO_takes(self):
        for fqdn, want in (("nas.home.lan", "lan.home.nas"), ("NAS", "org.thothnas.nas")):
            with self.subTest(fqdn), mock.patch.object(tgt.socket, "getfqdn", return_value=fqdn):
                prefix = tgt.iqn_prefix()
                self.assertTrue(prefix.endswith("." + want), prefix)
                self.assertTrue(lio.name_ok(prefix + ":games"), prefix)


class Migrate(unittest.TestCase):
    def setUp(self):
        support.clear("tgt_targets", "settings")

    def backend(self):
        with support.db.get_db() as conn:
            r = conn.execute("SELECT value FROM settings WHERE key = 'tgt_backend'").fetchone()
        return r[0] if r else None

    def test_chap_lines_become_fields(self):
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO tgt_targets (name, iqn, backing, extra) VALUES ('g', ?, '/dev/sdb', ?)",
                         (IQN, "incominguser anna twelve-chars\noutgoinguser nas other-twelve\n"
                               "incominguser bob second-login\nMaxConnections 1"))
        tgt.migrate()
        self.assertIsNone(self.backend(), "nothing to pin: tgt is the default")
        with support.db.get_db() as conn:
            row = dict(conn.execute("SELECT * FROM tgt_targets").fetchone())
        self.assertEqual((row["chap_user"], row["chap_password"], row["mutual_user"], row["mutual_password"]),
                         ("anna", "twelve-chars", "nas", "other-twelve"))
        self.assertEqual(row["extra"], "incominguser bob second-login\nMaxConnections 1", "a second login stays tgt's")


class Apply(unittest.TestCase):
    """Each backend turns the other off first: both want port 3260."""

    def setUp(self):
        support.clear("tgt_targets", "settings")
        tgt.svc.save_settings(tgt.PREFIX, {"enabled": "1"})
        self.svc_apply = mock.Mock(return_value=0)
        self.active = set()
        for p in (mock.patch.object(tgt.svc, "apply", self.svc_apply),
                  mock.patch.object(tgt.svc, "active", side_effect=lambda u: u in self.active),
                  mock.patch.object(tgt, "_apply_tgt", return_value=0),
                  mock.patch.object(tgt, "_stable_backing"),
                  mock.patch.object(tgt, "lio_problem", return_value=""),
                  mock.patch.object(tgt, "tgt_problem", return_value=""),
                  mock.patch.object(tgt.lio, "apply", return_value=0)):
            p.start()
            self.addCleanup(p.stop)
        self.task = mock.Mock(write=lambda s: None)

    def test_lio_stops_tgt(self):
        tgt.svc.save_settings(tgt.PREFIX, {"backend": "lio"})
        self.active = {"tgt"}
        self.assertEqual(tgt.apply(self.task), 0)
        tgt._apply_tgt.assert_called_once_with(self.task, False)
        self.assertTrue(tgt.lio.apply.call_args.args[1], "LIO on")

    def test_tgt_stops_lio(self):
        tgt.svc.save_settings(tgt.PREFIX, {"backend": "tgt"})
        tgt.apply(self.task)
        self.assertFalse(tgt.lio.apply.call_args.args[1], "LIO off")
        tgt._apply_tgt.assert_called_once_with(self.task, True)

    def test_says_why_lio_cant(self):
        tgt.svc.save_settings(tgt.PREFIX, {"backend": "lio"})
        out = []
        with mock.patch.object(tgt, "lio_problem", return_value="this kernel has no LIO modules"):
            self.assertEqual(tgt.apply(mock.Mock(write=out.append)), 1)
        self.assertIn("no LIO modules", "".join(out))
        tgt.lio.apply.assert_not_called()


class LioService(unittest.TestCase):
    """lio.apply: the config (root's alone), unit and modules, then a change in
    place while it runs, or a start."""

    def setUp(self):
        self.dir = support.scratch("lio-svc-")
        for name, value in (("CONFIG", "thothnas/lio.json"), ("UNIT_FILE", "thothnas-lio.service"),
                            ("MODULES_LOAD", "thothnas-lio.conf")):
            p = mock.patch.object(lio, name, os.path.join(self.dir, value))
            p.start()
            self.addCleanup(p.stop)
        self.active = False
        for p in (mock.patch.object(lio.svc, "active", side_effect=lambda u: self.active),
                  mock.patch.object(lio.svc, "apply", return_value=0),
                  mock.patch.object(lio.svc, "systemctl", return_value=0),
                  mock.patch.object(lio.subprocess, "run"),
                  mock.patch.object(lio, "reconcile", return_value=0)):
            p.start()
            self.addCleanup(p.stop)

    def test_start(self):
        with blk():
            self.assertEqual(lio.apply([target()], True, {}, lambda s: None), 0)
        self.assertEqual(stat.S_IMODE(os.stat(lio.CONFIG).st_mode), 0o600, "it holds CHAP passwords")
        self.assertEqual(lio.read_config()["targets"][0]["wwn"], IQN)
        with open(lio.UNIT_FILE) as f:
            self.assertEqual(f.read(), lio.UNIT)
        self.assertIn("targetctl restore /etc/thothnas/lio.json", lio.UNIT)
        lio.svc.apply.assert_called_once_with(lio.SERVICE, True, mock.ANY, "start")
        lio.reconcile.assert_not_called()

    def test_change_in_place(self):
        with blk():
            lio.apply([target()], True, {}, lambda s: None)
            self.active = True
            lio.apply([target(initiators=PC)], True, {IQN: ["10.0.0.5"]}, lambda s: None)
        old, new, sessions = lio.reconcile.call_args.args[:3]
        self.assertEqual((old["targets"][0]["tpgs"][0]["node_acls"], new["targets"][0]["tpgs"][0]["node_acls"][0]["node_wwn"]),
                         ([], PC), "from what was applied to what is")
        self.assertEqual(sessions, {IQN: ["10.0.0.5"]})
        self.assertEqual(lio.svc.apply.call_count, 1, "no restart: other targets keep their initiators")

    def test_off(self):
        open(lio.UNIT_FILE, "w").close()
        lio.apply([], False, {}, lambda s: None)
        lio.svc.apply.assert_called_once_with(lio.SERVICE, False, mock.ANY)


class Connections(unittest.TestCase):
    def test_lio_rows_cant_be_ended(self):
        from modules import connections
        with mock.patch.object(connections.svc, "active", return_value=True), \
                mock.patch.object(lio, "sessions", return_value=[{"iqn": IQN, "initiator": PC, "address": "10.0.0.7"}]):
            row, = connections.iscsi()
        self.assertEqual((row["user"], row["address"], row["what"], row["can_disconnect"]), (PC, "10.0.0.7", [IQN], False))


if __name__ == "__main__":
    unittest.main()
