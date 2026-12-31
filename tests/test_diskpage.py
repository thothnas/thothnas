#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Storage › Disks (modules/disks.py): the health read from
smartctl, sleeping disks left asleep, SMART reports and self-tests, which tabs
an administrator and each role get, and the old pages' addresses. Runs without
root:

    python3 tests/test_diskpage.py
"""

import json
import os
import re
import stat
import unittest
from types import SimpleNamespace
from unittest import mock

import support

import auth
from db import get_db, set_setting
from modules import diskbench, disks, roles, spindown

DISK = {"name": "sda", "model": "WD40EFRX", "serial": "WD-1", "size": 4 * 10**12, "rotational": True, "bus": "sata",
        "port": "", "controller": "", "controller_addr": "", "link": "", "link_max": "", "temp": 30, "asleep": False}


class Health(unittest.TestCase):
    def test_parse(self):
        def ata(passed, **raw):
            return {"smart_status": {"passed": passed}, "ata_smart_attributes": {"table": [
                {"id": int(k[1:]), "raw": {"value": 1 << 40, "string": v}} for k, v in raw.items()]}}
        for data, want in (
                (ata(True, a5="0", a197="0", a9="31000"), ("ok", 0, None)),
                (ata(True, a5="8", a198="2"), ("warn", 8, None)),
                (ata(True, a5="16 (0 3)"), ("warn", 16, None)),
                (ata(False, a5="0"), ("failed", 0, None)),
                ({"smart_status": {"passed": True}, "scsi_grown_defect_list": 3}, ("warn", 3, None)),
                ({"smart_status": {"passed": True}, "nvme_smart_health_information_log": {"percentage_used": 4}},
                 ("ok", 0, 4)),
                ({"smart_status": {"passed": True}, "nvme_smart_health_information_log": {"percentage_used": 97}},
                 ("warn", 0, 97)),
                ({}, ("", 0, None))):
            with self.subTest(data):
                self.assertEqual(disks.parse_health(data), dict(zip(("state", "bad_sectors", "wear"), want)))

    def test_sleeping_disk_keeps_its_last_health(self):
        disks._last_health.clear()
        asleep = {"rc": 2, "stderr": "", "stdout": json.dumps(
            {"smartctl": {"messages": [{"string": "Device is in STANDBY mode, exit(2)"}]}})}
        awake = {"rc": 0, "stderr": "", "stdout": json.dumps({"smart_status": {"passed": True}})}
        with mock.patch.object(disks, "_run", return_value=asleep) as run:
            self.assertEqual(disks._health(DISK)["state"], "", "never asked yet")
            self.assertEqual(run.call_args.args[:3], ("smartctl", "-n", "standby"), "never wakes the disk")
        with mock.patch.object(disks, "_run", return_value=awake):
            self.assertEqual(disks._health(DISK)["state"], "ok")
        with mock.patch.object(disks, "_run", return_value=asleep):
            self.assertEqual(disks._health(DISK)["state"], "ok")

    def test_without_smartctl(self):
        c = support.client(support.make_app((disks.disks_bp, "/disks")))
        with mock.patch.object(disks.hardware, "disks", return_value=[dict(DISK)]), \
                mock.patch.object(disks.shutil, "which", return_value=None), mock.patch.object(disks, "_run") as run:
            r = c.get("/disks/api/disks").get_json()
        run.assert_not_called()
        self.assertFalse(r["have_smartctl"])
        self.assertEqual(r["disks"][0]["name"], "sda")


class Smart(unittest.TestCase):
    def test_no_smart_is_no_error(self):
        """A flash chip or USB bridge has no SMART: smartctl exits non-zero, which
        is shown, not put on the Errors page."""
        support.clear("error_log")
        from modules import errors
        app = support.make_app((disks.disks_bp, "/disks"))
        app.after_request(errors.record_request_error)
        c = support.client(app)
        out = "/dev/mtdblock0: Unable to detect device type\n"
        with mock.patch("auth.is_admin", return_value=True), mock.patch.object(disks, "smart_device", return_value=True), \
                mock.patch.object(disks.shutil, "which", return_value="/usr/sbin/smartctl"), \
                mock.patch.object(disks, "_run", return_value={"rc": 1, "stdout": out, "stderr": ""}) as run:
            r = c.get("/disks/api/smart/dev/mtdblock0")
        self.assertEqual(run.call_args_list[0].args, ("smartctl", "-H", "-i", "-A", "-l", "selftest", "/dev/mtdblock0"))
        self.assertIn("Unable to detect", r.get_json()["output"])
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM error_log").fetchone()[0], 0)

    def test_only_disks(self):
        """smartctl (run as root, by anyone who can view the page) is pointed
        at disks only, never at any file."""
        c = support.client(support.make_app((disks.disks_bp, "/disks")))
        with mock.patch.object(disks, "_run") as run:
            for path in ("etc/shadow", "dev/null", "dev/../etc/shadow", "dev/no-such-disk", "proc/self/mem"):
                with self.subTest(path):
                    self.assertEqual(c.get(f"/disks/api/smart/{path}").status_code, 400)
        run.assert_not_called()
        d = support.scratch("smart-")
        os.symlink("/etc/passwd", os.path.join(d, "sda"))
        self.assertFalse(disks.smart_device(os.path.join(d, "sda")), "a symlink to a file")
        self.assertFalse(disks.smart_device("/dev/null"), "a character device that isn't a controller")
        blk = mock.Mock(st_mode=stat.S_IFBLK | 0o660)
        chr_ = mock.Mock(st_mode=stat.S_IFCHR | 0o600)
        with mock.patch.object(disks.os, "stat", return_value=blk):
            self.assertTrue(disks.smart_device("/dev/sda"))
            self.assertFalse(disks.smart_device("/tmp/sda"), "a device node outside /dev")
        with mock.patch.object(disks.os, "stat", return_value=chr_):
            self.assertTrue(disks.smart_device("/dev/nvme0"))
            self.assertTrue(disks.smart_device("/dev/sg2"))
            self.assertFalse(disks.smart_device("/dev/mem"))

    def test_selftest_status(self):
        """The running test and a long test's length, from smartctl's JSON (ATA and NVMe)."""
        ata = '{"ata_smart_data": {"self_test": {"status": {"remaining_percent": 70}, "polling_minutes": {"extended": 512}}}}'
        nvme = '{"nvme_self_test_log": {"current_self_test_operation": {"value": 2}, "current_self_test_completion_percent": 40}}'
        for out, want in ((ata, {"running": True, "remaining": 70, "long_minutes": 512}),
                          (nvme, {"running": True, "remaining": 60}),
                          ('{"ata_smart_data": {"self_test": {"status": {"value": 0}}}}', {}),
                          ("not json", {})):
            with mock.patch.object(disks, "_run", return_value={"rc": 0, "stdout": out, "stderr": ""}):
                self.assertEqual(disks._selftest_status("/dev/sda"), want)

    def test_scsi_selftest_in_progress(self):
        active = {"code": {"string": "Background long"},
                  "result": {"value": 15, "string": "Self test in progress ..."}, "self_test_in_progress": True}
        previous = {"code": {"string": "Background short"},
                    "result": {"value": 0, "string": "Completed"}, "power_on_time": {"hours": 50}}
        last = {"type": "Background short", "result": "Completed", "passed": True, "hours": 50}
        for data, expected in (
                ({"scsi_self_test_0": active}, {"running": True}),
                ({"scsi_self_test_0": active, "scsi_self_test_1": previous}, {"running": True, "last": last}),
                ({"scsi_self_test_0": previous}, {"last": last})):
            with self.subTest(data=data), mock.patch.object(disks, "_run", return_value={"stdout": json.dumps(data)}):
                self.assertEqual(disks._selftest_status("/dev/sda"), expected)

    def test_last_selftest(self):
        """The newest log entry, shown above the report whose end it would be at."""
        ata = {"ata_smart_self_test_log": {"standard": {"table": [
            {"type": {"string": "Short offline"}, "status": {"string": "Completed without error", "passed": True},
             "lifetime_hours": 1200},
            {"type": {"string": "Extended offline"}, "status": {"string": "Completed: read failure", "passed": False}}]}}}
        self.assertEqual(disks._last_selftest(ata), {"type": "Short offline", "result": "Completed without error",
                                                  "passed": True, "hours": 1200})
        nvme = {"nvme_self_test_log": {"table": [{"self_test_code": {"string": "Extended"},
                                                  "self_test_result": {"value": 7, "string": "Completed: failed segment"},
                                                  "power_on_hours": 50}]}}
        self.assertFalse(disks._last_selftest(nvme)["passed"])
        self.assertEqual(disks._last_selftest({}), {})

    def test_run_test(self):
        """A short or long self-test started by hand, or one stopped; nothing else."""
        c = support.client(support.make_app((disks.disks_bp, "/disks")))
        ok = {"rc": 0, "stdout": "Testing has begun.", "stderr": ""}
        with mock.patch.object(disks, "smart_device", return_value=True), \
                mock.patch.object(disks.shutil, "which", return_value="/usr/sbin/smartctl"), \
                mock.patch.object(disks, "_run", return_value=ok) as run:
            for kind, args in (("short", ("-t", "short")), ("long", ("-t", "long")), ("stop", ("-X",))):
                r = c.post("/disks/api/smart/test", json={"device": "/dev/sda", "kind": kind})
                self.assertEqual(r.status_code, 200)
                self.assertEqual(run.call_args.args, ("smartctl", *args, "/dev/sda"))
            run.reset_mock()
            for body in ({"device": "/dev/sda", "kind": "offline"}, {"device": "/dev/sda", "kind": "-d"}):
                self.assertEqual(c.post("/disks/api/smart/test", json=body).status_code, 400)
            run.assert_not_called()
            run.return_value = {"rc": 4, "stdout": "", "stderr": "SMART command failed"}
            r = c.post("/disks/api/smart/test", json={"device": "/dev/sda", "kind": "long"})
            self.assertEqual(r.status_code, 500)
            self.assertIn("command failed", r.get_json()["error"])
        with mock.patch.object(disks, "_run") as run:
            r = c.post("/disks/api/smart/test", json={"device": "/etc/shadow", "kind": "long"})
            self.assertEqual(r.status_code, 400)
            run.assert_not_called()

    def test_rejects_wrong_selftest_input_types(self):
        c = support.client(support.make_app((disks.disks_bp, "/disks")))
        with mock.patch.object(disks, "_run") as run:
            for body in (["short"], {"device": "/dev/sda", "kind": []}, {"device": 123, "kind": "short"},
                         {"device": "/dev/sda\0", "kind": "short"}):
                with self.subTest(body=body):
                    response = c.post("/disks/api/smart/test", json=body)
                    self.assertEqual(response.status_code, 400)
                    self.assertIn("error", response.get_json())
        run.assert_not_called()

    def test_no_smartctl(self):
        """smartmontools isn't a dependency: say which feature brings it."""
        c = support.client(support.make_app((disks.disks_bp, "/disks")))
        with mock.patch.object(disks, "smart_device", return_value=True), \
                mock.patch.object(disks.shutil, "which", return_value=None):
            r = c.get("/disks/api/smart/dev/sda").get_json()
        self.assertIn("Disk health monitoring", r["error"])
        self.assertEqual(r["feature"], "smart", "the page's Install button installs it")
        from modules import notifications
        self.assertIn("smartmontools", notifications.FEATURE_SMART.packages)


class Page(unittest.TestCase):
    """The tabs, for an administrator and for roles."""

    def setUp(self):
        support.clear("roles", "role_grants", "role_groups")
        config = SimpleNamespace(allowed_group="thothnas", user_logins=True, session_timeout=30, hmac_validity=60)
        self.installed = {"spindown", "diskbench"}
        self.seen = {}
        for p in (mock.patch.object(auth, "get_config", return_value=config),
                  mock.patch.object(roles, "get_config", return_value=config),
                  mock.patch.object(auth, "is_admin", side_effect=self.admin),
                  mock.patch.object(disks, "is_admin", side_effect=self.admin),
                  mock.patch.object(roles, "is_admin", side_effect=self.admin),
                  mock.patch.object(roles, "user_groups", return_value=["family"]),
                  mock.patch("features.is_installed", side_effect=lambda f: f in self.installed),
                  mock.patch.object(disks, "is_installed", side_effect=lambda f: f in self.installed),
                  mock.patch.object(disks, "feature_status", return_value={"missing": []}),
                  mock.patch.object(disks, "unavailable_reason", return_value=""),
                  mock.patch.object(auth, "render_template", return_value="forbidden"),
                  mock.patch.object(disks, "render_template", side_effect=self.render)):
            p.start()
            self.addCleanup(p.stop)
        self.app = support.make_app((disks.disks_bp, "/disks"), (spindown.spindown_bp, "/spindown"),
                                    (diskbench.diskbench_bp, "/diskbench"))
        self.app.before_request(auth.check_access)

    @staticmethod
    def admin(*_a):
        from flask import session
        return session.get("username") == "alice"

    def render(self, name, **kw):
        self.seen = kw
        return "page"

    def grant(self, **levels):
        with get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES ('r')").lastrowid
            conn.execute("INSERT INTO role_groups (role_id, groupname) VALUES (?, 'family')", (rid,))
            conn.executemany("INSERT INTO role_grants (role_id, section, level) VALUES (?, ?, ?)",
                             [(rid, s, lvl) for s, lvl in levels.items()])
        return rid

    def get(self, user, path="/disks/"):
        return support.client(self.app, user).get(path)

    def test_administrator(self):
        self.installed = {"spindown"}
        self.assertEqual(self.get("alice").status_code, 200)
        self.assertEqual(self.seen["levels"], dict.fromkeys(("disks", "spindown", "diskbench"), "manage"))
        self.assertIsNone(self.seen["missing"]["spindown"])
        self.assertEqual(self.seen["missing"]["diskbench"]["feature"].id, "diskbench", "its tab offers to install it")

    def test_role_on_one_tab(self):
        self.grant(spindown="manage")
        self.assertEqual(self.get("bob").status_code, 200)
        self.assertEqual(self.seen["levels"], {"spindown": "manage"})
        self.assertEqual(self.get("bob", "/disks/api/disks").status_code, 403, "only its own tab's data")
        self.assertEqual(self.get("bob", "/diskbench/api/state").status_code, 403)

    def test_role_views_only(self):
        self.grant(disks="manage")
        self.get("bob")
        self.assertEqual(self.seen["levels"], {"disks": "view"}, "capped")
        c = support.client(self.app, "bob")
        self.assertEqual(c.post("/disks/api/smart/test", json={"device": "/dev/sda", "kind": "long"}).status_code, 403)

    def test_no_role(self):
        self.grant(ddns="view")
        self.get("bob")
        self.assertEqual(self.seen, {}, "the page isn't shown")
        self.assertEqual(self.get("bob").status_code, 403)

    def test_one_sidebar_entry(self):
        self.grant(spindown="view", diskbench="view")
        with self.app.test_request_context("/disks/"), mock.patch.object(roles, "session", {"username": "bob"}), \
                mock.patch.object(roles, "is_admin", return_value=False):
            pages = roles.inject_roles()["role_pages"]()
        self.assertEqual([(p["id"], p["url"]) for p in pages], [("disks", "/disks/")])

    def test_old_addresses(self):
        for installed in ({"spindown", "diskbench"}, set()):
            self.installed = installed
            for old, tab in (("/spindown/", "tab-power"), ("/diskbench/", "tab-speed")):
                r = self.get("alice", old)
                self.assertEqual((r.status_code, r.headers["Location"]), (302, f"/disks/#{tab}"))
        self.assertEqual(self.get("alice", "/spindown/api/state").status_code, 409, "its API still needs the feature")

    def test_roles_that_saw_the_disks_keep_them(self):
        set_setting("roles_disks_granted", "")
        rid = self.grant(hardware="view", filesystems="view")
        roles._grant_disks_once()

        def level():
            with get_db() as conn:
                r = conn.execute("SELECT level FROM role_grants WHERE role_id = ? AND section = 'disks'", (rid,)).fetchone()
            return r and r[0]
        self.assertEqual(level(), "view")
        with get_db() as conn:
            conn.execute("DELETE FROM role_grants WHERE role_id = ? AND section = 'disks'", (rid,))
        roles._grant_disks_once()
        self.assertIsNone(level(), "taken away later: not given back")


class Templates(unittest.TestCase):
    def test_tabs_share_one_page(self):
        """Power and Speed were pages of their own: no id or function twice."""
        parts = {}
        for name in ("index", "_power", "_power_js", "_speed", "_speed_js"):
            with open(os.path.join(support.REPO, "templates", "disks", name + ".html")) as f:
                parts[name] = f.read()
        text = "\n".join(parts.values())
        for pattern in (r'\bid="([\w-]+)"', r"^(?:async )?function (\w+)", r"^(?:let|const) (\w+)"):
            names = re.findall(pattern, text, re.M)
            self.assertTrue(names)
            self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [], pattern)


if __name__ == "__main__":
    unittest.main()
