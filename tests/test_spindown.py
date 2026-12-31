#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Storage › Disk power (modules/spindown.py) and its loop,
bin/tn-spindown: the smartctl calls each setting becomes, when a disk is put
to sleep (never while it's busy, once per spindown time while idle), settings
given again after a resume or replug and only to changed disks on a reload,
and what the page accepts. Disks, clocks and smartctl are faked. Runs without
root:

    python3 tests/test_spindown.py
"""

import importlib.machinery
import importlib.util
import json
import os
import unittest
from unittest import mock

import support

from modules import spindown

_loader = importlib.machinery.SourceFileLoader("tn_spindown", os.path.join(support.REPO, "bin", "tn-spindown"))
tn = importlib.util.module_from_spec(importlib.util.spec_from_loader("tn_spindown", _loader))
_loader.exec_module(tn)

DEV = "/dev/disk/by-id/ata-WDC_WD40EFRX-1"


class Clock:
    def __init__(self):
        self.t = 1000.0
        self.slept = 0.0

    def __call__(self):
        return self.t


class FakeDisks:
    """Kernel names, I/O counters and what was sent to each disk."""

    def __init__(self):
        self.names = {DEV: "sda"}
        self.io = {"sda": 100}
        self.standby = []
        self.applied = []
        self.answer = "spun_down"

    def watcher(self, clock, disks):
        return tn.Watcher(disks, monotonic=clock, wall=lambda: 1700000000, io_count=self.io.get,
                          disk_model=lambda n: "WDC WD40EFRX", kernel_name=self.names.get,
                          send_standby=self.send, apply_disk=self.apply, suspended=lambda: clock.slept)

    def send(self, dev):
        self.standby.append(dev)
        return self.answer

    def apply(self, conf):
        self.applied.append(conf["devicefile"])
        return 0


def conf(**kw):
    return {"devicefile": DEV, "standby": 120, "apm": 0, "aam": 0, "wcache": "", **kw}


class Loop(unittest.TestCase):
    def setUp(self):
        self.clock, self.d = Clock(), FakeDisks()
        self.w = self.d.watcher(self.clock, [conf()])

    def step(self, seconds):
        self.clock.t += seconds
        self.w.poll()

    def test_standby_seconds(self):
        self.assertEqual(tn.standby_seconds(60), 300)
        self.assertEqual(tn.standby_seconds(241), 1800)
        self.assertEqual(tn.standby_seconds(251), 11 * 1800)
        for off in (0, 253, 254, None, "x"):
            self.assertIsNone(tn.standby_seconds(off))

    def test_set_commands(self):
        self.assertEqual(tn.set_commands(conf(standby=0)), [["smartctl", "--set=standby,off", DEV]],
                         "nothing but the timer when the rest is left as the disk has it")
        self.assertEqual(tn.set_commands(conf(apm=255, aam=128, wcache="on")), [
            ["smartctl", "--set=apm,off", DEV], ["smartctl", "--set=aam,128", DEV],
            ["smartctl", "--set=wcache,on", DEV], ["smartctl", "--set=standby,120", DEV]])

    def test_apply_disk_counts_unsupported(self):
        calls = []

        def run(cmd):
            calls.append(cmd)
            return (4, "APM not supported") if "apm" in cmd[1] else (0, "")
        self.assertEqual(tn.apply_disk(conf(apm=127), run=run), 1)
        self.assertEqual(len(calls), 2, "the timer is still set after APM fails")

    def test_sleeps_after_idle_time(self):
        self.step(30)
        self.assertEqual(self.d.applied, [DEV], "settings given when the disk is first seen")
        self.step(599)
        self.assertEqual(self.d.standby, [])
        self.step(1)
        self.assertEqual(self.d.standby, [DEV])
        self.assertEqual(self.w.status()["disks"][0]["state"], "standby")
        self.step(30)
        self.assertEqual(len(self.d.standby), 1, "not asked again before another spindown time")
        self.step(600)
        self.assertEqual(len(self.d.standby), 2, "asked again while still idle")

    def test_activity_resets_the_wait(self):
        self.step(30)
        self.step(500)
        self.d.io["sda"] += 5
        self.step(30)
        self.assertEqual(self.w.status()["disks"][0]["state"], "active")
        self.step(590)
        self.assertEqual(self.d.standby, [], "counted from the last read or write")
        self.step(10)
        self.assertEqual(self.d.standby, [DEV])

    def test_never_without_a_timer(self):
        w = self.d.watcher(self.clock, [conf(standby=0, apm=127)])
        for _ in range(10):
            self.clock.t += 3600
            w.poll()
        self.assertEqual(self.d.standby, [])
        self.assertEqual(self.d.applied, [DEV], "the other settings are still given")

    def test_replug_and_resume_give_settings_again(self):
        self.step(30)
        del self.d.names[DEV]
        self.step(30)
        self.assertEqual(self.w.status()["disks"][0]["state"], "missing")
        self.d.names[DEV] = "sdb"
        self.d.io["sdb"] = 7
        self.step(30)
        self.assertEqual(self.d.applied, [DEV, DEV], "given again when it comes back")
        self.clock.slept = 3600
        self.step(30)
        self.assertEqual(self.d.applied, [DEV, DEV, DEV], "given again after a resume")

    def test_reload_keeps_unchanged_disks(self):
        other = "/dev/disk/by-id/ata-ST8000-2"
        self.d.names[other] = "sdc"
        self.d.io["sdc"] = 1
        w = self.d.watcher(self.clock, [conf(), conf(devicefile=other)])
        self.clock.t += 30
        w.poll()
        self.assertEqual(sorted(self.d.applied), sorted([DEV, other]))
        w.reload([conf(), conf(devicefile=other, standby=241)])
        self.clock.t += 30
        w.poll()
        self.assertEqual(self.d.applied.count(DEV), 1, "the unchanged disk isn't touched (or woken)")
        self.assertEqual(self.d.applied.count(other), 2)

    def test_load_config(self):
        path = os.path.join(support.scratch("spindown-"), "c.json")
        with open(path, "w") as f:
            json.dump({"disks": [conf(), conf(), {"devicefile": "sda; reboot"}, conf(devicefile="/dev/sdx",
                                                                                    wcache="maybe")]}, f)
        disks = tn.load_config(path)
        self.assertEqual([d["devicefile"] for d in disks], [DEV, "/dev/sdx"])
        self.assertEqual(disks[1]["wcache"], "")


class Page(unittest.TestCase):
    DISKS = [{"name": "sda", "path": "/dev/sda", "devicefile": DEV, "size": 4e12, "model": "WDC",
              "serial": "1", "rotational": True, "usb": False}]

    def setUp(self):
        support.clear("spindown_disks")
        support.installed(self)
        self.dir = support.scratch("spindown-")
        for name, value in (("CONFIG", os.path.join(self.dir, "spindown.json")),
                            ("UNIT", os.path.join(self.dir, "thothnas-spindown.service"))):
            p = mock.patch.object(spindown, name, value)
            p.start()
            self.addCleanup(p.stop)
        for name, value in (("disks", lambda: self.DISKS), ("power_state", lambda p: "awake"),
                            ("is_installed", lambda f: True)):
            p = mock.patch.object(spindown, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.sysd = []
        p = mock.patch.object(spindown.svc, "systemctl", lambda *a, **k: self.sysd.append(a) or 0)
        p.start()
        self.addCleanup(p.stop)
        self.active = False
        p = mock.patch.object(spindown.svc, "active", lambda s: self.active)
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((spindown.spindown_bp, "/spindown")))

    def save(self, **kw):
        with support.InlineTasks(spindown) as t:
            r = self.c.put("/spindown/api/disks", json={"devicefile": DEV, "standby": 241, **kw})
        return r, t

    def test_save_writes_config_and_starts(self):
        r, _ = self.save(apm="127", wcache="off")
        self.assertEqual(r.status_code, 200, r.get_json())
        with open(spindown.CONFIG) as f:
            self.assertEqual(json.load(f), {"disks": [{"devicefile": DEV, "standby": 241, "apm": 127, "aam": 0,
                                                       "wcache": "off"}]})
        with open(spindown.UNIT) as f:
            self.assertIn("tn-spindown run\nExecReload=/bin/kill -HUP $MAINPID\n", f.read())
        self.assertIn(("restart", spindown.SERVICE), self.sysd)

    def test_change_while_running_reloads(self):
        self.save()
        self.active, self.sysd[:] = True, []
        self.save(standby=60)
        self.assertEqual(self.sysd, [("reload", spindown.SERVICE)], "a reload: the other disks aren't woken")

    def test_reset_last_disk_stops(self):
        self.save()
        self.active = True
        row = spindown._rows()[0]
        with support.InlineTasks(spindown):
            self.c.delete(f"/spindown/api/disks/{row['id']}")
        self.assertEqual(spindown._rows(), [])
        self.assertIn(("disable", "--now", spindown.SERVICE), self.sysd)

    def test_refused(self):
        for body, why in (({"devicefile": "/dev/sdz"}, "isn't connected"), ({"standby": 77}, "sleep time"),
                          ({"apm": 300}, "power level"), ({"aam": "loud"}, "noise level"),
                          ({"wcache": "maybe"}, "write cache")):
            with self.subTest(body):
                r, _ = self.save(**body)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        self.assertEqual(spindown._rows(), [])

    def test_by_id_prefers_ata_names(self):
        d = support.scratch("byid-")
        dev = os.path.join(d, "sda")
        open(dev, "w").close()
        for n in ("wwn-0x50014ee", "ata-WDC_WD40EFRX-1", "ata-WDC_WD40EFRX-1-part1"):
            os.symlink(dev, os.path.join(d, n))
        with mock.patch.object(spindown, "BY_ID", d):
            self.assertEqual(spindown._by_id(), {"sda": os.path.join(d, "ata-WDC_WD40EFRX-1")})

    def test_state_lists_disconnected_disks(self):
        self.save()
        with mock.patch.object(spindown, "disks", lambda: []), \
                mock.patch.object(spindown.svc, "capture", lambda *a, **k: (0, "", "")):
            st = self.c.get("/spindown/api/state").get_json()
        self.assertEqual([(d["devicefile"], d["connected"]) for d in st["disks"]], [(DEV, False)])


if __name__ == "__main__":
    unittest.main()
