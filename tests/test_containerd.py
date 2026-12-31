#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for containerd's data folder (modules/containerd.py): which
folders are accepted, the drop-in that sets it and waits for its disk, the
copy, going back when a step fails, and moving back to a folder left
behind. Folders are scratch ones; docker and systemctl are faked, and rsync
is a plain copy. Runs without root:

    python3 tests/test_containerd.py
"""

import os
import shutil
import unittest
from unittest import mock

import support

from modules import compose, containerd


class Base(unittest.TestCase):
    def setUp(self):
        with support.db.get_db() as conn:
            conn.execute("DELETE FROM settings WHERE key LIKE 'compose.%'")
        self.root = support.scratch("containerd-")
        self.old, self.new = os.path.join(self.root, "old"), os.path.join(self.root, "disk/new")
        self.dropin = os.path.join(self.root, "containerd.service.d/thothnas-root.conf")
        self.config = os.path.join(self.root, "config.toml")
        self.fstype, self.fail, self.calls = "ext4", None, []
        self.data(self.old, "one")
        for p in (mock.patch.object(containerd, "DEFAULT", self.old),
                  mock.patch.object(containerd, "DROPIN", self.dropin),
                  mock.patch.object(containerd, "CONFIG", self.config),
                  mock.patch.object(containerd, "SYSTEM_DIRS", ("/etc", "/usr")),
                  mock.patch.object(compose, "DAEMON_JSON", os.path.join(self.root, "docker/daemon.json")),
                  mock.patch.object(compose, "DOCKER_DROPIN", os.path.join(self.root, "docker.service.d/x.conf")),
                  mock.patch.object(containerd.svc, "capture", self.capture),
                  mock.patch.object(containerd, "run_command", self.run_command),
                  mock.patch.object(compose, "run_command", self.run_command)):
            p.start()
            self.addCleanup(p.stop)
        compose.set_setting("compose.docker_storage", os.path.join(self.root, "docker-data"))
        self.task = mock.Mock()

    def data(self, folder, text):
        path = os.path.join(folder, containerd.METADATA)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def read(self, folder):
        with open(os.path.join(folder, containerd.METADATA)) as f:
            return f.read()

    def capture(self, cmd, **kw):
        self.calls.append(cmd)
        if cmd[0] == "findmnt":
            return 0, self.fstype + "\n", ""
        if cmd[0] == "du":
            return 0, f"1000\t{cmd[-1]}\n", ""
        if cmd[:2] == ["docker", "ps"]:
            return 0, "c2\nc1\n", ""
        return 0, "", ""

    def run_command(self, task, cmd, **kw):
        self.calls.append(cmd)
        if cmd[0] == self.fail:
            return 1
        if cmd[0] == "rsync":
            src, dst = cmd[-2:]
            shutil.copytree(src, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns(containerd.STALE))
        return 0

    def stale(self, folder):
        return os.path.exists(os.path.join(folder, containerd.STALE))


class Folder(Base):
    def test_names(self):
        for bad in ("srv/x", "/", "/srv", "/etc/x", "/srv/../etc/x", "/srv/a\nExecStart=/bin/sh"):
            self.assertTrue(containerd.path_error(bad), bad)
        self.assertEqual(containerd.path_error("/srv/my disk/containerd"), "")

    def test_move_error(self):
        self.assertEqual(containerd.move_error(self.new), "")
        self.assertTrue(containerd.move_error(os.path.join(self.old, "inside")))
        self.assertTrue(containerd.move_error(self.root), "holds the current one")
        for self.fstype in ("fuse.mergerfs", "nfs4", "vfat"):
            self.assertIn(self.fstype, containerd.move_error(self.new))
        self.fstype = "xfs"
        os.makedirs(os.path.join(self.new, "lost+found"))
        self.assertEqual(containerd.move_error(self.new), "", "a new disk")
        os.mkdir(os.path.join(self.new, "photos"))
        self.assertIn("empty", containerd.move_error(self.new))

    def test_dropin(self):
        text = containerd.dropin("/srv/my 100% $disk")
        self.assertIn('\nRequiresMountsFor="/srv/my 100%% $disk"\n', text)
        self.assertIn('\nExecStart=\nExecStart=/usr/bin/containerd --root "/srv/my 100%% $$disk"\n', text)

    def test_config_root(self):
        self.assertEqual(containerd.current_root(), self.old)
        with open(self.config, "w") as f:
            f.write('version = 3\nroot = "/srv/disk/containerd"\n')
        self.assertEqual(containerd.current_root(), "/srv/disk/containerd")
        self.assertEqual(compose._settings()["containerd_storage"], "/srv/disk/containerd")


class Move(Base):
    def test_unchanged(self):
        self.assertEqual(containerd.apply(self.task, self.old), (0, []))
        self.assertFalse(os.path.exists(self.dropin))
        self.assertEqual(self.calls, [["systemctl", "daemon-reload"]], "nothing is stopped")

    def test_unchanged_waits(self):
        with open(self.config, "w") as f:
            f.write('root = "/srv/disk/containerd"\n')
        self.assertEqual(containerd.apply(self.task, "/srv/disk/containerd"), (0, []))
        with open(self.dropin) as f:
            self.assertIn('RequiresMountsFor="/srv/disk/containerd"', f.read())

    def test_move_and_back(self):
        self.assertEqual(containerd.apply(self.task, self.new), (0, ["c1", "c2"]))
        self.assertEqual(containerd.current_root(), self.new)
        self.assertEqual(self.read(self.new), "one")
        self.assertTrue(self.stale(self.old))
        self.assertFalse(self.stale(self.new))
        order = [c[:2] for c in self.calls]
        self.assertLess(order.index(["docker", "stop"]), order.index(["systemctl", "stop"]))
        self.assertLess(order.index(["systemctl", "stop"]), order.index(["rsync", "-aHAXS"]))
        self.data(self.new, "two")
        self.assertEqual(containerd.apply(self.task, self.old)[0], 0)
        self.assertEqual(self.read(self.old), "two", "what was left behind isn't used")
        self.assertFalse(os.path.exists(self.dropin))

    def test_data_already_there(self):
        self.data(self.new, "kept")
        self.assertEqual(containerd.apply(self.task, self.new)[0], 0)
        self.assertEqual(self.read(self.new), "kept")
        self.assertFalse([c for c in self.calls if c[0] == "rsync"])

    def test_failed_copy_goes_back(self):
        self.fail = "rsync"
        self.assertEqual(containerd.apply(self.task, self.new), (1, []))
        self.assertEqual(containerd.current_root(), self.old)
        self.assertTrue(self.stale(self.new), "a partial copy is never used")
        self.assertFalse(self.stale(self.old))
        i = self.calls.index(["systemctl", "start", "docker.service"])
        self.assertEqual(self.calls[i - 1][1], "reset-failed")
        self.assertEqual(self.calls[-1], ["docker", "start", "c1", "c2"])
        self.fail = None
        self.assertEqual(containerd.apply(self.task, self.new)[0], 0, "and it can be tried again")

    def test_no_room(self):
        with mock.patch.object(containerd.shutil, "disk_usage", return_value=mock.Mock(free=10)):
            self.assertEqual(containerd.apply(self.task, self.new)[0], 1)
        self.assertEqual(containerd.current_root(), self.old)


class Routes(Base):
    def test_settings(self):
        support.installed(self)
        c = support.client(support.make_app((compose.compose_bp, "/compose")))
        url = "/compose/api/settings"
        self.assertEqual(c.get(url).get_json()["containerd_storage"], self.old)
        self.assertEqual(c.put(url, json={"containerd_storage": "/etc/x"}).status_code, 400)
        self.assertEqual(c.put(url, json={"containerd_storage": self.new + "/"}).status_code, 200)
        s = c.get(url).get_json()
        self.assertEqual((s["containerd_storage"], s["containerd_current"]), (self.new, self.old))
        self.fstype = "fuse.mergerfs"
        self.assertEqual(c.post("/compose/api/docker/apply").status_code, 400)
        self.fstype = "ext4"
        with support.InlineTasks(compose) as tasks:
            self.assertEqual(c.post("/compose/api/docker/apply").status_code, 200)
        self.assertEqual(tasks.last.rc, 0, tasks.last.text())
        self.assertEqual(containerd.current_root(), self.new)
        self.assertEqual(self.calls[-1], ["docker", "start", "c1", "c2"])
        self.assertEqual([x[1] for x in self.calls if x[0] == "systemctl"][-2:], ["reset-failed", "restart"],
                         "Docker's start limit doesn't count these")

    def test_docker_waits(self):
        support.installed(self)
        c = support.client(support.make_app((compose.compose_bp, "/compose")))
        url = "/compose/api/settings"
        for bad in ("srv/docker", "/srv/docker\nExecStart=/bin/sh"):
            self.assertEqual(c.put(url, json={"docker_storage": bad}).status_code, 400, bad)
        root = os.path.join(self.root, "my 100% disk")
        self.assertEqual(c.put(url, json={"docker_storage": root}).status_code, 200)
        self.assertEqual(compose.write_docker_settings(self.task), 0)
        with open(compose.DOCKER_DROPIN) as f:
            self.assertIn('\nRequiresMountsFor="' + root.replace("%", "%%") + '"\n', f.read())
        steps = [x[1] for x in self.calls if x[0] == "systemctl"]
        self.assertEqual(steps[-3:], ["daemon-reload", "reset-failed", "restart"])
        compose._write_docker_dropin("/var/lib/docker")
        self.assertFalse(os.path.exists(compose.DOCKER_DROPIN), "the system disk needs no wait")


if __name__ == "__main__":
    unittest.main()
