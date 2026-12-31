#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for SnapRAID (modules/snapraid.py): the snapraid.conf written
for an array (drives, parity levels, split parity, rules, settings), the
AIO script's settings file (sourced by bash, so every value is checked by
bash itself), which generated files are removed, the default array's link,
and the routes. Files go to scratch folders and commands are faked. Runs
without root:

    python3 tests/test_snapraid.py
"""

import json
import os
import shutil
import subprocess
import unittest
from unittest import mock

import support

from modules import snapraid as sr

SETTINGS = dict(sr.SETTINGS_DEFAULTS)


def drive(i, name, path, content=0, data=0, parity=0, paritynum=1, paritysplit=0, emptydir=0):
    return {"id": i, "name": name, "path": path, "content": content, "data": data, "parity": parity,
            "paritynum": paritynum, "paritysplit": paritysplit, "emptydir": emptydir}


class ArrayConf(unittest.TestCase):
    def test_drives(self):
        drives = [drive(1, "d1", "/srv/disk1/", content=1, data=1), drive(2, "d2", "/srv/disk2", data=1),
                  drive(3, "p1", "/srv/parity1", content=1, parity=1), drive(4, "p2", "/srv/parity2", parity=1,
                                                                             paritynum=2)]
        rules = [{"rule": "*.tmp", "include": 0}, {"rule": "/photos/", "include": 1}]
        text = sr._array_conf({"extra": ""}, drives, rules, SETTINGS)
        self.assertEqual(text, "\n".join([
            sr.GENERATED_MARK, "autosave 0", "",
            "# Drive: d1", "content /srv/disk1/snapraid.content", "data d1 /srv/disk1", "",
            "# Drive: d2", "data d2 /srv/disk2", "",
            "# Drive: p1", "content /srv/parity1/snapraid.content", "parity /srv/parity1/snapraid.parity", "",
            "# Drive: p2", "2-parity /srv/parity2/snapraid.2-parity", "",
            "exclude *.tmp", "include /photos/"]) + "\n")

    def test_split_parity(self):
        drives = [drive(1, "a", "/srv/pa", parity=1, paritysplit=1), drive(2, "b", "/srv/pb", parity=1, paritysplit=1),
                  drive(3, "c", "/srv/pc", parity=1, paritynum=2, paritysplit=1)]
        text = sr._array_conf({}, drives, [], SETTINGS)
        self.assertIn("parity /srv/pa/snapraid.parity,/srv/pb/snapraid.parity\n", text)
        self.assertIn("2-parity /srv/pc/snapraid.2-parity\n", text)
        self.assertNotIn("# Drive: a", text)

    def test_empty_placeholder(self):
        text = sr._array_conf({}, [drive(7, "d", "/srv/dead", data=1, emptydir=1)], [], SETTINGS)
        self.assertIn(f"data d {sr.EMPTY_BASE}/7\n", text)

    def test_settings_and_extra(self):
        s = {**SETTINGS, "blocksize": "512", "hashsize": "8", "autosave": "500", "nohidden": "1"}
        text = sr._array_conf({"extra": "  smartctl d1 -d sat %s\n"}, [], [], s)
        for line in ("autosave 500", "blocksize 512", "hashsize 8", "nohidden",
                     "# Extra configuration\nsmartctl d1 -d sat %s\n"):
            self.assertIn(line, text)
        defaults = sr._array_conf({}, [], [], SETTINGS)
        for absent in ("blocksize", "hashsize", "nohidden", "Extra"):
            self.assertNotIn(absent, defaults, "defaults aren't written out")


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class AioConf(unittest.TestCase):
    """The AIO script sources this file; bash itself reads it back here."""

    HOSTILE = ['a"b', "a'b", "$(touch /tmp/sr-pwned)", "`id`", "x; rm -rf /", "line\nbreak", "a\\b", "${HOME}",
               "*", "-n"]

    def source(self, text, *names):
        """{name: value} as bash sees them after sourcing text."""
        d = support.scratch("aio-")
        path = os.path.join(d, "aio.conf")
        with open(path, "w") as f:
            f.write(text)
        script = f'source "$1" >/dev/null 2>&1; for n in {" ".join(names)}; do ' \
                 'declare -p "$n" 2>/dev/null || echo "missing $n"; done'
        r = subprocess.run(["bash", "-c", script, "bash", path], capture_output=True, text=True, timeout=10,
                           env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
        out = {}
        for name in names:
            m = [ln for ln in r.stdout.split("declare ") if f" {name}=" in ln]
            out[name] = m[0] if m else None
        return out, r

    def test_parses(self):
        text = sr._aio_conf({"id": 4, "name": "main", "aio": "{}"})
        r = subprocess.run(["bash", "-n"], input=text, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(text.startswith(sr.GENERATED_MARK))
        self.assertIn(f"SNAPRAID_CONF={sr.CONF_DIR}/main.conf\n", text)
        self.assertIn("SCRUB_PERCENT=5\n", text)
        self.assertIn(f'MAIL_BIN="{sr.BIN_DIR}/tn-notify"', text)
        # Root writes it: not a fixed name in /tmp that another user could make first
        self.assertIn(f"TMP_OUTPUT={sr.AIO_STATE_DIR}/4.out\n", text)

    def test_hostile_values_stay_values(self):
        for value in self.HOSTILE:
            with self.subTest(value):
                aio = {"before_hook_name": value, "healthchecks_id": value, "services": value,
                       "apprise_url": value, "ignore_pattern": value, "snapraid_log_dir": value}
                text = sr._aio_conf({"id": 1, "name": "main", "aio": json.dumps(aio)})
                vals, r = self.source(text, "BEFORE_HOOK_NAME", "HEALTHCHECKS_ID", "SNAPRAID_LOG_DIR")
                self.assertFalse(os.path.exists("/tmp/sr-pwned"))
                for name, v in vals.items():
                    self.assertIsNotNone(v, f"{name} missing: {r.stdout}{r.stderr}")
                # bash's declare -p quotes the value it holds; it must be exactly ours
                proc = subprocess.run(["bash", "-c", 'source "$1" >/dev/null 2>&1; printf %s "$BEFORE_HOOK_NAME"',
                                       "bash", "/dev/stdin"], input=text, capture_output=True, text=True)
                self.assertEqual(proc.stdout, value)

    def test_lists(self):
        aio = {"apprise_url": "mailto://a , tgram://b,", "ignore_pattern": "*.tmp  *.part"}
        text = sr._aio_conf({"id": 1, "name": "main", "aio": json.dumps(aio)})
        self.assertIn("APPRISE_URL=(mailto://a tgram://b)\n", text)
        self.assertIn("IGNORE_PATTERN=('*.tmp' '*.part')\n", text, "quoted, so bash doesn't expand them")

    def test_numbers_and_flags(self):
        aio = {"del_threshold": "50", "add_del_threshold": "2.50", "spindown": "on", "docker_mode": 7,
               "email": "someone@example.com", "scrub_new": "false"}
        text = sr._aio_conf({"id": 1, "name": "main", "aio": json.dumps(aio)})
        for line in ("DEL_THRESHOLD=50", "ADD_DEL_THRESHOLD=2.5", "SPINDOWN=1", "DOCKER_MODE=1", "SCRUB_NEW=0",
                     "EMAIL_ADDRESS=root"):
            self.assertIn(line + "\n", text)
        with self.assertRaises(ValueError):
            sr._aio_conf({"id": 1, "name": "main", "aio": json.dumps({"del_threshold": "50; reboot"})})
        self.assertIn("EMAIL_ADDRESS=''", sr._aio_conf({"id": 1, "name": "m", "aio": '{"email": "0"}'}))


class Files(unittest.TestCase):
    """write_configs(): the files under /etc, in a scratch folder here."""

    def setUp(self):
        support.clear("snapraid_rules", "snapraid_drives", "snapraid_arrays")
        support.clear("settings")
        base = support.scratch("sr-")
        self.conf, self.aio = os.path.join(base, "snapraid"), os.path.join(base, "snapraid-aio")
        self.default = os.path.join(base, "snapraid.conf")
        for p in (mock.patch.object(sr, "CONF_DIR", self.conf), mock.patch.object(sr, "AIO_DIR", self.aio),
                  mock.patch.object(sr, "AIO_STATE_DIR", os.path.join(base, "state")),
                  mock.patch.object(sr, "DEFAULT_CONF", self.default),
                  mock.patch.object(sr, "_sync_empty_mounts")):
            p.start()
            self.addCleanup(p.stop)

    def add(self, name):
        with support.db.get_db() as conn:
            return conn.execute("INSERT INTO snapraid_arrays (name, aio) VALUES (?, '{}')", (name,)).lastrowid

    def test_written(self):
        self.add("main")
        sr.write_configs()
        self.assertEqual(os.listdir(self.conf), ["main.conf"])
        self.assertEqual(oct(os.stat(os.path.join(self.aio, "main.conf")).st_mode & 0o777), "0o640")

    def test_only_generated_files_removed(self):
        a = self.add("old")
        sr.write_configs()
        with open(os.path.join(self.conf, "mine.conf"), "w") as f:
            f.write("# my own\n")
        with support.db.get_db() as conn:
            conn.execute("DELETE FROM snapraid_arrays WHERE id = ?", (a,))
        sr.write_configs()
        self.assertEqual(os.listdir(self.conf), ["mine.conf"])
        self.assertEqual(os.listdir(self.aio), [])

    def test_default_array_link(self):
        self.add("main")
        sr.set_setting(sr.SETTINGS_PREFIX + "default_array", "main")
        sr.write_configs()
        self.assertEqual(os.readlink(self.default), os.path.join(self.conf, "main.conf"))
        # Not the default any more: ThothNAS's link goes
        sr.set_setting(sr.SETTINGS_PREFIX + "default_array", "")
        sr.write_configs()
        self.assertFalse(os.path.lexists(self.default))

    def test_hand_made_default_kept(self):
        with open(self.default, "w") as f:
            f.write("# written by hand\n")
        self.add("main")
        sr.set_setting(sr.SETTINGS_PREFIX + "default_array", "main")
        sr.write_configs()
        with open(self.default) as f:
            self.assertEqual(f.read(), "# written by hand\n", "a real file is never replaced")
        sr.set_setting(sr.SETTINGS_PREFIX + "default_array", "")
        sr.write_configs()
        self.assertTrue(os.path.exists(self.default))

    def test_other_link_kept(self):
        os.symlink("/etc/elsewhere.conf", self.default)
        sr.write_configs()
        self.assertEqual(os.readlink(self.default), "/etc/elsewhere.conf")


class Routes(Files):
    def setUp(self):
        super().setUp()
        support.installed(self)
        for p in (mock.patch.object(sr, "sync_cron"), mock.patch.object(sr, "LOG_FILE",
                                                                         os.path.join(support.scratch(), "log"))):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((sr.snapraid_bp, "/snapraid")))
        self.disks = support.scratch("disks-")
        for d in ("d1", "d2", "p1"):
            os.mkdir(os.path.join(self.disks, d))

    def array(self, name="main"):
        r = self.c.post("/snapraid/api/arrays", json={"name": name})
        self.assertEqual(r.status_code, 200, r.get_json())
        return r.get_json()["id"]

    def read_conf(self, name="main"):
        with open(os.path.join(self.conf, f"{name}.conf")) as f:
            return f.read()

    def test_new_array_starts_with_rules(self):
        self.array("my array")
        text = self.read_conf("my_array")
        for rule in sr.DEFAULT_EXCLUDES:
            self.assertIn(f"exclude {rule}\n", text)

    def test_array_names(self):
        for bad in ("", ".x", "a/b", "../x", "a;b"):
            with self.subTest(bad):
                self.assertEqual(self.c.post("/snapraid/api/arrays", json={"name": bad}).status_code, 400)
        self.array()
        self.assertIn("already used", self.c.post("/snapraid/api/arrays", json={"name": "main"}).get_json()["error"])

    def test_drives(self):
        a = self.array()
        add = lambda **d: self.c.post(f"/snapraid/api/arrays/{a}/drives", json=d)
        self.assertEqual(add(name="d1", path=f"{self.disks}/d1/", data=True, content=True).status_code, 200)
        self.assertEqual(add(name="p1", path=f"{self.disks}/p1", parity=True, paritynum=2).status_code, 200)
        text = self.read_conf()
        self.assertIn(f"data d1 {self.disks}/d1\n", text)
        self.assertIn(f"2-parity {self.disks}/p1/snapraid.2-parity\n", text)
        cases = {
            "name": (dict(name="a/b", path=f"{self.disks}/d2", data=True), "drive name"),
            "missing folder": (dict(name="x", path="/no/such/folder", data=True), "is not a folder"),
            "root": (dict(name="x", path="/", data=True), "is not a folder"),
            "relative": (dict(name="x", path="srv", data=True), "is not a folder"),
            "both": (dict(name="x", path=f"{self.disks}/d2", data=True, parity=True), "cannot be a parity"),
            "neither": (dict(name="x", path=f"{self.disks}/d2"), "pick at least one"),
            "level": (dict(name="x", path=f"{self.disks}/d2", parity=True, paritynum=7), "1 to 6"),
            "same path": (dict(name="x", path=f"{self.disks}/d1", data=True), "already used"),
            "same name": (dict(name="d1", path=f"{self.disks}/d2", data=True), "already used"),
            # A folder can be named so; snapraid.conf would get a line of its own
            "line break": (dict(name="x", path=f"{self.disks}/d2\ndata y /", data=True), "line breaks"),
            "control": (dict(name="x", path=f"{self.disks}/d2\x1b", data=True), "line breaks"),
        }
        for weird in ("d2\ndata y /", "d2\x1b"):
            os.makedirs(os.path.join(self.disks, weird), exist_ok=True)
        for what, (d, why) in cases.items():
            with self.subTest(what):
                r = add(**d)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_empty_placeholder(self):
        a = self.array()
        self.c.post(f"/snapraid/api/arrays/{a}/drives", json={"name": "d1", "path": f"{self.disks}/d1", "data": True})
        self.c.post(f"/snapraid/api/arrays/{a}/drives", json={"name": "p1", "path": f"{self.disks}/p1",
                                                               "parity": True})
        drives = {d["name"]: d["id"] for d in self.c.get("/snapraid/api/state").get_json()["arrays"][0]["drives"]}
        self.assertEqual(self.c.post(f"/snapraid/api/drives/{drives['p1']}/empty", json={"empty": True}).status_code,
                         400, "parity drives can't be")
        self.assertEqual(self.c.post(f"/snapraid/api/drives/{drives['d1']}/empty", json={"empty": True}).status_code,
                         200)
        self.assertIn(f"data d1 {sr.EMPTY_BASE}/{drives['d1']}\n", self.read_conf())
        # Edited into a parity drive: the placeholder goes
        self.c.put(f"/snapraid/api/drives/{drives['d1']}", json={"name": "d1", "path": f"{self.disks}/d1",
                                                                  "parity": True, "paritynum": 2})
        self.assertNotIn(sr.EMPTY_BASE, self.read_conf())

    def test_rules(self):
        a = self.array()
        add = lambda rule, include=False: self.c.post(f"/snapraid/api/arrays/{a}/rules",
                                                      json={"rule": rule, "include": include})
        self.assertEqual(add("/photos/", True).status_code, 200)
        self.assertIn("include /photos/\n", self.read_conf())
        for bad in ("", "  ", "a\nexclude /", "/tmp/*"):
            with self.subTest(bad):
                self.assertEqual(add(bad).status_code, 400)

    def test_settings(self):
        r = self.c.put("/snapraid/api/settings", json={"blocksize": 512, "hashsize": 16, "autosave": 0,
                                                       "scrub_percent": 8, "nohidden": True})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(sr._settings()["blocksize"], "512")
        for bad in ({"blocksize": -1}, {"scrub_percent": 101}, {"hashsize": "x"}, {"autosave": "1; reboot"}):
            with self.subTest(bad):
                self.assertEqual(self.c.put("/snapraid/api/settings", json=bad).status_code, 400)

    def test_schedule_and_aio_values(self):
        a = self.array()
        put = lambda **d: self.c.put(f"/snapraid/api/arrays/{a}", json=d)
        self.assertEqual(put(enabled=True, cron="0 3 * * *", aio={"del_threshold": "40", "spindown": "on"}).status_code,
                         200)
        state = self.c.get("/snapraid/api/state").get_json()["arrays"][0]
        self.assertEqual((state["aio"]["del_threshold"], state["aio"]["spindown"]), (40, True))
        self.assertIn("the schedule", put(enabled=True, cron="sometimes").get_json()["error"])
        self.assertIn("must be a number", put(aio={"scrub_age": "old"}).get_json()["error"])
        self.assertEqual(put(enabled=False, cron="").status_code, 200, "no schedule needed when off")

    def test_commands(self):
        a = self.array()
        with support.InlineTasks(sr), mock.patch.object(sr, "run_command", return_value=0) as run:
            for command, expect in (
                    ("sync", [["snapraid", "sync", "-c", f"{self.conf}/main.conf"]]),
                    ("scrub", [["snapraid", "scrub", "-p", "12", "-c", f"{self.conf}/main.conf"]]),
                    ("fix-silent", [["snapraid", "-e", "fix", "-c", f"{self.conf}/main.conf"],
                                    ["snapraid", "scrub", "-p", "0", "-c", f"{self.conf}/main.conf"]]),
                    ("aio-force", [[sr.AIO_SCRIPT, "--config", f"{self.aio}/main.conf", "--force-sync"]])):
                with self.subTest(command):
                    run.reset_mock()
                    self.c.post(f"/snapraid/api/arrays/{a}/command", json={"command": command})
                    self.assertEqual([c.args[1] for c in run.call_args_list], expect)
            run.reset_mock()
            self.c.post(f"/snapraid/api/arrays/{a}/command", json={"command": "undelete", "file": "photos/a.jpg"})
            self.assertEqual(run.call_args.args[1][:5], ["snapraid", "fix", "-m", "-f", "photos/a.jpg"])
            # The second command doesn't run when the first fails
            run.reset_mock()
            run.return_value = 1
            self.c.post(f"/snapraid/api/arrays/{a}/command", json={"command": "fix-silent"})
            self.assertEqual(run.call_count, 1)
        self.assertEqual(self.c.post(f"/snapraid/api/arrays/{a}/command", json={"command": "rm"}).status_code, 400)
        self.assertEqual(self.c.post("/snapraid/api/arrays/999/command", json={"command": "sync"}).status_code, 404)

    def test_drive_commands(self):
        a = self.array()
        self.c.post(f"/snapraid/api/arrays/{a}/drives", json={"name": "d1", "path": f"{self.disks}/d1", "data": True})
        d = self.c.get("/snapraid/api/state").get_json()["arrays"][0]["drives"][0]["id"]
        with support.InlineTasks(sr), mock.patch.object(sr, "run_command", return_value=0) as run:
            self.c.post(f"/snapraid/api/drives/{d}/command", json={"command": "missing"})
            self.assertEqual(run.call_args.args[1], ["snapraid", "-c", f"{self.conf}/main.conf", "--filter-disk", "d1",
                                                     "--filter-missing", "fix"])
            self.c.post(f"/snapraid/api/drives/{d}/command", json={"command": "check", "audit_only": True})
            self.assertIn("--audit-only", run.call_args.args[1])
        self.assertEqual(self.c.post(f"/snapraid/api/drives/{d}/command", json={"command": "x"}).status_code, 400)
        self.assertEqual(self.c.post("/snapraid/api/drives/999/command", json={"command": "fix"}).status_code, 404)

    def test_log_lines(self):
        with mock.patch.object(sr.svc, "tail", return_value="log text") as tail:
            for arg, n in (("", 300), ("?lines=5", 10), ("?lines=99999", 5000), ("?lines=abc", 300)):
                with self.subTest(arg):
                    r = self.c.get(f"/snapraid/api/log{arg}")
                    self.assertEqual(r.status_code, 200)
                    self.assertEqual(r.get_json()["log"], "log text")
                    self.assertEqual(tail.call_args.args[1], n)

    def test_delete_array_takes_its_drives(self):
        a = self.array()
        self.c.post(f"/snapraid/api/arrays/{a}/drives", json={"name": "d1", "path": f"{self.disks}/d1", "data": True})
        self.c.delete(f"/snapraid/api/arrays/{a}")
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM snapraid_drives").fetchone()[0], 0)
        self.assertEqual(os.listdir(self.conf), [])


if __name__ == "__main__":
    unittest.main()
