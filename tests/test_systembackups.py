#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for rsnapshot (modules/rsnapshot.py), System backup
(modules/sysbackup.py) and Timeshift (modules/timeshift.py): rsnapshot's
tab-separated configuration and fixed schedule, its form (nothing can add a
field or a line), System backup's settings file (sourced by bash, read back
by bash here), and Timeshift's JSON and cron files. Runs without root:

    python3 tests/test_systembackups.py
"""

import json
import os
import re
import shutil
import subprocess
import unittest
from unittest import mock

import support

from modules import rsnapshot, sysbackup, timeshift


def snap_job(**over):
    j = {"id": 2, "name": "home", "source": "/srv/data/home", "dest": "/srv/backup", "enabled": 1, "onefs": 0,
         "numtries": 2, "grp": "", "quiet": 1, "rsync_args": "", "preexec": "", "postexec": "",
         "hourly": 0, "daily": 7, "weekly": 4, "monthly": 6, "yearly": 0}
    j.update(over)
    return j


class Rsnapshot(unittest.TestCase):
    def setUp(self):
        support.clear("settings")
        p = mock.patch.object(rsnapshot.subprocess, "run", side_effect=lambda cmd, **kw: mock.Mock(
            stdout={"findmnt": "/srv/data /dev/sdb1\n", "lsblk": "DATA\n"}.get(cmd[0], ""), returncode=0))
        p.start()
        self.addCleanup(p.stop)

    def test_conf(self):
        text = rsnapshot._conf(snap_job(preexec="/usr/local/bin/stop-db", rsync_args="--delete --no-perms"))
        lines = text.splitlines()
        self.assertIn("snapshot_root\t/srv/backup/DATA/home/", lines, "under the source disk's label")
        self.assertEqual([l for l in lines if l.startswith("retain")],
                         ["retain\tdaily\t7", "retain\tweekly\t4", "retain\tmonthly\t6"])
        for line in ("cmd_preexec\t/usr/local/bin/stop-db", "rsync_long_args\t--delete --no-perms",
                     "backup\t/srv/data/home/\t./", "exclude\t.snapshots/", "lockfile\t/run/rsnapshot-2.pid",
                     "rsync_numtries\t2", "verbose\t2"):
            self.assertIn(line, lines)
        for line in lines[1:]:
            self.assertGreaterEqual(line.count("\t"), 1, line)

    def test_schedule(self):
        rsnapshot.set_setting(rsnapshot.SETTINGS_PREFIX + "start_hour", "23")
        self.assertEqual(rsnapshot.cron_lines(), [("5 * * * *", 1), ("30 0 * * *", 2), ("0 0 * * 1", 3),
                                                  ("30 23 1 * *", 4), ("0 23 1 1 *", 5)], "wraps past midnight")
        rsnapshot.set_setting(rsnapshot.SETTINGS_PREFIX + "schedule", "0")
        self.assertEqual(rsnapshot.cron_lines(), [])

    def test_form(self):
        src, dst = support.scratch("rs-src-"), support.scratch("rs-dst-")
        base = {"name": "home", "source": src, "dest": dst, "daily": 7}
        self.assertEqual(rsnapshot._values(base)["daily"], 7)
        tabbed = support.scratch("rs\ttab-")
        cases = {
            "source": ({"source": "/no/such"}, "existing folder"),
            "inside": ({"dest": os.path.join(src)}, "inside each other"),
            "nothing kept": ({"daily": 0}, "at least one snapshot"),
            "tab in a folder": ({"source": tabbed}, "without tabs"),
            "line in a script": ({"preexec": "a\ncmd_rm\t/bin/sh"}, "without tabs"),
            "tab in args": ({"rsync_args": "--x\t--y"}, "without tabs"),
            "group": ({"grp": "no-such-group-here"}, "no group named"),
            "tries": ({"numtries": 11}, "1 to 10"),
        }
        with mock.patch.object(rsnapshot.subprocess, "run", return_value=mock.Mock(returncode=2)):
            for what, (over, why) in cases.items():
                with self.subTest(what), self.assertRaises(ValueError) as e:
                    rsnapshot._values({**base, **over})
                self.assertIn(why, str(e.exception))


class SystemBackup(unittest.TestCase):
    def test_bash_reads_the_values(self):
        d = support.scratch("sb-")
        conf = os.path.join(d, "system-backup.conf")
        s = {**sysbackup.SETTINGS_DEFAULTS, "dest": "/srv/My Backups", "method": "borg", "root": "",
             "extraoptions": "--exclude '/var/cache/*'", "keep": "7", "keepmode": "days",
             "passwd": "pa$$ 'w\"ord`id`", "verbose": "1"}
        with mock.patch.object(sysbackup, "CONF_FILE", conf):
            sysbackup.write_conf(s)
        self.assertEqual(oct(os.stat(conf).st_mode & 0o777), "0o600", "it holds the borg passphrase")
        r = subprocess.run(["bash", "-c", '. "$1"; printf "%s|%s|%s" "$BACKUP_DEST" "$BACKUP_PASSWD" '
                                          '"$BACKUP_EXTRAOPTIONS"', "bash", conf], capture_output=True, text=True)
        self.assertEqual(r.stdout, "/srv/My Backups|pa$$ 'w\"ord`id`|--exclude '/var/cache/*'")

    def test_form(self):
        support.installed(self)
        support.clear("settings")
        c = support.client(support.make_app((sysbackup.sysbackup_bp, "/sysbackup")))
        dest = support.scratch("sb-dest-")
        with mock.patch.object(sysbackup, "write_conf"), mock.patch.object(sysbackup, "sync_cron"), \
                mock.patch.object(sysbackup.subprocess, "run", return_value=mock.Mock(stdout="/srv\n")):
            ok = {"dest": dest, "method": "rsync", "keep": 3, "keepmode": "count"}
            self.assertEqual(c.put("/sysbackup/api/settings", json=ok).status_code, 200)
            for d, why in (({"dest": "/no/such"}, "existing folder"), ({"method": "tar"}, "unknown method"),
                           ({"keepmode": "forever"}, "keep mode"), ({"keep": "all"}, "a number"),
                           ({"extraoptions": "a\nb"}, "one line"), ({"extraoptions": "-e '/srv"}, "unbalanced"), ({"enabled": True, "cron": "daily"}, "cron"),
                           ({"root": "/no/such/device"}, "does not exist")):
                with self.subTest(d):
                    r = c.put("/sysbackup/api/settings", json={**ok, **d})
                    self.assertEqual(r.status_code, 400)
                    self.assertIn(why, r.get_json()["error"])
        with mock.patch.object(sysbackup.subprocess, "run", return_value=mock.Mock(stdout="/\n")):
            r = c.put("/sysbackup/api/settings", json={"dest": dest, "method": "rsync"})
        self.assertIn("system disk itself", r.get_json()["error"])


class Timeshift(unittest.TestCase):
    def setUp(self):
        d = support.scratch("ts-")
        self.conf, self.hourly, self.boot = (os.path.join(d, n) for n in ("timeshift.json", "hourly", "boot"))
        with open(self.conf, "w") as f:
            json.dump({"exclude-apps": ["firefox"], "snapshot_size": "123"}, f)
        for p in (mock.patch.object(timeshift, "CONF", self.conf), mock.patch.object(timeshift, "CRON_HOURLY", self.hourly),
                  mock.patch.object(timeshift, "CRON_BOOT", self.boot),
                  mock.patch.object(timeshift, "_root", return_value=("ROOT-UUID", "ext4"))):
            p.start()
            self.addCleanup(p.stop)

    def test_files(self):
        s = {**timeshift.DEFAULTS, "device": "DISK-UUID", "daily": "5", "boot": "2",
             "exclude": "/srv/**\n\n /home/** "}
        timeshift.write_config(s)
        with open(self.conf) as f:
            cfg = json.load(f)
        self.assertEqual((cfg["backup_device_uuid"], cfg["btrfs_mode"], cfg["schedule_daily"], cfg["count_daily"],
                          cfg["schedule_hourly"]), ("DISK-UUID", "false", "true", "5", "false"))
        self.assertEqual(cfg["exclude"], ["/srv/**", "/home/**"])
        self.assertEqual((cfg["exclude-apps"], cfg["snapshot_size"]), (["firefox"], "123"), "timeshift's own kept")
        with open(self.hourly) as f:
            self.assertIn("0 * * * * root timeshift --check --scripted > /dev/null 2>&1\n", f.read())
        with open(self.boot) as f:
            self.assertIn("@reboot root sleep 10m && timeshift --create --scripted --tags B", f.read())
        timeshift.write_config({**s, "daily": "0", "boot": "0"})
        self.assertFalse(os.path.exists(self.hourly) or os.path.exists(self.boot))

    def test_btrfs_only_on_a_btrfs_root(self):
        timeshift.write_config({**timeshift.DEFAULTS, "btrfs": "1", "device": "OTHER"})
        with open(self.conf) as f:
            self.assertEqual(json.load(f)["btrfs_mode"], "false", "the root isn't btrfs")
        with mock.patch.object(timeshift, "_root", return_value=("ROOT-UUID", "btrfs")):
            timeshift.write_config({**timeshift.DEFAULTS, "btrfs": "1", "device": "OTHER"})
        with open(self.conf) as f:
            cfg = json.load(f)
        self.assertEqual((cfg["btrfs_mode"], cfg["backup_device_uuid"]), ("true", "ROOT-UUID"))


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class ExtraOptions(unittest.TestCase):
    """bin/tn-backup splits the extra options itself; the shell never runs them."""

    def split(self, text):
        with open(os.path.join(support.REPO, "bin", "tn-backup")) as f:
            function = re.search(r"^gen_opts_array\(\) {\n.*?^}$", f.read(), re.S | re.M)[0]
        d = support.scratch("opts-")
        open(os.path.join(d, "a.tmp"), "w").close()
        r = subprocess.run(["bash", "-c", '_log_error() { echo "$*" >&2; }\n' + function + """
declare -a extra; gen_opts_array extra "$1"; [ ${#extra[@]} -eq 0 ] || printf '%s\\0' "${extra[@]}\"""", "bash", text],
                           capture_output=True, text=True, timeout=20, cwd=d)
        return r, r.stdout.split("\0")[:-1], sorted(os.listdir(d))

    def test_split(self):
        for text, want in (("", []), ("--one --two=2", ["--one", "--two=2"]),
                           ("--exclude='/My Files' -e \"a b\"", ["--exclude=/My Files", "-e", "a b"]),
                           ("--exclude=*.tmp *.tmp", ["--exclude=*.tmp", "*.tmp"]),
                           ("$(touch p) `touch p` $HOME; touch p", None)):
            with self.subTest(text):
                r, words, files = self.split(text)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(files, ["a.tmp"], "something in the options was run")
                if want is None:
                    self.assertIn("$HOME;", words)
                else:
                    self.assertEqual(words, want)

    def test_open_quote_stops(self):
        r, words, _files = self.split("--exclude='/srv")
        self.assertEqual((r.returncode, words), (12, []))
        self.assertIn("isn't closed", r.stderr)


if __name__ == "__main__":
    unittest.main()
