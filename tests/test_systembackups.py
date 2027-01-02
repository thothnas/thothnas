#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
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
import signal
import subprocess
import time
import unittest
from unittest import mock

import support

from flask import render_template, session
from jinja2 import ChainableUndefined

from modules import rsnapshot, sysbackup, timeshift


class Lenient(ChainableUndefined):
    """What app.py's context processors would give base.html, all empty."""
    def __call__(self, *args, **kwargs):
        return ""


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

    def page(self, disk):
        app = support.make_app((sysbackup.sysbackup_bp, "/sysbackup"))
        app.jinja_env.undefined = Lenient
        app.url_build_error_handlers.append(lambda error, endpoint, values: "/" + endpoint)
        app.jinja_env.filters["tab_title"] = lambda s: s
        with app.test_request_context("/sysbackup/"):
            session["username"] = "admin"
            return render_template(
                "sysbackup/index.html", methods=sysbackup.METHODS, is_admin=True, hostname="nas",
                sidebar_hidden=[], sidebar_shown=[], sidebar_order={}, appearance=[],
                installed=lambda feature: disk or feature != "sysbackup", nav_feature=lambda *a: "",
                login_look=lambda: {"title": "both"}, terminal_panel=lambda: {"running": 0})

    def test_page_loads_the_settings(self):
        """Issue 3: the page's script didn't see that the feature was there, so
        it opened Timeshift and the settings looked forgotten."""
        loads, snapshots = re.compile(r"^load\(\);", re.M), """'[data-tab="tab-snapshots"]').click()"""
        page = self.page(disk=True)
        self.assertIn('id="tab-settings"', page)
        self.assertRegex(page, loads)
        self.assertNotIn(snapshots, page)
        page = self.page(disk=False)
        self.assertNotIn('id="tab-settings"', page)
        self.assertNotRegex(page, loads)
        self.assertIn(snapshots, page)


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


def script(name, d):
    """A copy of bin/<name> that keeps its log in d."""
    with open(os.path.join(support.REPO, "bin", name)) as f:
        text = f.read()
    path = os.path.join(d, name)
    with open(path, "w") as f:
        f.write(text.replace('logDir="/var/log/"', f'logDir="{d}"'))
    return path


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class Purge(unittest.TestCase):
    """bin/tn-backup-purge --keep, on empty files."""

    def purge(self, keep, good, failed, ext="dd.zst", method="dd"):
        d = support.scratch("purge-")
        folder = os.path.join(d, "thothnas-backup")
        os.mkdir(folder)
        for day in good + failed:
            # A failed dd backup can still have its boot pieces
            for e in ("fdisk", "espdd.zst") + ((ext,) if day in good else ()):
                open(os.path.join(folder, f"backup-thothnas-2026-12-{day:02}_01-00-00.{e}"), "w").close()
        conf = os.path.join(d, "conf")
        with open(conf, "w") as f:
            f.write(f"BACKUP_DEST={d}\nBACKUP_METHOD={method}\n")
        r = subprocess.run(["bash", script("tn-backup-purge", d), "--keep", str(keep)], capture_output=True, text=True,
                           timeout=60, env={**os.environ, "THOTHNAS_BACKUP_CONF": conf})
        self.assertEqual(r.returncode, 0, r.stderr)
        return sorted({int(n.split("_")[0][-2:]) for n in os.listdir(folder)})

    def test_failed_backups_dont_push_out_good_ones(self):
        self.assertEqual(self.purge(3, [1, 2, 3], [4, 5, 6]), [1, 2, 3, 4, 5, 6])
        self.assertEqual(self.purge(2, [1, 3, 5], [2, 4, 6]), [3, 4, 5, 6], "failed ones go once older than those kept")
        self.assertEqual(self.purge(1, [], [1, 2]), [1, 2])

    def test_every_method(self):
        for method, ext in (("dd", "dd.zst"), ("ddfull", "ddfull.zst"), ("fsarchiver", "fsa")):
            with self.subTest(method):
                self.assertEqual(self.purge(2, [1, 2, 3, 4], [], ext, method), [3, 4])


@unittest.skipUnless(shutil.which("bash") and shutil.which("zstd"), "needs bash and zstd")
class Archive(unittest.TestCase):
    """How bin/tn-backup writes an image: progress, and no unfinished file left."""

    def start(self, body, zstd=None):
        d = support.scratch("img-")
        with open(script("tn-backup", d)) as f:
            text = f.read()
        # Its functions and traps, without the backup itself
        head = text[:text.index("# Split options into an array")]
        if zstd:
            head += f"zstd() {{ {zstd}; }}\n"
        path = os.path.join(d, "t.sh")
        with open(path, "w") as f:
            f.write(head + body)
        with open(os.path.join(d, "src"), "wb") as f:
            f.write(b"x" * 100000)
        p = subprocess.Popen(["bash", path], cwd=d, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True, env={**os.environ, "THOTHNAS_BACKUP_CONF": "/nonexistent"})
        return d, p

    def test_written(self):
        d, p = self.start("zstd_device src out.zst -q; exit $?")
        out = p.communicate(timeout=30)[0]
        self.assertEqual(p.returncode, 0, out)
        r = subprocess.run(["zstd", "-dc", os.path.join(d, "out.zst")], capture_output=True)
        self.assertEqual(r.stdout, b"x" * 100000)

    def test_failed(self):
        d, p = self.start("zstd_device src out.zst; exit $?", zstd="echo part > out.zst; return 7")
        out = p.communicate(timeout=30)[0]
        self.assertEqual(p.returncode, 7, "zstd's own exit code")
        self.assertIn("Deleting incomplete file", out)
        self.assertFalse(os.path.exists(os.path.join(d, "out.zst")))

    def test_failed_keeps_a_file_that_was_there(self):
        d, p = self.start("echo old > out.zst; zstd_device src out.zst; exit $?", zstd="return 1")
        p.communicate(timeout=30)
        self.assertTrue(os.path.exists(os.path.join(d, "out.zst")))

    def test_stopped(self):
        d, p = self.start("progress=1; zstd_device src out.zst", zstd="echo part > out.zst; sleep 60")
        part = os.path.join(d, "out.zst")
        for _i in range(100):
            if os.path.exists(part):
                break
            time.sleep(0.1)
        self.assertTrue(os.path.exists(part))
        os.killpg(p.pid, signal.SIGTERM)  # as the task's Stop button does
        p.communicate(timeout=30)
        self.assertEqual(p.returncode, 143)
        self.assertFalse(os.path.exists(part))

    def test_progress(self):
        # blockdev only knows real devices
        body = "blockdev() { echo 100000; }; progressInterval=1; zstd_device src out.zst"
        slow = "head -c 50000 >/dev/null; sleep 3"
        out = self.start("progress=1; " + body, zstd=slow)[1].communicate(timeout=30)[0]
        self.assertRegex(out, r"Progress: 50% \(0\.0 of 0\.0 GiB read\), less than 1 min left")
        self.assertNotIn("rogress", self.start(body, zstd=slow)[1].communicate(timeout=30)[0], "only when asked")
        p = self.start("progress=1; progressInterval=1; start_progress; sleep 3; stop_progress")[1]
        out = p.communicate(timeout=30)[0]
        self.assertIn("Still running, 0 min", out)

    def test_warnings_say_so(self):
        d, p = self.start("_log_warning 'Purge failed!'")
        self.assertIn("[backup] WARNING: Purge failed!", p.communicate(timeout=30)[0])


@unittest.skipUnless(shutil.which("bash") and shutil.which("borg"), "needs bash and borg")
class BorgList(unittest.TestCase):
    """The backups bin/tn-backup-recovery-usb lists for borg."""

    def test_pruned_backups_are_left_out(self):
        d = support.scratch("list-")
        folder = os.path.join(d, "thothnas-backup")
        repo = os.path.join(folder, "borgbackup")
        os.mkdir(folder)
        env = {**os.environ, "BORG_BASE_DIR": os.path.join(d, "borg"), "BORG_PASSPHRASE": "right",
               "THOTHNAS_BACKUP_CONF": os.path.join(d, "conf")}
        first, second = "2026-12-01_01-00-00", "2026-12-02_01-00-00"
        for cmd in (["borg", "init", "-e", "repokey", repo],
                    ["borg", "create", f"{repo}::backup-thothnas-{second}", __file__]):
            subprocess.run(cmd, env=env, check=True, capture_output=True, timeout=60)
        for date in (first, second):
            with open(os.path.join(folder, f"backup-thothnas-{date}.manifest"), "w") as f:
                f.write('method="borg"\n')

        def listed(password):
            with open(env["THOTHNAS_BACKUP_CONF"], "w") as f:
                f.write(f"BACKUP_DEST={d}\nBACKUP_METHOD=borg\nBACKUP_PASSWD={password}\n")
            r = subprocess.run(["bash", script("tn-backup-recovery-usb", d), "--list-backups"], env=env,
                               capture_output=True, text=True, timeout=60)
            return [b["date"] for b in json.loads(r.stdout)]

        self.assertEqual(listed("right"), [second])
        self.assertEqual(listed("wrong"), [second, first], "still there when borg can't read the repository")
        shutil.rmtree(repo)
        self.assertEqual(listed("right"), [], "the repository is gone")


if __name__ == "__main__":
    unittest.main()
