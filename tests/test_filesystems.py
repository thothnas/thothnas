#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Filesystems (modules/filesystems.py): which fstab entries
are taken, how they're escaped, ThothNAS's block of /etc/fstab and the lines
outside it, taking over a line written by hand, the block as the Ansible
playbook writes it, the checks before a disk is formatted or wiped, and the
ext2/3/4 settings (tune2fs).
/etc/fstab is a scratch file; the playbook, lsblk and mount are faked.
Runs without root:

    python3 tests/test_filesystems.py
"""

import json
import os
import stat
import unittest
from unittest import mock

import support

from modules import filesystems as fs

B, E = fs.FSTAB_BEGIN, fs.FSTAB_END


def entry(**over):
    d = {"device": "UUID=1234-abcd", "mountpoint": "/srv/data", "fstype": "ext4", "options": "defaults,nofail"}
    d.update(over)
    return fs._clean_entry(d)


class StaleSignatures(unittest.TestCase):
    """A disk formatted whole and then partitioned: lsblk still reports the old
    filesystem on the disk (seen on a Debian 13 VM: mkfs.btrfs /dev/vdb, then a
    partition with ext4), and it mustn't be offered for mounting."""

    def devices(self):
        part = lambda n, fs: {"name": n, "path": f"/dev/{n}", "type": "part", "fstype": fs, "uuid": n + "-u"}
        return [
            {"name": "vdb", "path": "/dev/vdb", "type": "disk", "fstype": "btrfs", "uuid": "old", "label": "x",
             "children": [part("vdb1", "ext4")]},
            {"name": "vdc", "path": "/dev/vdc", "type": "disk", "fstype": "ext4", "uuid": "whole"},
            {"name": "sdu", "path": "/dev/sdu", "type": "disk", "fstype": "iso9660", "uuid": "iso",
             "children": [part("sdu1", "iso9660"), part("sdu2", "vfat")]},
            # A RAID member's child is the array, not a partition
            {"name": "vdd", "path": "/dev/vdd", "type": "disk", "fstype": "linux_raid_member", "uuid": "md",
             "children": [{"name": "md0", "path": "/dev/md0", "type": "raid1", "fstype": "ext4"}]},
        ]

    def test_dropped(self):
        d = self.devices()
        fs._drop_stale_signatures(d)
        vdb, vdc, sdu, vdd = d
        self.assertEqual((vdb["fstype"], vdb["uuid"], vdb["label"], vdb["stale_fstype"]), (None, None, None, "btrfs"))
        self.assertEqual(vdb["children"][0]["fstype"], "ext4")
        self.assertEqual(vdc["fstype"], "ext4", "a disk formatted whole, without partitions")
        self.assertEqual(sdu["fstype"], "iso9660", "a hybrid installer image is mountable whole")
        self.assertEqual(vdd["fstype"], "linux_raid_member")

    def test_mountable(self):
        support.installed(self)
        c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        d = self.devices()
        fs._drop_stale_signatures(d)
        with mock.patch.object(fs, "_lsblk", return_value=d), mock.patch.object(fs, "_by_id_names", return_value={}), \
                mock.patch.object(fs, "_stable_device", side_effect=lambda p, *a: p):
            paths = [x["path"] for x in c.get("/filesystems/api/mountable").get_json()]
        self.assertNotIn("/dev/vdb", paths)
        self.assertIn("/dev/vdb1", paths)


class Escaping(unittest.TestCase):
    def test_round_trip(self):
        for value in ("/srv/my disk", "/srv/tab\there", "/srv/back\\slash", "/srv/\\040 literal", "plain"):
            with self.subTest(value):
                escaped = fs._escape(value)
                self.assertNotRegex(escaped, r"[ \t]")
                self.assertEqual(fs._unescape(escaped), value)
        self.assertEqual(fs._escape("/srv/a b"), "/srv/a\\040b")


class Entries(unittest.TestCase):
    def test_devices_taken(self):
        for device in ("/dev/sdb1", "/dev/disk/by-id/ata-WDC_1-part1", "UUID=1234-abcd", "PARTUUID=abc-01",
                       "LABEL=my_disk", "PARTLABEL=data", "nas:/export/media", "nas.local:/", "//nas/share",
                       "tmpfs", "/srv/images/disk.img", "/srv/my disk.img"):
            with self.subTest(device):
                self.assertEqual(entry(device=device)["device"], device)

    def test_defaults(self):
        e = fs._clean_entry({"device": "/dev/sdb1", "mountpoint": "/srv/data/"})
        self.assertEqual((e["fstype"], e["options"], e["dump"], e["passno"], e["enabled"]),
                         ("auto", "defaults", 0, 0, 1))
        self.assertEqual(e["mountpoint"], "/srv/data", "a trailing slash is dropped")

    def test_mount_points_near_system_names_taken(self):
        """/processing isn't /proc, nor /devices /dev."""
        for mp in ("/processing", "/devices", "/sysadmin", "/running", "/srv/proc", "/var/lib/data", "/home/anna/x",
                   "/srv/my disk"):
            with self.subTest(mp):
                self.assertEqual(entry(mountpoint=mp)["mountpoint"], mp)

    def test_refused(self):
        cases = {
            "line break": (dict(device="/dev/sdb1\n/dev/sda1 / ext4"), "one line"),
            "carriage return": (dict(options="defaults\rx"), "one line"),
            "nul": (dict(mountpoint="/srv/\x00"), "one line"),
            "no device": (dict(device=""), "device:"),
            "device with a space": (dict(device="my disk"), "device:"),
            "device comment": (dict(device="#UUID=1"), "device:"),
            "relative mount point": (dict(mountpoint="srv/data"), "absolute path"),
            "dot dot": (dict(mountpoint="/srv/../etc"), "absolute path"),
            "double slash": (dict(mountpoint="/srv//data"), "absolute path"),
            "tab in mount point": (dict(mountpoint="/srv/a\tb"), "absolute path"),
            "tab at the end": (dict(mountpoint="/srv/ab\t/"), "absolute path"),
            "root": (dict(mountpoint="/"), "mount point"),
            "boot": (dict(mountpoint="/boot"), "system location"),
            "var": (dict(mountpoint="/var"), "system location"),
            "home": (dict(mountpoint="/home"), "system location"),
            "proc": (dict(mountpoint="/proc"), "system location"),
            "inside sys": (dict(mountpoint="/sys/kernel"), "system location"),
            "inside dev": (dict(mountpoint="/dev/shm"), "system location"),
            "inside run": (dict(mountpoint="/run/media"), "system location"),
            "fstype": (dict(fstype="ext4 defaults"), "single word"),
            "fstype symbol": (dict(fstype="ext4;"), "single word"),
            "options space": (dict(options="defaults, nofail"), "comma-separated"),
            "options quote": (dict(options="x='y'"), "comma-separated"),
            "dump": (dict(dump=3), "0, 1 or 2"),
            "passno": (dict(passno=-1), "0, 1 or 2"),
            "passno word": (dict(passno="first"), "is a number"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                entry(**over)
            self.assertIn(why, str(e.exception))

    def test_stable_device_leaves_non_block_devices(self):
        for device in ("UUID=1", "/srv/disk.img", "/dev/null", "/dev/no-such-disk", "nas:/x"):
            self.assertEqual(fs._stable_device(device, by_id={}), device)

    def test_boot(self):
        self.assertTrue(fs._fstab_boot("/dev/sdb1 /srv/a ext4 defaults 0 2"))
        self.assertTrue(fs._fstab_boot("/dev/sdb1 /srv/a"))
        self.assertFalse(fs._fstab_boot("/dev/sdb1 /srv/a ext4 noauto,nofail 0 2"))


class Fstab(unittest.TestCase):
    def setUp(self):
        support.clear("fs_mounts")
        self.path = os.path.join(support.scratch("fstab-"), "fstab")
        self.playbooks = []
        for p in (mock.patch.object(fs, "FSTAB", self.path),
                  mock.patch.object(fs, "run_playbook", side_effect=self.playbook)):
            p.start()
            self.addCleanup(p.stop)

    def playbook(self, name, extra_vars):
        """Write the block as the playbook's template does, so the file can be checked."""
        self.playbooks.append((name, extra_vars))
        import jinja2
        import yaml
        with open(os.path.join(support.REPO, "ansible", name)) as f:
            play = yaml.safe_load(f)[0]
        task = next(t for t in play["tasks"] if "blockinfile" in t)["blockinfile"]
        block = jinja2.Environment(trim_blocks=True).from_string(task["block"]).render(**extra_vars)
        text = self.read() if os.path.exists(self.path) else ""
        lines, out, inside = text.splitlines(), [], False
        for line in lines:
            if line == B:
                inside = True
            elif line == E:
                inside = False
            elif not inside:
                out.append(line)
        if extra_vars["fstab_entries"]:
            out += [B] + block.rstrip("\n").split("\n") + [E]
        self.write("\n".join(out) + "\n")
        return {"success": True, "rc": 0, "stdout": "", "stderr": ""}

    def write(self, text):
        with open(self.path, "w") as f:
            f.write(text)

    def read(self):
        with open(self.path) as f:
            return f.read()

    def add(self, **over):
        return fs._upsert_mount(entry(**over))

    def test_outside(self):
        self.write("# /etc/fstab\nUUID=root / ext4 errors=remount-ro 0 1\n/dev/sdb1 /srv/my\\040disk/ ext4 defaults\n"
                   f"{B}\nUUID=x /srv/ours ext4 defaults 0 0\n{E}\n   \n/swapfile none swap sw 0 0\nbroken\n")
        out = fs._fstab_outside()
        self.assertEqual(set(out), {"/", "/srv/my disk", "none"})
        self.assertNotIn("/srv/ours", out)

    def test_block_written(self):
        self.write("UUID=root / ext4 defaults 0 1\n")
        self.add(device="/dev/disk/by-id/my disk", mountpoint="/srv/my data", passno=2)
        self.add(device="nas:/export", mountpoint="/srv/nas", fstype="nfs", options="defaults,_netdev")
        self.add(device="UUID=off", mountpoint="/srv/off")
        with support.db.get_db() as conn:
            conn.execute("UPDATE fs_mounts SET enabled = 0 WHERE mountpoint = '/srv/off'")
        r = fs.write_fstab()
        self.assertTrue(r["success"], r)
        self.assertEqual(self.read(), f"UUID=root / ext4 defaults 0 1\n{B}\n"
                                      f"/dev/disk/by-id/my\\040disk  /srv/my\\040data  ext4  defaults,nofail  0  2\n"
                                      f"nas:/export  /srv/nas  nfs  defaults,_netdev  0  0\n{E}\n")
        name, v = self.playbooks[-1]
        self.assertEqual(name, "filesystems/apply_fstab.yml")
        self.assertEqual([e["path"] for e in v["fstab_entries"]], ["/srv/my data", "/srv/nas"],
                         "the playbook makes and mounts the real path")

    def test_every_line_has_six_fields(self):
        for mp in ("/srv/a b", "/srv/back\\slash", "/srv/x#y"):
            self.add(mountpoint=mp, device=f"/srv/img {mp[-1]}.img")
        fs.write_fstab()
        block = self.read().split(B + "\n")[1].split(E)[0].splitlines()
        self.assertEqual(len(block), 3)
        for line in block:
            self.assertEqual(len(line.split()), 6, line)
            self.assertIn(fs._unescape(line.split()[1]), ("/srv/a b", "/srv/back\\slash", "/srv/x#y"))

    def test_empty_block_removed(self):
        self.write(f"UUID=root / ext4 defaults 0 1\n{B}\nUUID=x /srv/x ext4 defaults 0 0\n{E}\n")
        fs.write_fstab()
        self.assertEqual(self.read(), "UUID=root / ext4 defaults 0 1\n")

    def test_refused_without_writing(self):
        self.write("/dev/sdc1 /srv/data ext4 defaults 0 2\n")
        self.add()
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO fs_mounts (device, mountpoint, fstype) VALUES ('bad device', '/srv/x', 'ext4')")
        r = fs.write_fstab()
        self.assertFalse(r["success"])
        self.assertIn("Nothing was changed", r["stderr"])
        self.assertIn("/srv/data is already in /etc/fstab outside ThothNAS's entries", r["stderr"])
        self.assertIn("/srv/x: device:", r["stderr"])
        self.assertEqual(self.playbooks, [])
        self.assertEqual(self.read(), "/dev/sdc1 /srv/data ext4 defaults 0 2\n")

    def test_upsert_drops_old_duplicates(self):
        with support.db.get_db() as conn:
            for d in ("/dev/a", "/dev/b"):
                conn.execute("INSERT INTO fs_mounts (device, mountpoint, fstype) VALUES (?, '/srv/data', 'ext4')", (d,))
        i = self.add(device="UUID=new")
        with support.db.get_db() as conn:
            rows = conn.execute("SELECT id, device FROM fs_mounts").fetchall()
        self.assertEqual([tuple(r) for r in rows], [(i, "UUID=new")])


class Routes(Fstab):
    def setUp(self):
        super().setUp()
        self.c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        p = mock.patch.object(fs.svc, "mount_owners", return_value={})
        p.start()
        self.addCleanup(p.stop)

    def test_entries(self):
        add = lambda **d: self.c.post("/filesystems/api/fstab/entries", json={"device": "UUID=1", "fstype": "ext4", **d})
        self.assertEqual(add(mountpoint="/srv/a").status_code, 200)
        self.assertIn("already an entry", add(mountpoint="/srv/a/").get_json()["error"])
        self.assertIn("system location", add(mountpoint="/boot").get_json()["error"])
        rows = self.c.get("/filesystems/api/fstab/entries").get_json()
        add(mountpoint="/srv/b")
        b = [r for r in self.c.get("/filesystems/api/fstab/entries").get_json() if r["mountpoint"] == "/srv/b"][0]
        r = self.c.put(f"/filesystems/api/fstab/entries/{b['id']}", json={"device": "UUID=1", "mountpoint": "/srv/a"})
        self.assertIn("already an entry", r.get_json()["error"])
        self.assertEqual(self.c.put(f"/filesystems/api/fstab/entries/{b['id']}",
                                    json={"device": "UUID=2", "mountpoint": "/srv/c"}).status_code, 200)
        self.c.delete(f"/filesystems/api/fstab/entries/{rows[0]['id']}")
        self.assertEqual([r["mountpoint"] for r in self.c.get("/filesystems/api/fstab/entries").get_json()], ["/srv/c"])

    def test_conflict_shown(self):
        self.write("/dev/sdc1 /srv/a ext4 defaults 0 2\n")
        self.add(mountpoint="/srv/a")
        rows = self.c.get("/filesystems/api/fstab/entries").get_json()
        self.assertEqual(rows[0]["conflict"], "/dev/sdc1 /srv/a ext4 defaults 0 2")

    def test_adopt_a_hand_written_line(self):
        os.chmod(self.write("# mine\nUUID=root / ext4 defaults 0 1\nLABEL=media /srv/media ext4 noatime 0 2\n")
                 or self.path, 0o644)
        r = self.c.post("/filesystems/api/mounts/adopt", json={"mountpoint": "/srv/media/"})
        self.assertEqual(r.status_code, 200, r.get_json())
        text = self.read()
        self.assertIn(f"{fs.FSTAB_ADOPTED} LABEL=media /srv/media ext4 noatime 0 2\n", text)
        self.assertIn(f"{B}\nLABEL=media  /srv/media  ext4  noatime  0  2\n{E}", text)
        self.assertTrue(text.startswith("# mine\nUUID=root / ext4 defaults 0 1\n"))
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o644)
        self.assertIn("already has an entry", self.c.post("/filesystems/api/mounts/adopt",
                                                          json={"mountpoint": "/srv/media"}).get_json()["error"])

    def test_adopt_put_back_when_it_fails(self):
        original = "LABEL=media /srv/media ext4 noatime 0 2\n"
        self.write(original)
        with mock.patch.object(fs, "run_playbook", return_value={"success": False, "stderr": "blockinfile failed"}), \
                mock.patch.object(fs, "_run", return_value={"ok": True, "stdout": "", "stderr": ""}):
            r = self.c.post("/filesystems/api/mounts/adopt", json={"mountpoint": "/srv/media"})
        self.assertEqual(r.status_code, 500)
        self.assertIn("Nothing was changed", r.get_json()["error"])
        self.assertEqual(self.read(), original)
        self.assertEqual(self.c.get("/filesystems/api/fstab/entries").get_json(), [])

    def test_adopt_refused(self):
        self.write("weird:device /srv/odd ext4 a b c\n")
        r = self.c.post("/filesystems/api/mounts/adopt", json={"mountpoint": "/srv/odd"})
        self.assertIn("can't be taken over", r.get_json()["error"])
        self.assertEqual(self.read(), "weird:device /srv/odd ext4 a b c\n")
        self.assertEqual(self.c.post("/filesystems/api/mounts/adopt", json={"mountpoint": "srv"}).status_code, 400)
        with mock.patch.object(fs.svc, "mount_owners", return_value={"/srv/pool": {"section": "MergerFS"}}):
            r = self.c.post("/filesystems/api/mounts/adopt", json={"mountpoint": "/srv/pool"})
        self.assertIn("MergerFS", r.get_json()["error"])

    def test_adopt_a_hand_mount(self):
        mounts = [{"mountpoint": "/srv/usb", "source": "/dev/sdx1", "fstype": "exfat", "options": "rw,ro",
                   "bind": False, "origin": {"kind": "manual"}},
                  {"mountpoint": "/srv/unit", "source": "/dev/sdy1", "fstype": "ext4", "options": "rw",
                   "bind": False, "origin": {"kind": "unit", "detail": "/etc/systemd/system/srv-unit.mount"}},
                  {"mountpoint": "/srv/bind", "source": "/srv/x", "fstype": "ext4", "options": "rw", "bind": True,
                   "origin": {"kind": "manual"}},
                  {"mountpoint": "/srv/smb", "source": "//nas/x", "fstype": "cifs", "options": "rw", "bind": False,
                   "origin": {"kind": "manual"}}]
        with mock.patch.object(fs, "_mounts", return_value=mounts), \
                mock.patch.object(fs, "_stable_device", side_effect=lambda d: "UUID=usb"):
            r = self.c.post("/filesystems/api/mounts/adopt", json={"mountpoint": "/srv/usb"})
            self.assertEqual(r.status_code, 200, r.get_json())
            for mp, why in (("/srv/unit", "change it there"), ("/srv/bind", "bind mount"),
                            ("/srv/smb", "Remote mounts"), ("/srv/none", "isn't a mount")):
                with self.subTest(mp):
                    self.assertIn(why, self.c.post("/filesystems/api/mounts/adopt", json={"mountpoint": mp})
                                  .get_json()["error"])
        rows = self.c.get("/filesystems/api/fstab/entries").get_json()
        self.assertEqual([(r["mountpoint"], r["device"], r["options"]) for r in rows],
                         [("/srv/usb", "UUID=usb", "defaults,nofail,ro")], "mounted read-only: kept read-only")


TUNE2FS_L = """tune2fs 1.47.2 (1-Jan-2025)
Filesystem volume name:   data
Block count:              244190208
Reserved block count:     12209510
Block size:               4096
Mount count:              7
Maximum mount count:      -1
Last checked:             Mon Dec  1 10:00:00 2026
Check interval:           15552000 (6 months)
Errors behavior:          Continue
"""


class Ext(unittest.TestCase):
    """The ext settings: read from tune2fs -l, written with one tune2fs, only
    for a block device that holds an ext filesystem."""

    def setUp(self):
        self.calls, self.fstype = [], "ext4"

        def run(*args, timeout=30, input=None):
            self.calls.append(list(args))
            if args[0] == "blkid":
                return {"ok": True, "stdout": self.fstype, "stderr": "", "rc": 0}
            out = TUNE2FS_L if args[:2] == ("tune2fs", "-l") else ""
            return {"ok": True, "stdout": out.strip(), "stderr": "", "rc": 0}
        for p in (mock.patch.object(fs, "_run", side_effect=run),
                  mock.patch.object(fs, "_block_device", side_effect=lambda d: d.startswith("/dev/sd"))):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))

    def save(self, **over):
        d = {"device": "/dev/sdb1", "reserved_pct": "1", "label": "data", "max_mounts": "0", "interval_days": "0",
             "errors": "remount-ro"}
        d.update(over)
        return self.c.post("/filesystems/api/ext", json=d)

    def test_read(self):
        r = self.c.get("/filesystems/api/ext?device=/dev/sdb1").get_json()
        self.assertEqual((r["label"], r["reserved_pct"], r["max_mounts"], r["interval_days"], r["errors"], r["mounts"]),
                         ("data", 5.0, 0, 180, "continue", 7))
        self.assertEqual(r["reserved_bytes"], 12209510 * 4096)
        with mock.patch.dict(globals(), TUNE2FS_L=TUNE2FS_L.replace("Continue", "Remount read-only")):
            self.assertEqual(self.c.get("/filesystems/api/ext?device=/dev/sdb1").get_json()["errors"], "remount-ro",
                             "as the page's choice and tune2fs -e name it")

    def tunes(self):
        return [c for c in self.calls if c[0] == "tune2fs" and c[1] != "-l"]

    def test_write(self):
        self.assertEqual(self.save(reserved_pct="0.5").status_code, 200)
        self.assertEqual(self.tunes(), [["tune2fs", "-m", "0.5", "-c", "-1", "-i", "0d", "-e", "remount-ro", "/dev/sdb1"]],
                         "0 mounts is never: -1; the label is unchanged, so not set")
        self.calls.clear()
        self.save(reserved_pct=0, max_mounts=30, interval_days=90, label="")
        self.assertEqual(self.tunes(), [["tune2fs", "-m", "0", "-c", "30", "-i", "90d", "-e", "remount-ro", "/dev/sdb1"],
                                        ["tune2fs", "-L", "", "/dev/sdb1"]],
                         "a label in a call of its own: mounted, tune2fs sets it and skips the rest")

    def test_refused(self):
        cases = {"over 50": {"reserved_pct": "51"}, "negative": {"reserved_pct": "-1"}, "nan": {"reserved_pct": "nan"},
                 "not a number": {"reserved_pct": "lots"}, "mounts": {"max_mounts": "99999"},
                 "days": {"interval_days": "-2"}, "label": {"label": "-L x"}, "long label": {"label": "a" * 17},
                 "errors": {"errors": "explode"}, "not a device": {"device": "/etc/shadow"}}
        for what, over in cases.items():
            with self.subTest(what):
                self.calls.clear()
                self.assertEqual(self.save(**over).status_code, 400)
                self.assertFalse([c for c in self.calls if c[0] == "tune2fs"], "nothing written")
        self.fstype = "xfs"
        r = self.save()
        self.assertEqual(r.status_code, 400)
        self.assertIn("ext2, ext3 or ext4", r.get_json()["error"])
        self.assertEqual(self.c.get("/filesystems/api/ext?device=/dev/sdb1").status_code, 400)


class Smart(unittest.TestCase):
    def test_no_smart_is_no_error(self):
        """A flash chip or USB bridge has no SMART: smartctl exits non-zero, which
        is shown, not put on the Errors page."""
        support.clear("error_log")
        from modules import errors
        app = support.make_app((fs.filesystems_bp, "/filesystems"))
        app.after_request(errors.record_request_error)
        c = support.client(app)
        out = "/dev/mtdblock0: Unable to detect device type\n"
        with mock.patch("auth.is_admin", return_value=True), mock.patch.object(fs, "smart_device", return_value=True), \
                mock.patch.object(fs.shutil, "which", return_value="/usr/sbin/smartctl"), \
                mock.patch.object(fs, "_run", return_value={"ok": False, "rc": 1, "stdout": out, "stderr": ""}) as run:
            r = c.get("/filesystems/api/smart/dev/mtdblock0")
        self.assertEqual(run.call_args_list[0].args, ("smartctl", "-H", "-i", "-A", "-l", "selftest", "/dev/mtdblock0"))
        self.assertIn("Unable to detect", r.get_json()["output"])
        with support.db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM error_log").fetchone()[0], 0)


    def test_only_disks(self):
        """smartctl (run as root, by anyone who can view the page) is pointed
        at disks only, never at any file."""
        c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        with mock.patch.object(fs, "_run") as run:
            for path in ("etc/shadow", "dev/null", "dev/../etc/shadow", "dev/no-such-disk", "proc/self/mem"):
                with self.subTest(path):
                    self.assertEqual(c.get(f"/filesystems/api/smart/{path}").status_code, 400)
        run.assert_not_called()
        d = support.scratch("smart-")
        os.symlink("/etc/passwd", os.path.join(d, "sda"))
        self.assertFalse(fs.smart_device(os.path.join(d, "sda")), "a symlink to a file")
        self.assertFalse(fs.smart_device("/dev/null"), "a character device that isn't a controller")
        blk = mock.Mock(st_mode=stat.S_IFBLK | 0o660)
        chr_ = mock.Mock(st_mode=stat.S_IFCHR | 0o600)
        with mock.patch.object(fs.os, "stat", return_value=blk):
            self.assertTrue(fs.smart_device("/dev/sda"))
            self.assertFalse(fs.smart_device("/tmp/sda"), "a device node outside /dev")
        with mock.patch.object(fs.os, "stat", return_value=chr_):
            self.assertTrue(fs.smart_device("/dev/nvme0"))
            self.assertTrue(fs.smart_device("/dev/sg2"))
            self.assertFalse(fs.smart_device("/dev/mem"))

    def test_selftest_status(self):
        """The running test and a long test's length, from smartctl's JSON (ATA and NVMe)."""
        ata = '{"ata_smart_data": {"self_test": {"status": {"remaining_percent": 70}, "polling_minutes": {"extended": 512}}}}'
        nvme = '{"nvme_self_test_log": {"current_self_test_operation": {"value": 2}, "current_self_test_completion_percent": 40}}'
        for out, want in ((ata, {"running": True, "remaining": 70, "long_minutes": 512}),
                          (nvme, {"running": True, "remaining": 60}),
                          ('{"ata_smart_data": {"self_test": {"status": {"value": 0}}}}', {}),
                          ("not json", {})):
            with mock.patch.object(fs, "_run", return_value={"ok": True, "rc": 0, "stdout": out, "stderr": ""}):
                self.assertEqual(fs._selftest_status("/dev/sda"), want)

    def test_last_selftest(self):
        """The newest log entry, shown above the report whose end it would be at."""
        ata = {"ata_smart_self_test_log": {"standard": {"table": [
            {"type": {"string": "Short offline"}, "status": {"string": "Completed without error", "passed": True},
             "lifetime_hours": 1200},
            {"type": {"string": "Extended offline"}, "status": {"string": "Completed: read failure", "passed": False}}]}}}
        self.assertEqual(fs._last_selftest(ata), {"type": "Short offline", "result": "Completed without error",
                                                  "passed": True, "hours": 1200})
        nvme = {"nvme_self_test_log": {"table": [{"self_test_code": {"string": "Extended"},
                                                  "self_test_result": {"value": 7, "string": "Completed: failed segment"},
                                                  "power_on_hours": 50}]}}
        self.assertFalse(fs._last_selftest(nvme)["passed"])
        self.assertEqual(fs._last_selftest({}), {})

    def test_run_test(self):
        """A short or long self-test started by hand, or one stopped; nothing else."""
        c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        ok = {"ok": True, "rc": 0, "stdout": "Testing has begun.", "stderr": ""}
        with mock.patch.object(fs, "smart_device", return_value=True), \
                mock.patch.object(fs.shutil, "which", return_value="/usr/sbin/smartctl"), \
                mock.patch.object(fs, "_run", return_value=ok) as run:
            for kind, args in (("short", ("-t", "short")), ("long", ("-t", "long")), ("stop", ("-X",))):
                r = c.post("/filesystems/api/smart/test", json={"device": "/dev/sda", "kind": kind})
                self.assertEqual(r.status_code, 200)
                self.assertEqual(run.call_args.args, ("smartctl", *args, "/dev/sda"))
            run.reset_mock()
            for body in ({"device": "/dev/sda", "kind": "offline"}, {"device": "/dev/sda", "kind": "-d"}):
                self.assertEqual(c.post("/filesystems/api/smart/test", json=body).status_code, 400)
            run.assert_not_called()
            run.return_value = {"ok": False, "rc": 4, "stdout": "", "stderr": "SMART command failed"}
            r = c.post("/filesystems/api/smart/test", json={"device": "/dev/sda", "kind": "long"})
            self.assertEqual(r.status_code, 500)
            self.assertIn("command failed", r.get_json()["error"])
        with mock.patch.object(fs, "_run") as run:
            r = c.post("/filesystems/api/smart/test", json={"device": "/etc/shadow", "kind": "long"})
        self.assertEqual(r.status_code, 400)
        run.assert_not_called()

    def test_no_smartctl(self):
        """smartmontools isn't a dependency: say which feature brings it."""
        c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        with mock.patch.object(fs, "smart_device", return_value=True), \
                mock.patch.object(fs.shutil, "which", return_value=None):
            r = c.get("/filesystems/api/smart/dev/sda").get_json()
        self.assertIn("Disk health monitoring", r["error"])
        self.assertEqual(r["feature"], "smart", "the page's Install button installs it")
        from modules import notifications
        self.assertIn("smartmontools", notifications.FEATURE_SMART.packages)


class Check(unittest.TestCase):
    """Check FS runs the checker for what's on the device now."""

    def setUp(self):
        self.c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))

    def check(self, lsblk, sent="", which="/usr/sbin/zpool"):
        ok = {"ok": True, "rc": 0, "stdout": "fine", "stderr": ""}
        with mock.patch.object(fs, "_block_device", return_value=True), \
                mock.patch.object(fs, "_lsblk", return_value=[lsblk] if lsblk else []), \
                mock.patch.object(fs.shutil, "which", return_value=which), \
                mock.patch.object(fs, "_run", return_value=ok) as run:
            r = self.c.post("/filesystems/api/check", json={"device": "/dev/sda1", "fstype": sent})
        return r, [call.args for call in run.call_args_list]

    def test_checker_by_type(self):
        for fstype, cmd in (("ext4", ("e2fsck", "-n", "/dev/sda1")), ("xfs", ("xfs_repair", "-n", "/dev/sda1")),
                            ("btrfs", ("btrfs", "check", "--readonly", "/dev/sda1"))):
            with self.subTest(fstype):
                r, calls = self.check({"fstype": fstype}, sent="ext4")
                self.assertEqual(calls, [cmd])
        r, calls = self.check({}, sent="xfs")
        self.assertEqual(calls, [("xfs_repair", "-n", "/dev/sda1")], "blank right after a format: the page's type")

    def test_zfs_member_shows_the_pool(self):
        """A pool's disk isn't ext4: no e2fsck, the pool's status instead."""
        r, calls = self.check({"fstype": "zfs_member", "label": "ZFS1"}, sent="zfs_member")
        self.assertEqual(calls, [("zpool", "status", "-v", "ZFS1")])
        self.assertIn("scrub", r.get_json()["stdout"])
        r, calls = self.check({"fstype": "zfs_member", "label": "ZFS1"}, which=None)
        self.assertEqual((r.status_code, calls), (400, []))
        self.assertIn("Install ZFS", r.get_json()["error"])
        r, calls = self.check({"fstype": "zfs_member", "label": "-o x"})
        self.assertEqual((r.status_code, calls), (400, []))

    def test_nothing_to_check(self):
        for fstype, why in (("swap", "no check for a swap"), ("linux_raid_member", "Storage › RAID"),
                            ("", "no filesystem")):
            with self.subTest(fstype):
                r, calls = self.check({"fstype": fstype} if fstype else {})
                self.assertEqual((r.status_code, calls), (400, []))
                self.assertIn(why, r.get_json()["error"])

    def test_only_block_devices(self):
        with mock.patch.object(fs, "_run") as run:
            for path in ("", "/etc/shadow", "/dev/null", "/dev/../etc/passwd"):
                with self.subTest(path):
                    r = self.c.post("/filesystems/api/check", json={"device": path, "fstype": "ext4"})
                    self.assertEqual(r.status_code, 400)
        run.assert_not_called()


class BootPartitions(unittest.TestCase):
    """A boot partition is kept on the disk the running system is on, and can
    be erased on any other (an old system disk to use again)."""
    BIOS = "21686148-6449-6e6f-744e-656564454649"
    EFI = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"

    def disk(self, name, root, boot=BIOS):
        part = lambda n, **kw: {"name": n, "path": f"/dev/{n}", "type": "part", "mountpoints": [None], **kw}
        return {"name": name, "path": f"/dev/{name}", "type": "disk", "mountpoints": [None],
                "children": [part(f"{name}1", **root), part(f"{name}14", parttype=boot)]}

    def busy(self, *disks, alone=None, findmnt="", pools="", zfs=""):
        """{name: busy} as the page lists them, or of one partition listed by itself."""
        def run(*cmd, **_kw):
            if cmd[0] == "lsblk":
                want = os.path.basename(cmd[-1]) if cmd[-1].startswith("/dev/") else ""
                found = [d for d in disks if not want or d["name"] == want] \
                    or [c for d in disks for c in d["children"] if c["name"] == want]
                return {"ok": True, "stdout": json.dumps({"blockdevices": found}), "stderr": ""}
            out = pools if cmd[0] == "zpool" else zfs if "zfs" in cmd else findmnt
            return {"ok": True, "stdout": out, "stderr": ""}
        sysdir = support.scratch("sys-")
        for d in disks:
            for c in d["children"]:
                os.makedirs(os.path.join(sysdir, "devices", d["name"], c["name"]))
                os.symlink(os.path.join(sysdir, "devices", d["name"], c["name"]), os.path.join(sysdir, c["name"]))
            os.symlink(os.path.join(sysdir, "devices", d["name"]), os.path.join(sysdir, d["name"]))
        with mock.patch.object(fs, "_run", side_effect=run), mock.patch.object(fs, "SYS_BLOCK", sysdir):
            found = fs._lsblk(f"/dev/{alone}" if alone else "")
        return {x["name"]: x["busy"] for d in found for x in [d, *d.get("children", [])]}

    def check(self, *disks, kept, free=(), **kw):
        page = self.busy(*disks, **kw)
        for name in kept:
            self.assertEqual(page[name], f"/dev/{name} is needed to start this system")
            self.assertEqual(self.busy(*disks, alone=name, **kw), {name: page[name]}, "what the server checks")
        for name in free:
            self.assertEqual((page[name], self.busy(*disks, alone=name, **kw)), ("", {name: ""}))
        return page

    def test_plain(self):
        for boot in (self.BIOS, self.EFI, "0xef"):
            with self.subTest(boot):
                page = self.check(self.disk("vda", {"fstype": "ext4", "mountpoints": ["/"]}, boot),
                                  self.disk("vdb", {"fstype": "ext4"}, boot), kept=["vda14"], free=["vdb14"])
                self.assertIn("holds the running system (/)", page["vda"])
                self.assertEqual(page["vdb"], "", "an old system disk can go whole")

    def test_old_disk_in_use(self):
        """Its filesystem is mounted, as data or as /home: the boot partition isn't needed."""
        for mp in ("/srv/old", "/home"):
            with self.subTest(mp):
                self.check(self.disk("vda", {"mountpoints": ["/"]}), self.disk("vdb", {"mountpoints": [mp]}),
                           kept=["vda14"], free=["vdb14"])

    def test_mirrors(self):
        md = {"fstype": "linux_raid_member", "children": [{"name": "md0", "path": "/dev/md0", "type": "raid1",
                                                          "mountpoints": ["/"]}]}
        self.check(self.disk("vda", md), self.disk("vdb", md), kept=["vda14", "vdb14"])
        # btrfs is shown as mounted on one of its disks only
        btrfs = {"fstype": "btrfs", "uuid": "u1"}
        self.check(self.disk("vda", {**btrfs, "mountpoints": ["/"]}), self.disk("vdb", btrfs),
                   self.disk("vdc", {"fstype": "btrfs", "uuid": "u2"}), findmnt="u1 /home\nu1 /\nu2 /srv/a",
                   kept=["vda14", "vdb14"], free=["vdc14"])

    def test_zfs(self):
        pool = lambda n: {"fstype": "zfs_member", "label": n}
        self.check(self.disk("vda", pool("rpool")), self.disk("vdb", pool("rpool")), self.disk("vdc", pool("tank")),
                   pools="rpool\ntank", zfs="rpool/ROOT/debian /\ntank /tank", kept=["vda14", "vdb14"], free=["vdc14"])

    def test_system_named_in_any_language(self):
        """The system is the reason given for its disk, whatever comes before it."""
        d = self.disk("vda", {"mountpoints": ["/"]})
        d["children"].reverse()
        with mock.patch.object(fs, "_", side_effect=lambda s, **kw: "xx " + s % kw):
            self.assertEqual(self.busy(d)["vda"], "xx /dev/vda1 holds the running system (/)")


class Wiping(unittest.TestCase):
    """The checks before a disk is formatted or wiped."""

    def setUp(self):
        support.clear("fs_mounts")
        self.lsblk = {}
        for p in (mock.patch.object(fs, "_lsblk", side_effect=lambda d: self.lsblk.get(d, [])),
                  mock.patch.object(fs, "FSTAB", os.path.join(support.scratch(), "fstab"))):
            p.start()
            self.addCleanup(p.stop)

    def block(self):
        """os.stat that says every /dev/sd* is a block device."""
        real = os.stat

        def fake(path, *a, **kw):
            if str(path).startswith("/dev/sd"):
                return mock.Mock(st_mode=stat.S_IFBLK | 0o660)
            return real(path, *a, **kw)
        return mock.patch.object(fs.os, "stat", side_effect=fake)

    def test_names(self):
        for device in ("/etc/passwd", "/dev/../etc/passwd", "/dev/sda;reboot", "/dev/sda b", "/dev/-x", "", "sda",
                       "/dev/sda\n"):
            with self.subTest(device):
                self.assertEqual(fs._wipe_refusal(device)[0], "Invalid device name")

    def test_not_a_disk(self):
        self.assertIn("is not a disk or partition", fs._wipe_refusal("/dev/null")[0])
        self.assertIn("not found", fs._wipe_refusal("/dev/sdzz9")[0])
        with self.block():
            self.assertIn("Couldn't read", fs._wipe_refusal("/dev/sdq")[0])
            self.lsblk["/dev/sdq"] = [{"type": "rom", "mounts": [], "busy": ""}]
            self.assertIn("not a disk, partition or volume", fs._wipe_refusal("/dev/sdq")[0])

    def test_busy_and_unmount(self):
        with self.block():
            self.lsblk["/dev/sdq"] = [{"type": "disk", "mounts": ["/srv/a"], "busy": "/srv/a is mounted"}]
            self.assertEqual(fs._wipe_refusal("/dev/sdq")[0], "/srv/a is mounted")
            self.assertEqual(fs._wipe_refusal("/dev/sdq", unmount=True)[0], "", "unmounting will free it")
            self.lsblk["/dev/sdq"] = [{"type": "part", "mounts": [], "busy": "in a RAID array"}]
            self.assertEqual(fs._wipe_refusal("/dev/sdq", unmount=True)[0], "in a RAID array")

    def test_erase_info_names_the_disk(self):
        """The dialogs show which disk it is and what's on it."""
        sys_block = support.scratch("sys-")
        disk = os.path.join(sys_block, "devices", "sdq")
        os.makedirs(os.path.join(disk, "sdq1"))
        os.makedirs(os.path.join(disk, "device"))
        with open(os.path.join(disk, "device", "model"), "w") as f:
            f.write("WDC WD40    \n")
        os.symlink(os.path.join(disk, "sdq1"), os.path.join(sys_block, "sdq1"))
        part = {"name": "sdq1", "path": "/dev/sdq1", "type": "part", "size": "4T", "fstype": "ext4", "label": "data",
                "mounts": [], "busy": ""}
        self.lsblk["/dev/sdq1"] = [part]
        self.lsblk["/dev/sdq"] = [{"name": "sdq", "path": "/dev/sdq", "type": "disk", "size": "4T", "model": "WDC WD40 ",
                                   "fstype": None, "mounts": [], "busy": "", "children": [part]}]
        c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        with self.block(), mock.patch.object(fs, "SYS_BLOCK", sys_block), \
                mock.patch.object(fs.svc, "path_users", return_value=[]):
            for device in ("/dev/sdq", "/dev/sdq1"):
                with self.subTest(device):
                    info = c.get(f"/filesystems/api/erase-info?device={device}").get_json()
                    self.assertEqual((info["model"], info["size"]), ("WDC WD40", "4T"))
                    self.assertEqual(info["contents"], [{"name": "sdq1", "fstype": "ext4", "label": "data"}])
        self.assertEqual(fs._disk_model({"name": "md0"}), "")

    def test_release_deepest_first_never_the_system(self):
        node = {"name": "sdq", "path": "/dev/sdq", "mounts": ["/srv/a", "/srv/a/b/c", "/srv/a/b"], "children": []}
        calls = []

        def run(*cmd, timeout=30):
            calls.append(list(cmd))
            return {"ok": True, "stdout": "", "stderr": ""}
        with mock.patch.object(fs, "_run", side_effect=run), \
                mock.patch.object(fs, "_wipe_refusal", return_value=("", node)):
            self.assertEqual(fs._release("/dev/sdq", node, True), ("", []))
        self.assertEqual(calls, [["umount", "/srv/a/b/c"], ["umount", "/srv/a/b"], ["umount", "/srv/a"]])
        with mock.patch.object(fs, "_run", side_effect=run):
            err, _ = fs._release("/dev/sdq", {"name": "sdq", "mounts": ["/boot"], "children": []}, True)
        self.assertEqual(err, "/boot is a system mount")

    def test_system_mounts(self):
        for target in ("/", "/boot", "//boot", "/var/log", "/home"):
            self.assertTrue(fs._is_system_mount(target), target)
        for target in ("/srv/data", "/var/log/x", "/boots"):
            self.assertFalse(fs._is_system_mount(target), target)

    def test_entries_found_however_named(self):
        fs._upsert_mount(entry(device="UUID=aaaa-1111", mountpoint="/srv/by-uuid"))
        fs._upsert_mount(entry(device="/dev/sdq1", mountpoint="/srv/by-path"))
        fs._upsert_mount(entry(device="UUID=other", mountpoint="/srv/mounted-now"))
        fs._upsert_mount(entry(device="UUID=else", mountpoint="/srv/someone-else"))
        node = {"name": "sdq", "path": "/dev/sdq", "mounts": ["/srv/mounted-now"],
                "children": [{"name": "sdq1", "path": "/dev/sdq1", "uuid": "aaaa-1111", "mountpoints": [None]}]}
        mine, _ = fs._device_entries(node)
        self.assertEqual(sorted(e["mountpoint"] for e in mine), ["/srv/by-path", "/srv/by-uuid", "/srv/mounted-now"])

    def test_format_route_checks(self):
        c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        post = lambda **d: c.post("/filesystems/api/format", json={"device": "/dev/sdq", "fstype": "ext4", **d})
        with mock.patch.object(fs, "run_playbook") as play:
            for over, why in ((dict(fstype="ntfs"), "Unsupported"), (dict(device="sdq"), "must start with /dev/"),
                              (dict(label="-x"), "Label"), (dict(label="a b"), "Label"), (dict(label="x" * 17), "Label"),
                              (dict(fstype="xfs", label="x" * 13), "xfs labels"), (dict(device=""), "required")):
                with self.subTest(**over):
                    self.assertIn(why, post(**over).get_json()["error"])
            play.assert_not_called()


if __name__ == "__main__":
    unittest.main()
