#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for bcachefs (modules/bcachefs.py): reading a superblock
(built byte by byte here), sysfs values and sizes, ThothNAS's own lines in
/etc/fstab (others kept, a missing last newline handled), the format
command for a new filesystem (groups, failure domains, encryption), options
written through sysfs, subvolumes kept inside their filesystem, and the
saved unlock key. fstab, sysfs and the key folder are scratch ones;
bcachefs, wipefs and mount are faked. Runs without root:

    python3 tests/test_bcachefs.py
"""

import os
import stat
import unittest
import uuid as uuidlib
from unittest import mock

import support

from modules import bcachefs as bc

UUID = "0c2a6f55-9b1e-4a7e-8f3d-2b6c1e0f9a11"


def superblock(label="photos", fields=((1, 2), (bc.SB_FIELD_CRYPT, 3)), magic=bc.SB_MAGIC):
    """A superblock: the fixed part, then variable fields of (type, u64s)."""
    raw = bytearray(bc.SB_FIXED_SIZE)
    raw[24:40] = magic
    raw[56:72] = uuidlib.UUID(UUID).bytes
    raw[72:72 + len(label)] = label.encode()
    body = b"".join(u64s.to_bytes(4, "little") + ftype.to_bytes(4, "little") + b"\0" * (u64s * 8 - 8)
                    for ftype, u64s in fields)
    raw[124:128] = (len(body) // 8).to_bytes(4, "little")
    return bytes(raw) + body


class Superblocks(unittest.TestCase):
    def test_parsed(self):
        self.assertEqual(bc.parse_superblock(superblock()), {"uuid": UUID, "label": "photos", "encrypted": True})
        self.assertFalse(bc.parse_superblock(superblock(fields=((1, 2),)))["encrypted"])
        self.assertEqual(bc.parse_superblock(superblock(label=""))["label"], "")

    def test_refused(self):
        self.assertIsNone(bc.parse_superblock(b""))
        self.assertIsNone(bc.parse_superblock(superblock(magic=b"\0" * 16)), "not bcachefs")
        self.assertIsNone(bc.parse_superblock(superblock()[:-8]), "cut short")

    def test_read_from_a_device(self):
        img = os.path.join(support.scratch("sb-"), "disk.img")
        with open(img, "wb") as f:
            f.write(b"\0" * bc.SB_OFFSET + superblock() + b"\0" * 4096)
        self.assertEqual(bc.read_superblock(img)["uuid"], UUID)
        self.assertIsNone(bc.read_superblock("/no/such/disk"))

    def test_sysfs_values(self):
        self.assertEqual(bc._choice("none lz4 [zstd] gzip"), "zstd")
        self.assertEqual(bc._choice(" 2\n"), "2")
        self.assertEqual(bc._human_size("1.5 GiB"), 1610612736)
        self.assertEqual(bc._human_size("512"), 512)
        self.assertEqual(bc._human_size("2T"), 2 * 1024 ** 4)
        self.assertEqual(bc._human_size("lots"), 0)
        self.assertEqual(bc._unescape("/srv/my\\040disk"), "/srv/my disk")

    def test_subvolume_list(self):
        """bcachefs-tools 1.39's --json --recursive: nested subvolumes in
        their parent's children, with paths relative to it."""
        out = """[{"children": [{"otime_unix": 1, "path": "nested", "subvolid": 3,
                     "children": [{"path": "deeper", "subvolid": 5}]}],
                    "otime_unix": 1, "path": "photos", "subvolid": 2},
                   {"flags": "ro", "path": ".snapshots/photos/manual-1", "snapshot_parent": "/photos", "subvolid": 4}]"""
        with mock.patch.object(bc, "_run", return_value=(0, out, "")):
            rows = bc.subvolumes({"mountpoint": "/srv/m"})
        self.assertEqual([(r["path"], r["snapshot"], r["readonly"]) for r in rows], [
            ("/srv/m/photos", False, False), ("/srv/m/photos/nested", False, False),
            ("/srv/m/photos/nested/deeper", False, False), ("/srv/m/.snapshots/photos/manual-1", True, True)])


class Grow(unittest.TestCase):
    """Only members whose disk has room for another bucket are resized."""

    def setUp(self):
        base = support.scratch("bcgrow-")
        self.sysfs, block = os.path.join(base, "fs"), os.path.join(base, "block")
        # 512 KiB buckets: vdb has grown from 1000 to 2000 buckets, vdc not
        for slot, kname, nbuckets, sectors in ((0, "vdb", 1000, 2000 * 1024), (1, "vdc", 1000, 1000 * 1024 + 7)):
            d = os.path.join(self.sysfs, f"dev-{slot}")
            os.makedirs(d)
            os.makedirs(os.path.join(block, kname))
            os.symlink(f"../../block/{kname}", os.path.join(d, "block"))
            for name, value in (("nbuckets", nbuckets), ("bucket_size", "512 KiB")):
                with open(os.path.join(d, name), "w") as f:
                    f.write(f"{value}\n")
            with open(os.path.join(block, kname, "size"), "w") as f:
                f.write(f"{sectors}\n")
        self.fs = {"sysfs": self.sysfs, "members": {0: "/dev/vdb", 1: "/dev/vdc"}}
        p = mock.patch.object(bc, "SYS_BLOCK", block)
        p.start()
        self.addCleanup(p.stop)

    def test_grows_only_enlarged_members(self):
        self.assertEqual(bc._grown(self.fs), [(0, "/dev/vdb", 1000, 2000)])
        out = []
        with mock.patch.object(bc, "_stream", return_value=0) as stream:
            self.assertEqual(bc.grow(self.fs, out.append), 0)
        self.assertEqual([c.args[0] for c in stream.call_args_list], [["bcachefs", "device", "resize", "/dev/vdb"]])

    def test_nothing_to_grow(self):
        self.fs["members"] = {1: "/dev/vdc"}
        out = []
        with mock.patch.object(bc, "_stream") as stream:
            self.assertEqual(bc.grow(self.fs, out.append), 0)
        stream.assert_not_called()
        self.assertIn("nothing to grow", "".join(out))


class Fstab(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(support.scratch("bcfstab-"), "fstab")
        for p in (mock.patch.object(bc, "FSTAB", self.path), mock.patch.object(bc, "_run", return_value=(0, "", ""))):
            p.start()
            self.addCleanup(p.stop)

    def write(self, text):
        with open(self.path, "w") as f:
            f.write(text)

    def read(self):
        with open(self.path) as f:
            return f.read()

    def test_added_once(self):
        self.write("UUID=root / ext4 defaults 0 1\n")
        bc.fstab_add(UUID, "/srv/x")
        bc.fstab_add(UUID, "/srv/x")
        lines = self.read().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[1].split()[:3], [f"UUID={UUID}", "/srv/x", "bcachefs"])
        self.assertTrue(lines[1].endswith(bc.FSTAB_MARK))
        self.assertIn("nofail", lines[1], "a missing disk mustn't stop the boot")

    def test_last_line_without_newline(self):
        self.write("UUID=root / ext4 defaults 0 1")
        bc.fstab_add(UUID, "/srv/x")
        lines = self.read().splitlines()
        self.assertEqual(lines[0], "UUID=root / ext4 defaults 0 1", "the line before is left whole")
        self.assertTrue(lines[1].startswith(f"UUID={UUID}"))

    def test_empty_or_missing_file(self):
        self.write("")
        bc.fstab_add(UUID, "/srv/x")
        self.assertTrue(self.read().startswith(f"UUID={UUID}"))

    def test_removed_only_when_ours(self):
        self.write(f"UUID=root / ext4 defaults 0 1\nUUID={UUID} /srv/mine bcachefs defaults 0 0\n")
        self.assertFalse(bc.fstab_remove(UUID), "a line someone else wrote stays")
        self.assertIn("/srv/mine", self.read())
        self.write("UUID=root / ext4 defaults 0 1\n")
        bc.fstab_add(UUID, "/srv/x")
        self.assertTrue(bc.fstab_remove(UUID))
        self.assertEqual(self.read(), "UUID=root / ext4 defaults 0 1\n")

    def test_comment_isnt_a_line(self):
        self.write(f"# UUID={UUID} /old bcachefs\n")
        self.assertIsNone(bc._fstab_line(UUID))


class Create(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        self.commands = []
        cands = [{"device": f"/dev/sd{c}", "path": f"/dev/disk/by-id/ata-{c}"} for c in "bcde"]
        for p in (mock.patch.object(bc, "candidates", return_value=cands),
                  mock.patch.object(bc, "run_command", side_effect=lambda t, cmd, **kw: self.commands.append(cmd) or 0),
                  mock.patch.object(bc, "_run", return_value=(0, "", "")),
                  mock.patch.object(bc, "_mount", return_value=0),
                  mock.patch.object(bc, "KEYS_DIR", os.path.join(support.scratch("bckeys-"), "keys"))):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((bc.bcachefs_bp, "/bcachefs")))
        self.tasks = support.InlineTasks(bc)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def create(self, **d):
        return self.c.post("/bcachefs/api/create", json={"devices": ["/dev/sdb", "/dev/sdc"], **d})

    def fmt(self):
        return next(c for c in self.commands if c[:2] == ["bcachefs", "format"])

    def test_simple(self):
        r = self.create(label="pool", replicas=2, compression="zstd", checksum="xxhash")
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.commands[:2], [["wipefs", "-a", "/dev/sdb"], ["wipefs", "-a", "/dev/sdc"]])
        cmd = self.fmt()
        for a in ("--force", "--replicas=2", "--fs_label=pool", "--compression=zstd", "--data_checksum=xxhash",
                  "--metadata_checksum=xxhash"):
            self.assertIn(a, cmd)
        self.assertEqual(cmd[-2:], ["/dev/sdb", "/dev/sdc"])

    def test_groups_and_domains(self):
        self.create(devices=None, groups=[{"name": "ssd", "devices": ["/dev/sdb"], "failure_domain": "shelf1"},
                                          {"name": "hdd", "devices": ["/dev/sdc", "/dev/sdd"]}],
                    foreground_target="ssd", background_target="hdd")
        cmd = self.fmt()
        tail = cmd[cmd.index("--background_target=hdd") + 1:]
        self.assertEqual(tail, ["--label=ssd.ssd1", "--failure_domain=shelf1", "/dev/sdb",
                                "--label=hdd.hdd1", "--failure_domain=", "/dev/sdc",
                                "--label=hdd.hdd2", "--failure_domain=", "/dev/sdd"],
                         "once one device has a failure domain, each one gets it set (empty resets)")

    def test_encrypted(self):
        self.create(encrypted=True, passphrase="long secret", autounlock=True)
        cmd = self.fmt()
        self.assertIn("--encrypted", cmd)
        pfile = next(a for a in cmd if a.startswith("--passphrase_file=")).split("=", 1)[1]
        self.assertFalse(os.path.exists(pfile), "the passphrase file is gone afterwards")
        self.assertNotIn("long secret", " ".join(" ".join(c) for c in self.commands))
        key = next(os.path.join(bc.KEYS_DIR, f) for f in os.listdir(bc.KEYS_DIR))
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(bc.KEYS_DIR).st_mode), 0o700)
        unlock = next(c for c in self.commands if c[:2] == ["bcachefs", "unlock"])
        self.assertEqual(unlock[2:4], ["-k", "session"],
                         "the key goes where a mount from the service finds it, not root's user keyring")
        # No copy-on-write means no encryption
        self.commands.clear()
        self.create(encrypted=True, nocow=True, passphrase="x")
        self.assertNotIn("--encrypted", self.fmt())

    def test_refused(self):
        cases = {
            "label": (dict(label="a/b"), "label"),
            "long label": (dict(label="x" * 33), "label"),
            "compression": (dict(compression="brotli"), "invalid option"),
            "replicas": (dict(replicas=5), "invalid option"),
            "replicas word": (dict(replicas="two"), "are numbers"),
            "timeout": (dict(missing_dev_timeout=4000), "invalid option"),
            "passphrase": (dict(encrypted=True, passphrase="short"), "8 characters"),
            "no devices": (dict(devices=[]), "at least one device"),
            "twice": (dict(devices=["/dev/sdb", "/dev/sdb"]), "only be used once"),
            "in use": (dict(devices=["/dev/sda"]), "empty, unused devices"),
            "more replicas than devices": (dict(replicas=3), "at least 3 devices"),
            "group name": (dict(devices=None, groups=[{"name": "a b", "devices": ["/dev/sdb"]}]), "group"),
            "target": (dict(foreground_target="--x"), "a group name"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what):
                r = self.create(**d)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        self.assertEqual(self.commands, [])


class OnAFilesystem(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        base = support.scratch("bcfs-")
        self.mnt, self.sysfs = os.path.join(base, "mnt"), os.path.join(base, "sysfs")
        os.makedirs(os.path.join(self.mnt, "photos"))
        os.makedirs(os.path.join(self.sysfs, "options"))
        fs = {"uuid": UUID, "mountpoint": self.mnt, "sysfs": self.sysfs}
        p = mock.patch.object(bc, "get_fs", side_effect=lambda u: fs if u == UUID else (_ for _ in ()).throw(
            LookupError("no such filesystem")))
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((bc.bcachefs_bp, "/bcachefs")))

    def test_options(self):
        r = self.c.put(f"/bcachefs/api/fs/{UUID}/options", json={"compression": "zstd:3", "data_replicas": "2",
                                                                  "promote_target": ""})
        self.assertEqual(r.status_code, 200, r.get_json())
        with open(os.path.join(self.sysfs, "options", "compression")) as f:
            self.assertEqual(f.read(), "zstd:3")
        self.assertFalse(os.path.exists(os.path.join(self.sysfs, "options", "promote_target")), "empty: unchanged")
        for bad in ("zstd 3", "x/../y", "a;b"):
            self.assertEqual(self.c.put(f"/bcachefs/api/fs/{UUID}/options", json={"compression": bad}).status_code, 400)
        self.assertEqual(self.c.put("/bcachefs/api/fs/other/options", json={}).status_code, 404)

    def test_subvolumes_stay_inside(self):
        with mock.patch.object(bc, "_run", return_value=(0, "", "")) as run:
            r = self.c.post(f"/bcachefs/api/fs/{UUID}/subvolumes", json={"name": "docs", "parent": f"{self.mnt}/photos"})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(run.call_args.args, ("bcachefs", "subvolume", "create", f"{self.mnt}/photos/docs"))
            for d in ({"name": "../x"}, {"name": ""}, {"name": "x", "parent": "/etc"},
                      {"name": "x", "parent": f"{self.mnt}/../"}, {"name": "x", "parent": f"{self.mnt}/missing"}):
                with self.subTest(d):
                    self.assertEqual(self.c.post(f"/bcachefs/api/fs/{UUID}/subvolumes", json=d).status_code, 400)
            self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
