#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for encrypted disks (modules/luks.py): reading and writing
/etc/crypttab (other lines kept), reading luksDump for LUKS1 and LUKS2,
passphrases kept out of command lines, key files removed after use, the
last key never removed, and the routes, against a fake cryptsetup that
knows two containers. crypttab, the key folders and the devices are all
scratch or fake. Runs without root:

    python3 tests/test_luks.py
"""

import io
import os
import stat
import unittest
from unittest import mock

import support

from modules import luks

U2 = "0c2a6f55-9b1e-4a7e-8f3d-2b6c1e0f9a11"
U1 = "5d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6"

LUKS2_DUMP = f"""LUKS header information
Version:       \t2
Epoch:         \t3
UUID:          \t{U2}
Label:         \tphotos
Subsystem:     \t(no subsystem)

Data segments:
  0: crypt
\toffset: 16777216 [bytes]
\tlength: (whole device)

Keyslots:
  0: luks2
\tKey:        512 bits
  1: luks2
\tKey:        512 bits
Tokens:
Digests:
"""

LUKS1_DUMP = f"""LUKS header information for /dev/sdc

Version:       \t1
Cipher name:   \taes
Payload offset:\t4096
UUID:          \t{U1}

Key Slot 0: ENABLED
\tIterations:         \t1000
Key Slot 1: DISABLED
"""


class FakeDisks:
    """cryptsetup, blkid and lsblk for two containers: /dev/sdb (LUKS2, two
    keys) and /dev/sdc (LUKS1, one key). The good key is "right pass"."""

    def __init__(self):
        self.dumps = {"/dev/sdb": LUKS2_DUMP, "/dev/sdc": LUKS1_DUMP}
        self.types = {"/dev/sdb": "disk", "/dev/sdc": "part", "/dev/sdd": "disk"}
        self.open = {}
        self.calls = []
        self.stdins = []

    def key_ok(self, cmd, stdin):
        if any(a == "--key-file=-" for a in cmd):
            return stdin == "right pass"
        if "--key-file" in cmd:
            with open(cmd[cmd.index("--key-file") + 1], "rb") as f:
                return f.read() in (b"right pass", b"KEYFILE")
        return False

    def __call__(self, *cmd, stdin=None, timeout=120):
        cmd = list(cmd)
        self.calls.append(cmd)
        self.stdins.append(stdin)
        if cmd[0] == "blkid":
            return 0, "\n".join(self.dumps) + "\n", ""
        if cmd[:2] == ["cryptsetup", "luksDump"]:
            d = self.dumps.get(cmd[2])
            return (0, d, "") if d else (1, "", "not a LUKS device")
        if cmd[0] == "lsblk" and "SIZE" in cmd:
            return 0, "1000204886016\n", ""
        if cmd[0] == "lsblk" and "TYPE" in cmd:
            t = self.types.get(cmd[-1])
            return (0, t + "\n", "") if t else (32, "", "not a block device")
        if cmd[:3] == ["cryptsetup", "open", "--test-passphrase"]:
            return (0, "", "") if self.key_ok(cmd, stdin) else (2, "", "No key available with this passphrase.")
        if cmd[:2] == ["cryptsetup", "open"]:
            if not self.key_ok(cmd, stdin):
                return 2, "", "No key available with this passphrase."
            self.open[cmd[-3] if "--key-file=-" in cmd else cmd[-3]] = True
            return 0, "", ""
        if cmd[0] == "cryptsetup" or cmd[0] in ("udevadm", "clevis", "pvs"):
            return 0, "", ""
        raise AssertionError(f"unexpected command: {cmd}")

    def argv_text(self):
        return " ".join(" ".join(c) for c in self.calls)


class Base(unittest.TestCase):
    def setUp(self):
        base = support.scratch("luks-")
        self.crypttab = os.path.join(base, "crypttab")
        self.keys = os.path.join(base, "luks-keys")
        self.tmp = os.path.join(base, "run-keys")
        self.disks = FakeDisks()
        self.holders = {}
        for p in (mock.patch.object(luks, "CRYPTTAB", self.crypttab), mock.patch.object(luks, "KEY_DIR", self.keys),
                  mock.patch.object(luks, "KEY_TMP", self.tmp), mock.patch.object(luks, "_run", self.disks),
                  mock.patch.object(luks, "_holder", side_effect=lambda d: self.holders.get(d)),
                  mock.patch.object(luks, "is_installed", return_value=False)):
            p.start()
            self.addCleanup(p.stop)

    def write(self, text):
        with open(self.crypttab, "w") as f:
            f.write(text)

    def read(self):
        with open(self.crypttab) as f:
            return f.read()


class Crypttab(Base):
    TEXT = "# <target name>\t<source device>\t<key file>\t<options>\n\n" \
           "root_crypt UUID=1111 none luks,discard\n" \
           "  swap   /dev/sda3   /dev/urandom   swap,cipher=aes-xts-plain64  \n" \
           "bare UUID=2222\n"

    def test_read(self):
        self.write(self.TEXT)
        lines = luks._crypttab()
        self.assertEqual(lines[:2], ["# <target name>\t<source device>\t<key file>\t<options>", ""])
        self.assertEqual(lines[2], {"name": "root_crypt", "device": "UUID=1111", "keyfile": "none",
                                    "options": "luks,discard"})
        self.assertEqual(lines[3]["options"], "swap,cipher=aes-xts-plain64")
        self.assertEqual(lines[4], {"name": "bare", "device": "UUID=2222", "keyfile": "none", "options": "luks"})

    def test_missing_file(self):
        self.assertEqual(luks._crypttab(), [])
        self.assertIsNone(luks._crypttab_entry(U2))

    def test_written_back(self):
        self.write(self.TEXT)
        luks._write_crypttab(luks._crypttab())
        text = self.read()
        self.assertTrue(text.startswith("# <target name>\t<source device>\t<key file>\t<options>\n\n"))
        self.assertIn("root_crypt\tUUID=1111\tnone\tluks,discard\n", text)
        self.assertEqual(stat.S_IMODE(os.stat(self.crypttab).st_mode), 0o644)
        self.assertFalse(os.path.exists(self.crypttab + ".tmp"))

    def test_entry(self):
        self.write(f"luks-{U2} UUID={U2} /etc/luks-keys/{U2} luks,nofail\n")
        self.assertEqual(luks._crypttab_entry(U2)["name"], f"luks-{U2}")
        self.assertIsNone(luks._crypttab_entry(U1))


class Dumps(Base):
    def test_slots(self):
        self.assertEqual(luks._used_slots(LUKS2_DUMP), [0, 1])
        self.assertEqual(luks._used_slots(LUKS1_DUMP), [0])
        self.assertEqual(luks._used_slots(""), [])

    def test_container(self):
        c = luks._container("/dev/sdb")
        self.assertEqual((c["uuid"], c["version"], c["label"], c["slots"]), (U2, "2", "photos", [0, 1]))
        self.assertEqual((c["unlocked"], c["autounlock"], c["size"]), (False, False, 1000204886016))
        c = luks._container("/dev/sdc")
        self.assertEqual((c["version"], c["label"], c["slots"]), ("1", "", [0]))
        self.assertIsNone(luks._container("/dev/sdz"))

    def test_auto_unlock_method(self):
        self.write(f"a UUID={U2} {self.keys}/{U2} luks\nb UUID={U1} none luks,_netdev\n")
        self.assertEqual(luks._container("/dev/sdb")["autounlock_method"], "keyfile")
        self.assertEqual(luks._container("/dev/sdc")["autounlock_method"], "clevis")

    def test_unlocked(self):
        self.holders["/dev/sdb"] = "/dev/mapper/sdb-crypt"
        c = luks._container("/dev/sdb")
        self.assertEqual((c["unlocked"], c["decrypted"]), (True, "/dev/mapper/sdb-crypt"))

    def test_mapper_names(self):
        self.assertEqual(luks._mapper_name("/dev/sdb"), "sdb-crypt")
        self.assertEqual(luks._mapper_name("/dev/mapper/vg-lv"), "vg-lv-crypt")
        self.assertEqual(luks._mapper_name("/dev/disk/by-id/ata-X"), "ata-X-crypt")

    def test_in_use(self):
        self.assertEqual(luks._luks_in_use(), "")
        self.write(f"a UUID={U2} none luks\n")
        self.assertIn("/etc/crypttab", luks._luks_in_use())
        self.holders["/dev/sdc"] = "/dev/mapper/sdc-crypt"
        self.assertIn("lock them first", luks._luks_in_use())


class Routes(Base):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.c = support.client(support.make_app((luks.luks_bp, "/luks")))
        self.tasks = support.InlineTasks(luks)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)
        self.commands = []

        def run_command(task, cmd, **kw):
            self.commands.append(cmd)
            return 0
        p = mock.patch.object(luks, "run_command", side_effect=run_command)
        p.start()
        self.addCleanup(p.stop)

    def post(self, url, **form):
        return self.c.post(f"/luks/api/{url}", data=form, content_type="multipart/form-data")

    def assert_secret_kept_out(self, secret="right pass"):
        self.assertNotIn(secret, self.disks.argv_text(), "a passphrase must never be in a command line")
        for c in self.commands:
            self.assertNotIn(secret, " ".join(c))

    def assert_no_key_files_left(self):
        self.assertEqual(os.listdir(self.tmp) if os.path.isdir(self.tmp) else [], [])

    def test_unlock_with_passphrase(self):
        with mock.patch.object(luks, "_mount_inside"):
            r = self.post("unlock", device="/dev/sdb", passphrase="right pass", discards="on")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.tasks.last.rc, 0, self.tasks.last.text())
        cmd = next(c for c in self.disks.calls if c[:2] == ["cryptsetup", "open"] and "--test-passphrase" not in c)
        self.assertEqual(cmd, ["cryptsetup", "open", "--type", "luks", "--allow-discards", "/dev/sdb", "sdb-crypt",
                               "--key-file=-"])
        self.assertIn("Unlocked as /dev/mapper/sdb-crypt", self.tasks.last.text())
        self.assert_secret_kept_out()

    def test_unlock_wrong_key(self):
        with mock.patch.object(luks, "_mount_inside") as mount:
            self.post("unlock", device="/dev/sdb", passphrase="wrong")
        self.assertEqual(self.tasks.last.rc, 2)
        self.assertIn("Wrong passphrase", self.tasks.last.text())
        mount.assert_not_called()

    def test_unlock_with_key_file(self):
        with mock.patch.object(luks, "_mount_inside"):
            r = self.post("unlock", device="/dev/sdb", keyfile=(io.BytesIO(b"KEYFILE"), "disk.key"))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.tasks.last.rc, 0, self.tasks.last.text())
        self.assert_no_key_files_left()

    def test_key_needed(self):
        for form, why in (({}, "enter a passphrase"), ({"passphrase": ""}, "enter a passphrase"),
                          ({"keyfile": (io.BytesIO(b""), "empty.key")}, "the key file is empty")):
            with self.subTest(why):
                r = self.post("unlock", device="/dev/sdb", **form)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        self.assert_no_key_files_left()
        self.assertEqual(self.post("unlock", device="/dev/sdz", passphrase="x").status_code, 404)

    def test_create(self):
        allowed = mock.Mock(get_json=lambda: [{"device": "/dev/sdd"}, {"device": "/dev/sdc"}])
        with mock.patch.object(luks, "candidates", return_value=allowed):
            cases = {"/dev/sda": "in use or not available", "": "in use or not available"}
            for device, why in cases.items():
                self.assertIn(why, self.post("create", device=device, passphrase="p").get_json()["error"])
            self.assertIn("cipher", self.post("create", device="/dev/sdd", passphrase="p", cipher="rot13").get_json()
                          ["error"])
            for label in ("a b", "x" * 48, "a/b", "a;b"):
                with self.subTest(label):
                    self.assertIn("label", self.post("create", device="/dev/sdd", passphrase="p",
                                                     label=label).get_json()["error"])
            self.post("create", device="/dev/sdd", passphrase="right pass", label="photos")
            self.assertEqual(self.commands[0], ["sgdisk", "--zap-all", "/dev/sdd"], "a whole disk: its table goes")
            fmt = self.disks.calls[-1]
            self.assertEqual(fmt, ["cryptsetup", "luksFormat", "--type", "luks2", "-q", "--cipher", "aes-xts-plain64",
                                   "--label", "photos", "/dev/sdd", "--key-file=-"])
            self.commands.clear()
            self.post("create", device="/dev/sdc", passphrase="right pass")
            self.assertEqual(self.commands[0], ["wipefs", "-a", "/dev/sdc"], "a partition: only its signatures")
        self.assert_secret_kept_out()

    def test_keys(self):
        r = self.post("keys/test", device="/dev/sdb", passphrase="right pass")
        self.assertTrue(r.get_json()["ok"])
        self.assertFalse(self.post("keys/test", device="/dev/sdb", passphrase="nope").get_json()["ok"])
        r = self.post("keys/add", device="/dev/sdb", old_passphrase="nope", new_passphrase="new pass")
        self.assertIn("does not unlock", r.get_json()["error"])
        r = self.post("keys/add", device="/dev/sdb", old_passphrase="right pass", new_passphrase="new pass")
        self.assertEqual(r.status_code, 200, r.get_json())
        add = next(c for c in self.disks.calls if c[:2] == ["cryptsetup", "luksAddKey"])
        # The new passphrase goes in a temporary file, gone afterwards
        self.assertTrue(add[4].startswith(self.tmp + "/"))
        self.assertFalse(os.path.exists(add[4]))
        self.assert_secret_kept_out("new pass")
        self.assert_secret_kept_out()
        self.assertEqual(self.post("keys/dance", device="/dev/sdb").status_code, 400)

    def test_last_key_kept(self):
        r = self.post("keys/remove", device="/dev/sdc", passphrase="right pass")
        self.assertEqual(r.status_code, 409)
        self.assertIn("last key", r.get_json()["error"])
        self.assertEqual(self.post("keys/kill", device="/dev/sdc", slot="0").status_code, 409)
        self.assertIn("not in use", self.post("keys/kill", device="/dev/sdb", slot="5").get_json()["error"])
        self.assertIn("choose a key slot", self.post("keys/kill", device="/dev/sdb", slot="x").get_json()["error"])
        self.assertEqual(self.post("keys/kill", device="/dev/sdb", slot="1").status_code, 200)
        self.assertIn(["cryptsetup", "-q", "luksKillSlot", "/dev/sdb", "1"], self.disks.calls)
        self.assertFalse(any(c[:2] == ["cryptsetup", "luksRemoveKey"] for c in self.disks.calls))

    def test_delete(self):
        self.holders["/dev/sdb"] = "/dev/mapper/sdb-crypt"
        self.assertEqual(self.c.post("/luks/api/delete", json={"device": "/dev/sdb"}).status_code, 409)
        self.holders.clear()
        self.write(f"a UUID={U2} none luks\n")
        self.assertIn("auto-unlock", self.c.post("/luks/api/delete", json={"device": "/dev/sdb"}).get_json()["error"])
        self.write("")
        self.c.post("/luks/api/delete", json={"device": "/dev/sdb"})
        self.assertEqual(self.commands[0], ["cryptsetup", "erase", "-q", "/dev/sdb"], "the keys go first")
        self.assertIn("count=32768", self.commands[-1], "LUKS2: 16 MiB of header, in 512-byte sectors")
        self.commands.clear()
        self.c.post("/luks/api/delete", json={"device": "/dev/sdc"})
        self.assertIn("count=4096", self.commands[-1], "LUKS1: the payload offset")
        self.assertEqual(self.c.post("/luks/api/delete", json={"device": "/etc/passwd"}).status_code, 404)

    def test_lock_unmounts_deepest_first(self):
        self.holders["/dev/sdb"] = "/dev/mapper/sdb-crypt"
        lsblk = "/dev/mapper/sdb-crypt /srv/crypt\n/dev/mapper/sdb-crypt /srv/crypt/inner/deep\n" \
                "/dev/mapper/sdb-crypt /srv/crypt/inner\n"
        real = self.disks.__call__

        def run(*cmd, **kw):
            if cmd[0] == "lsblk" and "NAME,MOUNTPOINT" in cmd:
                return 0, lsblk, ""
            return real(*cmd, **kw)
        with mock.patch.object(luks, "_run", side_effect=run):
            self.c.post("/luks/api/lock", json={"device": "/dev/sdb"})
        self.assertEqual(self.commands, [["umount", "/srv/crypt/inner/deep"], ["umount", "/srv/crypt/inner"],
                                         ["umount", "/srv/crypt"], ["cryptsetup", "close", "sdb-crypt"]])
        self.holders.clear()
        self.assertEqual(self.c.post("/luks/api/lock", json={"device": "/dev/sdb"}).get_json(), {"ok": True})

    def test_auto_unlock_with_a_key_file(self):
        self.write("# keep me\nroot_crypt UUID=1111 none luks\n")
        r = self.post("autounlock", device="/dev/sdb", method="keyfile", passphrase="right pass", discards="1")
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.tasks.last.rc, 0, self.tasks.last.text())
        keyfile = os.path.join(self.keys, U2)
        self.assertEqual(os.path.getsize(keyfile), 512)
        self.assertEqual(stat.S_IMODE(os.stat(keyfile).st_mode), 0o400)
        self.assertEqual(stat.S_IMODE(os.stat(self.keys).st_mode), 0o700)
        self.assertEqual(self.read(), f"# keep me\nroot_crypt\tUUID=1111\tnone\tluks\n"
                                      f"luks-{U2}\tUUID={U2}\t{keyfile}\tluks,nofail,discard\n")
        self.assert_secret_kept_out()
        self.assertIn("already on", self.post("autounlock", device="/dev/sdb", passphrase="right pass")
                      .get_json()["error"])
        # Turned off: the key leaves the container, the file and the line go, the rest stays
        os.chmod(keyfile, 0o600)  # the fake cryptsetup only knows this key
        with open(keyfile, "wb") as f:
            f.write(b"KEYFILE")
        r = self.c.post("/luks/api/autounlock/disable", json={"uuid": U2})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertIn(["cryptsetup", "luksRemoveKey", "-q", "/dev/sdb", "--key-file", keyfile], self.disks.calls)
        self.assertFalse(os.path.exists(keyfile))
        self.assertEqual(self.read(), "# keep me\nroot_crypt\tUUID=1111\tnone\tluks\n")

    def test_auto_unlock_refused(self):
        cases = {
            "method": (dict(method="usb"), "unknown method"),
            "tang URL": (dict(method="tang", tang_url="tang.example"), "Tang server URL"),
            "tang URL with a space": (dict(method="tang", tang_url="http://a b"), "Tang server URL"),
            "wrong key": (dict(method="keyfile", passphrase="nope"), "does not unlock"),
        }
        for what, (form, why) in cases.items():
            with self.subTest(what):
                r = self.post("autounlock", device="/dev/sdb", **{"passphrase": "right pass", **form})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        with mock.patch.object(luks.os.path, "exists", return_value=False):
            r = self.post("autounlock", device="/dev/sdb", method="tpm2", passphrase="right pass")
        self.assertIn("no TPM2", r.get_json()["error"])
        self.assertFalse(os.path.exists(self.crypttab))

    def test_disable_refused(self):
        for uuid in ("", "not-a-uuid", "../../etc/passwd"):
            self.assertEqual(self.c.post("/luks/api/autounlock/disable", json={"uuid": uuid}).status_code, 400)
        self.assertIn("not on", self.c.post("/luks/api/autounlock/disable", json={"uuid": U2}).get_json()["error"])
        # The auto-unlock key is the container's only one
        os.makedirs(self.keys)
        with open(os.path.join(self.keys, U1), "wb") as f:
            f.write(b"KEYFILE")
        self.write(f"luks-{U1} UUID={U1} {self.keys}/{U1} luks\n")
        r = self.c.post("/luks/api/autounlock/disable", json={"uuid": U1})
        self.assertEqual(r.status_code, 409)
        self.assertTrue(os.path.exists(os.path.join(self.keys, U1)), "kept: it's the only way in")

    def test_stale_entry_dropped(self):
        gone = "99999999-9999-4999-8999-999999999999"
        self.write(f"luks-{gone} UUID={gone} none luks\nother UUID=1 none luks\n")
        self.assertEqual(self.c.post("/luks/api/autounlock/disable", json={"uuid": gone}).status_code, 200)
        self.assertEqual(self.read(), "other\tUUID=1\tnone\tluks\n")


if __name__ == "__main__":
    unittest.main()
