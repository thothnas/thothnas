#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""System › Config changes (modules/confighistory.py) on a scratch folder
standing in for /etc: snapshots, who a change is put down to, secrets kept
out of the history, and the diffs the page shows. Runs without root:

    python3 tests/test_confighistory.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_DIR)

import yaml  # noqa: E402

from modules import confighistory as ch  # noqa: E402


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


@unittest.skipUnless(shutil.which("git"), "needs git")
class ConfigHistory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.etc = os.path.join(self.tmp, "etc")
        os.makedirs(self.etc)
        ch.ROOT, ch.REPO, ch.NEED_ROOT, ch.USE_SETTING = self.etc, os.path.join(self.tmp, "lib", "config-history"), False, False
        write(f"{self.etc}/samba/smb.conf", "[global]\n   workgroup = HOME\n   # comment\n")
        write(f"{self.etc}/fstab", "UUID=1 / ext4 defaults 0 1\n")
        write(f"{self.etc}/shadow", "root:$y$secret-hash:19000::::::\n", 0o640)
        write(f"{self.etc}/ssl/server.key", "-----BEGIN PRIVATE KEY-----\nabc\n", 0o644)
        write(f"{self.etc}/wg.conf", "[Interface]\nPrivateKey = qqqq\n", 0o644)
        write(f"{self.etc}/thothnas.db", "database")
        write(f"{self.etc}/fake-hwclock.data", "2026-01-01 00:00:00\n")
        os.symlink("samba/smb.conf", f"{self.etc}/link")
        self.first = ch.snapshot("x", "page")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def git(self, *args):
        return subprocess.run(["git", "--git-dir", ch.REPO, *args], capture_output=True, check=True).stdout

    def test_starting_point_and_no_empty_snapshots(self):
        self.assertTrue(self.first)
        self.assertEqual(ch.history()["changes"][0]["label"], "Starting point")
        self.assertIsNone(ch.snapshot("nothing", "page"))
        os.utime(f"{self.etc}/fstab")  # touched, not changed
        self.assertIsNone(ch.snapshot("nothing", "page"))
        self.assertEqual(len(ch.history()["changes"]), 1)

    def test_repository_is_private(self):
        self.assertEqual(os.stat(ch.REPO).st_mode & 0o777, 0o700)

    def test_secrets_are_never_copied(self):
        files = self.git("ls-tree", "-r", "--name-only", "HEAD").decode().split()
        self.assertIn("shadow", files)
        self.assertNotIn("thothnas.db", files)
        self.assertNotIn("fake-hwclock.data", files)
        objects = subprocess.run(["git", "--git-dir", ch.REPO, "cat-file", "--batch-all-objects", "--batch"],
                                 capture_output=True).stdout
        self.assertNotIn(b"secret-hash", objects)
        self.assertNotIn(b"BEGIN PRIVATE KEY", objects)
        self.assertIn(b"ThothNAS keeps no copy", self.git("show", "HEAD:shadow"))
        # A change to it still shows, as a new summary
        write(f"{self.etc}/shadow", "root:$y$other:19000::::::\n", 0o640)
        self.assertTrue(ch.snapshot("Password changed", "page", "admin"))
        change = ch.history()["changes"][0]
        self.assertEqual([f["path"] for f in change["files"]], ["shadow"])
        diff = ch.file_diff(change["id"], "shadow")
        text = "\n".join(ln[3] for h in diff["hunks"] for ln in h["lines"])
        self.assertIn("SHA-256", text)
        self.assertNotIn("other", text)

    def test_file_made_private_loses_its_contents(self):
        write(f"{self.etc}/fstab", "UUID=1 / ext4 defaults 0 1\npassword-in-here\n", 0o600)
        ch.snapshot("chmod", "page")
        self.assertIn(b"ThothNAS keeps no copy", self.git("show", "HEAD:fstab"))

    def objects(self):
        return subprocess.run(["git", "--git-dir", ch.REPO, "cat-file", "--batch-all-objects", "--batch"],
                              capture_output=True).stdout

    def test_masked_before_storing(self):
        shown = ch.file_at("HEAD", "wg.conf")["text"]
        self.assertRegex(shown, r"PrivateKey = •••••• \[[0-9a-f]{8}\]")
        self.assertNotIn(b"qqqq", self.objects())
        # A new key is a changed line, still without the key
        write(f"{self.etc}/wg.conf", "[Interface]\nPrivateKey = zzzz\n", 0o644)
        sha = ch.snapshot("WireGuard", "page")
        kinds = [ln[0] for h in ch.file_diff(sha, "wg.conf")["hunks"] for ln in h["lines"]]
        self.assertEqual(kinds, [" ", "-", "+"])
        self.assertNotIn(b"zzzz", self.objects())

    def test_masks(self):
        for text, want in [
            ("PasswordAuthentication yes", "PasswordAuthentication yes"),
            ("HostKey /etc/ssh/ssh_host_ed25519_key", "HostKey /etc/ssh/ssh_host_ed25519_key"),
            ("PublicKey = abc=", "PublicKey = abc="),
            ("  smtp_password: hunter2", "  smtp_password: ••••••"),
            ("password hunter2", "password ••••••"),
            ("SECRET_KEY=abc", "SECRET_KEY=••••••"),
            ("BACKUP_PASSWD='x y'", "BACKUP_PASSWD=••••••"),
            ("node.session.auth.password = x", "node.session.auth.password = ••••••"),
            ('    "dhchap_key": "DHHC-1:00:x",', '    "dhchap_key": ••••••'),
            ("<graphics type='vnc' port='-1' passwd='s3cret'/>", "<graphics type='vnc' port='-1' passwd='••••••'/>"),
            ("MONITOR ups@localhost 1 upsmon s3cret primary", "MONITOR ups@localhost 1 upsmon •••••• primary"),
            ("    incominguser bob s3cret", "    incominguser bob ••••••"),
            ("url = https://bob:s3cret@example.com/x", "url = https://bob:••••••@example.com/x"),
            ("server https://example.com:8443/x", "server https://example.com:8443/x"),
        ]:
            self.assertEqual(ch.mask(text), want, text)
        self.assertEqual(ch.mask("password •••••• [12345678]"), "password •••••• [12345678]")

    def test_root_only_settings_are_shown(self):
        write(f"{self.etc}/libvirt/qemu/vm1.xml",
              "<domain>\n  <memory unit='KiB'>1048576</memory>\n  <graphics type='vnc' passwd='s3cret'/>\n</domain>\n", 0o600)
        write(f"{self.etc}/netplan/10-thothnas.yaml", "network:\n  version: 2\n", 0o600)
        write(f"{self.etc}/thothnas/rclone.conf", "[r]\ntype = s3\n", 0o600)
        ch.snapshot("x", "page")
        vm = ch.file_at("HEAD", "libvirt/qemu/vm1.xml")["text"]
        self.assertIn("<memory unit='KiB'>1048576</memory>", vm)
        self.assertIn("passwd='•••••• [", vm)
        self.assertNotIn(b"s3cret", self.objects())
        self.assertIn("version: 2", ch.file_at("HEAD", "netplan/10-thothnas.yaml")["text"])
        self.assertIn("keeps no copy", ch.file_at("HEAD", "thothnas/rclone.conf")["text"])

    def test_networkmanager_profiles(self):
        """Only what's known to be harmless is kept; a VPN plugin may call its password anything."""
        d = f"{self.etc}/NetworkManager/system-connections"
        write(f"{d}/Home.nmconnection", "[connection]\nid=Home\ntype=wifi\n\n[wifi]\nssid=Home\n\n[wifi-security]\n"
              "key-mgmt=wpa-psk\npsk=LEAK one two\nwep-key0=LEAK2\n\n[ipv4]\naddress1=192.168.1.5/24\nmethod=manual\n", 0o600)
        write(f"{d}/vpn", "# LEAK3\n[connection]\ntype=vpn\n[vpn]\nIPSec-thing=LEAK4\n[vpn-secrets]\nXauth password=LEAK5\n"
              "[802-1x]\nidentity=LEAK6\n[ethernet]\nwake-on-lan-password=LEAK7\n[proxy]\npac-url=LEAK8\nLEAK9\n", 0o600)
        ch.snapshot("x", "page")
        self.assertNotIn(b"LEAK", self.objects())
        text = ch.file_at("HEAD", "NetworkManager/system-connections/Home.nmconnection")["text"]
        for line in ("ssid=Home", "key-mgmt=wpa-psk", "address1=192.168.1.5/24"):
            self.assertIn(line, text)
        self.assertRegex(text, r"psk=•••••• \[")

    def test_netplan_passwords(self):
        long = "LEAK horse battery staple and some more words LEAK make 63 LEAK"
        net = {"wifis": {"wlan0": {"dhcp4": True, "access-points": {
            "Home": {"auth": {"key-management": "psk", "password": long}}, "Quoted": {"password": 'LEAK "x\\y: #z'}}}},
            "nm-devices": {"NM-1": {"networkmanager": {"passthrough": {
                "vpn.odd": "LEAK", "vpn-secrets.Xauth password": "LEAK", "wifi-security.wep-key0": "LEAK",
                "ipv4.method": "auto"}}}}}
        text = yaml.safe_dump({"network": net}, default_flow_style=False, width=60)
        self.assertNotIn(long, text, "long enough to go on over a second line")
        path = f"{self.etc}/netplan/90-NM.yaml"
        write(path, text, 0o600)
        ch.snapshot("x", "page")
        self.assertNotIn(b"LEAK", self.objects())
        kept = ch.file_at("HEAD", "netplan/90-NM.yaml")["text"]
        for part in ("dhcp4: true", "key-management: psk", "ipv4.method: auto"):
            self.assertIn(part, kept)
        # Where they can't be told apart for sure, only a summary is kept
        for bad in ("network: {wifis: {w: {access-points: {H: {password: LEAK}}}}}\n",
                    'network: {wifis: {w: {access-points: {H: {password: "LEAK\\x41\\"b"}}}}}\n',
                    "network:\n  wifis:\n   a:\n    password: LEAK\n    # was LEAK\n", "network:\n password: LEAK\n\tbad: [\n"):
            write(path, bad, 0o600)
            ch.snapshot("x", "page")
            self.assertIn("keeps no copy", ch.file_at("HEAD", "netplan/90-NM.yaml")["text"], bad)
        self.assertNotIn(b"LEAK", self.objects())

    def test_recording_puts_outside_changes_first(self):
        write(f"{self.etc}/fstab", "changed by hand\n")
        with ch.recording("Samba", "page", "admin", "POST /samba/api/settings"):
            write(f"{self.etc}/samba/smb.conf", "[global]\n   workgroup = OFFICE\n   # comment\n")
            with ch.recording("nested", "task"):
                write(f"{self.etc}/exports", "/srv *(rw)\n")
        changes = ch.history()["changes"]
        self.assertEqual([c["label"] for c in changes], ["Samba", ch.OUTSIDE, "Starting point"])
        samba = changes[0]
        self.assertEqual((samba["source"], samba["user"], samba["detail"]), ("page", "admin", "POST /samba/api/settings"))
        self.assertEqual(sorted(f["path"] for f in samba["files"]), ["exports", "samba/smb.conf"])
        self.assertEqual({f["path"]: f["status"] for f in samba["files"]}, {"exports": "A", "samba/smb.conf": "M"})
        self.assertEqual([c["label"] for c in ch.history(source="outside")["changes"]], [ch.OUTSIDE])
        self.assertEqual([c["label"] for c in ch.history(source="thothnas")["changes"]], ["Samba", "Starting point"])
        self.assertEqual([c["label"] for c in ch.history(path="smb")["changes"]], ["Samba", "Starting point"])
        self.assertEqual([c["label"] for c in ch.history(path=self.etc + "/fstab")["changes"]],
                         [ch.OUTSIDE, "Starting point"])

    def test_diff_lines(self):
        write(f"{self.etc}/samba/smb.conf", "[global]\n   workgroup = OFFICE\n   # comment\n")
        sha = ch.snapshot("Samba", "page")
        diff = ch.file_diff(sha, "samba/smb.conf")
        self.assertEqual(len(diff["hunks"]), 1)
        self.assertEqual(diff["hunks"][0]["lines"], [
            [" ", 1, 1, "[global]"],
            ["-", 2, None, "   workgroup = HOME"],
            ["+", None, 2, "   workgroup = OFFICE"],
            [" ", 3, 3, "   # comment"],
        ])
        self.assertEqual(ch.file_at(sha, "samba/smb.conf")["text"].splitlines()[1], "   workgroup = OFFICE")
        self.assertEqual(ch.file_at(self.first, "samba/smb.conf")["text"].splitlines()[1], "   workgroup = HOME")

    def test_removed_file_and_symlink(self):
        os.unlink(f"{self.etc}/fstab")
        os.unlink(f"{self.etc}/link")
        os.symlink("fstab", f"{self.etc}/link")
        sha = ch.snapshot("rm", "page")
        files = {f["path"]: f["status"] for f in ch.history()["changes"][0]["files"]}
        self.assertEqual(files, {"fstab": "D", "link": "M"})
        self.assertIn("deleted file mode 100644", ch.file_diff(sha, "fstab")["notes"])

    def test_file_history_follows_small_renames(self):
        body = "".join(f"echo line {i}\n" for i in range(20))
        write(f"{self.etc}/scripts/old.sh", body, 0o755)
        ch.snapshot("add", "page")
        os.unlink(f"{self.etc}/scripts/old.sh")
        write(f"{self.etc}/scripts/new.sh", body + "echo more\n", 0o755)
        sha = ch.snapshot("rename", "page")
        changes = ch.history(path=self.etc + "/scripts/new.sh")["changes"]
        self.assertEqual([c["label"] for c in changes], ["rename", "add"])
        self.assertEqual(changes[0]["files"], [{"path": "scripts/new.sh", "status": "R", "add": 1, "del": 0,
                                                "old": "scripts/old.sh"}])
        self.assertEqual(changes[1]["files"][0]["path"], "scripts/old.sh")
        added = [ln for h in ch.file_diff(sha, "scripts/new.sh", old="scripts/old.sh")["hunks"]
                 for ln in h["lines"] if ln[0] != " "]
        self.assertEqual(added, [["+", None, 21, "echo more"]])
        # The list of all changes shows it as a removed file and an added one
        self.assertEqual({f["path"]: f["status"] for f in ch.history()["changes"][0]["files"]},
                         {"scripts/old.sh": "D", "scripts/new.sh": "A"})
        # Renamed and mostly rewritten: a new file, with a history of its own
        os.unlink(f"{self.etc}/scripts/new.sh")
        write(f"{self.etc}/scripts/other.sh", "echo something else\n", 0o755)
        ch.snapshot("rewrite", "page")
        self.assertEqual([c["label"] for c in ch.history(path=self.etc + "/scripts/other.sh")["changes"]],
                         ["rewrite"])

    def test_paths_are_checked(self):
        for bad in ("", "../x", "/abs", "a\nb"):
            with self.assertRaises(ValueError):
                ch._rel(bad)
        self.assertEqual(ch._rel(self.etc + "/samba/smb.conf"), "samba/smb.conf")

    def test_while_other_work_runs(self):
        inside, done = threading.Event(), threading.Event()

        def task():
            with ch.recording("Install Samba", "task"):
                write(f"{self.etc}/samba/extra.conf", "x\n")
                inside.set()
                done.wait(5)

        t = threading.Thread(target=task)
        t.start()
        inside.wait(5)
        with ch.recording("Firewall", "page"):
            pass
        done.set()
        t.join()
        labels = [c["label"] for c in ch.history()["changes"]]
        self.assertEqual(labels[0], "While running: Install Samba")

    def test_turned_off_records_nothing(self):
        real, ch.enabled = ch.enabled, lambda: False
        try:
            write(f"{self.etc}/fstab", "while off\n")
            with ch.recording("Samba", "page"):
                write(f"{self.etc}/exports", "x\n")
            self.assertIsNone(ch.snapshot("x", "page"))
        finally:
            ch.enabled = real
        self.assertEqual(len(ch.history()["changes"]), 1)

    def test_clear(self):
        write(f"{self.etc}/fstab", "new\n")
        ch.snapshot("x", "page")
        ch.clear()
        self.assertEqual([c["label"] for c in ch.history()["changes"]], ["Starting point"])


if __name__ == "__main__":
    unittest.main()
