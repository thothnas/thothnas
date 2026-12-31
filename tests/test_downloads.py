#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for two rules that span sections: a download is checked against
its published checksum before it's used (bin/tn-verify-download, the scripts
that call it, LXC images, the MicroVM catalog), and secrets stay out of command
lines, which everyone can see in ps (the SnapRAID script's notification
addresses, password hashes in a configuration restore). curl is a fake that
notes its arguments. Runs without root:

    python3 tests/test_downloads.py
"""

import glob
import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
import unittest
from unittest import mock

import support

from modules import configbackup, kvm, microvm

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def fake(folder, name, script):
    path = os.path.join(folder, name)
    with open(path, "w") as f:
        f.write("#!/bin/bash\n" + script)
    os.chmod(path, 0o755)
    return path


@unittest.skipUnless(shutil.which("bash") and shutil.which("b2sum"), "needs bash and b2sum")
class Verify(unittest.TestCase):
    def setUp(self):
        self.dir = support.scratch("verify-")
        self.file = os.path.join(self.dir, "disk.iso.part")
        with open(self.file, "wb") as f:
            f.write(b"image")
        self.sha = hashlib.sha256(b"image").hexdigest()

    def run_it(self, *args, listing=None):
        fake(self.dir, "curl", "exit 22\n" if listing is None else f"cat <<'EOF'\n{listing}\nEOF\n")
        r = subprocess.run([f"{BIN}/tn-verify-download", self.file, *args], capture_output=True, text=True,
                           timeout=20, env={"PATH": f"{self.dir}:/usr/bin:/bin"})
        return r, os.path.exists(self.file)

    def test_matches(self):
        b2 = hashlib.blake2b(b"image").hexdigest()
        url = "https://example.org/sums"
        for args, listing in ((("sha256", self.sha), None), (("sha256", self.sha.upper()), None), (("b2", b2), None),
                              (("sha256", url, "disk.iso"), f"{'0' * 64}  other.iso\n{self.sha}  disk.iso"),
                              (("sha256", url, "disk.iso"), f"{self.sha} *disk.iso"),
                              (("b2", url, "disk.iso"), f"{b2}  ./disk.iso")):
            with self.subTest(args=args, listing=listing):
                r, kept = self.run_it(*args, listing=listing)
                self.assertEqual((r.returncode, kept), (0, True), r.stderr)

    def test_refused_and_deleted(self):
        url = "https://example.org/sums"
        for args, listing, why in ((("sha256", "0" * 64), None, "doesn't match"),
                                   (("sha256", url, "disk.iso"), None, "couldn't fetch"),
                                   (("sha256", url, "disk.iso"), f"{self.sha}  other.iso", "no checksum"),
                                   (("sha256", url, "disk.iso"), "abc  disk.iso", "isn't one"),
                                   (("b2", self.sha), None, "isn't one"),
                                   (("md5", self.sha), None, "unknown checksum type")):
            with self.subTest(why):
                with open(self.file, "wb") as f:
                    f.write(b"image")
                r, kept = self.run_it(*args, listing=listing)
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(kept)
                self.assertIn(why, r.stderr)

    def test_scripts_check_or_say_why_not(self):
        for path in glob.glob(f"{BIN}/tn-*"):
            with open(path, errors="replace") as f:
                text = f.read()
            # A line that saves a file, other than from Firecracker's local socket
            saves = [ln for ln in text.splitlines() if "--unix-socket" not in ln
                     and re.search(r"--output-document=|\bcurl .*(-o|--output) [\"$]", ln)]
            if saves:
                with self.subTest(os.path.basename(path)):
                    self.assertTrue(re.search(r"tn-verify-download|sha256sum|HTTPS is all that vouches", text),
                                    f"no check for {saves[0].strip()}")


class LxcImage(unittest.TestCase):
    IMAGE = ["debian", "trixie", "amd64", "default"]

    def setUp(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:xz") as t:
            t.addfile(tarfile.TarInfo("etc-hostname"))
        self.archive = buf.getvalue()
        self.sha = hashlib.sha256(self.archive).hexdigest()

    def get(self, sha=None, path="/images/debian/trixie/amd64/default/20261220_05:24/", image=None):
        files = {"/meta/1.0/index-system": f"debian;trixie;amd64;default;20261220_05:24;{path}\n".encode(),
                 f"{path}SHA256SUMS": f"{sha or self.sha}  rootfs.tar.xz\n{'0' * 64}  disk.qcow2\n".encode(),
                 f"{path}rootfs.tar.xz": self.archive}
        with mock.patch.object(kvm, "_lxc_open", lambda url, timeout=0: io.BytesIO(files[url[len(kvm._LXC_IMAGES):]])):
            return kvm._lxc_download(image or self.IMAGE, support.scratch("lxc-"))

    def test_checked(self):
        with self.get() as f:
            self.assertEqual(f.read(), self.archive)

    def test_refused(self):
        for why, args in (("doesn't match", {"sha": "1" * 64}), ("any more", {"image": ["x", "y", "amd64", "default"]}),
                          ("any more", {"path": "/images/../../x/"}), ("any more", {"path": "@evil.example/"})):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, why):
                self.get(**args)

    def test_nothing_unpacked_when_it_differs(self):
        root = os.path.join(support.scratch("lxc-"), "rootfs")
        run = support.FakeRun()
        with mock.patch.object(kvm, "_lxc_download", side_effect=ValueError("doesn't match")), \
                mock.patch.object(kvm, "_run", return_value=("<domain/>", "", 0)), \
                mock.patch.object(kvm.subprocess, "run", run):
            support.installed(self)
            r = support.client(support.make_app((kvm.kvm_bp, "/kvm"))).post("/kvm/api/lxc", json={
                "name": "c1", "rootfs": root, "network": "default", "image": ";".join(self.IMAGE)})
        self.assertEqual(r.status_code, 500, r.get_json())
        self.assertIn("doesn't match", r.get_json()["error"])
        self.assertFalse([c for c in run.calls if c[0] == "tar"])


class MicrovmCatalog(unittest.TestCase):
    def test_every_entry_has_checksums(self):
        for entry in microvm.CATALOG:
            for key in ("kernel_sha256", "rootfs_sha256"):
                self.assertRegex(entry[key], r"^[0-9a-f]{64}$")


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class SnapraidSecrets(unittest.TestCase):
    SECRET = 'tok"en\\1'

    def test_not_in_arguments(self):
        d = support.scratch("aio-")
        note = 'printf "%s\\n" "$@" >> "$OUT/args"\nwhile [ $# -gt 0 ]; do case "$1" in -K|-c) cat "$2" >> "$OUT/config";; esac; shift; done\n'
        fake(d, "curl", note)
        fake(d, "apprise", note)
        with open(f"{BIN}/tn-snapraid-aio") as f:
            text = f.read()
        # Only its functions: the main script would run a sync
        functions = "\n".join(re.search(rf"^{name}\(\) ?{{\n.*?^ *}}$", text, re.S | re.M)[0] for name in
                              ("curl_secret", "apprise_secret", "notify_success", "notify_warning", "notify_snapraid_info"))
        script = functions + """
mklog() { :; }
HEALTHCHECKS=1 TELEGRAM=1 DISCORD=1 APPRISE=1 APPRISE_ATTACH=1 APPRISE_EMAIL=0 EMAIL_ADDRESS= HOOK_NOTIFICATION=
HEALTHCHECKS_URL=https://hc/ HEALTHCHECKS_ID=$SECRET TELEGRAM_TOKEN=$SECRET TELEGRAM_CHAT_ID=5 TMP_OUTPUT=/tmp/x
DISCORD_WEBHOOK_URL=https://discord/$SECRET APPRISE_URL=("json://u:$SECRET@h") APPRISE_BIN=$OUT/apprise
NOTIFY_OUTPUT="all fine" INFO_MESSAGE=$(printf "%02500d" 7) INFO_MESSAGE_DISCORD=info SUBJECT=s
notify_success; notify_warning; notify_snapraid_info
"""
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20,
                           env={"PATH": f"{d}:/usr/bin:/bin", "OUT": d, "SECRET": self.SECRET, "TMPDIR": d})
        with open(f"{d}/args") as f:
            args = f.read()
        with open(f"{d}/config") as f:
            config = f.read()
        self.assertNotIn("tok", args + r.stdout + r.stderr)
        self.assertIn("all fine", args)
        # The long report went as an attachment of its own, gone afterwards
        attached = [a for a in args.splitlines() if a.startswith(f"{d}/tmp.") and a.endswith(".txt")]
        self.assertEqual(len(attached), 1, args[:500])
        self.assertFalse(os.path.exists(attached[0]))
        quoted = self.SECRET.replace("\\", "\\\\").replace('"', '\\"')
        for line in (f'url = "https://hc/{quoted}/0"', f'url = "https://hc/{quoted}/fail"',
                     f'url = "https://api.telegram.org/bot{quoted}/sendMessage"', f'url = "https://discord/{quoted}"',
                     f"json://u:{self.SECRET}@h", f"json://u:{self.SECRET}@h?format=markdown"):
            self.assertIn(line + "\n", config)

    def test_no_other_way_out(self):
        with open(f"{BIN}/tn-snapraid-aio") as f:
            for line in f:
                if re.search(r"^\s*(curl |\"\$APPRISE_BIN\" )", line) and "-K <(" not in line and "-c <(" not in line:
                    self.assertNotRegex(line, r"TOKEN|WEBHOOK|HEALTHCHECKS|APPRISE_\w*URL")


class RestoredPasswords(unittest.TestCase):
    def restore(self, pw_hash, rc=0):
        calls, out = [], []

        def run(*cmd, timeout=120, input=None):
            calls.append((cmd, input))
            return (rc if cmd[0] == "chpasswd" else 0), "", "refused" if rc else ""
        user = {"name": "tn-nobody-here", "uid": 59871, "gid": 100, "home": "/home/x", "shell": "/bin/bash",
                "gecos": "", "hash": pw_hash, "groups": []}
        with mock.patch.object(configbackup, "_run", run):
            code = configbackup._restore_users({"groups": [], "users": [user]}, out.append)
        return code, calls, "".join(out)

    def test_on_stdin(self):
        for pw_hash in ("$y$j9T$salt$hash", "!$y$j9T$salt$hash", "!", ""):
            with self.subTest(pw_hash):
                rc, calls, out = self.restore(pw_hash)
                self.assertEqual(rc, 0)
                self.assertIn((("chpasswd", "-e"), f"tn-nobody-here:{pw_hash}\n"), calls)
                self.assertFalse([c for c, _in in calls if "$y$" in " ".join(c)])
                self.assertNotIn("$y$", out)

    def test_no_second_account(self):
        rc, calls, out = self.restore("x\nroot:$y$j9T$salt$hash")
        self.assertEqual(rc, 1)
        self.assertNotIn("chpasswd", [c[0] for c, _in in calls])
        self.assertIn("without its password", out)
        self.assertNotIn("$y$", out)

    def test_failure_said(self):
        rc, _calls, out = self.restore("$y$j9T$salt$hash", rc=1)
        self.assertEqual(rc, 1)
        self.assertIn("without its password (refused)", out)


if __name__ == "__main__":
    unittest.main()
