#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for unlocking ZFS datasets at boot with Clevis (Storage › ZFS
› Encryption): a Tang server, the TPM2 or both. What the page accepts and
refuses, the sealed passphrase kept (never the passphrase itself), resealing
when the passphrase changes, and bin/tn-zfs-remote-unlock opening it at
boot. Runs without root, against a fake zfs and clevis:

    python3 tests/test_zfs_unlock.py
"""

import importlib.machinery
import importlib.util
import json
import logging
import os
import stat
import subprocess
import unittest
from unittest import mock

import support  # noqa: F401 (first)
from modules import zfs  # noqa: E402

PASS = "correct horse battery"
JWE = "eyJhbGciOiJkaXIiLCJjbGV2aXMiOnsicGluIjoidGFuZyJ9fQ..sealed"


class FakeTools:
    """zfs and clevis as _run sees them: clevis encrypt gives JWE for what it
    is fed, decrypt gives that back."""

    def __init__(self, decrypt_ok=True):
        self.calls, self.sealed, self.decrypt_ok = [], {}, decrypt_ok

    def __call__(self, *cmd, timeout=60, stdin=None):
        cmd = list(cmd)
        self.calls.append((cmd, stdin))
        if cmd[:2] == ["zfs", "get"] and "encryptionroot" in cmd:
            return 0, "tank/secret\n", ""
        if cmd[:2] == ["zfs", "load-key"]:
            return (0, "", "") if stdin == PASS + "\n" else (1, "", "bad passphrase")
        if cmd[:2] == ["clevis", "encrypt"]:
            jwe = f"{JWE}{len(self.sealed)}"
            self.sealed[jwe] = stdin
            return 0, jwe + "\n", ""
        if cmd[:2] == ["clevis", "decrypt"]:
            return (0, self.sealed.get(stdin, ""), "") if self.decrypt_ok else (1, "", "Tang server unreachable")
        if cmd[0] == "zfs":
            return 0, "", ""
        raise AssertionError(f"unexpected command: {cmd}")


class ClevisUnlock(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        self.dir = support.scratch("zfs-")
        for name, value in (("REMOTE_DIR", os.path.join(self.dir, "remote-keys")),
                            ("KEYS_DIR", os.path.join(self.dir, "keys"))):
            p = mock.patch.object(zfs, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.after = mock.patch.object(zfs, "_after_autounlock").start()
        self.addCleanup(mock.patch.stopall)
        self.tools = FakeTools()
        mock.patch.object(zfs, "_run", side_effect=self.tools).start()
        self.c = support.client(support.make_app((zfs.zfs_bp, "/zfs")))

    def post(self, action, **body):
        with support.InlineTasks(zfs) as tasks:
            r = self.c.post(f"/zfs/api/encryption/{action}", json={"name": "tank/secret", **body})
        return r, tasks

    def meta(self):
        with open(zfs._remote_meta("tank/secret")) as f:
            return json.load(f)

    def test_tang(self):
        r, tasks = self.post("autounlock", method="tang", passphrase=PASS, url="http://10.0.0.5:7500",
                             thp="abc_DEF-123", timeout="90")
        self.assertEqual(tasks.last.rc, 0, tasks.last.text())
        meta = self.meta()
        self.assertEqual((meta["method"], meta["pin"], meta["config"], meta["network_timeout"]),
                         ("tang", "tang", {"url": "http://10.0.0.5:7500", "thp": "abc_DEF-123"}, 90))
        self.assertEqual(self.tools.sealed[meta["jwe"]], PASS)
        with open(zfs._remote_meta("tank/secret")) as f:
            raw = f.read()
        self.assertNotIn(PASS, raw, "only the sealed passphrase is kept")
        self.assertEqual(stat.S_IMODE(os.stat(zfs._remote_meta("tank/secret")).st_mode), 0o600)
        self.assertIn((["zfs", "set", "keylocation=prompt", "tank/secret"], None), self.tools.calls)
        self.after.assert_called_once_with("tank/secret")
        # The passphrase never goes on a command line
        self.assertFalse([c for c, _x in self.tools.calls if PASS in " ".join(c)])

    def test_tpm2_and_both(self):
        with mock.patch.object(zfs.os.path, "exists", side_effect=lambda p: p == "/dev/tpmrm0" or os.path.lexists(p)):
            r, tasks = self.post("autounlock", method="tpm2", passphrase=PASS)
            self.assertEqual(tasks.last.rc, 0, tasks.last.text())
            self.assertEqual((self.meta()["pin"], self.meta()["config"]), ("tpm2", {}))
            r, tasks = self.post("autounlock", method="tangtpm2", passphrase=PASS, url="https://tang.lan")
            self.assertEqual(tasks.last.rc, 0, tasks.last.text())
        self.assertEqual((self.meta()["pin"], self.meta()["config"]),
                         ("sss", {"t": 2, "pins": {"tang": {"url": "https://tang.lan"}, "tpm2": {}}}))

    def test_refused(self):
        cases = (({"method": "tang", "url": "ftp://x"}, "Tang server URL"),
                 ({"method": "tang", "url": "http://a b"}, "Tang server URL"),
                 ({"method": "tang", "url": "http://t", "thp": "a;b"}, "thumbprint"),
                 ({"method": "tang", "url": "http://t", "passphrase": "wrong one"}, "doesn't unlock"),
                 ({"method": "tang", "url": "http://t", "passphrase": ""}, "enter the passphrase"))
        for body, msg in cases:
            r, tasks = self.post("autounlock", **{"passphrase": PASS, **body})
            self.assertEqual(r.status_code, 400, body)
            self.assertIn(msg, r.get_json()["error"], body)
            self.assertFalse(tasks.ran, body)
        with mock.patch.object(zfs.os.path, "exists", return_value=False):
            r, _x = self.post("autounlock", method="tpm2", passphrase=PASS)
        self.assertIn("no TPM2", r.get_json()["error"])
        self.assertFalse(os.path.exists(zfs._remote_meta("tank/secret")))

    def test_failed_round_trip_keeps_nothing(self):
        self.tools.decrypt_ok = False
        r, tasks = self.post("autounlock", method="tang", passphrase=PASS, url="http://10.0.0.5:7500")
        self.assertEqual(tasks.last.rc, 1)
        self.assertIn("unreachable", tasks.last.text())
        self.assertFalse(os.path.exists(zfs._remote_meta("tank/secret")))
        self.after.assert_not_called()

    def test_replaces_a_key_file(self):
        os.makedirs(zfs.KEYS_DIR)
        with open(zfs._keyfile("tank/secret"), "w") as f:
            f.write(PASS)
        self.post("autounlock", method="tang", passphrase=PASS, url="http://t")
        self.assertFalse(os.path.exists(zfs._keyfile("tank/secret")))

    def test_new_passphrase_is_sealed_again(self):
        self.post("autounlock", method="tang", passphrase=PASS, url="http://t")
        old = self.meta()["jwe"]
        r, _x = self.post("change", passphrase=PASS, new_passphrase="a new long passphrase")
        self.assertEqual(r.status_code, 200, r.get_json())
        meta = self.meta()
        self.assertNotEqual(meta["jwe"], old)
        self.assertEqual(self.tools.sealed[meta["jwe"]], "a new long passphrase")
        self.assertEqual(meta["config"], {"url": "http://t"})

    def test_unlock_method_shown(self):
        self.assertEqual(zfs._unlock_method("tank/secret", "prompt"), "")
        self.post("autounlock", method="tang", passphrase=PASS, url="http://t")
        self.assertEqual(zfs._unlock_method("tank/secret", "prompt"), "tang")
        zfs._write_meta("tank/secret", {"dataset": "tank/secret", "url": "https://k/x"})
        self.assertEqual(zfs._unlock_method("tank/secret", "prompt"), "https")

    def test_ask_again_removes_it(self):
        self.post("autounlock", method="tang", passphrase=PASS, url="http://t")
        r, _x = self.post("noautounlock")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(os.path.exists(zfs._remote_meta("tank/secret")))


def load_script():
    path = os.path.join(support.REPO, "bin", "tn-zfs-remote-unlock")
    loader = importlib.machinery.SourceFileLoader("tn_zfs_remote_unlock", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    with mock.patch("logging.FileHandler", side_effect=OSError), mock.patch("os.open", side_effect=OSError):
        loader.exec_module(module)
    return module


class BootScript(unittest.TestCase):
    def setUp(self):
        self.s = load_script()
        self.dir = support.scratch("remote-keys-")
        mock.patch.object(self.s, "META_DIR", self.dir).start()
        mock.patch.object(self.s.time, "sleep").start()
        quiet = logging.getLogger("tn-zfs-remote-unlock-test")
        quiet.disabled = True
        mock.patch.object(self.s, "log", quiet).start()
        self.addCleanup(mock.patch.stopall)

    def write(self, name, meta):
        with open(os.path.join(self.dir, name), "w") as f:
            json.dump(meta, f)

    def run_with(self, answers):
        calls = []

        def run(cmd, input=None, **kw):
            calls.append((cmd, input))
            rc, out = answers(cmd, input)
            return subprocess.CompletedProcess(cmd, rc, out, b"tang: connection refused" if rc else b"")
        with mock.patch.object(self.s.subprocess, "run", side_effect=run):
            return self.s.main(), calls

    def test_clevis_key_loaded(self):
        self.write("tank_secret.json", {"dataset": "tank/secret", "method": "tangtpm2", "jwe": JWE,
                                        "network_timeout": 10})
        rc, calls = self.run_with(lambda cmd, i: (0, PASS.encode() if cmd[0] == "clevis" else b""))
        self.assertEqual(rc, 0)
        self.assertEqual(calls[0], (["clevis", "decrypt"], JWE.encode()))
        self.assertEqual(calls[1], (["zfs", "load-key", "tank/secret"], PASS.encode()))
        self.assertEqual(calls[2][0], ["zfs", "mount", "tank/secret"])

    def test_tang_retried_until_reachable(self):
        self.write("tank_secret.json", {"dataset": "tank/secret", "method": "tang", "jwe": JWE, "network_timeout": 30})
        tries = []

        def answers(cmd, i):
            if cmd[0] == "clevis":
                tries.append(1)
                return (1, b"") if len(tries) < 3 else (0, PASS.encode())
            return 0, b""
        rc, calls = self.run_with(answers)
        self.assertEqual((rc, len(tries)), (0, 3))

    def test_gives_up(self):
        self.write("tank_secret.json", {"dataset": "tank/secret", "method": "tang", "jwe": JWE, "network_timeout": 10})
        rc, calls = self.run_with(lambda cmd, i: (1, b""))
        self.assertEqual(rc, 1)
        self.assertFalse([c for c, _x in calls if c[0] == "zfs"], "nothing loaded without a key")

    def test_unknown_method_and_https_still_read(self):
        self.write("a.json", {"dataset": "tank/a", "method": "carrier-pigeon", "jwe": JWE})
        with self.assertRaises(ValueError):
            self.s.load_config(os.path.join(self.dir, "a.json"))
        self.write("b.json", {"dataset": "tank/b", "url": "https://k/x", "insecure": True})
        cfg = self.s.load_config(os.path.join(self.dir, "b.json"))
        self.assertEqual((cfg["method"], cfg["url"], cfg["insecure"], cfg["timeout"]), ("https", "https://k/x", True, 60))


if __name__ == "__main__":
    unittest.main()
