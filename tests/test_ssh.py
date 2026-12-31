#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Network › SSH and Sharing › SFTP (modules/ssh.py,
modules/sftp.py): the sshd settings file and the Include that makes it win,
the old files put back when sshd refuses new ones, what the settings take
(never both passwords and keys off, never ThothNAS's own port), users'
public keys, and SFTP's own sshd configuration and the bind mount of each
share (a folder with spaces is one path to systemd). sshd checks the SFTP
configuration when it's installed. Runs without root:

    python3 tests/test_ssh.py
"""

import os
import shutil
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

import support

from modules import sftp, ssh

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl anna@laptop"


def settings(**over):
    s = {"enabled": "1", "port": "22", "root_login": "prohibit-password", "password": "1", "pubkey": "1",
         "forwarding": "0", "groups": "", "extra": ""}
    s.update(over)
    return s


class SshFiles(unittest.TestCase):
    def test_conf(self):
        text = ssh._conf(settings(port="2222", password="0", groups="admins ssh-users",
                                  extra="ClientAliveInterval 60"), ["192.168.1.5"])
        for line in ("Port 2222", "ListenAddress 192.168.1.5", "PermitRootLogin prohibit-password",
                     "PasswordAuthentication no", "KbdInteractiveAuthentication no", "PubkeyAuthentication yes",
                     f"AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2 {ssh.KEYS_DIR}/%u",
                     "AllowTcpForwarding no", "AllowGroups admins ssh-users", "ClientAliveInterval 60"):
            self.assertIn(line + "\n", text)
        text = ssh._conf(settings())
        self.assertIn("AllowGroups *\n", text)
        self.assertNotIn("KbdInteractiveAuthentication", text, "PAM may still ask for the password then")

    def test_include_first_once(self):
        main = "# Debian's sshd_config\nPort 22\nInclude /etc/ssh/sshd_config.d/*.conf\n"
        once = ssh._with_include(main)
        self.assertEqual(once.splitlines()[:2], [ssh.MARK, ssh.INCLUDE], "sshd keeps the first value it reads")
        self.assertEqual(ssh._with_include(once), once)
        self.assertTrue(once.endswith(main))


class SshApply(unittest.TestCase):
    def setUp(self):
        d = support.scratch("ssh-")
        self.main, self.conf = os.path.join(d, "sshd_config"), os.path.join(d, "thothnas_sshd_config")
        with open(self.main, "w") as f:
            f.write("Port 22\n")
        support.clear("settings")
        for p in (mock.patch.object(ssh, "MAIN", self.main), mock.patch.object(ssh, "CONF", self.conf),
                  mock.patch.object(ssh, "KEYS_DIR", os.path.join(d, "keys")),
                  mock.patch.object(ssh, "SSHD", "/bin/true"), mock.patch.object(ssh, "_start_stop", return_value=0),
                  mock.patch.object(ssh, "_sync_fail2ban"), mock.patch.object(ssh, "ports", return_value=["22"]),
                  mock.patch.object(ssh, "_current", return_value=settings()),
                  mock.patch.object(ssh.svc, "listen_addresses", return_value=None)):
            p.start()
            self.addCleanup(p.stop)
        self.out = []

    def test_refused_settings_put_back(self):
        with mock.patch.object(ssh, "_sshd", return_value=SimpleNamespace(returncode=255, stdout="",
                                                                          stderr="Bad configuration option")):
            self.assertEqual(ssh.apply(mock.Mock(write=self.out.append)), 255)
        with open(self.main) as f:
            self.assertEqual(f.read(), "Port 22\n")
        self.assertFalse(os.path.exists(self.conf), "a file that wasn't there is removed again")
        self.assertIn("old ones were kept", "".join(self.out))

    def test_written(self):
        with mock.patch.object(ssh, "_sshd", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
            self.assertEqual(ssh.apply(mock.Mock(write=self.out.append)), 0)
        with open(self.main) as f:
            self.assertTrue(f.read().startswith(ssh.MARK))
        self.assertTrue(ssh.managed(), "settings are ThothNAS's from now on")

    def test_effective_either_case(self):
        """Older sshd -T prints options lowercased, newer as written in sshd_config."""
        for out in ("port 2222\npermitrootlogin no\nallowgroups admins\n",
                    "Port 2222\nPermitRootLogin no\nAllowGroups admins\n"):
            with mock.patch.object(ssh, "_sshd", return_value=SimpleNamespace(returncode=0, stdout=out, stderr="")):
                e = ssh.effective()
            self.assertEqual((e["port"], e["permitrootlogin"], e["allowgroups"]), (["2222"], ["no"], ["admins"]))


class SshForm(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(ssh, "load_config", return_value=SimpleNamespace(port=5000)),
                  mock.patch.object(ssh, "is_installed", return_value=True),
                  mock.patch.object(ssh.svc, "settings", return_value={"port": "222"}),
                  mock.patch.object(ssh.grp, "getgrnam", side_effect=lambda g: g if g in ("admins", "x$") else
                                    (_ for _ in ()).throw(KeyError(g)))):
            p.start()
            self.addCleanup(p.stop)

    def values(self, **d):
        return ssh._values({"port": 22, "password": True, "pubkey": True, **d})

    def test_good(self):
        v = self.values(groups="admins, admins", extra="  ClientAliveInterval 60  \n# a note\n\nMaxAuthTries 3")
        self.assertEqual(v["extra"], "ClientAliveInterval 60\n# a note\n\nMaxAuthTries 3")
        self.assertEqual(v["groups"], "admins admins")

    def test_refused(self):
        cases = {
            "port": ({"port": 70000}, "1 to 65535"),
            "port word": ({"port": "ssh"}, "1 to 65535"),
            "ThothNAS's port": ({"port": 5000}, "ThothNAS's own"),
            "SFTP's port": ({"port": 222}, "SFTP server"),
            "root login": ({"root_login": "always"}, "how root may log in"),
            "locked out": ({"password": False, "pubkey": False}, "passwords, keys or both"),
            "group name": ({"groups": "a;b"}, "not a group name"),
            "no group": ({"groups": "nobody-here"}, "no group named"),
            "match": ({"extra": "Match User x\n  PasswordAuthentication yes"}, "can't be added"),
            "include": ({"extra": "Include /tmp/x"}, "can't be added"),
            "port line": ({"extra": "port 2200"}, "can't be added"),
            "keys file": ({"extra": "AuthorizedKeysFile /tmp/%u"}, "can't be added"),
            "not an option": ({"extra": "Port2 x"}, "not an sshd option"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**d)
            self.assertIn(why, str(e.exception))


class Keys(unittest.TestCase):
    def setUp(self):
        self.keys = support.scratch("keys-")
        for p in (mock.patch.object(ssh, "KEYS_DIR", self.keys), mock.patch.object(sftp, "KEYS_DIR", self.keys),
                  mock.patch.object(ssh, "_users", return_value=["anna"]),
                  mock.patch.object(sftp, "_users", return_value=["anna"]),
                  mock.patch.object(ssh, "managed", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        support.installed(self)
        self.c = support.client(support.make_app((ssh.ssh_bp, "/ssh"), (sftp.sftp_bp, "/sftp")))

    def test_both_pages(self):
        for page in ("ssh", "sftp"):
            with self.subTest(page):
                url = f"/{page}/api/keys/anna"
                self.assertEqual(self.c.put(url, json={"keys": f"{KEY}\n\n{KEY}"}).status_code, 200)
                with open(os.path.join(self.keys, "anna")) as f:
                    self.assertEqual(f.read(), f"{KEY}\n\n{KEY}\n")
                for bad in ("not a key", f'command="sh" {KEY}', "ssh-ed25519"):
                    self.assertEqual(self.c.put(url, json={"keys": bad}).status_code, 400)
                self.assertEqual(self.c.put(f"/{page}/api/keys/..%2Froot", json={"keys": KEY}).status_code, 404)
                self.assertEqual(self.c.put(f"/{page}/api/keys/root", json={"keys": KEY}).status_code, 404)
                self.c.put(url, json={"keys": ""})
                self.assertFalse(os.path.exists(os.path.join(self.keys, "anna")), "no keys: no file")


class Sftp(unittest.TestCase):
    def test_conf(self):
        text = sftp._conf({"port": "222", "password": "1", "pubkey": "0", "extra": "MaxSessions 4"}, ["10.0.0.5"])
        for line in ("Port 222", "ListenAddress 10.0.0.5", "PermitRootLogin no", "PasswordAuthentication yes",
                     "PubkeyAuthentication no", f"AllowGroups {sftp.SFTP_GROUP}", "MaxSessions 4",
                     f"Match Group {sftp.SFTP_GROUP}", f"  ChrootDirectory {sftp.ROOT}/%u",
                     "  ForceCommand internal-sftp -l INFO"):
            self.assertIn(line + "\n", text)
        self.assertLess(text.index("MaxSessions 4"), text.index("Match Group"), "extra options apply to everyone")

    @unittest.skipUnless(os.path.exists("/usr/sbin/sshd") and shutil.which("ssh-keygen"), "needs sshd")
    def test_sshd_takes_it(self):
        d = support.scratch("sftp-sshd-")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/host"], check=True)
        text = sftp._conf({"port": "2222", "password": "1", "pubkey": "1", "extra": ""})
        text = "\n".join(l for l in text.splitlines() if not l.startswith(("HostKey", "PidFile")))
        text = f"HostKey {d}/host\nPidFile {d}/pid\n" + text
        with open(f"{d}/conf", "w") as f:
            f.write(text)
        r = subprocess.run(["/usr/sbin/sshd", "-t", "-f", f"{d}/conf"], capture_output=True, text=True)
        if "Missing privilege separation directory" in r.stderr:
            self.skipTest("sshd needs /run/sshd")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_mount_unit(self):
        sh = {"username": "anna", "name": "My Photos", "path": '/srv/My Photos 100%"', "readonly": 1}
        text = sftp._mount_unit(sh)
        self.assertIn('RequiresMountsFor="/srv/My Photos 100%%\\""\n', text, "one path to systemd")
        self.assertIn('What=/srv/My Photos 100%%"\n', text)
        self.assertIn(f"Where={sftp.ROOT}/anna/My Photos\n", text)
        self.assertIn("Options=bind,ro,nofail\n", text)

    def test_forms(self):
        support.installed(self)
        support.clear("sftp_shares", "settings")
        folder = support.scratch("sftp share ")
        c = support.client(support.make_app((sftp.sftp_bp, "/sftp")))
        with mock.patch.object(sftp, "_users", return_value=["anna"]), support.InlineTasks(sftp), \
                mock.patch.object(sftp, "apply", return_value=0), mock.patch.object(sftp.ssh, "ports",
                                                                                    return_value=["22"]):
            self.assertEqual(c.post("/sftp/api/shares", json={"username": "anna", "path": folder}).status_code, 200)
            for d, why in (({"username": "ben"}, "choose a user"), ({"path": "/"}, "existing folder"),
                           ({"path": sftp.ROOT + "/x"}, "existing folder"), ({"name": "-x"}, "name:"),
                           ({"name": "dev"}, "name:")):
                with self.subTest(d):
                    r = c.post("/sftp/api/shares", json={"username": "anna", "path": folder, "name": "n", **d})
                    self.assertIn(why, r.get_json()["error"])
            for d in ({"port": 22}, {"port": 0.5}, {"extra": "Match User x"}, {"extra": "ChrootDirectory /"},
                      {"password": False, "pubkey": False}):
                with self.subTest(d):
                    self.assertEqual(c.put("/sftp/api/settings", json={"password": True, "pubkey": True, **d})
                                     .status_code, 400)


if __name__ == "__main__":
    unittest.main()
