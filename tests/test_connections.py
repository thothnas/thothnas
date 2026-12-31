#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Sharing › Connections (modules/connections.py): reading
who is connected from nfsd's /proc files, smbstatus, sshd's processes,
tgtadm and ss, and that a disconnect only ever ends a connection the list
holds now. /proc is a scratch copy and the commands are faked. Runs without
root:

    python3 tests/test_connections.py
"""

import json
import os
import signal
import unittest
from unittest import mock

import support

from modules import connections, ssh, svc

BTIME = 1_800_000_000
HZ = os.sysconf("SC_CLK_TCK")

NFS_INFO = '''clientid: 0x6d077c99643b12e0
address: "192.168.1.20:913"
status: confirmed
seconds from last renew: 12
name: "Linux NFSv4.2 laptop"
minor version: 2
Implementation domain: "kernel.org"
callback state: UP
'''
NFS_STATES = '''- 0x00000001d4cf6c6f9d19f6dc0f000000: { type: open, access: rw, deny: --, superblock: "fd:10:13649", owner: "open id:\\x00\\x00", filename: "/srv/data/a \\"b\\".txt" }
- 0x00000002d4cf6c6f9d19f6dc0f000000: { type: lock, superblock: "fd:10:13649", filename: "/srv/data/a.txt" }
- 0x00000003d4cf6c6f9d19f6dc0f000000: { type: open, access: r-, deny: --, superblock: "fd:10:13650", filename: "/srv/data/c.mkv" }
'''

SMB = {
    "sessions": {
        "3615565528": {"session_id": "3615565528", "server_id": {"pid": "4100"}, "username": "anna",
                       "remote_machine": "192.168.1.5", "hostname": "ipv4:192.168.1.5:50123",
                       "session_dialect": "SMB3_11", "creation_time": "2026-12-12T10:00:00+01:00",
                       "encryption": {"cipher": "AES-128-GCM", "degree": "full"}},
        "17": {"session_id": "17", "server_id": {"pid": "4200"}, "username": "nobody",
               "remote_machine": "tv", "hostname": "ipv6:fe80::2:445", "session_dialect": "SMB2_10",
               "encryption": {"cipher": "-", "degree": "none"}},
    },
    "tcons": {
        "1": {"service": "media", "session_id": "3615565528", "machine": "192.168.1.5", "connected_at": "x"},
        "2": {"service": "IPC$", "session_id": "3615565528"},
        "3": {"service": "photos", "session_id": "3615565528"},
        "4": {"service": "media", "session_id": "17", "connected_at": "2026-12-12T09:00:00+01:00"},
    },
    "open_files": {
        "/srv/media/film.mkv": {"opens": {"4100/1": {"server_id": {"pid": "4100"}},
                                          "4200/1": {"server_id": {"pid": "4200"}}}},
    },
}

# (local, peer, process) of `ss -Htnp state established`
SS = [
    ("192.168.1.2:22", "192.168.1.5:53422", 'users:(("sshd-session",pid=5001,fd=4),("sshd-session",pid=5000,fd=4))'),
    ("[::ffff:192.168.1.2]:222", "[::ffff:192.168.1.6]:40000", 'users:(("sshd-session",pid=5100,fd=4))'),
    ("192.168.1.2:22", "192.168.1.7:1234", 'users:(("sshd-session",pid=5200,fd=4))'),
    ("192.168.1.2:2049", "192.168.1.20:913", ""),
    ("192.168.1.2:2049", "192.168.1.21:700", ""),
    ("192.168.1.2:4420", "192.168.1.30:51000", ""),
    ("192.168.1.2:50000", "203.0.113.9:22", 'users:(("ssh",pid=6000,fd=3))'),
]
PROCS = {  # pid -> (comm, title, start in seconds after boot)
    5000: ("sshd-session", "sshd-session: anna [priv]", 100),
    5001: ("sshd-session", "sshd-session: anna@pts/0", 101),
    5100: ("sshd-session", "sshd-session: ben", 200),
    5200: ("sshd-session", "sshd-session: unknown [net]", 300),
    4100: ("smbd", "smbd: client [192.168.1.5]", 0),
    4200: ("smbd", "smbd: client [fe80::2]", 0),
    6000: ("ssh", "ssh somewhere", 0),
    1: ("systemd", "/sbin/init", 0),
}

TGT = '''Target 1: iqn.2026-01.lan.nas:disk1
    System information:
        Driver: iscsi
        State: ready
    I_T nexus information:
        I_T nexus: 3
            Initiator: iqn.1993-08.org.debian:01:abc alias: pc
            Connection: 0
                IP Address: 192.168.1.40
    LUN information:
        LUN: 0
Target 2: iqn.2026-01.lan.nas:disk2
    System information:
        Driver: iscsi
    I_T nexus information:
    LUN information:
'''


class Connections(unittest.TestCase):
    def setUp(self):
        support.clear("settings", "nvmet_ports")
        with connections.get_db() as conn:
            conn.execute("INSERT INTO nvmet_ports (addr, port) VALUES ('0.0.0.0', 4420)")
        self.proc = support.scratch("proc-")
        with open(os.path.join(self.proc, "stat"), "w") as f:
            f.write(f"cpu 1 2 3\nbtime {BTIME}\n")
        for pid, (comm, title, start) in PROCS.items():
            self.process(pid, comm, title, start)
        self.nfsd = support.scratch("nfsd-")
        self.client(7, NFS_INFO, NFS_STATES)
        self.client(8, NFS_INFO.replace("confirmed", "courtesy").replace("1.20", "1.99"), "")
        self.running = {"nfs-server", "smbd", "ssh.service", "thothnas-sftp", "tgt", "thothnas-nvmet"}
        self.run = support.FakeRun({"systemctl": self.systemctl, "ss": self.ss,
                                    "smbstatus": (0, json.dumps(SMB), ""), "tgtadm": (0, TGT, "")})
        self.killed = []
        for p in (mock.patch.object(connections, "PROC", self.proc),
                  mock.patch.object(connections, "NFSD_CLIENTS", self.nfsd),
                  mock.patch.object(svc.subprocess, "run", self.run),
                  mock.patch.object(ssh, "ports", return_value=["22"]),
                  mock.patch.object(connections.os, "kill", lambda pid, sig: self.killed.append((pid, sig)))):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((connections.connections_bp, "/connections")))

    def process(self, pid, comm, title, start):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(d, exist_ok=True)
        for name, text in (("comm", comm + "\n"), ("cmdline", title.replace(" ", "\0") + "\0"),
                           ("stat", f"{pid} ({comm}) S 1 {pid} {pid} 0 -1 4194560 " + "0 " * 12 + f"{start * HZ} 0 0\n")):
            with open(os.path.join(d, name), "w") as f:
                f.write(text)

    def client(self, cid, info, states):
        d = os.path.join(self.nfsd, str(cid))
        os.makedirs(d)
        for name, text in (("info", info), ("states", states), ("ctl", "")):
            with open(os.path.join(d, name), "w") as f:
                f.write(text)

    def systemctl(self, cmd, kw):
        return 3, "".join(("active" if u in self.running else "inactive") + "\n" for u in cmd[2:]), ""

    def ss(self, cmd, kw):
        procs = "p" in cmd[1]
        return 0, "".join(f"0 0 {l} {p} {u if procs else ''}\n" for l, p, u in SS), ""

    def rows(self, service=None):
        r = self.c.get("/connections/api/list" + (f"?service={service}" if service else ""))
        self.assertEqual(r.status_code, 200, r.get_json())
        return r.get_json()["connections"]

    # --- what the list holds

    def test_nfs(self):
        rows = self.rows("nfs")
        self.assertEqual([(r["id"], r["address"], r["detail"]) for r in rows],
                         [("7", "192.168.1.20", "NFSv4.2"), ("", "192.168.1.21", "NFSv3")],
                         "a courtesy client isn't connected; an address with a v4 client isn't v3 too")
        v4 = rows[0]
        self.assertEqual(v4["client"], "Linux NFSv4.2 laptop")
        self.assertEqual(v4["files"], ['/srv/data/a "b".txt', "/srv/data/c.mkv"], "opens only, not locks")
        self.assertTrue(v4["can_disconnect"])
        self.assertFalse(rows[1]["can_disconnect"])

    def test_samba(self):
        anna, guest = self.rows("samba")
        self.assertEqual((anna["id"], anna["user"], anna["address"], anna["client"], anna["detail"], anna["what"]),
                         ("4100", "anna", "192.168.1.5", "", "SMB 3.1.1", ["media", "photos"]))
        self.assertTrue(anna["encrypted"])
        self.assertEqual(anna["files"], ["/srv/media/film.mkv"])
        self.assertEqual((guest["user"], guest["guest"], guest["address"], guest["client"], guest["detail"]),
                         ("", True, "fe80::2", "tv", "SMB 2.1"))
        self.assertFalse(guest["encrypted"])
        self.assertEqual(guest["since"], "2026-12-12T09:00:00+01:00", "the first share's time without a session's")

    def test_samba_unreadable(self):
        self.run.table["smbstatus"] = (0, "not json", "")
        self.assertEqual(self.rows("samba"), [])

    def test_ssh_and_sftp(self):
        rows = self.rows()
        got = [(r["service"], r["id"], r["user"], r["address"]) for r in rows if r["service"] in ("ssh", "sftp")]
        self.assertEqual(got, [("ssh", "5000", "anna", "192.168.1.5"), ("sftp", "5100", "ben", "192.168.1.6"),
                               ("ssh", "5200", "", "192.168.1.7")],
                         "the [priv] monitor is ended; an outgoing ssh from here isn't a connection to it")
        self.assertEqual(rows[[r["id"] for r in rows].index("5000")]["since"], BTIME + 100)
        self.assertEqual(next(r for r in rows if r["id"] == "5200")["detail"], "signing in")

    def test_iscsi_and_nvme(self):
        (t,) = self.rows("iscsi")
        self.assertEqual((t["id"], t["user"], t["address"], t["what"]),
                         ("1:3:0", "iqn.1993-08.org.debian:01:abc", "192.168.1.40", ["iqn.2026-01.lan.nas:disk1"]))
        (n,) = self.rows("nvme")
        self.assertEqual((n["address"], n["can_disconnect"]), ("192.168.1.30", False))

    def test_stopped_services_are_not_asked(self):
        self.running = {"smbd"}
        rows = self.rows()
        self.assertEqual({r["service"] for r in rows}, {"samba"})
        self.assertEqual([c[0] for c in self.run.calls], ["systemctl", "smbstatus"])
        r = self.c.get("/connections/api/list").get_json()
        self.assertEqual([s["id"] for s in r["services"] if s["running"]], ["samba"])
        self.assertEqual(len(r["services"]), len(connections.SERVICES))

    def test_unknown_service(self):
        self.assertEqual(self.c.get("/connections/api/list?service=x").status_code, 404)

    # --- disconnecting

    def disconnect(self, service, cid):
        return self.c.post("/connections/api/disconnect", json={"service": service, "id": cid})

    def test_disconnect_nfs(self):
        self.assertEqual(self.disconnect("nfs", "7").status_code, 200)
        with open(os.path.join(self.nfsd, "7", "ctl")) as f:
            self.assertEqual(f.read(), "expire\n")
        self.assertEqual(self.disconnect("nfs", "8").status_code, 404, "not connected, so not in the list")

    def test_disconnect_samba_and_ssh(self):
        for service, cid in (("samba", "4200"), ("ssh", "5000"), ("sftp", "5100")):
            self.assertEqual(self.disconnect(service, cid).status_code, 200)
        self.assertEqual(self.killed, [(4200, signal.SIGTERM), (5000, signal.SIGTERM), (5100, signal.SIGTERM)])

    def test_disconnect_iscsi(self):
        self.assertEqual(self.disconnect("iscsi", "1:3:0").status_code, 200)
        self.assertIn(["tgtadm", "--lld", "iscsi", "--op", "delete", "--mode", "conn",
                       "--tid", "1", "--sid", "3", "--cid", "0"], self.run.calls)
        self.assertEqual(self.disconnect("iscsi", "1:4:0").status_code, 404)

    def test_disconnect_refuses(self):
        for service, cid, code in (("ssh", "1", 404), ("ssh", "6000", 404), ("sftp", "5000", 404),
                                   ("ssh", "5000 ", 400), ("ssh", "-1", 400), ("nfs", "../7", 400),
                                   ("nfs", "", 400), ("nvme", "1", 400), ("bogus", "1", 400),
                                   ("iscsi", "1:3", 400), ("samba", "4100;x", 400)):
            with self.subTest(service=service, cid=cid):
                self.assertEqual(self.disconnect(service, cid).status_code, code)
        self.assertEqual(self.killed, [])

    def test_pid_reused_by_another_process(self):
        """smbstatus still lists a pid whose smbd is gone and reused."""
        self.process(4100, "bash", "bash", 0)
        r = self.disconnect("samba", "4100")
        self.assertEqual(r.status_code, 500)
        self.assertEqual(self.killed, [])

    def test_stopped_service_ends_nothing(self):
        self.running = set()
        self.assertEqual(self.disconnect("ssh", "5000").status_code, 404)
        self.assertEqual(self.killed, [])


class Parsing(unittest.TestCase):
    def test_host(self):
        for addr, want in (("192.168.1.5:913", "192.168.1.5"), ("[fe80::1%eth0]:22", "fe80::1"),
                           ("[::ffff:10.0.0.1]:22", "10.0.0.1"), ('"10.0.0.2:1"', "10.0.0.2"), ("[::1]:2049", "::1"),
                           ("[fe80::2]", "fe80::2")):
            self.assertEqual(connections._host(addr), want)

    def test_dialect(self):
        self.assertEqual([connections._dialect(d) for d in ("SMB2_02", "SMB3_00", "SMB3_02", "NT1", "")],
                         ["SMB 2.0.2", "SMB 3.0", "SMB 3.0.2", "NT1", ""])


if __name__ == "__main__":
    unittest.main()
