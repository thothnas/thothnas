#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for moving a VM to another ThothNAS (modules/vmmigrate.py):
what can be moved and what stays behind, what the other server refuses, the
definition fitted to it, and whole moves over signed requests to a second
server in this process: sparse disks, UEFI variables, TPM state, snapshots,
a lost connection, a second try that goes on, stopping. virsh and qemu-img
are faked. Runs without root:

    python3 tests/test_vmmigrate.py
"""

import json
import os
import re
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

import support

from flask.sessions import SecureCookieSessionInterface  # noqa: E402
from werkzeug.serving import WSGIRequestHandler, make_server  # noqa: E402

import db  # noqa: E402
import tasks  # noqa: E402
from modules import kvm, svc, systems, vmmigrate as vm  # noqa: E402

UUID = "11111111-2222-3333-4444-555555555555"
MB = 1024 * 1024


def domain(disks="", devices="", os_more="", machine="pc-q35-9.2"):
    return f"""<domain type='kvm'><name>web</name><uuid>{UUID}</uuid><memory unit='KiB'>1024</memory><vcpu>1</vcpu>
<os><type arch='x86_64' machine='{machine}'>hvm</type>{os_more}</os>
<devices><emulator>/old/qemu</emulator>{disks}{devices}</devices></domain>"""


def disk(path, dev="vda", fmt="raw", more=""):
    return (f"<disk type='file' device='disk'><driver name='qemu' type='{fmt}'/><source file='{path}'/>"
            f"<target dev='{dev}'/>{more}</disk>")


NIC = "<interface type='network'><mac address='52:54:00:00:00:01'/><source network='default'/><model type='virtio'/></interface>"


class Virsh:
    """One server's libvirt."""

    def __init__(self, xml=None, pool=None, nets=("default",), snapshots=None, machines=None):
        self.xml, self.pool, self.nets, self.snapshots = xml, pool, nets, snapshots or {}
        self.machines, self.state, self.autostart = machines, "shut off", True
        self.saved = "no"
        self.defined, self.calls, self.redefined, self.define_error = None, [], [], ""

    def __call__(self, *a, **kw):
        self.calls.append(a)
        cmd, ok, no = a[0], ("", "", 0), ("", "not found", 1)
        if cmd == "dumpxml":
            return (self.xml, "", 0) if self.xml else no
        if cmd in ("domuuid", "domname"):
            return ("web", "", 0) if self.xml or self.defined else no
        if cmd == "dominfo":
            return (f"Persistent: yes\nAutostart: {'enable' if self.autostart else 'disable'}\nManaged save: {self.saved}", "", 0)
        if cmd == "domstate":
            return self.state, "", 0
        if cmd == "shutdown":
            self.state = "shut off"
            return ok
        if cmd == "snapshot-list":
            return "\n".join(self.snapshots), "", 0
        if cmd == "snapshot-dumpxml":
            return self.snapshots[a[2]], "", 0
        if cmd == "snapshot-current":
            return (list(self.snapshots)[-1], "", 0) if self.snapshots else no
        if cmd == "snapshot-create":
            with open(a[2]) as f:
                self.redefined.append((f.read(), a[3:]))
            return ok
        if cmd == "pool-list":
            return ("pool" if self.pool else ""), "", 0
        if cmd == "pool-dumpxml":
            return f"<pool type='dir'><target><path>{self.pool}</path></target></pool>", "", 0
        if cmd == "net-list":
            return "\n".join(self.nets), "", 0
        if cmd == "domcapabilities":
            machine = a[a.index("--machine") + 1]
            if self.machines and machine not in self.machines:
                return "", f"unsupported machine {machine}", 1
            return "<domainCapabilities><path>/new/qemu</path></domainCapabilities>", "", 0
        if cmd == "define":
            if self.define_error:
                return "", self.define_error, 1
            with open(a[1]) as f:
                self.defined = f.read()
            return ok
        if cmd == "autostart":
            self.autostart = "--disable" not in a
            return ok
        if cmd == "start":
            self.state = "running"
            return ok
        if cmd == "pool-refresh":
            return ok
        raise AssertionError(f"unexpected virsh {a}")


class Base(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        self.dir = support.scratch("migrate-")
        self.src, self.pool = os.path.join(self.dir, "src"), os.path.join(self.dir, "pool")
        self.net = os.path.join(self.dir, "net")
        for d in (self.src, self.pool, self.net, os.path.join(self.net, "br0", "bridge")):
            os.makedirs(d, exist_ok=True)
        self.here, self.there = Virsh(), Virsh(pool=self.pool)
        self.info = {}
        real_lock = svc.JobLock
        for p in (mock.patch.object(vm, "STATE_DIR", os.path.join(self.dir, "state")),
                  mock.patch.object(vm, "NVRAM_DIR", os.path.join(self.dir, "nvram")),
                  mock.patch.object(vm, "TPM_DIR", os.path.join(self.dir, "swtpm")),
                  mock.patch.object(vm, "SYS_NET", self.net),
                  mock.patch.object(vm.platform, "machine", return_value="x86_64"),
                  mock.patch.object(vm, "start"),
                  mock.patch.object(svc, "JobLock", lambda n: real_lock(n, lock_dir=self.dir)),
                  mock.patch.object(kvm, "_run", self.run_cmd),
                  mock.patch.object(kvm, "_virsh", self.virsh)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.forget_lock)

    def forget_lock(self):
        if vm._busy:
            vm._busy.close()
            vm._busy = None

    def virsh(self, *a, **kw):
        """The server's threads are the other machine, the test's own is this one."""
        side = self.here if threading.current_thread() is threading.main_thread() else self.there
        return side(*a, **kw)

    def run_cmd(self, cmd, **kw):
        self.assertEqual(cmd[:2], ["qemu-img", "info"])
        return json.dumps(self.info.get(os.path.basename(cmd[-1]), {})), "", 0

    def file(self, name, data=b"x" * 100, size=None):
        path = os.path.join(self.src, name)
        with open(path, "wb") as f:
            f.write(data)
            if size:
                f.truncate(size)
        return path


class Describe(Base):
    def problems(self, xml, **kw):
        self.here = Virsh(xml, **kw)
        return vm.describe("web")

    def test_plain(self):
        path = self.file("a.img")
        d = self.problems(domain(disk(path), NIC))
        self.assertEqual((d["problems"], d["left"], d["autostart"]), ([], [], True))
        self.assertEqual([(f["role"], f["name"], f["size"]) for f in d["files"]], [("disk", "a.img", 100)])
        self.assertIn(("dumpxml", "web", "--inactive", "--security-info"), self.here.calls, "display passwords come along")

    def test_disks_that_cannot_move(self):
        block = "<disk type='block' device='disk'><source dev='/dev/sdb'/><target dev='vdb'/></disk>"
        self.assertIn("vdb", self.problems(domain(block))["problems"][0])
        path = self.file("a.img")
        self.assertIn("key", self.problems(domain(disk(path, more="<encryption format='luks'/>")))["problems"][0])
        self.info["a.img"] = {"backing-filename": "/base.img"}
        self.assertIn("builds on another", self.problems(domain(disk(path, fmt="qcow2")))["problems"][0])
        self.assertIn("can't be read", self.problems(domain(disk("/nonexistent/x.img")))["problems"][0])

    def test_image_format_is_never_guessed(self):
        with mock.patch.object(kvm, "_run", return_value=("{}", "", 0)) as run:
            self.problems(domain(disk(self.file("a.img"))))
        cmd = run.call_args[0][0]
        self.assertEqual(cmd[cmd.index("-f") + 1], "raw")

    def test_left_behind(self):
        dev = ("<hostdev mode='subsystem' type='pci'><source/></hostdev>"
               "<filesystem type='mount'><source dir='/srv/share'/><target dir='data'/></filesystem>"
               "<disk type='file' device='cdrom'><source file='/iso/x.iso'/><target dev='sda'/></disk>")
        d = self.problems(domain(disk(self.file("a.img")), dev))
        self.assertEqual(len(d["left"]), 2)
        self.assertIn("/srv/share", d["left"][1])
        for gone in ("hostdev", "/srv/share", "x.iso"):
            self.assertNotIn(gone, d["xml"])
        self.assertIn('device="cdrom"', d["xml"], "the drive stays, empty")

    def test_external_snapshot_and_saved_state(self):
        snap = "<domainsnapshot><name>s1</name><disks><disk name='vda' snapshot='external'/></disks></domainsnapshot>"
        d = self.problems(domain(disk(self.file("a.img"))), snapshots={"s1": snap})
        self.assertIn("s1", d["problems"][0])
        self.here = Virsh(domain(disk(self.file("a.img"))))
        self.here.saved = "yes"
        self.assertIn("saved", vm.describe("web")["problems"][0])


class Examine(Base):
    def payload(self, xml=None, **over):
        return {"vm": "web", "uuid": UUID, "xml": xml or domain(devices=NIC), "files": [], "snapshots": [], "current": "",
                "pool": "pool", "nics": {}, "new_machine": False, **over}

    def examine(self, final=True, there=None, **over):
        self.here = there or Virsh(pool=self.pool)
        return vm.examine(self.payload(**over), final)

    def test_fits(self):
        r = self.examine()
        self.assertEqual((r["problems"], r["machine"]), ([], None))
        self.assertEqual(r["nics"], [{"key": "network:default", "ok": True}])
        self.assertEqual(r["networks"], ["network:default", "bridge:br0"])

    def test_already_there(self):
        self.assertIn("already", self.examine(there=Virsh(domain(), pool=self.pool))["problems"][0])

    def test_other_processor(self):
        r = self.examine(xml=domain().replace("x86_64", "aarch64"))
        self.assertIn("processor", r["problems"][0])

    def test_machine_type(self):
        def there():
            return Virsh(pool=self.pool, machines=("q35",))
        xml = domain(machine="pc-q35-noble")
        self.assertEqual(self.examine(final=False, there=there(), xml=xml)["problems"], [])
        self.assertIn("pc-q35-noble", self.examine(there=there(), xml=xml)["problems"][0])
        r = self.examine(there=there(), xml=xml, new_machine=True)
        self.assertEqual((r["problems"], r["machine"]), ([], {"from": "pc-q35-noble", "to": "q35"}))
        self.assertIn("unsupported", self.examine(there=Virsh(pool=self.pool, machines=("none",)))["problems"][0])

    def test_networks(self):
        def there():
            return Virsh(pool=self.pool, nets=("lan",))
        self.assertEqual(self.examine(final=False, there=there())["nics"], [{"key": "network:default", "ok": False}])
        self.assertIn("default", self.examine(there=there())["problems"][0])
        self.assertIn("gone", self.examine(there=there(), nics={"network:default": "network:gone"})["problems"][0])
        self.assertEqual(self.examine(there=there(), nics={"network:default": "bridge:br0"})["problems"], [])

    def test_pool_and_space(self):
        self.assertIn("folder", self.examine(there=Virsh())["problems"][0])
        self.assertIn("pool", self.examine(pool="other")["problems"][0])
        big = {"role": "disk", "name": "a", "path": "/a", "size": 1 << 60, "used": 1 << 60, "sig": "s", "format": "raw"}
        self.assertIn("space", self.examine(files=[big])["problems"][0])

    def test_firmware(self):
        r = self.examine(xml=domain(os_more="<loader type='pflash'>/nonexistent/CODE.fd</loader>"))
        self.assertIn("firmware", r["problems"][0])

    def test_refuses_what_is_not_a_vm(self):
        ok = {"role": "tpm", "name": "tpm2/tpm2-00.permall", "path": "/x", "size": 1, "used": 1, "sig": "s"}
        self.examine(files=[ok])
        for over in ({"xml": "<domain"}, {"xml": "<x/>"}, {"uuid": "../../etc"}, {"vm": "other"}, {"files": [{}]},
                     {"snapshots": None}, {"files": [{**ok, "name": "../../../etc/passwd"}]},
                     {"files": [{**ok, "name": "tpm2/.."}]}, {"files": [{**ok, "size": -1}]},
                     {"files": [{**ok, "size": 1 << 40}]}, {"files": [{**ok, "role": "disk", "format": "raw,x=y"}]}):
            with self.assertRaises(ValueError, msg=over):
                self.examine(**over)

    def test_disk_names(self):
        f = {"name": "a.img", "dev": "vda", "format": "raw"}
        self.assertEqual(vm._disk_name(f, "web"), "a.img")
        self.assertEqual(vm._disk_name({**f, "name": "../a"}, "web"), "web-vda.raw")
        self.assertEqual(vm._disk_name({**f, "name": ".x", "dev": "../"}, "web"), "web-disk.raw")


class Rewrite(unittest.TestCase):
    def test_fitted(self):
        root = kvm._parse_xml(domain(
            disk("/a/a.img"), "<interface type='bridge'><mac address='52:54:00:00:00:02'/><source bridge='br9'/>"
            "<virtualport type='openvswitch'/></interface><graphics type='vnc' passwd='pw' listen='10.0.0.9'>"
            "<listen type='address' address='10.0.0.9'/></graphics>",
            "<nvram template='/nonexistent/VARS.fd'>/n/web.fd</nvram>"))
        vm.rewrite(root, {"/a/a.img": "/b/a.img", "/n/web.fd": "/m/web.fd"}, {"bridge:br9": "network:lan"},
                   "/new/qemu", {"from": "pc-q35-9.2", "to": "q35"})
        xml = vm._text(root)
        for want in ("/b/a.img", "/m/web.fd", 'network="lan"', "/new/qemu", 'machine="q35"', 'passwd="pw"',
                     "52:54:00:00:00:02", 'address="127.0.0.1"'):
            self.assertIn(want, xml)
        for gone in ("/a/a.img", "br9", "openvswitch", "10.0.0.9", "/nonexistent"):
            self.assertNotIn(gone, xml)


class Sessions(SecureCookieSessionInterface):
    """As app.py's: a signed request is logged in for itself alone."""
    def open_session(self, app, request):
        user = systems.signed_user(request.environ)
        return self.session_class({"username": user}) if user else super().open_session(app, request)

    def save_session(self, app, session, response):
        from flask import request
        if not systems.signed_user(request.environ):
            super().save_session(app, session, response)


class Quiet(WSGIRequestHandler):
    def log(self, *args):
        pass


class Move(Base):
    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(systems, "get_config", return_value=SimpleNamespace(allowed_group="thothnas")),
                  mock.patch.object(systems, "is_user_in_group", side_effect=lambda u, g: u == "alice"),
                  mock.patch.object(vm, "CHUNK", MB)):
            p.start()
            self.addCleanup(p.stop)
        support.clear("systems", "system_peers")
        app = support.make_app((kvm.kvm_bp, "/kvm"), (systems.systems_bp, "/systems"))
        app.session_interface = Sessions()
        self.reply = lambda path: None      # a test can answer in the other server's place

        @app.before_request
        def interfere():
            from flask import request
            return self.reply(request.full_path) if systems.signed_user(request.environ) else None
        app.wsgi_app = systems.SignedRequests(app.wsgi_app)
        srv = make_server("127.0.0.1", 0, app, threaded=True, request_handler=Quiet)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        with db.get_db() as conn:
            peer = conn.execute("INSERT INTO system_peers (name, key) VALUES ('nas-a', ?)", ("k" * 64,)).lastrowid
            self.node = conn.execute("INSERT INTO systems (name, url, peer_id, key) VALUES ('nas-b', ?, ?, ?)",
                                     (f"http://127.0.0.1:{srv.server_port}", peer, "k" * 64)).lastrowid
        svc.save_settings(systems.PREFIX, {"run_others": True})
        self.c = support.client(app, "alice")
        # A sparse disk of a few pieces: data, a hole, data, and a hole at the end
        self.data = os.urandom(MB + 5) + bytes(2 * MB) + os.urandom(MB)
        self.path = self.file("web.img", self.data, size=6 * MB)
        self.data += bytes(6 * MB - len(self.data))
        self.nvram = self.file("web_VARS.fd", b"vars")
        self.xml = domain(disk(self.path), NIC + "<tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>",
                          f"<nvram>{self.nvram}</nvram>")
        snap = f"<domainsnapshot><name>s1</name><disks><disk name='vda' snapshot='internal'/></disks>{self.xml}</domainsnapshot>"
        self.here = Virsh(self.xml, snapshots={"s1": snap})
        tpm = os.path.join(vm.TPM_DIR, UUID, "tpm2")
        os.makedirs(tpm)
        with open(os.path.join(tpm, "tpm2-00.permall"), "wb") as f:
            f.write(b"tpm")

    def move(self, expect=200, **over):
        with support.InlineTasks(vm) as t, mock.patch.object(vm.time, "sleep"):
            r = self.c.post("/kvm/api/vms/web/migrate", json={"system": self.node, "pool": "pool", **over})
            self.assertEqual(r.status_code, expect, r.get_json())
            return t.last if expect == 200 else r.get_json()["error"]

    def pool_files(self):
        return sorted(os.listdir(self.pool))

    def test_whole_move(self):
        r = self.c.post("/kvm/api/vms/web/migrate/check", json={"system": self.node}).get_json()
        self.assertEqual((r["problems"], r["disks"], r["snapshots"], r["https"]), ([], 1, 1, False), r)
        sent = []
        self.reply = lambda path: sent.append(path)
        t = self.move(start=True)
        self.assertEqual(t.rc, 0, t.text())
        self.assertEqual(self.pool_files(), ["web.img"])
        new = os.path.join(self.pool, "web.img")
        with open(new, "rb") as f:
            self.assertEqual(f.read(), self.data)
        self.assertEqual(os.stat(new).st_mode & 0o777, 0o600)
        offsets = [int(m[1]) for p in sent if (m := re.search(r"chunk\?file=0&offset=(\d+)", p))]
        self.assertLess(len(offsets), 6, "the holes aren't sent")
        self.assertIn(new, self.there.defined)
        self.assertIn("/new/qemu", self.there.defined)
        self.assertIn(os.path.join(vm.NVRAM_DIR, "web_VARS.fd"), self.there.defined)
        with open(os.path.join(vm.NVRAM_DIR, "web_VARS.fd"), "rb") as f:
            self.assertEqual(f.read(), b"vars")
        with open(os.path.join(vm.TPM_DIR, UUID, "tpm2", "tpm2-00.permall"), "rb") as f:
            self.assertEqual(f.read(), b"tpm")
        xml, args = self.there.redefined[0]
        self.assertIn(new, xml, "the snapshot's own definition is fitted too")
        self.assertEqual(args, ("--redefine", "--current"))
        self.assertEqual((self.there.autostart, self.there.state), (True, "running"))
        self.assertFalse(self.here.autostart, "the original doesn't start by itself any more")
        self.assertTrue(os.path.exists(self.path), "the original is kept")
        left = vm._moves()
        self.assertEqual([m["files"] for m in left], [[]])
        self.assertNotIn("xml", left[0], "the definition (display passwords) isn't kept")

    def test_running(self):
        self.here.state = "running"
        self.assertIn("shut the VM down", self.move(expect=409))
        self.assertEqual(self.move(shutdown=True).rc, 0)
        self.assertIn(("shutdown", "web"), self.here.calls)

    def test_a_disk_name_already_taken(self):
        with open(os.path.join(self.pool, "web.img"), "w") as f:
            f.write("someone else's")
        self.assertEqual(self.move().rc, 0)
        self.assertEqual(self.pool_files(), ["web-1.img", "web.img"])
        self.assertIn("web-1.img", self.there.defined)

    def test_lost_connection(self):
        """A piece whose reply is lost is sent again, and so is finish."""
        failed = []

        def reply(path):
            step = "chunk" if "/chunk" in path else "finish" if "/finish" in path else ""
            if step and failed.count(step) < 2:
                failed.append(step)
                return {"error": "restarting"}, 503
        self.reply = reply
        t = self.move()
        self.assertEqual((t.rc, failed), (0, ["chunk"] * 2 + ["finish"] * 2), t.text())

    def fail_after_first_piece(self):
        self.reply = lambda path: ({"error": "disk trouble"}, 500) if re.search(r"offset=[1-9]", path) else None
        t = self.move()
        self.reply = lambda path: None
        self.assertEqual(t.rc, 1)
        self.assertIn("disk trouble", t.text())
        self.assertTrue(self.here.autostart, "nothing changed here")
        self.assertIsNone(self.there.defined)

    def test_second_try_goes_on(self):
        self.fail_after_first_piece()
        part = self.pool_files()
        self.assertEqual(len(part), 1)
        sent = []
        self.reply = lambda path: sent.append(path)
        t = self.move()
        self.assertEqual(t.rc, 0, t.text())
        self.assertFalse([p for p in sent if "file=0&offset=0" in p], "the first piece isn't sent again")
        with open(os.path.join(self.pool, "web.img"), "rb") as f:
            self.assertEqual(f.read(), self.data)
        self.assertEqual(self.pool_files(), ["web.img"])

    def test_second_try_after_a_change_starts_over(self):
        self.fail_after_first_piece()
        with open(self.path, "r+b") as f:
            f.write(b"changed")
        os.utime(self.path, ns=(1, 1))
        self.assertEqual(self.move().rc, 0)
        self.assertEqual(self.pool_files(), ["web.img"], "the old part is gone")
        with open(os.path.join(self.pool, "web.img"), "rb") as f:
            self.assertEqual(f.read(7), b"changed")

    def test_stopped(self):
        def reply(path):
            if "/chunk" in path:
                for t in tasks._tasks.values():
                    t.cancelled = True
        self.reply = reply
        self.assertEqual(self.move().rc, 130)
        self.assertEqual((self.pool_files(), os.listdir(vm.STATE_DIR)), ([], []), "nothing is left there")

    def test_started_meanwhile(self):
        def reply(path):
            if "/chunk" in path:
                self.here.state = "running"
        self.reply = reply
        t = self.move()
        self.assertEqual(t.rc, 1)
        self.assertIn("was started", t.text())
        self.assertIsNone(self.there.defined)

    def test_libvirt_refuses(self):
        """All is put back there, and a second try only has to define it."""
        self.there.define_error = "bad XML"
        with self.assertLogs("modules.vmmigrate"):
            t = self.move()
        self.assertEqual(t.rc, 1)
        self.assertIn("bad XML", t.text())
        self.assertTrue(self.pool_files()[0].startswith(".thothnas-move-"))
        self.assertEqual(os.listdir(vm.NVRAM_DIR), [])
        self.there.define_error = ""
        # Both servers share a TPM folder in this test, and putting back removed it
        self.assertEqual(self.move().rc, 0)
        self.assertEqual(self.pool_files(), ["web.img"])

    def test_left_behind_needs_a_yes(self):
        self.here.xml = self.xml.replace("<emulator>", "<hostdev type='usb'/><emulator>", 1)
        self.assertIn("USB", self.move(expect=409))
        self.assertEqual(self.move(leave=True).rc, 0)

    def test_turned_off_or_no_system(self):
        self.assertIn("choose", self.move(expect=400, system="x"))
        self.move(expect=400, system=99999)
        svc.save_settings(systems.PREFIX, {"run_others": False})
        self.move(expect=400)
        self.assertEqual(self.c.get("/kvm/api/migrate/targets").get_json(), {"on": False, "systems": []})

    def test_older_thothnas(self):
        self.reply = lambda path: ("no such page", 404)
        r = self.c.post("/kvm/api/vms/web/migrate/check", json={"system": self.node})
        self.assertEqual(r.status_code, 502)
        self.assertIn("older ThothNAS", r.get_json()["error"])

    def test_pieces_are_checked(self):
        self.fail_after_first_piece()
        mid = vm._moves()[0]["id"]
        url = f"/kvm/api/migrate/{mid}/chunk"
        self.assertEqual(self.c.post(f"{url}?file=9&offset=0").status_code, 400)
        self.assertEqual(self.c.post(f"{url}?file=0&offset=-1").status_code, 400)
        self.assertEqual(self.c.post(f"{url}?file=0&offset={6 * MB}", data=b"x").status_code, 400)
        self.assertEqual(self.c.post(f"{url}?file=0&offset=0", data=bytes(MB + 1)).status_code, 413)
        self.assertEqual(self.c.post("/kvm/api/migrate/..%2Fx/chunk?file=0&offset=0").status_code, 404)
        self.assertEqual(self.c.post(f"/kvm/api/migrate/{mid}/finish").status_code, 409)

    def test_abandoned_copies_are_removed(self):
        self.fail_after_first_piece()
        now = vm.time.time()
        self.assertTrue(vm._tidy(now + 60))
        self.assertIsNotNone(vm._busy, "the NAS stays on while a copy arrives")
        self.assertTrue(vm._tidy(now + vm.QUIET + 60))
        self.assertIsNone(vm._busy)
        self.assertEqual(len(self.pool_files()), 1)
        self.assertFalse(vm._tidy(now + vm.KEEP + 60))
        self.assertEqual((self.pool_files(), os.listdir(vm.STATE_DIR)), ([], []))


if __name__ == "__main__":
    unittest.main()
