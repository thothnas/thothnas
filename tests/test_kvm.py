#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for KVM (modules/kvm.py): the virt-install arguments for a new
VM (Windows, UEFI and Secure Boot, ARM, discs, network, TPM), values kept
inside virt-install's option strings, what a VM name, a clone and a backup
job may be, the backup command, and helpers (memory sizes, virsh output,
libvirt XML namespaces, screenshot thumbnails), and libvirtd's drop-ins
for starting at boot (waiting for the pools' mounts, the start delay). virsh and virt-install are
faked. Runs without root:

    python3 tests/test_kvm.py
"""

import os
import socket
import struct
import threading
import time
import unittest
import zlib
import xml.etree.ElementTree as ET
from unittest import mock

import support

import simple_websocket  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

import auth  # noqa: E402
from modules import kvm  # noqa: E402


def install_args(**over):
    a = dict(name="vm1", vcpus=2, memory_mib=2048, os_variant="debian12", cpu_mode="host-passthrough",
             disk_path="/srv/vm/vm1.qcow2", disk_bus="virtio", iso_paths=[], net_type="network", network="default",
             net_model="virtio", uefi=False, secure_boot=False, tpm=False, graphics="vnc")
    a.update(over)
    return a


def opt(args, flag):
    """The values given to flag, in order."""
    return [args[i + 1] for i, a in enumerate(args) if a == flag]


class VirtInstall(unittest.TestCase):
    def build(self, arch="x86_64", **over):
        with mock.patch.object(kvm, "_ARCH", arch):
            return kvm._virt_install_args(**install_args(**over))

    def test_linux(self):
        args = self.build()
        self.assertEqual(args[:5], ["virt-install", "--connect", "qemu:///system", "--print-xml", "--install"])
        self.assertEqual(opt(args, "--name"), ["vm1"])
        self.assertEqual(opt(args, "--machine"), ["q35"])
        self.assertEqual(opt(args, "--vcpus"), ["2"])
        self.assertEqual(opt(args, "--clock"), ["offset=utc"])
        self.assertEqual(opt(args, "--cpu"), ["mode=host-passthrough,check=none,migratable=off"])
        self.assertEqual(opt(args, "--boot"), ["hd,cdrom,network"])
        self.assertEqual(opt(args, "--disk"), ['path="/srv/vm/vm1.qcow2",device=disk,bus="virtio",cache=none,io=native'])
        self.assertEqual(opt(args, "--network"), ['network="default",model="virtio"'])
        self.assertEqual(opt(args, "--graphics"), ["vnc,listen=127.0.0.1"], "reached only through ThothNAS")
        self.assertEqual(opt(args, "--tpm"), ["none"])
        self.assertEqual(opt(args, "--sound"), ["none"])

    def test_windows(self):
        args = self.build(os_variant="win11", vcpus=4, tpm=True, uefi=True, secure_boot=True,
                          iso_paths=["/iso/win.iso", "/iso/virtio-win.iso"])
        self.assertEqual(opt(args, "--vcpus"), ["4,sockets=1,cores=4,threads=1"], "Windows licenses count sockets")
        self.assertEqual(opt(args, "--clock"), ["offset=localtime"])
        self.assertIn("uefi,firmware.feature0.name=secure-boot", opt(args, "--boot")[0])
        self.assertEqual(opt(args, "--features"), ["smm.state=on"])
        self.assertEqual(opt(args, "--tpm"), ["backend.type=emulator,backend.version=2.0,model=tpm-crb"])
        cdroms = [d for d in opt(args, "--disk") if "device=cdrom" in d]
        self.assertEqual(cdroms, ['path="/iso/win.iso",device=cdrom,bus=sata,readonly=on',
                                  'path="/iso/virtio-win.iso",device=cdrom,bus=sata,readonly=on'])

    def test_arm(self):
        args = self.build(arch="aarch64", iso_paths=["/iso/d.iso"], tpm=True)
        self.assertEqual(opt(args, "--machine"), ["virt"])
        self.assertTrue(opt(args, "--boot")[0].endswith(",uefi"), "ARM boots with UEFI")
        self.assertIn("bus=scsi", [d for d in opt(args, "--disk") if "cdrom" in d][0])
        self.assertEqual(opt(args, "--controller"), ["type=scsi,model=virtio-scsi"])
        self.assertIn("model=tpm-tis", opt(args, "--tpm")[0])

    def test_bridge_and_no_graphics(self):
        args = self.build(net_type="bridge", network="br0", graphics="none", cpu_mode="host-model", disk_path="")
        self.assertEqual(opt(args, "--network"), ['bridge="br0",model="virtio"'])
        self.assertEqual(opt(args, "--graphics"), ["none"])
        self.assertEqual(opt(args, "--cpu"), ["mode=host-model,check=none"])
        self.assertEqual(opt(args, "--disk"), [], "no disk")
        self.assertEqual(opt(self.build(graphics="anything"), "--graphics"), ["none"])

    def test_values_stay_inside_their_option(self):
        """virt-install splits option strings on commas: a value can't add options."""
        self.assertEqual(kvm._vopt('a,b'), '"a,b"')
        self.assertEqual(kvm._vopt('a"b\\c'), '"a\\"b\\\\c"')
        args = self.build(disk_path="/srv/vm/x.qcow2,device=cdrom", network='default",model=e1000')
        self.assertTrue(opt(args, "--disk")[0].startswith('path="/srv/vm/x.qcow2,device=cdrom",device=disk'))
        self.assertTrue(opt(args, "--network")[0].startswith('network="default\\",model=e1000",'))


class CreateVm(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        self.virsh = []
        for p in (mock.patch.object(kvm, "_run", return_value=("<domain/>", "", 0)),
                  mock.patch.object(kvm, "_define", return_value=("defined", "", 0)),
                  mock.patch.object(kvm, "_virsh", side_effect=lambda *a, **kw: self.virsh.append(a) or
                                    ("/srv/pool/vm1.qcow2\n", "", 0)),
                  mock.patch.object(kvm.os.path, "exists", side_effect=lambda p: p == "/dev/kvm"),
                  mock.patch.object(kvm.shutil, "which", return_value=None)):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((kvm.kvm_bp, "/kvm")))

    def create(self, **d):
        return self.c.post("/kvm/api/vms", json={"name": "vm1", **d})

    def test_created(self):
        r = self.create(disk_pool="default", disk_size=20, memory=4, start=True, autostart=True)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertIn(("vol-create-as", "default", "vm1.qcow2", "20G", "--format", "qcow2"), self.virsh)
        self.assertIn(("autostart", "vm1"), self.virsh)
        self.assertIn(("start", "vm1"), self.virsh)
        args = kvm._run.call_args.args[0]
        self.assertEqual(opt(args, "--memory"), ["4096"])
        self.assertIn('path="/srv/pool/vm1.qcow2"', opt(args, "--disk")[0])

    def test_refused(self):
        cases = {
            "no name": ({"name": " "}, "name required"),
            "option": ({"name": "-vm"}, "VM name"),
            "slash": ({"name": "a/b"}, "VM name"),
            "line": ({"name": "vm\nx"}, "VM name"),
            "cpus": ({"vcpus": "lots"}, "are numbers"),
            "memory": ({"memory": 0}, "at least 1"),
            "disk": ({"disk_size": -5}, "at least 1"),
            "cpu model": ({"cpu_mode": "pentium"}, "unknown CPU model"),
            "os": ({"os": "debian 12"}, "invalid OS variant"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what):
                r = self.create(**d)
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        self.assertEqual(self.virsh, [])

    def test_failed_definition_removes_its_disk(self):
        with mock.patch.object(kvm, "_define", return_value=("", "error: invalid XML", 1)):
            r = self.create(disk_pool="default")
        self.assertFalse(r.get_json()["ok"])
        self.assertIn("invalid XML", r.get_json()["stderr"])
        self.assertIn(("vol-delete", "vm1.qcow2", "--pool", "default"), self.virsh)

    def test_without_kvm_the_cpu_is_emulated(self):
        with mock.patch.object(kvm.os.path, "exists", return_value=False):
            self.create()
        self.assertEqual(opt(kvm._run.call_args.args[0], "--cpu"), ["mode=maximum,check=none"])

    def test_clone_and_commands(self):
        with mock.patch.object(kvm, "start_command", return_value="t") as start:
            self.assertEqual(self.c.post("/kvm/api/vms/vm1/clone", json={"newname": "-x"}).status_code, 400)
            self.assertEqual(self.c.post("/kvm/api/vms/vm1/clone", json={}).status_code, 400)
            self.assertEqual(self.c.post("/kvm/api/vms/vm1/clone", json={"newname": "vm2"}).status_code, 200)
            self.assertEqual(start.call_args.args[1], ["virt-clone", "--original", "vm1", "--name", "vm2",
                                                       "--auto-clone"])
            self.c.post("/kvm/api/vms/vm1/clone", json={"newname": "vm3", "linked": True})
            self.assertEqual(start.call_args.args[1][1:], ["-c", "vm3", "-v", "vm1"])
        self.assertEqual(self.c.post("/kvm/api/vms/vm1/command", json={"command": "explode"}).status_code, 400)

    def test_appliance_values(self):
        """The installers are shell scripts that put these in paths and in a
        trap: a quote or a slash in one is refused before they run."""
        good = {"pool": "default", "nettype": "bridge", "netname": "br0", "vmname": "haos",
                "version": "16.3", "memory": "4096", "vcpus": "2"}
        with mock.patch.object(kvm, "start_command", return_value="t") as start:
            r = self.c.post("/kvm/api/appliances/homeassistant", json=good)
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertEqual(start.call_args.args[1][1:], ["default", "bridge", "br0", "haos", "16.3", "4096", "2"])
            cases = {
                "quote": ({"vmname": "x'; touch /tmp/p; '"}, "VM name"),
                "path": ({"vmname": "../../etc/x"}, "VM name"),
                "option": ({"pool": "-x"}, "pool"),
                "net type": ({"nettype": "direct"}, "network type"),
                "network": ({"netname": "br0 x"}, "network"),
                "version": ({"version": "1.0;id"}, "version"),
                "memory": ({"memory": "4G"}, "memory"),
                "missing": ({"vmname": ""}, "required"),
            }
            for what, (over, why) in cases.items():
                with self.subTest(what):
                    r = self.c.post("/kvm/api/appliances/homeassistant", json={**good, **over})
                    self.assertEqual(r.status_code, 400)
                    self.assertIn(why, r.get_json()["error"])
            self.assertEqual(start.call_count, 1)


class Backups(unittest.TestCase):
    def setUp(self):
        support.clear("kvm_backups")
        support.installed(self)
        p = mock.patch.object(kvm, "sync_cron")
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((kvm.kvm_bp, "/kvm")))

    def test_command(self):
        self.assertEqual(kvm._backup_cmd("vm1", "/srv/b"), [os.path.join(kvm.BIN_DIR, "tn-backup-vm"), "-v", "vm1",
                                                            "-d", "/srv/b"])
        cmd = kvm._backup_cmd("vm1", "/srv/b", keep="3", incremental=True, full_interval=7, compression=True,
                              poweroff=True, samefmt=True, email="onerror")
        self.assertEqual(cmd[5:], ["-k", "3", "-i", "-F", "7", "-c", "-p", "-s", "-e", "onerror"])
        self.assertNotIn("-F", kvm._backup_cmd("vm1", "/b", full_interval=7), "only with incremental")
        self.assertNotIn("-e", kvm._backup_cmd("vm1", "/b", email="never"))

    def test_jobs(self):
        job = {"name": "nightly", "vm_name": "vm1", "backup_path": "/srv/backups", "cron": "0 2 * * *",
               "keep_count": 3}
        self.assertEqual(self.c.post("/kvm/api/backups", json=job).status_code, 200)
        row = self.c.get("/kvm/api/backups").get_json()[0]
        self.assertEqual(kvm.backup_job_cmd(row)[1:5], ["-v", "vm1", "-d", "/srv/backups"])
        cases = {
            "missing": ({"backup_path": ""}, "required"),
            "relative": ({"backup_path": "backups"}, "absolute path"),
            "line": ({"backup_path": "/srv/b\n-x"}, "absolute path"),
            "vm": ({"vm_name": "-x"}, "VM name"),
            "cron": ({"cron": "nightly"}, "cron"),
            "keep": ({"keep_count": "all"}, "are numbers"),
            "negative": ({"full_interval": -1}, "negative"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what):
                r = self.c.post("/kvm/api/backups", json={**job, **over})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        with mock.patch.object(kvm.svc, "backup_dest_error", return_value="kept in memory"):
            self.assertIn("in memory", self.c.post("/kvm/api/backups", json=job).get_json()["error"])


class Helpers(unittest.TestCase):
    def test_memory(self):
        self.assertEqual(kvm._fmt_mem("4194304 KiB"), "4.0 GiB")
        self.assertEqual(kvm._fmt_mem("524288"), "512 MiB")
        self.assertEqual(kvm._fmt_mem("512 KiB"), "512 KiB")
        self.assertEqual(kvm._fmt_mem("unknown"), "unknown")

    def test_kv(self):
        self.assertEqual(kvm._kv("Name:   vm1\nState:  running\nUUID: a:b:c\nno colon"),
                         {"Name": "vm1", "State": "running", "UUID": "a:b:c"})

    def test_namespaces_survive(self):
        xml = ('<domain type="kvm" xmlns:qemu="http://libvirt.org/schemas/domain/qemu/1.0"><name>vm1</name>'
               '<qemu:commandline><qemu:arg value="-x"/></qemu:commandline></domain>')
        root = kvm._parse_xml(xml)
        out = kvm.ET.tostring(root, encoding="unicode")
        self.assertIn("<qemu:commandline>", out)
        self.assertNotIn("ns0:", out)

    def test_next_disk_name(self):
        d = support.scratch("disks-")
        open(os.path.join(d, "vm1-disk1.qcow2"), "w").close()
        self.assertEqual(kvm._next_disk_name("vm1", d, "qcow2"), "vm1-disk2.qcow2")
        self.assertEqual(kvm._next_disk_name("vm1", d, "raw"), "vm1-disk1.raw")


class StartAtBoot(unittest.TestCase):
    """libvirtd's drop-ins, written to a scratch folder from scratch pool files."""

    def setUp(self):
        support.installed(self)
        root = support.scratch("libvirtd-")
        self.storage = os.path.join(root, "storage")
        self.dropins = os.path.join(root, "libvirtd.service.d")
        os.makedirs(self.storage)
        libvirtd = os.path.join(root, "libvirtd")
        open(libvirtd, "w").close()
        self.reloads = []
        for p in (mock.patch.object(kvm, "STORAGE_DIR", self.storage),
                  mock.patch.object(kvm, "LIBVIRTD", libvirtd),
                  mock.patch.object(kvm, "POOL_DROPIN", os.path.join(self.dropins, "thothnas-wait-pools.conf")),
                  mock.patch.object(kvm, "DELAY_DROPIN", os.path.join(self.dropins, "thothnas-start-delay.conf")),
                  mock.patch.object(kvm.svc, "systemctl", side_effect=lambda *a, **kw: self.reloads.append(a) or 0),
                  # Fails the test if anything asks libvirtd
                  mock.patch.object(kvm, "_virsh", side_effect=AssertionError("virsh called"))):
            p.start()
            self.addCleanup(p.stop)
        self.c = support.client(support.make_app((kvm.kvm_bp, "/kvm")))
        kvm.svc.save_settings(kvm.PREFIX, {"startdelay": "0"})

    def pool(self, name, ptype, path):
        with open(os.path.join(self.storage, f"{name}.xml"), "w") as f:
            f.write(f"<pool type='{ptype}'><name>{name}</name><target><path>{path}</path></target></pool>")

    def read(self, which):
        try:
            with open(os.path.join(self.dropins, f"thothnas-{which}.conf")) as f:
                return f.read()
        except FileNotFoundError:
            return None

    def test_waits_for_folder_pools_only(self):
        self.pool("vms", "dir", "/srv/disk1/vms/")
        self.pool("odd", "dir", "/srv/my disk/100%")
        self.pool("tank", "zfs", "/dev/zvol/tank")
        self.pool("lvm", "logical", "/dev/vg0")
        with open(os.path.join(self.storage, "broken.xml"), "w") as f:
            f.write("<pool")
        self.assertEqual(kvm.sync_dropins(), 0)
        text = self.read("wait-pools")
        self.assertIn("[Unit]\n", text)
        self.assertIn('WantsMountsFor="/srv/disk1/vms"\n', text)
        # spaces kept inside quotes, % not taken for a specifier
        self.assertIn('WantsMountsFor="/srv/my disk/100%%"\n', text)
        self.assertNotIn("/dev/", text)
        self.assertIsNone(self.read("start-delay"))
        self.assertEqual(self.reloads, [("daemon-reload",)])
        # nothing changed: no reload
        kvm.sync_dropins()
        self.assertEqual(len(self.reloads), 1)

    def test_last_pool_gone_removes_the_file(self):
        self.pool("vms", "dir", "/srv/disk1/vms")
        kvm.sync_dropins()
        os.remove(os.path.join(self.storage, "vms.xml"))
        kvm.sync_dropins()
        self.assertIsNone(self.read("wait-pools"))
        self.assertEqual(len(self.reloads), 2)

    def test_without_libvirt_nothing_written(self):
        self.pool("vms", "dir", "/srv/disk1/vms")
        with mock.patch.object(kvm, "LIBVIRTD", "/nonexistent/libvirtd"):
            kvm.sync_dropins()
        self.assertIsNone(self.read("wait-pools"))
        self.assertEqual(self.reloads, [])

    def test_start_delay(self):
        r = self.c.put("/kvm/api/startup", json={"startdelay": "120"})
        self.assertEqual(r.status_code, 200, r.get_json())
        text = self.read("start-delay")
        # counted from boot, $ doubled for systemd, the start timeout grown with it
        self.assertIn("ExecStartPre=/bin/sh -c 'left=$$((120 - $$(cut -d. -f1 /proc/uptime)));", text)
        self.assertIn("TimeoutStartSec=210\n", text)
        self.assertEqual(self.c.get("/kvm/api/startup").get_json()["startdelay"], 120)
        self.c.put("/kvm/api/startup", json={"startdelay": 0})
        self.assertIsNone(self.read("start-delay"))

    def test_start_delay_refused(self):
        for bad in (-1, 3601, "soon", None, 1.5, "1.5", True):
            r = self.c.put("/kvm/api/startup", json={"startdelay": bad})
            self.assertEqual(r.status_code, 400, bad)
            self.assertIsNone(self.read("start-delay"))

    def test_state(self):
        self.pool("vms", "dir", "/srv/disk1/vms")
        self.assertEqual(self.c.get("/kvm/api/startup").get_json(), {"startdelay": 0, "pools": ["/srv/disk1/vms"]})


class Thumbnails(unittest.TestCase):
    def ppm(self, w, h, header=None):
        pixels = bytes((x * 255 // max(1, w - 1)) if c == 0 else 0 for y in range(h) for x in range(w) for c in range(3))
        return (header or f"P6\n# a comment\n{w} {h}\n255\n".encode()) + pixels

    def decode(self, png):
        """(width, height, rows) of an uncompressed-filter PNG made by _png."""
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        pos, chunks = 8, {}
        while pos < len(png):
            n = struct.unpack(">I", png[pos:pos + 4])[0]
            kind, data = png[pos + 4:pos + 8], png[pos + 8:pos + 8 + n]
            self.assertEqual(struct.unpack(">I", png[pos + 8 + n:pos + 12 + n])[0], zlib.crc32(kind + data))
            chunks[kind] = chunks.get(kind, b"") + data
            pos += 12 + n
        w, h = struct.unpack(">II", chunks[b"IHDR"][:8])
        raw = zlib.decompress(chunks[b"IDAT"])
        return w, h, [raw[i * (w * 3 + 1) + 1:(i + 1) * (w * 3 + 1)] for i in range(h)]

    def test_scaled(self):
        w, h, rows = self.decode(kvm._ppm_thumbnail(self.ppm(640, 480), width=320))
        self.assertEqual((w, h), (320, 240))
        self.assertEqual(rows[0][0], 0, "left edge dark")
        self.assertGreater(rows[0][-3], 250, "right edge red")

    def test_small_kept(self):
        w, h, _ = self.decode(kvm._ppm_thumbnail(self.ppm(100, 50), width=320))
        self.assertEqual((w, h), (100, 50))

    def test_bad(self):
        for data in (b"P5\n2 2\n255\n" + b"\0" * 4, b"P6\n2 2\n65535\n" + b"\0" * 24, b"P6\n4 4\n255\n" + b"\0" * 10,
                     b"garbage", b"P6\n0 0\n255\n"):
            with self.subTest(data[:12]), self.assertRaises(ValueError):
                kvm._ppm_thumbnail(data)


def domain(port, gtype="vnc", listen="0.0.0.0"):
    return ET.fromstring(f"<domain><devices><graphics type='{gtype}' port='{port}' listen='{listen}'/>"
                         f"</devices></domain>")


class Display:
    """A VM's display: says hello like a VNC server, then echoes."""

    def __init__(self):
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.conns = []
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self.conns.append(c)
            threading.Thread(target=self.echo, args=(c,), daemon=True).start()

    def echo(self, c):
        c.sendall(b"RFB 003.008\n")
        try:
            while data := c.recv(65536):
                c.sendall(b"echo:" + data)
        except OSError:
            pass

    def close(self):
        self.srv.close()
        for c in self.conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            c.close()


class Consoles(unittest.TestCase):
    """VM consoles come through ThothNAS: its pages, and the WebSocket relayed
    to the display, behind the login and only from ThothNAS's own pages."""

    def setUp(self):
        support.installed(self)
        root = support.scratch("console-")
        self.novnc, self.spice = os.path.join(root, "novnc"), os.path.join(root, "spice")
        for d in (self.novnc, self.spice):
            os.makedirs(d)
        with open(os.path.join(self.novnc, "vnc.html"), "w") as f:
            f.write("<p>noVNC</p>")
        with open(os.path.join(root, "secret"), "w") as f:
            f.write("not served")
        self.display = Display()
        self.addCleanup(self.display.close)
        self.dom = domain(self.display.port)
        for p in (mock.patch.object(kvm, "NOVNC_DIR", self.novnc), mock.patch.object(kvm, "SPICE_DIR", self.spice),
                  mock.patch.object(kvm, "_dom_xml", side_effect=lambda name, **kw: self.dom),
                  mock.patch.object(auth, "is_admin", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        self.app = support.make_app((kvm.kvm_bp, "/kvm"))
        self.c = support.client(self.app)

    def test_urls(self):
        r = self.c.post("/kvm/api/vms/vm%201/console", json={"type": "vnc"})
        self.assertEqual(r.status_code, 200, r.get_json())
        url = r.get_json()["url"]
        self.assertTrue(url.startswith("/kvm/novnc/vnc.html?"), url)
        self.assertIn("path=%2Fkvm%2Fconsole%2Fvm%25201%2Fvnc%2Fws", url)
        self.assertEqual(self.c.get(url).get_data(as_text=True), "<p>noVNC</p>")

        self.dom = domain(self.display.port, "spice")
        url = self.c.post("/kvm/api/vms/vm1/console", json={"type": "spice"}).get_json()["url"]
        self.assertEqual(url, "/kvm/console/vm1/spice")
        page = self.c.get(url).get_data(as_text=True)
        self.assertIn('"/kvm/console/vm1/spice/ws"', page)
        self.assertIn('"/kvm/spice-html5/main.js"', page)

    def test_refused(self):
        self.assertEqual(self.c.post("/kvm/api/vms/vm1/console", json={"type": "rdp"}).status_code, 400)
        self.dom = domain(-1)
        self.assertEqual(self.c.post("/kvm/api/vms/vm1/console", json={"type": "vnc"}).status_code, 400,
                         "a VM that isn't running has no display")
        self.assertEqual(self.c.get("/kvm/novnc/../secret").status_code, 404)
        self.assertEqual(self.c.get("/kvm/novnc/%2e%2e/secret").status_code, 404)
        # Not for regular users, nor an administrator's look-only token
        with mock.patch.object(auth, "is_admin", return_value=False):
            self.assertEqual(self.c.get("/kvm/novnc/vnc.html", content_type="application/json").status_code, 403)
            self.assertEqual(self.c.get("/kvm/console/vm1/vnc/ws", headers=self.upgrade(),
                                        content_type="application/json").status_code, 403)

    def upgrade(self, origin="http://localhost"):
        h = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
             "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
        if origin:
            h["Origin"] = origin
        return h

    def test_websocket_only_from_thothnas_pages(self):
        ws = "/kvm/console/vm1/vnc/ws"
        self.assertEqual(self.c.get(ws).status_code, 400, "not a WebSocket: werkzeug won't route it")
        self.assertEqual(self.c.get(ws, headers=self.upgrade(origin=None)).status_code, 403,
                         "a browser always sends Origin with a WebSocket")
        self.assertEqual(self.c.get(ws, headers=self.upgrade("http://evil.example")).status_code, 403)
        self.assertEqual(self.c.get(ws, headers=self.upgrade("http://nas.evil.example:80")).status_code, 403)
        self.assertEqual(self.c.get("/kvm/console/vm1/rdp/ws", headers=self.upgrade()).status_code, 404)

    def serve(self):
        srv = make_server("127.0.0.1", 0, self.app, threaded=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"127.0.0.1:{srv.server_port}"

    def open(self, host, origin=None, sid=None):
        session = {"username": "admin"}
        if sid:
            session["sid"] = sid
        cookie = self.app.session_interface.get_signing_serializer(self.app).dumps(session)
        # simple_websocket's Host leaves the port out, so Origin does too
        ws = simple_websocket.Client.connect(f"ws://{host}/kvm/console/vm1/vnc/ws", headers={
            "Origin": origin or "http://127.0.0.1", "Cookie": f"session={cookie}"})
        self.addCleanup(lambda: ws.connected and ws.close())
        return ws

    def wait_closed(self, ws):
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                if ws.receive(timeout=0.2) is None and not ws.connected:
                    return
            except simple_websocket.ConnectionClosed:
                return
        self.fail("the console stayed open")

    def test_relayed(self):
        host = self.serve()
        ws = self.open(host)
        self.assertEqual(ws.receive(timeout=5), b"RFB 003.008\n")
        ws.send(b"hello")
        self.assertEqual(ws.receive(timeout=5), b"echo:hello")
        self.assertIn("vm1", kvm._relays)
        # Turned off or deleted from ThothNAS
        kvm._stop_console("vm1")
        self.wait_closed(ws)
        self.assertNotIn("vm1", kvm._relays)

    def test_ends_when_the_vm_stops(self):
        ws = self.open(self.serve())
        self.assertEqual(ws.receive(timeout=5), b"RFB 003.008\n")
        self.display.close()
        self.wait_closed(ws)
        deadline = time.time() + 10
        while "vm1" in kvm._relays and time.time() < deadline:
            time.sleep(0.1)
        self.assertNotIn("vm1", kvm._relays)

    def test_ends_when_signed_out(self):
        allowed = {"yes": True}
        with mock.patch.object(kvm, "CONSOLE_POLL", 0.1), mock.patch.object(kvm, "CONSOLE_RECHECK", 0), \
                mock.patch.object(kvm, "still_signed_in", side_effect=lambda user, sid: allowed["yes"]):
            ws = self.open(self.serve(), sid="abc")
            self.assertEqual(ws.receive(timeout=5), b"RFB 003.008\n")
            ws.send(b"x")
            self.assertEqual(ws.receive(timeout=5), b"echo:x")
            allowed["yes"] = False
            self.wait_closed(ws)

    def test_ends_when_idle(self):
        """Keyboard and mouse use keeps a console open; the screen updates
        noVNC keeps asking for don't."""
        kvm.svc.save_settings(kvm.PREFIX, {"consoleidle": "1"})
        self.addCleanup(kvm.svc.save_settings, kvm.PREFIX, {"consoleidle": "30"})
        clock = {"now": 1000.0}
        with mock.patch.object(kvm, "CONSOLE_POLL", 0.1), \
                mock.patch.object(kvm.time, "monotonic", side_effect=lambda: clock["now"]):
            ws = self.open(self.serve())
            self.assertEqual(ws.receive(timeout=5), b"RFB 003.008\n")
            clock["now"] += 50
            ws.send(b"\x05\x00\x00\x10\x00\x20")          # PointerEvent
            self.assertEqual(ws.receive(timeout=5)[:6], b"echo:\x05")
            clock["now"] += 50
            ws.send(b"\x03\x01\x00\x00\x00\x00\x04\x00\x03\x00")   # FramebufferUpdateRequest
            self.assertEqual(ws.receive(timeout=5)[:6], b"echo:\x03", "still open: used 50s ago")
            clock["now"] += 20
            self.wait_closed(ws)

    def test_input_detector(self):
        vnc = kvm._input_detector("vnc")
        self.assertTrue(vnc(b"\x04\x01\x00\x00\x00\x00\xff\x0d"), "KeyEvent")
        self.assertTrue(vnc(b"\x05\x00\x00\x10\x00\x20"), "PointerEvent")
        self.assertTrue(vnc(b"\xff\x00\x00\x01" + b"\x00" * 8), "QEMU extended key event")
        self.assertFalse(vnc(b"\x03\x01\x00\x00\x00\x00\x04\x00\x03\x00"), "screen update request")
        self.assertFalse(vnc(b"\x02\x00\x00\x01\x00\x00\x00\x07"), "SetEncodings")

        def link(channel):
            return b"REDQ" + b"\x02\x00\x00\x00" + b"\x02\x00\x00\x00" + b"\x12\x00\x00\x00" \
                + b"\x00\x00\x00\x00" + bytes([channel]) + b"\x00" * 12
        inputs, display = kvm._input_detector("spice"), kvm._input_detector("spice")
        self.assertFalse(inputs(link(kvm.SPICE_INPUTS)))
        self.assertTrue(inputs(b"\x65\x00\x00\x00"), "anything on the inputs channel")
        self.assertFalse(display(link(2)))
        self.assertFalse(display(b"\x65\x00\x00\x00"), "the display channel is never input")

    def test_idle_setting(self):
        self.addCleanup(kvm.svc.save_settings, kvm.PREFIX, {"consoleidle": "30"})
        self.assertEqual(self.c.get("/kvm/api/consoles").get_json(), {"idle": 30})
        self.assertEqual(self.c.put("/kvm/api/consoles", json={"idle": "0"}).status_code, 200)
        self.assertEqual(kvm._console_idle(), 0)
        for bad in ("-1", "1.5", "abc", "1441", ""):
            with self.subTest(bad):
                self.assertEqual(self.c.put("/kvm/api/consoles", json={"idle": bad}).status_code, 400)
        self.assertEqual(kvm._console_idle(), 0)

    def test_still_signed_in(self):
        with support.db.get_db() as conn:
            conn.execute("DELETE FROM login_sessions")
            conn.execute("INSERT INTO login_sessions (sid, username, created, last_seen) VALUES ('s1', 'admin', 0, 0)")
        self.assertTrue(auth.still_signed_in("admin", "s1"))
        self.assertFalse(auth.still_signed_in("admin", "gone"), "signed out")
        self.assertFalse(auth.still_signed_in("bob", "s1"))
        self.assertTrue(auth.still_signed_in("admin", None), "signed by another system: it checks its own")
        with mock.patch.object(auth, "is_admin", return_value=False):
            self.assertFalse(auth.still_signed_in("admin", "s1"), "no longer an administrator")

    def test_old_bridges_ended(self):
        run = support.scratch("ws-run-")
        with open(os.path.join(run, "ws-5900"), "w") as f:
            f.write(f"{os.getpid()}\n8081\n")
        with mock.patch.object(kvm, "WS_RUN_DIR", run), mock.patch.object(kvm.os, "kill") as kill:
            kvm.end_old_console_bridges()
        kill.assert_not_called()   # this process isn't websockify
        self.assertFalse(os.path.exists(run))


class DeletePoolStorage(unittest.TestCase):
    """Deleting a pool's storage that's already gone succeeds, so the pool can be removed."""

    def setUp(self):
        support.installed(self)
        self.dir = support.scratch("kvm-pools")
        self.virsh = []
        self.xml = ""

        def virsh(*a, **kw):
            self.virsh.append(a)
            if a[0] == "pool-dumpxml":
                return self.xml, "", 0
            return "", "error: cannot delete", 1
        p = mock.patch.object(kvm, "_virsh", side_effect=virsh)
        p.start()
        self.addCleanup(p.stop)
        self.c = support.client(support.make_app((kvm.kvm_bp, "/kvm")))

    def delete(self):
        return self.c.post("/kvm/api/pools/p1/command", json={"command": "delete"}).get_json()

    def test_missing_folder(self):
        self.xml = f'<pool type="dir"><name>p1</name><target><path>{self.dir}/gone</path></target></pool>'
        self.assertTrue(self.delete()["ok"])
        self.assertNotIn(("pool-delete", "p1"), self.virsh)

    def test_folder_there(self):
        self.xml = f'<pool type="dir"><name>p1</name><target><path>{self.dir}</path></target></pool>'
        self.assertFalse(self.delete()["ok"], "libvirt's own answer")
        self.assertIn(("pool-delete", "p1"), self.virsh)

    def test_volume_group(self):
        self.xml = '<pool type="logical"><name>p1</name><source><name>vg1</name></source></pool>'
        with mock.patch.object(kvm.shutil, "which", return_value="/sbin/vgs"), \
                mock.patch.object(kvm, "_run", return_value=("", 'Volume group "vg1" not found', 5)) as run:
            self.assertTrue(self.delete()["ok"])
        self.assertEqual(run.call_args[0][0][-1], "vg1")
        with mock.patch.object(kvm.shutil, "which", return_value="/sbin/vgs"), \
                mock.patch.object(kvm, "_run", return_value=("", "permission denied", 5)):
            self.assertFalse(self.delete()["ok"], "only a definite no counts")

    def test_dataset(self):
        self.xml = '<pool type="zfs"><name>p1</name><source><name>tank/vms</name></source></pool>'
        with mock.patch.object(kvm.shutil, "which", return_value="/sbin/zfs"), \
                mock.patch.object(kvm, "_run", return_value=("", "cannot open 'tank/vms': dataset does not exist", 1)):
            self.assertTrue(self.delete()["ok"])


if __name__ == "__main__":
    unittest.main()
