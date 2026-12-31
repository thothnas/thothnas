#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for MicroVMs (modules/microvm.py): names and paths the
tn-microvm-* scripts must agree on (the NAT bridge's name, worked out in
bash here too), what networks, VMs, disks, images and backup folders may
be, the JSON settings files the scripts read (stale ones removed), and the
backup command. The storage and settings folders are scratch ones and
systemctl and mkfs are faked. Runs without root:

    python3 tests/test_microvm.py
"""

import json
import os
import shutil
import subprocess
import unittest
from unittest import mock

import support

from modules import microvm as mvm


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("microvm_disks", "microvm_vms", "microvm_networks", "microvm_images")
        self.storage = support.scratch("mvm-storage-")
        self.conf = support.scratch("mvm-conf-")
        mvm.svc.save_settings(mvm.PREFIX, {"storage": self.storage})
        for p in (mock.patch.object(mvm, "CONF_DIR", self.conf),
                  mock.patch.object(mvm, "_systemctl", return_value=mock.Mock(returncode=0, stdout="", stderr="")),
                  mock.patch.object(mvm, "_states", side_effect=lambda names: {n: "stopped" for n in names}),
                  mock.patch.object(mvm, "_bridges", return_value=["br0"])):
            p.start()
            self.addCleanup(p.stop)

    def add_network(self, name="lan", **over):
        v = mvm._network_values({"name": name, "type": "nat", "subnet": "172.30.0.0/24", **over})
        with support.db.get_db() as conn:
            conn.execute(f"INSERT INTO microvm_networks ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                         list(v.values()))

    def add_image(self, name="debian", arch="x86_64", version="12"):
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO microvm_images (name, arch, version) VALUES (?, ?, ?)", (name, arch, version))
        return mvm._image_ref({"name": name, "arch": arch, "version": version})

    def add_vm(self, name="web", **over):
        v = mvm._vm_values({"name": name, "image_ref": self.add_image() if not over.get("image_ref") else
                            over.pop("image_ref"), "network": "lan", **over})
        with support.db.get_db() as conn:
            conn.execute(f"INSERT INTO microvm_vms ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                         list(v.values()))


class Names(unittest.TestCase):
    def test_image_refs_and_paths(self):
        self.assertEqual(mvm._image_ref({"name": "debian", "arch": "x86_64", "version": ""}), "debian-x86_64")
        self.assertEqual(mvm._image_ref({"name": "debian", "arch": "aarch64", "version": "12"}), "debian-aarch64-12")
        self.assertEqual(mvm._vm_dir("web", "/srv/m"), "/srv/m/vms/web")
        self.assertEqual(mvm._disk_path({"folder": "", "vm_name": "web", "name": "data"}, "/srv/m"),
                         "/srv/m/vms/web/disks/data.img")
        self.assertEqual(mvm._disk_path({"folder": "/srv/big/", "vm_name": "web", "name": "data"}, "/srv/m"),
                         "/srv/big/microvm-disks/web/data.img")
        self.assertEqual(mvm._unit("web"), "tn-microvm@web.service")

    def test_bridge_name_matches_the_scripts(self):
        for net in ("lan", "a-very-long-network-name_32chars", "x"):
            with self.subTest(net):
                bash = subprocess.run(["bash", "-c", 'echo -n "mvm-nat-$(echo -n "$1" | md5sum | cut -c1-7)"', "bash",
                                       net], capture_output=True, text=True).stdout
                self.assertEqual(mvm._nat_bridge(net), bash)
                self.assertLessEqual(len(bash), 15, "Linux interface names are at most 15 characters")
        with open(os.path.join(support.REPO, "bin", "tn-microvm-ensure-nat-network")) as f:
            self.assertIn('BRIDGE="mvm-nat-$(echo -n "$NETNAME" | md5sum | cut -c1-7)"', f.read())


class Values(Base):
    def test_networks(self):
        v = mvm._network_values({"name": "lan", "type": "nat", "subnet": "172.30.0.0/24", "bridge": "br0"})
        self.assertEqual((v["subnet"], v["bridge"], v["dhcp"]), ("172.30.0.0/24", "", 1))
        v = mvm._network_values({"name": "home", "type": "bridge", "bridge": "br0", "subnet": "x"})
        self.assertEqual((v["subnet"], v["dhcp"]), ("", 0))
        cases = {
            "name": ({"name": "a b"}, "name:"),
            "long": ({"name": "x" * 33}, "name:"),
            "subnet": ({"subnet": "172.30.0.1/24"}, "CIDR"),
            "v6": ({"subnet": "fd00::/64"}, "CIDR"),
            "small": ({"subnet": "172.30.0.0/31"}, "too small"),
            "bridge": ({"type": "bridge", "bridge": "docker0"}, "choose a bridge"),
            "type": ({"type": "macvtap"}, "nat or bridge"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                mvm._network_values({"name": "lan", "type": "nat", "subnet": "172.30.0.0/24", **over})
            self.assertIn(why, str(e.exception))
        with self.assertRaises(ValueError):
            mvm._network_values({"name": "other", "type": "nat", "subnet": "172.30.0.0/24"}, existing={"name": "lan"})

    def test_vms(self):
        self.add_network()
        ref = self.add_image()
        base = {"name": "web", "image_ref": ref, "network": "lan"}
        v = mvm._vm_values({**base, "bootargs": "console=ttyS0\n  quiet", "mac": "02:FC:00:00:00:01"})
        self.assertEqual((v["vcpus"], v["memory_mib"], v["bootargs"], v["mac"]),
                         (1, 512, "console=ttyS0 quiet", "02:fc:00:00:00:01"))
        cases = {
            "name": ({"name": "-web"}, "name:"),
            "image": ({"image_ref": "none"}, "choose an image"),
            "network": ({"network": "wan"}, "choose a network"),
            "cpus": ({"vcpus": 64}, "1 to 32"),
            "cpus word": ({"vcpus": "many"}, "must be a number"),
            "memory": ({"memory_mib": 64}, "128 to 65536"),
            "mac": ({"mac": "02:fc:00:00:00"}, "MAC address"),
            "multicast": ({"mac": "03:fc:00:00:00:01"}, "multicast"),
            "bootargs": ({"bootargs": "x" * 1025}, "too long"),
            "timeout": ({"shutdown_timeout": 301}, "0 to 300"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                mvm._vm_values({**base, **over})
            self.assertIn(why, str(e.exception))
        existing = {"name": "web", "image_ref": ref, "jailer": 0}
        with self.assertRaises(ValueError):
            mvm._vm_values({**base, "name": "renamed"}, existing)
        with self.assertRaises(ValueError):
            mvm._vm_values({**base, "image_ref": "other"}, existing)

    def test_backup_folders(self):
        d = support.scratch("mvmbk-")
        self.assertEqual(mvm._backup_dest(f" {d} "), d)
        for bad in ("relative", "/no/such", d + ",x", d + "\nx"):
            with self.subTest(bad), self.assertRaises(ValueError):
                mvm._backup_dest(bad)
        with mock.patch.object(mvm.svc, "backup_dest_error", return_value="in memory"), self.assertRaises(ValueError):
            mvm._backup_dest(d)

    def test_backup_command(self):
        self.assertEqual(mvm.backup_cmd("web", "/b")[1:], ["-v", "web", "-d", "/b"])
        self.assertEqual(mvm.backup_cmd("web", "/b", keep=3, name="n", notes="x y", email="onerror", comment="c")[5:],
                         ["-k", "3", "-n", "n", "-N", "x y", "-e", "onerror", "-C", "c"])
        self.assertNotIn("-C", mvm.backup_cmd("web", "/b", email="never", comment="c"), "a comment only goes with mail")


class Settings(Base):
    def test_files(self):
        self.add_network()
        self.add_vm(mac="02:fc:00:00:00:09", jailer=True)
        with support.db.get_db() as conn:
            conn.execute("INSERT INTO microvm_disks (vm_name, name, folder, size_mib, fstype, readonly, backup) VALUES "
                         "('web', 'data', '', 1024, 'ext4', 0, 1)")
        mvm._sync_conf()
        with open(os.path.join(self.conf, "vms", "web.json")) as f:
            conf = json.load(f)
        img = f"{self.storage}/images/debian-x86_64-12"
        self.assertEqual(conf["image"], {"kernel_path": f"{img}/vmlinux", "rootfs_path": f"{img}/rootfs.ext4"})
        self.assertEqual(conf["vm_dir"], f"{self.storage}/vms/web")
        self.assertEqual(conf["network"]["subnet"], "172.30.0.0/24")
        self.assertEqual(conf["disks"], [{"name": "data", "path": f"{self.storage}/vms/web/disks/data.img",
                                          "readonly": 0, "backup": 1, "fstype": "ext4"}])
        with open(os.path.join(self.conf, "networks", "lan.json")) as f:
            self.assertEqual(json.load(f)["type"], "nat")
        # A VM that's gone loses its file; files that aren't JSON stay
        open(os.path.join(self.conf, "vms", "README"), "w").close()
        support.clear("microvm_vms")
        mvm._sync_conf()
        self.assertEqual(sorted(os.listdir(os.path.join(self.conf, "vms"))), ["README"])

    def test_storage_route(self):
        support.installed(self)
        c = support.client(support.make_app((mvm.microvm_bp, "/microvm")))
        for bad in ("/", "relative", "/no/such/folder"):
            self.assertEqual(c.put("/microvm/api/settings", json={"storage": bad}).status_code, 400)
        new = support.scratch("mvm-new-")
        with mock.patch.object(mvm, "_states", return_value={"web": "running"}), \
                mock.patch.object(mvm, "_vm_names", return_value=["web"]):
            r = c.put("/microvm/api/settings", json={"storage": new})
        self.assertEqual(r.status_code, 409, "VMs keep running from the old folder")
        self.assertEqual(c.put("/microvm/api/settings", json={"storage": new + "/"}).status_code, 200)
        self.assertEqual(mvm._storage(), new)


class Routes(Base):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.c = support.client(support.make_app((mvm.microvm_bp, "/microvm")))
        self.add_network()
        self.add_vm()

    def test_disks(self):
        run = support.FakeRun({"mkfs.ext4": (0, "", "")})
        with mock.patch.object(mvm.subprocess, "run", run):
            r = self.c.post("/microvm/api/disks", json={"vm_name": "web", "name": "data", "size_mib": 2048})
        self.assertEqual(r.status_code, 200, r.get_json())
        path = f"{self.storage}/vms/web/disks/data.img"
        self.assertEqual(os.path.getsize(path), 2048 * 1048576)
        self.assertLess(os.stat(path).st_blocks * 512, 1048576, "sparse: no space taken until written")
        self.assertEqual(run.calls[0], ["mkfs.ext4", "-q", "-F", "-L", "data", path])
        cases = {
            "name": ({"name": "my disk"}, "name:"),
            "reserved": ({"name": "rootfs"}, "reserved"),
            "fstype": ({"fstype": "btrfs"}, "ext4 or none"),
            "folder": ({"folder": "/no/such"}, "existing folder"),
            "vm": ({"vm_name": "db"}, "choose a VM"),
            "size": ({"size_mib": 0}, "size (MiB)"),
            "twice": ({}, "already has a disk"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what):
                r = self.c.post("/microvm/api/disks", json={"vm_name": "web", "name": "data", **over})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])

    def test_failed_mkfs_leaves_nothing(self):
        run = support.FakeRun({"mkfs.ext4": (1, "", "no space")})
        with mock.patch.object(mvm.subprocess, "run", run):
            r = self.c.post("/microvm/api/disks", json={"vm_name": "web", "name": "data"})
        self.assertEqual(r.status_code, 500)
        self.assertFalse(os.path.exists(f"{self.storage}/vms/web/disks/data.img"))

    def test_network_in_use(self):
        net = self.c.get("/microvm/api/state").get_json()["networks"][0]["id"]
        r = self.c.delete(f"/microvm/api/networks/{net}")
        self.assertEqual(r.status_code, 409)
        self.assertIn("still uses", r.get_json()["error"])

    def test_images(self):
        with support.InlineTasks(mvm):
            for d, why in (({"name": "x y", "arch": "x86_64"}, "name:"), ({"name": "x", "arch": "riscv"}, "architecture"),
                           ({"name": "x", "arch": "x86_64", "version": "1 2"}, "version:"),
                           ({"name": "x", "arch": "x86_64", "kernel_url": "ftp://k", "rootfs_url": "http://r"}, "URLs"),
                           ({"name": "debian", "arch": "x86_64", "version": "12", "kernel_url": "https://k",
                             "rootfs_url": "https://r"}, "already exists"),
                           ({"catalog": 999}, "no such catalog")):
                with self.subTest(why):
                    r = self.c.post("/microvm/api/images", json=d)
                    self.assertIn(r.status_code, (400, 404))
                    self.assertIn(why, r.get_json()["error"])

    def test_catalog_images_are_checked(self):
        """The catalog's checksums go with its addresses, never with typed ones."""
        entry = mvm.CATALOG[0]
        typed = {"name": "own", "arch": "x86_64", "kernel_url": "https://k", "rootfs_url": "https://r",
                 "kernel_sha256": "x"}
        for body, sums in (({"catalog": 0}, [entry["kernel_sha256"], entry["rootfs_sha256"]]), (typed, [])):
            with self.subTest(body), support.InlineTasks(mvm), \
                    mock.patch.object(mvm, "run_command", return_value=1) as run:
                self.c.post("/microvm/api/images", json=body)
                self.assertEqual(run.call_args.args[1][4:], sums)


class SnapshotRestore(unittest.TestCase):
    """bin/tn-microvm-snapshot-restore, run on scratch folders with a fake
    Firecracker: memory saved in a format it can't load is left out."""

    def restore(self, describe):
        top = support.scratch("mvm-restore-")
        with open(os.path.join(support.REPO, "bin/tn-microvm-snapshot-restore")) as f:
            script = f.read()
        for real, name in (("/etc/thothnas/microvm", "etc"), ("/usr/local/bin/firecracker", "firecracker")):
            self.assertIn(real, script)
            script = script.replace(real, f"{top}/{name}")
        fake = f'#!/bin/sh\ncase "$1" in --snapshot-version) echo v13.0.0;; --describe-snapshot) {describe};; esac\n'
        for name, text in (("restore", script), ("firecracker", fake), ("tn-microvm-list-disks", "#!/bin/sh\n")):
            with open(f"{top}/{name}", "w") as f:
                f.write(text)
            os.chmod(f"{top}/{name}", 0o755)
        for d in ("etc/vms", "snap", "vm"):
            os.makedirs(f"{top}/{d}")
        with open(f"{top}/etc/vms/web.json", "w") as f:
            json.dump({"vm_dir": f"{top}/vm", "jailer": "0"}, f)
        for name in ("rootfs.ext4", "vmstate", "memfile"):
            with open(f"{top}/snap/{name}", "w") as f:
                f.write("saved")
        r = subprocess.run([f"{top}/restore", "web", f"{top}/snap"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(f"{top}/vm/rootfs.ext4") as f:
            self.assertEqual(f.read(), "saved")
        return os.path.exists(f"{top}/vm/.restore_from"), r.stdout

    @unittest.skipUnless(shutil.which("jq"), "needs jq")
    def test_memory_only_in_a_format_firecracker_loads(self):
        for describe, warm in (("echo v13.0.0", True), ("echo v12.0.0", False), ("exit 1", False)):
            with self.subTest(describe):
                marked, out = self.restore(describe)
                self.assertEqual(marked, warm)
                self.assertEqual("cold boot" in out, not warm)


if __name__ == "__main__":
    unittest.main()
