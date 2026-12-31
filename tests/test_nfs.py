#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for NFS shares (modules/nfs.py): which clients, paths and
options are taken, ThothNAS's block in /etc/exports and the lines outside it
left alone, importing exports made by hand, the server settings, and the
page's routes. /etc/exports is a scratch file and exportfs is faked; runs
without root:

    python3 tests/test_nfs.py
"""

import os
import unittest
from unittest import mock

import support

from modules import nfs

B, E = nfs.EXPORTS_BEGIN, nfs.EXPORTS_END


class Hosts(unittest.TestCase):
    def test_taken(self):
        for host in ("*", "@family", "@net.group-1", "192.168.1.0/24", "10.0.0.0/8", "10.0.0.5", "fe80::1",
                     "[fe80::1]", "2001:db8::/32", "nas", "nas.local", "NAS.Example.com.", "*.example.com",
                     "host?.lan", "a-b.example.com", "x" * 63):
            with self.subTest(host):
                self.assertEqual(nfs._check_host(host), "")

    def test_refused(self):
        cases = {
            "": "enter an address",
            "192.168.1.5/24": "did you mean 192.168.1.0/24",
            "192.168.1.0/33": "isn't a network",
            "999.1.1.1": "isn't an IP address",
            "1.2.3": "isn't an IP address",
            "10.0.0.5.": "isn't an IP address",
            "fe80::zz": "isn't an IPv6 address",
            "-bad": "isn't a valid name",
            "bad-": "isn't a valid name",
            "a b": "isn't a valid name",
            "host;rm": "isn't a valid name",
            "a..b": "isn't a valid name",
            "x" * 64: "isn't a valid name",
            ("a." * 127) + "bc": "isn't a valid name",
            "@": "isn't a valid name",
            "nas\n": "isn't a valid name",
            "@family\n": "isn't a valid name",
        }
        for host, why in cases.items():
            with self.subTest(host):
                self.assertIn(why, nfs._check_host(host))

    def test_options(self):
        for ok in ("rw,sync,no_subtree_check", "", "fsid=0", "sec=krb5:krb5i", "anonuid=1000,anongid=100",
                   "root_squash", "mountpoint=/srv/a", "refer=/a@host"):
            with self.subTest(ok):
                self.assertEqual(nfs._check_client("*", ok), "")
        for bad in ("rw sync", "rw;reboot", "rw)", "rw(", "rw\nx", 'rw"', "rw\n"):
            with self.subTest(bad):
                self.assertIn("comma-separated", nfs._check_client("*", bad))
        # A bad host is reported before the options
        self.assertIn("valid name", nfs._check_client("a b", "rw sync"))


class Paths(unittest.TestCase):
    def test_paths(self):
        for ok in ("/", "/srv/data", "/srv/my data", "/srv/ünïcode", "/srv/a'b"):
            with self.subTest(ok):
                self.assertEqual(nfs._check_path(ok), "")
        for bad in ("", None, "srv/data", '/srv/a"b', "/srv/a\nb", "/srv/a\tb", "/srv/\x00", "/srv/a\n"):
            with self.subTest(repr(bad)):
                self.assertIn("absolute folder path", nfs._check_path(bad))


class Block(unittest.TestCase):
    """The lines ThothNAS writes for its exports."""

    def export(self, path="/srv/a", clients=(("*", "rw"),), **kw):
        return {"path": path, "enabled": 1, "comment": None,
                "clients": [{"host": h, "options": o} for h, o in clients], **kw}

    def test_lines(self):
        lines = nfs._build_exports([
            self.export(),
            self.export("/srv/b", (("10.0.0.0/8", "rw,sync"), ("@kids", "ro")), comment="  for\nthe   kids "),
        ])
        self.assertEqual(lines, ["/srv/a  *(rw)", "# for the kids", "/srv/b  10.0.0.0/8(rw,sync)  @kids(ro)"])

    def test_spaces_quoted(self):
        self.assertEqual(nfs._build_exports([self.export("/srv/my files")]), ['"/srv/my files"  *(rw)'])
        self.assertEqual(nfs._build_exports([self.export("/srv/tab\there")]), ['"/srv/tab\there"  *(rw)'])

    def test_off_or_without_clients_not_exported(self):
        """A path without clients in exports(5) is open to everyone."""
        self.assertEqual(nfs._build_exports([self.export(enabled=0), self.export(clients=())]), [])


class ReadingExports(unittest.TestCase):
    """Lines written by hand, outside ThothNAS's block."""

    CONTENT = "\n".join([
        "# my own",
        "/srv/hand  192.168.1.0/24(rw,sync)",
        B, "/srv/ours  *(rw)", E,
        "",
        '"/srv/with space" host1(ro)',
        "/srv/long \\",
        "   10.0.0.1(rw) \\",
        "   10.0.0.2(ro)",
        "/srv/esc\\040aped/  -ro  a b(rw)",
        "/srv/everyone",
        "/srv/bad  host(rw",
        "relative  *(rw)",
    ]) + "\n"

    def entries(self):
        return {e["path"]: e for e in nfs._outside_entries(self.CONTENT)}

    def test_found(self):
        e = self.entries()
        self.assertEqual(list(e), ["/srv/hand", "/srv/with space", "/srv/long", "/srv/esc aped", "/srv/everyone",
                                   "/srv/bad", "relative"])
        self.assertNotIn("/srv/ours", e, "ThothNAS's own block isn't outside")

    def test_clients(self):
        e = self.entries()
        self.assertEqual(e["/srv/hand"]["clients"], [("192.168.1.0/24", "rw,sync")])
        self.assertEqual(e["/srv/with space"]["clients"], [("host1", "ro")])
        self.assertEqual(e["/srv/long"]["clients"], [("10.0.0.1", "rw"), ("10.0.0.2", "ro")])
        # A leading -options applies to every client
        self.assertEqual(e["/srv/esc aped"]["clients"], [("a", "ro"), ("b", "ro,rw")])
        # No client: everyone, with exportfs's defaults
        self.assertEqual(e["/srv/everyone"]["clients"], [("*", nfs.DEFAULT_OPTIONS)])
        for path in ("/srv/hand", "/srv/with space", "/srv/long", "/srv/esc aped", "/srv/everyone"):
            self.assertEqual(e[path]["error"], "", path)

    def test_errors(self):
        e = self.entries()
        self.assertIn("can't read", e["/srv/bad"]["error"])
        self.assertIn("absolute folder path", e["relative"]["error"])

    def test_continuation_rows(self):
        lines = self.CONTENT.splitlines()
        rows = self.entries()["/srv/long"]["rows"]
        self.assertEqual([lines[r].strip()[:9] for r in rows], ["/srv/long", "10.0.0.1(", "10.0.0.2("])

    def test_parse_clients(self):
        self.assertEqual(nfs._parse_clients(""), ([("*", nfs.DEFAULT_OPTIONS)], ""))
        self.assertEqual(nfs._parse_clients("-rw"), ([("*", "rw")], ""))
        self.assertEqual(nfs._parse_clients("(rw)"), ([("*", "rw")], ""))
        self.assertEqual(nfs._parse_clients("h1 h2(ro)"), ([("h1", nfs.DEFAULT_OPTIONS), ("h2", "ro")], ""))
        clients, err = nfs._parse_clients("bad;host(rw)")
        self.assertIn("valid name", err)

    def test_drop(self):
        out = nfs._drop_outside(self.CONTENT, {"/srv/long", "/srv/hand"})
        self.assertNotIn("/srv/long", out)
        self.assertNotIn("10.0.0.2", out, "continuation lines go too")
        self.assertNotIn("/srv/hand", out)
        self.assertIn("# my own", out, "comments stay")
        self.assertIn("/srv/ours", out, "ThothNAS's block stays")
        self.assertEqual(nfs._drop_outside("/srv/a *(rw)\n", {"/srv/a"}), "")

    def test_trailing_slash_and_root(self):
        e = nfs._outside_entries("/srv/a/ *(rw)\n/ *(ro)\n")
        self.assertEqual([x["path"] for x in e], ["/srv/a", "/"])


class Merging(unittest.TestCase):
    def test_added_at_the_end(self):
        self.assertEqual(nfs._merge_exports("/a *(rw)\n\n\n", ["/b  *(rw)"]), f"/a *(rw)\n\n{B}\n/b  *(rw)\n{E}\n")

    def test_empty_file(self):
        self.assertEqual(nfs._merge_exports("", ["/b  *(rw)"]), f"{B}\n/b  *(rw)\n{E}\n")
        self.assertEqual(nfs._merge_exports("", []), "")

    def test_replaced_in_place(self):
        content = f"/a *(rw)\n{B}\n/old  *(rw)\n{E}\n/c *(ro)\n"
        self.assertEqual(nfs._merge_exports(content, ["/new  *(rw)"]), f"/a *(rw)\n{B}\n/new  *(rw)\n{E}\n/c *(ro)\n")

    def test_removed_without_leaving_blank_lines(self):
        once = nfs._merge_exports("/a *(rw)\n", ["/b  *(rw)"])
        self.assertEqual(nfs._merge_exports(once, []), "/a *(rw)\n")
        # Adding and removing again and again doesn't pile up empty lines
        content = "/a *(rw)\n"
        for _ in range(3):
            content = nfs._merge_exports(nfs._merge_exports(content, ["/b  *(rw)"]), [])
        self.assertEqual(content, "/a *(rw)\n")

    def test_lines_outside_kept_exactly(self):
        content = "#  odd   spacing\n/a\t*(rw)   \n"
        self.assertTrue(nfs._merge_exports(content, ["/b  *(rw)"]).startswith(content))


class ExportsFile(unittest.TestCase):
    """apply(): what ends up in /etc/exports, a scratch file here."""

    def setUp(self):
        support.clear("nfs_clients", "nfs_exports")
        d = support.scratch("nfs-")
        self.file, self.original = os.path.join(d, "exports"), os.path.join(d, "exports.before-thothnas")
        self.run = support.FakeRun({"exportfs": (0, "", "")})
        for p in (mock.patch.object(nfs, "EXPORTS_FILE", self.file), mock.patch.object(nfs, "ORIGINAL", self.original),
                  mock.patch.object(nfs.subprocess, "run", self.run)):
            p.start()
            self.addCleanup(p.stop)
        self.out = []
        self.task = mock.Mock(write=self.out.append)

    def add(self, path, *clients, enabled=1):
        with support.db.get_db() as conn:
            eid = conn.execute("INSERT INTO nfs_exports (path, enabled) VALUES (?, ?)", (path, enabled)).lastrowid
            conn.executemany("INSERT INTO nfs_clients (export_id, host, options) VALUES (?, ?, ?)",
                             [(eid, h, o) for h, o in clients])
        return eid

    def write(self, text):
        with open(self.file, "w") as f:
            f.write(text)

    def read(self):
        with open(self.file) as f:
            return f.read()

    def test_written_and_exported(self):
        self.add("/srv/b", ("*", "ro"))
        self.add("/srv/a", ("10.0.0.0/8", "rw"))
        self.assertEqual(nfs.apply(self.task), 0)
        self.assertEqual(self.read(), f"{B}\n/srv/a  10.0.0.0/8(rw)\n/srv/b  *(ro)\n{E}\n")
        self.assertEqual(self.run.calls, [["exportfs", "-ra"]])
        self.assertEqual(oct(os.stat(self.file).st_mode & 0o777), "0o644")

    def test_hand_written_lines_kept_and_saved_once(self):
        self.write("/srv/hand  *(ro)\n")
        self.add("/srv/a", ("*", "rw"))
        nfs.apply(self.task)
        self.assertEqual(self.read(), f"/srv/hand  *(ro)\n\n{B}\n/srv/a  *(rw)\n{E}\n")
        with open(self.original) as f:
            self.assertEqual(f.read(), "/srv/hand  *(ro)\n", "the file as it was before ThothNAS")
        self.add("/srv/b", ("*", "rw"))
        nfs.apply(self.task)
        with open(self.original) as f:
            self.assertEqual(f.read(), "/srv/hand  *(ro)\n", "kept from the first time only")

    def test_unchanged_not_rewritten(self):
        self.add("/srv/a", ("*", "rw"))
        nfs.apply(self.task)
        os.utime(self.file, (1, 1))
        nfs.apply(self.task)
        self.assertEqual(os.stat(self.file).st_mtime, 1)
        self.assertEqual(len(self.run.calls), 2, "re-exported each time all the same")

    def test_old_whole_file_format_replaced(self):
        self.write(nfs.OLD_HEADER + "\n/srv/old *(rw)\n")
        self.add("/srv/a", ("*", "rw"))
        nfs.apply(self.task)
        self.assertNotIn("/srv/old", self.read())

    def test_errors_write_nothing(self):
        cases = {
            "a stored client that isn't valid": lambda: self.add("/srv/a", ("bad host", "rw")),
            "the path exported by hand too": lambda: (self.write("/srv/a/  *(ro)\n"), self.add("/srv/a", ("*", "rw"))),
            "a start marker without its end": lambda: (self.write(f"{B}\n/x *(rw)\n"), self.add("/srv/a", ("*", "rw"))),
        }
        for name, setup in cases.items():
            with self.subTest(name):
                support.clear("nfs_clients", "nfs_exports")
                if os.path.exists(self.file):
                    os.remove(self.file)
                self.run.calls.clear()
                self.out.clear()
                setup()
                before = self.read() if os.path.exists(self.file) else None
                self.assertEqual(nfs.apply(self.task), 1)
                self.assertIn("Nothing was changed", "".join(self.out))
                self.assertEqual(self.read() if os.path.exists(self.file) else None, before)
                self.assertEqual(self.run.calls, [], "not re-exported")

    def test_disabled_export_not_checked(self):
        """Only what gets written is checked, so an export that's off can't block the rest."""
        self.add("/srv/off", ("bad host", "rw"), enabled=0)
        self.add("/srv/a", ("*", "rw"))
        self.assertEqual(nfs.apply(self.task), 0)
        self.assertNotIn("/srv/off", self.read())

    def test_exportfs_fails(self):
        self.run.table["exportfs"] = (1, "", "exportfs: /srv/a does not exist")
        self.add("/srv/a", ("*", "rw"))
        self.assertEqual(nfs.apply(self.task), 1)
        self.assertIn("does not exist", "".join(self.out))

        def missing(cmd, kw):
            raise FileNotFoundError("exportfs")
        self.run.table["exportfs"] = missing
        self.assertEqual(nfs.apply(self.task), 1)
        self.assertIn("exportfs failed", "".join(self.out))


class Routes(ExportsFile):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.app = support.make_app((nfs.nfs_bp, "/nfs"))
        self.c = support.client(self.app)
        self.tasks = support.InlineTasks(nfs)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def test_export_and_clients(self):
        self.assertEqual(self.c.post("/nfs/api/exports", json={"path": "srv"}).status_code, 400)
        self.assertEqual(self.c.post("/nfs/api/exports", json={}).status_code, 400)
        r = self.c.post("/nfs/api/exports", json={"path": "/srv/a", "comment": "photos"})
        self.assertEqual(r.status_code, 200)
        eid = self.c.get("/nfs/api/exports").get_json()[0]["id"]
        self.assertNotIn("/srv/a", self.read(), "no clients yet: not exported at all")
        # Several hosts at once, by spaces or commas, get the same options
        r = self.c.post(f"/nfs/api/exports/{eid}/clients", json={"host": "10.0.0.1, 10.0.0.2 10.0.0.1",
                                                                  "options": "rw,sync"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertIn("/srv/a  10.0.0.1(rw,sync)  10.0.0.2(rw,sync)", self.read())
        self.assertIn("# photos", self.read())
        r = self.c.post(f"/nfs/api/exports/{eid}/clients", json={"host": "10.0.0.2"})
        self.assertIn("already a client", r.get_json()["error"])
        self.assertEqual(self.c.post("/nfs/api/exports/999/clients", json={"host": "x"}).status_code, 404)
        self.assertEqual(self.c.post(f"/nfs/api/exports/{eid}/clients", json={"host": ""}).status_code, 400)
        self.assertEqual(self.c.post(f"/nfs/api/exports/{eid}/clients",
                                     json={"host": "x", "options": "rw sync"}).status_code, 400)
        cid = self.c.get(f"/nfs/api/exports/{eid}/clients").get_json()[0]["id"]
        r = self.c.put(f"/nfs/api/clients/{cid}", json={"host": "a b", "options": "rw"})
        self.assertIn("one host per client", r.get_json()["error"])
        self.assertEqual(self.c.put(f"/nfs/api/clients/{cid}", json={"host": "@kids", "options": "ro"}).status_code, 200)
        self.assertIn("@kids(ro)", self.read())
        self.c.delete(f"/nfs/api/clients/{cid}")
        self.assertNotIn("@kids", self.read())
        r = self.c.put(f"/nfs/api/exports/{eid}", json={"path": "/srv/b", "enabled": False})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("/srv/", self.read())
        self.assertEqual(self.c.put(f"/nfs/api/exports/{eid}", json={"path": ""}).status_code, 400)
        self.c.delete(f"/nfs/api/exports/{eid}")
        self.assertEqual(self.c.get("/nfs/api/exports").get_json(), [])

    def test_preview(self):
        self.write("/srv/hand *(ro)\n")
        self.add("/srv/a", ("*", "rw"))
        d = self.c.get("/nfs/api/exports/preview").get_json()
        self.assertEqual(d["errors"], [])
        self.assertIn("/srv/hand", d["content"])
        self.assertIn("/srv/a  *(rw)", d["content"])

    def test_apply_route(self):
        self.add("/srv/a", ("bad host", "rw"))
        d = self.c.post("/nfs/api/apply").get_json()
        self.assertFalse(d["success"])
        self.assertIn("valid name", d["stderr"])

    def test_import(self):
        self.write("\n".join(["# mine", "/srv/hand  192.168.1.0/24(rw,sync) @kids(ro)", "/srv/twice *(ro)",
                              "/srv/twice 10.0.0.1(rw)", "/srv/bad  host(rw", "/srv/ours *(ro)"]) + "\n")
        self.add("/srv/ours", ("*", "rw"), enabled=0)
        listed = {e["path"]: e for e in self.c.get("/nfs/api/import").get_json()}
        self.assertEqual(listed["/srv/hand"]["error"], "")
        self.assertEqual(listed["/srv/hand"]["clients"], [{"host": "192.168.1.0/24", "options": "rw,sync"},
                                                          {"host": "@kids", "options": "ro"}])
        self.assertIn("2 lines", listed["/srv/twice"]["error"])
        self.assertIn("can't read", listed["/srv/bad"]["error"])
        self.assertEqual(listed["/srv/ours"]["error"], "already on this page")
        for bad in ({}, {"paths": []}, {"paths": "/srv/hand"}, {"paths": ["/srv/twice"]}, {"paths": ["/srv/none"]}):
            with self.subTest(bad):
                self.assertEqual(self.c.post("/nfs/api/import", json=bad).status_code, 400)
        r = self.c.post("/nfs/api/import", json={"paths": ["/srv/hand"]})
        self.assertEqual(r.status_code, 200)
        content = self.read()
        self.assertEqual(content.count("/srv/hand"), 1, "moved, not copied")
        self.assertIn("/srv/hand  192.168.1.0/24(rw,sync)  @kids(ro)", content.split(B)[1])
        self.assertIn("# mine", content.split(B)[0])
        self.assertIn("/srv/hand", [e["path"] for e in self.c.get("/nfs/api/exports").get_json()])

    def test_failed_import_taken_back(self):
        """If the write fails, the imported exports leave the page again;
        otherwise they'd clash with their own lines on every save."""
        self.write(f"/srv/hand *(ro)\n{B}\n")  # a start marker without its end: nothing is written
        self.c.post("/nfs/api/import", json={"paths": ["/srv/hand"]})
        self.assertEqual(self.tasks.last.rc, 1)
        self.assertEqual(self.c.get("/nfs/api/exports").get_json(), [])
        self.assertIn("/srv/hand", self.read())


class Settings(unittest.TestCase):
    def test_conf(self):
        conf = nfs._build_conf({"threads": "16", "vers3": "1", "vers4_0": "0", "vers4_1": "1", "vers4_2": "1"})
        self.assertIn("[nfsd]\nthreads=16\nvers4=y\n", conf)
        for line in ("vers3=y", "vers4.0=n", "vers4.1=y", "vers4.2=y"):
            self.assertIn(line, conf)
        conf = nfs._build_conf({"threads": "8", "vers3": "1", "vers4_0": "0", "vers4_1": "0", "vers4_2": "0"})
        self.assertIn("vers4=n", conf, "4.x needs vers4 on, and none is chosen")
        with self.assertRaises(ValueError):
            nfs._build_conf({"threads": "8; rm", **{k: "1" for k in nfs.VERSIONS}})

    def test_running_versions(self):
        """/proc/fs/nfsd/versions as different kernels write it."""
        cases = {
            "-2 +3 +4 +4.1 +4.2": ["3", "4.1", "4.2"],
            "-2 +3 +4 -4.0 +4.1 +4.2": ["3", "4.1", "4.2"],
            "-2 +3 +4": ["3", "4.0"],
            "-2 -3 +4 +4.0": ["4.0"],
            "": [],
        }
        for versions, expect in cases.items():
            files = {"/proc/fs/nfsd/threads": "8\n", "/proc/fs/nfsd/versions": versions + "\n"}

            def fake_open(path, *a, **kw):
                if path in files:
                    return mock.mock_open(read_data=files[path])()
                raise OSError(path)
            with self.subTest(versions), mock.patch("builtins.open", fake_open):
                self.assertEqual(nfs._running(), {"threads": "8", "versions": expect})

    def test_write_conf(self):
        d = support.scratch("nfsconf-")
        path = os.path.join(d, "conf.d", "thothnas.conf")
        out = []
        with mock.patch.object(nfs, "CONF_FILE", path), mock.patch.object(nfs.svc, "active", return_value=False):
            self.assertEqual(nfs.write_conf(out.append), 0)
            with open(path) as f:
                self.assertIn("[nfsd]", f.read())
            out.clear()
            nfs.write_conf(out.append)
            self.assertEqual(out, [], "unchanged: not written again")
        with mock.patch.object(nfs, "CONF_FILE", path), mock.patch.object(nfs.svc, "active", return_value=True), \
                mock.patch.object(nfs.svc, "apply", return_value=0) as restart:
            nfs.svc.save_settings(nfs.PREFIX, {"threads": "4"})
            self.assertEqual(nfs.write_conf(out.append), 0)
            restart.assert_called_once()
            nfs.svc.save_settings(nfs.PREFIX, {"threads": "8"})


if __name__ == "__main__":
    unittest.main()
