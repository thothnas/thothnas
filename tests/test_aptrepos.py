#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for System › Repositories (modules/aptrepos.py): which files
may be edited, reading one-line and deb822 sources and pinning rules,
writing an entry back with the rest of the file as it was, what the entry
and pinning forms take, saving with apt's check (a change that breaks apt
is put back, one that was already broken doesn't block a fix), the kept
versions, and repositories added here. apt's folders are scratch ones and
apt-cache is faked. Runs without root:

    python3 tests/test_aptrepos.py
"""

import os
import unittest
from unittest import mock

import support

from modules import aptrepos as ar

ASC_KEY = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQINBF...\n-----END PGP PUBLIC KEY BLOCK-----\n"


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("aptrepos_repos", "aptrepos_pins")
        root = support.scratch("apt-")
        self.dirs = {k: os.path.join(root, k) for k in ("sources.list.d", "keyrings", "history", "preferences.d")}
        for d in self.dirs.values():
            os.mkdir(d)
        self.problems = []   # what the fake apt-cache policy complains about now
        for p in (mock.patch.object(ar, "SOURCES_LIST", os.path.join(root, "sources.list")),
                  mock.patch.object(ar, "SOURCES_DIR", self.dirs["sources.list.d"]),
                  mock.patch.object(ar, "KEYRINGS", self.dirs["keyrings"]),
                  mock.patch.object(ar, "HISTORY", self.dirs["history"]),
                  mock.patch.object(ar, "PREFS", os.path.join(root, "preferences")),
                  mock.patch.object(ar, "PREFS_DIR", self.dirs["preferences.d"]),
                  mock.patch.object(ar, "check", side_effect=lambda: "\n".join(self.problems)),
                  mock.patch.object(ar, "fingerprints", return_value=[])):
            p.start()
            self.addCleanup(p.stop)

    def src(self, name):
        return os.path.join(ar.SOURCES_DIR, name)

    def write(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def read(self, path):
        with open(path) as f:
            return f.read()


class Paths(Base):
    def test_sources(self):
        self.assertEqual(ar._path(ar.SOURCES_LIST), ar.SOURCES_LIST)
        for ok in ("debian.sources", "docker.list", "my_repo-2.list"):
            self.assertEqual(ar._path(self.src(ok)), self.src(ok))
        for bad in ("/etc/passwd", self.src("x.txt"), self.src("../x.list"), self.src(".x.list"),
                    self.src("x.list\n"), self.src("a b.list"), "", None, os.path.join(ar.SOURCES_DIR, "sub", "x.list")):
            with self.subTest(repr(bad)), self.assertRaises(ValueError):
                ar._path(bad)

    def test_preferences(self):
        pref = os.path.join(ar.PREFS_DIR, "my-pin")
        self.assertEqual(ar._pref_path(pref), pref)
        self.assertEqual(ar._pref_path(pref + ".pref"), pref + ".pref")
        for bad in (pref + ".conf", pref + "\n", os.path.join(ar.PREFS_DIR, "a.b"), "/etc/apt/apt.conf"):
            with self.subTest(repr(bad)), self.assertRaises(ValueError):
                ar._pref_path(bad)
        self.assertEqual(ar._any_path(pref), pref)
        with self.assertRaises(ValueError):
            ar._any_path("/etc/shadow")


LIST = """# The main archive
deb http://deb.debian.org/debian trixie main contrib # mirror
# deb [arch=amd64,arm64 signed-by=/k.gpg trusted=yes] https://repo.example/x stable main
deb-src http://deb.debian.org/debian trixie main
# deb is how packages come
deb cdrom:[Debian 13 disc]/ trixie main
"""

SOURCES = """Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
X-Repolib-Name: Debian

# a note about the next one
Types: deb
URIs: https://repo.example/x
Suites: stable
Components: main
Enabled: no
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 mQINBF...
 -----END PGP PUBLIC KEY BLOCK-----

# just a comment paragraph
"""


class Parsing(Base):
    def test_lines(self):
        e = ar.parse("x.list", LIST)
        self.assertEqual(len(e), 4, "a comment that only mentions deb isn't an entry")
        self.assertEqual((e[0]["enabled"], e[0]["uris"], e[0]["suites"], e[0]["components"]),
                         (True, ["http://deb.debian.org/debian"], ["trixie"], ["main", "contrib"]))
        self.assertEqual(e[0]["line"], 1)
        self.assertEqual((e[1]["enabled"], e[1]["architectures"], e[1]["signed_by"], e[1]["options"]),
                         (False, ["amd64", "arm64"], "/k.gpg", "trusted=yes"))
        self.assertEqual(e[2]["types"], ["deb-src"])
        self.assertEqual(e[3]["uris"], ["cdrom:[Debian 13 disc]/"])

    def test_deb822(self):
        e = ar.parse("x.sources", SOURCES)
        self.assertEqual(len(e), 2)
        self.assertEqual((e[0]["suites"], e[0]["signed_by"], e[0]["options"]),
                         (["trixie", "trixie-updates"], "/usr/share/keyrings/debian-archive-keyring.gpg",
                          "X-Repolib-Name: Debian"))
        self.assertFalse(e[1]["enabled"])
        self.assertTrue(e[1]["signed_by_inline"], "a key written into the file")
        self.assertEqual(e[1]["raw"].split("\n")[0], "# a note about the next one")

    def test_pins(self):
        rules = ar.parse_pins("p", "Explanation: keep zfs\nPackage: zfs* libzfs*\nPin: release a=trixie-backports\n"
                                   "Pin-Priority: 990\n\n# notes only\n\nPackage: x\nPin: version 1.*\n"
                                   "Pin-Priority: high\n")
        self.assertEqual(rules[0]["packages"], ["zfs*", "libzfs*"])
        self.assertEqual((rules[0]["pin"], rules[0]["priority"], rules[0]["explanation"]),
                         ("release a=trixie-backports", 990, "keep zfs"))
        self.assertEqual(rules[1]["priority"], "high", "kept as written, so the page can say it's wrong")


class Forms(Base):
    def test_entries(self):
        v = ar._clean({"uris": "http://deb.debian.org/debian", "suites": "trixie", "components": "main, contrib",
                       "architectures": ["amd64"]}, "deb822")
        self.assertEqual((v["types"], v["components"], v["enabled"]), (["deb"], ["main", "contrib"], True))
        self.assertEqual(ar._clean({"uris": "file:/srv/repo", "suites": "./"}, "line")["components"], [])
        cases = {
            "type": ({"types": "rpm"}, "deb (packages)"),
            "uri": ({"uris": "deb.debian.org"}, "repository's address"),
            "no suite": ({"suites": ""}, "enter the suite"),
            "suite": ({"suites": "trixie;x"}, "the suites"),
            "flat with components": ({"suites": "./", "components": "main"}, "no components"),
            "no component": ({"components": ""}, "at least one component"),
            "key": ({"signed_by": "../k.gpg"}, "keyring file"),
            "several in a .list": ({"suites": "a b"}, "one type, one address and one suite"),
        }
        for what, (over, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                ar._clean({"uris": "http://x/debian", "suites": "trixie", "components": "main", **over}, "line")
            self.assertIn(why, str(e.exception))

    def test_pins(self):
        v = ar._clean_pin({"packages": "zfs*, src:linux", "pin": "release  a=trixie-backports", "priority": "990",
                           "explanation": "  for\nzfs "})
        self.assertEqual((v["packages"], v["pin"], v["explanation"]), (["zfs*", "src:linux"],
                                                                       "release a=trixie-backports", "for zfs"))
        for d, why in (({"packages": ""}, "enter the packages"), ({"packages": "a b;c"}, "package names"),
                       ({"pin": "always"}, "which versions"), ({"priority": "high"}, "whole number"),
                       ({"priority": "0"}, "not 0"), ({"priority": "40000"}, "not 0"),
                       ({"priority": "1001"}, "older versions back")):
            with self.subTest(d), self.assertRaises(ValueError) as e:
                ar._clean_pin({"packages": "zfs", "pin": "origin deb.debian.org", "priority": "500", **d})
            self.assertIn(why, str(e.exception))
        self.assertEqual(ar._clean_pin({"packages": "x", "pin": "version 2.*", "priority": 1001,
                                        "allow_downgrade": True})["priority"], 1001)


class Writing(Base):
    def test_line_keeps_its_other_options_and_comment(self):
        v = ar._clean({"uris": "https://new/x", "suites": "trixie", "components": "main", "architectures": "arm64",
                       "signed_by": "/k2.gpg"}, "line")
        old = {"opts": "arch=amd64 trusted=yes signed-by=/k.gpg", "comment": "# mirror"}
        self.assertEqual(ar._line_text(v, old), "deb [arch=arm64 trusted=yes signed-by=/k2.gpg] https://new/x trixie main "
                                                "# mirror")
        self.assertEqual(ar._line_text({**v, "enabled": False, "architectures": [], "signed_by": ""}),
                         "# deb https://new/x trixie main")

    def test_stanza_keeps_its_other_fields(self):
        lines = ar.parse("x.sources", SOURCES)[0]["raw"].split("\n")
        v = ar._clean({"uris": "http://mirror/debian", "suites": "trixie", "components": "main contrib"}, "deb822")
        out = ar._stanza_text({**v, "enabled": False}, lines)
        self.assertEqual(out, ["Types: deb", "URIs: http://mirror/debian", "Suites: trixie", "Components: main contrib",
                               "X-Repolib-Name: Debian", "Enabled: no"],
                         "Signed-By emptied in the form is dropped; the unknown field stays")

    def test_inline_key_kept(self):
        lines = ar.parse("x.sources", SOURCES)[1]["raw"].split("\n")
        v = ar._clean({"uris": "https://repo.example/x", "suites": "stable", "components": "main"}, "deb822")
        out = ar._stanza_text(v, lines, keep_inline_key=True)
        self.assertEqual(out[0], "# a note about the next one")
        self.assertIn(" -----END PGP PUBLIC KEY BLOCK-----", out)
        self.assertNotIn("Enabled: no", out)


class Committing(Base):
    def test_written_and_kept(self):
        path = self.src("x.list")
        self.write(path, "deb http://a/debian trixie main\n")
        ar.commit(path, "deb http://b/debian trixie main")
        self.assertEqual(self.read(path), "deb http://b/debian trixie main\n", "a final newline added")
        kept = os.listdir(ar.HISTORY)
        self.assertEqual(len(kept), 1)
        self.assertTrue(kept[0].endswith("__x.list"))
        self.assertEqual(ar.history()[0]["path"], path)

    def test_broken_change_put_back(self):
        path = self.src("x.list")
        self.write(path, "deb http://a/debian trixie main\n")
        real_write = ar._write_file

        def breaks_apt(p, text):
            real_write(p, text)
            if "broken" in text:
                self.problems.append("E: Malformed entry 1 in list file")
        with mock.patch.object(ar, "_write_file", side_effect=breaks_apt):
            with self.assertRaises(RuntimeError) as e:
                ar.commit(path, "deb broken\n")
        self.assertIn("Malformed entry", str(e.exception))
        self.assertEqual(self.read(path), "deb http://a/debian trixie main\n")

    def test_new_broken_file_removed(self):
        path = self.src("new.list")
        with mock.patch.object(ar, "_write_file", side_effect=lambda p, t: (open(p, "w").write(t),
                                                                            self.problems.append("E: bad"))):
            with self.assertRaises(RuntimeError):
                ar.commit(path, "deb x")
        self.assertFalse(os.path.exists(path))

    def test_already_broken_doesnt_block_a_fix(self):
        self.problems.append("E: The repository 'http://gone/debian trixie Release' does not have a Release file.")
        path = self.src("x.list")
        self.write(path, "deb http://gone/debian trixie main\n")
        ar.commit(path, "# deb http://gone/debian trixie main\n")
        self.assertTrue(self.read(path).startswith("# deb"))

    def test_pins_apt_would_skip(self):
        path = os.path.join(ar.PREFS_DIR, "x")
        with self.assertRaises(RuntimeError) as e:
            ar.commit(path, "Package: zfs\nPin-Priority: 990\n")
        self.assertIn("no Pin: line", str(e.exception))
        self.assertFalse(os.path.exists(path))

    def test_history_trimmed(self):
        path = self.src("x.list")
        with mock.patch.object(ar, "KEEP_HISTORY", 3):
            for i in range(6):
                ar.commit(path, f"deb http://a/debian s{i} main\n")
        self.assertEqual(len(os.listdir(ar.HISTORY)), 3)


class Routes(Base):
    def setUp(self):
        super().setUp()
        self.c = support.client(support.make_app((ar.aptrepos_bp, "/aptrepos")))
        self.path = self.src("x.list")
        self.write(self.path, LIST)

    def entry(self, i):
        return ar.parse(self.path)[i]

    def test_toggle_keeps_the_line(self):
        e = self.entry(1)
        r = self.c.put("/aptrepos/api/entry", json={"path": self.path, "index": 1, "raw": e["raw"],
                                                    "only_enabled": True})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertIn("\ndeb [arch=amd64,arm64 signed-by=/k.gpg trusted=yes] https://repo.example/x stable main\n",
                      self.read(self.path))

    def test_changed_meanwhile(self):
        r = self.c.put("/aptrepos/api/entry", json={"path": self.path, "index": 0, "raw": "deb something else",
                                                    "only_enabled": False})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.read(self.path), LIST)

    def test_edit_add_delete(self):
        e = self.entry(0)
        self.c.put("/aptrepos/api/entry", json={"path": self.path, "index": 0, "raw": e["raw"],
                                                "uris": "http://mirror/debian", "suites": "trixie",
                                                "components": "main"})
        self.assertIn("deb http://mirror/debian trixie main # mirror", self.read(self.path))
        self.c.post("/aptrepos/api/entry", json={"path": self.path, "uris": "http://x/debian", "suites": "s",
                                                 "components": "main"})
        self.assertTrue(self.read(self.path).endswith("deb http://x/debian s main\n"))
        e = self.entry(2)
        self.c.delete("/aptrepos/api/entry", json={"path": self.path, "index": 2, "raw": e["raw"]})
        self.assertNotIn("deb-src", self.read(self.path))
        self.assertEqual(self.c.post("/aptrepos/api/entry", json={"path": "/etc/passwd"}).status_code, 400)

    def test_replace_uri(self):
        other = self.src("y.sources")
        self.write(other, SOURCES)
        r = self.c.post("/aptrepos/api/replace-uri", json={"old": "http://deb.debian.org/debian/",
                                                           "new": "http://nas.local:8070/debian"})
        self.assertEqual(sorted(r.get_json()["changed"]), sorted([self.path, other]))
        self.assertNotIn("deb.debian.org", self.read(self.path))
        self.assertIn("URIs: http://nas.local:8070/debian\n", self.read(other))
        self.assertEqual(self.c.post("/aptrepos/api/replace-uri", json={"old": "http://none/x", "new": "http://y/z"})
                         .status_code, 404)

    def test_files(self):
        new = self.src("new.list")
        self.assertEqual(self.c.put("/aptrepos/api/file", json={"path": new, "new": True, "text": "# empty"})
                         .status_code, 200)
        self.assertEqual(self.c.put("/aptrepos/api/file", json={"path": new, "new": True, "text": "x"}).status_code, 400)
        self.assertEqual(self.c.put("/aptrepos/api/file", json={"path": new, "old": "something else", "text": "y"})
                         .status_code, 409)
        self.assertEqual(self.c.get("/aptrepos/api/file", query_string={"path": "/etc/shadow"}).status_code, 400)
        self.c.delete("/aptrepos/api/file", query_string={"path": new})
        self.assertFalse(os.path.exists(new))
        # sources.list itself is emptied, never removed
        self.write(ar.SOURCES_LIST, "deb http://a/debian trixie main\n")
        self.c.delete("/aptrepos/api/file", query_string={"path": ar.SOURCES_LIST})
        self.assertEqual(self.read(ar.SOURCES_LIST), "")

    def test_history_restore(self):
        ar.commit(self.path, "# changed\n")
        hid = ar.history()[0]["id"]
        self.assertEqual(self.c.post("/aptrepos/api/history/restore", json={"id": hid}).status_code, 200)
        self.assertEqual(self.read(self.path), LIST)
        self.assertEqual(self.c.post("/aptrepos/api/history/restore", json={"id": "../../etc"}).status_code, 404)


class OwnRepositories(Base):
    def test_added_with_a_key(self):
        r = ar.add_repo({"name": "Example", "uris": "https://repo.example/debian", "suites": "stable",
                         "components": "main", "key_text": ASC_KEY.decode()})
        path, key = ar._own_paths("example")
        self.assertEqual(r["path"], path)
        self.assertTrue(os.path.exists(key + ".asc"))
        text = self.read(path)
        self.assertIn(f"Signed-By: {key}.asc", text)
        with support.db.get_db() as conn:
            row = conn.execute("SELECT * FROM aptrepos_repos").fetchone()
        self.assertEqual((row["name"], row["key_name"]), ("example", "thothnas-repo-example.asc"))
        with self.assertRaises(ValueError):
            ar.add_repo({"name": "example", "uris": "https://x/d", "suites": "s", "components": "main"})
        ar.commit(path, None)
        ar.remove_own_key(path)
        ar._sync_own(path)
        self.assertFalse(os.path.exists(key + ".asc"))
        with support.db.get_db() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM aptrepos_repos").fetchone())

    def test_refused(self):
        for d, why in (({"name": "My Repo"}, "short name"), ({"name": "x", "key_text": "not a key"}, "OpenPGP"),
                       ({"name": "x", "key_url": "ftp://k"}, "https://")):
            with self.subTest(d), self.assertRaises(ValueError) as e:
                ar.add_repo({"uris": "https://x/d", "suites": "s", "components": "main", **d})
            self.assertIn(why, str(e.exception))
        self.assertEqual(os.listdir(ar.KEYRINGS), [])

    def test_key_dropped_when_apt_refuses(self):
        self.problems.clear()
        with mock.patch.object(ar, "commit", side_effect=RuntimeError("apt can't use that")):
            with self.assertRaises(RuntimeError):
                ar.add_repo({"name": "x", "uris": "https://x/d", "suites": "s", "components": "main",
                             "key_text": ASC_KEY.decode()})
        self.assertEqual(os.listdir(ar.KEYRINGS), [])

    def test_key_kinds(self):
        self.assertEqual(ar._key_kind(ASC_KEY), "asc")
        self.assertEqual(ar._key_kind(b"\x99\x01\x0d"), "gpg")
        with self.assertRaises(ValueError):
            ar._key_kind(b"hello")


class OwnKey(Base):
    """ThothNAS's own repository: its key is put back when a package took it
    away and left the sources file"""

    def setUp(self):
        super().setUp()
        root = support.scratch("ownkey-")
        self.sources = os.path.join(self.dirs["sources.list.d"], "thothnas.sources")
        self.key = os.path.join(root, "keyrings", "thothnas-archive-keyring.gpg")
        self.bundled = os.path.join(root, "bundled.gpg")
        with open(self.bundled, "wb") as f:
            f.write(b"\x99key")
        for p in (mock.patch.object(ar, "OWN_SOURCES", self.sources),
                  mock.patch.object(ar, "OWN_KEYRING", self.key),
                  mock.patch.object(ar, "BUNDLED_KEYRING", self.bundled)):
            p.start()
            self.addCleanup(p.stop)

    def sources_naming(self, key):
        self.write(self.sources, f"Types: deb\nURIs: https://example.org/thothnas/\nSuites: testing\n"
                                 f"Components: main\nSigned-By: {key}\n")

    def test_put_back(self):
        self.sources_naming(self.key)
        self.assertIn("Put back", ar.repair_own_key())
        with open(self.key, "rb") as f:
            self.assertEqual(f.read(), b"\x99key")
        self.assertEqual(os.stat(self.key).st_mode & 0o777, 0o644)
        self.assertEqual(ar.repair_own_key(), "", "once there, it's left alone")

    def test_left_alone(self):
        # No sources file: the owner removed the repository
        self.assertEqual(ar.repair_own_key(), "")
        self.assertFalse(os.path.exists(self.key))
        # A sources file naming another key: the owner's own choice
        self.sources_naming("/etc/apt/keyrings/other.gpg")
        self.assertEqual(ar.repair_own_key(), "")
        self.assertFalse(os.path.exists(self.key))
        # A key already there isn't replaced
        self.sources_naming(self.key)
        os.makedirs(os.path.dirname(self.key))
        with open(self.key, "wb") as f:
            f.write(b"theirs")
        self.assertEqual(ar.repair_own_key(), "")
        with open(self.key, "rb") as f:
            self.assertEqual(f.read(), b"theirs")

    def test_no_copy(self):
        """A package built without the key has no copy to put back"""
        self.sources_naming(self.key)
        os.remove(self.bundled)
        self.assertEqual(ar.repair_own_key(), "")
        self.assertFalse(os.path.exists(self.key))


if __name__ == "__main__":
    unittest.main()
