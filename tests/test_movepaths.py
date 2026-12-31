#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for moving a mount point with everything that uses it:
svc.moved_path (folder by folder, never /srv/disk10 for /srv/disk1), the
rewriters paths_query and paths_setting build, path_moves' groups (updated,
folders above, patterns and mentions to check by hand), move_paths in one
transaction, apply_moved, every section's registrations, and the Move on
Filesystems › fstab: its checks, the bind mount while it moves, putting
everything back when a step fails, and the symlink left at the old place.
/etc/fstab, /proc/self/mountinfo and mount are scratch files or faked.
Runs without root:

    python3 tests/test_movepaths.py
"""

import importlib
import json
import os
import unittest
from unittest import mock

import support

import db
import restore
from modules import compose, filetools, samba, scripts, svc  # noqa: F401 (samba: its share registration)
from modules import filesystems as fs

B, E = fs.FSTAB_BEGIN, fs.FSTAB_END


def import_every_section():
    """Every module under modules/, so all their registrations are made."""
    for name in sorted(os.listdir(os.path.join(support.REPO, "modules"))):
        if name.endswith(".py") and name != "__init__.py":
            importlib.import_module(f"modules.{name[:-3]}")


class Scratch(unittest.TestCase):
    """A table of its own for the rewriters, and registries holding only
    what a test registers."""

    def setUp(self):
        with db.get_db() as conn:
            conn.execute("DROP TABLE IF EXISTS t_paths")
            conn.execute("CREATE TABLE t_paths (id INTEGER PRIMARY KEY, name TEXT, kind TEXT DEFAULT 'local', "
                         "path TEXT UNIQUE, many TEXT, js TEXT)")
            conn.execute("DELETE FROM settings WHERE key LIKE 'tmove_%'")
        for name in ("PATH_USERS", "BACKUP_DESTS", "MENTIONS"):
            p = mock.patch.object(svc, name, [])
            p.start()
            self.addCleanup(p.stop)

    def add(self, **row):
        cols = ", ".join(row)
        with db.get_db() as conn:
            return conn.execute(f"INSERT INTO t_paths ({cols}) VALUES ({', '.join('?' for _ in row)})",
                                list(row.values())).lastrowid

    def value(self, row_id, col):
        with db.get_db() as conn:
            return conn.execute(f"SELECT {col} FROM t_paths WHERE id = ?", (row_id,)).fetchone()[0]

    def setting(self, key):
        with db.get_db() as conn:
            r = conn.execute("SELECT value FROM settings WHERE key = ?", ("tmove_" + key,)).fetchone()
        return r[0] if r else None


class MovedPath(unittest.TestCase):
    def test_moved(self):
        cases = {
            "/srv/disk1": "/srv/media",
            "/srv/disk1/films": "/srv/media/films",
            "/srv/disk1/films/": "/srv/media/films/",
            "/srv/disk1/": "/srv/media/",
            "/srv/disk1/a b/c": "/srv/media/a b/c",
            "/srv/disk1/.": "/srv/media/.",
            "/srv/disk1//films": "/srv/media//films",
            "/srv//disk1/films": "/srv/media/films",
            "/srv/disk1/films/../tv": "/srv/media/films/../tv",
        }
        for path, want in cases.items():
            with self.subTest(path):
                self.assertEqual(svc.moved_path(path, "/srv/disk1", "/srv/media"), want)

    def test_not_moved(self):
        for path in ("/srv/disk10", "/srv/disk10/films", "/srv/disk1-old", "/srv/disk1.bak", "/srv",
                     "/", "/data/srv/disk1", "srv/disk1/films", "nas:/srv/disk1", "//nas/srv/disk1", "",
                     "/srv/disk", None):
            with self.subTest(path):
                self.assertIsNone(svc.moved_path(path, "/srv/disk1", "/srv/media"))

    def test_old_and_new_written_loosely(self):
        self.assertEqual(svc.moved_path("/srv/disk1/x", "/srv/disk1/", "/srv/media/"), "/srv/media/x")
        self.assertEqual(svc.moved_path("/srv/disk1/x", "/srv//disk1", "/mnt/a/b"), "/mnt/a/b/x")

    def test_deeper_and_shallower(self):
        self.assertEqual(svc.moved_path("/srv/disk1/x", "/srv/disk1", "/mnt/pool/disks/one"), "/mnt/pool/disks/one/x")
        self.assertEqual(svc.moved_path("/mnt/a/b/c/x", "/mnt/a/b/c", "/d"), "/d/x")

    def test_patterns(self):
        reach = svc._pattern_reaches
        self.assertTrue(reach("/srv/disk*", "/srv/disk1"))
        self.assertTrue(reach("/srv/*/media", "/srv/disk1"))
        self.assertTrue(reach("/srv/disk[0-9]", "/srv/disk1"))
        self.assertTrue(reach("/srv/disk?", "/srv/disk1"))
        self.assertFalse(reach("/srv/disk*", "/mnt/disk1"))
        self.assertFalse(reach("/srv/data*", "/srv/disk1"))
        self.assertFalse(reach("/srv/disk?", "/srv/disk10"))
        self.assertFalse(reach("/*", "/srv/disk1"), "one part can't reach two levels down")

    def test_mentions_re(self):
        r = svc.mentions_re("/srv/disk1")
        for text in ("/srv/disk1", "x=/srv/disk1/films", "- /srv/disk1:/data", '"/srv/disk1"', "'/srv/disk1/'",
                     "cd /srv/disk1 && ls", "volumes:\n  - /srv/disk1/app:/config\n"):
            with self.subTest(text):
                self.assertTrue(r.search(text))
        for text in ("/srv/disk10", "/srv/disk1-old", "/srv/disk1.bak", "/data/srv/disk1", "./srv/disk1",
                     "/srv/disk1_x"):
            with self.subTest(text):
                self.assertFalse(r.search(text))


class Parsing(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(svc._parse_paths_query("SELECT 'share ' || name, path FROM samba_shares"),
                         [("'share ' || name", "samba_shares", "path", None)])

    def test_where_and_union(self):
        parts = svc._parse_paths_query("SELECT 'job ' || COALESCE(name, id), source FROM rsnapshot_jobs UNION ALL "
                                       "SELECT 'job', dest FROM rsync_jobs WHERE mode != 'push'")
        self.assertEqual(parts, [("'job ' || COALESCE(name, id)", "rsnapshot_jobs", "source", None),
                                 ("'job'", "rsync_jobs", "dest", "mode != 'push'")])

    def test_where_with_commas(self):
        parts = svc._parse_paths_query("SELECT 'r ' || name, path FROM borg_repos WHERE COALESCE(remote_host, '') = ''")
        self.assertEqual(parts[0][1:], ("borg_repos", "path", "COALESCE(remote_host, '') = ''"))

    def test_expressions_are_not_rewritable(self):
        self.assertIsNone(svc._parse_paths_query("SELECT 'x', '/sftp/' || username FROM sftp_shares"))
        self.assertIsNone(svc._parse_paths_query("SELECT 'x', path FROM a JOIN b ON a.id = b.id"))
        self.assertIsNone(svc._parse_paths_query("SELECT 'x', path FROM a UNION ALL SELECT 'y', 'z' || q FROM b"))
        self.assertFalse(hasattr(svc.paths_query("SELECT 'x', '/a/' || name FROM t"), "rewrite"))


class Rewriters(Scratch):
    def move(self, source, old="/srv/disk1", new="/srv/media"):
        with db.get_db() as conn:
            return source.rewrite(conn, old, new)

    def test_plain_column(self):
        a = self.add(name="a", path="/srv/disk1/films")
        b = self.add(name="b", path="/srv/disk10/films")
        c = self.add(name="c", path="/srv/disk1")
        done = self.move(svc.paths_query("SELECT 'item ' || name, path FROM t_paths"))
        self.assertEqual(self.value(a, "path"), "/srv/media/films")
        self.assertEqual(self.value(b, "path"), "/srv/disk10/films", "a sibling with the same start stays")
        self.assertEqual(self.value(c, "path"), "/srv/media")
        self.assertEqual(sorted(done), [("item a", "/srv/disk1/films", "/srv/media/films"),
                                        ("item c", "/srv/disk1", "/srv/media")])

    def test_where_respected(self):
        a = self.add(name="a", kind="local", path="/srv/disk1/x")
        b = self.add(name="b", kind="remote", path="/srv/disk1/y")
        self.move(svc.paths_query("SELECT name, path FROM t_paths WHERE kind = 'local'"))
        self.assertEqual(self.value(a, "path"), "/srv/media/x")
        self.assertEqual(self.value(b, "path"), "/srv/disk1/y", "rows the query leaves out aren't changed")

    def test_split_lines_keeps_the_rest(self):
        a = self.add(name="a", many="/srv/disk1/photos\n  /srv/disk10/music\n/home/anna\n/srv/disk1/docs/  \n")
        done = self.move(svc.paths_query("SELECT name, many FROM t_paths", split="\n"))
        self.assertEqual(self.value(a, "many"), "/srv/media/photos\n  /srv/disk10/music\n/home/anna\n/srv/media/docs/  \n")
        self.assertEqual([d[1:] for d in done], [("/srv/disk1/photos", "/srv/media/photos"),
                                                 ("/srv/disk1/docs/", "/srv/media/docs/")])

    def test_split_colons(self):
        """MergerFS branches; a pattern among them stays as it is."""
        a = self.add(name="pool", many="/srv/disk1:/srv/disk2:/srv/disk*:/srv/disk1/sub")
        self.move(svc.paths_query("SELECT name, many FROM t_paths", split=":"))
        self.assertEqual(self.value(a, "many"), "/srv/media:/srv/disk2:/srv/disk*:/srv/media/sub")

    def test_split_commas(self):
        a = self.add(name="t", many="/srv/disk1/a.img,/dev/sdb,/srv/disk1/b.img")
        self.move(svc.paths_query("SELECT name, many FROM t_paths", split=","))
        self.assertEqual(self.value(a, "many"), "/srv/media/a.img,/dev/sdb,/srv/media/b.img")

    def test_json(self):
        ns = [{"path": "/srv/disk1/vm.img", "nsid": 1, "enabled": True}, {"path": "/dev/sdc", "nsid": 2},
              {"path": "/srv/disk10/x.img", "nsid": 3}, "not an object"]
        a = self.add(name="nvme", js=json.dumps(ns))
        done = self.move(svc.paths_query("SELECT name, js FROM t_paths", json_key="path"))
        got = json.loads(self.value(a, "js"))
        self.assertEqual(got[0], {"path": "/srv/media/vm.img", "nsid": 1, "enabled": True}, "the other keys stay")
        self.assertEqual(got[1:], ns[1:])
        self.assertEqual([d[1:] for d in done], [("/srv/disk1/vm.img", "/srv/media/vm.img")])

    def test_bad_json_left_alone(self):
        a = self.add(name="nvme", js="{not json")
        self.assertEqual(self.move(svc.paths_query("SELECT name, js FROM t_paths", json_key="path")), [])
        self.assertEqual(self.value(a, "js"), "{not json")

    def test_union_of_two_columns(self):
        a = self.add(name="link", path="/srv/disk1/x", many="/home/anna/x")
        b = self.add(name="link2", path="/home/y", many="/srv/disk1/y")
        self.move(svc.paths_query("SELECT 'src', path FROM t_paths UNION ALL SELECT 'dest', many FROM t_paths"))
        self.assertEqual((self.value(a, "path"), self.value(a, "many")), ("/srv/media/x", "/home/anna/x"))
        self.assertEqual((self.value(b, "path"), self.value(b, "many")), ("/home/y", "/srv/media/y"))

    def test_nulls_and_empty(self):
        a = self.add(name="a", path=None, many="", js=None)
        for src in (svc.paths_query("SELECT name, path FROM t_paths"),
                    svc.paths_query("SELECT name, many FROM t_paths", split="\n"),
                    svc.paths_query("SELECT name, js FROM t_paths", json_key="path")):
            self.assertEqual(self.move(src), [])
        self.assertIsNone(self.value(a, "path"))

    def test_settings(self):
        db.set_settings({"tmove_folder": "/srv/disk1/s3", "tmove_other": "/srv/disk10"})
        defaults = {"folder": "", "other": "", "cache": "/srv/disk1/cache", "off": ""}
        read = lambda: svc.settings("tmove_", defaults)
        src = svc.paths_setting(read, {"folder": "buckets", "other": "other", "cache": "cache", "off": "off"}, "tmove_")
        done = self.move(src)
        self.assertEqual(self.setting("folder"), "/srv/media/s3")
        self.assertEqual(self.setting("other"), "/srv/disk10")
        self.assertEqual(self.setting("cache"), "/srv/media/cache", "a default inside the folder is stored moved")
        self.assertIsNone(self.setting("off"))
        self.assertEqual(sorted(done), [("buckets", "/srv/disk1/s3", "/srv/media/s3"),
                                        ("cache", "/srv/disk1/cache", "/srv/media/cache")])

    def test_settings_without_prefix_only_list(self):
        src = svc.paths_setting(lambda: {"folder": "/srv/disk1"}, {"folder": "x"})
        self.assertEqual(src(), [("x", "/srv/disk1")])
        self.assertFalse(hasattr(src, "rewrite"))


class Plan(Scratch):
    def test_groups(self):
        self.add(name="films", path="/srv/disk1/films")
        self.add(name="all", path="/srv")
        self.add(name="other", path="/srv/disk10")
        self.add(name="remote", path="nas:/srv/disk1")
        svc.register_paths("Samba", "/samba/", svc.paths_query("SELECT 'share ' || name, path FROM t_paths"))
        svc.register_paths("KVM", "/kvm/", lambda: [("pool vms", "/srv/disk1/vms")])
        svc.register_paths("MergerFS", "/mergerfs/", lambda: [("pool big", "/srv/disk*"), ("pool x", "/mnt/d*")])
        svc.register_mentions("Compose", "/compose/", lambda folder: [("stack app", f"{folder}/../app/compose.yml")])
        p = svc.path_moves("/srv/disk1", "/srv/media")
        self.assertEqual(p["update"], [{"section": "Samba", "url": "/samba/", "what": "share films",
                                        "path": "/srv/disk1/films", "new": "/srv/media/films"}])
        self.assertEqual([(a["what"], a["still"]) for a in p["above"]], [("share all", True)])
        manual = {m["what"]: m["why"] for m in p["manual"]}
        self.assertEqual(set(manual), {"pool vms", "pool big", "stack app"})
        self.assertIn("change it on its page", manual["pool vms"])
        self.assertIn("no longer matches", manual["pool big"])
        self.assertIn("by hand", manual["stack app"])

    def test_above_not_kept(self):
        svc.register_paths("rsync", "/rsync/", lambda: [("job all", "/srv")])
        p = svc.path_moves("/srv/disk1", "/mnt/media")
        self.assertEqual([(a["what"], a["still"]) for a in p["above"]], [("job all", False)])

    def test_pattern_still_matching(self):
        svc.register_paths("MergerFS", "/mergerfs/", lambda: [("pool big", "/srv/disk*")])
        p = svc.path_moves("/srv/disk1", "/srv/disk9")
        self.assertIn("check it still fits", p["manual"][0]["why"])

    def test_pattern_inside_is_rewritten(self):
        """A pattern below the folder moves like any path: the moved part has no wildcard."""
        a = self.add(name="pool", many="/srv/disk1/part*")
        svc.register_paths("MergerFS", "/mergerfs/", svc.paths_query("SELECT name, many FROM t_paths", split=":"))
        p = svc.path_moves("/srv/disk1", "/srv/media")
        self.assertEqual([u["new"] for u in p["update"]], ["/srv/media/part*"])
        svc.move_paths("/srv/disk1", "/srv/media")
        self.assertEqual(self.value(a, "many"), "/srv/media/part*")

    def test_same_path_listed_once(self):
        """rsync's destination is both a folder it uses and a backup destination."""
        self.add(name="nightly", path="/srv/disk1/backup")
        src = svc.paths_query("SELECT 'job ' || name, path FROM t_paths")
        svc.register_paths("rsync", "/rsync/", src)
        svc.register_backup_dests("rsync", "/rsync/", src)
        self.assertEqual(len(svc.path_moves("/srv/disk1", "/srv/media")["update"]), 1)
        self.assertEqual(len(svc.move_paths("/srv/disk1", "/srv/media")["moved"]), 1)

    def test_backup_dests_are_moved(self):
        a = self.add(name="vm1", path="/srv/disk1/vmbackup")
        svc.register_backup_dests("MicroVMs", "/microvm/", svc.paths_query("SELECT name, path FROM t_paths"))
        r = svc.move_paths("/srv/disk1", "/srv/media")
        self.assertEqual(self.value(a, "path"), "/srv/media/vmbackup")
        self.assertEqual(r["apply"], ["microvm"])

    def test_a_broken_source_is_skipped(self):
        def broken():
            raise RuntimeError("no table")
        svc.register_paths("Broken", "/broken/", broken)
        svc.register_mentions("Broken", "/broken/", lambda folder: 1 / 0)
        svc.register_paths("Samba", "/samba/", lambda: [("share a", "/srv/disk1/a")])
        with self.assertLogs(level="ERROR"):
            p = svc.path_moves("/srv/disk1", "/srv/media")
        self.assertEqual([m["what"] for m in p["manual"]], ["share a"])

    def test_nothing_uses_it(self):
        self.add(name="x", path="/srv/disk2")
        svc.register_paths("Samba", "/samba/", svc.paths_query("SELECT name, path FROM t_paths"))
        self.assertEqual(svc.path_moves("/srv/disk1", "/srv/media"), {"update": [], "above": [], "manual": []})
        self.assertEqual(svc.move_paths("/srv/disk1", "/srv/media"), {"moved": [], "apply": []})

    def test_path_users_still_lists(self):
        """Registering with apply= doesn't change what an unmount warns about."""
        svc.register_paths("Samba", "/samba/", lambda: [("share a", "/srv/disk1/a")], apply="samba")
        self.assertEqual(svc.path_users(["/srv/disk1"]),
                         [{"section": "Samba", "url": "/samba/", "what": "share a", "path": "/srv/disk1/a"}])


class Move(Scratch):
    def test_apply_names(self):
        self.add(name="a", path="/srv/disk1/a", many="/srv/disk1/b")
        fn = lambda old, new, write: 0
        svc.register_paths("Samba", "/samba/", svc.paths_query("SELECT name, path FROM t_paths"))
        svc.register_paths("Files", "/filebrowser/", svc.paths_query("SELECT name, many FROM t_paths"), apply=fn)
        svc.register_paths("NFS", "/nfs/", svc.paths_query("SELECT name, js FROM t_paths"))  # nothing moves
        r = svc.move_paths("/srv/disk1", "/srv/media")
        self.assertEqual(r["apply"], ["samba", fn], "only sections with something moved")

    def test_all_or_nothing(self):
        """A UNIQUE path already taken at the new place: nothing is changed."""
        a = self.add(name="a", path="/srv/disk1/x", many="/srv/disk1/m")
        self.add(name="b", path="/srv/media/x")
        db.set_settings({"tmove_folder": "/srv/disk1/f"})
        svc.register_paths("S", "/s/", svc.paths_setting(lambda: svc.settings("tmove_", {"folder": ""}),
                                                          {"folder": "f"}, "tmove_"))
        svc.register_paths("M", "/m/", svc.paths_query("SELECT name, many FROM t_paths"))
        svc.register_paths("P", "/p/", svc.paths_query("SELECT name, path FROM t_paths"))
        with self.assertRaises(Exception):
            svc.move_paths("/srv/disk1", "/srv/media")
        self.assertEqual(self.value(a, "many"), "/srv/disk1/m")
        self.assertEqual(self.value(a, "path"), "/srv/disk1/x")
        self.assertEqual(self.setting("folder"), "/srv/disk1/f")

    def test_twice_is_harmless(self):
        a = self.add(name="a", path="/srv/disk1/x")
        svc.register_paths("P", "/p/", svc.paths_query("SELECT name, path FROM t_paths"))
        svc.move_paths("/srv/disk1", "/srv/media")
        self.assertEqual(svc.move_paths("/srv/disk1", "/srv/media")["moved"], [])
        self.assertEqual(self.value(a, "path"), "/srv/media/x")

    def test_and_back(self):
        a = self.add(name="a", path="/srv/disk1/x/", many="/srv/disk1\n/srv/disk1/y")
        svc.register_paths("P", "/p/", svc.paths_query("SELECT name, path FROM t_paths"))
        svc.register_paths("M", "/m/", svc.paths_query("SELECT name, many FROM t_paths", split="\n"))
        svc.move_paths("/srv/disk1", "/mnt/elsewhere/deep")
        svc.move_paths("/mnt/elsewhere/deep", "/srv/disk1")
        self.assertEqual((self.value(a, "path"), self.value(a, "many")), ("/srv/disk1/x/", "/srv/disk1\n/srv/disk1/y"))


class ApplyMoved(unittest.TestCase):
    def setUp(self):
        self.ran = []
        steps = {
            "samba": {"stage": "sharing", "fn": self.step("samba"), "feature": "samba"},
            "mergerfs": {"stage": "mounts", "fn": self.step("mergerfs"), "feature": "mergerfs"},
            "minidlna": {"stage": "sharing", "fn": self.step("minidlna"), "feature": "minidlna"},
            "sharelinks": {"stage": "sharing", "fn": self.step("sharelinks", rc=3), "feature": None},
            "nfs": {"stage": "sharing", "fn": self.boom, "feature": None},
        }
        for p in (mock.patch.dict(restore.APPLY, steps, clear=True),
                  mock.patch("features.is_installed", side_effect=lambda f: f != "minidlna")):
            p.start()
            self.addCleanup(p.stop)

    def step(self, name, rc=0):
        def fn(write):
            self.ran.append(name)
            write(f"{name} written\n")
            return rc
        return fn

    def boom(self, write):
        self.ran.append("nfs")
        raise RuntimeError("exportfs went away")

    def test_order_features_and_failures(self):
        out, called = [], []
        fn = lambda old, new, write: called.append((old, new)) or 0
        with self.assertLogs(level="ERROR"):
            rc = svc.apply_moved(["samba", "minidlna", "nfs", "mergerfs", "sharelinks", "unknown", fn],
                                 "/srv/disk1", "/srv/media", out.append)
        self.assertEqual(self.ran, ["mergerfs", "nfs", "samba", "sharelinks"],
                         "in restore stage order; minidlna isn't installed; one failing doesn't stop the rest")
        self.assertEqual(called, [("/srv/disk1", "/srv/media")])
        self.assertEqual(rc, 1, "the first failure's code")
        self.assertIn("exportfs went away", "".join(out))

    def test_all_fine(self):
        self.assertEqual(svc.apply_moved(["samba"], "/a", "/b", lambda s: None), 0)
        self.assertEqual(svc.apply_moved([], "/a", "/b", lambda s: None), 0)

    def test_function_failing(self):
        out = []
        with self.assertLogs(level="ERROR"):
            rc = svc.apply_moved([lambda o, n, w: 1 / 0], "/a", "/b", out.append)
        self.assertEqual(rc, 1)


class EverySection(unittest.TestCase):
    """The real registrations of every section."""

    # Read from a tool, not the database; listed for checking by hand
    NOT_REWRITABLE = {("KVM / VMs", "_pool_folders")}

    @classmethod
    def setUpClass(cls):
        import_every_section()

    def test_every_source_can_move(self):
        missing = []
        for section, url, source, apply in svc.PATH_USERS + svc.BACKUP_DESTS:
            if not getattr(source, "rewrite", None) and (section, source.__name__) not in self.NOT_REWRITABLE:
                missing.append(f"{section} ({url})")
        self.assertEqual(missing, [], "these register folders a move can't rewrite: use paths_query with a "
                                      "plain column, paths_setting with the prefix, or list them here")

    def test_every_query_runs(self):
        """Each rewriter's SELECT is valid against the real schema (a move
        of a folder nothing uses changes nothing)."""
        r = svc.move_paths("/nonexistent/old", "/nonexistent/new")
        self.assertEqual(r["moved"], [])

    def test_apply_names_are_restore_steps(self):
        """Sections whose files are written from their paths name a restore
        step that exists (or a function); the rest have nothing to rewrite."""
        no_files = {"settings", "borgbackup", "kvm", "filebrowser", "btrfs", "bcachefs", "sysbackup"}
        for section, url, source, apply in svc.PATH_USERS + svc.BACKUP_DESTS:
            a = svc._apply_for(url, apply)
            with self.subTest(section):
                self.assertTrue(callable(a) or a in restore.APPLY or a in no_files, f"{section}: {a!r}")

    def test_every_mention_finder_runs(self):
        for section, url, find in svc.MENTIONS:
            with self.subTest(section):
                self.assertEqual(find("/nonexistent/old"), [])

    def test_real_tables(self):
        support.clear("samba_shares", "nfs_exports", "rsync_jobs", "mergerfs_pools", "restic_jobs",
                      "nvmet_subsystems", "compose_env_vars", "share_links", "tgt_targets")
        with db.get_db() as conn:
            conn.execute("DELETE FROM settings WHERE key IN ('tftp_folder', 's3_folder')")
            conn.execute("INSERT INTO samba_shares (name, path) VALUES ('films', '/srv/disk1/films')")
            conn.execute("INSERT INTO samba_shares (name, path) VALUES ('other', '/srv/disk10/films')")
            conn.execute("INSERT INTO nfs_exports (path) VALUES ('/srv/disk1')")
            conn.execute("INSERT INTO mergerfs_pools (name, paths, mountpoint) VALUES ('pool', '/srv/disk1:/srv/disk2', '/srv/pool')")
            conn.execute("INSERT INTO compose_env_vars (name, value, scope) VALUES ('MEDIA', '/srv/disk1/media', 'global')")
            conn.execute("INSERT INTO compose_env_vars (name, value, scope) VALUES ('TZ', 'Europe/Berlin', 'global')")
            conn.execute("INSERT INTO tgt_targets (name, iqn, backing) VALUES ('t', 'iqn.x:t', '/srv/disk1/a.img,/dev/sdc')")
        db.set_settings({"s3_folder": "/srv/disk1/s3"})
        r = svc.move_paths("/srv/disk1", "/srv/media")
        with db.get_db() as conn:
            q = lambda sql: conn.execute(sql).fetchone()[0]
            self.assertEqual(q("SELECT path FROM samba_shares WHERE name = 'films'"), "/srv/media/films")
            self.assertEqual(q("SELECT path FROM samba_shares WHERE name = 'other'"), "/srv/disk10/films")
            self.assertEqual(q("SELECT path FROM nfs_exports"), "/srv/media")
            self.assertEqual(q("SELECT paths FROM mergerfs_pools"), "/srv/media:/srv/disk2")
            self.assertEqual(q("SELECT mountpoint FROM mergerfs_pools"), "/srv/pool")
            self.assertEqual(q("SELECT value FROM compose_env_vars WHERE name = 'MEDIA'"), "/srv/media/media")
            self.assertEqual(q("SELECT value FROM compose_env_vars WHERE name = 'TZ'"), "Europe/Berlin")
            self.assertEqual(q("SELECT backing FROM tgt_targets"), "/srv/media/a.img,/dev/sdc")
            self.assertEqual(q("SELECT value FROM settings WHERE key = 's3_folder'"), "/srv/media/s3")
        self.assertTrue({"samba", "nfs", "mergerfs", "compose", "tgt", "s3"} <= set(r["apply"]), r["apply"])


class BorgRelocate(unittest.TestCase):
    """borg remembers where a repository was; after a move each moved one is
    opened once with relocation allowed, so later backups don't refuse it."""

    def setUp(self):
        from modules import borgbackup
        self.borg = borgbackup
        support.clear("borg_repos")
        with db.get_db() as conn:
            for name, path, host, init in (("moved", "/srv/media/repo", "", 1), ("new", "/srv/media/fresh", "", 0),
                                           ("other", "/srv/disk2/repo", "", 1), ("remote", "/srv/media/r", "nas", 1)):
                conn.execute("INSERT INTO borg_repos (name, path, remote_host, initialized) VALUES (?, ?, ?, ?)",
                             (name, path, host, init))
        self.calls = []
        for p in (mock.patch.object(borgbackup.shutil, "which", return_value="/usr/bin/borg"),
                  mock.patch.object(borgbackup, "_capture", side_effect=self.capture)):
            p.start()
            self.addCleanup(p.stop)
        self.rc = 0

    def capture(self, repo, args, timeout=300, relocated=False):
        self.calls.append((repo["name"], args, relocated))
        return self.rc, "Repository ID: x" if not self.rc else "Repository does not exist"

    def test_only_moved_local_initialized(self):
        out = []
        self.assertEqual(self.borg.relocate_moved("/srv/disk1", "/srv/media", out.append), 0)
        self.assertEqual(self.calls, [("moved", ["info"], True)])
        self.assertIn("now known at /srv/media/repo", "".join(out))

    def test_failure_reported(self):
        self.rc = 2
        out = []
        self.assertEqual(self.borg.relocate_moved("/srv/disk1", "/srv/media", out.append), 2)
        self.assertIn("doesn't open", "".join(out))

    def test_without_borg(self):
        with mock.patch.object(self.borg.shutil, "which", return_value=None):
            self.assertEqual(self.borg.relocate_moved("/srv/disk1", "/srv/media", lambda s: None), 0)
        self.assertEqual(self.calls, [])

    def test_run_after_a_move(self):
        """move_paths names it once, though repositories are registered twice."""
        r = svc.move_paths("/srv/media", "/srv/media2")
        self.assertEqual([a for a in r["apply"] if callable(a)].count(self.borg.relocate_moved), 1)


class Mentions(unittest.TestCase):
    def test_compose_files(self):
        support.clear("compose_files")
        root = support.scratch("stacks-")
        for name, text in (("app", "services:\n  a:\n    volumes:\n      - /srv/disk1/app:/config\n"),
                           ("other", "services:\n  b:\n    volumes:\n      - /srv/disk10/b:/config\n"),
                           ("env", "services:\n  c:\n    image: x\n")):
            os.makedirs(os.path.join(root, name))
            with open(os.path.join(root, name, "compose.yml"), "w") as f:
                f.write(text)
        with open(os.path.join(root, "env", ".env"), "w") as f:
            f.write("DATA=/srv/disk1/c\n")
        with db.get_db() as conn:
            for name in ("app", "other", "env", "gone"):
                conn.execute("INSERT INTO compose_files (name, path) VALUES (?, ?)", (name, os.path.join(root, name)))
        found = compose._mentions("/srv/disk1")
        self.assertEqual(found, [("stack app", os.path.join(root, "app", "compose.yml")),
                                 ("stack env", os.path.join(root, "env", ".env"))])

    def test_scripts(self):
        support.clear("scripts", "script_jobs")
        with db.get_db() as conn:
            conn.execute("INSERT INTO scripts (name, body) VALUES ('clean', 'rm -rf /srv/disk1/tmp/*')")
            conn.execute("INSERT INTO scripts (name, body) VALUES ('other', 'ls /srv/disk10')")
            sid = conn.execute("INSERT INTO scripts (name, body) VALUES ('args', 'ls \"$1\"')").lastrowid
            conn.execute("INSERT INTO script_jobs (name, script_id, args) VALUES ('nightly', ?, '/srv/disk1')", (sid,))
        self.assertEqual(scripts._mentions("/srv/disk1"),
                         [("script clean", "its text"), ("scheduled run nightly", "its arguments")])


class Relink(unittest.TestCase):
    def setUp(self):
        support.clear("symlinks")
        self.root = support.scratch("relink-")
        self.old, self.new = os.path.join(self.root, "disk1"), os.path.join(self.root, "media")
        os.makedirs(os.path.join(self.new, "films"))
        os.makedirs(os.path.join(self.root, "home"))

    def link(self, source, dest, target=None):
        os.symlink(target or source, dest)
        with db.get_db() as conn:
            conn.execute("INSERT INTO symlinks (source, dest, enabled) VALUES (?, ?, 1)", (source, dest))

    def test_repointed(self):
        # Already rewritten in the database by move_paths; the links on disk still point at the old place
        outside = os.path.join(self.root, "home", "films")
        self.link(os.path.join(self.new, "films"), outside, target=os.path.join(self.old, "films"))
        inside = os.path.join(self.new, "latest")
        self.link(os.path.join(self.new, "films"), inside, target=os.path.join(self.old, "films"))
        out = []
        self.assertEqual(filetools.relink_moved(self.old, self.new, out.append), 0)
        self.assertEqual(os.readlink(outside), os.path.join(self.new, "films"))
        self.assertEqual(os.readlink(inside), os.path.join(self.new, "films"))

    def test_others_left_alone(self):
        elsewhere = os.path.join(self.root, "home", "x")
        self.link(os.path.join(self.new, "films"), elsewhere, target="/somewhere/else")
        unrelated = os.path.join(self.root, "home", "y")
        self.link("/opt/thing", unrelated, target="/opt/old-thing")
        out = []
        filetools.relink_moved(self.old, self.new, out.append)
        self.assertEqual(os.readlink(elsewhere), "/somewhere/else")
        self.assertIn("left as it is", "".join(out))
        self.assertEqual(os.readlink(unrelated), "/opt/old-thing", "a link the move didn't change isn't touched")

    def test_file_in_the_way(self):
        dest = os.path.join(self.root, "home", "f")
        with open(dest, "w") as f:
            f.write("x")
        with db.get_db() as conn:
            conn.execute("INSERT INTO symlinks (source, dest, enabled) VALUES (?, ?, 1)",
                         (os.path.join(self.new, "films"), dest))
        out = []
        self.assertEqual(filetools.relink_moved(self.old, self.new, out.append), 1)
        self.assertTrue(os.path.isfile(dest) and not os.path.islink(dest))


class FstabMove(unittest.TestCase):
    """The Move on Filesystems › fstab, on scratch folders."""

    def setUp(self):
        support.clear("fs_mounts", "samba_shares")
        self.root = support.scratch("move-")
        self.old, self.new = os.path.join(self.root, "disk1"), os.path.join(self.root, "media")
        os.makedirs(self.old)
        self.fstab = os.path.join(self.root, "fstab")
        with open(self.fstab, "w") as f:
            f.write("UUID=root / ext4 defaults 0 1\n")
        self.mountinfo = os.path.join(self.root, "mountinfo")
        self.mounts = [self.old]
        self.commands, self.fail = [], {}
        self.applied = []
        for p in (mock.patch.object(fs, "FSTAB", self.fstab),
                  mock.patch.object(fs, "MOUNTINFO", self.mountinfo),
                  mock.patch.object(fs, "run_playbook", side_effect=self.playbook),
                  mock.patch.object(fs, "_run", side_effect=self.run_cmd),
                  mock.patch.object(svc, "apply_moved", side_effect=self.apply),
                  mock.patch("scheduler.sync_cron"),
                  # Samba's shares only: other sections may ask tools (virsh) for theirs
                  mock.patch.object(svc, "PATH_USERS", [e for e in svc.PATH_USERS if e[0] == "Samba"]),
                  mock.patch.object(svc, "BACKUP_DESTS", []),
                  mock.patch.object(svc, "MENTIONS", [])):
            p.start()
            self.addCleanup(p.stop)
        self.write_mountinfo()
        self.c = support.client(support.make_app((fs.filesystems_bp, "/filesystems")))
        self.id = fs._upsert_mount(fs._clean_entry({"device": "UUID=abcd", "mountpoint": self.old, "fstype": "ext4",
                                                    "options": "defaults,nofail"}))
        with db.get_db() as conn:
            conn.execute("INSERT INTO samba_shares (name, path) VALUES ('films', ?)", (self.old + "/films",))

    def write_mountinfo(self):
        with open(self.mountinfo, "w") as f:
            f.write("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
            for i, mp in enumerate(self.mounts):
                f.write(f"{30 + i} 22 8:17 / {fs._escape(mp)} rw - ext4 /dev/sdb1 rw\n")

    def run_cmd(self, *args, timeout=30):
        self.commands.append(list(args))
        if args[0] in self.fail:
            return {"ok": False, "stdout": "", "stderr": self.fail[args[0]], "rc": 32}
        if args[:2] == ("mount", "--bind"):
            self.mounts.append(args[3])
        elif args[0] == "umount":
            self.mounts.remove(args[1])
        self.write_mountinfo()
        return {"ok": True, "stdout": "", "stderr": "", "rc": 0}

    def playbook(self, name, extra_vars):
        lines = self.read().split(B + "\n")[0].splitlines()
        if extra_vars["fstab_entries"]:
            lines += [B] + [f"{e['device']} {e['mountpoint']} {e['fstype']} {e['options']} 0 0"
                            for e in extra_vars["fstab_entries"]] + [E]
        with open(self.fstab, "w") as f:
            f.write("\n".join(lines) + "\n")
        return {"success": True, "rc": 0, "stdout": "", "stderr": ""}

    def read(self):
        with open(self.fstab) as f:
            return f.read()

    def apply(self, applies, old, new, write):
        self.applied.append((list(applies), old, new))
        return 0

    def plan(self, mp):
        return self.c.get(f"/filesystems/api/fstab/entries/{self.id}/move?mountpoint={mp}")

    def move(self, mp=None, symlink=False):
        with support.InlineTasks(fs) as tasks:
            r = self.c.post(f"/filesystems/api/fstab/entries/{self.id}/move",
                            json={"mountpoint": mp or self.new, "symlink": symlink})
            self.assertEqual(r.status_code, 200, r.get_json())
            return tasks.last

    def share(self):
        with db.get_db() as conn:
            return conn.execute("SELECT path FROM samba_shares").fetchone()[0]

    def entry(self):
        with db.get_db() as conn:
            return conn.execute("SELECT mountpoint FROM fs_mounts WHERE id = ?", (self.id,)).fetchone()[0]

    # --- What is refused ---

    def test_plan(self):
        r = self.plan(self.new)
        self.assertEqual(r.status_code, 200, r.get_json())
        p = r.get_json()
        self.assertEqual((p["old"], p["new"], p["mounted"]), (self.old, self.new, True))
        self.assertIn({"section": "Samba", "url": "/samba/", "what": "share films",
                       "path": self.old + "/films", "new": self.new + "/films"}, p["update"])
        self.assertEqual(self.commands, [], "a plan changes nothing")
        self.assertEqual(self.share(), self.old + "/films")

    def test_refused(self):
        with open(os.path.join(self.root, "afile"), "w") as f:
            f.write("x")
        full = os.path.join(self.root, "full")
        os.makedirs(full)
        open(os.path.join(full, "x"), "w").close()
        os.symlink(self.root, os.path.join(self.root, "alink"))
        other = os.path.join(self.root, "other")
        fs._upsert_mount(fs._clean_entry({"device": "UUID=ef", "mountpoint": other, "fstype": "ext4"}))
        mounted = os.path.join(self.root, "busy")
        self.mounts.append(mounted)
        self.write_mountinfo()
        with open(self.fstab, "a") as f:
            f.write(f"/dev/sdz1 {self.root}/handmade ext4 defaults 0 0\n")
        cases = {
            self.old: "already its mount point",
            self.old + "/": "already its mount point",
            self.old + "/sub": "inside the old one",
            self.root: "inside the old one",
            other: "already an entry",
            f"{self.root}/handmade": "outside ThothNAS",
            mounted: "already mounted",
            f"{self.root}/afile": "isn't a folder",
            f"{self.root}/alink": "isn't a folder",
            full: "isn't empty",
            "relative/path": "absolute path",
            "/boot": "system location",
            "/proc/x": "system location",
            "": "absolute path",
        }
        for mp, why in cases.items():
            with self.subTest(mp):
                r = self.plan(mp)
                self.assertEqual(r.status_code, 400, r.get_json())
                self.assertIn(why, r.get_json()["error"])
                r = self.c.post(f"/filesystems/api/fstab/entries/{self.id}/move", json={"mountpoint": mp})
                self.assertEqual(r.status_code, 400)
        self.assertEqual(self.commands, [])
        self.assertEqual(self.entry(), self.old)

    def test_unknown_entry(self):
        r = self.c.get(f"/filesystems/api/fstab/entries/9999/move?mountpoint={self.new}")
        self.assertEqual(r.status_code, 404)
        r = self.c.post("/filesystems/api/fstab/entries/9999/move", json={"mountpoint": self.new})
        self.assertEqual(r.status_code, 404)

    def test_something_mounted_inside(self):
        self.mounts.append(self.old + "/inner")
        self.write_mountinfo()
        r = self.plan(self.new)
        self.assertEqual(r.status_code, 400)
        self.assertIn(self.old + "/inner", r.get_json()["error"])

    def test_sibling_mount_isnt_inside(self):
        self.mounts.append(self.old + "0")
        self.write_mountinfo()
        self.assertEqual(self.plan(self.new).status_code, 200)

    def test_empty_folder_taken(self):
        os.makedirs(self.new)
        self.assertEqual(self.plan(self.new).status_code, 200)

    # --- The move ---

    def test_move(self):
        t = self.move()
        self.assertEqual(t.rc, 0, t.text())
        self.assertEqual(self.commands, [["mount", "--bind", self.old, self.new], ["umount", self.old]],
                         "bound at the new place first, the old mount goes last")
        self.assertEqual(self.entry(), self.new)
        self.assertIn(f"UUID=abcd {self.new} ext4", self.read())
        self.assertNotIn(f" {self.old} ", self.read())
        self.assertEqual(self.share(), self.new + "/films")
        self.assertEqual(len(self.applied), 1)
        self.assertIn("samba", self.applied[0][0])
        self.assertEqual(self.applied[0][1:], (self.old, self.new))
        self.assertTrue(os.path.isdir(self.old) and not os.path.islink(self.old), "no symlink unless asked")
        self.assertIn("Updated 1 path.", t.text())

    def test_move_with_symlink(self):
        t = self.move(symlink=True)
        self.assertEqual(t.rc, 0, t.text())
        self.assertEqual(os.readlink(self.old), self.new)

    def test_symlink_not_over_files(self):
        """Files left in the old folder (written while it wasn't mounted) are never removed."""
        open(os.path.join(self.old, "stray"), "w").close()
        t = self.move(symlink=True)
        self.assertEqual(t.rc, 1)
        self.assertIn(f"No symlink at {self.old}", t.text())
        self.assertTrue(os.path.exists(os.path.join(self.old, "stray")))
        self.assertEqual(self.share(), self.new + "/films", "the move itself is done")

    def test_old_still_busy(self):
        self.fail["umount"] = "target is busy"
        t = self.move(symlink=True)
        self.assertIn("still mounted as well", t.text())
        self.assertIn("No symlink", t.text())
        self.assertFalse(os.path.islink(self.old))
        self.assertEqual(self.entry(), self.new)
        self.assertEqual(self.share(), self.new + "/films")

    def test_bind_fails(self):
        self.fail["mount"] = "permission denied"
        t = self.move()
        self.assertEqual(t.rc, 1)
        self.assertIn("Nothing was changed", t.text())
        self.assertEqual(self.entry(), self.old)
        self.assertEqual(self.share(), self.old + "/films")
        self.assertNotIn(B, self.read())
        self.assertFalse(os.path.exists(self.new), "the folder made for it is removed")
        self.assertEqual(self.applied, [])

    def test_fstab_fails(self):
        def failing(name, extra_vars):
            return {"success": False, "rc": 2, "stdout": "", "stderr": "blockinfile broke"}
        with mock.patch.object(fs, "run_playbook", side_effect=failing):
            t = self.move()
        self.assertEqual(t.rc, 1)
        self.assertIn("blockinfile broke", t.text())
        self.assertEqual(self.entry(), self.old)
        self.assertEqual(self.share(), self.old + "/films")
        self.assertIn(["umount", self.new], self.commands, "the bind mount is undone")
        self.assertEqual(self.applied, [])

    def test_paths_fail_and_all_is_put_back(self):
        with mock.patch.object(svc, "move_paths", side_effect=RuntimeError("UNIQUE constraint failed")):
            with self.assertLogs(level="ERROR"):
                t = self.move()
        self.assertEqual(t.rc, 1)
        self.assertIn("UNIQUE constraint failed", t.text())
        self.assertIn("Nothing was changed", t.text())
        self.assertEqual(self.entry(), self.old)
        self.assertIn(f"UUID=abcd {self.old} ext4", self.read(), "fstab is written back")
        self.assertIn(["umount", self.new], self.commands)
        self.assertNotIn(["umount", self.old], self.commands)
        self.assertFalse(os.path.exists(self.new))

    def test_not_mounted(self):
        self.mounts.remove(self.old)
        self.write_mountinfo()
        t = self.move()
        self.assertEqual(t.rc, 0, t.text())
        self.assertEqual(self.commands, [], "no bind mount and nothing to unmount")
        self.assertEqual(self.share(), self.new + "/films")
        self.assertIn(f" {self.new} ", self.read())

    def test_disabled_entry(self):
        with db.get_db() as conn:
            conn.execute("UPDATE fs_mounts SET enabled = 0 WHERE id = ?", (self.id,))
        self.mounts.remove(self.old)
        self.write_mountinfo()
        with mock.patch.object(fs, "run_playbook", side_effect=AssertionError("fstab written")):
            t = self.move()
        self.assertEqual(t.rc, 0, t.text())
        self.assertEqual(self.entry(), self.new)

    def test_changed_meanwhile(self):
        """Checked again in the task: a folder filled since the request."""
        real = fs._move_check
        calls = []

        def check(entry_id, new):
            calls.append(1)
            if len(calls) == 2:
                return real(entry_id, new)[0], new, f"{new} isn't empty; choose an empty or new folder"
            return real(entry_id, new)
        with mock.patch.object(fs, "_move_check", side_effect=check):
            t = self.move()
        self.assertEqual(t.rc, 1)
        self.assertIn("Nothing was changed", t.text())
        self.assertEqual(self.commands, [])

    def test_hand_work_reported(self):
        with mock.patch.object(svc, "MENTIONS", [("Compose", "/compose/",
                                                  lambda f: [("stack app", "/x/compose.yml")])]):
            with mock.patch.object(svc, "PATH_USERS", svc.PATH_USERS + [
                    ("rsync", "/rsync/", lambda: [("job everything", self.root)], None)]):
                t = self.move(os.path.join(support.scratch("far-"), "media"))
        self.assertIn("Check these by hand", t.text())
        self.assertIn("stack app", t.text())
        self.assertIn("no longer holds it", t.text())
        self.assertIn("job everything", t.text())


class OldSymlink(unittest.TestCase):
    def setUp(self):
        self.root = support.scratch("oldlink-")
        self.old, self.new = os.path.join(self.root, "old"), os.path.join(self.root, "new")
        os.makedirs(self.new)
        p = mock.patch.object(fs, "MOUNTINFO", os.path.join(self.root, "none"))
        p.start()
        self.addCleanup(p.stop)

    def test_missing_folder(self):
        self.assertEqual(fs._old_symlink(self.old, self.new, False, lambda s: None), 0)
        self.assertEqual(os.readlink(self.old), self.new)

    def test_empty_folder_replaced(self):
        os.makedirs(self.old)
        self.assertEqual(fs._old_symlink(self.old, self.new, False, lambda s: None), 0)
        self.assertEqual(os.readlink(self.old), self.new)

    def test_already_there(self):
        os.symlink(self.new, self.old)
        self.assertEqual(fs._old_symlink(self.old, self.new, False, lambda s: None), 0)

    def test_other_link_kept(self):
        os.symlink("/elsewhere", self.old)
        out = []
        self.assertEqual(fs._old_symlink(self.old, self.new, False, out.append), 1)
        self.assertEqual(os.readlink(self.old), "/elsewhere")

    def test_file_kept(self):
        with open(self.old, "w") as f:
            f.write("data")
        self.assertEqual(fs._old_symlink(self.old, self.new, False, lambda s: None), 1)
        with open(self.old) as f:
            self.assertEqual(f.read(), "data")

    def test_still_mounted(self):
        os.makedirs(self.old)
        self.assertEqual(fs._old_symlink(self.old, self.new, True, lambda s: None), 1)
        self.assertTrue(os.path.isdir(self.old) and not os.path.islink(self.old))


if __name__ == "__main__":
    unittest.main()
