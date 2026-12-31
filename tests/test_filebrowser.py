#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the file browser (modules/filebrowser.py) and symlinks.

An administrator's file work runs as root, often in folders other people
can write to. A symlink someone left there must be what is deleted, renamed,
moved, copied or changed, never what it points to, and an upload must not be
written through one. Also the path bar, whose folder names anyone with a
share can choose. Also copies onto drives that refuse modes, owners and
links (FAT, exFAT). Runs without root on scratch folders:

    python3 tests/test_filebrowser.py

As root it also mounts small FAT and exFAT images (dosfstools, exfatprogs)
and copies onto them for real.
"""

import errno
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import unittest
import zipfile
from unittest import mock

import support  # noqa: F401 (first)

from flask import session  # noqa: E402

from modules import filebrowser  # noqa: E402

REPO = support.REPO
WHICH = shutil.which  # filebrowser.shutil is this module: patched, it would call itself


class AdminSymlinks(unittest.TestCase):
    def setUp(self):
        self.share = support.scratch("share-")      # a folder others can write to
        self.elsewhere = support.scratch("etc-")    # stands in for /etc
        self.secret = os.path.join(self.elsewhere, "shadow")
        with open(self.secret, "w") as f:
            f.write("root:secret\n")
        os.chmod(self.secret, 0o600)
        self.link = os.path.join(self.share, "old-stuff")
        os.symlink(self.elsewhere, self.link)
        self.file_link = os.path.join(self.share, "notes.txt")
        os.symlink(self.secret, self.file_link)
        p = mock.patch.object(filebrowser, "is_admin", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.app = support.make_app((filebrowser.filebrowser_bp, "/filebrowser"))
        self.c = support.client(self.app)

    def post(self, route, **body):
        return self.c.post(f"/filebrowser/api/{route}", json=body)

    def test_safe_path_keeps_the_link(self):
        with self.app.test_request_context():
            session["username"] = "admin"
            self.assertEqual(str(filebrowser._safe_path(self.link)), os.path.realpath(self.elsewhere))
            self.assertEqual(str(filebrowser._safe_path(self.link, follow=False)),
                             os.path.join(os.path.realpath(self.share), "old-stuff"))
            # A link among the folders above is still resolved
            via = os.path.join(self.share, "via")
            os.symlink(self.share, via)
            self.assertEqual(str(filebrowser._safe_path(via + "/old-stuff", follow=False)),
                             os.path.join(os.path.realpath(self.share), "old-stuff"))

    def test_delete_removes_the_link_only(self):
        for path in (self.link, self.file_link):
            with self.subTest(path):
                r = self.post("delete", path=path)
                self.assertEqual(r.status_code, 200, r.get_json())
                self.assertFalse(os.path.lexists(path))
        self.assertTrue(os.path.isfile(self.secret))

    def test_delete_still_removes_folders(self):
        d = os.path.join(self.share, "folder")
        os.makedirs(d + "/inner")
        self.assertEqual(self.post("delete", path=d).status_code, 200)
        self.assertFalse(os.path.exists(d))

    def test_rename_renames_the_link(self):
        r = self.post("rename", path=self.link, name="renamed")
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertTrue(os.path.islink(os.path.join(self.share, "renamed")))
        self.assertTrue(os.path.isdir(self.elsewhere))
        self.assertEqual(self.post("rename", path=self.file_link, name="..").status_code, 400)

    def test_move_moves_the_link(self):
        dest = os.path.join(self.share, "sub")
        os.mkdir(dest)
        r = self.post("move", src=self.link, dest=dest)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertTrue(os.path.islink(os.path.join(dest, "old-stuff")))
        self.assertTrue(os.path.isfile(self.secret))

    def test_copy_copies_the_link(self):
        dest = os.path.join(self.share, "mine")
        os.mkdir(dest)
        with support.InlineTasks(filebrowser) as tasks:
            r = self.post("copy", src=self.file_link, dest=dest)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(tasks.last.rc, 0, tasks.last.text())
        copied = os.path.join(dest, "notes.txt")
        # A link again, not the secret's contents given to the folder's owner
        self.assertTrue(os.path.islink(copied))
        self.assertFalse(os.path.exists(os.path.join(dest, "shadow")))

    def test_owner_change_leaves_the_target(self):
        with support.InlineTasks(filebrowser) as tasks:
            r = self.post("owner", path=self.file_link, mode="0777")
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(tasks.last.rc, 0, tasks.last.text())
        self.assertEqual(stat.S_IMODE(os.stat(self.secret).st_mode), 0o600)

    def test_recursive_owner_change_doesnt_walk_a_link(self):
        inside = os.path.join(self.elsewhere, "inside")
        with open(inside, "w"):
            pass
        os.chmod(inside, 0o600)
        with support.InlineTasks(filebrowser) as tasks, \
                mock.patch("modules.filetools._protected", return_value=""):
            r = self.post("owner", path=self.link, mode="0777", recursive=True)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertIn("Changed 1 item", tasks.last.text())
        self.assertEqual(stat.S_IMODE(os.stat(inside).st_mode), 0o600)

    def upload(self, name, data=b"new"):
        return self.c.post("/filebrowser/api/upload", data={"path": self.share, "files": (io.BytesIO(data), name)},
                           content_type="multipart/form-data")

    def test_upload_not_written_through_a_link(self):
        r = self.upload("notes.txt", b"overwritten")
        self.assertEqual(r.status_code, 409, r.get_json())
        with open(self.secret) as f:
            self.assertEqual(f.read(), "root:secret\n")
        self.assertTrue(os.path.islink(self.file_link))

    def test_upload(self):
        r = self.upload("report.txt", b"hello")
        self.assertEqual(r.get_json(), {"ok": True, "saved": ["report.txt"]})
        with open(os.path.join(self.share, "report.txt"), "rb") as f:
            self.assertEqual(f.read(), b"hello")
        # Replacing a file of that name still works
        self.assertEqual(self.upload("report.txt", b"again").status_code, 200)
        with open(os.path.join(self.share, "report.txt"), "rb") as f:
            self.assertEqual(f.read(), b"again")


class SwappedFolders(unittest.TestCase):
    """The race: a folder is checked, then whoever can write to its parent
    swaps it for a link before the work. Root's work must then fail, never
    happen where the link points. _safe_path is wrapped to do the swap right
    after its check, the widest the window can be."""

    def setUp(self):
        self.share = support.scratch("share-")
        self.dl = os.path.join(self.share, "dl")
        os.mkdir(self.dl)
        self.elsewhere = support.scratch("etc-")
        for d in (self.dl, self.elsewhere):
            with open(os.path.join(d, "shadow"), "w") as f:
                f.write("mine\n" if d == self.dl else "root:secret\n")
            os.chmod(os.path.join(d, "shadow"), 0o600)
        self.before = self.snapshot()
        p = mock.patch.object(filebrowser, "is_admin", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        real = filebrowser._safe_path

        def checked(*a, **kw):
            path = real(*a, **kw)
            if not os.path.islink(self.dl):
                os.rename(self.dl, self.dl + ".moved")
                os.symlink(self.elsewhere, self.dl)
            return path
        p = mock.patch.object(filebrowser, "_safe_path", side_effect=checked)
        p.start()
        self.addCleanup(p.stop)
        self.app = support.make_app((filebrowser.filebrowser_bp, "/filebrowser"))
        self.c = support.client(self.app)

    def snapshot(self):
        out = {}
        for root, dirs, files in os.walk(self.elsewhere):
            for n in dirs + files:
                full = os.path.join(root, n)
                st = os.lstat(full)
                with open(full, "rb") if os.path.isfile(full) else io.BytesIO() as f:
                    out[os.path.relpath(full, self.elsewhere)] = (st.st_mode, st.st_uid, f.read())
        return out

    def attempt(self, route, **body):
        """The request (and its task, run in place); None when the swap was
        caught as an exception rather than an error reply."""
        try:
            with support.InlineTasks(filebrowser) as tasks:
                if route == "upload":
                    r = self.c.post("/filebrowser/api/upload", content_type="multipart/form-data",
                                    data={"path": body["path"], "files": (io.BytesIO(b"pwn"), "shadow")})
                elif route == "text":
                    r = self.c.put("/filebrowser/api/text", json=body)
                else:
                    r = self.c.post(f"/filebrowser/api/{route}", json=body)
        except filebrowser.safefs.Replaced:
            return None
        if r.status_code == 200 and tasks.ran:
            self.assertNotEqual(tasks.last.rc, 0, tasks.last.text())
        else:
            self.assertGreaterEqual(r.status_code, 400, r.get_json())
        return r

    def assertUntouched(self):
        self.assertEqual(self.snapshot(), self.before, "the work happened where the link points")

    def test_writes_into_the_folder(self):
        st = os.stat(os.path.join(self.dl, "shadow"))
        cases = [("upload", {"path": self.dl}), ("mkdir", {"path": self.dl, "name": "x"}),
                 ("mkfile", {"path": self.dl, "name": "x"}),
                 ("text", {"path": self.dl + "/shadow", "content": "pwn", "mtime": st.st_mtime_ns})]
        for route, body in cases:
            with self.subTest(route):
                self.attempt(route, **body)
                self.assertUntouched()
                self.tearDown_swap()

    def test_work_on_an_item_in_it(self):
        out = os.path.join(self.share, "out")
        os.mkdir(out)
        item = self.dl + "/shadow"
        cases = [("delete", {"path": item}), ("rename", {"path": item, "name": "gone"}),
                 ("move", {"src": item, "dest": out}), ("owner", {"path": item, "mode": "0666"}),
                 ("copy", {"src": item, "dest": out}), ("compress", {"paths": [item], "name": "a", "format": "zip"}),
                 ("compress", {"paths": [item], "name": "a", "format": "tar.gz"})]
        for route, body in cases:
            with self.subTest(route, **{k: str(v) for k, v in body.items() if k == "format"}):
                self.attempt(route, **body)
                self.assertUntouched()
                # Nothing of the secret's reached a place the share's users can read
                self.assertEqual(os.listdir(out), [])
                self.tearDown_swap()

    def test_extract_into_it(self):
        tar = os.path.join(self.share, "evil.tar")
        payload = os.path.join(support.scratch("payload-"), "cronjob")
        with open(payload, "w") as f:
            f.write("* * * * * root pwn\n")
        with tarfile.open(tar, "w") as tf:
            tf.add(payload, arcname="cronjob")
        for d in (self.dl, self.elsewhere):
            shutil.copy(tar, d)
        self.before = self.snapshot()
        for bsdtar in (True, False):
            with self.subTest(bsdtar=bsdtar), mock.patch.object(
                    filebrowser.shutil, "which", side_effect=lambda c: WHICH(c) if bsdtar else None):
                self.attempt("extract", path=self.dl + "/evil.tar")
                self.assertUntouched()
                self.tearDown_swap()

    def tearDown_swap(self):
        """Put the folder back for the next case."""
        if os.path.islink(self.dl):
            os.unlink(self.dl)
            os.rename(self.dl + ".moved", self.dl)


class FileWork(unittest.TestCase):
    """The same work done the descriptor way still does what it did."""

    def setUp(self):
        self.share = support.scratch("share-")
        p = mock.patch.object(filebrowser, "is_admin", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.app = support.make_app((filebrowser.filebrowser_bp, "/filebrowser"))
        self.c = support.client(self.app)
        self.tree = os.path.join(self.share, "tree")
        os.makedirs(self.tree + "/a/b")
        with open(self.tree + "/a/b/f.txt", "w") as f:
            f.write("deep\n")
        os.chmod(self.tree + "/a/b/f.txt", 0o640)
        os.symlink("a/b/f.txt", self.tree + "/link")
        os.mkfifo(self.tree + "/pipe")

    def post(self, route, **body):
        with support.InlineTasks(filebrowser) as tasks:
            r = self.c.post(f"/filebrowser/api/{route}", json=body)
        self.assertEqual(r.status_code, 200, r.get_json())
        if tasks.ran:
            self.assertEqual(tasks.last.rc, 0, tasks.last.text())
        return r

    def test_copy_a_tree(self):
        self.post("copy", src=self.tree, dest="")
        copy = os.path.join(self.share, "tree (copy)")
        with open(copy + "/a/b/f.txt") as f:
            self.assertEqual(f.read(), "deep\n")
        self.assertEqual(stat.S_IMODE(os.stat(copy + "/a/b/f.txt").st_mode), 0o640)
        self.assertEqual(os.readlink(copy + "/link"), "a/b/f.txt")
        self.assertFalse(os.path.lexists(copy + "/pipe"), "pipes aren't copied (reading one would hang)")

    def test_copy_into_itself_stops(self):
        r = self.c.post("/filebrowser/api/copy", json={"src": self.tree, "dest": self.tree + "/a"})
        self.assertEqual(r.status_code, 400)
        from modules import safefs
        with safefs.folder(self.share) as d:
            safefs.copy(d, "tree", d, "tree/a/again") if False else None
            sfd = os.open("tree", safefs.DIR, dir_fd=d)
            try:
                safefs.copy(d, "tree", sfd, "again")
            finally:
                os.close(sfd)
        self.assertTrue(os.path.isfile(self.tree + "/again/a/b/f.txt"))
        self.assertFalse(os.path.exists(self.tree + "/again/again"), "the new copy isn't copied into itself")

    def test_move_across_filesystems(self):
        dest = os.path.join(self.share, "dest")
        os.mkdir(dest)
        real = os.rename

        def rename(*a, **kw):
            if kw.get("src_dir_fd") is not None:
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            return real(*a, **kw)
        with mock.patch.object(filebrowser.os, "rename", side_effect=rename):
            self.post("move", src=self.tree, dest=dest)
        self.assertFalse(os.path.exists(self.tree))
        self.assertTrue(os.path.isfile(dest + "/tree/a/b/f.txt"))
        self.assertTrue(os.path.islink(dest + "/tree/link"))

    def test_setid_bits(self):
        f = self.tree + "/a/b/f.txt"
        os.chmod(f, 0o2750)
        self.post("copy", src=self.tree, dest="")
        self.assertEqual(stat.S_IMODE(os.stat(self.share + "/tree (copy)/a/b/f.txt").st_mode), 0o750,
                         "a copy isn't set-group-ID")
        dest = os.path.join(self.share, "dest")
        os.mkdir(dest)
        with mock.patch.object(filebrowser.os, "rename", side_effect=OSError(errno.EXDEV, "cross-device")):
            self.post("move", src=self.tree, dest=dest)
        self.assertEqual(stat.S_IMODE(os.stat(dest + "/tree/a/b/f.txt").st_mode), 0o2750, "a move keeps it")

    def test_drive_without_modes(self):
        """FAT and exFAT refuse a mode other than the one their mount options
        give: the copy or move goes on with that one (as cp and mv do)."""
        dest = os.path.join(self.share, "usb")
        os.makedirs(dest + "/moved")
        real = os.fchmod

        def fchmod(fd, mode):
            if os.readlink(f"/proc/self/fd/{fd}").startswith(dest + "/"):
                raise OSError(errno.EPERM, "Operation not permitted")
            return real(fd, mode)
        with mock.patch.object(filebrowser.safefs.os, "fchmod", side_effect=fchmod):
            self.post("copy", src=self.tree, dest=dest)
            with mock.patch.object(filebrowser.os, "rename", side_effect=OSError(errno.EXDEV, "cross-device")):
                self.post("move", src=self.tree, dest=dest + "/moved")
        with open(dest + "/tree/a/b/f.txt") as f:
            self.assertEqual(f.read(), "deep\n")
        with open(dest + "/moved/tree/a/b/f.txt") as f:
            self.assertEqual(f.read(), "deep\n")
        self.assertFalse(os.path.exists(self.tree), "moved")

    def test_other_mode_errors_still_fail(self):
        with mock.patch.object(filebrowser.safefs.os, "fchmod", side_effect=OSError(errno.EIO, "I/O error")), \
                support.InlineTasks(filebrowser):
            r = self.c.post("/filebrowser/api/copy", json={"src": self.tree, "dest": ""})
        self.assertEqual(r.status_code, 500)  # a task that raises (inline here)

    def no_links_in(self, dest):
        """os.symlink refusing in dest and below, as on FAT and exFAT."""
        real = os.symlink

        def symlink(target, name, dir_fd=None, **kw):
            where = os.readlink(f"/proc/self/fd/{dir_fd}") if dir_fd is not None else os.path.dirname(name)
            if where == dest or where.startswith(dest + "/"):
                raise OSError(errno.EPERM, "Operation not permitted")
            return real(target, name, dir_fd=dir_fd, **kw)
        p = mock.patch.object(filebrowser.safefs.os, "symlink", side_effect=symlink)
        p.start()
        self.addCleanup(p.stop)

    def test_links_a_drive_cant_hold(self):
        dest = os.path.join(self.share, "usb")
        os.makedirs(dest + "/moved")
        os.symlink("../f.txt", self.tree + "/a/b/deeper")
        self.no_links_in(dest)
        with support.InlineTasks(filebrowser) as tasks:
            self.c.post("/filebrowser/api/copy", json={"src": self.tree, "dest": dest})
        out = tasks.last.text()
        self.assertEqual(tasks.last.rc, 0, out)
        self.assertIn("2 link(s) not copied", out)
        self.assertIn(f"  {self.tree}/link\n", out)
        self.assertIn(f"  {self.tree}/a/b/deeper\n", out)
        with open(dest + "/tree/a/b/f.txt") as f:
            self.assertEqual(f.read(), "deep\n")
        self.assertFalse(os.path.lexists(dest + "/tree/link"))

        with mock.patch.object(filebrowser.os, "rename", side_effect=OSError(errno.EXDEV, "cross-device")):
            r = self.post("move", src=self.tree, dest=dest + "/moved")
        self.assertEqual(sorted(r.get_json()["skipped"]), [self.tree + "/a/b/deeper", self.tree + "/link"])
        self.assertTrue(os.path.isfile(dest + "/moved/tree/a/b/f.txt"))
        # What was moved is gone; the links stay, in their folders
        self.assertEqual(os.readlink(self.tree + "/link"), "a/b/f.txt")
        self.assertEqual(sorted(os.listdir(self.tree)), ["a", "link"])
        self.assertEqual(os.listdir(self.tree + "/a/b"), ["deeper"])

    def test_a_lone_link_a_drive_cant_hold(self):
        dest = os.path.join(self.share, "usb")
        os.mkdir(dest)
        self.no_links_in(dest)
        link = self.tree + "/link"
        with support.InlineTasks(filebrowser) as tasks:
            self.c.post("/filebrowser/api/copy", json={"src": link, "dest": dest})
        self.assertEqual(tasks.last.rc, 1)
        self.assertIn("can't hold links", tasks.last.text())
        with mock.patch.object(filebrowser.os, "rename", side_effect=OSError(errno.EXDEV, "cross-device")):
            r = self.c.post("/filebrowser/api/move", json={"src": link, "dest": dest})
        self.assertEqual(r.status_code, 400)
        self.assertTrue(os.path.islink(link), "not removed")
        self.assertEqual(os.listdir(dest), [])

    def test_links_refused_otherwise_still_fail(self):
        with mock.patch.object(filebrowser.safefs.os, "symlink", side_effect=OSError(errno.ENOSPC, "No space")), \
                support.InlineTasks(filebrowser):
            r = self.c.post("/filebrowser/api/copy", json={"src": self.tree, "dest": ""})
        self.assertEqual(r.status_code, 500)

    def test_move_wont_replace(self):
        dest = os.path.join(self.share, "dest")
        os.makedirs(dest + "/tree")
        r = self.c.post("/filebrowser/api/move", json={"src": self.tree, "dest": dest})
        self.assertEqual(r.status_code, 409)
        self.assertTrue(os.path.isdir(self.tree))

    def test_compress_and_extract(self):
        os.unlink(self.tree + "/pipe")
        for fmt in ("zip", "tar.gz"):
            for bsdtar in (True, False):
                with self.subTest(fmt=fmt, bsdtar=bsdtar):
                    stem = f"{fmt.split('.')[0]}-{bsdtar}"
                    name = f"{stem}.{fmt}"
                    self.post("compress", paths=[self.tree], name=name, format=fmt)
                    self.assertFalse([n for n in os.listdir(self.share) if n.endswith(".part")])
                    with mock.patch.object(filebrowser.shutil, "which",
                                           side_effect=lambda c: WHICH(c) if bsdtar else None):
                        self.post("extract", path=os.path.join(self.share, name))
                    out = os.path.join(self.share, stem)
                    with open(out + "/tree/a/b/f.txt") as f:
                        self.assertEqual(f.read(), "deep\n")
                    self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), stat.S_IMODE(os.stat(self.share).st_mode),
                                     "the new folder gets its folder's mode once done")
                    if fmt == "tar.gz" and bsdtar:
                        self.assertEqual(os.readlink(out + "/tree/link"), "a/b/f.txt")

    def test_zip_download(self):
        r = self.c.get("/filebrowser/api/zip", query_string={"path": self.tree})
        self.assertEqual(r.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(r.data)) as zf:
            self.assertEqual(zf.read("tree/a/b/f.txt"), b"deep\n")
            self.assertNotIn("tree/link", zf.namelist())
            self.assertNotIn("tree/pipe", zf.namelist())

    def test_text_save_keeps_mode(self):
        f = self.tree + "/a/b/f.txt"
        mtime = os.stat(f).st_mtime_ns
        r = self.c.put("/filebrowser/api/text", json={"path": f, "content": "new\n", "mtime": mtime})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()["mtime"], os.stat(f).st_mtime_ns)
        self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o640)
        with open(f) as fh:
            self.assertEqual(fh.read(), "new\n")
        r = self.c.put("/filebrowser/api/text", json={"path": f, "content": "x", "mtime": mtime})
        self.assertEqual(r.status_code, 409, "changed since it was opened")
        self.assertEqual([n for n in os.listdir(self.tree + "/a/b") if n.startswith(".")], [])

    def test_upload_wont_hang_on_a_pipe(self):
        r = self.c.post("/filebrowser/api/upload", content_type="multipart/form-data",
                        data={"path": self.tree, "files": (io.BytesIO(b"x"), "pipe")})
        self.assertEqual(r.status_code, 409)

    def test_top_folder_refused(self):
        for route, body in (("delete", {"path": "/"}), ("owner", {"path": "/", "mode": "0755"}),
                            ("rename", {"path": "/", "name": "x"}), ("move", {"src": "/", "dest": self.share})):
            with self.subTest(route):
                self.assertEqual(self.c.post(f"/filebrowser/api/{route}", json=body).status_code, 400)


@unittest.skipUnless(os.geteuid() == 0, "needs root (to mount)")
class FatDrive(unittest.TestCase):
    """Copy, move and save onto a real FAT or exFAT filesystem, a small image
    mounted on a loop device: there every file has the mode the mount options
    give and the owner who mounted it, and changing either is refused."""

    FS = (("vfat", "mkfs.vfat"), ("exfat", "mkfs.exfat"))

    def setUp(self):
        self.share = support.scratch("share-")
        p = mock.patch.object(filebrowser, "is_admin", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.app = support.make_app((filebrowser.filebrowser_bp, "/filebrowser"))
        self.c = support.client(self.app)
        self.tree = os.path.join(self.share, "tree")
        os.makedirs(self.tree + "/a/b")
        with open(self.tree + "/a/b/f.txt", "w") as f:
            f.write("deep\n")
        os.chmod(self.tree + "/a/b/f.txt", 0o640)  # not what the drive gives (0755)
        os.chown(self.tree + "/a/b/f.txt", 65534, 65534)  # nor its owner
        os.symlink("a/b/f.txt", self.tree + "/link")  # which it can't hold

    def mount(self, fstype, mkfs):
        img, mnt = os.path.join(self.share, f"{fstype}.img"), os.path.join(self.share, fstype)
        with open(img, "wb") as f:
            f.truncate(32 << 20)
        subprocess.run([mkfs, img], check=True, capture_output=True)
        os.mkdir(mnt)
        r = subprocess.run(["mount", "-t", fstype, "-o", "loop", img, mnt], capture_output=True, text=True)
        if r.returncode:
            self.skipTest(f"can't mount {fstype}: {r.stderr.strip()}")
        self.addCleanup(subprocess.run, ["umount", mnt], check=True)
        return mnt

    def post(self, route, **body):
        with support.InlineTasks(filebrowser) as tasks:
            r = self.c.post(f"/filebrowser/api/{route}", json=body)
        self.assertEqual(r.status_code, 200, r.get_json())
        if tasks.ran:
            self.task = tasks.last
            self.assertEqual(tasks.last.rc, 0, tasks.last.text())
        return r

    def test_copy_move_save(self):
        tried = False
        for fstype, mkfs in self.FS:
            if not WHICH(mkfs):
                continue
            tried = True
            with self.subTest(fstype):
                mnt = self.mount(fstype, mkfs)
                self.post("copy", src=self.tree, dest=mnt)
                self.assertIn(f"  {self.tree}/link\n", self.task.text())
                self.post("copy", src=mnt + "/tree", dest="")  # duplicate on the drive
                os.mkdir(mnt + "/a")
                r = self.post("move", src=self.tree, dest=mnt + "/a")  # another filesystem
                self.assertEqual(r.get_json()["skipped"], [self.tree + "/link"])
                for copy in ("tree", "tree (copy)", "a/tree"):
                    with open(f"{mnt}/{copy}/a/b/f.txt") as f:
                        self.assertEqual(f.read(), "deep\n", copy)
                    self.assertFalse(os.path.lexists(f"{mnt}/{copy}/link"))
                self.assertEqual(os.listdir(self.tree), ["link"], "only the link stays")
                os.unlink(self.tree + "/link")
                os.rmdir(self.tree)
                f = mnt + "/tree/a/b/f.txt"
                r = self.c.put("/filebrowser/api/text",
                               json={"path": f, "content": "new\n", "mtime": os.stat(f).st_mtime_ns})
                self.assertEqual(r.status_code, 200, r.get_json())
                with open(f) as fh:
                    self.assertEqual(fh.read(), "new\n")
                os.makedirs(self.tree + "/a/b")  # again for the next filesystem
                with open(self.tree + "/a/b/f.txt", "w") as fh:
                    fh.write("deep\n")
                os.chmod(self.tree + "/a/b/f.txt", 0o640)
                os.symlink("a/b/f.txt", self.tree + "/link")
        if not tried:
            self.skipTest("needs mkfs.vfat (dosfstools) or mkfs.exfat (exfatprogs)")


class UserSymlinks(unittest.TestCase):
    """A regular user's link that points out of their folders: they may
    delete or rename the link (it's theirs), never open what it points to."""

    def setUp(self):
        self.root = support.scratch("home-")
        self.outside = support.scratch("outside-")
        self.link = os.path.join(self.root, "escape")
        os.symlink(self.outside, self.link)
        self.app = support.make_app((filebrowser.filebrowser_bp, "/filebrowser"))
        for p in (mock.patch.object(filebrowser, "is_admin", return_value=False),
                  mock.patch.object(filebrowser, "user_roots", return_value=[self.root])):
            p.start()
            self.addCleanup(p.stop)

    def test_safe_path(self):
        from werkzeug.exceptions import HTTPException
        with self.app.test_request_context():
            session["username"] = "bob"
            with self.assertRaises(HTTPException):
                filebrowser._safe_path(self.link)
            self.assertEqual(str(filebrowser._safe_path(self.link, follow=False)),
                             os.path.join(os.path.realpath(self.root), "escape"))
            for bad in (self.outside + "/x", self.root + "/..", "/etc/passwd"):
                with self.assertRaises(HTTPException, msg=bad):
                    filebrowser._safe_path(bad, follow=False)


@unittest.skipUnless(shutil.which("node"), "needs node")
class PathBar(unittest.TestCase):
    """The path bar's links carry folder names in onclick handlers; a name
    with quotes, backslashes or entities mustn't run as script."""

    # Folder names can't hold a slash; anything else goes
    EVIL = ['x" onmouseover="globalThis.pwned=1', "\\');globalThis.pwned=1;('", "&#39;);globalThis.pwned=1;('",
            "it's", "a\\b", "<img src=x onerror=globalThis.pwned=1>", "${globalThis.pwned=1}"]

    def clicks(self, path):
        with open(os.path.join(REPO, "static/js/main.js")) as f:
            main = f.read()
        with open(os.path.join(REPO, "templates/filebrowser/index.html")) as f:
            page = f.read()
        funcs = [re.search(rf"^function {n}\(.*?^}}", src, re.S | re.M).group(0)
                 for n, src in (("esc", main), ("jsq", main), ("updateBreadcrumb", page))]
        script = """
        const els = {};
        globalThis.document = { getElementById: id => els[id] || (els[id] = {}) };
        """ + "\n".join(funcs) + """
        updateBreadcrumb(%s);
        const html = els['breadcrumb-path'].innerHTML;
        // What a browser does with each handler: decode the attribute, run it
        const ents = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" };
        const handlers = [...html.matchAll(/ on\\w+="([^"]*)"/g)].map(m => m[1].replace(/&(amp|lt|gt|quot|#39);/g, (_, e) => ents[e]));
        const went = [];
        for (const h of handlers) new Function('navigateTo', h)(p => went.push(p));
        console.log(JSON.stringify({ went, handlers: handlers.length, pwned: !!globalThis.pwned,
                                     img: html.includes('<img') }));
        """ % json.dumps(path)
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_names_stay_names(self):
        for name in self.EVIL:
            with self.subTest(name):
                r = self.clicks(f"/srv/{name}")
                self.assertFalse(r["pwned"])
                self.assertFalse(r["img"])
                # The house, /srv and the evil folder: each goes where it says
                self.assertEqual(r["handlers"], 3)
                self.assertEqual(r["went"], ["/", "/srv", f"/srv/{name}"])


if __name__ == "__main__":
    unittest.main()
