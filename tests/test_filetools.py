#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Files › Search (modules/filetools.py): what the results say
about each file, and deleting them. Search covers the whole system and
deletes as root, so only files outside system folders go, never a folder or
what a link points to. Runs without root on scratch folders:

    python3 tests/test_filetools.py
"""

import os
import subprocess
import unittest
from unittest import mock

import support  # noqa: F401 (first)

from modules import filetools  # noqa: E402


class SearchDelete(unittest.TestCase):
    def setUp(self):
        support.installed(self)
        self.data = os.path.realpath(support.scratch("data-"))
        self.system = os.path.realpath(support.scratch("usr-"))   # stands in for /usr
        # Scratch folders are in /tmp, itself a system folder
        p = mock.patch.object(filetools, "SYSTEM_DIRS", (self.system,))
        p.start()
        self.addCleanup(p.stop)
        self.file = self.make(self.data, "movie.mkv.part")
        self.sysfile = self.make(self.system, "libthing.so")
        self.folder = os.path.join(self.data, "Old")
        os.mkdir(self.folder)
        self.make(self.folder, "inside.txt")
        self.link = os.path.join(self.data, "shortcut")
        os.symlink(self.sysfile, self.link)
        self.app = support.make_app((filetools.filetools_bp, "/filetools"))
        self.c = support.client(self.app)

    @staticmethod
    def make(folder, name):
        path = os.path.join(folder, name)
        with open(path, "w") as f:
            f.write("x")
        return path

    def delete(self, *paths):
        r = self.c.post("/filetools/api/locate/delete", json={"paths": list(paths)})
        self.assertEqual(r.status_code, 200, r.get_json())
        return r.get_json()

    def test_results_say_what_can_go(self):
        gone = os.path.join(self.data, "deleted-since-last-night")
        found = "\n".join([self.file, self.sysfile, self.folder, self.link, gone]) + "\n"
        run = mock.patch.object(filetools.subprocess, "run",
                                return_value=subprocess.CompletedProcess([], 0, found, ""))
        with run:
            res = {r["path"]: r for r in self.c.get("/filetools/api/locate?q=abc").get_json()}
        self.assertTrue(res[self.file]["deletable"])
        self.assertTrue(res[self.link]["deletable"])           # the link itself
        self.assertFalse(res[self.sysfile]["deletable"])
        self.assertFalse(res[self.folder]["deletable"])
        self.assertTrue(res[self.folder]["is_dir"])
        self.assertFalse(res[gone]["exists"])
        self.assertFalse(res[gone]["deletable"])

    def test_deletes_files_and_reports_the_rest(self):
        r = self.delete(self.file, self.sysfile, self.folder, os.path.join(self.data, "nope"), "relative.txt")
        self.assertEqual(r["deleted"], [self.file])
        why = {f["path"]: f["error"] for f in r["failed"]}
        self.assertIn("system folder", why[self.sysfile])
        self.assertIn("folder", why[self.folder])
        self.assertIn("no longer there", why[os.path.join(self.data, "nope")])
        self.assertIn("full path", why["relative.txt"])
        self.assertFalse(os.path.exists(self.file))
        self.assertTrue(os.path.exists(self.sysfile))
        self.assertTrue(os.path.exists(os.path.join(self.folder, "inside.txt")))

    def test_a_link_goes_not_what_it_points_to(self):
        self.assertEqual(self.delete(self.link)["deleted"], [self.link])
        self.assertFalse(os.path.lexists(self.link))
        self.assertTrue(os.path.exists(self.sysfile))

    def test_a_path_through_a_link_into_a_system_folder_is_refused(self):
        via = os.path.join(self.data, "via")
        os.symlink(self.system, via)
        r = self.delete(os.path.join(via, "libthing.so"))
        self.assertEqual(r["deleted"], [])
        self.assertTrue(os.path.exists(self.sysfile))

    def test_dotdot_is_refused(self):
        r = self.delete(os.path.join(self.data, "..", os.path.basename(self.data), "movie.mkv.part"))
        self.assertEqual(r["deleted"], [])
        self.assertTrue(os.path.exists(self.file))

    def test_a_folder_swapped_in_after_the_check_is_not_emptied(self):
        def swap(path):
            os.remove(self.file)
            os.mkdir(self.file)
            self.make(self.file, "keep.txt")
            return ""
        with mock.patch.object(filetools, "_search_delete_refusal", side_effect=swap):
            r = self.delete(self.file)
        self.assertEqual(r["deleted"], [])
        self.assertTrue(os.path.exists(os.path.join(self.file, "keep.txt")))

    def test_bad_requests(self):
        for body in ({}, {"paths": []}, {"paths": "x"}, {"paths": ["/x"] * 501}):
            self.assertEqual(self.c.post("/filetools/api/locate/delete", json=body).status_code, 400, body)

    def test_needs_the_feature(self):
        with mock.patch("features.is_installed", return_value=False):
            r = self.c.post("/filetools/api/locate/delete", json={"paths": [self.file]})
        self.assertEqual(r.status_code, 409)
        self.assertTrue(os.path.exists(self.file))


if __name__ == "__main__":
    unittest.main()
