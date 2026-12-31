#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the helpers every section shares: modules/svc.py (writing
files, running commands, systemd quoting, log tails, job locks and results)
and db.py's row and settings helpers. Also that static files are served
with a fingerprint in their address, so browsers keep them until they
change. Runs without root:

    python3 tests/test_svc.py
"""

import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import support

import db
from modules import svc


class WriteFile(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=support.TMP)

    def test_writes_with_mode_and_skips_unchanged(self):
        p = os.path.join(self.dir, "a.conf")
        self.assertTrue(svc.write_file(p, "one\n", 0o600))
        self.assertEqual(open(p).read(), "one\n")
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        self.assertFalse(svc.write_file(p, "one\n", 0o600), "the same text and mode: left alone")
        self.assertTrue(svc.write_file(p, "one\n", 0o644), "a new mode is written")
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o644)
        self.assertFalse(os.path.exists(p + ".tmp"))

    def test_makedirs(self):
        p = os.path.join(self.dir, "x", "y", "b.conf")
        with self.assertRaises(OSError):
            svc.write_file(p, "t")
        svc.write_file(p, "t", makedirs=True, dir_mode=0o700)
        self.assertEqual(os.stat(os.path.dirname(p)).st_mode & 0o777, 0o700)


class PrivateLog(unittest.TestCase):
    """Job logs name every file copied, so they're root's and adm's only, even
    the ones rsync, cron's >> or an older version made readable by all."""

    def mode(self, p):
        return os.stat(p).st_mode & 0o777

    def test_created_and_fixed(self):
        d = support.scratch("logs-")
        new = os.path.join(d, "thothnas-rsync.log")
        self.assertEqual(svc.private_log(new), new)
        self.assertEqual(self.mode(new), 0o640)
        old = os.path.join(d, "thothnas-jobs.log")
        with open(old, "w") as f:
            f.write("kept\n")
        os.chmod(old, 0o644)
        with mock.patch.object(svc, "LOG_GLOBS", (os.path.join(d, "thothnas*.log"),)):
            svc.private_logs()
        self.assertEqual(self.mode(old), 0o640)
        self.assertEqual(open(old).read(), "kept\n", "appended to, never emptied")

    def test_symlink_not_followed(self):
        d = support.scratch("logs-")
        target = os.path.join(d, "target")
        with open(target, "w"):
            pass
        os.chmod(target, 0o644)
        link = os.path.join(d, "thothnas-x.log")
        os.symlink(target, link)
        svc.private_log(link)
        with mock.patch.object(svc, "LOG_GLOBS", (os.path.join(d, "thothnas*.log"),)):
            svc.private_logs()
        self.assertEqual(self.mode(target), 0o644)


class Capture(unittest.TestCase):
    def test_results(self):
        self.assertEqual(svc.capture(["sh", "-c", "echo out; echo err >&2; exit 3"]), (3, "out\n", "err\n"))
        self.assertEqual(svc.capture(["cat"], input="secret"), (0, "secret", ""))
        self.assertEqual(svc.capture(["cat"])[0], 0, "no input: stdin is empty, cat doesn't wait")
        self.assertEqual(svc.capture(["tn-no-such-command"])[0], 127)
        self.assertEqual(svc.capture(["sleep", "5"], timeout=0.2)[0], 124)

    def test_systemctl_waits_for_systemd(self):
        """An update of systemd makes it re-execute and turn connections away for a moment."""
        down = (1, "", "Failed to connect to system scope bus via local transport: Connection refused\n")
        with mock.patch.object(svc, "capture", side_effect=[down, down, (0, "", "")]) as cap:
            self.assertEqual(svc.systemctl("enable", "x.service", wait=0), 0)
        self.assertEqual(cap.call_count, 3)
        with mock.patch.object(svc, "capture", side_effect=[down] * 4) as cap:
            self.assertEqual(svc.systemctl("enable", "x.service", wait=0), 1, "not for ever")
        self.assertEqual(cap.call_count, 4)
        with mock.patch.object(svc, "capture", return_value=(5, "", "Unit x.service not found.\n")) as cap:
            self.assertEqual(svc.systemctl("restart", "x.service", wait=0), 5)
        self.assertEqual(cap.call_count, 1, "a real failure isn't tried again")

    def test_systemctl_writes_output(self):
        out = []
        with mock.patch.object(svc.subprocess, "run", support.FakeRun({"systemctl": (1, "", "failed\n")})) as run:
            self.assertEqual(svc.systemctl("restart", "x.service", write=out.append), 1)
        self.assertEqual(run.calls, [["systemctl", "restart", "x.service"]])
        self.assertEqual(out, ["failed\n"])


class SdQuote(unittest.TestCase):
    def test_exec_line(self):
        self.assertEqual(svc.sd_quote('a "b" \\ $HOME 50%'), '"a \\"b\\" \\\\ $$HOME 50%%"')

    def test_other_settings_keep_dollar(self):
        self.assertEqual(svc.sd_quote("/srv/a$b 5%", exec_line=False), '"/srv/a$b 5%%"')


class Tail(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(dir=support.TMP), "log")

    def check(self, text, n):
        with open(self.path, "w") as f:
            f.write(text)
        lines = text.splitlines()[-n:]
        want = "\n".join(lines) + ("\n" if text.endswith("\n") and lines else "")
        self.assertEqual(svc.tail(self.path, n), want, (text[:30], n))

    def test_like_tail(self):
        for text in ("", "a", "a\n", "a\nb\nc\n", "a\nb\nc", "\n\n\n"):
            for n in (1, 2, 5):
                self.check(text, n)

    def test_large_file_reads_only_its_end(self):
        self.check("".join(f"line {i}\n" for i in range(200000)), 300)

    def test_missing(self):
        self.assertEqual(svc.tail(self.path + "-none"), "")

    def test_max_bytes_drops_partial_line(self):
        with open(self.path, "w") as f:
            f.write("x" * 100 + "\nlast\n")
        self.assertEqual(svc.tail(self.path, 10, max_bytes=20), "last\n")


class Jobs(unittest.TestCase):
    def test_lock(self):
        d = tempfile.mkdtemp(dir=support.TMP)
        with svc.JobLock("job-1", lock_dir=d) as a:
            self.assertTrue(a.acquired)
            with svc.JobLock("job-1", lock_dir=d) as b:
                self.assertFalse(b.acquired, "the job is already running")
            with svc.JobLock("job-2", lock_dir=d) as c:
                self.assertTrue(c.acquired)
        with svc.JobLock("job-1", lock_dir=d) as a:
            self.assertTrue(a.acquired, "free again once released")

    def test_result(self):
        self.assertEqual(svc.job_result(0), "OK")
        self.assertEqual(svc.job_result(2, dryrun=True), "failed (exit code 2) (trial run)")
        support.clear("iperf3_jobs")
        with db.get_db() as conn:
            jid = db.insert_row(conn, "iperf3_jobs", {"server": "h"})
        svc.record_result("iperf3_jobs", jid, 1)
        row = db.get_row("iperf3_jobs", jid)
        self.assertEqual(row["last_result"], "failed (exit code 1)")
        self.assertRegex(row["last_run"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
        svc.record_result("iperf3_jobs", jid, "3 infected")
        self.assertEqual(db.get_row("iperf3_jobs", jid)["last_result"], "3 infected")
        with self.assertRaises(ValueError):
            svc.record_result("iperf3_jobs; DROP TABLE x", jid, 0)


class Rows(unittest.TestCase):
    def setUp(self):
        support.clear("iperf3_jobs")

    def test_insert_update_save(self):
        with db.get_db() as conn:
            jid = db.insert_row(conn, "iperf3_jobs", {"server": "a", "port": 5201})
            self.assertEqual(db.update_row(conn, "iperf3_jobs", jid, {"server": "b"}), 1)
            self.assertEqual(db.update_row(conn, "iperf3_jobs", jid + 99, {"server": "b"}), 0)
        self.assertEqual(db.get_row("iperf3_jobs", jid)["server"], "b")
        self.assertIsNone(db.get_row("iperf3_jobs", jid + 99))
        new = db.save_row("iperf3_jobs", None, {"server": "c"})
        self.assertEqual(db.get_row("iperf3_jobs", new)["server"], "c")
        self.assertEqual(db.save_row("iperf3_jobs", new, {"server": "d"}), new)
        self.assertIsNone(db.save_row("iperf3_jobs", new + 99, {"server": "e"}), "gone: nothing inserted")
        with db.get_db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM iperf3_jobs").fetchone()[0], 2)

    def test_names_are_checked(self):
        with db.get_db() as conn:
            for table, values in (("iperf3_jobs", {"server = 1 --": "x"}), ("x; DROP", {"a": 1})):
                with self.subTest(table), self.assertRaises(ValueError):
                    db.insert_row(conn, table, values)


class Settings(unittest.TestCase):
    def setUp(self):
        support.clear("settings")

    def test_prefix_is_literal(self):
        """_ is no wildcard and case counts, as it would with LIKE."""
        db.set_settings({"ab_x": "1", "abcx": "2", "AB_y": "3", "ab_": "4", "ab": "5"})
        self.assertEqual(db.get_settings("ab_"), {"x": "1", "": "4"})

    def test_save_settings(self):
        svc.save_settings("t_", {"on": True, "off": False, "n": 3, "none": None})
        self.assertEqual(db.get_settings("t_"), {"on": "1", "off": "0", "n": "3", "none": None})
        self.assertEqual(svc.settings("t_", {"n": "0", "other": "d"}), {"n": "3", "other": "d"})


class TlsContext(unittest.TestCase):
    """The web UI's TLS: 1.2 and up, forward secrecy and AEAD ciphers only, no tickets."""

    @classmethod
    def setUpClass(cls):
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("openssl is not installed")
        d = tempfile.mkdtemp(dir=support.TMP)
        cls.cert, cls.key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.key,
                               "-out", cls.cert, "-days", "1", "-subj", "/CN=localhost"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def handshake(self, server, client):
        """The cipher the two agree on, or None when they can't."""
        a, b = socket.socketpair()

        def serve():
            try:
                with server.wrap_socket(a, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass
        t = threading.Thread(target=serve)
        t.start()
        try:
            with client.wrap_socket(b, server_hostname="localhost") as s:
                return s.cipher()[0]
        except (ssl.SSLError, OSError):
            return None
        finally:
            b.close()
            t.join(10)

    def client(self, top=ssl.TLSVersion.TLSv1_3, ciphers=None):
        ctx = ssl.create_default_context(cafile=self.cert)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = top
        if ciphers:
            ctx.set_ciphers(ciphers)
        return ctx

    def test_ciphers(self):
        server = svc.tls_context(self.cert, self.key)
        self.assertEqual(server.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertTrue(server.options & ssl.OP_NO_TICKET)
        tls12 = [c["name"] for c in server.get_ciphers() if c["protocol"] == "TLSv1.2"]
        self.assertEqual(set(tls12), set(svc.TLS_CIPHERS.split(":")) & set(tls12))
        self.assertTrue(tls12)
        self.assertTrue(self.handshake(server, self.client()))
        self.assertIn(self.handshake(server, self.client(ssl.TLSVersion.TLSv1_2)), tls12)
        # Plain RSA key exchange (no forward secrecy) and CBC are refused
        for weak in ("AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA256"):
            with self.subTest(weak):
                self.assertIsNone(self.handshake(server, self.client(ssl.TLSVersion.TLSv1_2, weak)))

    def test_share_server_same_ciphers(self):
        with open(os.path.join(support.REPO, "bin", "tn-share-server")) as f:
            src = f.read()
        m = re.search(r"^TLS_CIPHERS = \((.*?)\)$", src, re.S | re.M)
        self.assertEqual("".join(re.findall(r'"([^"]*)"', m.group(1))), svc.TLS_CIPHERS)


class StaticFiles(unittest.TestCase):
    """Static files carry a fingerprint of their content: browsers keep them,
    and fetch a changed file at once after an update."""

    @classmethod
    def setUpClass(cls):
        with mock.patch.object(logging, "FileHandler", lambda *a, **k: logging.NullHandler()):
            import app
        cls.app = app.app

    def test_fingerprint_and_headers(self):
        c = self.app.test_client()
        page = c.get("/login")
        self.assertIn("no-store", page.headers["Cache-Control"])
        urls = re.findall(r'src="(/static/js/main\.js\?v=[0-9a-f]{10})"', page.get_data(as_text=True))
        self.assertEqual(len(urls), 1)
        r = c.get(urls[0])
        self.assertEqual(r.status_code, 200)
        self.assertIn("immutable", r.headers["Cache-Control"])
        r.close()
        r = c.get("/static/js/main.js")
        self.assertEqual(r.headers["Cache-Control"], "no-cache", "without a fingerprint: checked each time")
        etag = r.headers["ETag"]
        r.close()
        self.assertEqual(c.get("/static/js/main.js", headers={"If-None-Match": etag}).status_code, 304)

    def test_security_headers(self):
        """Every reply, a static file too: no referrer to other sites, no other
        site's window or page holding or loading ours, the old XSS filter off."""
        c = self.app.test_client()
        for url in ("/login", "/static/js/main.js"):
            r = c.get(url)
            h = r.headers
            r.close()
            self.assertEqual(h["Referrer-Policy"], "same-origin", url)
            self.assertEqual(h["Cross-Origin-Opener-Policy"], "same-origin", url)
            self.assertEqual(h["Cross-Origin-Resource-Policy"], "same-origin", url)
            self.assertEqual(h["X-XSS-Protection"], "0", url)
            self.assertIn("camera=()", h["Permissions-Policy"])
            self.assertEqual(h["X-Content-Type-Options"], "nosniff", url)
            self.assertEqual(h["X-Frame-Options"], "DENY", url)

    def test_changed_file_new_fingerprint(self):
        import app as appmod
        path = os.path.join(tempfile.mkdtemp(dir=support.TMP), "f.js")
        with open(path, "w") as f:
            f.write("a")
        before = self.app.static_folder
        self.app.static_folder = os.path.dirname(path)
        try:
            with self.app.test_request_context("/"):
                from flask import url_for
                first = url_for("static", filename="f.js")
                with open(path, "w") as f:
                    f.write("bb")
                second = url_for("static", filename="f.js")
                self.assertNotEqual(first, second)
                self.assertEqual(url_for("static", filename="none.js"), "/static/none.js")
        finally:
            self.app.static_folder = before
            appmod._asset_versions.clear()


if __name__ == "__main__":
    unittest.main()
