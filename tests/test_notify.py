#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for notifications (modules/notify.py, modules/notifications.py
and bin/tn-notify) against a throwaway database, with a local webhook and
SMTP server standing in for the real ones. Runs without root:

    python3 tests/test_notify.py
"""

import atexit
import http.server
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-notify-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from modules import notify, notifications  # noqa: E402

_loader = importlib.machinery.SourceFileLoader("tn_notify", os.path.join(REPO, "bin", "tn-notify"))
tn_notify = importlib.util.module_from_spec(importlib.util.spec_from_loader("tn_notify", _loader))
_loader.exec_module(tn_notify)


class Webhook(http.server.BaseHTTPRequestHandler):
    received = []
    status = 200

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        Webhook.received.append({"path": self.path, "headers": dict(self.headers), "body": body})
        self.send_response(Webhook.status)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


class SMTP(socketserver.StreamRequestHandler):
    """Just enough SMTP for smtplib: no TLS, no login."""
    messages = []

    def handle(self):
        self.wfile.write(b"220 test ESMTP\r\n")
        data, rcpt = None, []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            cmd = line.decode().strip()
            up = cmd.upper()
            if data is not None:
                if cmd == ".":
                    SMTP.messages.append({"rcpt": rcpt, "data": b"".join(data).decode()})
                    data = None
                    self.wfile.write(b"250 queued\r\n")
                else:
                    data.append(line)
            elif up.startswith("EHLO") or up.startswith("HELO"):
                self.wfile.write(b"250-test\r\n250 8BITMIME\r\n")
            elif up.startswith("RCPT"):
                rcpt.append(cmd.split(":", 1)[1].strip(" <>"))
                self.wfile.write(b"250 ok\r\n")
            elif up == "DATA":
                data = []
                self.wfile.write(b"354 go on\r\n")
            elif up == "QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 ok\r\n")


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


WEB_PORT = serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Webhook))
SMTP_PORT = serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), SMTP))


def q(sql, *args):
    with db.get_db() as conn:
        return [dict(r) for r in conn.execute(sql, args)]


def add_channel(name, kind, config, level="info"):
    with db.get_db() as conn:
        return conn.execute("INSERT INTO notify_channels (name, kind, level, config) VALUES (?, ?, ?, ?)",
                            (name, kind, level, json.dumps(notify.check_config(kind, config)))).lastrowid


class Base(unittest.TestCase):
    def setUp(self):
        with db.get_db() as conn:
            for t in ("notify_channels", "notify_messages", "notify_deliveries", "notify_state", "error_log"):
                conn.execute(f"DELETE FROM {t}")
            conn.execute("DELETE FROM settings WHERE key LIKE 'notify_%'")
        Webhook.received.clear()
        Webhook.status = 200
        SMTP.messages.clear()

    def hook(self, level="info", path="/hook"):
        return add_channel(f"hook{path}", "webhook", {"url": f"http://127.0.0.1:{WEB_PORT}{path}"}, level)


class Config(Base):
    def test_checks(self):
        self.assertEqual(notify.check_config("ntfy", {"topic": "nas"})["url"], "https://ntfy.sh")
        for kind, cfg in (("ntfy", {"topic": "a b"}), ("telegram", {"token": "x", "chat_id": "1"}),
                          ("email", {"to": "nobody", "host": "smtp.x", "security": "starttls", "sender": "a@b.c"}),
                          ("email", {"to": "a@b.c", "host": "smtp.x", "security": "none", "username": "a@b.c",
                                     "password": "secret"}),
                          ("webhook", {"url": "file:///etc/passwd"}), ("nope", {}),
                          # msmtp's configuration is a setting per line
                          ("email", {"to": "a@b.c", "host": "smtp.x", "security": "tls", "username": "a@b.c",
                                     "password": "x\nhost evil.example"}),
                          ("email", {"to": "a@b.c", "host": "smtp.x", "security": "tls",
                                     "username": "a\rb@b.c"}),
                          ("ntfy", {"topic": "nas", "token": "t\x1bk"})):
            with self.assertRaises(ValueError, msg=(kind, cfg)):
                notify.check_config(kind, cfg)
        c = notify.check_config("email", {"to": "a@b.c, d@e.f", "host": "smtp.gmail.com", "security": "tls",
                                          "username": "me@gmail.com"})
        self.assertEqual((c["port"], c["to"]), ("465", "a@b.c, d@e.f"))

    def test_email_addresses(self):
        """\\s leaves most control characters in; the address checks don't (also ACME's)."""
        from modules import acme
        for rx in (notify.EMAIL_RE, acme.EMAIL_RE):
            self.assertTrue(rx.match("first.last+nas@mail.example.org"))
            for bad in ("a\x01b@c.de", "ab@c\x7f.de", "ab@c.de\x1b", "a\x00@c.de", "ab@c.d\x08e", "a b@c.de", "a@b"):
                with self.subTest(rx=rx.pattern[:10], bad=repr(bad)):
                    self.assertIsNone(rx.match(bad))

    def test_guess_level(self):
        self.assertEqual(notify.guess_level("Backup FAILED (2)"), "error")
        self.assertEqual(notify.guess_level("[WARNING] parity"), "warning")
        self.assertEqual(notify.guess_level("Backup OK"), "info")


class Sending(Base):
    def test_webhook_and_levels(self):
        self.hook("info", "/all")
        self.hook("error", "/errors")
        notify.send("job", "Backup OK", "fine")
        notify.send("job", "Backup failed", "broken", level="error")
        paths = [r["path"] for r in Webhook.received]
        self.assertEqual(paths.count("/all"), 2)
        self.assertEqual(paths.count("/errors"), 1)
        body = json.loads(Webhook.received[-1]["body"])
        self.assertEqual((body["event"], body["level"]), ("job", "error"))
        self.assertTrue(body["title"].endswith("Backup failed"))
        self.assertEqual({d["state"] for d in q("SELECT state FROM notify_deliveries")}, {"sent"})

    def test_off(self):
        self.hook()
        db.set_setting("notify_mode_job", "off")
        self.assertEqual(notify.send("job", "x"), 0)
        self.assertEqual(Webhook.received, [])

    def test_retry_and_error_log(self):
        add_channel("closed", "webhook", {"url": "http://127.0.0.1:9/"})
        notify.send("job", "Backup failed", level="error")
        d = q("SELECT * FROM notify_deliveries")[0]
        self.assertEqual((d["state"], d["attempts"]), ("pending", 1))
        self.assertIn("couldn't reach", d["last_error"])
        self.assertGreater(d["next_try"], time.time())
        self.assertTrue(q("SELECT * FROM error_log WHERE source = 'notify'"))
        # After about a day of tries it's given up on
        with db.get_db() as conn:
            conn.execute("UPDATE notify_deliveries SET next_try = 0, attempts = ?", (notify.MAX_ATTEMPTS - 1,))
        notify.deliver_pending()
        self.assertEqual(q("SELECT state FROM notify_deliveries")[0]["state"], "failed")
        notify.retry()
        self.assertEqual(q("SELECT state FROM notify_deliveries")[0]["state"], "pending")

    def test_http_error_text(self):
        self.hook()
        Webhook.status = 403
        notify.send("job", "x")
        self.assertIn("403", q("SELECT last_error FROM notify_deliveries")[0]["last_error"])

    def test_email(self):
        add_channel("mail", "email", {"to": "me@example.com", "host": "127.0.0.1", "port": SMTP_PORT,
                                      "security": "none", "sender": "nas@example.com"})
        notify.send("smart", "Disk problem", "<p>Sector <b>bad</b></p>", level="error", html=True)
        self.assertEqual(len(SMTP.messages), 1, q("SELECT * FROM notify_deliveries"))
        m = SMTP.messages[0]
        self.assertEqual(m["rcpt"], ["me@example.com"])
        self.assertIn("Disk problem", m["data"])
        self.assertIn("text/html", m["data"])

    def test_flood(self):
        self.hook()
        for i in range(notify.FLOOD_LIMIT + 3):
            notify.send("job", f"job {i}")
        modes = [m["mode"] for m in q("SELECT mode FROM notify_messages ORDER BY id")]
        self.assertEqual(modes.count("now"), notify.FLOOD_LIMIT)
        self.assertEqual(modes.count("daily"), 3)


class Summaries(Base):
    def test_daily(self):
        self.hook("info", "/all")
        self.hook("warning", "/warn")
        db.set_setting("notify_mode_space", "daily")
        notify.send("space", "/srv is 86% full", level="warning")
        notify.send("space", "/data is fine again", level="info")
        self.assertEqual(Webhook.received, [])
        notify._digest("daily", "Daily summary")
        notify.deliver_pending()
        got = {r["path"]: json.loads(r["body"]) for r in Webhook.received}
        self.assertEqual(set(got), {"/all", "/warn"})
        self.assertIn("2 notifications", got["/all"]["title"])
        self.assertIn("1 notification", got["/warn"]["title"])
        self.assertNotIn("fine again", got["/warn"]["message"])
        self.assertFalse(q("SELECT * FROM notify_messages WHERE mode = 'daily' AND digest_id IS NULL"))

    def test_due_once_a_day(self):
        db.set_setting("notify_daily_hour", "0")
        with mock.patch.object(notify, "_digest") as d:
            notify._digests_due()
            notify._digests_due()
        self.assertEqual([c.args[0] for c in d.call_args_list].count("daily"), 1)


class Discard(Base):
    def test_backlog_not_sent_later(self):
        add_channel("closed", "webhook", {"url": "http://127.0.0.1:9/"})
        db.set_setting("notify_mode_space", "daily")
        first = notify.send("job", "Backup failed", level="error")
        notify.send("job", "Backup failed again", level="error")
        held = notify.send("space", "/srv is 90% full", level="warning")
        with db.get_db() as conn:
            conn.execute("UPDATE notify_deliveries SET state = 'failed' WHERE message_id = ?", (first,))
        self.assertEqual(notify.discard(), 3)
        self.assertEqual({d["state"] for d in q("SELECT state FROM notify_deliveries")}, {"discarded"})
        self.assertEqual(q("SELECT digest_id FROM notify_messages WHERE id = ?", held)[0]["digest_id"],
                         notify.DISCARDED)
        # Neither a retry, the server's thread nor the summary picks them up again
        notify.retry()
        with db.get_db() as conn:
            conn.execute("UPDATE notify_deliveries SET next_try = 0")
        notify.deliver_pending()
        notify._digest("daily", "Daily summary")
        self.assertEqual({d["state"] for d in q("SELECT state FROM notify_deliveries")}, {"discarded"})
        self.assertEqual(len(q("SELECT * FROM notify_messages")), 3)
        self.assertEqual(notify.discard(), 0)

    def test_one_message(self):
        add_channel("closed", "webhook", {"url": "http://127.0.0.1:9/"})
        a = notify.send("job", "a")
        b = notify.send("job", "b")
        self.assertEqual(notify.discard(a), 1)
        states = {r["message_id"]: r["state"] for r in q("SELECT message_id, state FROM notify_deliveries")}
        self.assertEqual(states, {a: "discarded", b: "pending"})

    def test_sent_and_sending_left_alone(self):
        self.hook()
        sent = notify.send("job", "ok")
        with db.get_db() as conn:
            conn.execute("INSERT INTO notify_deliveries (message_id, channel_id, state) VALUES (?, 1, 'sending')",
                         (sent,))
        self.assertEqual(notify.discard(), 0)
        self.assertEqual(sorted(d["state"] for d in q("SELECT state FROM notify_deliveries")), ["sending", "sent"])


class MailQueue(unittest.TestCase):
    def server(self, name):
        paths = {"postfix": notifications.POSTSUPER, "exim4": notifications.EXIM,
                 "nullmailer": notifications.NULLMAILER_SEND}
        return mock.patch.object(notifications.os.path, "exists", lambda p: p == paths.get(name))

    def test_none(self):
        with self.server(None):
            self.assertEqual(notifications.mail_queue(), {"server": "", "count": None})
            out = []
            self.assertEqual(notifications.clear_mail_queue(out.append), 1)

    def test_postfix(self):
        with self.server("postfix"), mock.patch.object(notifications.svc, "capture") as cap:
            cap.return_value = (0, '{"queue_id": "A"}\n{"queue_id": "B"}\n', "")
            self.assertEqual(notifications.mail_queue(), {"server": "postfix", "count": 2})
            cap.return_value = (0, "", "postsuper: Deleted: 2 messages\n")
            out = []
            self.assertEqual(notifications.clear_mail_queue(out.append), 0)
            self.assertEqual(cap.call_args.args[0], [notifications.POSTSUPER, "-d", "ALL"])
            self.assertIn("Deleted: 2", "".join(out))
            # postqueue can't report while postfix is stopped
            cap.return_value = (69, "", "postqueue: fatal: Queue report unavailable - mail system is down")
            self.assertIsNone(notifications.mail_queue()["count"])

    def test_exim(self):
        listing = ("25m  2.9K 1tAbCd-000Ab1-Xy <root@nas>\n          root@nas\n\n"
                   " 4d   812 1tZzZz-0000000123-AbCd <> *** frozen ***\n          root@nas\n")
        with self.server("exim4"), mock.patch.object(notifications.svc, "capture") as cap:
            cap.return_value = (0, "2\n", "")
            self.assertEqual(notifications.mail_queue()["count"], 2)
            cap.side_effect = [(0, listing, ""), (0, "", "")]
            out = []
            self.assertEqual(notifications.clear_mail_queue(out.append), 0)
            self.assertEqual(cap.call_args.args[0],
                             [notifications.EXIM, "-Mrm", "1tAbCd-000Ab1-Xy", "1tZzZz-0000000123-AbCd"])
            self.assertIn("Deleted 2 messages", "".join(out))

    def test_nullmailer(self):
        queue = tempfile.mkdtemp(dir=TMP)
        for name in ("1700000000.123", "1700000001.456"):
            open(os.path.join(queue, name), "w").close()
        os.mkdir(os.path.join(queue, "not-a-message"))
        with self.server("nullmailer"), mock.patch.object(notifications, "NULLMAILER_QUEUE", queue):
            self.assertEqual(notifications.mail_queue(), {"server": "nullmailer", "count": 2})
            self.assertEqual(notifications.clear_mail_queue(lambda t: None), 0)
        self.assertEqual(os.listdir(queue), ["not-a-message"])


class Alerts(Base):
    def test_lifecycle(self):
        self.hook()
        p = ("warning", "/srv is 86% full", "")
        notify.alert("space:/srv", "space", p, "/srv has space again")
        notify.alert("space:/srv", "space", ("warning", "/srv is 87% full", ""), "/srv has space again")
        self.assertEqual(len(Webhook.received), 1)
        notify.alert("space:/srv", "space", ("error", "/srv is 96% full", ""), "/srv has space again")
        self.assertEqual(len(Webhook.received), 2)
        with db.get_db() as conn:
            conn.execute("UPDATE notify_state SET last_sent = last_sent - 90000")
        notify.alert("space:/srv", "space", ("error", "/srv is 96% full", ""), "/srv has space again")
        self.assertIn("Still:", json.loads(Webhook.received[-1]["body"])["title"])
        notify.alert("space:/srv", "space", None, "/srv has space again")
        notify.alert("space:/srv", "space", None, "/srv has space again")
        titles = [json.loads(r["body"])["title"] for r in Webhook.received]
        self.assertEqual(len(titles), 4)
        self.assertTrue(titles[-1].endswith("/srv has space again"))

    def test_errors_check(self):
        self.hook()
        db.set_setting("notify_mode_error", "now")    # a daily summary by default
        from modules.errors import record
        record("task", "Old task", "old")
        notifications.check_errors()       # starts from here
        record("task", "Install x", "apt failed")
        record("request", "PUT /x (400)", "typo")
        record("job", "Scheduled job rsync 3", "exit 1")    # jobrunner.py sends those itself
        notifications.check_errors()
        events = [json.loads(r["body"])["event"] for r in Webhook.received]
        self.assertEqual(events, ["error"])

    def test_restart_needed(self):
        self.hook()
        tmp = tempfile.mkdtemp(dir=TMP)
        deb, armbian = os.path.join(tmp, "reboot-required"), os.path.join(tmp, ".reboot_required")
        flags = mock.patch.object(notifications.svc, "RESTART_FLAGS", (deb, armbian))
        auto = mock.patch("modules.autoupdate.restarts_itself", return_value=False)
        boot = mock.patch.object(notifications, "_boot_id", return_value="boot-1")
        with flags, auto as restarts, boot:
            notifications.check_restart()
            self.assertEqual(Webhook.received, [])
            # Armbian's flag, which names no packages
            open(armbian, "w").close()
            notifications.check_restart()
            notifications.check_restart()
            self.assertEqual(len(Webhook.received), 1)
            got = json.loads(Webhook.received[0]["body"])
            self.assertEqual((got["event"], got["level"]), ("restart", "warning"))
            # Restarted: no message, and the next flag is news again
            os.remove(armbian)
            notifications.check_restart()
            self.assertEqual(len(Webhook.received), 1)
            with open(deb, "w"), open(deb + ".pkgs", "w") as f:
                f.write("linux-image-6.12\nlibc6\nlinux-image-6.12\n")
            self.assertEqual(notifications.svc.restart_needed(),
                             {"needed": True, "packages": ["libc6", "linux-image-6.12"]})
            # Automatic updates that restart by themselves get a day first
            restarts.return_value = True
            notifications.check_restart()
            self.assertEqual(len(Webhook.received), 1)
            db.set_setting("notify_restart_seen", f"boot-1 {int(time.time()) - notifications.RESTART_GRACE - 60}")
            notifications.check_restart()
            self.assertEqual(len(Webhook.received), 2)
            self.assertIn("libc6, linux-image-6.12", json.loads(Webhook.received[1]["body"])["message"])

    def test_one_notification_per_failed_job(self):
        self.hook()
        import jobrunner
        with mock.patch.object(sys, "argv", ["jobrunner.py", "rsync", "3"]):
            # The job said so itself (as tn-notify in a script would, through the environment)
            with mock.patch.dict(os.environ, {notify.RUN_ENV: "run-a"}):
                notify.send("job", "rsync job 'x' FAILED (1)", level="error")
            jobrunner._record_failure(1, None, "run-a")
            # It didn't
            jobrunner._record_failure(1, None, "run-b")
        events = [json.loads(r["body"])["event"] for r in Webhook.received]
        self.assertEqual(events, ["job", "jobfail"])


class Spool(Base):
    def test_spool_round_trip(self):
        self.hook()
        spool = os.path.join(TMP, "spool")
        os.makedirs(spool, exist_ok=True)
        with mock.patch.object(tn_notify, "SPOOL_DIR", spool), mock.patch.object(notify, "SPOOL_DIR", spool):
            tn_notify.spool({"event": "ups", "level": "warning", "subject": "On battery", "body": "", "html": False})
            self.assertEqual(len([n for n in os.listdir(spool) if n.endswith(".json")]), 1)
            notify.read_spool()
        self.assertEqual(os.listdir(spool), [])
        body = json.loads(Webhook.received[0]["body"])
        self.assertEqual((body["event"], body["level"]), ("ups", "warning"))


class Cli(unittest.TestCase):
    def test_mail_options(self):
        o = tn_notify.parse(["-E", "-a", "Content-Type: text/html; charset=UTF-8", "-s", "[WARNING] x",
                             "-r", "a@b", "root"])
        self.assertEqual((o["subject"], o["skip_empty"], o["html"], o["event"]), ("[WARNING] x", True, True, "other"))
        o = tn_notify.parse(["--event", "job", "--level", "error", "-s", "y"])
        self.assertEqual((o["event"], o["level"]), ("job", "error"))

    def test_smartd(self):
        env = {"SMARTD_FAILTYPE": "CurrentPendingSector", "SMARTD_MESSAGE": "8 pending sectors",
               "SMARTD_DEVICEINFO": "WDC WD40 [SAT]", "SMARTD_FULLMESSAGE": "long text"}
        with mock.patch.dict(os.environ, env):
            m = tn_notify.from_smartd()
        self.assertEqual((m["event"], m["level"], m["body"]), ("smart", "error", "long text"))
        self.assertIn("8 pending sectors", m["subject"])


class Files(Base):
    def test_smartd_conf(self):
        path = os.path.join(TMP, "smartd.conf")
        with open(path, "w") as f:
            f.write("# theirs\nDEVICESCAN -m root\n")
        dropin = os.path.join(TMP, "{}.service.d", "thothnas.conf")
        with mock.patch.object(notifications, "SMARTD_CONF", path), \
                mock.patch.object(notifications, "SMARTD_DROPIN", dropin), \
                mock.patch.object(notifications, "_smartd_unit", return_value="smartmontools"), \
                mock.patch.object(notifications.subprocess, "run") as run, \
                mock.patch.object(notifications.svc, "apply", return_value=0):
            notifications.write_smartd(lambda t: None)
            notifications.write_smartd(lambda t: None)
        with open(dropin.format("smartmontools")) as f:
            self.assertIn("ConditionVirtualization=\n", f.read())
        reloads = [c for c in run.call_args_list if c.args[0][:2] == ["systemctl", "daemon-reload"]]
        self.assertEqual(len(reloads), 1, "reloaded systemd when the drop-in hadn't changed")
        with open(path) as f:
            text = f.read()
        self.assertEqual(text.count(notifications.BEGIN), 1)
        self.assertTrue(text.startswith(notifications.BEGIN))
        self.assertIn("# theirs\nDEVICESCAN -m root\n", text)
        self.assertIn("-s (S/../../7/02|L/../01/./03)", text)
        self.assertIn("-m <nomailer> -M exec", text)

    def test_local_only_mta(self):
        conf = os.path.join(TMP, "exim.conf")
        for text, local in (("dc_eximconfig_configtype='local'\n", True),
                            ("dc_eximconfig_configtype='smarthost'\n", False)):
            with open(conf, "w") as f:
                f.write(text)
            real_open = open
            with mock.patch("builtins.open", lambda p, *a, **k: real_open(conf if "exim4" in str(p) else p, *a, **k)):
                self.assertEqual(notifications._local_only("exim4-daemon-light"), local, text)

    def test_sysmail(self):
        cid = add_channel("mail", "email", {"to": "me@example.com", "host": "smtp.example.com", "security": "starttls",
                                            "username": "me@example.com", "password": 'p"w\\d'})
        rc, aliases = os.path.join(TMP, "msmtprc"), os.path.join(TMP, "aliases")
        db.set_setting("notify_sysmail_channel", cid)
        with mock.patch.object(notifications, "MSMTPRC", rc), mock.patch.object(notifications, "ALIASES", aliases):
            notifications.write_sysmail(lambda t: None)
            with open(rc) as f:
                text = f.read()
            self.assertIn('password "p\\"w\\\\d"', text)
            self.assertIn("tls_starttls on", text)
            self.assertEqual(os.stat(rc).st_mode & 0o777, 0o600)
            with open(aliases) as f:
                self.assertIn("root: me@example.com", f.read())
            db.set_setting("notify_sysmail_channel", 0)
            notifications.write_sysmail(lambda t: None)
            self.assertFalse(os.path.exists(rc) or os.path.exists(aliases))


if __name__ == "__main__":
    unittest.main()
