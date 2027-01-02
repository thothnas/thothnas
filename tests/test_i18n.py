#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Translations (i18n.py, translations/tool.py): the language a request
gets, the pseudo-language, a catalog made with the tool and used by Python,
templates and the browser, the checks on translations, and the pages
converted so far showing no text that isn't marked.

    python3 tests/test_i18n.py
"""

import ast
import html.parser
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import support

from flask import Flask, render_template, session
from jinja2 import ChainableUndefined

import i18n
import prefs

sys.path.insert(0, os.path.join(support.REPO, "translations"))
import tool  # noqa: E402

HAVE_GETTEXT = all(shutil.which(t) for t in ("xgettext", "msgfmt", "msgmerge"))

# Pages whose every word is marked; a section converted joins the list. Each is
# (template, context): base.html comes with any page that extends it.
CONVERTED = [
    ("iperf3/index.html", {}),
    ("login.html", {"code_user": None, "next": ""}),
    ("login.html", {"code_user": "alice"}),
    ("settings/index.html", {
        "login_titles": __import__("appearance").LOGIN_TITLES, "bg_look": {"tint": 85}, "page_bg": None, "language": "",
        "tab_titles": [{"id": "page-host-app", "format": "{page} – {host} – ThothNAS"}], "tab_title": "page-host-app",
        "appearance": [{"key": "theme", "label": "⟦Ţĥéɱé⟧", "current": "thoth", "options": [
            {"id": "thoth", "label": "Thoth", "name": True}, {"id": "camo", "label": "Camo", "name": True}]},
            {"key": "font-sans", "label": "⟦x⟧", "current": "default", "options": [
                {"id": "default", "label": "⟦Šýšţéɱ⟧", "name": False}, {"id": "inter", "label": "Inter", "name": True}]}]}),
    ("dashboard.html", {"installed": lambda feature: True, "layout": {}, "username": "admin"}),
    ("dashboard_user.html", {"is_admin": False, "roots": [
        {"path": "/home/bob", "free": 2 << 30, "total": 8 << 30, "percent": 75, "home": True},
        {"path": "/srv/media", "free": 1 << 40, "total": 4 << 40, "percent": 75, "home": False}]}),
    ("dashboard_user.html", {"is_admin": False, "roots": []}),
    ("filebrowser/index.html", {"installed": lambda feature: True}),
    ("filebrowser/index.html", {"is_admin": False, "installed": lambda feature: False}),
    ("settings/index.html", {"is_admin": False, "login_titles": {}, "bg_look": {"tint": 85}, "appearance": []}),
    ("features/index.html", {}),
    ("features/missing.html", {"feature": __import__("modules.clamav").clamav.FEATURE, "status": {"missing": ["clamdscan"]},
                               "unavailable": ""}),
    ("features/missing.html", {"feature": __import__("modules.microvm").microvm.FEATURE, "status": {"missing": []},
                               "unavailable": "it needs /dev/kvm"}),
    ("forbidden.html", {"is_admin": False, "admin_group": "thothnas"}),
    ("samba/index.html", {"guest": "nobody"}),
    ("filesystems/index.html", {}),
    ("updates/index.html", {"dietpi": {}}),
    ("updates/index.html", {"dietpi": {"version": "10.9.0", "available": "10.10.2"}}),
    ("network/index.html", {}),
    ("ssh/index.html", {}),
    ("wireguard/index.html", {"tunnels": [], "clients": []}),
    ("firewall/index.html", {}),
    ("proxy/index.html", {}),
    ("proxy/gate.html", {"host": "app.example.com", "error": "", "code": False, "next": "/", "gate": "/_tn"}),
    ("proxy/gate.html", {"host": "app.example.com", "error": "", "code": True, "next": "/", "gate": "/_tn"}),
    ("ddns/index.html", {}),
    ("avahi/index.html", {}),
    ("hardware/index.html", {}),
    ("tempmon/index.html", {"units": ("C", "F", "RPM", "V", "mV", "%")}),
    ("cpupower/index.html", {}),
    ("nut/index.html", {"modes": {"standalone": "This machine", "netserver": "This machine, shared with others", "netclient": "Another machine on the network"}}),
    ("powersched/index.html", {}),
    ("nvidia/index.html", {}),
    ("services/index.html", {}),
    ("processes/index.html", {}),
    ("errors/index.html", {}),
    ("confighistory/index.html", {"root": "/etc"}),
    ("fail2ban/index.html", {"builtin": {"sshd": "SSH and SFTP logins"}}),
    ("notifications/index.html", {"events": {"job": ["⟦Jobs⟧", "⟦Job results⟧", "⟦Backups⟧", "now"]},
                                  "kinds": {"email": {"name": "⟦Email⟧", "fields": [], "secret": []}},
                                  "weekdays": ["⟦Monday⟧"]}),
    ("acme/index.html", {"servers": {"staging": "⟦Let's Encrypt test⟧"}}),
    ("aptrepos/index.html", {}),
    ("kernel/index.html", {}),
    ("systems/index.html", {"own_cert": "ab" * 32}),
    ("systems/failed.html", {"node": {"id": 1, "name": "nas2", "url": "https://nas2:5000"}, "error": "⟦nas2 can't be reached⟧"}),
    ("terminal/index.html", {"containers": [], "xterm": {}}),
    ("terminal/console.html", {"target": "nas", "ctype": "host", "available": True, "xterm": {}}),
    ("db_editor.html", {"tables": ["settings"]}),
    ("guide/index.html", {"missing": True, "chapters": [], "body": "", "heads": [], "name": None}),
    ("borgbackup/index.html", {}),
    ("restic/index.html", {}),
    ("rsnapshot/index.html", {"levels": ["hourly", "daily", "weekly", "monthly", "yearly"]}),
    ("usbbackup/index.html", {}),
    ("cloudsync/index.html", {"types": {"s3": "S3 (Amazon, Wasabi, MinIO, Cloudflare R2…)", "drive": "Google Drive"},
                              "directions": {"push": "From the NAS to the cloud"},
                              "modes": {"copy": "Copy: add and update, never delete"}}),
    ("sysbackup/index.html", {"methods": ["dd", "ddfull", "fsarchiver", "borg", "rsync"],
                              "installed": lambda feature: True}),
    ("mdadm/index.html", {"levels": {"1": "RAID 1 (mirror)"}, "minimum": {"1": 2}}),
    ("lvm/index.html", {}),
    ("tgt/index.html", {}),
    ("nvmet/index.html", {}),
    ("connections/index.html", {}),
    ("microvm/index.html", {}),
    ("kvm/index.html", {"backups": [], "arm": False, "emulated": True}),
    ("compose/index.html", {"files": [], "jobs": [], "global_env": [], "dockerfiles": [], "settings": {}}),
    ("clamav/index.html", {"actions": {"report": "Only report"}, "emails": {"": "Never"},
                           "opts": {"scanpe": ("ScanPE", "1", "Windows programs")}}),
    ("s3/index.html", {}),
    ("aptmirror/index.html", {}),
    ("sftp/index.html", {}),
    ("minidlna/index.html", {"mtypes": {"": "All media", "A": "Audio"}, "roots": {".": "Standard"}, "levels": ["warn"]}),
    ("tftp/index.html", {}),
    ("nfs/index.html", {"service_status": "active", "exports": [{"id": 1, "path": "/srv/a", "comment": "c", "enabled": 1,
                                                                  "clients": [{"id": 1, "export_id": 1, "host": "*", "options": "rw"}]}]}),
    ("writecache/index.html", {}),
    ("iscsi/index.html", {}),
    ("remotemount/index.html", {"default_options": {"cifs": "vers=3.0"}}),
    ("bcachefs/index.html", {"compression": ["none", "lz4"], "checksums": ["crc32c"], "states": ["rw", "ro"]}),
    ("zfs/index.html", {"compression": ["lz4", "zstd"], "recordsizes": ["", "1M"], "ciphers": ["aes-256-gcm"]}),
    ("disks/index.html", {"levels": {"disks": "manage", "spindown": "manage", "diskbench": "manage"}, "missing": {}}),
    ("luks/index.html", {"ciphers": ["aes-xts-plain64"]}),
    ("snapraid/index.html", {"aio_defaults": {}, "array_commands": {"sync": "Sync"}, "drive_commands": {"fix": "Fix"}}),
    ("mergerfs/index.html", {"pools": [{"id": 1, "name": "media", "mountpoint": "/srv/mergerfs/media", "branches": ["/srv/a", "/srv/b"],
                                        "policy": "pfrd", "minfreespace": 4, "minfreespaceunit": "G", "state": "mounted",
                                        "mounted": True, "enabled": 1, "users": ["Samba: media"]}],
                             "policies": {"pfrd": "Percentage free random distribution"}, "default_options": "defaults"}),
    ("btrfs/index.html", {"profiles": ["single", "raid1"], "compression": ["zstd", "none"]}),
    ("rsync/index.html", {"modes": {"local": "Folder to folder", "push": "To another machine", "pull": "From another machine"}}),
    ("scripts/index.html", {
        "scripts": [{"id": 1, "name": "backup", "extension": "sh", "description": "Nightly"}],
        "jobs": [{"id": 1, "name": "nightly", "script_name": "backup", "script_id": 1, "cron": "0 3 * * *",
                  "enabled": 1, "args": "-v", "command": "", "run_as": "", "email": "", "log_days": 30},
                 {"id": 2, "name": "gone", "script_name": None, "script_id": None, "cron": "0 4 * * *",
                  "enabled": 0, "args": "", "command": "", "run_as": "aaron", "email": "", "log_days": 30}],
        "recent_logs": [{"id": 1, "job_name": "nightly", "started_at": "2026-12-01 03:00:00",
                         "finished_at": "2026-12-01 03:00:04", "exit_code": 0}]}),
    ("users/index.html", {
        "users": [{"username": "bob", "uid": 1001, "full_name": "Bob", "primary_group": "bob", "shell": "/bin/bash",
                   "home": "/home/bob", "groups": ["media"], "system": False}],
        "groups": [{"name": "media", "gid": 1002, "members": ["bob"], "system": False}]}),
]


def reset_caches():
    for f in (i18n._scan, i18n.languages, i18n.machine_translated, i18n._catalog, i18n._js_source, i18n._js_version, i18n._originals):
        f.cache_clear()


def app_with_i18n():
    app = Flask("i18n-test", template_folder=os.path.join(support.REPO, "templates"))
    app.secret_key = "test"
    i18n.init_app(app)
    return app


class Pseudo(unittest.TestCase):
    def test_marks_text_keeps_placeholders(self):
        out = i18n.pseudo("Delete %(name)s? <b>Yes</b> {n} &amp; 100%% %(num)d")
        self.assertTrue(out.startswith("⟦") and out.endswith("⟧"))
        for kept in ("%(name)s", "<b>", "</b>", "{n}", "&amp;", "%%", "%(num)d"):
            self.assertIn(kept, out)
        self.assertNotIn("Delete", out)
        self.assertEqual(out % {"name": "x", "num": 2}, i18n.pseudo("Delete %(name)s? <b>Yes</b> {n} &amp; 100%% %(num)d")
                         % {"name": "x", "num": 2})

    def test_main_js_does_the_same(self):
        """main.js's copy of the pseudo-language keeps the same things."""
        if not shutil.which("node"):
            self.skipTest("no node")
        with open(os.path.join(support.REPO, "static", "js", "main.js")) as f:
            src = f.read()
        start, end = src.index("const I18N_KEEP"), src.index("// ---- Other systems ----")
        script = ("const TN_I18N = { pseudo: true };\n" + src[start:end] +
                  "console.log(_('Delete {name}? <b>Yes</b> &amp;', { name: 'srv' }));"
                  "console.log(_n('{n} file', '{n} files', 2));")
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout.split("\n")
        self.assertEqual(out[0], i18n.pseudo("Delete {name}? <b>Yes</b> &amp;").replace("{name}", "srv"))
        self.assertEqual(out[1], i18n.pseudo("{n} files").replace("{n}", "2"))


class Choosing(unittest.TestCase):
    def setUp(self):
        self.app = app_with_i18n()
        reset_caches()
        langs = mock.patch.object(i18n, "languages", return_value={"en": "English", "de": "Deutsch", "pt-BR": "Português"})
        langs.start()
        self.addCleanup(langs.stop)
        machine = mock.patch.object(i18n, "machine_translated", return_value=frozenset())
        self.machine = machine.start()
        self.addCleanup(machine.stop)
        self.addCleanup(reset_caches)
        support.clear("user_prefs")

    def pick(self, user=None, cookie=None, accept=None):
        headers = {"Accept-Language": accept} if accept else {}
        if cookie:
            headers["Cookie"] = f"{i18n.COOKIE}={cookie}"
        with self.app.test_request_context("/", headers=headers):
            if user:
                session["username"] = user
            return i18n.locale()

    def test_order(self):
        self.assertEqual(self.pick(), "en")
        self.assertEqual(self.pick(accept="de-DE,de;q=0.9,en;q=0.5"), "de")
        self.assertEqual(self.pick(accept="pt-BR"), "pt-BR")
        self.assertEqual(self.pick(accept="fr"), "en")
        self.assertEqual(self.pick(cookie="pt-BR", accept="de"), "pt-BR", "the login page's cookie before the browser")
        self.assertEqual(prefs.set_prefs("alice", {"language": "de"}), {})
        self.assertEqual(self.pick(user="alice", cookie="pt-BR", accept="pt-BR"), "de", "the user's own first")

    def test_unknown_ignored(self):
        self.assertEqual(self.pick(cookie="xx", accept="de"), "de")
        self.assertEqual(self.pick(cookie="../../etc"), "en")
        self.assertIn("language", prefs.set_prefs("alice", {"language": "xx"}))
        self.assertIn("language", prefs.set_prefs("alice", {"language": 5}))
        self.assertEqual(prefs.set_prefs("alice", {"language": i18n.PSEUDO}), {})

    def test_machine_translation_only_when_chosen(self):
        """Unchecked machine translation is never picked from the browser's language."""
        self.machine.return_value = frozenset({"pt-BR"})
        self.assertEqual(self.pick(accept="pt-BR"), "en")
        self.assertEqual(self.pick(accept="pt-BR,de;q=0.5"), "de")
        self.assertEqual(self.pick(cookie="pt-BR"), "pt-BR")
        self.assertEqual(prefs.set_prefs("alice", {"language": "pt-BR"}), {})
        self.assertEqual(self.pick(user="alice"), "pt-BR")
        self.assertEqual([c[2] for c in i18n.choices()], [False, False, True, False])

    def test_chinese_scripts(self):
        with mock.patch.object(i18n, "languages", return_value={
            "en": "English", "zh": "简体中文", "zh-Hant": "繁體中文",
        }):
            self.assertEqual(self.pick(accept="zh-TW,zh;q=0.9"), "zh-Hant")
            self.assertEqual(self.pick(accept="zh-Hant-HK"), "zh-Hant")
            self.assertEqual(self.pick(accept="zh-CN"), "zh")
            self.assertEqual(self.pick(accept="zh-Hans-HK"), "zh")
            self.assertEqual(self.pick(accept="en,zh-TW;q=0.5"), "en")
            self.assertEqual(self.pick(cookie="zh", accept="zh-TW"), "zh")

    def test_text_direction(self):
        with mock.patch.object(i18n, "languages", return_value={"en": "English", "ar": "العربية"}):
            with self.app.test_request_context("/", headers={"Accept-Language": "ar"}):
                self.assertEqual(i18n.locale_direction(), "rtl")
            with self.app.test_request_context("/"):
                self.assertEqual(i18n.locale_direction(), "ltr")

    def test_outside_a_request(self):
        self.assertEqual(i18n.locale(), "en")
        self.assertEqual(i18n.gettext("Saved %(n)s", n=2), "Saved 2")
        self.assertEqual(i18n.ngettext("%(num)d disk", "%(num)d disks", 1), "1 disk")
        self.assertEqual(i18n.N_("as is"), "as is")

    def test_english_needs_no_script(self):
        with self.app.test_request_context("/"):
            self.assertEqual(i18n.js_catalog_url(), "")
        self.assertEqual(self.app.test_client().get("/i18n/en.js").status_code, 404)
        self.assertEqual(self.app.test_client().get("/i18n/xx.js").status_code, 404)


@unittest.skipUnless(HAVE_GETTEXT, "needs GNU gettext (apt install gettext)")
class RoundTrip(unittest.TestCase):
    """A language started and compiled with the tool, as a translator would."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="i18n-", dir=support.TMP)
        with mock.patch.object(tool, "HERE", cls.dir):
            problems = tool.extract()
            assert not problems, problems
            tool.init("de", "Deutsch")
            fill(tool.po_path("de", "messages"), {
                "Run test": "Test starten",
                "Network speed (iperf3)": "Netzwerkgeschwindigkeit (iperf3)",
                "enter the server's host name or address": "Namen oder Adresse des Servers eingeben",
                "%(n)s new": "%(n)s neu",
                ("%(num)d running", 0): "%(num)d läuft",
                ("%(num)d running", 1): "%(num)d laufen",
            })
            fill(tool.po_path("de", "js"), {
                "Recent tasks": "Letzte Aufgaben",
                "Delete the test to {server}?": "Den Test zu {server} löschen?",
                ("{n} task running", 0): "{n} Aufgabe läuft",
                ("{n} task running", 1): "{n} Aufgaben laufen",
            })
            tool.compile_all()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def setUp(self):
        p = mock.patch.object(i18n, "LOCALE_DIR", self.dir)
        p.start()
        self.addCleanup(p.stop)
        reset_caches()
        self.addCleanup(reset_caches)
        self.app = app_with_i18n()

    def test_listed_with_its_name(self):
        self.assertEqual(i18n.languages(), {"en": "English", "de": "Deutsch"})
        self.assertEqual(i18n.choices()[-1][0], i18n.PSEUDO)
        self.assertEqual(i18n.machine_translated(), frozenset())

    def test_machine_translation_header(self):
        """X-Machine-Translation: yes in messages.po marks the language."""
        d = tempfile.mkdtemp(prefix="i18n-mt-", dir=support.TMP)
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copytree(os.path.join(self.dir, "de"), os.path.join(d, "de"))
        po = os.path.join(d, "de", "LC_MESSAGES", "messages.po")
        with open(po) as f:
            text = f.read()
        with open(po, "w") as f:
            f.write(text.replace('"X-Language-Name:', '"X-Machine-Translation: yes\\n"\n"X-Language-Name:', 1))
        subprocess.run(["msgfmt", "-o", po[:-3] + ".mo", po], check=True)
        with mock.patch.object(i18n, "LOCALE_DIR", d):
            reset_caches()
            self.assertEqual(i18n.machine_translated(), frozenset({"de"}))
            self.assertEqual(i18n.languages(), {"en": "English", "de": "Deutsch"})
            with self.app.test_request_context("/", headers={"Accept-Language": "de"}):
                self.assertEqual(i18n.locale(), "en")

    def test_python_and_templates(self):
        with self.app.test_request_context("/", headers={"Accept-Language": "de"}):
            self.assertEqual(i18n.gettext("enter the server's host name or address"),
                             "Namen oder Adresse des Servers eingeben")
            self.assertEqual(i18n.ngettext("%(num)d running", "%(num)d running", 3), "3 laufen")
            self.assertEqual(i18n.gettext("not translated"), "not translated")
            render = self.app.jinja_env.from_string
            self.assertEqual(render('{{ _("Run test") }} {{ _("%(n)s new", n="<b>") }}').render(),
                             "Test starten &lt;b&gt; neu", "values are escaped, the text isn't")
            self.assertEqual(render('{{ ngettext("%(num)d running", "%(num)d running", 1) }}').render(), "1 läuft")

    def test_iperf3_errors(self):
        from modules import iperf3
        app = support.make_app((iperf3.iperf3_bp, "/iperf3"))
        support.installed(self)
        r = support.client(app).post("/iperf3/api/test", json={"server": "bad host!"}, headers={"Accept-Language": "de"})
        self.assertEqual(r.get_json(), {"error": "Namen oder Adresse des Servers eingeben"})

    def test_back_to_english(self):
        """The help panel sends the open tab's name, which the guide knows in English."""
        with self.app.test_request_context("/", headers={"Accept-Language": "de"}):
            self.assertEqual(i18n.english("Test starten"), "Run test")
            self.assertEqual(i18n.english("Letzte Aufgaben"), "Recent tasks")
            self.assertEqual(i18n.english("Browse"), "Browse")
        with self.app.test_request_context("/", headers={"Cookie": f"{i18n.COOKIE}={i18n.PSEUDO}"}):
            self.assertEqual(i18n.english(i18n.pseudo("Share links")), "Share links")
            self.assertEqual(i18n.english("Share links"), "Share links")

    def test_browser_catalog(self):
        c = self.app.test_client()
        with self.app.test_request_context("/", headers={"Accept-Language": "de"}):
            url = i18n.js_catalog_url()
        self.assertRegex(url, r"^/i18n/de\.js\?v=[0-9a-f]{10}$")
        js = c.get(url).get_data(as_text=True)
        self.assertIn('"Recent tasks": "Letzte Aufgaben"', js)
        self.assertIn('"{n} task running": ["{n} Aufgabe läuft", "{n} Aufgaben laufen"]', js)
        self.assertIn("TN_I18N.plural = function (n) { return +((n != 1)); };", js)
        self.assertNotIn("Run test", js, "the messages domain stays on the server")
        if shutil.which("node"):
            with open(os.path.join(support.REPO, "static", "js", "main.js")) as f:
                src = f.read()
            start, end = src.index("const I18N_KEEP"), src.index("// ---- Other systems ----")
            # Two scripts, as the page loads them: the catalog, then main.js
            page = ("const TN_I18N = window.TN_I18N || {};\n" + src[start:end] +
                    "console.log(_('Delete the test to {server}?', { server: 'nas2' }));"
                    "console.log(_n('{n} task running', '{n} tasks running', 1));"
                    "console.log(_n('{n} task running', '{n} tasks running', 4));"
                    "console.log(_('Not in the catalog'));")
            script = (f"const vm = require('vm'); globalThis.window = globalThis;"
                      f"vm.runInThisContext({json.dumps(js)}); vm.runInThisContext({json.dumps(page)});")
            out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout.split("\n")
            self.assertEqual(out[:4], ["Den Test zu nas2 löschen?", "1 Aufgabe läuft", "4 Aufgaben laufen",
                                       "Not in the catalog"])

    def test_plural_rule_is_only_an_expression(self):
        po = os.path.join(self.dir, "de", "LC_MESSAGES", "js.po")
        with open(po) as f:
            good = f.read()
        bad = good.replace("plural=(n != 1);", "plural=alert(1);")
        self.assertNotEqual(good, bad)
        d = tempfile.mkdtemp(dir=support.TMP)
        os.makedirs(os.path.join(d, "de", "LC_MESSAGES"))
        shutil.copy(os.path.join(self.dir, "de", "LC_MESSAGES", "messages.mo"), os.path.join(d, "de", "LC_MESSAGES"))
        with open(os.path.join(d, "bad.po"), "w") as f:
            f.write(bad)
        subprocess.run(["msgfmt", "-o", os.path.join(d, "de", "LC_MESSAGES", "js.mo"), os.path.join(d, "bad.po")],
                       check=True)
        with mock.patch.object(i18n, "LOCALE_DIR", d), self.assertLogs("i18n", "WARNING"):
            reset_caches()
            js = i18n._js_source("de")
        self.assertNotIn("alert", js)
        self.assertNotIn("TN_I18N.plural", js)
        self.assertNotIn("Letzte Aufgaben", js, "English, as gettext refuses the catalog")

    def test_check_catches_placeholders(self):
        with mock.patch.object(tool, "HERE", self.dir):
            self.assertEqual(tool.check(), [])
            po = tool.po_path("de", "js")
            with open(po) as f:
                good = f.read()
            try:
                with open(po, "w") as f:
                    f.write(good.replace("Den Test zu {server} löschen?", "Den Test zu {host} löschen?"))
                problems = tool.check()
            finally:
                with open(po, "w") as f:
                    f.write(good)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("{server}", problems[0].replace("['server']", "{server}"))

    def test_update_keeps_translations(self):
        with mock.patch.object(tool, "HERE", self.dir):
            tool.update()
            with open(tool.po_path("de", "messages")) as f:
                self.assertIn('msgstr "Test starten"', f.read())


def fill(po, translations):
    """Put translations into a .po file msginit made: {msgid: text} and
    {(msgid, form): text} for plurals."""
    with open(po) as f:
        lines = f.read().split("\n")
    out, msgid = [], None
    for line in lines:
        if line.startswith("msgid "):
            msgid = ast.literal_eval(line[6:])
        elif line.startswith('msgstr ""') and msgid in translations:
            line = "msgstr " + tool._po(translations[msgid])
        elif line.startswith("msgstr[") and (msgid, int(line[7])) in translations:
            line = f"msgstr[{line[7]}] " + tool._po(translations[(msgid, int(line[7]))])
        out.append(line)
    with open(po, "w") as f:
        f.write("\n".join(out))


@unittest.skipUnless(HAVE_GETTEXT, "needs GNU gettext (apt install gettext)")
class Extracting(unittest.TestCase):
    def test_finds_every_kind(self):
        d = tempfile.mkdtemp(dir=support.TMP)
        self.assertEqual(tool.extract(d), [])
        with open(os.path.join(d, "messages.pot")) as f:
            messages = f.read()
        with open(os.path.join(d, "js.pot")) as f:
            js = f.read()
        self.assertNotIn("POT-Creation-Date", js, "no dates: the file only changes with the text")
        for text, where in (("port and duration are numbers", messages),              # Python
                            ("Too many failed sign-ins.", messages),                  # N_()
                            ("Test to another server", messages),                     # template HTML
                            ("Signing in as <strong", messages),                      # {% trans %}
                            ('msgid_plural "%(num)d running"', messages),             # ngettext
                            ("Copied to clipboard", js),                              # static/js
                            ("Delete the test to {server}?", js),                     # a template's script
                            ('msgid_plural "{n} tasks running"', js)):                # _n()
            self.assertIn(text, where)
        self.assertIn("#: templates/iperf3/index.html:", js)
        self.assertNotIn(".html.js", js)
        self.assertIn('msgid "{percent}% free"', js)
        self.assertNotIn("javascript-format", js)

    def test_scripts_in_included_templates(self):
        """JavaScript is read from <script> blocks only: an included file needs its own tags."""
        for d, _dirs, files in os.walk(os.path.join(support.REPO, "templates")):
            for name in (f for f in files if f.startswith("_") and f.endswith(".html")):
                with open(os.path.join(d, name)) as f:
                    rest = re.sub(r"<script.*?</script>", "", f.read(), flags=re.S)
                self.assertNotRegex(rest, r"(?m)^(async )?function |^(let|const) ", name)

    def test_stray_percent_in_a_template(self):
        """Jinja %-formats every string, so a lone % would fail on the page."""
        d = tempfile.mkdtemp(dir=support.TMP)
        page = os.path.join(d, "page.html")
        with open(page, "w") as f:
            f.write('{{ _("Disk 90% full") }}\n{{ _("Disk 90%% full") }}\n')
        problems = []
        tool.extract_template(tool.Catalog(), page, problems)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("'Disk 90% full'", problems[0])

    def test_percent_in_a_trans_block(self):
        """{% trans %} doubles a % itself: the msgid extracted is the one the page looks up."""
        d = tempfile.mkdtemp(dir=support.TMP)
        page = os.path.join(d, "page.html")
        src = "{% trans %}Disk 90% full, it's nearly out{% endtrans %}"
        with open(page, "w") as f:
            f.write(src)
        problems, cat = [], tool.Catalog()
        tool.extract_template(cat, page, problems)
        self.assertEqual(problems, [])
        looked_up = []
        env = app_with_i18n().jinja_env.overlay()
        env.install_gettext_callables(lambda s: looked_up.append(s) or s, lambda a, b, n: a, newstyle=True)
        self.assertEqual(env.from_string(src).render(), "Disk 90% full, it's nearly out")
        self.assertEqual(looked_up, ["Disk 90%% full, it's nearly out"])
        self.assertEqual(list(cat.entries), [(looked_up[0], None)])


class NoShadowedUnderscore(unittest.TestCase):
    """A function that assigns _ (for _, x in ...) can't call _() for text:
    Python treats _ as its local, and the call fails."""

    def test_modules(self):
        bad = []
        for path in tool.python_files():
            with open(path) as f:
                tree = ast.parse(f.read(), path)
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    continue
                body = list(ast.walk(fn))
                assigns = any(isinstance(n, ast.Name) and n.id == "_" and isinstance(n.ctx, ast.Store) for n in body)
                calls = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "_"
                            for n in body)
                if assigns and calls:
                    bad.append(f"{os.path.relpath(path, support.REPO)}:{fn.lineno}")
        self.assertEqual(bad, [])


class _Text(html.parser.HTMLParser):
    """The text a person reads on a page, and the attributes they see, outside
    scripts and elements marked translate="no"."""
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
    SHOWN = ("title", "placeholder", "aria-label", "alt")

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.found = [], []

    def _skipped(self):
        return any(tag in ("script", "style", "title") or no for tag, no in self.stack)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        no = a.get("translate") == "no"
        if not (self._skipped() or no):
            self.found += [(f"{tag}[{k}]", a[k]) for k in self.SHOWN if a.get(k)]
        if tag not in self.VOID:
            self.stack.append((tag, no))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if not self._skipped():
            self.found.append((self.stack[-1][0] if self.stack else "", data))


def unmarked(page_html):
    """Text with letters outside ⟦...⟧. A translation can hold markup, so
    the brackets of page text carry on across elements."""
    p = _Text()
    p.feed(page_html)
    out, text_depth = [], 0
    for where, text in p.found:
        attribute = "[" in where
        rest, depth = [], 0 if attribute else text_depth
        for ch in text:
            depth += ch == "⟦"
            if not depth:
                rest.append(ch)
            depth -= ch == "⟧" and depth > 0
        if not attribute:
            text_depth = depth
        if any(c.isalpha() for c in "".join(rest)):
            out.append(f"{where}: {text.strip()!r}")
    return out


class Lenient(ChainableUndefined):
    """Helpers base.html takes from other blueprints and app.py, not about text."""
    def __call__(self, *a, **kw):
        return self


class ConvertedPages(unittest.TestCase):
    """The converted pages, rendered in the pseudo-language: what stays plain
    was missed. Names that are never translated (products, the host name)
    sit in translate="no", which also keeps browsers' translators off them."""

    def render(self, template, context):
        app = app_with_i18n()
        app.jinja_env.undefined = Lenient
        app.url_build_error_handlers.append(lambda error, endpoint, values: "/" + endpoint)
        app.jinja_env.filters["tab_title"] = lambda s: s
        base = {"is_admin": True, "hostname": "nas", "sidebar_hidden": [], "sidebar_shown": [], "sidebar_order": {},
                "restart_needed": {"needed": True, "packages": ["linux-image-amd64"]}, "kernel_available": True,
                "managed_via": None, "login_look": lambda: {"title": "both"}, "nav_feature": lambda *a: "",
                "terminal_panel": lambda: {"running": 2}, "appearance": []}
        with app.test_request_context("/", headers={"Cookie": f"{i18n.COOKIE}={i18n.PSEUDO}"}):
            session["username"] = "admin"
            return render_template(template, **{**base, **context})

    def test_every_word_marked(self):
        for template, context in CONVERTED:
            with self.subTest(template=template, context=context):
                page = self.render(template, context)
                self.assertIn('lang="en-XA"', page)
                self.assertIn("⟦", page)
                self.assertEqual(unmarked(page), [])

    def test_catches_a_missed_word(self):
        page = '<p>⟦Ŝàṽéđ⟧ <b translate="no">ZFS</b> 3 GB<span title="Help">⟦x⟧</span> 42</p>'
        self.assertEqual(unmarked(page), ["p: '3 GB'", "span[title]: 'Help'"])


if __name__ == "__main__":
    unittest.main()
