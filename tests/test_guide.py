#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the user guide in the web UI (modules/guide.py): every
sidebar page has a help section that exists, the guide's own links and
pictures lead somewhere, and the pages, help panel and search work. Runs
without root:

    python3 tests/test_guide.py
"""

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

from flask import Blueprint, Flask  # noqa: E402
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader  # noqa: E402

import i18n  # noqa: E402
from modules import guide  # noqa: E402


# base.html needs the whole app; the guide's pages only fill its blocks
BASE = ("{% block topbar_actions %}{% endblock %}{% block content %}{% endblock %}"
        "{% block scripts %}{% endblock %}")


def make_app():
    app = Flask(__name__)
    app.secret_key = "test"
    app.jinja_loader = ChoiceLoader([DictLoader({"base.html": BASE}),
                                     FileSystemLoader(os.path.join(REPO, "templates"))])
    i18n.init_app(app)  # the page is marked for translation
    app.register_blueprint(guide.guide_bp, url_prefix="/guide")
    auth = Blueprint("auth", __name__)
    auth.add_url_rule("/login", "login_page", lambda: "log in")
    app.register_blueprint(auth)
    return app


def sidebar_pages():
    """The blueprints the sidebar links to."""
    with open(os.path.join(REPO, "templates", "base.html")) as f:
        return set(re.findall(r"request\.blueprint == '([a-z_0-9]+)'", f.read())) - {"guide"}


class Content(unittest.TestCase):
    def test_every_sidebar_page_has_help(self):
        missing = sidebar_pages() - set(guide.HELP)
        self.assertFalse(missing, f"pages with no guide section in guide.HELP: {sorted(missing)}")

    def test_help_targets_exist(self):
        for page, target in guide.HELP.items():
            name, _, anchor = target.partition("#")
            self.assertIsNotNone(guide._path(name), f"{page}: no chapter {name}")
            self.assertIsNotNone(guide.section(name, anchor), f"{page}: {name} has no #{anchor}")

    def test_links_and_pictures(self):
        names = ["README"] + [c["id"] for c in guide.chapters()]
        anchors = {n: {h["id"] for h in guide.parse(n)[1]} for n in names}
        bad = []
        for n in names:
            lines, _ = guide.parse(n)
            text = "\n".join(lines)
            for target in re.findall(r"(?<!!)\[[^\]]+\]\(([^)\s]+)\)", text):
                if re.match(r"[a-z]+:", target):
                    continue
                file, _, frag = target.partition("#")
                other = os.path.splitext(os.path.basename(file))[0] if file else n
                if other not in anchors or (frag and frag not in anchors[other]):
                    bad.append(f"{n}: {target}")
            for pic in re.findall(r"!\[[^\]]*\]\(images/([^)\s]+)\)", text):
                if not os.path.isfile(os.path.join(guide.GUIDE_DIR, "images", pic)):
                    bad.append(f"{n}: images/{pic}")
        self.assertFalse(bad, "broken links or pictures:\n" + "\n".join(bad))

    def test_code_is_not_a_heading(self):
        # 06-automation has a shell comment starting with # in a code block
        for c in guide.chapters():
            lines, heads = guide.parse(c["id"])
            self.assertEqual(sum(1 for h in heads if h["level"] == 1), 1, c["id"])


class Routes(unittest.TestCase):
    def setUp(self):
        self.client = make_app().test_client()
        with self.client.session_transaction() as s:
            s["username"] = "alice"

    def test_login_needed(self):
        anon = make_app().test_client()
        self.assertEqual(anon.get("/guide/api/search?q=disk").status_code, 302)

    def test_help_panel(self):
        r = self.client.get("/guide/api/help?page=btrfs").get_json()
        self.assertEqual(r["title"], "Btrfs")
        self.assertTrue(r["url"].endswith("/guide/02-storage#btrfs"))
        self.assertNotIn("<h2 id=\"zfs\"", r["html"])      # stops at the next section

    def test_help_narrows_to_tab(self):
        r = self.client.get("/guide/api/help?page=zfs&tab=Datasets").get_json()
        self.assertEqual(r["title"], "Datasets")
        r = self.client.get("/guide/api/help?page=zfs&tab=No such tab").get_json()
        self.assertEqual(r["title"], "ZFS")

    def test_help_for_unknown_page_is_the_introduction(self):
        r = self.client.get("/guide/api/help?page=nothing").get_json()
        self.assertTrue(r["url"].endswith("/guide/"))

    def test_pages(self):
        self.assertEqual(self.client.get("/guide/").status_code, 200)
        for c in guide.chapters():
            r = self.client.get(f"/guide/{c['id']}")
            self.assertEqual(r.status_code, 200, c["id"])
            # links to other chapters are rewritten, pictures come from the guide
            self.assertNotIn('.md"', r.get_data(as_text=True))
            self.assertNotIn('src="images/', r.get_data(as_text=True))
        self.assertEqual(self.client.get("/guide/99-nope").status_code, 404)

    def test_code_blocks(self):
        # every ``` block becomes one, also inside a numbered step
        for c in guide.chapters():
            lines, _ = guide.parse(c["id"])
            fences = sum(1 for x in lines if x.lstrip().startswith("```"))
            page = self.client.get(f"/guide/{c['id']}").get_data(as_text=True)
            self.assertEqual(page.count("<pre><code"), fences // 2, c["id"])
        page = self.client.get("/guide/01-getting-started").get_data(as_text=True)
        self.assertIn("<pre><code>curl -fsSL https://thothnas.org/install.sh | sudo bash\n</code></pre>", page)

    def test_unknown_pages(self):
        self.assertEqual(self.client.get("/guide/99-nope").status_code, 404)
        self.assertEqual(self.client.get("/guide/..%2fapp").status_code, 404)

    def test_images(self):
        pics = sorted(os.listdir(os.path.join(guide.GUIDE_DIR, "images")))
        r = self.client.get(f"/guide/images/{pics[0]}")
        self.assertEqual(r.status_code, 200)
        r.close()
        self.assertEqual(self.client.get("/guide/images/..%2f01-getting-started.md").status_code, 404)

    def test_search(self):
        hits = self.client.get("/guide/api/search?q=samba password").get_json()
        self.assertTrue(hits)
        self.assertIn("samba", (hits[0]["heading"] + hits[0]["snippet"]).lower())
        self.assertEqual(self.client.get("/guide/api/search?q=").get_json(), [])


if __name__ == "__main__":
    unittest.main()
