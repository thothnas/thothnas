#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for dialogs (static/js/main.js): which changes in a form count
as unsaved, so closing it by accident asks first, and that every question
asked with confirmDialog is waited for. Runs without root (needs node):

    python3 tests/test_dialogs.py
"""

import json
import os
import re
import shutil
import subprocess
import unittest

import support


def read(path):
    with open(os.path.join(support.REPO, path)) as f:
        return f.read()


@unittest.skipUnless(shutil.which("node"), "needs node")
class ErrorsInPlace(unittest.TestCase):
    def run_js(self, script):
        """Where main.js shows an error, with a dialog and a page's Save button."""
        src = read("static/js/main.js")
        part = src[src.index("let errorPlace = null;"):src.index("// ---- Search box clear button ----")]
        fakes = """
        const on = {}; let open = null, shown = [];
        const topModal = () => open, guardBox = () => page, _ = s => s, esc = s => s, copyText = async () => {}, showToast = () => {};
        const place = name => ({ name, before(b) { shown.push([name, b]); }, after(b) { shown.push([name, b]); },
          querySelectorAll: () => shown.map(s => ({ remove() { shown = shown.filter(x => x !== s); } })) });
        const foot = place('footer'), page = place('page');
        const modal = { ...place('dialog'), querySelector: () => foot };
        const button = (inModal, save) => ({ ...place('save'), isConnected: true, offsetParent: {}, matches: () => save,
          closest(sel) { return sel === 'button' ? this : sel.startsWith('.modal-backdrop') && inModal ? modal : null; } });
        globalThis.document = { addEventListener(t, f) { on[t] = f; },
          createElement: () => { const q = {}; return { setAttribute() {}, scrollIntoView() {}, querySelector: s => q[s] ??= {} }; } };
        const click = b => on.click({ target: b });
        const where = () => shown.map(([n, b]) => [n, b.querySelector('span').textContent]);
        const out = [];
        """
        out = subprocess.run(["node", "-e", fakes + part + script + "\nconsole.log(JSON.stringify(out));"],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_in_the_dialog_until_changed(self):
        self.assertEqual(self.run_js("""
            open = modal; click(button(true, false));
            out.push(showErrorInPlace('<b>bad'), where());
            on.input({ target: button(true, false), isTrusted: true }); out.push(where());"""),
            [True, [["footer", "<b>bad"]], []])

    def test_beside_save(self):
        self.assertEqual(self.run_js("click(button(false, true)); out.push(showErrorInPlace('no'), where());"),
                         [True, [["save", "no"]]])

    def test_otherwise_a_toast(self):
        """Nothing clicked, another button, or the dialog has closed since."""
        self.assertEqual(self.run_js("""
            out.push(showErrorInPlace('a'));
            click(button(false, false)); out.push(showErrorInPlace('b'));
            open = modal; click(button(true, false)); open = null; out.push(showErrorInPlace('c'), where());"""),
            [False, False, False, []])


@unittest.skipUnless(shutil.which("node"), "needs node")
class Unsaved(unittest.TestCase):
    def run_js(self, script):
        """The unsaved-changes part of main.js, with just enough of a page."""
        src = read("static/js/main.js")
        part = src[src.index("const fieldStart = new Map()"):src.index("// The open dialog that is drawn on top")]
        fakes = """
        const on = {};
        const save = { nextElementSibling: null, after(n) { this.nextElementSibling = n; }, closest: s => s === '[data-guard]' ? page : null };
        globalThis.window = { addEventListener() {} };
        globalThis._ = s => s;
        globalThis.document = { activeElement: null, addEventListener(t, f) { on[t] = f; },
          querySelectorAll: () => [save],
          createElement: () => ({ classList: { contains: () => true }, setAttribute() {}, textContent: '' }) };
        const box = o => ({ fields: [], contains(f) { return this.fields.includes(f); }, ...o });
        const modal = box({ querySelector: () => null }), page = box({ querySelector: () => save });
        const note = () => save.nextElementSibling?.textContent || '';
        function field(o = {}) {
          const f = { type: 'text', value: '', isConnected: true, guard: true, ...o,
            matches: () => true,
            closest(sel) {
              if (sel === '[data-no-guard]') return this.guard ? null : this;
              return sel.startsWith('.modal-backdrop') ? (this.page ? null : modal) : sel === '[data-guard]' && this.page ? page : null;
            } };
          (o.page ? page : modal).fields.push(f);
          return f;
        }
        const focus = f => { document.activeElement = f; on.focusin({ target: f }); };
        const type = (f, v, isTrusted = true) => { f.value = v; on.input({ target: f, isTrusted }); };
        """
        out = subprocess.run(["node", "-e", fakes + part + "\nconst out = [];\n" + script
                              + "\nconsole.log(JSON.stringify(out));"], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_only_real_changes(self):
        self.assertEqual(self.run_js("""
            const f = field({ value: 'old' });
            focus(f); out.push(hasUnsaved(modal));
            type(f, 'new'); out.push(hasUnsaved(modal));
            type(f, 'old'); out.push(hasUnsaved(modal));"""), [False, True, False])

    def test_what_does_not_count(self):
        self.assertEqual(self.run_js("""
            const search = field({ type: 'search' }), live = field({ guard: false }), code = field();
            [search, live].forEach(f => { focus(f); type(f, 'x'); });
            focus(code); type(code, 'filled in by the page', false);
            out.push(hasUnsaved(modal));"""), [False])

    def test_chosen_with_a_button(self):
        """The choosers and the password maker set fields never focused."""
        self.assertEqual(self.run_js("""
            const f = field(); f.value = '/srv/data'; noteEdited(f); out.push(hasUnsaved(modal));"""), [True])

    def test_saved_and_reopened(self):
        self.assertEqual(self.run_js("""
            const f = field(); focus(f); type(f, 'a');
            fieldsSaved(modal); out.push(hasUnsaved(modal));
            type(f, 'ab'); out.push(hasUnsaved(modal));
            type(f, 'a'); out.push(hasUnsaved(modal));"""), [False, True, False])

    def test_settings_on_a_page(self):
        """It says so while they differ, until a request sent by Save worked."""
        self.assertEqual(self.run_js("""
            const f = field({ page: true, value: 'a' });
            focus(f); type(f, 'b'); out.push(note(), unsavedBoxes().length);
            type(f, 'a'); out.push(note());
            type(f, 'b'); savingBox = page;
            savingStarted()(false); out.push(note());
            savingStarted()(true); out.push(note(), unsavedBoxes().length);
            type(f, 'c'); const done = savingStarted(); type(f, 'd'); done(true); out.push(note());
            savingBox = null; out.push(savingStarted());"""),
            ["Unsaved changes", 1, "", "Unsaved changes", "", 0, "Unsaved changes", None])

    def test_page_field_without_save(self):
        self.assertEqual(self.run_js("""
            const f = field({ page: true, guard: false }); focus(f); type(f, 'x'); out.push(unsavedBoxes().length);"""), [0])

    def test_redrawn_field_is_forgotten(self):
        self.assertEqual(self.run_js("""
            const f = field(); focus(f); type(f, 'a'); f.isConnected = false; modal.fields = [];
            fieldsSaved(null); out.push(hasUnsaved(modal), fieldEdited.size, fieldStart.size);"""), [False, 0, 0])


@unittest.skipUnless(shutil.which("node"), "needs node")
class FollowingTasks(unittest.TestCase):
    """followTask, with the server's answers given in order."""

    def follow(self, answers):
        src = read("static/js/main.js")
        part = src[src.index("const TASK_LOST_MS"):src.index("// POSTs to an endpoint that answers {task: id}")]
        fakes = """
        const box = { textContent: '' }, status = [];
        let now = 0, outputTaskId, outputFollow = 0, done = 0;
        Date.now = () => now;
        globalThis.setTimeout = (f, ms) => { now += ms; queueMicrotask(f); };
        globalThis.document = { getElementById: id => id === 'output-box' ? box : null };
        const ensureOutputModal = () => {}, renderTaskProgress = ensureOutputModal, openModal = ensureOutputModal,
          refreshTasks = ensureOutputModal, showToast = ensureOutputModal, trimTaskOutput = (_b, n) => n;
        const toastedTasks = new Set(), _ = s => s;
        const appendTaskOutput = (b, t) => { b.textContent += t; }, setOutputStatus = s => status.push(s);
        const get = async () => { const a = answers.length > 1 ? answers.shift() : answers[0];
          if (a.error !== undefined) throw Object.assign(new Error('gone'), { status: a.error || undefined }); return a; };
        """
        out = subprocess.run(["node", "-e", f"let answers = {json.dumps(answers)};" + fakes + part + """
            followTask('t', 'Copy', () => { done++; }).then(ok => console.log(JSON.stringify([ok, status, done, now])));"""],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    GOING = {"output": "a", "offset": 1, "done": False}
    DONE = {"output": "b", "offset": 2, "done": True, "rc": 0}

    def test_connection_lost_for_a_moment(self):
        for lost in (0, 502):      # no answer at all, and a proxy's
            self.assertEqual(self.follow([self.GOING, {"error": lost}, {"error": lost}, self.DONE])[:3],
                             [True, ["running", "ok"], 1])

    def test_lost_for_good(self):
        ok, status, done, waited = self.follow([self.GOING, {"error": 0}])
        self.assertEqual([ok, status, done], [False, ["running", "error"], 0])
        self.assertGreater(waited, 50000)

    def test_unknown_task(self):
        """The server answered: there's nothing to wait for."""
        self.assertEqual(self.follow([{"error": 404}]), [False, ["running", "error"], 0, 0])


@unittest.skipUnless(shutil.which("node"), "needs node")
class UncaughtErrors(unittest.TestCase):
    def test_shown_when_the_user_asked(self):
        """A refused change, or what a click asked for; never a page's polling."""
        src = read("static/js/main.js")
        part = src[src.index("let lastClick = 0;"):src.index("const get  = url")]
        out = subprocess.run(["node", "-e", """
        const on = {}, toasts = [], tnLeaving = false; let now = 1e6; Date.now = () => now;
        globalThis.document = { addEventListener(t, f) { on[t] = f; }, getElementById: () => null };
        globalThis.window = { addEventListener(t, f) { on[t] = f; } };
        const showToast = m => toasts.push(m), setOutputStatus = () => {};
        globalThis.fetch = async (url) => { if (url === '/off') throw new TypeError('offline');
          return { ok: false, status: 403, json: async () => ({ error: url }) }; };
        """ + part + """
        const go = (m, u) => api(m, u).catch(e => on.unhandledrejection({ reason: e }));
        (async () => {
          await go('GET', 'poll'); await go('DELETE', 'refused'); await go('POST', '/off');
          on.click(); await go('GET', 'clicked'); now += 5000; await go('GET', 'later');
          on.unhandledrejection({ reason: new Error('a bug') }); on.unhandledrejection({});
          console.log(JSON.stringify(toasts));
        })();"""], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout), ["refused", "offline", "clicked"])


@unittest.skipUnless(shutil.which("node"), "needs node")
class Names(unittest.TestCase):
    def test_labels_tied_to_fields(self):
        src = read("static/js/main.js")
        fn = re.search(r"^function nameFields\(.*?^}", src, re.S | re.M).group(0)
        out = subprocess.run(["node", "-e", """
        let fieldCount = 0; const _ = s => s;
        const field = (id, o = {}) => ({ id, labels: [], attrs: {}, matches: s => s.startsWith('input'), closest: () => null,
          querySelector: () => null, hasAttribute(k) { return k in this.attrs; }, setAttribute(k, v) { this.attrs[k] = v; }, ...o });
        const chain = els => els.forEach((e, i) => { e.nextElementSibling = els[i + 1] || null; });
        const label = t => ({ tagName: 'LABEL', textContent: t, control: null, matches: s => s === '.form-label' });
        const a = label('Port'), b = label('Days'), c = label('Size');
        const port = field('port'), day = field('mon', { labels: [{}] }), size = field(''), unit = field('unit');
        chain([a, port]); chain([b, day]); chain([c, size, unit]);
        const close = field('x');
        const cell = { contains: () => false, innerText: 'Backups\\nJob results' };
        const inRow = field('ev', { closest: x => x === 'tr' ? { cells: [cell] } : null });
        globalThis.document = { querySelectorAll: s => s.startsWith('.form-label') ? [a, b, c] : s.startsWith('main') ? [inRow] : [close] };
        """ + fn + """
        nameFields();
        console.log(JSON.stringify([a.htmlFor, b.htmlFor ?? null, c.htmlFor, size.id, unit.attrs, close.attrs, inRow.attrs]));"""],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout), ["port", None, "field-1", "field-1", {"aria-label": "Size"},
                                                  {"aria-label": "Close"}, {"aria-label": "Backups"}],
                         "a checkbox's own label isn't replaced")

    def test_closed_dialogs_are_hidden(self):
        """Transparent alone, Tab goes through their fields."""
        css = read("static/css/main.css")
        self.assertRegex(css, r"\.modal-backdrop \{[^}]*visibility: hidden")
        self.assertRegex(css, r"\.modal-backdrop\.open \{[^}]*visibility: visible")

    def test_opened_and_closed_in_one_place(self):
        """showModal and hideModal move the focus; a dialog opened by its class alone doesn't."""
        src = read("static/js/main.js")
        self.assertEqual(len(re.findall(r"\bel\.classList\.add\('open'\)", src)), 1)
        self.assertEqual(len(re.findall(r"\bel\.classList\.remove\('open'\)", src)), 1)


class TitleBar(unittest.TestCase):
    def test_no_page_buttons(self):
        """They don't fit there on a phone, and belong beside what they act on."""
        for d, _, files in os.walk(os.path.join(support.REPO, "templates")):
            for f in files:
                with self.subTest(f), open(os.path.join(d, f)) as fh:
                    self.assertNotIn("topbar_actions", fh.read())


class Questions(unittest.TestCase):
    def pages(self):
        for folder in ("templates", "static/js"):
            for d, _, files in os.walk(os.path.join(support.REPO, folder)):
                for f in files:
                    if f.endswith((".html", ".js")):
                        path = os.path.relpath(os.path.join(d, f), support.REPO)
                        yield path, read(path)

    def test_waited_for(self):
        """confirmDialog gives a promise, which counts as yes when not waited for."""
        for path, src in self.pages():
            for m in re.finditer(r"^.*\b(confirmDialog|promptDialog|confirmDiscard)\(.*$", src, re.M):
                line = m.group(0)
                if line.lstrip().startswith("//") or f"function {m.group(1)}(" in line:
                    continue
                with self.subTest(path=path, line=line.strip()[:80]):
                    self.assertRegex(line, rf"(await|return) {m.group(1)}\(")

    def test_buttons_have_names(self):
        """A button with only an icon needs a title or an aria-label."""
        for path, src in self.pages():
            for attrs, inner in re.findall(r'<button\b((?:[^>"]|"[^"]*")*)>(.*?)</button>', src, re.S):
                if "<i " in inner and not re.sub(r"<[^>]*>", "", inner).strip():
                    with self.subTest(path=path, button=" ".join(attrs.split())[:80]):
                        self.assertRegex(attrs, r"\b(title|aria-label)=")

    def test_rows_use_words(self):
        """Actions that change something are never an icon alone, but in the
        "⋯" menu, which lists them by name."""
        icon = re.compile(r'<button\b(?:[^>"]|"[^"]*")*>\s*<i class="fa fa-(?:trash|pencil|pen|play|stop|bolt|eject|minus)"></i>\s*</button>')
        for path, src in self.pages():
            hidden = re.sub(r"<span hidden>.*?</span>", "", src, flags=re.S)
            for m in icon.finditer(hidden):
                before = hidden[:m.start()]
                # inside rowMore(`...`): its last start is later than its last end
                if before.rfind("rowMore(`") > max(before.rfind("`)}"), before.rfind("</td>")):
                    continue
                with self.subTest(path=path, line=before.count("\n") + 1):
                    self.fail(" ".join(m.group(0).split())[:140])

    def test_no_browser_questions(self):
        """Their OK and Cancel don't say what they do. (The SPICE console is a
        page of its own, without main.js.)"""
        for path, src in self.pages():
            if path != "templates/kvm/spice.html":
                with self.subTest(path=path):
                    self.assertIsNone(re.search(r"(?<![\w.$])(confirm|confirmAction|prompt)\((?!\))", src))


@unittest.skipUnless(shutil.which("node"), "needs node")
class Splitting(unittest.TestCase):
    """One text as a title and a message, in any language."""

    def split(self, text, lang="en"):
        src = read("static/js/main.js")
        fn = re.search(r"^function splitQuestion\(.*?^}", src, re.S | re.M).group(0)
        out = subprocess.run(["node", "-e", "const document = { documentElement: { lang: %s } };\n%s\n"
                              "console.log(JSON.stringify(splitQuestion(%s, 'Go')));"
                              % (json.dumps(lang), fn, json.dumps(text))], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_split(self):
        for lang, text, want in (
                ("en", "Delete x? Its files stay.", ["Delete x?", "Its files stay."]),
                ("en", "Delete file: a.txt?", ["Delete file: a.txt?", ""]),
                ("en", "Delete x?\n\nraw line", ["Delete x?", "raw line"]),
                ("en", "New name for x:", ["New name for x", ""]),
                ("en", "It is in use. Go on?", ["Go", "It is in use. Go on?"]),
                ("el", "Διαγραφή x; Τα αρχεία μένουν.", ["Διαγραφή x;", "Τα αρχεία μένουν."]),
                ("en", "Delete a; b? Gone.", ["Delete a; b?", "Gone."]),
                ("ja", "x を削除しますか？ファイルは残ります。", ["x を削除しますか？", "ファイルは残ります。"]),
                ("ar", "حذف x؟ تبقى الملفات.", ["حذف x؟", "تبقى الملفات."])):
            with self.subTest(text=text):
                self.assertEqual(self.split(text, lang), want)


if __name__ == "__main__":
    unittest.main()
