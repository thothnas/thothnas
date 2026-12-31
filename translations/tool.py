#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Translation catalogs for i18n.py, with GNU gettext's tools (apt install gettext).

  tool.py extract [DIR]        messages.pot and js.pot into DIR (translations/)
  tool.py init LANG NAME       start a language: tool.py init de Deutsch
  tool.py update               extract, then merge new text into every language
  tool.py compile [DIR]        .po to .mo under DIR (translations/), as build-deb.sh does
  tool.py check                compile with checks, and placeholders that match

Two domains (see i18n.py): messages, from Python and the templates' HTML;
js, from static/js and the templates' <script> blocks. Templates are read
with Jinja's own extractor, Python with ast, JavaScript with xgettext.
The .pot files are made again whenever needed, so they aren't kept in git.
"""

import ast
import glob
import io
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DOMAINS = ("messages", "js")
LANG_RE = re.compile(r"^[a-z]{2,3}(?:_[A-Z]{2}|_[A-Z][a-z]{3})?$")

# name -> argument positions of the text (ngettext: singular, plural)
PY_KEYWORDS = {"_": (0,), "gettext": (0,), "N_": (0,), "ngettext": (0, 1)}
JINJA_KEYWORDS = {"_": None, "gettext": None, "ngettext": (1, 2)}
JS_KEYWORDS = ["-k", "-k_", "-k_n:1,2"]
# The browser substitutes named fields, so xgettext's printf flags for text
# such as "{percent}% free" would reject otherwise valid translations.
JS_FORMAT_FLAGS = ["--flag=_:1:no-javascript-format",
                   "--flag=_n:1:no-javascript-format", "--flag=_n:2:no-javascript-format"]

HEADER = ('msgid ""\nmsgstr ""\n"Project-Id-Version: ThothNAS\\n"\n"MIME-Version: 1.0\\n"\n'
          '"Content-Type: text/plain; charset=UTF-8\\n"\n"Content-Transfer-Encoding: 8bit\\n"\n')

# Placeholders: %(name)s in Python and templates, {name} in JavaScript
PY_FIELD_RE = re.compile(r"%\((\w+)\)")
JS_FIELD_RE = re.compile(r"\{(\w+)\}")


def _rel(path):
    return os.path.relpath(path, REPO)


# --- Extracting ---

class Catalog:
    """Messages in order of first use, each with where it's used."""

    def __init__(self):
        self.entries = {}   # (msgid, plural) -> {"refs": [], "comments": [], "jinja": bool}

    def add(self, msgid, plural, ref, comments=(), jinja=False):
        if not msgid:
            return
        e = self.entries.setdefault((msgid, plural), {"refs": [], "comments": [], "jinja": False})
        e["refs"].append(ref)
        e["comments"].extend(c for c in comments if c not in e["comments"])
        e["jinja"] |= jinja

    def write(self, path):
        out = [HEADER]
        for (msgid, plural), e in self.entries.items():
            out.append("")
            out.extend(f"#. {c}" for c in e["comments"])
            out.append("#: " + " ".join(e["refs"]))
            # Jinja %-formats every string; Python only those given values
            if PY_FIELD_RE.search(msgid) or (e["jinja"] and "%" in msgid):
                out.append("#, python-format")
            out.append("msgid " + _po(msgid))
            if plural is None:
                out.append('msgstr ""')
            else:
                out += ["msgid_plural " + _po(plural), 'msgstr[0] ""', 'msgstr[1] ""']
        with open(path, "w") as f:
            f.write("\n".join(out) + "\n")


def _po(s):
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t").replace("\r", "\\r")
    if "\n" not in s:
        return f'"{s}"'
    lines = s.split("\n")
    parts = [line + "\\n" for line in lines[:-1]] + ([lines[-1]] if lines[-1] else [])
    return '""\n' + "\n".join(f'"{p}"' for p in parts)


def python_files():
    files = glob.glob(os.path.join(REPO, "*.py")) + glob.glob(os.path.join(REPO, "modules", "*.py"))
    return sorted(files)


def template_files():
    return sorted(glob.glob(os.path.join(REPO, "templates", "**", "*.html"), recursive=True))


def extract_python(cat, path):
    with open(path) as f:
        tree = ast.parse(f.read(), path)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    for node in sorted(calls, key=lambda n: (n.lineno, n.col_offset)):
        fn = node.func
        name = fn.id if isinstance(fn, ast.Name) else fn.attr if (
            isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "i18n") else None
        positions = PY_KEYWORDS.get(name)
        if not positions or len(node.args) < len(positions):
            continue
        texts = [node.args[i] for i in positions]
        if not all(isinstance(t, ast.Constant) and isinstance(t.value, str) for t in texts):
            continue
        cat.add(texts[0].value, texts[1].value if len(texts) > 1 else None, f"{_rel(path)}:{node.lineno}")


def extract_template(cat, path, problems):
    from jinja2.ext import babel_extract
    with open(path, "rb") as f:
        data = f.read()
    # newstyle as in i18n.install(): it changes the msgid of a {% trans %} block with a %
    for lineno, func, message, comments in babel_extract(io.BytesIO(data), JINJA_KEYWORDS,
                                                         ["TRANSLATORS:"], {"newstyle_gettext": "true"}):
        if isinstance(message, tuple):
            msgid, plural = message[0], message[1] if len(message) > 1 else None
        else:
            msgid, plural = message, None
        if not isinstance(msgid, str):
            continue
        ref = f"{_rel(path)}:{lineno}"
        for text in filter(None, (msgid, plural)):
            # What Jinja's newstyle gettext would do with it, so a stray % fails here
            try:
                text % _AnyValue()
            except (ValueError, TypeError, KeyError) as e:
                problems.append(f"{ref}: {text!r} isn't a valid %-format ({e}); write a lone % as %%")
        cat.add(msgid, plural, ref, comments, jinja=True)


class _AnyValue(dict):
    def __missing__(self, key):
        return 0


_JINJA_TAG_RE = re.compile(r"\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}", re.S)
_SCRIPT_RE = re.compile(r"(<script\b[^>]*>)(.*?)</script>", re.S | re.I)


def template_scripts(path):
    """A template's <script> blocks as JavaScript, on their own lines, with the
    Jinja tags in them replaced by 0 (keeping their newlines)."""
    with open(path) as f:
        src = f.read()
    out, last = [], 0
    for m in _SCRIPT_RE.finditer(src):
        if "src=" in m.group(1):
            continue
        start = m.start(2)
        out.append("\n" * src.count("\n", last, start))
        out.append(_JINJA_TAG_RE.sub(lambda t: "0" + "\n" * t.group().count("\n"), m.group(2)))
        last = m.end(2)
    return "".join(out) if out else None


def extract_js(pot):
    """js.pot with xgettext, from static/js and the templates' scripts."""
    with tempfile.TemporaryDirectory() as tmp:
        files = []
        for path in sorted(glob.glob(os.path.join(REPO, "static", "js", "*.js"))):
            files.append(_rel(path))
        for path in template_files():
            js = template_scripts(path)
            if js and ("_(" in js):
                dest = os.path.join(tmp, _rel(path) + ".js")
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "w") as f:
                    f.write(js)
                files.append(dest)
        raw = os.path.join(tmp, "js.pot")
        subprocess.run(["xgettext", "--language=JavaScript", "--from-code=UTF-8", *JS_KEYWORDS, *JS_FORMAT_FLAGS,
                        "--add-comments=TRANSLATORS:", "--no-wrap", "--force-po", "-o", raw, *files],
                       cwd=REPO, check=True)
        with open(raw) as f:
            text = f.read()
        text = text.replace(tmp + os.sep, "").replace(".html.js:", ".html:")
        text = text.replace("\n#, no-javascript-format\n", "\n")
    # Our header in place of xgettext's (no dates, so the file only changes with the text)
    body = text.split("\n\n", 1)[1] if "\n\n" in text else ""
    with open(pot, "w") as f:
        f.write(HEADER + ("\n" + body if body else ""))


def extract(dest=None):
    """messages.pot and js.pot into dest (HERE); returns the problems found."""
    dest = dest or HERE
    problems = []
    cat = Catalog()
    for path in python_files():
        extract_python(cat, path)
    for path in template_files():
        extract_template(cat, path, problems)
    cat.write(os.path.join(dest, "messages.pot"))
    extract_js(os.path.join(dest, "js.pot"))
    return problems


# --- Languages ---

def languages():
    return sorted(d for d in os.listdir(HERE) if LANG_RE.match(d) and os.path.isdir(os.path.join(HERE, d)))


def po_path(lang, domain):
    return os.path.join(HERE, lang, "LC_MESSAGES", f"{domain}.po")


def init(lang, name):
    lang = lang.replace("-", "_")
    if not LANG_RE.match(lang):
        sys.exit(f"{lang}: a language is a code like de, pt_BR or zh_Hant")
    problems = extract()
    if problems:
        sys.exit("\n".join(problems))
    for domain in DOMAINS:
        po = po_path(lang, domain)
        if os.path.exists(po):
            sys.exit(f"{_rel(po)} is there already; use update")
        os.makedirs(os.path.dirname(po), exist_ok=True)
        subprocess.run(["msginit", "--no-translator", "--no-wrap", f"--locale={lang}.UTF-8",
                        "-i", os.path.join(HERE, f"{domain}.pot"), "-o", po], check=True)
        with open(po) as f:
            text = f.read()
        # The name the Settings menu shows, in the language itself
        text = text.replace('"Content-Type:', f'"X-Language-Name: {name}\\n"\n"Content-Type:', 1)
        # msginit --no-translator leaves this out, and msgfmt --check warns about it
        if "PO-Revision-Date:" not in text:
            stamp = time.strftime("%Y-%m-%d %H:%M%z")
            text = text.replace('"MIME-Version:', f'"PO-Revision-Date: {stamp}\\n"\n"MIME-Version:', 1)
        with open(po, "w") as f:
            f.write(text)
        print(f"wrote {_rel(po)}")


def update():
    problems = extract()
    for lang in languages():
        for domain in DOMAINS:
            po = po_path(lang, domain)
            if os.path.exists(po):
                subprocess.run(["msgmerge", "--quiet", "--update", "--backup=none", "--previous", "--no-wrap",
                                po, os.path.join(HERE, f"{domain}.pot")], check=True)
                print(f"updated {_rel(po)}")
    return problems


def compile_all(dest=None, statistics=False):
    """Every .po to a .mo under dest (HERE); msgfmt's --check stops at a bad one."""
    dest = dest or HERE
    for lang in languages():
        for domain in DOMAINS:
            po = po_path(lang, domain)
            if not os.path.exists(po):
                continue
            mo = os.path.join(dest, lang, "LC_MESSAGES", f"{domain}.mo")
            os.makedirs(os.path.dirname(mo), exist_ok=True)
            cmd = ["msgfmt", "--check", "-o", mo, po]
            if statistics:
                cmd.insert(1, "--statistics")
                print(f"{lang} {domain}: ", end="", flush=True)
            subprocess.run(cmd, check=True)


def check():
    """Problems in the translations: what msgfmt finds, and translations whose
    placeholders differ from the text's (a missing one loses a value, an
    unknown one fails at run time)."""
    import gettext
    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            compile_all(tmp, statistics=True)
        except subprocess.CalledProcessError as e:
            return [f"msgfmt failed: {e}"]
        for lang in languages():
            for domain in DOMAINS:
                mo = os.path.join(tmp, lang, "LC_MESSAGES", f"{domain}.mo")
                if not os.path.exists(mo):
                    continue
                with open(mo, "rb") as f:
                    catalog = gettext.GNUTranslations(f)._catalog
                field = JS_FIELD_RE if domain == "js" else PY_FIELD_RE
                for key, text in catalog.items():
                    msgid = key[0] if isinstance(key, tuple) else key
                    if not msgid:
                        continue
                    want, got = set(field.findall(msgid)), set(field.findall(text))
                    # A plural form may leave out the count ("one file" for 1), or have it
                    count = {"n", "num"} if isinstance(key, tuple) else set()
                    if got - want - count or want - count - got:
                        problems.append(f"{lang}/{domain}.po: {msgid!r} has {sorted(want)}, "
                                        f"its translation {text!r} has {sorted(got)}")
    return problems


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]
    if cmd == "extract":
        problems = extract(args[0] if args else None)
    elif cmd == "init" and len(args) == 2:
        init(*args)
        problems = []
    elif cmd == "update":
        problems = update()
    elif cmd == "compile":
        compile_all(args[0] if args else None)
        problems = []
    elif cmd == "check":
        problems = check()
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
