# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Translations of the web UI, with Python's own gettext and Jinja's i18n
extension (no Flask-Babel: nothing to add to the package's dependencies).

    from i18n import gettext as _
    _("Saved")  /  _("%(n)s disks", n=3)  /  ngettext("%(num)d disk", "%(num)d disks", n)
    N_("Text kept in English"), and _(text) where it is shown

Templates use the same _() and ngettext(), where Jinja always %-formats
the text, so a literal % is written %%. Inline and static JavaScript use
_() and _n() from main.js, with {name} placeholders. Two gettext domains, compiled to .mo files under
translations/<lang>/LC_MESSAGES/ by translations/tool.py:

  messages  Python and the templates' HTML, looked up here
  js        static/js and the templates' <script> blocks, sent to the browser
            as a cached script (/i18n/<lang>.js) for _() to look up

The language is the user's own (Settings, prefs.py), then the one the
login page last saved in a cookie, then the browser's, then English.
Outside a request (cron jobs, notifications) it is English.

en-XA is a pseudo-language for checking that text is marked: each marked
string comes out accented and in brackets, so what stays plain was missed.
"""

import functools
import gettext as _gettext
import hashlib
import json
import logging
import os
import re

from flask import Response, g, has_request_context, request, session, url_for
from werkzeug.datastructures import LanguageAccept

logger = logging.getLogger(__name__)

LOCALE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "translations")
DEFAULT = "en"
PSEUDO = "en-XA"
RTL_LANGUAGES = frozenset({"ar", "fa", "he", "ur"})
COOKIE = "language"     # mirrored from the pref by modules/settings.py
# Language tags as the UI and <html lang> write them; folders use gettext's pt_BR
LANG_RE = re.compile(r"^[a-z]{2,3}(?:-[A-Z]{2}|-[A-Z][a-z]{3})?$")
# A Plural-Forms expression is C, and also JavaScript: only n, numbers and operators
_PLURAL_RE = re.compile(r"^[\sn0-9()?:<>=!&|%+\-*/]+$")


def _folder(lang: str) -> str:
    return lang.replace("-", "_")


@functools.cache
def _scan() -> dict:
    """{tag: (name, machine translated)} of the languages with a compiled catalog."""
    found = {}
    try:
        names = sorted(os.listdir(LOCALE_DIR))
    except OSError:
        names = []
    for name in names:
        lang = name.replace("_", "-")
        if not LANG_RE.match(lang) or lang in (DEFAULT, PSEUDO):
            continue
        mo = os.path.join(LOCALE_DIR, name, "LC_MESSAGES", "messages.mo")
        try:
            with open(mo, "rb") as f:
                info = _gettext.GNUTranslations(f).info()
        except (OSError, ValueError):
            continue
        machine = info.get("x-machine-translation", "").strip().lower() == "yes"
        found[lang] = (info.get("x-language-name") or lang, machine)
    return found


@functools.cache
def languages() -> dict:
    """{tag: name} of the languages with a compiled catalog, English first."""
    return {DEFAULT: "English", **{lang: name for lang, (name, _m) in _scan().items()}}


@functools.cache
def machine_translated() -> frozenset:
    """Languages no person has checked yet (X-Machine-Translation: yes in
    messages.po). They are used only when chosen, never from the browser's
    language: unchecked machine translation gets short labels badly wrong."""
    return frozenset(lang for lang, (_n, machine) in _scan().items() if machine)


def choices() -> list:
    """The Settings menu's languages: [(tag, name, machine translated)], the
    pseudo-language last."""
    machine = machine_translated()
    return ([(lang, name, lang in machine) for lang, name in languages().items()]
            + [(PSEUDO, "Translation check (marks translated text)", False)])


def known(lang) -> bool:
    return isinstance(lang, str) and (lang in languages() or lang == PSEUDO)


# --- The pseudo-language ---

_PLAIN = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_ACCENTED = "àƀçđéƒĝĥíĵķĺɱñóþǫŕšţúṽŵẋýžÀßÇĐÉƑĜĤÍĴĶĹṀÑÓÞǪŔŠŢÚṼŴẊÝŽ"
_PSEUDO_MAP = str.maketrans(_PLAIN, _ACCENTED)
_UNPSEUDO_MAP = str.maketrans(_ACCENTED, _PLAIN)
# Left as they are: placeholders (%(name)s, %%, {name}), HTML tags and entities
_KEEP_RE = re.compile(r"%\([^)]*\)[-#0 +]*\d*(?:\.\d+)?[a-zA-Z]|%%|%[sdifr]|\{\w+\}|<[^>]*>|&#?\w+;")


def pseudo(text: str) -> str:
    out, last = [], 0
    for m in _KEEP_RE.finditer(text):
        out.append(text[last:m.start()].translate(_PSEUDO_MAP))
        out.append(m.group())
        last = m.end()
    out.append(text[last:].translate(_PSEUDO_MAP))
    return "⟦" + "".join(out) + "⟧"


class _Pseudo(_gettext.NullTranslations):
    def gettext(self, message):
        return pseudo(message)

    def ngettext(self, msgid1, msgid2, n):
        return pseudo(msgid1 if n == 1 else msgid2)


# --- Catalogs ---

@functools.cache
def _catalog(lang: str, domain: str) -> _gettext.NullTranslations:
    if lang == PSEUDO:
        return _Pseudo()
    try:
        return _gettext.translation(domain, LOCALE_DIR, [_folder(lang)], fallback=True)
    except (OSError, ValueError) as e:
        # A damaged catalog (or a plural rule gettext refuses) shows English, not an error page
        logger.warning(f"Translations for {lang} ({domain}) not loaded: {e}")
        return _gettext.NullTranslations()


def _from_request() -> str:
    from prefs import get_prefs  # prefs imports db; keep this module light to import
    user = session.get("username")
    lang = get_prefs(user).get("language") if user else None
    if known(lang):
        return lang
    lang = request.cookies.get(COOKIE)
    if known(lang):
        return lang
    machine = machine_translated()
    available = [lang for lang in languages() if lang not in machine]
    accepted = request.accept_languages
    if "zh-Hant" in available:
        # Traditional Chinese is also requested by region, often without a script tag.
        accepted = LanguageAccept([
            (_chinese_script(tag), quality) for tag, quality in accepted
        ])
    return accepted.best_match(available, DEFAULT)


def _chinese_script(tag: str) -> str:
    parts = tag.lower().split("-")
    if parts[0] != "zh" or len(parts) == 1:
        return tag
    if parts[1] == "hans":
        return "zh"
    if parts[1] in {"hant", "tw", "hk", "mo"}:
        return "zh-Hant"
    return tag


def locale() -> str:
    """The language of the current request, or English outside one."""
    if not has_request_context():
        return DEFAULT
    if "tn_locale" not in g:
        g.tn_locale = _from_request()
    return g.tn_locale


def locale_direction() -> str:
    return "rtl" if locale().split("-")[0] in RTL_LANGUAGES else "ltr"


def gettext(message: str, **variables) -> str:
    s = _catalog(locale(), "messages").gettext(message)
    return s % variables if variables else s


def ngettext(singular: str, plural: str, num: int, **variables) -> str:
    variables.setdefault("num", num)
    return _catalog(locale(), "messages").ngettext(singular, plural, num) % variables


_ = gettext


@functools.cache
def _originals(lang: str) -> dict:
    out = {}
    for domain in ("messages", "js"):
        for key, value in getattr(_catalog(lang, domain), "_catalog", {}).items():
            if isinstance(key, str) and key and "\x04" not in key:
                out.setdefault(value, key)
    return out


def english(text: str) -> str:
    """The English of text shown in the request's language, for text the
    browser sends back to be looked up (the help panel's tab name), or the
    text as it is when it isn't a translation."""
    lang = locale()
    if lang == PSEUDO:
        if text.startswith("⟦") and text.endswith("⟧"):
            return text[1:-1].translate(_UNPSEUDO_MAP)
        return text
    return _originals(lang).get(text, text) if lang != DEFAULT else text


def N_(message: str) -> str:
    """Marks text for translation without translating it: for constants and
    messages that are also logged or checked, which the code that shows them
    passes through _() (gettext of a variable is never extracted by itself)."""
    return message


# Jinja's newstyle gettext does the % formatting and escaping itself
def _jinja_gettext(message):
    return _catalog(locale(), "messages").gettext(message)


def _jinja_ngettext(singular, plural, num):
    return _catalog(locale(), "messages").ngettext(singular, plural, num)


# --- The browser's catalog ---

@functools.cache
def _js_source(lang: str) -> str:
    """window.TN_I18N for _() in main.js. Plural rules come from the catalog's
    Plural-Forms, checked to be an expression and nothing else."""
    cat = _catalog(lang, "js")
    data, plural = {"lang": lang}, None
    if isinstance(cat, _Pseudo):
        data["pseudo"] = True
    elif isinstance(cat, _gettext.GNUTranslations):
        messages = {}
        for key, value in cat._catalog.items():
            if key == "" or (isinstance(key, str) and "\x04" in key):
                continue  # the header; strings with a context
            if isinstance(key, tuple):
                messages.setdefault(key[0], []).append((key[1], value))
            else:
                messages[key] = value
        data["messages"] = {k: [s for _n, s in sorted(v)] if isinstance(v, list) else v
                            for k, v in messages.items()}
        forms = cat.info().get("plural-forms", "")
        m = re.search(r"plural\s*=\s*([^;]+)", forms)
        if m and _PLURAL_RE.match(m.group(1)):
            plural = m.group(1).strip()
    js = "window.TN_I18N = " + json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    js += f";\nTN_I18N.plural = function (n) {{ return +({plural}); }};\n" if plural else ";\n"
    return js


@functools.cache
def _js_version(lang: str) -> str:
    return hashlib.sha1(_js_source(lang).encode()).hexdigest()[:10]


def js_catalog(lang):
    if not known(lang) or lang == DEFAULT:
        return Response("unknown language\n", status=404, mimetype="text/plain")
    return Response(_js_source(lang), mimetype="text/javascript")


def js_catalog_url() -> str:
    """The script to load before main.js, or "" for English (_() then
    returns its text as it is)."""
    lang = locale()
    if lang == DEFAULT:
        return ""
    return url_for("i18n_catalog", lang=lang, v=_js_version(lang))


def init_app(app):
    """Jinja's _() and ngettext(), the language for templates, and the
    browser's catalog. app.py calls it, and so must any test app that
    renders a page."""
    from auth import for_users
    app.jinja_env.add_extension("jinja2.ext.i18n")
    app.jinja_env.install_gettext_callables(_jinja_gettext, _jinja_ngettext, newstyle=True)
    # Open to everyone, the login page included: it is the UI's own text
    app.add_url_rule("/i18n/<lang>.js", "i18n_catalog", for_users(js_catalog))

    @app.context_processor
    def _inject():
        return {"locale": locale, "locale_direction": locale_direction,
                "js_catalog_url": js_catalog_url, "ui_languages": choices}
