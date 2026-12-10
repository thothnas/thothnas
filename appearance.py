#!/usr/bin/env python3
"""Appearance choices: the color theme, the interface and code fonts, what
the browser tab title shows, and a background picture behind the pages.
Also the login page's look, which is the same for everyone: its title and
an optional background image.

Each choice is a drop-in CSS file that overrides main.css's design tokens.

  theme      static/themes/<id>.css          or /etc/thothnas/themes/<id>.css
  font-sans  static/fonts/<id>/font.css      or /etc/thothnas/fonts/<id>/font.css
  font-mono  (same folders; the font.css says "kind: mono")

User files in /etc/thothnas/ survive upgrades and replace a built-in with the
same id. A file's label (and a font's kind) come from "name:" and "kind:"
lines in its opening comment. Every choice also has a built-in default that
is just main.css (plus the theme, for fonts) and has no file.

The selected ids are saved per user (prefs.py) and mirrored in cookies, which
the login page uses because nobody is logged in yet. Pages are rendered with
the chosen stylesheets already linked.
"""

import re
import socket
from dataclasses import dataclass
from pathlib import Path

from flask import Blueprint, abort, g, request, send_from_directory, session, url_for

from auth import for_users, login_required
from db import get_setting
from i18n import N_, gettext as _
from prefs import get_prefs

STATIC_DIR = Path(__file__).resolve().parent / "static"
USER_DIR = Path("/etc/thothnas")

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_FIELD_RE = re.compile(r"^[\s*]*(name|kind):\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)

appearance_bp = for_users(Blueprint("appearance", __name__))


@dataclass(frozen=True)
class Choice:
    key: str            # also the cookie name and the <link> id suffix
    label: str          # shown in the Appearance menu
    default_id: str
    default_label: str  # a name, except the fonts' (marked, translated where shown)
    folder: str         # under static/ and /etc/thothnas/
    kind: str = ""      # fonts only: "sans" or "mono"


CHOICES = (
    Choice("theme", N_("Theme"), "thoth", "Thoth", "themes"),
    Choice("font-sans", N_("Interface font"), "default", N_("System"), "fonts", "sans"),
    Choice("font-mono", N_("Code font"), "default", N_("System"), "fonts", "mono"),
)

# Browser tab title layouts: id -> format. The first is the default.
TAB_TITLES = {
    "page-host": "{page} – {host}",
    "host-page": "{host} – {page}",
    "page-host-app": "{page} – {host} – ThothNAS",
    "page-app": "{page} – ThothNAS",
}


# What the login box's heading shows: id -> label. The first is the default.
# The labels are translated where shown, except "app"'s, a name.
LOGIN_TITLES = {
    "app": "ThothNAS",
    "host": N_("The hostname"),
    "both": N_("ThothNAS and the hostname"),
}

# The login background is the one file here named background.<ext>
LOGIN_DIR = USER_DIR / "login"
LOGIN_IMAGE_TYPES = {"jpg": "image/jpeg", "png": "image/png", "webp": "image/webp", "gif": "image/gif"}
LOGIN_IMAGE_MAX = 10 * 1024 * 1024


def login_title() -> str:
    t = get_setting("login_title")
    return t if t in LOGIN_TITLES else next(iter(LOGIN_TITLES))


def login_background() -> Path | None:
    for ext in LOGIN_IMAGE_TYPES:
        p = LOGIN_DIR / f"background.{ext}"
        if p.is_file():
            return p
    return None


def image_type(head: bytes) -> str | None:
    """The extension for an image's first bytes, for the types we accept.
    Checked by content so nothing else (say, an HTML or SVG file) is served."""
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    return None


# Each user's page background is backgrounds/<username>.<ext>; its look
# (tint, blur...) is the "background" pref
BG_DIR = USER_DIR / "backgrounds"
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
BG_DEFAULTS = {"tint": 85, "blur": 5, "glass": False, "sidebar": False}


def user_background(username: str | None) -> Path | None:
    if not username or not _USERNAME_RE.match(username):
        return None
    for ext in LOGIN_IMAGE_TYPES:
        p = BG_DIR / f"{username}.{ext}"
        if p.is_file():
            return p
    return None


def save_user_background(username: str, data: bytes, ext: str) -> None:
    """Replaces the user's picture; the caller has checked data's type."""
    if not _USERNAME_RE.match(username):
        raise ValueError("unusable user name")
    BG_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = BG_DIR / f".{username}.{ext}.tmp"
    with open(tmp, "wb") as out:
        out.write(data)
    tmp.chmod(0o644)
    old = user_background(username)
    tmp.replace(BG_DIR / f"{username}.{ext}")
    if old and old.suffix != f".{ext}":
        old.unlink(missing_ok=True)


def page_background(username: str | None, prefs: dict | None = None) -> dict | None:
    """The user's background picture and how it is shown, or None."""
    p = user_background(username)
    if not p:
        return None
    look = dict(BG_DEFAULTS)
    look.update((prefs if prefs is not None else get_prefs(username)).get("background") or {})
    look["url"] = url_for("appearance.page_background_file", v=int(p.stat().st_mtime))
    return look


def login_background_url() -> str | None:
    p = login_background()
    return url_for("appearance.login_background_file", v=int(p.stat().st_mtime)) if p else None


@appearance_bp.app_template_global()
def login_look() -> dict:
    """For the login page, which is shown before anyone logs in."""
    return {"title": login_title(), "background": login_background_url()}


def _tab_title_format() -> str:
    fmt = g.get("tab_title")
    if fmt is None:
        key = get_prefs(session.get("username")).get("tab-title") or request.cookies.get("tab-title")
        fmt = g.tab_title = TAB_TITLES.get(key, next(iter(TAB_TITLES.values())))
    return fmt


def short_hostname() -> str:
    return socket.gethostname().split(".")[0]


@appearance_bp.app_template_filter("tab_title")
def tab_title(page: str) -> str:
    """The page name laid out as the user chose; pages without a name get none."""
    title = _tab_title_format().format(page=(page or "").strip(), host=short_hostname())
    return " – ".join(p for p in title.split(" – ") if p)


def _header(path: Path) -> dict:
    """The name:/kind: fields of a file's opening /* ... */ comment."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            head = f.read(2048).lstrip()
    except OSError:
        return {}
    if not head.startswith("/*"):
        return {}
    comment = head[2:].split("*/", 1)[0]
    return {k.lower(): v for k, v in _FIELD_RE.findall(comment)}


def _candidates(folder: str):
    """(id, css path) pairs for a folder, user files overriding built-ins."""
    found = {}
    for base in (STATIC_DIR / folder, USER_DIR / folder):
        try:
            if folder == "fonts":
                paths = [(p.parent.name, p) for p in sorted(base.glob("*/font.css"))]
            else:
                paths = [(p.stem, p) for p in sorted(base.glob("*.css"))]
        except OSError:
            continue
        for cid, p in paths:
            if _ID_RE.match(cid):
                found[cid] = p
    return found


def _options(choice: Choice) -> dict:
    """Map id -> (label, css path) for the files offered for this choice."""
    opts = {}
    for cid, path in _candidates(choice.folder).items():
        if cid == choice.default_id:
            continue
        fields = _header(path)
        if choice.kind and fields.get("kind", "sans").lower() != choice.kind:
            continue
        opts[cid] = (fields.get("name") or cid.replace("-", " ").replace("_", " ").title(), path)
    return opts


def _css_url(choice: Choice, cid: str, path: Path) -> str:
    # mtime in the URL so an edited file isn't served stale from cache
    v = int(path.stat().st_mtime)
    if choice.folder == "fonts":
        return url_for("appearance.font_file", font_id=cid, filename="font.css", v=v)
    return url_for("appearance.theme_css", theme_id=cid, v=v)


# --- Theme editor (Settings › Themes) ---
# The editor works on a theme as its parts: the name and description from the
# opening comment, the tokens of the :root (light) and dark blocks, and any
# other rules as plain text. Saving writes the whole file the browser built.

THEME_MAX = 64 * 1024
_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
_LIGHT_RE = re.compile(r":root\s*\{([^{}]*)\}")
_DARK_RE = re.compile(r"\[data-theme=([\"']?)dark\1\]\s*\{([^{}]*)\}")
_DECL_RE = re.compile(r"(--[A-Za-z0-9_-]+)\s*:\s*([^;]*?)\s*(?:;|$)")


def _tokens(block: str) -> dict:
    return dict(_DECL_RE.findall(_COMMENT_RE.sub("", block)))


def parse_theme(css: str) -> dict:
    """Split a theme file into what the editor shows. Anything in the light or
    dark block that isn't a token stays with the other rules."""
    rest, name, desc = css.lstrip(), "", ""
    if rest.startswith("/*") and "*/" in rest:
        comment, rest = rest[2:].split("*/", 1)
        lines = []
        for line in comment.splitlines():
            m = _FIELD_RE.match(line)
            if m and m.group(1).lower() == "name":
                name = m.group(2)
            elif not m and line.strip() != "ThothNAS theme":
                lines.append(line.strip())
        desc = "\n".join(lines).strip()
        desc = re.sub(r"(?<!\n)\n(?!\n)", " ", desc)      # unwrap paragraphs

    def take(m, body):
        """(tokens, text left in place): a block with more than tokens stays whole."""
        if _DECL_RE.sub("", _COMMENT_RE.sub("", body)).strip():
            return {}, m.group(0)
        return _tokens(body), ""

    light, dark = {}, {}
    m = _LIGHT_RE.search(rest)
    if m:
        light, keep = take(m, m.group(1))
        rest = rest[:m.start()] + keep + rest[m.end():]
    m = _DARK_RE.search(rest)
    if m:
        dark, keep = take(m, m.group(2))
        rest = rest[:m.start()] + keep + rest[m.end():]
    rest = re.sub(r"\n{3,}", "\n\n", rest).strip()
    return {"name": name, "description": desc, "light": light, "dark": dark, "extra": rest}


def base_tokens() -> list:
    """main.css's tokens in order, with their light and dark values."""
    css = (STATIC_DIR / "css" / "main.css").read_text()
    m = _LIGHT_RE.search(css)
    light = _tokens(m.group(1)) if m else {}
    m = _DARK_RE.search(css)
    dark = _tokens(m.group(2)) if m else {}
    return [{"name": k, "light": v, "dark": dark.get(k)} for k, v in light.items()]


def theme_list() -> list:
    """Every theme, built-in and custom, parsed for the editor."""
    theme = CHOICES[0]
    builtin = {p.stem for p in (STATIC_DIR / "themes").glob("*.css")}
    out = [{"id": theme.default_id, "name": theme.default_label, "description": _("The standard ThothNAS look."),
            "light": {}, "dark": {}, "extra": "", "custom": False, "builtin": True, "css_url": None,
            "source": ""}]
    for cid, path in _candidates("themes").items():
        if cid == theme.default_id:
            continue
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        t = parse_theme(source)
        custom = path.parent == USER_DIR / "themes"
        t.update(id=cid, name=t["name"] or cid.replace("-", " ").replace("_", " ").title(),
                 custom=custom, builtin=cid in builtin, css_url=_css_url(theme, cid, path), source=source)
        out.append(t)
    out[1:] = sorted(out[1:], key=lambda t: t["name"].lower())
    return out


def check_theme(theme_id: str, css: str) -> str | None:
    """Why a theme can't be saved, or None."""
    if not _ID_RE.match(theme_id or ""):
        return _("the file name may only have lower case letters, digits, - and _")
    if theme_id == CHOICES[0].default_id:
        return _("'%(id)s' is the standard theme's name; choose another", id=theme_id)
    if not isinstance(css, str) or len(css.encode()) > THEME_MAX:
        return _("the theme is larger than 64 KB")
    if "\0" in css:
        return _("the theme has a NUL character in it")
    if not parse_theme(css)["name"]:
        return _("the theme needs a name")
    depth = 0
    for c in _COMMENT_RE.sub("", css):
        depth += (c == "{") - (c == "}")
        if depth < 0:
            break
    if depth:
        return _("the extra rules have a { without its } (or the other way round)")
    return None


def save_theme(theme_id: str, css: str) -> None:
    folder = USER_DIR / "themes"
    folder.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = folder / f".{theme_id}.css.tmp"
    tmp.write_text(css if css.endswith("\n") else css + "\n", encoding="utf-8")
    tmp.chmod(0o644)
    tmp.replace(folder / f"{theme_id}.css")


def custom_theme(theme_id: str) -> Path | None:
    p = USER_DIR / "themes" / f"{theme_id}.css"
    return p if _ID_RE.match(theme_id or "") and p.is_file() else None


@appearance_bp.app_context_processor
def inject_appearance():
    prefs = get_prefs(session.get("username"))
    appearance = []
    for choice in CHOICES:
        opts = _options(choice)
        current = prefs.get(choice.key) or request.cookies.get(choice.key, choice.default_id)
        if current not in opts:
            current = choice.default_id
        # Theme and font names aren't translated; the fonts' "System" is
        options = [{"id": choice.default_id, "label": _(choice.default_label) if choice.kind else choice.default_label,
                    "css": None, "name": not choice.kind}]
        options += [{"id": cid, "label": label, "css": _css_url(choice, cid, path), "name": True}
                    for cid, (label, path) in sorted(opts.items(), key=lambda kv: kv[1][0].lower())]
        appearance.append({
            "key": choice.key,
            "label": _(choice.label),
            "options": options,
            "current": current,
            "css": next(o["css"] for o in options if o["id"] == current),
        })
    return {
        "appearance": appearance,
        "tab_titles": [{"id": k, "format": f} for k, f in TAB_TITLES.items()],
        "tab_title": prefs.get("tab-title") or request.cookies.get("tab-title") or next(iter(TAB_TITLES)),
        "hostname": short_hostname(),
        "ui_mode": prefs.get("mode"),                    # None: follow the OS
        "page_bg": page_background(session.get("username"), prefs),
        "sidebar_hidden": prefs.get("sidebar-hidden", []),
        "sidebar_shown": prefs.get("sidebar-shown", []),
        "sidebar_order": prefs.get("sidebar-order", {}),
    }


@appearance_bp.route("/themes/<theme_id>.css")
def theme_css(theme_id):
    path = _candidates("themes").get(theme_id)
    if not path:
        abort(404)
    return send_from_directory(path.parent, path.name, mimetype="text/css", max_age=3600)


@appearance_bp.route("/login-background")
def login_background_file():
    """Public: the login page shows it before anyone has logged in."""
    p = login_background()
    if not p:
        abort(404)
    return send_from_directory(p.parent, p.name, mimetype=LOGIN_IMAGE_TYPES[p.suffix[1:]], max_age=86400)


@appearance_bp.route("/page-background")
@login_required
def page_background_file():
    """The signed-in user's own picture; nobody else's is reachable."""
    p = user_background(session.get("username"))
    if not p:
        abort(404)
    return send_from_directory(p.parent, p.name, mimetype=LOGIN_IMAGE_TYPES[p.suffix[1:]], max_age=86400)


@appearance_bp.route("/fonts/<font_id>/<path:filename>")
def font_file(font_id, filename):
    """A font's font.css and the files it links to (woff2, license)."""
    path = _candidates("fonts").get(font_id)
    if not path:
        abort(404)
    return send_from_directory(path.parent, filename, max_age=86400)
