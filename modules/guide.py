# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""The user guide (docs/user-guide) in the web UI: the chapters as pages,
search, and the help panel each page opens from the top bar (HELP says which
section belongs to which page). The Markdown is read from disk, so a changed
guide shows without a restart."""

import functools
import os
import re

import markdown
from flask import Blueprint, abort, jsonify, render_template, request, send_from_directory, url_for

from auth import for_users, login_required
import i18n

guide_bp = for_users(Blueprint("guide", __name__))

GUIDE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "user-guide")
# The PDF is on the website, not in the package: it repeats every screenshot
# (publish.sh puts it there)
PDF_URL = "https://thothnas.org/ThothNAS-User-Guide.pdf"
CHAPTER_RE = re.compile(r"^\d\d-[a-z0-9-]+$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9._-]+\.(png|jpg|svg)$")
HEADING_RE = re.compile(r"^(#{1,4}) (.+?)\s*$")
LIST_RE = re.compile(r"^(\d+\.|[-*]) ")

# The guide section for each page, by blueprint (the dashboard by endpoint).
# tests/test_guide.py checks every sidebar page has one and that it exists.
HELP = {
    "dashboard": "01-getting-started#the-dashboard",
    "features": "01-getting-started#features-add-only-what-you-need",
    "settings": "01-getting-started#settings",
    "configbackup": "04-backup#configuration-backup",
    "disks": "02-storage#disks",
    "filesystems": "02-storage#filesystems",
    "btrfs": "02-storage#btrfs",
    "zfs": "02-storage#zfs",
    "mdadm": "02-storage#raid",
    "lvm": "02-storage#lvm",
    "bcachefs": "02-storage#bcachefs",
    "mergerfs": "02-storage#mergerfs",
    "luks": "02-storage#encryption",
    "snapraid": "02-storage#snapraid",
    "remotemount": "02-storage#remote-mounts",
    "iscsi": "02-storage#iscsi-disks",
    "samba": "03-sharing#samba-windows-mac-and-linux-shares",
    "nfs": "03-sharing#nfs-shares",
    "sftp": "03-sharing#sftp",
    "minidlna": "03-sharing#dlna-media-for-tvs",
    "tftp": "03-sharing#tftp",
    "aptmirror": "03-sharing#apt-mirror",
    "tgt": "03-sharing#iscsi-targets",
    "nvmet": "03-sharing#nvme-over-tcp",
    "connections": "03-sharing#connections",
    "sharelinks": "03-sharing#share-links",
    "borgbackup": "04-backup#borgbackup",
    "restic": "04-backup#restic",
    "rsnapshot": "04-backup#rsnapshot",
    "rsync": "04-backup#rsync",
    "cloudsync": "04-backup#cloud-sync",
    "usbbackup": "04-backup#usb-backup",
    "sysbackup": "04-backup#system-backup",
    "compose": "05-services#compose-docker-apps",
    "kvm": "05-services#kvm--virtual-machines",
    "microvm": "05-services#microvms",
    "clamav": "05-services#antivirus",
    "scripts": "06-automation",
    "anacron": "06-automation#anacron",
    "network": "07-network#network",
    "ssh": "07-network#ssh",
    "wireguard": "07-network#wireguard-vpn",
    "firewall": "07-network#firewall",
    "proxy": "07-network#reverse-proxy",
    "ddns": "07-network#dynamic-dns",
    "avahi": "07-network#network-discovery",
    "fail2ban": "07-network#fail2ban",
    "iperf3": "07-network#speed-test",
    "s3": "03-sharing#s3-storage",
    "filebrowser": "08-system#files",
    "filetools": "08-system#files",
    "dedupe": "08-system#duplicates",
    "cleanup": "08-system#clean-up",
    "hardware": "08-system#hardware",
    "tempmon": "08-system#temperatures",
    "cpupower": "08-system#cpu-power",
    "nut": "08-system#ups-battery-backup",
    "powersched": "08-system#power-schedule",
    "writecache": "08-system#write-cache",
    "services": "08-system#services--logs",
    "processes": "08-system#processes",
    "errors": "09-troubleshooting#the-errors-page",
    "confighistory": "08-system#config-changes",
    "notifications": "08-system#notifications",
    "acme": "08-system#https-certificate",
    "updates": "08-system#updates",
    "packages": "08-system#updates",
    "autoupdate": "08-system#updates",
    "aptrepos": "08-system#repositories",
    "kernel": "08-system#kernel",
    "nvidia": "08-system#nvidia-graphics-card",
    "systems": "08-system#systems-running-other-nases-from-this-one",
    "users": "08-system#users--groups",
    "terminal": "08-system#terminal",
    "db": "08-system#db-editor",
}


def slug(text):
    """GitHub's heading anchors, so the guide's links work on GitHub and here."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def _path(name):
    path = os.path.join(GUIDE_DIR, f"{name}.md")
    if not (name == "README" or CHAPTER_RE.match(name)) or not os.path.isfile(path):
        return None
    return path


@functools.lru_cache(maxsize=32)
def _parse(path, mtime):
    """A file's lines and its headings [{level, text, id, line}], leaving out
    lines in code blocks that only look like headings. mtime keys the cache."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    heads, seen, fence = [], {}, False
    for i, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            fence = not fence
        m = not fence and HEADING_RE.match(line)
        if m:
            base = slug(m.group(2))
            n = seen.get(base, 0)
            seen[base] = n + 1
            heads.append({"level": len(m.group(1)), "text": m.group(2), "line": i,
                          "id": base + (f"-{n}" if n else "")})
    return lines, heads


def parse(name):
    path = _path(name)
    if not path:
        return None, None
    return _parse(path, os.path.getmtime(path))


def chapters():
    """[{id, title}] in order."""
    out = []
    for f in sorted(os.listdir(GUIDE_DIR)) if os.path.isdir(GUIDE_DIR) else []:
        name = f[:-3]
        if f.endswith(".md") and CHAPTER_RE.match(name):
            _, heads = parse(name)
            title = next((h["text"] for h in heads if h["level"] == 1), name)
            out.append({"id": name, "title": title})
    return out


def _chapter_url(name, frag=""):
    url = url_for("guide.index") if name == "README" else url_for("guide.chapter", name=name)
    return url + (f"#{frag}" if frag else "")


def _indent_lists(lines):
    """The guide indents what belongs to a list item by the marker's width
    ("1. " is three), as GitHub reads it; python-markdown wants four, or a
    picture between steps ends the list and the numbers start again at 1.
    It also only knows ``` at the margin, so code in a list item becomes an
    indented block (four more spaces, no fences)."""
    out, width, fence = [], 0, False
    for line in lines:
        if line.lstrip().startswith("```"):
            fence = not fence
            if 0 < width < 4 and line.startswith(" " * width):
                out.append("")
                continue
        m = not fence and LIST_RE.match(line)
        if m:
            width = len(m.group(0))
        elif line and not line[0].isspace():
            width = 0                      # anything at the margin ends the list
        elif 0 < width < 4 and line.startswith(" " * width):
            line = " " * (8 if fence else 4) + line[width:]
        out.append(line)
    return out


def render(name, start=0, end=None):
    """Lines start..end of a guide file as HTML: headings get their anchors,
    links and pictures point into the guide, and Tip / Careful notes get a class."""
    lines, heads = parse(name)
    ids = {h["line"]: h["id"] for h in heads}
    out = []
    for i in range(start, len(lines) if end is None else end):
        line = lines[i]
        if i in ids:
            line = f"{line} {{#{ids[i]}}}"
        out.append(line)
    src = "\n".join(_indent_lists(out))

    def link(m):
        label, target = m.group(1), m.group(2)
        if re.match(r"[a-z]+:", target) or target.startswith("images/"):
            return m.group(0)
        file, _, frag = target.partition("#")
        other = os.path.splitext(os.path.basename(file))[0] if file else name
        return f"[{label}]({_chapter_url(other, frag)})"

    src = re.sub(r"(?<!!)\[([^\]]+)\]\(([^)\s]+)\)", link, src)
    body = markdown.markdown(src, extensions=["tables", "fenced_code", "attr_list"])
    body = re.sub(r'<img alt="([^"]*)" src="images/([^"]+)"',
                  lambda m: f'<img loading="lazy" alt="{m.group(1)}" src="{url_for("guide.image", name=m.group(2))}"',
                  body)
    body = re.sub(r"<blockquote>\s*<p><strong>(Tip|Careful):?</strong>",
                  lambda m: f'<blockquote class="guide-{m.group(1).lower()}"><p><strong>{m.group(1)}:</strong>', body)
    return body


def section(name, anchor):
    """The line range of the heading with this anchor, up to the next heading
    at its level or above; the whole file when there is no anchor."""
    lines, heads = parse(name)
    if not anchor:
        return 0, len(lines), None
    for n, h in enumerate(heads):
        if h["id"] == anchor:
            end = next((x["line"] for x in heads[n + 1:] if x["level"] <= h["level"]), len(lines))
            return h["line"], end, h
    return None


def _plain(text):
    """Markdown to roughly plain text, for search snippets."""
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[*_`>#|]", "", text)
    return re.sub(r"\s+", " ", text).strip()


# --- Routes ---

@guide_bp.route("/")
@login_required
def index():
    if not _path("README"):
        return render_template("guide/index.html", missing=True, chapters=[], body="", heads=[], name=None)
    return render_template("guide/index.html", name="README", title=i18n.gettext("User Guide"),
                           body=render("README"), chapters=chapters(), heads=[], pdf_url=PDF_URL)


@guide_bp.route("/<name>")
@login_required
def chapter(name):
    if not CHAPTER_RE.match(name) or not _path(name):
        abort(404)
    _, heads = parse(name)
    chs = chapters()
    i = next(n for n, c in enumerate(chs) if c["id"] == name)
    return render_template("guide/index.html", name=name, body=render(name), chapters=chs,
                           title=next((h["text"] for h in heads if h["level"] == 1), name),
                           heads=[h for h in heads if h["level"] == 2],
                           prev=chs[i - 1] if i else None, next=chs[i + 1] if i + 1 < len(chs) else None,
                           pdf_url=PDF_URL)


@guide_bp.route("/images/<name>")
@login_required
def image(name):
    if not IMAGE_RE.match(name):
        abort(404)
    return send_from_directory(os.path.join(GUIDE_DIR, "images"), name, max_age=3600)


@guide_bp.route("/api/help")
@login_required
def help_section():
    """The guide section for a page, for the help panel. With tab=, the part
    of it about that tab when there is one."""
    target = HELP.get(request.args.get("page", ""))
    if not target or not _path(target.partition("#")[0]):
        return jsonify({"title": i18n.gettext("User Guide"), "html": render("README") if _path("README") else "",
                        "url": url_for("guide.index")})
    name, _, anchor = target.partition("#")
    found = section(name, anchor)
    if not found:
        return jsonify({"error": i18n.gettext("the guide has no section %(name)s", name=target)}), 404
    start, end, head = found
    # The tab is named in the page's language; the guide's headings are English
    tab = slug(i18n.english(request.args.get("tab", "")))
    if tab:
        _, heads = parse(name)
        sub = next((h for h in heads if start < h["line"] < end
                    and (h["id"] == tab or h["id"].startswith(tab + "-"))), None)
        if sub:
            start, end, head = section(name, sub["id"])
    if not head:
        head = next(h for h in parse(name)[1] if h["level"] == 1)
    return jsonify({"title": head["text"], "html": render(name, start, end),
                    "url": _chapter_url(name, head["id"] if head["level"] > 1 else "")})


@guide_bp.route("/api/search")
@login_required
def search():
    """Sections whose heading or text has every word searched for; matches
    in a heading count for more."""
    words = [w for w in request.args.get("q", "").lower().split() if w][:8]
    if not words:
        return jsonify([])
    hits = []
    for ch in chapters():
        lines, heads = parse(ch["id"])
        for n, h in enumerate(heads):
            end = heads[n + 1]["line"] if n + 1 < len(heads) else len(lines)
            text = _plain("\n".join(lines[h["line"] + 1:end]))
            title, low = h["text"].lower(), text.lower()
            if not all(w in title or w in low for w in words):
                continue
            score = sum(3 if w in title else 0 for w in words) + sum(low.count(w) for w in words)
            at = min((low.find(w) for w in words if w in low), default=0)
            snippet = text[max(0, at - 60):at + 140]
            hits.append({"score": score, "chapter": ch["title"], "heading": h["text"],
                         "url": _chapter_url(ch["id"], h["id"] if h["level"] > 1 else ""),
                         "snippet": ("…" if at > 60 else "") + snippet + ("…" if at + 140 < len(text) else "")})
    hits.sort(key=lambda x: -x["score"])
    return jsonify(hits[:25])


@guide_bp.app_context_processor
def _help_page():
    """The key the help panel asks /guide/api/help about."""
    return {"help_page": request.blueprint or request.endpoint or ""}
