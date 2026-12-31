#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""System › Repositories: where apt gets packages from. Lists every entry in
/etc/apt/sources.list and sources.list.d (one-line .list files and deb822
.sources files), and lets the owner turn entries on and off, edit, delete
and add them, edit any of the files as text, and point every entry using
one address at another (such as an APT mirror on another NAS).

Every change is checked by apt before it's kept: a file apt can't read is
put back as it was. The version before each change is kept in HISTORY, so a
change can be undone from the page.

Repositories added here go in thothnas-repo-<name>.sources, with their key
in /etc/apt/keyrings. Those files are also kept in the database, so a
configuration restore writes them again."""

import base64
import fcntl
import glob
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db
from i18n import N_, gettext as _
from restore import register_apply
from modules import svc
from tasks import run_command, start_task, task_response

aptrepos_bp = Blueprint("aptrepos", __name__)

SOURCES_LIST = "/etc/apt/sources.list"
SOURCES_DIR = "/etc/apt/sources.list.d"
KEYRINGS = "/etc/apt/keyrings"
HISTORY = "/var/lib/thothnas/apt-history"
KEEP_HISTORY = 50
OWN = "thothnas-repo-"
# Files a feature writes; editing them works, but the feature may write them again
MANAGED = {
    "thothnas-backports.sources": "the ZFS feature (Debian backports)",
    "thothnas-bcachefs.sources": "the bcachefs feature",
    "thothnas-proxmox.sources": "the Kernel page (Proxmox kernel)",
    "docker.sources": "the Compose feature (Docker's repository)",
}
APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

# Pinning: which repository's version apt picks
PREFS = "/etc/apt/preferences"
PREFS_DIR = "/etc/apt/preferences.d"
OWN_PIN = "thothnas-pin-"
MANAGED_PINS = {
    "thothnas-zfs": "the ZFS feature (ZFS from Debian backports or Ubuntu)",
    "thothnas-proxmox-zfs": "the Kernel page (ZFS from Proxmox)",
}
# apt reads only files with no extension or .pref, named with these characters
PREF_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}(\.pref)?$")
PKG_PATTERN_RE = re.compile(r"^(src:)?([A-Za-z0-9.+*?~_:-]{1,128}|/[^\s/]{1,128}/)$")
PIN_RE = re.compile(r'^(release\s+\S[^\r\n]{0,200}|origin\s+("[^"\r\n]*"|\S{1,200})|version\s+\S{1,100})$')
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,127}(:[a-z0-9-]+)?$")

FILE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,80}\.(list|sources)$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
URI_RE = re.compile(r"^(cdrom:\[[^\]]*\]\S*|(https?|ftp|file|copy|cdrom|tor\+https?|mirror(\+(https?|file))?|s3|spacewalk):\S+)$")
WORD_RE = re.compile(r"^[A-Za-z0-9._~+/@:-]+$")
TYPES = ("deb", "deb-src")
KEY_MAX = 1 << 20
# One-line entries: [# ]deb [options] uri suite [component...] [# comment]
LINE_RE = re.compile(r"^(?P<off>\s*#\s*)?(?P<type>deb|deb-src)\s+(?:\[(?P<opts>[^\]]*)\]\s+)?"
                     r"(?P<uri>cdrom:\[[^\]]*\]\S*|\S+)\s+(?P<suite>\S+)(?P<comps>(?:\s+[^#\s]+)*)\s*(?P<comment>#.*)?$")
# deb822 fields the entry form edits; every other field is kept as it is
FIELDS = {"types": "Types", "uris": "URIs", "suites": "Suites", "components": "Components",
          "architectures": "Architectures", "signed_by": "Signed-By"}
LINE_OPTS = {"architectures": "arch", "signed_by": "signed-by"}


# --- Files ---

def _files() -> list:
    out = [SOURCES_LIST] if os.path.exists(SOURCES_LIST) else []
    names = sorted(os.listdir(SOURCES_DIR)) if os.path.isdir(SOURCES_DIR) else []
    return out + [os.path.join(SOURCES_DIR, n) for n in names if FILE_RE.match(n)]


def _path(p) -> str:
    """The sources file a request names, or ValueError: only the files apt
    reads (sources.list, sources.list.d/*.list and *.sources)."""
    p = str(p or "")
    if p == SOURCES_LIST:
        return p
    d, name = os.path.split(p)
    if d != SOURCES_DIR or not FILE_RE.fullmatch(name):
        raise ValueError(_("choose a .list or .sources file in /etc/apt/sources.list.d"))
    return p


def _pref_files() -> list:
    out = [PREFS] if os.path.exists(PREFS) else []
    names = sorted(os.listdir(PREFS_DIR)) if os.path.isdir(PREFS_DIR) else []
    return out + [os.path.join(PREFS_DIR, n) for n in names if PREF_RE.match(n)]


def _pref_path(p) -> str:
    """The preferences file a request names, or ValueError."""
    p = str(p or "")
    if p == PREFS:
        return p
    d, name = os.path.split(p)
    if d != PREFS_DIR or not PREF_RE.fullmatch(name):
        raise ValueError(_("choose a file in /etc/apt/preferences.d, named with letters, numbers, - and _ "
                           "(apt skips any other name)"))
    return p


def _any_path(p) -> str:
    """A sources or a preferences file, or ValueError."""
    try:
        return _path(p)
    except ValueError:
        pass
    try:
        return _pref_path(p)
    except ValueError:
        raise ValueError(_("choose a file in /etc/apt/sources.list.d or /etc/apt/preferences.d"))


def _read(path) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def _is_pref(path) -> bool:
    return path == PREFS or os.path.dirname(path) == PREFS_DIR


def _fmt(path) -> str:
    return "deb822" if path.endswith(".sources") else "line"


# --- Parsing ---

def _line_opts(text) -> list:
    """[key, op, value] for "arch=amd64 signed-by=/x trusted=yes"; op is
    =, += or -=."""
    out = []
    for part in (text or "").split():
        m = re.match(r"^([A-Za-z-]+)(\+=|-=|=)(.*)$", part)
        if m:
            out.append([m.group(1), m.group(2), m.group(3)])
    return out


def _parse_lines(text) -> list:
    entries = []
    for i, line in enumerate(text.split("\n")):
        m = LINE_RE.match(line)
        if not m:
            continue
        off = bool(m.group("off"))
        # "# deb ..." is an entry turned off, but a comment that only mentions one is not
        if off and not URI_RE.match(m.group("uri")):
            continue
        opts = _line_opts(m.group("opts"))
        get = lambda k: next((v for key, op, v in opts if key == k and op == "="), "")
        entries.append({
            "line": i, "raw": line, "enabled": not off, "types": [m.group("type")], "uris": [m.group("uri")],
            "suites": [m.group("suite")], "components": m.group("comps").split(),
            "architectures": get("arch").replace(",", " ").split(), "signed_by": get("signed-by"),
            "signed_by_inline": False,
            "options": " ".join(f"{k}{op}{v}" for k, op, v in opts if k not in ("arch", "signed-by") or op != "="),
        })
    return entries


def _stanzas(text) -> list:
    """(first line, last line) of each deb822 paragraph: lines that aren't
    blank, comments included."""
    out, start = [], None
    lines = text.split("\n")
    for i, line in enumerate(lines + [""]):
        if line.strip():
            if start is None:
                start = i
        elif start is not None:
            out.append((start, i - 1))
            start = None
    return out


def _fields(lines) -> list:
    """[[name, value lines]] of a paragraph; comment lines are left out."""
    fields = []
    for line in lines:
        if line.lstrip().startswith("#"):
            continue
        if line[:1] in (" ", "\t") and fields:
            fields[-1][1].append(line)
        elif ":" in line:
            name, value = line.split(":", 1)
            fields.append([name.strip(), [value.strip()]])
    return fields


def _value(fields, name) -> str:
    for n, v in fields:
        if n.lower() == name.lower():
            return v[0]
    return ""


def _parse_822(text) -> list:
    entries = []
    lines = text.split("\n")
    for start, end in _stanzas(text):
        fields = _fields(lines[start:end + 1])
        if not _value(fields, "Types") and not _value(fields, "URIs"):
            continue    # a paragraph of comments
        signed = next((v for n, v in fields if n.lower() == "signed-by"), [""])
        known = {f.lower() for f in FIELDS.values()} | {"enabled"}
        entries.append({
            "line": start, "end": end, "raw": "\n".join(lines[start:end + 1]),
            "enabled": _value(fields, "Enabled").lower() not in ("no", "false", "0"),
            "types": _value(fields, "Types").split(), "uris": _value(fields, "URIs").split(),
            "suites": _value(fields, "Suites").split(), "components": _value(fields, "Components").split(),
            "architectures": _value(fields, "Architectures").split(),
            "signed_by": "" if len(signed) > 1 else signed[0], "signed_by_inline": len(signed) > 1,
            "options": "\n".join(f"{n}: {' '.join(v) if len(v) == 1 else '(several lines)'}"
                                 for n, v in fields if n.lower() not in known),
        })
    return entries


def parse(path, text=None) -> list:
    text = _read(path) if text is None else text
    return _parse_822(text) if _fmt(path) == "deb822" else _parse_lines(text)


def parse_pins(path, text=None) -> list:
    """The rules in a preferences file: a paragraph each, with Package, Pin
    and Pin-Priority."""
    text = _read(path) if text is None else text
    lines = text.split("\n")
    rules = []
    for start, end in _stanzas(text):
        fields = _fields(lines[start:end + 1])
        if not _value(fields, "Package") and not _value(fields, "Pin"):
            continue    # a paragraph of comments
        prio = _value(fields, "Pin-Priority")
        try:
            prio = int(prio)
        except ValueError:
            pass
        rules.append({
            "line": start, "end": end, "raw": "\n".join(lines[start:end + 1]),
            "packages": " ".join(" ".join(v) for n, v in fields if n.lower() == "package").split(),
            "pin": _value(fields, "Pin"), "priority": prio,
            "explanation": " ".join(v[0] for n, v in fields if n.lower() == "explanation" and v[0]),
        })
    return rules


# --- Writing entries ---

def _clean(d, fmt) -> dict:
    """The entry form's values, checked; ValueError with a message for the user."""
    words = lambda k: str(d.get(k) or "").replace(",", " ").split() if not isinstance(d.get(k), list) \
        else [str(x) for x in d[k]]
    v = {"enabled": svc.flag(d.get("enabled", True)), "types": words("types") or ["deb"], "uris": words("uris"),
         "suites": words("suites"), "components": words("components"), "architectures": words("architectures"),
         "signed_by": str(d.get("signed_by") or "").strip()}
    if any(t not in TYPES for t in v["types"]):
        raise ValueError(_("the type is deb (packages) or deb-src (source code)"))
    if not v["uris"] or any(not URI_RE.match(u) for u in v["uris"]):
        raise ValueError(_("enter the repository's address, such as http://deb.debian.org/debian"))
    if not v["suites"]:
        raise ValueError(_("enter the suite (the release name, such as trixie), or ./ for a flat repository"))
    bad_words = {"suites": N_("the suites may only use letters, numbers and . _ ~ + / @ : -"),
                 "components": N_("the components may only use letters, numbers and . _ ~ + / @ : -"),
                 "architectures": N_("the architectures may only use letters, numbers and . _ ~ + / @ : -")}
    for k in ("suites", "components", "architectures"):
        if any(not WORD_RE.match(w) for w in v[k]):
            raise ValueError(_(bad_words[k]))
    flat = any(s.endswith("/") for s in v["suites"])
    if flat and v["components"]:
        raise ValueError(_("a suite ending in / (a flat repository) has no components"))
    if not flat and not v["components"]:
        raise ValueError(_("enter at least one component, such as main"))
    if v["signed_by"] and not re.match(r"^(/[A-Za-z0-9_.+/-]+|[0-9A-Fa-f]{16,40}!?)$", v["signed_by"]):
        raise ValueError(_("the key is the path of a keyring file, or a key's fingerprint"))
    if fmt == "line" and (len(v["types"]) > 1 or len(v["uris"]) > 1 or len(v["suites"]) > 1):
        raise ValueError(_("a line in a .list file has one type, one address and one suite"))
    return v


def _line_text(v, old=None) -> str:
    """A one-line entry, keeping the old line's other options and comment."""
    opts = [[k, op, val] for k, op, val in _line_opts(old["opts"] if old else "")
            if k not in ("arch", "signed-by") or op != "="]
    if v["architectures"]:
        opts.insert(0, ["arch", "=", ",".join(v["architectures"])])
    if v["signed_by"]:
        opts.append(["signed-by", "=", v["signed_by"]])
    parts = [v["types"][0]]
    if opts:
        parts.append("[" + " ".join(f"{k}{op}{val}" for k, op, val in opts) + "]")
    parts += [v["uris"][0], v["suites"][0], *v["components"]]
    text = " ".join(parts)
    if old and old["comment"]:
        text += " " + old["comment"]
    return text if v["enabled"] else "# " + text


def _stanza_text(v, old_lines=None, keep_inline_key=False) -> list:
    """A deb822 paragraph: the form's fields where the old one had them, its
    other fields and comments as they were."""
    want = {name: " ".join(v[k]) if isinstance(v[k], list) else v[k] for k, name in FIELDS.items()}
    if keep_inline_key:
        want.pop("Signed-By")
    want["Enabled"] = "" if v["enabled"] else "no"
    out, seen, skipping = [], set(), False
    for line in old_lines or []:
        if line[:1] in (" ", "\t") and not line.lstrip().startswith("#"):
            if not skipping:
                out.append(line)
            continue
        skipping = False
        name = line.split(":", 1)[0].strip() if ":" in line and not line.lstrip().startswith("#") else None
        match = next((n for n in want if name and n.lower() == name.lower()), None)
        if match:
            seen.add(match)
            skipping = True
            if want[match]:
                out.append(f"{name}: {want[match]}")
        else:
            out.append(line)
    for name in ("Types", "URIs", "Suites", "Components", "Architectures", "Signed-By", "Enabled"):
        if name in want and name not in seen and want[name]:
            out.append(f"{name}: {want[name]}")
    return out


def _clean_pin(d) -> dict:
    """The pinning form's values, checked; ValueError with a message for the user."""
    pk = d.get("packages")
    packages = [str(x) for x in pk] if isinstance(pk, list) else str(pk or "").replace(",", " ").split()
    if not packages:
        raise ValueError(_("enter the packages the rule is for, or * for every package"))
    if any(not PKG_PATTERN_RE.match(p) for p in packages):
        raise ValueError(_("package names use letters, numbers and . + - _ :, with * or ? for any characters "
                           "(or /a regular expression/)"))
    pin = " ".join(str(d.get("pin") or "").split())
    if not PIN_RE.match(pin):
        raise ValueError(_("say which versions the rule is for: release o=...,n=..., origin <host> or version "
                           "<number>"))
    try:
        prio = int(str(d.get("priority")).strip())
    except ValueError:
        raise ValueError(_("the priority is a whole number"))
    if prio == 0 or not -32768 <= prio <= 32767:
        raise ValueError(_("the priority is a number from -32768 to 32767, not 0"))
    if prio >= 1000 and not d.get("allow_downgrade"):
        raise ValueError(_("a priority of 1000 or more can put older versions back; confirm that's wanted"))
    note = " ".join(str(d.get("explanation") or "").split())[:200]
    return {"packages": packages, "pin": pin, "priority": prio, "explanation": note}


def _pin_text(v, old_lines=None) -> list:
    """A preferences paragraph, keeping the old one's comment lines."""
    out = [l for l in old_lines or [] if l.lstrip().startswith("#")]
    if v["explanation"]:
        out.append(f"Explanation: {v['explanation']}")
    out += [f"Package: {' '.join(v['packages'])}", f"Pin: {v['pin']}", f"Pin-Priority: {v['priority']}"]
    return out


def _replace(path, entry, new_lines) -> str:
    """The file's text with an entry's lines replaced (an empty list deletes it)."""
    lines = _read(path).split("\n")
    end = entry.get("end", entry["line"])
    lines[entry["line"]:end + 1] = new_lines
    text = "\n".join(lines)
    if not new_lines and (_fmt(path) == "deb822" or _is_pref(path)):
        text = re.sub(r"\n{3,}", "\n\n", text).lstrip("\n")
    return text


def _find(path, index, raw):
    """The entry at index, if it still reads as the page saw it."""
    entries = parse(path)
    try:
        e = entries[int(index)]
    except (TypeError, ValueError, IndexError):
        e = None
    if e is None or (raw is not None and e["raw"] != raw):
        raise LookupError(_("the file has changed since the page was loaded; reload and try again"))
    return e


# --- Saving with a check and history ---

def _history_name(path) -> str:
    return f"{datetime.now():%Y%m%d-%H%M%S-%f}__{os.path.basename(path)}"


def _remember(path):
    os.makedirs(HISTORY, mode=0o700, exist_ok=True)
    dest = os.path.join(HISTORY, _history_name(path))
    if os.path.exists(path):
        shutil.copy2(path, dest)
    else:
        open(dest + ".absent", "w").close()
    old = sorted(os.listdir(HISTORY))
    for name in old[:-KEEP_HISTORY]:
        os.remove(os.path.join(HISTORY, name))


def check() -> str:
    """apt's complaint about the sources as they are now, or ""."""
    try:
        r = subprocess.run(["apt-cache", "policy"], capture_output=True, text=True, env=APT_ENV, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)
    # apt only warns about a pin type it doesn't know, and then ignores the rule
    errors = [l for l in (r.stdout + r.stderr).splitlines()
              if l.startswith("E:") or (l.startswith("W:") and "pin type" in l)]
    return "\n".join(errors) or ("" if r.returncode == 0 else r.stderr.strip() or "apt-cache failed")


def _pin_problems(path, text) -> str:
    """Rules apt would skip without a word: one with no Pin, or no priority."""
    out = []
    for r in parse_pins(path, text or ""):
        if not r["packages"]:
            continue    # apt itself refuses a rule with no Package
        what = " ".join(r["packages"])
        if not r["pin"]:
            out.append(_("%(packages)s: no Pin: line, so apt would skip the rule", packages=what))
        elif not isinstance(r["priority"], int) or r["priority"] == 0:
            out.append(_("%(packages)s: Pin-Priority isn't a number other than 0", packages=what))
    return "\n".join(out)


def _write_file(path, text):
    tmp = path + ".tn-tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def commit(path, text):
    """Write a sources file (None removes it), keep the old version in
    HISTORY and put it back if apt can't read the result. RuntimeError with
    apt's message when it couldn't."""
    old = _read(path) if os.path.exists(path) else None
    if old == text:
        return
    if _is_pref(path):
        bad = _pin_problems(path, text)
        if bad and bad != _pin_problems(path, old):
            raise RuntimeError(_("apt can't use that, so the file was left as it was:\n%(problems)s", problems=bad))
    # Only what this change breaks counts: a system whose sources are
    # already broken must still be fixable from the page
    before = set(check().splitlines())
    _remember(path)
    if text is None:
        os.remove(path)
    else:
        if text and not text.endswith("\n"):
            text += "\n"
        _write_file(path, text)
    err = "\n".join(l for l in check().splitlines() if l not in before)
    if err:
        if old is None:
            if os.path.exists(path):
                os.remove(path)
        else:
            _write_file(path, old)
        raise RuntimeError(_("apt can't use that, so the file was left as it was:\n%(problems)s", problems=err))
    _sync_own(path)
    _sync_pin(path)


def _history_path(base) -> str:
    """The file a kept version belongs to: the names of sources files (.list,
    .sources) and preferences files (no extension, or .pref) never overlap."""
    if base == "sources.list":
        return SOURCES_LIST
    if base == "preferences":
        return PREFS
    return os.path.join(SOURCES_DIR if FILE_RE.match(base) else PREFS_DIR, base)


def history() -> list:
    out = []
    try:
        names = sorted(os.listdir(HISTORY), reverse=True)
    except OSError:
        return out
    for n in names:
        m = re.match(r"^(\d{8})-(\d{6})-\d+__(.+?)(\.absent)?$", n)
        if m:
            when = datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
            out.append({"id": n, "time": f"{when:%Y-%m-%d %H:%M:%S}", "absent": bool(m.group(4)),
                        "path": _history_path(m.group(3))})
    return out


# --- Repositories added here (kept in the database for a restore) ---

def _own_paths(name):
    return os.path.join(SOURCES_DIR, f"{OWN}{name}.sources"), os.path.join(KEYRINGS, f"{OWN}{name}")


def _key_file(base):
    return next((p for p in (base + ".asc", base + ".gpg") if os.path.exists(p)), "")


def _sync_own(path):
    """Keep the database's copy of a repository added here in step with its file."""
    name = os.path.basename(path)
    if not (name.startswith(OWN) and name.endswith(".sources")):
        return
    repo = name[len(OWN):-len(".sources")]
    with get_db() as conn:
        if not os.path.exists(path):
            conn.execute("DELETE FROM aptrepos_repos WHERE name = ?", (repo,))
            return
        key = _key_file(_own_paths(repo)[1])
        data = ""
        if key:
            with open(key, "rb") as f:
                data = base64.b64encode(f.read()).decode()
        conn.execute("INSERT INTO aptrepos_repos (name, sources, key_name, key_data) VALUES (?, ?, ?, ?) "
                     "ON CONFLICT(name) DO UPDATE SET sources = excluded.sources, key_name = excluded.key_name, "
                     "key_data = excluded.key_data",
                     (repo, _read(path), os.path.basename(key), data))


def _sync_all_own():
    seen = set()
    for p in glob.glob(os.path.join(SOURCES_DIR, OWN + "*.sources")):
        seen.add(os.path.basename(p)[len(OWN):-len(".sources")])
        _sync_own(p)
    with get_db() as conn:
        for r in conn.execute("SELECT name FROM aptrepos_repos").fetchall():
            if r["name"] not in seen:
                conn.execute("DELETE FROM aptrepos_repos WHERE name = ?", (r["name"],))


def _sync_pin(path):
    """Keep the database's copy of a pinning file made here in step with it."""
    name = os.path.basename(path)
    if os.path.dirname(path) != PREFS_DIR or not name.startswith(OWN_PIN):
        return
    with get_db() as conn:
        if os.path.exists(path):
            conn.execute("INSERT INTO aptrepos_pins (name, text) VALUES (?, ?) "
                         "ON CONFLICT(name) DO UPDATE SET text = excluded.text", (name, _read(path)))
        else:
            conn.execute("DELETE FROM aptrepos_pins WHERE name = ?", (name,))


def _sync_all_pins():
    seen = set()
    for p in _pref_files():
        if os.path.basename(p).startswith(OWN_PIN):
            seen.add(os.path.basename(p))
            _sync_pin(p)
    with get_db() as conn:
        for r in conn.execute("SELECT name FROM aptrepos_pins").fetchall():
            if r["name"] not in seen:
                conn.execute("DELETE FROM aptrepos_pins WHERE name = ?", (r["name"],))


def _fetch_key(url) -> bytes:
    if not re.match(r"^https?://\S+$", url):
        raise ValueError(_("the key's address starts with https:// or http://"))
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ThothNAS"}), timeout=30) as r:
            data = r.read(KEY_MAX + 1)
    except Exception as e:
        raise ValueError(_("couldn't download the key: %(error)s", error=e))
    if len(data) > KEY_MAX:
        raise ValueError(_("that file is too big to be a key"))
    return data


def _key_kind(data) -> str:
    """"asc" for an armored key, "gpg" for a binary one; ValueError otherwise."""
    if b"-----BEGIN PGP PUBLIC KEY BLOCK-----" in data:
        return "asc"
    if data[:1] and data[0] & 0x80:
        return "gpg"
    raise ValueError(_("that isn't an OpenPGP public key (it should start with -----BEGIN PGP PUBLIC KEY "
                       "BLOCK-----)"))


def fingerprints(path) -> list:
    """The fingerprints in a keyring file, when gpg is installed."""
    if not shutil.which("gpg"):
        return []
    with tempfile.TemporaryDirectory() as home:
        r = subprocess.run(["gpg", "--homedir", home, "--batch", "--with-colons", "--show-keys", path],
                           capture_output=True, text=True, timeout=30)
    out, prev = [], ""
    for line in r.stdout.splitlines():
        f = line.split(":")
        if f[0] == "fpr" and prev == "pub" and len(f) > 9:
            out.append(f[9])
        prev = f[0]
    return out


def add_repo(d) -> dict:
    name = str(d.get("name") or "").strip().lower()
    if not NAME_RE.match(name):
        raise ValueError(_("give the repository a short name: lower-case letters, numbers and dashes"))
    path, key_base = _own_paths(name)
    if os.path.exists(path):
        raise ValueError(_("there is already a repository named %(name)s", name=name))
    v = _clean({**d, "signed_by": d.get("signed_by") or ""}, "deb822")
    key_text, key_url = str(d.get("key_text") or "").strip(), str(d.get("key_url") or "").strip()
    data = key_text.encode() if key_text else _fetch_key(key_url) if key_url else None
    key_path = ""
    if data:
        kind = _key_kind(data)
        os.makedirs(KEYRINGS, mode=0o755, exist_ok=True)
        key_path = f"{key_base}.{kind}"
        with open(key_path, "wb") as f:
            f.write(data)
        os.chmod(key_path, 0o644)
        v["signed_by"] = key_path
    text = "# Added on the ThothNAS Repositories page\n" + "\n".join(_stanza_text(v)) + "\n"
    try:
        commit(path, text)
    except RuntimeError:
        if key_path:
            os.remove(key_path)
        raise
    return {"path": path, "fingerprints": fingerprints(key_path) if key_path else []}


def remove_own_key(path):
    name = os.path.basename(path)
    if name.startswith(OWN) and name.endswith(".sources"):
        for p in glob.glob(_own_paths(name[len(OWN):-len(".sources")])[1] + ".*"):
            os.remove(p)


# --- State ---

def _keyrings() -> list:
    out = []
    for pattern in (KEYRINGS + "/*", "/usr/share/keyrings/*", "/etc/apt/trusted.gpg.d/*"):
        out += [p for p in sorted(glob.glob(pattern)) if re.search(r"\.(gpg|asc|pgp)$", p)]
    return out


def _os() -> dict:
    out = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                k, _x, v = line.strip().partition("=")
                out[k] = v.strip('"')
    except OSError:
        pass
    return {"id": out.get("ID", ""), "codename": out.get("VERSION_CODENAME", ""), "name": out.get("PRETTY_NAME", "")}


@aptrepos_bp.route("/")
@login_required
def index():
    return render_template("aptrepos/index.html")


@aptrepos_bp.route("/api/state")
@login_required
def state():
    _sync_all_own()
    files = []
    for p in _files():
        name = os.path.basename(p)
        files.append({"path": p, "name": name, "format": _fmt(p), "own": name.startswith(OWN),
                      "managed": MANAGED.get(name, ""), "entries": parse(p)})
    return jsonify({"files": files, "os": _os(), "keyrings": _keyrings(), "history": history()[:20],
                    "legacy_keyring": os.path.exists("/etc/apt/trusted.gpg")})


def _fail(e, status=400):
    return jsonify({"error": str(e)}), status


def _guarded(fn):
    try:
        return fn()
    except LookupError as e:
        return _fail(e, 409)
    except (ValueError, RuntimeError) as e:
        return _fail(e)


@aptrepos_bp.route("/api/file")
@login_required
def get_file():
    try:
        path = _any_path(request.args.get("path"))
    except ValueError as e:
        return _fail(e)
    if not os.path.exists(path):
        return _fail(_("no such file"), 404)
    return jsonify({"path": path, "text": _read(path)})


@aptrepos_bp.route("/api/file", methods=["PUT"])
@login_required
def put_file():
    d = request.get_json(silent=True) or {}

    def go():
        path = _any_path(d.get("path"))
        if d.get("new") and os.path.exists(path):
            raise ValueError(_("a file with that name already exists"))
        if not d.get("new") and d.get("old") is not None and _read(path) != d["old"]:
            raise LookupError(_("the file has changed since it was opened; open it again"))
        commit(path, str(d.get("text") or ""))
        return jsonify({"ok": True})
    return _guarded(go)


@aptrepos_bp.route("/api/file", methods=["DELETE"])
@login_required
def delete_file():
    def go():
        path = _any_path(request.args.get("path"))
        if path == SOURCES_LIST:
            commit(path, "")    # apt and the installer expect it to be there
        elif not os.path.exists(path):
            raise ValueError(_("no such file"))
        else:
            commit(path, None)
            remove_own_key(path)
            _sync_own(path)
        return jsonify({"ok": True})
    return _guarded(go)


@aptrepos_bp.route("/api/entry", methods=["PUT", "DELETE"])
@login_required
def change_entry():
    d = request.get_json(silent=True) or {}

    def go():
        path = _path(d.get("path"))
        e = _find(path, d.get("index"), d.get("raw"))
        lines = e["raw"].split("\n")
        if request.method == "DELETE":
            new = []
        elif d.get("only_enabled") is not None:
            # Turning an entry on or off keeps everything else exactly as it was
            on = bool(d["only_enabled"])
            if _fmt(path) == "line":
                m = LINE_RE.match(e["raw"])
                body = e["raw"][m.end("off"):] if m.group("off") else e["raw"]
                new = [body if on else "# " + body]
            else:
                new = _stanza_text({**e, "enabled": on}, lines, keep_inline_key=e["signed_by_inline"])
        else:
            v = _clean(d, _fmt(path))
            if _fmt(path) == "line":
                m = LINE_RE.match(e["raw"])
                new = [_line_text(v, {"opts": m.group("opts"), "comment": m.group("comment")})]
            else:
                new = _stanza_text(v, lines, keep_inline_key=e["signed_by_inline"] and not v["signed_by"])
        commit(path, _replace(path, e, new))
        return jsonify({"ok": True})
    return _guarded(go)


@aptrepos_bp.route("/api/entry", methods=["POST"])
@login_required
def add_entry():
    """A new entry at the end of an existing file."""
    d = request.get_json(silent=True) or {}

    def go():
        path = _path(d.get("path"))
        v = _clean(d, _fmt(path))
        text = _read(path).rstrip("\n")
        if _fmt(path) == "line":
            text += "\n" + _line_text(v)
        else:
            text += ("\n\n" if text else "") + "\n".join(_stanza_text(v))
        commit(path, text.lstrip("\n"))
        return jsonify({"ok": True})
    return _guarded(go)


@aptrepos_bp.route("/api/repos", methods=["POST"])
@login_required
def post_repo():
    return _guarded(lambda: jsonify({"ok": True, **add_repo(request.get_json(silent=True) or {})}))


@aptrepos_bp.route("/api/replace-uri", methods=["POST"])
@login_required
def replace_uri():
    """Point every entry using one address at another, in every file."""
    d = request.get_json(silent=True) or {}
    old, new = str(d.get("old") or "").strip(), str(d.get("new") or "").strip()
    if not URI_RE.match(old) or not URI_RE.match(new):
        return _fail(_("enter the new address, such as http://nas.local:8070/debian"))
    if old.rstrip("/") == new.rstrip("/"):
        return _fail(_("that's the address already in use"))
    changed = []
    for path in _files():
        text = _read(path)
        out = text
        for e in reversed(parse(path, text)):
            if not any(u.rstrip("/") == old.rstrip("/") for u in e["uris"]):
                continue
            uris = [new if u.rstrip("/") == old.rstrip("/") else u for u in e["uris"]]
            lines = e["raw"].split("\n")
            if _fmt(path) == "line":
                m = LINE_RE.match(e["raw"])
                rep = [e["raw"][:m.start("uri")] + uris[0] + e["raw"][m.end("uri"):]]
            else:
                rep = [re.sub(r"^(\s*URIs\s*:).*$", lambda mm: f"{mm.group(1)} {' '.join(uris)}", l, flags=re.I)
                       for l in lines]
            ls = out.split("\n")
            ls[e["line"]:e.get("end", e["line"]) + 1] = rep
            out = "\n".join(ls)
        if out != text:
            try:
                commit(path, out)
            except RuntimeError as e:
                return _fail(_("%(path)s: %(error)s", path=path, error=e))
            changed.append(path)
    if not changed:
        return _fail(_("no entry uses that address"), 404)
    return jsonify({"ok": True, "changed": changed})


@aptrepos_bp.route("/api/history/restore", methods=["POST"])
@login_required
def restore_history():
    hid = str((request.get_json(silent=True) or {}).get("id") or "")
    item = next((h for h in history() if h["id"] == hid), None)
    if not item:
        return _fail(_("that version is no longer kept"), 404)

    def go():
        text = None if item["absent"] else _read(os.path.join(HISTORY, hid))
        if text is None and not os.path.exists(item["path"]):
            raise ValueError(_("the file is already gone"))
        commit(item["path"], text)
        return jsonify({"ok": True})
    return _guarded(go)


@aptrepos_bp.route("/api/history/<hid>")
@login_required
def show_history(hid):
    item = next((h for h in history() if h["id"] == hid), None)
    if not item:
        return _fail(_("that version is no longer kept"), 404)
    return jsonify({**item, "text": "" if item["absent"] else _read(os.path.join(HISTORY, hid)),
                    "now": _read(item["path"])})


@aptrepos_bp.route("/api/update", methods=["POST"])
@login_required
def apt_update():
    """apt update, to see that every repository answers."""
    return task_response(start_task("apt update", _apt_update))


# ThothNAS's own repository. The package installs its sources file and key,
# and keeps a copy of the key with its code: a package built without the
# repository (the hardware tests' builds) takes the key away when it replaces
# one built with it, but dpkg keeps the sources file (a conffile), so apt can
# no longer check that repository and stops offering ThothNAS's updates.
OWN_SOURCES = os.path.join(SOURCES_DIR, "thothnas.sources")
OWN_KEYRING = "/usr/share/keyrings/thothnas-archive-keyring.gpg"
BUNDLED_KEYRING = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "thothnas-archive-keyring.gpg")


def repair_own_key() -> str:
    """Put back the key of ThothNAS's repository when its sources file is
    there and names it but it's gone. Returns what was done, or ""."""
    try:
        if os.path.exists(OWN_KEYRING) or not os.path.isfile(BUNDLED_KEYRING):
            return ""
        with open(OWN_SOURCES) as f:
            if OWN_KEYRING not in f.read():
                return ""
        with open(BUNDLED_KEYRING, "rb") as f:
            key = f.read()
        os.makedirs(os.path.dirname(OWN_KEYRING), exist_ok=True)
        tmp = OWN_KEYRING + ".tmp"
        with open(tmp, "wb") as f:
            os.fchmod(f.fileno(), 0o644)
            f.write(key)
        os.replace(tmp, OWN_KEYRING)
    except FileNotFoundError:
        return ""
    except OSError as e:
        return f"The key of ThothNAS's own repository is missing and couldn't be put back: {e}\n"
    return "Put back the key of ThothNAS's own repository, which was missing.\n"


def _apt_update(task) -> int:
    task.write(repair_own_key())
    return run_command(task, ["apt-get", "-o", "DPkg::Lock::Timeout=300", "update"], env=APT_ENV, timeout=900)


LISTS = "/var/lib/apt/lists"


def _clear_lists(task) -> int:
    """Delete apt's downloaded package lists. apt's own lock is held
    meanwhile (and kept), so an apt run can't start reading half of them."""
    try:
        fd = os.open(os.path.join(LISTS, "lock"), os.O_RDWR | os.O_CREAT, 0o640)
    except OSError as e:
        task.write(f"{e}\n")
        return 1
    try:
        for _ in range(60):
            try:
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                time.sleep(5)
        else:
            task.write("apt is busy (another update or install is running). Try again when it has finished.\n")
            return 1
        n = 0
        for name in os.listdir(LISTS):
            if name == "lock":
                continue
            p = os.path.join(LISTS, name)
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
            n += 1
        os.makedirs(os.path.join(LISTS, "partial"), mode=0o700, exist_ok=True)
        task.write(f"Removed {n} files.\n")
        return 0
    finally:
        os.close(fd)


def clean(task) -> int:
    """Start apt afresh: drop the downloaded packages, dpkg's list of
    available packages and every package list, then fetch the lists again.
    Clears up apt after a repository changed or was left half-downloaded."""
    steps = [
        ("Removing downloaded package files", lambda: run_command(task, ["apt-get", "clean"], env=APT_ENV, timeout=300)),
        ("Clearing dpkg's list of available packages",
         lambda: run_command(task, ["dpkg", "--clear-avail"], env=APT_ENV, timeout=300)),
        ("Removing the package lists", lambda: _clear_lists(task)),
        ("Fetching the package lists again", lambda: _apt_update(task)),
    ]
    for i, (what, step) in enumerate(steps, 1):
        task.write(f"{'' if i == 1 else chr(10)}{i}. {what}...\n")
        rc = step()
        if rc:
            if i == len(steps):
                task.write("\napt could not fetch every package list. Fix or turn off the repository named above, "
                           "then press Check.\n")
            return rc
    return 0


@aptrepos_bp.route("/api/clean", methods=["POST"])
@login_required
def apt_clean():
    return task_response(start_task("Clean up apt", clean))


# --- Pinning ---

def _policy(*args) -> str:
    r = subprocess.run(["apt-cache", "policy", *args], capture_output=True, text=True, env=APT_ENV, timeout=120)
    return r.stdout + r.stderr


def pin_sources(text=None) -> list:
    """Each repository apt knows, from apt-cache policy, with the Pin line that
    names it and its priority now. Its parts (main, contrib...) and
    architectures are one repository here, as a pin names the release."""
    text = _policy() if text is None else text
    out, seen, cur = [], {}, None
    for line in text.splitlines():
        m = re.match(r"^\s*(-?\d+)\s+(\S+)\s+(\S+)?.*$", line)
        if m and not line.lstrip().startswith(("release", "origin")):
            cur = None
            if m.group(2).startswith("/"):
                continue    # dpkg's status file: what is installed
            cur = {"uri": m.group(2), "dist": (m.group(3) or "").split("/")[0], "priority": int(m.group(1)),
                   "release": {}, "origin": ""}
            out.append(cur)
        elif cur is not None and line.strip().startswith("release "):
            for part in line.strip()[len("release "):].split(","):
                k, _, v = part.partition("=")
                cur["release"][k.strip()] = v.strip()
        elif cur is not None and line.strip().startswith("origin "):
            cur["origin"] = line.strip()[len("origin "):].strip()
        elif line.startswith("Pinned packages:"):
            break
    result = []
    for c in out:
        rel = c["release"]
        o, n, a = rel.get("o", ""), rel.get("n", ""), rel.get("a", "")
        if o and (n or a) and not re.search(r"[,\s]", o + n + a):
            pin = f"release o={o},{'n=' + n if n else 'a=' + a}"
        elif c["origin"]:
            pin = f"origin {c['origin']}"
        else:
            continue
        if pin in seen:
            seen[pin]["priority"] = max(seen[pin]["priority"], c["priority"])
            continue
        label = rel.get("l") or o or c["origin"]
        item = {"pin": pin, "label": f"{label} {n or a or c['dist']}".strip(), "uri": c["uri"],
                "host": c["origin"], "priority": c["priority"]}
        seen[pin] = item
        result.append(item)
    return result


@aptrepos_bp.route("/api/pins")
@login_required
def pins_state():
    _sync_all_pins()
    files = []
    for p in _pref_files():
        name = os.path.basename(p)
        files.append({"path": p, "name": name, "own": name.startswith(OWN_PIN),
                      "managed": MANAGED_PINS.get(name, ""), "rules": parse_pins(p)})
    try:
        sources = pin_sources()
    except (OSError, subprocess.TimeoutExpired):
        sources = []
    return jsonify({"files": files, "sources": sources})


def _find_pin(path, index, raw):
    try:
        e = parse_pins(path)[int(index)]
    except (TypeError, ValueError, IndexError):
        e = None
    if e is None or (raw is not None and e["raw"] != raw):
        raise LookupError(_("the file has changed since the page was loaded; reload and try again"))
    return e


@aptrepos_bp.route("/api/pin", methods=["POST"])
@login_required
def add_pin():
    """A new rule: at the end of a file named, or in thothnas-pin-<name>."""
    d = request.get_json(silent=True) or {}

    def go():
        v = _clean_pin(d)
        if d.get("path"):
            path = _pref_path(d["path"])
        else:
            name = str(d.get("name") or "").strip().lower()
            if not NAME_RE.match(name):
                raise ValueError(_("give the rule a short name: lower-case letters, numbers and dashes"))
            path = os.path.join(PREFS_DIR, OWN_PIN + name)
        os.makedirs(PREFS_DIR, mode=0o755, exist_ok=True)
        text, rule = _read(path).strip("\n"), "\n".join(_pin_text(v))
        if text:
            text += "\n\n" + rule
        elif os.path.basename(path).startswith(OWN_PIN):
            text = "# Added on the ThothNAS Repositories page\n" + rule
        else:
            text = rule
        commit(path, text)
        return jsonify({"ok": True, "path": path})
    return _guarded(go)


@aptrepos_bp.route("/api/pin", methods=["PUT", "DELETE"])
@login_required
def change_pin():
    d = request.get_json(silent=True) or {}

    def go():
        path = _pref_path(d.get("path"))
        e = _find_pin(path, d.get("index"), d.get("raw"))
        new = [] if request.method == "DELETE" else _pin_text(_clean_pin(d), e["raw"].split("\n"))
        text = _replace(path, e, new)
        # A file of ours left with nothing but its heading goes
        if (not parse_pins(path, text) and os.path.basename(path).startswith(OWN_PIN)
                and all(not l.strip() or l.lstrip().startswith("#") for l in text.split("\n"))):
            text = None
        commit(path, text)
        return jsonify({"ok": True})
    return _guarded(go)


@aptrepos_bp.route("/api/policy")
@login_required
def package_policy():
    """Which version of a package apt would install, and from where."""
    name = str(request.args.get("package") or "").strip().lower()
    if not PACKAGE_RE.match(name):
        return _fail(_("enter a package name, such as zfsutils-linux"))
    try:
        text = _policy(name)
    except (OSError, subprocess.TimeoutExpired) as e:
        return _fail(e, 500)
    if not text.strip():
        return _fail(_("apt doesn't know a package named %(name)s", name=name), 404)
    return jsonify({"package": name, "text": text})


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    """Write the repositories and pinning rules added here again, with the keys."""
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM aptrepos_repos ORDER BY name")]
    rc = 0
    for r in rows:
        if not NAME_RE.match(r["name"]):
            continue
        path, key_base = _own_paths(r["name"])
        if r["key_data"] and re.match(rf"^{re.escape(OWN + r['name'])}\.(asc|gpg)$", r["key_name"] or ""):
            os.makedirs(KEYRINGS, mode=0o755, exist_ok=True)
            with open(os.path.join(KEYRINGS, r["key_name"]), "wb") as f:
                f.write(base64.b64decode(r["key_data"]))
        try:
            commit(path, r["sources"])
            write(f"Repository {r['name']} written.\n")
        except RuntimeError as e:
            write(f"Repository {r['name']}: {e}\n")
            rc = 1
    with get_db() as conn:
        pins = [dict(r) for r in conn.execute("SELECT * FROM aptrepos_pins ORDER BY name")]
    for r in pins:
        if not (r["name"].startswith(OWN_PIN) and PREF_RE.match(r["name"])):
            continue
        os.makedirs(PREFS_DIR, mode=0o755, exist_ok=True)
        try:
            commit(os.path.join(PREFS_DIR, r["name"]), r["text"])
            write(f"Pinning rules {r['name']} written.\n")
        except RuntimeError as e:
            write(f"Pinning rules {r['name']}: {e}\n")
            rc = 1
    return rc


register_apply("aptrepos", restore_apply, "services")
