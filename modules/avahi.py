#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Network › Network discovery: Avahi, which lets other machines find the NAS
as name.local and tells them what it offers (mDNS and DNS-SD, Apple's Bonjour).

avahi-daemon.conf is shared with the package and the administrator: only the
settings on the page are changed in it, line by line. Announcements are files
of their own in SERVICES_DIR (thothnas-*.service); others there are left
alone. The built-in ones follow the service they announce (its port, whether
it runs), which a thread checks. Samba announces itself through Avahi."""

import glob
import html
import logging
import os
import re
import threading
import time
import unicodedata

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from config import load_config
from db import get_db, get_settings, save_row
from features import Feature, guard_blueprint, is_installed, register
from i18n import N_, gettext as _
from modules import ssh, svc
from restore import WriteTask, register_apply
from tasks import start_task, task_response

logger = logging.getLogger(__name__)
avahi_bp = Blueprint("avahi", __name__)

SERVICE = "avahi-daemon"
SOCKET = "avahi-daemon.socket"
CONF = "/etc/avahi/avahi-daemon.conf"
SERVICES_DIR = "/etc/avahi/services"
OURS = "thothnas-"
PREFIX = "avahi_"
FLAGS = ("enabled", "ipv6", "reflector", "web", "ssh", "sftp", "nfs")
WATCH_SECONDS = 60
# DNS-SD: up to 15 letters, digits and hyphens, with a letter among them
TYPE_RE = re.compile(r"^_(?=[0-9-]*[A-Za-z])[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?\._(?:tcp|udp)$")
TXT_RE = re.compile(r"^[ -<>-~]+(=.*)?$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_started = False

register(Feature(
    id="avahi", name=N_("Network discovery"), section=N_("Network"), icon="fa fa-tower-broadcast",
    description=N_("Lets other machines find this NAS by name (name.local) and see what it offers, "
                   "as Macs, iPhones and Linux desktops do (Avahi, also known as Bonjour or mDNS)."),
    packages=["avahi-daemon"],
    services=[SERVICE],
    install_recommends=False,
))
guard_blueprint(avahi_bp, "avahi")


# --- avahi-daemon.conf ---

def _read_conf() -> str:
    try:
        with open(CONF) as f:
            return f.read()
    except OSError:
        return ""


def _lines(text, section):
    """(index, line) of the lines in [section]."""
    inside = False
    for i, line in enumerate(text.split("\n")):
        if line.strip().startswith("["):
            inside = line.strip() == f"[{section}]"
        elif inside:
            yield i, line


def get_option(text, section, key) -> str:
    """The value set for key, or "" when it's left out or commented."""
    for _i, line in _lines(text, section):
        k, sep, v = line.partition("=")
        if sep and k.strip() == key:
            return v.strip()
    return ""


def set_option(text, section, key, value) -> str:
    """text with key set in [section], or commented out when value is None.
    Everything else stays as it is."""
    lines = text.split("\n")
    where = [i for i, line in _lines(text, section) if re.match(rf"\s*{re.escape(key)}\s*=", line)]
    if value is None:
        for i in where:
            lines[i] = "#" + lines[i]
        return "\n".join(lines)
    if not where:
        # In place of the package's commented example, if it has one
        where = [i for i, line in _lines(text, section) if re.match(rf"\s*#\s*{re.escape(key)}\s*=", line)]
    if where:
        lines[where[0]] = f"{key}={value}"
        for i in reversed(where[1:]):
            if not lines[i].lstrip().startswith("#"):
                del lines[i]
        return "\n".join(lines)
    header = next((i for i, line in enumerate(lines) if line.strip() == f"[{section}]"), None)
    if header is None:
        return text.rstrip("\n") + f"\n\n[{section}]\n{key}={value}\n"
    lines.insert(header + 1, f"{key}={value}")
    return "\n".join(lines)


def _settings() -> dict:
    """What was saved here, and until then what the system has."""
    text = _read_conf()
    defaults = dict.fromkeys(FLAGS, "0")
    # Avahi's own default for IPv6 is on
    defaults["ipv6"] = "0" if get_option(text, "server", "use-ipv6") == "no" else "1"
    defaults["reflector"] = "1" if get_option(text, "reflector", "enable-reflector") == "yes" else "0"
    saved = get_settings(PREFIX)
    if "enabled" not in saved:
        defaults["enabled"] = "1" if svc.active(SERVICE) else "0"
    return {k: saved.get(k, v) for k, v in defaults.items()}


def _listen() -> str:
    """The interfaces chosen, by name: here (the Network page), or in the file
    by hand while nothing was chosen here."""
    if "listen" in get_settings(PREFIX):
        return " ".join(svc.listen_names(PREFIX))
    return " ".join(get_option(_read_conf(), "server", "allow-interfaces").replace(",", " ").split())


def _conf(text, s) -> str:
    text = set_option(text, "server", "use-ipv6", "yes" if s["ipv6"] == "1" else "no")
    text = set_option(text, "reflector", "enable-reflector", "yes" if s["reflector"] == "1" else "no")
    if "listen" in get_settings(PREFIX):
        text = set_option(text, "server", "allow-interfaces", ",".join(svc.listen_names(PREFIX)) or None)
    return text


# --- Announcements ---

def _web() -> list:
    cfg = load_config()
    return [("%h", "_https._tcp" if cfg.use_https else "_http._tcp", cfg.port, [f"path={cfg.basepath}/"])]


def _ssh() -> list:
    if not (svc.active(ssh.SERVICE) or svc.active("ssh.socket")):
        return []
    return [("%h", "_ssh._tcp", int(p), []) for p in ssh.ports()[:1]]


def _sftp() -> list:
    if not svc.active("thothnas-sftp"):
        return []
    return [("%h", "_sftp-ssh._tcp", int(svc.settings("sftp_", {"port": "222"})["port"]), [])]


def _nfs() -> list:
    """One for each exported folder: NFS clients open the path in the record."""
    if not svc.active("nfs-server"):
        return []
    with get_db() as conn:
        paths = [r["path"] for r in conn.execute("SELECT DISTINCT path FROM nfs_exports WHERE enabled = 1 ORDER BY path")]
    out, used = [], set()
    for p in paths:
        # A name is 63 bytes at most, with the host name in it
        base = name = (os.path.basename(p.rstrip("/")) or "/").encode()[:28].decode(errors="ignore")
        n = 1
        while name in used:
            n += 1
            name = f"{base} {n}"
        used.add(name)
        if len(f"path={p}".encode()) <= 255 and not CONTROL_RE.search(p):
            out.append((f"%h: {name}", "_nfs._tcp", 2049, [f"path={p}"]))
    return out


# id -> (label, what to announce now: [(name, type, port, TXT records)])
BUILTIN = {"web": (N_("ThothNAS web page"), _web), "ssh": (N_("SSH"), _ssh), "sftp": (N_("SFTP"), _sftp),
           "nfs": (N_("NFS folders"), _nfs)}


def service_xml(entries) -> str:
    out = ['<?xml version="1.0" standalone="no"?>', '<!DOCTYPE service-group SYSTEM "avahi-service.dtd">',
           "<!-- Written by ThothNAS (Network discovery); changes are overwritten -->", "<service-group>"]
    name = entries[0][0]
    out.append(f'  <name replace-wildcards="yes">{html.escape(name, quote=False)}</name>')
    for _name, kind, port, txt in entries:
        out += ["  <service>", f"    <type>{html.escape(kind, quote=False)}</type>", f"    <port>{int(port)}</port>"]
        out += [f"    <txt-record>{html.escape(t, quote=False)}</txt-record>" for t in txt]
        out.append("  </service>")
    return "\n".join(out + ["</service-group>"]) + "\n"


def _rows() -> list:
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM avahi_services ORDER BY name COLLATE NOCASE, id")]


def _own_files(rows) -> dict:
    """{row id: file name}, after the announcement's name, so a listing of
    SERVICES_DIR says what each is for. Names alike get the id too."""
    out, used = {}, set()
    for r in sorted(rows, key=lambda r: r["id"]):
        plain = unicodedata.normalize("NFKD", r["name"].replace("%h", " ")).encode("ascii", "ignore").decode()
        # A name without any Latin letters or digits leaves nothing to use
        name = re.sub(r"[^a-z0-9]+", "-", plain.lower()).strip("-") or str(r["id"])
        while name in used:
            name += f"-{r['id']}"
        used.add(name)
        out[r["id"]] = f"{OURS}own-{name}.service"
    return out


def _wanted(s) -> dict:
    """{file name: content} of the announcements to make now."""
    files = {}
    for key, (_label, entries) in BUILTIN.items():
        if s[key] == "1":
            for n, e in enumerate(entries()):
                files[f"{OURS}{key}{f'-{n + 1}' if n else ''}.service"] = service_xml([e])
    rows = _rows()
    names = _own_files(rows)
    for r in rows:
        if r["enabled"]:
            files[names[r["id"]]] = service_xml(
                [(r["name"], r["type"], r["port"], (r["txt"] or "").splitlines())])
    return files


def _present() -> dict:
    out = {}
    for path in glob.glob(os.path.join(SERVICES_DIR, f"{OURS}*.service")):
        try:
            with open(path) as f:
                out[os.path.basename(path)] = f.read()
        except (OSError, UnicodeDecodeError):
            out[os.path.basename(path)] = ""
    return out


def _others() -> list:
    """Announcements made by hand or by other packages."""
    return sorted(n for n in (os.path.basename(p) for p in glob.glob(os.path.join(SERVICES_DIR, "*.service")))
                  if not n.startswith(OURS))


def write_services(s=None) -> bool:
    """Bring our files in SERVICES_DIR up to date; whether any changed."""
    want, have = _wanted(s or _settings()), _present()
    changed = False
    for name in have.keys() - want.keys():
        os.remove(os.path.join(SERVICES_DIR, name))
        changed = True
    for name, text in want.items():
        changed = svc.write_file(os.path.join(SERVICES_DIR, name), text, makedirs=True) or changed
    return changed


def announce(task) -> int:
    """Only the announcements, which Avahi reads again without a restart."""
    if write_services() and svc.active(SERVICE):
        return svc.systemctl("reload", SERVICE, write=task.write)
    return 0


def apply(task) -> int:
    s, text = _settings(), _read_conf()
    new = _conf(text, s)
    changed = new != text and svc.write_file(CONF, new, makedirs=True)
    write_services(s)
    if s["enabled"] != "1":
        # With the socket, or the next program that asks starts it again
        rc = svc.systemctl("disable", "--now", SOCKET, SERVICE, write=task.write)
        task.write("Network discovery is off.\n")
        return rc
    svc.systemctl("enable", SOCKET, write=task.write)
    return svc.apply(SERVICE, True, task.write, "restart" if changed or not svc.active(SERVICE) else "reload")


def _check(tried):
    """Rewrite the built-in announcements when a service's port or state
    changed. Only once per change, so one that can't be written isn't tried
    every minute."""
    if "enabled" not in get_settings(PREFIX) or not is_installed("avahi"):
        return
    s = _settings()
    want = _wanted(s)
    if s["enabled"] != "1" or want == _present() or want == tried.get("last"):
        return
    tried["last"] = want
    start_task("Network discovery: announcements", announce)


def _watch():
    tried = {}
    while True:
        time.sleep(WATCH_SECONDS)
        try:
            _check(tried)
        except Exception:
            logger.exception("checking the mDNS announcements failed")


def start_watcher():
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_watch, name="avahi-watch", daemon=True).start()


# --- Routes ---

@avahi_bp.route("/")
@login_required
def index():
    return render_template("avahi/index.html")


@avahi_bp.route("/api/state")
@login_required
def state():
    s, active = _settings(), svc.active(SERVICE)
    builtin = []
    for key, (label, entries) in BUILTIN.items():
        now = entries()
        builtin.append({"id": key, "label": _(label), "on": s[key] == "1", "running": bool(now),
                        "type": now[0][1] if now else "", "port": now[0][2] if now else None})
    return jsonify({"settings": s, "active": active, "name": f"{os.uname().nodename.split('.')[0]}.local",
                    "listen": _listen(), "builtin": builtin, "services": _rows(), "others": _others(),
                    "samba": svc.active("smbd")})


@avahi_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    s = _settings()
    svc.save_settings(PREFIX, {k: svc.flag(d[k]) if k in d else s[k] == "1" for k in FLAGS})
    return task_response(start_task("Network discovery", apply))


def _values(d, row_id=None) -> dict:
    v = {"name": str(d.get("name") or "").strip(), "type": str(d.get("type") or "").strip(),
         "txt": "\n".join(t.strip() for t in str(d.get("txt") or "").splitlines() if t.strip()),
         "enabled": 1 if svc.flag(d.get("enabled", True)) else 0, "comment": str(d.get("comment") or "").strip()}
    try:
        v["port"] = int(d.get("port"))
    except (TypeError, ValueError):
        raise ValueError(_("the port is a number"))
    if not v["name"] or CONTROL_RE.search(v["name"]) or len(v["name"].encode()) > 63:
        raise ValueError(_("enter a name of up to 63 characters"))
    if not TYPE_RE.match(v["type"]):
        raise ValueError(_("the type looks like _http._tcp"))
    if not 1 <= v["port"] <= 65535:
        raise ValueError(_("the port must be 1 to 65535"))
    for t in v["txt"].splitlines():
        if len(t.encode()) > 255 or CONTROL_RE.search(t) or not TXT_RE.match(t):
            raise ValueError(_("each detail is one line such as path=/admin, up to 255 characters"))
    if CONTROL_RE.search(v["comment"]):
        raise ValueError(_("the comment is one line"))
    if v["type"].lower() in ("_smb._tcp", "_adisk._tcp") and svc.active("smbd"):
        raise ValueError(_("Samba already announces its shares itself"))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM avahi_services WHERE name = ? COLLATE NOCASE AND type = ? COLLATE NOCASE "
                        "AND id != ?", (v["name"], v["type"], row_id or 0)).fetchone():
            raise ValueError(_("there is already an announcement with this name and type"))
    return v


def _announce_now():
    out = []
    if announce(WriteTask(out.append)):
        return jsonify({"error": _("saved, but Avahi didn't take it: %(error)s", error="".join(out).strip())}), 500
    return jsonify({"ok": True})


@avahi_bp.route("/api/services", methods=["POST"])
@avahi_bp.route("/api/services/<int:row_id>", methods=["PUT"])
@login_required
def save_service(row_id=None):
    try:
        v = _values(request.get_json(silent=True) or {}, row_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("avahi_services", row_id, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    return _announce_now()


@avahi_bp.route("/api/services/<int:row_id>", methods=["DELETE"])
@login_required
def delete_service(row_id):
    with get_db() as conn:
        conn.execute("DELETE FROM avahi_services WHERE id = ?", (row_id,))
    return _announce_now()


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    # Never set here, it stays as the package set it up
    return apply(WriteTask(write)) if get_settings(PREFIX) else announce(WriteTask(write))


register_apply("avahi", restore_apply, "services", feature="avahi")
svc.register_listener("avahi", "Avahi (name.local)", "avahi", PREFIX, apply, units=[SERVICE])
