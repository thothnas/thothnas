#!/usr/bin/env python3
"""Share links: download links to files and folders for people without a
ThothNAS login, optionally with a password, an expiry date and a maximum
number of downloads.

The links are served by bin/tn-share-server (thothnas-share.service) on its
own port, never by this web interface. It only reads the export written
here (EXPORT_FILE), which holds the links that are currently valid; it
counts downloads in STATE_FILE.

Only files and folders in data locations can be shared, never the system.
Regular users (auth.py) see only their own links, may share only what they
can read themselves, and their links are served with their permissions
(the export's creds), so a link stops working where they lose access.
Each link is exported with root "/" and its full real path, so the server
opens every path component without following symlinks: a folder replaced by
a symlink later can't lead a link anywhere else.
"""

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import stat
import threading
import time

from flask import Blueprint, jsonify, request, session

from auth import admin_required, for_users, is_admin, login_required
from modules.asuser import as_user, creds_for
from restore import register_apply
from config import load_config
from db import get_db
from i18n import gettext as _
from modules import svc
from modules.filetools import SYSTEM_DIRS
from tasks import start_task, task_response

logger = logging.getLogger(__name__)
sharelinks_bp = for_users(Blueprint("sharelinks", __name__))

SERVICE = "thothnas-share"
SHARE_DIR = "/var/lib/thothnas-share"
EXPORT_FILE = f"{SHARE_DIR}/links.json"
STATE_FILE = f"{SHARE_DIR}/state.json"
PREFIX = "sharelinks_"
DEFAULTS = {"enabled": "0", "port": "8095", "tls": "none", "cert": "", "key": "", "url": "", "showhidden": "0"}
TLS_MODES = ("none", "thothnas", "custom")
# Where shareable data lives (the folders themselves can't be shared)
DATA_ROOTS = ("/srv", "/mnt", "/media", "/home", "/export")
PBKDF2_ITERATIONS = 600000
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def hash_password(password: str) -> str:
    """The format tn-share-server's check_password() verifies."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def shareable(path) -> str:
    """Why path can't be shared, or "" when it can."""
    real = os.path.realpath(path)
    if not any(real.startswith(r + "/") for r in DATA_ROOTS) or any(
            real == d or real.startswith(d + "/") for d in SYSTEM_DIRS):
        return _("only files and folders in %(folders)s can be shared", folders=", ".join(DATA_ROOTS))
    if real in DATA_ROOTS or os.path.dirname(real) == "/home":
        return _("share a folder inside it instead")
    if not (os.path.isfile(real) or os.path.isdir(real)):
        return _("only files and folders can be shared")
    return ""


def _settings():
    return svc.settings(PREFIX, DEFAULTS)


def _tls(s):
    if s["tls"] == "thothnas":
        c = load_config()
        return {"cert": c.ssl_cert, "key": c.ssl_key} if c.ssl_cert and c.ssl_key else None
    if s["tls"] == "custom" and s["cert"] and s["key"]:
        return {"cert": s["cert"], "key": s["key"]}
    return None


def base_url(s=None) -> str:
    s = s or _settings()
    if s["url"]:
        return s["url"].rstrip("/")
    tls = _tls(s) is not None
    port = int(s["port"])
    host = socket.getfqdn() or socket.gethostname()
    return f"{'https' if tls else 'http'}://{host}{'' if port == (443 if tls else 80) else f':{port}'}"


def _state():
    try:
        with open(STATE_FILE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _creator_creds(creator):
    """None (root's view) for an administrator's link, the user's ids for a
    regular user's, False when the account is gone."""
    if is_admin(creator):
        return None
    try:
        c = creds_for(creator)
    except KeyError:
        return False
    return {"uid": c.uid, "gids": list(c.gids)}


def _export_link(row):
    """The exported entry, or None when the link isn't valid now."""
    if row["expires"] and row["expires"] <= time.time():
        return None
    creds = _creator_creds(row["creator"])
    if creds is False:
        return None
    path = row["path"]
    if shareable(path) or os.path.realpath(path) != path:
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if (stat.S_ISDIR(st.st_mode) and row["type"] != "dir") or (stat.S_ISREG(st.st_mode) and row["type"] != "file") \
            or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
        return None
    return {"root": "/", "sharename": "ThothNAS", "path": path.lstrip("/"), "type": row["type"],
            "expires": row["expires"], "password": row["password"] or "", "maxdownloads": row["maxdownloads"],
            "creator": row["creator"], "creds": creds}


_export_lock = threading.Lock()


def write_export():
    """One at a time, from reading the links to putting the file in place:
    the refresher and requests write it from threads of their own, and an
    older list put in place last would bring back a link just deleted."""
    with _export_lock:
        _write_export()


def _write_export():
    s = _settings()
    links = {}
    if s["enabled"] == "1":
        with get_db() as conn:
            for row in conn.execute("SELECT * FROM share_links"):
                entry = _export_link(row)
                if entry:
                    links[row["token"]] = entry
    data = json.dumps({"version": 1, "port": int(s["port"]), "tls": _tls(s), "showhidden": s["showhidden"] == "1",
                       "auditlog": True, "links": links})
    try:
        with open(EXPORT_FILE) as f:
            if f.read() == data:
                return  # unchanged: the server needn't reload it
    except OSError:
        pass
    os.makedirs(SHARE_DIR, mode=0o700, exist_ok=True)
    tmp = EXPORT_FILE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(data)
    os.replace(tmp, EXPORT_FILE)


REFRESH_EVERY = 60
_refresher = None


def _refresh():
    """The export holds each creator's access as it was when written (uid,
    groups, administrator or not). Accounts change outside this section, in
    Users or by hand, so it's written again when that access has changed."""
    while True:
        time.sleep(REFRESH_EVERY)
        try:
            if os.path.exists(EXPORT_FILE):  # nothing to refresh where links were never used
                write_export()
        except Exception:
            logger.exception("Refreshing the share links")


def start_refresher():
    global _refresher
    if _refresher is None:
        _refresher = threading.Thread(target=_refresh, name="sharelinks-refresh", daemon=True)
        _refresher.start()


def apply(write) -> int:
    write_export()
    return svc.apply(SERVICE, _settings()["enabled"] == "1", write)


def _row(r, state, base):
    d = {k: r[k] for k in ("token", "path", "type", "creator", "created", "expires", "maxdownloads", "comment")}
    st = state.get(r["token"], {})
    d.update({"url": f"{base}/s/{r['token']}", "protected": bool(r["password"]), "downloads": int(st.get("downloads", 0)),
              "lastaccess": int(st.get("lastaccess", 0)), "exists": os.path.lexists(r["path"])})
    d["status"] = ("expired" if r["expires"] and r["expires"] <= time.time() else
                   "used up" if r["maxdownloads"] and d["downloads"] >= r["maxdownloads"] else
                   "missing" if not d["exists"] else "active")
    return d


# --- Routes ---

@sharelinks_bp.route("/api/state")
@login_required
def state():
    s = _settings()
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM share_links ORDER BY created DESC").fetchall()
    st, base = _state(), base_url(s)
    if not is_admin():
        rows = [r for r in rows if r["creator"] == session["username"]]
        return jsonify({"settings": {"enabled": s["enabled"]}, "active": svc.active(SERVICE), "base_url": base,
                        "links": [_row(r, st, base) for r in rows]})
    c = load_config()
    return jsonify({"settings": s, "active": svc.active(SERVICE), "base_url": base,
                    "thothnas_cert": bool(c.ssl_cert and c.ssl_key), "links": [_row(r, st, base) for r in rows]})


@sharelinks_bp.route("/api/settings", methods=["PUT"])
@login_required
@admin_required
def put_settings():
    d = request.get_json(silent=True) or {}
    v = {"enabled": svc.flag(d.get("enabled")), "showhidden": svc.flag(d.get("showhidden")),
         "tls": str(d.get("tls", "none")), "cert": str(d.get("cert", "")).strip(), "key": str(d.get("key", "")).strip(),
         "url": str(d.get("url", "")).strip().rstrip("/")}
    try:
        v["port"] = str(int(d.get("port")))
    except (TypeError, ValueError):
        return jsonify({"error": _("the port is a number")}), 400
    if not 1 <= int(v["port"]) <= 65535 or int(v["port"]) == load_config().port:
        return jsonify({"error": _("choose a free port other than ThothNAS's own")}), 400
    if v["tls"] not in TLS_MODES:
        return jsonify({"error": _("unknown certificate choice")}), 400
    if v["tls"] == "thothnas" and not (load_config().ssl_cert and load_config().ssl_key):
        return jsonify({"error": _("ThothNAS has no certificate set")}), 400
    if v["tls"] == "custom" and not (os.path.isfile(v["cert"]) and os.path.isfile(v["key"])):
        return jsonify({"error": _("choose the certificate and key files")}), 400
    if v["url"] and not re.match(r"^https?://[^\s/?#]+(/[^\s?#]*)?$", v["url"]):
        return jsonify({"error": _("the public address starts with http:// or https://")}), 400
    svc.save_settings(PREFIX, v)
    return task_response(start_task("Share links", lambda task: apply(task.write)))


@sharelinks_bp.route("/api/links", methods=["POST"])
@login_required
def create_link():
    d = request.get_json(silent=True) or {}
    path = os.path.normpath(str(d.get("path", "")))
    if not path.startswith("/"):
        return jsonify({"error": _("choose a file or folder")}), 400
    why = shareable(path)
    if why:
        return jsonify({"error": why}), 400
    real = os.path.realpath(path)
    if not is_admin():
        with as_user(creds_for(session["username"])):
            try:
                os.close(os.open(real, os.O_RDONLY | (os.O_DIRECTORY if os.path.isdir(real) else 0)))
            except OSError:
                return jsonify({"error": _("you can only share what you can open yourself")}), 403
    try:
        days = int(d.get("days") or 0)
        maxdl = int(d.get("maxdownloads") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": _("days and downloads are numbers")}), 400
    if not 0 <= days <= 3650 or not 0 <= maxdl <= 100000:
        return jsonify({"error": _("expiry 0 to 3650 days, downloads 0 to 100000 (0 = no limit)")}), 400
    password = str(d.get("password", ""))
    comment = str(d.get("comment", "")).strip()[:200]
    token = secrets.token_urlsafe(16)
    now = int(time.time())
    with get_db() as conn:
        conn.execute("INSERT INTO share_links (token, path, type, creator, created, expires, password, maxdownloads, comment) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (token, real, "dir" if os.path.isdir(real) else "file", session.get("username", "?"), now,
                      now + days * 86400 if days else 0, hash_password(password) if password else "", maxdl, comment))
    write_export()
    s = _settings()
    return jsonify({"ok": True, "url": f"{base_url(s)}/s/{token}", "running": svc.active(SERVICE),
                    "enabled": s["enabled"] == "1"})


@sharelinks_bp.route("/api/links/<token>", methods=["DELETE"])
@login_required
def delete_link(token):
    if not TOKEN_RE.match(token):
        return jsonify({"error": _("no such link")}), 404
    with get_db() as conn:
        row = conn.execute("SELECT creator FROM share_links WHERE token = ?", (token,)).fetchone()
        if not row or (row["creator"] != session["username"] and not is_admin()):
            return jsonify({"error": _("no such link")}), 404
        conn.execute("DELETE FROM share_links WHERE token = ?", (token,))
    write_export()
    return jsonify({"ok": True})


@sharelinks_bp.route("/api/links/expired", methods=["DELETE"])
@login_required
def delete_expired():
    st = _state()
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM share_links").fetchall()
        admin = is_admin()
        gone = [r["token"] for r in rows if _row(r, st, "")["status"] != "active"
                and (admin or r["creator"] == session["username"])]
        conn.executemany("DELETE FROM share_links WHERE token = ?", [(t,) for t in gone])
    write_export()
    return jsonify({"ok": True, "deleted": len(gone)})

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return apply(write)


register_apply("sharelinks", restore_apply, "sharing", feature=None)


def _forget_account(kind, name):
    """A deleted account's or group's links stop at once, not at the next
    refresh. A deleted user's links go for good: kept, they would work again
    for an account made later with the same name, sharing its files."""
    notes = []
    if kind == "user":
        with get_db() as conn:
            n = conn.execute("DELETE FROM share_links WHERE creator = ?", (name,)).rowcount
        if n:
            notes.append(f"{n} share link{'s' if n != 1 else ''} made by {name} deleted.")
    write_export()
    return False, notes


svc.register_account_refs(_forget_account)

# Folders this section uses (svc.path_users)
svc.register_paths("Files", "/filebrowser/", svc.paths_query("SELECT 'share link ' || COALESCE(NULLIF(comment, ''), token), path FROM share_links"),
                   apply="sharelinks")
