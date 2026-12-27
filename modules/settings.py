#!/usr/bin/env python3
"""Settings: per-user preferences, the login page's look and the server's
own settings.

Server settings live in /etc/thothnas.conf and take effect on restart. A bad
port or certificate can make the web UI unreachable, so a change is applied
with a safety net: the old file is kept as .prev, a .pending marker is
written, and a systemd timer runs tn-config-rollback after ROLLBACK_SECONDS.
The user confirms from the new address, which removes the marker and stops
the timer; otherwise the old settings are restored and the service restarted.
"""

import configparser
import errno
import grp
import ipaddress
import json
import logging
import os
import shutil
import socket
import ssl
import subprocess
import time

from flask import Blueprint, jsonify, render_template, request, session

import appearance
from auth import LOGIN_THROTTLED, check_password, end_other_sessions, for_users, is_user_in_group, login_required
from config import CONFIG_FILE, load_config
from db import set_setting
from i18n import gettext as _
from modules import svc
from prefs import get_prefs, set_prefs

logger = logging.getLogger(__name__)
settings_bp = Blueprint("settings", __name__)

BIN_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
PREV_FILE = CONFIG_FILE + ".prev"
PENDING_FILE = CONFIG_FILE + ".pending"
ROLLBACK_UNIT = "thothnas-config-rollback"
ROLLBACK_SECONDS = 120
# systemd timers fire up to a minute late by default; these must keep time
ON_TIME = "--timer-property=AccuracySec=100ms"

# A change only counts as confirmed from a process started after it was made,
# i.e. one that actually came up with the new settings
PROCESS_STARTED = time.time()

# Appearance prefs mirrored into cookies for the login page (the language: i18n.COOKIE)
COOKIE_PREFS = ("theme", "font-sans", "font-mono", "tab-title", "language")


def _run(*cmd, timeout=15):
    rc, out, err = svc.capture(cmd, timeout=timeout)
    return rc == 0, (out + err).strip()


# --- Page ---

# Regular users get the parts for their own account: appearance, two-factor
# login and their password

@settings_bp.route("/")
@login_required
@for_users
def index():
    prefs = get_prefs(session["username"])
    look = dict(appearance.BG_DEFAULTS)
    look.update(prefs.get("background") or {})
    return render_template("settings/index.html", login_titles=appearance.LOGIN_TITLES, bg_look=look,
                           language=prefs.get("language", ""))


# --- Per-user preferences ---

@settings_bp.route("/api/prefs")
@login_required
@for_users
def get_user_prefs():
    return jsonify(get_prefs(session["username"]))


@settings_bp.route("/api/prefs", methods=["PUT"])
@login_required
@for_users
def put_user_prefs():
    updates = request.json or {}
    if not isinstance(updates, dict):
        return jsonify({"error": _("expected an object")}), 400
    errors = set_prefs(session["username"], updates)
    if errors:
        return jsonify({"error": "; ".join(f"{k}: {v}" for k, v in errors.items())}), 400
    resp = jsonify({"ok": True})
    for key in COOKIE_PREFS:
        if key in updates:
            if updates[key] is None:
                resp.delete_cookie(key, path="/")
            else:
                resp.set_cookie(key, updates[key], max_age=31536000, path="/", samesite="Lax")
    return resp


# --- Your background picture ---

def _page_bg() -> dict:
    return {"background": appearance.page_background(session["username"])}


@settings_bp.route("/api/background", methods=["POST"])
@login_required
@for_users
def put_page_background():
    f = request.files.get("image")
    if not f:
        return jsonify({"error": _("no image uploaded")}), 400
    data = f.read(appearance.LOGIN_IMAGE_MAX + 1)
    if len(data) > appearance.LOGIN_IMAGE_MAX:
        return jsonify({"error": _("the image is larger than 10 MB")}), 400
    ext = appearance.image_type(data[:16])
    if not ext:
        return jsonify({"error": _("use a JPEG, PNG, WebP or GIF image")}), 400
    try:
        appearance.save_user_background(session["username"], data, ext)
    except (OSError, ValueError) as e:
        return jsonify({"error": _("the picture couldn't be saved: %(reason)s", reason=e)}), 500
    return jsonify(_page_bg())


@settings_bp.route("/api/background", methods=["DELETE"])
@login_required
@for_users
def delete_page_background():
    old = appearance.user_background(session["username"])
    if old:
        old.unlink(missing_ok=True)
    return jsonify(_page_bg())


# --- Your password ---

@settings_bp.route("/api/password", methods=["POST"])
@login_required
@for_users
def change_password():
    d = request.get_json(silent=True) or {}
    user = session["username"]
    current, new = str(d.get("current", "")), str(d.get("password", ""))
    # Throttled and logged (for fail2ban) like a wrong password at the login
    error = check_password(user, current)
    if error == LOGIN_THROTTLED:
        return jsonify({"error": _(error)}), 429
    if error:
        return jsonify({"error": _("your current password isn't right")}), 400
    if len(new) < 8:
        return jsonify({"error": _("the new password needs at least 8 characters")}), 400
    # chpasswd reads user:password lines; a line break would start another
    if any(c in new for c in "\r\n\0"):
        return jsonify({"error": _("the new password can't contain line breaks")}), 400
    if new == current:
        return jsonify({"error": _("that's your current password")}), 400
    r = subprocess.run(["chpasswd"], input=f"{user}:{new}\n", capture_output=True, text=True, timeout=15)
    if r.returncode:
        return jsonify({"error": r.stderr.strip() or _("the password couldn't be changed")}), 400
    from modules import samba
    warning = samba.sync_user(user, new)
    end_other_sessions(user)
    logger.info(f"{user} changed their password")
    return jsonify({"ok": True, "warning": warning})


# --- Login page (everyone) ---

def _login_values() -> dict:
    return {"title": appearance.login_title(), "background": appearance.login_background_url()}


@settings_bp.route("/api/login")
@login_required
def get_login():
    return jsonify(_login_values())


@settings_bp.route("/api/login", methods=["PUT"])
@login_required
def put_login():
    title = (request.json or {}).get("title")
    if title not in appearance.LOGIN_TITLES:
        return jsonify({"error": _("unknown title choice")}), 400
    set_setting("login_title", title)
    return jsonify(_login_values())


@settings_bp.route("/api/login/background", methods=["POST"])
@login_required
def put_login_background():
    f = request.files.get("image")
    if not f:
        return jsonify({"error": _("no image uploaded")}), 400
    data = f.read(appearance.LOGIN_IMAGE_MAX + 1)
    if len(data) > appearance.LOGIN_IMAGE_MAX:
        return jsonify({"error": _("the image is larger than 10 MB")}), 400
    ext = appearance.image_type(data[:16])
    if not ext:
        return jsonify({"error": _("use a JPEG, PNG, WebP or GIF image")}), 400
    os.makedirs(appearance.LOGIN_DIR, mode=0o755, exist_ok=True)
    tmp = appearance.LOGIN_DIR / f".background.{ext}.tmp"
    with open(tmp, "wb") as out:
        out.write(data)
    os.chmod(tmp, 0o644)
    old = appearance.login_background()
    os.replace(tmp, appearance.LOGIN_DIR / f"background.{ext}")
    if old and old.suffix != f".{ext}":
        old.unlink(missing_ok=True)
    logger.info(f"Login background changed by {session['username']}")
    return jsonify(_login_values())


@settings_bp.route("/api/login/background", methods=["DELETE"])
@login_required
def delete_login_background():
    old = appearance.login_background()
    if old:
        old.unlink(missing_ok=True)
    return jsonify(_login_values())


# --- Themes (everyone's choice; files in /etc/thothnas/themes) ---

@settings_bp.route("/api/themes")
@login_required
def get_themes():
    return jsonify({"themes": appearance.theme_list(), "tokens": appearance.base_tokens()})


@settings_bp.route("/api/themes/<theme_id>", methods=["PUT"])
@login_required
def put_theme(theme_id):
    """Writes a custom theme. A new one (create: true) mustn't replace another
    custom theme; one named like a built-in takes its place."""
    d = request.get_json(silent=True) or {}
    css = d.get("css")
    problem = appearance.check_theme(theme_id, css)
    if problem:
        return jsonify({"error": problem}), 400
    if d.get("create") and appearance.custom_theme(theme_id):
        return jsonify({"error": _("there is already a theme saved as '%(id)s'", id=theme_id)}), 409
    try:
        appearance.save_theme(theme_id, css)
    except OSError as e:
        return jsonify({"error": _("the theme couldn't be saved: %(reason)s", reason=e)}), 500
    logger.info(f"Theme {theme_id} saved by {session['username']}")
    return jsonify({"themes": appearance.theme_list()})


@settings_bp.route("/api/themes/<theme_id>", methods=["DELETE"])
@login_required
def delete_theme(theme_id):
    """People using it go back to the standard theme, or to the built-in it replaced."""
    p = appearance.custom_theme(theme_id)
    if not p:
        return jsonify({"error": _("only themes you made can be deleted")}), 404
    p.unlink(missing_ok=True)
    logger.info(f"Theme {theme_id} deleted by {session['username']}")
    return jsonify({"themes": appearance.theme_list()})


# --- Server settings ---

def _server_values() -> dict:
    c = load_config()
    return {
        "host": c.host,
        "interfaces": c.interfaces,
        "port": c.port,
        "use_https": c.use_https,
        "ssl_cert": c.ssl_cert or "",
        "ssl_key": c.ssl_key or "",
        "allowed_group": c.allowed_group,
        "user_logins": c.user_logins,
        "hmac_validity": c.hmac_validity,
        "session_timeout": c.session_timeout,
    }


def _pending() -> dict | None:
    try:
        with open(PENDING_FILE) as f:
            p = json.load(f)
        p["seconds_left"] = max(0, int(p["deadline"] - time.time()))
        return p
    except (OSError, ValueError, KeyError):
        return None


def _validate(new: dict, current: dict) -> tuple[dict, dict]:
    """Returns (clean values, {field: error})."""
    errors, clean = {}, {}

    host = str(new.get("host", "")).strip()
    try:
        ipaddress.ip_address(host)
        clean["host"] = host
    except ValueError:
        errors["host"] = _("must be an IP address, e.g. 0.0.0.0 for all interfaces")

    names = new.get("interfaces") or []
    names = names.split() if isinstance(names, str) else [str(n) for n in names]
    problem = svc.check_names(names)
    if problem:
        errors["interfaces"] = problem
    elif names and not svc.addresses(names):
        errors["interfaces"] = _("none of these interfaces has an address, so ThothNAS couldn't be reached")
    else:
        clean["interfaces"] = " ".join(sorted(set(names)))

    try:
        port = int(new.get("port"))
        if not 1 <= port <= 65535:
            raise ValueError
        clean["port"] = port
    except (TypeError, ValueError):
        errors["port"] = _("must be a number from 1 to 65535")

    # The address must exist on this machine and, unless it is the port we
    # already listen on, the port must be free
    if "host" in clean and "port" in clean:
        same_port = clean["port"] == current["port"]
        family = socket.AF_INET6 if ":" in clean["host"] else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.bind((clean["host"], 0 if same_port else clean["port"]))
        except OSError as e:
            if same_port or e.errno != errno.EADDRINUSE:
                errors["host"] = _("can't listen on this address: %(reason)s", reason=e.strerror)
            else:
                errors["port"] = _("already in use by another program")

    clean["use_https"] = bool(new.get("use_https"))
    clean["ssl_cert"] = str(new.get("ssl_cert", "")).strip()
    clean["ssl_key"] = str(new.get("ssl_key", "")).strip()
    if clean["use_https"]:
        if not clean["ssl_cert"]:
            errors["ssl_cert"] = _("required for HTTPS")
        if not clean["ssl_key"]:
            errors["ssl_key"] = _("required for HTTPS")
        for name in ("ssl_cert", "ssl_key"):
            if clean[name] and not os.path.isfile(clean[name]):
                errors[name] = _("file not found: %(path)s", path=clean[name])
        if clean["ssl_cert"] and clean["ssl_key"] and not errors.keys() & {"ssl_cert", "ssl_key"}:
            try:
                ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
                    clean["ssl_cert"], clean["ssl_key"])
            except (ssl.SSLError, OSError) as e:
                errors["ssl_key"] = _("certificate and key don't load together: %(reason)s", reason=e)

    group = str(new.get("allowed_group", "")).strip()
    try:
        grp.getgrnam(group)
        clean["allowed_group"] = group
        if not is_user_in_group(session["username"], group):
            errors["allowed_group"] = _("you are not a member of '%(group)s', so you would be locked out", group=group)
    except KeyError:
        errors["allowed_group"] = _("no such group")
    clean["user_logins"] = bool(new.get("user_logins"))

    try:
        hv = int(new.get("hmac_validity"))
        if not 10 <= hv <= 86400:
            raise ValueError
        clean["hmac_validity"] = hv
    except (TypeError, ValueError):
        errors["hmac_validity"] = _("must be 10 to 86400 seconds")

    try:
        st = int(new.get("session_timeout"))
        if not 5 <= st <= 43200:
            raise ValueError
        clean["session_timeout"] = st
    except (TypeError, ValueError):
        errors["session_timeout"] = _("must be 5 to 43200 minutes (30 days)")

    return clean, errors


def _write_config(values: dict):
    cfg = configparser.ConfigParser()
    cfg.read(CONFIG_FILE)
    if "server" not in cfg:
        cfg["server"] = {}
    for k, v in values.items():
        cfg["server"][k] = str(v).lower() if isinstance(v, bool) else str(v)
    tmp = CONFIG_FILE + ".tmp"
    with open(tmp, "w") as f:
        cfg.write(f)
    os.replace(tmp, CONFIG_FILE)


def _new_url(values: dict) -> str:
    """The address the browser used, with the new scheme and port."""
    host = request.host
    if not host.endswith("]") and ":" in host:      # drop the port, keeping [ipv6]
        host = host.rsplit(":", 1)[0]
    scheme = "https" if values["use_https"] else "http"
    return f"{scheme}://{host}:{values['port']}/settings"


def _confirmable(pending: dict | None) -> bool:
    return bool(pending) and PROCESS_STARTED > pending.get("created", float("inf"))


@settings_bp.route("/api/server")
@login_required
def get_server():
    pending = _pending()
    return jsonify({"values": _server_values(), "pending": pending,
                    "interfaces": svc.interface_choices(_server_values()["interfaces"].split()),
                    "confirmable": _confirmable(pending), "rollback_seconds": ROLLBACK_SECONDS})


@settings_bp.route("/api/server", methods=["PUT"])
@login_required
def put_server():
    if _pending():
        return jsonify({"error": _("a previous change is still waiting to be confirmed")}), 409
    current = _server_values()
    clean, errors = _validate(request.json or {}, current)
    if errors:
        return jsonify({"error": _("Some settings are invalid"), "fields": errors}), 400
    if clean == current:
        return jsonify({"ok": True, "unchanged": True})

    # Keep the old file (or note there was none), then schedule the rollback
    # before anything else so a failure past this point is still undone
    if os.path.exists(CONFIG_FILE):
        shutil.copy2(CONFIG_FILE, PREV_FILE)
    elif os.path.exists(PREV_FILE):
        os.remove(PREV_FILE)
    deadline = time.time() + ROLLBACK_SECONDS
    with open(PENDING_FILE, "w") as f:
        json.dump({"created": time.time(), "deadline": deadline,
                   "by": session["username"], "values": clean}, f)

    _run("systemctl", "reset-failed", f"{ROLLBACK_UNIT}.timer", f"{ROLLBACK_UNIT}.service")
    ok, out = _run("systemd-run", f"--unit={ROLLBACK_UNIT}", f"--on-active={ROLLBACK_SECONDS}", ON_TIME,
                   "--timer-property=AccuracySec=1s", os.path.join(BIN_DIR, "tn-config-rollback"))
    if not ok:
        os.remove(PENDING_FILE)
        return jsonify({"error": _("could not schedule the safety rollback, nothing changed: %(reason)s", reason=out)}), 500

    _write_config(clean)
    logger.info(f"Server settings changed by {session['username']}; restarting")
    # restart from outside this process so this response still gets sent
    _run("systemd-run", "--on-active=2", ON_TIME, "systemctl", "restart", "thothnas.service")
    return jsonify({"ok": True, "new_url": _new_url(clean), "seconds": ROLLBACK_SECONDS})


@settings_bp.route("/api/server/confirm", methods=["POST"])
@login_required
def confirm_server():
    pending = _pending()
    if not pending:
        return jsonify({"error": _("nothing to confirm")}), 404
    if not _confirmable(pending):
        return jsonify({"error": _("confirm from the new address once ThothNAS has restarted")}), 409
    os.remove(PENDING_FILE)
    if os.path.exists(PREV_FILE):
        os.remove(PREV_FILE)
    _run("systemctl", "stop", f"{ROLLBACK_UNIT}.timer")
    logger.info(f"Server settings change confirmed by {session['username']}")
    return jsonify({"ok": True})


@settings_bp.route("/api/server/revert", methods=["POST"])
@login_required
def revert_server():
    """Undo a pending change now instead of waiting for the timer."""
    if not _pending():
        return jsonify({"error": _("nothing to revert")}), 404
    _run("systemctl", "stop", f"{ROLLBACK_UNIT}.timer")
    _run("systemd-run", "--on-active=1", ON_TIME, os.path.join(BIN_DIR, "tn-config-rollback"))
    return jsonify({"ok": True})
