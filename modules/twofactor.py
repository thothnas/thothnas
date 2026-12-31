#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Two-factor login: after the password, a six-digit code from an
authenticator app (TOTP, RFC 6238), or one of ten recovery codes.

Each user turns it on for themselves on the Settings page. The secret stays
in the database (it's in the configuration backup, which is encrypted), and
recovery codes are kept only as hashes. A code is accepted once: the time
step it came from is remembered, so a code seen over someone's shoulder
can't be used again. tn-firstaid turns it off for a user who lost their phone.
The login page itself is in auth.py.
"""

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import struct
import subprocess
import threading
import time
from urllib.parse import quote

from flask import Blueprint, jsonify, request, session

from appearance import short_hostname
from auth import TOKEN_KEY, for_users, is_admin, login_required
from db import get_db
from i18n import gettext as _

logger = logging.getLogger(__name__)
twofactor_bp = for_users(Blueprint("twofactor", __name__))

STEP = 30            # seconds per code
DIGITS = 6
WINDOW = 1           # steps either side, for clocks a little apart
RECOVERY_CODES = 10
CODE_RE = re.compile(r"^\d{6}$")
RECOVERY_RE = re.compile(r"^[a-z0-9]{4}-?[a-z0-9]{4}$")
# Recovery codes skip letters and digits people mix up (0/o, 1/l/i)
RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
# Wrong codes a user may give in LOCK_SECONDS before codes are refused for
# the rest of that time. Counted here, not in the login's cookie, which a
# browser could send again with its count back at 0.
LOCK_TRIES = 10
LOCK_SECONDS = 15 * 60
_failures = {}
_failures_lock = threading.Lock()


# --- TOTP ---

def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def code_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** DIGITS).zfill(DIGITS)


def _matching_step(secret: str, code: str, after: int, now=None) -> int:
    """The time step code belongs to (newer than after), or 0."""
    step = int((now or time.time()) // STEP)
    for s in range(step - WINDOW, step + WINDOW + 1):
        if s > after and hmac.compare_digest(code_at(secret, s), code):
            return s
    return 0


def _hash(code: str) -> str:
    return hashlib.sha256(code.replace("-", "").lower().encode()).hexdigest()


def _new_recovery() -> list:
    codes = ["".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(8)) for _ in range(RECOVERY_CODES)]
    return [f"{c[:4]}-{c[4:]}" for c in codes]


def otpauth_uri(username: str, secret: str) -> str:
    issuer = f"ThothNAS {short_hostname()}"
    return (f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP}")


# --- Who has it ---

def _row(username):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM twofactor_users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def required(username: str) -> bool:
    row = _row(username)
    return bool(row and row["enabled"])


def _recent_failures(username: str) -> list:
    """Times of username's wrong codes still counted; call with the lock held."""
    cutoff = time.time() - LOCK_SECONDS
    recent = [t for t in _failures.get(username, ()) if t > cutoff]
    if recent:
        _failures[username] = recent
    else:
        _failures.pop(username, None)
    return recent


def locked(username: str) -> bool:
    """Too many wrong codes lately: no code is checked until they age out."""
    with _failures_lock:
        return len(_recent_failures(username)) >= LOCK_TRIES


def verify(username: str, code: str) -> str:
    """"totp" or "recovery" when code lets username in (and uses it up), else ""."""
    with _failures_lock:
        if len(_recent_failures(username)) >= LOCK_TRIES:
            logger.warning(f"Two-factor code for {username} refused: too many wrong codes")
            return ""
    how = _verify(username, code)
    with _failures_lock:
        if how:
            _failures.pop(username, None)
        else:
            _failures[username] = _recent_failures(username) + [time.time()]
    return how


# One login waiting for a code (the login page's, the reverse proxy's) gets
# a few tries. Its cookie holds only an id: the count is kept here, so a
# browser sending an earlier cookie again gets the same count, and an id
# whose tries are used up (or that took too long) is refused, right code or not.
ATTEMPT_SECONDS = 5 * 60
ATTEMPT_TRIES = 5
_attempts = {}               # id -> [wrong codes, until]


def new_attempt() -> str:
    now = time.time()
    aid = secrets.token_urlsafe(16)
    with _failures_lock:
        for k in [k for k, (_t, until) in _attempts.items() if until < now]:
            del _attempts[k]
        _attempts[aid] = [0, now + ATTEMPT_SECONDS]
    return aid


def attempt_open(aid) -> bool:
    """aid is a login still waiting for a code, with tries left."""
    with _failures_lock:
        a = _attempts.get(aid) if isinstance(aid, str) else None
        return bool(a) and a[1] >= time.time() and a[0] < ATTEMPT_TRIES


def attempt_failed(aid) -> int:
    """Count a wrong code for aid; the tries left (0: the login is over)."""
    with _failures_lock:
        a = _attempts.get(aid) if isinstance(aid, str) else None
        if not a or a[1] < time.time():
            _attempts.pop(aid, None)
            return 0
        a[0] += 1
        if a[0] >= ATTEMPT_TRIES:
            del _attempts[aid]
            return 0
        return ATTEMPT_TRIES - a[0]


def end_attempt(aid):
    with _failures_lock:
        _attempts.pop(aid, None)


def _verify(username: str, code: str) -> str:
    row = _row(username)
    if not row or not row["enabled"]:
        return ""
    code = re.sub(r"\s", "", str(code or "")).lower()
    if CODE_RE.match(code):
        step = _matching_step(row["secret"], code, row["last_step"] or 0)
        if step:
            with get_db() as conn:
                # Only one request can claim a step, even two at once
                n = conn.execute("UPDATE twofactor_users SET last_step = ? WHERE username = ? AND last_step < ?",
                                 (step, username, step)).rowcount
            return "totp" if n else ""
        return ""
    if RECOVERY_RE.match(code):
        hashes = json.loads(row["recovery"] or "[]")
        h = _hash(code)
        if h in hashes:
            hashes.remove(h)
            with get_db() as conn:
                conn.execute("UPDATE twofactor_users SET recovery = ? WHERE username = ?",
                             (json.dumps(hashes), username))
            logger.warning(f"Recovery code used by {username}; {len(hashes)} left")
            return "recovery"
    return ""


def disable(username: str) -> bool:
    with get_db() as conn:
        return conn.execute("DELETE FROM twofactor_users WHERE username = ?", (username,)).rowcount > 0


def users() -> list:
    """Users who have two-factor login on."""
    with get_db() as conn:
        return [r["username"] for r in conn.execute(
            "SELECT username FROM twofactor_users WHERE enabled = 1 ORDER BY username")]


def _qr(uri: str) -> str:
    """An SVG of the QR code, or "" when qrencode isn't installed; the
    secret is shown as text for typing in either way."""
    try:
        r = subprocess.run(["qrencode", "-t", "SVG", "-m", "1", "-o", "-", uri], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if r.returncode:
        return ""
    return "data:image/svg+xml;base64," + base64.b64encode(r.stdout).decode()


# --- Routes (the Settings page) ---

def _status(username) -> dict:
    row = _row(username)
    # Administrators may also turn this off for someone who lost their phone
    # (others); regular users only have their own
    return {"enabled": bool(row and row["enabled"]),
            "recovery_left": len(json.loads(row["recovery"] or "[]")) if row and row["enabled"] else 0,
            "others": [u for u in users() if u != username] if is_admin() else []}


@twofactor_bp.before_request
def _not_from_token():
    """A token can't set up, turn off or renew a second factor: one that
    leaked mustn't be turned into a way past it (or lock its owner out)."""
    if request.method != "GET" and request.environ.get(TOKEN_KEY):
        return jsonify({"error": _("two-factor login is managed on the Settings page, not with a token")}), 403
    return None


@twofactor_bp.route("/api/status")
@login_required
def status():
    return jsonify(_status(session["username"]))


@twofactor_bp.route("/api/setup", methods=["POST"])
@login_required
def setup():
    """A new secret, not in use until a code from it is confirmed."""
    username = session["username"]
    if required(username):
        return jsonify({"error": _("two-factor login is already on; turn it off first to use a new phone")}), 409
    secret = new_secret()
    with get_db() as conn:
        conn.execute("INSERT INTO twofactor_users (username, secret, enabled) VALUES (?, ?, 0) "
                     "ON CONFLICT(username) DO UPDATE SET secret = excluded.secret, enabled = 0, "
                     "recovery = '[]', last_step = 0", (username, secret))
    uri = otpauth_uri(username, secret)
    return jsonify({"secret": " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)), "uri": uri,
                    "qr": _qr(uri)})


@twofactor_bp.route("/api/confirm", methods=["POST"])
@login_required
def confirm():
    """Turns it on once the app shows the right code; answers the recovery codes, once."""
    username = session["username"]
    row = _row(username)
    if not row:
        return jsonify({"error": _("start the setup first")}), 400
    if row["enabled"]:
        return jsonify({"error": _("two-factor login is already on")}), 409
    code = re.sub(r"\s", "", str((request.get_json(silent=True) or {}).get("code", "")))
    if not CODE_RE.match(code):
        return jsonify({"error": _("enter the six-digit code the app shows")}), 400
    step = _matching_step(row["secret"], code, 0)
    if not step:
        return jsonify({"error": _("that code doesn't match; check that the phone's clock is right and try the next code")}), 400
    codes = _new_recovery()
    with get_db() as conn:
        conn.execute("UPDATE twofactor_users SET enabled = 1, last_step = ?, recovery = ? WHERE username = ?",
                     (step, json.dumps([_hash(c) for c in codes]), username))
    logger.info(f"Two-factor login turned on by {username}")
    return jsonify({"ok": True, "recovery": codes})


@twofactor_bp.route("/api/recovery", methods=["POST"])
@login_required
def new_recovery():
    """Ten new recovery codes in place of the old ones, for a current code
    (or a recovery code), as turning it off asks: a session alone mustn't
    be enough to make a way in."""
    username = session["username"]
    if not required(username):
        return jsonify({"error": _("two-factor login is off")}), 409
    if not verify(username, str((request.get_json(silent=True) or {}).get("code", ""))):
        return jsonify({"error": _("enter a current code from the app, or a recovery code")}), 400
    codes = _new_recovery()
    with get_db() as conn:
        conn.execute("UPDATE twofactor_users SET recovery = ? WHERE username = ?",
                     (json.dumps([_hash(c) for c in codes]), username))
    logger.info(f"New two-factor recovery codes made by {username}")
    return jsonify({"ok": True, "recovery": codes})


@twofactor_bp.route("/api/disable", methods=["POST"])
@login_required
def turn_off():
    """For yourself with a current code; for another user who lost their phone."""
    me = session["username"]
    d = request.get_json(silent=True) or {}
    user = str(d.get("username") or me)
    if user == me:
        if required(me) and not verify(me, d.get("code", "")):
            return jsonify({"error": _("enter a current code from the app, or a recovery code")}), 400
    elif not is_admin():
        return jsonify({"error": _("only administrators can do this")}), 403
    if not disable(user):
        return jsonify({"error": _("%(user)s doesn't use two-factor login", user=user)}), 404
    logger.warning(f"Two-factor login turned off for {user} by {me}")
    return jsonify({"ok": True})
