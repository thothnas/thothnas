#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""API tokens (Settings › Account): let scripts and other programs (Home
Assistant, a phone app, curl) use ThothNAS's API without a password. A token
can do what the person who made it can do, or only read; it bypasses
two-factor login, so making one asks for the password again. Only a hash of
the token is kept, so it's shown once. Checking a request's token is
auth.api_token's job."""

import pwd
import re
import secrets
import time

from flask import Blueprint, jsonify, request, session

from auth import LOGIN_THROTTLED, TOKEN_KEY, TOKEN_PREFIX, check_password, for_users, is_admin, \
    login_required, token_hash
from db import get_db
from i18n import N_, gettext as _, ngettext

apitokens_bp = for_users(Blueprint("apitokens", __name__))

# The labels are translated where they are sent
SCOPES = {"full": N_("Everything you can do"), "read": N_("Look only (no changes, no secrets or file contents)")}
EXPIRY_DAYS = (30, 90, 365, 0)          # 0 = never
NAME_RE = re.compile(r"^[^\x00-\x1f]{1,60}$")
MAX_PER_USER = 50


def _list(username=None) -> list:
    with get_db() as conn:
        if username:
            rows = conn.execute("SELECT * FROM api_tokens WHERE username = ? ORDER BY created DESC", (username,))
        else:
            rows = conn.execute("SELECT * FROM api_tokens ORDER BY username, created DESC")
        return [{k: r[k] for k in r.keys() if k != "token_hash"} for r in rows]


def _not_from_token():
    """A token can't make or see other tokens: one that leaked mustn't be
    turned into more."""
    if request.environ.get(TOKEN_KEY):
        return jsonify({"error": _("API tokens are managed on the Settings page, not with a token")}), 403
    return None


@apitokens_bp.route("/api/tokens")
@login_required
def list_tokens():
    refused = _not_from_token()
    if refused:
        return refused
    me = session["username"]
    admin = is_admin()
    return jsonify({"tokens": _list(None if admin else me), "me": me, "admin": admin, "scopes": {k: _(v) for k, v in SCOPES.items()},
                    "expiry_days": EXPIRY_DAYS, "now": int(time.time())})


@apitokens_bp.route("/api/tokens", methods=["POST"])
@login_required
def create_token():
    refused = _not_from_token()
    if refused:
        return refused
    d = request.get_json(silent=True) or {}
    user = session["username"]
    name, scope = str(d.get("name") or "").strip(), str(d.get("scope") or "")
    try:
        days = int(d.get("days") if d.get("days") is not None else 90)
    except (TypeError, ValueError):
        days = -1
    if not NAME_RE.match(name):
        return jsonify({"error": _("give the token a name, such as Home Assistant")}), 400
    if scope not in SCOPES:
        return jsonify({"error": _("choose what the token may do")}), 400
    if days not in EXPIRY_DAYS:
        return jsonify({"error": _("choose when the token stops working")}), 400
    # Throttled and logged (for fail2ban) like a wrong password at the login
    error = check_password(user, str(d.get("password") or ""))
    if error == LOGIN_THROTTLED:
        return jsonify({"error": _(error)}), 429
    if error:
        return jsonify({"error": _("your password isn't right")}), 400
    with get_db() as conn:
        if conn.execute("SELECT COUNT(*) FROM api_tokens WHERE username = ?", (user,)).fetchone()[0] >= MAX_PER_USER:
            return jsonify({"error": ngettext("you have %(num)d token; delete some first",
                                                     "you have %(num)d tokens; delete some first", MAX_PER_USER)}), 400
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        now = int(time.time())
        try:
            uid = pwd.getpwnam(user).pw_uid
        except KeyError:
            return jsonify({"error": _("your account isn't on this system")}), 400
        conn.execute("INSERT INTO api_tokens (username, name, token_hash, hint, scope, created, expires, uid) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                     (user, name, token_hash(token), token[:7] + "…" + token[-4:], scope, now,
                      now + days * 86400 if days else None, uid))
    return jsonify({"ok": True, "token": token})


@apitokens_bp.route("/api/tokens/<int:token_id>", methods=["DELETE"])
@login_required
def delete_token(token_id):
    """Your own tokens; an administrator's, anyone's. A token may delete
    itself (a script cleaning up after itself)."""
    with get_db() as conn:
        row = conn.execute("SELECT username FROM api_tokens WHERE id = ?", (token_id,)).fetchone()
        if not row or (row["username"] != session["username"] and not is_admin()):
            return jsonify({"error": _("no such token")}), 404
        own = request.environ.get(TOKEN_KEY)
        if own and own["id"] != token_id:
            return jsonify({"error": _("API tokens are managed on the Settings page, not with a token")}), 403
        conn.execute("DELETE FROM api_tokens WHERE id = ?", (token_id,))
    from modules import terminal
    terminal.end_owned(f"token:{token_id}")  # a shell it opened ends with it
    return jsonify({"ok": True})
