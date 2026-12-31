#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Error log: one place to find what went wrong. Failed tasks, error replies
from the API, crashes and failed scheduled jobs are recorded in error_log,
which keeps the newest KEEP entries. The sidebar shows how many are new to
the viewing user since they last opened the page."""

import logging
import traceback

from flask import Blueprint, jsonify, render_template, request, session

from auth import login_required
from db import get_db
from prefs import get_prefs, set_prefs

logger = logging.getLogger(__name__)
errors_bp = Blueprint("errors", __name__)

KEEP = 500
# The same error again within this many seconds counts up the existing
# entry, so a page that polls a failing API doesn't flood the log
REPEAT_WINDOW = 600
MAX_TEXT = 4000
MAX_DETAIL = 16000


def record(source, title, message, detail="", username=None):
    """Store an error. Never raises: failing to log must not turn into a
    second error for the caller."""
    title, message = str(title)[:500], str(message)[:MAX_TEXT]
    detail = str(detail or "")[-MAX_DETAIL:]
    try:
        with get_db() as conn:
            prev = conn.execute(
                "SELECT id, count, first_seen FROM error_log WHERE source = ? AND title = ? AND message = ? "
                "AND last_seen > datetime('now', ?) ORDER BY id DESC LIMIT 1",
                (source, title, message, f"-{REPEAT_WINDOW} seconds")).fetchone()
            count, first = (prev["count"] + 1, prev["first_seen"]) if prev else (1, None)
            if prev:
                # A new row rather than an update, so the repeat counts as new
                # for anyone who has looked at the page since
                conn.execute("DELETE FROM error_log WHERE id = ?", (prev["id"],))
            conn.execute(
                "INSERT INTO error_log (source, title, message, detail, username, count, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP), CURRENT_TIMESTAMP)",
                (source, title, message, detail, username, count, first))
            conn.execute("DELETE FROM error_log WHERE id <= (SELECT MAX(id) FROM error_log) - ?", (KEEP,))
    except Exception as e:
        logger.warning(f"Could not record an error: {e}")


def record_request_error(response):
    """after_request hook: keep the error replies the frontend shows as
    toasts: {"error": ...} with a 4xx/5xx status, and the {"ok": false,
    "stderr": ...} that commands run straight from a route answer with.
    401s are login prompts, not errors. Files sent with send_file (a .json
    download) and streams can't be read here, and aren't error replies."""
    if (response.status_code == 401 or not response.is_json or request.blueprint == "errors"
            or response.direct_passthrough or response.is_streamed
            or (response.content_length or 0) > 256 * 1024):
        return response
    # Nobody signed in: whoever can reach the page could fill the list (and
    # push out what's really wrong) with paths of their choosing. Their
    # wrong passwords are in the log, where fail2ban reads them
    if not session.get("username"):
        return response
    # A regular user (auth.py) told no, e.g. by a folder's permissions, is
    # not something wrong with the NAS
    if response.status_code < 500:
        from auth import is_admin
        if not is_admin():
            return response
    data = response.get_json(silent=True)
    if not isinstance(data, dict):
        return response
    # A section whose feature isn't installed (features.py): the page offers
    # to install it, and nothing went wrong
    if response.status_code == 409 and data.get("feature"):
        return response
    title = f"{request.method} {request.path}"
    if response.status_code >= 400 and data.get("error"):
        record("request", f"{title} ({response.status_code})", data["error"], username=session.get("username"))
    elif data.get("ok") is False:
        # The message is the last line of the error output, or of the normal
        # output when there is none
        last = [ln for k in ("stdout", "stderr", "error") for ln in str(data.get(k) or "").splitlines()
                if ln.strip() and (k != "stdout" or not data.get("stderr"))]
        detail = "\n".join(str(data.get(k) or "").rstrip() for k in ("stdout", "stderr", "error") if data.get(k))
        rc = f"Exit code {data['rc']}" if data.get("rc") is not None else "Failed"
        record("request", title, last[-1] if last else rc, detail, username=session.get("username"))
    return response


def record_exception(sender, exception, **extra):
    """got_request_exception handler: a crash in a route."""
    record("crash", f"{request.method} {request.path}", f"{type(exception).__name__}: {exception}",
           "".join(traceback.format_exception(exception)), username=session.get("username"))


def _seen() -> int:
    seen = get_prefs(session.get("username")).get("errors-seen")
    return seen if isinstance(seen, int) else 0


@errors_bp.app_context_processor
def inject_unseen_errors():
    def unseen_error_count():
        if not session.get("username"):
            return 0
        try:
            with get_db() as conn:
                return conn.execute("SELECT COUNT(*) FROM error_log WHERE id > ?", (_seen(),)).fetchone()[0]
        except Exception:
            return 0
    return {"unseen_error_count": unseen_error_count}


@errors_bp.route("/")
@login_required
def index():
    return render_template("errors/index.html", keep=KEEP)


@errors_bp.route("/api/errors")
@login_required
def list_errors():
    """Newest first. Opening the list marks everything in it as seen."""
    source = request.args.get("source", "")
    from auth import is_admin
    # Someone with a role (modules/roles.py) sees only what their own requests
    # and tasks ran into: others' output can hold anything
    mine = "" if is_admin() else session["username"]
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM error_log WHERE (? = '' OR source = ?) AND (? = '' OR username = ?) ORDER BY id DESC",
            (source, source, mine, mine))]
        latest = conn.execute("SELECT MAX(id) FROM error_log").fetchone()[0] or 0
    seen = _seen()
    for r in rows:
        r["new"] = r["id"] > seen
    if latest > seen:
        set_prefs(session["username"], {"errors-seen": latest})
    return jsonify(rows)


@errors_bp.route("/api/errors/<int:error_id>", methods=["DELETE"])
@login_required
def delete_error(error_id):
    with get_db() as conn:
        conn.execute("DELETE FROM error_log WHERE id = ?", (error_id,))
    return jsonify({"ok": True})


@errors_bp.route("/api/errors", methods=["DELETE"])
@login_required
def clear_errors():
    with get_db() as conn:
        conn.execute("DELETE FROM error_log")
    return jsonify({"ok": True})
