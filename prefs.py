#!/usr/bin/env python3
"""Per-user preferences (appearance, language, tab title, sidebar), stored as JSON in user_prefs.

Only keys in PREF_KEYS are accepted. A value of None deletes the key, which
means "use the default".
"""

import json
import logging

from db import get_db

logger = logging.getLogger(__name__)

def _tab_title(v) -> bool:
    from appearance import TAB_TITLES  # appearance imports this module
    return v in TAB_TITLES


def _language(v) -> bool:
    import i18n  # imports prefs when it picks a language
    return i18n.known(v)


# key -> check(value) -> bool
PREF_KEYS = {
    "mode": lambda v: v in ("light", "dark"),
    "theme": lambda v: isinstance(v, str) and len(v) <= 64,
    "font-sans": lambda v: isinstance(v, str) and len(v) <= 64,
    "font-mono": lambda v: isinstance(v, str) and len(v) <= 64,
    "tab-title": _tab_title,
    "language": _language,
    "sidebar-hidden": lambda v: isinstance(v, list) and len(v) <= 100
                                and all(isinstance(i, str) and len(i) <= 64 for i in v),
    # Sidebar items that are hidden by default (features not installed from the
    # Features page, pages most people don't need), shown anyway
    "sidebar-shown": lambda v: isinstance(v, list) and len(v) <= 100
                               and all(isinstance(i, str) and len(i) <= 64 for i in v),
    # Sidebar order the user chose: {section: [item ids]}
    "sidebar-order": lambda v: isinstance(v, dict) and len(v) <= 20
                               and all(isinstance(k, str) and len(k) <= 64 and isinstance(l, list)
                                       and len(l) <= 100
                                       and all(isinstance(i, str) and len(i) <= 64 for i in l)
                                       for k, l in v.items()),
    # Dashboard layout: {"order": [widget ids], "hidden": [widget ids], "range": "1h"}
    "dashboard": lambda v: isinstance(v, dict) and set(v) <= {"order", "hidden", "range"}
                           and all(isinstance(v.get(k, []), list) and len(v.get(k, [])) <= 100
                                   and all(isinstance(i, str) and len(i) <= 64 for i in v.get(k, []))
                                   for k in ("order", "hidden"))
                           and v.get("range", "1h") in ("1h", "6h", "24h", "7d"),
    # How the background picture is shown: {"tint": 0-100 (%), "blur": 0-40 (px),
    # "glass": bool, "sidebar": bool}; the picture itself is a file (appearance.py)
    "background": lambda v: isinstance(v, dict) and set(v) <= {"tint", "blur", "glass", "sidebar"}
                            and all(isinstance(v.get(k, 0), int) and not isinstance(v.get(k, 0), bool)
                                    for k in ("tint", "blur"))
                            and 0 <= v.get("tint", 0) <= 100 and 0 <= v.get("blur", 0) <= 40
                            and all(isinstance(v.get(k, False), bool) for k in ("glass", "sidebar")),
    # Newest error_log id the user has seen on the Errors page
    "errors-seen": lambda v: isinstance(v, int) and not isinstance(v, bool) and v >= 0,
}


def get_prefs(username: str) -> dict:
    if not username:
        return {}
    try:
        with get_db() as conn:
            rows = conn.execute("SELECT key, value FROM user_prefs WHERE username = ?",
                                (username,)).fetchall()
    except Exception as e:
        # e.g. the table doesn't exist yet on a database from before this feature
        logger.warning(f"Could not read prefs for {username}: {e}")
        return {}
    prefs = {}
    for r in rows:
        try:
            prefs[r["key"]] = json.loads(r["value"])
        except (TypeError, ValueError):
            pass
    return prefs


def set_prefs(username: str, updates: dict) -> dict:
    """Validate and store updates, all or nothing; returns {key: error}."""
    errors = {}
    for key, value in updates.items():
        check = PREF_KEYS.get(key)
        if check is None:
            errors[key] = "unknown preference"
        elif value is not None and not check(value):
            errors[key] = "invalid value"
    if errors:
        return errors
    with get_db() as conn:
        for key, value in updates.items():
            if value is None:
                conn.execute("DELETE FROM user_prefs WHERE username = ? AND key = ?", (username, key))
            else:
                conn.execute(
                    "INSERT INTO user_prefs (username, key, value, updated_at) "
                    "VALUES (?, ?, ?, CURRENT_TIMESTAMP) "
                    "ON CONFLICT(username, key) DO UPDATE SET value = excluded.value, "
                    "updated_at = excluded.updated_at",
                    (username, key, json.dumps(value)))
    return {}
