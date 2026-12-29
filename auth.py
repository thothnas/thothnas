#!/usr/bin/env python3
"""Authentication: PAM login and HMAC auto-login.

Members of the allowed group ([server] allowed_group, `thothnas`) are
administrators and run the whole NAS. Anyone else with a normal login account
(a regular user: uid in login.defs' range and a real shell) may sign in too,
but only reaches the pages marked for_users; check_access refuses the rest,
so a new section is for administrators unless it says otherwise.
They may sign in only when [server] user_logins is on (off by default).
"""

import hmac
import ipaddress
import hashlib
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import re
import logging
import math
import pwd
import grp
from functools import wraps
from typing import Optional
from urllib.parse import urlencode, urlsplit

from flask import Blueprint, current_app, g, has_request_context, render_template, request, session, redirect, \
    url_for, jsonify
from flask.sessions import SecureCookieSessionInterface

from config import load_config, _load_or_create_secret
from i18n import N_, gettext as _

logger = logging.getLogger(__name__)
auth_bp = Blueprint("auth", __name__)

USERNAME_PATTERN = re.compile(r"^[a-z0-9._-]{1,32}$", re.IGNORECASE)
_config = None


def get_config():
    global _config
    if _config is None:
        _config = load_config()
    return _config


def get_shared_secret() -> str:
    return _load_or_create_secret()


def generate_hmac_token(username: str, timestamp: float) -> str:
    secret = get_shared_secret()
    if not secret:
        return ""
    message = f"{username}:{timestamp}"
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def is_user_in_group(username: str, groupname: str) -> bool:
    try:
        group = grp.getgrnam(groupname)
        user = pwd.getpwnam(username)
        return username in group.gr_mem or user.pw_gid == group.gr_gid
    except Exception as e:
        logger.error(f"Group check failed for {username}: {e}")
        return False


def _login_defs() -> dict:
    out = {}
    try:
        with open("/etc/login.defs") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ("UID_MIN", "UID_MAX"):
                    out[parts[0]] = int(parts[1])
    except (OSError, ValueError):
        pass
    return out


NO_LOGIN_SHELLS = {"", "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"}


def account_error(username: str) -> Optional[str]:
    """Why a regular user's account may not sign in, or None. System accounts
    (outside login.defs' UID_MIN..UID_MAX) and accounts without a login shell
    (share-only users) can't; administrators aren't held to this."""
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return "no such account"
    defs = _login_defs()
    if not defs.get("UID_MIN", 1000) <= pw.pw_uid <= defs.get("UID_MAX", 60000):
        return "a system account"
    if pw.pw_shell.strip() in NO_LOGIN_SHELLS:
        return "no login shell"
    return None


def is_admin(username: Optional[str] = None) -> bool:
    """Whether username (by default whoever is logged in) is an administrator.
    Asked on every request, so taking someone out of the group takes effect
    at once; remembered for the rest of the request. A request with an
    administrator's look-only token isn't one (look_only_admin)."""
    if username is None:
        username = session.get("username")
        if not username:
            return False
        if "is_admin" not in g:
            g.is_admin = is_user_in_group(username, get_config().allowed_group) and not look_only_admin()
        return g.is_admin
    return is_user_in_group(username, get_config().allowed_group)


PAM_HELPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "tn-pam-check")
PAM_TIMEOUT = 60  # seconds
_pam_slots = threading.BoundedSemaphore(4)  # checks at the same time, so a flood of logins can't start endless processes


def pam_authenticate(username: str, password: str) -> bool:
    """Ask PAM, in a process of its own (bin/tn-pam-check says why)."""
    rhost = (request.remote_addr or "") if has_request_context() else ""
    if not _pam_slots.acquire(timeout=PAM_TIMEOUT):
        logger.error("PAM check not run: too many are running")
        return False
    try:
        r = subprocess.run([sys.executable, "-I", PAM_HELPER],
                           input=json.dumps({"username": username, "password": password, "rhost": rhost}),
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=PAM_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        logger.error(f"PAM check failed to run: {type(e).__name__}")
        return False
    finally:
        _pam_slots.release()
    if r.returncode != 0:
        logger.warning(f"PAM auth failed for {username}: {r.stderr.strip()[-200:]}")
        return False
    return True


# Wrong passwords counted here, so guessing is slow even without fail2ban
# (an optional feature): an address gets LOGIN_TRIES_ADDRESS in LOGIN_WINDOW,
# a user name LOGIN_TRIES_USER from everywhere together. That one is higher,
# so someone else's guesses don't easily lock an administrator out.
LOGIN_WINDOW = 15 * 60
LOGIN_TRIES_ADDRESS = 10
LOGIN_TRIES_USER = 50
_login_failures = {}
_login_lock = threading.Lock()
# The same answer for a wrong password and for an account that may not sign
# in, so the login page doesn't confirm passwords of accounts (Samba users)
# that can't use it; the log says which
# Kept in English (the tests, another system's add); login_page translates them
LOGIN_FAILED = N_("The user name or password is wrong, or this account can't sign in to ThothNAS.")
LOGIN_THROTTLED = N_("Too many failed sign-ins. Wait a few minutes, then try again.")


def _login_keys(username, address):
    return [("addr", address or ""), ("user", (username or "").lower())]


def _recent_login_failures(key) -> int:
    """Call with _login_lock held."""
    cutoff = time.time() - LOGIN_WINDOW
    recent = [t for t in _login_failures.get(key, ()) if t > cutoff]
    if recent:
        _login_failures[key] = recent
    else:
        _login_failures.pop(key, None)
    return len(recent)


def _throttled(username, address) -> bool:
    """Call with _login_lock held."""
    addr, user = _login_keys(username, address)
    return (_recent_login_failures(addr) >= LOGIN_TRIES_ADDRESS
            or _recent_login_failures(user) >= LOGIN_TRIES_USER)


def login_throttled(username, address) -> bool:
    """Too many wrong passwords lately from address, or for username."""
    with _login_lock:
        return _throttled(username, address)


# Names and addresses kept at most: guesses at endless made-up user names
# mustn't fill the memory. Over it, ones that left the window go first, then
# those whose last failure is oldest (a guesser's own address, failing all
# the time, is the newest)
LOGIN_KEYS_MAX = 20000


def _count_failure(username, address):
    """Call with _login_lock held."""
    for key in _login_keys(username, address):
        _login_failures.setdefault(key, []).append(time.time())
    if len(_login_failures) > LOGIN_KEYS_MAX:
        for key in list(_login_failures):
            _recent_login_failures(key)
        extra = len(_login_failures) - LOGIN_KEYS_MAX
        if extra > 0:
            for key in sorted(_login_failures, key=lambda k: _login_failures[k][-1])[:extra]:
                del _login_failures[key]


def login_failed(username, address):
    with _login_lock:
        _count_failure(username, address)


def _begin_login(username, address) -> bool:
    """Whether another try is allowed. It counts as a wrong password until
    login_succeeded, so many tries at the same moment can't all get in before
    the first one is counted."""
    with _login_lock:
        if _throttled(username, address):
            return False
        _count_failure(username, address)
        return True


def login_succeeded(username, address):
    with _login_lock:
        for key in _login_keys(username, address):
            _login_failures.pop(key, None)


def check_password(username: str, password: str) -> Optional[str]:
    """pam_authenticate with the throttle: None when the password is right,
    else what to tell the person. Wrong ones leave the line fail2ban reads."""
    address = request.remote_addr
    if not _begin_login(username, address):
        logger.warning(f"Login throttled: {username} from {address} (too many failed sign-ins)")
        return LOGIN_THROTTLED
    if not pam_authenticate(username, password):
        # The address is what fail2ban's thothnas jail bans
        logger.warning(f"Failed login for {username} from {address}")
        return LOGIN_FAILED
    login_succeeded(username, address)
    return None


def check_login(username: str, password: str) -> Optional[str]:
    """Why username and password can't log in, or None if they can. Also used
    when another system is added (modules/systems.py), so the same rules and
    the same log lines for fail2ban apply."""
    if not username or not password:
        return N_("Username and password are required.")
    if username.lower() == "root":
        logger.warning(f"Root login attempt blocked from {request.remote_addr}")
        return N_("Root login is not permitted.")
    if not USERNAME_PATTERN.fullmatch(username):
        return N_("Invalid username format.")
    error = check_password(username, password)
    if error:
        return error
    if not is_admin(username):
        if not get_config().user_logins:
            logger.warning(f"Login blocked: {username} (only administrators may sign in), from {request.remote_addr}")
            return LOGIN_FAILED
        why = account_error(username)
        if why:
            logger.warning(f"Login blocked: {username} ({why}), from {request.remote_addr}")
            return LOGIN_FAILED
    return None


# --- Logins the server can end ---
# The login is a signed cookie, which can't be taken back: a copy would work
# until it timed out. So each login has an id kept in login_sessions until
# sign-out, and app.py logs out a cookie whose id is gone.

SEEN_EVERY = 60  # seconds between updates of a login's last_seen


def _session_lifetime() -> float:
    # An hour more than the cookie's, so a row never goes before its cookie
    return max(5, get_config().session_timeout) * 60 + 3600


def start_session(username: str):
    from db import get_db
    session.clear()
    sid, now = secrets.token_urlsafe(24), time.time()
    with get_db() as conn:
        conn.execute("DELETE FROM login_sessions WHERE last_seen < ?", (now - _session_lifetime(),))
        conn.execute("INSERT INTO login_sessions (sid, username, created, last_seen) VALUES (?, ?, ?, ?)",
                     (sid, username, now, now))
    session["username"], session["sid"] = username, sid
    session.permanent = True


def end_session():
    from db import get_db
    sid = session.get("sid")
    if sid:
        with get_db() as conn:
            conn.execute("DELETE FROM login_sessions WHERE sid = ?", (sid,))
    session.clear()


def end_other_sessions(username: str):
    """After a password change: logins elsewhere (maybe a stolen cookie) end."""
    from db import get_db
    with get_db() as conn:
        conn.execute("DELETE FROM login_sessions WHERE username = ? AND sid != ?",
                     (username, session.get("sid") or ""))


def session_ok() -> bool:
    """False for a login that was signed out, or that has no id (from
    before ids). A request another system signed, or one with an API token,
    has no cookie to check."""
    from db import get_db
    from modules.systems import signed_user
    if not session.get("username") or signed_user(request.environ) or api_token(request.environ):
        return True
    sid = session.get("sid")
    if not isinstance(sid, str):
        return False
    now = time.time()
    with get_db() as conn:
        row = conn.execute("SELECT username, last_seen FROM login_sessions WHERE sid = ?", (sid,)).fetchone()
        if not row or row["username"] != session["username"]:
            return False
        if now - row["last_seen"] > SEEN_EVERY:
            conn.execute("UPDATE login_sessions SET last_seen = ? WHERE sid = ?", (now, sid))
    return True


def safe_next(value) -> str:
    """Where to go after signing in: a path on this server, never elsewhere."""
    value = str(value or "/")
    if not value.startswith("/") or value.startswith(("//", "/\\")) or any(c in value for c in "\r\n\t"):
        return "/"
    return value


def same_origin() -> bool:
    """A request that changes something came from ThothNAS's own pages.
    Browsers send Origin (or at least Referer) on such requests, and another
    site can't make them lie. Without either it isn't a browser's request
    (scripts, tests), so there is no cookie to misuse. X-Forwarded-Host is
    for a reverse proxy that rewrites Host, and believed only from one
    (forwarding_proxy): from anyone else it would be a name of the sender's
    choosing."""
    source = request.headers.get("Origin") or request.headers.get("Referer")
    if not source:
        return True
    try:
        netloc = urlsplit(source).netloc.lower()
    except ValueError:
        return False
    hosts = {request.host.lower()}
    forwarded = request.headers.get("X-Forwarded-Host", "").split(",")[0].strip().lower()
    if forwarded and forwarding_proxy():
        hosts.add(forwarded)
    return bool(netloc) and netloc in hosts


# Set by modules/proxy.py's ProxiedRequests on a request that came through
# ThothNAS's own reverse proxy (it carried the proxy's key)
PROXIED_KEY = "thothnas.proxied"


def forwarding_proxy() -> bool:
    """The request came from a reverse proxy: ThothNAS's own, one on this
    machine, or one in [server] trusted_proxies."""
    if request.environ.get(PROXIED_KEY):
        return True
    try:
        addr = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return False
    # ::ffff:127.0.0.1, from a server listening on both kinds of address
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.is_loopback:
        return True
    for entry in (getattr(get_config(), "trusted_proxies", "") or "").split():
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


HTTPS_COOKIE = "session_https"


class LoginCookie(SecureCookieSessionInterface):
    """The login cookie is marked secure (never sent over plain HTTP) when the
    browser uses HTTPS through a reverse proxy too, not only with ThothNAS's
    own HTTPS. It has a name of its own then: cookies don't know ports, and a
    browser keeps a plain page (http://nas:8088) from replacing a secure
    cookie of the same name, so signing in there would silently fail."""

    @staticmethod
    def _https_proxy(app) -> bool:
        if app.config["SESSION_COOKIE_SECURE"]:
            return False  # always secure, under the usual name
        proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
        # Browsers send a secure cookie back over HTTPS only, so having it says
        # HTTPS as well, for a proxy that leaves the header out for the terminal
        return (request.is_secure or HTTPS_COOKIE in request.cookies
                or (proto == "https" and forwarding_proxy()))

    def get_cookie_name(self, app):
        return HTTPS_COOKIE if self._https_proxy(app) else super().get_cookie_name(app)

    def get_cookie_secure(self, app):
        return self._https_proxy(app) or super().get_cookie_secure(app)


def still_signed_in(user, sid) -> bool:
    """For a connection kept open after its request (a console): whether the
    login that opened it may still use it, i.e. not signed out and still an
    administrator. A request another system signed, or one with an API
    token, has no login id; that system checks its own."""
    if not is_admin(user):
        return False
    if not isinstance(sid, str):
        return True
    from db import get_db
    with get_db() as conn:
        row = conn.execute("SELECT username FROM login_sessions WHERE sid = ?", (sid,)).fetchone()
    return bool(row) and row["username"] == user


def websocket_from_here() -> bool:
    """A WebSocket was opened by one of ThothNAS's own pages. A browser sends
    the login cookie with a WebSocket whatever page opens it, and always
    sends Origin, so a WebSocket without one is refused (unlike
    same_origin). A request another system signed, or one with an API
    token, has no cookie to misuse."""
    from modules.systems import signed_user
    if signed_user(request.environ) or bearer(request.environ) is not None:
        return True
    return bool(request.headers.get("Origin")) and same_origin()


def check_request_source():
    """before_request, first of all: refuse changes asked for by another
    site's page (CSRF), and log out a login signed out elsewhere."""
    if request.method not in ("GET", "HEAD", "OPTIONS") and not same_origin():
        logger.warning(f"Refused {request.method} {request.path} from another site "
                       f"({request.headers.get('Origin') or request.headers.get('Referer')})")
        return jsonify({"error": _("this request came from another website, so it was refused")}), 403
    if not session_ok():
        session.clear()
    return None


CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def check_url_values():
    """before_request: names taken from the address (/api/users/<name>/...)
    aren't stripped like form fields, and a check written ^...$ lets a
    trailing line break through. None of them is ever meant to hold one."""
    if any(isinstance(v, str) and CONTROL_RE.search(v) for v in (request.view_args or {}).values()):
        return jsonify({"error": _("the address holds a line break or another control character")}), 400
    return None


# --- API tokens (modules/apitokens.py) ---
# A script sends "Authorization: Bearer tn_..." and gets a session of its own
# for the token's owner (app.py's session interface), with no cookie read or
# set. It can do what its owner can, and a 'read' token only GET requests.

TOKEN_KEY = "thothnas.api_token"
TOKEN_PREFIX = "tn_"


def token_hash(token: str) -> str:
    # Tokens are 256 random bits, so a plain hash can't be guessed back
    return hashlib.sha256(token.encode()).hexdigest()


def bearer(environ) -> Optional[str]:
    h = environ.get("HTTP_AUTHORIZATION", "")
    return h[7:].strip() if h[:7].lower() == "bearer " else None


def api_token(environ) -> Optional[dict]:
    """The api_tokens row of a request's valid token, or None. Checked once
    per request: expired, revoked, and an owner who may no longer sign in all
    fail."""
    if TOKEN_KEY in environ:
        return environ[TOKEN_KEY] or None
    token = bearer(environ)
    if token is None:
        return None
    from db import get_db
    row, now = None, int(time.time())
    if token.startswith(TOKEN_PREFIX) and len(token) < 200:
        with get_db() as conn:
            r = conn.execute("SELECT * FROM api_tokens WHERE token_hash = ?", (token_hash(token),)).fetchone()
        if _token_ok(r, now):
            row = dict(r)
    environ[TOKEN_KEY] = row or False
    if row and now - (row["last_used"] or 0) > SEEN_EVERY:
        address = environ.get("REMOTE_ADDR", "")
        with get_db() as conn:
            conn.execute("UPDATE api_tokens SET last_used = ?, last_address = ? WHERE id = ?", (now, address, row["id"]))
    return row


def _token_ok(r, now) -> bool:
    return bool(r) and (not r["expires"] or r["expires"] > now) and not token_owner_error(dict(r)) \
        and (is_admin(r["username"]) or not account_error(r["username"]))


def token_still_valid(token_id) -> bool:
    """For what a token opened that outlasts its request (the terminal's
    socket, which keeps the row it was checked with): revoked, expired or
    an owner who may no longer sign in all end it."""
    from db import get_db
    with get_db() as conn:
        r = conn.execute("SELECT * FROM api_tokens WHERE id = ?", (token_id,)).fetchone()
    return _token_ok(r, int(time.time()))


SHADOW = "/etc/shadow"


def _shadow_entry(username) -> Optional[list]:
    """The account's fields in shadow, or None (no line, or not root)."""
    try:
        with open(SHADOW) as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if parts[0] == username and len(parts) > 1:
                    return parts
    except OSError:
        pass
    return None


def account_locked(username) -> bool:
    """Whether the account's password is locked (usermod -L, passwd -l) or
    the account has expired: a token must stop with the password. False when
    shadow can't be read (not root)."""
    parts = _shadow_entry(username)
    if not parts:
        return False
    expire = parts[7] if len(parts) > 7 else ""
    return parts[1].startswith("!") or (expire.isdigit() and int(expire) <= time.time() // 86400)


def password_stamp(username, key: str) -> str:
    """Changes when the account's password does, or it's locked or unlocked,
    however that's done (ThothNAS, passwd, usermod): what a login that lasts
    days keeps, so it ends with the password. Keyed, so it says nothing of the
    hash; "" when shadow can't be read."""
    parts = _shadow_entry(username)
    if not parts:
        return ""
    return hmac.new(key.encode(), parts[1].encode(), hashlib.sha256).hexdigest()[:16]


def token_owner_error(row) -> Optional[str]:
    """Why a token's owner can't use it any more, or None: the account is
    gone, locked or expired, or is a new account with the old one's name
    (another uid). A token from before uids were kept takes its owner's now."""
    try:
        uid = pwd.getpwnam(row["username"]).pw_uid
    except KeyError:
        return "no such account"
    if row.get("uid") is None:
        from db import get_db
        with get_db() as conn:
            conn.execute("UPDATE api_tokens SET uid = ? WHERE id = ? AND uid IS NULL", (uid, row["id"]))
    elif row["uid"] != uid:
        return "a new account with the same name"
    if account_locked(row["username"]):
        return "the account is locked"
    return None


def revoke_tokens(username):
    """Delete an account's API tokens (when the account is deleted)."""
    from db import get_db
    with get_db() as conn:
        conn.execute("DELETE FROM api_tokens WHERE username = ?", (username,))


def token_session(environ, path) -> Optional[dict]:
    """For app.py's session interface: None when the request names no token,
    else the session it gets, which is empty unless the token is valid.
    Socket handlers (the terminal) don't pass through check_api_token, so a
    read-only token gets no login there at all."""
    if bearer(environ) is None:
        return None
    token = api_token(environ)
    if token and (token["scope"] == "full" or not path.startswith("/socket.io")):
        return {"username": token["username"]}
    return {}


def look_only_admin() -> bool:
    """A request with an administrator's look-only token. It gets what a role
    could view: every section at most at view (roles.py), and like any role
    holder, what roles.hide blanks blanked and only its owner's own tasks and
    share links. Sections no role may view hold keys and passwords that could
    make changes, so the token can't read them."""
    if not has_request_context():
        return False
    row = api_token(request.environ)
    return bool(row and row["scope"] == "read" and is_user_in_group(row["username"], get_config().allowed_group))


def check_api_token():
    """before_request, after check_request_source: a request that names a token is refused unless
    it's valid, and a read-only token only reads."""
    if bearer(request.environ) is None:
        return None
    row = api_token(request.environ)
    if not row:
        # The line fail2ban counts, like a wrong password
        logger.warning(f"Failed login for API-token from {request.remote_addr}")
        return jsonify({"error": _("the API token isn't valid: it's wrong, expired or revoked")}), 401
    if row["scope"] == "read" and (request.method not in ("GET", "HEAD", "OPTIONS")
                                   or request.path.startswith("/socket.io")):
        return jsonify({"error": _("this API token can only read")}), 403
    if row["scope"] == "read" and is_admin(row["username"]) and read_token_refused():
        return jsonify({"error": _("a look-only token can't read secrets, the database or files' contents; "
                                   "use a token that may do everything")}), 403
    return None


# GETs a look-only token of an administrator can't make, though they only
# read: what they hand out would let it do more than look. Files' contents
# are read as root (/etc/thothnas.secret signs logins), the database holds
# every stored password and key, another system can't tell the token only
# reads, and admin_required routes export keys
READ_REFUSED_BLUEPRINTS = {"db"}
READ_REFUSED_ENDPOINTS = {"filebrowser.api_download", "filebrowser.api_zip", "filebrowser.api_text",
                          "filebrowser.api_preview", "systems.proxy"}


def read_token_refused() -> bool:
    if request.blueprint in READ_REFUSED_BLUEPRINTS or request.endpoint in READ_REFUSED_ENDPOINTS:
        return True
    view = current_app.view_functions.get(request.endpoint)
    return getattr(view, "_for_users", None) is False


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("username"):
            return redirect(url_for("auth.login_page", next=request.path))
        return f(*args, **kwargs)
    return decorated


# --- Who may use what ---
# Everything is for administrators unless marked for_users (a blueprint, or a
# view). admin_required takes a view of such a blueprint back.

_USER_BLUEPRINTS = set()


def for_users(obj):
    """Let regular users use a blueprint or a view."""
    if isinstance(obj, Blueprint):
        _USER_BLUEPRINTS.add(obj.name)
    else:
        obj._for_users = True
    return obj


def operate(f):
    """A route that runs what an administrator set up (a job's Run now), for
    roles with the operate level (modules/roles.py). It takes the thing by its
    id in the URL and nothing that would make it do more; the rules are in
    docs/developer/proposals/roles.md. Put it under @login_required."""
    f._operate = True
    return f


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("username") and not is_admin():
            return _forbidden()
        return f(*args, **kwargs)
    decorated._for_users = False
    return decorated


def _forbidden():
    if request.method != "GET" or "/api/" in request.path or request.is_json:
        return jsonify({"error": _("only administrators can do this")}), 403
    return render_template("forbidden.html", admin_group=get_config().allowed_group), 403


def check_access():
    """before_request: a regular user only reaches what's marked for_users,
    and what their groups' roles give them (modules/roles.py)."""
    if not session.get("username") or request.endpoint in (None, "static") \
            or request.blueprint == "auth" or is_admin():
        return None
    look_only = look_only_admin()
    if not get_config().user_logins and not look_only:
        # Turned off while they were signed in
        logger.info(f"Logged out {session['username']}: only administrators may sign in")
        end_session()
        if request.method != "GET" or "/api/" in request.path or request.is_json:
            return jsonify({"error": _("only administrators can sign in to ThothNAS")}), 401
        return redirect(url_for("auth.login_page"))
    view = current_app.view_functions.get(request.endpoint)
    allowed = getattr(view, "_for_users", None)
    if allowed:
        return None
    # admin_required (_for_users False) is for administrators, whatever a role says
    if allowed is None:
        if request.blueprint in _USER_BLUEPRINTS:
            return None
        # The dashboard's own reads (system stats, services), for a look-only
        # token's dashboard; check_api_token lets it make only GETs
        if look_only and request.blueprint is None:
            return None
        from modules import roles
        if roles.allows(session["username"], request.blueprint, roles.needed(view, request.method)):
            return None
    logger.warning(f"Refused {request.method} {request.path} for {session['username']} "
                   "(not an administrator, and no role allows it)")
    return _forbidden()


_hmac_used = {}
_hmac_used_lock = threading.Lock()


def _hmac_unused(mac: str, until: float) -> bool:
    """False for a link already used: one copied from a log or the browser's
    history can't log in again while it would still be in time."""
    now = time.time()
    with _hmac_used_lock:
        for k in [k for k, t in _hmac_used.items() if t < now]:
            del _hmac_used[k]
        if mac in _hmac_used:
            return False
        _hmac_used[mac] = until
        return True


def auto_login_via_hmac():
    """Check for HMAC token in query params and auto-login if valid."""
    if session.get("username"):
        return None

    user = request.args.get("user", "")
    hmac_val = request.args.get("hmac", "")
    timestamp_str = request.args.get("ts", "")

    if not all([user, hmac_val, timestamp_str]):
        return None

    if user.lower() == "root":
        logger.warning("Root HMAC login attempt blocked")
        return None

    try:
        timestamp = float(timestamp_str)
    except ValueError:
        return None
    # "nan" parses, and compares false with everything: it would never expire
    if not math.isfinite(timestamp):
        return None

    config = get_config()
    if abs(time.time() - timestamp) > config.hmac_validity:
        logger.warning(f"Expired HMAC token for {user}")
        return None

    if not USERNAME_PATTERN.fullmatch(user):
        return None

    expected = generate_hmac_token(user, timestamp)
    if not expected or not hmac.compare_digest(expected, hmac_val):
        logger.warning(f"Invalid HMAC for {user}")
        return None

    if not is_user_in_group(user, config.allowed_group):
        logger.warning(f"HMAC valid but {user} not in group {config.allowed_group}")
        return None

    if not _hmac_unused(expected, timestamp + config.hmac_validity + 1):
        logger.warning(f"HMAC login link for {user} used a second time")
        return None

    start_session(user)
    logger.info(f"Auto-logged in via HMAC: {user}")

    clean_args = {k: v for k, v in request.args.items() if k not in ("user", "hmac", "ts")}
    return redirect(request.path + ("?" + urlencode(clean_args) if clean_args else ""))


# Two-factor login (modules/twofactor.py): after the password, the session
# holds who is waiting to give a code, for this long; the tries are counted
# in twofactor (new_attempt), not in the cookie, which could be sent again
CODE_SECONDS = 300


def _code_pending() -> Optional[str]:
    user = session.get("2fa_user")
    if user and time.time() - session.get("2fa_since", 0) < CODE_SECONDS:
        return user
    return None


def _logged_in(username, next_url, how=""):
    start_session(username)
    logger.info(f"Login: {username}{how}")
    return redirect(safe_next(next_url))


@auth_bp.route("/login", methods=["GET", "POST"])
def login_page():
    if session.get("username"):
        return redirect(url_for("dashboard"))

    error = None
    next_url = safe_next(request.args.get("next"))
    code_user = _code_pending()

    if request.method == "POST" and request.form.get("cancel"):
        session.clear()
        return redirect(url_for("auth.login_page"))
    if request.method == "POST" and "code" in request.form:
        if not code_user:
            session.clear()
            error = _("That took too long. Sign in again.")
        else:
            from modules import twofactor
            attempt = session.get("2fa_attempt")
            if not twofactor.attempt_open(attempt):
                # Its tries were used up (an earlier cookie sent again), or it timed out
                session.clear()
                return render_template("login.html", error=_("Too many wrong codes. Sign in again."),
                                       next=next_url, config=get_config(), code_user=None)
            if twofactor.locked(code_user):
                twofactor.end_attempt(attempt)
                session.clear()
                return render_template("login.html", error=_("Too many wrong codes. Wait a few minutes, then sign "
                                       "in again."), next=next_url, config=get_config(), code_user=None)
            how = twofactor.verify(code_user, request.form.get("code", ""))
            if how:
                twofactor.end_attempt(attempt)
                return _logged_in(code_user, session.get("2fa_next"),
                                  " (with a recovery code)" if how == "recovery" else " (two-factor)")
            # The same line as a wrong password, so fail2ban counts wrong codes too
            logger.warning(f"Failed login for {code_user} from {request.remote_addr}")
            if not twofactor.attempt_failed(attempt):
                session.clear()
                code_user = None
                error = _("Too many wrong codes. Sign in again.")
            else:
                error = _("That code isn't right. Use the code the app shows now, or a recovery code.")
    elif request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        next_url = safe_next(request.form.get("next"))

        error = check_login(username, password)
        if error:
            error = _(error)
        else:
            from modules import twofactor
            if not twofactor.required(username):
                return _logged_in(username, next_url)
            session.clear()
            session.update({"2fa_user": username, "2fa_since": time.time(), "2fa_next": next_url,
                            "2fa_attempt": twofactor.new_attempt()})
            return redirect(url_for("auth.login_page"))
    elif session.get("2fa_user") and not code_user:
        session.clear()

    config = get_config()
    return render_template("login.html", error=error, next=next_url, config=config, code_user=code_user)


@auth_bp.route("/logout")
def logout():
    username = session.get("username", "unknown")
    end_session()
    logger.info(f"Logout: {username}")
    return redirect(url_for("auth.login_page"))


@auth_bp.route("/api/auth/status")
def auth_status():
    if session.get("username"):
        return jsonify({"authenticated": True, "username": session["username"]})
    return jsonify({"authenticated": False}), 401
