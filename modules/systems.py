#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Systems: run other ThothNAS servers from this one's web interface.

Adding a system logs in to it once with a user's password; it answers with a
key of its own for this server, and the password isn't kept. After that,
anything under /systems/<id>/ is passed on to that system, signed with the
key and naming the user logged in here. The other system checks the
signature and that the user may log in there too, and serves its own pages
and API, so systems on different ThothNAS versions work together. The
browser only ever talks to this server, so the others can be on a network
it can't reach.

On the other system SignedRequests sets SCRIPT_NAME to the prefix, so
url_for gives addresses that come back through here, and main.js adds the
prefix (window.TN_BASE) to the addresses pages build themselves.
"""

import hashlib
import hmac
import http.client
import json
import logging
import re
import secrets
import select
import ssl
import tempfile
import threading
import time
from urllib.parse import quote, urlsplit

from flask import Blueprint, Response, jsonify, render_template, request, session
from werkzeug.wsgi import ClosingIterator

from appearance import short_hostname
from auth import (LOGIN_FAILED, USERNAME_PATTERN, check_login, get_config, is_user_in_group, login_required,
                  still_signed_in, websocket_from_here)
from db import get_db
from i18n import N_, gettext as _
from modules import svc

logger = logging.getLogger(__name__)
systems_bp = Blueprint("systems", __name__)

ENVIRON_KEY = "thothnas.signed"
WINDOW = 120                     # seconds a signed request is good for; the clocks must agree this well
TIMEOUT = 300                    # a long poll or a slow route may take a while to answer
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$|^\[[0-9A-Fa-f:.]+\]$")
PREFIX_RE = re.compile(r"^(/systems/\d+)+$")
NODE_RE = re.compile(r"^https?://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])$")
METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
# Passed on in each direction; cookies never are, as each side has its own login
REQUEST_HEADERS = ("Content-Type", "Accept", "Accept-Language", "X-Background", "X-Requested-With",
                   "Range", "If-None-Match", "If-Modified-Since")
# A WebSocket's handshake, passed on (no extensions: the bytes are relayed as they are)
WS_REQUEST_HEADERS = ("Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol")
WS_RESPONSE_HEADERS = {"upgrade", "connection", "sec-websocket-accept", "sec-websocket-protocol"}
WS_RECHECK = 30                  # seconds between checks that a WebSocket's login may still use it
RESPONSE_HEADERS = {"content-type", "content-length", "content-disposition", "content-range", "accept-ranges",
                    "etag", "last-modified", "location", "x-frame-options", "x-tn-refused", "cache-control"}


# Off until the owner turns it on: another system's pages run in this one's
# web interface with the administrator's login here, so one taken over could
# act here too (docs/developer/05-systems.md, Trust)
PREFIX = "systems_"
DEFAULTS = {"run_others": "0"}
OFF = N_("running other systems from this one is turned off; turn it on on the Systems page")


def running_others() -> bool:
    return svc.settings(PREFIX, DEFAULTS)["run_others"] == "1"


class Refused(Exception):
    pass


class CertChanged(Exception):
    pass


class Unreachable(RuntimeError):
    """No answer from the other system, or only from a proxy before it: worth trying again."""


def sign(key: str, fields) -> str:
    return hmac.new(key.encode(), "\n".join(fields).encode(), hashlib.sha256).hexdigest()


def _fields(peer_id, ts, nonce, method, path, user, prefix, via, node, body=None, content_type=""):
    """What a signature covers: who, when, which request, and where it's shown.
    Version 2 (body given: its SHA-256) covers the body and its type too, so
    nobody between the two systems can change what a POST asks for."""
    if body is None:
        return ["tn1", str(peer_id), str(ts), nonce, method, path, user, prefix, via, node]
    return ["tn2", str(peer_id), str(ts), nonce, method, path, user, prefix, via, node, body, content_type]


EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Bodies are kept in memory up to this size while checked, on disk above it.
# A VM being moved here comes in pieces of this size (modules/vmmigrate.py),
# which shouldn't all be written to the system disk first
SPOOL_MEMORY = 16 * 1024 * 1024


def _spool(stream, length=None):
    """(file positioned at 0, SHA-256) of length bytes of stream, or all of it."""
    digest, out = hashlib.sha256(), tempfile.SpooledTemporaryFile(max_size=SPOOL_MEMORY)
    left = length
    while left is None or left > 0:
        chunk = stream.read(65536 if left is None else min(65536, left))
        if not chunk:
            break
        digest.update(chunk)
        out.write(chunk)
        if left is not None:
            left -= len(chunk)
    out.seek(0)
    if left:
        out.close()
        raise Refused("the request's body ended early")
    return out, digest.hexdigest()


# --- The system being run: checking signed requests ---

_nonces = {}
_nonces_lock = threading.Lock()


def _fresh(nonce: str) -> bool:
    """False for a nonce already seen, so a signed request can't be sent twice."""
    now = time.time()
    with _nonces_lock:
        for n in [n for n, t in _nonces.items() if t < now]:
            del _nonces[n]
        if nonce in _nonces:
            return False
        _nonces[nonce] = now + 2 * WINDOW
        return True


def _raw_path(environ) -> str:
    """The path and query as sent, which is what was signed."""
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if raw:
        return raw
    qs = environ.get("QUERY_STRING")
    return quote(environ.get("PATH_INFO", "")) + (f"?{qs}" if qs else "")


def verify(environ) -> dict:
    """Who a signed request comes from and is for; Refused says why not."""
    parts = environ.get("HTTP_X_TN_SIGN", "").split()
    if len(parts) != 5 or parts[0] not in ("1", "2") or not parts[1].isdigit():
        raise Refused("the request was signed in a way this ThothNAS version doesn't understand")
    version, peer_id, ts, nonce, sig = parts
    body = None
    if version == "2":
        body = environ.get("HTTP_X_TN_BODY", "")
        if not SHA256_RE.fullmatch(body):
            raise Refused("the request's details aren't valid")
    elif environ.get("REQUEST_METHOD") not in ("GET", "HEAD") or _content_length(environ) \
            or environ.get("HTTP_TRANSFER_ENCODING"):
        # Version 1 (older ThothNAS) didn't sign the body, so only requests without one
        raise Refused("the system running this one has an older ThothNAS; update it to make changes here")
    user = environ.get("HTTP_X_TN_USER", "")
    prefix = environ.get("HTTP_X_TN_PREFIX", "")
    via = environ.get("HTTP_X_TN_VIA", "")
    node = environ.get("HTTP_X_TN_NODE", "")
    with get_db() as conn:
        peer = conn.execute("SELECT * FROM system_peers WHERE id = ?", (int(peer_id),)).fetchone()
    if not peer:
        raise Refused("this system no longer lets the other one run it; remove it there and add it again")
    try:
        skew = abs(time.time() - float(ts))
    except ValueError:
        skew = WINDOW + 1
    # "nan" parses, and compares false with everything: it would never expire
    if not skew <= WINDOW:
        raise Refused("the two systems' clocks differ by more than two minutes; check their time settings")
    expected = sign(peer["key"], _fields(peer_id, ts, nonce, environ.get("REQUEST_METHOD", ""),
                                         _raw_path(environ), user, prefix, via, node, body,
                                         environ.get("CONTENT_TYPE", "") if body is not None else ""))
    if not hmac.compare_digest(expected, sig):
        raise Refused("the request's signature is wrong")
    if not _fresh(nonce):
        raise Refused("the same signed request was sent twice")
    if not PREFIX_RE.fullmatch(prefix) or not NAME_RE.fullmatch(via) or (node and not NODE_RE.fullmatch(node)):
        raise Refused("the request's details aren't valid")
    if (not USERNAME_PATTERN.fullmatch(user) or user.lower() == "root"
            or not is_user_in_group(user, get_config().allowed_group)):
        raise Refused(f"the user {user} may not log in to ThothNAS on this system")
    if not peer["last_used"] or peer["last_used"] < time.strftime("%Y-%m-%d %H:%M", time.gmtime(time.time() - 60)):
        with get_db() as conn:
            conn.execute("UPDATE system_peers SET last_used = CURRENT_TIMESTAMP, address = ? WHERE id = ?",
                         (environ.get("REMOTE_ADDR"), peer["id"]))
    return {"user": user, "peer": peer["id"], "prefix": prefix, "via": via, "node": node, "body": body}


class SignedRequests:
    """WSGI middleware for requests another system passed on. It sits outside
    Socket.IO's, so the terminal's connection is checked too, and Socket.IO
    keeps this environ for the connection's later messages."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        if "HTTP_X_TN_SIGN" in environ:
            # The login comes from the signature alone
            environ.pop("HTTP_COOKIE", None)
            try:
                signed = verify(environ)
                if signed["body"] is not None:
                    _check_body(environ, signed["body"])
                environ[ENVIRON_KEY] = signed
            except Refused as e:
                logger.warning(f"Refused a request passed on from {environ.get('REMOTE_ADDR')}: {e}")
                body = json.dumps({"error": str(e)}).encode()
                start_response("401 UNAUTHORIZED", [("Content-Type", "application/json"),
                                                     ("Content-Length", str(len(body))), ("X-TN-Refused", "1")])
                return [body]
            environ["SCRIPT_NAME"] = signed["prefix"]
            if signed["body"] is not None:
                # The spooled body goes once the reply has been sent
                return ClosingIterator(self.wsgi_app(environ, start_response), [environ["wsgi.input"].close])
        return self.wsgi_app(environ, start_response)


def _content_length(environ) -> int:
    try:
        return max(0, int(environ.get("CONTENT_LENGTH") or 0))
    except ValueError:
        raise Refused("the request's length isn't valid")


def _check_body(environ, expected):
    """Read the body (only once the signature is right, so nobody without the
    key can make this spool anything) and put it back for the app if it is
    the one that was signed."""
    if environ.get("HTTP_TRANSFER_ENCODING"):
        raise Refused("the request's body must have a length")
    body, digest = _spool(environ["wsgi.input"], _content_length(environ))
    if not hmac.compare_digest(digest, expected):
        body.close()
        raise Refused("the request's body isn't the one that was signed")
    environ["wsgi.input"] = body


def signed_user(environ):
    """The user a verified signed request is for, or None (app.py's sessions)."""
    signed = environ.get(ENVIRON_KEY)
    return signed["user"] if signed else None


@systems_bp.app_context_processor
def inject_managed_via():
    return {"managed_via": request.environ.get(ENVIRON_KEY)}


VERSION_HEADER = "X-TN-Version"
_version = None


def own_version() -> str:
    """This ThothNAS's version, read once: an upgrade restarts the server."""
    global _version
    if _version is None:
        from modules.configbackup import thothnas_version
        _version = thothnas_version()
    return _version


@systems_bp.after_app_request
def prefix_location(response):
    """Redirects to a bare path would leave the system being run; url_for's
    already have the prefix. A reply to the system running this one carries
    this one's version, so its menu and Systems page stay up to date after an
    upgrade (only to that system: signed requests)."""
    signed = request.environ.get(ENVIRON_KEY)
    if signed:
        response.headers[VERSION_HEADER] = own_version()
    loc = response.headers.get("Location", "")
    if signed and loc.startswith("/") and not loc.startswith("//") \
            and not (loc + "/").startswith(signed["prefix"] + "/"):
        response.headers["Location"] = signed["prefix"] + loc
    return response


# --- The system running others: passing requests on ---

def _node(node_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM systems WHERE id = ?", (node_id,)).fetchone()
    return dict(row) if row else None


def _check_url(url: str) -> str:
    """scheme://host[:port], nothing else; ValueError says what's wrong."""
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        raise ValueError(_("that isn't a web address"))
    if u.scheme not in ("http", "https") or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username:
        raise ValueError(_("enter the address you open the other system's ThothNAS at, like "
                           "https://192.168.1.20:5000"))
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    if not HOST_RE.fullmatch(host):
        raise ValueError(_("the host name isn't valid"))
    return f"{u.scheme}://{host}" + (f":{port}" if port else "")


def _connect(url: str, pinned=None, timeout=TIMEOUT):
    """A connection to url and its certificate's SHA-256. ThothNAS mostly has
    self-signed certificates, so the one seen when the system was added is
    pinned instead of checked against a CA."""
    u = urlsplit(url)
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=timeout)
        conn.connect()
        cert = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if pinned and not hmac.compare_digest(cert, pinned):
            conn.close()
            raise CertChanged()
        return conn, cert
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    conn.connect()
    return conn, None


def _signed_headers(node, method, path, prefix, body=EMPTY_SHA256, content_type="", user=None) -> dict:
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    user, via = session.get("username", "") if user is None else user, short_hostname()
    u = urlsplit(node["url"])
    host = f"{u.scheme}://" + (f"[{u.hostname}]" if ":" in u.hostname else u.hostname)
    sig = sign(node["key"], _fields(node["peer_id"], ts, nonce, method, path, user, prefix, via, host,
                                    body, content_type))
    return {"X-TN-Sign": f"2 {node['peer_id']} {ts} {nonce} {sig}", "X-TN-User": user,
            "X-TN-Prefix": prefix, "X-TN-Via": via, "X-TN-Node": host, "X-TN-Body": body}


def _request(node, method, path, body=None, headers=None, prefix=None, timeout=TIMEOUT, user=None):
    """Sends a signed request to node; returns (connection, response).
    A certificate seen for the first time since it was reset is pinned.
    prefix and user are this request's own unless given.
    body: bytes, or a stream (read here first, as the signature covers it)."""
    prefix = prefix or f"{request.script_root}/systems/{node['id']}"
    headers = dict(headers or {})
    spooled = None
    if body is None or isinstance(body, (bytes, bytearray)):
        digest = hashlib.sha256(body or b"").hexdigest()
    else:
        spooled, digest = _spool(body, int(headers["Content-Length"]) if "Content-Length" in headers else None)
        body = spooled
        headers["Content-Length"] = str(spooled.seek(0, 2))
        spooled.seek(0)
    conn = None
    try:
        conn, cert = _connect(node["url"], node["cert_sha256"], timeout)
        if cert and not node["cert_sha256"]:
            with get_db() as db:
                db.execute("UPDATE systems SET cert_sha256 = ? WHERE id = ?", (cert, node["id"]))
        conn.request(method, path, body=body, headers={
            **headers, **_signed_headers(node, method, path, prefix, digest, headers.get("Content-Type", ""), user)})
        resp = conn.getresponse()
        _note_version(node, resp.getheader(VERSION_HEADER))
        return conn, resp
    except BaseException:
        if conn:
            conn.close()
        raise
    finally:
        if spooled:
            spooled.close()


def _note_version(node, version):
    """Keep the version stored for a system up to date (from its replies)."""
    version = (version or "").strip()[:40]
    if version and version != node.get("version"):
        with get_db() as db:
            db.execute("UPDATE systems SET version = ? WHERE id = ?", (version, node["id"]))
        node["version"] = version


def _call(node, method, path, timeout=15, **kw) -> dict:
    """A short signed API call; RuntimeError carries the other system's error."""
    try:
        conn, resp = _request(node, method, path, timeout=timeout, **kw)
    except CertChanged:
        raise RuntimeError(_("%(name)s's HTTPS certificate has changed", name=node["name"]))
    except (OSError, http.client.HTTPException) as e:
        raise Unreachable(_("%(name)s can't be reached: %(error)s", name=node["name"], error=e))
    try:
        data = json.loads(resp.read() or b"{}")
    except ValueError:
        data = {}
    except (OSError, http.client.HTTPException) as e:
        raise Unreachable(_("%(name)s can't be reached: %(error)s", name=node["name"], error=e))
    finally:
        conn.close()
    if not isinstance(data, dict):
        data = {"result": data}
    if resp.status in (502, 503, 504):
        raise Unreachable(data.get("error") or _("%(name)s answered %(status)s", name=node["name"], status=resp.status))
    if resp.status >= 400:
        error = RuntimeError(data.get("error") or _("%(name)s answered %(status)s", name=node["name"], status=resp.status))
        error.status = resp.status
        raise error
    return data


class Remote:
    """Another system's API for a background task, as the user whose request
    made this object (a task has no request to take the user from)."""

    def __init__(self, node):
        self.node, self.name = node, node["name"]
        self.https = node["url"].startswith("https://")
        self.user, self.prefix = session["username"], f"{request.script_root}/systems/{node['id']}"
        self.language = request.headers.get("Accept-Language", "")

    def call(self, method, path, data=None, raw=None, timeout=120) -> dict:
        """data goes as JSON, raw (bytes) as it is. Raises as _call does."""
        headers = {"Accept-Language": self.language} if self.language else {}
        body = raw
        if raw is not None:
            headers["Content-Type"] = "application/octet-stream"
        elif data is not None:
            body, headers["Content-Type"] = json.dumps(data).encode(), "application/json"
        return _call(self.node, method, path, timeout, body=body, headers=headers, prefix=self.prefix, user=self.user)


def remote(node_id) -> Remote:
    """The system to work with, LookupError when there is none or this is turned off."""
    if not running_others():
        raise LookupError(_(OFF))
    node = _node(node_id)
    if not node:
        raise LookupError(_("there's no such system here"))
    return Remote(node)


def _failed(node, error, status):
    """A page for a browser opening the system, the error as JSON for a page's own calls."""
    if request.method == "GET" and "text/html" in request.headers.get("Accept", "") \
            and not request.headers.get("X-Background"):
        return render_template("systems/failed.html", node=node, error=error), status
    return jsonify({"error": error}), status


@systems_bp.route("/<int:node_id>/", defaults={"path": ""}, methods=METHODS)
@systems_bp.route("/<int:node_id>/<path:path>", methods=METHODS)
# Werkzeug routes a WebSocket only to a rule marked for one
@systems_bp.route("/<int:node_id>/<path:path>", websocket=True, endpoint="proxy_websocket")
@login_required
def proxy(node_id, path):
    node = _node(node_id)
    if not node:
        return _failed({"id": node_id, "name": _("System %(id)s", id=node_id)}, _("there's no such system here"), 404)
    if not running_others():
        return _failed(node, _(OFF), 403)
    mine = f"/systems/{node_id}"
    raw = _raw_path(request.environ)
    fwd = raw[len(mine):] if raw.startswith(mine + "/") else "/" + quote(path) + (
        f"?{request.query_string.decode()}" if request.query_string else "")
    if request.headers.get("Upgrade", "").lower() == "websocket":
        return _proxy_websocket(node, fwd)
    headers = {h: request.headers[h] for h in REQUEST_HEADERS if h in request.headers}
    body = None
    if request.content_length:
        headers["Content-Length"] = str(request.content_length)
        body = request.stream
    elif request.method in ("POST", "PUT", "PATCH"):
        body = request.get_data()
        headers["Content-Length"] = str(len(body))
    try:
        conn, resp = _request(node, request.method, fwd, body, headers)
    except CertChanged:
        return _failed(node, _("%(name)s's HTTPS certificate isn't the one it had when it was added. If you "
                               "changed it, trust the new one on the Systems page.", name=node["name"]), 502)
    except (OSError, http.client.HTTPException) as e:
        return _failed(node, _("%(name)s can't be reached: %(error)s", name=node["name"], error=e), 502)
    except Refused as e:
        return _failed(node, str(e), 400)
    if resp.getheader("X-TN-Refused"):
        try:
            error = json.loads(resp.read()).get("error")
        except ValueError:
            error = None
        conn.close()
        return _failed(node, _("%(name)s refused: %(error)s", name=node["name"], error=error or _("not allowed")), 403)

    def stream():
        try:
            while True:
                chunk = resp.read1(65536)   # whatever has arrived, so streams and long polls flow
                if not chunk:
                    break
                yield chunk
        finally:
            conn.close()

    out = [(k, v) for k, v in resp.getheaders() if k.lower() in RESPONSE_HEADERS]
    return Response(stream(), status=resp.status, headers=out, direct_passthrough=True)


def _proxy_websocket(node, path):
    """A WebSocket (a VM's console) to the other system: the handshake goes
    signed like any request, then the bytes are passed both ways as they are."""
    client = request.environ.get("werkzeug.socket")
    if client is None:
        return jsonify({"error": _("this server can't pass WebSockets on")}), 400
    if not websocket_from_here():
        logger.warning(f"Refused a WebSocket to {node['name']} from another site ({request.headers.get('Origin')})")
        return jsonify({"error": _("this request came from another website, so it was refused")}), 403
    try:
        conn, cert = _connect(node["url"], node["cert_sha256"], timeout=15)
    except CertChanged:
        return jsonify({"error": _("%(name)s's HTTPS certificate has changed", name=node["name"])}), 502
    except OSError as e:
        return jsonify({"error": _("%(name)s can't be reached: %(error)s", name=node["name"], error=e)}), 502
    remote = conn.sock
    try:
        if cert and not node["cert_sha256"]:
            with get_db() as db:
                db.execute("UPDATE systems SET cert_sha256 = ? WHERE id = ?", (cert, node["id"]))
        prefix = f"{request.script_root}/systems/{node['id']}"
        headers = {"Host": urlsplit(node["url"]).netloc, "Upgrade": "websocket", "Connection": "Upgrade",
                   **{h: request.headers[h] for h in WS_REQUEST_HEADERS if h in request.headers},
                   **_signed_headers(node, "GET", path, prefix)}
        remote.sendall((f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
                        + "\r\n").encode())
        reply = b""
        while b"\r\n\r\n" not in reply:
            chunk = remote.recv(65536)
            if not chunk or len(reply) > 65536:
                raise OSError(_("no answer to the WebSocket"))
            reply += chunk
        head, early = reply.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split()[1])
        if status != 101:
            try:
                error = json.loads(early).get("error")
            except (ValueError, AttributeError):
                error = None
            conn.close()
            return jsonify({"error": _("%(name)s refused: %(error)s", name=node["name"],
                                       error=error or _("not allowed"))}), 502
        out = [line for line in lines[1:] if line.split(":", 1)[0].strip().lower() in WS_RESPONSE_HEADERS]
        client.sendall(("HTTP/1.1 101 Switching Protocols\r\n" + "".join(f"{x}\r\n" for x in out)
                        + "\r\n").encode("latin-1") + early)
    except (OSError, ValueError, IndexError) as e:
        conn.close()
        return jsonify({"error": _("%(name)s can't be reached: %(error)s", name=node["name"], error=e)}), 502
    user, sid = session.get("username"), session.get("sid")
    try:
        _pipe(client, remote, lambda: still_signed_in(user, sid))
    finally:
        conn.close()
    return svc.TakenOver()


def _pipe(a, b, allowed):
    """Pass bytes between two sockets until one closes or allowed() turns false."""
    other = {a: b, b: a}
    for s in other:
        s.settimeout(None)
    checked = time.monotonic()
    try:
        while True:
            # TLS may hold decrypted bytes that select can't see
            ready = [s for s in other if isinstance(s, ssl.SSLSocket) and s.pending()]
            if not ready:
                ready = select.select(list(other), [], [], WS_RECHECK)[0]
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                other[s].sendall(data)
            if time.monotonic() - checked >= WS_RECHECK:
                checked = time.monotonic()
                if not allowed():
                    return
    except OSError:
        pass

# --- Routes ---

def own_cert_sha256():
    """This server's HTTPS certificate's SHA-256, as another system adding it
    sees it, so the two can be compared before a password goes over."""
    c = get_config()
    if not (c.use_https and c.ssl_cert):
        return None
    try:
        with open(c.ssl_cert) as f:
            # The first certificate is the server's; a chain may follow it
            m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", f.read(), re.S)
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0))).hexdigest() if m else None
    except (OSError, ValueError):
        return None


@systems_bp.route("/")
@login_required
def index():
    return render_template("systems/index.html", own_cert=own_cert_sha256())


def _peers():
    with get_db() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT id, name, address, added_by, created_at, last_used FROM system_peers ORDER BY name")]


def _nodes():
    with get_db() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT id, name, url, cert_sha256, version, created_at FROM systems ORDER BY name")]


@systems_bp.route("/api/state")
@login_required
def state():
    return jsonify({"hostname": short_hostname(), "systems": _nodes(), "peers": _peers(),
                    "own_cert": own_cert_sha256(), "run_others": running_others()})


@systems_bp.route("/api/settings", methods=["POST"])
@login_required
def save_settings():
    on = (request.get_json(silent=True) or {}).get("run_others")
    if not isinstance(on, bool):
        return jsonify({"error": "run_others is true or false"}), 400
    svc.save_settings(PREFIX, {"run_others": on})
    logger.info(f"Running other systems from this one turned {'on' if on else 'off'} by {session['username']}")
    return jsonify({"ok": True, "run_others": on})


@systems_bp.route("/api/menu")
@login_required
def menu():
    """For the system switcher at the top of every page, which asks the
    server the browser is on (main.js)."""
    on = running_others()
    return jsonify({"hostname": short_hostname(), "version": own_version(), "run_others": on,
                    "systems": [{"id": n["id"], "name": n["name"], "version": n["version"] or ""}
                                for n in (_nodes() if on else [])]})


@systems_bp.route("/api/info")
@login_required
def info():
    """What the Systems page of the system running this one shows about it."""
    import os
    import psutil
    from modules.configbackup import thothnas_version
    try:
        with open("/proc/uptime") as f:
            uptime = int(float(f.read().split()[0]))
    except OSError:
        uptime = None
    return jsonify({"hostname": short_hostname(), "version": thothnas_version(), "uptime_seconds": uptime,
                    "load_1": os.getloadavg()[0], "mem_percent": psutil.virtual_memory().percent})


@systems_bp.route("/api/systems", methods=["POST"])
@login_required
def add_system():
    if not running_others():
        return jsonify({"error": _(OFF)}), 403
    d = request.get_json(silent=True) or {}
    try:
        url = _check_url(str(d.get("url", "")))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    username, password = str(d.get("username", "")).strip(), str(d.get("password", ""))
    if not username or not password:
        return jsonify({"error": _("enter a user and password that can log in to ThothNAS there")}), 400
    payload = json.dumps({"username": username, "password": password, "name": short_hostname(),
                          "code": str(d.get("code", "")).strip()})
    # The password goes only to the certificate the user checked: first ask
    # without it, show the certificate, and send it once they confirm that one
    confirmed = str(d.get("cert_sha256", "")).strip().lower() or None
    if confirmed and not re.fullmatch(r"[0-9a-f]{64}", confirmed):
        return jsonify({"error": _("that isn't a certificate fingerprint")}), 400
    if url.startswith("https:") and not confirmed:
        try:
            conn, cert = _connect(url, timeout=30)
            conn.close()
        except (OSError, http.client.HTTPException) as e:
            return jsonify({"error": _("%(name)s can't be reached: %(error)s", name=url, error=e)}), 502
        return jsonify({"error": _("check the other system's certificate first"), "confirm_cert": cert}), 409
    try:
        conn, cert = _connect(url, pinned=confirmed, timeout=30)
    except CertChanged:
        return jsonify({"error": _("%(url)s now has a different certificate from the one you checked; someone "
                                   "may be in between. Nothing was sent.", url=url)}), 409
    except (OSError, http.client.HTTPException) as e:
        return jsonify({"error": _("%(name)s can't be reached: %(error)s", name=url, error=e)}), 502
    try:
        conn.request("POST", "/systems/api/enroll", body=payload,
                     headers={"Content-Type": "application/json", "Accept": "application/json"})
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"{}")
    except (OSError, http.client.HTTPException) as e:
        return jsonify({"error": _("%(name)s can't be reached: %(error)s", name=url, error=e)}), 502
    except ValueError:
        return jsonify({"error": _("%(url)s answered, but not like a ThothNAS server that can be added (it may "
                                   "need a newer version)", url=url)}), 502
    finally:
        conn.close()
    if resp.status != 200:
        return jsonify({"error": data.get("error") or _("%(name)s answered %(status)s", name=url, status=resp.status),
                        "need_code": bool(data.get("need_code"))}), 400
    name = str(data.get("name", ""))
    if not NAME_RE.fullmatch(name) or not isinstance(data.get("peer"), int) \
            or not re.fullmatch(r"[0-9a-f]{64}", str(data.get("key", ""))):
        return jsonify({"error": _("%(url)s gave an answer that doesn't make sense", url=url)}), 502
    with get_db() as db:
        cur = db.execute("INSERT INTO systems (name, url, peer_id, key, cert_sha256, version) VALUES (?, ?, ?, ?, ?, ?)",
                         (name, url, data["peer"], data["key"], cert, str(data.get("version", ""))[:40]))
    logger.info(f"System {name} at {url} added by {session['username']}")
    return jsonify({"ok": True, "id": cur.lastrowid, "name": name, "cert_sha256": cert})


@systems_bp.route("/api/systems/<int:node_id>", methods=["PUT"])
@login_required
def edit_system(node_id):
    """A new address (its IP changed), a new name, or trusting a new certificate."""
    node = _node(node_id)
    if not node:
        return jsonify({"error": _("no such system")}), 404
    d = request.get_json(silent=True) or {}
    name = str(d.get("name", node["name"])).strip()
    if not NAME_RE.fullmatch(name):
        return jsonify({"error": _("a name is letters, digits, dots and dashes")}), 400
    try:
        url = _check_url(str(d.get("url", node["url"])))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    cert = None if d.get("trust_new_cert") or url != node["url"] else node["cert_sha256"]
    with get_db() as db:
        db.execute("UPDATE systems SET name = ?, url = ?, cert_sha256 = ? WHERE id = ?", (name, url, cert, node_id))
    return jsonify({"ok": True})


@systems_bp.route("/api/systems/<int:node_id>", methods=["DELETE"])
@login_required
def remove_system(node_id):
    """Asks the system to forget the key too; it's removed here either way."""
    node = _node(node_id)
    if not node:
        return jsonify({"error": _("no such system")}), 404
    try:
        _call(node, "DELETE", "/systems/api/peers/self")
        note = ""
    except RuntimeError as e:
        note = _("It couldn't be told (%(error)s), so its key for this system is still there; remove %(name)s "
                 "on its Systems page.", error=e, name=short_hostname())
    with get_db() as db:
        db.execute("DELETE FROM systems WHERE id = ?", (node_id,))
    logger.info(f"System {node['name']} removed by {session['username']}")
    return jsonify({"ok": True, "note": note})


@systems_bp.route("/api/enroll", methods=["POST"])
def enroll():
    """Another system adding this one: a user's password, as at the login
    page, gets it a key of its own. No login here; check_login is the check."""
    d = request.get_json(silent=True) or {}
    username, name = str(d.get("username", "")).strip(), str(d.get("name", ""))
    error = check_login(username, str(d.get("password", "")))
    if not error and not is_user_in_group(username, get_config().allowed_group):
        # Regular users may log in, but running this system from another is
        # an administrator's. Said like a wrong password, which it doesn't confirm.
        logger.warning(f"Refused to add this system for {username} (not an administrator), "
                       f"from {request.remote_addr}")
        error = LOGIN_FAILED
    if error:
        return jsonify({"error": error}), 403
    from modules import twofactor
    if twofactor.required(username):
        if not d.get("code"):
            return jsonify({"error": f"{username} signs in with two-factor login there; enter a code from "
                                     "their authenticator app", "need_code": True}), 403
        if twofactor.locked(username):
            return jsonify({"error": f"too many wrong two-factor codes for {username}; wait a few minutes "
                                     "and try again", "need_code": True}), 429
        if not twofactor.verify(username, d["code"]):
            # As at the login page, so fail2ban counts it
            logger.warning(f"Failed login for {username} from {request.remote_addr}")
            return jsonify({"error": "the two-factor code isn't right", "need_code": True}), 403
    if not NAME_RE.fullmatch(name):
        return jsonify({"error": "the system adding this one has a name that isn't valid"}), 400
    key = secrets.token_hex(32)
    with get_db() as db:
        cur = db.execute("INSERT INTO system_peers (name, key, address, added_by) VALUES (?, ?, ?, ?)",
                         (name, key, request.remote_addr, username))
    from modules.configbackup import thothnas_version
    logger.info(f"{name} at {request.remote_addr} may now run this system; added by {username}")
    return jsonify({"peer": cur.lastrowid, "key": key, "name": short_hostname(), "version": thothnas_version()})


@systems_bp.route("/api/peers/<int:peer_id>", methods=["DELETE"])
@systems_bp.route("/api/peers/self", methods=["DELETE"], defaults={"peer_id": None})
@login_required
def remove_peer(peer_id):
    """self: the system that signed this request is removing us from its list."""
    if peer_id is None:
        signed = request.environ.get(ENVIRON_KEY)
        if not signed:
            return jsonify({"error": "only another system can remove itself"}), 400
        peer_id = signed["peer"]
    with get_db() as db:
        row = db.execute("SELECT name FROM system_peers WHERE id = ?", (peer_id,)).fetchone()
        db.execute("DELETE FROM system_peers WHERE id = ?", (peer_id,))
    from modules import terminal
    terminal.end_owned(f"peer:{peer_id}")  # shells opened from it end with it
    if row:
        logger.info(f"{row['name']} may no longer run this system; removed by {session.get('username')}")
    return jsonify({"ok": True})
