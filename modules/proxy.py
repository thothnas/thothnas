#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Network › Reverse proxy: other web apps (Jellyfin, Nextcloud, anything in
Compose) under names of their own, such as jellyfin.example.com, over HTTPS
with one certificate, on one port.

The web server is an nginx of its own (UNIT, with CONF), as for the APT
mirror, so it never touches a site the owner runs with the system's nginx.
Each host is a server block for its name that passes requests on to an
address, or to ThothNAS itself. Unknown names get no answer.

A host can ask for a ThothNAS login first. nginx asks ThothNAS on every
request (auth_request to /proxy/gate/check), and ThothNAS answers from a
cookie of the host's own, signed and naming the host, so it can't be used
for another. Without it, the browser gets the login form at the address it
asked for; the form posts to /_thothnas/login on that host, which nginx also
passes to ThothNAS. ThothNAS's own session cookie is never set there, so the
app behind the proxy never sees a ThothNAS login.

Requests nginx passes to ThothNAS carry a key (KEY_CONF, derived from
/etc/thothnas.secret). ProxiedRequests trusts the client address and scheme
nginx sends only with that key, so the login log (and fail2ban) see the real
address; the gate's routes answer nothing without it. The key is never sent
to the apps behind the proxy.
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time

from flask import Blueprint, jsonify, make_response, redirect, render_template, request

from auth import LOGIN_THROTTLED, PROXIED_KEY, USERNAME_PATTERN, account_locked, check_password, is_admin, \
    is_user_in_group, login_required, password_stamp, safe_next
from config import load_config
from db import get_db, save_row
from features import Feature, guard_blueprint, is_installed, register
from i18n import N_, gettext as _, ngettext
from restore import WriteTask, register_apply
from modules import svc
from tasks import start_task, task_response

logger = logging.getLogger(__name__)
# Login lines go out under auth's name, which fail2ban's thothnas filter matches
auth_log = logging.getLogger("auth")

proxy_bp = Blueprint("proxy", __name__)

UNIT = "thothnas-proxy"
UNIT_FILE = f"/etc/systemd/system/{UNIT}.service"
CONF_DIR = "/etc/thothnas/proxy"
CONF = f"{CONF_DIR}/nginx.conf"
KEY_CONF = f"{CONF_DIR}/key.conf"
STATE = "/var/lib/thothnas/proxy"
NGINX = "/usr/sbin/nginx"
PREFIX = "proxy_"
DEFAULTS = {"enabled": "0", "https_port": "443", "http_port": "80", "cert": "acme", "cert_file": "",
            "key_file": "", "login_days": "7", "login_cache": "0", "gate_key": "", "listen": ""}
CERTS = ("acme", "web", "files")
# lego answers Let's Encrypt's HTTP check here while the proxy has port 80 (modules/acme.py)
ACME_PORT = 8402
GATE = "/_thothnas"
COOKIE = "thothnas_gate"
CODE_COOKIE = "thothnas_gate_code"
# The login cookies are taken out of what the apps get: an app (or its logs)
# holding one could sign in to the host as that user for days. Each pattern
# takes out one cookie, the first one in the header or one after it; two
# passes take out both. Single quotes and no backslashes, which nginx would
# read itself: [ ] for a space, and ; inside the quotes.
COOKIE_STRIP = (("^thothnas_gate(_code)?=[^;]*(; *)?(.*)$", "$3"),
                ("^(.*?); *thothnas_gate(_code)?=[^;]*(.*)$", "$1$3"))
CODE_SECONDS = 300
WATCH_SECONDS = 30
ENVIRON_KEY = PROXIED_KEY

NAME_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
TARGET_RE = re.compile(r"^(https?)://(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):(\d{1,5})/?$")
ALLOW_RE = re.compile(r"^@?[a-z_][a-z0-9_.-]{0,31}\$?$", re.IGNORECASE)
PATH_BAD = re.compile(r'["\\$`;{}\s\']')


def _in_use() -> str:
    return _("the reverse proxy is on; turn it off first") if svc.active(UNIT) else ""


FEATURE = register(Feature(
    id="proxy", name=N_("Reverse proxy"), section=N_("Network"), icon="fa fa-right-left",
    description=N_("Reach your web apps at names of their own, such as jellyfin.example.com, over HTTPS, "
                   "optionally behind the ThothNAS login."),
    packages=["nginx"],
    install_recommends=False,
    pre_install="network/proxy_pre.yml",
    post_install="network/proxy_post.yml",
    post_uninstall="network/proxy_cleanup.yml",
    hook_vars={"proxy_unit": UNIT},
    in_use=_in_use,
))
guard_blueprint(proxy_bp, "proxy")


def _settings() -> dict:
    s = svc.settings(PREFIX, DEFAULTS)
    if not s["gate_key"]:
        s["gate_key"] = secrets.token_urlsafe(24)
        svc.save_settings(PREFIX, {"gate_key": s["gate_key"]})
    return s


def _hosts(enabled_only=False) -> list:
    with get_db() as conn:
        sql = "SELECT * FROM proxy_hosts" + (" WHERE enabled = 1" if enabled_only else "") + " ORDER BY name"
        return [dict(r) for r in conn.execute(sql)]


def _host(hid):
    with get_db() as conn:
        r = conn.execute("SELECT * FROM proxy_hosts WHERE id = ?", (hid,)).fetchone()
    return dict(r) if r else None


def ports(s=None) -> list:
    """The TCP ports the proxy listens on while it's on (the firewall's list)."""
    s = s or svc.settings(PREFIX, DEFAULTS)
    return [int(p) for p in (s["https_port"], s["http_port"]) if str(p).isdigit() and int(p)]


def serving() -> bool:
    return is_installed("proxy") and svc.settings(PREFIX, DEFAULTS)["enabled"] == "1"


def acme_port():
    """Where lego should answer Let's Encrypt's HTTP check, when the proxy
    has port 80 and passes the check on to it; None when lego can take 80."""
    s = svc.settings(PREFIX, DEFAULTS)
    if serving() and s["http_port"] == "80":
        return ACME_PORT
    return None


# --- The certificate ---

def cert_paths(s=None) -> tuple:
    s = s or _settings()
    if s["cert"] == "acme":
        from modules.acme import CERT, KEY
        return CERT, KEY
    if s["cert"] == "web":
        c = load_config()
        return c.ssl_cert or "", c.ssl_key or ""
    return s["cert_file"], s["key_file"]


def host_cert(h, s) -> tuple:
    """A host's certificate and key: its own, or the proxy's."""
    if h.get("cert") in CERTS:
        return cert_paths({"cert": h["cert"], "cert_file": h.get("cert_file") or "", "key_file": h.get("key_file") or ""})
    return cert_paths(s)


def _have(cert, key) -> bool:
    return bool(cert and key and os.path.isfile(cert) and os.path.isfile(key))


def uses(path) -> bool:
    """Whether the running proxy serves a certificate file (HTTPS Certificate asks before removing it)."""
    if not serving():
        return False
    s = _settings()
    return path in cert_paths(s) or any(path in host_cert(h, s) for h in _hosts(enabled_only=True))


def covers(names, host) -> bool:
    """Whether a certificate for names is good for host: the same name, or a
    wildcard one level up."""
    for n in names:
        n = n.lower()
        if n == host or (n.startswith("*.") and host.count(".") >= 2 and host.split(".", 1)[1] == n[2:]):
            return True
    return False


def _cert_info(path) -> dict:
    from modules.acme import cert_info
    return cert_info(path) if path else {}


# --- Who is behind the proxy ---

_key = None


def proxy_key() -> str:
    """The key nginx sends with requests it passes to ThothNAS."""
    global _key
    if _key is None:
        from config import _load_or_create_secret
        _key = hmac.new(_load_or_create_secret().encode(), b"thothnas-proxy", hashlib.sha256).hexdigest()
    return _key


class ProxiedRequests:
    """WSGI middleware: a request with the proxy's key came through nginx, so
    the client's address and scheme are the ones it sends. Without the key
    those headers mean nothing, and the key header never reaches the app."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        given = environ.pop("HTTP_X_THOTHNAS_PROXY", None)
        environ.pop(ENVIRON_KEY, None)
        if given and hmac.compare_digest(given.encode(), proxy_key().encode()):
            environ[ENVIRON_KEY] = True
            try:
                environ["REMOTE_ADDR"] = str(ipaddress.ip_address(environ.get("HTTP_X_REAL_IP", "")))
            except ValueError:
                pass
            if environ.get("HTTP_X_FORWARDED_PROTO") in ("http", "https"):
                environ["wsgi.url_scheme"] = environ["HTTP_X_FORWARDED_PROTO"]
        return self.wsgi_app(environ, start_response)


def proxied() -> bool:
    return bool(request.environ.get(ENVIRON_KEY))


# --- The web server ---

def _thothnas_upstream() -> str:
    """Where nginx reaches ThothNAS: loopback, unless the web interface is
    bound to one address only."""
    c = load_config()
    host = "127.0.0.1"
    if not c.interfaces and c.host not in ("", "0.0.0.0", "::"):
        host = f"[{c.host}]" if ":" in c.host else c.host
    scheme = "https" if c.use_https and c.ssl_cert and c.ssl_key else "http"
    return f"{scheme}://{host}:{c.port}"


def _headers(to_thothnas=False, host=None) -> list:
    """proxy_set_header lines. A location that sets any loses the outer ones,
    so each gets them all. Only ThothNAS gets the key; anything a client sent
    in its place is dropped for the apps.

    host: the name the login gate checks, written in. Not $http_host: a
    request line with a whole address (GET https://b/ with Host: a) has nginx
    pick b's server while the header still says a, so a login to a would
    open b."""
    return ["proxy_http_version 1.1;",
            f"proxy_set_header Host {host};" if host else "proxy_set_header Host $http_host;",
            "proxy_set_header X-Real-IP $remote_addr;",
            "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "proxy_set_header X-Forwarded-Proto $scheme;",
            "proxy_set_header X-Forwarded-Host $host;",
            "proxy_set_header X-Forwarded-Port $server_port;",
            "proxy_set_header Upgrade $http_upgrade;",
            "proxy_set_header Connection $connection_upgrade;",
            "proxy_set_header X-ThothNAS-Proxy " + ("$thothnas_key;" if to_thothnas else '"";')] + (
            # The gate reads its cookie; an app never gets it
            [] if to_thothnas else ["proxy_set_header Cookie $thothnas_app_cookie;"])


def _cookie_maps() -> str:
    out = ""
    for src, dst in (("$http_cookie", "$thothnas_cookie_1"), ("$thothnas_cookie_1", "$thothnas_app_cookie")):
        out += f"  map {src} {dst} {{\n    default {src};\n"
        out += "".join(f"    '~{pattern}' {value};\n" for pattern, value in COOKIE_STRIP)
        out += "  }\n"
    return out


def _listen(port, addrs, extra) -> list:
    if addrs:
        return [f"listen {'[' + a + ']' if ':' in a else a}:{port}{extra};" for a in addrs]
    out = [f"listen {port}{extra};"]
    if os.path.exists("/proc/net/if_inet6"):
        out.append(f"listen [::]:{port}{extra};")
    return out


def _nameservers() -> list:
    out = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and "%" not in parts[1]:
                    try:
                        ip = ipaddress.ip_address(parts[1])
                    except ValueError:
                        continue
                    out.append(f"[{ip}]" if ip.version == 6 else str(ip))
    except OSError:
        pass
    return out


def _literal(host) -> bool:
    """Whether a target's host needs no lookup: an address, or localhost."""
    if host.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _lan_networks() -> list:
    from modules import firewall
    return [str(n) for n in firewall.lan(svc.settings(firewall.PREFIX, firewall.DEFAULTS))] + ["127.0.0.0/8", "::1"]


def _block(lines, indent) -> str:
    return "".join(f"{' ' * indent}{l}\n" for l in lines)


def _server(h, s, addrs, resolver) -> str:
    port = int(s["https_port"])
    cert, key = host_cert(h, s)
    to_tn = h["target"] == "thothnas"
    target = _thothnas_upstream() if to_tn else h["target"].rstrip("/")
    lines = _listen(port, addrs, " ssl") + [
        f"server_name {h['name']};",
        f"ssl_certificate {cert};",
        f"ssl_certificate_key {key};",
    ]
    if h["access"] == "lan":
        lines += [f"allow {n};" for n in _lan_networks()] + ["deny all;"]
    loc = []
    if h["login"] and not to_tn:
        loc += ["auth_request /_thothnas/auth;", "error_page 401 = @thothnas_login;"]
    m = TARGET_RE.match(target)
    if not to_tn and not _literal(m.group(2)) and resolver:
        # Looked up while running, so a name that doesn't resolve yet can't stop the proxy
        loc += [f'set $thothnas_upstream "{target}";', "proxy_pass $thothnas_upstream;"]
    else:
        loc.append(f"proxy_pass {target};")
    loc += _headers(to_tn)
    if target.startswith("https://"):
        loc.append("proxy_ssl_server_name on;")
    out = "  server {\n" + _block(lines, 4) + "    location / {\n" + _block(loc, 6) + "    }\n"
    if h["login"] and not to_tn:
        gate = _thothnas_upstream()
        out += ("    location = /_thothnas/auth {\n" + _block(
            ["internal;", f"proxy_pass {gate}/proxy/gate/check;", "proxy_pass_request_body off;",
             'proxy_set_header Content-Length "";', "proxy_set_header X-Original-URI $request_uri;"]
            + _headers(True, h["name"]) + _auth_cache(s), 6) + "    }\n")
        out += ("    location /_thothnas/ {\n" + _block(
            [f"proxy_pass {gate}/proxy/gate/;", "proxy_set_header X-Original-URI $request_uri;"]
            + _headers(True, h["name"]), 6) + "    }\n")
        # $request_uri keeps the address asked for through the rewrite
        out += "    location @thothnas_login {\n      rewrite ^ /_thothnas/login? last;\n    }\n"
    return out + "  }\n"


def _cache_seconds(s) -> int:
    try:
        return max(0, min(300, int(s.get("login_cache") or 0)))
    except ValueError:
        return 0


def _auth_cache(s) -> list:
    """With login_cache, nginx keeps a yes from the login check for that long
    per host and cookie, instead of asking ThothNAS on every request. A no is
    never kept, so signing in works at once; signing everyone out, taking
    someone off a host, or their new password takes up to that long."""
    sec = _cache_seconds(s)
    if not sec:
        return []
    return ["proxy_cache thothnas_auth;", 'proxy_cache_key "$host $cookie_thothnas_gate";',
            f"proxy_cache_valid 200 {sec}s;", "proxy_cache_valid any 0;",
            # ThothNAS marks every reply no-store
            "proxy_ignore_headers Cache-Control Expires Set-Cookie Vary;"]


def _http_servers(s, addrs, names) -> str:
    """Port 80: Let's Encrypt's HTTP check goes to lego, and the hosts'
    names are sent on to HTTPS."""
    port = int(s["http_port"])
    https = int(s["https_port"])
    acme = ["location /.well-known/acme-challenge/ {",
            f"  proxy_pass http://127.0.0.1:{ACME_PORT};", "  proxy_set_header Host $host;", "}"]
    out = "  server {\n" + _block(_listen(port, addrs, " default_server") + acme
                                   + ["location / { return 444; }"], 4) + "  }\n"
    if names:
        suffix = "" if https == 443 else f":{https}"
        out += "  server {\n" + _block(_listen(port, addrs, "") + [f"server_name {' '.join(names)};"] + acme
                                        + [f"location / {{ return 301 https://$host{suffix}$request_uri; }}"],
                                        4) + "  }\n"
    return out


def conf(s, addrs, hosts) -> str:
    resolver = _nameservers()
    servers = "".join(_server(h, s, addrs, resolver) for h in hosts)
    http = _http_servers(s, addrs, [h["name"] for h in hosts]) if int(s["http_port"] or 0) else ""
    resolver = f"  resolver {' '.join(resolver)} valid=60s;\n" if resolver else ""
    unknown = _block(_listen(int(s["https_port"]), addrs, " ssl default_server") + ["ssl_reject_handshake on;"], 4)
    cache = (f"  proxy_cache_path {STATE}/auth-cache levels=1 keys_zone=thothnas_auth:1m max_size=16m inactive=10m;\n"
             if _cache_seconds(s) and any(h["login"] and h["target"] != "thothnas" for h in hosts) else "")
    cookie_maps = _cookie_maps()
    return f"""# Generated by ThothNAS (Network › Reverse proxy) - do not edit, changes will be overwritten
daemon off;
user www-data;
worker_processes auto;
pid /run/{UNIT}.pid;
error_log /var/log/{UNIT}-error.log warn;
events {{ worker_connections 1024; }}
http {{
  include /etc/nginx/mime.types;
  default_type application/octet-stream;
  server_tokens off;
  access_log off;
  # nginx sizes this from the CPU's cache line (32 on some), too small for
  # long host names; 512 holds the longest one (253 characters)
  server_names_hash_bucket_size 512;
  client_body_temp_path {STATE}/tmp/body;
  proxy_temp_path {STATE}/tmp/proxy;
  fastcgi_temp_path {STATE}/tmp/fastcgi;
  uwsgi_temp_path {STATE}/tmp/uwsgi;
  scgi_temp_path {STATE}/tmp/scgi;
  # The key for requests to ThothNAS, in a file only root reads
  include {KEY_CONF};
{cache}  map $http_upgrade $connection_upgrade {{ default upgrade; "" close; }}
  # The login cookies, taken out of the Cookie header the apps get
{cookie_maps}{resolver}  http2 on;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ciphers "{svc.TLS_CIPHERS}";
  ssl_prefer_server_ciphers off;
  ssl_session_cache shared:thothnas_proxy:10m;
  ssl_session_timeout 1d;
  # The ticket key is never rotated, which would undo forward secrecy
  ssl_session_tickets off;
  # Uploads of any size (photo and file apps), passed on as they arrive
  client_max_body_size 0;
  proxy_request_buffering off;
  proxy_max_temp_file_size 0;
  proxy_read_timeout 1h;
  proxy_send_timeout 1h;
  # A name with no host here gets no certificate and no answer
  server {{
{unknown}  }}
{servers}{http}}}
"""


UNIT_TEXT = f"""# Generated by ThothNAS - do not edit, changes will be overwritten
[Unit]
Description=ThothNAS reverse proxy
After=network.target

[Service]
Type=simple
ExecStartPre={NGINX} -t -q -c {CONF}
ExecStart={NGINX} -c {CONF}
ExecReload={NGINX} -t -q -c {CONF}
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGQUIT
TimeoutStopSec=10
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""


def _write(path, text, mode=0o644) -> bool:
    return svc.write_file(path, text, mode)


def _port_user(port) -> str:
    """Who has a TCP port, or "" when it's free."""
    r = subprocess.run(["ss", "-Hltnp", f"sport = :{port}"], capture_output=True, text=True)
    if not r.stdout.strip():
        return ""
    m = re.search(r'users:\(\("([^"]+)"', r.stdout)
    return m.group(1) if m else "another program"


def _served(s, write=None) -> list:
    """The enabled hosts whose certificate is there; the others are left out,
    so one missing file can't stop the rest."""
    out = []
    for h in _hosts(enabled_only=True):
        cert, key = host_cert(h, s)
        if _have(cert, key):
            out.append(h)
        elif write:
            write(f"{h['name']} is left out: its certificate isn't there ({cert or 'no files chosen'}).\n")
    return out


def _signature(s) -> tuple:
    """What a reload has to follow besides the configuration: the certificates' files."""
    out = []
    paths = {p for h in _hosts(enabled_only=True) for p in host_cert(h, s)} | set(cert_paths(s))
    for p in sorted(x for x in paths if x):
        try:
            st = os.stat(p)
            out.append((p, st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((p, 0, 0))
    return tuple(out)


_loaded = {"sig": None}
_lock = threading.Lock()


def apply(task, action="restart") -> int:
    with _lock:
        return _apply(task, action)


def _apply(task, action) -> int:
    s = _settings()
    on = s["enabled"] == "1"
    addrs = svc.listen_addresses(PREFIX)
    os.makedirs(CONF_DIR, mode=0o755, exist_ok=True)
    for d in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
        os.makedirs(f"{STATE}/tmp/{d}", mode=0o700, exist_ok=True)
    _write(KEY_CONF, f'# Generated by ThothNAS - do not edit\nmap $host $thothnas_key {{ default "{proxy_key()}"; }}\n',
           0o600)
    hosts = _served(s, task.write if on else None)
    left_out = on and len(hosts) < len(_hosts(enabled_only=True))
    if left_out:
        task.write("Get the certificate on System › HTTPS Certificate, or choose files that exist.\n")
    _write(CONF, conf(s, addrs, hosts))
    reload = _write(UNIT_FILE, UNIT_TEXT)
    if svc.wait_online(UNIT, bool(addrs)) or reload:
        subprocess.run(["systemctl", "daemon-reload"])
    if on:
        if not svc.active(UNIT):
            busy = [f"port {p} is in use by {who}" for p in ports(s) for who in [_port_user(p)] if who]
            if busy:
                task.write("The proxy can't start: " + "; ".join(busy) + ". Stop that program or choose other ports.\n")
                return 1
            action = "restart"
        r = subprocess.run([NGINX, "-t", "-q", "-c", CONF], capture_output=True, text=True)
        if r.returncode:
            task.write(r.stderr)
            return 1
    rc = svc.apply(UNIT, on, task.write, action=action)
    if rc == 0:
        _loaded["sig"] = _signature(s)
    _fail2ban(task)
    return rc or (1 if left_out else 0)


def _fail2ban(task):
    """The ThothNAS jail watches the proxy's ports too, for the login form here."""
    if not is_installed("fail2ban"):
        return
    from modules import fail2ban
    try:
        with open(fail2ban.JAIL_FILE) as f:
            old = f.read()
    except OSError:
        return
    s = svc.settings(fail2ban.PREFIX, fail2ban.DEFAULTS)
    if fail2ban._jail_conf(s, fail2ban._jails()) != old:
        fail2ban.apply(task.write)


def refresh():
    """Rewrite and reload when the configuration would come out different
    (an address, the local networks, the web interface's port) or the
    certificate's files changed (a renewal, a certificate copied in by hand)."""
    if not serving() or not svc.active(UNIT):
        return
    s = _settings()
    text = conf(s, svc.listen_addresses(PREFIX, record=False), _served(s))
    try:
        with open(CONF) as f:
            same = f.read() == text
    except OSError:
        same = False
    if same and _loaded["sig"] == _signature(s):
        return
    if same and _loaded["sig"] is None:
        # Just started: remember what's loaded now
        _loaded["sig"] = _signature(s)
        return
    logger.info("Reverse proxy: its settings or certificate changed; reloading")
    from modules.confighistory import recording
    with recording("Reverse proxy: reloaded for new addresses or a new certificate", "background"):
        apply(WriteTask(lambda text: logger.info(text.strip()) if text.strip() else None), action="reload")


def _watch():
    while True:
        time.sleep(WATCH_SECONDS)
        try:
            refresh()
        except Exception:
            logger.exception("Checking the reverse proxy failed")


_started = False


def start_watcher():
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_watch, name="proxy-watch", daemon=True).start()


def _reload_later():
    """After a host changes: reload the proxy if it runs."""
    if svc.active(UNIT):
        return task_response(start_task("Reverse proxy", lambda task: apply(task, action="reload")))
    return jsonify({"ok": True})


# --- The login in front of a host ---

def _signer():
    from itsdangerous import URLSafeTimedSerializer
    return URLSafeTimedSerializer(proxy_key() + _settings()["gate_key"], salt="thothnas-proxy-gate")


def allowed(h, username) -> bool:
    """Administrators, and the users and @groups the host lists."""
    if is_admin(username):
        return True
    for entry in (h.get("allow") or "").replace(",", " ").split():
        if entry.startswith("@") and is_user_in_group(username, entry[1:]):
            return True
        if entry == username:
            return True
    return False


def _gate_host():
    """The host row this gate request is for, from the name it was asked for."""
    name = request.host.rsplit(":", 1)[0].lower() if not request.host.startswith("[") else ""
    with get_db() as conn:
        r = conn.execute("SELECT * FROM proxy_hosts WHERE name = ? AND enabled = 1 AND login = 1",
                         (name,)).fetchone()
    return dict(r) if r else None


def _days() -> int:
    try:
        return max(1, min(365, int(_settings()["login_days"])))
    except ValueError:
        return 7


def _cookie_user(h):
    from itsdangerous import BadSignature
    raw = request.cookies.get(COOKIE)
    if not raw:
        return None
    try:
        data = _signer().loads(raw, max_age=_days() * 86400)
    except BadSignature:
        return None
    if not isinstance(data, dict) or data.get("h") != h["name"]:
        return None
    user = data.get("u")
    if not isinstance(user, str) or not USERNAME_PATTERN.fullmatch(user) or not allowed(h, user):
        return None
    # A new password, a lock or an expired account ends it, as it does the
    # web interface's logins (cookies from before the stamp sign in again)
    if data.get("p") != _stamp(user) or account_locked(user):
        return None
    return user


def _stamp(user) -> str:
    return password_stamp(user, proxy_key() + _settings()["gate_key"])


def _next(value) -> str:
    """Where to go after signing in: a path on this host, never elsewhere."""
    value = safe_next(value)
    return "/" if value.startswith(GATE + "/") else value


def _page(h, error="", code=False, next_url="/", status=401):
    html = render_template("proxy/gate.html", host=h["name"], error=error, code=code, next=next_url, gate=GATE)
    resp = make_response(html, status)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _set(resp, name, value, max_age):
    resp.set_cookie(name, value, max_age=max_age, path="/", secure=True, httponly=True, samesite="Lax")


def _signed_in(h, user, next_url):
    auth_log.info(f"Login: {user} to {h['name']} (reverse proxy)")
    resp = redirect(next_url, 303)
    _set(resp, COOKIE, _signer().dumps({"u": user, "h": h["name"], "p": _stamp(user)}), _days() * 86400)
    resp.delete_cookie(CODE_COOKIE, path="/")
    return resp


@proxy_bp.route("/gate/check")
def gate_check():
    """nginx's auth_request: 200 lets the request through, 401 shows the login."""
    if not proxied():
        return "", 403
    h = _gate_host()
    if not h:
        return "", 403
    return ("", 200) if _cookie_user(h) else ("", 401)


@proxy_bp.route("/gate/login", methods=["GET", "POST"])
def gate_login():
    """The login form, at the address a browser asked for (nginx sends it here
    when the check says no) or at /_thothnas/login. Not login_required: the
    gate has its own cookie, and answers only requests that came through nginx."""
    if not proxied():
        return "", 403
    h = _gate_host()
    if not h:
        return "", 403
    original = request.headers.get("X-Original-URI", "")
    if not original.startswith(GATE + "/login"):
        # Sent here in place of a page of the app; only a browser opening a page gets the form
        if request.method != "GET":
            return "Sign in first.\n", 401
        return _page(h, next_url=_next(original))
    if request.method == "GET":
        return _page(h, next_url=_next(request.args.get("next")), status=200)
    f = request.form
    next_url = _next(f.get("next"))
    ip = request.remote_addr
    if "code" in f:
        from itsdangerous import BadSignature
        try:
            pending = _signer().loads(request.cookies.get(CODE_COOKIE, ""), max_age=CODE_SECONDS,
                                      salt="thothnas-proxy-code")
        except BadSignature:
            pending = None
        if not isinstance(pending, dict) or pending.get("h") != h["name"]:
            resp = _page(h, _("That took too long. Sign in again."), next_url=next_url)
            resp.delete_cookie(CODE_COOKIE, path="/")
            return resp
        user, attempt = pending["u"], pending.get("a")
        from modules import twofactor
        if not twofactor.attempt_open(attempt):
            # Its tries were used up (an earlier cookie sent again), or it timed out
            resp = _page(h, _("Too many wrong codes. Sign in again."), next_url=next_url)
            resp.delete_cookie(CODE_COOKIE, path="/")
            return resp
        if twofactor.locked(user):
            twofactor.end_attempt(attempt)
            resp = _page(h, _("Too many wrong codes. Wait a few minutes, then sign in again."), next_url=next_url)
            resp.delete_cookie(CODE_COOKIE, path="/")
            return resp
        if twofactor.verify(user, f.get("code", "")):
            twofactor.end_attempt(attempt)
            return _signed_in(h, user, next_url)
        # The same line as a wrong password, so fail2ban counts wrong codes too
        auth_log.warning(f"Failed login for {user} from {ip}")
        if not twofactor.attempt_failed(attempt):
            resp = _page(h, _("Too many wrong codes. Sign in again."), next_url=next_url)
            resp.delete_cookie(CODE_COOKIE, path="/")
            return resp
        # The cookie stays as it is: the tries are counted in twofactor
        return _page(h, _("That code isn't right. Use the code the app shows now, or a recovery code."), code=True,
                     next_url=next_url)
    username = f.get("username", "").strip()
    password = f.get("password", "")
    if not username or not password:
        return _page(h, _("Enter your user name and password."), next_url=next_url)
    if username.lower() == "root":
        auth_log.warning(f"Root login attempt blocked from {ip}")
        return _page(h, _("This account can't sign in here."), next_url=next_url)
    # One answer for a wrong password and an account not let in here, so the
    # form doesn't confirm passwords; the log says which
    refused = _("The user name or password is wrong, or this account may not open %(name)s.", name=h['name'])
    if not USERNAME_PATTERN.fullmatch(username):
        # The address is what fail2ban's thothnas jail bans
        auth_log.warning(f"Failed login for {username} from {ip}")
        return _page(h, refused, next_url=next_url)
    error = check_password(username, password)
    if error:
        return _page(h, _(LOGIN_THROTTLED) if error == LOGIN_THROTTLED else refused, next_url=next_url,
                     status=429 if error == LOGIN_THROTTLED else 401)
    if not allowed(h, username):
        auth_log.warning(f"Login blocked: {username} (not allowed on {h['name']}), from {ip}")
        return _page(h, refused, next_url=next_url)
    from modules import twofactor
    if twofactor.required(username):
        resp = _page(h, code=True, next_url=next_url)
        pending = {"u": username, "h": h["name"], "a": twofactor.new_attempt()}
        _set(resp, CODE_COOKIE, _signer().dumps(pending, salt="thothnas-proxy-code"), CODE_SECONDS)
        return resp
    return _signed_in(h, username, next_url)


@proxy_bp.route("/gate/logout")
def gate_logout():
    if not proxied():
        return "", 403
    h = _gate_host()
    if not h:
        return "", 403
    resp = _page(h, _("You are signed out."), next_url="/", status=200)
    resp.delete_cookie(COOKIE, path="/")
    return resp


# --- Routes ---

@proxy_bp.route("/")
@login_required
def index():
    return render_template("proxy/index.html")


def _web_clash(s) -> str:
    c = load_config()
    for p in ports(s):
        if p == c.port:
            return (f"The ThothNAS web interface uses port {p}. Choose another port here, or move the web interface "
                    f"to another port (Settings › Server) and add ThothNAS itself as a host below, to reach it "
                    f"through the proxy.")
    return ""


@proxy_bp.route("/api/state")
@login_required
def state():
    s = _settings()
    cert, key = cert_paths(s)
    infos = {cert: _cert_info(cert)}
    info = infos[cert]
    https = int(s["https_port"])
    hosts = []
    for h in _hosts():
        own, own_key = host_cert(h, s)
        if own not in infos:
            infos[own] = _cert_info(own)
        hosts.append({**h, "covered": covers(infos[own].get("names", []), h["name"]),
                      "cert_there": _have(own, own_key), "cert_names": infos[own].get("names", []),
                      "url": f"https://{h['name']}{'' if https == 443 else ':' + str(https)}/"})
    c = load_config()
    return jsonify({"settings": {k: v for k, v in s.items() if k != "gate_key"}, "active": svc.active(UNIT),
                    "hosts": hosts, "cert": {"file": cert, "key": key, **info},
                    "acme": is_installed("acme"), "web_port": c.port,
                    "web_cert": bool(c.ssl_cert and c.ssl_key), "listen": " ".join(svc.listen_names(PREFIX))})


@proxy_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    old = _settings()
    v = {"enabled": svc.flag(d.get("enabled")), "cert": str(d.get("cert") or "acme"),
         "cert_file": str(d.get("cert_file") or "").strip(), "key_file": str(d.get("key_file") or "").strip()}
    try:
        https = int(d.get("https_port") or 443)
        http = int(d.get("http_port") or 0)
        days = int(d.get("login_days") or 7)
        cache = int(d.get("login_cache") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": _("the ports, days and seconds are numbers")}), 400
    if not 0 <= cache <= 300:
        return jsonify({"error": _("remember a login check for 0 to 300 seconds")}), 400
    if not 1 <= https <= 65535 or not 0 <= http <= 65535 or https == http:
        return jsonify({"error": _("choose two different ports from 1 to 65535 (the HTTP port may be empty)")}), 400
    if not 1 <= days <= 365:
        return jsonify({"error": _("stay signed in for 1 to 365 days")}), 400
    v.update({"https_port": str(https), "http_port": str(http) if http else "", "login_days": str(days),
              "login_cache": str(cache)})
    if v["cert"] not in CERTS:
        return jsonify({"error": _("choose which certificate to use")}), 400
    if v["cert"] == "files":
        for k in ("cert_file", "key_file"):
            p = v[k]
            if not p.startswith("/") or PATH_BAD.search(p) or not os.path.isfile(p):
                return jsonify({"error": _("choose the certificate and key files (paths without spaces or quotes)")}), 400
    else:
        v["cert_file"], v["key_file"] = old["cert_file"], old["key_file"]
    clash = _web_clash({**old, **v})
    if clash:
        return jsonify({"error": clash}), 400
    hosts = _hosts(enabled_only=True)
    # Needed unless every host has a certificate of its own
    if v["enabled"] and (not hosts or any(h["cert"] not in CERTS for h in hosts)):
        cert, key = cert_paths({**old, **v})
        if not _have(cert, key):
            return jsonify({"error": {"acme": _("there is no certificate yet. Get the certificate on System › HTTPS Certificate first."),
                                      "web": _("there is no certificate yet. The web interface has no certificate files set (Settings › Server)."),
                                      "files": _("there is no certificate yet. Choose the certificate and key files.")}[v["cert"]]}), 400
    svc.save_settings(PREFIX, v)
    return task_response(start_task("Reverse proxy", apply))


@proxy_bp.route("/api/signout", methods=["POST"])
@login_required
def sign_everyone_out():
    """A new key for the login cookies, so every one given so far stops working."""
    svc.save_settings(PREFIX, {"gate_key": secrets.token_urlsafe(24)})
    logger.info("Reverse proxy: everyone signed in through the proxy was signed out")
    return jsonify({"ok": True})


def _values(d, hid=None) -> dict:
    v = {"name": str(d.get("name") or "").strip().lower().rstrip("."),
         "target": str(d.get("target") or "").strip(), "access": str(d.get("access") or "lan"),
         "login": 1 if svc.flag(d.get("login")) else 0,
         "allow": ", ".join(str(d.get("allow") or "").replace(",", " ").split()),
         "enabled": 1 if svc.flag(d.get("enabled", True)) else 0, "comment": str(d.get("comment") or "").strip(),
         "cert": str(d.get("cert") or ""), "cert_file": str(d.get("cert_file") or "").strip(),
         "key_file": str(d.get("key_file") or "").strip()}
    if not NAME_RE.match(v["name"]) or len(v["name"]) > 253 or "." not in v["name"]:
        raise ValueError(_("enter the full name this app is opened at, such as jellyfin.example.com"))
    if v["target"] != "thothnas":
        if v["target"] and "://" not in v["target"]:
            v["target"] = "http://" + v["target"]
        m = TARGET_RE.match(v["target"])
        if not m or not 1 <= int(m.group(4)) <= 65535:
            raise ValueError(_("enter where the app answers, with its port, such as http://127.0.0.1:8096"))
        if m.group(2).startswith("["):
            try:
                ipaddress.IPv6Address(m.group(2)[1:-1])
            except ValueError:
                raise ValueError(_("%(text)s is not an address", text=m.group(2)))
        v["target"] = v["target"].rstrip("/")
    if v["access"] not in ("lan", "anyone"):
        raise ValueError(_("choose who can open it"))
    if v["target"] == "thothnas":
        v["login"] = 0
    for entry in v["allow"].replace(",", " ").split():
        if not ALLOW_RE.match(entry):
            raise ValueError(_("%(text)s is not a user name or @group", text=entry))
    if len(v["comment"]) > 200:
        raise ValueError(_("the comment is too long"))
    if v["cert"] not in ("", *CERTS):
        raise ValueError(_("choose which certificate this host uses"))
    if v["cert"] == "files":
        for p in (v["cert_file"], v["key_file"]):
            if not p.startswith("/") or PATH_BAD.search(p) or not os.path.isfile(p):
                raise ValueError(_("choose this host's certificate and key files (paths without spaces or quotes)"))
    else:
        v["cert_file"] = v["key_file"] = ""
    with get_db() as conn:
        clash = conn.execute("SELECT id FROM proxy_hosts WHERE name = ? AND id != ?", (v["name"], hid or 0)).fetchone()
    if clash:
        raise ValueError(_("%(name)s is already a host here", name=v['name']))
    return v


@proxy_bp.route("/api/hosts", methods=["POST"])
@proxy_bp.route("/api/hosts/<int:hid>", methods=["PUT"])
@login_required
def save_host(hid=None):
    if hid and not _host(hid):
        return jsonify({"error": _("no such host")}), 404
    try:
        v = _values(request.get_json(silent=True) or {}, hid)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("proxy_hosts", hid or None, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    return _reload_later()


@proxy_bp.route("/api/hosts/<int:hid>", methods=["DELETE"])
@login_required
def delete_host(hid):
    if not _host(hid):
        return jsonify({"error": _("no such host")}), 404
    with get_db() as conn:
        conn.execute("DELETE FROM proxy_hosts WHERE id = ?", (hid,))
    return _reload_later()


# Containers' ports that could be the app: https for the ports apps usually serve it on
TLS_PORTS = (443, 8443, 9443)


def apps() -> list:
    """The ports running containers publish on this machine, for the host
    dialog: [{container, project, service, port, container_port, target}]."""
    if not shutil.which("docker"):
        return []
    try:
        r = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, timeout=15)
        ids = r.stdout.split()
        if r.returncode or not ids:
            return []
        r = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, timeout=30)
        data = json.loads(r.stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    out, seen = [], set()
    for c in data if isinstance(data, list) else []:
        labels = (c.get("Config") or {}).get("Labels") or {}
        name = str(c.get("Name") or "").lstrip("/")
        for key, binds in ((c.get("NetworkSettings") or {}).get("Ports") or {}).items():
            inner, _x, proto = key.partition("/")
            if proto != "tcp" or not binds or not inner.isdigit():
                continue
            for b in binds:
                hip, hport = str(b.get("HostIp") or ""), str(b.get("HostPort") or "")
                if not hport.isdigit():
                    continue
                if hip in ("", "0.0.0.0", "::", "127.0.0.1", "::1"):
                    hip = "127.0.0.1"
                elif ":" in hip:
                    hip = f"[{hip}]"
                scheme = "https" if int(inner) in TLS_PORTS else "http"
                target = f"{scheme}://{hip}:{hport}"
                if (name, target) in seen:
                    continue
                seen.add((name, target))
                out.append({"container": name, "project": labels.get("com.docker.compose.project", ""),
                            "service": labels.get("com.docker.compose.service", ""), "port": int(hport),
                            "container_port": int(inner), "target": target})
    return sorted(out, key=lambda a: (a["project"], a["service"] or a["container"], a["port"]))


@proxy_bp.route("/api/apps")
@login_required
def list_apps():
    return jsonify(apps())


@proxy_bp.route("/api/test", methods=["POST"])
@login_required
def test_target():
    """Whether the address a host goes to answers, before relying on it."""
    target = str((request.get_json(silent=True) or {}).get("target") or "").strip()
    if target == "thothnas":
        target = _thothnas_upstream()
    elif target and "://" not in target:
        target = "http://" + target
    m = TARGET_RE.match(target)
    if not m:
        return jsonify({"error": _("enter where the app answers, with its port, such as http://127.0.0.1:8096")}), 400
    host, port = m.group(2).strip("[]"), int(m.group(4))
    try:
        with socket.create_connection((host, port), timeout=5):
            pass
    except OSError as e:
        return jsonify({"ok": False, "message": f"Nothing answers at {host} port {port} ({e.strerror or e})."})
    return jsonify({"ok": True, "message": f"Something answers at {host} port {port}."})


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return apply(WriteTask(write))


register_apply("proxy", restore_apply, "services", feature="proxy")


def _forget_account(kind, name):
    """Out of the hosts' allow lists (read at each login, so nothing to apply).
    An empty list lets administrators only."""
    entry = name if kind == "user" else f"@{name}"
    changed = False
    with get_db() as conn:
        for h in conn.execute("SELECT id, allow FROM proxy_hosts").fetchall():
            names = (h["allow"] or "").replace(",", " ").split()
            if entry in names:
                conn.execute("UPDATE proxy_hosts SET allow = ? WHERE id = ?",
                             (", ".join(n for n in names if n != entry), h["id"]))
                changed = True
    return changed, []


svc.register_account_refs(_forget_account)
svc.register_listener("proxy", "Reverse proxy", "proxy", PREFIX, apply, units=[UNIT], by_address=True)
