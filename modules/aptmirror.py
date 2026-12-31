#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Sharing › APT mirror: keeps a copy of Debian, Ubuntu or other apt
repositories in a folder here with debmirror, by hand or on a schedule,
and serves it over HTTP so the other machines on the network install and
update from this NAS instead of the internet. A mirror can instead be a
cache: nginx fetches only the files clients ask for and keeps them in
<folder>/.thothnas-cache (CACHE_DIR), up to the size set for it.

The web server is an nginx of its own (UNIT, with CONF), not the system's
nginx.service, so it never touches a site the owner runs with nginx. Each
mirror is <folder>/<name>/. Beside the files, it serves /_thothnas/<name>.sources,
an apt sources file for that mirror made with the address the client used,
and /_thothnas/keys/ for mirrors of repositories with a key of their own."""

import fcntl
import os
import pwd
import re
import shutil
import subprocess
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db, save_row
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _, ngettext
from restore import WriteTask, register_apply
from modules import notify, svc
from scheduler import sync_cron, valid_cron
from tasks import start_task, task_response

aptmirror_bp = Blueprint("aptmirror", __name__)

UNIT = "thothnas-aptmirror"
UNIT_FILE = f"/etc/systemd/system/{UNIT}.service"
CONF_DIR = "/etc/thothnas/aptmirror"
CONF = f"{CONF_DIR}/nginx.conf"
STATE = "/var/lib/thothnas/aptmirror"
KEYS = f"{STATE}/keys"          # published for clients, armored
GNUPG = f"{STATE}/gnupg"        # an empty home, so debmirror trusts only the keyring it's given
LOGS = "/var/log/thothnas-aptmirror"
PREFIX = "aptmirror_"
DEFAULTS = {"enabled": "0", "folder": "", "port": "8070", "cache_size": "20"}
CACHE_DIR = ".thothnas-cache"   # in the folder; dot names are never served
CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
MODES = ("copy", "cache")
NGINX = "/usr/sbin/nginx"

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,40}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+(:\d{1,5})?$")
ROOT_RE = re.compile(r"^[A-Za-z0-9._~+-]+(/[A-Za-z0-9._~+-]+)*$")
LIST_RE = re.compile(r"^[A-Za-z0-9._+/-]+$")
METHODS = ("http", "https", "rsync")
KEYRINGS = {"debian": "/usr/share/keyrings/debian-archive-keyring.gpg",
            "ubuntu": "/usr/share/keyrings/ubuntu-archive-keyring.gpg"}
FOLDER_BAD = re.compile(r'["\\$`;{}\s\']')


def _running() -> list:
    """Names of the mirrors being updated now (their lock is held)."""
    out = []
    for m in _mirrors():
        try:
            with open(_lock_path(m["name"]), "a") as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            out.append(m["name"])
        except OSError:
            pass
    return out


def _in_use() -> str:
    if svc.active(UNIT):
        return _("the mirror's web server is on; turn it off first")
    busy = _running()
    return ngettext("%(names)s is being updated", "%(names)s are being updated", len(busy), names=', '.join(busy)) if busy else ""


FEATURE = register(Feature(
    id="aptmirror", name=N_("APT mirror"), section=N_("Sharing"), icon="fa fa-cloud-arrow-down",
    description=N_("Keep a copy of Debian, Ubuntu or other package repositories here, so the other machines "
                   "on your network install and update from this NAS."),
    # gpgv checks the archives' signatures; debmirror only recommends it
    packages=["debmirror", "gpgv", "gpg", "nginx", "debian-archive-keyring", "ubuntu-keyring", "ca-certificates"],
    install_recommends=False,
    pre_install="sharing/aptmirror_pre.yml",
    post_install="sharing/aptmirror_post.yml",
    post_uninstall="sharing/aptmirror_cleanup.yml",
    hook_vars={"aptmirror_unit": UNIT},
    in_use=_in_use,
))
guard_blueprint(aptmirror_bp, "aptmirror")


def _settings() -> dict:
    return svc.settings(PREFIX, DEFAULTS)


def _mirrors() -> list:
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM aptmirror_mirrors ORDER BY name")]


def _mirror(mid):
    with get_db() as conn:
        r = conn.execute("SELECT * FROM aptmirror_mirrors WHERE id = ?", (mid,)).fetchone()
    return dict(r) if r else None


def _lock_path(name) -> str:
    return f"/run/thothnas-aptmirror-{name}.lock"


def _log_path(name) -> str:
    return f"{LOGS}/{name}.log"


# --- The web server ---

def _quote(text) -> str:
    """A double-quoted nginx string on one line (nginx reads \\n as a newline)."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def client_sources(m, base="$scheme://$http_host") -> str:
    """The apt sources a client uses for mirror m. base is nginx's variables
    in the served file, so it holds the address the client asked for."""
    comps = [s for s in m["sections"].split(",") if s and "/" not in s]
    keyring = KEYRINGS.get(m["keyring"], "")
    if m["keyring"] == "custom" and m["key"]:
        keyring = f"/etc/apt/keyrings/thothnas-mirror-{m['name']}.asc"
    lines = [f"# APT mirror {m['name']} on a ThothNAS",
             "Types: deb" + (" deb-src" if m["source"] else ""),
             f"URIs: {base}/{m['name']}",
             f"Suites: {' '.join(d for d in m['dists'].split(',') if d)}",
             f"Components: {' '.join(comps)}"]
    if keyring:
        lines.append(f"Signed-By: {keyring}")
    return "\n".join(lines) + "\n"


def _resolvers() -> list:
    """The name servers in resolv.conf, for nginx's resolver: a cached
    mirror's server is looked up when asked for, not once at start, so a
    CDN's changing addresses and a network that's late at boot both work."""
    out = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and "%" not in parts[1]:
                    out.append(f"[{parts[1]}]" if ":" in parts[1] else parts[1])
    except OSError:
        pass
    return out or ["127.0.0.53"]


def _cache_location(m) -> str:
    """nginx locations passing /<name>/ to the mirror's server. Index files
    under dists/ change and are kept for a minute; the rest (packages,
    by-hash files) never change under the same name, so for a week, and
    then only checked again. apt checks the signatures itself."""
    name, pat = m["name"], re.escape(m["name"])
    to = lambda ind: (f"{ind}set $tn_up {_quote(m['host'])};\n"
                      f"{ind}rewrite ^/{pat}/(.*)$ /{m['root']}/$1 break;\n"
                      f"{ind}proxy_pass {m['method']}://$tn_up;\n")
    tls = (f"      proxy_ssl_server_name on;\n      proxy_ssl_verify on;\n      proxy_ssl_verify_depth 4;\n"
           f"      proxy_ssl_trusted_certificate {CA_FILE};\n") if m["method"] == "https" else ""
    return (f"    location /{name}/ {{\n"
            f"{to('      ')}"
            f"      proxy_cache thothnas_apt;\n"
            f"      proxy_cache_key $proxy_host$uri;\n"
            f"      proxy_cache_valid 200 7d;\n      proxy_cache_valid 404 1m;\n"
            f"      proxy_cache_revalidate on;\n      proxy_cache_lock on;\n      proxy_cache_lock_timeout 60s;\n"
            f"      proxy_cache_use_stale error timeout updating http_500 http_502 http_503 http_504;\n"
            f"      proxy_ignore_headers Cache-Control Expires Set-Cookie X-Accel-Expires;\n"
            f"      proxy_hide_header Set-Cookie;\n"
            f"      add_header X-ThothNAS-Cache $upstream_cache_status;\n"
            f"{tls}"
            f"      location ~ ^/{pat}/dists/(?!.*/by-hash/) {{\n"
            f"{to('        ')}"
            f"        proxy_cache_valid 200 1m;\n        proxy_cache_valid 404 1m;\n"
            f"      }}\n    }}\n")


def _conf(s, addrs) -> str:
    port = int(s["port"])
    if addrs:
        listen = "\n".join(f"    listen {'[' + a + ']' if ':' in a else a}:{port};" for a in addrs)
    else:
        listen = f"    listen {port};" + (f"\n    listen [::]:{port};" if os.path.exists("/proc/net/if_inet6") else "")
    clients = cache = ""
    mirrors = _mirrors()
    cached = [m for m in mirrors if m.get("mode") == "cache"]
    if cached:
        cache = (f"  resolver {' '.join(_resolvers())} valid=300s ipv6=off;\n"
                 f"  resolver_timeout 10s;\n"
                 f"  proxy_cache_path {s['folder']}/{CACHE_DIR} levels=1:2 keys_zone=thothnas_apt:20m "
                 f"max_size={int(s.get('cache_size') or 20)}g inactive=60d use_temp_path=off;\n")
    for m in cached:
        clients += _cache_location(m)
    for m in mirrors:
        clients += (f"    location = /_thothnas/{m['name']}.sources {{\n"
                    f"      default_type text/plain;\n"
                    f"      return 200 {_quote(client_sources(m))};\n    }}\n")
    return f"""# Generated by ThothNAS - do not edit, changes will be overwritten
daemon off;
user www-data;
worker_processes auto;
pid /run/{UNIT}.pid;
error_log /var/log/{UNIT}-error.log warn;
events {{ worker_connections 768; }}
http {{
  include /etc/nginx/mime.types;
  default_type application/octet-stream;
  sendfile on;
  tcp_nopush on;
  server_tokens off;
  access_log off;
  client_body_temp_path {STATE}/tmp/body;
  proxy_temp_path {STATE}/tmp/proxy;
  fastcgi_temp_path {STATE}/tmp/fastcgi;
  uwsgi_temp_path {STATE}/tmp/uwsgi;
  scgi_temp_path {STATE}/tmp/scgi;
{cache}  server {{
{listen}
    root {s['folder']};
    autoindex on;
    # A symlink someone else put in the folder can't serve files it points to
    disable_symlinks if_not_owner;
    # debmirror's work folder and state cache
    location ~ /\\. {{ deny all; }}
    location /_thothnas/keys/ {{ alias {KEYS}/; }}
{clients}  }}
}}
"""


UNIT_TEXT = f"""# Generated by ThothNAS - do not edit, changes will be overwritten
[Unit]
Description=ThothNAS APT mirror web server
After=network.target

[Service]
Type=simple
ExecStartPre={NGINX} -t -q -c {CONF}
ExecStart={NGINX} -c {CONF}
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGQUIT
TimeoutStopSec=10
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""


def _write(path, text, mode=0o644) -> bool:
    return svc.write_file(path, text, mode)


def _publish_keys():
    """The armored keys of mirrors with a key of their own, for clients."""
    os.makedirs(KEYS, mode=0o755, exist_ok=True)
    want = {f"thothnas-mirror-{m['name']}.asc": m["key"] for m in _mirrors() if m["keyring"] == "custom" and m["key"]}
    for name in os.listdir(KEYS):
        if name not in want:
            os.remove(os.path.join(KEYS, name))
    for name, key in want.items():
        _write(os.path.join(KEYS, name), key.strip() + "\n")


def cache_folder_error(folder) -> str:
    """Why the cache can't be kept in folder, or "". nginx (root when it
    starts) hands the cache folder to www-data, following a symlink, so a
    folder others can change could make it give away whatever they link to:
    only a folder no one but root can write is used."""
    try:
        st = os.stat(folder)
    except OSError as e:
        return f"{folder} can't be read: {e.strerror or e}"
    if st.st_uid != 0 or st.st_mode & 0o022:
        return (f"{folder} can be changed by accounts other than root, which a cache can't allow (it would "
                "let them make the web server take over other files). Use a folder owned by root that only "
                "root can write to, such as one made with chmod 755")
    return ""


def make_cache_dir(folder) -> str:
    """<folder>/CACHE_DIR, made if needed and given to www-data, never
    following a symlink in its place. Raises OSError."""
    cache = os.path.join(folder, CACHE_DIR)
    try:
        os.mkdir(cache, 0o750)
    except FileExistsError:
        pass
    try:
        fd = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise OSError(f"{cache} isn't a folder (a symlink?); remove it: {e.strerror or e}") from None
    try:
        www = pwd.getpwnam("www-data")
        os.fchown(fd, www.pw_uid, www.pw_gid)
        os.fchmod(fd, 0o750)
    finally:
        os.close(fd)
    return cache


def apply(task, action="restart") -> int:
    s = _settings()
    on = s["enabled"] == "1"
    addrs = svc.listen_addresses(PREFIX)
    os.makedirs(CONF_DIR, mode=0o755, exist_ok=True)
    for d in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
        os.makedirs(f"{STATE}/tmp/{d}", mode=0o700, exist_ok=True)
    _publish_keys()
    if on and not os.path.isdir(s["folder"] or "/nonexistent"):
        task.write(f"The mirror folder {s['folder'] or '(none chosen)'} doesn't exist.\n")
        return 1
    if on and any(m.get("mode") == "cache" for m in _mirrors()):
        why = cache_folder_error(s["folder"])
        if why:
            task.write(f"The cache can't be used: {why}.\n")
            return 1
        try:
            make_cache_dir(s["folder"])
        except (OSError, KeyError) as e:
            task.write(f"The cache folder couldn't be made: {e}\n")
            return 1
    _write(CONF, _conf({**s, "folder": s["folder"] or "/var/empty"}, addrs))
    reload = False
    try:
        with open(UNIT_FILE) as f:
            reload = f.read() != UNIT_TEXT
    except OSError:
        reload = True
    if reload:
        _write(UNIT_FILE, UNIT_TEXT)
    if svc.wait_online(UNIT, bool(addrs)) or reload:
        subprocess.run(["systemctl", "daemon-reload"])
    if on:
        r = subprocess.run([NGINX, "-t", "-q", "-c", CONF], capture_output=True, text=True)
        if r.returncode:
            task.write(r.stderr)
            return 1
    return svc.apply(UNIT, on, task.write, action=action)


def _refresh():
    """Rewrite the configuration after a mirror changes (its client file is
    served from it), without starting a server that's off."""
    task = WriteTask(lambda text: None)
    if svc.active(UNIT):
        apply(task, action="reload")
    else:
        _publish_keys()


# --- Updating a mirror ---

def command(m, dest) -> list:
    cmd = ["debmirror", f"--method={m['method']}", f"--host={m['host']}", f"--root={m['root']}",
           f"--dist={m['dists']}", f"--section={m['sections']}", f"--arch={m['arches'] or 'none'}",
           "--rsync-extra=none", "--diff=none", "--state-cache-days=7", "--postcleanup",
           "--source" if m["source"] else "--nosource"]
    if m["i18n"]:
        cmd.append("--i18n")
    if m["contents"]:
        cmd.append("--getcontents")
    if m["keyring"] == "none":
        cmd.append("--no-check-gpg")
    else:
        cmd.append(f"--keyring={_keyring(m)}")
    return cmd + [dest]


def _keyring(m) -> str:
    if m["keyring"] == "custom":
        return f"{STATE}/thothnas-mirror-{m['name']}.gpg"
    return KEYRINGS[m["keyring"]]


def _dearmor(m, write) -> bool:
    """gpgv wants a binary keyring: turn the mirror's armored key into one."""
    path = _keyring(m)
    os.makedirs(STATE, mode=0o755, exist_ok=True)
    r = subprocess.run(["gpg", "--batch", "--yes", "--dearmor", "-o", path], input=m["key"],
                       capture_output=True, text=True)
    if r.returncode:
        write(f"The mirror's key couldn't be read: {r.stderr.strip()}\n")
        return False
    return True


def _du(path, timeout=1800) -> int:
    try:
        r = subprocess.run(["du", "-sb", path], capture_output=True, text=True, timeout=timeout)
        return int(r.stdout.split()[0])
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        return 0


def sync(m, write, task=None) -> int:
    """Update one mirror. Its full output goes to its log; write gets it too
    when someone watches (task), and only the end of it from cron."""
    if m.get("mode") == "cache":
        write(f"{m['name']} is a cache: it fetches packages when machines ask for them, there is nothing to update.\n")
        return 0
    folder = _settings()["folder"]
    if not folder or not os.path.isdir(folder):
        write("Choose an existing folder for the mirrors first (Settings at the top of the page).\n")
        return 1
    dest = os.path.join(folder, m["name"])
    os.makedirs(dest, exist_ok=True)
    os.makedirs(LOGS, mode=0o755, exist_ok=True)
    os.makedirs(GNUPG, mode=0o700, exist_ok=True)
    lock = open(_lock_path(m["name"]), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        write(f"{m['name']} is already being updated.\n")
        lock.close()
        return 1
    started = datetime.now()
    try:
        if m["keyring"] == "custom" and not _dearmor(m, write):
            rc, tail = 1, ["The mirror's key couldn't be read"]
        else:
            cmd = command(m, dest)
            env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "GNUPGHOME": GNUPG, "LC_ALL": "C.UTF-8", "HOME": STATE}
            write(f"$ {' '.join(cmd)}\n")
            tail = []
            with open(_log_path(m["name"]), "w") as log:
                log.write(f"[{started:%Y-%m-%d %H:%M:%S}] $ {' '.join(cmd)}\n")
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                        env=env, errors="replace", start_new_session=True)
                if task is not None:
                    task.proc = proc
                for line in proc.stdout:
                    log.write(line)
                    tail = (tail + [line.rstrip("\n")])[-30:]
                    if task is not None:
                        write(line)
                rc = proc.wait()
                if task is not None:
                    task.proc = None
                log.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] finished with exit code {rc}\n")
            if task is None:
                write("\n".join(tail) + "\n")
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    minutes = max(1, round((datetime.now() - started).total_seconds() / 60))
    size = _du(dest)
    result = (f"OK in {minutes} min" if rc == 0
              else f"failed (exit code {rc}): {next((l for l in reversed(tail) if l.strip()), '')}"[:300])
    with get_db() as conn:
        conn.execute("UPDATE aptmirror_mirrors SET last_result = ?, last_run = ?, size = ? WHERE id = ?",
                     (result, f"{started:%Y-%m-%d %H:%M:%S}", size, m["id"]))
    if m["email"] == "always" or (m["email"] == "onerror" and rc):
        notify.send("job", f"APT mirror {m['name']} {'updated' if rc == 0 else 'FAILED'}",
                    f"{result}\n\n" + "\n".join(tail) + "\n", level="error" if rc else "info")
    write(f"\n{result}\n")
    return rc


def run_scheduled(mid, write) -> int:
    m = _mirror(mid)
    if not m:
        write(f"APT mirror {mid} not found\n")
        return 1
    return sync(m, write)


def cron_jobs() -> list:
    return [(m["cron"], m["id"]) for m in _mirrors()
            if m["enabled"] and m["cron"] and m.get("mode") != "cache" and valid_cron(m["cron"])]


# --- Routes ---

@aptmirror_bp.route("/")
@login_required
def index():
    return render_template("aptmirror/index.html")


@aptmirror_bp.route("/api/state")
@login_required
def state():
    s = _settings()
    free = None
    if s["folder"] and os.path.isdir(s["folder"]):
        u = shutil.disk_usage(s["folder"])
        free = {"free": u.free, "total": u.total}
    busy = _running()
    cache = os.path.join(s["folder"], CACHE_DIR) if s["folder"] else ""
    if cache and os.path.isdir(cache):
        free = {**(free or {}), "cache": _du(cache, timeout=20)}
    mirrors = [{**m, "running": m["name"] in busy, "client": client_sources(m, "http://ADDRESS")}
               for m in _mirrors()]
    return jsonify({"settings": s, "active": svc.active(UNIT), "mirrors": mirrors, "space": free,
                    "listen": " ".join(svc.listen_names(PREFIX)), "codename": _os_release("VERSION_CODENAME"), "os": _os_release("ID"),
                    "arch": _arch()})


def _os_release(key) -> str:
    try:
        with open("/etc/os-release") as f:
            return next((l.split("=", 1)[1].strip().strip('"') for l in f if l.startswith(key + "=")), "")
    except OSError:
        return ""


def _arch() -> str:
    r = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True)
    return r.stdout.strip()


@aptmirror_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    folder = str(d.get("folder") or "").strip().rstrip("/")
    try:
        port = int(d.get("port") or 8070)
    except (TypeError, ValueError):
        return jsonify({"error": _("the port is a number")}), 400
    if not 1 <= port <= 65535:
        return jsonify({"error": _("the port must be 1 to 65535")}), 400
    try:
        cache_size = int(d.get("cache_size") or 20)
    except (TypeError, ValueError):
        return jsonify({"error": _("the cache size is a number of GB")}), 400
    if not 1 <= cache_size <= 100000:
        return jsonify({"error": _("the cache size must be 1 to 100000 GB")}), 400
    from config import load_config
    if port == load_config().port:
        return jsonify({"error": _("port %(port)s is the ThothNAS web interface's", port=port)}), 400
    if folder and (not folder.startswith("/") or FOLDER_BAD.search(folder) or not os.path.isdir(folder)):
        return jsonify({"error": _("choose an existing folder, without spaces or quotes in its path")}), 400
    if folder in ("", "/") and svc.flag(d.get("enabled")):
        return jsonify({"error": _("choose the folder that holds the mirrors first")}), 400
    svc.save_settings(PREFIX, {"enabled": svc.flag(d.get("enabled")), "folder": folder, "port": str(port),
                               "cache_size": str(cache_size)})
    return task_response(start_task("APT mirror web server", apply))


def _values(d, mid=None) -> dict:
    words = lambda k: ",".join(str(d.get(k) or "").replace(",", " ").split())
    v = {"name": str(d.get("name") or "").strip().lower(), "method": str(d.get("method") or "http"),
         "host": str(d.get("host") or "").strip(), "root": str(d.get("root") or "").strip().strip("/"),
         "dists": words("dists"), "sections": words("sections"), "arches": words("arches"),
         "source": 1 if d.get("source") else 0, "i18n": 1 if d.get("i18n") else 0,
         "contents": 1 if d.get("contents") else 0, "keyring": str(d.get("keyring") or "debian"),
         "key": str(d.get("key") or "").strip(), "cron": str(d.get("cron") or "").strip(),
         "enabled": 1 if d.get("enabled", True) else 0, "email": str(d.get("email") or "onerror"),
         "comment": str(d.get("comment") or "").strip(), "mode": str(d.get("mode") or "copy")}
    if v["mode"] not in MODES:
        raise ValueError(_("choose a full copy or a cache"))
    if v["mode"] == "cache":
        # nginx fetches the files: no schedule, and only what clients ask for
        v.update(cron="", i18n=0, contents=0)
        if v["method"] == "rsync":
            raise ValueError(_("a cache downloads over http or https"))
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("the name becomes the mirror's folder: lower-case letters, numbers, dots and dashes"))
    if v["method"] not in METHODS:
        raise ValueError(_("download over http, https or rsync"))
    if not HOST_RE.match(v["host"]):
        raise ValueError(_("enter the server to copy from, such as deb.debian.org"))
    if not ROOT_RE.match(v["root"]):
        raise ValueError(_("enter the folder on that server, such as debian"))
    if not v["dists"] or not LIST_RE.match(v["dists"].replace(",", "")):
        raise ValueError(_("enter at least one release, such as trixie"))
    if not v["sections"] or not LIST_RE.match(v["sections"].replace(",", "")):
        raise ValueError(_("enter at least one component, such as main"))
    if v["arches"] and not LIST_RE.match(v["arches"].replace(",", "")):
        raise ValueError(_("architectures are names such as amd64 and arm64"))
    if not v["arches"] and not v["source"] and v["mode"] == "copy":
        raise ValueError(_("choose at least one architecture, or include source code"))
    if v["keyring"] not in (*KEYRINGS, "custom", "none"):
        raise ValueError(_("choose how to check the repository's signature"))
    if v["keyring"] == "custom" and "-----BEGIN PGP PUBLIC KEY BLOCK-----" not in v["key"]:
        raise ValueError(_("paste the repository's key, starting with -----BEGIN PGP PUBLIC KEY BLOCK-----"))
    if v["keyring"] != "custom":
        v["key"] = ""
    if v["email"] not in ("always", "onerror", "never"):
        raise ValueError(_("choose when to send a notification"))
    if v["cron"] and not valid_cron(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression"))
    with get_db() as conn:
        clash = conn.execute("SELECT id FROM aptmirror_mirrors WHERE name = ? AND id != ?",
                             (v["name"], mid or 0)).fetchone()
    if clash:
        raise ValueError(_("there is already a mirror named %(name)s", name=v['name']))
    return v


@aptmirror_bp.route("/api/mirrors", methods=["POST"])
@aptmirror_bp.route("/api/mirrors/<int:mid>", methods=["PUT"])
@login_required
def save_mirror(mid=None):
    old = _mirror(mid) if mid else None
    if mid and not old:
        return jsonify({"error": _("no such mirror")}), 404
    try:
        v = _values(request.get_json(silent=True) or {}, mid)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if old and old["name"] in _running():
        return jsonify({"error": _("%(name)s is being updated; wait until it finishes", name=old['name'])}), 409
    folder = _settings()["folder"]
    if v["mode"] == "cache" and folder and (why := cache_folder_error(folder)):
        return jsonify({"error": why}), 400
    if old and old["name"] != v["name"] and folder:
        src, dest = os.path.join(folder, old["name"]), os.path.join(folder, v["name"])
        if os.path.exists(dest):
            return jsonify({"error": _("%(path)s already exists", path=dest)}), 409
        if os.path.isdir(src):
            os.rename(src, dest)
    if save_row("aptmirror_mirrors", mid or None, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    sync_cron()
    _refresh()
    return jsonify({"ok": True})


@aptmirror_bp.route("/api/mirrors/<int:mid>", methods=["DELETE"])
@login_required
def delete_mirror(mid):
    m = _mirror(mid)
    if not m:
        return jsonify({"error": _("no such mirror")}), 404
    if m["name"] in _running():
        return jsonify({"error": _("%(name)s is being updated; wait until it finishes", name=m['name'])}), 409
    with get_db() as conn:
        conn.execute("DELETE FROM aptmirror_mirrors WHERE id = ?", (mid,))
    sync_cron()
    _refresh()
    folder = _settings()["folder"]
    dest = os.path.join(folder, m["name"]) if folder else ""
    if request.args.get("files") == "1" and dest and os.path.isdir(dest):
        return task_response(start_task(f"Delete mirror {m['name']}", lambda task: _remove_files(dest, task)))
    return jsonify({"ok": True})


def _remove_files(dest, task) -> int:
    task.write(f"Deleting {dest}...\n")
    shutil.rmtree(dest)
    task.write("Done.\n")
    return 0


@aptmirror_bp.route("/api/mirrors/<int:mid>/run", methods=["POST"])
@login_required
def run_mirror(mid):
    m = _mirror(mid)
    if not m:
        return jsonify({"error": _("no such mirror")}), 404
    if m.get("mode") == "cache":
        return jsonify({"error": _("%(name)s is a cache; it fetches packages when machines ask for them", name=m['name'])}), 400
    if m["name"] in _running():
        return jsonify({"error": _("%(name)s is already being updated", name=m['name'])}), 409
    return task_response(start_task(f"Update mirror {m['name']}", lambda task: sync(m, task.write, task)))


@aptmirror_bp.route("/api/mirrors/<int:mid>/log")
@login_required
def mirror_log(mid):
    m = _mirror(mid)
    if not m:
        return jsonify({"error": _("no such mirror")}), 404
    r = svc.tail(_log_path(m["name"]), 400)
    return jsonify({"log": r})


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return apply(WriteTask(write))


register_apply("aptmirror", restore_apply, "sharing", feature="aptmirror")
svc.register_listener("aptmirror", "APT mirror", "aptmirror", PREFIX, apply, units=[UNIT], by_address=True)

# Folders this section uses (svc.path_users)
svc.register_paths("APT mirror", "/aptmirror/",
                   svc.paths_setting(_settings, {"folder": "the APT mirrors' folder"}, PREFIX))
