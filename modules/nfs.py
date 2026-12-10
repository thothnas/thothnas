#!/usr/bin/env python3
"""NFS server and exports management module.

ThothNAS owns only its marked block of /etc/exports; exports set up some
other way stay as they are."""

import ipaddress
import os
import re
import shutil
import subprocess
import logging
import threading
from flask import Blueprint, render_template, request, jsonify

from auth import login_required
from db import get_db
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from modules import svc
from tasks import start_task, task_response

logger = logging.getLogger(__name__)
nfs_bp = Blueprint("nfs", __name__)


def _nfs_in_use() -> str:
    try:
        r = subprocess.run(["exportfs", "-s"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    paths = [l.split()[0] for l in r.stdout.splitlines() if l.strip()] if r.returncode == 0 else []
    return _("folders are exported (%(paths)s); remove the exports first", paths=', '.join(paths[:5])) if paths else ""


FEATURE = register(Feature(
    id="nfs", name=N_("NFS Shares"), section=N_("Storage"), icon="fa fa-share-nodes",
    host_only=N_("the kernel's NFS server, which a container shares with the host"),
    description=N_("Share folders with other machines over NFS."),
    packages=["nfs-kernel-server"],
    services=["nfs-server"],
    in_use=_nfs_in_use,
))
guard_blueprint(nfs_bp, "nfs")

EXPORTS_FILE = "/etc/exports"
ORIGINAL = "/etc/exports.before-thothnas"
EXPORTS_BEGIN = "# BEGIN ThothNAS NFS exports (NFS page)"
EXPORTS_END = "# END ThothNAS NFS exports (NFS page)"
# Older versions wrote the whole file, starting with this line
OLD_HEADER = "# /etc/exports - managed by ThothNAS"
PATH_RE = re.compile(r'^/[^\x00-\x1f"]*$')
# a host name, or a pattern of one with * and ? (exports(5) wildcards)
NAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9*?]([A-Za-z0-9*?-]{0,61}[A-Za-z0-9*?])?\.)*"
                     r"[A-Za-z0-9*?]([A-Za-z0-9*?-]{0,61}[A-Za-z0-9*?])?\.?$")
NETGROUP_RE = re.compile(r"^@[\w.-]+$")
OPTIONS_RE = re.compile(r"^[\w.,=:/@-]*$")

# The server's own settings: nfs-utils reads /etc/nfs.conf, then the files in
# /etc/nfs.conf.d, so this one wins without touching nfs.conf itself
CONF_FILE = "/etc/nfs.conf.d/thothnas.conf"
PREFIX = "nfsd_"
VERSIONS = {"vers3": "3", "vers4_0": "4.0", "vers4_1": "4.1", "vers4_2": "4.2"}
DEFAULTS = {"threads": "8", **{k: "1" for k in VERSIONS}}


def _check_path(path) -> str:
    if not path or not PATH_RE.fullmatch(path):
        return _("the path must be an absolute folder path, without quotes")
    return ""


def _check_host(host) -> str:
    """'' when host is something exports(5) takes as a client."""
    if not host:
        return _("enter an address, a network such as 192.168.1.0/24, a name, or * for everyone")
    if host == "*" or NETGROUP_RE.fullmatch(host):
        return ""
    if "/" in host:
        try:
            net = ipaddress.ip_network(host, strict=False)
        except ValueError:
            return _("%(host)s isn't a network; write it like 192.168.1.0/24", host=host)
        if net.network_address != ipaddress.ip_address(host.split("/")[0]):
            return _("%(host)s isn't the start of its network; did you mean %(network)s?", host=host, network=net)
        return ""
    if ":" in host:
        try:
            ipaddress.IPv6Address(host.strip("[]"))
            return ""
        except ValueError:
            return _("%(host)s isn't an IPv6 address", host=host)
    # all digits and dots (or a last part that's only digits) can only be an IPv4 address
    if re.fullmatch(r"[\d.]+", host) or re.search(r"(^|\.)\d+\.?$", host):
        try:
            ipaddress.IPv4Address(host)
            return ""
        except ValueError:
            return _("%(host)s isn't an IP address; a network is written like 192.168.1.0/24", host=host)
    if not NAME_RE.fullmatch(host):
        return _("%(host)s isn't a valid name; use an address, a network such as 192.168.1.0/24, a name, or * for everyone", host=host)
    return ""


def _check_client(host, options) -> str:
    err = _check_host(host)
    if err:
        return err
    if not OPTIONS_RE.fullmatch(options):
        return _("options: comma-separated, without spaces, e.g. rw,sync,no_subtree_check")
    return ""


def _nfs_service(action: str) -> dict:
    result = subprocess.run(
        ["systemctl", action, "nfs-kernel-server"],
        capture_output=True, text=True
    )
    return {"ok": result.returncode == 0, "stderr": result.stderr.strip()}


def _service_status() -> str:
    r = subprocess.run(["systemctl", "is-active", "nfs-kernel-server"],
                       capture_output=True, text=True)
    return r.stdout.strip()


def _build_conf(s) -> str:
    lines = ["# Written by ThothNAS (NFS Shares › Settings); changes here are overwritten",
             "[nfsd]", f"threads={int(s['threads'])}",
             # vers4 must be on for any 4.x; the minor versions pick which
             f"vers4={'y' if any(svc.flag(s[k]) for k in ('vers4_0', 'vers4_1', 'vers4_2')) else 'n'}"]
    lines += [f"vers{v}={'y' if svc.flag(s[k]) else 'n'}" for k, v in VERSIONS.items()]
    return "\n".join(lines) + "\n"


def _running() -> dict:
    """What the kernel's NFS server runs with now: {threads, versions}."""
    out = {}
    for key, name in (("threads", "threads"), ("versions", "versions")):
        try:
            with open(f"/proc/fs/nfsd/{name}") as f:
                out[key] = f.read().strip()
        except OSError:
            out[key] = ""
    # "-2 +3 +4 +4.0 +4.1 +4.2": the ones with a + are served; a bare 4 is
    # NFSv4 as a whole (older kernels list 4.0 only that way)
    on = [v[1:] for v in out["versions"].split() if v.startswith("+")]
    if "4" in on:
        on = [v for v in on if v != "4"] if any(v.startswith("4.") for v in on) else [("4.0" if v == "4" else v) for v in on]
    out["versions"] = on
    return out


def write_conf(write) -> int:
    """Write the server settings, and restart the server when they changed."""
    content = _build_conf(svc.settings(PREFIX, DEFAULTS))
    try:
        with open(CONF_FILE) as f:
            if f.read() == content:
                return 0
    except OSError:
        pass
    os.makedirs(os.path.dirname(CONF_FILE), exist_ok=True)
    with open(CONF_FILE + ".tmp", "w") as f:
        f.write(content)
    os.chmod(CONF_FILE + ".tmp", 0o644)
    os.replace(CONF_FILE + ".tmp", CONF_FILE)
    write(f"Wrote {CONF_FILE}\n")
    if not svc.active("nfs-server"):
        return 0
    # threads and versions are set when the server starts
    write("Restarting the NFS server\n")
    return svc.apply("nfs-server", True, write)


def _build_exports(exports: list) -> list:
    """The lines of ThothNAS's block of /etc/exports, from DB records.
    Without clients nothing is exported: a bare path would be open to all."""
    lines = []
    for exp in exports:
        if not exp.get("enabled") or not exp.get("clients"):
            continue
        if exp.get("comment"):
            lines.append("# " + " ".join(str(exp["comment"]).split()))
        # exports(5): a path with spaces is quoted
        path = f'"{exp["path"]}"' if re.search(r"\s", exp["path"]) else exp["path"]
        client_str = "  ".join(f"{c['host']}({c['options']})" for c in exp["clients"])
        lines.append(f"{path}  {client_str}")
    return lines


def _read_exports() -> str:
    try:
        with open(EXPORTS_FILE) as f:
            content = f.read()
    except OSError:
        return ""
    return "" if content.startswith(OLD_HEADER) else content


def _outside_entries(content) -> list:
    """The exports in content outside ThothNAS's block, in order: {path, line
    (continuation lines joined), rows (their line numbers), clients [(host,
    options)], error (why it can't be moved onto the page)}."""
    out, inside, pending, rows = [], False, "", []
    for i, line in enumerate(content.splitlines()):
        s = line.strip()
        if s in (EXPORTS_BEGIN, EXPORTS_END):
            inside = s == EXPORTS_BEGIN
            continue
        if inside or not s or s.startswith("#"):
            continue
        rows.append(i)
        # a line ending in a backslash continues on the next one
        if s.endswith("\\"):
            pending += s[:-1] + " "
            continue
        s, pending = pending + s, ""
        if s.startswith('"'):
            path, _x, rest = s[1:].partition('"')
        else:
            path, rest = s.split(None, 1)[0], (s.split(None, 1) + [""])[1]
        path = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)
        clients, error = _parse_clients(rest)
        out.append({"path": path.rstrip("/") or "/", "line": s, "rows": rows,
                    "clients": clients, "error": error or _check_path(path)})
        rows = []
    return out


# exportfs's defaults, written out for a client that gives no options
DEFAULT_OPTIONS = "ro,sync,no_subtree_check"


def _parse_clients(rest) -> tuple:
    """([(host, options)], error) from what follows the path on an exports line.
    A leading -options applies to every client; no client at all means everyone."""
    default, clients = "", []
    for tok in rest.split():
        if tok.startswith("-") and not clients:
            default = tok[1:]
            continue
        m = re.fullmatch(r"([^()]*)(?:\((.*)\))?", tok)
        if not m:
            return [], _("can't read %(text)s", text=tok)
        opts = ",".join(o for o in (default, m.group(2) or "") if o) or DEFAULT_OPTIONS
        clients.append((m.group(1) or "*", opts))
    if not clients:
        clients = [("*", default or DEFAULT_OPTIONS)]
    for host, opts in clients:
        err = _check_client(host, opts)
        if err:
            return clients, err
    return clients, ""


def _exports_outside(content) -> dict:
    """{path: line} of the exports in content outside ThothNAS's block."""
    return {e["path"]: e["line"] for e in _outside_entries(content)}


def _drop_outside(content, paths) -> str:
    """content without the exports of paths outside ThothNAS's block."""
    drop = {r for e in _outside_entries(content) if e["path"] in paths for r in e["rows"]}
    lines = [l for i, l in enumerate(content.splitlines()) if i not in drop]
    return "\n".join(lines) + "\n" if lines else ""


def _merge_exports(content, block) -> str:
    """content with ThothNAS's block replaced by block, or added at the end."""
    out, inside, placed = [], False, False
    marked = [EXPORTS_BEGIN, *block, EXPORTS_END] if block else []
    for line in content.splitlines():
        s = line.strip()
        if s == EXPORTS_BEGIN:
            inside, placed = True, True
            out += marked
        elif s == EXPORTS_END:
            inside = False
        elif not inside:
            out.append(line)
    # so adding and removing the block doesn't pile up empty lines
    while out and not out[-1].strip():
        out.pop()
    if not placed and marked:
        out += [""] * bool(out) + marked
    return "\n".join(out) + "\n" if out else ""


def _new_exports(drop=()) -> tuple:
    """(the new /etc/exports, [errors]); nothing is written when there are errors.
    The exports of the paths in drop outside ThothNAS's block are left out
    (they have been imported onto the page)."""
    with get_db() as conn:
        exports = conn.execute("SELECT * FROM nfs_exports ORDER BY path").fetchall()
        clients = conn.execute("SELECT * FROM nfs_clients").fetchall()
    export_list, errors = [], []
    for exp in exports:
        d = dict(exp)
        d["clients"] = [dict(c) for c in clients if c["export_id"] == exp["id"]]
        export_list.append(d)
    content = _read_exports()
    if drop:
        content = _drop_outside(content, set(drop))
    if content.count(EXPORTS_BEGIN) != content.count(EXPORTS_END):
        errors.append(_("%(file)s has a ThothNAS start marker without its end marker (or the other way round); fix it by hand", file=EXPORTS_FILE))
    outside = _exports_outside(content)
    # Only what gets written (see _build_exports) is checked
    for d in (d for d in export_list if d["enabled"] and d["clients"]):
        errors += [f"{d['path']}: {e}" for e in [_check_path(d["path"])] +
                   [_check_client(c["host"], c["options"] or "") for c in d["clients"]] if e]
        line = outside.get((d["path"] or "").rstrip("/") or "/")
        if line:
            errors.append(_("%(path)s is already exported in %(file)s outside ThothNAS's exports: %(line)s", path=d['path'], file=EXPORTS_FILE, line=line))
    return _merge_exports(content, _build_exports(export_list)), errors


def _get_active_exports() -> list:
    try:
        result = subprocess.run(
            ["exportfs", "-v"], capture_output=True, text=True, timeout=10
        )
        lines = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if line:
                lines.append(line)
        return lines
    except Exception:
        return []


@nfs_bp.route("/")
@login_required
def index():
    with get_db() as conn:
        exports = conn.execute("SELECT * FROM nfs_exports ORDER BY path").fetchall()
        clients = conn.execute("SELECT * FROM nfs_clients ORDER BY export_id, host").fetchall()
    export_list = []
    for exp in exports:
        d = dict(exp)
        d["clients"] = [dict(c) for c in clients if c["export_id"] == exp["id"]]
        export_list.append(d)
    status = _service_status()
    return render_template("nfs/index.html", exports=export_list, service_status=status)


# --- Service Control ---

@nfs_bp.route("/api/service/<action>", methods=["POST"])
@login_required
def service_control(action):
    if action not in ("start", "stop", "restart", "reload"):
        return jsonify({"error": _("Invalid action")}), 400
    return jsonify(_nfs_service(action))


@nfs_bp.route("/api/service/status")
@login_required
def service_status():
    return jsonify({"status": _service_status()})


@nfs_bp.route("/api/active")
@login_required
def active_exports():
    return jsonify(_get_active_exports())


# --- Settings ---

@nfs_bp.route("/api/settings")
@login_required
def get_settings():
    return jsonify({"settings": svc.settings(PREFIX, DEFAULTS), "running": _running()})


@nfs_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    try:
        threads = int(d.get("threads"))
        if not 1 <= threads <= 1024:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({"error": _("threads: a number from 1 to 1024")}), 400
    v = {"threads": str(threads), **{k: svc.flag(d.get(k)) for k in VERSIONS}}
    if not any(v[k] for k in VERSIONS):
        return jsonify({"error": _("turn on at least one NFS version")}), 400
    svc.save_settings(PREFIX, v)
    return task_response(start_task("NFS settings", lambda task: write_conf(task.write)))


# --- Exports ---

@nfs_bp.route("/api/exports")
@login_required
def list_exports():
    with get_db() as conn:
        exports = conn.execute("SELECT * FROM nfs_exports ORDER BY path").fetchall()
        clients = conn.execute("SELECT * FROM nfs_clients").fetchall()
    result = []
    for exp in exports:
        d = dict(exp)
        d["clients"] = [dict(c) for c in clients if c["export_id"] == exp["id"]]
        result.append(d)
    return jsonify(result)


@nfs_bp.route("/api/exports", methods=["POST"])
@login_required
def create_export():
    d = request.json or {}
    if not d.get("path"):
        return jsonify({"error": _("path is required")}), 400
    err = _check_path(d["path"])
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "INSERT INTO nfs_exports (path, comment, enabled) VALUES (?, ?, ?)",
            (d["path"], d.get("comment"), 1 if d.get("enabled", True) else 0)
        )
    return task_response(start_task("NFS exports", apply))


@nfs_bp.route("/api/exports/<int:export_id>", methods=["PUT"])
@login_required
def update_export(export_id):
    d = request.json or {}
    err = _check_path(d.get("path"))
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "UPDATE nfs_exports SET path=?, comment=?, enabled=? WHERE id=?",
            (d.get("path"), d.get("comment"), 1 if d.get("enabled", True) else 0, export_id)
        )
    return task_response(start_task("NFS exports", apply))


@nfs_bp.route("/api/exports/<int:export_id>", methods=["DELETE"])
@login_required
def delete_export(export_id):
    with get_db() as conn:
        conn.execute("DELETE FROM nfs_exports WHERE id = ?", (export_id,))
    return task_response(start_task("NFS exports", apply))


# --- Import ---

def _importable() -> list:
    """The exports outside ThothNAS's block, with why each can't be imported."""
    entries = _outside_entries(_read_exports())
    with get_db() as conn:
        have = {(r["path"] or "").rstrip("/") or "/" for r in conn.execute("SELECT path FROM nfs_exports")}
    seen = {}
    for e in entries:
        seen[e["path"]] = seen.get(e["path"], 0) + 1
    for e in entries:
        if not e["error"] and e["path"] in have:
            e["error"] = "already on this page"
        elif not e["error"] and seen[e["path"]] > 1:
            e["error"] = f"exported on {seen[e['path']]} lines; join them by hand first"
    return entries


@nfs_bp.route("/api/import")
@login_required
def list_import():
    """Exports set up outside ThothNAS, which Import moves onto the page."""
    return jsonify([{"path": e["path"], "line": e["line"], "error": e["error"],
                     "clients": [{"host": h, "options": o} for h, o in e["clients"]]}
                    for e in _importable()])


@nfs_bp.route("/api/import", methods=["POST"])
@login_required
def import_exports():
    """Add the chosen outside exports to the page and take their lines out of
    the rest of /etc/exports, in the same write."""
    paths = (request.json or {}).get("paths")
    if not isinstance(paths, list) or not paths:
        return jsonify({"error": _("choose the exports to import")}), 400
    entries = {e["path"]: e for e in _importable()}
    for p in paths:
        e = entries.get(p)
        if not e:
            return jsonify({"error": _("%(path)s isn't exported outside ThothNAS any more", path=p)}), 400
        if e["error"]:
            return jsonify({"error": _("%(path)s: %(reason)s", path=p, reason=e['error'])}), 400
    added = []
    with get_db() as conn:
        for p in dict.fromkeys(paths):
            cur = conn.execute("INSERT INTO nfs_exports (path, enabled) VALUES (?, 1)", (p,))
            added.append((cur.lastrowid, p))
            conn.executemany("INSERT INTO nfs_clients (export_id, host, options) VALUES (?, ?, ?)",
                             [(cur.lastrowid, h, o) for h, o in entries[p]["clients"]])

    def run(task):
        rc = apply(task, drop=paths)
        if rc:
            # nothing was written: take them off the page again, or they would
            # clash with their own lines on every save
            still = _exports_outside(_read_exports())
            with get_db() as conn:
                conn.executemany("DELETE FROM nfs_exports WHERE id = ?",
                                 [(i,) for i, p in added if p in still])
        return rc
    return task_response(start_task("Import NFS exports", run))


# --- Clients ---

@nfs_bp.route("/api/exports/<int:export_id>/clients")
@login_required
def list_clients(export_id):
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM nfs_clients WHERE export_id = ? ORDER BY host", (export_id,)
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@nfs_bp.route("/api/exports/<int:export_id>/clients", methods=["POST"])
@login_required
def add_client(export_id):
    """Adds one client per host; several hosts, separated by spaces or
    commas, get the same options."""
    d = request.json or {}
    options = d.get("options", "rw,sync,no_subtree_check")
    hosts = list(dict.fromkeys(h for h in re.split(r"[\s,]+", str(d.get("host") or "")) if h))
    if not hosts:
        return jsonify({"error": _("host is required")}), 400
    for host in hosts:
        err = _check_client(host, options)
        if err:
            return jsonify({"error": err}), 400
    with get_db() as conn:
        if not conn.execute("SELECT 1 FROM nfs_exports WHERE id = ?", (export_id,)).fetchone():
            return jsonify({"error": _("no such export")}), 404
        have = {r["host"] for r in conn.execute("SELECT host FROM nfs_clients WHERE export_id = ?", (export_id,))}
        dup = [h for h in hosts if h in have]
        if dup:
            return jsonify({"error": _("already a client of this export: %(hosts)s", hosts=', '.join(dup))}), 400
        conn.executemany("INSERT INTO nfs_clients (export_id, host, options) VALUES (?, ?, ?)",
                         [(export_id, h, options) for h in hosts])
    return task_response(start_task("NFS exports", apply))


@nfs_bp.route("/api/clients/<int:client_id>", methods=["PUT"])
@login_required
def update_client(client_id):
    d = request.json or {}
    if re.search(r"\S[\s,]+\S", str(d.get("host") or "")):
        return jsonify({"error": _("one host per client; add the others with + Client")}), 400
    err = _check_client(d.get("host"), d.get("options", "rw,sync,no_subtree_check"))
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "UPDATE nfs_clients SET host=?, options=? WHERE id=?",
            (d.get("host"), d.get("options", "rw,sync,no_subtree_check"), client_id)
        )
    return task_response(start_task("NFS exports", apply))


@nfs_bp.route("/api/clients/<int:client_id>", methods=["DELETE"])
@login_required
def delete_client(client_id):
    with get_db() as conn:
        conn.execute("DELETE FROM nfs_clients WHERE id = ?", (client_id,))
    return task_response(start_task("NFS exports", apply))


# --- Apply ---

_apply_lock = threading.Lock()


def apply(task, drop=()) -> int:
    """Write ThothNAS's block of /etc/exports and re-export. Runs after every
    change; the lock keeps two quick saves from writing at the same time."""
    write = task.write
    with _apply_lock:
        content, errors = _new_exports(drop)
        if errors:
            write("Nothing was changed.\n" + "\n".join(errors) + "\n")
            return 1
        try:
            with open(EXPORTS_FILE) as f:
                old = f.read()
        except OSError:
            old = None
        if content != old:
            if old is not None and not os.path.exists(ORIGINAL):
                shutil.copy2(EXPORTS_FILE, ORIGINAL)
            with open(EXPORTS_FILE + ".tmp", "w") as f:
                f.write(content)
            os.chmod(EXPORTS_FILE + ".tmp", 0o644)
            os.replace(EXPORTS_FILE + ".tmp", EXPORTS_FILE)
            write(f"Wrote {EXPORTS_FILE}\n")
        try:
            r = subprocess.run(["exportfs", "-ra"], capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as e:
            write(f"exportfs failed: {e}\n")
            return 1
        out = (r.stdout + r.stderr).strip()
        write((out + "\n") if out else "Exports reloaded\n")
        return r.returncode


@nfs_bp.route("/api/apply", methods=["POST"])
@login_required
def apply_exports():
    """Write /etc/exports again now (the page does this after every change)."""
    out = []
    rc = apply(WriteTask(out.append))
    return jsonify({"success": rc == 0, "rc": rc, "stdout": "" if rc else "".join(out),
                    "stderr": "".join(out) if rc else ""})


@nfs_bp.route("/api/exports/preview")
@login_required
def preview_exports():
    """The whole of /etc/exports as ThothNAS writes it."""
    content, errors = _new_exports()
    return jsonify({"content": content, "errors": errors})

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    rc = write_conf(write)
    return apply(WriteTask(write)) or rc


register_apply("nfs", restore_apply, "sharing", feature='nfs')

# Folders this section uses (svc.path_users)
svc.register_paths("NFS Shares", "/nfs/", svc.paths_query("SELECT 'export', path FROM nfs_exports"))
