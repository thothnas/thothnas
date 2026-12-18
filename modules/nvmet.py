#!/usr/bin/env python3
"""NVMe over TCP targets: disks, volumes or files exported as NVMe namespaces.

Subsystems hold namespaces and the host NQNs allowed to connect; ports are
where the target listens. Each port offers the subsystems linked to it, or
all of them while auto-associate is on and it has no links. Everything is
written to /etc/nvmet/config.json, which thothnas-nvmet.service restores
with bin/tn-nvmet (the nvmet library from nvmetcli is bundled in vendor/),
so nothing needs installing: the kernel modules come with the kernel.
Disks are kept by their by-id names.
"""

import ipaddress
import json
import os
import re
import secrets
import socket
import stat
import subprocess
from datetime import date

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db, insert_row, update_row
from features import BIN_DIR
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from modules import blockdev, svc
from tasks import start_task, task_response

nvmet_bp = Blueprint("nvmet", __name__)

SERVICE = "thothnas-nvmet"
UNIT_FILE = f"/etc/systemd/system/{SERVICE}.service"
TOOL = os.path.join(BIN_DIR, "tn-nvmet")
CONFIG = "/etc/nvmet/config.json"
MODULES_LOAD = "/etc/modules-load.d/thothnas-nvmet.conf"
PREFIX = "nvmet_"
DEFAULTS = {"enabled": "0", "auto_associate": "1"}
NQN_RE = re.compile(r"^nqn\.\d{4}-\d{2}\.[A-Za-z0-9.-]+:[A-Za-z0-9._:-]+$")
HOST_NQN_RE = re.compile(r"^nqn\.\S+$")


UNIT = f"""# Written by ThothNAS
[Unit]
Description=ThothNAS NVMe over TCP target
Requires=sys-kernel-config.mount
After=sys-kernel-config.mount network-online.target local-fs.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={TOOL} restore {CONFIG}
ExecStop={TOOL} clear
SyslogIdentifier=tn-nvmet

[Install]
WantedBy=multi-user.target
"""


def _settings():
    return svc.settings(PREFIX, DEFAULTS)


def _rows(sql, *args):
    with get_db() as conn:
        return [dict(r) for r in conn.execute(sql, args)]


def _subsystems():
    subs = _rows("SELECT * FROM nvmet_subsystems ORDER BY nqn")
    for s in subs:
        s["namespaces"] = json.loads(s["namespaces"] or "[]")
        s["hosts"] = json.loads(s["hosts"] or "[]")
        s["ports"] = [r["port_id"] for r in _rows("SELECT port_id FROM nvmet_links WHERE subsystem_id = ?", s["id"])]
    return subs


def _local_ips():
    out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True).stdout
    return {m.group(1) for m in re.finditer(r"inet6? (\S+?)/", out)}


def build_config() -> dict:
    s = _settings()
    subs = [x for x in _subsystems() if x["enabled"]]
    ports = _rows("SELECT * FROM nvmet_ports ORDER BY id")
    local = _local_ips()
    hosts, out_subs = [], []
    for sub in subs:
        used = {n["nsid"] for n in sub["namespaces"] if n.get("nsid")}
        namespaces = []
        for n in sub["namespaces"]:
            nsid = n.get("nsid") or next(i for i in range(1, len(used) + len(sub["namespaces"]) + 2) if i not in used)
            used.add(nsid)
            namespaces.append({"device": {"path": n["path"]}, "enable": 1 if n.get("enabled", True) else 0, "nsid": nsid})
        allowed = [] if sub["allow_any"] else sub["hosts"]
        hosts += [h for h in allowed if h not in hosts]
        out_subs.append({"nqn": sub["nqn"], "namespaces": namespaces, "allowed_hosts": allowed,
                         "attr": {"allow_any_host": "1" if sub["allow_any"] else "0",
                                  "serial": sub["serial"] or "0000000000000001",
                                  "model": sub["model"] or "ThothNAS NVMe Target", "version": "1.0"}})
    links = _rows("SELECT * FROM nvmet_links")
    by_port = {}
    for l in links:
        nqn = next((x["nqn"] for x in subs if x["id"] == l["subsystem_id"]), None)
        if nqn:
            by_port.setdefault(l["port_id"], []).append(nqn)
    out_ports = []
    for i, p in enumerate(ports, start=1):
        wildcard = "::" if p["adrfam"] == "ipv6" else "0.0.0.0"
        # A configured address that isn't on this machine can't be bound: listen everywhere
        traddr = p["addr"] if p["addr"] and (p["addr"] == wildcard or p["addr"] in local) else wildcard
        offered = by_port.get(p["id"]) or ([x["nqn"] for x in subs] if s["auto_associate"] == "1" else [])
        out_ports.append({"portid": i, "addr": {"trtype": "tcp", "adrfam": p["adrfam"], "traddr": traddr,
                                                "trsvcid": str(p["port"])},
                          "referrals": [], "subsystems": offered})
    return {"hosts": [{"nqn": h} for h in hosts], "subsystems": out_subs, "ports": out_ports}


def _stable_namespaces(write=None):
    """Namespaces saved with kernel names (/dev/sdb) get the disk's by-id
    name, while the kernel name is still the disk they were made with."""
    with get_db() as conn:
        for r in conn.execute("SELECT id, nqn, namespaces FROM nvmet_subsystems").fetchall():
            ns = json.loads(r["namespaces"] or "[]")
            for n in ns:
                stable = blockdev.stable_path(n["path"])
                if stable != n["path"] and write:
                    write(f"{r['nqn']} now uses {stable} (was {n['path']}).\n")
                n["path"] = stable
            if json.dumps(ns) != r["namespaces"]:
                conn.execute("UPDATE nvmet_subsystems SET namespaces = ? WHERE id = ?", (json.dumps(ns), r["id"]))


def apply(task) -> int:
    s = _settings()
    enabled = s["enabled"] == "1"
    _stable_namespaces(task.write)
    if enabled:
        with open(MODULES_LOAD, "w") as f:
            f.write("# Written by ThothNAS: NVMe over TCP target\nnvmet\nnvmet_tcp\n")
        for m in ("nvmet", "nvmet_tcp"):
            r = subprocess.run(["modprobe", m], capture_output=True, text=True)
            if r.returncode:
                task.write(f"Loading {m} failed: {r.stderr}")
                return r.returncode
        os.makedirs(os.path.dirname(CONFIG), exist_ok=True)
        with open(CONFIG, "w") as f:
            json.dump(build_config(), f, indent=2)
        task.write(f"Wrote {CONFIG}\n")
        if not os.path.exists(UNIT_FILE) or open(UNIT_FILE).read() != UNIT:
            with open(UNIT_FILE, "w") as f:
                f.write(UNIT)
            subprocess.run(["systemctl", "daemon-reload"])
    elif os.path.exists(MODULES_LOAD):
        os.remove(MODULES_LOAD)
    return svc.apply(SERVICE, enabled, task.write)


# --- Routes ---

@nvmet_bp.route("/")
@login_required
def index():
    return render_template("nvmet/index.html")


@nvmet_bp.route("/api/state")
@login_required
def state():
    host = socket.getfqdn().split(".")
    subs = _subsystems()
    for sub in subs:
        # Shown and saved again by the name apply gives it
        for n in sub["namespaces"]:
            n["path"] = blockdev.stable_path(n["path"])
    return jsonify({"settings": _settings(), "subsystems": subs, "ports": _rows("SELECT * FROM nvmet_ports ORDER BY id"),
                    "active": svc.active(SERVICE), "blocks": blockdev.share_candidates(), "interfaces": svc.interfaces(),
                    "nqn_prefix": f"nqn.{date.today():%Y-%m}.{'.'.join(reversed(host)) if len(host) > 1 else host[0]}"})


@nvmet_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    svc.save_settings(PREFIX, {"enabled": svc.flag(d.get("enabled")), "auto_associate": svc.flag(d.get("auto_associate", True))})
    return task_response(start_task("NVMe over TCP", apply))


# Never exported as a disk: the system's own files
SYSTEM_DIRS = ("/etc", "/boot", "/usr", "/bin", "/sbin", "/lib", "/proc", "/sys", "/dev", "/run", "/root")


def _namespace_error(path, keep=()) -> str:
    """Why path can't be a namespace, or "". A device must be a free disk
    (the page's list) or one this subsystem uses already; a file a disk image,
    not one of the system's files."""
    if not path.startswith("/") or not os.path.exists(path):
        return f"{path or 'a namespace'} does not exist"
    real = os.path.realpath(path)
    if real in {os.path.realpath(k) for k in keep}:
        return ""
    if stat.S_ISBLK(os.stat(real).st_mode):
        free = {os.path.realpath(b["device"]) for b in blockdev.share_candidates()}
        if real in free:
            return ""
        return blockdev.exported_by(path) or f"{path} is in use (mounted, formatted or the system's disk)"
    if not os.path.isfile(real) or any(real == d or real.startswith(d + "/") for d in SYSTEM_DIRS):
        return f"{path} isn't a free disk or a disk image file"
    return ""


def _subsystem_values(d, sub_id=None) -> dict:
    nqn = str(d.get("nqn", "")).strip()
    if not NQN_RE.match(nqn) or len(nqn) > 223:
        raise ValueError(_("the NQN looks like nqn.2026-01.com.example:name"))
    keep = set()
    if sub_id:
        old = _rows("SELECT namespaces FROM nvmet_subsystems WHERE id = ?", sub_id)
        keep = {n["path"] for n in json.loads(old[0]["namespaces"] or "[]")} if old else set()
    namespaces = []
    for n in d.get("namespaces") or []:
        path = str(n.get("path", "")).strip()
        err = _namespace_error(path, keep)
        if err:
            raise ValueError(err)
        nsid = int(n.get("nsid") or 0)
        if nsid < 0:
            raise ValueError(_("namespace IDs are positive"))
        namespaces.append({"path": blockdev.stable_path(path), "nsid": nsid or None, "enabled": bool(n.get("enabled", True))})
    if not namespaces:
        raise ValueError(_("add at least one namespace (a device or file)"))
    ids = [n["nsid"] for n in namespaces if n["nsid"]]
    if len(ids) != len(set(ids)):
        raise ValueError(_("namespace IDs must be unique"))
    hosts = [h for h in str(d.get("hosts", "")).split() if h]
    for h in hosts:
        if not HOST_NQN_RE.match(h):
            raise ValueError(_("not a host NQN: %(name)s", name=h))
    allow_any = svc.flag(d.get("allow_any"))
    if not allow_any and not hosts:
        raise ValueError(_("add the host NQNs allowed to connect, or allow any host"))
    serial = str(d.get("serial", "")).strip() or secrets.token_hex(8)
    if not re.match(r"^[ -~]{1,20}$", serial):
        raise ValueError(_("the serial is up to 20 printable characters"))
    return {"nqn": nqn, "description": str(d.get("description", "")).strip(),
            "model": str(d.get("model", "")).strip()[:40] or "ThothNAS NVMe Target", "serial": serial,
            "allow_any": int(allow_any), "enabled": int(svc.flag(d.get("enabled", True))),
            "namespaces": json.dumps(namespaces), "hosts": json.dumps(hosts)}


@nvmet_bp.route("/api/subsystems", methods=["POST"])
@nvmet_bp.route("/api/subsystems/<int:sub_id>", methods=["PUT"])
@login_required
def save_subsystem(sub_id=None):
    d = request.get_json(silent=True) or {}
    try:
        v = _subsystem_values(d, sub_id)
        ports = [int(p) for p in d.get("ports") or []]
        with get_db() as conn:
            if sub_id:
                update_row(conn, "nvmet_subsystems", sub_id, v)
            else:
                sub_id = insert_row(conn, "nvmet_subsystems", v)
            conn.execute("DELETE FROM nvmet_links WHERE subsystem_id = ?", (sub_id,))
            conn.executemany("INSERT INTO nvmet_links (subsystem_id, port_id) VALUES (?, ?)", [(sub_id, p) for p in ports])
    except (TypeError, ValueError) as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        if "UNIQUE" in str(e):
            return jsonify({"error": _("that NQN is already used")}), 400
        raise
    return task_response(start_task("NVMe over TCP", apply))


@nvmet_bp.route("/api/subsystems/<int:sub_id>", methods=["DELETE"])
@login_required
def delete_subsystem(sub_id):
    with get_db() as conn:
        conn.execute("DELETE FROM nvmet_subsystems WHERE id = ?", (sub_id,))
    return task_response(start_task("NVMe over TCP", apply))


@nvmet_bp.route("/api/ports", methods=["POST"])
@nvmet_bp.route("/api/ports/<int:port_id>", methods=["PUT"])
@login_required
def save_port(port_id=None):
    d = request.get_json(silent=True) or {}
    addr, adrfam = str(d.get("addr", "")).strip(), d.get("adrfam", "ipv4")
    try:
        port = int(d.get("port") or 4420)
        if not 1 <= port <= 65535 or adrfam not in ("ipv4", "ipv6"):
            raise ValueError
        if addr:
            ip = ipaddress.ip_address(addr)
            if (ip.version == 6) != (adrfam == "ipv6"):
                raise ValueError
    except ValueError:
        return jsonify({"error": _("a valid address (or empty for all) and port 1 to 65535")}), 400
    with get_db() as conn:
        if port_id:
            conn.execute("UPDATE nvmet_ports SET addr = ?, port = ?, adrfam = ? WHERE id = ?", (addr, port, adrfam, port_id))
        else:
            conn.execute("INSERT INTO nvmet_ports (addr, port, adrfam) VALUES (?, ?, ?)", (addr, port, adrfam))
    return task_response(start_task("NVMe over TCP", apply))


@nvmet_bp.route("/api/ports/<int:port_id>", methods=["DELETE"])
@login_required
def delete_port(port_id):
    with get_db() as conn:
        conn.execute("DELETE FROM nvmet_ports WHERE id = ?", (port_id,))
    return task_response(start_task("NVMe over TCP", apply))


@nvmet_bp.route("/api/config")
@login_required
def config():
    return jsonify(build_config())

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return apply(WriteTask(write))


register_apply("nvmet", restore_apply, "sharing", feature=None)

EXPORTS_NAME = N_("NVMe over TCP")


def _exports() -> list:
    return [(_("subsystem %(nqn)s", nqn=s["nqn"]), n["path"]) for s in _subsystems() for n in s["namespaces"]]


blockdev.register_exports(EXPORTS_NAME, "/nvmet/", _exports)

# Folders this section uses (svc.path_users)
svc.register_paths("NVMe over TCP", "/nvmet/", svc.paths_query("SELECT 'subsystem ' || nqn, namespaces FROM nvmet_subsystems", json_key="path"))
