#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Sharing › Connections: who is connected to the file-sharing services now,
and disconnecting them. Everything is read from the services each time
(nothing stored): NFSv4 clients from nfsd's /proc files, Samba from
smbstatus, SSH and SFTP from their sshd processes, iSCSI targets from
tgtadm, and NFSv3 and NVMe over TCP from their TCP connections (they keep no
list of clients). The NFS and Samba pages show their own part of the list.

A disconnect names a connection the list gave; it's looked up again in a
fresh list before anything is ended, so an id can never pick some other
process or client."""

import json
import os
import re
import signal

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db
from i18n import N_, gettext as _
from modules import sftp, ssh, svc

connections_bp = Blueprint("connections", __name__)

PROC = "/proc"
NFSD_CLIENTS = "/proc/fs/nfsd/clients"
NFS_PORT = 2049
MAX_FILES = 50

# id -> (name shown, the units that mean it's running). Names are products
# except NVMe over TCP, which the sidebar translates too
SERVICES = {
    "nfs": ("NFS", ("nfs-server",)),
    "samba": ("Samba", ("smbd",)),
    "ssh": ("SSH", ("ssh.service", "ssh.socket")),
    "sftp": ("SFTP", ("thothnas-sftp",)),
    "iscsi": ("iSCSI", ("tgt", "thothnas-lio")),
    "nvme": (N_("NVMe over TCP"), ("thothnas-nvmet",)),
}
TRANSLATED = {"nvme"}
ID_RE = {"nfs": re.compile(r"^\d+$"), "samba": re.compile(r"^\d+$"), "ssh": re.compile(r"^\d+$"),
         "sftp": re.compile(r"^\d+$"), "iscsi": re.compile(r"^\d+:\d+:\d+$")}
SSHD_COMMS = ("sshd", "sshd-session", "sshd-auth")


def _read(path) -> str:
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _running() -> set:
    """The services running now, with one systemctl for all of them."""
    units = [u for _name, us in SERVICES.values() for u in us]
    _rc, out, _err = svc.capture(["systemctl", "is-active", *units], timeout=15)
    state = dict(zip(units, out.split()))
    return {sid for sid, (_name, us) in SERVICES.items() if any(state.get(u) == "active" for u in us)}


def _host(addr: str) -> str:
    """192.168.1.5 from "192.168.1.5:913", "[fe80::1%eth0]:22" or
    "[::ffff:192.168.1.5]:22"."""
    addr = addr.strip().strip('"')
    if addr.startswith("["):
        addr = addr[1:addr.find("]")] if "]" in addr else addr[1:]
    elif addr.count(":") == 1:
        addr = addr.rsplit(":", 1)[0]
    addr = addr.split("%", 1)[0]
    return addr[7:] if addr.lower().startswith("::ffff:") and "." in addr else addr


def _port(addr: str) -> int:
    try:
        return int(addr.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return 0


def _tcp(ports, procs=False) -> list:
    """Established TCP connections to these local ports:
    [{"port", "peer", "pids"}]."""
    ports = {int(p) for p in ports}
    if not ports:
        return []
    _rc, out, _err = svc.capture(["ss", "-Htn" + ("p" if procs else ""), "state", "established"], timeout=15)
    found = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 4 or _port(cols[2]) not in ports:
            continue
        found.append({"port": _port(cols[2]), "peer": _host(cols[3]),
                      "pids": [int(p) for p in re.findall(r"pid=(\d+)", " ".join(cols[4:]))]})
    return found


def _started(pid: int):
    """When a process started, in seconds since the epoch."""
    stat = _read(f"{PROC}/{pid}/stat")
    btime = re.search(r"^btime (\d+)", _read(f"{PROC}/stat"), re.M)
    try:
        ticks = int(stat.rsplit(")", 1)[1].split()[19])
        return int(btime.group(1)) + ticks // os.sysconf("SC_CLK_TCK")
    except (AttributeError, IndexError, ValueError):
        return None


def _row(service, cid="", **kw) -> dict:
    row = {"service": service, "id": cid, "user": "", "address": "", "client": "", "detail": "", "what": [],
           "files": [], "file_count": 0, "since": None, "can_disconnect": bool(cid)}
    row.update(kw)
    return row


# --- NFS ---

def _info(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition(":")
        if sep:
            out[k.strip()] = v.strip()
    return out


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] == '"':
        v = v[1:-1]
    # nfsd writes C escapes: \" \\ and \xNN
    return re.sub(r"\\(x[0-9a-fA-F]{2}|.)",
                  lambda m: chr(int(m.group(1)[1:], 16)) if len(m.group(1)) == 3 else m.group(1), v)


def _open_files(states: str) -> list:
    """Files a client has open, from its states file (kernels that list
    file names)."""
    return [_unquote(f'"{m}"') for m in
            re.findall(r'type: open,.*?filename: "((?:[^"\\]|\\.)*)"', states)]


def nfs() -> list:
    rows, v4 = [], set()
    try:
        ids = sorted((d for d in os.listdir(NFSD_CLIENTS) if d.isdigit()), key=int)
    except OSError:
        ids = []
    for cid in ids:
        info = _info(_read(os.path.join(NFSD_CLIENTS, cid, "info")))
        # courtesy and expirable clients have let their lease run out: they
        # aren't connected, the server just hasn't dropped them yet
        if info.get("status", "confirmed") != "confirmed":
            continue
        ip = _host(_unquote(info.get("address", "")))
        v4.add(ip)
        files = _open_files(_read(os.path.join(NFSD_CLIENTS, cid, "states")))
        minor = info.get("minor version", "")
        rows.append(_row("nfs", cid, address=ip, client=_unquote(info.get("name", "")),
                         detail=f"NFSv4.{minor}" if minor.isdigit() else "NFSv4",
                         files=files[:MAX_FILES], file_count=len(files)))
    # NFSv3 keeps nothing about its clients; an open TCP connection is all
    # there is to see, and nothing to end (the client would just reconnect)
    for ip in sorted({c["peer"] for c in _tcp([NFS_PORT])} - v4):
        rows.append(_row("nfs", address=ip, detail="NFSv3"))
    return rows


def nfs_expire(cid: str) -> str:
    """Make nfsd drop a v4 client: its opens and locks go, and it has to
    start again (which it does on its own while the export allows it)."""
    try:
        with open(os.path.join(NFSD_CLIENTS, cid, "ctl"), "w") as f:
            f.write("expire\n")
    except OSError as e:
        return str(e)
    return ""


# --- Samba ---

def _dialect(d: str) -> str:
    m = re.match(r"^SMB(\d)_(\d)(\d)$", d or "")
    if not m:
        return d or ""
    a, b, c = m.groups()
    return f"SMB {a}.{b}" + (f".{c}" if c != "0" else "")


def _smb_host(sess) -> str:
    """The address, from "ipv4:192.168.1.5:50123" or "ipv6:fe80::1:50123"."""
    m = re.match(r"^ipv[46]:(.*):\d+$", sess.get("hostname") or "")
    return _host(f"[{m.group(1)}]") if m else sess.get("remote_machine", "")


def samba() -> list:
    rc, out, _err = svc.capture(["smbstatus", "--json"], timeout=15)
    try:
        data = json.loads(out) if rc == 0 else {}
    except ValueError:
        data = {}
    tcons = list((data.get("tcons") or {}).values())
    files_by_pid = {}
    for path, f in sorted((data.get("open_files") or {}).items()):
        for o in (f.get("opens") or {}).values():
            pid = str((o.get("server_id") or {}).get("pid", ""))
            files_by_pid.setdefault(pid, [])
            if path not in files_by_pid[pid]:
                files_by_pid[pid].append(path)
    rows = []
    for sid, sess in (data.get("sessions") or {}).items():
        pid = str((sess.get("server_id") or {}).get("pid", ""))
        if not pid.isdigit():
            continue
        mine = [t for t in tcons if str(t.get("session_id")) == str(sess.get("session_id", sid))]
        shares = sorted({t.get("service", "") for t in mine} - {"", "IPC$"})
        files = files_by_pid.get(pid, [])
        since = sess.get("creation_time") or min((t.get("connected_at", "") for t in mine), default="")
        user = sess.get("username", "")
        cipher = (sess.get("encryption") or {}).get("cipher", "")
        address, machine = _smb_host(sess), sess.get("remote_machine", "")
        rows.append(_row("samba", pid, user="" if user in ("nobody", "") else user, address=address,
                         client=machine if machine != address else "",
                         detail=_dialect(sess.get("session_dialect", "")), what=shares,
                         files=files[:MAX_FILES], file_count=len(files), since=since or None,
                         encrypted=cipher not in ("", "-"), guest=user in ("nobody", "")))
    return rows


def samba_end(pid: str) -> str:
    """End the smbd that serves a client (one per client connection). Its
    pid comes from smbstatus's records, so check it's still an smbd."""
    return _end_process(pid) if _comm(int(pid)).startswith("smbd") else "not an smbd process"


# --- SSH and SFTP ---

def _title(pid: int) -> str:
    return _read(f"{PROC}/{pid}/cmdline").replace("\0", " ").strip()


def _comm(pid: int) -> str:
    return _read(f"{PROC}/{pid}/comm").strip()


def _ssh_session(pids):
    """(the process to end, user) for a connection's sshd processes. The
    [priv] monitor runs the session: ending it ends the connection."""
    procs = [p for p in sorted(set(pids)) if _comm(p) in SSHD_COMMS]
    if not procs:
        return None, ""
    titled = {p: _title(p) for p in procs}
    target = next((p for p, t in titled.items() if t.endswith("[priv]")), procs[0])
    user = ""
    for t in titled.values():
        m = re.match(r"^sshd(?:-session|-auth)?: (\S+)", t)
        name = m.group(1).split("@", 1)[0] if m else ""
        if name and name != "unknown" and not name.startswith(("/", "[")):
            user = name
            break
    return target, user


def _sftp_port() -> int:
    try:
        return int(svc.settings(sftp.PREFIX, sftp.DEFAULTS)["port"])
    except (TypeError, ValueError):
        return 0


def ssh_sessions(running) -> list:
    ports = {}
    if "ssh" in running:
        ports.update({int(p): "ssh" for p in ssh.ports() if str(p).isdigit()})
    if "sftp" in running and _sftp_port():
        ports[_sftp_port()] = "sftp"
    rows = []
    for c in _tcp(ports, procs=True):
        pid, user = _ssh_session(c["pids"])
        if pid is None:
            continue
        rows.append(_row(ports[c["port"]], str(pid), user=user, address=c["peer"], since=_started(pid),
                         detail="" if user else _("signing in")))
    return rows


def _end_process(pid: str) -> str:
    try:
        os.kill(int(pid), signal.SIGTERM)
    except OSError as e:
        return str(e)
    return ""


def ssh_end(pid: str) -> str:
    return _end_process(pid) if _comm(int(pid)) in SSHD_COMMS else "not an sshd process"


# --- iSCSI targets ---

def iscsi() -> list:
    """One row per connection, from tgtadm's target listing, or per initiator
    logged in to LIO (modules/lio.py). LIO has no way to end one session:
    only taking its whole target down, which the iSCSI Targets page does."""
    from modules import lio
    if svc.active(lio.SERVICE):
        return [_row("iscsi", user=s["initiator"], address=s["address"], what=[s["iqn"]]) for s in lio.sessions()]
    rc, out, _err = svc.capture(["tgtadm", "--lld", "iscsi", "--mode", "target", "--op", "show"], timeout=15)
    rows = []
    tid = iqn = sid = initiator = cid = None
    for line in out.splitlines() if rc == 0 else []:
        if m := re.match(r"^Target (\d+): (\S+)", line):
            tid, iqn, sid, initiator, cid = m.group(1), m.group(2), None, "", None
        elif m := re.match(r"^\s+I_T nexus: (\d+)", line):
            sid, initiator, cid = m.group(1), "", None
        elif m := re.match(r"^\s+Initiator: (\S+)", line):
            initiator = m.group(1)
        elif m := re.match(r"^\s+Connection: (\d+)", line):
            cid = m.group(1)
        elif (m := re.match(r"^\s+IP Address: (\S+)", line)) and None not in (tid, sid, cid):
            rows.append(_row("iscsi", f"{tid}:{sid}:{cid}", user=initiator, address=m.group(1), what=[iqn]))
    return rows


def iscsi_end(cid: str) -> str:
    tid, sid, conn = cid.split(":")
    rc, out, err = svc.capture(["tgtadm", "--lld", "iscsi", "--op", "delete", "--mode", "conn",
                                "--tid", tid, "--sid", sid, "--cid", conn], timeout=30)
    return ((err or out).strip() or f"tgtadm exited with {rc}") if rc else ""


# --- NVMe over TCP ---

def nvme() -> list:
    """Hosts with a TCP connection to an NVMe port. The kernel's target has
    no list of its hosts to read, nor a way to end one."""
    with get_db() as conn:
        ports = [r["port"] for r in conn.execute("SELECT port FROM nvmet_ports") if r["port"]]
    return [_row("nvme", address=ip) for ip in sorted({c["peer"] for c in _tcp(ports)})]


# --- Together ---

def collect(only=None) -> tuple:
    """(running services, connections) for every service, or just one."""
    running = _running()
    want = lambda s: s in running and (only is None or s == only)
    rows = []
    if want("nfs"):
        rows += nfs()
    if want("samba"):
        rows += samba()
    if want("ssh") or want("sftp"):
        rows += ssh_sessions({s for s in ("ssh", "sftp") if want(s)})
    if want("iscsi"):
        rows += iscsi()
    if want("nvme"):
        rows += nvme()
    return running, rows


ENDERS = {"nfs": nfs_expire, "samba": samba_end, "ssh": ssh_end, "sftp": ssh_end, "iscsi": iscsi_end}


# --- Routes ---

@connections_bp.route("/")
@login_required
def index():
    return render_template("connections/index.html")


@connections_bp.route("/api/list")
@login_required
def list_connections():
    only = request.args.get("service") or None
    if only and only not in SERVICES:
        return jsonify({"error": _("no such service")}), 404
    running, rows = collect(only)
    return jsonify({"services": [{"id": s, "name": _(name) if s in TRANSLATED else name, "running": s in running}
                                 for s, (name, _units) in SERVICES.items() if only is None or s == only],
                    "connections": rows})


@connections_bp.route("/api/disconnect", methods=["POST"])
@login_required
def disconnect():
    d = request.get_json(silent=True) or {}
    service, cid = str(d.get("service", "")), str(d.get("id", ""))
    if service not in ID_RE or not ID_RE[service].fullmatch(cid):
        return jsonify({"error": _("this connection can't be ended from here")}), 400
    # Only a connection in a fresh list: an old id may be some other
    # process now
    _running_now, rows = collect(service)
    if not any(r["id"] == cid and r["can_disconnect"] for r in rows):
        return jsonify({"error": _("that connection has already ended")}), 404
    err = ENDERS[service](cid)
    if err:
        return jsonify({"error": _("couldn't end the connection: %(reason)s", reason=err)}), 500
    return jsonify({"ok": True})
