#!/usr/bin/env python3
"""Remote mounts: SMB/CIFS, NFS, WebDAV and rclone shares, each mounted at
/srv/remotemount/<name> by a systemd unit.

CIFS/NFS/WebDAV get a .mount unit (plus an .automount when asked for, which
mounts on first access and so also copes with a server that is down at boot
or drops out); rclone gets a .service running `rclone mount`, restarted on
failure. Units are identified by UNIT_MARK in their Description, and only
those are ever removed.

Credentials: /root/.cifscredentials-<id> and /root/.rclonecredentials-<id>
(0600), and ThothNAS's own block in /etc/davfs2/secrets. Passwords never go
back to the browser; an empty password on edit keeps the stored one.
"""

import os
import re
import subprocess

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db
from modules import svc
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from restore import register_apply
from tasks import run_command, start_task, task_response

remotemount_bp = Blueprint("remotemount", __name__)

MOUNT_BASE = "/srv/remotemount"
UNIT_DIR = "/etc/systemd/system"
UNIT_MARK = "ThothNAS remote mount"
CREDS_DIR = "/root"
DAVFS_SECRETS = "/etc/davfs2/secrets"
DAVFS_BEGIN = "# BEGIN ThothNAS remote mounts"
DAVFS_END = "# END ThothNAS remote mounts"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
TYPES = ("cifs", "nfs", "davfs", "rclone")
RCLONE_TYPES = ("s3", "sftp", "ftp", "webdav", "drive", "onedrive")
# rclone wants these passwords obscured in its config
RCLONE_OBSCURED = ("sftp", "ftp", "webdav")
DEFAULT_OPTIONS = {
    "cifs": "iocharset=utf8,vers=3.0,nofail",
    "nfs": "rsize=8192,wsize=8192,timeo=14,nofail",
    "davfs": "defaults,nofail,file_mode=777,dir_mode=777",
    "rclone": "--vfs-cache-mode=off",
}


def _mounted_shares() -> list:
    try:
        r = subprocess.run(["findmnt", "-n", "-l", "-o", "TARGET"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [t for t in r.stdout.split() if t.startswith(MOUNT_BASE + "/")]


def _remotemount_in_use() -> str:
    mounts = _mounted_shares()
    return _("shares are mounted (%(names)s); unmount them first", names=', '.join(mounts)) if mounts else ""


FEATURE = register(Feature(
    id="remotemount", name=N_("Remote Mounts"), section=N_("Storage"), icon="fa fa-network-wired",
    host_only=N_("permission to mount network shares, which containers don't get"),
    description=N_("Mount SMB/CIFS, NFS and WebDAV shares and rclone remotes (S3, SFTP, FTP, cloud drives)."),
    packages=["cifs-utils", "nfs-common", "davfs2", "rclone", "fuse3"],
    install_recommends=False,
    in_use=_remotemount_in_use,
))
guard_blueprint(remotemount_bp, "remotemount")


# --- Units ---

def _mount_dir(m):
    return os.path.join(MOUNT_BASE, m["name"])


def _unit_name(m, suffix=None):
    suffix = suffix or ("service" if m["type"] == "rclone" else "mount")
    r = subprocess.run(["systemd-escape", "--path", f"--suffix={suffix}", _mount_dir(m)],
                       capture_output=True, text=True)
    return r.stdout.strip()


def _main_unit(m):
    """The unit that is started: the automount when there is one."""
    return _unit_name(m, "automount") if m["type"] != "rclone" and m["automount"] else _unit_name(m)


def _sd(s) -> str:
    """Escape % for systemd specifiers."""
    return str(s).replace("%", "%%")


_sd_quote = svc.sd_quote


def _cifs_creds(m):
    return os.path.join(CREDS_DIR, f".cifscredentials-{m['id']}")


def _rclone_creds(m):
    return os.path.join(CREDS_DIR, f".rclonecredentials-{m['id']}")


def _rclone_config(m) -> str:
    rtype = m["rclone_type"] or "s3"
    lines = [f"[thothnas{m['id']}]"]
    host, port = m["server"] or "", ""
    if ":" in host:      # host:port for sftp/ftp
        host, port = host.rsplit(":", 1)
    if rtype in ("sftp", "ftp"):
        lines += [f"type = {rtype}", f"host = {host}"] + ([f"port = {port}"] if port else []) + \
                 [f"user = {m['username'] or ''}", f"pass = {m['password'] or ''}"]
    elif rtype == "webdav":
        lines += ["type = webdav", f"url = {m['server']}", "vendor = other",
                  f"user = {m['username'] or ''}", f"pass = {m['password'] or ''}"]
    else:
        lines += ["type = s3"] + (["provider = Other", f"endpoint = {m['server']}"] if m["server"]
                                  else ["provider = AWS"]) + \
                 [f"access_key_id = {m['username'] or ''}", f"secret_access_key = {m['password'] or ''}"]
    return "\n".join(lines) + "\n"


def _mount_unit(m) -> str:
    options = [o for o in (m["options"] or "").split(",") if o.strip()]
    if m["type"] == "cifs":
        options.append(f"credentials={_cifs_creds(m)}" if m["username"] else "guest")
        what = f"//{m['server']}/{(m['share'] or '').strip('/')}".replace(" ", "\\040")
        fstype = "cifs"
    elif m["type"] == "nfs":
        what = f"{m['server']}:{m['share']}"
        fstype = "nfs4" if m["nfs4"] else "nfs"
    else:
        if not m["username"]:
            options.append("guest")
        what = (m["server"] or "").replace(" ", "\\040")
        fstype = "davfs"
    options.append("_netdev")
    return f"""[Unit]
Description={UNIT_MARK} {m['name']}
Requires=network-online.target
After=network-online.target

[Mount]
What={_sd(what)}
Where={_mount_dir(m)}
Type={fstype}
Options={_sd(','.join(options))}
TimeoutSec=30

[Install]
WantedBy=remote-fs.target
"""


def _automount_unit(m) -> str:
    return f"""[Unit]
Description={UNIT_MARK} {m['name']} (automount)

[Automount]
Where={_mount_dir(m)}
TimeoutIdleSec=0

[Install]
WantedBy=remote-fs.target
"""


def _rclone_unit(m) -> str:
    rtype = m["rclone_type"] or "s3"
    share = m["share"] or ""
    if rtype in ("drive", "onedrive"):
        # A remote set up beforehand with `rclone config` (OAuth); server is its name
        src = [_sd_quote(f"{m['server']}:{share}")]
    else:
        src = ["--config", _sd_quote(_rclone_creds(m)), _sd_quote(f"thothnas{m['id']}:{share}")]
    where = _mount_dir(m)
    return f"""[Unit]
Description={UNIT_MARK} {m['name']}
Requires=network-online.target
After=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=3

[Service]
Type=notify
ExecStartPre=/bin/mkdir -p {_sd_quote(where)}
ExecStart=/usr/bin/rclone mount {' '.join(src)} {_sd_quote(where)} --allow-other {_sd(m['options'] or '')}
ExecStop=/bin/fusermount3 -uz {_sd_quote(where)}
Restart=on-failure
RestartSec=5s
KillMode=process
TimeoutStartSec=30
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
"""


def _write(path, text, mode=0o644) -> bool:
    return svc.write_file(path, text, mode)


def _our_units() -> dict:
    """{unit file name: share name} for every unit ThothNAS wrote."""
    units = {}
    for path in os.listdir(UNIT_DIR):
        if not path.endswith((".mount", ".automount", ".service")):
            continue
        try:
            with open(os.path.join(UNIT_DIR, path)) as f:
                head = f.read(400)
        except OSError:
            continue
        m = re.search(rf"^Description={re.escape(UNIT_MARK)} (\S+)", head, re.M)
        if m:
            units[path] = m.group(1)
    return units


def _davfs_quote(s) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _write_davfs_secrets(mounts):
    """Rewrite ThothNAS's block of /etc/davfs2/secrets, keeping the rest."""
    try:
        with open(DAVFS_SECRETS) as f:
            content = f.read()
    except OSError:
        content = ""
    content = re.sub(rf"\n?{re.escape(DAVFS_BEGIN)}.*?{re.escape(DAVFS_END)}\n?", "\n", content, flags=re.S)
    block = [f"{_davfs_quote(m['server'])} {_davfs_quote(m['username'])} {_davfs_quote(m['password'] or '')}"
             for m in mounts if m["type"] == "davfs" and m["username"]]
    if block:
        content = content.rstrip("\n") + f"\n{DAVFS_BEGIN}\n" + "\n".join(block) + f"\n{DAVFS_END}\n"
    if os.path.isdir(os.path.dirname(DAVFS_SECRETS)):
        _write(DAVFS_SECRETS, content.lstrip("\n"), 0o600)


def _systemctl(*args, timeout=40):
    return svc.systemctl(*args, timeout=timeout)


def _all_mounts(conn) -> list:
    return [dict(r) for r in conn.execute("SELECT * FROM remote_mounts ORDER BY name").fetchall()]


def apply_mounts(restart_ids=()):
    """Write units and credentials for every share, remove what's stale, and
    (re)start the shares in restart_ids that are enabled."""
    with get_db() as conn:
        mounts = _all_mounts(conn)
    os.makedirs(MOUNT_BASE, exist_ok=True)
    wanted = {}
    for m in mounts:
        main = _unit_name(m)
        wanted[main] = _rclone_unit(m) if m["type"] == "rclone" else _mount_unit(m)
        if m["type"] != "rclone" and m["automount"]:
            wanted[_unit_name(m, "automount")] = _automount_unit(m)
        if m["type"] == "cifs" and m["username"]:
            _write(_cifs_creds(m), f"username={m['username']}\npassword={m['password'] or ''}\n", 0o600)
        if m["type"] == "rclone" and (m["rclone_type"] or "s3") not in ("drive", "onedrive"):
            _write(_rclone_creds(m), _rclone_config(m), 0o600)
    # Stale units: stop, disable and remove
    for unit in _our_units():
        if unit not in wanted:
            _systemctl("disable", "--now", unit)
            os.remove(os.path.join(UNIT_DIR, unit))
    ids = {str(m["id"]) for m in mounts}
    for f in os.listdir(CREDS_DIR):
        m = re.match(r"^\.(cifs|rclone)credentials-(\d+)$", f)
        if m and m.group(2) not in ids:
            os.remove(os.path.join(CREDS_DIR, f))
    _write_davfs_secrets(mounts)
    changed = False
    for unit, text in wanted.items():
        path = os.path.join(UNIT_DIR, unit)
        try:
            with open(path) as f:
                same = f.read() == text
        except OSError:
            same = False
        if not same:
            _write(path, text)
            changed = True
    if changed:
        _systemctl("daemon-reload")
    for m in mounts:
        os.makedirs(_mount_dir(m), exist_ok=True)
        main, mount = _main_unit(m), _unit_name(m)
        if not m["enabled"]:
            _systemctl("disable", "--now", main)
            if main != mount:
                _systemctl("stop", mount)
            continue
        # Without an automount the mount unit itself is what's enabled
        if main != mount:
            _systemctl("disable", mount)
        else:
            _systemctl("disable", _unit_name(m, "automount"))
        _systemctl("enable", main)
        if m["id"] in restart_ids:
            if main != mount:
                _systemctl("stop", mount)
            _systemctl("restart", main)


def _status(m, mounted: set) -> dict:
    where = _mount_dir(m)
    state = {"mounted": where in mounted, "size": None, "used": None, "avail": None, "percent": None}
    if state["mounted"]:
        # A dead share can hang statfs, hence df under a timeout
        try:
            r = subprocess.run(["timeout", "3", "df", "-B1", "--output=size,used,avail,pcent", where],
                               capture_output=True, text=True, timeout=5)
            parts = r.stdout.splitlines()[-1].split() if r.returncode == 0 else []
            if len(parts) == 4:
                state.update(size=int(parts[0]), used=int(parts[1]), avail=int(parts[2]),
                             percent=int(parts[3].rstrip("%")))
        except (subprocess.TimeoutExpired, ValueError, IndexError):
            state["stale"] = True
    return state


def _public(m, mounted) -> dict:
    d = {k: v for k, v in m.items() if k != "password"}
    d["has_password"] = bool(m["password"])
    d["mountpoint"] = _mount_dir(m)
    d.update(_status(m, mounted))
    return d


# --- Routes ---

@remotemount_bp.route("/")
@login_required
def index():
    return render_template("remotemount/index.html", default_options=DEFAULT_OPTIONS)


@remotemount_bp.route("/api/mounts")
@login_required
def list_mounts():
    with get_db() as conn:
        mounts = _all_mounts(conn)
    mounted = set(_mounted_shares())
    return jsonify([_public(m, mounted) for m in mounts])


def _values(d, existing=None) -> dict:
    v = {
        "name": str(d.get("name", "")).strip(),
        "type": d.get("type", ""),
        "rclone_type": d.get("rclone_type") or "s3",
        "server": str(d.get("server", "")).strip(),
        "share": str(d.get("share", "")).strip(),
        "nfs4": 1 if d.get("nfs4") else 0,
        "username": str(d.get("username", "")).strip(),
        "options": str(d.get("options", "")).strip(),
        "automount": 1 if d.get("automount") else 0,
        "enabled": 0 if d.get("enabled") is False else 1,
    }
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: use letters, numbers, dot, dash and underscore"))
    if v["type"] not in TYPES:
        raise ValueError(_("unknown type"))
    if v["type"] == "rclone" and v["rclone_type"] not in RCLONE_TYPES:
        raise ValueError(_("unknown rclone type"))
    for k in ("server", "share", "username", "options"):
        if re.search(r"[\r\n\x00]", v[k]):
            raise ValueError(_("%(field)s cannot contain line breaks", field=k))
    if not v["server"] and not (v["type"] == "rclone" and v["rclone_type"] == "s3"):
        raise ValueError(_("enter the server") if v["type"] != "davfs" else _("enter the WebDAV URL"))
    if v["type"] in ("cifs", "nfs") and not v["share"]:
        raise ValueError(_("enter the share"))
    if v["type"] == "davfs" and not re.match(r"^https?://", v["server"]):
        raise ValueError(_("the WebDAV URL starts with http:// or https://"))
    if v["type"] == "rclone":
        v["automount"] = 0
    password = d.get("password") or ""
    if re.search(r"[\r\n\x00]", password):
        raise ValueError(_("password cannot contain line breaks"))
    if not password and existing:
        v["password"] = existing["password"]
    elif password and v["type"] == "rclone" and v["rclone_type"] in RCLONE_OBSCURED:
        r = subprocess.run(["rclone", "obscure", "-"], input=password, capture_output=True, text=True)
        if r.returncode != 0:
            raise ValueError(_("rclone obscure failed: %(reason)s", reason=r.stderr.strip()))
        v["password"] = r.stdout.strip()
    else:
        v["password"] = password
    return v


def _save(mount_id=None):
    try:
        with get_db() as conn:
            existing = None
            if mount_id is not None:
                row = conn.execute("SELECT * FROM remote_mounts WHERE id = ?", (mount_id,)).fetchone()
                if not row:
                    return jsonify({"error": _("no such share")}), 404
                existing = dict(row)
            v = _values(request.get_json(silent=True) or {}, existing)
            cols = list(v)
            if existing:
                # A rename moves the mount point: stop the old units first
                if existing["name"] != v["name"]:
                    _systemctl("stop", _main_unit(existing), _unit_name(existing))
                conn.execute(f"UPDATE remote_mounts SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                             [v[c] for c in cols] + [mount_id])
            else:
                mount_id = conn.execute(f"INSERT INTO remote_mounts ({', '.join(cols)}) VALUES "
                                        f"({', '.join('?' for _x in cols)})", [v[c] for c in cols]).lastrowid
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        if "UNIQUE constraint failed" in str(e):
            return jsonify({"error": _("that name is already used")}), 400
        raise
    if existing and existing["name"] != v["name"]:
        try:
            os.rmdir(_mount_dir(existing))
        except OSError:
            pass
    return task_response(start_task(f"Mount {v['name']}", lambda task: _apply_job(task, mount_id)))


def _apply_job(task, mount_id):
    task.write("Writing units and credentials...\n")
    apply_mounts(restart_ids={mount_id})
    with get_db() as conn:
        m = dict(conn.execute("SELECT * FROM remote_mounts WHERE id = ?", (mount_id,)).fetchone())
    if not m["enabled"]:
        task.write("Disabled: not mounted.\n")
        return 0
    if m["automount"] and m["type"] != "rclone":
        task.write(f"Automount set up: {_mount_dir(m)} mounts on first access.\n")
        # Touch it once so problems show up now
        subprocess.run(["timeout", "20", "ls", _mount_dir(m)], capture_output=True)
    unit = _unit_name(m)
    ok = _mount_dir(m) in set(_mounted_shares())
    task.write(f"{'Mounted' if ok else 'Not mounted'}: {_mount_dir(m)}\n")
    if not ok:
        run_command(task, ["journalctl", "--no-pager", "--no-hostname", "-n", "20", "-u", unit])
    return 0 if ok else 1


@remotemount_bp.route("/api/mounts", methods=["POST"])
@login_required
def create_mount():
    return _save()


@remotemount_bp.route("/api/mounts/<int:mount_id>", methods=["PUT"])
@login_required
def update_mount(mount_id):
    return _save(mount_id)


def _get(mount_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM remote_mounts WHERE id = ?", (mount_id,)).fetchone()
    return dict(row) if row else None


@remotemount_bp.route("/api/mounts/<int:mount_id>", methods=["DELETE"])
@login_required
def delete_mount(mount_id):
    m = _get(mount_id)
    if not m:
        return jsonify({"error": _("no such share")}), 404
    if _systemctl("stop", _main_unit(m), _unit_name(m)) != 0 and _mount_dir(m) in set(_mounted_shares()):
        return jsonify({"error": _("could not unmount it; is something using it?")}), 409
    with get_db() as conn:
        conn.execute("DELETE FROM remote_mounts WHERE id = ?", (mount_id,))
    apply_mounts()
    try:
        os.rmdir(_mount_dir(m))
    except OSError:
        pass
    return jsonify({"ok": True})


@remotemount_bp.route("/api/mounts/<int:mount_id>/<action>", methods=["POST"])
@login_required
def mount_action(mount_id, action):
    m = _get(mount_id)
    if not m:
        return jsonify({"error": _("no such share")}), 404
    if action == "mount":
        return task_response(start_task(f"Mount {m['name']}", lambda task: _apply_job(task, mount_id)))
    if action == "unmount":
        # Stop the automount too, or the next access mounts it again
        rc = _systemctl("stop", _main_unit(m), _unit_name(m))
        if rc != 0 and _mount_dir(m) in set(_mounted_shares()):
            return jsonify({"error": _("could not unmount it; is something using it?")}), 409
        return jsonify({"ok": True})
    return jsonify({"error": _("unknown action")}), 400


@remotemount_bp.route("/api/mounts/<int:mount_id>/logs")
@login_required
def mount_logs(mount_id):
    m = _get(mount_id)
    if not m:
        return jsonify({"error": _("no such share")}), 404
    units = [_unit_name(m)] + ([_unit_name(m, "automount")] if m["automount"] and m["type"] != "rclone" else [])
    cmd = ["journalctl", "--no-pager", "--no-hostname", "-n", "500"] + [a for u in units for a in ("-u", u)]
    return task_response(start_task(f"Logs: {m['name']}", lambda task: run_command(task, cmd)))

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    with get_db() as conn:
        ids = [r["id"] for r in conn.execute("SELECT id FROM remote_mounts WHERE enabled = 1")]
    apply_mounts(restart_ids=ids)
    return 0


register_apply("remotemount", restore_apply, "mounts", feature='remotemount')
svc.register_mounts("Remote mounts", "/remotemount/",
                    svc.paths_query(f"SELECT 'remote mount ' || name, '{MOUNT_BASE}/' || name FROM remote_mounts"))
