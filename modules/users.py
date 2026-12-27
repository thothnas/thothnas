#!/usr/bin/env python3
"""System users and groups management module"""

import subprocess
import pwd
import grp
import logging
import re
from flask import Blueprint, render_template, request, jsonify

from auth import end_other_sessions, get_config, login_required, revoke_tokens
from i18n import gettext as _
from modules import samba, svc
from tasks import start_task

logger = logging.getLogger(__name__)
users_bp = Blueprint("users", __name__)

SYSTEM_UID_MAX = 999   # UIDs <= this are system accounts
VALID_NAME = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')
# groups that already exist can have names we would not create (Debian-exim)
GROUP_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9._-]{0,31}$')


def _run(*args, input_data=None, timeout=15) -> dict:
    rc, out, err = svc.capture(args, timeout=timeout, input=input_data)
    return {"ok": rc == 0, "stdout": out.strip(), "stderr": err.strip(), "rc": rc}


def _get_users(all_users=False) -> list:
    users = []
    for pw in sorted(pwd.getpwall(), key=lambda u: u.pw_uid):
        if not all_users and pw.pw_uid <= SYSTEM_UID_MAX:
            continue
        try:
            user_groups = [g.gr_name for g in grp.getgrall() if pw.pw_name in g.gr_mem]
            primary_group = grp.getgrgid(pw.pw_gid).gr_name
        except KeyError:
            user_groups = []
            primary_group = str(pw.pw_gid)
        users.append({
            "uid": pw.pw_uid,
            "username": pw.pw_name,
            "full_name": pw.pw_gecos.split(",")[0] if pw.pw_gecos else "",
            "home": pw.pw_dir,
            "shell": pw.pw_shell,
            "primary_group": primary_group,
            "groups": user_groups,
            "system": pw.pw_uid <= SYSTEM_UID_MAX,
        })
    return users


def _get_groups(all_groups=False) -> list:
    groups = []
    for g in sorted(grp.getgrall(), key=lambda g: g.gr_gid):
        if not all_groups and g.gr_gid <= SYSTEM_UID_MAX:
            continue
        groups.append({
            "gid": g.gr_gid,
            "name": g.gr_name,
            "members": list(g.gr_mem),
            "system": g.gr_gid <= SYSTEM_UID_MAX,
        })
    return groups


def _is_locked(username: str) -> bool:
    r = subprocess.run(["passwd", "-S", username], capture_output=True, text=True)
    return " L " in r.stdout or " LK " in r.stdout


@users_bp.route("/")
@login_required
def index():
    users = _get_users(all_users=False)
    groups = _get_groups(all_groups=False)
    return render_template("users/index.html", users=users, groups=groups)


# --- Users ---

@users_bp.route("/api/users")
@login_required
def list_users():
    all_users = request.args.get("all", "false").lower() == "true"
    users = _get_users(all_users)
    # Add lock status
    for u in users:
        u["locked"] = _is_locked(u["username"])
    return jsonify(users)


@users_bp.route("/api/accounts")
@login_required
def list_accounts():
    """Every user and group, for the account picker (pickAccount in main.js).
    Lighter than /api/users: no lock status, which costs a passwd call each."""
    def system(i):
        return i <= SYSTEM_UID_MAX or i == 65534     # nobody / nogroup
    users = [{"name": p.pw_name, "full_name": p.pw_gecos.split(",")[0], "system": system(p.pw_uid)}
             for p in sorted(pwd.getpwall(), key=lambda p: p.pw_name)]
    groups = [{"name": g.gr_name, "members": list(g.gr_mem), "system": system(g.gr_gid)}
              for g in sorted(grp.getgrall(), key=lambda g: g.gr_name)]
    return jsonify({"users": users, "groups": groups})


def _groups_arg(value):
    """The -G list for useradd/usermod, or None when a name is not valid."""
    names = value if isinstance(value, list) else str(value).split(",")
    names = [n.strip() for n in names if n and n.strip()]
    if not all(GROUP_NAME.match(n) for n in names):
        return None
    return ",".join(names)


def _system_user(name) -> str:
    """Why name can't be changed here ("" if it can): root and the accounts
    services run as are the system's own, and deleting or changing one can
    break the system. Changing one by hand stays possible in a terminal."""
    try:
        uid = pwd.getpwnam(name).pw_uid
    except KeyError:
        return ""
    if uid <= SYSTEM_UID_MAX or uid == 65534:
        return _("%(name)s is a system account; it can't be changed here", name=name)
    return ""


def _system_group(name) -> str:
    """Why group name can't be deleted or renamed here ("" if it can)."""
    if name == get_config().allowed_group:
        return _("%(name)s is the administrators' group; without it nobody could sign in", name=name)
    try:
        gid = grp.getgrnam(name).gr_gid
    except KeyError:
        return ""
    if gid <= SYSTEM_UID_MAX or gid == 65534:
        return _("%(name)s is a system group; it can't be changed here", name=name)
    return ""


def _forgotten(kind, name):
    """The reply to deleting an account: shares, hosts and roles that let it
    in by name forget it (svc.forget_account), and the sections whose
    configuration changed are applied in a task."""
    notes, applies = svc.forget_account(kind, name)
    out = {"ok": True, "notes": notes}
    if applies:
        def job(task):
            rc = 0
            for apply in applies:
                rc = apply(task.write) or rc
            return rc
        out["task"] = start_task(f"Taking {name} out of shares", job)
    return jsonify(out)


def _line_break(password) -> bool:
    """chpasswd reads user:password lines: a line break would start another,
    setting some other account's password (root's, say)."""
    return any(c in str(password) for c in "\r\n\0")


@users_bp.route("/api/users", methods=["POST"])
@login_required
def create_user():
    d = request.json or {}
    username = d.get("username", "").strip().lower()
    if not username or not VALID_NAME.match(username):
        return jsonify({"error": _("Invalid username")}), 400
    if d.get("password") and len(d["password"]) < 8:
        return jsonify({"error": _("Password must be at least 8 characters")}), 400
    if d.get("password") and _line_break(d["password"]):
        return jsonify({"error": _("the password can't contain line breaks")}), 400
    groups = _groups_arg(d.get("groups") or [])
    if groups is None:
        return jsonify({"error": _("Invalid group name")}), 400

    cmd = ["useradd"]
    if d.get("full_name"):
        cmd += ["-c", d["full_name"]]
    if d.get("home"):
        cmd += ["-d", d["home"], "-m"]
    else:
        cmd += ["-m"]  # create home by default
    if d.get("shell"):
        cmd += ["-s", d["shell"]]
    else:
        cmd += ["-s", "/bin/bash"]
    if groups:
        cmd += ["-G", groups]
    if d.get("system"):
        cmd.append("-r")
    if d.get("uid"):
        cmd += ["-u", str(d["uid"])]
    cmd.append(username)

    r = _run(*cmd)
    if not r["ok"]:
        return jsonify({"error": r["stderr"]}), 400

    # Set password if provided
    if d.get("password"):
        pr = _run("chpasswd", input_data=f"{username}:{d['password']}\n")
        if not pr["ok"]:
            return jsonify({"error": _("User created but password failed: %(reason)s", reason=pr["stderr"])}), 207
        return jsonify({"ok": True, "warning": samba.sync_user(username, d["password"])})

    return jsonify({"ok": True})


@users_bp.route("/api/users/<username>", methods=["PUT"])
@login_required
def update_user(username):
    if not VALID_NAME.match(username):
        return jsonify({"error": _("Invalid username")}), 400
    if _system_user(username):
        return jsonify({"error": _system_user(username)}), 403
    d = request.json or {}
    cmd = ["usermod"]
    if "full_name" in d:
        cmd += ["-c", d["full_name"]]
    if d.get("home"):
        cmd += ["-d", d["home"], "-m"]
    if d.get("shell"):
        cmd += ["-s", d["shell"]]
    if d.get("groups") is not None:
        grp_str = _groups_arg(d["groups"])
        if grp_str is None:
            return jsonify({"error": _("Invalid group name")}), 400
        cmd += ["-G", grp_str]
    cmd.append(username)
    r = _run(*cmd)
    if not r["ok"]:
        return jsonify({"error": r["stderr"]}), 400
    return jsonify({"ok": True})


@users_bp.route("/api/users/<username>", methods=["DELETE"])
@login_required
def delete_user(username):
    if not VALID_NAME.match(username):
        return jsonify({"error": _("Invalid username")}), 400
    if _system_user(username):
        return jsonify({"error": _system_user(username)}), 403
    try:
        pwd.getpwnam(username)
    except KeyError:
        return jsonify({"error": _("no user named %(name)s", name=username)}), 404
    remove_home = request.json.get("remove_home", False) if request.json else False
    cmd = ["userdel"]
    if remove_home:
        cmd.append("-r")
    cmd.append(username)
    samba.sync_user(username, deleted=True)
    r = _run(*cmd)
    if not r["ok"]:
        return jsonify({"error": r["stderr"]}), 400
    end_other_sessions(username)
    # Its tokens go too: an account made later with the same name mustn't get them
    revoke_tokens(username)
    return _forgotten("user", username)


@users_bp.route("/api/users/<username>/password", methods=["POST"])
@login_required
def set_password(username):
    if not VALID_NAME.match(username):
        return jsonify({"error": _("Invalid username")}), 400
    if _system_user(username):
        return jsonify({"error": _system_user(username)}), 403
    password = (request.json or {}).get("password", "")
    if not password or len(password) < 8:
        return jsonify({"error": _("Password must be at least 8 characters")}), 400
    if _line_break(password):
        return jsonify({"error": _("the password can't contain line breaks")}), 400
    r = _run("chpasswd", input_data=f"{username}:{password}\n")
    if not r["ok"]:
        return jsonify({"error": r["stderr"]}), 400
    warning = samba.sync_user(username, password)
    # A new password set for someone ends their logins, as when they change it
    end_other_sessions(username)
    return jsonify({"ok": True, "warning": warning})


@users_bp.route("/api/users/<username>/lock", methods=["POST"])
@login_required
def lock_user(username):
    if not VALID_NAME.match(username):
        return jsonify({"error": _("Invalid username")}), 400
    if _system_user(username):
        return jsonify({"error": _system_user(username)}), 403
    r = _run("usermod", "-L", username)
    if r["ok"]:
        end_other_sessions(username)
    return jsonify({"ok": r["ok"], "stderr": r["stderr"]})


@users_bp.route("/api/users/<username>/unlock", methods=["POST"])
@login_required
def unlock_user(username):
    if not VALID_NAME.match(username):
        return jsonify({"error": _("Invalid username")}), 400
    if _system_user(username):
        return jsonify({"error": _system_user(username)}), 403
    r = _run("usermod", "-U", username)
    return jsonify({"ok": r["ok"], "stderr": r["stderr"]})


@users_bp.route("/api/users/<username>/groups", methods=["POST"])
@login_required
def add_user_to_group(username):
    """Add user to a supplementary group."""
    if not VALID_NAME.match(username):
        return jsonify({"error": _("Invalid username")}), 400
    group = (request.json or {}).get("group", "").strip()
    if not group or not GROUP_NAME.match(group):
        return jsonify({"error": _("Invalid group name")}), 400
    r = _run("usermod", "-aG", group, username)
    return jsonify({"ok": r["ok"], "stderr": r["stderr"]})


@users_bp.route("/api/users/<username>/groups/<group>", methods=["DELETE"])
@login_required
def remove_user_from_group(username, group):
    """Remove user from a supplementary group by rebuilding group list."""
    if not VALID_NAME.match(username) or not GROUP_NAME.match(group):
        return jsonify({"error": _("Invalid name")}), 400
    try:
        pwd.getpwnam(username)  # raises KeyError for an unknown user
        current_groups = [
            g.gr_name for g in grp.getgrall()
            if username in g.gr_mem and g.gr_name != group
        ]
        r = _run("usermod", "-G", ",".join(current_groups), username)
        return jsonify({"ok": r["ok"], "stderr": r["stderr"]})
    except KeyError:
        return jsonify({"error": _("User not found")}), 404


# --- Groups ---

@users_bp.route("/api/groups")
@login_required
def list_groups():
    all_groups = request.args.get("all", "false").lower() == "true"
    return jsonify(_get_groups(all_groups))


@users_bp.route("/api/groups", methods=["POST"])
@login_required
def create_group():
    d = request.json or {}
    name = d.get("name", "").strip().lower()
    if not name or not VALID_NAME.match(name):
        return jsonify({"error": _("Invalid group name")}), 400
    cmd = ["groupadd"]
    if d.get("gid"):
        cmd += ["-g", str(d["gid"])]
    if d.get("system"):
        cmd.append("-r")
    cmd.append(name)
    r = _run(*cmd)
    if not r["ok"]:
        return jsonify({"error": r["stderr"]}), 400
    return jsonify({"ok": True})


@users_bp.route("/api/groups/<name>", methods=["DELETE"])
@login_required
def delete_group(name):
    if not VALID_NAME.match(name):
        return jsonify({"error": _("Invalid group name")}), 400
    if _system_group(name):
        return jsonify({"error": _system_group(name)}), 403
    try:
        grp.getgrnam(name)
    except KeyError:
        return jsonify({"error": _("no group named %(group)s", group=name)}), 404
    r = _run("groupdel", name)
    if not r["ok"]:
        return jsonify({"error": r["stderr"]}), 400
    return _forgotten("group", name)


@users_bp.route("/api/groups/<name>", methods=["PUT"])
@login_required
def rename_group(name):
    if not VALID_NAME.match(name):
        return jsonify({"error": _("Invalid group name")}), 400
    if _system_group(name):
        return jsonify({"error": _system_group(name)}), 403
    new_name = (request.json or {}).get("name", "").strip()
    if not new_name or not VALID_NAME.match(new_name):
        return jsonify({"error": _("Invalid new name")}), 400
    r = _run("groupmod", "-n", new_name, name)
    if not r["ok"]:
        return jsonify({"error": r["stderr"]}), 400
    return jsonify({"ok": True})


@users_bp.route("/api/shells")
@login_required
def list_shells():
    try:
        with open("/etc/shells") as f:
            shells = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except Exception:
        shells = ["/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/fish", "/sbin/nologin"]
    return jsonify(shells)
