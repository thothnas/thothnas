#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Users & Groups › Roles: what members of a group may do on each section,
between a regular user (only what's marked for_users) and an administrator
(everything, which is root). See docs/developer/proposals/roles.md.

A role grants a level per section: view (GET), operate (routes marked
@operate: run what an administrator set up) or manage (everything). Roles go
to Linux groups only, read on every request, so leaving a group takes effect
at once. The administrators' group can't get a role: it has everything.

SECTIONS lists every blueprint with the highest level a role may get there
(grantable). It's one table on purpose: everything opened to roles is in this
file, to be reviewed together. A level that would amount to root is never
grantable, and view only once a section's GET replies hold no secrets.
check_access (auth.py) caps every grant at grantable on each request, so
lowering a section here closes it at once, even for roles saved before."""

import grp
import os
import pwd
import re
import sqlite3
from typing import Optional

from flask import Blueprint, g, has_app_context, jsonify, request, session, url_for
from werkzeug.routing import BuildError

from auth import get_config, is_admin, login_required, look_only_admin
from db import get_db
from i18n import N_, gettext as _
from modules import svc

roles_bp = Blueprint("roles", __name__)

LEVELS = (N_("view"), N_("operate"), N_("manage"))
RANK = {None: 0, "view": 1, "operate": 2, "manage": 3}
NAME_RE = re.compile(r"^[^\x00-\x1f<>]{1,40}$")

# blueprint -> (label, sidebar group, grantable). Sections are opened one by
# one as they're checked; why each open one is safe:
#   hardware, tempmon: only read (Temperatures' sensors are root shell
#     scripts, so changing them stays with administrators)
#   disks: only read; self-tests stay with administrators
#   errors: a role sees only errors from its own requests and tasks
#   spindown: choices from lists, disks from the machine's own list
#   diskbench: a role tests only the data folders; a disk test only reads
#   ddns: the providers that call a typed address stay with administrators
#   powersched: turns the NAS off and on, nothing more
#   iperf3: tests to a host name, the server on a fixed port
#   borgbackup, restic, rsync, rsnapshot, cloudsync, usbbackup, sysbackup:
#     operate runs a job as an administrator set it up (each Run now is
#     @operate); passphrases and passwords were already left out of their
#     replies, and roles.hide blanks scripts, extra options and environments;
#     Borg's key export and environment are admin_required
#   timeshift: System backup's Timeshift tab, to view (Snapshot now takes a
#     comment, so it isn't an operate route)
#   filesystems, mdadm, lvm, mergerfs: their GETs only read
#   zfs, btrfs, bcachefs: operate runs their scheduled jobs (snapshot, scrub,
#     replicate; snapshots.job_routes, bcachefs's own); ZFS key locations are
#     hidden and key lines left out of its reports; the replication keys are
#     admin_required (reading one makes it the first time)
#   notifications: view; channels, delivery errors, message bodies and the
#     mail queue stay with administrators (its settings write root's smartd
#     and mail configuration, so manage never)
#   snapraid: operate runs the sync script as set up (its /run route; fix and
#     the other commands need manage); its hook commands are hidden
SECTIONS = {
    # Storage
    "disks": (N_("Disks"), N_("Storage"), "view"),
    "filesystems": (N_("Filesystems"), N_("Storage"), "view"),
    "btrfs": (N_("Btrfs"), N_("Storage"), "operate"),
    "zfs": (N_("ZFS"), N_("Storage"), "operate"),
    "mdadm": (N_("RAID"), N_("Storage"), "view"),
    "lvm": (N_("LVM"), N_("Storage"), "view"),
    "bcachefs": (N_("bcachefs"), N_("Storage"), "operate"),
    "mergerfs": (N_("MergerFS"), N_("Storage"), "view"),
    "luks": (N_("Encryption"), N_("Storage"), None),
    "snapraid": (N_("SnapRAID"), N_("Storage"), "operate"),
    "spindown": (N_("Disk power"), N_("Storage"), "manage"),
    "diskbench": (N_("Disk speed"), N_("Storage"), "manage"),
    "remotemount": (N_("Remote Mounts"), N_("Storage"), None),
    "iscsi": (N_("iSCSI Disks"), N_("Storage"), None),
    # Sharing
    "samba": (N_("Samba"), N_("Sharing"), None),
    "nfs": (N_("NFS Shares"), N_("Sharing"), None),
    "sftp": (N_("SFTP"), N_("Sharing"), None),
    "minidlna": (N_("DLNA"), N_("Sharing"), None),
    "tftp": (N_("TFTP"), N_("Sharing"), None),
    "aptmirror": (N_("APT Mirror"), N_("Sharing"), None),
    "s3": (N_("S3 storage"), N_("Sharing"), None),
    "tgt": (N_("iSCSI Targets"), N_("Sharing"), None),
    "nvmet": (N_("NVMe over TCP"), N_("Sharing"), None),
    "connections": (N_("Connections"), N_("Sharing"), None),
    # Backup
    "borgbackup": (N_("BorgBackup"), N_("Backup"), "operate"),
    "restic": (N_("restic"), N_("Backup"), "operate"),
    "rsnapshot": (N_("rsnapshot"), N_("Backup"), "operate"),
    "rsync": (N_("rsync"), N_("Backup"), "operate"),
    "cloudsync": (N_("Cloud Sync"), N_("Backup"), "operate"),
    "usbbackup": (N_("USB Backup"), N_("Backup"), "operate"),
    "sysbackup": (N_("System Backup"), N_("Backup"), "operate"),
    "timeshift": (N_("Timeshift"), N_("Backup"), "view"),
    # Services
    "kvm": (N_("KVM / VMs"), N_("Services"), None),
    "microvm": (N_("MicroVMs"), N_("Services"), None),
    "compose": (N_("Compose"), N_("Services"), None),
    "clamav": (N_("Antivirus"), N_("Services"), None),
    # Automation
    "scripts": (N_("Scripts"), N_("Automation"), None),
    "anacron": (N_("anacron"), N_("Automation"), None),
    # Network
    "network": (N_("Network"), N_("Network"), None),
    "ssh": (N_("SSH"), N_("Network"), None),
    "wireguard": (N_("WireGuard"), N_("Network"), None),
    "firewall": (N_("Firewall"), N_("Network"), None),
    "proxy": (N_("Reverse proxy"), N_("Network"), None),
    "ddns": (N_("Dynamic DNS"), N_("Network"), "manage"),
    "avahi": (N_("Network discovery"), N_("Network"), None),
    "fail2ban": (N_("fail2ban"), N_("Network"), None),
    "iperf3": (N_("Speed test"), N_("Network"), "manage"),
    # System
    "hardware": (N_("Hardware"), N_("System"), "view"),
    "tempmon": (N_("Temperatures"), N_("System"), "view"),
    "cpupower": (N_("CPU power"), N_("System"), None),
    "nut": (N_("UPS"), N_("System"), None),
    "powersched": (N_("Power schedule"), N_("System"), "manage"),
    "nvidia": (N_("NVIDIA"), N_("System"), None),
    "writecache": (N_("Write cache"), N_("System"), None),
    "services": (N_("Services & Logs"), N_("System"), None),
    "processes": (N_("Processes"), N_("System"), None),
    "errors": (N_("Errors"), N_("System"), "view"),
    "confighistory": (N_("Config changes"), N_("System"), None),
    "notifications": (N_("Notifications"), N_("System"), "view"),
    "acme": (N_("HTTPS Certificate"), N_("System"), None),
    "updates": (N_("Updates"), N_("System"), None),
    "autoupdate": (N_("Automatic updates"), N_("System"), None),
    "packages": (N_("Package clean-up"), N_("System"), None),
    "aptrepos": (N_("Repositories"), N_("System"), None),
    "kernel": (N_("Kernel"), N_("System"), None),
    "systems": (N_("Systems"), N_("System"), None),
    "users": (N_("Users & Groups"), N_("System"), None),
    "roles": (N_("Roles"), N_("System"), None),
    "terminal": (N_("Terminal"), N_("System"), None),
    "db": (N_("DB Editor"), N_("System"), None),
    "features": (N_("Features"), N_("System"), None),
    "configbackup": (N_("Configuration backup"), N_("System"), None),
    "metrics": (N_("Dashboard graphs"), N_("System"), None),
    # Files: regular users' parts are for_users; the rest is root's file access
    "filebrowser": (N_("Files"), N_("Files"), None),
    "filetools": (N_("File tools"), N_("Files"), None),
    "dedupe": (N_("Duplicates"), N_("Files"), None),
    "cleanup": (N_("Clean up"), N_("Files"), None),
    "sharelinks": (N_("Share links"), N_("Files"), None),
    # Everyone's own parts (for_users) and the login itself
    "settings": (N_("Settings"), N_("Account"), None),
    "twofactor": (N_("Two-factor login"), N_("Account"), None),
    "apitokens": (N_("API tokens"), N_("Account"), None),
    "appearance": (N_("Appearance"), N_("Account"), None),
    "guide": (N_("User Guide"), N_("Account"), None),
    "tasks": (N_("Tasks"), N_("Account"), None),
    "auth": (N_("Sign-in"), N_("Account"), None),
}


# Sections whose page is a tab of Storage › Disks (modules/disks.py)
DISKS_TABS = ("spindown", "diskbench")


def grantable(section) -> Optional[str]:
    entry = SECTIONS.get(section)
    return entry[2] if entry else None


def user_groups(username) -> list:
    """Every group the account is in, its primary group too."""
    try:
        pw = pwd.getpwnam(username)
        gids = os.getgrouplist(username, pw.pw_gid)
    except (KeyError, OSError):
        return []
    names = []
    for gid in gids:
        try:
            names.append(grp.getgrgid(gid).gr_name)
        except KeyError:
            pass
    return names


def _grants(username) -> dict:
    """{section: level} from all the user's groups' roles, the highest of each,
    before capping. Read once per request."""
    cache = g.setdefault("role_grants", {}) if has_app_context() else {}
    if username in cache:
        return cache[username]
    if look_only_admin() and username == session.get("username"):
        # An administrator's look-only token: view everywhere, capped like a role
        cache[username] = {s: "view" for s in SECTIONS}
        return cache[username]
    groups = [n for n in user_groups(username) if n != get_config().allowed_group]
    out = {}
    if groups:
        with get_db() as conn:
            rows = conn.execute(
                f"SELECT section, level FROM role_grants JOIN role_groups USING (role_id) "
                f"WHERE groupname IN ({', '.join('?' * len(groups))})", groups).fetchall()
        for r in rows:
            if RANK[r["level"]] > RANK.get(out.get(r["section"]), 0):
                out[r["section"]] = r["level"]
    cache[username] = out
    return out


def level(username, section) -> Optional[str]:
    """What the user may do on a section through roles, capped at grantable."""
    lvl = _grants(username).get(section)
    cap = grantable(section)
    return lvl if RANK[lvl] <= RANK[cap] else cap


def needed(view, method) -> str:
    if method in ("GET", "HEAD", "OPTIONS"):
        return "view"
    return "operate" if getattr(view, "_operate", False) else "manage"


def allows(username, section, need) -> bool:
    return bool(section) and RANK[level(username, section)] >= RANK[need]


# Roles made once (seed_builtin), when their sections are open. They can be
# edited, not deleted; an edit is kept, since each is made only the first time.
BUILTIN = {
    "Backup operator": ("Sees backups and their logs, and starts them; can't change them.",
                        {"borgbackup": "operate", "restic": "operate", "rsync": "operate", "rsnapshot": "operate",
                         "cloudsync": "operate", "usbbackup": "operate", "sysbackup": "operate",
                         "timeshift": "view", "errors": "view"}),
    "Storage watcher": ("Sees disks, storage, temperatures and alerts; changes nothing.",
                        {s: "view" for s in ("hardware", "tempmon", "disks", "spindown", "filesystems", "mdadm", "lvm",
                                             "mergerfs", "zfs", "btrfs", "bcachefs", "snapraid", "notifications",
                                             "errors")}),
    "Viewer": ("Sees every page a role can be given; changes nothing.",
               {s: "view" for s in ("hardware", "tempmon", "errors", "notifications", "disks", "spindown", "diskbench",
                                    "ddns", "powersched", "iperf3", "borgbackup", "restic", "rsync", "rsnapshot",
                                    "cloudsync", "usbbackup", "sysbackup", "timeshift", "filesystems", "mdadm",
                                    "lvm", "mergerfs", "zfs", "btrfs", "bcachefs", "snapraid")}),
}


def _grant_disks_once():
    """Storage › Disks took over the disk list from Hardware and the SMART
    reports from Filesystems: roles that could see those keep them."""
    from db import get_setting, set_setting
    if get_setting("roles_disks_granted"):
        return
    with get_db() as conn:
        conn.execute("INSERT OR IGNORE INTO role_grants (role_id, section, level) SELECT DISTINCT role_id, 'disks', "
                     "'view' FROM role_grants WHERE section IN ('hardware', 'filesystems')")
    set_setting("roles_disks_granted", "1")


def seed_builtin():
    """Add the built-in roles not made before (at startup)."""
    from db import get_setting, set_setting
    _grant_disks_once()
    done = set((get_setting("roles_builtin_made") or "").split("\n")) - {""}
    for name, (desc, grants) in BUILTIN.items():
        if name in done:
            continue
        grants = {s: lvl for s, lvl in grants.items() if RANK[lvl] <= RANK[grantable(s)]}
        with get_db() as conn:
            if not conn.execute("SELECT 1 FROM roles WHERE name = ?", (name,)).fetchone():
                rid = conn.execute("INSERT INTO roles (name, description, builtin) VALUES (?, ?, 1)",
                                   (name, desc)).lastrowid
                conn.executemany("INSERT INTO role_grants (role_id, section, level) VALUES (?, ?, ?)",
                                 [(rid, s, lvl) for s, lvl in grants.items()])
        done.add(name)
    set_setting("roles_builtin_made", "\n".join(sorted(done)))


HIDDEN = "(only administrators see this)"


def hide(rows, *keys):
    """Blank fields only administrators may see (scripts, extra options that
    can hold passwords, environments) when someone with a role asks. Call it
    in the route, on rows made for this reply."""
    if is_admin():
        return rows
    for r in rows:
        for k in keys:
            v = r.get(k)
            if v:
                r[k] = {} if isinstance(v, dict) else [] if isinstance(v, list) else HIDDEN
    return rows


@roles_bp.app_context_processor
def inject_roles():
    def role_pages() -> list:
        """The pages a role opens, for the sidebar of someone who isn't an
        administrator."""
        user = session.get("username")
        if not user or is_admin():
            return []
        out = []
        for sid, (label, group, cap) in SECTIONS.items():
            if cap and level(user, sid):
                if sid in DISKS_TABS:
                    if any(p["id"] == "disks" for p in out):
                        continue
                    sid, label = "disks", SECTIONS["disks"][0]
                try:
                    out.append({"id": sid, "label": _(label), "url": url_for(f"{sid}.index"),
                                "active": request.blueprint == sid})
                except BuildError:
                    pass
        return out

    def section_level() -> str:
        """What the person may do on this page: hides controls above it
        (body[data-level], main.css). The server check is what counts."""
        user = session.get("username")
        if not user or is_admin():
            return "manage"
        return level(user, request.blueprint) or ""
    return {"role_pages": role_pages, "section_level": section_level}


# --- Routes (administrators only: nothing here is for_users) ---

def _groups_info() -> dict:
    """{group: [members]}, members by supplementary or primary group."""
    primary = {}
    for pw in pwd.getpwall():
        primary.setdefault(pw.pw_gid, []).append(pw.pw_name)
    return {gr.gr_name: sorted(set(gr.gr_mem) | set(primary.get(gr.gr_gid, []))) for gr in grp.getgrall()}


def _roles() -> list:
    with get_db() as conn:
        roles = [dict(r) for r in conn.execute("SELECT * FROM roles ORDER BY name")]
        for r in roles:
            r["groups"] = [x["groupname"] for x in conn.execute(
                "SELECT groupname FROM role_groups WHERE role_id = ? ORDER BY groupname", (r["id"],))]
            r["grants"] = {x["section"]: x["level"] for x in conn.execute(
                "SELECT section, level FROM role_grants WHERE role_id = ?", (r["id"],))}
    return roles


@roles_bp.route("/api/state")
@login_required
def state():
    info = _groups_info()
    admin_group = get_config().allowed_group
    roles = _roles()
    for r in roles:
        r["members"] = sorted({m for gname in r["groups"] for m in info.get(gname, [])})
        r["missing_groups"] = [gname for gname in r["groups"] if gname not in info]
    return jsonify({"roles": roles, "admin_group": admin_group,
                    "groups": sorted(n for n in info if n != admin_group),
                    "sections": [{"id": k, "label": _(v[0]), "group": _(v[1]), "grantable": v[2]}
                                 for k, v in SECTIONS.items()],
                    "levels": LEVELS})


def _values(d) -> dict:
    name = str(d.get("name") or "").strip()
    desc = str(d.get("description") or "").strip()
    groups, grants = d.get("groups") or [], d.get("grants") or {}
    if not NAME_RE.match(name):
        raise ValueError(_("give the role a name (up to 40 characters)"))
    if len(desc) > 200 or "\n" in desc:
        raise ValueError(_("the description is one line of up to 200 characters"))
    if not isinstance(groups, list) or not isinstance(grants, dict):
        raise ValueError(_("groups is a list and grants an object"))
    groups = sorted({str(x).strip() for x in groups if str(x).strip()})
    admin_group = get_config().allowed_group
    for gname in groups:
        if gname == admin_group:
            raise ValueError(_("%(group)s is the administrators' group, which can already do everything", group=gname))
        try:
            grp.getgrnam(gname)
        except KeyError:
            raise ValueError(_("there is no group %(group)s", group=gname))
    clean = {}
    for section, lvl in grants.items():
        if not lvl:
            continue
        if section not in SECTIONS:
            raise ValueError(_("there is no section %(section)s", section=section))
        if lvl not in LEVELS:
            raise ValueError(_("a level is view, operate or manage"))
        cap = grantable(section)
        if RANK[lvl] > RANK[cap]:
            label = _(SECTIONS[section][0])
            raise ValueError(_("%(section)s is for administrators only", section=label) if cap is None
                             else _("%(section)s can be given at most as %(level)s", section=label, level=_(cap)))
        clean[section] = lvl
    return {"name": name, "description": desc, "groups": groups, "grants": clean}


def _save(role_id, v):
    with get_db() as conn:
        if role_id is None:
            role_id = conn.execute("INSERT INTO roles (name, description) VALUES (?, ?)",
                                   (v["name"], v["description"])).lastrowid
        else:
            conn.execute("UPDATE roles SET name = ?, description = ? WHERE id = ?",
                         (v["name"], v["description"], role_id))
        conn.execute("DELETE FROM role_groups WHERE role_id = ?", (role_id,))
        conn.execute("DELETE FROM role_grants WHERE role_id = ?", (role_id,))
        conn.executemany("INSERT INTO role_groups (role_id, groupname) VALUES (?, ?)",
                         [(role_id, x) for x in v["groups"]])
        conn.executemany("INSERT INTO role_grants (role_id, section, level) VALUES (?, ?, ?)",
                         [(role_id, s, lvl) for s, lvl in v["grants"].items()])
    return role_id


@roles_bp.route("/api/roles", methods=["POST"])
@roles_bp.route("/api/roles/<int:role_id>", methods=["PUT"])
@login_required
def save_role(role_id=None):
    if role_id is not None:
        with get_db() as conn:
            if not conn.execute("SELECT 1 FROM roles WHERE id = ?", (role_id,)).fetchone():
                return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    try:
        v = _values(request.get_json(silent=True) or {})
        return jsonify({"ok": True, "id": _save(role_id, v)})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except sqlite3.IntegrityError:
        return jsonify({"error": _("another role has that name")}), 400


@roles_bp.route("/api/roles/<int:role_id>", methods=["DELETE"])
@login_required
def delete_role(role_id):
    with get_db() as conn:
        row = conn.execute("SELECT builtin FROM roles WHERE id = ?", (role_id,)).fetchone()
        if row and row["builtin"]:
            return jsonify({"error": _("a built-in role can be changed but not deleted")}), 400
        conn.execute("DELETE FROM roles WHERE id = ?", (role_id,))
    return jsonify({"ok": True})


def _forget_account(kind, name):
    """A deleted group no longer gives a role: a group made later with the
    same name, for something else, mustn't get it."""
    if kind != "group":
        return False, []
    with get_db() as conn:
        n = conn.execute("DELETE FROM role_groups WHERE groupname = ?", (name,)).rowcount
    return bool(n), []


svc.register_account_refs(_forget_account)
