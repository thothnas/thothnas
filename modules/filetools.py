#!/usr/bin/env python3
"""File tools on the Files page: locate search, managed symlinks, resetting
permissions, and finding where in ThothNAS a folder is used.
"""

import grp
import os
import pwd
import re
import shutil
import stat
import subprocess

from flask import Blueprint, jsonify, request

from auth import login_required
from db import get_db
from i18n import N_, gettext as _
from features import BIN_DIR, Feature, register, requires_feature
from tasks import run_command, start_task, task_response
from modules import safefs, svc

filetools_bp = Blueprint("filetools", __name__)

RESETPERMS = os.path.join(BIN_DIR, "tn-resetperms")
DIR_MODES = ("700", "750", "770", "755", "775", "777")
# Never reset permissions on these or anything in them (after resolving
# symlinks): the system, and ThothNAS's own SFTP jails, which sshd requires
# to be root-owned and not group-writable
SYSTEM_DIRS = ("/bin", "/boot", "/dev", "/etc", "/initrd", "/lib", "/lib32", "/lib64", "/libx32", "/lost+found",
               "/opt", "/proc", "/root", "/run", "/sbin", "/selinux", "/sftp", "/snap", "/sys", "/tmp", "/usr", "/var")
# Folders that hold other people's or other disks' folders: never these
# themselves (folders inside /srv, /mnt and /media are fine)
CONTAINER_DIRS = ("/", "/home", "/srv", "/mnt", "/media", "/export")
# Where existing symlinks are looked for to import, minus system folders
SYMLINK_SKIP = re.compile(r"^/(bin|boot|dev|etc|initrd|lib|lib32|lib64|proc|run|sbin|sys|usr|var/(run|lock|spool))(/|$)")
# Tables holding no paths worth reporting
USAGE_SKIP_TABLES = {"user_prefs", "script_logs", "command_history", "tempmon_readings", "sqlite_sequence", "dedupe_groups", "dedupe_files"}

FEATURE = register(Feature(
    id="locate", name="Locate", section=N_("Files"), icon="fa fa-magnifying-glass",
    lives_on=N_("Files › Search"),
    description=N_("Instant file name search across the system, from a daily index."),
    packages=["plocate"],
))


def _abs(p) -> str:
    p = str(p or "").strip()
    return os.path.normpath(p) if p.startswith("/") else ""


# --- Locate ---

@filetools_bp.route("/api/locate")
@login_required
@requires_feature("locate")
def locate():
    q = request.args.get("q", "").strip()
    if len(q) < 3:
        return jsonify({"error": _("search for at least three characters")}), 400
    r = subprocess.run(["locate", "--ignore-case", "--limit=500", "--", q], capture_output=True, text=True, timeout=60)
    files = [l for l in r.stdout.splitlines() if l]
    return jsonify([{"path": f, "is_dir": os.path.isdir(f), "exists": os.path.lexists(f),
                     "deletable": not _search_delete_refusal(f)} for f in files])


def _search_delete_refusal(path) -> str:
    """Why a search result can't be deleted from the Search tab, or "".

    Search covers the whole system and deletes as root, so only files (or
    links) outside system folders: a folder is opened in Browse instead,
    where what's in it can be seen first."""
    if not isinstance(path, str) or _abs(path) != path or path == "/":
        return _("not a full path")
    parent = os.path.realpath(os.path.dirname(path))
    if parent == "/" or any(parent == d or parent.startswith(d + "/") for d in SYSTEM_DIRS):
        return _("it's in a system folder")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return _("it's no longer there")
    except OSError as e:
        return e.strerror or str(e)
    if stat.S_ISDIR(st.st_mode):
        return _("it's a folder; open it in Browse to delete it")
    return ""


@filetools_bp.route("/api/locate/delete", methods=["POST"])
@login_required
@requires_feature("locate")
def locate_delete():
    paths = (request.get_json(silent=True) or {}).get("paths")
    if not isinstance(paths, list) or not paths:
        return jsonify({"error": _("choose the files to delete")}), 400
    if len(paths) > 500:
        return jsonify({"error": _("at most 500 files at a time")}), 400
    deleted, failed = [], []
    for p in dict.fromkeys(paths):
        why = _search_delete_refusal(p)
        if not why:
            try:
                # unlink, never rmtree: a folder swapped in since the check
                # fails (EISDIR) instead of being emptied
                with safefs.item(p) as (dfd, name):
                    os.unlink(name, dir_fd=dfd)
                deleted.append(p)
                continue
            except OSError as e:
                why = e.strerror or str(e)
        failed.append({"path": str(p), "error": why})
    return jsonify({"deleted": deleted, "failed": failed})


@filetools_bp.route("/api/locate/update", methods=["POST"])
@login_required
@requires_feature("locate")
def locate_update():
    return task_response(start_task("Update the locate index", lambda task: run_command(task, ["updatedb"])))


# --- Symlinks ---

def _symlink_state(row) -> dict:
    d = dict(row)
    dest = d["dest"]
    d["exists"] = os.path.islink(dest) and os.readlink(dest) == d["source"]
    d["broken"] = d["exists"] and not os.path.exists(dest)
    return d


@filetools_bp.route("/api/symlinks")
@login_required
def list_symlinks():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM symlinks ORDER BY dest").fetchall()
    return jsonify([_symlink_state(r) for r in rows])


def _make_link(source, dest):
    if os.path.lexists(dest):
        if os.path.islink(dest) and os.readlink(dest) == source:
            return
        raise ValueError(_("%(path)s already exists", path=dest))
    if not os.path.isdir(os.path.dirname(dest)):
        raise ValueError(_("%(path)s does not exist", path=os.path.dirname(dest)))
    os.symlink(source, dest)


def _remove_link(row):
    if row and os.path.islink(row["dest"]) and os.readlink(row["dest"]) == row["source"]:
        os.remove(row["dest"])


@filetools_bp.route("/api/symlinks", methods=["POST"])
@filetools_bp.route("/api/symlinks/<int:link_id>", methods=["PUT"])
@login_required
def save_symlink(link_id=None):
    d = request.get_json(silent=True) or {}
    source, dest, enabled = _abs(d.get("source")), _abs(d.get("dest")), bool(d.get("enabled", True))
    if not source or not dest:
        return jsonify({"error": _("both paths must be absolute")}), 400
    if not os.path.exists(source):
        return jsonify({"error": _("%(path)s does not exist", path=source)}), 400
    if dest == source or dest.startswith(source + "/"):
        return jsonify({"error": _("the link can't be inside what it points to")}), 400
    with get_db() as conn:
        old = conn.execute("SELECT * FROM symlinks WHERE id = ?", (link_id,)).fetchone() if link_id else None
        if link_id and not old:
            return jsonify({"error": _("no such symlink")}), 404
        if conn.execute("SELECT 1 FROM symlinks WHERE dest = ? AND id IS NOT ?", (dest, link_id)).fetchone():
            return jsonify({"error": _("a symlink at that path is already managed")}), 400
        _remove_link(old)
        try:
            if enabled:
                _make_link(source, dest)
        except (ValueError, OSError) as e:
            if old and old["enabled"]:
                _make_link(old["source"], old["dest"])
            return jsonify({"error": str(e)}), 400
        if old:
            conn.execute("UPDATE symlinks SET source = ?, dest = ?, enabled = ? WHERE id = ?",
                         (source, dest, int(enabled), link_id))
        else:
            conn.execute("INSERT INTO symlinks (source, dest, enabled) VALUES (?, ?, ?)", (source, dest, int(enabled)))
    return jsonify({"ok": True})


@filetools_bp.route("/api/symlinks/<int:link_id>", methods=["DELETE"])
@login_required
def delete_symlink(link_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM symlinks WHERE id = ?", (link_id,)).fetchone()
        _remove_link(row)
        conn.execute("DELETE FROM symlinks WHERE id = ?", (link_id,))
    return jsonify({"ok": True})


@filetools_bp.route("/api/symlinks/existing")
@login_required
def existing_symlinks():
    """Symlinks to folders on the system that aren't managed yet, to import."""
    r = subprocess.run(["find", "/", "-maxdepth", "4", "-xdev", "-type", "l"], capture_output=True, text=True, timeout=60)
    with get_db() as conn:
        managed = {row["dest"] for row in conn.execute("SELECT dest FROM symlinks")}
    out = []
    for path in r.stdout.splitlines():
        if SYMLINK_SKIP.match(path) or path in managed or not os.path.isdir(path):
            continue
        out.append({"dest": path, "source": os.readlink(path)})
    return jsonify(sorted(out, key=lambda x: x["dest"])[:500])


@filetools_bp.route("/api/symlinks/import", methods=["POST"])
@login_required
def import_symlink():
    dest = _abs((request.get_json(silent=True) or {}).get("dest"))
    if not dest or not os.path.islink(dest):
        return jsonify({"error": _("not a symlink")}), 400
    with get_db() as conn:
        try:
            conn.execute("INSERT INTO symlinks (source, dest, enabled) VALUES (?, ?, 1)", (os.readlink(dest), dest))
        except Exception:
            return jsonify({"error": _("already managed")}), 400
    return jsonify({"ok": True})


# --- Permissions ---

def _protected(path) -> str:
    """Why permissions of path must not be reset, or "" when they may."""
    real = os.path.realpath(path)
    if real in CONTAINER_DIRS:
        return _("%(path)s holds other folders and disks; choose a folder inside it", path=real)
    for d in SYSTEM_DIRS:
        if real == d or real.startswith(d + "/"):
            return _("%(path)s is a system folder; resetting its permissions could break the system", path=real)
    # Home folders: root ownership locks users out (SSH refuses keys in them)
    for u in pwd.getpwall():
        home = os.path.realpath(u.pw_dir or "/")
        if home not in ("/", "/nonexistent") and (real == home or real.startswith(home + "/")):
            return _("%(path)s is in %(user)s's home folder", path=real, user=u.pw_name)
    if real.startswith("/home/"):
        return _("%(path)s is in /home, where users' own files live", path=real)
    return ""


@filetools_bp.route("/api/groups")
@login_required
def groups():
    return jsonify(sorted({g.gr_name for g in grp.getgrall() if g.gr_gid >= 100 and g.gr_gid < 65534}))


@filetools_bp.route("/api/resetperms", methods=["POST"])
@login_required
def resetperms():
    d = request.get_json(silent=True) or {}
    path, mode, group = _abs(d.get("path")), str(d.get("mode", "775")), str(d.get("group", "users"))
    clear = bool(d.get("clear_acls"))
    if not path or not os.path.isdir(path):
        return jsonify({"error": _("choose an existing folder")}), 400
    why = _protected(path)
    if why:
        return jsonify({"error": why}), 400
    if mode not in DIR_MODES:
        return jsonify({"error": _("unsupported mode")}), 400
    try:
        grp.getgrnam(group)
    except KeyError:
        return jsonify({"error": _("no group named %(group)s", group=group)}), 400
    if clear and not shutil.which("setfacl"):
        return jsonify({"error": _("clearing ACLs needs the acl package")}), 400
    return task_response(start_task(f"Reset permissions of {path}", lambda task: run_command(
        task, [RESETPERMS, path, mode, "1" if clear else "0", group])))


@filetools_bp.route("/api/usage")
@login_required
def usage():
    """Settings and items in ThothNAS that refer to this folder, something in
    it, or a folder it's inside."""
    path = _abs(request.args.get("path"))
    if not path or path == "/":
        return jsonify({"error": _("choose a folder")}), 400

    def related(value):
        for v in re.split(r"[\n:,]", value):
            v = v.strip().rstrip("/")
            if v.startswith("/") and len(v) > 1 and (v == path or v.startswith(path + "/") or path.startswith(v + "/")):
                return v
        return None

    hits = []
    with get_db() as conn:
        tables = [r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        for t in tables:
            if t in USAGE_SKIP_TABLES:
                continue
            cols = [c["name"] for c in conn.execute(f"PRAGMA table_info({t})")]
            label_col = next((c for c in ("name", "key", "dest", "mountpoint", "path") if c in cols), None)
            for row in conn.execute(f"SELECT * FROM {t}"):
                for c in cols:
                    v = row[c]
                    if isinstance(v, str) and (match := related(v)):
                        hits.append({"table": t, "item": str(row[label_col]) if label_col else f"#{row[cols[0]]}",
                                     "field": c, "value": match})
    return jsonify(hits)

def relink_moved(old, new, write) -> int:
    """After a folder moved (svc.move_paths), point each managed symlink at
    its new source. A link that moved along with the folder still points
    into the old place; one whose spot holds anything else is left alone."""
    rc = 0
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM symlinks WHERE enabled = 1")]
    for row in rows:
        dest, source = row["dest"], row["source"]
        if not (svc.inside(source, new) or svc.inside(dest, new)):
            continue  # not one the move changed
        if os.path.islink(dest) and os.readlink(dest) == source:
            continue
        was = None
        if os.path.islink(dest):
            target = os.readlink(dest)
            if svc.moved_path(target, old, new) != source:
                write(f"Symlink {dest} points at {target}, not something moved; left as it is\n")
                continue
            was = target
            os.remove(dest)
        try:
            _make_link(source, dest)
            write(f"Symlink {dest} now points at {source}\n")
        except (ValueError, OSError) as e:
            if was:
                os.symlink(was, dest)
            write(f"Couldn't point {dest} at {source}: {e}\n")
            rc = 1
    return rc


# Folders this section uses (svc.path_users)
svc.register_paths("Files", "/filebrowser/", svc.paths_query("SELECT 'symlink ' || dest, source FROM symlinks UNION ALL SELECT 'symlink', dest FROM symlinks"),
                   apply=relink_moved)
