#!/usr/bin/env python3
"""File browser module — browse, upload, download, rename, delete, copy,
archives, a text editor, properties and folder sizes.

ThothNAS runs as root, so new files and folders take the owner, group and
mode of the folder they're created in, and copied or extracted ones its
owner and group, instead of belonging to root.

Regular users (auth.py) use it too. Their file work runs with their own
permissions (modules/asuser.py), so the kernel decides what they may read or
change, and they only reach the data folders (USER_ROOTS) and their home.
Every route is wrapped in _as_user for that; work done later (tasks, a ZIP
being streamed) switches again itself.

An administrator's work runs as root, often in folders other people can
write to, and they could swap a folder on the way for a link between the
check and the work. So everything that writes, or copies what it reads to
somewhere others can read, goes through modules/safefs.py: the path is
opened without following links and the work is done relative to the folder
opened. Only reading for the administrator's own eyes (list, download,
preview, properties) still goes by name.
"""

import errno
import grp
import os
import pwd
import re
import secrets
import shutil
import stat
import logging
import subprocess
import tarfile
import zipfile
from pathlib import Path
from datetime import datetime

from functools import wraps

from flask import (
    Blueprint, Response, render_template, request, jsonify,
    send_file, abort, session, make_response
)

from auth import for_users, is_admin, login_required
from i18n import gettext as _
from modules import safefs
from modules.asuser import as_user, creds_for, user_cmd
from modules.filetools import SYSTEM_DIRS
from tasks import run_command, start_task, task_response

logger = logging.getLogger(__name__)
filebrowser_bp = for_users(Blueprint("filebrowser", __name__))

# Where regular users' data lives; they also get their home folder
USER_ROOTS = ("/srv", "/mnt", "/media", "/export")


def _creds():
    """None for an administrator (root sees everything), else the user's."""
    return None if is_admin() else creds_for(session["username"])


def _as_user(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        with as_user(_creds()):
            return f(*args, **kwargs)
    return decorated


def _task(title, work):
    """start_task, with work done as the user who started it."""
    creds = _creds()

    def run(task):
        with as_user(creds):
            return work(task)
    return task_response(start_task(title, run))


def _run(cmd, **kw):
    return subprocess.run(user_cmd(_creds(), cmd), **kw)


def _home(username):
    try:
        home = os.path.realpath(pwd.getpwnam(username).pw_dir)
    except KeyError:
        return None
    if home == "/" or any(home == d or home.startswith(d + "/") for d in SYSTEM_DIRS):
        return None
    return home


def user_roots(username, with_space=False) -> list:
    """The folders a regular user starts from. with_space: also the
    filesystems mounted inside them they can open, with free space (for the
    dashboard)."""
    roots = [r for r in USER_ROOTS if os.path.isdir(r)]
    home = _home(username)
    if home and os.path.isdir(home):
        roots.append(home)
    if not with_space:
        return roots
    import psutil
    creds = creds_for(username)
    mounts = {home} if home else set()
    for part in psutil.disk_partitions():
        if any(part.mountpoint.startswith(r + "/") for r in USER_ROOTS):
            mounts.add(part.mountpoint)
    out = []
    for m in sorted(mounts):
        with as_user(creds):
            ok = os.access(m, os.R_OK | os.X_OK, effective_ids=True)
        if not ok:
            continue
        try:
            u = psutil.disk_usage(m)
        except OSError:
            continue
        out.append({"path": m, "home": m == home, "total": u.total, "used": u.used, "free": u.free,
                    "percent": u.percent})
    return out


def _deny(msg=None):
    abort(make_response(jsonify({"error": msg or _("only your own and the shared data folders can be opened here")}), 403))


def _safe_path(raw: str, follow=True) -> Path:
    """Resolve path; a regular user's must be in one of their roots.

    follow=False keeps a symlink at the end as the symlink, for work on the
    item itself (delete, rename, move, copy, owner): resolving it would make
    that work happen to what it points to, as root for an administrator, so
    a user's link to /etc would have /etc deleted or copied into their folder.
    """
    try:
        given = Path(raw)
        if follow or not given.is_absolute() or given.name in ("", ".", ".."):
            p = given.resolve()
        else:
            p = given.parent.resolve() / given.name
    except Exception:
        abort(400)
    if is_admin():
        return p
    for root in user_roots(session["username"]):
        if p == Path(root) or Path(root) in p.parents:
            return p
    _deny()


def _entry_info(p: Path) -> dict:
    try:
        st = p.stat()
        is_dir = stat.S_ISDIR(st.st_mode)
        return {
            "name": p.name,
            "path": str(p),
            "is_dir": is_dir,
            "size": st.st_size if not is_dir else None,
            "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
            "mode": oct(stat.S_IMODE(st.st_mode)),
        }
    except PermissionError:
        return {
            "name": p.name,
            "path": str(p),
            "is_dir": p.is_dir(),
            "size": None,
            "mtime": "—",
            "mode": "—",
            "error": _("permission denied"),
        }
    except Exception as e:
        return {
            "name": p.name,
            "path": str(p),
            "is_dir": False,
            "size": None,
            "mtime": "—",
            "mode": "—",
            "error": str(e),
        }


@filebrowser_bp.route("/")
@login_required
def index():
    return render_template("filebrowser/index.html")


@filebrowser_bp.route("/api/list")
@login_required
@_as_user
def api_list():
    raw = request.args.get("path", "/")
    roots = None if is_admin() else user_roots(session["username"])
    if roots is not None and raw in ("", "/"):
        # A regular user's top level: the folders they may start from
        return jsonify({"path": "/", "parent": None, "roots": True,
                        "entries": [_entry_info(Path(r)) | {"name": r} for r in roots]})
    p = _safe_path(raw)
    if not p.is_dir():
        return jsonify({"error": _("Not a directory")}), 400
    try:
        entries = sorted(p.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower()))
    except PermissionError:
        return jsonify({"error": _("Permission denied")}), 403
    parent = str(p.parent) if p != p.parent else None
    if roots is not None and str(p) in roots:
        parent = "/"
    return jsonify({
        "path": str(p),
        "parent": parent,
        "entries": [_entry_info(e) for e in entries],
    })


@filebrowser_bp.route("/api/download")
@login_required
@_as_user
def api_download():
    raw = request.args.get("path", "")
    if not raw:
        abort(400)
    p = _safe_path(raw)
    if not p.is_file():
        abort(400)
    return send_file(p, as_attachment=True, download_name=p.name)


@filebrowser_bp.route("/api/upload", methods=["POST"])
@login_required
@_as_user
def api_upload():
    raw = request.form.get("path", "")
    if not raw:
        return jsonify({"error": _("path required")}), 400
    dest_dir = _safe_path(raw)
    if not dest_dir.is_dir():
        return jsonify({"error": _("Destination is not a directory")}), 400

    files = request.files.getlist("files")
    if not files:
        return jsonify({"error": _("No files provided")}), 400

    saved = []
    with safefs.folder(dest_dir) as dfd:
        for f in files:
            if not f.filename:
                continue
            # The name as given, dotfiles included (secure_filename turns .env into
            # env); only the last part of a path, and never . or ..
            filename = os.path.basename(f.filename.replace("\\", "/"))
            if filename in ("", ".", "..") or "\0" in filename:
                continue
            # O_NOFOLLOW: a symlink left under that name (by whoever can write
            # here) must not have the upload written to where it points, as root.
            # O_NONBLOCK: a pipe left there fails instead of hanging.
            try:
                fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
                             | os.O_CLOEXEC, 0o644, dir_fd=dfd)
            except OSError as e:
                if e.errno == errno.ELOOP:
                    return jsonify({"error": _("%(name)s is a link here; delete or rename it first", name=filename),
                                    "saved": saved}), 409
                if e.errno in (errno.ENXIO, errno.EISDIR):  # a pipe, a folder
                    return jsonify({"error": _("%(name)s here isn't a file; delete or rename it first", name=filename),
                                    "saved": saved}), 409
                return jsonify({"error": f"{filename}: {e.strerror}", "saved": saved}), 403 \
                    if e.errno in (errno.EACCES, errno.EPERM) else 500
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                return jsonify({"error": _("%(name)s here isn't a file; delete or rename it first", name=filename),
                                "saved": saved}), 409
            with os.fdopen(fd, "wb") as out:
                out.truncate()
                f.save(out)
            _inherit(dfd, filename)
            saved.append(filename)

    return jsonify({"ok": True, "saved": saved})


@filebrowser_bp.route("/api/mkdir", methods=["POST"])
@login_required
@_as_user
def api_mkdir():
    d = request.get_json(silent=True) or {}
    parent = _safe_path(d.get("path", ""))
    name = str(d.get("name", "")).strip()
    if not _valid_name(name):
        return jsonify({"error": _("Invalid directory name")}), 400
    try:
        with safefs.folder(parent) as dfd:
            os.mkdir(name, 0o755, dir_fd=dfd)
            _inherit(dfd, name)
        return jsonify({"ok": True})
    except FileExistsError:
        return jsonify({"error": _("Already exists")}), 409
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@filebrowser_bp.route("/api/rename", methods=["POST"])
@login_required
@_as_user
def api_rename():
    d = request.get_json(silent=True) or {}
    src = _safe_path(d.get("path", ""), follow=False)
    new_name = str(d.get("name", "")).strip()
    if not _valid_name(new_name) or src == Path("/"):
        return jsonify({"error": _("Invalid name")}), 400
    dest = src.parent / new_name
    _safe_path(str(dest), follow=False)  # verify dest is also in allowed roots
    try:
        with safefs.item(src) as (dfd, name):
            os.rename(name, new_name, src_dir_fd=dfd, dst_dir_fd=dfd)
        return jsonify({"ok": True, "path": str(dest)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@filebrowser_bp.route("/api/delete", methods=["POST"])
@login_required
@_as_user
def api_delete():
    d = request.get_json(silent=True) or {}
    p = _safe_path(d.get("path", ""), follow=False)
    if p == Path("/"):
        return jsonify({"error": _("The top folder can't be deleted")}), 400
    try:
        with safefs.item(p) as (dfd, name):
            safefs.remove(dfd, name)
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@filebrowser_bp.route("/api/move", methods=["POST"])
@login_required
@_as_user
def api_move():
    d = request.get_json(silent=True) or {}
    src = _safe_path(d.get("src", ""), follow=False)
    dest_dir = _safe_path(d.get("dest", ""))
    if src == Path("/"):
        return jsonify({"error": _("Nothing to move")}), 400
    dest = dest_dir / src.name
    _safe_path(str(dest), follow=False)
    if dest_dir == src.parent:
        return jsonify({"ok": True, "path": str(dest)})
    if dest_dir == src or src in dest_dir.parents:
        return jsonify({"error": _("A folder can't be moved into itself")}), 400
    try:
        with safefs.item(src) as (sfd, name), safefs.folder(dest_dir) as dfd:
            if safefs.exists(dfd, name):
                return jsonify({"error": _("%(name)s already exists there", name=name)}), 409
            try:
                os.rename(name, name, src_dir_fd=sfd, dst_dir_fd=dfd)
            except OSError as e:
                if e.errno != errno.EXDEV:
                    raise
                # Another filesystem: copied exactly (owners, modes), then removed.
                # Links a FAT drive can't hold stay where they were.
                skipped = []
                safefs.copy(sfd, name, dfd, name, exact=True, skipped=skipped)
                if skipped == [name]:
                    return jsonify({"error": _("This drive can't hold links")}), 400
                safefs.remove(sfd, name, keep=skipped)
                return jsonify({"ok": True, "path": str(dest),
                                "skipped": [str(src.parent / k) for k in skipped]})
        return jsonify({"ok": True, "path": str(dest), "skipped": []})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# --- Ownership of new items ---

def _inherit(dfd, name, tree=False):
    """Give a new item (name in the open folder dfd) the folder's owner and
    group; a single new item also its folder's mode (files without execute
    bits). tree: a copied or extracted folder, whose modes are kept."""
    try:
        pst = os.fstat(dfd)
    except OSError:
        return
    dmode = stat.S_IMODE(pst.st_mode)

    def own(d, n):
        try:
            safefs.chown(d, n, pst.st_uid, pst.st_gid)
        except OSError:
            # As a regular user: the folder's group, if they're in it
            try:
                safefs.chown(d, n, -1, pst.st_gid)
            except OSError:
                pass

    own(dfd, name)
    if tree:
        # fwalk opens each folder without following links
        for _, dirs, files, rfd in os.fwalk(name, dir_fd=dfd):
            for n in dirs + files:
                own(rfd, n)
        return
    try:
        is_dir = stat.S_ISDIR(safefs.lstat(dfd, name).st_mode)
        safefs.chmod(dfd, name, dmode if is_dir else dmode & 0o666)
    except OSError:
        pass


def _free_name(dfd, name) -> str:
    """name, or "name (copy).ext", "name (copy 2).ext"... if it's taken in
    the open folder dfd."""
    if not safefs.exists(dfd, name):
        return name
    stem, ext = name, ""
    for e in (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"):
        if name.endswith(e):
            stem, ext = name[:-len(e)], e
            break
    else:
        if "." in name[1:]:
            stem, ext = name.rsplit(".", 1)
            ext = "." + ext
    n = 1
    while True:
        cand = f"{stem} (copy{'' if n == 1 else f' {n}'}){ext}"
        if not safefs.exists(dfd, cand):
            return cand
        n += 1


def _valid_name(name) -> bool:
    return bool(name) and name not in (".", "..") and "/" not in name and "\0" not in name and len(name.encode()) <= 255


@filebrowser_bp.route("/api/mkfile", methods=["POST"])
@login_required
@_as_user
def api_mkfile():
    d = request.get_json(silent=True) or {}
    parent = _safe_path(d.get("path", ""))
    name = str(d.get("name", "")).strip()
    if not _valid_name(name):
        return jsonify({"error": _("Invalid file name")}), 400
    try:
        with safefs.folder(parent) as dfd:
            os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644,
                             dir_fd=dfd))
            _inherit(dfd, name)
    except FileExistsError:
        return jsonify({"error": _("Already exists")}), 409
    except OSError as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"ok": True, "path": str(parent / name)})


# --- Copy ---

@filebrowser_bp.route("/api/copy", methods=["POST"])
@login_required
@_as_user
def api_copy():
    """Copy into dest (a folder), or duplicate in place when dest is empty."""
    d = request.get_json(silent=True) or {}
    src = _safe_path(d.get("src", ""), follow=False)
    if not os.path.lexists(src) or src == Path("/"):
        return jsonify({"error": _("Nothing to copy")}), 400
    dest_dir = _safe_path(d.get("dest") or str(src.parent))
    if not dest_dir.is_dir():
        return jsonify({"error": _("The destination is not a folder")}), 400
    if src.is_dir() and not src.is_symlink() and (dest_dir == src or src in dest_dir.parents):
        return jsonify({"error": _("A folder can't be copied into itself")}), 400

    def work(task):
        with safefs.item(src) as (sfd, name), safefs.folder(dest_dir) as dfd:
            new = _free_name(dfd, name)
            task.write(f"Copying {src} to {dest_dir / new}\n")
            skipped = []
            safefs.copy(sfd, name, dfd, new, skipped=skipped)
            if skipped == [name]:
                task.write(f"{dest_dir} is on a filesystem that can't hold links (FAT or exFAT).\n")
                return 1
            _inherit(dfd, new, tree=True)
        if skipped:
            task.write(f"{len(skipped)} link(s) not copied, as {dest_dir} is on a filesystem "
                       "that can't hold links (FAT or exFAT):\n")
            for k in skipped:
                task.write(f"  {src.parent / k}\n")
        task.write("Done.\n")
        return 0
    return _task(f"Copy {src.name}", work)


# --- Folder as ZIP ---

class _Sink:
    """Unseekable output for zipfile, drained by the response generator."""

    def __init__(self):
        self.chunks = []

    def write(self, data):
        self.chunks.append(bytes(data))
        return len(data)

    def flush(self):
        pass

    def take(self):
        data, self.chunks = b"".join(self.chunks), []
        return data


STORED = {"jpg", "jpeg", "png", "gif", "webp", "mp4", "mkv", "m4v", "mov", "avi", "mp3", "m4a", "aac", "ogg",
          "flac", "zip", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "iso"}


@filebrowser_bp.route("/api/zip")
@login_required
@_as_user
def api_zip():
    """Stream a folder as a ZIP archive (symlinks are left out)."""
    folder = _safe_path(request.args.get("path", ""))
    if not folder.is_dir():
        abort(400)
    top = folder.name or "root"
    creds = _creds()

    def generate():
        # Streamed after this view returns, so outside its as_user. Each
        # step switches by itself: the thread is werkzeug's between them.
        parts = _zip(str(folder), top)
        while True:
            with as_user(creds):
                data = next(parts, None)
            if data is None:
                return
            yield data

    return Response(generate(), mimetype="application/zip",
                    headers={"Content-Disposition": f"attachment; filename*=UTF-8''{_quote(top)}.zip"})


def _entries(dfd, name, arc):
    """An item and, for a folder, everything in it, never through a link:
    (archive name, kind, stat, open folder, name in it). Kinds are "dir",
    "file" and "link"; devices, pipes and sockets are left out. The open
    folder is good until the next item is asked for."""
    def kind(st):
        return ("dir" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode)
                else "link" if stat.S_ISLNK(st.st_mode) else None)

    st = safefs.lstat(dfd, name)
    k = kind(st)
    if not k:
        return
    yield arc, k, st, dfd, name
    if k != "dir":
        return
    for root, dirs, files, rfd in os.fwalk(name, dir_fd=dfd):
        dirs.sort()
        rel = os.path.relpath(root, name)
        base = arc if rel == "." else f"{arc}/{rel}"
        for n in sorted(dirs + files):
            try:
                st = safefs.lstat(rfd, n)
            except FileNotFoundError:
                continue
            k = kind(st)
            if k:
                yield f"{base}/{n}", k, st, rfd, n


def _zipinfo(arc, st):
    zi = zipfile.ZipInfo(arc, datetime.fromtimestamp(max(st.st_mtime, 315532800)).timetuple()[:6])
    zi.external_attr = (st.st_mode & 0xFFFF) << 16
    return zi


def _zip_entry(zf, arc, k, st, rfd, n, stored=()):
    """Add one entry of _entries to zf, yielding after each chunk of a file.
    Links are left out."""
    if k == "dir":
        zi = _zipinfo(arc + "/", st)
        zi.external_attr |= 0x10
        zf.writestr(zi, b"")
        return
    if k != "file":
        return
    try:
        fd = safefs.open_read(rfd, n, st)
    except OSError:
        return
    if fd is None:
        return
    with os.fdopen(fd, "rb") as f:
        zi = _zipinfo(arc, st)
        zi.file_size = st.st_size
        zi.compress_type = zipfile.ZIP_STORED if n.rsplit(".", 1)[-1].lower() in stored else zipfile.ZIP_DEFLATED
        with zf.open(zi, "w") as out:
            while chunk := f.read(1024 * 1024):
                out.write(chunk)
                yield


def _zip(folder, top):
    sink = _Sink()
    parent, name = os.path.split(folder)
    with safefs.folder(parent or "/") as dfd, \
            zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED, allowZip64=True, compresslevel=6) as zf:
        # The top folder itself, at "/": opened as "." of it
        entries = _entries(dfd, name, top) if name else _entries(dfd, ".", top)
        for e in entries:
            for _ in _zip_entry(zf, *e, stored=STORED):
                yield sink.take()
            yield sink.take()
    yield sink.take()


def _quote(name):
    from urllib.parse import quote
    return quote(name, safe="")


# --- Archives ---

ARCHIVE_RE = re.compile(r"\.(zip|tar|tgz|tbz2?|txz|tar\.(gz|bz2|xz|zst)|7z|rar|iso|cab|cpio|xar|lzh)$", re.I)


@filebrowser_bp.route("/api/compress", methods=["POST"])
@login_required
@_as_user
def api_compress():
    d = request.get_json(silent=True) or {}
    paths = [_safe_path(p, follow=False) for p in (d.get("paths") or [])]
    fmt = d.get("format", "zip")
    name = str(d.get("name", "")).strip()
    if not paths or any(not os.path.lexists(p) or p == Path("/") for p in paths):
        return jsonify({"error": _("Choose what to compress")}), 400
    if len({p.parent for p in paths}) != 1:
        return jsonify({"error": _("Items must be in the same folder")}), 400
    if fmt not in ("zip", "tar.gz"):
        return jsonify({"error": _("Unknown format")}), 400
    if not name.endswith("." + fmt):
        name += "." + fmt
    if not _valid_name(name):
        return jsonify({"error": _("Invalid archive name")}), 400
    folder = paths[0].parent
    out = folder / name
    if os.path.lexists(out):
        return jsonify({"error": _("%(name)s already exists", name=name)}), 409

    def work(task):
        tmp = f".{name}.part"
        with safefs.folder(folder) as dfd:
            # Written root's own until done, then given the folder's owner
            fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                with os.fdopen(fd, "w+b") as f:
                    if fmt == "zip":
                        with zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                            for p in paths:
                                task.write(f"Adding {p.name}\n")
                                # Links are left out of a ZIP
                                for e in _entries(dfd, p.name, p.name):
                                    for _chunk in _zip_entry(zf, *e):
                                        pass
                    else:
                        with tarfile.open(fileobj=f, mode="w:gz") as tf:
                            for p in paths:
                                task.write(f"Adding {p.name}\n")
                                for e in _entries(dfd, p.name, p.name):
                                    _tar_entry(tf, *e)
                os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise
            _inherit(dfd, name)
        task.write(f"Created {out}\n")
        return 0
    return _task(f"Compress to {name}", work)


def _tar_entry(tf, arc, k, st, rfd, n):
    """Add one entry of _entries to tf, from what was opened, not by name."""
    if k == "file":
        try:
            fd = safefs.open_read(rfd, n, st)
        except OSError:
            return
        if fd is None:
            return
        with os.fdopen(fd, "rb") as f:
            tf.addfile(tf.gettarinfo(arcname=arc, fileobj=f), f)
        return
    ti = tarfile.TarInfo(arc)
    ti.mode, ti.mtime, ti.uid, ti.gid = stat.S_IMODE(st.st_mode), int(st.st_mtime), st.st_uid, st.st_gid
    ti.uname, ti.gname = _names(st)
    if k == "dir":
        ti.type = tarfile.DIRTYPE
    else:
        ti.type, ti.linkname = tarfile.SYMTYPE, os.readlink(n, dir_fd=rfd)
    tf.addfile(ti)


@filebrowser_bp.route("/api/extract", methods=["POST"])
@login_required
@_as_user
def api_extract():
    """Extract into a new folder named after the archive."""
    src = _safe_path((request.get_json(silent=True) or {}).get("path", ""))
    m = ARCHIVE_RE.search(src.name)
    if not src.is_file() or not m:
        return jsonify({"error": _("Not a supported archive")}), 400
    stem = src.name[:m.start()] or "archive"
    ext = m.group(1).lower()
    creds = _creds()

    def work(task):
        with safefs.item(src) as (dfd, name):
            afd = safefs.open_read(dfd, name)
            if afd is None:
                task.write(f"{src.name} isn't a file any more.\n")
                return 1
            try:
                target = _free_name(dfd, stem)
                # Only its maker can go in until it's done, so nobody can swap
                # what is being written for a link meanwhile; the work reaches
                # it (and the archive) through descriptors, never by name
                os.mkdir(target, 0o700, dir_fd=dfd)
                tfd = os.open(target, safefs.DIR, dir_fd=dfd)
                try:
                    rc = _extract(task, ext, creds, afd, tfd, src, src.parent / target)
                finally:
                    os.close(tfd)
            finally:
                os.close(afd)
            _inherit(dfd, target)
            _inherit(dfd, target, tree=True)
        task.write("Done.\n" if rc == 0 else "")
        return rc
    return _task(f"Extract {src.name}", work)


def _no_links(member, path):
    """tarfile's data filter, and no links: Python's extraction checks them
    by name, which bsdtar doesn't need to."""
    if member.issym() or member.islnk():
        return None
    return tarfile.data_filter(member, path)


def _extract(task, ext, creds, afd, tfd, src, target) -> int:
    archive, into = f"/proc/self/fd/{afd}", f"/proc/self/fd/{tfd}"
    task.write(f"Extracting {src.name} into {target}\n")
    if shutil.which("bsdtar"):
        # Refuses absolute paths, .. and writing through symlinks
        # unless told otherwise; owners and modes from the archive aren't used
        cmd = ["bsdtar", "-x", "-f", archive, "-C", into, "--no-same-owner", "--no-same-permissions"]
        shown = " ".join(["bsdtar", "-x", "-f", str(src), "-C", str(target), "--no-same-owner", "--no-same-permissions"])
        return run_command(task, user_cmd(creds, cmd), shown=shown, pass_fds=(afd, tfd))
    if ext == "zip":
        # zipfile drops absolute paths and .. from names, and makes no links
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(into)
        return 0
    if ext.startswith(("tar", "tgz", "tbz", "txz")) and not ext.endswith("zst"):
        with tarfile.open(archive) as tf:
            members = tf.getmembers()
            if any(m.issym() or m.islnk() for m in members):
                task.write("Links in the archive were left out (installing libarchive-tools extracts them).\n")
            tf.extractall(into, members=members, filter=_no_links)
        return 0
    task.write("This kind of archive needs bsdtar (the libarchive-tools package).\n")
    return 1


# --- Text editor ---

EDIT_LIMIT = 1024 * 1024


@filebrowser_bp.route("/api/text")
@login_required
@_as_user
def api_text():
    p = _safe_path(request.args.get("path", ""))
    if not p.is_file():
        return jsonify({"error": _("Not a file")}), 400
    st = p.stat()
    if st.st_size > EDIT_LIMIT:
        return jsonify({"error": _("Files up to %(size)s KiB can be edited", size=EDIT_LIMIT // 1024)}), 400
    data = p.read_bytes()
    if b"\0" in data:
        return jsonify({"error": _("This is a binary file")}), 400
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return jsonify({"error": _("This file isn't UTF-8 text")}), 400
    return jsonify({"path": str(p), "content": text, "mtime": st.st_mtime_ns})


@filebrowser_bp.route("/api/text", methods=["PUT"])
@login_required
@_as_user
def api_text_save():
    """Atomic save keeping owner, mode, ACLs and other xattrs; refused if the
    file changed since it was opened."""
    d = request.get_json(silent=True) or {}
    p = _safe_path(d.get("path", ""))
    content = d.get("content")
    if not isinstance(content, str) or len(content.encode()) > EDIT_LIMIT:
        return jsonify({"error": _("Too large")}), 400
    data = content.encode()
    with safefs.item(p) as (dfd, name):
        old = safefs.open_read(dfd, name)
        if old is None:
            return jsonify({"error": _("Not a file")}), 400
        try:
            st = os.fstat(old)
            if str(st.st_mtime_ns) != str(d.get("mtime")):
                return jsonify({"error": _("The file was changed by someone else since you opened it; reopen it")}), 409
            if not is_admin() and st.st_uid != creds_for(session["username"]).uid:
                # Someone else's file this user may write: a new file would be theirs
                # (they can't give it back), so it's rewritten in place
                fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.truncate()
                    f.flush()
                    return jsonify({"ok": True, "mtime": os.fstat(f.fileno()).st_mtime_ns})
            tmp = f".{name}.{secrets.token_hex(4)}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.flush()
                    # Owner, mode, ACLs and other xattrs from the old file; a new
                    # modification time (a regular user's own file, in a group
                    # they aren't in any more, keeps theirs)
                    safefs.copy_meta(old, f.fileno(), st, times=False)
                    mtime = os.fstat(f.fileno()).st_mtime_ns
                os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise
        finally:
            os.close(old)
    return jsonify({"ok": True, "mtime": mtime})


# --- Preview ---

PREVIEW = {
    **dict.fromkeys(("png", "jpg", "jpeg", "gif", "webp", "bmp", "avif"), "image"),
    **dict.fromkeys(("mp3", "ogg", "oga", "flac", "wav", "m4a", "opus"), "audio"),
    **dict.fromkeys(("mp4", "webm", "ogv", "m4v"), "video"),
    "pdf": "application/pdf",
    **dict.fromkeys(("txt", "log", "md", "csv", "json", "yml", "yaml", "conf", "cfg", "ini", "sh", "py", "xml",
                     "toml", "service", "list", "nfo", "srt"), "text/plain"),
}


@filebrowser_bp.route("/api/preview")
@login_required
@_as_user
def api_preview():
    """Show a file in the browser. Only types that can't run script in the
    ThothNAS origin are shown inline (never HTML or SVG), and with a
    sandboxing CSP; everything else is downloaded."""
    p = _safe_path(request.args.get("path", ""))
    if not p.is_file():
        abort(404)
    kind = PREVIEW.get(p.suffix.lower().lstrip("."))
    if not kind:
        return send_file(p, as_attachment=True, download_name=p.name)
    mimetype = kind if "/" in kind else None
    resp = send_file(p, mimetype=mimetype, conditional=True)
    if kind in ("image", "audio", "video"):
        import mimetypes
        resp.headers["Content-Type"] = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    # Chrome's PDF viewer doesn't run in a sandboxed document
    if kind != "application/pdf":
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; img-src 'self'; media-src 'self'"
    return resp


# --- Properties ---

def _names(st):
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return owner, group


@filebrowser_bp.route("/api/props")
@login_required
@_as_user
def api_props():
    raw = request.args.get("path", "")
    lp = Path(os.path.normpath(raw))
    p = _safe_path(raw)
    if not os.path.lexists(p):
        return jsonify({"error": _("Not found")}), 404
    st = p.stat()
    owner, group = _names(st)
    info = {"path": str(p), "is_dir": p.is_dir(), "owner": owner, "group": group,
            "mode": f"{stat.S_IMODE(st.st_mode):04o}", "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "link": os.readlink(lp) if lp.is_symlink() else None}
    info["type"] = info["details"] = None
    if not p.is_dir():
        # Huge files or a hung network mount must not hold up the dialog
        try:
            r = _run(["file", "-b", "--mime-type", "--", str(p)], capture_output=True, text=True, timeout=5)
            info["type"] = r.stdout.strip() or None
            # -L describes what a symlink points to
            r = _run(["file", "-b", "-L", "--", str(p)], capture_output=True, text=True, timeout=5)
            info["details"] = r.stdout.strip() or None
        except subprocess.TimeoutExpired:
            pass
    if p.is_dir():
        info["size"] = info["items"] = None
        try:
            r = _run(["du", "-sxb", "--", str(p)], capture_output=True, text=True, timeout=30)
            info["size"] = int(r.stdout.split()[0]) if r.stdout.split() else None
            r = _run(["find", str(p), "-xdev", "-mindepth", "1", "-printf", "."], capture_output=True, text=True, timeout=30)
            info["items"] = len(r.stdout)
        except subprocess.TimeoutExpired:
            pass
    else:
        info["size"] = st.st_size
    if shutil.which("getfacl"):
        r = _run(["getfacl", "-pc", "--", str(p)], capture_output=True, text=True)
        extra = [l for l in r.stdout.splitlines() if l and not re.match(r"^(user|group|other)::", l)]
        info["acl"] = extra
    return jsonify(info)


@filebrowser_bp.route("/api/owner", methods=["POST"])
@login_required
@_as_user
def api_owner():
    """Change owner, group and/or mode; recursive only where resetting
    permissions is allowed."""
    from modules.filetools import _protected
    d = request.get_json(silent=True) or {}
    p = _safe_path(d.get("path", ""), follow=False)
    recursive = bool(d.get("recursive"))
    owner, group, mode = str(d.get("owner", "")).strip(), str(d.get("group", "")).strip(), str(d.get("mode", "")).strip()
    try:
        uid = pwd.getpwnam(owner).pw_uid if owner else -1
        gid = grp.getgrnam(group).gr_gid if group else -1
    except KeyError:
        return jsonify({"error": _("No such user or group")}), 400
    if mode and not re.match(r"^[0-7]{3,4}$", mode):
        return jsonify({"error": _("The mode is 3 or 4 octal digits, e.g. 0775")}), 400
    if p == Path("/"):
        return jsonify({"error": _("The top folder can't be changed here")}), 400
    if recursive:
        why = _protected(str(p))
        if why:
            return jsonify({"error": _("Not recursively: %(reason)s", reason=why)}), 400

    def apply(dfd, name, is_dir):
        safefs.chown(dfd, name, uid, gid)
        if mode:
            m = int(mode, 8)
            # In a recursive change files get the mode without execute or
            # special bits, as when resetting permissions; links are left alone
            safefs.chmod(dfd, name, m & 0o666 if recursive and not is_dir else m)

    def work(task):
        with safefs.item(p) as (dfd, name):
            is_dir = stat.S_ISDIR(safefs.lstat(dfd, name).st_mode)
            apply(dfd, name, is_dir)
            n = 1
            if recursive and is_dir:
                # fwalk lists links to folders among dirs but never goes into them
                for _top, dirs, files, rfd in os.fwalk(name, dir_fd=dfd):
                    for n_ in dirs:
                        apply(rfd, n_, True)
                    for n_ in files:
                        apply(rfd, n_, False)
                    n += len(dirs) + len(files)
        task.write(f"Changed {n} item(s).\n")
        return 0
    return _task(f"Change {p.name or '/'}", work)


@filebrowser_bp.route("/api/checksum", methods=["POST"])
@login_required
@_as_user
def api_checksum():
    d = request.get_json(silent=True) or {}
    p = _safe_path(d.get("path", ""))
    algo = d.get("algo", "sha256")
    if algo not in ("md5", "sha1", "sha256", "sha512") or not p.is_file():
        return jsonify({"error": _("Choose a file and an algorithm")}), 400
    cmd = [f"{algo}sum", "--", str(p)]
    creds = _creds()
    return task_response(start_task(f"{algo} of {p.name}",
                                    lambda task: run_command(task, user_cmd(creds, cmd), shown=" ".join(cmd))))


@filebrowser_bp.route("/api/sizes")
@login_required
@_as_user
def api_sizes():
    """Size of everything in a folder, largest first (this filesystem only)."""
    p = _safe_path(request.args.get("path", "/"))
    if not p.is_dir():
        return jsonify({"error": _("Not a folder")}), 400
    try:
        r = _run(["du", "-xb", "--max-depth=1", "--", str(p)], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return jsonify({"error": _("This folder is too large to measure here")}), 400
    out = []
    for line in r.stdout.splitlines():
        size, _tab, path = line.partition("\t")
        if path and path != str(p):
            out.append({"name": os.path.basename(path), "path": path, "size": int(size), "is_dir": True})
    # du only lists folders; add the files
    for e in os.scandir(p):
        if e.is_file(follow_symlinks=False):
            out.append({"name": e.name, "path": e.path, "size": e.stat(follow_symlinks=False).st_size, "is_dir": False})
    total = sum(e["size"] for e in out)
    return jsonify({"path": str(p), "total": total, "entries": sorted(out, key=lambda e: -e["size"])})
