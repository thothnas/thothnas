#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Where containerd keeps its data (Compose › Settings). New Docker
installs keep images and containers' own files there, not in data-root.

The folder is set in a systemd drop-in rather than config.toml, which
belongs to the containerd.io package. The drop-in also makes containerd wait
for the folder's disk, so it never fills the system disk underneath it."""

import os
import shutil
import tomllib

from i18n import gettext as _
from modules import svc
from tasks import run_command

DEFAULT = "/var/lib/containerd"
CONFIG = "/etc/containerd/config.toml"
DROPIN = "/etc/systemd/system/containerd.service.d/thothnas-root.conf"
ROOT_MARK = "# root: "
# In a folder whose data isn't to be used: a copy that was cut short, or what
# was left behind by a move. Copying to it again makes it match first
STALE = ".thothnas-stale"
METADATA = "io.containerd.metadata.v1.bolt/meta.db"
SYSTEM_DIRS = ("/bin", "/boot", "/dev", "/etc", "/lib", "/proc", "/root", "/run", "/sbin", "/sys",
               "/tmp", "/usr", "/var/run", "/var/tmp")
# overlayfs, which containers run on, can't write to these
BAD_FILESYSTEMS = ("fuse", "nfs", "cifs", "smb", "vfat", "exfat", "ntfs", "msdos", "tmpfs", "9p", "overlay")


def _config_root() -> str:
    try:
        with open(CONFIG, "rb") as f:
            root = tomllib.load(f).get("root")
    except (OSError, ValueError):
        root = None
    return os.path.normpath(root) if isinstance(root, str) and root.startswith("/") else DEFAULT


def current_root() -> str:
    """The folder containerd uses now: ours from the drop-in, else config.toml's."""
    try:
        with open(DROPIN) as f:
            for line in f:
                if line.startswith(ROOT_MARK):
                    return line[len(ROOT_MARK):].rstrip("\n")
    except OSError:
        pass
    return _config_root()


def path_error(path) -> str:
    """Why path can't be containerd's folder, by its name alone ("" if it can)."""
    if not path.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in path):
        return _("Absolute path required")
    p = os.path.normpath(path)
    if p.count("/") < 2 or any(svc.inside(p, d) for d in SYSTEM_DIRS):
        return _("containerd can't keep its data in %(path)s", path=p)
    return ""


def _fstype(path) -> str:
    while not os.path.isdir(path):
        path = os.path.dirname(path)
    rc, out, _err = svc.capture(["findmnt", "-n", "-o", "FSTYPE", "-T", path])
    return out.strip().splitlines()[-1] if rc == 0 and out.strip() else ""


def _has_data(path) -> bool:
    return os.path.exists(os.path.join(path, METADATA))


def move_error(path) -> str:
    """Why containerd can't change over to path now ("" if it can)."""
    err, now = path_error(path), current_root()
    if err or path == now:
        return err
    if svc.inside(path, now) or svc.inside(now, path):
        return _("%(path)s and the current folder, %(current)s, can't be inside each other", path=path, current=now)
    fs = _fstype(path)
    if fs.startswith(BAD_FILESYSTEMS):
        return _("%(path)s is on %(fs)s, which containers can't run from; choose a folder on a disk "
                 "formatted as ext4, XFS, Btrfs or ZFS", path=path, fs=fs)
    if os.path.lexists(path):
        if not os.path.isdir(path):
            return _("%(path)s isn't a folder", path=path)
        names = set(os.listdir(path)) - {"lost+found"}
        if names and STALE not in names and not _has_data(path):
            return _("%(path)s isn't empty; choose an empty folder", path=path)
    return ""


def dropin(path) -> str:
    q = svc.sd_quote
    return f"""# Written by ThothNAS (Compose, Settings tab)
{ROOT_MARK}{path}
[Unit]
After=zfs-mount.service
RequiresMountsFor={q(path, exec_line=False)}

[Service]
ExecStart=
ExecStart=/usr/bin/containerd --root {q(path)}
"""


def _write_dropin(path):
    if path == DEFAULT and _config_root() == DEFAULT:
        if os.path.exists(DROPIN):
            os.unlink(DROPIN)
    else:
        svc.write_file(DROPIN, dropin(path), makedirs=True)


def _mark(path):
    with open(os.path.join(path, STALE), "w") as f:
        f.write("ThothNAS: containerd's data here is out of date or incomplete.\n")


def _copy(task, old, new) -> int:
    """Make new hold what old does. Docker lists containers itself but keeps
    their files here, so without a copy the existing ones couldn't start."""
    rc, out, _err = svc.capture(["du", "-sx", "-B1", old], timeout=1800)
    size = int(out.split()[0]) if rc == 0 and out.split() else 0
    if size > shutil.disk_usage(new).free:
        task.write(f"{old} holds {size / 1e9:.1f} GB, more than what's free at {new}\n")
        return 1
    _mark(new)
    rc = run_command(task, ["rsync", "-aHAXS", "--numeric-ids", "--delete", "--info=stats1",
                            f"--exclude=/{STALE}", "--exclude=/lost+found", old + "/", new + "/"])
    if rc == 0:
        os.unlink(os.path.join(new, STALE))
    return rc


def _start(task):
    # Not run_command: these have to run after the task was stopped too
    svc.systemctl("daemon-reload", write=task.write)
    return svc.systemctl("start", "containerd.service", timeout=300, write=task.write)


def allow_docker_start():
    """Forget Docker's recent starts: its unit allows three a minute, and
    starts asked for here (settings applied a few times) aren't a crash loop."""
    svc.systemctl("reset-failed", "docker.service", "docker.socket")


def start_containers(task, ids) -> int:
    """Start the containers apply() stopped, those Docker still has (it has
    none of them after a new data-root)."""
    if not ids:
        return 0
    _rc, out, _err = svc.capture(["docker", "ps", "-aq", "--no-trunc"])
    ids = [i for i in ids if i in out.split()]
    if not ids:
        return 0
    task.write(f"Starting {len(ids)} container(s) again\n")
    rc, _out, err = svc.capture(["docker", "start", *ids], timeout=600)
    task.write(err)
    return rc


def apply(task, path) -> tuple:
    """Have containerd use path. Returns (rc, containers): after a move Docker
    is left stopped for the caller to start, and then those containers. When
    it fails, everything runs from the old folder again."""
    old = current_root()
    if path == old:
        # Nothing moves; the drop-in's wait for the disk counts from the next start
        _write_dropin(path)
        return svc.systemctl("daemon-reload", write=task.write), []
    err = move_error(path)
    if err:
        task.write(err + "\n")
        return 1, []
    task.write(f"Moving containerd's folder from {old} to {path}\n")
    rc, out, _err = svc.capture(["docker", "ps", "-q", "--no-trunc"])
    # Newest first; one that uses another's network has to start after it
    ids = out.split()[::-1] if rc == 0 else []
    done = False
    try:
        # With live restore they would run on, from the old folder
        rc = run_command(task, ["docker", "stop", *ids], shown=f"docker stop ({len(ids)} containers)") if ids else 0
        rc = rc or run_command(task, ["systemctl", "stop", "docker.socket", "docker.service", "containerd.service"])
        if rc == 0:
            os.makedirs(path, mode=0o711, exist_ok=True)
            if _has_data(path) and not os.path.exists(os.path.join(path, STALE)):
                task.write(f"{path} already holds containerd's data, which is used as it is\n")
            elif _has_data(old):
                rc = _copy(task, old, path)
        if rc == 0:
            _write_dropin(path)
            rc = _start(task)
        done = rc == 0
    finally:
        if not done:
            task.write(f"Going back to {old}\n")
            svc.systemctl("stop", "containerd.service", timeout=300, write=task.write)
            _write_dropin(old)
            _start(task)
            allow_docker_start()
            svc.systemctl("start", "docker.service", timeout=300, write=task.write)
            start_containers(task, ids)
    if not done:
        return rc, []
    if _has_data(old):
        _mark(old)
        task.write(f"The old data is still in {old}; delete it once everything works, to free the space\n")
    return 0, ids
